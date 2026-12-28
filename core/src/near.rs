//! NEAR: implicit account (64 hex characters, ed25519 key derived at m/44'/397'/p',
//! like NEAR wallets), balance, sending NEAR, history.
//!
//! Transactions are serialized (Borsh) and signed here. The tests check they are
//! byte-for-byte identical to the official library (@near-js/transactions), and
//! they are verified end to end on testnet (live test).
//!
//! Network rules enforced before the confirmation dialog:
//! - storage: every account keeps enough to pay for its bytes (~0.00182 NEAR for an
//!   implicit account), which can never be sent;
//! - an implicit recipient that has never been used is CREATED by the transfer,
//!   which must cover at least its storage; a named account (alice.near) must
//!   already exist;
//! - Ethereum addresses (0x…, "eth-implicit" accounts) are refused: sending on
//!   Ethereum is done from the Ethereum card;
//! - fees: the transfer's gas (costs read from the protocol config). The network
//!   first HOLDS the execution gas at its minimum purchase price
//!   (`min_gas_purchase_price`, 10 × the current price in 2026), then refunds the
//!   surplus one block later. That hold (+ 20%) is the maximum shown and checked;
//!   the actual fee (gas × current price) is much lower.

use crate::history;
use crate::http_limit::Limited;
use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

/// NEAR network: JSON-RPC nodes (in order) and the transaction index.
pub struct Network {
    pub rpc: [&'static str; 2],
    pub tx_index: &'static str,
}

pub const MAINNET: Network = Network {
    rpc: ["https://rpc.mainnet.fastnear.com", "https://rpc.intea.rs"],
    tx_index: "https://tx.main.fastnear.com",
};
#[cfg(test)]
const TESTNET: Network = Network {
    rpc: [
        "https://rpc.testnet.fastnear.com",
        "https://testnet-rpc.intea.rs",
    ],
    tx_index: "https://tx.test.fastnear.com",
};

pub const DECIMALS: u8 = 24;
/// Storage size of a new implicit account (account + access key).
const IMPLICIT_ACCOUNT_BYTES: u128 = 182;
/// Fee cap for a transfer (0.01 NEAR; ~0.00005 when the network is quiet).
const MAX_FEE_YOCTO: u128 = 10_000_000_000_000_000_000_000;

fn client() -> &'static reqwest::blocking::Client {
    static CLIENT: OnceLock<reqwest::blocking::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .user_agent("openpgp-wallet")
            .build()
            .expect("configuration du client HTTP valide")
    })
}

/// Error returned by the node (cause name, message).
struct RpcError {
    name: String,
    detail: String,
}

/// JSON-RPC call: `Ok(Err(..))` for an error FROM THE NODE (unknown account,
/// invalid transaction…), `Err` if no node answers.
fn rpc(net: &Network, method: &str, params: Value) -> Result<std::result::Result<Value, RpcError>> {
    let mut last = anyhow!("nœud NEAR injoignable");
    for node in net.rpc {
        let attempt = (|| -> Result<Value> {
            let response = client()
                .post(node)
                .json(&json!({ "jsonrpc": "2.0", "id": "ow", "method": method, "params": params }))
                .send()
                .context("nœud NEAR injoignable")?;
            let status = response.status();
            // 400: node error, detailed in the JSON-RPC body.
            ensure!(
                status.is_success() || status == reqwest::StatusCode::BAD_REQUEST,
                "nœud NEAR : réponse {status}"
            );
            response
                .json_limited()
                .context("réponse du nœud NEAR illisible")
        })();
        match attempt {
            Ok(value) => return Ok(reply(&value)),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// JSON-RPC response: the result, or the error FROM THE NODE.
fn reply(value: &Value) -> std::result::Result<Value, RpcError> {
    if let Some(error) = value.get("error") {
        let name = error["cause"]["name"]
            .as_str()
            .or(error["name"].as_str())
            .unwrap_or("")
            .to_string();
        let detail = [
            error["cause"]["info"].to_string(),
            error["data"].to_string(),
        ]
        .into_iter()
        .find(|d| d != "null" && d != "{}")
        .unwrap_or_default();
        return Err(RpcError { name, detail });
    }
    // Response to a "query" request: the error is inside the result.
    if let Some(error) = value["result"]["error"].as_str() {
        return Err(RpcError {
            name: "QUERY_ERROR".into(),
            detail: error.to_string(),
        });
    }
    Ok(value["result"].clone())
}

fn rpc_ok(net: &Network, method: &str, params: Value) -> Result<Value> {
    rpc(net, method, params)?.map_err(|e| anyhow!("nœud NEAR : {} {}", e.name, e.detail))
}

fn yocto(text: &str) -> Result<u128> {
    text.parse::<u128>().context("montant NEAR illisible")
}

/// Amount in NEAR with 5 decimals ("12.50000", rounded down); the confirmation
/// dialog shows the exact amount entered.
pub fn format_near(yocto: u128) -> String {
    let whole = yocto / 10u128.pow(24);
    let fraction = (yocto % 10u128.pow(24)) / 10u128.pow(19);
    format!("{whole}.{fraction:05}")
}

/// Exact amount in NEAR (24 decimals, trailing zeros removed).
pub fn format_near_exact(yocto: u128) -> String {
    let whole = yocto / 10u128.pow(24);
    let fraction = format!("{:024}", yocto % 10u128.pow(24));
    let fraction = fraction.trim_end_matches('0');
    if fraction.is_empty() {
        format!("{whole}")
    } else {
        format!("{whole}.{fraction}")
    }
}

// --- Accounts
// --------------------------------------------------------------------------

/// Implicit account of a key: its public key in hexadecimal.
pub fn implicit_account(key: &SigningKey) -> String {
    hex::encode(key.verifying_key().to_bytes())
}

fn is_implicit(account: &str) -> bool {
    account.len() == 64
        && account
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Valid NEAR account ID: implicit (64 hex) or named ("alice.near", protocol
/// rules). Ethereum addresses are refused.
pub fn parse_account(text: &str) -> Result<String> {
    let text = text.trim();
    if text.len() == 42
        && (text.starts_with("0x") || text.starts_with("0X"))
        && text[2..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        bail!(
            "adresse Ethereum : pour envoyer sur Ethereum, utilisez la carte Ethereum (pas NEAR)"
        );
    }
    ensure!(
        !text.bytes().any(|b| b.is_ascii_uppercase()),
        "adresse NEAR invalide (minuscules seulement)"
    );
    ensure!((2..=64).contains(&text.len()), "adresse NEAR invalide");
    // Parts separated by "."; within a part, "-" or "_" only between two alphanumeric
    // characters.
    let valid = text.split('.').all(|part| {
        !part.is_empty()
            && part
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
            && !part.starts_with(['-', '_'])
            && !part.ends_with(['-', '_'])
            && !part
                .as_bytes()
                .windows(2)
                .any(|w| matches!(w[0], b'-' | b'_') && matches!(w[1], b'-' | b'_'))
    });
    ensure!(valid, "adresse NEAR invalide");
    Ok(text.to_string())
}

// --- Transaction (Borsh) -------------------------------------------------------------------

/// A NEAR transfer, as signed.
pub struct Transfer {
    pub signer: String,
    pub public_key: [u8; 32],
    pub nonce: u64,
    pub receiver: String,
    pub block_hash: [u8; 32],
    pub deposit: u128,
}

fn borsh_string(out: &mut Vec<u8>, text: &str) {
    out.extend_from_slice(&(text.len() as u32).to_le_bytes());
    out.extend_from_slice(text.as_bytes());
}

impl Transfer {
    fn borsh(&self) -> Vec<u8> {
        let mut out = Vec::new();
        borsh_string(&mut out, &self.signer);
        out.push(0); // ed25519 key
        out.extend_from_slice(&self.public_key);
        out.extend_from_slice(&self.nonce.to_le_bytes());
        borsh_string(&mut out, &self.receiver);
        out.extend_from_slice(&self.block_hash);
        out.extend_from_slice(&1u32.to_le_bytes()); // one action
        out.push(3); // Transfer
        out.extend_from_slice(&self.deposit.to_le_bytes());
        out
    }

    fn hash(&self) -> [u8; 32] {
        Sha256::digest(self.borsh()).into()
    }
}

pub struct Signed {
    pub bytes: Vec<u8>,
    /// Identifier (base58 of the transaction's SHA-256 digest).
    pub hash: String,
}

pub fn sign(tx: &Transfer, key: &SigningKey) -> Signed {
    let hash = tx.hash();
    let mut bytes = tx.borsh();
    bytes.push(0); // ed25519 signature
    bytes.extend_from_slice(&key.sign(&hash).to_bytes());
    Signed {
        bytes,
        hash: bs58::encode(hash).into_string(),
    }
}

// --- Account and network -------------------------------------------------------------------

struct AccountState {
    amount: u128,
    storage_usage: u128,
}

fn account_state(net: &Network, account: &str) -> Result<Option<AccountState>> {
    let account = parse_account(account)?;
    match rpc(
        net,
        "query",
        json!({ "request_type": "view_account", "finality": "final", "account_id": account }),
    )? {
        Err(e) if e.name == "UNKNOWN_ACCOUNT" || e.detail.contains("does not exist") => Ok(None),
        Err(e) => bail!("nœud NEAR : {} {}", e.name, e.detail),
        Ok(value) => Ok(Some(AccountState {
            amount: yocto(value["amount"].as_str().context("solde NEAR illisible")?)?,
            storage_usage: value["storage_usage"]
                .as_u64()
                .map(u128::from)
                .context("solde NEAR illisible")?,
        })),
    }
}

/// Protocol costs relevant to a transfer.
struct Costs {
    storage_per_byte: u128,
    /// Gas for a transfer to an existing account: (send, execution).
    transfer_gas: (u128, u128),
    /// Extra gas when the transfer creates an implicit account.
    create_gas: (u128, u128),
    gas_price: u128,
    /// Minimum purchase price of execution gas, held up front.
    purchase_price: u128,
}

fn costs(net: &Network) -> Result<Costs> {
    let config = rpc_ok(
        net,
        "EXPERIMENTAL_protocol_config",
        json!({ "finality": "final" }),
    )?;
    let runtime = &config["runtime_config"];
    let fees = &runtime["transaction_costs"];
    let gas = |fee: &Value| -> Result<(u128, u128)> {
        let field = |name: &str| {
            fee[name]
                .as_u64()
                .map(u128::from)
                .context("configuration NEAR illisible")
        };
        Ok((field("send_not_sir")?, field("execution")?))
    };
    let add = |a: (u128, u128), b: (u128, u128)| (a.0 + b.0, a.1 + b.1);
    let actions = &fees["action_creation_config"];
    let gas_price = rpc_ok(net, "gas_price", json!([null]))?;
    let price = |value: &Value| {
        value
            .as_str()
            .map(yocto)
            .transpose()?
            .context("configuration NEAR illisible")
    };
    Ok(Costs {
        storage_per_byte: price(&runtime["storage_amount_per_byte"])?,
        transfer_gas: add(
            gas(&fees["action_receipt_creation_config"])?,
            gas(&actions["transfer_cost"])?,
        ),
        create_gas: add(
            gas(&actions["create_account_cost"])?,
            gas(&actions["add_key_cost"]["full_access_cost"])?,
        ),
        gas_price: yocto(
            gas_price["gas_price"]
                .as_str()
                .context("prix du gaz NEAR illisible")?,
        )?,
        purchase_price: price(&runtime["min_gas_purchase_price"]).unwrap_or(0),
    })
}

impl Costs {
    /// (expected actual fee, maximum held) for a transfer.
    fn fee(&self, creates: bool) -> Result<(u128, u128)> {
        let (send, exec) = if creates {
            (
                self.transfer_gas.0 + self.create_gas.0,
                self.transfer_gas.1 + self.create_gas.1,
            )
        } else {
            self.transfer_gas
        };
        let actual = (send + exec) * self.gas_price;
        let held =
            (send * self.gas_price + exec * self.gas_price.max(self.purchase_price)) * 12 / 10;
        ensure!(
            held <= MAX_FEE_YOCTO,
            "frais du réseau NEAR anormalement élevés ({} NEAR) — réessayez plus tard",
            format_near_exact(held)
        );
        Ok((actual, held))
    }
}

/// Balance (yoctoNEAR); 0 for an account that has never been used.
pub fn balance(net: &Network, account: &str) -> Result<u128> {
    Ok(account_state(net, account)?.map_or(0, |a| a.amount))
}

/// Activity of a recipient address: (holds NEAR, exists).
pub fn address_activity(net: &Network, account: &str) -> Result<(bool, bool)> {
    Ok(match account_state(net, account)? {
        Some(a) => (a.amount > 0, true),
        None => (false, false),
    })
}

/// A send prepared for the confirmation dialog.
#[derive(Clone, Copy, Debug)]
pub struct NearPlan {
    pub amount: u128,
    /// Maximum held for fees (the surplus comes back within seconds).
    pub fee: u128,
    /// Expected actual fee (gas × current price).
    pub fee_actual: u128,
    /// NEAR reserved for the sending account's storage.
    pub reserved: u128,
    /// An implicit recipient that has never been used: the transfer creates it.
    pub creates: bool,
}

const NOT_ACTIVATED: &str = "compte NEAR pas encore activé : il doit d'abord recevoir des NEAR";

/// Network checks (storage, account creation, named account exists) and fees.
pub fn plan(net: &Network, from: &str, to: &str, amount: u128) -> Result<NearPlan> {
    ensure!(amount > 0, "montant nul");
    let (from, to) = (parse_account(from)?, parse_account(to)?);
    ensure!(from != to, "envoi vers votre propre adresse NEAR");
    let sender = account_state(net, &from)?.context(NOT_ACTIVATED)?;
    let costs = costs(net)?;
    let destination = account_state(net, &to)?;
    let creates = destination.is_none();
    if creates {
        ensure!(
            is_implicit(&to),
            "ce compte NEAR n'existe pas : vérifiez l'adresse"
        );
        let minimum = IMPLICIT_ACCOUNT_BYTES * costs.storage_per_byte;
        ensure!(amount >= minimum, "ce destinataire n'est pas encore activé : envoyez-lui au moins {} NEAR (stockage du compte)", format_near_exact(minimum));
    }
    let (fee_actual, fee) = costs.fee(creates)?;
    let reserved = sender.storage_usage * costs.storage_per_byte;
    let spendable = sender.amount.saturating_sub(reserved);
    ensure!(
        amount.checked_add(fee).is_some_and(|need| need <= spendable),
        "NEAR insuffisants : {} NEAR envoyables ({} NEAR restent réservés au stockage du compte), {} NEAR + {} NEAR de frais demandés",
        format_near_exact(spendable.saturating_sub(fee)),
        format_near_exact(reserved),
        format_near_exact(amount),
        format_near_exact(fee)
    );
    Ok(NearPlan {
        amount,
        fee,
        fee_actual,
        reserved,
        creates,
    })
}

/// Largest amount that can be sent (to `to` if known: an account that must be
/// created costs a little more gas).
pub fn max_amount(net: &Network, from: &str, to: Option<&str>) -> Result<u128> {
    let sender = account_state(net, from)?.context(NOT_ACTIVATED)?;
    let costs = costs(net)?;
    let creates = match to {
        Some(to) => account_state(net, to)?.is_none(),
        None => false,
    };
    let (_, fee) = costs.fee(creates)?;
    sender
        .amount
        .saturating_sub(sender.storage_usage * costs.storage_per_byte)
        .checked_sub(fee)
        .filter(|m| *m > 0)
        .context("NEAR insuffisants pour couvrir les frais du réseau")
}

/// Builds, signs and broadcasts the prepared send; returns its identifier.
pub fn send(net: &Network, key: &SigningKey, to: &str, plan: &NearPlan) -> Result<String> {
    let signer = implicit_account(key);
    let public_key = key.verifying_key().to_bytes();
    // Nonce read at the latest block ("optimistic"): two sends close together never
    // reuse a nonce that is already consumed (InvalidNonce refusal).
    let access = rpc_ok(
        net,
        "query",
        json!({ "request_type": "view_access_key", "finality": "optimistic", "account_id": signer, "public_key": format!("ed25519:{}", bs58::encode(public_key).into_string()) }),
    )?;
    let nonce = access["nonce"]
        .as_u64()
        .context("clé d'accès NEAR illisible")?;
    // Reference block: a finalized one, like NEAR's own library. Requests are spread over
    // several servers, and one that does not know the block yet refuses the transaction as
    // "Expired" (seen on 2026-12-25 with the latest block).
    let block = rpc_ok(net, "block", json!({ "finality": "final" }))?;
    let block_hash: [u8; 32] = block["header"]["hash"]
        .as_str()
        .and_then(|h| bs58::decode(h).into_vec().ok())
        .and_then(|h| h.try_into().ok())
        .context("bloc NEAR illisible")?;
    let tx = Transfer {
        signer,
        public_key,
        nonce: nonce + 1,
        receiver: parse_account(to)?,
        block_hash,
        deposit: plan.amount,
    };
    submit(net, &sign(&tx, key))
}

/// Broadcasts (moving to the next node if one does not answer). If none gives a
/// clear answer: "maybe sent" (see `wallet_flow::maybe_sent`). A refusal that comes
/// AFTER a node that never answered (nonce already used…) may be caused by THIS
/// transaction having already been received, so that is "maybe sent" too, never
/// "refused".
pub fn submit(net: &Network, signed: &Signed) -> Result<String> {
    let blob = base64::engine::general_purpose::STANDARD.encode(&signed.bytes);
    let body = json!({ "jsonrpc": "2.0", "id": "ow", "method": "send_tx", "params": { "signed_tx_base64": blob, "wait_until": "EXECUTED_OPTIMISTIC" } });
    let mut uncertain = false;
    let mut last = anyhow!("nœud NEAR injoignable");
    for node in net.rpc {
        let value: Value = match client().post(node).json(&body).send() {
            // The nodes give the error of a call with 400, and 408 when the transaction was
            // routed but not executed before their own deadline ("TIMEOUT_ERROR").
            Ok(response)
                if response.status().is_success()
                    || response.status() == reqwest::StatusCode::BAD_REQUEST
                    || response.status() == reqwest::StatusCode::REQUEST_TIMEOUT =>
            {
                match response.json_limited() {
                    Ok(value) => value,
                    Err(_) => {
                        uncertain = true;
                        continue;
                    }
                }
            }
            Ok(response) => {
                uncertain |= crate::wallet_flow::server_error_may_have_sent(response.status());
                last = anyhow!("nœud NEAR : réponse {}", response.status());
                continue;
            }
            Err(e) => {
                uncertain |= !crate::wallet_flow::nothing_sent(&e);
                last = anyhow::Error::new(e).context("nœud NEAR injoignable");
                continue;
            }
        };
        match reply(&value) {
            // The node failed, maybe once the transaction was routed (nearcore, source read on
            // 2026-12-28): the next one tells.
            Err(e) if e.name == "INTERNAL_ERROR" => uncertain = true,
            outcome => return submit_outcome(outcome, signed, uncertain),
        }
    }
    Err(if uncertain {
        crate::wallet_flow::maybe_sent(&signed.hash)
    } else {
        last
    })
}

fn submit_outcome(
    outcome: std::result::Result<Value, RpcError>,
    signed: &Signed,
    uncertain: bool,
) -> Result<String> {
    match outcome {
        Ok(result) => {
            let status = &result["status"];
            if let Some(failure) = status.get("Failure") {
                bail!("transaction NEAR refusée : {}", compact(failure));
            }
            // Accepted but in an unexpected state, or under an identifier other than ours: it
            // may have been executed. Never shown as refused, since sending again would pay
            // twice (audit round 32).
            let succeeded = status.get("SuccessValue").is_some() || status.get("SuccessReceiptId").is_some();
            if !succeeded || result["transaction"]["hash"].as_str() != Some(signed.hash.as_str()) {
                return Err(crate::wallet_flow::maybe_sent(&signed.hash));
            }
            Ok(signed.hash.clone())
        }
        // Timed out: the transaction may still be executed.
        Err(e) if e.name == "TIMEOUT_ERROR" => bail!("réseau NEAR lent : transaction {} envoyée mais pas encore confirmée — vérifiez l'historique avant de renvoyer", signed.hash),
        Err(_) if uncertain => Err(crate::wallet_flow::maybe_sent(&signed.hash)),
        Err(e) => bail!("transaction NEAR refusée : {} {}", e.name, e.detail),
    }
}

/// Execution error as one short line.
fn compact(value: &Value) -> String {
    let text = value.to_string();
    text.chars()
        .filter(|c| !matches!(c, '{' | '}' | '"'))
        .take(200)
        .collect()
}

// --- History -------------------------------------------------------------------------------

/// The `field` list of an answer of the transaction index. A refusal is an error, never an
/// empty list: after an uncertain payment, the user looks for it there.
fn indexed(net: &Network, path: &str, body: Value, field: &str) -> Result<Vec<Value>> {
    let response = client()
        .post(format!("{}{path}", net.tx_index))
        .json(&body)
        .send()
        .context("index NEAR injoignable")?;
    let status = response.status();
    ensure!(status.is_success(), "index NEAR : réponse {status}");
    let mut reply: Value = response
        .json_limited()
        .context("réponse de l'index NEAR illisible")?;
    match reply.get_mut(field).map(Value::take) {
        Some(Value::Array(list)) => Ok(list),
        _ => bail!("réponse de l'index NEAR illisible"),
    }
}

/// NEAR transfers of the address (sent and received, including from a contract,
/// excluding gas refunds), most recent first.
pub fn history(net: &Network, account: &str, limit: usize) -> Result<Vec<history::TxEntry>> {
    let account = parse_account(account)?;
    let list = indexed(
        net,
        "/v0/account",
        json!({ "account_id": account }),
        "account_txs",
    )?;
    let mut txs: Vec<(u64, String)> = list
        .iter()
        .filter_map(|t| {
            Some((
                t["tx_block_height"].as_u64()?,
                t["transaction_hash"].as_str()?.to_string(),
            ))
        })
        .collect();
    txs.sort_by_key(|t| std::cmp::Reverse(t.0));
    txs.dedup_by(|a, b| a.1 == b.1);
    txs.truncate(limit.clamp(1, 50));
    let mut entries = Vec::new();
    for chunk in txs.chunks(20) {
        let hashes: Vec<&str> = chunk.iter().map(|t| t.1.as_str()).collect();
        let body = json!({ "tx_hashes": hashes });
        for tx in &indexed(net, "/v0/transactions", body, "transactions")? {
            if let Some(entry) = history_entry(tx, &account) {
                entries.push(entry);
            }
        }
    }
    entries.sort_by_key(|e| std::cmp::Reverse(e.timestamp_unix));
    Ok(entries)
}

fn history_entry(tx: &Value, account: &str) -> Option<history::TxEntry> {
    let hash = tx["transaction"]["hash"]
        .as_str()
        .or(tx["execution_outcome"]["id"].as_str())?;
    let succeeded = |outcome: &Value| {
        outcome["outcome"]["status"].get("SuccessValue").is_some()
            || outcome["outcome"]["status"]
                .get("SuccessReceiptId")
                .is_some()
    };
    let (mut incoming, mut outgoing, mut burnt, mut failed) = (0u128, 0u128, 0u128, false);
    burnt += tx["execution_outcome"]["outcome"]["tokens_burnt"]
        .as_str()
        .and_then(|t| t.parse::<u128>().ok())
        .unwrap_or(0);
    for receipt in tx["receipts"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        burnt += receipt["execution_outcome"]["outcome"]["tokens_burnt"]
            .as_str()
            .and_then(|t| t.parse::<u128>().ok())
            .unwrap_or(0);
        let Some(actions) = receipt["receipt"]["receipt"]["Action"]["actions"].as_array() else {
            continue;
        };
        let deposits: u128 = actions
            .iter()
            .filter_map(|a| a["Transfer"]["deposit"].as_str()?.parse::<u128>().ok())
            .sum();
        if deposits == 0 {
            continue;
        }
        let (predecessor, receiver) = (
            receipt["receipt"]["predecessor_id"].as_str(),
            receipt["receipt"]["receiver_id"].as_str(),
        );
        let ok = succeeded(&receipt["execution_outcome"]);
        if receiver == Some(account)
            && predecessor != Some("system")
            && predecessor != Some(account)
        {
            if ok {
                incoming += deposits;
            }
        } else if predecessor == Some(account) && receiver != Some(account) {
            if ok {
                outgoing += deposits;
            } else {
                failed = true;
            }
        }
    }
    if incoming == 0 && outgoing == 0 && !failed {
        return None;
    }
    let signer = tx["transaction"]["signer_id"].as_str() == Some(account);
    let fee = if signer { burnt } else { 0 };
    let net = i128::try_from(incoming).ok()?
        - i128::try_from(outgoing).ok()?
        - i128::try_from(fee).ok()?;
    let timestamp = tx["execution_outcome"]["block_timestamp"]
        .as_u64()
        .map(|ns| (ns / 1_000_000_000) as i64);
    Some(history::TxEntry {
        id: hash.to_string(),
        timestamp_unix: timestamp,
        status: if failed {
            history::TxStatus::Failed
        } else {
            history::TxStatus::Confirmed
        },
        net_amount_minor: Some(net),
        fee_minor: 0,
        kind: if net > 0 {
            history::TxKind::Received
        } else {
            history::TxKind::Sent
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: &str = "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4";

    /// Audit round 32: a transaction ACCEPTED by the node is never shown as refused. A
    /// different identifier or an unexpected state means "maybe sent"; only an
    /// execution failure is a refusal.
    #[test]
    fn accepted_transactions_are_never_reported_as_refused() {
        let signed = Signed {
            bytes: vec![],
            hash: "Hash1".into(),
        };
        let reply = |status: Value, hash: &str| {
            Ok(json!({ "status": status, "transaction": { "hash": hash } }))
        };
        assert_eq!(
            submit_outcome(
                reply(json!({ "SuccessValue": "" }), "Hash1"),
                &signed,
                false
            )
            .unwrap(),
            "Hash1"
        );
        for (status, hash) in [
            (json!({ "SuccessValue": "" }), "Hash2"),
            (json!("Started"), "Hash1"),
            (json!({ "Unknown": {} }), "Hash1"),
        ] {
            let error = submit_outcome(reply(status, hash), &signed, false)
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("peut-être partie") && error.contains("Hash1"),
                "{error}"
            );
        }
        let refused = submit_outcome(
            reply(json!({ "Failure": { "ActionError": {} } }), "Hash1"),
            &signed,
            false,
        )
        .unwrap_err()
        .to_string();
        assert!(refused.starts_with("transaction NEAR refusée"), "{refused}");
    }

    /// A slow network: the node answers HTTP 408 with this body (real answer of the four
    /// nodes, 2026-12-27) although it routed the transaction. Never shown as a failure, or
    /// the user would pay twice.
    #[test]
    fn a_slow_network_is_never_reported_as_a_refusal() {
        use crate::btc_rpc::tests::local_server;
        const TIMEOUT: &str = r#"{"jsonrpc":"2.0","error":{"name":"HANDLER_ERROR","cause":{"info":{"cause":"NOT_OBSERVED"},"name":"TIMEOUT_ERROR"},"code":-32000,"message":"Server error","data":"Timeout"},"id":"ow"}"#;
        const BAD_NONCE: &str = r#"{"jsonrpc":"2.0","error":{"name":"HANDLER_ERROR","cause":{"info":{},"name":"INVALID_TRANSACTION"},"code":-32000,"message":"Server error","data":{"TxExecutionError":{"InvalidTxError":{"InvalidNonce":{"ak_nonce":2,"tx_nonce":2}}}}},"id":"ow"}"#;
        // As nearcore's source writes it.
        const BROKEN: &str = r#"{"jsonrpc":"2.0","error":{"name":"HANDLER_ERROR","cause":{"info":{"debug_info":"block notification channel closed"},"name":"INTERNAL_ERROR"},"code":-32000,"message":"Server error","data":"The node reached its limits."},"id":"ow"}"#;
        const DONE: &str = r#"{"jsonrpc":"2.0","result":{"status":{"SuccessValue":""},"transaction":{"hash":"Hash1"}},"id":"ow"}"#;
        let signed = Signed {
            bytes: vec![1],
            hash: "Hash1".into(),
        };
        let submitted = |first: (&'static str, &'static str),
                         second: (&'static str, &'static str)| {
            let net = Network {
                rpc: [
                    local_server(first.0, first.1).0,
                    local_server(second.0, second.1).0,
                ],
                tx_index: "",
            };
            submit(&net, &signed)
        };
        let send = |first, second| submitted(first, second).unwrap_err().to_string();
        let slow = ("408 Request Timeout", TIMEOUT);
        let refusal = ("400 Bad Request", BAD_NONCE);
        let error = send(slow, refusal);
        assert!(
            error.starts_with("réseau NEAR lent") && error.contains("Hash1"),
            "{error}"
        );
        // A 408 without the node's words, or a gateway's 503, then a refusal or nothing usable:
        // maybe sent.
        for first in [
            ("408 Request Timeout", "<html>"),
            ("503 Service Unavailable", ""),
        ] {
            for second in [
                refusal,
                ("408 Request Timeout", ""),
                ("429 Too Many Requests", ""),
            ] {
                let error = send(first, second);
                assert!(error.contains("peut-être partie"), "{error}");
            }
        }
        // An error of the node itself: the next one is asked, and tells if it can.
        for status in ["200 OK", "400 Bad Request"] {
            for second in [refusal, (status, BROKEN)] {
                let error = send((status, BROKEN), second);
                assert!(error.contains("peut-être partie"), "{error}");
            }
            assert_eq!(
                submitted((status, BROKEN), ("200 OK", DONE)).unwrap(),
                "Hash1"
            );
        }
        // What must not change: a refusal alone is a refusal, whatever the busy node before it.
        let error = send(("429 Too Many Requests", ""), refusal);
        assert!(error.starts_with("transaction NEAR refusée"), "{error}");
    }

    /// The index refuses to answer, or says something else: an error, not "no transaction".
    #[test]
    fn a_refused_history_is_not_an_empty_one() {
        use crate::btc_rpc::tests::local_server;
        let read = |status, body| {
            let net = Network {
                rpc: ["", ""],
                tx_index: local_server(status, body).0,
            };
            history(&net, "alice.near", 10)
                .map(|entries| entries.len())
                .map_err(|e| e.to_string())
        };
        // Real answer for an account never used (2026-12-28).
        assert_eq!(read("200 OK", r#"{"account_txs":[],"txs_count":0}"#), Ok(0));
        assert_eq!(
            read("429 Too Many Requests", r#"{"error":"limit"}"#),
            Err("index NEAR : réponse 429 Too Many Requests".into())
        );
        for other in [
            "[]",
            r#"{"error":"limit"}"#,
            // The list, then no details.
            r#"{"account_txs":[{"tx_block_height":1,"transaction_hash":"A"}]}"#,
        ] {
            assert_eq!(
                read("200 OK", other),
                Err("réponse de l'index NEAR illisible".into()),
                "{other}"
            );
        }
    }

    fn key(index: u32) -> SigningKey {
        crate::derivation::derive_near_key(&hex::decode(SEED).unwrap(), index)
    }

    /// Vectors from near-seed-phrase (NEAR wallet derivation) and
    /// @near-js/transactions, independent of this code.
    #[test]
    fn keys_and_transactions_match_the_official_libraries() {
        for (index, expected) in [
            (
                0,
                "5510e2b44cae6eb807e3e0e45d579dda058c274abcba15e5cb84636f5d1ee412",
            ),
            (
                1,
                "3b93b03253b9715213ec314eb50ecc99d25602ccb5b059f91f51d24710d54326",
            ),
            (
                7,
                "689ec7ca9d844e55d75d1fd43c2d3c5582a3b54722f89ffbb4cc3b8d28d46735",
            ),
        ] {
            assert_eq!(implicit_account(&key(index)), expected, "index {index}");
        }
        assert_eq!(
            bs58::encode(key(0).verifying_key().to_bytes()).into_string(),
            "6j4b6zUaty6fD1awqcGCCU9JYGCWYUgdJhQrzfZhqE25"
        );
        let block =
            |h: &str| -> [u8; 32] { bs58::decode(h).into_vec().unwrap().try_into().unwrap() };
        let t1 = Transfer {
            signer: implicit_account(&key(0)),
            public_key: key(0).verifying_key().to_bytes(),
            nonce: 12_345_678_901,
            receiver: implicit_account(&key(1)),
            block_hash: block("CW7viZzmpbwWcwJbDabJ8x9HczC8Czc1hPA8SQcSyyEi"),
            deposit: 1_500_000_000_000_000_000_000_000,
        };
        assert_eq!(hex::encode(t1.borsh()), "4000000035353130653262343463616536656238303765336530653435643537396464613035386332373461626362613135653563623834363336663564316565343132005510e2b44cae6eb807e3e0e45d579dda058c274abcba15e5cb84636f5d1ee412351cdcdf020000004000000033623933623033323533623937313532313365633331346562353065636339396432353630326363623562303539663931663531643234373130643534333236aae63b27cab273f393ddb567b10fc01c52198830e5bae1344dfca0485953966b0100000003000080716433b629a33d010000000000");
        let signed = sign(&t1, &key(0));
        assert_eq!(signed.hash, "49g8fGFVPAaAdRxPDqWkRB5ZRqNQj1cgQVJfFVKhXD6X");
        assert_eq!(hex::encode(&signed.bytes), "4000000035353130653262343463616536656238303765336530653435643537396464613035386332373461626362613135653563623834363336663564316565343132005510e2b44cae6eb807e3e0e45d579dda058c274abcba15e5cb84636f5d1ee412351cdcdf020000004000000033623933623033323533623937313532313365633331346562353065636339396432353630326363623562303539663931663531643234373130643534333236aae63b27cab273f393ddb567b10fc01c52198830e5bae1344dfca0485953966b0100000003000080716433b629a33d01000000000000913f9f2b22571ec49fb93086c5ee141243c8bc1b3efea0c4e27381977dde34f9e738197e8ca2ef1ae9c7676fb06ec18fcd599d3ffb8c539f64f4c9526397ec02");
        let t2 = Transfer {
            signer: implicit_account(&key(0)),
            public_key: key(0).verifying_key().to_bytes(),
            nonce: 7,
            receiver: "alice.near".into(),
            block_hash: block("DjsYX3zyMrmRukvkbKPeoJG7ZkyfV4yUX2R2ERga9gjG"),
            deposit: 1,
        };
        let signed = sign(&t2, &key(0));
        assert_eq!(signed.hash, "GdUiesG9aqedyx8Bexo69VzyQkBbKJjV474uRSHCxPjb");
        assert_eq!(hex::encode(&signed.bytes), "4000000035353130653262343463616536656238303765336530653435643537396464613035386332373461626362613135653563623834363336663564316565343132005510e2b44cae6eb807e3e0e45d579dda058c274abcba15e5cb84636f5d1ee41207000000000000000a000000616c6963652e6e656172bd47c9667dcfe23a95c04c3ef05a47562c17332d85c4a803195e6dce6c06693f01000000030100000000000000000000000000000000d8044f3213e1918edb89f517b3479edf892d7dd871e2ba3202e17d46bb945ea31f75cd28406328eedd43e5357cabf94b582ffdb2434fb41afc60ad40fce4c60a");
    }

    #[test]
    fn account_ids_follow_the_protocol_rules() {
        for ok in [
            "alice.near",
            "a1",
            "relay.tg",
            "my-wallet_2.sub.near",
            "c108f2eee566da96a4f07dcf7faa5821435ee8a76a03f36d2104ba21749d0e9b",
        ] {
            assert_eq!(parse_account(ok).unwrap(), ok);
        }
        for bad in [
            "a",
            "Alice.near",
            "alice..near",
            ".alice",
            "alice.",
            "-alice",
            "alice-",
            "al--ice",
            "al_-ice",
            "alice near",
            "aliçe.near",
            &"a".repeat(65),
        ] {
            assert!(parse_account(bad).is_err(), "{bad}");
        }
        assert!(parse_account("0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045")
            .unwrap_err()
            .to_string()
            .contains("carte Ethereum"));
        assert!(
            is_implicit("c108f2eee566da96a4f07dcf7faa5821435ee8a76a03f36d2104ba21749d0e9b")
                && !is_implicit("alice.near")
        );
    }

    #[test]
    fn amounts_are_formatted() {
        assert_eq!(format_near(1_500_000_000_000_000_000_000_000), "1.50000");
        assert_eq!(format_near_exact(1_820_000_000_000_000_000_000), "0.00182");
        assert_eq!(format_near_exact(2_000_000_000_000_000_000_000_000), "2");
        assert_eq!(format_near_exact(1), "0.000000000000000000000001");
    }

    /// History: a transfer received from a contract is counted, a gas refund ("system")
    /// is ignored, and the signer's fees are deducted.
    #[test]
    fn history_entries_come_from_receipts() {
        let me = "5510e2b44cae6eb807e3e0e45d579dda058c274abcba15e5cb84636f5d1ee412";
        let receipt = |pred: &str, recv: &str, deposit: &str, ok: bool, burnt: &str| json!({ "execution_outcome": { "outcome": { "tokens_burnt": burnt, "status": if ok { json!({ "SuccessValue": "" }) } else { json!({ "Failure": {} }) } } }, "receipt": { "predecessor_id": pred, "receiver_id": recv, "receipt": { "Action": { "actions": [{ "Transfer": { "deposit": deposit } }] } } } });
        let incoming = json!({ "transaction": { "hash": "H1", "signer_id": "solver.near" }, "execution_outcome": { "block_timestamp": 1_791_144_173_672_955_600u64, "outcome": { "tokens_burnt": "100" } }, "receipts": [receipt("intents.near", me, "5000", true, "10"), receipt("system", me, "77", true, "0")] });
        let entry = history_entry(&incoming, me).unwrap();
        assert_eq!(
            (
                entry.net_amount_minor,
                entry.kind == history::TxKind::Received,
                entry.timestamp_unix
            ),
            (Some(5000), true, Some(1_791_144_173))
        );
        let outgoing = json!({ "transaction": { "hash": "H2", "signer_id": me }, "execution_outcome": { "block_timestamp": 1u64, "outcome": { "tokens_burnt": "100" } }, "receipts": [receipt(me, "alice.near", "3000", true, "20"), receipt("system", me, "50", true, "0")] });
        let entry = history_entry(&outgoing, me).unwrap();
        assert_eq!(
            (entry.net_amount_minor, entry.kind == history::TxKind::Sent),
            (Some(-3120), true)
        );
        let failed = json!({ "transaction": { "hash": "H3", "signer_id": me }, "execution_outcome": { "block_timestamp": 1u64, "outcome": { "tokens_burnt": "100" } }, "receipts": [receipt(me, "nobody.near", "3000", false, "20")] });
        let entry = history_entry(&failed, me).unwrap();
        assert!(
            matches!(entry.status, history::TxStatus::Failed)
                && entry.net_amount_minor == Some(-120)
        );
        let unrelated = json!({ "transaction": { "hash": "H4", "signer_id": "x.near" }, "execution_outcome": { "block_timestamp": 1u64, "outcome": { "tokens_burnt": "1" } }, "receipts": [receipt("x.near", "y.near", "9", true, "0")] });
        assert!(history_entry(&unrelated, me).is_none());
    }

    /// Live, on testnet (account created for free by the account creation service): a
    /// transfer that CREATES an implicit account, then a transfer back from that
    /// implicit account, both signed here and executed; a tampered signature is
    /// refused; a named account that does not exist is refused before signing.
    /// `cargo test -- --ignored real_near --nocapture`
    #[test]
    #[ignore]
    fn real_near_testnet_end_to_end() {
        let random_key = || {
            let mut seed = [0u8; 32];
            getrandom::getrandom(&mut seed).unwrap();
            SigningKey::from_bytes(&seed)
        };
        // Funded named account (10 testnet NEAR), with "alice"'s key.
        let alice = random_key();
        let alice_name = format!(
            "ow{}.testnet",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis()
        );
        let created = client()
            .post("https://helper.testnet.near.org/account")
            .json(&json!({ "newAccountId": alice_name, "newAccountPublicKey": format!("ed25519:{}", bs58::encode(alice.verifying_key().to_bytes()).into_string()) }))
            .send()
            .unwrap();
        assert!(
            created.status().is_success(),
            "création du compte de test : {}",
            created.status()
        );
        // Reads at "final" finality: a few seconds behind.
        let wait_for = |account: &str| {
            for _ in 0..15 {
                if account_state(&TESTNET, account).unwrap().is_some() {
                    return;
                }
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            panic!("compte {account} jamais visible");
        };
        wait_for(&alice_name);
        let bob = random_key();
        let bob_account = implicit_account(&bob);
        // "alice"'s account is a named account: sent with its key, signer = its name.
        let send_from_named = |plan: &NearPlan, to: &str| -> Result<String> {
            let public_key = alice.verifying_key().to_bytes();
            let access = rpc_ok(
                &TESTNET,
                "query",
                json!({ "request_type": "view_access_key", "finality": "final", "account_id": alice_name, "public_key": format!("ed25519:{}", bs58::encode(public_key).into_string()) }),
            )?;
            let block_hash: [u8; 32] = bs58::decode(access["block_hash"].as_str().unwrap())
                .into_vec()?
                .try_into()
                .unwrap();
            let tx = Transfer {
                signer: alice_name.clone(),
                public_key,
                nonce: access["nonce"].as_u64().unwrap() + 1,
                receiver: to.to_string(),
                block_hash,
                deposit: plan.amount,
            };
            submit(&TESTNET, &sign(&tx, &alice))
        };
        let tiny = plan(
            &TESTNET,
            &alice_name,
            &bob_account,
            1_000_000_000_000_000_000_000,
        )
        .unwrap_err()
        .to_string();
        assert!(tiny.contains("au moins 0.00182 NEAR"), "{tiny}");
        let first = plan(
            &TESTNET,
            &alice_name,
            &bob_account,
            50_000_000_000_000_000_000_000,
        )
        .unwrap();
        assert!(first.creates, "{first:?}");
        println!(
            "création : {} (frais max {} NEAR)",
            send_from_named(&first, &bob_account).unwrap(),
            format_near_exact(first.fee)
        );
        wait_for(&bob_account);
        assert_eq!(
            balance(&TESTNET, &bob_account).unwrap(),
            50_000_000_000_000_000_000_000
        );
        // Send back from the implicit account (the app's code path).
        let back = plan(
            &TESTNET,
            &bob_account,
            &alice_name,
            10_000_000_000_000_000_000_000,
        )
        .unwrap();
        assert!(!back.creates);
        let sent = send(&TESTNET, &bob, &alice_name, &back).unwrap();
        println!("renvoi : {sent} depuis {bob_account}");
        // After the held surplus is refunded: the EXACT actual fee.
        let expected = 40_000_000_000_000_000_000_000 - back.fee_actual;
        let mut left = 0;
        for _ in 0..20 {
            left = balance(&TESTNET, &bob_account).unwrap();
            if left == expected {
                break;
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        assert_eq!(
            left,
            expected,
            "frais réels {} NEAR attendus, retenue max {} NEAR",
            format_near_exact(back.fee_actual),
            format_near_exact(back.fee)
        );
        // Tampered signature: refused by the node.
        let access = rpc_ok(&TESTNET, "query", json!({ "request_type": "view_access_key", "finality": "final", "account_id": bob_account, "public_key": format!("ed25519:{}", bs58::encode(bob.verifying_key().to_bytes()).into_string()) })).unwrap();
        let tx = Transfer {
            signer: bob_account.clone(),
            public_key: bob.verifying_key().to_bytes(),
            nonce: access["nonce"].as_u64().unwrap() + 1,
            receiver: alice_name.clone(),
            block_hash: bs58::decode(access["block_hash"].as_str().unwrap())
                .into_vec()
                .unwrap()
                .try_into()
                .unwrap(),
            deposit: 1,
        };
        let mut signed = sign(&tx, &bob);
        let last = signed.bytes.len() - 1;
        signed.bytes[last] ^= 1;
        let error = submit(&TESTNET, &signed).unwrap_err().to_string();
        println!("{error}");
        assert!(
            error.contains("InvalidSignature") || error.contains("INVALID_TRANSACTION"),
            "{error}"
        );
        // Named account that does not exist: refused before anything is signed.
        assert!(plan(&TESTNET, &bob_account, "personne-ici-123.testnet", 1)
            .unwrap_err()
            .to_string()
            .contains("n'existe pas"));
        // History (the index follows the network within a few seconds).
        let mut found = Vec::new();
        for _ in 0..10 {
            found = history(&TESTNET, &bob_account, 10).unwrap();
            if found.len() >= 2 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_secs(3));
        }
        assert!(
            found.iter().any(|e| e.kind == history::TxKind::Received
                && e.net_amount_minor == Some(50_000_000_000_000_000_000_000)),
            "historique : {}",
            found.len()
        );
        assert!(found.iter().any(|e| e.id == sent
            && e.net_amount_minor
                .is_some_and(|n| n < -10_000_000_000_000_000_000_000)));
    }

    /// Live, mainnet: each node, on its own, answers the reads the app makes. A dead backup
    /// goes unnoticed as long as the first node answers (`rpc.mainnet.near.org`, seen on
    /// 2026-12-25). `cargo test -- --ignored real_near_mainnet --nocapture`
    #[test]
    #[ignore]
    fn real_near_mainnet_nodes_all_answer() {
        for node in MAINNET.rpc {
            let only = Network {
                rpc: [node; 2],
                tx_index: MAINNET.tx_index,
            };
            let main = costs(&only).unwrap();
            println!(
                "{node} : gaz {} yocto, frais virement {} NEAR, création {} NEAR",
                main.gas_price,
                format_near_exact(main.fee(false).unwrap().0),
                format_near_exact(main.fee(true).unwrap().0)
            );
            assert!(balance(&only, "relay.tg").unwrap() > 0);
            assert!(account_state(&only, "personne-ici-123.near")
                .unwrap()
                .is_none());
            let block = rpc_ok(&only, "block", json!({ "finality": "final" })).unwrap();
            assert!(block["header"]["hash"].is_string());
        }
    }

    /// Live, mainnet and testnet: a used account has its movements, and an account never used
    /// has an empty list, not an error. `cargo test -- --ignored real_near_history --nocapture`
    #[test]
    #[ignore]
    fn real_near_history_of_used_and_unused_accounts() {
        let found = history(&MAINNET, "relay.tg", 5).unwrap();
        println!("{} mouvements", found.len());
        assert!(!found.is_empty());
        let unused = hex::encode([0x5a; 32]);
        assert!(history(&MAINNET, &unused, 5).unwrap().is_empty());
        assert!(history(&TESTNET, &unused, 5).unwrap().is_empty());
    }
}
