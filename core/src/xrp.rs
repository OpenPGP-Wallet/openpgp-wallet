//! XRP Ledger: r... address (BIP44 m/44'/144'/0'/0/p, secp256k1 key), balance,
//! sending XRP, history.
//!
//! Transactions are serialized and signed here (the XRP Ledger's canonical binary
//! format, SHA-512Half digest with the "STX\0" prefix, low-S DER signature),
//! checked against Ripple's official libraries (ripple-binary-codec,
//! ripple-address-codec) in the tests.
//!
//! Network rules applied before the confirmation dialog:
//! - reserve: 1 XRP (+ 0.2 per owned entry) stays locked on the account, never
//!   sendable (read on 2026-10-04, `server_state`);
//! - a recipient that was never activated must receive at least the base reserve,
//!   otherwise the network refuses the payment;
//! - a recipient that REQUIRES a destination tag (exchanges, `lsfRequireDestTag`
//!   flag) receives nothing without a tag;
//! - a "deposit-authorized only" recipient (`lsfDepositAuth`) that has not
//!   authorized the sender would make the payment fail with the fee lost: refused
//!   beforehand;
//! - fee: the network's (`fee`), capped.

use crate::http_limit::Limited;
use crate::{btc_tx, history};
use anyhow::{anyhow, bail, ensure, Context, Result};
use k256::ecdsa::signature::hazmat::PrehashSigner;
use k256::ecdsa::{Signature, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};
use std::sync::OnceLock;

/// XRP network: public nodes (JSON-RPC), in order.
pub struct Network {
    nodes: &'static [&'static str],
}

pub const MAINNET: Network = Network {
    nodes: &[
        "https://xrplcluster.com",
        "https://s1.ripple.com:51234",
        "https://s2.ripple.com:51234",
    ],
};
#[cfg(test)]
const TESTNET: Network = Network {
    nodes: &["https://s.altnet.rippletest.net:51234"],
};
pub const DECIMALS: u8 = 6;
/// Highest fee offered: 0.001 XRP (0.00001 when the network is quiet). Once a ledger is
/// full, getting in at once costs 0.005 XRP or more, for a few seconds at a time; a payment
/// that offers less waits in the network's queue, highest fee first, for the next ledgers
/// (seen on 2026-12-25: 60 queued payments out of 60 validated one or two ledgers later).
const MAX_FEE_DROPS: u64 = 1_000;
/// Validity of a transaction: 20 ledgers (about 1 min) after the last validated
/// one.
const LEDGER_MARGIN: u32 = 20;
/// Node errors that say nothing about the account or the transaction: overloaded, not up to
/// date, or (`connectionError`) a relaying server that reaches none of its nodes. The node
/// that says so took nothing.
const TRANSIENT_ERRORS: [&str; 9] = [
    "tooBusy",
    "slowDown",
    "noNetwork",
    "noCurrent",
    "noClosed",
    "notSynced",
    "amendmentBlocked",
    "unlBlocked",
    "connectionError",
];
/// s1 and s2.ripple.com run Clio, which passes on to a node of its own what it does not
/// answer itself, payments included. With these errors the exchange broke off on the way:
/// the node may have taken the payment.
const RELAY_ERRORS: [&str; 3] = ["requestError", "timeout", "invalidResponse"];
/// The node could not read the payment, or its signature is wrong: refused.
const REFUSED_ERRORS: [&str; 2] = ["invalidTransaction", "invalidParams"];
/// "Destination tag required" account flag.
const LSF_REQUIRE_DEST_TAG: u64 = 0x0002_0000;
/// "Deposit-authorized only" account flag (DepositAuth).
const LSF_DEPOSIT_AUTH: u64 = 0x0100_0000;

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

fn rpc(net: &Network, method: &str, params: Value) -> Result<Value> {
    let mut last = anyhow!("nœud XRP injoignable");
    for &node in net.nodes {
        let attempt = (|| -> Result<Value> {
            let response = client()
                .post(node)
                .json(&json!({ "method": method, "params": [params] }))
                .send()
                .context("nœud XRP injoignable")?;
            let status = response.status();
            ensure!(status.is_success(), "nœud XRP : réponse {status}");
            let value: Value = response
                .json_limited()
                .context("réponse du nœud XRP illisible")?;
            let result = value["result"].clone();
            // Node overloaded, not up to date or cut off from the network: try the next one.
            if let Some(error) = result["error"]
                .as_str()
                .filter(|e| TRANSIENT_ERRORS.contains(e) || RELAY_ERRORS.contains(e))
            {
                bail!("nœud XRP : réponse {error}");
            }
            Ok(result)
        })();
        match attempt {
            Ok(result) => return Ok(result),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Amount in XRP, 6 decimals ("12.500000").
pub fn format_xrp(drops: u64) -> String {
    format!("{}.{:06}", drops / 1_000_000, drops % 1_000_000)
}

// --- Addresses ------------------------------------------------------------------

pub type AccountId = [u8; 20];

/// Account ID of a key: RIPEMD-160(SHA-256(compressed public key)).
pub fn account_id(key: &SigningKey) -> AccountId {
    use ripemd::Ripemd160;
    Ripemd160::digest(Sha256::digest(
        key.verifying_key().to_encoded_point(true).as_bytes(),
    ))
    .into()
}

pub fn encode_address(account: &AccountId) -> String {
    let mut data = vec![0u8];
    data.extend_from_slice(account);
    let check = btc_tx::dsha256(&data);
    data.extend_from_slice(&check[..4]);
    bs58::encode(data)
        .with_alphabet(bs58::Alphabet::RIPPLE)
        .into_string()
}

/// Classic r... address, checksum checked. "X" addresses (with an embedded tag) are
/// refused with instructions.
pub fn parse_address(text: &str) -> Result<AccountId> {
    let text = text.trim();
    ensure!(!text.starts_with('X'), "adresse XRP « X » non prise en charge : demandez l'adresse classique r… et le tag de destination");
    let data = bs58::decode(text)
        .with_alphabet(bs58::Alphabet::RIPPLE)
        .into_vec()
        .map_err(|_| anyhow!("adresse XRP invalide"))?;
    ensure!(data.len() == 25, "adresse XRP invalide");
    let (body, check) = data.split_at(21);
    ensure!(
        btc_tx::dsha256(body)[..4] == *check,
        "adresse XRP invalide (somme de contrôle)"
    );
    ensure!(body[0] == 0, "adresse XRP invalide");
    body[1..]
        .try_into()
        .map_err(|_| anyhow!("adresse XRP invalide"))
}

// --- Canonical serialization (Payment) ------------------------------------------

fn field_id(out: &mut Vec<u8>, type_code: u8, field_code: u8) {
    match (type_code < 16, field_code < 16) {
        (true, true) => out.push((type_code << 4) | field_code),
        (true, false) => out.extend_from_slice(&[type_code << 4, field_code]),
        (false, true) => out.extend_from_slice(&[field_code, type_code]),
        (false, false) => out.extend_from_slice(&[0, type_code, field_code]),
    }
}

fn vl(out: &mut Vec<u8>, bytes: &[u8]) {
    // Lengths used here: always < 193 (one byte).
    out.push(bytes.len() as u8);
    out.extend_from_slice(bytes);
}

fn native_amount(drops: u64) -> [u8; 8] {
    (0x4000_0000_0000_0000u64 | drops).to_be_bytes()
}

/// XRP payment to serialize.
#[derive(Clone, Debug)]
pub struct Payment {
    pub account: AccountId,
    pub destination: AccountId,
    pub amount: u64,
    pub fee: u64,
    pub sequence: u32,
    pub destination_tag: Option<u32>,
    pub last_ledger_sequence: u32,
    pub signing_pub_key: [u8; 33],
}

impl Payment {
    /// Fields sorted by (type, field); signature included if given.
    fn serialize(&self, signature: Option<&[u8]>) -> Vec<u8> {
        let mut out = Vec::new();
        field_id(&mut out, 1, 2); // TransactionType
        out.extend_from_slice(&0u16.to_be_bytes()); // Payment
        field_id(&mut out, 2, 2); // Flags
        out.extend_from_slice(&0u32.to_be_bytes());
        field_id(&mut out, 2, 4); // Sequence
        out.extend_from_slice(&self.sequence.to_be_bytes());
        if let Some(tag) = self.destination_tag {
            field_id(&mut out, 2, 14); // DestinationTag
            out.extend_from_slice(&tag.to_be_bytes());
        }
        field_id(&mut out, 2, 27); // LastLedgerSequence
        out.extend_from_slice(&self.last_ledger_sequence.to_be_bytes());
        field_id(&mut out, 6, 1); // Amount
        out.extend_from_slice(&native_amount(self.amount));
        field_id(&mut out, 6, 8); // Fee
        out.extend_from_slice(&native_amount(self.fee));
        field_id(&mut out, 7, 3); // SigningPubKey
        vl(&mut out, &self.signing_pub_key);
        if let Some(signature) = signature {
            field_id(&mut out, 7, 4); // TxnSignature
            vl(&mut out, signature);
        }
        field_id(&mut out, 8, 1); // Account
        vl(&mut out, &self.account);
        field_id(&mut out, 8, 3); // Destination
        vl(&mut out, &self.destination);
        out
    }

    /// Signed digest: SHA-512Half("STX\0" ‖ transaction without signature).
    fn signing_hash(&self) -> [u8; 32] {
        sha512_half(&[b"STX\0".as_slice(), &self.serialize(None)].concat())
    }
}

fn sha512_half(data: &[u8]) -> [u8; 32] {
    let full = Sha512::digest(data);
    full[..32].try_into().expect("32 octets")
}

pub struct Signed {
    pub blob: Vec<u8>,
    /// Identifier: SHA-512Half("TXN\0" ‖ signed transaction), in upper case.
    pub hash: String,
    /// Account that pays, and the sequence this payment uses.
    account: String,
    sequence: u32,
}

pub fn sign(payment: &Payment, key: &SigningKey) -> Result<Signed> {
    let signature: Signature = key
        .sign_prehash(&payment.signing_hash())
        .map_err(|e| anyhow!("signature XRP impossible ({e})"))?;
    let signature = signature.normalize_s().unwrap_or(signature);
    let der = signature.to_der();
    let blob = payment.serialize(Some(der.as_bytes()));
    let hash = hex::encode_upper(sha512_half(&[b"TXN\0".as_slice(), &blob].concat()));
    Ok(Signed {
        blob,
        hash,
        account: encode_address(&payment.account),
        sequence: payment.sequence,
    })
}

// --- Account and network --------------------------------------------------------

/// State of an account: `None` if it is not activated yet.
struct AccountState {
    balance: u64,
    sequence: u32,
    owner_count: u64,
    flags: u64,
}

fn account_state(net: &Network, address: &str) -> Result<Option<AccountState>> {
    parse_address(address)?;
    let result = rpc(
        net,
        "account_info",
        json!({ "account": address.trim(), "ledger_index": "validated" }),
    )?;
    if result["error"].as_str() == Some("actNotFound") {
        return Ok(None);
    }
    let data = &result["account_data"];
    ensure!(
        result["status"].as_str() == Some("success") && data.is_object(),
        "réponse du nœud XRP illisible"
    );
    Ok(Some(AccountState {
        balance: data["Balance"]
            .as_str()
            .and_then(|b| b.parse().ok())
            .context("solde XRP illisible")?,
        sequence: data["Sequence"]
            .as_u64()
            .and_then(|s| u32::try_from(s).ok())
            .context("séquence XRP illisible")?,
        owner_count: data["OwnerCount"].as_u64().unwrap_or(0),
        flags: data["Flags"].as_u64().unwrap_or(0),
    }))
}

struct LedgerState {
    base_reserve: u64,
    owner_reserve: u64,
    validated_ledger: u32,
}

fn ledger_state(net: &Network) -> Result<LedgerState> {
    let state = rpc(net, "server_state", json!({}))?;
    let ledger = &state["state"]["validated_ledger"];
    Ok(LedgerState {
        base_reserve: ledger["reserve_base"]
            .as_u64()
            .context("réserve XRP illisible")?,
        owner_reserve: ledger["reserve_inc"]
            .as_u64()
            .context("réserve XRP illisible")?,
        validated_ledger: ledger["seq"]
            .as_u64()
            .and_then(|s| u32::try_from(s).ok())
            .context("registre XRP illisible")?,
    })
}

/// Fees of the moment (drops).
#[derive(Clone, Copy, Debug, PartialEq)]
struct Fees {
    /// Offered: the price to get in the open ledger, `MAX_FEE_DROPS` at most.
    offered: u64,
    /// Lowest one the network takes, in its queue.
    queue: u64,
}

fn current_fees(net: &Network) -> Result<Fees> {
    read_fees(&rpc(net, "fee", json!({}))?["drops"])
}

fn read_fees(drops: &Value) -> Result<Fees> {
    let read = |key: &str| {
        drops[key]
            .as_str()
            .and_then(|f| f.parse::<u64>().ok())
            .context("frais XRP illisibles")
    };
    let queue = read("minimum_fee")?.max(10);
    // The queue itself is full, and only takes the dearest payments.
    ensure!(
        queue <= MAX_FEE_DROPS,
        "frais du réseau XRP anormalement élevés ({} XRP) — réessayez plus tard",
        format_xrp(queue)
    );
    Ok(Fees {
        offered: read("open_ledger_fee")?.clamp(queue, MAX_FEE_DROPS),
        queue,
    })
}

/// Whether a transaction of this account is still waiting, in the open ledger or in the
/// queue. The next one would take the same sequence: refused in the first case; in the
/// second, it would even replace the one that waits, already announced as sent, if it
/// paid 25% more. `current`: `account_info` on the open ledger, with the queue;
/// `validated`: sequence in the last validated ledger. A field missing from the answer
/// does not block payments.
fn is_waiting(current: &Value, validated: u32) -> bool {
    current["queue_data"]["txn_count"]
        .as_u64()
        .is_some_and(|n| n > 0)
        || current["account_data"]["Sequence"]
            .as_u64()
            .is_some_and(|next| next > u64::from(validated))
}

/// Total balance (drops), reserve included; 0 for an account that is not activated.
pub fn balance(net: &Network, address: &str) -> Result<u64> {
    Ok(account_state(net, address)?.map_or(0, |a| a.balance))
}

/// Activity of a recipient address: (holds XRP, has been used before).
pub fn address_activity(net: &Network, address: &str) -> Result<(bool, bool)> {
    Ok(match account_state(net, address)? {
        Some(a) => (a.balance > 0, true),
        None => (false, false),
    })
}

/// Send prepared for the confirmation dialog.
#[derive(Clone, Copy, Debug)]
pub struct XrpPlan {
    pub amount: u64,
    pub fee: u64,
    /// Lowest fee the network takes at the moment, in its queue.
    pub queue_fee: u64,
    /// XRP locked by the reserve on the source account.
    pub reserve: u64,
    /// Recipient never activated (the payment activates it).
    pub activates: bool,
}

/// Network checks (reserve, activation, required tag) and fee.
pub fn plan_xrp(
    net: &Network,
    from: &str,
    to: &str,
    amount: u64,
    destination_tag: Option<u32>,
) -> Result<XrpPlan> {
    ensure!(amount > 0, "montant nul");
    ensure!(
        parse_address(from)? != parse_address(to)?,
        "envoi vers votre propre adresse XRP"
    );
    let ledger = ledger_state(net)?;
    let sender = account_state(net, from)?
        .context("compte XRP pas encore activé : il doit d'abord recevoir au moins 1 XRP")?;
    let current = rpc(
        net,
        "account_info",
        json!({ "account": from.trim(), "ledger_index": "current", "queue": true }),
    )?;
    ensure!(
        !is_waiting(&current, sender.sequence),
        "un paiement XRP de ce compte attend encore d'être validé par le réseau : réessayez dans quelques secondes"
    );
    let reserve = ledger.base_reserve + ledger.owner_reserve * sender.owner_count;
    let Fees {
        offered: fee,
        queue: queue_fee,
    } = current_fees(net)?;
    let spendable = sender.balance.saturating_sub(reserve);
    ensure!(
        amount.checked_add(fee).is_some_and(|need| need <= spendable),
        "XRP insuffisants : {} XRP envoyables ({} XRP restent bloqués par la réserve du réseau), {} XRP + {} XRP de frais demandés",
        format_xrp(spendable.saturating_sub(fee)),
        format_xrp(reserve),
        format_xrp(amount),
        format_xrp(fee)
    );
    let destination = account_state(net, to)?;
    if destination.is_none() {
        ensure!(
            amount >= ledger.base_reserve,
            "ce destinataire n'est pas encore activé : envoyez-lui au moins {} XRP (réserve du réseau)",
            format_xrp(ledger.base_reserve)
        );
    }
    if let Some(d) = &destination {
        ensure!(
            destination_tag.is_some() || d.flags & LSF_REQUIRE_DEST_TAG == 0,
            "ce destinataire exige un tag de destination (plateforme d'échange) : renseignez-le"
        );
        if d.flags & LSF_DEPOSIT_AUTH != 0 {
            let result = rpc(
                net,
                "deposit_authorized",
                json!({ "source_account": from.trim(), "destination_account": to.trim(), "ledger_index": "validated" }),
            )?;
            ensure!(
                result["deposit_authorized"].as_bool() == Some(true),
                "ce destinataire n'accepte que les paiements qu'il a autorisés, et pas le vôtre"
            );
        }
    }
    Ok(XrpPlan {
        amount,
        fee,
        queue_fee,
        reserve,
        activates: destination.is_none(),
    })
}

/// Largest amount that can be sent: balance minus reserve and highest fee (the current one
/// swings within seconds, and this amount has to stay payable until it is signed).
pub fn max_xrp(net: &Network, from: &str) -> Result<u64> {
    let ledger = ledger_state(net)?;
    let sender = account_state(net, from)?
        .context("compte XRP pas encore activé : il doit d'abord recevoir au moins 1 XRP")?;
    let reserve = ledger.base_reserve + ledger.owner_reserve * sender.owner_count;
    sender
        .balance
        .saturating_sub(reserve)
        .checked_sub(MAX_FEE_DROPS)
        .filter(|m| *m > 0)
        .context("XRP insuffisants : tout le solde est bloqué par la réserve du réseau")
}

/// Builds, signs and broadcasts a payment; returns its ID.
pub fn send_xrp(
    net: &Network,
    key: &SigningKey,
    to: &AccountId,
    amount: u64,
    fee: u64,
    destination_tag: Option<u32>,
) -> Result<String> {
    ensure!(
        fee <= MAX_FEE_DROPS,
        "frais du réseau XRP anormalement élevés — envoi refusé"
    );
    let account = account_id(key);
    let state =
        account_state(net, &encode_address(&account))?.context("compte XRP pas encore activé")?;
    let ledger = ledger_state(net)?;
    let payment = Payment {
        account,
        destination: *to,
        amount,
        fee,
        sequence: state.sequence,
        destination_tag,
        last_ledger_sequence: ledger.validated_ledger + LEDGER_MARGIN,
        signing_pub_key: key
            .verifying_key()
            .to_encoded_point(true)
            .as_bytes()
            .try_into()
            .map_err(|_| anyhow!("clé XRP invalide"))?,
    };
    let signed = sign(&payment, key)?;
    submit(net, &signed)
}

/// Broadcasts (moving to the next node if one does not answer). Without a clear
/// answer from any of them, it is "maybe sent" (see `wallet_flow::maybe_sent`);
/// already received (`tefALREADY`, or a sequence that THIS transaction used in a validated
/// ledger): the same transaction, already sent. Never "refused": sending again would take
/// the next sequence and pay twice.
pub fn submit(net: &Network, signed: &Signed) -> Result<String> {
    let body =
        json!({ "method": "submit", "params": [{ "tx_blob": hex::encode_upper(&signed.blob) }] });
    let mut uncertain = false;
    let mut last = anyhow!("nœud XRP injoignable");
    for &node in net.nodes {
        let answer = match client().post(node).json(&body).send() {
            Ok(response) if response.status().is_success() => {
                match response.json_limited::<Value>() {
                    Ok(value) => value,
                    Err(_) => {
                        uncertain = true;
                        continue;
                    }
                }
            }
            Ok(response) => {
                uncertain |= crate::wallet_flow::server_error_may_have_sent(response.status());
                last = anyhow!("nœud XRP : réponse {}", response.status());
                continue;
            }
            Err(e) => {
                uncertain |= !crate::wallet_flow::nothing_sent(&e);
                last = anyhow::Error::new(e).context("nœud XRP injoignable");
                continue;
            }
        };
        let result = &answer["result"];
        let error = result["error"].as_str().unwrap_or("");
        // Node overloaded, not up to date or cut off from the network: try the next one.
        // From a node behind a relaying server (`forwarded`), it may be the second answer:
        // the server also moves on to its next node when one breaks off, and does not say so.
        if TRANSIENT_ERRORS.contains(&error) {
            uncertain |= answer["forwarded"].as_bool() == Some(true);
            last = anyhow!("nœud XRP : réponse {error}");
            continue;
        }
        // Neither a result nor a refusal: a relay that broke off, a node that failed on the
        // way. The payment may have been taken; the next node may know.
        if !result["engine_result"].is_string() && !REFUSED_ERRORS.contains(&error) {
            uncertain = true;
            continue;
        }
        return submit_outcome(result, &signed.hash, uncertain, || {
            sequence_used_by_it(net, signed)
        });
    }
    Err(if uncertain {
        crate::wallet_flow::maybe_sent(&signed.hash)
    } else {
        last
    })
}

/// Whether the payment itself used its sequence, from the validated transactions of its
/// account: `Some(false)` when another one did, `None` as long as none of them uses it, or
/// when this one did and failed (the history then lists it as failed).
/// (`tx` does not tell: a node also finds there a payment it has just refused.)
fn sequence_used_by_it(net: &Network, signed: &Signed) -> Option<bool> {
    let result = rpc(
        net,
        "account_tx",
        json!({ "account": signed.account, "limit": 50, "ledger_index_min": -1, "ledger_index_max": -1 }),
    )
    .ok()?;
    let user = result["transactions"].as_array()?.iter().find(|item| {
        let tx = &item["tx"];
        item["validated"].as_bool() == Some(true)
            && tx["Account"].as_str() == Some(signed.account.as_str())
            && tx["Sequence"].as_u64() == Some(u64::from(signed.sequence))
    })?;
    let itself = user["tx"]["hash"]
        .as_str()?
        .eq_ignore_ascii_case(&signed.hash);
    (!itself || succeeded(user)).then_some(itself)
}

/// A transaction of a validated ledger did what it was made for, and not only pay its fee.
fn succeeded(item: &Value) -> bool {
    item["meta"]["TransactionResult"].as_str() == Some("tesSUCCESS")
}

/// `uncertain`: a node asked before this one may have relayed the payment without
/// answering clearly. `used_by_it`: see `sequence_used_by_it`.
fn submit_outcome(
    result: &Value,
    hash: &str,
    uncertain: bool,
    used_by_it: impl FnOnce() -> Option<bool>,
) -> Result<String> {
    let engine = result["engine_result"].as_str().unwrap_or("");
    // The sequence is taken, and the node does not say by what: another transaction, or this
    // very payment, when another node has already passed it on (a relaying server hands it to
    // its next node when the first one breaks off).
    let used_by_it = (engine == "tefPAST_SEQ").then(used_by_it).flatten();
    // Accepted (or queued) by the network, or already received.
    if engine == "tesSUCCESS"
        || engine == "terQUEUED"
        || engine == "tefALREADY"
        || used_by_it == Some(true)
    {
        return Ok(hash.to_string());
    }
    let message = [
        "engine_result_message",
        "error_exception",
        "error_message",
        "error",
    ]
    .iter()
    .find_map(|k| result[*k].as_str())
    .unwrap_or("");
    let detail = crate::wallet_flow::reason(&[engine, message]);
    // tec...: the payment fails in the ledger this node is building (the checks before the
    // dialog prevent it). The node passes it on, and only a validated ledger is final.
    if engine.starts_with("tec") {
        bail!("le paiement XRP échoue pour l'instant ({detail}), mais il peut encore passer — vérifiez l'historique avant de renvoyer (identifiant {hash})");
    }
    // "Maybe sent", never "refused", as long as the payment may still go through: sending
    // again would pay twice (33rd and 36th review rounds).
    let may_go_through = match engine {
        // No later ledger can take it once another transaction has used its sequence.
        "tefPAST_SEQ" => used_by_it.is_none(),
        // Its last ledger has gone by. The node says `accepted: true` all the same.
        "tefMAX_LEDGER" => uncertain,
        // A node keeps a ter..., tel... or tef... payment it received directly and tries it
        // again in the next ledgers (before `LastLedgerSequence`). `accepted` says so:
        // "applied, queued, broadcast, or kept for later"; false means that the payment
        // cannot succeed. Without that field, the codes that are kept: ter... and tel....
        _ => {
            uncertain
                || result["accepted"]
                    .as_bool()
                    .unwrap_or_else(|| engine.starts_with("ter") || engine.starts_with("tel"))
        }
    };
    if may_go_through {
        return Err(crate::wallet_flow::maybe_sent(hash));
    }
    bail!("transaction XRP refusée : {detail}")
}

// --- History --------------------------------------------------------------------

/// XRP payments of the address, newest first.
pub fn history(net: &Network, address: &str, limit: usize) -> Result<Vec<history::TxEntry>> {
    parse_address(address)?;
    let result = rpc(
        net,
        "account_tx",
        json!({ "account": address.trim(), "limit": limit.clamp(1, 50), "ledger_index_min": -1, "ledger_index_max": -1 }),
    )?;
    // Any other error is one, never an empty list: after an uncertain payment, the user looks
    // for it there.
    match result["error"].as_str() {
        Some("actNotFound") => return Ok(Vec::new()),
        Some(error) => bail!("nœud XRP : réponse {error}"),
        None => {}
    }
    let mut entries = Vec::new();
    for item in result["transactions"]
        .as_array()
        .context("réponse du nœud XRP illisible")?
    {
        let tx = &item["tx"];
        if tx["TransactionType"].as_str() != Some("Payment") {
            continue;
        }
        let Some(hash) = tx["hash"]
            .as_str()
            .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        else {
            continue;
        };
        let fee = tx["Fee"]
            .as_str()
            .and_then(|f| f.parse::<i128>().ok())
            .unwrap_or(0);
        let outgoing = tx["Account"].as_str() == Some(address.trim());
        // A third party's payment that only passes through the account: ignored.
        if !outgoing && tx["Destination"].as_str() != Some(address.trim()) {
            continue;
        }
        let success = succeeded(item);
        // Amount actually delivered, in XRP only (tokens ignored). A payment that failed has
        // none, and its sender paid the fee.
        let delivered = match item["meta"]["delivered_amount"].as_str() {
            Some(amount) => amount.parse::<i128>().ok(),
            None => (outgoing && !success && tx["Amount"].is_string()).then_some(0),
        };
        let Some(delivered) = delivered else {
            continue;
        };
        let net = if outgoing {
            -(delivered + fee)
        } else {
            delivered
        };
        // Ledger date: seconds since January 1, 2000 (UTC).
        let timestamp_unix = tx["date"].as_i64().map(|d| d + 946_684_800);
        entries.push(history::TxEntry {
            id: hash.to_string(),
            timestamp_unix,
            status: if success {
                history::TxStatus::Confirmed
            } else {
                history::TxStatus::Failed
            },
            net_amount_minor: Some(net),
            fee_minor: 0,
            kind: if outgoing {
                history::TxKind::Sent
            } else {
                history::TxKind::Received
            },
        });
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Already received (`tefALREADY`, or a sequence taken by THIS transaction): the
    /// same one, already sent; a sequence taken by another one: refused.
    #[test]
    fn an_already_received_payment_counts_as_sent() {
        let outcome = |engine: &str, used_by_it: Option<bool>| {
            submit_outcome(&json!({ "engine_result": engine }), "AB", false, || {
                used_by_it
            })
        };
        assert!(outcome("tesSUCCESS", None).is_ok());
        assert!(outcome("tefALREADY", None).is_ok());
        assert!(outcome("tefPAST_SEQ", Some(true)).is_ok());
        assert!(outcome("tefPAST_SEQ", Some(false))
            .unwrap_err()
            .to_string()
            .starts_with("transaction XRP refusée"));
        // Not applied yet (ter...): maybe sent.
        for engine in ["terPRE_SEQ", "terRETRY", "terINSUF_FEE_B", "terNO_ACCOUNT"] {
            assert!(
                outcome(engine, None)
                    .unwrap_err()
                    .to_string()
                    .contains("peut-être partie"),
                "{engine}"
            );
        }
    }

    /// The node keeps a payment it could not apply yet and tries it again in the next
    /// ledgers: telling the user "refused" would make them pay twice. `accepted` decides
    /// when it is there; a node that went silent before makes any refusal uncertain.
    #[test]
    fn a_payment_the_node_keeps_is_never_reported_as_refused() {
        let outcome = |result: Value, uncertain: bool| {
            submit_outcome(&result, "AB", uncertain, || None)
                .unwrap_err()
                .to_string()
        };
        for engine in [
            "telINSUF_FEE_P",
            "telCAN_NOT_QUEUE_FULL",
            "tefWRONG_PRIOR",
            "terNO_ACCOUNT",
        ] {
            let kept = outcome(json!({ "engine_result": engine, "accepted": true }), false);
            assert!(
                kept.contains("peut-être partie") && kept.contains("AB"),
                "{engine}: {kept}"
            );
            let dropped = outcome(json!({ "engine_result": engine, "accepted": false }), false);
            assert!(
                dropped.starts_with("transaction XRP refusée"),
                "{engine}: {dropped}"
            );
        }
        // Without the field: tel... is kept, tem... and tef... are not.
        assert!(
            outcome(json!({ "engine_result": "telCAN_NOT_QUEUE_FEE" }), false)
                .contains("peut-être partie")
        );
        for engine in ["temBAD_FEE", "tefWRONG_PRIOR"] {
            assert!(outcome(json!({ "engine_result": engine }), false)
                .starts_with("transaction XRP refusée"));
            assert!(outcome(json!({ "engine_result": engine }), true).contains("peut-être partie"));
        }
        // No later ledger can take it: refused, although the node says `accepted`, unless a
        // node that went silent before had taken the payment.
        let expired = json!({ "engine_result": "tefMAX_LEDGER", "accepted": true });
        assert!(outcome(expired.clone(), false).starts_with("transaction XRP refusée"));
        assert!(outcome(expired, true).contains("peut-être partie"));
        // A call the node could not read: refused. Nothing said at all: refused too.
        assert!(outcome(json!({ "error": "invalidTransaction" }), false)
            .starts_with("transaction XRP refusée"));
        assert_eq!(
            outcome(json!({ "accepted": false }), false),
            "transaction XRP refusée : erreur inconnue"
        );
    }

    /// `tec...` is the result in the ledger the node is still building: it passes the payment
    /// on, and only a validated ledger is final. Never "refused", whatever `accepted` says.
    #[test]
    fn a_payment_that_fails_for_now_is_not_refused() {
        for (accepted, uncertain) in [
            (json!(true), false),
            (json!(false), false),
            (Value::Null, false),
            (json!(true), true),
        ] {
            let error = submit_outcome(
                &json!({
                    "engine_result": "tecUNFUNDED_PAYMENT", "accepted": accepted,
                    "engine_result_message": "Insufficient XRP balance to send."
                }),
                "AB",
                uncertain,
                || None,
            )
            .unwrap_err()
            .to_string();
            assert_eq!(
                error,
                "le paiement XRP échoue pour l'instant (tecUNFUNDED_PAYMENT Insufficient XRP \
                 balance to send.), mais il peut encore passer — vérifiez l'historique avant de \
                 renvoyer (identifiant AB)"
            );
        }
    }

    /// Only an account never activated has an empty history; the other errors are shown.
    #[test]
    fn a_refused_history_is_not_an_empty_one() {
        use crate::btc_rpc::tests::local_server;
        let read = |body| {
            let nodes: &'static [&'static str] =
                Box::leak(Box::new([local_server("200 OK", body).0]));
            history(&Network { nodes }, "rHsMGQEkVNJmpGWs8XUBoTBiAAbwxZN5v3", 10)
                .map(|entries| entries.len())
                .map_err(|e| e.to_string())
        };
        assert_eq!(read(r#"{"result":{"error":"actNotFound"}}"#), Ok(0));
        assert_eq!(read(r#"{"result":{"transactions":[]}}"#), Ok(0));
        // Real answer to a range that the node does not have (2026-12-28).
        assert_eq!(
            read(r#"{"result":{"error":"lgrIdxsInvalid","error_code":57,"status":"error"}}"#),
            Err("nœud XRP : réponse lgrIdxsInvalid".into())
        );
        assert_eq!(
            read(r#"{"result":{"status":"success"}}"#),
            Err("réponse du nœud XRP illisible".into())
        );
    }

    /// Nodes give no delivered amount for a payment that failed: its sender paid the fee, and
    /// the history says so (the message of a payment that fails for now sends the user there).
    #[test]
    fn a_failed_payment_is_listed_with_its_fee() {
        use crate::btc_rpc::tests::local_server;
        const ME: &str = "rHsMGQEkVNJmpGWs8XUBoTBiAAbwxZN5v3";
        const OTHER: &str = "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe";
        let payment = |id: char, from: &str, to: &str, amount: Value, meta: Value| {
            json!({ "validated": true, "meta": meta, "tx": {
                "TransactionType": "Payment", "Account": from, "Destination": to,
                "Amount": amount, "Fee": "12", "date": 0, "hash": id.to_string().repeat(64),
            }})
        };
        let paid = json!({ "TransactionResult": "tesSUCCESS", "delivered_amount": "5000000" });
        let failed = json!({ "TransactionResult": "tecUNFUNDED_PAYMENT" });
        let token = json!({ "currency": "USD", "issuer": OTHER, "value": "1" });
        let body = json!({ "result": { "status": "success", "transactions": [
            payment('A', ME, OTHER, json!("5000000"), paid.clone()),
            payment('B', ME, OTHER, json!("5000000"), failed.clone()),
            payment('C', OTHER, ME, json!("5000000"), paid),
            // Not listed: someone else's failure, and tokens, delivered or not.
            payment('D', OTHER, ME, json!("5000000"), failed.clone()),
            payment('E', ME, OTHER, token.clone(), failed),
            payment('F', ME, OTHER, token.clone(), json!({
                "TransactionResult": "tesSUCCESS", "delivered_amount": token
            })),
            // A success whose amount the node does not know (payments before 2014), or does
            // not say.
            payment('1', ME, OTHER, json!("5000000"), json!({
                "TransactionResult": "tesSUCCESS", "delivered_amount": "unavailable"
            })),
            payment('2', ME, OTHER, json!("5000000"), json!({ "TransactionResult": "tesSUCCESS" })),
        ]}});
        let nodes: &'static [&'static str] = Box::leak(Box::new([local_server(
            "200 OK",
            Box::leak(body.to_string().into_boxed_str()),
        )
        .0]));
        let listed: Vec<_> = history(&Network { nodes }, ME, 10)
            .unwrap()
            .into_iter()
            .map(|e| {
                let failed = matches!(e.status, history::TxStatus::Failed);
                (e.id[..1].to_string(), e.kind, failed, e.net_amount_minor)
            })
            .collect();
        let entry = |id: &str, kind, failed, net| (id.to_string(), kind, failed, Some(net));
        assert_eq!(
            listed,
            [
                entry("A", history::TxKind::Sent, false, -5_000_012),
                entry("B", history::TxKind::Sent, true, -12),
                entry("C", history::TxKind::Received, false, 5_000_000),
            ]
        );
    }

    /// Payment "AB", which uses the sequence 7 of its account.
    fn signed_ab() -> Signed {
        Signed {
            blob: vec![1],
            hash: "AB".into(),
            account: "rUs".into(),
            sequence: 7,
        }
    }

    /// The same sequence, taken by this payment or by another one: the node's answer is the
    /// same (seen on Testnet on 2026-12-27: `tesSUCCESS` for a payment, `tefPAST_SEQ` for the
    /// same one handed over again at once). Only a validated ledger tells which, and until
    /// then the payment is not called refused.
    #[test]
    fn a_taken_sequence_is_a_refusal_only_when_another_payment_took_it() {
        use crate::btc_rpc::tests::local_server;
        let send = |first: &'static str, transactions: &str| {
            // The same body serves both calls, `submit` and `account_tx`.
            let body = format!(
                r#"{{"result":{{"engine_result":"tefPAST_SEQ","accepted":true,"kept":true,
                    "status":"success","transactions":{transactions}}}}}"#
            );
            let nodes: &'static [&'static str] = Box::leak(Box::new([
                local_server(first, "").0,
                local_server("200 OK", Box::leak(body.into_boxed_str())).0,
            ]));
            submit(&Network { nodes }, &signed_ab()).map_err(|e| e.to_string())
        };
        let used_with = |account: &str, sequence: u32, hash: &str, validated: bool, code: &str| {
            format!(
                r#"[{{"validated":true,"meta":{{"TransactionResult":"tesSUCCESS"}},
                     "tx":{{"Account":"rUs","Sequence":6,"hash":"01"}}}},
                    {{"validated":{validated},"meta":{{"TransactionResult":"{code}"}},
                     "tx":{{"Account":"{account}","Sequence":{sequence},"hash":"{hash}"}}}}]"#
            )
        };
        let used = |account: &str, sequence: u32, hash: &str, validated: bool| {
            used_with(account, sequence, hash, validated, "tesSUCCESS")
        };
        // The first node could not be asked, or took the payment without a word.
        for first in ["503 Service Unavailable", "502 Bad Gateway"] {
            assert_eq!(send(first, &used("rUs", 7, "ab", true)).unwrap(), "AB");
            // Another payment took it, even one that failed.
            for code in ["tesSUCCESS", "tecUNFUNDED_PAYMENT"] {
                let refused = send(first, &used_with("rUs", 7, "CD", true, code)).unwrap_err();
                assert!(refused.starts_with("transaction XRP refusée"), "{refused}");
            }
            for unknown in [
                // This one took it and failed: not "sent". The history says so.
                used_with("rUs", 7, "ab", true, "tecUNFUNDED_PAYMENT"),
                "[]".to_string(),
                "null".to_string(),
                used("rUs", 8, "CD", true),
                used("rThem", 7, "CD", true),
                used("rUs", 7, "CD", false),
                used("rUs", 7, "ab", false),
            ] {
                let error = send(first, &unknown).unwrap_err();
                assert!(
                    error.contains("peut-être partie") && error.contains("AB"),
                    "{first}, {unknown}: {error}"
                );
            }
        }
    }

    /// A node that breaks off after receiving the payment makes the refusal of the next one
    /// uncertain. The refusal of the only node that answered stays a refusal.
    #[test]
    fn a_refusal_after_a_silent_node_is_uncertain() {
        use crate::btc_rpc::tests::local_server;
        let signed = signed_ab();
        const REFUSED: &str =
            r#"{"result":{"engine_result":"temBAD_AMOUNT","accepted":false,"status":"success"}}"#;
        let send = |status: &'static str, first: &'static str| {
            let nodes: &'static [&'static str] = Box::leak(Box::new([
                local_server(status, first).0,
                local_server("200 OK", REFUSED).0,
            ]));
            submit(&Network { nodes }, &signed).unwrap_err().to_string()
        };
        for unclear in ["502 Bad Gateway", "408 Request Timeout"] {
            let error = send(unclear, "");
            assert!(error.contains("peut-être partie"), "{unclear}: {error}");
        }
        for busy in ["503 Service Unavailable", "429 Too Many Requests"] {
            let error = send(busy, "");
            assert!(
                error.starts_with("transaction XRP refusée"),
                "{busy}: {error}"
            );
        }
        // Clio, whose own node broke off after the payment went to it; a node behind Clio, not
        // always the first one it asked; a node that failed on the way; an answer that says
        // nothing.
        for unclear in [
            r#"{"result":{"error":"tooBusy","status":"error"},"forwarded":true}"#,
            r#"{"result":{"error":"notSynced","status":"error"},"forwarded":true}"#,
            r#"{"result":{"error":"timeout","error_message":"Request to xrpld timed out."}}"#,
            r#"{"result":{"error":"requestError","status":"error"}}"#,
            r#"{"result":{"error":"invalidResponse","status":"error"}}"#,
            r#"{"result":{"error":"internalSubmit","error_exception":"x"}}"#,
            r#"{"result":{"tx_json":{},"status":"success"}}"#,
            r#"{"error":"x"}"#,
        ] {
            let error = send("200 OK", unclear);
            assert!(error.contains("peut-être partie"), "{unclear}: {error}");
        }
        // Nothing was taken: the second node's refusal stays a refusal.
        for nothing in [
            r#"{"result":{"error":"connectionError","status":"error"}}"#,
            r#"{"result":{"error":"tooBusy","status":"error"}}"#,
            r#"{"result":{"error":"notSynced","status":"error"}}"#,
        ] {
            let error = send("200 OK", nothing);
            assert!(
                error.starts_with("transaction XRP refusée"),
                "{nothing}: {error}"
            );
        }
        // A payment the first node cannot read is refused at once.
        let error = send(
            "200 OK",
            r#"{"result":{"error":"invalidTransaction","error_exception":"fails local checks"}}"#,
        );
        assert_eq!(error, "transaction XRP refusée : fails local checks");
    }

    /// The only node there is: the payment may have gone out, or certainly has not.
    #[test]
    fn the_only_node_breaks_off() {
        use crate::btc_rpc::tests::local_server;
        let send = |body: &'static str| {
            let nodes: &'static [&'static str] =
                Box::leak(Box::new([local_server("200 OK", body).0]));
            submit(&Network { nodes }, &signed_ab())
        };
        let error = send(r#"{"result":{"error":"timeout","status":"error"}}"#)
            .unwrap_err()
            .to_string();
        assert!(error.contains("peut-être partie"), "{error}");
        let error = send(r#"{"result":{"error":"connectionError","status":"error"}}"#)
            .unwrap_err()
            .to_string();
        assert_eq!(error, "nœud XRP : réponse connectionError");
    }

    /// Reads go to the next node when the relaying server lost its own.
    #[test]
    fn a_read_goes_past_a_relay_that_breaks_off() {
        use crate::btc_rpc::tests::local_server;
        for broken in [
            r#"{"result":{"error":"timeout","status":"error"}}"#,
            r#"{"result":{"error":"connectionError","status":"error"}}"#,
        ] {
            let nodes: &'static [&'static str] = Box::leak(Box::new([
                local_server("200 OK", broken).0,
                local_server("200 OK", r#"{"result":{"status":"success"}}"#).0,
            ]));
            let answer = rpc(&Network { nodes }, "fee", json!({})).unwrap();
            assert_eq!(answer["status"].as_str(), Some("success"), "{broken}");
        }
    }

    /// Real answers of 2026-12-25 (a quiet moment, then two full ledgers): the payment is
    /// never refused for the price of getting in at once, only when the queue is too dear.
    #[test]
    fn a_full_ledger_does_not_block_payments() {
        let fees = |open: &str, minimum: &str| {
            read_fees(&json!({
                "base_fee": "10", "median_fee": "5000",
                "minimum_fee": minimum, "open_ledger_fee": open
            }))
        };
        let expected = |offered, queue| Fees { offered, queue };
        assert_eq!(fees("10", "10").unwrap(), expected(10, 10));
        assert_eq!(fees("5054", "10").unwrap(), expected(1_000, 10));
        assert_eq!(fees("53530", "10").unwrap(), expected(1_000, 10));
        // Queue full: its price is the least to offer, up to the cap.
        assert_eq!(fees("60000", "640").unwrap(), expected(1_000, 640));
        assert_eq!(fees("10", "640").unwrap(), expected(640, 640));
        assert!(fees("60000", "1001")
            .unwrap_err()
            .to_string()
            .contains("anormalement élevés (0.001001 XRP)"));
        assert!(fees("", "10").is_err());
        assert!(read_fees(&Value::Null).is_err());
    }

    /// Real answers of 2026-12-25: a quiet account, one with a payment in the queue (its
    /// sequence is still the validated one), one with others in the open ledger as well.
    #[test]
    fn a_second_payment_waits_for_the_first_one() {
        let current = |sequence: u32, queued: Option<u32>| {
            json!({
                "account_data": { "Sequence": sequence },
                "queue_data": match queued {
                    Some(at) => json!({
                        "auth_change_queued": false, "highest_sequence": at,
                        "lowest_sequence": at, "sequence_count": 1, "txn_count": 1
                    }),
                    None => json!({ "txn_count": 0 }),
                }
            })
        };
        assert!(!is_waiting(&current(95_999_520, None), 95_999_520));
        assert!(is_waiting(
            &current(108_802_648, Some(108_802_648)),
            108_802_648
        ));
        assert!(is_waiting(
            &current(108_988_527, Some(108_988_527)),
            108_988_525
        ));
        assert!(is_waiting(&current(8, None), 7));
        // A node one ledger behind, or one that does not know the queue.
        assert!(!is_waiting(&current(7, None), 8));
        let bare = json!({ "account_data": { "Sequence": 7 } });
        assert!(!is_waiting(&bare, 7));
        assert!(!is_waiting(&json!({ "error": "invalidParams" }), 7));
    }

    const SEED: &str = "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4";

    /// Vectors computed with bip32 + ripple-address-codec / ripple-binary-codec
    /// (Ripple's official libraries), independent of this code.
    #[test]
    fn addresses_and_serialization_match_the_official_libraries() {
        let seed = hex::decode(SEED).unwrap();
        for (index, expected) in [
            (0, "rHsMGQEkVNJmpGWs8XUBoTBiAAbwxZN5v3"),
            (1, "r3AgF9mMBFtaLhKcg96weMhbbEFLZ3mx17"),
            (7, "rny6pTkxmEcJhTJoUKVK3Xri1QGjjuAXFu"),
        ] {
            let (key, account) = crate::derivation::derive_xrp_key(&seed, index).unwrap();
            assert_eq!(account, account_id(&key));
            assert_eq!(encode_address(&account), expected, "index {index}");
            assert_eq!(parse_address(expected).unwrap(), account);
        }
        assert!(
            parse_address("rHsMGQEkVNJmpGWs8XUBoTBiAAbwxZN5v4").is_err(),
            "somme de contrôle"
        );
        assert!(
            parse_address("XVLhHMPHU98es4dbozjVtdWzVrDjtV5fdx1mHp98tDMoQXb")
                .unwrap_err()
                .to_string()
                .contains("« X »")
        );
        let (key, account) = crate::derivation::derive_xrp_key(&seed, 0).unwrap();
        let payment = Payment {
            account,
            destination: parse_address("rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe").unwrap(),
            amount: 1_500_000,
            fee: 12,
            sequence: 7,
            destination_tag: Some(12345),
            last_ledger_sequence: 107_433_100,
            signing_pub_key: key
                .verifying_key()
                .to_encoded_point(true)
                .as_bytes()
                .try_into()
                .unwrap(),
        };
        assert_eq!(
            hex::encode_upper([b"STX\0".as_slice(), &payment.serialize(None)].concat()),
            "53545800120000220000000024000000072E00003039201B06674C8C61400000000016E36068400000000000000C7321031D68BC1A142E6766B2BDFB006CCFE135EF2E0E2E94ABB5CF5C9AB6104776FBAE8114AFF3C2E33458B30714CA16FFEE19952DD35C17C88314F667B0CA50CC7709A220B0561B85E53A48461FA8"
        );
        assert_eq!(
            hex::encode(payment.signing_hash()),
            "4d82007370e98e47d4b1fd2a60d740d6b1b62287cd2b0cdb6b79885bde48c0da"
        );
        let dummy = hex::decode("3045022100AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899022011223344556677889900AABBCCDDEEFF00112233445566778899AABBCCDDEEFF").unwrap();
        let blob = payment.serialize(Some(&dummy));
        assert_eq!(
            hex::encode_upper(&blob),
            "120000220000000024000000072E00003039201B06674C8C61400000000016E36068400000000000000C7321031D68BC1A142E6766B2BDFB006CCFE135EF2E0E2E94ABB5CF5C9AB6104776FBAE74473045022100AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899022011223344556677889900AABBCCDDEEFF00112233445566778899AABBCCDDEEFF8114AFF3C2E33458B30714CA16FFEE19952DD35C17C88314F667B0CA50CC7709A220B0561B85E53A48461FA8"
        );
        assert_eq!(
            hex::encode_upper(sha512_half(&[b"TXN\0".as_slice(), &blob].concat())),
            "8DFC2DEFA82649C9CBAF5205F88C4F971AFFCA477398CA1CD1C2601270BBECF7"
        );
    }

    #[test]
    fn signatures_are_low_s_and_verify() {
        use k256::ecdsa::signature::hazmat::PrehashVerifier;
        let seed = hex::decode(SEED).unwrap();
        let (key, account) = crate::derivation::derive_xrp_key(&seed, 0).unwrap();
        let payment = Payment {
            account,
            destination: [7; 20],
            amount: 1,
            fee: 10,
            sequence: 1,
            destination_tag: None,
            last_ledger_sequence: 1,
            signing_pub_key: key
                .verifying_key()
                .to_encoded_point(true)
                .as_bytes()
                .try_into()
                .unwrap(),
        };
        let signed = sign(&payment, &key).unwrap();
        // TxnSignature: field 0x74, length, DER.
        let at = signed
            .blob
            .windows(2)
            .position(|w| w[0] == 0x74 && (70..=72).contains(&w[1]))
            .unwrap();
        let der = &signed.blob[at + 2..at + 2 + signed.blob[at + 1] as usize];
        let signature = Signature::from_der(der).unwrap();
        assert!(signature.normalize_s().is_none(), "low-S");
        key.verifying_key()
            .verify_prehash(&payment.signing_hash(), &signature)
            .unwrap();
        assert_eq!(signed.hash.len(), 64);
    }

    /// Real network: reads (balance, reserve, fee, history), network rules (required
    /// tag, activation) and a payment signed from an account that was never activated: the
    /// node checks the signature, answers that the ACCOUNT is missing (terNO_ACCOUNT), and
    /// keeps the payment for the next ledgers. The app never gets there: it refuses to
    /// prepare a payment from such an account.
    /// `cargo test -- --ignored real_xrp --nocapture`
    #[test]
    #[ignore]
    fn real_xrp_reads_and_signature() {
        let rich = "rEb8TK3gBgk5auZkwc6sHnwrGVJH8DuaLh";
        println!("solde {} XRP", format_xrp(balance(&MAINNET, rich).unwrap()));
        let net = ledger_state(&MAINNET).unwrap();
        println!(
            "réserve {} + {} XRP, registre {}, frais {:?}",
            format_xrp(net.base_reserve),
            format_xrp(net.owner_reserve),
            net.validated_ledger,
            current_fees(&MAINNET).unwrap()
        );
        let recent = history(&MAINNET, rich, 10).unwrap().len();
        println!("{recent} paiements récents");
        assert!(recent > 0);
        let key = SigningKey::from_slice(&[0x5a; 32]).unwrap();
        let account = account_id(&key);
        let payment = Payment {
            account,
            destination: parse_address(rich).unwrap(),
            amount: 1_000_000,
            fee: 12,
            sequence: 1,
            destination_tag: None,
            last_ledger_sequence: net.validated_ledger + LEDGER_MARGIN,
            signing_pub_key: key
                .verifying_key()
                .to_encoded_point(true)
                .as_bytes()
                .try_into()
                .unwrap(),
        };
        let signed = sign(&payment, &key).unwrap();
        let answer = rpc(
            &MAINNET,
            "submit",
            json!({ "tx_blob": hex::encode_upper(&signed.blob) }),
        )
        .unwrap();
        println!("{answer}");
        assert_eq!(
            (&answer["engine_result"], &answer["accepted"]),
            (&json!("terNO_ACCOUNT"), &json!(true))
        );
        let error = submit(&MAINNET, &signed).unwrap_err().to_string();
        println!("{error}");
        assert!(error.contains("peut-être partie"), "{error}");
        // Counter-check: the same transaction with a tampered signature is refused
        // EARLIER.
        let mut blob = signed.blob.clone();
        let at = blob
            .windows(2)
            .position(|w| w[0] == 0x74 && (70..=72).contains(&w[1]))
            .unwrap();
        blob[at + 10] ^= 1;
        let error = submit(
            &MAINNET,
            &Signed {
                blob,
                ..sign(&payment, &key).unwrap()
            },
        )
        .unwrap_err()
        .to_string();
        println!("{error}");
        assert!(
            error.starts_with("transaction XRP refusée")
                && error.to_lowercase().contains("signature"),
            "{error}"
        );
        assert!(
            plan_xrp(&MAINNET, &encode_address(&account), rich, 1_000_000, None)
                .unwrap_err()
                .to_string()
                .contains("pas encore activé")
        );
        // Network rules, from a funded account (read-only).
        let funded = "rMQ98K56yXJbDGv49ZSmW51sLn94Xe1mu1";
        let error = plan_xrp(&MAINNET, funded, rich, 1_000_000, None)
            .unwrap_err()
            .to_string();
        assert!(error.contains("exige un tag"), "{error}");
        let plan = plan_xrp(&MAINNET, funded, rich, 1_000_000, Some(7)).unwrap();
        assert!(
            !plan.activates && plan.fee >= 10 && plan.reserve >= 1_000_000,
            "{plan:?}"
        );
        let fresh = encode_address(&account);
        assert!(history(&MAINNET, &fresh, 5).unwrap().is_empty());
        let error = plan_xrp(&MAINNET, funded, &fresh, 999_999, None)
            .unwrap_err()
            .to_string();
        assert!(error.contains("au moins 1.000000 XRP"), "{error}");
        assert!(
            plan_xrp(&MAINNET, funded, &fresh, 1_000_000, None)
                .unwrap()
                .activates
        );
        assert!(max_xrp(&MAINNET, funded).unwrap() > 0);
    }

    /// Real network, testnet (Ripple's free faucet): a payment that ACTIVATES a new
    /// account, then a payment with a destination tag, signed here and validated by the
    /// network.
    /// `cargo test -- --ignored real_xrp_testnet --nocapture`
    #[test]
    #[ignore]
    fn real_xrp_testnet_end_to_end() {
        let random_key = || {
            let mut seed = [0u8; 32];
            getrandom::getrandom(&mut seed).unwrap();
            SigningKey::from_slice(&seed).unwrap()
        };
        let alice = random_key();
        let alice_address = encode_address(&account_id(&alice));
        let funded = client()
            .post("https://faucet.altnet.rippletest.net/accounts")
            .json(&json!({ "destination": alice_address }))
            .send()
            .unwrap();
        println!("robinet : {}", funded.status());
        let wait_balance = |address: &str, expected: Option<u64>| -> u64 {
            for _ in 0..30 {
                let value = balance(&TESTNET, address).unwrap();
                if expected.map_or(value > 0, |e| value == e) {
                    return value;
                }
                std::thread::sleep(std::time::Duration::from_secs(2));
            }
            panic!("solde de {address} jamais arrivé");
        };
        wait_balance(&alice_address, None);
        let bob = random_key();
        let bob_account = account_id(&bob);
        let bob_address = encode_address(&bob_account);
        assert!(
            plan_xrp(&TESTNET, &alice_address, &bob_address, 500_000, None)
                .unwrap_err()
                .to_string()
                .contains("au moins")
        );
        let first = plan_xrp(&TESTNET, &alice_address, &bob_address, 2_000_000, None).unwrap();
        assert!(first.activates, "{first:?}");
        let activated = send_xrp(
            &TESTNET,
            &alice,
            &bob_account,
            first.amount,
            first.fee,
            None,
        )
        .unwrap();
        println!("activation : {activated}");
        // Not validated yet: a second payment is not prepared before the first one is.
        let error = plan_xrp(&TESTNET, &alice_address, &bob_address, 250_000, None)
            .unwrap_err()
            .to_string();
        assert!(error.contains("attend encore"), "{error}");
        assert_eq!(wait_balance(&bob_address, Some(2_000_000)), 2_000_000);
        let second =
            plan_xrp(&TESTNET, &alice_address, &bob_address, 250_000, Some(12345)).unwrap();
        assert!(!second.activates);
        let paid = send_xrp(
            &TESTNET,
            &alice,
            &bob_account,
            second.amount,
            second.fee,
            Some(12345),
        )
        .unwrap();
        println!("paiement : {paid}");
        assert_eq!(wait_balance(&bob_address, Some(2_250_000)), 2_250_000);
        let tx = rpc(&TESTNET, "tx", json!({ "transaction": paid })).unwrap();
        assert_eq!(
            (
                tx["DestinationTag"].as_u64(),
                tx["meta"]["TransactionResult"].as_str()
            ),
            (Some(12345), Some("tesSUCCESS")),
            "{tx}"
        );
        let received = history(&TESTNET, &bob_address, 10).unwrap();
        assert!(
            received
                .iter()
                .filter(|e| e.kind == history::TxKind::Received)
                .count()
                >= 2
        );
        // What the node says of a payment it keeps for later (its turn has not come: a
        // sequence too far ahead), of one that can never succeed (amount of zero), and of one
        // whose sequence is taken.
        let state = account_state(&TESTNET, &alice_address).unwrap().unwrap();
        let signed_payment = |sequence: u32, amount: u64, destination: AccountId| {
            let payment = Payment {
                account: account_id(&alice),
                destination,
                amount,
                fee: 10,
                sequence,
                destination_tag: None,
                last_ledger_sequence: ledger_state(&TESTNET).unwrap().validated_ledger
                    + LEDGER_MARGIN,
                signing_pub_key: alice
                    .verifying_key()
                    .to_encoded_point(true)
                    .as_bytes()
                    .try_into()
                    .unwrap(),
            };
            sign(&payment, &alice).unwrap()
        };
        let hand_over = |signed: &Signed| {
            let blob = hex::encode_upper(&signed.blob);
            let result = rpc(&TESTNET, "submit", json!({ "tx_blob": blob })).unwrap();
            println!("{result}");
            result
        };
        let answer = |sequence: u32, amount: u64| {
            let signed = signed_payment(sequence, amount, bob_account);
            let result = hand_over(&signed);
            (
                result["engine_result"].as_str().unwrap_or("").to_string(),
                result["accepted"].as_bool(),
                result["kept"].as_bool(),
                // Through the whole path, a second time.
                submit(&TESTNET, &signed).map_err(|e| e.to_string()),
                signed.hash,
            )
        };
        let (engine, accepted, kept, second, _) = answer(state.sequence + 5, 1_000);
        let message = second.unwrap_err();
        assert_eq!(
            (engine.as_str(), accepted, kept),
            ("terPRE_SEQ", Some(true), Some(true))
        );
        assert!(message.contains("peut-être partie"), "{message}");
        let (engine, accepted, kept, second, _) = answer(state.sequence, 0);
        let message = second.unwrap_err();
        assert_eq!(
            (engine.as_str(), accepted, kept),
            ("temBAD_AMOUNT", Some(false), Some(false))
        );
        assert!(message.starts_with("transaction XRP refusée"), "{message}");
        let (engine, accepted, kept, second, hash) = answer(state.sequence - 1, 1_000);
        let message = second.unwrap_err();
        assert_eq!(
            (engine.as_str(), accepted, kept),
            ("tefPAST_SEQ", Some(true), Some(true))
        );
        assert!(message.starts_with("transaction XRP refusée"), "{message}");
        // The node remembers the payment it refused, and says that it is in no ledger.
        let remembered = rpc(&TESTNET, "tx", json!({ "transaction": hash })).unwrap();
        println!("{remembered}");
        assert_eq!(
            (&remembered["hash"], &remembered["validated"]),
            (&json!(hash), &json!(false))
        );
        // The same payment handed over twice, as a relaying server does when the exchange with
        // its first node breaks off: sent or maybe sent, never "refused".
        let twice = signed_payment(state.sequence, 1_000, bob_account);
        assert_eq!(hand_over(&twice)["engine_result"], "tesSUCCESS");
        hand_over(&twice);
        match submit(&TESTNET, &twice) {
            Ok(id) => assert_eq!(id, twice.hash),
            Err(e) => assert!(e.to_string().contains("peut-être partie"), "{e}"),
        }
        // A payment that fails: too small to activate its recipient. The node says so at
        // once and passes it on; the validated ledger has it, for its fee.
        let failing = signed_payment(state.sequence + 1, 500_000, account_id(&random_key()));
        let error = submit(&TESTNET, &failing).unwrap_err().to_string();
        println!("{error}");
        assert!(
            error.contains("tecNO_DST_INSUF_XRP") && error.contains("vérifiez l'historique"),
            "{error}"
        );
        let listed = (0..30)
            .find_map(|_| {
                std::thread::sleep(std::time::Duration::from_secs(2));
                let entries = history(&TESTNET, &alice_address, 10).unwrap();
                entries.into_iter().find(|e| e.id == failing.hash)
            })
            .expect("paiement échoué absent de l'historique");
        println!("{:?} {:?}", listed.kind, listed.net_amount_minor);
        assert!(matches!(listed.status, history::TxStatus::Failed));
        assert_eq!(listed.kind, history::TxKind::Sent);
        assert_eq!(listed.net_amount_minor, Some(-10));
        // Handed over again: its sequence is taken, by itself. Not "sent" for all that.
        let error = submit(&TESTNET, &failing).unwrap_err().to_string();
        assert!(error.contains("peut-être partie"), "{error}");
    }
}
