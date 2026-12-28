use crate::http_limit::Limited;
use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::sync::OnceLock;
use std::time::Duration;

/// Call to simulate with `EthRpc::simulate_v1`.
pub struct SimCallRequest<'a> {
    pub from: &'a str,
    pub to: &'a str,
    pub value: u128,
    pub data: &'a [u8],
}

/// Result of a simulated call: success, and emitted events.
#[derive(Clone)]
pub struct SimulatedCall {
    pub success: bool,
    pub logs: Vec<SimulatedLog>,
}

/// Emitter of the native coin movements traced by `eth_simulateV1`
/// (`traceTransfers`, execution-apis specification).
pub const NATIVE_TRANSFER_EMITTER: [u8; 20] = [0xee; 20];

/// Emitter of the same movements once the network itself records them (EIP-7708, part
/// of Glamsterdam: Ethereum mainnet on 2027-01-26): `0xff…fe`, the protocol's system
/// address, which no contract can emit from.
pub(crate) const PROTOCOL_TRANSFER_EMITTER: [u8; 20] = {
    let mut address = [0xff; 20];
    address[19] = 0xfe;
    address
};

#[derive(Clone)]
pub struct SimulatedLog {
    pub address: [u8; 20],
    pub topics: Vec<[u8; 32]>,
    pub data: Vec<u8>,
}

/// Minimal JSON-RPC client to talk to an Ethereum node (here: the Sepolia testnet).
pub struct EthRpc {
    endpoint: String,
    client: reqwest::blocking::Client,
}

// A `reqwest::Client` keeps a pool of keep-alive connections. Rebuilding it on every
// Tauri command (every `EthRpc::new`, so every click that touches the network) threw
// that pool away and paid for a full TCP + TLS handshake each time, adding
// noticeable network latency to every click. `Client` is designed to be shared and
// cloned (an internal `Arc`, cheap to clone): a single client built once per
// process, reused everywhere.
fn shared_client() -> &'static reqwest::blocking::Client {
    static CLIENT: OnceLock<reqwest::blocking::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::blocking::Client::builder()
            // Without an explicit timeout, reqwest waits forever for a node that never
            // answers, blocking the whole app on that call.
            .timeout(Duration::from_secs(30))
            .build()
            .expect("configuration du client HTTP valide")
    })
}

/// Makes the native coin movements of a simulation read the same before and after
/// EIP-7708. Since that upgrade the network records each one as an event of its own,
/// asked for or not, and the nodes no longer add theirs (Geth 1.17.6 and Reth 2.11.0,
/// seen on Sepolia on 2026-12-10). Asked for (`traced`): they are handed over as coming
/// from `NATIVE_TRANSFER_EMITTER`, and a node that gave both would not have them counted
/// twice. Not asked for: removed, as a verification that expects none would take them
/// for another token leaving the user.
pub(crate) fn unify_native_transfers(calls: &mut [SimulatedCall], traced: bool) {
    let by_protocol = calls
        .iter()
        .flat_map(|call| &call.logs)
        .any(|log| log.address == PROTOCOL_TRANSFER_EMITTER);
    if !by_protocol {
        return;
    }
    for call in calls {
        call.logs.retain(|log| {
            log.address != NATIVE_TRANSFER_EMITTER
                && (traced || log.address != PROTOCOL_TRANSFER_EMITTER)
        });
        for log in &mut call.logs {
            if log.address == PROTOCOL_TRANSFER_EMITTER {
                log.address = NATIVE_TRANSFER_EMITTER;
            }
        }
    }
}

impl EthRpc {
    pub fn new(endpoint: &str) -> Self {
        Self {
            endpoint: endpoint.to_string(),
            client: shared_client().clone(),
        }
    }

    pub(crate) fn call(&self, method: &str, params: Value) -> Result<Value> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });

        let resp: Value = self
            .client
            .post(&self.endpoint)
            .json(&body)
            .send()
            .with_context(|| format!("appel RPC {method} impossible"))?
            .json_limited()
            .with_context(|| format!("réponse RPC {method} illisible"))?;

        if let Some(err) = resp.get("error") {
            return Err(anyhow!("erreur RPC {method} : {err}"));
        }
        resp.get("result")
            .cloned()
            .ok_or_else(|| anyhow!("réponse RPC {method} sans champ 'result'"))
    }

    fn call_hex_u64(&self, method: &str, params: Value) -> Result<u64> {
        let result = self.call(method, params)?;
        let hex_str = result
            .as_str()
            .ok_or_else(|| anyhow!("réponse {method} non textuelle"))?;
        u64::from_str_radix(hex_str.trim_start_matches("0x"), 16)
            .with_context(|| format!("réponse {method} non hexadécimale : {hex_str}"))
    }

    pub fn chain_id(&self) -> Result<u64> {
        self.call_hex_u64("eth_chainId", json!([]))
    }

    pub fn nonce(&self, address: &str) -> Result<u64> {
        self.call_hex_u64("eth_getTransactionCount", json!([address, "pending"]))
    }

    /// Gas actually consumed by running a call (`eth_estimateGas`, simulated by the
    /// node). Essential for a CONTRACT call: the intrinsic gas
    /// (`eth_tx::intrinsic_gas`) is only the minimum needed to SUBMIT a transaction,
    /// not to run it.
    pub fn estimate_gas(&self, from: &str, to: &str, value_wei: u128, data: &[u8]) -> Result<u64> {
        self.call_hex_u64(
            "eth_estimateGas",
            json!([{
                "from": from,
                "to": to,
                "value": format!("0x{value_wei:x}"),
                "data": format!("0x{}", hex::encode(data)),
            }]),
        )
    }

    /// Runs a call WITHOUT broadcasting anything (`eth_call`, "latest" state) and
    /// returns the bytes it produced. Used to read a contract (a token's decimals or
    /// symbol) and to detect, BEFORE signing, a dApp transaction that would fail (the
    /// node then returns an "execution reverted" error).
    pub fn call_contract(
        &self,
        from: &str,
        to: &str,
        value_wei: u128,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let result = self.call(
            "eth_call",
            json!([{
                "from": from,
                "to": to,
                "value": format!("0x{value_wei:x}"),
                "data": format!("0x{}", hex::encode(data)),
            }, "latest"]),
        )?;
        let hex_str = result
            .as_str()
            .ok_or_else(|| anyhow!("réponse eth_call non textuelle"))?;
        hex::decode(hex_str.trim_start_matches("0x"))
            .with_context(|| format!("réponse eth_call non hexadécimale : {hex_str}"))
    }

    /// Simulates calls ONE AFTER ANOTHER in the same block (`eth_simulateV1`, "latest"
    /// state, no nonce or fee check) and returns, for each one, its success and the
    /// events it emitted. Nothing is broadcast. Used to read what a transaction built
    /// by a third party would really do (recipient emitted by the contract, tokens
    /// leaving the user) before signing it, including a prior approval simulated just
    /// before in the same block.
    pub fn simulate_v1(&self, calls: &[SimCallRequest]) -> Result<Vec<SimulatedCall>> {
        self.simulate(calls, false)
    }

    /// Like `simulate_v1`, plus every movement of the network's coin as a `Transfer`
    /// event emitted by the `NATIVE_TRANSFER_EMITTER` address (`traceTransfers`):
    /// otherwise, what a contract sends in ETH, BNB... emits no event at all.
    pub fn simulate_v1_with_native_transfers(
        &self,
        calls: &[SimCallRequest],
    ) -> Result<Vec<SimulatedCall>> {
        self.simulate(calls, true)
    }

    fn simulate(
        &self,
        calls: &[SimCallRequest],
        trace_transfers: bool,
    ) -> Result<Vec<SimulatedCall>> {
        let calls_json: Vec<Value> = calls
            .iter()
            .map(|c| {
                json!({
                    "from": c.from,
                    "to": c.to,
                    "value": format!("0x{:x}", c.value),
                    "data": format!("0x{}", hex::encode(c.data)),
                })
            })
            .collect();
        let mut options =
            json!({ "blockStateCalls": [{ "calls": calls_json }], "validation": false });
        if trace_transfers {
            options["traceTransfers"] = json!(true);
        }
        let result = self.call("eth_simulateV1", json!([options, "latest"]))?;
        let simulated = result
            .get(0)
            .and_then(|block| block.get("calls"))
            .and_then(Value::as_array)
            .ok_or_else(|| anyhow!("réponse eth_simulateV1 sans appels"))?;
        anyhow::ensure!(
            simulated.len() == calls.len(),
            "réponse eth_simulateV1 incomplète"
        );
        let hex_bytes = |v: &Value| -> Result<Vec<u8>> {
            let s = v
                .as_str()
                .ok_or_else(|| anyhow!("réponse eth_simulateV1 non textuelle"))?;
            hex::decode(s.trim_start_matches("0x"))
                .context("réponse eth_simulateV1 non hexadécimale")
        };
        let mut calls = simulated
            .iter()
            .map(|call| {
                let logs = call
                    .get("logs")
                    .and_then(Value::as_array)
                    .map(Vec::as_slice)
                    .unwrap_or_default()
                    .iter()
                    .map(|log| {
                        let address: [u8; 20] = hex_bytes(&log["address"])?
                            .try_into()
                            .map_err(|_| anyhow!("adresse d'événement invalide"))?;
                        let topics = log["topics"]
                            .as_array()
                            .map(Vec::as_slice)
                            .unwrap_or_default()
                            .iter()
                            .map(|t| {
                                hex_bytes(t)?
                                    .try_into()
                                    .map_err(|_| anyhow!("sujet d'événement invalide"))
                            })
                            .collect::<Result<Vec<[u8; 32]>>>()?;
                        Ok(SimulatedLog {
                            address,
                            topics,
                            data: hex_bytes(&log["data"])?,
                        })
                    })
                    .collect::<Result<Vec<_>>>()?;
                Ok(SimulatedCall {
                    success: call.get("status").and_then(Value::as_str) == Some("0x1"),
                    logs,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        unify_native_transfers(&mut calls, trace_transfers);
        Ok(calls)
    }

    /// Code deployed at `address` (empty for an ordinary address with no contract).
    pub fn code(&self, address: &str) -> Result<Vec<u8>> {
        let result = self.call("eth_getCode", json!([address, "latest"]))?;
        let hex_str = result
            .as_str()
            .ok_or_else(|| anyhow!("réponse eth_getCode non textuelle"))?;
        hex::decode(hex_str.trim_start_matches("0x"))
            .with_context(|| format!("réponse eth_getCode non hexadécimale : {hex_str}"))
    }

    pub fn gas_price(&self) -> Result<u128> {
        let result = self.call("eth_gasPrice", json!([]))?;
        let hex_str = result
            .as_str()
            .ok_or_else(|| anyhow!("réponse eth_gasPrice non textuelle"))?;
        u128::from_str_radix(hex_str.trim_start_matches("0x"), 16)
            .with_context(|| format!("réponse eth_gasPrice non hexadécimale : {hex_str}"))
    }

    /// Balance in wei.
    pub fn balance(&self, address: &str) -> Result<u128> {
        let result = self.call("eth_getBalance", json!([address, "latest"]))?;
        let hex_str = result
            .as_str()
            .ok_or_else(|| anyhow!("réponse eth_getBalance non textuelle"))?;
        u128::from_str_radix(hex_str.trim_start_matches("0x"), 16)
            .with_context(|| format!("réponse eth_getBalance non hexadécimale : {hex_str}"))
    }

    /// Transaction status: `Some(true)` mined and successful, `Some(false)` mined but
    /// reverted, `None` not mined yet.
    pub fn receipt_status(&self, tx_hash: &str) -> Result<Option<bool>> {
        let result = self.call("eth_getTransactionReceipt", json!([tx_hash]))?;
        if result.is_null() {
            return Ok(None);
        }
        let status = result
            .get("status")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("reçu de transaction sans statut"))?;
        Ok(Some(status == "0x1"))
    }

    /// Broadcasts an already signed transaction (raw RLP) and returns its hash
    /// (Keccak-256 of the signed transaction, computed here). Without a clear answer,
    /// it is "maybe sent" (see `wallet_flow::maybe_sent`); if the node already knows
    /// it, it is the same transaction, already sent. A gateway that turns the request
    /// away (429, 403, 503) hands nothing on, even when it says so in a page of text.
    pub fn send_raw_transaction(&self, raw_tx: &[u8]) -> Result<String> {
        use sha3::{Digest, Keccak256};
        let hash = format!("0x{}", hex::encode(Keccak256::digest(raw_tx)));
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "eth_sendRawTransaction", "params": [format!("0x{}", hex::encode(raw_tx))] });
        let response = self
            .client
            .post(&self.endpoint)
            .json(&body)
            .send()
            .map_err(|e| {
                crate::wallet_flow::broadcast_failure(
                    e,
                    "appel RPC eth_sendRawTransaction impossible",
                    &hash,
                )
            })?;
        let status = response.status();
        let resp: Value = match response.json_limited() {
            Ok(resp) => resp,
            Err(_)
                if (status.is_client_error() || status.is_server_error())
                    && !crate::wallet_flow::server_error_may_have_sent(status) =>
            {
                return Err(anyhow!("erreur RPC eth_sendRawTransaction : HTTP {status}"));
            }
            Err(_) => return Err(crate::wallet_flow::maybe_sent(&hash)),
        };
        if let Some(err) = resp.get("error") {
            if already_known(err) {
                return Ok(hash);
            }
            if crate::wallet_flow::server_error_may_have_sent(status) || answer_lost(err) {
                return Err(crate::wallet_flow::maybe_sent(&hash));
            }
            // This node gave the nonce a moment ago: what used it since may be this very
            // transaction. Nitro asks a second sequencer when the first one's answer is lost.
            if nonce_used(err) {
                return if self.has_transaction(&hash) {
                    Ok(hash)
                } else {
                    Err(crate::wallet_flow::maybe_sent(&hash))
                };
            }
            return Err(anyhow!("erreur RPC eth_sendRawTransaction : {err}"));
        }
        resp.get("result")
            .and_then(Value::as_str)
            .map(String::from)
            .ok_or_else(|| crate::wallet_flow::maybe_sent(&hash))
    }

    /// Whether the node knows this transaction. Asked a few times: what a sequencer took
    /// reaches the other nodes a moment later.
    fn has_transaction(&self, hash: &str) -> bool {
        const LOOKS: u32 = 4;
        const PAUSE: Duration = Duration::from_millis(if cfg!(test) { 10 } else { 1000 });
        for look in 0..LOOKS {
            if look > 0 {
                std::thread::sleep(PAUSE);
            }
            match self.call("eth_getTransactionByHash", json!([hash])) {
                Ok(found) if found.is_object() => return true,
                Ok(_) => {}
                Err(_) => return false,
            }
        }
        false
    }
}

/// Error of a node that already has this very transaction, received from another one:
/// "already known" (geth, reth, Erigon, Nethermind) or "Known transaction" (Besu).
fn already_known(error: &Value) -> bool {
    let error = error.to_string().to_ascii_lowercase();
    error.contains("already known") || error.contains("\"known transaction\"")
}

/// Error of a node for which this nonce was already used by a transaction in a block.
fn nonce_used(error: &Value) -> bool {
    error
        .to_string()
        .to_ascii_lowercase()
        .contains("nonce too low")
}

/// Error of a node that lost an answer of its own: on a rollup it hands the transaction over
/// to the sequencer, which may have taken it (op-geth, op-reth and Nitro, sources read on
/// 2026-12-28). Only the words tell: real refusals also come with the code of an "internal
/// error", -32603.
fn answer_lost(error: &Value) -> bool {
    const WORDS: [&str; 18] = [
        "timeout",
        "timed out",
        "deadline exceeded",
        "connection",
        "broken pipe",
        "stream error",
        "eof",
        "invalid character",
        "json-rpc response",
        "http status 5",
        "bad gateway",
        "internal error",
        "internal server error",
        "error sending request",
        "response body",
        "deserialization error",
        "http status server error",
        "failed to publish transaction",
    ];
    // Go's client puts the status of the sequencer's own answer first: "524 : error code: 524".
    let status = error
        .get("message")
        .and_then(Value::as_str)
        .and_then(|said| said.split([' ', ':']).next()?.parse().ok())
        .and_then(|code| reqwest::StatusCode::from_u16(code).ok());
    let error = error.to_string().to_ascii_lowercase();
    status.is_some_and(crate::wallet_flow::server_error_may_have_sent)
        || WORDS.iter().any(|words| error.contains(words))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same transaction, already there: sent. A type the node does not know is a
    /// refusal.
    #[test]
    fn a_transaction_the_node_already_has_counts_as_sent() {
        let send = |answer: &'static str| {
            let (node, _) = crate::btc_rpc::tests::local_server("200 OK", answer);
            EthRpc::new(node).send_raw_transaction(&[1])
        };
        for known in [
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"already known"}}"#,
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"Known transaction"}}"#,
        ] {
            assert!(send(known).unwrap().starts_with("0x"), "{known}");
        }
        let error =
            send(r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"unknown transaction type"}}"#)
                .unwrap_err()
                .to_string();
        assert!(
            error.starts_with("erreur RPC eth_sendRawTransaction"),
            "{error}"
        );
    }

    /// The nonce was free a moment ago: what used it may be this very transaction, which is
    /// looked for. Found, it is sent; otherwise it may have been, never refused.
    #[test]
    fn a_nonce_used_meanwhile_is_not_a_refusal() {
        use std::sync::atomic::Ordering;
        const NONE: &str = r#"{"jsonrpc":"2.0","id":1,"result":null}"#;
        const FOUND: &str = r#"{"jsonrpc":"2.0","id":1,"result":{"hash":"0x01"}}"#;
        let send = |message: &str, then: Vec<(&'static str, &'static str)>| {
            let refusal = json!({ "jsonrpc": "2.0", "id": 1, "error": { "code": -32000, "message": message } });
            let mut answers = vec![("200 OK", &*Box::leak(refusal.to_string().into_boxed_str()))];
            answers.extend(then);
            let (node, asked) = crate::btc_rpc::tests::local_answers(answers);
            let sent = EthRpc::new(node)
                .send_raw_transaction(&[1])
                .map_err(|e| e.to_string());
            (sent, asked.load(Ordering::SeqCst))
        };
        for said in [
            // geth, reth and Erigon, Besu, Nitro's second sequencer.
            "nonce too low: next nonce 5, tx nonce 4",
            "Nonce too low",
            "nonce too low: address 0x00, tx: 5 state: 6",
        ] {
            let (sent, asked) = send(said, vec![("200 OK", NONE), ("200 OK", FOUND)]);
            assert_eq!(sent.unwrap().len(), 66, "{said}");
            assert_eq!(asked, 3, "{said}");
            let (unknown, asked) = send(said, vec![("200 OK", NONE)]);
            let error = unknown.unwrap_err();
            assert!(error.contains("peut-être partie"), "{said}: {error}");
            assert_eq!(asked, 5, "{said}: looked for four times");
            // The node no longer answers: not waited for.
            let (unknown, asked) = send(said, vec![("503 Service Unavailable", "busy")]);
            let error = unknown.unwrap_err();
            assert!(error.contains("peut-être partie"), "{said}: {error}");
            assert_eq!(asked, 2, "{said}");
        }
    }

    /// The node lost the sequencer's answer: maybe sent, never refused. The words are those
    /// of the nodes' sources; what is refused is still said so, whatever its code.
    #[test]
    fn a_lost_answer_is_never_reported_as_a_refusal() {
        let send = |status, message: &str| {
            let answer = json!({ "jsonrpc": "2.0", "id": 1, "error": { "code": -32603, "message": message } });
            let answer: &'static str = Box::leak(answer.to_string().into_boxed_str());
            let (node, _) = crate::btc_rpc::tests::local_server(status, answer);
            EthRpc::new(node)
                .send_raw_transaction(&[1])
                .unwrap_err()
                .to_string()
        };
        for lost in [
            // op-geth: the error of Go's own client.
            "context deadline exceeded",
            r#"Post "https://sequencer/": read tcp 10.0.0.1:1->10.0.0.2:443: read: connection reset by peer"#,
            r#"Post "https://sequencer/": EOF"#,
            "502 Bad Gateway: <html>",
            "500 Internal Server Error: ",
            "504 Gateway Timeout: ",
            "operation timed out",
            "Internal error",
            "524 : error code: 524",
            r#"Post "https://sequencer/": write tcp 10.0.0.1:1->10.0.0.2:443: write: broken pipe"#,
            "stream error: stream ID 1; INTERNAL_ERROR; received from peer",
            "invalid character '<' looking for beginning of value",
            "JSON-RPC response has no result",
            // op-reth.
            "error sending request",
            "error decoding response body",
            "request or response body error",
            "HTTP status server error (524 <unknown status code>)",
            "sequencer returned HTTP status 502",
            "deserialization error: expected value at line 1 column 1",
            // Nitro.
            "failed to publish transaction to any of the forwarding targets",
            "Transaction sequencing hit timeout, result for the submitted transaction is not yet available: context deadline exceeded",
        ] {
            let error = send("200 OK", lost);
            assert!(error.contains("peut-être partie"), "{lost}: {error}");
        }
        for refused in [
            "nonce too high: address 0x00, tx: 7 state: 5",
            "insufficient funds for gas * price + value: balance 0, tx cost 1, overshot 1",
            "replacement transaction underpriced",
            "max fee per gas less than block base fee: address 0x00, maxFeePerGas: 1, baseFee: 2",
            "intrinsic gas too low: gas 21000, minimum needed 21064",
            "txpool is full",
            "transaction type not supported",
            "failed to decode signed transaction",
            "sequencer temporarily not available",
            "sequencer returned HTTP status 429",
            "429 Too Many Requests: slow down",
            "503 Service Unavailable: ",
            // Erigon's code comes in front of ordinary refusals.
            "INTERNAL_ERROR: insufficient funds",
        ] {
            let error = send("200 OK", refused);
            assert!(
                error.starts_with("erreur RPC eth_sendRawTransaction") && error.contains(refused),
                "{refused}: {error}"
            );
        }
        // The status of a gateway that gave up speaks for itself.
        let error = send("504 Gateway Timeout", "upstream");
        assert!(error.contains("peut-être partie"), "{error}");
        // Its pages are not JSON either: turned away, or lost on the way.
        let page = |status| {
            let (node, _) = crate::btc_rpc::tests::local_server(status, "<html>");
            EthRpc::new(node)
                .send_raw_transaction(&[1])
                .unwrap_err()
                .to_string()
        };
        for refused in [
            "429 Too Many Requests",
            "403 Forbidden",
            "503 Service Unavailable",
        ] {
            assert_eq!(
                page(refused),
                format!("erreur RPC eth_sendRawTransaction : HTTP {refused}")
            );
        }
        for lost in ["200 OK", "408 Request Timeout", "502 Bad Gateway"] {
            let error = page(lost);
            assert!(error.contains("peut-être partie"), "{lost}: {error}");
        }
    }

    const TOKEN: [u8; 20] = [0x11; 20];

    fn call(emitters: &[[u8; 20]]) -> SimulatedCall {
        SimulatedCall {
            success: true,
            logs: emitters
                .iter()
                .map(|address| SimulatedLog {
                    address: *address,
                    topics: vec![],
                    data: vec![],
                })
                .collect(),
        }
    }

    fn unified(calls: &[&[[u8; 20]]], traced: bool) -> Vec<Vec<[u8; 20]>> {
        let mut calls: Vec<_> = calls.iter().map(|emitters| call(emitters)).collect();
        unify_native_transfers(&mut calls, traced);
        calls
            .iter()
            .map(|c| c.logs.iter().map(|log| log.address).collect())
            .collect()
    }

    /// Native coin movements read the same before Glamsterdam (traced by the node) and
    /// after (recorded by the network): one event each from `NATIVE_TRANSFER_EMITTER`
    /// when asked for, none otherwise; the tokens' events are never touched.
    #[test]
    fn native_transfers_read_the_same_before_and_after_glamsterdam() {
        let (node, protocol) = (NATIVE_TRANSFER_EMITTER, PROTOCOL_TRANSFER_EMITTER);
        assert_eq!(
            hex::encode(protocol),
            "fffffffffffffffffffffffffffffffffffffffe"
        );
        let expected = vec![vec![node, TOKEN], vec![TOKEN, node]];
        let before: [&[[u8; 20]]; 2] = [&[node, TOKEN], &[TOKEN, node]];
        let after: [&[[u8; 20]]; 2] = [&[protocol, TOKEN], &[TOKEN, protocol]];
        assert_eq!(unified(&before, true), expected);
        assert_eq!(unified(&after, true), expected);
        // Both given by a node: counted once.
        let both: [&[[u8; 20]]; 2] = [&[node, protocol, TOKEN], &[TOKEN, protocol, node]];
        assert_eq!(unified(&both, true), expected);
        // Not asked for: as before the upgrade, none.
        let none = vec![vec![TOKEN], vec![TOKEN]];
        assert_eq!(unified(&[&[TOKEN], &[TOKEN]], false), none);
        assert_eq!(unified(&after, false), none);
    }

    /// Real nodes, read-only: the same simulated transfer on Ethereum (before
    /// Glamsterdam until 2027-01-26) and on Sepolia (after) gives the same events.
    /// `cargo test -- --ignored real_native_transfers --nocapture`
    #[test]
    #[ignore]
    fn real_native_transfers_on_ethereum_and_sepolia() {
        for net in [
            &crate::wallet_flow::ETHEREUM_MAINNET,
            &crate::wallet_flow::SEPOLIA,
        ] {
            let rpc = EthRpc::new(net.rpc);
            let calls = [SimCallRequest {
                from: "0x0000000000000000000000000000000000000000",
                to: "0x000000000000000000000000000000000000dEaD",
                value: 5,
                data: &[],
            }];
            let traced = rpc.simulate_v1_with_native_transfers(&calls).unwrap();
            let plain = rpc.simulate_v1(&calls).unwrap();
            println!(
                "{} : {} événement(s) demandé(s), {} sinon",
                net.id,
                traced[0].logs.len(),
                plain[0].logs.len()
            );
            assert!(traced[0].success && plain[0].success);
            assert_eq!(traced[0].logs.len(), 1, "{}", net.id);
            assert_eq!(traced[0].logs[0].address, NATIVE_TRANSFER_EMITTER);
            assert_eq!(traced[0].logs[0].data.last(), Some(&5));
            assert!(plain[0].logs.is_empty(), "{}", net.id);
        }
    }
}
