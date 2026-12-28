//! Zcash transparent addresses (t1…): balance, receiving, sending, history. Like
//! Bitcoin, a transparent address is public: amounts and transfers are visible
//! on-chain (shielded funds are handled in `zcash_shielded`).
//!
//! - Network: lightwalletd servers (the official infrastructure for Zcash wallets,
//!   ECC LightWalletD on a Zebra node), over gRPC on HTTP/2 (`tonic`); messages are
//!   defined here, with a small tokio runtime per call (the rest of the core is
//!   synchronous). Next server if one does not answer.
//! - Transaction: built with the official libraries (`zcash_transparent`,
//!   `zcash_primitives`): the transaction version of the current consensus branch
//!   (v5, v6 from NU6.3 onwards), ZIP-244 signature digest and signing through
//!   `apply_signatures`, exactly the official builder's sequence, without the
//!   proving part (transparent only). ZIP-317 fees (1,000 zatoshis per action, 2 at
//!   minimum).
//! - Safeguard: this version must know the consensus branch announced by the server, and
//!   the next block's, otherwise refusal (a network upgrade the library does not know would
//!   produce a rejected transaction): the app needs updating. Shielded and FROST sends ask
//!   the same question before anything is confirmed (`ChainInfo::next_block`).

use anyhow::{anyhow, bail, ensure, Context, Result};
use std::time::Duration;
use zcash_address::{ConversionError, ToAddress, TryFromAddress, ZcashAddress};
use zcash_primitives::transaction::builder::default_tx_expiry_delta;
use zcash_primitives::transaction::components::transparent::write_script;
use zcash_primitives::transaction::sighash::{PrecomputedSighashData, SignableInput};
use zcash_primitives::transaction::{
    Authorization, Authorized, Transaction, TransactionData, TxVersion,
};
use zcash_protocol::consensus::{BlockHeight, BranchId, MainNetwork, NetworkType, Parameters};
use zcash_protocol::value::Zatoshis;
use zcash_transparent::address::{Script, TransparentAddress};
use zcash_transparent::builder::{NoPqKeys, TransparentBuilder, TransparentSigningSet};
use zcash_transparent::bundle::{OutPoint, TxOut};
use zcash_transparent::sighash::SignableTransparentInput;

/// lightwalletd servers, tried in order.
pub const SERVERS: [&str; 3] = [
    "https://zec.rocks:443",
    "https://na.zec.rocks:443",
    "https://eu.zec.rocks:443",
];
const SERVICE: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer";
/// ZIP 317 fees with ZIP 2009's marginal fee: 1,000 zatoshis per logical action, 2
/// actions at minimum.
pub const MARGINAL_FEE: u64 = 1_000;

/// The fee rule of the shielded and FROST sends: ZIP 317 with ZIP 2009's marginal fee,
/// in force on Mainnet since block 3,590,000 (19 November 2026) and on testnet since NU7.
/// The library's standard rule still charges the 5,000 zatoshis of before: five times
/// the fee, and a fee no up-to-date wallet pays, which tells this software apart.
pub type FeeRule = zcash_primitives::transaction::fees::zip317::FeeRule;

/// See [`FeeRule`].
pub fn fee_rule() -> FeeRule {
    use zcash_primitives::transaction::fees::zip317;
    FeeRule::non_standard(
        zcash_protocol::value::Zatoshis::const_from_u64(MARGINAL_FEE),
        zip317::GRACE_ACTIONS,
        zip317::P2PKH_STANDARD_INPUT_SIZE,
        zip317::P2PKH_STANDARD_OUTPUT_SIZE,
    )
    .expect("tailles standard non nulles")
}
const GRACE_ACTIONS: u64 = 2;
/// Smaller change is added to the fee rather than creating a dust output (shown in
/// the confirmation dialog). It is what spending that output later would cost.
const DUST_CHANGE: u64 = MARGINAL_FEE;
/// Maximum inputs per transaction: beyond ~100 kB, nodes no longer relay a
/// transaction (148 bytes per P2PKH input).
const MAX_INPUTS: usize = 600;
/// Maximum number of transactions read for the history.
pub const HISTORY_LIMIT: usize = 50;

// --- Addresses -----------------------------------------------------------------

/// Transparent P2PKH address (t1…) of a hash160, encoded by the official library.
pub fn p2pkh_address(hash160: &[u8; 20]) -> String {
    ZcashAddress::from_transparent_p2pkh(NetworkType::Main, *hash160).encode()
}

/// Transparent recipient of a send.
#[derive(Clone, Debug, PartialEq)]
pub enum Recipient {
    P2pkh([u8; 20]),
    P2sh([u8; 20]),
}

impl Recipient {
    fn address(&self) -> TransparentAddress {
        match self {
            Recipient::P2pkh(h) => TransparentAddress::PublicKeyHash(*h),
            Recipient::P2sh(h) => TransparentAddress::ScriptHash(*h),
        }
    }
}

impl TryFromAddress for Recipient {
    type Error = &'static str;

    fn try_from_sapling(
        _net: NetworkType,
        _data: [u8; 43],
    ) -> Result<Self, ConversionError<Self::Error>> {
        Err(ConversionError::User(SHIELDED_REFUSED))
    }

    fn try_from_unified(
        _net: NetworkType,
        _data: zcash_address::unified::Address,
    ) -> Result<Self, ConversionError<Self::Error>> {
        Err(ConversionError::User(SHIELDED_REFUSED))
    }

    fn try_from_sprout(
        _net: NetworkType,
        _data: [u8; 64],
    ) -> Result<Self, ConversionError<Self::Error>> {
        Err(ConversionError::User(SHIELDED_REFUSED))
    }

    fn try_from_transparent_p2pkh(
        _net: NetworkType,
        data: [u8; 20],
    ) -> Result<Self, ConversionError<Self::Error>> {
        Ok(Recipient::P2pkh(data))
    }

    fn try_from_transparent_p2sh(
        _net: NetworkType,
        data: [u8; 20],
    ) -> Result<Self, ConversionError<Self::Error>> {
        Ok(Recipient::P2sh(data))
    }

    /// TEX address (ZIP-320, required by some exchanges): a P2PKH that only accepts
    /// transparent funds, which is what the app sends.
    fn try_from_tex(
        _net: NetworkType,
        data: [u8; 20],
    ) -> Result<Self, ConversionError<Self::Error>> {
        Ok(Recipient::P2pkh(data))
    }
}

const SHIELDED_REFUSED: &str = "envoi vers une adresse Zcash protégée (zs…, u1…) pas encore pris en charge — utilisez une adresse transparente t1…";

/// A Zcash address as typed, pasted or scanned, in its canonical text, with its
/// decoding. Every Zcash send reads its recipient through this.
///
/// - An address written entirely in upper case (TEX, unified: the form a QR code's
///   alphanumeric mode uses) is read in lower case, as ZIP 320 and BIP 173 require,
///   and its text is kept in lower case. `zcash_address` reads it as is since
///   librustzcash #3560 (earlier versions refused it); the lower case form is tried
///   only when the text as given does not decode, so a Base58 address (t1…, t3…) is
///   never changed.
/// - A Bech32 or Bech32m address (Sapling, unified, TEX) must end its data with at
///   most 4 padding bits, all zero (BIP 173, restated by ZIP 320). `zcash_address`
///   still accepts nonzero padding bits and an extra 5-bit group (librustzcash
///   #3223), which would give one address several written forms.
///
/// The address is not required to encode back to the same text: a ZIP 316
/// revision 2 address with the `tu` prefix and no transparent receiver is valid,
/// and the library writes it back with `zu`.
pub fn canonical_address(input: &str) -> Result<(String, ZcashAddress)> {
    let trimmed = input.trim();
    let (text, parsed) = match ZcashAddress::try_from_encoded(trimmed) {
        Ok(parsed) => (trimmed.to_string(), parsed),
        Err(_) if !trimmed.bytes().any(|b| b.is_ascii_lowercase()) => {
            let lower = trimmed.to_ascii_lowercase();
            let parsed = ZcashAddress::try_from_encoded(&lower)
                .map_err(|_| anyhow!("adresse Zcash invalide"))?;
            (lower, parsed)
        }
        Err(_) => bail!("adresse Zcash invalide"),
    };
    if parsed.clone().convert::<Bech32Encoded>().is_ok() {
        // Bech32 does not depend on case: an all-upper-case address the library read
        // as is gets its lower case text too.
        let text = text.to_ascii_lowercase();
        ensure!(bech32_padding_is_canonical(&text), "adresse Zcash invalide");
        return Ok((text, parsed));
    }
    Ok((text, parsed))
}

/// The address kinds written in Bech32 or Bech32m: Sapling, unified, TEX.
struct Bech32Encoded;

impl TryFromAddress for Bech32Encoded {
    type Error = std::convert::Infallible;

    fn try_from_sapling(
        _net: NetworkType,
        _data: [u8; 43],
    ) -> Result<Self, ConversionError<Self::Error>> {
        Ok(Self)
    }

    fn try_from_unified(
        _net: NetworkType,
        _data: zcash_address::unified::Address,
    ) -> Result<Self, ConversionError<Self::Error>> {
        Ok(Self)
    }

    fn try_from_tex(
        _net: NetworkType,
        _data: [u8; 20],
    ) -> Result<Self, ConversionError<Self::Error>> {
        Ok(Self)
    }
}

/// BIP 173: the data is carried in 5-bit groups, and an incomplete group at the end
/// "MUST be 4 bits or less, MUST be all zeroes". `text` is a Bech32 or Bech32m string
/// that already passed its checksum (6 characters after the data).
fn bech32_padding_is_canonical(text: &str) -> bool {
    const CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let Some((_, data)) = text.rsplit_once('1') else {
        return false;
    };
    let Some(groups) = data.len().checked_sub(6) else {
        return false;
    };
    let padding = groups * 5 % 8;
    let last = data.as_bytes()[..groups]
        .last()
        .and_then(|c| CHARSET.iter().position(|x| x == c));
    match last {
        Some(value) => padding <= 4 && value & ((1 << padding) - 1) == 0,
        None => false,
    }
}

/// Recipient entered by the user: a mainnet t1…, t3… or tex1… address.
pub fn parse_recipient(address: &str) -> Result<Recipient> {
    let (_, parsed) = canonical_address(address)?;
    parsed
        .convert_if_network::<Recipient>(NetworkType::Main)
        .map_err(|e| match e {
            ConversionError::User(message) => anyhow!(message),
            ConversionError::IncorrectNetwork { .. } => {
                anyhow!("adresse Zcash d'un autre réseau (test) — refusée")
            }
            ConversionError::Unsupported(_) => anyhow!("type d'adresse Zcash non pris en charge"),
        })
}

/// Output script of a P2PKH address (to recognize its outputs).
fn p2pkh_script(hash160: &[u8; 20]) -> Vec<u8> {
    let mut script = vec![0x76, 0xa9, 0x14];
    script.extend_from_slice(hash160);
    script.extend_from_slice(&[0x88, 0xac]);
    script
}

fn script_from_bytes(bytes: Vec<u8>) -> Script {
    Script(zcash_script::script::Code(bytes))
}

// --- lightwalletd (gRPC) --------------------------------------------------------

mod proto {
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Empty {}

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct LightdInfo {
        #[prost(string, tag = "1")]
        pub version: String,
        #[prost(string, tag = "4")]
        pub chain_name: String,
        #[prost(string, tag = "6")]
        pub consensus_branch_id: String,
        #[prost(uint64, tag = "7")]
        pub block_height: u64,
        #[prost(uint64, tag = "17")]
        pub upgrade_height: u64,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct AddressList {
        #[prost(string, repeated, tag = "1")]
        pub addresses: Vec<String>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Balance {
        #[prost(int64, tag = "1")]
        pub value_zat: i64,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct GetAddressUtxosArg {
        #[prost(string, repeated, tag = "1")]
        pub addresses: Vec<String>,
        #[prost(uint64, tag = "2")]
        pub start_height: u64,
        #[prost(uint32, tag = "3")]
        pub max_entries: u32,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct GetAddressUtxosReply {
        #[prost(bytes = "vec", tag = "1")]
        pub txid: Vec<u8>,
        #[prost(int32, tag = "2")]
        pub index: i32,
        #[prost(bytes = "vec", tag = "3")]
        pub script: Vec<u8>,
        #[prost(int64, tag = "4")]
        pub value_zat: i64,
        #[prost(uint64, tag = "5")]
        pub height: u64,
        #[prost(string, tag = "6")]
        pub address: String,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct GetAddressUtxosReplyList {
        #[prost(message, repeated, tag = "1")]
        pub address_utxos: Vec<GetAddressUtxosReply>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct RawTransaction {
        #[prost(bytes = "vec", tag = "1")]
        pub data: Vec<u8>,
        #[prost(uint64, tag = "2")]
        pub height: u64,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct SendResponse {
        #[prost(int32, tag = "1")]
        pub error_code: i32,
        #[prost(string, tag = "2")]
        pub error_message: String,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct BlockId {
        #[prost(uint64, tag = "1")]
        pub height: u64,
        #[prost(bytes = "vec", tag = "2")]
        pub hash: Vec<u8>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct BlockRange {
        #[prost(message, optional, tag = "1")]
        pub start: Option<BlockId>,
        #[prost(message, optional, tag = "2")]
        pub end: Option<BlockId>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct TransparentAddressBlockFilter {
        #[prost(string, tag = "1")]
        pub address: String,
        #[prost(message, optional, tag = "2")]
        pub range: Option<BlockRange>,
    }

    /// `CompactBlock` reduced to its timestamp (the other fields are ignored).
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct CompactBlockTime {
        #[prost(uint32, tag = "5")]
        pub time: u32,
    }
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("démarrage du client Zcash impossible")
}

async fn connect(server: &'static str) -> Result<tonic::transport::Channel> {
    let tls = tonic::transport::ClientTlsConfig::new().with_webpki_roots();
    tonic::transport::Channel::from_static(server)
        .tls_config(tls)?
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(30))
        .connect()
        .await
        .with_context(|| format!("serveur Zcash {server} injoignable"))
}

fn method_path(method: &str) -> Result<tonic::codegen::http::uri::PathAndQuery> {
    tonic::codegen::http::uri::PathAndQuery::try_from(format!("{SERVICE}/{method}"))
        .map_err(|e| anyhow!("chemin gRPC invalide : {e}"))
}

async fn unary<Q, R>(
    channel: tonic::transport::Channel,
    method: &str,
    request: Q,
) -> Result<R, tonic::Status>
where
    Q: prost::Message + Send + Sync + 'static,
    R: prost::Message + Default + Send + Sync + 'static,
{
    let mut grpc = tonic::client::Grpc::new(channel);
    grpc.ready()
        .await
        .map_err(|e| tonic::Status::unavailable(e.to_string()))?;
    let path = method_path(method).map_err(|e| tonic::Status::internal(e.to_string()))?;
    let codec: tonic_prost::ProstCodec<Q, R> = tonic_prost::ProstCodec::default();
    grpc.unary(tonic::Request::new(request), path, codec)
        .await
        .map(tonic::Response::into_inner)
}

async fn server_stream<Q, R>(
    channel: tonic::transport::Channel,
    method: &str,
    request: Q,
    limit: usize,
) -> Result<Vec<R>, tonic::Status>
where
    Q: prost::Message + Send + Sync + 'static,
    R: prost::Message + Default + Send + Sync + 'static,
{
    let mut grpc = tonic::client::Grpc::new(channel);
    grpc.ready()
        .await
        .map_err(|e| tonic::Status::unavailable(e.to_string()))?;
    let path = method_path(method).map_err(|e| tonic::Status::internal(e.to_string()))?;
    let codec: tonic_prost::ProstCodec<Q, R> = tonic_prost::ProstCodec::default();
    let mut stream = grpc
        .server_streaming(tonic::Request::new(request), path, codec)
        .await?
        .into_inner();
    let mut out = Vec::new();
    while let Some(message) = stream.message().await? {
        out.push(message);
        if out.len() > limit {
            out.remove(0);
        }
    }
    Ok(out)
}

/// Only the first messages of a stream (the rest is not read).
async fn server_stream_first<Q, R>(
    channel: tonic::transport::Channel,
    method: &str,
    request: Q,
    count: usize,
) -> Result<Vec<R>, tonic::Status>
where
    Q: prost::Message + Send + Sync + 'static,
    R: prost::Message + Default + Send + Sync + 'static,
{
    let mut grpc = tonic::client::Grpc::new(channel);
    grpc.ready()
        .await
        .map_err(|e| tonic::Status::unavailable(e.to_string()))?;
    let path = method_path(method).map_err(|e| tonic::Status::internal(e.to_string()))?;
    let codec: tonic_prost::ProstCodec<Q, R> = tonic_prost::ProstCodec::default();
    let mut stream = grpc
        .server_streaming(tonic::Request::new(request), path, codec)
        .await?
        .into_inner();
    let mut out = Vec::new();
    while out.len() < count {
        match stream.message().await? {
            Some(message) => out.push(message),
            None => break,
        }
    }
    Ok(out)
}

/// A server error, either transient (try the next one) or final.
fn retryable(status: &tonic::Status) -> bool {
    matches!(
        status.code(),
        tonic::Code::Unavailable
            | tonic::Code::DeadlineExceeded
            | tonic::Code::Unknown
            | tonic::Code::Internal
            | tonic::Code::ResourceExhausted
    )
}

/// Unary call, failing over to the next server if one does not answer.
fn call<Q, R>(method: &str, request: Q) -> Result<R>
where
    Q: prost::Message + Clone + Send + Sync + 'static,
    R: prost::Message + Default + Send + Sync + 'static,
{
    runtime()?.block_on(async {
        let mut last = anyhow!("aucun serveur Zcash joignable");
        for server in SERVERS {
            match connect(server).await {
                Ok(channel) => match unary(channel, method, request.clone()).await {
                    Ok(response) => return Ok(response),
                    Err(status) if retryable(&status) => {
                        last = anyhow!("serveur Zcash {server} : {}", status.message())
                    }
                    Err(status) => bail!("serveur Zcash : {}", status.message()),
                },
                Err(e) => last = e,
            }
        }
        Err(last)
    })
}

fn call_stream<Q, R>(method: &str, request: Q, limit: usize) -> Result<Vec<R>>
where
    Q: prost::Message + Clone + Send + Sync + 'static,
    R: prost::Message + Default + Send + Sync + 'static,
{
    runtime()?.block_on(async {
        let mut last = anyhow!("aucun serveur Zcash joignable");
        for server in SERVERS {
            match connect(server).await {
                Ok(channel) => match server_stream(channel, method, request.clone(), limit).await {
                    Ok(response) => return Ok(response),
                    Err(status) if retryable(&status) => {
                        last = anyhow!("serveur Zcash {server} : {}", status.message())
                    }
                    Err(status) => bail!("serveur Zcash : {}", status.message()),
                },
                Err(e) => last = e,
            }
        }
        Err(last)
    })
}

/// Transparent address in a form lightwalletd can read (t1 / t3; a TEX address is
/// queried in its t1 form).
pub fn transparent_address(recipient: &Recipient) -> String {
    match recipient {
        Recipient::P2pkh(h) => p2pkh_address(h),
        Recipient::P2sh(h) => ZcashAddress::from_transparent_p2sh(NetworkType::Main, *h).encode(),
    }
}

/// Activity of an address: (holds funds, already has transactions).
pub fn address_activity(address: &str) -> Result<(bool, bool)> {
    if balance(address)? > 0 {
        return Ok((true, true));
    }
    let tip = chain_info()?.height;
    let filter = proto::TransparentAddressBlockFilter {
        address: address.to_string(),
        range: Some(proto::BlockRange {
            start: Some(proto::BlockId {
                height: 1,
                hash: vec![],
            }),
            end: Some(proto::BlockId {
                height: u64::from(tip),
                hash: vec![],
            }),
        }),
    };
    let first: Vec<proto::RawTransaction> = runtime()?.block_on(async {
        let mut last = anyhow!("aucun serveur Zcash joignable");
        for server in SERVERS {
            match connect(server).await {
                Ok(channel) => {
                    match server_stream_first(channel, "GetTaddressTxids", filter.clone(), 1).await
                    {
                        Ok(found) => return Ok(found),
                        Err(status) => {
                            last = anyhow!("serveur Zcash {server} : {}", status.message())
                        }
                    }
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    })?;
    Ok((false, !first.is_empty()))
}

/// What a server announces of its chain.
pub struct ChainInfo {
    /// The last block, and the consensus branch it belongs to.
    pub height: u32,
    pub branch_id: u32,
    /// First block of the next network upgrade, 0 when none is planned.
    pub next_upgrade: u64,
}

impl ChainInfo {
    /// The fields of `GetLightdInfo`; the branch is in hexadecimal.
    pub(crate) fn announced(height: u64, branch_id: &str, next_upgrade: u64) -> Result<Self> {
        Ok(ChainInfo {
            height: u32::try_from(height).context("hauteur hors limites")?,
            branch_id: u32::from_str_radix(branch_id.trim_start_matches("0x"), 16)
                .context("branche de consensus illisible")?,
            next_upgrade,
        })
    }

    /// Height of the next block and its consensus branch on the network of `params`: what a
    /// transaction made now must target. Refused if this version does not know the branch of
    /// the last block, or if the next one is the first of an upgrade it does not know.
    pub(crate) fn next_block<P: Parameters>(&self, params: &P) -> Result<(u32, BranchId)> {
        let branch_at = |height| BranchId::for_height(params, BlockHeight::from_u32(height));
        let target = self
            .height
            .checked_add(1)
            .context("hauteur de chaîne Zcash hors limites")?;
        let (last, next) = (branch_at(self.height), branch_at(target));
        ensure!(
            u32::from(last) == self.branch_id,
            "le réseau Zcash a changé de version (branche {:08x}, l'app connaît {:08x}) — mettez l'app à jour avant d'envoyer",
            self.branch_id,
            u32::from(last)
        );
        ensure!(
            self.next_upgrade != u64::from(target) || next != last,
            "le réseau Zcash change de version au prochain bloc — mettez l'app à jour avant d'envoyer"
        );
        Ok((target, next))
    }
}

pub fn chain_info() -> Result<ChainInfo> {
    let info: proto::LightdInfo = call("GetLightdInfo", proto::Empty {})?;
    ensure!(
        info.chain_name == "main",
        "le serveur Zcash répond pour un autre réseau ({})",
        info.chain_name
    );
    ChainInfo::announced(
        info.block_height,
        &info.consensus_branch_id,
        info.upgrade_height,
    )
}

/// Confirmed transparent balance of `address`, in zatoshis.
pub fn balance(address: &str) -> Result<u64> {
    let balance: proto::Balance = call(
        "GetTaddressBalance",
        proto::AddressList {
            addresses: vec![address.to_string()],
        },
    )?;
    u64::try_from(balance.value_zat).context("solde Zcash négatif")
}

/// Unspent output.
#[derive(Clone, Debug, PartialEq)]
pub struct Utxo {
    /// Transaction identifier, in on-chain byte order.
    pub txid: [u8; 32],
    pub index: u32,
    pub script: Vec<u8>,
    pub value: u64,
    pub height: u64,
}

pub fn utxos(address: &str) -> Result<Vec<Utxo>> {
    let list: proto::GetAddressUtxosReplyList = call(
        "GetAddressUtxos",
        proto::GetAddressUtxosArg {
            addresses: vec![address.to_string()],
            start_height: 0,
            max_entries: 0,
        },
    )?;
    list.address_utxos
        .into_iter()
        .map(|u| {
            Ok(Utxo {
                txid: u
                    .txid
                    .as_slice()
                    .try_into()
                    .map_err(|_| anyhow!("identifiant de transaction Zcash invalide"))?,
                index: u32::try_from(u.index).context("index de sortie invalide")?,
                script: u.script,
                value: u64::try_from(u.value_zat).context("montant négatif")?,
                height: u.height,
            })
        })
        .collect()
}

/// Answer of a node that already has THIS transaction (queued, in the mempool or
/// mined): it is on the network. The word "already" is not enough: "another
/// transaction in the mempool has already spent some of its inputs" is a refusal, and
/// this transaction will never be sent (see `refusal`).
pub(crate) fn already_known(message: &str) -> bool {
    let message = message.to_ascii_lowercase();
    message.contains("committed to the best chain")
        || (message.contains("already") && !message.contains("already spent"))
}

/// Shown when an earlier payment, not mined yet, spends the same outputs. The list of
/// unspent outputs only follows the blocks, so a second send made too soon picks the
/// same ones. Once the first is mined the second can never be, so it is safe to start
/// again.
pub const STILL_WAITING: &str = "ces ZEC servent déjà à un paiement précédent qui attend encore son bloc : ce nouvel envoi est refusé. Attendez que le précédent soit confirmé, puis recommencez";

/// End of any other refusal, before the identifier. A Zebra node keeps what it is given
/// and tries it again after each of the next five blocks, even when it answered with a
/// refusal (`zebra-rpc/src/queue.rs`): a send refused now can still go out a little
/// later, next to the one made to replace it.
pub const REFUSED_FOR_NOW: &str = " — un serveur peut encore la retenter : vérifiez l'historique dans quelques minutes avant de recommencer";

/// What to say of a transaction the network refused.
fn refusal(message: &str, txid: &str) -> anyhow::Error {
    let text = message.to_ascii_lowercase();
    // Zebra's words, then zcashd's.
    if text.contains("already spent") || text.contains("txn-mempool-conflict") {
        return anyhow!(STILL_WAITING);
    }
    anyhow!(
        "transaction Zcash refusée par le réseau : {message}{REFUSED_FOR_NOW} (identifiant {txid})"
    )
}

/// Broadcasts a signed transaction and returns its identifier (display form). Moves
/// to the next server only if the CONNECTION fails: once connected, the transaction
/// may have been received, and sending it elsewhere would only get an "already
/// queued" (observed: Zebra waits for a transaction's inputs before answering, and
/// a retry after the timeout hits the same transaction).
pub fn broadcast(raw: &[u8], txid: &str) -> Result<String> {
    let request = proto::RawTransaction {
        data: raw.to_vec(),
        height: 0,
    };
    runtime()?.block_on(async {
        let mut last = anyhow!("aucun serveur Zcash joignable");
        for server in SERVERS {
            let channel = match connect(server).await {
                Ok(channel) => channel,
                Err(e) => {
                    last = e;
                    continue;
                }
            };
            return match unary::<_, proto::SendResponse>(channel, "SendTransaction", request).await {
                Ok(response) if response.error_code == 0 || already_known(&response.error_message) => Ok(txid.to_string()),
                Ok(response) => Err(refusal(&response.error_message, txid)),
                Err(status) if status.code() == tonic::Code::DeadlineExceeded => Err(anyhow!(
                    "transaction Zcash envoyée ({txid}) mais pas encore acceptée par le réseau — vérifiez l'historique dans quelques minutes avant de recommencer"
                )),
                // Channel open, request sent: without a clear answer, it may have been broadcast
                // (see `wallet_flow::maybe_sent`).
                Err(_) => Err(crate::wallet_flow::maybe_sent(txid)),
            };
        }
        Err(last)
    })
}

// --- Sending -------------------------------------------------------------------

/// Serialized size of a P2PKH output (value, length, 25-byte script).
const P2PKH_OUTPUT_SIZE: u64 = 34;

/// ZIP-317 fee for a transparent P2PKH transaction: one action per input (150
/// bytes) or per output (34 bytes at most), whichever is larger, 2 at minimum.
pub fn zip317_fee(inputs: usize, outputs: usize) -> u64 {
    zip317_fee_with_memo(inputs, outputs, None)
}

/// Like `zip317_fee`, plus an OP_RETURN output of `memo_len` bytes: ZIP-317 counts
/// transparent outputs by SIZE (34 bytes per action), so a 55-byte memo (66-byte
/// output) weighs two actions.
pub fn zip317_fee_with_memo(inputs: usize, outputs: usize, memo_len: Option<usize>) -> u64 {
    let output_size = outputs as u64 * P2PKH_OUTPUT_SIZE
        + memo_len.map_or(0, crate::btc_tx::op_return_output_size);
    MARGINAL_FEE * GRACE_ACTIONS.max((inputs as u64).max(output_size.div_ceil(P2PKH_OUTPUT_SIZE)))
}

/// A prepared send: what is shown in the confirmation dialog, then signed.
#[derive(Clone, Debug, PartialEq)]
pub struct SendPlan {
    pub inputs: Vec<Utxo>,
    pub amount: u64,
    pub fee: u64,
    /// Change back to our own address (0: no change output).
    pub change: u64,
    /// Memo of a swap deposit (Maya), as a zero-value OP_RETURN output after the
    /// change, in the order Maya requires (vault, change, memo).
    pub memo: Option<Vec<u8>>,
}

/// Picks the outputs to spend (largest first) for `amount` zatoshis, including the
/// ZIP-317 fee. Change below `DUST_CHANGE` goes to the fee. Pure function.
pub fn plan_send(utxos: Vec<Utxo>, amount: u64) -> Result<SendPlan> {
    plan(utxos, amount, None)
}

/// Swap deposit: like `plan_send`, with the memo (80 bytes at most, the limit of a
/// standard OP_RETURN output) counted in the fee.
pub fn plan_deposit(utxos: Vec<Utxo>, amount: u64, memo: &[u8]) -> Result<SendPlan> {
    ensure!(
        memo.len() <= 80,
        "memo d'échange trop long pour une sortie OP_RETURN ({} octets, 80 au plus)",
        memo.len()
    );
    plan(utxos, amount, Some(memo.to_vec()))
}

fn plan(mut utxos: Vec<Utxo>, amount: u64, memo: Option<Vec<u8>>) -> Result<SendPlan> {
    ensure!(amount > 0, "montant nul");
    utxos.sort_by_key(|u| std::cmp::Reverse(u.value));
    let available: u64 = utxos.iter().map(|u| u.value).sum();
    let memo_len = memo.as_ref().map(Vec::len);
    let mut inputs = Vec::new();
    let mut total: u64 = 0;
    for utxo in utxos.into_iter().take(MAX_INPUTS) {
        total = total
            .checked_add(utxo.value)
            .context("montant hors limites")?;
        inputs.push(utxo);
        let fee_with_change = zip317_fee_with_memo(inputs.len(), 2, memo_len);
        let fee_without = zip317_fee_with_memo(inputs.len(), 1, memo_len);
        if total >= amount + fee_with_change && total - amount - fee_with_change >= DUST_CHANGE {
            return Ok(SendPlan {
                inputs,
                amount,
                fee: fee_with_change,
                change: total - amount - fee_with_change,
                memo,
            });
        }
        if total >= amount + fee_without {
            // No change (or dust, added to the fee).
            return Ok(SendPlan {
                inputs,
                amount,
                fee: total - amount,
                change: 0,
                memo,
            });
        }
    }
    bail!(
        "ZEC insuffisants : {} disponibles, {} demandés + frais du réseau",
        format_zec(available),
        format_zec(amount)
    )
}

/// Largest amount that can be sent in one output, with no change: the best choice
/// among the k largest outputs (each one adds ZIP-317 fees; an output smaller than
/// what it costs is left out).
pub fn max_amount(utxos: &[Utxo]) -> Result<u64> {
    max_amount_with_memo(utxos, None)
}

/// Like `max_amount`, with an extra OP_RETURN output of `memo_len` bytes (Maya
/// deposit: the memo may cost one more ZIP-317 action).
pub fn max_amount_with_memo(utxos: &[Utxo], memo_len: Option<usize>) -> Result<u64> {
    let mut values: Vec<u64> = utxos.iter().map(|u| u.value).collect();
    values.sort_unstable_by(|a, b| b.cmp(a));
    let (mut total, mut best) = (0u64, 0u64);
    for (index, value) in values.iter().take(MAX_INPUTS).enumerate() {
        total = total.saturating_add(*value);
        best = best.max(total.saturating_sub(zip317_fee_with_memo(index + 1, 1, memo_len)));
    }
    ensure!(
        best > 0,
        "ZEC insuffisants pour couvrir les frais du réseau"
    );
    Ok(best)
}

pub fn format_zec(zat: u64) -> String {
    format!("{}.{:08}", zat / 100_000_000, zat % 100_000_000)
}

/// Authorization for an unsigned transparent transaction (shielded bundles are
/// always absent).
struct TransparentOnly;

impl Authorization for TransparentOnly {
    type TransparentAuth = zcash_transparent::builder::Unauthorized<Zatoshis>;
    type SaplingAuth = sapling_crypto::bundle::Authorized;
    type OrchardAuth = orchard::bundle::Authorized;
}

/// Height of the next Mainnet block and its consensus branch (see
/// `ChainInfo::next_block`).
pub fn next_block() -> Result<(u32, BranchId)> {
    chain_info()?.next_block(&MainNetwork)
}

/// A shielded or FROST send is prepared from this device's copy of the chain, for its next
/// block: `prepared` must be the branch of the network's next block. Asked before the send
/// is confirmed: for another branch it could only be refused, and the notes it spends would
/// stay locked until it expires.
pub(crate) fn check_prepared(prepared: BranchId, next: BranchId) -> Result<()> {
    ensure!(
        prepared == next,
        "le réseau Zcash vient de changer de version — attendez la fin de la synchronisation, puis recommencez"
    );
    Ok(())
}

/// Signed transaction: bytes and identifier (display form).
pub struct SignedTx {
    pub raw: Vec<u8>,
    pub txid: String,
}

/// Builds and signs the transaction for a prepared send, following the official
/// builder's sequence: transparent bundle, transaction data for the branch's
/// version, ZIP-244 digest for each input, signatures.
pub fn build_signed(
    plan: &SendPlan,
    key: &k256::ecdsa::SigningKey,
    own_hash160: &[u8; 20],
    recipient: &Recipient,
    target_height: u32,
    branch: BranchId,
) -> Result<SignedTx> {
    build_signed_with_sighashes(plan, key, own_hash160, recipient, target_height, branch)
        .map(|(tx, _)| tx)
}

/// Like `build_signed`, with the signed digest of each input (checked by the
/// official script interpreter in the tests).
fn build_signed_with_sighashes(
    plan: &SendPlan,
    key: &k256::ecdsa::SigningKey,
    own_hash160: &[u8; 20],
    recipient: &Recipient,
    target_height: u32,
    branch: BranchId,
) -> Result<(SignedTx, Vec<[u8; 32]>)> {
    let mut signing = TransparentSigningSet::new();
    let secret = secp256k1::SecretKey::from_secret_bytes(key.to_bytes().into())
        .context("clé Zcash invalide")?;
    let pubkey = signing.add_key(secret);
    let own_script = p2pkh_script(own_hash160);

    let mut builder = TransparentBuilder::empty();
    for utxo in &plan.inputs {
        ensure!(
            utxo.script == own_script,
            "une sortie à dépenser n'appartient pas à cette adresse — envoi refusé"
        );
        let coin = TxOut::new(
            Zatoshis::from_u64(utxo.value).map_err(|_| anyhow!("montant hors limites"))?,
            script_from_bytes(utxo.script.clone()),
        );
        builder
            .add_p2pkh_input(pubkey, OutPoint::new(utxo.txid, utxo.index), coin)
            .map_err(|e| anyhow!("entrée Zcash refusée : {e:?}"))?;
    }
    let zat = |v: u64| Zatoshis::from_u64(v).map_err(|_| anyhow!("montant hors limites"));
    builder
        .add_output(&recipient.address(), zat(plan.amount)?)
        .map_err(|e| anyhow!("sortie Zcash refusée : {e:?}"))?;
    if plan.change > 0 {
        builder
            .add_output(
                &TransparentAddress::PublicKeyHash(*own_hash160),
                zat(plan.change)?,
            )
            .map_err(|e| anyhow!("sortie Zcash refusée : {e:?}"))?;
    }
    if let Some(memo) = &plan.memo {
        // A zero-value OP_RETURN output carrying the memo, as zcash_primitives'
        // builder writes it (at most 80 bytes, the relay limit).
        ensure!(
            memo.len() <= 80,
            "memo Zcash trop long ({} octets)",
            memo.len()
        );
        let script = zcash_script::script::Component(vec![
            zcash_script::op::RETURN,
            zcash_script::op::push_value(memo).context("memo Zcash refusé")?,
        ]);
        builder.add_script_output(&script, Zatoshis::ZERO);
    }
    let inputs_total: u64 = plan.inputs.iter().map(|u| u.value).sum();
    ensure!(
        inputs_total == plan.amount + plan.fee + plan.change,
        "envoi Zcash incohérent (entrées ≠ montant + frais + monnaie)"
    );
    let bundle = builder.build().context("transaction Zcash vide")?;

    // Validity: the official builder's default delta for the branch, about 50 minutes
    // (40 blocks of 75 s, 120 blocks of 25 s from NU7). `target_height` follows the
    // height announced by the server: an absurd one is refused here rather than
    // wrapped around into an expiry already in the past.
    let expiry = BlockHeight::from_u32(
        target_height
            .checked_add(default_tx_expiry_delta(branch))
            .context("hauteur de chaîne Zcash hors limites")?,
    );
    let version = TxVersion::suggested_for_branch(branch);
    let unauthed: TransactionData<TransparentOnly> = if version == TxVersion::V6 {
        TransactionData::from_parts_v6(branch, 0, expiry, Some(bundle), None, None, None)
    } else {
        TransactionData::from_parts(version, branch, 0, expiry, Some(bundle), None, None, None)
            .map_err(|e| anyhow!("transaction Zcash invalide : {e:?}"))?
    };
    let unsigned = unauthed
        .transparent_bundle()
        .context("transaction Zcash sans entrées")?
        .clone();
    let precomputed = PrecomputedSighashData::new(unauthed, &())
        .map_err(|e| anyhow!("signature Zcash impossible : {e:?}"))?;
    let sighashes = std::cell::RefCell::new(Vec::new());
    let authorized = unsigned
        .try_apply_signatures(
            |input| {
                // P2PKH inputs only: a transaction before v7 has no PQ input.
                let SignableTransparentInput::Legacy(input) = input else {
                    bail!("entrée Zcash post-quantique inattendue");
                };
                let sighash = *precomputed
                    .signature_hash(&SignableInput::Transparent(input))
                    .map_err(|e| anyhow!("signature Zcash impossible : {e:?}"))?
                    .as_ref();
                sighashes.borrow_mut().push(sighash);
                Ok(sighash)
            },
            &signing,
            &NoPqKeys,
        )
        .map_err(|e| anyhow!("signature Zcash impossible : {e:?}"))?;
    let signed: TransactionData<Authorized> = if version == TxVersion::V6 {
        TransactionData::from_parts_v6(branch, 0, expiry, Some(authorized), None, None, None)
    } else {
        TransactionData::from_parts(
            version,
            branch,
            0,
            expiry,
            Some(authorized),
            None,
            None,
            None,
        )
        .map_err(|e| anyhow!("transaction Zcash invalide : {e:?}"))?
    };
    let tx = signed.freeze().context("transaction Zcash invalide")?;
    let mut raw = Vec::new();
    tx.write(&mut raw)
        .context("sérialisation de la transaction Zcash impossible")?;
    Ok((
        SignedTx {
            raw,
            txid: tx.txid().to_string(),
        },
        sighashes.into_inner(),
    ))
}

// --- History -------------------------------------------------------------------

/// A history transaction: net amount for the address (positive: received).
#[derive(Clone, Debug, PartialEq)]
pub struct HistoryTx {
    pub txid: String,
    pub height: u64,
    pub net_zat: i128,
    pub time: Option<i64>,
}

/// History of an address.
#[derive(Clone, Debug, PartialEq)]
pub struct History {
    /// Newest first, at most `HISTORY_LIMIT`.
    pub entries: Vec<HistoryTx>,
    /// How many transactions of the address this version cannot read, so that the list
    /// does not pass for complete (see `net_amounts`).
    pub unreadable: usize,
}

/// Identifier, height and net amount of a transaction.
type NetAmount = (String, u64, i128);

/// Balance sheet of the `raw` transactions (increasing height) for `hash160`:
/// received = outputs to the address; sent = inputs spending an output of the
/// address seen earlier in the same list. Also returns how many could not be read:
/// from version 5 on, a transaction names its own consensus branch, and the library
/// refuses one it does not know. After the next network upgrade, a single payment must
/// not hide all the others. Pure function.
pub fn net_amounts(raw: &[(Vec<u8>, u64)], hash160: &[u8; 20]) -> Result<(Vec<NetAmount>, usize)> {
    let own_script = p2pkh_script(hash160);
    let mut own_outputs: std::collections::HashMap<([u8; 32], u32), u64> =
        std::collections::HashMap::new();
    let mut out = Vec::new();
    let mut unreadable = 0;
    for (data, height) in raw {
        let branch = BranchId::for_height(
            &MainNetwork,
            BlockHeight::from_u32(u32::try_from(*height).unwrap_or(u32::MAX).max(1)),
        );
        let Ok(tx) = Transaction::read(&data[..], branch) else {
            unreadable += 1;
            continue;
        };
        let txid = tx.txid();
        let mut net: i128 = 0;
        if let Some(bundle) = tx.transparent_bundle() {
            for input in bundle.vin() {
                let prevout = input.prevout();
                if let Some(value) = own_outputs.remove(&(*prevout.hash(), prevout.n())) {
                    net -= i128::from(value);
                }
            }
            for (n, output) in bundle.vout().iter().enumerate() {
                let mut script = Vec::new();
                write_script(&mut script, output.script_pubkey())?;
                // `write_script` prefixes the length (one byte for a P2PKH script).
                if script.get(1..) == Some(own_script.as_slice()) {
                    let value = u64::from(output.value());
                    net += i128::from(value);
                    own_outputs.insert((*txid.as_ref(), n as u32), value);
                }
            }
        }
        out.push((txid.to_string(), *height, net));
    }
    Ok((out, unreadable))
}

/// Latest transactions of the address (at most `HISTORY_LIMIT`), newest first, with
/// their block time.
pub fn history(address: &str, hash160: &[u8; 20]) -> Result<History> {
    let tip = chain_info()?.height;
    let filter = proto::TransparentAddressBlockFilter {
        address: address.to_string(),
        range: Some(proto::BlockRange {
            start: Some(proto::BlockId {
                height: 1,
                hash: vec![],
            }),
            end: Some(proto::BlockId {
                height: u64::from(tip),
                hash: vec![],
            }),
        }),
    };
    // The whole history is read (amounts sent are recovered from outputs received
    // earlier); only the latest are kept afterwards.
    let raw: Vec<proto::RawTransaction> = call_stream("GetTaddressTxids", filter, usize::MAX - 1)?;
    let mut txs: Vec<(Vec<u8>, u64)> = raw.into_iter().map(|t| (t.data, t.height)).collect();
    txs.sort_by_key(|(_, height)| {
        if *height == 0 || *height == u64::MAX {
            u64::MAX
        } else {
            *height
        }
    });
    let (mut entries, unreadable) = net_amounts(&txs, hash160)?;
    entries.reverse();
    entries.truncate(HISTORY_LIMIT);
    let mut times: std::collections::HashMap<u64, Option<i64>> = std::collections::HashMap::new();
    let entries = entries
        .into_iter()
        .map(|(txid, height, net_zat)| {
            let confirmed = height != 0 && height != u64::MAX;
            let time = if confirmed {
                *times
                    .entry(height)
                    .or_insert_with(|| block_time(height).ok())
            } else {
                None
            };
            HistoryTx {
                txid,
                height: if confirmed { height } else { 0 },
                net_zat,
                time,
            }
        })
        .collect();
    Ok(History {
        entries,
        unreadable,
    })
}

fn block_time(height: u64) -> Result<i64> {
    let block: proto::CompactBlockTime = call(
        "GetBlock",
        proto::BlockId {
            height,
            hash: vec![],
        },
    )?;
    Ok(i64::from(block.time))
}

#[cfg(test)]
mod tests {
    use super::*;
    use zcash_keys::keys::transparent::{AccountPrivKey, NonHardenedChildIndex};
    use zcash_primitives::transaction::fees::transparent::InputSize;
    use zcash_primitives::transaction::fees::FeeRule as _;

    /// Test seed (no funds): never a real wallet's seed.
    const SEED: [u8; 32] = [0x5a; 32];

    /// The consensus branch of no version of the network.
    const UNKNOWN_BRANCH: u32 = 0x1234_5678;

    fn own() -> (k256::ecdsa::SigningKey, [u8; 20]) {
        crate::derivation::derive_zec_key(&SEED, 0).unwrap()
    }

    fn utxo(value: u64, tag: u8, hash160: &[u8; 20]) -> Utxo {
        Utxo {
            txid: [tag; 32],
            index: 1,
            script: p2pkh_script(hash160),
            value,
            height: 100,
        }
    }

    #[test]
    fn max_amount_leaves_exactly_the_zip317_fee() {
        let h = [7u8; 20];
        let utxos = vec![
            utxo(300_000, 1, &h),
            utxo(200_000, 2, &h),
            utxo(100_000, 3, &h),
        ];
        let max = max_amount(&utxos).unwrap();
        assert_eq!(max, 600_000 - zip317_fee(3, 1));
        let plan = plan_send(utxos, max).unwrap();
        assert_eq!(
            (plan.inputs.len(), plan.change, plan.fee),
            (3, 0, zip317_fee(3, 1))
        );
        // An output smaller than the fee it adds: left out.
        let with_dust = vec![utxo(300_000, 1, &h), utxo(200_000, 2, &h), utxo(600, 3, &h)];
        assert_eq!(max_amount(&with_dust).unwrap(), 500_000 - zip317_fee(2, 1));
        assert!(
            max_amount(&[utxo(1_500, 1, &h)]).is_err(),
            "moins que les frais minimaux"
        );
        // Maya deposit (80-byte memo): the maximum counts the memo's action and passes
        // deposit preparation; a plain send's maximum does not.
        let two = vec![utxo(300_000, 1, &h), utxo(200_000, 2, &h)];
        let with_memo = max_amount_with_memo(&two, Some(80)).unwrap();
        assert!(with_memo < max_amount(&two).unwrap());
        assert!(plan_deposit(two.clone(), with_memo, &[0; 80]).is_ok());
        assert!(plan_deposit(two.clone(), max_amount(&two).unwrap(), &[0; 80]).is_err());
    }

    /// Our derivation (m/44'/133'/0'/0/i) gives the same key as the official library
    /// (`AccountPrivKey`, account 0, external chain).
    #[test]
    fn derivation_matches_the_official_library() {
        for index in [0, 3] {
            let (ours, hash160) = crate::derivation::derive_zec_key(&SEED, index).unwrap();
            let account =
                AccountPrivKey::from_seed(&MainNetwork, &SEED, zip32::AccountId::ZERO).unwrap();
            let official = account
                .derive_external_secret_key(NonHardenedChildIndex::from_index(index).unwrap())
                .unwrap();
            assert_eq!(ours.to_bytes()[..], official.to_secret_bytes()[..]);
            assert!(p2pkh_address(&hash160).starts_with("t1"));
        }
    }

    #[test]
    fn recipients_transparent_only() {
        let (_, hash160) = own();
        assert_eq!(
            parse_recipient(&p2pkh_address(&hash160)).unwrap(),
            Recipient::P2pkh(hash160)
        );
        let p2sh = ZcashAddress::from_transparent_p2sh(NetworkType::Main, [1; 20]).encode();
        assert!(p2sh.starts_with("t3"));
        assert_eq!(parse_recipient(&p2sh).unwrap(), Recipient::P2sh([1; 20]));
        let tex = ZcashAddress::from_tex(NetworkType::Main, [2; 20]).encode();
        assert!(tex.starts_with("tex1"));
        assert_eq!(parse_recipient(&tex).unwrap(), Recipient::P2pkh([2; 20]));
        let sapling = ZcashAddress::from_sapling(NetworkType::Main, [3; 43]).encode();
        assert!(parse_recipient(&sapling)
            .unwrap_err()
            .to_string()
            .contains("protégée"));
        let testnet = ZcashAddress::from_transparent_p2pkh(NetworkType::Test, [4; 20]).encode();
        assert!(parse_recipient(&testnet)
            .unwrap_err()
            .to_string()
            .contains("autre réseau"));
        assert!(parse_recipient("t1notanaddress").is_err());
    }

    /// ZIP 320's decoding rules (2026-11-18), with its official vector
    /// (zcash-test-vectors `zip_0320.json`, first row): an all-uppercase address is
    /// read as its lower case form; mixed case, a Bech32 (not Bech32m) checksum and an
    /// extra padding group are refused. The library still accepts the last one,
    /// decoded to the same key hash (librustzcash #3223); it reads the upper case form
    /// itself since #3560.
    #[test]
    fn zip320_decoding_rules() {
        let tex = "tex10wur2u9clts5dcpu2vc6qg93uzyj7cca2xm732";
        let hash: [u8; 20] = hex::decode("7bb83570b8fae146e03c5331a020b1e0892f631d")
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(parse_recipient(tex).unwrap(), Recipient::P2pkh(hash));
        assert_eq!(
            parse_recipient("t1V9mnyk5Z5cTNMCkLbaDwSskgJZucTLdgW").unwrap(),
            Recipient::P2pkh(hash)
        );
        let upper = tex.to_ascii_uppercase();
        assert_eq!(parse_recipient(&upper).unwrap(), Recipient::P2pkh(hash));
        assert_eq!(canonical_address(&upper).unwrap().0, tex);
        for refused in [
            "tex10wur2u9CLTS5DCPU2VC6QG93UZYJ7CCA2XM732", // mixed case
            "tex10wur2u9clts5dcpu2vc6qg93uzyj7ccal6tj5g", // Bech32 checksum
            "tex10wur2u9clts5dcpu2vc6qg93uzyj7ccaq9meuxg", // 5 padding bits
            "tex10wur2u9clts5dcpu2vc6qg93uzyj7ccuepdfd",  // 19 bytes
        ] {
            assert!(parse_recipient(refused).is_err(), "{refused}");
        }
        // A Base58 address keeps its case: upper-casing it breaks it.
        assert!(parse_recipient("T1V9MNYK5Z5CTNMCKLBADWSSKGJZUCTLDGW").is_err());
    }

    /// The BIP 173 padding rule on the other Bech32 kinds, which the library does
    /// not apply (librustzcash #3223). Sapling: 43 bytes of 0x11 (69 groups, 1
    /// padding bit). Unified: the first mainnet address of the official
    /// unified_address.json vectors (zcash-test-vectors).
    #[test]
    fn bech32_padding_rule_on_sapling_and_unified_addresses() {
        let sapling =
            "zs1zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zx3shhc";
        let unified = "u1l8xunezsvhq8fgzfl7404m450nwnd76zshscn6nfys7vyz2ywyh4cc5daaq0c7q2su5lqfh23sp7fkf3kt27ve5948mzpfdvckzaect2jtte308mkwlycj2u0eac077wu70vqcetkxf";
        for good in [sapling, unified] {
            assert_eq!(canonical_address(good).unwrap().0, good);
            assert_eq!(
                canonical_address(&good.to_ascii_uppercase()).unwrap().0,
                good
            );
        }
        for refused in [
            // Padding bit set.
            "zs1zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3rm8yz22",
            "u1l8xunezsvhq8fgzfl7404m450nwnd76zshscn6nfys7vyz2ywyh4cc5daaq0c7q2su5lqfh23sp7fkf3kt27ve5948mzpfdvckzaect2jtte308mkwlycj2u0eac077wu70vp90lrmm",
            // An extra 5-bit group: 6 padding bits.
            "zs1zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zqdl5j9k",
            "u1l8xunezsvhq8fgzfl7404m450nwnd76zshscn6nfys7vyz2ywyh4cc5daaq0c7q2su5lqfh23sp7fkf3kt27ve5948mzpfdvckzaect2jtte308mkwlycj2u0eac077wu70vqqu0csrk",
        ] {
            assert!(ZcashAddress::try_from_encoded(refused).is_ok(), "library: {refused}");
            assert!(canonical_address(refused).is_err(), "{refused}");
        }
    }

    /// Fees identical to the official ZIP-317 rule.
    #[test]
    fn fees_match_the_official_zip317_rule() {
        let rule = fee_rule();
        for (inputs, outputs) in [(1, 1), (1, 2), (2, 2), (3, 2), (5, 1), (1, 4)] {
            let official = rule
                .fee_required(
                    &MainNetwork,
                    BlockHeight::from_u32(3_000_000),
                    vec![InputSize::STANDARD_P2PKH; inputs],
                    vec![34; outputs],
                    0,
                    0,
                    0,
                    0,
                )
                .unwrap();
            assert_eq!(
                zip317_fee(inputs, outputs),
                u64::from(official),
                "{inputs} entrées, {outputs} sorties"
            );
        }
        // With an OP_RETURN memo (Maya deposit), the output is counted by its size.
        for (inputs, outputs, memo) in [
            (1, 2, 55),
            (1, 1, 54),
            (2, 2, 65),
            (1, 2, 80),
            (3, 2, 10),
            (1, 2, 76),
        ] {
            let mut sizes = vec![34; outputs];
            sizes.push(crate::btc_tx::op_return_output_size(memo) as usize);
            let official = rule
                .fee_required(
                    &MainNetwork,
                    BlockHeight::from_u32(3_000_000),
                    vec![InputSize::STANDARD_P2PKH; inputs],
                    sizes,
                    0,
                    0,
                    0,
                    0,
                )
                .unwrap();
            assert_eq!(
                zip317_fee_with_memo(inputs, outputs, Some(memo)),
                u64::from(official),
                "{inputs} entrées, {outputs} sorties, memo {memo}"
            );
        }
    }

    #[test]
    fn plan_picks_inputs_and_handles_change() {
        let (_, h) = own();
        let coins = vec![
            utxo(20_000, 1, &h),
            utxo(100_000, 2, &h),
            utxo(50_000, 3, &h),
        ];
        let plan = plan_send(coins.clone(), 30_000).unwrap();
        assert_eq!(
            (plan.inputs.len(), plan.fee, plan.change),
            (1, 2_000, 68_000)
        );
        let plan = plan_send(coins.clone(), 95_000).unwrap();
        assert_eq!(
            (plan.inputs.len(), plan.fee, plan.change),
            (1, 2_000, 3_000)
        );
        // Dust change added to the fee.
        let plan = plan_send(vec![utxo(105_000, 4, &h)], 102_500).unwrap();
        assert_eq!((plan.fee, plan.change), (2_500, 0));
        assert!(plan_send(coins, 200_000)
            .unwrap_err()
            .to_string()
            .contains("insuffisants"));
    }

    /// Transaction built and then reread by the official library, with each signature
    /// validated by the official script interpreter (`zcash_script`, the one Zebra
    /// uses); a modified digest is refused.
    #[test]
    fn signed_transaction_is_valid_for_the_official_interpreter() {
        // v5 (NU6) and v6 (NU7, mainnet activation at 3,543,405).
        for target in [3_000_000, 3_543_405] {
            check_with_the_official_interpreter(target);
        }
    }

    fn check_with_the_official_interpreter(target: u32) {
        let (key, h) = own();
        let plan = plan_send(vec![utxo(150_000, 7, &h), utxo(40_000, 8, &h)], 160_000).unwrap();
        assert_eq!(plan.inputs.len(), 2);
        let branch = BranchId::for_height(&MainNetwork, BlockHeight::from_u32(target));
        let recipient = Recipient::P2pkh([9; 20]);
        let (signed, sighashes) =
            build_signed_with_sighashes(&plan, &key, &h, &recipient, target, branch).unwrap();
        let tx = Transaction::read(&signed.raw[..], branch).unwrap();
        assert_eq!(tx.txid().to_string(), signed.txid);
        let bundle = tx.transparent_bundle().unwrap();
        assert_eq!(bundle.vin().len(), 2);
        let values: Vec<u64> = bundle.vout().iter().map(|o| u64::from(o.value())).collect();
        assert_eq!(values, vec![160_000, plan.change]);
        assert_eq!(sighashes.len(), 2);
        let flags = zcash_script::interpreter::Flags::P2SH
            | zcash_script::interpreter::Flags::StrictEnc
            | zcash_script::interpreter::Flags::LowS
            | zcash_script::interpreter::Flags::SigPushOnly;
        for (input, sighash) in bundle.vin().iter().zip(&sighashes) {
            let mut sig = Vec::new();
            write_script(&mut sig, input.script_sig()).unwrap();
            let script =
                zcash_script::script::Raw::from_raw_parts(sig[1..].to_vec(), p2pkh_script(&h));
            let good = *sighash;
            let checker = zcash_script::interpreter::CallbackTransactionSignatureChecker {
                sighash: &move |_, _| Some(good),
                lock_time: 0,
                is_final: true,
            };
            assert_eq!(script.eval(flags, &checker), Ok(true));
            let mut bad = good;
            bad[0] ^= 1;
            let tampered = zcash_script::interpreter::CallbackTransactionSignatureChecker {
                sighash: &move |_, _| Some(bad),
                lock_time: 0,
                is_final: true,
            };
            assert_ne!(script.eval(flags, &tampered), Ok(true));
        }
        // An output that is not at this address: refused.
        let foreign = SendPlan {
            inputs: vec![utxo(150_000, 1, &[0xee; 20])],
            amount: 100_000,
            fee: 10_000,
            change: 40_000,
            memo: None,
        };
        assert!(build_signed(&foreign, &key, &h, &recipient, target, branch).is_err());
    }

    /// NU7 on mainnet (height 3,543,405, branch 0x77190ad9): a v6 transaction valid for
    /// 120 blocks of 25 s, the same ~50 minutes as 40 blocks of 75 s just before it.
    #[test]
    fn nu7_transaction_is_v6_and_valid_for_120_blocks() {
        let (key, h) = own();
        let plan = plan_send(vec![utxo(150_000, 7, &h)], 100_000).unwrap();
        let recipient = Recipient::P2pkh([9; 20]);
        for (target, delta) in [(3_543_404, 40), (3_543_405, 120)] {
            let branch = BranchId::for_height(&MainNetwork, BlockHeight::from_u32(target));
            let signed = build_signed(&plan, &key, &h, &recipient, target, branch).unwrap();
            let tx = Transaction::read(&signed.raw[..], branch).unwrap();
            assert_eq!(tx.version(), TxVersion::V6);
            assert_eq!(u32::from(tx.expiry_height()), target + delta);
            assert_eq!(tx.txid().to_string(), signed.txid);
        }
    }

    fn announced(height: u32, branch_id: u32, next_upgrade: u64) -> ChainInfo {
        ChainInfo {
            height,
            branch_id,
            next_upgrade,
        }
    }

    /// The server announces the branch of the last block, a payment targets the next one:
    /// the two differ for the last block before an upgrade. An upgrade this version knows
    /// never stops a send, on that block nor on the first ones after it.
    #[test]
    fn a_known_upgrade_never_stops_a_send() {
        const NU7: u32 = 3_543_405;
        let before = u32::from(BranchId::for_height(
            &MainNetwork,
            BlockHeight::from_u32(NU7 - 1),
        ));
        let next = |chain: ChainInfo| chain.next_block(&MainNetwork);
        for (height, branch, targeted) in [
            (NU7 - 2, before, before),
            (NU7 - 1, before, 0x7719_0ad9),
            (NU7, 0x7719_0ad9, 0x7719_0ad9),
        ] {
            let planned = if height < NU7 { u64::from(NU7) } else { 0 };
            let (target, found) = next(announced(height, branch, planned)).unwrap();
            assert_eq!(
                (target, u32::from(found)),
                (height + 1, targeted),
                "{height}"
            );
        }
        // A server that announces an upgrade before its time, or not yet after it.
        assert!(next(announced(NU7 - 1, 0x7719_0ad9, 0)).is_err());
        assert!(next(announced(NU7, before, 0)).is_err());
    }

    /// An upgrade this version does not know stops the sends from the last block before it:
    /// the payment would reach the network with its first block.
    #[test]
    fn an_unknown_upgrade_stops_the_sends_from_its_first_block() {
        const NU8: u32 = 0x42e1_3092;
        const UPGRADE: u32 = 4_000_000;
        let next = |chain: ChainInfo| chain.next_block(&MainNetwork);
        let planned = u64::from(UPGRADE);
        let (target, branch) = next(announced(UPGRADE - 2, NU8, planned)).unwrap();
        assert_eq!((target, u32::from(branch)), (UPGRADE - 1, NU8));
        assert_eq!(
            next(announced(UPGRADE - 1, NU8, planned)).unwrap_err().to_string(),
            "le réseau Zcash change de version au prochain bloc — mettez l'app à jour avant d'envoyer"
        );
        let error = next(announced(UPGRADE, UNKNOWN_BRANCH, 0))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("branche 12345678, l'app connaît 42e13092"),
            "{error}"
        );
        assert!(next(announced(u32::MAX, NU8, 0)).is_err());
    }

    /// The device's copy of the chain is still before an upgrade the network has passed: the
    /// send prepared from it waits.
    #[test]
    fn a_send_prepared_before_an_upgrade_waits_for_the_sync() {
        let error = check_prepared(BranchId::Nu7, BranchId::Nu8).unwrap_err();
        assert!(error
            .to_string()
            .contains("attendez la fin de la synchronisation"));
        check_prepared(BranchId::Nu8, BranchId::Nu8).unwrap();
    }

    /// Answers of `GetLightdInfo`, read field by field.
    #[test]
    fn what_a_server_announces_is_read() {
        let chain = ChainInfo::announced(3_719_402, "42e13092", 3_800_000).unwrap();
        assert_eq!(
            (chain.height, chain.branch_id, chain.next_upgrade),
            (3_719_402, 0x42e1_3092, 3_800_000)
        );
        assert!(ChainInfo::announced(1 << 32, "42e13092", 0).is_err());
        assert!(ChainInfo::announced(1, "", 0).is_err());
    }

    /// NU8 (ZIP 280, branch 0x42e13092): the transaction stays v6, commits to the new
    /// branch and keeps its 120-block validity.
    #[test]
    fn nu8_transaction_is_v6_and_commits_to_the_new_branch() {
        let (key, h) = own();
        let plan = plan_send(vec![utxo(150_000, 7, &h)], 100_000).unwrap();
        let recipient = Recipient::P2pkh([9; 20]);
        let target = 3_700_000;
        let signed = build_signed(&plan, &key, &h, &recipient, target, BranchId::Nu8).unwrap();
        let tx = Transaction::read(&signed.raw[..], BranchId::Nu8).unwrap();
        assert_eq!(tx.version(), TxVersion::V6);
        assert_eq!(tx.consensus_branch_id(), BranchId::Nu8);
        assert_eq!(u32::from(tx.expiry_height()), target + 120);
        assert_eq!(tx.txid().to_string(), signed.txid);
        assert_eq!(
            BranchId::for_height(&MainNetwork, BlockHeight::from_u32(target)),
            BranchId::Nu8
        );
    }

    /// Maya deposit (real memo from a ZEC → ETH quote): vault and change outputs, then
    /// a zero-value OP_RETURN carrying the memo; reread by the official library, with
    /// the memo output's size counted in the fee.
    #[test]
    fn deposit_carries_the_memo_after_the_change() {
        let (key, h) = own();
        let memo = b"=:e:0x59D78c44ac60F09369b544778358704B7b18E6ba:48048634";
        let plan = plan_deposit(vec![utxo(500_000, 3, &h)], 139_440, memo).unwrap();
        assert_eq!(
            (plan.fee, plan.change),
            (4_000, 500_000 - 139_440 - 4_000),
            "1 entrée, 34 + 34 + 66 octets de sorties : 4 actions"
        );
        assert!(
            plan_deposit(vec![utxo(500_000, 3, &h)], 139_440, &[b'x'; 81]).is_err(),
            "memo de 81 octets"
        );
        let target = 3_000_000;
        let branch = BranchId::for_height(&MainNetwork, BlockHeight::from_u32(target));
        let vault = parse_recipient("t1VtnnhTYhmADh7L2uKU3Sev7GscBHT6HfE").unwrap();
        let signed = build_signed(&plan, &key, &h, &vault, target, branch).unwrap();
        let tx = Transaction::read(&signed.raw[..], branch).unwrap();
        let outputs = tx.transparent_bundle().unwrap().vout();
        let values: Vec<u64> = outputs.iter().map(|o| u64::from(o.value())).collect();
        assert_eq!(values, vec![139_440, plan.change, 0]);
        let mut memo_output = Vec::new();
        zcash_primitives::transaction::components::transparent::write_txout(
            &mut memo_output,
            &outputs[2],
        )
        .unwrap();
        assert_eq!(
            memo_output.len() as u64,
            crate::btc_tx::op_return_output_size(memo.len())
        );
        assert_eq!(&memo_output[memo_output.len() - memo.len()..], memo);
        assert_eq!(memo_output[9], 0x6a, "OP_RETURN");
    }

    /// History balance sheet: a receipt, then a send spending that receipt (amount sent
    /// plus fee) with change returned.
    #[test]
    fn history_net_amounts() {
        let (key, h) = own();
        let target = 3_000_000;
        let branch = BranchId::for_height(&MainNetwork, BlockHeight::from_u32(target));
        // Receipt of 120,000 on the address (foreign input: test key 2).
        let (other_key, other_h) = crate::derivation::derive_zec_key(&SEED, 9).unwrap();
        let incoming = plan_send(vec![utxo(200_000, 1, &other_h)], 120_000).unwrap();
        let receive = build_signed(
            &incoming,
            &other_key,
            &other_h,
            &Recipient::P2pkh(h),
            target,
            branch,
        )
        .unwrap();
        let receive_tx = Transaction::read(&receive.raw[..], branch).unwrap();
        // Send of 50,000 from that receipt.
        let received = Utxo {
            txid: *receive_tx.txid().as_ref(),
            index: 0,
            script: p2pkh_script(&h),
            value: 120_000,
            height: 101,
        };
        let outgoing = plan_send(vec![received], 50_000).unwrap();
        let send = build_signed(
            &outgoing,
            &key,
            &h,
            &Recipient::P2pkh([9; 20]),
            target,
            branch,
        )
        .unwrap();
        let spent = -(50_000 + i128::from(outgoing.fee));
        // The same payment, on a branch this version does not know: a transaction of the
        // next network upgrade.
        let mut later = receive.raw.clone();
        later[8..12].copy_from_slice(&UNKNOWN_BRANCH.to_le_bytes());
        let raw = [(receive.raw, 101), (send.raw, 102)];
        let (entries, unreadable) = net_amounts(&raw, &h).unwrap();
        assert_eq!((entries[0].2, entries[1].2), (120_000, spent));
        assert_eq!(unreadable, 0);
        // It is counted and hides nothing.
        let [first, second] = raw;
        let (entries, unreadable) =
            net_amounts(&[first, second, (later, 103)], &h).expect("the others are still read");
        assert_eq!(entries.len(), 2);
        assert_eq!((entries[0].2, entries[1].2), (120_000, spent));
        assert_eq!(unreadable, 1);
    }

    /// Texts of Zebra (`mempool/error.rs`, `storage.rs`, 2026-12-27), as lightwalletd
    /// relays them, and of zcashd.
    #[test]
    fn a_double_spend_is_never_reported_as_sent() {
        for sent in [
            "transaction already exists in mempool",
            "transaction dropped because it is already queued for download",
            "any transaction with the same effects will be rejected from the mempool until a chain reset: transaction was committed to the best chain",
            "transaction already in block chain",
            "18: txn-already-in-mempool",
            "txn-already-known",
        ] {
            assert!(already_known(sent), "{sent}");
        }
        for conflict in [
            "any transaction with the same effects will be rejected from the mempool until the next chain tip block: transaction rejected because another transaction in the mempool has already spent some of its inputs",
            "18: txn-mempool-conflict",
        ] {
            assert!(!already_known(conflict), "{conflict}");
            assert_eq!(refusal(conflict, "ab").to_string(), STILL_WAITING);
        }
        for refused in [
            "any transaction with the same effects will be rejected from the mempool until a chain reset: transaction inputs were spent, or nullifiers were revealed, in the best chain",
            "the transaction will be rejected from the mempool until the next chain tip block: transaction did not pass consensus validation: could not find transparent input UTXO in the best chain or mempool",
            "mempool is disabled since synchronization is behind the chain tip",
            "",
        ] {
            assert!(!already_known(refused), "{refused}");
            let text = refusal(refused, "ab").to_string();
            let end = format!("{REFUSED_FOR_NOW} (identifiant ab)");
            assert!(text.contains(refused) && text.ends_with(&end));
        }
    }

    /// The address of the all-zero key hash: a few payments, that nobody can spend.
    fn burn_address() -> String {
        p2pkh_address(&[0; 20])
    }

    /// Live (read-only): a mainnet server, a consensus branch the library knows,
    /// balance and outputs of a funded public address (the burn address).
    #[test]
    #[ignore]
    fn real_chain_and_utxos() {
        let info = chain_info().unwrap();
        println!(
            "hauteur {} branche {:08x} prochaine version {}",
            info.height, info.branch_id, info.next_upgrade
        );
        info.next_block(&MainNetwork).unwrap();
        let burn = burn_address();
        let coins = utxos(&burn).unwrap();
        let total: u64 = coins.iter().map(|u| u.value).sum();
        println!("{} sorties, {} ZEC", coins.len(), format_zec(total));
        assert!(!coins.is_empty());
        assert_eq!(balance(&burn).unwrap(), total);
    }

    /// Real broadcast of a well-formed transaction spending an output that does not
    /// exist (test key, no funds). Zebra waits for the input instead of refusing
    /// (observed): the transaction must NOT be refused outright, whereas a malformed
    /// one (version, branch, encoding) is refused immediately.
    #[test]
    #[ignore]
    fn real_broadcast_is_not_rejected_as_malformed() {
        let (key, h) = own();
        let (target, branch) = next_block().unwrap();
        // A different made-up output on each attempt (otherwise the node answers that the
        // same transaction is already queued).
        let tag = (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            % 251) as u8;
        let plan = plan_send(vec![utxo(1_000_000, tag, &h)], 100_000).unwrap();
        let signed =
            build_signed(&plan, &key, &h, &Recipient::P2pkh([9; 20]), target, branch).unwrap();
        // Maya swap deposit (memo in an OP_RETURN output), same trial.
        let deposit_plan = plan_deposit(
            vec![utxo(1_000_000, tag.wrapping_add(1), &h)],
            139_440,
            b"=:e:0x59D78c44ac60F09369b544778358704B7b18E6ba:48048634",
        )
        .unwrap();
        let vault = parse_recipient("t1VtnnhTYhmADh7L2uKU3Sev7GscBHT6HfE").unwrap();
        let deposit = build_signed(&deposit_plan, &key, &h, &vault, target, branch).unwrap();
        for tx in [&signed, &deposit] {
            match broadcast(&tx.raw, &tx.txid) {
                Ok(txid) => println!("mise en file de vérification par le nœud : {txid}"),
                Err(e) => {
                    let error = e.to_string();
                    println!("{error}");
                    assert!(
                        error.contains("pas encore acceptée"),
                        "refusée d'emblée : {error}"
                    );
                }
            }
        }
        // A truncated transaction, on the other hand, is refused straight away.
        let truncated = broadcast(&signed.raw[..signed.raw.len() - 10], &signed.txid)
            .unwrap_err()
            .to_string();
        println!("tronquée : {truncated}");
        assert!(truncated.contains("refusée"), "{truncated}");
    }

    /// Real activity (read-only): a funded address (the burn address), an address used
    /// then emptied (a former Maya deposit address), and an address that has never been
    /// used (test key).
    #[test]
    #[ignore]
    fn real_address_activity() {
        assert_eq!(address_activity(&burn_address()).unwrap(), (true, true));
        assert_eq!(
            address_activity("t1VtnnhTYhmADh7L2uKU3Sev7GscBHT6HfE").unwrap(),
            (false, true)
        );
        let (_, h) = own();
        assert_eq!(
            address_activity(&p2pkh_address(&h)).unwrap(),
            (false, false)
        );
    }

    /// Real history (read-only) of an address with no transactions.
    #[test]
    #[ignore]
    fn real_history_of_an_empty_address() {
        let (_, h) = own();
        let history = history(&p2pkh_address(&h), &h).unwrap();
        assert!(history.entries.is_empty());
        assert_eq!(history.unreadable, 0);
    }

    /// Real history (read-only) of an address used then emptied: every transaction is
    /// read.
    #[test]
    #[ignore]
    fn real_history_of_a_used_address() {
        let address = "t1VtnnhTYhmADh7L2uKU3Sev7GscBHT6HfE";
        let Recipient::P2pkh(hash160) = parse_recipient(address).unwrap() else {
            panic!("a t1 address")
        };
        let history = history(address, &hash160).unwrap();
        println!("{} entrées", history.entries.len());
        assert!(!history.entries.is_empty());
        assert_eq!(history.unreadable, 0);
    }
}
