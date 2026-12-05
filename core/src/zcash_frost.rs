//! FROST 2-of-3 shielded Zcash account (ZCG grant #490, Milestone 1).
//!
//! The desktop app is member 1, the coordinator; a co-signer (a phone, or the
//! frost-zec test co-signer) holds member 2 and creates member 3, the backup.
//! Any two members sign. The protocol (pairing, key generation, signing
//! session and the co-signer's checks) is frost-zec's, specified in its
//! docs/spec.md; this module plugs it into the app's Zcash stack.
//!
//! - One account per network (Mainnet and Testnet), each in its own wallet
//!   database, imported from the group's viewing key as a view-only account:
//!   sync, balance and history work as for the app's own shielded account.
//! - The public part (viewing key, address, birthday) is stored in clear so the
//!   card shows without unlocking. The seat (share, `sk`, pairing keys) is
//!   encrypted with XChaCha20-Poly1305 under a key that needs both the wallet's
//!   seed and the device password, stretched with Argon2id (see [`SeatUnlock`]).
//!   The seed alone is not enough. Up to 2.20.2 it was kept in a vault
//!   encrypted to a Curve25519 key, which a quantum computer could break, and
//!   copies of such a vault may still exist: `sk` would otherwise be reachable
//!   through public-key encryption after all (zcash/zips#1432, Storage and
//!   transmission). Seats written before the password was needed are converted
//!   the next time the password is given.
//! - A send is proposed, turned into a PCZT, signed with the co-signer over QR
//!   codes, then proved, extracted and broadcast here.
//! - Member 1 can be saved in a backup file that the wallet's seed opens
//!   ([`backup_file`], frost-zec's draft version 2 of the member backup). After
//!   the loss of this device, a wallet restored from the same seed recovers
//!   the old account from that file, in place of member 3's kit.

use anyhow::{anyhow, bail, Context, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use frost_zec::channel::{Initiator, Pairing, PendingPairing};
use frost_zec::cosigning::{CoordinatorSession, Member, Reply};
use frost_zec::setup::{self as frost_setup, CoordinatorSetup, Done, Group, Round1, Round2};
use frost_zec::wire::{self, kind, Message, WireError};
use frost_zec::{check, keys, signing};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use zcash_client_backend::data_api::wallet::input_selection::{
    GreedyInputSelector, LockedInputPolicy, SpendPolicy,
};
use zcash_client_backend::data_api::wallet::{
    create_pczt_from_proposal, extract_and_store_transaction_from_pczt, propose_send_max_transfer,
    propose_transfer, ConfirmationsPolicy,
};
use zcash_client_backend::data_api::{
    AccountBirthday, AccountPurpose, MaxSpendMode, WalletRead, WalletWrite,
};
use zcash_client_backend::fees::{zip317::SingleOutputChangeStrategy, DustOutputPolicy};
use zcash_client_backend::proposal::Proposal;
use zcash_client_backend::proto::service::{
    compact_tx_streamer_client::CompactTxStreamerClient, BlockId, ChainSpec,
};
use zcash_client_backend::wallet::OvkPolicy;
use zcash_client_backend::zip321::{Payment, TransactionRequest};
use zcash_client_sqlite::{util::SystemClock, wallet::init::init_wallet_db, AccountUuid, WalletDb};
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_primitives::transaction::builder::BundlePadding;
use zcash_protocol::consensus::{Network, NetworkType, NetworkUpgrade, Parameters};
use zcash_protocol::memo::MemoBytes;
use zcash_protocol::value::Zatoshis;
use zcash_protocol::ShieldedPool;
use zeroize::{Zeroize, Zeroizing};

use crate::zcash_shielded::{ShieldedBalance, SpendSummary};

/// The two networks a FROST account can live on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Net {
    Main,
    Test,
}

impl Net {
    pub fn parse(name: &str) -> Result<Net> {
        match name {
            "main" | "mainnet" => Ok(Net::Main),
            "test" | "testnet" => Ok(Net::Test),
            _ => bail!("réseau Zcash inconnu : {name}"),
        }
    }

    fn params(self) -> Network {
        match self {
            Net::Main => Network::MainNetwork,
            Net::Test => Network::TestNetwork,
        }
    }

    fn network_type(self) -> NetworkType {
        match self {
            Net::Main => NetworkType::Main,
            Net::Test => NetworkType::Test,
        }
    }

    fn tag(self) -> &'static str {
        match self {
            Net::Main => "main",
            Net::Test => "test",
        }
    }

    fn servers(self) -> &'static [&'static str] {
        match self {
            Net::Main => &crate::zcash::SERVERS,
            Net::Test => &["https://testnet.zec.rocks:443"],
        }
    }

    fn file(self, data_dir: &Path, extension: &str) -> PathBuf {
        self.slot_file(data_dir, Slot::Current, extension)
    }

    fn slot_file(self, data_dir: &Path, slot: Slot, extension: &str) -> PathBuf {
        let suffix = match slot {
            Slot::Current => "",
            Slot::Old => "_old",
        };
        data_dir.join(format!("zcash_frost_{}{suffix}.{extension}", self.tag()))
    }
}

/// Which of a network's FROST accounts: the one the wallet uses, or the old
/// one a recovery sweeps to it (frost-zec spec § 7.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    /// The account the wallet uses.
    Current,
    /// An account recovered after a lost wallet, kept only until it is swept.
    Old,
}

type Db = WalletDb<rusqlite::Connection, Network, SystemClock, UnwrapErr<SysRng>>;

fn open(data_dir: &Path, net: Net) -> Result<Db> {
    open_slot(data_dir, net, Slot::Current)
}

fn open_slot(data_dir: &Path, net: Net, slot: Slot) -> Result<Db> {
    let mut db = WalletDb::for_path(
        net.slot_file(data_dir, slot, "sqlite"),
        net.params(),
        SystemClock,
        UnwrapErr(SysRng),
    )
    .context("base du compte FROST illisible")?;
    init_wallet_db(&mut db, None)
        .map_err(|e| anyhow!("base du compte FROST : migration impossible ({e})"))?;
    Ok(db)
}

fn the_account(db: &Db) -> Result<AccountUuid> {
    db.get_account_ids()?
        .first()
        .copied()
        .context("compte FROST pas encore prêt")
}

// --- Public part and encrypted seat ------------------------------------------------

/// What the card shows, stored in clear.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct FrostAccount {
    pub network: Net,
    pub ufvk: String,
    pub address: String,
    pub birthday: u32,
    /// Whether the co-signer acknowledged the end of the setup (frost-zec spec
    /// § 4.1). The wallet has the account once it holds the co-signer's keys,
    /// but the co-signer only computes its own share and the backup's from the
    /// last message: if that message never reaches it, the account can never
    /// sign, and funds sent to it are lost. Until confirmed, the account is
    /// neither shown for receiving nor spent from. Accounts from before this
    /// field were all finished by hand, hence true when it is absent.
    #[serde(default = "confirmed_when_absent")]
    pub confirmed: bool,
}

fn confirmed_when_absent() -> bool {
    true
}

/// Shown when the address of an account the co-signer may not have finished is
/// asked for a send.
pub const NOT_CONFIRMED: &str =
    "création du compte FROST pas terminée : il manque le dernier message du co-signataire";

/// Shown when the co-signer acknowledges another group than this device's.
pub const DIFFERENT_GROUP: &str = "le co-signataire a terminé la création avec un autre groupe que ce portefeuille : n'utilisez pas ce compte, retirez-le et recommencez la création";

/// Shown for a message from a co-signer that speaks draft v0.1 of the protocol.
pub const OLD_COSIGNER: &str = "ce message vient d'un co-signataire d'une version précédente : mettez à jour le co-signataire (frost-zec)";

/// Records that the co-signer acknowledged the end of the setup (see
/// [`FrostAccount::confirmed`]). Written to a temporary file then renamed, so
/// the account file is never left half-written.
fn confirm(data_dir: &Path, net: Net) -> Result<FrostAccount> {
    let mut account = account(data_dir, net)?.context("aucun compte FROST sur ce réseau")?;
    account.confirmed = true;
    let path = net.file(data_dir, "json");
    let temporary = path.with_extension("json.tmp");
    crate::durable::replace(&path, &temporary, &serde_json::to_vec_pretty(&account)?)
        .context("compte FROST : écriture impossible")?;
    Ok(account)
}

/// The FROST account on `net`, if one was set up.
pub fn account(data_dir: &Path, net: Net) -> Result<Option<FrostAccount>> {
    account_slot(data_dir, net, Slot::Current)
}

/// The old account on `net` that a recovery is sweeping, if any.
pub fn old_account(data_dir: &Path, net: Net) -> Result<Option<FrostAccount>> {
    account_slot(data_dir, net, Slot::Old)
}

fn account_slot(data_dir: &Path, net: Net, slot: Slot) -> Result<Option<FrostAccount>> {
    match std::fs::read(net.slot_file(data_dir, slot, "json")) {
        Ok(bytes) => Ok(Some(
            serde_json::from_slice(&bytes).context("compte FROST illisible")?,
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).context("compte FROST illisible"),
    }
}

/// Whether `address` belongs to one of this wallet's FROST accounts on Mainnet:
/// the one in use, an old one a recovery is sweeping, or one set aside. Their
/// keys use `use_qsk = true` (ZIP 2005), and ZIP 326 forbids a wallet that
/// generates such keys from ever sending them Orchard-pool funds, so a shielded
/// send to one of these addresses spends Ironwood notes only. Every diversified
/// address of an account counts, internal ones included. An address that is not
/// a Mainnet unified address with an Orchard receiver belongs to none.
pub fn holds_mainnet_address(data_dir: &Path, address: &str) -> Result<bool> {
    let Some(zcash_keys::address::Address::Unified(address)) =
        zcash_keys::address::Address::decode(&Net::Main.params(), address.trim())
    else {
        return Ok(false);
    };
    let Some(receiver) = address.orchard() else {
        return Ok(false);
    };
    for ufvk in mainnet_viewing_keys(data_dir)? {
        let ufvk = UnifiedFullViewingKey::decode(&Net::Main.params(), &ufvk)
            .map_err(|e| anyhow!("clé de visualisation d'un compte FROST illisible : {e}"))?;
        if ufvk
            .orchard()
            .is_some_and(|fvk| fvk.scope_for_address(receiver).is_some())
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The viewing keys of every Mainnet FROST account this wallet created: the
/// current and old slots, and the accounts set aside in [`REMOVED_DIR`]. A file
/// that exists but cannot be read is an error rather than skipped, so a send is
/// refused instead of risking Orchard funds going to one of them.
fn mainnet_viewing_keys(data_dir: &Path) -> Result<Vec<String>> {
    let mut keys = Vec::new();
    for slot in [Slot::Current, Slot::Old] {
        if let Some(account) = account_slot(data_dir, Net::Main, slot)? {
            keys.push(account.ufvk);
        }
    }
    let folders = match std::fs::read_dir(data_dir.join(REMOVED_DIR)) {
        Ok(folders) => folders,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(keys),
        Err(e) => return Err(e).context("comptes FROST mis de côté illisibles"),
    };
    for folder in folders {
        let folder = folder
            .context("comptes FROST mis de côté illisibles")?
            .path();
        // Folders are named "<network>[-old]-<seconds>" (see remove_slot).
        let mainnet = folder
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("main-"));
        if !mainnet {
            continue;
        }
        for slot in [Slot::Current, Slot::Old] {
            let file = Net::Main.slot_file(Path::new(""), slot, "json");
            let path = folder.join(file.file_name().context("nom de fichier")?);
            match std::fs::read(&path) {
                Ok(bytes) => {
                    let account: FrostAccount = serde_json::from_slice(&bytes)
                        .with_context(|| format!("compte FROST illisible : {}", path.display()))?;
                    keys.push(account.ufvk);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("compte FROST illisible : {}", path.display()))
                }
            }
        }
    }
    Ok(keys)
}

/// Where removed accounts go, inside the data directory.
pub const REMOVED_DIR: &str = "zcash_frost_removed";

/// Takes the FROST account on `net` out of the app, so that a new one can be
/// set up on that network. Nothing is deleted: the account's files move to
/// `zcash_frost_removed/<network>-<seconds>/`, the seat still encrypted as
/// before, and moving them back gives the account, and any funds left on it,
/// back to this wallet. Returns that folder.
///
/// The database moves first, since an open one (a sync running) is what can
/// refuse to move, and the account file last: if a move fails, the account is
/// still listed, and removing it again moves what is left.
pub fn remove(data_dir: &Path, net: Net) -> Result<PathBuf> {
    remove_slot(data_dir, net, Slot::Current)
}

/// Sets the old account of a recovery aside, once it is swept, as [`remove`]
/// does: nothing is deleted.
pub fn remove_old(data_dir: &Path, net: Net) -> Result<PathBuf> {
    remove_slot(data_dir, net, Slot::Old)
}

fn remove_slot(data_dir: &Path, net: Net, slot: Slot) -> Result<PathBuf> {
    if account_slot(data_dir, net, slot)?.is_none() {
        bail!("aucun compte FROST sur ce réseau");
    }
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default();
    let folder = data_dir.join(REMOVED_DIR).join(format!(
        "{}{}-{seconds}",
        net.tag(),
        if slot == Slot::Old { "-old" } else { "" }
    ));
    std::fs::create_dir_all(&folder).context("compte FROST : mise de côté impossible")?;
    for extension in ["sqlite", "sqlite-wal", "sqlite-shm", "seat", "json"] {
        let from = net.slot_file(data_dir, slot, extension);
        let to = folder.join(from.file_name().context("nom de fichier")?);
        match std::fs::rename(&from, &to) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(e)
                    .context("compte FROST : mise de côté impossible, réessayez dans un instant");
            }
            _ => {}
        }
    }
    Ok(folder)
}

/// Member 1's secrets. Encrypted on disk, wiped from memory when dropped.
#[derive(Serialize, Deserialize)]
struct Seat {
    pairing: String,
    key_package: String,
    public_key_package: String,
    sk: String,
}

impl Drop for Seat {
    fn drop(&mut self) {
        self.pairing.zeroize();
        self.key_package.zeroize();
        self.sk.zeroize();
    }
}

/// What opens a seat: the wallet's seed and the device password. Up to 2.20.2
/// the seed came out of a vault encrypted to a Curve25519 key, and copies of
/// such a vault may remain; the password, stretched with Argon2id, keeps the
/// seat closed to anyone who can only break that key.
pub struct SeatUnlock<'a> {
    pub seed: &'a [u8],
    pub password: &'a str,
}

/// Seats written before 2.19.0: the key came from the seed alone. Still read,
/// and written again as version 2 when they are.
const SEAT_V1: u8 = 1;
const SEAT_AAD_V1: &[u8] = b"OpenPGP Wallet FROST seat v1";
/// Since 2.19.0:
///
/// ```text
/// version u8 = 2 | m_cost_kib u32 | t_cost u32 | p_cost u32 | salt (16)
/// | nonce (24) | XChaCha20-Poly1305 ciphertext of the seat
/// ```
///
/// Integers are little-endian. The key is BLAKE2b-256 keyed with the seed's
/// key ([`seat_key`]) over Argon2id(password, salt) with the header's costs;
/// the header is part of the associated data, so a changed cost or salt fails
/// decryption.
const SEAT_V2: u8 = 2;
const SEAT_AAD_V2: &[u8] = b"OpenPGP Wallet FROST seat v2";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const V2_HEADER_LEN: usize = 1 + 4 + 4 + 4 + SALT_LEN;
/// The authentication tag XChaCha20-Poly1305 appends.
const TAG_LEN: usize = 16;

/// The seat can't be opened with this seed and password: the message for a
/// version 2 seat, which a restore with a new password leaves locked.
pub const SEAT_LOCKED: &str = "siège FROST : déchiffrement impossible (autre mot de passe ou autre portefeuille ? après une restauration, passez par la récupération FROST)";

/// Argon2id's costs, as stored in a version 2 seat.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cost {
    /// Memory, in KiB.
    m_cost_kib: u32,
    /// Passes over the memory.
    t_cost: u32,
    /// Lanes.
    p_cost: u32,
}

/// RFC 9106's second recommended option: 64 MiB, 3 passes, 4 lanes. What
/// seats are written with, and the least a reader accepts, so that a forged
/// header cannot pass for a strong one.
const SEAT_COST: Cost = Cost {
    m_cost_kib: 64 * 1024,
    t_cost: 3,
    p_cost: 4,
};
/// The most a reader accepts, so that a seat cannot exhaust the machine (the
/// same ceiling as frost-zec's backup files).
const SEAT_MAX_COST: Cost = Cost {
    m_cost_kib: 256 * 1024,
    t_cost: 8,
    p_cost: 4,
};
/// Tests write and accept a far lower cost, to stay fast; the real floor is
/// tested on its own.
#[cfg(not(test))]
const WRITE_COST: Cost = SEAT_COST;
#[cfg(test)]
const WRITE_COST: Cost = Cost {
    m_cost_kib: 64,
    t_cost: 1,
    p_cost: 1,
};

/// The key of a version 1 seat, from the seed alone. Also binds a version 2
/// seat to this wallet and network (see [`seat_key_v2`]).
fn seat_key(seed: &[u8], net: Net) -> Zeroizing<[u8; 32]> {
    let digest = blake2b_simd::Params::new()
        .hash_length(32)
        .personal(b"OPGPWalletFrSeat")
        .to_state()
        .update(seed)
        .update(net.tag().as_bytes())
        .finalize();
    Zeroizing::new(digest.as_bytes().try_into().expect("32-byte hash"))
}

/// The key of a version 2 seat: the seed's key ([`seat_key`]) over the
/// password stretched with Argon2id. Without the password, breaking the
/// Curve25519 key of an old vault gives the seed but not this key.
fn seat_key_v2(
    unlock: &SeatUnlock,
    net: Net,
    salt: &[u8],
    cost: Cost,
) -> Result<Zeroizing<[u8; 32]>> {
    let params = argon2::Params::new(cost.m_cost_kib, cost.t_cost, cost.p_cost, Some(32))
        .map_err(|e| anyhow!("siège FROST : coûts Argon2 invalides ({e})"))?;
    let mut stretched = Zeroizing::new([0u8; 32]);
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(unlock.password.as_bytes(), salt, stretched.as_mut_slice())
        .map_err(|e| anyhow!("siège FROST : Argon2 ({e})"))?;
    let bound = seat_key(unlock.seed, net);
    let digest = blake2b_simd::Params::new()
        .hash_length(32)
        .key(bound.as_slice())
        .personal(b"OPGPWalletFrWrap")
        .hash(stretched.as_slice());
    Ok(Zeroizing::new(
        digest.as_bytes().try_into().expect("32-byte hash"),
    ))
}

/// Refuses costs below `floor` or above [`SEAT_MAX_COST`], before any key
/// derivation: a header can neither weaken the key nor exhaust the machine.
fn check_cost(cost: Cost, floor: Cost) -> Result<()> {
    let within = |value: u32, low: u32, high: u32| (low..=high).contains(&value);
    if !(within(cost.m_cost_kib, floor.m_cost_kib, SEAT_MAX_COST.m_cost_kib)
        && within(cost.t_cost, floor.t_cost, SEAT_MAX_COST.t_cost)
        && within(cost.p_cost, floor.p_cost, SEAT_MAX_COST.p_cost))
    {
        bail!("siège FROST : coûts Argon2 refusés");
    }
    Ok(())
}

/// The associated data of a seat: its version, its network, and whether it is
/// an old account's, so that no file can stand in for another; for version 2,
/// also its header.
fn seat_aad(base: &[u8], net: Net, slot: Slot, header: &[u8]) -> Vec<u8> {
    let mut aad: Vec<u8> = [base, net.tag().as_bytes()].concat();
    if slot == Slot::Old {
        aad.extend_from_slice(b"-old");
    }
    aad.extend_from_slice(header);
    aad
}

fn v2_header(cost: Cost, salt: &[u8; SALT_LEN]) -> Vec<u8> {
    let mut header = Vec::with_capacity(V2_HEADER_LEN);
    header.push(SEAT_V2);
    header.extend_from_slice(&cost.m_cost_kib.to_le_bytes());
    header.extend_from_slice(&cost.t_cost.to_le_bytes());
    header.extend_from_slice(&cost.p_cost.to_le_bytes());
    header.extend_from_slice(salt);
    header
}

#[cfg(test)]
fn save_seat(data_dir: &Path, net: Net, unlock: &SeatUnlock, seat: &Seat) -> Result<()> {
    save_seat_slot(data_dir, net, Slot::Current, unlock, seat)
}

fn save_seat_slot(
    data_dir: &Path,
    net: Net,
    slot: Slot,
    unlock: &SeatUnlock,
    seat: &Seat,
) -> Result<()> {
    let plaintext = Zeroizing::new(serde_json::to_vec(seat)?);
    write_seat_file(data_dir, net, slot, unlock, &plaintext)
}

/// Writes a seat as version 2, through a temporary file renamed over the
/// seat, so that a crash leaves the old file or the new one, never half of
/// either.
fn write_seat_file(
    data_dir: &Path,
    net: Net,
    slot: Slot,
    unlock: &SeatUnlock,
    plaintext: &[u8],
) -> Result<()> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut salt).map_err(|e| anyhow!("aléa indisponible : {e}"))?;
    getrandom::getrandom(&mut nonce).map_err(|e| anyhow!("aléa indisponible : {e}"))?;
    let header = v2_header(WRITE_COST, &salt);
    let key = seat_key_v2(unlock, net, &salt, WRITE_COST)?;
    let aad = seat_aad(SEAT_AAD_V2, net, slot, &header);
    let ciphertext = XChaCha20Poly1305::new(&(*key).into())
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow!("chiffrement du siège FROST impossible"))?;
    let mut file = header;
    file.extend_from_slice(&nonce);
    file.extend_from_slice(&ciphertext);
    let path = net.slot_file(data_dir, slot, "seat");
    let temporary = path.with_extension("seat.tmp");
    // Flushed to the disk before it takes the seat's name: a power cut must not leave
    // an empty file where the only copy of this share was (see `durable`).
    crate::durable::replace(&path, &temporary, &file)
        .context("siège FROST : écriture impossible")?;
    Ok(())
}

/// The plaintext of a seat. A version 1 seat is written again as version 2
/// before it is returned, so the next read needs the password too.
fn open_seat_file(
    data_dir: &Path,
    net: Net,
    slot: Slot,
    unlock: &SeatUnlock,
) -> Result<Zeroizing<Vec<u8>>> {
    let file =
        std::fs::read(net.slot_file(data_dir, slot, "seat")).context("siège FROST introuvable")?;
    match file.first() {
        Some(&SEAT_V2) => decrypt_v2(&file, net, slot, unlock),
        Some(&SEAT_V1) => {
            let plaintext = decrypt_v1(&file, net, slot, unlock.seed)?;
            write_seat_file(data_dir, net, slot, unlock, &plaintext)
                .context("siège FROST : conversion au nouveau format impossible")?;
            Ok(plaintext)
        }
        _ => bail!("siège FROST illisible"),
    }
}

fn decrypt_v1(file: &[u8], net: Net, slot: Slot, seed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if file.len() < 1 + NONCE_LEN + TAG_LEN {
        bail!("siège FROST illisible");
    }
    let nonce: [u8; NONCE_LEN] = file[1..1 + NONCE_LEN].try_into().expect("24 bytes");
    let key = seat_key(seed, net);
    let aad = seat_aad(SEAT_AAD_V1, net, slot, &[]);
    Ok(Zeroizing::new(
        XChaCha20Poly1305::new(&(*key).into())
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &file[1 + NONCE_LEN..],
                    aad: &aad,
                },
            )
            .map_err(|_| {
                anyhow!("siège FROST : déchiffrement impossible (autre portefeuille ?)")
            })?,
    ))
}

fn decrypt_v2(
    file: &[u8],
    net: Net,
    slot: Slot,
    unlock: &SeatUnlock,
) -> Result<Zeroizing<Vec<u8>>> {
    if file.len() < V2_HEADER_LEN + NONCE_LEN + TAG_LEN {
        bail!("siège FROST illisible");
    }
    let header = &file[..V2_HEADER_LEN];
    let le = |at: usize| u32::from_le_bytes(header[at..at + 4].try_into().expect("4 bytes"));
    let cost = Cost {
        m_cost_kib: le(1),
        t_cost: le(5),
        p_cost: le(9),
    };
    check_cost(cost, WRITE_COST)?;
    let salt = &header[13..V2_HEADER_LEN];
    let nonce: [u8; NONCE_LEN] = file[V2_HEADER_LEN..V2_HEADER_LEN + NONCE_LEN]
        .try_into()
        .expect("24 bytes");
    let key = seat_key_v2(unlock, net, salt, cost)?;
    let aad = seat_aad(SEAT_AAD_V2, net, slot, header);
    Ok(Zeroizing::new(
        XChaCha20Poly1305::new(&(*key).into())
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &file[V2_HEADER_LEN + NONCE_LEN..],
                    aad: &aad,
                },
            )
            .map_err(|_| anyhow!(SEAT_LOCKED))?,
    ))
}

/// The version byte of a seat file, `None` when there is no file.
fn seat_version(path: &Path) -> Result<Option<u8>> {
    use std::io::Read;
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).context("siège FROST illisible"),
    };
    let mut version = [0u8; 1];
    file.read_exact(&mut version)
        .context("siège FROST illisible")?;
    Ok(Some(version[0]))
}

/// Writes every version 1 seat again as version 2: the current and old
/// accounts on both networks, and the accounts set aside in [`REMOVED_DIR`],
/// which can still hold funds. Returns how many were converted. A seat
/// already converted costs a one-byte read and no key derivation. Every seat
/// is tried; the first failure is returned after the others.
pub fn upgrade_seats(data_dir: &Path, unlock: &SeatUnlock) -> Result<usize> {
    let mut folders = vec![data_dir.to_path_buf()];
    match std::fs::read_dir(data_dir.join(REMOVED_DIR)) {
        Ok(entries) => {
            for entry in entries {
                let path = entry
                    .context("comptes FROST mis de côté illisibles")?
                    .path();
                // Each account set aside is a folder; anything else there is
                // not the wallet's.
                if path.is_dir() {
                    folders.push(path);
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).context("comptes FROST mis de côté illisibles"),
    }
    let mut converted = 0;
    let mut first_failure = None;
    for folder in &folders {
        for net in [Net::Main, Net::Test] {
            for slot in [Slot::Current, Slot::Old] {
                let path = net.slot_file(folder, slot, "seat");
                let result = match seat_version(&path) {
                    Ok(Some(SEAT_V1)) => open_seat_file(folder, net, slot, unlock).map(|_| 1),
                    Ok(_) => Ok(0),
                    Err(e) => Err(e),
                };
                match result {
                    Ok(count) => converted += count,
                    Err(e) => {
                        first_failure.get_or_insert_with(|| e.context(path.display().to_string()));
                    }
                }
            }
        }
    }
    match first_failure {
        Some(e) => Err(e),
        None => Ok(converted),
    }
}

/// Member 1, ready to sign, with the pairing to the co-signer.
fn load_seat(data_dir: &Path, net: Net, unlock: &SeatUnlock) -> Result<(Pairing, Member)> {
    load_seat_slot(data_dir, net, Slot::Current, unlock)
}

fn load_seat_slot(
    data_dir: &Path,
    net: Net,
    slot: Slot,
    unlock: &SeatUnlock,
) -> Result<(Pairing, Member)> {
    let (pairing, member, _) = load_seat_parts(data_dir, net, slot, unlock)?;
    Ok((pairing, member))
}

/// Everything a seat holds: the pairing, the member, and the group's `sk`.
fn load_seat_parts(
    data_dir: &Path,
    net: Net,
    slot: Slot,
    unlock: &SeatUnlock,
) -> Result<(Pairing, Member, Zeroizing<[u8; 32]>)> {
    let plaintext = open_seat_file(data_dir, net, slot, unlock)?;
    let seat: Seat = serde_json::from_slice(&plaintext).context("siège FROST illisible")?;
    let pairing = Pairing::from_bytes(&Zeroizing::new(hex::decode(&seat.pairing)?))
        .map_err(|e| anyhow!("{e}"))?;
    let public_key_package = frost_zec::redpallas::keys::PublicKeyPackage::deserialize(
        &hex::decode(&seat.public_key_package)?,
    )
    .map_err(|e| anyhow!("siège FROST : {e}"))?;
    let key_package = frost_zec::redpallas::keys::KeyPackage::deserialize(&Zeroizing::new(
        hex::decode(&seat.key_package)?,
    ))
    .map_err(|e| anyhow!("siège FROST : {e}"))?;
    let sk_bytes = Zeroizing::new(hex::decode(&seat.sk)?);
    let sk: Zeroizing<[u8; 32]> = Zeroizing::new(
        sk_bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("siège FROST : sk invalide"))?,
    );
    let ak = signing::group_ak(&public_key_package).map_err(|e| anyhow!("{e}"))?;
    let fvk = keys::derive(&sk, &ak).map_err(|e| anyhow!("{e}"))?.fvk;
    Ok((
        pairing,
        Member {
            key_package,
            public_key_package,
            fvk,
            network: net.network_type(),
        },
        sk,
    ))
}

// --- lightwalletd -----------------------------------------------------------------

fn runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("démarrage du client Zcash impossible")
}

async fn client(net: Net) -> Result<CompactTxStreamerClient<tonic::transport::Channel>> {
    let mut last = anyhow!("aucun serveur Zcash configuré");
    for server in net.servers() {
        let tls = tonic::transport::ClientTlsConfig::new().with_webpki_roots();
        let endpoint = tonic::transport::Channel::from_static(server)
            .tls_config(tls)?
            .connect_timeout(std::time::Duration::from_secs(10));
        match endpoint.connect().await {
            Ok(channel) => return Ok(CompactTxStreamerClient::new(channel)),
            Err(e) => last = anyhow!("serveur Zcash {server} injoignable : {e}"),
        }
    }
    Err(last)
}

/// The account birthday for a new FROST account on `net`: the tree state just
/// before the current tip (the group's address did not exist before, so nothing
/// earlier can belong to it). Fetched before the last setup step consumes
/// anything, with a few retries, so that a network error can simply be retried.
pub fn chain_birthday(net: Net) -> Result<AccountBirthday> {
    let mut last = anyhow!("serveur Zcash injoignable");
    for attempt in 0..3 {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_secs(2));
        }
        match runtime()?.block_on(async { birthday_now(&mut client(net).await?).await }) {
            Ok(birthday) => return Ok(birthday),
            Err(e) => last = e,
        }
    }
    Err(last)
}

async fn birthday_now(
    client: &mut CompactTxStreamerClient<tonic::transport::Channel>,
) -> Result<AccountBirthday> {
    let tip = client
        .get_latest_block(ChainSpec {})
        .await
        .map_err(|e| anyhow!("hauteur de la chaîne Zcash illisible : {}", e.message()))?
        .into_inner()
        .height;
    let state = client
        .get_tree_state(BlockId {
            height: tip.saturating_sub(1),
            hash: vec![],
        })
        .await
        .map_err(|e| anyhow!("état de la chaîne Zcash illisible : {}", e.message()))?
        .into_inner();
    AccountBirthday::from_treestate(state, None)
        .map_err(|_| anyhow!("état de la chaîne Zcash invalide"))
}

/// Syncs the FROST account on `net` up to the tip (nothing if there is none).
pub fn sync(data_dir: &Path, net: Net) -> Result<()> {
    sync_slot(data_dir, net, Slot::Current)
}

/// Syncs the old account a recovery sweeps on `net` (nothing if there is none).
pub fn sync_old(data_dir: &Path, net: Net) -> Result<()> {
    sync_slot(data_dir, net, Slot::Old)
}

fn sync_slot(data_dir: &Path, net: Net, slot: Slot) -> Result<()> {
    if account_slot(data_dir, net, slot)?.is_none() {
        return Ok(());
    }
    let mut db = open_slot(data_dir, net, slot)?;
    runtime()?.block_on(async {
        let mut client = client(net).await?;
        let cache = crate::zcash_shielded::MemoryCache::default();
        let params = net.params();
        let pass = zcash_client_backend::sync::run(&mut client, &params, &cache, &mut db, 1_000);
        tokio::time::timeout(std::time::Duration::from_secs(300), pass)
            .await
            .map_err(|_| anyhow!("serveur Zcash trop lent : nouvel essai au prochain passage"))?
            .map_err(|e| anyhow!("synchronisation du compte FROST : {e}"))
    })
}

/// Balance of the FROST account on `net`.
pub fn balance(data_dir: &Path, net: Net) -> Result<ShieldedBalance> {
    balance_slot(data_dir, net, Slot::Current)
}

/// Balance of the old account a recovery sweeps on `net`.
pub fn balance_old(data_dir: &Path, net: Net) -> Result<ShieldedBalance> {
    balance_slot(data_dir, net, Slot::Old)
}

fn balance_slot(data_dir: &Path, net: Net, slot: Slot) -> Result<ShieldedBalance> {
    if account_slot(data_dir, net, slot)?.is_none() {
        return Ok(ShieldedBalance::default());
    }
    let db = open_slot(data_dir, net, slot)?;
    let account = the_account(&db)?;
    let Some(summary) = db.get_wallet_summary(ConfirmationsPolicy::default())? else {
        return Ok(ShieldedBalance::default());
    };
    let Some(balances) = summary.account_balances().get(&account) else {
        return Ok(ShieldedBalance::default());
    };
    let pools = [balances.orchard_balance(), balances.ironwood_balance()];
    let spendable: u64 = pools.iter().map(|b| u64::from(b.spendable_value())).sum();
    let total: u64 = pools.iter().map(|b| u64::from(b.total())).sum();
    Ok(ShieldedBalance {
        spendable,
        pending: total.saturating_sub(spendable),
        scanned_height: Some(u32::from(summary.fully_scanned_height())),
        chain_height: Some(u32::from(summary.chain_tip_height())),
        progress: None,
    })
}

// --- Setup: pairing and key generation, as the coordinator -------------------------

/// Where the coordinator is in the setup. Each step returns the QR payload to
/// show next.
pub enum SetupStep {
    /// pair-init is on screen; scan the co-signer's pair-response.
    AwaitingResponse { net: Net, initiator: Box<Initiator> },
    /// pair-confirm and round 1 are on screen; the user compares the code.
    AwaitingCode {
        net: Net,
        pending: PendingPairing,
        setup: CoordinatorSetup,
    },
    /// The code matched; scan the co-signer's keys.
    AwaitingKeys {
        net: Net,
        pairing: Pairing,
        setup: CoordinatorSetup,
    },
    /// The account is stored, unconfirmed, and the last message is on screen;
    /// scan the co-signer's acknowledgement. `digest` is this device's digest
    /// of the group, which the co-signer's must equal.
    AwaitingDone {
        net: Net,
        pairing: Pairing,
        digest: [u8; 32],
    },
}

impl SetupStep {
    pub fn net(&self) -> Net {
        match self {
            SetupStep::AwaitingResponse { net, .. }
            | SetupStep::AwaitingCode { net, .. }
            | SetupStep::AwaitingKeys { net, .. }
            | SetupStep::AwaitingDone { net, .. } => *net,
        }
    }
}

/// Starts the setup on `net`: the pair-init payload to show.
pub fn setup_start(data_dir: &Path, net: Net) -> Result<(SetupStep, Vec<u8>)> {
    if account(data_dir, net)?.is_some() {
        bail!("un compte FROST existe déjà sur ce réseau");
    }
    let (initiator, init) = Initiator::start(&mut UnwrapErr(SysRng));
    Ok((
        SetupStep::AwaitingResponse {
            net,
            initiator: Box::new(initiator),
        },
        wire::encode_payload(&[Message::pair_init(&init)]),
    ))
}

/// Takes the scanned pair-response; returns the payload to show (pair-confirm
/// with this device's round 1) and the code the user compares.
pub fn setup_response(step: SetupStep, payload: &[u8]) -> Result<(SetupStep, Vec<u8>, String)> {
    let SetupStep::AwaitingResponse { net, initiator } = step else {
        bail!("étape de configuration inattendue");
    };
    let messages = wire::decode_payload(payload)?;
    let response = messages.first().context("QR vide")?.to_pair_response()?;
    let (pending, confirm) = initiator.finish(&response)?;
    let (setup, round1) =
        CoordinatorSetup::start(net.network_type()).map_err(|e| anyhow!("{e}"))?;
    let shown = wire::encode_payload(&[
        Message::pair_confirm(&confirm),
        Message::seal_public(
            &pending,
            kind::DKG_ROUND1,
            b"dkg",
            &round1.to_bytes(),
            &mut UnwrapErr(SysRng),
        )?,
    ]);
    let code = pending.code();
    Ok((
        SetupStep::AwaitingCode {
            net,
            pending,
            setup,
        },
        shown,
        code,
    ))
}

/// The user confirmed that both devices show the same code.
pub fn setup_code_confirmed(step: SetupStep) -> Result<SetupStep> {
    let SetupStep::AwaitingCode {
        net,
        pending,
        setup,
    } = step
    else {
        bail!("étape de configuration inattendue");
    };
    Ok(SetupStep::AwaitingKeys {
        net,
        pairing: pending.confirm(),
        setup,
    })
}

/// Asks the user to compare the pairing code (`ask` shows it in a native
/// window and returns the answer), then confirms the step whose code was shown.
/// The step leaves `slot` before the question: while the window is open, a
/// compromised frontend could put another pairing, with an attacker's
/// co-signer, in the slot, and confirming whatever the slot holds afterwards
/// would pair the wallet with it. Returns false if the user refused.
pub fn confirm_code(
    slot: &Mutex<Option<SetupStep>>,
    ask: impl FnOnce(&str) -> bool,
) -> Result<bool> {
    let step = {
        let mut guard = slot.lock().unwrap_or_else(PoisonError::into_inner);
        if !matches!(*guard, Some(SetupStep::AwaitingCode { .. })) {
            bail!("Aucune configuration en cours.");
        }
        guard.take().context("Aucune configuration en cours.")?
    };
    let code = match &step {
        SetupStep::AwaitingCode { pending, .. } => pending.code(),
        _ => bail!("étape de configuration inattendue"),
    };
    if !ask(&code) {
        return Ok(false);
    }
    let confirmed = setup_code_confirmed(step)?;
    *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(confirmed);
    Ok(true)
}

/// Takes the co-signer's keys; stores the account, unconfirmed, and returns
/// the last payload to show with the next step, which waits for the
/// co-signer's acknowledgement. `unlock` encrypts the seat; `birthday` comes
/// from [`chain_birthday`].
pub fn setup_finish(
    data_dir: &Path,
    step: SetupStep,
    payload: &[u8],
    unlock: &SeatUnlock,
    birthday: &AccountBirthday,
    recovery: Option<(&RecoveryInput, &AccountBirthday)>,
) -> Result<(Vec<u8>, SetupStep)> {
    let SetupStep::AwaitingKeys {
        net,
        pairing,
        setup,
    } = step
    else {
        bail!("étape de configuration inattendue");
    };
    // Checked again here: another setup may have finished since this one began.
    if account(data_dir, net)?.is_some() {
        bail!("un compte FROST existe déjà sur ce réseau");
    }
    let messages = wire::decode_payload(payload)?;
    // In a recovery, the co-signer's keys come after its description of the
    // old account, which the restored member must match before anything else
    // is done.
    let restored = match recovery {
        Some((input, _)) => {
            if old_account(data_dir, net)?.is_some() {
                bail!(OLD_EXISTS);
            }
            if messages.len() != 3 {
                bail!("QR inattendu : la description de l'ancien compte et les clés du co-signataire étaient attendues");
            }
            let (_, info) = open_one_message(&messages[0], &pairing, kind::GROUP_INFO)?;
            let info =
                frost_zec::recovery::GroupInfo::from_bytes(&info).map_err(|e| anyhow!("{e}"))?;
            let restored = match &input.source {
                RecoverySource::Member3 { backup, kit_ufvk } => {
                    frost_zec::recovery::restore_member(backup, &info, kit_ufvk.as_deref())
                        .map_err(|e| anyhow!("sauvegarde du membre 3 : {e}"))?
                }
                RecoverySource::SeedFile { backup, items } => {
                    frost_zec::recovery::restore_member_v2(backup.clone(), items, &info)
                        .map_err(|e| anyhow!("sauvegarde FROST : {e}"))?
                }
            };
            if restored.member.network != net.network_type() {
                bail!("l'ancien compte est sur un autre réseau que celui choisi");
            }
            Some(restored)
        }
        None => {
            if messages.len() != 2 {
                bail!("QR inattendu : les clés du co-signataire étaient attendues");
            }
            None
        }
    };
    let keys_at = messages.len() - 2;
    let (_, theirs1) = messages[keys_at].open(&pairing, kind::DKG_ROUND1)?;
    let (_, theirs2) = messages[keys_at + 1].open(&pairing, kind::DKG_ROUND2)?;
    let (round2, group) = setup
        .finish(
            &Round1::from_bytes(&theirs1).map_err(|e| anyhow!("{e}"))?,
            &Round2::from_bytes(&theirs2).map_err(|e| anyhow!("{e}"))?,
        )
        .map_err(|e| anyhow!("{e}"))?;
    let shown = wire::encode_payload(&[Message::seal(
        &pairing,
        kind::DKG_ROUND2,
        b"dkg",
        &round2.to_bytes(),
        &mut UnwrapErr(SysRng),
    )?]);
    let digest = group.digest().map_err(|e| anyhow!("{e}"))?;
    store(
        data_dir,
        net,
        Slot::Current,
        &pairing,
        &group,
        unlock,
        birthday,
        false,
    )?;
    if let (Some(restored), Some((_, old_birthday))) = (restored, recovery) {
        // The old account answers through the new pairing; its member is the
        // one restored (member 3, or member 1 from a backup file of this
        // wallet), encrypted like any seat.
        store(
            data_dir,
            net,
            Slot::Old,
            &pairing,
            &restored,
            unlock,
            old_birthday,
            true,
        )?;
    }
    Ok((
        shown,
        SetupStep::AwaitingDone {
            net,
            pairing,
            digest,
        },
    ))
}

/// Opens one sealed message as `expected`, in the user's words when it is
/// another message (see [`open_one`]).
fn open_one_message(
    message: &Message,
    pairing: &Pairing,
    expected: u8,
) -> Result<(Vec<u8>, Vec<u8>)> {
    match message.open(pairing, expected) {
        Ok((session, plaintext)) => Ok((session, plaintext.to_vec())),
        Err(WireError::UnexpectedKind(48..=50)) => bail!(OLD_COSIGNER),
        Err(WireError::UnexpectedKind(_)) => {
            bail!(
                "ce n'est pas le message attendu du co-signataire : récupérez son dernier message"
            )
        }
        Err(e) => Err(e.into()),
    }
}

/// Opens the one sealed message of `payload` as `expected`, in the user's
/// words when it is another message (an older co-signer's, or the wrong one
/// pasted). Returns the session it is bound to and its plaintext.
fn open_one(pairing: &Pairing, payload: &[u8], expected: u8) -> Result<(Vec<u8>, Vec<u8>)> {
    let messages = wire::decode_payload(payload)?;
    let message = messages.first().context("QR vide")?;
    match message.open(pairing, expected) {
        Ok((session, plaintext)) => Ok((session, plaintext.to_vec())),
        Err(WireError::UnexpectedKind(48..=50)) => bail!(OLD_COSIGNER),
        Err(WireError::UnexpectedKind(_)) => {
            bail!(
                "ce n'est pas le message attendu du co-signataire : récupérez son dernier message"
            )
        }
        Err(e) => Err(e.into()),
    }
}

/// Takes the co-signer's acknowledgement (frost-zec spec § 4.1): once its
/// digest of the group equals this device's, the account is confirmed and its
/// address can be shown. The step is only read, so a wrong paste can be
/// followed by the right one.
pub fn setup_done(data_dir: &Path, step: &SetupStep, payload: &[u8]) -> Result<FrostAccount> {
    let SetupStep::AwaitingDone {
        net,
        pairing,
        digest,
    } = step
    else {
        bail!("étape de configuration inattendue");
    };
    let (_, bytes) = open_one(pairing, payload, kind::DKG_DONE)?;
    let done = Done::from_bytes(&bytes).map_err(|e| anyhow!("{e}"))?;
    if done.digest != *digest {
        bail!(DIFFERENT_GROUP);
    }
    confirm(data_dir, *net)
}

/// The co-signer's acknowledgement for an account left unconfirmed, after the
/// app was closed during the setup (the co-signer shows it again with
/// `frost-zec qr done`). `unlock` opens the seat, from which the digest is
/// computed again.
pub fn setup_done_later(
    data_dir: &Path,
    net: Net,
    unlock: &SeatUnlock,
    payload: &[u8],
) -> Result<FrostAccount> {
    let account = account(data_dir, net)?.context("aucun compte FROST sur ce réseau")?;
    if account.confirmed {
        return Ok(account);
    }
    let (pairing, member) = load_seat(data_dir, net, unlock)?;
    // The viewing key comes from the encrypted seat; the account file is
    // public, and must agree with it.
    let ufvk = keys::ufvk(&member.fvk, member.network).map_err(|e| anyhow!("{e}"))?;
    if ufvk != account.ufvk {
        bail!("compte FROST incohérent : le fichier du compte ne correspond pas à son siège");
    }
    let (_, bytes) = open_one(&pairing, payload, kind::DKG_DONE)?;
    let done = Done::from_bytes(&bytes).map_err(|e| anyhow!("{e}"))?;
    frost_setup::check_done(&member, &ufvk, &done).map_err(|_| anyhow!(DIFFERENT_GROUP))?;
    confirm(data_dir, net)
}

#[allow(clippy::too_many_arguments)]
fn store(
    data_dir: &Path,
    net: Net,
    slot: Slot,
    pairing: &Pairing,
    group: &Group,
    unlock: &SeatUnlock,
    birthday: &AccountBirthday,
    confirmed: bool,
) -> Result<FrostAccount> {
    let ufvk = UnifiedFullViewingKey::decode(&net.params(), &group.ufvk)
        .map_err(|e| anyhow!("clé de visualisation du groupe illisible : {e}"))?;
    // The account file is written last, so an account already in the database
    // was left there by a setup that failed before the end: nobody was shown
    // its address. The database only holds scan data; start from an empty one,
    // or the account picked later would be that one.
    if !open_slot(data_dir, net, slot)?
        .get_account_ids()?
        .is_empty()
    {
        for extension in ["sqlite", "sqlite-wal", "sqlite-shm"] {
            match std::fs::remove_file(net.slot_file(data_dir, slot, extension)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(e).context("base du compte FROST : nettoyage impossible");
                }
                _ => {}
            }
        }
    }
    let mut db = open_slot(data_dir, net, slot)?;
    db.import_account_ufvk(
        "FROST 2-of-3",
        &ufvk,
        birthday,
        AccountPurpose::ViewOnly,
        None,
    )
    .map_err(|e| anyhow!("compte FROST : import impossible ({e})"))?;
    save_seat_slot(
        data_dir,
        net,
        slot,
        unlock,
        &Seat {
            pairing: hex::encode(pairing.to_bytes()),
            key_package: hex::encode(Zeroizing::new(
                group
                    .member
                    .key_package
                    .serialize()
                    .map_err(|e| anyhow!("{e}"))?,
            )),
            public_key_package: hex::encode(
                group
                    .member
                    .public_key_package
                    .serialize()
                    .map_err(|e| anyhow!("{e}"))?,
            ),
            sk: hex::encode(group.sk),
        },
    )?;
    let account = FrostAccount {
        network: net,
        ufvk: group.ufvk.clone(),
        address: group.address.clone(),
        birthday: u32::from(birthday.height()),
        // A new account waits for the co-signer's acknowledgement; an old
        // one being recovered existed already.
        confirmed,
    };
    let path = net.slot_file(data_dir, slot, "json");
    crate::durable::replace(
        &path,
        &path.with_extension("json.tmp"),
        &serde_json::to_vec_pretty(&account)?,
    )
    .context("compte FROST : écriture impossible")?;
    Ok(account)
}

// --- Recovery: the wallet as a new coordinator (frost-zec spec § 7.2) --------------

/// Shown when a recovery would replace an old account still to sweep.
pub const OLD_EXISTS: &str =
    "un ancien compte à vider existe déjà sur ce réseau : videz-le et retirez-le d'abord";

/// The backup a recovery restores the old account's member from, read and
/// checked before the wallet pairs with the co-signer. Secret: wiped when
/// dropped.
pub struct RecoveryInput {
    source: RecoverySource,
    birthday: Option<u32>,
}

enum RecoverySource {
    /// Member 3's backup string, with the viewing key of the backup file that
    /// held it, when one did.
    Member3 {
        backup: Zeroizing<String>,
        kit_ufvk: Option<String>,
    },
    /// A version 2 payload and its items, from a backup file that this
    /// wallet's seed opened ([`backup_file`]).
    SeedFile {
        backup: frost_zec::backup2::BackupV2,
        items: Vec<frost_zec::backup2::Item>,
    },
}

impl std::fmt::Debug for RecoveryInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryInput")
            .field("backup", &"<redacted>")
            .field("from_seed_file", &self.from_seed_file())
            .field("kit_ufvk", &self.kit_ufvk().is_some())
            .field("birthday", &self.birthday)
            .finish()
    }
}

impl RecoveryInput {
    /// The old account's viewing key, when member 3's backup file holds it.
    pub fn kit_ufvk(&self) -> Option<&str> {
        match &self.source {
            RecoverySource::Member3 { kit_ufvk, .. } => kit_ufvk.as_deref(),
            RecoverySource::SeedFile { .. } => None,
        }
    }

    /// Whether the backup came from a file that this wallet's seed opened.
    pub fn from_seed_file(&self) -> bool {
        matches!(self.source, RecoverySource::SeedFile { .. })
    }
}

/// The largest backup file a recovery reads.
pub const BACKUP_FILE_MAX: usize = 16 * 1024;

/// Reads member 3's backup: a backup file (frost-zec profile 1, binary or its
/// `zkfrost-file-1:` text) under its passphrase, or a bare member backup
/// string. The file is decrypted and checked here, so a wrong passphrase is
/// said before any pairing.
pub fn recovery_input(bytes: &[u8], passphrase: &str) -> Result<RecoveryInput> {
    if bytes.len() > BACKUP_FILE_MAX {
        bail!("fichier anormalement gros pour une sauvegarde du membre 3");
    }
    let text = std::str::from_utf8(bytes).ok().map(str::trim);
    if let Some(text) = text.filter(|t| t.starts_with("zkfrost1")) {
        frost_zec::backup::Backup::decode(text)
            .map_err(|e| anyhow!("sauvegarde du membre 3 : {e}"))?;
        return Ok(RecoveryInput {
            source: RecoverySource::Member3 {
                backup: Zeroizing::new(text.to_string()),
                kit_ufvk: None,
            },
            birthday: None,
        });
    }
    let file = match text.filter(|t| t.starts_with(frost_zec::profiles::TEXT_PREFIX)) {
        Some(text) => frost_zec::profiles::from_text(text).map_err(|e| anyhow!("{e}"))?,
        None => bytes.to_vec(),
    };
    frost_zec::profiles::file_cost(&file).map_err(|e| anyhow!("sauvegarde du membre 3 : {e}"))?;
    if passphrase.is_empty() {
        bail!("entrez la phrase de passe du fichier de sauvegarde");
    }
    let contents = frost_zec::profiles::decrypt(&file, passphrase).map_err(|e| {
        if e.to_string().contains("wrong passphrase") {
            anyhow!("phrase de passe incorrecte, ou fichier de sauvegarde abîmé")
        } else {
            anyhow!("sauvegarde du membre 3 : {e}")
        }
    })?;
    Ok(RecoveryInput {
        source: RecoverySource::Member3 {
            backup: contents.backup.clone(),
            kit_ufvk: Some(contents.ufvk.clone()),
        },
        birthday: contents.birthday,
    })
}

// --- Member 1 in a backup file that the wallet's seed opens ------------------------

/// Shown when a backup file does not open with this wallet's seed.
pub const BACKUP_FILE_NOT_OURS: &str = "ce fichier de sauvegarde ne s'ouvre pas avec ce portefeuille : il vient d'un autre portefeuille, ou de l'autre réseau";

/// Shown when the file picked is not a backup file that a seed opens.
pub const NOT_A_SEED_BACKUP_FILE: &str =
    "ce fichier n'est pas un fichier de sauvegarde FROST de ce portefeuille (.zbackup)";

/// Member 1's backup file for the account on `net`, in frost-zec's draft
/// version 2 of the member backup: an age file for a post-quantum hybrid
/// recipient (ML-KEM-768 with X25519), whose key the draft derives from the
/// wallet's seed. The seed, which the user already backs up, is all that opens
/// it: no passphrase, nothing new to write down. It holds the member's share,
/// `sk`, the group key, the account's birthday and the group commitment.
/// Returns the file's bytes and its name, in the draft's form
/// (`<prefix>-seed-<tag of the seed>.zbackup`) with the network and the start
/// of the account's address as the prefix.
///
/// After the loss of this device, a wallet restored from the same seed
/// recovers the old account from the file ([`recovery_input_from_seed`]).
///
/// The seat on this device needs the seed and the device password; the file
/// needs the seed alone. Whoever gets both the seed and the file holds one
/// member of three, and `sk`: it is kept away from this device, and it is as
/// safe as the seed is.
pub fn backup_file(data_dir: &Path, net: Net, unlock: &SeatUnlock) -> Result<(String, Vec<u8>)> {
    use frost_zec::{backup2, backup_file};
    let account = account(data_dir, net)?.context("aucun compte FROST sur ce réseau")?;
    if !account.confirmed {
        bail!(NOT_CONFIRMED);
    }
    let (_, member, sk) = load_seat_parts(data_dir, net, Slot::Current, unlock)?;
    // The viewing key comes from the encrypted seat; the account file is
    // public, and must agree with it.
    let ufvk = keys::ufvk(&member.fvk, member.network).map_err(|e| anyhow!("{e}"))?;
    if ufvk != account.ufvk {
        bail!("compte FROST incohérent : le fichier du compte ne correspond pas à son siège");
    }
    let failed = |e: Box<dyn std::error::Error>| anyhow!("sauvegarde FROST : {e}");
    let envelope = backup2::Envelope::of_member(
        &member.key_package,
        &member.public_key_package,
        &sk,
        member.network,
        account.birthday,
    )
    .map_err(failed)?;
    let key = backup_file::BackupKey::from_seed(unlock.seed, member.network).map_err(failed)?;
    // `encrypt` opens the file again with the key before it returns it.
    let file = backup_file::encrypt(&envelope, &[&key]).map_err(failed)?;
    // The seed's tag alone would name every account of this seed on a network
    // alike: after a recovery, the new account's file would take the place of
    // the old account's in a folder. The start of the address tells them apart.
    let address = keys::address(&member.fvk, member.network).map_err(failed)?;
    let tag = address_tag(&address)
        .ok_or_else(|| failed("unexpected form of the account's address".into()))?;
    let name = backup_file::seed_file_name(&format!("frost-{}-{tag}", net.tag()), unlock.seed)
        .map_err(failed)?;
    Ok((name, file))
}

/// The eight characters that follow the prefix of an account's address (`u1`,
/// `utest1`), the ones the card shows first. Nothing secret: the address is
/// what payers are given.
fn address_tag(address: &str) -> Option<&str> {
    let (_, data) = address.rsplit_once('1')?;
    data.get(..8).filter(|tag| {
        tag.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    })
}

/// Whether `bytes` are a backup file that a wallet's seed opens (an age file,
/// in bytes or in its text form) and not member 3's kit: the app then asks for
/// the device password, which unlocks the seed, instead of a passphrase.
pub fn is_seed_backup_file(bytes: &[u8]) -> bool {
    use frost_zec::backup2::Form;
    matches!(
        frost_zec::backup2::form(bytes),
        Some(Form::BackupFile | Form::BackupFileText)
    )
}

/// Reads a backup file written by [`backup_file`] for a recovery: opened with
/// the key of this wallet's `seed` on `net`, then checked on its own (the
/// share against the group commitment, the keys), so that a file from another
/// wallet or a damaged one is said before any pairing.
pub fn recovery_input_from_seed(bytes: &[u8], seed: &[u8], net: Net) -> Result<RecoveryInput> {
    use frost_zec::backup2::{self, Form};
    use frost_zec::backup_file;
    if bytes.len() > BACKUP_FILE_MAX {
        bail!("fichier anormalement gros pour une sauvegarde FROST");
    }
    let file = match backup2::form(bytes) {
        Some(Form::BackupFile) => bytes.to_vec(),
        Some(Form::BackupFileText) => std::str::from_utf8(bytes)
            .map_err(|e| e.to_string().into())
            .and_then(backup_file::from_text)
            .map_err(|e| anyhow!("fichier de sauvegarde FROST illisible ({e})"))?,
        _ => bail!(NOT_A_SEED_BACKUP_FILE),
    };
    let key = backup_file::BackupKey::from_seed(seed, net.network_type())
        .map_err(|e| anyhow!("sauvegarde FROST : {e}"))?;
    let envelope = backup_file::decrypt(&file, &key).map_err(|e| {
        if e.to_string().contains("does not open the backup file") {
            anyhow!(BACKUP_FILE_NOT_OURS)
        } else {
            anyhow!("fichier de sauvegarde FROST illisible ({e})")
        }
    })?;
    let backup2::Payload::V2(backup) = envelope.payload else {
        bail!("fichier de sauvegarde FROST illisible (version 1 inattendue)");
    };
    backup2::restore(backup.clone(), &envelope.items, net.network_type(), None)
        .map_err(|e| anyhow!("sauvegarde FROST : {e}"))?;
    Ok(RecoveryInput {
        birthday: (backup.birthday != 0).then_some(backup.birthday),
        source: RecoverySource::SeedFile {
            backup,
            items: envelope.items,
        },
    })
}

/// The old account's birthday for its scan: the backup's when it holds one,
/// otherwise Ironwood's activation, before which no FROST account existed.
/// Fetched before the setup's last step consumes anything.
pub fn recovery_birthday(net: Net, input: &RecoveryInput) -> Result<AccountBirthday> {
    let activation = net
        .params()
        .activation_height(NetworkUpgrade::Nu7)
        .map(u32::from)
        .context("hauteur d'activation d'Ironwood inconnue")?;
    let height = input.birthday.unwrap_or(activation).max(activation);
    runtime()?.block_on(async {
        let mut client = client(net).await?;
        let state = client
            .get_tree_state(BlockId {
                height: u64::from(height.saturating_sub(1)),
                hash: vec![],
            })
            .await
            .map_err(|e| anyhow!("état de la chaîne Zcash illisible : {}", e.message()))?
            .into_inner();
        AccountBirthday::from_treestate(state, None)
            .map_err(|_| anyhow!("état de la chaîne Zcash invalide"))
    })
}

/// Shown when the old account has nothing spendable yet: a sync in progress,
/// or funds still short of their confirmations.
pub const SWEEP_NOT_SPENDABLE: &str = "rien à transférer pour l'instant : les fonds de l'ancien compte ne sont pas encore dépensables (synchronisation en cours ou confirmations manquantes), réessayez dans un instant";

/// Whether an account is scanned up to the chain tip it knows and holds
/// nothing, spendable or pending. Before its first sync it is not "empty".
fn is_empty_and_synced(balance: &ShieldedBalance) -> bool {
    let synced = matches!(
        (balance.scanned_height, balance.chain_height),
        (Some(scanned), Some(tip)) if scanned >= tip
    );
    synced && balance.spendable == 0 && balance.pending == 0
}

/// Shown when the old account, synced to the chain tip, holds nothing.
pub const OLD_EMPTY: &str =
    "l'ancien compte est vide : rien à transférer, vous pouvez le retirer du portefeuille";

/// Shown when a sweep is asked for without an old account.
pub const NO_OLD_ACCOUNT: &str = "aucun ancien compte à vider sur ce réseau";

/// The sweep of a recovery: every spendable note of the old account, less the
/// fee, to the new account's address. Signed like any send, by the restored
/// member and the co-signer.
pub fn sweep_prepare(data_dir: &Path, net: Net) -> Result<PreparedSend> {
    let current = account(data_dir, net)?.context("aucun compte FROST sur ce réseau")?;
    if !current.confirmed {
        bail!(NOT_CONFIRMED);
    }
    old_account(data_dir, net)?.context(NO_OLD_ACCOUNT)?;
    if is_empty_and_synced(&balance_old(data_dir, net)?) {
        bail!(OLD_EMPTY);
    }
    let recipient = zcash_address::ZcashAddress::try_from_encoded(&current.address)
        .map_err(|_| anyhow!("adresse du nouveau compte illisible"))?;
    let memo = MemoBytes::from_bytes(b"FROST recovery").expect("a short memo");
    let mut db = open_slot(data_dir, net, Slot::Old)?;
    let account = the_account(&db)?;
    let proposal = propose_send_max_transfer::<_, _, _, std::convert::Infallible>(
        &mut db,
        &net.params(),
        account,
        &[ShieldedPool::Ironwood],
        &crate::zcash::fee_rule(),
        recipient,
        Some(memo),
        MaxSpendMode::MaxSpendable,
        ConfirmationsPolicy::default(),
        &LockedInputPolicy::Exclude,
        None,
    )
    .map_err(|e| {
        let detail = e.to_string();
        if detail.contains("Must scan blocks first") {
            anyhow!("{NOT_SYNCED}")
        } else if detail.contains("Insufficient balance") {
            anyhow!("{SWEEP_NOT_SPENDABLE}")
        } else {
            anyhow!("transfert de l'ancien compte impossible ({detail})")
        }
    })?;
    let fee = proposal_fee(&proposal);
    let amount: u64 = proposal
        .steps()
        .iter()
        .flat_map(|step| step.transaction_request().payments().values())
        .filter_map(|payment| payment.amount())
        .map(u64::from)
        .sum();
    let pczt = create_pczt_from_proposal::<
        _,
        _,
        std::convert::Infallible,
        _,
        std::convert::Infallible,
        _,
    >(
        &mut db,
        &net.params(),
        &SystemClock,
        &mut UnwrapErr(SysRng),
        account,
        OvkPolicy::Sender,
        &proposal,
        None,
        BundlePadding::DEFAULT,
    )
    .map_err(|e| anyhow!("PCZT impossible ({e})"))?;
    Ok(PreparedSend {
        net,
        slot: Slot::Old,
        pczt: pczt.serialize().map_err(|e| anyhow!("PCZT : {e:?}"))?,
        summary: SpendSummary {
            amount,
            fee,
            recipient: current.address,
        },
    })
}

// --- Sending ------------------------------------------------------------------------

/// Shown when a send is tried before the account was ever synced.
pub const NOT_SYNCED: &str = "compte FROST pas encore synchronisé : synchronisez-le d'abord";

/// A send waiting for the co-signer: the PCZT and what the user confirmed.
pub struct PreparedSend {
    pub net: Net,
    /// The account it spends from: the current one, or an old one swept.
    pub slot: Slot,
    pub pczt: Vec<u8>,
    pub summary: SpendSummary,
}

fn change_strategy() -> SingleOutputChangeStrategy<crate::zcash::FeeRule, Db> {
    SingleOutputChangeStrategy::new(
        crate::zcash::fee_rule(),
        None,
        ShieldedPool::Ironwood,
        DustOutputPolicy::default(),
    )
}

fn proposal_fee<N>(proposal: &Proposal<crate::zcash::FeeRule, N>) -> u64 {
    proposal
        .steps()
        .iter()
        .map(|step| u64::from(step.balance().fee_required()))
        .sum()
}

/// A recipient the co-signer would refuse: it signs only transactions whose
/// every part it decodes, which here means Ironwood alone, so the payment must
/// go to a unified address with an Orchard receiver (Ironwood notes are paid to
/// Orchard receivers).
pub const RECIPIENT_TRANSPARENT: &str =
    "adresse transparente : le co-signataire n'accepte que les adresses protégées unifiées";
pub const RECIPIENT_SAPLING: &str =
    "adresse Sapling : le co-signataire n'accepte que les adresses protégées unifiées";
pub const RECIPIENT_NO_ORCHARD: &str =
    "adresse unifiée sans récepteur Orchard : le co-signataire ne pourrait pas la payer";

/// Checks a recipient before anything is built: a valid address, on `net`,
/// that a FROST account can pay. Shown live under the field as it is typed,
/// and checked again here before every send.
pub fn check_recipient(net: Net, to: &str) -> Result<()> {
    let (to, _) = crate::zcash::canonical_address(to)?;
    match zcash_keys::address::Address::decode(&net.params(), &to) {
        None => bail!("cette adresse est sur un autre réseau Zcash"),
        Some(zcash_keys::address::Address::Unified(address)) if address.has_orchard() => Ok(()),
        Some(zcash_keys::address::Address::Unified(_)) => bail!(RECIPIENT_NO_ORCHARD),
        Some(
            zcash_keys::address::Address::Transparent(_) | zcash_keys::address::Address::Tex(_),
        ) => bail!(RECIPIENT_TRANSPARENT),
        Some(_) => bail!(RECIPIENT_SAPLING),
    }
}

/// Proposes a payment from the FROST account and turns it into a PCZT.
pub fn send_prepare(
    data_dir: &Path,
    net: Net,
    to: &str,
    amount: u64,
    memo: Option<&str>,
) -> Result<PreparedSend> {
    if !account(data_dir, net)?
        .context("aucun compte FROST sur ce réseau")?
        .confirmed
    {
        bail!(NOT_CONFIRMED);
    }
    check_recipient(net, to)?;
    let (_, recipient) = crate::zcash::canonical_address(to)?;
    let memo = memo
        .filter(|text| !text.is_empty())
        .map(|text| {
            MemoBytes::from_bytes(text.as_bytes())
                .map_err(|_| anyhow!("mémo trop long (512 octets au plus)"))
        })
        .transpose()?;
    let value = Zatoshis::from_u64(amount).map_err(|_| anyhow!("montant hors limites"))?;
    let payment = Payment::new(recipient, Some(value), memo, None, None, vec![])
        .map_err(|e| anyhow!("paiement invalide ({e:?})"))?;
    let request = TransactionRequest::new(vec![payment])
        .map_err(|e| anyhow!("demande de paiement invalide ({e:?})"))?;
    let mut db = open(data_dir, net)?;
    let account = the_account(&db)?;
    let proposal = propose_transfer::<_, _, _, _, std::convert::Infallible>(
        &mut db,
        &net.params(),
        account,
        &GreedyInputSelector::new(),
        &change_strategy(),
        request,
        ConfirmationsPolicy::default(),
        &SpendPolicy::default(),
        None,
        None,
    )
    .map_err(|e| {
        let detail = e.to_string();
        if detail.contains("Must scan blocks first") {
            anyhow!("{NOT_SYNCED}")
        } else {
            anyhow!("envoi FROST impossible ({detail})")
        }
    })?;
    let fee = proposal_fee(&proposal);
    // Payments use the group's outgoing viewing key, which the co-signer needs
    // to read them back (frost-zec docs/spec.md § 6).
    let pczt = create_pczt_from_proposal::<
        _,
        _,
        std::convert::Infallible,
        _,
        std::convert::Infallible,
        _,
    >(
        &mut db,
        &net.params(),
        &SystemClock,
        &mut UnwrapErr(SysRng),
        account,
        OvkPolicy::Sender,
        &proposal,
        None,
        BundlePadding::DEFAULT,
    )
    .map_err(|e| anyhow!("PCZT impossible ({e})"))?;
    Ok(PreparedSend {
        net,
        slot: Slot::Current,
        pczt: pczt.serialize().map_err(|e| anyhow!("PCZT : {e:?}"))?,
        summary: SpendSummary {
            amount,
            fee,
            recipient: to.trim().to_string(),
        },
    })
}

/// A signing session waiting for the co-signer's reply.
pub struct PendingSignature {
    net: Net,
    slot: Slot,
    pairing: Pairing,
    session: CoordinatorSession,
}

/// Opens a signing session for a confirmed send: returns the request payload
/// to show and the coordinator's own check of the PCZT. `unlock` opens the
/// seat. Every call draws fresh nonces, so each request is a new session.
pub fn send_request(
    data_dir: &Path,
    prepared: &PreparedSend,
    unlock: &SeatUnlock,
) -> Result<(PendingSignature, Vec<u8>, check::Report)> {
    let (pairing, member) = load_seat_slot(data_dir, prepared.net, prepared.slot, unlock)?;
    let (session, request, report) =
        CoordinatorSession::request(&member, &prepared.pczt, &mut UnwrapErr(SysRng))
            .map_err(|e| anyhow!("{e}"))?;
    let shown = wire::encode_payload(&[Message::seal(
        &pairing,
        kind::SIGN_REQUEST,
        &request.session,
        &request.to_bytes().map_err(|e| anyhow!("{e}"))?,
        &mut UnwrapErr(SysRng),
    )?]);
    Ok((
        PendingSignature {
            net: prepared.net,
            slot: prepared.slot,
            pairing,
            session,
        },
        shown,
        report,
    ))
}

/// Reads the co-signer's reply to this session without using it: a wrong
/// paste, or a reply to an earlier request, leaves the session as it was.
pub fn read_reply(pending: &PendingSignature, payload: &[u8]) -> Result<Reply> {
    let (bound, bytes) = open_one(&pending.pairing, payload, kind::SIGN_REPLY)?;
    let reply = Reply::from_bytes(&bytes).map_err(|e| anyhow!("{e}"))?;
    let session = pending.session.session();
    if bound != session || reply.session() != session {
        bail!("cette réponse du co-signataire est celle d'une autre demande de signature");
    }
    Ok(reply)
}

/// Takes the co-signer's reply (from [`read_reply`]): signs this member's
/// part, aggregates, proves, stores and broadcasts. Consumes the session and
/// its nonces, whatever happens. Returns the transaction id.
pub fn send_finish(data_dir: &Path, pending: PendingSignature, reply: &Reply) -> Result<String> {
    let signed = pending.session.finish(reply).map_err(|e| anyhow!("{e}"))?;
    let proved = prove(signed)?;
    let mut db = open_slot(data_dir, pending.net, pending.slot)?;
    let txid = extract_and_store_transaction_from_pczt::<_, ()>(
        &mut db,
        &SystemClock,
        &mut UnwrapErr(SysRng),
        proved,
        None,
        None,
    )
    .map_err(|e| anyhow!("transaction FROST : extraction impossible ({e:?})"))?;
    let tx = db
        .get_transaction(txid)?
        .context("transaction FROST introuvable après sa construction")?;
    let mut raw = Vec::new();
    tx.write(&mut raw)
        .context("sérialisation de la transaction impossible")?;
    broadcast(pending.net, raw)?;
    Ok(txid.to_string())
}

/// Orchard-protocol proofs for the Ironwood bundle, with the circuit of the
/// PCZT's consensus branch.
fn prove(pczt: pczt::Pczt) -> Result<pczt::Pczt> {
    let branch =
        zcash_protocol::consensus::BranchId::try_from(*pczt.global().consensus_branch_id())
            .map_err(|_| anyhow!("PCZT : branche de consensus inconnue"))?;
    let mut prover = pczt::roles::prover::Prover::new(pczt);
    if prover.requires_ironwood_proof() || prover.requires_orchard_proof() {
        let version =
            zcash_primitives::transaction::components::orchard::bundle_version_for_branch(
                branch,
                orchard::ValuePool::Orchard,
            )
            .context("PCZT : branche sans Orchard")?;
        let key = orchard::circuit::ProvingKey::build(version.circuit_version());
        if prover.requires_orchard_proof() {
            prover = prover
                .create_orchard_proof(UnwrapErr(SysRng), &key)
                .map_err(|e| anyhow!("preuve Orchard impossible ({e:?})"))?;
        }
        if prover.requires_ironwood_proof() {
            prover = prover
                .create_ironwood_proof(UnwrapErr(SysRng), &key)
                .map_err(|e| anyhow!("preuve Ironwood impossible ({e:?})"))?;
        }
    }
    Ok(prover.finish())
}

fn broadcast(net: Net, raw: Vec<u8>) -> Result<()> {
    runtime()?.block_on(async {
        let mut client = client(net).await?;
        let response = client
            .send_transaction(zcash_client_backend::proto::service::RawTransaction {
                data: raw,
                height: 0,
            })
            .await
            .map_err(|e| anyhow!("diffusion impossible : {}", e.message()))?
            .into_inner();
        if response.error_code != 0 {
            bail!(
                "transaction refusée par le serveur : {}",
                response.error_message
            );
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_unified_addresses_with_an_orchard_receiver_can_be_paid() {
        use zcash_address::ToAddress;
        // A testnet FROST group's address (frost-zec keygen): unified, Orchard.
        let unified = "utest14z46743rm6rdlnev2za09q5vftu7gn5phg9nfk9yjxgmgtmrfc8w0r8gp328tl63pdaee4th50h6qjjkqxnaf63m0dap4a2ytu2kaess";
        assert!(check_recipient(Net::Test, unified).is_ok());
        assert!(check_recipient(Net::Test, &format!("  {unified}\n")).is_ok());
        assert_eq!(
            check_recipient(Net::Main, unified).unwrap_err().to_string(),
            "cette adresse est sur un autre réseau Zcash"
        );
        let transparent =
            zcash_address::ZcashAddress::from_transparent_p2pkh(NetworkType::Test, [7; 20])
                .encode();
        assert_eq!(
            check_recipient(Net::Test, &transparent)
                .unwrap_err()
                .to_string(),
            RECIPIENT_TRANSPARENT
        );
        let tex = zcash_address::ZcashAddress::from_tex(NetworkType::Test, [7; 20]).encode();
        assert_eq!(
            check_recipient(Net::Test, &tex).unwrap_err().to_string(),
            RECIPIENT_TRANSPARENT
        );
        assert_eq!(
            check_recipient(Net::Test, "utest1notanaddress")
                .unwrap_err()
                .to_string(),
            "adresse Zcash invalide"
        );
    }

    #[test]
    fn an_account_is_spent_from_only_once_its_address_is_confirmed() {
        let dir = std::env::temp_dir().join(format!("zcash-frost-confirm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // An account from before the field: finished by hand, so confirmed.
        std::fs::write(
            Net::Test.file(&dir, "json"),
            br#"{"network":"test","ufvk":"uviewtest1-x","address":"utest1-x","birthday":1}"#,
        )
        .unwrap();
        assert!(account(&dir, Net::Test).unwrap().unwrap().confirmed);

        // A new account starts unconfirmed: no send, whatever it is asked.
        let fresh = FrostAccount {
            network: Net::Main,
            ufvk: "uview1-y".into(),
            address: "u1-y".into(),
            birthday: 2,
            confirmed: false,
        };
        std::fs::write(
            Net::Main.file(&dir, "json"),
            serde_json::to_vec(&fresh).unwrap(),
        )
        .unwrap();
        let refused = send_prepare(&dir, Net::Main, "u1-anything", 1_000, None)
            .err()
            .unwrap();
        assert_eq!(refused.to_string(), NOT_CONFIRMED);

        let confirmed = confirm(&dir, Net::Main).unwrap();
        assert!(confirmed.confirmed);
        assert_eq!(
            account(&dir, Net::Main).unwrap(),
            Some(FrostAccount {
                confirmed: true,
                ..fresh
            })
        );
        assert!(!Net::Main.file(&dir, "json.tmp").exists());
        // Past the check, the send now fails on the address instead.
        let after = send_prepare(&dir, Net::Main, "u1-anything", 1_000, None)
            .err()
            .unwrap();
        assert_ne!(after.to_string(), NOT_CONFIRMED);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_removed_account_is_set_aside_not_deleted() {
        let dir = std::env::temp_dir().join(format!("zcash-frost-remove-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let main = FrostAccount {
            network: Net::Main,
            ufvk: "uview1-main".into(),
            address: "u1-main".into(),
            birthday: 3_500_000,
            confirmed: true,
        };
        let test = FrostAccount {
            network: Net::Test,
            ..main.clone()
        };
        std::fs::write(
            Net::Main.file(&dir, "json"),
            serde_json::to_vec(&main).unwrap(),
        )
        .unwrap();
        std::fs::write(Net::Main.file(&dir, "seat"), b"sealed seat").unwrap();
        std::fs::write(Net::Main.file(&dir, "sqlite"), b"scan data").unwrap();
        std::fs::write(
            Net::Test.file(&dir, "json"),
            serde_json::to_vec(&test).unwrap(),
        )
        .unwrap();

        let folder = remove(&dir, Net::Main).unwrap();

        assert!(account(&dir, Net::Main).unwrap().is_none());
        assert_eq!(account(&dir, Net::Test).unwrap(), Some(test));
        for (name, bytes) in [
            ("zcash_frost_main.seat", &b"sealed seat"[..]),
            ("zcash_frost_main.sqlite", &b"scan data"[..]),
        ] {
            assert_eq!(std::fs::read(folder.join(name)).unwrap(), bytes);
            assert!(!dir.join(name).exists());
        }
        let kept: FrostAccount =
            serde_json::from_slice(&std::fs::read(folder.join("zcash_frost_main.json")).unwrap())
                .unwrap();
        assert_eq!(kept, main);
        assert!(remove(&dir, Net::Main).is_err(), "nothing left to remove");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    const TEST_SEED: [u8; 64] = [3u8; 64];
    const TEST_PASSWORD: &str = "un mot de passe de test bien assez long";

    fn test_unlock() -> SeatUnlock<'static> {
        SeatUnlock {
            seed: &TEST_SEED,
            password: TEST_PASSWORD,
        }
    }

    /// A seat with real key packages and pairing, and the pairing's bytes.
    fn test_seat() -> (Seat, Vec<u8>) {
        let (key_packages, public_key_package) = frost_zec::dkg::run(3, 2).unwrap();
        let key_package = key_packages.into_values().next().unwrap();
        let pairing_bytes = {
            let mut rng = UnwrapErr(SysRng);
            let (i, init) = Initiator::start(&mut rng);
            let (r, response) = frost_zec::channel::Responder::respond(&init, &mut rng).unwrap();
            let (pending, confirm) = i.finish(&response).unwrap();
            drop(r.finish(&confirm).unwrap());
            pending.confirm().to_bytes()
        };
        let seat = Seat {
            pairing: hex::encode(&pairing_bytes),
            key_package: hex::encode(key_package.serialize().unwrap()),
            public_key_package: hex::encode(public_key_package.serialize().unwrap()),
            sk: hex::encode([7u8; 32]),
        };
        (seat, pairing_bytes.to_vec())
    }

    /// A seat as wallets before 2.19.0 wrote it: version 1, the key from the
    /// seed alone.
    fn write_v1_seat(dir: &Path, net: Net, slot: Slot, seed: &[u8], seat: &Seat) {
        let plaintext = serde_json::to_vec(seat).unwrap();
        let nonce = [9u8; NONCE_LEN];
        let ciphertext = XChaCha20Poly1305::new(&(*seat_key(seed, net)).into())
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &plaintext,
                    aad: &seat_aad(SEAT_AAD_V1, net, slot, &[]),
                },
            )
            .unwrap();
        let mut file = vec![SEAT_V1];
        file.extend_from_slice(&nonce);
        file.extend_from_slice(&ciphertext);
        std::fs::write(net.slot_file(dir, slot, "seat"), file).unwrap();
    }

    fn first_byte(path: &Path) -> u8 {
        std::fs::read(path).unwrap()[0]
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("zcash-frost-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_seat_opens_only_with_its_seed_password_network_and_slot() {
        let dir = temp_dir("seat");
        let (seat, pairing_bytes) = test_seat();
        save_seat(&dir, Net::Test, &test_unlock(), &seat).unwrap();
        let path = Net::Test.file(&dir, "seat");
        assert_eq!(first_byte(&path), SEAT_V2);
        let (pairing, member) = load_seat(&dir, Net::Test, &test_unlock()).unwrap();
        assert_eq!(pairing.to_bytes().to_vec(), pairing_bytes);
        assert_eq!(member.network, NetworkType::Test);
        // The seed alone is not enough: another password fails, as does
        // another seed with the right password.
        let wrong_password = SeatUnlock {
            seed: &TEST_SEED,
            password: "un autre mot de passe assez long",
        };
        let error = load_seat(&dir, Net::Test, &wrong_password)
            .err()
            .expect("another password must not open the seat");
        assert_eq!(error.to_string(), SEAT_LOCKED);
        let other_seed = SeatUnlock {
            seed: &[4u8; 64],
            password: TEST_PASSWORD,
        };
        assert!(load_seat(&dir, Net::Test, &other_seed).is_err());
        // Nor can the file stand in for the old account's, or the other network's.
        std::fs::copy(&path, Net::Test.slot_file(&dir, Slot::Old, "seat")).unwrap();
        assert!(load_seat_slot(&dir, Net::Test, Slot::Old, &test_unlock()).is_err());
        std::fs::rename(&path, Net::Main.file(&dir, "seat")).unwrap();
        assert!(load_seat(&dir, Net::Main, &test_unlock()).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_changed_header_fails_and_costs_are_bounded() {
        let dir = temp_dir("header");
        let (seat, _) = test_seat();
        save_seat(&dir, Net::Test, &test_unlock(), &seat).unwrap();
        let path = Net::Test.file(&dir, "seat");
        let good = std::fs::read(&path).unwrap();
        // A changed salt, or a memory cost raised within the bounds (64 to 65
        // KiB here), fails decryption.
        for at in [13, 1] {
            let mut file = good.clone();
            file[at] ^= 1;
            std::fs::write(&path, &file).unwrap();
            assert!(load_seat(&dir, Net::Test, &test_unlock()).is_err());
        }
        // A cost past the ceiling is refused before Argon2 runs.
        let mut file = good.clone();
        file[1..5].copy_from_slice(&(SEAT_MAX_COST.m_cost_kib + 1).to_le_bytes());
        std::fs::write(&path, &file).unwrap();
        let error = load_seat(&dir, Net::Test, &test_unlock())
            .err()
            .expect("a cost past the ceiling must be refused");
        assert!(error.to_string().contains("coûts Argon2 refusés"));
        // A truncated file is unreadable rather than a panic.
        std::fs::write(&path, &good[..V2_HEADER_LEN + 3]).unwrap();
        assert!(load_seat(&dir, Net::Test, &test_unlock()).is_err());
        std::fs::write(&path, &good).unwrap();
        load_seat(&dir, Net::Test, &test_unlock()).unwrap();
        // The real floor: less than RFC 9106's second option is refused, the
        // option itself and the ceiling are accepted.
        assert!(check_cost(SEAT_COST, SEAT_COST).is_ok());
        assert!(check_cost(SEAT_MAX_COST, SEAT_COST).is_ok());
        for weaker in [
            Cost {
                m_cost_kib: SEAT_COST.m_cost_kib / 2,
                ..SEAT_COST
            },
            Cost {
                t_cost: 2,
                ..SEAT_COST
            },
            Cost {
                p_cost: 1,
                ..SEAT_COST
            },
        ] {
            assert!(check_cost(weaker, SEAT_COST).is_err());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_version_1_seat_is_converted_when_it_is_read() {
        let dir = temp_dir("v1");
        let (seat, pairing_bytes) = test_seat();
        write_v1_seat(&dir, Net::Test, Slot::Current, &TEST_SEED, &seat);
        let path = Net::Test.file(&dir, "seat");
        assert_eq!(first_byte(&path), SEAT_V1);
        // Another seed can't open it, and leaves it as it was.
        let other_seed = SeatUnlock {
            seed: &[4u8; 64],
            password: TEST_PASSWORD,
        };
        assert!(load_seat(&dir, Net::Test, &other_seed).is_err());
        assert_eq!(first_byte(&path), SEAT_V1);
        // Read with the seed and password, it is written again as version 2.
        let (pairing, _) = load_seat(&dir, Net::Test, &test_unlock()).unwrap();
        assert_eq!(pairing.to_bytes().to_vec(), pairing_bytes);
        assert_eq!(first_byte(&path), SEAT_V2);
        assert!(!path.with_extension("seat.tmp").exists());
        // From then on the password is needed.
        let wrong_password = SeatUnlock {
            seed: &TEST_SEED,
            password: "un autre mot de passe assez long",
        };
        assert!(load_seat(&dir, Net::Test, &wrong_password).is_err());
        load_seat(&dir, Net::Test, &test_unlock()).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn every_version_1_seat_is_upgraded_set_aside_ones_included() {
        let dir = temp_dir("upgrade");
        let (seat, _) = test_seat();
        let set_aside = dir.join(REMOVED_DIR).join("main-1700000000");
        std::fs::create_dir_all(&set_aside).unwrap();
        // A stray file next to the accounts set aside is not an error.
        std::fs::write(dir.join(REMOVED_DIR).join("notes.txt"), b"not an account").unwrap();
        write_v1_seat(&dir, Net::Main, Slot::Current, &TEST_SEED, &seat);
        write_v1_seat(&dir, Net::Main, Slot::Old, &TEST_SEED, &seat);
        write_v1_seat(&dir, Net::Test, Slot::Old, &TEST_SEED, &seat);
        write_v1_seat(&set_aside, Net::Main, Slot::Current, &TEST_SEED, &seat);
        // Already version 2: left alone.
        save_seat(&dir, Net::Test, &test_unlock(), &seat).unwrap();
        let untouched = std::fs::read(Net::Test.file(&dir, "seat")).unwrap();

        assert_eq!(upgrade_seats(&dir, &test_unlock()).unwrap(), 4);
        for path in [
            Net::Main.slot_file(&dir, Slot::Current, "seat"),
            Net::Main.slot_file(&dir, Slot::Old, "seat"),
            Net::Test.slot_file(&dir, Slot::Old, "seat"),
            Net::Main.slot_file(&set_aside, Slot::Current, "seat"),
        ] {
            assert_eq!(first_byte(&path), SEAT_V2, "{}", path.display());
        }
        assert_eq!(
            std::fs::read(Net::Test.file(&dir, "seat")).unwrap(),
            untouched
        );
        // Each converted seat opens where it is, with the password.
        load_seat_slot(&dir, Net::Main, Slot::Old, &test_unlock()).unwrap();
        load_seat(&set_aside, Net::Main, &test_unlock()).unwrap();
        // Nothing left to convert.
        assert_eq!(upgrade_seats(&dir, &test_unlock()).unwrap(), 0);

        // A seat another wallet left behind is reported, after the others.
        write_v1_seat(&dir, Net::Main, Slot::Current, &[5u8; 64], &seat);
        write_v1_seat(&set_aside, Net::Test, Slot::Current, &TEST_SEED, &seat);
        assert!(upgrade_seats(&dir, &test_unlock()).is_err());
        assert_eq!(
            first_byte(&Net::Test.slot_file(&set_aside, Slot::Current, "seat")),
            SEAT_V2
        );
        assert_eq!(first_byte(&Net::Main.file(&dir, "seat")), SEAT_V1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A setup up to the code comparison, against a co-signer's pair-response.
    fn awaiting_code(dir: &Path) -> SetupStep {
        let (step, shown) = setup_start(dir, Net::Test).unwrap();
        let init = wire::decode_payload(&shown).unwrap()[0]
            .to_pair_init()
            .unwrap();
        let (_, response) =
            frost_zec::channel::Responder::respond(&init, &mut UnwrapErr(SysRng)).unwrap();
        let payload = wire::encode_payload(&[Message::pair_response(&response)]);
        setup_response(step, &payload).unwrap().0
    }

    fn pairing_id(step: &SetupStep) -> [u8; 16] {
        match step {
            SetupStep::AwaitingCode { pending, .. } => pending.id(),
            SetupStep::AwaitingKeys { pairing, .. } | SetupStep::AwaitingDone { pairing, .. } => {
                pairing.id()
            }
            SetupStep::AwaitingResponse { .. } => panic!("no pairing yet"),
        }
    }

    #[test]
    fn the_pairing_confirmed_is_the_one_whose_code_was_shown() {
        let dir = std::env::temp_dir().join(format!("zcash-frost-code-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let shown = awaiting_code(&dir);
        let shown_id = pairing_id(&shown);
        let slot = Mutex::new(Some(shown));
        // While the native window is open, a compromised frontend puts another
        // pairing in the slot; the user confirms the code they were shown.
        let confirmed = confirm_code(&slot, |_code| {
            *slot.lock().unwrap() = Some(awaiting_code(&dir));
            true
        })
        .unwrap();
        assert!(confirmed);
        let step = slot.lock().unwrap().take().unwrap();
        assert!(matches!(step, SetupStep::AwaitingKeys { .. }));
        assert_eq!(pairing_id(&step), shown_id);

        // Refused: nothing is confirmed. No setup waiting: an error.
        let slot = Mutex::new(Some(awaiting_code(&dir)));
        assert!(!confirm_code(&slot, |_| false).unwrap());
        assert!(slot.lock().unwrap().is_none());
        assert!(confirm_code(&slot, |_| true).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
    /// The co-signer's side of a whole setup, played by frost-zec's own code
    /// against this module, up to the stored account waiting for dkg-done.
    struct Cosigner {
        pairing: Pairing,
        group: Group,
    }

    fn setup_until_done(dir: &Path) -> (SetupStep, Cosigner) {
        setup_with(dir, None).unwrap()
    }

    fn test_birthday(height: u32) -> AccountBirthday {
        use zcash_client_backend::data_api::chain::ChainState;
        AccountBirthday::from_parts(
            ChainState::empty(
                zcash_protocol::consensus::BlockHeight::from_u32(height - 1),
                zcash_primitives::block::BlockHash([0; 32]),
            ),
            None,
        )
    }

    /// A setup to the stored account waiting for dkg-done; with `recovery`,
    /// the co-signer first describes the old group (`info`) and the wallet
    /// restores member 3 from `input`.
    fn setup_with(
        dir: &Path,
        recovery: Option<(&RecoveryInput, frost_zec::recovery::GroupInfo)>,
    ) -> Result<(SetupStep, Cosigner)> {
        use frost_zec::setup::CosignerSetup;
        let mut rng = UnwrapErr(SysRng);
        let (step, shown) = setup_start(dir, Net::Test).unwrap();
        let init = wire::decode_payload(&shown).unwrap()[0]
            .to_pair_init()
            .unwrap();
        let (responder, response) =
            frost_zec::channel::Responder::respond(&init, &mut rng).unwrap();
        let (step, shown, _) = setup_response(
            step,
            &wire::encode_payload(&[Message::pair_response(&response)]),
        )
        .unwrap();
        let step = setup_code_confirmed(step).unwrap();
        let messages = wire::decode_payload(&shown).unwrap();
        let pairing = responder
            .finish(&messages[0].to_pair_confirm().unwrap())
            .unwrap()
            .confirm();
        let (_, theirs1) = messages[1].open(&pairing, kind::DKG_ROUND1).unwrap();
        let (cosigner_setup, round1, round2) =
            CosignerSetup::respond(NetworkType::Test, &Round1::from_bytes(&theirs1).unwrap())
                .unwrap();
        let mut sealed = Vec::new();
        if let Some((_, info)) = &recovery {
            sealed.push(
                Message::seal(
                    &pairing,
                    kind::GROUP_INFO,
                    b"dkg",
                    &info.to_bytes().unwrap(),
                    &mut rng,
                )
                .unwrap(),
            );
        }
        sealed.extend([
            Message::seal(
                &pairing,
                kind::DKG_ROUND1,
                b"dkg",
                &round1.to_bytes(),
                &mut rng,
            )
            .unwrap(),
            Message::seal(
                &pairing,
                kind::DKG_ROUND2,
                b"dkg",
                &round2.to_bytes(),
                &mut rng,
            )
            .unwrap(),
        ]);
        let keys = wire::encode_payload(&sealed);
        let birthday = test_birthday(4_600_001);
        let old_birthday = test_birthday(4_465_026);
        let (last, step) = setup_finish(
            dir,
            step,
            &keys,
            &test_unlock(),
            &birthday,
            recovery.as_ref().map(|(input, _)| (*input, &old_birthday)),
        )?;
        let (_, theirs2) = wire::decode_payload(&last).unwrap()[0]
            .open(&pairing, kind::DKG_ROUND2)
            .unwrap();
        let (group, backup) = cosigner_setup
            .finish(&Round2::from_bytes(&theirs2).unwrap())
            .unwrap();
        frost_setup::check_backup(&backup.backup_string().unwrap(), &group).unwrap();
        Ok((step, Cosigner { pairing, group }))
    }

    /// An old group, from frost-zec's own key generation: its co-signer's
    /// member 2 and member 3.
    fn old_group() -> (Group, Group) {
        group_on(NetworkType::Test)
    }

    fn group_on(network: NetworkType) -> (Group, Group) {
        use frost_zec::setup::{CoordinatorSetup, CosignerSetup};
        let (coordinator, c1) = CoordinatorSetup::start(network).unwrap();
        let (cosigner, s1, s2) = CosignerSetup::respond(network, &c1).unwrap();
        let (c2, _) = coordinator.finish(&s1, &s2).unwrap();
        cosigner.finish(&c2).unwrap()
    }

    /// Writes an account file for `group` where the app keeps it, or in `folder`.
    fn write_account(path: &Path, group: &Group) {
        let account = FrostAccount {
            network: Net::Main,
            ufvk: group.ufvk.clone(),
            address: group.address.clone(),
            birthday: 3_500_000,
            confirmed: true,
        };
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, serde_json::to_vec(&account).unwrap()).unwrap();
    }

    #[test]
    fn the_wallets_frost_addresses_are_recognized_wherever_the_account_is() {
        let dir = std::env::temp_dir().join(format!("zcash-frost-holds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (current, _) = group_on(NetworkType::Main);
        let (old, _) = group_on(NetworkType::Main);
        let (set_aside, _) = group_on(NetworkType::Main);
        let (stranger, _) = group_on(NetworkType::Main);
        let (testnet, _) = group_on(NetworkType::Test);

        // No account yet: nothing is the wallet's.
        assert!(!holds_mainnet_address(&dir, &current.address).unwrap());

        write_account(&Net::Main.file(&dir, "json"), &current);
        write_account(&Net::Main.slot_file(&dir, Slot::Old, "json"), &old);
        let removed = dir.join(REMOVED_DIR);
        write_account(
            &removed
                .join("main-1700000000")
                .join("zcash_frost_main.json"),
            &set_aside,
        );
        // A testnet account set aside is not a Mainnet one.
        write_account(
            &removed
                .join("test-1700000000")
                .join("zcash_frost_test.json"),
            &stranger,
        );

        for group in [&current, &old, &set_aside] {
            assert!(holds_mainnet_address(&dir, &group.address).unwrap());
            // Another diversified address of the same account, with spaces
            // around it as pasted.
            let other = UnifiedFullViewingKey::decode(&Net::Main.params(), &group.ufvk)
                .unwrap()
                .address(
                    zip32::DiversifierIndex::from(7u32),
                    zcash_keys::keys::UnifiedAddressRequest::ORCHARD,
                )
                .unwrap()
                .encode(&Net::Main.params());
            assert_ne!(other, group.address);
            assert!(holds_mainnet_address(&dir, &format!("  {other} ")).unwrap());
        }
        assert!(!holds_mainnet_address(&dir, &stranger.address).unwrap());
        // Not Mainnet unified addresses: none of the wallet's.
        assert!(!holds_mainnet_address(&dir, &testnet.address).unwrap());
        assert!(!holds_mainnet_address(&dir, "t1VtnnhTYhmADh7L2uKU3Sev7GscBHT6HfE").unwrap());
        assert!(!holds_mainnet_address(&dir, "not an address").unwrap());

        // An account file set aside that cannot be read refuses rather than
        // letting a send through.
        std::fs::write(
            removed
                .join("main-1700000000")
                .join("zcash_frost_main.json"),
            b"{",
        )
        .unwrap();
        assert!(holds_mainnet_address(&dir, &stranger.address).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_lost_wallet_is_recovered_from_member_3() {
        let dir = std::env::temp_dir().join(format!("zcash-frost-recover-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (two, three) = old_group();
        // The file as the co-signer writes it at setup: under a passphrase it generates.
        let (file, passphrase) = frost_zec::profiles::protect(&frost_zec::profiles::Contents {
            backup: Zeroizing::new(three.backup_string().unwrap()),
            ufvk: two.ufvk.clone(),
            birthday: Some(4_500_000),
            label: None,
        })
        .unwrap();
        assert!(recovery_input(&file, "wrong")
            .unwrap_err()
            .to_string()
            .contains("phrase de passe"));
        let input = recovery_input(&file, &passphrase).unwrap();
        assert_eq!(input.kit_ufvk(), Some(two.ufvk.as_str()));
        // The text form and the bare string are read too.
        recovery_input(frost_zec::profiles::to_text(&file).as_bytes(), &passphrase).unwrap();
        recovery_input(three.backup_string().unwrap().as_bytes(), "").unwrap();

        let info = frost_zec::recovery::GroupInfo::new(&two.member, &two.ufvk);
        let (step, cosigner) = setup_with(&dir, Some((&input, info))).unwrap();
        // The old account is stored, member 3 restored in its seat.
        let old = old_account(&dir, Net::Test).unwrap().unwrap();
        assert_eq!(old.address, two.address);
        assert!(old.confirmed);
        let (_, member) = load_seat_slot(&dir, Net::Test, Slot::Old, &test_unlock()).unwrap();
        assert_eq!(member.id(), three.member.id());
        assert_eq!(member.fvk, two.member.fvk);
        // The current seat cannot be read as the old one, nor the reverse.
        std::fs::copy(
            Net::Test.slot_file(&dir, Slot::Old, "seat"),
            dir.join("old.seat"),
        )
        .unwrap();
        std::fs::copy(
            Net::Test.slot_file(&dir, Slot::Current, "seat"),
            Net::Test.slot_file(&dir, Slot::Old, "seat"),
        )
        .unwrap();
        assert!(load_seat_slot(&dir, Net::Test, Slot::Old, &test_unlock()).is_err());
        // The new account, confirmed by the acknowledgement as any setup.
        let confirmed =
            setup_done(&dir, &step, &acknowledgement(&cosigner, &cosigner.group)).unwrap();
        assert!(confirmed.confirmed);
        assert_ne!(confirmed.address, old.address);
        // A second recovery waits until the old account is swept and removed.
        assert!(remove_old(&dir, Net::Test).is_ok());
        assert!(old_account(&dir, Net::Test).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_old_account_is_empty_only_once_synced() {
        let balance = |spendable, pending, scanned, tip| ShieldedBalance {
            spendable,
            pending,
            scanned_height: scanned,
            chain_height: tip,
            progress: None,
        };
        assert!(is_empty_and_synced(&balance(0, 0, Some(100), Some(100))));
        // Not synced yet: its funds may still be found.
        assert!(!is_empty_and_synced(&balance(0, 0, None, None)));
        assert!(!is_empty_and_synced(&balance(0, 0, Some(90), Some(100))));
        // Funds still to confirm, or spendable: not empty.
        assert!(!is_empty_and_synced(&balance(0, 1, Some(100), Some(100))));
        assert!(!is_empty_and_synced(&balance(1, 0, Some(100), Some(100))));
    }

    #[test]
    fn a_cosigner_describing_another_group_is_refused() {
        let dir = std::env::temp_dir().join(format!("zcash-frost-lying-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (two, three) = old_group();
        let (other, _) = old_group();
        let (file, passphrase) = frost_zec::profiles::protect(&frost_zec::profiles::Contents {
            backup: Zeroizing::new(three.backup_string().unwrap()),
            ufvk: two.ufvk.clone(),
            birthday: None,
            label: None,
        })
        .unwrap();
        let input = recovery_input(&file, &passphrase).unwrap();
        let lying = frost_zec::recovery::GroupInfo::new(&other.member, &other.ufvk);
        let refused = setup_with(&dir, Some((&input, lying)))
            .err()
            .unwrap()
            .to_string();
        assert!(refused.contains("membre 3"), "{refused}");
        assert!(
            account(&dir, Net::Test).unwrap().is_none(),
            "nothing stored"
        );
        assert!(old_account(&dir, Net::Test).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The wallet's own member, kept in a backup file that its seed opens: a
    /// wallet restored from that seed on another computer recovers the old
    /// account from the file, with no passphrase.
    #[test]
    fn a_lost_wallet_is_recovered_from_its_own_backup_file() {
        let root =
            std::env::temp_dir().join(format!("zcash-frost-seedfile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (lost, restored) = (root.join("lost"), root.join("restored"));
        std::fs::create_dir_all(&lost).unwrap();
        std::fs::create_dir_all(&restored).unwrap();

        // The first computer: an account, confirmed by the co-signer.
        let (step, old_cosigner) = setup_until_done(&lost);
        // No backup file before the co-signer acknowledged: the account may
        // never be able to sign.
        assert_eq!(
            backup_file(&lost, Net::Test, &test_unlock())
                .unwrap_err()
                .to_string(),
            NOT_CONFIRMED
        );
        let account = setup_done(
            &lost,
            &step,
            &acknowledgement(&old_cosigner, &old_cosigner.group),
        )
        .unwrap();
        let (_, lost_member) = load_seat(&lost, Net::Test, &test_unlock()).unwrap();

        // The seat needs the device password; the file is then written.
        let wrong_password = SeatUnlock {
            seed: &TEST_SEED,
            password: "another password",
        };
        assert!(backup_file(&lost, Net::Test, &wrong_password).is_err());
        let (name, file) = backup_file(&lost, Net::Test, &test_unlock()).unwrap();
        // The name: the network, the start of the address the card shows, then
        // the draft's `-seed-<tag>.zbackup`, which frost-zec still reads.
        let start = &account.address["utest1".len()..][..8];
        let prefix = format!("frost-test-{start}-seed-");
        assert!(
            name.starts_with(&prefix) && name.ends_with(".zbackup"),
            "{name}"
        );
        assert_eq!(name.len(), prefix.len() + 8 + ".zbackup".len());
        let seed_tag = name[prefix.len()..]
            .trim_end_matches(".zbackup")
            .to_string();
        assert!(matches!(
            frost_zec::backup_file::name_hint(&name),
            frost_zec::backup_file::NameHint::Seed(tag) if tag == seed_tag
        ));
        assert!(file.starts_with(b"age-encryption.org/v1\n"));
        assert!(file.len() < BACKUP_FILE_MAX);
        assert!(is_seed_backup_file(&file));
        // Nothing of the account is readable in it.
        let text = String::from_utf8_lossy(&file);
        assert!(!text.contains("zkfrost") && !text.contains(&account.ufvk));
        // Two files of one account differ, and each opens.
        let (_, again) = backup_file(&lost, Net::Test, &test_unlock()).unwrap();
        assert_ne!(file, again);

        // The seed opens it: the same seed on the other network, or another
        // seed, does not.
        let other_seed = [9u8; 32];
        for (seed, net) in [(&TEST_SEED[..], Net::Main), (&other_seed[..], Net::Test)] {
            assert_eq!(
                recovery_input_from_seed(&file, seed, net)
                    .unwrap_err()
                    .to_string(),
                BACKUP_FILE_NOT_OURS
            );
        }
        let input = recovery_input_from_seed(&file, &TEST_SEED, Net::Test).unwrap();
        assert!(input.from_seed_file());
        assert_eq!(input.kit_ufvk(), None);
        assert_eq!(input.birthday, Some(account.birthday));
        assert!(!format!("{input:?}").contains("zkfrost"));
        // The text form is read too, and `again` as well as the first file.
        let armored = frost_zec::backup_file::to_text(&file);
        assert!(is_seed_backup_file(armored.as_bytes()));
        recovery_input_from_seed(armored.as_bytes(), &TEST_SEED, Net::Test).unwrap();
        recovery_input_from_seed(&again, &TEST_SEED, Net::Test).unwrap();
        // A damaged file, a truncated one, and a file that is not one.
        let mut damaged = file.clone();
        let last = damaged.len() - 20;
        damaged[last] ^= 1;
        for bad in [&damaged[..], &file[..file.len() / 2]] {
            let refused = recovery_input_from_seed(bad, &TEST_SEED, Net::Test)
                .unwrap_err()
                .to_string();
            assert!(refused.contains("illisible"), "{refused}");
        }
        assert_eq!(
            recovery_input_from_seed(b"zkfrost1qqqq", &TEST_SEED, Net::Test)
                .unwrap_err()
                .to_string(),
            NOT_A_SEED_BACKUP_FILE
        );
        // Member 3's kit is not such a file, and is still read as before.
        let (_, three) = old_group();
        assert!(!is_seed_backup_file(
            three.backup_string().unwrap().as_bytes()
        ));
        assert!(
            !recovery_input(three.backup_string().unwrap().as_bytes(), "")
                .unwrap()
                .from_seed_file()
        );

        // The second computer, restored from the same seed: the co-signer
        // describes the old group, and the file gives member 1 back.
        let info = frost_zec::recovery::GroupInfo::new(
            &old_cosigner.group.member,
            &old_cosigner.group.ufvk,
        );
        let (step, cosigner) = setup_with(&restored, Some((&input, info))).unwrap();
        let old = old_account(&restored, Net::Test).unwrap().unwrap();
        assert_eq!(old.address, account.address);
        assert_eq!(old.ufvk, account.ufvk);
        assert!(old.confirmed);
        let (_, member) = load_seat_slot(&restored, Net::Test, Slot::Old, &test_unlock()).unwrap();
        assert_eq!(member.id(), lost_member.id());
        assert_eq!(
            member.key_package.signing_share(),
            lost_member.key_package.signing_share()
        );
        assert_eq!(member.fvk, lost_member.fvk);
        // The new account is another one, confirmed as after any setup.
        let confirmed = setup_done(
            &restored,
            &step,
            &acknowledgement(&cosigner, &cosigner.group),
        )
        .unwrap();
        assert!(confirmed.confirmed);
        assert_ne!(confirmed.address, old.address);
        // The new account's file does not take the old one's name, though both
        // are on the same seed and the same network.
        let (new_name, _) = backup_file(&restored, Net::Test, &test_unlock()).unwrap();
        assert_ne!(new_name, name);
        assert!(
            new_name.ends_with(&format!("-seed-{seed_tag}.zbackup")),
            "{new_name}"
        );
        assert!(new_name.contains(&confirmed.address["utest1".len()..][..8]));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_start_of_an_address_names_its_backup_file() {
        assert_eq!(address_tag("u1qpzry9x8gf2tvdw0s3jn54"), Some("qpzry9x8"));
        assert_eq!(address_tag("utest1r2293pr4sc9q66ek8zn9"), Some("r2293pr4"));
        // Not an address: no separator, too short after it, or other characters.
        for odd in ["", "utest", "u1qpzry9x", "u1QPZRY9X8GF2", "u1qpzr/9x8gf2"] {
            assert_eq!(address_tag(odd), None, "{odd}");
        }
    }

    #[test]
    fn a_cosigner_describing_another_group_than_the_backup_file_is_refused() {
        let root = std::env::temp_dir().join(format!("zcash-frost-seedlie-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (lost, restored) = (root.join("lost"), root.join("restored"));
        std::fs::create_dir_all(&lost).unwrap();
        std::fs::create_dir_all(&restored).unwrap();
        let (step, old_cosigner) = setup_until_done(&lost);
        setup_done(
            &lost,
            &step,
            &acknowledgement(&old_cosigner, &old_cosigner.group),
        )
        .unwrap();
        let (_, file) = backup_file(&lost, Net::Test, &test_unlock()).unwrap();
        let input = recovery_input_from_seed(&file, &TEST_SEED, Net::Test).unwrap();
        let (other, _) = old_group();
        let lying = frost_zec::recovery::GroupInfo::new(&other.member, &other.ufvk);
        let refused = setup_with(&restored, Some((&input, lying)))
            .err()
            .unwrap()
            .to_string();
        assert!(refused.starts_with("sauvegarde FROST : "), "{refused}");
        assert!(refused.contains("another group"), "{refused}");
        assert!(
            account(&restored, Net::Test).unwrap().is_none(),
            "nothing stored"
        );
        assert!(old_account(&restored, Net::Test).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    fn acknowledgement(cosigner: &Cosigner, group: &Group) -> Vec<u8> {
        wire::encode_payload(&[Message::seal(
            &cosigner.pairing,
            kind::DKG_DONE,
            b"dkg",
            &group.done().unwrap().to_bytes(),
            &mut UnwrapErr(SysRng),
        )
        .unwrap()])
    }

    #[test]
    fn a_setup_ends_only_with_the_cosigners_acknowledgement() {
        let dir = std::env::temp_dir().join(format!("zcash-frost-done-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (step, cosigner) = setup_until_done(&dir);
        // Stored, but no address to fund and no send before the acknowledgement.
        assert!(!account(&dir, Net::Test).unwrap().unwrap().confirmed);

        // Another group's acknowledgement, under this pairing, is refused, and
        // the setup still waits.
        let other = {
            let other_dir = dir.join("other");
            std::fs::create_dir_all(&other_dir).unwrap();
            setup_until_done(&other_dir).1.group
        };
        let refused = setup_done(&dir, &step, &acknowledgement(&cosigner, &other))
            .unwrap_err()
            .to_string();
        assert_eq!(refused, DIFFERENT_GROUP);
        // A message of another kind is refused in the user's words.
        let wrong = wire::encode_payload(&[Message::seal(
            &cosigner.pairing,
            kind::SIGN_REPLY,
            b"dkg",
            b"x",
            &mut UnwrapErr(SysRng),
        )
        .unwrap()]);
        assert!(setup_done(&dir, &step, &wrong)
            .unwrap_err()
            .to_string()
            .contains("pas le message attendu"));
        assert!(!account(&dir, Net::Test).unwrap().unwrap().confirmed);

        // The co-signer's own acknowledgement confirms the account.
        let confirmed =
            setup_done(&dir, &step, &acknowledgement(&cosigner, &cosigner.group)).unwrap();
        assert!(confirmed.confirmed);
        assert_eq!(confirmed.address, cosigner.group.address);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unfinished_setup_is_finished_later_from_the_seat() {
        let dir = std::env::temp_dir().join(format!("zcash-frost-later-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // The app closed before the acknowledgement came: the step is gone.
        let (_, cosigner) = setup_until_done(&dir);
        let payload = acknowledgement(&cosigner, &cosigner.group);
        // Another seed, or another password, cannot open the seat.
        let other_seed = SeatUnlock {
            seed: &[4u8; 64],
            password: TEST_PASSWORD,
        };
        assert!(setup_done_later(&dir, Net::Test, &other_seed, &payload).is_err());
        let other_password = SeatUnlock {
            seed: &TEST_SEED,
            password: "un autre mot de passe assez long",
        };
        assert!(setup_done_later(&dir, Net::Test, &other_password, &payload).is_err());
        let account = setup_done_later(&dir, Net::Test, &test_unlock(), &payload).unwrap();
        assert!(account.confirmed);
        assert_eq!(account.address, cosigner.group.address);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
