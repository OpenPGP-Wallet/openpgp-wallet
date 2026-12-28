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

use anyhow::{anyhow, bail, Context, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use frost_zec::channel::{Initiator, Pairing, PendingPairing};
use frost_zec::cosigning::{CoordinatorSession, Member, Reply, MAX_SPENDS};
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
use zcash_client_backend::fees::{
    zip317::SingleOutputChangeStrategy, DustOutputPolicy, TransactionBalance,
};
use zcash_client_backend::proposal::{Proposal, ShieldedInputs};
use zcash_client_backend::proto::service::{
    compact_tx_streamer_client::CompactTxStreamerClient, BlockId, ChainSpec, Empty, RawTransaction,
};
use zcash_client_backend::wallet::{Note, OvkPolicy, ReceivedNote};
use zcash_client_backend::zip321::{Payment, TransactionRequest};
use zcash_client_sqlite::{util::SystemClock, wallet::init::init_wallet_db, AccountUuid, WalletDb};
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_primitives::transaction::builder::BundlePadding;
use zcash_protocol::consensus::{
    BlockHeight, BranchId, Network, NetworkType, NetworkUpgrade, Parameters,
};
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
pub const DIFFERENT_GROUP: &str = "le co-signataire a terminé la création avec un autre groupe que ce portefeuille : n'utilisez pas ce compte et retirez-le";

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

/// Whether there is an account in `slot`, readable or not: an account that cannot be
/// read must still be listed, and removable.
pub fn has_account(data_dir: &Path, net: Net, slot: Slot) -> bool {
    net.slot_file(data_dir, slot, "json")
        .try_exists()
        .unwrap_or(true)
}

/// The account in `slot`, if any.
pub fn account_slot(data_dir: &Path, net: Net, slot: Slot) -> Result<Option<FrostAccount>> {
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
/// that exists but cannot be read is an error rather than skipped: the recipient may
/// be that account, and the send then leaves Orchard funds alone.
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

/// Takes the FROST account on `net` out of the app; on testnet, a new one can
/// then be set up. Nothing is deleted: the account's files move to
/// `zcash_frost_removed/<network>-<seconds>/`, the seat still encrypted as
/// before, and moving them back gives the account, and any funds left on it,
/// back to this wallet. Returns that folder.
///
/// The database moves first, since an open one (a sync running) is what can
/// refuse to move, and the account file last. If a move fails, what was moved comes
/// back: without its database or its seat, the account could no longer be emptied.
///
/// An old account does not need this one: on Mainnet it is moved out to the wallet's
/// ordinary shielded account ([`move_out_prepare`]), on testnet another one can be
/// created to sweep it into.
pub fn remove(data_dir: &Path, net: Net) -> Result<PathBuf> {
    remove_slot(data_dir, net, Slot::Current)
}

/// Sets the old account of a recovery aside, once it is swept, as [`remove`]
/// does: nothing is deleted.
pub fn remove_old(data_dir: &Path, net: Net) -> Result<PathBuf> {
    remove_slot(data_dir, net, Slot::Old)
}

fn remove_slot(data_dir: &Path, net: Net, slot: Slot) -> Result<PathBuf> {
    if !has_account(data_dir, net, slot) {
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
    let mut moved = Vec::new();
    for extension in ["sqlite", "sqlite-wal", "sqlite-shm", "seat", "json"] {
        let from = net.slot_file(data_dir, slot, extension);
        let to = folder.join(from.file_name().context("nom de fichier")?);
        match std::fs::rename(&from, &to) {
            Ok(()) => moved.push((from, to)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                for (from, to) in moved {
                    let _ = std::fs::rename(to, from);
                }
                let _ = std::fs::remove_dir(&folder);
                return Err(e)
                    .context("compte FROST : mise de côté impossible, réessayez dans un instant");
            }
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

/// [`SEAT_LOCKED`] on Mainnet, where a recovery is refused
/// ([`NO_MAINNET_RECOVERY`]): the two other members can still empty the account.
pub const SEAT_LOCKED_MAINNET: &str = "siège FROST : déchiffrement impossible (autre mot de passe ou autre portefeuille ?). Après une restauration, le co-signataire et la sauvegarde (membre 3) peuvent vider le compte vers une adresse ordinaire : « frost-zec qr sign-local » (voir le README de frost-zec)";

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
            .map_err(|_| {
                anyhow!(match net {
                    Net::Main => SEAT_LOCKED_MAINNET,
                    Net::Test => SEAT_LOCKED,
                })
            })?,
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

/// Refuses a transfer the network would refuse: its next block follows a version this
/// software does not know, or another one than the transfer was prepared for (as for the
/// other shielded sends). To call before the user confirms: the session with the co-signer
/// would be for nothing, and the notes would stay locked until the transfer expires.
pub fn check_network_version(prepared: &PreparedSend) -> Result<()> {
    let pczt = pczt::Pczt::parse(&prepared.pczt).map_err(|e| anyhow!("PCZT : {e:?}"))?;
    crate::zcash::check_prepared(branch_of(&pczt)?, next_branch(prepared.net)?)
}

/// Consensus branch of the next block of `net`, if this version knows it.
fn next_branch(net: Net) -> Result<BranchId> {
    let info = runtime()?
        .block_on(async {
            let mut request = tonic::Request::new(Empty {});
            request.set_timeout(std::time::Duration::from_secs(15));
            client(net)
                .await?
                .get_lightd_info(request)
                .await
                .map_err(|e| anyhow!("version du réseau Zcash illisible : {}", e.message()))
        })?
        .into_inner();
    let chain = crate::zcash::ChainInfo::announced(
        info.block_height,
        &info.consensus_branch_id,
        info.upgrade_height,
    )?;
    Ok(chain.next_block(&net.params())?.1)
}

/// The consensus branch a PCZT commits to.
fn branch_of(pczt: &pczt::Pczt) -> Result<BranchId> {
    BranchId::try_from(*pczt.global().consensus_branch_id())
        .map_err(|_| anyhow!("PCZT : branche de consensus inconnue"))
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

/// Syncs the account in `slot` up to the tip (nothing if there is none).
pub fn sync_slot(data_dir: &Path, net: Net, slot: Slot) -> Result<()> {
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

/// Balance of the account in `slot`.
pub fn balance_slot(data_dir: &Path, net: Net, slot: Slot) -> Result<ShieldedBalance> {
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

/// Why no FROST account is created on Mainnet any more. A Zcash ZIP editor
/// recommends against any further FROST deployment: the interim post-quantum
/// protocol is not expected to support FROST keys made with `use_qsk`, and ZEC
/// still held by a FROST group when it activates would likely be frozen
/// (zcash/pqzcash#49). An existing account still signs, so that its funds can
/// be moved to the wallet's ordinary shielded account (`move_out_prepare`).
pub const NO_NEW_MAINNET_ACCOUNT: &str = "les comptes FROST ne sont plus créés sur Mainnet : des ZEC détenus par un groupe FROST risquent d'être gelés par le protocole post-quantique intérimaire de Zcash (zcash/pqzcash#49). Le réseau de test reste disponible";

/// A recovery creates a new FROST account to sweep the old one into: refused on
/// Mainnet like any new account.
pub const NO_MAINNET_RECOVERY: &str = "la récupération crée un nouveau compte FROST, ce qui n'est plus possible sur Mainnet (zcash/pqzcash#49). Après la perte de cet ordinateur, le co-signataire et le membre 3 peuvent vider l'ancien compte vers une adresse ordinaire : « frost-zec qr sign-local » (voir le README de frost-zec)";

/// On Mainnet the app offers one thing for an existing account: moving all its
/// funds to the wallet's ordinary shielded account (`move_out_prepare`). An
/// ordinary send is refused there.
pub const MAINNET_MOVE_OUT_ONLY: &str = "sur Mainnet, un compte FROST ne peut plus que transférer tous ses fonds vers votre compte ZEC protégé ordinaire";

/// Refuses to create an account on Mainnet ([`NO_NEW_MAINNET_ACCOUNT`]).
pub fn refuse_new_mainnet_account(net: Net) -> Result<()> {
    if net == Net::Main {
        bail!(NO_NEW_MAINNET_ACCOUNT);
    }
    Ok(())
}

/// Starts the setup on `net`: the pair-init payload to show. Refused on
/// Mainnet ([`NO_NEW_MAINNET_ACCOUNT`]), for a recovery too.
pub fn setup_start(data_dir: &Path, net: Net) -> Result<(SetupStep, Vec<u8>)> {
    refuse_new_mainnet_account(net)?;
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
    // old account, which member 3 must match before anything else is done.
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
            let restored = frost_zec::recovery::restore_member(
                &input.backup,
                &info,
                input.kit_ufvk.as_deref(),
            )
            .map_err(|e| anyhow!("sauvegarde du membre 3 : {e}"))?;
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
        // The old account answers through the new pairing; its member is
        // member 3, restored, encrypted like any seat.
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

/// Member 3's backup, read and checked before a recovery pairs with the
/// co-signer. Secret: wiped when dropped.
pub struct RecoveryInput {
    backup: Zeroizing<String>,
    kit_ufvk: Option<String>,
    birthday: Option<u32>,
}

impl std::fmt::Debug for RecoveryInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecoveryInput")
            .field("backup", &"<redacted>")
            .field("kit_ufvk", &self.kit_ufvk.is_some())
            .field("birthday", &self.birthday)
            .finish()
    }
}

impl RecoveryInput {
    /// The old account's viewing key, when the backup file holds it.
    pub fn kit_ufvk(&self) -> Option<&str> {
        self.kit_ufvk.as_deref()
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
            backup: Zeroizing::new(text.to_string()),
            kit_ufvk: None,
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
        backup: contents.backup.clone(),
        kit_ufvk: Some(contents.ufvk.clone()),
        birthday: contents.birthday,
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
    holds_only(balance, 0)
}

/// Whether an account is scanned up to the chain tip it knows and holds
/// `spendable` zatoshis that can be spent, with nothing still to confirm.
fn holds_only(balance: &ShieldedBalance, spendable: u64) -> bool {
    let synced = matches!(
        (balance.scanned_height, balance.chain_height),
        (Some(scanned), Some(tip)) if scanned >= tip
    );
    synced && balance.spendable == spendable && balance.pending == 0
}

/// Shown when the old account, synced to the chain tip, holds nothing.
pub const OLD_EMPTY: &str =
    "l'ancien compte est vide : rien à transférer, vous pouvez le retirer du portefeuille";

/// Shown when a sweep is asked for without an old account.
pub const NO_OLD_ACCOUNT: &str = "aucun ancien compte à vider sur ce réseau";

/// The sweep of a recovery: every spendable note of the old account, less the
/// fee, to the new account's address, in several transfers when one session
/// cannot sign them all ([`PreparedSend::remaining`]). Signed like any send, by
/// the restored member 3 and the co-signer. Not on Mainnet, where nothing is paid
/// into a FROST account any more: an old one is moved out ([`move_out_prepare`]).
pub fn sweep_prepare(data_dir: &Path, net: Net) -> Result<PreparedSend> {
    if net == Net::Main {
        bail!(MAINNET_MOVE_OUT_ONLY);
    }
    let current = account(data_dir, net)?.context("aucun compte FROST sur ce réseau")?;
    if !current.confirmed {
        bail!(NOT_CONFIRMED);
    }
    old_account(data_dir, net)?.context(NO_OLD_ACCOUNT)?;
    if is_empty_and_synced(&balance_slot(data_dir, net, Slot::Old)?) {
        return Err(nothing_to_move(data_dir, net, Slot::Old, OLD_EMPTY));
    }
    let recipient = zcash_address::ZcashAddress::try_from_encoded(&current.address)
        .map_err(|_| anyhow!("adresse du nouveau compte illisible"))?;
    let memo = MemoBytes::from_bytes(b"FROST recovery").expect("a short memo");
    let (pczt, amount, fee, remaining) = prepare_max(
        data_dir,
        net,
        Slot::Old,
        recipient,
        Some(memo),
        SWEEP_NOT_SPENDABLE,
        "transfert de l'ancien compte impossible",
    )?;
    Ok(PreparedSend {
        net,
        slot: Slot::Old,
        pczt,
        summary: SpendSummary {
            amount,
            fee,
            recipient: current.address,
        },
        remaining,
    })
}

/// Shown when the FROST account has nothing spendable yet to move out.
pub const MOVE_OUT_NOT_SPENDABLE: &str = "rien à transférer pour l'instant : les fonds du compte FROST ne sont pas encore dépensables (synchronisation en cours ou confirmations manquantes), réessayez dans un instant";

/// Shown when the FROST account, synced to the chain tip, holds nothing.
pub const MOVE_OUT_EMPTY: &str =
    "le compte FROST est vide : rien à transférer, vous pouvez le retirer du portefeuille";

/// Moves a FROST account out: every spendable note of the account in `slot`, less
/// the fee, to `to`, an ordinary shielded address (on Mainnet, the wallet's own
/// shielded account: the caller checks it is), in several transfers when one
/// session cannot sign them all ([`PreparedSend::remaining`]). Signed like any
/// send, by this member (member 3, restored, for an old account) and the
/// co-signer.
pub fn move_out_prepare(data_dir: &Path, net: Net, slot: Slot, to: &str) -> Result<PreparedSend> {
    if !account_slot(data_dir, net, slot)?
        .context("aucun compte FROST sur ce réseau")?
        .confirmed
    {
        bail!(NOT_CONFIRMED);
    }
    check_recipient(net, to)?;
    if is_empty_and_synced(&balance_slot(data_dir, net, slot)?) {
        return Err(nothing_to_move(data_dir, net, slot, MOVE_OUT_EMPTY));
    }
    let (to, recipient) = crate::zcash::canonical_address(to)?;
    let (pczt, amount, fee, remaining) = prepare_max(
        data_dir,
        net,
        slot,
        recipient,
        None,
        MOVE_OUT_NOT_SPENDABLE,
        "transfert du compte FROST impossible",
    )?;
    Ok(PreparedSend {
        net,
        slot,
        pczt,
        summary: SpendSummary {
            amount,
            fee,
            recipient: to,
        },
        remaining,
    })
}

/// Shown when all an account has left, with nothing still to confirm, would not
/// even pay for its own transfer.
pub const NO_MORE_THAN_FEE: &str = "ce qui reste sur ce compte FROST ne dépasse pas les frais du réseau : plus rien à transférer, vous pouvez retirer ce compte du portefeuille";

/// Shown instead of an offer to remove the account while its last transfer waits
/// for a block.
pub const LAST_TRANSFER_WAITING: &str = "plus rien à transférer, mais le dernier transfert de ce compte FROST n'est pas encore confirmé : réessayez dans quelques minutes et ne retirez pas ce compte d'ici là. S'il n'est jamais confirmé, les fonds reviendront sur ce compte au bout d'une heure environ";

/// Whether a transfer from the account in `slot` still waits for a block, as of
/// the last sync. The notes it spends have left the balance, but come back to
/// the account if it expires: 120 blocks after it was made, or 50 minutes.
pub fn transfer_waiting(data_dir: &Path, net: Net, slot: Slot) -> Result<bool> {
    use crate::history::{TxKind, TxStatus};
    if account_slot(data_dir, net, slot)?.is_none() {
        return Ok(false);
    }
    let account = the_account(&open_slot(data_dir, net, slot)?)?;
    let path = net.slot_file(data_dir, slot, "sqlite");
    Ok(crate::zcash_shielded::account_history(&path, account)?
        .iter()
        .any(|tx| matches!((&tx.status, &tx.kind), (TxStatus::Pending, TxKind::Sent))))
}

/// Why there is nothing to move: `message`, which says the account can be
/// removed, or that its last transfer still waits for a block.
fn nothing_to_move(data_dir: &Path, net: Net, slot: Slot, message: &str) -> anyhow::Error {
    match transfer_waiting(data_dir, net, slot) {
        Ok(true) => anyhow!(LAST_TRANSFER_WAITING),
        Ok(false) => anyhow!("{message}"),
        Err(e) => e,
    }
}

/// What a transfer that empties an account leaves for the next one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Remaining {
    /// How many notes stay: one per payment received.
    pub notes: usize,
    /// What they hold together, in zatoshis.
    pub amount: u64,
}

/// Which of an account's notes one transfer takes, `value` giving each one's
/// zatoshis. A signing session covers [`MAX_SPENDS`] at most (frost-zec
/// docs/spec.md § 5): the largest go first, the others wait for the next
/// transfer. They are reported only if that transfer could pay more than its
/// own fee (`fee`, for a number of notes), so that nobody is sent to sign one
/// that cannot be made.
fn notes_of_one_transfer<T>(
    mut notes: Vec<T>,
    value: impl Fn(&T) -> u64,
    fee: impl Fn(usize) -> Result<u64>,
) -> Result<(Vec<T>, Option<Remaining>)> {
    let total = |notes: &[T]| notes.iter().map(&value).sum::<u64>();
    notes.sort_by_key(|note| std::cmp::Reverse(value(note)));
    let others = notes.split_off(notes.len().min(MAX_SPENDS));
    let next = &others[..others.len().min(MAX_SPENDS)];
    let remaining = (total(next) > fee(next.len())?).then(|| Remaining {
        notes: others.len(),
        amount: total(&others),
    });
    Ok((notes, remaining))
}

/// The network fee of a transfer from `notes` Ironwood notes to one address,
/// counted as the library does when it builds the transaction, which fails if
/// the two differ.
fn transfer_fee(net: Net, target_height: BlockHeight, notes: usize) -> Result<u64> {
    use zcash_primitives::transaction::fees::FeeRule as _;
    let actions = orchard::builder::BundleType::DEFAULT
        .num_actions(
            orchard::bundle::BundleVersion::ironwood_v3().default_flags(),
            notes,
            1,
        )
        .map_err(|e| anyhow!("{e}"))?;
    let fee = crate::zcash::fee_rule()
        .fee_required(&net.params(), target_height, [], [], 0, 0, 0, actions)
        .map_err(|e| anyhow!("{e}"))?;
    Ok(u64::from(fee))
}

/// Cuts a proposal that empties an account down to what one signing session
/// covers. With more than [`MAX_SPENDS`] notes, it is made again from the
/// largest: all they hold, less the fee, to the same recipient with the same
/// memo. Any other proposal is returned as it is. Also returns what stays for
/// the next transfer.
fn within_one_session<N: Clone>(
    net: Net,
    proposal: Proposal<crate::zcash::FeeRule, N>,
) -> Result<(Proposal<crate::zcash::FeeRule, N>, Option<Remaining>)> {
    let step = proposal.steps().first();
    let Some(inputs) = step
        .shielded_inputs()
        .filter(|inputs| inputs.notes().len() > MAX_SPENDS)
    else {
        return Ok((proposal, None));
    };
    let target_height = BlockHeight::from(proposal.min_target_height());
    let value = |note: &ReceivedNote<N, Note>| u64::from(note.note().value());
    let fee = |notes: usize| transfer_fee(net, target_height, notes);
    let (notes, remaining) =
        notes_of_one_transfer(inputs.notes().iter().cloned().collect(), value, fee)?;
    let fee = fee(notes.len())?;
    let amount = notes
        .iter()
        .map(value)
        .sum::<u64>()
        .checked_sub(fee)
        .filter(|amount| *amount > 0)
        .context("the notes do not cover the fee")?;
    let payment = step
        .transaction_request()
        .payments()
        .values()
        .next()
        .context("no payment")?;
    let payment = Payment::new(
        payment.recipient_address().clone(),
        Some(Zatoshis::from_u64(amount)?),
        payment.memo().cloned(),
        None,
        None,
        vec![],
    )
    .map_err(|e| anyhow!("{e:?}"))?;
    let mut notes = notes.into_iter();
    let notes = (notes.next().context("no note")?, notes.collect());
    let cut = Proposal::single_step(
        TransactionRequest::new(vec![payment]).map_err(|e| anyhow!("{e:?}"))?,
        step.payment_pools().clone(),
        vec![],
        Some(ShieldedInputs::from_parts(notes.into())),
        step.anchor_height().context("no anchor")?,
        TransactionBalance::new(vec![], Zatoshis::from_u64(fee)?).map_err(|e| anyhow!("{e}"))?,
        proposal.fee_rule().clone(),
        proposal.min_target_height(),
        proposal.confirmations_policy(),
        step.is_shielding(),
        net.params()
            .is_nu_active(NetworkUpgrade::Nu6_3, target_height),
    )
    .map_err(|e| anyhow!("{e}"))?
    .with_proposed_version(proposal.proposed_version());
    Ok((cut, remaining))
}

/// The spendable notes of the account in `slot`, as many as one session signs,
/// less the fee, to `recipient`: the serialized PCZT, the amount paid, the fee,
/// and what stays for a next transfer. `not_spendable` is the error when
/// nothing is spendable yet; `failed` starts any other error.
fn prepare_max(
    data_dir: &Path,
    net: Net,
    slot: Slot,
    recipient: zcash_address::ZcashAddress,
    memo: Option<MemoBytes>,
    not_spendable: &str,
    failed: &str,
) -> Result<(Vec<u8>, u64, u64, Option<Remaining>)> {
    let mut db = open_slot(data_dir, net, slot)?;
    let account = the_account(&db)?;
    let proposal = propose_send_max_transfer::<_, _, _, std::convert::Infallible>(
        &mut db,
        &net.params(),
        account,
        &[ShieldedPool::Ironwood],
        &crate::zcash::fee_rule(),
        recipient,
        memo,
        MaxSpendMode::MaxSpendable,
        ConfirmationsPolicy::default(),
        &LockedInputPolicy::Exclude,
        None,
    )
    .map_err(|e| {
        use zcash_client_backend::data_api::error::Error;
        if let Error::InsufficientFunds { available, .. } = e {
            // Nothing left to wait for, and still not enough: it never will be.
            let all_there_is = balance_slot(data_dir, net, slot)
                .is_ok_and(|balance| holds_only(&balance, available.into()));
            return if all_there_is {
                nothing_to_move(data_dir, net, slot, NO_MORE_THAN_FEE)
            } else {
                anyhow!("{not_spendable}")
            };
        }
        let detail = e.to_string();
        if detail.contains("Must scan blocks first") {
            anyhow!("{NOT_SYNCED}")
        } else {
            anyhow!("{failed} ({detail})")
        }
    })?;
    let (proposal, remaining) =
        within_one_session(net, proposal).map_err(|e| anyhow!("{failed} ({e})"))?;
    let fee = proposal_fee(&proposal);
    let amount: u64 = proposal
        .steps()
        .iter()
        .flat_map(|step| step.transaction_request().payments().values())
        .filter_map(|payment| payment.amount())
        .map(u64::from)
        .sum();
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
    let pczt = pczt.serialize().map_err(|e| anyhow!("PCZT : {e:?}"))?;
    Ok((pczt, amount, fee, remaining))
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
    /// What stays for a next transfer, when an account is emptied and this one
    /// cannot take every note. Always `None` for an ordinary send.
    pub remaining: Option<Remaining>,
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
        remaining: None,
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

/// A transfer signed by both members, for [`send_broadcast`]. It is stored as
/// sent: the notes it spends come back to the account only if it expires.
pub struct SignedSend {
    net: Net,
    txid: String,
    raw: Vec<u8>,
}

/// Takes the co-signer's reply (from [`read_reply`]): signs this member's
/// part, aggregates, proves and stores. Consumes the session and its nonces,
/// whatever happens: after an error nothing was sent, and the transfer has to be
/// made again.
pub fn send_sign(data_dir: &Path, pending: PendingSignature, reply: &Reply) -> Result<SignedSend> {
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
    Ok(SignedSend {
        net: pending.net,
        txid: txid.to_string(),
        raw,
    })
}

/// Orchard-protocol proofs for the Ironwood bundle, with the circuit of the
/// PCZT's consensus branch.
fn prove(pczt: pczt::Pczt) -> Result<pczt::Pczt> {
    let branch = branch_of(&pczt)?;
    let mut prover =
        pczt::roles::prover::Prover::new(pczt).map_err(|e| anyhow!("PCZT invalide ({e})"))?;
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

/// Hands a signed transfer to the network and returns its id. After an error it
/// may have gone out all the same, when only the server's answer was lost.
pub fn send_broadcast(signed: SignedSend) -> Result<String> {
    runtime()?.block_on(async {
        let mut client = client(signed.net).await?;
        let mut request = tonic::Request::new(RawTransaction {
            data: signed.raw,
            height: 0,
        });
        // As long as an ordinary send waits (`zcash::broadcast`).
        request.set_timeout(std::time::Duration::from_secs(30));
        let response = client
            .send_transaction(request)
            .await
            .map_err(|e| anyhow!("diffusion impossible : {}", e.message()))?
            .into_inner();
        if response.error_code != 0 && !crate::zcash::already_known(&response.error_message) {
            bail!(
                "transaction refusée par le serveur : {}",
                response.error_message
            );
        }
        Ok(signed.txid)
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
    fn no_account_is_created_on_mainnet() {
        let dir = std::env::temp_dir().join(format!("zcash-frost-no-main-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Refused before anything else, a recovery included (it starts here too).
        let refused = setup_start(&dir, Net::Main).err().unwrap();
        assert_eq!(refused.to_string(), NO_NEW_MAINNET_ACCOUNT);
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            0,
            "nothing written"
        );
        // Testnet works as before.
        let (step, _) = setup_start(&dir, Net::Test).unwrap();
        assert_eq!(step.net(), Net::Test);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_mainnet_account_moves_out_only_once_confirmed_and_to_a_shielded_address() {
        use zcash_address::ToAddress;
        let dir = std::env::temp_dir().join(format!("zcash-frost-move-out-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut existing = FrostAccount {
            network: Net::Main,
            ufvk: "uview1-x".into(),
            address: "u1-x".into(),
            birthday: 1,
            confirmed: false,
        };
        let write = |account: &FrostAccount| {
            std::fs::write(
                Net::Main.file(&dir, "json"),
                serde_json::to_vec(account).unwrap(),
            )
            .unwrap()
        };
        write(&existing);
        let refused = move_out_prepare(&dir, Net::Main, Slot::Current, "u1-anything")
            .err()
            .unwrap();
        assert_eq!(refused.to_string(), NOT_CONFIRMED);

        existing.confirmed = true;
        write(&existing);
        let transparent =
            zcash_address::ZcashAddress::from_transparent_p2pkh(NetworkType::Main, [7; 20])
                .encode();
        let refused = move_out_prepare(&dir, Net::Main, Slot::Current, &transparent)
            .err()
            .unwrap();
        assert_eq!(refused.to_string(), RECIPIENT_TRANSPARENT);
        // A testnet FROST group's address (see the test above).
        let testnet = "utest14z46743rm6rdlnev2za09q5vftu7gn5phg9nfk9yjxgmgtmrfc8w0r8gp328tl63pdaee4th50h6qjjkqxnaf63m0dap4a2ytu2kaess";
        let refused = move_out_prepare(&dir, Net::Main, Slot::Current, testnet)
            .err()
            .unwrap();
        assert_eq!(
            refused.to_string(),
            "cette adresse est sur un autre réseau Zcash"
        );
        // The recipient is checked before the account's database is opened.
        assert!(!Net::Main.file(&dir, "sqlite").exists());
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

    /// The account in use and a recovery's old one can be removed in any order: each
    /// is emptied on its own, and the other stays.
    #[test]
    fn an_account_can_go_while_an_old_one_is_there() {
        let dir = temp_dir("old-first");
        for net in [Net::Main, Net::Test] {
            let group = &group_on(net.network_type()).0;
            for slot in [Slot::Current, Slot::Old] {
                write_account(&net.slot_file(&dir, slot, "json"), group);
            }
        }
        remove(&dir, Net::Main).unwrap();
        assert!(account(&dir, Net::Main).unwrap().is_none());
        assert!(old_account(&dir, Net::Main).unwrap().is_some());

        remove_old(&dir, Net::Test).unwrap();
        assert!(old_account(&dir, Net::Test).unwrap().is_none());
        assert!(account(&dir, Net::Test).unwrap().is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The account file is damaged: the account is still listed, and can be removed.
    #[test]
    fn an_unreadable_account_can_be_removed() {
        let dir = temp_dir("unreadable");
        std::fs::write(Net::Main.file(&dir, "json"), b"{").unwrap();
        std::fs::write(Net::Main.file(&dir, "seat"), b"sealed seat").unwrap();
        assert!(account(&dir, Net::Main).is_err());
        assert!(has_account(&dir, Net::Main, Slot::Current));

        let folder = remove(&dir, Net::Main).unwrap();
        assert_eq!(
            std::fs::read(folder.join("zcash_frost_main.seat")).unwrap(),
            b"sealed seat"
        );
        assert!(!has_account(&dir, Net::Main, Slot::Current));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The seat is held by another program (antivirus, backup): the removal says so and
    /// everything is where it was. The account can still be emptied, or removed later.
    #[cfg(windows)]
    #[test]
    fn a_removal_that_fails_puts_everything_back() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = temp_dir("remove-fails");
        write_account(
            &Net::Main.file(&dir, "json"),
            &group_on(NetworkType::Main).0,
        );
        std::fs::write(Net::Main.file(&dir, "seat"), b"sealed seat").unwrap();
        std::fs::write(Net::Main.file(&dir, "sqlite"), b"scan data").unwrap();
        let held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(Net::Main.file(&dir, "seat"))
            .unwrap();
        assert!(remove(&dir, Net::Main).is_err());
        assert!(account(&dir, Net::Main).unwrap().is_some());
        assert_eq!(
            std::fs::read(Net::Main.file(&dir, "sqlite")).unwrap(),
            b"scan data"
        );
        assert_eq!(
            std::fs::read_dir(dir.join(REMOVED_DIR)).unwrap().count(),
            0,
            "no folder left for an account that is still here"
        );
        drop(held);
        let folder = remove(&dir, Net::Main).unwrap();
        for name in ["json", "seat", "sqlite"] {
            assert!(folder.join(format!("zcash_frost_main.{name}")).exists());
            assert!(!Net::Main.file(&dir, name).exists());
        }
        let _ = std::fs::remove_dir_all(&dir);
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
        // On Mainnet the message does not lead to a recovery, refused there.
        let error = load_seat(&dir, Net::Main, &test_unlock())
            .err()
            .expect("a testnet seat must not open as a Mainnet one");
        assert_eq!(error.to_string(), SEAT_LOCKED_MAINNET);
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
        // The same for an account said to hold one amount and nothing more.
        assert!(holds_only(&balance(7, 0, Some(100), Some(100)), 7));
        assert!(!holds_only(&balance(8, 0, Some(100), Some(100)), 7));
        assert!(!holds_only(&balance(7, 1, Some(100), Some(100)), 7));
        assert!(!holds_only(&balance(7, 0, Some(90), Some(100)), 7));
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

    /// The first block of the made-up chain an account below receives its notes
    /// on, after NU8.
    fn chain_start(net: Net) -> u32 {
        match net {
            Net::Main => 3_690_001,
            Net::Test => 4_730_001,
        }
    }

    /// An account stored as after a setup and its acknowledgement, which no
    /// longer exists on Mainnet, and the co-signer's side of it.
    fn stored_account(dir: &Path, net: Net, slot: Slot) -> Cosigner {
        let mut rng = UnwrapErr(SysRng);
        let (initiator, init) = Initiator::start(&mut rng);
        let (responder, response) =
            frost_zec::channel::Responder::respond(&init, &mut rng).unwrap();
        let (pending, confirm) = initiator.finish(&response).unwrap();
        let pairing = responder.finish(&confirm).unwrap().confirm();
        let (mine, group) = group_on(net.network_type());
        store(
            dir,
            net,
            slot,
            &pending.confirm(),
            &mine,
            &test_unlock(),
            &test_birthday(chain_start(net)),
            true,
        )
        .unwrap();
        Cosigner { pairing, group }
    }

    /// Pays the account in `slot` one note of each of `values`, with their ten
    /// confirmations, then one of each of `unconfirmed` in the last block. The
    /// blocks are made up; the notes are real ones, found by the ordinary scan.
    fn fund(dir: &Path, net: Net, slot: Slot, values: &[u64], unconfirmed: &[u64]) {
        use zcash_client_backend::data_api::chain::{scan_cached_blocks, BlockCache};
        use zcash_client_backend::proto::compact_formats::{
            ChainMetadata, CompactBlock, CompactOrchardAction, CompactTx,
        };
        let account = account_slot(dir, net, slot).unwrap().unwrap();
        let Some(zcash_keys::address::Address::Unified(address)) =
            zcash_keys::address::Address::decode(&net.params(), &account.address)
        else {
            panic!("a group's address is unified");
        };
        let ironwood = orchard::bundle::BundleVersion::ironwood_v3();
        let payment = |(value, tag): (&u64, u8)| {
            let mut builder = orchard::builder::Builder::new(
                orchard::builder::BundleType::DEFAULT,
                ironwood,
                ironwood.default_flags(),
                orchard::Anchor::empty_tree(),
            )
            .unwrap();
            builder
                .add_output(
                    None,
                    *address.orchard().unwrap(),
                    orchard::value::NoteValue::from_raw(*value),
                    [0; 512],
                )
                .unwrap();
            let (bundle, _) = builder
                .build::<i64>(&mut UnwrapErr(SysRng))
                .unwrap()
                .unwrap();
            CompactTx {
                index: tag.into(),
                txid: vec![tag; 32],
                ironwood_actions: bundle
                    .actions()
                    .iter()
                    .map(CompactOrchardAction::from)
                    .collect(),
                ..Default::default()
            }
        };
        let start = chain_start(net);
        let mut tree_size = 0;
        let blocks: Vec<CompactBlock> = (0u8..=10)
            .map(|after| {
                let vtx: Vec<CompactTx> = match after {
                    0 => values.iter().zip(1u8..).map(payment).collect(),
                    10 => unconfirmed.iter().zip(101u8..).map(payment).collect(),
                    _ => vec![],
                };
                tree_size += vtx
                    .iter()
                    .map(|tx| tx.ironwood_actions.len())
                    .sum::<usize>();
                CompactBlock {
                    height: u64::from(start) + u64::from(after),
                    hash: vec![after + 1; 32],
                    prev_hash: vec![after; 32],
                    vtx,
                    chain_metadata: Some(ChainMetadata {
                        ironwood_commitment_tree_size: tree_size as u32,
                        ..Default::default()
                    }),
                    ..Default::default()
                }
            })
            .collect();
        let count = blocks.len();
        let cache = crate::zcash_shielded::MemoryCache::default();
        runtime().unwrap().block_on(cache.insert(blocks)).unwrap();
        let mut db = open_slot(dir, net, slot).unwrap();
        db.update_chain_tip((start + 10).into()).unwrap();
        scan_cached_blocks(
            &net.params(),
            &cache,
            &mut db,
            start.into(),
            test_birthday(start).prior_chain_state(),
            count,
        )
        .unwrap();
    }

    /// What the co-signer saw in a transfer it approved.
    struct Approved {
        /// How many notes the transfer spends.
        spends: usize,
        report: check::Report,
        pending: PendingSignature,
        reply: Reply,
    }

    /// Has the co-signer check and approve `prepared`, as the app does over QR
    /// codes.
    fn approve(dir: &Path, prepared: &PreparedSend, cosigner: &Cosigner) -> Approved {
        let (pending, shown, report) = send_request(dir, prepared, &test_unlock()).unwrap();
        let (session, request) = wire::decode_payload(&shown).unwrap()[0]
            .open(&cosigner.pairing, kind::SIGN_REQUEST)
            .unwrap();
        let request = frost_zec::cosigning::Request::from_bytes(&request).unwrap();
        let reply = frost_zec::cosigning::review(&cosigner.group.member, &request)
            .ok()
            .expect("the co-signer accepts the request")
            .approve();
        let reply = wire::encode_payload(&[Message::seal(
            &cosigner.pairing,
            kind::SIGN_REPLY,
            &session,
            &reply.to_bytes().unwrap(),
            &mut UnwrapErr(SysRng),
        )
        .unwrap()]);
        Approved {
            spends: request.commitments.len(),
            report,
            reply: read_reply(&pending, &reply).unwrap(),
            pending,
        }
    }

    /// Changes the transfers of the current account that wait for a block, as if
    /// they were in one (`mined_height`) or had expired (`expiry_height`).
    fn set_waiting(dir: &Path, net: Net, change: &str) {
        let path = net.slot_file(dir, Slot::Current, "sqlite");
        let update = format!("UPDATE transactions SET {change} WHERE mined_height IS NULL");
        let conn = rusqlite::Connection::open(path).unwrap();
        assert!(conn.execute(&update, []).unwrap() > 0);
    }

    /// In the block at `height`, which is then also where it was first seen.
    fn mined_at(height: u32) -> String {
        format!("mined_height = {height}, min_observed_height = {height}")
    }

    /// The shielded address of an ordinary ZEC account, as the wallet's own.
    fn ordinary_address() -> String {
        let key = crate::zcash_shielded::viewing_key(&TEST_SEED, 0).unwrap();
        crate::zcash_shielded::address(&key).unwrap()
    }

    #[test]
    fn one_transfer_takes_the_four_largest_notes() {
        let height = BlockHeight::from_u32(chain_start(Net::Main));
        let fee = |notes: usize| transfer_fee(Net::Main, height, notes);
        let choose =
            |values: &[u64]| notes_of_one_transfer(values.to_vec(), |value| *value, fee).unwrap();
        let left = |notes, amount| Some(Remaining { notes, amount });
        // ZIP 317: 1,000 zatoshis per action, two actions at least.
        for (notes, expected) in [(1, 2_000), (2, 2_000), (3, 3_000), (4, 4_000)] {
            assert_eq!(fee(notes).unwrap(), expected);
        }

        // More than four notes: the largest go, the others wait.
        assert_eq!(
            choose(&[70_000, 20_000, 60_000, 10_000, 50_000, 40_000]),
            (vec![70_000, 60_000, 50_000, 40_000], left(2, 30_000))
        );
        assert_eq!(choose(&[5_000; 11]), (vec![5_000; 4], left(7, 35_000)));
        // Exactly four, or fewer: all of them.
        assert_eq!(
            choose(&[1_500, 9_000, 3_000, 5_000]),
            (vec![9_000, 5_000, 3_000, 1_500], None)
        );
        assert_eq!(choose(&[7_000]), (vec![7_000], None));
        assert_eq!(choose(&[]), (vec![], None));

        // Dust: a last note that could not pay more than its own fee is not
        // promised a transfer. One more zatoshi, or a second such note, and it
        // can be moved. The database offers no note of 1,000 zatoshis or less.
        let with = |others: &[u64]| choose(&[&[9_000; 4], others].concat()).1;
        assert_eq!(with(&[2_000]), None);
        assert_eq!(with(&[2_001]), left(1, 2_001));
        assert_eq!(with(&[1_001, 1_001]), left(2, 2_002));
        // The smallest four still pay something.
        assert!(4 * 1_001 > fee(4).unwrap());
    }

    #[test]
    fn a_move_out_of_more_notes_than_a_session_signs_takes_several_transfers() {
        let dir = temp_dir("many-notes");
        let cosigner = stored_account(&dir, Net::Main, Slot::Current);
        let notes = [70_000, 20_000, 60_000, 10_000, 50_000, 40_000];
        fund(&dir, Net::Main, Slot::Current, &notes, &[]);
        let spendable = || balance(&dir, Net::Main).unwrap().spendable;
        assert_eq!(spendable(), 250_000);
        let to = ordinary_address();

        // The four largest first: all they hold, less the fee, and no change.
        let first = move_out_prepare(&dir, Net::Main, Slot::Current, &to).unwrap();
        assert_eq!((first.summary.amount, first.summary.fee), (216_000, 4_000));
        assert_eq!(first.summary.recipient, to);
        let left = Remaining {
            notes: 2,
            amount: 30_000,
        };
        assert_eq!(first.remaining, Some(left));
        let approved = approve(&dir, &first, &cosigner);
        assert_eq!(approved.spends, 4);
        assert_eq!(approved.report.spent_zat, 220_000);
        assert_eq!(approved.report.change_zat, 0);
        let paid: Vec<u64> = approved.report.payments.iter().map(|p| p.zat).collect();
        assert_eq!(paid, [216_000]);
        send_sign(&dir, approved.pending, &approved.reply).unwrap();

        // The other two at once: they need no new confirmation.
        assert_eq!(spendable(), 30_000);
        let second = move_out_prepare(&dir, Net::Main, Slot::Current, &to).unwrap();
        assert_eq!((second.summary.amount, second.summary.fee), (28_000, 2_000));
        assert_eq!(second.remaining, None);
        let approved = approve(&dir, &second, &cosigner);
        assert_eq!(approved.spends, 2);
        assert_eq!(approved.report.spent_zat, 30_000);
        assert_eq!(approved.report.change_zat, 0);
        send_sign(&dir, approved.pending, &approved.reply).unwrap();

        // Nothing is left to move, but neither transfer is in a block yet: the
        // account is not said to be removable.
        let waiting = || transfer_waiting(&dir, Net::Main, Slot::Current).unwrap();
        let refused = || {
            let refused = move_out_prepare(&dir, Net::Main, Slot::Current, &to);
            refused.err().unwrap().to_string()
        };
        assert!(waiting());
        assert_eq!(refused(), LAST_TRANSFER_WAITING);
        // If they expired, everything would be back on the account.
        let tip = chain_start(Net::Main) + 10;
        set_waiting(&dir, Net::Main, &format!("expiry_height = {tip}"));
        assert!(!waiting());
        assert_eq!(spendable(), 250_000);
        // Once they are in a block, the account is empty.
        set_waiting(&dir, Net::Main, &mined_at(tip));
        assert!(!waiting());
        assert_eq!(refused(), MOVE_OUT_EMPTY);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_sweep_of_more_notes_than_a_session_signs_takes_the_largest_first() {
        let dir = temp_dir("sweep-many");
        stored_account(&dir, Net::Test, Slot::Current);
        let cosigner = stored_account(&dir, Net::Test, Slot::Old);
        fund(
            &dir,
            Net::Test,
            Slot::Old,
            &[5_000, 9_000, 6_000, 8_000, 7_000],
            &[],
        );
        let sweep = sweep_prepare(&dir, Net::Test).unwrap();
        assert_eq!((sweep.summary.amount, sweep.summary.fee), (26_000, 4_000));
        let left = Remaining {
            notes: 1,
            amount: 5_000,
        };
        assert_eq!(sweep.remaining, Some(left));
        let approved = approve(&dir, &sweep, &cosigner);
        assert_eq!(approved.spends, 4);
        // The memo every sweep has, read by the co-signer.
        let lines = approved.report.lines.join("\n");
        assert!(lines.contains("FROST recovery"), "{lines}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// On Mainnet a recovery's old account goes to the ordinary account too, and never
    /// into the new FROST one, whether that one is there or not, and can be read or not.
    #[test]
    fn an_old_account_is_moved_out_on_mainnet() {
        let dir = temp_dir("old-out");
        let cosigner = stored_account(&dir, Net::Main, Slot::Old);
        fund(&dir, Net::Main, Slot::Old, &[40_000, 30_000], &[]);
        std::fs::write(Net::Main.file(&dir, "json"), b"{").unwrap();
        let to = ordinary_address();
        let prepared = move_out_prepare(&dir, Net::Main, Slot::Old, &to).unwrap();
        assert_eq!(prepared.slot, Slot::Old);
        assert_eq!(
            (prepared.summary.amount, prepared.summary.fee),
            (68_000, 2_000)
        );
        let approved = approve(&dir, &prepared, &cosigner);
        let paid: Vec<u64> = approved.report.payments.iter().map(|p| p.zat).collect();
        assert_eq!(paid, [68_000]);
        send_sign(&dir, approved.pending, &approved.reply).unwrap();
        assert!(transfer_waiting(&dir, Net::Main, Slot::Old).unwrap());

        // With a new account there that can be read, each still goes out on its own.
        std::fs::remove_file(Net::Main.file(&dir, "json")).unwrap();
        stored_account(&dir, Net::Main, Slot::Current);
        fund(&dir, Net::Main, Slot::Current, &[9_000], &[]);
        let refused = sweep_prepare(&dir, Net::Main).err().unwrap();
        assert_eq!(refused.to_string(), MAINNET_MOVE_OUT_ONLY);
        let prepared = move_out_prepare(&dir, Net::Main, Slot::Current, &to).unwrap();
        assert_eq!(prepared.summary.amount, 7_000);
        let refused = move_out_prepare(&dir, Net::Main, Slot::Old, &to);
        assert_eq!(refused.err().unwrap().to_string(), LAST_TRANSFER_WAITING);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// REAL servers of both networks: this version knows the branch in force.
    /// `cargo test -- --ignored real_network_versions --nocapture`
    #[test]
    #[ignore]
    fn real_network_versions_are_known() {
        for net in [Net::Main, Net::Test] {
            println!("{:08x}", u32::from(next_branch(net).unwrap()));
        }
    }

    #[test]
    fn four_notes_or_fewer_move_out_together() {
        let dir = temp_dir("few-notes");
        let cosigner = stored_account(&dir, Net::Main, Slot::Current);
        let notes = [10_000, 1_500, 30_000, 20_000];
        fund(&dir, Net::Main, Slot::Current, &notes, &[]);
        let all = move_out_prepare(&dir, Net::Main, Slot::Current, &ordinary_address()).unwrap();
        assert_eq!((all.summary.amount, all.summary.fee), (57_500, 4_000));
        assert_eq!(all.remaining, None);
        // What the version check compares with the network's next block.
        let pczt = pczt::Pczt::parse(&all.pczt).unwrap();
        assert_eq!(branch_of(&pczt).unwrap(), BranchId::Nu8);
        assert_eq!(approve(&dir, &all, &cosigner).spends, 4);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_note_that_cannot_pay_its_transfer_is_said_to_stay() {
        let refused = |notes: &[u64], unconfirmed: &[u64]| {
            let dir = temp_dir("dust");
            stored_account(&dir, Net::Main, Slot::Current);
            fund(&dir, Net::Main, Slot::Current, notes, unconfirmed);
            let refused = move_out_prepare(&dir, Net::Main, Slot::Current, &ordinary_address());
            let _ = std::fs::remove_dir_all(&dir);
            refused.err().unwrap().to_string()
        };
        // Alone, 2,000 zatoshis only cover the fee: there is nothing to wait for.
        assert_eq!(refused(&[2_000], &[]), NO_MORE_THAN_FEE);
        // With more still to confirm, the account is not done with.
        assert_eq!(refused(&[2_000], &[50_000]), MOVE_OUT_NOT_SPENDABLE);
        assert_eq!(refused(&[], &[50_000]), MOVE_OUT_NOT_SPENDABLE);

        // Left behind by a transfer: said once that transfer is in a block.
        let dir = temp_dir("dust-left");
        let cosigner = stored_account(&dir, Net::Main, Slot::Current);
        let notes = [9_000, 9_000, 9_000, 9_000, 1_500];
        fund(&dir, Net::Main, Slot::Current, &notes, &[]);
        let transfer =
            move_out_prepare(&dir, Net::Main, Slot::Current, &ordinary_address()).unwrap();
        assert_eq!(transfer.remaining, None);
        let approved = approve(&dir, &transfer, &cosigner);
        send_sign(&dir, approved.pending, &approved.reply).unwrap();
        let refused = || {
            let refused = move_out_prepare(&dir, Net::Main, Slot::Current, &ordinary_address());
            refused.err().unwrap().to_string()
        };
        assert_eq!(refused(), LAST_TRANSFER_WAITING);
        let tip = chain_start(Net::Main) + 10;
        set_waiting(&dir, Net::Main, &mined_at(tip));
        assert_eq!(refused(), NO_MORE_THAN_FEE);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
