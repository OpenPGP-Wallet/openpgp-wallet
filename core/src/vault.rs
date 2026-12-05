//! The device vault after 2.20.2: the master entropy encrypted with symmetric
//! cryptography only (see `api.rs` for the files, the credential store and the
//! conversion of older vaults).
//!
//! Up to 2.20.2 the vault was an OpenPGP message encrypted to the device's
//! Curve25519 key (`device_vault.asc`). The password only locked that key, and its
//! public half is the certificate the user hands to correspondents: whoever copies
//! the vault file and can break the curve reads the master entropy without the
//! password. The password vault below rests on no public key at all.
//!
//! **Password vault.**
//!
//! ```text
//! magic "OPGPWVLT" (8) | version u8 = 2 | kind u8 = 1 | m_cost_kib u32 | t_cost u32
//! | p_cost u32 | salt (16) | nonce (24) | XChaCha20-Poly1305 ciphertext
//! ```
//!
//! Integers are little-endian. The key is BLAKE2b-256, keyed with the device
//! secret, over Argon2id(password, salt) with the header's costs. The device
//! secret is 32 random bytes that the operating system's credential store keeps
//! (see `secure_storage`): a copy of the data folder does not hold it, so the
//! password cannot even be guessed offline from the files alone.
//!
//! **Biometric vault** (Windows Hello enabled).
//!
//! ```text
//! magic "OPGPWVLT" (8) | version u8 = 2 | kind u8 = 2 | nonce (24)
//! | XChaCha20-Poly1305 ciphertext
//! ```
//!
//! The key is BLAKE2b-256 keyed with the 256-bit random secret that the TPM only
//! releases after a Windows Hello check (see `windows_hello`). It needs no
//! stretching. The TPM seals that secret with an RSA-2048 key: this vault uses no
//! public key itself, but the Windows Hello path stays as strong as that RSA key,
//! no more. Only the password path holds against an adversary who can break RSA.
//!
//! In both, everything before the nonce is part of the associated data, so a
//! changed cost, salt or kind fails decryption, and one vault cannot stand in for
//! the other.

use anyhow::{anyhow, bail, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"OPGPWVLT";
const VERSION: u8 = 2;
const KIND_PASSWORD: u8 = 1;
const KIND_BIOMETRIC: u8 = 2;
const AAD_LABEL: &[u8] = b"OpenPGP Wallet device vault v2";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
/// The authentication tag XChaCha20-Poly1305 appends.
const TAG_LEN: usize = 16;
const PREFIX_LEN: usize = MAGIC.len() + 2;
const PASSWORD_HEADER_LEN: usize = PREFIX_LEN + 4 + 4 + 4 + SALT_LEN;
/// The length of the device secret and of the secret Windows Hello unseals.
pub const SECRET_KEY_LEN: usize = 32;
/// A vault holds the 32-byte master entropy; anything far bigger is not a vault.
const MAX_FILE_LEN: usize = 4096;

/// The password and the device secret do not open this vault, or the file is
/// damaged: the two cannot be told apart.
pub const WRONG_PASSWORD: &str = "mot de passe incorrect, ou coffre de l'appareil endommagé";
/// The secret Windows Hello released does not open this vault.
pub const WRONG_BIOMETRIC_SECRET: &str =
    "déverrouillage biométrique impossible : ce coffre ne s'ouvre pas avec la clé Windows Hello (réactivez Windows Hello avec le mot de passe)";
const UNREADABLE: &str = "coffre de l'appareil illisible";

/// Argon2id's costs, as stored in a password vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cost {
    /// Memory, in KiB.
    m_cost_kib: u32,
    /// Passes over the memory.
    t_cost: u32,
    /// Lanes.
    p_cost: u32,
}

/// RFC 9106's second recommended option: 64 MiB, 3 passes, 4 lanes. What vaults
/// are written with, and the least a reader accepts, so that a forged header
/// cannot pass for a strong one. The same as a FROST seat (`zcash_frost`).
const VAULT_COST: Cost = Cost {
    m_cost_kib: 64 * 1024,
    t_cost: 3,
    p_cost: 4,
};
/// The most a reader accepts, so that a vault cannot exhaust the machine.
const VAULT_MAX_COST: Cost = Cost {
    m_cost_kib: 256 * 1024,
    t_cost: 8,
    p_cost: 4,
};
/// Tests write and accept a far lower cost, to stay fast; the real floor is
/// tested on its own.
#[cfg(not(test))]
const WRITE_COST: Cost = VAULT_COST;
#[cfg(test)]
const WRITE_COST: Cost = Cost {
    m_cost_kib: 64,
    t_cost: 1,
    p_cost: 1,
};

/// Refuses costs below `floor` or above [`VAULT_MAX_COST`], before any key
/// derivation: a header can neither weaken the key nor exhaust the machine.
fn check_cost(cost: Cost, floor: Cost) -> Result<()> {
    let within = |value: u32, low: u32, high: u32| (low..=high).contains(&value);
    if !(within(cost.m_cost_kib, floor.m_cost_kib, VAULT_MAX_COST.m_cost_kib)
        && within(cost.t_cost, floor.t_cost, VAULT_MAX_COST.t_cost)
        && within(cost.p_cost, floor.p_cost, VAULT_MAX_COST.p_cost))
    {
        bail!("coffre de l'appareil : coûts Argon2 refusés");
    }
    Ok(())
}

fn prefix(kind: u8) -> Vec<u8> {
    let mut prefix = MAGIC.to_vec();
    prefix.push(VERSION);
    prefix.push(kind);
    prefix
}

/// `Some(kind)` when `file` starts like a vault of this module.
fn kind_of(file: &[u8]) -> Option<u8> {
    (file.len() >= PREFIX_LEN && &file[..MAGIC.len()] == MAGIC && file[MAGIC.len()] == VERSION)
        .then(|| file[MAGIC.len() + 1])
}

fn aad(header: &[u8]) -> Vec<u8> {
    [AAD_LABEL, header].concat()
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0u8; N];
    getrandom::getrandom(&mut bytes).map_err(|e| anyhow!("aléa indisponible : {e}"))?;
    Ok(bytes)
}

/// A new device secret: 32 bytes from the system's random generator.
pub fn new_device_secret() -> Result<Zeroizing<[u8; SECRET_KEY_LEN]>> {
    Ok(Zeroizing::new(random()?))
}

/// The key of a password vault: the device secret over the stretched password.
/// Without the device secret the password cannot be tried; without the password
/// the device secret opens nothing.
fn password_key(
    password: &str,
    device_secret: &[u8; SECRET_KEY_LEN],
    salt: &[u8],
    cost: Cost,
) -> Result<Zeroizing<[u8; 32]>> {
    let params = argon2::Params::new(cost.m_cost_kib, cost.t_cost, cost.p_cost, Some(32))
        .map_err(|e| anyhow!("coffre de l'appareil : coûts Argon2 invalides ({e})"))?;
    let mut stretched = Zeroizing::new([0u8; 32]);
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, stretched.as_mut_slice())
        .map_err(|e| anyhow!("coffre de l'appareil : Argon2 ({e})"))?;
    let digest = blake2b_simd::Params::new()
        .hash_length(32)
        .key(device_secret)
        .personal(b"OPGPWalletVltPwd")
        .hash(stretched.as_slice());
    Ok(Zeroizing::new(
        digest.as_bytes().try_into().expect("32-byte hash"),
    ))
}

/// The key of a biometric vault, from the secret Windows Hello unseals.
fn biometric_key(sealed_secret: &[u8; SECRET_KEY_LEN]) -> Zeroizing<[u8; 32]> {
    let digest = blake2b_simd::Params::new()
        .hash_length(32)
        .key(sealed_secret)
        .personal(b"OPGPWalletVltBio")
        .hash(&[]);
    Zeroizing::new(digest.as_bytes().try_into().expect("32-byte hash"))
}

fn seal(key: &[u8; 32], header: Vec<u8>, secret: &[u8]) -> Result<Vec<u8>> {
    if secret.is_empty() || header.len() + NONCE_LEN + secret.len() + TAG_LEN > MAX_FILE_LEN {
        bail!("coffre de l'appareil : secret de taille inattendue");
    }
    let nonce: [u8; NONCE_LEN] = random()?;
    let ciphertext = XChaCha20Poly1305::new(key.into())
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: secret,
                aad: &aad(&header),
            },
        )
        .map_err(|_| anyhow!("chiffrement du coffre de l'appareil impossible"))?;
    let mut file = header;
    file.extend_from_slice(&nonce);
    file.extend_from_slice(&ciphertext);
    Ok(file)
}

/// Decrypts what follows a header of `header_len` bytes; `failure` is the
/// message when the key does not open it.
fn open(
    key: &[u8; 32],
    file: &[u8],
    header_len: usize,
    failure: &'static str,
) -> Result<Zeroizing<Vec<u8>>> {
    // One byte of secret at least: an empty vault is not one.
    if file.len() <= header_len + NONCE_LEN + TAG_LEN || file.len() > MAX_FILE_LEN {
        bail!(UNREADABLE);
    }
    let header = &file[..header_len];
    let nonce: [u8; NONCE_LEN] = file[header_len..header_len + NONCE_LEN]
        .try_into()
        .expect("24 bytes");
    XChaCha20Poly1305::new(key.into())
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &file[header_len + NONCE_LEN..],
                aad: &aad(header),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| anyhow!(failure))
}

/// Writes a password vault holding `secret`.
pub fn seal_password(
    secret: &[u8],
    password: &str,
    device_secret: &[u8; SECRET_KEY_LEN],
) -> Result<Vec<u8>> {
    seal_password_with(secret, password, device_secret, WRITE_COST)
}

fn seal_password_with(
    secret: &[u8],
    password: &str,
    device_secret: &[u8; SECRET_KEY_LEN],
    cost: Cost,
) -> Result<Vec<u8>> {
    let salt: [u8; SALT_LEN] = random()?;
    let mut header = prefix(KIND_PASSWORD);
    header.extend_from_slice(&cost.m_cost_kib.to_le_bytes());
    header.extend_from_slice(&cost.t_cost.to_le_bytes());
    header.extend_from_slice(&cost.p_cost.to_le_bytes());
    header.extend_from_slice(&salt);
    let key = password_key(password, device_secret, &salt, cost)?;
    seal(&key, header, secret)
}

/// The secret of a password vault. [`WRONG_PASSWORD`] when the password or the
/// device secret is not the one it was written with, or the file was changed.
pub fn open_password(
    file: &[u8],
    password: &str,
    device_secret: &[u8; SECRET_KEY_LEN],
) -> Result<Zeroizing<Vec<u8>>> {
    open_password_with(file, password, device_secret, WRITE_COST)
}

fn open_password_with(
    file: &[u8],
    password: &str,
    device_secret: &[u8; SECRET_KEY_LEN],
    floor: Cost,
) -> Result<Zeroizing<Vec<u8>>> {
    if kind_of(file) != Some(KIND_PASSWORD) || file.len() < PASSWORD_HEADER_LEN {
        bail!(UNREADABLE);
    }
    let le = |at: usize| u32::from_le_bytes(file[at..at + 4].try_into().expect("4 bytes"));
    let cost = Cost {
        m_cost_kib: le(PREFIX_LEN),
        t_cost: le(PREFIX_LEN + 4),
        p_cost: le(PREFIX_LEN + 8),
    };
    check_cost(cost, floor)?;
    let salt = &file[PREFIX_LEN + 12..PASSWORD_HEADER_LEN];
    let key = password_key(password, device_secret, salt, cost)?;
    open(&key, file, PASSWORD_HEADER_LEN, WRONG_PASSWORD)
}

/// Writes a biometric vault holding `secret`, under the secret that Windows
/// Hello seals.
pub fn seal_biometric(secret: &[u8], sealed_secret: &[u8; SECRET_KEY_LEN]) -> Result<Vec<u8>> {
    seal(
        &biometric_key(sealed_secret),
        prefix(KIND_BIOMETRIC),
        secret,
    )
}

/// The secret of a biometric vault, with the secret Windows Hello released.
pub fn open_biometric(
    file: &[u8],
    sealed_secret: &[u8; SECRET_KEY_LEN],
) -> Result<Zeroizing<Vec<u8>>> {
    if kind_of(file) != Some(KIND_BIOMETRIC) {
        bail!(UNREADABLE);
    }
    open(
        &biometric_key(sealed_secret),
        file,
        PREFIX_LEN,
        WRONG_BIOMETRIC_SECRET,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: [u8; 32] = [7u8; 32];
    const DEVICE: [u8; 32] = [1u8; 32];
    const PASSWORD: &str = "un mot de passe de test bien assez long";

    #[test]
    fn password_vault_round_trip() {
        let file = seal_password(&SECRET, PASSWORD, &DEVICE).unwrap();
        assert_eq!(
            file.len(),
            PASSWORD_HEADER_LEN + NONCE_LEN + SECRET.len() + TAG_LEN
        );
        assert_eq!(
            open_password(&file, PASSWORD, &DEVICE).unwrap().as_slice(),
            SECRET
        );
        // Two vaults of the same secret share neither salt nor nonce.
        let other = seal_password(&SECRET, PASSWORD, &DEVICE).unwrap();
        assert_ne!(file[PREFIX_LEN + 12..], other[PREFIX_LEN + 12..]);
    }

    #[test]
    fn password_vault_needs_both_the_password_and_the_device_secret() {
        let file = seal_password(&SECRET, PASSWORD, &DEVICE).unwrap();
        let wrong_password = open_password(&file, "un autre mot de passe", &DEVICE).unwrap_err();
        assert_eq!(wrong_password.to_string(), WRONG_PASSWORD);
        let wrong_device = open_password(&file, PASSWORD, &[2u8; 32]).unwrap_err();
        assert_eq!(wrong_device.to_string(), WRONG_PASSWORD);
    }

    /// The file holds neither the secret nor anything that opens without a key
    /// derivation: no byte run of the secret, and every header field is covered.
    #[test]
    fn any_changed_byte_fails_decryption() {
        let file = seal_password(&SECRET, PASSWORD, &DEVICE).unwrap();
        assert!(!file.windows(8).any(|window| window == &SECRET[..8]));
        // The salt, the nonce and the ciphertext: one flipped bit each. (The costs are
        // covered by their own test, since a changed cost is refused before decryption.)
        for at in PREFIX_LEN + 12..file.len() {
            let mut changed = file.clone();
            changed[at] ^= 1;
            assert!(
                open_password(&changed, PASSWORD, &DEVICE).is_err(),
                "byte {at} is not covered"
            );
        }
        // A file cut short or extended.
        assert!(open_password(&file[..file.len() - 1], PASSWORD, &DEVICE).is_err());
        let mut longer = file.clone();
        longer.push(0);
        assert!(open_password(&longer, PASSWORD, &DEVICE).is_err());
    }

    #[test]
    fn the_costs_are_bound_to_the_vault() {
        // Written at a higher cost than the floor, read back; the same file with its
        // cost field lowered to the floor derives another key and fails.
        let strong = Cost {
            m_cost_kib: 128,
            t_cost: 2,
            p_cost: 1,
        };
        let file = seal_password_with(&SECRET, PASSWORD, &DEVICE, strong).unwrap();
        assert_eq!(
            open_password_with(&file, PASSWORD, &DEVICE, WRITE_COST)
                .unwrap()
                .as_slice(),
            SECRET
        );
        let mut lowered = file.clone();
        lowered[PREFIX_LEN..PREFIX_LEN + 4].copy_from_slice(&64u32.to_le_bytes());
        lowered[PREFIX_LEN + 4..PREFIX_LEN + 8].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(
            open_password_with(&lowered, PASSWORD, &DEVICE, WRITE_COST)
                .unwrap_err()
                .to_string(),
            WRONG_PASSWORD
        );
    }

    #[test]
    fn costs_outside_the_bounds_are_refused_before_any_derivation() {
        assert!(check_cost(VAULT_COST, VAULT_COST).is_ok());
        assert!(check_cost(VAULT_MAX_COST, VAULT_COST).is_ok());
        for weaker in [
            Cost {
                m_cost_kib: VAULT_COST.m_cost_kib - 1,
                ..VAULT_COST
            },
            Cost {
                t_cost: VAULT_COST.t_cost - 1,
                ..VAULT_COST
            },
            Cost {
                p_cost: VAULT_COST.p_cost - 1,
                ..VAULT_COST
            },
        ] {
            assert!(check_cost(weaker, VAULT_COST).is_err());
        }
        for heavier in [
            Cost {
                m_cost_kib: VAULT_MAX_COST.m_cost_kib + 1,
                ..VAULT_MAX_COST
            },
            Cost {
                t_cost: VAULT_MAX_COST.t_cost + 1,
                ..VAULT_MAX_COST
            },
            Cost {
                p_cost: VAULT_MAX_COST.p_cost + 1,
                ..VAULT_MAX_COST
            },
        ] {
            assert!(check_cost(heavier, VAULT_COST).is_err());
        }
        // A vault written by the tests' low cost is refused by the real floor: a
        // forged header cannot pass for a strong one.
        let weak = seal_password(&SECRET, PASSWORD, &DEVICE).unwrap();
        assert!(open_password_with(&weak, PASSWORD, &DEVICE, VAULT_COST)
            .unwrap_err()
            .to_string()
            .contains("coûts Argon2 refusés"));
        // And a cost beyond the ceiling is refused without running Argon2 (256 GiB
        // would not return).
        let mut huge = weak.clone();
        huge[PREFIX_LEN..PREFIX_LEN + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(open_password(&huge, PASSWORD, &DEVICE)
            .unwrap_err()
            .to_string()
            .contains("coûts Argon2 refusés"));
    }

    /// The real cost, once: the vault opens, and the derivation is not instant.
    #[test]
    fn the_real_cost_opens_its_own_vault() {
        let started = std::time::Instant::now();
        let file = seal_password_with(&SECRET, PASSWORD, &DEVICE, VAULT_COST).unwrap();
        assert_eq!(
            open_password_with(&file, PASSWORD, &DEVICE, VAULT_COST)
                .unwrap()
                .as_slice(),
            SECRET
        );
        eprintln!(
            "vault: two Argon2id derivations at the real cost took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn biometric_vault_round_trip() {
        let sealed = [9u8; 32];
        let file = seal_biometric(&SECRET, &sealed).unwrap();
        assert_eq!(open_biometric(&file, &sealed).unwrap().as_slice(), SECRET);
        assert_eq!(
            open_biometric(&file, &[8u8; 32]).unwrap_err().to_string(),
            WRONG_BIOMETRIC_SECRET
        );
        for at in PREFIX_LEN..file.len() {
            let mut changed = file.clone();
            changed[at] ^= 1;
            assert!(
                open_biometric(&changed, &sealed).is_err(),
                "byte {at} is not covered"
            );
        }
    }

    /// One kind of vault never opens as the other, even under the same key bytes.
    #[test]
    fn a_vault_of_one_kind_is_refused_as_the_other() {
        let password_vault = seal_password(&SECRET, PASSWORD, &DEVICE).unwrap();
        let biometric_vault = seal_biometric(&SECRET, &DEVICE).unwrap();
        assert_eq!(
            open_biometric(&password_vault, &DEVICE)
                .unwrap_err()
                .to_string(),
            UNREADABLE
        );
        assert_eq!(
            open_password(&biometric_vault, PASSWORD, &DEVICE)
                .unwrap_err()
                .to_string(),
            UNREADABLE
        );
        // The kind byte changed by hand: the associated data no longer match.
        let mut relabelled = biometric_vault.clone();
        relabelled[MAGIC.len() + 1] = KIND_PASSWORD;
        assert!(open_password(&relabelled, PASSWORD, &DEVICE).is_err());
    }

    #[test]
    fn what_is_not_a_vault_is_unreadable() {
        for file in [
            &b""[..],
            b"OPGPWVLT",
            b"-----BEGIN PGP MESSAGE-----\n\nwcBMA...",
            &[0u8; 200],
        ] {
            assert_eq!(
                open_password(file, PASSWORD, &DEVICE)
                    .unwrap_err()
                    .to_string(),
                UNREADABLE
            );
            assert_eq!(
                open_biometric(file, &DEVICE).unwrap_err().to_string(),
                UNREADABLE
            );
        }
        // A later version is not read as this one.
        let mut later = seal_password(&SECRET, PASSWORD, &DEVICE).unwrap();
        later[MAGIC.len()] = 3;
        assert_eq!(
            open_password(&later, PASSWORD, &DEVICE)
                .unwrap_err()
                .to_string(),
            UNREADABLE
        );
        // An empty secret is refused at both ends.
        assert!(seal_password(&[], PASSWORD, &DEVICE).is_err());
        assert!(seal_biometric(&[], &DEVICE).is_err());
    }
}
