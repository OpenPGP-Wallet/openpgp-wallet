//! Manual spike, NOT an automated test: `cargo test` uses an in-memory key store and
//! a fake Windows Hello sealer (see `api.rs::active_key_store` and `SecretSealer`),
//! so nothing checks the device vault against the REAL Windows Credential Manager
//! and the REAL TPM automatically. Run it yourself, in a throwaway folder, to see
//! the device vault work on this machine. It only uses the crate's public functions,
//! so the same file also builds against an older version of the crate: that is how a
//! genuine wallet from before the password vault is made, to watch the new code
//! convert it.
//!
//! Usage (`cargo run --example vault_spike -- <command> <folder>`, from `core/`):
//! - `create`: creates a wallet in the folder (it must not hold one).
//! - `unlock`: unlocks it with the password and prints the first EVM address.
//! - `wrong`: tries a wrong password and prints the refusal.
//! - `message`: encrypts a text for the device certificate and decrypts it.
//! - `files`: lists the files of the folder (names and sizes, never a content).
//! - `hello-enroll`, `hello-unlock`, `hello-disable`: the Windows Hello path. The
//!   unlock shows the real Windows Hello prompt.
//! - `reset`: removes the wallet, its files and its entries in the OS store.
//!
//! Never point it at the folder of a real wallet: `reset` deletes what it finds.

use anyhow::{bail, Context, Result};
use openpgp_wallet_core::{api, messaging};
use std::path::Path;
use std::time::Instant;

/// A test password, for a wallet that never holds anything.
const PASSWORD: &str = "un mot de passe de test pour le spike du coffre";

fn first_evm(profiles: Vec<api::ProfileAddresses>) -> Result<String> {
    profiles
        .into_iter()
        .find(|p| p.profile.index == 0)
        .and_then(|p| p.addresses)
        .map(|a| a.evm)
        .context("profil 0 sans adresse")
}

fn print_files(dir: &Path) -> Result<()> {
    let mut names: Vec<(String, u64)> = std::fs::read_dir(dir)?
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.path().is_file())
        .map(|entry| {
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            (entry.file_name().to_string_lossy().into_owned(), size)
        })
        .collect();
    names.sort();
    for (name, size) in names {
        println!("  {name} ({size} octets)");
    }
    Ok(())
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let (Some(command), Some(dir)) = (args.next(), args.next()) else {
        bail!("usage : vault_spike <commande> <dossier>");
    };
    let dir = Path::new(&dir);
    std::fs::create_dir_all(dir)?;
    println!("=== Spike coffre de l'appareil — commande : {command} ===");

    match command.as_str() {
        "create" => {
            let created = api::create_wallet(dir, PASSWORD)?;
            println!("portefeuille créé, adresse EVM : {}", created.addresses.evm);
        }
        "unlock" => {
            let start = Instant::now();
            let evm = first_evm(api::unlock_wallet(dir, PASSWORD)?)?;
            println!(
                "déverrouillé en {} ms, adresse EVM : {evm}",
                start.elapsed().as_millis()
            );
        }
        "wrong" => match api::unlock_wallet(dir, "ce n'est pas le bon mot de passe") {
            Ok(_) => bail!("un mauvais mot de passe a ouvert le portefeuille"),
            Err(e) => println!("refusé : {e}"),
        },
        "message" => {
            let text = "message de test pour le certificat de l'appareil";
            let certificate = api::read_device_pubkey_armored(dir)?;
            let encrypted = messaging::encrypt_message(&[certificate], text)?;
            let read = api::decrypt_incoming_message(dir, PASSWORD, &encrypted)?;
            if read != text {
                bail!("le message déchiffré diffère");
            }
            println!("message chiffré pour le certificat puis déchiffré : identique");
        }
        "files" => {}
        "hello-enroll" => {
            api::enroll_biometric_unlock(dir, PASSWORD)?;
            println!("Windows Hello activé");
        }
        "hello-unlock" => {
            let evm = first_evm(api::unlock_wallet_biometric(dir)?)?;
            println!("déverrouillé par Windows Hello, adresse EVM : {evm}");
        }
        "hello-disable" => {
            api::disable_biometric_unlock(dir, PASSWORD)?;
            println!("Windows Hello désactivé");
        }
        "reset" => {
            api::reset_wallet(dir)?;
            println!("portefeuille supprimé");
        }
        other => bail!("commande inconnue : {other}"),
    }

    println!(
        "portefeuille présent : {}, Windows Hello activé : {}",
        api::device_vault_exists(dir),
        api::biometric_unlock_enrolled(dir)
    );
    print_files(dir)
}
