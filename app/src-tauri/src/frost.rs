//! Commands of the FROST tab: a FROST 2-of-3 shielded Zcash account where this
//! app is member 1 (the coordinator) and a co-signer holds member 2 (core:
//! `zcash_frost`, protocol: frost-zec).
//!
//! Messages to the co-signer are shown as animated QR codes (the UR parts are
//! returned here and drawn by the UI with `generate_qr_svg`); its answers are
//! read with the camera (`frost_scan`) or pasted as `ur:zcash-frost/...` text.
//! The state of a setup or a send lives in `FrostState` between two scans.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use frost_zec::wire;
use openpgp_wallet_core::api;
use openpgp_wallet_core::zcash_frost::{
    self, Net, PendingSignature, PreparedSend, RecoveryInput, Remaining, SetupStep, Slot,
};
use serde::Serialize;
use tauri::{Emitter, Manager};
use tauri_plugin_dialog::DialogExt;

use crate::{
    data_dir, lang, run_blocking, send_grace_period, shielded_dialog, translate_error, GraceRecap,
    TranslatedResult,
};

/// Bytes per QR fragment, as in the frost-zec co-signer: sparse enough for a
/// 640×480 camera (a phone used as a webcam) to read on a screen. 200 was too
/// dense for one.
const FRAGMENT: usize = 120;

#[derive(Default)]
pub struct FrostState {
    setup: Mutex<Option<SetupStep>>,
    /// During a recovery: member 3's backup, read and checked, until the
    /// setup's last step stores the old account.
    recovery: Mutex<Option<RecoveryInput>>,
    /// The backup file picked for a recovery, read by the backend only.
    picked: Mutex<Option<zeroize::Zeroizing<Vec<u8>>>>,
    prepared: Mutex<Option<PreparedSend>>,
    pending: Mutex<Option<PendingSignature>>,
    /// The accounts whose last sync went through, since the app was opened: what
    /// the others hold may be out of date.
    synced: Mutex<Vec<(Net, Slot)>>,
    scan_cancel: Arc<AtomicBool>,
}

fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn net(network: &str) -> Result<Net, String> {
    Net::parse(network).t_err()
}

/// A message to show: animated QR parts, and the same payload as one
/// `ur:zcash-frost/...` text for a co-signer that reads text instead.
#[derive(Serialize)]
pub struct QrDto {
    parts: Vec<String>,
    text: String,
}

fn qr(payload: &[u8]) -> Result<QrDto, String> {
    Ok(QrDto {
        parts: parts(payload)?,
        text: wire::single_part(payload).map_err(|e| e.to_string())?,
    })
}

/// The UR parts of a payload, three times around the fountain, to show in a loop.
fn parts(payload: &[u8]) -> Result<Vec<String>, String> {
    let mut encoder = wire::encoder(payload, FRAGMENT).map_err(|e| e.to_string())?;
    let count = encoder.fragment_count();
    (0..count * 3 + 2)
        .map(|_| {
            encoder
                .next_part()
                .map(|part| part.to_ascii_uppercase())
                .map_err(|e| e.to_string())
        })
        .collect()
}

/// A payload from scanned or pasted text: one `ur:zcash-frost/...` text, or
/// several parts separated by spaces or new lines.
fn payload(text: &str) -> Result<Vec<u8>, String> {
    let mut reader = wire::Reader::default();
    for part in text.split_whitespace() {
        if let Some(payload) = reader.receive(part).map_err(|e| e.to_string())? {
            return Ok(payload);
        }
    }
    Err(lang(
        "QR code incomplet : il manque des parties",
        "incomplete QR code: some parts are missing",
    )
    .to_string())
}

/// What the card shows. The group's viewing key stays in the backend: the page
/// does not need it, and it would reveal the account's whole history.
#[derive(Default, Serialize)]
pub struct FrostAccountDto {
    network: String,
    address: String,
    birthday: u32,
    spendable: u64,
    pending: u64,
    scanned_height: Option<u32>,
    chain_height: Option<u32>,
    /// False until the co-signer acknowledged the end of the setup
    /// (`frost_setup_done`): the page then gets no address and offers no way
    /// to receive.
    confirmed: bool,
    /// An old account a recovery sweeps to the current one (frost-zec spec
    /// § 7.2): its card offers the sweep and its removal, nothing else.
    old: bool,
    /// Why the account cannot be read, if it cannot: its card says it and only
    /// offers its removal.
    error: Option<String>,
}

/// The unit amounts are shown in: testnet coins are not ZEC.
fn unit(net: Net) -> &'static str {
    match net {
        Net::Main => "ZEC",
        Net::Test => "TAZ",
    }
}

/// The FROST accounts that exist, with their balances (local database only).
#[tauri::command]
pub async fn frost_accounts(app: tauri::AppHandle) -> Result<Vec<FrostAccountDto>, String> {
    run_blocking(move || Ok(accounts_in(&data_dir(&app)?))).await
}

/// One entry per account file. An account that cannot be read has its entry too,
/// with the reason: it must neither hide the others, which may hold funds to move,
/// nor stay in the wallet for good.
fn accounts_in(dir: &Path) -> Vec<FrostAccountDto> {
    let mut accounts = Vec::new();
    for (network, net) in [("main", Net::Main), ("test", Net::Test)] {
        for slot in [Slot::Current, Slot::Old] {
            if !zcash_frost::has_account(dir, net, slot) {
                continue;
            }
            let read = zcash_frost::account_slot(dir, net, slot)
                .and_then(|account| Ok((account, zcash_frost::balance_slot(dir, net, slot)?)))
                .t_err();
            let mut dto = FrostAccountDto {
                network: network.to_string(),
                old: slot == Slot::Old,
                ..Default::default()
            };
            match read {
                Ok((Some(account), balance)) => {
                    dto.confirmed = account.confirmed;
                    // No address before the co-signer acknowledged: funds sent to an
                    // account it may not hold would be stuck.
                    if account.confirmed {
                        dto.address = account.address;
                    }
                    dto.birthday = account.birthday;
                    dto.spendable = balance.spendable;
                    dto.pending = balance.pending;
                    dto.scanned_height = balance.scanned_height;
                    dto.chain_height = balance.chain_height;
                }
                // Removed in the meantime.
                Ok((None, _)) => continue,
                Err(e) => dto.error = Some(e),
            }
            accounts.push(dto);
        }
    }
    accounts
}

/// Syncs one account, the current one or an `old` one. The outcome is kept for the
/// removal window (`removal_confirmed`).
#[tauri::command]
pub async fn frost_sync(network: String, old: bool, app: tauri::AppHandle) -> Result<(), String> {
    let net = net(&network)?;
    let slot = if old { Slot::Old } else { Slot::Current };
    run_blocking(move || {
        let state = app.state::<FrostState>();
        locked(&state.synced).retain(|account| *account != (net, slot));
        zcash_frost::sync_slot(&data_dir(&app)?, net, slot).t_err()?;
        locked(&state.synced).push((net, slot));
        Ok(())
    })
    .await
}

#[derive(Clone, Serialize)]
struct ScanProgress {
    camera: Option<String>,
    done: usize,
    total: usize,
}

/// Reads the co-signer's next QR code with the camera. Returns it as text for
/// the next step. `frost_scan_cancel` stops it.
#[tauri::command]
pub async fn frost_scan(app: tauri::AppHandle) -> Result<String, String> {
    let cancel = Arc::clone(&app.state::<FrostState>().scan_cancel);
    cancel.store(false, Ordering::Relaxed);
    run_blocking(move || {
        let found = frost_zec::camera::scan(&cancel, |progress| {
            let event = match progress {
                frost_zec::camera::Progress::Camera(name) => ScanProgress {
                    camera: Some(name),
                    done: 0,
                    total: 0,
                },
                frost_zec::camera::Progress::Fragments(done, total) => ScanProgress {
                    camera: None,
                    done,
                    total,
                },
            };
            let _ = app.emit("frost-scan-progress", event);
        })
        .map_err(|e| e.to_string())?;
        let payload =
            found.ok_or_else(|| lang("Lecture annulée.", "Scan cancelled.").to_string())?;
        wire::single_part(&payload).map_err(|e| e.to_string())
    })
    .await
}

#[tauri::command]
pub fn frost_scan_cancel(state: tauri::State<'_, FrostState>) {
    state.scan_cancel.store(true, Ordering::Relaxed);
}

/// Forgets any setup or send in progress (the window was closed).
#[tauri::command]
pub fn frost_cancel(state: tauri::State<'_, FrostState>) {
    state.scan_cancel.store(true, Ordering::Relaxed);
    *locked(&state.setup) = None;
    *locked(&state.prepared) = None;
    *locked(&state.pending) = None;
    *locked(&state.recovery) = None;
    *locked(&state.picked) = None;
}

/// The co-signer's message on the clipboard, for the "Paste" button. Only a
/// `ur:zcash-frost/...` text is returned: anything else copied (a password,
/// say) never reaches the page.
#[tauri::command]
pub async fn frost_clipboard() -> Result<Option<String>, String> {
    run_blocking(|| {
        let copied = arboard::Clipboard::new()
            .and_then(|mut board| board.get_text())
            .unwrap_or_default();
        let text = copied.trim();
        let prefix = format!("ur:{}/", wire::UR_TYPE);
        let ours = text
            .get(..prefix.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(&prefix));
        Ok(ours.then(|| text.to_string()))
    })
    .await
}

/// Takes the FROST account on `network` out of the wallet (core:
/// `zcash_frost::remove`, which sets its files aside and deletes nothing); on
/// the test network, a new one can then be set up. Asked in a native window the
/// web page cannot draw or click. Returns false if the user said no.
#[tauri::command]
pub async fn frost_remove(network: String, app: tauri::AppHandle) -> Result<bool, String> {
    let net = net(&network)?;
    run_blocking(move || {
        let dir = data_dir(&app)?;
        if !zcash_frost::has_account(&dir, net, Slot::Current) {
            return Err(lang(
                "Aucun compte FROST sur ce réseau.",
                "No FROST account on this network.",
            )
            .to_string());
        }
        if !removal_confirmed(&app, &dir, net, Slot::Current) {
            return Ok(false);
        }
        // A setup or a send left half-way goes with the account.
        frost_cancel(app.state::<FrostState>());
        zcash_frost::remove(&dir, net).t_err()?;
        Ok(true)
    })
    .await
}

/// Asks, in a native window the web page cannot draw or click, whether to take
/// the account in `slot` out of the wallet, from what its last sync read (the
/// page syncs just before). A broken account must stay removable: an unreadable
/// balance, or a sync that failed, is said as such and blocks nothing.
fn removal_confirmed(app: &tauri::AppHandle, dir: &Path, net: Net, slot: Slot) -> bool {
    let title = match slot {
        Slot::Current => ("Retirer le compte FROST", "Remove the FROST account"),
        Slot::Old => ("Retirer l'ancien compte", "Remove the old account"),
    };
    let leaving = Leaving {
        net,
        slot,
        held: zcash_frost::balance_slot(dir, net, slot)
            .ok()
            .map(|balance| balance.spendable.saturating_add(balance.pending)),
        synced: locked(&app.state::<FrostState>().synced).contains(&(net, slot)),
        waiting: zcash_frost::transfer_waiting(dir, net, slot).unwrap_or(false),
    };
    let english = crate::UI_LANG_IS_ENGLISH.load(Ordering::Relaxed);
    shielded_dialog(app, title, removal_text(leaving, english))
}

/// What the removal window knows of an account.
#[derive(Clone, Copy)]
struct Leaving {
    net: Net,
    slot: Slot,
    /// What it holds, if its balance could be read.
    held: Option<u64>,
    /// Whether the last sync went through. Otherwise it may hold more.
    synced: bool,
    /// Whether its last transfer still waits for a block: its funds come back to the
    /// account if it expires.
    waiting: bool,
}

/// The question of the removal window.
fn removal_text(leaving: Leaving, english: bool) -> String {
    let Leaving { net, slot, .. } = leaving;
    let say = |fr: &'static str, en: &'static str| if english { en } else { fr };
    let network_name = match net {
        Net::Main => "Mainnet",
        Net::Test => say("réseau de test", "testnet"),
    };
    let account = match slot {
        Slot::Current => say("le compte FROST", "the FROST account"),
        Slot::Old => say("l'ancien compte FROST", "the old FROST account"),
    };
    let mut text = if english {
        format!("Remove {account} ({network_name}) from this wallet?")
    } else {
        format!("Retirer {account} ({network_name}) de ce portefeuille ?")
    };
    match leaving.held {
        Some(0) => {}
        Some(zats) => {
            let amount = openpgp_wallet_core::zcash::format_zec(zats);
            let unit = unit(net);
            text += &if english {
                format!("\n\nIt still holds {amount} {unit}.")
            } else {
                format!("\n\nIl contient encore {amount} {unit}.")
            };
            // The smallest fee a transfer pays: with no more than that, there is
            // nothing to move.
            if zats > 2 * openpgp_wallet_core::zcash::MARGINAL_FEE {
                text += match (slot, net) {
                    (_, Net::Main) => say(
                        " Transférez-les d'abord vers votre compte ZEC : laissés sur un compte FROST, ils risquent d'être gelés par le protocole post-quantique intérimaire de Zcash.",
                        " Move them to your ZEC account first: left in a FROST account, they may be frozen by Zcash's interim post-quantum protocol.",
                    ),
                    (Slot::Old, Net::Test) => say(
                        " Transférez-les d'abord vers le nouveau compte.",
                        " Move them to the new account first.",
                    ),
                    (Slot::Current, Net::Test) => "",
                };
            }
        }
        None => {
            text += say(
                "\n\nSon solde n'a pas pu être lu.",
                "\n\nIts balance could not be read.",
            );
        }
    }
    if leaving.held.is_some() && !leaving.synced {
        text += say(
            "\n\nLe réseau n'a pas pu être consulté à l'instant : ce compte contient peut-être des fonds qui ne sont pas comptés ici.",
            "\n\nThe network could not be read just now: this account may hold funds that are not counted here.",
        );
    }
    if leaving.waiting {
        text += say(
            "\n\nSon dernier transfert n'est pas encore confirmé : attendez quelques minutes avant de retirer ce compte. S'il n'est jamais confirmé, les fonds reviendront sur ce compte au bout d'une heure environ.",
            "\n\nIts last transfer is not confirmed yet: wait a few minutes before you remove this account. If it is never confirmed, the funds come back to this account after about an hour.",
        );
    }
    let folder = zcash_frost::REMOVED_DIR;
    text += &match (slot, english) {
        (Slot::Current, true) => format!("\n\nNothing is deleted: its files are set aside in the wallet's data folder ({folder}). Putting them back restores the account and its funds."),
        (Slot::Current, false) => format!("\n\nRien n'est effacé : ses fichiers sont mis de côté dans le dossier de données du portefeuille ({folder}). Les remettre en place rend le compte et ses fonds."),
        (Slot::Old, true) => format!("\n\nNothing is deleted: its files, member 3 restored included, are set aside in the wallet's data folder ({folder}). Delete them yourself once the transfer is confirmed."),
        (Slot::Old, false) => format!("\n\nRien n'est effacé : ses fichiers, membre 3 restauré compris, sont mis de côté dans le dossier de données du portefeuille ({folder}). Supprimez-les vous-même une fois le transfert confirmé."),
    };
    // No FROST account is created on Mainnet any more (zcash/pqzcash#49).
    if slot == Slot::Current && net == Net::Test {
        text += say(
            "\n\nVous pourrez ensuite créer un nouveau compte FROST sur ce réseau.",
            "\n\nYou can then create a new FROST account on this network.",
        );
    }
    text
}

/// Whether the recipient typed in the send form can be paid from the FROST
/// account on `network` (core: `zcash_frost::check_recipient`), for the line
/// under the field as it is typed. No I/O, so a plain synchronous command.
#[tauri::command]
pub fn frost_check_recipient(network: String, to: String) -> Result<(), String> {
    zcash_frost::check_recipient(net(&network)?, &to).t_err()
}

// --- Recovery after a lost wallet (frost-zec spec § 7.2) ---------------------------

/// Opens the native "Open" window for member 3's backup (a backup file from
/// the co-signer, or a bare backup string) and keeps its bytes here: they never
/// reach the page. Returns the file's name, or `None` if the user cancelled.
#[tauri::command]
pub async fn frost_recover_pick(app: tauri::AppHandle) -> Result<Option<String>, String> {
    run_blocking(move || {
        let Some(file_path) = app
            .dialog()
            .file()
            .add_filter(
                lang("Sauvegarde du membre 3", "Member 3 backup"),
                &["zkfrost", "txt"],
            )
            .add_filter(lang("Tous les fichiers", "All files"), &["*"])
            .blocking_pick_file()
        else {
            return Ok(None);
        };
        let path = file_path.into_path().t_err()?;
        let size = std::fs::metadata(&path)
            .map(|m| m.len())
            .unwrap_or(u64::MAX);
        if size > zcash_frost::BACKUP_FILE_MAX as u64 {
            return Err(lang(
                "Fichier anormalement gros pour une sauvegarde du membre 3.",
                "File unusually large for a member 3 backup.",
            )
            .to_string());
        }
        let bytes = zeroize::Zeroizing::new(std::fs::read(&path).map_err(|e| e.to_string())?);
        *locked(&app.state::<FrostState>().picked) = Some(bytes);
        Ok(Some(
            path.file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default(),
        ))
    })
    .await
}

/// Starts a recovery on `network`: member 3's backup, picked above, is read
/// and checked under its passphrase before any pairing, then the setup starts
/// as for a new account. Returns pair-init. Refused on Mainnet, before the
/// backup is read: it would create a new FROST account.
#[tauri::command]
pub async fn frost_recover_start(
    network: String,
    passphrase: String,
    app: tauri::AppHandle,
) -> Result<QrDto, String> {
    let net = net(&network)?;
    if net == Net::Main {
        return Err(translate_error(zcash_frost::NO_MAINNET_RECOVERY));
    }
    let passphrase = zeroize::Zeroizing::new(passphrase);
    run_blocking(move || {
        let state = app.state::<FrostState>();
        let dir = data_dir(&app)?;
        if zcash_frost::has_account(&dir, net, Slot::Old) {
            return Err(translate_error(zcash_frost::OLD_EXISTS));
        }
        let input = {
            let picked = locked(&state.picked);
            let bytes = picked.as_ref().ok_or_else(|| {
                lang(
                    "Choisissez d'abord le fichier de sauvegarde du membre 3.",
                    "Choose member 3's backup file first.",
                )
                .to_string()
            })?;
            zcash_frost::recovery_input(bytes, &passphrase).t_err()?
        };
        let (step, shown) = zcash_frost::setup_start(&dir, net).t_err()?;
        *locked(&state.setup) = Some(step);
        *locked(&state.recovery) = Some(input);
        *locked(&state.picked) = None;
        qr(&shown)
    })
    .await
}

/// The sweep of a recovery: every spendable note of the old account to the
/// new one, in several transfers when one signature cannot cover them all.
/// Confirmed in a native window, then the cancellation delay; the signing goes
/// on as for any send (`frost_send_request`, `frost_send_finish`).
#[tauri::command]
pub async fn frost_sweep_prepare(
    network: String,
    app: tauri::AppHandle,
) -> Result<SummaryDto, String> {
    let net = net(&network)?;
    run_blocking(move || {
        let prepared = zcash_frost::sweep_prepare(&data_dir(&app)?, net).t_err()?;
        zcash_frost::check_network_version(&prepared).t_err()?;
        let (amount, fee) = (
            openpgp_wallet_core::zcash::format_zec(prepared.summary.amount),
            openpgp_wallet_core::zcash::format_zec(prepared.summary.fee),
        );
        let recipient = prepared.summary.recipient.clone();
        let unit = unit(net);
        let network_name = match net {
            Net::Main => "Zcash",
            Net::Test => lang("Zcash (réseau de test)", "Zcash (testnet)"),
        };
        let english = crate::UI_LANG_IS_ENGLISH.load(Ordering::Relaxed);
        let remaining = prepared.remaining.map(RemainingDto::from);
        let old = ("l'ancien compte", "the old account");
        let stays = what_stays(remaining.as_ref(), unit, old, english);
        let message = if english {
            format!("Move everything from the old FROST account to the new one ({network_name})\n\nTo the new account: {recipient}\nAmount: {amount} {unit}\nNetwork fee: {fee} {unit}{stays}\n\nThe co-signer will check and approve it too, with member 3 restored on this computer.\nThis is irreversible once signed.\n\nConfirm this transfer?")
        } else {
            format!("Tout transférer de l'ancien compte FROST vers le nouveau ({network_name})\n\nVers le nouveau compte : {recipient}\nMontant : {amount} {unit}\nFrais réseau : {fee} {unit}{stays}\n\nLe co-signataire le vérifiera et l'approuvera aussi, avec le membre 3 restauré sur cet ordinateur.\nC'est irréversible une fois signé.\n\nConfirmer ce transfert ?")
        };
        if !shielded_dialog(
            &app,
            ("Transférer l'ancien compte", "Move the old account"),
            message,
        ) {
            return Err(lang(
                "Transfert annulé (confirmation refusée).",
                "Transfer cancelled (confirmation refused).",
            )
            .to_string());
        }
        send_grace_period(
            &app,
            GraceRecap::new(network_name, format!("{amount} {unit}"), recipient.clone())
                .on("zec_shielded"),
        )?;
        *locked(&app.state::<FrostState>().prepared) = Some(prepared);
        Ok(SummaryDto {
            amount,
            fee,
            recipient,
            remaining,
        })
    })
    .await
}

/// Moves a FROST account out (the one in use, or a recovery's `old` one): every
/// spendable note, less the fee, to `to`, which must be one of this wallet's own
/// shielded addresses (the page passes the current profile's), in several
/// transfers when one signature cannot cover them all. Confirmed in a native window, then the cancellation delay; the
/// signing goes on as for any send (`frost_send_request`, `frost_send_finish`).
/// The one thing a Mainnet account still offers, since no FROST account is
/// created there any more (zcash/pqzcash#49).
#[tauri::command]
pub async fn frost_move_out_prepare(
    network: String,
    old: bool,
    to: String,
    app: tauri::AppHandle,
) -> Result<SummaryDto, String> {
    let net = net(&network)?;
    run_blocking(move || {
        // Only to this wallet: a compromised page cannot pick the destination.
        crate::shielded_profile(&app, to.trim())?;
        let slot = if old { Slot::Old } else { Slot::Current };
        let prepared = zcash_frost::move_out_prepare(&data_dir(&app)?, net, slot, &to).t_err()?;
        zcash_frost::check_network_version(&prepared).t_err()?;
        let (amount, fee) = (
            openpgp_wallet_core::zcash::format_zec(prepared.summary.amount),
            openpgp_wallet_core::zcash::format_zec(prepared.summary.fee),
        );
        let recipient = prepared.summary.recipient.clone();
        let unit = unit(net);
        let network_name = match net {
            Net::Main => "Zcash",
            Net::Test => lang("Zcash (réseau de test)", "Zcash (testnet)"),
        };
        let english = crate::UI_LANG_IS_ENGLISH.load(Ordering::Relaxed);
        let remaining = prepared.remaining.map(RemainingDto::from);
        let (from, left_in) = match slot {
            Slot::Current => (
                ("du compte FROST", "your FROST account"),
                ("le compte FROST", "the FROST account"),
            ),
            Slot::Old => (
                ("de l'ancien compte FROST", "the old FROST account"),
                ("l'ancien compte", "the old account"),
            ),
        };
        let from = lang(from.0, from.1);
        let stays = what_stays(remaining.as_ref(), unit, left_in, english);
        let message = if english {
            format!("Move everything from {from} to your ZEC account ({network_name})\n\nTo your shielded ZEC account: {recipient}\nAmount: {amount} {unit}\nNetwork fee: {fee} {unit}{stays}\n\nYour co-signer will check and approve it too.\nThis is irreversible once signed.\n\nConfirm this transfer?")
        } else {
            format!("Tout transférer {from} vers votre compte ZEC ({network_name})\n\nVers votre compte ZEC protégé : {recipient}\nMontant : {amount} {unit}\nFrais réseau : {fee} {unit}{stays}\n\nVotre co-signataire le vérifiera et l'approuvera aussi.\nC'est irréversible une fois signé.\n\nConfirmer ce transfert ?")
        };
        if !shielded_dialog(
            &app,
            ("Tout transférer", "Move everything"),
            message,
        ) {
            return Err(lang(
                "Transfert annulé (confirmation refusée).",
                "Transfer cancelled (confirmation refused).",
            )
            .to_string());
        }
        send_grace_period(
            &app,
            GraceRecap::new(network_name, format!("{amount} {unit}"), recipient.clone())
                .on("zec_shielded"),
        )?;
        *locked(&app.state::<FrostState>().prepared) = Some(prepared);
        Ok(SummaryDto {
            amount,
            fee,
            recipient,
            remaining,
        })
    })
    .await
}

/// Takes a swept old account out of the wallet (core: `zcash_frost::remove_old`,
/// which sets its files aside and deletes nothing). Asked as in [`frost_remove`].
#[tauri::command]
pub async fn frost_remove_old(network: String, app: tauri::AppHandle) -> Result<bool, String> {
    let net = net(&network)?;
    run_blocking(move || {
        let dir = data_dir(&app)?;
        if !removal_confirmed(&app, &dir, net, Slot::Old) {
            return Ok(false);
        }
        zcash_frost::remove_old(&dir, net).t_err()?;
        Ok(true)
    })
    .await
}

// --- Setup --------------------------------------------------------------------------

#[tauri::command]
pub fn frost_setup_start(
    network: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, FrostState>,
) -> Result<QrDto, String> {
    let (step, shown) = zcash_frost::setup_start(&data_dir(&app)?, net(&network)?).t_err()?;
    *locked(&state.setup) = Some(step);
    qr(&shown)
}

#[derive(Serialize)]
pub struct CodeDto {
    qr: QrDto,
    code: String,
}

/// Takes the co-signer's pair-response: shows pair-confirm, and the code.
#[tauri::command]
pub fn frost_setup_response(
    ur: String,
    state: tauri::State<'_, FrostState>,
) -> Result<CodeDto, String> {
    let step = locked(&state.setup).take().ok_or_else(|| {
        lang("Aucune configuration en cours.", "No setup in progress.").to_string()
    })?;
    let (step, shown, code) = zcash_frost::setup_response(step, &payload(&ur)?).t_err()?;
    *locked(&state.setup) = Some(step);
    Ok(CodeDto {
        qr: qr(&shown)?,
        code,
    })
}

/// Asks the user, in a native window the web page cannot draw or click, whether
/// the co-signer shows the same code. The frontend is untrusted: if a
/// compromised one could confirm the code itself, it could pair the wallet with
/// an attacker's co-signer, who would then hold members 2 and 3, two of three.
#[tauri::command]
pub async fn frost_setup_code_confirmed(app: tauri::AppHandle) -> Result<(), String> {
    run_blocking(move || {
        let state = app.state::<FrostState>();
        // The step leaves the state before the window opens, so the pairing
        // confirmed is the one whose code the window shows.
        let confirmed = zcash_frost::confirm_code(&state.setup, |code| {
            let message = if crate::UI_LANG_IS_ENGLISH.load(Ordering::Relaxed) {
                format!("Pairing code: {code}\n\nDoes your co-signer show exactly this code?\n\nIf it shows another code, choose Cancel: another device may be reading or changing the QR codes.")
            } else {
                format!("Code de jumelage : {code}\n\nVotre co-signataire affiche-t-il exactement ce code ?\n\nS'il affiche un autre code, choisissez Annuler : un autre appareil lit ou modifie peut-être les QR codes.")
            };
            shielded_dialog(&app, ("Comparer le code", "Compare the code"), message)
        })
        .t_err()?;
        if !confirmed {
            return Err(lang(
                "Codes différents : configuration annulée.",
                "The codes differ: setup cancelled.",
            )
            .to_string());
        }
        Ok(())
    })
    .await
}

/// Takes the co-signer's keys: finishes the group and stores member 1 (the
/// device password encrypts its seat), unconfirmed. Shows the last QR code;
/// the co-signer's acknowledgement comes next (`frost_setup_done`).
#[tauri::command]
pub async fn frost_setup_finish(
    ur: String,
    password: String,
    app: tauri::AppHandle,
) -> Result<QrDto, String> {
    let password = zeroize::Zeroizing::new(password);
    run_blocking(move || {
        let state = app.state::<FrostState>();
        let keys = payload(&ur)?;
        // Everything that can fail and be retried comes first: the network
        // (account birthday) and the password. Only then is the setup consumed.
        let net = locked(&state.setup)
            .as_ref()
            .map(SetupStep::net)
            .ok_or_else(|| {
                lang("Aucune configuration en cours.", "No setup in progress.").to_string()
            })?;
        let birthday = zcash_frost::chain_birthday(net).t_err()?;
        // A recovery also scans the old account, from its own birthday.
        let old_birthday = match locked(&state.recovery).as_ref() {
            Some(input) => Some(zcash_frost::recovery_birthday(net, input).t_err()?),
            None => None,
        };
        api::check_device_password(&data_dir(&app)?, &password).t_err()?;
        let step = locked(&state.setup).take().ok_or_else(|| {
            lang("Aucune configuration en cours.", "No setup in progress.").to_string()
        })?;
        // Another setup may have replaced this one meanwhile.
        if step.net() != net {
            return Err(lang(
                "Étape de configuration inattendue.",
                "Unexpected setup step.",
            )
            .to_string());
        }
        let recovery = locked(&state.recovery).take();
        let result = api::frost_setup_finish(
            &data_dir(&app)?,
            &password,
            step,
            &keys,
            &birthday,
            recovery.as_ref().zip(old_birthday.as_ref()),
        );
        let (shown, step) = match result {
            Ok(done) => done,
            Err(e) => {
                // The setup is consumed; the backup is kept for another try.
                *locked(&state.recovery) = recovery;
                return Err(e).t_err();
            }
        };
        *locked(&state.setup) = Some(step);
        qr(&shown)
    })
    .await
}

/// Takes the co-signer's acknowledgement: once it matches, the account is
/// confirmed and its address is returned, the first time the page gets it. A
/// wrong paste leaves the setup waiting for the right one.
#[tauri::command]
pub async fn frost_setup_done(ur: String, app: tauri::AppHandle) -> Result<String, String> {
    run_blocking(move || {
        let state = app.state::<FrostState>();
        let acknowledgement = payload(&ur)?;
        let dir = data_dir(&app)?;
        let mut slot = locked(&state.setup);
        let step = slot.as_ref().ok_or_else(|| {
            lang("Aucune configuration en cours.", "No setup in progress.").to_string()
        })?;
        let account = zcash_frost::setup_done(&dir, step, &acknowledgement).t_err()?;
        *slot = None;
        Ok(account.address)
    })
    .await
}

/// Takes the co-signer's acknowledgement for an account whose setup was left
/// unfinished (the app was closed before it came): the device password unlocks
/// the seat, from which the wallet checks it.
#[tauri::command]
pub async fn frost_setup_done_later(
    network: String,
    ur: String,
    password: String,
    app: tauri::AppHandle,
) -> Result<(), String> {
    let net = net(&network)?;
    let password = zeroize::Zeroizing::new(password);
    run_blocking(move || {
        let acknowledgement = payload(&ur)?;
        let dir = data_dir(&app)?;
        api::check_device_password(&dir, &password).t_err()?;
        api::frost_setup_done_later(&dir, &password, net, &acknowledgement).t_err()?;
        Ok(())
    })
    .await
}

// --- Send ---------------------------------------------------------------------------

#[derive(Serialize)]
pub struct SummaryDto {
    amount: String,
    fee: String,
    recipient: String,
    /// What stays, when an account is emptied and one transfer cannot take
    /// everything.
    remaining: Option<RemainingDto>,
}

/// What a transfer that empties an account leaves for the next one (core:
/// `zcash_frost::Remaining`), said before signing and again once it is sent.
#[derive(Serialize)]
struct RemainingDto {
    /// How many notes one signature covers at most.
    most: usize,
    /// How many stay, and what they hold together.
    notes: usize,
    amount: String,
}

impl From<Remaining> for RemainingDto {
    fn from(remaining: Remaining) -> Self {
        Self {
            most: frost_zec::cosigning::MAX_SPENDS,
            notes: remaining.notes,
            amount: openpgp_wallet_core::zcash::format_zec(remaining.amount),
        }
    }
}

/// The paragraph of the confirmation window about what stays: how many
/// payments, what they hold, and that the same button moves them next. Empty
/// when nothing does. `account` is the one being emptied, in French and in
/// English.
fn what_stays(
    remaining: Option<&RemainingDto>,
    unit: &str,
    account: (&str, &str),
    english: bool,
) -> String {
    let Some(RemainingDto {
        most,
        notes,
        amount,
    }) = remaining
    else {
        return String::new();
    };
    let one = *notes == 1;
    if english {
        let account = account.1;
        let (others, stay, them) = if one {
            ("other", "stays", "it")
        } else {
            ("others", "stay", "them")
        };
        format!("\n\nOne signature covers {most} received payments at most: this transfer takes the {most} largest. {notes} {others} ({amount} {unit}) {stay} in {account}: once this transfer is sent, click the same button again to move {them}.")
    } else {
        let account = account.0;
        let (others, stay, them) = if one {
            ("autre", "reste", "le")
        } else {
            ("autres", "restent", "les")
        };
        format!("\n\nUne signature couvre {most} paiements reçus au plus : ce transfert prend les {most} plus gros. {notes} {others} ({amount} {unit}) {stay} sur {account} : une fois ce transfert envoyé, cliquez de nouveau sur le même bouton pour {them} transférer.")
    }
}

/// Builds the PCZT for a payment, then asks for confirmation in a native
/// window and runs the cancellation delay, before anything is signed. Testnet
/// only: on Mainnet an account can only be moved out (`frost_move_out_prepare`).
#[tauri::command]
pub async fn frost_send_prepare(
    network: String,
    to: String,
    amount: String,
    memo: Option<String>,
    app: tauri::AppHandle,
) -> Result<SummaryDto, String> {
    let net = net(&network)?;
    if net == Net::Main {
        return Err(translate_error(zcash_frost::MAINNET_MOVE_OUT_ONLY));
    }
    run_blocking(move || {
        let amount = api::canonical_zec_amount(&amount).t_err()?;
        let units = u64::try_from(openpgp_wallet_core::tokens::parse_amount(&amount, 8).t_err()?)
            .map_err(|_| lang("montant hors limites", "amount out of range").to_string())?;
        let prepared =
            zcash_frost::send_prepare(&data_dir(&app)?, net, &to, units, memo.as_deref()).t_err()?;
        zcash_frost::check_network_version(&prepared).t_err()?;
        let (amount, fee) = (
            openpgp_wallet_core::zcash::format_zec(prepared.summary.amount),
            openpgp_wallet_core::zcash::format_zec(prepared.summary.fee),
        );
        let recipient = prepared.summary.recipient.clone();
        let network_name = match net {
            Net::Main => "Zcash",
            Net::Test => lang("Zcash (réseau de test)", "Zcash (testnet)"),
        };
        // Escaped as the co-signer shows it: new lines or direction marks in a
        // memo cannot draw fake lines in the window.
        let memo_line = memo
            .as_deref()
            .filter(|m| !m.is_empty())
            .map(|m| {
                format!(
                    "\n{} {}",
                    lang("Mémo :", "Memo:"),
                    frost_zec::check::printable(m)
                )
            })
            .unwrap_or_default();
        let unit = unit(net);
        let message = if crate::UI_LANG_IS_ENGLISH.load(Ordering::Relaxed) {
            format!("Send from your FROST 2-of-3 account ({network_name})\n\nTo: {recipient}\nAmount: {amount} {unit}\nNetwork fee: {fee} {unit}{memo_line}\n\nYour co-signer will check and approve it too.\nThis is irreversible once signed.\n\nConfirm this transfer?")
        } else {
            format!("Envoi depuis votre compte FROST 2-of-3 ({network_name})\n\nVers : {recipient}\nMontant : {amount} {unit}\nFrais réseau : {fee} {unit}{memo_line}\n\nVotre co-signataire le vérifiera et l'approuvera aussi.\nC'est irréversible une fois signé.\n\nConfirmer cet envoi ?")
        };
        if !shielded_dialog(&app, ("Confirmer l'envoi", "Confirm the transfer"), message) {
            return Err(lang("Envoi annulé (confirmation refusée).", "Transfer cancelled (confirmation refused).").to_string());
        }
        send_grace_period(
            &app,
            GraceRecap::new(network_name, format!("{amount} {unit}"), recipient.clone()).on("zec_shielded"),
        )?;
        *locked(&app.state::<FrostState>().prepared) = Some(prepared);
        Ok(SummaryDto { amount, fee, recipient, remaining: None })
    })
    .await
}

#[derive(Serialize)]
pub struct RequestDto {
    qr: QrDto,
    /// The coordinator's own reading of the PCZT, as the co-signer will see it.
    lines: Vec<String>,
}

/// Opens the signing session for the send the user approved: shows the
/// request. One request per approval: the approved send is taken, and put
/// back only if the request could not be made.
#[tauri::command]
pub async fn frost_send_request(
    password: String,
    app: tauri::AppHandle,
) -> Result<RequestDto, String> {
    let password = zeroize::Zeroizing::new(password);
    run_blocking(move || {
        let state = app.state::<FrostState>();
        api::check_device_password(&data_dir(&app)?, &password).t_err()?;
        let prepared = locked(&state.prepared)
            .take()
            .ok_or_else(|| lang("Aucun envoi en cours.", "No transfer in progress.").to_string())?;
        let (pending, shown, report) =
            match api::frost_send_request(&data_dir(&app)?, &password, &prepared) {
                Ok(result) => result,
                Err(e) => {
                    // The user approved this send: keep it for another try,
                    // unless another send was approved meanwhile.
                    locked(&state.prepared).get_or_insert(prepared);
                    return Err(e).t_err();
                }
            };
        *locked(&state.pending) = Some(pending);
        Ok(RequestDto {
            qr: qr(&shown)?,
            lines: report.lines,
        })
    })
    .await
}

/// How a signing session ended, once the co-signer's reply was used: the id of
/// the transaction sent, or what went wrong. The request is over either way.
#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SigningEnd {
    Sent(String),
    Failed(String),
}

/// What the window says when the transfer could not be signed.
fn not_signed(why: &str, english: bool) -> String {
    if english {
        format!("The transfer could not be signed: {why}. Nothing was sent: start it again.")
    } else {
        format!("Le transfert n'a pas pu être signé : {why}. Rien n'a été envoyé : recommencez-le.")
    }
}

/// What the window says when a signed transfer was not sent, or not for sure:
/// its funds have left the balance until it expires.
fn not_sent(why: &str, english: bool) -> String {
    if english {
        format!("The transfer is signed, but sending it failed: {why}. Wait a few minutes before you start again. If it is never confirmed, the funds come back to this account after about an hour.")
    } else {
        format!("Le transfert est signé, mais son envoi n'a pas abouti : {why}. Attendez quelques minutes avant de recommencer. S'il n'est jamais confirmé, les fonds reviendront sur ce compte au bout d'une heure environ.")
    }
}

/// Takes the co-signer's reply: signs this member's part, aggregates, proves
/// and broadcasts. A paste that is not this session's reply is an error and
/// leaves the session waiting; a reply for it ends the session, whatever
/// happens next, since its nonces are then used.
#[tauri::command]
pub async fn frost_send_finish(ur: String, app: tauri::AppHandle) -> Result<SigningEnd, String> {
    run_blocking(move || {
        let state = app.state::<FrostState>();
        let dir = data_dir(&app)?;
        let reply = payload(&ur)?;
        let no_session =
            || lang("Aucune signature en cours.", "No signature in progress.").to_string();
        // Read and taken under one lock: a request opened in between cannot
        // be the session this reply then ends.
        let (pending, reply) = {
            let mut pending = locked(&state.pending);
            let reply = zcash_frost::read_reply(pending.as_ref().ok_or_else(no_session)?, &reply)
                .t_err()?;
            (pending.take().ok_or_else(no_session)?, reply)
        };
        let english = crate::UI_LANG_IS_ENGLISH.load(Ordering::Relaxed);
        let signed = match zcash_frost::send_sign(&dir, pending, &reply).t_err() {
            Ok(signed) => signed,
            Err(why) => return Ok(SigningEnd::Failed(not_signed(&why, english))),
        };
        Ok(match zcash_frost::send_broadcast(signed).t_err() {
            Ok(txid) => SigningEnd::Sent(txid),
            Err(why) => SigningEnd::Failed(not_sent(&why, english)),
        })
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The confirmation window says how many payments stay, what they hold and
    /// how to move them; nothing when one transfer takes them all.
    #[test]
    fn the_confirmation_says_what_stays() {
        let says = |notes, amount, english| {
            let remaining = RemainingDto::from(Remaining { notes, amount });
            let account = ("le compte FROST", "the FROST account");
            what_stays(Some(&remaining), "ZEC", account, english)
        };
        assert_eq!(says(2, 30_000, true), "\n\nOne signature covers 4 received payments at most: this transfer takes the 4 largest. 2 others (0.00030000 ZEC) stay in the FROST account: once this transfer is sent, click the same button again to move them.");
        assert_eq!(says(1, 5_000, true), "\n\nOne signature covers 4 received payments at most: this transfer takes the 4 largest. 1 other (0.00005000 ZEC) stays in the FROST account: once this transfer is sent, click the same button again to move it.");
        assert_eq!(says(2, 30_000, false), "\n\nUne signature couvre 4 paiements reçus au plus : ce transfert prend les 4 plus gros. 2 autres (0.00030000 ZEC) restent sur le compte FROST : une fois ce transfert envoyé, cliquez de nouveau sur le même bouton pour les transférer.");
        assert_eq!(says(1, 5_000, false), "\n\nUne signature couvre 4 paiements reçus au plus : ce transfert prend les 4 plus gros. 1 autre (0.00005000 ZEC) reste sur le compte FROST : une fois ce transfert envoyé, cliquez de nouveau sur le même bouton pour le transférer.");
        assert_eq!(what_stays(None, "ZEC", ("", ""), true), "");
    }

    /// The removal window says what would be left behind: on Mainnet it asks to
    /// move the funds first, unless they would not pay for their own transfer,
    /// and everywhere to wait for a transfer that is not in a block yet.
    #[test]
    fn the_removal_says_what_is_left_behind() {
        let move_first = |text: &str| {
            text.contains("Move them to your ZEC account first")
                || text.contains("Transférez-les d'abord vers votre compte ZEC")
        };
        let wait = |text: &str| {
            text.contains("wait a few minutes") || text.contains("attendez quelques minutes")
        };
        let new_account = |text: &str| {
            text.contains("You can then create") || text.contains("Vous pourrez ensuite créer")
        };
        let not_checked = |text: &str| {
            text.contains("The network could not be read")
                || text.contains("Le réseau n'a pas pu être consulté")
        };
        let current = Leaving {
            net: Net::Main,
            slot: Slot::Current,
            held: Some(0),
            synced: true,
            waiting: false,
        };
        for english in [true, false] {
            let says = |net, held, waiting| {
                removal_text(
                    Leaving {
                        net,
                        held,
                        waiting,
                        ..current
                    },
                    english,
                )
            };

            let funded = says(Net::Main, Some(30_000), false);
            assert!(funded.contains("0.00030000 ZEC"), "{funded}");
            assert!(move_first(&funded) && !wait(&funded), "{funded}");
            assert!(!new_account(&funded), "{funded}");

            // 2,000 zatoshis only cover the fee; one more can be moved.
            assert!(!move_first(&says(Net::Main, Some(2_000), false)));
            assert!(move_first(&says(Net::Main, Some(2_001), false)));

            let sent = says(Net::Main, Some(0), true);
            assert!(wait(&sent) && !move_first(&sent), "{sent}");

            let empty = says(Net::Main, Some(0), false);
            assert!(!wait(&empty) && !move_first(&empty), "{empty}");
            assert!(!not_checked(&empty), "{empty}");
            // Offline, "empty" is only what the last sync read.
            let offline = Leaving {
                synced: false,
                ..current
            };
            assert!(not_checked(&removal_text(offline, english)));
            assert!(empty.contains(zcash_frost::REMOVED_DIR), "{empty}");

            let test = says(Net::Test, Some(30_000), true);
            assert!(test.contains("0.00030000 TAZ"), "{test}");
            assert!(wait(&test) && !move_first(&test), "{test}");
            assert!(new_account(&test), "{test}");

            let unread = says(Net::Main, None, false);
            assert!(!move_first(&unread), "{unread}");
            assert!(unread.contains(if english {
                "could not be read"
            } else {
                "n'a pas pu être lu"
            }));

            // The old account of a recovery: on Mainnet its funds go to the ZEC
            // account like any other's, on testnet to the new account. No other
            // account is offered.
            for net in [Net::Main, Net::Test] {
                let old = Leaving {
                    net,
                    slot: Slot::Old,
                    ..current
                };
                let says = |held, waiting| {
                    removal_text(
                        Leaving {
                            held,
                            waiting,
                            ..old
                        },
                        english,
                    )
                };
                let to_the_new_one = |text: &str| {
                    text.contains("Move them to the new account first")
                        || text.contains("Transférez-les d'abord vers le nouveau compte")
                };
                let funded = says(Some(2_001), false);
                assert_eq!(move_first(&funded), net == Net::Main, "{funded}");
                assert_eq!(to_the_new_one(&funded), net == Net::Test, "{funded}");
                assert!(!wait(&funded) && !new_account(&funded), "{funded}");
                let dust = says(Some(2_000), false);
                assert!(!move_first(&dust) && !to_the_new_one(&dust), "{dust}");
                let sent = says(Some(0), true);
                assert!(wait(&sent) && !move_first(&sent), "{sent}");
                assert!(!to_the_new_one(&sent), "{sent}");
                assert!(!wait(&says(Some(0), false)));
            }
        }
    }

    /// An account that cannot be read is listed with the reason, and does not hide
    /// the others.
    #[test]
    fn an_unreadable_account_does_not_hide_the_others() {
        let dir = std::env::temp_dir().join(format!("frost-cards-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(accounts_in(&dir).is_empty());
        // A damaged file, then an account whose database is gone.
        std::fs::write(dir.join("zcash_frost_main.json"), b"{").unwrap();
        std::fs::write(
            dir.join("zcash_frost_test_old.json"),
            br#"{"network":"test","ufvk":"uviewtest1-x","address":"utest1-x","birthday":1}"#,
        )
        .unwrap();
        let accounts = accounts_in(&dir);
        assert_eq!(accounts.len(), 2);
        for (account, network, old) in [(&accounts[0], "main", false), (&accounts[1], "test", true)]
        {
            assert_eq!((account.network.as_str(), account.old), (network, old));
            assert!(account.error.is_some());
            assert!(account.address.is_empty() && !account.confirmed);
        }
        // Both can be taken out.
        zcash_frost::remove(&dir, Net::Main).unwrap();
        zcash_frost::remove_old(&dir, Net::Test).unwrap();
        assert!(accounts_in(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What the page reads once the reply was used (main.js, `frostSigning`).
    #[test]
    fn the_page_is_told_how_a_signing_ended() {
        let json = |end: SigningEnd| serde_json::to_value(end).unwrap();
        assert_eq!(json(SigningEnd::Sent("ab".into()))["sent"], "ab");
        assert_eq!(json(SigningEnd::Failed("no".into()))["failed"], "no");
    }

    /// What the page reads to say it again (main.js, `frostSayRemaining`): null
    /// when nothing stays.
    #[test]
    fn the_page_is_told_what_stays() {
        let remaining = |remaining: Option<Remaining>| {
            let summary = SummaryDto {
                amount: String::new(),
                fee: String::new(),
                recipient: String::new(),
                remaining: remaining.map(RemainingDto::from),
            };
            serde_json::to_value(summary).unwrap()["remaining"].clone()
        };
        let two = Remaining {
            notes: 2,
            amount: 30_000,
        };
        assert_eq!(
            remaining(Some(two)),
            serde_json::json!({ "most": 4, "notes": 2, "amount": "0.00030000" })
        );
        assert!(remaining(None).is_null());
    }
}
