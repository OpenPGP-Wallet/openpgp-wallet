//! WalletConnect v2 (Reown), WALLET side, implemented in Rust: lets a dApp
//! (website) ask this wallet for signatures through an end-to-end encrypted relay.
//! Chosen over the official JavaScript SDK: no npm dependency in the webview where
//! the password is typed, an unchanged CSP, and all the cryptography stays in Rust.
//!
//! Reference: the official SDK's code (the `WalletConnect/walletconnect-monorepo`
//! monorepo, v2.0 branch, and `walletconnect-utils`), read directly rather than
//! assumed. Every primitive is checked against vectors produced by that SDK's own
//! libraries.
//!
//! No function in this module signs anything: it carries the dApps' requests and
//! returns the answers. Signatures go through `api::sign_dapp_request` (password
//! required) and the app's native dialog.

pub mod auth;
pub mod crypto;
pub mod engine;
mod relay;
pub mod uri;

use crate::durable;
use anyhow::{anyhow, Context, Result};
use engine::{Action, Engine, PendingRequest, PersistedState, Session, WcEvent};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex, MutexGuard};

/// Project ID at Reown (dashboard.reown.com), required by the relay for any
/// connection. Public by nature (shipped in the app, as in any dApp): it is not a
/// secret. Project type: "WalletKit".
pub const PROJECT_ID: &str = "b40fbfec04c3137a8f14a25edd9905e6";

const STATE_FILE: &str = "walletconnect.json";

pub type EventSink = Arc<dyn Fn(WcEvent) + Send + Sync>;

pub(crate) struct Inner {
    engine: Mutex<Engine>,
    data_dir: PathBuf,
    events: EventSink,
}

impl Inner {
    fn engine(&self) -> MutexGuard<'_, Engine> {
        self.engine
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn emit(&self, event: WcEvent) {
        (self.events)(event);
    }

    /// Runs the local work in place (saving, events for the interface) and returns the
    /// network actions for the relay thread. The engine is never locked while events
    /// are dispatched.
    fn apply_local(&self, actions: Vec<Action>) -> Vec<Action> {
        let mut network = Vec::new();
        for action in actions {
            match action {
                Action::Persist => {
                    let _ = self.save();
                }
                Action::Emit(event) => self.emit(event),
                other => network.push(other),
            }
        }
        network
    }

    /// Whole or not at all, even after a power cut (see `durable`). The engine stays locked
    /// meanwhile: the relay thread and a command never write the same temporary file at once.
    fn save(&self) -> Result<()> {
        let path = self.data_dir.join(STATE_FILE);
        let engine = self.engine();
        durable::write_json(&path, &engine.state).context("écriture de l'état WalletConnect")
    }
}

/// The saved state. A file that is there but cannot be read for now is an error: started
/// again from nothing and saved, it would lose every connection. A damaged one is not kept
/// aside: it holds connection keys, and nothing the user could get back from it.
fn saved_state(data_dir: &Path) -> Result<PersistedState> {
    let path = data_dir.join(STATE_FILE);
    let state = durable::json_to_change(&path)?;
    let _ = std::fs::remove_file(path.with_extension("damaged"));
    Ok(state)
}

/// Session as displayed (without any key).
#[derive(serde::Serialize, Clone)]
pub struct SessionView {
    pub topic: String,
    pub peer: engine::PeerMetadata,
    pub chains: Vec<String>,
    pub profile_index: u32,
    pub expiry: u64,
}

pub struct WalletConnect {
    inner: Arc<Inner>,
    commands: Mutex<Sender<Action>>,
}

impl WalletConnect {
    /// Loads the saved state and starts the relay thread (which only connects when
    /// there is a channel to listen to).
    pub fn start(data_dir: &Path, events: EventSink) -> Result<Self> {
        let inner = Arc::new(Inner {
            engine: Mutex::new(Engine::new(saved_state(data_dir)?)?),
            data_dir: data_dir.to_path_buf(),
            events,
        });
        inner.save()?;
        let (tx, rx) = mpsc::channel();
        let relay_inner = inner.clone();
        std::thread::Builder::new()
            .name("walletconnect-relay".into())
            .spawn(move || relay::run(relay_inner, rx))
            .context("démarrage du fil WalletConnect impossible")?;
        Ok(Self {
            inner,
            commands: Mutex::new(tx),
        })
    }

    fn dispatch(&self, actions: Vec<Action>) {
        let network = self.inner.apply_local(actions);
        let commands = self.commands.lock().unwrap_or_else(|p| p.into_inner());
        for action in network {
            let _ = commands.send(action);
        }
    }

    pub fn pair(&self, uri: &str) -> Result<()> {
        anyhow::ensure!(
            !PROJECT_ID.is_empty(),
            "WalletConnect n'est pas encore configuré : le Project ID (dashboard.reown.com) n'a pas été renseigné"
        );
        let actions = self.inner.engine().pair(uri)?;
        self.dispatch(actions);
        Ok(())
    }

    pub fn approve(
        &self,
        proposal_id: u64,
        profile_index: u32,
        account: &crate::dapp_requests::Account,
    ) -> Result<()> {
        let actions = self
            .inner
            .engine()
            .approve(proposal_id, profile_index, account)?;
        self.dispatch(actions);
        Ok(())
    }

    pub fn reject(&self, proposal_id: u64) -> Result<()> {
        let actions = self.inner.engine().reject(proposal_id)?;
        self.dispatch(actions);
        Ok(())
    }

    pub fn respond(
        &self,
        request_id: u64,
        result: std::result::Result<serde_json::Value, (i64, String)>,
    ) -> Result<()> {
        let actions = self.inner.engine().respond(request_id, result)?;
        self.dispatch(actions);
        Ok(())
    }

    pub fn disconnect(&self, topic: &str) -> Result<()> {
        let actions = self.inner.engine().disconnect(topic)?;
        self.dispatch(actions);
        Ok(())
    }

    /// Forgets every site (wallet erased or replaced).
    pub fn disconnect_all(&self) {
        let actions = self.inner.engine().disconnect_all();
        self.dispatch(actions);
    }

    /// Writes the connections again: a reset or a restore that stopped on the way may have
    /// erased their file, while the wallet they belong to is still here.
    pub fn save_again(&self) {
        self.dispatch(vec![Action::Persist]);
    }

    pub fn sessions(&self) -> Vec<SessionView> {
        self.inner
            .engine()
            .sessions()
            .iter()
            .map(|s| SessionView {
                topic: s.topic.clone(),
                peer: s.peer.clone(),
                chains: s.chains(),
                profile_index: s.profile_index,
                expiry: s.expiry,
            })
            .collect()
    }

    pub fn session(&self, topic: &str) -> Option<Session> {
        self.inner.engine().session(topic).cloned()
    }

    pub fn pending_request(&self, id: u64) -> Option<PendingRequest> {
        self.inner.engine().pending_request(id).cloned()
    }

    pub fn proposal_peer(&self, id: u64) -> Result<engine::PeerMetadata> {
        self.inner
            .engine()
            .proposal(id)
            .map(|p| p.peer.clone())
            .ok_or_else(|| anyhow!("proposition de connexion introuvable ou expirée"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Held by another program (a folder has its name), the connections are neither forgotten
    /// nor written over; damaged, they are started again and no key is left behind.
    #[test]
    fn saved_connections_are_never_written_over_unread() {
        let dir = std::env::temp_dir().join(format!("pgp_wallet_wc_state_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let start = || WalletConnect::start(&dir, Arc::new(|_| {}));
        let path = dir.join(STATE_FILE);
        std::fs::create_dir(&path).unwrap();
        let error = start().map(|_| ()).unwrap_err().to_string();
        assert!(error.contains("rien n'a été changé"), "{error}");
        std::fs::remove_dir(&path).unwrap();

        let first = start().unwrap().inner.engine().state.client_seed.clone();
        assert_eq!(first.len(), 64);
        assert_eq!(start().unwrap().inner.engine().state.client_seed, first);

        std::fs::write(&path, &std::fs::read(&path).unwrap()[..40]).unwrap();
        assert_ne!(start().unwrap().inner.engine().state.client_seed, first);
        let left: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|file| file.unwrap().file_name())
            .collect();
        assert_eq!(left, [STATE_FILE]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// After a reset the app still runs and still saves: it writes no key of a site again.
    /// After a reset that failed, whose file was already erased, it writes them all.
    #[test]
    fn no_key_is_saved_again_once_every_site_is_forgotten() {
        let dir = std::env::temp_dir().join(format!("pgp_wallet_wc_forget_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // No relay thread, so no network: its commands stay here.
        let (commands, relay) = mpsc::channel();
        let client = WalletConnect {
            inner: Arc::new(Inner {
                engine: Mutex::new(Engine::new(PersistedState::default()).unwrap()),
                data_dir: dir.clone(),
                events: Arc::new(|_| {}),
            }),
            commands: Mutex::new(commands),
        };
        let (channel, key) = ("ab".repeat(32), "cd".repeat(32));
        let saved = || std::fs::read_to_string(dir.join(STATE_FILE)).unwrap();
        client
            .pair(&format!("wc:{channel}@2?relay-protocol=irn&symKey={key}"))
            .unwrap();
        let connected = saved();
        assert!(connected.contains(&key));
        std::fs::remove_file(dir.join(STATE_FILE)).unwrap();
        client.save_again();
        assert_eq!(saved(), connected);
        client.disconnect_all();
        assert!(!saved().contains(&key) && !saved().contains(&channel));
        assert_eq!(relay.try_iter().last(), Some(Action::Unsubscribe(channel)));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
