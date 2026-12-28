//! Files that must survive a crash or a power cut: the vault, the FROST seat, the lists the
//! user fills in (contacts, accounts, profiles), the connections to sites, the Monero state.
//!
//! A file written then renamed over the old one is atomic for the file system, but its
//! content may still be in the system's cache when the new name is recorded. A power
//! cut at that moment can leave the new name on an empty or zero-filled file, with the
//! old file already gone. The content is therefore flushed to the disk first, so that
//! either the old file or the new one is found, whole.

use anyhow::Context;
use std::io::Write;
use std::path::Path;

/// Writes `content` to `path` and waits for the disk to hold it.
pub fn write_synced(path: &Path, content: &[u8]) -> std::io::Result<()> {
    let mut file = std::fs::File::create(path)?;
    file.write_all(content)?;
    file.sync_all()
}

/// Writes `content` to `temporary`, flushes it and reads it back, before it is renamed. On
/// failure (a full disk, most often) the temporary file is removed.
pub fn prepare(temporary: &Path, content: &[u8]) -> std::io::Result<()> {
    let written = write_synced(temporary, content)
        .and_then(|()| std::fs::read(temporary).map(zeroize::Zeroizing::new))
        .and_then(|read| {
            if read.as_slice() == content {
                Ok(())
            } else {
                Err(std::io::Error::other(
                    "the file read back is not the one written",
                ))
            }
        });
    if written.is_err() {
        let _ = std::fs::remove_file(temporary);
    }
    written
}

/// Replaces `path` with `content`: written, flushed and read back under `temporary` (in the
/// same folder), then renamed over `path`. On failure, `path` is untouched and the temporary
/// file is removed.
pub fn replace(path: &Path, temporary: &Path, content: &[u8]) -> std::io::Result<()> {
    prepare(temporary, content)?;
    let renamed = std::fs::rename(temporary, path);
    if renamed.is_err() {
        let _ = std::fs::remove_file(temporary);
    }
    renamed
}

/// Content of `path`, `None` if it does not exist. A backup or an antivirus can hold a file
/// for an instant: a few more tries before giving up.
pub(crate) fn read(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    let mut waits_ms = [50, 100, 200].into_iter();
    loop {
        match std::fs::read(path) {
            Ok(content) => return Ok(Some(content)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => match waits_ms.next() {
                Some(ms) => std::thread::sleep(std::time::Duration::from_millis(ms)),
                None => return Err(e),
            },
        }
    }
}

/// The list kept in the JSON file `path`, to show it: empty if the file is missing, cannot
/// be read, or is damaged.
pub fn json<T: serde::de::DeserializeOwned + Default>(path: &Path) -> T {
    read(path)
        .ok()
        .flatten()
        .and_then(|content| serde_json::from_slice(&content).ok())
        .unwrap_or_default()
}

/// The same list, to change it and write it back. A file that is there but cannot be read is
/// an error: taken for an empty list and written back, it would lose everything it holds. A
/// damaged one is kept under another name (`contacts.json` becomes `contacts.damaged`).
pub fn json_to_change<T: serde::de::DeserializeOwned + Default>(path: &Path) -> anyhow::Result<T> {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let content = read(path).with_context(|| {
        format!("fichier {name} illisible pour l'instant, rien n'a été changé — réessayez")
    })?;
    let Some(content) = content else {
        return Ok(T::default());
    };
    if let Ok(list) = serde_json::from_slice(&content) {
        return Ok(list);
    }
    std::fs::rename(path, path.with_extension("damaged"))
        .with_context(|| format!("fichier {name} abîmé et impossible à mettre de côté"))?;
    Ok(T::default())
}

/// Writes the list back, whole or not at all (see `replace`).
pub fn write_json<T: serde::Serialize + ?Sized>(path: &Path, list: &T) -> anyhow::Result<()> {
    let content = serde_json::to_vec_pretty(list)?;
    Ok(replace(path, &path.with_extension("json.tmp"), &content)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("pgp_wallet_durable_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_file_is_replaced_whole_and_no_temporary_file_is_left() {
        let dir = folder("replace");
        let path = dir.join("seat");
        let temporary = dir.join("seat.tmp");
        replace(&path, &temporary, b"first").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        replace(&path, &temporary, b"second, longer").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second, longer");
        assert!(!temporary.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The temporary file cannot be created (its folder does not exist): the file in
    /// place is left as it was.
    #[test]
    fn a_failed_write_leaves_the_file_in_place() {
        let dir = folder("failed");
        let path = dir.join("seat");
        std::fs::write(&path, b"kept").unwrap();
        let temporary = dir.join("missing").join("seat.tmp");
        assert!(replace(&path, &temporary, b"lost").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"kept");

        // Written, but the name is a folder's: the temporary file does not stay.
        let taken = dir.join("taken");
        std::fs::create_dir(&taken).unwrap();
        let temporary = dir.join("seat.tmp");
        assert!(replace(&taken, &temporary, b"lost").is_err());
        assert!(taken.is_dir() && !temporary.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Missing, whole, damaged, then unreadable (a folder's name, which no system reads as a
    /// file): only the last one refuses a change, and the damaged content is still there.
    #[test]
    fn a_list_is_never_written_over_what_could_not_be_read() {
        let dir = folder("list");
        let path = dir.join("contacts.json");
        assert!(json::<Vec<String>>(&path).is_empty());
        assert!(json_to_change::<Vec<String>>(&path).unwrap().is_empty());

        let list = vec!["Alice".to_string(), "Élodie".to_string()];
        write_json(&path, &list).unwrap();
        assert_eq!(json::<Vec<String>>(&path), list);
        assert_eq!(json_to_change::<Vec<String>>(&path).unwrap(), list);
        assert!(!dir.join("contacts.json.tmp").exists());

        std::fs::write(&path, b"[\"Alice\", \"\xc3").unwrap();
        assert!(json::<Vec<String>>(&path).is_empty());
        assert!(path.exists(), "only looked at");
        assert!(json_to_change::<Vec<String>>(&path).unwrap().is_empty());
        assert!(!path.exists());
        assert_eq!(
            std::fs::read(dir.join("contacts.damaged")).unwrap(),
            b"[\"Alice\", \"\xc3"
        );

        std::fs::create_dir(&path).unwrap();
        assert!(json::<Vec<String>>(&path).is_empty());
        let refused = json_to_change::<Vec<String>>(&path).unwrap_err();
        assert!(
            refused.to_string().contains("contacts.json illisible"),
            "{refused:#}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The real case: another program holds the file. Released within an instant, it is read;
    /// kept longer, the change is refused and the content stays.
    #[cfg(windows)]
    #[test]
    fn a_file_held_by_another_program_is_waited_for_then_left_alone() {
        use std::os::windows::fs::OpenOptionsExt;
        let hold = |path: &Path| {
            std::fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(path)
                .unwrap()
        };
        let dir = folder("held");
        let path = dir.join("contacts.json");
        write_json(&path, &["Alice"]).unwrap();

        let held = hold(&path);
        let release = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            drop(held);
        });
        assert_eq!(json_to_change::<Vec<String>>(&path).unwrap(), ["Alice"]);
        release.join().unwrap();

        let held = hold(&path);
        assert!(json_to_change::<Vec<String>>(&path).is_err());
        drop(held);
        assert_eq!(json::<Vec<String>>(&path), ["Alice"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
