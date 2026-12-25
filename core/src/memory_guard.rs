use std::collections::BTreeMap;
use std::sync::Mutex;
use zeroize::Zeroize;

/// Explicitly wipes a sensitive buffer in memory (overwrites it with zeros in a way
/// the compiler cannot optimize away).
pub fn wipe(buf: &mut [u8]) {
    buf.zeroize();
}

/// Pages locked by the guards alive, and by how many. The system does not count: a single
/// unlock releases a page, even if another secret on it still needs the lock. Two secrets
/// of 32 or 64 bytes can be neighbors on the heap (seen on 2026-12-23).
static HELD: Mutex<BTreeMap<usize, usize>> = Mutex::new(BTreeMap::new());

/// Keeps the pages of a buffer in RAM (see [`lock`]).
pub struct LockGuard {
    pages: Vec<usize>,
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        for page in &self.pages {
            release(*page);
        }
    }
}

fn hold(page: usize) -> region::Result<()> {
    let mut held = HELD.lock().unwrap_or_else(|p| p.into_inner());
    let size = region::page::size();
    // Asked every time: locking a locked page changes nothing, and the count alone does
    // not prove that the page is still the one that was locked. Unlocked by `release`, not
    // by region's own guard.
    std::mem::forget(region::lock((page * size) as *const u8, size)?);
    *held.entry(page).or_insert(0) += 1;
    Ok(())
}

fn release(page: usize) {
    let mut held = HELD.lock().unwrap_or_else(|p| p.into_inner());
    let Some(guards) = held.get_mut(&page) else {
        return;
    };
    *guards -= 1;
    if *guards == 0 {
        held.remove(&page);
        let size = region::page::size();
        // Nothing to do on failure: the page is no longer locked, or no longer exists.
        let _ = region::unlock((page * size) as *const u8, size);
    }
}

/// Locks the memory pages of a sensitive buffer against swapping to disk (`mlock`
/// on Unix, `VirtualLock` on Windows, through the `region` crate). Returns a guard
/// that unlocks automatically when dropped: keep it alive (do not `drop` it or let
/// it go out of scope) as long as the buffer holds a secret, then call [`wipe`]
/// before or while the buffer is freed.
///
/// WARNING: the locked buffer must not be reallocated (`resize`, `push` beyond its
/// capacity, `clone`...) while the guard is active: the locked address would become
/// stale and the new buffer would no longer be protected. Use it on a buffer that
/// already has its final size.
///
/// Best effort: if locking fails (system limit, permissions, which can happen in a
/// container or with a low `ulimit -l`), a warning is printed and the caller
/// carries on. `zeroize` remains the main wiping guarantee; `lock` is only an extra
/// defensive layer.
#[must_use = "le verrouillage se termine dès que le guard est abandonné"]
pub fn lock(buf: &[u8]) -> Option<LockGuard> {
    if buf.is_empty() {
        return None;
    }
    let size = region::page::size();
    let start = buf.as_ptr() as usize;
    let mut guard = LockGuard { pages: Vec::new() };
    for page in start / size..=(start + buf.len() - 1) / size {
        if let Err(e) = hold(page) {
            eprintln!("avertissement : verrouillage mémoire (mlock) impossible : {e}");
            return None;
        }
        guard.pages.push(page);
    }
    Some(guard)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guards(page: usize) -> Option<usize> {
        HELD.lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&page)
            .copied()
    }

    /// Two secrets on the same page: the page stays locked until the second guard goes,
    /// in either order, and can be locked again afterwards.
    #[test]
    fn a_page_stays_locked_until_its_last_guard() {
        let size = region::page::size();
        // Pages of its own: no other test's secret can be on them.
        let memory = vec![0u8; 4 * size];
        let first = (memory.as_ptr() as usize).div_ceil(size);
        let offset = first * size - memory.as_ptr() as usize;
        let page = &memory[offset..offset + size];
        for seed_first in [true, false] {
            let seed = lock(&page[..64]).unwrap();
            let copy = lock(&page[64..128]).unwrap();
            assert_eq!(guards(first), Some(2));
            let (dropped, kept) = if seed_first {
                (seed, copy)
            } else {
                (copy, seed)
            };
            drop(dropped);
            assert_eq!(guards(first), Some(1));
            // Windows refuses to unlock a page that is not locked: this one still is.
            #[cfg(windows)]
            region::unlock(page.as_ptr(), 1).unwrap();
            drop(kept);
            assert_eq!(guards(first), None);
        }
        // A buffer across two pages locks both.
        let across = lock(&memory[offset + size - 8..offset + size + 8]).unwrap();
        assert_eq!((guards(first), guards(first + 1)), (Some(1), Some(1)));
        drop(across);
        assert_eq!((guards(first), guards(first + 1)), (None, None));
        assert!(lock(&[]).is_none());
    }
}
