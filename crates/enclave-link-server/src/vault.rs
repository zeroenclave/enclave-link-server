//! One vault of the server: its own container file, devices, reservation, entry block. Vaults
//! share nothing but the process, the ports and the disk.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use crate::codes::reserved_slots;
use crate::heap::{Heap, SlotError, Version};
use crate::store::{Head, Store, VaultRow};

pub const MAX_VAULTS: usize = 32;
const MAX_NAME: usize = 40;
/// Signed purge order; devices check it, the server cannot.
pub const ORDER_LEN: usize = 54;
/// `vault.zev` and the sealed link key.
pub const ENTRY_LEN: usize = 1371;

pub struct Vault {
    pub id: u32,
    pub name: Mutex<Option<String>>,
    pub reservation_bytes: AtomicU64,
    /// Entry block and access key; locked while a header slot is written.
    head: Mutex<Head>,
    heap: RwLock<Arc<Heap>>,
    /// Last request of a session that had proven the access key, in memory only.
    proven_at: Mutex<Option<Instant>>,
    /// The entry block was removed on purpose (Link off everywhere): anyone may claim again.
    released: std::sync::atomic::AtomicBool,
}

/// While a device that proved the access key was active this recently, nobody else may `claim`.
pub const CLAIM_QUIET: Duration = Duration::from_secs(600);

pub fn heap_path(dir: &Path, id: u32) -> PathBuf {
    dir.join(format!("heap-{id}.zeh"))
}

/// A name for the admin page: trimmed, at most 40 characters; empty means none.
pub fn clean_name(name: &str) -> Option<Option<String>> {
    let n = name.trim();
    if n.chars().count() > MAX_NAME || n.chars().any(char::is_control) {
        return None;
    }
    Some((!n.is_empty()).then(|| n.to_owned()))
}

/// Optional parts of a header write.
#[derive(Default)]
pub struct HeaderExtra {
    pub entry: Option<Vec<u8>>,
    pub access: Option<[u8; 32]>,
}

pub enum WriteError {
    /// The session's access key is no longer the vault's.
    Locked,
    Slot(SlotError),
}

impl From<SlotError> for WriteError {
    fn from(e: SlotError) -> Self {
        WriteError::Slot(e)
    }
}

impl Vault {
    /// Opens the container of a known vault. A missing file is created again, empty.
    pub fn open(dir: &Path, row: VaultRow, initial_slots: u64) -> io::Result<(Vault, bool)> {
        let slots = initial_slots.max(reserved_slots(row.reservation_bytes));
        let (heap, created) = Heap::open_or_create(&heap_path(dir, row.id), slots)?;
        let vault = Vault {
            id: row.id,
            name: Mutex::new(row.name),
            reservation_bytes: AtomicU64::new(row.reservation_bytes),
            head: Mutex::new(if created { Head::default() } else { row.head }),
            heap: RwLock::new(Arc::new(heap)),
            proven_at: Mutex::new(None),
            released: std::sync::atomic::AtomicBool::new(false),
        };
        Ok((vault, created))
    }

    /// The current container (swapped when it is created again).
    pub fn heap(&self) -> Arc<Heap> {
        Arc::clone(&self.heap.read().unwrap())
    }

    pub fn reserved_slots(&self) -> u64 {
        reserved_slots(self.reservation_bytes.load(Ordering::Acquire))
    }

    pub fn entry(&self) -> Option<Vec<u8>> {
        self.head.lock().unwrap().entry.clone()
    }

    /// The key that sessions have to prove.
    pub fn access(&self) -> Option<[u8; 32]> {
        self.head.lock().unwrap().access
    }

    /// A session that proved the access key made a request.
    pub fn touch(&self) {
        *self.proven_at.lock().unwrap() = Some(Instant::now());
    }

    /// Takes over a vault without an entry block; false if there is one, or if a device that
    /// proved the current access key was active in the last `CLAIM_QUIET` (it is still setting
    /// the vault up: its first upload must not be taken away).
    pub fn claim(&self, access: [u8; 32], store: &Store) -> io::Result<bool> {
        let mut head = self.head.lock().unwrap();
        if head.entry.is_some() {
            return Ok(false);
        }
        let busy = !self.released.load(Ordering::Acquire)
            && self
                .proven_at
                .lock()
                .unwrap()
                .is_some_and(|t| t.elapsed() < CLAIM_QUIET);
        if head.access.is_some_and(|a| a != access) && busy {
            return Ok(false);
        }
        let new = Head {
            entry: None,
            access: Some(access),
        };
        store.set_head(self.id, &new)?;
        *head = new;
        self.released.store(false, Ordering::Release);
        *self.proven_at.lock().unwrap() = Some(Instant::now());
        Ok(true)
    }

    /// Writes header slot 0 or 1 and, with it, the entry block (empty = remove) and the access key.
    /// `proven` is the access key of the session: checked again under the lock, so that nothing is
    /// written after the key has changed.
    pub fn write_header(
        &self,
        slot: u64,
        data: &[u8],
        expected: &[u8],
        with: HeaderExtra,
        proven: [u8; 32],
        store: &Store,
    ) -> Result<Version, WriteError> {
        let heap = self.heap.read().unwrap(); // `recreate_heap` waits
        let mut head = self.head.lock().unwrap();
        if head.access != Some(proven) {
            return Err(WriteError::Locked);
        }
        let version = heap.write(slot, data, expected)?;
        if with.entry.is_some() || with.access.is_some() {
            let mut new = head.clone();
            if let Some(entry) = with.entry {
                // Link off everywhere: the vault is given up, anyone paired may start over.
                self.released.store(entry.is_empty(), Ordering::Release);
                new.entry = Some(entry).filter(|e| !e.is_empty());
            }
            new.access = with.access.or(new.access);
            store.set_head(self.id, &new).map_err(SlotError::from)?;
            *head = new;
        }
        Ok(version)
    }

    /// Gives the vault up on the order of a device: from here on nothing in the container can be
    /// found or opened any more, and every device of now gets the order.
    ///
    /// Returns the versions of all slots at that moment, for `overwrite`.
    pub fn purge(
        &self,
        proven: [u8; 32],
        order: &[u8],
        store: &Store,
    ) -> Result<Vec<Version>, WriteError> {
        let mut head = self.head.lock().unwrap();
        if head.access != Some(proven) {
            return Err(WriteError::Locked);
        }
        let heap = self.heap();
        let versions = heap.stat(0, heap.slots())?;
        store.purge(self.id, order).map_err(SlotError::from)?;
        *head = Head::default();
        Ok(versions)
    }

    /// What a purge may have left because the server was stopped; `None` if there is a vault.
    pub fn leftover(&self) -> Option<Vec<Version>> {
        let head = self.head.lock().unwrap();
        let heap = self.heap();
        let versions = heap.stat(0, heap.slots()).ok()?;
        head.access.is_none().then_some(versions)
    }

    /// Random bytes over the slots that nobody has written since `versions`. A vault that has
    /// moved in meanwhile keeps its slots; where it was just about to write, it takes another.
    pub fn overwrite(&self, versions: &[Version]) -> Result<(), SlotError> {
        let heap = self.heap();
        for (slot, version) in versions.iter().enumerate() {
            match heap.overwrite(slot as u64, version) {
                Ok(_) | Err(SlotError::Stale(_)) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Replaces the container by a new random one. Blocks for as long as filling it takes.
    pub fn recreate_heap(&self, dir: &Path, initial_slots: u64, store: &Store) -> io::Result<()> {
        self.heap()
            .wait_growth_for(std::time::Duration::from_secs(60));
        let slots = initial_slots.max(self.reserved_slots());
        let mut current = None;
        let fresh = new_heap(dir, self.id, slots, || {
            let lock = self.heap.write().unwrap();
            store.set_head(self.id, &Head::default())?;
            *self.head.lock().unwrap() = Head::default();
            current = Some(lock);
            Ok(())
        })?;
        *current.expect("set before the file is moved") = Arc::new(fresh);
        Ok(())
    }
}

/// Fills a new container next to the final name and moves it there when it is complete, right
/// after `commit`. If the server dies in between, the next start finds a consistent state.
pub fn new_heap(
    dir: &Path,
    id: u32,
    slots: u64,
    commit: impl FnOnce() -> io::Result<()>,
) -> io::Result<Heap> {
    let path = heap_path(dir, id);
    let tmp = path.with_extension("zeh.new");
    let _ = std::fs::remove_file(&tmp);
    let made = Heap::open_or_create(&tmp, slots).and_then(|(heap, _)| {
        commit()?;
        std::fs::rename(&tmp, &path)?;
        Ok(heap)
    });
    if made.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    made
}
