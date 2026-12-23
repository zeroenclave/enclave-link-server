//! The container of a vault, `heap-<id>.zeh`.
//!
//! Positioned I/O on one file. Slot versions live in memory only: `epoch (8) || counter (8)`,
//! with a fresh random epoch per start. All calls block; async callers use `spawn_blocking`.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::{Rng, SeedableRng};

use crate::codes::{HREG, SLOT, allowed_size, stage};

pub type Version = [u8; 16];

#[derive(Debug)]
pub enum SlotError {
    OutOfRange,
    Stale(Version),
    NotAllowed,
    NoSpace,
    Internal(io::Error),
}

impl From<io::Error> for SlotError {
    fn from(e: io::Error) -> Self {
        SlotError::Internal(e)
    }
}

/// CSPRNG for random fill: ChaCha20 under a key from the OS, re-keyed every 1 GiB.
pub struct Filler {
    rng: ChaCha20Rng,
    produced: u64,
}

impl Filler {
    pub fn new() -> io::Result<Self> {
        Ok(Filler {
            rng: ChaCha20Rng::from_seed(os_seed()?),
            produced: 0,
        })
    }

    pub fn fill(&mut self, buf: &mut [u8]) -> io::Result<()> {
        if self.produced >= 1 << 30 {
            self.rng = ChaCha20Rng::from_seed(os_seed()?);
            self.produced = 0;
        }
        self.rng.fill_bytes(buf);
        self.produced += buf.len() as u64;
        Ok(())
    }
}

fn os_seed() -> io::Result<[u8; 32]> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(seed)
}

const STRIPES: usize = 64;

pub struct Heap {
    file: File,
    path: PathBuf,
    slots: AtomicU64,
    target: AtomicU64,
    growing: AtomicBool,
    /// Size a device asked for and the disk had no room for; 0 = none. Memory only.
    refused: AtomicU64,
    epoch: [u8; 8],
    counters: Mutex<Vec<u64>>,
    stripes: Vec<Mutex<()>>,
}

/// Bytes a client reads or writes in `slot`.
pub fn region(slot: u64) -> usize {
    if slot < 2 {
        HREG as usize
    } else {
        SLOT as usize
    }
}

impl Heap {
    /// Opens the container file, truncating a partial trailing slot, or creates it with
    /// `initial_slots` of random fill. Returns whether it was created.
    pub fn open_or_create(path: &Path, initial_slots: u64) -> io::Result<(Heap, bool)> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)?;
        let len = file.metadata()?.len();
        let mut slots = len / SLOT;
        let created = slots == 0;
        if len % SLOT != 0 {
            file.set_len(slots * SLOT)?;
            file.sync_all()?;
        }
        if created {
            let mut filler = Filler::new()?;
            let mut buf = vec![0u8; SLOT as usize];
            for i in 0..initial_slots.max(1) {
                filler.fill(&mut buf)?;
                file.write_all_at(&buf, i * SLOT)?;
            }
            file.sync_all()?;
            slots = initial_slots.max(1);
        }
        let mut epoch = [0u8; 8];
        getrandom::fill(&mut epoch).map_err(|e| io::Error::other(e.to_string()))?;
        let heap = Heap {
            file,
            path: path.to_owned(),
            slots: AtomicU64::new(slots),
            target: AtomicU64::new(slots),
            growing: AtomicBool::new(false),
            refused: AtomicU64::new(0),
            epoch,
            counters: Mutex::new(vec![0; slots as usize]),
            stripes: (0..STRIPES).map(|_| Mutex::new(())).collect(),
        };
        Ok((heap, created))
    }

    pub fn slots(&self) -> u64 {
        self.slots.load(Ordering::Acquire)
    }

    pub fn target(&self) -> u64 {
        self.target.load(Ordering::Acquire)
    }

    fn version_of(&self, counter: u64) -> Version {
        let mut v = [0u8; 16];
        v[..8].copy_from_slice(&self.epoch);
        v[8..].copy_from_slice(&counter.to_be_bytes());
        v
    }

    pub fn stat(&self, from: u64, n: u64) -> Result<Vec<Version>, SlotError> {
        let end = from.checked_add(n).ok_or(SlotError::OutOfRange)?;
        if n == 0 || end > self.slots() {
            return Err(SlotError::OutOfRange);
        }
        let c = self.counters.lock().unwrap();
        Ok((from..end)
            .map(|s| self.version_of(c[s as usize]))
            .collect())
    }

    pub fn read(&self, slot: u64) -> Result<(Vec<u8>, Version), SlotError> {
        if slot >= self.slots() {
            return Err(SlotError::OutOfRange);
        }
        let _g = self.stripes[slot as usize % STRIPES].lock().unwrap();
        let mut buf = vec![0u8; region(slot)];
        self.file.read_exact_at(&mut buf, slot * SLOT)?;
        let v = self.version_of(self.counters.lock().unwrap()[slot as usize]);
        Ok((buf, v))
    }

    /// Compare-and-swap write of a whole region.
    pub fn write(&self, slot: u64, data: &[u8], expected: &[u8]) -> Result<Version, SlotError> {
        if slot >= self.slots() || data.len() != region(slot) {
            return Err(SlotError::OutOfRange);
        }
        let written = self.write_checked(
            slot,
            expected,
            |buf| {
                buf.copy_from_slice(data);
                Ok(())
            },
            data.len(),
        )?;
        if slot >= 2 {
            self.refused.store(0, Ordering::Release); // there was room after all, e.g. after deleting
        }
        Ok(written)
    }

    /// Overwrites a pack slot with random fill under the same CAS rule.
    pub fn scrub(&self, slot: u64, expected: &[u8]) -> Result<Version, SlotError> {
        if slot < 2 {
            return Err(SlotError::NotAllowed);
        }
        self.overwrite(slot, expected)
    }

    /// New random bytes, also over the header slots; only if the slot is still the expected one.
    pub fn overwrite(&self, slot: u64, expected: &[u8]) -> Result<Version, SlotError> {
        if slot >= self.slots() {
            return Err(SlotError::OutOfRange);
        }
        let mut filler = Filler::new()?;
        self.write_checked(slot, expected, |buf| filler.fill(buf), SLOT as usize)
    }

    fn write_checked(
        &self,
        slot: u64,
        expected: &[u8],
        produce: impl FnOnce(&mut [u8]) -> io::Result<()>,
        len: usize,
    ) -> Result<Version, SlotError> {
        let _g = self.stripes[slot as usize % STRIPES].lock().unwrap();
        let current = self.version_of(self.counters.lock().unwrap()[slot as usize]);
        if expected != current {
            return Err(SlotError::Stale(current));
        }
        let mut buf = vec![0u8; len];
        produce(&mut buf)?;
        match self
            .file
            .write_all_at(&buf, slot * SLOT)
            .and_then(|_| self.file.sync_data())
        {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(28) => return Err(SlotError::NoSpace),
            Err(e) => return Err(e.into()),
        }
        let mut c = self.counters.lock().unwrap();
        c[slot as usize] += 1;
        Ok(self.version_of(c[slot as usize]))
    }

    /// Starts growth to `target` slots in the background.
    pub fn grow(self: &Arc<Self>, target: u64, reserved: u64) -> Result<u64, SlotError> {
        let current_target = self.target();
        if target == current_target {
            return Ok(target);
        }
        if target < current_target || !allowed_size(target, reserved) {
            return Err(SlotError::NotAllowed);
        }
        if !self.fits(target)? {
            self.refused.store(target, Ordering::Release);
            return Err(SlotError::NoSpace);
        }
        self.refused.store(0, Ordering::Release);
        self.target.store(target, Ordering::Release);
        if !self.growing.swap(true, Ordering::AcqRel) {
            let heap = Arc::clone(self);
            std::thread::spawn(move || {
                if let Err(e) = heap.run_growth() {
                    eprintln!("error: container growth stopped: {e}");
                    heap.target.store(heap.slots(), Ordering::Release);
                }
                heap.growing.store(false, Ordering::Release);
            });
        }
        Ok(target)
    }

    /// Whether the disk has room to grow to `target` and keeps 1 GiB free.
    fn fits(&self, target: u64) -> io::Result<bool> {
        let need = target.saturating_sub(self.slots()) * SLOT + (1 << 30);
        let dir = self.path.parent().unwrap_or(Path::new("."));
        Ok(fs4::available_space(dir)? >= need)
    }

    /// A device needed more room than the disk has and has not been able to store data since.
    pub fn is_full(&self) -> bool {
        let wanted = self.refused.load(Ordering::Acquire);
        wanted > self.slots() && !self.fits(wanted).unwrap_or(true)
    }

    /// The next growth stage, if the disk has no room for it.
    pub fn blocked_stage(&self) -> Option<u64> {
        let next = (0..64).map(stage).find(|&s| s > self.target())?;
        (!self.fits(next).unwrap_or(true)).then_some(next)
    }

    fn run_growth(&self) -> io::Result<()> {
        let mut filler = Filler::new()?;
        let mut buf = vec![0u8; SLOT as usize];
        let mut since_sync = 0;
        while self.slots() < self.target() {
            let s = self.slots();
            filler.fill(&mut buf)?;
            self.file.write_all_at(&buf, s * SLOT)?;
            since_sync += 1;
            if since_sync == 8 {
                self.file.sync_data()?;
                since_sync = 0;
            }
            self.counters.lock().unwrap().push(0);
            self.slots.store(s + 1, Ordering::Release);
        }
        self.file.sync_data()
    }

    /// Waits until a running growth has finished (tests, shutdown).
    pub fn wait_growth(&self) {
        while self.growing.load(Ordering::Acquire) {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// Waits at most `max` for a running growth (shutdown).
    pub fn wait_growth_for(&self, max: std::time::Duration) {
        let end = std::time::Instant::now() + max;
        while self.growing.load(Ordering::Acquire) && std::time::Instant::now() < end {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    pub fn sync(&self) -> io::Result<()> {
        self.file.sync_all()
    }
}
