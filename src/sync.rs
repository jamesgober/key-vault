//! Locking primitives that work with and without `std`.
//!
//! With `std`, [`Mutex`] wraps `std::sync::Mutex` and ignores poisoning
//! (every lock in this crate guards plain data whose invariants hold even
//! if a holder panicked). Without `std` it is a small spin lock: bare-metal
//! targets have no threads to park, and the critical sections here are a
//! few instructions long.
//!
//! [`ArcCell`] is the registry container. With `std` it keeps a locked
//! slot per group of threads, each with its own `Arc` of the value, so
//! readers on different threads write to no shared line; without `std` it
//! is one spin-locked `Arc`.

#[cfg(not(feature = "std"))]
use core::cell::UnsafeCell;
#[cfg(not(feature = "std"))]
use core::ops::{Deref, DerefMut};
#[cfg(not(feature = "std"))]
use core::sync::atomic::{AtomicBool, Ordering};

/// Mutual exclusion lock. See the module docs.
#[cfg(feature = "std")]
pub(crate) struct Mutex<T>(std::sync::Mutex<T>);

#[cfg(feature = "std")]
impl<T> Mutex<T> {
    pub(crate) const fn new(value: T) -> Self {
        Self(std::sync::Mutex::new(value))
    }

    /// Lock, recovering the data from a poisoned lock.
    pub(crate) fn lock(&self) -> std::sync::MutexGuard<'_, T> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Try to lock without blocking. Test helper.
    #[cfg(test)]
    pub(crate) fn is_locked(&self) -> bool {
        matches!(self.0.try_lock(), Err(std::sync::TryLockError::WouldBlock))
    }
}

/// Mutual exclusion lock. See the module docs.
#[cfg(not(feature = "std"))]
pub(crate) struct Mutex<T> {
    locked: AtomicBool,
    value: UnsafeCell<T>,
}

#[cfg(not(feature = "std"))]
// SAFETY: access to `value` is serialized by `locked` (acquire on lock,
// release on unlock), so sharing the lock between threads only ever hands
// out one `&mut T` at a time. `T: Send` is required because the value can
// be reached from whichever thread takes the lock.
unsafe impl<T: Send> Sync for Mutex<T> {}
#[cfg(not(feature = "std"))]
// SAFETY: moving the lock moves the value; that is fine when `T: Send`.
unsafe impl<T: Send> Send for Mutex<T> {}

#[cfg(not(feature = "std"))]
impl<T> Mutex<T> {
    pub(crate) const fn new(value: T) -> Self {
        Self {
            locked: AtomicBool::new(false),
            value: UnsafeCell::new(value),
        }
    }

    /// Spin until the lock is free, then take it.
    pub(crate) fn lock(&self) -> SpinGuard<'_, T> {
        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            while self.locked.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        }
        SpinGuard { lock: self }
    }
}

/// Guard returned by the `no_std` [`Mutex::lock`].
#[cfg(not(feature = "std"))]
pub(crate) struct SpinGuard<'a, T> {
    lock: &'a Mutex<T>,
}

#[cfg(not(feature = "std"))]
impl<T> Deref for SpinGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: the guard exists only while `locked` is held by us.
        unsafe { &*self.lock.value.get() }
    }
}

#[cfg(not(feature = "std"))]
impl<T> DerefMut for SpinGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: the guard exists only while `locked` is held by us, and
        // `&mut self` makes this the only borrow through the guard.
        unsafe { &mut *self.lock.value.get() }
    }
}

#[cfg(not(feature = "std"))]
impl<T> Drop for SpinGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(false, Ordering::Release);
    }
}

/// The primitives the `std` [`ArcCell`] is built on: the standard ones,
/// or loom's when the crate is built with `--cfg loom` to model-check the
/// cell (see `loom_model` below).
#[cfg(all(feature = "std", not(loom)))]
mod cell_sync {
    pub(super) use alloc::sync::Arc;
    pub(super) use std::sync::Mutex;
}

#[cfg(all(feature = "std", loom))]
mod cell_sync {
    pub(super) use loom::sync::{Arc, Mutex};
}

/// Atomically replaceable shared value for `std` builds, the registry
/// container.
///
/// The cell keeps one slot per group of threads. Each slot is a mutex on
/// its own 128-byte line holding its own `Arc` of the current value, and
/// each of those `Arc` allocations is padded to 128 bytes, so a read
/// (lock the thread's slot, clone its `Arc`, unlock) writes only to lines
/// no other reader writes while there are no more reading threads than
/// slots. The read holds its `Arc`, not the lock, so a read can nest
/// inside another and a write can happen inside a read.
///
/// A write takes the writer lock, makes one `Arc` of the new value per
/// slot, and swaps each into its slot under that slot's lock. It never
/// waits for readers. The values it replaced are returned to the caller,
/// which drops them outside the lock; a reader still holding one keeps it
/// alive through its own `Arc`, and the value is freed when the last of
/// those references goes. A read that starts after a write returns sees
/// the new value; one that overlaps it sees the old or the new.
///
/// The cell has no `unsafe` code. It is model-checked with loom
/// (`RUSTFLAGS="--cfg loom" cargo test --release --lib sync::loom_model`).
#[cfg(feature = "std")]
pub(crate) struct ArcCell<T> {
    slots: alloc::boxed::Box<[Slot<T>]>,
    writer: cell_sync::Mutex<()>,
}

/// A value padded to its own 128-byte line, so the reference counts of
/// two slots' `Arc`s never share one.
#[cfg(feature = "std")]
#[repr(align(128))]
pub(crate) struct Padded<T>(T);

/// One slot of an [`ArcCell`], on a cache line of its own.
#[cfg(feature = "std")]
#[repr(align(128))]
struct Slot<T>(cell_sync::Mutex<cell_sync::Arc<Padded<T>>>);

/// A read of an [`ArcCell`]: the value it held when the read started,
/// kept alive until the guard drops.
#[cfg(feature = "std")]
pub(crate) struct Guard<T>(cell_sync::Arc<Padded<T>>);

/// Values an [`ArcCell`] write replaced; dropping it releases them.
#[cfg(feature = "std")]
#[must_use = "drop the replaced values outside any lock"]
pub(crate) struct Retired<T>(#[allow(dead_code)] alloc::vec::Vec<cell_sync::Arc<Padded<T>>>);

/// Slots per cell: the hardware threads rounded up to a power of two,
/// between 4 and 64. Worked out once per process: on Linux
/// `available_parallelism` reads cgroup files (about 20 us).
#[cfg(feature = "std")]
fn slot_count() -> usize {
    static SLOTS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *SLOTS.get_or_init(|| {
        std::thread::available_parallelism()
            .map_or(4, core::num::NonZeroUsize::get)
            .next_power_of_two()
            .clamp(4, 64)
    })
}

/// This thread's slot number, before reduction to a cell's slot count:
/// threads are numbered in the order they first read.
#[cfg(feature = "std")]
fn thread_slot() -> usize {
    static NEXT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
    std::thread_local! {
        static SLOT: usize = NEXT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    }
    SLOT.with(|slot| *slot)
}

#[cfg(feature = "std")]
impl<T> Slot<T> {
    fn lock(&self) -> impl core::ops::DerefMut<Target = cell_sync::Arc<Padded<T>>> + '_ {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[cfg(feature = "std")]
impl<T: Clone> ArcCell<T> {
    pub(crate) fn from_pointee(value: T) -> Self {
        Self::with_slots(value, slot_count())
    }

    /// A cell of `slots` slots (a power of two).
    fn with_slots(value: T, slots: usize) -> Self {
        debug_assert!(slots.is_power_of_two());
        Self {
            slots: (0..slots)
                .map(|_| {
                    Slot(cell_sync::Mutex::new(cell_sync::Arc::new(Padded(
                        value.clone(),
                    ))))
                })
                .collect(),
            writer: cell_sync::Mutex::new(()),
        }
    }

    /// Current value, until the guard drops.
    #[inline]
    pub(crate) fn load(&self) -> Guard<T> {
        self.load_in(thread_slot())
    }

    /// Current value, read through slot `n` (reduced to the slot count).
    #[inline]
    fn load_in(&self, n: usize) -> Guard<T> {
        // The slot count is a power of two.
        Guard(cell_sync::Arc::clone(
            &self.slots[n & (self.slots.len() - 1)].lock(),
        ))
    }

    /// Current value, for a writer about to build the next one.
    pub(crate) fn load_full(&self) -> Guard<T> {
        self.load()
    }

    /// Install `new` in every slot and return the values it replaced.
    pub(crate) fn swap(&self, new: T) -> Retired<T> {
        let _writer = self
            .writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut retired = alloc::vec::Vec::with_capacity(self.slots.len());
        for slot in &self.slots[1..] {
            // Built before the slot is locked: the lock is held for the
            // pointer swap only.
            let value = cell_sync::Arc::new(Padded(new.clone()));
            retired.push(core::mem::replace(&mut *slot.lock(), value));
        }
        let value = cell_sync::Arc::new(Padded(new));
        retired.push(core::mem::replace(&mut *self.slots[0].lock(), value));
        Retired(retired)
    }

    /// Install `new`, dropping the values it replaced.
    #[cfg(test)]
    pub(crate) fn store(&self, new: T) {
        drop(self.swap(new));
    }
}

#[cfg(feature = "std")]
impl<T> core::ops::Deref for Guard<T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        &self.0.0
    }
}

/// Atomically replaceable `Arc<T>` for `no_std` builds. Readers take the
/// lock only long enough to clone the `Arc`.
#[cfg(not(feature = "std"))]
pub(crate) struct ArcCell<T> {
    inner: Mutex<alloc::sync::Arc<T>>,
}

/// A read of a `no_std` [`ArcCell`]: a reference to the value.
#[cfg(not(feature = "std"))]
pub(crate) struct Guard<T>(alloc::sync::Arc<T>);

#[cfg(not(feature = "std"))]
impl<T> core::ops::Deref for Guard<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

#[cfg(not(feature = "std"))]
impl<T> ArcCell<T> {
    pub(crate) fn from_pointee(value: T) -> Self {
        Self {
            inner: Mutex::new(alloc::sync::Arc::new(value)),
        }
    }

    /// Current value.
    pub(crate) fn load(&self) -> Guard<T> {
        Guard(alloc::sync::Arc::clone(&self.inner.lock()))
    }

    pub(crate) fn load_full(&self) -> Guard<T> {
        self.load()
    }

    /// Install `new` and return the previous value.
    pub(crate) fn swap(&self, new: T) -> alloc::sync::Arc<T> {
        core::mem::replace(&mut *self.inner.lock(), alloc::sync::Arc::new(new))
    }
}

#[cfg(all(test, feature = "std", not(loom)))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use alloc::sync::Arc;

    #[test]
    fn slots_and_values_are_on_their_own_lines() {
        let cell = ArcCell::from_pointee(1u32);
        assert!(cell.slots.len().is_power_of_two());
        assert!((4..=64).contains(&cell.slots.len()));
        assert_eq!(core::mem::align_of::<Slot<u32>>(), 128);
        assert_eq!(core::mem::align_of::<Padded<u32>>(), 128);
    }

    /// A write reaches every slot and returns one replaced value per slot;
    /// every thread then reads the new value.
    #[test]
    fn a_swap_reaches_every_slot() {
        let cell = Arc::new(ArcCell::from_pointee(alloc::vec![0u8; 4]));
        let retired = cell.swap(alloc::vec![7u8; 4]);
        assert_eq!(retired.0.len(), cell.slots.len());
        drop(retired);
        let seen = Arc::new(Mutex::new(alloc::vec::Vec::new()));
        let threads: alloc::vec::Vec<_> = (0..cell.slots.len() * 2)
            .map(|_| {
                let (cell, seen) = (Arc::clone(&cell), Arc::clone(&seen));
                std::thread::spawn(move || seen.lock().push(cell.load()[0]))
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert!(seen.lock().iter().all(|&b| b == 7));
    }

    /// A value replaced while a reader holds it stays alive until that
    /// reader lets go; a write made inside a read on the same thread does
    /// not wait.
    #[test]
    fn a_reader_keeps_the_value_it_loaded() {
        let first = Arc::new(1u32);
        let cell = ArcCell::from_pointee(Arc::clone(&first));
        let slots = cell.slots.len();
        let guard = cell.load();
        drop(cell.swap(Arc::new(2)));
        assert_eq!(**guard, 1);
        assert_eq!(Arc::strong_count(&first), 2);
        drop(guard);
        assert_eq!(Arc::strong_count(&first), 1);
        assert_eq!(**cell.load(), 2);
        let outer = cell.load();
        let inner = cell.load();
        drop(cell.swap(Arc::new(3)));
        assert_eq!((**outer, **inner, **cell.load()), (2, 2, 3));
        assert!(slots >= 4);
    }

    /// Readers racing a writer only ever see whole values, each thread's
    /// reads never go back to an older value, and every replaced value is
    /// dropped by the end.
    #[test]
    fn readers_racing_writes_see_values_in_order() {
        let (reads, writes) = if cfg!(miri) {
            (200, 50)
        } else {
            (20_000, 2_000)
        };
        let first = Arc::new(0u64);
        let cell = Arc::new(ArcCell::from_pointee(Arc::clone(&first)));
        let readers: alloc::vec::Vec<_> = (0..4)
            .map(|_| {
                let cell = Arc::clone(&cell);
                std::thread::spawn(move || {
                    let mut last = 0;
                    for _ in 0..reads {
                        let now = **cell.load();
                        assert!(now >= last);
                        last = now;
                    }
                })
            })
            .collect();
        for n in 1..=writes {
            drop(cell.swap(Arc::new(n)));
        }
        for r in readers {
            r.join().unwrap();
        }
        assert_eq!(**cell.load(), writes);
        assert_eq!(Arc::strong_count(&first), 1);
    }
}

/// Loom model of the `std` [`ArcCell`]: every interleaving of the threads
/// below, with loom checking that no access to a value races with its
/// drop.
///
/// The value stands in for a key: eight bytes in a loom-tracked cell,
/// shared by every slot's copy (as the registry's copies share their key
/// entries), wiped (and checked wiped) by its `Drop`, which also counts
/// the drop. Each read checks that the bytes are intact and that the key
/// has not been dropped. After the threads finish, every replaced key must
/// have been dropped exactly once and the current key not at all.
///
/// `RUSTFLAGS="--cfg loom" cargo test --release --lib sync::loom_model`
#[cfg(all(test, feature = "std", loom))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod loom_model {
    use super::*;
    use core::sync::atomic::Ordering::SeqCst;
    use loom::cell::UnsafeCell;
    use loom::sync::Arc;
    use loom::sync::atomic::AtomicUsize;
    use zeroize::Zeroize;

    /// Drop count per key id.
    struct Drops([AtomicUsize; 4]);

    impl Drops {
        fn new() -> Arc<Self> {
            Arc::new(Self(core::array::from_fn(|_| AtomicUsize::new(0))))
        }

        fn of(&self, id: usize) -> usize {
            self.0[id].load(SeqCst)
        }
    }

    /// The key material: `id + 1` in every byte until it is dropped.
    struct Material {
        id: usize,
        bytes: UnsafeCell<[u8; 8]>,
        drops: Arc<Drops>,
    }

    impl Drop for Material {
        fn drop(&mut self) {
            self.bytes.with_mut(|p| {
                // SAFETY: `&mut self`: no other access to the bytes.
                let bytes = unsafe { &mut *p };
                bytes.zeroize();
                assert_eq!(*bytes, [0; 8], "key {} not wiped", self.id);
            });
            let _ = self.drops.0[self.id].fetch_add(1, SeqCst);
        }
    }

    /// What the cell holds: a handle on the key material, cloned per slot
    /// like a registry snapshot's entries.
    #[derive(Clone)]
    struct Key(Arc<Material>);

    impl Key {
        fn new(id: usize, drops: &Arc<Drops>) -> Self {
            Self(Arc::new(Material {
                id,
                bytes: UnsafeCell::new([u8::try_from(id + 1).unwrap(); 8]),
                drops: Arc::clone(drops),
            }))
        }

        /// Read the key: the bytes are intact and the key has not been
        /// dropped. Returns its id.
        fn read(&self) -> usize {
            let m = &self.0;
            // SAFETY: shared read; loom reports it if it races a write.
            let bytes = m.bytes.with(|p| unsafe { *p });
            assert_eq!(bytes, [u8::try_from(m.id + 1).unwrap(); 8]);
            assert_eq!(m.drops.of(m.id), 0, "key {} read after drop", m.id);
            m.id
        }
    }

    /// Two readers on their own slots race a writer replacing the key.
    /// Each sees the old key or the new one, intact; the old key is
    /// dropped once, after both readers have let go, without the writer
    /// waiting for them.
    #[test]
    fn readers_race_a_writer() {
        loom::model(|| {
            let drops = Drops::new();
            let cell = Arc::new(ArcCell::with_slots(Key::new(0, &drops), 2));
            let readers: alloc::vec::Vec<_> = (0..2)
                .map(|n| {
                    let cell = Arc::clone(&cell);
                    loom::thread::spawn(move || {
                        let id = cell.load_in(n).read();
                        assert!(id <= 1);
                    })
                })
                .collect();
            drop(cell.swap(Key::new(1, &drops)));
            for r in readers {
                r.join().unwrap();
            }
            assert_eq!((drops.of(0), drops.of(1)), (1, 0));
            assert_eq!(cell.load_in(0).read(), 1);
            drop(cell);
            assert_eq!(drops.of(1), 1);
        });
    }

    /// Two writers race, with a reader on the side. Afterwards every slot
    /// holds the same key (the last writer's), the first key and the
    /// overwritten one are dropped once each, and the current one is not.
    #[test]
    fn two_writers_race() {
        loom::model(|| {
            let drops = Drops::new();
            let cell = Arc::new(ArcCell::with_slots(Key::new(0, &drops), 2));
            let writers: alloc::vec::Vec<_> = (1..=2)
                .map(|id| {
                    let (cell, drops) = (Arc::clone(&cell), Arc::clone(&drops));
                    loom::thread::spawn(move || drop(cell.swap(Key::new(id, &drops))))
                })
                .collect();
            assert!(cell.load_in(1).read() <= 2);
            for w in writers {
                w.join().unwrap();
            }
            let current = cell.load_in(0).read();
            assert_eq!(cell.load_in(1).read(), current);
            let lost = 3 - current;
            assert_eq!((drops.of(0), drops.of(lost), drops.of(current)), (1, 1, 0));
        });
    }

    /// A reader holds the key across two replacements, one by another
    /// thread and one it makes itself while still holding the key (a
    /// write inside a read, which must not wait). The key it holds stays
    /// intact and undropped until it lets go, and once every thread is
    /// done, every replaced key has been dropped.
    #[test]
    fn a_reader_holds_a_key_across_a_replace() {
        loom::model(|| {
            let drops = Drops::new();
            let cell = Arc::new(ArcCell::with_slots(Key::new(0, &drops), 2));
            let writer = {
                let (cell, drops) = (Arc::clone(&cell), Arc::clone(&drops));
                loom::thread::spawn(move || drop(cell.swap(Key::new(1, &drops))))
            };
            let held = cell.load_in(0);
            let id = held.read();
            drop(cell.swap(Key::new(2, &drops)));
            assert_eq!(held.read(), id);
            drop(held);
            writer.join().unwrap();
            let current = cell.load_in(1).read();
            assert!(current == 1 || current == 2);
            for gone in (0..=2).filter(|&k| k != current) {
                assert_eq!(drops.of(gone), 1);
            }
            assert_eq!(drops.of(current), 0);
        });
    }
}
