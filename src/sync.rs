//! Locking primitives that work with and without `std`.
//!
//! With `std`, [`Mutex`] wraps `std::sync::Mutex` and ignores poisoning
//! (every lock in this crate guards plain data whose invariants hold even
//! if a holder panicked). Without `std` it is a small spin lock: bare-metal
//! targets have no threads to park, and the critical sections here are a
//! few instructions long.
//!
//! [`ArcCell`] is the registry container. With `std` it keeps a slot per
//! group of threads, and a read is two atomic operations on its own
//! thread's slot with no lock and no reference count; without `std` it is
//! one spin-locked `Arc`.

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

/// Atomically replaceable `Arc<T>` for `std` builds, the registry
/// container.
///
/// The cell keeps one slot per group of threads, each on its own 128-byte
/// line, holding a pointer to the current value (one strong reference)
/// and a count of the readers using the slot. A read adds itself to its
/// thread's slot count, loads the slot's pointer, and on release takes
/// itself off the count: two atomic operations on a line no other reader
/// writes while there are no more reading threads than slots, and no
/// reference count. A write points every slot at the new value under one
/// writer lock and never waits for readers: a replaced value still in use
/// waits on its slot, and the last reader to leave that slot drops it.
///
/// A read that starts after a write returns sees the new value; one that
/// overlaps it sees the old or the new. Every operation on a slot's
/// count, pointer and retired flag is `SeqCst`, which the argument in
/// [`ArcCell::swap`] relies on.
#[cfg(feature = "std")]
pub(crate) struct ArcCell<T> {
    slots: alloc::boxed::Box<[Slot<T>]>,
    writer: std::sync::Mutex<()>,
}

/// One slot of an [`ArcCell`], on a cache line of its own.
#[cfg(feature = "std")]
#[repr(align(128))]
struct Slot<T> {
    /// Readers holding a [`Guard`] on this slot.
    readers: core::sync::atomic::AtomicUsize,
    /// `Arc::into_raw` of the current value; the slot owns that reference.
    current: core::sync::atomic::AtomicPtr<T>,
    /// `retired` is not empty.
    has_retired: core::sync::atomic::AtomicBool,
    /// Values this slot pointed at before a write, kept until no reader
    /// that could have loaded them is left.
    retired: std::sync::Mutex<alloc::vec::Vec<alloc::sync::Arc<T>>>,
    /// The slot owns an `Arc<T>`: `Send` and `Sync` follow `Arc<T>`'s.
    _owns: core::marker::PhantomData<alloc::sync::Arc<T>>,
}

/// A read of an [`ArcCell`]: the value it pointed at when the read
/// started, kept alive until the guard drops.
#[cfg(feature = "std")]
pub(crate) struct Guard<'a, T> {
    slot: &'a Slot<T>,
    value: *const T,
}

/// Values an [`ArcCell`] write replaced that no reader was using;
/// dropping it releases them.
#[cfg(feature = "std")]
#[must_use = "drop the replaced values outside any lock"]
pub(crate) struct Retired<T>(#[allow(dead_code)] alloc::vec::Vec<alloc::sync::Arc<T>>);

/// Slots per cell: the hardware threads rounded up to a power of two,
/// between 4 and 64.
#[cfg(feature = "std")]
fn slot_count() -> usize {
    std::thread::available_parallelism()
        .map_or(4, core::num::NonZeroUsize::get)
        .next_power_of_two()
        .clamp(4, 64)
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
    fn new(value: &alloc::sync::Arc<T>) -> Self {
        Self {
            readers: core::sync::atomic::AtomicUsize::new(0),
            current: core::sync::atomic::AtomicPtr::new(
                alloc::sync::Arc::into_raw(alloc::sync::Arc::clone(value)).cast_mut(),
            ),
            has_retired: core::sync::atomic::AtomicBool::new(false),
            retired: std::sync::Mutex::new(alloc::vec::Vec::new()),
            _owns: core::marker::PhantomData,
        }
    }

    fn retired(&self) -> std::sync::MutexGuard<'_, alloc::vec::Vec<alloc::sync::Arc<T>>> {
        self.retired
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Point the slot at `value`; the value replaced goes to `freed` if
    /// no reader is on the slot, otherwise to the slot's retired list.
    fn replace(
        &self,
        value: alloc::sync::Arc<T>,
        freed: &mut alloc::vec::Vec<alloc::sync::Arc<T>>,
    ) {
        use core::sync::atomic::Ordering::SeqCst;
        let raw = alloc::sync::Arc::into_raw(value).cast_mut();
        let old = self.current.swap(raw, SeqCst);
        // SAFETY: `old` came from `Arc::into_raw` and its reference was
        // owned by the slot, which no longer points at it; ownership of
        // that reference moves here exactly once.
        let old = unsafe { alloc::sync::Arc::from_raw(old) };
        {
            let mut retired = self.retired();
            retired.push(old);
            self.has_retired.store(true, SeqCst);
        }
        if self.readers.load(SeqCst) == 0 {
            freed.append(&mut self.collect());
        }
    }

    /// Take the retired values if no reader is on the slot.
    #[cold]
    fn collect(&self) -> alloc::vec::Vec<alloc::sync::Arc<T>> {
        use core::sync::atomic::Ordering::SeqCst;
        let mut retired = self.retired();
        if self.readers.load(SeqCst) != 0 {
            // A reader still here collects when it leaves (`has_retired`
            // stays set).
            return alloc::vec::Vec::new();
        }
        self.has_retired.store(false, SeqCst);
        core::mem::take(&mut *retired)
    }
}

#[cfg(feature = "std")]
impl<T> Drop for Slot<T> {
    fn drop(&mut self) {
        let raw = *self.current.get_mut();
        // SAFETY: `current` always holds a pointer from `Arc::into_raw`
        // whose reference the slot owns; `&mut self` means no guard is
        // left to use it, and the slot is dropped once.
        drop(unsafe { alloc::sync::Arc::from_raw(raw) });
    }
}

#[cfg(feature = "std")]
impl<T> ArcCell<T> {
    pub(crate) fn from_pointee(value: T) -> Self {
        let value = alloc::sync::Arc::new(value);
        Self {
            slots: (0..slot_count()).map(|_| Slot::new(&value)).collect(),
            writer: std::sync::Mutex::new(()),
        }
    }

    /// Current value, until the guard drops.
    #[inline]
    pub(crate) fn load(&self) -> Guard<'_, T> {
        use core::sync::atomic::Ordering::SeqCst;
        // The slot count is a power of two.
        let slot = &self.slots[thread_slot() & (self.slots.len() - 1)];
        let _ = slot.readers.fetch_add(1, SeqCst);
        Guard {
            slot,
            value: slot.current.load(SeqCst),
        }
    }

    /// Current value as an `Arc` of its own.
    pub(crate) fn load_full(&self) -> alloc::sync::Arc<T> {
        let guard = self.load();
        // SAFETY: `guard.value` came from `Arc::into_raw` and the slot's
        // reference keeps it alive while the guard is held (see `swap`),
        // so taking one more reference and owning it is sound.
        unsafe {
            alloc::sync::Arc::increment_strong_count(guard.value);
            alloc::sync::Arc::from_raw(guard.value)
        }
    }

    /// Install `new` and return the replaced values no reader was using;
    /// the others are dropped by the last reader to leave their slot.
    ///
    /// Why a replaced value is never dropped while a reader uses it: a
    /// reader adds itself to the count before it loads the pointer, and a
    /// write swaps the pointer and marks the value retired before it
    /// reads the count, all `SeqCst`. A reader that loaded the old pointer
    /// did so before the swap, so its increment comes before the write's
    /// read of the count, which is then not zero until that reader's
    /// decrement; and that decrement, coming after the write set
    /// `has_retired`, sees it set and collects. A value is taken from
    /// `retired` only when the count reads zero under the retired lock.
    pub(crate) fn swap(&self, new: alloc::sync::Arc<T>) -> Retired<T> {
        let _writer = self
            .writer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut freed = alloc::vec::Vec::new();
        for slot in &self.slots[1..] {
            slot.replace(alloc::sync::Arc::clone(&new), &mut freed);
        }
        self.slots[0].replace(new, &mut freed);
        Retired(freed)
    }

    /// Install `new`, dropping the values it replaced.
    #[cfg(test)]
    pub(crate) fn store(&self, new: alloc::sync::Arc<T>) {
        drop(self.swap(new));
    }
}

#[cfg(feature = "std")]
impl<T> core::ops::Deref for Guard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        // SAFETY: `value` is the slot's pointer when this read started;
        // the reader count keeps it from being dropped until the guard is
        // (see `ArcCell::swap`).
        unsafe { &*self.value }
    }
}

#[cfg(feature = "std")]
impl<T> Drop for Guard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        use core::sync::atomic::Ordering::SeqCst;
        if self.slot.readers.fetch_sub(1, SeqCst) == 1 && self.slot.has_retired.load(SeqCst) {
            drop(self.slot.collect());
        }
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
pub(crate) struct Guard<'a, T>(
    alloc::sync::Arc<T>,
    core::marker::PhantomData<&'a ArcCell<T>>,
);

#[cfg(not(feature = "std"))]
impl<T> core::ops::Deref for Guard<'_, T> {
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
    pub(crate) fn load(&self) -> Guard<'_, T> {
        Guard(self.load_full(), core::marker::PhantomData)
    }

    pub(crate) fn load_full(&self) -> alloc::sync::Arc<T> {
        alloc::sync::Arc::clone(&self.inner.lock())
    }

    /// Install `new` and return the previous value.
    pub(crate) fn swap(&self, new: alloc::sync::Arc<T>) -> alloc::sync::Arc<T> {
        core::mem::replace(&mut *self.inner.lock(), new)
    }
}

#[cfg(all(test, feature = "std"))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use alloc::sync::Arc;

    #[test]
    fn slots_are_a_power_of_two_on_their_own_lines() {
        let cell = ArcCell::from_pointee(1u32);
        assert!(cell.slots.len().is_power_of_two());
        assert!((4..=64).contains(&cell.slots.len()));
        assert_eq!(core::mem::align_of::<Slot<u32>>(), 128);
    }

    /// With no reader, a write hands back the old value at once, and every
    /// thread then reads the new one.
    #[test]
    fn a_swap_reaches_every_slot() {
        let cell = Arc::new(ArcCell::from_pointee(alloc::vec![0u8; 4]));
        let old = cell.load_full();
        let retired = cell.swap(Arc::new(alloc::vec![7u8; 4]));
        assert_eq!(retired.0.len(), cell.slots.len());
        drop(retired);
        // Only `old` still holds the first value.
        assert_eq!(Arc::strong_count(&old), 1);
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
    /// reader lets go, then is dropped by it; a write made inside a read
    /// on the same thread does not wait.
    #[test]
    fn a_reader_keeps_the_value_it_loaded() {
        let cell = ArcCell::from_pointee(1u32);
        let first = cell.load_full();
        let guard = cell.load();
        let retired = cell.swap(Arc::new(2));
        // The reader's slot keeps its reference.
        assert_eq!(retired.0.len(), cell.slots.len() - 1);
        drop(retired);
        assert_eq!(*guard, 1);
        assert_eq!(Arc::strong_count(&first), 2);
        drop(guard);
        assert_eq!(Arc::strong_count(&first), 1);
        assert_eq!(*cell.load(), 2);
        // Nested reads and a write between them.
        let outer = cell.load();
        let inner = cell.load();
        drop(cell.swap(Arc::new(3)));
        assert_eq!((*outer, *inner, *cell.load()), (2, 2, 3));
        drop(outer);
        drop(inner);
        assert!(cell.slots.iter().all(|s| s.retired().is_empty()));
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
        let cell = Arc::new(ArcCell::from_pointee(Arc::new(0u64)));
        let first = cell.load_full();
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
            drop(cell.swap(Arc::new(Arc::new(n))));
        }
        for r in readers {
            r.join().unwrap();
        }
        assert_eq!(**cell.load(), writes);
        assert!(cell.slots.iter().all(|s| s.retired().is_empty()));
        assert_eq!(Arc::strong_count(&first), 1);
    }
}
