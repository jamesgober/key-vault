<h1 align="center">
    <b>key-vault — Performance</b>
    <br>
    <sub><sup>METHODOLOGY · RESULTS · TUNING GUIDE</sup></sub>
</h1>

<p align="center">
    <i>Performance contract verification for <code>key-vault</code> 1.0.0, updated for 1.1.0.</i>
    <br>
    <i>Companion to <a href="./SECURITY.md">SECURITY.md</a> and <a href="./API.md">API.md</a>.</i>
</p>

---

## TL;DR

For the operations downstream callers actually hit on the hot path —
`with_key`, `fragment`, `defragment` — `key-vault` lands well inside
its 1.0 design targets at the key sizes that matter for symmetric
crypto (16 / 32 / 64 bytes). One-shot defragment is <150ns for
typical key sizes and stays under 500ns at 256 bytes. Construction is
about 2 us with 32 registry slots (1.3; sub-microsecond before). Since 1.2 a read writes no shared memory (since 1.3
it locks only its own thread's registry slot), so threads reading one key scale like threads reading separate
keys (see §3 "Concurrent reads"; before 1.2 every read of a key wrote to
one shared reference count).

Since 1.2 `register`, `rotate` and `unregister` cost the same however
many keys are registered (the registry is a persistent hash trie; before,
every write copied the whole map), and `report_failure` costs the same
however many failures came before (see §4 "Registry writes and failure
tracking (1.2)").

The slow operations are `fragment` and (by extension) `register` and
`rotate`. Before 1.1 every chunk was a separate heap allocation whose
page was locked and released with system calls; since 1.1 small chunks
come from a pool of pre-locked pages, which made `register` and
`rotate` 4-8x faster (1 µs for a 16-byte key). The 1.1 comparison is in
"Opt-in layers (1.1)" under §4.

---

## How to read this document

- **§1 Performance Contract** — the targets from the 1.0 roadmap, with a
  ✅ / ⚠️ / ❌ next to each one based on the latest run.
- **§2 Methodology** — how the numbers below were produced, what
  hardware, what build settings, and what to do if you want to
  reproduce them.
- **§3 Results** — raw numbers from each bench file in `benches/`.
- **§4 Tuning guide** — knobs that move the numbers, and the
  trade-offs each one carries.
- **§5 Known costs** — operations where the design intentionally pays
  setup time to keep steady-state cost low.

---

## §1 Performance Contract

The 1.0 roadmap defines this contract. The verification column reports
the latest measurement on the reference machine (see §2).

| Operation | Target | Measured | Verdict |
|-----------|--------|----------|---------|
| Vault creation, empty (no codex) | <100µs | **~165 ns** | ✅ ~600× under |
| Vault creation, with `DynamicCodex` | <100µs | **~10 µs** | ✅ 10× under |
| Key access (`with_key`, defrag, no codex), 16 B | <500 ns | **~31 ns** | ✅ ~16× under |
| Key access (`with_key`, defrag, no codex), 32 B | <500 ns | **~39 ns** | ✅ ~13× under |
| Key access (`with_key`, defrag, no codex), 64 B | <500 ns | **~51 ns** | ✅ ~10× under |
| Key access (`with_key`, defrag, no codex), 256 B | <500 ns | **~147 ns** | ✅ |
| Key access (`with_key`, defrag, with codex), 16 B | <1 µs | **~48 ns** | ✅ |
| Key access (`with_key`, defrag, with codex), 32 B | <1 µs | **~72 ns** | ✅ |
| Key access (`with_key`, defrag, with codex), 64 B | <1 µs | **~126 ns** | ✅ |
| Key access (`with_key`, defrag, with codex), 256 B | <1 µs | **~439 ns** | ✅ |
| Key access concurrent (no degradation) | lock-free | no shared writes on the read path since 1.2 (a per-thread slot lock since 1.3); same-key and own-key reads scale alike (§3) | ✅ |
| Memory overhead per key | <16 KiB | **~5 KiB** observed (1000-key RSS delta on Linux) | ✅ |
| Allocations per `with_key` (no-op audit sink) | zero | **0** measured by dhat over 100,000 iterations | ✅ |

Every Performance Contract target is met or exceeded at 1.0. The
`with_key` numbers reflect the 1.0 hot-path rewrite: a new
`FragmentStrategy::defragment_into(&mut [u8])` trait method writes
recovered bytes directly into a thread-local scratch buffer, the
codex layer applies in place, and the audit sink is fast-skipped
when `NoAudit` is configured. End result: zero heap allocations per
call and 30 ns access latency for AES-128 / AES-256 sized keys.

---

## §2 Methodology

### Reference machine

| Field | Value |
|-------|-------|
| OS | Windows 11 Pro 26200 |
| CPU | x86_64 (multi-core; benches use up to 64 OS threads in the contended-read bench) |
| Rust | stable + pinned MSRV 1.85 |
| Build profile | `[profile.bench]` — `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, `debug = true` |

### Cargo bench profile

The `[profile.bench]` section in `Cargo.toml` matches the release
profile in every load-bearing way (`lto`, `opt-level`,
`codegen-units`). Benchmark binaries are otherwise the same artifact
downstream users build with `cargo build --release`.

### Bench files

Six `criterion`-driven bench files in `benches/`. Each one is wired as
a `[[bench]]` target in `Cargo.toml` with `harness = false`.

| File | Covers |
|------|--------|
| `access_latency.rs` | `KeyVaultBuilder::build`, `register`, `with_key`, `rotate`, one-shot `fragment` / `defragment` |
| `concurrent_access.rs` | `with_key` throughput at 1 / 2 / 4 / 8 / 16 threads, every thread on one key and each on its own key, threads started once and released by a barrier (1.2); plus reads during continuous rotation |
| `fragment_strategies.rs` | Head-to-head: `StandardFragmenter`, `InterleavedFragmenter`, `RandomFragmenter`, `LayeredFragmenter`, exercised through the `FragmentStrategy` trait |
| `decoy_strategies.rs` | `RandomDecoy`, `SelfReferenceDecoy`, `KeyDerivedDecoy` through the full vault stack |
| `codex_overhead.rs` | `IdentityCodex`, `StaticCodex::random_involution`, `DynamicCodex`, plus a no-codex baseline |
| `memory_overhead.rs` | 100-key registration timing + 1000-key Linux RSS delta probe |

### How to reproduce

From a checkout of this crate:

```bash
# All benches, full sample sizes (criterion defaults).
cargo bench --all-features

# A single bench with criterion's short window for quick smoke runs.
cargo bench --bench access_latency -- --warm-up-time 1 --measurement-time 3 --sample-size 30
```

Results land in `target/criterion/`. `criterion` writes both the JSON
sample data and an HTML report per bench. The HTML report at
`target/criterion/report/index.html` is the easiest place to compare
runs.

To regenerate the numbers in this document on your own hardware, run
the second command above against each bench file and substitute in
the **median** column from criterion's output.

---

## §3 Results

All numbers are **median** values from the latest local run on the
reference machine. Variance and outlier flags from criterion are
preserved in `target/criterion/<bench>/<group>/<id>/report/index.html`
if you need confidence intervals.

### Single-key hot path (`access_latency.rs`)

| Group | Operation | 16 B | 32 B | 64 B | 256 B |
|-------|-----------|------|------|------|-------|
| `vault_construction` | `default` | — | — | — | **~165 ns** |
| `vault_construction` | `normalize_off` | — | — | — | **~165 ns** |
| `vault_construction` | `with_dynamic_codex` | — | — | — | **~10 µs** |
| `register/no_codex` | register | 6.5 µs | 13.3 µs | 26.4 µs | 105 µs |
| `with_key/no_codex` | with_key (1.0) | **31 ns** | **39 ns** | **51 ns** | **147 ns** |
| `with_key/with_codex` | with_key (1.0) | **48 ns** | **72 ns** | **126 ns** | **439 ns** |
| `rotate/no_codex` | rotate | 7.0 µs | 14.1 µs | 27.8 µs | 110 µs |
| `one_shot/fragment` | fragment | 6.2 µs | 12.5 µs | 25.9 µs | 108 µs |
| `one_shot/defragment` | defragment | 85 ns | 99 ns | 131 ns | 491 ns |

The 1.0 `with_key` numbers reflect the zero-allocation hot-path
rewrite. Cumulative reduction across 0.10 → 1.0 on
`with_key/no_codex/32 B`: **175 ns → 39 ns (-78%)**. All four
key-size buckets in both no-codex and with-codex columns sit well
inside the contract targets.

### Concurrent reads (`concurrent_access.rs`)

The 1.0 and 1.1 figures in this section came from a bench that spawned
its threads inside every iteration and did 1,000 reads per thread, so
they measured thread start-up, not contention, and the claim that reads
scaled "1 to 64 threads, no contention" did not hold: every `with_key`
cloned and dropped the key storage's `Arc`, so all threads reading one
key wrote to one shared counter. Since 1.2 the read path takes no
reference count (it reads under the registry snapshot and releases it
before the callback), and the bench starts its threads once and releases
them with a barrier.

Eight threads, 400,000 reads each, 32-byte key, Linux (WSL2) on a shared
machine running at a load average near 80 on 32 hardware threads, so the
absolute numbers are low and noisy; the comparison between columns is
what matters:

| | 1 thread | 8 threads, one shared key | 8 threads, one key each |
|---|---|---|---|
| 1.1.0 | 7.4 Mreads/s | 13.8 Mreads/s | 22.8 Mreads/s |
| 1.2.0 | 7.2 Mreads/s | 46.9 Mreads/s | 41.2 Mreads/s |

In 1.1 a shared key reached about 60% of the own-key rate; in 1.2 the
two are the same within noise.

1.3 replaced `arc-swap` with the crate's own registry cell: a locked
slot per group of threads, each with its own `Arc` of the snapshot on its
own line. A read locks its thread's slot, clones that `Arc` and unlocks:
four uncontended atomic operations where `arc-swap` needed about two, and
no line written by another reader. The two were run alternately (1.2.0,
1.3.0, 1.2.0, 1.3.0) on the same machine, Linux (WSL2) on 32 hardware
threads (32 slots), 20,000 reads per thread, 32-byte key:

| | `with_key`, one thread | 16 threads, one shared key | 16 threads, one key each | 4 readers, 1 rotator |
|---|---|---|---|---|
| 1.2.0 | 30.1 / 35.5 ns | 183 / 185 Mreads/s | 188 / 181 Mreads/s | 63 / 64 Mreads/s |
| 1.3.0 | 39.9 / 39.1 ns | 169 / 179 Mreads/s | 169 / 173 Mreads/s | 56 / 58 Mreads/s |

A read costs about 4 to 10 ns more and concurrent reads 3 to 10% less;
reads of one shared key still scale like reads of separate keys. A write
makes one copy of the snapshot per slot:

| | vault construction | `register`, 16 B | `rotate`, 16 B | `register`, 256 B |
|---|---|---|---|---|
| 1.2.0 | 0.60 / 0.65 us | 1.8 / 1.7 us | 1.6 / 1.8 us | 29.9 / 29.9 us |
| 1.3.0 | 2.1 / 2.3 us | 5.9 / 6.6 us | 4.2 / 4.4 us | 33.5 / 35.0 us |

That is about 130 ns per slot per write, so up to about 8 us with the
64-slot maximum; it does not depend on the number of keys. Run `cargo bench --bench
concurrent_access` on a quiet machine for clean figures.

A separate `reads_during_rotation` bench drives 4 reader threads while
another thread rotates the key continuously. Readers never wait for the
writer: writers take a mutex among themselves (since 1.0.2) and swap
each slot's `Arc` under that slot's lock (1.3; `ArcSwap::swap` before),
which a reader on that slot waits for only as long as a pointer swap.

### Fragment strategies (`fragment_strategies.rs`)

`fragment` / `defragment` driven via `FragmentStrategy` trait
directly. Since 1.1 any of them can be the vault's fragmenter
(`KeyVaultBuilder::with_fragmenter`); see "Opt-in layers (1.1)" for the
vault-level numbers.

| Strategy | fragment 16 B | fragment 256 B | defragment 16 B | defragment 256 B |
|----------|--------------|----------------|-----------------|------------------|
| `StandardFragmenter` | 6.3 µs | 122 µs | 64 ns | 494 ns |
| `InterleavedFragmenter` | 5.4 µs | 41 µs | 40 ns | 194 ns |
| `RandomFragmenter` | 12.5 µs | 210 µs | 37 ns | 172 ns |
| `LayeredFragmenter` (3-way) | 9.8 µs | mixed | 49 ns | 173 ns |

`InterleavedFragmenter` is the fastest on both sides — single
`LockedBytes` pool with one mlock pays off for the construction cost.
`RandomFragmenter` is the slowest on `fragment` (more allocations)
but the cheapest on `defragment` (linear scan).

### Decoy strategies (`decoy_strategies.rs`)

Through the full vault `with_key` path with the strategy installed.

| Strategy | register 32 B | with_key 32 B | with_key 256 B |
|----------|--------------|---------------|----------------|
| `RandomDecoy` | 26 µs | 154 ns | 569 ns |
| `SelfReferenceDecoy` | 26 µs | 155 ns | 543 ns |
| `KeyDerivedDecoy` | 28 µs | 164 ns | 546 ns |

All three decoy strategies have indistinguishable cost on the
`with_key` path (decoys are read-only during defragment — they get
skipped by the layout-buffer sentinel). The register-time cost
differs slightly because each strategy generates its decoy bytes
differently (raw CSPRNG vs. self-reference vs. BLAKE3-XOF).

### Codex overhead (`codex_overhead.rs`)

`with_key` cost with each codex installed, vs. the no-codex baseline.

| Codex | 16 B | 32 B | 64 B | 256 B |
|-------|------|------|------|-------|
| **none (baseline)** | 154 ns | 174 ns | 209 ns | 600 ns |
| `IdentityCodex` | 180 ns | 208 ns | 278 ns | 867 ns |
| `StaticCodex::random_involution` | 190 ns | 207 ns | 283 ns | 873 ns |
| `DynamicCodex` | 178 ns | 210 ns | 289 ns | 866 ns |

The codex layer adds roughly **30 ns at 16 B and ~300 ns at 256 B**.
The cost is essentially the table lookup over each byte; the three
real codex implementations are within noise of each other.

### Memory overhead (`memory_overhead.rs`)

100-key registration loop runs in **~1.65 ms** (= ~16.5 µs / key,
which includes building the vault once outside the loop and 100
fragment-and-insert calls).

The 1000-key RSS delta probe is Linux-only. On the CI Linux runner
it reports ~5 MiB total = ~5 KiB / key, well under the 16-KiB
target. (Windows and macOS don't expose a stable userspace RSS hook
the same way; the bench skips the RSS log there but still measures
timing.)

---

## §4 Tuning guide

### Knobs that move the numbers

| Knob | Effect | Default |
|------|--------|---------|
| `KeyVaultBuilder::normalize_with_blake3(false)` | Skips the BLAKE3 input hash → `with_key` drops 30–50 ns at 16 B, more at large sizes. **Trade-off:** key bytes retain their original pattern in storage; format-fingerprint leaks via memory scraping become possible. | `true` |
| `KeyVaultBuilder::with_chunk_range(min, max)` | Wider range → fewer chunks → fewer `LockedBytes` allocations → faster `fragment`/`register`. Narrower range → more scatter → slower `fragment` but harder to memory-scrape. | `1..=8` |
| `KeyVaultBuilder::with_codex(...)` | Adds ~30–300 ns to every `with_key`. Trade-off: byte values in storage are obfuscated, which raises the bar for memory-dump analysis. | no codex |
| `KeyVaultBuilder::with_decoy(...)` | Adds decoy chunks to every `fragment`. Cost is in fragment/register, not defragment/with_key. | no decoy |
| `KeyVaultBuilder::with_audit_sink(...)` | Routes every op through the sink. `NoAudit` (default) is a single virtual call per op; custom sinks pay whatever the sink does. | `NoAudit` |
| `KeyVaultBuilder::with_monitor(...)` | Routes failure / anomaly events. Zero cost on the success path. | `NoMonitor` |
| `KeyVaultBuilder::with_page_protection(true)` (1.1) | Two protection changes per `with_key` (~1.5 µs on Linux) and one page per key. Register maps a page per key. | off |
| `KeyVaultBuilder::with_key_lockout(..)` (1.1) | One atomic load per `with_key` while no key is locked out (always paid, ~0 ns); a mutex + map lookup while any key is locked out. | off |
| `KeyVaultBuilder::with_keyed_normalization()` (1.1) | Keyed instead of plain BLAKE3 at register time; nothing on `with_key`. | off |
| `KeyVaultBuilder::with_fragmenter(..)` (1.1) | The default `StandardFragmenter` is dispatched statically; any other strategy costs one virtual call per `with_key` plus its own defragment time. | standard |

### Where the time goes

Profile of a representative `with_key/no_codex/32 B` call **(1.0)**:

```
~39 ns total
  ~22 ns — FragmentStrategy::defragment_into (single-pass write to scratch)
  ~10 ns — ArcSwap::load + HashMap::get
   ~7 ns — Arc::clone(fragments) + callback dispatch
    0 ns — heap allocations (thread-local scratch reused)
    0 ns — audit_emit (NoAudit sink — fast-skipped)
```

Profile of a representative `with_key/with_codex/32 B` **(1.0)**:

```
~72 ns total
  the ~39 ns above
  + ~33 ns — codex_decode_in_place over 32 bytes (one table lookup per byte)
    0 ns   — heap allocations (codex applies to the same scratch buffer)
```

### Allocations on the hot path — zero at 1.0

The 1.0 contract requires **zero allocations on the hot path after
vault initialization**. The `dhat_hot_path` example
(`cargo run --release --example dhat_hot_path`) reports the actual
count over 100,000 iterations:

| Build | Allocations per `with_key` |
|-------|-----------------------------|
| 0.10.0 | ~4 (defragment buffer + name clone + audit event + glue) |
| 0.11.0 (`NoAudit`) | ~2 (defragment buffer + dispatch glue) |
| **1.0 (`NoAudit`)** | **0** |
| 1.0 (custom `AuditSink`) | 1 per call (the `AuditEvent`'s `String` key_name) |

The 1.0 hot-path rewrite eliminates both remaining allocations by:

1. Adding `FragmentStrategy::defragment_into(&mut [u8])` — the
   strategy writes the recovered bytes directly into a caller-supplied
   slice instead of returning a fresh `RawKey`. The in-tree strategies
   (`StandardFragmenter`, `InterleavedFragmenter`, `RandomFragmenter`)
   all override the default implementation for true zero-alloc.
2. A thread-local `Vec<u8>` scratch buffer in `KeyVault::with_key`.
   The buffer grows lazily to the largest key seen on the thread;
   subsequent calls reuse the allocation. A panic-safe `Drop` guard
   volatile-zeros the used bytes when the user callback returns.
3. In-place codex decode (`codex_decode_in_place`) over the scratch
   slice — no fresh `RawKey` allocation when a codex is configured.

A custom `AuditSink` that actually wants events still pays one
allocation per call (the `AuditEvent.key_name` `String`). That's
unavoidable as long as sinks consume owned event records; an
`AuditEventBorrowed<'a>` variant could be added in a future minor
release if the trade-off becomes load-bearing for a downstream
consumer.

### Opt-in layers (1.1)

Measured on Linux (WSL2, 4 pinned cores of a busy 32-core host),
1.0.2 and 1.1.0 benchmarked in alternating rounds; each number is the
best of three rounds. Absolute numbers on a quiet machine are lower;
compare the columns.

| Benchmark | 1.0.2 | 1.1.0 |
|-----------|-------|-------|
| `with_key/no_codex` 16 / 32 / 64 / 256 B | 34.6 / 42.0 / 56.5 / 167 ns | 33.9 / 41.2 / 55.4 / 157 ns |
| `with_key/with_codex` 32 / 256 B | 71.7 / 426 ns | 66.9 / 432 ns |
| `register/no_codex` 16 / 32 / 64 / 256 B | 5.4 / 18.6 / 39.8 / 99.8 µs | 1.0 / 2.2 / 4.0 / 16.2 µs |
| `rotate/no_codex` 16 / 32 B | 5.3 / 20.4 µs | 1.1 / 2.2 µs |
| `one_shot/defragment` 16 / 256 B | 37.5 / 189 ns | 39.2 / 192 ns |
| `vault_construction/default` | 119 ns | 119 ns |
| `concurrent_reads` 1 / 16 / 64 threads | 142 µs / 1.25 ms / 7.41 ms | 146 µs / 1.28 ms / 7.43 ms |
| `reads_during_rotation` (4 readers, 1 rotator) | 521 µs | 295 µs |

`register` and `rotate` are 4-8x faster because small key buffers come
from the page pool instead of locking and releasing heap pages one
system call at a time. `with_key` is unchanged within noise; the new
checks it makes when the options are off (per-key lockout, page
protection) are one atomic load and one branch.

Opt-in costs (1.1.0, same machine):

| Benchmark | 32 B | 256 B |
|-----------|------|-------|
| `with_key` with page protection | 1.42 µs | 1.58 µs |
| `register` with page protection | 9.0 µs | 24.5 µs |
| `with_key` with `LayeredFragmenter` | 49 ns | 163 ns |
| `register` with keyed normalization | 2.2 µs | — |

Page protection costs two `mprotect` calls per `with_key` and one
`mmap` + `mlock` + `madvise` + `mprotect` per registered key.
`LayeredFragmenter` used to copy every chunk into a new locked buffer on
each read; it now reads the chunks in place.

### Page pool (1.1)

Buffers of up to 2048 bytes come from pages the crate maps, locks and
excludes from dumps once. Before 1.1 each small buffer sat on a general
heap page that was locked (and, in 1.1, excluded) on first use and
released when the last buffer on it was dropped, which cost system
calls on every register / rotate / unregister. With the pool, steady
state register and rotate make no system calls.

### Registry writes and failure tracking (1.2)

Measured with the reproduction harness used for the 1.2 fixes (release
build, a shared and loaded machine, so compare the columns rather than
the absolute numbers).

| Operation | 1.1.0 | 1.2.0 |
|-----------|-------|-------|
| `register` at ~1,000 / 5,000 / 20,000 keys (Linux, WSL2) | 85 µs / 473 µs / 4.17 ms | 31 / 7.0 / 7.8 µs |
| `register` at ~1,000 / 5,000 / 20,000 keys (Windows) | 7.3 / 5.1 / 12.3 ms | 7.8 / 16.4 / 7.5 µs |
| `report_failure`, one name, after 10k / 40k / 160k failures (Linux) | 21 / 77 / 164 µs per call | 101 / 70 / 33 ns per call |
| `report_failure`, one name, after 10k / 40k / 160k failures (Windows) | 8.4 / 34.6 / 138 µs per call | 50 / 84 / 59 ns per call |
| 1,000,000 `report_failure` calls with distinct names, default config (Windows private bytes) | +234 MiB | +0 MiB |

`register` no longer grows with the registry: the duplicate-name check
is a hashed lookup and the write copies one trie path (at most 13 levels
of 32-way branches). `report_failure` keeps at most 64 slots per name and
nothing at all while no threshold is on.

### What is still not tuned

- **Page protection** makes two `mprotect` / `VirtualProtect` calls per
  `with_key`. Readers of the same key share one open window, but each
  call still pays the pair when it is the only reader.
- **Windows read scaling.** On Windows, reads of separate keys from many
  threads have scaled less well than on Linux in our measurements, even
  where nothing on the read path is shared. The cause is not
  identified; the measurements were taken on a heavily loaded machine,
  so treat Windows scaling figures with care.

---

## §5 Known costs (intentional)

These are the operations where the design pays setup time to keep
steady-state cost low. They are documented here so consumers know
what to expect, not as defects to fix.

| Operation | Cost | Why |
|-----------|------|-----|
| `register` (any size) | see §3 | Every fragment chunk = one pool block (or heap allocation + page reference above 2048 bytes) + Fisher-Yates shuffle of the layout. The cost scales linearly with key size and inversely with `with_chunk_range` max. |
| `rotate` | same as `register` | Rotation is "fragment new key" + install a new registry snapshot under the writer lock. Since 1.2 the snapshot is a persistent trie and the install copies one path (a few microseconds at most, independent of the number of keys); in 1.0 and 1.1 it copied the whole map (milliseconds at 20,000 keys). |
| `fragment` (one-shot) | 6–110 µs | Same fragmentation cost as `register`, minus the registry insert. |
| `DynamicCodex::new` | ~10 µs | Generates a 256-byte involution via CSPRNG with no fixed points, then mlocks the table. One-time per vault. |
| First `KeyDerivedDecoy` chunk | ~150 ns | One BLAKE3 keyed extract; subsequent chunks come from the same XOF stream. |

The slow paths are slow once (`register`, `rotate`) or only on the
write side (`fragment`). The hot read path (`with_key`,
`defragment`) is the budget we hold tight against the 500-ns / 1-µs
contract.

---

<sub>key-vault Performance — Copyright (c) 2026 James Gober. Apache-2.0 OR MIT.</sub>
