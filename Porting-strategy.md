# Porting strategy

The port follows one inviolable discipline: **never invent behavior from memory of
Snort; the compiled original is the oracle.** Every milestone is pinned by an
executable ground-truth harness before any Rust is written.

## The loop, per subsystem

1. **Identify ground truth.** If upstream ships embedded Catch2/CppUTest tables
   (`#ifdef UNIT_TEST` blocks or `test/*.cc` suites), those are the first oracle. If
   not (many core files have *no* upstream suite — `parse_conf.cc`, `vars.cc`,
   `parse_stream.cc`, `messages.cc`, `port_object.cc`, …), parity must be manufactured:
   the harness compiles the **original** source tree out-of-tree and probes it.
2. **Build a C++ harness** under `tools/<name>_harness/`:
   - `build.sh` copies the pristine upstream TUs, applies only surgical, logged
     edits (link shims, witness stubs, stripping *unrelated* `UNIT_TEST` blocks),
     and compiles a probe binary.
   - The probe drives real entry points with locked inputs and prints a labeled,
     deterministic transcript to `vectors.txt`.
   - Where upstream `UNIT_TEST` tables exist, `build.sh` also builds a
     `-DUNIT_TEST` gate binary from the **pristine** TU so upstream cases must pass
     (`All tests passed`) before the probe transcript is trusted.
   - **Determinism gate:** two full builds and repeated probe runs must produce
     bit-identical transcripts (fixed ids/clocks/order — ASLR addresses, wall clocks,
     and unordered-iteration channels are removed from the probe, never locked in).
     Fatal/process-exit paths are pinned as *subprocess* transcript blocks
     (`FATAL_DEMO=n` in `rules_harness`) with a fixed grep filter.
3. **Port to Rust as a literal transcription.** Names, order of operations, guard
   placement, counter updates — the Rust reads like the C++. A code-cleanup pass is
   *forbidden*: upstream quirks are features to be reproduced (a "fixed" port fails
   the replay).
4. **Replay test** (`tests/<name>_parity_test.rs`): the Rust port is driven with the
   same inputs and its `Rust`-side output is compared **byte-for-byte** against the
   locked `vectors.txt` (whole-transcript). Upstream unit-test tables are ported 1:1
   as Rust `#[test]`s in addition, where they exist.
5. **Gates at every commit:** `cargo test` all green, `cargo clippy --all-targets`
   zero warnings, harness rebuilt and `vectors.txt` diff-clean. Commit + push per
   milestone; `PORTING_PLAN.md` + `KNOWN DEVIATIONS.md` updated in the same commit.

## Where the harness reaches its limits

- **UB paths:** when C does something whose outcome depends on allocator/libstdc++
  internals (dangling `find_next` after `remove`, `strchr(nullptr, c)`), the vector
  pins glibc's actual outcome and the port reproduces that outcome, not the theory.
  Truly unpinable internals (XHash bucket-chain order for orphan nodes) are replaced
  by pointer-identity stand-ins and **documented as deviations** rather than guessed.
- **Process-exit semantics:** C `FatalError` → `_exit(1)`; the Rust port returns
  `Fatal::Quitting` after emitting byte-identical diagnostics. The subprocess
  `rc=1` channel pins the counterpart; the replay asserts `Quitting`.
- **Threaded subsystems** (lockless_ring, ring2): upstream multithread tests are
  ported as-is; `ring2` is additionally validated under Miri with
  `-Zmiri-strict-provenance`.

## What gets a "quirk" label

If a pinned vector only passes with weird C behavior intact, that behavior becomes a
**quirk** in the docs — "do not fix these." Examples on these pages:
`get_parse_errors()` consuming its counter, ndo bumping on unknown option keywords,
the never-empty `full()`/free-list semantics of XHash, stats of `LruCacheShared`
never being updated, gcc right-to-left printf argument evaluation in `sflsq` probes,
`GHash find_first` advancing before return.

Continue to [Deviations from Snort 3](Deviations-from-Snort-3) for the full catalog.
