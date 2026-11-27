# Building and testing

## The Rust side

Rust stable (clippy 1.100-era), no build-time C/C++ required:

```
cargo build
cargo test                  # 900 tests (running total at the row-24f face — the chapter-21 SIXTH body, the main snort-module config-owner pair as THE THIRD zero-gate CONTROL (census UNMOVED 31/9/23/1 — no gate, the newest lineage STAYS the 24e tail); 94 result-lines incl the new sn-mod suite (15 fns, ZERO lib-side legs a FIFTH row running); chapter-20 COMPLETE stays CLOSED at nine rows)
cargo clippy --all-targets  # gate: ZERO warnings at every commit
```

`tests/*_parity_test.rs` do not need the original C++ sources or any harness rebuild:
each embeds its locked transcript via `include_str!("../tools/<harness>/vectors.txt")`
and replays it against the Rust port. A byte diff fails the test with a 5-line window.

## The C++ ground-truth harnesses

Only needed when *regenerating* ground truth (new subsystem, changed probe). Require
g++ (C++17) and a local checkout of the upstream snort3 tree. Each harness is
self-contained:

```
SRC=/path/to/snort3 bash ../<name>/build.sh   # (paths are set in each build.sh; edit SRC)
```

`build.sh` for each harness:
1. `rm -rf copy/` then copies pristine upstream TUs into `copy/` (gitignored),
   applying **logged** surgery only: link shims/witnesses in `stubs.cc`, strip
   *unrelated* `UNIT_TEST` blocks from leaf TUs, and the few documented
   in-copy edits (e.g. `fp_config.cc` ctor body, `parser.cc`/`parse_conf.cc`
   slices for the rules harness). The cp line is the diff boundary: everything in
   `copy/` other than logged edits equals upstream.
2. builds + runs any upstream-table **Catch gate** (`-DUNIT_TEST`) from pristine
   sources first; `All tests passed` must print (`GATE`/`CATCH_GATE_OK` lines).
3. builds `probe`, runs it, and writes `vectors.txt` (merged stdout+stderr).
4. deterministic by construction — probe must print identical bytes across runs
   (fixed ids/clock stubs; no ASLR-dependent or unordered channels; fatal paths run
   as subprocess blocks with fixed filters, e.g.
   `grep -e FATAL -e Quitting` for `FATAL_DEMO=1|2|3`).

The `*.txt` transcripts are committed (they are test fixtures via `include_str!`).
Regenerating a transcript that changes any byte is a milestone event: it must come
with the matching Rust replay extension and a `PORTING_PLAN.md` update in the same
commit.

## Harness inventory

| Harness | Pins |
|---|---|
| `cpp_harness` | ports + parse_ports (52 vectors; upstream has no suite) |
| `hash_harness` | hash_key_operations/ghash/primetable + ips_option hash() |
| `range_harness` | RangeCheck parse/hash/validate |
| `sflsq_harness` | SF_LIST (gcc right-to-left printf evaluation pinned) |
| `arglist_harness` | ArgList argv cases |
| `parse_utils_harness` | parse_byte_code + parse_int (ERANGE-as-value) |
| `action_harness` | ActionManager statics registry (wasted-index quirk) |
| `vars_harness` | vars.cc + var_dependency.cc + ParseIpVar original code |
| `log_harness` | messages.cc vs glibc printf/syslog oracle |
| `conf_harness` | parse_conf.cc + config_file.cc original code |
| `textlog_harness` | text_log.cc + thread.cc naming (stubbed clock) |
| `unfold_harness` | util_unfold |
| `sorule_harness` | parse_so_rule (upstream Catch gate 25+6+14 + probe tables) |
| `streambuf_harness` | runs upstream streambuf_test.cc verbatim (832 assertions) |
| `rules_harness` | rule-tree core + parse_stream end-to-end: biggest closure (real parse_conf/parse_stream/messages/sfip/ports/hash TUs + Catch gate 11/11 + 3 FATAL subprocess channels) |

## Commit gates

```
cargo test                 -> all green (running total tracked in PORTING_PLAN.md)
cargo clippy --all-targets -> 0 warnings (W=0)
```

Harness transcripts are not rebuilt by CI today; they are immutable fixtures unless
a milestone deliberately regenerates them (see Porting strategy).
