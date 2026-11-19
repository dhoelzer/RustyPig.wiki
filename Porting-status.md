# Porting status

Authority for this page is in-repo `PORTING_PLAN.md` (ground truth: `snort3 @
fe29cbe7403a`, 2026-11-05). Original size: **1141 `.cc` + 992 `.h` files, ~550k
lines**. Current state of this repository: **290 tracked files**, of which `src/` is **36,086 lines of Rust** (51 test suites on top); **78 commits**; **445 tests green**; clippy 0 warnings.

Legend: ✅ DONE (harness + replay pinned) · ⬜ TODO.
`N-line transcript` = the size of the locked C++ ground-truth transcript the Rust
replay test diffs against byte-for-byte.

## Base layers (helpers/utils) — all done

| Layer | Notes |
|---|---|
| ✅ bitop, boyer_moore, base64 | upstream test tables ported 1:1 |
| ✅ ring + ring_logic, lockless_ring, ring2 | multithreaded upstream sections ported; ring2 Miri-clean (strict provenance) |
| ✅ utf (iconv bridge pending) | discriminants numerically pinned |
| ✅ util_cstring, util_unfold | 21-line unfold_harness transcript |
| ✅ json_stream | 43 Catch sections; `std::quoted` emulated |
| ✅ ber + framework/cursor core | cap-check quirks pinned |
| ✅ literal_search + boyer_moore_search | 14 CppUTest cases; hyperscan backend out of scope |
| ✅ grouped_list | 16 Catch sections; index-arena port |
| ✅ streambuf | 17 TEST_CASEs / 832 assertions — the upstream suite itself is the ground truth |
| ✅ memcap_allocator, obfuscator, util.cc | util rotate_file deferred |
| ✅ value + parameter subset + bits | glibc strtol/strtoul base-0 quirks probe-pinned |
| ✅ sflsq (SF_LIST) | 17-line transcript; no upstream suite |

## Hash layer — all done

| Layer | Notes |
|---|---|
| ✅ hash_key_operations + ghash + primetable | 184-line harness vectors + 3/3 ghash CppUTest cases; primetables extracted verbatim |
| ✅ xhash + zhash + hash_lru_cache + hash_defs | 16 ported CppUTest cases; ANR walk bound 64 pinned; `full()` = free-list-empty quirk |
| ✅ lru_cache_local / lru_cache_shared / segmented | stats-never-updated quirk pinned; Local-vs-Shared prune asymmetry |
| ✅ fnv1a | (hashes.{h,cc} deferred: OpenSSL EVP-backed) |

## SFIP + ports — all done

| Layer | Notes |
|---|---|
| ✅ sfip (SfIp/SfCidr/returns) | the full 114-row `sf_ip_test.cc` table passing |
| ✅ sf_ipvar + sf_vartable | all 6 embedded Catch sections ported 1:1 |
| ✅ parse_ip | code-mapping quirks pinned |
| ✅ ports + parse_ports | 147-line cpp_harness transcript (upstream has NO suite here) |

## Framework + parser + log core — all done

| Layer | Notes |
|---|---|
| ✅ ips_option core + pdu_section | `IPSAPI_VERSION=29` pin; hash() values from harness |
| ✅ range (RangeCheck) | 11 embedded Catch cases + 41-line probe transcript |
| ✅ arg_list | 60-line transcript; FIXIT-L rollback semantics pinned |
| ✅ parse_utils | 72-line transcript; ERANGE-as-value returns |
| ✅ parse_conf core + config_file | 161-line transcript; get_config_file I→F→C→W walk artifacts |
| ✅ vars + var_dependency + ParseIpVar | 143-line transcript; stuck-state-after-abort semantics |
| ✅ parse_so_rule (stub FSM) | upstream Catch gate (45 cases) + 152-line transcript |
| ✅ messages/log_errors + cfmt | 133-line transcript; cfmt = zero-dep C-printf subset pinned against glibc |
| ✅ text_log + thread.cc naming | 87-line transcript; stubbed-clock roll names |
| ✅ ips_action registry + policy action-vars | 18-line transcript; wasted-index emplace quirk |

## Rule engine core — the keystone, done

| Layer | Notes |
|---|---|
| ✅ **rule-tree core (plan row 17)** — `detection/{rules,sfrim,treenodes,signature}`, full `parse_rule.cc`, `parser.cc` RTN lifecycle, RuleStateMap/RuleIndexMap/OtnLookup/reduce_rtns | ~4k-line subsystem; 300-line deterministic transcript + upstream Catch gate 11/11 (36 assertions) in `tools/rules_harness`; whole-transcript replay incl. 3 FATAL subprocess channels |
| ✅ **parse_stream tokenizer FSM (row 17b)** | original `parse_stream.cc` compiled verbatim in the harness; end-to-end `parse_rules_string` through the real FSM; FATAL-through-FSM channel |
| ✅ **rtn_checks check arms (row 17c)** — `detection/rtn_checks.{h,cc}` | original `rtn_checks.cc` compiled verbatim + real `packet.h` struct / `ip.cc`; 300-line transcript (md5 8936b7026c…) replayed byte-for-byte; chain shapes, `s_ignore` cross-stream leak, CheckProto raw-mask return, dead-chain-tail-after-Bidi quirk all pinned |
| ✅ **framework/codec.{h,cc} (row 17d)** — Buffer inside-out encoder buffer, EncState/get_ttl, CodecData, CheckIPV6HopOptions/CheckIPv6ExtensionOrder | original `codec.cc` compiled twice in-harness (probe + UNIT_TEST gate: the 4 upstream `[buffer]` Catch2 cases pass, 10 assertions); 66-line transcript (md5 28c79a7f88c8…) replayed byte-for-byte; hop-by-hop default-fallthrough, truncation-no-return, DSTOPTS-exception geometry, `CODEC_LAYERS_EXCEEDED`=`0x400` duplicate-bit quirk all pinned |
| ✅ **time/periodic.{h,cc} (row 17e)** — priority-sorted periodic handler list + countdown | zero witness seams: original `periodic.cc` compiled twice (probe + its own `CATCH_TEST_BUILD` suite — `[periodic]`, 7 assertions — runs green in-harness); 32-line transcript (md5 2ab2c2d318…) replayed byte-for-byte; LIFO-per-priority-band insert, fire-every-p+1 cadence, deref-arg-at-fire-time, unregister-by-hook-pointer (removes ALL matches) pinned |
| ✅ **utils/stats/response_buf.{h,cc} (row 17f)** — `std::streambuf` subclass chunking stats output under STD_BUF | the ORIGINAL upstream suite (`src/utils/stats/test/response_buf_test.cc`, 5 `[stats_response_buf]` cases / 12 assertions) IS the gate — zero stubs needed; 16-line transcript (md5 591a73538b…) replayed byte-for-byte plus all 5 TEST_CASEs translated Rust-side; 1023-slot capacity, `%s` NUL-truncation, NUL-chunk skip, failed-flush-keeps-put-area + dtor re-send pair pinned |
| ✅ **utils/stats snapshot + text renderer + framework/counts (row 17g)** — Value variant, Counter/Table/Group/Section model, Builder, text layout | the ORIGINAL upstream suite (`[stats_output_text]`, 6 cases / 37 assertions) compiled verbatim is the gate — zero stubs (test ships its own witnesses, `#include`s the .cc); 44-line transcript (md5 523e29b3f0…) replayed byte-for-byte; byte-level first-column truncation, tab+percent geometry, pct-ignored-by-text-renderer, exact 'Summary Statistics' MemoryCap trigger, tables-before-counters + group-skip semantics pinned |
| ✅ **utils/stats JSON renderer + json_stream (row 17h)** — render_json over the existing JsonStream port | gate = THREE upstream suites verbatim (11 `[stats_output_json]` + 6 embedded `[Json_Stream]` escape + `[json_stream]` basic: 73 assertions / 18 cases, zero stubs); 22-record transcript (md5 66a093ff05…) replayed byte-for-byte incl. `<LN>` lengths pinning the level-0 endl; percent-key, silent-empty-put, tables-array-shape, byte-escape (`\u007f`, `\u0080`) pinned |
| ✅ **utils/util_jsnorm.{h,cc} (row 17i)** — JS obfuscation normalizer (JSNorm FSM → nested SFCC/Unescape decoders → PNorm) | zero-seam pure-FSM TU compiled twice in-harness (probe + `-DUNIT_TEST` gate running the TU's OWN `[util_jsnorm]` suite); 21-line HEX transcript (md5 c239efde57…) replayed byte-for-byte; char-signedness asymmetry between the `%ff`-via-SFCC and `%ff`-via-unescape paths, levels/mixed-encoding alerts, quote-anchored `+` collapse, null-js contract, `unicode_map` gated at `iNorm>0xff` all pinned |
| ✅ **time/{clock_defs.h,stopwatch.h} (row 17j)** — clock vocabulary + generic `Stopwatch<Clock>` template (default non-TSC config: ns int64 steady_clock ticks) | gate = the ORIGINAL upstream `stopwatch_test.cc` verbatim (fake injected clock, 35 assertions, zero stubs — header-only, no production .cc); 11-line probe transcript (md5 c4afde06b5…) pinning the macro layer upstream never tests: ns/us duration_cast truncation, `TIME_POINT_ZERO`=i64::MIN, scale helpers, real-clock state machine (no wall-clock values ever printed); one Rust #[test] per upstream leaf SECTION |
| ✅ **utils/chunk.{h,cc} + lua/{lua.h,lua.cc} (row 17k)** — Lua chunk init/exec + the RAII `Lua::State`/`ManageStack` wrapper | ground truth needs REAL LuaJIT: built from source (clone + plain `make`; `make Q=1` poisons inner `HOST_CC` as `1gcc`), harness compiles ORIGINAL chunk.cc+lua.cc verbatim vs the static lib; gate = chunk.cc's own embedded `[chunk]` suite (6 assertions); 16-line transcript (md5 c5438d48d9…) replayed byte-for-byte; the 9-case decision table + ALIVE pinned on ONE shared state: empty-chunk-OK, init-not-function silent, loadbuffer label=name vs dostring label=source-text (`[string "args = {"]:1`), void-init-nil -> "returned false", ManageStack shrink-only restore of the never-popped ParseError slot |
| ✅ **main/numa.{h,cc} (row 17l)** — NumaMemPolicy ↔ string mapping | zero-dep pure-mapping TU: host lacks numa/hwloc headers, harness witnesses them but the enumerator ABI (DEFAULT=0, PREFERRED=1, BIND=2, LOCAL=4, UNKNOWN=255) is grounded on the REAL kernel UAPI `<linux/mempolicy.h>`; gate = the TU's own embedded `UNIT_TEST` suite (3 cases / 12 assertions); 20-line transcript (md5 24f046657e…) replayed byte-for-byte; strict-case no-trim misses (`"bind "`, `"Default"` -> UNKNOWN) and stringify's default arm on raw ints (`VAL 3` = kernel interleave, NOT an enumerator -> `"unknown"`) pinned |
| ✅ **file_api/file_stats.{h,cc} (row 17m)** — FileCounts/FileStats aggregates → stats snapshot | the gate AND probe both `#include` the .cc verbatim (the upstream test's own file-static-access trick); gate = ORIGINAL `file_stats_test.cc` (4 cases / 48 assertions, ships its own witnesses — zero added stubs); 65-line structural snapshot dump (md5 bba26a6d53…) replayed cell-for-cell; all-u64 flat layout NFLAT=22550 pinned (slot 1024 summed but never rendered), 5↔7-col signature switch gating, Total row sums rendered rows only; quirk: `file_stats_term` frees WITHOUT nulling — clear-after-term is a dangling memset (pinned via exit-SEGV, Rust models None) |
| ✅ **file_api/file_identifier.{h,cc} (row 17n)** — magic-trie FileIdentifier + FileMeta | gate = the TU's own embedded `[FileMagic]` UNIT_TEST suite (6 cases / 6 assertions — its cases are production tautologies: `add_file_id` never inserts trie nodes, so every production find is CONTINUE→UNKNOWN); witness-grown tries through the public API pin the REAL traversal incl. `void** context` resume semantics; 19-line transcript (md5 49c724aa8b…) replayed byte-for-byte; id-0 duplicate/presence quirk and version-quoting (`"1.7"` compares against stored `""1.7""`) pinned; C node size 2064 = 16 + 256×8 pinned as the memory_usage accounting basis |
| ✅ **file_api/file_lib.{h,cc} (row 17o)** — FileInfo fields, serializer, deserialize cap hardening | two-mode `filib_harness`: gate = the TU's own `[file_info]` suite `-DUNIT_TEST` verbatim (19 cases / 334 assertions); probe = same TU minus its UNIT_TEST block linked against a near-verbatim file_api closure (capture+mempool+circular_buffer+segment+events+utf+hashes/ghash+real profiler TUs) with witnesses ONLY at the cache/service/flows/managers/detection/trace monoliths (every hit prints a WITNESS line — silent forks impossible); real OpenSSL SHA256 via node headers + libcrypto.so.3; 273-line transcript (md5 77ffd8e4…) stable x2 clean rebuilds; Rust ports FileInfo LITERALLY (C std::string members -> Vec<u8>: names carry raw 0xFF/UTF-16 bytes), FileContext stays a seam (17p+) |
| ✅ **file_api/file_cache.{h,cc} (row 17p)** — XHash-backed file verdict cache + `ExpectedFileCache` ANR layer | two-mode `fcache_harness` (filib donor recipe lifted; the donor `FileCache::*` witness block RETIRED at this link — vanished witness lines in the new vectors are the retirement signal); gate = the TU's own `[file_cache]` UNIT_TEST block compiled -DUNIT_TEST verbatim (7 cases / **42 assertions runner-measured**); probe links REAL `hash/xhash.cc` + `hash/hash_lru_cache.cc` + `time/packet_time.cc` — the file-cache clock is PACKET time (`s_recent_packet` armed ONLY via `packet_time_update`, never backstepped); 278-line transcript (md5 b69db310…) identical across 5 from-scratch clean rebuilds; pinned: `FileHashKey` wire SZ=56 layout + `make_key` deliberate client/server swap + uint32->uint16 `asid` truncation (pin-not-fix), create-vs-hit same-ptr identity, destructive `cache_full`/`add_fails` counters, `set_max_files` clamp to `instance_max+1`, expiry ladder (PINNED entries skip in-walk expiry; `clear()` force-frees EVEN pinned entries), apply_verdict arms (H_STATIC verdict latch, BLOCK->delayed ACT + MPDataBus publish witnesses), PENDING ladder armed on `CLK tv=` pins + real `timersub`, `store_shared_verdict`, console dump (`%-20s` byte-width, case-sensitive sha hex); mutex/atomics not reproduced (single-threaded data plane), XHash data slot = FileNode arena index, FileContext seam carried to 17q |
| ✅ **file_api/file_flows.{h,cc} (row 17q)** — per-flow `FileFlows` FlowData: retire/deferred-delete ALIASING matrix + the light `FileContext` member half | two-mode `fflows_harness` (fcache donor recipe lifted; the donor fcache `FileFlows::*` witness block RETIRED at this link — vanished witness lines are the retirement signal, fcache's committed vectors untouched); gate = the TU's own 8 `[file_flows][lifecycle]` cases compiled `-DUNIT_TEST` VERBATIM (22 assertions runner-measured; the block ships its own `FFTestAccessor` + `FF_TEST_CONTEXT`, no private graft); probe = same TU UNIT_TEST-excised linked against the REAL file_cache+file_lib+file_stats+capture closure, the ONLY graft delta `flowz/flow_fwd.h` Flow `get_flow_data`/`set_flow_data` single-slot store; 146-line transcript (md5 bd8c00af…) stable x3 clean rebuilds; pinned: the instance-bit ladder `(instance_id<<32)|max_file_id++` over the THREAD_LOCAL counter (500000002/500000003), EventGen one-shot gid=150/sid=1 suppression, the PT daq_log ladder ending 'Verdict Log.$' with NO newline, allocator address-reuse m3==m2 on find_main START-replace (dangling-pointer compare pinned verbatim, UAF structurally excluded Rust-side), policy ref-count ladder 1->2->1->0 via `FilePolicyHandle`, file_position FULL/START/END/MIDDLE ladder; Rust `file_flows.rs` 1584L (the two `file_process` overloads split `file_process_multi`/`file_process`) + `helpers/event_gen.rs` 82L + `file_lib.rs` +1111L the LIGHT FileContext half (ctor/dtor/set_file_id/reset/check_policy/log_file_event via the FileCacheEventSink seam/set_signature_state/remove_segments/print ladder); the HEAVY half — process pair :825/:986, find_file_type_from_ips :1004 (swap/restore consumer :1040/:1053), process_file_signature_sha256 :1065 (EVP), capture ladder :1169-1207, print/iconv cluster :1226-1362 + get_UTF8_fname :85 — stays pinned-panic seams with C-line cites, landing WITH the fflows call sites file_flows.cc:473/:486/:531 in row 17r; 146/146-line whole-transcript replay + 8 `up_gate_*` translations |
| ✅ **file_api/file_lib.{h,cc} heavy half (row 17r)** — the HEAVY `FileContext` half: process pair (file_lib.cc:825/:986), `find_file_type_from_ips` :1004 now crossing the REAL `FileFlows` swap/restore consumer :1040/:1053, `process_file_type`, `process_file_signature_sha256` :1065 on a dependency-free incremental `helpers/sha256.rs` (known answers cross-checked vs the libcrypto the harness links), byte-exact print ladder :1226-1362 + `get_UTF8_fname` | `tools/fctx_harness`: 3-UT-TU gate link (file_lib :1363 UT block + file_mempool + circular_buffer suites in ONE binary) = **18 cases / 91 assertions** (gate.txt md5 42349372258e…); probe = same TU with ONLY its UNIT_TEST block excised vs the full fflows-donor closure — ZERO new witnesses (donor link already resolved every heavy-half symbol, PLAN.md §3 held exactly); 610-line transcript (md5 839b5566be0a2191876e0f34b4ed56e4) replayed byte-for-byte 610/610, re-verified identical from a from-scratch rebuild at docs time; `file_segment`/`file_mempool`/`circular_buffer` ports landed EARLY in the same row with their own gate coverage; the 17q-filed pinned-panic seams (process pair/find_file_type/signature/print cluster) are REPLACED by real code here, landing with the fflows call sites file_flows.cc:473/:486/:531 as planned; `FileCapture` proper stays a `FileCaptureApi` trait seam — the N-block capture-ladder vectors pin its state transitions, the TU lands row 17s |
| ✅ **file_api/file_capture.{h,cc} (row 17s)** — the FileCapture TU: `process_buffer` FULL/END/SPLIT ladder, buffer pool over the REAL ported `FileMemPool`+`CircularBuffer`, stats surface, `RealFileCaptureFactory` seam closure at file_lib.rs:1125 — the `FileCapture` trait seam is fully CLOSED (the 17r forward-reference lands here) | `tools/fcap_harness` UNIFIED gate 'All tests passed (114 assertions in 22 test cases)' — the carried trio (7 + 8 + 3) plus the 4 new `[file_capture]` cases from the TU's own UT block (:808/:815/:820/:864); 27-line ground-truth vectors file (md5 0208a69116861a506f0c46a7dc36b2ac) committed; single-thread async model — writer loop unfolded at the UT hook sites, :207 flush predicate as an explicit drain, parked-pop panics where C would block (see Deviations); THREAD_LOCAL `file_counts` merge (pinned value 1 vs C's 0), `store_file_async` Box-consumed, C-sizeof pins 72/16/136 via `size_of`; Rust `file_capture.rs` 1421L verbatim off C 150/913L; `tests/fcapture_parity_test.rs` 1357L = 27/27 line-for-line transcript replay + 4 `up_gate_file_capture_*` translations + 11 narrative tests; `cargo test` 431 passed / 0 failed (51 suites), clippy 0 warnings |
| ✅ **file_api/file_cache_share (row 17t)** — the `file_cache_share.{h,cc}` TU: `FileCacheShare::handle` verdict hand-off + `serialize`/`deserialize_file_event` wire codec + `FileMpEvent` port (file_events.h, pinned wire consts 64/392/56) | literal port of C 40+75 lines (0 embedded TEST_CASEs) to `src/file_api/file_cache_share.rs` 588L: `handle` (cc:30-:42) = 3 field copies + null-guard through the REAL `store_shared_verdict`; wire codec cc:44-:61/:63-:75 keeps the caller-frees contract; seam closed — the `NoopFileCacheEventSink` default is swapped for the real `FileCacheShareSink` (trait stays injectable); `tools/fcshare_harness` unified C gate UNCHANGED 'All tests passed (114 assertions in 22 test cases)' — this TU has no embedded suite, the gate is a pure no-regression proof and the committed 25-line ground-truth vectors file (md5 03d43c143440bd2a101d56818fd20be4) carries the ground truth; `tests/fcshare_parity_test.rs` 1139 lines = 13 arm tests + 25/25 line-for-line transcript replay; `cargo test` 445 passed / 0 failed (51 suites), clippy 0 warnings |

## Not yet ported

| Plan row | Subsystem | Size |
|---|---|---|
| ✔️ N/A | plan row `16b` closed as stale: snort_types.h is pure macros; no LogLevels subsystem in this tree | — |
| ⬜ | remaining `helpers/{hyper_search,markup,...}` (hyperscan-dependent parts excluded by design) | — |
| ⬜ 3 | ips_options meta modules (flowbits/sid/rev/msg/gid/metadata subset) + real `IpsManager` | — |
| ⬜ 5 | `detection/detection_options` + option tree, `filters/`, `managers/`, full `main/policy.cc` | big |
| ⬜ 18 | codecs (IP/TCP/UDP normalization) | ~15k |
| ⬜ 19 | detection option engines (subset) | ~30k+ |
| ⬜ 20 | packet_io / DAQ (planned: AF_PACKET via libc) | platform |
| ⬜ 21 | main CLI + `snort -q -c` end-to-end PCAP parity | — |
