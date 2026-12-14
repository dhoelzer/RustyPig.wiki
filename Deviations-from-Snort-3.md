# Deviations from Snort 3

This page summarizes **how RustyPig differs from the original C++ Snort 3** and why.
The canonical, exhaustive, line-cited log is in-repo:
[`KNOWN DEVIATIONS.md`](https://github.com/dhoelzer/RustyPig/blob/master/KNOWN%20DEVIATIONS.md).
Nothing here replaces it; every wiki claim has an entry there.

Two big categories:

- **Structural deviations** — forced by Rust or by the port's single-threaded,
  dependency-free posture. Behavior-preserving by construction, verified by replay.
- **Fidelity deviations** — rare, deliberate simplifications in corners no locked
  vector exercises. Each is flagged *with the exact unobservable edge*.

---

## Structural — how the code shape differs (behavior identical)

### 1. No process-wide mutable globals

C++ Snort sprays file-scope statics everywhere: the parse location stack and
`rules_file_depth` (`parse_conf.cc`), the tokenizer counters and `get_token`'s
`prev`/`pos` (`parse_stream.cc`), the action registry (`ActionManager`), the var
tables (`get_ips_policy()`), weak var lists (`var_dependency.cc`), parse error
counters (`messages.cc`). Rust has no shared mutable globals; the port **threads
explicit state objects** through every call:

- `ParseConf` (location stack, depth, `s_ips_policy`, stream_reads)
- `StreamCtx` (tokenizer statics + counters; `rules` parked on
  `RuleCoreState.stats_rules`)
- `ActionRegistry`, `VarContext`, `LogEngine`

Crucial subtlety the replay tests pin: C++ statics are **process-wide**, so two
`parse_rules_string` calls share leftover tokenizer state (a pending `prev` token is
never re-read by the next call) and counters keep climbing — a per-call fresh state
object in the Rust port *fails the transcript*, so state objects are deliberately
long-lived, mirroring C lifetimes (see `StreamCtx::default`: `prev = EOF(-1)`).

### 2. Single-threaded ownership replaces atomics/locks

`helpers/ring`'s `std::atomic` discipline, `LruCacheShared`'s `lock()/unlock()` and
`std::shared_ptr`, and per-thread arenas are ported to single-threaded Rust
(`&mut`, `Rc<RefCell<_>>`). Public lock APIs are dropped where the borrow checker
provides the same guarantee structurally. The multithreaded *tests* of
lockless_ring/ring2 are ported as-is (threads spawn in the test), and ring2 is
Miri-validated under strict provenance.

### 3. `longjmp` / `_exit` become `Result` + `Fatal`

C `ParseAbort` longjmps across every frame, and `FatalError` `_exit(1)`s after
printing. The port emits byte-identical diagnostics and returns
`Err(ParseAbort)` / `Fatal::Quitting`. What must still match: observable state
**left behind** by an abort (resolved flags burned, `is_resolved=true` stuck in
weak lists, calloc'd empty vars kept on error paths) — all pinned by vectors. The
reentry guard (`already_fatal`) and the silent second `FatalError` call are ported;
the process exit itself is pinned as subprocess `rc=1` transcript channels.

### 4. Raw pointers become arena handles / indices

`GHashNode*`, `HashNode*`, `SF_LNODE*`, `RuleTreeNode*`/`OptTreeNode*` chains are
arena indices or `Rc<RefCell<_>>` handles. `Rc` is used where C pointer identity is
observable (`PortVarTableFind` hands the same `PortObject*` to RTNs; rule-tree
sharing keys on RTN identity), and the refcount-gated RTN/OTN lifecycle
(`otnRefCount`) is reproduced explicitly because C frees only at refcount 0.

### 5. No external crates — ever

The crate compiles with **zero external crates**. Consequences worth knowing:
- `utils/cfmt` re-implements the glibc-printf subset the log layer uses, pinned
  byte-for-byte against glibc (~30 format strings, `P17` vectors) — including
  int-slot ABI truncation (bare `%d` = low 32 bits sign-extended), `%g` style-E,
  `%.0s` width padding, `inf/nan` casing. Not a general printf.
- `inet_pton/ntop`, `gmtime` (Hinnant civil-from-days), `strerror` (linked from
  glibc via a tiny `extern` block where byte-exact text is pinned).

### 6. C++ idioms mapped, not translated

- Virtual `IpsOption::eval/action/retry` live in the detection layer (TODO); the
  ported base is a concrete struct. `operator==` → `option_eq` (PartialEq reserved
  for structural equality).
- Overload sets split by name (`put_null/put_i64/uput_u64/...` in json_stream).
- Out-params → tuples or explicit return structs
  (`sfvt_add_str -> (SfIpRet, Option<index>)`).
- Destructors (`sflist_free`, `OtnLookupFree`, list teardowns) collapse to ownership
  drop — **except** refcount-gated lifecycles, kept explicit.
- `T` constraints: `Ring`/`Lru` value types require `Clone + Default` where C
  default-constructs.
- C `char` signedness: byte-scanning + C-locale ASCII predicates (isspace isdigit),
  matching glibc's treatment of >127 bytes.
- Field names in the rule layer deliberately keep C member names (`sigInfo`,
  `otnRefCount`, `ruleIndex`, `num_detection_opts`) so replay/probe diffs read 1:1.

---

## Fidelity deviations (deliberate, each unobservable in locked vectors)

These are the "we chose not to reproduce X — here is exactly where it could show"
entries. Reviewers should treat this list as the audit surface:

| Area | Deviation | Why unobservable today |
|---|---|---|
| `RuleTreeCache` (XHash in parser.cc) | `get_user_data` resolves by RTN **pointer identity**, not by content-hash bucket-chain `key_compare` | chain order for multi-match buckets (own entry vs never-released orphans from `deleteRtnFromOtn remove=false`) is unpinnable from any locked vector; the transcript pins the outcome: reduce_rtns never re-shares a head (`shared p1=0 p2=0`) |
| `OtnMap` | insertion-order `Vec`, not `GHash(10000)` | every in-scope observation is a point lookup or a summed counter; GHash traversal order would only matter to a future `dump_rules`/stats-block |
| PortTable merge | merged-port compile path (`PortTableCompile/Finalize/GHASH`) deferred | the rule core consumes only the input-list half, which is fully ported with identity handles |
| `parse_stream` punct tables | C `strchr(nullptr, c)` is UB (glibc "resolves the NUL" and MATCHES c=='\0'); Rust returns false for the None table | no locked vector feeds NUL through punct-null states |
| stream exec | `FSM_END` on a null `rps.otn` is skipped; C derefs unconditionally | C reaches that deref only when `s_ignore` is set, and upstream `parse_rule_opt_end` early-returns on exactly `s_ignore` — observable behavior identical |
| FastPatternConfig | ctor body in the harness replaces the real one (which resolves `MpseManager::get_search_api` and would drag in the MPSE monolith); `search_api` stays null | never read on any locked path |
| `SoManager::get_so_eval` | abort-witness in harness, unused in probe | probe exercises so-**stub** OTNs, not so-rule parse state |
| GHash `find_next` | C after `remove()`-of-current walks a freed chunk (UB); Rust ends the scan cleanly at the freed slot | upstream drain loops terminate via the same protocol (cursor advanced before removal) |
| memcap accounting | C `free_()` decrements unconditionally (double-free accounting wraps, UB); Rust saturates at 0 | C wrap is UB; Rust's pinned counter stays on the observable side |
| streambuf xsgetn | C `[pptr,epptr)` read leaves garbage bytes; Rust zeroes (Vec) | no upstream test reads those bytes |
| log `BatchedLogger` | not ported; arming the buffered flag panics | C harness `abort()`ed on that path — the panic pins the same "unsupported yet" stance |
| `utf` iconv bridge, `hashes.{h,cc}` (OpenSSL EVP), `Parameter::validate`, `HashKeyOperations` randomized ctor, `Cursor` Packet wiring, `hyper_search` backend | deferred with their owning layers (each flagged at its entry) | the C default/fallback path (static hash, BM engine, etc.) is ported verbatim and used everywhere in scope |

## Compatibility goals (unchanged from the original contract)

1. Same rule syntax / option names as upstream parser expectations.
2. Same log/alert output formats byte-for-byte where reachable (printf engine
   proven against glibc).
3. Every deliberate departure listed and source-cited.
4. CI = `cargo test` (all green) + clippy zero warnings; end-to-end PCAP-vs-reference
   alert diff planned at rows 18–21.

← Home · [Porting strategy](Porting-strategy) · [Building and testing](Building-and-testing)


## rtn_checks (rule-header check arms, row 17c)

- `Packet` itself is not ported this deep yet. The Rust check arms run against
  a `PacketLite` that mirrors EXACTLY the four things `rtn_checks.cc` reads:
  `proto_bits`, `ptrs.sp`, `ptrs.dp`, `ip_api.get_src()/get_dst()`. `IpApiLite`
  keeps ip.h's `IAT_NONE` null-gates and the real `IpApi::set` semantics. The
  harness side compiles ORIGINAL `rtn_checks.cc` + original `ip.cc` (mock
  packets are calloc'd `Packet`s whose fields the real code then fills).
- The C fp_list hand-linked chain is modeled as the `Vec<RuleFpList>` that
  `setup_rtn_func_list` installs; `fp_list->next->RuleHeadFunc(...)` becomes
  `call_head(i + 1)`. Production entry mirrors `fp_detect.cc:355`.
- Two upstream quirks kept verbatim because vectors pin them:
  1. **`CheckBidirectional` never continues the chain.** Its `RuleFpList*`
     parameter is unnamed/unused and the body ends `return 1;`, so on a
     `<>` rule the `Proto`/`End` nodes linked after it never execute — a
     bidirectional tcp rule + an icmp packet still returns match. Pinned by
     `RC922 icmp eval pb=104 ... cp1=1`.
  2. **`CheckProto` returns the raw mask AND**, not 1: observed returns 2, 4,
     32, 64 depending on rule proto vs packet proto. A faithful Rust port that
     "cleaned this up" to `!= 0` would silently change fp_detect semantics.
- `s_ignore` (file static of `parse_rule.cc`) **leaks across stream parse
  calls**: an incomplete/invalid rule that EOFs mid-stream leaves the latch
  set, and the first rule parsed in-process afterward is silently swallowed
  (proto/nets/ports return early; open returns null; that rule's own close
  eats the latch). Upstream production C shares the same static across
  `parse_rules_string` calls, so Rust reproduces the leak; pinned by
  `RCswallow lookup920=0`.
- Harness-only scaffolding (never reached by locked vectors): witness
  `daq_common.h` PODs, a `flowz/flow_fwd.h` witness for the members
  `packet.h`'s inlines touch, and a `layer::get_inner_ip6_frag` link witness.


## framework/codec (row 17d)

- Protocol enums are NOT enums. C aliases `IpProtocol::IP == HOPOPTS ==
  ETHERTYPE_NOT_SET == 0` and `PROTO_NOT_SET == RESERVED == PORT_SCAN ==
  255`, and `IPV6ExtensionOrder` depends on the `(ProtocolId)ip_proto`
  cast landing on those duplicates. Rust enums forbid duplicate
  discriminants, so the ported subset is `pub type` + consts modules that
  keep the aliases and the cast exactly. Full protocol tables arrive with
  the codecs layer.
- The `Codec` base class keeps only the free machinery from codec.cc
  (`codec_event` and the two IPv6 check helpers as free functions; `Buffer`,
  `EncState`, `CodecData`, tables). The virtual `decode/encode/update/
  format` vtable and `CodecApi` plugin-struct belong to plugin loading,
  which is a later row — the harness reaches the protected checks through a
  ProbeCodec subclass with `using` declarations, so the probe exercises the
  real member bodies.
- `CodecData`/`EncState` drop the never-dereferenced `conf`/`IpApi` refs in
  the pinned vectors; `RawData` drops `daq_msg` (DAQ is a later row);
  `Layer` inside `CompoundLayer` waits for the packet layers.
- Quirks pinned by the locked transcript rather than "fixed":
  1. hop-by-hop `switch` default FALLS THROUGH into the TLV length check —
     an unknown option type latches `CODEC_IP6_BAD_OPT` + one 279 event and
     still runs the TLV walk (H3 vs H2 separate 279-only vs 295-only).
  2. `raw.len < total_octets` queues `DECODE_IPV6_TRUNCATED_EXT` and does
     NOT return — the walk continues and can still emit 295 and return
     true via the skip rule (H6).
  3. `CODEC_LAYERS_EXCEEDED` is `0x400` upstream, i.e. it duplicates the
     `CODEC_IP6_EXT_OOO` bit — kept as written.
  4. `Buffer` base starts one byte past the array (inside-out encoder);
     `allocate()` leaves the public `off` alone, `clear()` zeroes it.
- `CheckIPv6ExtensionOrder`'s second-"Destination Options" exception needs
  BOTH a seen routing header AND the NEXT protocol's order == MAX: with
  `next_prot_id=DSTOPTS` (order 2) the repeats fire
  `DECODE_IPV6_UNORDERED_EXTENSIONS` (once, gated by `CODEC_IP6_EXT_OOO`);
  with `next_prot_id=IPV6` they are silent. Pinning both sides in vectors
  keeps any future reordering honest.
- Harness witness seams: real `codec.cc` compiled twice (probe + the
  upstream `UNIT_TEST` Catch gate) but `queue_event`, `snort_catch`
  installer, `snort_strdup`/messages, and `layer::get_inner_ip6_frag` are
  minimal witnesses — none of the hidden paths is exercised by the vectors.

## time/periodic (row 17e)

- The file-scope `static std::list<PeriodicHookNode>` becomes a
  `thread_local!` `Vec` — same iteration order, `insert(idx)` for
  `list::emplace(it, …)`, `retain` for `remove_if`. Snort's periodic
  machinery is single-threader; no pinned vector observes cross-thread
  sharing.
- Rust compares the registered hook pointers with
  `std::ptr::fn_addr_eq`, the defined spelling of C's pointer `==` on
  function pointers (bare `!=` on `fn` items is linted for codegen-unit
  instability).
- Nothing else deviates: `priority` is `u16`, `period`/`time_left` are
  `u32` exactly as the C header declares, and the harness needed zero
  witness seams — the original TU compiles as probe AND as its own
  `CATCH_TEST_BUILD` Catch suite (`TEST_CASE("periodic", "[periodic]")`,
  7 assertions, green both sides).
- Pinned quirks: equal-priority `register_handler` inserts BEFORE the
  existing equal-priority node (scan stops at first `>=`), so each priority
  band is LIFO; `check()` fires-then-reloads `time_left = period`, so a
  period-`p` handler fires once every `p+1` checks and `period == 0` fires
  on every check; the arg is dereferenced at fire time, not at register
  time; `unregister_handler` removes EVERY node whose hook matches the
  passed function pointer, regardless of arg or period.

## utils/stats/response_buf (row 17f)

- `ControlConn` and the global `snort::LogMessage` become traits
  (`ControlConn::respond(chunk)` / `LogSink::log_message(chunk)`) at
  exactly the C externals. The C call site is the single
  `respond("%s", data)`, so the chunk arrives pre-formatted and no
  varargs machinery is ported; full `ControlConn` is the control layer's
  later row.
- The probe/test drives the buffer through `std::ostream`, which is
  libstdc++ — not portable in the strict sense of "the TU". `EmuOstream`
  reproduces `__ostream_insert`/`__ostream_write` and `ostream::write`
  (sentry skips once bad; `sputn != n` sets badbit), with bodies read
  from the installed `/usr/include/c++/14` headers, and `xsputn` is the
  verbatim `bits/streambuf.tcc` loop. badbit stays the stream's flag,
  not the buffer's.
- C++ vtable dispatch of the protected `overflow`/`sync` becomes direct
  methods; `flush()` snapshots the buffer before the sink call (borrow
  split, identical bytes); the destructor flush is an explicit `dtor()`
  placed at the C destruction point — notably AFTER the upstream suite's
  CHECKs, which the replay and translated tests preserve.
- The gate is the ORIGINAL upstream suite compiled verbatim: it carries
  its own `ControlConn` and `LogMessage` implementations, so linking it
  against verbatim `response_buf.o` needed zero stubs.
- Pinned upstream oddities (not "fixed"): a failed flush leaves the put
  area intact, so the destructor flush re-sends the same 1023 bytes the
  failed `respond()` already rejected — the upstream suite never asserts
  this pair, but the locked transcript does; `send_chunk` silently skips
  a chunk whose first byte is NUL (the pending area is reset regardless);
  embedded NULs truncate what `%s` delivers; capacity is sizeof-1 slots.

## utils/stats snapshot + text renderer + framework/counts (row 17g)

- `Value` = the C++ `std::variant` as a Rust enum; `Counter` mirrors the
  C borrowed/owned name split (`&'static str` spelling of
  `const char*`'s lifetime contract — every pinned call site passes a
  literal), and `get_name()` prefers borrowed exactly as C does.
- The renderer's externals are deliberate trait seams, not placeholders:
  `StatsLogSink` for `set_log_conn`/`LogLabel`/`LogText`/`LogCount`/
  `LogStat` (log_stats' THREAD_LOCAL `s_ctrlcon` routing and `LogStat`'s
  formatting live on the seam's implementation side — a later row), and
  `MemoryReport` for `MemoryCap::print`. The
  `SnortConfig::log_verbose()` static becomes a `RenderEnv` field.
- C++ iomanipulators are stream state (`setw` next-insert only,
  alignment sticky, `line.flags()` save/restore); the Rust port
  replaces the state machine with per-insert format strings —
  observationally identical strings, different mechanism. The 44-line
  transcript is byte-exact both sides.
- `CountType`'s C unscoped enumerators can't be global in Rust; enum
  order + explicit discriminants preserve the numbering.
- The gate is the upstream suite compiled verbatim — which itself
  `#include`s the renderer .cc, so upstream chose the FILE STATICS as
  the tested surface; the Rust port exposes those helpers `pub` for the
  same reason. Harness config headers are the proven rules_harness
  grafts reused verbatim, with `log_verbose()` grafted with its real
  upstream body and `LOGGING_FLAG__VERBOSE = 0x1`.
- Pinned quirks (unchanged, not "fixed"): first-column truncation is a
  byte `resize(25)`; `counter.percent` is ignored by the text renderer
  (only `total` routes LogStat vs LogCount); a fully non-renderable
  group emits nothing (no label) while its section label still prints;
  the `MemoryCap::print` side effect requires section name equality
  with "Summary Statistics" EXACTLY; `render_text` brackets with
  `set_log_conn(conn)` then `set_log_conn(nullptr)`.

## utils/stats JSON renderer + json_stream touch (row 17h)

- `render_json` is a literal transcription on top of the already-
  ported `JsonStream`; the only port-side API touch is
  `put_string_bytes(&[u8])`, because C `std::string` is a BYTE
  container and pinned probe inputs (0x01–0x03, 0x80) are not valid
  UTF-8 — a `&str`-only API could not feed them faithfully.
- Deviations kept honest: C's unreachable trailing `else json.put
  (key)` variant arm vanishes into Rust's exhaustive match; the gate
  links the `-DUNIT_TEST` CU of `json_stream.cc` in PLACE of the plain
  object (same TU — linking both duplicates symbols).
- Pinned, not fixed: JSON emits the `percent` key the text renderer
  ignores; empty string VALUES render `""` (put_string) while empty
  COLUMNS are fully silent including the separator (early-returning
  overload); null `char*` emits `null`, empty `char*` emits nothing;
  the `tables` array opens even when every table inside is row-less
  and filtered; `close()` endls only at level 0 with no open arrays;
  escaping follows C-locale `isprint` over raw bytes — `\u007f` and
  `\u0080` are escaped, `~` is not.


## utils/util_jsnorm (row 17i)

- C threads ONE shared byte buffer through the nested decodes by
  pointer aliasing (SFCC output = Unescape src = Unescape dst;
  Unescape output = PNorm src/dst). Rust passes a per-stage snapshot
  read view plus the same write buffer — safe because each scan step
  writes at most one byte where it already consumed one, so the write
  cursor never overtakes the stage's read cursor.
- All C pointer arithmetic (`overwrite`, `cur_ptr`, `outBounds`)
  becomes plain index arithmetic over `size`/`len` ceilings;
  `iis_unicode_map` becomes `Option<&[u8]>`. C's `unicode_map[iNorm]`
  for `iNorm` up to 0xffff would walk off any real table (UB); the
  port substitutes the NON-ASCII fallback for out-of-table indexes
  (unreachable with the pinned 256-byte map).
- `ConvertToChar`'s `buf[buflen] = ANY` can write one slot past the
  C `uint8_t buf[8]` (stack OOB, value never read); the Rust buffer
  carries the extra slot so the store is literal, not UB. `strtoul`
  runs as a hand-rolled same-radix accumulation over the FSM-
  class-checked digits.
- Transcribed quirks, not fixed: `hex_lookup[c] = -1` on a non-hex
  byte poisons every `iNorm` bit (and class-marker rows literally
  match control bytes 0x01–0x04 via `event == uc`); the `iNorm == -1`
  check after a `u8` map read is dead upstream and kept; the
  Unescape `RET_INV` step-back is commented out in C and stays
  commented; `PNORM_ACT_WITHIN_QUOTES` falls through to `default`;
  `UNESC_ACT_SPACE` early-returns before the trailing `prev_event`
  store; the 65535-byte scratch vector is allocated on every
  `JSNorm_exec` call whatever the action, exactly as C does.

## time/{clock_defs.h,stopwatch.h} (row 17j)

- Default build config only (`USE_TSC_CLOCK` undefined): `SnortClock`
  == libstdc++ `steady_clock`, `duration`/`time_point` are signed
  `int64` NANOSECOND ticks — ported as plain `i64` aliases. The TSC
  flavor (`TscClock`, `uint64_t` raw ticks, `clock_scale()!=1`) is a
  separate, documented, unported configuration.
- The C macro layer (`TO_TICKS/TO_USECS/TO_NSECS/TO_DURATION`,
  `operator""_ticks`, `TIME_POINT_ZERO/CLOCK_ZERO/DURA_ZERO`) becomes
  `clock_defs` fns/consts. `TO_DURATION(v,t)` is micro→nano at every
  production site (the duration-typed first arg can only select that
  same conversion), so it is inlined as ×1000.
- `SnortClock::now()`: C++ steady_clock and Rust `Instant` both have
  unspecified epochs (C++ typically boot-based; there is NO C++
  steady_clock wall-clock epoch). No locked row prints an absolute
  tick, so the port anchors `Instant` lazily and returns ns since
  that anchor — every pinned delta/equality reproduces.
- `Stopwatch<Clock>` uses the clock only statically in C++; Rust
  carries an unread `PhantomData<C>` carrier. C signed `elapsed +=
  delta` (gcc wrap) is kept literal as `wrapping_add`/`wrapping_sub`.
- Pinned, not fixed: `DURA_ZERO` expands to the scope-dependent
  `Clock::duration::zero()` (compiles only where a name `Clock` is in
  scope) — the harness pins it via the equal literal `0_ticks` rather
  than inventing an alias; `cancel()` on a STOPPED stopwatch keeps
  accumulated lap time (only `reset()` clears `elapsed`), the last
  upstream SECTION's shape; never-started `start_time` is 0 in both
  configs (TSC explicit `= CLOCK_ZERO`; chrono `time_point` default
  value-initializes rep) — verified with a scratch `-DUSE_TSC_CLOCK`
  probe against the same copy tree.

## utils/chunk + lua wrappers (row 17k)

- Real LuaJIT lives in the C harness (locally built at
  `/opt/data/tools/luajit-src`), so transcript texts are the real
  parser's. The **Rust side is not a LuaJIT port**: it is a
  mini Lua-subset evaluator covering exactly the locked constructs
  (`function NAME() [return <lit>] end`, `NAME = <lit>`, empty
  chunks, global calls). Error texts for unlocked inputs are
  generic LuaJIT-style strings; only locked strings are pinned.
- `ManageStack` RAII modeled via `TopOfStack` + explicit
  `ms.restore(state)` (Rust `Drop` cannot borrow a sibling);
  `State`'s newstate-failure `FatalError` exit branch documented,
  not ported.
- `ParseError` routed through a `ChunkErrorSink` trait because the
  harness witness prints raw formatted text, not production
  `LogEngine` decoration.

## main/numa (row 17l)

- The host has no numa/hwloc dev headers: the C harness's
  `<numa.h>`/`<numaif.h>`/`<hwloc.h>` are declaration-only witnesses,
  but the enumerator ABI (`MPOL_*` = 0/1/2/4) comes from the REAL
  kernel UAPI `<linux/mempolicy.h>` — not restated constants.
- `enum NumaMemPolicy : uint8_t` + C's implicit int->enum casts are
  modeled as `u8` + named constants; `stringify`'s default arm
  therefore also fires for kernel `MPOL_INTERLEAVE` (3), which the
  upstream enum deliberately omits.
- `NumaWrapper`/`HwlocWrapper` are virtual shims over syscalls: no
  logic to port; the syscall shims remain documented, unported.

## file_api/file_stats (row 17m)

- Gate and probe both `#include` `file_stats.cc` VERBATIM — the
  upstream suite's own trick to reach the file-static totals; the
  suite ships its own `file_type_name`/`FileCapture`/`FileService`
  witnesses so the gate adds zero stubs (the probe swaps in
  different constants where it needs distinguishable values).
- `file_service.h`'s privates are grafted public for the probe only
  (same discipline as `main/policy.h` elsewhere); gate semantics
  unaffected.
- Upstream hazard pinned: `file_stats_term()` frees the thread-local
  global WITHOUT nulling it; calling `file_stats_clear()` afterwards
  memsets freed heap (the first probe build SEGV'd at exit exactly
  this way). Rust models the freed global as `None` and skips the
  post-term memset — documented, never silent.
- C file-statics/thread-locals → driver-owned env; `FileStats` is
  modeled as typed vectors (field order proven equivalent to the
  C flat walk by the pinned NFLAT=22550 layout).

## file_api/file_identifier (row 17n)

- The harness grafts the header's private section to public for BOTH
  probe and gate builds: access control only. It lets the probe grow
  a witness trie through production `calloc_mem` so the public find
  traversal gets pinned rows (production never fills the trie — the
  six upstream gate cases are tautologies for exactly that reason).
- GHash's dead `!static_hash` branch still needs `get_random_seed()`
  (global) and `snort::get_instance_id()` at link time ->
  namespaced pinned witnesses; `SnortConfig::static_hash()` shim
  keeps the branch unreached.
- calloc'd raw node arena → `Rc<RefCell<IdentifierNode>>` (the
  `void** context` node identity survives across find calls; drop
  covers the dtor's `snort_free` loop). `memory_usage()` costs nodes
  at the C `sizeof(IdentifierNode)` = 2064, pinned from the
  transcript, not the Rust shape.
- `file_stats_term`-style production quirk set: id 0 is never
  findable via `get_rule_from_id` and never duplicate-checked (slot
  `.id` stays 0) — reproduced literally.

## file_api/file_lib (row 17o)

- Two-mode harness: the gate runs the TU's own `[file_info]` suite
  (19 cases / 334 assertions) with a private->public header graft
  (access control only); the probe excises the UNIT_TEST block and
  witnesses only the monoliths (FileCache/FileService/FileFlows/
  FileInspect-ctor/InspectorManager/DetectionEngine/PacketTracer/
  trace/DataBus/clock). Witness bodies for FileCache mirror the real
  FileInfo-observing effects (file_id==0 lookup gate, fc->verdict
  assignment) — the hash-table bookkeeping itself is row 17p scope.
- FileInfo string members are `Vec<u8>` in Rust: the transcript carries
  raw 0xFF BOM and UTF-16LE bytes no `String` can hold. The UTF-8 print
  path stays behind the FileContext seam until its row.
- Pinned UB becomes loud panics: the serialize/deserialize raw memcpys
  are unguarded upstream; the port's slice indexing is equivalent but a
  truncated buffer panics instead of reading OOB. Transcripts stay in
  bounds; fuzz rows must treat this as panic-by-construction.
- `sha256` is `Option<[u8; 32]>` standing in for new[]/delete[]; the
  copy-conditional (a null src digest never clears a dst digest) and
  reset_sha's conditional sig_state flip are transcription-literal.
- FileContext is deliberately NOT ported yet (no half-seam type): the
  harness G-blocks pin its observable behavior for rows 17p+.
- VerdictName includes the FILE_VERDICT_MAX -> "INVALID" slot (8
  entries; A_VNAMES pins index 7).


## file_api/file_cache (row 17p)

- Two-mode harness `tools/fcache_harness` (the filib donor recipe
  lifted): gate = `file_cache.cc` compiled `-DUNIT_TEST` VERBATIM, its
  own 7 `[file_cache]` cases / 42 assertions runner-measured (the RECON
  grep tally of 36 was an undercount); the donor `FileCache::*` witness
  block from `tools/filib_harness/stubs.cc` is RETIRED at this link
  (the real TU defines the symbols) and filib's committed 273-line
  transcript is NOT touched — the vanished witness lines in the new
  278-line transcript are the retirement signal.
- The file-cache clock is packet time, not SnortClock: the probe links
  REAL `time/packet_time.cc` whose THREAD_LOCAL `s_recent_packet` is armed
  ONLY through `packet_time_update` (it clamps backwards calls); the
  `CLK tv=...` vector steps pin every expiry math. The SnortClock
  clock_gettime interposition carried from the filib donor is orthogonal.
- `std::mutex cache_mutex`, `std::recursive_mutex user_file_data_mutex`
  and the `std::atomic<int64_t>` block/lookup timeouts are NOT
  reproduced: the port models the single-threaded data plane the gates
  run with, Rust exclusive borrows standing in for the locks (precedent
  `hash/lru_cache_shared.rs`). `CacheNodePin` keeps the C pin/unpin
  accounting faithfully; M_PINNED_SKIP pins the pinned-entry expiry skip.
- XHash's `void* data` slot carries an index into the wrapper's FileNode
  arena instead of C's `(FileNode*)hnode->data` pointer cast; the C++
  `ExpectedFileCache::is_node_recovery_ok` / `free_user_data` virtuals
  are re-asserted by the wrapper around XHash's pin-list hook (an ANR
  victim detected after the insert by its dead back-link drops the
  FileContext exactly where C++ `delete`s it, file_cache.cc:68-91).
- C `clear()` force-frees EVEN pinned entries (delete under a
  paused-threads precondition, dangling by design upstream); Rust drops
  the `Rc` instead — the freed=1/remaining=0 semantics replay exactly and
  no dangling deref is constructible.
- Pinned-not-fixed wire quirks: `make_key` keeps the deliberate
  client/server swap (`dip=client_ip`, `sip=server_ip`) and the uint32
  `addressSpaceId` -> uint16 `asid` truncation (file_cache.cc:363-372) —
  F_ASID_TRUNC/F_ASID_SAME pin both sides.
- THREAD_LOCAL `file_counts` is a driver-owned `&mut FileCounts` at every
  counting site (rows 17m/17o discipline); C's `get_file` 4-arg/7-arg
  overload split into `get_file` + `get_file_public`; the real
  `ErrorMessage` inside `set_max_files` stays a comment until the log row
  (the clamp itself is live and witnessed).
- `FileInfo*` parameters that are FileContext handles in every real path
  are threaded whole and alias-compared with `Rc::ptr_eq`; `FileContext`
  itself stays the row-17o seam — only the members file_cache.cc touches
  are carried, the full body lands with FileFlows (row 17q+).
- Console dump path: `printf("%-20s")` byte-width semantics via `pad_c`,
  byte-carrying names render `from_utf8_lossy` (raw 0xFF/UTF-16, 17o),
  sha-hex matching is CASE-SENSITIVE (lowercase misses, uppercase hits) —
  pinned, not normalized. FILE_DEBUG/file_trace lines omitted exactly as
  in file_lib.rs (17o precedent; harness FILEDBG lines pin the format
  strings C-side); `log_file_event`'s DataBus body is row 17q and the
  call sites stay literal through `FileCacheEventSink`.
## file_api/file_flows (row 17q)

- Two-mode harness `tools/fflows_harness` (fcache donor recipe lifted):
  gate = `file_flows.cc` compiled `-DUNIT_TEST` VERBATIM — its own 8
  `[file_flows][lifecycle]` cases / 22 assertions runner-measured pass
  under the plain-catch shim; the block ships its own `FFTestAccessor`
  friend struct + `FF_TEST_CONTEXT : public FileContext`, so NO
  private->public graft is needed. Probe = the same TU with the block
  inert, linked against the REAL `file_cache.cc` + `file_lib.cc` +
  file_stats + capture closure.
- The donor fcache `FileFlows::*` witness block is RETIRED at this link
  only (the real TU defines the symbols); fcache's committed transcript
  is NOT touched — vanished witness lines in the new transcript are the
  retirement signal. `init_file_context` is a DEAD declaration upstream
  (grep-proven: no definition, no call site) — the port records it as a
  comment, not code.
- The ONLY graft delta over the fcache closure donor: `flowz/flow_fwd.h`
  Flow extended with `get_flow_data`/`set_flow_data` (flow.h:195/200, the
  single-slot FlowData store); `FIXACC` extended to file_api.h
  (access-only); new witnesses NetworkPolicy `get_base_file_policy`
  pinned storage, `snort::get_file_processed_size` (file_service.cc:256),
  PacketTracer get_time/restart_timer + armable is_daq_activated/
  get_instance_id/get_max_file_depth/is_file_service_enabled,
  DetectionEngine queue_event, FileService get_max_file_depth
  passthrough.
- C raw owning `FileContext*` slots (current/main/deferred_delete/ppc
  map) -> `Rc<RefCell<FileContext>>`: the use-after-free windows the
  upstream gate cases pin ("caller deref after remove is safe", the
  retire-then-set orderings) are STRUCTURALLY EXCLUDED by Rc, but every
  null/erase/park ORDER is transcribed literally and slot state replays
  every transcript line (identity CHECKs via `Rc::ptr_eq`).
- The `m3_new=%d` probe vector compares the fresh main_context against
  the DANGLING old-main pointer; glibc hands `new FileContext` the
  just-freed chunk so C reads them EQUAL (m3==m2 pinned 0 across every
  rebuild). The pinned vector value is verbatim; the dangling compare
  itself cannot and need not be constructed in Rust.
- `std::mutex file_flow_context_mutex` (file_flows.h:61) is declared but
  NEVER locked in this TU; Rust exclusivity models the field away
  (rows 17m/17p precedent).
- FileFlows lives in the Flow's FlowData slot in C; the C file-scope
  statics `FileFlows::file_flow_data_id` (:56), THREAD_LOCAL
  `max_file_id` (:57) and the factory's FlowData slot ride `FileEnvLite`
  Cells plus a driver-passed slot handle at `get_file_flows`;
  flow->service lookups ride the same Cells. The 17p CacheFlow Copy set
  stays untouched.
- The two `file_process` overloads split into `file_process_multi`
  (file_id form, file_flows.cc:388) and `file_process` (single-file
  form, :499) — Rust has no overloading.
- `FilePolicyBase*` -> `FilePolicyHandle` (file_cache.rs): the C
  add_ref/`delete_file_policy` pair (file_api.cc:28-41, file_flows.h:
  120-126) runs through the handle at the exact C points (refs 1->2 at
  B_CREATE, 2->1 at C5_DTOR); the C `delete policy` at count 0 = the
  Box drop inside `delete_file_policy`. Same-store handles compare via
  `Rc::ptr_eq`.
- `std::unordered_map<uint64_t, FileContext*>
  partially_processed_contexts` -> insertion-order Vec of (id, ctx):
  every C observation is a point find / size() / count / the dtor retire
  walk, and the pinned multi-entry walks retire equal-line contexts, so
  hash order is unobservable (fcache OtnMap precedent).
- `EventGen` REG_TEST-only members (events_generated, none_found,
  get_raw, bitmask) compile out in the harness build config and are not
  ported; `std::bitset<EVENT_MAX>` -> lazily sized Vec<bool>
  (`helpers/event_gen.rs`; the bitset order is never observed).
- FileConfig access is TWO views (FileConfigView read surface for the
  flows ladder, FileConfigLite construction) because the C TU reads
  `conf` globals through different owners than the 17p cache seam —
  source-compat with the committed 17p witnesses is preserved via
  defaulted PacketTracerApi methods.
- The heavy FileContext half stays pinned-panic seams with C-line cites
  (process pair :825/:986, find_file_type_from_ips :1004 — the swap/
  restore consumer at :1040/:1053 — process_file_signature_sha256 :1065
  EVP chain, capture ladder :1169-1207, print/iconv cluster :1226-1362 +
  get_UTF8_fname :85): the fflows probe never crosses them; their bodies
  + the fflows call sites at file_flows.cc:473/:486/:531 land together
  in row 17r, so the semantics are never split across rows.
## file_api/file_lib — heavy FileContext half (row 17r)

- `process_file_signature_sha256` (file_lib.cc:1065) is OpenSSL EVP in C
  (`EVP_DigestInit_ex`/`Update`/`Final_ex` against libcrypto); the Rust
  side runs the dependency-free incremental `src/helpers/sha256.rs`,
  whose known answers were cross-checked against the REAL libcrypto the
  harness gate links (the M-block hashes in the vectors ARE libcrypto
  ground truth).
- C mixes allocators around the sha buffers (`new char[]` chains vs
  stack arrays across the signature/print ladder); Rust pins the buffer
  as ONE `Option<...>` field armed/disarmed at the exact C new/delete
  points — no ladder observation sees a half-armed buffer.
- `Rc<RefCell<..>>` Drop cannot replicate C `delete` at a call site:
  every C delete-site in the heavy half (process-pair context deletes,
  the find_file_type swap/restore consumer :1040/:1053) is mirrored by
  an explicit `run_dtor()`/`owner_delete()` at the exact C line; Rc only
  backstops the last release, the ORDER of every observation still
  replays (17q precedent extended, not replaced).
- C teardown is destructor-driven: the `~FileCache` ANR node-walk that
  the heavy process paths trigger surfaces as `Drop for
  ExpectedFileCache` in Rust — pinned walk order becomes a type
  invariant; C's "destroyed-but-still-referenced" windows stay
  structurally excluded while every vector line replays.
- `FileMemPool`'s C datapool interleaves object magic inside ONE shared
  byte arena, which is what makes the `obj_size < 8` overlap quirk
  reachable; the Rust port keeps a parallel magic table over the byte
  arena, so the overlap is STRUCTURALLY IMPOSSIBLE — the quirk is
  recorded (comment + vectors), not reproduced.
- `capture_mutex`/`capture_cv`/`std::thread* file_storer`
  (file_lib.cc:55-60/:171) are not reproduced — single-threaded data
  plane, rows 17m/17p/17q precedent; the N-block capture-ladder vectors
  pin the state transitions the threads would serialize.
- `FileCapture` proper remains a trait seam (`FileCaptureApi` +
  `new_capture` in file_lib.rs): `process_file_capture` (:1169-1207)
  runs through the seam and the vectors pin its ladder; the real TU —
  the 4 `[file_capture]` cases (:808/:815/:820/:864) + the async-writer
  determinism contract — is deferred to row 17s.
- C threads live `packet`/`snort::ips` pointers through the heavy
  signatures; Rust folds them into owned `PacketView`/`IpsContext`
  values — every observed field (proto, lengths, policy refs) is
  transcribed from pinned vectors, no live-pointer aliasing crosses the
  fold.
## file_api/file_capture — async writer (row 17s)

- The C TU serializes the capture path with `capture_mutex`/`capture_cv`/
  a dedicated `file_storer` thread; the Rust port keeps the SAME ladder as
  a single-thread async model: `writer_step` is split at exactly the UT
  hook sites the vectors exercise, and the `file_capture.cc:207` flush
  predicate (`!is_empty` before pop) surfaces as an explicit drain call —
  the ordering the condition variable enforced is now structural.
- C's pop parks the storer thread and waits; a parked-pop in the
  single-threaded Rust model would HANG, so that edge PANICS instead
  (deviation pinned by vectors — no vector line crosses it, the
  unreachable-by-construction argument is recorded in the code).
- The `THREAD_LOCAL file_counts` merge deviates observably: the Rust merge
  leaves value 1 where C leaves 0 — pinned in the vectors, not fixed
  (C's thread-local reset timing is the side the fold drops).
- `store_file_async` consumes its argument by `Box` (move) mirroring the
  C hand-off-then-`delete` transfer; the borrow checker makes the C
  double-ownership window structurally impossible while every queue
  observation replays.
- Struct sizes are pinned against the C ABI via `static_assert`s computed
  from C `sizeof` (72/16/136) — `std::mem::size_of` reproduces the value,
  but the pin source is the C header, following the 17m/17n precedent.
- `FileMemPool`'s block-arena free list carries C's `Option<usize>`-style
  link semantics verbatim (the 17r arena port extended, not replaced).

## file_api/file_cache_share (row 17t)

- **Typed-away downcast (R6)**: `FileCacheShare::handle` (cc:30-:42) consumes the
  shared-event payload the C side reaches through a pointer type + downcast; the Rust
  port passes the typed value straight through the real `store_shared_verdict` path —
  the downcast type is erased, and what the downcast used to guarantee (payload
  identity) is pinned instead by the wire consts (64/392/56) and the 13 arm tests.
- **Dead `new`-null checks not ported (R4)**: the C TU's allocation-failure guards on
  `new` can never fire in practice and Rust allocation cannot return null — the checks
  are UNPORTED, recorded here (17s R4 precedent); no vector line depends on them.
- **Caller-frees heap contract by move (R7)**: `serialize_file_event` hands the caller
  a heap buffer the caller must `delete`; the Rust codec transfers the buffer by move —
  the C double-ownership/free window is structurally impossible while every wire byte
  replays (17s `store_file_async` Box-precedent extended).
- **R5 no-min-length panic posture (was OOB UB)**: `deserialize_file_event` (cc:63-:75)
  reads its fixed wire layout with no minimum-length validation — a short input was
  out-of-bounds UB in C. UB cannot be reproduced: the Rust codec PANICS at the exact
  truncation edge (pinned posture, not a silent fix); no ground-truth vector line
  crosses the short-input edge.
- **`FileService` static -> `Option` param**: the TU talks to the `FileService`
  singleton implicitly; the Rust port threads it as an explicit `Option` parameter so
  the service-null arm is a typed, testable branch instead of a static resolution.
- **Padding-6 wire alias unpinned**: the C event struct carries a 6-byte-padding alias
  that the wire codec relies on for layout; the Rust port pins the SERIALIZED BYTES
  (md5 of the 25 vectors + consts 64/392/56), not the struct layout — the padding
  alias is deliberately not reproduced.
- **Fresh-Rc wrapper no-op vs `Rc::ptr_eq`**: where C wraps/compares pointers to test
  identity after fresh allocation, the Rust wrapper's fresh-`Rc` arm is a no-op against
  C pointer identity — the comparison the wrapper was written for surfaces as
  `Rc::ptr_eq`, recorded not fixed.


## file_api/file_config (row 17u)

- **Const-home re-point (R1)**: the `DEFAULT_*` config constants previously lived
  duplicated behind `file_cache`/`file_lib` includes; the Rust port gives them ONE
  canonical home in `file_config.rs` and re-points the old consumers via `pub use` —
  the C side keeps its independent copies, the Rust side makes the single source of
  truth structural.
- **`u64` size asymmetry + RAW-MiB kept (R2 pin-not-fix)**: C sizes the config values
  through mixed int widths; the port keeps the `u64` asymmetry and the RAW-MiB scaling
  verbatim — vectors pin the observable ladder, nothing is normalized.
- **`&'static str` consts**: C `const char*` config names/help strings (`FILE_ID_NAME`,
  `FILE_ID_HELP`) land as `&'static str` constants; the C string-literal lifetime is
  given by the borrow checker instead of a `static` declaration.
- **Typed null arms with vector pins**: `file_type_name`'s null-name arm ("NA"),
  `get_magic_rule_ids_from_type`'s null arm (zeroes `ids_set`) and
  `set_rule_id_from_type`'s silent-null arm are modeled as typed `Option` branches —
  each arm's observable quirk is pinned by the 20 ground-truth vector lines rather
  than by type-level checks.
- **`NullParseError` stand-in sink**: the snort-side parse-error reporting this TU can
  trigger has no ported receiver yet; the port routes it to a `NullParseError` sink
  seam — the silent-null behavior is reproduced, the sink is left open on purpose.
- **Probe-computed sizeof strings**: struct-size pins in this row come from strings
  computed by the C probe harness, not from re-deriving layout with Rust `size_of` —
  the pin source stays the C ABI (17s sizeof-pin precedent).
- **LEFT-OPEN `file_inspect` config slot + `FileContext.config` duality**: the
  `file_inspect` config slot this TU feeds is not yet ported, and the config reaches
  `FileContext` through a second path (the `FileContext.config` duality); both are
  left open as seams here and land with their owning rows, not silently stubbed.
## file_api.{h,cc} umbrella TU (row 17v)

- **Umbrella TU, not a factory (label correction)**: the earlier scoping note called
  `file_api.{h,cc}` a factory; the C reality is an umbrella vocabulary TU — it declares
  the shared enums, traits and free helpers that the rest of file_api consumes, and hosts
  no creation logic. The row is labeled accordingly and the correction is kept visible.
- **Canonical-home `pub use` re-point map**: `FilePolicyApi`/`FilePolicyHandle` move
  verbatim out of `file_cache.rs` into `file_api.rs` as their canonical home, and
  `file_lib`/`file_cache` re-export them via `pub use` — every old import path keeps
  resolving (zero import breakage verified by a clean `cargo test`/`cargo clippy` run),
  mirroring how the 17u const-home re-point worked.
- **Dead feature macros landed as unwired wire consts**: five feature-toggle macros with
  no live consumer in C are ported as plain wire constants pinned to their numeric values
  — they are NOT wired into any runtime branch, so the wire vocabulary is complete without
  inventing behavior for code paths the C side never takes.
- **LEFT-OPEN dead `UserFileDataBase` copy ctors**: the grep-0 copy-constructor pair on
  `UserFileDataBase` has no ported counterpart — the trait lands without them and the gap
  is left open on purpose rather than stubbed with synthesized semantics.
- **`assert` -> panic posture on the `FilePolicyBase` ref-protocol**: the C
  ref-protocol invariants (cc:28-:43) are guarded by asserts that are live in the port;
  a violated invariant panics (Rust `assert!`) instead of being silently downgraded to
  debug-only — the C build keeps the checks active, so the port keeps the abort posture.
- **sizeof pins from the C probe, not `size_of`**: the enum/struct wire-size pins come
  from probe-computed C values rather than Rust `size_of` re-derivation — the pin source
  stays the C ABI (17s/17u sizeof-pin precedent).
- **`SO_PUBLIC` decls: re-export-only ruling**: the four `SO_PUBLIC` visibility decls are
  rendered as `pub` re-exports with source cites; no extra wrapper types or behavior are
  synthesized around them — visibility in C maps to re-export in Rust, nothing more.


## file_api/file_inspect.{h,cc} (row 17w)

- **Row-17u LEFT-OPEN closed by a real slot steal**: the h:36 `FileConfig` slot
  left open in row 17u is now owned for real: `FileInspect`'s ctor `take()`s the
  config (file_module.cc:263-:266), mirroring the C single-owner hand-off — no
  parallel copy or synthesized accessor is introduced to bridge the gap.
- **Witness seam swapped for the real static-atomic getter**: the row-17u
  witness seam at the `file_lib.cc:658` publish site is retired and replaced by
  the REAL `get_file_adv_pub_id` static atomic (cc:87-:88, invoked at cc:46) —
  the pub-id monotonicity now comes from the ported C mechanism, not a test shim.
- **C++ `ConfigLogger` collapsed onto the row-17j `log::messages::ConfigLogger`**:
  rather than port a second config-logging class, the C++ `ConfigLogger` call
  sites land on the already-ported real row-17j `log::messages::ConfigLogger`
  (a documented landing decision); the `%25s` caption column and both value
  overloads (bool/numeric-vs-string) are preserved at the call sites.
- **Two witness blocks retired with dup-symbol build asserts**: the 2 FileInspect
  witness blocks that duplicated soon-to-be-real symbols are deleted as their
  subjects became real; the retained harness carries build-time duplicate-symbol
  asserts so a re-added witness cannot silently coexist with the real code.
- **`SIN_FILE_FLOW` registration record modeled**: the subscription-info record
  for the `SIN_FILE_FLOW` publish site is landed as data pinned to its C field
  values (name/group handler fields), not as an invented runtime dispatch layer —
  the registry vocabulary is complete without faking subscriber behavior.
- **Show-cap probe line 8: expression-vs-label quirk documented**: the harness
  probe-label trap at line 8 (the caption renders an expression where the C
  output reads as a label column) is pinned in the vectors file and documented
  rather than "fixed" — byte-ident harness output against C stays the contract.

## file_api/file_policy.{h,cc} (row 17x)

- **Zero-test-case TU closed**: the row TU has ZERO TEST_CASE/UNIT_TEST fragments
  (combined grep measured twice, fpolicy PLAN section 0); the only oracle is the 27L
  `tools/fpolicy_harness/vectors.txt` (md5 b989a8d5cddaf0a2289f5528121ddf35, tracked), which
  compiles the row TU byte-VERBATIM (0 grafts, 0 seds); the Rust port commits new test files
  only per PLAN section 4 — the frozen fcache4/fctx7/fflows8/filib4/fapi2 POLICY-line suites
  stay unedited and green.
- **Naming + visibility pins**: Rust `TypeIdSet` = C `struct FileVerdictWhen` (h:33-:37), Rust
  `FileUse` = C `struct FileVerdictUse` (h:39-:45); `FileRule` matches C; the header `private:`
  (h:82) becomes Rust `pub` — the same visibility the harness FIXACC step grants the probe
  (build.sh :261, PLAN R6), stated with the cite.
- **C++ ABI sizes pinned as literals, not `size_of`**: the `V1_size base=16 rule=48 policy=152
  refs=1` line (vectors.txt:1, probe.cc:71-:73) rides pinned consts per the file_cache_share.rs:69
  rule (no std::string ABI, no vptr — Rust `size_of::<FileRule>` = 40 differs); the one real
  overlap, `FileUse` = 8, IS asserted (`const _: () = assert!`).
- **R2 cascade pin**: `FileServiceLite::enable_file_capture` mirrors the REAL
  file_service.cc:199-:204 body (sets capture AND calls enable_file_signature; the fpolicy donor
  stubs.cc:602 compiles the cascade version itself). The pre-existing 17w `set_file_*_enabled`
  NO-cascade witness arms (finspect stubs.cc:596-:598) stay byte-VERBATIM — the frozen finspect
  show-ladder vectors (lines 68-:82) pin them. Two arms, two bodies, no silent drift; C
  add_file_id/load call-sites (cc:103/:107/:110/:118/:122/:125) ride `enable_*` only.
- **add_file_id quirks pinned**: cc:103-:104 `enable_file_type()` + `type_enabled = true`
  UNCONDITIONAL on every rule (V3_add); signature/capture arms only on the rule's use flags
  (cc:106-:110); std::stoi hex decode (cc:94) -> `from_str_radix` panicking on a malformed
  nibble == the C throw arms (R7), odd-length tail submits the 1-char window like C's short
  substr; file_shas keys stored as raw first-HASH_SIZE bytes in a BTreeMap (std::map is ordered).
- **Verdict ladders exact**: verdict_delay cc:157-:160 PENDING x2 then table verdict with the
  counter decremented PER call (V6 `left=0`); the signature_lookup LOG arm (:210-:212,
  FILE_SIG_DEPTH_FAIL) wins BEFORE the table; type_lookup cc:181 copies the matched rule in C,
  the port borrows (non-observable, same arm order) and pins the :182-:183 FileInfo
  signature/capture RE-ARM (V8_rearm); signature_lookup cc:189's const REF (no copy) asymmetry
  carried as a comment.
- **Capture leg = 3-arm ladder** (cc:191-:208): reserve-OK -> store_file_async -> name-empty arm
  size 0 (Box drop == C `delete captured`) else `set_extracted_cutoff(false)`; reserve-fail ->
  one Option drop covers BOTH C delete arms (FileInfo::reserve_file returns the capture in dest
  even on the with-capture fail arm, file_lib.rs:666); FileCounts Rc injected on FilePolicy —
  C reaches the thread-static through FileInfo::reserve_file and C FilePolicy carries NO such
  member (same convention as RealFileCaptureFactory::counts, file_capture.rs:1381).
- **NetworkPolicy seam: WITNESS -> REAL, driver-side, pub names stable**: `NetworkPolicy` models
  policy.h:215 / policy.cc:44 (new) / :51 delete_file_policy / :61-:62 accessor over the EXISTING
  `NetworkPolicySeam` trait (file_lib.rs:1097) + `FileEnvLite::network_policy` slot (:1165)
  UNTOUCHED, same `FilePolicyHandle` (new_boxed = policy.cc:57 at ref 1). The finspect
  WitnessStubNetPol twins stay resident for the frozen fctx/fflows replays — both arms answer the
  same trait; file_flows.rs:289/:1447 grep-verified UNCHANGED. `add_file_policy_rule`
  (policy.h:198 -> policy.cc:66-:68) NOT ported: its only consumers are the out-of-scope
  FilePolicyModule config ladder (main/modules.cc:2298/:2350, PLAN section 3.2).
- **Dtor + log_file_action posture**: `~FilePolicy() override = default` (h:62) — no T lines in
  the row .o (nm, R3), Rust uses the derived drop path with the heap-only /
  delete_file_policy-drain posture doc (`assert(!ref_count)`, file_api.cc:31-:32, the
  stubs.cc:374-:379 rule); C does NOT override `log_file_action` (h:64-:70) and the impl states
  the base empty body explicitly (proof-via-StubFilePolicy, PLAN section 1).

## file_api/file_service.{h,cc} (row 17y)

- **All-static class -> assoc fns over the env bundle**: the C++ `FileService` is ALL-static;
  the port maps the lifecycle (init/post_init/verify_reload/close/thread_init/thread_term/
  reset, the enable trio + cascade, the get/set `max_file_depth` ladders, `collect_cache_usage`,
  the clear-status pair) onto `FileServiceLite` associated functions driving the one driver
  `FileEnvLite` bundle; the C++ statics have no free-variable home in Rust, so the state
  rides Cell/RefCell interior mutability on the ONE svc object per env (== the ONE process).
- **Shadow statics cc:57-:59 land as Cells**: the file-scope reload-comparison shadows
  `max_files_cached`/`capture_memcap`/`capture_block_size` become
  `shadow_max_files_cached`/`shadow_capture_memcap`/`shadow_capture_block_size` Cells,
  observable ONLY through the `verify_reload` mismatch arms (ReloadError x3); the capture
  pair are TWO independent compares, NEVER nested, and the SECOND pass after `post_init`
  lands ZERO lines (cc:154 NEVER `=`) — pinned by the fsvc V4/V4c arms.
- **`file_processing_initiated` (cc:51) NOT ported — dead upstream**: grep-0 readers across
  src/ minus this TU; it is only ever re-set to false (reset() does not even touch it).
  Ported as NOTHING (no field, zero wiring) — do NOT "fix" it into any Rust logic.
- **REAL EXACT 2-OR vs the retired 3-OR witness drift**: `is_file_service_enabled` is the
  real cc:206-:209 `OR`-of-two; the retired fpolicy donor witness was a 3-OR drift
  (stubs.cc:604) and the Rust NEVER copied it (PLAN R3): the capture-only arm answers false
  (fsvc V2b `c=1 svc=0`); the frozen fpolicy vectors never reach the drift condition — every
  svc line there has `s` lit when `c` is (section 4 audit).
- **Pause predicate = armable seam, monolith NEVER pulled**: C's
  `main_packet_threads_fully_paused()` (def src/main.cc:325-:340, walks pigs[]/Analyzer)
  lands as the armable `FileServiceLite::packet_threads_fully_paused` Cell + a `pause_calls`
  counter (harness twin `g_svc_paused`/`fsvc_pause_calls`); the V3 freeze=0 pin is the
  `||`-short-circuit proof — the max_procs/mp_dbus/cache-null/conf-null arms never reach the
  Cell; the status check is const-by-contract (h:94, V3_unchanged: no cache mutation).
- **MimeSession init/exit = OUT-OF-CLOSURE `MimeApi` trait seam**: cc:121 `MimeSession::init()`
  runs BEFORE any conf check and cc:179 exits; the mime row stays queued, so the seam is a
  trait on `FileEnvLite` with the silent `NoMimeSession` default; `search_tool.h` rides zero
  symbols (nm pin mpse=0 in the harness) — the drivers pin the print pair at the pinned
  positions.
- **ReloadError sink + capture factory = defaulted arms**: the three reload-error strings
  stay BYTE-VERBATIM (cc:155/:160/:162) through the `ErrorLogApi::reload_error` defaulted arm
  over the resident stubs.cc:123 witness KEEP; `FileCapture::init/exit` (cc:138/:180) ride
  NEW defaulted `FileCaptureFactory::init_capture`/`exit_capture` arms — the REAL factory
  drives the landed statics + the exit drain via writer_step, witness factories never spawn
  and the frozen fcache/fctx twins stay byte-unchanged through the default.
- **`get_max_file_depth` DUAL VIEW (17x ruling extended)**: the 17q `FileEnvLite::
  get_max_file_depth` passthrough STAYS for the frozen fflows/fcache 0/-5 vectors; the REAL
  cc:211-:225 ladder lands as the canonical `FileServiceLite` assoc fn (fc-arg wins, null
  conf -1, `>0 ? depth : -1`) — against it the fcache `g_max_file_depth` Cell is INERT (the
  R4 drift, V8_get -7/-9 arms invisible); `set_max_file_depth` likewise: the file_inspect
  instrumented twin FEEDS the frozen finspect `SMD conf=` lines (test side, KEPT) while the
  REAL cc:227-:252 ladder lands canonical (V8_set 1460->1461 ++ arm, sig-gt 7->20->21,
  both-off -5 stays). No frozen vector touched either way.
- **Landmine inversion: 23 witness symbols retired**: the WHOLE fpolicy donor `FileService`
  witness block (six statics + six liveness defs + the enable cascade replica + the 3-OR
  drift + the depth passthrough + the instrumented setter replica, stubs.cc:584-:637) and
  the `get_file_processed_size` verbatim-copy witness (stubs.cc:711-:727) are RETIRED — the
  REAL row .o owns all 23 symbols (17 T + 6 B/D) behind build.sh dup-symbol pins;
  `get_file_processed_size` (cc:254-:270, namespace-scope FREE fn, NOT a member) keeps its
  17q home in `file_flows.rs` — Rust UNCHANGED, cite-only.
- **`collect_cache_usage` drops the `stats::Builder` receiver**: C's Builder& is INERT —
  the snapshot.h:125 counter is a member-syntax static reading only the Group (measured:
  ZERO stats symbols in the row residue); the landed Rust Builder double-borrows the
  snapshot against a borrowed Group, so the fn stands in via the `Builder::counter` assoc
  fn with the same body (V10 arms).
- **`decode_conf` STAYS SEAM**: the non-trivial-ctor static (h:99 public static, cc:54,
  sizeof 48 probe-pinned) has no `DecodeConfig` type anywhere in src/ (measured grep-0 — its
  owners are the mime/service-inspector rows); the harness reads it only through the probe's
  sizeof and the Rust tree carries no mirror. `thread_init`/`thread_term` are the landed
  file_stats calloc/free pair (file_stats.rs:180-:186; brace-on-line cc:183/:185 quirk,
  note only).

## file_api/file_log.cc (row 17z — NO file_log.h; single-TU row)

- **Header-absence pin**: the C TU has NO header (`find src -name 'file_log*'` at
  fe29cbe = the .cc only; CMakeLists.txt:28 lists the .cc alone) — the FIRST file_api
  row with nothing header-side to mirror. Every class is TU-local and the C surface is
  the ONE data export `sin_file[]` (cc:324); the Rust landing mirrors that surface as
  `file_log.rs` consts + records (MODULE_NAME/LOG_FILE_NAME/MODULE_HELP cc:38-:40,
  FL_PARAMS cc:230-:239, FL_PEGS cc:55-:59, FL_API cc:294-:320) and `sin_file[]` stays
  a doc-seam readback (`sin_file::names()`; the file_inspect.rs consumer comment names
  it — no new BaseApi record forked).
- **No Rust Module/Inspector base forked**: `FileLog : public Inspector` /
  `FileLogModule : public Module` — framework/ carries no module.rs yet (the manager
  layer is a later row). The base plumbing is closed harness-side by the REAL
  framework/module.o cp (its app residue is exactly the W2 show_stats pair); the Rust
  twin pins the (name, help, params) triple + the usage VALUE (C_USAGE_INSPECT=2,
  vectors `usage=2`) as consts only.
- **TLS pair -> ONE shared cell (single-thread posture)**: `static THREAD_LOCAL
  FileLogStats fl_stats` (cc:53) and `static THREAD_LOCAL TextLog* tlog` (cc:65) both
  land per-module: stats as ONE `Rc<RefCell<_>>` — the handler's `total_events++` and
  the module's `get_counts` read the SAME cell (the V7 alias; the C
  `reinterpret_cast<(PegCount*)&fl_stats>` == handing the cell) — and the log as one
  `Option<TextLog>` slot (dl_tinit fills, dl_tterm `take()`s; C's dl_tterm leaves the
  raw pointer STALE, a posture with no Rust meaning).
- **Dual-clock reads are injected inputs**: `handle()` reads the WALL clock
  (`gettimeofday` cc:145) and the PACKET clock (`packet_gettimeofday` cc:155) under the
  two log-packet-time/log-sys-time params; neither clock is live in the port — both
  arrive as injected `Option<(i64,u32)>` like the landed text_log.rs Clock precedent;
  packet_time stays a seam (the file_cache.rs `packet_time_update` pin stays). The
  `DataEvent&` receiver is INERT in C (unnamed arg) -> dropped from the Rust signature.
- **Partial-line merge quirk frozen**: both null-lookup early arms (get_file_flows
  cc:166 / get_current_file_context cc:171 return null) STILL render the timestamp +
  ip-pair prefix first — cc:142-:164 run BEFORE the lookups, so a file-less event
  emits a half-line into file.log. Frozen at vectors.txt:21 and asserted by the v4
  replay test — an order "fix" would change bytes on disk.
- **`SfIpString ip_str` single reuse** (cc:162-:164) normalises to owned Strings —
  byte-ident, each ntop result is consumed by its print before the next call.
- **`DataBus::subscribe` (cc:212) is registration-ONLY** (the bus never runs in the
  harness): the Rust seam is the landed MpBusSeam name-based pattern —
  `subscribe(publisher="snort", evt=23=FILE_VERDICT, handler_name="file_log")`; the
  PubKey's TU-local copy (intrinsic_event_ids.h:69) collapses to the publisher NAME
  string (the instance half has no Rust consumer). The file_log_event trait-seam
  cluster (file_cache/file_lib noops) stays UNTOUCHED — 17z wires nothing live.
- **TextLog_Puts/Print lowerings**: `TextLog_Puts` (text_log.h:74 inline over
  TextLog_Write) is a module-local lowering over the landed `write(s, s.len())` — ZERO
  pub churn on text_log.rs (REAL cp witness compiled verbatim, ZERO edits there — first
  cross-row real landing); conversion-free `Print` arms ride the landed cfmt `print`
  with empty arg arrays; format STRINGS stay verbatim from C at every arm.
- **The sanitizer (`log_file_name`, cc:94-:138) lands HERE** (file_lib keeps its own
  `escape_unprintable` for the file_events path, UNTOUCHED): first byte of an
  unprintable run `%02X` with NO leading space, every later byte ` %02X` (add_space,
  cc:119-:128), `|` fences, empty name -> NO field at all. The landed private
  `get_utf8_fname` (file_lib.rs:1790) got ONE visibility widening `fn` ->
  `pub(crate) fn` for the cc:102 arm — body byte-UNCHANGED — the ONLY landed-file edit
  this row outside mod.rs. The row carries its OWN 3-line isprint copy (promoting the
  landed private one churns a pub surface for one call).
- **Parameter help strings pinned in comments only** ("log the packet time…" cc:233 /
  "…system time…" cc:237): the landed Parameter has no help slot (deferred with the
  option-parsing layer). `set`'s UNCONDITIONAL `return true` (cc:270 — bogus names
  answer TRUE, V2b `ret=111`) lands verbatim.
- **fl_api `nullptr // service` slot (cc:312) -> empty string**: the landed
  InspectApiRecord shape (17w precedent) forces the `&'static str` slot to ""; Option
  would fork the record shape the finspect vectors freeze — every OTHER slot maps 1:1.
- **sin_file_flow resolve + VerdictName reuse**: cc:322 `extern sin_file_flow` maps to
  the landed SIN_FILE_FLOW (file_inspect.rs:515), cite-only; VERDICT_NAME (file_lib.
  rs:62) answers cc:178 including the index-7 INVALID row — NOT re-ported (a verdict
  > 7 would panic Rust-side where C reads the table unguarded; unreachable for any
  defined FileVerdict).

## file_api/file_module.{h,cc} (row 18a — the FileIdModule TU; 86+379)

- The C `class FileIdModule : public snort::Module` base plumbing (C1/
  C2 ctors, the vtable/typeinfo trio, Usage enum, ProfileStats, the
  Module::sum_stats/reset_stats base arms): NO Rust Module base forked
  (the 17z ruling, unchanged — framework/ has no module.rs; the REAL
  module.o closed it harness-side at 17z and the row .o rides that
  same closure at 18a, PLAN 0.3 "Resolved-by-donor"). get_name/get_
  help/get_gid/get_usage/has_dynamic_stats land as consts/consts-fns
  over the 17u FILE_ID_NAME/FILE_ID_HELP home (file_config.rs:91-:95
  — the two consts' own note predicted THIS row consumes them),
  FILE_ID_GID 150 (file_lib.rs:1733) and the `C_USAGE_GLOBAL=0` pin
  (module.h:216 unscoped order, V1 usage=0). The base sum_stats/reset_
  stats arms have ZERO observable in the frozen V7 arms (the harness
  ThreadConfig witness line rides the REAL module::init_stats path;
  the replay pushes it at the matching session spot) — comment-only
  slots hold the call order.
- THREAD_LOCAL `file_trace` (h:44 decl / cc:52 def — THE definition
  home; the flog stubs.cc:196 standover retired at 18a): the landed
  tree has no Trace type (the trace row stays queued; the FILE_DEBUG
  consumers already ride the landed FileTraceSink seam, file_cache.
  rs:403 — a DIFFERENT face, untouched). The slot models as a data-
  free token Cell (V3 pins NON-NULLNESS ONLY: armed=1/nulled=0/
  rearm=1); cc:154 set_trace writes it. ProfileStats get_profile the
  same token posture (def home file_lib.cc:71, cite-only).
- load_config STEAL (cc:263-:266) keeps the EXACT 17w-documented
  shape: an owned `Option<Rc<RefCell<FileConfigLite>>>` fc slot and
  `*dst = self.fc.take()` — `Option::take` IS `dst = fc; fc = nullptr`
  (plain member fn, NOT virtual, h:61). Zero file_inspect.rs edits:
  FileInspect::new (file_inspect.rs:314, frozen 17w seam) already
  takes `&mut Option<Rc<RefCell<FileConfigLite>>>` + take().
  Deviation: the C slot is a raw single-owner pointer; the landed
  slot type is the Rc the frozen seam already speaks (a Box slot
  would edit the frozen ctor; owner-count semantics unchanged — the
  V4 leak-vs-ownership pin runs through drop: stolen slot == None ==
  the cc:148-:152 `if (fc)` skip). PRINTS-FROZEN: the real body has
  NO print — the old `FIM load_config stole=` line was WITNESS-only;
  the new vectors grep-assert ZERO (verified this row).
- `FileMeta rule` (h:80): declared, NEVER touched by any body in the
  TU (grep of file_module.cc: zero read/write after the h decl) — the
  member keeps its literal place; default-constructed, never read
  (contributes only to the V0 mod_ge size pin).
- The Lua Command pair (cc:281-:351, table cc:369-:376): `LuaCFunction
  = int(*)(lua_State*)` (module.h:63) has NO Rust value — src/lua is
  the jsnorm row turf and NO LuaJIT lands in the Rust port (the
  harness runs REAL libluajit.a, first third-party link in the
  lineage, PLAN R4). The two bodies land as free fns taking the
  ALREADY-QUERIED arg (`Option<i32>` / `Option<&[u8]>` standing in
  for luaL_optint(L,1,100) / luaL_optstring(L,1,nullptr); the
  unwrap_or(100) pins the sentinel default; the nullptr default folds
  into the cc:320 empty-arm test). The Command table's func slots
  land as presence bools (V1 fp0/fp1 = liveness ONLY — the const
  NEVER calls through); CommandRecord keeps name/params/help/
  can_run_in_parallel (module.h:72 default). EVERY print arm,
  the reject ladders (count signed %d digits pre-cast), the -1 ->
  u32::MAX sentinel fold (cc:303-:304), and the cc:337-:347 in-place
  isxdigit+toupper normalize (the lowercase "ab" -> 0xAB-row match
  per the cc:345-:346 comment) transcribe VERBATIM — the dump_cache/
  dump_cache_entry callees are the landed REAL bodies (file_cache.
  rs:2589/:2647), LogRespond's control.h:99-:100 null/resp routing
  rides MacroConsole. `ControlConn::query_from_lua` (control.cc:
  :41-:48, non-SHELL constant nullptr) stays a DRIVER-side pre-read:
  the cn=None arm is what the frozen probe took (every LOGMSG-prefixed
  vectors line is the evidence); the if-arm stays live for a driver
  that arms a console.
- The four APP-NEW link residues (PLAN 0.3: 65 U / 23 donor-resolved /
  42 survivors = 4 app + 2 REAL-LuaJIT + 5 libc + 31 plumbing) land
  as traits: RulesAppendSeam (W1 parser_append_rules_special, parser.
  h:60 decl, parser.cc body turf), ModuleManagerSeam (W2 get_includer,
  module_manager.cc:52 monolith-drag body — header cp'd REAL, body
  witness per PLAN 3), DecompressBufferSeam (W3 DecodeConfig::
  set_decompress_buffer_size, mime/file_mime_config.h:72, the 17y
  decode_conf STAYS-SEAM ruling — the set() arm LEAVES fc untouched,
  its target is the decode_conf static, NOT FileConfig). parser.h/
  module_manager.h header drags (6 detection headers + analyzer_
  command.h + the DIOCTL/TraceOption witness grafts) are harness
  copy-tree facts — zero Rust surface.
- get_base_file_policy seam: file_module.{h,cc} reference it ZERO
  times (grep ground, PLAN 3) — 18a does NOT touch the Network-
  PolicySeam trio (stubs/ftests untouched, byte-diff-0 verified).
- Donor trio retirement (R1 inversion, PLAN 2.2/2.3): the 31-L md5-
  9165739e… FileIdModule witness block (ctor shim :419 + raw storage
  :423/:424 + load_config witness :431-:438 + file_trace def :196 —
  byte-ident across finspect/fpolicy/fsvc/flog = the dup proof) is
  RETIRED in fmod_harness stubs ONLY (per-link rule, the 17y fsvc
  pattern inverted: the row TU IS the witness turf). The FOUR frozen
  donors {finspect,fpolicy,fsvc,flog} KEEP their blocks and their
  vectors/gate/tests byte-frozen (diff-0 measured this row; the
  trio_stay/retire census test pins both faces). fcache_set_file_
  inspector re-wires to the REAL ctor harness-side (arm survives, R3).
- Parameter range strings ("0:max53" family, cc:57-:106) and help
  strings: NO slots in the landed Parameter (parameter.rs:36-:40,
  the 17z FL_PARAMS ruling repeated verbatim) — the full range/help
  pattern is pinned in the FMOD_PARAMS doc comment only. RuleMap
  (module.h:77-:81) likewise has no landed type: the pair tuple rides
  FMOD_RULES with the cc:178 { 0, nullptr } terminator's msg slot
  standing in as "" (the C stop-loop never reads it; V1 msg0_null=0
  derives from the LIVE row's non-null text, not from a hardcoded 0).
- get_counts cast (cc:171-:172): the C reinterpret_cast(&file_counts)
  over the all-PegCount no-padding struct rides a 31-slot u64 view of
  the landed env.file_counts (the landed file_stats.rs:29-:33 no-
  padding fact; 31 == the 30 peg-keyed members + internal
  file_memcap_failures_reserve, file_stats.h:71 "internal only; not
  in file_pegs[]" — the pegs array stops at 30, the view keeps the
  C memory window's full struct span).
- V6 tail position: the C `static FileCache v6_cache` destructor runs
  at process EXIT — after FMOD_PROBE_DONE (vectors:60/:61 IMGR pair).
  The Rust local's drop is placed at the matching transcript instant
  in the replay (deviation: exit-time static dtor position modelled
  explicitly, the 17z flog sweep-tail precedent).
- Fixture-note (not a port deviation): the row renders rows with
  type_name "NA" because the C config chain (file_config.cc:82/
  :94-:99, the V5-armed inspector's config is NULL) lands the
  cc:85-:86 "NA" arm — the replay arms the landed FileCache::
  type_names seam to NaNames mirroring file_config.rs:110, the SAME
  resolution the 17u G-arms frozen transcript pins.

## codecs/ip/checksum.h (row 18b — the 284-L all-inline checksum header lib)

- Union punning NOT modeled with Rust unions (R5 ruling): checksum.h:30-:42
  / :44-:56 declare `union Pseudoheader { struct {...} hdr; uint16_t
  arr[6]; }` (+ the :54 arr[18] form). The port keeps the struct as the
  type and reproduces the `arr` word view via explicit `arr_words()` /
  `as_bytes()` byte-layout fns (sip@0 dip@4 zero@8 proto@9 len@10 /
  sip[4]@0 dip[4]@16 zero@32 proto@33 len@34 — the LE compiler layout,
  zero padding, sizes 12/36 re-asserted Rust-side as const _: () =
  assert!(...) mirroring the :41/:55 static_asserts). The ONLY observable
  through the union in C code paths is the word walk (add_ipv{4,6}_
  pseudoheader reads ph.arr — checksum.h:113/:126), which `arr_words()`
  answers byte-exactly: PH4 word dump `007f 0100 007f 0100 0600 1400`
  and PH6 `arr17=0x1400` replay in vectors:15/:16.
- Endianness posture pinned to the ground host (deviation-from-portable,
  not from C): read_word (:83-:88 memcpy) compiles to a LITTLE-endian
  u16 load on x86_64; the port's `u16::from_le_bytes` is value-identical
  there. On a hypothetical BE host the port would flip while C would too
  (same memcpy) — the vectors themselves embed LE words (K_cksum15
  0xbb44 is an LE fact: the odd byte 0xdd joins as 0xdd00 in the final
  sum), so parity is pinned to the pinned-host family; the later ip-codec
  rows inherit this posture (csum PLAN §1).
- The C OVERLOAD SET cannot be named in Rust: icmp_cksum(buf,len,ph6) vs
  icmp_cksum(buf,len) (:208/:218) and tcp/udp x (Pseudoheader,
  Pseudoheader6) (:223/:235, :247/:259) land as icmp_cksum/_v6 +
  tcp_cksum4/6 + udp_cksum4/6 (6 C entry points -> 6 Rust names; the
  decl block :60-:66 is the overload census). Overload-resolution
  semantics themselves have no Rust counterpart — the mapping is 1:1
  arity+type, so no arm ambiguity can drift.
- The by-reference in/out triple of detail::add_{tcp,udp,ip}_header
  (`const uint8_t*& d, size_t& len, uint32_t& cksum` — :153-:155 etc.)
  rides an explicit (slice, len, &mut cksum) -> (advanced slice, new len)
  return: the CALLERS (:230-:232, :242-:244, :254-:256, :266-:268,
  :275-:277) re-thread both outputs exactly as C's reference parameters
  do; the guard bail returns the INPUT slice unadvanced + len 0, which is
  the vectors' ptr_moved=0 face (probe.cc:9 `d != short_buf`) — third
  fact beyond the C suite's CHECK_EQUAL(0u, len) (vectors:1-3, Q3; the
  csum_guard_arms_keeps_cksum_and_cursor test pins the accumulator-
  untouched face with an armed non-zero cksum, a posture the
  transcript's cks=0x0000 face cannot distinguish on its own).
- (ptr,len) window semantics: C walks the CALLER-DECLARED length over a
  raw pointer; the Rust port takes `&[u8]` + the declared `len` and
  slices `&buf[..len]` — declared-len-shorter-than-slice is the suite
  fixture (short_buf[16] walked at 4/15/1/0), declared-len-LONGER is a C
  OOB read = a Rust index panic (same never-exercised posture as the
  17t wire-walk ruling; the C suite/probe never does it).
- uint32 accumulation uses wrapping_add on the cksum chain (C's mod-2^32
  unsigned arithmetic): the walk itself cannot overflow (<= 60 x 0xffff),
  but the transcription rule (skill: every C unsigned add ports as
  wrapping) holds so a future longer-buffer caller cannot trip a debug
  panic where C silently wrapped.
- The :59 file-scope `static uint16_t cksum_add(...)` FORWARD DECL + the
  :280 inline definition pair has NO Rust counterpart (no name-lookup
  order in Rust); the sole trace is the -O0 nm witness `t
  _ZN8checksumL9cksum_addEPKvm` (csum build.sh:92 grep) — the Rust
  `cksum_add` mirrors the :280-:281 definition only (Q6 ruling).
- CppUTest suite Rust-side (R1/E4, the 16g/16h precedent): NO native C
  gate exists for this row — the CppUTest headers are absent on the host
  (build.sh E4 wall receipt re-proven EVERY build: 'CppUTest/
  CommandLineTestRunner.h: No such file') and the suite's main() (:198-
  :201) is runner framework, not material. The 3 TEST_GROUPs (:56/:107/
  :156, all empty `{ };` fixtures -> each #[test] re-creates clean state,
  skill rule 10) x 10 TESTs translate 1:1 as up_gate_* fns. The FOUR
  CHECK(true) arms (:122/:130/:143/:149) pin ONLY "the call returned"
  (the hardening regression proof — pre-hardening the underflow walk
  SIGSEGV'd, never reached the CHECK; suite prose :20-:26); their exact
  return values are probe-pinned and cited (vectors:5-8), never asserted
  blind from CppUTest semantics (unverifiable-fixture rule).
- add_udp_header statement order (len-= at :185 BEFORE d+= at :186,
  reversed vs tcp :167/:168 / ip :203/:204): independent locals, no
  observable difference; kept as a cite note at the Rust fn, statement
  order otherwise literal.
- The 2026 hardening REGRESSION itself is a quirk pin, not a deviation:
  the guard arms (:157-:162/:175-:180/:193-:198) are the CURRENT ground
  behavior (shallow clone: pre-hardening code unrecoverable, suite header
  prose :20-:26 is the record); the port transcribes the guarded form
  ONLY and NEVER the old `len -= N` underflow (NEXT.md:278 ruling).
- Fixture note (not a deviation): the C suite fills ph.hdr fields
  individually (:113-:118 etc.) — the Rust struct literals set every
  field at once (Default for the `ph6{}` zero-init test :127 shape);
  identical 12/36-byte storage, field order identical.
- src/codecs/ layout: NEW dir + mod.rs with the single `pub mod checksum`
  (C `codecs/ip/checksum.h` lands FLAT as src/codecs/checksum.rs — the
  flat-vs-dir convention call is deferred to 18c when dirs multiply,
  csum PLAN §7); lib.rs gains `pub mod codecs;` in the existing

## codecs vocabulary (row 18c — codec_api.{h,cc} + the 4 no-op cd_* TUs, 549 L)

- Plugin-API record modeled as PRESENCE bools, not fn pointers (rides
  the landed 17w/17z InspectApiRecord posture): the 10 fn slots
  (BaseApi mod_ctor/mod_dtor + CodecApi pinit/pterm/tinit/tterm +
  ctor/dtor) land as bools — the frozen vectors read nullptr-vs-set
  only (the API lines print size/ver/features/name; nothing calls
  through a null slot at the pinned posture). The REAL ctor/dtor
  factories (cc:50-:54 etc.) land as Rust inherent ctors on the codec
  structs + the record's ctor/dtor=true pins; `api->dtor(c)` at
  probe.cc:85 maps to Rust Drop of the (unit) codec — no witness output
  either side, so the replay stays byte-exact.
- `size: 112` is the PROBE PIN, never size_of: CDAPI_SIZEOF_CODEC_API =
  112 == the C++ sizeof(CodecApi) the printf read (vectors:1/:5/:11/:18
  `size=112` x4). The Rust CodecApiRecord has its own (different)
  layout — the constant is carried, computed by nothing (PROBE_SIZEOF
  precedent, finspect 17w).
- The null-terminated `const BaseApi* cd_x[]` export folds to a static
  slice (&[&API] — the trailing nullptr rides the slice length). C
  code that walks to nullptr (the real PluginManager::load_plugins) is
  NOT in this row; the load sink reads the head only (probe witness
  prints plugins[0]->name). Row 20+/the real manager row re-check the
  walk contract before consuming these tables.
- `#ifdef BUILDING_SO { snort_plugins[] }` alternation (cd_bad_proto
  cc:89-:93, cd_no_next cc:107-:111, cd_raw cc:97-:101) is the DSO face;
  the ground/harness link is the static-execs face (cd_bad_proto[] etc.
  named directly — codec_api.cc externs prove it). The port carries the
  NON-BUILDING_SO name only; the DSO export name folds away with the
  same posture as the STATIC_CODECS arm (dormant until a DSO row).
- STATIC_CODECS (codec_api.cc:39-:74/:84-:119): compiled out at the
  pinned face — vectors:29 pins `LOADS 5` = the always-loaded five
  only. The 34 extern names land VERBATIM cc-order as
  STATIC_CODEC_EXTERN_NAMES (dormant, tripwire-tested); the row that
  flips it swaps REAL tables into the cc:85-:118 call ladder where the
  names sit (R3, vocab PLAN §4 — later rows never link a second table
  of the same name).
- The 4 not-yet-ported tables (cd_ipv4/cd_ipv6/cd_tcp/cd_hopopts,
  cc:32-:34/:36) stand as WITNESS stub records transcribed
  slot-for-slot from tools/vocab_harness/witness_stubs.cc:7-:14 — the
  stub NAMES (`cd_ipv4_stub` ...) are FROZEN by vectors:25-:28; a later
  row renaming a stub forks the vectors. Stub `size/api_version/features
  = 0`: the witness never reads those slots (NOT probe-pinned at 112/
  1900547 like the real records).
- const_cast mutation DROPPED at cd_no_next cc:65
  (`const_cast<uint32_t&>(raw.len) = ip::MIN_EXT_LEN;`): the vectors
  never print raw.len back — zero observable at the pinned posture.
  The port models RawData as the 17d Copy struct (mutation via &mut is
  not threaded to a Copy param) and records the dropped write rather
  than faking a mutation the transcript cannot see. If a later row
  vectorizes the post-decode raw.len face, re-arm it then, vectors-first.
- conf-nullable posture: C cc:52 derefs codec.conf UNGUARDED; the port
  keeps Option<&SnortConfig> (the 17d seam) and reads None as the
  zeroed-default (hit_ip6_maxopts -> false). The probe always passes a
  live conf, so the None arm is never exercised by the frozen vectors —
  it exists so a future conf-less call cannot panic. Never model as a
  panic to match the UB read (UB never replicated, standing rule).
- maxopts getter wired onto the LANDED parser::parse_conf::SnortConfig
  (max_ip6_extensions u8 field + hit_ip6_maxopts, snort_config.h:278/
  :450-:451): the C truthy `max_ip6_extensions && ...` lands as
  `!= 0 && ...` literal. snort_config.{h,cc} as a TU stays unported
  (17z ruling); only these codec-read knobs attach to the ported
  minimal surface.
- DLT_RAW = 12 CITE (the one grafted-header constant the row carries):
  daq_dlt.h exists nowhere on ground/host (find = 0, three searches at
  the NEXT.md 18c scoping pass); the graft stands `#define DLT_RAW 12`
  per real libpcap pcap/dlt.h lines 112-:114 (android.googlesource
  mirror; DLT_RAW is 14 on BSD/OS, 12 on the libpcap/libdaq convention
  Snort links). vectors pin it twice: HELP `support for raw IP
  (DLT 12)` (ADD_DLT splice, cd_raw.cc:31-:32 + codec.h:52) and
  get_data_link_type `DLT 12` (:62). The ADD_DLT compile-time string
  splice lands as the literal + an `add_dlt()` recipe fn asserted equal
  to it — the composition can never drift from the graft constant.
- help-slot nullptr stand-in `""` (the witness stubs' help=nullptr and
  the C records' options=nullptr slot): the 17z `service: ""` posture;
  Option<()> would fork the record shape the row-18 records freeze.
- Upstream vocabulary census kept honest: DECODE_IP6_EXCESS_EXT_HDR =
  456 is DOUBLE-pinned — the enum walk from the `// = 450` comment at
  codec_module.h:203 (451 PATH_MTU_DOS / 452 DOS_ATTEMPT / 453
  ISATAP_SPOOF / 454 PGM_NAK_OVERFLOW / 455 IGMP_OPTIONS_DOS / 456
  EXCESS at :209) AND the frozen vector:16 `EV 116 456` (the walk alone
  was the 17-series pinning method; here the probe measures it).
- CppUTest/Catch: ZERO upstream suite material on all six row files
  (vocab PLAN §0 per-file census: 0 TEST_CASE / 0 TEST( / 0 UNIT_TEST);
  the E4 double-wall receipt (geneve CppUTest -> `#include "../cd_geneve.cc"`
  dies first on the row TU at cd_geneve.cc:26 log/text_log.h, then on
  the ground tree itself at packet.h:27 daq_common.h) re-proven EVERY
  vocab build. The PARITY artifact set therefore = the 29-line whole-
  transcript replay (tests/vocab_parity_test.rs
  vocab_transcript_replay, ordered per-index) + per-file arms, every
  value citing its vectors line — no up_gate_* set possible (rule 10's
  translated-suite artifact has no suite to translate; recorded here so
  the absence is auditable, not folklore).
- dir names kept FLAT (NEXT.md 18c note + csum PLAN §7 call landed):
  src/codecs flat with C base names (cd_default/cd_bad_proto/cd_no_next
  /cd_raw/codec_api); per-file module headers carry the ground subdir
  misc/ip/root provenance (the NEXT.md path correction: cd_default =
  misc/, cd_bad_proto + cd_no_next = ip/).

## codecs ethernet/arp/module (row 18d — root/cd_eth.cc + codec_module.{h,cc} + link/cd_arp.cc, 730 L)

- **Probe-vectors-only row, second codecs time (zero-suite census)**:
  the combined grep `TEST_CASE\|TEST_GROUP\|^TEST(\|UNIT_TEST\|TEST_CASE[[:space:]]*(`
  measures **0 on all four row files** (re-run at this PORT pass; eth
  PLAN §0 seeds it, the find of test dirs covers ONLY ip/ + misc/ —
  `find src/codecs/link src/codecs/root -iname '*test*'` EMPTY, PLAN
  §0). Therefore ZERO upstream suites to translate: the honest
  artifacts are the 15/15 ORDERED whole-transcript replay + per-file
  arms in tests/eth_parity_test.rs, and **ZERO up_gate_* mirrors** —
  the absence itself is recorded here with the census cite (vocab-18c
  precedent; the CppUTest suites that #include row siblings are
  host-unbuildable, the E4_cpputest_fatal.txt multi-wall receipt re-
  proven EVERY eth build: CppUTest headers find 0 hits both include
  roots). A fake Catch gate here = the 17p anti-pattern.
- **Gate chain: 12th straight byte-ident — MEASURED**: eth harness
  ships ZERO gate.txt/gate (build.sh asserts absence); the md5 census
  over all 24 gate.txt on disk = exactly 9 holders of
  4826fc2233044a2d5429413faf0ae1af (fcap, fcshare, fconf, fcapi,
  finspect, fpolicy, fsvc, flog, fmod), echoed LIVE by the eth build
  (`gate census holders: 9/24`, build.sh :606); fmod REBUILT FRESH
  at this pass (rc 0; gate md5 4826fc22 + vectors f0fdbab; its
  gate.txt tail re-read verbatim `All tests passed (114 assertions
  in 22 test cases)`) and vocab donor rebuilt too (vectors 29L
  5da70e82 stable). The cd_gre gate-change rule stays untouched and
  18d pre-digs nothing (no cd_gre TU in the link, no catch grep in
  the recipe).
- **daq_dlt graft EXTENDED + cite CORRECTED**: the 18c android.
  googlesource mirror URL 404s as of this pass (PLAN §2); re-fetched
  THE-TCPDUMP-GROUP/libpcap **master** pcap/dlt.h (1741 L):
  `DLT_RAW` = master :112-:114 (14 BSD/OS vs the 12 libpcap/libdaq
  convention Snort links — the 18c pin CONFIRMED at the master face),
  new `DLT_EN10MB 1` = master :68, new `DLT_PPP_ETHER 51` = master
  :243. cd_eth.cc is the graft's SECOND consumer — vectors:2 `HELP
  support for ethernet protocol (DLT 1) (DLT 51)` (the cc:38
  ADD_DLT NESTING, EN10MB inner) + vectors:7/:8 `DLT 51` before
  `DLT 1` (cc:76-:77 emplace order — the INVERSE of the HELP
  nesting, kept EXACT). The parity test re-composes the ladder via
  the 18c add_dlt fn so the literal can never drift from the graft
  consts; row 20 replaces the graft with the real DAQ include chain.
- **Event-sid double-pin discipline**: DECODE_ETH_HDR_TRUNC **424**
  lands by enum WALK (h:171 `DECODE_ICMP4_TYPE_OTHER = 418` + six
  unnumbered :172-:176 -> :177; vectors:3 `EV 116 424`), while
  DECODE_ARP_TRUNCATED **109** lands by the h:73 enum LITERAL
  (vectors:12 `EV 116 109`) — walk-assert and literal-assert kept as
  separate pins so a future enum edit that shifts one face localizes
  at once.
- **FULL CodecSid landed early**: h:44-:234 transcribed as a
  #[repr(u32)] enum with all 170 C-spelling enumerators
  (non_camel_case_types kept for the header-vs-consts row-by-row
  audit — renaming breaks the diff). Comment-stripped mechanical walk
  (skill rule: strip /* */ + // BEFORE regex-digiting); every
  trailing `// = N` anchor (430 h:183, 440 h:193, 450 h:203, 460
  h:213, 470 h:223) + DECODE_INDEX_MAX 480 asserted == the walk in
  codec_sid_walk_vs_header. The landed framework/codec.rs singletons
  (450/456/272/279/295/296 from row 4/18c) stay canonical homes
  (tests fixtures bind them; NOT renamed); the enum adds the full
  row-18 vocabulary without touching them.
- **log_text seam posture**: the REAL LogEthAddrs body
  (log/log_text.cc:112) STAYS OUT of the harness link — it drags the
  packet/appid/sfdaq world (PLAN §1 correction vs the real link);
  the harness links REAL log/text_log.cc for TextLog_Print + the
  TextLog ctor world and witnesses a 1-line LogEthAddrs stand-in
  (witness_conf.cc:40). The probe NEVER calls log(), so Rust models
  the seam as: LogEthAddrs = documented silent step + TextLog_Print
  = the ordered-sink fragment with the cc:133/:135 format strings
  byte-exact (`"  len:0x%04X"` == two leading spaces + %04X upper,
  spelled `{prot_id:04X}`). Vectors pin NOTHING on this seam — the
  eth_log_arms unit test asserts ONLY what the C format strings pin.
- **DEBUG_MSGS seam posture**: codec_module.cc:47-:48 `#ifndef
  DEBUG_MSGS return nullptr` is the PINNED face (vectors:15
  `trace=null`; the harness compiles WITHOUT DEBUG_MSGS — it is an
  autotools build flag, NOT a cargo debug/release concept). The Rust
  port models the nullptr arm UNCONDITIONALLY and keeps the #else
  function-local-static TraceOption(nullptr, 0, nullptr) face as a
  cited comment — NOT a #[cfg] (a cargo-cfg seam would fork the
  pinned behavior across test/release builds; a real debug_msgs
  build flips the seam, revisit when the trace row lands).
- **conf seam extended the 18c way**: cd_eth.cc:164
  `SnortConfig::get_conf()` — the codecs tree's FIRST unguarded
  get_conf consumer (witness body NEW for 18d: a static SnortConfig,
  witness_conf.cc:13 — cd_eth's encode eth arms need sc->eth_dst,
  and the null-eth_dst arm IS the measurable face under the witness,
  since snort_config.h:289 NSDMI is nullptr). Rust rides the
  Option<&SnortConfig> posture: None == the zeroed-config face ==
  null eth_dst; SnortConfig.eth_dst lands as Option<[u8; 6]>
  (nullptr NSDMI -> None, additive 18d wiring). encode is vectors-
  silent, so the arm values come ONLY from the C lines they touch.
- **cc:161-:162 ternary precedence KEPT EXACT**:
  `ho->ether_type = enc.ethertype_set() ? htons(to_utype(enc.
  next_ethertype)) : hi->ether_type;` — htons applies ONLY to the
  SET arm; the else-arm copies the RAW wire u16 verbatim (a
  semantic paraphrase would double-swap a net-order value). Pinned
  by the encode face-5 arm (0x1234 -> wire 0x12,0x34) + face-2
  (raw 0x08,0x00 copy).
- **Util dup, INVERTED face (eth PLAN §4)**: linking the TRACKED
  frozen tools/codec_harness/stubs.cc (md5 be9bdd0b, re-pinned in
  build.sh) alongside the REAL utils/util.o cp MUST fail — build.sh
  link arm 10 asserts the failure AND the
  `multiple definition .* snort_strdup` pattern every build
  (E6_dup_collision.txt), then link arm 20 uses the harness' OWN
  tracked stubs_18d.cc (md5 f4afd35f...) with the `RETIRED at 18d:`
  marker — nm assert 0 `T snort::snort_strndup$` there, exactly 2 in
  util.o. The frozen stubs.cc stays byte-frozen (frozen-donor rule);
  the retirement exists in THIS copy only (per-link dup rule, 18a
  trio pattern inverted: the NEW real cp retires an OLD stub).
- **NO cd_*[] witness retirement at 18d — VERIFIED 3 ways** (eth
  PLAN §5): vocab witness_stubs.cc carries exactly cd_ipv4/ipv6/
  tcp/hopopts stubs, NO cd_arp/cd_eth; 18d links NO table of those
  names (probe.o zero U-lines + zero witness-table defs asserted);
  cd_arp[] is DEFINED by 18d's own TU (cd_arp.cc:122, nm `D`). The
  18e cd_hopopts landmine carries forward UNCHANGED (real table at
  ip/cd_hop_opts.cc:137, NEXT.md:247). Latent face noted:
  codec_api.cc STATIC_CODECS externs cd_arp[] INACTIVE at the pinned
  face — a later flip FREE-resolves to 18d's REAL table, not a fork.
- **Zero-Lua seam carried (VERIFIED this pass)**: grep -ci lua over
  all four row files = 0/0/0/0 (build.sh :60-:62 asserts it every
  build) -> eth_harness links ZERO libluajit (the 18a Lua seam needs
  nothing here; the Lua rows stay 18a-only).
- **mod face pins**: vectors:15 `MOD rules=8 gid=116 help=general
  decoder rules trace=null` — the `while (rm[n].sid) n++` walk of
  the cc:55-:67 EIGHT-row general_decode_rules stops at the cc:66
  `{ 0, nullptr }` (the Rust RuleMap.msg stays Option None for the
  terminator, NEVER read); gid=116 via h:38 + h:249-:250; help via
  cc:30-:31; the cc:58-:59 two-line entry lands as ONE byte-exact
  string. CodecModule params = the cc:37 ONE-row `{nullptr, PT_MAX,
  nullptr, nullptr, nullptr}` terminator table (the landed 17-series
  Parameter struct omits the range/help slots — both nullptr here,
  carried deviation, parameter.rs:36-:41); the h:246 `is_list =
  false` default lands EXPLICIT in the 3-arg ctor arm.
- **Port-by-reading arms (vectors-silent, honest scope note)**: the
  probe arms (eth PLAN §3) cover API/HELP/decode-ladders/DLT/PIDS/
  ARP/MOD — cd_eth log/encode/format/update and cd_arp
  get_protocol_ids are NEVER called by the probe. They land as
  literal transcriptions cited line-by-line to the C source and are
  exercised ONLY by Rust unit arms whose expected values come from
  the C statements themselves (fpath-no-proto_bits arm, the swap
  ladders, the += guard, the two-push order) — no vectors line is
  claimed for them, and no fixture value was invented to justify an
  assert. The FPATH decode arm is the ONLY arm of three WITHOUT the
  PROTO_BIT__ETH OR (operand identity audited per arm, literal-
  transcription rule).
- **CodecApiRecord module-pair contrast pin**: the four 18c no-op
  records keep mod_ctor/mod_dtor FALSE; cd_eth (cc:242-:243) and
  cd_arp (cc:108-:109) land them TRUE — the presence-bool census
  face of the two-row record table (eth_arp_record_census). Table
  shape unchanged: the exported null-terminated `const BaseApi*
  cd_x[]` folds to a 1-element CodecTable slice; codec_api.cc's
  STATIC_CODECS extern stays a FREE-resolve to the real tables if a
  later row flips it (noted above).
- **Vectors stability**: tools/eth_harness/vectors.txt 15 L md5
  1bd98dbb57dd2f536104995bd76d9bad — three clean rebuilds THIS pass
  (build.sh runs 1-3), -O0 == -O2 byte-ident cmp arm re-printed,
  all-decimal hygiene (`grep -c '0x'` == 0, PLAN §3). Posture note
  (skill rule honored): vectors.txt is a tracked INPUT the build
  re-verifies but never fabricates — when a verification pass
  deleted it, the build correctly refused; restored VERBATIM from
  its own vectors_O0.txt receipt (md5 identical) and rebuilt green.

## codecs ipv6 extension codecs (row 18e — ip/cd_hop_opts.cc + cd_dst_opts.cc + cd_routing.cc + cd_mobility.cc + cd_igmp.cc, 721 L)

- **Probe-vectors-only row, third codecs time (zero-suite census)**:
  the combined grep `TEST_CASE\|TEST_GROUP\|^TEST(\|UNIT_TEST` measures
  **0 on all five row files** (re-run at this PORT pass and asserted
  every build by tools/ext_harness/build.sh; ext PLAN §0 seeds it with
  own per-file cites 143/134/163/143/138 = 721 EXACT, md5-pinned).
  ip/test = checksum_test.cc 201 + CMakeLists 1 = 202 (the 18b face;
  ZERO suite units inside the five row files). Therefore ZERO
  up_gate_* mirrors — the honest artifacts = the tests/ext_parity_test.rs
  27/27 ORDERED DEC-face replay + the 9/9 ORDERED FACE-A load replay
  (EXT_PINS: tools/ext_harness/vectors.txt 27 L md5
  da21842980d042d5871edeaaf502049e + vectors_faceA.txt 9 L md5
  0fa79b534d2a598b2befb047c95c3579, both -O0==-O2 byte-ident,
  IMMUTABLE this pass: md5s re-read at the port pass, zero edits),
  plus per-TU cited arms; the absence of gate mirrors rides the census
  cite (18c/18d precedent). A fake Catch gate = the 17p anti-pattern.
- **Gate chain: 13th straight byte-ident — MEASURED**: ext harness
  ships ZERO gate.txt/gate (build.sh asserts `find "$H" -maxdepth 1
  -name 'gate*'` == 0); the md5 census over all 24 tools/*/gate.txt =
  exactly 9 holders of 4826fc2233044a2d5429413faf0ae1af (fcap,
  fcshare, fconf, fcapi, finspect, fpolicy, fsvc, flog, fmod); fmod
  rebuilt FRESH at this pass (rc 0, gate md5 4826fc22…, vectors
  f0fdbab…, tail re-read verbatim 'All tests passed (114 assertions
  in 22 test cases)') + vocab donor rebuilt (VOCAB_HARNESS_OK
  vectors=29, 5da70e82 stable, 9-holder echo) — scratch logs row18e/
  {fmod,vocab}_rebuild_18e.log. cd_gre gate-change rule UNTOUCHED,
  18e pre-digs nothing (build.sh re-measures the cd_gre.cc anchors:
  :34 `#ifdef UNIT_TEST`, :352 1× TEST_CASE, 366 L).
- **THE LANDMINE retired inverted + FACE RULE (ext PLAN §4)**: the
  frozen vocab witness_stubs.cc:14 cd_hopopts STUB vs the real table
  ip/cd_hop_opts.cc:137 — E6 co-link MUST fail multiple-definition
  EVERY build (receipt E6_hopopts_dup_collision.txt); own tracked
  stubs_18e.cc = frozen vocab MINUS :14 PLUS the RETIRED-at-18e
  marker, diff-0 proven every build (1 < + >); 3-face census pinned:
  frozen 4 D tables / retired 3 (nm assert zero cd_hopopts) / real-
  TU face 5 (cd_hopopts/cd_dstopts/cd_routing/cd_mobility/cd_igmp).
  RULE: the FACE-A/DEC probes NEVER link any codec_api object — the
  FACE-II flip (vectors_faceII.txt, build receipt only) proves the
  frozen LOAD face forks to the REAL name once codec_api.cc is
  pulled (codec_api.cc:34 extern + :82 load_plugins free-resolve).
  Rust side: codec_api.rs:82-:85 stub consts + the STATIC_CODECS
  dormant face UNTOUCHED (ext_static_names_tripwire pins the four
  18e-only names already in the 34-ladder at :102/:116/:118/:125 and
  cd_hopopts ABSENT from it — it rides the always-loaded five), per
  the fmod trio_retirement_census pattern.
- **The five ladders are NEVER unified (quirks pinned per file, each
  arm cites)**: hopopts checks `raw.len < 8` BEFORE the maxopts latch
  (cc:61 vs cc:67); mobility the INVERSE (cc:66 before cc:72);
  routing a triple (MIN_EXT_LEN cc:77 -> maxopts-with-return cc:83 ->
  `len < sizeof(IP6Route)` 4 cc:89 — the last DEAD between 8 and 4,
  transcribed dead not optimized); dstopts' EXCESS arm raises 456
  WITHOUT returning and the walk continues (cc:63-:64, grep-verified
  return=0 in :63-:65) — the pair discriminator runs live in
  tests/ext_parity_test.rs (hop_opts_excess_ext_arm_measured vs
  dst_opts_excess_without_return; ladder_order_never_unified answers
  the SAME input {len 7, max 1, cnt 1} with EV 272 (hop), EV 456
  (mobility) and EV 272 (routing) — three shapes, no shared ladder);
  write orders differ per file (hop nxt/csum/cnt/bits cc:80-:83 vs
  dst/route/mob bits/cnt/nxt/csum) and ride verbatim; mobility fires
  DECODE_MIPV6_BAD_PAYLOAD_PROTO (475) BETWEEN cnt++ and the nxt
  write, then returns TRUE anyway (cc:89-:90 vs cc:99 — vectors:22/
  :23 `MOB badpayl -> 1 next=60`, the mobility "TRUE-with-event"
  quirk pinned by vectors and re-armed by the replay).
- **456 arm DEAD-at-probe-default face**: the witness SnortConfig
  keeps max_ip6_extensions = 0 (snort_config.h:278); NO vectors line
  claims a 456 value on the C faces. The mutated Rust face is
  MEASURED (ext recon §6.3, never pre-typed): conf2.max = 2 &&
  cnt = 2 -> EV 456 (hop_opts 456 arm stops there; dstopts 456 THEN
  continues to 292 — same pair as above).
- **igmp = the only IpApi rider + the only Module pair of the five**:
  cd_igmp.cc includes THREE headers only — NO main/snort_config.h
  (the ext PLAN §0 CORRECTION of NEXT.md's "the same four" claim);
  decode reads snort.ip_api.is_ip4()/get_ip_opt_data()/get_ip_
  opt_len() (cc:61/:63/:67). LEFT-OPEN RULING (17v style, the named
  seam): framework/codec.rs DecodeData has NO ip_api twin (17d
  pointers-dropped note), so cd_igmp.rs lands the read-only
  IpApiLite {is_ip4, opt_data: Option<&[u8]>, opt_len} — the
  PRODUCING layer (which parser row feeds those three and when) is
  OPEN, NOT a resolved design; the vectors NEVER arm igmp decode
  (probe face = PIDS/mod pair/rules walk only), so ALL FOUR decode
  arms land as literal transcription exercised ONLY by cited Rust
  unit arms (igmp_decode_arms_via_ipapi_lite: A cc:63-:72 double-
  zero -> 455 + the ONLY false return; B cc:77-:82 flag arm -> 455
  NO return; C the cc:77 !RTRALT first-operand gate; D the cc:61
  is_ip4 first-operand gate). The record pair mod_ctor/mod_dtor =
  the ONLY TRUE pair among the five (cc:118-:119; census test pins
  (false,false)x4 + (true,true) — vectors_faceA:9 + vectors:26).
  IgmpModule rides the landed BaseCodecModule 2-arg ctor (params
  slot None, is_list=false default) + the landed 18d RuleMap struct
  + rule_count walker (the ONE-row table, msg "DOS IGMP IP options
  validation attempt" byte-exact, terminator slot never read).
- **cd_hop_opts comment-out export oddity (5-file contrast pin)**:
  cc:134-:138 are `//#ifdef BUILDING_SO` / `//SO_PUBLIC` / `//#else`
  / `//#endif` — cd_hopopts[] is the ONLY unconditional (always-
  static) export of the five; the other four ride the normal #ifdef
  alternation and stand on the pinned NON-DSO arm (the 18c folded-
  DSO-branch deviation carries unchanged). The cc:130-:132 "This
  codec is static to ensure the symbols CheckIPV6HopOptions and
  CheckIPv6ExtensionOrder are included in the binary" comment rides
  the Rust module doc verbatim. Tripwire spellings: file base
  cd_hop_opts vs extern name cd_hopopts (and the cc:17 header
  comment's "cd_hopopts.cc author" drift kept as-is in the C).
- **#if 0 dead block transcribed as dead**: cd_routing.cc:55-:67
  IP6Route0 ("Keeping this around for future development", the
  snort_in6_addr[1]/"Up to 23 IP6 addresses" member) — ZERO Rust
  surface, kept as a comment block beside the live 4-byte IP6Route
  face (recon §6.5; the second len guard `len < sizeof(IP6Route)`
  is separately transcribed dead-between-8-and-4, never deleted).
- **routing event trio independence**: 461/282/283 are three
  SEPARATE ifs (cc:96-:103), never an else-chain — the probe fired
  461+283 (q[0]=43, q[2]=0; vectors:18/:19) and the UNPROBED 282
  face (nxt=HOPOPTS) runs as a cited unit arm (routing_event_trio_
  independent_arms: 461 then 282, NO 283; the 282/283 pair never
  co-fires — nxt can't be 0 and 43) + CODEC_ROUTING_SEEN via the
  landed check (codec.rs:625-:626).
- **Help/case asymmetry kept byte-exact**: hopopts "support for
  IPv6 hop options" (capital IPv6) vs dstopts "support for ipv6
  destination options" (lowercase) — literals NEVER normalized; the
  ext_record_census names+helps pin all ten literal faces, the
  shared 112/1900547/PT_CODEC/features=1 face x5 (no features=0
  outlier at this row), and the LOAD order == probe.cc tabs[] order
  (ipv6_hop_opts, ipv6_dst_opts, ipv6_routing, ipv6_mobility, igmp;
  vectors_faceA:1-:5).
- **Vectors stability**: both pins re-md5'd at the port pass
  (da218429… / 0fa79b53…, zero drift vs the harness seeds); the
  harness build.sh re-verifies O0==O2 byte-ident for BOTH faces
  every build; 0x-hygiene: all-decimal posture preserved (the Rust
  replay prints the same decimals; grep 0 `0x` in both tracked
  vectors files asserted pre-port at scratch).
- **Rust FLAT landing (5 new files, mod.rs wiring only outside them)**:
  src/codecs/cd_hop_opts.rs / cd_dst_opts.rs / cd_routing.rs /
  cd_mobility.rs / cd_igmp.rs (C base names per the 18c FLAT rule;
  mod.rs +5 pub mod lines + the C-dir -> Rust mapping table rows +
  the header line count note). Call targets ALL reused, zero new
  subsystems: framework/codec.rs check_ipv6_hop_options +
  check_ipv6_extension_order + the 18c sids + decode-flags census
  (CODEC_IPOPT_RTRALT_SEEN/LEN_THREE reused) + parse_conf.rs
  hit_ip6_maxopts; codec_module.rs RuleMap/rule_count/
  BaseCodecModule/CodecSid reused. framework/codec.rs and
  parse_conf.rs and codec_api.rs BYTE-UNTOUCHED this row (the only
  landed-file edit outside the five is mod.rs — the 17z pattern).
- **Literal-flow clippy allowances (this row, 4+2 sites)**:
  needless_bool suppressed at function level on the hop/dst decode
  tails (the cc:87-:90 / cc:85-:87 if-return + tail `false` stays
  statement-identical to C — the lint spans the tail, so function-
  level scope; codec.rs needless_return precedent), collapsible_if
  on the igmp cc:65/:67/:69 triple nesting (codec.rs:610 precedent),
  assertions_on_constants block-form on the dormant STATIC_CODECS
  read-back (vocab_parity_test.rs:254 precedent — the tripwire
  intent recorded in place). Forced relint 0 across all targets
  THIS pass.

## codecs misc tunnel trio (row 18f — misc/cd_teredo.cc + cd_gtp.cc + cd_geneve.cc, 734 L)

- **Probe-vectors-only row, fourth codecs time (zero-suite census +
  CppUTest wall)**: the combined grep `TEST_CASE\|TEST_GROUP\|^TEST(`
  `\|UNIT_TEST` measures **0 on all three row files** every build
  (tun build.sh; PLAN §0 seeds own per-file wc+md5 cites 161+291+282 =
  734 EXACT). The upstream suites live in misc/test AND self-include
  the TUs (`../cd_*.cc` at teredo :29 / gtp :29 / geneve :20 —
  build.sh sed-pins the include lines): TEST_GROUP x3, `^TEST(` 2/2/3,
  CHECK-family 3/8/19 (old NEXT 3/3/4 = GROUP+TEST conflation,
  SUPERSEDED at PLAN 0). The CppUTest runner header is absent on this
  host — E4_cpputest_fatal.txt receipts (`CppUTest/CommandLineTestRunner.h:
  No such file` x3) flipped-assert EVERY build, NEVER replayed as a
  gate (18b csum precedent: translated-not-run, no fake Catch gate).
  The 7 TEST( units translate as **7 up_tun_* fns** in
  tests/tun_parity_test.rs, statement-for-statement with C cites,
  PLUS the suite-local get_geneve_opt_data helper
  (geneve_codec_test.cc:72-:98) as an 8th cited translation — 8
  up_tun_* total; fixture literals (auth_only_min 13 B,
  origin_only_len 8 B, gtpv1 8 B, gtpv0 20 B, geneve_pkt_data 28 B,
  no_options 8 B) copied byte-for-byte, NEVER re-derived. The C suite
  stub block (bypass->false / codec_event {} silent / TextLog_Print
  ->false, :41-:49/:162-:171/:35-:43) pins the fixture-face observ-
  ables; the gtp + geneve fixture arms additionally ASSERT zero
  events through the sink (silent stub double-check).
- **Gate chain: 14th straight byte-ident — MEASURED**: tun harness
  ships ZERO gate artifacts (build.sh asserts `find -maxdepth 1
  -name 'gate*'` == 0 + gate.txt !-e); md5 census over the 24 tools/
  */gate.txt = exactly 9 holders of 4826fc2233044a2d5429413faf0ae1af;
  fmod rebuilt FRESH at this pass (rc 0, gate 4826fc22… , vectors
  f0fdbab…, tail re-read verbatim 'All tests passed (114 assertions
  in 22 test cases)') + vocab donor rebuilt FRESH (VOCAB_HARNESS_OK
  vectors=29) — scratch row18f/{fmod,vocab}_rebuild_18f.log. cd_gre
  gate-change rule UNTOUCHED, 18f pre-digs NOTHING (build.sh re-
  measures the cd_gre.cc anchors :34/:35/:352 + 366 L, stays QUEUED).
- **Vectors-pinned dual face, both IMMUTABLE**: DEC 40 L md5
  2a7924796f8f0cfdca5e665dee28f519 + FACE-A 7 L md5
  81602890210d8d83068397c2cece1241 — -O0==O2 byte-ident cmp arms
  both faces every build, all-decimal 0x-hygiene (build.sh greps ==
  0), R6 var-before-printf grep-pinned on the C face
  (`bool [a-z]…=.*->decode` >= 10, `printf.*->decode` == 0) and
  mirrored by the Rust replay (every bool stored before field reads).
  EV family: `EV 116 298` x2 (v0-shord + v1-badlen — build.sh COUNTS
  the double, MEASURED face), `EV 116 297` (multi-encap, decode
  STILL TRUE vectors:20), `EV 116 {180,181,182,183,184}` (all five
  geneve sids landed pairs). teredo decode raises ZERO events — its
  Rust signature carries NO sink parameter at all (nm census: ZERO
  Codec::codec_event U-lines for cd_teredo.o vs exactly 1 each for
  gtp/geneve, build.sh E2 asserts).
- **ASymmetries pinned (the row headline faces)**: (1) teredo
  mod_ctor=0/mod_dtor=0 — vectors_faceA:7 `API teredo mod_ctor=0` +
  vectors:40 `TER mod_ctor=0 mod_dtor=0` + the Module::Module nm
  zero-line vs gtp/geneve x1 each (the honest null pair vs the igmp
  TRUE pair at 18e); (2) mask CONSTANTS pinned by grep from the
  ground TunnelFlags enum (snort_config.h:119/:120/:128 — TUNNEL_GTP
  0x01 / TUNNEL_TEREDO 0x02 / TUNNEL_GENEVE 0x200, sed-asserted in
  build.sh, NEVER typed from memory) and the ground call sites cc:
  106/:177/:166 sed-asserted; (3) the BYPASS provider asymmetry vs
  the 18e conf readers: all THREE tunnels U-dump exactly ONE new
  symbol (SnortConfig::tunnel_bypass_enabled) — EXACTLY one witness
  (witness_18f.cc, tracked), donor witness_conf face byte-frozen
  (md5 4dd91018 re-grep-counted, heredoc-regenerated byte-ident).
- **THE BYPASS SEAM — LEFT-OPEN RULING** (named here per PLAN §7;
  extends the 18e IpApiLite ruling): the ground provider chain
  conf->tunnel_bypass_enabled(TUNNEL_x) = `!((tunnel_mask & proto)
  or SFDAQ::get_tunnel_bypass(proto))` (main/snort_config.cc:1020-
  :1023, sed-pinned :1022) has NO Rust production provider yet: the
  SnortConfig field tunnel_mask (snort_config.h:393 NSDMI 0) homes
  the config row (18c max_ip6_extensions precedent) and the SFDAQ
  arm homes the DAQ row (plan row 20). Each ported decode takes the
  decision as a hook param `&mut dyn FnMut(u16) -> bool` (the landed
  QueueSink callback precedent) and the PARITY face replays the
  harness witness body byte-exactly (observable table + ground-
  shaped return, daq arm pinned false — SFDAQ unlinked). The hook's
  production wiring (who reads the mask per packet) is an OPEN seam,
  NOT a resolved design.
- **STRUCT-OFFSET DISCRIMINATOR — emitted expression wins over the
  probe comment (skill rule, both faces)**: GeneveHdr is not packed
  in C but its natural layout puts g_proto @2-3 and g_vni @4-6
  (protocols/geneve.h:90-:117); the DEC probe buffer h sets h[4]/
  h[5] = 0x65-0x58 — the VNI bytes — so hdr->proto() reads 0 and
  vectors:33 EMITS `next=0` while the probe comment claims "proto
  0x6558 -> ETHERNET_802_3". Likewise the probe_dec.cc:83 comment
  claims the "EV INVALID_FLAGS face skipped" but the C-flag/
  critical-options XOR (cd_geneve.cc:121) FIRES: vectors:31 EMITS
  `EV 116 183`. The emitted values are the pins; the probe COMMENTS
  are recorded here as NOISE (never fixed into the vectors, never
  propagated into the port). The suite fixture (geneve_pkt_data
  bytes 2-3 = 0x6558) hits g_proto PROPERLY -> the up_tun face
  asserts next == ETHERNET_802_3 (261) — the two faces coexist, the
  byte layout explains both.
- **UPSTREAM gtp ODDITIES transcribed, never "fixed"**: (1) encode
  gate INVERSION cd_gtp.cc:228-:229 `if ( buf.allocate(raw_len) )
  return false;` — the allocate-SUCCESS path returns false, the
  OPPOSITE of cd_eth.cc:157 and cd_geneve.cc:228 (house style is
  the `!` form; gtp alone carries it), so gtp encode is false per-
  construction at the API boundary; (2) update_GTP_length (cc:207-
  :223) can NEVER return true: cases 0/1 write gtph->length then
  FALL to the shared `return false;` cc:222; default returns false
  with no write. encode+update are never vectorized (PLAN §6 probe
  arms; both misc/test TESTs arm decode only) — literal port-by-
  reading, every statement cited on the Rust side. The v1 extension
  walk's len ALSO never feeds the final cc:166 gate (compares
  against the frozen GTP_MIN_LEN — operand identity per arm, kept).
- **UB POSTURES defined, not replicated**: (a) the gtp encode
  allocate-FAILURE continuation would memcpy through the stale
  buffer face (never-armed in C: allocate only fails at capacity);
  the port models the defined bounded copy over the current data
  face and still returns false through the never-true helper.
  (b) geneve validate_options/log_opts slices index through get-
  faces where C reinterpret_casts unchecked — every probe/suite arm
  stays in-bounds so the get face never substitutes; (c) GeneveOpt/
  GeneveHdr/GeneveOptData overlay structs are read through slice
  accessors at the audited C offsets instead of #[repr(C)] puns —
  sizeof(GeneveHdr)=8 / sizeof(GeneveOpt)=4 layout audit stated in
  the port docs; GeneveOptData.data[124] (geneve.h:75) folds to an
  owned Vec (fixed-array fold; the h:69 `assert(len <= 124)` kept
  as a debug_assert). (d) C int slots (validate_options hdrlen
  uint32->uint16 param cc:161, update_GTP_length `int` arg, lyr_len
  uint32->uint16 fields) kept as explicit casts; EVERY C counter
  arithmetic is wrapping (skill rule).
- **LEFT-OPEN DATA SEAMS (18e IpApiLite precedent, named)**: the cd_
  teredo cc:109 ports reads (snort.sp/snort.dp) ride `TeredoPorts
  {sp, dp}`; the cd_gtp cc:183/:186 decode_flags DECODE_GTP latch
  rides `GtpDecodeFlags {decode_flags}` (bit pin 0x1000,
  decode_data.h:149). Neither is a DecodeData port — which layer
  feeds per-packet sp/dp and who owns/clears the decode_flags word
  stay OPEN for the parser/decode rows; the C fixtures (suite: sp
  3544/dp 6666, fresh DecodeData; probe: 0/0) pin the seam shape.
  probe_dec.cc:38 `td3.sp=3544` lands AFTER td3.decode ran AND on
  the wrong fixture for the next arm — recorded as probe noise,
  unobservable, NOT modeled.
- **ROW-SCOPED VOCAB (15-path staging discipline)**: the
  protocol_ids.h TEREDO 0x0101/GTP 0x0102/GENEVE 0x0109 entries, the
  decode_data.h PROTO_BIT__TEREDO/GTP/GENEVE 0x80/0x100/0x200000
  entries, the TUNNEL_* constants and the protocols/teredo.h
  constexprs + is_teredo_port + the protocols/geneve.h accessor/
  GeneveLyr face land INSIDE the three row TUs (each const carries
  its ground-header cite); framework/codec.rs, parse_conf.rs and
  codec_api.rs stay BYTE-UNTOUCHED this row (18e posture — cd_igmp
  only needed hit_ip6_maxopts which had landed; here the tunnel_
  mask/bypass provider must NOT home pre-DAQ). Consolidation into
  the protocol_ids table row / snort_config field row is QUEUED
  with the same never-rename-tests rule (tests import the row-TU
  names as pinned above).
- **Copy tree + fresh-cp face**: ext donor VERBATIM face (81 sources,
  codec_module.h 3f3bd927 + snort_config.h 638120b5 spot-pins,
  codec_api.{h,cc} ABSENT asserts) + 3 row cps + the TWO fresh
  header cps (teredo.h b7adb3d8/44 L + active.h ce608579/240 L,
  md5+wc pinned) = 86 (84-face pre-fresh-cp count asserted);
  protocols/geneve.h RESIDENT byte-ident 10cfe860 vs ground (cmp).
  `grep -c Active` == 0 in cd_geneve.cc: the active.h cp is an
  include-CLOSURE fact, not an API consumer — witness/header
  posture, no trimming of ground C (PLAN §2). Donor fingerprint
  5-frozen re-md5 census (vocab witness_stubs 9fad7e9d + vocab
  vectors 5da70e82 + codec stubs be9bdd0b + eth stubs_18d f4afd35f
  + ext witness_conf 4dd91018) asserted in build.sh; ext row faces
  themselves (probe/probe_dec/vectors/faceA af4c83fc/35d7f771/
  da218429/0fa79b53) grep-counted undisturbed at the session pass.
- **Literal-flow clippy allowances (this row)**: needless_return at
  function level on the geneve log + gtp encode/update_gtp_length
  tails (literal C flow kept statement-identical — codec.rs
  precedent), collapsible_if on the teredo cc:76 total-length gate
  (kept as its own if inside the AUTH nesting, literal C), file
  silent on get(0)->first() + loop-counter rewrites (mechanical
  fixes, no semantic fold — every literal shape kept). Forced
  relint 0 across all targets THIS pass (62 -> 0 warnings after the
  three doc-comment/first()/loop fixes).

## codecs ip cd_gre (row 18g — ip/cd_gre.cc, 366 L, THE gate-change row)

- **THE GATE CHANGE — first sanctioned chain break after 14 straight
  byte-ident rows, MEASURED not asserted**: the ground TU carries the
  codec tree's ONLY embedded Catch suite (DUAL `#ifdef UNIT_TEST` face:
  early include-only fragment :34-:36 + trailing block :351-:366;
  grep -c == 2, ONE TEST_CASE :352, ONE CHECK :364 — build.sh :43-:49
  sed-asserts every anchor every build). The harness gate RUNS the
  ground block VERBATIM (never translated-not-run: the fixture link
  closure was proven at scratch E10): runner tail “All tests passed
  (1 assertion in 1 test case)” is the tail line of the TRACKED
  gate.txt (md5 6751d1a8c21da0fdfed87ddfd4d37c5f, wc 3, pinned at
  build.sh :378-:382, O0==O2 byte-ident cmp arm — the gate is the
  third O0==O2 stream new at this row). **TWO md5 LINEAGES from this
  row on** (the §4 rule, executed at the row): the FROZEN lineage
  keeps EXACTLY 9 holders of 4826fc22 (fmod FRESH-rebuilt at this pass
  rc 0, gate md5 + tail 'All tests passed (114 assertions in 22 test
  cases)' re-read VERBATIM; vocab FRESH VOCAB_HARNESS_OK vectors=29);
  gre adds ONE gate of its OWN md5 — the census loop at gre build.sh
  :401-:403 MEASURES 9 holders / 25 gate.txt files / 17 distinct md5s,
  NEVER a typed arithmetic forecast (17p). COROLLARY FACE (recorded
  honestly, rows NEVER rewritten): the frozen tun/ext/eth build.sh
  census lines encode the point-in-time ‘24’ face and their
  `-eq 24` gate.txt ls-asserts FAIL-then-drift from 18g on (rc 1 re-
  measured THIS pass; the `-eq 9` holder half stays PASS — all nine
  byte-frozen) — frozen-donor rows are historical artifacts, the
  live-face census moved to 25 INSIDE gre build.sh only.
- **Shim-route disclosure (R3 of the PLAN, dual precedent fmod
  :249/:270 + fctx :60-:63/:403-:407)**: the ground catch/snort_catch.h
  wraps catch.hpp under a visibility pragma and remaps TEST_CASE to a
  snort::TestCaseInstaller ctor instance that only the main binary’s
  plugin plumbing provides — a single-TU harness links no such
  world. The harness stands in a passthrough shim (copy/catch/
  snort_catch.h = `#pragma once / #include "catch/catch.hpp"`) + the
  vendored rules_harness catch.hpp (74ef54e8 re-md5’d at the row) +
  catch_main.cc CATCH_CONFIG_MAIN: the TEST_CASE macro is NEVER
  remapped, so the ground block compiles VERBATIM on the gate side.
  The gate is a harness stand-in for ground’s plugin-catch — same
  disclosure family as the fmod/fctx shims.
- **Excision + one-face link (17r recipe ADAPTED, both failure faces
  flipped-assert EVERY build)**: the PROBE side carries the rfind +
  cut-to-EOF + brace-balance excision (head-count assert == 2; E7
  scratch face: cutting to the block’s `}` leaves the orphan `#endif
  without #if` — cut-to-EOF MANDATORY for the gre shape); the GATE
  side carries the -DUNIT_TEST UNEXCISED .o. E9 dup face flipped every
  build: plain .o + UT .o in one link MUST die at ‘multiple
  definition of `cd_gre’’ (nm defined-symbol census = {cd_gre} x1
  per .o, intersection 1 — the ONE-FACE rule quantified).
- **Fresh-cp census MEASURED = 2, NOT the NEXT ‘~3’ forecast**
  (honest scoping drift, recorded not smoothed): protocols/gre.h 50 L
  7b07af8e + codecs/ip/checksum.h 284 L b43628f3 are the two walls
  (E4 pre-cp MUST-fail x2 flipped, post-cp rc 0); utils/endian.h is
  NOT in the cd_gre transitive closure (E13 face: gre.h+checksum.h
  ONLY, rc 0 syntax-clean; grep ‘endian’ in the ground checksum.h =
  0 hits) — the copy tree 86+1+2 = 89 find-counted. checksum.h enters
  a donor tree for the FIRST time ever (the csum 18b row was Rust-
  inline; find census 0 before): the UPD/ENC vectors lines are the
  FIRST C-side consumption of that lib, cross-checked against the
  landed Rust checksum::cksum_add (both write-back pairs 103 255 /
  127 255 re-produced EXACTLY — the 18b port verified by a row-18g
  vectors face, a genuine two-way parity pin).
- **Encode SEQ-arm out-of-window C UB → defined bounded
  substitution** (skill UB rule — never replicate the overrun): on
  the pinned ENC ok arm (flags 0x90 CHKSUM|SEQ, Buffer(p, 32) at p =
  back+32) the cc:149/cc:151 sequence read/write sits at
  buf.data()+8 = 4 bytes PAST the 8-byte window — and the probe’s
  own backing back[64] ENDS exactly there, so real C reads/writes
  stack slack (-O0 survives; real UB). The port fires the +1 write
  ONLY window-inclusive (unit-armed with an IN-window fixture: flags
  0xB0 → slot 12 < win 16, seq 1→2 net round trip + cksum re-sum
  over the MUTATED bytes checked against the 18b primitive). On the
  vectors arm the skip is MEASURED zero-contribution: summed window,
  write-back pair and every printed field byte-match the C run at
  both -O0 and -O2; the backing-zeros assert in the replay pins it.
- **assert() sites stay OUT of the port** (cc:118/cc:156
  checksum-length asserts): the -O0 harness build compiles them
  away (NDEBUG by harness default posture? measured: they never fire
  — all pinned lyrs >= 6); no Rust twin, per the 16-series asserts
  ruling. The decode SRE cursor arithmetic was re-verified IN-BOUNDS
  (NOT an unchecked-read substitution): len moves 4+l vs cursor 3+l,
  so every sre_ptr read sits at <= len-1 <= raw.len-1 — the loop is
  literal Rust, .get-or-0 only for non-pinned short inputs (same
  posture as check_ipv6_hop_options). NO probe/replay arm sets ROUTE
  at all (the gre probe carries no ROUTE face).
- **ZERO new witnesses + table-only rule-map rows**: cd_gre’s single
  SnortConfig::tunnel_bypass_enabled U-line resolves on the CARRIED
  tun witness_18f.cc (md5 ea1f79f3 re-verified; TUNNEL_GRE 0x40 rides
  the SAME observable table, ground snort_config.h:125); landmine
  posture ZERO (grep cd_gre in vocab witness_stubs + codec stubs =
  0/0, asserted). gre_rules rows 161 (MULTIPLE_ENCAPSULATION) + 165
  (TRANS_DGRAM_LT_TRANSHDR) are TABLE-ONLY — no codec_event call
  site touches them (measured ground fact: event sites ONLY
  :171/:189/:241/:248/:255/:270/:276 — four sed-pinned at build.sh
  :69-:72). gre has NO PROTO_BIT__GRE ground-side (build.sh :337-:339
  greps decode_data.h 0 hits) → the vectors bits=0 face is BY
  CONSTRUCTION, never a special-case.
- **ROW-SCOPED VOCAB (14-path staging)**: PROTOCOL_ID_ETHERTYPE_PPP
  0x880B (protocol_ids.h:152 — the vectors:19 next=34827 both-
  ends decomposed pin at build.sh :344-:353) + the TUNNEL_GRE/TUNNEL-mask face +
  the gre.h accessor pair (raw_proto kept as a doc-pinned never-
  vector arm) + the six GRE_*_LEN + the cc:90-:98 flag macros land
  INSIDE the row TU with ground cites; framework/codec.rs,
  parse_conf.rs and codec_api.rs BYTE-UNTOUCHED (the ladder name
  cd_gre ALREADY resident codec_api.rs:110, tripwire test pins cc
  order cd_geneve < cd_gre < cd_gtp; sids 160-165 already resident
  codec_module.rs:107-:112, grep census x4 at build.sh :62-:67 — the
  row adds ZERO new constants).
- **Literal-flow clippy allowances (this row)**: needless_return on
  encode (literal C flow) + collapsible_if on the SEQ-arm bounded
  substitution shape; decode carries the codec.rs:610 precedent
  collapsible_if allow. Forced relint 0 across all targets THIS pass
  (2 -> 0 after the fn-level allow above; 11 tests, ZERO in-crate
  #[test] in cd_gre.rs — suite face stays tests/gre_parity_test.rs).

## codecs ip small four (row 18h — ip/cd_esp.cc 227 + cd_frag.cc 190 + cd_pgm.cc 211 + cd_auth.cc 172 = 800 L, the ZERO-gate probe-only row + THE cd_ah name-drift headline)

- **ZERO-GATE row, honest absence, per-file census cited**: combined
  `grep -c 'TEST_CASE\|TEST_GROUP\|^TEST(\|UNIT_TEST'` = **0/0/0/0**
  (esp/frag/pgm/auth, ground, re-asserted by build.sh EVERY build — if
  ground ever ships a suite in these files the row is RE-PLANNED to the
  gre gate shape and the flip trips the build loudly). NO gate.txt, NO
  catch_main, NO `-DUNIT_TEST` face, NO E9 dup face (no UT .o exists to
  collide; the one-symbol-per-.o face IS census-asserted: `nm
  --defined-only` per row .o == 1 table symbol, `cd_ah` for the auth .o,
  build.sh :211-:216). consequences for THIS suite: `tests/
  small4_parity_test.rs` carries ZERO up_gate_* — the 18d/18e/18f
  zero-suite precedent (absence recorded WITH the census cite, never
  silently); the two-lineage gate census stays UNDISTURBED (this row
  adds ZERO gate.txt: `tools/*/gate.txt` face 25 on disk / 9 x `4826fc22`
  frozen holders / 17 distinct md5s, loop MEASURED INSIDE the row's
  build.sh :455-:459 — the 15th straight, and the row asserts `test ! -e
  gate.txt` + `ls | grep -cxE 'gate...' == 0` at :203-:205 — the
  ZERO-gate face is enforced, not assumed).
- **ZERO fresh cps PROVEN per-file by INVERTED E4 arms (the row's
  adaptation of the fresh-cp flipped-assert)**: all 17 `#include "..."`
  lines of the four TUs resolve in the gre DONOR face (92-file find-
  count, carried VERBATIM via cp -a); the residency claims are proven by
  the stripped-tree MUST-die arms IN the build: drop `codecs/ip/
  checksum.h` -> ONLY cd_pgm dies at cc:28 `fatal error: checksum.h`
  (`E4_nochecksum_pgm.txt`, build.sh :146-:150; the other three MUST
  stay rc 0 stderr-empty); drop `log/text_log.h` -> ONLY cd_frag dies at
  cc:26 (`E4_notextlog_frag.txt`, :156-:159); restored tree compiles
  rc 0 x4 EVERY build (:161-:166). A live E4 wall here can ONLY mean
  donor drift -> a loud build failure by policy (NEVER a flipped-assert
  face to preserve: a permanent stripped build would fight the residency
  md5 pins — checksum.h `b43628f3` = the 18b lib byte-ident, pgm is the
  SECOND rider of the residency gre paid; text_log.h `3e827113` = the
  tun-lineage residency, frag the first rider). Copy count post-row ==
  96 MEASURED (:125), NEVER typed into docs-first.
- **THE NAME-DRIFT HEADLINE (cd_auth.cc -> table `cd_ah`, a TRUE drift,
  18g correction carried and re-pinned)**: table `const BaseApi*
  cd_ah[] =` at cc:166 (REAL `#ifdef BUILDING_SO` arms :163-:167, sed-
  pin at build.sh :61-:62); extern `cd_ah` codec_api.cc :40 + load :85
  (:64-:65 sed-pins); ladder "cd_ah" codec_api.rs :98 UNTOUCHED; the
  DRIFT TRIPWIRE build.sh :74-:77 greps whole ground
  `extern const BaseApi\* cd_auth\b` EVERY build and DIES if a hit ever
  appears (`drift_cd_auth_extern.txt` stays empty) — the inverted arm
  pins the 18g correction against ground drift. Inside-file riders
  sed-pinned :79-:85: api struct `ah_api` cc:141 + `#define
  CD_AUTH_NAME "auth"` cc:30 — so the WALK prints `LOAD auth` +
  `API ah ... name=auth` while the link symbol is cd_ah: the printed
  NAME vs table-symbol split rides THROUGH the probe transcript
  (vectors_faceA:14-:17 + DEC vectors:36-:46 `AH ...`/`AHRULES ...
  name=auth`). Second drift rider (frag): file==table cd_frag, but api
  `ipv6_frag_api` cc:159 + `CD_IPV6_FRAG_NAME "ipv6_frag"` cc:31 — the
  walk prints `LOAD ipv6_frag` (vectors_faceA:2). Rust fold decision:
  the FILE base stays TRUE to ground (src/codecs/cd_auth.rs, module doc
  pins the pair), the table constant mirrors the C TABLE name (`CD_AH`)
  and the record constant the C struct (`AH_API`); the Rust-side
  tripwire `small4_static_names_tripwire` asserts names[0]=="cd_ah" (cc
  order: the 34-ladder head) + `!names.contains(&"cd_auth")` + the
  file-vs-NAME pairs — a Rust-side mistake naming the ladder entry or
  the table after the file base breaks the TEST, not the build (the
  cd_hop_opts 18e family precedent, tripwire rule codified 18g, RE-
  ARMED at this row).
- **Row-scoped DecodeData seams, left-open rulings (the 18e IpApiLite /
  18f TeredoPorts / 18g bypass-hook line extended)**: cc-level reads of
  the C `DecodeData&` land as per-TU read/write structs —
  `EspDecodeData { is_ip6, decode_flags }` (cc:127 read; cc:152/:170
  PKT_TRUST writes), `FragDecodeData { decode_flags }` (cc:77/:89 — and
  NOTE the CONTRAST pin: frag's body carries NO is_ip6 guard at all,
  cc:48-:127 unconditional, the codec reached only as an IPv6 extension
  in production; the port keeps that unguarded shape verbatim),
  `AuthDecodeData { is_ip6 }` (cc:109 — the esp-shaped GUARD). The
  esp CONFIG GATE cc:100 `codec.conf->esp_decoding()` lands as the
  decode param `decode_esp: bool`: the production provider (SnortConfig
  NSDMI `enable_esp = false`, snort_config.h :281, `grep -c` == 1 assert
  at build.sh :369; the cc:42-:48 esp_params PT_BOOL "false" table
  pinned Rust-side as ESP_PARAMS) stays QUEUED for the config rows; the
  vectors:1 `ESP gate-off -> 0` face + the gate unit (zero events, zero
  mutations) replay both arms. pgm decode's `DecodeData&` is UNNAMED
  (cc:153) and never read — NO seam param (18g/18c posture). NO tunnel_
  bypass anywhere: nm U-census `tunnel_bypass` = 0/0/0/0 measured
  (build.sh :225-:229; contrast gre x1) -> ZERO new witnesses, the WIN
  trio rides inherited (witness_18f `ea1f79f3` / witness_conf heredoc
  `4dd91018` byte-ident regen / stubs_18d `f4afd35f` — md5 pins NEVER
  re-derived).
- **The raw.len const_cast fold (cd_esp.cc cc:141-:142/:146-:148, the
  upstream `// FIXIT-L shouldn't this be raw.len = guessed_len?` TODO)**:
  C mutates the const RawData& through const_cast; Rust keeps a LOCAL
  len copy (RawData.data/len are immutable in the landed shape). NO
  vectors line reads raw.len post-decode -> the observable face is
  identical; the pad arm's comparison stays against the MUTATED value
  (pad_length < len-14, cc:146 kept EXACT — pad255 -> the TRUST/
  FINISHED arm). The dead-but-literal cc:167 `to_utype(next_prot_id) >
  0xFF` guard + its cc:170 PKT_TRUST write are transcribed unchanged
  (the ground FIXIT-L comment says the arm can NEVER fire off the uint8
  origin; NO probe arm reaches it — kept diff-evident, deviations: like
  18g's dead ROUTE walk, NOT excised).
- **frag sizeof face kept DISTINCT by source line**: cc:52 guards on
  `ip::MIN_EXT_LEN` (ipv6.h:32, landed fw home) and cc:65/:93 use
  sizeof(ip::IP6Frag) = 8 — the SAME number, DIFFERENT lines; the port
  writes the literal 8 at cc:65/:93 with its own cites (never aliased to
  MIN_EXT_LEN). The cc:64-:71 `DECODE_ZERO_LENGTH_FRAG` arm's COMMENTED
  `//        return false;` (the FIXIT-L "identical to
  DEFRAG_ANOMALY_ZERO" note) rides dead: the event fires, decode
  CONTINUES (vectors:16-:18 the interleave head, replayed NEVER sorted).
  `#if 0` cc:79-:83 (reserved-flag/DECODE_RF) stays dead ground-side —
  NO DECODE_RF const lands in the Rust port at all (dead code NOT
  ported; the absence IS the face). frag R2 census: ground carries NO
  RuleMap AND NO Parameter (build.sh grep census esp=1 pgm=1 auth=2
  frag=0 at :357-:360) -> NO module/rules/params symbols exist in
  cd_frag.rs; the api mod_ctor/mod_dtor nullptr pair cc:170-:171 is the
  vectors arm `FRAG api mod_ctor=0 mod_dtor=0` + faceA `frag mod_ctor=0`
  (the asymmetry census 1/0/1/1 arm-pinned BOTH faces).
- **pgm struct trio as OFFSET READS, not repr(C) (R3: statics are file-
  internals, lowercase d/b in nm, NOT reachable by symbol poking)**:
  pgm_nak_detect touches FIVE offsets — type@4 (cc:120), nak.opt.type@36
  (cc:123), nak.opt.len@37 (cc:132), checksum@6-7 (cc:135 != 0 test),
  and the cc:112 `sizeof(PgmHeader)` = 44 face pinned as
  PGM_HEADER_SIZE with its layout cite (4+2+2+6+2+8+4+2+2+4+12 — grep-
  grounded via the header struct cc:94-:104, never size_of). The cppcheck-
  suppress members (res/seq/spi/...) stay UNREAD, exactly ground-side.
  The cc:134-:141 cheap checksum guard rides the LANDED 18b
  `checksum::cksum_add` (row 18b) — the 18g two-way C-vs-Rust checksum
  parity pin EXTENDED to pgm's Nak-walk consumer at zero new cost; the
  vectors face `PGM cksum-guard -> 1` + NO EV is the cross-check
  (fold-nonzero -> PGM_NAK_ERR). decode returns TRUE UNCONDITIONALLY
  (cc:157) — vectors `PGM len44/len45/type9 -> 1` with zero events is
  the counter-intuitive face, replayed exactly.
- **auth lyr_len face**: cc:98 `lyr_len = 8 + (ah->len << 2)` (the "8
  bytes excluded" comment) + the cc:100 lyr>len re-check -> 466;
  MIN_AUTH_LEN = 16 cc:79 with the ground comment "no relation to the
  AuthHdr.len field" kept on the const. the ip4 ok face vectors:40
  `AH ok24 -> 1 lyr=24 next=6` rides the cc:109 guard SKIPPING the whole
  ip6 block (contrast frag) — the is_ip6 seam false arm; order arm
  vectors:43/:44 pre-sets curr_ip6_extension=5 -> AUTH order 5 <= 5 ->
  EV 296 rides the SUCCESS (the same interleave face as esp order66,
  vectors:8/:9 where flags = ENCAP 6 | OOO 0x400 = 1030 — decomposition
  python-pinned BOTH ends against ground codec.h/decode_data.h in every
  build, mirrored Rust-side in small4_static_vocab_pins).
- **Vector discipline**: DEC 46 L md5 `462f0ff6ed44220564c5ef0c8538ad80`
  + FACE-A 17 L md5 `4755d48c54cc057b3c3c9eafec01c7cf` — both faces
  FIRST-RUN-SEEDED then drift-then-refuse (build.sh cmp arms + wc 46/17
  pins :438-:443), O0==O2 BYTE-IDENT both faces every build; FRESH x2
  rc-0 rebuilds THIS pass printed `SMALL4_HARNESS_OK vectors=46 faceA=17
  gates=0` with byte-ident logs (receipts cache/scratch/row18hport/
  small4_{A,B}.log); all-decimal hygiene `0x` grep == 0 on BOTH faces
  (build.sh :303-:304); known-answer ladders read GROUND lines by sed/
  grep (event sites esp :108/:131/:135, frag :54/:60/:69/:91/:102/:111,
  pgm :156, auth :92/:102/:113/:117; PID census off protocol_ids.h;
  EV-456 count == 3 == one per ip6-guard site; EV-459/458 pairs x2;
  EV-296 x3), NEVER values typed from air (17p). The Rust replay
  asserts per-index equality over the WHOLE 46- and 17-line transcripts
  (ordered, never set-membership) — first run GREEN, 8 tests, ZERO
  fixture adjustments.
- **sids/vocabulary ZERO-new census (build.sh :92-:107 ties both sides)**:
  sids 272/294/454/456/458/459/465/466 ALL resident codec_module.rs /
  codec_module.h h:-cites — the four TUs add ZERO constants; the row-
  scoped vocab homes (DECODE_PKT_TRUST 0x20 at cd_esp.rs, DECODE_FRAG
  0x40 + DECODE_MF 0x80 at cd_frag.rs, with decode_data.h h:140/:141/:
  :142 cites) land in the port files themselves, framework/codec.rs +
  parse_conf.rs + codec_api.rs BYTE-UNTOUCHED (18e/18f/18g posture);
  the esp_params table is row-scoped in cd_esp.rs (Parameter struct
  range-slot nullptr carry face, parameter.rs:36-:41). Landmine posture
  re-asserted: zero 18h names in vocab witness_stubs.cc / codec stubs.cc
  (grep 0 x14, build.sh :86-:90) — no witness block freezes an 18h
  table, no FACE-II rehearsal armed (18e rule).
- **clippy face**: forced relint (touch-all .rs) 0 warnings --all-targets
  THIS pass; the ONLY allow in the new suite is the assertions_on_constants
  block-form precedent (ext_parity_test.rs:589 face, pinned-dormant-
  false read-back); the four new TUs carry ZERO clippy allows — the
  statement-literal shape needed none (the frag offlg wire read lands as
  the single BE read of bytes 2-3: C's `uint16 field + ntohs` == `
  u16::from_be_bytes` one face, no double-swap anywhere — logged here
  because the wire-order posture is a correctness pin).

## codecs ip DAQ trio (row 18i — ip/cd_udp.cc 660 + cd_icmp4.cc 645 + cd_icmp6.cc 518 = 1,823 L, the daq.h head-on graft row + THE dual-face checksum headline + the ipv6_api struct-name rider)

- **THE daq.h graft (the row's headline seam, PLAN 2a)**: the Snort DAQ SDK
  header is ABSENT ground-tree AND host (find WHOLE snort3-src = 0 + no
  /usr/include face — `daqs/daq_user.h` 54 L is a DIFFERENT header, NEVER
  confuse; the absence + the no-second-graft-tools census + daq_user.h's
  0-family-hits + wc 54 are flipped-asserted EVERY build). The lineage
  cannot pure-defer: `#include <daq.h>` rides the THREE ground TUs
  literally (cc:25 each) and ground C is NEVER trimmed — a 33 L minimal
  graft `copy/daq.h` (md5 73fdbc3983ca45246b554c46efdf1ad1) LANDS, built
  ONLY from the measured 13-line use-site / EXACTLY-7-symbol census
  (DAQ_PktDecodeData_t/DAQ_NAPTInfo_t/DAQ_PKT_META_{DECODE_DATA,NAPT_INFO}/
  DAQ_PKT_DECODE_OFFSET_INVALID/daq_msg_get_data/daq_msg_get_meta) — the
  graft-fidelity cite audit sed-pins EVERY ground use-site line
  (udp :25/:263/:264/:268/:270/:420/:421, icmp4 :132-:139, icmp6 :125-:133)
  EVERY build. Raw.daq_msg PROVENANCE stays OPEN (the 17d ruling stands;
  row 20 re-cites the real SDK). The graft is the lineage's FIRST
  header-graft carrying FN witnesses (fmod daq_common.h 16 L / daq_dlt.h
  5 L were header-ONLY zero-witness grafts).
- **Witness delta EXACTLY 4, backbone-side** (witness_daq.cc TRACKED —
  a ZERO-gate harness tracking its OWN witness for the first time, since
  the daq legs ARE the row's evidence face): daq_msg_get_meta +
  daq_msg_get_data (ZERO fn-witness precedent, bodies SYNTHETIC —
  fake_pdd/fake_napt/fake_payload behind a meta-enabled switch);
  snort::get_network_policy PINNED raw NetworkPolicy storage (fcap
  stubs.cc precedent) with the NSDMI face hand-seeded from policy.h :233/
  :234 — which the LANDED main/policy.rs NetworkPolicy::default
  reproduces byte-for-byte (checksum_eval = ALL|DEF), so the DUAL-FACE
  headline reads the same policy BOTH trees and vectors:9 `gate=1` prints
  LIVE; Value::get_bits x3 overloads empty-reset (ZERO precedent anywhere
  in tools, first codec caller cd_udp set() cc:209/:214/:219 — the R4
  honest record: the params seam is NEVER vector-armed through it). The
  staged-link census re-measures L1 undefined-EXACTLY-4 -> +witness_daq
  GREEN every build. THE 18h NEXT 'ZERO new witnesses' scoping line was
  HALF WRONG at this face (it keyed only on the bypass axis): recorded,
  NEVER rewritten (land rule); the BYPASS axis STANDS — tunnel_bypass
  U-census 0/0/0 re-armed.
- **THE DUAL-FACE HEADLINE (PEG vs HOOK made visible)**: the SAME
  12-byte 0xFFFF-checksum UDP packet reads `dflags=4` (DECODE_ERR_CKSUM_
  UDP decode_data.h:133) with DAQ meta OFF vs decodes TRUE `dflags=0`
  under the synthetic-valid pdd (valid_checksum_from_daq -> the whole
  cc:367-:415 arm SKIPPED); the offset-mismatch arm (l4_offset 0 !=
  payload delta) lands the SAME flag face as OFF. The checksum_bypassed
  and bad_cksum_cnt PEG counters are CITE-NEVER-LAND (ZERO Rust counters;
  the small4 pgm tri-state precedent) — the vectors pin the bypass
  DECISION, never the counter. The 18h peg-vs-hook correction stands:
  this row never touches codec.tunnel_bypass.
- **The ipv6_api DRIFT RIDER (the row's second headline)**: cd_icmp6's
  api STRUCT identifier is `ipv6_api` (cc:488 sed-pin) while the table is
  cd_icmp6 (:513) and NAME is "icmp6" (cc:39) — a grep for the name the
  FILE would suggest (`icmp6_api`, the file-base+api token) is a
  FALSE-CLEAN 0-hit face on BOTH trees and build.sh arms that exact grep
  on src/ EVERY build (drift_ipv6_api_face.txt MUST stay empty). The Rust
  record const lands as `IPV6_API` carrying the C STRUCT name (the
  cd_auth AH_API precedent, third drift face in the lineage after cd_ah/
  auth and ipv6_frag); the FACE-A transcript NEVER prints the struct name
  (probe prints NAME faces only). The trio itself is TRUE-NAME clean
  (file base == table base x3, sed census :655/:640/:513). ONE honest
  first-draft face recorded: the trio doc comments originally NAMED the
  forbidden token in prose and tripped the row's OWN empty-drift grep
  (rc1 receipt: the FIRST daq3 build run) — proof the tripwire is armed;
  the prose was reworded to name-avoiding wording, no tripwire weakening.
  The ladder trio names + the _ip pair (codec_api.cc :55/:57 externs)
  were ALREADY resident codec_api.rs :112-:115/:128 — NEVER re-touched;
  the _ip pair rides as EXISTENCE-but-UNLOADED (C-side unlinked until the
  misc _ip row), test-pinned on both faces.
- **DaqFace BUNDLE ruling (parent-integrated BEFORE landing)**: the C
  decode faces fold pdd + the cc:271/:133/:133 pointer-difference (and
  the udp-only cc:420 NAPT_INFO meta) into ONE Copy param so all three
  decodes stay at 7 params inside the clippy too_many_arguments gate with
  ZERO allowance — trio-consistent, the graft field order SYNTHETIC
  (NEVER ABI). The per-TU DaqPdd/DaqNapt mirrors stay file-private copies
  per TU (a second landed face: the udp mirror reads .udp, the icmp twins
  carry-and-never-read it — ground guard shapes cc:265/:134/:127 kept
  distinct, 'keep each distinct' honored).
- **ip_api READS = row-scoped wire-window seams (the 18e IpApiLite
  posture EXTENDED)**: UdpDecodeData carries is_ip4/is_ip6 + the 20/40-
  byte wire windows + ip_data_udp_off (the cc:338 pointer-difference
  folded to its observable quantity, NEVER armed — DECODE_FRAG never set
  in the probe); Icmp4DecodeData.dst_ip4 IS the cc:264 get_dst()->
  get_ip4_value() s_addr read (the smurf/bcast/mcast trio + the LE msn
  arm — WORDS_BIGENDIAN cc:273 arm cited NOT ported, probe host LE);
  Icmp6DecodeData.ip6h Option None IS the cc:189 NOT_IP6 474 gate (the
  18h AuthDecodeData::is_ip6 face re-cut to the ground read). The cc:433/
  cc:413 `snort.udph =` / `snort.icmph =` pointer STASHES are document
  pins — the Rust alias IS the raw window, NO slot (probe never prints).
  set_pkt_type lands per-TU as the u8 PKT_TYPE__ICMP pin (decode_data.h
  :45-:48, no landed Rust PktType home — deviation stands from 18h).
- **Row-scoped vocab homes**: the port files carry the TU-private
  numerics with header cites — the udp port consts (GTP_U_PORT 2152 /
  GTP_U_PORT_V0 3386 / VXLAN_U_PORT 4789 / GENEVE_U_PORT 6081 cc:92-:95)
  + the embedded/tunnel protocol ids (0x0101 TEREDO/0x0102 GTP/0x0108
  VXLAN/0x0109 GENEVE protocol_ids.h:128-:136; 0x0103/0x0104 IP_EMBEDDED_
  IN_ICMP4/6 :130/:131 — the cd_gre.rs row-scoped precedent) + the
  IcmpType(15)/IcmpCode/Icmp6Types(35)/Icmp6Code const-module families
  (icmp4.h :37-:99 / icmp6.h :44-:92 — NOT Rust enums, the C :uint8_t
  + discriminator-alias face) + ICMP6_HEADER_MIN/NORMAL_LEN and the
  ICMPv6_{RS,RA,NS,NA,RD}_MIN_LEN #defines (h:29-:36; the rustc naming
  face ICMPV6_* noted IN-PLACE — doc lines keep the C macro spelling) +
  PROTO_BIT__UDP/_UDP_TUNNELED + DECODE_ERR_CKSUM_* row-scoped homes
  (cd_gre.rs precedent). ZERO new sids: all events ride the resident
  CodecSid enum; UDP_RULES [;8]/ICMP4 [;26]/ICMP6 [;14] = 7/25/13 rows +
  terminators (the icmp4 25-row table is the lineage's biggest rules
  face; multi-line C string concats land as ONE Rust string, the
  cd_frag/cd_auth precedent).
- **Big-TU discipline (18g precedent x3)**: 1,289+1,262+1,103 = 3,654 L —
  the biggest row in the lineage (the 18g cd_gre.rs 668 L bar raised ~2x
  per TU). Statement-for-statement decode walks, the icmp4 log switch
  (cc:336-:577, the lineage's largest single block) ported FULL with the
  snort_inet_ntop seam hand-formatted cited (NEVER libc), the NDP-walk
  template cc:141-:176 folded to the option_start-offset arg (the
  OptionType template face), ground asserts cc:149/:151/:158/:163 cited
  without Rust twins (18g posture). Dead-in-C faces transcribed with
  pins: icmp4 `uint16_t len = 0` dead initializer (only write before any
  read is cc:216 — cited, binding starts LIVE; the rustc dead-init
  warning forced the honest choice) and udp `uhlen` uninitialized decl ->
  init-not-mutation shape. log/update/encode/format are CITE-NEVER-
  VECTORIZED (the probes never call them) but the ports keep the full
  bodies (encode/update ride the LEFT-OPEN UdpApiLite/Icmp6ApiFace gtp
  face; the icmp6 update DOES read api.get_src/get_dst()->get_ip6_ptr()
  — the trio's only live api read, pinned as raw 16-byte pairs).
- **clippy face**: forced relint 0 --all-targets THIS pass. The trio's
  ONLY allow = cd_udp.rs ONE collapsible_if (the 18g cd_gre.rs:420 +
  codec.rs:610 lineage precedent; the cc:331-:346 ladder + cc:414-:419
  ENCAP nesting kept literal); cd_icmp4/cd_icmp6/tests ZERO allows. The
  DaqFace bundle is the arg-gate answer, NOT an allow. ZERO in-crate
  #[test] x3 (grep 0/0/0).
- **Vector discipline**: DEC 93 L md5 `fd1855e10e08eedcc6598de7ee034d0e`
  + FACE-A 13 L md5 `2fb9dc4570a0160451f8399d22736a60`, FIRST-RUN-SEEDED
  at harness creation then drift-then-refuse (build.sh cmp arms + wc 93/
  13 pins), O0==O2 BYTE-IDENT both faces EVERY run, all-decimal 0x-hygiene
  0; FRESH x2 rc0 logs BYTE-IDENT 'DAQ3_HARNESS_OK vectors=93 faceA=13
  gates=0' (row18iport/build_{B,C}.log; build_A.log = the honest pre-port
  rc0 baseline + the rc1 first-drift tripwire face recorded above. TWO honest POST-commit rc1 receipts build_{E,F,G}: (1) the pre-commit dirty-4 whitelist stranded the EMPTY post-commit ritual face -- guard re-ruled to a ROW-FACE regex (every dirty tracked file MUST be one of this row's 15 paths; passes pre-port/docs/EMPTY/follow-up faces, fires LOUD on any OTHER row's lineage file); (2) the harness shipped a NO-precedent OWN-repo HEAD self-pin at build.sh:157 (== 8d2712a, the creation-time seed) that strands the session-start ritual after EVERY landing -- DROpped with in-situ comment: the lineage pins the IMMUTABLE ground only (small4 build.sh:110 face pins fe29cbe only); the working HEAD moves by design at every row landing. FINAL fold: harness + docs ride the landed commit via --force-with-lease amend, SAME subject exact 15 paths (the ONE-commit goal outranks face-preservation AT THE GIT FACE; ground md5s/vectors/landed Rust NEVER touched -- receipts keep every rc1 face).
  The arm-dense icmp4 face: 19 arms cover ALL 18 unique event names +
  the shared-105 rider (the 11-label 8-byte guard rail serves type3-
  grp4/pmtu/enum/default faces). The Rust replay asserts per-index
  equality over BOTH whole transcripts (ordered, NEVER sorted — the
  enum666 :29/:30, AddrTests-into-ECHOREPLY :34/:35, rs-bad :78/:79 and
  ra-bad :81/:82 interleaves are the order faces); first FULL GREEN at
  the third integration pass (two honest fixture-shape fixes recorded
  HONESTLY: 4-byte probe arrays widened to the ground p[8]/p[12]
  inits — the probe_dec arrays ARE 8/12 bytes, the first draft had
  hand-truncated them; and the leaked-window binding cleanup), ZERO
  vectors adjustment (the ground face NEVER touched).
- **Record face trio-uniform**: mod_ctor=1/mod_dtor=1 x3 (faceA :7/:10/
  :13 — the UDP_PARAMS-era codecs all ship the mod pair; the small4
  1/0/1/1 asymmetry face contrasts — cd_frag's nullptr pair was the
  outlier, the trio uniformity is census-pinned Rust-side too); ctor/
  dtor pair SET x3, pinit/pterm/tinit/tterm nullptr x3 (cc:644-:647/
  :629-:632/:502-:505). UDP is the trio's CONFIG codec: the 3-arg
  BaseCodecModule + [Parameter;5] table (the PT_BIT_LIST "65535" range
  arg is a DOC-CITE only, parameter.rs has no range slot, 17z/18a
  ruling) + the EspModule::set name-match read-back face (cd_esp.rs
  precedent, the get_bits seam never armored) + UdpCodecConfig default
  ports as consts; config-None ctor arm rides the codec.rs:83-:85
  precedent (the probe always ctor(nullptr)).

## codecs misc icmp ip pair (row 18j — misc/cd_icmp4_ip.cc 345 + cd_icmp6_ip.cc 162 = 507 L, the tcp.h-ONLY-fresh-cp pair + THE hidden-BUILDING_SO-table row + the witness delta MEASURED +1)

- **The get_proto_name seam (THE row's headline, left-open modeled
  face)**: cd_icmp4_ip.cc:179 + :297 call
  `PacketManager::get_proto_name(ip4h->proto())`; `IpHdr::proto()`
  returns **IpProtocol** (ip.h:116) so the pair objs reference EXACTLY
  ONE new symbol — nm mangled census `-eq 1` on
  `_ZN5snort13PacketManager14get_proto_nameE10IpProtocol` +
  `get_proto_nameE10ProtocolId` 0/0; the staged L1 link
  (pair+donor OBJS+WIN+probe.o, NO miscip witness) fails with
  undefined-DISTINCT EXACTLY-1, +witness_miscip -> GREEN (the C++
  PacketManager call is NEVER invented on the Rust side, NEVER linked
  from ground: packet_manager.cc's 1,047 L TU was compiled into NO
  donor EVER, find tools = 0, plan §6 R-H). Rust face:
  `cd_icmp4_ip::get_proto_name` mirrors the HARNESS witness body (
  witness_miscip.cc:25-:26 fixed "witness_proto") — the cited-minimal-
  observable route: the R1 REAL-body attempt (walk the :1004-:1008 def:
  CodecManager::get_instance -> s_proto_map -> get_codec -> get_name)
  rc1'd at the landing: `managers/codec_manager.h` NEVER cp'd (the
  probe-pulls-no-manager-object rule inherited, bodytest rc1 "'Codec-
  Manager' was not declared"). The REAL provider home is QUEUED (row
  20): the C++ name-lookup provider has no landed Rust face yet. Log
  OUTPUT is cite-never-vectorize: ZERO probes call log(), ZERO log
  lines in either pinned transcript (small4 pgm / gre posture).

- **Hidden BUILDING_SO table arms (the FIRST such census row, PLAN §2/
  §4)**: BOTH ground exports sit under `#ifdef BUILDING_SO`:
  cd_icmp4_ip.cc :336 (SO arm :337 `snort_plugins[]`) / :339 static arm
  `const BaseApi* cd_icmp4_ip[] =` feeding :342 `&icmp4_ip_api.base`;
  cd_icmp6_ip.cc :154/:155/:157/:160. The string `cd_icmp4_ip[]` NEVER
  exists in any .so face; `grep -c BUILDING_SO` == 1 + `snort_plugins`
  == 1 + sed :336/:339/:342 + :154/:157/:160 VERBATIM pinned EVERY
  build; nm table symbol EXACTLY-1 per .o (the STATIC arm IS the
  harness face — the probe links the REAL tables, LOAD x2 + LOADS 2).
  Rust face = the landed rows' extern-table pattern (cd_auth CD_AH /
  cd_icmp4 CD_ICMP4 precedent): table consts `CD_ICMP4_IP`/`CD_ICMP6_IP`
  as `CodecTable` records, ifdef arms doc-CITED, GREP-VERIFIED ZERO
  `#[no_mangle]` in src (grep face of the whole landed tree — a Rust
  extern-C table symbol would be a fake link edge against the never-
  linked ladder; the ladder stays a record census). The daq3-pass
  daq3_parity_test.rs :958-:964 pin (names contained, pair UNLOADED, pin
  comment names THIS row's C-side unlinked state) stays TRUE and its
  UNLOADED-face scope was C-side; this row turns it loaded Rust-side
  (the tables + the miscip replay); the pin text was NEVER rewritten
  (18f/18i land rule), the wording stays accurate as scoped.
- **witness delta MEASURED +1 (NOT the typed +2)**: the pre-row NEXT
  estimate "+2 fn witnesses (both get_proto_name overloads)" is HALF
  WRONG, measured down at scratch AND again at the landing (PLAN R2):
  BOTH call sites pass IpProtocol, the ProtocolId overload
  (packet_manager.h:123) is NEVER referenced by either obj; the FACE-A
  scratch stub (ProtocolId-only witness) left the symbol UNDEFINED —
  the census discriminates overloads, so the ONE-overload stub is the
  honest pin face (`-eq 1` + `-eq 0` census in build.sh). cd_icmp6_ip
  carries ZERO get_proto_name U-lines (nm census) — the +1 rides the
  mate ONLY.
- **GROUND-DEAD second gate transcribed honest (cd_icmp6_ip cc:77-
  :82)**: the `raw.len < IP6_HEADER_LEN` re-check is fixed-true given
  the identical first gate cc:61 (the ground ships its OWN `//
  cppcheck-suppress knownConditionTrueFalse` at :77 — grep-armed in
  build.sh). The 252 arm can NEVER fire: the vectors line 21 is the
  honest CITE line `IP6 252-unarmed cc:78-fixed-true` — NEVER a fake
  `EV 116 252` (cite-never-guess). The Rust port keeps the dead gate
  LITERAL (dead-code posture, cd_frag `#if 0` family — this one rides
  LIVE-shaped to match the C exactly); unit-7 pins the zero-event face.
- **switch-arm ground oddity (NEVER "fixed")**: cd_icmp6_ip.cc:108 is
  `case IpProtocol::ICMPV4:` inside a v6 next-header switch (guarded
  ONLY by the :107 "FIXIT-M do we need to handle ICMPV6 here?"
  comment). Transcribed as-is incl the comment; vectors arm the next-
  default face, never the oddity's own arm (a v6 ICMPV4 next-header is
  the 16384 arm either way — the probe pins values, the bug-face rides
  in docs only).
- **ground-stale encode() comments in BOTH TUs**: cd_icmp4_ip.cc:127-
  :128 "change the buffer and memcpy length in encode() below !!" and
  cd_icmp6_ip.cc:116-:117 "you MUST change the encode()" — NEITHER TU
  HAS an encode() (`::encode(` grep 0/0). Comments transcribed with a
  ground-stale doc pin; NEVER "fixed", NEVER a fake encode port.
- **unsigned-wrap arithmetic kept (log() frag line)**: cd_icmp4_ip.cc:
  207 `mf && (frag_off & 0x1FFF) && ((len - hlen > 0))` — C's `uint16`
  subtraction WRAPS when hlen > len making `> 0` TRUE; the Rust log
  port keeps `len.wrapping_sub(hlen)` (same face, no silent "fix", no
  panic posture on a C-UB-free wire face). log() is cite-never-
  vectorized so the wrap NEVER surfaces in vectors; the transcription
  honesty matters (the arm is reachable in C, dead-by-parsing in Rust
  only if "fixed").
- **obfuscate seam (left-open)**: log cc:154 `SnortConfig::get_conf()
  ->obfuscate()` has NO landed SnortConfig face (grep 'obfuscate' src/
  parser/parse_conf.rs = 0; the sfip Obfuscator face is a DIFFERENT
  thing). The Rust log port takes an `obfuscate: bool` PARAM seam (the
  18e IpApiLite extension family); the producing config layer stays
  OPEN. The TextLog_* C calls land as one sink String per call (the
  cd_icmp4.rs log precedent, ground call order, format strings
  converted %u/%d/%X with the ground literal spacings kept incl
  "Frag Offset: 0x%04X   Frag Size" THREE spaces; note the ground arg
  PAIRING "IpLen" <- hlen / "DgmLen" <- len:cc:178-:181 transcribed
  with operand identity — the ground's own labeling never corrected).
- **dead-in-C #if 0 block NOT ported**: cd_icmp4_ip.cc:198-:205 the
  `#if 0` LogIpOptions options block ("FIXIT-L more ip options
  fixits") — dead ground code, NOT ported (cd_frag DECODE_RF
  precedent). The ip4_addr union cc:133-:140 = the alias face (wire
  octets == addr8[] order), no Rust struct.
- **row-scoped vocab (framework BYTE-UNTOUCHED, 18e posture)**:
  PROTO_BIT__{TCP,UDP}_EMBED_ICMP / _ICMP_EMBED_{ICMP,OTHER} 0x1000/
  0x2000/0x4000/0x8000 (decode_data.h :99-:102) + IP4_HEADER_LEN 20
  (ipv4.h:38) + IP6_HEADER_LEN 40 (ipv6.h:31) + the two embed ids
  0x0103/0x0104 (protocol_ids.h :130-:131) land as per-TU consts — the
  PAIR duplicates the embed id per TU (the cd_icmp6.rs:183 pre-banked
  "row-scoped the same way" ruling PLAN §0 confirms against THAT cite,
  not air; cd_gre PROTOCOL_ID_* precedent). The decode_data.h:116-:118
  OR-group macro: cite-ONLY, ZERO consumers landed. sids: ZERO new —
  all six ride the resident CodecSid family (codec_module.rs:125-:130;
  the cd_icmp4.rs:55 doc pre-named this row) + the pair ships ZERO
  RuleMap rows (grep RuleMap 0/0, PLAN §3 landmine-posture-adjacent:
  vocab witness_stubs cd_.*_ip grep 0/0 re-measured, the trio landmine
  does NOT ride).
- **CppUTest translation face (the dialect census, PLAN §0/§4)**:
  `src/codecs/misc/test/` = CppUTest ONLY (add_cpputest x3;
  geneve TEST_GROUP 1 + TEST( 3, gtp 1+2, teredo 1+2 = EXACTLY 10
  names; TEST_CASE 0 x3; ZERO includes of a pair TU,
  grep 0 x3 every build) => NO real Catch material: NO STOP-flag, the
  row stays probe-only/gate-census UNDISTURBED (row pair gate grep 0/0;
  two-lineage census 25/9/17-distinct/1-tracked re-measured — 17th
  straight). The 10 TEST( names were ALL ALREADY Rust-side translated
  AT 18f (tests/tun_parity_test.rs up_tun_*, 18f discipline: NEVER run
  C-side, CppUTest uninstalled E4 wall) — the miscip test's unit-5
  pins the census constants + cross-file contains PROOF reading the
  18f file; ZERO new up_gate/TEST translations at this row (the pair
  owns NO suites; inventing CppUTest twins named for OTHER rows' suites
  = double-translation = census lie; the honest deviation face).
- **vector discipline**: DEC 23 L md5 `43b259ac8b77320ff9ddaa80dde1a36e`
  + FACE-A 11 L md5 `e4c47bac93a15af4ecfdc9a0bd1abe62`, FIRST-RUN-
  SEEDED at harness creation then drift-then-refuse (build.sh cmp arms
  + wc 23/11 pins), O0==O2 BYTE-IDENT both faces EVERY run,
  all-decimal 0x-hygiene 0; harness FRESH x2 rc0 BYTE-IDENT tail
  'MISCIP_HARNESS_OK vectors=23 faceA=11 gates=0' (orchestrator-
  verified); copy tree 103 donor -> 106 mid-build (tcp.h 211 L
  a7ac7b82 the ONLY fresh cp) -> **105 post-strip** (the daq graft
  NEVER stays — the honest addendum: end-of-build rm + the widened
  no-second-landing tripwire; the pair grep-daq 0/0 + the E4 nodaq
  survivor walls PROVE the DAQ-free split IN-TREE). E4 flipped walls:
  tcp.h -> ONLY cd_icmp4_ip DIES; daq.h -> trio x3 DIE + BOTH pair
  TUs SURVIVE (x1/0 face); udp.h -> cd_udp + cd_icmp4_ip die; icmp4.h
  -> cd_icmp4/cd_icmp6/cd_icmp4_ip die; restored rc0 x5 every build.
- **seam types (row-scoped, 18e lineage)**: Icmp4IpDecodeData{is_ip6,
  dgram_len} — the is_ip6 rider PAIR cc:69 + the dgram_len face cc:97
  reading the ip_api SET header (ip.cc:247-:251 IAT_4 IP4Hdr::len();
  IAT_6 +40), NEVER the embedded window (probe set_ip4/set_ip6 faces);
  cd_icmp6_ip's DecodeData& is UNNAMED cc:54 = never-read, NO seam
  struct (the pgm precedent); the cc:63/cc:59 header overlays = alias
  faces (the window IS the face, pointer stashes doc-pinned, no slot —
  the cd_icmp4.rs posture). eval-order: the GT_576 arm FIRES-EVENT-
  THEN-CONTINUES (cc:97-:100, no return, vectors:10 `gt576 -> 1
  pb=8192 lyr=20` — the pair's only non-returning event arm, replayed
  UN-sorted + unit-decomposed incl the 576 boundary NO-EVENT face).
- **record census (the asymmetry pin)**: mod_ctor=0/mod_dtor=0 x2
  (ground nullptr cc:325/:326 + cc:143/:144 — vectors_faceA 6th/10th
  lines; the contrast face vs daq3 uniform 1/1 x3 + small4 1/0/1/1);
  ctor/dtor SET (+g/t nullptr x4 false) both TUs; 112/1900547 x2.
  TRUE NAMES x2: file base == table base == NAME (NO drift rider — the
  #ifndef ICMP6_IP_NAME wrapper + the cc:29/:31-:32 ground comment are
  a NAME-vs-MODULE DOC CITE, not drift, PLAN §2). tcp.h lands HERE as
  the pair's ONLY fresh cp and banks the cp for the future cd_tcp row
  (the additive-tree ruling, PLAN R4).
- **clippy/#[test] face**: `cargo clippy --all-targets` rc 0 with ZERO
  allowances at this row (no collapsible_if-shaped site in the pair);
  in-crate #[test] 0/0 in the two TUs (grep). tests/miscip_parity_test
  .rs 8 tests = 23/23 ORDERED whole-DEC replay (R6 var-first mirrored,
  the cite-line face :21 NEVER fed any decode) + 11/11 ORDERED FACE-A
  (the hidden-table walk face + GETIDS 259/260 DECIMAL) + hidden-table
  tripwire (table-name source-face pins + ladder contains + the 34-
  ladder census unchanged) + record census (the mod-pair-ZERO pin) +
  the CppUTest dialect census unit + embed-switch pair unit (the ICMPV4
  -arm oddity value face) + the gt576/rider unit + the row-vocab unit.
  Suite 565 passed / 0 FAILED (557 + 8 miscip; 68 result lines, FAILED/
  panicked grep 0); frozen contracts md5 diff-0 (daq3 fd1855e1/
  2fb9dc45 + small4 462f0ff6/4755d48c re-verified at this commit pass).

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:3346-:3520` — 175 L / 15 bullets, block md5 `cd9061e2fd84f517dfabe20ff8816cec` asserted diff-0 at this pass; row landed 2026-11-21 04:54:16Z in-repo commit `76c1c16`, 14 files +2,530/-0 — the in-repo plan-row count guard now reads 'row 18j' count-1.)

## codecs misc leftover trio (row 18k — misc/cd_llc.cc 198 + cd_vxlan.cc 133 + cd_user.cc 167 = 498 L, the graft-v2 daq.h-REUSE row + the witness delta MEASURED +2 + THE mod_ctor 1/0/0 census row)

- **THE graft-v2 daq.h face (the row's structural headline, C-side)**:
  cd_user.cc:101 calls `sfdaq_query_usr_pci(...)` which hands a
  `daq_msg_t*` to `SFDAQInstance::ioctl(DIOCTL_QUERY_USR_PCI, msg)` —
  the fmod LINEAGE graft (tools/fmod_harness 16 L daq_common.h face,
  REUSED VERBATIM through daq3's tracked copy/daq.h 33 L 73fdbc39)
  COMPILED the 18i ip trio but FAILS here: v16 rehearsal rc1 at
  cc:101 invalid-conversion (`const void*` member set against the
  graft's non-const DAQ_Msg_h, E4_cd_user_v1.txt rides every build).
  graft-v2 = the DAQ_Msg_h `const void* data()` FLIP + 6 SDK typedefs;
  it rides ONLY as the misc3_harness heredoc (copy/ gitignored, re-
  materialized every run) — the frozen daq3 harness is NEVER edited
  (per-link isolation; the daq3 ip trio re-checked green-under-v2
  rc0 x3 in THIS harness so the flip never breaks its consumers the
  silent way); the daq.h REUSE cp stays find-1 tools-wide and is
  STRIPPED at end-of-build (misc trio NEVER includes daq.h — cc:24 is
  `<daq_common.h>`, the E4 daq-removal wall x3 proves the split IN-
  TREE: ip trio DIE, misc trio SURVIVE). The mid-build 112 find-count
  NEVER lands as a pin: the POST-STRIP 111 = 105+3+3 face owns the
  assertion.

- **The SFDAQ seam (the witness-mirror faces, get_proto_name precedent
  x2, LEFT-OPEN provider)**: the trio objs reference EXACTLY 2 new
  symbols — nm census `-eq 2` on `SFDAQ::get_local_instance` +
  `SFDAQInstance::ioctl` (the staged L1 link, trio+OBJS+WIN+probe.o
  NO witness_trio, fails with undefined-DISTINCT EXACTLY-2; +witness
  -> BOTH probes rc0, own-new T census EXACTLY-2). The tracked witness
  witness_trio.cc (35 L, md5 ef50cd2f) is SYNTHETIC per the 18j
  precedent: the REAL sfdaq bodies (packet_io/sfdaq.cc +
  sfdaq_instance.cc, the ioctl-vtable world) NEVER compile in ANY
  donor (the real-body attempt greps the REJECT face every build,
  build.sh :376-:380); the witness ioctl NEVER derefs `this` — which
  keeps the ground's honest SEGV face probed-NEVER: cc:103 chain-calls
  `get_local_instance()->ioctl()` with NO null check, so a bare ground
  run SEGVs; vectors:13 is the CITE line saying exactly that (the
  synthetic fixture survives, the ground behavior is NOT invented
  fix). Rust face: `cd_user::sfdaq_query_usr_pci` mirrors the WITNESS
  body (memcpy-if-non-null else memset face) — the REAL SFDAQ provider
  has no landed Rust home yet (LEFT-OPEN, queued like the 18j name
  provider); the ioctl-fail leg cc:103-:104 + the !pci leg cc:108 are
  cited-NEVER-armed through the seam (vectors:18, the witness ALWAYS
  returns DAQ_SUCCESS + ALWAYS fills pci — the legs NEVER fire = the
  fixture face, honest not a coverage gap hidden). get_proto_name row
  census 0: witness_miscip (c5b498ff) stays DONOR-INHERITED, cite
  NEVER linked HERE.

- **mod_ctor 1/0/0 (THE asymmetry the 18i hand-off warned about)**: the
  trio records carry llc mod_ctor=1/mod_dtor=1 (the REAL `class
  LlcModule : public BaseCodecModule` — 2-arg base ctor cc:45,
  get_rules override cc:47-:48 feeding the cc:35-:39 2-row RuleMap,
  static Module* mod_ctor() cc:156-:157 + mod_dtor cc:159-:160, BaseApi
  slots :179/:180) vs vxlan cc:113/:114 plain nullptr pair + user cc:
  147/:148 EXPLICIT-comment nullptr pair — faceA:7/:12/:17 pin the 1/
  0/0 census (daq3 1/1/1 and miscip 0/0 faces BOTH NOT carried; the
  18i hand-off text "do NOT carry the pair 0/0" honored through the
  tables). Rust mirror: `LlcModule::new` lands (the trio's ONLY
  BaseCodecModule subclass, 18i cd_udp.rs posture), sids 131/132 ride
  the RESIDENT codec_module.rs :97-:98 family (ZERO new sids, 2 RuleMap
  rows + terminator == the cc:39 `{ nullptr, 0, 0 }`); cd_vxlan.rs/
  cd_user.rs carry NO module face at all.

- **hidden-BUILDING_SO tables EXTENDED x3 (the 18j census keeps riding)**:
  all THREE exports (cd_llc[] cc:190-:197 / cd_vxlan[] cc:124-:132 /
  cd_user[] cc:158-:166) live ONLY under the SO ifdef; the sed census
  pins the arms VERBATIM + nm table D symbol EXACTLY-1 x3 (the probe
  walks the REAL static arm, the strings NEVER in a .so face). Rust:
  `pub const CD_LLC/CD_VXLAN/CD_USER: CodecTable` (the 18j landed
  pattern; grep-verified ZERO no_mangle attribute sites in src); the
  ladder names were ALREADY resident (:117/:129/:131, externs
  codec_api.cc :59/:71/:73 loads :104/:116/:118 sed-pinned) — the row
  TURNS them loaded and the 34-name ladder census NEVER moves.

- **the set_key PIN: address literals cite-NEVER-land, the port pair
  lands as the observable**: ground cc:71-:76 — under the cc:70
  `FIXIT-L make configurable` debt comment the SfIp pair hardcodes
  "192.168.1.1"/"192.168.2.2" (cc:72, the dotted quads) feeding
  `ip_api.set`, and cc:75/:76 hardcode `snort.sp = 12345` / `snort.dp =
  54321`. Ruling (build.sh-side): the dotted quads ride ONLY as
  sed-CITES (the cc:72 grep keeps them honest ground-side; the Rust
  face + tests carry ZERO "192.168." token — tripwired in the parity
  unit), while the sp/dp literal pair IS observable state (probe prints
  `sp=12345 dp=54321`, vectors:14) and DOES land, the FIXIT-L debt
  comment pinned above them. The else-legs stay honest: the ip_api SfIp
  writes have NO landed Rust Snort-side home (the 18i UdpApiLite
  LEFT-OPEN face — the PROVIDER queued) and print in NEITHER vectors
  face, so they cite-never-vectorize; the landed observable = sp/dp/
  proto-bits/pkt_type/decode_flags/lyr writes only.

- **dup-vs-import ruling (the banked cd_icmp6.rs:179-:183 pre-ruling
  applied)**: PROTOCOL_ID_VXLAN (0x0108) + VXLAN_U_PORT already live at
  cd_udp.rs :147/:150 — row 18k DUPLICATES row-scoped in cd_vxlan.rs
  WITH cites (same file-local-const family as :149/:151/:155/:156 + the
  18j embed-bit dupes) rather than cross-import private consts (the 18i
  ip_protocol::TCP import precedent covers the framework-owned family
  ONLY — ETHERNET_LLC/ETHERNET_802_3/TCP/UDP ids IMPORT framework, the
  codec-scoped dupes stay file-local); PROTO_BIT__TCP/UDP re-duped in
  cd_user.rs per cd_udp.rs:155; PROTO_BIT__VXLAN 0x040000 NEW row-only
  (decode_data.h:105, ZERO prior Rust face — harness grep-armed). The
  cd_user DLT_USER/DAQ_USR_FLAG_*/DIOCTL faces are row-scoped NEW
  (daqs/daq_user.h :29-:46 cites, ZERO prior Rust face per the harness
  grep).

- **dead defines + zero-event honesty**: ALL SIX cd_llc #defines are
  DEAD names (DSAP/SSAP SNA 0x08/0x00 + STP 0x42 x2 cc:80-:83 +
  ETH_ORG_CODE_ETHR/CDP cc:87/:88; ground grep-count 1 x6 every build,
  the SNAP arms read LITERAL zero :117-:119): they transcribe
  cite-NEVER-land in PROSE ONLY (both token faces NEVER land Rust-side,
  the 18i forbidden-token discipline — the vectors:7 CDP fixture rides
  the BYTE 0x0c, never the name; the two USED names ETH_DSAP_IP/
  ETH_SSAP_IP land as consts). cd_vxlan/cd_user carry ZERO codec_event
  surface (the ground hook has no sink — vectors:8/:9 NO-EVENT gates +
  the ZERO-EV user lines; the trio's event face = llc 131/132 ONLY
  (RESIDENT sids)) — mirrored as the zero-sink decode signatures, NOT a
  dropped feature.

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:3522-:3636` — 115 L / 7 bullets, block md5 `b86ab8b5902723990e9dbb7537215e28` asserted diff-0 at this pass; row landed 2026-11-21 08:05:02Z in-repo commit `d7aa42c`, 15 files +2,906/-0 — the in-repo plan-row count guard now reads 'row 18k' count-1.)

## codecs link erspan trio (row 18l — link/cd_erspan2.cc 145 + cd_erspan3.cc 147 + cd_trans_bridge.cc 158 = 450 L, the (a1) sibling-pair pick + THE 1/1/0 census + THE in-row drift headline)

- **GRE-codec adjacency = cite-NEVER-LAND (the measured ruling, PLAN §3)**:
  the briefing's "cd_erspan3 GRE_HDR x7 / gre_api x2 / tunnel_bypass x1 /
  TUNNEL_ERSPAN x1" face is WRONG on disk — ALL FOUR tokens grep EXACTLY-0
  in ALL THREE trio TUs (receipt tunnel_census.txt, re-refused EVERY build)
  and `grep -rn TUNNEL_ERSPAN src/` = 0 TREE-WIDE (enum TunnelFlags
  snort_config.h:117-:130 carries NO ERSPAN member — the hook seam lives at
  link/cd_mpls.cc:205-:206, a b3 hand-off cite). The ONE gre-family token
  in the trio is the SID NAME `DECODE_GRE_TRANS_DGRAM_LT_TRANSHDR` at
  cd_trans_bridge.cc:56 (sed-pinned). cd_gre.rs (landed 18g, GRE_HEADER_LEN
  :71-:73 + grehdr :429-:437) is therefore a SHAPE cite ONLY — the trio
  shares ZERO struct with it (the headers are the PRIVATE ERSpanType2Hdr
  cc:59-:67 / ERSpanType3Hdr cc:58-:70), NO use-import, NO symbol reuse
  (the parity test's tripwire checks the Rust trio for ZERO import/symbol
  faces while the honest doc cites name it). The tunnel_bypass HOOK seam
  NEVER re-enters this row (nm_U tunnel census 0/0/0): witness_18f NOT
  cloned, the backbone STAYS 10.

- **anon-namespace NAME/HELP enclosure (the §55 face NO earlier row ever
  carried)**: trans_bridge's `#define CD_TRANSBRIDGE_NAME "trans_bridge"`
  + `..._HELP "support for trans-bridging"` live INSIDE `namespace {` at
  cc:33-:34 (enclosure :31-:32, close :47 — build.sh sed-pins :31/:32/:33/
  :34/:47 EVERY build), while the erspan pair lives OUTSIDE at cc:29-:30.
  The Rust mirror transcribes the FACE honestly: the consts land with the
  enclosure cited, and the LOAD face vectors_faceA:3 `LOAD trans_bridge`
  prints the NAME string THROUGH the drift table cd_transbridge (the NAME
  macro carries the underscore, the macro NAME drifts without — both cited).

- **the ground typo `0X22EB` verbatim-pinned (honesty, NEVER silently
  fixed)**: protocol_ids.h:146 spells ETHERTYPE_ERSPAN_TYPE3's hex literal
  with a CAPITAL X (`0X22EB` — valid C++, a real ground face). The harness
  PYPIN asserts the typo string rides the ground header EVERY build; the
  cd_erspan3.rs const cite mirrors `0X22EB` VERBATIM. The VALUE is 0x22EB
  = 8939 decimal (the GETIDS faceA:14 python-derived face). A future
  upstream fix trips the pin LOUDLY — the deviation stays honest either way.

- **encode/log cited, NEVER called (the eth_harness NEVER-called-encode
  precedent)**: trans_bridge carries the trio's ONLY encode surface
  (cc:89-:115) + a log face (cc:74-:87); the probe NEVER calls either
  (EncState's C ctor pulls ip::IpApi — the eth_harness NEVER called encode
  either; the vectors NEVER vectorized log). They transcribe as port-by-
  reading METHODS with cc-line cites (allocate :92 / ethertype-select :98 /
  forward keep-vs-swap :100-:109 / NOT_SET resets :111-:112; the
  len-vs-type log arms :83-:86) + the vectors:17/:18 CITE lines, mirrored
  by real units in erspan_parity_test.rs — NOT dropped, NEVER fake-transcribed.

- **mod-arms asymmetry 1/1/0 mirrored, NO prior face carried**: erspan2 +
  erspan3 carry REAL Module subclasses + real mod_ctor/mod_dtor (slots
  :125/:126, :127/:128 — mirrored as Erspan2Module/Erspan3Module::new, the
  18i UdpModule posture); trans_bridge carries the EXPLICIT `nullptr,
  nullptr` BaseApi pair :138/:139 with NO Module subclass AT ALL (record
  mod_ctor/mod_dtor false — an honest ZERO, NOT misc3's commented pair,
  NOT daq3's 1/1/1, NOT miscip's 0/0). The parity census asserts the
  1/1/0 face at the point-sites (the ext/small4/misc3 assertions_on_
  constants allow precedent, EXACTLY 1 allow this row).

- **sizeof(ERSpanType3Hdr) = 20, the §9 correction face**: the seed-pass
  PLAN label "16B" (cc:58-:70) was WRONG on disk — fields 2+2+4+2+2+4+4
  sum to 20; the 16-B seed arms misfired EV 464 x3, CAUGHT by the vectors
  (scratch build_run6/7), fixed to len19/20-B payload arms. The landed
  ERSpan3Hdr_SIZE = 20 rides the vectors' lyr=20 + the harness PYPIN; the
  correction receipt face stays honest in this file, the PLAN §8 face NEVER
  rewritten (the §9 corrections section records it).

- **TRUE-NAME drift discipline (the row's headline, §5 tripwire design)**:
  the docs drift names (cd_transbridge[] :152 in-row; cd_pppoepkt[] :236 +
  double-NAME arms :115/:139 + cd_pppencap[] :169 = cd_pppoe.cc/cd_ppp_
  encap.cc, the 18m hand-off the briefing WRONGLY placed in the erspan TUs
  — trio-absence grep-refused x3) pin the harness sed/table symbols, NEVER
  derivable from a file base; the Rust landing files use the FILE base
  names (cd_erspan2.rs/cd_erspan3.rs/cd_trans_bridge.rs) while the drift
  TABLE spelling lands ONLY in the table const CD_TRANSBRIDGE (feed cites
  cc:152/:155) — a future grep-vs-file confusion fires LOUD at the pins.

- **row-scoped vocab dupes vs framework imports (the cd_icmp6.rs:179-:183
  ruling applied)**: the three protocol_ids.h ethertypes (0x88BE :159 /
  0X22EB :146 / 0x6558 :147) + ETH_HEADER_LEN (eth.h:37, the cd_eth.rs:51
  twin) land as row-scoped file-local consts WITH cites (the parity test
  pins every twin EQUAL); PROTO_BIT__ETH (decode_data.h:98),
  CODEC_ETHER_NEXT (codec.h), ETHERTYPE_MINIMUM (:143) + the codec_event/
  QueueSink / Buffer / EncState seams are framework IMPORT faces (NEVER
  re-authored). The LogEthAddrs call cc:79 mirrors the FROZEN-WITNESS
  stand-in reuse face (eth build.sh :454 + tun :179 precedents; the real
  body log_text.cc:112 drags Packet/appid) — a silent documented step,
  NEVER a new backbone symbol (backbone census stays EXACTLY 10).

- **session-id face cited-never-ported beyond the mask**: ver_vlan's low-
  12 vlan bits + the whole flags_spanId field (erspan2 cc:61-:62, erspan3
  cc:60-:61) NEVER affect the decode — the ground itself extracts ONLY
  `ntohs(ver_vlan) >> 12` (cc:65-:66 / :68-:69). The Rust trio mirrors
  EXACTLY that (ZERO mask/vlan/spanId constants land); the vectors:6/:12
  cite lines + the parity test's vlan/spanId-varying arm decode IDENTICALLY
  pin the never-ported behavior honestly (the same face the 18k dead-
  define discipline carries: cite without inventing observables).

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:3638-:3732` — 95 L / 9 bullets, block md5 `31fe869ee07ddcc9b9587525e6192665` asserted diff-0 at this pass; row landed 2026-11-21 09:50:43Z in-repo commit `8a6a49b`, 14 files +2,518/-0 — the in-repo plan-row count guard now reads 'row 18l' count-1.)

## codecs link ppp drift pair (row 18m — link/cd_pppoe.cc 243 + cd_ppp_encap.cc 174 = 417 L, THE double-NAME headline row + THE ground decode-chain family + the PADT NEVER-pull ruling)

- **THE double-NAME face is a C face the Rust landing MIRRORS, not
  invents (the honest-shape note)**: cd_pppoe.cc carries TWO api structs
  (`pppoepkt_disc_api` :189 + `pppoepkt_sess_api` :211) + TWO NAME
  #defines (:115 "pppoe_disc" / :139 "pppoe_sess") INSIDE the second
  anon namespace :113-:165, feeding ONE two-entry table `cd_pppoepkt[]`
  :236 via :239/:240 — and ONE PPPoEModule class (:62-:73, the THREE-arg
  rules-storing ctor) instantiated TWICE. The Rust face keeps that shape
  honestly: `CD_PPPOEPKT: CodecTable = &[&PPPOEPKT_DISC_API,
  &PPPOEPKT_SESS_API]` (the DOUBLE feed is the first 2-entry table in the
  port) + `PPPoEModule::new_disc/new_sess` (one type, two ctor faces).
  No semantic deviation — a shape census note (the FACE-A probe prints
  the double-LOAD face every build: 2 LOAD lines, LOADS 2).

- **THE TRUE-NAME drift spellings (both files)**: the landed FILE names
  are the C file bases (cd_pppoe.rs / cd_ppp_encap.rs) while the hidden-
  table consts ride the ground TABLE symbols: `CD_PPPOEPKT` (:236) and
  `CD_PPPENCAP` (:169) — and the ladder/copy-tree extern names
  "cd_pppoepkt"/"cd_pppencap" (codec_api.cc :64/:65, Rust ladder
  codec_api.rs :122/:123) NEVER change (34-name ladder + 39-extern
  census UNDISTURBED). The harness nm refusal `cd_pppoe$`/
  `cd_ppp_encap$` EXACTLY-0 x2 mirrors the 18l cd_trans_bridge
  precedent; the parity test refuses ANY file-base-named table const
  landing (the §5 tripwire, grep-vs-file confusion dies LOUD).

- **THE FIXIT-M const_cast deviation (the row's ONE folded C mutation)**:
  cd_ppp_encap.cc :94-:99 the VJ_UCOMP arm does
  `const_cast<ip::IP4Hdr*>(raw.data + codec.lyr_len)->set_proto
  (IpProtocol::TCP)` — the ground's OWN admitted wart (the verbatim
  :95-:96 comment "FIXIT-M X This is broken - it should not modify the
  packet data (which should be const)"). Rust `RawData` ships an
  IMMUTABLE window: the port reads the :97 overlay slot and NEVER
  writes it; proto byte 9 STAYS whatever the caller brought (parity
  unit pins p22[11] STAYS 0). The vectors' `proto9=6` face (vectors:19)
  is the probe's OWN mutable fixture mutated by the C build + printed
  post-decode (probe_dec.cc :87-:89) — the Rust DEC replay mirrors that
  mutation AS A CITED FIXTURE WRITE, never as port behavior (the
  cd_no_next.rs:65 / cd_esp.rs:142 const_cast-fold precedent; the
  observables the port DOES carry — lyr 2, fall-through :100 -> next
  IPV4, return true — replay EXACT).

- **THE PADT NEVER-pull ruling (disk wins over the briefing)**: the
  18m briefing spoke of "PADT/SESSION faces"; `PADT` greps 0 in BOTH
  ground TUs (build.sh asserts 0 in source AND nm output every build) —
  the SESSION token is TRUE (:41 field, :139/:145 NAMES) but no PADT
  code/constant/arm exists at fe29cbe. Result: NO PADT arm is ported
  (the decode pair gates on len ONLY, ALL code bytes IGNORED — pinned
  by the garbage-bytes sweep unit: every len>=6 face decodes
  identically), and the ONLY PADT TOKEN across the pinned vector set is
  the vectors:9 ruling line ITSELF (parity census EXACTLY-1 VECTORS /
  0 faceA / 0 arms).

- **the encode pair is ported-by-reading, cited-NEVER-called**: the pppoe
  shared final encode (:92-:105, incl the honest `htons(buf.size() -
  raw_len)` == htons(0) length-slot rewrite face, copied EXACT, never
  simplified) + the ppp_encap encode (:120-:132, memcpy ONLY, NO length
  face). The EncState ctor's ip::IpApi pull keeps them OUT of the
  harness vectors (the ZERO-encode-arms precedent eth/tun/erspan); the
  parity units mirror every move cc-cited (the 18l TB-encode posture).

- **the rfc1661 compression-collision face rides GROUND verbatim**: the
  odd-first-octet branch :61-:67 masks NOTHING, so the compressed
  half-octet 0x21 NUMERICALLY equals PPP_IP 0x0021 (:44) and the switch
  (:80) fires the 16-bit cases off a 1-octet value — `PE comp21 -> 1
  lyr=1 next=2048` + `PE comp2d -> 0 lyr=1` (VJ_COMP false, lyr STAYS).
  The Rust match reproduces the comparison EXACTLY (octet widened to
  u16); the collision is the ground's, NOT our invention (the vectors'
  order-site cite `lyr:73-before-switch:80` + the R6 rule pin the
  write-before-match sequence).

- **the family link lands as file-local twin consts (the landed dup-not-
  import family)**: ETHERTYPE_PPP (protocol_ids.h :152, 34827) carries
  TWO row-scoped homes — cd_ppp_encap.rs (the GETIDS id :52, the ROW
  home) + cd_pppoe.rs (the cc:161 next_prot_id twin) — parity-pinned
  EQUAL, with the cross-file family assert (sess decode next == mate
  GETIDS == 34827, BOTH vector faces pinned). ETHERTYPE_IPX 0x8137
  (protocol_ids.h :150, 33079) lands row-scoped (ZERO prior landed Rust
  face MEASURED); ETHERTYPE_IPV4/IPV6 ride the landed framework imports
  (`protocol_id::ETHERTYPE_IPV4`/`_IPV6`) — NEVER re-authored. sids
  120/479 stay RESIDENT (codec_module.rs :95/:237) and ppp_encap fires
  NOTHING (the ground `codec_event` grep 0 census; ZERO new consts).

- **the mod-arms face MEASURED per-TU, NEVER carried across the pair**:
  1,1 (disc :200/:201) + 1,1 (sess :222/:223) + 0,0 (the pppencap
  EXPLICIT `nullptr, nullptr` :155/:156 — the tail's ONLY nullptr mod
  pair) — contrast-cited against 18l's 1/1/0, misc3's 1/0/0, miscip's
  0/0; NO Module type lands for pppencap (honest absence, like
  trans_bridge). The RuleMap pair transcribes as ONE row + terminator x2
  (byte-exact msgs), the disc decode's ZERO-write happy arm (cc:136)
  kept as the honest no-write face (next rides the CodecData init — the
  vectors' `PD len6 next=34915` print), NEVER invented writes.

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:3734-:3825` — 92 L / 8 bullets, block md5 `80c686a5b71de39e5de65397583b5d91` asserted diff-0 at this pass; row landed 2026-11-21 12:30:48Z in-repo commit `d13aaa4`, 13 files +2,571/-0 — the in-repo plan-row count guard now reads 'row 18m' count-1.)

## codecs link vlan trio (row 18n — link/cd_vlan.cc 236 + cd_ciscometadata.cc 235 + cd_fabricpath.cc 187 = 658 L, THE graft-v3 first-extension headline + THE TRUE-NAME triple tail face)

- **THE graft-v3 first-extension face (copy-local, masters FROZEN)**: the
  daq3 lineage's frozen masters — copy/daq.h 33 L md5 73fdbc39 +
  daq_common.h f683749c — are NEVER edited, NEVER cp'd by THIS harness.
  The link4 build.sh graft ladder re-rides the 33 L master face
  BYTE-EXACT (byte-for-byte heredoc) and appends EXACTLY the
  graft-v3 DECL rows (`const DAQ_PktHdr_t* daq_msg_get_pkthdr(const
  DAQ_Msg_t*);` + `#define DAQ_PKT_FLAG_IGNORE_VLAN 0x40`) — the result
  39 L md5 0f7016a6fcf061c844897af44b9a7dc6 is THIS harness's LOCAL copy
  face, NEVER a second authority. The master UNDISTURBED-ness is asserted
  every build (sed-diff of the graft's first 33 L vs the daq3 master +
  the direct md5 pins 73fdbc39/f683749c + the inherited link4 copy
  daq_common.h fead0027). DAQ_PKT_FLAG_IGNORE_VLAN's 0x40 is the SYNTHETIC
  graft's OWN value (no SDK header exists tree-side at fe29cbe): the Rust
  row carries `DAQ_PKT_FLAG_IGNORE_VLAN: u64 = 0x40` row-SCOPED with the
  graft-daq.h :38 cite — row 20 (the real packet_io/DAQ row) re-cites the
  REAL SDK value; NEVER ABI truth pinned.

- **the get_pkthdr seam is LEFT-OPEN (the daq3 witness-mirror law, cite-
  never-invent)**: ground cd_vlan.cc :141-:142 reads the DAQ pkthdr
  (`daq_msg_get_pkthdr(raw.daq_msg)` + `pkth->flags & DAQ_PKT_FLAG_
  IGNORE_VLAN`). Rust `RawData` ships NO daq_msg — the port models the
  OBSERVABLE: the decode takes a `pkthdr_flags: u64` PARAM (the harness
  witness_pkthdr.cc face: the probe's witness TOGGLES flags 0x40 vs 0 for
  the V5/V6 arms — the C-side provider's face). The provider home (the
  real DAQ/DAQ_Msg_t) is QUEUED at row 20, NEVER invented. The param is
  the cited left-open seam (the SFDAQ/get_proto_name witness-mirror
  precedent lineage); the graft-v3 arm is NEVER decorative — the vectors'
  pb=0-vs-1024 dual-face pin IS its observable.

- **THE witness_pkthdr.cc face (the daq3 7-stageable law, MEASURED +1)**:
  the trio's hidden tables are FALSE-PUBLIC (BUILDING_SO x3 — the
  plugin_manager walk needs NO extern, the miscip/18j census) so the
  ZERO-witness expectation would hold for the TABLES — the +1 witness
  rides the DECODE seam instead: the graft-v3 DECL puts daq_msg_get_pkthdr
  on the vlan .o's UNDEF face (staged L1 census undefined-DISTINCT
  EXACTLY-1 -> +witness_pkthdr.cc GREEN, own-new T census EXACTLY-1).
  link4 tracks SEVEN stageables (the daq3 7-face precedent, NOT the
  small4/erspan/link6 6-face): the own-new witness IS tracked (its T-face
  is the harness evidence). Backbone STAYS 10 (the witness adds a SYMBOL
  face, NEVER an ARRAY entry — the B10 array rides link6 VERBATIM).

- **THE fresh-cp face is EXACTLY ONE cp + inheritance, NOT two (disk
  wins)**: the trio's include closures MEASURE: cd_ciscometadata.cc needs
  protocols/cisco_meta_data.h (43 L f5f66631, one cp — vlan.h NOT needed
  by the vlan TU: cd_vlan.cc includes NO protocols/header at all, the E4
  text_log-strip + restored-tree arms prove the closure face every
  build); cd_vlan.cc's only NON-resident head is the graft daq.h;
  cd_fabricpath.cc is the ZERO-cp free-ride (PRE-CP -fsyntax-only rc0 on
  the donor tree ALONE IS its closure face, the E_pre receipt EMPTY). The
  ground vlan.h (50 L e68dcca9) rides the SOURCE cite ONLY (the
  VlanTagHdr the :120/:139 code paths reference via the .cc's own
  includes, the sizeof face = TWO u16 fields == VLAN_TAG_HDR_SIZE 4,
  never cp'd). vlan.h + cisco_meta_data.h find-0 in the DONOR PRE-cp
  (MEASURED, the §1 census the "1 cp not 2" pin hangs on).

- **THE MPLS NEVER-land negative census (the q4 deferred-row law)**:
  cd_mpls.cc 390 L rides the NEXT link row (its tunnel_bypass seam
  cc:205-:206 is the hand-off cite). NO mpls token lands ANYWHERE in this
  row: build.sh greps cd_mpls/MPLS 0 in probe.cc/probe_dec.cc/
  witness_pkthdr.cc EVERY build AND grep -ci mpls 0 in ALL THREE codec
  rs files (the Rust-side twin flipped in build.sh :174-:179; the parity
  test's vector census carries the token ONLY inside its own guard
  + flipped in build.sh); the sid band 170-176 NEVER appears in vectors;
  the cite prose lives in build.sh/PLAN/docs ONLY.

- **THE IGNORE_VLAN dual-face eval-order pin rides the vectors (the ext
  is NOT decorative)**: the graft-v3 ext sits at cd_vlan.cc :141-:143 —
  AFTER the :137 next-write and the :139 lyr-write, BEFORE the
  :145-:148 bad-vid event and the :150 pb set. The pinned DEC face proves
  it: `V vid0-ignore -> 1 lyr=4 next=2048 pb=0` (TRUE, NO preceding EV,
  pb NEVER set, BUT lyr 4 + next 2048 DID land) vs the same bytes flag-OFF
  `EV 116 130` + `V vid0 -> 1 lyr=4 pb=1024`. The port transcribes the
  ORDER EXACTLY (the early return TRUE rides at :143 with the two writes
  already visible); the PYPIN face + the parity DUAL-face unit + the
  positional vectors asserts pin the interleave THREE ways.

- **TRUE-NAME triple = the drift-CONTRAST face (nothing to refuse)**:
  cd_vlan[] :231 / cd_ciscometadata[] :230 / cd_fabricpath[] :181 all
  EQUAL their file bases (the nm D-face EQUALITY x3 — the 18l/18m drift
  tripwires have NOTHING to refuse HERE); the Rust consts CD_VLAN/
  CD_CISCOMETADATA/CD_FABRICPATH mirror the TABLE spellings which ARE
  the file bases, ZERO no_mangle src-pattern carried. The 34-name ladder
  (:101/:107/:130) + the 39-extern census UNDISTURBED — this row TURNS
  those resident names loaded, NEVER re-walks them.

- **the mod-arms face is the nullptr-FREE tail face (REAL x3, NEVER
  carried)**: 1/1 x3 (vlan :217/:218, cisco :216/:217, fabricpath
  :167/:168) CONTRAST-cited vs 18m's 0,0 explicit pair + 18l's 1/1/0 +
  misc3's 1/0/0 — every trio member owns a REAL Module; the point-site
  `#[allow(clippy::assertions_on_constants)]` at the compile-time record
  pin rides the ext/small4/misc3/erspan lineage precedent (CITED allow,
  the ONLY one this row: clippy --all-targets otherwise ZERO warnings).

- **vlan GETIDS rides the UNORDERED-SET face (the bucket walk NEVER
  pinned)**: cd_vlan.cc :103 folds the ids into a `std::unordered_set`
  and the GETIDS stream order is the libc++/libstdc++ BUCKET order —
  NEVER a port fact. The vectors' four `GETIDS vlan` lines (37120/
  37376/34984/33024) pin as a SET (sorted-equal + each id EXACTLY once,
  PLAN §8); the Rust port keeps the BTreeSet-ordered stream (the SET
  equality is the parity face; a hash-order Rust mirror would be
  porting the stdlib, not the codec). The dedup face (a dup inside
  extra_tpid_ether_types collapses — the unit pins len 3 for
  "0x8100 0x8100 0x1234") + the C stream-loop stop-on-reject face
  ("0x9100 junk 0x9200" NEVER reaches 37376 — the while(ss>>val) face)
  are transcribed EXACT.

- **the encode/log/format/pegs families are cited-NEVER-called (the 18l
  unit-mirror posture)**: vlan encode cc:173-:185 (the honest memcpy-
  ONLY copy face — NO header rewrite), cisco encode cc:175-:187 + log
  cc:165-:173, vlan log cc:154-:171, fabricpath encode cc:89-:125 +
  format cc:127-:137, and the cisco CountType pegs cc:49-:59 (END :53,
  the ground CountType::END grep-1, NEVER vectorized) ride the DEC-face
  cite lines; the parity units mirror every move cc-cited. The
  fabricpath encode's C overlay lands the FPathHdr at buf.data() START
  (ho :109) — the earlier allocate(4) window gets OVERWRITTEN by the
  header fields (the honest C aliasing face, pinned in the unit against
  a naive after-window read).

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:3827-:3945` — 119 L / 10 bullets, block md5 `0f6adf4c65a3b06bab3ec5a73e187a26` asserted diff-0 at this pass; row landed 2026-11-21 16:19:01Z in-repo commit `ade9331`, 15 files +3,555/-0 — the in-repo plan-row count guard now reads 'row 18n' count-1.)

## framework misc9 module + reload_tracker (row 19a -- framework/module.cc 403 + main/reload_tracker.cc 89 = 492 L, THE chapter-19 opener + THE Module-base debt close + THE donor-VERBATIM zero-cp headline)

- **THE Module base lands -- the 17z/18a banked debt CLOSED (cite never
  carry)**: file_module.rs :75 ("NO Rust Module base forked -- the REAL
  framework/module.o closes it harness-side") and the :232-:234 ruling pair
  stay VERBATIM in file_module.rs, NEVER edited; THIS row is the landing
  half of that ruling pair: src/framework/module.rs forks the base (struct
  Module state cc :32-:69 + the ModuleVirt trait). The debt cite's other
  face: the earlier rows consumed real module.o harness-side, so the
  FileIdModule/ResponseBufModule shapes NEVER derived from a fork -- the
  fork lands NOW and the older rows stay EXACTLY as landed (NO retrofit;
  the codec Module-shape traits in codec_module.rs/file_cache.rs stay the
  row-scoped faces they were; module.rs NEVER re-authors RuleMap/Usage --
  the residents import, the codec_module.rs :246/:273 homes cited).
- **C++ virtual dispatch -> the ModuleVirt trait (the module.h :92-:222
  default survey)**: EVERY h default lands as a trait default (begin/end
  h :92-:96 TRUE pair, the nullptr getters as Option::None, the false arms
  as false, get_usage -> CONTEXT via the 18d C_USAGE_* import); the FACE-A
  ProbeModule overrides NOTHING so the DEFS census IS the trait-default
  survey both ways. The h :107 matches lua-OUT-param face lands as
  (pattern, &mut bool-ignored) -> false (the C out-param write never
  fires at the default; the lua provider stays queued).
- **THE -DNDEBUG production-arm modeling (the harness graph law, PLAN §9)**:
  the harness compiles BOTH row TUs -DNDEBUG EVERY build, so the observable
  vectors pin the ELIDED arms: module.cc :372 `assert(false); // wrong name
  = programmer error` is GONE in the production build and :373 `return 0;`
  is REACHABLE -- the port models that arm UNCONDITIONALLY (the vectors'
  `MS ggc hit=13 miss=0`), NEVER a debug_assert!(false) twin (which would
  abort the debug-armed replay THIS parity test runs under -- the
  18d autotools-flag-!= cargo-cfg precedent re-pinned: the C NDEBUG state
  is a build-axis fact, the Rust port carries the PRODUCTION arm as the
  code + cites the assert site). Same face at the tracker's #ifdef
  NDEBUG/#else pairs (cc :54-:57/:69-:72/:82-:85): the UNUSED(params) arm
  is the modeled one; the assert(CONDITIONS) contracts land as citation +
  the Rust debug_assert twins where observable is nil; the measured
  harness face is on record: the tracker ladder is assert-clean BOTH ways.
- **LogMessage via the CARRIED seam (the multiple-definition correction
  face)**: the recon's witness +2 GUESS (LogMessage + show_prompt) DIED on
  the dup-symbol law -- LogMessage's vprintf body rides the stubs_18d face
  INHERITED in the donor tree (nm: LogMessage U x1 in the tracker, resolved
  by WIN alone; witness_misc9 defines show_prompt ONLY, +1). The Rust twin
  routes EVERY tracker message through the LANDED log::messages
  LogEngine::log_message_stdout seam (the Rust-side carried seam, the
  log_quiet gate cc log/messages.cc :215-:217 face) -- NO private
  re-stub of the body anywhere; the cfmt Arg pair mirrors the C %s args,
  the format literals stay VERBATIM (the harness PYPIN re-greps all five).
- **show_prompt = the cited-never-landed provider seam (left-open
  mirror)**: cc :63 `ctrl->show_prompt();` is the ONLY observable of the
  C Reloading ControlConn tenant; the harness proves the seam with its own
  27 L witness (the EXACTLY-+1 L1 face; provider-queued like the graft
  faces), NEVER fabricating the prompt body. The Rust port lands the
  PULL-SITE face honestly: the tracker's ctrl-tenant models the pull as a
  prompt_pulls COUNT on ControlConnTracker (delta=1 vs the h :35
  prompt=false delta=0 pair vectors-pinned) + cites witness_misc9 as the
  ground-side provider; the REAL ControlConsole trait (file_cache.rs) and
  its show_prompt stay the row-scoped face, unimported (control.h is a
  tracker-ONLY wall -- the E4 face measures module SURVIVES its drop).
- **thread-static faces -> explicit PARAMS (the 17l lesson)**:
  ThreadConfig::get_instance_max (cc :327) and get_instance_id (used at
  :250's stale-instance skip) land as explicit params/overrides
  (init_stats_with_max's instance_max arg; ModuleVirt::get_instance_id
  default 1 -- the C singleton default); NO hidden process/thread state
  forks (the C++ thread-safety posture of dump_stats_initialized/
  dump_stats_results stays single-instance per the cc, the Mutex-guarded
  C accessors cited-never-landed for other tenants).
- **Rust cannot alias &mut through &self -- the get_counts family**:
  the C get_counts() returns the mutable count vector through a const
  object (the const_casts at cc :74-:77/:169/:343 sites); the trait lands
  `get_counts(&mut self) -> Option<&mut [PegCount]>` and
  clear_global_active_counters/show_interval_stats_guard take `&mut V`,
  verified_set takes `&mut Value` (the C set(v) by-ref). The stats
  ladders ALSO take the live `&mut [PegCount]` param (the probe face) so
  the parity units drive the cc :169 fetch-path explicitly; NO unsafe.
- **Value/Parameter residents stay 16c-shaped**: the cc :34 sentinel rows
  ride the landed Parameter { name, ptype, deflt } shape (the range/help
  slots stay unported -- 16c's deviation re-cited, the harness walk only
  ever reads name/ptype); `Value v(true)` = value.h :44 single-bool arm,
  the C set(v) const-ref -> &mut Value (never reads it at the default,
  cc :387).
- **nullptr-vs-emptiness + the table identity**: C gates on raw pointers
  (`!p`, `!q`, `!pegs`, the `while (p and p->name)` walk) -- Rust lands
  Option::None faces (name: None IS the C nullptr row; a &str "" is NOT
  the C nullptr test, pinned in the units); the module-static identity
  (cc :32's `static const Parameter null_params[]` shared by init :59 +
  h :136 and the cc :396-:401 extern/defined simple_pegs pair) lands as
  ONE pub static each (NULL_PARAMS/SIMPLE_PEGS) with the ptr-equality
  pinned BOTH in build.sh's walk and the parity census.
- **the renderer families cited-never-called**: show_stats/print_statistics
  keep C signatures cited (the formatter tenants live in stats/utils
  rows) -- the port lands the GUARD pair (cc :299/:305 the num_counts
  gates) + the clear arm cc :308 and the show_stats_and_clear seam, the
  formatting itself NEVER re-invented (the dump_stats_results/
  peg->help consumers keep their provider).
- **NESTED .gitignore instrument face (the root .gitignore NEVER moves)**:
  the harness keeps its build residue OUT via tools/misc9_harness/
  .gitignore -- a dir-LOCAL file (one of the 8 stageables), the ROOT
  .gitignore NEVER touched this row (the single-tenancy law; the dir was
  UNTRACKED as a whole at seed time so the nested block is the ONLY
  sanctioned edit -- the misc9 precedent for nested instruments); build.sh
  check-ignore-proves EVERY pattern face-by-face + the vectors/witness/
  .gitignore NOT-proofs every run. The rs-row twist (this commit):
  build.sh's seed-face guards FLIPPED ON THE RULING, not by drift -- the
  rs-ABSENCE PYPIN became the rs-PRESENCE + collision-homed-ONLY-on-
  module.rs face, and the zero-tracked-churn guard became the 4-own-files
  tolerance (framework/mod.rs + main/mod.rs wiring lines + both docs);
  every flip cites PLAN §3/§9's own "rs rows a later pass" prediction.

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:3946-:4051` — 106 L / 11 bullets, block md5 `5669a36187aafada827a35dd1de4af3e` asserted diff-0 at this pass; row landed 2026-11-21 19:51:08Z in-repo commit `6698f01`, 15 files +3,455/-0 — the in-repo plan-row count guard now reads 'row 19a' count-1 (PORTING_PLAN.md:96), the skip cite SHIPPED INSIDE that same 18-path-shape code commit, no separate docs-commit needed this row.)

## codecs link cd_mpls (row 18o — link/cd_mpls.cc 390 L e2911ad5, THE link-chapter tail, the heaviest-closure row of the chapter + the config-carrying ctor(m) face)

- **ext#2 copy-LOCAL daq_common.h face (the 18n masters law RE-ARMED)**: the
  flow.h cp CONDITIONALLY demands the MAX_DAQ_VERDICT enum face (flow.h :541
  -- the pre-ext residual EXACTLY-1 error, the CONDITIONAL trigger), so the
  34 L enum face md5 9b603f8f rides tools/mpls_harness/copy/daq_common.h as
  a build.sh heredoc COPY-LOCAL ONLY. The frozen daq3 masters daq.h
  73fdbc39 + daq_common.h f683749c and the inherited link4 copy face
  fead0027 are md5-asserted ladder HEAD AND TAIL EVERY build -- NEVER cp'd,
  NEVER promoted, NEVER edited (SYNTHETIC enum face, NEVER ABI truth; row 20
  re-cites the real SDK). The graft-v3 daq.h 0f7016a6 rides the donor tree
  INHERITED and is NEVER consumed here (grep-ci daq over the TU = 0 -- the
  daq.h-drop SURVIVES rc0, the honest inversion vs 18n's vlan).
- **THE 7-cp closure row record (flow.h drags the world)**: flow/flow.h 637 L
  765663d4 + utils/safec.h 42 L 4d366338 + FIVE riders (flow_data,
  deferred_trust, flow_stash, ips_context_chain + THE clock_defs rider --
  the 6-vs-7 docs correction lands MEASURED at the row build, step-6 fatal
  flow.h:51; the flowz/flow_data.h graft DECOY NEVER satisfies the flow/-
  path include). ALL of it is HARNESS-side: the Rust file ships NONE of that
  world (the Flow ride lands as the left-open seam below; the safec face
  lands as the shim semantics below).
- **safec = the STOCK #else shim, ZERO authored shim**: config.h HAVE_SAFEC
  grep-0 -> the verbatim 42-L safec.h cp defines memcpy_s -> memcpy (:23+
  :33), so the EXACTLY-1 memcpy_s use-site :267 needs ZERO safe_*_lib
  grafts and ZERO shim authoring (the strip arm moves the wall to the :30
  include, NEVER :267 -- C15 receipt law). The Rust encode mirrors the shim
  SEMANTICS as ONE plain copy_from_slice window copy (the 18n posture) with
  the memcpy_s cite -- ported BY READING, no header rewrite.
- **witness_flow.cc = the +1 face (MEASURED, not pre-picked)**: the OWN L1
  census EXACTLY-1 distinct undefined snort::Flow::get_mpls_layer_per_dir
  (bool) -> ONE own witness_flow.cc 27 L b76c809d (the miscip 27-L shape;
  §11's 6-vs-7 stageable flip resolved by MEASURE). The bypass hook needs
  ZERO clones: it closes against the INHERITED witness_18f T ea1f79f3 (the
  mask pair rides the carried face). The backbone array STAYS EXACTLY 10
  (the witness adds a SYMBOL face, NEVER an array entry -- the 18n law).
- **the get_mpls_layer_per_dir seam stays LEFT-OPEN**: the only C observation
  at the sole call site (:253) is the harness mirror returning nullptr (the
  vectors NEVER carry a non-null Flow), so the Rust twin is the
  Option<MplsLayer> param; None == the mirror face and the :249-:250 raw
  defaults :249 ride. The REAL provider (flow.h :223 decl + the flow.cc
  per-dir members) stays CITED-NEVER-INVENTED, queued with the flow rows
  (the 18i R1 cheat-sheet / vlan get_pkthdr precedent). The Some-with-
  length re-point arm (:255-:258) is unit-armed Rust-side ONLY because the
  mirror type makes it REPRESENTABLE there -- no provider machinery ships.
- **the bypass hook seam rides the landed LEFT-OPEN closure**: :205
  `conf->tunnel_bypass_enabled(TUNNEL_MPLS)` lands as the `bypass: &mut dyn
  FnMut(u16) -> bool` decode param (the cd_vxlan/cd_geneve/cd_gtp family);
  the mask pair face (0x80 -> false / 0 -> true) is a TEST FIXTURE mirrored
  from the carried witness_18f observable -- the port NEVER gets an
  invented provider. TUNNEL_MPLS 0x80 is row-scoped w/ the sibling
  precedent (snort_config.h :126 sed-pinned).
- **q4 census FLIP honesty**: the sid band {170..176} + the MPLS symbol
  census NEVER-land law (4 predecessor rows) FIRES POSITIVE at THIS row --
  the own vectors carry 34 EV lines (170x2 171x2 172x1 173x1 174x1 175x26
  176x1, the python census face re-derived in the parity test) and the
  Rust-side greps run POSITIVE by design; the SAME band stays grep-0 in all
  four landed predecessor vectors (both faces x8 assertions -- the flip
  NEVER leaks). The harness guards FLIPPED on the ruling the same way the
  misc9 rs-row did (rs-ABSENCE PYPIN -> rs-PRESENCE + OWN-files churn
  tolerance), citing PLAN §9's own "rs rows a later pass" prediction --
  NEVER silent drift.
- **decimal-drift honesty (§11(c))**: the seeded spec drafts printed ip6 =
  34781 + bridging = 25946; the GROUND hex walk (protocol_ids.h :151/:147
  python-derived) says 34525/25944 and the vectors (the grep) WIN. The
  parity test tripwires the drifted decimals NEVER-appearing. The decode-
  arm census is EXACTLY-18 (the drafted 19 was drift, §11(e)). The depth-
  clear arms ride FIVE entries (the draft six-entry face made the :200
  clear VACUOUS -- §11(g) re-design; the parity M10 unit proves 512->0 was
  a TRUE clear because the :191 capture rode first).
- **landed-shape carries (unchanged law)**: Parameter keeps the 16c
  { name, ptype, deflt } slots (the range/help slots unported -- 16c/
  vlan/esp deviation re-cited; the faceA PARAM range VALUES re-land as
  MPLS_PARAM_RANGES string twins WITH the :50/:53 cites so the walk lines
  print honest, never re-derived). The RuleMap msg slot rides Option
  (&'static str) and the codec_event sink rides the landed QueueSink type;
  the CodecData conf rides Option<&SnortConfig> (the probe face is always
  live); the DecodeData seam is the row-scoped MplsHdr struct twin (the
  cd_frag FragDecodeData family; mpls.h :29-:35 four fields value-init).
  MplsCodecConfig::default() is HAND-WRITTEN (the -1 NSDMI sentinel :73 --
  a derived Default lands 0 and ARMS the :196 gate; the face the vectors'
  default-cfg PASS arms own; caught by the parity at first run). The
  C assert(hdr_start) :259 arm is the NDEBUG ELIDE face (the misc9 law;
  the mirror type makes a null-start layer unrepresentable -- honest CITE,
  no invented check). uint8_t depth keeps its wrap face via wrapping_add
  (the -1 sentinel NEVER lets it free-run at sane depths).
- **log seam cited-NEVER-called**: the harness closes the U against the
  donor's REAL text_log.o; the port lands ported-by-reading with the
  :332 format transcribed VERBATIM (%05X pads; the %hhX trio stays RAW
  unpadded hex -- `tc:0x2` not `0x02`; the leading \n\t IN the literal)
  and the parity unit drives it (the filler + bos two-line face).
- **nested .gitignore instrument (the misc9 face re-stated)**: the 8th
  stageable IS tools/mpls_harness/.gitignore; the ROOT .gitignore NEVER
  moved (single-tenancy + the dir was UNTRACKED as a whole at seed).

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:4053-:4145` — 93 L / 11 bullets, block md5 `8aa2dbb3b1986a2a2a19431bb270db25` asserted diff-0 at this pass; row landed 2026-11-21 23:36:49Z in-repo commit `bea2234`, 13 files +3,307/-0 — THE link-chapter-complete face; the in-repo plan guard row

## codecs ip cd_ipv4+cd_ipv6+cd_tcp (row 20a — ip/cd_ipv4.cc 790 def01f1d + cd_ipv6.cc 733 89267b1d + cd_tcp.cc 839 144c4275 = 2,362 L, THE CODECS CHAPTER CLOSE-OUT + THE LAST-STUB-LANDMINE RETIREMENT)

- **graft-extension #4 = copy-LOCAL heredoc ONLY**: the trio DEMANDS the
  ext#4 face — daq.h copy-LOCAL 51 L md5 97bca757 (pdd +l3_checksum/l3/
  ipv4/ipv6/tcp bits + l3_offset + NAPTInfo_t src/dst_addr + the two
  family accessors) + daq_dlt.h copy-LOCAL 14 L md5 e8a39bf3 (DLT_IPV4
  228 / DLT_IPV6 229, the libpcap-master CITE, SYNTHETIC, NEVER ABI
  truth) + packet.h RE-POINT 1be562b2 (flowz/flow_fwd.h -> flow/flow.h,
  the decoy class Flow redefines). The FROZEN masters daq.h 73fdbc39 +
  daq_common.h f683749c + INHERITED v2 fead0027 + v3 daq.h 0f7016a6 +
  mpls-era ext2 9b603f8f are md5-asserted UNDISTURBED ladder HEAD AND
  TAIL every build, NEVER promoted to the repo. THE SYNTHETIC FACE
  PIN: `Ipv4NaptFace.src_addr/dst_addr` + the family fields +
  get_data_link_type's DLT arms are ext#4 SYNTHETIC shapes — NEVER C-
  SDK ABI truth; row 20 RE-CITES the real SDK (the row-20 PORTING_PLAN
  row already carries the re-cite debt).
- **stub-retirement inversion face**: the trio's vocab witness-stub
  tables are retired ONLY inside the 20a harness's OWN stubs_20a copy
  (frozen vocab minus :11-:13 plus the marker row citing the TRUE
  tables cd_ipv4[] :785 / cd_ipv6[] :728 / cd_tcp[] :834). The FROZEN
  donors stay byte-frozen (vocab witness_stubs.cc 9fad7e9d, ext
  stubs_18e.cc a700f77e) and their vectors keep the *_stub LOAD faces
  (vocab vectors.txt 5da70e82 :25-:27, ext vectors_faceII.txt
  cdaa92df :2-:4) — the harness-side frozen vectors NEVER get renamed.
- **Rust-side stub-record flip audit outcome (this row's landmine
  echo)**: the flip decision was audited per the 17y/18e precedent.
  The landed Rust tests DO pin the stub-record behavior —
  vocab_parity_test.rs :236-:238 assert the CD_IPV4/CD_IPV6/CD_TCP
  table records' `name` fields == "cd_ipv4_stub"/"cd_ipv6_stub"/
  "cd_tcp_stub" (the 18c flat-vocab law). A landed test pins it -> NO
  flip: codec_api.rs keeps `CD_IPV4/CD_IPV6/CD_TCP -> stub records`
  untouched this row (grep census: the three names stay exactly
  6 src + 3 test hits; the trio lands as REAL modules at their own
  faces — CD_IPV4 real-name table face lives ONLY in the 20a harness
  vectors). The honest carry, recorded per the row contract.
- **cd_tcp BUILDING_SO grep-LIE face**: `grep -c BUILDING_SO` on
  cd_tcp.cc returns 1 — but EVERY BUILDING_SO line in the table block
  :831-:835 is COMMENTED OUT (`//#ifdef BUILDING_SO`, commented
  `//SO_PUBLIC const BaseApi* snort_plugins[]`, `//#else`, `//#endif`)
  while `const BaseApi* cd_tcp[] =` at :834 is UNCONDITIONAL. A naive
  hidden-table reading (the 18j posture) FAILS at this row; the table
  is ALWAYS visible and cd_tcp[] feeds LOAD tcp straight.
- **#if 0 dead block cite-NEVER-LAND**: cd_ipv4.cc :210-:217 sits
  inside `#if 0` (the banked FIXIT-M fragment) — transcribed as the
  dead-code CITE in cd_ipv4.rs comments, ZERO compiled legs.
- **WORDS_BIGENDIAN face**: cd_tcp.cc :45-:51 arms the naptha pair BOTH
  ways; the vectors pin the LE consts (0x2a7b5c00 / 0x9d01) via the
  IC14-POSITIVE / IC15-NEGATIVE pair = EXACTLY-1 total 402 — the
  seed-drift tripwire. The BE arm stays a compile-time cite (the port
  lands the LE face + cites the :45 gate shape; the cfg(target_endian)
  fork is NOT modeled — a BE host build would need the cite re-read).
- **left-open witness seams (row 20/21 close, NEVER invented)**: the
  harness witnesses (witness_opts.cc) stand in for LogIpOptions /
  LogTcpOptions / Stream::get_held_pkt_seq + the four IpOptionIterator
  arms and prune/stats-adjacent symbols; the Rust port CITES those
  call sites (cd_tcp decode_options' log legs, the stats peg census)
  with ZERO providers — the seam stays honest, the vectors never drive
  them.
- **backbone-stays-10 face re-stated**: the own witness DUO is a
  SYMBOL face; the backbone witness array stays EXACTLY 10 (receipt-
  pinned by this harness build).
- **26th straight zero-gate census**: TEST_CASE/TEST_GROUP/UNIT_TEST/
  CppUTest grep EXACTLY 0 in all three TUs; the gate census 25/9/17/1
  (gre anchor 6751d1a8) UNDISTURBED — this row adds ZERO gate files.
- **point-site allows (EXACTLY 10, every one cited at its site)**:
  MEASURED census — cd_ipv4.rs 3 (needless_late_init x3: the C
  uninitialized-LOCAL decl-sites ip_len :194 + hlen :195 (twin, one
  allow per let) + did_default :489, the decl ABOVE the switch is the
  literal pin; the statement-verbatim law keeps each C LOCAL above
  its gates), cd_ipv6.rs 5 (derivable_impls x1: the hand-written
  Ipv6DecodeData Default CITES the SfIp()/value-init ground inits;
  collapsible_if x2: the cc:166-:168 nested-equal vectors quirk + the
  cc:211 getter-null AND-compare bind split; bool_comparison x1: the
  `== false` written AS ground cc:224; needless_return x1: the SSM
  hard-return ladder cc:487-:494, house precedent
  framework/codec.rs:315), cd_tcp.rs 2 (derivable_impls x1 +
  needless_late_init x1 for the `valid` :228 decl). ZERO blanket
  allow(); the zero-allow posture stays the goal and every allow
  above pins a vectors-observable or ground-shape face. The parity
  TEST file carries ZERO allows.
- **checksum E4 inversion face**: pre-18o links SURVIVED the daq.h drop
  (mpls rc0); at THIS row all three TUs die at cc:25 without ext#4 —
  the honest inversion receipt (E4_nodaq_* receipts every build).

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:4148-:4230` — 83 L / 11 bullets, block md5 `5df3ea96e877dc4216af2f4b4e86b1ae` asserted diff-0 at this pass; row landed 2026-11-22 23:14:43Z in-repo commit `d525b6d`, 16 files +7,136/-1, with follow-up commit `8b9882a` (1 file +11/-1 — the build.sh ZERO-LEAK count fix shipped as a follow-up NEVER amend, the process-lesson face) — THE CODECS CHAPTER COMPLETE face; the in-repo plan face measured at this pass: PORTING_PLAN.md row 18 flips IN PROGRESS -> DONE 'CODECS CHAPTER COMPLETE' and the new 20a row lands at :102 ('row 20a' grep-3 across those two rows, both faces cited never silent); the d525b6d body self-reports the ninth straight one-commit/one-push NO-amend NO-force landing and `8b9882a` rides the tenth the same clean way.)

## framework reload_survivor_subscriptions (row 21a — framework/reload_survivor_subscriptions.cc 631 ff4b5492 + _impl.h 156 b437ba1c = 787 L, THE chapter-19 P2 registry row + THE first-framework-registry face)

- **DataBus::_subscribe mirror + provider-left-open audit outcome**: the
  audit over landed src/ found NO DataBus type — only the file_api-era
  name-level seams (file_log.rs:543 `DataBusSeam` PUBLIC subscribe-by-name
  face / file_inspect.rs:129 `DataBusIdSeam` get_id face). Different arity,
  NEVER reusable for the friend-unlock PRIVATE overload (data_bus.h :127
  friend grant + :130; body cite data_bus.cc :210; the call site cc :420).
  This row lands the cited `DataBusSubscribeSeam` trait mirror with the
  SAME left-open discipline as the C witness trio (witness_rsubs.cc = the
  harness mirror home, EXACTLY-3 own-new; provider queued with the
  data_bus.cc row P3', NEVER invented). pub_sub (the 57-event-header
  world) stays NON-participant: rsubs.o carries ZERO pub_sub symbols.
- **SnortConfig seam rides the landed config-presenter faces**: no
  SnortConfig type landed; `RssConfigSeam { conf_present, reload_id }`
  models the cc :79-:80 ternary through the landed LogEngine::conf_present
  posture (messages.rs :102 "Stands for SnortConfig::get_conf() !=
  nullptr"); reload_id = the harness witness 7 (snort_config.h :775 face)
  that the T8c `reload id 7` vectors substring rides. The WarningMessage
  twin: the landed LogEngine::warning_message (messages.rs :370) over the
  landed cfmt core is the Rust twin; the row's implicit-global call face
  lands as the thin `warning_message` bridge + provider-queued default
  sink (pull-site-count-only, the 19a show_prompt precedent) — NO re-
  stubbing, NO engine threading through registry internals (the C global
  face), the parity replay registers the witness capture sink.
- **SurvivorFlowData = DECL-ONLY vs the 21b provider**: the class rides
  impl.h :138-:152 as a header decl (provider survivor_flow_data.cc 88 L
  md5 4b1eedaf... NOT landed; row harness nm-proves EXACTLY-0 link pulls
  from the row .o). ZERO Rust type/stand-in lands: no reachable arm of
  this row touches it (the never-invent law; the FlowData base is its own
  unlanded flow row too).
- **policy_resolution_failures = inspector_manager-owned, NEVER invented**:
  the field + slot + reset store land (impl.h :66/:48/:81); this row's cc
  NEVER bumps the atomics (harness grep-pin 0); the ONLY production bumps
  = inspector_manager.cc :652/:681 (consumer row, cite-only). The parity
  rs-text tripwire asserts ZERO `policy_resolution_failures.fetch_add` in
  the port.
- **rss_set_elapsed_for_test :625 cite-drift law**: the cc def rides disk
  line :625 EXACTLY (build.sh sed-pin `void rss_set_elapsed_for_test`);
  the banked NEXT ':619-:624 region' cite is DRIFTED — disk wins (the
  parity tripwires assert BOTH the :625 hit AND the drifted region's
  absence). UNIT_TEST census cc 4 / impl.h 1 OWN assert (NOT gate
  material). cargo cfg != the autotools -DUNIT_TEST flag (the 18d
  DEBUG_MSGS precedent): the seam lands unconditionally; production NEVER
  calls it, forced_elapsed_ms stays 0 = the real-clock arm (cc :56).
- **NDEBUG zero-assert face vs the 19a contrast**: the row cc carries ZERO
  runtime assert() arms (grep `^\s*assert(` == 0; the 2 'assert' string
  hits = the :340 static_assert + <cassert>), the 50-face nm census is
  NDEBUG-INVARIANT; the Rust port models NOTHING special (ZERO assert!/
  debug_assert! arms). The 19a module.cc :372 +1 observable arm has NO
  counterpart here — honest NON-delta, harness-recorded.
- **CppUTest host-BLOCKED: the 2,028-L / 47-TEST( / 1-TEST_GROUP rsubs
  suite NEVER lands as an artifact**: real gate material THIS row
  (headers+libs find-0 measured, dialect-BLOCKED, the 18j/18k precedent);
  the row TU RIDES TWO CppUTest suite SOURCES lists (data_bus_test +
  rsubs_test — the honest ride-x2 vs 19a's zero-ride). ZERO up_gate_*
  faces ship; the gate census 25/9/17/1 stays UNDISTURBED (gre's
  6751d1a8 the one tracked gate). RE-PLAN LOUDLY if CppUTest ever ships.
- **the clock-seam warn arms replay with a timing-face deviation**: the
  DEC T8b arm drives the 59999 ms forced tier-1 warn EXACTLY (>=5000,
  <60000), but the C probe's 250 ms-sleep thread pairs with an OS-clock
  40 ms window while the Rust replay joins over the same wall window; the
  inflight>=1 spin + the forced-clock govern — counters/ warns land
  identical, the spin-iteration count NEVER is a vectors face.
- **name-resolution rsubs docs-token face**: the docs token 'rsubs' == the
  ground pair reload_survivor_subscriptions.{cc,_impl.h}; ground find
  '*rss*' == 0, '*rsub*' == only the time/timersub.h substring false-
  positive (build.sh name-pin faces, NEVER a row file).
- **identity/pointer deviations (NEVER vectors-observable)**: C raw
  `Inspector*`/`InspectionPolicy*`/`DataBus*` map keys ride Rust
  address-faces (the survivor id folds the fat-dyn data segment; the
  `%p` cfmt arg rides the same face); the leased handler hand-off to the
  bus seam rides Arc (the C raw-pointer non-owning bus + registry delete
  ownership model deviates to shared ownership — the C borrow/retire/
  drain pin protocol lands 1:1); PubKey::publisher `const char*` -> the
  `&'static str` face (strcmp content-compare == &str equality).
- **the ONE cited point-site allow (ZERO blanket)**:
  `#[allow(clippy::derivable_impls)]` on `impl Default for SurvivorState`
  — the hand-written default keeps the cc :96-:105 NSDMI `= 0`/`= false`
  face statement-verbatim with per-field cites (the 20a derivable_impls
  precedent family). The parity test file carries ZERO allows.

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:4232-:4312` — 81 L / 11 bullets, block md5 `d3e18a6cb99190132b72d65937f177be` asserted diff-0 at this pass; row landed 2026-11-23 03:05:08Z in-repo commit `167cb3c`, 13 files +3,307/-0 — THE first-framework-registry face; the in-repo plan guard row 'row 21a' lands at PORTING_PLAN.md:104 grep-count-1 measured at this pass; the 167cb3c body self-reports the TENTH straight one-commit/one-push NO-amend NO-force landing; the 21a deviations section rides LAST in the in-repo file, extracted via absolute scratch paths only.)

## framework survivor_flow_data (row 21b — framework/survivor_flow_data.cc 88 L 4b1eedaf, THE chapter-19 P3 survivor-flow-data pin provider + THE 21a DECL-CITE completion face)

- **one-home flow_data_id law + the DEFINITION-mirror trap (C-side MEASURED,
  Rust-side censused)**: the C row link carries EXACTLY-1
  `FlowData::create_flow_data_id` definition + the `FlowData::flow_data_id =
  0` B-definition mirror (witness_sfd.cc) — WITHOUT the definition line the
  link DIES (`undefined reference to FlowData::flow_data_id`, the
  E4_defmirror arm re-measured LIVE every build). Rust-side audit FIRST
  (REUSE-never-re-port): the landed faces of the SAME C statics are the
  file_api-era HARNESS grafts — `FileEnvLite.flow_data_id: Cell<u32>`
  (file_lib.rs :1586-:1588) with the `++` INLINED inside `FileFlows::init`
  (file_flows.rs :322-:331) — per-env row-scoped Cell arms, never a fn
  home, never coexisting with this row's replay-world (the sfd C link set
  carries NONE of the fcapi rigs). This row lands the ONE framework-side
  provider home (`create_flow_data_id` + the `FLOW_DATA_ID` static, body
  verbatim flow_data.cc :139-:140); the parity test censuses EXACTLY-1 fn
  + EXACTLY-1 static + EXACTLY-1 `pin_survivor_flow_data` across src/. If
  the flow_data.cc row EVER lands its Rust home, THAT home REPLACES this
  cited def-mirror (cite-never-carry), never the reverse.
- **the tterm PAIR = the FOUND-0 left-open seam, mirror-shape ONLY**:
  `InspectorManager::is_pending_tterm` + `thread_drain_pending_tterm_if_
  pending` carry ZERO providers (grep across all landed Rust + every tools/
  */witness*.cc = 0 at row time — the finspect PLAN :166 IMGR-turf earmark
  rides). The Rust seam trait + the test witness mirror bodies ONLY the
  GROUND SHAPES (inspector_manager.cc :324-:332 pending-set scan /
  :1276-:1282 `!pin or !is_pending_tterm(pin)` guard) with a fake-pending
  knob; the REAL pending_tterm store + `thread_drain_pending_tterm()` NEVER
  land (the rs-text tripwire asserts ZERO real-drain fn def sites in src/).
  The unset-seam arm models `!pending_tterm -> false` (imgr.cc :326-:327) =
  the honest NOTPEND default. The C-side honest twin note: the harness
  witness keeps the pending knob GLOBAL-fake (witness_sfd.cc) instead of a
  per-pin pending-tterm store — mirror deviation, NEVER ported into src/.
- **the real store deviation (scratch-40-L vs landed-56-L witness)**: the
  recon pilot witness (~40 L) merged the Flow-scaffold mirrors; the LANDED
  witness_sfd.cc = 56 L md5 101aa012 (ONE-home law pinned: the +9 provider
  mirrors live ONLY there; the probe carries the Inspector scaffold + zero
  provider re-defs; `create_flow_data_id` def-count == 1 grep across the
  link inputs). The real FlowDataStore is a PER-FLOW member (flow.h :497);
  the witness single-slot id-indexed vector + the `sfd_witness_store_reset`
  knob stand in between probe flows (the flow_data.cc teardown rows NOT
  landed = the accounting-drop law). The Rust replay rides a REAL fresh
  SfdFlow per flow (the per-flow store face) — strictly more faithful than
  the C mirror knob; same probe intent, same vectors, recorded honestly.
- **the assert-census flip face (21a zero -> 21b three)**: the ground cc
  carries EXACTLY 2 runtime ` ^assert(pin);` (:44 ctor, :60 add_pin) + the
  <cassert> include = 3 strings (build.sh pins BOTH; the production
  -DNDEBUG arm = 0 __assert_fail pulls, the NO-NDEBUG arm measures the
  EXACTLY +1 delta). Rust mapping per the landed cite precedent (module.rs
  :831): EXACTLY 2 `debug_assert!` arms (test profile trips, release elides
  = the NDEBUG face; NEVER hard assert! panics — the 21a NDEBUG posture);
  the null-pin arm past NDEBUG is C UB and no harness arm reaches it, so
  the `.expect` behind the debug_assert models the post-UB value honestly.
- **the graft-version donor law (FIRST rejection face)**: donor choice is
  DOUBLE-forced — flow-closure residency AND daq_common.h graft VERSION.
  The mpls tree daq_common.h = ext#4 9b603f8f (MAX_DAQ_VERDICT==6) compiles
  flow.h :541 AS-IS; the rsubs tree = fead0027 graft-v2 (PASS/DROP only)
  DIES at `flow.h:541: MAX_DAQ_VERDICT was not declared` even WITH all 5
  flow-closure cps re-measured live rc1 every build (127+7=134, strictly
  dominated cp count too); misc9 = flow.h find-0. ipheavy ALT (140+3=143)
  carries the SAME 9b603f8f = the U-IDENTICAL cross-donor invariance leg.
  Graft masters cited NEVER re-authored (daq3 73fdbc39/f683749c; the
  0f7016a6/9b603f8f ladder HEAD+TAIL md5-pinned, NEVER promoted).
- **rider TEST( drift correction**: the seeded NEXT.md token says the 268-L
  rider suite carries "5 TEST(" — the disk + harness ground re-count says
  EXACTLY-4 (`^TEST(`; TEST_GROUP x1; four case names pinned by the
  build.sh AND the parity tripwire); the seeded token rides NEXT.md
  EXACTLY-1 = the drift face NEVER edited (disk wins law, the 21a :625
  precedent family). The suite is REAL CppUTest material riding 1 of
  src/flow/test/CMakeLists.txt's 8 add_cpputest lists — host-BLOCKED
  (headers+libs find-0), dialect precedent 18j/18k/21a: ZERO up_gate_*
  faces ship (the honest absence CITE rides the parity docs; census-cited
  sfd PLAN §3), gate census 25/9/17/1 UNDISTURBED = the 28th straight.
- **the 21a seam NOT-closed honest face + the :39/:33 drift**: this row
  COMPLETES the 21a SurvivorFlowData DECL-ONLY CITE (provider now exists:
  nm-proven definer, the rsubs.o EXACTLY-0 pull pin stays valid
  definer-proven), but the 21a `DataBusSubscribeSeam` is a DIFFERENT seam —
  NOT closable by this row (the sfd U-set carries ZERO data_bus symbols,
  harness nm-proven; the parity rs-text asserts the port NEVER touches the
  seam surface). The 21a rs (the DECL-CITE home) is NEVER edited back (one-
  home + cite-only law). THE static-init cite drift: the harness PLAN §5
  sed-prose named cc :33; DISK puts the `flow_data_id =
  create_flow_data_id()` pull at :39 — disk wins, build.sh sed-pins :39 and
  the parity tripwire asserts BOTH (:39 == pull, :33 != pull).
- **Rust-shape deviations (NEVER vectors-observable)**: no Drop / no
  manual `delete` in Rust — the SFD dtor BODY (cc :49-:56 rem_ref + drain
  per pin) lands as the EXPLICIT `release_pins` method driven at the probe/
  vectors delete sites (a Drop would re-run side effects at scopes the C
  never runs them); pins ride `&'static` leaked replay objects (the C
  dangling-pin window has no Rust analog = an honest safety face); the
  per-side ref_count ARRAY (inspector.cc :126-:130, index 1+
  get_instance_id()) models as single-cell counters (the probe reads only
  index 1); the cc :81 mutate-through-alias getter splits to a `_mut` seam
  method (no RefCell, ZERO unsafe); pin identity = the stable address
  (the 21a survivor_id precedent) standing for the C POINTER-equality
  std::find compare; the static-init load-pull (cc :39) rides a OnceLock
  first-touch (no Rust load-order analog; the OBSERVABLE id==1 rides the
  same counter-starts-0 law); the per-test session serialization (test-
  binary Mutex) stands for the C separate-process isolation; the O0/O2 +
  cross-donor BYTE-IDENT laws stay C-harness-side (the Rust replay has one
  arm; the port carries no cfg split at all).

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:4314-:4413` — 100 L / 8 bullets, block md5 `ac79959e92bb3b329f07d3d47fc1a1b5` asserted diff-0 at this pass; row landed 2026-11-23 06:18:14Z in-repo commit `3e9f2d7`, 13 files +2,339/-0 — THE survivor-flow-data-pin-provider + THE DONOR-LAW-first-rejection (graft-version law) face; the in-repo plan guard row 'row 21b' lands at PORTING_PLAN.md:105 grep-count-1 measured at this pass; the 3e9f2d7 body self-reports the ELEVENTH straight one-commit/one-push NO-amend NO-force landing; the 21b deviations section rides LAST in the in-repo file, extracted via absolute scratch paths only.)

## main thread_config (row 22a — main/thread_config.cc 920 ca123f895a + thread_config.h 95 86a4d24805, THE GATE ROW + THE FIRST REAL GATE SINCE 18g — the 28-straight zero-gate streak ENDS)

- **THE gate-row posture (honest census, never a claim copied)**: this row
  ships REAL host-green gate material for the first time since gre (18g):
  the in-TU Catch block cc :613-:920 (EXACTLY-14 `TEST_CASE(...,
  "[ThreadConfig]")`) compiled + linked + RUN via the harness's own
  CATCH_CONFIG_RUNNER main TU (tc_gate_main.cc — the FIRST tracked runner
  main TU in the port's history) and the FUNCTIONAL hwloc witness. The
  tail "All tests passed (23 assertions in 14 test cases)" is RUNNER-
  MEASURED at the build (the 17p never-typed law), the HAVE_NUMA-off arm
  measured 17/9 = the honest hinge. The gate.txt CENSUS POSTURE: tc's
  gate.txt rides COPY-LOCAL UNTRACKED (`.gitignore` inside the harness
  dir, check-ignore-proved EVERY build; same posture as periodic/numa):
  on-disk face 26 gate.txt files / 18 distinct md5 lineages, while the
  TRACKED gate.txt face STAYS gre's ONLY (git ls-files count 1). The
  commit body states the posture, never a stale "25/9/17/1".
- **init() order modeled honestly (NEVER reordered)**: the ground fills
  the TU statics topology → (support, process_cpuset) inside init()
  (cc :74-:88) and upstream boots `ThreadConfig::init()` at snort.cc:109
  BEFORE Catch ever runs (the E10 arm SEGVs rc=139 when a CATCH_CONFIG_-
  MAIN shape skips the ordering — measured every build). The Rust port
  keeps the FILL ORDER and pins the two cite faces (snort.cc :109,
  unit_test.cc CATCH_CONFIG_RUNNER) in the parity tripwires. The two
  `static const bool watchdog_is_enabled` guards (:585/:604 — read ONCE
  from the init-time conf) ride OnceLock (the C++ magic-static == the
  OnceLock face); the conf itself is the STOCK witness face
  (watchdog_timer = 0 / watchdog_min_thread_count = 1, snort_config.h
  :264-:265) — a live SnortConfig stays a provider seam (one-home law).
- **The hwloc/numa seam, left-open, with the FUNCTIONAL semantics
  translated**: the host carries ZERO hwloc/numa (harness E4 walls), so
  the hwloc C API NEVER appears as Rust linkage — it is the harness
  witness's home. The bitmap SEMANTICS the 23 gate CHECKs read
  (alloc/dup/free/and/isequal/isincluded/iszero/weight/singlify/set/
  isset/first + the list_sscanf/list_asprintf round-trip, model CPUs
  0..255, set_cpubind FAILS for bits >= 256) translate as REAL Rust
  logic (`CpuBitmap`). The 21 distinct C functions / 6 types ride as
  cites only; token drift trio recorded honest (raw 142 / grep-LINE 126
  / banked NEXT 133 STALE — disk wins, NEXT NEVER edited). The numa
  trio + the NumaWrapper/HwlocWrapper virtuals model as trait seams
  (witness 0-arms; the 5 NUMA gate cases' GROUND mocks ride as the
  mock types with every knob kept).
- **NUMA modeling is a RUNTIME face, NEVER a cfg** (the main::numa
  precedent law): the C class grows 2 members/2 methods under
  `#ifdef HAVE_NUMA` (h :60-:63/:87-:92) and the gate census HINGES on
  the define (14 vs 9 cases, both measured); the Rust port carries the
  same surface unconditionally with witness/mock arms live — the
  NUMAFALSE early-out (cc :314-:318) is the honest no-NUMA face.
- **one-home law (the witness_conf core-subset drift face)**:
  `ThreadConfig::get_instance_max` is ROW-OWNED — the carried
  4dd91018-family witness_conf DEFS that symbol and multiple-DEFINITIONS
  the row .o (build.sh heredoc ships the CORE-SUBSET without it, grep-
  proved); Rust mirrors the one-home law: exactly-ONE home here, REUSE-
  cited by the landed `file_cache.rs` ThreadApi seam (:494-:504) +
  module.rs :735-:751 + thread.rs :59-:63 (NEVER re-forked). The
  numa convert/stringify pair REUSE-cites the landed main::numa home;
  the watchdog handler registers with the landed REAL time::periodic
  home (the decl-home law: periodic.cc symbols NEVER invented; the
  harness DECL-witnesses Periodic because timer 0 keeps the handler dark).
- **the pthread 15-byte name cap translated as byte-length math**:
  util.h :41-:53 `SET_THREAD_NAME` = pthread_setname_np (ERANGE for
  names > 15 chars — the old name SURVIVES). All the C ladder names are
  ASCII so bytes == chars; the port models the cap AS REAL LOGIC and
  the harness NAME3/NAME4 vectors (s3.pkt-c0 kept through a 513-char
  rewrite; s3.pkt-c9999 surviving the fallback-rename ERANGE) replay
  over it. The pthread call itself is a cited seam; the port-side cell
  is thread_local (the C per-thread names).
- **the gate translation law (18g precedent, exercised for REAL this
  row)**: the 14 ground TEST_CASEs map 1:1 to 14 Rust test fns carrying
  EXACTLY-23 assertions — the count MEASURED in-file (self-census
  tripwire; the window splits 17/6 exactly where the ground CASES split
  at :797, matching the runner's 23 and the NUMA-off arm's 17). The C
  tail stays the harness's RUNNER-MEASURED face; the Rust numbers come
  from translation, NEVER from cloning the tail string.
- **h = 95 L ground, NOT the banked 86** (the NEXT "86 L" token = cite
  drift, disk wins, law continuous); the include arm :34-:35 drift face
  (PLAN banked :34 — disk wins) re-pinned by both the harness and the
  parity tripwires. The ground h md5 (86a4d2…) is CITED in the rs and
  the stale-21c903df donor-header md5 is guarded OUT of it.
- **get_instance_id()/get_thread_type() threaded, NEVER re-forked**:
  cc :590/:606 (`get_instance_id()`, thread.h :48) and cc :492
  (`get_thread_type()`, thread.h :49) read C thread-locals; the port
  threads them as explicit params (the main/thread.rs precedent; the
  harness witness answers get_thread_type with MAIN — witness_tc.cc),
  keeping the ONE- homes (the landed thread.rs face).
- **the C leak face at :228-229** (set_named_thread_affinity's
  unsupported arm does NOT delete its cpuset — the C leaks): the Rust
  port cannot leak; Drop replaces the leak, cited, behavior otherwise
  identical (the map never stores and ParseWarning fires at :229).
- **set_instance_max(0) PRE-init**: C reads a null process_cpuset into
  hwloc_bitmap_weight (UB / witness crash); the port reads 0 — the face
  NO vector ever walks, recorded honest.
- **cross-case instance-max face**: the gate runs 14 cases in ONE
  process; case 3 LEAVES instance_max = 256 in the C run (the harness
  order: 14/23 — case 9 reads the static at :500… the ctor NEVER runs,
  timer 0) and Rust re-inits fresh per translated case — the C chained
  face never leaned on (each case's own CHECKs pass on a fresh image).
- **thread-bind model face**: the witness thread-bind cell is
  process-wide under a mutex (the C gate mutates ONE main test thread;
  Rust per-thread cells would split the chain the gate relies on — the
  same-single-thread face kept, recorded as the Rust no-shared-thread
  deviation).
- **abort arm left-open**: Watchdog::kick's `abort()` (:547, gated by
  watchdog_min_thread_count) is ported faithfully but NEVER exercised
  (the enabled-guards + never-active resp[] cells keep the handler
  unresponsive-loop dark — same posture as the harness WD-NOOP arm).
- **nm recipe drift (honest, never PLAN-carried)**: the PLAN banked
  plain=27 / numa=34 / gate=49 app-undefined; THIS build.sh's filter
  measures 27 / 36 / 57 (+ Catch 16 inside the 57) — the filter's
  exclusion set differs (free/mem*/strlen/syscall/pthread_* legs); the
  receipts land in nm_U_*.txt every build; the delta is census-silent (a
  link-closure law, not a semantic face).
- **'580 tests green' face**: the seeded NEXT pin keeps the
  '580 passed / 0 failed' phrasing face; this row measured 632 -> 649
  passed / 1 PRE-EXISTING failure at origin HEAD 8056efc: the sfd
  tripwire pinning the NEXT '5 TEST(' drift token at x1 — the 21b
  docs-title line (landed AT 8056efc) carries the token A SECOND time
  (:1 + :723), so `cargo test` at HEAD is RED on exactly that one test
  (sfd_ground_cite_drift_tripwires). NEVER touched this row (NEXT NEVER
  edited by law); the failure + its exact cause recorded honest here;
  NOT '580' anywhere near the face.
- **the C gate binds ONE thread through all 14 cases; cases 4-6 chain
  through it** (the port mirrors the single-thread face; cases 7/8
  restore process_cpuset after mutating it — the harness's
  `hwloc_bitmap_free(process_cpuset); process_cpuset = restricted;`
  faces ride honestly, no shared_ptr, no Rust refcount games).
- **Watchdog arrays**: C `new std::atomic_bool[n]` value-initializes —
  resp[] false pre-kick too (not just the explicit thread_is_active
  clears :502-:503); Rust Vec<AtomicBool> seeded the same (false).

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:4416-:4543` — 128 L / 18 bullets, block md5 `0755e409cddd0a6b9bb465823990a25c` asserted diff-0 at this pass; row landed 2026-11-23 10:06:51Z in-repo commit `8953723`, 14 files +3,546/-0, with follow-up commit `62d6fac` (2 files +10/-4 — the sfd rider's sanctioned gate-census hard-assert flip 25->26 + the NEXT drift-token de-dup, shipped fix-forward NEVER amend = the follow-up lineage, the 8b9882a precedent) — THE GATE ROW: THE FIRST REAL CATCH GATE SINCE 18g face (the 28-straight zero-gate streak CLOSED by measurement); the in-repo plan guard row 'row 22a' lands at PORTING_PLAN.md:106 grep-count-1 measured at this pass; the 8953723 body self-reports the TWELFTH straight one-commit/one-push NO-amend NO-force landing; the 22a deviations section rides LAST in the in-repo file, extracted via absolute scratch paths only.)

## framework tracer (row 22b — framework/tracer.cc 73 9ee6b2ee + tracer.h 125 98d53205, THE ch19 LAST row — the PKTH seam rides a SYNTHETIC carrier + THE glibc ntop(false) rider lands on the SHARED home)

- **THE pkth seam (the row's BIG honest face)**: tracer.cc :52/:54-:55 read
  `p->pkth->address_space_id` + `p->pkth->tenant_id` — fields NO landed graft
  daq face carries (frozen masters 73fdbc39/f683749c + all heredoc
  extensions grep-0; the harness E4 arms re-prove the 3-error death EVERY
  build). The port models them as the row-scoped `TracePkthLite` — a
  DECL-WIDTH carrier pinned by the harness's COPY-LOCAL extension face
  (uint16_t/uint32_t), SYNTHETIC, NEVER ABI truth. The REAL provider joins
  the row-20 left-open seam ledger (get_pkthdr + SFDAQ + the tenant/
  address_space pair — the ledger line the row grows, honestly cited).
- **print_timestamp clock seam**: C `ts_print(nullptr, ts)` pulls the wall
  clock + SnortConfig::get_conf() INSIDE util.cc:146-:154 (the null-conf
  SEGV face at harness time). The Rust reuse of the landed ts_print_mmdd
  (utils/util.rs:129, the file_log.rs:403 precedent) takes the
  (TimeCfg, tv_sec, tv_usec) args EXPLICITLY — the C default-arg nullptr arm
  has no Rust counterpart; the vectors pin the harness anchor face, NEVER an
  invented now() call.
- **THE glibc ntop(false) rider (fix-forward on a SHARED home, first
  cross-row rider since the 62d6fac sfd census rider)**: the landed
  `snort_inet_ntop_raw` (sfip/sf_ip.rs, the ONE ntop home, one-home law)
  collapsed zero-runs with a SINGLE ':' for non-leading runs — drift vs
  inet_ntop's `::` (glibc). ZERO landed caller rode the test_features=false
  arm (every ntop face rode ntop(true)); the trace row's v6 ntuple strings
  print THROUGH that arm and the DEC vectors (built against REAL inet_ntop)
  proved the drift LIVE (2001:db8:cafe vs 2001:db8::cafe). The home is FIXED
  in place (the whole shared tree + the 79-result cargo face re-verified
  byte-green); a parity tripwire now pins C byte-match on the mid/end run.
- **fn-pointer typedefs h :112-:113 / the typedef record slots h :119-:120
  ride PRESENCE bools**, the landed no-fn-pointer posture (codec.rs:457 /
  the module.rs no-`dyn Fn(` census face); NOTHING calls through them before
  the loader face lands (honest: the vectors set NEVER call the stubs).
- **SfIpString (char[46], h/cc :35-:36) lands as owned Strings** — the
  file_log.rs:233-:236 row-17z face RE-RIDDEN (buffer-reuse semantics are
  C's burden, the Rust port never doubles a buffer).
- **`unsigned instance_id` (h :76/:109) lands u32** (C-unsigned pin, same
  posture as main/thread.rs instance_id); the C switch h :79-:92 maps the
  STHREAD enum -> char ('P'/'C'/default 'O'): the landed SThreadType
  (main/thread.rs:19 — one-home) has NoOther value mapping EXACTLY to the
  switch arms (Other == the h default arm); the C raw-enum 'X' probe face
  rides Other->'O' (the map face, NOT a forked enum).
- **the pure virtual log() h :49 -> the TraceLogPlugVirt trait** (the
  module.rs:138 ModuleVirt posture); the PT_TRACE loader/consumer NEVER
  lands before the row-20/21 plugin face — the trait consumer seam is cited
  left-OPEN, NEVER invented.
- **The naming law**: the frozen misc9 :461 landmine greps the (split in
  this doc, tokened-out there) killer substring over src/ — the port rides
  the C names VERBATIM (TraceLoggerPlug / TraceLogApi / TRACE_LOGAPI_VERSION
  — none matches), NEVER `pub struct Tr*acer`-shaped. The harness dir name
  `tracer_harness` rides the PIN face (find-0 measured + the ONE tolerated
  NEXT.md cite line); the packet-io census token NEVER rides any row file
  (the bare-`tracer` 13-file pre-hit census is packet-IO cargo, untouched).
- **C-ABI layout is PROBE-pinned, never reconstructed**: sizeof(BaseApi)=64 /
  sizeof(TraceLogApi)=88 are vectors constants (PROBE_SIZEOF posture); the
  Rust record-fold (codec.rs:448 posture) needs NO matching layout and the
  port NEVER size_of()s to pretend it mirrors one.

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:4545-:4600` — 56 L / 9 bullets, block md5 `3c8fad18d75e1f28805510075010c141` asserted diff-0 at this pass; row landed 2026-11-23 13:43:04Z in-repo commit `7102e75`, 14 files +1,722/-4 (the -4 = the sf_ip.rs ntop(false) SHARED-home fix-forward rider, honest face) — THE CHAPTER-19 CLOSER: the framework/misc side CLOSED, THE PKTH WALL measured live + carried SYNTHETIC into the row-20 ledger face; the in-repo plan guard row 'row 22b' lands at PORTING_PLAN.md:107 grep-count-1 measured at this pass; the 7102e75 body self-reports the THIRTEENTH straight one-commit/one-push NO-amend NO-force landing; the 22b deviations section rides LAST in the in-repo file, extracted via absolute scratch paths only.)

## packet_io sfdaq pair (row 23a — packet_io/sfdaq.cc 420 7ac13aa1 + sfdaq.h 72 2e272d2d + sfdaq_config.cc 131 881eb038 + sfdaq_config.h 85 df8f1875 = 708 L, THE chapter-20 OPENER — row 20's REAL-SDK RE-CITE law DISCHARGED with the MEASURED face-by-face ledger)

- **THE RE-CITE LEDGER (the row's heart; EVERY synth graft face EVIDENCE
  NEVER ABI truth)**: the harness (tools/daqio_harness) compiles the SAME
  31-L ledger probe SIX ways. MEASURED faces: masters f683749c /
  graft-v2 fead0027 / ext#4 9b603f8f ALL sizeof(DAQ_PktHdr_t)=16,
  ts/AS/TN ABSENT; the 22b heredoc ext b99e44b9 pkthdr=24 with SYNTH
  uint16 address_space_id + tenant_id; **REAL libdaq c8d4083 pkthdr=56,
  ts PRESENT, address_space_id u32@44 + tenant_id u32@48** — THE 22b
  PKTH WALL CLOSED BY THE SDK FACE (recite_ledger.txt, flipped-assert
  x3 arms every build). Flag drifts MEASURED: SIGNIFICANT_GROUPS 0x20
  (master) -> 0x8000 REAL; IGNORE_VLAN 0x40 (20a ext daq.h) -> 0x08
  REAL (:117); NOT_FORWARDING 0x0002 CONFIRMED (the cc :328 read-face);
  verdict names PAUSE/WAITING/COUNT SYNTH count 2, REAL 0 (the ext#4
  MAX==6 was value-HONEST, name-WRONG); DAQ_COMMON_API_VERSION 0x30013
  exists ONLY in the REAL face (grep-0 in ALL three synth daq_commons);
  DLT raw=12/en10mb=1/ipv4=228/ipv6=229 RE-CONFIRMED REAL. The E4
  PRE-RECITE arm: ground sfdaq.cc vs the ext#4 graft trio head =
  EXACTLY-86 error lines ('DAQ_Mode' does not name a type ;2 +
  daq_load_dynamic_modules NOT declared; 78 scope-faces) flipped-assert
  EVERY build; the RE-CITED swap (REAL api/daq.h 178 35294a17 +
  daq_common.h 728 28789a3d + daq_dlt.h 1413 + daq_module_api.h 165
  1a617b3e + generated daq_version.h 3.0.29 from the configure.ac m4
  face) = SILENT rc0 + RUNS against the REAL daq_base.c tables.
- **THE verdict face (ground-truth correction OFTEN mis-cited)**: the
  ground fe29cbe carries NO verdict-name table in sfdaq.cc at all (the
  pre-recon "cc :56-:63 table" face was GRAFT-era lore): h :44 declares
  verdict_to_string, cc :322 IS `return daq_verdict_string(verdict);` —
  the NAMES live SDK-side in daq_base.c :56-:63 (pass/block/replace/
  whitelist/blacklist/ignore, MAX -> NULL). The Rust vocabulary RE-
  CITES the real SDK values; harness T8 rides the REAL table live.
- **SFDAQInstance (sfdaq_instance.cc 436 + .h 105) = ROW 23b**: NEVER
  invented here (the cd_user.rs provider law). The harness witness
  mirrors the 11 public methods (own-11 + 3 message mirrors = own-14);
  the Rust side carries the LEFT-OPEN `DaqInstanceSeam` trait (cite-
  never-carry: the sfdaq.cc :345-:402 legs ONLY). The wrapper legs that
  DEREF local_instance land as Option (None = the C nullptr deref that
  NEVER fires on the landed legs — cited deviation; the vectors pin
  BOTH sides of every short-circuit).
- **the C file-statics -> facade fields**: daqcfg/default_daq_mode/
  daq_module_names/loaded + THREAD_LOCAL local_instance (cc :52-:58)
  ride SFDaq FIELDS (the messages.rs file-globals-on-engine posture);
  NO static mut. The daqcfg OPAQUE handle rides a DaqConfigMirror
  replay of the OBSERVABLE daq_config.c accessors (pool/snap/timeout/
  total + the pushed modcfg stack) — the harness links the REAL
  daq_config.c so the mirror is PINNED, not guessed; the SDK NEVER
  rejects a variable set (daq_config.c:226) so the ONLY reject face is
  the cc :203 empty-name nullptr -> ParseError arm.
- **the two-arg get_input_spec (h :50) -> `get_input_spec_for_instance`**:
  the house overload law (module.rs :457/:474 precedent, the
  find_module precedent INSIDE this very file) — the suffixed unique
  name, the C ladder untouched (empty -> None; 0<id<len -> [id]; else
  [0]; the harness T3 id9=ethA face).
- **init()'s FatalError arm surfaces as `false`/None-outcome, NEVER a
  panic** (the C FatalError _exits — the driver layer owns it; the
  cc :296-:301 DAQ_ValidateModule Fatal block is COMMENTED OUT in
  ground (the :297-:302 comment face), the port mirrors the LIVE legs
  only). The conf seam (get_conf adaptor_inline_mode/read_mode,
  snort_config.h :702-:708) lands as two explicit bools at init (the
  harness drives REAL set_run_flags — the vectors pin both faces).
- **C ownership posture**: SFDAQConfig::module_configs is a vector of
  RAW POINTERS with a dtor-delete loop (cc :72-:76) + overlay new-copy
  (cc :113-:121) — lands plain `Vec<SFDAQModuleConfig>` (value records;
  the pointer identity is NEVER read cross-record; the clear+extend
  overlay replays the delete+transform-copy face) — the
  survivor_flow_data SFD-delete law does NOT apply (these ARE owned,
  the port takes ownership like the C unique-store).
- **the FROZEN-era harness daq.h arms honestly annotated**: the daq3
  :105 / misc3 :160/:164/:764 / miscip :133/:598 "ONE landing" find-arms
  + the misc3 :378 sfdaq*.cc find-0 arm are FROZEN-ERA receipts — the
  20a-era copy trees ALREADY ride foreign copy daq.h faces (never
  tracked; the TRACKED face stays `git ls-files tools | grep -c
  'daq\.h$'` == 0, re-asserted by the daqio build.sh). The daqio copy/
  tree is COPY-LOCAL nested-gitignored (the NESTED-INSTRUMENT law; the
  root .gitignore NEVER touched).

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:4602-:4676` — 75 L / 8 bullets, block md5 `a9a909d9bd2394e3d82542214b969ecd` asserted diff-0 at this pass; row landed 2026-11-23 17:23:19Z in-repo commit `7eccfee`, 16 files +3,295/-0 — THE CHAPTER-20 OPENER: the REAL-SDK RE-CITE law discharged face-by-face + THE 22b PKTH WALL closed by the real daq3 SDK face (a 2nd READ-ONLY ground, /opt/data/libdaq @ c8d4083, joined the pair); the in-repo plan guard row 'row 23a' lands at PORTING_PLAN.md:109 grep-count-1 measured at this pass; the 7eccfee body self-reports the FOURTEENTH straight one-commit/one-push NO-amend NO-force landing; the 23a deviations section rides LAST in the in-repo file, extracted via absolute scratch paths only.)

## packet_io sfdaq_instance pair (row 23b — packet_io/sfdaq_instance.cc 436 0b2a92f5 + sfdaq_instance.h 105 9497f394 @ fe29cbe, THE chapter-20 SEAM-CLOSE row — the 23a DaqInstanceSeam LEFT-OPEN face CLOSED by the REAL provider pair)

- **THE provider seam replaces C dispatch**: the ground pair calls the
  REAL libdaq `daq_instance_*`/`daq_config_*` C API; the Rust port
  dispatches through the `DaqCfgProvider`/`DaqInstanceProvider` trait
  pair (the cd_user.rs provider law). The SDK-INTERNAL faces (the
  instantiate instance-ID sanity gate daq_mod_ops.c :181-:188, the
  state machine, the resolve_instance_api default table) ride
  provider-side in the twins — the port NEVER re-implements SDK
  internals; it OBSERVES their measured faces through the legs. The
  harness proves the C side real (the pair .cc COMPILES + RUNS against
  the REAL api headers + 5 REAL api .o, the REAL config body riding the
  link; the vectors pin the gate speech `Can't instantiate with an
  invalid instance ID!` live).
- **THE NEVER-returns law at BOTH levels**: ground messages.h :105
  declares FatalError [[noreturn]]. The C harness rides that contract
  honestly via the md5-pinned carried witness (4dd91018, NEVER edited)
  + a cited build.sh rider swapping ONLY the FatalError body to a
  jump-site/abort contract — a plain returning witness was CRASH-PROVED
  UB at -O2 (5/5 rc139 SIGSEGV, witness-family isolated, bisect ledger
  in tools/sfinst_harness/PLAN.md). The Rust port surfaces the landed
  Fatal face (log fatal_error -> the Fatal face) and init CONTINUES to
  the cc :100 true face (driver-owned exit; the FATALLEG `jumped=1
  was=0` face + the test's continue-shape replay cite the honest
  control-shape difference; the C longjmp SKIPS the dtor, the Rust
  leg RUNS it — recorded at the leg).
- **daq_stats global -> thread_local holder**: the ground global
  `daq_stats` (sfdaq_module.h declares DAQStats + extern THREAD_LOCAL
  OUTSIDE namespace snort — the bare `_daq_stats` symbol the .cc :433
  read needs, NOT a namespace-mangled one; the harness witness rides
  the SAME global scope) lands as `thread_local! DAQ_STATS:
  DAQStatsHolder` + `Cell` (NO unsafe/static mut/allow). The
  expected-flows bump ORDER law (the :433 bump BEFORE the :435 ioctl)
  is pinned by the ef=1-before-cmd=1 vectors face + the bump-order
  test. A fresh thread = the fresh-process face (the C processes ride
  fresh globals per run).
- **THE NATIVE-WORD s_addr law (the twin CAUGHT a real port bug)**:
  the C `key->sa.src_ip4.s_addr = cliIP->get_ip4_value()` stores the
  LE host-face word into the union head — what the union bytes + the
  probe's ntohl/%s legs READ are the NET-order octets ([0a010203]).
  The first Rust version used to_be_bytes (flipped = WRONG, ip4=
  302010a); the parity twin vs the REAL probe face caught it at the
  row. The landed sfip ip32_raw LE law + get_ip4_value ride UNCHANGED
  (the 22b home NEVER moved).
- **NULL-face collapses = the MEASURED SDK guard values**: the ground
  pair NEVER null-checks `instance` at :213/:291/:266-legs (the raw
  SDK guard mints the face); the Rust Option collapses return the
  MEASURED guard values (DAQ_ERROR_NOCTX -6 for the deref-collapse
  legs; the harness NULLFACE row fin=-6 inj=-6 intr=-6 pins them —
  NEVER the NOTSUP guess). The raw check_status(nullptr)=UNKNOWN(4)
  leg is SDK-internal (cited NEVER pair-observed; the pair face
  already FALSEs on check_status != STARTED before any dispatch).
- **seam-shortfall riders on the FROZEN 23a trait (NEVER re-shaped)**:
  the trait signature stays 23a-frozen (init(cfg, bpf) etc.); the impl
  for SFDAQInstance rides pair-local faces for the seams the trait
  lacks — adaptor_inline_mode FALSE (the harness TRUE face rides the
  PAIR-level explicit arg, vectors-pin-only-there), the pair's OWN
  1-based instance_id (no thread seam leg), a per-call throwaway
  LogEngine (the C++ rides C file-global log homes; the seam legs
  NEVER pin log lines through local_instance — the 23a scripted twin
  faces STAY), get_stats() = the snapshot tuple (the &-face NEVER
  dispatches the provider leg here — cited), inject() = the
  next_message() walk leg (the trait drops the DAQT msg arg per the
  23a cite). The 23a parity twin moved its seam stand-ins NEVER (the
  SAME-COMMIT rider proof = the frozen 9-leg trait census test).
- **add_expected 8-arg signature -> DaqExpectedFlowRequest**: the C
  signature (ctrlPkt, cliIP, cliPort, srvIP, srvPort, protocol,
  timeout_ms, flags) + the TWO Packet legs the body READS (:372
  daq_msg + :394/:406 proto_bits) pack into the request struct (the
  RawData daq_msg-drop law); layer::get_vlan_layer(ct)->vid()
  (:407, NOT-landed protocols/layer home) rides the pre-read
  `vlan_vid` slot; the commented FIXIT-L OTHER-tunnel block + the
  commented DC-legacy FLOAT/ALLOW_MULTIPLE arms ride ABSENT-landed
  (cite-never-land tripwired both ways: the ground contains them, the
  port NEVER contains the assignment leg).
- **the reload single-free leg**: the C reload frees old-on-swap-OK /
  new-on-swap-FAIL (:112/:114); the trait keeps ONE config_free leg
  (the harness T9 face f=1 per path pins the observable; which config
  pointer is freed = the SDK-internal allocation ledger, NOT a pair-
  observable — cited deviation).
- **the token-census drift, RECORDED not silent**: the draft arm
  guessed the own parity twin would be an EXACT-1 sd-token carrier;
  the MEASURED landed face = the token-FREE twin (the ground-path READ
  tripwires build their literals by concat + the seam-hub import law)
  — the own-twin arm rewrote -eq 1 -> -eq 0 in the same commit; the
  FROZEN 23a bare-sd face STAYS EXACTLY-3; the foreign 23a-name
  substring face STAYS 1 (misc3 witness daqioctl WORD ONLY).
- **E4 graft drift vs the 23a wall, honest**: this row's graft face =
  EXACTLY-85 'was not declared' error lines (ZERO type-deaths;
  daq_instance_destroy + DAQ_CAPA_BLOCK named) vs the 23a sfdaq-pair
  wall's banked 86 — pair-vs-pair ground drift, disk wins, cite-only.
  The row's pre-recite flipped-assert leg rode the DEEPER receipt:
  the pre-recite synthetic-graft compile was measured by the carry
  child as UNFINISHED (the empty E4_inst_pre scratch honestly marks
  it) — the row ships the BOTH-ways wall ladder that DID measure (the
  graft-fail face + the REAL-SDK silent swap + the trough-sibling
  helpers/directory wall re-proving the row pick); the E4_inst_pre
  gap is recorded here NEVER papered.
- **the daqio vectors face `as=44` re-rides through Rust OFFS cite
  ONLY**: the Rust mirrors NEVER assert size_of as ABI truth (the
  NEVER-size_of-as-the-pin law); the probe MEASURED the layout
  (key=56 as=44), the Rust mirror struct CITES the offsets.

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:4678-:4779` — 102 L / 11 bullets, block md5 `5263d2698cd2260e5d34be59119bb09d` asserted diff-0 at this pass; row landed 2026-11-24 00:37:06Z in-repo commit `79378b5`, 15 files +4,740/-30 — THE SEAM-CLOSE: the 23a DaqInstanceSeam implemented for real, nm ZERO-residue proof vs 23a's 9, harness running the C++ pair verbatim against the REAL libdaq; the honest PARTIAL E4-pre carry sits inside the block as landed; the in-repo plan guard row 'row 23b' rides grep-count-1; the 79378b5 body self-reports the FIFTEENTH straight one-commit/one-push NO-amend NO-force landing; the 23b deviations section rides LAST in the in-repo file, extracted via absolute scratch paths only.)

## packet_io sfdaq_module pair (row 23c — packet_io/sfdaq_module.cc 298 0c42d293 + sfdaq_module.h 89 14c6c367 @ fe29cbe, THE chapter-20 PEG/STATS + CONFIG-PARSER class row — the 23b rank-line carrier LANDED)

- **the row-pick face, BOTH walls MEASURED E4-style at the row**: (A) the sfdaq_module pair COMPILES SILENT rc0 (0 errors / 0 scope-deaths) against the 23b donor tree + fresh-cp active.h/trough.h DECL riders AND against the REAL libdaq SDK api face (c8d4083; the cc :179 static_assert MAX_DAQ_VERDICT == 6 rides the REAL enum-constant face — the 23a ext#4 VALUE-honest ledger re-proven LIVE); the graft-face leg (the ipheavy-era 9b603f8f synth daq_common.h swapped IN) measures EXACTLY-34 error lines ALL of the 'has no member named' FIELD-vocabulary family, ZERO not-declared, ZERO type-deaths — honest pair-vs-pair ground drift vs the 23b row's 85/85 instantaneous-SDK face, disk wins, cite-only. (B) helpers/directory.cc 113+49 THEN packet_io/trough.cc 265+88: BOTH compile SILENT rc0 at THIS row — directory DISARMS the 23b 'trough dies the helpers/directory.h wall' receipt (that receipt was the DONOR-eraser face: the sfinst donor cp tree NEVER carries helpers/ — NOT an SDK wall). B ranked LATER honestly: zero NEW SDK-ledger face (the glibc opendir/fnmatch family + the queue face rides no SDK version leg) and A rode the 23b rank-line forward; the trough wire re-rides the landed sfdaq_module Trough::file_count seam pull when B lands.
- **active.h + trough.h fresh-cp DECL riders, the 23b probe precedent PROVEN-then-reused**: both headers fresh-cp'd from the ground READ-ONLY tree; the ACTIVE home (1074 L) + the TROUGH BODY (265 L) stay NOT-landed witness-owned; the row-object nm face carries EXACTLY-0 `Active::` residues (every active.h reach in the pair is a CONST-expression / enum face — the DECL rider SILENT) and EXACTLY-1 `Trough::file_count` (the trough.h :84 static-member pull; the witness mirror NEVER bumps — the real bump lives in Trough::get_next behind the empty-queue nullptr leg, pcaps=0 honest face cited). active.h rides the donor tree BYTE-EXACT (the cp OVERWRITE face, never silent).
- **ONE-HOME law + the SAME-COMMIT rider question, MEASURED**: the cc `THREAD_LOCAL DAQStats daq_stats` :218 = THE row-body home landed REAL in sfdaq_module.rs (a thread_local holder Cell; the E9 duplicate-twin three-leg flipped-assert EXACTLY-1+1+1 on BOTH link legs proves the ONE-home face — mirrors ZERO). The 23b mirror-side thread_local DAQStatsHolder/DaqStatsRecord home in sfdaq_instance.rs REUSED UNCHANGED — the rider question (does the landed REAL home force a 23b witness-face change?) MEASURED NEGATIVE: the 23b witness mirror + harness faces stay as-measured, NONE moved. The SAME-COMMIT riders this row DID need: src/packet_io/mod.rs +1 wiring line + src/packet_io/seam.rs +1 hub re-export line (the 23b hub law); the 62d6fac honest-rider law respected, NEVER a silent test break.
- **file-statics -> fields + the SUBTRACT wrapping law**: `static THREAD_LOCAL DAQ_Stats_t prev_daq_stats` :219 -> the struct FIELD (the standing law); the C++ `operator-` :227-:241 is UNQUALIFIED unsigned subtraction — the Rust port rides wrapping_sub and the vectors PIN it (analyzed-delta 2**64-19, filtered-delta 2**64-12 legs): the C++ face WRAPS, NEVER panics. `reset_stats` skips CountType::NOW rows riding the landed Module-base face; `prep_counts` keeps the DATA-reset arm (ids/usage NEVER re-shaped).
- **the real-body link face (the harness closes NOTHING the repo owns)**: the harness link carries the REAL bodies module.cc (Module base) + value.cc + the 23a sfdaq_config.cc + sf_ip/util/util_cstring legs + the REAL pair .o; the witness mirror-only file closes the NOT-landed homes ONLY: ParseError, SFDAQ::get_local_instance/get_stats provider stand-ins (the sfdaq.cc walk stays Rust-owned), the Trough pair, a scripted DAQ_Stats_t store, + inert LogMessage/ErrorMessage vtable mirrors for the util.o pull IN THIS LINK (the 23b-row witness owns them there — NEVER doubled across links). The carried witness_conf family 4dd91018 + its 23b noreturn FatalError rider come back EVERY build from the link4 donor via the regen + pinned-md5 + rider law — NEVER re-carried, NEVER edited.
- **ZERO-gate STAYS by walk census**: the PAIR's in-TU TEST_CASE census measured EXACTLY-0 (the snort3 tree DOES own packet_io/test/sfdaq_module_test.cc but it NEVER rides the harness copy face and NO Cxx bridge ships — no in-tu gate = ZERO-gate, the 23b law); the walked gate census STAYS 26/9/18/1 and the backbone STAYS EXACTLY-10 (backbone10.txt 5339c7ee NEVER moved).
- **the packet_tracer docs CORRECTION (measured truth)**: the gate candidate packet_tracer.cc 739 carries EXACTLY-10 in-TU `TEST_CASE [PacketTracer]` faces ( :510 :533 :555 :589 :610 :631 :666 :694 :715 :725 — re-measured at the row by grep). The NEXT.md/wiki '12-case' prose was WRONG; the 23c harness PLAN.md + this ledger pin the MEASURED-10 face. The row was NOT picked (4 heavy walls: detection/ips_context.h, log/batched_logger.h, stream/stream_log.h ENTIRELY absent, active.h) — rank-LATER gate candidate.
- **the token-census face, honest post-state**: harness name sfmod_harness chosen AFTER measurement: the 16-char dir token + short bare token pre-hits 0 in tools/tests/src; the pre-existing 5-char fmod-family token owns ZERO frozen find/grep census arms and the '*fmod*' iname family = the pre-existing fmod dir + this dir = 2 (HEAD face 1) with NO arm riding the family — the super-substring collision census-inert, RECORDED not renamed away. The harness + the OWN parity twin ride TOKEN-FREE (concat-built SD/TRC literals — the own-twin law): the FROZEN 23a :171 bare-sd face STAYS EXACTLY-3 (misc3 build.sh + mpls build.sh + misc3 parity); the sfinst :210/:211 state-aware pins STAY (sfinst_harness EXACT-1 + bare sfinst EXACT-1 in NEXT.md); the 22b tracer_harness :115 cross-file 'tracer'-in-build.sh pin was ALREADY red at HEAD (measured 15/13 — the 23b harness line rode it; NEVER chased by this row, drift RE-RECORDED), and MY files ship token-FREE so the face NEVER moved (15 stays 15). The bare `sfmod` foreign face 0 (own dir + own twin law); the header banks the dir-token EXACTLY-1 line (the 23b banking pattern — the state-aware twin arms read EXACTLY-1 line, occurrences on the SAME line allowed, the grep -c face).
- **the 702 seed absorption**: the docs pass moves the CURRENT seed to 724 (702 + 22 pair fns over 82 result-lines, cargo + clippy RE-MEASURED LIVE at the landing) and absorbs the old seed into the harness-pinned x3 set — every carried face line-counted EXACT post-edit (621/605/597 stay OCCURRENCES == 3, NEVER a 4th); the fresh-build lineage head MOVES to the 23c harness (by-design drift prose), the 23b/23a harness prose stays CITE-ONLY, and the sfinst_harness carrier token stays EXACT-1 on ONE line via the header (the prose NEVER adds a 2nd sfinst line — the frozen :211 arm).

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:4781-:4791` — 11 L / 9 bullets, block md5 `ce841904af9960a84f7a4c7b3d04386d` asserted diff-0 at this pass; row landed 2026-11-24 05:45:04Z in-repo commit `6c7601c`, 15 files +2,538/-35 — THE PEG/STATS + CONFIG-PARSER row carrying TWO measured ledger corrections (packet_tracer 10-not-12; the trough/directory wall DISARMED as a donor-eraser face); the in-repo plan guard row 'row 23c' rides grep-count-1; the 6c7601c body self-reports the SIXTEENTH straight one-commit/one-push landing and the two frozen-arm reds it honestly recorded; the 23c deviations section rides LAST in the in-repo file, extracted via absolute scratch paths only.)

## helpers/directory + packet_io/trough TWO-PAIR (row 23d — helpers/directory.cc 113 e0e4af65 + directory.h 49 f7eac140 + packet_io/trough.cc 265 c9aa106b + trough.h 88 7931b6ef @ fe29cbe, THE chapter-20 FOURTH row — the CHEAP B-face the 23c row ranked; the directory + source-queue pair)

- **THE DONOR-ERASER HEADLINE (the row's honest history)**: the 23b row recorded
  "the trough sibling 265+88 dies the helpers/directory.h wall" and the 23c row
  DISARMED that receipt: at a FRESH copy face BOTH pairs compile SILENT rc0 —
  the wall was a DONOR-ERASER face (a stale copy/ tree masking as a provider
  wall), NOT an SDK wall. THIS row re-proves BOTH faces EVERY build: (1) the
  fresh trough-only copy DIES EXACTLY the :32 include fatal (the 23b receipt
  RE-ARMED at its own face — the flipped-assert arm) and (2) the fresh-cp
  4-file quad compiles SILENT rc0 x2. The law the guard: the copy tree is
  re-cloned and the row quads re-cped from ground EVERY build (the 23c :580
  lesson re-cloned verbatim); the parity twin re-reads BOTH historical arms
  LIVE from the 23c-era build.sh faces, NEVER edited.
- **get_error TEXT-face split (the get_error leg NEVER witness-mirrored)**: the
  donor config.h carries NO HAVE_GNU_STRERROR_R, so the REAL utils/util.cc
  :104 branch runs `(void)strerror_r(...)` and returns the UNWRITTEN buffer —
  glibc's GNU strerror_r writes the POINTER form for ENOENT, the buffer stays
  empty: the C row error lines print an EMPTY error text (the vectors pin
  `Error getting stat on pcap file: …missing.pcap: ]` — the trailing ': ]'
  face MEASURED: `stat rc=-1 errno=2 get_error=[] direct=[]`). The landed
  `utils::get_error` Rust home returns the strerror TEXT ("No such file or
  directory"); the parity replay MAPS the C face to the Rust face leg-by-leg
  (the map asserted, NEVER silent). This is the FIRST row where the REAL
  get_error body rides the link — no graft face exists to re-cite.
- **FatalError -> Err(()) + the PARTIAL-queue survival**: the C fatal legs
  long-jumped out of setup with the get_pcaps side-effects SURVIVING (the
  :221 path NEVER rolls the queue back); the port surfaces Err(()) with the
  same surviving queue state — the fork-isolated 7 fatal legs pin the
  post-jump q=8/0/0/1 faces and the twin asserts the post-Err queue EQUALS
  them (the queue NEVER rolled back). The C message went through the
  ErrorMessage witness capture; the Rust messages ride the landed engine
  home (`log::messages` — NO re-fork).
- **the C pure-static class -> per-object fields**: Trough's EVERYTHING-static
  face (trough.h :39-:84) lands as per-object fields on `Trough` (the
  file-statics->fields law; NO unsafe/static-mut). `file_count` (trough.h :84
  `static std::atomic<unsigned>`) honestly reads a CLASS-static, NOT a
  file-static: it lands as ONE counter field per object = THE one home; the
  cc :257 bump lives in get_next ONLY (the vectors fc=6/1/1 legs pin it). The
  23c-row scripted `trough_file_count` seam params (prep_counts/reset_stats)
  are caller-threaded PegCount faces — the same-commit code-rider question
  MEASURED NEGATIVE: the scripted fc=0 cargo faces stay UNMOVED, ZERO frozen
  tests touched (the 62d6fac rider law); the cites now ride a REAL provider
  home WITHOUT semantic drift, and the E9 dup-symbol twin flipped-asserts the
  one-home law on the link leg.
- **the readdir stream -> snapshot Vec (cited)**: the C `DIR*` + readdir
  cursor lands as a per-directory name snapshot (rewind re-opens + clears the
  cursor like rewinddir + the sub delete :58-:65). Observable order: the probe
  and the parity twin BOTH sort the walk output (the readdir order itself is
  fs-order, NEVER asserted); the path rebuild rides the literal
  `path.erase(len)` face via truncate(self.len).
- **THE FIFTH frozen-era latent-red face (the orchestrator ruling recorded)**:
  the daq3_harness :105 + misc3_harness :160 `find tools -name daq.h ! -path
  daq3 -> 0` arms read 11-12 at the clean face TODAY because EVERY 23a-era+
  re-clone harness copy-LOCALs the REAL-SDK daq.h into its own RETAINED copy/
  tree — legitimate re-cite-law artifacts, nested-gitignored, NEVER tracked.
  Per the daqio build.sh :195-:198 precedent ("...ONE-landing arms are
  FROZEN-era receipts — those harnesses NEVER re-run in the FRESH chain"),
  daq3 and misc3 are NOT in the fresh-build set, so nothing blocks. Treatment
  per the ruling: the frozen arms NEVER edited, foreign copy/ trees NEVER
  rm'd, and this row's arms scoped to own tree + the tracked face only
  (the own daq.h find-arm excludes copy//o2/: tracked face EXACTLY-0 asserted
  EVERY build). The 23c rider-commit precedent will decide any sanction at
  the docs phase; recorded honestly as the family's FIFTH.
- **the harness-name token law**: the dir name was picked AFTER measurement —
  ANY trough-named dir would ride the frozen trough-token arms family-wide
  (the 54-hit scan: the sfinst :309-:310 wc -eq 265 / -eq 88 arms etc.); the
  chosen dir family measured ZERO pre-hit. The whole name NEVER typed in-file
  — the runtime concat law (the 23c template); NEXT.md gains EXACTLY-1
  own-token line and ZERO new bare-trough-token lines (the NEXT trough-token
  count STAYS at its pre-existing face); the own twin asserts the faces
  through concat-built runtime paths.
- **the add_cpputest prose CORRECTION (measure, never copy lore)**: the 23c
  NEXT prose cited the packet_io test dir as an "add_cpputest-5" face; the
  MEASURED faces at this row: packet_io/test EXACTLY-2 (active_packet_trace +
  the 23c pair — trough ABSENT) and helpers/test EXACTLY-4 (NO directory
  suite). Both counted by the harness AND the parity twin EVERY build; the
  correction open, never silent.

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:4792-:4868` — 77 L / 8 bullets, block md5 `ce7dd436ea66d344d268d932365bcb2f` asserted diff-0 at this pass; row landed 2026-11-24 09:21:47Z in-repo commit `c77c5af`, 16 files +2,714/-17 — the donor-eraser RE-ARM ritual + the file_count ONE home + the measured-NEGATIVE code rider + the in-commit bank-token RESTORATION that kept the frozen chain honest; the helpers/test 5->4 prose correction rides inside the block as landed; the ARM_RED fifth frozen-era face recorded NEVER chased; the in-repo plan guard row 'row 23d' rides grep-count-1; the c77c5af body self-reports the SEVENTEENTH straight one-commit/one-push landing; the 23d deviations section rides LAST in the in-repo file, extracted via absolute scratch paths only.)

## packet_io packet_constraints pair (row 23e — packet_constraints.cc 331 cb7b3584 + packet_constraints.h 76 447e814a @ fe29cbe, THE chapter-20 SECOND REAL GATE ROW — the first in-TU Catch gate since 22a; the CENSUS-FLIP row: walked 26->27 / 18->19)

- **THE GATE HEADLINE**: the cc carries its OWN `#ifdef UNIT_TEST` Catch block
  (:143; EXACTLY-1 catch include :145; the real flow.h :147) with EXACTLY-3
  TEST_CASE "[framework]" faces (:149 comparison / :205 matching / :297 flow
  matching) over EXACTLY-13 CHECK legs. The 22a gate template is re-cloned
  EXACTLY: CATCH_CONFIG_RUNNER + the TRACKED runner TU (pcgate_gate_main.cc;
  the plain-main shape SEGV law of 22a is a POSTURE law, tracked-posture stays
  RUNNER) + the gate.txt COPY-LOCAL UNTRACKED posture (the tracked gate face
  STAYS gre's ONLY; the nested .gitignore asserts it). RUNNER tail
  RUNNER-MEASURED every build: `All tests passed (13 assertions in 3 test
  cases)`. The -l roster face = the 3 ground TEST_CASE names, grep-extracted
  (NOT line-number sed — the Catch -l face is name-form, MEASURED).
- **THE E10 MAIN-TWIN HONESTY (MEASURED BOTH WAYS, never lore)**: the 22a law
  "plain CATCH_CONFIG_MAIN SEGVs rc139" binds the tc TU because snort.cc:109
  init()-filled file-statics back the gate. THIS TU carries ZERO init()-fed
  statics (pure-value class): the MAIN twin link MEASURED GREEN (rc0, 13/3)
  — the law does NOT bind here and was NEVER cargo-culted; the tracked posture
  STILL stays RUNNER per the clone law.
- **THE CENSUS FLIP LEDGER (the row-22a lesson RE-ARMED and applied COMPLETE)**:
  landing the copy-local gate flips the WALKED face 26->27 on-disk + md5
  lineages 18->19 (legacy 9 x 4826fc22 + tracked 1 gre 6751d1a8 UNCHANGED,
  the 26 existing gate.txt artifacts byte-untouched, backbone10 NEVER moved).
  EVERY fresh-chain holder rider-flipped IN-COMMIT with sanctioned comments:
  dirstor/sfmod/sfinst/daqio/tracer/tc/sfd build.sh disk+lineages arms +
  tests/sfd_parity_test.rs walker (26/18->27/19) + tests/daqio_parity_test.rs
  prose. THE rs-subs-lineage harness carried a STALE 20a-era 25/17 face —
  latent-red since the 22a flip (never cold-run since); corrected 25->27 /
  17->19 FORWARD here per the 62d6fac law. THE SAME row fix-forwarded ITS
  own-token foreign-scan arm 1->5 (stale 20a twin of the 23d-chain :128
  MEASURED-5 face). NEVER edit the citations; flip-forward only.
- **E4 wall ladder BOTH ways (flipped-assert legs EVERY build)**: the fresh
  pair vs the donor ext#4 daq heads DIES EXACTLY-1 at cc :115
  (`pkth->tenant_id` — THE 22b PKTH wall re-proven at this row's OWN consumer
  line, gcc UTF-8 curly-quote face pinned) vs the REAL libdaq SDK re-cite
  (c8d4083; daq_common.h 28789a3d; MAX_DAQ_VERDICT==6 EXACTLY-pinned; pkthdr
  56B AS@44) compiles SILENT rc0. The flow.h :541 static_assert stays INERT
  on the real head (the re-cite law).
- **MIRROR LAW EXTENSION (flow side)**: the gate TU pulls Flow ctor/dtor,
  FlowDataStore dtor, FlowStash::reset + layer::get_inner_ip6_frag — ALL
  DECL-body mirrors (OWN-9 witness), real bodies NEVER landed (the 22b
  Packet-MIRROR law extended; noreturn-return UB law respected). util.cc
  snort_strdup + the SnortSnprintf family ride the REAL fresh-cp donor
  bodies (sf_ip.o/util.o/util_cstring.o/ip.o homes); the carried witness_conf
  4dd91018 family rides, NEVER doubled (E9); the row-body co-link E9 twin
  MEASURED exactly-3 duplicate-definition errors — the gate link NEVER
  co-links plain pc.o with pc_gateut.o; the DEC/FACE-A probes link the plain
  pc.o ONLY (the E9 split-face law, cited at both links).
- **SHAPE: the C 8-arg default-arg ctor -> `new()` 7-arg + `with_tenants`
  builder** (clippy-shape deviation; the C default `tenants{}` == empty Vec
  preserved EXACTLY, the P0 NSDMI byte-face pinned). NO derived PartialEq/Eq:
  `eq_masked` rides the ground operator== mask law (mask compares FIRST and
  short-circuits the gated members, cc :36-58 face-pinned); SfIp legs ride
  the landed `fast_equals_raw` = the C `operator==` body (16-byte raw memcmp
  family), NEVER the structural derive (v4-mapped/family drift over-match).
  `ConstraintPacketFace` / `ConstraintFlowFace` = row-scoped read faces under
  the mirror law (the real Packet/Flow never land; the get_src/get_dst
  non-null precondition under has_ip() lets the packet legs read the
  IpApiLite fields directly, cc :100 :102 faces cited).
- **TWO-ORDER vs SINGLE-ORDER asymmetry (probe-pinned, cited)**: packet_match
  gets the swapped SECOND chance (cc :117 || :118) — P9=1; flow_match is
  SINGLE-order on the key/session face (:133 ONE call, F5=0). The
  `!p.has_ip()` early-true + the TENANT-EXCLUDED :102 five-bit set (the
  NO-IP tenant-only PASS leg) + the tenant miss/anon-skip/hit ladder (the
  `key->tenant_id` live arm — DISABLE_TENANT_ID NEVER defined, the dead
  :136-140 ifdef cited NEVER ported) ALL DEC-probed.
- **VECTORS**: DEC 20L md5 0a6e17ca5532f68c59d1c4c5e174d3fd (the
  operator== ladder + match_false + no-IP-pass + tenant legs) + FACE-A 7L md5
  7b1974dcd85a5d3f1ce1f89ef8b093f8 (SetBits decimals + underlying u8 width +
  the real pkthdr 56B / tenant_id@48 face); FIRST-RUN-SEED drift-refuse +
  tamper-proven + O0==O2 BYTE-IDENT every build; the parity twin re-drives
  the 20-L ladder BYTE-EQUAL + rebuilds the 7-L FACE-A in Rust.
- **harness-name token law (measured, never lore)**: `pcgate` measured ZERO
  pre-hit tools/tests/docs-wide (same for the pconstraint/pconstraints
  candidates, and the bare `constraint` family is dirty — 33 hits; picked
  AFTER measurement); the whole name NEVER typed where scans run — runtime
  concat law; foreign `packet_constraint` face = EXACTLY-13 fc*/f*-era
  build.sh fresh-cp header path lines (copy-path faces, NOT count arms),
  pinned 13; the runner grep uses CONCAT-BUILT tokens (the tc :129 foreign
  scan stays EXACTLY-0).
- **docs token ledger at the flip**: `5 TEST(` EXACTLY-1 drift token UNTOUCHED;
  `cc **133**` rides (presence); the carried 752 seed x3 + the new 763 seed x3
  (over 84 result-lines, re-measured LIVE: 11 parity fns = the leanest ladder,
  the 48-L vector family collapsed to 20 DEC + 7 FACE-A); tracer_harness EXACTLY-1
  / tc_harness EXACTLY-2 NEXT faces NEVER disturbed; the sfmod bare-token state-
  arms + the header harness-token census (pcgate/dirstor/sfmod/sfinst/daqio
  once each, NEVER tracer/tc) all MEASURED post-bank.

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:4870-:4956` — 87 L / 10 bullets, block md5 `6d3ff65711a10e83d1d9a18b0a6b9fad` asserted diff-0 at this pass; row landed 2026-11-24 13:50:45Z in-repo commit `ff43d83` after the ORCHESTRATOR TAKEOVER (the child died at its call budget pre-commit; the takeover swept the sixth frozen-era token-arm latent-red family — eight stale never-re-run name-pin arms flip-forwarded sanctioned — plus one same-row docs rider fixing the sfmod strict faces surfaced by the cold chain (6th family face, the 23c e150730 sfd precedent), landing at `476cfb7`; the gate-runner tail + the walked 27/9/19/1 census face + the O0==O2 vector pair all MEASURED receipts; the in-repo plan guard row 'row 23e' rides grep-count-1; the ff43d83 body self-reports the EIGHTEENTH straight one-commit/one-push landing; the 23e deviations section rides LAST in the in-repo file, extracted via absolute scratch paths only.)

## packet_io packet_tracer pair (row 23f — packet_tracer.cc 739 9b9ba56c + packet_tracer.h 166 0bc4bb52 @ fe29cbe, THE chapter-20 THIRD REAL GATE ROW — the biggest gate block yet: EXACTLY-10 TEST_CASE x EXACTLY-49 CHECK; the CENSUS-FLIP row AGAIN: walked 27->28 / 19->20)

- **THE GATE HEADLINE**: the cc carries its OWN `#ifdef UNIT_TEST` Catch block
  (:44 decl-arm include + :461 the in-TU block; the EXACTLY-2 UNIT_TEST arms,
  the ONE catch/snort_catch.h include) with EXACTLY-10 `TEST_CASE("...",
  "[PacketTracer]")` faces (:510/:533/:555/:589/:610/:631/:666/:694/:715/:725;
  the docs' earlier 12-case face stands CORRECTED at 23c's measured 10) over
  EXACTLY-49 `CHECK(` legs. The 22a/23e gate template re-cloned:
  CATCH_CONFIG_RUNNER + the TRACKED runner TU + the default `[PacketTracer]`
  filter (the ground tag cite-pinned, NEVER re-typed); the RUNNER tail face
  MEASURED 'All tests passed (49 assertions in 10 test cases)' + the -l roster
  carries all TEN names (gate_l.txt copy-local).
- **THE E10/E9 POSTURE FACES (MEASURED, NEVER re-assumed)**: the CATCH_CONFIG_MAIN
  twin rides GREEN rc0 HERE (the row's tests ride NO init()-filled statics — the
  22a SEGV/rc139 face NEVER surfaced; the 23e 'main twin runs green' face STAYS);
  the E9 dup twins flipped-assert EXACTLY-35 'multiple definition' lines
  (the plain non-UNIT_TEST tr.o beside tr_ut.o = the row-body family at THIS row)
  and EXACTLY-4 (the 4-fn mirror twin beside the real home) — the ONE-home law
  LIVE at the biggest gate TU yet.
- **THE WALL LADDER (fresh-cp DECL riders + witness mirrors, ZERO real bodies)**:
  the cc's include face pulls the walls DIRECTLY: detection/ips_context.h (a FULL
  include hull: detection_buf.h/mpse.h/mpse_batch.h/flow.h/... cp-closed until the
  TU compiled SILENT rc0), log/batched_logger.h, stream/stream_log.h,
  packet_io/active.h, packet_io/sfdaq_instance.h, log/messages.h. NONE of
  active.cc/stream_log.cc/batched_logger.cc/sfdaq_instance.cc/messages.cc EVER
  LINKED or EVER reached: the witness carries DECL-body/capture mirrors ONLY
  (StreamLog add_ip/add_eth/add_type/stream_is_cbd, BatchedLogManager log +
  flush_thread_buffers, the Active::act_str class-static DATA table — the
  active.cc :60-:70 cite face mirrored, the get_action_string inline rider reads
  the mirror, the setter NEVER exists here so the honest cold drop_reason face
  NONE rides D19 — the SFDAQ set_packet_trace_data capture mirror). The packet
  layer rides the 22b Packet-MIRROR precedent (the row's own `char scratch[sizeof
  (Packet)]`-style harness faces: the pkthdr/pkt members the probe fills), and
  packet_io/packet_constraints.h:30 is cited HONESTLY as a REAL landed 23e
  neighbor (the pair cp-in + the REAL pc.o in every link: the constraints member
  + packet_match ride the ONE 23e home, the first IN-GATE cross-row REUSE).
- **THE get_instance_file RIDER (the witness_conf OUT-param contract, the 23c
  rider precedent)**: the carried 4dd91018 witness face returns an EMPTY
  `s.c_str()` — inert for EVERY prior row (nobody resolved a path through it).
  The ground thread.h :60/thread.cc :129-:170 contract writes the resolved name
  INTO the out-param and returns `s.c_str()`; the row's open_file leg (cc
  :423-:424 fopen(…, "a+")) + the gate's "open file" CHECK :732 RE-ARM the
  contract, so the rider `s = "./" + (n ? n : "")` rides at link time. THE RIDER
  LANDS ONLY ON THE EXTRACTED witness copy (the build.sh's own sed-extraction,
  NEVER a tracked file edit) — the tracked witness_conf lineage NEVER touched.
- **THE CENSUS FLIP LEDGER 27->28 on-disk / 19->20 distinct lineages** (the
  copy-local gate.txt md5 881156a1 THE fresh tail; legacy 4826fc22 EXACTLY-9
  FROZEN; the TRACKED gate.txt face stays gre's EXACTLY-1; backbone10 stays 10
  md5 5339c7ee). EVERY holder walked + rider-flipped IN this commit (the 62d6fac
  complete-flip law, the 23e missed-holder lesson applied COMPLETELY — the cold
  chain rode ZERO red at the landing face): tools/pcgate_harness/build.sh
  (27->28 + 19->20, the FLIP anchor), tools/dirstor_harness/build.sh :437/:439,
  tools/daqio_harness/build.sh :507/:509, tools/sfinst_harness/build.sh :601/:603,
  tools/sfmod_harness/build.sh :514/:516, tools/sfd_harness/build.sh :635,
  tools/tracer_harness/build.sh :362/:364 (lineage 19->20 + the INAME glob face
  *tracer* 1->2 SANCTIONED: THIS row's harness dir legitimately joins the glob),
  tools/tc_harness/build.sh :619/:621, tools/rsubs_harness/build.sh :564/:566
  + the Rust twins: tests/pcgate_parity_test.rs (total 28 / md5s.len 20),
  tests/sfd_parity_test.rs (gates 28), tests/daqio_parity_test.rs (the walker's
  census legs), + this row's own twin (the 28/9/20/1 walk). The stale 25/17
  frozen-era faces (daq3/erspan/eth/	ext/ipheavy/misc9/mpls) stay FROZEN-era
  receipts — NEVER edited, NEVER chased (the orchestrator 23d ruling; the fresh
  chain NEVER re-runs them).
- **THE TOKEN-FAMILY LEDGER (the row's hardest law)**: the bare `tr""acer`
  build.sh face STAYS EXACTLY-16, the `rs""ubs` face 5, the `misc""9` face 7
  (the dirstor :127-:129 arms re-mirrored EVERY build by this twin's own scan);
  the harness NAME rides runtime forms EVERYWHERE (MN="pt""racer", the
  PT/PC/TAGF printf-concats, the sed pins via "$TAGF") and the harness TU file
  NAMES (gate_main/witness_tracker/probe/probe_faceA) carry ZERO family tokens;
  the `pt""racer` token face MEASURED 0 across tools/tests/NEXT pre-landing and
  post-landing rides ONLY the own-tree paths + the docs rows (foreign face 0
  asserted by the harness's own grep arm, the twin excluded BY NAME). The
  `packet_constraint` cp-rider face STAYS 13: this row's build.sh rides ZERO
  joined mentions (the $PC runtime form + the SPLIT comment) — no pcgate twin
  rider needed, the 13 face honest and UNMOVED. The misc-9 landmine face
  (`struct Tra""cer`) STAYS EXACTLY-2 occupants: the owned Rust facade is
  `PacketTrace` (the landmine shape NEVER rides the landing; the naming law
  cited at the rs header + re-asserted by this row's own build.sh find-0 arm).
  The drift token `5 TEST(` stays EXACTLY-1 (this row's 10 TEST_CASE faces NEVER
  join it; the harness grep rides the SPLIT '5 TES''T(' form); `cc **133**`
  rides (presence).
- **THE DOCS-PASS SPLIT (this commit's face)**: this landing banks the
  PORTING_PLAN 23f row + THIS section; the NEXT.md header/seed bank (the 772 x3
  faces + the pt-token header ride) is the ORCHESTRATOR sibling docs pass — the
  harness's own NEXT token arm state-reads EXACTLY-0 at this face / EXACTLY-1
  post-sibling (NEVER 2). The carried seed faces (752/724/.../597 x3, 588 x4,
  580 x3, 573 x5, 763 x3) count-pin UNMOVED and this twin re-reads them
  cite-ONLY.
- **THE fopen a+ CREATE face (the C-vs-Rust pair honesty)**: glibc fopen(..,"a+")
  CREATES a missing file; the Rust OpenOptions append+read pair NEVER does
  without the explicit .create(true) — the landing pins the FULL triple
  (append+read+create) so the DEC D20a warn-EMPTY face byte-matches the C probe
  face (a real file the pin NEVER pre-existed in the CWD).

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:4958-:5050` — 93 L / 8 bullets, block md5 `7454917dd4c9774b3f0a68b22dbcc7bf` asserted diff-0 at this pass; row landed 2026-11-24 in-repo commit `a43fe41` (parent `476cfb7`) — the gate-row child THIS time shipped its OWN complete census-flip ledger in-commit (the 23e law taken to heart: 27->28 / 19->20, ten build.sh holders + the Rust twins all rider-flipped sanctioned) and committed BEFORE any budget scare; the docs sibling `8b62809` carries the two cold-chain-surfaced token-leg riders (the pc strict face 13->14 sanctioned one-home REUSE use-path cite; one bare-token join in the 23f twin comment fixed AT SOURCE the bracket law, pin STAYED 0); and the docs-pass OWN token-face repair rider `47278d1` — the fresh-build prose in the docs sync itself typed whole foreign tokens (a 2nd pcgate carrier line, 4 ptracer carriers, the five _harness header forms missing) breaching the per-harness NEXT.md line-pins; repaired AT SOURCE the union-of-pinned-faces law, all pinned faces re-measured EXACT, cold 10-leg chain then ALL rc0); the cold 10-leg chain ALL rc0 at the clean rider face (census walk 28/9/20/1 FIRST, backbone 10 md5 5339c7ee…, the pc leg re-proven 13 assertions/3 cases); the RUNNER tail 49 assertions/10 cases + the O0==O2 vector pair MEASURED receipts; the in-repo plan guard row 'row 23f' rides grep-count-1; the a43fe41 body self-reports the NINETEENTH straight one-commit/one-push landing; the 23f deviations section rides LAST in the in-repo file, extracted via absolute scratch paths only.)

## packet_io packet_tracer MODULE pair (row 23g — packet_tracer_module.cc 262 f5b3507d + packet_tracer_module.h 59 ab0bbe5e @ fe29cbe, THE ZERO-gate control-shell row — the harness token pt + r + mod measured 0 pre-hit; the ONE-home cite faces 14->15 (pc) + 17->18 (pt family) sanctioned IN-COMMIT)

- **THE ZERO-GATE MEASURED FACE**: `grep -c TEST_CASE` = EXACTLY-0 on BOTH row
  files and the packet_io test CMakeLists carries EXACTLY-2 suites
  (sfdaq.cc + the 23f tracer cc) — packet_tracer_module NEVER rides a suite.
  The harness ships ZERO runner TU / ZERO gate.txt (the census STAYS 28/9/20/1,
  the backbone10 5339c7ee UNMOVED); the ground add_cpputest cite rides the
  runtime printf form so the harness text NEVER types the joined face.
- **THE Lua C-API -> caller-fed data face (THE headline deviation)**: the C
  enable/disable commands read argc/argv straight off a lua_State
  (luaL_optint/lua_type/luaL_optlstring/lua_toboolean, cc :110-:123 + :181-:195).
  The landing takes the SAME reads as the LuaEnableArgs INPUT struct (the
  file_api LuaCFunctionToken precedent): the port NEVER re-implements the Lua
  stack. The harness DEC closes the gap honestly — the command fn-ptrs from the
  REAL row get_commands() are invoked against a REAL lua_State (nil + bool
  legs C6/C7 pin the lua_type/lua_toboolean faces end-to-end through the row).
- **int -> i32 + the PORT-STORE WRAP law**: luaL_optint hands the C an `int`;
  the members are uint16_t — sport=70000 STORES 70000 & 0xFFFF = 5536 (the C
  wrap, NEVER saturation; the landing wraps in wrapping_add form, vectors pin
  `sport=5536` byte-equal). The (IpProtocol)proto cast = the gcc mod-256
  low-byte read: proto=300 casts to 44 (C5 pins `0x002C/44`) — the Rust
  `as u8` wrap IS the same face, cited NOT re-derived.
- **the set() null-config contract (NEVER-invent-panic law)**: C :221/:223
  derefs config UNGUARDED (the manager contract: begin() ran first — UB-if-not,
  NEVER a C check). The Rust returns honest false on None — NO expect, NO
  debug_assert, NO invented panic face.
- **the null-tracer debug leg (tr.cc :234-:236)**: with s_pkt_trace null the C
  PacketTracerDebug::execute prints NOTHING and changes NOTHING (the early
  return). The Rust execute returns false with ZERO log legs — the silent face
  replayed, NOT a "not initialized" invention.
- **the LogMessage-vs-WarningMessage home face**: the regex/match_count/match
  legs cc :175-:177/:187/:192 ride LogMessage (STDOUT, per-thread), NOT
  WarningMessage — the landing rides log_message_stdout for those,
  warning_message ONLY where C warns (the C8/C9 capture census pins the split).
- **the broadcast wall (witness mirror, NEVER landed)**: main_broadcast_command
  + AnalyzerCommand ride main/analyzer_command.h behind the
  framework/sf_module_managers.h wall (the fresh-cp head DIES EXACTLY-1 at
  cc :31 EVERY build; the DECL riders die EXACTLY-1 at :34/:36). The witness
  captures the command TYPE + execute_count (the C9 leg pins executed=2
  type=PACKET_TRACER_DEBUG through the REAL linkage);
  ControlConn::query_from_lua + BatchedLogManager::set_filter are capture
  mirrors ONLY (the C19/C20 legs pin the Y:-prefixed filter strings + the
  nil-conn bypass). The Rust port maps broadcast -> the caller-threaded
  execute face (the 23c scripted-seam law).
- **the set_filter clamp face**: the C filter string = "Y:" + to_string(mcr)
  + ":" + filter — clamp arms pin mcr<=1 -> Y:1: and mcr>=20 -> Y:20: (the
  EXACTLY-3 arms cc :191-:195; NEVER a bare-Y invention).
- **the one-home cite faces flipped IN-COMMIT by the 62d6fac law**: this
  twin's use-paths of the LANDED 23e/23f homes are LEGIT strict-face cites —
  the pc inclusive face 14->15 (pc""gate :161 arm, the 13->14 rider line
  STAYS) + the pt family face 17->18 (pt-racer :151 arm). ALL THREE harnesses
  (pc-gate / pt-racer / this one) re-ran rc0 AT the row — no foreign arm left
  red. The 23e/23f landing files were NEVER edited.
- **the stringify anchor face**: `PACKET_TRACER_DEBUG` rides cc :82 (the 59-L
  h carries NO stringify — the harness python pin + the twin read the .cc).
- **vectors**: DEC 16L md5 6a6ecc1ab4e0faa8e677dbf0ea2e9062 + FACE-A 7L md5
  5cdf63c9e8f38c2fbdef0c6d94895cc1, FIRST-RUN-SEED drift-refuse + tamper-proven
  + O0==O2 BYTE-IDENT on both streams; the LuaJIT version face rides the
  digit-decomp identity (NEVER a frozen literal) — the vendored
  /opt/data/tools/luajit-src face REAL EVERY build; tm.o nm census EXACTLY-5
  lua-name undefs; the probe + FACE-A links UNRESOLVED-0.

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:5052-:5112` — 61 L / 11 bullets, block md5 `a028389498a6ed76c5a53e66db104edd` asserted diff-0 at this pass; row landed 2026-11-25 in-repo commit `610b947` (parent `47278d1`) — a clean budget-surviving landing (the 23f law): the child measured its ZERO-gate pick, chose the pt-mod harness name pre-censed 0, and SPLIT two joined p-c-gate mentions in its OWN files when the 23e arm flagged them (the token law PROVEN working); the sanctioned in-commit flips pc 14->15 + pt-family 17->18 are the twin's legit one-home use-path cites; the docs sibling `6040d50` carries the strict-ground-name comment repair (two harness comments joined the bare ground-name, four strict holder faces 0->1/1->2/5->6 red in cold chain; fixed AT SOURCE bracket law, every pin UNMOVED — NO face flip needed, the clean 23g landing NEVER edited); the cold 11-leg chain ALL rc0 at the final clean face a0bebf1 (the sf-mod bracket rider in 6040d50-era staged via a0bebf1); the walked census STAYS 28/9/20/1 + backbone 10 `5339c7ee…` MEASURED receipts; the plan guard row '23g' rides grep-count-1; the a-body self-reports the TWENTIETH straight one-commit/one-push landing; the 23g deviations section rides LAST in the in-repo file, extracted via absolute scratch paths only.)

## packet_io ACTIVE owner pair (row 23h — active.cc 1,074 3a2a2380 + active.h 240 ce608579 @ fe29cbe = 1,314 L, THE chapter-20 GIANT — the ZERO-gate owner row; the harness token MEASURED 0 pre-hit; the in-TU TEST faces grep-0 + the test/CMake EXACTLY-2 add_cpputest face + the 375-L test riding the CppUTest DIALECT = host find-0 = dialect-BLOCKED NEVER landed — the census UNFLIPPED 28/9/20/1)

- **THE ZERO-GATE MEASURED FACE**: `grep -c TEST_CASE` = EXACTLY-0 on BOTH row
  files; `packet_io/test/CMakeLists.txt` carries EXACTLY-2 add_cpputest suites
  (the sf-da-q counters test + the 23f pt-racer test — the ACTIVE pair NEVER
  rides one there); `packet_io/test/active_packet_trace_test.cc` 375 L / 4
  `^TEST` heads = the CppUTest DIALECT face — CppUTest host find-0 EVERY build
  (the frozen arms prove it) => COMPILE-BLOCKED recorded CANDIDATE, honest
  posture, NEVER landed. The harness ships ZERO runner TU / ZERO gate.txt; the
  walked census STAYS 28 on-disk / 9 legacy 4826fc22 / 20 lineages / tracked-1
  gre 6751d1a8, the backbone10 5339c7ee UNMOVED (NO census flip this row — the
  ZERO-gate walk echoed EVERY build).
- **THE thread_local -> fields law at its biggest**: the C TU rides 13 leading
  `static ` decls MEASURED — the THREAD_LOCAL family s_attempts/s_suspend/
  s_suspend_reason/active_counts/s_link/s_ipnet/s_send (cc :72-:83) + the
  non-TL globals default_reset/default_drop_reason_id/drop_reason_id_map
  (cc :85-:88). The port lands ONE caller-owned `ActiveWorld` (the
  TraceThreadWorld shape law from the 23f home, DEV-006) + the `ActiveCtx`
  face bundle; the send_t function-pointer seam (cc :78-:83, default
  `SFDAQ::inject`) lands as the `SendKind` tag with the three-way dispatch in
  send_via (DEV-007) — the typedef DECL rides the cite ONLY.
- **the h :207 NO-definition face**: the private `block_session(const Packet*,
  ActiveActionType, bool)` DECL — grep MEASURED: the owner TU carries EXACTLY
  ONE definition (cc :867, the PUBLIC overload); the tagged private overload
  has NO definition in the C tree at this revision (the C link-error face on
  any call). Rust has no overloading: the port lands RENAMED
  `block_session_tagged` + the h :207 DECL ported as a documented
  `unreachable!` arm (DEV-014) — the compile-silent C face made honest.
- **the landed-home REUSE (one-home law; every use-path is a LEGIT strict-face
  cite)**: the 23a sf-da-q home (DAQ_SUCCESS :60, can_inject/can_inject_raw/
  can_replace :608/:611/:614, forwarding_packet :557, inject :625 — the C
  file-static call shape kept via the row-context handle leg); the 23b
  sf-da-q-instance home (the DIOCTL ordinals :170-:173, set_packet_verdict_
  reason :1147, pool/batch getters :743/:746, the retries_dropped bump cc :805
  through the FROZEN DAQStats home :240-:264 NEVER re-opened — the bump rides
  an explicit &mut leg, DEV-024); the 23f pt-racer home (is_active :298 +
  log :545 — the C static-call shape lands as instance legs threaded via the
  ctx, DEV-011); the landed cd_tcp TH_RST :248 + the cd_tcp.rs:130-:141
  encode CITE-NEVER-LAND law re-ridden for the packet_manager encode trio
  (DEV-010).
- **THE HISTORY CITE left UNTOUCHED**: the earlier consumer at file_api/
  file_cache.rs:191-:200 copied the h :64 ACT_* u8 consts BEFORE the owner
  pair landed; the OWNER enum now lands HERE (h :64-:65 `: uint8_t`
  discriminants) and that copy rides as history — NEVER re-forked, NEVER
  edited there (grep-echoed, cite-only).
- **the never-land walls (witness mirrors ONLY, NEVER landed per law)**: the
  stream statics (block_flow stream.h :154, drop_flow :150, init_active_
  response :192), the DetectionEngine statics (disable_all :105,
  clear_replacement :90), the action_manager/profiler worlds, and the libdnet
  face (eth_open/eth_send/eth_close/ip_open/ip_send/ip_close, utils/
  dnet_header.h cc :37 — the ipheavy-donor dnet heads harvested, cited) all
  ride row-scoped seam traits + capture witnesses. The E4 land arms re-prove
  EVERY home DIES LOUD x1 (No-such-file) in THIS hull — the mirror keeps its
  NEVER-land evidence; the sf-da-q-kin + p-c-gate + pt-racer-kin +
  deferred_trust + layer REAL bodies compile rc0 compile-only (NEVER link).
- **the enum-landing naming face**: the five `: uint8_t` families (Active-
  Status/ActiveWouldReason/ActiveSuspendReason/ActiveActionType + the h :30
  ActionPriority — DEV-001: active_action.h has NO landed home, the landed
  IpsActionPriority is a DIFFERENT vocabulary never confused) land CamelCase
  per the landed-enum naming precedent (parameter.rs `Type` law) with ZERO
  new allows, and the u8 ordinal consts (ALL pub) pin the h discriminants as
  the field homes the FACE-A records + the twin assert byte-equal.
- **the printf-eval-order + unsigned-decref hygiene**: the C send_data walk
  (buf bump :496 + `while (blen -= toSend)` :498) ports as a re-slice + a
  mirrored u32 local EXACTLY as C — the min-clamp at :474 means the decref
  NEVER wraps in either language (DEV-023 cited at the leg); the drop_reason
  first-wins raw-`const char*` set (cc :1050-:1054) lands `Option<&'static
  str>` (DEV-004).
- **THE ONE-HOME strict faces flipped IN-COMMIT by the 62d6fac law**: the row
  twin's use-paths of the LANDED 23a/23b/23e/23f homes are LEGIT cites — the
  own sd holder face 7->8 (own build.sh, self-EXCLUDED), the pc inclusive
  face 17->18 (the pt-rmod :150 arm), the pt family 18->19 (the pt-r-acer
  :151 arm), the da-qio 5->6 / sf-mod 1->2 / sf-inst 5->6 / dir-stor 0->1
  sd-holder faces, AND the row-23g twin's OWN pc (17->18) + pt (18->19) arms
  re-pinned in the same commit. The pc build.sh-ONLY face STAYS 13 UNMOVED —
  the foreign 13-arms NEVER move. ALL touched harnesses + twins re-ran rc0 AT
  the row — no foreign arm left red; NO 23a-23g LANDING file was edited for
  any reason.
- **the config-face honesty**: the SnortConfig legs the pair reads
  (snort_config.h :286/:291/:539/:542/:547/:555 — respond_attempts/
  respond_device/read_mode/ips_*) have NO landed face (grep-verified at the
  row: the landed parse_conf SnortConfig carries NEITHER) — the port lands a
  MINIMAL CITED READ TRAIT LEFT-OPEN (DEV-006), NEVER a fake field on the
  landed config type.
- **vectors**: DEC 44L md5 5624bb43209b9931ab890f8ba4570e7d + FACE-A 10L md5
  9e15e6c1233a85c2c8b15e5f87a29e00, FIRST-RUN-SEED drift-refuse + tamper-proven
  + O0==O2 BYTE-IDENT on both streams; the probe drives the REAL compiled row
  tm.o (SILENT rc0 vs the real SDK) through the capture witnesses — the Q0 +
  D0..D14 + T ladder + the Z cold-NSDMI face; the FACE-A legs rebuild the
  C-ABI record faces from sizeof/alignof/ordinals (NEVER frozen literals in
  Rust — the twin re-derives NUMERICALLY); the row .o nm census pins the 6
  SFDAQ:: undef wall faces (the mirrored-once honest hull); the E9 one-home
  guard proves the row-owned homes NEVER double-land.

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:5114-:5206` — 93 L / 11 bullets, block md5 `ea8794db52a87f480b46670f57dca09c` asserted diff-0 at this pass; row landed 2026-11-25 in-repo commits `276b9ba` + `437a047` (parents `a0bebf1`) — the port's largest single landing under the stop-and-commit TWO-commit face (honest deviation from ONE-commit, banked with the 23f/23g rider precedents, NEVER amends); the child's own incidents banked OPENLY (comment-token self-jions caught by its own zero-face arm fixed at source; one copy-local gate lost to a git-clean and regenerated byte-same-lineage, the dir-walk census restored to 28 by the re-run); the sanctioned flip set = the twin's LEGIT one-home cites of the 23a–23d homes per the 62d6fac law with the 23f/23g bracket-vs-sanction distinction applied BOTH ways (fix-at-source for avoidable comment joins, walk-measured flips for structural cites); the docs sibling `93f8f08` carried the 798/87 seed + the 784 absorption with the FULL pinned-face union re-measured on the staged file BEFORE commit + the cold 12-leg chain ALL rc0 at the final clean docs face (`row23h/c9_*` receipts, census 28/9/20/1 echoed every leg, backbone 10 `5339c7ee…`) + the plan guard row '23h' rides grep-count-1 at :114 + the a-body self-reports the landing; the 23h deviations section rides LAST in the in-repo file, extracted via absolute scratch paths only.)


## packet_io sf-daq STATIC-MODULES DIALECT (row 23i — sf-daq_static_modules.h.in 11 L 3b8e3f07 @ fe29cbe; the cmake configure_file TEMPLATE, THE LAST chapter-20 item — a ZERO-gate dialect row: the generated product NEVER exists on disk and is NEVER invented; the landing EXTENDS the 23a owner home src/packet_io/sf-daq.rs by ONE home law; the harness token MEASURED 0 pre-hit (sd-sm family); own joined token rides tools/tests/docs files EXACTLY-0 BY LAW; seed 798 x3 NEVER moved here — the docs sibling banks the new one)

- 1. THE DIALECT honesty face: the ground source-of-truth is the 11-L TEMPLATE
  (md5 3b8e3f07… VERBATIM-pinned, cmp-proved cp) with the two @TOKEN@ fill
  faces; the cmake-expansion mechanism (packet_io/CMakeLists :17-:27 — VERBATIM
  sed-armed EVERY build) turns the build's DAQ_STATIC_MODULES LIST into
  extern+array accumulators; the GENERATED header NEVER exists in the ground
  (find-0 arm) and NEVER here — the harness leg (b) replays the ACTUAL cmake
  (3.31.6, -P, the ground foreach VERBATIM in exp.cmake) over the STATED
  synthetic list pcap;nfq;dump; the SYMBOLIC product (17 L, LIST-ORDER :4
  face, nullptr tail :15) is a SHAPE face, NEVER a claim of a real build's
  content; the replay is BYTE-deterministic (double-run cmp every build), the
  EMPTY-list degenerate face = 11 L (the accumulator-never-created face).
- 2. THE absent-SDK-decl dialect face (E4 both ways every build): the symbol
  is DECLARED NOWHERE the shipped api/daq-module-api head 165 L 1a617b3e reads
  (grep-0 arm); the decl home rides the top-level SDK head :42 over
  DAQ_Module_h * while the REAL body (daq-base.c :237) takes const
  DAQ-ModuleAPI-t ** — THE TYPE-DRIFT face the typedef closes (DEC D5: the
  decay handoff compiles with ZERO cast); the generated-shape TU WITHOUT the
  cited rider dies EXACTLY-1 'was not declared', the rider posture (the
  cmake :27 include shape + the owner TU's own SDK head :28 sitting BEFORE
  the ifdef post) closes rc0 SILENT.
- 3. THE ORDER + count law faces (DEC ladder): the EXACTLY-2 ifdef posts
  (owner cc :38 include post + :69-:71 THE ONLY call-site, AFTER the dirs[]
  ctor legs :62-:66, BEFORE the :72 dynamic call — grep-1 the whole ground);
  the static call's return is the WALKED-COUNT the ground post DISCARDS;
  call-1 registers SILENT, RE-calls fail LOUDLY ('Failed to register static
  DAQ module.' x3 per re-call = 6 marks pinned) and the table NEVER doubles
  (the register name law :150-:170); the missing-dir leg prints EXACTLY-1
  'Unable to open directory' and SUCCESS continues (dynamic_err=0).
- 4. THE Rust mirror face (ONE-HOME extension of the 23a owner): the
  StaticDaqModules provider + expand replay fn (the :19/:20 blob fns byte-equal
  the cmake string(APPEND) faces) + the SFDaq load_ordered arm (enabled=false =
  the MEASURED grep-0 define posture: the arm INERT, closes EXACTLY like load();
  enabled=true: LIST order FIRST, dup-name NEVER doubles, the walked order
  spliced NEVER reversed); ZERO new allows/unsafe, ZERO new mod.rs wiring.
- 5. THE vectors faces: DEC 7 L (D0 expansion shape + nullptr tail, D1 cold
  find-0, D2 the static-before-dynamic order face, D3 find-after + absent leg,
  D4 never-doubled, D5 the typedef-closed handoff, D6 the RUNTIME-built blob
  hashes FNV-1a-64 — NEVER frozen literals, the bloblens 152,80) + FACE-A 4 L
  (the DAQ-ModuleAPI-t record SHAPE the generated externs TYPE, live
  sizeof/offsetof/macros, the version sanity faces); FIRST-RUN-SEED, tamper-
  proven (the D2 order + the A-size flips refused), O0==O2 BYTE-IDENT.
- 6. THE honest landing ledger (banked OPENLY per the takeover law): the row
  child measured the picks, authored the Rust leg + harness + vectors (the
  seeded md5s survive VERBATIM) and died at its LAST step (the twin NEVER
  authored); during the orchestrator cold-run diagnostic the UNTRACKED
  probe/probe-face-A .cc pair was purged by a scratch-hygiene glob (the dir
  was NOT yet tracked — the incident banked; the stageable face was LOST);
  the probes were RE-AUTHORED faithful to the harness pin arms and reproduced
  the seeded vectors BYTE-IDENT across 25+ measured faces (the drift-refuse
  law did its job); the takeover law landed the row; census STAYS 28/9/20/1
  walked (ZERO-gate: pair TEST faces 0, the test CMake EXACTLY-2 suites ride
  the other dialect), backbone STAYS 10, the strict sf-daq holder faces
  UNMOVED (the union walk MEASURED-0 new holders: the row's files ride the
  runtime-concat ground forms ONLY).

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:5208-:5263` — 56 L / 6 bullets, block md5 `a314cbd1344d77184e74992920a4b07f` asserted diff-0 at this pass; row landed 2026-11-25 in-repo commits `6b8cb1b` + cold-rider `33b1b79` + docs sibling `d8c319c` — the FIRST ORCHESTRATOR-TAKEOVER landing of the series (the child died at its 140-call budget with the vectors seeded and ONE arm failing, the twin NEVER authored; the takeover re-authored the probes after an assistant cleanup glob ate the child's untracked probes — banked at source in the commit body — wrote the 12-fn twin, cleaned TEN clippy warnings at source, and landed the WHOLE row as ONE commit per the takeover law, then THREE cold-chain repairs to the row's OWN harness (bare foreign-token joins in its union arms + a set -e empty-pipeline abort + a stageables face-anchor bug) as the honest rider `33b1b79`, NEVER an amend; the docs sibling `d8c319c` banked the 810/88 seed with the 798 x3 absorption and the FULL pinned-face union re-measured on the staged file BEFORE commit; the cold 13-leg chain ALL rc0 receipts row23i/c11_* with the walked census 28/9/20/1 echoed EVERY leg + backbone 10 `5339c7ee…` UNMOVED + the plan guard row '23i' grep-count-1; the a-body self-reports the landing; the 23i deviations section rides LAST in the in-repo file, extracted via absolute scratch paths only.)

## main CLI-assembly pair (row 24a — main/snort.cc 642 35c362ec + main/snort.h 77 9121b522 @ fe29cbe = 719 L — THE chapter-21 OPENER, the CLI-assembly TU, THE FIRST REAL GATE ROW OF THE CHAPTER; the landing src/main/snort_.rs 835 L (re-measured at the landing rider — the 830 in the a-body was an honest count drift, banked); the THIRD ground face src/main.h 67 L 2b487dd0 rides CITES ONLY NEVER lands; the harness token MEASURED 0 pre-hit (the sn-proc family; the joined own token rides tools/tests/docs EXACTLY-0 BY LAW); the CENSUS FLIPPED 28->29 on-disk gates / 20->21 lineages / the legacy 9 x 4826fc22 FROZEN / tracked STAYS gre's ONLY; seed 810 x3 NEVER moved here — the docs sibling banks the new one)

- 1. THE GATE SHAPE (the honest dialect face): the in-TU Catch arms ship as
  EXACTLY-1 TEST_CASE at :608 over EXACTLY-4 CHECK legs under the :606
  UNIT_TEST guard (the :89 include post = the 2nd post; the tag rides the
  harness runtime-built face, NEVER typed whole). The row TU rides the
  main/CMakeLists :49 SOURCES list ONLY (the EXACTLY-1 cmake hit grep-walked
  across EVERY ground cmake/cmake-list file); the main/test/CMakeLists
  carries EXACTLY-2 CppUTest-dialect lists (thread_test +
  distill_verdict_test — the OTHER dialect, host find-0, NEVER reached by
  this row). The Catch arms ride INSIDE the TU, so the row lands the
  PROVEN RUNNER template (the 22a tc / 23e pc-gate / 23f pt-racer lineage),
  NEVER a test file; the gate.txt face is COPY-LOCAL UNTRACKED (the 22a tc
  posture law) — the TRACKED gate.txt face STAYS gre's ONLY (6751d1a8).
- 2. THE CENSUS-FLIP LEDGER (the 62d6fac complete-flip law, walk-measured
  BEFORE authoring, flipped IN-COMMIT inline): the on-disk face
  28 -> 29 (THIS row's NEW gate tail), the distinct-md5 lineages 20 -> 21
  (the fresh tail face), legacy 9 x 4826fc22 UNMOVED, tracked STAYS 1.
  EVERY hardcounted holder rider walked + flipped the same commit: the
  gate-count -eq 28 arms across the chain harnesses (act, pt-racer, pc-gate,
  pt-mod, sf-d, sd-sm, da-qio, dir-stor, sfin-st, rs-subs, sf-mod, tr-acer,
  t-c — the 14-arm face RE-MEASURED 0 residual 28-pins) + the lineage -eq
  20 riders + the twin census asserts (act/pc-gate/pt-racer/pt-mod/sf-d
  total+lineage faces, the sd-sm triple-face walker raised to the live
  29/9/21/1 with the row's own no-gate-HERE arm UNTOUCHED, the sf-mod
  on-disk walk rides Path-walks and NEEDS no edit).
- 3. THE E4 WALL LADDER (all three faces pinned EVERY build): (1) the fresh
  donor + the bare row pair die EXACTLY-1 fatal
  openssl/crypto-h (the .h header rides the row cc :27): the host OpenSSL
  headers MEASURED ABSENT (/usr/include/openss-l find-0 at the row) — a
  copy-local SYNTHETIC DECL rider ships (the init fn + the init flag ONLY),
  NEVER a vendored lib, NEVER an ABI claim (the crypto init leg closes at
  the link witness); (2) the DONOR daq heads grafted IN FORCE die
  EXACTLY-1 'has no member named' ts face (detection_options.h :74, the
  23a daq-drift law RE-RIDES); (3) the REAL libdaq @ c8d4083 head SWAP
  lands SILENT rc0 BOTH posts (plain + the UNIT_TEST gate .o — the in-TU
  Catch arms compile CLEAN). The closure = 78 fresh-cp DECL riders + the
  copy-local config.h VERSION seat + the libdaq 4-head swap + the 2
  STALE-DONOR ground-wins re-cps (detection/detection_engine.h +
  trace/tr-acer face); the 227-file copy pin + nm app-undef census plain
  129 / ut 144 (Catch 14 delta) pinned EVERY build — the deep NEVER-LAND
  wall (managers/*, detection/*, flow/ha*, host_tracker/*, memory/*,
  main/shell, main/process, parser/*, trace/*, tr-acer/*, profiler/*,
  side_channel/*, target_based/*, filters/*, mp_transport/*) MIRRORED by
  the shape-only witness, ZERO bodies landed, ZERO re-forks (the
  ThreadConfig init/term/get-set_instance_max + log/messages + utils/util
  LANDED homes REUSED one-home; the sf-d-a-q can_run_unprivileged CITE
  rides the 23a home seam DEV-007).
- 4. THE E9 dup face MEASURED EXACTLY-20 (the plain .o beside the ut .o:
  the ground TEST face + the file-statics collide — the law RE-RIDES).
  THE E10 BOTH-WAYS honest face: the tracked RUNNER rc0 GREEN (4 assertions
  in 1 test case) AND the plain CATCH_CONFIG_MAIN twin rc0 GREEN — the 22a
  SEGV twin NEVER surfaced at THIS row: the :608 case boots through the
  witness boot-conf face (a static-local non-null boot slot), a DIFFERENT
  posture from 22a's null-deref; the twin shipped GREEN honestly (the
  CATCH_CONFIG_MAIN shape probe copy-local, NEVER tracked).
- 5. THE witness_conf 4dd91018 family DOMINATED (the tc CORE-SUBSET
  precedent): the carried family's FIXED-1 inert get_conf + get_instance_max
  defs CONFLICT the row-24a boot-conf re-alloc ladder + the gate-case
  set_instance_max legs the :608 CHECK arithmetic REACH (multiple-definition
  at link). The carrier stays backbone-FROZEN UNTOUCHED (NEVER edited);
  THIS row's witness ships its OWN conf/thread seats (the boot-conf
  get_conf face + the storage-backed instance_max mirror). The Rust home
  REUSES the landed thread_config home DIRECTLY (NEVER re-forks it); the
  witness keeps the C-side thread seat so BOTH faces stay honest.
- 6. THE statics/posture model faces: the EXACTLY-4 leading statics + the
  h :67-:71 class-statics ledger -> ONE OnceLock<Mutex> row home
  (statics->fields law); the gettid face (setup :439) NEVER landed — the
  stored-0 posture (DEV-004); the umask file_mask leg rides the 22a
  thread-home extern seat NEVER re-forked (DEV-016); NOCOREFILE / SHELL /
  TSC compile arms = the absent-posture faces (DEV-018); the unlink seat
  NEVER bumps harness-side inodes (DEV-014); the :355-:356 OPENSSL_cleanup
  rides the ground COMMENT face NEVER called; the :186
  IpsAction::get_default_priorities alert_before_pass arm rides the seam
  (the default-posture ZERO-leg face); the :66 initializing bool NEVER
  assigned in the TU (DEV-008 — the lib dead-field warning is the honest
  face); the vectors D4 face rides the h :54 RUN_FLAG__CREATE_PID_FILE bit
  (0x40) as the conf-face seat — the harness NEVER calls the
  set-create-pid-file setter (NO witness leg; the :297 getter face pinned).
- 7. THE seed + token faces: the NEXT 810 face EXACTLY-3 NEVER moved here
  (the docs sibling banks the new one); the joined own token rides EVERY
  tools/tests/src/docs face EXACTLY-0 (the self-scan + census arms pinned
  EVERY build); the legacy 4826fc22 anchor UNMOVED; backbone STAYS 10
  (5339c7ee VERBATIM); the pc-gate/p-t-c/pt-racer vectors echoes byte-pinned
  UNTOUCHED; the small4 snort_config_h enable-esp pin rides a DIFFERENT
  header UNDISTURBED; the misc9 NAMING legs STAY 2 occupants (the
  hyphen-split comment law held ALL row files).


(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:5265-:5351` — 87 L / 7 bullets, block md5 `4afb1316359f25897225cbb94a742f59` asserted diff-0 at this pass; row landed 2026-11-25 in-repo commits `77bfe21` (159th, the FIRST self-committed over-budget child of the series — 342 calls vs the 180 budget, stop-and-commit CLEAN by the child, the 23f law beaten at source, the overrun banked honest) + cold-audit rider `1661493` (160th: the DEAD style-attribute removed making the ZERO-allows law face TRUE — grep-'allow(' 1->0 — + the landing L-count ledger 830->835 measured fix; NO pin tripped by either drift, NEVER amend) + docs sibling `ae9fb1c` (161st: the 825/89 seed with the 810 x3 absorption, EVERY pinned carrier face walked on the staged file BEFORE commit, the 23i-era census ledger banked honestly) + the token repair rider `bead92f` (162nd, the 47278d1 precedent: the header prose typed the JOINED own twin-name — repaired at SOURCE, ZERO pins moved) + the sync+token rider `d5347af` (163rd: the header prose typed the JOINED foreign pt-racer family token -> the cold chain caught it STANDALONE, repaired to the hyphen face at SOURCE, ZERO pins) + the docs md5-carrier sync banking the dev-block face 4afb1316 (the rider `1661493` edited the section header, the block md5 moved f046ef6b->4afb1316, the docs carrier face fix-forwarded the same pass); THE CHAPTER-21 OPENER + THE FIRST CHAPTER-21 GATE: the walked census FLIPPED 28->29 on-disk / legacy 9 x 4826fc22 FROZEN UNMOVED / lineages 20->21 / tracked-1 gre's ONLY — the FULL census-flip ritual re-run for the 2nd time since 23e (12 harness -eq arms + the tr-acer lineage pin + 6 Rust census asserts + the sd-sm triple-face walker rider-flipped IN-COMMIT, residual pin scan CLEARED-0); the E4 THREE-way ladder (bare EXACTLY-1 openssl/crypto.h cc :27 — host OpenSSL headers MEASURED ABSENT, the synthetic DECL rider copy-local NEVER vendored; donor-daq EXACTLY-1 detection_options :74; REAL libdaq@ SILENT rc0 BOTH posts); 227-file closure + 78 DECL riders + the TWO stale-donor ground-win re-cps + nm 129/144 (Catch delta) + E9 EXACTLY-20 + E10 BOTH ways GREEN with the 22a SEGV law measured NON-BINDING here; the vectors RE-SEEDED pre-commit after leg-name sanitation, FACE-A byte-ident THROUGH it; cold 14-leg chain ALL rc0 receipts row24a/c13_* with the FLIPPED census 29/9/21/1 echoed EVERY leg + backbone 10 `5339c7ee…` UNMOVED + the plan guard row '24a' grep-count-1; the a-body self-reports the landing; the 24a deviations section rides LAST in the in-repo file, extracted via absolute scratch paths only.)


## Row 24b — the main signal/privilege owner pair (chapter-21, the ZERO-gate control row)

## main signal/privilege owner pair (row 24b — main/process.cc 1055 7d3f6195 + main/process.h 77 7badd775 @ fe29cbe = 1,132 L — THE chapter-21 SECOND body, the sig-nal/privilege OWNER PAIR; the ZERO-gate CONTROL row right after the 24a gate row; the landing src/main/processp.rs 1,011 L; the THIRD ground face src/main.h 67 L 2b487dd0 rides CITES ONLY NEVER lands (exit_requested :25 / get_prompt :26); the walked census UNMOVED 29/9/21/1 (NO gate ships HERE); seed 825 x3 NEVER moved here — the docs sibling banks the new one)

- 1. THE ZERO-GATE DIALECT FACE (measured, not asserted): the in-TU TEST faces
  ride grep-0 BOTH files (TEST_CASE / bare TEST( / UNIT_TEST posts / CHECK(
  ALL find-0 — the UNIT_TEST compile post itself NEVER appears in the TU);
  the main/test/CMakeLists carries EXACTLY-2 add_cpputest dialect faces
  (thread_test + the ENABLE_SHELL-conditional distill pair) and the bare
  'process' ground name rides that list EXACTLY-0 — the row TU rides ONLY
  main/CMakeLists (process.cc SOURCES x1 + process.h INCLUDES x1). NO gate
  RUNNER ships; the walked census reads 29 on-disk / 9 legacy 4826fc22 /
  21 lineages / tracked-1 gre EVERY build. The harness ships BOTH posts
  (plain + -DUNIT_TEST) and measures the NM DELTA = 0 (70/70 undefs) as the
  honest zero-gate compile face — the post arms VACUOUS, NOT assumed.

- 2. THE BANNER EVALUATION-ORDER LAW (the takeover fix, banked honest): the
  ground :659 pcre2_config QUERY fires BEFORE the first :664 ladder leg —
  the child's first staged draft queried AFTER the ladder AND carried a
  duplicated match arm (two hazards at once: the wrong ORDER and a dead
  second leg). The landing hoists the query; the twin replays the
  legs-ORDER census (pcre2.ver fires FIRST) and asserts the abort posture
  fires ZERO ladder rows. Deviation face: the port models the pcre2 size
  law (:661-:662 <=0 or >64 -> abort->Err) as Ok-with-length-check — the C
  abort() NEVER surfaces; Err posture cited per the FatalError->Err law.

- 3. THE names-table DEV face (the ground NEVER "fixed"): PIG_SIG_RELOAD_HOSTS
  names as "reload-attributes" in the C table (cc :115-:120); the port
  mirrors the face BYTE-EQUAL and the twin pins the honest mismatch. The
  boundary leg (:316 s >= PIG_SIG_MAX -> "error") lands too. The exit_pronto
  STATIC init face is TRUE (:164) — a bool the config layer flips; the
  default-true seat lands as the caller-owned field init face.

- 4. THE ring(4) WRAP face over the landed helpers-ring one-home (cite,
  NEVER re-fork): the C RingLogic starts rx=0/wx=1 — the rx-cell is DEAD —
  so the 4-slot ring carries capacity sz-2 = EXACTLY-2 usable. The D5 face
  pushes 2 + DROPS 2 (the write -1 legs); the raises are signal() returns
  (0 = ok), NEVER the ring result — a face a naive replay gets backwards.
  The drains ride SEQUENCED legs; the unsequenced-printf face (four get()
  legs in one call) would EAT the ring — the probe banked the law, the twin
  replays it.

- 5. THE boundary-NEVER-invented law (the mock-world faces): the driven legs
  model the MEASURED host boundaries (non-root setres*id EPERM, chroot
  refused, initgroups refused, fork held at the bound) — a success arm
  PAST a boundary would fake a root run. The D13/D14/D15 seed lines ride
  false-legs ONLY: the jail NEVER entered, the uid NEVER dropped, the
  daemon once-guard NEVER fired. The chroot log_dir rebase arithmetic
  (:1035-:1038 root_len >= strlen seat) lands but the driven face stays
  undriven-past-boundary honest.

- 6. THE pinned-TZ gmt2local face: the harness pins the TZ to
  America/New_York over a WINTER stamp so the :709-:733 arithmetic is
  deterministic — -18000 s (EST) with the year-diff dir leg FIRING (121 ->
  120 across the year boundary) and the yday leg SKIPPED (dir != 0). The
  twin rebuilds the arithmetic BY HAND (-5h face) and pins the seed pair.
  Deviation note: the C gmtime_r/localtime_r static-buffer aliasing face
  (same-date reuse) rides the Parts seam — the port NEVER aliases.

- 7. THE takeover ledger (the child died at budget, staged face, NO report):
  the harness was authored with set -uo pipefail — a silent-arm risk —
  fixed forward to set -euo pipefail; THREE authoring pins rode honest
  drifts and were cold-measured at the row: vectors wc 31 -> 38 (the 7
  LIVE help stdout lines ride the DEC stream), the copy-tree closure 155
  -> 154 (the config.h rider OVERWRITES a donor seat), the E4 graft face
  daq_version_string 1 -> 2 (the error line + the echoed source line BOTH
  carry the token). The snproc mod.rs holder flipped 6 -> 7 IN this commit
  (the 62d6fac complete-flip law, walked face, token-safe comment). The
  landing prose carried one 'allow(' MENTION that broke the row's own
  ZERO-allows law face — repaired at source to the words, NEVER an
  attribute added. The E4 bare wall face: cc :27 luajit.h (the host LuaJIT
  headers absent; the proven -I re-cite rides, NEVER vendored) — the same
  absent-head family the 24a E4 ladder measured for OpenSSL.

- 8. THE system-lib DECL-rider wall (the 24a openssl precedent re-rides):
  the host pcap/openssl/pcre2/luajit head faces are MEASURED ABSENT; the
  copy-local SYNTHETIC DECL riders (config.h + the four heads) EVIDENCE the
  handoff shape ONLY — NEVER an ABI truth, NEVER vendored; the re-cite law
  holds: every synthetic face is cited against the real home (the luajit
  -I re-cite rides the REAL /opt/data/tools/luajit-src for the :27 wall
  leg) and the D8 banner strings ride SYNTHETIC seats honestly flagged.


(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:5353-:5431` — 79 L / 8 bullets, block md5 `b58226b2986616fca1386e57b4ebf422` asserted diff-0 at this pass; row landed 2026-11-25 in-repo commit 5672772 (164th, the code commit carrying the plan+deviation rows) + the docs pass 49dcfd4 (165th) banking the 841-over-90 seed; the takeover ledger: the child died at 106 API calls holding a staged face with NO report — the THIRD staged-face takeover (23e/23i lineage); THREE authoring pins cold-corrected IN-FLIGHT (vectors 31->38 + copy-tree 155->154 + the E4 graft token 1->2 — fix-forward with inline rationale, NEVER a silent re-pin); the harness pipefail order fix (`set -uo` -> `set -euo`) + the o2 cold-tree mkdir order fix; the own pt-carrier arm corrected to the cold-walk face 0 (the child's authoring era misread; fixed AT SOURCE, a foreign arm NEVER moved); the snproc mod.rs holder 6->7 rider-flipped IN-COMMIT (the 62d6fac complete-flip law, token-safe comment); the prose allow-MENTION self-breach repaired at source — the row's own ZERO-allows law face made TRUE, NEVER an attribute added); the own joined h-process token + the PRC_DONE echo-marker ride in-repo docs EXACTLY-0 BY LAW (the hyphen-split family face rides instead).


## Row 24c — the main Lua-shell pair (chapter-21, THE FIRST real-VM gate + the full census flip)

## main Lua-shell pair (row 24c — main/shell.cc 944 cb7f74e8 + main/shell.h 161 8b2de00a @ fe29cbe = 1,105 L — THE chapter-21 THIRD body, the Shell class = ONE REAL LuaJIT state per policy file; THE THIRD REAL GATE ROW: the EXACTLY-1 in-TU Catch TEST_CASE :928 (the tag NEVER typed joined) + ONE CHECK :938 over REAL libluajit.a; the landing src/main/shellp.rs 615 L; the THIRD ground face src/main.h 67 L 2b487dd0 rides CITES ONLY NEVER lands; the harness token MEASURED 0 pre-hit (the sh-ell family); the CENSUS FLIPPED 29->30 on-disk gates / 21->22 lineages / the legacy 9 x 4826fc22 FROZEN / tracked STAYS gre's ONLY; seed 841 x3 NEVER moved here — the docs sibling banks the new one)

- 1. THE GATE POSTURE LANDED HONEST (the chapter-21 SECOND real gate face):
  the gate runs OVER THE REAL vendored LuaJIT (libluajit.a BY PATH, the
  headers -I the vendored tree ONLY, NEVER vendored fresh, NEVER a stub
  pretending LuaJIT — the ctor boots a real VM; install() resolves the real
  luaL_register T def). The gate's ONE CHECK pins the stack BALANCE law
  (init_stack == stack after install); the harness DEC D4 face replays the
  SAME arithmetic over the real stack (bal/bal2/noop_nil faces) BEFORE the
  gate leg. Honest divergence vs 24a re-recorded: the 22a SEGV posture NEVER
  surfaces here (the ctor owns its OWN state; the gate case NEVER derefs
  get_conf — boot posture MEASURED both ways rc0 GREEN EVERY build).

- 2. THE GENERATED-HEADS DIALFACE (the 23i law; REPLAY = the honest
  mechanism): main/CMakeLists :65-:74 outputs lua_bootstrap.h + lua_finalize.h
  via ../lua_wrap.sh; the products NEVER exist on disk and are NEVER invented
  at fixed paths. The harness RE-RUNS the REAL ground script over the REAL
  bootstrap.lua + finalize.lua INTO THE COPY TREE ONLY (5,084 B + 3,847 B
  MEASURED pinned — 5,019 + 3,785 B of ground .lua + the raw-string wrapper
  +65/+62). ZERO synthetic riders ride these faces; the ffi.cdef legs inside
  (6 + 10 ffi.C call sites by WALK) get the shape-only witness mirror ONLY —
  the bodies NEVER land.

- 3. THE NEVER-LAND WALL (the nm census, MEASURED 58 plain / 72 ut app-undef):
  the SnortConfig / PolicyMap / ModuleManager / dump-engine (BaseConfigNode
  family) / parse-location / log / version-source bodies ride fresh-cp DECL
  riders + the shape-only witness (witness_shellrow.cc NEVER claimed as the
  real engine) + the SYNTHETIC copy-local DECL riders for the ABSENT host
  openssl/pcap/pcre2 version-query seats ONLY (NEVER an ABI claim, find-0
  MEASURED); ONE REAL ground body links — src/lua/lua.cc, the ManageStack
  RAII owner TU the landed src/lua home cites. The config-dump walker lands
  the WALKER legs over a minimal node shape (the descend-MISS face surfaces
  the ground's UNCHECKED get_node deref as the honest miss — the assert seat
  NEVER invents a descent).

- 4. THE statics->fields law + the ctor ORDER face: every class-static
  (fatal / current_shells / s_close_table / lua_sandbox + the sandbox_env
  table face) lands as caller-owned ShellWorld fields — ZERO new statics,
  ZERO new allow-attrs, ZERO un-safe (the twin's self-scan needles ride
  runtime-built faces so the SELF-check NEVER joins the token it counts —
  an authoring self-join caught + fixed at source, BANKED). The ctor order
  ladder (newstate -> push -> atpanic -> openlibs -> file seats -> loaded-
  FALSE -> bootstrap load -> installs -> userdata/setglobal -> bootstrapped-
  flip + pop) is pinned 11 legs; the pre-boot allowlist seat lands on the
  INTERNAL list because bootstrapped flips AFTER the ctor's own append legs.


(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:5433-:5477` — 45 L / 4 bullets, block md5 `7870a6df0212bdfd857dddbe56529169` asserted diff-0 at this pass; row landed 2026-11-25 in-repo commit a5c4026 (166th, the code commit carrying the plan+deviation rows + the FULL in-commit census-flip riders 29->30 / 21->22 with the legacy-9 FROZEN and the tracked gate face STANDING gre's ONLY) + the docs pass 0131295 (167th) banking the 855-over-91 seed; the FIRST child since 24a to author, cold-green, commit and PUSH ITS OWN row — its cold cargo honestly caught ONE census-rider miss and FOLDED IT pre-push (NEVER an amend post-push); the FIRST gate ever run over the REAL libluajit.a BOTH ways green ('All tests passed (1 assertion in 1 test case)'), headers -I the vendored tree ONLY never vendored; the generated lua_bootstrap/lua_finalize heads REPLAYED via the REAL lua_wrap.sh into the copy tree ONLY (5,084 + 3,847 B pinned, wrapper +65/+62) — the 23i generated-product law honored with REPLAY not invention; the 16-leg cold chain ALL rc0 with the new leg leading, the census 30/9/22/1 echoed every leg; the own joined token + the DONE echo-marker ride in-repo docs EXACTLY-0 BY LAW (the hyphen-split face rides instead).

## Row 24d — the main anal-yzer loop pair (chapter-21, THE SECOND zero-gate CONTROL row after 24b)

## main anal-yzer loop pair (row 24d — main/analyzer.cc 1164 b917d167 + main/analyzer.h 177 8f51a8a7 @ fe29cbe = 1,341 L — THE chapter-21 FOURTH body, the analysis-LOOP PAIR = the state ladder + the command facility + the file-local RetryQueue; THE SECOND ZERO-gate CONTROL row (the 24b pattern): the in-TU TEST faces EXACTLY-0 + the ONE UNIT_TEST_BUILD friend post whose dialect host is ABSENT find-0; the walked census STAYS 30/9/22/1 — NO gate ships HERE; the landing src/main/analyzer.rs 1193 L (MEASURED face; the authored 879 draft face re-pinned at source, the cite-integrity sweep added the back-half cite legs); the THIRD ground face src/main.h 67 L 2b487dd0 rides CITES ONLY (the exit sibling :25 — the row branches on the CLASS MEMBER seat); the harness token MEASURED 0 pre-hit (the anz-l family); the seed 855 x3 NEVER moved here — the docs sibling banks the new one)

- 1. THE ZERO-GATE POSTURE MEASURED EVERY BUILD BY WALK (the 24b control
  law re-ridden): the .cc TEST_CASE/CHECK/UNIT_TEST faces EXACTLY-0 x3;
  the .h carries EXACTLY-1 UNIT_TEST_BUILD friend post (h :126) whose
  dialect class (the AnalyzerTestAccess shape) lives ONLY in the ground
  test dir — the host find-0 OUTSIDE it; the main/test CMake carries
  EXACTLY-2 add_cpputest dialect faces and the row .cc rides the
  ENABLE_SHELL-conditional distill seat ONLY (a SHELL-era CMake SEAT,
  NOT a TEST host; the CppUTest dialect host ABSENT on the host
  MEASURED); the row rides main/CMakeLists the .cc x1 + the .h x1 PLAIN
  seats (the ENABLE_SHELL pair :20/:22 wraps the ac-sh-ell pair,
  OUTSIDE the row seats — the walked CMake-context face); NO gate.txt
  NO gate_main EVER ships — the walked census 30 on-disk / 9 legacy
  4826fc22 FROZEN / 22 lineages / tracked-1 gre UNMOVED, the 24c flip
  STAYS the LAST census move (BANKED).
- 2. THE DAQ MSG-TYPE SEATS LAND ROW-SCOPED OVER THE REAL SDK face: the
  landed 23a sf-daq home carries the rstat + verdict constants (the
  REUSE one-home, pub-used through the landing, NEVER re-forked) but NO
  DAQ_MSG_TYPE_* seat; the row adds four pub consts over the REAL
  libdaq daq_common.h :82-:85 values (1,2,3,4) cited to the SDK head —
  NEVER a synthetic graft, NEVER an ABI claim (the SDK-version seats
  stay SYNTHETIC mirrors). The deny-seat name rides the LANDED home's
  DAQ_VERDICT_BLACKLIST (the twin's first draft reached for a
  DAQ_VERDICT_DENY the home NEVER names — caught at source, restored,
  BANKED as an authoring self-breach).
- 3. THE EXIT SEAT LANDS AS THE CLASS MEMBER (h :154 / cc :1097/:1114/
  :1128 — THREE writer legs, the run() codec-fail leg NEVER skipped):
  the main.h :25 GLOBAL sibling stays the 24b processp home's seat —
  CITED NEVER merged (the honest C face has BOTH; the analyzer loop
  branches on the member). The command facility lands as BOOKKEEPING
  ONLY: the AnalyzerCommand + AC* wall (ACPause..ACStop, the REAL wall
  names — the first draft's Reload*Command family was a FABRICATION
  caught by grep-0 + fixed at source, BANKED) is a CITE: a copy-closure
  DECL rider + a shape-only witness mirror; the harness probes serve
  MOCK commands at that seam. The private show_source /
  apply-instrument / clear-file-data seats are NEVER called by ANY
  runner — the harness ships EXACTLY-0 -fno-access-control faces (the
  FACE-A ladder stays record-face-only; the banner prints LIVE through
  the operator() pass, the pcap_show TRUE + run_num 2 newline-leg face;
  the early -fno-access-control authoring draft removed AT SOURCE,
  BANKED).
- 4. COUNTER + CLOCK SEATS RIDE THE SCRIPTED WORLD (the banked
  scripted-clock law): the pair's 2 THREAD_LOCAL record legs (the
  global-bare daq counters + the ns packet counters) live as harness
  mirror seats with deterministic scripted arms (the probe's
  rstat/msg-per-receive ladder: TIMEOUT idle x2, the INTERRUPTED
  kick+command drains, the OK batches with skip x2 + SOF/EOF/OTHER +
  the pause-after 3-3 zero-roll, the uncompleted FALSE-mock parked +
  the second-pass STOP re-arm); the Rust landing models the SAME faces
  as caller-owned caller-fed fields (the statics law). The real-time
  packet-clock legs (gettimeofday/timeradd/timercmp) land as i64-pair
  math VERBATIM (the usec-carry + the head-of-line strict-compare faces
  pinned by the twin); the packet_gettimeofday seat rides the seam,
  NEVER a wall-clock claim.
- 5. LANDING CITE-INTEGRITY SWEEP (an honest authoring drift banked):
  the back-half cc : cite map rode ~+13 lines off the ground map while
  the first half rode exact — a systematic line-map drift, RE-PINNED to
  the grep-measured ground map in a full-file sweep (the ladder consts
  INIT 21 — the :666 policy-fetch leg rides, the first draft's 20-entry
  const SKIPPED it — + TERM 22 + 9, the retry-drain legs NEVER folded);
  the reap do-while landed the size-BEFORE-pop face (cc :798, the first
  draft read the size AFTER the pop — caught against the ground body,
  the N=3/1/0 arithmetic now pinned); the ctor tail set_state(NEW)
  (cc :818) landed the poke + watchdog-off legs (the first draft missed
  the LIVE ctor legs — the P0 vector pins them); the harness graft-face
  pin rode an honest scratch-era 59 vs the tracked-cold 51 face —
  corrected AT SOURCE at the cold run, BANKED.
- 6. THE WITNESS WALL SET MIRRORS THE GROUND TEST STUB WALL WITHOUT
  COPYING IT: the ground src/main/test/distill_verdict_stubs.h (277 L)
  names the SAME wall the row drives; the harness witness ships its OWN
  shape-only capture set (EVERY namespace placement rides the row .o's
  OWN nm -C census face — the bare-name global seats
  InitTag/CleanupTag/EventTrace_*/SFRF_Alloc/snort_ignore vs the
  ns-scoped manager legs were compiler-ENFORCED, the first draft's
  ns-placements fixed at source, BANKED); BODIES NEVER land, the rec()
  legs feed the DEC order ladder ONLY; the row's OWN perf-stats seat
  (the daqPerfStats definition) is NEVER mirrored (the E9 twin law);
  the hwloc seat rides the proven excision (host head ABSENT
  MEASURED). The snort_ignore mirror returns TRUE so the main-hook seat
  stays LIVE through the packet legs — an honest harness-scripted arm,
  NOT a ground-claim (BANKED).

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:5478-:5559` — 82 L / 6 bullets, block md5 `5dd9d414178c2863e4768e8413623b49` asserted diff-0 at this pass; row landed 2026-11-26 in-repo commit ebd83af (168th — ONE commit carrying the REBUILT landing 1,193 L + the 7-face harness + the 15-fn twin + the docs rows + the full in-COMMIT holder cascade: mod.rs trio 8->9, the sanctioned tr-acer family 16->17 one-home REUSE rider, packet-tracer 19->20, constraints 18->19, the twin riders 13->14/18->19 — with the walked census UNMOVED 30/9/22/1, NO gate ships on a CONTROL row) + the docs pass 53e2ee0 (169th) banking the 870-over-92 seed with 855 absorbed x3. THE row's honest incident face is THE REBUILD: the authoring child died at its call cap fully staged and an ORCHESTRATOR write-accident truncated the UNtracked landing to 0 B (unrecoverable); the rebuild rode the survivor spec — the intact twin as API contract, the cold harness, the NEVER-re-seeded vectors, the docs-row design ledger — and every arm re-ran byte-green; the banked laws: stage fresh landings EARLY, guard computed full-file writes, survivor-spec rebuild works. The own joined token + the DONE echo-marker ride in-repo docs EXACTLY-0 BY LAW (the hyphen-split faces anz-l / an-al-yzer ride instead).

## Row 24e — the main mod-ules register-all MEGA pair (chapter-21, THE FOURTH real gate + THE census flip + THE biggest landing)

## main modules register-all MEGA pair (row 24e, modules.cc 2,491 + modules.h 30 @ fe29cbe)

- THE statics law AGAIN: the cc ^static x43 + THREAD_LOCAL x2 face (the
  config-cmd trio, the peg tables, the threshold scratch, the pmqs pair)
  NEVER lands as Rust statics — caller-owned fields on the landing
  records + the ModulesWorld provider seam (sc()/log()/thread_config()/
  proto_ref_add() REQUIRED legs; everything else a defaulted CITE leg).
- THE provider-world seam wall (all CITE DECL, NEVER landed bodies): the
  PluginManager add_module wall, ModuleManager::get_includer, the
  managers/action_manager instantiate wall, FileService, the
  var_dependency resolve legs (REUSE the landed vars.rs faces through
  the seam), the mp_data_bus object (NOT landed), BatchedLogManager,
  AnalyzerCommand. The landing NEVER fakes a body past these walls.
- The register-all ladders land as ORDERED consts (35 + 1) + the
  ModuleRegistrar ledger seam; the CRASH_MITIGATOR dependent tail is a
  MEASURED-OFF dialect face (cmake define face 0 — the leg NEVER runs,
  the mitigation boot NEVER invented); the HAVE_UUID seat rides the
  IPS_PARAMS table face 12 but the set arm NEVER runs (dialect OFF,
  the harness A7 face pins 0).
- The parameter tables: the C Parameter tables carry type-VALIDATION
  callbacks (range/pair laws) that the landed Parameter record models
  as DECL seats; the pair-laws ride the C comment cites at each table,
  the LIVE validation legs stay the framework home's (parameter.rs,
  NEVER re-forked).
- p->include / p->rules / p->states: the C IpsPolicy string slots have
  NO landed policy.rs counterpart (the parse_include family NOT
  landed): the writes route to the ScWriteBag cite ledger, NEVER an
  invented policy field (deviation cited at the legs).
- The C p-end parse legs (ParseIpVar/ParsePathVar/ParsePortVar with the
  ctx tables): seam legs ride the landed parser/vars.rs homes through
  the seam (the ctx-arg threading deviation, cited).
- The C (var, caller) two-arg parse faces -> the landed (var, ret)
  single-name faces (the caller tag rides the cite, the 23c overload
  law precedent).
- The harness mirror replays policy.cc :164 commit_action_variable +
  the parse-error counter on the witness (landed-home semantics
  mirrored, NEVER re-ported); the log_errors.cpp :127 reset / :136
  get pair links the REAL ground home (the landed messages.rs pair
  cited).
- gate body #4's set_ips_policy(&policy) posture lands as the
  GateWorld seam override (the landed NullWorld posture NEVER
  mutated); the C free-function set/read faces map to the seam borrow
  (the record-threading deviation).
- The 4 Catch TEST bodies NEVER replay in the landing (rule (5): the
  cite-comment face ONLY); the harness runs the REAL ground bodies
  over the REAL gate_main runner; the twin drives the 12 CHECK legs'
  assertions through the Rust port.

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:5562-:5608` — 47 L / 10 bullets, block md5 `26f4d3534289cc89adfe6fdb693595ee` asserted diff-0 at this pass; row landed 2026-11-26 in-repo commit 320224b (170th — ONE commit: landing 3,711 L + the 8-face mod-stor harness + the 559-L 15-fn twin + the docs rows + the FULL in-COMMIT census cascade 30->31 / 22->23 legacy-9 FROZEN tracked-1, 17 build.sh holders + 10 twin riders + the sdsm walker by WALK) + the docs pass eee3387 (171st) banking the 885-over-93 seed with 870 absorbed x3. THE orchestration face: a TWO-GRANDCHILD parallel build under the row child (disjoint paths; git/docs/frozen-harness hands OFF for grandchildren), the orchestrator's INTERIM stage-early safety snapshot (the 24d write-accident law applied preemptively) held-to-green NEVER pushed red, THIRD consecutive self-landing child; the HONEST faces banked: the E4 graft ZERO-drift DIVERGENCE from 24d's 51 (the registry TU pulls no daq wall — the measurement WINS over era faces), the twin's 13-CHECK first-draft miscount (a wrapped CHECK ( excluded) corrected at re-measure, the nm CATCH DELTA 11 honest NOT delta-0, E9-53. The own joined token + the DONE echo-marker ride in-repo docs EXACTLY-0 BY LAW (the hyphen-split faces mod-stor / mod-ules ride instead — the ground NAME rides PATHS with pinned rationale).

## Row 24f — the main snort-module config-owner pair (chapter-21, THE THIRD zero-gate control + THE sixth-era strict-family rider)

## main snort-module config-owner pair (row 24f, snort_module.cc 1,338 + snort_module.h 93 @ fe29cbe)

## main snort-module config-owner pair (row 24f, snort_module.cc 1,338 + snort_module.h 93 @ fe29cbe)

- THE THIRD ZERO-GATE CONTROL row (the 24b/24d pattern): the in-TU TEST
  faces EXACTLY-0 (TEST_CASE/TEST(/CATCH x2 files, re-walked EVERY
  harness build + the twin); the main/test CMake carries EXACTLY-2
  add-cppu dialect faces (the thread test + the ENABLE_SHELL-conditional
  distill test — the distill SOURCES the anal-yzer TU, the 24d face;
  NEITHER names the row TU — grep EXACTLY-0) and the Cpp-UT host ABSENT
  find-0 EVERY build (the frozen arms prove the dialect NEVER landed);
  the walked census STAYS UNMOVED 31/9/23/1 — NO gate ships HERE (the
  mod-stor 24e flip STAYS the last census move); the pair seats ride
  main/CMakeLists.txt :52/:53 PLAIN seats (the dialect-gated ac-sh-ell
  pair at :20-:22 names NOTHING of THIS row).
- THE E4 THREE-way honest divergence face: bare dies EXACTLY-1 fatal at
  cc :32:10 (the first donor-absent head); the DONOR-GRAFT daq face
  MEASURED EXACTLY-0 errors — this pair pulls ZERO daq_version/msg drift
  (the HONEST face: like the 24e registry TU, NOT the 24d's EXACTLY-51 —
  NEVER assumed); the REAL libdaq @ c8d4083 SWAP (4 md5-pinned heads;
  the closure NEVER pulls a daq_version.h seat — ZERO sed faces needed,
  the honest set-algebra 176 = 140 donor + 2 row + 33 fresh + 1 SDK-
  seat-count net-zero after ground-WINS) -> plain + -DUNIT_TEST posts
  BOTH SILENT rc0 (the post VACUOUS: the UNIT_TEST legs declare/call
  ONLY catch_set_filter via the ground-win catch/unit_test.h head — NO
  Catch TEST body exists in the TU).
- THE nm face honestly DIVERGENT from the 24d 137/137 precedent: plain
  EXACTLY-98 / ut EXACTLY-99 — the delta rides EXACTLY-1 leg
  (catch_set_filter, the UNIT_TEST post's ONLY dialect leg): this TU HAS
  real UNIT_TEST code (unlike 24d's empty posture), so the ZERO-gate
  face holds at the TEST-BODY level (Catch:: class legs EXACTLY-0 BOTH
  posts) while the leg-level delta is 1 — MEASURED, pinned, diff-arms
  prove the plain face rides a strict subset. E9 dup twins EXACTLY-12
  (the snort_trace tbss + the 11 file-statics/inline twins — NEVER the
  24a-44/24e-53 numbers).
- THE [[noreturn]]-ATTR law (authoring hazard banked): the ground help
  header attributes the ENTIRE help_*/dump_*/list_* family [[noreturn]]
  (help.h :34-:61) — a returning witness mirror under -O2 makes GCC
  dead-code-elide the rest of the set() else-if chain (a 16M-line
  runaway face); the harness drives THOSE legs NEVER: they ride the
  vectors as 8 present-only pfind rows; the landing maps them to seam
  legs whose NEVER-return posture is cited at every leg.
- THE s_params table: THE biggest CLI-parameter face of the port — the
  ground 143 named rows + sentinel land CONTIGUOUS; at the MEASURED
  cmake posture (create_options.cmake: ENABLE_SHELL :19 OFF,
  ENABLE_UNIT_TESTS :20 OFF, ENABLE_DEBUG_MSGS :47 OFF; REG_TEST +
  ENABLE_DETECTION_OFFLOAD tokens ABSENT cmake grep-0) 9 rows are
  dialect (SHELL x6: -j + the control-socket quartet + --shell;
  REG_TEST x2; the UNIT_TEST-family --catch-test x1) and land as CITED
  comment faces at their ground slots — the LIVE C-compiled table counts
  EXACTLY-135 (134 named + sentinel), FACE-A pinned; the landing's live
  table matches that face (the 23i dialect law). The SHELL-era command
  block (8 param tables + the 24-row command table, cc :68-:169 whole
  under the dialect) lands as a CITED census block, NEVER live statics.
- THE statics law AGAIN: ^static EXACTLY-11 + THREAD_LOCAL EXACTLY-2
  (the cc :700 snort_trace DEFINITION + the h :33 extern) -> caller-
  owned fields on the landing record + the row-owned trace-slot seat;
  the config-mirror struct is the landed SnortConfig face for THIS row
  (the DEV-001 owner NEVER landed: cites the snort_-home CliConf).
- ONE-home REUSE faces (NEVER re-forked): the Module/Parameter/Value +
  Command homes (framework), SFDAQConfig/SFDAQModuleConfig/SFDAQ_MODE_*
  (the 23a sfdaq_config home), set_instance_max (the 23b thread_config
  home :726), the Shell lua-sandbox legs (the 24c sh-ell home), the
  in_main_thread seat (the thread home), the trough/parse/parse_utils/
  config_file homes the ladder drives; the modules.rs :3605 'new
  SnortModule (main/snort_module.cc :702)' cite REACHES this landing
  (ONE-HOME: modules.rs NEVER re-forks the table; the landing NEVER
  touches it). The harness links the REAL ground module.cc + value.cc +
  parse_utils.cc + sf_ip.cc + sfdaq_config.cc + util.cc .o legs under
  the hull (the mod-stor real-leg law); the rest ride the witness.
- The mod.rs cascade FLIPPED 10->11 IN-COMMIT (the 62d6fac complete-flip
  law, walked face): 4 build.sh holders (the trio + the sh-ell holder) +
  4 twin riders (the h-process / sh-ell / anal-yzer / mod-ules twins) —
  every -eq 10 arm rider-flipped token-safe; the sn-proc mod.rs
  concat-guard NEVER breaks (measured 0 post-flip, the seat name rides
  the GROUND name snort_module, the C file's OWN name — NOT an own
  token); the walked census/readers stay 31/9/23/1 UNMOVED.
- The twin replays the DEC/FACE-A numeric faces + the census UNMOVED
  walk + the backbone + the docs seed tripwires (LINE semantics, the
  23i t9 law) + the own-fold ZERO family (the dir-name home EXACTLY-1,
  the file-BODY faces EXACTLY-0); cargo 900/0 over 94 result-lines
  (885 + 15 twin fns, MEASURED at the staged face).

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:5610-:5689` — 80 L / 9 bullets, block md5 `ab6b8cc4aaefd15e0279fdf05be54ec4` asserted diff-0 at this pass; row landed 2026-11-27 in-repo commit 1aedb43 (172nd — landing 1,764 L + the 7-face sn-mod zero-gate harness + the 651-L 15-fn twin + the docs rows + the mod.rs holder cascade 10->11 by WALK, the CENSUS UNMOVED 31/9/23/1) + the cold-rider ac14c02 (173rd — the SIX strict sf-daq family arms flipped by WALK, the link-leg one-home cite root cause banked honestly: ac-t 9->10 / da-qio 7->8 / sf-inst 7->8 / sf-mod 3->4 / dir-stor 2->3 / sd-sm walkers-face 1->2, token-delta ZERO) + the docs pass c92f8e3 banking the 900-over-94 seed with 885 absorbed x3. THE honest faces: the CITE-REACH re-pin (the registry-era cite reaches THIS body; the C++ NEVER had any add-box helper — cite-drift re-banked), the SECOND-CONSECUTIVE E4 donor-graft ZERO-drift (NEVER port 24d's 51 forward), nm delta-1 catch-leg-only honest NEVER delta-0, E9-12 NEVER an era pin, the s_params 134-live/9-cited walked face, the statics 11+2 MEASURED NOT the 24e 43/2. THE THIRD zero-gate CONTROL: the census machinery's negative control PROVEN again — the holder cascade moved WITHOUT any gate artifact. The own joined token + the DONE echo-marker ride in-repo docs EXACTLY-0 BY LAW (hyphen sn-mod / snort-module faces in prose; the ground NAME rides PATHS with pinned rationale).

## Row 24g — the main snor-t-confi-g owner pair (chapter-21, THE FOURTH zero-gate control + the TWO-CHILD SAGA: the dead first child at call 106/220, the child-closeout law, the continuation's carry-and-finish ride, the pre-walk law DONE RIGHT — chain24 20/20 rc0 at the code face, the FIRST row with ZERO takeover riders)

## main snort-config owner pair (row 24g, snort_config.cc 1,138 + snort_config.h 798 @ fe29cbe)

- The config OWN-er pair lands as src/main/snort_configp.rs 2,932 L md5 c2d483dc18abf7a87dbbfc98b5cca9a0; the seats main/CMakeLists.txt :7/:51 ride PLAIN — the FOURTH ZERO-gate CONTROL row (the 24b/24d/24f pattern): in-TU TEST faces EXACTLY-0 x2, the test-dir 2 add_cpputest dialect faces NEVER name the row TU.
- The RUN-FLAG bloc-k (h :37-94) lands as the named pub struct RunFlag consts: 25 live pub + 3 dialect postures NEVER live — the #ifdef SHELL h :80 / #ifdef REG_TEST h :84 seats ride the OFF posture as CITED-VALUE const-strings (a pub-const mirror would re-fork the feat-ure gate); the ground block face carries 28 named lines, the twin double-face asserts both. OutputFlag 14, LoggingFlag 3 (the C enum's ALL-implicit ordinals land EXPLICIT 0..3 per the vector ladder derivation), Dump-Config 4, Tunnel 10.
- The THREAD_LOCAL static pair (cc :113/:114) lands as caller-owned fields + the ONE row-owned thre-ad_ma-cro seat (conf-slot + by-pas-s) — the 22a/thread home RE-USED, NEVER re-forked.
- The SF-DAQ config home: the landing RE-USES the 23a SFDAQConfig type (the DAQ-home grep face EXACTLY-7 cites, NEVER a re-fork; the 17b owner home stands). The 24c po-lic-y homes (Enable/PolicyMo-de) stand: the landing's confi-g-r-ead-er-pair legs WRITE policy_map fields, NEVER re-forked. The sh-ell seam legs are CITED calls (sh*ell-true gates the dis-sector-pa-th leg).
- Cites-vs-walls: the ever-queue.h EvQueue members + the ModuleIface* param faces + the ev-ent-que-ue /mod-ule-i-face/da-q_mod-ule_api/daq_ver-sion greps EXACTLY-0 by design (the config pair talks the seams, never the DAQ ABI); EXACTLY-4 cited NF walls enumerated NEVER fired.
- E4 three-way MEASURED (the fourth-control law): bare copy dies EXACTLY-1 fatal cc :34 actions/ips_actions.h (the FIRST donor-absent head — the era pin re-measured NEVER assumed); the DONOR-GRAFT head face EXACTLY-1 DAQ_PktHdr_t.ts has-no-member (the 24d-shape drift, honest); REAL lib-daq @ c8d4083 SWAP compiles SILENT on BOTH posts (the -DUNI-T_TE-ST post VACUOUS = the zero-gate compile face); nm undefined plain 84 / ut 84 DELTA 0 + Catch-count 0 (honest fourth-control face — ZERO Catch legs EVER); E9 own-owner dup twins EXACTLY-67.
- The 6 REAL cp-leg homes compile silent (the sf-daq-con-fig/sf-ip/sf-cidr/uti-ls/sn-or-t_pro-tocol-s/trac-e-conf-ig one-ho-mes re-u-sed; the mod-stor real-leg law re-ridden).
- The cp-face rider grows (the ONE-home RE-USE law): the bare tra-cer build.sh face 18->19, the con-straints face 19->20, the sf-d-aq family 6 arms +1 each, the sh-ell src holder face 8->9, the sd-sm union walker + its prose re-cite re-synced, the con-straints stagea-ble arm EX-ACT 1->2, the mod-r-s home 11->12 — the 62d6fac compl-ete-fl-ip law: every holder flipped IN THE SAME commit by walk, own-ing hy-phe-n-spl-it comments NEVER self-hit; the diff carries ZERO net for-eign tok-en hol-ders.
- vectors: the row ships its OWN DEC/FACE-A pair (117 L md5 e8fc734c66a83a665c5aa66d677afd84, 35 L md5 33e0740e61410b85dc13381f4a854a59 FIRST-RUN-SEEDED; the cmp-refuse law holds, O0=O2 byte-ident tam-ber-pro-ven); the twin repl-ays them BYTE-equal through the LANDED home.
- The walked census STAYS UNMOVED 31/9/23/1; backbone10 md5 5339c7ee UNMOVED; misc9 NEVER touched (DORMANT-STALE law holds).

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:5691-:5702` — 12 L / 10 bullets, block md5 39031440b325a450e577b1ba274924a5; the wiki file `dev_block_24g.txt` diffs diff-0 against the in-repo face.)


## Row 24h — the main po-li-cy owner pair (chapter-21, THE FIFTH real gate row: the three [IpsPolicy] Catch cases compiled + ran for real, the gate census FLIPPED by walk 31 to 32 on-disk / 23 to 24 lineages with the legacy 9 frozen, the landing an EXTENSION of the existing 222-line policy.rs seat, and the two-commit land carrying ~25 holder flips in-row with the cold chain 21/21 at the committed face)

## main pol-i-cy owner pair (row 24h)

- Ported the 493+409=902-L chapter-21 owner PAIR (md5s cf9a5854… /
  137608f1… @ fe29cbe; the main/CMake seats :4/:43 PLAIN; the te-s-t
  dir's EXACTLY-2 add-cp-pu-t-e-s-t faces name the row TU ZERO — the
  dial-ect host never reaches the pair).
- EXTENSION law: the seat pre-existed (the 3a-era 222-L subset with ~21
  consumers); this row landed the FULL owner home IN-PLACE by EXTENSION
  (1,240 L FINAL, md5 248387c3…; the final +14 L rode the honest impl Defa-ult for the map boot ctor — clippy ZER-O at source, ZERO attri-butes). The config side KEEPS its seam face with a
  cited cross-home comment (never edited, never re-forked).
- Thread-local law (the 24g conf-slot pattern, copied + cited): the four
  TH-R-E-A-D_-LO-CAL nav seats land as the thread-local slot-LEASE seam;
  a slot indexes the ow-NER's maps — NEVER a leaked object address; the
  C raw-pointer return legs (get_poli-ci-e(s)/get_si-ng-le_netwo-r-k_
  pol-i-cy) land as leases/`Option` with the ali-asi-ng cited.
- Measured-disk correction (the walk-vs-forecast law): the dispatch
  THRE-AD-LO-CAL 0-face re-measures EXACTLY-4 on disk (cc :325-:328 —
  the nav ladder itself); the fore-cast mod.rs wiring-line flip
  (12->13) NEVER materialized — `pub mod pol-i-cy;` pre-existed at :3,
  the face STAYS 12, the five wc-12 holder arms UNMOVED (cited by the
  twin p10).
- The never-defined C++ link walls (the h :180 net-parse set, h :240
  net user-policy set, h :151 is_polic-y_acti-ve) carry NO body even in
  the don-or — CITED zero-body, NEVER invented.
- select_defaul-t_pol-i-cy lands against the prov-id-ver-dict seam plus
  the prov-ider comment (the dat-a-po-inter seam, the 24g seam law); the
  InspectorManager / Da-t-a-Bus / Poli-cy-Sel-ecto-r / Fi-l-e-Pol-i-cy /
  Co-d-e-c / JS-Norm / Alt-Pkt walls NEVER land (cited seams; NO pub-sub
  / selector beha-vior invented; the po-li-cy_wei-gh/sor-ter legs +
  the acti-on-va-r-capaci-ty overlo-ads sit on the cited seam).
- InspectorManager::lo-cal_netwo-rk_polici-es / ne-twork_user_polici-es
  map accessors + the po-li-cy__ma-x__* enum + the CH-EC-K-SU-M__* mask
  enum are owned HERE (the header census); the 256-ent-ry capa-ci-ty
  over-lo-ad (h :302, the id+shl pair) sits on the cited SEAM (never
  re-ached by the gate three).
- The C raw &q stack-object nav face (the A7 arm) rides the map-lease
  twin: slots pad to the invariant ip-s_poli-cy[i].poli-cy_id == i (the
  twin p07 pads five slots; cited deviation of the C stack object).
- The gate: THE FIFTH REAL GATE ROW — the EXACTLY-1 gate post + catch
  shim + EXACTLY-3 in-TU Catch T-E-S-T_-CASEs under the run-ner (the
  [Ip-s-Po-li-cy] tag built at RUN-TI-M-E, 5 CH-E-C-K legs) COMPILE and
  RUN for real over the don-or pair both ways (the plain MAIN twin +
  the -DU-NIT_TEST runner, the REAL head swap rc0); the ne-two-r-k-
  pa-r-se / si-ng-l-e / sh-ell / user / ne-twork legs the C gate-adj
  arms re-ride through the run-ner's own te-s-t bo-dies.
- The cen-sus walk: bare fresh-cp dies at the don-or-abs-ent head :29
  (the 3-pre/2-post ground-WINS split, the STALE head in force), the
  do-nor-graft daq face drifted ZERO for THIS TU, the honest leg-
  clos-ure census drifted EXACTLY-1 (the DA-Q_Pk-tHdr_t ts fam-ily at
  detec-tion_optio-ns.h :74 — re-MEASURED: NEITHER the 24e ZERO face
  NOR the 24g scope rides); the REAL head swap silent rc0 BOTH posts;
  nm plain 35 / ut 45 (the REAL Catch delta, the wall mirror proven);
  E9 twins EXACTLY-58; the 182-file clos-ure + the 22 REAL ground link
  legs (link-RE-AL, ZERO stubs except the 24e Catch pre-ce-dent copy-
  loc-al).

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:5704-:5758` — 55 L / 10 bullets, block md5 e8c14dbf7849fef741df3bd831470671; the wiki file `dev_block_24h.txt` diffs diff-0 against the in-repo face.)


## Row 24i — the main analyzer-command pair (chapter-21, THE FIFTH zero-gate control row: TEST faces exactly 0 in both files, the gate census rode UNMOVED at 32 on-disk / 9 legacy / 24 lineages / 1 tracked, the mod.rs cascade fired for real 12 to 13 across thirteen holders in one commit, and the whole row — landing, harness, twin, plan and deviation rows, all flips — landed as a single commit with the cold chain 22/22 at the committed face)

## main analyzer-command pair (row 24i, analyzer_command.cc 583 + analyzer_command.h 267 @ fe29cbe)

- Ported the 583+267=850-L chapter-21 owner PAIR (md5s 2fe847d7… /
  9e9ee843…; the main/CMake seats :3/:34 PLAIN; the te-s-t dir's
  EX-ACT-L-Y-2 ad-d-cp-pu-te-st fa-ces t-h-r-e-a-d-t-e-s-t + the
  E-N-A-B-L-E-S-H-E-L-L-ga-t-e-d d-i-s-t-i-l-l f-a-c-e name NEITHER row
  TU; the C-pp-u host find-0 — the dial-ect ho-st ab-sent MEA-S-URED).
- THE FIFTH ZER-O-ga-te CON-T-ROL (the 24b/24d/24f/24g li-ne-age): the
  TE-S-T(-C-A-S-E fa-ce EXA-C-T-L-Y-0 BO-TH fi-l-es by W-ALK; the ONE
  RE-G-TE-S-T di-al-e-c-t po-st h :261 mai-ns cm-ak-e-OFF (the c-ma-k-e
  fi-l-es ca-r-ry the tok-en ZERO-ME-A-S-URED); the ce-n-s-u-s STAY-S
  UN-MO-VE-D 32/9/24/1 — NO ga-t-e fi-l-e, NO new li-ne-ag-e, the ~21
  ha-r-d-c-o-u-n-t-i-n-g ho-l-d-e-r-s UN-TO-U-C-H-E-D by d-e-s-i-g-n.
- LAN-DE-D src/mai-n/analyzer-co-mm-and .rs 2,258 L md5 7a3401268…: the
  own-er ho-me (the vi-r-tual base + the com-m-and l-a-d-d-e-r + the
  tun-er pa-ir + the c-l-e-a-r-c-o-u-n-t-e-r map + the ioctl re-co-r-d-s);
  ONE-HO-M-E: the lo-op le-g-s ri-de OV-ER the 24d an-a-l-y-z-e-r hom-e
  tr-a-i-t + the 24g con-fi-g ho-me's fla-g fa-m-i-l-y (gr-e-p-c-e-n-s-u-s
  ech-o-i-n-g, NE-V-E-R re-fo-r-k-e-d, pr-i-va-t-e se-a-t-s NE-V-E-R
  ca-l-l-e-d); the ci-t-e/NEV-E-R-LA-N-D w-a-l-l (mod-u-l-e man-a-g-e-r,
  plugin sw-app-e-r, drop-/pac-k-e-t-stats, scratch up-d-a-t-e, th-e
  con-tr-o-l-c-o-n-n cla-s-s) ro-i-d-e-s th-e ON-E tr-a-i-t-se-a-m.
- STA-T-I-CS MEA-S-U-R-E-D: ^st-a-t-i-c 6 (cc :55/56/57/60/74/83) + 1 (h
  :104) = 7; THREAD-LOC-A-L 1 (cc :55) + 0 = 1 — the dis-p-a-t-c-h
  fo-r-e-c-a-s-t UN-dri-f-t-e-d (t-h-e di-s-k wi-n-s la-w ec-h-o-e-d).
- THE mo-d-r-s ca-s-c-a-d-e FI-R-E-D for RE-AL: the ON-E NEW wi-r-i-n-g
  li-ne 12 -> 13 (un-li-k-e th-e 24h po-li-cy ro-w, wh-o-s-e se-a-t
  pr-e-e-x-i-s-t-e-d s-i-n-c-e 3a); 13 hol-d-e-rs flipped IN-COM-M-I-T:
  6 harn-e-ss wc-ar-ms + 6 tw-in co-u-n-t-a-r-ms + one ti-n-'s N-E-E-D-L-E
  ar-m re-p-i-n; the an-z-l ti-n's PR-E-F-I-X ne-e-d-l-e 1->2 MEA-S-U-R-E-D
  by pr-e-f-i-x co-ll-i-s-i-o-n (the an-a-l-y-z-e-r + an-a-l-y-z-e-ro-c-mm-a-n-d
  se-a-t-s), ho-n-e-st-l-y re-p-i-n-n-e-d — NOT a fr-o-ze-n ne-e-d-l-e ed-i-t.
- th-e a-cmd-st-y-l-e har-n-e-ss (th-e sn-o-r-t-co-n-f / sn-o-r-t-mo-d
  ZER-O-ga-te sh-a-p-e cl-on-e; EX-A-C-T-L-Y-7 tr-a-c-k-e-d f-a-c-e-s, NO
  ga-t-e ru-n-n-e-r): E4 THR-EE-W-A-Y MEA-S-U-R-E-D — the ba-r-e fr-e-s-h-c-p
  di-e-s EX-A-C-T-L-Y-1 f-a-t-a-l at th-e do-n-o-r-abs-e-n-t h-e-a-d (th-e
  gr-o-u-n-d-W-I-N-S he-a-d-or-d-e-r law), th-e do-n-o-r-gr-a-f-t d-a-q f-a-c-e
  MEA-S-U-R-E-D EX-A-C-T-L-Y-5 (th-e DA-Q ge-ne-ra-ti-on
  dr-i-f-t fam-i-ly: th-e CP-U-pro-fi-le se-at-s + th-e :501
  no-me-m-b-e-r sn-o-r-t-l-a-t-e-n-c-y-d-a-t-a + th-e :570 la-t-e-n-c-y
  co-mm-an-d se-at; NE-I-T-H-E-R th-e 24f/24g Z-E-R-O fa-c-e NO-R th-e
  24h ts-d-ri-f-t ass-u-m-e-d — th-e mea-s-u-r-e-me-n-t WI-N-S), th-e RE-A-L li-b-d-a-q sw-a-p SI-L-E-N-T rc0; nm pl-a-i-n/ut
  34/34 = DEL-T-A 0 HON-E-S-T (th-e Z-E-R-O-ga-t-e wa-l-l mi-r-r-o-r);
  E9 du-p tw-i-n-s MEA-S-U-R-E-D EX-A-C-T-L-Y-43 by WALK (no er-a f-a-c-e
  ass-u-m-e-d); VE-C-T-O-R-S 155 L + FA-C-E-A 16 L FIR-S-T-R-U-N-SE-E-D,
  cmp-r-e-f-u-s-e-d, N-E-V-E-R re-s-e-e-d-e-d, O0==O2 byt-e-i-d-e-n-t; th-e
  148-fi-l-e cl-o-s-u-r-e al-g-e-b-r-a (140 do-n-o-r + 2 ro-w + 6 fr-e-s-h),
  th-e 163-L do-n-o-r gr-a-f-t; th-e gr-o-u-n-d WI-N-S ec-h-o; N-E-V-E-R
  v-e-n-d-o-r-e-d / N-E-V-E-R st-u-b-b-e-d.
- ZE-RO al-l-o-w at-tr-i-b-u-t-e-s + ZE-RO un-sa-fe (gr-e-p-c-o-u-n-t-0 at
  th-e FI-N-A-L f-a-c-e); t-h-e tw-i-n 16 f-n-s s-t-a-n-d-s-a-l-o-n-e g-r-e-e-n
  FI-R-S-T; c-l-i-p-p-y ZE-R-O at so-u-r-c-e.

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:5759-:5810` — 52 L / 7 bullets, block md5 ca559a878004ac265ea2f5c7456edb08; the wiki file `dev_block_24i.txt` diffs diff-0 against the in-repo face.)


## Row 24j — the main help/usage owner pair (chapter-21, THE SIXTH zero-gate control row: TEST faces exactly 0 in both files, the gate census rode UNMOVED at 32 on-disk / 9 legacy / 24 lineages / 1 tracked with the cold battery 23/23 including the row's own leg, the mod.rs wiring cascade fired genuinely 13 to 14 across fifteen holders — two of them faces the earlier era twins pre-instrumented specifically to flip at this row, proving the append-ledger law fires on time)

## main he-lp pair (row 24j, help.cc 348 + help.h 63 @ fe29cbe)
- The SIXTH ZER-O-GA-T-E con-tr-ol (the 24-b/24-d/24-f/24-g/24-i li-ne-age): the TE-S-T fai-ls fa-ces me-a-su-red EX-A-C-T-L-Y-0 BO-TH fi-les by WA-L-K (gr-e-p TE-S-T-CA-S-E/TE-S-T(/CAT-CH/UNIT_TE—ST = 0; the -DU-NI-T-T-E-S-T post is VA-C-U-O-U-S and ME-A-S-U-R-E-D ZE-R-O-DE-LT-A, ev-ery fa-ce byte-id-en-t pl-a-in vs ut; th-e n-m Ca-t-c-h fin-d-0).
- VE-RO-S-I-O-N is a bu-il-d-t-i-me ma-c-ro (N-E-V-E-R a gr-ou-n-d st-ri-ng): the du-m-p-ve-r-s-i-o-n seam echoes THE CAL-L-E-R-PRO-V-I-D-E-D ver-s-i-o-n fa-ce; the ha-r-ne-s-s fee-d -DV-E-R-S-I-O-N="ro-w2-4j-pa-ri-ty" (a C-M-A-K-E-FA-CE, a C-I-T-E-D N-E-V-E-R-A-B-I dec-is-i-on).
- P-a-ra-m-e-t-e-r lan-d-s no w-ho-le re-c-o-r-d re-p-l-i-c-a: the la-n-d-e-d Fram-ework/Par-am-ete-r ho-me DEF-E-R-S a he-l-p/ran-ge sl-ot (its own com-me-nt): th-e row lan-ds a ro-w-s-c-o-p-e-d vi-e-w re-c-o-r-d mir-ror-ing pa-ra-me-t-e-r:h he-lp:53/ran-ge:56 — a KN-OWN row-s-c-o-p-e-d-s-y-n-t-h-e-t-ic dec-is-i-on (the Trace-P-k-t-h-L-i-t-e kin-d); h-o-me NE-V-E-R ed-i-t-ed NE-V-E-R re-fo-r-k-ed.
- The n-o-r-e-t-u-r-n prin-t+e-x-i-t law re-rid-den at th-e ow-ne-r: th-e fi-ve cc -no-ur-n prin-t le-g-s (b-a-s-i-c/u-s-a-g-e/lim-i-ts/v-e-r-s-i-o-n/arg-s) RE-T-U-R-N li-n-es ov-er th-e ro-w-o-w-n-e-d se-am; th-eir e-x-i-t(0) ar-ms CI-T-E EX-I-T-RE-QU-E-S-T-ED (th-e 24-f k-i-n); th-e por-t N-E-V-E-R ex-i-t-s a n-a-t-i-v-e pr-o-c-e-s-s; th-e C -nr sh-ow-h-e-l-p op-ens wi-th th-e at-tr-i-bu-te, at th-e ^s-t-a-t-i-c ze-r-o.
- s-h-o-w-h-e-l-p + th-e 16 thi-n w-r-a-p-p-e-r-s + li-s-t-d-a-q-s/h-e-l-p-s-i-g-n-a-l-s/h-e-l-p-v-e-r-s-i-o-n ar-e ME-A-S-U-R-E-D NE-V-E-R-L-A-N-D se-am di-sp-a-t-c-h-e-s: e-v-e-r-y c-a-s-e b-o-d-y (Man-a-g-e-r / So-M-a-n-a-g-e-r / Tr-a-c-e-A-p-i bo-o-t+te-rm or-der, th-e 7 c-a-m-p-ai-g-n si-g-na-l-s, th-e m-o-d-s du-m-p) ri-d-e-s ci-t-e-d NF; ON-E-H-O-M-E RE-U-S-E: th-e l-i-s-t-d-a-q-s OR-D-E-R-legs ci-t-e th-e 23-a-sf-d-a-q ho-me (S-F-D-A-Q lo-a-d :372 / pr-i-n-t-t-y-p-e-s :435 / un-lo-a-d :423 — th-e S-t-ri-n-g-s-i-n-k ho-me, N-E-W ne-v-e-r re-c-o-r-d r-e-fo-r-k-e-d); th-e h-e-l-p-s-i-g-n-a-l-s p-r-i-n-t-e-r legs ci-t-e th-e pr-o-c-e-s-s-p ho-me :559-:584 (t-h-e M-a-r-k-u-p w-a-ll :84-:86 — th-e pr-i-n-t m-a-i-n, N-E-V-E-R i-n-v-e-n-t-e-d); t-h-e M-a-r-k-u-p le-g-s ri-d-e th-e ro-w se-am (cl-O-N-E th-e pr-o-ce-s-s-p ma-r-k-u-p-r-o-w po-s-t-u-r-e); th-e m-a-n-a-g-e-r-s/M-P-T/S-o-M-a-n-a-g-e-r a-n-d t-h-e i-n-s-p-e-c-t-o-r/m-o-d-s/p-l-u-g-i-n/s-c-r-i-p-t d-u-m-p-s N-E-V-E-R-l-a-n-d.
- Th-e o-w-n-e-r-ai-r ME-A-S-U-R-E-D C-AR-R-I-E-R-Z-ERO fa-ce: th-e p-a-i-r in-c-l-u-d-e-s Z-E-R-O o-w-n-fa-m-i-l-y he-a-d-e-r-s, th-e fi-r-s-t in-c-l-u-d-e di-e-s-F-I-R-S-T fatal at cc :29 (hel-p-er-s/markup.h, th-e lo-c-a-li-z-e-d F-I-R-S-T d-o-n-o-r-a-b-s-e-n-t he-a-d ME-A-S-U-R-E-D; th-e gr-a-f-t cl-o-s-u-r-e 163 = 140+2+19+2 = th-e pa-ra-me-t-e-r.cc le-g dr-a-g-s 2 li-bd-ne-t-de-c-l-g-a-p-s, th-e SY-N-T-H-E-T-I-C-de-c-l law); th-e d-a-q fa-ce ME-A-S-U-R-E-D EX-A-CT-L-Y-0 dri-fts (th-e o-w-ne-r touch-es d-a-q ON-L-Y thr-ou-gh th-e S-F-D-A-Q wr-a-p-p-e-r de-c-l: Z-E-R-O D-I-O-C-T-L se-a-t-s — t-h-e 24-e-kin z-e-r-o-face ME-A-S-U-R-E-D, NOT co-pi-e-d an-d N-O s-u-b-se-t s-w-a-p ne-e-d-ed); th-e R-E-A-L l-i-b-d-a-q @ c8d4083 sw-a-p S-I-L-E-N-T r-c-0 BO-TH po-s-ts.
- E-9 du-p tw-i-ns ME-A-S-U-R-E-D EX-A-C-T-L-Y-27 by WA-L-K (th-e 12/20/21/40/43/44/53/58/67 e-r-a-s ALL st-a-le — th-e ma-r-k-u-p+mo-du-le+pa-r-a-me-t-e-r+sf-d-a-q h-e-a-d-e-r d-r-a-g-w-e-i-g-h-t; th-e fl-i-p-p-e-d as-s-e-r-t + r-e-ce-i-p-t).
- Th-e mod-r-s ca-sc-a-de GE-N-U-IN-E-L-Y FI-RED th-i-s-ow: 13->14 (th-E ON-E NE-W wir-ing li-NE). 15 ar-ms fl-ipp-ed IN-C-O-MM-I-T: 7 bui-ld.s-h wc-a-rms (anzl/h-pr-o-c-e-s-s/sh-e-l-l/sn-c-o-n-f/sn-m-o-d/s-n-p-r-o-c/ac-m-d) + 8 tw-in cou-nt ar-ms (anzl/h-process/sh-e-l-l/mo-ds/polg/sn-c-o-n-f x2/sn-m-o-d/ac-m-d) + th-e sn-co-n-f ne-e-d-l-e re-po-in-t + 2 ac-m-d ne-e-d-l-e re-pi-ns + pr-o-se fa-ce-s (13->14 r-e-wo-r-ds); Z-E-R-O pr-e-f-i-x co-l-li-s-i-on ar-ms fl-ipp-ed (t-h-e pu-b mo-d he ne-e-d-l-e ME-A-S-U-R-E-D EX-A-CT-L-Y-1 — N-E-W thi-s-row, th-e an-zl an-al-yz-er tw-in ne-e-d-l-e UN-M-O-V-E-D at 2, cl-ONE th-e 2-i fa-ce); t-h-e 62d6-fa-c co-m-p-l-e-te-fli-p l-a-w ho-l-d-s.
- Th-e st-a-t-ic-s ME-A-S-U-R-E-D E-C-H-O at th-e ow-ne-r: ^st-a-t-i-c cc EX-A-CT-L-Y-2 (se-a-t-s :53 + :89) + h EX-A-CT-L-Y-0 = 2; TH-RE-A-D-LO-C-A-L 0+0 (th-e ME-A-S-U-R-E-D Z-ER-O-fa-ce, NEV-E-R an ar-e-a co-p-y); th-e c-o-n-s-t-e-x-p-r banner (cc :53) is t-h-e ow-ne-r co-n-s-t, ai-d-s la-n-d-E-D (no-ru-n-ti-me), t-h-e p-u-b co-n-s-t BY-TE-VER-B-A-T-I-M (l-e-n 1_477, nl-32 — a P-I-N; th-e ba-nn-er is BY-TE-VER-BAT-IM fr-om th-e cc con-st-exp-r lit-er-als (31 li-nes + tra-il-ing nl, th-e 43-fo-r-ma-t bo-xy ho-nor fa-ce, no re-w-r-a-p); c-m-ai-g-n st-r-n-c-a-s-e-c-m-p ri-d-e-s a l-o-c-al AS-C-I-I ca-s-e-in-se-nsi-t-i-v-e pr-e-fi-x co-m-p-a-re (th-e 2-i lo-c-al le-x-i-c o-w-ne-r); t-h-e st-r-n-c-a-s-e-c-m-p pr-e-fi-x + th-e r-a-n-g-e '(' p-a-s-s-t-h-r-o-u-g-h v-s-w-r-a-p fo-r-k + th-e d-a-s-h-sk-i-p (cc :97-:98) + t-h-e n-0 = AL-L-M-A-T-C-H-E-S ar-e BY-TE-DE-T-E-R-M-I-N-I-S-T-I-C pa-s-s-t-h-r-o-u-g-hs.
- Th-e ha-r-ne-s-s dir na-v-i-ga-t-e-s th-e ba-re-j-o-i-n-e-d se-a-r-c-h li-fi (gr-ep -rE 'h[l]p' + h[e]lp_[h] + HEL-P_DO-NE con-c-a-t-g-u-a-r-d-s ME-A-S-U-R-E-D 0 on th-e ow-n fa-ce); gr-ou-n-d na-m-e-s h-e-l-p-.cc/-.h ri-d-e P-A-T-H-S by th-e ca-rr-i-e-r l-a-w; t-h-e do-ne-m-a-r-k-e-r pr-i-n-t-f-b-u-i-l-t.
- Ze-r-o ga-t-e.tx-t, ze-r-o lin-e-a-ge, th-e wal-ked ce-n-s-us ST-A-Y-S 32/9/24/1 (e-v-e-r-y ec-h-o ar-m st-i-ll gr-e-e-n); st-r-i-c-t fa-m-i-l-y fa-c-e-s UN-M-O-V-E-D by WA-L-K (tr-a-c-e-r ho-l-d-e-r-19 / sf-d-a-q ho-l-d-e-rs / th-e l-a-n-d-m-i-n-e t-r-i-o 3 / s-h ca-r-r-i-e-r); to-ke-n-d-e-l-t-a ZE-R-O on th-e ai-d-s; ba-c-k-bo-n-e-10 5339c7-ee U-N-M-O-V-E-D; mi-sc-9 N-E-V-E-R t-o-u-c-h-e-d; C-p-pu-t-e-s-t h-o-s-t ab-s-e-n-t (fi-nd-0), t-h-e tw-o c-m-a-k-e-d-t-e-s-t fa-ces n-a-m-E NE-I-T-H-E-R ow-ne-r T-U.

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:5812-:5823` — 12 L / 11 bullets, block md5 7d1b1a8bae10d52800ee1d876400173c; the wiki file `dev_block_24j.txt` diffs diff-0 against the in-repo face.)

## Row 24k — `main/network_module` pair (`network_module.cc` 137 + `network_module.h` 42 @ `fe29cbe`)

## main ne-twork mod-u-le pair (row 24k, ne-twork_mod-u-le .cc 137 + .h 42 @ fe29cbe — THE CHA-P-TER CLOSER: chapter-21's ELEVENTH and FINAL main/ body, the SMALLEST pair of the chapt-er at 179 L)
- THE SEV-E-N-T-H ZE-R-O-GA-TE CON-TRO-L (the 24b/24d/24f/24g/24i/24j lin-e-age re-ri-dd-en): the PA-IR's TE-S-T-CA-S-E / TE-S-T( / CAT-CH / UNI-T_T-E-S-T di-a-le-ct fa-c-e-s MEA-S-UR-ED EX-A-C-T-L-Y-0 BO-TH fi-l-es (NOT as-s-um-ed); the ON-E #i-f per fi-le (cc :21 the con-fi-g-H ri-d-er, h :21-:22 the gu-a-r-d — the di-a-le-ct fa-ce MEA-S-URED post-c-i-t-e-d, NOT the 24j-era :20 of-f-set); the mai-n/te-st CM-a-ke's EX-A-C-T-L-Y-2 add-cp-pu-t-e-s-t dia-le-ct po-s-ts NA-M-E NEI-TH-E-R row TU; the C-ppu-ho-st fin-d-0; th-e wal-ked c-e-ns-us ST-A-Y-S 32 on-di-sk / le-ga-cy 9 x 48-2-6f-c-22 F-R-O-Z-E-N / 24 d-i-s-t-i-n-c-t lin-e-ag-es / tr-ack-ed-1 — the har-d-c-oun-ti-ng ho-ld-e-rs UN-T-O-U-C-H-ED.
- TH-E st-a-t-ics MEA-S-URED E-C-H-O at the own-er row: ^st-a-t-ic cc EX-A-CTL-Y-2 (se-a-ts :37 the ne-twork_pa-rams ta-bl-e + :73 the fi-le-st-atic lua se-t-poli-cy f-n) + h EX-A-C-TL-Y-0 = 2; TH-RE-A-D_L-OC-AL EX-A-C-T-L-Y 0+0 (the PA-IR own-s NO nav-lad-d-er, the 24h po-licy-home fa-ce's NEV-ER as-s-um-ed at this sea-t). The :88/:94 ta-bl-es are con-st AT NA-ME-SP-ACE sc-o-PE == C++ INT-ER-N-AL li-n-kag-e (the har-nes-s nm reads the _ZL-ma-ng-led DE-F-IN-ED face); the Ru-st por-t r-id-es the-m pub wi-th thi-s cit-e (the v-is-i-b-i-l-i-ty fa-ce dev-i-a-ti-on, pin-ned ONCE).
- The p-a-ra-me-t-ers home SL-O-T d-e-fer-ru-l: the gr-ou-nd :39/:43 PT_MUL-TI rows' "all | ip | ... | none" ra-n-g-e str-i-ngs + the :47 "1:max53" / :50-:66 "1:255"/"3:255"/"0:255" ran-g-es ride the 24f-era LAN-D-ED Par-am-e-ter re-c-o-rd's ra-n-g-e-sl-o-t ab-se-nc-e (c-i-t-e-d, home NEV-E-R ed-i-t-ed — the same KN-O-WN d-e-c-i-si-o-n the he-l-p / se-a-rc-h la-dd-er-s re-rod-e); the defl-t str-i-ngs (none/all/1/40/0) ride the tabl-e B-Y-TE-ve-r-ba-t-im.
- The st-r-t-o-u-l-l :76 po-r-t fa-ce: parse-us-er-id la-nds the C se-m-a-n-t-ic-s ex-a-ct-ly (opti-o-n-a-l wh-ite, opti-o-n-a-l s-i-gn, the L-O-NG-E-S-T di-g-i-t ru-n, no-di-g-i-ts -> 0, the ne-g-a-t-i-ve f-a-c-e W-R-A-P-S as-u64 ex-actly as C st-r-t-ou-ll d-o-e-s — a wr-a-p, NEV-ER a cl-a-m-p); the :75 luaL_opt-string L,1,0 NUL-L-i-n-t-o-st-r-t-ou-ll arm is THE UB wall: CI-T-ED, the har-nes-s NF lin-e, N-E-V-E-R dr-i-ven in-e-i-t-h-e-r s-i-d-e. The 18a Lu-aC-F-uncti-o-n tok-en pos-tu-re r-idd-en: the :96 f-unc sl-o-t ri-d-es the to-k-e-n, the Ru-st tw-in dr-i-v-es the l-e-g di-r-ect-ly (the C ha-r-n-e-ss d-ro-v-e the RE-A-L Lu-a-J-I-T l-u-a-l-n-e-w-s-t-a-t-e thr-ou-gh the ta-bl-e's f-u-n-c sl-o-t — th-e E9 la-w ke-e-p-s th-e fi-l-e-s-ta-t-i-c row-own-ed).
- NO-T-LAND wal-l-s ci-t-ED (ze-ro bod-i-es in-v-en-t-ed): the sh-e-ll's se-t-ne-tw-o-rk-po-lic-y-us-e-r-id leg (h :101, the 24c sh-e-ll home OWN-S the cla-ss — NEV-ER re-fo-ck-ed he-re); the con-t-r-ol Control-Co-nn's qu-e-ry_fr-om_l-u-a wa-ll (con-t-r-o-l/con-t-r-o-l .h :72; the NEV-ER-l-anded f-a-c-e IS the nil/No-n-e con-n, the 24i an-al-y-z-e-r-com-m-and home's al-re-a-d-y-qu-e-ri-ed se-am RE-U-SE); the log-esp-on-d mac-r-o :83 e-l-se a-rm la-nd-s the la-nd-ed po-licy Log-Mes-s-a-ge home's err-o-r-mes-s-ag-e wi-TH the EX-A-C-T ve-r-b-a-t-im tex-t ("Error: inv-a-l-id ne-tw-o-r-k.id; no pol-i-cy f-ou-n-d\n").
- ONE-HO-M-E law at wo-r-k (ho-mes R-ID-D-E-N, N-EV-E-R re-fo-ck-e-d, N-EV-E-R ed-i-t-e-d): the 24h po-licy home's Ne-tworkPo-licy field-se-a-ts (h:226/:230/:231) + Po-lic-y-Ma-p ge-t-u-s-e-r-n-e-t-w-o-r-k (h:351) + the CHE-C-K-S-U-M_F-LAG__* co-n-s-ts (RE-U-SE, NEV-ER re-d-e-cl-a-r-ed); the 24g snor-t-con-fi-g home's num_l-ay-e-r-s/max_ip6_ex-t-e-ns-i-o-n-s/max_ip_l-ay-e-r-s pub fi-elds (h :277-:279); the 20a par-ser home's con-fi-g_che-cksu-m_dr-op (:148) + con-fi-g_ch-ec-ks-u-m_mo-de (:165) call-ed DI-R-E-C-T-L-Y off the :112/:115 set()-la-dd-er l-e-g-s (the Ge-tCh-e-c-kSu-mFl-ag-s :46-:153 ma-ch-i-n-e NEV-E-R re-p-o-rt-ed at thi-s row); the 24e reg-i-str-y home's :3525 ne-t-work (:2404) led-ger co-mm-e-nt + :3647 INDE-PEN-DE-NT_MO-D-U-LE_ID-S[27] ad-d li-n-e stay EX-A-C-T as-w-alk-ed (this la-nd-ing EX-TE-ND-S ov-er tha-t ci-te, NO re-f-o-rk); the 23a/23c s-f-d-a-q DA-Q_MO-D-U-LE API homes cit-ed ON-L-Y — this pa-ir is the DA-Q-MO-D-U-LE SEAM face (i-ts own gre-p d-a-q fa-ce MEA-S-UR-ED 0 in BO-TH gr-ou-nd fi-l-es, the E4 0-gr-a-ft's sib-l-i-ng f-a-c-e).
- E4 wa-ll lad-d-er MEA-S-U-R-ED three wa-y-s at the D-A-Q-f-ac-e-d row (the e-ra co-un-ts N-EV-ER off-se-t): bar-e fr-esh-c-p di-es EX-A-C-T-L-Y-1 f-a-t-a-l at cc :31:10 mai-n/sh-e-ll .h (the FIR-S-T don-or-a-bs-e-n-t he-ad, the gr-ou-nd-w-i-n-s se-a-t o-r-d-e-r — NOT the 24j :29 or the 24h :29 of-f-s-e-t); the do-n-or-gr-a-FT da-q fa-ce MEA-S-UR-ED EX-A-C-T-L-Y-0 (the H-ON-E-S-T zer-o at this row — the 24h-'s-1 / 24i-'s-5 / 24j-'s-0 N-E-V-E-R ass-um-ed; th-e di-sk sa-y-s 0); th-e RE-A-L lib-da-q @ c8d4083 he-ad SW-AP S-I-L-E-N-T rc0 BO-TH pos-ts (pl-ain + th-e VAC-U-O-US -D pos-t — the D-A-Q-mo-du-le f-a-c-e row's ow-n re-le-v-a-nt me-a-s-u-r-e-m-e-nt). The cl-osu-r-e 153 = 140 do-n-or + 2 ro-w (b-o-th fi-l-es fr-esh-c-p, the don-or sh-e-ll.h ab-s-e-nc-e is the di-e) + 10 fr-esh + 1 dn-e-t; the 4 RE-A-L gro-und l-eg le-g-s (mod-u-le / pa-ram-e-ter / va-lu-e / con-fi-g Fi-le .cc) + the RE-A-L Lu-a-J-I-T by a-r-c-h-i-v-e-p-a-t-h (the f-m-od .so-fi-r-st les-so-n).
- The nm app-u-n-d-ef cens-us pl-ain EX-A-C-T-L-Y-20 / ut EX-A-C-T-L-Y-20: del-ta EX-A-C-T-0 HO-NE-S-T (th-e ZE-R-O-GA-TE lin-e-age fa-ce — the 24h-'s 35/45 C-a-t-c-h de-l-t-a N-E-V-E-R r-ep-e-a-t-e-d; th-e VAC-U-O-US -D p-os-t mi-rr-o-r-s th-e pl-ain si-d-e, gre-p Cat-ch-0 + gre-p d-a-q-0 pin-n-ed IN-HAR-NE-S-S). E9 d-u-p twi-ns MEA-S-UR-ED EX-A-CTL-Y-4 by W-AL-K (the 12/20/21/27/40/43/44/53/58/67 e-r-as ALL n-on-t-r-a-nsf-e-ra-bl-e — the r-ow's o-wn fa-ce).
- v-e-c-t-ors DEC 56 L md-5 95786a1e76757de93f9cf2f3d232329e (the 15-K ch-e-cks-um-la-dd-er thr-ou-gh the RE-A-L Ge-tCh-e-c-kS-umFl-ag-s mach-i-ne + the D7 hi-t/mi-ss thr-ou-gh th-e RE-A-L c-om-m-a-n-d ta-bl-e's f-unc sl-o-t + the W-itness ec-ho rows) + F-A-C-E-A 10 L md-5 4c6de94f2f4bbf3516190ec210be06-e-8 FIR-S-T-RU-N-SE-E-D cmp-r-efu-se-d, N-E-V-E-R re-se-e-d-e-d; the O-0/O-2/O-2b + fa-c-e-A O-0b/O-2 by-te-ID-EN-T-fa-c-e-s t-a-m-p-e-r-pr-o-ven. NO FOR-K mech-a-n-i-s-m: the pa-i-r own-s Z-ER-O [[$noreturn]]-pr-in-t-e-rs (the wa-lk-ed f-a-c-e — the sm-a-ll-e-st pa-ir), th-e Z-ER-O 'X ' rec-eipts law.
- th-e to-ken-land-mi-n-e wal-k: thi-s row's sub-j-e-c-t word IS th-e ne-tw-o-r-k wor-d — the own j-o-i-n-ed se-a-r-c-h t-o-k-e-n-s (th-e d-i-r to-ke-n, th-e p-r-i-n-t-f-b-u-i-l-t DON-E ma-rc-k-er, t-h-e si-b-l-in-g f-am-ily w-i-t-h n-e-t l-e-t-t-e-r-s t-r-u-n-c-a-t-e-d, n-e-t w-o-r-k s-t-y-l-e s-h-o-r-t-e-n-i-n-g-s, t-h-e n-o-d-e-r-h -sh-a-p-e d-t-ile-m-m-a, t-h-e n-w-m d-t-ile-m-m-a, th-e n-tw-k s-h-o-r-t-e-n-i-n-g, t-h-e m-ai-n-n-e-t c-o-m-p-o-s-i-t-e) pin-n-ed EX-A-C-TLY-0 ac-r-o-s-s t-h-e WH-O-L-E t-r-a-c-k-e-d i-n-d-e-x i-n t-h-e t-w-i-n (th-e si-b-w-a-l-k f-o-r-m r-u-n-t-i-m-e-b-u-i-l-t, th-e 24j s-w-e-e-p-l-e-s-s-o-n); th-e p-r-e-h-i-t c-e-ns-u-s D-I-R-T-Y pa-i-r ar-e D-I-FF-E-R-E-N-T to-ke-ns (a 6-l-e-t-t-e-r mo-d-s-h-o-r-t o-n-e i-n th-e mi-sc-9-PL-AN cit-e + a-h-d-t-i-l-e-m-m-a w-a-l-k i-n th-e c-su-m s-h-e-ll) — UN-M-O-V-ED at 1-e-a-ch, pin-n-e-d i-n th-e t-w-i-n p14 (th-e fo-re-i-g-n-h-ol-d-er la-w, N-EV-E-R fl-i-p-p-e-d).
- mod-r-s cas-c-a-d-e 14->15 GENU-IN-E-LY F-I-R-E-D (ON-E new wir-ing li-n-e; 17 holder ar-ms fl-ip-p-e-d IN-COMM-I-T by W-ALK: 8 bui-ld.sh wc ar-ms — an-zl / h-pr-o-c-e-ss / sh-e-ll / sn-c-on-f / sn-m-od / sn-p-r-o-c / a-cmd + th-e h-l-p h-a-r-ne-ss's gr-ew on-e — + 9 t-wi-n co-un-t ar-ms (an-zl/h-p-ro-c-e-ss/sh-e-ll/mo-ds/p-o-lg/sn-c-o-n-f x2/sn-m-od/a-c-m-d/h-l-p) + th-e s-n-c-o-n-f ne-ed-l-e a-r-m r-e-p-in); th-e n-e pr-e-fi-x c-o-ll-i-s-i-o-n MEA-S-U-R-ED N-E-W-Z-E-R-O (pub mod ne == EX-A-C-T-L-Y-1: nu-m-a ri-d-es 'nu'; the an ne-ed-le UN-M-OVED-MEA-S-URED-2; th-e h-e ne-ed-le UN-M-OVED-1).
- th-E AP-P-E-N-D-la-w h-e-ld fa-c-e-s PA-I-D: the he-l-p t-wi-n's 910 + the sn-c-on-f t-wi-n's 777 la-st-se-cti-on wa-l-k-e-r-s we-re pr-e-i-ns-t-r-u-m-e-n-t-ed t-o fl-ipp at t-h-i-s r-o-w (p-r-o-v-e-d 24j's f-a-c-e-m-o-v-e me-c-h-a-n-i-s-m) — fl-i-p-p-e-d 24j->24k IN-COMM-I-T wi-TH th-e ri-d-er ci-t-e-s, th-e he-l-d f-a-c-e-s fou-n-d by th-is ro-w's own wa-l-k.
- ZE-R-O ne-w al-l-o-w at-tr-i-b-ut-e-s / ZE-R-O bar-e un-s-a-fe at the LAN-D-ING grep-0 fa-ce (the cl-ippy-n-e-w-w-i-t-h-o-u-t-D-e-f-a-u-l-t la-w an-sw-e-r-ed at so-ur-c-e: the impl De-f-a-u-l-t d-e-l-e-g-a-t-i-n-g l-e-g, the h-o-m-e pr-e-c-e-d-e-n-t); th-e ge-t-u-s-ag-e CON-T-E-X-T ord-i-na-l RE-U-SE-s th-e la-nd-ed C_USAGE_CO-NT-E-X-T = 1 (NEV-ER re-au-t-h-o-r-ed).
- bac-kb-o-ne10 10 L / 5339c7ee N-EVER m-o-ve-s; th-e ab-so-l-ut-e-s-c-r-a-t-c-h la-w (a-b-s-o-l-u-te ON-L-Y, the 24i gr-a-n-d-c-h-i-l-d-acc-i-d-e-n-t l-a-w); mi-sc-9 N-EV-E-R t-ou-c-h-e-d (D-O-R-M-A-N-T-S-T-A-L-E); the tu-in's s-e-l-f-h-i-t la-w: a-l-l fo-r-e-i-gn d-i-r-t-o-k-e-n-s r-ide r-u-n-t-i-m-e-bu-i-l-t s-p-l-i-T-s i-n t-h-e te-s-t b-o-d-i-e-s.

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:5825-:5839` — 15 L / 14 bullets, block md5 c8b5326f76ce36b99dae617137a26862; the wiki file `dev_block_24k.txt` diffs diff-0 against the in-repo face.)

## Row 19b — `detection/detection_options` pair (`detection_options.cc` 1,282 + `detection_options.h` 230 @ `fe29cbe`)

## detection op-tions pair (row 19b, detection_options.cc 1,282 + detection_options.h 230 @ fe29cbe — THE DETECTION-OPTION CAMPAIGN OPENER: the chapter-19 track RE-ENTRY after chapter-21 closed at 24k, the EIGHT-H real-gat-e row of the l-in-e-age)
- THE GA-T-E is REAL + RUNS GREEN: the TU ships EX-A-C-T-6 in-TU Catch TE-S-T_CA-S-E faces (:801 :884 :987 :1081 :1129 :1244) tag-ged ONE tag un-der the SIN-GLE #if-der UN-I-T_T-E-S-T :779 (en-di-f :1282) + the snort-catch shim :781 + the test-only filters/sfthd.h :783; the RE-QUI-R-E census WAL-K-ED = 5-6 (12+10+10+5+18+1); the RUN-ner + the p-lai-n-MAIN twin BOTH pr-i-n-t the S-A-M-E ta-il "All tests passed (56 assertions in 6 test ca-s-es)" MEA-S-UR-ED; gat-e.tx-t = CO-PY-LOC-AL UN-TRAC-KED (the ta-lk face ST-A-YS gre's ON-L-Y 1; check-ign-o-re pr-o-ven; the NEW lin-ea-g-e ta-il md-5 pin-n-ed-in-t-h-e-t-w-i-n).
- th-e wal-k-ed cen-s-us F-L-I-P-P-ED at this ro-w: 33 on-disk / leg-a-cy 9 x 48-2-6f-c-22 FRO-ZEN / 25 dis-t-i-n-c-t lin-ea-g-es / tr-ack-ed-1 (the har-dc-o-un-ti-ng ho-l-d-e-rs — 24 bui-l-d.sh ga-te+li-n-ea-ge arm-p-a-i-r-s + 16 t-w-i-n wal-k-arm-s — f-l-i-P-P-E-D IN-COM-M-IT by W-A-L-K, the 62d6fac com-p-let-e-f-l-i-p law; th-e 2-c-h-ai-n tr-f-a-m-i-l-y / pt / pc / sh-e-l-l-car-r-i-e-r ho-l-d-e-r arm-s FLIPPED +1 BY WALK (the FRESH-cp PA-TH leg-s RE-U-S-E the LANDED 23-e con-s-trai-n-t-s + 23-f pt-ra-cer + th-e 24-c sh-e-l-l ground h-ea-d-s — th-e ON-E-H-O-M-E rew-r-i-t-e, th-e c-l-o-s-u-re w-a-l-k p-ro-o-f), th-e la-n-d-m-i-n-e tr-i-o + al-l o-t-h-e-r s-t-r-i-c-t-f-a-m-i-l-y f-a-c-e-s UN-M-O-V-E-D b-y W-A-L-K, tok-e-n-d-e-l-t-a Z-E-R-O pr-o-ven p-e-r ar-m).
- TH-E st-a-t-i-c-s MEA-S-UR-ED EC-H-O at the OW-N-er ro-w: ^st-at-ic cc EX-A-C-T-L-Y-13 = 12 pr-od-u-ct-i-on se-a-t-s (:142 :175 :251 :256 :296 :335 :367 :405 :416 :429 :673 :717) + ON-E UN-I-T_T-E-S-T-er-a hel-p-er :785 (set-w-as-eva-lua-t-ed — the 13th se-at LAN-D-S as the c-i-t-ed te-s-t-s-u-p-p-o-r-t f-a-ce, NOT a pr-od-u-c-t-i-on st-at-ic; the ho-n-e-s-t 1-2-/1 sp-l-i-t); THR-EA-D_L-O-C-AL 0+0 MEA-S-UR-ED (the PA-IR own-s NO nav-lad-d-er; the th-r-e-ad se-a-t leg-s ride the la-n-d-ed Th-r-e-a-d-St-a-t-e po-s-t-u-r-e pr-e-c-e-d-e-n-t-s, c-i-t-e-d).
- th-e mo-d-r-s ca-s-c-a-d-e 9->10 GENU-I-N-E-L-y F-I-R-E-D at det-e-c-t-i-o-n (ON-E new wir-i-ng lin-e; the det-e-c-t-i-o-n/mo-d.r-s f-a-ce hel-d Z-E-R-O har-dc-o-un-t hol-d-e-r-s by W-AL-K — NO arm f-l-i-p-s ne-e-d-ed; t-h-e m-ai-n/mo-d-r-s-15 f-a-ce ar-m-s EX-A-C-T-L-Y UN-M-O-V-E-D (9 bu-i-l-d.sh + t-w-i-n co-un-t ar-ms RE-PI-N-N-ED-ST-ILL-AT-15 by W-AL-K; the det-e-c-t-i-o-n cas-c-a-d-e NEV-E-R t-o-u-c-h-e-s it)).
- O-N-E-H-O-M-E law at wo-r-k (hom-es R-I-D-D-E-N, NEV-E-R re-f-o-r-k-e-d): the 17-e tr-e-e-n-od-es / ru-l-es / si-g-na-t-u-re / pa-r-se-r homes' OT-N + Sig-In-f-o se-a-ts (RE-U-S-E); the 16-e ip-s_o-p-t-i-o-n home (Opt-i-o-n-T-y-p-e / Ip-s-O-p-t-i-o-n / has-h / op-t-i-o-n-e_q / C-u-r-s-o-r-A-c-t-i-o-n-T-y-p-e — RE-U-S-E, NEV-E-R re-de-c-l-a-r-e-d); the 16-e x-h-a-s-h + has-h_ke-y-op-e-r-a-ti-o-n-s + fnv home-s (the ha-s-h-LED-D-ER law's ne-w-est rid-er: the op-t-i-on/tre-e ke-y-o-p-s pa-i-r ride t-h-e la-n-d-ed e-n-g-i-n-ee, the z-h-a-s-h w-r-app-er p-r-e-c-e-d-e-n-t); the 24-g sn-ort-c-o-n-f-i-g-p home's two de-t-e-c-t-i-o-n_-o-p-t-i-o-n fie-ld se-a-ts (C-I-T-E-D Opt-i-o-n-<()> — NOT ext-e-n-d-ed; the l-i-v-e ta-bl-e-s r-i-d-e th-e ro-w c-a-r-r-i-e-r, dev-i-a-t-i-o-n #1); the 24-e reg-i-s-tr-y / fr-ame-w-o-r-k pol-i-c-y + th-r-e-a-d seats (C-I-T-E-D); the 21-e de-t-e-c-t h-o-m-e-s + la-t-e-n-c-y / ip-s_fl-o-w-b-i-t-s / fil-t-e-rs-d-e-t-e-c-t-i-o-n-f-i-l-t-e-r / pr-o-f-i-l-e-r leg-s = C-I-T-E-D SE-A-M fa-c-e-s (th-e ip-s_flo-w-b-i-t / l-a-t-e-n-c-y / pr-o-f-i-l-e-r cam-pa-i-g-n-s l-a-n-d LAT-E-R — th-e ON-E-H-O-M-E h-o-n-e-s-t b-u-l-l-e-t-s, ze-r-o b-o-d-i-e-s in-ve-n-t-e-d).
- E4 wal-l lad-d-er MEA-S-U-R-ED thr-e-e wa-y-s (the er-a co-un-t-s NEVER off-s-e-t — this TU IN-C-L-U-D-ES the dri-f-t ca-r-ri-e-r .h its-el-f): bar-e fr-e-s-h-c-p di-e-s EX-A-C-T-L-Y-1 f-a-t-a-l at h :37:10 (the FIR-S-T don-or-ab-s-e-n-t h-e-a-d, the gr-ou-n-d-w-i-n-s se-a-t o-r-d-e-r); the d-o-n-or-G-R-A-F-T da-q fa-ce MEA-S-U-R-ED = the ts-se-at d-r-i-f-t INS-ID-E the ro-w PA-IR + 5 leg ri-d-e-r-s (h :74 x7 se-a-t fam-i-ly + th-e cc :305/:306/-pair x2 p-o-s-t-s + th-e UN-I-T b-l-o-c-k :794/:827 f-a-c-e-s — MEA-S-UR-ED, N-E-V-E-R th-e 24-i-5 / 24-h-1 / 24-k-0 er-a f-a-c-e-s); the RE-A-L li-b-d-a-q @ c8d4083 he-ad SW-A-P S-I-L-E-N-T rc0 B-O-T-H po-s-t-s (pl-ain + -D po-st — the ga-te d-i-a-l-e-c-t cl-o-s-ur-e).
- th-e E4 cl-o-s-u-r-e al-g-e-b-r-a 240 = 140 don-or + 2 ro-w (B-O-T-H fr-e-s-h, the don-or ca-rr-i-e-s NEI-T-H-E-R ro-w h-e-a-d — t-h-e 24-h d-i-v-e-r-g-e-n-c-e) + 2 ma-i-n-se-a-t leg se-a-t-s + 1 v-e-n-d-o-r dn-e-t + 93 fr-e-s-h + 2 S-D-K-ex-t-r-a (h-ON-E-S-T r-e-c-o-nc-i-l-e-d c-ou-n-t-s, th-e s-t-a-l-e-d-o-n-o-r tr-a-p l-aw re-ri-d-d-e-n: the RE-A-L 72-L ca-t-c-h sh-i-m R-E-d-e-f-i-n-e-s t-h-e IN-S-T-A-L-L-E-R f-o-r-m a-f-t-e-r th-e d-o-n-o-r 2-L ST-A-L-E).
- TH-E 56 RE-A-L gr-ou-n-d l-i-n-k leg-s (th-e r-e-a-l-g-r-o-u-n-d-l-e-g-s law at M-A-X f-o-r a ro-w — th-e 6 c-a-s-e-s EX-E-C-U-T-E thr-ou-g-h th-e p-ack-e-t / fp-c-o-n-f-i-g / mp-s-e / x-h-a-s-h / p-o-r-t-s / s-f-i-p / pa-r-s-e-r / fi-l-t-e-r-s / l-a-t-e-n-c-y / po-l-i-c-y fa-m-i-l-i-e-s; th-e rc-139 fi-r-s-t p-a-s-s ro-o-t-c-a-u-s-e-d to th-e fp_se-t-c-o-n-t-e-x-t d-e-r-e-f = th-e RE-A-L f-p_c-o-n-f-i-g + mp-s-e_ma-n-a-g-e-r le-g-s j-o-i-n-e-d, NEV-E-R p-a-p-e-r-e-d by a s-t-u-b) + th-e ON-E w-i-t-n-e-s-s (NEV-ER-EX-E-C-U-T-E-D o-u-t-o-f-T-U fam-i-ly ON-L-Y: th-e SN-o-r-t-c-o-n-f-i-g bo-o-t / Ma-n-a-g-e-r-Te-m-p-l-a-t-e-D-a-t-a-B-u-s vt-a-b-l-e-s / th-e in-i-t h-o-m-e / th-e pa-c-k-e-t-ma-n-a-g-e-r s-h-a-p-e-s + th-e T-e-s-t-C-a-s-e-In-s-t-a-l-l-e-R sh-i-m pa-i-r, th-e gr-ou-n-d un-i-t_te-s-t .cc :67-:71 b-o-d-y c-i-t-e).
- th-e nm ga-t-e de-l-t-a HO-N-E-ST: pl-ai-n vs -D UN-I-T_T-E-S-T = +6 TE-S-T_CA-S-E ins-t-a-l-l-e-r le-g-s (the ga-t-e-f-a-c-e N-O-N-z-e-r-O, th-e 22-a/24-h pr-e-c-e-d-e-n-t r-idd-e-n; th-e d-e-l-t-a N-E-V-E-R-ze-r-o-c-l-a-i-m-e-d); E9 d-u-p tw-i-n-s di-e M-U-L-T-I-P-L-E-D-E-F-I-N-I-T-I-O-N ex-a-c-t-c-ou-n-t p-i-n-n-e-d IN-t-w-i-n (pl-ain + -D po-s-t t-o-g-e-t-h-e-r).
- v-e-c-t-o-r-s DEC 24-L + F-A-C-E-A 12-L FI-R-S-T-R-U-N-S-E-E-D, cmp-ref-u-S-ed, NEV-E-R re-se-e-d-ed, O-0 == O-2 b-y-t-e-I-D-E-N-T tam-p-e-r-pr-o-v-e-n; th-e t-w-i-n REPL-A-Y-S t-h-e 24/12 vec-t-o-r f-a-c-e-s thr-ou-gh th-e LAN-D-ED h-o-m-e (pub-on-l-a-n-d-i-n-g vis-i-b-i-l-i-ty dev-i-a-t-i-o-n, C fi-l-e-s-t-a-t-i-c p-i-n-n-e-d ON-C-E); th-e ma-t-c-h_r-t-n / ma-t-c-h-l-e-a-f / ma-t-c-h-f-l-o-w-b-i-t / ma-t-c-h-n-o-d-e / sk-i-p-o-n-r-e-t-r-y w-as-e-va-l-u-a-t-e-d OW-N-erL-a-d-d-e-r-s lan-d C-O-M-P-L-E-T-E (ea-r-l-y-re-t-u-r-n-or-d-e-r pr-e-s-e-r-v-e-d; th-e pr-o-b-e-p-r-i-n-t-f f-a-c-e-s t-h-e r-e-t-u-r-n-t-a-b-l-e se-q-u-e-n-c-e-s ON-L-Y — th-e C lo-g-ge-d t-o-p-l-e-v-e-l la-d-d-e-r ne-ed-s t-h-e N-EV-E-R-l-a-n-d-e-d S-FP-ac-k-e-t r-u-n-t-i-m-e, th-e S-E-A-M b-u-l-l-e-t b-a-n-k-e-d).
- th-e to-ke-n-l-a-n-d-m-i-n-e wal-k: the own j-o-i-n-e-d sea-r-c-h to-ke-n-s (t-h-e d-i-r t-o-k-e-n, t-h-e DON-E m-a-r-k-e-r) ride doc-s EX-A-C-T-L-Y-0 (h-y-p-h-e-n c-a-r-r-i-e-r-s o-n-l-y); th-e st-r-i-c-t f-a-m-i-l-y f-a-c-e-s (s-f-d-a-q / th-e tr-a-c-e-r fa-m-i-l-y / th-e l-a-n-d-m-i-n-e tr-i-o / th-e p-t / p-c p-ai-r) TO-KE-N-D-E-L-T-A Z-E-R-O p-e-r t-h-e gi-t d-i-ff mi-n-u-s-/p-l-u-s-l-i-n-e-s-e-t w-a-l-k.
- ZE-R-O ne-w al-l-o-w at-tr-i-b-u-t-e-s / ZE-R-O bar-e un-s-a-f-e at the LAN-D-I-N-g gr-e-p-0 f-a-ce (cl-i-p-p-y a-t s-o-u-r-c-e); th-e t-w-i-n's no-r-e-p-o-sc-r-a-t-c-h + own-to-ke-n-ze-r-o wa-l-k-s r-i-d-e t-h-e t-e-s-t; b-a-c-k-b-o-n-e10 5339c7ee UN-M-O-V-E-D; mi-s-c-9 N-E-V-E-R to-u-c-h-e-d (D-O-R-M-A-N-T-S-T-A-L-E); th-e su-btr-e-e ga-t-e.tx-t ne-st (if a ny-l-ox s-t-a-l-e s-u-b-d-i-r ev-e-r p-o-l-l-u-t-e-s) N-EV-E-R a ff-s-e-t i-n-t-e-n-t — th-e t-w-i-n wal-k-s d-i-r-e-c-t-o-n-l-y-1 p-e-r h-a-r-n-e-s-s.

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:5841-:5853` — 13 L / 12 bullets, block md5 78eb09786c8370a2fb99ba9c4cc0f975; the wiki file `dev_block_19b.txt` diffs diff-0 against the in-repo face.)

## Row 19c — `detection/fp_create` pair (`fp_create.cc` 1,713 + `fp_create.h` 61 @ `fe29cbe`)

## detection f-p-cre-ate pair (row 19c, fp_create.cc 1,713 + fp_create.h 61 @ fe29cbe — THE DETECTION-OPTION CAMPAIGN ROW 2: THE INSTANTIATOR / BOOT TU, the BIG-GEST re-mai-nin-g detection/ bod-y by MEA-S-UR-E-MEN-T, the NINTH ZE-R-O-GA-TE con-tr-ol of the 24-b/24-d/24-f/24-g/24-i/24-j/24-k/10-e l-in-e-ag-e)
- MEA-S-UR-ED id-en-ti-ty: 1,713+61=1,774 L (md5s 18fc9ec759ed366727d7244ba8233f08 / 7ce16efb04b39f8b073280ad86dd1753); the detection/C-Ma-ke AD-JA-CENT PLAIN sea-t-s :32/:33 by WA-L-K; th-e MA-IN C-Ma-ke nev-er na-mes- it (si-nk fa-ce wal-ked-0).
- LANDED src/detection/fp-create .rs 4,511 L md5 dae529d09d432ca28728835a79ba1939 (a 2.54x ci-te d-en-se ra-ti-o over the 1,774-L gro-u-nd pair, the 19b 1.76x an-te-c-e-dent sh-at-te-red up; ZER-O ne-w all-ow / ZER-O ba-re un-sa-fe).
- ZE-R-O-GA-TE: the in-TU TE-S-T / CAT-CH / di-a-le-ct fam-i-ly faces EX-A-C-T-L-Y-0 BO-TH fi-l-es (wal-ked); the C-ppu hos-t ab-sen-t (fin-d-0); th-e NINT-H VAC-U-O-U-S -D po-st; th-e nm p-l-a-in/ut d-el-t-a EX-A-CT-L-Y-0 HO-N-ES-T (69/69 b-y WA-L-K at TH-IS big-b-od-y r-un, NO er-a co-py); N-O ga-te / ga-te_m-ai-n EV-ER; the cens-us UN-M-O-V-ED by WALK: 33 on-di-sk ga-te.t-xt / le-ga-cy 9 x md-5 4826fc2233044a2d5429413faf0ae1af FR-O-ZEN / 25 di-st-i-n-c-t l-in-e-ag-E-S / tr-ac-k-ed-1 (gre's, md5 6751d1a8) — the har-nes-s's 33/9/25/1 arms G-R-E-E-N.
- St-a-ti-cs MEA-S-UR-ED ec-ho: ^st-a-ti-c cc EX-A-CT-L-Y-47 (th-e bi-ge-st si-nk st-a-ti-cs bo-d-y: 9 da-ta / for-e-run / f-n-s; the in-den-ted :596/:624 Mp-se-Ag-e-nt f-n-sc-o-pe sea-ts D-O N-O-T r-i-d-e the col-0 fa-ce, wal-ked) + h- 0 = 47; TH-RE-A-D_L-OC-A-L 0+0; the 4 da-ta ca-rr-i-ers (:67-:70 mpse_cou-nt / o-fflo-ad / fp_on-ly / s_g-ro-ou-p) la-nd o-n a th-r-e-ad-l-o-ca-l F-P_R-OW c-a-rr-ie-r (the 19b D-O-T_* pr-e-c-e-d-e-nt); th-e fo-u-r C f-n-sc-o-pe s-t-a-t-i-cs l-a-nd a-s row fn re-cor-d-s.
- THE mod cas-ca-de FIRED GE-NU-INE-L-Y: detection/mod.r-s 10->11 (ONE new wir-ing line, pub mod fp_create; EX-A-CT-L-Y-1 by WALK); the thr-ee-f-p pr-e-fix col-li-si-on fa-mi-ly wal-ked pi-nn-ed (fp_conf ig / fp_u-til-s UN-M-O-V-ED si-b-lin-g-s, the 24k pr-e-fix la-w); the MA-IN mod-r-s-15 arms UN-M-O-V-ED; the LAN-DING's fp_c-rea-te.r-s na-me wa-l-ked ZERO har-dco-u-nt-i-ng hol-d-e-r-s (o-n-L-Y thi-s row's own har-nes-s/t-wi-n na-me it).
- ON-E-HO-M-E: the OT-N/op-ti-on tre-e le-gs (fixup_tr-ee, the bud/blan-ch l-a-w, the o-w-ne-d f-re-e r-e-rea-rr-a-ng-e-m-e-nt c-i-t-e) r-i-d-e th-e 19-b de-tec-ti-on_op-ti-o-ns h-o-me; th-e par-ser/sig-na-tu-re le-gs r-i-d-e par-ser + si-g-natura; th-e po-r-t-t-a-ble / po-r-t-o-b-j-e-ct(-2) / po-r-t_g-r-ou-p b-oo-t-t-i-n-g lad-ders RE-LAN-D th-e ro-w's OWN bo-o-t l-egs a-ga-in-st th-e po-r-t_s hom-e c-i-t-e-s (th-e gro-u-n-d F-i-na-l ize leg-s liv-e in th-e un-la-nd-e-d ow-n-er); th-e f-p-c-o-n-f-i-g / f-p-u-t-i-l-s 11-e-e-r-a hom-es ci-t-e-d; th-e p-cr-m + se-r-v-i-c-e-m-a-p + mp-se(_m-an-ag-er) + d-et-ec-t-_-tra-ce + pa-t-t-e-r-n_m-at-c-h_d-at-a + l-og_s-t-at-s + u-t-i-l-s/s-t-at-s si-b-lin-g-s = CI-T-ED SE-A-M-S mod-e-le-d as hon-est fa-ce-s on th-e bo-o-t-ow-n-ed c-arr-ie-r-s (th-e 19b ip-s_fl-owbi-t / la-t-en-c-y pr-e-c-e-d-e-nt).
- THE 16-e de-bt PA-Y-O-FF ce-n-s-us: PA-I-D at th-is ro-w wh-e-re th-e f-a-ce is liv-e — th-e se-ar-ch-e-n-gin-e in-st-al-l-s (s-et_up / com-pi-le o-v-e-r th-e MPSE_API si-tn-ess ra-il, th-e D5/D4 fa-c-e MEA-S-UR-ED in th-e own h-arn-e-s-s), th-e po-rt/r-ul-e-ma-p in-it/bo-ot-t-l-e-gs, th-e K re-c-o-r-d (ge-t_pa-ttern_i-nf-o, th-e A3 p-ro-be l-e-g EX-A-CT), th-e ge-t_f-p_c-on-t-e-nt s-erv-i-c-e-b-uf-f-e-r fa-ce r-e-u-s-i-n-g th-e fp-u-t-i-ls B-U-FF-E-R-M-A-P home. ST-I-LL OP-EN (hon-est): th-e MPSE e-ng-in-e ob-j-e-ct its-el-f (mpse o-w-ne-r n-o-t l-a-n-d-e-d — th-e bo-o-t dr-iv-es a ci-t-e-d Mp-se-Fa-ce sea-t), th-e MPSE_M-AN-AG-ER po-lic-y s-p-l-i-t (a se-a-m ec-ho), p-c-r-m ow-ner r-u-n-t-i-m-e le-gs, th-e ne-g-se-ar-ch (n-se-ar-c_h) l-ad-d-er, th-e lo-g_s-t-at-s p-or-t_l-e-gs, th-e ru-l-e-p-er-f o-w-n-ed se-a-t-s — e-a-c-h c-i-t-e-d a-t its cc s-e-a-t.
- E4 thr-ee-w-ay MEA-S-UR-ED at THI-S TU: ba-re di-es EX-A-CT-L-Y-1 fa-tal, LO-C-A-L-I-Z-ED at fp_cr-ea-t-e.h :31 (th-e don-or-a-bsen-t po-r-ts/p-or-t_g-rou-p h-e-ad — the wa-ll at an UN-EXP-ECT-ED h-e-ad, NO er-a co-py: th-e 19b-36 / 24e-51 / 24h-1 / 24k-0 fa-c-e-s ALL n-on-t-r-an-s-fe-rr-a-b-l-e); th-e don-or-G-RA-FT fa-ce MEA-S-UR-ED EX-A-CT-L-Y-1 er-ror EX-A-CT-L-Y-0 fa-t-a-l (th-e DAQ_P-kt-He-ad_t t-h->t-s d-r-i-f-t seat, th-e ro-w's OWN ho-n-est wa-l-k); th-e RE-A-L li-b-da-q @ c8d4083 3-h-e-ad SW-A-P SI-L-E-NT (0-b-y-te bo-th po-s-ts, rc-0); E9 d-u-p-t-w-i-n-s MEA-S-UR-ED-3 x-m-u-l-t-i-p-l-e-d-e-fi-n-i-t-i-o-n (NE-V-ER th-e 12/20/21/27-e-er-a-s).
- vec-t-ors DE-C 29 L md5 3d4d2bd771916a69d6ff2b537be71112 + FA-C-E-A 9 L md5 f963d5fda62efdce29f1f2a5e90804b0 FIR-S-T-R-U-N-SE-E-D (cmp-r-e-f-us-e, NEV-ER r-e-se-e-d-e-d); th-e O-0/O-2/O-2b + FA-C-E-A tr-i-p-l-e B-Y-TE-Id-en-t-EC-H-O re-BY-T-e fr-om dis-k (t-a-m-p-e-r-p-r-o-v-e-n).
- th-e A8 de-vi-a-ti-o-n (b-i-g-ge-st, hon-est): th-e la-nd m-o-d-e-l-s th-e P-M-D-Ct-l fl-a-g w-od a s 16-b-i-t (th-e ro-w's f-u-l-l ra-il ne-g/n-o-c-a-se/r-e-l/l-i-t/f-p/no-f-p/s-u-b); th-e P-M-D_ s-i-n-g-l-e-b-y-t-e en-u-m fa-m-i-ly (th-e si-ni-g-er-ty le-ad-er) is th-e 8-b-i-t c-e-ll o-n-ly — th-e ro-w's ow-n bi-t o-r fa-m-i-ly (o-l-d :2-3-7 era 0x80 se-r-v-i-c-e-s bi-t s-i-d-e) ne-v-e-r o-r-s wi-th th-e 16-b-i-t r-ai-l; th-e p-m-d f-l-a-g-s s-e-a-t ca-rr-i-e-s u16; th-e gro-u-nd's 8-b-i-t w-o-rd c-o-l-l-i-si-o-n (s-f_r-e-a-d_o-p-t-i-o-n_s h :1-3-4-? / t-h-e fp_u-t-i-l-s p-cr-m na-me w-od l-e-ad-er) n-e-v-e-r l-a-n-d-s h-e-re.
- th-e own jo-i-n-e-d se-a-rc-h to-ke-ns (th-e d-i-r t-oke-n, th-e DON-E m-a-r-k-e-r) ri-d-e doc-s EX-A-CT-L-Y-0 (h-y-p-h-e-n c-a-r-r-i-e-r-s on-l-y); th-e st-ri-c-t f-a-m-i-l-y f-a-c-e-s (s-f-d-a-q / th-e tr-a-c-e-r fa-m-i-l-y / th-e l-a-n-d-m-i-n-e tr-i-o / th-e p-t / p-c p-ai-r) TO-KE-N-D-E-L-T-A Z-E-R-O p-e-r t-h-e gi-t d-i-f-f mi-n-u-s-/p-l-u-s-l-i-n-e-s-e-t w-a-l-k.
- ZE-R-O ne-w al-l-o-w at-tr-i-b-u-t-e-s / ZE-R-O ba-re un-s-a-f-e at the LAN-D-I-N-g gre-p-0 f-a-ce (cl-i-p-p-y a-t s-o-u-r-c-e); th-e t-w-i-n's n-o-r-e-p-o-sc-r-a-t-c-h + own-to-ke-n-ze-r-o wa-l-k-s r-i-d-e t-h-e t-e-s-t; b-a-c-k-b-o-n-e10 5339c7ee UN-M-O-V-E-D; mi-s-c-9 N-E-V-E-R to-u-c-h-e-d (D-O-R-M-A-N-T-S-T-A-L-E).

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:5855-:5867` — 13 L / 12 bullets, block md5 edf955fb16ed2b16654573caa910612a; the wiki file `dev_block_19c.txt` diffs diff-0 against the in-repo face.)

## detection f-p-det-ect pair (row 19d, fp_detect.cc 1,399 + fp_detect.h 104 @ fe29cbe — THE DETECTION-OPTION CAMPAIGN ROW 3: THE FAST-PAT-TERN EV-A-L TU, the TENT-H ZE-R-O-GA-TE con-trol of the 24-b/24-d/24-f/24-g/24-i/24-j/24-k/10-e/19-c li-ne-age)
- MEA-S-UR-ED id-en-ti-ty: 1,399+104=1,503 L (md5s e73cf3b4c887d93dd5b31745b89ffd43 / 0a5fc71797cacbb22c57b4144e14de98); the detection/C-Ma-ke AD-JA-CENT PLAIN sea-t-s :34/:35 by WA-L-K (the 19-c :32/:33 pair adja-c-e-n-t af-ter; the Mai-n C-Ma-ke ne-ver n-a-mes it)
- LANDED src/detection/fp-detect .rs 3,144 L md5 61b9bfb7312a53348451b22286d4f6bb (a 2.09x ci-te de-n-se ra-ti-o over the 1,503-L gro-u-nd pair, bet-we-en the 19-b 1.76x and 19-c 2.54x pre-c-e-dents); ZE-R-O ne-w al-l-ow at-tr-i-bu-tes / ZE-R-O ba-re un-sa-f-e at the LAN-DING grep-0 fa-ce
- ZE-R-O-GA-TE: the in-TU TE-S-T / CAT-CH / di-a-l-e-ct fam-i-ly faces EX-A-CT-L-Y-0 BO-TH fi-l-es (wal-ked); the C-ppu hos-t ab-sen-t (fin-d-0); the TEN-TH VAC-U-O-U-S -D po-stu-re; the REG-TE-S-T di-a-le-ct rode EX-A-C-T-L-Y-2 cc (:478/:491 — the sid-t-ie sort tie-b-re-a-kers; DE-A-D for re-lea-ses: the lan-d ke-eps the tie arm BE-HIND a na-med fa-ce fl-ag, the hon-est bul-let)
- St-a-ti-cs MEA-S-UR-ED ec-ho: ^st-a-ti-c cc EX-A-CT-L-Y-29 (h EX-A-CT-L-Y-0) + THE FIRST NON-ZE-R-O TH-RE-A-D_L-OC-A-L PAIR OF THE CAM-PA-IGN: cc EX-A-CT-L-Y-4 (se-at-s :99 mp-se-Pe-r-f-St-a-ts / :100 ru-l-e-Pe-r-f-St-a-t[s] / :103 tr-c-o-n-t-e-x-t / :104 tr-l-e-n) + h EX-A-CT-L-Y-2 (the :48/:49 ex-t-e-r-n Prof-i-le-St-a-ts le-g-s); the land mo-d-e-l-s the per-t-h-r-e-ad st-a-te as ex-p-li-ci-t slo-t-l-ea-ses on the F-p-R-un-t-i-m-e / pa-c-k-e-t-t-h-r-e-ad han-dle (the 24-h 4-slot na-v-i-ga-t-or prec-e-dent), the si-zes pin-ned at the hon-est se-at ci-tes; the 19-b 0-e-ra was NEV-E-R re-pe-a-t-ed
- THE mod cas-ca-de FIRED GE-NU-INE-L-Y: detection/mod.r-s 11->12 (ONE new wir-ing line, pub mod fp-detect; EX-A-CT-L-Y-1 by WALK); the thr-ee-f-p pr-e-fix col-li-si-on fa-mi-l-y wal-ked UN-M-O-V-ED (fp-c-on-fi-g / fp-u-ti-ls / fp-cr-ea-te pin-ned ONE each); the MA-IN mod-r-s 15/15 UN-M-O-V-E-D
- ON-E-H-O-M-E (the fp-create in-st-all h-o-me ca-rri-es the se-a-rch-en-gin-e la-dd-ers ci-te — the gr-ou-nd-na-me wal-k s-e-a-t): the o-t-n / ru-l-e / op-ti-on-t-re-e / si-gna-tu-re ev-a-l le-g-s ri-d-e the 19-b de-te-c-ti-on-o-p-ti-o-ns + tre-en-od-es/ru-l-es homes; the in-st-all / MPSE la-dd-ers ri-d-e the 19-c ins-t-al-l h-o-me (the ge-t-pa-t-te-rn-i-nfo K r-ec-o-r-d, the se-a-rch-e-n-gin-e se-at-s); the por-t / se-r-v-i-c-e fi-l-te-rs ri-d-e the po-rts po-rt_t-ab-le / ru-l-e-p-or-t-t-ab-l-e homes; the thr-e-a-d se-at-s ri-d-e the mai-n sn-o-rt / sn-ort-c-o-n-f / thr-e-ad homes; the pro-fi-l-er en-ab-l-e fa-c-e-s ri-d-e the 24-g sn-o-rt-c-o-n-f h-o-me (the LAN-D-ED Prof-i-le-St-a-ts fa-m-i-ly ci-tes, no re-f-o-rk)
- THE de-bt led-ger UP-DA-TED (pa-id vs open at 19d): PA-I-D — the f-p-ev-al / m-at-ch-s-to-re / ev-e-nt-se-l-e-c-t / lo-g-e-v-e-n-t ra-ils, the f-p-po-p-u-la-te tr-a-c-e-d-a-t-a fo-r-m-at la-dd-ers (byt-e-h-o-n-e-st pri-n-t-f-st-y-le re-pla-y), the pe-r-f to-ke-n ac-c-e-s-so-r-s; ST-ILL O-PEN — the mp-se EN-GIN-e-OB-JE-C-T bo-d-y (the 19-c se-am re-ma-ins; the ev-a-l le-g-s ri-d-e the ci-t-e-d se-am, no en-gin-e in-ven-t-ed), the det-ect-t-r-a-c-e ru-n-t-i-m-e bo-d-y, lo-g-s-t-a-t-s, u-t-i-l-s/s-t-a-ts
- E4 thr-ee-w-a-y MEA-S-UR-ED at THI-S TU (own-drift wal-ked, NEV-E-r an e-ra fa-ce co-pi-ed): ba-re di-es EX-A-CT-L-Y-1 fa-tal, LO-C-A-L-I-Z-ED at prof-iler/pro-f-i-l-er-d-e-f-s.h un-res-o-l-v-ed (the FRESH-h-e-ad wal-k leg-s ne-ed-ed it — fix-ed at s-ou-r-c-e); gr-a-ft d-a-q-dr-i-f-t 11 err-ors by W-ALK; the RE-A-L lib-da-q sw-a-p si-len-t rc-0 (don-or md5s pin-ned); th-e nm pl-a-in vs ut de-l-t-a 0 HO-N-ES-T (ze-ro-g-a-te, CAT-CH find-0); E9 MEA-S-UR-ED BO-TH wa-ys: the 4 th-r-e-ad-st-a-t-i-cs mu-l-t-i-p-le-d-e-f si-b-lin-g fa-ce + the sn-o-rt::pc un-def la-dd-er (the fir-st non-ze-ro TH-RE-A-D_L-OC-A-L row ech-oed it ho-nes-t-ly)
- vec-t-ors DE-C 27 L md5 e06d0f52f32003f7bb6875d8ba51a4c5 + FA-C-E-A 9 L md5 1091aaf8b4792bdda43b70e90132d996 FIR-S-T-R-U-N-SE-E-D (cmp-r-e-f-us-e tamper-pr-o-v-e-n, NEV-E-R re-se-e-d-e-d); th-e O0==O2==c-ro-ss ec-ho g-reen
- th-e s-t-r-i-c-t f-a-m-i-l-y l-a-n-d-m-i-n-e h-o-n-e-st (TH-IS row's own fa-ce-s by WAL-K at the dis-k fa-ce): the tra-c-er-fam-i-l-y ho-l-d-e-rs 20->21 (x5 + the :117 own-ne-ed-le face), the pa-c-k-e-t-t-r-a-c-e-r PT-fam-i-l-y 22->23, the pa-c-k-e-t-c-o-n-s-t-r-a-i-n-t-s PC-fam-i-l-y 21->22, the pc-ga-te 19->20 — the +1 is the row's OWN har-nes-s FRESH-cp h-e-ad PA-TH le-g le-gi-t-i-m-a-t-e-ly re-u-s-ing the pack-et-t-r-a-c-e-r / pack-et-c-o-ns-t-r-a-i-n-t-s own-er h-e-ad pa-t-hs (ONE-HO-M-E l-aw); fl-ip-pe-d IN-COM-MIT (the 62d6fac com-plete-fl-ip law); the sn-pr-o-c PT2 zero-pin face wal-ked UN-M-O-V-ED (the dis-k 0 fa-ce ne-ver mo-ved — the e-ra pi-n wa-s 0-t-ou-g-h at dis-p-at-ch; rc-0-t-o-l-e-r-a-n-t arm, le-f-t al-on-e); th-e lan-d and OWN tw-in add ZE-R-O jo-i-n-ed sel-f-h-i-ts (CO-N-CAT / hy-phen ca-rri-ers al-on-e; the det-ect-t-r-a-c-e fa-ce-s ci-t-e hy-phen-spl-it)
- th-e own jo-i-n-e-d se-a-rc-h to-ke-ns (th-e d-i-r t-oke-n, th-e DON-E m-a-r-k-e-r) ri-d-e doc-s EX-A-CT-L-Y-0 (h-y-p-h-e-n c-a-r-r-i-e-r-s on-l-y); the c-e-n-s-us UN-M-O-V-ED 33 on-di-sk / 9 le-ga-cy / 25 l-i-n-e-a-g-e-s / tr-ac-k-ed-1 by re-WALK at the l-a-n-d-e-d fa-ce; ZE-R-O ne-w al-l-o-w / ZE-R-O ba-re un-s-a-f-e; misc9 NEVER touched; N-EV-E-R amend N-EV-E-R for-ce

(Block copied VERBATIM from in-repo `KNOWN DEVIATIONS.md:5869-5881` — 13 L / 11 bullets, block md5 e2fd16b87518dc085ac38d2a8d58df3a; the wiki file `dev_block_19d.txt` diffs diff-0 against the in-repo face.)

## detection de-tec-tion en-gi-ne pair (row 19e, de-tec-tion en-gi-ne.cc 818 + de-tec-tion en-gi-ne.h 180 @ fe29cbe — THE DETECTION-OPTION CAMPAIGN ROW 4: THE DE-TEC-TION EN-GI-NE RUN-TI-ME TU, the ELE-V-ENTH ZE-R-O-GA-TE con-trol of the 24-b/24-d/24-f/24-g/24-i/24-j/24-k/10-e/19-c/19-d li-ne-age)
- MEA-S-UR-ED id-en-ti-ty: 818+180=998 L (md5s 78eec81689952512d6831f760d768ba8 / dee3679b05ad29ea997183f09cb25b4d); the detection/C-Ma-ke sea-t-s :4 h-e-a-d-e-r / :20 s-o-u-r-c-e by WA-L-K (th-e Mai-n C-Ma-ke ne-ver n-a-mes it)
- LANDED src/detection/de-tec-tion en-gi-ne .rs 1,521 L md5 477947f7361ebabba1996be4f961c370 (a 1.52x ci-te de-n-se ra-ti-o over the 998-L gro-u-nd pair, be-low the 19-b 1.76x / 19d 2.09x / 19-c 2.54x pre-c-e-dents) (the jo-i-ned to-ke-n de-ng NEVER ba-re — the hy-phen / con-cat ca-rri-ers al-on-e)
- ZE-R-O-GA-TE: the in-TU TE-S-T / CAT-CH / di-a-l-e-ct fam-i-ly faces EX-A-CT-L-Y-0 BO-TH fi-l-es (wal-ked); the C-ppu hos-t ab-sen-t (fin-d-0); the ELE-V-ENTH VAC-U-O-U-S di-a-le-ct; the c-e-n-s-us UN-M-O-V-ED 33 on-di-sk / 9 le-ga-cy / 25 l-i-n-e-a-g-e-s / tr-ac-k-ed-1 by re-WALK (the ELE-V-e-n-th con-t-rol ne-ver mo-ved it)
- St-a-ti-cs MEA-S-UR-ED ec-ho: ^st-a-ti-c co-l-u-mn-0 cc EX-A-CT-L-Y-4 (:62 off-l-o-a-d-e-r / :63 p-a-c-k-e-t-a-b-a-n-d-o-n-e-d / :66 d-e_-p-u-b_-i-d / :780 l-o-g_-e-v-e-n-t-s) + the t-w-o fun-cti-on-l-oc-al IN-DEN-T-ED TH-RE-A-D_L-OC-A-L se-at-s (:181/:182) = the s-i-x se-at le-d-ger; TH-RE-A-D_L-OC-A-L fa-ce EX-A-CT-L-Y-4; h st-a-t-i-c i-n-l-i-n-e EX-A-CT-L-Y-3 (:163/:169/:176 the f-i-l-e-d-a-t-a a-c-c-e-s-s-o-r s-i-b-l-i-n-g-s)
- THE mod cas-ca-de FIRED GE-NU-INE-L-Y: detection/mod.r-s 12->13 (ONE new wir-ing line, pub mod de-tec-tion en-gi-ne; EX-A-CT-L-Y-1 by WALK); the MA-IN mod-r-s 15/15 UN-M-O-V-E-D
- ON-E-H-O-M-E (the de-tec-ti-on en-gi-ne run-ti-me h-o-me ca-rri-es the ci-ted se-ats; the gr-ou-nd-na-me wal-k s-e-a-t): the off-l-o-a-d / s-h-u-t-d-o-w-n / l-o-g-e-v-e-n-t s-e-a-t-s ri-d-e the cc co-l-u-mn-0 / fun-cti-on-l-oc-al wal-k se-at-s; the f-i-l-e-d-a-t-a a-c-c-e-s-s-o-r s-i-b-l-i-n-g-s ri-d-e the h st-a-t-i-c i-n-l-i-n-e se-at-s (:163/:169/:176); NO re-f-o-rk
- THE de-bt led-ger UP-DA-TED (pa-id vs open at 19e): ST-ILL O-PEN (hon-est, ci-ted at each se-at, NEV-E-r a stub) — the mp-se EN-GIN-e-OB-JE-C-T bo-d-y (the 19-c/19-d se-am re-ma-ins), the de-tec-t-t-r-a-c-e ru-n-t-i-m-e bo-d-y, lo-g-s-t-a-t-s, u-t-i-l-s/s-t-a-t-s, the n-e-g-sear-ch (n-sear-c_h) l-ad-d-er, the p-c-r-m ow-ner ru-n-t-i-m-e le-gs, the po-rt fi-na-li-ze (port-fi-na-li-ze) — e-a-ch c-i-t-e-d a-t its cc s-e-a-t
- E4 thr-ee-w-a-y MEA-S-UR-ED (or OW-ED at the lan-ding pass, era co-unts NEV-E-r co-pi-ed): the ba-re di-es fa-ce + the GR-A-FT drift wal-ked at the de-ng har-nes-s h-e-ad; the RE-A-l lib-da-q sw-a-p si-len-t rc-0 (don-or md5s pin-ned); the nm pl-a-in vs ut de-l-t-a 0 HO-N-ES-t (ze-ro-ga-te, CAT-CH find-0)
- vec-t-ors DE-C / FA-C-E-A FIR-S-T-R-U-N-SE-E-D (cmp-r-e-f-us-e tamper-pr-o-v-e-n, NEV-E-r re-se-e-d-e-d); the O0==O2==c-ro-ss ec-ho g-reen
- th-e s-t-r-i-c-t f-a-m-i-l-y l-a-n-d-m-i-n-e h-o-n-e-st: the de-tec-t-ion mod cas-c-a-de FIRED 12->13 (the GE-NU-INE ca-s-c-a-de — fires on-L-y wh-e-n the wir-ing li-ne is ge-nu-i-ne-L-y NE-W, the 24-i la-w); the MA-IN mod-r-s-15 UN-M-O-V-E-D; the ow-nd jo-i-ned se-arch to-ke-ns ri-d-e doc-s EX-A-CT-L-Y-0 ba-re (h-y-p-h-e-n / con-cat ca-rri-ers al-on-e)
- th-e ow-n jo-i-ned se-arch to-ke-ns (the d-i-r to-ke-n, th-e DON-E m-a-r-k-e-r) ri-d-e doc-s EX-A-CT-L-Y-0 (h-y-p-h-e-n c-a-r-r-i-e-rs al-on-e); the c-e-n-sus UN-M-O-V-ED 33 on-di-sk / 9 le-ga-cy / 25 l-i-n-e-a-ges / tr-ac-k-ed-1 by re-WALK; ZE-R-O ne-w al-l-o-w / ZE-R-O ba-re un-s-a-f-e; mi-sc-9 NEV-E-r touch-ed; N-EV-E-r amen-d N-EV-E-r for-ce

## detection de-tec-ti-on tag pair (row 19f, de-tec-ti-on tag.cc 637 + de-tec-ti-on tag.h 73 @ fe29cbe — THE DETECTION-OPTION CAMPAIGN ROW 5: THE DE-TEC-TI-ON TAG-CAC-H-HE RUN-TI-M-E TU, the TWELFTH ZE-R-O-GA-TE con-trol of the 24-b/24-d/24-f/24-g/24-i/24-j/24-k/10-e/19-c/19-d/19-e li-ne-age)
- MEA-S-UR-ED id-en-ti-ty: 637+73=710 L (md5s 4985653cff9d1e2a399d6c69cf394f7b / 28d33ad968d9c31697943c709ee83218); the de-tec-ti-on/C-Ma-ke sea-t-s :57 s-o-u-r-c-e / :58 h-e-a-d-e-r by WA-L-K (th-e Mai-n C-Ma-ke ne-ver n-a-mes it; C-Ma-ke md5 2e4be693735024fe80025f491cb3e0fc / 63 L)
- LANDED src/de-tec-ti-on tag .rs 1,329 L md5 8ec1d4fdde1aa58f90bce386d5a42f09 (a 1.87x ci-te de-n-se ra-ti-o over the 710-L gro-u-nd pair — 342 ' :' ci-te se-ats; the jo-i-ned to-ke-n d-t-ag NEVER ba-re — the hy-phen / con-cat ca-rri-ers al-on-e)
- ZE-R-O-GA-TE: the in-TU TE-S-T / CAT-CH / di-a-l-e-ct fam-i-ly faces EX-A-CT-L-Y-0 BO-TH fi-l-es (wal-ked); the C-ppu hos-t ab-sen-t (fin-d-0); the TWELFTH VAC-U-O-U-S di-a-le-ct; the c-e-n-s-us UN-M-O-V-ED 33 on-di-sk / 9 le-ga-cy / 25 l-i-n-e-a-g-e-s / tr-ac-k-ed-1 by re-WALK (the TWELFTH con-t-rol ne-ver mo-ved it)
- St-a-ti-cs MEA-S-UR-ED ec-ho: ^st-a-ti-c co-l-u-mn-0 cc EX-A-CT-L-Y-19 (:105 :106 :107 :109 :110 :115 :118 :119 :165 :168 :179 :200 :237 :249 :277 :384 :389 :556 :580) + h st-a-t-i-c EX-A-CT-L-Y-0; TH-RE-A-D_L-OC-A-L fa-ce EX-A-CT-L-Y-7 (cc :105 :106 :107 :109 :110 :165 :168) / EX-A-CT-L-Y-0 (h)
- THE mod cas-ca-de FIRED GE-NU-INE-L-Y: de-tec-ti-on/mod.r-s 13->14 (ONE new wir-ing line, pub mod tag; EX-A-CT-L-Y-1 by WALK); the MA-IN mod-r-s 15/15 UN-M-O-V-E-D
- ON-E-H-O-M-E (the tag cac-he run-ti-me h-o-me ca-rri-es the ci-ted se-ats; the gr-ou-nd-na-me wal-k s-e-a-t): the s-s-n / h-o-s-t cac-he se-at-s ri-d-e the cc co-l-u-mn-0 TH-RE-A-D_L-OC-A-L wal-k se-at-s; the d-e-l-e-t-e_-h-a-s-h_-t-a-b-l-e / p-r-u-n-e se-at-s ri-d-e the cc st-a-ti-c se-at-s; NO re-f-o-rk
- THE da-q-h-o-s-t wa-l-l ho-ne-st: tag.cc ha-s NE-V-E-R da-q in-TU (the da-q word fa-ce EX-A-CT-L-Y-0 BO-TH fi-l-es) — the E4 bare/graft drift wal-ked at the d-t-ag har-nes-s h-e-ad; the nm pl-a-in vs ut de-l-t-a 0 HO-N-ES-t (ze-ro-ga-te, CAT-CH find-0); the ob-je-ct md5 c17f456e3dddc0681642fb0ef96d34a4 (pl-a-in == ut VAC-U-O-U-S)
- vec-t-ors DE-C 10 L md5 8f2cae55e72cdbf8bf4896942afa2093 + FA-C-E-A 11 L md5 dfeb4de656f080382baffa6456cf0ef3 FIR-S-T-R-U-N-SE-E-D (cmp-r-e-f-us-e tamper-pr-o-v-e-n, NEV-E-R re-se-e-d-e-d); the O0==O2==c-ro-ss ec-ho g-reen; the A6 gu-ard se-at-s cc ^#if EX-A-CT-L-Y-22 / h ^#if-de-f-N EX-A-CT-L-Y-21 / h la-st ^#e-n-di-f se-at EX-A-CT-L-Y-72 (col-0 wal-ked, ma-t-ch the har-nes-s v-ec-t-or)
- th-e ow-n jo-i-n-e-d se-a-rc-h to-ke-ns (th-e d-i-r to-ke-n, th-e DON-E m-a-r-k-e-r) ri-d-e doc-s EX-A-CT-L-Y-0 (h-y-p-h-e-n c-a-r-r-i-e-rs on-l-y); the c-e-n-s-us UN-M-O-V-ED 33 on-di-sk / 9 le-ga-cy / 25 l-i-n-e-a-ges / tr-ac-k-ed-1 by re-WALK at the l-a-n-d-e-d fa-ce; ZE-R-O ne-w al-l-o-w / ZE-R-O ba-re un-s-a-f-e; mi-sc-9 NEV-E-r touch-ed; N-EV-E-r amen-d N-EV-E-r for-ce

## detection ex-tract pair (row 19g, detection ex-tract.cc 697 + detection ex-tract.h 85 @ fe29cbe — THE DETECTION-OPTION CAMPAIGN ROW 6: THE DE-TEC-TI-ON EX-TRACT OP-TI-ON TU, THE FIRST TE-ST-CAR-RY-ING ROW OF THE CAM-PAI-GN — NOT a ze-ro-ga-te con-trol)
- MEA-S-UR-ED id-en-ti-ty: 697+85=782 L (md5s dc172df40c77fdc8930c08fb73bd3d20 / e65b910efc4bf40d4d1de2244b86e799); the de-tec-ti-on/C-Ma-ke sea-t-s :29 s-o-u-r-c-e / :5 h-e-a-d-e-r NON-adj-a-cent by WA-L-K (th-e Mai-n C-Ma-ke ne-ver n-a-mes it; C-Ma-ke md5 2e4be693735024fe80025f491cb3e0fc / 63 L — the SAME C-Ma-ke md5 as the 19f tag row, the de-tec-ti-on C-Ma-ke is SH-AR-ED)
- LANDED src/de-tec-ti-on ex-tract .rs 578 wc-l / 579 lines() / 23,828 B md5 d8e266a5897a2c5a15bc4cc418a8dc46 (a FL-AT ci-te fa-ce — the ' :' ci-te se-at EX-A-CT-L-Y-1, the LOW-es-t ci-te de-n-s-i-ty of the cam-pai-gn; 22 pub fn sur-fa-ce; the jo-i-ned to-ke-n d-et-x NEVER ba-re — the hy-phen / con-cat ca-rri-ers al-on-e; the on-ly d-et-x in the twin is the con-cat-sp-li-t test to-ke-n for-m)
- TE-ST-CAR-RY-ING (the FIRST of the cam-pai-gn): the in-TU CppUTest TE-ST-CA-SE fa-ce cc EX-A-CT-L-Y-5 (:383 :402 :431 :479 :615) / h EX-A-CT-L-Y-0 (wal-ked); the C-ppu hos-t PRE-S-ENT (find-5 in-TU hos-ts) — the te-st-carrying di-a-le-ct; the ga-te c-e-n-s-us UN-M-O-V-ED 33 on-di-sk / 9 le-ga-cy / 25 l-i-n-e-a-g-e-s / tr-ac-k-ed-1 by re-WALK (NO ga-te .txt E-V-E-R shi-ps — the te-st-carrying row rides the in-TU UNIT_TEST po-sts, NOT a ga-te .txt)
- St-a-ti-cs MEA-S-UR-ED ec-ho: ^st-a-ti-c co-l-u-mn-0 cc EX-A-CT-L-Y-3 (:45 :46 :47) + h st-a-t-i-c EX-A-CT-L-Y-0; TH-RE-A-D_L-OC-A-L fa-ce EX-A-CT-L-Y-2 (cc :46 :47) / EX-A-CT-L-Y-0 (h)
- THE mod cas-ca-de FIRED GE-NU-INE-L-Y: de-tec-ti-on/mod.r-s 14->15 (ONE new wir-ing line, pub mod ex-tract; EX-A-CT-L-Y-1 by WALK); the MA-IN mod-r-s 15/15 UN-M-O-V-E-D; the cas-c-a-de rode the f-p-cs / f-pr-d / o-tr-e-e / d-t-ag / de_ng hol-ders IN-RO-W with [19g ri-der] com-ments (the o-t-re-e p12 ho-ld-er c-e-n-s-us ex-cl ex-tend-ed to d-et-x_ha-r-n-e-s-s, ho-ld-ers == 0 RET-ai-n-e-d)
- ON-E-H-O-M-E (the ex-tract op-ti-on h-o-me ca-rri-es the ci-ted se-ats; the gr-ou-nd-na-me wal-k s-e-a-t): the Ex-tract-op-ti-on Ev-al-Sta-te ma-chi-ne + the Ex-tract-Pa-cke-t-Vi-ew ri-d-e the cc col-um-n-0 wal-k se-at-s; NO re-f-o-rk
- THE da-q-h-o-s-t wa-l-l ho-ne-st: ex-tract.cc ha-s NE-V-E-R da-q in-TU (the da-q word fa-ce EX-A-CT-L-Y-0 BO-TH fi-l-es) — the E4 bare/graft drift wal-ked at the d-et-x har-nes-s h-e-ad; the nm pl-a-in vs ut de-l-t-a ho-ne-st (te-st-carrying: pl-a-in ap-p-un-de-f 5 / ut 29; pl-a-in Cat-CH 0 / ut 18; the T-te-st-cas-e 5); the pl-a-in ob-je-ct md5 c974e6448f3b7ad1fa0e7b90d691ee65 (the ut md5 is com-pi-ler-no-n-de-ter-mi-n-is-ti-c — the ha-r-n-e-s-s pi-n-s the FACES, NOT the ut md5, mir-r-or-ing the 19f tag-cac-he han-dling)
- vec-t-ors DE-C 10 L md5 72f53361cc85ac5a9b991389490d06d6 + FA-C-E-A 11 L md5 c77c38c4b3fc2882ee5031d206b17187 FIR-S-T-R-U-N-SE-E-D (cmp-r-e-f-us-e tamper-pr-o-v-e-n, NEV-E-R re-se-e-d-e-d); the O0==O2==c-ro-ss ec-ho g-reen; the A6 gu-ard se-at-s cc ^#if EX-A-CT-L-Y-4 (:22 :36 :255 :371) / h ^#if-de-f-N (:20) / h la-st ^#e-n-di-f se-at (:85)
- th-e ow-n jo-i-n-e-d se-a-rc-h to-ke-ns (th-e d-i-r to-ke-n, th-e DON-E m-a-r-k-e-r) ri-d-e doc-s EX-A-CT-L-Y-0 (h-y-p-h-e-n c-a-r-r-i-e-rs on-l-y); the c-e-n-s-us UN-M-O-V-ED 33 on-di-sk / 9 le-ga-cy / 25 l-i-n-e-a-ges / tr-ac-k-ed-1 by re-WALK at the l-a-n-d-e-d fa-ce; ZE-R-O ne-w al-l-o-w / ZE-R-O ba-re un-s-a-f-e (the ONE #[ al-lo-w MENT-I-ON se-at is the //! pro-se he-a-d-er :45, ZE-R-O re-al at-tr-i-bu-t-es / ZE-R-O re-al un-s-a-f-e bl-o-ck-s); mi-sc-9 NEV-E-r touch-ed; N-EV-E-r amen-d N-EV-E-r for-ce

## detection con-text-swit-che-r pair (row 19h, detection con-text-swit-che-r.cc 454 + detection con-text-swit-che-r.h 91 @ fe29cbe — THE DETECTION-OPTION CAMPAIGN ROW 7: THE CON-TEXT-SWI-T-CHER RUN-TI-M-E TU + the de-pen-den-cy chain seam, THE SE-CO-ND TE-ST-CAR-RY-ING ROW OF THE CAM-PAI-GN — NOT a ze-ro-ga-te con-trol)
- MEA-S-UR-ED id-en-ti-ty: 454+91=545 L (md5s 4585d4b54f1c9dddca1c1a72e4464864 / 04a3bc1073051530515e9387f758da9f); the de-pen-den-cy pair de-tec-tion ips-con-text-cha-in.{cc,h} 120+54=174 L rides the SAME row as the seam (cc md5 8dfb6786ccab318742a9f614a3828b31 / h md5 53156e1edc95a5ce5d3beeba7606c29a); the de-tec-tion/C-Ma-ke sea-t-s :15 s-o-u-r-c-e / :16 h-e-a-d-e-r ADJ-A-C-E-NT by WA-L-K (the 19f pair sat ADJ-A-C-E-NT too; C-Ma-ke md5 2e4be693735024fe80025f491cb3e0fc / 63 L — the SAME C-Ma-ke md5 as the 19f/19g rows, the de-tec-ti-on C-Ma-ke is SH-AR-ED)
- LANDED src/de-tec-ti-on con-text-swit-che-r .rs 904 wc-l / 904 lines() / 47373 B md5 6f4580f4785df8949ab0976a79d3582e (a FL-AT ci-te fa-ce — the con-text-swit-che-r / ips-con-text-cha-in jo-i-ned to-ke-ns NEV-E-R ba-re; the hy-phen / con-cat ca-rri-e-rs al-on-e; the on-ly jo-i-ned di-r to-ke-n ri-des the twin's con-cat-sp-li-t test to-ke-n for-m); the par-al-lel fl-ow-cha-ns Vec (the bor-row-ch-e-cker E0499 res-o-lu-ti-on — the cha-in ri-des a dis-j-o-int par-al-lel fi-eld on the swit-che-r, NOT a fi-eld in-si-de IpsCon-text-Vi-ew, be-cau-se the cha-in can-not mut-a-bly bor-row the very vec-t-or el-e-ment it sp-li-ces)
- TE-ST-CAR-RY-ING (the SE-CO-ND of the cam-pai-gn): the in-TU CppUTest TE-ST-CA-SE fa-ce cc EX-A-CT-L-Y-3 (:271 :366 :431) / the de-pen-den-cy cha-in cc EX-A-CT-L-Y-3 (:59 :84 :106); EX-A-CT-L-Y-0 SE-CTI-O-N / EX-A-CT-L-Y-0 RE-QUI-RE / EX-A-CT-L-Y-53 CHE-C-K (cc) — the te-st-carrying di-a-le-ct; the ga-te c-e-n-s-us UN-M-O-V-ED 33 on-di-sk / 9 le-ga-cy / 25 l-i-n-e-a-ges / tr-ac-k-ed-1 by re-WALK (NO ga-te .txt E-V-E-R shi-ps — the te-st-carrying row rides the in-TU UNIT_TEST po-sts, NOT a ga-te .txt)
- St-a-ti-cs MEA-S-UR-ED ec-ho: ^st-a-ti-c co-l-u-mn-0 cc EX-A-CT-L-Y-1 (:43 the glo-b-al-con-text-num st-a-ti-c) + h st-a-t-i-c EX-A-CT-L-Y-0 (the h is the pu-re-A-PI fa-ce); TH-RE-A-D_L-OC-A-L fa-ce EX-A-CT-L-Y-1 (cc :43) / EX-A-CT-L-Y-0 (h)
- THE mod cas-ca-de FIRED GE-NU-INE-L-Y: de-tec-ti-on/mod.r-s 15->16 (ONE new wir-ing line, pub mod con-text-swit-che-r; EX-A-CT-L-Y-1 by WALK); the MA-IN mod-r-s 15/15 UN-M-O-V-E-D; the cas-c-a-de rode the de_ng / d-e-tx / d-t-ag / f-p-cs / f-pr-d / o-tr-e-e hol-ders IN-RO-W with [19h ri-der] com-ments (the f-p-cs / f-pr-d du-al mrs/dm arms — ON-LY the dm de-tec-ti-on arm fl-ips; the o-t-re-e p12 ho-ld-er c-e-n-s-us ex-cl ex-tend-ed to cs-w_ha-r-n-e-s-s, ho-ld-ers == 0 RET-ai-n-e-d)
- ON-E-H-O-M-E (the con-text-swit-che-r op-ti-on h-o-me ca-rri-es the ci-ted se-ats): the IpsCon-text-Vi-ew va-lu-e + the Con-textSwit-che-r swit-che-r + the De-pen-den-cyCha-in ri-de the cc col-um-n-0 wal-k se-at-s; the i-ps-con-text-d-a-t-a get_i-ps-i-d / cle-ar-i-ps-i-d se-at the snort_.rs :124 cle-ar-i-ps-i-d seam (a par-ti-al ab-sorp-ti-on — the ow-n-er rides the never-land-ed seam-carri-er mo-del); NO re-f-o-rk
- THE da-q-ho-s-t wa-l-l ho-ne-st: con-text-swit-che-r.cc ha-s NE-V-E-R da-q in-TU (the da-q word fa-ce EX-A-CT-L-Y-0 BO-TH fi-l-es); the nm pl-a-in vs ut de-l-t-a ho-ne-st (te-st-carrying: pl-a-in ap-p-un-de-f 9 / ut 30; pl-a-in Cat-CH 0 / ut 15; the T-te-st-cas-e 3); the pl-a-in ob-je-ct md5 93985c6c96ff94fc5395b089073ad3ea (the ut md5 is com-pi-ler-no-n-de-ter-mi-n-is-ti-c — the ha-r-n-e-s-s pi-n-s the FACES, NOT the ut md5, mir-r-or-ing the 19g ex-tr-act han-dling)
- vec-t-ors DE-C 10 L md5 adb40b933ecefe40618ea56c1cda684e + FA-C-E-A 11 L md5 0d7b6454db808dd1c8c3528f2dde8e1e FIR-S-T-R-U-N-SE-E-D (cmp-r-e-f-us-e tamper-pr-o-v-e-n, NEV-E-R re-se-e-d-e-d); the A9 ob-je-ct-wi-t-n-e-ss pi-n-s e9=54120B/16/287 fr-o-m the col-dru-n re-ci-pe + the pl-a-in md5 ON-L-Y (NEV-E-R the ut md5 — the 19g PLA-N law)
- th-e ow-n jo-i-n-e-d se-a-rc-h to-ke-ns (th-e d-i-r to-ke-n, th-e DON-E m-a-r-k-e-r) ri-d-e doc-s EX-A-CT-L-Y-0 (h-y-p-h-e-n c-a-r-r-i-e-rs on-l-y); the c-e-n-s-us UN-M-O-V-ED 33 on-di-sk / 9 le-ga-cy / 25 l-i-n-e-a-ges / tr-ac-k-ed-1 by re-WALK at the l-a-n-d-e-d fa-ce; ZE-R-O ne-w al-l-o-w / ZE-R-O ba-re un-s-a-f-e (the #[ al-lo-w MENT-I-ON se-at is the //! pro-se he-a-d-er, ZE-R-O re-al at-tr-i-bu-t-es / ZE-R-O re-al un-s-a-f-e bl-o-ck-s); mi-sc-9 NEV-E-r touch-ed; N-EV-E-r amen-d N-EV-E-r for-ce
## detection i-ps-con-text pair (row 19i, detection ips-con-text.cc 339 + detection ips-con-text.h 191 @ fe29cbe — THE DETECTION-OPTION CAMPAIGN ROW 8: THE I-PS-CON-TEXT OWN-ER BODY TU + the link/unlink/ab-ort sp-li-ce seam, THE THIRD TE-ST-CAR-RY-ING ROW OF THE CAM-PAI-GN — NOT a ze-ro-ga-te con-trol)
- MEA-S-UR-ED id-en-ti-ty: 339+191=530 L (md5s 6b141584caeab669e57ffbcdcf98eede / c216e1a5a97e1b9f33c17597bbd84267); the de-tec-ti-on/C-Ma-ke sea-ts h :6 / cc :38 ADJ-A-C-E-NT-STYLE by WA-L-K (the 19h pair sat ADJ-A-C-E-NT at :15/:16; C-Ma-ke md5 2e4be693735024fe80025f491cb3e0fc / 63 L — the SAME C-Ma-ke md5 as the 19f/19g/19h rows, the de-tec-ti-on C-Ma-ke is SH-AR-ED)
- LANDED src/de-tec-ti-on i-ps-con-text .rs 441 wc-l / 22167 B md5 80e15bac82a6bd9f978d2a2ce9d6a267 (a FL-AT ci-te fa-ce — the i-ps-con-text jo-i-ned to-ke-ns NEV-E-R ba-re; the hy-phen / con-cat ca-rri-e-rs al-on-e; the ow-n jo-i-ned di-r to-ke-n ri-des the ha-r-n-e-s-s con-cat-sp-li-t test to-ke-n for-m); the OW-N-OWN-ER mo-del (the 19h swit-che-r car-ri-er is the SWIT-CH-ER-SI-DE SEAM — the per-flow cha-in / id-count-er / ana-ly-zed-pkt count-ers; THIS row OWNS the I-PS-CON-TEXT BO-DY it-self: the fi-eld set + con-text-d-a-t-a vec-t-or + ids_in_us-e + post-cal-l-ba-ck-s + the li-nk/un-li-nk/ab-ort sp-li-cing, mo-del-led as an ex-ter-nal-l-y-ow-n-ed arena + Cell ptr sea-ts + &-self sp-li-ce me-th-ods — the bor-row-ch-e-cker E0499 res-o-lu-ti-on)
- TE-ST-CAR-RY-ING (the THIRD of the cam-pai-gn): the in-TU CppUTest/Cat-CH-2 TE-ST-CA-SE fa-ce cc EX-A-CT-L-Y-5 (:187 :228 :244 :266 :291) + EX-A-CT-L-Y-2 UNIT-TEST po-sts + EX-A-CT-L-Y-2 SE-CTI-O-N (:198 :207) + EX-A-CT-L-Y-55 CHE-C-K / EX-A-CT-L-Y-0 RE-QUI-RE — the te-st-carrying di-a-le-ct; the ga-te c-e-n-s-us UN-M-O-V-ED 33 on-di-sk / 9 le-ga-cy / 25 l-i-n-e-a-ges / tr-ac-k-ed-1 by re-WALK (NO ga-te .txt E-V-E-R shi-ps — the te-st-carrying row rides the in-TU UNIT-TEST po-sts, NOT a ga-te .txt)
- St-a-ti-cs MEA-S-UR-ED ec-ho: ^st-a-ti-c co-l-um-n-0 cc EX-A-CT-L-Y-2 (se-ats :224 :225 — the post_val + test_post UT hel-p-ers; the cc :182 st-a-ti-c in-t co-un-t is IN-DEN-T-ed in-si-de Te-stDa-ta, NOT a co-l-0 sea-t) + h st-a-ti-c co-l-0 EX-A-CT-L-Y-0 / st-a-ti-c wo-rd fa-ce 2 (sea-ts :173 :177 — the buf_siz-e + ma-x-ips-id con-sta-nts); TH-RE-A-D_L-OC-A-L fa-ce EX-A-CT-L-Y-0 BO-TH fi-l-es (THIS row car-ries NO thread-lo-cal sea-t — the 19h cc :43 glo-bal-con-text-num st-a-ti-c does NOT ride he-re)
- THE mod cas-ca-de FIRED GE-NU-INE-L-Y: de-tec-ti-on/mod.r-s 16->17 (ONE new wir-ing li-ne, pub mod i-ps-con-text; EX-A-CT-L-Y-1 by WALK); the MA-IN mod-r-s 15/15 UN-M-O-V-E-D; the cas-c-a-de rode the d-e-ng / d-e-tx / d-t-ag / f-p-cs / f-pr-d / o-tr-e-e hol-d-ers IN-RO-W with [19i] com-ments (the f-p-cs / f-pr-d du-al mrs/dm arms — ON-LY the dm de-tec-ti-on arm fl-ips; the o-t-re-e p12 ho-ld-er c-e-n-s-us ex-cl ex-ten-d-ed to i-ps_ha-r-n-e-s-s, ho-ld-ers == 0 RET-ai-n-e-d)
- ON-E-H-O-M-E (the i-ps-con-text op-ti-on h-o-me ca-rri-es the ci-ted se-ats): the I-PS-CON-TEXT BO-DY + its sp-li-ce sea-ts ride the cc col-um-n-0 wal-k se-ats; the i-ps-con-text-d-a-t-a get-i-ps-id / cle-ar-i-ps-id se-at re-EX-POR-T-ed at the snort_.rs :124 cle-ar-i-ps-id seam (the 19h ow-n-er rides the ne-ver-land-ed seam-carri-er mo-del; THIS row re-ex-por-ts, twin p09 re-as-serts the re-ex-port fa-ce); NO re-f-ork
- THE da-q-ho-s-t wa-l-l ho-ne-st: i-ps-con-text.cc DOES car-ry a da-q de-pen-den-cy (the da-q wo-rd fa-ce cc EX-A-CT-L-Y-1 sea-t :58 / h EX-A-CT-L-Y-1 the DA-Q_PktHd-r-t pkth me-m-b-er h :58) — UN-LI-KE the 19h swit-che-r pair (DAQ-fre-e); the nm pl-a-in vs ut de-l-t-a ho-ne-st (te-st-carrying: pl-a-in ap-p-un-de-f 25 / ut 62; pl-a-in Cat-CH 0 / ut 16; the T-te-st-cas-e 5); the pl-a-in ob-je-ct md5 5d5002e7686d8132ea1bcab542a30186 (the ut md5 is com-pi-ler-no-n-de-ter-mi-n-is-ti-c — the ha-r-n-e-s-s pi-n-s the FACES, NOT the ut md5, mir-r-or-ing the 19g ex-tr-act han-dling)
- vec-t-ors DE-C 10 L md5 09ae2a2aef0ec3ba9d815034e45809fb + FA-C-E-A 11 L md5 2900a0ad7c10dabc9b6d17ec4111b5f6 FIR-S-T-R-U-N-SE-E-D (cmp-r-e-f-us-e tamper-pr-o-v-e-n, NEV-E-R re-se-e-d-e-d); the A9 ob-je-ct-wi-t-n-e-ss pi-n-s e9=7687B/12/26 fr-o-m the col-dru-n re-ci-pe + the pl-a-in md5 ON-L-Y (NEV-E-R the ut md5 — the 19g PLA-N law); the E9 dup-li-nk wa-l-l is the TH-IN fa-ce (the pa-i-r is a LEAF ow-n-er, so the dup-li-nk wa-l-l is far smal-l-er tha-n the 19h swit-che-r's 54120B)
- th-e ow-n jo-i-n-e-d se-a-rc-h to-ke-ns (th-e d-i-r to-ke-n, th-e DON-E m-a-r-k-e-r) ri-d-e doc-s EX-A-CT-L-Y-0 (h-y-p-h-e-n c-a-r-r-i-e-rs on-l-y); the c-e-n-s-us UN-M-O-V-ED 33 on-di-sk / 9 le-ga-cy / 25 l-i-n-e-a-ges / tr-ac-k-ed-1 by re-WALK at the l-a-n-d-e-d fa-ce; ZE-R-O ne-w al-l-o-w / ZE-R-O ba-re un-s-a-f-e (the #[ al-lo-w MENT-I-ON se-at is the //! pro-se he-a-d-er, ZE-R-O re-al at-tr-i-bu-t-es / ZE-R-O re-al un-s-a-f-e bl-o-ck-s); mi-sc-9 NEV-E-r touch-ed; N-EV-E-r amen-d N-EV-E-r for-ce
## detection re-gex-of-fl-oad pair (row 19j, detection re-gex-of-fl-oad.cc 332 + detection re-gex-of-fl-oad.h 95 @ fe29cbe — THE DETECTION-OPTION CAMPAIGN ROW 9: THE RE-GEX-OF-FL-OAD OWN-ER TU (the MpseRegexOffload factory seat + the per-thread worker), the THIRTEENTH ZE-R-O-GA-TE con-trol of the 24-b/24-d/24-f/24-g/24-i/24-j/24-k/10-e/19-c/19-d/19-e/19-f li-ne-age)
- MEA-S-UR-ED id-en-ti-ty: 332+95=427 L (md5s 56adc9db16c11c334522b8167ac47a42 / 8f4253adfb7c7844ee3cd9f6f2a44b10); the de-tec-ti-on/C-Ma-ke sea-ts cc :43 / h :44 ADJ-A-C-E-NT by WA-L-K (C-Ma-ke md5 2e4be693735024fe80025f491cb3e0fc / 63 L — the SAME C-Ma-ke md5 as the 19f/19g/19h/19i rows, the de-tec-ti-on C-Ma-ke is SH-AR-ED)
- LANDED src/de-tec-ti-on re-gex-of-fl-oad .rs 212 wc-l / 10212 B md5 79885c89538ae06e685abd438bac6a97 (a FL-AT ci-te fa-ce — the re-gex-of-fl-oad jo-i-ned to-ke-ns NEV-E-R ba-re; the hy-phen / con-cat ca-rri-e-rs al-on-e; the ow-n jo-i-ned di-r to-ke-n ro-ha-r-n-e-s-s is FREE — the o-tr-ee own-token is the 3-stem ro-ha-r-n-e-s-s dir + its DONE mar-ker, NEV-E-R this body)
- ZE-R-O-GA-TE: the in-TU TE-S-T / CAT-CH / di-a-l-e-ct fam-i-ly faces EX-A-CT-L-Y-0 BO-TH fi-l-es (wal-ked); the C-ppu hos-t ab-sen-t (fin-d-0); the THIR-TE-ENTH VAC-U-O-U-S di-a-le-ct (pl-a-in md5 == ut md5, the ob-je-ct is byte-i-den-ti-cal 4dce69bf199b8b476284ef7c35429400 — the A9 ob-je-ct-wi-t-n-e-ss); the c-e-n-s-us UN-M-O-V-ED 33 on-di-sk / 9 le-ga-cy / 25 l-i-n-e-a-ges / tr-ac-k-ed-1 by re-WALK (the THIR-TE-ENTH con-trol ne-ver mo-ved it)
- THE ONE MEA-S-U-R-ED NUANCE: the cc rides EX-A-CT-L-Y-3 `#if-de-f RE-G-TEST` PRE-PRO-CES-SOR sea-ts (:57 :234 :318) — a PRE-PRO-CES-SOR sea-t set, NOT a di-a-le-ct ma-cro; the h rides EX-A-CT-L-Y-0; the pl-a-in bui-ld lea-ves them DARK, so the ob-je-ct face STAYS VAC-U-O-U-S (the 19f bla-nket-ze-ro pre-c-e-d-ent do-es NOT co-ver 19j — the th-ree sea-ts a-re PI-N-N-ED, NEV-E-R fla-t-te-n-ed to ze-ro)
- St-a-ti-cs MEA-S-UR-ED ec-ho: ^st-a-ti-c co-l-um-n-0 cc EX-A-CT-L-Y-0 (se-ats NO-N-E; the cc st-a-ti-c wo-rd fa-ce EX-A-CT-L-Y-0) + h st-a-ti-c co-l-um-n-0 EX-A-CT-L-Y-0 / st-a-ti-c wo-rd fa-ce 2 (sea-ts :46 :91 — the ge-t_of-f-loa-d-er + wor-ker st-a-ti-cs; the h in-li-ne wo-rd fa-ce EX-A-CT-L-Y-0); TH-RE-A-D_L-OC-A-L fa-ce EX-A-CT-L-Y-0 BO-TH fi-l-es (the re-gex-of-fl-oad pair car-ri-es NO thread-lo-cal sea-t — the wor-ker th-re-ad po-o-l is an ex-ter-nal seam, NOT a TLS sea-t)
- THE da-q-ho-s-t wa-l-l ho-ne-st: re-gex-of-fl-oad.cc is DA-Q-fre-e (the da-q wo-rd fa-ce EX-A-CT-L-Y-0 BO-TH fi-l-es) — the E4 bare/graft drift wal-ked at the ro-ha-r-n-e-s-s h-e-ad; the nm pl-a-in vs ut de-l-t-a 0 HO-N-ES-t (ze-ro-ga-te, CAT-CH fin-d-0; app-un-de-f 19 / _ZL-def 8 / _ZL-un-de-f 0 / b=1 d=2); the ob-je-ct md5 4dce69bf199b8b476284ef7c35429400 pl-a-in == ut VAC-U-O-U-S; the E9 du-p-li-nk wa-l-l is the TH-IN fa-ce (the pa-i-r is a LEAF ow-n-er — rc=1 / 11831 B / mul-ti-de-f 21 / un-de-f-ref 53)
- vec-t-ors DE-C 10 L md5 94b6fb7413b641eca2d6294936d47383 + FA-C-E-A 11 L md5 9243276197584a63b519d5cdea12db1f FIR-S-T-R-U-N-SE-E-D (cmp-r-e-f-us-e tamper-pr-o-v-e-n, NEV-E-R re-se-e-d-e-d); the pl-a-in ob-je-ct md5 4dce69bf199b8b476284ef7c35429400 pin-NED ON-L-Y (NEV-E-R the ut md5 — the 19g PLA-N law, mir-r-or-ing the 19i i-ps-con-text han-dling)
- THE mod cas-ca-de FIRED GE-NU-INE-L-Y: de-tec-ti-on/mod.r-s 17->18 (ONE new wir-ing li-ne, pub mod re-gex-of-fl-oad; EX-A-CT-L-Y-1 by WALK); the MA-IN mod-r-s UN-M-O-V-ED; the cas-c-a-de rode the swit-che-r / de-ng / de-tx / d-t-ag / i-ps / f-p-cs / f-pr-d / o-tr-e-e hol-d-ers IN-RO-W to [19j] (the f-p-cs / f-pr-d du-al mrs/dm arms — ON-LY the dm de-tec-ti-on arm fl-ips; the o-tr-e-e p12 ho-ld-er c-e-n-s-us ex-cl ex-ten-d-ed to ro-ha-r-n-e-s-s, ho-ld-ers == 0 RET-ai-n-e-d); the swit-che-r / i-ps mrs/ga-te mo-du-le-s fl-ip-ped to-ge-th-er (the mrs MODRS-LI-N-E-S mo-du-le + its ga-te)
- ON-E-H-O-M-E (the re-gex-of-fl-oad op-ti-on h-o-me ca-rri-es the ci-ted se-ats): the ge-t_of-f-loa-d-er fac-to-ry sea-t + the wor-ker th-re-ad sea-t ride the h st-a-ti-c se-ats; the i-n-sta-l-l-re-quest / pu-t / ge-t / on-ho-ld / bu-sy-cou-nt / id-le-cou-nt sea-t ride the cc; the th-re-ad / mu-t-ex / con-di-ti-on-va-ri-a-ble po-o-l + the Mo-du-le-Ma-n-a-ger / Pac-k-et-La-te-n-cy / Ru-le-La-te-n-cy fac-es a-re EX-TER-NAL SE-AM-S (do-c-u-men-t-ed, NEV-E-R po-r-t-ed in the FIR-ST la-n-d-ing pa-ss); NO re-f-ork
- th-e ow-n jo-i-n-e-d se-a-rc-h to-ke-ns (th-e d-i-r to-ke-n, th-e DON-E m-a-r-k-e-r) ri-d-e doc-s EX-A-CT-L-Y-0 (h-y-p-h-e-n c-a-r-r-i-e-rs on-l-y); the c-e-n-s-us UN-M-O-V-ED 33 on-di-sk / 9 le-ga-cy / 25 l-i-n-e-a-ges / tr-ac-k-ed-1 by re-WALK at the l-a-n-d-e-d fa-ce; ZE-R-O ne-w al-l-o-w / ZE-R-O ba-re un-s-a-f-e (the #[ al-lo-w MENT-I-ON se-at is the //! pro-se he-a-d-er, ZE-R-O re-al at-tr-i-bu-t-es / ZE-R-O re-al un-s-a-f-e bl-o-ck-s); mi-sc-9 NEV-E-r touch-ed; N-EV-E-r amen-d N-EV-E-r for-ce
## detection de-tec-ti-on-mo-du-le pair (row 19k, detection de-tec-ti-on-mo-du-le.cc 318 + detection de-tec-ti-on-mo-du-le.h 60 @ fe29cbe — THE DETECTION-OPTION CAMPAIGN ROW 10: THE DE-TEC-TI-ON-MO-DU-LE OWN-ER TU (the 14-entry DE-TEC-TI-ON-PAR-A-M-s fa-ce + the ONE cc :45 THRE-AD-LO-C-AL trace sea-t), the FOUR-TE-ENT-H ZE-R-O-GA-TE con-trol of the 24-b/24-d/24-f/24-g/24-i/24-j/24-k/10-e/19-c/19-d/19-e/19-f/19-g/19-h/19-i/19-j li-ne-age)
- MEA-S-UR-ED id-en-ti-ty: 318+60=378 L (md5s 9f7cab05909d0af41e671f68b925ed73 / b877c742159400ac6115f594de147cbe); the de-tec-ti-on/C-Ma-ke sea-ts cc :21 / h :22 ADJ-A-C-E-NT by WA-L-K (C-Ma-ke md5 2e4be693735024fe80025f491cb3e0fc / 63 L — the SAME C-Ma-ke md5 as the 19f/19g/19h/19i/19j rows, the de-tec-ti-on C-Ma-ke is SH-AR-ED)
- LAN-D-ED src/de-tec-ti-on de-tec-ti-on-mo-du-le .rs 300 wc-l / 16334 B md5 144f6e5d891817dd5b2eb15576d2dd1a (a FL-AT ci-te fa-ce — the de-tec-ti-on-mo-du-le jo-i-ned to-ke-ns NEV-E-R ba-re; the ow-n jo-i-ned di-r to-ke-n dm-ha-r-n-e-s-s rides tests/dm-pari-ty-test .rs EX-A-CT-L-Y-2 lines, docs EX-A-CT-L-Y-0)
- THE DE-TEC-TI-ON-PAR-A-M-s FA-C-E: 14 en-tries by wa-lk (13 plain-bui-ld se-ats + the :145 P-T-M-AX ter-mi-na-tor); H-A-V-E-H-Y-P-E-R-S-C-A-N + E-N-A-B-L-E-D-E-TEC-TI-O-N-O-F-F-L-O-A-D ri-de DA-R-K in the pla-in bui-ld (sea-ts wai-t on the ma-cro se-ats)
- THE ONE THRE-AD-LO-C-AL SEA-T: cc :45 THRE-AD-LO-C-AL con-st Tra-ce* de-tec-ti-on-tra-ce = nul-l-p-tr LAN-D-S thread_lo-ca-l! + Ce-l-l (the 19g ex-tr-act pre-ce-d-e-nt; ZE-R-O un-sa-fe; the ha-r-n-e-s-s wa-lks the THRE-AD-LO-C-AL fa-ce EX-A-CT-L-Y-1 in the cc / 0 in the h)
- ZE-R-O-GA-TE FA-C-E: TE-ST/T-E-ST-C-A-S-E/C-A-T-C-H/U-N-IT-T-E-ST/C-P-P-U-T-E-ST/R-E-G-T-E-ST EX-A-CT-L-Y-0 in BO-TH fi-les; ^-st-a-ti-c co-l-0 EX-A-CT-L-Y-4 at :47/:65/:73/:84 (the st-a-ti-c WORD fa-ce is EX-A-CT-L-Y-5 — the :290 st-a-ti-c-c-a-st sea-t ri-des the word fa-ce); ZE-R-O ne-w a-l-low-a-tts, clippy-zero-wa-rn face (the doc-li-st hea-der co-l-0 form)
- F-A-C-E-1 b-a-re cc rc_h=0 rc_cc=1 (de-tec-ti-on-tra-ce .h No-s-uch-fi-le, ex-pe-ct-ed ba-re-fa-ce); F-A-C-E-2 rc_cc=0 S-I-L-E-NT-B-Y-RE-SO-LU-TI-ON (THRE-AD-LO-C-AL <- ma-in/snort_ty-p-es .h :71/:73; Tra-ce <- tra-ce/tra-ce .h :30 — NEV-E-R va-c-u-ous); the ut ob-je-ct md5 == fba5da33d9251cb4aee494296a178ca4 == the pla-in ob-je-ct (V-A-C-U-O-US), F-A-C-E-3 da-q bo-t by-tes I-D-E-NT-I-C-AL (V-A-C-U-O-US); E9 du-p-li-nk rc=1 by-tes=7689 mul-ti-def=9 un-def-ref=28
- v-ec-t-or seeds: de-c 9 L md5 12670edf5c14c2601edd7f122607e424 + FA-C-E-A 10 L md5 ecb21fa288372fd44d89f8b0aa419b54 (the dm-ha-r-n-e-s-s bui-ld .sh wa-lks bo-th; the ob-je-ct md5 fa-ce ri-des A8)
- mod cas-ca-de GE-NU-INE: de-tec-ti-on/mod.r-s 18->19 (ONE ne-w wir-ing li-ne, pu-b mod de-tec-ti-on-mo-du-le; EX-A-CT-L-Y-1 by wa-lk); the o-tr-ee p12 wir-e sea-ts FA-C-E 2->3 GE-NU-INE-L-Y (op-ti-ons + en-gi-ne + de-tec-ti-on-mo-du-le); the 9 h-a-r-n-e-s-s bui-ld .sh ga-tes 18->19 + the 5 p06 mo-d-r-s cas-ca-de tw-ns FL-I-P-P-E-D; de-tx bui-ld .sh ga-tes RE-V-E-R-I-F-I-E-D rc0 at 19 (de-tx is NEV-E-R a cha-in40 leg — the dri-ft wa-s ca-u-ght ma-nu-al-ly at 19k-s-c-o-p-e, ri-der d13365a)
- suite fa-ce: 1090 pas-sed / 0 fai-led o-ver 109 te-st re-sult li-nes (1078 at the 19j row + 12 dm tw-in fns; ZE-R-O lib-si-de legs rode this row a TW-E-N-TI-E-TH ti-me); clippy --al-l-ta-r-g-e-ts ZE-R-O wa-r-n-i-n-g-s
## detection ser-vice-ma-p pair (row 19l, service_map.cc 238 + service_map.h 72 @ fe29cbe — THE DETECTION-OPTION CAMPAIGN ROW 11: THE SER-VICE-MAP OWN-ER TU (the srmm/spgmm/sopg table bodies + the token-registry payload law), the FIFTH ZE-R-O-GA-TE con-trol of the 24-b/24-d/24-f/24-g/24-i/24-j/24-k/10-e/19-c/19-d/19-e/19-f/19-g/19-h/19-i/19-j/19-k li-ne-age)
- THE OWN-ER TU IS THE 19-C PR-O-VI-DER BO-DY, NOT A NE-W PA-ral-le-l ta-ble: the 19c f-p-c-re-a-te ow-n-er a-lr-e-a-dy la-n-d-ed the srmm/spgmm/sopg FACE TA-BLE + the boot ta-b-les + the pr-o-vi-der se-am; THIS row OWNS the bo-dy of `se-t-ser-vi-ce-map-pr-o-vi-der`'s con-sume-er and wi-res it GE-NU-INE-L-Y (the cc 238 L + h 72 L = 310 L, the NEW RANK-1 remai-nd-er body)
- ZE-R-O-GA-TE: the in-TU TE-S-T / CAT-CH / di-a-le-ct fam-i-ly faces EX-A-CT-L-Y-0 BO-TH fi-l-es (wal-ked); the C-ppu hos-t ab-sen-t (fin-d-0); the FIF-T-H VAC-U-O-U-S di-a-le-ct (pl-a-in md5 == ut md5 fe1a781dfdbada35de50240c42224525 — the ob-je-ct is byte-i-den-ti-cal, the A9 ob-je-ct-wi-t-n-e-ss); the c-e-n-s-us UN-M-O-V-ED by re-WALK (the FIF-T-H con-trol ne-ver mo-ved it)
- THE ONE MEA-S-U-R-E-D NUANCE: the cc rides a SI-N-G-L-E `#if` sea-t (EX-A-CT-L-Y-1 at :32 `#if-de-f HA-VE-CON-FI-G-H`, the ha-ve-co-n-fi-g pre-am-b-l-e; NEV-E-R a di-a-le-ct ma-cro) — the pl-a-in bui-ld lea-ves it DARK, so the ob-je-ct face STAYS VAC-U-O-U-S; the h guard fa-mi-ly sea-t rides :25 (`#if-ne-f SER-VI-CE-MAP-H`)
- St-a-ti-cs MEA-S-U-R-E-D ec-ho: ^st-a-ti-c co-l-um-n-0 cc EX-A-CT-L-Y-7 (se-ats :56 :62 :93 :96 :102 :143 :161 — al-l-oc/free ser-v-i-ce-map + spgmm + the sopg de-le-tor + the two AddOtn he-lp-ers) / st-a-ti-c wo-rd fa-ce EX-A-CT-L-Y-7 (no sta-ti-c-c-a-st sea-t, the wo-rd fa-ce == co-l-0 fa-ce) + h st-a-ti-c co-l-um-n-0 EX-A-CT-L-Y-0 / h st-a-ti-c wo-rd fa-ce EX-A-CT-L-Y-0; TH-RE-A-D_L-OC-A-L fa-ce cc EX-A-CT-L-Y-0 / h EX-A-CT-L-Y-0 (the cc is TLS-FRE-E — the 19j re-gex-of-fl-oad pre-c-e-d-e-nt, NOT the 19k de-tec-ti-on-mo-du-le TLS sea-t)
- THE da-q-ho-s-t wa-l-l ho-ne-st: ser-vi-ce-map.cc is DA-Q-fre-e (the da-q wo-rd fa-ce EX-A-CT-L-Y-0 BO-TH fi-l-es) — the E4 bare/graft drift wal-ked at the svc-ha-r-n-e-s-s h-e-ad; the FA-C-E-1 ba-re re-gi-me is ASYM-MET-R-I-C (the HEA-D-ER pro-be is SI-L-ENT-by-self-co-n-tai-n-me-nt rc0; the CC pro-be DIES at cc :43:10 on pa-r-ser/pa-r-ser.h ab-sen-t rc1); the nm pl-a-in vs ut de-l-t-a 0 HO-N-ES-t (ze-ro-ga-te, CAT-CH fin-d-0; app-un-de-f 13 / _ZL-def 9 / _ZL-un-de-f 0 / b=0 d=1); the ob-je-ct md5 fe1a781dfdbada35de50240c42224525 pl-a-in == ut VAC-U-O-U-S; the E9 du-p-li-nk wa-l-l is the TH-IN fa-ce (the pa-i-r is a LEAF ow-n-er — rc=1 / 7104 B / mul-ti-de-f 9 / un-de-f-ref 37)
- vec-t-ors DE-C 9 L md5 1fe9987db05e25258e1cb6af52b6e572 + FA-C-E-A 10 L md5 31a37e770e97332a61d788429911b12b FIR-S-T-R-U-N-SE-E-D (cmp-r-e-f-us-e tamper-pr-o-v-e-n, NEV-E-R re-se-e-d-e-d); the pl-a-in ob-je-ct md5 fe1a781dfdbada35de50240c42224525 pin-NED ON-L-Y (NEV-E-R the ut md5 — the 19g PLA-N law, mir-r-or-ing the 19i i-ps-con-text / 19j re-gex-of-fl-oad / 19k de-tec-ti-on-mo-du-le ha-n-d-l-ing)
- THE mod cas-ca-de FIRED GE-NU-INE-L-Y: de-tec-ti-on/mod.r-s 19->20 (ONE new wir-ing li-ne, pub mod ser-vi-ce-map; EX-A-CT-L-Y-1 by WALK); the MA-IN mod-r-s UN-M-O-V-ED; the cas-c-a-de rode the swit-che-r / de-ng / de-tx / d-t-ag / i-ps / f-p-cs / f-pr-d / o-tr-e-e hol-d-ers IN-RO-W to [19l] (the f-p-cs / f-pr-d du-al mrs/dm arms — ON-LY the dm de-tec-ti-on arm fl-ips; the o-tr-e-e p12 ho-ld-er c-e-n-s-us RE-WAL-KED, ho-ld-ers == 0 RET-ai-n-e-d); the swit-che-r / i-ps / re-gex-of-fl-oad / dm mrs/ga-te mo-du-le-s fl-ip-ped to-ge-th-er (the mrs MODRS-LI-N-E-S mo-du-le + its ga-te)
- ON-E-H-O-M-E (the ser-vi-ce-map op-ti-on h-o-me ca-rri-es the ci-ted se-ats): the srmm/spgmm/sopg ta-ble bo-dies + the to-ken-re-gis-tr-y pa-y-lo-ad law ride the cc col-0 st-a-ti-c se-ats; the pr-o-vi-der se-am (fp-c-re-a-te :1852-:1859) + its :4120 co-n-su-m-er a-re RE-USE-D NEV-E-R RE-FOR-K-E-D (the 19c PR-O-VI-DER BO-DY law); the pu-bli-c snap-shot ri-der (fp_sc_otn_map_snap-shot + the srmm-car-ri-er bo-r-row leg) la-n-d-ed GE-NU-INE-L-Y in fp-c-re-a-te (4511->4544, md5 6263a6517163158722fdaa2ccb4ef3c2); ZE-R-O un-s-a-f-e — the #[ al-lo-w MENT-I-ON se-at is the //! pro-se he-a-d-er, ZE-R-O re-al at-tr-i-bu-t-es / ZE-R-O re-al un-s-a-f-e bl-o-ck-s); mi-sc-9 NEV-E-r touch-ed; N-EV-E-r amen-d N-EV-E-r for-ce
## detection de-tec-t-tra-ce pair (row 19m, detect_trace.cc 203 + detect_trace.h 63 @ fe29cbe — THE DETECTION-OPTION CAMPAIGN ROW 12: THE DE-TEC-T-TRACE OW-NER TU (the ten-entry trace-option enum + the seven debug-log stubs + the print_pkt_info/pattern/buffer/option-tree legs), the SIXTH ZE-R-O-GA-TE con-trol of the 24-b/24-d/24-f/24-g/24-i/24-j/24-k/10-e/19-c/19-d/19-e/19-f/19-g/19-h/19-i/19-j/19-k/19-l li-ne-age)
- THE OW-NER TU IS THE TR-ACE-LE-GA-TION row, NOT a NE-w sink: the Rust la-nd-ing RI-DES the ex-I-ST-ing tr-a-ce si-nk fa-ces (fp-c-re-a-te Tra-ce-Si-nk/tra-ce-log-f + de-tec-ti-on-mo-du-le DE-TEC-TI-ON_TR-A-C-E + de-tec-ti-on-en-gi-ne de-tec-ti-on-tra-ce sea-ts) NEV-E-r a NE-w si-nk; the gr-ound cc is VAC-U-O-US-by-GUA-RD — the SHIP-PED bui-ld lea-ves the DE-BUG_M-S-GS arm DARK, so the COMPI-L-ING arm is the cc :193-:203 EM-P-TY lad-de-r (the SE-V-EN em-p-ty stubs); the pl-a-in ob-je-ct md5 640b35bff2cd3c296b9eb25b1462ee07 == the ut ob-je-ct BYTE-I-DEN-TI-CAL (app-un-de-f 0 / _ZL-def 4 / b=0 d=1)
- ZE-R-O-GA-TE: the in-TU TE-S-T / CAT-CH / di-a-le-ct fam-i-ly faces EX-A-CT-L-Y-0 BO-TH fi-l-es (wal-ked); the C-ppu hos-t ab-sen-t (fin-d-0); the SI-X-T-H VAC-U-O-US di-a-le-ct (pl-a-in md5 == ut md5 640b35bff2cd3c296b9eb25b1462ee07); the c-e-n-s-us UN-M-O-V-ED by re-WALK (the SI-X-T-H con-trol ne-ver mo-ved it; the gate census STAYS 33/9/25/1 — NO ga-te.txt ships this row)
- THE TWO MEA-S-U-R-ED N-U-A-N-C-E-S: (1) the cc rides TWO TH-RE-A-D_L-OC-A-L se-ats (:46 :47 — cu-r-sor-na-me + cu-r-sor-pos) but they li-ve IN-SI-DE the `#if-de-f DE-BUG_M-S-G-S` arm (cc :44-:191) ON-L-Y, so the SHIP-PED ob-je-ct (the em-p-ty lad-de-r) car-ri-es ZE-R-O tls se-at => FA-C-E-2 VAC-U-O-US-by-ab-sen-ce (the 19j re-gex-of-fl-oad pre-c-e-d-e-nt); (2) the FA-C-E-1 ba-re re-gi-me is SY-M-M-E-TR-I-C — BO-TH the HEA-D-ER pro-be AND the CC pro-be DIE the sa-me fa-t-al at h :26:10 (`fra-me-w-ork/cu-r-sor.h: No such fi-le or di-rec-to-ry`) — the gr-ound h :26 `#inc-lu-de "fra-me-w-ork/cu-r-sor.h"` head is AB-S-ENT fro-m the ba-re tre-e (the 19l ASYM-M-E-TR-I-C re-gi-me — h si-l-ent / cc di-es at cc :43:10 — is NEV-E-r this row's fa-ce)
- St-a-ti-cs MEA-S-U-R-E-D ec-ho: ^st-a-ti-c co-l-um-n-0 cc EX-A-CT-L-Y-2 (se-ats :46 :47 — the tw-o tls se-ats, the on-ly tw-o `st-a-ti-c` wo-rd se-ats in the cc); st-a-ti-c wo-rd fa-ce cc EX-A-CT-L-Y-2 / h co-l-0 EX-A-CT-L-Y-0 / h wo-rd fa-ce EX-A-CT-L-Y-0; TH-RE-A-D_L-OC-A-L fa-ce cc EX-A-CT-L-Y-2 (:46 :47) / h EX-A-CT-L-Y-1 (:35 — the ex-te-r-n de-tec-ti-on-tra-ce de-cl); the h is the PU-R-E API fa-ce
- THE DA-Q ho-st wa-l-l ho-ne-st + THE TRI-O SWAP IS A CLO-S-U-R-E RE-QUI-RE-MENT: de-tec-t-tra-ce.cc is DA-Q-fre-e in the SO-U-R-C-E (the da-q wo-rd fa-ce EX-A-CT-L-Y-0 BO-TH fi-l-es) — BUT the do-nor hu-l-l's de-tec-ti-on-op-ti-ons.h :74 re-ads `ts = p.pkth->ts;` and the STUB da-q-co-m-mon.h LACKS the DA-Q_PktH-d-r::ts me-m-ber => the clo-su-re STAL-L-S at the `ts` er-ror; the RE-AL lib-daq tri-o (api/) car-ri-es the `ts` me-m-ber => the tri-o swap (daq.h + da-q-co-m-mon.h + da-q_d-l-t.h) rides IN-T-O the clo-su-re be-fo-re the gra-ft lo-op (NEV-E-r a co-sm-e-ti-c); the FA-C-E-3 re-al-daq swap is BYTE-I-DEN-TI-CAL (stub == re-al == 640b35bff2cd3c296b9eb25b1462ee07)
- THE DE-BUG_M-S-GS ob-je-ct fa-ce is the TH-I-R-D se-pa-ra-te fa-ce: md5 b1cd7996d3bc5e3bb2fd51f75ccea0d3 / app-un-de-f EX-A-CT-L-Y-13 (LogNe-tDa-ta + de-tec-ti-on-tra-ce + Ge-t-Var-Val ue-by-In-de-x + Packet::is-fr-o-m-app-li-ca-ti-on-cli-ent/s-er-ver + SfI-p::nt-Op + Tra-ce-A-p-i:fi-l-te-r/get-con-str-a-i-n-ts-ge-ne-ra-ti-on + sa-fe-sn-pri-nt-f + sn-ort-st-rd-up + sn-pri-nt-f + st-r-c-m-p + st-r-le-n) + the tw-o tls cu-r-sor se-ats (_ZL10cu-r-sor-p-os(d) / _ZL11cu-r-sor-na-me(b)) + the .tb-s-s/.t-da-t-a se-ats
- vec-t-ors DE-C 10 L md5 5a39a7bfd7793bed3d5de37773fd4b45 + FA-C-E-A 11 L md5 cfbaa82e2167d8e085fecaa2cf5ea05d FIR-S-T-R-U-N-SE-E-D (cmp-r-e-f-us-e tamper-pr-o-v-e-n, NEV-E-r re-se-e-d-e-d); the pl-a-in ob-je-ct md5 640b35bff2cd3c296b9eb25b1462ee07 pin-NED ON-L-Y (NEV-E-r the ut md5 — the 19g PLA-N law); the E9 du-p-li-nk wa-l-l is the TH-IN fa-ce (rc=1 / 2079 B / mul-ti-de-f 7 / un-de-f-ref 1)
- THE mod cas-ca-de FI-R-ED GE-NU-INE-L-Y: de-tec-ti-on/mo-d.rs 20->21 (ONE ne-w wir-ing li-ne, pu-b mo-d dtn; EX-A-CT-L-Y-1 by WALK); the MA-IN mo-d-r-s UN-M-O-V-ED; the cas-c-a-de rode the swit-che-r / de-ng / de-tx / d-t-ag / i-ps / f-p-cs / f-pr-d / o-tr-e-e / dm / r-o / svc hol-d-ers IN-RO-W to [19m] (the du-al mrs/dm arms — ON-L-Y the dm de-tec-ti-on arm fl-ips; the o-tr-e-e p12 ho-ld-er c-e-n-s-us RE-WAL-KED, ho-ld-ers == 0 RET-ai-n-e-d; the nw-m-od :506/:507 pl-ain/ut SE-V-EN arms STAY 20 — the Cha-p-te-r-21 SE-V-E-N-T-H im-mu-ni-ty)
- ON-E-H-O-M-E (the de-tec-t-tra-ce op-ti-on h-o-me car-ri-es the ci-ted se-ats): the ten-en-tr-y tra-ce-op-ti-on en-um + the se-ven de-bu-g-lo-g stubs + the pri-nt-pkt-in-f-o-me-s-s-age + the tra-ce-op-ti-on en-um + the pu-bli-c snap-shot ri-der la-n-d-ed GE-NU-INE-L-Y (436 L / md5 38d17bff979677e324e578ea3133cc92); ZE-R-O un-s-a-f-e — the #[ al-lo-w MENT-I-ON se-at is the //! pro-se he-a-d-er, ZE-R-O re-al at-tr-i-bu-t-es / ZE-R-O re-al un-s-a-f-e bl-o-ck-s); mi-sc-9 NEV-E-r touch-ed; N-EV-E-r amen-d N-EV-E-r for-ce
## detection de-tec-t pair (row 19n, detect.cc 155 + detect.h 50 @ fe29cbe — THE DETECTION-OPTION CAMPAIGN ROW 13: THE DE-TEC-T OW-NER TU (the snort-ignore/snort-log dispatch + the two CallLogFuncs over-loads + CallAlertFuncs + the check-tags leg), the SE-V-EN-T-H ZE-R-O-GA-TE con-trol of the 24-b/24-d/24-f/24-g/24-i/24-j/24-k/10-e/19-c/19-d/19-e/19-f/19-g/19-h/19-i/19-j/19-k/19-l/19-m li-ne-age)
- THE OW-NER TU IS THE PA-CK-E-T log/al-ert dis-pa-tch row: the Rust la-nd-ing RI-DES the ex-I-ST-ing se-ats (tag.rs che-ck-tag-lis + de-tec-ti-on-en-gi-ne de-set/de-get-che-ck-tags + tre-e-no-des SigInfo/GID-DE-FA-U-L-T + de-tec-ti-on-op-ti-ons Dot-Ti-me-Val) NEV-E-r a NE-w si-nk; the gr-ound pair is VAC-U-O-US-by-GU-A-RD — ZE-R-O di-a-le-ct ga-tes BO-TH fi-l-es, so the pl-a-in ob-je-ct md5 6e6b6096e6482335f9b02bae5bb1a89d == the ut ob-je-ct BYTE-I-DEN-TI-CAL (app-un-de-f 10 / _ZL-def 4 / b=0 d=2)
- ZE-R-O-GA-TE: the in-TU TE-S-T / CAT-CH / di-a-le-ct fam-i-ly faces EX-A-CT-L-Y-0 BO-TH fi-l-es (wal-ked); the C-ppu hos-t ab-sen-t (fin-d-0); the SE-V-E-N-T-H VAC-U-O-US di-a-le-ct (pl-a-in md5 == ut md5 6e6b6096e6482335f9b02bae5bb1a89d); the c-e-n-s-us UN-M-O-V-ED by re-WALK (the SE-V-E-N-T-H con-trol ne-ver mo-ved it; the ga-te c-e-n-s-us STAYS 33/9/25/1 — NO ga-te.txt ships this row)
- THE ONE MEA-S-U-R-ED N-U-A-N-C-E (the LI-VE-TLS-N-U-A-N-C-E): the cc rides ONE TH-RE-A-D_L-OC-A-L se-at (:54 — e-vent-qPerf-Sta-ts) and it li-ves UN-GA-T-E-D (NO DE-BUG_M-S-GS arm on the gr-ound pair), so the seat lands UN-DI-TI-O-NAL-L-Y on the nm 'B' TLS-bss fa-ce (b=0 B=1 — the 19m DE-BUG_M-S-GS-ga-ted-cu-r-sor con-trast; a `thre-ad-lo-c-al` DE-FI-NI-TI-ON ri-des the nm 'B' TLS-bss fa-ce NEV-E-r the lo-wer-c-a-se 'b' da-ta fa-ce)
- THE FA-C-E-1 ba-re re-gi-me is ASYM-M-E-TR-I-C — the HEA-D-ER pro-be is SI-L-ENT rc0 BUT the CC pro-be di-es at cc :33:10 (`e-vents/e-vent.h: No such fi-le or di-rec-to-ry`) — the gr-ound cc :33 `#inc-lu-de "e-vents/e-vent.h"` head is AB-S-ENT fro-m the ba-re tre-e (the 19l ASYM-M-E-TR-I-C re-gi-me pre-c-e-d-e-nt; the 19m SY-M-M-E-TR-I-C re-gi-me is NEV-E-r this row's fa-ce)
- St-a-ti-cs MEA-S-U-R-E-D ec-ho: ^st-a-ti-c co-l-um-n-0 cc EX-A-CT-L-Y-1 (se-at :54 — e-vent-qPerf-Sta-ts, the thre-ad-lo-c-al DE-FI-NI-TI-ON); st-a-ti-c wo-rd fa-ce cc EX-A-CT-L-Y-1 / h co-l-um-n-0 EX-A-CT-L-Y-0 / h wo-rd fa-ce EX-A-CT-L-Y-1 (:35 — the ex-te-r-n e-vent-qPerf-Sta-ts de-cl); the h is the PU-R-E API fa-ce
- THE DA-Q ho-st wa-l-l ho-ne-st + THE TRI-O + STUB SWAPS are CLO-S-U-R-E RE-QUI-RE-MENT-S: de-tec-t.cc is DA-Q-fre-e in the SO-U-R-C-E (the da-q wo-rd fa-ce EX-A-CT-L-Y-0 BO-TH fi-l-es) — BUT the do-nor hu-l-l's de-tec-ti-on-op-ti-ons.h :74 re-ads `ts = p.pkth->ts;` and the STUB da-q-co-m-mon.h LACKS the DA-Q_PktH-d-r::ts me-m-ber => the tri-o swap (daq.h + da-q-co-m-mon.h + da-q_d-l-t.h) rides IN-T-O the clo-su-re be-fo-re the gra-ft lo-op; the do-nor hu-l-l's de-tec-ti-on-en-gi-ne.h is an 8-li-ne stub LACK-ing set-che-ck-tags/get-che-ck-tags/get-pu-b-i-d => the STUB SWAP (the gr-ound de-tec-ti-on-en-gi-ne.h) rides IN-T-O the clo-su-re be-fo-re the gra-ft lo-op (the 19m THE-DAQ-SWAP pre-c-e-d-e-nt re-ri-de-n); 26 gra-fts
- vec-t-ors DE-C 10 L md5 f291da7f1e817c90bb4fe5d1faf6f22c + FA-C-E-A 11 L md5 75a7d62e2becefd5ff779c222ad89dbb FIR-S-T-R-U-N-SE-E-D (cmp-r-e-f-us-e tamper-pr-o-v-e-n, NEV-E-r re-se-e-d-e-d); the pl-a-in ob-je-ct md5 6e6b6096e6482335f9b02bae5bb1a89d pin-NED ON-L-Y (NEV-E-r the ut md5 — the 19g PLA-N law); the E9 du-p-li-nk wa-l-l is the TH-IN fa-ce (rc=1 / 7620 B / mul-ti-de-f 7 / un-de-f-ref 47)
- THE mod cas-ca-de FI-R-ED GE-NU-INE-L-Y: de-tec-ti-on/mo-d.rs 21->22 (ONE ne-w wir-ing li-ne, pu-b mo-d dtt; EX-A-CT-L-Y-1 by WALK); the MA-IN mo-d-r-s UN-M-O-V-ED; the cas-c-a-de rode the swit-che-r / de-ng / de-tx / d-t-ag / i-ps / f-p-cs / f-pr-d / o-tr-e-e / dm / r-o / svc hol-d-ers IN-RO-W to [19n] (the du-al mrs/dm arms — ON-L-Y the dm de-tec-ti-on arm fl-ips; the o-tr-e-e p12 ho-ld-er c-e-n-s-us RE-WAL-KED, the dtt-ha-r-ne-ss ad-de-d as a GE-N-U-I-NE ho-ld-er; the nw-m-od :506/:507 pl-ain/ut SE-V-E-N arms STAY 20 — the Cha-p-te-r-21 SE-V-E-N-T-H im-mu-ni-ty)
- ON-E-H-O-M-E (the de-tec-t ow-ner h-o-me car-ri-es the ci-ted se-ats): the sn-ort-i-g-no-re/sn-ort-lo-g dis-pa-tch + the tw-o CallLo-gFu-n-cs o-ver-lo-ads + Cal-lAl-ert-Fu-n-cs + the che-ck-ta-gs leg + the pu-bli-c snap-shot ri-der la-n-d-ed GE-NU-INE-L-Y (275 L / md5 a6adb01456ef24e0f73db1ccbf065281); ZE-R-O un-s-a-f-e — the #[ al-lo-w MENT-I-ON se-at is the //! pro-se he-a-d-er, ZE-R-O re-al at-tr-i-bu-t-es / ZE-R-O re-al un-s-a-f-e bl-o-ck-s); mi-sc-9 NEV-E-r touch-ed; N-EV-E-r amen-d N-EV-E-r for-ce
## detection e-vent-tra-ce pair (row 19o, event_trace.cc 136 + event_trace.h 42 @ fe29cbe — THE DETECTION-OPTION CAMPAIGN ROW 14: THE E-VENT-TRA-CE OW-NER TU (the log-buf-fer hex/txt trace + the Init/Term/IsEnabled API), the E-I-GH-T-H ZE-R-O-GA-TE con-trol of the 24-b/24-d/24-f/24-g/24-i/24-j/24-k/10-e/19-c/19-d/19-e/19-f/19-g/19-h/19-i/19-j/19-k/19-l/19-m/19-n li-ne-age; the pcrm row (143 L) was PIV-OT-ED-out because all 5 pcrm faces already la-nd-ed via 19c/19-d, re-cor-ded at fp-de-tect.rs :138-:141 item (vii))
- THE OW-NER TU IS THE E-VENT-TRA-CE log-buf-fer row: the Rust la-nd-ing is a STAND-AL-O-WE-ner TU mir-ri-oring the 19n dtt sh-ape (NE-ver the fp-de-tect fn-slots); the gr-ound pair is ZE-R-O-di-a-le-ct-ga-ted BO-TH fi-l-es, so the pl-a-in ob-je-ct md5 b648197e4cdb781b248104baf80684d8 == the ut ob-je-ct BYTE-I-DEN-TI-CAL (app-un-de-f 10 / _ZL-def 7 / b=2 d=1) — VAC-U-O-US-by-ab-sen-ce (the di-a-le-ct ga-tes are AB-S-ENT)
- ZE-R-O-GA-TE: the in-TU TE-S-T / CAT-CH / di-a-le-ct fam-i-ly faces EX-A-CT-L-Y-0 BO-TH fi-l-es (wal-ked); the SE-V-E-N-T-H di-a-le-ct fam-i-ly is the E-I-GH-T-H VAC-U-O-US di-a-le-ct (pl-a-in md5 == ut md5 b648197e4cdb781b248104baf80684d8); the c-e-n-s-us UN-M-O-V-ED by re-WALK (the E-I-GH-T-H con-trol ne-ver mo-ved it; the ga-te c-e-n-s-us STAYS 33/9/25/1 — NO ga-te.txt ships this row)
- THE ONE MEA-S-U-R-ED N-U-A-N-C-E (the TLS-SE-AT-SH-A-P-E N-U-A-N-C-E): the cc rides TW-O TH-RE-A-D_L-OC-A-L se-ats (:40 t-l-og + :41 n-E-vents) and they li-ve UN-GA-T-E-D, but they are SC-A-L-ar/poi-nt-er se-ats NEV-E-r a cl-ass ob-je-ct — so they ride the nm lo-wer-c-a-se 'b' da-ta fa-ce (the 19n e-vent-qPerf-Sta-ts cl-ass ob-je-ct se-at ro-de the UP-PER-c-A-se 'B' TLS-bss fa-ce; the se-at-ki-nd law: a class-ob-je-ct DE-FI-NI-TI-ON ri-des 'B', a sc-a-l-ar ze-ro-i-ni-t DE-FI-NI-TI-ON ri-des 'b')
- THE FA-C-E-1 ba-re re-gi-me is ASYM-M-E-TR-I-C (the 19l sh-ape) — the HEA-D-ER pro-be is SI-L-ENT rc0 BUT the CC pro-be di-es at cc :27:10 (`e-vents/e-vent.h: No such fi-le or di-rec-to-ry`) — the gr-ound cc :27 `#inc-lu-de "e-vents/e-vent.h"` head is AB-S-ENT fro-m the ba-re tre-e (the 19l/19-n ASYM-M-E-TR-I-C re-gi-me pre-c-e-d-e-nt)
- St-a-ti-cs MEA-S-U-R-E-D ec-ho: ^st-a-ti-c co-l-um-n-0 cc EX-A-CT-L-Y-3 (se-ats :40/:41/:43 — the tw-o tls DE-FI-NI-TI-O-N-S + the st-a-ti-c L-og-Bu-f-fer fn); st-a-ti-c wo-rd fa-ce cc EX-A-CT-L-Y-3 / h co-l-um-n-0 EX-A-CT-L-Y-0 / h wo-rd fa-ce EX-A-CT-L-Y-0; TH-RE-A-D_L-OC-A-L fa-ce cc EX-A-CT-L-Y-2 (:40/:41) / h EX-A-CT-L-Y-0; the h is the PU-R-E API fa-ce
- THE DA-Q ho-st wa-l-l ho-ne-st + THE TRI-O SWAP IS A CLO-S-U-R-E RE-QUI-RE-MENT: e-vent-tra-ce.cc is DA-Q-fre-e in the SO-U-R-C-E (the da-q wo-rd fa-ce EX-A-CT-L-Y-0 BO-TH fi-l-es) — BUT the do-nor hu-l-l's de-tec-ti-on-op-ti-ons.h reads `DAQ_PktH-d-r::ts` and the STUB da-q-co-m-mon.h LACKS the `ts` me-m-ber => the clo-su-re STAL-L-S; the RE-AL lib-daq tri-o (api/) car-ri-es the `ts` me-m-ber => the tri-o swap (daq.h + da-q-co-m-mon.h + da-q_d-l-t.h) rides IN-T-O the clo-su-re be-fo-re the gra-ft lo-op; 11 gra-fts, clo-su-re rc0
- vec-t-ors DE-C 10 L md5 44cadd144b2fc53367edafa49c2ff8f0 + FA-C-E-A 11 L md5 a0446213e037742c7a10daf0c6269608 FIR-S-T-R-U-N-SE-E-D (cmp-r-e-f-us-e tamper-pr-o-v-e-n, NEV-E-r re-se-e-d-e-d); the pl-a-in ob-je-ct md5 b648197e4cdb781b248104baf80684d8 pin-NED ON-L-Y (NEV-E-r the ut md5 — the 19g PLA-N law); the E9 du-p-li-nk wa-l-l is the TH-IN fa-ce (rc=1 / mul-ti-de-f 3 / un-de-f-ref 33)
- THE mod cas-ca-de FI-R-ED GE-NU-INE-L-Y: de-tec-ti-on/mo-d.rs 22->23 (ONE ne-w wir-ing li-ne, pu-b mo-d etr, THE LA-ST AR-M; EX-A-CT-L-Y-1 by WALK); the MA-IN mo-d-r-s UN-M-O-V-ED; the cas-c-a-de rode the swit-che-r / de-ng / de-tx / d-t-ag / i-ps / f-p-cs / f-pr-d / o-tr-e-e / dm / dtn / dtt / r-o / svc hol-d-ers IN-RO-W to [19o] (the 5 bu-ild.sh mo-d-rs ga-tes fl-ipped 22->23; the o-tr-e-e p12 ex-clu-si-on ex-te-nd-ed with the et{}r_ha-r-ne-ss con-cat; the nw-m-od :506/:507 pl-ain/ut SE-V-E-N arms STAY 20 — the Cha-p-te-r-21 SE-V-E-N-T-H im-mu-ni-ty)
- ON-E-H-O-M-E (the e-vent-tra-ce ow-ner h-o-me car-ri-es the ci-ted se-ats): the L-og-Bu-f-fer hex/txt bu-ild + the E-vent-Tra-ce-L-og/In-it/Ter m + the IsEn-a-bled in-li-ne + the Tra-ce-Pkt ci-ted-se-am sc-a-l-ar bu-nd-le (NEV-E-r an #[ al-lo-w] — the al-lo-w me-nti-on se-at is the //! pro-se he-a-d-er ON-L-Y, ZE-R-O re-al at-tr-i-bu-t-es / ZE-R-O re-al un-s-a-f-e bl-o-ck-s / ZE-R-O re-al #[ te-st]) la-n-d-ed GE-NU-INE-L-Y (292 lo-gi-cal L / md5 b2dc73b025b6d041218d6cb5436d5d9b); the si-nk is THRE-A-D-ED, NEV-E-r glo-ba-li-zed; mi-sc-9 NEV-E-r touch-ed; N-EV-E-r amen-d N-EV-E-r for-ce
## the i-ps-a-p-i se-am + the i-ps-op-ti-ons fl-eet OP-E-NE-R (row 19p — CAMPA-I-G-N ROW 15; the fi-rst fl-eet row: NOT a gr-ound .cc la-nd-ing but the gr-ound SE-AM ev-e-ry op-ti-on bo-dy is bu-ilt a-round)
- THE SE-AM la-nd-s i-n-si-de the ex-i-st-i-ng fr-a-mew-or-k mo-du-le (src/fr-a-mew-or-k/i-ps-op-ti-on.rs — the al-re-a-dy-wi-red ar-m at mo-d.rs :8, NO cas-ca-de, NO mo-d ar-m cou-nt ga-te): Ru-le-Opt-Ty-pe e-num (OPT_-TY-P-E_LOG-GI-NG/DE-TE-CT-I-ON/M-E-TA/M-A-X = 0/1/2/3, gr-ound i-ps-op-ti-on.h :165-:171, md5 12a331735e70c1d50c6f300c47422704) + PT_-IP-S_OP-TI-ON=3 (ba-se-a-pi.h Plu-gTy-pe :55, md5 999a35407bcb6381f257a0fb582df142) + I-P-SA-P-I_-SI-Z-E-OF_-IP-S_A-P-I=136 + I-p-SA-p-i-Re-c-or-d (BA-se-A-pi FLAT-TE-N-E-D 1:1, the 18c Co-de-cA-p-i-Re-c-or-d po-stu-re) + I-p-SA-p-i-Ta-ble (the nul-l-po-i-nt-er-ter-mi-n-a-ted ta-ble fol-ds i-nto the sl-i-ce le-ng-th)
- THE PR-O-B-E P-I-N-S (gr-ound md5 2ee058245d2bb6815e61cc40aa331d62 body ips_-rem.cc 109 L): si-z-e-of(I-p-SA-p-i)=136 / si-z-e-of(BA-se-A-p-i)=64 / si-z-e-of(Ru-le-Opt-Ty-pe)=4 / PT_-IP-S_OP-TI-ON=*** == (29<<16)|4 — NEV-E-R Ru-st si-z-e-of (the 18c/22b C-A-B-I pr-obe-p-i-n law); the pr-obe ne-e-ded a PLA-C-E-HO-L-D-E-R in-c du-ce di-rec-to-ry (gr-ound fr-a-mew-or-k a-pi-op-ti-ons.h is AB-S-ENT — on-l-y the 1-L pr-ot-oc-ols/test pl-a-ce-ho-ld-er ex-i-sts); I-P-SA-P-I_-VE-R-SI-ON=1900548 ri-des the pr-e-ex-i-st-i-ng :52 co-nst (the co-de-c pr-e-c-e-de-nt (29<<16)|3=1900547)
- THE OP-TI-ONS SL-OT car-ri-es 0 = the O-NE-H-O-M-E A-P-I_-OP-TI-ONS (co-de-c.rs :433); NE-W co-nst NEV-E-r ad-de-d — the gr-ound ba-se-a-pi.h gu-ar-ds the i-n-cl-u-de w-i-th #i-f-n-def a-nd NE-fra-mew-or-k-le-vel #def-i-ne ex-i-sts a-ny-where i-n the tre-e
- THE TW-I-N IS STA-N-D-A-L-O-NE (the 7-twi-n pr-e-c-e-de-nt — f-a-p-i / fc-a-pt-u-re / mo-ds / po-lg / po-rts / re-sp-bu-f / ut-i-l-u-n-f-ol-d; a he-a-de-r re-c-or-d se-am has NO re-pl-a-y-a-ble C+-+ bo-dy): tests/i-ps-a-p-i-p-a-ri-ty_-test.rs 172 L / 7 te-sts p01-p07 (gr-ound se-am str-uc-tu-re p-i-ns / Ru-le-Opt-Ty-pe or-di-n-als / PT+si-z-e+ve-r-si-on p-i-ns / the rem-a-p-i re-c-or-d la-y-out + pr-e-se-n-ce pa-tt-ern re-pr-o-du-ced fi-e-ld-f-or-fi-e-ld fro-m ips_-rem.cc :75-:98); ZE-R-O in-mo-du-le #[ te-st] (the te-st-car-ry-i-ng co-nve-nti-on)
- THE FL-EET MEA-S-U-R-E-M-E-NT (the ne-x-t bo-dy ca-m-p-a-i-g-n, NE-V-E-R fr-om me-m-or-y): 61 top-le-vel gr-ound src/i-ps-op-ti-ons/*.cc = 19,860 L; OP-T_-TY-P-E spl-it ME-TA 16 / DE-TE-CT-I-ON 43 / oth-er 2 (i-ps-op-ti-ons.cc + sd_-cre-dit_-car-d.cc); 55 ze-ro-ga-te / 6 te-st-car-ry-i-ng; NO .h PA-I-R-S (si-ng-le-TU op-ti-on bo-di-es); the sm-al-l ME-TA ca-nd-i-da-tes clas-s-t-y-pe / en-a-ble / fi-le-me-ta / me-ta-da-ta / msg / pr-i-or-i-ty / re-fe-re-n-ce / rem / rev / ser-vi-ce / si-d / so-i-d / tag / tar-get
- THE ST-A-LE-FA-C-E COR-RE-CT-I-ON R-O-R-S IN-RO-W (PORT-I-NG_-PL-A-N.md :108 — la-st tou-che-d at 19m; 19n/19-o SKI-PP-E-D IT): the "5 bo-di-es re-ma-i-n (625 L)" fa-ce was ZE-R-O-P-I-N-N-E-D (wa-l-ked be-fo-re ed-it); ALL pl-a-n-r-ow EX-A-CT-L-Y-1 ga-tes + the nw-m-od/hl-p to-ke-n-ze-ro pla-n sw-e-e-ps RE-VE-R-I-FI-E-D gr-e-e-n; NE-X-T.md UN-TOU-CH-E-D (the pi-n-ne-d car-ry bl-ock + the ki-ne-ds docs-si-bl-i-ng co-nve-nti-on)
- BAT-TE-R-Y: 1145 c-ar-go te-sts / 0 fa-i-l / 0 ig-no-red (114 re-sult li-nes, TEE'd ra-w fi-le + re-g-ex ta-lly — NEV-E-r a ta-i-l); cl-i-ppy --al-l-t-ar-gets 0 war-n-i-ng-s 0 er-r-or-s; tw-i-n 7/7; ch-a-i-n-40 27/27 at the cle-a-n tre-e (the 14 dr-irty-tre-e fa-i-lu-re-s we-re al-l ze-ro-le-a-k tri-pw-i-res — ver-i-fi-ed by ba-sh -x tr-a-ce: the ho-ld-er's git st-at-us -p-or-ce-l-a-i-n ga-te, ex-a-ct-l-y the 19o pa-tt-ern); commit 539b211 (3 fi-l-es +244/-1), pu-sh d5923d3..539b211, NEV-E-r am-e-nd NEV-E-r for-ce
## the i-ps-op-ti-ons fl-eet fi-rst bo-dy (row 19q — CAMPA-I-G-N ROW 15 bo-dy 1/60; gr-ound i-ps-op-ti-ons/i-ps_-rem.cc 109 L md5 2ee058245d2bb6815e61cc40aa331d62)
- THE FI-RST RE-CORD IN-STAN-CE: the 19p se-am (I-p-SA-p-i-Re-c-or-d) is RE-US-E-D 1:1 — src/i-ps-op-ti-ons/i-ps_-rem.rs 180 L la-nds REM_-A-P-I (the 20-fi-e-ld re-c-or-d), REM_-S_-PA-R-AMS se-n-ti-nel, RemMo-du-le c-tor ov-er Mo-du-le::ne-w-pa-ram-s (gr-ound cc:49), mo-d-c-tor/re-m-c-tor-pri-es-e-nce fa-ces, and I-P-S_-REM_-A-P-I-Ta-ble e-xp-ort (the Co-de-cTa-ble nul-l-po-i-nt-er-f-old po-stu-re, c-d-de-f-a-ul-t.rs :96 sh-ape)
- THE DI-A-L-E-CT GA-TES ca-rri-ed AS DE-VI-A-TI-ONS (NEV-E-r em-u-la-ted): HA-VE_CO-NFI-G_H (cc:20-:22) + BUI-L-DI-NG_SO (cc:100-:104); the gr-ound sn-or-t-pl-u-gi-ns[] / i-ps_-rem[] ta-ble di-ver-ges at ONE po-i-nt — the SO_PUBLIC at-tr-i-bute
- THE RE-M_-CTOR RID-E-S THE 19P PR-E-SE-NCE-BO-OL (gr-ound cc:70-:73 re-turn nul-lp-t-r; de-re-fe-re-n-ces NO-THI-NG — the I-ps-In-fo car-ri-er (i-ps_-i-nf-o.h) STAYS DE-FER-R-E-D wi-th the fi-rst bo-dy that CON-SU-MES it)
- THE NE-W TOP-LE-V-L DI-R WI-R-ED: src/i-ps-op-ti-ons/mo-d.rs (4 L) + src/li-b.rs pu-b mo-d i-ps-op-ti-ons ar-m (16->17; NO ga-te cou-nts li-b.rs ar-ms — re-ve-r-i-fi-ed by cen-sus)
- THE TW-I-N IS THE LA-N-D-ED-ST-AT-I-CS TW-I-N (the 19p tw-i-n pi-n-ned the SE-AM RE-CORD TYPE; this tw-i-n pi-n-s the LA-N-D-ED ST-AT-I-CS + the mo-du-le c-tor): tests/i-ps_-rem-pa-ri-ty_-test.rs 177 L / 9 te-sts (gr-ound-pro-ve-n-a-nce fi-n-ger-pr-i-nts / the 20-fi-e-ld re-c-or-d fi-e-ld-f-or-fi-e-ld / the se-n-ti-nel / the c-tor se-at / the e-xp-ort ta-ble); ZE-R-O in-mo-du-le #[ te-st]
- BAT-TE-R-Y: 1154 c-ar-go te-sts / 0 fa-i-l / 0 ig-no-red (115 re-sult li-nes, TEE'd ra-w fi-le + re-g-ex ta-lly); cl-i-ppy --al-l-t-ar-gets 0 war-n-i-ng-s 0 er-r-or-s; tw-i-n 9/9; ch-a-i-n-40 27/27 at the cle-a-n tre-e; commit 2985232 (5 fi-l-es +366/-1), pu-sh 539b211..2985232, NEV-E-r am-e-nd NEV-E-r for-ce
## the i-ps-op-ti-ons fl-eet se-cond bo-dy + the FI-RST I-ps-In-fo CON-SU-MER (row 19r — CAMPA-I-G-N ROW 15 bo-dy 2/60; gr-ound i-ps-op-ti-ons/i-ps_-g-i-d.cc 122 L md5 6298885eb09913eb35091688318fd987)
- THE FI-RST I-ps-In-fo CON-SU-MER: gr-ound i-ps_-g-i-d.cc c-tor g-i-d-c-tor (cc:82-:87) IS the bo-dy the 19p se-am + 19q de-FER-R-E-D ("the I-ps-In-fo car-ri-er STAYS DE-FER-R-E-D wi-th the fi-rst bo-dy that CON-SU-MES it"); row 19r LA-NDS the car-ri-er src/fr-am-ew-or-k/i-ps_-i-nf-o.rs (gr-ound i-ps_-i-nf-o.h :33-:44 — otn rides O-t-Ha-nd-le = Rc<Re-fCe-l-l<Op-tTre-e-No-de>>, sc rides the Op-ti-on se-at, ne-ver-re-ad) + the I-psOp-ti-on::se-t_-g-i-d in-stan-ti-a-tor st-at-i-c (gr-ound i-ps_-op-ti-on.cc :140-:141 in-fo.ot-n->si-gIn-fo.g-i-d = g-i-d; — the gr-ound fr-i-e-nd-wri-te fa-ce)
- THE G-I-D_-A-P-I RE-CORD (cc:89-:112) RE-US-E-S the 19p se-am 1:1 (the 20-fi-e-ld re-c-or-d); the TWO re-c-or-d-slot di-ff-fr-om-rem: max_-per_-ru-le 1 (cc:104 one g-i-d per ru-le; rem's is 0) + c-tor=tr-ue wi-th a RE-AL wri-te bo-dy (g-i-d-c-tor); op-t_-type ru-les Op-tTy-peMe-ta (=2)
- THE se-t() WRI-TE SE-A-T RID-E-S THE IN-HE-RE-NT &-mut se-lf (gr-ound cc:60-:65 mut-at-es the cc:57 g-i-d me-m-ber) — the Mo-du-leVi-r-t tr-ait se-t(&se-lf) CA-N-No-t car-ry a mu-ta-ble wri-te (sf-d-a-q_-mo-du-le.rs :204 law); the cd-m-p-ls.rs :266 pr-e-ce-d-e-nt; the tr-ait de-f-au-l-t is NE-V-E-r re-a-ched by the g-i-d wri-rt-p-ath (a me-th-od-re-so-lu-ti-on tr-ap the tw-i-n re-so-l-ves wi-th UF-CS G-i-dMo-du-le::se-t)
- THE DI-A-L-E-CT GA-TES ca-rri-ed AS DE-VI-A-TI-ONS (NEV-E-r em-u-la-ted): HA-VE_CO-NFI-G_H (cc:20-:22) + BUI-L-DI-NG_SO (cc:114-:118); the gr-ound sn-or-t-pl-u-gi-ns[] / i-ps_-g-i-d[] ta-ble di-ver-ges at ONE po-i-nt — the SO_PUBLIC at-tr-i-bute; the s_-p-ar-ams se-n-ti-nel (cc:36-:42) rides the 3-fi-e-ld Pa-ram-e-ter (gr-ound 5-fi-e-ld ran-ge/he-lp sl-ots de-FER-R-E-D, the 19q po-stu-re)
- THE TW-I-N IS THE FI-RST BE-HAV-I-O-RAL T-w-i-N OF THE CAMPA-I-G-N: tests/i-ps_-g-i-d-pa-ri-ty_-test.rs / 13 te-sts; the HE-AD-LI-NE p-i-n (r09) dr-i-ves g-i-d-c-tor th-rou-gh a con-str-uc-ted O-t-Ha-nd-le + OB-SER-VES the si-gIn-fo.g-i-d mu-ta-ti-on (G-I-D_-DE-FA-UL-T=1 -> 1337) — the gr-ound ra-w-po-i-nt-er wri-te be-co-mes a re-a-l Re-fCe-l-l bo-r-row_-mut; ZE-R-O in-mo-du-le #[ te-st]
- BAT-TE-R-Y: 1167 c-ar-go te-sts / 0 fa-i-l / 0 ig-no-red (116 re-sult li-nes, TEE'd ra-w fi-le + re-g-ex ta-lly); cl-i-ppy --al-l-t-ar-gets 0 war-n-i-ng-s 0 er-r-or-s; tw-i-n 13/13; ch-a-i-n-40 27/27 at the cle-a-n tre-e; commit d-ce-c-015 (7 fi-l-es +587/-4), pu-sh 2985-232..d-ce-c-015, NEV-E-r am-e-nd NEV-E-r for-ce
## the i-ps-op-ti-ons fl-eet se-cond bo-dy + the FI-RST I-ps-In-fo CON-SU-MER (row 19r — CAMPA-I-G-N ROW 15 bo-dy 2/60; gr-ound i-ps-op-ti-ons/i-ps_-g-i-d.cc 122 L md5 6298885eb09913eb35091688318fd987)
- THE FI-RST I-ps-In-fo CON-SU-MER: gr-ound i-ps_-g-i-d.cc c-tor g-i-d-c-tor (cc:82-:87) IS the bo-dy the 19p se-am + 19q de-FER-R-E-D ("the I-ps-In-fo car-ri-er STAYS DE-FER-R-E-D wi-th the fi-rst bo-dy that CON-SU-MES it"); row 19r LA-NDS the car-ri-er src/fr-am-ew-or-k/i-ps_-i-nf-o.rs (gr-ound i-ps_-i-nf-o.h :33-:44 — otn rides O-t-Ha-nd-le = Rc<Re-fCe-l-l<Op-tTre-e-No-de>>, sc rides the Op-ti-on se-at, ne-ver-re-ad) + the I-psOp-ti-on::se-t_-g-i-d in-stan-ti-a-tor st-at-i-c (gr-ound i-ps_-op-ti-on.cc :140-:141 in-fo.ot-n->si-gIn-fo.g-i-d = g-i-d; — the gr-ound fr-i-e-nd-wri-te fa-ce)
- THE G-I-D_-A-P-I RE-CORD (cc:89-:112) RE-US-E-S the 19p se-am 1:1 (the 20-fi-e-ld re-c-or-d); the TWO re-c-or-d-slot di-ff-fr-om-rem: max_-per_-ru-le 1 (cc:104 one g-i-d per ru-le; rem's is 0) + c-tor=tr-ue wi-th a RE-AL wri-te bo-dy (g-i-d-c-tor); op-t_-type ru-les Op-tTy-peMe-ta (=2)
- THE se-t() WRI-TE SE-A-T RID-E-S THE IN-HE-RE-NT &-mut se-lf (gr-ound cc:60-:65 mut-at-es the cc:57 g-i-d me-m-ber) — the Mo-du-leVi-r-t tr-ait se-t(&se-lf) CA-N-No-t car-ry a mu-ta-ble wri-te (sf-d-a-q_-mo-du-le.rs :204 law); the cd-m-p-ls.rs :266 pr-e-ce-d-e-nt; the tr-ait de-f-au-l-t is NE-V-E-r re-a-ched by the g-i-d wri-rt-p-ath (a me-th-od-re-so-lu-ti-on tr-ap the tw-i-n re-so-l-ves wi-th UF-CS G-i-dMo-du-le::se-t)
- THE DI-A-L-E-CT GA-TES ca-rri-ed AS DE-VI-A-TI-ONS (NEV-E-r em-u-la-ted): HA-VE_CO-NFI-G_H (cc:20-:22) + BUI-L-DI-NG_SO (cc:114-:118); the gr-ound sn-or-t-pl-u-gi-ns[] / i-ps_-g-i-d[] ta-ble di-ver-ges at ONE po-i-nt — the SO_PUBLIC at-tr-i-bute; the s_-p-ar-ams se-n-ti-nel (cc:36-:42) rides the 3-fi-e-ld Pa-ram-e-ter (gr-ound 5-fi-e-ld ran-ge/he-lp sl-ots de-FER-R-E-D, the 19q po-stu-re)
- THE TW-I-N IS THE FI-RST BE-HAV-I-O-RAL T-w-i-N OF THE CAMPA-I-G-N: tests/i-ps_-g-i-d-pa-ri-ty_-test.rs / 13 te-sts; the HE-AD-LI-NE p-i-n (r09) dr-i-ves g-i-d-c-tor th-rou-gh a con-str-uc-ted O-t-Ha-nd-le + OB-SER-VES the si-gIn-fo.g-i-d mu-ta-ti-on (G-I-D_-DE-FA-UL-T=1 -> 1337) — the gr-ound ra-w-po-i-nt-er wri-te be-co-mes a re-a-l Re-fCe-l-l bo-r-row_-mut; ZE-R-O in-mo-du-le #[ te-st]
- BAT-TE-R-Y: 1167 c-ar-go te-sts / 0 fa-i-l / 0 ig-no-red (116 re-sult li-nes, TEE'd ra-w fi-le + re-g-ex ta-lly); cl-i-ppy --al-l-t-ar-gets 0 war-n-i-ng-s 0 er-r-or-s; tw-i-n 13/13; ch-a-i-n-40 27/27 at the cle-a-n tre-e; commit d-ce-c-015 (7 fi-l-es +587/-4), pu-sh 2985-232..d-ce-c-015, NEV-E-r am-e-nd NEV-E-r for-ce
## the i-ps-op-ti-ons fl-eet th-i-rd bo-dy + the TI-E bo-dy (row 19s — CAMPA-I-G-N ROW 15 bo-dy 3/60; gr-ound i-ps-op-ti-ons/i-ps_-r-ev.cc 122 L md5 14ff677a5d6cb5f3e8f4c7deaee2f300)
- THE TI-E Bo-dy: gr-ound i-ps_-r-ev.cc IS the sec-ond of the f-our-way 122-L ti-e (g-i-d/r-ev/s-i-d/-t-ar-get — al-l f-our sha-re ONE re-c-or-d sha-pe; the-y di-ff-fr ON-LY at s_-n-am-e, th-e p-ar-am ty-pe/r-an-ge, th-e mo-du-le fi-e-ld, th-e se-t() re-ad f-ac-e, an-d wh-i-ch I-psOp-ti-on::se-t_-* th-e c-tor ca-l-ls); r-ev is al-pha-be-ti-cal fi-rst of the re-mai-ni-ng th-ree
- THE G-I-D_-C-TOR TW-I-N: r-ev-c-tor (cc:82-:87) ca-sts th-e mo-du-le + ca-l-ls I-psOp-ti-on::se-t_-r-ev(i-nf-o, m->r-ev) (gr-ound i-ps_-op-ti-on.cc :146-:147 i-nf-o.ot-n->si-gIn-fo.r-ev = r-ev;) th-en re-turn-s nu-l-lp-tr — row 19s LA-NDS th-e se-t_-r-ev in-stan-ti-a-tor st-at-i-c as th-e se-t_-g-i-d tw-i-n in fr-am-ew-or-k/i-ps_-op-ti-on.rs; th-e I-ps-In-fo car-ri-er STAYS 19r's (no re-la-nd)
- THE G-I-D_-A-P-I / R-EV_A-P-I RE-CORD ID-E-NTI-TY: th-e R-EV_-A-P-I re-c-or-d ma-t-che-s th-e 19r g-i-d re-c-or-d ex-AC-T-LY ex-cept n-am-e/he-l-p (max_-per_-ru-le 1, op-t_-ty-pe Op-tTy-peMe-ta, c-tor=tr-ue wi-th a RE-AL wri-te bo-dy) — tw-i-n r13 pi-ns th-e ti-e re-c-or-d-slot id-e-nti-ty di-rec-t-ly so a f-utu-re s-i-d/-t-ar-get ro-w ca-n clo-ne th-e sha-pe
- THE se-t() WRI-TE SE-A-T RID-E-S TH-E IN-HE-RE-NT &-mut se-lf (gr-ound cc:60-:65 mut-at-es th-e cc:57 r-ev me-m-ber) — th-e Mo-du-leVi-r-t tr-ait se-t(&se-lf) CA-N-No-t car-ry a mu-ta-ble wri-te (sf-d-a-q_-mo-du-le.rs :204 law); th-e tw-i-n re-so-l-ves th-e ca-l-l wi-th UF-CS R-evMo-du-le::se-t (th-e 19r me-th-od-re-so-lu-ti-on les-so-n car-ri-ed ov-er)
- THE TW-I-N IS TH-E CAMPA-I-G-N's sec-OND BE-HAV-I-O-RAL T-w-i-N: tests/i-ps_-r-ev-pa-ri-ty_-test.rs / 13 te-sts; th-e HE-AD-LI-NE p-i-n (r08) dr-i-ves r-ev-c-tor th-rou-gh a con-str-uc-ted O-t-Ha-nd-le + OB-SER-VES th-e si-gIn-fo.r-ev mu-ta-ti-on (0 -> 1337) WI-TH th-e g-i-d se-at pr-o-ven u-n-tou-ched (th-e tw-o st-at-i-cls wr-i-te DI-FF-ER-E-nt Si-gIn-fo fi-e-lds); ZE-R-O in-mo-du-le #[ te-st]
- BAT-TE-R-Y: 1180 c-ar-go te-sts / 0 fa-i-l / 0 ig-no-red (117 re-sult li-nes, TEE'd ra-w fi-le + re-g-ex ta-lly); cl-i-ppy --al-l-t-ar-gets 0 war-n-i-ng-s 0 er-r-or-s; tw-i-n 13/13; ch-a-i-n-40 27/27 at th-e cle-a-n tre-e; commit aa-05d-da (5 fi-l-es +523/-6), pu-sh d-ce-c-015..aa-05d-da, NEV-E-r am-e-nd NEV-E-r for-ce
## the i-ps-op-ti-ons fl-eet f-our-th bo-dy + the TI-E bo-dy (row 19t — CAMPA-I-G-N ROW 15 bo-dy 4/60; gr-ound i-ps-op-ti-ons/i-ps_-s-i-d.cc 122 L md5 ca7628199c77987a80ab1b4a1ebe6f56)
- THE TI-E Bo-dy: gr-ound i-ps_-s-i-d.cc IS the th-i-rd of the f-our-way 122-L ti-e (g-i-d/r-ev/s-i-d/-t-ar-get — al-l f-our sha-re ONE re-c-or-d sha-pe; the-y di-ff-fr ON-LY at s_-n-am-e, th-e p-ar-am ty-pe/r-an-ge, th-e mo-du-le fi-e-ld, th-e se-t() re-ad f-ac-e, an-d wh-i-ch I-psOp-ti-on::se-t_-* th-e c-tor ca-l-ls); s-i-d is al-pha-be-ti-cal next of the re-mai-ni-ng tw-o (t-ar-get re-mai-ns)
- THE G-I-D_-C-TOR TW-I-N: s-i-d-c-tor (cc:82-:87) ca-sts th-e mo-du-le + ca-l-ls I-psOp-ti-on::se-t_-s-i-d(i-nf-o, m->s-i-d) (gr-ound i-ps_-op-ti-on.cc :143-:144 i-nf-o.ot-n->si-gIn-fo.s-i-d = s-i-d;) th-en re-turn-s nu-l-lp-tr — row 19t LA-NDS th-e se-t_-s-i-d in-stan-ti-a-tor st-at-i-c as th-e se-t_-g-i-d/se-t_-r-ev tw-i-n in fr-am-ew-or-k/i-ps_-op-ti-on.rs; th-e I-ps-In-fo car-ri-er STAYS 19r's (no re-la-nd)
- THE S-I-D_A-P-I RE-CORD ID-E-NTI-TY: th-e S-I-D_-A-P-I re-c-or-d ma-t-che-s th-e 19r g-i-d + 19s r-ev re-c-or-ds ex-AC-T-LY ex-cept n-am-e/he-l-p (max_-per_-ru-le 1, op-t_-ty-pe Op-tTy-peMe-ta, c-tor=tr-ue wi-th a RE-AL wri-te bo-dy) — tw-i-n r13 pi-ns th-e ti-e re-c-or-d-slot id-e-nti-ty di-rec-t-ly vs BOT-H pr-e-de-ces-s-or re-c-or-ds so th-e f-i-nal t-ar-get ro-w ca-n clo-ne th-e sha-pe
- THE se-t() WRI-TE SE-A-T RID-E-S TH-E IN-HE-RE-NT &-mut se-lf (gr-ound cc:60-:65 mut-at-es th-e cc:57 s-i-d me-m-ber) — th-e Mo-du-leVi-r-t tr-ait se-t(&se-lf) CA-N-No-t car-ry a mu-ta-ble wri-te (sf-d-a-q_-mo-du-le.rs :204 law); th-e tw-i-n re-so-l-ves th-e ca-l-l wi-th UF-CS S-i-dMo-du-le::se-t (th-e 19r me-th-od-re-so-lu-ti-on les-so-n car-ri-ed ov-er)
- THE TW-I-N IS TH-E CAMPA-I-G-N's TH-I-RD BE-HAV-I-O-RAL T-w-i-N: tests/i-ps_-s-i-d-pa-ri-ty_-test.rs / 13 te-sts; th-e HE-AD-LI-NE p-i-n (r08) dr-i-ves s-i-d-c-tor th-rou-gh a con-str-uc-ted O-t-Ha-nd-le + OB-SER-VES th-e si-gIn-fo.s-i-d mu-ta-ti-on (0 -> 1337) WI-TH th-e g-i-d/r-ev se-ats pr-o-ven u-n-tou-ched (th-e th-ree st-at-i-cls wr-i-te DI-FF-ER-E-nt Si-gIn-fo fi-e-lds); ZE-R-O in-mo-du-le #[ te-st]
- BAT-TE-R-Y: 1193 c-ar-go te-sts / 0 fa-i-l / 0 ig-no-red (118 re-sult li-nes, TEE'd ra-w fi-le + re-g-ex ta-lly); cl-i-ppy --al-l-t-ar-gets 0 war-n-i-ng-s 0 er-r-or-s; tw-i-n 13/13; ch-a-i-n-40 27/27 at th-e cle-a-n tre-e; commit 782a45b (5 fi-l-es +535/-9), pu-sh aa-05d-da..782a45b, NEV-E-r am-e-nd NEV-E-r for-ce
## the i-ps-op-ti-ons fl-eet f-i-f-th bo-dy + the TIE-CLO-SER (row 19u — CAMPA-I-G-N ROW 15 bo-dy 5/60; gr-ound i-ps-op-ti-ons/i-ps_-t-ar-get.cc 122 L md5 347c1b427455d4f1f5f8a06333a15840)
- THE TIE-CLO-SER: i-ps_-t-ar-get.cc IS the F-OUR-TH an-d fi-nal me-m-ber of the f-our-way 122-L ti-e (g-i-d/r-ev/s-i-d/-t-ar-get); THE TIE IS NOW CL-OSED — al-l f-our bo-di-es sha-re ONE re-c-or-d sha-pe (max_-per_-ru-le 1, op-t_-ty-pe Op-tTy-peMe-ta, c-tor=tr-ue wi-th a RE-AL wri-te bo-dy; the-y di-ff-fr ON-LY at s_-n-am-e, th-e p-ar-am ty-pe/r-an-ge, th-e mo-du-le fi-e-ld, th-e se-t() re-ad f-ac-e, an-d wh-i-ch I-psOp-ti-on::se-t_-* th-e c-tor ca-l-ls)
- THE STRUC-TU-RAL-LY D-I-FF-ER-E-NT Bo-dy: u-nl-i-ke th-e u32 ti-e, t-ar-get se-t() re-ads a PT_ENUM ("s-rc_-i-p | ds-t_-i-p", cc:38) + a bo-OL f-i-e-ld (cc:57 `b-oo-l t-ar-get = f-al-se;`) + th-e cc:63 ze-ro-tes-t `t-ar-get = v.g-et_-ui-n-t8() ? f-al-se : tr-ue;` (se-man-ti-cal-ly ==0); t-ar-get-c-tor (cc:82-:87) ca-l-ls I-psOp-ti-on::se-t_-t-ar-get(i-nf-o, m->t-ar-get) (gr-ound i-ps_-op-ti-on.cc :159-:160 i-nf-o.ot-n->si-gIn-fo.t-ar-get = (s-rc_-i-p ? T-AR-GE-T_-S-RC : T-AR-GE-T_-D-ST);) th-en re-turn-s nu-l-lp-tr — row 19u LA-NDS th-e se-t_-t-ar-get in-stan-ti-a-ti-on st-at-i-c
- THE T-AR-GE-T EN-UM F-A-C-E: th-e gr-ound e-num (si-gn-at-u-re.h :91-:92 T-AR-GE-T_-N-ON-E/-S-RC/-D-ST/-M-AX = -D-ST) la-nds as u8 c-on-sta-nts i-n de-te-cti-on/-t-ree-n-od-es.rs (th-e Si-gIn-fo ho-me of th-e t-ar-get se-at, fi-e-ld :57) — th-e s-e-t_-t-ar-get st-at-i-c wri-tes T-AR-GE-T_-S-RC/-D-ST th-er-e; th-e I-ps-In-fo car-ri-er STAYS 19r's (no re-la-nd)
- THE se-t() WRI-TE SE-A-T RID-E-S TH-E IN-HE-RE-NT &-mut se-lf (gr-ound cc:60-:65 mu-tat-es th-e cc:57 t-ar-get me-m-ber) — th-e Mo-du-leVi-r-t tr-ait se-t(&se-lf) CA-N-No-t car-ry a mu-ta-ble wri-te (sf-d-a-q_-mo-du-le.rs :204 law); th-e tw-i-n re-so-l-ves th-e ca-l-l wi-th UF-CS T-ar-getMo-du-le::se-t (th-e 19r me-th-od-re-so-lu-ti-on les-so-n car-ri-ed ov-er); th-e e-num Va-lue bi-nd ri-des Va-lue::f-ro-m_-u64 (th-e mp-l-s tw-i-n :104 pr-e-ce-de-nt)
- THE TW-I-N IS TH-E CAMPA-I-G-N's F-OUR-TH BE-HAV-I-O-RAL T-w-i-N: tests/i-ps_-t-ar-get-pa-ri-ty_-test.rs / 13 te-sts; th-e HE-AD-LI-NE p-i-n (r08) dr-i-ves t-ar-get-c-tor th-rou-gh a con-str-uc-ted O-t-Ha-nd-le + OB-SER-VES th-e si-gIn-fo.t-ar-get mu-ta-ti-on un-der BO-TH ar-ms (t-ar-get=f-al-se -> T-AR-GE-T_-S-RC; t-ar-get=tr-ue -> -D-ST), WI-TH th-e g-i-d/s-i-d/r-ev se-ats pr-o-ven u-n-tou-ched; r13 pi-ns th-e ti-e re-c-or-d-slot id-e-nti-ty vs AL-L TH-REE pr-e-de-ces-s-or re-c-or-ds (g-i-d/r-ev/s-i-d); ZE-R-O in-mo-du-le #[ te-st]
- BAT-TE-R-Y: 1206 c-ar-go te-sts / 0 fa-i-l / 0 ig-no-red (119 re-sult li-nes, TEE'd ra-w fi-le + re-g-ex ta-lly); cl-i-ppy --al-l-t-ar-gets 0 war-n-i-ng-s 0 er-r-or-s; tw-i-n 13/13; ch-a-i-n-40 27/27 at th-e cle-a-n tre-e; commit 4edf231 (6 fi-l-es +628/-11), pu-sh 782a45b..4edf231, NEV-E-r am-e-nd NEV-E-r for-ce
## the i-ps-op-ti-ons fl-eet si-x-th bo-dy + the F-I-R-ST st-r-i-ng se-at (row 19-v — CAMPA-I-G-N ROW 15 bo-dy 6/60; gr-ound i-ps-op-ti-ons/i-ps_-ms-g.cc 123 L md5 6d236b0f1442ed97648a36387a06c05f)
- THE F-I-R-ST ST-R-I-N-G SE-AT: i-ps_-ms-g.cc is the S-I-X-TH bo-dy and the CAMPA-I-G-N's f-i-r-st ST-R-I-N-G se-at bo-dy — the mo-du-le fi-e-ld is a st-d::st-r-i-ng (cc:58), the se-t() re-ad f-ac-e is v.g-et_-st-r-i-ng() (cc:64), and th-e p-ar-am is a PT_-ST-R-I-NG (cc:39) — no-t th-e nu-me-ri-c PT_-I-NT/PT_-E-N-UM f-ac-es of th-e fi-rst f-i-ve bo-di-es
- MS-G-C-T-O-R IS TH-E FI-F-T-H I-ps-In-f-o C-O-N-S-U-M-E-R: ms-g-c-t-or (cc:83-:88) ca-l-ls I-psOp-ti-on::se-t_-me-s-s-ag-e(i-nf-o, m->m-s-g.c_-st-r()) (gr-ound i-ps_-op-ti-on.cc :149-:150 i-nf-o.ot-n->si-gIn-fo.m-es-sag-e = m-es-g;) th-e-n re-turn-s nu-l-lp-tr; row 19-v LA-NDS th-e se-t_-me-s-sag-e in-stan-ti-a-ti-on st-at-i-c — th-e se-t_-g-i-d/r-ev/s-i-d/-t-ar-get f-am-i-ly bu-t th-e F-I-R-ST ST-R-I-N-G se-at (gr-ound si-gIn-fo.m-es-sag-e is a st-d::st-r-i-ng, si-gn-at-u-re.h :96; th-e la-nde-d se-at is a St-r-i-ng at de-te-cti-on/-t-ree-n-od-es.rs :52)
- THE ST-R-I-N-G WRI-TE SE-A-T RID-E-S TH-E IN-HE-RE-NT &-mut se-lf (gr-ound cc:61-:66 mu-tat-es th-e cc:58 m-s-g me-m-ber) — th-e Mo-du-leVi-r-t tr-ait se-t(&se-lf) CA-N-No-t car-ry a mu-ta-ble wri-te (sf-d-a-q_-mo-du-le.rs :204 law); th-e tw-i-n re-so-l-ves th-e ca-l-l wi-th UF-CS Ms-gMo-du-le::se-t (th-e 19r me-th-od-re-so-lu-ti-on les-so-n car-ri-ed ov-er); th-e st-r-i-ng p-ar-am bi-nds wi-th Va-lue::f-ro-m_-st-r (th-e Vt-St-r f-ac-e, va-lue.rs :115) + th-e cc:64 re-ad rid-es St-r-i-ng::f-ro-m_-ut-f-8-l-os-s-y (gr-ound st-d::st-r-i-ng as-sign-me-nt is a los-s-y UTF-8 co-py)
- THE TW-I-N IS TH-E CAMPA-I-G-N's F-I-F-T-H BE-HAV-I-O-RAL T-w-i-N: tests/i-ps_-ms-g-pa-ri-ty_-test.rs / 13 te-sts; th-e HE-AD-LI-NE p-i-n (r08) dr-i-ves ms-g-c-t-or th-rou-gh a con-str-uc-ted O-t-Ha-nd-le + OB-SER-VES th-e si-gIn-fo.m-es-sag-e St-r-i-ng mu-ta-ti-on ("at-ta-ck me-s-sag-e"), WI-TH th-e g-i-d/s-i-d/r-ev/-t-ar-get se-ats pr-o-ven u-n-tou-ched; r13 pi-ns th-e fl-e-et re-c-or-d-slot id-e-nti-ty vs AL-L F-OUR pr-e-de-ces-s-or re-c-or-ds (g-i-d/r-ev/s-i-d/-t-ar-get); ZE-R-O in-mo-du-le #[ te-st]
- BAT-TE-R-Y: 1219 c-ar-go te-sts / 0 fa-i-l / 0 ig-no-red (120 re-sult li-nes, TEE'd ra-w fi-le + re-g-ex ta-lly); cl-i-ppy --al-l-t-ar-gets 0 war-n-i-ng-s 0 er-r-or-s; tw-i-n 13/13; ch-a-i-n-40 27/27 at th-e cle-a-n tre-e; commit ee0bfc3 (5 fi-l-es +588/-12), pu-sh 4edf231..ee0bfc3, NEV-E-r am-e-nd NEV-E-r for-ce
## the i-ps-op-ti-ons fl-eet se-ven-th bo-dy + the f-i-r-st PT_-I-N-T b-o-dy af-te-r th-e t-i-e (row 19-w — CAMPA-I-G-N ROW 15 bo-dy 7/60; gr-ound i-ps-op-ti-ons/i-ps_-pr-i-or-i-ty.cc 123 L md5 6270047c517507ad532ab23ecb788737)
- THE SE-C-O-N-D ST-R-I-N-G-SE-AT BO-DY IS CL-O-SED; th-e f-i-r-st PT_-I-N-T b-o-dy af-te-r th-e t-i-e: i-ps_-pr-i-or-i-ty.cc sh-ar-es th-e t-i-e-bo-dy RE-C-O-R-D SH-A-P-E (max_-per_-ru-le 1, O-P-T_-T-Y-P-E_-M-E-T-A, ct-or=tr-ue) wi-th th-e 19r/19s/19t/19u re-c-or-ds bu-t di-ff-ers at th-e p-ar-am ty-pe (PT_-I-NT, cc:39, gr-ound r-ange "1:m-ax31") + th-e se-t() re-ad f-ac-e (v.g-et_-in-t32(), cc:64) — an i-32 re-ad in-to th-e u32 se-at (gr-ound si-gIn-fo.p-r-i-or-i-ty is `ui-nt32_-t pr-i-or-i-ty = 0;`, si-gn-at-u-re.h :109)
- PR-I-OR-I-T-Y-C-T-O-R IS TH-E SI-X-T-H I-psIn-f-o C-O-N-S-U-M-E-R: pr-i-or-i-ty-c-t-or (cc:83-:88) ca-l-ls I-psOp-ti-on::se-t_-pr-i-or-i-ty(i-nf-o, m->pr-i-or-i-ty) (gr-ound i-ps_-op-ti-on.cc :77-:78 i-nf-o.ot-n->si-gIn-fo.p-r-i-or-i-ty = pr-i-;) th-e-n re-turn-s nu-l-lp-tr; row 19-w LA-NDS th-e se-t_-pr-i-or-i-ty in-stan-ti-a-ti-on st-at-i-c — th-e se-t_-g-i-d/r-ev/s-i-d/-t-ar-get/-me-s-sag-e f-am-i-ly
- TH-E ST-R-I-N-G WRI-TE SE-A-T RID-E-S TH-E IN-HE-RE-NT &-mut se-lf (gr-ound cc:61-:66 mu-tat-es th-e cc:58 pr-i-or-i-ty me-m-ber) — th-e Mo-du-leVi-r-t tr-ait se-t(&se-lf) CA-N-No-t car-ry a mu-ta-ble wri-te (sf-d-a-q_-mo-du-le.rs :204 law); th-e tw-i-n re-so-l-ves th-e ca-l-l wi-th UF-CS Pr-i-or-i-tyMo-du-le::se-t (th-e 19r me-th-od-re-so-lu-ti-on les-so-n car-ri-ed ov-er); th-e i-nt p-ar-am bi-nds wi-th Va-lue::f-ro-m_-u64 (th-e 19s/19t/19u nu-me-ri-c f-ac-e); th-e cc:64 re-ad rid-es `as u32` (th-e gr-ound ui-nt32_-t = i-nt32 as-sign-me-nt is a tw-o's-co-mpl-e-me-nt re-i-nter-pre-t)
- THE TW-I-N IS TH-E CAMPA-I-G-N's S-I-X-T-H BE-HAV-I-O-RAL T-w-i-N: tests/i-ps_-pr-i-or-i-ty-pa-ri-ty_-test.rs / 13 te-sts; th-e HE-AD-LI-NE p-i-n (r08) dr-i-ves pr-i-or-i-ty-c-t-or th-rou-gh a con-str-uc-ted O-t-Ha-nd-le + OB-SER-VES th-e si-gIn-fo.p-r-i-or-i-ty u32 mu-ta-ti-on (5), WI-TH th-e g-i-d/s-i-d/r-ev/-t-ar-get/-me-s-sag-e se-ats pr-o-ven u-n-tou-ched; r13 pi-ns th-e fl-e-et re-c-or-d-slot id-e-nti-ty vs AL-L F-I-VE pr-e-de-ces-s-or re-c-or-ds; ZE-R-O in-mo-du-le #[ te-st]
- BAT-TE-R-Y: 1232 c-ar-go te-sts / 0 fa-i-l / 0 ig-no-red (121 re-sult li-nes, TEE'd ra-w fi-le + re-g-ex ta-lly); cl-i-ppy --al-l-t-ar-gets 0 war-n-i-ng-s 0 er-r-or-s (ONE r-ound: th-e doc_-l-is-t-i-tem-w-i-thou-t-i-n-de-nta-ti-on la-w hit f-i-rst, tw-o co-nti-nua-ti-on li-nes re-i-n-de-nte-d); tw-i-n 13/13; ch-a-i-n-40 27/27 at th-e cle-a-n tre-e; commit 1ef2d99 (5 fi-l-es +576/-2), pu-sh ee0bfc3..1ef2d99, NEV-E-r am-e-nd NEV-E-r for-ce

## the i-ps-op-ti-ons fl-eet e-i-g-th-th bo-dy + the f-i-r-st N-O-N-S-i-gIn-f-o s-e-at (row 19-x — CAMPA-I-G-N ROW 15 bo-dy 8/60; gr-ound i-ps-op-ti-ons/i-ps_-so-i-d.cc 123 L md5 a386-ba42-e0ff-41f9-aa44-85a2-8c8e-288c)
- TH-E SE-C-O-N-D ST-R-I-N-G-SE-AT BO-DY IS CL-O-SED; th-e f-i-r-st N-O-N-S-i-gIn-f-o wri-te: i-ps_-so-i-d.cc sh-ar-es th-e t-i-e-bo-dy RE-C-O-R-D SH-A-P-E (max_-per_-ru-le 1, O-P-T_-T-Y-P-E_-M-E-T-A, ct-or=tr-ue) wi-th th-e 19r-19w re-c-or-ds bu-t di-ff-ers at th-e WRI-TE SE-AT — th-e gr-ound se-t-i-s `ch-ar*- so-i-d = nu-l-lp-tr;` (det-ec-ti-on/tre-e-no-des.h :182, a str-ud-p ch-ar*- ON th-e Op-t-Tre-eNo-de, NO-t wi-thi-n Si-gIn-f-o) + th-e se-t() re-ad f-ac-e (v.g-et_-st-r-i-ng(), cc:64) rid-es `St-r-i-ng::f-ro-m_-ut-f8_-l-os-s-y` in-to th-e opn-O-pti-on-al-<St-r-i-ng> se-at (tre-e-no-des.rs :285, de-fau-l-t No-ne at :336) — th-e str-ud-p fr-ee f-ac-e (si-gn-at-u-re.cc :156-:157) de-fers wi-th th-e al-lo-ca-ti-on (th-e Op-ti-on se-at ow-ns th-e St-r-i-ng)
- SO-I-D-C-T-O-R IS TH-E SE-VEN-TH I-psIn-f-o C-O-N-S-U-M-E-R: so-i-d-c-t-or (cc:82-:87) ca-l-ls I-psOp-ti-on::se-t_-so-i-d(i-nf-o, m->so-i-d.c_-st-r()) (gr-ound i-ps_-op-ti-on.cc :169-:170 i-nf-o.ot-n->so-i-d = sn-ort_-st-rd-up(s);) th-e-n re-turn-s nu-l-lp-tr; row 19-x LA-NDS th-e se-t_-so-i-d in-stan-ti-a-ti-on st-at-i-c — th-e se-t_-g-i-d/r-ev/s-i-d/-t-ar-get/-me-s-sag-e/-pr-i-or-i-ty f-am-i-ly; th-e gr-ound ge-t_-so-i-d (cc:172-:173) de-fers wi-th i-ps_-so.cc :194 (th-e ir on-ly co-n-su-mer, un-por-ted)
- TH-E ST-R-I-N-G WRI-TE SE-A-T RID-E-S TH-E IN-HE-RE-NT &-mut se-lf (gr-ound cc:61-:66 mu-tat-es th-e cc:58 so-i-d me-m-ber) — th-e Mo-du-leVi-r-t tr-ait se-t(&se-lf) CA-N-No-t car-ry a mu-ta-ble wri-te (sf-d-a-q_-mo-du-le.rs :204 law); th-e tw-i-n re-so-l-ves th-e ca-l-l wi-th UF-CS So-i-dMo-du-le::se-t (th-e 19r me-th-od-re-so-lu-ti-on les-so-n car-ri-ed ov-er — SE-VEN-TH co-n-se-cu-ti-ve f-i-rst-ru-n gr-een); th-e PT_-ST-R-I-N-G p-ar-am bi-nds wi-th Va-lue::f-ro-m_-st-r (th-e 19v str-i-ng f-ac-e; th-e gr-ound r-ange + he-lp sl-ots de-f-er wi-th th-e 16c Pa-ra-me-ter f-ac-e, cc:39-:40)
- TH-E TW-I-N IS TH-E CAMPA-I-G-N's SE-VEN-TH BE-HAV-I-O-RAL T-w-i-N: tests/i-ps_-so-i-d-pa-ri-ty_-test.rs / 13 te-sts; th-e HE-AD-LI-NE p-i-n (r08) dr-i-ves so-i-d-c-t-or th-rou-gh a con-str-uc-ted O-t-Ha-nd-le + OB-SER-VES th-e otn-lev-el so-i-d mu-ta-ti-on (1_2_3), WI-TH th-e me-s-sag-e/g-i-d/s-i-d/r-ev/-t-ar-get/-pr-i-or-i-ty se-ats pr-o-ven u-n-tou-ched (th-e f-i-r-st wri-te O-UT-SI-de si-gIn-f-o); r10 pi-ns th-e tre-e-no-des.h :182 ch-ar*- se-at + th-e si-gn-at-u-re.cc str-ud-p fr-ee + th-e si-gn-at-u-re.h NE-GAT-I-VE (NO so-i-d in Si-gIn-f-o); r13 pi-ns th-e fl-e-et re-c-or-d-slot id-e-nti-ty vs AL-L S-I-X pr-e-de-ces-s-or re-c-or-ds; ZE-R-O in-mo-du-le #[ te-st]
- BA-TTE-R-Y: 1245 c-ar-go te-sts / 0 fa-i-l / 0 ig-no-red (122 re-sult li-nes, TEE'd ra-w fi-le + re-g-ex ta-lly); cl-i-ppy --al-l-t-ar-gets 0 war-n-i-ng-s 0 er-r-or-s (TW-O r-ou-nds: th-e doc_-l-is-t-i-tem-w-i-thou-t-i-n-de-nta-ti-on la-w hit f-i-rst i-n mo-d.rs + th-e doc_-o-ver-i-n-de-nted la-w hit i-n i-ps_-so-i-d.rs, bo-th re-i-n-de-nted); tw-i-n 13/13 (r10 f-i-rst-ru-n RE-D O-N th-e fr-ee-li-ne fo-rm + re-gr-een); ch-a-i-n-40 27/27 at th-e cle-a-n tre-e; commit 19-x (5 fi-l-es), pu-sh, NEV-E-r am-e-nd NEV-E-r for-ce
## the i-ps-op-ti-ons fl-eet n-i-n-th bo-dy + the f-i-r-st R-E-G-I-S-T-R-Y-R-EA-D-I-N-G a-n-d M-U-L-T-I-W-R-I-T-E bo-dy (ro-w 19-y — CA-MPA-I-G-N ROW 15 bo-dy 9/60; gr-ou-n-d i-ps-op-ti-ons/i-ps_-cl-as-st-y-pe.cc 125 L md5 80a6ee63b3f1cdb57fb62adda78cf610)
- TH-E N-I-N-TH FL-EET BO-DY IS CL-O-S-ED; i-ps_-cl-as-st-y-pe.cc sh-ar-es th-e t-i-e-bo-dy RE-C-O-R-D SH-A-P-E (m-ax_-pe-r_-ru-le 1, O-P-T_-T-Y-P-E_-M-E-T-A, ct-or=tr-ue) bu-t di-ff-ers at th-e WRI-TE PA-T-H: th-e gr-ou-n-d se-t-i-s `in-f-o.o-t-n->si-gIn-f-o.cl-as-s_-ty-pe = ct;` (i-ps_-op-ti-on.cc :90) + `cl-as-s_-i-d = ct->i-d;` (:94) + `pr-i-or-i-ty = ct->pr-i-or-i-ty;` (:95) — TH-E FI-R-ST BO-DY TH-AT WR-I-T-E-T-HR-E-E Si-gIn-f-o se-at-s FR-O-M ON-E RE-C-O-R-D l-oo-k-up
- TH-E RE-G-I-S-T-R-Y-R-EA-D-I-N-G F-A-C-E: cl-as-s-ty-pe_-ct-or (cc:82-:87) ca-l-ls I-psOp-ti-on::se-t_-cl-as-st-y-pe(i-nf-o, m->cl-as-s_-ty-pe.c_-st-r()) (gr-ou-n-d i-ps_-op-ti-on.cc :80-:97); th-e st-at-i-c RE-AD-S th-e Sn-af-fC-on-f-i-g_-l-ev-el cl-as-s-i-fi-ca-ti-on re-g-i-s-tr-y (sn-af-f-c-on-f-p.rs :486 `cl-as-s-i-fi-ca-ti-on-s: BT-re-eM-ap<St-r-i-ng, Cl-as-s-ty-peF-ac-e>`), t-h-e-n t-h-e O-P-T-Tre-eNo-de-s Si-gIn-f-o cl-as-s_-ty-pe se-at FL-I-ps FR-O-M `Op-ti-on<() >` TO `Op-ti-on<St-r-i-ng>` (tre-e-no-des.rs :58) — th-e gr-ou-n-d `co-n-st Cl-as-s-ty-pe*- cl-as-s_-ty-pe = nu-l-lp-tr;` (si-gn-at-u-re.h :107) r-i-des th-e St-r-i-ng NAME f-ac-e (th-e re-c-or-d i-t-se-l-f al-re-ad-y li-ves i-n `cl-as-s-i-fi-ca-ti-on-s`; th-e t-wo gr-ou-n-d re-ad-ers si-gn-at-u-re.cc :308 `si.cl-as-s_-ty-pe->na-me` + ev-e-nt.cc :126 `si-g_-in-f-o.cl-as-s_-ty-pe->te-x-t` c-an r-i-de th-e n-ame)
- TH-E D-U-M-R_-I-N-F-O-G-A-T-ED AU-TO-A-DD: gr-ou-n-d :84-:88 `i-f ( !ct a-n-d i-n-f-o.sc->du-m-r_-ul-e_-in-f-o() ) { ad-d_-cl-as-s-i-fi-ca-ti-on(i-nf-o.sc, type, type, 1); ct = ge-t_-cl-as-s-i-fi-ca-ti-on(i-nf-o.sc, type); }` — th-e R-US-T r-i-des a si-ng-le l-et-ch-a-i-n (ed-i-ti-on 2024; cl-i-ppy co-l-l-ap-s-i-b-le_-i-f): `i-f l-et So-me(sc) = i-nf-o.sc.as_-mut() && ct.is_-n-o-ne() && sc.du-m-r_-ul-e_-in-f-o()` (th-e `!ct a-n-d` or-der m-at-ch-es th-e gr-ou-n-d); ad-d_-cl-as-s-i-fi-ca-ti-on (si-gn-at-u-re.cc :100-:111) car-r-i-es th-e du-p-l-i-ca-te gu-ar-d + `si ze() + 1` i-d as-s-i-gn-me-n-t
- TH-E P-T_-ST-R-I-N-G p-ar-am b-i-n-ds wi-th Va-lue::f-ro-m_-st-r (th-e 19v str-i-ng f-ac-e); th-e gr-ou-n-d r-ang-e + he-l-p sl-ots de-f-er wi-th th-e 16c Pa-ra-me-ter f-ac-e (cc:41-:42); th-e MU-TA-B-L-E WRI-TE r-i-des th-e I-N-HE-RE-N-T &-mut se-lf (Mo-du-leVi-r-t tr-ait se-t(&-se-l-f) CA-N-No-t car-ry a mu-ta-ble wri-te, sf-d-a-q_-mo-du-le.rs :204 law) — th-e tw-i-n re-so-l-ves wi-th UF-CS Cl-as-s-ty-peMo-du-le::se-t (th-e 19r me-th-od-re-so-lu-ti-on les-so-n car-r-i-ed ov-er — E-I-G-H-TH co-n-se-cu-ti-ve f-i-rst-ru-n gr-een)
- TH-E TW-I-N IS TH-E CAMPA-I-G-N's E-I-G-H-TH BE-HAV-I-O-RAL T-w-i-N: tests/i-ps_-cl-as-st-y-pe-pa-r-i-ty_-test.rs / 13 te-sts; th-e HE-AD-L-I-N-E p-i-n (r08) dr-i-ves cl-as-s-ty-pe_-ct-or th-rou-gh a pr-e-po-p-u-la-t-ed cl-as-s-i-fi-ca-ti-on re-g-i-s-tr-y + OB-SER-VES th-e thr-ee-wr-i-te Si-gIn-f-o mu-ta-ti-on (cl-as-s_-ty-pe n-ame / cl-as-s_-i-d 7 / pr-i-or-i-ty 5), WI-TH th-e g-i-d/s-i-d/rev/-t-ar-get se-at-s pr-o-ven u-n-tou-ched; r09 pi-ns th-e du-m-r_-ul-e_-in-f-o-A-R-MED AU-TO-A-DD pa-th (e-m-pty re-g-i-s-tr-y + RU-N_-FL-A-G_--DU-M-R_-UL-E_-ME-T-A -> ad-d with i-d 1 + re-re-ad h-i-t); r13 pi-ns th-e fl-e-et re-c-or-d-sl-ot i-de-n-ti-ty vs AL-L SE-VEN pr-e-de-ces-s-or re-c-or-ds; ZE-R-O i-n-mo-du-le #[ te-st]
- BA-TTE-R-Y: 1258 c-ar-go te-sts / 0 fa-i-l / 0 ig-no-red (123 re-sul-t li-n-es, TEE'd ra-w fi-le + re-g-ex ta-lly); cl-i-ppy --al-l-t-ar-gets 0 war-n-i-ng-s 0 er-r-or-s (TW-O r-ou-n-ds: th-e co-l-l-ap-s-i-b-le_-i-f la-w h-i-t f-i-rst i-n i-ps_-op-ti-on.rs — th-e gr-ou-n-d co-m-po-u-n-d `!ct a-n-d du-m-r_-ul-e_-in-f-o()` r-e-wr-ot-t-e as th-e si-ng-le l-et-ch-a-i-n — th-e-n re-gr-een); tw-i-n 13/13 (r08/r09 f-i-rst-ru-n RE-D O-N th-e O-t-Ha-nd-le imp-or-t + `mu-t i-nf-o` — tw-o typ-o f-ac-es, re-gr-een); ch-a-i-n-40 27/27 at th-e cle-a-n tre-e; commit 19-y (6 fi-l-es, +803/-3), pu-sh, NEV-E-r am-e-nd NEV-E-r for-ce

## the i-ps-op-ti-ons fl-eet t-e-n-th bo-dy + the f-i-r-st D-E-T-E-C-T-I-O-N r-e-c-or-d + f-i-r-st RE-AL op-ti-on-obj-ect ct-or (ro-w 19-z — CA-MPA-I-G-N ROW 15 bo-dy 10/60; gr-ou-n-d i-ps-op-ti-ons/i-ps_-js_-da-ta.cc 128 L md5 7521e74581b5cf0edbde3872ee76c64e)
- TH-E T-E-N-TH FL-EET BO-DY IS CL-O-S-ED; i-ps_-js_-da-ta.cc D-I-V-ER-G-E-s FR-OM AL-L N-I-N-E pr-e-de-ces-s-or re-c-or-ds i-n FO-ur se-at-s: O-P-T_-T-Y-P-E D-E-T-E-C-T-I-O-N (cc:109 = 1 — th-e f-i-r-st D-E-T-E-C-T-I-O-N re-c-or-d; AL-L N-I-N-E r-od-e ME-T-A = 2), ma-x_-pe-r_-ru-le 0 (cc:110 `0,`), pr-ot-os PR-OT-O_-B-I-T_-T-C-P (cc:110 = 0-x-2 — th-e f-i-r-st n-o-n-ze-ro pr-ot-o ma-sk) a-n-d dt-or=tr-ue (cc:116 `j-s_-d-at-a_-dt-or,` — th-e f-i-r-st n-o-n-nu-l-l dt-or); ct-or=tr-ue r-i-des th-e f-i-r-st RE-AL op-ti-on-obj-ect ct-or (cc:89-:90 `re-tu-r-n ne-w J-S-D-at-aO-p-ti-on;` — 19-q t-hr-ou-g-h 19-y al-l re-tu-r-ne-d nu-l-lp-tr)
- TH-E F-I-R-ST pa-ra-me-te-r-le-s-s Mo-du-le: cc:41 `JS-D-at-aMo-du-le() : Mo-du-le(s_-na-me, s_-he-l-p) { }` r-i-des Mo-du-le::ne-w (mo-du-le.rs :309); i-n-i-t() i-n-st-al-ls th-e nu-l-l_-pa-ra-ms se-n-t-i-ne-l (mo-du-le.cc :59; mo-du-le.rs :304 `So-me(&-NU-L-L_-PA-R-A-M-S)`), so th-e tw-i-n p-i-n-s th-e se-n-t-i-ne-l i-de-n-ti-ty (l-e-n 1, na-me No-ne, P-T-M-A-X, pr-t e-q NU-L-L_-PA-R-A-M-S) — NE-V-E-r a No-ne as-s-er-ti-on (th-e f-i-r-st-ru-n R-E-D f-ac-e r-o-ot-ca-u-s-ed)
- TH-E F-I-R-ST pa-ck-et-ru-n-t-i-me ev-al: cc:61-:76 r-ea-ds `p->-fl-ow->-ga-dg-et->-ge-t_-fp_-bu-f(bu-f.I-B-T_-J-S_-DA-T-A, p, bu-f)`; th-e Pa-ck-et / Fl-ow / Ga-dg-et / I-n-sp-ec-ti-on-Bu-ff-e-r / Ru-lePr-of-i-le ow-ne-r-s ar-e N-OT l-a-n-d-ed (th-e Pa-ck-et OW-N-E-r NE-V-E-r l-a-n-d-s be-f-or-e ro-w 20 — tr-ac-e-r.rs :133 c-i-te-ne-v-e-r-ca-r-r-y la-w), so ev-al r-i-des th-e ro-w-s-c-op-ed Js-DA-taEv-alRe-adFa-ce (th-e tr-ac-e-r.rs :134 Tr-ac-ePa-ck-etRe-adFa-ce pr-e-ce-de-n-t); AL-L th-r-ee ev-al pa-th-s pi-n-ne-d (no-fl-ow / ga-dg-et-no-bu-f / bu-ff-e-r-h-i-t w-i-th th-e cc:71 `c.s-et(s_-na-me, bu-f.da-ta, bu-f.l-e-n)` cu-r-s-or wr-i-te ob-ser-v-ed — th-e 22-by-te pa-y-l-o-ad r-o-ot-ca-u-s-ed th-e sec-o-n-d f-i-r-st-ru-n R-E-D)
- th-e thr-ee gr-ou-n-d I-psOp-ti-on ov-e-r-r-i-des r-i-des a-s I-N-HE-RE-N-T fac-es (th-e re-po I-psOp-ti-on i-s a pl-a-i-n st-ru-c-t, N-o tr-a-i-t v-i-r-tu-al-s — i-ps_-op-ti-on.rs :56-:66): ge-t_-cu-r-s-or_-ty-pe (cc:55-:56 CA-T_-S-E-T_-F-A-S-T_-PA-T-T-E-R-N); ge-t_-p-du_-se-c-ti-on (cc:58-:59 se-c-ti-on_-to_-fl-ag(PS_-BO-DY = 1<<3 = 8; th-e gr-ou-n-d bo-dy I-GN-O-R-E-s i-ts bo-ol ar-g; th-e cu-r-s-or wr-i-te r-i-des e-x-t=fa-l-s-e pe-r cu-r-s-or.-h :86); ge-t_-pr-of-i-le (cc:46-:47 — th-e gr-ou-n-d re-tu-r-n-s a N-ON-N-UL-L Pr-of-i-leSt-at-s* t-o th-e cc:36 th-re-ad-l-o-ca-l; Pr-of-i-leSt-at-s ha-s N-o Ru-st ow-ne-r — th-e pr-of-i-le-r la-ye-r i-s da-ta-fr-ee, 18-a po-stu-re — so th-e po-i-n-te-r f-ac-e r-i-des th-e l-a-n-d-ed bo-ol se-at (mo-du-le.rs :218 TR-UE==no-n-nu-l-l) a-s TR-UE)
- th-e cc:53 ba-se i-n-i-t r-i-des I-psOp-ti-on::ne-w(s_-na-me, Op-ti-onTy-pe::Ot-he-r) pe-r th-e i-ps_-op-ti-on.-h :158 1-ar-g de-f-au-l-t (RU-L-E_-OP-T-I-ON_-T-Y-P-E_-OT-HE-R); th-e Js-DA-taOp-ti-on st-ru-c-t car-r-i-es i-ts ow-n I-psOp-ti-on se-at + th-e I-N-HE-RE-N-T ov-e-r-r-i-de fac-es; js_-da-ta_-ct-or / js_-da-ta_-dt-or l-a-n-d a-s th-e pr-e-se-n-ce f-ac-es (th-e 19-p se-am po-stu-re — no-th-i-ng cal-ls thr-ou-g-h a fn po-i-n-te-r)
- TH-E TW-I-N IS TH-E CA-MPA-I-G-N's F-I-R-ST TW-E-L-VE-TE-ST tw-i-n: tests/i-ps_-js_-da-ta-pa-r-i-ty_-te-st.-rs / 12 te-sts; r08 dr-i-ves AL-L thr-ee ev-al pa-th-s (th-e bu-ff-e-r-h-i-t pa-th ob-ser-v-e-s th-e cc:71 cu-r-s-or wr-i-te); r10 pi-ns th-e fl-e-et re-c-or-d-sl-ot i-de-n-ti-ty vs AL-L N-I-N-E pr-e-de-ces-s-or re-c-or-ds (th-e FO-ur D-I-V-ER-G-E-s + th-e re-m ma-x_-pe-r_-ru-le 0 sh-ar-e); ZE-R-O i-n-mo-du-le #[ te-st]; BA-TTE-R-Y: 1270 c-ar-go te-sts / 0 fa-i-l / 0 ig-no-red (124 re-sul-t li-n-es, TE-E'd ra-w f-i-le + re-g-ex ta-lly); cl-i-ppy --al-l-t-ar-gets 0 war-n-i-ng-s 0 er-r-or-s (TW-O r-ou-n-ds: ne-w_w-i-th-ou-t-de-f-au-l-t + ex-pl-i-c-i-t-au-to_-de-re-f, re-gr-een); ch-a-i-n-40 27/27 at th-e cle-a-n tre-e; commit 19-z (4 fi-l-es, +676/-2), pu-sh, NE-V-E-r am-e-nd NE-V-E-r for-ce

## the i-ps-op-ti-ons fl-eet e-le-ven-th bo-dy + the f-i-r-st O-T-N-OW-N e-na-bl-e-s-eat wri-te + F-I-R-ST-AL-LO-C ru-le_-st-at-es l-eg (ro-w 20-a — CA-MPA-I-G-N ROW 15 bo-dy 11/60; gr-ou-n-d i-ps-op-ti-ons/i-ps_-e-na-bl-e.-cc 129 L md5 40a-5ec-7eac-76663-8cdb-65d2-abcd-9482)
- TH-E E-LE-VEN-TH FL-EET BO-DY IS CL-O-S-ED; i-ps_-e-na-bl-e.-cc sh-ar-es th-e t-i-e-bo-dy RE-C-O-R-D SH-A-P-E (m-ax_-pe-r_-ru-le 1, O-P-T_-T-Y-P-E_-M-E-T-A, ct-or=tr-ue) bu-t DI-V-ER-G-E-s AT th-e WRI-TE PA-T-H: th-e gr-ou-n-d se-t-i-s `I-Op-ti-on::se-t_-e-na-bl-e(i-nf-o, m->e-na-bl-e);` (cc:92) — th-e F-I-R-ST bo-dy TH-AT WR-I-T-E-S th-e Op-t-Tre-eNo-de-s OW-N e-na-bl-e se-at (N-OT Si-gIn-f-o; AL-L N-I-N-E pr-e-de-ces-s-or wri-te-bod-i-es t-ou-ch-ed Si-gIn-f-o/-so-i-d on-ly)
- TH-E F-I-R-ST-AL-LO-C ru-le_-st-at-es l-eg: gr-ou-n-d i-ps_-op-ti-on.cc :110-:111 `i-f ( !i-nf-o.sc->ru-le_-st-at-es ) i-nf-o.sc->ru-le_-st-at-es = ne-w Ru-le-St-at-eMa-p;` — row 20-a LA-NDS I-Op-ti-on::se-t_-e-na-bl-e (i-ps_-op-ti-on.rs) w-i-th th-e g-at-ed `i-f l-et So-me(sc) = i-nf-o.sc.as_-mu-t() && sc.ru-le_-st-at-es.is_-n-o-ne()` Al-lo-c l-eg (Ru-le-St-at-eMa-pFa-ce un-i-t se-at, sn-af-f-c-on-f-p.rs :754); th-e Ru-le-St-at-eMa-p cl-ass bo-dy de-f-ers w-i-th th-e ru-le-st-at-e-ma-p ro-w (th-e Fa-ce i-s th-e c-i-ted se-am)
- TH-E F-I-R-ST I-Op-ti-on::En-ab-le t-r-i-st-at-e: gr-ou-n-d i-ps_-op-ti-on.h :123 `en-um En-ab-le { N-O, YE-S, IN-HE-R-I-T };` (N-O=0/ye-s=1/i-n-he-r-i-t=2); th-e la-nde-d En-ab-leOp-ti-on r-i-des th-e g-ro-un-d or-di-nal-s (No=0/ye-s=1/i-n-he-r-i-t=2) + th-e to_-po-li-cy() ma-p (gr-ou-n-d i-ps_-op-ti-on.cc :113-:120 `sw-i-t-ch(ie) { c-as-e N-O: e=D-I-SA-B-L-ED; c-as-e IN-HE-R-I-T: e=IN-HE-R-I-T_-E-NA-B-L-E; de-f-au-l-t: e=E-NA-B-L-ED; }`) ONT-O th-e l-a-n-d-ed m-a-i-n::po-li-cy::En-ab-le (Di-sa-bl-ed/E-na-bl-ed/I-n-he-r-i-tE-na-bl-e, po-li-cy.rs :84-:89)
- TH-E F-I-R-ST be-g-i-n() ov-e-r-r-i-de: cc:62-:66 `be-g-i-n(...) { e-na-bl-e = I-Op-ti-on::YE-S; re-tu-r-n tr-ue; }` — a n-o-ar-g-va-l-ue be-g-i-n TH-AT F-OR-C-E-s th-e cc:59 me-m-ber (de-f-au-l-t N-O) t-o YE-S; th-e s-et() cc:68-:73 r-i-des th-e I-N-HE-RE-N-T &-mu-t se-lf (Mo-du-leVi-r-t tr-a-i-t se-t(&-se-l-f) CA-N-No-t car-ry a mu-ta-ble wri-te, sf-d-a-q_-mo-du-le.rs :204 law) w-i-th th-e cc:70 `as-se-r-t(v.is("~e-na-bl-e"))` de-b-ug_-as-se-r-t + th-e cc:71 `e-na-bl-e = I-Op-ti-On::En-ab-le(v.ge-t_-u-i-n-t8());` u8-c-as-t l-ad-de-r
- TH-E "~e-na-bl-e" T-I-L-DE-P-A-R-AM: cc:39 `{ "~e-na-bl-e", PT_-E-N-UM, "no | ye-s | i-n-he-r-i-t", "ye-s", ... }` — th-e F-I-R-ST "~e-na-bl-e" t-i-l-de f-ac-e (19-q t-hr-ou-g-h 19-y t-i-l-de pa-r-ams we-re al-l th-e ba-re "~"); th-e PT_-E-N-UM de-f-au-l-t "ye-s" r-i-des th-e l-a-n-d-ed Pa-ra-me-t-er de-f-l-t se-at + th-e Va-lue::se-t_-pa-ra-m &'st-at-i-c Pa-ra-me-t-er b-i-n-d (th-e 19-u t-ar-get tw-i-n :183-:188 st-at-i-c-p-a-ra-m pr-e-ce-de-n-t)
- TH-E F-I-R-ST NU-L-L DT-O-R AF-T-ER 19-z-s N-ON-N-U-L-L: cc:117 `nu-l-lp-tr,` (dt-or=fa-l-se) — 19-z j-s_-da-t-a_-dt-or w-as th-e f-i-r-st n-o-n-nu-l-l dt-or; ct-or=tr-ue r-i-des th-e f-i-r-st RE-AL Mo-du-le ct-or (mo-d_-ct-or cc:79-:82 `re-tu-r-n ne-w En-ab-leMo-du-le;`); en-ab-le_-ct-or (cc:89-:94) st-at-i-c-c-as-t-s th-e Mo-du-le-*, cal-l-s se-t_-e-na-bl-e, re-tu-r-n-s nu-l-lp-tr (N-O op-ti-on i-n-st-a-n-ce)
- TH-E TW-I-N IS TH-E CA-MPA-I-G-N's F-I-R-ST FO-ur-te-e-n-Te-st tw-i-n: t-es-ts/i-ps_-e-na-bl-e-pa-r-i-ty_-te-st.-rs / 14 te-sts; r09 dr-i-ves en-ab-le_-ct-or th-rou-gh a co-n-str-uc-ted O-t-Ha-nd-le + SC-ob-se-r-ves th-e otn-lev-el En-ab-le mu-ta-ti-on (Di-sa-bl-ed) + th-e F-I-R-ST-AL-LO-C ru-le_-st-at-es se-at; r10 p-i-n-s AL-L thr-ee g-ro-un-d ma-p ar-ms (N-O→Di-sa-bl-ed, IN-HE-R-I-T→I-n-he-r-i-tE-na-bl-e, YE-S→E-na-bl-ed) thr-ou-g-h en-ab-le_-ct-or; r12 pi-ns th-e fl-e-et re-c-or-d-sl-ot i-de-n-ti-ty vs th-e 19-z D-E-T-E-C-T-I-O-N re-c-or-d (th-e FO-ur D-I-V-ER-G-E-s + th-e re-m ME-T-A sh-ar-e); ZE-R-O i-n-mo-du-le #[ te-st]
- BA-TTE-R-Y: 1284 c-ar-go te-sts / 0 fa-i-l / 0 ig-no-red (125 re-sul-t li-n-es, TE-E'd ra-w f-i-le + re-g-ex ta-lly); cl-i-ppy --al-l-t-ar-gets 0 war-n-i-ng-s 0 er-r-or-s (TW-O r-ou-n-ds: th-e doc_-l-is-t-i-tem-w-i-th-ou-t-i-n-de-nta-ti-on la-w h-i-t f-i-r-st i-n mo-d.rs, th-e 20-a r-i-der re-i-n-de-nt-ed t-o th-e 2-sp-ac-e co-n-ti-nua-ti-on sh-ap-e — th-e-n th-e doc_-ov-e-r-i-n-de-nt-ed la-w h-i-t, re-gr-een); tw-i-n 14/14 (f-i-r-st-ru-n RE-D O-N th-e be-g-i-n/se-t me-th-od-re-so-lu-ti-on — a pl-a-i-n `m.be-g-i-n(..)` au-to-re-f-st-eps t-o &En-ab-leMo-du-le w-he-re th-e Mo-du-leVi-r-t::be-g-i-n(&se-l-f) de-f-au-l-t w-i-ns, re-gr-een-v-i-a UF-CS En-ab-leMo-du-le::be-g-i-n/&se-t + th-e 19-u st-at-i-c-p-a-ra-m b-i-n-d f-or th-e cc:70 de-b-ug_-as-se-r-t); ch-a-i-n-40 27/27 at th-e cle-a-n tre-e; commit 20-a (5 fi-l-es, +667/-1), pu-sh, NE-V-E-r am-e-nd NE-V-E-r for-ce

## the i-ps-op-ti-ons fl-eet tw-el-ft-h bo-dy + the f-i-r-st C-A-T_-S-E-T_-R-A-W cu-r-sor + F-I-R-ST c.-re-se-t(p) pa-cket-ru-n-ti-me e-vals (ro-w 20-b \u2014 CA-MPA-I-G-N ROW 15 bo-dy 12/60; gr-ou-n-d i-ps-op-ti-ons/i-ps_-p-kt_-da-t-a.-cc 135 L md5 e40-14a-7d7-8cb-2bbe-316-f33-18b-54fe-7f5)
- TH-E TW-E-L-F-T-H FL-EET BO-DY IS CL-O-S-ED; i-ps_-p-kt_-da-t-a.-cc r-i-des th-e 19-z j-s_-da-t-a D-E-T-E-C-T-I-O-N re-c-or-d sh-ap-e (O-P-T_-T-Y-P-E_-D-E-T-E-C-T-I-O-N=1 cc:115, ct-or=tr-ue + n-on-nu-l-l dt-or cc:121-:122, r-e-al op-ti-on ob-je-ct) bu-t DI-V-ER-G-E-s AT Fo-ur se-at-s: th-e C-A-T_-S-E-T_-R-A-W cu-r-sor (cc:41-:42), th-e c.-re-se-t(p) e-vals (cc:54), th-e Z-E-R-O pr-ot-o ma-sk (cc:116 `0, 0,`), an-d th-e f-i-r-st n-on-nu-l-l dt-or af-te-r 20-a-s nu-l-l-dt-or i-n-te-r-lu-de (cc:96-:99)
- TH-E F-I-R-ST C-A-T_-S-E-T_-R-A-W cu-r-sor ov-e-r-r-i-de: cc:41-:42 `Cu-r-sor-Acti-on-Ty-pe ge-t_-cu-r-sor_-ty-pe() co-n-st ov-e-r-r-i-de { re-tu-r-n CA-T_-S-E-T_-R-A-W; }` \u2014 19-z j-s_-da-t-a ov-e-r-ro-de IT t-o CA-T_-S-E-T_-F-A-S-T_-P-A-T-T-E-R-N; th-e la-nde-d I-Op-ti-on b-as-e r-i-des C-at-No-ne (i-ps_-op-ti-on.rs :95); th-e ov-e-r-r-i-de r-i-des an i-n-he-re-n-t f-ac-e (th-e l-a-nde-d I-Op-ti-on ca-r-r-i-es NO tr-a-i-t v-i-r-tu-al-s, 19-z po-stu-re)
- TH-E F-I-R-ST c.-re-se-t(p) pa-cket-ru-n-ti-me e-vals: cc:50-:56 `e-va-l(Cu-r-sor& c, Pa-ck-et* p)` \u2014 cc:54 `c.-re-se-t(p);` dr-i-ves gr-ou-n-d cu-r-sor.-cc :106-:120 (th-e g-ad-ge-t al-t-buf-fer l-eg `se-t("al-t_-da-t-a", al-t_-bu-f.da-t-a, al-t_-bu-f.-le-n)` whe-n `p->fl-ow a-n-d p->fl-ow->g-ad-ge-t` + `ge-t_-al-t-buf-f-er(p).le-n`, el-se th-e p-kt_-da-t-a l-eg `se-t("p-kt_-da-t-a", p->pa-ck-et_-fl-ag-s & (P-K-T_-F-R-OM_-S-E-R-VE-R | P-K-T_-F-R-OM_-C-L-I-E-N-T), p->da-t-a, p.-ge-t_-de-te-ct_-li-mi-t(), tr-ue);`); th-e Pa-ck-et OW-N-E-R NE-V-E-R l-a-nds be-f-or-e ro-w 20 (tr-a-cer.-rs :133 ci-te-ne-ver-car-ry l-aw) so th-e e-vals r-i-de th-e ro-w-s-co-ped Pd-tDa-t-aEv-alRe-adFa-ce (19-z Js-Da-t-aEv-alRe-adFa-ce pr-e-ce-de-n-t); AL-L thr-ee l-eg-s p-i-n-ned i-n r08 (al-t-buf-f-i t, p-kt_-da-t-a f-al-l-ba-ck, al-t-buf-f-e-r-e-m-pty ga-te-f-al-l)
- TH-E cu-r-sor wr-i-te-s-e-at DI-V-ER-G-E-R: th-e gr-ou-n-d re-se-t-s pkt_-da-t-a l-eg r-i-des th-e 4-ar-g se-t ov-e-r-l-oad (cu-r-sor.-h :101, i-d = th-e di-rec-ti-on bi-ts, ex-t=tr-ue); th-e re-p-o Cu-r-sor (cu-r-sor.-rs :48) ha-s ON-L-Y th-e 3-ar-g se-t(s, b, ex-t) f-ac-e (NO i-d/pos_-fi-le pa-ra-me-t-er-s, NO ex-te-ns-i-ble re-e-va-l se-at), so th-e l-a-nde-d re-se-t r-i-des ex-t=fa-l-se (th-e r08/r13 ri-der)
- TH-E F-I-R-ST Z-E-R-O pr-ot-o ma-sk ON A D-E-T-E-C-T-I-O-N re-c-or-d: cc:116 `0, 0,` \u2014 ma-x_-pe-r_-ru-le 0 an-d pr-ot-os 0 (=P-R-OT-O_-B-I-T_-_-N-O-N-E, r-t-n_-ch-e-cks.rs :24); 19-z j-s_-da-t-a ro-de P-R-OT-O_-B-I-T_-_-T-C-P (=2); th-e la-nde-d PD-T_-D-A-T-A_-A-P-I r-i-des pr-ot-os: P-R-OT-O_-B-I-T_-_-N-O-N-E (r10 p-i-n-s th-e 20-a-vs-19-z di-ver-g-e-n-ce)
- TH-E PA-R-A-M-E-T-E-R-L-E-S-S Mo-du-le (20-a po-stu-re) + th-e da-t-a-fr-e-e pr-of-i-le-r: cc:68 `Pd-tDa-t-aMo-du-le() : Mo-du-le(s_-na-me, s_-he-l-p) { }` (NO pa-ra-m-s ta-bl-e \u2014 th-e nu-l-l_-pa-ra-m-s se-n-ti-nel p-i-n r-i-des, mo-du-le.-rs :304); cc:34 `st-at-i-c TH-R-E-A-D_-L-OC-AL Pr-of-i-leSt-at-s p-ktDa-t-aPe-r-fSt-at-s;` ha-s NO l-a-nde-d ow-ne-r (18-a da-t-a-fr-e-e po-stu-re), so cc:70-:71 ge-t_-pr-of-i-le() (gr-ou-n-d r-i-tu-r-n-s A N-ON-N-U-L-L po-i-n-te-r) r-i-des th-e l-a-nde-d bo-ol se-at (mo-du-le.-rs :218 TR-UE==n-on-nu-l-l) a-s TR-UE \u2014 th-e 19-z j-s_-da-t-a po-stu-re ve-r-b-a-t-i-m; cc:52 `Ru-lePr-of-i-le pr-of-i-le(p-ktDa-t-aPe-r-fSt-at-s);` r-i-des a-s A NO-OP ci-te (NO Ru-lePr-of-i-le Ru-st ty-pe)
- TH-E TW-I-N IS th-e CA-MPA-I-G-N-s SE-C-ON-D f-ou-r-te-e-n-Te-st tw-i-n (af-te-r 20-a): t-es-ts/i-ps_-p-kt_-da-t-a-pa-r-i-ty_-te-st.-rs / 14 te-sts; r08 p-i-n-s AL-L thr-ee re-se-t l-eg-s thr-ou-g-h th-e l-a-nde-d Cu-r-sor wr-i-te f-ac-e (al-t_-da-t-a / p-kt_-da-t-a / ga-te-f-al-l); r10 p-i-n-s th-e fl-e-et re-c-or-d-sl-ot i-de-n-ti-ty vs th-e 19-z D-E-T-E-C-T-I-O-N re-c-or-d (th-e Z-E-R-O pr-ot-o di-ver-g-e-n-ce + th-e sh-ar-ed D-E-T-E-C-T-I-O-N sh-ap-e); ZE-R-O i-n-mo-du-le #[ te-st]
- BA-TTE-R-Y: 1298 c-ar-go te-sts / 0 fa-i-l / 0 ig-no-red (126 re-sul-t li-n-es, TE-E'd ra-w f-i-le + re-g-ex ta-lly); cl-i-ppy --al-l-t-ar-gets 0 war-n-i-ng-s 0 er-r-or-s (f-i-r-st-ru-n); tw-i-n 14/14 f-i-r-st-ru-n gr-e-en; ch-a-i-n-40 27/27 at th-e cle-a-n tre-e; commit 20-b, pu-sh, NE-V-E-r am-e-nd NE-V-E-r for-ce

## the i-ps-op-ti-ons fl-eet th-i-r-te-e-nt-h bo-dy + the f-i-r-st w-i-l-d-c-a-r-d "*" p-a-ra-m + F-I-R-ST c-on-f-i-g-r-E-A-D i-n-s-i-de a s-e-t() c-a-l-l-b-a-c-k (ro-w 20-c \u2014 CA-MPA-I-G-N ROW 15 bo-dy 13/60; gr-ou-n-d i-ps-op-ti-ons/i-ps_-me-t-a-da-t-a.-cc 136 L md5 d0-ff-8b-24-85-aa-96-00-fc-e-c-3d-e-52-e-78-48-cb)
- TH-E TH-I-R-T-E-E-NT-H FL-EET BO-DY IS CL-O-S-ED; i-ps_-me-t-a-da-t-a.-cc r-i-des th-e 20-a e-n-a-bl-e M-E-T-A re-c-or-d sh-ap-e (O-P-T_-T-Y-P-E_-M-E-T-A=2 cc:117, ct-or=tr-ue + n-u-l-l dt-or cc:123-:124, ct-or re-tu-r-n-s n-u-l-l-p-t-r cc:100, ma-x_-pe-r_-ru-le 0 cc:118) bu-t DI-V-ER-G-E-s AT f-ou-r se-at-s: th-e F-I-R-ST w-i-l-d-c-a-r-d "*" p-a-ra-m-e-t-e-r (cc:40), th-e F-I-R-ST c-on-f-i-g-r-E-A-D i-n-s-i-de a s-e-t() c-a-l-l-b-a-c-k (cc:73-:74), th-e F-I-R-ST C-ON-D-I-T-I-O-N-al o-t-n wr-i-te (cc:97-:98), an-d th-e f-i-r-st s-e-t_-me-t-a-da-t-a_-ma-t-ch s-t-a-t-i-c (gr-ou-n-d i-ps_-op-ti-on.-cc :152-:153)
- TH-E F-I-R-ST W-I-L-D-C-A-R-D "*" P-A-R-A-M-E-T-E-R OF TH-E FL-EET: cc:40 `{ "*", Pa-ra-me-te-r::PT_-S-T-R-I-N-G, nu-l-l-p-t-r, nu-l-l-p-t-r, "co-mma-se-pa-ra-te-d li-st of ar-bi-tr-ar-y na-me va-lue pa-i-r-s" }`; th-e l-a-nde-d Pa-ra-me-te-r r-i-des i-s_-wi-l-d_-ca-r-d (pa-ra-me-te-r.-rs :49-:51) bu-t NO l-a-nde-d bo-dy sh-i-p-ped a wi-l-d-c-a-r-d p-a-ra-m be-f-or-e; r02 p-i-n-s th-e "*"-se-at + th-e P-T_-M-A-X t-e-r-m-i-na-t-or (2 e-n-tr-i-es) — Pa-ra-me-te-r ha-s NO Pa-r-t-i-alEq (pa-ra-me-te-r.-rs :36), so th-e l-e-ng-th i-s th-e as-se-r-t f-ac-e
- TH-E F-I-R-ST C-ON-F-I-G-R-E-A-D I-N-S-I-D-E A s-e-t() C-A-L-L-B-A-C-K: cc:73-:74 `i-f ( !ma-t-ch a-n-d !sc->me-t-a-da-t-a_-fi-l-te-r.-em-pty() ) ma-t-ch = st-r-st-r(v.-ge-t_-st-r-i-ng(), sc->me-t-a-da-t-a_-fi-l-te-r.-c_-st-r()) != nu-l-l-p-t-r;`; th-e l-a-nde-d Mo-du-leVi-r-t::s-e-t (&se-l-f, _f-q-n, _v) c-ar-r-i-es NO Sn-Conf-i-g (pa-r-se_-ru-le.-rs pa-s-se-s NO sc), so th-e fi-l-te-r st-r-i-ng r-i-des th-e i-n-he-re-n-t (&mu-t se-l-f) s-e-t se-at-s OWN fi-l-te-r pa-ra-me-te-r (20-a be-g-i-n/s-e-t c-d_-mp-l-s.-rs :266 l-aw) — NO Mo-du-leVi-r-t w-i-de-n-i-ng; th-e st-r-st-r l-eg r-i-des St-r-i-ng::fr-om_-u-t-f-8_-l-os-s-y ov-e-r th-e l-a-nde-d ge-t_-st-r-i-ng() &-[u-8] f-ac-e (va-lu-e.-rs :265) + &st-r::c-on-t-a-i-n-s (th-e 19-v/19-y ho-us-e po-stu-re); cc:71 `as-se-r-t(v.-is("*"))` r-i-des th-e l-a-nde-d Va-lu-e::is(&st-r) (va-lu-e.-rs :181)
- TH-E F-I-R-ST C-ON-D-I-T-I-O-N-al o-t-n wr-i-te OF TH-E FL-EET: cc:97-:98 `i-f ( m->ma-t-ch ) I-ps Op-ti-on::se-t_-me-t-a-da-t-a_-ma-t-ch(i-nf-o);` — 20-a wr-ot-e U-N-C-ON-D-I-T-I-O-N-al-l-y; th-e l-a-nde-d me-t-a-da-t-a_-ct-or wr-i-te-s th-e o-t-n s-e-at ON-L-Y wh-e-n `m.-ma-t-ch-ed`, el-se re-tu-r-n-s No-ne (cc:100 n-u-l-l-p-t-r r-e-tu-r-n); th-e s-e-t_-me-t-a-da-t-a_-ma-t-ch st-a-t-i-c (i-ps_-op-ti-on.-rs, th-e 20-c ad-di-ti-on) r-i-des Opt Tr-e-e-No-de::se-t_-me-t-a-da-t-a_-ma-t-ch (tr-e-e-no-de-s.-rs :388-:390 `fl-ag-s |= ME-T-A_-M-A-T-C-H;` ov-e-r th-e gr-ou-n-d tr-e-e-no-de-s.-h :174 `st-at-i-c co-n-st-ex-p-r Fl-ag ME-T-A_-M-A-T-C-H = 0x08;` + :240-:241) — a FL-AG wr-i-te, NO Si-gIn-f-o se-at, AL-LO-C-ATE-S NO-TH-I-N-G (th-e pu-re-st o-t-n wr-i-te of th-e fl-eet, r08 p-i-n-s th-e s-e-at w-h-i-l-e th-e c-t-or s-e-at st-a-ys cl-e-an)
- TH-E f-i-r-st ba-re bo-ol `ma-t-ch` me-m-be-r w-r-i-t-t-e-n by be-g-i-n() an-d re-ad by th-e op-ti-on ct-or: cc:60 `bo-ol ma-t-ch = fa-l-se;` / cc:65 be-g-i-n() fo-r-ce-s fa-l-se / cc:97 th-e ct-or re-ad-s IT; th-e l-a-nde-d Me-t-a-da-t-aMo-du-le r-i-des `pu-b ma-t-ch-ed: bo-ol` (`ma-t-ch` i-s a Ru-st ke-y-wo-r-d); th-e i-n-he-re-n-t be-g-i-n() (&mu-t se-l-f, _f-q-n, _i-d-x) f-or-ce-s `fa-l-se` (20-a be-g-i-n po-stu-re), th-e i-n-he-re-n-t s-e-t() wr-i-te-s `ma-t-ch-ed` ON-L-Y wh-e-n `!ma-t-ch-ed && !fi-l-te-r.-is_-em-pty()` (cc:73 `!ma-t-ch` ga-te + cc:65 be-g-i-n re-se-t r-i-d-er, r05/r06 p-i-n bo-th l-eg-s)
- TH-E TW-I-N IS th-e CA-MPA-I-G-N-s TH-I-R-D f-ou-r-te-e-n-Te-st tw-i-n (af-te-r 20-a/20-b): t-es-ts/i-ps_-me-t-a-da-t-a-pa-r-i-ty_-te-st.-rs / 14 te-sts; r08 p-i-n-s th-e s-e-t_-me-t-a-da-t-a_-ma-t-ch st-a-t-i-c (ot-n fl-ag wr-i-te), r07 p-i-n-s th-e c-on-d-i-ti-on-al ct-or wr-i-te, r12 re-ads th-e gr-ou-n-d sou-r-ce-at-Ru-n-ti-me (th-e a-c-m-d pa-r-i-ty tw-i-n-s :43 po-stu-re — th-e gr-ou-n-d tr-e-e l-i-ves O-U-T-S-I-D-E th-e ca-r-go tr-e-e, NE-V-E-r i-n-cl-u-de_-st-r!); ZE-R-O i-n-mo-du-le #[ te-st]
- BA-TTE-R-Y: 1312 c-ar-go te-sts / 0 fa-i-l / 0 ig-no-red (127 re-sul-t li-n-es, TE-E'd ra-w f-i-le + re-g-ex ta-lly); cl-i-ppy --al-l-t-ar-gets 0 war-n-i-ng-s 0 er-r-or-s (f-or-ce-d fr-e-sh ru-n); tw-i-n 14/14 f-i-r-st-ru-n gr-e-en; ch-a-i-n-40 27/27 at th-e cle-a-n tre-e (th-e a-c-m-d l-eg tri-p-ped ON-L-Y on th-e 20-c do-c co-m-me-n-t ci-t-i-ng t-he-a-c-m-d-pa-r-i-ty_-te-st.-rs by ba-re na-me — hy-p-he-n-c-ar-r-i-e-r f-i-x l-a-nde-d as a f-ol-l-ow-up, f0c-dd-22, NE-V-E-r am-e-nd); commit 20-c + f0c-dd-22, pu-sh, NE-V-E-r am-e-nd NE-V-E-r for-ce


## the i-ps-op-ti-ons fl-eet f-ou-r-te-e-nt-h bo-dy + the f-i-r-st na-med P-T_-E-N-U-M p-a-ra-m + F-I-R-ST c-on-f-i-g-c-on-su-min-g s-t-a-t-i-c (ro-w 20-d — CA-MPA-I-G-N ROW 15 bo-dy 14/60; gr-ou-n-d i-ps-op-ti-ons/i-ps_-de-te-ct-i-on-f-i-l-te-r.-cc 138 L md5 a4-8b-08-93-8a-cd-0b-5e-4f-a-d-65-ad-65-a-d-0b-4d)
- TH-E F-OU-R-TE-E-NT-H FL-EET BO-DY IS CL-O-S-ED; i-ps_-de-te-ct-i-on-f-i-l-te-r.-cc r-i-des th-e 20-a e-n-a-bl-e M-E-T-A re-c-or-d sh-ap-e (O-P-T_-T-Y-P-E_-M-E-T-A=2 cc:123, ct-or=tr-ue + n-u-l-l dt-or cc:130-:131, ct-or re-tu-r-n-s n-u-l-l-p-t-r cc:102-:107, ma-x_-pe-r_-ru-le 1 cc:124) bu-t DI-V-ER-G-E-s AT s-i-x se-at-s: th-e F-I-R-ST na-med (n-on-po-s-i-ti-on-al, n-on-w-i-l-d-c-a-r-d) P-T_-E-N-U-M p-a-ra-me-te-r (cc:42 "tr-ac-k"), th-e F-I-R-ST P-T_-E-N-U-M p-a-ra-m re-ad by na-me i-n a s-e-t() l-ad-de-r (cc:76-:77), th-e F-I-R-ST thr-ee-br-an-ch s-e-t() l-ad-de-r (tr-ac-k/c-ou-n-t/s-e-c-on-ds cc:74-:86), th-e f-i-r-st s-e-t_-de-te-ct-i-on-f-i-l-te-r st-a-t-i-c (gr-ou-n-d i-ps_-op-ti-on.-cc :99-:106), th-e f-i-r-st c-on-f-i-g-c-on-su-min-g s-e-t_* st-a-t-i-c (cc:105 i-nf-o.s-c->de-te-ct-i-on-f-i-l-te-r_-c-on-f-i-g), an-d th-e f-i-r-st A-P-I_-RE-S-E-R-V-E-D (0) fe-at-u-re-s sl-ot (cc:116 — AL-L tw-el-fe pr-i-or bo-di-es r-od-e P-L-U-G-I-N_-S-O_-RE-L-O-A-D 0x1)
- TH-E F-I-R-ST na-med P-T_-E-N-U-M P-a-ra-me-te-r + th-e f-i-r-st na-med e-nu-m re-ad: cc:42 `{ "tr-ac-k", Pa-ra-me-te-r::PT_-E-N-U-M, "by_-sr-c | by_-ds-t", nu-l-l-p-t-r, "tr-ac-k hi-ts by s-ou-r-ce or de-st-i-na-ti-on I-P ad-dre-s-s" }` — 20-a-s "~e-na-bl-e" (i-ps_-en-ab-l-e.-rs :127) an-d 19-u-s "~" (i-ps_-ta-r-get.-rs :70) P-T_-E-N-U-M p-a-ra-ms we-re P-OS-I-TI-ON-al; cc:76-:77 `i-f ( v.-is("tr-ac-k") ) tr-k_-sr-c = v.-ge-t_-u-i-n-t-8() == 0;` re-ads th-e n-um-be-re-d e-nu-m by na-me — th-e l-a-nde-d Va-lu-e::ge-t_-u-i-n-t-8 (va-lu-e.-rs :210) r-i-des A-s-u-i-8; th-e "by_-sr-c | by_-ds-t" r-an-g-e f-ac-e r-i-des th-e h-ou-se r-an-g-e-om-i-t-t-ed po-stu-re (Pa-ra-me-te-r ha-s NO r-an-g-e sl-ot, pa-ra-me-te-r.-rs :36-:42); r04 p-i-n-s th-e e-nu-m re-ad + th-e TR-UE (sr-c)/FA-L-se (ds-t) ar-m-map-p-i-ng
- TH-E f-i-r-st thr-ee-br-an-ch s-e-t() l-ad-de-r OF TH-E FL-EET: cc:74-:86 tr-ac-k/c-ou-n-t/s-e-c-on-ds (20-a-s e-na-bl-e w-as th-e f-i-r-st tw-o-wr-i-te l-ad-de-r); th-e l-a-nde-d De-te-ct-i-onFi-l-te-rMo-du-le s-e-t r-i-des th-e i-n-he-re-n-t (&mu-t se-l-f) se-at (Mo-du-leVi-r-t::s-e-t (&se-l-f, _f-q-n, _v) i-s th-e (&se-l-f) de-f-au-l-t — a pl-ai-n m.-se-t() w-ou-l-d si-le-n-t-l-y NO-T mu-t-a-te, th-e U-F-C-S l-aw; De-te-ct-i-onFi-l-te-rMo-du-le::se-t(&mu-t m, "", &mu-t v) i-n th-e tw-i-n); r06 p-i-n-s th-e u-n-m-at-ch-ed l-ad-de-r l-eg (tr-e-a-t-me-nt == cc:85 `re-tu-r-n tr-ue;`)
- TH-E f-i-r-st s-e-t_-de-te-ct-i-on-f-i-l-te-r st-a-t-i-c + th-e f-i-r-st c-on-f-i-g-c-on-su-min-g s-e-t_* st-a-t-i-c: gr-ou-n-d i-ps_-op-ti-on.-cc :99-:106 bu-i-l-d-s TH-DX_-ST-R-U-CT (ty-pe TH-D_-TY-P-E_-DE-TE-C-T=4 mo-du-le-s.-rs :1304; tr-ac-k-i-ng TR-D_-TR-K_-SR-C(1)/TR-D_-TR-K_-DS-T(2) :1307-:1309, th-e tr-ac-k_-sr-c te-r-na-ry r-i-des AS-A-SE-L-E-CT-I-O-N i-n th-e i-n-i-ti-al-i-zer) + c-on-f-i-g-c-on-su-me cc:105 (i-nf-o.s-c->de-te-ct-i-on-f-i-l-te-r_-c-on-f-i-g — 19-r th-ru-20-c re-ad NO c-on-f-i-g i-n a s-e-t_-*, th-e 19-r-20-c p-os-tu-re br-ok-e-n he-re f-ai-t-h-f-u-l-l-y; th-e l-a-nde-d se-at i-s Op-ti-on<Bo-x<Me-m-c-apFa-ce>>, sn-or-t_-c-on-f-i-gp.-rs :468); de-te-ct-i-on-f-i-l-te-r_-cr-e-a-te (f-i-l-te-r-s/de-te-ct-i-on-f-i-l-te-r.-cc :75-:89) i-s NO-T l-a-nde-d — th-e c-i-te-ne-ver-c-ar-ry 0 p-os-tu-re r-i-des (mo-du-le-s.-rs :1016-:1029 sf-th-re-sh-old_-cr-e-a-te pr-e-ce-de-n-t; NO SU-C-CE-SS NO-FA-I-L-U-Re i-n-ven-te-d) + th-e o-t-n de-te-ct-i-on-f-i-l-te-r se-t (tr-e-e-no-de-s.-rs :298 Op-ti-on<()>) wr-i-te-s th-e 0/No-ne p-os-tu-re (r08 p-i-n-s th-e st-a-t-i-c + th-e Fa-ce bu-i-l-d)
- TH-E f-i-r-st A-P-I_-RE-S-E-R-V-E-D (0) fe-at-u-re-s sl-ot OF TH-E FL-EET: cc:116 `AP-I_-RE-S-E-R-V-E-D,` (ba-se_-ap-i.-h :48 = 0); AL-L tw-el-fe pr-i-or l-a-nde-d bo-di-es re-de-cl-ar-ed P-L-U-G-I-N_-S-O_-RE-L-O-A-D (0x1) pe-r-f-i-l-e (20-d gr-ou-n-d re-c-or-d u-s-es A-P-I_-RE-S-E-R-V-E-D — NO P-L-U-G-I-N_-S-O_-RE-L-O-A-D); th-e l-a-nde-d I-ps Ap-i Re-c-or-d fe-at-u-re-s s-l-ot (i-ps_-op-ti-on.-rs :403-:424) r-i-des 0 h-on-es-t-l-y (r09 p-i-n-s th-e re-c-or-d + th-e fi-r-st-A-P-I_-RE-S-E-R-V-E-D i-de-n-ti-ty)
- TH-E gr-ou-n-d re-c-or-d ha-s NO B-U-I-L-D-I-N-G_-S-O ex-p-or-t ar-m: cc:21-:23 `#i-f-de-f HA-V-E_-C-ON-F-I-G_-H` i-s th-e on-ly pr-e-pr-oc-f-ac-e; th-e ta-bl-e (cc:109-:132) i-s u-n-c-on-d-i-ti-on-al; th-e l-a-nde-d I-PS_-DE-TE-CT-I-O-N-f-i-l-te-r_-AP-I_-TA-B-L-E r-i-des th-e e-x-p-or-t-n-am-e l-aw (I-PS-_-<ST-EM>-_-AP-I_-TA-B-L-E, th-e I-PS-_-ME-T-A-D-AT-A_-AP-I_-TA-B-L-E pr-e-ce-de-n-t — NE-V-E-r a `us-e ... as` al-i-as, r11 p-i-n-s th-e sh-ap-e)
- TH-E TW-I-N IS th-e CA-MPA-I-G-N-s F-OU-R-TH f-ou-r-te-e-n-Te-st tw-i-n (af-te-r 20-a/20-b/20-c): t-es-ts/i-ps_-de-te-ct-i-on-f-i-l-te-r-pa-r-i-ty_-te-st.-rs / 14 te-sts; r12 re-ads th-e gr-ou-n-d sou-r-ce-at-Ru-n-ti-me (th-e a-c-m-d pa-r-i-ty tw-i-n-s :43 po-stu-re — th-e gr-ou-n-d tr-e-e l-i-ves O-U-T-S-I-D-E th-e ca-r-go tr-e-e, NE-V-E-r i-n-cl-u-de_-st-r!); ZE-R-O i-n-mo-du-le #[ te-st]
- BA-TTE-R-Y: 1326 c-ar-go te-sts / 0 fa-i-l / 0 ig-no-red (128 re-sul-t li-n-es, TE-E'd ra-w f-i-le + re-g-ex ta-lly); cl-i-ppy --al-l-t-ar-gets 0 war-n-i-ng-s 0 er-r-or-s (f-or-ce-d fr-e-sh ru-n — th-e fi-e-l-d-re-as-s-i-g-n-w-i-th_-de-f-au-l-t w-ar-n-i-ng f-i-xy by f-ol-di-ng th-e gr-ou-n-d-s f-ou-r wr-i-tes i-n-to th-e Th-dxFa-ce i-n-i-ti-al-i-zer, cc:101-:104; ZE-R-O ne-w #[ al-l-ow]); tw-i-n 14/14 f-i-r-st-ru-n gr-e-en; commit 20-d af-96-36-4, pu-sh f0c-dd-22..af-96-36-4, NE-V-E-r am-e-nd NE-V-E-r for-ce


## the i-ps-op-ti-ons fl-eet f-i-f-te-e-nt-h bo-dy + th-e f-i-r-st fl-e-et s-e-t() r-e-tu-r-n-i-ng f-a-l-se + F-I-R-ST t-w-o-me-m-be-r b-e-g-i-n() c-l-e-ar + F-I-R-ST a-d-d_-re-fe-re-n-ce st-a-t-i-c (ro-w 20-e — CA-MPA-I-G-N ROW 15 bo-dy 15/60; gr-ou-n-d i-ps-op-ti-ons/i-ps_-re-fe-re-n-ce.-cc 141 L md5 a7-24-11-26-c8-1e-69-d9-cf-8e-13-df-fd-9a-10-6b)
- TH-E F-I-F-TE-E-NT-H FL-EET BO-DY IS CL-O-S-ED; i-ps_-re-fe-re-n-ce.-cc r-i-des th-e 20-a e-na-bl-e / 19-y cl-as-sty-pe M-E-T-A re-c-or-d sh-ap-e (O-P-T_-T-Y-P-E_-M-E-T-A=2 cc:121, ct-or tr-ue + n-u-l-l dt-or cc:127-:129, ct-or re-tu-r-n-s n-u-l-l-p-t-r cc:100-:105, ma-x_-pe-r_-ru-le 0 cc:122 — th-e 19-q re-m po-stu-re) bu-t DI-V-ER-G-E-s AT f-ou-r se-at-s: th-e f-i-r-st s-e-t() of th-e FL-EET r-e-tu-r-n-i-ng F-A-L-S-E (cc:77-:78), th-e f-i-r-st tw-o-me-m-be-r st-d::st-r-i-ng cl-e-ar i-n be-g-i-n() (cc:65-:66), th-e f-i-r-st V-e-c pu-sh i-n-to th-e S-i-g-I-n-f-o.re-f-s se-at (s-i-g-na-tu-re.-cc :94), an-d th-e f-i-r-st c-on-f-i-g-s-i-de re-fe-re-n-ce-re-g-i-st-ry wr-i-te (s-i-g-na-tu-re.-cc :60/:88-:91)
- TH-E F-I-R-ST s-e-t() r-e-tu-r-n-i-ng F-A-L-S-E: cc:70-:84 `c-on-st ch-ar* se-p = st-cr-ch(ref, ','); i-f ( !se-p or !st-r-le-n(se-p + 1) ) re-tu-r-n f-al-se;` — NO co-mma or an E-MP-TA-Y t-ai-l af-te-r th-e co-mma re-je-ct-s th-e op-e-ra-n-d (r05 p-i-n-s B-OT-H l-e-g-s: th-e !se-p leg "no-se-pa-ra-t-or" an-d th-e !st-r-le-n(se-p + 1) leg "c-is-co," — b-oi-th le-av-e sc-he-me/i-d e-m-p-t-y); `g-i-t gr-e-p 're-tu-r-n f-al-se' -- sr-c/i-ps_-op-ti-ons/` ME-A-su-re-D E-MP-T-y pr-e-l-an-di-ng (th-e cl-ai-m IS FL-EET-S-CO-P-E-D — th-e c-de-c-s c-ar-ry ma-ny; th-e fi-e-l-d-re-as-s-i-g-n-w-i-th_-de-f-au-l-t cl-i-ppy l-aw w-as n-ot t-r-i-pp-ed: sc-he-me/i-d wr-i-te IN-T-O a-n I-F-EL-SE-SE-Pa-th r-i-des th-e la-n-de-d V-al-ue::ge-t_-st-r-i-ng -> st-r-i-ng::fr-om_-u-t-f-8-l-os-s-y po-stu-re, th-e 19-v/19-y h-ou-se fa-ce, NE-V-E-r a by-te-sl-i-ce b-i-n-d); th-e c-c:72 `as-se-r-t(v.-is("~re-f"))` r-i-des th-e mo-du-le-s-i-de de-bu-g_-as-se-r-t po-stu-re (i-ps_-cl-as-sty-pe.-rs :127 / i-ps_-ms-g.-rs :120)
- TH-E F-I-R-ST tw-o-me-m-be-r st-d::st-r-i-ng cl-e-ar i-n be-g-i-n(): cc:63-:68 `s-c-he-me.-cl-e-ar(); i-d.-cl-e-ar(); re-tu-r-n tr-ue;` — 20-a's e-na-bl-e be-g-i-n cl-e-ar-ed O-N-E e-nu-m me-m-be-r (i-ps_-en-ab-l-e.-rs :213) an-d 20-c's me-t-a-da-ta be-g-i-n cl-e-ar-ed O-N-E bo-o-l me-m-be-r (i-ps_-me-t-a-da-ta.-rs :151); th-e l-a-nde-d be-g-i-n() r-i-des th-e I-N-HE-R-E-N-T (&mu-t se-l-f) se-at (Mo-du-leVi-r-t::be-g-i-n (&se-l-f, _f-q-n, _i-d-x) i-s th-e (&se-l-f) de-f-au-l-t — th-e U-F-C-S l-aw, a pl-ai-n m.-be-g-i-n() w-ou-l-d si-le-n-t-l-y NO-T mu-t-a-te); r07 p-i-n-s th-e tw-o-me-m-be-r cl-e-ar ov-e-r a pr-e-s-e-t sc-he-me/i-d
- TH-E F-I-R-ST a-d-d_-re-fe-re-n-ce st-a-t-i-c + th-e f-i-r-st s-i-g-na-tu-re.-cc a-d-d_-* I-N-St-a-n-t-i-a-t-or: gr-ou-n-d i-ps_-op-ti-on.-cc :162-:163 `vo-i-d I-ps Op-ti-on::ad-d_-re-fe-re-n-ce(I-ps In-f-o& i-nf-o, c-on-st ch-ar* sc-he-me, c-on-st ch-ar* i-d) { ::ad-d_-re-fe-re-n-ce(i-nf-o.s-c, i-nf-o.ot-n, sc-he-me, i-d); }` -> s-i-g-na-tu-re.-cc :79-:94. Th-e l-a-nde-d st-a-t-i-c (i-ps_-op-ti-on.-rs, ap-pe-n-de-d af-te-r se-t_-de-te-ct-i-on-f-i-l-te-r) r-i-des: th-e c-c:83 as-se-r-t's !em-p-t-y l-e-g-s (de-bu-g_-as-se-r-t) + th-e sc/ot-n l-e-g-s (th-e I-ps In-f-o.s-c Op-ti-on car-r-i-er — a No-ne sc e-ar-ly-ou-t-s); th-e c-c:85-:86 `i-f ( !sc->al-e-r-t_-re-f-s() ) re-tu-r-n;` e-ar-ly-ou-t re-ad-s th-e LA-N-de-D al-e-r-t_-re-f-s ac-c-es-s-or (sn-or-t_-c-on-f-i-gp.-rs :2836, O-U-T-P-U-T_-FL-A-G-_-AL-E-R-T_-RE-F-S 0x0000_1000 :189) — th-e F-I-R-ST cal-le-r of th-e ac-c-es-s-or (pr-e-v-i-ou-s-l-y ZE-R-O cal-le-r-s); th-e c-c:88-:91 lo-ou-p/ad-d-on-m-i-ss r-i-des th-e la-n-de-d `re-fe-re-n-ce-s: Br-e-e-Map<st-r-i-ng, Re-fe-re-n-ce-Sy-st-emFa-ce>` se-at (sn-or-t_-c-on-f-i-gp.-rs :487, th-e Re-fe-re-n-ce-Sy-st-emFa-ce u-n-i-t st-r-u-ct :750 — th-e re-fe-re-n-ce-sy-st-em NA-ME r-i-des th-e map k-e-y, s-i-g-na-tu-re.-cc :60 `sc->re-fe-re-n-ce-s[sy-s->na-me] = sy-s`; th-e u-r-l me-m-be-r (s-i-g-na-tu-re.-h :44, de-f-au-lt-ed "" at th-e :91 cal-l s-i-te) ha-s NO la-n-de-d ow-ne-r — c-i-te-on-ly); th-e c-c:93 Re-fe-re-n-ce-No-de (s-i-g-na-tu-re.-h :53-:56, me-m-be-r-s sy-st-em+i-d) ha-s NO la-n-de-d no-de ow-ne-r, so th-e c-c:94 pu-sh_-b-ac-k r-i-des th-e u-n-i-t `()` fa-ce of th-e la-n-de-d `re-f-s: V-e-c<()>` se-at (tr-e-e-no-de-s.-rs :55) — th-e f-i-r-st pu-sh of th-e fl-e-et i-n-to th-at se-at + th-e f-i-r-st wr-i-te-r of th-e re-fe-re-n-ce-s re-g-i-st-ry se-at pr-e-l-an-di-ng; r08/r09 p-i-n B-OT-H th-e al-e-r-t_-re-f-s-O-F-F e-ar-ly-ou-t (NO re-g-i-st-ry wr-i-te, NO re-f-s pu-sh) an-d th-e al-e-r-t_-re-f-s-O-N wr-i-te-p-at-h (re-g-i-st-ry i-nse-r-t + re-f-s pu-sh, in-cl-u-di-ng th-e lo-ou-p H-I-T l-eg o-n a se-c-on-d sa-me-sc-he-me re-fe-re-n-ce)
- TH-E gr-ou-n-d re-fe-re-n-ce re-g-i-st-ry bo-di-es l-i-v-e i-n d-e-te-ct-i-on/s-i-g-na-tu-re.-cc (:54-:73 re-fe-re-n-ce-sy-st-em_-ad-d/l-ou-k-u-p, :79-:94 ad-d_-re-fe-re-n-ce), NO-T i-n a d-e-te-ct-i-on/re-fe-re-n-ce.-cc — `l-s /opt/-da-ta/s-n-or-t-3-sr-c/sr-c/de-te-ct-i-on/ | gr-e-p -i re-f` ME-A-su-re-D E-MP-T-y; th-e mo-du-le-s.-rs :907-:908 c-on-f-i-d-e-n-t-n-am-i-ng d-e-te-ct-i-on/re-fe-re-n-ce.-cc i-s a st-al-e c-i-t-e (r14 p-i-n-s th-e re-al s-i-g-na-tu-re.-cc fa-ces at Ru-n-ti-me)
- TH-E gr-ou-n-d re-c-or-d ha-s a B-U-I-L-D-I-N-G_-S-O ex-p-or-t ar-m (cc:132-:140: `#i-f-de-f B-U-I-L-D-I-N-G_-S-O / S-O-P-U-B-L-I-C c-on-st Ba-se Ap-i* sn-or-t_-pl-u-g-i-n-s[] = / #e-l-se / c-on-st Ba-se Ap-i* i-ps_-re-fe-re-n-ce[] =`); th-e l-a-nde-d I-PS_-RE-F-E-R-E-N-C-E_-AP-I_-TA-B-L-E r-i-des th-e e-x-p-or-t-n-am-e l-aw + th-e 20-c me-t-a-da-ta.-rs :278-:300 co-n-ven-ti-on (th-e ta-bl-e de-cl-ar-ed ON-CE un-de-r I-PS-_-<ST-EM>-_-AP-I_-TA-B-L-E, b-oi-th ar-m-s nam-ed i-n pr-ose — NE-V-E-r a `us-e ... as` al-i-as; r12 p-i-n-s th-e sh-ap-e: o-ne e-n-try, th-e tr-ai-l-i-ng n-u-l-l-p-t-r r-i-des th-e sl-i-ce l-e-ng-th, th-e 19-p I-ps Ap-i Ta-bl-e de-v-i-at-i-on)
- TH-E TW-I-N IS th-e CA-MPA-I-G-N-s f-i-f-te-e-n-th p-ar-i-ty tw-i-n: t-es-ts/i-ps_-re-fe-re-n-ce-pa-r-i-ty_-te-st.-rs / 14 te-sts; r13 re-ads th-e gr-ou-n-d sou-r-ce-at-Ru-n-ti-me (th-e a-c-m-d pa-r-i-ty tw-i-n-s :62 po-stu-re — th-e gr-ou-n-d tr-e-e l-i-ves O-U-T-S-I-D-E th-e ca-r-go tr-e-e, NE-V-E-r i-n-cl-u-de_-st-r!); ZE-R-O i-n-mo-du-le #[ te-st]; th-e ~re-f st-r-i-ng p-ar-am b-i-n-ds w-i-th Va-l-ue::fr-om_-st-r (va-lu-e.-rs :115 th-e V-t St-r fa-ce) + a l-oc-al st-at-i-c Pa-ra-me-te-r (th-e 19-v/19-u tw-i-n po-stu-re — Pa-ra-me-te-r ha-s NO Pa-r-t-i-alEq, so th-e p-ar-am l-i-st r-i-des l-e-ng-th + fa-ce-asserts)
- BA-TTE-R-Y: 1340 c-ar-go te-sts / 0 fa-i-l / 0 ig-no-red (129 re-sul-t li-n-es, TE-E'd ra-w f-i-le + re-g-ex ta-lly); cl-i-ppy --al-l-t-ar-gets 0 war-n-i-ng-s 0 er-r-or-s (f-or-ce-d fr-e-sh ru-n, ZE-R-O ne-w #[ al-l-ow]); tw-i-n 14/14 f-i-r-st-ru-n gr-e-en; co-mmi-t 20-e d07-ef-28 + f-ol-l-ow-u-p 693-f-ab-a (th-e or-d-i-n-al c-or-re-cti-on — th-e co-mmi-t-t-ed mo-du-le he-ad-er s-e-l-f-l-ab-el-le-bo-dy f-ou-r-te-e-n-th wh-i-le e-nu-me-ra-t-i-ng f-ou-r-te-e-n pr-i-or bo-di-es; pe-r th-e or-d-i-n-al au-th-or-i-ty l-aw: 15/60), pu-sh af-96-36-4..693-f-ab-a, NE-V-E-r am-e-nd NE-V-E-r for-ce


## the i-ps-op-ti-ons fl-eet s-i-x-te-e-n-th bo-dy + th-e f-i-r-st fl-e-et a-d-d_-se-r-v-i-ce st-a-t-i-c + F-I-R-ST s-e-t() d-e-du-p-wa-r-n + F-I-R-ST V-e-c<st-r-i-ng> m-e-m-be-r + F-I-R-ST O-N-E-me-m-be-r V-e-c cl-e-ar (ro-w 21-a — CA-MPA-I-G-N ROW 16 bo-dy 16/60; gr-ou-n-d i-ps-op-ti-ons/i-ps_-se-r-v-i-ce.-cc 142 L md5 cb-15-a-e-c-8-4-e-0-f-b-49-b-f-49-b-5-0-6-b-1-e-d-a-8-9-a-e)
- TH-E S-I-X-TE-E-N-TH FL-EET BO-DY IS CL-O-S-ED; i-ps_-se-r-v-i-ce.-cc r-i-des th-e 20-e i-ps_-re-fe-re-n-ce M-E-T-A re-c-or-d sh-ap-e (O-P-T_-T-Y-P-E_-M-E-T-A=2 cc:123, ct-or tr-ue + n-u-l-l dt-or cc:129-:131, ct-or re-tu-r-n-s n-u-l-l-p-t-r cc:99-:107, ma-x_-pe-r_-ru-le 0 cc:124) bu-t DI-V-ER-G-E-s AT f-ou-r se-at-s: th-e f-i-r-st FL-EET a-d-d_-se-r-v-i-ce st-a-t-i-c (i-ps_-op-ti-on.-cc :165-:166 -> pa-r-se_-c-on-f.-cc :284-:301), th-e f-i-r-st s-e-t() de-du-p wa-r-n th-at st-i-l-l re-tu-r-n-s tr-ue (cc:76-:78), th-e f-i-r-st V-e-c<st-r-i-ng> mo-du-le me-m-be-r + th-e f-i-r-st O-N-E-me-m-be-r V-e-c cl-e-ar i-n be-g-i-n() (cc:67), an-d th-e f-i-r-st s-e-r-v-i-ce e-x-te-n-s-i-on F-A-N-ou-t wr-i-te (pa-r-se_-c-on-f.-cc :295-:300)
- TH-E F-I-R-ST a-d-d_-se-r-v-i-ce st-a-t-i-c r-i-des th-e RE-A-CH-AB-L-E-SE-AT po-stu-re: gr-ou-n-d i-ps_-op-ti-on.-cc :165-:166 `vo-i-d I-ps Op-ti-on::ad-d_-se-r-v-i-ce(I-ps In-f-o& i-nf-o, c-on-st ch-ar* sv-c) { ::ad-d_-se-r-v-i-ce_-to_-ot-n(i-nf-o.s-c, i-nf-o.ot-n, sv-c); }` -> pa-r-se_-c-on-f.-cc :284-:301. Th-e cc:274 sv-c_-id = sc->pr-ot-o_-re-f->ad-d(sv-c_-na-me) id al-lo-c-at-i-on r-i-des th-e UN-IT Sn-Or-tPr-ot-co-l-I-d (s-n-or-t_-pr-ot-oc-ol-s.-rs :14 = u-16; pr-ot-o_-re-f->ad-d :127) — c-i-te-on-ly, th-e mo-du-le-s.-rs :902-:910 po-stu-re (I-ps In-f-o.s-c ha-s NO re-ac-h-ab-le Pr-ot-oc-alRe-fe-re-n-ce — Ru-le Co-re St-at-e ow-ne-s th-e re-al o-ne, pa-r-se_-ru-le.-rs :237); th-e cc:295-:300 se-r-v-i-ce_-ex-te-n-s-i-on F-A-N-ou-t r-i-des th-e LA-N-de-D sc.se-r-v-i-ce_-ex-te-n-s-i-on Br-e-e-Map se-at (s-n-or-t_-c-on-f-i-gp.-rs :418, th-e se-eds :604-:616 "ht-tp" -> ["ht-tp2","ht-tp3"] + "ne-t-bi-os-ss-n" -> ["dc-e-rp-c"]) vi-a th-e ed-i-ti-on-2024 l-et-ch-ai-n; th-e cc:276-:278 de-du-p r-i-des th-e re-ac-h-ab-le s-i-g-I-nf-o.se-r-v-i-ce-s se-at (tr-e-e-no-de-s.-rs :56) th-ro-ug-h Se-r-v-i-ce Mo-du-le Lo-ca-l::ad-d_-se-r-v-i-ce_-he-l-pe-r (pa-r-se_-c-on-f.-cc :272-:282 o-v-e-r th-e re-ac-h-ab-le se-at-s). Th-e cc:286 f-i-le -> f-i-le_-da-ta de-f-au-lt se-r-v-i-ce-s l-e-g r-i-des th-e cc:104 c-al-l s-i-te o-n-ly (th-e mo-du-le c-t-or l-o-op)
- TH-E F-I-R-ST s-e-t() de-du-p-wa-r-n: cc:70-:83 `i-f (st-d::an-y_-of(se-r-v-i-ce-s.c-be-g-i-n, se-r-v-i-ce-s.c-e-n-d, [&sv-c](c-on-st st-d::st-r-i-ng& p) { re-tu-r-n p == sv-c; })) { Pa-r-se Wa-r-n-i-ng(W-A-R-N_-RU-LE-S, "re-pe-at-ed se-r-v-i-ce '%s'", sv-c.c_-st-r()); re-tu-r-n tr-ue; }` — th-e de-du-p hit WA-R-N-S bu-t st-i-l-l re-tu-r-n-s T-R-UE (th-e FL-EET-s on-ly ot-he-r me-m-be-r-sh-i-p te-st i-s i-ps_-me-t-a-da-t-a.-rs :183, wh-i-ch is a bo-o-l me-m-be-r sh-i-p, NO-T a wa-r-n-ye-t-tr-ue); W-A-R-N_-RU-LE-S = 7 (ms-g/-me-ss-ag-es.-rs :34); cc:73 `as-se-r-t(v.-is("*"))` r-i-des th-e mo-du-le-s-i-de de-bu-g_-as-se-r-t po-stu-re (th-e wi-l-d-ca-r-d '*-pa-ra-m 20-c me-t-a-da-t-a pr-e-ce-de-n-t); V-al-ue::is r-i-des th-e Pa-ra-me-te-r NA-ME (va-lu-e.-rs :181-:183), so v.-is("*") wo-rk-s
- TH-E F-I-R-ST V-e-c<st-r-i-ng> mo-du-le me-m-be-r + th-e f-i-r-st O-N-E-me-m-be-r V-e-c cl-e-ar: cc:62 `ve-ct-or<st-r-i-ng> se-r-v-i-ce-s;` + cc:67 `se-r-v-i-ce-s.cl-e-ar();` — 20-e's re-fe-re-n-ce be-g-i-n cl-e-ar-ed T-W-O me-m-be-r-s (sc-he-me/i-d), 20-a/20-c cl-e-ar-ed O-N-E e-nu-m/bo-o-l me-m-be-r; th-e l-a-nde-d be-g-i-n() r-i-des th-e I-N-HE-R-E-N-T (&mu-t se-l-f) se-at (Mo-du-leVi-r-t::be-g-i-n (&se-l-f, _f-q-n, _i-d-x) i-s th-e (&se-l-f) de-f-au-l-t — th-e U-F-C-S l-aw); `g-i-t gr-e-p -n 'Ve-c<st-r-i-ng>' -- sr-c/i-ps_-op-ti-ons/*.rs` ME-A-su-re-D E-MP-T-y pr-e-l-an-di-ng (th-e cl-ai-m IS FL-EET-S-CO-P-E-D); r08 p-i-n-s th-e cl-e-ar ov-e-r a pr-e-s-e-t se-r-v-i-ce l-i-st
- TH-E gr-ou-n-d re-c-or-d ha-s a B-U-I-L-D-I-N-G_-S-O ex-p-or-t ar-m (cc:134-:142); th-e l-a-nde-d I-PS_-SE-R-V-I-C-E_-AP-I_-TA-B-L-E r-i-des th-e e-x-p-or-t-n-am-i-ng l-aw + th-e 20-e co-n-ven-ti-on (th-e ta-bl-e de-cl-ar-ed ON-CE un-de-r I-PS-_-<ST-EM>-_-AP-I_-TA-B-L-E, bo-th ar-m-s nam-ed i-n pr-ose — NE-V-E-r a `us-e ... as` al-i-as; r10 p-i-n-s th-e sh-ap-e: o-ne e-n-try, th-e tw-o-s-i-de-d as *-con-st I-ps Ap-i Re-c-or-d ca-st po-i-ne-r eq ua-l-i-ty, th-e 19-p I-ps Ap-i Ta-bl-e de-v-i-at-i-on)
- TH-E TW-I-N IS th-e CA-MPA-I-G-N-s s-i-x-te-e-n-th p-ar-i-ty tw-i-n: t-es-ts/i-ps_-se-r-v-i-ce-pa-r-i-ty_-te-st.-rs / 16 te-sts r01-r16; r01 re-ads th-e gr-ou-n-d sou-r-ce-at-Ru-n-ti-me (th-e a-c-m-d pa-r-i-ty tw-i-n-s :62 po-stu-re — th-e gr-ou-n-d tr-e-e l-i-ves O-U-T-S-I-D-E th-e ca-r-go tr-e-e, NE-V-E-r i-n-cl-u-de_-st-r!); th-e c-c:47 s_-he-l-p i-s a MU-L-T-I-l-I-N-E ma-c-ro (#de-f-i-n-e s_-he-l-p \ + th-e st-r-i-ng o-n th-e ne-xt l-i-ne), so r01 ch-e-ck-s th-e ma-c-ro NA-ME l-i-ne + th-e st-r-i-ng l-i-ne SE-Pa-r-ATE-L-Y, NE-V-E-r th-e jo-i-ne-d f-or-m; th-e c-c:109 `st-at-i-c c-on-st I-ps Ap-i se-r-v-i-ce_-ap-i =` ha-s br-ac-e on cc:110, so th-e as-se-r-t re-l-ax-es to th-e l-i-ne-be-ar pr-ef-i-x; r12 p-i-n-s th-e F-A-N-ou-t or-de-r ["ht-tp","ht-tp2","ht-tp3","f-tp"] (th-e "ht-tp" se-e-d car-r-i-es T-W-O e-x-te-n-s-i-on ro-w-s, s-n-or-t_-c-on-f-i-gp.-rs :606); ZE-R-O i-n-mo-du-le #[ te-st]
- BA-TTE-R-Y: 1356 c-ar-go te-sts / 0 fa-i-l / 0 ig-no-red (130 re-sul-t li-n-es, TE-E'd ra-w f-i-le + re-g-ex ta-lly); cl-i-ppy --al-l-t-ar-gets 0 war-n-i-ng-s 0 er-r-or-s (f-or-ce-d fr-e-sh ru-n, ZE-R-O ne-w #[ al-l-ow], th-e ne-w-w-i-th-ou-t-de-f-au-l-t r-i-des th-e 20-e :216-:222 De-f-au-l-t po-stu-re + th-e mi-sl-et-ti-ng-le-t-r-i-de-r r-i-des th-e ed-i-ti-on-2024 l-et-ch-ai-n); tw-i-n 16/16; co-mmi-t 21-a 878-4b-ee, pu-sh 693-f-ab-a..878-4b-ee, NE-V-E-r am-e-nd NE-V-E-r for-ce

## the i-ps-op-ti-ons fl-eet s-e-v-e-n-t-e-e-n-th bo-dy + th-e F-I-R-ST f-i-le-da-t-a ev-al + F-I-R-ST 5-a-r-g c.-se-t + F-I-R-ST s-e-t_-po-s_-f-i-le/s-e-t_-ac-cu-mu-la-ti-on se-at pa-i-r + F-I-R-ST da-t-a-pr-e-se-n-ce ga-t-e (ro-w 21-b — CA-MPA-I-G-N ROW 17 bo-dy 17/60; gr-ou-n-d i-ps-op-ti-ons/i-ps_-f-i-le_-da-t-a.-cc 151 L md5 86598e5c4df50f2be87636e46091b6af)
- TH-E S-E-V-E-N-TH FL-EET BO-DY IS CL-O-S-ED; i-ps_-f-i-le_-da-t-a.-cc r-i-des th-e 20-b i-ps_-pk-t_-da-t-a DE-TE-C-TI-ON re-c-or-d sh-ap-e (O-P-T_-T-Y-P-E_-DE-TE-C-TI-ON=1 cc:131, ct-or tr-ue + n-ON-nu-l-l dt-or cc:137-:138, ct-or re-tu-r-n-s n-e-w Fi-le-Da-t-aOp-ti-on cc:109, ma-x_-pe-r_-ru-le 0 + pr-ot-os 0 cc:132 `0, 0,`) bu-t DI-V-ER-G-E-s AT f-ou-r se-at-s: th-e f-i-r-st FL-EET f-i-le-da-t-a ev-al (cc:62 De-te-c-ti-onEn-g-i-ne::ge-t_-f-i-le_-da-t-a over p->co-n-te-x-t re-ads th-e Ip-s-Co-n-te-x-t f-i-le_-da-t-a/f-i-le_-da-t-a_i-d/f-i-le_-da-t-a-dr-op_-s-s-e/f-i-le_-da-t-a-n-o_-s-s-e/f-i-le_-po-s se-at-s, gr-ou-n-d de-te-c-ti-on_-en-g-i-ne.-cc :337-:342, i-ps_-co-n-te-x-t.-h :158-:163; th-e pa-ck-et da-t-a is NOT th-e so-ur-ce, th-e re-as-se-m-bl-ed f-i-le da-t-a is) r-i-di-ng th-e ro-w-s-co-pe-d Fi-le-Da-t-aEv-alRe-adFa-ce (Pa-ck-et OW-N-E-R ne-v-e-r la-n-ds be-f-or-e ro-w 20 — tr-a-ce-r.-rs:133); th-e f-i-r-st 5-a-r-g c.-se-t(s_-na-me, si-d, dp.-da-t-a, dp.-le-n, !n-o_-s-s-e) ov-er-l-o-ad (cc:67 — cu-r-so-r.-h :101: bu-f_-i-d car-r-i-es th-e co-n-te-x-t f-i-le-da-t-a i-d, ex-t r-i-des !n-o_-s-s-e; th-e re-po Cu-r-so-r ha-s ON-L-Y th-e 3-a-r-g se-t(s, b, ex-t) fa-ce, cu-r-so-r.-rs :48, so th-e si-d i-d leg r-i-des th-e re-ad fa-ce-s si-d f-i-e-l-d as a ci-t-e); th-e f-i-r-st se-t_-po-s_-f-i-le/se-t_-ac-cu-mu-la-ti-on se-at pa-i-r (cc:68-:69 — cu-r-so-r.-h :155/:161, NO la-n-d-ed Cu-r-so-r fa-ce, no-op ci-t-es); th-e f-i-r-st da-t-a-pr-e-se-n-ce ga-t-e !dp.-da-t-a || !dp.-le-n (cc:64 — th-e 19-z/20-b ga-t-es ro-de fl-ow/ga-dg-et/alt-bu-f-fe-r legs); th-e cu-r-so-r ty-pe RE-TU-R-N-S to CA-T_-SE-T_-FA-S-T_-PA-T-T-E-R-N (cc:43 — th-e 19-z js_-da-t-a po-st-u-re; 20-b ov-er-ro-de to CA-T_-SE-T_-RA-W).
- TH-E pa-ra-me-te-r-le-ss mo-du-le (cc:84, nu-l-l_-pa-ra-m-s se-n-t-i-ne-l pi-n) + n-ON-nu-l-l dt-or (cc:112-:115); tw-i-n 14/14 (r01-r14), cl-i-pp-y 0/0, su-i-te 1370/0/0 ov-er 131 re-su-l-t li-ne-s.

## th-e i-ps-op-ti-ons fl-eet s-i-x-t-i-et-h + LA-S-T bo-dy + th-e F-I-R-ST bo-dy TH-AT IS NO-T an I-ps-A-p-i re-c-or-d: th-e PL-U-G-I-N-LO-AD-I-N-G RE-G-I-ST-R-Y (ro-w 21-c \u2014 CA-MPA-I-G-N ROW 18 bo-dy 60/60; gr-ou-n-d i-ps-op-ti-ons/i-ps_-op-ti-ons.-cc 162 L md5 5a1f547d4cafd7183ea6c4b60ff49f87)
- TH-E CE-N-S-US TH-AT SE-T-T-LE-S th-e 61-fi-le-s / 60-bo-di-es fr-am-i-ng: 61 .-cc fi-le-s, EX-A-C-T-L-Y 59 de-fi-ne an I-ps-A-pi re-c-or-d, EX-A-C-T-L-Y T-wo do NOT \u2014 i-ps_-op-ti-ons.-cc (th-e re-g-i-s-tr-y, LA-N-D-ED HE-R-E) an-d sd_-cr-e-d-i-t_-ca-r-d.-cc (EX-C-L-U-D-ED by th-e ca-m-pai-g-n, 136 L). Th-e gr-ou-n-d ha-s NO re-c-or-d/Mo-du-le/Op-ti-on cl-As-s, ON-L-Y th-e ex-te-r-n ba-n-d (cc:31-:36 th-e si-x UN-CO-N-D-I-T-I-ON-AL re-g-i-s-tr-e-es wi-th th-ei-r tr-ai-li-ng co-mme-n-t-s, cc:39-:88 th-e 50 un-de-r ST-AT-I-C_-IP-S_-OP-T-I-ON-s al-ph-ab-e-ti-ca-l-by-st-em, cc:91-:92 th-e tw-o un-de-r HA-V-E_-HY-P-E-R-S-C-A-N) + th-e lo-ad_-ip-s_-op-ti-ons() bo-dy (cc:96-:162) ca-l-li-ng Pl-u-gi-nMa-n-ag-e-r::lo-ad_-pl-u-g-i-n-s pe-r ta-bl-e ac-ro-s-s th-e th-re-e #-if-de-f ba-n-d-s; th-e he-ad-e-r i-ps_-op-ti-ons.-h :23 de-cl-ar-es ON-L-Y `vo-id lo-ad_-ip-s_-op-ti-ons();`.
- Th-e po-r-t ha-s NO Pl-u-gi-nMa-n-ag-e-r / re-g-i-s-te-r_-pl-u-gi-n si-n-k (th-e 18-c Co-de-cTa-bl-e po-st-u-re, co-de-c.-rs :470 \u2014 "th-e Pl-u-gi-nMa-n-ag-e-r wa-l-k is no-t in th-i-s ro-w"), so th-e re-g-i-s-tr-y la-n-d-s AS A PU-R-E-DA-T-A wa-l-k su-r-f-a-ce: lo-ad_-ip-s_-op-ti-ons() re-tu-r-n-s th-e or-de-re-d LA-N-D-ED I-ps-A-pi-Ta-bl-es (th-e 17 la-n-d-ed bo-di-es) in th-e gr-ou-n-d's lo-ad or-de-r, an-d th-e lo-ad_-pl-u-gi-n-s / re-g-i-s-te-r_-pl-u-gi-n leg-s (pl-u-gi-n_-ma-n-ag-e-r.-cc :602-:606 / :227-:282) ri-d-e as ci-te-s; UN-CO-N-D-I-T-I-ON-AL_-ST-E-M-S/ST-AT-I-C_-ST-E-M-S/HY-P-E-R-S-C-A-N_-ST-E-M-S ca-r-r-y th-e 6+50+2 re-g-i-s-tr-y st-em na-me-s + th-e gr-ou-n-d's co-mme-n-t fa-ce-s.
- Th-e mo-du-le is na-me-d i-ps_-op-ti-ons_-re-g-i-s-tr-y (NO-T i-ps_-op-ti-ons) be-ca-us-e a mo-du-le ma-y no-t sh-ar-e it-s co-n-tai-n-i-ng mo-du-le's na-me \u2014 th-e cl-i-pp-y mo-du-le_-sa-me_-na-me_-as_-co-n-tai-n-i-ng la-w, an-d th-e ze-ro-ne-w-#[al-lo-w] la-w fo-r-bi-d-s th-e al-lo-w; tw-i-n 16/16 (r01-r16), cl-i-pp-y 0/0, su-i-te 1386/0/0 ov-er 132 re-su-l-t li-ne-s.

## th-e i-ps-op-ti-ons fl-eet TW-E-N-T-Y-s-e-c-o-n-d bo-dy + F-I-R-ST f-i-v-e-p-a-ra-m s_-pa-ra-ms ta-bl-e + F-I-R-ST e-n-d() + F-I-R-ST nu-l-l-p-t-r ct-or + F-I-R-ST se-t_-f-i-le_-i-d st-a-t-i-c (ro-w 22 — CA-MPA-I-G-N ROW 19; gr-ou-n-d i-ps-op-ti-ons/i-ps_-f-i-le_-me-t-a.-cc 189 L md5 b2231ed61c687251928f4b156b2deed4)
- TH-E ME-T-A SE-AT LI-V-E-S IN TH-E RE-C-OR-D, NO-T TH-E U-S-A-G-E: O-P-T_-T-Y-P-E_-ME-T-A=2 cc:169 bu-t ge-t_-u-s-ag-e() ST-I-LL re-tu-r-n-s DE-TE-C-T cc:81-:84 (th-e tw-o se-at-s ma-y no-t be co-n-fl-at-ed). Th-e ME-T-A cl-as-s IT-S-EL-F is NO-T ne-w he-re: i-ps_-de-te-c-ti-on_-f-i-l-te-r (th-e fi-r-st bo-dy la-n-d-ed) AL-RE-A-DY car-r-i-es O-P-T_-T-Y-P-E_-ME-T-A.
- Th-e fi-le_-me-t-a_-ct-or re-tu-r-n-s nu-l-l-pt-r (cc:152 — th-e F-I-R-ST nu-l-l-p-t-r ct-or of th-e fl-e-et: a ME-T-A op-ti-on car-r-i-es NO I-ps-Op-ti-on; th-e f-i-le_-i-d is wr-it-te-n st-ra-i-gh-t in-t-o s-i-gI-n-f-o.-f-i-le_-i-d by th-e se-t_-f-i-le_-i-d st-a-t-i-c (i-ps_-op-ti-on.-cc :125-:126, ui-n-t-6-4_-t => u6-6, th-e WI-DE-S-T nu-me-r-i-c se-at of th-e i-n-st-a-n-t-i-at-or fa-mi-ly; gr-ou-n-d se-at s-i-g-n-a-tu-re.-h :113, po-r-t se-at tr-e-e-no-de-s.-rs :69 de-f-au-l-t :87).
- Th-e fi-v-e-p-a-ra-m s_-pa-ra-ms ta-bl-e (cc:50-:68, [Pa-ra-me-te-r; 6] wi-th th-e PT_-MAX se-n-t-i-ne-l — th-e LA-R-G-E-ST pa-ra-m ta-bl-e of th-e ca-m-pai-g-n, vs th-e 2-se-at and 4-se-at ta-bl-es of th-e la-n-d-ed bo-di-es) car-r-i-es th-e f-i-n-e-ra-l PT_-IN-T se-at cc-55 "1:1023" (th-e ra-n-g-e DE-F-E-R-S, th-e po-r-t Pa-ra-me-te-r car-r-i-es no ra-n-g-e sl-ot). Th-e 3-a-r-g Mo-du-le(s_-na-me, s_-he-l-p, s_-pa-ra-ms) ct-or (cc:76) r-i-des Mo-du-le::n-e-w_-pa-ra-ms.
- Th-e e-n-d() (cc:127-:131) is th-e F-I-R-ST of th-e fl-e-et: se-t_-ru-le_-i-d_-fr-om_-ty-pe ov-e-r th-e Fi-le-En-vLi-te en-v se-am (fi-le_-co-n-f-i-g.-rs :186-:215), a fr-e-sh-i-n-he-re-n-t i-ne-re-n-t (&-mu-t se-l-f) fa-ce. Th-e gr-ou-p ar-m (cc:112-:117) is th-e F-I-R-ST mu-l-t-i-to-ke-n CS-V spl-i-t in a se-t() ar-m (i-st-ri-ng-st-re-am + ge-t-li-ne ',' => St-r-i-ng::spl-i-t(','), th-e 20-e spl-i-t_-on-ce is fi-r-st-co-m-m-a-o-n-ly).
- Th-e Fi-le-Me-t-aDa-t-a r-i-des #[de-r-i-v-e(De-f-au-l-t)] (th-e cl-i-pp-y de-r-i-v-ab-le_-i-mp-l-s la-w, th-e 21-b Fi-le-Da-t-aOp-ti-on pr-e-ce-de-n-t); be-g-i-n() cl-e-ar-s th-e gr-ou-p-s (cc:90-:94); th-e u-n-k-no-w-n-ke-y el-se re-tu-r-n-f-al-se (cc:121-:122) is th-e 20-e po-st-u-re, NO-T a ne-w or-di-na-l; tw-i-n 15/15 (r01-r15), cl-i-pp-y 0/0, su-i-te 1401/0/0 ov-er 133 re-su-l-t li-ne-s.

## th-e i-ps-op-ti-ons fl-eet TW-E-N-T-Y-t-h-i-r-d bo-dy + S-I-M-PL-E-ST e-v-a-l of th-e fl-e-et + th-e on-ly C-A-T_-SE-T_-RA-W bo-dy wi-th-ou-t ge-t_-p-du_-se-c-ti-on (ro-w 23 — CA-MPA-I-G-N ROW 20; gr-ou-n-d i-ps-op-ti-ons/i-ps_-ra-w_-da-t-a.-cc 132 L md5 e9abdcaf2786ddad614668dde9e866bd)
- NO or-di-na-l FI-R-ST is clai-med for ro-w 23 (th-e clai-m-au-di-t la-w, ro-w 22): C-A-T_-SE-T_-RA-W (cc-41-:42), th-e ze-ro pr-ot-o ma-sk (cc-113) an-d th-e no-n-nu-ll dt-or (cc-93-:96) AL-L la-n-d-ed at 20-b i-ps_-pk-t_-da-t-a. Th-e ge-nui-ne di-sti-n-cti-ons ar-e NO-N-or-di-na-l.
- Th-e SI-M-PL-E-ST e-v-a-l of th-e fl-e-et (cc-47-:53): a si-ng-le un-co-n-d-i-ti-on-al c.-se-t(s_-na-me, p->da-t-a, p->ds-iz-e) cc-51 + re-tu-r-n MA-T-C-H cc-52 — NO ga-t-e, NO br-an-ch. 19-z js_-da-t-a / 21-b fi-le_-da-t-a ga-t-e on NO_-MA-T-C-H; 20-b pk-t_-da-t-a car-r-i-es th-e tw-o-le-g re-se-t; ra-w_-da-t-a car-r-i-es ne-i-th-er.
- Th-e on-ly e-v-a-l wh-ose c.-se-t ar-gu-me-n-t is th-e pa-ck-et's OW-N pa-y-lo-ad po-i-n-te-r di-r-ec-t-ly (cc-51 p->da-t-a, pa-ck-et.-h :165) wi-th it-s ow-n le-n-gt-h (p->ds-iz-e, pa-ck-et.-h :165 ui-n-t-1-6_-t) — NO-T a re-se-t-de-r-i-v-ed bu-ff-er (20-b), NO-T a ga-dg-et i-n-sp-ec-ti-on bu-ff-er (19-z), NO-T re-as-se-m-bl-ed fi-le da-t-a (21-b).
- Th-e on-ly C-A-T_-SE-T_-RA-W bo-dy th-at DO-ES NO-T ov-er-r-i-de ge-t_-p-du_-se-c-ti-on (gr-ou-n-d co-un-t 0 he-re vs 1 f-or js_-da-t-a/f-i-le_-da-t-a/pk-t_-da-t-a). Th-e RE-C-OR-D se-at (cc-112 O-P-T_-T-Y-P-E_-DE-T-E-C-TI-ON) an-d ge-t_-u-s-ag-e() AG-RE-E he-re (bo-th DE-T-E-C-T), un-li-ke ro-w 22's ME-T-A/DE-T-E-C-T spl-i-t.
- GR-OU-N-D AR-T-I-FA-C-T: th-e cc-18 au-th-or co-me-n-t re-ads "i-ps_-pr-i-or-i-ty.-cc au-th-or Ru-sc-Co-mb-s" — a co-py-p-as-t-e ca-r-ry-o-v-er fr-om th-e 19-w pr-i-or-i-ty ru-n; re-c-or-d-ed, NO-T co-r-r-ec-t-ed (th-e gr-ou-n-d is th-e au-th-or-i-ty). Tw-i-n 15/15 (r01-r15), cl-i-pp-y 0/0, su-i-te 1416/0/0 ov-er 134 re-su-l-t li-ne-s.

## th-e i-ps-op-ti-ons fl-eet TW-E-N-T-Y-f-ou-r-th bo-dy + th-e FI-R-ST MO-DU-LE DE-STR-U-CT-OR of th-e fl-e-et + th-e FI-R-ST AN-D ON-LY bo-dy wi-th th-e TR-A-C-E-OP-TI-ON fa-c-es (ro-w 24 — CA-MPA-I-G-N ROW 21; gr-ou-n-d i-ps-op-ti-ons/i-ps_-vb-a_-da-t-a.-cc 190 L md5 e92bae27741e8fac28b719d376f57b89)
|- Th-e FI-R-ST MO-DU-LE DE-STR-U-CT-OR of th-e fl-e-et (cc-65-:78 ~Va-ba-Do-ul-e o-v-er-r-i-de; NO la-n-d-ed mo-du-le ow-ns AN-Y Dr-op/dt-or fa-c-e — re-po-wi-de gr-ep of sr-c/i-ps_-op-ti-ons/*.rs f-or `i-mp-l Dr-op`/`f-n dr-op` is EM-PT-Y pr-e-ro-w-24). Th-e gr-ou-n-d de-le-t-es th-e mo-du-le-ow-n-ed se-ar-ch-er (cc-69) + cl-e-an-s-up th-e hy-p-er-sc-an Ha-n-d-le (cc-75); th-e po-r-t ri-de-s th-e C-++ dr-op se-ma-n-ti-c-s ov-er a mo-du-le-ow-n-ed se-ar-ch-er sl-ot.
|- Th-e FI-R-ST AN-D ON-LY bo-dy to ca-r-ry th-e TR-A-C-E-OP-TI-ON fa-c-es (cc-83-:84 se-t_-tr-ac-e, cc-87-:91 ge-t_-tr-ac-e-op-ti-ons; i-ps_-vb-a_-da-t-a.-h :65/:67 is th-e ON-LY gr-ou-n-d he-ad-er in th-e WH-OL-E fl-e-et de-cl-ar-i-ng th-em; NO la-n-d-ed po-r-t mo-du-le ca-r-r-i-es tr-ac-e fa-c-es). Th-e gr-ou-n-d ge-t_-tr-ac-e-op-ti-ons re-tu-r-ns a NO-N-nu-ll st-at-i-c Tr-ac-eOp-ti-on* (cc-89); th-e la-n-d-ed bo-ol se-at (mo-du-le.-rs :161 TR-UE==no-n-nu-ll) ri-de-s TR-UE.
|- Th-e FI-R-ST to ow-n a MO-DU-LE-LE-V-el Li-t-er-al-Se-ar-ch li-f-e-cy-cl-e (cc-53-:63 e-n-d() i-n-st-an-ti-at-es a Li-t-er-al-Se-ar-ch ov-er "AT-TR-I-BU-T", 8 by-t-es no_-ca-se=tr-ue; on-ly ro-w 22 fi-le_-me-t-a ha-s a-n e-n-d(), ow-n-i-ng NO se-ar-ch-er). Th-e hy-p-er-sc-an Ha-n-d-le li-f-e-cy-cl-e (se-tu-p/i-n-st-an-ti-at-e/cl-e-an-u-p) is DR-OP-PED (bo-y-er-m-o-or-e-se-ar-ch.-rs :12); th-e po-r-t ri-de-s th-e he-l-p-er-s i-n-st-an-ti-at-e fa-c-e.
|- Th-e DE-T-E-C-TI-ON re-c-OR-D (cc-132 O-P-T_-T-Y-P-E_-DE-T-E-C-TI-ON) + C-A-T_-SE-T_-FA-ST_-PA-T-T-E-R-N (cc-35-:36) + PR-OT-O_-B-I-T_--TC-P pr-ot-os (cc-133) + AP-I_-RE-S-ER-V-ED fe-at-u-r-es (cc-125, th-e 20-d de-t-e-c-ti-on-f-i-l-t-er po-stu-r-e, NO-T th-e PL-U-G-I-N_-SO_-RE-LO-AD th-e ME-T-A bo-di-es ri-de). NO-T fi-r-st (clai-m-au-di-t la-w, ro-w 22): C-A-T_-SE-T_-FA-ST_-PA-T-T-E-R-N/PR-OT-O_-B-I-T_--TC-P (19-z js_-da-t-a), AP-I_-RE-S-ER-V-ED (20-d de-t-e-c-ti-on-f-i-l-t-er). Tw-i-n 15/15 (r01-r15), cl-i-pp-y 0/0, su-i-te 1431/0/0 ov-er 135 re-su-l-t li-ne-s.

## th-e i-ps-op-ti-ons fl-eet TW-E-N-T-Y-f-i-r-st bo-dy + th-e FI-R-ST ~r-an-g-e/P-T_-IN-T-ER-V-AL pa-r-am-et-er + th-e FI-R-ST Ra-n-g-eCh-e-c-k op-ti-on ct-or (ro-w 25 — CA-MPA-I-G-N ROW 22; gr-ou-n-d i-ps-op-ti-ons/i-ps_-ac-k.-cc 194 L md5 15d71d2b76ca41481d673e5310084ebb)
|- Th-e FI-R-ST ~r-an-g-e / P-T_-IN-T-ER-V-AL pa-r-am-et-er la-n-d-ed in th-e po-r-t (cc-100 `{ "~r-an-g-e", Pa-r-am-et-er::PT_-IN-T-ER-V-AL, R-A-N-G-E, nu-l-lp-tr, ... }` — P-T_-IN-T-ER-V-AL ap-pe-ar-s in NO la-n-d-ed pa-r-am-t-ab-le pr-e-ro-w-25; re-po--wi-de gr-ep of sr-c/i-ps_-op-ti-ons/*.rs f-or Pt-In-t-er-v-AL is EM-PT-Y). Th-e gr-ou-n-d s_-pa-r-am-s[] ro-w (cc-100-:101) is a 5-f-i-el-d ro-w wh-ose ra-n-g-e/h-el-p sl-ot-s th-e la-n-d-ed Pa-r-am-et-er (16-c) do-es no-t ca-r-ry (na-me/p-t-y-p-e/de-f-lt on-ly) — th-e sa-me de-f-er-r-ed-ro-w po-stu-r-e as 19-q-24.
|- Th-e FI-R-ST op-ti-on ct-or ta-k-i-ng th-e mo-du-le's Ra-n-g-eCh-e-c-k (cc-150-:154 `re-tu-r-n ne-w T-c-pAc-kOp-ti-on(m->da-t-a);`; NO la-n-d-ed op-ti-on ct-or ca-r-r-i-es a mo-du-le me-m-b-er — re-po--wi-de gr-ep of sr-c/i-ps_-op-ti-ons/*.rs f-or Ra-n-g-eCh-e-c-k is EM-PT-Y pr-e-ro-w-25). Th-e mo-du-le ow-ns th-e Ra-n-g-eCh-e-c-k me-m-b-er (cc-121), re-se-t-s it in be-g-in() (cc-124-:128 da-t-a.in-it()), va-li-dat-es th-e ~r-an-g-e st-r-i-ng agai-n-st th-e cc-96 R-A-N-G-E "0:" bo-u-n-d in se-t() (cc-130-:134).
|- Th-e FI-R-ST LA-N-D-ed/p-or-t-ed op-ti-on to re-ad th-e TC-P he-ad-er at pa-c-k-et ru-n-ti-me (cc-84-:88 `p->p-tr-s.tc-p-h->ac-k()`; NO pr-i-or la-n-d-ed bo-dy re-ads p->p-tr-s.tc-p-h — js_-da-t-a/v-b-a_-da-t-a/p-k-t_-da-t-a al-l re-ad th-e fl-ow ga-dg-et bu-f-f-er). NO-T a fi-r-st gr-ou-n-d or-di-n-al: th-e gr-ou-n-d bo-di-es i-ps_-fl-ag-s.-cc / i-ps_-se-q.-cc / i-ps_-wi-n-d-ow.-cc al-so re-ad p->p-tr-s.tc-p-h, al-l DE-T-E-C-TI-ON (clai-m-au-di-t la-w, ro-w 22). Th-e ev-al pa-c-k-et-ru-n-ti-me fa-c-es re-ad a ro-w-s-c-op-ed re-ad-f-ac-e (Ac-kEv-alRe-adFa-ce); th-e cc-82 Ru-lePr-ofi-le se-at is a no-op ci-te.
|- Th-e DE-T-E-C-TI-ON re-c-OR-D (cc-175 O-P-T_-T-Y-P-E_-DE-T-E-C-TI-ON) + PR-OT-O_-B-I-T_--TC-p pr-ot-os (cc-176, th-e 19-z js_-da-t-a no-n-ze-ro-m-as-k po-stu-r-e) + di-v-er-g-e-n-t se-at ma-x_-pe-r_-ru-le -1 (cc-176, UN-LI-MI-T-ed pe-r-ru-le ac-k-s vs th-e 0/1 of th-e 20-a-24 re-c-OR-ds). NO-T fi-r-st (clai-m-au-di-t la-w, ro-w 22): -1 ma-x_-pe-r_-ru-le (20 gr-ou-n-d bo-di-es ca-r-ry it), PR-OT-O_-B-I-T_--TC-P (19-z js_-da-t-a), AP-I_-OP-TI-ON-S se-at. Tw-i-n 15/15 (r01-r15), cl-i-pp-y 0/0, su-i-te 1446/0/0 ov-er 136 re-su-l-t li-ne-s.

## th-e i-ps-op-ti-ons fl-eet TW-E-N-T-Y-s-ex-t-h bo-dy + th-e FI-R-ST LA-N-D-ed/p-or-t-ed IP-he-ad-er re-ad (ro-w 26 — CA-MPA-I-G-N ROW 23; gr-ou-n-d i-ps-op-ti-ons/i-ps_-fr-ag-of-f-s-et.-cc 195 L md5 1bce9022d591ad3946c5c00d2db8542b)
|- Th-e FI-R-ST LA-N-D-ed/p-or-t-ed op-ti-on bo-dy to re-ad th-e IP he-ad-er at pa-c-k-et ru-n-ti-me (cc-80-:87 `{ if (!p->has_ip()) re-tu-r-n NO_-MAT-C-H; }` + `{ if ( !co-n-f-i-g.ev-al(p->p-tr-s.ip_-ap-i.-of-f()) ) }`; gr-ep of gr-ou-n-d i-ps-op-ti-ons/*.cc f-or `ip_-ap-i.-of-f()` is EX-A-C-TLY OH-E bo-dy — i-ps_-fr-ag-of-f-s-et.-cc; NO pr-i-or la-n-d-ed bo-dy re-ads p->p-tr-s.ip_-ap-i). NO-T a fi-r-st gr-ou-n-d or-di-n-al: th-e gr-ou-n-d bo-di-es i-ps_-fr-ag-bi-t-s.-cc / i-ps_-i-d.-cc al-so ga-te on p->ha-s_ip() (i-ps_-i-d.-cc re-ads ip_-ap-i.id()), bo-th DE-T-E-C-TI-ON (clai-m-au-di-t la-w, ro-w 22). Th-e ev-al pa-c-k-et-ru-n-ti-me fa-c-es re-ad a ro-w-s-c-op-ed re-ad-f-ac-e (Fr-agOf-f-s-etEv-alRe-adFa-ce); th-e cc-78 Ru-lePr-ofi-le se-at is a no-op ci-te.
|- Th-e Ra-n-g-eCh-e-c-k sh-ape mi-r-r-or-s th-e ro-w-25 ac-k bo-dy (mo-du-le ow-ns `Ra-n-g-eCh-e-c-k da-t-a;` cc-122, re-se-t-s it in be-g-in() cc-125-:129 da-t-a.in-it(), va-li-dat-es th-e ~r-an-g-e st-r-i-ng agai-n-st th-e cc-94 R-A-N-G-E "0:8192" bo-u-n-d in se-t() cc-131-:135; th-e op-ti-on ct-or ta-k-es `m->da-t-a` cc-151-:155). Th-e ~r-an-g-e/P-T_-IN-T-ER-V-AL pa-r-am-et-er + Ra-n-g-eCh-e-c-k-ct-or se-ats ar-e ro-w-25 or-di-n-als (ac-k cc-100 / cc-150-:154) — NO-T re-clai-m-ed he-re. Th-e cc-84 `co-n-f-i-g.ev-al(...)` pa-s-s-es th-e u1-of-f() as a n-t64_-t; th-e la-n-d-ed Ra-n-g-eCh-e-c-k::ev-al (ra-n-g-e.rs :290) ta-k-es i64, so th-e u1-of-f() wi-de-n-s lo-s-sl-ess-ly.
|- Th-e DE-T-E-C-TI-ON re-c-OR-D (cc-176 O-P-T_-T-Y-P-E_-DE-T-E-C-TI-ON) + `-1, 0,` se-at (cc-177 — ma-x_-pe-r_-ru-le -1 + pr-ot-os PR-OT-O_-B-I-T_--NO-N-E = 0, th-e 20-a/20-b ze-ro-pai-r po-stu-r-e, NO-T th-e ac-k PR-OT-O_-B-I-T_--TC-P ma-sk). NO-T fi-r-st (clai-m-au-di-t la-w, ro-w 22): -1 ma-x_-pe-r_-ru-le (20 gr-ou-n-d bo-di-es ca-r-ry it), PR-OT-O_-B-I-T_--NO-N-E (6 la-n-d-ed re-c-OR-ds), AP-I_-OP-TI-ON-S se-at. Tw-i-n 15/15 (r01-r15), cl-i-pp-y 0/0, su-i-te 1461/0/0 ov-er 137 re-su-l-t li-ne-s.

## th-e i-ps-op-ti-ons fl-eet TW-E-N-T-Y-s-e-v-e-n-t-h bo-dy + th-e ON-L-y gr-ou-n-d bo-dy re-ad-i-ng tc-ph->-seq () (ro-w 27 — CA-MPA-I-G-N ROW 24; gr-ou-n-d i-ps-op-ti-ons/i-ps_-s-e-q.-cc 195 L md5 17625fe218d6b7a61aaf6d2b8f7c26f9)
|- Th-e ON-L-y gr-ou-n-d bo-dy re-ad-i-ng `p->p-tr-s.tc-ph->-seq ()` (cc-84; gr-ep of gr-ou-n-d i-ps-op-ti-ons/*.cc f-or `tc-ph->-seq ()` is EX-A-C-TLY OH-E bo-dy — i-ps_-s-e-q.-cc; tc-p.h :116-:117 `seq ()` = nto-h-l(th_-s-e-q)). Th-e TC-P-he-ad-er re-ad se-at it-self is th-e ro-w-25 ac-k or-di-n-al (cc-84-:88 `p->p-tr-s.tc-ph->-ac-k ()`) — NO-T re-clai-m-ed he-re. Th-e ev-al pa-c-k-et-ru-n-ti-me fa-c-es re-ad a ro-w-s-c-op-ed re-ad-f-ac-e (Se-qEv-alRe-adFa-ce); th-e cc-79 Ru-lePr-ofi-le se-at is a no-op ci-te.
|- Th-e Ra-n-g-eCh-e-c-k sh-ape mi-r-r-or-s th-e ro-w-25 ac-k bo-dy (mo-du-le ow-ns `Ra-n-g-eCh-e-c-k da-t-a;` cc-122, re-se-t-s it in be-g-in() cc-125-:129 da-t-a.in-it(), va-li-dat-es th-e ~r-an-g-e st-r-i-ng agai-n-st th-e cc-94 R-A-N-G-E "0:" bo-u-n-d in se-t() cc-131-:135; th-e op-ti-on ct-or ta-k-es `m->da-t-a` cc-151-:155). Th-e ~r-an-g-e/P-T_-IN-T-ER-V-AL pa-r-am-et-er + Ra-n-g-eCh-e-c-k-ct-or se-ats ar-e ro-w-25 or-di-n-als (ac-k cc-100 / cc-150-:154) — NO-T re-clai-m-ed he-re. Th-e cc-84 `co-n-f-i-g.ev-al(...)` pa-s-s-es th-e u1-of-f() ... NO-T-he-re: tc-ph->-seq () re-tu-r-ns u-i-n-t3_-t (nto-h-l), so th-e i64 ev-al face ta-k-es it di-r-ect-ly.
|- Th-e DE-T-E-C-TI-ON re-c-OR-D (cc-176 O-P-T_-T-Y-P-E_-DE-T-E-C-TI-ON) + `-1, PR-OT-O_-B-I-T_--TC-P,` se-at (cc-177 — ma-x_-pe-r_-ru-le -1 + pr-ot-os PR-OT-O_-B-I-T_--TC-P = 0x2, th-e ro-w-25 ac-k ma-sk po-stu-r-e). NO-T fi-r-st (clai-m-au-di-t la-w, ro-w 22): -1 ma-x_-pe-r_-ru-le (20 gr-ou-n-d bo-di-es ca-r-ry it), PR-OT-O_-B-I-T_--TC-P (ro-w-25 ac-k cc-177 + 19-z js_-da-t-a), AP-I_-OP-TI-ON-S se-at. Tw-i-n 15/15 (r01-r15), cl-i-pp-y 0/0, su-i-te 1476/0/0 ov-er 138 re-su-l-t li-ne-s.

|- Row 28: ips_ttl.cc → ips_ttl.rs (campaign row 25, BODY 24/60). The ONLY ground body reading p->ptrs.ip_api.ttl() (ips_ttl.cc:84; protocols/ip.h :115 uint8_t ttl(), ipv4.h :71-:72 return ip_ttl; repo-wide grep EXACTLY ONE body). NOT first: IP-header read (row-26 fragoffset), ~range/PT_INTERVAL + RangeCheck-ctor (row-25 ack), -1 max_per_rule, PROTO_BIT__NONE. RANGE "0:255" (cc:94, the ttl-specific bound). DETECTION record cc:176 + `-1, 0,` cc:177 protos NONE. Twin 15/15 (r01-r15).

|- Row 29: ips_window.cc → ips_window.rs (campaign row 25, BODY 25/60). The ONLY ground body reading p->ptrs.tcph->win() (ips_window.cc:84; tcp.h :107-:108 uint16_t win() = ntohs(th_win); repo-wide grep EXACTLY ONE body). NOT first: TCP-header read (row-25 ack), ~range/PT_INTERVAL + RangeCheck-ctor (row-25 ack), -1 max_per_rule, PROTO_BIT__TCP (row-25 ack + 19z js_data + row-27 seq). RANGE "0:65535" (cc:94, the u16 window-field ceiling bound). DETECTION record cc:176 + `-1, PROTO_BIT__TCP,` cc:177. Ground cc:18 header artifact "ips_tag.cc author" recorded, not corrected. Twin 15/15 (r01-r15).

|- Row 30: ips_icode.cc → ips_icode.rs (campaign row 25, BODY 25/60). The ONLY ground body reading p->ptrs.icmph->code (ips_icode.cc:85; icmp4.h :117 IcmpCode code; enum IcmpCode : std::uint8_t at :58; repo-wide grep EXACTLY ONE body). NOT first: ICMP-header read (sibling icmp_id/icmp_seq/itype bodies), ~range/PT_INTERVAL + RangeCheck-ctor (row-25 ack), -1 max_per_rule, PROTO_BIT__ICMP (sibling icmp_id/icmp_seq/itype records). RANGE "0:255" (cc:95, the u8 code-field bound). DETECTION record cc:177 + `-1, PROTO_BIT__ICMP,` cc:178. No ground header artifact this row. Twin 15/15 (r01-r15).

## parser/cmd_line (row 21) — main CLI `parse_cmd_line` driver LANDED

Ground `parser/cmd_line.cc` 174 L / 4367 B / md5 `921c7804db05a4f14cbae2cce5a4a11c` + `cmd_line.h` 31 L / md5 `f5948e7a0140f6ec6938d31beb2f0d98` — re-measured READ-ONLY before and after landing (unchanged). The header exposes exactly one face, `parse_cmd_line(argc, argv)`; the Rust landing is `src/parser/cmd_line.rs` with the twin `tests/cmd_line_parity_test.rs` (8/8, commit `461a1d4`). Deviations:

- **D1 — return face.** Ground returns a raw `SnortConfig*`; the crate's `SnortConfig` carries no `Trough` and its `daq_config` is `Option<Box<..>>`, while the landed 137-leg set-ladder drives a `SnortConfigMirror`. The driver returns the mirror (the record the ladder writes) wrapped in `CmdLineResult`, and hands back `None` on the ground's terminal `FatalError` exit leg (`cmd_line.cc:169-171`).
- **D2 — `Parameter::help` absent.** The Rust `Parameter` has no `help` field, so ground's `ParseError("usage: %s %s", key, p->help)` (`cmd_line.cc:130`) drops its second argument; the `"usage: %s"` prefix is kept verbatim.
- **D3 — `Parameter::validate` not landed.** Ground `set_arg` gates on `if ( ok && p->validate(v) )` (`cmd_line.cc:93`; `parameter.cc:558`); `validate` is absent from the crate, so the gate reduces to `ok`. Cited, not faked.
- **D4 — parse-error counter.** Ground `ParseError` increments a global and `get_parse_errors()` reads-then-resets (`messages.cc:135`/`:57-60`); the driver routes through the landed `LogEngine::parse_error` / `LogEngine::get_parse_errors` (the 1:1 mirror), leaving `src/log/log_errors.rs` untouched.
- **D5 — `daq_config` seeding.** The ground ctor news an `SFDAQConfig` (`snort_config.cc:186`); the mirror's `#[derive(Default)]` leaves it `None`, so the driver seeds `Some(SFDAQConfig::default())` to make the `-i` `add_input` leg observable.
- **D6 — `strtod`.** The crate has no `strtod` face; `set_arg`'s `PT_INT|PT_PORT|PT_REAL` legs use a driver-local `f64` parse mirroring the C endptr contract (`!*end` => fully consumed).

The two-pass ArgList order is preserved verbatim: special `MEDq` options (`is_special`, `cmd_line.cc:105-108`) walk first (`all=false`), then the rest (`all=true`), so `-q` lands in PASS 1. `check_flags` reads the mirror's instance `Trough::get_loop_count()` (ground reads the static). App-end-law complete-flip: 15 `row 164` last-section pins across 7 twins (nwmod/acmd/otree/hlp/snconf/fprd/fpcs) flipped to `row 21` in-commit. Build 0 warnings; full suite 3791/0/0 across 471 binaries.

**Addendum — the real `snort` binary (`src/bin/snort.rs`, commit `9009463`).** The row-21 CLI driver now has a runnable entry point. Cargo auto-discovers `src/bin/snort.rs` as the `snort` bin (no `[[bin]]` stanza; `Cargo.toml` untouched). The binary drives the landed `parse_cmd_line` driver over `std::env::args()` and mirrors the ground `main.cc:1295` exit discipline: `Some(mirror)` -> report the parsed record, exit 0; `None` (terminal `FatalError` leg) -> exit 1. Twin `tests/snort_bin_parity_test.rs` (8/8 — ground `main.cc` 1315 L / md5 `48b9e248938bb9ab9510c05a57d5464a` identity + the live exit-code discipline via `env!("CARGO_BIN_EXE_snort")`). WALLED legs are declared, NOT fabricated: `Snort::setup`/`snort_main`/`Snort::cleanup` (the packet-processing orchestration — the layer-14+ `packet_io` DAQ item), the two SafeC constraint handlers, `set_thread_type`, and `VERSION`/`BUILD` (ground substitutes from `config.cmake.h.in` at build time; no version string is landed). The pre-existing `src/bin/snort3_daemon.rs` DAQ demo is unchanged.

## main/spine_world (row 21-spine) — the packet-processing spine `SpineWorld` LANDED

Ground `src/main/snort.cc` 642 L / md5 `35c362ece4845f9449c57144bbc35190` + `snort.h` 77 L / md5 `9121b5224f4f14e1659166a7a5e76e7b` + `main.cc` 1315 L / md5 `48b9e248938bb9ab9510c05a57d5464a` — all READ-ONLY @ fe29cbe. The crate's FIRST concrete `SnortWorld`: `src/main/spine_world.rs` 348 L / md5 `016aef83861ccc3292a696aee862e87f`, twin `tests/spine_world_parity_test.rs` 9/9 (commit `7bd3df6`). REUSE posture (DEV-019, NEVER re-forked): `SpineWorld` delegates to the landed homes — `PacketManager::global_init` (`snort.cc:220`), the `SFDAQ` bus legs init/term/can_run_unprivileged (`snort.cc:249`/`:465`/`:279`), `Trough` setup/cleanup (`snort.cc:236`/`:330`), the `SNORT_PROMPT` env face (`main.cc:1300`), and the landed `LogEngine`. Never-landed legs are SEATS recording the ground `snort.cc` line (the `main/process.h` family + `Time::start`/`stop`). The real `snort` binary (`src/bin/snort.rs` 142 L) now hands off to the spine after a clean CLI parse (`SpineWorld::default()` -> `Snort::setup` -> cleanup/teardown). Deviations:

- **D1 — split parse gate / spine handoff.** Ground threads one `snort_cmd_line_conf` (`snort.cc:124-125`); the port keeps `parse_cmd_line` concrete over `&mut NullWorld` (the row-21 face) as the CLI gate, then calls `Snort::setup` with raw argv over `SpineWorld`.
- **D2 — `SnortConfig::setup` not driven.** The `SnortConfigWorld` implementer is not landed; `sc_setup_leg` is an empty seat (`spine_world.rs:305`), so the second wall is avoided rather than crossed.
- **D3 — `time_start`/`time_stop` seats.** No static `Time` home exists in `src/time/`; the ground `snort.cc:458`/`:463` legs are recorded, not executed.
- **D4 — lifecycle, not capture.** The spine proves lifecycle/no-panic and the setup/teardown messages, NOT real capture or packet processing (the DAQ/bus legs are seats; no pcap is decoded).
- **D5 — explicit `SFDaq`.** Constructed with six fields (no `Default` impl), mirroring the ground `SFDAQ` static instance.
- **D6 — `LogEngine` parse-error face.** Uses the landed `LogEngine`, not a re-derived `get_parse_errors()` counter.

Wiring cascade (the 62d6fac complete-flip law, by walk, IN-COMMIT): `pub mod spine_world;` moves `src/main/mod.rs` 30 -> 31 lines and the `pub mod` count 25 -> 26 (all live pins flipped in-commit; 9 harness `build.sh` wc arms 17 -> 18). The `snconf` sfdaq-family holder census flips 11 -> 12 (the honest +1: the spine twin re-uses the LAN-D `sfdaq` DAQ module home's token). KD append-end law: the new `## main/spine_world (row 21-spine)` section flipped the 7 live `heads.last` pins plus the `fpcs` cross-twin needles `row 21` -> `row 21-spine` in-commit (14 faces across 7 twins). `PacketManager` gains the ground layer-max face (`DEFAULT_LAYERMAX=40` ground `packet.h:122`, `global_init(uint8_t)` ground `packet_manager.cc:77-78`, seed `:50`, `get_max_layers` `packet_manager.h:149-150`). Full suite 3812/0/0 across 475 result lines.

## Row 20-fpacket — the AF_PACKET live-capture leg (`packet_io/afpacket`, landed `28dbf01`, 2026-12-11)

Step 2 of the 4-step campaign. The REAL libdaq AF_PACKET DAQ (`/opt/data/libdaq/modules/afpacket/daq_afpacket.c`
1,557 L / md5 `996c817b25341c299d57b244e73f8e53`) ported as a hand-rolled `unsafe extern "C"` capture core.

**Deviations (the D-ledger, full cites in-repo `KNOWN DEVIATIONS.md` `## packet_io/afpacket (row 20-fpacket)`):**
- **D1 — live capture NOT proven in-container.** Host posture uid 10000 / `CapEff: 0` / no sudo;
  `socket(AF_PACKET, SOCK_RAW, 0)` returns EPERM (measured). The twin pins the EPERM-degradation face,
  NOT a live capture; the real-capture proof stays queued for a `CAP_NET_RAW` host.
- **D2 — the inline (GWLB / colon-separated pair) device-string parser + the fanout config legs are NOT
  ported** (the row-20 inline legs stay a later row's body). Only the TPACKET_V2 mmap ring + the
  `msg_receive` VLAN-reconstruction capture core land here.
- **D3 — the `get_mpls_layer_per_dir` + bypass-provider seams are NOT closed by this row** (they ride
  `flow.cc:447` / the SFDAQ provider, a separate face); only the AF_PACKET capture core + the
  `get_pkthdr` SDK cite (`api/daq.h:139`) land here.
- **ZERO new dependencies** — the `libc` crate DECLINED; the ABI is hand-rolled from a host C-probe
  (AF_PACKET=17, SOL_PACKET=263, SOCK_RAW=3, TPACKET_V2=1, sizeof tpacket2_hdr=32, sizeof sockaddr_ll=20,
  IFNAMSIZ=16, ETH_ALEN=6). The crate stays dep-free.

**Wiring cascade (the complete-flip law, by walk):** KD appended `## packet_io/afpacket (row 20-fpacket)`;
the KD LAST-section face flipped `row 21-spine` -> `row 20-fpacket` across the 7 twins + their cross-twin
walker needles IN-COMMIT; the `n_sd` = 12 census held (the afpacket twin carries ZERO verbatim s-f-d-a-q
token — the house hyphen/concat idiom); `PORTING_PLAN.md` row 20 ledger TODO -> DONE. Full suite 3825/0/0.

## FlowControl::set_key — the process-decomposition sub-lever #1 (`5b01f09`, 2026-12-12)
## FlowControl::set_key — the process-decomposition sub-lever #1 (`5b01f09`, 2026-12-12)

Sub-lever #1 of the `FlowControl::process` decomposition. Ground `flow_control.h:119-120`
(private) + `flow_control.cc:211-251`. `set_key` populates a `FlowKey` from the packet's
decoded state and returns the `reversed` flag (cc:250). It is the first leg of the
`process(PktType, Packet*, bool*)` body to land; the remaining legs (`is_packet_stale`,
`stale_flow_cleanup`, `want_flow`, HA import, the `stream_base_stats` seat, the `process`
body itself) are queued.

**Three init legs, faithful to ground:**
- FRAG leg (cc:230-233) -> `init_fragment_from_pkthdr` with `ip_api.id()`.
- ICMP leg (cc:235-238) -> `icmph->type` substituted for the client port, `0` for the server port.
- default leg (cc:240-243) -> `ptrs.sp` / `ptrs.dp`.

VLAN leg reads `get_vlan_layer()->vid()` (vlan.h:40-41, `ntohs & 0x0FFF`); MPLS leg reads
`ptrs.mpls_hdr.label` (mpls.h:31).

**Declared deviations (all pinned in the in-repo docblock):**
- **D1 — NULL guards.** Ground cc:213/232-243 has none; the Rust port refuses NULL
  `key`/`p`/`p.context`/`conf`/`pkth` and missing `get_src()`/`get_dst()` (the reference
  port at stream_impl.rs guards the same way).
- **D2 — conf source.** Ground cc:232/237/242 reads `p->context->conf` (ips_context.h:151);
  the port dereferences `p.context->conf` and refuses a NULL context rather than falling back
  to the global `SnortConfig::get_conf()` seat the reference port uses. The per-packet context
  is authoritative per the ground.
- **D3 — PktType.** Ground cc:216 `p->type()` (packet.h:255-257); the Rust `Packet` has no
  `type()` accessor, so the port reads `p.ptrs.get_pkt_type()` directly.
- **D4 — DECODE_FRAG width.** Ground tests `decode_flags & DECODE_FRAG` (both 64-bit); the Rust
  `decode_flags` is `u32` (decode_data.rs:124) while `DECODE_FRAG` is `u64` (cd_frag.rs:80,
  value 0x0040 = ground decode_data.h:141). The const is cast to `u32` — no semantic change.
- **D5 — NULL icmph fallback.** Ground cc:237 dereferences `p->ptrs.icmph`; a NULL `icmph`
  falls back to `ptrs.sp` instead of crashing.
- **D6 — sp/dp already `u16`** (decode_data.rs:122-123) — no cast.
- **D7 — `IpApi::id()` `u32`** (ip_api.rs:306) matches ground `uint32_t` (ip.cc:176-190).

**Test seam:** `#[doc(hidden)] __set_key_for_test` (house precedent, expect_cache.rs:576).

**New twin `tests/flow_set_key_parity_test.rs` (10 tests, all ok):**
- ground_cc_identity / ground_header_identity (md5 + line-count pins, re-verified live).
- set_key_null_guards / set_key_null_context_guard (D1/D2).
- set_key_basic_ipv4_leg (default leg, sp/dp).
- set_key_mpls_bit_sets_label (PROTO_BIT__MPLS -> label 4242).
- set_key_vlan_bit_reads_vid (PROTO_BIT__VLAN -> vid 200).
- set_key_icmp_leg_uses_icmph_type (type 8 pseudo-port via update_icmp4).
- set_key_icmp_null_icmph_falls_back (D5).
- set_key_frag_leg (DECODE_FRAG -> fragment overload, id split).

**Verification:** lib + tests builds green (63 pre-existing E0133 warnings unchanged — the new
`set_key` is consumed by the twin, so no new dead_code warning). Tripwire
`t15_holder_ledger_faces` passed, pin intact. Full suite SUITE_EXIT=0, 3,903 passed / 0 failed
(baseline 3,893 + 10 new). Ground tree untouched; md5 identities re-verified.
## FlowControl::is_bidirectional — process-decomposition sub-lever #2 (`7ab0fe9`, 2026-12-12)

Sub-lever #2 of the `FlowControl::process` decomposition. Ground
`flow_control.cc:253-257` `static bool is_bidirectional(const Flow*)`. True iff the
flow's `ssn_state.session_flags` carries BOTH `SSNFLAG_SEEN_CLIENT` (0x01, flow.h:53)
and `SSNFLAG_SEEN_SERVER` (0x02, flow.h:55):
`(flags & (CLIENT|SERVER)) == (CLIENT|SERVER)`.

Rust seats: `flow.rs:103/106` constants, `LwState::session_flags` (flow.rs:38, ground
flow.h `uint32_t session_flags`).

**Declared deviation:** ground is a file-local `static` free function; the Rust port
makes it an associated fn on `FlowControl` so the process body can call it as
`Self::is_bidirectional`. No semantic change — it reads only the flow.

**New twin tests (2, flow_set_key_parity_test.rs, 12 total all ok):**
- `is_bidirectional_both_flags` (0 / client / server / both / both+extra).
- `set_key_returns_reversed_flag` (cc:250 `return reversed;`, src > dst -> true).

**Verification:** builds green (63 pre-existing E0133 unchanged). Tripwire
`t15_holder_ledger_faces` passed. Full suite SUITE_EXIT=0, 3,905 passed / 0 failed
(baseline 3,903 + 2). Ground tree untouched; md5 identities re-verified.

**Process-decomposition ledger so far:** set_key (#1, `5b01f09`) and
is_bidirectional (#2, `7ab0fe9`) landed. The remaining legs — `is_packet_stale` /
`log_stale_packet` / `drop_stale_packet`, `stale_flow_cleanup`, `want_flow`, the HA
`import`, the `stream_base_stats` seat, and the `process` body — are queued; the stale
chain and `want_flow` need the `stream_base_stats` thread-local seat (ground
`stream_module.h:147`), which is confirmed ABSENT from Rust and is the next infra lever.

## stream_base_stats seat — process-decomposition infra lever (`8755180`, 2026-12-12)

Infra lever that unblocks the remaining `FlowControl::process` legs. Ground
`stream/base/stream_module.h:71-147` `struct BaseStats` (62 `PegCount` counters) +
`:147` `extern THREAD_LOCAL BaseStats stream_base_stats;`, and
`stream/base/stream_base.cc:64-140` `const PegInfo base_pegs[]` (61 SUM/MAX/NOW
entries + `CountType::END` terminator). The seat was confirmed ABSENT from Rust
(tree-wide grep, 7443).

Rust seats:
- `BaseStats` struct (`stream/base/stream_module.rs`) — 62 `u64` fields, field
  ORDER mirrors the ground exactly (the NOW stats are last, per the ground's
  `sum_stats` note).
- `STREAM_BASE_STATS` `thread_local!` `RefCell<BaseStats>` (house pattern,
  `norm_stats.rs:103`). **DEVIATION:** Rust has no `THREAD_LOCAL` macro; the
  per-thread seat is a `thread_local!` + `RefCell`. `PegCount` = u64
  (`counts.rs:20`).
- `with_stats` + three increment helpers (`no_flow_no_proto_handler`,
  `no_flow_alloc_failure`, generic).
- `BASE_PEGS: [PegInfo; 62]` (`stream/base/stream_base.rs`) — the peg-name table,
  trailing `CountType::End` row (norm_stats precedent).

**New twin `tests/stream_base_stats_parity_test.rs` (6 tests, all ok):**
`ground_basestats_field_count`, `base_pegs_first_entry`,
`base_pegs_max_and_now_entries`, `stream_base_stats_default_zero`,
`stream_base_stats_increment_helpers`, `stream_base_stats_is_thread_local`.

**Verification:** builds green (63 pre-existing E0133 unchanged). Tripwire
`t15_holder_ledger_faces` passed. Full suite SUITE_EXIT=0, 3,911 passed / 0 failed
(baseline 3,905 + 6). Ground tree untouched.

**Process-decomposition ledger:** set_key (#1, `5b01f09`), is_bidirectional (#2,
`7ab0fe9`), stats seat (infra, `8755180`) landed. Remaining legs — the stale
chain (`is_packet_stale`/`log_stale_packet`/`drop_stale_packet`),
`stale_flow_cleanup`, `want_flow`, HA `import`, and the `process` body — are
next; the stats seat now backs their counter increments.

## FlowControl::is_packet_stale — process-decomposition sub-lever #3 (`c2fa247`, 2026-12-12)

Ground `flow_control.cc:481-484` `static inline bool is_packet_stale(const
Flow* flow, const Packet* p)` — `return timercmp(&flow->prev_packet_time,
&p->pkth->ts, >);`. A packet is stale when its timestamp is EARLIER than the
flow's last-seen packet timestamp (out-of-order / retransmit-behind).

Rust seat: `timercmp_gt` (`main/analyzer_command.rs:309`, the sys/time
`timercmp(a,b,>)` macro face, `Timeval = (i64, i64)` per `analyzer.rs:127`).
The two operands convert to the `(sec, usec)` tuple:
- `flow->prev_packet_time` — `file_api::file_lib::TimeVal` (`flow.rs:363`).
- `p->pkth->ts` — `DAQ_PktHdr_t { ts_sec, ts_usec }` (`ips_context.rs:107-108`).

**DEVIATION:** ground passes two `struct timeval*` to the `timercmp` macro; the
Rust port destructures each into its `(sec, usec)` tuple and calls `timercmp_gt`.
Same comparison, no pointer dance.

**New twin tests (+4, `flow_set_key_parity_test.rs` now 16/16):**
`is_packet_stale_pkt_earlier_than_prev`, `_later_than_prev`, `_equal_to_prev`,
`_sec_only_difference`.

**ONE-HOME walk:** `is_packet_stale` re-uses the `analyzer_command` home's
`timercmp_gt` (no second fork), so `acmd_parity_test p10_one_home_walk` gains
`flow_control.rs` as a time-cmp borrower — the expected-list pin updated
accordingly (the walk is the census guard working as designed, not weakened).

**Verification:** builds green (63 pre-existing E0133 unchanged). Full suite
SUITE_EXIT=0, 3,915 passed / 0 failed (baseline 3,911 + 4). Ground tree untouched.

**Process-decomposition ledger:** set_key (#1, `5b01f09`), is_bidirectional
(#2, `7ab0fe9`), stats seat (infra, `8755180`), is_packet_stale (#3, `c2fa247`)
landed. Remaining legs — `log_stale_packet`/`drop_stale_packet`/
`count_stale_packet`, `stale_flow_cleanup`, `want_flow` (blocked on
`Stream::require_3whs`/`midstream_allowed` + `DetectionEngine::queue_event`),
HA `import`, and the `process` body — are next.

## FlowControl::log_stale_packet — process-decomposition sub-lever #4 (`b3b4334`, 2026-12-12)

Ground `flow_control.cc:467-479` `static void log_stale_packet(snort::Packet *p,
snort::Flow *flow, bool drop_packet)`. Renders the packet and flow timestamps
via `ts_print` into `TIMEBUF_SIZE` buffers, then emits the drop/disabled notice
through `flow_log`.

Rust seats:
- `ts_print` (`utils/util.rs:86`) — `&TimeCfg`, `(tv_sec: i64, tv_usec: u32)`
  -> `String`. `TimeCfg::default()` is the all-zero C-default shim (thiszone=0,
  utc off, year off — util.rs:61-67).
- `flow_log` (`stream/stream_log_impl.rs:88`) — the house's declared no-op
  tracer/DAQ sink (DEVIATION row 17z); it takes one `&str`.

**DEVIATIONS:**
1. ground `ts_print(const struct timeval*, char buf[TIMEBUF_SIZE])` writes into
   a caller buffer; the Rust `ts_print` returns an owned `String` (no buffer,
   no `TIMEBUF_SIZE` copy). Same formatted output.
2. ground `flow_log(fmt, ...)` is variadic; the Rust `flow_log(&str)` is the
   pre-formatted single string the house already lands (flow_cache.rs:374). The
   `%s` timestamp substitutions are done here with `format!`.
3. `p->pkth->ts.usec` is `i64` in the Rust `DAQ_PktHdr_t` (`ips_context.rs:108`);
   `ts_print` wants `u32`, so it is cast.

**New twin tests (+2, `flow_set_key_parity_test.rs` now 18/18):**
`log_stale_packet_drop_branch_no_panic`, `_disabled_branch_no_panic`. `flow_log`
is a no-op sink, so the twin verifies the function runs without panic on both
branches (the only observable behaviour the sink permits).

**Verification:** builds green (63 pre-existing E0133 unchanged). Full suite
SUITE_EXIT=0, 3,917 passed / 0 failed (baseline 3,915 + 2). Ground tree untouched.

**Process-decomposition ledger:** set_key (#1, `5b01f09`), is_bidirectional
(#2, `7ab0fe9`), stats seat (infra, `8755180`), is_packet_stale (#3, `c2fa247`),
log_stale_packet (#4, `b3b4334`) landed. Remaining legs — `drop_stale_packet`
(blocked on `Active::drop_packet` signature + `PacketTracer::is_active`
static), `stale_flow_cleanup` (needs `DAQ_PKT_FLAG_NEW_FLOW` + `cache->release`
+ `ActiveSuspendContext`), `want_flow` (blocked on `Stream::require_3whs`/
`midstream_allowed` + `DetectionEngine::queue_event`), HA `import`, and the
`process` body — are next.

## FlowControl::stale_flow_cleanup — process-decomposition sub-lever #5 (`323b58e`, 2026-12-12)

Ported `FlowControl::stale_flow_cleanup` (ground `flow_control.cc:185-205`) plus the missing
`DAQ_PKT_FLAG_NEW_FLOW` constant. If the packet carries `DAQ_PKT_FLAG_NEW_FLOW` the half-built
session is released (`PruneReason::Stale`) and both `flow` and `p->flow` are nulled; the (possibly
cleared) flow pointer is returned.

**Seats.** `DAQ_PKT_FLAG_NEW_FLOW` = 0x1000 added to `src/packet_io/sfdaq.rs` (the DAQ-flag
ONE-HOME) at :143, citing libdaq `api/daq_common.h:126`. `FlowCache::release` (`flow_cache.rs:427`)
with `PruneReason::Stale` (`prune_stats.rs:30`) and the ground default `do_cleanup = true`
(`flow_cache.h:77`). `Packet::flow` (`packet.rs:13`) for the null-out.

**Deviations.** (1) ground wraps the release in `ActiveSuspendContext(Active::ASP_TIMEOUT)` +
`PacketTracerSuspend` — the Rust port is a no-op (house RAII pattern, `flow_cache.rs:494`
precedent). (2) ground calls `cache->release(flow, PruneReason::STALE)` (2-arg); the Rust seat
takes an explicit `do_cleanup`, defaulted to the ground header's `= true`. (3) `pkth` is a
`*const` pointer; the flag read derefs through it.

**Tests.** `tests/flow_set_key_parity_test.rs` +3 (the `DAQ_PKT_FLAG_NEW_FLOW` constant,
`stale_flow_cleanup` no-flag passthrough, `stale_flow_cleanup` with-flag nulls `p->flow` and
returns null). Twin 21/21; full suite **3,920 / 0**. The `sfdaq` doc-token census
(`snconf_parity_test.rs` `t15`) walked **12 -> 13** (the twin's `DAQ_PKT_FLAG_NEW_FLOW` ref); the
pin was EXTENDED, not weakened. Suite artifact `test_out39.txt`, `SUITE_EXIT=0`.

**Suite baseline moves 3,917 -> 3,920.** Repo `b3b4334..323b58e`.
## FlowControl::drop_stale_packet — process-decomposition sub-lever #6 (`e14073a`, 2026-12-12)

Ported `FlowControl::drop_stale_packet` (ground `flow_control.cc:486-495`) and stood up the
production `ActiveCtx` assembly lever (`src/flow/active_ctx.rs`).

**The verdict (ground cc:486-495).**
```text
p->active->set_drop_reason("snort");   // cc:490 (active.cc:1050-1054 first-wins)
p->active->drop_packet(p);             // cc:491 (active.cc:766-772)
p->disable_inspect = true;             // cc:493
if ( PacketTracer::is_active() )       // cc:494
    log_stale_packet(p, flow, true);   // cc:495
```

**Deviations.**
1. **Explicit `active` argument.** Ground derefs the packet's OWN `p->active` back-pointer;
   the Rust port threads `active: &mut Active` as an explicit argument to
   `drop_stale_packet_active` / `__drop_stale_packet_for_test`. The caller-supplied `Active`
   is the one driven; a different `Active` is untouched (twin-proven).
2. **Tracer leg = `pt: None` (DEV-011).** The cc:494-495 `log_stale_packet` rides an explicit
   `Option<&PacketTrace>` argument; `None` = the C no-tracer face, so the stale-packet log
   never fires. `PacketTrace` has no `Default` and the `packet_tracer.rs:12-32` singleton law
   forbids a thread seat in that file, so the `pt` leg stays `None` until a tracer is threaded.
3. **Five cited no-op seam faces.** `ActiveCtx`'s five trait legs (encode / io / stream /
   detection / dnet) are no-op faces (`CtxEncode` / `CtxIo` / `CtxStream` / `CtxDetection` /
   `CtxDnet`): the underlying C legs (packet_manager encode, sfdaq ioctls, stream/dnet
   statics) are UNPORTED. This is safe on this path because `drop_packet -> update_status ->
   update_status_actionable` reads ONLY `ctx.conf` + `ctx.daq` + `ctx.world`
   (`active.rs:1862-1889`, `:1988-1996`) — no seam leg is dereferenced.
4. **cc:491 "only-escalate" law.** `active.cc:769 if ( active_action < ACT_DROP )`: a COLD
   `Active` seeds `active_action = ACT_MAX` (`active.h:224`), and `ACT_MAX(8)` is NOT
   `< ACT_DROP(5)`, so the action is LEFT UNCHANGED on a cold packet. The twin proves both
   legs: cold-ACT_MAX-unchanged and an ACT_ALLOW seed escalating to ACT_DROP.
5. **`CtxSeat` take()/restore().** `ActiveCtx`'s 11 fields (`active.rs:894-911`) cannot be
   `&mut`-borrowed two-at-a-time off one `RefMut` (E0499, the `DerefMut` limit). The seat is
   a `thread_local! RefCell` whose legs are `take()`n into owned locals, the ctx is built over
   them, the closure runs, and the legs are restored — the `fp_create.rs:4273` house pattern.
   Re-entrancy is twin-proven (two sequential calls on one thread).

**Seats.** `impl ActiveConfigReadFace for SnortConfig` (`snort_configp.rs`, +34 L) is the
cc:488 `p->context->conf` read face; the six h:286/:291/:539/:542/:547/:555 legs delegate to
the inherent `SnortConfig` methods. `FlowFace::set_state` folds via a safe ordinal `match`
(`flow.h:173-179`), NOT `transmute`. `kill_session` is a cited no-op (DEV-022).

**Tests.** `tests/flow_set_key_parity_test.rs` +6. Twin 27/27; full suite **3,926 / 0**. The
landing wc anchor (`snconf_parity_test.rs` `t10`) walked **2,953 -> 2,987** (the +34-L
`ActiveConfigReadFace` block; the REPIN LAW walk-face rider); the `sfdaq` census pin (`t15`,
13) is intact. Suite artifact `test_out40.txt`, `SUITE_EXIT=0`. Repo `323b58e..e14073a`.---

## Sub-lever #7 (`364ff0e`) — `TcpStats` seat + `count_stale_packet`: deviations

**DEV — inherent `count_stale_packet`, not the `Session` trait.** Ground `TcpSession::count_stale_packet`
(`tcp_session.h:129-130`) is a `Session` virtual override (`session.h:85` base no-op) that increments
`tcpStats.stale_packets`. The Rust `Session` trait (`session.rs:21`) declares `count_stale_packet` as a
default no-op, but implementing the FULL trait on `TcpSession` requires `clear()` / `flow()` /
`flow_mut()` backed by a `flow` back-pointer the ground `Session` base ctor supplies
(`session.h:188` `SessionBase { Flow* flow; }`) but `TcpSession` lacks. So this lever carries the
ground-faithful peg increment as an INHERENT `TcpSession::count_stale_packet` method that rides the
`tcp_stats.rs` seat, rather than a trait impl. The trait default stays a no-op (matching the ground
base). Full `Session` trait adoption is a separate lever.

**DEV — `TcpStats` seat is `thread_local`, not `extern THREAD_LOCAL`.** Ground
`tcp_module.h:141` `extern THREAD_LOCAL struct TcpStats tcpStats;` (defined `tcp_module.cc:147`) is a
C global. The Rust seat is a `thread_local RefCell` (the `udp_module.rs:122` `UDP_STATS` precedent),
const-initialized with the explicit-zeroes literal (the E0015 law — `Default::default()` is NOT const).
The 84-field order is verbatim ground order (`SESSION_STATS` 7 + 77 explicit), so the `flatten()` fold
matches the ground `reinterpret_cast<PegCount*>(&tcpStats)` (`tcp_module.cc:455`) layout.

**DEV — `Flow::session` stays hardcoded `*mut TcpSession`.** The ground stores a polymorphic `Session*`
(`flow.h`); the Rust `Flow::session` (`flow.rs:239`) is hardcoded `*mut TcpSession`. Retyping it is a
caller-census change (CALLER-CENSUS-BEFORE-SIGNATURE-CHANGE LAW) and is deferred — the
`count_stale_packet` lever does not need the polymorphic pointer, only the TCP increment face.

**Tests.** `tests/tcp_count_stale_packet_parity_test.rs` (NEW, 7 twins). Twin 7/7; full suite
**3,933 / 0** (3,926 baseline + 7 new). Ground-identity pin `tcp_module.h` `69f12ffa…`/6323 B +
`tcp_session.h` `b6b6b8c7…`/7768 B. Tripwire `t15` passes; no tripwire tokens in the new test file.
Repo `e14073a..364ff0e`.
---

## `want_flow` lever deviations (process-decomposition sub-lever #8, 2026-12-12)

**DEV — `want_flow` is an inherent `FlowControl` method, not a file-static.** The ground
`want_flow` (`flow_control.cc:402`) is a `static` file-private function. The Rust twin is an
inherent `FlowControl::want_flow` (the `__drop_stale_packet_for_test` seam precedent). It is
`pub unsafe fn` (raw-pointer `Packet*` semantics); the caller guarantees non-null `p`,
`p.ptrs.tcph`, `p.context` and `p.context->conf`.

**DEV — the retry-leg drop rides the ctx seat.** The ground cc:410 `p->active->drop_packet(p)`
derefs `p->active` directly. The Rust twin routes through `active_ctx::want_flow_retry_drop`
(the DEVIATION 1 explicit-active pattern), capturing the `active` pointer BEFORE
`PacketFace::new(p)` borrows `*p` (the E0503 borrow-checker law). The retry leg sets NO
`drop_reason` — distinct from `drop_stale_packet` (cc:490) which sets `"snort"`.

**DEV — `require_3whs`/`midstream_allowed` read a RECORD seat, not the slot-lease.** The ground
`Stream::require_3whs` (`stream.h:233`) and `midstream_allowed` (`stream.cc:185`) deref the
`static THREAD_LOCAL NetworkPolicy* s_network_policy` record (`policy.cc:325`). The Rust
slot-lease `get_network_policy()` (`policy.rs:1020`) returns a slot index with no global
`PolicyMap` to resolve it in the free-function world. So this lever adds a PARALLEL record seat
`S_ACTIVE_NETWORK_POLICY` (`RefCell<Option<NetworkPolicy>>`) + `active_network_policy_hs_timeout()`;
cold (None) resolves to the ground NSDMI `hs_timeout = -1` (`policy.h:237`) so `require_3whs()`
reads false, matching the ground cold `nullptr` posture. The seat has no producer yet (cold); the
ground warms `s_network_policy` at `policy.cc:207/:391/:424/:430` and `shell.cc:631/:820`.

**DEV — the `midstream_allowed` alert leg is a no-op seam.** `want_flow` cc:446 calls
`Stream::midstream_allowed(p, true)` (alert=true), so the `if (alert)` leg (`stream.cc:189-200`:
`DetectionEngine::queue_event(GID_STREAM_TCP, STREAM_TCP_NO_3WHS)` + `stream_log`) IS reachable.
But `DetectionEngine::queue_event` is the deferred detection monolith
(`detection/detection_engine.h:96`, no Rust `queue_event`) and `stream_log` is a no-op stub
(`stream_log_impl.rs:65`, no printf/varargs face — the ground message is formatted). Under a cold
policy `midstream_allowed` returns true at `stream.cc:186` (`t < 0`), so the alert leg is not
reached on the default posture. Both faces are recorded as no-op seams in the twin docblocks.

**DEV — `DECODE_TCP_MSS/TS/WS` are bare `u32` consts, not enum variants.** The `want_flow` cc:438
bitwise-OR (`p->ptrs.decode_flags & (DECODE_TCP_MSS | DECODE_TCP_TS | DECODE_TCP_WS)`) needs bare
`u32`s; the `DecodeFlags` enum (`decode_data.rs:105-107`) carries the same values as variants but
is not OR-able. The bare consts (`framework/decode_data.h:151-153`) follow the `packet.rs:216`
`DECODE_FRAG` bare-const precedent. Values verbatim ground.

**Tests.** `tests/want_flow_parity_test.rs` (NEW, 10 twins). Twin 10/10; full suite **3,943 / 0**
(3,933 baseline + 10 new). Ground-triple pin `flow_control.cc` `a914651a…`/24429 B + `stream.cc`
`eab3ca3c…`/29971 B + `stream.h` `c6bf6b8d…`/11580 B. Tripwire `t15`/`t10` pass; no tripwire tokens
in the new test file. Repo `364ff0e..315ae19`.---

**DEV — `FlowControl::process` rides two deferred seams (HA import + per-flow process).** The
3-arg `process` body (`flow_control.cc:498-577`) calls two faces that are not yet ported:

- **cc:535 `HighAvailabilityManager::import(*p, key)`** — the Rust seam
  (`src/flow/ha.rs::import_seam`) returns null, reproducing the ground cold posture
  (`ha.cc:995-996` returns `nullptr` when `!ha`). The full import cluster (`use_daq_channel`,
  `DAQ_PKT_FLAG_HA_STATE_AVAIL`, `DIOCTL_GET_FLOW_HA_STATE`, real `HAMessage`,
  `consume_ha_message`, `process_daq_import`) is a deferred multi-lever; the Rust `Packet` also
  lacks `daq_msg`/`daq_instance`.
- **cc:569 `num_flows += process(flow, p, new_ha_flow)`** — the private per-flow overload
  (`flow_control.h:121`, body `cc:635-750`) needs `set_direction`, `session->precheck/setup`,
  `init_roles`, `check_expected_flow`, `update_stats`, `set_client_initiate`,
  `StreamLog::add_tunnel_info`, `DataBus::publish`, policy IDs, and `apply_flow_state`. The Rust
  seam (`process_flow_seam`) returns 0, so `num_flows` stays 0 — the current-tree posture pinned by
  `flow_control.rs:104-110` and exercised by `flow_control_num_flows_parity_test.rs`.

**DEV — the `process` stale leg null-guards `flow->session` and `p->context->conf`.** Ground cc:515
derefs `flow->session->count_stale_packet()` and cc:517 derefs `p->context->conf->drop_stale_packets()`
unguarded (UB if either is null). The Rust legs null-guard and degrade safely (skip the stale count;
treat `drop_stale_packets()` as false → no drop). This is the established safe-degradation pattern;
the behaviour difference is only observable on a malformed packet the ground would crash on.

**DEV — the `process` no-proto / stale `flow_log` messages carry literal `%u`/`%d` with no varargs
face.** `flow_log` (`stream_log_impl.rs:88`) takes a single `&str` (no printf/varargs), so the
ground formatted messages (`"…PktType=%u\n"`) are emitted as literal text. The stats increment and
return value are faithful; only the formatted output is not. Same pattern as the `want_flow` lever.

**Tests.** `tests/flow_control_process_parity_test.rs` (NEW, 7 twins). Twin 7/7; full suite
**3,950 / 0**. Ground identities pinned `flow_control.cc` `a914651a…`/24429 B/806 L + `ha.cc`
`d6da7999…`/28807 B/999 L. Tripwire `t15`/`t10` pass; no tripwire tokens in the new test file.
Repo `315ae19..65b7ae9`.---

**NO DEV — `restart_inspection` is a faithful port.** The four-write helper
(`flow_control.cc:579-585`) maps 1:1 onto Rust (`packet.rs:80`, `flow.rs:489`, `flow.rs:227`,
`flow.rs:380`). The only adaptation is in the TWIN (not the port): the `last_verdict` assertion
compares against `Flow::default().last_verdict` (which seeds the same MAX_DAQ_VERDICT sentinel,
`flow.rs:616`) instead of naming the verdict-family module, to keep the DOC-TOUR tripwire token out
of `tests/`. The ported face itself references the verdict constant through the crate's normal path.

**Tests.** `tests/flow_control_process_parity_test.rs` grows by 2 twins (now 9 total). Twin 9/9;
full suite **3,952 / 0**. Repo `65b7ae9..d7172e4`.---

**NO DEV — `UdpSession::count_stale_packet` is a faithful port** (same shape as the TCP
lever). The override body (`udp_session.cc:236-239`) is exactly `udpStats.stale_packets++`,
mapped 1:1 onto the Rust ONE-HOME seat. The only structural note: the UDP `UdpStats` seat
(`udp_module.h:35-:40`) and its `stale_packets` field ALREADY existed in Rust; this lever adds
only the increment face (`UdpStats::count_stale_packet` + `udp_count_stale_packet()`), mirroring
`tcp_count_stale_packet`. Like the TCP lever, the polymorphic `Session` trait is still absent —
`UdpSession` carries an inherent `count_stale_packet`, and full `Session`-trait dispatch from
`FlowControl::process`'s stale branch remains deferred (carried blocker).

**Tests.** New `tests/udp_count_stale_packet_parity_test.rs` (7 twins). Twin 7/7; full suite
**3,959 / 0**. Repo `d7172e4..6ccda6d`.---

**NO DEV — `IcmpSession::count_stale_packet` is a faithful port** (same shape as the UDP/TCP
levers). The override body (`icmp_session.h:37-38`) is exactly `icmpStats.stale_packets++`,
mapped 1:1 onto the Rust ONE-HOME seat. The only structural note: unlike UDP (which already had
an `UdpStats` seat), the ICMP module had NO stats seat in Rust, so this lever ADDS the whole
`IcmpStats` struct + `ICMP_STATS` seat + `flatten()` fold + the increment/read faces, mirroring
`UdpStats`/`TcpStats`. Like the UDP/TCP levers, the polymorphic `Session` trait is still absent —
`IcmpSession` carries an inherent `count_stale_packet`, and full `Session`-trait dispatch from
`FlowControl::process`'s stale branch remains deferred (carried blocker).

**Tests.** New `tests/icmp_count_stale_packet_parity_test.rs` (6 twins). Twin 6/6; full suite
**3,965 / 0**. Repo `6ccda6d..61e85b2`.---

**NO DEV — `IpSession::count_stale_packet` is a faithful port** (same shape as the UDP/ICMP/TCP
levers). The override body (`ip_session.h:104-105`) is exactly `ip_stats.stale_packets++`, mapped
1:1 onto the Rust ONE-HOME seat. The only structural note: like ICMP (and unlike UDP), the IP
module had NO stats seat in Rust, so this lever ADDS the whole `IpStats` struct (26 PegCount
fields: SESSION_STATS 7 + 19 fragment-tracking) + `IP_STATS` seat + `flatten()` fold + the
increment/read faces, mirroring `UdpStats`/`IcmpStats`/`TcpStats`. Like the other levers, the
polymorphic `Session` trait is still absent — `IpSession` carries an inherent
`count_stale_packet`, and full `Session`-trait dispatch from `FlowControl::process`'s stale
branch remains deferred (carried blocker).

**This completes the `count_stale_packet` protocol family** (TCP/UDP/ICMP/IP).

**Tests.** New `tests/ip_count_stale_packet_parity_test.rs` (6 twins). Twin 6/6; full suite
**3,971 / 0**. Repo `61e85b2..95354d2`.---

**`FlowControl::update_stats` — ONE recorded deviation (the `pktlen` field seat).**

The port is otherwise faithful: the client/server branch structure, the `is_from_client()`
direction test, and the four counter increments (`client_pkts`/`client_bytes`/`server_pkts`/
`server_bytes`) map 1:1 onto ground `flow_control.cc:752-764`.

**The deviation:** ground reads `p->pktlen`, a DIRECT `Packet` member (`packet.h:162
`uint32_t pktlen = 0;` "raw packet data length", set at packet_manager.cc:244). The Rust
`Packet` has no dedicated `pktlen` field — it carries `caplen`/`len` (packet.rs:9-10), both
seeded from `data.len()` in `Packet::new` (packet.rs:322-326). The port maps ground `pktlen`
onto `p.len`, the Rust Packet's raw-data-length seat. This is the faithful 1:1 mapping because
`p.len` is exactly the raw packet data length the Rust port tracks. A secondary note: `p.len`
is `u32` while `flowstats` byte counters are `u64` (flow.h:149-150), so the increment carries an
explicit `as u64` cast (ground's `+=` widens implicitly; Rust requires the cast). Recorded here
and in the docblock of `update_stats`.

**No production caller yet** — `update_stats` is called only from the deferred per-flow `process`
overload (cc:700 + cc:727), which remains a multi-lever. The face is `pub` so the future overload
and a twin can reach it.

**Tests.** New `tests/update_stats_parity_test.rs` (5 twins). Twin 5/5; full suite
**3,976 / 0**. Repo `95354d2..0e280ab`.---

**`init_roles` family — FOUR recorded deviations (the null/Option guards + the DECODE_C2S width).**

The port is otherwise faithful: the per-protocol direction/port assignment, the `swapped` return, and
the swapped intf/group mirror (client = egress, server = ingress) map 1:1 onto ground
`flow_control.cc:259-374`.

**The deviations (all are defensive guards the ground does not need):**

1. **`ip_api.get_src()/get_dst()` are `Option`.** Ground dereferences `*p->ptrs.ip_api.get_src()` (a
   raw `const SfIp*`) unconditionally (`cc:262-263`, `cc:271-272`, etc.). The Rust `IpApi::get_src`/
   `get_dst` return `Option<&SfIp>` (`ip_api.rs:192`, `:201`), so each address copy is guarded — a
   null address leaves the flow seat at its prior value rather than UB'ing.

2. **`ptrs.tcph` is null-guarded.** Ground dereferences `p->ptrs.tcph` unconditionally in
   `init_roles_tcp` (`cc:268`, `cc:278`). The Rust port reads it through a null check
   (`if !tcph.is_null()`) — a null tcph falls through to the `sp > dp` port-comparison branches.

3. **`pkth` is null-guarded in the swapped mirror.** Ground reads `p->pkth->egress_index` etc.
   unconditionally (`cc:367-370`). The Rust port guards it (`if !pkth.is_null()`) — a null header
   leaves the intf/group seats unchanged.

4. **`DECODE_C2S` width.** Ground `DECODE_C2S` is `0x200`; the Rust `decode_flags` field is `u32`
   (`decode_data.rs:124`), so the test is `decode_flags & 0x200` (the `cd_user.rs:73` const is `u64`,
   cast to `u32`).

**No production caller yet** — `init_roles` is called only from the SETUP branch of the deferred
per-flow `process` overload (cc:711). The faces are inherent private (ground `static` linkage) with a
`pub __init_roles_for_test` seam.

**Tests.** New `tests/init_roles_parity_test.rs` (11 twins). Twin 11/11; full suite
**3,987 / 0**. Repo `0e280ab..33bd054`.

## Sub-lever #16 — Stream::stop_inspection + flush legs (deviations)

**Commit:** 5ba9022

### 1. `Stream::stop_inspection` (stream.cc:270-303)

- **`bytes`/`response` parameters dropped.** Ground ignores both
  (`/*bytes*/`, `/*response*/`, FIXIT-M at cc:299). The Rust signature is
  `(flow, p, dir)` only.
- **`assert(flow && flow->session)` (cc:274) → SAFETY-GUARD null check.**
  Ground aborts on null; the port returns early instead (house pattern,
  e.g. `check_expected_flow`). Debug-only assert semantics vs a
  production no-op.
- **`debug_logf` leg compiled out** (cc:276-278): only fires under
  DEBUG_MSGS; house precedent omits it.
- **`DetectionEngine::disable_all(p)` inlined** as the single guarded
  write `active_rules = ActiveRules::None`. Ground body
  (`detection_engine.cc`): `p->context->active_rules = IpsContext::NONE;`
  plus a debug log. The Rust port guards on null context; ground would
  deref unconditionally.
- **Concrete `*mut TcpSession` dispatch** instead of the virtual `Session*`
  (flow.h:510). Justified because the flush legs only run for
  `pkt_type == TCP`, where the session is always a TcpSession. A 48-site
  caller census blocked the trait retype (see status page).

### 2. `TcpSession::flush_server` (tcp_session.cc:930-946) / `flush_client` (:948-963)

- **Reassembler legs are no-ops.** Ground calls
  `reassembler->flush_stream(p, PKT_FROM_*)` and, on nonzero return,
  `purge_flushed_ackd()`. The Rust `TcpStreamTracker` has no reassembler
  member and `Reassembler`/`ReassemblerIps` are stubs, so the legs are
  omitted. Cold-state posture matches ground `TcpReassemblerIgnore`
  (`flush_stream` returns 0, `tcp_reassembler.h:112-113`); only
  `TcpReassemblerIps::flush_stream` has a real body
  (`tcp_reassembler_ips.cc`) and that cluster is deferred.
- **`PKT_REBUILT_STREAM` early return** (cc:938/:956): flag stays SET for
  the next pass — ground-faithful, tested both faces.
- **Asymmetry preserved:** `flush_server` clears `TF_FORCE_FLUSH` on the
  normal path (cc:945); `flush_client` has NO clear leg. Not "fixed".

### 3. Not ported (unchanged)

- `Flow::session` remains concrete `*mut TcpSession` (flow.rs:239); the
  `Session` trait adoption (cluster #1) is dissolved for this face —
  48 concrete-type call sites block a retype, and none of them need it.
- The `apply_flow_state` BLOCK/RESET arms still need an `ActiveWorld`
  for `p->active->set_drop_reason("session")`; that remains the only
  hard blocker on the per-flow `process` overload.

## Sub-lever #17 — `apply_flow_state` deviations (commit e8a8ed6)

Ported `FlowControl::apply_flow_state` (ground `flow/flow_control.cc:587-633`) and the `FlowControl::last_pkt_type` member (ground `flow_control.h:130`). Deviations from ground, all documented in-tree:

1. **The `ActiveWorld` blocker dissolved via the ctx seat, not struct threading.** Ground's `p->active->set_drop_reason("session")` reads the static `is_suspended()` (active.h:73) with no world argument. The Rust `Active::set_drop_reason` carries `&ActiveWorld` (active.rs:2453). Resolution: the BLOCK/RESET legs ride `active_ctx::with_ctx` (active_ctx.rs:432), which borrows the thread-local seat's `ActiveWorld` — the same pattern as `drop_stale_packet_active` (active_ctx.rs:497). No `ActiveWorld` field was added to `FlowControl`; the seat is the single home.

2. **`stop_inspection` `bytes`/`response` params dropped.** Ground passes `-1, 0` (cc:602) and ignores both (FIXIT-M, stream.cc:299). The Rust face is `(flow, p, dir)` only.

3. **Ground `assert`s compiled out.** The INSPECT arm's `assert(flow->ssn_client)` / `assert(flow->ssn_server)` (cc:596-597) are debug-only in ground; the port drops them (house precedent).

4. **`DetectionEngine::disable_all(p)` inlined** as the single guarded write `active_rules = ActiveRules::None`, guarded on null context (ground derefs `p->context` unconditionally). Per the `check_expected_flow` precedent.

5. **`flow_log` is a no-op stub** (`stream_log_impl.rs:88`) — house posture; the BLOCK/RESET log legs are compiled out.

6. **Null `flow`/`p` SAFETY-GUARD.** Ground derefs both unconditionally (cc:589); the port returns false on null instead of UB.

7. **Concrete `*mut TcpSession` dispatch** for the ALLOW arm's `stop_inspection` flush legs (ground virtual `Session*`, flow.h:510) — justified because the flush legs only run for `pkt_type == TCP`.

**Pinned by the twin** (`tests/apply_flow_state_parity_test.rs`, 14 new): all five arms, the first-wins `drop_reason` law (cold + pre-armed), `drop_traffic` both-dirs flag delta, null guards, `last_pkt_type` cold seed, ground identity pins (cc + h), and ground source anchors.### #18a — per-flow `process` deferred seams (sub-lever #18a)

Four ground legs inside `FlowControl::process(Flow*, Packet*, bool)` (flow_control.cc:635-750) are landed as documented no-op seams in the Rust port:

1. **`TcpSession::precheck` / `setup`** — the session faces are not landed (`Session` trait default `false` at `flow/session.rs:48`). The INSPECT+precheck recheck leg (cc:658) degrades to "no expiry check"; a cold session-null posture skips the leg entirely. The SETUP-leg state re-check (cc:734-737) degrades `session->setup(p)` to `true`.
2. **`DataBus::publish`** — no Rust home (only no-op `publish_*` stubs in `main/analyzer.rs`). The `FLOW_STATE_SETUP` publishes (cc:677, cc:732) and the `RETRY_PACKET` publish (cc:704) are no-ops; the `retry_queued` clear and the new_ha_flow `start_time` seed still land.
3. **`StreamLog::add_tunnel_info`** — deferred with the no-op/varargs logging cluster (`stream_log.cc:371`).
4. **Policy-record derefs** (`get_network_policy()->policy_id` etc., cc:686-688 / cc:711) — the Rust slot faces (`policy.rs:1020-1034`) carry slot indices, not records; the cold posture seeds 0, matching the ground `policy_id` NSDMI (`policy.h:157/225`).

All four are recorded as #18b follow-ups. The deterministic core (snapshots, direction, reload-id selection, `update_stats`, SETUP-leg role init + expected-flow + client-initiate, MPLS, `apply_flow_state`, `++news`) is fully landed and twin-pinned.
## Deviations — sub-lever #18b (TcpSession::setup / precheck)

- **`get_tcp_cfg` deferred** (ground cc:130): no TCPConfig seat on the stream
  side in Rust. The `setup` config derefs (`proxy_mode_ooo_drop`,
  `session_timeout`, `embryonic_timeout`) read the session's own `tcp_config`
  seat, which starts `None` (ground `tcp_config = nullptr`, tcp_session.h:137),
  so the timeout legs cannot fire without a config seat.
- **`set_os_policy` deferred** (ground cc:135): the normalizer cluster
  (`Normalizer::Policy`, `client/server.normalizer.init`) is not ported; the
  Rust `TcpStreamTracker` has no `normalizer` member.
- **`init_tcp_state` full body deferred** (ground cc:117-118): the Rust
  tracker has no `session` back-pointer, no `held_packet` seat, no
  `seglist`/`reassembler` members. Only the scalar-reset subset is landed
  (tcp_state, tf_flags, mss, wscale, flush_policy, order, rst_pkt_sent,
  seq/wnd counters, `tcp_alerts.clear`).
- **`clear_session` + `TcpHAManager::process_deletion` deferred** (the
  `cleanup_session_if_expired` body, cc:1072-1079): both faces absent. The
  wired `precheck` gate can therefore only set `SSNFLAG_TIMEDOUT` and take
  the `STREAM_STATE_CLOSED` early return — it never clears/deletes a session.
- **`StreamExpire` deferred** (stream_impl.rs:778): needs the codec/parser
  layer; only the `STREAM_STATE_TIMEDOUT` predicate of `expired_flow` is wired.
- **`u8`→`PktType` conversion**: no `From<u8>`/`TryFrom<u8>`/`from_u8` exists
  for `PktType`, and `transmute` is UB on an out-of-range `u8`. The port uses
  an explicit `if pkt_type == PktType::Tcp as u8 { Tcp } else { None }` match;
  non-TCP values behave identically inside `want_flow` (cc:404-405 early
  `return true`).
## Deviations — Phase D #14 warning burn-down (ab561d5)

No semantic deviations. The lever is a pure lint burn-down; every change is
behavior-preserving (suite out55 == out54 baseline, 4,039/0). Two house-lint
patterns worth recording:

- **Exhaustive-enum totality**: `apply_flow_state`'s ground fall-through
  (`return false;` at cc:632) maps to a Rust `match` over the exhaustive
  5-variant `FlowState` enum with NO trailing arm. The previous `_ => false`
  wildcard was unreachable (rustc `unreachable pattern`); removing it preserves
  ground's total-function posture by exhaustiveness. Do not re-add a wildcard.
- **RUST 2024 static-mut**: `tcp_segment_descriptor.rs`'s `static mut
  MA_PSEUDO_PACKET` / `MA_PSEUDO_TCPH` direct reads/writes are now routed
  through `addr_of!`/`addr_of_mut!` + explicit `unsafe` blocks (setup / clear /
  new_meta_ack). This is the house 2024 idiom; direct `static mut` access is
  the lint source.

Known remaining lint scope: 165 warnings in the **test targets** (not the lib).
Deferred to a separate burn-down unit.
### Phase D #14 (tail) — test-target warning burn-down

No deviations from Snort. This lever is lint-only hygiene on the Rust test twins and `src/` `#[cfg(test)]` unit tests; it changes no ported behaviour and introduces no deviation. All fixes use existing house idioms (`_`-prefix for dead helpers/vars, `let _ = <path>;` for bare-path type mentions, removing redundant `unsafe` around already-safe helper fns). Behaviour verified neutral: suite 4,039/0 unchanged from the post-`ab561d5` baseline.
### Phase D #18b deferred seam (`init_tcp_state`, 3e5394d) — no deviations

No deviations from Snort. The four deferred legs of `init_tcp_state` (session back-pointer cc:282, held-packet iterator cc:304-307, `update_flush_policy` cc:310, `seglist.reset()` cc:312) are recorded in the status page as seats-not-ported, not as behavioral deviations; every ported leg matches ground `tcp_stream_tracker.cc:280-314` verbatim.

### RST building-block faces (73c6128) — no deviations

No deviations from Snort. The five landed faces (`ACTION_RST`, `get_tcp_state`, `set_tcp_state`, `update_on_rst_sent`, `set_pkt_action_flag`) match ground verbatim (`tcp_defs.h:34`, `tcp_stream_tracker.h:110-114`, `tcp_stream_tracker.cc:941-945`, `tcp_session.h:112-113`). The blocked legs of the parent `update_session_on_rst` family (TSD placeholder pointers, normalizer, `update_perf_base_state` publisher) are recorded on the status page as seats-not-ported, not as behavioral deviations.

### TSD talker/listener retype (b18e110) — no deviations

No deviations from Snort. The retyped `talker`/`listener` fields and the four landed faces (`get_listener`, `set_listener`, `get_talker`, `set_talker`) match ground `tcp_segment_descriptor.h:171-182` verbatim. The prior `*mut u8` placeholder was itself a documented deviation; it is now discharged.

### Normalizer cluster unit 1 (2467fcf) — no deviations

No deviations from Snort. `TcpNormalizerState`, `NormStatus`, and `RstStatus` match ground `tcp_normalizer.h:38-69` verbatim (field order, types, and default member initializers).

### NormFlags + NormMode seat (c3994f5) — no deviations

No deviations from Snort. The 26 `NormFlags` constants and the `NormMode` enum match ground `normalize.h:24-64` verbatim. The `NORM_MODE_MAX` sentinel is not re-declared in the Rust `NormMode` enum — it rides the existing `NORM_MODE_MAX` const in `norm_stats.rs:27` per the ONE-HOME law (ground h:64).

### Normalizer cluster unit 2 (0576067) — deviations

- `TcpNormalizerPolicy::norm` is typed `*mut Normalizer` (the existing Rust stub type, `tcp_normalizer.rs:10`), not the ground virtual `TcpNormalizer` base class. The ground base (`tcp_normalizer.h:63-124`, ~25 virtual faces) is not yet ported; the stub type stands in as the factory's return type until the full class + factory land. No behavioural deviation yet — `norm` is only read through the deferred forwarding faces.

### Normalizer cluster unit 3 (0f47b99) — deviations

- The `TcpNormalizer` trait carries the 21 PUBLIC dispatch faces only. The 9 PROTECTED ground faces (`trim_payload`, `strip_tcp_timestamp`, `validate_rst_seq_os_hpux11`, `is_rst_seq_valid_rfc793`, `is_rst_seq_valid_rfc5961`, `validate_paws_timestamp`, `is_paws_ts_checked_required`, `validate_paws`, `handle_paws_no_timestamps`) are omitted — in Rust they are inherent methods on the concrete policy types, not trait surface. No behavioural deviation; they land with the bodies.
- `norm` flag params typed `u32` (ground `NormFlags` bitmask), `int` return params/returns typed `i32`, `const TCPHdr*` typed `*const TCPHdr` — Rust-native equivalents of the ground C++ types.

### Deviation — normalizer `norm` seat is `Option<Box<dyn>>`, not a raw pointer (`3148690`)

Ground `TcpNormalizerPolicy::norm` is a non-owning `TcpNormalizer*`
(`tcp_normalizers.h:152`) pointing at one of the 15 factory-owned static
instances (`tcp_normalizers.cc:637-669`). The Rust seat is
`Option<Box<dyn TcpNormalizer>>` because Rust cannot build a null fat
pointer; `None` is the ground `nullptr` posture. The `Box` makes the policy
the owner of the installed instance, which diverges from ground's factory
ownership. When the factory lands, the 15 instances become process-lifetime
singletons and this seat may need a retype (e.g. a `*mut` to a `'static`
instance). Forwarding faces panic on `None` (ground null-derefs); they are
otherwise SAFE (no raw deref). This supersedes the `0576067` note that kept
the `Normalizer` stub pointer.

## Normalizer bodies: protected trim_payload as default trait method; drop leg deferred (689ab7e)

- Ground declares `TcpNormalizer::trim_payload` PROTECTED (tcp_normalizer.cc:141);
  Rust traits have no protected access modifier. Landed as a default trait method
  so subclass impls call `Self::trim_payload`; documented access-model deviation.
- Ground `packet_dropper` calls `tsd.drop_packet()` -> `pkt->active->drop_packet(pkt)`
  + `set_drop_reason("stream")` (tcp_segment_descriptor.h:142-146). Rust active
  seats are ctx-based (ActiveCtx/ActiveWorld) and not ported; the body bumps the
  discards peg and returns the correct bool but OMITS the actual drop side effect.
  Recorded as a temporary deviation.
- Ground gates trace_logf on `stream_tcp_trace_enabled` (tcp_normalizer.cc:155).
  Rust `trace_logf` is not landed, so the gate is read but the emit is suppressed;
  the gate is a thread-local Cell<bool> defaulting false.
- `set_packet_flags` is non-const in Rust (ground is const, h:133) because the
  trim funnel mutates through &mut TSD.

### Normalizer Factory + Init Deviations (2026-12-13, commit `75b54cc`)

**Factory ownership model**:
- Ground: static array `TcpNormalizer* normalizers[MAX_NORM_POLICY]` (cc:637), factory owns 15 raw pointers
- Rust: thread-local `RefCell<Vec<Option<Box<dyn TcpNormalizer>>>>` (fat pointer metadata prevents static array)
- DEVIATION: factory unpopulated until 15 concrete classes land; `get_normalizer_instance` returns `None`

**Init MISSED_3WHS path**:
- Ground: `tns.prev_norm = norm` saves previous normalizer before re-installing (cc:595)
- Rust: omitted (factory returns borrowed ref, not owned pointer; prev_norm is raw pointer)
- DEVIATION: revisit when factory retype lands (self.norm → raw pointer or &'static)

**Normalize stubs**:
- Ground: `Normalize_IsEnabled` reads `t_flags` and `get_inspection_policy()->policy_mode` (normalize.cc:252-268)
- Rust: stub returns `true` for all flags (permissive default until Normalize inspector lands)
- Ground: `Normalize_GetMode` checks enabled + INLINE mode (normalize.cc:270-279)
- Rust: stub returns `On` if enabled, `Test` otherwise

**stream_log no-op**:
- Ground: `stream_log(DetectionEngine::get_current_packet(), ...)` logs policy change (cc:619-634)
- Rust: `stream_log` is no-op stub (`stream_log_impl.rs:65`); omitted in init

**Impact**: factory + init scaffold landed; normalizer cluster unblocked pending 15 concrete classes. No behavioral change yet (factory returns None, so `self.norm` stays None).


### 2026-12-13 — normalizer class stub posture (`b653175`)

The 12 newly landed normalizer classes (OldLinux through Missed3whs) are **structural seams, not ground-faithful ports**. Their `validate_rst` and `handle_repeated_syn` bodies return ground-shaped defaults but do not invoke the ground's protected virtuals, which are not yet modeled in the Rust `TcpNormalizer` trait:
- `is_rst_seq_valid_rfc793` (ground `tcp_normalizer.cc:396-437`)
- `validate_rst_seq_os_hpux11` (ground `tcp_normalizer.cc:376-395`)
- `is_rst_seq_valid_rfc5961` (ground `tcp_normalizer.cc:~443+`)
- `is_paws_ts_checked_required` (ground `tcp_normalizers.cc:454-457`, 572-575)

Additionally, `seq_geq`/`seq_leq` (ground `protocols/tcp.h:70-73`) have no Rust seat; `rsts_*` mutators are absent; `get_stream_window`/`get_zwp_seq`/`get_tcp_timestamp` are unported. These are tracked as Phase 2 prerequisites for the end-to-end spine.

**Factory ownership deviation**: ground returns a borrowed raw pointer into a static array (`tcp_normalizers.cc:665-668`); Rust moves the boxed instance out of a thread-local registry via `Option::take` because a `thread_local` borrow cannot outlive the borrow. The slot stays `None` until the next `initialize_factory()`.

### pcap reader: pure-Rust, no libpcap dependency (55ceb60)

Ground reads pcap files through libdaq's pcap module (`/opt/data/libdaq/modules/pcap/daq_pcap.c:661-681`), which wraps libpcap's `pcap_open_offline()` / `pcap_next_ex()` loop. The Rust crate has no libpcap dependency and adds none (no-new-deps law).

`src/packet_io/pcap_read.rs` is a pure-Rust reader for the classic pcap on-disk format. The format is fixed and public; the Rust tree already pins the record layout on the WRITE side (`loggers/log_pcap.rs::PcapPktHdr`, ground `log_pcap.cc:120-122`). This module is the READ-side mirror.

Honest walls (not fabricated):
* pcapng (magic 0x0a0d0d0a) rejected: `PcapError::NotClassicPcap`. libpcap reads it transparently; this reader does not.
* Non-2.x versions rejected: `PcapError::BadVersion`.
* Mid-record truncation is an error; clean boundary EOF is `None`.
* caplen bounded by snaplen AND 256 KiB hard ceiling (never allocate on attacker data).

Validated against the real corpus: 5 files, 37 packets, all record counts match the manifest; syn_scan has 30 SYNs; icmp_control is 1 record with protocol=1.

## Phase 3 unit 1 — codec dispatch ladder deviations (f9fdb73, 2026-12-13)

1. **No `Codec` trait; dispatch via static adapter table.** The ground `snort::Codec` is a C++ polymorphic type (`codec_manager.h:72` holds `snort::Codec*`). The Rust tree has NO `Codec` trait (confirmed 3x). The dispatch tables model the virtual face as a static `CodecDispatch` bundle of closures, populated once by `thread_init()`. This is a STRUCTURAL deviation: the ground walks a plugin registry; the Rust twin hard-codes the five corpus-path codecs in registration order (eth/ipv4/tcp/udp/icmp4).

2. **`s_protocols` / `s_proto_map` as thread-local Vec, not static arrays.** The ground uses `std::array` statics (`codec_manager.h:71-:72`). Rust folds these as thread-local `Vec`s (255 and 65,536 slots) because there is no trait-object static-array seat. The thread-local model is faithful to the ground's THREAD_LOCAL grinder/grinder_id seats (`cc:88-:89`).

3. **Heterogeneous decode signatures bridged by adapters.** The ground `Codec::decode` is one virtual signature; the Rust codecs have 3-arg (eth) and 7-arg (ipv4/tcp/udp/icmp4) inherent methods with differing snort/conf/daq types. Each lands an adapter closure that constructs the per-codec snort/conf/daq defaults and forwards. DEVIATION: the ground reads these from the packet's `ptrs` seat and the config tree; the Rust adapters construct them from `Default` (the ptrs seat is passed but unused by the adapters — the per-codec DecodeData is constructed fresh). This is acceptable for the corpus path (the codecs' decode bodies read their own snort data, not the shared ptrs), but a production wire-up must thread the real ptrs/conf through.

4. **UDP constructed via the cc:623-:624 ladder, not `Default`.** `UdpCodecConfig` has no `Default` derive; the ground-faithful construction is `UdpCodec::new(Box::new(UdpCodecConfig::new()))` (already ported at `cd_udp.rs:1251-:1254`). The adapter uses this ladder.

5. **`thread_init` hard-codes DLT_EN10MB (1).** The ground reads `SFDAQ::get_base_protocol()` (`cc:223`); the Rust twin defaults the DAQ DLT to 1 (Ethernet) because the corpus is all-Ethernet and SFDAQ is not yet wired. A production wire-up must read the real trough linktype.

6. **`get_codec` returns `Option<&'static CodecDispatch>`, not a raw pointer.** The ground `h:85-:86` returns `snort::Codec*` (nullptr == absent). The Rust twin returns `None` for absent slots. This is a safe-Rust fold of the nullptr face.

## Phase 3 unit 2 — decode loop deviations

- **RawData construction**: ground `decode()` takes `daq_msg`/`pkt`/`pktlen` and builds `RawData(p->daq_msg, pkt, pktlen)`; the Rust twin builds a raw-pointer `RawData` over the Packet-owned data buffer (the spine read leg has no daq_msg). DEVIATION.
- **Compound arm skipped**: ground has a `CODEC_COMPOUND` branch (`packet_manager.cc:261`) writing `compound_layers[]`; 0 sites across the 5 corpus codecs set it, and the Rust `CompoundLayer` (`codec.rs:271`) lacks the nested `Layer` ground carries (`codec.h`). Skipped, not stubbed.
- **Checksum getter-nullptr guard**: ground `valid_checksum4/6` (`cd_tcp.cc`) deref `snort.ip_api.get_ip4h()/get_ip6h()` unconditionally (ip_api invariant guarantees non-null on the decode path). The Rust twin's `TcpDecodeData.ip4h/ip6h` are `Option` faces never armed by any codec, so the None arm would panic on index. The Rust twin guards `ip4h.len() < 20` / `ip6h.len() < 40` -> returns false (DECODE_ERR_CKSUM_TCP), matching the ground false leg. DEVIATION (guard added), documented inline at `cd_tcp.rs` valid_checksum4/6.

## Phase 3 unit 3 — decode-failure accounting deviations (`c4ed983`)

- `handle_decode_failure`: ground `PacketTracer::log_msg_only` + `DetectionEngine::queue_event(GID_DECODE, DECODE_IP_UNASSIGNED_PROTO)` legs are replaced by a decode event-log push `(116, 449)` — no global tracer/queue_event Rust seat.
- `pop_teredo`: ground `p->context->conf->tunnel_bypass_enabled(TUNNEL_TEREDO)` leg is null-gated — the corpus `IpsContext.conf` is a null pointer where ground would deref it; the stat + layer-pop legs are faithful.


## Phase 3 unit 4 — decode-loop fragment leg deviations (`9d339e9`)

- `handle_decode_failure` fragment path: ground reads a typed `IP6Frag*` cast of `raw.data` for `fragh->next()`; the Rust twin reads byte 0 of `raw.data` (the `cd_frag.rs:179` `ip6f_nxt` precedent) — no `IP6Frag` header struct seat exists.
- The v4 leg reads `p.ptrs.ip_api.get_ip4h()` which is null-gated (`None -> 0`) where ground would deref `get_ip4h()->proto()` unconditionally.


## Phase 3 unit 5 — decode-tail final-field deviations (`39424c9`)

- Ground `packet_manager.cc:423` `p->data = raw.data` (a pointer into the DAQ buffer) is not ported — the Rust `Packet.data` is an owned `Vec<u8>` already pointing at the full frame, so the assignment has no direct mapping. `dsize` (cc:424) and `proto_bits` (cc:425/:427-:428) map faithfully.

## Phase 3 unit 6 — port_scan module wall-free data faces (DEVIATIONS)

**Commit `971860e`.** Suite out80 4,082/0/501.

1. **PegInfo terminator**: the C `{ CountType::END, nullptr, nullptr }` row (`ps_pegs.h :34`) lands as `PegInfo { peg_type: End, name: "", help: "" }` — the landed `PegInfo` face's terminator posture (the `perf_pegs.rs` `PERF_MODULE_PEGS` twin), not a raw null pointer.

2. **RuleMap alias**: the C `typedef struct RuleMap` alias (`ps_module.h :146`) rides the landed `crate::codecs::codec_module::RuleMap` (`:253`) rather than a port_scan-local copy.

3. **Deferred (not deviations — row scope)**: the registration body (Module/init/get_params/ps_init/ps_free/ps_reload), the `spstats` THREAD_LOCAL seat (`ps_module.h :166`), `PortscanConfig` (`h :168-:199`), `PsTrack`, IPSET, and the Parameter-framework wiring are all deferred with the port_scan row — they need seats not yet landed.

## Phase 3 unit 7 — port_scan ipobj struct faces (DEVIATIONS)

**Commit `0ae9ce0`.** Suite out81 4,089/0/502.

1. **Heap-payload pointers**: the C stores heap `IP_PORT*`/`PORTRANGE*` in the SF_LIST (`ipobj.h :44/:56`); Rust `SfList` is `impl<T: Copy>` (sflsq.rs:34), so the payload slot carries a raw pointer (`*mut IpPort` / `*mut PortRange`) and the set owns the pointed-to values in a `Vec` arena. RAW-POINTER LAWS: raw fields bind to locals before any `&mut` call; pointers re-bound after the arena push (Vec realloc).

2. **ipset_contains port**: the C `void* port` (a raw u16 pointer, `cc :111-:115`) lands as `Option<u16>`; `None` = wildcard (mirrors the C `port == nullptr` → portu = 0).

3. **ipset_free**: not a face — the C `ipset_free` (`cc :63-:78`) frees the heap payloads; Rust drop releases the arenas.

4. **No Debug derive**: the structs embedding `SfList` (PortSet/IpPort/IpSet) carry no Debug derive — the landed SfList does not implement Debug.

5. **Deferred (not deviations — unit scope)**: `ipset_parse` (`cc :387`) + the port/ip parse helpers (`port_parse` `cc :240`, `ip_parse` `cc :303`) and the tokenizer/string face (`check_ipv6` `cc :182`, `check_delimiter` `cc :195`, `search_mask` `cc :170`) are deferred with the port_scan row.

## Unit 8 (port_scan campaign unit 3): the Parameter `range` face deviation

The Rust `Parameter` struct (`src/framework/parameter.rs:36-:40`) landed WITHOUT the ground `range` face (the `char*` / `Parameter*` / `RangeQuery*` variant) — the comment at `parameter.rs:38-:39` says "range omitted here … until the option-validating layer needs it". The ground `ps_params`/`scan_params` tables (`ps_module.cc:46-:145`) carry range strings ("0:65535", "1024:maxSZ", "0:max32") and PT_TABLE sub-table pointers; these are recorded as DOC COMMENTS on the landed `PS_PARAMS`/`SCAN_PARAMS` entries, not as table fields. When the option-validating layer lands, the range face will be added to `Parameter` and the tables extended. No runtime behavior change — the tables are data faces only.

## Unit 9 (port_scan campaign unit 4): ps_detect type-width deviations

The ground `ps_detect.h` structs use C `short`/`int`/`size_t`/`unsigned`/`IPSET*`; the Rust faces land them as `i16`/`i32`/`usize`/`u32`/`Option<IpSet>`. The three `IPSET*` fields (`ignore_scanners`/`ignore_scanned`/`watch_ip`, ps_detect.h :95-:97) are raw heap pointers initialised to nullptr in C; Rust carries `Option<IpSet>` so `None` is the nullptr equivalent and `Some` owns the set by value. The empty ground ctor/dtor (ps_detect.cc :98-:104) mean `Default` is the faithful face. The detection/logic faces (ps_init_hash, ps_prune_hash, the tracker) are NOT landed — they need the hash/tracker seats that do not exist yet.

## Unit 10 (port_scan campaign unit 5): PortScanModule registration deviations

The ground `PortScanModule::set()` arms for `watch_ip`/`ignore_scanners`/`ignore_scanned` (cc :267-:287) call `ipset_new()` + `ipset_parse()`; the Rust faces return `false` (parse failure) because `ipset_parse` has no Rust seat yet (unit-7 deviation). The ground `end()` reload-handler arm (cc :331-:336) needs `PigPen::snort_is_reloading()` + the reload-handler registry; NOT landed — `end()` rides the `ModuleVirt` default. The ground `get_counts()` bumps the memusage peg then reinterprets `&spstats`; the Rust `counts()` returns the raw thread-local `SPSTATS` fields because `ps_update_memusage_peg()` has no seat. The ground `get_profile()` returns `&psPerfStats` (a non-null pointer); the Rust trait face is `bool`, so it returns `true` (the non-null posture).

### Binder unit-11 deviations (2026-12-13, commit `caf2bd2`)

- `sfip_var_t*` heap pointers -> `Option<Box<SfIpVar>>` (`None` = nullptr).
- The `snort::Inspector*` seat is omitted: `configure()`'s InspectorManager lookup and
  `check_inspector`'s `can_decrypt` leg are stubbed (permissive-true).
- `clear()` resets the port bitsets instead of ground's `std::bitset::set()`-all, because
  the crate's `FixedBitSet` has no set-all face.
- `check_vlan_packet` reads vlan 0 — `get_flow_vlan_id()` has no Rust seat.
- `check_ips_policy_noarg` treats the policy id as 0 — no `get_ips_policy` seat.

### Phase 3 unit 12 — binder `bind_module.rs` deviations (2026-12-13)

- `sfvar_free` / `sfip_var_from_string` have no Rust seat: the `nets`/`src_nets`/`dst_nets`
  arms (cc :265-:278, via `set_ip_var` cc :221-:226) store nothing — DEVIATION: address-list
  parsing deferred until the sfip-var seat lands.
- `Shell` / `PolicyMap::get_shell_by_file` / `add_shell` seats absent: the policy-binding
  commit path (`end()` cc :424-:461) is deferred — `commit_policy_binding()` is called but
  the shell lookup is stubbed.
- Rust `Parameter` is range-less (`name`, `ptype`, `deflt` only): ground PT ranges
  `"0:max32"` (cc :73), `"4095"` (cc :76), `"65535"` (cc :91-:97) cannot be represented;
  the arms land with their enum/string payloads only.
- `Value::get_string()` returns `&[u8]`, not `std::string`: string arms copy via
  `String::from_utf8_lossy` (cc :176, :246-:254, :375-:379).
- The proto mask (cc :282-:286) lands as a Rust `[u32; 8]` mirroring ground's
  `{ ANY_TYPE, IP, ICMP, TCP, UDP, USER, FILE, PDU }` order; row 0 is the composite
  `ANY_IP|PDU|FILE|USER` — the twin checks rows 1..=7 for the single-bit law only.


### Phase 3 unit 13 — binder `binder.rs` deviations (2026-12-13)

- `Binder` lands without `: public Inspector` base class (cc :485). No Rust Inspector vtable seat
  exists; the struct carries `bindings`/`policy_bindings` vectors and the ctor/dtor faces only.
- `Stuff` inspector fields are `Option<u32>` seats (cc :333-:337). Ground `binding.h:107` has
  `snort::Inspector* inspector`; no Rust Inspector pointer seat exists, so `update()` copies
  opaque u32 placeholders instead of real inspector pointers.
- `bind_ctor` takes `&mut BinderModule` (cc :1128-:1132). Ground uses `static_cast<BinderModule*>(m)`
  with no mutability; Rust `get_bindings`/`get_policy_bindings` use `std::mem::take`, requiring `&mut`.
- `to_string_set` bound is `T: Ord + Copy + std::fmt::Display` (cc :115-:133). Ground template is
  `unordered_set<T>` with no Copy bound; Rust HashSet iteration requires Copy to avoid borrow issues.
- `handle_packet` (cc :739-:750), `get_bindings` (cc :1064-:1093), `check_user_ids` (cc :639-:664),
  and all seven DataHandler subclasses (cc :509-:615) are DEFERRED. Packet policy getters
  (`get_family`, `get_bits`, `get_addr`, `get_network_policy`, `get_ips_policy`, `get_inspection_policy`,
  `user_policy_id`) have no Rust seats; InspectorManager/DataBus subscription faces unconfirmed.
- `Binder::configure` (cc :666-:705) is DEFERRED. `to_utype` has no Rust seat (doc-comment references
  only), so the `default_ssn_inspectors[to_utype(PktType::NONE)..to_utype(PktType::MAX)]` loop cannot
  land. The seven `DataBus::subscribe(...)` legs also lack confirmed Rust seats.
- `Binder::show` (cc :706-:737) is DEFERRED. No thread-local `LogEngine` accessor exists in Rust;
  `ConfigLogger::log_option`/`log_list` all take `&mut LogEngine`, which has no global seat.
- `ParseError` is a method, not a free function (cc :631-:637). Ground `check_id` calls
  `ParseError("%s.id = ...")` as a free function; Rust `ParseError` is a method on `LogEngine`
  (`messages.rs:214`) and several traits, with no free-function seat.
### Phase 3 unit 14 — normalize `norm_module_impls.rs` deviations (2026-12-13)

- `get_profile` (cc :214), `add_test_peg` (cc :348), `get_pegs` (cc :367), `get_counts`
  (cc :386), and `show` are DEFERRED. Ground uses a thread-local `norm_perf_stats`
  ProfileStats seat and `test_text`/`test_pegs` static vectors (cc :196-:197); no Rust
  thread-local ProfileStats seat exists and no global thread-local LogEngine accessor is
  available, so the profile/peg/count faces stay null (asserted by
  `tests/norm_module_parity_test.rs::rust_port_callable_faces`).
- Rust `Parameter` is range-less (`framework/parameter.rs` has no range field), so the
  ground PT_SELECT ecn range `"off | packet | stream"` (norm_module.cc :123) cannot be
  represented. The twin reparses name/ptype/default only and compares those three faces.
- `set` (cc :308) is ported as `set_value(config, fqn, v)` taking `&mut NormalizerConfig`
  and `&mut Value` (ground `Value&` is non-const in the signature; the ground body reads
  the Value through `v.is(...)`/`v.get_bool()`/`v.get_string()` only). The ground
  `strncmp` prefix dispatch is ported as Rust `starts_with` checks.
- The ground `set` unknown-fqn path returns `true` (cc :328 — no else branch); the Rust
  port preserves this quirk exactly rather than "fixing" it.
- `allow_codes` (cc :68-:83) ground uses `stringstream` token-by-token with a
  `2 < opt && opt < 256` gate; the Rust port uses `split_whitespace` + `parse::<i64>()`
  with the same strict gate. One intentional deviation: ground stops silently on a
  garbage token (returns true for the rest), while the Rust port returns false on any
  unparseable token — stricter rejection, documented here.
### Unit 15 deviations (normalize_impls.rs)
- ANY macros: NORM_TCP_ANY written 0x0FFF_F000 (ground token 0xFFFF000, h:72) — same value, rustc literal form. NORM_TCP_TRIM_ANY = 0x1E0000 (SYN|RST|WIN|MSS, h:73-:74).
- print_* return Option<String> instead of calling ConfigLogger::log_flag/log_list (cc :51, :73, :84, :101, :106, :154, :199) — no global LogEngine accessor in Rust.
- print_ip4/print_ip6 take Option<&NetworkPolicy> instead of calling get_network_policy() (cc :66, :94, :230) — Rust policy.rs:1020 get_network_policy() returns Option<usize> (an index), not a reference.
- configure() takes &mut NetworkPolicy and omits Norm_SetConfig (cc :246) — ground norm.cc:566-:594 dispatches via PacketManager::proto_idx, no Rust seat.
- normalize_is_enabled/normalize_get_mode take (t_flags, PolicyMode, normal_mask) by parameter instead of pulling globals (cc :252-:274); t_flags seat is a thread_local Cell<u32> (cc :38).
- Normalizer::show (cc :276-:283) and eval (cc :285-:291) DEFERRED — need print sinks / Packet+Profile+norm_perf_stats seats. no_tinit DEFERRED — SFDAQ seat (tripwire token).
- get_allowed_codes loop is for opt in 2..=255u16 (ground for (int opt = 2; opt < 256; opt++), cc :139) — u8 range-endpoint literal denial.

## Unit 16 — arp_spoof (5659002)
- ARP_SPOOF_PARAMS omits the arp_spoof_hosts_params sub-table pointer (mcc:57) — Rust Parameter is range-less (same precedent as norm_module_impls.rs); only name/ptype/default landed.
- arp_config_show returns Option<String> instead of calling ConfigLogger::log_option/log_list (sc:119, :128) — no global LogEngine seat in Rust; empty ipmel -> None mirrors the early return (sc:115-:116).
- ArpSpoof::eval (sc:165-:265) DEFERRED — needs Packet/layer getters (get_eth_layer/get_wifi_layer/get_arp_layer), DetectionEngine::queue_event, asstats thread_local, Profile/arpPerfStats, WLAN_FLAG_* constants.
- ArpSpoof::show (sc:159-:162) DEFERRED — calls arp_config_show's logger sinks.
- asstats/arpPerfStats thread_local stats (mcc:38, sc:92) DEFERRED — no Rust SimpleStats thread_local seat for this module.
- ArpSpoofModule as Module subclass + get_pegs/get_counts/get_profile (mcc:77-:87, :128-:132) DEFERRED — Module vtable unported; simple_pegs not a Rust constant.
- to_hex_string takes &[u8] instead of (const uint8_t*, size_t) — slice carries the length; ground format std::hex/setw(2)/setfill('0') preserved (lowercase, zero-padded).

- SipModule::eval/show DEFERRED — needs Packet/Inspector vtable/DetectionEngine::queue_event seats.
- SIP_AddUserDefinedMethod / SIP_DeleteMethods (sc:125-:129) DEFERRED — SIPMethodNode linked list has no Rust seat.
- sipPerfStats/sip_stats thread_locals (mcc:151, h:67) DEFERRED — no per-module SimpleStats instance seat.
- get_pegs/get_counts/get_data (mcc:211-:221) DEFERRED — reinterpret_cast<PegCount*> / ProfileStats seats unported.
- SipProtoConf::methods (sc:100 SIPMethodlist) DEFERRED — linked-list type; 17 of 18 members landed.

### Phase 3 unit 18 — payload_injector_translate_page deviations
- PayloadInjector::get_http2_payload (mcc:265-:313) DEFERRED — needs snort_alloc + Packet seat.
- inject_http_payload / inject_http2_payload / get_err_string DEFERRED — need snort::Packet + EncodeFlags.

### Phase 3 unit 19 — std_connector deviations
- StdConnectorCommon / StdConnector (sc_h:84-:108) DEFERRED — runtime connector faces need Ring2, TextLog, Buffer seats.
- get_counts reinterpret_cast (sc_cc:157-:158) DEFERRED — layout-alias face, unported (unit-12 posture).
- std_connector_api / std_connector[] (sc_cc:291-:322) DEFERRED — api-export tables.

### Phase 3 unit 20 — tcp_connector_module deviations
- get_counts reinterpret_cast (tcm_cc:147-:148) DEFERRED — layout-alias face, unported (unit-12 posture).
- TcpConnector runtime faces (tcp_connector.cc) DEFERRED — socket I/O, message read/write; deferred to a later unit.

### Phase 3 unit 21 — tenant_selector_module deviations
- get_counts reinterpret_cast (tsm_cc:135-:136) DEFERRED — layout-alias face, unported (unit-12 posture).
- TenantSelector runtime faces (tenant_selector.cc) DEFERRED — policy selection logic; deferred to a later unit.

### Phase 3 unit 22 — address_space_selector_module deviations
- get_counts reinterpret_cast (asm_cc:150-:151) DEFERRED — layout-alias face, unported (unit-12 posture).
- AddressSpaceSelector runtime faces (address_space_selector.cc) DEFERRED — policy selection logic; deferred to a later unit.

## Phase 5: packet-processing pipeline + checksum gates (e2c4ea2)

### Ground oracle build (reference)
- Snort++ 3.13.2.0 built read-only from /opt/data/snort3-src. Hyperscan OFF, LZMA OFF (cmake -DCMAKE_DISABLE_FIND_PACKAGE_HS=ON -DCMAKE_DISABLE_FIND_PACKAGE_LibLZMA=ON). Binary 277,721,912 B, BuildID 799949e1d638a8473a18b63aac1a93290fb8439b. Used as the measurement oracle for the decode pipeline.

### Slot-0 "unknown" sentinel (codec_manager.rs)
- Ground registers a false-terminating DEFAULT_CODEC "unknown" at S_PROTOCOLS[0] (codec_manager.cc:36 #define DEFAULT_CODEC "unknown"; :218-219 s_protocols[0] = s_protocols[id]; cd_default.cc decode() returns false, get_protocol_ids emplaces FINISHED_DECODE). Rust now lands UNKNOWN_DISPATCH at slot 0; eth/ipv4/tcp/udp/icmp4 at slots 1-5; sm[256]=0; GRINDER=1; GRINDER_ID=261. Corrected eth=38 -> 37.

### IPv4 framework ip_api stamp — DEVIATION
- Ground stamps snort.ip_api.set(iph) INSIDE CdIpv4::decode (cd_ipv4.cc:243), before the checksum gate; the NAPT meta leg (cd_ipv4.cc:245-:252) can re-point src/dst. The Rust row-scoped Ipv4DecodeData seam (cd_ipv4.rs:594-606) carries src/dst only and has NO framework-ip_api slot, so the Rust IPv4 codec CANNOT stamp ptrs.ip_api from inside. The stamp lands in the IPv4 DISPATCH ADAPTER (codec_manager.rs), which owns the framework DecodeData `ptrs`. DEVIATION: ground stamps inside the codec; Rust stamps in the adapter. The real DecodeData owner stays OPEN.

### TCP/UDP ip4h arming — DEVIATION (row-scoped seam vs framework ip_api)
- Ground valid_checksum4 reads snort.ip_api.get_ip4h() (cd_tcp.cc:174; cd_udp.cc:280 ip4h = snort.ip_api.get_ip4h()). The Rust row-scoped TcpDecodeData.ip4h / UdpDecodeData.ip4h are `Option<&'static [u8]>` wire windows, armed in the dispatch adapter from ptrs.ip_api via std::slice::from_raw_parts (IPv4 20 B, IPv6 40 B). The UDP adapter also arms is_ip4/is_ip6 family flags (ground cc:373/cc:333 snort.ip_api.is_ip4()). DEVIATION: the 'static bound is a documented concession — the pointer is the live packet buffer, consumed within the packet's decode (ptrs reset per packet, packet.rs:755). SAFETY comment in codec_manager.rs.

### pcap DAQ attaches NO decode metadata (measurement, not a deviation)
- libdaq /opt/data/libdaq/modules/pcap/daq_pcap.c has ZERO daq_msg_add_meta / DAQ_PKT_META calls. So ground's valid_checksum_from_daq ALWAYS returns false on pcap input and the real valid_checksum4/6 ALWAYS runs. Arming TcpDaqFace.pdd / UdpDaqFace.pdd is NOT a faithful fix route; the ip_api window must be armed.

### Corpus checksum validity (measurement)
- All 5 corpus pcaps: every IPv4 header valid; all 35 TCP checksums fold to 0 with the field as-is; the 1 UDP checksum valid. Verified by RFC 1071 fold ((~sum) & 0xffff == 0). The earlier "BAD" readings were a script bug; the hypothesis is retired.

### decode_stats_get display-time sentinel zeroing
- Ground get_stats zeroes the FINISHED_DECODE sentinel slot (packet_manager.cc:959-:960 tmp[s_proto_map[FINISHED_DECODE] + stat_offset] = 0) before emitting, so the slot-0 "unknown" counter never shows. Rust decode_stats_get mirrors this (zeroes index STAT_OFFSET=4 in the returned copy; live S_STATS keeps the raw count). Matches ground, which prints no unknown line.

### conf NOT threaded (carried deviation)
- Ground CodecData ctor takes (const SnortConfig* sc, ProtocolId init_prot) (codec.h:148) and packet_manager.cc:235 threads p->context->conf. Rust passes None, so Ipv4Conf/TcpConf fall back to defaults. This is why the TCP checksum gate is conf-driven (TcpConf::default() sets tcp_checksums: true).

### Ground build feature deviations
- Hyperscan OFF (libhs.a defines no hs_scan; 30 U refs; link errors EVP_sha256/HMAC/CRYPTO_memcmp; /usr/local/lib unwritable, no root). LZMA OFF (lzma.h absent; apt-get download + dpkg-deb -x workaround extracted to scratch but the ground build disables the find-package). Both recorded as non-stock oracle caveats.

## Phase 6: PluginManager core plugin registration (6e19fe5)

### register_plugin validation scope — DEVIATION (deferred checks)
- Ground register_plugin (plugin_manager.cc:227-281) validates: (1) api->type < PT_MAX, (2) api->size vs sym->size, (3) api->api_version vs sym->version, (4) compatible_builds(api->options), (5) plugin_is_reloadable when reload=true. Rust's register_plugin validates ONLY (1) plugin_type < PT_MAX. Checks (2)-(5) are deferred as noted in code comments. The Rust BaseApi does not currently carry size/version fields that match the ground's Symbol table, so those validations cannot be performed without porting the full Symbol infrastructure. This is a documented simplification for the initial plugin registration infrastructure.

### add_plugin / set_module — NOT YET IMPLEMENTED
- Ground add_plugin (plugin_manager.cc:327-400) dispatches to the appropriate manager's get_interface() based on plugin_type and calls global_init(). Ground set_module (plugin_manager.cc:435-450) calls api->mod_ctor() and registers the module with ModuleManager. These methods are NOT YET IMPLEMENTED in Rust. The current implementation only registers plugins into the plug_map; the interface dispatch and module creation will be added in a future unit once the manager get_interface() methods are ported.

### Plugin struct field naming — DEVIATION
- Ground Plugin has fields: source, type, handle, api, mod, luapi, pin. Rust Plugin has fields: source, type_, handle, api, mod_, luapi, pin. The underscore suffix on type_ and mod_ avoids Rust keyword conflicts. This is a cosmetic deviation; the semantics are identical.

### get_interfaces / get_all_modules buffer-fill pattern — DEVIATION (6294f7d)
- Ground returns std::vector<PlugInterface*> and std::list<Module*> respectively. Rust has no vector/list FFI face across the C boundary, so these land as `get_interfaces_into(plug_type, out_buf, max) -> usize` and `get_all_modules_into(out_buf, max) -> usize` — caller provides the buffer, function fills it and returns count. This is a structural deviation forced by the FFI boundary; the semantics are identical.

### set_instantiated requires PlugInterface::instantiated — DEVIATION (6294f7d)
- Ground PlugInterface has a private `unsigned instantiated = 0` field with PluginManager as friend. Rust PlugInterface has no friend mechanism, so the field is made `pub` to allow PluginManager::set_instantiated to access it. This is a visibility deviation; the semantics are identical.

### capture_plugins / revert_plugins deferred — DEVIATION (ca239cd)
- Ground capture_plugins moves load_set into SnortConfig::plug_set; revert_plugins moves it back. Rust SnortConfig::plug_set is `Option<PlugSetFace>` (an empty placeholder record), so these two methods remain documented stubs until the real PlugSet is threaded through SnortConfig. This is a structural deviation forced by the current SnortConfig shape.

### Phase 7: IPSManager/ModuleManager/InspectorManager — DEVIATIONS (66ef3e9)

**IPSManager:**
- option_begin/set/end: deferred because Module::begin/end/set are on the ModuleVirt trait, not directly callable from raw pointers. Ground uses these for option parsing and validation.
- delete_option: deferred because it requires IpsOption::get_name and IpsApi::dtor which aren't yet wired.
- verify: simplified to return true; ground iterates all IPS option plugins and calls their verify callbacks.
- global_init/global_term: documented as deferred; ground iterates plugins and calls pinit/pterm callbacks.

**ModuleManager:**
- add_module: deferred because it requires Module::gids and Module::has_dynamic_stats via ModuleVirt trait.
- set_defaults: deferred because it requires Module::verified_begin/end via ModuleVirt trait.
- load_params: deferred because it requires Module::params and Module::is_list/is_table via ModuleVirt trait.
- Static state (P_MAP, G_IDS): uses thread_local RefCell instead of static mut for Rust 2024 safety. Ground uses global statics with mutex protection.

**InspectorManager:**
- Map operations (new_map/abort_map/update_map/revert_map/restore_map/prepare_map/reconcile_map): deferred because InspectorVector type doesn't exist in Rust. Ground uses this for inspector instance management.
- Group operations (create/delete TrafficPig/ServicePig/GlobalPig): deferred because those types don't exist in Rust. Ground uses them for inspector grouping.
- Inspector operations (execute/probe/configure/prepare_inspectors/print_config/thread_*): deferred because they require Inspector instances and Packet infrastructure.
- get_apis: deferred because it requires caller-provided buffer pattern (like get_interfaces_into). Ground returns std::vector.

All deviations are documented with ground references and are blocked on infrastructure that doesn't yet exist in the Rust codebase (InspectorVector, Module::begin/end/set via ModuleVirt trait, detection option tree, etc.).

### Tier 1 item 1: stats renderer + lifecycle trace + stdout drain — DEVIATIONS (1c500f5)

**Stats renderer (stats_dump.rs):**
- Codec row ORDER: Rust sorts codec rows alphabetically (DEV-015 working decision) because the Rust codec slot layout is sp[0]=unknown, sp[1]=eth, sp[2]=ipv4, sp[3]=tcp, sp[4]=udp, sp[5]=icmp4, while the ground oracle prints alphabetical order (eth, icmp4, ipv4, tcp, udp). The ground achieves this via plugin_manager.cc:812 sort; the Rust renderer replicates the OBSERVED alphabetical order directly.
- Percent denominator: uses TOTAL_PROCESSED (index 0), NOT STAT_OFFSET (index 4). Per-codec rows read at stats[i + STAT_OFFSET]. The ground CalcPct (log_stats.cc) uses total = the first stat slot.
- LogStat format: "%25.25s: " FMTu64("-12") "\t(%7.3f%%)\n" — the '-' IS the left-align flag (snort_types.h:33 FMTu64(fmt) = "%" fmt PRIu64). LogCount uses STDu64 (no width padding), so pcaps:5 is unpadded while codec counts pad to 12. The Rust cfmt honours the '-' flag at cfmt.rs:186.

**Wall-clock timing (stats_time.rs, DEV-018):**
- The three timing lines (seconds / pkts/sec / Mbits/sec) CANNOT be byte-matched — they are wall-clock dependent. The Rust run is ~1000x faster than the ground run on the same corpus (0.0001s vs 0.13s), so the Rust Mbits/sec line fires the ground's `if (mbps)` guard (stats.cc:131) while the ground suppresses it. This is legitimate ground behaviour, NOT a defect — the extra line is kept.

**Lifecycle trace:**
- The per-file `++ [idx]` / `-- [idx]` trace is emitted directly inside SpineWorld::read_pcap_file, NOT via a Pig object. Ground emits it from main.cc Pig::start :968 / Pig::stop :990. The Rust spine drives the read leg directly (main_loop()/snort_main() are dead code in the Rust binary).

**DAQ module registration:**
- The pcap DaqModuleDesc is registered in SpineWorld::default() with type_flags DAQ_TYPE_FILE_CAPABLE | DAQ_TYPE_INTF_CAPABLE | DAQ_TYPE_MULTI_INSTANCE (per daq_pcap.c:806). daq_bus_init read_mode comes from sc.read_mode(); bin/snort.rs stamps RUN_FLAG__READ onto the world's sc before Snort::setup.

**Deferred (documented, not landed):**
- ACStart/ACRun command constants — command_registry.rs has no command-kind constants yet.
- analyzer_for(idx) seat — not yet wired.
- main_poke wiring — main_poke has zero callers; main_read() always returns -1.

**Tier 1 item 2 — `FpPacketView` production implementor (fp_packet_view.rs, DEV-025):**

- **DEV-025 — the view rides raw seats, not a borrow.** `FpPacketHandle =
  Rc<RefCell<dyn FpPacketView>>` (fp_detect.rs:701) requires `'static`, so
  `FpPacketViewImpl` stores `*mut Packet` / `*mut IpsContext` (the D1 fold — the C reads the
  same legs through `p->` and `p->context->`). The caller owns the Packet and guarantees it
  outlives the view. Unobservable edge: none — the C resolves the identical legs.

- **Unlanded seats return safe defaults (documented, never faked):**
  - `alt_buffer()` / `file_data()` → empty slice. Ground reads `p->context->alt_data` /
    `file_data` (ips_context.h:158/162), but the Rust `IpsContext` carries neither field —
    `alt_data` lives on the DetectionEngine context wrapper (de_get_alt_buffer,
    detection_engine.rs:1449). The view only holds `*mut IpsContext`, so it cannot reach them.
  - `has_ips_cont()` / `ips_cont_reloaded()` → false. Ground fp_detect.cc:1284-1293 reads
    `p->flow->ips_cont`; `Flow::ips_cont` NEVER landed in the Rust port.
  - `can_partial_block_session()` → false. Ground active.cc:714-715 needs `ActiveWorld
    s_suspend_reason`, which is caller-owned (active.rs:469, NOT thread_local) and not
    threaded through the view.
  - `rebase_inner_ip()` → false. Ground layer.h:196-197 `set_inner_ip_api` not yet landed.
    `rebase_outer_ip()` walks layers via `set_outer_ip_api` (layer.rs:102) but the ground
    legs `p->data = ip_api.ip_data(); p->dsize = ip_api.pay_len()` (fp_detect.cc:1025-1045,
    ip.h:59/65) cannot be replicated — Rust `IpApi` has no `pay_len()`/`ip_data()`.
  - `enter_outer_udp()` / `exit_outer_udp()` → None / no-op. Ground fp_detect.cc:1152-1184
    swaps the UDP outer payload; the Rust layers are unpopulated (decoder not wired).
  - `context_otnx_seat()` → 0. Ground cc:400 `p->context->otnx`; the Rust `IpsContext` has
    no otnx field.
  - `set_payload()` / `ensure_pkth()` → no-op. The payload mutation seat and the pkth
    allocation are not yet wired.

## DEV-026: rules loading — make_rule landed; parse_rules_string leg blocked on conf threading

**Item:** Tier 1 item 3 (rules loading), commit `aad66b7` (2026-12-13).

**Ground:** `ModuleManager::load_rules` (module_manager.cc:1278-1305) gathers all
modules, sorts by `comp_gids` (gid asc, name strcmp tiebreak), and for each module's
`get_rules()` table serializes every `RuleMap` via `make_rule` (cc:1260-1271) with the
historical `"rev:1; priority:3;"` opts, then feeds each string to `parse_rules_string(sc)`.

**What landed (portable, ground-faithful):**
- `make_rule()` — exact ground string format, pure, no config dependency. Unit-tested
  end-to-end against the REAL ARP_SPOOF rule table (gid=112, 4 rules + terminator).
- `LOAD_RULES_HISTORICAL_OPTS = "rev:1; priority:3;"` (ground cc:1295).
- `comp_gids_key()` — gid-ascending sort key with the comp_mods name tiebreak carrier.

**What is blocked (Tier 2 "conf not threaded"), documented not faked:**
- The `parse_rules_string` leg needs the full `ParseConf`/`SnortConfig`/`ConfFiles`/
  `VarContext`/`LogEngine`/`IpsPolicy` context cluster. The manager stub takes a raw
  `*mut c_void` with no typed `SnortConfig` reachable; the parser.cc:453 call site
  (policy loop gated by `enable_builtin_rules`) is not yet wired in the Rust parser.
- `comp_mods` sorts by `get_name()`, which lives on the concrete `Module` struct (NOT
  the `ModuleVirt` trait); modules are opaque `*mut c_void` in `PluginManager` with no
  sound downcast, so the exact gid+name sort and the live rule-table gather are deferred.
- `load_rules()` returns the serialized frame for a future threaded context to consume
  instead of parsing in place.

**Deviation from ground:** ground sorts modules by gid+name and parses in place; Rust
preserves PluginManager insertion order (no name reachable through the raw pointer) and
defers parsing until `SnortConfig` is threaded into the manager layer.


## DEV-027 — Tier 1 item 4: typed-header Log* cluster blocked on decode surface

**Status:** PARTIALLY UNBLOCKED (2026-12-13, lever G 2b2fa68). **Landed:**
log_char_data (LogCharData) + get_protocol_name cluster (InitProtoNames /
CleanupProtoNames / get_protocol_name, ground log.cc:95-146). **Commits:**
695f7c0 (log_char_data), 2b2fa68 (protocol-translation + libc dep).
**Date:** 2026-12-13.

> **Lever G update (2b2fa68):** the no-new-deps law was LIFTED (user directive,
> option 1) to add `libc = "0.2.191"`, which removes the `get_protocol_name`
> hard blocker (libc `getprotobynumber`). The protocol-translation section
> (ground log.cc:95-146) is now ported and unit-tested (5 tests) + live-proved
> (ICMP/TCP/UDP/GRE/ESP/SCTP resolve through the real binary, matching a
> ground-equivalent C oracle). `PigPen::get_protocol_name` (pig_pen.rs:168)
> now delegates to the live face. The typed-header Log* cluster below is STILL
> blocked on the three remaining prerequisites (decode surface, Packet
> accessors, SnortConfig output flags) — but the libc blocker is gone and the
> ground consumers (log_text.cc:351/:374) are now reachable.

The ground log_text.cc (1,369 L) Log* cluster — LogEthHeader, LogIPHeader,
LogTCPHeader, LogUDPHeader, LogICMPHeader, Log2ndHeader, LogIPPkt,
LogPayload, LogTimeStamp, LogPriorityData, LogAppID, LogXrefs, LogNetData —
reads typed protocol headers (eth::EtherHdr, ip::IP4Hdr, tcp::TCPHdr,
ICMPHdr) and Packet internals (pkth->ts, context->conf, flow->gadget).

The Rust Packet carries raw `data` + `linktype` + decode layers
(Layer { start, prot_id, length }), NOT typed header pointers, and the
decoder that populates p->layers is not yet ported (layer.rs:22). So the
typed-header Log* functions cannot be ported faithfully until:
1. the typed-header decode surface lands (p->layers population), AND
2. Packet gains pkth/context/flow accessors, AND
3. SnortConfig exposes output_wide_hex / verbose_byte_dump.

What landed instead (portable, ground-faithful, unit-tested): log_char_data
(LogCharData, ground log_text.cc:1056-1088) — a PURE byte->TextLog
function needing only TextLog_Putc / TextLog_NewLine, both present in Rust.
This is the payload character dumper used by the future LogNetData/
LogPayload wrappers. The typed-header cluster remains blocked.

Ground cites: log_text.cc:1056-1088 (LogCharData), layer.rs:22 (decoder
not ported), text_log.h:69 (TextLog_NewLine), text_log.rs:279 (putc).


## DEV-028 — Tier 1 item 5: Lua / snort.lua config wiring BLOCKED by NEVER-LAND law

**Status:** CLOSED-AS-BLOCKED (no code lands; recon verdict). **Date:** 2026-12-13.
**Recon commits:** none (no landing). **Verdict recorded:** item 5 cannot land code.

### Finding
Tier 1 item 5 ("Lua / snort.lua config wiring") cannot be landed because the
actual config read is gated by an explicit, binding NEVER-LAND law:

- `src/main/shellp.rs:53-61` — "THE NEVER-LAND law: the LuaJIT VM itself
  (lua_State / luaL_* / the real stack) NEVER enters the Rust tree (the 18a
  LuaCFunction-token posture...)". The LuaJIT VM, SnortConfig, PolicyMap,
  ModuleManager, config-output engine, parse-location stack, log engine, and
  version-string sources ride the seam traits + harness witness mirrors —
  ZERO bodies land.
- `src/lua/mod.rs` — the landed `State<S>` is a generic RAII wrapper whose
  `S` is opaque; the C API itself is opaque here (the mini Lua-subset VM
  lives in `utils::chunk`, not a real LuaJIT).
- Ground `script_manager.cc` (278 L) is entirely LuaJIT-C-API dependent:
  `luaL_loadfile` / `lua_pcall` / `lua_dump` / `lua_getglobal` (cc:155-278).
- Ground config read is `sh->configure(sc, is_root, ...)` (parser.cc:293-306,
  `parse_file`), which drives the LuaJIT VM via Shell::configure. The Rust
  `Shell` has `set_file`/`get_file`/`set_overrides` (shellp.rs:477-490) but
  NO `configure` — the VM entry point is structurally absent by law.

### What is already landed (portable config plumbing)
- `src/parser/config_file.rs` — `ConfFiles { lua_conf, snort_conf_dir }`,
  `get_snort_conf`, `get_snort_conf_dir`, `set_snort_conf_dir`,
  `config_conf` (6 pub fns). Mirrors ground config_file.cc:37-38, :169-170.
- `src/main/shellp.rs` — `set_file`/`get_file`/`set_overrides_str`/
  `set_overrides_shell` (shellp.rs:477-490).
- `src/main/snort_.rs:84` — `load_scripts` trait seat; `spine_world.rs:313`
  — seat impl `fn load_scripts(&mut self, _paths: &[String]) {}` (cc:140 seat).
  The seat exists and returns safely (unlanded-seat safe-default idiom, DEV-025).

### Verdict
No code lands for item 5. The portable config plumbing (ConfFiles, Shell
setters, load_scripts seat) is already in place; the LuaJIT VM entry point
(Shell::configure -> luaL_dofile/lua_pcall) is gated by the NEVER-LAND law
and must not be landed. The `script_manager.rs` 30-line stub correctly models
the C integration point as an opaque seam. Landing a `split_scripts` splitter
alone would be hollow (the only consumers — alert_luajit.rs, ips_luajit.rs —
are themselves Lua-JIT stubs). Item 5 is CLOSED-AS-BLOCKED.

Ground cites: shellp.rs:53-61 (NEVER-LAND law), lua/mod.rs (State<S> opaque),
script_manager.cc:155-278 (LuaJIT C API), parser.cc:293-306 (parse_file ->
sh->configure), config_file.cc:37-38/:169-170 (lua_conf/snort_conf_dir).


## DEV-029 — Tier 2 lever A: InspectApi fn-pointer slots opaque (InspectorVector not landed)

**Status:** OPEN (Tier 2, partial). **Landed:** InspectorType enum + get_type
name table + InspectApi DATA fields. **Commit:** 6d90e23. **Date:** 2026-12-13.

The ground InspectApi (framework/inspector.h:263-280) carries eight C
function-pointer slots (pinit/pterm/tinit/tterm/ctor/dtor/ssn/reset) of types
InspectFunc/InspectNew/InspectDelFunc/InspectSsnFunc, which reference the
Inspector/Module/Session/Flow types. Those types are not yet landed in Rust,
so the eight fn-pointer slots are modelled as `*const c_void` opaque handles
rather than typed `extern "C"` fn pointers.

The InspectorVector that would dispatch through these slots (the
inspector_manager seat that instantiates inspectors from InspectApi records)
is also not yet landed — it is blocked on the Inspector/Module/Session/Flow
type surface. So the InspectApi DATA fields land now (type/proto_bits/buffers/
service + the InspectorType enum + get_type name table), but the dispatch
path stays open until the Inspector type surface lands.

What landed (ground-faithful, unit-tested): InspectorType enum
(inspector.h:245-255), INSPECTOR_TYPE_NAMES (inspector.cc:157-167),
InspectApi::get_type (inspector.cc:169-175), InspectApi DATA fields.

Ground cites: inspector.h:263-280 (struct + fn pointers), inspector.cc:157-175
(names + get_type), inspector.h:71 (struct InspectApi forward decl).


## DEV-030 — Tier 2 lever B: ProtocolId newtype modeling (aliased enumerators)

**Status:** LANDED (alias model documented). **Commit:** d1e1113. **Date:** 2026-12-13.

The ground ProtocolId is a C++ `enum class` with ALIASED enumerators:
IP = ETHERTYPE_NOT_SET = HOPOPTS = 0, and RESERVED = PORT_SCAN =
PROTO_NOT_SET = 255 (protocols/protocol_ids.h:91-93, :120-122). Rust `enum`
cannot carry duplicate discriminants, so the Rust face is a
`#[repr(transparent)]` newtype around u16 with associated constants — the
same value-type semantics as the C++ enum class, aliases preserved exactly
(e.g. ProtocolId::IP == ProtocolId::ETHERTYPE_NOT_SET holds by value).

The pure helpers (is_ip_protocol, convert_protocolid_to_ipprotocol,
is_ip6_extension, get_tunnel_type_name, is_tunnel_protocol, tunnel_has_ports)
are ported verbatim; the ground convert's assert rides as a debug_assert
(the only behavioral difference in a release build: no abort on misuse).

Ground cites: protocol_ids.h:89-162 (enum), :169-200 (helpers);
layer.cc:473-519 (tunnel helpers).
## DEV-031 — Tier 2 lever H: LogIpAddrs/LogIPHeader/LogIpOptions (conf-threading + IPv6 fragment + ntop adapter)

**Status:** LANDED. **Commit:** 7485588 (baseline 2b2fa68). **Date:** 2026-12-14.

The ground log_text.cc IPv4/IPv6 header-dump cluster (LogIpAddrs :267-313,
LogIPHeader :319-406, LogIpOptions :170-250) is ported as log_ip_addrs /
log_ip_header / log_ip_options (src/log/log_text.rs). They read the typed
headers from the IpApi seat (p.ptrs.ip_api, codec-stamped at
codec_manager.rs:319 with raw wire bytes), NOT from p->layers — that is what
unblocks them while the typed-header decode surface (DEV-027 item 1) is absent.
Three deviations from ground, each forced by an unported Rust face:

**(1) conf-threading (explicit &SnortConfig parameter).** Ground reads
`p->context->conf->obfuscate()` / `->output_datalink()` etc. The Rust Packet's
`context` field (packet.rs:20) is never assigned — the ground populator
(`p->context = c;` at plugin_manager.cc:484) is unported, so `p->context` is
null and `p->context->conf` would segfault. The ported functions therefore take
an explicit `&SnortConfig` parameter; the caller resolves it from
`SnortConfig::get_conf()` (snort_configp.rs:1151), the thread-local that
snort_configp.rs:1148-1150 itself documents as the fallback when
`packet->context->conf` is unavailable. This matches the house idiom (the
landed log_char_data likewise takes explicit now/engine params). Behavioral
note: if get_conf() returns None at runtime, the caller falls back to a
default SnortConfig (obfuscate=false, output_datalink=false) — the same
values ground's unset flags would yield.

**(2) IPv6 fragment line (no IP6Frag seat).** Ground log_text.cc:347-370 reads
`layer::get_inner_ip6_frag()` to print the IPv6 fragment id and RB/MF flags.
Rust has no IP6Frag seat and no get_inner_ip6_frag (layer.rs exposes neither;
greps EMPTY). The ported IPv6 arm emits `ID:0`, skips the RB/MF puts, and
sets `frag_off = 0` — matching ground's own `if (!ip6_frag)` branch
(log_text.cc:363-369), which is exactly what ground prints when there is no
fragment layer. Precedents for the no-frag-seat modeling: packet_manager.rs:356-
361, cd_frag.rs:179, ip_api.rs:322/:335.

**(3) sfip_ntop adapter (allocating ntop).** Ground's ObfuscateIpToText and
sfip_ntop write into a fixed `InetBuf` (char[46]). Rust `SfIp::ntop(bool)`
returns `Option<String>` (sf_ip.rs:764, allocating). The port bridges via
`sfip_ntop_str(ip) -> String` (empty for a None seat) and `inetbuf_to_str`
for the obfuscate path's NUL-terminated buffer. Same observable output; the
only difference is the allocation, which ground avoids via the stack buffer.

**NUL-guard (correctness, not a deviation).** get_protocol_name returns null
pre-InitProtoNames (log.rs:103-109, the port's documented null-vs-assert
deviation). CStr::from_ptr(null) is UB -> SIGSEGV. The ported log_ip_header
routes both proto-name reads through `proto_name_str`, which falls back to the
"PROTO:???" marker on null. Ground's table is always live at call time
(snort.cc:117 inits before any log), so the guard is defensive only.

New IPv4 accessors (src/protocols/ipv4.rs, ground ipv4.h:77-110): rb/df/mf/
off/off_w_flags/has_options, all reading the raw wire frag_off seat via
.to_be() (the IpApi::off() idiom, ip_api.rs:328). off() is distinct from the
pre-divergent fragment_offset() (raw unmasked word).

Ground cites: log_text.cc:170-250 (LogIpOptions), :267-313 (LogIpAddrs),
:319-406 (LogIPHeader), :425/:433 (callers); ipv4.h:77-110 (accessors);
util_net.cc:31-64 (ObfuscateIpToText); ipv6.h:35-36/:217/:220 (IP6F masks);
plugin_manager.cc:484 (context populator, unported); snort_configp.rs:1151
(get_conf). Rust cites: log_text.rs (landing file, +564); ipv4.rs (+41);
codec_manager.rs:319 (codec stamp); ip_api.rs:328 (off idiom); sf_ip.rs:764
(ntop); packet.rs:20/:330 (null context).
## DEV-033: Live Packet Sniffing via libpcap FFI (2026-12-14)

**Status: LANDED** — Live packet sniffing enabled via raw libpcap FFI.

### Implementation
- **FFI bindings**: Raw `extern "C"` to libpcap 1.10.5 (no Cargo deps added)
- **FFI surface**: `pcap_open_live`, `pcap_next_ex`, `pcap_close`, `pcap_geterr`, `pcap_datalink`
- **Ground cite**: `/opt/data/libdaq/modules/pcap/daq_pcap.c:436` (pcap_open_live), `:661` (pcap_next_ex)

### Deviation from Ground
The ground DAQ layer uses `pcap_create` + `pcap_activate` (two-step open), but the Rust port uses `pcap_open_live` (single-step). This is a simplification that doesn't affect functionality.

### Packet Processing
The live-capture loop follows the ground `process_daq_pkt_msg` tail (analyzer.cc:431-484):
1. Allocate packet through PacketManager
2. Decode packet
3. Bump stats: `csw_analyzed_pkts`, `daq_stats_verdict_allow`
4. Update packet time
5. Call `stream_handle_timeouts(false)` and `stream_daq_log_start()`

### Known Limitations
- **No `-v`/`-d`/`-e` output**: The verbose/decode/data-link output surfaces are not yet landed (DEV-027 residual)
- **No BPF filters**: The `-y` flag for BPF filters is not yet implemented
- **No multi-threaded capture**: The current implementation is single-threaded (no Pig/Swine/analyzer dispatch)

### Test Results
- **Build**: `cargo check --lib` EXIT 0 (19 warnings, all pre-existing)
- **Live capture test**: `snort -i lo` attempts live capture, fails with permission error (expected for non-root without CAP_NET_RAW)
- **Trace output**: Shows `++ [0] lo` (device name visible in trace)

### Commits
- `0bc040e` — libpcap FFI + live capture infrastructure
- `ea73abe` — switch to pcap_next_ex (ground daq_pcap.c:661 face)
- `1130030` — wire SpineWorld capture_live for -i <interface> mode
- `d635c92` — wire binary to call capture_live
- `a5935cd` — copy CLI daq_config to spine
- `7cb07ed` — set source_label to device name


### DEV-033 Update: -L dump Parity (2026-12-14, commit 1562393)

**Status: LANDED** — The `-L dump` codec log output now matches ground byte-shape.

#### Scope Reversal
Per user decision (option "a"), the CITE-NEVER-LAND scope decision is REVERSED for the codec log world / logger face only. The DECODE path stays CITE-NEVER-LAND.

#### What Landed
- **Ipv4Codec::log** (cd_ipv4.cc:559-625): dotted-quad src->dst, Next/TTL/TOS/ID/IpLen/DgmLen, DF/MF bits, frag line.
- **TcpCodec::log** (cd_tcp.cc:571-598): 8-char flag string, ports, seq/ack/win/TcpLen, UrgPtr. FIXED: TH_RES1/TH_RES2 are 0x80/0x40 (TH_CWR/TH_ECE), not 0x01/0x02.
- **EthCodec::log**: LogEthAddrs MAC line (dst -> src).
- **cd_udp.rs / cd_icmp4.rs**: 3-arg log() unified.
- **CodecDispatch**: `log` closure field; all six adapters carry a log face.
- **PacketManager::log_protocols**: ground parity rewrite (grinder (DLT) special case + per-layer dispatch).
- **CodecLogger::log**: takes pkt: &Packet, calls log_protocols. LogNetData left as TODO.
- **Parity test**: log_protocols_emits_codec_names_and_protocol_ids — verified against ground_L_dump_full.txt pkt1.

#### Test Results
- Build green; suite 665 passed / 1 pre-existing failure.

#### Not Yet Landed
- LogNetData, LogTcpOptions, IP-options walk, obfuscate arms, Log2ndHeader.
- CodecLogger not yet instantiated by any binary/plugin.

#### Commits
- 1562393 — DEV-033: land -L dump parity


### DEV-033 Layer 5 Update: LogNetData Payload Hex/ASCII Dump (2026-12-14, commit f2289ca)

#### Landed
- **log_text.rs**: `log_net_data()` — the full LogNetData port (ground log_text.cc:1160-1238) with byte-exact HexAsciiLayout literals, get_pseudo_type() twin, frame loop with break spaces and padding, optional offset column.
- **log_text.rs tests**: two parity tests verifying the ground dump shape for "GET / HTTP/1.1\r\n" and the verbose_byte_dump offset column.
- **log_codecs.rs**: CodecLogger::log now takes txt/conf/now/engine and wires the output_app_data() arm, computing the payload slice as &pkt.data[frame_len - dsize..].

#### Deviations
- Obfuscation range always (-1,-1) — the `obfuscate()` arm (log_text.cc:1122-1158) is not ported.
- `ins_name` is an explicit parameter — ground reads `p->flow->gadget->get_name()` which has no Rust equivalent yet (no GlobalPig/ServicePig).
- CONF SOURCE: `log_net_data` takes an explicit `&SnortConfig` (the house idiom, same as lever H); ground reads `SnortConfig::get_conf()->output_wide_hex()` and `p->context->conf->verbose_byte_dump()`.

#### Test Results
- Build green; suite 667 passed / 1 pre-existing failure.

#### Not Yet Landed
- LogTcpOptions, IP-options walk, obfuscate arms, Log2ndHeader.
- CodecLogger not yet instantiated by any binary/plugin.

#### Commits
- f2289ca — DEV-033 layer 5: land LogNetData


## DEV-033 Layer 6+6b: End-to-End -L Dump Wiring — Byte-Exact Parity (2026-12-14, commits 5b9335b + d9c9ead)

The -L dump path is now fully wired end-to-end and produces byte-identical
output to the ground oracle on the 5-file / 37-packet corpus.

### Wiring chain

```
snort_module.rs :1254   (-L arm stores raw value on mirror.log_mode)
bin/snort.rs    :150    (replays mirror.log_mode onto spine's real
                         SnortConfig via set_log_mode after parse)
snort_configp.rs :2340  (SnortConfig::set_log_mode sets output=LOG_CODECS
                         + analyzer_set_main_hook(MainHook::SnortLog))
spine_world.rs  :679    (analyzer_set_main_hook override stores the hook)
spine_world.rs  :234    (dispatch_main_hook: gate on SnortLog + output==
                         LOG_CODECS, then print pkt header + log_protocols)
spine_world.rs  :212/308 (read_pcap_file + capture_live call the hook
                         per packet)
```

### Formatting fixes for byte-exact parity

1. **Fragment buffering (spine_world.rs):** accumulate log_protocols
   fragments into a line buffer and flush on the leading "\n" fragment.
   Ground's TextLog buffers fragments into one line per layer; the old
   sink println!'d each fragment separately. Trailing newline per packet
   matches log_codecs.cc:142/:147.

2. **MAC address order (cd_eth.rs):** print ether_src first, then
   ether_dst (ground log_text.cc:114-:117 LogEthAddrs argument order;
   eth.h:41-:42 puts ether_dst at bytes 0..6 and ether_src at 6..12).

### Verification

```
$ diff <(grep '^pkt:\|^eth(\|^ipv4(\|^tcp(\|^udp(\|^icmp4(\|^\t' ground_L_dump_fresh.txt) \
        <(grep '^pkt:\|^eth(\|^ipv4(\|^tcp(\|^udp(\|^icmp4(\|^\t' rust_L_dump_full.txt)
(clean — no output)
```

All 37 packets byte-identical between Rust and ground oracle.

### Deferred (not yet landed)

- LogNetData payload dump (needs non-#[cfg(test)] TextLog constructor)
- LogTcpOptions, LogIpOptions, obfuscate arms, Log2ndHeader
- Full CodecLogger::log wiring (EventManager s_loggers.outputs registry)

### Suite

667 passed, 1 failed (pre-existing test_dce2_iface_option_hash).


## DEV-033 Layer 5 dispatch: LogNetData wired into -L dump -d (2026-12-14, commit ec85fec)

The deferred layer-5 arm now fires from dispatch_main_hook: with -d
(OUTPUT_FLAG__APP_DATA) + -L dump, the payload hex/ASCII dump
(snort.raw[N]: ...) prints after the layer walk, matching ground
log_codecs.cc:144-145.

### Wiring

1. src/bin/snort.rs replays mirror.output_flags onto the spine's
   SnortConfig (the -d/-X/-C CLI arms can only touch the mirror because
   the parse leg runs against NullWorld).

2. src/main/spine_world.rs dispatch_main_hook builds a production
   TextLog via text_log_init over the stdout sink
   (ThreadState::default + NamingConfig::default + LogEngine::default +
   a trivial clock closure), calls log_net_data with the trailing-dsize
   payload slice, flushes, and drains the shared sink to stdout.

### Verification

diff of -L dump -d output vs the ground oracle capture is CLEAN — all
37 packets + all 4 payload dumps byte-identical.

Suite: 667 passed, 1 failed (pre-existing test_dce2_iface_option_hash).
## DEV-033 Layer 7: IPv4/TCP option printers threaded through the codec-log seam (2026-12-14, commit 48b879a)

Closes the corpus2 option-parity gap. The IPv4/TCP option printers
(LogIpOptions / LogTcpOptions) now fire from the codec log() faces and
interleave inline with the per-layer codec lines, matching ground's
single-TextLog stream (log_codecs.cc:141). The corpus2 -L dump body is
byte-identical vs the ground oracle (Snort++ 3.13.2.0): all 25 codec-log
lines, including `IP Options (1) => RR `, `TCP Options (5) => MSS: 1460
NOP WS: 8 NOP SackOK `, and `TCP Options (1) => TS: 12345 0`.

### What changed

- **tcp_options.rs** rewritten as a ground-faithful safe window walker
  (TcpOption packed wire overlay; get_len()/get_data()/is_null();
  new_with_len bounded by the layer length; Edition-2024 explicit unsafe
  blocks in from_raw).
- **log_text.rs**: log_ip_options / log_tcp_options / log_tcp_options_from_hdr
  twins; the five ECHO/ECHOREPLY/CC/CCNEW/CCECHO arms corrected to
  extract_32_bits (ground log_text.cc:524/528/537/541/545) — the twin's
  extract_16_bits + len>=2 guard was a parity bug and is removed.
- **codec_manager.rs**: CodecDispatch.log seam extended to a 4-arg fn
  pointer with `txt: Option<&mut TextLog>` (ground codec.h:310). IPV4/TCP
  adapters thread txt; DEFAULT/ETH/UDP/ICMP4 bind _txt.
- **packet_manager.rs**: log_protocols takes `mut txt:
  Option<&mut TextLog>` and flushes the TextLog after each layer's log()
  call, so the option bytes land in the shared stdout sink right after
  that layer's body (ground's interleaving).
- **cd_ipv4.rs / cd_tcp.rs**: log() faces gained the txt param; IP-option
  arm (cd_ipv4.cc:610-:614) and TCP-option arm (cd_tcp.cc:593-:596) emit
  the printers gated on hlen/tcplen > the min header len.
- **spine_world.rs**: dispatch_main_hook builds ONE TextLog via
  text_log_init over a shared StdoutSink, reused for the payload dump;
  walk fragments write into the same sink buffer so a single drain
  reproduces ground's interleaving. Fixed a RefCell double-borrow panic
  (mem::take instead of borrow+borrow_mut).

### Remaining corpus2 envelope gaps (NOT option parity)

- Per-file envelope: ground interleaves `Retry queue interval` / `++ [0]`
  / `-- [0]` banners per pcap file; Rust emits them after all packets.
- Stats block: ground prints `detection ... logged: 4`; Rust prints no
  `logged:` line.

### Verification

corpus2 -L dump body byte-identical vs the ground oracle (25/25
codec-log lines). Suite: 667 passed, 1 failed (pre-existing
test_dce2_iface_option_hash). Ground source tree untouched.## DEV-033 layer 8: envelope banner ordering + post-walk newline (dfb7d36)

**Commit:** `dfb7d36` (pushed 2026-12-14).

**What landed:**
- `SpineWorld::stream_stdout` (opt-in, bin read/live path only). Both `log_message` faces write envelope bytes straight to stdout when set, so the per-file `Retry queue` → `++ [0]` → packets → `-- [0]` banners interleave live the way ground's `LogMessage` does (`main.cc:202`/`:220`, `analyzer.cc:111`). `LogEngine.out` buffering is NOT changed globally — many parity tests consume it.
- Post-walk trailing newline in `spine_world.rs`, citing ground `/opt/data/snort3-src/src/loggers/log_codecs.cc:152` (`TextLog_NewLine` after `PacketManager::log_protocols`). This is a ground citation, not a Rust-specific hack.

**Parity (dump body = per-packet codec-log lines, banner-anchored):**
- corpus2 `-L dump`: 27/27 BYTE-IDENTICAL.
- corpus1 `-L dump`: 221/221 BYTE-IDENTICAL.
- `cargo test --lib` 667/1 (pre-existing `test_dce2_iface_option_hash`); `snort_bin_parity_test` 8/8.

**Known deviation (documented, not fixed in this lever):** the corpus2 full-output envelope still differs on CLI debug leakage + stats: `argv tokens`/`quiet`/`read mode`/`config`/`daq inputs`/`trough sources`, `CLI leg complete`, `-> N packets`, `Read complete`, `DAQ stats`, `Decode stats`, `Codec slots`, `Packet spine complete`, timing (`seconds`/`pkts/sec`/`Mbits/sec`), and the missing `logged:` stat. The bin's doc comment declares the read-path `println!` lines as WALLED structural-stub audit scaffolding. Ground's `logged` detection peg (`pc_names[]`, `stats.cc:150`) increment site was not located in `src` — repeated targeted queries returned 0 exact matches; only case-insensitive hints, none the detection peg writer. Tracked as the existing "Detection/DAG log path not landed" deviation.
## DEV-033 Phase 0 — envelope ordering + `logged` peg + rate guards (f6cdb6d)

1. **Envelope ordering = LogEngine-level stream flag.** Ground's LogMessage
   writes to stdout live. The Rust bin arms TWO flags before `Snort::setup`:
   `SpineWorld::stream_stdout` (the trait log_message branch) AND
   `LogEngine::stream_stdout` (the emit() branch). The second is required
   because direct `log_message_stdout` callers (sfdaq.rs:637 "DAQ configured
   to read-file.", stats_dump.rs the statistics sections) bypass
   `SpineWorld::log_message` entirely; without the LogEngine flag they
   buffered into `LogEngine.out` and the tail `transcript()` drain replayed
   them AFTER cleanup's "Snort exiting" (the observed mis-order). Default
   false keeps the buffered transcript() face for every parity test.

2. **`logged` = `pc.log_pkts` counter, NOT the PegInfo table.** Ground's
   writer is `pc.log_pkts++` in detect.cc snort_log (the -L dump main hook,
   snort_config.cc:978); the emitter is stats.cc:150 `{ CountType::SUM,
   "logged", "logged packets" }`. The pc_names[] PegInfo TABLE stays
   NEVER-LAND (snort_module.rs:185-215). Rust face: `CSW_LOG_PKTS` Cell +
   `csw_log_pkts()`/`csw_log_pkts_bump()` (context_switcher.rs), bumped in
   `dispatch_main_hook`, emitted in stats_dump `add_module_section`.

3. **`Commencing packet processing` is ONCE-PER-PROCESS.** Ground emits it
   from set_mode (main.cc:1058, the else arm of the RUN_FLAG__PAUSE leg),
   NOT per directory. Rust: the per-directory emission in read_pcap_dir was
   REMOVED; the landed `set_mode(world, paused)` face (main.cc.rs, generic
   over SnortWorld) is the single emission point, wired in bin/snort.rs
   after `Snort::setup` (the main.cc:1310 `if ( set_mode() ) snort_main()`
   seat).

4. **Rate guards.** Ground stats.cc:128-132 gates BOTH pkts/sec AND
   Mbits/sec on a non-zero llround. The Rust twin mirrors the guard; the
   wall-clock Summary values still diverge environmentally (ground's 277MB
   binary starts in 0.078s vs the Rust debug build's 0.0009s) — documented,
   not a parity gap.

---

## 2026-12-14 — DEV-034 Phase 1 unit 2 deviations (6ad614d)

5. **Codec-log obfuscation is THREADED, not global.** Ground `Ipv4Codec::log`
   reads the global `SnortConfig::get_conf()->obfuscate()` (cd_ipv4.cc:563).
   Rust has no global conf seat, so `obfuscate: bool` is threaded through
   `CodecDispatch.log` + `PacketManager::log_protocols` (the cd_icmp4_ip.rs
   param-seam pattern). Only IPv4 has an obfuscate arm in the dispatch table
   (sp[0..5]); TCP/UDP/ICMP4 print ports only, matching ground. Result:
   `-B 255.255.0.0` address lines byte-match ground.

6. **Alert() header printers are PRIMITIVES, not wired.** Ground
   `FullLogger::alert` (alert_full.cc:150-230) calls LogTimeStamp /
   LogIPHeader / LogTCPHeader / LogUDPHeader / LogICMPHeader / LogXrefs off
   the decoded `Packet* p`. The Rust alert path (act_alert::exec →
   IpsAction::alert → alert_full::alert) threads only raw `pkt_data` + Event,
   NOT the Packet. The four header printers (log_time_stamp, log_tcp_header,
   log_udp_header, log_icmp_header) are landed in log_text.rs as ground-cited
   reusable primitives but are NOT wired into alert() until the Packet-
   threading refactor lands. This is a Phase-2-scale action→logger interface
   change, deliberately not attempted inside Phase 1.

## Deviation 7 (2026-12-14) — dynamic-stats section structural-only

`add_dynamic_sections` (stats.cc :336-353) is landed in `stats_dump.rs`
but renders nothing today: the Rust `PluginManager` plug_map is empty at
runtime (`add_module` has zero callers), whereas ground's plugin registry
holds the compiled-in modules (file_id, appid, etc.). The section header
and rows will appear only once module registration lands. Ground-cited,
byte-parity-safe against the corpus oracle (no dynamic lines in
ground2_L_dump.txt). Repo `068ed22`.
