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
