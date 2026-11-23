# Porting status

Authority for this page is in-repo `PORTING_PLAN.md` (ground truth: `snort3 @
fe29cbe7403a`, 2026-11-05) — the plan table was CONDENSED 2026-11-22 to headline
facts; the full forensic record lives in each row's landing commit body,
`tools/<harness>/PLAN.md` and `KNOWN DEVIATIONS.md`. Current state of this
repository: **560 tracked files**, of which `src/` is **65,470 lines of Rust**
(78 test-suite files on top = 80 cargo result-lines per run); **137 commits**; **684 tests green**; clippy 0 warnings.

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
| ✅ sflsq (SF_LIST) | 16-vector transcript; no upstream suite |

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
| ✅ **rule-tree core (row 17)** — `detection/{rules,sfrim,treenodes,signature}`, full `parse_rule.cc`, `parser.cc` RTN lifecycle | 246-line deterministic transcript (225 pre-17b) + upstream Catch gate 11/11 (36 assertions) in `tools/rules_harness`; FATAL subprocess channels |
| ✅ **parse_stream tokenizer FSM (row 17b)** | original `parse_stream.cc` verbatim; end-to-end FSM replay + FATAL-through-FSM channel |
| ✅ **rtn_checks check arms (row 17c)** | real `packet.h`/`ip.cc` in the link; 300-line vectors md5 8936b702…; chain shapes, `s_ignore` cross-call leak, CheckProto raw-mask pinned |
| ✅ **framework/codec base (row 17d)** | 4 embedded [buffer] Catch cases pass as gate; 66-line transcript; FALL-THROUGH/TRUNCATED/0x40 dup-bit quirks kept; CodecApi plugin vtable deferred (row 20) |
| ✅ **time/periodic (row 17e)** | upstream CATCH gate green; insert-order + fires-every-p+1 semantics; fn-pointer unregister |
| ✅ **response_buf streambuf (row 17f)** | upstream suite as gate (5/12, zero stubs); EmuOstream emulates libstdc++ ostream semantics from `/usr/include/c++/14` |
| ✅ **stats snapshot + text renderer (row 17g)** | upstream suite verbatim as gate (6/37); byte-exact renderer layout + "Summary Statistics" exact-match side effect |
| ✅ **stats JSON renderer (row 17h)** | THREE upstream suites in one gate (73 assertions / 18 cases, zero stubs); JSON quirk table pinned |
| ✅ **util_jsnorm FSM (row 17i)** | own [util_jsnorm] gate + 21-line HEX transcript, byte-exact radix-chain outputs |
| ✅ **clock_defs + Stopwatch (row 17j)** | upstream stopwatch suite verbatim as gate (35 assertions); macro layer + never-started semantics pinned |
| ✅ **chunk + lua (row 17k)** | LuaJIT 2.1 built from source (`/opt/data/tools/luajit-src`) unblocked the row; own [chunk] gate; C1-C9 pcall error-label faces |
| ✅ **numa enum (row 17l)** | ABI grounded on real `<linux/mempolicy.h>`; own suite as gate (3 cases / 12 assertions) |

## file_api subsystem — COMPLETE (all 17 ground TUs, zero Rust regressions)

| Layer | Notes |
|---|---|
| ✅ **file_stats (row 17m)** | upstream gate (4/48, zero stubs); 65-line transcript md5 bba26a6d…; NFLAT=22550 + render ladders + term-without-nulling face |
| ✅ **file_identifier magic trie (row 17n)** | own suite as gate (6/6); real ghash closure; ACCESS-ONLY private→public graft (deviation); production-find tautologies pinned |
| ✅ **file_lib light half (row 17o)** | own [file_info] gate (19/334); 273-line transcript md5 77ffd8e4…; serialize + cap-hardening + G1-G13 matrix; SHA256 via real libcrypto |
| ✅ **file_cache XHash verdict cache (row 17p)** | own gate (7/42); REAL xhash/hash_lru_cache/packet_time linked; 278-line vectors md5 b69db310… ×5 rebuilds; key-swap + asid-truncation pin-not-fix |
| ✅ **file_flows retire/deferred-delete matrix (row 17q)** | own lifecycle gate (8/22); donor witness block RETIRED; flowz Flow +get/set_flow_data graft; 146-line vectors md5 bd8c00af… |
| ✅ **file_lib HEAVY FileContext half + segment/mempool/circular_buffer (row 17r)** | THREE UT TUs one link → "91 assertions in 18 cases" md5 42349372…; ZERO cases in the heavy span → 610-line vectors md5 839b5566… ground truth incl K0-K9b process matrix |
| ✅ **file_capture async writer (row 17s)** | single-thread async DEVIATION (writer split at UT hook sites; parked-pop flush PANICS loudly); gate +4 cases → "114 assertions in 22 cases"; vectors 27 lines md5 0208a691… |
| ✅ **file_cache_share MP wire codec (row 17t)** | zero-gate TU; gate UNCHANGED by construction; vectors 25 lines md5 03d43c14…; wire sizeofs 56/64/392 probe-pinned; ownership leak-delta 0 pair |
| ✅ **file_config facade (row 17u)** | zero-gate TU; canonical `DEFAULT_*` const home; gate byte-ident (`4826fc22…` chain, 4th straight); vectors 20 lines md5 65968e1c… |
| ✅ **file_api consolidation (row 17v)** | label CORRECTION: `file_api.cc` is ONLY the three FilePolicyBase bodies; 8 enum wire values; dead feature masks deliberately unwired; vectors 21 lines md5 a953a501… |
| ✅ **file_inspect (row 17w)** | steal ctor closes the 17u LEFT-OPEN; real publish-seam getter; ConfigLogger folded onto the ported logger; vectors 103 lines md5 3cbd009e… |
| ✅ **file_policy (row 17x)** | ZERO new witnesses (R5 residue proof); real FilePolicy implements the EXISTING trait; enable-cascade witness upgrade without thawing frozen donors; vectors 27 lines md5 b989a8d5… |
| ✅ **file_service statics (row 17y)** | THE LANDMINE INVERSION: 23 hard collisions, whole donor witness block RETIRED under the dup-symbol law (nm single-def pins); extern-C arms verified against real statics |
| ✅ **file_log Inspector TU (row 17z)** | the ZERO-RETIREMENT row; real `framework/module.cc` + text_log join the link; 2 witnesses close exactly the 2 new residues; vectors 50 lines md5 b260ec6a… |
| ✅ **file_module Module TU (row 18a)** | CLOSES the subsystem; first third-party link (libluajit.a BY PATH — the `-lluajit` .so-first trap); the INVERTED FileIdModule witness-trio retirement (nm single-def); 30-peg table + THREAD_LOCAL home + Lua pair |

## Codecs chapter — OPENED at 18b; link sub-chapter CLOSED 6/6 at 18o; whole chapter CLOSED code-side

Zero-gate streak law: codecs rows ship NO gate artifacts (the legacy 9-holder
`4826fc22…` chain + gre's `6751d1a8…` anchor stay md5-frozen; census MEASURED
every row). Backbone witness array: EXACTLY 10 since 18k.

| Layer | Notes |
|---|---|
| ✅ **checksum.h (row 18b)** | first codecs row; PROBE-ONLY harness proof (adds ZERO .o to donor links, nm-proven); CppUTest suite translated (not run) — the precedent; 16 vectors md5 e4baf781… |
| ✅ **codec_api + 4 no-op cd_* vocab (row 18c)** | 549-L load-plumbing slab; gate census 0 on all six files; Rust vocab block (CDAPI_VERSION 1900547, SIZEOF 112 PROBE PIN); the cd_* stub tables at witness :11-:13 = the ip-heavies landmine reserved |
| ✅ **cd_eth + codec_module + cd_arp (row 18d)** | the DECODE_*/parameter vocabulary header every later codec row rides (the 18c rule expired BY DESIGN); daq_dlt graft extended to DLT_EN10MB/DLT_PPP_ETHER (cite corrected upstream) |
| ✅ **IPv6 extension chain (row 18e)** | 5 TUs ZERO fresh cp (closure fully resident, inverted-E4 proof); the cd_hopopts dup landmine inverted + retired at this row; vectors 27 + 9 (md5 da218429… / 0fa79b53…) |
| ✅ **tunnel trio teredo/gtp/geneve (row 18f)** | ONE new witness: the `tunnel_bypass` hook table (GTP 0x01/TEREDO 0x02/GENEVE 0x200); 2 fresh cps; vectors 40 + 7 (md5 2a792479… / 81602890…); CppUTest suites translated |
| ✅ **cd_gre — THE GATE-CHANGE row (row 18g)** | the codec tree's ONLY embedded Catch suite, run VERBATIM on the shim route → gate.txt md5 6751d1a8… = the new anchor; the sanctioned FIRST chain split after 14 straight (two lineages measured: 25 files / 9 legacy holders / 17 distinct); one-face co-link law every build |
| ✅ **ip small four esp/frag/pgm/auth (row 18h)** | ZERO fresh cps — inverted-E4 residency arms IN the build; THE name drift: file `cd_auth.cc` but table `cd_ah` at :166 (drift tripwire + true-name rule since) |
| ✅ **ip DAQ trio udp/icmp4/icmp6 (row 18i)** | daq.h head-on: the lineage's FIRST graft (33-L `copy/daq.h` md5 73fdbc39, cite-audited, built off the EXACTLY-7-symbol census); first zero-gate harness tracking its OWN witness (the 7-file face law); witness delta exactly 4; dual-face checksum headline pinned BOTH faces; 1,823-L trio. PROCESS LESSON (logged): the only force-push incident — since then post-landing fixes are follow-up commits, never amend-after-push |
| ✅ **misc icmp-IP pair (row 18j)** | hidden `BUILDING_SO` table arms — first sed census of the kind (STATIC arm IS the harness face); witness delta measured +1 not typed +2 (overload lie-guard); GROUND-DEAD :78 honesty face |
| ✅ **misc trio llc/vxlan/user (row 18k)** | graft-V2: the v1 daq.h FAILS `cd_user.cc:101` → v2 heredoc (const-VOID* flip + SDK typedefs) ONLY in this harness (frozen harnesses byte-exact); SFDAQ witness pair witness-mirror seam; backbone census 8→10 (the face re-pinned by every later harness) |
| ✅ **link cheap trio erspan2/erspan3/trans_bridge (row 18l)** | ZERO new witness (nm forces the 6-face); ZERO fresh cps donor-REUSE; THE tunnel-NEGATIVE row (`TUNNEL_ERSPAN` absent tree-wide) — GRE adjacency CITE-NEVER-LAND; harness census defect fixed at d294447 (tools-wide censuses exclude `/copy/` + `_harness/probe`) |
| ✅ **link PPP drift pair pppoe/ppp_encap (row 18m)** | THE double-NAME headline: `cd_pppoepkt[]` :236 ONE table TWO feeds = first double-NAME LOAD face; vectors 20 + 20 (md5 e59f7a8a… / d2fc5591…) seed-then-refuse + TAMPER-proven; PADT never-pull ruling |
| ✅ **link vlan trio vlan/ciscometadata/fabricpath (row 18n)** | THE FIRST GRAFT-EXTENSION row: frozen daq masters CITED never edited + copy-LOCAL heredoc (daq.h 39 L md5 0f7016a6); own witness on the graft seam (+1, provider queued row 20, NEVER ABI truth); vectors 28 + 24 (md5 c7f5808f… / 9fdfc50d…) |
| ✅ **link cd_mpls — THE LINK CHAPTER CLOSES 6/6 (row 18o)** | commit `bea2234`; the 1465-L link ledger build-asserted every build; the heaviest-closure row (7 fresh cps: flow.h 637 + safec.h 42 + 5 riders; the 6-vs-7 docs correction lands measured); 2nd graft-extension (34-L copy-LOCAL daq_common face md5 9b603f8f; NEVER-land census FLIPS POSITIVE at this harness only); safec stock-#else-shim measured (EXACTLY-1 memcpy_s); witness_flow +1 (backbone STAYS 10); bypass hook TUNNEL_MPLS 0x80 closes INHERITED; vectors 54 + 17 (md5 b4b660e4… / 3066fc33…): label-stack ladder, :181-before-:186 eval order, -1-sentinel vs the 512→0 TRUE clear, label-first-over-forced, config-threading real mod→set; sid band flips positive at own row (EV 34) + never-leaks; NSDMI law hand-written Default depth -1 (parity caught it first run); rust 731 L ZERO allow; 613/0; 25th straight zero-gate; 8th straight one-commit one-push |
| ✅ **chapter-19 OPENER: framework/module + main/reload_tracker (row 19a)** | THE Module-base debt close (banked multi-row cite retired by the REAL module fork); the DONOR-VERBATIM headline (module.cc copy == ground byte-ident FIRST — 403 L half zero cps); FACE-A = framework NOLOAD shape (codec hidden-table walk never fits it — spec correction shipped); NDEBUG production arm honest face; witness own-+1 after the dup-law correction; vectors 41 + 11 (md5 e6328da1… / dfe738fb…); framework/main CppUTest gate material header-BLOCKED on host (honest, not landed) |
| ✅ **ip HEAVIES TRIO cd_ipv4 + cd_ipv6 + cd_tcp — CODECS CHAPTER COMPLETE (row 20a)** | commits `d525b6d` + follow-up `8b9882a`; ground 790 + 733 + 839 = 2,362 L (md5 def01f1d… / 89267b1d… / 144c4275…) = the LAST 2,362 of the 11,289-L non-test book; the last-stub landmine retired harness-side ONLY (the harness's own stubs copy minus vocab :11-:13 + the true-table marker row; frozen vocab/ext donors + their `*_stub` vector faces byte-frozen; Rust-side stub-record flip audit does NOT fire — landed vocab tests pin the `*_stub` names, records CARRY); graft-extension #4 copy-LOCAL (daq.h 51 L md5 97bca757 + daq_dlt.h 14 L md5 e8a39bf3, DLT_IPV4 228 / DLT_IPV6 229 SYNTHETIC + packet.h flow re-point 1be562b2; the 5 frozen masters cited NEVER promoted — the row-20 re-cite law); own witness DUO, backbone STAYS EXACTLY 10; the cd_tcp BUILDING_SO grep-LIE face (`//`-commented table block, `cd_tcp[]` :834 UNCONDITIONAL); cd_ipv4 `#if 0` :210-:217 cite-NEVER-LAND; vectors DEC 121 L md5 857b5a10… + FACE-A 44 L md5 63df50bc…, sid bands ALL outside the 170-176 EV-34 face, zero overlap; trio TRUE-NAME holds (cd_ipv4[] :785 / cd_ipv6[] :728 / cd_tcp[] :834); tests/ipheavy_parity_test.rs 1,142 L 8 tests; Rust trio 1,420 + 1,234 + 1,339 L (wc MEASURED this wiki pass) with EXACTLY 10 cited point-site allows; 26th straight zero-gate; 621/0 over 75 suites; 9th straight one-commit one-push — the build.sh ZERO-LEAK count fix shipped as follow-up `8b9882a`, NEVER amend |
| ✅ **framework reload_survivor_subscriptions — THE FIRST FRAMEWORK-REGISTRY ROW (row 21a)** | commit `167cb3c` (parent `509618d`); ground cc 631 (md5 ff4b5492…) + _impl.h 156 (md5 b437ba1c…) = 787 L -> `src/framework/reload_survivor_subscriptions.rs` 1,368 L + mod.rs +1 wiring; the chapter-19 P2 leaked-singleton registry (subscribe/dedup ladder x2, bus stripe, reconcile-defer, quiesce, clock seam); witness own-new TRIO EXACTLY-3 (DataBus::_subscribe friend-unlock mirror / get_reload_id->7 / WarningMessage capture; get_conf stays carried by witness_conf, NEVER doubled); backbone STAYS EXACTLY 10; FACE-A NOLOAD `rss_pegs[13]` registry-table shape (RssPeg::Count=12, PEGS/PEGTYPE/SLOTMAP/DEDUP, the reset carve-out); vectors DEC 12 L md5 9e303761… + FACE-A 9 L md5 42aa06fb… FIRST-RUN-SEED; tests/rsubs_parity_test.rs 809 L 8 tests in ONE ordered session (DEC 12-line T0-T9 ladder + FACE-A 9-line); the data_bus 'raised wall' banked from the NEXT '47' token measured NOT REAL (= the 47-TEST( count); rsubs_test 2,028 L / 47-TEST( / 1-TEST_GROUP rides EXACTLY-2 add_cpputest SOURCES incl data_bus_test but the CppUTest host-find-0 candidate NEVER landed; the 27th straight zero-gate, census UNDISTURBED; SurvivorFlowData DECL-ONLY seam -> next row survivor_flow_data.cc 88 L md5 4b1eedaf; the :625 disk-wins cite-drift law (banked :619-:624 stale); policy_resolution_failures inspector-owned, NEVER invented; name-resolution docs token 'rsubs' vs the ground true names (ground find '*rss*' == 0); 629/0 over 76 suites (75 -> 76); 10th straight one-commit one-push, NEVER amend NEVER force |
| ✅ **framework survivor_flow_data — THE SURVIVOR-FLOW-DATA PIN PROVIDER (row 21b)** | commit `3e9f2d7` (parent `73ff759`); ground cc SOLO 88 L (md5 4b1eedaf…) — NO sibling .h (the DECL rides the 21a-owned `_impl.h` :138-:152, cp'd for closure, NEVER a fresh stageable) -> `src/framework/survivor_flow_data.rs` 418 L flat cite-heavy + mod.rs +1; THE T3 SEMANTIC FACE = the row's heart: `set_gadget` on a **gadget-less** flow PINS NOTHING — survival fires ONLY at REBIND (vectors T3 pinned=0 + a DIRECT unit tripwire); witness own-9 face (FlowData ctor/dtor/create_flow_data_id + FlowDataStore get/set + Inspector add_ref/rem_ref) + THE tterm PAIR `is_pending_tterm`/`thread_drain_pending_tterm_if_pending` = FOUND-0, bodies mirror imgr.cc :324/:1276 SHAPES with a fake knob, the REAL drain LEFT-OPEN NEVER invented (+1 typeinfo rides-face = EXACTLY-10 undefined L1 census, 9 NAMED); the `flow_data_id` DEFINITION-mirror trap MEASURED LIVE (link DIES without the B-face; `create_flow_data_id` def-count == 1 ONE-home); DONOR-LAW FIRST REJECTION = the GRAFT-VERSION law (mpls ext#4 9b603f8f LEGAL / the 21a-tree fead0027 graft-v2 DIES at flow.h:541 MAX_DAQ_VERDICT even WITH the 5-closure cps — mpls 130+3=133 ONLY, ipheavy-alt 140+3=143 U-IDENTICAL; NEVER the 21a/misc9 donors); assert-x3 census FLIPS 21a's zero-assert face (2 runtime ` ^assert(` :44/:60 + <cassert>; NDEBUG arm +0 / NO-NDEBUG +1 delta; rs maps EXACTLY-2 `debug_assert!`, ZERO allows/unsafe); the cc :39 static-init CITE DRIFT (PLAN said :33, disk wins; IDSTATIC id==1 OBSERVABLE); rider src/flow/test/survivor_flow_data_test.cc 268 L TEST_GROUP x1 + `^TEST(` EXACTLY-4 (the seeded NEXT "5 TEST(" token = cite-drift, NEVER edited) — CppUTest host find-0 dialect-BLOCKED, NEVER landed -> 28th straight zero-gate; vectors DEC 8 L md5 3c05632e… + FACE-A 8 L md5 040de1ef… FIRST-RUN-SEED (T0-T5 recon ladder + T6 A->B->C chain + T7 release; NOLOAD head + IDSTATIC + ADDIDEM dup-noop + REACH/REBIND + NOTPEND + SURVIVE); tests/sfd_parity_test.rs 612 L 4 fns line-for-line BOTH pinned vectors; 633/0 over 76 suites, clippy 0; 21a DataBusSubscribeSeam stays NOT-closable honest; backbone stays 10; 11th straight one-commit one-push, NEVER amend NEVER force |
| ✅ **main thread_config — THE GATE ROW: FIRST REAL CATCH GATE SINCE 18g (row 22a)** | commits `8953723` (parent `8056efc`, 14 paths +3,546) + follow-up `62d6fac` (fix-forward, NEVER amend — the follow-up lineage: the sfd rider's gate-census hard-assert 25->26 sanctioned flip + the NEXT drift-token de-dup); ground main/thread_config.cc 920 L (md5 ca123f89…) + thread_config.h 95 L (md5 86a4d248… — the ground h is 95 NOT the banked 86; disk-wins cite-drift law; the stale-donor-header trap 21c903df vs the ground 86a4d2 measured) -> `src/main/thread_config.rs` 1,581 L flat cite-heavy ZERO allows; THE HEADLINE: the 28-straight zero-gate streak CLOSED **by measurement** — the in-TU vendored-Catch block (cc :613-:920) = EXACTLY-14 TEST_CASE "[ThreadConfig]" (9 direct + 5 `#ifdef HAVE_NUMA`) compiled via tools/tc_harness: the C-gate runner tail (RUNNER-MEASURED, never typed) reads `All tests passed (23 assertions in 14 test cases)` + the HAVE_NUMA-off hinge arm `All tests passed (17 assertions in 9 test cases)`; the CATCH_CONFIG_RUNNER law (the plain CATCH_CONFIG_MAIN twin SEGVs rc139 — init-order statics, snort.cc:109) forced the port's FIRST-EVER TRACKED runner main TU (tc_gate_main.cc); FUNCTIONAL hwloc witness (model 0..255 CPUs, set_cpubind FAILS >=256 -> the 9999-CPU fallback arm REALLY fires; the MAXLADDER auto=256 rides the witness MODEL not host nproc) + the pthread ERANGE 15-byte thread-name KEEP ladder (513-char rewrite SURVIVES); tests/tc_parity_test.rs 733 L 17 fns = DEC-9 vectors (md5 3ef16a1e…) + FACE-A-9 (md5 653103cb…) line replays + 14 translated gate cases carrying EXACTLY-23 in-file asserts (the Rust-side census == the runner's 23; 17 = the NUMA-off hinge, self-tripwired); +9 tools/tc_harness stageables; gate census POSTURE HONEST: on-disk 26 gate.txt / 18 distinct lineages (flip 25->26 / 17->18 THIS row) while the TRACKED gate face STAYS 1 (gre 6751d1a8 anchor, legacy 4826fc22 x9 FROZEN) — the tc gate.txt (md5 a32720c7…) is COPY-LOCAL UNTRACKED, regenerated every build; the one-home law exercised REAL (ThreadConfig::get_instance_max ROW-OWNED, witness_conf core-subset drift) + the E9 one-face rule (co-link = multiple-defs death) + the hwloc cite-drift trio (142 tokens / 126 lines / stale 133); 650/0 over 78 result-lines (633 + 17 tc incl the 14 translated gate cases), clippy 0; backbone stays 10; the 12th straight one-commit/one-push lineage for the row itself — with the honest nuance that 8953723 shipped ONE red at HEAD and `62d6fac` fixed FORWARD, zero amend zero force |
| ✅ **framework tracer — THE CHAPTER-19 CLOSER: framework/misc side CLOSED (row 22b)** | commit `7102e75` (parent `b5fb776`, 14 paths +1,722/-4; docs sync `d666a98`); ground framework/tracer.cc 73 L (md5 9ee6b2ee…) + tracer.h 125 L (md5 98d53205…) RE-GROUNDED byte-exact at the row -> `src/framework/tracer.rs` 323 L flat cite-heavy ZERO allows (the PT_TRACE TraceLoggerPlug/TraceLogApi plugin-API pair: print_ntuple + print_timestamp + the h lifecycle/API record with 9 TraceFlag masks; REUSE cites NOT re-forks: IpApiLite / PROTO_BIT / SThreadType map / ONE ntop home / ts_print_mmdd) + mod.rs +1; THE ROW'S HEART = THE PKTH WALL MEASURED LIVE: direct `daq` grep = 0 but the ungrafted donor compile dies EXACTLY-3 no-member faces (cc :52 `address_space_id` + :54/:55 `tenant_id`) — the flipped-assert receipt EVERY build — and the honest heredoc pkth-field EXTENSION arm landed COPY-LOCAL SYNTHETIC (md5 b99e44b9, NEVER a tracked cp, NEVER ABI truth; the row-20 re-cite ledger ABSORBS it and GROWS); witness own-3 (snort_strdup / layer::get_inner_ip6_frag nullptr mirror / the ts_print MIRROR at the fixed anchor); ZERO-gate row face RE-MEASURED by walk (framework/test EXACTLY-3 add_cpputest, NO tracer EVER; TRACER_DONE gates=0; the census STAYS 26 on-disk / 9 legacy / 18 lineages / tracked-1 — the 22a streak closure does NOT re-arm, gate material is per-row); the harness-name PIN landed find-0-clean (`tracer_harness`, 8 stageables, ZERO runner TU; the bare-word `tracer` census hazard vs 13 `packet_tracer` cp lines stays a row-20 NAMING lesson); THE misc9 landmine NAMING law HELD (Rust names ride the C faces verbatim; the literal `struct Tracer` stays grep-0 over src/ against the frozen direct-md5 landmine); THE glibc ntop(false) DRIFT = the real bug caught OPENLY: a landed sf_ip.rs arm emitted a single ':' vs inet_ntop's '::' on mid/end v6 zero-runs — the trace v6 vectors proved it LIVE, ZERO landed callers rode that arm — fixed FIX-FORWARD on the SHARED home (one-home law, NO tracer-side fork) with a C byte-match tripwire landed; FACE-A = the framework-TU NOLOAD shape + THE C-ABI SIZES face (base=64 / api=88 probe-side pins, NEVER size_of; version arithmetic 1900546; NSDMI cold map; NO-statics isolate); vectors DEC 10 L (md5 94e4b02b…) + FACE-A 8 L (md5 31f510a1…) FIRST-RUN-SEED drift-refuse + tamper-proven + O0==O2 BYTE-IDENT; tests/tracer_parity_test.rs 399 L 9 fns; 659/0 over 79 result-lines re-measured LIVE at the docs pass, clippy 0; backbone stays 10; THIRTEENTH straight one-commit/one-push, NEVER amend NEVER force |
| ✅ **packet_io sfdaq pair + sfdaq_config riders — THE CHAPTER-20 OPENER, THE REAL-SDK RE-CITE LAW DISCHARGED (row 23a)** | commit `7eccfee` (parent `d666a98`, 16 paths +3,295/-0; docs sync `a42a0d8`); ground packet_io/sfdaq.cc 420 L (md5 7ac13aa1…) + sfdaq.h 72 (md5 2e272d2d…) + riders sfdaq_config.cc 131 (md5 881eb038…) + sfdaq_config.h 85 (md5 df8f1875…) = 708 L -> FIRST `src/packet_io/` home: mod 16 + sfdaq.rs 653 L + sfdaq_config.rs 217 L, flat cite-heavy ZERO allows (C file-statics -> facade fields; `local_instance` -> `DaqInstanceSeam` LEFT-OPEN for row 23b; the module.rs :457/:474 overload-suffix law; FatalError arm -> `Err` not `_exit`, cited); THE ROW'S HEADLINE = THE RE-CITE LEDGER: a 2nd READ-ONLY ground landed — the REAL daq3 SDK `/opt/data/libdaq` @ c8d4083 (api/daq.h 178 md5 35294a17…, daq_common.h 728 md5 28789a3d…, daq_module_api.h 165, daq_dlt.h 1,413) — and `ledger_probe.cc` (a NEW 9th stageable, the drift-ledger compile leg) MEASURED every synthetic graft face vs the SDK face-by-face: pkthdr master/v2/ext#4 = 16 L with ts/AS/TN ABSENT, the 22b heredoc ext = 24 L + SYNTH u16 fields, REAL = 56 L with u32 `address_space_id`@44 + u32 `tenant_id`@48 — **THE 22b PKTH WALL CLOSED BY THE SDK FACE**; drift legs honest: SIGNIFICANT_GROUPS 0x20->0x8000, IGNORE_VLAN 0x40->0x08, NOT_FORWARDING 0x0002 CONFIRMED, verdict family REAL=6 (ext#4 MAX==6 was value-HONEST name-WRONG), DAQ_COMMON_API_VERSION 0x30013 REAL-only, DLT 12/1/228/229 RE-CONFIRMED; the E4 flipped-assert EVERY build: ground sfdaq.cc vs the pre-SDK graft head = EXACTLY-86 error lines (`DAQ_Mode` + `daq_load_dynamic_modules` named faces), the REAL-SDK swap = SILENT rc0 and the probe RUNS against 5 real daq .o; nm: sfdaq.o EXACTLY-39 app-undef — 25 SDK names ALL closed by the real link + 14 snort (9 SFDAQInstance = the row-23b provider, witness-mirrored NEVER-bodied + 4 messages + get_conf), sfdaq_config.o EXACTLY-0 SDK pulls; harness `tools/daqio_harness` EXACTLY 9 stageables (state-aware token pin 0-pre/1-post; token-census proof: find-1 own dir, foreign build.sh token-0, the bare-`daqio` pre-hit = 1 honest misc3 `daqioctl` substring; the 3-file frozen foreign `sfdaq` face untouched); witness own-14 (3 message mirrors + 11 SFDAQInstance mirrors); ZERO-gate RE-MEASURED by walk (quad TEST/TEST_CASE grep-0) — census STAYS 26/9/18/1; vectors DEC 18 L (md5 a16f916c…) + FACE-A 11 L (md5 a12ba1d0…) FIRST-RUN-SEED drift-refuse + tamper-proven + O0==O2 BYTE-IDENT; tests/daqio_parity_test.rs 1,065 L / 25 tests = the full 18-line DEC ladder re-driven BYTE-EQUAL via an Rc<RefCell> seam twin + 11-line FACE-A ledger replay + tripwires (banked pins incl 659x3, the ground :54/:322/:328 + h :44/:50 + config cc :37 cites, the misc9 landmine NAMING face); 684/0 over 80 result-lines re-measured LIVE at the docs pass, clippy 0; backbone stays 10; FOURTEENTH straight one-commit/one-push, NEVER amend NEVER force |


**file_api subsystem: COMPLETE — 17/17 TUs (rows 17m–18a) end-to-end with ZERO Rust
regressions down the chain** (steal, file_trace home, FileService statics landmine
all closed in-row). **codecs chapter: 15 rows landed, CLOSED code-side 100% — the
link sub-chapter CLOSED 6/6 (1465 L) at 18o and the closing ip HEAVIES trio
(ipv4 790 / ipv6 733 / tcp 839 = 2,362 L, row 20a) shuts the 11,289-L non-test
book; the witness-stub retirement landmine at the vocab stubs :11-:13 CLOSED
harness-side ONLY (frozen donors byte-frozen, the `*_stub` record names
CARRY in Rust). Residual = per-row test-side CppUTest material only.** **chapter 19
(framework/main): OPENED at
19a — the Module base landed — and P2 LANDED at row 21a: the reload-survivor-subscriptions registry (631+156 = 787 L cc+header -> 1,368 L Rust), the FIRST
framework-registry row of the port, the first chapter-19 row whose FACE-A is a
NOLOAD peg-table shape instead of a codec hidden table. P3 LANDED at row 21b: the
survivor-flow-data pin provider (88-L cc SOLO -> 418 L Rust, the 21a DECL-ONLY seam
closed with a real nm-proven provider), the row whose semantic heart is the T3
gadget-less set_gadget-pins-nothing face — survival fires ONLY at rebind — and the
port's FIRST donor-law REJECTION (the graft-VERSION law: donor choice is
double-forced by flow-closure residency AND daq_common.h graft version); remaining
P4 LANDED at row 22a: main/thread_config (920+95 = 1,015 L cc+h -> 1,581 L Rust) is THE GATE ROW — the port's FIRST REAL Catch gate since 18g, closing the 28-straight zero-gate streak by measurement (runner tail 23 assertions / 14 cases + the NUMA-off 17/9 hinge), under the CATCH_CONFIG_RUNNER init-order law with the first tracked runner TU and the functional hwloc witness; the honest census flip rode 25->26 on-disk while the tracked gate face stayed gre's ONLY, and — the row's rider lesson — pre-gate-era parity tripwires that hardcode the old census must be rider-updated at the very row where a gate lands. THE CLOSER LANDED at row 22b: framework/tracer (73+125 = 198 L -> 323 L Rust) shuts the chapter-19 framework/misc side — the row that MEASURED the pkth wall live (3 no-member death faces at cc :52/:54-:55, the SYNTHETIC copy-LOCAL graft arm the row-20 re-cite ledger absorbs) and caught + fixed the glibc ntop(false) drift on the SHARED sf_ip home fix-forward; the queue banked since 19a is FULLY LANDED and the honest face onward is the plan table itself: row 20 packet_io/DAQ (where the left-open seam ledger incl these very pkth fields closes), then row 21 main CLI + end-to-end PCAP parity, THE CHAPTER-20 BOOK OPENED at row 23a: packet_io/sfdaq pair + config riders (708 L -> 886 L Rust across the FIRST src/packet_io home) DISCHARGED the plan's REAL-SDK re-cite law face-by-face — the real libdaq landed as a 2nd read-only ground and its 56-L pkthdr (u32 tenant_id + address_space_id) CLOSED the pkth wall the 22b row had measured with a SYNTHETIC graft; onward per the plan table: the row-20 legs (sfdaq_instance/sfdaq_module next, packet_tracer's 12-case Catch block = the measured gate candidate, trough waits an honest helpers/directory seam call), then row 21 main CLI + end-to-end PCAP parity, plus the ~30k detection-option subset on the row-19 line.**

## Not yet ported

| Plan row | Subsystem | Size |
|---|---|---|
| ✔️ N/A | plan row `16b` closed as stale: snort_types.h is pure macros; no LogLevels subsystem in this tree | — |
| ⬜ | remaining `helpers/{hyper_search,markup,...}` (hyperscan-dependent parts excluded by design) | — |
| ⬜ 3 | ips_options meta modules (flowbits/sid/rev/msg/gid/metadata subset) + real `IpsManager` | — |
| ⬜ 5 | `detection/detection_options` + option tree, `filters/`, `managers/`, full `main/policy.cc` | big |
| ✅ 18 | codecs — 18b–18o + the closing ip HEAVIES trio row: CODECS CHAPTER COMPLETE code-side | residual test-side material only |
| ⬜ 19 | detection option engines (subset); chapter-19 framework/main track CLOSED at 22b (5 rows: 19a/21a/21b/22a/22b) | ~30k+ |
| ✅20/⬜ | packet_io / DAQ — OPENED at 23a (sfdaq pair + config, the REAL-SDK re-cite ledger LANDED: real libdaq @ c8d4083 is now ground); remaining legs: sfdaq_instance/module, packet_tracer (gate candidate), trough, active | platform |
| ⬜ 21 | main CLI + `snort -q -c` end-to-end PCAP parity | — |
