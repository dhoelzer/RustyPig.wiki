# Porting status

Authority for this page is in-repo `PORTING_PLAN.md` (ground truth: `snort3 @ fe29cbe7403a`,
2026-11-05). The forensic record for every row lives in its landing commit body,
`tools/<harness>/PLAN.md` and `KNOWN DEVIATIONS.md`; this page is the condensed view.
Current repository: **952 tracked files**, **119314 lines of Rust** across **247** `src/*.rs`,
**125** parity replay suites, **93** C++ ground-truth harnesses (all tracked), **255 commits**,
**1687 cargo tests green**, clippy 0 warnings.

Legend: ✅ completed · 🔵 in progress now · ⬜ not yet started.

## Chapter 21 — `main/` bodies (closed at 24k: all eleven bodies done)

Rows in landing order; pending rows in size-ranked order.

| Row | Ground pair (lines) | Status | Summary |
|---|---|---|---|
| 24a | `snort.{cc,h}` — 719 | ✅ | Chapter opener: the CLI-assembly TU. First real Catch-gate row of the chapter (gate census flipped 28→29). |
| 24b | `process.{cc,h}` — 1,132 | ✅ | Signal/privilege owner pair. Zero-gate control row right after the opener. |
| 24c | `shell.{cc,h}` — 1,105 | ✅ | Lua-shell pair; first gate over a real runtime (real LuaJIT linked, one Catch case). |
| 24d | `analyzer.{cc,h}` — 1,341 | ✅ | Analyzer loop pair; zero-gate control row. |
| 24e | `modules.{cc,h}` — 2,521 | ✅ | Register-all-modules MEGA pair — biggest landing to date, with a real gate (census flipped 30→31). |
| 24f | `snort_module.{cc,h}` — 1,431 | ✅ | SnortModule config-owner pair; third zero-gate control; its chain needed one post-commit family rider, then closed 19/19. |
| 24g | `snort_config.{cc,h}` — 1,936 | ✅ | Config-owner pair — the largest header pair of the port; fourth zero-gate control (census held 31/9/23/1). |
| 24h | `policy.{cc,h}` — 902 | ✅ | The po-li-cy owner pair — the fifth real gate row: its three in-TU Catch cases (`[IpsPolicy]`) compiled and ran for real, and the gate census flipped by walk to 32 on-disk / 24 lineages (legacy 9 frozen; the tracked gate face stays gre's only). Landed as an extension of the earlier 222-line `policy.rs` seat to 1,240 lines — one home, never re-forked. |
| 24i | `analyzer_command.{cc,h}` — 850 | ✅ | The analyzer-command owner pair — fifth zero-gate control: TEST faces exactly 0 and the census held unmoved at 32/9/24/1, landed as one commit with the mod.rs cascade firing for real (12→13 across 13 holders). The gate lineage stays the 24h policy harness; this row's fresh-cp E4 leg measured five graft-face drifts, beating another era assumption. |
| 24j | `help.{cc,h}` — 411 | ✅ | The help/usage owner pair — sixth zero-gate control: census held unmoved at 32/9/24/1 and the full usage-banner stream replayed byte-identical through the Rust home. The mod.rs wiring cascade fired genuinely again (13→14 across fifteen holders), including two held-over faces the earlier twins pre-instrumented to flip exactly at this row. |
| 24k | `network_module.{cc,h}` — 179 | ✅ | Chapter-21 closer: smallest `main/` pair, seventh zero-gate control; census unmoved at 32/9/24/1, mod.rs cascade 14→15. Its DAQ legs reuse the earlier packet_io homes; all eleven `main/` bodies are done. |

## Detection-option campaign — chapter 19 track (the active chapter)

Rows land largest-block-first by measurement; the gate/census laws carried from chapters 20-21.

| Row | Ground pair | Status | Summary |
|---|---|---|---|
| 19b | `detection_options.{cc,h}` — 1,512 | ✅ | Campaign opener, eighth real gate row: six in-TU Catch cases run for real (56 assertions); the gate census flipped 32→33. Matcher legs reuse the landed rule-tree and hash homes. |
| 19c | `fp_create.{cc,h}` — 1,774 | ✅ | Ninth zero-gate control: census unmoved at 33/9/25/1; the port's largest landing (4,511 lines over landed port/parser/treenode homes), paying part of the framework-installer debt. |
| 19d | `fp_detect.{cc,h}` — 1,503 | ✅ | Tenth zero-gate control: census unmoved at 33/9/25/1; first non-zero THREAD_LOCAL pair of the campaign, landed as a 3,144-line cite-dense home over the landed fast-pattern matcher. |
| 19e | `detection_engine.{cc,h}` — 998 | ✅ | Eleventh zero-gate control: census unmoved at 33/9/25/1; the detection-engine runtime TU as a 1,521-line home reusing the 19d fold; orchestrator takeover after two context-compression child deaths. |
| 19f | `tag.{cc,h}` — 710 | ✅ | Twelfth zero-gate control: census unmoved at 33/9/25/1; the tag-cache runtime TU as a 1,329-line home over the hash/treenodes/sfip homes; orchestrator takeover after three child deaths, the 200th commit. |
| 19g | `extract.{cc,h}` — 782 | ✅ | Campaign row 6, FIRST test-carrying row: five in-TU CppUTest cases ride UNIT_TEST posts, no gate.txt; census walked unmoved 33/9/25/1; 578-line flat-cite home; mod.rs cascade 14→15. |
| 19h | `context_switcher.{cc,h}` — 545 | ✅ | Campaign row 7, SECOND test-carrying row: three in-TU CppUTest cases ride UNIT_TEST posts, no gate.txt; census unmoved 33/9/25/1; 904-line home; mod.rs 15→16. |
| 19i | `ips_context.{cc,h}` — 530 | ✅ | Campaign row 8, THIRD test-carrying row: five in-TU CppUTest cases ride UNIT_TEST posts + SECTION blocks, no gate.txt; census unmoved 33/9/25/1; 441-line owner home with the link/unlink/abort splice; mod.rs 16→17. |
| 19j | `regex_offload.{cc,h}` — 427 | ✅ | Campaign row 9, THIRTEENTH zero-gate control: three in-TU REG_TEST preprocessor seats (a seat set, not a dialect macro) keep the object vacuous; census unmoved 33/9/25/1; 212-line flat-cite home; mod.rs 17→18. |
| 19k | `detection_module.{cc,h}` — 378 | ✅ | Campaign row 10, FOURTEENTH zero-gate control: the ONE cc THREAD_LOCAL trace seat lands thread_local! + Cell (19g precedent); DETECTION_PARAMS 14-entry face; census unmoved; 300-line owner home; mod.rs 18→19. |
| 19l | `service_map.{cc,h}` — 310 | ✅ | Campaign row 11, FIFTH zero-gate control: the 19c provider-body row — srmm/spgmm/sopg bodies wired into the fp_create seam; ONE `#if` seat :32; plain==ut VACUOUS; 296-line home; mod.rs 19→20. |
| 19m | `detect_trace.{cc,h}` — 266 | ✅ | Campaign row 12, SIXTH zero-gate control: trace-legation row rides the fp_create TraceSink seats; VACUOUS-BY-GUARD (plain==ut); tls seats ride ONLY the DEBUG_MSGS arm; SYMMETRIC bare FACE1; mod.rs 20→21. |
| 19n | `detect.{cc,h}` — 205 | ✅ | Campaign row 13, SEVENTH zero-gate control: packet log/alert dispatch owner TU; live TLS seat eventqPerfStats (nm B, NOT DEBUG_MSGS-gated); ASYMMETRIC bare FACE1; plain==ut VACUOUS; mod.rs 21→22. |
| 19o | `event_trace.{cc,h}` — 178 | ✅ | Campaign row 14, EIGHTH zero-gate control: event-trace log-buffer owner TU; ASYMMETRIC bare FACE1; plain==ut VACUOUS; TLS seats tlog/nEvents ride nm lowercase b face; mod.rs 22→23. |
| 19p | `IpsApi` seam + fleet opener | ✅ | Campaign row 15, the FLEET OPENER: the IpsApiRecord seam (RuleOptType, sizeof-pin 136, rem_api layout) lands in ips_option.rs; opens the 61-file/19,860-L ips_options fleet; standalone twin 7/7; no cascade. |
| 19q | `ips_rem` first fleet body | ✅ | Campaign row 15, BODY 1/60: ips_rem.cc 109 L (md5 2ee058245d2bb6815e61cc40aa331d62) lands as ips_rem.rs — REM_API over the 19p seam + RemModule ctor + sentinel + table; dir wired; twin 9/9; no cascade. |
| 19r | `ips_gid` first IpsInfo consumer | ✅ | Campaign row 15, BODY 2/60: ips_gid.cc 122 L (md5 6298885eb09913eb35091688318fd987) lands as ips_gid.rs — FIRST IpsInfo consumer (gid_ctor->set_gid->otn sigInfo.gid); lands carrier+set_gid static; twin 13/13. |
| 19s | `ips_rev` tie body 2 | ✅ | Campaign row 15, BODY 3/60: ips_rev.cc 122 L (md5 14ff677a5d6cb5f3e8f4c7deaee2f300) lands as ips_rev.rs — 2nd of the four-way 122-L tie, gid_ctor twin (rev_ctor->set_rev->otn sigInfo.rev); lands set_rev; twin 13/13. |
| 19t | `ips_sid` tie body 3 | ✅ | Campaign row 15, BODY 4/60: ips_sid.cc 122 L (md5 ca7628199c77987a80ab1b4a1ebe6f56) lands as ips_sid.rs — 3rd of the four-way 122-L tie, gid/rev_ctor twin (sid_ctor->set_sid->otn sigInfo.sid); lands set_sid; twin 13/13. |
| 19u | `ips_target` tie body 4 | ✅ | Campaign row 15, BODY 5/60: ips_target.cc 122 L (md5 347c1b427455d4f1f5f8a06333a15840) lands as ips_target.rs — 4th & FINAL of the four-way tie, structurally diff (bool arg); lands set_target + Target enum; twin 13/13. |
| 19v | `ips_msg` fleet body 6 | ✅ | Campaign row 15, BODY 6/60: ips_msg.cc 123 L (md5 6d236b0f1442ed97648a36387a06c05f) lands as ips_msg.rs — 1st STRING-seat body (PT_STRING param, std::string seat); lands set_message; twin 13/13. |
| 19w | `ips_priority` fleet body 7 | ✅ | Campaign row 15, BODY 7/60: ips_priority.cc 123 L (md5 6270047c517507ad532ab23ecb788737) lands as ips_priority.rs — 1st PT_INT body after the tie (range 1:max31 deferred); lands set_priority; twin 13/13. |
| 19x | `ips_soid` fleet body 8 | ✅ | Campaign row 15, BODY 8/60: ips_soid.cc 123 L (md5 a386ba42e0ff41f9aa4485a28c8e288c) lands as ips_soid.rs — 2nd STRING-seat + FIRST NON-SigInfo seat (otn soid, Option<String>); lands set_soid; twin 13/13. |
| 19y | `ips_classtype` fleet body 9 | ✅ | Campaign row 15, BODY 9/60: ips_classtype.cc 125 L (md5 80a6ee63b3f1cdb57fb62adda78cf610) lands as ips_classtype.rs — FIRST REGISTRY-READING + FIRST MULTI-WRITE body; lands set_classtype; twin 13/13. |
| 19z | `ips_js_data` fleet body 10 | ✅ | Campaign row 15, BODY 10/60: ips_js_data.cc 128 L (md5 7521e74581b5cf0edbde3872ee76c64e) lands as ips_js_data.rs — FIRST DETECTION record + FIRST REAL option ctor + FIRST non-null dtor; twin 12/12. |
| 20a | `ips_enable` fleet body 11 | ✅ | Campaign row 15, BODY 11/60: ips_enable.cc 129 L (md5 40d25ec7eac766638cdb65d2abcd9482) lands as ips_enable.rs — FIRST otn-own enable-seat write + FIRST-alloc rule_states; twin 14/14. |
| 20b | `ips_pkt_data` fleet body 12 | ✅ | Campaign row 15, BODY 12/60: ips_pkt_data.cc 135 L (md5 e4014a7d78cb2bbe316f3318b54fe7f5) lands as ips_pkt_data.rs — FIRST CAT_SET_RAW cursor + FIRST c.reset(p) eval; twin 14/14. |
| 20c | `ips_metadata` fleet body 13 | ✅ | Campaign row 15, BODY 13/60: ips_metadata.cc 136 L (md5 d0ff8b2485aa9600fcec3de52e7848cb) lands as ips_metadata.rs — FIRST wildcard "*" param + FIRST config-read in set() + FIRST conditional otn write; twin 14/14. |
| 20d | `ips_detection_filter` fleet body 14 | ✅ | Campaign row 15, BODY 14/60: ips_detection_filter.cc 138 L (md5 a4b708938acd0ba5ed65ad65ad4f0dab0c4d) lands as ips_detection_filter.rs — FIRST named PT_ENUM param + FIRST config-reading set_*; twin 14/14. |
| 20e | `ips_reference` body 15 | ✅ | Campaign row 15, BODY 15/60: ips_reference.cc 141 L (md5 a7241126c81e69d9cf8e13dffd9a106b) → ips_reference.rs — FIRST fleet set() returning false; FIRST two-member begin clear; FIRST add_reference static; twin 14/14. |
| 21a | `ips_service` body 16 | ✅ | Campaign row 16, BODY 16/60: ips_service.cc 142 L (md5 cb15aec84e0fb3abf49bf4921eda89ae) → ips_service.rs — FIRST add_service static; FIRST set() dedup-warn; FIRST Vec<String> member + begin clear; twin 16/16. |
| 21b | `ips_file_data` body 17 | ✅ | Campaign row 17, BODY 17/60: ips_file_data.cc 151 L (md5 86598e5c4df50f2be87636e46091b6af) → ips_file_data.rs — FIRST file-data eval; FIRST 5-arg c.set; FIRST data-presence gate; twin 14/14. |
| 21c | `ips_options_registry` body 60 | ✅ | Campaign row 18, BODY 60/60 — the LAST body and FIRST NOT an IpsApi record: the ips_options.cc 162 L plugin-loading REGISTRY (md5 5a1f547d4cafd7183ea6c4b60ff49f87); pure-data walk, twin 16/16. |
| 22 | `ips_file_meta` | ✅ | Campaign row 19, BODY 18/60: ips_file_meta.cc 189 L (md5 b2231ed61c687251928f4b156b2deed4) → ips_file_meta.rs — FIRST five-param table; twin 15/15. |
| 23 | `ips_raw_data` | ✅ | Campaign row 20, BODY 19/60: ips_raw_data.cc 132 L (md5 e9abdcaf2786ddad614668dde9e866bd) → ips_raw_data.rs — SIMPLEST eval; twin 15/15. |
| 24 | `ips_vba_data` | ✅ | Campaign row 21, BODY 20/60: ips_vba_data.cc 190 L (md5 e92bae27741e8fac28b719d376f57b89) → ips_vba_data.rs — FIRST module destructor + FIRST/ONLY trace-option body; twin 15/15. |
| 25 | `ips_ack` | ✅ | Campaign row 22, BODY 21/60: ips_ack.cc 194 L (md5 15d71d2b76ca41481d673e5310084ebb) → ips_ack.rs — FIRST ~range/PT_INTERVAL param + FIRST RangeCheck option ctor + FIRST LANDED TCP-header read; twin 15/15. |
| 26 | `ips_fragoffset` | ✅ | Campaign row 23, BODY 22/60: ips_fragoffset.cc 195 L (md5 1bce9022d591ad3946c5c00d2db8542b) → ips_fragoffset.rs — FIRST LANDED IP-header read (cc:80-:87 has_ip + ip_api.off); twin 15/15. |
| 27 | `ips_seq` | ✅ | Campaign row 24, BODY 23/60: ips_seq.cc 195 L (md5 17625fe218d6b7a61aaf6d2b8f7c26f9) → ips_seq.rs — ONLY ground body reading tcph->seq(); twin 15/15. |
| 28 | `ips_ttl` | ✅ | Campaign row 25, BODY 24/60: ips_ttl.cc 195 L (md5 1c1a4449c2d12de5f6bc646ec5284410) → ips_ttl.rs — ONLY ground body reading ip_api.ttl(); twin 15/15. |
| 29 | `ips_window` | ✅ | Campaign row 25, BODY 25/60: ips_window.cc 195 L (md5 08ad646c614efca896c85f3e5d10d2f2) → ips_window.rs — ONLY ground body reading tcph->win(); twin 15/15. |
| 30 | `ips_icode` | ✅ | Campaign row 25, BODY 25/60: ips_icode.cc 196 L (md5 43923b094794715771df15992ec7452b) → ips_icode.rs — ONLY ground body reading icmph->code; twin 15/15. |
| 31 | `ips_itype` | ✅ | Campaign row 26, BODY 27/60: ips_itype.cc 196 L (md5 019e612a480bf9ba23183cbbc66ec325) → ips_itype.rs — ONLY ground body reading icmph->type; twin 15/15. |
| 32 | `ips_dsize` | ✅ | Campaign row 27, BODY 28/60: ips_dsize.cc 198 L (md5 0c5c7b81beab51e801a04edf1dd96a14) → ips_dsize.rs — ONLY ground body running config.eval(p->dsize); twin 15/15. |
| 33 | `ips_id` | ✅ | Campaign row 28, BODY 29/60: ips_id.cc 198 L (md5 15a88d71c662e9bb597c7f78d18bc40a) → ips_id.rs — ONLY ground body running config.eval(p->ptrs.ip_api.id()); RANGE "0:" (open-ended ack posture); twin 15/15. |
| 34 | `ips_tos` | ✅ | Campaign row 29, BODY 30/60: ips_tos.cc 198 L (md5 5ba0a3f32d32e07bda6f3a8e5e55974d) → ips_tos.rs — ONLY ground body running config.eval(p->ptrs.ip_api.tos()); RANGE "0:255" (converges with itype ceiling; diverges from open-ended "0:" ack/id); twin 15/15. |
| 35 | `ips_bufferlen` | ✅ | Campaign row 30, BODY 31/60: ips_bufferlen.cc 210 L (md5 e49583d2694b769074c56738e2c46142) → ips_bufferlen.rs — ONLY ground body carrying -5 max_per_rule (cc:192) and the FIRST option body whose eval reads the cursor buffer size/length (cc:89 relative ? c.length() : c.size()); RANGE "0:65535"; twin 15/15. |
| Row 36 | `ips_options/ips_ber_data.cc` (211 L, md5 `89c49a09`) -> `ips_ber_data.rs` + twin 15/15 r01-r15 — the FIRST landed option body to ride a BER TLV decode (BerReader/read_uncapped cc:92, e.type gate cc:95, header bounds cc:98, add_pos cc:101 → MATCH); the ONLY hash seat reading its own type member (cc:64); the ONLY option body calling add_pos(e.header_length); the FIRST CAT_ADJUST get_cursor_type override; cursor.rs add_pos face landed with the row | 942/117372/242/120/93/250/1611 |
| Row 37 | `ips_options/ips_icmp_id.cc` (224 L, md5 `73703b8f`) -> `ips_icmp_id.rs` + twin 15/15 r01-r15 — the FIRST landed option body to gate eval on the ICMP TYPE before reading the ID (four-way gate cc:107-:110: ICMP_ECHO 8 / ECHOREPLY 0 / icmp6 ECHO_REQUEST 128 / ECHO_REPLY 129, then ntohs(s_icmp_id) cc:112); u16 ID seat + type gate unique among landed bodies; RANGE "0:65535" + PROTO_BIT__ICMP seats shared with prior rows | 944/117770/243/121/93/251/1626 |
| Row 38 | `ips_options/ips_icmp_seq.cc` (225 L, md5 `9d4c994f`) -> `ips_icmp_seq.rs` + twin 15/15 r01-r15 — the SIBLING of the row-37 icmp_id body: a line-for-line twin reading the SEQUENCE seat (s_icmp_seq, icmp4.h :156) instead of the ID; SAME four-way type gate cc:107-:110 shared with row 37; NOT a first of anything — the only new face is the seq read | 946/118164/244/122/93/252/1641 |
| Row 39 | `ips_options/ips_ber_skip.cc` (228 L, md5 `de4bf63a`) -> `ips_ber_skip.rs` + twin 15/15 r01-r15 — the sibling of the row-36 ber_data body: SAME BER TLV header read + CAT_ADJUST, but SKIPS WHOLE elements via `add_pos(e.total_length)` cc:110 and gains an `optional` flag (cc:56) making a missing type a MATCH; FIRST landed PT_IMPLIED param; ONLY total_length add_pos caller; unique cc:65 hash seat | 948/118561/245/123/93/253/1656 |
| Row 40 | `ips_options/ips_so.cc` (247 L, md5 `8c7e48b8`) -> `ips_so.rs` + twin 15/15 r01-r15 — the DYNAMIC-FUNCTION dispatch body: pure func-pointer eval delegate; FIRST landed API_RESERVED features seat; ONLY string-seat hash (mix_str soid + so); ONLY TWO-ParseError ctor; CAT_READ override; is_relative rides the stored flag | 950/118954/246/124/93/254/1671 |
| Row 41 | `ips_options/ips_luajit.cc` (254 L, md5 `8d10fe90`) -> `ips_luajit.rs` + twin 16/16 r01-r16 — the LUA-SCRIPT detection body: module ctor TAKES a plugin key; set() rides the QUOTED-STRING face; ONLY bare "~" param; ONLY single-CONFIG-seat hash (mix_str(config)); ONLY literal "tbd" record name; ONLY pointer export (cc:254); CAT_READ | 952/119314/247/125/93/255/1687 |

Next in this chapter: the detection `.cc` campaign is COMPLETE (24/24); the 61-file `ips_options/` fleet (19,860 L) OPENS at 19p, its FIRST BODY (ips_rem.cc 109 L) LANDED at 19q, the four-way 122-L tie (gid/rev/sid/target) LANDED at 19r/19s/19t/19u, BODY 6/60 (ips_msg.cc 123 L) LANDED at 19v, BODY 7/60 (ips_priority.cc 123 L) LANDED at 19w, BODY 8/60 (ips_soid.cc 123 L) LANDED at 19x, BODY 9/60 (ips_classtype.cc 125 L) LANDED at 19y, BODY 10/60 (ips_js_data.cc 128 L) LANDED at 19z, BODY 11/60 (ips_enable.cc 129 L) LANDED at 20a, BODY 12/60 (ips_pkt_data.cc 135 L) LANDED at 20b, BODY 13/60 (ips_metadata.cc 136 L) LANDED at 20c, and BODY 14/60 (ips_detection_filter.cc 138 L) LANDED at 20d, and BODY 15/60 (ips_reference.cc 141 L) LANDED at 20e, and BODY 16/60 (ips_service.cc 142 L) LANDED at 21a, and BODY 17/60 (ips_file_data.cc 151 L) LANDED at 21b, and BODY 60/60 (ips_options.cc 162 L, the LAST body — the plugin-loading REGISTRY, the FIRST body that is NOT an IpsApi record) LANDED at 21c, and ips_file_meta.cc 189 L (md5 b2231ed61c687251928f4b156b2deed4, the FIRST five-param s_params table of the campaign) LANDED at 22, and ips_raw_data.cc 132 L (md5 e9abdcaf2786ddad614668dde9e866bd, the SIMPLEST eval of the fleet) LANDED at 23, and ips_vba_data.cc 190 L (md5 e92bae27741e8fac28b719d376f57b89, the FIRST module destructor + the FIRST/ONLY trace-option body of the fleet) LANDED at 24, and ips_ack.cc 194 L (md5 15d71d2b76ca41481d673e5310084ebb, the FIRST ~range/PT_INTERVAL param + the FIRST RangeCheck option ctor) LANDED at 25, and ips_fragoffset.cc 195 L (md5 1bce9022d591ad3946c5c00d2db8542b, the FIRST LANDED/ported IP-header read) LANDED at 26, and ips_seq.cc 195 L (md5 17625fe218d6b7a61aaf6d2b8f7c26f9, the ONLY ground body reading tcph->seq()) LANDED at 27, and ips_ttl.cc 195 L (md5 1c1a4449c2d12de5f6bc646ec5284410, the ONLY ground body reading ip_api.ttl()) LANDED at 28, and ips_window.cc 195 L (md5 08ad646c614efca896c85f3e5d10d2f2, the ONLY ground body reading tcph->win()) LANDED at 29, and ips_icode.cc 196 L (md5 43923b094794715771df15992ec7452b, the ONLY ground body reading icmph->code) LANDED at 30, and ips_itype.cc 196 L (md5 019e612a480bf9ba23183cbbc66ec325, the ONLY ground body reading icmph->type) LANDED at 31, and ips_dsize.cc 198 L (md5 0c5c7b81beab51e801a04edf1dd96a14, the ONLY ground body running config.eval(p->dsize) — the cc:84 REBUILT_STREAM/is_pdu_start fake-packet gate is dsize-unique among the option bodies) LANDED at 32, and ips_id.cc 198 L (md5 15a88d71c662e9bb597c7f78d18bc40a, the ONLY ground body running config.eval(p->ptrs.ip_api.id()) — the cc:80 !p->has_ip() gate is SHARED with fragbits/fragoffset and the IP-header READ seat is the row-26 fragoffset ordinal, neither re-claimed; RANGE "0:" open-ended) LANDED at 33, and ips_tos.cc 198 L (md5 5ba0a3f32d32e07bda6f3a8e5e55974d, the ONLY ground body running config.eval(p->ptrs.ip_api.tos()) — the cc:84 !p->ptrs.ip_api.is_ip() gate is SHARED with ttl and the IP-header READ seat is the row-26 fragoffset ordinal, neither re-claimed; RANGE "0:255" converges with the itype ICMP-type ceiling and diverges from the open-ended "0:" ack/id posture) LANDED at 34, and ips_bufferlen.cc 210 L (md5 e49583d2694b769074c56738e2c46142, the ONLY ground body carrying -5 max_per_rule and the FIRST option body whose eval reads the cursor buffer size/length via the cc:89 relative ternary) LANDED at 35 — 29 bodies remain (1 META = ips_tag.cc / 28 DETECTION / 1 other = sd_credit_card.cc EXCLUDED).

## Earlier chapters — all completed

| Chapter / subsystem | Rows | Status | Summary |
|---|---|---|---|
| Base layers (helpers/utils) | 1–16a | ✅ | bitop, ring families, json/grouped-list/streambuf and util cores. Every row pinned by a harness transcript or the upstream suite itself. |
| Hash layer | — | ✅ | ghash, xhash, LRU family, fnv1a; the OpenSSL-EVP-backed `hashes.{h,cc}` are out of scope by design. |
| SFIP + ports | — | ✅ | SfIp/SfCidr (full 114-row upstream table), ip vars, parse_ip, ports. |
| Framework + parser + log core | — | ✅ | ips_option, range, arg/parse utils, parse_conf, vars, so-rule stub FSM, messages/log and text-log cores. |
| Rule engine core | 17–17l | ✅ | Rule-tree core, full `parse_rule`/`parse_stream` FSM replay, rtn_checks, codec base, time, response buffer, the stats renderers, jsnorm, clock/stopwatch, chunk+lua, numa. |
| file_api subsystem | 17m–18a | ✅ | 17/17 ground TUs landed end-to-end with zero Rust regressions down the harness chain. |
| Codecs chapter | 18b–18o, 20a | ✅ | 15 rows; the link sub-chapter closed 6/6 and the IP heavies trio (ipv4/ipv6/tcp) closed the 11,289-L non-test book. |
| Chapter 19 — framework/main | 19a, 21a, 21b, 22a, 22b | ✅ | Module base + reload tracker, reload-survivor registry, survivor flow-data pins, thread_config (gate row), tracer (chapter closer). |
| Chapter 20 — packet_io / DAQ | 23a–23i | ✅ | Nine rows built against the real libdaq SDK: sfdaq pair, instance, module, directory+trough, packet_constraints (gate), packet_tracer (gate) and its module pair, the active giant, the static-DAQ dialect. |

## Not yet started / out of scope

| Area | Status | Summary |
|---|---|---|
| plan row `16b` (LogLevels) | ✔ stale | Closed as stale: `snort_types.h` is pure macros — the subsystem does not exist in this tree. |
| remaining `helpers/{hyper_search,markup,…}` | ⬜ | Non-hyperscan remainders only; hyperscan-dependent parts are excluded by design. |
| plan row `3` | ⬜ | ips_options meta modules (flowbits/sid/rev/msg/gid/metadata subset) + a real `IpsManager`. |
| plan row `5` | 🔵 | The detection-option campaign — opened at row 19b (`detection_options` owner pair landed); `filters/` and `managers/` remainders still queued. |
| plan row `19` | ⬜ | Detection option engines (subset); independent of the closed framework/main track. |
| plan row `21` | ⬜ | `main/` CLI end-to-end `snort -q -c` PCAP parity — chapter 21 is closed, so this is now unblocked and ranks after the option campaign. |
| codecs / file_api / framework / packet_io test-side CppUTest material | ⬜ | Residual per-row upstream test code only; the code side of every listed chapter is complete. |
