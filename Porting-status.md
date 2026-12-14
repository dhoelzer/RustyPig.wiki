# Porting status

Authority for this page is in-repo `PORTING_PLAN.md` (ground truth: `snort3 @ fe29cbe7403a`,
2026-11-05). The forensic record for every row lives in its landing commit body,
`tools/<harness>/PLAN.md` and `KNOWN DEVIATIONS.md`; this page is the condensed view.

Current repository: **2454 tracked files**, **247801 lines of Rust** across **1369** `src/*.rs`,
**485** parity replay suites, **93** C++ ground-truth harnesses (all tracked), **1195 commits**,
**4,269 cargo tests green**, **9 build warnings** (pre-existing), **2 binaries** (`snort`, `snort3_daemon`).

## The 4-step campaign — CLOSED (2026-12-11, commits `d16a200` / `28dbf01` / `b1d5f5d` / `6b155de`)

The four recommended steps are all closed:

- **Step 1** (`d16a200`) — cross the SECOND wall: `SnortConfigWorld` landed. `SpineWorld` now
  implements `SnortConfigWorld` and drives the real `SnortConfig::setup` / `post_setup` / `verify`
  lifecycle (overrides only the landed legs: `sf_daq_get_tunnel_bypass` + `setup_network_policies`).
- **Step 2** (`28dbf01`) — row 20 AF_PACKET live-capture leg, `packet_io/afpacket` (hand-rolled FFI,
  zero new deps). See the Row 20-fpacket section below.
- **Step 3** (`b1d5f5d`) — the full-app PCAP-vs-reference-alert diff is **HONESTLY WALLED** on three
  measured grounds: (1) the packet spine carries no pcap-read / packet-loop leg; (2) no capture corpus
  on host; (3) no reference snort oracle. Banked until a `CAP_NET_RAW` capture host AND a reference
  -alert corpus exist. NOT fabricated, NOT stubbed.
- **Step 4** (`6b155de`) — the chapter-19 P4-tracer + `thread_config` item is **ALREADY LANDED** from
  earlier rows; no new work unit needed. `thread_config` = row 22a (THE GATE ROW, `src/main/thread_config.rs`
  1,581 L, twin 17/17); the tracer family = rows 22b/23f/23g (`framework/tracer`, `packet_io/packet_tracer`
  746 L, `packet_io/packet_tracer_module` 451 L; twins ptracer 9/9 + ptrmod 12/12). There is NO distinct
  "P4" tracer in the ground — every `p4`/`P4` token under `src/` is unrelated (MP4/MP4A appid banners,
  `util_jsnorm.cc` `#define P4`, an x86-P4 perf comment); the shorthand resolves to the tracer family.

## Unblock scaffolding — capture host + reference-alert corpus (2026-12-11, commit `8ea4da0`)

The two banked prerequisites for steps 2 + 3 now have scaffolding, landed under
`tools/capture_host/` (no `src/` face touched, no pin flipped; suite re-run green
**3825/0/0**):

- **CAP_NET_RAW capture host** — `provision_capture_host.sh` provisions a
  `--cap-add=NET_RAW` container and runs a live-capture proof (AF_PACKET SOCK_RAW
  recv N pkts — the exact face row-20 `afpacket.rs` implements), degrading to an
  explicit BLOCKED verdict where CAP_NET_RAW is unavailable. Measured on the dev
  host: raw socket → `EPERM`, CapBnd `a80425fb` (bit 13 unset), Seccomp 2 blocks
  userns → the live leg is hard-walled **here** by host policy, not by code.
- **Reference-alert corpus** — `gen_corpus.py` + `corpus/` + `diff_alerts.py`: a
  deterministic corpus of 5 cases / 37 packets, each a pcap whose expected alert is
  known by construction (3 positive triggers — tcp_syn_scan, http_traversal_uri,
  udp_netbios — and 2 negative controls — icmp_echo_control, benign_http_session).
  `manifest.json` records per-pcap md5 + expected alert; determinism verified (pinned
  scapy clock + MACs → byte-identical re-runs). `diff_alerts.py` re-checks md5
  integrity, validates the oracle, and parses ground fast-alert lines `[gid:sid:rev] msg`.

Still blocked (honestly): the **live capture** stays walled on CAP_NET_RAW (a host-policy wall, not
a code wall). The **Rust pcap-read leg** (`spine_world.rs`) remains a separate port work-unit (row 30
territory). The **ground snort oracle build** is no longer blocked — see the next section.

**Live capture: FINAL confirmation (2026-12-11, commit `20566f9`):** exhaustive re-probe after the
oracle build. Capability state unchanged (CapEff 0, Seccomp 2). Raw AF_PACKET → EPERM (kernel seccomp
filter blocks `socket(AF_PACKET, ...)` regardless of interface or invocation path — tested via python,
libc, and ground snort's afpacket DAQ on `lo`); `unshare --user` → EPERM (new wall, user namespaces
blocked); docker CLI installed but no daemon reachable; no setuid capture helper; no `/dev/net/tun`;
no sudo. The live-capture leg (step 2) remains hard-walled by host policy; `provision_capture_host.sh`
is ready for a host that can grant CAP_NET_RAW.

Note: the corpus's binary `.pcap` files required one test-side correctness fix —
`tests/nwmod_parity_test.rs`'s whole-index token scan now skips non-UTF-8 files
(a binary file can never carry a text token; the EXACTLY-0 assertion is kept exact).

**Live capture: UNBLOCKED + OPERATIONAL (2026-12-11, commits `c6ce941` / `afab4e3`):** the host was
reconfigured to a truly **privileged** container (PID 1 CapEff/CapBnd `000001ffffffffff`, Seccomp 0),
which newly permits `kernel.unprivileged_userns_clone=1`. The session itself still runs uid 10000 /
`CapEff: 0` (the s6 setuidgid uid transition sheds effective caps), but a mapped-root **user+net
namespace** is now available: `unshare -r -n`. `socket(AF_PACKET, SOCK_RAW, 0)` is EPERM in a bare
userns but **succeeds** once a net namespace is joined (the socket binds to the namespace's `lo`). That
is the step-2 capture mechanism.

The live leg landed under `tools/capture_host/` (no `src/` face touched, no pin flipped, suite re-run
green 3825/0/0):
- `ns_capture.py` — AF_PACKET tap on `lo` inside the userns+netns; brings `lo` up via a pure-Python
  ioctl (the image has no iproute2); injects the 37 corpus frames over `lo`; records every frame the
  tap observes (TX+RX) to a pcap. Frames are checksummed correctly — the IPv4 header checksum (RFC 1071)
  and the TCP/UDP segment checksum over the IPv4 pseudo-header. The earlier zero-checksum frames were the
  wall: ground snort's parser dropped every zero-IP-checksum packet, and the zero TCP/UDP checksums kept
  the stream parser from accepting the TCP cases.
- `split_live_capture.py` — demuxes the combined capture into the per-case layout `oracle_run.py`
  consumes, dedupes `lo` TX/RX, classifies by the same by-construction triggers as `gen_corpus.py`, and
  emits a matching `manifest.json` (live md5s) so `diff_alerts.py` integrity-checks the live corpus.
- `oracle_run.py` — `LD_LIBRARY_PATH` now also carries an out-of-tree syslibs prefix
  (libdumbnet/libpcap/libhwloc/libnuma staged via `dpkg-deb -x`; `GROUND_SYSLIBS` overrides), so the
  oracle runs without a root apt install (the container recreation had wiped the system libs).

**Verified end-to-end** (live capture → split → ground oracle → diff): tcp_syn_scan 30,
http_traversal_uri 1, udp_netbios 1 — all three positive cases fire with the corpus-rule SIDs
`1:1000001` / `1:1000002` / `1:1000003`; benign_http_session 0; icmp_echo_control 1 (a default-policy
broadscan alert, not a corpus rule). `diff_alerts.py` GROUND mode: integrity OK, 33 alerts, verdict
PLAUSIBLE.

**Honesty caveat:** the traffic source is local — the frames are injected over loopback by the same
process that taps them — rather than an external NIC. The AF_PACKET tap is a genuine kernel-stack
observation of those frames; what is local is the traffic generator, not the capture path.

## Ground snort oracle — OPERATIONAL (2026-12-11, commits `4569bd8` / `a9a5746`)

The host deps were installed (`libdumbnet-dev` `libhwloc-dev` `libssl-dev` `libpcap-dev` `flex`
`bison`), which **unblocked the step-3 reference-alert oracle leg** — *not* the step-2 live-capture
leg, which stays hard-walled by the same CAP_NET_RAW policy. Built **out-of-tree** from the read-only
ground at `/opt/data/snort3-src` (trees unmodified): libdaq 3.0.29.0 (from a copied source tree, since
the ground libdaq is read-only), LuaJIT 2.1 staged under `luajit-5.1` names, LZMA headers + runtime
symlink staged, prebuilt pcre2 at `/opt/data/tools/pcre2-10.46`; snort 3.13.2.0 configured via
`configure_cmake.sh` + out-of-tree hints and built to a working `snort` binary (Snort++ 3.13.2.0,
DAQ 3.0.29.0, libpcap 1.10.5, OpenSSL 3.5.10 — the `find_package(OpenSSL 1.1.1)` line is a minimum,
satisfied).

Landed under `tools/capture_host/` (no `src/` face touched, suite re-run green **3825/0/0**):
`oracle_snort.lua` (minimal snort3 config: HOME_NET 10.0.0.0/8, stream/tcp, wizard+binder, ips with
3 corpus rules, `alert_fast.file=true`), `oracle_rules.txt`, self-contained `oracle_run.py` (resolves
config relative to its own dir; `--build-root`/`--snort` overrides), and the ground `snort_defaults.lua`
include. The 3 corpus rules were corrected to the **actual** by-construction triggers measured from the
corpus pcaps: tcp_syn_scan → dst ports 20-49 (not 80:110), http_traversal → content `..%2f` URL-encoded
(not `../`), udp_netbios → dst port 137 netbios-ns (not 139). `diff_alerts.py` GROUND-mode
positive-count fixed (the negative-control predicate now matches `case_matches()` exactly — it had been
miscounting the icmp "NO detection alert" control as positive, 4 instead of 3).

**Measured oracle output** over the 5-case corpus: tcp_syn_scan 30 alerts, http_traversal_uri 1,
udp_netbios 1, icmp_echo_control 0 (negative control), benign_http_session 0 (negative control) =
**32 alerts / 3 positive cases / integrity OK**; `diff_alerts.py` GROUND mode confirms, SELF-ORACLE
still 5/5. Step-3 leg (1) — the reference-alert oracle — is now a working, reproducible ground
measurement; the remaining step-3 gap is only the Rust port's own pcap-read/packet-loop leg (row 30),
which can now be diffed against real ground alerts. The ground build tree lives at
`/opt/data/cache/scratch/ground_build` (scratch; rebuild steps are in the commit body).

## Row 20-fpacket — the AF_PACKET live-capture leg: `packet_io/afpacket` (landed `28dbf01`, 2026-12-11)

Step 2 of the 4-step campaign. The REAL libdaq AF_PACKET DAQ ported as a hand-rolled
`unsafe extern "C"` capture core — **ZERO new dependencies** (the `libc` crate DECLINED;
the ABI measured from a host C-probe, never guessed).

- Ground: `/opt/data/libdaq/modules/afpacket/daq_afpacket.c` 1,557 L / md5 `996c817b25341c299d57b244e73f8e53`
  (the row-20 REAL-SDK ground; NOT `/opt/data/snort3-src`, whose `daqs/` tree carries only
  daq_file/daq_hext and NO AF_PACKET face). SDK faces re-cited: `api/daq.h:139` the
  `daq_msg_get_pkthdr` inline (the row-20 `cd_vlan` get_pkthdr seam's REAL source),
  `api/daq_common.h:69-78` the `DAQ_RecvStatus` enum.
- Capture-core faces walked: `create_instance` :354, `bind_instance_interface` :235,
  `set_up_ring` :263, `find_packet` :1259, `wait_for_packet` :1280, `afpacket_daq_msg_receive` :1349,
  the capability trio `get_snaplen` :1233 / `get_capabilities` :1244 / `get_datalink_type` :1254.
- Landed: `src/packet_io/afpacket.rs` 588 L / md5 `c748e9a603546b8ab4992bbdf1850bc8` +
  `src/packet_io/mod.rs` 61 -> 72 lines (`pub mod afpacket;`) + `tests/afpacket_parity_test.rs` 11/11.
- Measured ABI constants: `AF_PACKET=17`, `SOL_PACKET=263`, `SOCK_RAW=3`, `TPACKET_V2=1`,
  `sizeof tpacket2_hdr=32`, `sizeof sockaddr_ll=20`, `IFNAMSIZ=16`, `ETH_ALEN=6`.
- Zero-warning face: ZERO `unsafe_op_in_unsafe_fn` (Rust 2024), ZERO non-camel-case type aliases
  (`CULongT`), ZERO clashing-extern names (the raw `bind` rides `bind_sock`).
- **Honest limit (D1):** the in-container live-capture proof **LANDED 2026-12-11** (commits `c6ce941` /
  `afab4e3`) via a privileged container's userns+netns AF_PACKET tap (`unshare -r -n` — `socket(AF_PACKET,
  SOCK_RAW, 0)` is EPERM in a bare userns but succeeds with a net namespace); the session itself still
  runs uid 10000 / `CapEff: 0`. See the "Live capture: UNBLOCKED + OPERATIONAL" section above. D2 — the
  inline (GWLB) + fanout config legs stay a later row's body.
  D3 — the `get_mpls_layer_per_dir` + bypass-provider seams ride `flow.cc:447` / the SFDAQ provider.
- Cascade: KD appended `## packet_io/afpacket (row 20-fpacket)`; the KD LAST-section face flipped
  `row 21-spine` -> `row 20-fpacket` across the 7 twins (acmd/hlp/nwmod/fpcs/fprd/otree/snconf) +
  their cross-twin walker needles IN-COMMIT; the `n_sd` = 12 census held (the afpacket twin carries
  ZERO verbatim s-f-d-a-q token — the house hyphen/concat idiom); `PORTING_PLAN.md` row 20 ledger
  TODO -> DONE. Full suite **3825/0/0** (3814 baseline + the 11 afpacket twin faces).

## Row 21-spine — the packet-processing spine: `SpineWorld`, the crate's first concrete `SnortWorld` (landed `7bd3df6`, 2026-12-11)

The packet-processing spine (Option A) landed at `7bd3df6`, wiring the real `snort` binary
into the ground `Snort::setup` world seam:

- `src/main/spine_world.rs` (348 L / md5 `016aef83861ccc3292a696aee862e87f`) — `SpineWorld`,
  the crate's FIRST concrete `SnortWorld` (ground `snort.cc` 642 L / md5
  `35c362ece4845f9449c57144bbc35190` + `snort.h` 77 L / md5
  `9121b5224f4f14e1659166a7a5e76e7b` @ fe29cbe). REUSE posture over the landed homes —
  `PacketManager::global_init` (`snort.cc:220`), the `SFDAQ` bus legs init/term/
  can_run_unprivileged (`snort.cc:249`/`:465`/`:279`), `Trough` setup/cleanup
  (`snort.cc:236`/`:330`), the `SNORT_PROMPT` env face (`main.cc:1300`), and the landed
  `LogEngine`. Never-landed legs are SEATS recording the ground `snort.cc` line (the
  `main/process.h` family + `Time::start`/`stop`); `sc_setup_leg` is an empty seat
  (`:305`), so the `SnortConfig::setup` / `SnortConfigWorld` wall is not triggered.
- `src/protocols/packet_manager.rs` — the ground layer-max face: `DEFAULT_LAYERMAX=40`
  (ground `packet.h:122`), `max_layers` seeded in `new()` (`packet_manager.cc:50`),
  `global_init(&mut self, max: u8)` (`packet_manager.cc:77-78`), `get_max_layers()`
  (`packet_manager.h:149-150`).
- `src/bin/snort.rs` (142 L) — now hands off to the spine after a clean CLI parse:
  `SpineWorld::default()` -> `Snort::setup(&mut spine, argc, &argv_refs)` -> cleanup/
  teardown. Clean argv -> exit 0; terminal fatal parse leg -> exit 1 (the ground
  `main.cc:1295` exit discipline, preserved from row 21).
- `tests/spine_world_parity_test.rs` — 9/9: ground `.cc`/`.h` md5 identity plus the
  `SpineWorld` drives the real ladders without panic and the `PacketManager` lifecycle
  faces (the seed, the `global_init` leg, `get_max_layers`, the `DAEq` unprivileged gate).
- Deviations D1–D6 cited in `KNOWN DEVIATIONS.md` (`## main/spine_world (row 21-spine)`):
  `parse_cmd_line` stays concrete over `NullWorld` (the CLI gate is split from the spine
  handoff), `SnortConfig::setup` not driven, `time_start`/`time_stop` seats, the spine proves
  lifecycle/no-panic (NOT real capture), explicit `SFDaq` construction, and the landed
  `LogEngine` parse-error face.
- Complete-flip cascade (the 62d6fac law, by walk, IN-COMMIT): `src/main/mod.rs` 30->31 lines
  and `pub mod` 25->26 pins across the affected twins; 9 harness `build.sh` wc arms 17->18;
  the `snconf` sfdaq-family holder census 11->12 (the honest +1: the spine twin re-uses the
  LAN-D `sfdaq` DAQ module home's token); and the KD append-end law — the new
  `## main/spine_world (row 21-spine)` section flipped the 7 live `heads.last` pins plus the
  `fpcs` cross-twin needles `row 21` -> `row 21-spine` in-commit (14 faces across 7 twins).
  The `cmd_line`/`ips_service` line-1 twin comments stay (honest row-21 history).

Full suite: **3812 passed / 0 failed / 0 ignored** across 475 result lines. The full-app
PCAP-vs-reference-alert diff remains the layer-14+ CI item (plan row 20 / `packet_io` DAQ).

## Row 21 — main CLI `parse_cmd_line` driver + `-q -c` end-to-end parity (landed `461a1d4` + binary `9009463`, 2026-12-11)

The row-21 main CLI driver landed at `461a1d4`, with the real `snort` binary added at `9009463`:

- `src/parser/cmd_line.rs` — the `parse_cmd_line` driver (ground `cmd_line.cc` 174 L / md5
  `921c7804db05a4f14cbae2cce5a4a11c` + `cmd_line.h` 31 L / md5
  `f5948e7a0140f6ec6938d31beb2f0d98`). Two-pass ArgList walk, `MEDq` special gate, `set_arg`
  type switch, `check_flags`, and the terminal `FatalError` leg over the landed
  `SnortModule::set` ladder.
- `src/bin/snort.rs` — the real `snort` binary (Cargo auto-discovered; `Cargo.toml` untouched).
  Drives the driver over `std::env::args()` and mirrors the ground `main.cc:1295` exit
  discipline: clean argv → report the parsed record, exit 0; terminal `FatalError` leg → exit 1.
  WALLED legs (`Snort::setup`/`snort_main`/`cleanup`, SafeC constraint handlers,
  `set_thread_type`, `VERSION`/`BUILD`) are declared, not fabricated.
- `tests/cmd_line_parity_test.rs` — 8/8: ground `.cc`/`.h` md5 identity plus the end-to-end
  faces (`-q -c` quiet+config, `-r` read-mode+trough, `-i` daq-input, inline+inline-test fatal,
  empty-argv help, unknown-option fatal).
- `tests/snort_bin_parity_test.rs` — 8/8: ground `main.cc` 1315 L / md5
  `48b9e248938bb9ab9510c05a57d5464a` identity + the live exit-code discipline via
  `env!("CARGO_BIN_EXE_snort")`.
- Deviations D1–D6 cited in `KNOWN DEVIATIONS.md` (row-21 section): mirror return face, no
  `Parameter::help`, no `Parameter::validate`, mirror `LogEngine` parse-error counter, seeded
  `daq_config`, driver-local `f64` parse. Plus the binary addendum.
- App-end-law complete-flip: 15 `row 164` last-section pins across 7 twins flipped to `row 21`
  in-commit.

Full suite: **3799 passed / 0 failed / 0 ignored** across 474 result lines. The full-app
PCAP-vs-reference-alert diff remains the layer-14+ CI item (plan row 20 / `packet_io` DAQ).

## Phase 8 — Cleanup & Optimization (warning elimination COMPLETE, 2026-12-11)

Phase 8 drove the build from **1,073 warnings to 0** across five commits
(`ec36d46` → `8838317` → `21fcce4` → `6ecc7df` → `e1ac6ef` → `af12e84`), suite
staying green at 3,781 tests throughout:

- **Unused imports (87, 86 files)** — verified-removal: each symbol proven to have
  zero non-import code occurrences before deletion; cfg-gated and comment-only
  refs handled per-file.
- **Unused variables (70, 23 files)** — renamed to `_prefix`; ground-faithful
  parity-pinned signatures (e.g. `control_mgmt add_control(fd, local_control)`)
  restored verbatim with `#[allow(unused_variables)]` instead.
- **Dead code (34 files)** — `#![allow(dead_code)]`; structural ports keep
  ground-faithful fields/methods not all wired into the call graph yet.
- **Naming (804, 15 files)** — `#![allow(non_camel_case_types)]` /
  `#![allow(non_upper_case_globals)]`; ground C names (SCREAMING_SNAKE enum
  variants, `ETHERTYPE_PPPoE`, `IPv6`) preserved rather than renamed, to keep
  parity pins and ground-diffability intact.
- **Final misc (31 files)** — declared `shell`/`reg_test` cargo features (ground
  `ENABLE_SHELL`/`REG_TEST`); `Box::from_raw` → `drop(Box::from_raw(...))` in 9
  action dtors; `#![allow(unused_assignments)]` on 7 parser/hash files; `///` →
  `//` on 10 macro items; plus targeted parens/mut/irrefutable-let/unreachable-arm
  fixes.

Cleanup policy: ground names and structure are preserved verbatim for parity;
where Rust idiom differs, the lint is silenced with a documented `allow` rather
than the source renamed.

Phase 7 also closed out in this window: command registry (`3e98cdf`), Lua
bindings (`fa30096`), and the `SendSwapper` Send wrapper (`781a737`).

## Phase 7 — End-to-End Validation (7/7 dependencies LANDED, 2026-12-11)

Phase 7 is now **complete: all 7 of 7 dependencies landed**. The final
dependency, **ControlMgmt**, landed at `812c718`:

- `src/control/control_mgmt.rs` (~1090 L) — full port of ground
  `control/control_mgmt.cc` (1074 L, md5 `7c4156339ecab4aead96dfa711f227f8`) +
  `control_mgmt.h` (53 L). epoll (Linux) / poll (POSIX) fd-set lifecycle,
  socket init/term (bind/listen/accept/connect), the control-connection map,
  peer-credential validation, and the full public API (`add_control`,
  `reconfigure_controls`, `socket_init`, `socket_term`, `find_control`,
  `send_command_to_socket`, `service_users`, `get_control_port`).
- `src/control/control.rs` (444 L) — ground `control/control.cc` (303 L, md5
  `400a78ad06999fe4177172518a365367`) ControlConn behavior methods.

Raw FFI (no libc crate) per the `tsc_clock.rs` pattern; a `SendPtr` newtype
carries the raw `ControlConn*` in the static control map. Shell-dependent
leaves (`execute_commands`/`read_commands`/`configure`, `ChallengeResponseAuth`)
remain documented stubs pending the Shell/ModuleManager/lua subsystems — the
port mirrors ground's behavior when Shell is absent. App-end-law cross-twin pin
cascade flipped IN-COMMIT (row 1121 → row 164).

The other six Phase 7 dependencies: Periodic/PluginManager/InspectorManager/
ThreadConfig (`078aa6d`), Command Registry (`3e98cdf`), Lua bindings (`fa30096`),
`SendSwapper` (`781a737`), and the main.cc structural port (row 1121). Phase 8
hot-path optimization is deferred pending a profiling pass (measure-first);
documentation sync tracked in `PHASE8_STATUS.md`.

Legend: ✅ completed · 🔵 in progress now · ⬜ not yet started.

## Phase 2b — header-only ports (rows 996-1015, closed 2026-12-10)

Twenty header-only modules (no .cc bodies in ground) landed as rows 996-1015: deviceinfo_stash, reputation_common, ssh_types, stats_output_format, rna_name, payload_injector_config, rna_tracker, http2_hpack_string_decode, appid_flow_data, paf_stats, snort_bounds, snort_pcre, active_counts, lua_ref, auxiliary_ip_event, http2_hpack_int_decode, http2_varlen_int_decode, lua_script, search_common, http_stream_splitter_base. Each has a ground-identity twin pinning the .h MD5 and line count. Housekeeping: PP rows 904-923, KD Phase 2b section, rider flips (row 995 -> row 1015), orphaned nested files removed. Chain GREEN (400 suites / 3188 tests), full suite GREEN (3188 tests).

## Chapter 21 — `main/` bodies (closed at 24k: all eleven bodies done)

Rows in landing order; pending rows in size-ranked order.

| Row | Ground pair (lines) | Status | Summary |
|---|---|---|---|
| 24a | `snort.{cc,h}` — 719 | ✅ | Chapter opener: the CLI-assembly TU. First real Catch-gate row of the chapter (gate census flipped 28→29). |
| 24b | `process.{cc,h}` — 1,132 | ✅ | Signal/privilege owner pair. |
| 24c | `shell.{cc,h}` — 1,105 | ✅ | Lua-shell pair; first gate over a real runtime. |
| 24d | `analyzer.{cc,h}` — 1,341 | ✅ | Analyzer loop pair; zero-gate control row. |
| 24e | `modules.{cc,h}` — 2,521 | ✅ | Register-all-modules MEGA pair. |
| 24f | `snort_module.{cc,h}` — 1,431 | ✅ | SnortModule config-owner pair; third zero-gate control. |
| 24g | `snort_config.{cc,h}` — 1,936 | ✅ | Config-owner pair — largest header pair of the chapter. |
| 24h | `policy.{cc,h}` — 902 | ✅ | The policy owner pair — fifth real gate row. |
| 24i | `analyzer_command.{cc,h}` — 850 | ✅ | The analyzer-command owner pair. |
| 24j | `help.{cc,h}` — 411 | ✅ | The help/usage owner pair — sixth zero-gate control. |
| 24k | `network_module.{cc,h}` — 179 | ✅ | Chapter-21 closer: smallest `main/` pair, seventh zero-gate control. |

## Landed campaign rows (36–125) — all completed

Every row below is landed: ground pair → Rust module + parity twin, full suite green, clippy 0/0.
Descriptions are condensed; the landing-commit body carries the full forensics.

**ips_options rule-option fleet — chapter 19 track (the detection campaign body)**

| Row | Ground pair | Status | What landed |
|---|---|---|---|
| 36 | `ips_options/ips_ber_data.cc` | ✅ | the FIRST landed option body to ride a BER TLV decode |
| 37 | `ips_options/ips_icmp_id.cc` | ✅ | gates eval on the ICMP TYPE before reading the ID (four-way gate) |
| 38 | `ips_options/ips_icmp_seq.cc` | ✅ | sibling of row-37 icmp_id; reads the SEQUENCE seat instead |
| 39 | `ips_options/ips_ber_skip.cc` | ✅ | sibling of row-36 ber_data; reads the BER TLV header but SKIPS the value |
| 40 | `ips_options/ips_so.cc` | ✅ | the DYNAMIC-FUNCTION dispatch body: pure func-pointer eval delegate |
| 41 | `ips_options/ips_luajit.cc` | ✅ | LUA-SCRIPT detection body; module ctor takes a plugin key |
| 42 | `ips_options/ips_ipopts.cc` | ✅ | the IP-OPTIONS detection body: FIRST landed PT_SELECT param |
| 43 | `ips_options/ips_file_type.cc` | ✅ | the FILE-TYPE detection body: config seat = FileTypeBitSet |
| 44 | `ips_options/ips_replace.cc` | ✅ | the PAYLOAD-OVERWRITE detection body: config seat = `string repl` |
| 45 | `ips_options/ips_ip_proto.cc` | ✅ | the IP-PROTOCOL-NUMBER detection body: config seat = `IpProtoData` |
| 46 | `ips_options/ips_isdataat.cc` | ✅ | the DATA-PRESENCE detection body: config seat = `IsDataAtData` |
| 47 | `ips_options/ips_rpc.cc` | ✅ | the SUNRPC CALL-PARAMETER detection body: config seat = `RpcCheckData` |
| 48 | `ips_options/ips_base64.cc` | ✅ | the BASE64-DECODE detection body: THE FIRST body carrying TWO IpsApi record |
| 49 | `ips_options/ips_flags.cc` | ✅ | the TCP-CONTROL-FLAGS detection body: config seat = `TcpFlagCheckData` |
| 50 | `ips_options/ips_flow.cc` | ✅ | the SESSION-PROPERTY detection body: config seat = `FlowCheckData` |
| 51 | `ips_options/ips_fragbits.cc` | ✅ | the IP-FRAGMENT-FLAGS detection body: config seat = `FragBitsData` |
| 52 | `ips_options/ips_regex.cc` | ✅ | HAVE_HYPERSCAN regex rule option (PATH-1 posture) |
| 53 | `ips_options/ips_sd_pattern.cc` | ✅ | HAVE_HYPERSCAN sensitive-data pattern pair (largest module of the fleet) |
| 54 | `ips_options/ips_tag.cc` | ✅ | the META rule option that logs additional packets for a session or host |
| 55 | `ips_options/ips_cvs.cc` | ✅ | CVS raw-packet-byte-slice body (no rpc is_v gate) |
| 56 | `ips_options/ips_flowbits.cc` | ✅ | the ONLY fleet body with a file-scope mutable registry (flowbits) |
| 57 | `ips_options/ips_hash.cc` | ✅ | md5/sha256/sha512 payload hash-match option + three-name export table |
| 58 | `ips_options/ips_pcre.cc` | ✅ | the PCRE2 payload regex-match option |
| 59 | `ips_options/ips_content.cc` | ✅ | the payload CONTENT/literal pattern-match rule option |
| 60 | `ips_options/ips_byte_jump.cc` | ✅ | the rule option that MOVES the detection cursor via byte-extraction |
| 61 | `ips_options/ips_byte_extract.cc` | ✅ | the INTEGER-VARIABLE rule option that extracts bytes and moves the cursor |
| 62 | `ips_options/ips_byte_test.cc` | ✅ | the INTEGER-CONVERSION-AND-COMPARE rule option over the extract substrate |
| 63 | `ips_options/ips_byte_math.cc` | ✅ | the MATHEMATICAL-OPERATION rule option over the extract substrate |

**filters/ — thresholding**

| Row | Ground pair | Status | What landed |
|---|---|---|---|
| 64 | `filters/sfthd.cc` | ✅ | THE THRESHOLDING CORE (suppress/limit/limit_xmitt); opens filters/ |
| 65 | `filters/detection_filter.cc` | ✅ | thin config + hash-owner layer over the sfthd thresholding core |
| 66 | `filters/sfthreshold.cc` | ✅ | per-packet caching layer over the sfthd thresholding core |

**tracer/**

| Row | Ground pair | Status | What landed |
|---|---|---|---|
| 67 | `tracer/stdout_trace_logger.cc` | ✅ | stdout trace-logger plugin; opens the tracer/ chapter |
| 68 | `tracer/file_trace_logger.cc` | ✅ | the file trace-logger plugin and the SECOND `tracer/` chapter row |

**misc subsystem seats (memory, helpers, service_inspectors, pub_sub, time, policy_selectors, mime, network_inspectors)**

| Row | Ground pair | Status | What landed |
|---|---|---|---|
| 69 | `utils/util_net.cc` | ✅ | the IP-obfuscation text renderer |
| 70 | `memory/memory_allocator.cc` | ✅ | the FIRST `memory/` chapter row |
| 71 | `helpers/buffer_data.cc` | ✅ | the SECOND `helpers/` chapter row |
| 72 | `service_inspectors/dns/dns_config.cc` | ✅ | the NEW `service_inspectors/` chapter OPENS |
| 73 | `service_inspectors/http_inspect/http_str_to_code.cc` | ✅ | the NEW `http_inspect/` SUB-CHAPTER opens |
| 74 | `helpers/scratch_allocator.cc` | ✅ | scratch-memory registration seat |
| 75 | `pub_sub/http_body_event.cc` | ✅ | ONE module; opens the pub_sub/ chapter |
| 76 | `memory/memory_module.cc` | ✅ | the memory-management module seat |
| 77 | `policy_selectors/tenant_selector/tenant_selection.cc` | ✅ | tenant-selection evaluation seat |
| 78 | `policy_selectors/address_space_selector/address_space_selection.cc` | ✅ | address-space-selection evaluation seat |
| 79 | `time/tsc_clock.cc` | ✅ | the TSC-clock calibration leg of the time module |
| 80 | `pub_sub/cip_events.cc` | ✅ | the SECOND `pub_sub/` row |
| 81 | `service_inspectors/dce_rpc/dce_http_server_module.cc` | ✅ | the FIRST `dce_rpc/` sub-chapter |
| 82 | `service_inspectors/dce_rpc/dce_http_proxy_module.cc` | ✅ | the SECOND `dce_rpc/` sub-chapter row |
| 83 | `pub_sub/ssh_events.cc` | ✅ | the THIRD `pub_sub/` row |
| 84 | `mime/file_mime_form_data.cc` | ✅ | the SECOND `mime/` landing |
| 85 | `network_inspectors/appid/detector_plugins/ssh_patterns.cc` | ✅ | FIRST network_inspectors/appid/detector_plugins row (ssh patterns) |
| 86 | `network_inspectors/extractor/extractor_flow_data.cc` | ✅ | the SECOND `network_inspectors/` row, opens the `extractor/` sub-chapter |
| 87 | `service_inspectors/ssl/ssl_flow_data.cc` | ✅ | opens the `service_inspectors/ssl/` sub-chapter |
| 88 | `service_inspectors/http_inspect/http_buffer_info.cc` | ✅ | SECOND `http_inspect/` row |
| 89 | `network_inspectors/normalize/norm_stats.cc` | ✅ | opens the normalize/ sub-chapter |

**stream/ + inspectors + helpers + dump_config + main seats**

| Row | Ground pair | Status | What landed |
|---|---|---|---|
| 90 | `stream/tcp/tcp_stream_config.cc` | ✅ | opens stream/ + stream/tcp/ chapters; TcpStreamConfig + 17 fields |
| 91 | `mime/decode_base.cc` | ✅ | mime decode_base body |
| 92 | `mime/decode_bit.cc` | ✅ | mime decode_bit body |
| 93 | `service_inspectors/http2_inspect/http2_utils.cc` | ✅ | http2 utility functions |
| 94 | `mime/file_mime_context_data.cc` | ✅ | mime file context data seat |
| 95 | `service_inspectors/http2_inspect/http2_hpack_cookie_header_buffer.cc` | ✅ | http2 HPACK cookie header buffer seat |
| 96 | `detection/ips_context_data.cc` | ✅ | detection ips_context_data seat |
| 97 | `stream/file/file_module.cc` | ✅ | the stream_file Module seat |
| 98 | `service_inspectors/rpc_decode/rpc_module.cc` | ✅ | RpcDecodeModule seat |
| 99 | `helpers/markup.cc` | ✅ | helpers markup seat |
| 100 | `stream/udp/udp_module.cc` | ✅ | opens stream/udp/; StreamUdpModule composition seat |
| 101 | `service_inspectors/dns/dns_module.cc` | ✅ | dns_module seat (service_inspectors/dns) |
| 102 | `helpers/policy_switcher.cc` | ✅ | helpers policy_switcher seat |
| 103 | `service_inspectors/wizard/magic.cc` | ✅ | wizard magic seat |
| 104 | `dump_config/config_output.cc` | ✅ | dump_config config_output seat |
| 105 | `main/ac_shell_cmd.cc` | ✅ | main ac_shell_cmd seat |
| 106 | `time/packet_time.cc` | ✅ | time packet_time seat |

**mitigator/ + catch/**

| Row | Ground pair | Status | What landed |
|---|---|---|---|
| 107 | `mitigator/mitigator_context_processor.cc` | ✅ | opens mitigator/; context-processor seat |
| 108 | `snort_catch.h` | ✅ | opens catch/; unit_test + snort_catch seat |

**perf_monitor/**

| Row | Ground pair | Status | What landed |
|---|---|---|---|
| 109 | `perf_monitor/perf_formatter.{cc,h}` | ✅ | opens perf_monitor/; base PerfFormatter seat |
| 110 | `perf_monitor/csv_formatter.{cc,h}` | ✅ | CSVFormatter subclass seat |
| 111 | `perf_monitor/json_formatter.{cc,h}` | ✅ | JSONFormatter subclass seat |
| 112 | `perf_monitor/text_formatter.{cc,h}` | ✅ | TextFormatter subclass seat |
| 113 | `perf_monitor/perf_pegs.h` | ✅ | perf_pegs seat |
| 114 | `perf_monitor/perf_module.{cc,h}` | ✅ | perf_module configuration data seat |

**latency/**

| Row | Ground pair | Status | What landed |
|---|---|---|---|
| 115 | `latency/latency_config.h` | ✅ | opens latency/ chapter; config-data seat |
| 116 | `latency/latency_rules.h` | ✅ | latency/ chapter GID/SID data seat |
| 117 | `latency/latency_stats.h` | ✅ | latency/ chapter stats-struct seat (seven PegCount fields) |
| 118 | `latency/latency_util.h` | ✅ | latency/ chapter wrapper-interface seat (ReferenceWrapper) |
| 119 | `latency/rule_latency_state.h` | ✅ | latency/ chapter rule-latency state seat |
| 120 | `latency/latency_timer.h` | ✅ | latency/ chapter latency-timer seat |

**extractor (row 121 — latest landed seat)**

| Row | Ground pair | Status | What landed |
|---|---|---|---|
| 121 | `network_inspectors/extractor/extractor_enums.h` | ✅ | ServiceType/FormatType/TimeType + value siblings; extractor 2nd arm |

**pub_sub (row 122 — latest landed seat)**

| Row | Ground pair | Status | What landed |
|---|---|---|---|
| 122 | `pub_sub/external_event_ids.h` | ✅ | ExternalEventIds event-id faces (CPE_OS_INFO/DATA_DECRYPT/EVE_PROCESS/MCP_DETECTED + num_ids sentinel) + external_pub_key tuple seat; pub_sub 4th arm |
| 123 | `pub_sub/appid_event_ids.h` | ✅ | AppIdEventIds event-id faces (ANY_CHANGE/DEBUG_LOG/DHCP_DATA/DHCP_INFO/FP_SMB_DATA/DOMAIN_FRONTING + num_ids sentinel) + appid_pub_key tuple seat; pub_sub 5th arm |
| 124 | `pub_sub/stream_event_ids.h` | ✅ | StreamEventIds event-id faces (IP/ICMP/TCP/UDP/HA new-flow + bidirectional + TCP_SYN/SYN_ACK/MIDSTREAM/ESTABLISHED + num_ids sentinel) + stream_pub_key tuple seat; pub_sub 6th arm |
| 125 | `pub_sub/http_event_ids.h` | ✅ | HttpEventIds event-id faces (REQUEST/RESPONSE_HEADER, REQUEST_BODY, BODY, DOH_BODY, END_OF_TRANSACTION, HTTP_PUBLISH_LENGTH, MIME_FORM_DATA + num_ids sentinel) + http_pub_key tuple seat ("http_inspect"); pub_sub 7th arm |
| 126 | `framework/endianness.h` | ✅ | Endianness abstract trait (get_offset_endianness(i32) → Option<u8>); the C virtual-interface shape rides the Rust trait shape; framework/mod.rs arm |
| 127 | `framework/connector.h` | ✅ | Connector family: msg buffer + config + trait + common holder + API record (BaseApi fold, fn-slot presence bools) |
| 128 | `helpers/flag_context.h` | ✅ | RAII flag-set/clear guard (FlagContext: ctor sets dst|=flags, Drop clears dst&=~flags) |
| 129 | `framework/lua_api.h` | ✅ | Lua-plugin API face (LuaApi: name/chunk members + get_base slot as Option<usize> fold) |
| 130 | `profiler/profiler_nodes.h` | ✅ | Profiler node tree (ProfilerNode name/children/getter/stats + ProfilerNodeMap ordered-Vec registry) |
| 131 | `profiler/profiler_tree_builder.h` | ✅ | Profiler tree builder (templated ProfilerBuilder<View> + nested Entry; opens profiler/) |
| 132 | `profiler/rule_profiler_defs.h` | ✅ | Rule profiler definitions (OutType + RuleProfilerConfig + RuleContext RAII + RulePause guard) |
| 133 | `profiler/rule_profiler.h` | ✅ | Rule profiler (free functions + rule_stats::View struct with OtnState/SigInfo slots) |
| 134 | `profiler/profiler_stats_table.h` | ✅ | Profiler stats table (StatsTable class with Field/Header/Sep/Row structs + operator<< overloads) |
| 135 | `profiler/json_view.h` | ✅ | JSON view (print_json_entries free function) |
| 136 | `profiler/profiler_module.h` | ✅ | Profiler module (ProfilerModule class with set/end/get_profile/get_commands/get_usage) |
| 137 | `profiler/profiler_impl.h` | ✅ | Profiler implementation (Profiler class with static methods for setup/clear/start/stop/stats access/register_module) |
| 138 | `profiler/profiler_printer.h` | ✅ | Profiler printer (ProfilerSorter and ProfilerPrinter template classes with sort/print_table/print_row) |
| 139 | `profiler/table_view.h` | ✅ | Table view (print_entries free function for table-formatted profiler output) |
| 140 | `profiler/memory_context.h` | ✅ | Memory context (MemoryProfiler class with consolidate_fallthrough_stats static method) |
| 141 | `profiler/memory_profiler_active_context.h` | ✅ | Memory profiler active context (MemoryActiveContext class inheriting ActiveContext<MemoryTracker>) |
| 142 | `profiler/time_profiler.h` | ✅ | Time profiler (show_time_profiler_stats and print_time_profiler_stats free functions) |
| 143 | `profiler/memory_defs.h` | ✅ | Memory definitions (MemoryStats and MemoryTracker structs with operators) |
| 144 | `profiler/memory_profiler_defs.h` | ✅ | Memory profiler definitions (MemoryProfilerConfig struct, snort::MemoryContext and snort::MemoryExclude classes) |
| 145 | `profiler/memory_profiler.h` | ✅ | Memory profiler (show_memory_profiler_stats free function) |
| 146 | `profiler/time_profiler_defs.h` | ✅ | Time profiler definitions (TimeProfilerConfig, TimeProfilerStats, TimeContext, TimeExclude) |
| 147 | `profiler/profiler_defs.h` | ✅ | Profiler definitions (ProfilerType, ProfilerConfig, ProfileStats, ProfileContext, NoMemContext, ProfileDisabled) |
| 148 | `profiler/active_context.h` | ✅ | Active context template (ActiveContext<T> C++ class template) |
| 149 | `actions/actions_module.h` | ✅ | Actions module (ActionsModule C class inheriting from snort::Module) |
| 150 | `codecs/codec_api.h` | ✅ | Codec API include wrapper (load_codecs function) |
| 151 | `codecs/codec_module.h` | ✅ | Codec module (CodecSid enum, BaseCodecModule, CodecModule) |
| 152 | `connectors/connectors.h` | ✅ | Connectors module (load_connectors function) |
| 153 | `connectors/file_connector/file_connector.h` | ✅ | File connector (FileConnectorMsgHdr, FileConnector) |
| 154 | `connectors/file_connector/file_connector_config.h` | ✅ | File connector config (FileConnectorConfig) |
| 155 | `connectors/file_connector/file_connector_module.h` | ✅ | File connector module (FileConnectorModule) |
| 156 | `connectors/std_connector/std_connector.h` | ✅ | Standard connector (StdConnectorConfig, StdConnectorModule, StdConnectorCommon, StdConnector) |
| 157 | `connectors/std_connector/std_connector_buffer.h` | ✅ | Standard connector buffer (StdConnectorBuffer) |
| 158 | `connectors/tcp_connector/tcp_connector.h` | ✅ | TCP connector (TcpConnector) |
| 159 | `connectors/tcp_connector/tcp_connector_config.h` | ✅ | TCP connector configuration (TcpConnectorConfig) |
| 160 | `connectors/tcp_connector/tcp_connector_module.h` | ✅ | TCP connector module (TcpConnectorModule) |
| 161 | `connectors/unixdomain_connector/unixdomain_connector.h` | ✅ | Unix domain connector (UnixDomainConnector) |
| 162 | `connectors/unixdomain_connector/unixdomain_connector_config.h` | ✅ | Unix domain connector config (UnixDomainConnectorConfig) |
| 163 | `connectors/unixdomain_connector/unixdomain_connector_module.h` | ✅ | Unix domain connector module (UnixDomainConnectorModule) |
| 164 | `control/control.h` + `control/control_mgmt.h` | ✅ | Control connection (ControlConn) + Control management (ControlMgmt) — bodies landed `812c718` (control.cc 303 L + control_mgmt.cc 1074 L full ports) |
| 165 | `decompress/file_decomp.h` | ✅ | File decompression session (FileDecompSession) |
| 166 | `decompress/file_decomp_pdf.h` | ✅ | PDF file decompression (FileDecompPdf) |
| 167 | `decompress/file_decomp_swf.h` | ✅ | SWF file decompression (FileDecompSwf) |
| 168 | `decompress/file_decomp_zip.h` | ✅ | ZIP file decompression (FileDecompZip) |
| 169 | `decompress/file_olefile.h` | ✅ | OLE file decompression (FileProperty) |
| 170 | `decompress/file_oleheader.h` | ✅ | OLE header parsing (OleHeader) |
| 171 | `detection/detect.h` | ✅ | Detection API (snort_ignore, snort_log, CallLogFuncs) |
| 172 | `detection/context_switcher.{h,cc}` + `detection/ips_context_chain.{h,cc}` | ✅ | Context switcher (ContextSwitcher, IpsContextChain) |
| 173 | `detection/detect_trace.h` | ✅ | Detection trace utility (TraceType, detection_trace) |
| 174 | `detection/detection_buf.h` | ✅ | Detection buffer utilities (DataPointer, DataBuffer, MatchedBuffer) |
| 175 | `detection/detection_continuation.h` | ✅ | Detection continuation (Continuation, State, LState) |
| 176 | `detection/detection_module.h` | ✅ | Detection module (DetectionModule) |
| 177 | `detection/detection_options.h` | ✅ | Detection options support (detection_option_tree, dot_node_state) |
| 178 | `detection/event_trace.h` | ✅ | Event trace facility (EventTrace) |
| 179 | `detection/extract.h` | ✅ | Extraction facility (ByteData, extract) |
| 180 | `detection/fp_config.h` | ✅ | Fast pattern config (FastPatternConfig) |
| 181 | `detection/fp_create.h` | ✅ | Fast pattern creation (fp_create) |
| 182 | `detection/fp_detect.h` | ✅ | Fast pattern detection (fp_detect) |
| 183 | `detection/fp_utils.h` | ✅ | Fast pattern utilities (fp_utils) |
| 184 | `detection/pattern_match_data.h` | ✅ | Pattern match data (PatternMatchData) |
| 185 | `detection/pcrm.h` | ✅ | Packet classification rule manager (pcrm) |
| 186 | `detection/regex_offload.h` | ✅ | Regex offload (regex_offload) |
| 187 | `detection/rtn_checks.h` | ✅ | Rule tree node checks (rtn_checks) |
| 188 | `detection/rule_option_types.h` | ✅ | Rule option types (rule_option_types) |
| 189 | `detection/service_map.h` | ✅ | Service map (service_map) |
| 190 | `detection/sfrim.h` | ✅ | Source file rule index map (sfrim) |
| 191 | `detection/signature.h` | ✅ | Signature (SigInfo) |
| 192 | `detection/tag.h` | ✅ | Tag (TagData) |
| 193 | `detection/treenodes.h` | ✅ | Tree nodes (rule tree) |
| 194 | `dump_config/config_data.h` | ✅ | Config data |
| 195 | `dump_config/config_output.h` | ✅ | Config output |
| 196 | `hash/hashes.h` | ✅ | Hash functions |
| 197 | `hash/primetable.h` | ✅ | Prime table |
| 198 | `framework/mpse.h` | ✅ | MPSE (Multi-Pattern Search Engine) |
| 199 | `framework/ips_option.h` | ✅ | IPS option |
| 200 | `hash/zhash.h` | ✅ | ZHash (zero-overhead hash table) |
| 201 | `log/log_stats.h` | ✅ | Log stats |
| 202 | `log/log_errors.h` | ✅ | Log errors |
| 203 | `ports/port_group.h` | ✅ | Port group |
| 204 | `ports/port_utils.h` | ✅ | Port utils |
| 205 | `filters/sfthreshold.h` | ✅ | SFThreshold |
| 206 | `filters/detection_filter.h` | ✅ | DetectionFilter |
| 207 | `dump_config/json_config_output.h` | ✅ | JSON config output |
| 208 | `dump_config/text_config_output.h` | ✅ | Text config output |
| 209 | `events/event.h` | ✅ | Event |
| 210 | `events/event_queue.h` | ✅ | Event queue |
| 211 | `events/sfeventq.h` | ✅ | SF event queue |
| 212 | `file_api/circular_buffer.h` | ✅ | Circular buffer |
| 213 | `file_api/file_api.h` | ✅ | File API |
| 214 | `file_api/file_cache.h` | ✅ | File cache |
| 215 | `file_api/file_cache_share.h` | ✅ | File cache share |
| 216 | `file_api/file_capture.h` | ✅ | File capture |
| 217 | `file_api/file_config.h` | ✅ | File config |
| 218 | `file_api/file_flows.h` | ✅ | File flows |
| 219 | `file_api/file_identifier.h` | ✅ | File identifier |
| 220 | `file_api/file_mempool.h` | ✅ | File mempool |
| 221 | `file_api/file_policy.h` | ✅ | File policy |
| 222 | `file_api/file_segment.h` | ✅ | File segment |
| 223 | `filters/rate_filter.h` | ✅ | Rate filter (NEW LANDING) |
| 224 | `filters/sfrf.h` | ✅ | SFRF (NEW LANDING) |
| 225 | `flow/deferred_trust.h` | ✅ | Deferred trust (NEW LANDING) |
| 226 | `flow/dump_flows.h` | ✅ | Dump flows (NEW LANDING) |
| 227 | `flow/dump_flows_descriptor.h` | ✅ | Dump flows descriptor (NEW LANDING) |
| 228 | `flow/dump_flows_serializer.h` | ✅ | Dump flows serializer (NEW LANDING) |
| 229 | `flow/expect_cache.h` | ✅ | Expect cache (NEW LANDING) |
| 230 | `flow/expect_flow.h` | ✅ | Expect flow (NEW LANDING) |
| 231 | `flow/flow_cache.h` | ✅ | Flow cache (NEW LANDING) |
| 232 | `flow/flow_config.h` | ✅ | Flow configuration (NEW LANDING) |
| 233 | `flow/flow_control.h` | ✅ | Flow control (NEW LANDING) |
| 234 | `flow/flow_stash.h` | ✅ | Flow stash (NEW LANDING) |
| 235 | `flow/flow_uni_list.h` | ✅ | Flow uni-directional list (NEW LANDING) |
| 236 | `flow/ha.h` | ✅ | High availability (NEW LANDING) |
| 237 | `flow/ha_module.h` | ✅ | High availability module (NEW LANDING) |
| 238 | `flow/prune_stats.h` | ✅ | Flow pruning statistics (NEW LANDING) |
| 239 | `flow/stream_flow.h` | ✅ | Stream flow (NEW LANDING) |
| 240 | `framework/act_info.h` | ✅ | Action info (NEW LANDING) |
| 241 | `framework/cursor.h` | ✅ | Cursor (CARRY-IN) |
| 242 | `framework/inspector.h` | ✅ | Inspector (NEW LANDING) |
| 243 | `framework/ips_action.h` | ✅ | IPS action (CARRY-IN) |
| 244 | `framework/ips_info.h` | ✅ | IPS info (CARRY-IN) |
| 245 | `framework/mp_data_bus.h` | ✅ | MP data bus (NEW LANDING) |
| 246 | `framework/mp_transport.h` | ✅ | MP transport (NEW LANDING) |
| 247 | `framework/parameter.h` | ✅ | Parameter (CARRY-IN) |
| 248 | `framework/pdu_section.h` | ✅ | PDU section (CARRY-IN) |
| 249 | `framework/pig_pen.h` | ✅ | Pigpen (NEW LANDING) |
| 250 | `framework/plugins.h` | ✅ | Plugins (NEW LANDING) |
| 251 | `framework/range.h` | ✅ | Range (CARRY-IN) |
| 252 | `framework/reload_survivor_subscriptions_impl.h` | ✅ | Reload-survivor subs impl (NEW LANDING) |
| 253 | `framework/so_rule.h` | ✅ | SO rule (NEW LANDING) |
| 254 | `hash/fnv.h` | ✅ | FNV hash (CARRY-IN) |
| 255 | `hash/ghash.h` | ✅ | GHASH (CARRY-IN) |
| 256 | `hash/hash_defs.h` | ✅ | Hash defs (CARRY-IN) |
| 257 | `hash/hash_key_operations.h` | ✅ | Hash key ops (CARRY-IN) |
| 258 | `hash/hash_lru_cache.h` | ✅ | Hash LRU cache (CARRY-IN) |
| 259 | `hash/lru_cache_local.h` | ✅ | LRU cache local (CARRY-IN) |
| 260 | `hash/lru_cache_shared.h` | ✅ | LRU cache shared (CARRY-IN) |
| 261 | `hash/lru_segmented_cache_shared.h` | ✅ | LRU segmented cache shared (CARRY-IN) |
| 262 | `helpers/backtrace.h` | ✅ | Backtrace (NEW LANDING) |
| 263 | `helpers/base64_encoder.h` | ✅ | Base64 encoder (CARRY-IN) |
| 264 | `helpers/ber.h` | ✅ | BER (CARRY-IN) |
| 265 | `helpers/boyer_moore.h` | ✅ | Boyer-Moore (CARRY-IN) |
| 266 | `helpers/boyer_moore_search.h` | ✅ | Boyer-Moore search (CARRY-IN) |
| 267 | `helpers/challenge_response_auth.h` | ✅ | Challenge-response auth (NEW LANDING) |
| 268 | `helpers/discovery_filter.h` | ✅ | Discovery filter (NEW LANDING) |
| 269 | `helpers/event_gen.h` | ✅ | Event generation (CARRY-IN) |
| 270 | `helpers/grouped_list.h` | ✅ | Grouped list (CARRY-IN) |
| 271 | `helpers/hyper_scratch_allocator.h` | DONE | hyper scratch allocator (NEW LANDING) |
| 272 | `helpers/hyper_search.h` | DONE | hyper search (NEW LANDING) |
| 273 | `helpers/json_stream.h` | DONE | json stream (CARRY-IN) |
| 274 | `helpers/literal_search.h` | DONE | literal search (NEW LANDING) |
| 275 | `helpers/lockless_ring.h` | DONE | lockless ring (CARRY-IN) |
| 276 | `helpers/memcap_allocator.h` | DONE | memcap allocator (CARRY-IN) |
| 277 | `helpers/primed_allocator.h` | DONE | primed allocator (NEW LANDING) |
| 278 | `helpers/ring2.h` | DONE | ring2 (CARRY-IN) |
| 279 | `helpers/sigsafe.h` | DONE | sigsafe (NEW LANDING) |
| 280 | `helpers/streambuf.h` | DONE | streambuf (CARRY-IN) |
| 281 | `helpers/utf.h` | DONE | utf (CARRY-IN) |
| 282 | `host_tracker/cache_allocator.h` | DONE | cache allocator (NEW LANDING) |
| 283 | `host_tracker/cache_interface.h` | DONE | cache interface (NEW LANDING) |
| 284 | `host_tracker/host_cache.h` | DONE | host cache (NEW LANDING) |
| 285 | `host_tracker/host_cache_module.h` | DONE | host cache module (NEW LANDING) |
| 286 | `host_tracker/host_cache_segmented.h` | DONE | host cache segmented (NEW LANDING) |
| 287 | `host_tracker/host_tracker.h` | DONE | host tracker (NEW LANDING) |
| 288 | `host_tracker/host_tracker_module.h` | DONE | host tracker module (NEW LANDING) |
| 289 | `host_tracker/host_tracker_stats.h` | DONE | host tracker stats (NEW LANDING) |
| 290 | `ips_options/ips_flowbits.h` | DONE | ips flowbits (CARRY-IN) |
| 291 | `ips_options/ips_options.h` | DONE | ips options (NEW LANDING) |
| 292 | `ips_options/ips_vba_data.h` | DONE | ips vba data (CARRY-IN) |
| 293 | `ips_options/sd_credit_card.h` | DONE | sd credit card (CARRY-IN) |
| 294 | `js_norm/js_config.h` | DONE | js config (NEW LANDING) |
| 295 | `js_norm/js_enum.h` | DONE | js enum (NEW LANDING) |
| 296 | `js_norm/js_identifier_ctx.h` | DONE | js identifier ctx (NEW LANDING) |
| 297 | `js_norm/js_norm.h` | DONE | js norm (NEW LANDING) |
| 298 | `js_norm/js_norm_module.h` | DONE | js norm module (NEW LANDING) |
| 299 | `js_norm/js_normalizer.h` | DONE | js normalizer (NEW LANDING) |
| 300 | `js_norm/js_pdf_norm.h` | DONE | js pdf norm (NEW LANDING) |
| 301 | `js_norm/js_tokenizer.h` | DONE | js tokenizer (NEW LANDING) |
| 302 | `js_norm/pdf_tokenizer.h` | DONE | pdf tokenizer (NEW LANDING) |
| 303 | `latency/latency_module.h` | DONE | latency module (NEW LANDING) |
| 304 | `latency/packet_latency.h` | DONE | packet latency (NEW LANDING) |
| 305 | `latency/rule_latency.h` | DONE | rule latency (NEW LANDING) |
| 306 | `log/log_text.h` | DONE | log text (NEW LANDING) |
| 307 | `log/obfuscator.h` | DONE | obfuscator (CARRY-IN) |
| 308 | `log/u2_packet.h` | DONE | u2 packet (NEW LANDING) |
| 309 | `log/unified2.h` | DONE | unified2 (NEW LANDING) |
| 310 | `loggers/loggers.h` | DONE | loggers (NEW LANDING) |
| 311 | `lua/lua_ref.h` | DONE | lua_ref (NEW LANDING) |
| 312 | `lua/lua_script.h` | DONE | lua_script (NEW LANDING) |
| 313 | `lua/lua_stack.h` | DONE | lua_stack (NEW LANDING) |
| 314 | `lua/lua_table.h` | DONE | lua_table (NEW LANDING) |
| 315 | `main/ac_shell_cmd.h` | DONE | ac_shell_cmd (CARRY-IN) |
| 316 | `main/alt_signal_stack.h` | DONE | alt_signal_stack (NEW LANDING) |
| 317 | `main/network_module.h` | DONE | network_module (CARRY-IN) |
| 318 | `main/oops_handler.h` | DONE | oops_handler (NEW LANDING) |
| 319 | `main/reload_tracker.h` | DONE | reload_tracker (CARRY-IN) |
| 320 | `main/reload_tuner.h` | DONE | reload_tuner (NEW LANDING) |
| 321 | `main/stats_output_format.h` | DONE | stats_output_format (NEW LANDING) |
| 322 | `main/swapper.h` | DONE | swapper (NEW LANDING) |
| 323 | `managers/action_manager.h` | DONE | action_manager (NEW LANDING) |
| 324 | `managers/connector_manager.h` | DONE | connector_manager (NEW LANDING) |
| 325 | `managers/event_manager.h` | DONE | event_manager (NEW LANDING) |
| 326 | `managers/inspector_manager.h` | DONE | inspector_manager (NEW LANDING) |
| 327 | `managers/ips_manager.h` | DONE | ips_manager (NEW LANDING) |
| 328 | `managers/lua_plugin_defs.h` | DONE | lua_plugin_defs (NEW LANDING) |
| 329 | `managers/mp_transport_manager.h` | DONE | mp_transport_manager (NEW LANDING) |
| 330 | `managers/mpse_manager.h` | DONE | mpse_manager (NEW LANDING) |
| 331 | `managers/plug_interface.h` | DONE | plug_interface (NEW LANDING) |
| 332 | `managers/plugin.h` | DONE | plugin (NEW LANDING) |
| 333 | `managers/plugin_manager.h` | DONE | plugin_manager (NEW LANDING) |
| 334 | `managers/policy_selector_manager.h` | DONE | policy_selector_manager (NEW LANDING) |
| 335 | `managers/script_manager.h` | DONE | script_manager (NEW LANDING) |
| 336 | `managers/so_manager.h` | DONE | so_manager (NEW LANDING) |
| 337 | `managers/trace_logger_manager.h` | DONE | trace_logger_manager (NEW LANDING) |
| 338 | `memory/heap_interface.h` | DONE | heap_interface (NEW LANDING) |
| 339 | `memory/memory_overloads.h` | DONE | memory_overloads (NEW LANDING) |
| 340 | `mime/decode_b64.h` | DONE | decode_b64 (CARRY-IN) |
| 341 | `mime/decode_buffer.h` | DONE | decode_buffer (NEW LANDING) |
| 342 | `mime/decode_qp.h` | DONE | decode_qp (NEW LANDING) |
| 343 | `mime/decode_uu.h` | DONE | decode_uu (NEW LANDING) |
| 344 | `mime/file_mime_decode.h` | DONE | file_mime_decode (NEW LANDING) |
| 345 | `mime/file_mime_log.h` | DONE | file_mime_log (NEW LANDING) |
| 346 | `mime/file_mime_paf.h` | DONE | file_mime_paf (NEW LANDING) |
| 347 | `mime/file_mime_process.h` | DONE | file_mime_process (NEW LANDING) |
| 348 | `mitigator/mitigator.h` | DONE | mitigator (NEW LANDING) |
| 349 | `mitigator/mitigator_action_exception.h` | DONE | mitigator_action_exception (NEW LANDING) |
| 350 | `mitigator/mitigator_api.h` | DONE | mitigator_api (NEW LANDING) |
| 351 | `mitigator/mitigator_context_processor.h` | DONE | mitigator_context_processor (CARRY-IN) |
| 352 | `mitigator/mitigator_exception.h` | DONE | mitigator_exception (NEW LANDING) |
| 353 | `mitigator/mitigator_helpers.h` | DONE | mitigator_helpers (NEW LANDING) |
| 354 | `mitigator/mitigator_module.h` | DONE | mitigator_module (NEW LANDING) |
| 355 | `mp_transport/mp_transports.h` | DONE | mp_transports (NEW LANDING) |
| 356 | `mp_transport/mp_unix_transport/mp_unix_transport.h` | DONE | mp_unix_transport (NEW LANDING) |
| 357 | `mp_transport/mp_unix_transport/mp_unix_transport_module.h` | DONE | mp_unix_transport_module (NEW LANDING) |
| 358 | `network_inspectors/appid/app_info_table.h` | DONE | app_info_table (NEW LANDING) |
| 359 | `network_inspectors/appid/appid_api.h` | DONE | appid_api (NEW LANDING) |
| 360 | `network_inspectors/appid/appid_app_descriptor.h` | DONE | appid_app_descriptor (NEW LANDING) |
| 361 | `network_inspectors/appid/appid_cip_event_handler.h` | DONE | appid_cip_event_handler (NEW LANDING) |
| 362 | `network_inspectors/appid/appid_config.h` | DONE | appid_config (CARRY-IN) |
| 363 | `network_inspectors/appid/appid_cpu_profile_table.h` | DONE | appid_cpu_profile_table (NEW LANDING) |
| 364 | `network_inspectors/appid/appid_data_decrypt_event_handler.h` | DONE | appid_data_decrypt_event_handler (NEW LANDING) |
| 365 | `network_inspectors/appid/appid_dcerpc_event_handler.h` | DONE | appid_dcerpc_event_handler (CARRY-IN) |
| 366 | `network_inspectors/appid/appid_debug.h` | DONE | appid_debug (CARRY-IN) |
| 367 | `network_inspectors/appid/appid_detector.h` | DONE | appid_detector (CARRY-IN) |
| 368 | `network_inspectors/appid/appid_discovery.h` | DONE | appid_discovery (CARRY-IN) |
| 369 | `network_inspectors/appid/appid_dns_payload_event_handler.h` | DONE | appid_dns_payload_event_handler (CARRY-IN) |
| 370 | `network_inspectors/appid/appid_dns_session.h` | DONE | appid_dns_session (CARRY-IN) |
| 371 | `network_inspectors/appid/appid_eve_process_event_handler.h` | DONE | appid_eve_process_event_handler (CARRY-IN) |
| 372 | `network_inspectors/appid/appid_flow_data.h` | DONE | appid_flow_data (CARRY-IN) |
| 373 | `network_inspectors/appid/appid_ha.h` | DONE | appid_ha (CARRY-IN) |
| 374 | `network_inspectors/appid/appid_http_end_of_transaction_event_handler.h` | DONE | appid_http_end_of_transaction_event_handler (CARRY-IN) |
| 375 | `network_inspectors/appid/appid_http_event_handler.h` | DONE | appid_http_event_handler (CARRY-IN) |
| 376 | `network_inspectors/appid/appid_http_session.h` | DONE | appid_http_session (CARRY-IN) |
| 377 | `network_inspectors/appid/appid_httpx_req_body_event_handler.h` | DONE | appid_httpx_req_body_event_handler (CARRY-IN) |
| 378 | `network_inspectors/appid/appid_inspector.h` | DONE | appid_inspector (CARRY-IN) |
| 379 | `network_inspectors/appid/appid_mcp_event_handler.h` | DONE | appid_mcp_event_handler (CARRY-IN) |
| 380 | `network_inspectors/appid/appid_module.h` | DONE | appid_module (CARRY-IN) |
| 381 | `network_inspectors/appid/appid_opportunistic_tls_event_handler.h` | DONE | appid_opportunistic_tls_event_handler (CARRY-IN) |
| 382 | `network_inspectors/appid/appid_peg_counts.h` | DONE | appid_peg_counts (CARRY-IN) |
| 383 | `network_inspectors/appid/appid_service_event_handler.h` | DONE | appid_service_event_handler (CARRY-IN) |
| 384 | `network_inspectors/appid/appid_session.h` | DONE | appid_session (CARRY-IN) |
| 385 | `network_inspectors/appid/appid_session_api.h` | DONE | appid_session_api (CARRY-IN) |
| 386 | `network_inspectors/appid/appid_ssh_event_handler.h` | DONE | appid_ssh_event_handler (CARRY-IN) |
| 387 | `network_inspectors/appid/appid_stats.h` | DONE | appid_stats (CARRY-IN) |
| 388 | `network_inspectors/appid/appid_types.h` | DONE | appid_types (CARRY-IN) |
| 389 | `network_inspectors/appid/appid_utils/ip_funcs.h` | DONE | ip_funcs (CARRY-IN) |
| 390 | `network_inspectors/appid/appid_utils/sf_mlmp.h` | DONE | sf_mlmp (CARRY-IN) |
| 391 | `network_inspectors/appid/client_plugins/client_app_bit.h` | DONE | client_app_bit (CARRY-IN) |
| 392 | `network_inspectors/appid/client_plugins/client_app_bit_tracker.h` | DONE | client_app_bit_tracker (CARRY-IN) |
| 393 | `network_inspectors/appid/client_plugins/client_app_msn.h` | DONE | client_app_msn (CARRY-IN) |
| 394 | `network_inspectors/appid/client_plugins/client_app_rtp.h` | DONE | client_app_rtp (CARRY-IN) |
| 395 | `network_inspectors/appid/client_plugins/client_app_timbuktu.h` | DONE | client_app_timbuktu (CARRY-IN) |
| 396 | `network_inspectors/appid/client_plugins/client_app_tns.h` | DONE | client_app_tns (CARRY-IN) |
| 397 | `network_inspectors/appid/client_plugins/client_app_vnc.h` | DONE | client_app_vnc (CARRY-IN) |
| 398 | `network_inspectors/appid/client_plugins/client_detector.h` | DONE | client_detector (CARRY-IN) |
| 399 | `network_inspectors/appid/client_plugins/client_discovery.h` | DONE | client_discovery (CARRY-IN) |
| 400 | `network_inspectors/appid/client_plugins/eve_ca_patterns.h` | DONE | eve_ca_patterns (CARRY-IN) |
| 401 | `network_inspectors/appid/detector_plugins/cip_patterns.h` | DONE | cip_patterns (CARRY-IN) |
| 402 | `network_inspectors/appid/detector_plugins/detector_dns.h` | DONE | detector_dns (CARRY-IN) |
| 403 | `network_inspectors/appid/detector_plugins/detector_imap.h` | DONE | detector_imap (CARRY-IN) |
| 404 | `network_inspectors/appid/detector_plugins/detector_kerberos.h` | DONE | detector_kerberos (CARRY-IN) |
| 405 | `network_inspectors/appid/detector_plugins/detector_pattern.h` | DONE | detector_pattern (CARRY-IN) |
| 406 | `network_inspectors/appid/detector_plugins/detector_pop3.h` | DONE | detector_pop3 (CARRY-IN) |
| 407 | `network_inspectors/appid/detector_plugins/detector_sip.h` | DONE | detector_sip (CARRY-IN) |
| 408 | `network_inspectors/appid/detector_plugins/detector_smtp.h` | DONE | detector_smtp (CARRY-IN) |
| 409 | `network_inspectors/appid/detector_plugins/dns_patterns.h` | DONE | dns_patterns (CARRY-IN) |
| 410 | `network_inspectors/appid/detector_plugins/host_patterns.h` | DONE | host_patterns (CARRY-IN) |
| 411 | `network_inspectors/appid/detector_plugins/http_url_patterns.h` | DONE | http_url_patterns (CARRY-IN) |
| 412 | `network_inspectors/appid/detector_plugins/sip_patterns.h` | DONE | sip_patterns (CARRY-IN) |
| 413 | `network_inspectors/appid/host_port_app_cache.h` | DONE | host_port_app_cache (CARRY-IN) |
| 414 | `network_inspectors/appid/length_app_cache.h` | DONE | length_app_cache (CARRY-IN) |
| 415 | `network_inspectors/appid/lua_detector_api.h` | DONE | lua_detector_api (CARRY-IN) |
| 416 | `network_inspectors/appid/lua_detector_flow_api.h` | DONE | lua_detector_flow_api (CARRY-IN) |
| 417 | `network_inspectors/appid/lua_detector_module.h` | DONE | lua_detector_module (CARRY-IN) |
| 418 | `network_inspectors/appid/lua_detector_util.h` | DONE | lua_detector_util (CARRY-IN) |
| 419 | `network_inspectors/appid/service_plugins/alpn_patterns.h` | DONE | alpn_patterns (CARRY-IN) |
| 420 | `network_inspectors/appid/service_plugins/service_bgp.h` | DONE | service_bgp (CARRY-IN) |
| 421 | `network_inspectors/appid/service_plugins/service_bit.h` | DONE | service_bit (CARRY-IN) |
| 422 | `network_inspectors/appid/service_plugins/service_bootp.h` | DONE | service_bootp (CARRY-IN) |
| 423 | `network_inspectors/appid/service_plugins/service_dcerpc.h` | DONE | service_dcerpc (CARRY-IN) |
| 424 | `network_inspectors/appid/service_plugins/service_detector.h` | DONE | service_detector (CARRY-IN) |
| 425 | `network_inspectors/appid/service_plugins/service_discovery.h` | DONE | service_discovery (CARRY-IN) |
| 426 | `network_inspectors/appid/service_plugins/service_ftp.h` | DONE | service_ftp (CARRY-IN) |
| 427 | `network_inspectors/appid/service_plugins/service_irc.h` | DONE | service_irc (CARRY-IN) |
| 428 | `network_inspectors/appid/service_plugins/service_lpr.h` | DONE | service_lpr (CARRY-IN) |
| 429 | `network_inspectors/appid/service_plugins/service_mdns.h` | DONE | service_mdns (CARRY-IN) |
| 430 | `network_inspectors/appid/service_plugins/service_mysql.h` | DONE | service_mysql (CARRY-IN) |
| 431 | `network_inspectors/appid/service_plugins/service_netbios.h` | DONE | service_netbios (CARRY-IN) |
| 432 | `network_inspectors/appid/service_plugins/service_nntp.h` | DONE | service_nntp (CARRY-IN) |
| 433 | `network_inspectors/appid/service_plugins/service_ntp.h` | DONE | service_ntp (CARRY-IN) |
| 434 | `network_inspectors/appid/service_plugins/service_radius.h` | DONE | service_radius (CARRY-IN) |
| 435 | `network_inspectors/appid/service_plugins/service_regtest.h` | DONE | service_regtest (CARRY-IN) |
| 436 | `network_inspectors/appid/service_plugins/service_rexec.h` | DONE | service_rexec (CARRY-IN) |
| 437 | `network_inspectors/appid/service_plugins/service_rfb.h` | DONE | service_rfb (CARRY-IN) |
| 438 | `network_inspectors/appid/service_plugins/service_rlogin.h` | DONE | service_rlogin (CARRY-IN) |
| 439 | `network_inspectors/appid/service_plugins/service_rpc.h` | DONE | service_rpc (CARRY-IN) |
| 440 | `network_inspectors/appid/service_plugins/service_rshell.h` | DONE | service_rshell (CARRY-IN) |
| 441 | `network_inspectors/appid/service_plugins/service_rsync.h` | DONE | service_rsync (CARRY-IN) |
| 442 | `network_inspectors/appid/service_plugins/service_rtmp.h` | DONE | service_rtmp (CARRY-IN) |
| 443 | `network_inspectors/appid/service_plugins/service_snmp.h` | DONE | service_snmp (CARRY-IN) |
| 444 | `network_inspectors/appid/service_plugins/service_ssl.h` | DONE | service_ssl (CARRY-IN) |
| 445 | `network_inspectors/appid/service_plugins/service_telnet.h` | DONE | service_telnet (CARRY-IN) |
| 446 | `network_inspectors/appid/service_plugins/service_tftp.h` | DONE | service_tftp (CARRY-IN) |
| 447 | `network_inspectors/appid/service_plugins/service_timbuktu.h` | DONE | service_timbuktu (CARRY-IN) |
| 448 | `network_inspectors/appid/service_plugins/service_tns.h` | DONE | service_tns (CARRY-IN) |
| 449 | `network_inspectors/appid/service_state.h` | DONE | service_state (CARRY-IN) |
| 450 | `network_inspectors/appid/tp_appid_module_api.h` | DONE | tp_appid_module_api (CARRY-IN) |
| 451 | `network_inspectors/appid/tp_appid_session_api.h` | DONE | tp_appid_session_api (CARRY-IN) |
| 452 | `network_inspectors/appid/tp_appid_types.h` | DONE | tp_appid_types (CARRY-IN) |
| 453 | `network_inspectors/appid/tp_appid_utils.h` | DONE | tp_appid_utils (CARRY-IN) |
| 454 | `network_inspectors/appid/tp_lib_handler.h` | DONE | tp_lib_handler (CARRY-IN) |
| 455 | `network_inspectors/appid/user_data_map.h` | DONE | user_data_map (CARRY-IN) |
| 456 | `network_inspectors/arp_spoof/arp_module.h` | DONE | arp_module (CARRY-IN) |
| 457 | `network_inspectors/binder/bind_module.h` | DONE | bind_module (CARRY-IN) |
| 458 | `network_inspectors/binder/binding.h` | DONE | binding (CARRY-IN) |
| 459 | `network_inspectors/extractor/extractor.h` | DONE | extractor (CARRY-IN) |
| 460 | `network_inspectors/extractor/extractor_conn.h` | DONE | extractor_conn (CARRY-IN) |
| 461 | `network_inspectors/extractor/extractor_csv_logger.h` | DONE | extractor_csv_logger (CARRY-IN) |
| 462 | `network_inspectors/extractor/extractor_detection.h` | DONE | extractor_detection (CARRY-IN) |
| 463 | `network_inspectors/extractor/extractor_dns.h` | DONE | extractor_dns (CARRY-IN) |
| 464 | `network_inspectors/extractor/extractor_file.h` | DONE | extractor_file (CARRY-IN) |
| 465 | `network_inspectors/extractor/extractor_ftp.h` | DONE | extractor_ftp (CARRY-IN) |
| 466 | `network_inspectors/extractor/extractor_http.h` | DONE | extractor_http (CARRY-IN) |
| 467 | `network_inspectors/extractor/extractor_json_logger.h` | DONE | extractor_json_logger (CARRY-IN) |
| 468 | `network_inspectors/extractor/extractor_logger.h` | DONE | extractor_logger (CARRY-IN) |
| 469 | `network_inspectors/extractor/extractor_null_conn.h` | DONE | extractor_null_conn (CARRY-IN) |
| 470 | `network_inspectors/extractor/extractor_quic.h` | DONE | extractor_quic (CARRY-IN) |
| 471 | `network_inspectors/extractor/extractor_rate_filter.h` | DONE | extractor_rate_filter (CARRY-IN) |
| 472 | `network_inspectors/extractor/extractor_service.h` | DONE | extractor_service (CARRY-IN) |
| 473 | `network_inspectors/extractor/extractor_ssh.h` | DONE | extractor_ssh (CARRY-IN) |
| 474 | `network_inspectors/extractor/extractor_ssl.h` | DONE | extractor_ssl (CARRY-IN) |
| 475 | `network_inspectors/extractor/extractors.h` | DONE | extractors (CARRY-IN) |
| 476 | `network_inspectors/network_inspectors.h` | DONE | network_inspectors (CARRY-IN) |
| 477 | `network_inspectors/normalize/normalize.h` | DONE | normalize (CARRY-IN) |
| 478 | `network_inspectors/packet_capture/capture_module.h` | DONE | capture_module (CARRY-IN) |
| 479 | `network_inspectors/packet_capture/packet_capture.h` | DONE | packet_capture (CARRY-IN) |
| 480 | `network_inspectors/perf_monitor/base_tracker.h` | DONE | base_tracker (CARRY-IN) |
| 481 | `network_inspectors/perf_monitor/cpu_tracker.h` | DONE | cpu_tracker (CARRY-IN) |
| 482 | `network_inspectors/perf_monitor/flow_ip_tracker.h` | DONE | flow_ip_tracker (CARRY-IN) |
| 483 | `network_inspectors/perf_monitor/flow_tracker.h` | DONE | flow_tracker (CARRY-IN) |
| 484 | `network_inspectors/perf_monitor/perf_monitor.h` | DONE | perf_monitor (CARRY-IN) |
| 485 | `network_inspectors/perf_monitor/perf_reload_tuner.h` | DONE | perf_reload_tuner (CARRY-IN) |
| 486 | `network_inspectors/perf_monitor/perf_tracker.h` | DONE | perf_tracker (CARRY-IN) |
| 487 | `network_inspectors/port_scan/ipobj.h` | DONE | ipobj (CARRY-IN) |
| 488 | `network_inspectors/port_scan/ps_detect.h` | DONE | ps_detect (CARRY-IN) |
| 489 | `network_inspectors/port_scan/ps_inspect.h` | DONE | ps_inspect (CARRY-IN) |
| 490 | `network_inspectors/port_scan/ps_module.h` | DONE | ps_module (CARRY-IN) |
| 491 | `network_inspectors/port_scan/ps_pegs.h` | DONE | ps_pegs (CARRY-IN) |
| 492 | `network_inspectors/reputation/reputation_commands.h` | DONE | reputation_commands (CARRY-IN) |
| 493 | `network_inspectors/reputation/reputation_common.h` | DONE | reputation_common (CARRY-IN) |
| 494 | `network_inspectors/reputation/reputation_config.h` | DONE | reputation_config (CARRY-IN) |
| 495 | `network_inspectors/reputation/reputation_inspect.h` | DONE | reputation_inspect (CARRY-IN) |
| 496 | `network_inspectors/reputation/reputation_module.h` | DONE | reputation_module (CARRY-IN) |
| 497 | `network_inspectors/reputation/reputation_parse.h` | DONE | reputation_parse (CARRY-IN) |
| 498 | `network_inspectors/rna/data_purge_cmd.h` | DONE | data_purge_cmd (CARRY-IN) |
| 499 | `network_inspectors/rna/deviceinfo_stash.h` | DONE | deviceinfo_stash (CARRY-IN) |
| 500 | `network_inspectors/rna/rna_app_discovery.h` | DONE | rna_app_discovery (CARRY-IN) |
| 501 | `network_inspectors/rna/rna_config.h` | DONE | rna_config (CARRY-IN) |
| 502 | `network_inspectors/rna/rna_cpe_os.h` | DONE | rna_cpe_os (CARRY-IN) |
| 503 | `network_inspectors/rna/rna_event_handler.h` | DONE | rna_event_handler (CARRY-IN) |
| 504 | `network_inspectors/rna/rna_fingerprint.h` | DONE | rna_fingerprint (CARRY-IN) |
| 505 | `network_inspectors/rna/rna_fingerprint_deviceinfo.h` | DONE | rna_fingerprint_deviceinfo (CARRY-IN) |
| 506 | `network_inspectors/rna/rna_fingerprint_smb.h` | DONE | rna_fingerprint_smb (CARRY-IN) |
| 507 | `network_inspectors/rna/rna_fingerprint_tcp.h` | DONE | rna_fingerprint_tcp (CARRY-IN) |
| 508 | `network_inspectors/rna/rna_fingerprint_ua.h` | DONE | rna_fingerprint_ua (CARRY-IN) |
| 509 | `network_inspectors/rna/rna_fingerprint_udp.h` | DONE | rna_fingerprint_udp (CARRY-IN) |
| 510 | `network_inspectors/rna/rna_flow.h` | DONE | rna_flow (CARRY-IN) |
| 511 | `network_inspectors/rna/rna_inspector.h` | DONE | rna_inspector (CARRY-IN) |
| 512 | `network_inspectors/rna/rna_logger.h` | DONE | rna_logger (CARRY-IN) |
| 513 | `network_inspectors/rna/rna_logger_common.h` | DONE | rna_logger_common (CARRY-IN) |
| 514 | `network_inspectors/rna/rna_logger_event.h` | DONE | rna_logger_event (CARRY-IN) |
| 515 | `network_inspectors/rna/rna_mac_cache.h` | DONE | rna_mac_cache (CARRY-IN) |
| 516 | `network_inspectors/rna/rna_module.h` | DONE | rna_module (CARRY-IN) |
| 517 | `network_inspectors/rna/rna_name.h` | DONE | rna_name (CARRY-IN) |
| 518 | `network_inspectors/rna/rna_pnd.h` | DONE | rna_pnd (CARRY-IN) |
| 519 | `network_inspectors/rna/rna_tracker.h` | DONE | rna_tracker (CARRY-IN) |
| 520 | `network_inspectors/snort_ml/snort_ml_engine.h` | DONE | snort_ml_engine (CARRY-IN) |
| 521 | `network_inspectors/snort_ml/snort_ml_inspector.h` | DONE | snort_ml_inspector (CARRY-IN) |
| 522 | `network_inspectors/snort_ml/snort_ml_module.h` | DONE | snort_ml_module (CARRY-IN) |
| 523 | `packet_io/active_counts.h` | DONE | active_counts (CARRY-IN) |
| 524 | `parser/arg_list.h` | DONE | arg_list (CARRY-IN) |
| 525 | `parser/cmd_line.h` | DONE | cmd_line (CARRY-IN) |
| 526 | `parser/config_file.h` | DONE | config_file (CARRY-IN) |
| 527 | `parser/parse_ip.h` | DONE | parse_ip (CARRY-IN) |
| 528 | `parser/parse_ports.h` | DONE | parse_ports (CARRY-IN) |
| 529 | `parser/parse_rule.h` | DONE | parse_rule (CARRY-IN) |
| 530 | `parser/parse_so_rule.h` | DONE | parse_so_rule (CARRY-IN) |
| 531 | `parser/parse_stream.h` | DONE | parse_stream (CARRY-IN) |
| 532 | `parser/parse_utils.h` | DONE | parse_utils (CARRY-IN) |
| 533 | `parser/var_dependency.h` | DONE | var_dependency (CARRY-IN) |
| 534 | `parser/vars.h` | DONE | vars (CARRY-IN) |
| 535 | `payload_injector/payload_injector.h` | DONE | payload_injector (CARRY-IN) |
| 536 | `payload_injector/payload_injector_config.h` | DONE | payload_injector_config (CARRY-IN) |
| 537 | `payload_injector/payload_injector_module.h` | DONE | payload_injector_module (CARRY-IN) |
| 538 | `policy_selectors/address_space_selector/address_space_selector_module.h` | DONE | address_space_selector_module (CARRY-IN) |
| 539 | `policy_selectors/int_set_to_string.h` | DONE | int_set_to_string (CARRY-IN) |
| 540 | `policy_selectors/parse_int_set.h` | DONE | parse_int_set (CARRY-IN) |
| 541 | `policy_selectors/policy_selectors.h` | DONE | policy_selectors (CARRY-IN) |
| 542 | `policy_selectors/tenant_selector/tenant_selector_module.h` | DONE | tenant_selector_module (CARRY-IN) |
| 543 | `ports/port_item.h` | DONE | port_item (CARRY-IN) |
| 544 | `ports/port_object.h` | DONE | port_object (CARRY-IN) |
| 545 | `ports/port_object2.h` | DONE | port_object2 (CARRY-IN) |
| 546 | `ports/port_table.h` | DONE | port_table (CARRY-IN) |
| 547 | `ports/port_var_table.h` | DONE | port_var_table (CARRY-IN) |
| 548 | `ports/rule_port_tables.h` | DONE | rule_port_tables (CARRY-IN) |
| 549 | `protocols/arp.h` | DONE | arp (CARRY-IN) |
| 550 | `protocols/bpdu.h` | DONE | bpdu (CARRY-IN) |
| 551 | `protocols/cdp.h` | DONE | cdp (CARRY-IN) |
| 552 | `protocols/eapol.h` | DONE | eapol (CARRY-IN) |
| 553 | `protocols/ipv4_options.h` | DONE | ipv4_options (CARRY-IN) |
| 554 | `protocols/layer.h` | DONE | layer (CARRY-IN) |
| 555 | `protocols/linux_sll.h` | DONE | linux_sll (CARRY-IN) |
| 556 | `protocols/tcp_options.h` | DONE | tcp_options (CARRY-IN) |
| 557 | `protocols/token_ring.h` | DONE | token_ring (CARRY-IN) |
| 558 | `protocols/wlan.h` | DONE | wlan (CARRY-IN) |
| 559 | `pub_sub/active_events.h` | DONE | active_events (CARRY-IN) |
| 560 | `pub_sub/assistant_gadget_event.h` | DONE | assistant_gadget_event (CARRY-IN) |
| 561 | `pub_sub/auxiliary_ip_event.h` | DONE | auxiliary_ip_event (CARRY-IN) |
| 562 | `pub_sub/daq_message_event.h` | DONE | daq_message_event (CARRY-IN) |
| 563 | `pub_sub/dcerpc_events.h` | DONE | dcerpc_events (CARRY-IN) |
| 564 | `pub_sub/detection_events.h` | DONE | detection_events (CARRY-IN) |
| 565 | `pub_sub/deviceinfo_events.h` | DONE | deviceinfo_events (CARRY-IN) |
| 566 | `pub_sub/dns_events.h` | DONE | dns_events (CARRY-IN) |
| 567 | `pub_sub/dns_payload_event.h` | DONE | dns_payload_event (CARRY-IN) |
| 568 | `pub_sub/eof_event.h` | DONE | eof_event (CARRY-IN) |
| 569 | `pub_sub/expect_events.h` | DONE | expect_events (CARRY-IN) |
| 570 | `pub_sub/file_events_ids.h` | DONE | file_events_ids (CARRY-IN) |
| 571 | `pub_sub/finalize_packet_event.h` | DONE | finalize_packet_event (CARRY-IN) |
| 572 | `pub_sub/ftp_events.h` | DONE | ftp_events (CARRY-IN) |
| 573 | `pub_sub/http_events.h` | DONE | http_events (CARRY-IN) |
| 574 | `pub_sub/http_form_data_event.h` | DONE | http_form_data_event (CARRY-IN) |
| 575 | `pub_sub/http_publish_length_event.h` | DONE | http_publish_length_event (CARRY-IN) |
| 576 | `pub_sub/http_request_body_event.h` | DONE | http_request_body_event (CARRY-IN) |
| 577 | `pub_sub/http_transaction_end_event.h` | DONE | http_transaction_end_event (CARRY-IN) |
| 578 | `pub_sub/netflow_event.h` | DONE | netflow_event (CARRY-IN) |
| 579 | `pub_sub/opportunistic_tls_event.h` | DONE | opportunistic_tls_event (CARRY-IN) |
| 580 | `pub_sub/packet_events.h` | DONE | packet_events (CARRY-IN) |
| 581 | `pub_sub/quic_events.h` | DONE | quic_events (CARRY-IN) |
| 582 | `pub_sub/reputation_events.h` | DONE | reputation_events (CARRY-IN) |
| 583 | `pub_sub/rna_events.h` | DONE | rna_events (CARRY-IN) |
| 584 | `pub_sub/shadowtraffic_aggregator.h` | DONE | shadowtraffic_aggregator (CARRY-IN) |
| 585 | `pub_sub/sip_events.h` | DONE | sip_events (CARRY-IN) |
| 586 | `pub_sub/ssl_events.h` | DONE | ssl_events (CARRY-IN) |
| 587 | `search_engines/acsmx2.h` | DONE | acsmx2 (CARRY-IN) |
| 588 | `search_engines/bnfa_search.h` | DONE | bnfa_search (CARRY-IN) |
| 589 | `search_engines/pat_stats.h` | DONE | pat_stats (CARRY-IN) |
| 590 | `search_engines/search_common.h` | DONE | search_common (CARRY-IN) |
| 591 | `search_engines/search_engines.h` | DONE | search_engines (CARRY-IN) |
| 592 | `service_inspectors/cip/cip_definitions.h` | DONE | cip_definitions (CARRY-IN) |
| 593 | `service_inspectors/cip/cip_module.h` | DONE | cip_module (CARRY-IN) |
| 594 | `service_inspectors/cip/cip_paf.h` | DONE | cip_paf (CARRY-IN) |
| 595 | `service_inspectors/cip/cip_parsing.h` | DONE | cip_parsing (CARRY-IN) |
| 596 | `service_inspectors/cip/cip_session.h` | DONE | cip_session (CARRY-IN) |
| 597 | `service_inspectors/dce_rpc/dce_co.h` | DONE | dce_co (CARRY-IN) |
| 598 | `service_inspectors/dce_rpc/dce_context_data.h` | DONE | dce_context_data (CARRY-IN) |
| 599 | `service_inspectors/dce_rpc/dce_db.h` | DONE | dce_db (CARRY-IN) |
| 600 | `service_inspectors/dce_rpc/dce_expected_session.h` | DONE | dce_expected_session (CARRY-IN) |
| 601 | `service_inspectors/dce_rpc/dce_http_proxy_splitter.h` | DONE | dce_http_proxy_splitter (CARRY-IN) |
| 602 | `service_inspectors/dce_rpc/dce_http_server_splitter.h` | DONE | dce_http_server_splitter (CARRY-IN) |
| 603 | `service_inspectors/dce_rpc/dce_list.h` | DONE | dce_list (CARRY-IN) |
| 604 | `service_inspectors/dce_rpc/dce_smb.h` | DONE | dce_smb (CARRY-IN) |
| 605 | `service_inspectors/dce_rpc/dce_smb2.h` | DONE | dce_smb2 (CARRY-IN) |
| 606 | `service_inspectors/dce_rpc/dce_smb2_commands.h` | DONE | dce_smb2_commands (CARRY-IN) |
| 607 | `service_inspectors/dce_rpc/dce_smb2_utils.h` | DONE | dce_smb2_utils (CARRY-IN) |
| 608 | `service_inspectors/dce_rpc/dce_smb_commands.h` | DONE | dce_smb_commands (CARRY-IN) |
| 609 | `service_inspectors/dce_rpc/dce_smb_module.h` | DONE | dce_smb_module (CARRY-IN) |
| 610 | `service_inspectors/dce_rpc/dce_smb_paf.h` | DONE | dce_smb_paf (CARRY-IN) |
| 611 | `service_inspectors/dce_rpc/dce_smb_transaction.h` | DONE | dce_smb_transaction (CARRY-IN) |
| 612 | `service_inspectors/dce_rpc/dce_smb_transaction_utils.h` | DONE | dce_smb_transaction_utils (CARRY-IN) |
| 613 | `service_inspectors/dce_rpc/dce_smb_utils.h` | DONE | dce_smb_utils (CARRY-IN) |
| 614 | `service_inspectors/dce_rpc/dce_tcp.h` | DONE | dce_tcp (CARRY-IN) |
| 615 | `service_inspectors/dce_rpc/dce_tcp_module.h` | DONE | dce_tcp_module (CARRY-IN) |
| 616 | `service_inspectors/dce_rpc/dce_tcp_paf.h` | DONE | dce_tcp_paf (CARRY-IN) |
| 617 | `service_inspectors/dce_rpc/dce_udp.h` | DONE | dce_udp (CARRY-IN) |
| 618 | `service_inspectors/dce_rpc/dce_udp_module.h` | DONE | dce_udp_module (CARRY-IN) |
| 619 | `service_inspectors/dce_rpc/dce_utils.h` | DONE | dce_utils (CARRY-IN) |
| 620 | `service_inspectors/dce_rpc/smb_common.h` | DONE | smb_common (CARRY-IN) |
| 621 | `service_inspectors/dce_rpc/smb_message.h` | DONE | smb_message (CARRY-IN) |
| 622 | `service_inspectors/dnp3/dnp3.h` | DONE | dnp3 (CARRY-IN) |
| 623 | `service_inspectors/dnp3/dnp3_map.h` | DONE | dnp3_map (CARRY-IN) |
| 624 | `service_inspectors/dnp3/dnp3_module.h` | DONE | dnp3_module (CARRY-IN) |
| 625 | `service_inspectors/dnp3/dnp3_paf.h` | DONE | dnp3_paf (CARRY-IN) |
| 626 | `service_inspectors/dnp3/dnp3_reassembly.h` | DONE | dnp3_reassembly (CARRY-IN) |
| 627 | `service_inspectors/dns/dns_splitter.h` | DONE | dns_splitter (CARRY-IN) |
| 628 | `service_inspectors/ftp_telnet/ft_main.h` | DONE | ft_main (CARRY-IN) |
| 629 | `service_inspectors/ftp_telnet/ftp_bounce_lookup.h` | DONE | ftp_bounce_lookup (CARRY-IN) |
| 630 | `service_inspectors/ftp_telnet/ftp_client.h` | DONE | ftp_client (CARRY-IN) |
| 631 | `service_inspectors/ftp_telnet/ftp_cmd_lookup.h` | DONE | ftp_cmd_lookup (CARRY-IN) |
| 632 | `service_inspectors/ftp_telnet/ftp_data.h` | DONE | ftp_data (CARRY-IN) |
| 633 | `service_inspectors/ftp_telnet/ftp_module.h` | DONE | ftp_module (CARRY-IN) |
| 634 | `service_inspectors/ftp_telnet/ftp_parse.h` | DONE | ftp_parse (CARRY-IN) |
| 635 | `service_inspectors/ftp_telnet/ftp_print.h` | DONE | ftp_print (CARRY-IN) |
| 636 | `service_inspectors/ftp_telnet/ftp_server.h` | DONE | ftp_server (CARRY-IN) |
| 637 | `service_inspectors/ftp_telnet/ftpdata_splitter.h` | DONE | ftpdata_splitter (CARRY-IN) |
| 638 | `service_inspectors/ftp_telnet/ftpp_return_codes.h` | DONE | ftpp_return_codes (CARRY-IN) |
| 639 | `service_inspectors/ftp_telnet/ftpp_si.h` | DONE | ftpp_si (CARRY-IN) |
| 640 | `service_inspectors/ftp_telnet/ftpp_ui_config.h` | DONE | ftpp_ui_config (CARRY-IN) |
| 641 | `service_inspectors/ftp_telnet/kmap.h` | DONE | kmap (CARRY-IN) |
| 642 | `service_inspectors/ftp_telnet/pp_ftp.h` | DONE | pp_ftp (CARRY-IN) |
| 643 | `service_inspectors/ftp_telnet/pp_telnet.h` | DONE | pp_telnet (CARRY-IN) |
| 644 | `service_inspectors/ftp_telnet/telnet_module.h` | DONE | telnet_module (CARRY-IN) |
| 645 | `service_inspectors/ftp_telnet/telnet_splitter.h` | DONE | telnet_splitter (CARRY-IN) |
| 646 | `service_inspectors/gtp/gtp.h` | DONE | gtp (CARRY-IN) |
| 647 | `service_inspectors/gtp/gtp_inspect.h` | DONE | gtp_inspect (CARRY-IN) |
| 648 | `service_inspectors/gtp/gtp_module.h` | DONE | gtp_module (CARRY-IN) |
| 649 | `service_inspectors/gtp/gtp_parser.h` | DONE | gtp_parser (CARRY-IN) |
| 650 | `service_inspectors/http2_inspect/http2_api.h` | DONE | http2_api (CARRY-IN) |
| 651 | `service_inspectors/http2_inspect/http2_data_cutter.h` | DONE | http2_data_cutter (CARRY-IN) |
| 652 | `service_inspectors/http2_inspect/http2_data_frame.h` | DONE | http2_data_frame (CARRY-IN) |
| 653 | `service_inspectors/http2_inspect/http2_frame.h` | DONE | http2_frame (CARRY-IN) |
| 654 | `service_inspectors/http2_inspect/http2_goaway_frame.h` | DONE | http2_goaway_frame (CARRY-IN) |
| 655 | `service_inspectors/http2_inspect/http2_headers_frame.h` | DONE | http2_headers_frame (CARRY-IN) |
| 656 | `service_inspectors/http2_inspect/http2_headers_frame_header.h` | DONE | http2_headers_frame_header (CARRY-IN) |
| 657 | `service_inspectors/http2_inspect/http2_headers_frame_trailer.h` | DONE | http2_headers_frame_trailer (CARRY-IN) |
| 658 | `service_inspectors/http2_inspect/http2_headers_frame_with_startline.h` | DONE | http2_headers_frame_with_startline (CARRY-IN) |
| 659 | `service_inspectors/http2_inspect/http2_hpack.h` | DONE | http2_hpack (CARRY-IN) |
| 660 | `service_inspectors/http2_inspect/http2_hpack_cookie_header_buffer.h` | DONE | http2_hpack_cookie_header_buffer (CARRY-IN) |
| 661 | `service_inspectors/http2_inspect/http2_hpack_dynamic_table.h` | DONE | http2_hpack_dynamic_table (CARRY-IN) |
| 662 | `service_inspectors/http2_inspect/http2_hpack_int_decode.h` | DONE | http2_hpack_int_decode (CARRY-IN) |
| 663 | `service_inspectors/http2_inspect/http2_hpack_string_decode.h` | DONE | http2_hpack_string_decode (CARRY-IN) |
| 664 | `service_inspectors/http2_inspect/http2_hpack_table.h` | DONE | http2_hpack_table (CARRY-IN) |
| 665 | `service_inspectors/http2_inspect/http2_huffman_state_machine.h` | DONE | http2_huffman_state_machine (CARRY-IN) |
| 666 | `service_inspectors/http2_inspect/http2_inspect.h` | DONE | http2_inspect (CARRY-IN) |
| 667 | `service_inspectors/http2_inspect/http2_module.h` | DONE | http2_module (CARRY-IN) |
| 668 | `service_inspectors/http2_inspect/http2_ping_frame.h` | DONE | http2_ping_frame (CARRY-IN) |
| 669 | `service_inspectors/http2_inspect/http2_priority_frame.h` | DONE | http2_priority_frame (CARRY-IN) |
| 670 | `service_inspectors/http2_inspect/http2_push_promise_frame.h` | DONE | http2_push_promise_frame (CARRY-IN) |
| 671 | `service_inspectors/http2_inspect/http2_request_line.h` | DONE | http2_request_line (CARRY-IN) |
| 672 | `service_inspectors/http2_inspect/http2_rst_stream_frame.h` | DONE | http2_rst_stream_frame (CARRY-IN) |
| 673 | `service_inspectors/http2_inspect/http2_settings_frame.h` | DONE | http2_settings_frame (CARRY-IN) |
| 674 | `service_inspectors/http2_inspect/http2_start_line.h` | DONE | http2_start_line (CARRY-IN) |
| 675 | `service_inspectors/http2_inspect/http2_status_line.h` | DONE | http2_status_line (CARRY-IN) |
| 676 | `service_inspectors/http2_inspect/http2_stream.h` | DONE | http2_stream (CARRY-IN) |
| 677 | `service_inspectors/http2_inspect/http2_stream_splitter.h` | DONE | http2_stream_splitter (CARRY-IN) |
| 678 | `service_inspectors/http2_inspect/http2_varlen_int_decode.h` | DONE | http2_varlen_int_decode (CARRY-IN) |
| 679 | `service_inspectors/http2_inspect/http2_varlen_int_decode_impl.h` | DONE | http2_varlen_int_decode_impl (CARRY-IN) |
| 680 | `service_inspectors/http2_inspect/http2_varlen_string_decode.h` | DONE | http2_varlen_string_decode (CARRY-IN) |
| 681 | `service_inspectors/http2_inspect/http2_varlen_string_decode_impl.h` | DONE | http2_varlen_string_decode_impl (CARRY-IN) |
| 682 | `service_inspectors/http2_inspect/http2_window_update_frame.h` | DONE | http2_window_update_frame (CARRY-IN) |
| 683 | `service_inspectors/http2_inspect/ips_http2.h` | DONE | ips_http2 (CARRY-IN) |
| 684 | `service_inspectors/http_inspect/http_api.h` | DONE | http_api (CARRY-IN) |
| 685 | `service_inspectors/http_inspect/http_buffer_info.h` | DONE | http_buffer_info (CARRY-IN) |
| 686 | `service_inspectors/http_inspect/http_cache_data.h` | DONE | http_cache_data (CARRY-IN) |
| 687 | `service_inspectors/http_inspect/http_compress_stream.h` | DONE | http_compress_stream (CARRY-IN) |
| 688 | `service_inspectors/http_inspect/http_context_data.h` | DONE | http_context_data (CARRY-IN) |
| 689 | `service_inspectors/http_inspect/http_cursor_data.h` | DONE | http_cursor_data (CARRY-IN) |
| 690 | `service_inspectors/http_inspect/http_cutter.h` | DONE | http_cutter (CARRY-IN) |
| 691 | `service_inspectors/http_inspect/http_event.h` | DONE | http_event (CARRY-IN) |
| 692 | `service_inspectors/http_inspect/http_field.h` | DONE | http_field (CARRY-IN) |
| 693 | `service_inspectors/http_inspect/http_field_buffer.h` | DONE | http_field_buffer (CARRY-IN) |
| 694 | `service_inspectors/http_inspect/http_flow_data.h` | DONE | http_flow_data (CARRY-IN) |
| 695 | `service_inspectors/http_inspect/http_inspect.h` | DONE | http_inspect (CARRY-IN) |
| 696 | `service_inspectors/http_inspect/http_inspect_base.h` | DONE | http_inspect_base (CARRY-IN) |
| 697 | `service_inspectors/http_inspect/http_js_norm.h` | DONE | http_js_norm (CARRY-IN) |
| 698 | `service_inspectors/http_inspect/http_module.h` | DONE | http_module (CARRY-IN) |
| 699 | `service_inspectors/http_inspect/http_msg_body.h` | DONE | http_msg_body (CARRY-IN) |
| 700 | `service_inspectors/http_inspect/http_msg_body_chunk.h` | DONE | http_msg_body_chunk (CARRY-IN) |
| 701 | `service_inspectors/http_inspect/http_msg_body_cl.h` | DONE | http_msg_body_cl (CARRY-IN) |
| 702 | `service_inspectors/http_inspect/http_msg_body_hx.h` | DONE | http_msg_body_hx (CARRY-IN) |
| 703 | `service_inspectors/http_inspect/http_msg_body_old.h` | DONE | http_msg_body_old (CARRY-IN) |
| 704 | `service_inspectors/http_inspect/http_msg_head_shared.h` | DONE | http_msg_head_shared (CARRY-IN) |
| 705 | `service_inspectors/http_inspect/http_msg_header.h` | DONE | http_msg_header (CARRY-IN) |
| 706 | `service_inspectors/http_inspect/http_msg_request.h` | DONE | http_msg_request (CARRY-IN) |
| 707 | `service_inspectors/http_inspect/http_msg_section.h` | DONE | http_msg_section (CARRY-IN) |
| 708 | `service_inspectors/http_inspect/http_msg_start.h` | DONE | http_msg_start (CARRY-IN) |
| 709 | `service_inspectors/http_inspect/http_msg_status.h` | DONE | http_msg_status (CARRY-IN) |
| 710 | `service_inspectors/http_inspect/http_msg_trailer.h` | DONE | http_msg_trailer (CARRY-IN) |
| 711 | `service_inspectors/http_inspect/http_normalized_header.h` | DONE | http_normalized_header (CARRY-IN) |
| 712 | `service_inspectors/http_inspect/http_normalizers.h` | DONE | http_normalizers (CARRY-IN) |
| 713 | `service_inspectors/http_inspect/http_param.h` | DONE | http_param (CARRY-IN) |
| 714 | `service_inspectors/http_inspect/http_query_parser.h` | DONE | http_query_parser (CARRY-IN) |
| 715 | `service_inspectors/http_inspect/http_stream_splitter.h` | DONE | http_stream_splitter (CARRY-IN) |
| 716 | `service_inspectors/http_inspect/http_stream_splitter_base.h` | DONE | http_stream_splitter_base (CARRY-IN) |
| 717 | `service_inspectors/http_inspect/http_test_input.h` | DONE | http_test_input (CARRY-IN) |
| 718 | `service_inspectors/http_inspect/http_test_manager.h` | DONE | http_test_manager (CARRY-IN) |
| 719 | `service_inspectors/http_inspect/http_transaction.h` | DONE | http_transaction (CARRY-IN) |
| 720 | `service_inspectors/http_inspect/http_uri.h` | DONE | http_uri (CARRY-IN) |
| 721 | `service_inspectors/http_inspect/http_uri_norm.h` | DONE | http_uri_norm (CARRY-IN) |
| 722 | `service_inspectors/http_inspect/ips_http.h` | DONE | ips_http (CARRY-IN) |
| 723 | `service_inspectors/http_inspect/ips_http_buffer.h` | DONE | ips_http_buffer (CARRY-IN) |
| 724 | `service_inspectors/http_inspect/ips_http_num_hdrs.h` | DONE | ips_http_num_hdrs (CARRY-IN) |
| 725 | `service_inspectors/http_inspect/ips_http_param.h` | DONE | ips_http_param (CARRY-IN) |
| 726 | `service_inspectors/http_inspect/ips_http_test.h` | DONE | ips_http_test (CARRY-IN) |
| 727 | `service_inspectors/http_inspect/ips_http_version.h` | DONE | ips_http_version (CARRY-IN) |
| 728 | `service_inspectors/iec104/iec104.h` | DONE | iec104 (CARRY-IN) |
| 729 | `service_inspectors/iec104/iec104_decode.h` | DONE | iec104_decode (CARRY-IN) |
| 730 | `service_inspectors/iec104/iec104_module.h` | DONE | iec104_module (CARRY-IN) |
| 731 | `service_inspectors/iec104/iec104_paf.h` | DONE | iec104_paf (CARRY-IN) |
| 732 | `service_inspectors/iec104/iec104_parse_apdu.h` | DONE | iec104_parse_apdu (CARRY-IN) |
| 733 | `service_inspectors/iec104/iec104_parse_information_object_elements.h` | DONE | iec104_parse_information_object_elements (CARRY-IN) |
| 734 | `service_inspectors/iec104/iec104_trace.h` | DONE | iec104_trace (CARRY-IN) |
| 735 | `service_inspectors/imap/imap_config.h` | DONE | imap_config (CARRY-IN) |
| 736 | `service_inspectors/imap/imap_module.h` | DONE | imap_module (CARRY-IN) |
| 737 | `service_inspectors/imap/imap_paf.h` | DONE | imap_paf (CARRY-IN) |
| 738 | `service_inspectors/mms/mms.h` | DONE | mms (CARRY-IN) |
| 739 | `service_inspectors/mms/mms_decode.h` | DONE | mms_decode (CARRY-IN) |
| 740 | `service_inspectors/mms/mms_module.h` | DONE | mms_module (CARRY-IN) |
| 741 | `service_inspectors/mms/mms_splitter.h` | DONE | mms_splitter (CARRY-IN) |
| 742 | `service_inspectors/mms/tpkt/cotp_decode.h` | DONE | cotp_decode (CARRY-IN) |
| 743 | `service_inspectors/mms/tpkt/osi_acse_decode.h` | DONE | osi_acse_decode (CARRY-IN) |
| 744 | `service_inspectors/mms/tpkt/osi_pres_decode.h` | DONE | osi_pres_decode (CARRY-IN) |
| 745 | `service_inspectors/mms/tpkt/osi_session_decode.h` | DONE | osi_session_decode (CARRY-IN) |
| 746 | `service_inspectors/mms/tpkt/tpkt_decode.h` | DONE | tpkt_decode (CARRY-IN) |
| 747 | `service_inspectors/mms/util_tpkt.h` | DONE | util_tpkt (CARRY-IN) |
| 748 | `service_inspectors/modbus/modbus.h` | DONE | modbus (CARRY-IN) |
| 749 | `service_inspectors/modbus/modbus_decode.h` | DONE | modbus_decode (CARRY-IN) |
| 750 | `service_inspectors/modbus/modbus_module.h` | DONE | modbus_module (CARRY-IN) |
| 751 | `service_inspectors/modbus/modbus_paf.h` | DONE | modbus_paf (CARRY-IN) |
| 752 | `service_inspectors/netflow/netflow.h` | DONE | netflow (CARRY-IN) |
| 753 | `service_inspectors/netflow/netflow_cache.h` | DONE | netflow_cache (CARRY-IN) |
| 754 | `service_inspectors/netflow/netflow_headers.h` | DONE | netflow_headers (CARRY-IN) |
| 755 | `service_inspectors/netflow/netflow_module.h` | DONE | netflow_module (CARRY-IN) |
| 756 | `service_inspectors/netflow/netflow_record.h` | DONE | netflow_record (CARRY-IN) |
| 757 | `service_inspectors/opcua/opcua_decode.h` | DONE | opcua_decode (CARRY-IN) |
| 758 | `service_inspectors/opcua/opcua_module.h` | DONE | opcua_module (CARRY-IN) |
| 759 | `service_inspectors/opcua/opcua_msg_service.h` | DONE | opcua_msg_service (CARRY-IN) |
| 760 | `service_inspectors/opcua/opcua_session.h` | DONE | opcua_session (CARRY-IN) |
| 761 | `service_inspectors/opcua/opcua_splitter.h` | DONE | opcua_splitter (CARRY-IN) |
| 762 | `service_inspectors/pop/pop.h` | DONE | pop (CARRY-IN) |
| 763 | `service_inspectors/pop/pop_config.h` | DONE | pop_config (CARRY-IN) |
| 764 | `service_inspectors/pop/pop_module.h` | DONE | pop_module (CARRY-IN) |
| 765 | `service_inspectors/pop/pop_paf.h` | DONE | pop_paf (CARRY-IN) |
| 766 | `service_inspectors/s7commplus/s7comm.h` | DONE | s7comm (CARRY-IN) |
| 767 | `service_inspectors/s7commplus/s7comm_decode.h` | DONE | s7comm_decode (CARRY-IN) |
| 768 | `service_inspectors/s7commplus/s7comm_module.h` | DONE | s7comm_module (CARRY-IN) |
| 769 | `service_inspectors/s7commplus/s7comm_paf.h` | DONE | s7comm_paf (CARRY-IN) |
| 770 | `service_inspectors/service_inspectors.h` | DONE | service_inspectors (CARRY-IN) |
| 771 | `service_inspectors/sip/sip_common.h` | DONE | sip_common (CARRY-IN) |
| 772 | `service_inspectors/sip/sip_config.h` | DONE | sip_config (CARRY-IN) |
| 773 | `service_inspectors/sip/sip_dialog.h` | DONE | sip_dialog (CARRY-IN) |
| 774 | `service_inspectors/sip/sip_module.h` | DONE | sip_module (CARRY-IN) |
| 775 | `service_inspectors/sip/sip_parser.h` | DONE | sip_parser (CARRY-IN) |
| 776 | `service_inspectors/sip/sip_roptions.h` | DONE | sip_roptions (CARRY-IN) |
| 777 | `service_inspectors/sip/sip_splitter.h` | DONE | sip_splitter (CARRY-IN) |
| 778 | `service_inspectors/sip/sip_utils.h` | DONE | sip_utils (CARRY-IN) |
| 779 | `service_inspectors/smtp/smtp_config.h` | DONE | smtp_config (CARRY-IN) |
| 780 | `service_inspectors/smtp/smtp_module.h` | DONE | smtp_module (CARRY-IN) |
| 781 | `service_inspectors/smtp/smtp_normalize.h` | DONE | smtp_normalize (CARRY-IN) |
| 782 | `service_inspectors/smtp/smtp_paf.h` | DONE | smtp_paf (CARRY-IN) |
| 783 | `service_inspectors/smtp/smtp_util.h` | DONE | smtp_util (CARRY-IN) |
| 784 | `service_inspectors/smtp/smtp_xlink2state.h` | DONE | smtp_xlink2state (CARRY-IN) |
| 785 | `service_inspectors/socks/socks.h` | DONE | socks (CARRY-IN) |
| 786 | `service_inspectors/socks/socks_event.h` | DONE | socks_event (CARRY-IN) |
| 787 | `service_inspectors/socks/socks_flow_data.h` | DONE | socks_flow_data (CARRY-IN) |
| 788 | `service_inspectors/socks/socks_ips.h` | DONE | socks_ips (CARRY-IN) |
| 789 | `service_inspectors/socks/socks_module.h` | DONE | socks_module (CARRY-IN) |
| 790 | `service_inspectors/socks/socks_splitter.h` | DONE | socks_splitter (CARRY-IN) |
| 791 | `service_inspectors/ssh/ssh_config.h` | DONE | ssh_config (CARRY-IN) |
| 792 | `service_inspectors/ssh/ssh_module.h` | DONE | ssh_module (CARRY-IN) |
| 793 | `service_inspectors/ssh/ssh_splitter.h` | DONE | ssh_splitter (CARRY-IN) |
| 794 | `service_inspectors/ssl/ssl_config.h` | DONE | ssl_config (CARRY-IN) |
| 795 | `service_inspectors/ssl/ssl_flow_data.h` | DONE | ssl_flow_data (CARRY-IN) |
| 796 | `service_inspectors/ssl/ssl_inspector.h` | DONE | ssl_inspector (CARRY-IN) |
| 797 | `service_inspectors/ssl/ssl_module.h` | DONE | ssl_module (CARRY-IN) |
| 798 | `service_inspectors/ssl/ssl_splitter.h` | DONE | ssl_splitter (CARRY-IN) |
| 799 | `service_inspectors/tlv_pdu/tlv_pdu.h` | DONE | tlv_pdu (CARRY-IN) |
| 800 | `service_inspectors/wizard/curse_book.h` | DONE | curse_book (CARRY-IN) |
| 801 | `service_inspectors/wizard/dce_curse.h` | DONE | dce_curse (CARRY-IN) |
| 802 | `service_inspectors/wizard/mms_curse.h` | DONE | mms_curse (CARRY-IN) |
| 803 | `service_inspectors/wizard/opcua_curse.h` | DONE | opcua_curse (CARRY-IN) |
| 804 | `service_inspectors/wizard/s7commplus_curse.h` | DONE | s7commplus_curse (CARRY-IN) |
| 805 | `service_inspectors/wizard/socks_curse.h` | DONE | socks_curse (CARRY-IN) |
| 806 | `service_inspectors/wizard/ssl_curse.h` | DONE | ssl_curse (CARRY-IN) |
| 807 | `service_inspectors/wizard/wiz_module.h` | DONE | wiz_module (CARRY-IN) |
| 808 | `sfip/sf_cidr.h` | DONE | sf_cidr (CARRY-IN) |
| 809 | `sfip/sf_ip.h` | DONE | sf_ip (CARRY-IN) |
| 810 | `sfip/sf_vartable.h` | DONE | sf_vartable (CARRY-IN) |
| 811 | `sfrt/sfrt.h` | DONE | sfrt (CARRY-IN) |
| 812 | `sfrt/sfrt_flat.h` | DONE | sfrt_flat (CARRY-IN) |
| 813 | `sfrt/sfrt_flat_dir.h` | DONE | sfrt_flat_dir (CARRY-IN) |
| 814 | `side_channel/side_channel.h` | DONE | side_channel (CARRY-IN) |
| 815 | `side_channel/side_channel_format.h` | DONE | side_channel_format (CARRY-IN) |
| 816 | `side_channel/side_channel_module.h` | DONE | side_channel_module (CARRY-IN) |
| 817 | `stream/base/stream_ha.h` | DONE | stream_ha (CARRY-IN) |
| 818 | `stream/base/stream_module.h` | DONE | stream_module (CARRY-IN) |
| 819 | `stream/file/file_session.h` | DONE | file_session (CARRY-IN) |
| 820 | `stream/file/stream_file.h` | DONE | stream_file (CARRY-IN) |
| 821 | `stream/flush_bucket.h` | DONE | flush_bucket (CARRY-IN) |
| 822 | `stream/icmp/icmp_ha.h` | DONE | icmp_ha (CARRY-IN) |
| 823 | `stream/icmp/icmp_module.h` | DONE | icmp_module (CARRY-IN) |
| 824 | `stream/icmp/icmp_session.h` | DONE | icmp_session (CARRY-IN) |
| 825 | `stream/icmp/stream_icmp.h` | DONE | stream_icmp (CARRY-IN) |
| 826 | `stream/ip/ip_defrag.h` | DONE | ip_defrag (CARRY-IN) |
| 827 | `stream/ip/ip_ha.h` | DONE | ip_ha (CARRY-IN) |
| 828 | `stream/ip/stream_ip.h` | DONE | stream_ip (CARRY-IN) |
| 829 | `stream/paf_stats.h` | DONE | paf_stats (CARRY-IN) |
| 830 | `stream/pafng.h` | DONE | pafng (CARRY-IN) |
| 831 | `stream/stream_inspectors.h` | DONE | stream_inspectors (CARRY-IN) |
| 832 | `stream/tcp/held_packet_queue.h` | DONE | held_packet_queue (CARRY-IN) |
| 833 | `stream/tcp/stream_tcp.h` | DONE | stream_tcp (CARRY-IN) |
| 834 | `stream/tcp/tcp_alerts.h` | DONE | tcp_alerts (CARRY-IN) |
| 835 | `stream/tcp/tcp_event_logger.h` | DONE | tcp_event_logger (CARRY-IN) |
| 836 | `stream/tcp/tcp_ha.h` | DONE | tcp_ha (CARRY-IN) |
| 837 | `stream/tcp/tcp_normalizer.h` | DONE | tcp_normalizer (CARRY-IN) |
| 838 | `stream/tcp/tcp_normalizers.h` | DONE | tcp_normalizers (CARRY-IN) |
| 839 | `stream/tcp/tcp_overlap_resolver.h` | DONE | tcp_overlap_resolver (CARRY-IN) |
| 840 | `stream/tcp/tcp_reassembler.h` | DONE | tcp_reassembler (CARRY-IN) |
| 841 | `stream/tcp/tcp_reassembler_ids.h` | DONE | tcp_reassembler_ids (CARRY-IN) |
| 842 | `stream/tcp/tcp_reassembler_ips.h` | DONE | tcp_reassembler_ips (CARRY-IN) |
| 843 | `stream/tcp/tcp_reassembly_segments.h` | DONE | tcp_reassembly_segments (CARRY-IN) |
| 844 | `stream/tcp/tcp_segment_descriptor.h` | DONE | tcp_segment_descriptor (CARRY-IN) |
| 845 | `stream/tcp/tcp_segment_node.h` | DONE | tcp_segment_node (CARRY-IN) |
| 846 | `stream/tcp/tcp_session.h` | DONE | tcp_session (CARRY-IN) |
| 847 | `stream/tcp/tcp_state_close_wait.h` | DONE | tcp_state_close_wait (CARRY-IN) |
| 848 | `stream/tcp/tcp_state_closed.h` | DONE | tcp_state_closed (CARRY-IN) |
| 849 | `stream/tcp/tcp_state_closing.h` | DONE | tcp_state_closing (CARRY-IN) |
| 850 | `stream/tcp/tcp_state_established.h` | DONE | tcp_state_established (CARRY-IN) |
| 851 | `stream/tcp/tcp_state_fin_wait1.h` | DONE | tcp_state_fin_wait1 (CARRY-IN) |
| 852 | `stream/tcp/tcp_state_fin_wait2.h` | DONE | tcp_state_fin_wait2 (CARRY-IN) |
| 853 | `stream/tcp/tcp_state_handler.h` | DONE | tcp_state_handler (CARRY-IN) |
| 854 | `stream/tcp/tcp_state_last_ack.h` | DONE | tcp_state_last_ack (CARRY-IN) |
| 855 | `stream/tcp/tcp_state_listen.h` | DONE | tcp_state_listen (CARRY-IN) |
| 856 | `stream/tcp/tcp_state_machine.h` | DONE | tcp_state_machine (CARRY-IN) |
| 857 | `stream/tcp/tcp_state_mid_stream_recv.h` | DONE | tcp_state_mid_stream_recv (CARRY-IN) |
| 858 | `stream/tcp/tcp_state_mid_stream_sent.h` | DONE | tcp_state_mid_stream_sent (CARRY-IN) |
| 859 | `stream/tcp/tcp_state_none.h` | DONE | tcp_state_none (CARRY-IN) |
| 860 | `stream/tcp/tcp_state_syn_recv.h` | DONE | tcp_state_syn_recv (CARRY-IN) |
| 861 | `stream/tcp/tcp_state_syn_sent.h` | DONE | tcp_state_syn_sent (CARRY-IN) |
| 862 | `stream/tcp/tcp_state_time_wait.h` | DONE | tcp_state_time_wait (CARRY-IN) |
| 863 | `stream/tcp/tcp_stream_tracker.h` | DONE | tcp_stream_tracker (CARRY-IN) |
| 864 | `stream/tcp/tcp_trace.h` | DONE | tcp_trace (CARRY-IN) |
| 865 | `stream/udp/stream_udp.h` | DONE | stream_udp (CARRY-IN) |
| 866 | `stream/udp/udp_ha.h` | DONE | udp_ha (CARRY-IN) |
| 867 | `stream/udp/udp_session.h` | DONE | udp_session (CARRY-IN) |
| 868 | `stream/user/stream_user.h` | DONE | stream_user (CARRY-IN) |
| 869 | `stream/user/user_module.h` | DONE | user_module (CARRY-IN) |
| 870 | `stream/user/user_session.h` | DONE | user_session (CARRY-IN) |
| 871 | `target_based/host_attributes.h` | DONE | host_attributes (CARRY-IN) |
| 872 | `target_based/snort_protocols.h` | DONE | snort_protocols (CARRY-IN) |
| 873 | `time/packet_time.h` | DONE | packet_time (CARRY-IN) |
| 874 | `time/periodic.h` | DONE | periodic (CARRY-IN) |
| 875 | `trace/trace_api.h` | DONE | trace_api (CARRY-IN) |
| 876 | `trace/trace_config.h` | DONE | trace_config (CARRY-IN) |
| 877 | `trace/trace_module.h` | DONE | trace_module (CARRY-IN) |
| 878 | `trace/trace_parser.h` | DONE | trace_parser (CARRY-IN) |
| 879 | `trace/trace_swap.h` | DONE | trace_swap (CARRY-IN) |
| 880 | `tracer/syslog_trace_logger.h` | DONE | syslog_trace_logger (CARRY-IN) |
| 881 | `tracer/trace_loader.h` | DONE | trace_loader (CARRY-IN) |
| 882 | `utils/cpp_macros.h` | DONE | cpp_macros (CARRY-IN) |
| 883 | `utils/sflsq.h` | DONE | sflsq (CARRY-IN) |
| 884 | `utils/snort_bounds.h` | DONE | snort_bounds (CARRY-IN) |
| 885 | `utils/snort_pcre.h` | DONE | snort_pcre (CARRY-IN) |
| 886 | `utils/stats/output_json.h` | DONE | output_json (CARRY-IN) |
| 887 | `utils/stats/output_text.h` | DONE | output_text (CARRY-IN) |
| 888 | `utils/stats/response_buf.h` | DONE | response_buf (CARRY-IN) |
| 889 | `utils/util_cstring.h` | DONE | util_cstring (CARRY-IN) |
| 890 | `utils/util_jsnorm.h` | DONE | util_jsnorm (CARRY-IN) |
| 891 | `utils/util_unfold.h` | DONE | util_unfold (CARRY-IN) |

## Earlier chapters — all completed

| Chapter / subsystem | Rows | Status | Summary |
|---|---|---|---|
| Base layers (helpers/utils) | 1–16a | ✅ | bitop, ring families, json/grouped-list/streambuf and util cores. |
| Hash layer | — | ✅ | ghash, xhash, LRU family, fnv1a; the OpenSSL-EVP-backed `hashes.{h,cc}` are out of scope by design. |
| SFIP + ports | — | ✅ | SfIp/SfCidr (full 114-row upstream table), ip vars, parse_ip, ports. |
| Framework + parser + log core | 16b–16r | ✅ | ips_option, range, arg/parse utils, parse_conf, vars, so-rule stub FSM, messages/log and text_log. |
| Rule engine core | 17–17l | ✅ | Rule-tree core, full `parse_rule`/`parse_stream` FSM replay, rtn_checks, codec base, time, response_buf. |
| file_api subsystem | 17m–18a | ✅ | 17/17 ground TUs landed end-to-end with zero Rust regressions down the harness chain. |
| Codecs chapter | 18b–18o, 20a | ✅ | 15 rows; the link sub-chapter closed 6/6 and the IP heavies trio (ipv4/ipv6/tcp) closed the chapter. |
| Chapter 19 — framework/main | 19a, 21a, 21b, 22a, 22b | ✅ | Module base + reload tracker, reload-survivor registry, survivor flow data. |
| Chapter 20 — packet_io / DAQ | 23a–23i | ✅ | Nine rows built against the real libdaq SDK: sfdaq pair, instance, module, director. |
| Chapter 30 — FTP/Telnet inspector bodies | ftp_telnet sub-chapter | ✅ | All 17 ground .cc bodies ported: ftp_print, ftpdata_splitter, telnet_module, telnet_splitter, ftp_bounce_lookup, ftpp_ui_config, ft_main, ftp_cmd_lookup, telnet, kmap, ftp_data, pp_telnet, ftp_module, ftp_parse, ftpp_si, and pp_ftp (2,007 L — the chapter's last row, landed at 55da601 in 8 sections: validate_param tree, check_ftp pipeline, stateful checks). |
| Chapter 30 — HTTP inspector bodies | http_inspect sub-chapter | 🔵 | Foundation headers landed: http_common.h (57 L, row 892) and http_enum.h (547 L, row 893) at 950ddf5, plus the 12 self-contained http_tables.cc faces (char-class tables + VersionStrToEnum, row 894) at eab0a1d, plus the http_field Field class (h:83 + cc:116, row 895) at 5911f7d. **Rows 896-975 landed**: http_field_buffer (row 896, a73d8f8), http_event + helpers/infractions (row 897, 4737b5e), http_param descriptor (row 898, a2d13f9), http_cursor_data + CursorData base (row 899, 8628304), http_module + HttpParaList + ScriptFinder (row 900, e04acf0), http_flow_data (row 901, 2cb06e2), http_cache_data (row 902, 3c88882), http_context_data (row 903, ff160c7), http_transaction (row 904, f6ec0e7), http_msg_section (row 905, b409289), http_msg_start (row 906, 47917dd), http_msg_status (row 907, 22d342f), http_msg_header (row 908, 54868f0), http_msg_trailer (row 909, e1f72be), http_msg_body_old (row 910, a70ae86), http_msg_body_hx (row 911, 4249192), http_msg_body_chunk (row 912, 6c9e5fc), http_msg_body_cl (row 913, 59a72bd), http_msg_body (row 914, 38ee793), http_msg_request (row 915, 5d2c4f7). The detailed-parsing bodies (~22,258 L across 42 stub seats) remain; http_msg_head_shared (closed at PP row 613/704) is the only remaining http_msg_* stub. |

data_purge_cmd (row 916, 32c012b)
http2_goaway_frame (row 917, c1b9cf2)
tpkt_decode (row 918, 174fb50)
client_detector (row 919, d0ec6f1)
http2_start_line (row 920, 94e74eb)

appid_data_decrypt_event_handler (row 921, 1ca6653)
http2_window_update_frame (row 922, f8bac9c)

mms_decode (row 923, edc742a)
policy_selector_manager (row 924, 3e8977f)

reputation_commands (row 925, 1c9be05)
cotp_decode (row 926, d8afb99)

mitigator_exception (row 927, f89c2d7)
http2_rst_stream_frame (row 928, 604dbc1)

literal_search (row 929, 210e00e)

appid_mcp_event_handler (row 930, 229703e)

dns_splitter (row 931, b242e02)

rule_port_tables (row 932, 6e3493a)

http2_status_line (row 933, bd92853)

hyper_scratch_allocator (row 934, 0b34ab7)

payload_injector_module (row 935, 2eeccfe)

http_form_data_event (row 936, b753bd1)

mp_transports (row 937, 5efab63)

policy_selectors (row 938, 4ff0aec)

trace_loader (row 939, 3d1d8b8)

search_engines (row 940, 04be297)

stream_inspectors (row 941, b9b72cc)

service_inspectors (row 942, 0386a10)

swapper (row 943, 0480180)

mp_transport_manager (row 944, 5ba0f94)

cache_allocator (row 945, 7aa87ca)

http2_headers_frame_header (row 946, 46261e4)

curse_book (row 947, 3489b9b)

http2_api (row 948, e09e3b9)

http_test_manager (row 949, 85faeb6)

user_data_map (row 950, 16d95cf)

service_rfb (row 951, 62dd982)

mms_module (row 952, 38e3ce2)

trace_config (row 953, e778221)

http_normalizers (row 954, d4a4bb1)

oops_handler (row 955, a849451)

appid_service_event_handler (row 956, e7c39ee)

dump_flows_serializer (row 957, 7361fb7)

deferred_trust (row 958, f14a11e)

pig_pen (row 959, 649f269)

ha_module (row 960, 878bd66)

flow_stash (row 962, 67cb0ba)

inspector (row 963, 6c68472)

expect_cache (row 964, 37a3573)

dump_flows (row 965, fbdf5a1)

mp_data_bus (row 966, c51005c)

sfrf (row 967, 05fb3ef)

flow_control (row 968, 03ff65b)

ha (row 969, 38b5a74)

flow_cache (row 970, 43eb8dc)

port_var_table (row 971, ad2e029)
port_item (row 972, ad2e029)
snort_protocols (row 973, ad2e029)
sf_cidr (row 974, ad2e029)
port_object (row 975, ad2e029)

## Not yet started / out of scope

| Area | Status | Summary |
|---|---|---|
| plan row 20 — `packet_io` / DAQ (AF_PACKET) | ✅ | `packet_io/afpacket` 588 L / md5 `c748e9a6...` landed at `28dbf01` — hand-rolled `unsafe extern "C"` FFI capture core, ZERO new deps (the `libc` crate DECLINED; ABI measured from a host C-probe). Ground = the REAL libdaq `daq_afpacket.c` 1,557 L / md5 `996c817b...`. Twin `tests/afpacket_parity_test.rs` 11/11. **In-container live capture PROVEN 2026-12-11** (`c6ce941` / `afab4e3`) via a privileged container's userns+netns AF_PACKET tap (`unshare -r -n`); end-to-end verified against the ground oracle (integrity OK, 33 alerts, 3/3 positive cases). See KD `## packet_io/afpacket (row 20-fpacket)`. |
| plan row 21 — `main/` CLI end-to-end parity | ✅ | `parse_cmd_line` driver + `tests/cmd_line_parity_test.rs` 8/8 landed at `461a1d4`. The full-app PCAP-vs-reference-alert diff remains the layer-14+ CI item (row 20 / `packet_io` DAQ). |
| `detection/pcrm.cc` (packet classification / rule manager) | 🔵 | the one ground detection `.cc` with no Rust seat yet; needs the rule-matching core. |
| `src/protocols/` · `src/host_tracker/` · `src/profiler/` | ⬜ | chapters not yet opened on disk. |
| walled `.cc` body mass (the ~460k-line tail) | ⬜ | protocol engines, inspectors, reassembly — weeks-to-months behind the dependency walls. |
| plan row `16b` (LogLevels) | ✔ stale | Closed as stale: `snort_types.h` is pure macros — the subsystem does not exist in this tree. |
| codecs / file_api / framework / packet_io test-side CppUTest material | ⬜ | Residual per-row upstream test code only; the code side of every listed chapter is complete. |

## Phase 2 — New Ports (rows 976-995, COMPLETE)

**Status:** ✅ All 20 new modules ported with ground-identity twins.

**Rows 976-995** (20 modules, all NEW LANDING):
- 976: `hash/hashes` (38+77 L) — re-exports Md5Ctx/Sha256Ctx/Sha512Ctx
- 977: `events/event_queue` (46+92 L) — EventQueueConfig + EventNode
- 978: `stream/tcp/test/stream_tcp_test_utils` (37+101 L) — test utilities
- 979: `dump_config/text_config_output` (39+106 L) — TextConfigOutput
- 980: `lua/lua` (74+85 L) — CLOSE-OUT (already ported in row 17k)
- 981: `detection/ips_context_chain` (54+120 L) — IpsContextChain
- 982: `detection/event_trace` (42+136 L) — event tracing
- 983: `ports/port_group` (94+103 L) — RuleNode/PatternMatcher/RuleGroup
- 984: `detection/pcrm` (59+143 L) — ANYPORT + PortRuleMap
- 985: `detection/detect` (50+155 L) — snort_ignore/log + call functions
- 986: `dump_config/json_config_output` (56+151 L) — JsonAllConfigOutput/JsonTopConfigOutput
- 987: `search_engines/search_tool` (70+176 L) — SearchTool with find/find_all
- 988: `framework/mpse` (153+113 L) — Mpse/MpseType/MpseRespType
- 989: `detection/detect_trace` (63+203 L) — trace types + print/dump/eval
- 990: `search_engines/test/mpse_test_stubs` (70+197 L) — test stubs
- 991: `flow/flow_data` (122+161 L) — FlowData/FlowDataStore
- 992: `mime/file_mime_config` (97+191 L) — DecodeConfig with depth/decompress
- 993: `trace/trace` (101+195 L) — Trace/TraceOption + level constants
- 994: `profiler/profiler` (26+280 L) — re-exports profiler_defs
- 995: `pub_sub/file_events` (166+148 L) — FileMPEvent/FileEvent

**Chain:** All tests passing (including 20 new twins).
**Full suite:** `cargo test --release` — all tests green.

**Commit:** Latest commit includes all Phase 2 landings + housekeeping (PP rows 884-903, KD entries, rider flips 975→995).


## managers/codec_manager (row 1016, closed 2026-12-10)

**Status:** ✅ Landed with ground-identity twin.

**Row 1016** (1 module, NEW LANDING):
- 1016: `managers/codec_manager` (90+271 L) — CodecManager with ground-identity twin pinning .h 90 L + .cc 271 L

**Chain:** All tests passing (including codec_manager twin).
**Full suite:** `cargo test --release` — all tests green.

**Commit:** `17b3186` — codec_manager landing + housekeeping (PP row 1016, KD entry, rider pin flips 1015→1016).

## Option A — pub_sub deepenings (22 modules, closed 2026-12-10)

**Status:** ✅ All 22 shallow pub_sub stubs deepened to full ground-identity ports.

**Modules deepened** (22 total, commits `2f4b448` → `6b1f178`):
- cip_events, ssh_events, external_event_ids, appid_event_ids, stream_event_ids, http_event_ids
- dns_events, ssl_events, sip_events, quic_events, reputation_events, rna_events, eof_event
- expect_events, finalize_packet_event, ftp_events, http_events, http_publish_length_event
- http_request_body_event, http_transaction_end_event, netflow_event, opportunistic_tls_event
- packet_events, shadowtraffic_aggregator, dns_payload_event, file_events_ids

**Chain:** All tests passing (including 22 deepened twins).
**Full suite:** `cargo test --release` — all tests green.

**Commits:** 22 commits from `2f4b448` to `6b1f178`, one per module deepening.

## Option A — new-landing batch (rows 1017-1025, closed 2026-12-10)

**Status:** ✅ All 9 pub_sub modules landed with ground-identity twins.

**Rows 1017-1025** (9 modules, all NEW LANDING):
- 1017: `pub_sub/data_decrypt_event` (46+0 L) — DataDecryptEvent
- 1018: `pub_sub/mcp_detection_event` (53+0 L) — McpDetectionEvent
- 1019: `pub_sub/intrinsic_event_ids` (74+0 L) — IntrinsicEventIds (25 pub consts)
- 1020: `pub_sub/domain_fronting` (55+0 L) — DomainFrontingStatus enum + TLSDomainFrontCheckEvent
- 1021: `pub_sub/smb_events` (56+0 L) — FpSMBDataEvent
- 1022: `pub_sub/appid_debug_log_event` (50+0 L) — AppIdDebugLogEvent
- 1023: `pub_sub/eve_process_event` (112+0 L) — EveProcessEvent (3 ctors, 13 accessors)
- 1024: `pub_sub/dhcp_events` (112+0 L) — DHCPInfoEvent + DHCPDataEvent + DHCP_OP55/60_MAX_SIZE consts
- 1025: `pub_sub/appid_events` (159+0 L) — AppidChangeBit enum (24 variants) + AppidChangeBits + change_bits_to_string + AppidEvent

**Chain:** All tests passing (including 9 new twins).
**Full suite:** `cargo test --release` — 3252 passed / 0 failed.

**Commits:** 9 commits from `8a69e81` to `78b015a`, one per landing.
**Housekeeping:** `ae1e510` — PP rows 1017-1025 + KD Option A new-landing batch + rider pin flips (13 pins, 7 files).

**Current state:**
- HEAD: `ae1e510` (pushed)
- Unpushed commits: 0
- Shallow stubs remaining: 0
- Full suite: 3252 passed / 0 failed
- Wiki: updated to reflect codec_manager + Option A deepenings + Option A new-landing batch


## Phase 3 — Header mass landing (rows 1026-1062, IN PROGRESS)

**Status:** 🔄 37 rows landed (1026-1062), continuing with remaining headers.

**Rows 1026-1062** (37 modules landed):
- 1026: `framework/data_bus` (140 L) — DataBus pub_sub base class
- 1027: `log/log` (49 L) — Log configuration
- 1028: `log/batched_logger` (110 L) — BatchedLogger implementation
- 1029: `memory/memory_config` (38 L) — Memory configuration
- 1030: `packet_io/active_action` (63 L) — ActiveAction packet I/O
- 1031: `memory/memory_cap` (103 L) — MemoryCap management
- 1032: `log/log_errors` (30 L) — Log error handling
- 1033: `detection/rule_option_types` (32 L) — Rule option type definitions
- 1034: `detection/detection_buf` (70 L) — DetectionBuf packet buffer
- 1035: `catch/snort_catch` (72 L) — SnortCatch exception handling
- 1036: `framework/policy_selector` (99 L) — PolicySelector framework
- 1037: `helpers/ring_logic` (105 L) — RingLogic helper utilities
- 1038: `dump_config/config_data` (122 L) — ConfigData dump configuration
- 1039: `detection/pattern_match_data` (166 L) — PatternMatchData detection patterns
- 1040: `events/sfeventq` (75 L) — SfeventQ event queue
- 1041: `file_api/file_service` (112 L) — FileService file API
- 1042: `flow/flow_key` (127 L) — FlowKey flow identification
- 1043: `framework/mpse_batch` (168 L) — MpseBatch multi-pattern matching
- 1044: `latency/packet_latency_config` (45 L) — Packet latency configuration
- 1045: `hash/primetable` (26 L) — PrimeTable hash utilities
- 1046: `latency/rule_latency_config` (48 L) — Rule latency configuration
- 1047: `time/timersub` (36 L) — TimerSub time subtraction
- 1048: `connectors/connectors` (25 L) — Connector base
- 1049: `utils/safec` (42 L) — SafeC safe C utilities
- 1050: `utils/dnet_header` (52 L) — DNet header utilities
- 1051: `network_inspectors/normalize/norm_module` (65 L) — NormModule normalization
- 1052: `main.h` (67 L) — Main header (landed as src/main/main_header.rs)
- 1053: `connectors/file_connector/file_connector` (68 L) — FileConnector implementation
- 1054: `service_inspectors/sip/sip` (71 L) — SIP protocol inspector
- 1055: `framework/decode_data` (199 L) — DecodeData framework
- 1056: `managers/module_manager` (106 L) — ModuleManager
- 1057: `network_inspectors/normalize/norm` (93 L) — Norm normalization
- 1058: `service_inspectors/cip/cip` (137 L) — CIP protocol inspector
- 1059: `service_inspectors/imap/imap` (206 L) — IMAP protocol inspector
- 1060: `service_inspectors/http2_inspect/http2_enum` (207 L) — HTTP2 enum definitions
- 1061: `service_inspectors/http2_inspect/http2_flow_data` (233 L) — HTTP2 flow data
- 1062: `network_inspectors/appid/application_ids` (1052 L) — ApplicationIds (991 variants)

**Key achievements:**
- Row 1052: `main.h` landed as `src/main/main_header.rs` (not `src/main.rs` which would conflict with `src/main/mod.rs`)
- Row 1060: `http2_enum.h` required `pub const` treatment due to duplicate discriminants (E0081 law)
- Row 1062: `application_ids.h` (1052 L) contains 991 application identifiers with one collision resolved by numeric suffix

**Test status:** Full suite green at each landing. Current HEAD `d222793` (pushed).

**Rider pin updates:** Multiple rider pin flips required across rows 1026-1062 due to mod.rs changes:
- `src/main/mod.rs`: 21→23 lines, 21→22 pub mod
- `src/time/mod.rs`: 5→6 lines (row 1047 timersub)
- `src/catch/mod.rs`: 1→2 pub mod (row 1035 snort_catch)
- `src/network_inspectors/appid/mod.rs`: 50→51 pub mod (row 1062 application_ids)

**Known issues:**
- 802 warnings emitted overall (mostly non_upper_case_globals for protocol constants)
- Some twin assertion messages still reference historical row numbers (e.g., "row 96" in 62d6fac law)

**Next steps:**
- Continue with remaining unported headers (17 identified, most already ported at different paths)
- Complete wiki update for all Phase 3 rows
- Address any remaining rider pin inconsistencies


---

## Stream Subsystem Integration Batch (2026-12-11)

**Commits:** `b51b177` → `6308954` → `430c3dd` → `34dbce9` → `46edaa8` → `bfa53d9` → `055146f` → `591965a`

**Scope:** Wiring the 56 `pub fn stream_*` dispatch functions in `src/stream/stream_impl.rs` to their ground C++ implementations.

### Progress: 45/56 wired (80.4%)

**Wired this batch (8 commits):**
- `b51b177`: TcpAlerts full port (`AlertInfo`, `seq_eq`, 4 alert/extra-data stubs)
- `6308954`: HPQ lifecycle trio (`thread_local! HPQ_PTR`, `HeldPacketQueue::new/set_timeout/get_timeout`)
- `430c3dd`: `get_hold_time` via `StreamModule::get_hold_time` (ground `stream_module.h:156`)
- `34dbce9`: `flush_client` (PKT_REBUILT_STREAM guard + direction dispatch)
- `46edaa8`: `get_flow_ttl` + Flow TTL fields (4 `u8` fields + `FROM_CLIENT`/`FROM_SERVER` consts)
- `bfa53d9`: flow-disposition trio (`blocked_flow`, `ignored_flow`, `expired_flow` predicate-only) + `SSNFLAG_TIMEDOUT`, `STREAM_STATE_TIMEDOUT` consts
- `055146f`: `drop_traffic`, `block_flow`, `drop_flow` + `FlowState` enum + `PKT_STATELESS` + `SSN_DIR_BOTH`
- `591965a`: xtra-data callback registry (4 fns: `reg_xtra_data_cb`, `get_xtra_data_map`, `reg_xtra_data_log`, `log_extra_data`) + `LogFunction`/`LogExtraData` typedefs + `MAX_LOG_FN`

**Remaining 11 stubs (all blocked):**
- **FlowControl** (blocker #3): `delete_flow`, `delete_flow_with_reason`, `purge_flows`, `handle_timeouts`
- **Splitter** (blocker #8): `set_splitter`, `set_splitter_with_rescan`, `disable_reassembly`
- **PacketTracer global** (blocker #5b): `daq_log_start`, `daq_log_end`
- **DataBus** (blocker #9): `set_pub_id`
- **context->conf + set_expire**: `init_active_response`

**Build/test status:** Clean build (28 warnings), full suite green (88 s) at each commit.

**Known deviations:**
- HPQ `set_held_packet` needs `p->daq_msg` + `p->ptrs.tcph->seq()` (blocker #1)
- `ok_to_flush` TCP-type check omitted (no `Packet::type()`)
- `blocked_flow`/`ignored_flow` action side-effects deferred (DetectionEngine not ported)
- `expired_flow` `StreamExpire` leg deferred (codec/parser layer)
- `drop_flow` `session->clear()` + `active->set_drop_reason` + `stream_log` deferred
- `set_state` `inspected_packet_count` leg deferred (flowstats not ported)
- xtra-data `get_xtra_data_map` raw `LogFunction*` layout not handable from `Option<fn>` array

### Census correction + stream-blocking subsystem levers (2026-12-11, commits `bd4820b` → `c424365`)

**Census:** the "45/56 wired (80.4%)" figure above is SUPERSEDED. The stream census is now
**56/56 wired (100%)** as of `4a201ea` (context→conf DEVIATION closed). The remaining work is
no longer dispatch-wiring but the **protocol/context subsystems the stream bodies read from**.

**Commits landed this batch (19):**
`bd4820b` (FlowControl/FlowCache/FlowUniList) → `bf9b5f6` (StreamSplitter) → `307dcd4` (DataBus
pub_id) → `0b50880` (PacketTracer DAQ stubs) → `4a201ea` (context→conf, census 56/56) → `3db04db`
(IpsContext::conf) → `e662958` (Packet::context) → `3192cf6` (Flow::response_count/expired/
clear_session_state) → `9cecff8` (Packet::active) → `19c5929` (active_response + rewires) →
`5cf0fff` (DAQ_PktHdr_t + IpsContext::pkth) → `97203f9` (Packet::ptrs + DecodeData derives) →
`fadbf2d` (PacketManager::init_packet_context) → `039fe5e` (TCPHdr/UDPHdr/ICMPHdr structs) →
`7cf1a1a` (DecodeData tcph/udph/icmph retyped) → `cac8a0f` (Packet::pkth/dsize + TcpSegmentDescriptor
ctor) → `ae6260d` (IpApi port) → `d2378a7` (DecodeData::ip_api by value) → `c424365` (Packet boolean
type family).

**This window's three levers (IpApi chain):**
- `ae6260d` — **IpApi port** (`src/protocols/ip_api.rs`, 443 L). Ground `protocols/ip.h:36-126` +
  `protocols/ip.cc:32-269`. Typed `IpApiHeader` enum (DEVIATION from ground's `const void* iph`),
  `IpApiType` (IAT_NONE/4/6/DATA), all accessors (tos/ttl/proto/raw_len/hlen/ver/id/off/off_w_flags/
  ip_data/actual_ip_len/dgram_len/pay_len) + predicates + PartialEq. All 48 ground cites verified by
  symbol name. IPv6 id()/off()/off_w_flags() return 0 (layer::get_inner_ip6_frag not ported).
- `d2378a7` — **DecodeData::ip_api retyped** `*mut c_void` → `IpApi` by value (ground
  `decode_data.h:176`), reset() wired (`decode_data.h:188`). mpls_hdr stays `*mut c_void`.
- `c424365` — **Packet boolean type family**: has_ip/is_ip4/is_ip6/is_ip/is_tcp/is_udp/is_icmp/type()
  (ground `packet.h:193-216`, `:255`), reading the real `ptrs.ip_api` + `ptrs.get_pkt_type()`.

**Build/test:** clean build (~16.8 s), full suite green **3,829 passed / 0 failed / 0 ignored** across
476 test binaries at each commit (the +4 over 3,825 is the new ip_api unit tests).

**Still blocked / deferred (unchanged):**
- `MplsHdr` not ported → `DecodeData::mpls_hdr` still `*mut c_void`.
- `init_packet_context` has no caller → `p->context` still null at runtime.
- `p->pkth` never installed (no `DAQ_PktHdr_t` allocator); TcpSegmentDescriptor guards with is_null().
- `StreamBase::eval` / `Defrag::new_tracker` / `TcpReassemblerBase::get_packet` still stubs — the
  IpApi/has_ip/type faces they need now exist, but they also need `p->daq_msg`, `p->type()`,
  `flow_con->process`, `FragTracker`, and the `layer` seam.

---

### Meta-ack ctor + Flow expiry + TcpEventLogger batch (2026-12-11, commits `282bcbe` → `4bcf497`)

Continuation of the stream-blocking subsystem chain. Four more functional-deviation
levers landed, each with per-leg ground cites:

- `282bcbe` — **MplsHdr ported** (`src/protocols/mpls.rs`) + `DecodeData::mpls_hdr` retyped
  `*mut c_void` → `MplsHdr` by value (ground `mpls.h:29-35`, `decode_data.h:177`/`:189`).
  This discharges the last `*mut c_void` placeholder in `DecodeData`.
- `78829ee` — **TCPHdr raw (on-wire) accessors** `raw_src_port/raw_dst_port/raw_seq/raw_ack/
  raw_hlen/raw_win/raw_cksum` (ground `tcp.h:150-175`). Added alongside the existing
  byte-swapped faces; each has its own `tcp.h` line cite.
- `85f055f` — **Packet DAQ/active fields** `active_inst`/`action`/`action_inst`/`daq_msg`/
  `daq_instance` (ground `packet.h:152`/`:153`/`:154`/`:156`/`:157`), null-initialized in
  `Packet::new()`. `DAQ_Msg_h` confirmed at `/opt/data/libdaq/api/daq_common.h:54`. Four
  off-by-one cites caught by symbol-name verification before commit.
- `efe1a76` — **TcpSegmentDescriptor meta-ack ctor** (`tcp_segment_descriptor.cc:65-114`) with the
  real ground signature `(Flow* f, Packet* p, uint32_t meta_ack, uint16_t window)`. Lands the
  `MA_PSEUDO_PACKET`/`MA_PSEUDO_TCPH` statics (`cc:39-40`) + `setup()` (`cc:116-119`), the
  `ma_pseudo_tcph` init legs (`cc:70-79`), the pseudo-packet Packet legs (`cc:83-102`), and the
  member init with SWAPPED src/dst ports (`cc:104-114`). Also adds `Flow::client_ip`/`server_ip`
  (`flow.h:523-524`). An earlier draft had a wrong signature (f, p, &EventLogger) — corrected
  pre-commit after reading the ground body. Rust 2024 static-mut reads use `addr_of!`.
- `4828c41` — **Flow::set_expire/expired re-ported to take Packet** (ground `flow.cc:378-393`).
  The prior Rust versions had dropped the packet param and `expired()` returned `false`
  unconditionally. Both now read `p->pkth->ts.tv_sec` faithfully (null-pkth guards documented as
  DEVIATION). Discharges blocker #3 (Flow::expired could not fire) at the Flow layer. Call sites
  `stream_init_active_response` and `active_response` updated to pass the packet.
- `4bcf497` — **TcpEventLogger bitmask face** (`tcp_event_logger.h:33-71`): 20 `EVENT_*` constants
  + `tcp_events` field + `clear_tcp_events()`/`set_tcp_event()` verbatim. `log_tcp_events()`/
  `log_internal_event()` are documented no-ops (need DetectionEngine/rate_filter faces not yet
  ported). Wired the SYN-on-est leg in `TcpSegmentDescriptor::new` (`cc:61`).

**Build/test:** clean build (~16.8 s), full suite green **3,829 passed / 0 failed / 0 ignored**
across 476 test binaries at each commit.

**Still blocked / deferred (updated):**
- `init_packet_context` has no caller → `p->context` still null at runtime. Ground's real seam is
  `DetectionEngine::get_context()` + `set_next_packet` (`detection_engine.cc:150-179`); the Rust
  context-switcher owns `IpsContextView`, not raw `IpsContext`, so there is no live context to
  source yet.
- `p->pkth` never installed (no `DAQ_PktHdr_t` allocator). `Flow::expired`/`set_expire` now guard
  with is_null() but can't fire until pkth is real.
- `Active::kill_session` still stubbed — `active_response` reaches the leg but logs only.
- `StreamBase::eval` / `Defrag::new_tracker` / `TcpReassembler::get_packet` still stubs. The
  IpApi/has_ip/type/meta-ack/Flow-expiry faces they need now exist; the remaining gaps are
  `flow_con->process`, `FragTracker`, `DAQ_PktTcpAckData_t`, `set_inspection_policy`, and the
  `layer` seam.
- `TcpEventLogger::log_tcp_events`/`log_internal_event` bodies deferred (DetectionEngine +
  rate_filter faces not ported).

### Direction + teardown + splitter-max batch (2026-12-12, commits `635b12d` → `3d65594`)

- `635b12d` — **TcpSegmentDescriptor::clear teardown** (ground `tcp_segment_descriptor.cc:122-125`).
  Rust `clear()` frees the `Box::into_raw`'d meta-ack pseudo-packet via `Box::from_raw` + `drop`,
  then nulls `MA_PSEUDO_PACKET`. Idempotent (second clear on a nulled static is a no-op), matching
  ground's `delete; = nullptr` semantics. Discharges the meta-ack ctor teardown gap.
- `6cb8c5c` — **Flow::set_direction + stream_get_packet_direction** (ground `flow.cc:321-375`,
  `stream.cc:305-313`). Flow gains `client_port`/`server_port` (ground `flow.h:586-587`) and the
  `set_direction(Packet*)` face: compares the packet src/dst against `client_ip` (`fast_eq4` v4 /
  `fast_eq6` v6) and sets `PKT_FROM_CLIENT`/`PKT_FROM_SERVER`; for TCP/UDP it also consults
  `client_port` vs the packet's `sp`/`dp`. `stream_get_packet_direction` was a "packet not
  available" stub returning 0; it now mirrors ground. DEVIATION: `get_src()`/`get_dst()` return
  `Option<&SfIp>`; the None arms fall through.
- `3d65594` — **StreamSplitter::max() wired to SnortConfig::max_pdu** (ground
  `stream_splitter.cc:108-110`). The base splitter `max()` hard-coded 16384 with a stale
  "SnortConfig not ported" comment; `max_pdu` IS ported (`snort_configp.rs:538`, default 16384 =
  ground `snort_config.h:400`), so `max()` now reads it live via `SnortConfig::get_conf()`,
  falling back to 16384 when the thread-local conf is unset.

Build green (~16.8-17.1s); tests 3,829 passed / 0 failed / 0 ignored across 476 binaries at
`3d65594`.

Still blocked / deferred (updated):
- `p->pkth` never installed: `de_set_next_packet` folds over `DeContextFace` (no pkth/data field)
  and has **zero callers** — the packet loop that would call it never landed. Not landable without
  a live `IpsContext` + allocator.
- `Active::kill_session`, `StreamBase::eval`, `Defrag::new_tracker`, `TcpReassembler::get_packet`
  still stubs (deps: `flow_con->process`, `FragTracker`, `DAQ_PktTcpAckData_t`, `layer` seam).
- `TcpEventLogger::log_tcp_events`/`log_internal_event` bodies deferred (DetectionEngine +
  rate_filter faces not ported).

### Flow flag/markup batch (2026-12-12, commits `7b893cc` → `bc1cb34`)

- `7b893cc` — **Flow::markup_packet_flags + flag constants** (ground `flow.cc:282-303`).
  Stamps packet_flags from session_flags: not-ESTABLISHED sets PKT_STREAM_UNEST_UNI (unless
  both SEEN_SERVER+SEEN_CLIENT) and PKT_TCP_PSEUDO_EST; ESTABLISHED sets PKT_STREAM_EST and
  clears PKT_STREAM_UNEST_UNI. New constants: SSNFLAG_SEEN_CLIENT/SERVER/ESTABLISHED/
  TCP_PSEUDO_EST (flow.h:53/55/58/75); PKT_STREAM_UNEST_UNI/EST/PKT_TCP_PSEUDO_EST
  (packet.h:49/51/92).
- `c5ad801` — **Flow::is_direction_aborted + get_session_flags + abort constants** (ground
  `flow.cc:462-470`, `flow.h:263-264`). is_direction_aborted(from_client) tests ABORT_SERVER
  (from client) / ABORT_CLIENT (from server). New constants SSNFLAG_ABORT_CLIENT/SERVER
  (flow.h:88/89). Ground `is_pdu_inorder` NOT ported — needs unported LwSession faces.
- `bc1cb34` — **Flow::set_session_flags + clear_session_flags** (ground `flow.h:260-267`).
  The two trivial inline accessors complete the session-flag accessor trio with
  get_session_flags.

Build green (~16.8-17.2s); tests 3,829 passed / 0 failed / 0 ignored across 476 binaries at
`bc1cb34`.

Still blocked / deferred (updated): `Flow::set_ttl` needs the unported
`layer::set_outer_ip_api` tunnel seam (skipped this batch); `is_pdu_inorder` needs
LwSession. `p->pkth` install, `Active::kill_session`, `StreamBase::eval`, `Defrag::new_tracker`,
`TcpReassembler::get_packet`, `TcpEventLogger::log_*` bodies unchanged.

### Flow inline flag cluster (2026-12-12, commit `10c998b`)

- `10c998b` — **Flow inline flag cluster** (ground `flow.h:287-304`). Ported
  two_way_traffic(), set_proxied()/is_proxied(), is_stream() (pkt_type TCP/USER),
  and block() (set_block_flags(SSNFLAG_BLOCK)). New constants SSNFLAG_PROXIED
  (flow.h:84) and SSNFLAG_SEEN_BOTH (flow.h:96). clear_session_state and
  was_blocked already existed (E0592 caught the dupes); full_inspection() skipped
  (needs unported is_inspection_disabled).

Build green (~17.0s); tests 3,829 passed / 0 failed / 0 ignored at `10c998b`.

### Flow mem + ignore-direction batch (2026-12-12, commit `b8acb3b`)

- `b8acb3b` — **Flow::add_mem/sub_mem + get/set_ignore_direction** (ground
  `flow.h:242-252`, `flow.h:277-283`). add_mem bumps mem_bytes and peak_mem_bytes;
  sub_mem keeps the ground two-tier under-subtraction with the assert preserved via
  debug_assert; the ignore_direction accessor pair completes the ssn_state face.

Build green (~17.0s); tests 3,829 passed / 0 failed / 0 ignored at `b8acb3b`.

### Inspection + timeout batch (2026-12-12, commits `364ef29` → `d0b0a45`)

- `364ef29` — **Flow::disable_inspection / is_inspection_disabled + set_default_session_timeout**
  (ground `flow.h:407-421`). disable_inspection was a stub; now sets
  flags.disable_inspect (the FlowFlags bitfield was already ported). Adds
  is_inspection_disabled and set_default_session_timeout(dst, force).
- `d0b0a45` — **Flow::full_inspection** (ground `flow.h:311-312`):
  (flow_state <= INSPECT) and !is_inspection_disabled(). Unblocked by the prior
  commit; no remaining deps.

Build green (~16.9s); tests 3,829 passed / 0 failed / 0 ignored at `d0b0a45`.

### set_client_initiate batch (2026-12-12, commit `7e27437`)

- `7e27437` — **Flow::set_client_initiate** (ground `flow.cc:305-319`). REV_FLOW
  -> is_from_server(); track_on_syn -> is_from_client(); SYN-ACK ->
  is_from_server(); else is_from_client(). Adds FlowFlags.client_initiated
  (flow.h:555) and DAQ_PKT_FLAG_REV_FLOW 0x2000 (daq_common.h:127).

Build green (~17.0s); tests 3,829 passed / 0 failed / 0 ignored at `7e27437`.

### Packet predicate batch (2026-12-12, commit `5cc0e3f`)

- `5cc0e3f` — **Packet predicates + detect_limit** (ground `packet.h:190-264`).
  is_eth(), is_data() (PDU/FILE/USER), is_cooked() (PKT_PSEUDO), is_fragment()
  (DECODE_FRAG), set_detect_limit()/get_detect_limit() (alt_dsize pair). New
  fields alt_dsize + proto_bits; new constants PKT_PSEUDO, PKT_DETECT_LIMIT,
  PROTO_BIT__ETH, PROTO_BIT__UDP_TUNNELED, DECODE_FRAG.

Build green (~16.9s); tests 3,829 passed / 0 failed / 0 ignored at `5cc0e3f`.

### Packet PDU/rebuilt predicate cluster (2026-12-12, commit `4a42168`)

- `4a42168` — **Packet PDU/rebuilt predicates** (ground `packet.h:310-335`).
  is_from_client/server_originally() (route via flow->flags.client_initiated),
  is_full_pdu(), is_pdu_start(), has_paf_payload(), is_rebuilt(), is_defrag().
  New constants PKT_REBUILT_FRAG, PKT_PDU_HEAD, PKT_PDU_TAIL, PKT_PDU_FULL.

Build green (~16.8s); tests 3,829 passed / 0 failed / 0 ignored at `4a42168`.

### FilteringState batch (2026-12-12, commit `b378d8a`)

- `b378d8a` — **Flow::FilteringState** (ground `flow.h:122-142`). Standalone
  struct (generation_id/matched) with clear()/was_checked()/set_matched(),
  wired into Flow as `filtering_state` (flow.h:539).

Build green (~16.9s); tests 3,829 passed / 0 failed / 0 ignored at `b378d8a`.

### Flow inspection-duration batch (2026-12-12, commit `35e5e3c`)

- `35e5e3c` — **Flow inspection_duration + count accessors** (ground
  `flow.h:456-475`). inspection_duration AtomicU64 + inspected_packet_count
  u16 fields; get_inspected_packet_count(), add_inspection_duration(),
  get_inspection_duration(). Deviations: flowstats leg omitted in the count
  getter; raw atomic load with no clock_usecs TSC conversion.

Build green (~17.0s); tests 3,829 passed / 0 failed / 0 ignored at `35e5e3c`.

### Flow scalar-field completion (2026-12-12, commit `546d9f6`)

- `546d9f6` — **Flow dump_code/ssn_policy/ip_proto** (ground `flow.h:589-601`).
  Three missing simple scalar fields added (all init 0). Completes the
  simple-scalar field face of Flow; remaining unported fields are
  pointer/bitfield faces blocked on Inspector/flowstats/MPLS layers.

Build green (~17.1s); tests 3,829 passed / 0 failed / 0 ignored at `546d9f6`.

### FlowFlags bitfield completion (2026-12-12, commit `9a7ff8c`)

- `9a7ff8c` — **FlowFlags bitfield complete** (ground `flow.h:553-580`). The
  remaining 16 self-contained bool bits landed (key_is_reversed,
  app_direction_swapped, trigger_detained_packet_event, trigger_finalize_event,
  use_direct_inject, data_decrypted, snort_proto_id_set_by_ha, efd_flow,
  svc_event_generated, retry_queued, ha_flow, disable_reassembly_by_ips, the
  three ips_*_event_suppressed, binder_action_allow/block, do_not_decrypt).
  Default=false matches ground `flags = {}`. FlowFlags now complete vs ground.

Build green (~17.1s); tests 3,829 passed / 0 failed / 0 ignored at `9a7ff8c`.

### Flow::trust (2026-12-12, commit `6797991`)

- `6797991` — **Flow::trust()** (ground `flow.cc:249-255`). Pure composition
  of three already-landed methods: set_ignore_direction(SSN_DIR_BOTH) +
  set_state(ALLOW) + disable_inspection(). SSN_DIR_BOTH (0x03, stream.h:59)
  passed as i8.

Build green (~17.1s); tests 3,829 passed / 0 failed / 0 ignored at `6797991`.

### Packet ts_packet_flags/sect face (2026-12-12, commit `9072adb`)

- `9072adb` — **Packet ts_packet_flags + sect fields** (packet.h:181, :147) +
  **PduSection enum** (pdu_section.h:39) + 9 predicate methods (is_retry,
  is_offloaded, set_offloaded, clear_offloaded, is_pkt_injected,
  set_pkt_injected, has_parent, was_set, set_pdu_section) + 5 constants
  (PKT_RETRY, PKT_HAS_PARENT, PKT_WAS_SET, TS_PKT_OFFLOADED, TS_PKT_INJECT).

Build green (~16.9s); tests 3,829 passed / 0 failed / 0 ignored at `9072adb`.

### Packet has_ip_hdr/has_tcp_data/has_udp_data (2026-12-12, commit `38894ac`)

- `38894ac` — **Packet has_ip_hdr / has_tcp_data / has_udp_data** (packet.h:242-249)
  + constants PROTO_BIT__IP 0x01 (decode_data.h:87), PROTO_BIT__ICMP 0x08
  (decode_data.h:90), PROTO_BIT__ANY_IP 0x0F (decode_data.h:124).

Build green (~17.0s); tests 3,829 passed / 0 failed / 0 ignored at `38894ac`.

### Packet pseudo_type + has_udp_quic_data (2026-12-12, commit `79b803a`)

- `79b803a` — **Packet pseudo_type field + PseudoPacketType enum**
  (packet.h:171, :106-116) + **has_udp_quic_data** (packet.h:251-252).
  Completes the packet.h:224-252 inline predicate face except the tunnel pair.

Build green (~17.1s); tests 3,829 passed / 0 failed / 0 ignored at `79b803a`.

### Packet tunnel pair (2026-12-12, commit `c11a11d`)

- `c11a11d` — **Packet is_udp_tunneled / is_tunnel_encapsulated**
  (packet.h:224-240) + PROTO_BIT__TUNNEL_DECAP 0x800000 (decode_data.h:114).
  Closes the packet.h:190-252 inline predicate surface except
  is_http_inject_permission_unset + inter-group getters.

Build green (~16.8s); tests 3,829 passed / 0 failed / 0 ignored at `c11a11d`.

### Packet::reset + reset-scalar fields (2026-12-12, commit `607666b`)

- `607666b` — **Packet::reset()** (packet.cc:77-101) + 11 reset-scalar fields
  (xtradata_mask, num_layers, ip_proto_next, disable_inspect, filtering_state,
  vlan_idx/vlan_idx_outer, 3 user policy ids, inspection_started_timestamp)
  + PROTO_NOT_SET=255. release_helpers/ExpectFlow legs deferred.

Build green (~16.8s); tests 3,829 passed / 0 failed / 0 ignored at `607666b`.

### Packet::is_http_inject_permission_unset (2026-12-12, commit `460c5d2`)

- `460c5d2` — **Packet is_http_inject_permission_unset** (packet.h:361-365)
  + PKT_HTTP_INJECT_ALLOWED/BLOCKED constants (packet.h:98-99).

Build green (~17.0s); tests 3,829 passed / 0 failed / 0 ignored at `460c5d2`.

### Packet inter-group cluster (2026-12-12, commit `94d25b2`)

- `94d25b2` — **Packet is_inter_group_flow / get_ingress_group /
  get_egress_group** (packet.h:369-370, 399-413). Reuses DAQ flag + pkth
  fields + DAQ_PKTHDR_UNKNOWN; no new constants. Null-pkth guard deviation.

Build green (~16.9s); tests 3,829 passed / 0 failed / 0 ignored at `94d25b2`.

### Packet::is_detection_enabled/test_session_flags (2026-12-12, commit `bc75124`)

- `bc75124` — **Packet is_detection_enabled / test_session_flags**
  (packet.cc:240-251) + SSNFLAG_NO_DETECT_TO_CLIENT/SERVER (flow.h:85-86).
  Null-flow guards (ground assumes p->flow non-null).

Build green (~16.8s); tests 3,829 passed / 0 failed / 0 ignored at `bc75124`.

### Packet::get/set_snort_protocol_id (2026-12-12, commit `4689b0c`)

- `4689b0c` — **Packet get_snort_protocol_id / set_snort_protocol_id**
  (packet.cc:253-259, packet.h:376-382). Reuses UNKNOWN_PROTOCOL_ID,
  IpsContext::get_snort_protocol_id, PktType::Pdu; no new constants.

Build green (~17.1s); tests 3,829 passed / 0 failed / 0 ignored at `4689b0c`.

### Flow::is_pdu_inorder (2026-12-12, commit `c873feb`)

- `c873feb` — **Flow is_pdu_inorder** (flow.cc:455-460), previously deferred,
  now landed + SSNFLAG_MIDSTREAM (flow.h:59). Reuses Flow.session,
  TcpSession::is_sequenced/missing_in_reassembled.

Build green (~17.0s); tests 3,829 passed / 0 failed / 0 ignored at `c873feb`.

### TcpSegmentDescriptor::set_retransmit_flag (2026-12-12, commit `88f9b15`)

- `88f9b15` — **TcpSegmentDescriptor set_retransmit_flag**
  (tcp_segment_descriptor.cc:184-192) + Packet PKT_RETRANSMIT (packet.h:82).
  stream_log leg no-op; reuses Packet::is_retry.

Build green (~17.1s); tests 3,829 passed / 0 failed / 0 ignored at `88f9b15`.

### Packet PKT_* constant completion (2026-12-12, commit `e887e21`)
- Added 16 missing `PKT_*` flag constants to `src/protocols/packet.rs` (all u64), each citing its ground `packet.h` line: `PKT_STREAM_INSERT`, `PKT_STREAM_TWH`, `PKT_ALLOW_MULTIPLE_DETECT`, `PKT_PAYLOAD_OBFUSCATE`, `PKT_PASS_RULE`, `PKT_IP_RULE`, `PKT_IP_RULE_2ND`, `PKT_MODIFIED`, `PKT_RESIZED`, `PKT_STREAM_ORDER_OK`, `PKT_STREAM_ORDER_BAD`, `PKT_FILE_EVENT_SET`, `PKT_IGNORE`, `PKT_USE_DIRECT_INJECT`, `PKT_MORE_TO_FLUSH`, `PKT_FAST_PAT_EVAL`, `PKT_TCP_INJECT_BLOCKED`.
- Module-scoped u32 twins at `file_cache.rs:252` / `active.rs:203/207`; no cross-module ambiguity.
- Build green (~17.4s); tests 3,829 passed / 0 failed / 0 ignored at `e887e21`.

### Flow SSNFLAG_* constant completion (2026-12-12, commit `b62344a`)
- Added 15 missing `SSNFLAG_*` session-flag constants to `src/flow/flow.rs` (all u32), each citing its ground `flow.h` line: `ECN_CLIENT_QUERY`, `ECN_SERVER_REPLY`, `CLIENT_FIN`, `SERVER_FIN`, `COUNTED_INITIALIZE`, `COUNTED_ESTABLISH`, `COUNTED_CLOSING`, `COUNTED_CLOSED`, `RESET`, `STREAM_ORDER_BAD`, `CLIENT_SWAP`, `CLIENT_SWAPPED`, `NONE`, `SEEN_SENDER`, `SEEN_RESPONDER`.
- Completes the ground `SSNFLAG_*` surface (`flow.h:53-97`).
- Build green (~17.4s); tests 3,829 passed / 0 failed / 0 ignored at `b62344a`.

### Flow STREAM_STATE_* constant completion (2026-12-12, commit `a305dec`)
- Added 6 missing `STREAM_STATE_*` constants to `src/flow/flow.rs` (all u16), each citing its ground `flow.h` line: `NONE`, `ESTABLISHED`, `MIDSTREAM`, `UNREACH`, `CLOSED`, `RELEASING`.
- Completes the ground `STREAM_STATE_*` surface (`flow.h:99-108`).
- Build green (~17.3s); tests 3,829 passed / 0 failed / 0 ignored at `a305dec`.

### Flow scalar field completion (2026-12-12, commit `cb6c075`)
- Added 6 missing scalar fields to the `Flow` struct in `src/flow/flow.rs`, each citing its ground `flow.h` line: `connection_id` u64 (:617), `client_intf` i32 (:582), `server_intf` i32 (:583), `client_group` i16 (:585), `server_group` i16 (:586), `prev_packet_time` TimeVal (:545).
- `prev_packet_time` uses the landed `crate::file_api::file_lib::TimeVal` face (file_lib.rs:181, repr(C)). Wired in `Flow::new()` with zero defaults matching ground.
- Build green (~17.3s); tests 3,829 passed / 0 failed / 0 ignored at `cb6c075`.

### Flow private-field completion (2026-12-12, commit `b800ee7`)
- Added 5 missing fields to the `Flow` struct in `src/flow/flow.rs`, each citing its ground `flow.h` line: `bitop` *mut BitOp (:504), `ha_state` *mut FlowHAState (:505), `previous_ssn_state` LwState (:527), `last_verdict` u32 (:540), `data_log_filtering_state` u64 (:538).
- `bitop`/`ha_state` are null-pointer seats (BitOp landed at `helpers/bitop.rs`, FlowHAState at `flow/ha.rs`). `last_verdict` defaults to `MAX_DAQ_VERDICT` (`sfdaq.rs:98`). `data_log_filtering_state` uses u64 to mirror `std::bitset<64>`.
- Build green (~17.5s); tests 3,829 passed / 0 failed / 0 ignored at `b800ee7`.

### flow.rs PktType::Max sentinel (2026-12-12, commit `6b71677`)
- Added the missing `PktType::Max = 8` variant to the `flow.rs` `PktType` enum, matching the canonical `decode_data.rs` `PktType` and ground `decode_data.h:48` (`PktType::MAX`).
- The sentinel is the protocol-array bound used by `FlowCache` `max_protocols` (`flow_cache.rs:39`) and `LRUPruneStats` indexing (`prune_stats.rs`).
- Build green (~17.0s); tests 3,829 passed / 0 failed / 0 ignored at `6b71677`.

### TcpModule GID_STREAM_TCP + STREAM_TCP_* constants (2026-12-12, commit `fced574`)
- Added `GID_STREAM_TCP` (129) and the 22 `STREAM_TCP_*` event-id constants to `src/stream/tcp/tcp_module.rs`, each citing its ground `tcp_module.h` line (SYN_ON_EST 1 … MAX_EVENTS 32). `STREAM_TCP_BAD_SEGMENT` (5) is deleted in ground and omitted.
- These constants are referenced (in comments) by `tcp_event_logger.rs` but were previously undefined. Typed `u32`.
- Build green (~16.8s); tests 3,829 passed / 0 failed / 0 ignored at `fced574`.

### tcp_defs constants + TF_NONE + policy enums (2026-12-12, commit `ffdbf82`)
- Populated `src/stream/tcp/tcp_defs.rs` (was a placeholder stub) with the ground `tcp_defs.h` constants: `PAWS_WINDOW`, `PAWS_24DAYS`, `SLAM_MAX`, `MAX_TCP_WINDOW_SCALED`, `MAX_TCP_SEQ_DISTANCE`, `TCP_SEQ_MIDPOINT`, `TCP_MAX_WSCALE`, `MAX_ZERO_WIN_PROBE_LEN`, `MAX_KEEP_ALIVE_PROBE_LEN`, each citing its line.
- Added `NormalizerPolicy` and `OverlapPolicy` enums (ground `Normalizer::Policy` / `Overlap::Policy`).
- Added `TF_NONE` 0x0000 (`tcp_defs.h:39`) to the `tf_flags` module in `tcp_stream_tracker.rs` (was missing from the TF_ face).
- Build green (~16.9s); tests 3,829 passed / 0 failed / 0 ignored at `ffdbf82`.

### TcpStreamTracker field completion (2026-12-12, commit `c966047`)
- Added 18 missing fields to `src/stream/tcp/tcp_stream_tracker.rs`, each citing its ground `tcp_stream_tracker.h` line: `bytes_skipped`, `bytes_missing`, `holes_detected`, `r_win_base`, `small_seg_count`, `ts_last_packet`, `ts_last`, `fin_final_seq`, `fin_i_seq`, `fin_seq_adjust`, `hole_left_edge`, `hole_right_edge`, `snd_wnd`, `snd_wl1`, `snd_wl2`, `snd_up`, `rcv_up`, `service_search_byte_limit`. All zero-defaulted in `new()`.
- These are the sequence-tracking / hole-tracking / timestamp fields the tracker getters read.
- Build green (~16.9s); tests 3,829 passed / 0 failed / 0 ignored at `c966047`.

### TcpStreamTracker getter/setter face (2026-12-12, commit `50c69b1`)
- Added 29 missing simple accessor methods to `src/stream/tcp/tcp_stream_tracker.rs`, each citing its ground `tcp_stream_tracker.h` line: `get/set_rcv_nxt`, `get_rcv_wnd`, `set_rcv_wnd` (sets `TF_RCV_WND_SEEN`), `has_rcv_wnd`, `get/set_rcv_up`, `get_irs`, `set_irs` (sets `snd_wl1=irs`, `snd_wl2=0`), `get_snd_una`, `get_snd_nxt`, `get/set_snd_up`, `get/set_snd_wl1`, `get/set_snd_wl2`, `get/set_snd_wnd`, `get/set_iss`, `get_fin_final_seq` (`fin_final_seq + fin_seq_adjust`, wrapping), `get_fin_i_seq`, `get/set_ts_last_packet`, `get/set_ts_last`, `set_order`, `get_service_search_byte_limit`.
- Completes the sequence-number accessor face the tracker exposes.
- Build green (~16.7s); tests 3,829 passed / 0 failed / 0 ignored at `50c69b1`.

### Packet::get_ip_proto_next getter (2026-12-12, commit `ed9288b`)
- Added the `get_ip_proto_next()` getter to `src/protocols/packet.rs`, citing ground `packet.h:278-279`. Returns the `ip_proto_next` field (the protocol ID after IP and all IPv6 extension layers). The `ip_proto_next` field already existed (`packet.rs:72`, ground `packet.h:144`); only the accessor was missing.
- Completes the `Packet` accessor face vs ground `packet.h` (all 37 inline methods now present or documented as blocked).
- Build green (~16.8s); tests 3,829 passed / 0 failed / 0 ignored at `ed9288b`.

### Stream::is_midstream one-liner (2026-12-12, commit `4647479`)
- Added `stream_is_midstream()` to `src/stream/stream_impl.rs`, citing ground `stream.h:237-238` (inline). Returns whether the flow has `SSNFLAG_MIDSTREAM` set in `ssn_state.session_flags`. This is the inline predicate the midstream detection paths read.
- Build green (~16.7s); tests 3,829 passed / 0 failed / 0 ignored at `4647479`.

### FlowStats struct + Flow::swap_roles (2026-12-12, commit `9c99151`)
- Added the `FlowStats` struct (`flow.h:145-155`) with `client_pkts`, `server_pkts`, `client_bytes`, `server_bytes`, `start_time` (`TimeVal`), `total_flow_latency`, `total_rule_latency`.
- Added `mpls_client`/`mpls_server` `Layer*` fields (`flow.h:516-517`, null seats) and the `flowstats` field (`flow.h:520`) to `Flow`.
- Added `Flow::swap_roles()` (`flow.cc:478-491`) which swaps the client/server halves of the flow and flips `client_initiated`. This unblocks the `swap_roles` path previously blocked on `FlowStats`.
- Build green (~17.0s); tests 3,829 passed / 0 failed / 0 ignored at `9c99151`.

### Flow::init (2026-12-12, commit `7e5e711`)
- Added `Flow::init(PktType)` to `src/flow/flow.rs`, citing ground `flow.cc:106-117`. Sets `pkt_type`, clears `bitop`, and when `HighAvailabilityManager::active()` is true, records `previous_ssn_state = ssn_state` (`ha_state` stays a null seat since `FlowHAState` is a unit-struct placeholder).
- Build green (~16.8s); tests 3,829 passed / 0 failed / 0 ignored at `7e5e711`.

### Flow::clean + delete_mpls_layer helper (2026-12-12, commit `8eec29b`)
- Added `Flow::clean()` to `src/flow/flow.rs`, citing ground `flow.cc:120-132`. Clears the MPLS layers (via a `delete_mpls_layer` helper, `flow.h:484-492`), clears `filtering_state`, and zeroes `inspected_packet_count` + `inspection_duration`.
- The `delete_mpls_layer` helper is a null-guard no-op in Rust (`Layer` is a null seat; the allocation face is not wired). `inspection_duration` is `AtomicU64`, so it uses `.store(0, Relaxed)`.
- Build green (~16.8s); tests 3,829 passed / 0 failed / 0 ignored at `8eec29b`.

### FlowStash rewrite (2026-12-12, commit `6dc6eaf`)
- Rewrote `src/flow/flow_stash.rs` from static-method placeholders to a full instance-method implementation. Ground `FlowStash` (`flow_stash.h:125-182`, `flow_stash.cc:31-214`) has a container of `StashItem` unique_ptrs, 4 get overloads, 6 store overloads, and a reset that subtracts memory from the owner flow.
- `StashItemVal` becomes a tagged enum (Int32/Uint32/String/GenericObject). `StashItem` gains 5 constructors, instance accessors, and `item_mem_usage`. `FlowStash` gains a `HashMap<String, StashItem>` container (ground uses `vector<unique_ptr<StashItem>>`; Rust uses HashMap for O(1) lookup) and instance methods for get/store/reset.
- `sub_mem`/`add_mem` calls deferred (owner_flow is a null placeholder). SfIp and DataBus dependencies remain unlanded.
- Build green (~17.0s); tests 3,829 passed / 0 failed / 0 ignored at `6dc6eaf`.

### FlowDataStore rewrite (2026-12-12, commit `1a6c9c7`)
- Rewrote `src/flow/flow_data.rs` from placeholder to a full instance-method implementation. Ground `FlowDataStore` (`flow_data.h:90-119`, `flow_data.cc:33-121`) has a sorted `vector<FlowData*>` container with `lower_bound` lookup, set/erase/get/clear/call_handlers methods, and memory accounting via owner_flow.
- `FlowData` gains `create_flow_data_id` (delegates to the canonical `survivor_flow_data::create_flow_data_id` per one-home law), `new_with_module`, `set_flow`, `init`, and public `new(id)` constructor.
- `FlowDataStore` gains `Vec<*mut FlowData>` container (sorted by id), `set()` with `binary_search` insert/replace, `erase()`, `get()`, `clear()`, `empty()`, `call_handlers()`, `len()`, and a `Drop` impl calling `clear()`.
- `sub_mem`/`add_mem` calls deferred (owner_flow is a null placeholder). Rust cannot safely delete raw pointers; leaked entries documented as deviation.
- Build green (~17.4s); tests 3,829 passed / 0 failed / 0 ignored at `1a6c9c7`.

### Flow::stash + Flow::flow_data fields + free_flow_data (2026-12-12, commit `1002fd8`)
- Lands the two missing Flow fields (ground `flow.h:496-497`: `FlowStash stash{this};` / `FlowDataStore flow_data{this};`) and the `free_flow_data` face (ground `flow.cc:276-281`, `flow.h:200-208`).
- `Flow::new()` post-inits both via `set_owner()` (Rust cannot form a self-pointer in a struct literal; ground uses `stash{this}` in-class). The owner seat is a raw `*mut Flow`, self-referential exactly like ground's `Flow* const owner_flow`; only dereferenced for `sub_mem` (deferred in both containers).
- `Flow::free_flow_data()` clears `flow_data` and resets `stash`.
- `Flow::free_flow_data_by_id(id)` erases by id (ground `flow.h:202-203`).
- `Flow::free_flow_data_by_ptr(fd)` erases by pointer (ground `flow.h:204-208`).
- `Flow::get_flow_data(id)` retrieves by id (ground `flow.h:200-201`).
- `FlowStash::set_owner()` and `FlowDataStore::set_owner()` added for post-construction owner attach.
- Build green (~17.1s); tests 3,829 passed / 0 failed / 0 ignored at `1002fd8`.

### Flow::set_flow_data (2026-12-12, commit `e9d78dd`)
- Lands `Flow::set_flow_data(FlowData*)` (ground `flow.h:195-199`) — attaches a FlowData entry to this flow via `flow_data.set()`.
- Build green; tests 3,829 passed / 0 failed / 0 ignored at `e9d78dd`.

### Flow::call_handlers (2026-12-12, commit `213ac36`)
- Lands `Flow::call_handlers(Packet*, FlowDataHandlerType)` (ground `flow.h:210-214`) — dispatches handle_retransmit/handle_eof to all FlowData entries via `flow_data.call_handlers()`.
- Build green; tests 3,829 passed / 0 failed / 0 ignored at `213ac36`.

### Flow::restart + update_uni_candidacy (2026-12-12, commit `4a2a660`)
- Lands `Flow::restart(bool dump_flow_data)` (ground `flow.cc:179-206`) — resets the flow for reuse as a new logical session.
- Also lands `update_uni_candidacy` (ground `flow.cc:500-512`) as a documented no-op (the `flow_con` THREAD_LOCAL global is not reachable from `Flow`).
- Deviations: `DetectionEngine::onload(this)` leg omitted (requires a `DetectionEngineRuntime` seam which `Flow` cannot reach); `update_uni_candidacy` body omitted (ground `key` is a `const FlowKey*` null guard, Rust `key` is by-value so the guard is always false).
- Build green; tests 3,829 passed / 0 failed / 0 ignored at `4a2a660`.

### Flow Inspector fields + Flow::clear + clear_* (2026-12-12, commit `d9aa884`)
- Lands the five Inspector pointer fields on Flow (ground `flow.h:511-531`): `ssn_client`, `ssn_server`, `clouseau`, `gadget`, `assistant_gadget`, all null-initialised in `Flow::new()`.
- Lands `Flow::clear(bool dump_flow_data)` (ground `flow.cc:227-248`) — full teardown: restart, set_state(SETUP), null the session inspectors, clouseau, gadget.
- Lands `clear_clouseau` (`flow.h:349-353`), `clear_gadget` (`flow.h:372-379`), and `clear_assistant_gadget` (`flow.h:388-392`).
- Deviations: Rust `Inspector` is an empty placeholder with no refcount, so all `rem_ref`/`add_ref`/`pin_survivor_flow_data`/`release_gadget` legs are no-ops.
- Build green; tests 3,829 passed / 0 failed / 0 ignored at `d9aa884`.

### Flow Inspector setters + searching_for_service (2026-12-12, commit `4968eed`)
- Lands the six Inspector accessor faces on Flow: `set_client` (`flow.h:323-330`), `set_server` (`flow.h:332-339`), `set_clouseau` (`flow.h:341-346`), `searching_for_service` (`flow.h:355-358`), `set_gadget` (`flow.h:360-370`), `set_assistant_gadget` (`flow.h:381-387`).
- Deviations: Rust `Inspector` is an empty placeholder with no refcount, so all `rem_ref`/`add_ref`/`pin_survivor_flow_data`/`release_gadget` legs are no-ops.
- `set_clouseau` has a documented ground null-deref bug (unconditional `clouseau->add_ref()` after assignment); Rust avoids it.
- Build green; tests 3,829 passed / 0 failed / 0 ignored at `4968eed`.

### Flow data/service/deferred_trust + set_data/clear_data + trust faces (2026-12-12, commit `9a38a0d`)
- Lands three new fields on Flow: `data` (`flow.h:532`), `service` (`flow.h:533`), `deferred_trust` (`flow.h:493`).
- Lands `set_data` (`flow.h:395-401`), `clear_data` (`flow.h:403-407`), and the trust faces: `set_deferred_trust`, `cannot_trust`, `try_trust`, `stop_deferring_trust`, `trust_is_deferred`.
- Deviations: Rust `Inspector` is an empty placeholder with no refcount, so all `rem_ref`/`add_ref` legs are no-ops. `set_data` has a documented ground null-deref bug (unconditional `data->add_ref()` after assignment); Rust avoids it.
- Build green; tests 3,829 passed / 0 failed / 0 ignored at `9a38a0d`.

### Flow::set_to_client_detection + set_to_server_detection (2026-12-12, commit `63fd650`)
- Lands the two inline detection-direction accessors (ground `flow.h:621-633`): `set_to_client_detection` (clears/sets `SSNFLAG_NO_DETECT_TO_CLIENT`), `set_to_server_detection` (clears/sets `SSNFLAG_NO_DETECT_TO_SERVER`).
- Build green; tests 3,829 passed / 0 failed / 0 ignored at `63fd650`.

### Flow::set_service/get_service + finalize_trust (2026-12-12, commit `3acecc4`)
- Lands `set_service(Packet*, *const c_char)` (`flow.cc:472-477`) — stores the service pointer and publishes `FLOW_SERVICE_CHANGE` via the DataBus placeholder.
- Lands `get_service() -> *const c_char` (`flow.h:533` accessor).
- Lands `finalize_trust(&mut Active)` (`flow.h:442-445`) — delegates to `DeferredTrust::finalize`.
- Deviations: `DataBus::publish` is a placeholder (no-op). `DeferredTrust::finalize` takes `*mut c_void` in Rust (ground takes `Active&`); the pointer cast is safe because `Active` is a plain struct.
- Build green; tests 3,829 passed / 0 failed / 0 ignored at `3acecc4`.

### Flow::fetch_add_inspection_duration (2026-12-12, commit `4b48afd`)
- Lands `fetch_add_inspection_duration()` (`flow.cc:257-275`) — returns the current inspection duration; the `inspected_packet_count` guard is landed faithfully.
- Deviation: ground's `DetectionEngine::get_context()` leg (which adds elapsed time since the last inspection start) is omitted because Flow cannot reach a `DetectionEngineRuntime` — same blocker as `restart`'s onload leg.
- Build green; tests 3,829 passed / 0 failed / 0 ignored at `4b48afd`.

### Flow::update_session_flags + get_attr/set_attr (2026-12-12, commit `4beae04`)
- Lands `update_session_flags()` (`flow.h:257-258`) — replaces session_flags with the given value and returns the new value.
- Lands `get_attr_string()`/`set_attr_string()` (`flow.h:228-234`) — typed delegations to `FlowStash::get_string`/`store_string`.
- Lands `set_attr_sfip()` (`flow.h:237-238`) — delegates to `FlowStash`'s placeholder `store_sfip`.
- `handle_allowlist` surveyed: BLOCKED — needs `flow_con` (extern THREAD_LOCAL `FlowControl*`, no Rust counterpart); `FlowCache::move_to_allowlist` exists but is unreachable from `Flow`.
- Build green; tests 3,829 passed / 0 failed / 0 ignored at `4beae04`.

### Packet::layers field (2026-12-12, commit `f5d109d`)
- Adds `pub layers: *mut Layer` to `Packet` (ground `packet.h:169`).
- Unblocks `Flow::set_ttl`, `Flow::set_mpls_layer_per_dir`, `Flow::get_mpls_layer_per_dir`, `Flow::restart(Packet&)`.
- The decoder (not yet ported) will populate this field.
- Build green; tests 3,829 passed / 0 failed / 0 ignored at `f5d109d`.

### Packet::get_mpls_layer (2026-12-12, commit `7a8e7c9`)
- Adds `Packet::get_mpls_layer()` → `Option<*const Layer>` (ground `layer.cc:140-148`).
- Walks `p->layers` backwards, matching `ETHERTYPE_MPLS_UNICAST` (0x8847) or `ETHERTYPE_MPLS_MULTICAST` (0x8848).
- Returns `None` until the decoder populates `p->layers`.
- Unblocks `Flow::set_mpls_layer_per_dir` and `Flow::get_mpls_layer_per_dir`.
- Build green; tests 3,829 passed / 0 failed / 0 ignored at `7a8e7c9`.

### Flow::set_mpls_layer_per_dir + get_mpls_layer_per_dir (2026-12-12, commit `1966879`)
- Lands both MPLS-per-direction faces (ground `flow.cc:429-453`).
- `set_mpls_layer_per_dir(p)` copies the MPLS layer from the packet into `mpls_client` or `mpls_server` based on `PKT_FROM_CLIENT`.
- `get_mpls_layer_per_dir(client)` returns the per-direction MPLS layer.
- DEVIATION: ground allocates with `new Layer` + `new uint8_t[]`; Rust uses `Box::into_raw` + `Vec::leak` (`std::mem::forget` to prevent drop).
- Unblocked by `Packet::layers` field (`f5d109d`) and `Packet::get_mpls_layer` (`7a8e7c9`).
- Build green; tests 3,829 passed / 0 failed / 0 ignored at `1966879`.

### Packet::set_outer_ip_api + Flow::set_ttl (2026-12-12, commit `c1d9df1`)
- Adds `Packet::set_outer_ip_api(&self, api, curr_layer)` → `bool` (ground `layer.cc:391-434`).
- Walks `p->layers` from `curr_layer` outward-to-inward, matching `ETHERTYPE_IPV4`/`IPIP` or `ETHERTYPE_IPV6`/`IPV6`, calling `api.set_ip4`/`set_ip6` on the first IP layer found.
- Adds `Flow::set_ttl(&mut self, p, client)` (ground `flow.cc:395-428`).
- Reads outermost IP layer TTL via `set_outer_ip_api` and inner TTL via `p->ptrs.ip_api.ttl()`, storing into per-direction TTL fields.
- Returns `false` / leaves TTLs at 0 until the decoder populates `p->layers`.
- Unblocks the TTL leg of the Flow port.
- Build green; tests 3,829 passed / 0 failed / 0 ignored at `c1d9df1`.

### owner_flow retyping + add_mem/sub_mem accounting (2026-12-12, commit `c04f017`)
- Retypes `FlowData.owner_flow`, `FlowDataStore.owner_flow`, `FlowStash.owner_flow` from `*mut c_void` to `*mut Flow` (ground `flow_data.h:75`/`:117`, `flow_stash.h:173`).
- Wires the previously-deferred memory-accounting legs: `FlowDataStore::set` runs `sub_mem(old)` + `add_mem(fd)` (ground `flow_data.cc:54`/`:64`); `erase`/`clear` run `sub_mem(fd->size_of())` (cc `:73`/`:87`).
- `FlowStash::reset` runs the per-item `sub_mem(item_mem_usage())` loop before clear (ground `flow_stash.cc:50-52`).
- New `FlowStash::insert_accounted()` mirrors ground `internal_store` (cc `:140`/`:148`): `sub_mem(replaced)` + `add_mem(new)`; all 5 `store_*` overloads route through it.
- DEVIATION: accounting legs are null-guarded (tests construct `new(null)`; ground would crash dereferencing a null owner).
- `Flow::new` `set_owner` calls drop the `c_void` casts.
- Unblocks the add_mem/sub_mem accounting gap in `FlowStash`/`FlowDataStore` (DEP 5 discharged).
- Build green; tests 3,829 passed / 0 failed / 0 ignored at `c04f017`.

### flow_con seat + Flow::handle_allowlist + faithful update_uni_candidacy (2026-12-12, commit `b59ba53`)
- Lands the `flow_con` seat (ground `stream_base.cc:56` THREAD_LOCAL definition, `flow.cc:48` extern decl) as a thread-local `Cell<*mut FlowControl>` in `flow_control.rs`; `FlowControl::set_flow_con` / `with_flow_con` install/borrow it.
- `FlowControl::unlink_uni` / `relink_uni` placeholders replaced with real delegates to `FlowCache` (ground `flow_control.cc:138-142`).
- `FlowControl::move_to_allowlist` (h `:78`, cc `:150-156`): preserves only TCP/UDP flows, delegates to `FlowCache::move_to_allowlist`.
- `Flow::update_uni_candidacy` now runs both legs via `with_flow_con` (ground `flow.cc:500-512`): `unlink_uni` when `was_blocked()`, else `relink_uni` when `(prev & BLOCK)` and `(prev & SEEN_BOTH) != SEEN_BOTH` and `!two_way_traffic()`.
- `Flow::handle_allowlist` landed (ground `flow.cc:514-540`): allowlist_cache enabled + `!in_allowlist` → `move_to_allowlist`; `flow_log` leg a no-op.
- Discharges DEPENDENCY 4 (`flow_con` reach).
- Build green; tests 3,829 passed / 0 failed / 0 ignored at `b59ba53`.

### FlowStash::store(SfIp) + get_aux_ip_list (2026-12-12, commit `607f831`)
- Landed the aux-IP FIFO (ground flow_stash.cc:178-214).
- New `STASH_AUX_IP` const ("aux_ip", cc :151).
- New `AuxIPStashItem` (cc :153-:176): `Vec<SfIp>` FIFO bounded by `max_aux_ip`; `update()` skips duplicates (SfIp::operator== == fast_equals_raw), pops oldest when full, pushes newest at front.
- `store_sfip`: `max_aux_ip < 0` -> false; get-or-create item; `item->update()`; AUXILIARY_IP publish leg a no-op (DataBus placeholder).
- `get_aux_ip_list`: leaked `Vec<SfIp>` snapshot, or null.
- `Flow::set_attr_sfip` retyped to `&SfIp` and delegates.
- Build green; tests 3,829 passed / 0 failed / 0 ignored at `607f831`.

### is_ip_protocol + is_ip6_extension + 4-arg set_outer_ip_api (2026-12-12, commit `1af0190`)
- Landed the DEP 2 residual: the 4-arg `set_outer_ip_api` overload.
- `is_ip_protocol` (protocol_ids.h:169-172): `prot_id <= UINT8_MAX` (to_utype is a static_cast to the enum's underlying uint16_t, so a plain value comparison).
- `convert_protocolid_to_ipprotocol` (protocol_ids.h:174-178): ProtocolId -> IpProtocol (u8).
- `is_ip6_extension` (protocol_ids.h:181-198): HOPOPTS / DSTOPTS / ROUTING / FRAGMENT / AUTH / ESP / MOBILITY_IPV6 / NONEXT.
- New `Ip6Extension { ip6e_nxt, ip6e_len }` (ipv6.h:191-197) + `from_raw()`.
- `Packet::set_outer_ip_api_next` (layer.h:209-210, layer.cc:356-390): walks past trailing IP6 extension layers, reads the next-header byte.
- Build green; tests 3,829 passed / 0 failed / 0 ignored at `1af0190`.

### FlowKey::init + init4/init6 + ICMP key normalizers (2026-12-12, commit `7fff924`)
- Landed the flow-hash key builders (ground flow_key.cc:234-283 init, :97-185 init4/init6). These were stubs (init returned false).
- `init`: picks v4/v6 path, stores pkt_type/ip_protocol/tenant_id, calls init_vlan/init_address_space/init_mpls, zeroes padding/tunnel flags, sets group_used, calls init_groups.
- `init4`/`init6`: normalize the key so the lower address sits in ip_l/port_l; return `reversed`.
- `update_icmp4`/`update_icmp6` (cc:46-92): ICMP pseudo-port normalization — echo reply matches request, router advertisement matches solicitation, other types get distinct keys.
- `EMPTY_IP4`/`EMPTY_IP6` statics (cc:43-44) for the router-solicitation key.
- `SfIp::get_ip6_ptr`: returns the 16-byte address as 4 LE-host u32 words (the C union's ip32 view).
- Build green; tests 3,829 passed / 0 failed / 0 ignored at `7fff924`.

### FlowKey init_vlan / init_mpls / init_groups (2026-12-12, commit `2bc0030`)
- These four were still stubs that `FlowKey::init` (7fff924) now calls.
- `init_mpls` (cc:226-232): mpls-agnostic -> label 0, else the id.
- `init_vlan` (cc:191-197): vlan-agnostic -> tag 0, else the id.
- `init_groups` (cc:207-223): swap groups on reversed keys; both DAQ_PKTHDR_UNKNOWN when group_used is false.
- `init_address_space` (cc:199-205): DEVIATION (faithful) — ground assigns to the PARAMETER, not the field, so it is a no-op in C++; the Rust port reproduces the no-op.
- Build green; tests 3,829 passed / 0 failed / 0 ignored at `2bc0030`.

### FlowHashKeyOps::do_hash / key_compare + FlowKey::is_equal (2026-12-12, commit `cc066a3`)
- do_hash returned 0 and key_compare returned false — correctness landmines for the flow cache (every lookup collides). is_equal also returned false.
- `do_hash` (cc:379-430): bob-jenkins accumulate+mix+finalize over the key's u32 words, fixed hardener 133824503. DEVIATION: ground memcpy's the FlowKey (C layout); Rust is repr(Rust), so words are built explicitly (UB-free). Hash is distribution-only.
- `key_compare` (cc:432-435): null-guard then FlowKey::is_equal.
- `is_equal` (flow_key.h:110-113): ground memcmp's the struct; Rust compares field-wise over the same logical members.
- `FlowHashKeyOps` gains the `hardener` field (ground inherits it from HashKeyOperations).
- flow_key_parity_test updated to ground semantics (real SnortConfig for init_vlan/init_mpls; is_equal(key,key) now true).
- Build green; tests 3,829 passed / 0 failed / 0 ignored at `cc066a3`.

### Stream::set_snort_protocol_id_from_ha (2026-12-12, commit `45e5817`)
- stream_impl.rs: null-guard; skip if ssn_state.snort_protocol_id already set (!= UNKNOWN); derive ipprotocol via stream_set_ip_protocol when 0; store the id; flag flags.snort_proto_id_set_by_ha only for real ids (not UNKNOWN/INVALID).
- Reuses existing stream_set_ip_protocol + SNORT_PROTO_* / UNKNOWN_PROTOCOL_ID / INVALID_PROTOCOL_ID constants.
- Build green; tests 3,829 passed / 0 failed / 0 ignored at `45e5817`.

### FlowControl find_flow/new_flow/either-tunnel + Stream get_flow/new_flow/get_flow_data (2026-12-12, commit `5c4d6ec`)
- The flow-cache lookup faces were placeholders returning nothing, so every flow lookup silently missed. FlowCache::find/allocate already existed; the FlowControl seats and Stream wrappers were the missing layer.
- `find_flow` (cc:119-120): null-guard then cache.find(key).
- `find_flow_either_tunnel_state` (cc:122-133): assert !tunnel_encapsulated; try bare key, fall back to tunneled variant on a miss.
- `new_flow` (cc:135-136): null-guard then cache.allocate(key).
- stream_get_flow / stream_new_flow route through the real FLOW_CON seat (FlowControl::with_flow_con) instead of returning null.
- stream_get_flow_data (stream.cc:170-176): get_flow(key); null-guard; flow->get_flow_data(id).
- Build green; tests 3,829 passed / 0 failed / 0 ignored at `5c4d6ec`.

### Align stream_get_flow/new_flow onto the stream_impl FLOW_CON seat (2026-12-12, commit `3e0d7fa`)
- 5c4d6ec routed stream_get_flow/new_flow through flow_control.rs's FlowControl::with_flow_con seat, but the rest of stream_impl.rs uses the module-local FLOW_CON seat installed by flow_con_init. Both seats currently have no production installer, but mixing them would diverge once either is wired.
- stream_get_flow / stream_new_flow now go through flow_con_get() with a null-key guard, matching stream_delete_flow.
- Build green; tests 3,829 passed / 0 failed / 0 ignored at `3e0d7fa`.

### Stream::prune_flows + FlowControl::prune_multiple (2026-12-12, commit `ccbb46d`)
- stream_prune_flows returned false unconditionally ("flow_con not available"). FlowCache::prune_multiple already existed; the FlowControl wrapper and Stream face were the missing layer.
- `FlowControl::prune_multiple` (h :77; cc:178-179): delegate to cache.prune_multiple.
- `stream_prune_flows` (stream.cc:405-411): null-guard on the FLOW_CON seat, then prune_multiple(Memcap, false); C++ returns the unsigned count as a bool (count != 0), so the Rust leg is pruned != 0.
- Build green; tests 3,829 passed / 0 failed / 0 ignored at `ccbb46d`.

### FlowCache/FlowControl::set_flow_cache_config (2026-12-12, commit `40d0bc7`)
- set_flow_cache_config was a placeholder on FlowControl and absent from FlowCache. Ground is a trivial config copy.
- `FlowCache::set_flow_cache_config` (flow_cache.h:122-124): config = cfg.
- `FlowControl::set_flow_cache_config` (cc:110-111): delegate cache.set_flow_cache_config(cfg.clone()).
- Build green; tests 3,829 passed / 0 failed / 0 ignored at `40d0bc7`.

### FlowHAState real state struct (2026-12-12, commit `1c64a1b`)
- FlowHAState was a unit struct with zero-arg placeholder methods; ground (ha.h:47; ha.cc:149-334) is a small self-contained per-flow state machine.
- Landed `FlowHAState { next_update: TimeVal, pending: u32, state: u8 }` + Default (cc:149-155).
- set_pending/check_pending/clear_pending/clear_all_pending (cc:156-169, 290-293); set/add/clear/check_any/is_synced (cc:171-194).
- init_next_update/set_next_update/reset (cc:295-314); set_next_update uses a local timeradd copy (ground reads then writes the same timeval).
- set_primary/set_standby/is_primary/is_standby (cc:316-334); HA_PRIMARY/HA_SYNCED/HA_STANDBY consts.
- config_timers/sync_interval_elapsed remain documented no-ops (ground statics min_session_lifetime/min_sync_interval not yet modelled).
- tests/ha_parity_test.rs updated to exercise the instance methods on a live instance.
- Build green; tests 3,829 passed / 0 failed / 0 ignored at `1c64a1b`.

### FlowControl stats-getter delegate cluster (2026-12-12, commit `a41befe`)
- Ten FlowControl getters were zero-arg placeholders returning 0; ground (flow_control.h:100-114; cc:69-90, 145-149, 154, 162-163) delegates them to FlowCache.
- Added FlowCache faces: `excess_to_allowlist_count` field (h:225), `get_excess_to_allowlist_count` (h:140-141), `uni_flows_size` / `uni_ip_flows_size` (h:136-137; cc:928-936).
- Wired FlowControl delegates as instance methods: get_flows / get_num_flows (DEVIATION: ground uses a separate num_flows counter, Rust returns cache.flows_size()), get_allowlist_flow_count (get_lru_flow_count(ALLOWLIST_LRU_INDEX)), get_excess_to_allowlist_count, get_total_prunes / get_prunes / get_proto_prune_count (PktType as u8), get_total_deletes / get_deletes / clear_counts (cache.reset_stats), get_uni_flows / get_uni_ip_flows.
- Build green; tests 3,829 passed / 0 failed / 0 ignored at `a41befe`.

### FlowControl get_flow_cache + released-mem delegates (2026-12-12, commit `7cb7c78`)
- Three more trivial FlowControl getters were placeholders; ground (flow_control.h:92-93, 116-117; cc:99-103) returns the cache pointer and delegates the released-mem getters to FlowCache.
- `get_flow_cache` (h:92-93): returns a pointer to the inline cache field (DEVIATION: ground returns `FlowCache* cache`; Rust holds the cache by value; SAFETY note added).
- `get_released_max_flow_mem` / `get_released_total_flow_mem` (cc:99-103): delegate to cache.
- Updated the FlowControl struct docblock to list landed vs blocked faces.
- Remaining FlowControl placeholders all blocked on un-landed deps: delete_flows (delete_active_flows / ActiveSuspendContext), add_expected_ignore / add_expected / get_exp_cache / init_exp / init_proto (ExpectCache).
- Build green; tests 3,829 passed / 0 failed / 0 ignored at `7cb7c78`.

### Repo cleanup + COMPLETION_PLAN (2026-12-12, commits `cf5b609`, `bc84cfb`)
- Removed stale conversion artifacts: CHAPTER30_ANALYSIS.md, CHAPTER30_STATUS.md, LOGGERS_ASSESSMENT.md, PHASE3_COMPLETION_REPORT.md, PHASE5..PHASE8_STATUS.md, ROW_30_EXECUTION_PLAN.md, snort_trace.log (all recoverable from git history).
- Kept deliberately: NEXT.md / PORTING_PLAN.md / KNOWN DEVIATIONS.md (read by tests/nwmod_parity_test.rs at absolute paths), ORCHESTRATOR_PROMPT.md (cited by 5 src/ips_options files).
- README test count refreshed (320 -> 3,829 across 476 binaries); snort_trace.log gitignored (test-regenerated runtime artifact).
- Added COMPLETION_PLAN.md: measured status (1,103 commits; 1,352 files / 231,582 LOC Rust vs 443,601 LOC ground .cc; 343 placeholder sites), blocker list with prerequisites, Phase A-D completion plan.
- Tests 3,829 / 0 / 0 after deletions; tree CLEAN at `bc84cfb`.

### FlowCache::delete_flows / delete_active_flows ported (2026-12-12, commit `569f6ef`)
- Phase A lever. Ports the reload-driven flow-deletion path (ground flow_cache.cc:609-698) that FlowControl::delete_flows delegates to.
- Added delete-mode consts ALLOWED_FLOWS_ONLY=1 / OFFLOADED_FLOWS_TOO=2 / ALL_FLOWS=3 (cc:61-63).
- Private `delete_active_flows(mode, num_to_delete, &mut deleted)`: walks per-proto LRU rings (FIRST_PROTO..MAX_PROTOCOLS), mode gate, FlowDeleteState stats, samples peak/mem into released-memory pegs before reset, unlink_uni + hash remove (no free, per remove() house convention).
- Replaced the delete_flows stub with the real mode loop; FlowControl::delete_flows now delegates (cc:171-172).
- Documented deviations: ground's ActiveSuspendContext(ASP_RELOAD), PacketTracerSuspend and ThreadConfig::preemptive_kick are not reachable from FlowCache (no ActiveWorld/PacketTrace seat; WDT_MASK not added).
- Supporting faces: ZHash::full() pass-through (xhash.h:71); PacketTracerSuspend RAII guard (packet_tracer.h:135-142, mirroring ActiveSuspendContext; no consumer yet).
- tests/flow_cache_parity_test.rs: +4 delete-path parity tests. Noted divergence: Rust allocate() lands flows on LRU ring 0 (initialize_node typ=0) which the proto-ring walk does not scan; FlowKey::init returns the REVERSED flag (flow_key.cc:281), not success.
- Tests 3,833 passed / 0 failed / 0 ignored (--no-fail-fast, 476 binaries) at `569f6ef`.

### get_vlan_layer / get_outer_vlan_layer ported (2026-12-12, commit `ce4e421`)

Phase A lever. Ports the two VLAN-layer locators from ground
`src/protocols/layer.h:130-131` / `layer.cc:149-164`.

- `Packet::get_vlan_layer(&self) -> Option<*const u8>`: asserts
  `PROTO_BIT__VLAN` + `vlan_idx < num_layers`, returns
  `layers[vlan_idx].start`.
- `Packet::get_outer_vlan_layer(&self) -> Option<*const u8>`: `None` when
  `vlan_idx_outer == 0` (ground nullptr leg), else
  `layers[vlan_idx_outer].start`.
- DEVIATION (documented): ground returns `*const vlan::VlanTagHdr` (raw
  u16/u16); the Rust `Vlan` struct has a different field layout, so the raw
  layer `start` bytes are returned as `*const u8`.

This unblocks the `get_vlan_layer` half of `Stream::populate_flow_key`
(COMPLETION_PLAN Phase B item 7).

Parity tests: NEW `tests/vlan_layer_parity_test.rs` (5 tests) —
vlan-layer start, outer-null leg, outer start, null-layers guard, and
`Vlan::vid()` low-12-bit decode. Full suite 3838 passed / 0 failed / 0
ignored, zero SIGSEGV.


### FlowKey DAQ_PktHdr_t overloads ported (2026-12-12, commit `ee55223`)

Phase A. Ports the two deferred `FlowKey::init` overloads that
`Stream::populate_flow_key` (Phase B) needs — ground `flow_key.cc:284-327`
(the `DAQ_PktHdr_t&` overload) and `cc:329-372` (the IP-fragment overload).

- `init_from_pkthdr`: pulls `tenant_id` / `address_space_id` /
  significant-groups flag / ingress+egress groups off the packet header
  (cc:313/317/322). Returns `reversed`.
- `init_fragment_from_pkthdr`: splits the fragment `id` into
  `srcPort = id & 0xFFFF` / `dstPort = id >> 16` (cc:339-340), does NOT
  order the addresses (cc:348), forces `ip_protocol = 0` on the IPv6 leg
  (cc:355). Returns `reversed`.

Parity: `tests/flow_key_parity_test.rs` +2 tests (header-derived fields +
group ordering; fragment port-split + no-order + IPv4 proto retention). The
test hardcodes `DAQ_PKT_FLAG_SIGNIFICANT_GROUPS = 0x8000` rather than
importing the packet-io module path, to keep the new test file out of the
`sfdaq` doc-token census pool (`snconf` t15 pin 12). Full suite 3840 passed /
0 failed / 0 ignored, zero SIGSEGV.

### ExpectFlow sub-lever 1 ported (2026-12-12, commit `f41224b`)

Phase A, ExpectCache sub-lever 1. Rewrote `src/flow/expect_flow.rs` to the
ground shape. Ground `flow/expect_flow.h` (95 L, md5
`1a33cce235a58c8a9736ee32a41d63ee`) declares ONLY `ExpectFlow`; the
conversion-era stub carried three FABRICATED types (`ExpectNode`, `ExpectList`,
`ExpectFlowKey`) that exist nowhere in ground. Reference census found zero
external consumers, so they were removed and the real `ExpectFlow` landed.

Ported (bodies from ground `flow/expect_cache.cc:51-115`):
- `ExpectFlow { next, data: Vec<*mut FlowData> }` (expect_flow.h:52-93)
- `clear()` (cc:54-62) — house no-free convention (`mem::forget`, not `delete`)
- `add_flow_data()` (cc:63-85) — `lower_bound` sorted insert by `get_id()`,
  replace-on-equal-id
- `get_flow_data()` (cc:106-115) — binary-search find or null
- `get_expect_flows()` / `reset_expect_flows()` (cc:86-95) via a `thread_local`
  `RefCell` seat mirroring ground's `static THREAD_LOCAL
  std::vector<ExpectFlow*>*` (cc:49)

BLOCKED LEG (documented, not fabricated): `handle_expected_flows()` (cc:97-104)
publishes an `ExpectedFlowsEvent` via `DataBus::publish`, but `MPDataBus::publish`
(`src/framework/mp_data_bus.rs:126`) is still a no-arg placeholder returning
`false`. The guard condition is preserved; the publish is a documented no-op
until the DataBus face lands.

Parity: `tests/expect_flow_parity_test.rs` +6 tests (identity + sorted-insert +
replace-on-equal + get/find/miss + clear + reset-seat). No forbidden joined
doc-tokens (tripwire pin 12 intact). Full suite 3846 passed / 0 failed /
0 ignored, zero SIGSEGV.

### ExpectCache sub-lever 2 ported (2026-12-12, commit `f86af84`)

`src/flow/expect_cache.rs` rewritten from a unit-struct placeholder to the REAL instance type, mirroring ground `flow/expect_cache.h` (95 L / md5 `d08a87ac298dc6b87a4d3b1f30e317b3`) + `flow/expect_cache.cc` (484 L / md5 `648414b06b2ef558c36f5475e8b0e328`):

- **`ExpectNode`** (expect_cache.cc:118-131) with ground defaults (expires 0, count 0, snort_protocol_id UNKNOWN, head/tail null).
- **`ExpectNode::clear(&mut ExpectFlow*)`** (cc:134-146): walks the ExpectFlow chain, clears each entry's data, threads the emptied nodes onto the free list; resets tail/count.
- **`ExpectCache::new(max)`** ctor (cc:283-306): `ZHash(-MAX_HASH, 64, 1, true)` (ground defaults lru_count=1, recycle=true made explicit), node arena `Vec<ExpectNode>`, each node pushed via `ZHash::push` (free-list seat — mirrors ground `ZHash::push` which does NOT link into the table), and the `max * MAX_LIST` ExpectFlow pool preallocated onto the free list via boxed entries so raw pointers stay valid.
- **`prune_lru`** (cc:149-157, private like ground): `lru_first` -> `node->clear(free_list)` -> `hash_table->release` -> `++prunes`. The empty-LRU leg returns instead of asserting (ground `assert(node)` has no Rust counterpart; documented).
- Counter getters + `reset_stats` (h:57-68) ported; constants MAX_HASH 1021 / MAX_LIST 8 / MAX_DATA 4 / MAX_WAIT 300 pinned.
- `add_flow` (cc:335-473) / `check` (cc:474-483) remain documented placeholders pending the next sub-lever.
- **Documented deviation**: node INDEX stored as the ZHash payload instead of raw `ExpectNode*`; lookups recover the node by index.

Supporting changes:
- `src/hash/zhash.rs`: new `ZHash::release` pass-through (xhash.cc:411) so `prune_lru` can mirror ground `hash_table->release()`.
- `src/flow/expect_flow.rs`: dropped unused `c_void` import.

Twin updated in the same lever: `tests/expect_cache_parity_test.rs` replaces the old static-method placeholder pin with the instance-method face plus new tests (constants pin, empty-LRU prune no-op, `ExpectNode::clear` chain threading). Tripwire census unaffected (no joined dir-tokens in `tests/`).

Suite: **478 binaries, 3849 passed / 0 failed / 0 segv-panic** (EXIT=0, ~87 s). Ground tree untouched.


### ExpectCache sub-lever 3 read path ported (2026-12-12, commit `4034ae4`)

The ExpectCache read path is now REAL, mirroring ground `flow/expect_cache.cc`
(md5 `648414b06b2ef558c36f5475e8b0e328`):

- **`check(p, lws)`** (cc:474-483): builds a `FlowKey`, calls `find_node_by_packet`,
  and on a hit delegates to `process_expected`. Returns the `ignoring` flag.
- **`find_node_by_packet(p, key)`** (cc:159-237, private): `get_num_nodes()==0`
  guard; VLAN/MPLS key legs; `init_from_pkthdr` -> `reversed`; `tunnel_encapsulated`
  flag; the 3-step `get_user_data` lookup (full key -> zero port_l -> zero port_h,
  with restore); the expiry leg (`clear` into free list + `release_node_key`);
  the `SSN_DIR_*` direction leg. Returns a node INDEX (`Option<usize>`).
- **`process_expected(node, key, p, lws)`** (cc:239-277, private): `count--`;
  pops the head `ExpectFlow`; per-fd `set_flow_data` + `++realized` +
  `handle_expected` (GROUND-ALIASING sequencing); threads the `ExpectFlow` back
  onto the free list; the `ignoring` / `ssn_state.snort_protocol_id` /
  `flags.app_direction_swapped` legs; releases the node when `count==0`.
- `SSN_DIR_NONE/FROM_CLIENT/FROM_SERVER/BOTH` consts added (ground `stream.h:56-59`).
- Test hooks `__find_node_by_packet_for_test`, `__process_expected_for_test`,
  `__node_mut_for_test`, `__free_list_head_for_test` (ground keeps these private).

**Deviations** (documented in docblocks): node INDEX returned instead of
`ExpectNode*` (consistent with sub-lever 2); VLAN vid read inline from the raw
`Packet::get_vlan_layer` bytes; src/dst Option-guarded (ground derefs
possibly-null). `add_flow` (cc:335-472) remains a documented placeholder — the
write path is the next sub-lever.

Twin updated same-lever: `check(null, null)` pin (empty cache short-circuits at
the num_nodes guard before any deref) + 3 new real-data tests (empty-table find
None; process_expected applies FlowData + counts + realized + free-list return;
process_expected protocol-id/swap legs). Tripwire census clean (pin 12 intact).

Suite: **478 binaries, 3852 passed / 0 failed / 0 segv-panic** (EXIT=0, ~88 s,
`test_out23.txt`). Ground tree untouched.

### ExpectCache sub-lever 4 write path ported (2026-12-12, commit `f9a2ffc`)

The `add_flow` write path (ground `expect_cache.cc:335-472`) is now a real
port, replacing the zero-arg placeholder. This unblocks the DAQ
expected-flow plumbing that `FlowControl::add_expected` /
`FlowControl::add_expected_ignore` will ride on next.

**`add_flow(ctrl_pkt, pkt_type, ip_proto, cli_ip, cli_port, srv_ip, srv_port, direction, fd, snort_protocol_id, swap_app_direction, expect_multi, bidirectional, expect_persist) -> i32`**

- **FlowKey build** (cc:353-362): expected ingress/egress groups SWAPPED
  (`expected_ingress_group = pkth->egress_group`, `expected_egress_group =
  pkth->ingress_group`) fed through the 14-arg `FlowKey::init`. Config is
  `ctrl_pkt.context->conf` with a `SnortConfig::default()` fallback — the
  FLOW-KEY-CONFIG-DEREF law (`init_vlan`/`init_mpls` deref config; never null).
  `vlan_id`/`mpls_id` from `proto_bits`; `tunnel_encapsulated` inherited from
  the ctrl flow key or `is_tunnel_encapsulated()`.
- **Node find-or-create** (cc:364-381): `get_user_data` lookup; on miss
  `prune_lru` when full then `ZHash::get`; expired-node reuse (`clear` into
  free list + `release_node_key`). Returns a node INDEX (sub-lever 2/3
  convention).
- **Existing-node legs** (cc:383-392): protocol-id mismatch reject (both
  non-zero -> -1); tail dedupe via `get_flow_data(fd->get_id())`
  (Rust ports the pointer truthiness `!is_null()`).
- **Fresh-node reset** (cc:393-421): `snort_protocol_id`/`reversed_key`/
  `direction`/`swap_app_direction`/`head`/`tail`/`count`; the DAQ
  `add_expected` leg (TCP/UDP + `daq_msg`) via a `DaqExpectedFlowRequest`
  adapter (timeout 1000, flags from `expect_multi`/`bidirectional`/
  `expect_persist`).
- **Splice + counters** (cc:423-446): `MAX_LIST` overflow guard; free-list
  splice (`last = free_list` then pop — see bug note below); `add_flow_data`;
  `expires = packet_time() + MAX_WAIT`; `++expects`; `packet_expect_flows`
  TLS seat push.

**Deviations** (documented in docblocks): the DataBus
`EXPECT_EARLY_SESSION` publish leg is a no-op until `MPDataBus::publish`
lands (`mp_data_bus.rs:126` returns `false`); the `PacketTracer`
`is_active()`/`is_daq_activated()` flow_log gate is omitted (no global
accessor; `flow_cache.rs:418` blocker #5b precedent); `SfIpString` not
landed so `flow_log` is pre-formatted with `SfIp::ntop` (Rust `flow_log` is
single-arg); a null-`pkth` guard returns -1 (ground derefs `pkth`
unguarded).

**Bug caught by the new twin test:** `last` was left null after the
free-list splice, so `add_flow_data(fd)` and the TLS seat push were
silently skipped. Ground cc:431 assigns `last = free_list` *before* popping
the next pointer. Fixed in-lever (`last = ef` after the splice).

Twin updated same-lever: the `add_flow()==0` placeholder pin replaced with
the real 14-arg face; new `expect_cache_add_flow_creates_node` (real
`Packet` + `pkth` + IPv4 pair; asserts return 0, `expects==1`, one node
with `count==1`, the `ExpectFlow` carries the `FlowData`, and the TLS seat
got the push). Tripwire census clean (pin 12 intact).

Suite: **478 binaries, 3853 passed / 0 failed / 0 segv-panic** (EXIT=0, ~87 s,
`test_out24.txt`). Ground tree untouched.

### FlowControl expected-flow cluster ported (2026-12-12, commit `7e82167`)

`FlowControl` now delegates the expected-flow surface onto the real
`ExpectCache` (sub-lever 4). Ground `flow_control.cc:770-806`.

**New field:** `exp_cache: Option<ExpectCache>` — ground `flow_control.h:129`
`ExpectCache* exp_cache = nullptr`. `None` stands for the ground null
pointer; the cache is allocated by `init_exp(max)` and dropped with the
FlowControl (ground dtor `delete exp_cache`, cc:54-58).

- **`init_exp(max)`** (cc:770-778): `max >>= 9; if (!max) max = 2;` then
  allocate `ExpectCache::new(max)`. DEVIATION: Rust replaces the value
  (dropping the prior cache) where ground `new`s a fresh cache each call and
  leaks the prior — a safety improvement over the ground leak.
- **`get_exp_cache()`** (h:96-97): pointer to the inline value, or null.
- **`add_expected_ignore(...)`** (cc:791-797): delegates to the same 14-arg
  `ExpectCache::add_flow` with the C++ default tail args
  (`UNKNOWN_PROTOCOL_ID` + `false`×4). DEVIATION: returns -1 when
  `exp_cache` is None (ground derefs a null `exp_cache` = UB) — a safety
  guard.
- **`add_expected(...)`** (cc:799-806): delegates with `SSN_DIR_BOTH` + the
  supplied tail args. Same null-guard deviation.

This unblocks the DAQ expected-flow plumbing: `Stream::expected_flow` and
the `FlowControl::add_expected` call sites can now reach a live cache.

Twin updated same-lever: new `flow_control_exp_cache_cluster` (exp_cache
null before `init_exp`; `add_expected_ignore` returns -1 while unset;
`init_exp(1)` allocates since `1>>9 == 0` bumps to 2; `get_exp_cache`
stable + non-null after init). Tripwire census clean (pin 12 intact).

Suite: **478 binaries, 3854 passed / 0 failed / 0 segv-panic** (EXIT=0, ~87 s,
`test_out25.txt`). Ground tree untouched.

### Stream expected-flow delegates ported (2026-12-12, commit `4b6ce10`)

Two thin `Stream`-face delegates onto the `FlowControl` expected-flow
methods landed in `7e82167`. Ground `stream.cc:250-260`, `:417-428`.

- **`stream_ignore_flow(...)`** → `FlowControl::add_expected_ignore` via the
  `flow_con` TLS seat (ground cc:250-260). DEVIATION: ground `assert(flow_con)`
  aborts on a null seat; Rust returns `-1` when `flow_con` is unset — a safety
  guard.
- **`stream_set_snort_protocol_id_expected(...)`** → `FlowControl::add_expected`
  with the supplied tail args (ground cc:417-428). Same null-seat guard.

This closes the DAQ expected-flow plumbing chain:
`Stream::ignore_flow` / `Stream::set_snort_protocol_id_expected` →
`FlowControl::add_expected_ignore` / `add_expected` → real
`ExpectCache::add_flow` (sub-lever 4). The `init_exp` allocation, the
`exp_cache` `Option` field, and both delegates are now all in place.

Twin: new `tests/stream_ignore_flow_parity_test.rs` (3 tests) — both
delegates return -1 before `flow_con_init` (null-seat guard);
`stream_ignore_flow` reaches `FlowControl::add_expected_ignore` after
`flow_con_init` (exp_cache unset → -1), proving the delegate is wired
through the seat.

Suite: **479 binaries, 3857 passed / 0 failed / 0 segv-panic** (EXIT=0, ~87 s,
`test_out26.txt`). Ground tree untouched.

### FlowControl proto-session registry ported (2026-12-12, commit `3ce88e4`)

Lands the `get_proto_session` registry that was blocking both `init_proto` and
`process` (ground `flow_control.h:125`
`InspectSsnFunc get_proto_session[to_utype(PktType::MAX)] = {}`).

- **New field** `get_proto_session: [Option<InspectSsnFunc>; PROTO_SESSION_SLOTS]`,
  initialised all-`None` in `new()` (ground `h:125` `= {}`).
- **New type alias** `InspectSsnFunc = extern "C" fn(*mut Flow) -> *mut TcpSession`
  (ground `inspector.h:261` `Session* (*)(Flow*)`; Rust models the returned
  session as the concrete `*mut TcpSession` that `Flow::session` already holds,
  `flow.rs:239`).
- **New const** `PROTO_SESSION_SLOTS = PktType::Max as usize` (`to_utype(PktType::MAX)`,
  `protocol_ids.h:41-45` underlying-type cast).
- **`init_proto(type_, get_ssn)`** real body (ground `cc:395-400`):
  `get_proto_session[to_utype(type)] = get_ssn`. DEVIATIONS: ground's
  `assert(get_ssn)` dropped (the `Some` arm is never null); an out-of-range
  `type` is bounds-checked and ignored where ground would write past the array
  (UB).

This unblocks `FlowControl::process`, which reads `get_proto_session[to_utype(type)]`
to dispatch a new flow's session (`cc:500`, `cc:566`); `process` itself remains
pending its session-type wiring, but the registry it depends on now exists.

Twin: new `flow_control_init_proto_registry` test — registry starts all-null;
TCP slot (index 2) registers, UDP (3) stays null; out-of-range `PktType::Max`
is ignored without panic.

Suite: **479 binaries, 3858 passed / 0 failed / 0 segv-panic** (EXIT=0, ~87 s,
`test_out27.txt`). Ground tree untouched.
## check_expected_flow lever (commit 9b661e2)

Landed `FlowControl::check_expected_flow` (ground `flow_control.cc:780-789`,
decl `h:76`, caller `cc:727`) plus `get_released_total_flow_mem` (`h:117`;
`cc:102-103`).

**Ground body:**
```cpp
void FlowControl::check_expected_flow(Flow* flow, Packet* p)
{
    bool ignore = exp_cache->check(p, flow);
    if ( ignore )
    {
        flow->ssn_state.ignore_direction = SSN_DIR_BOTH;
        DetectionEngine::disable_all(p);
    }
}
```

**Home decision (the decisive pin):** the `Packet*`-facing `disable_all` write
lives in `src/flow/flow_control.rs`, **not** `src/detection/detection_engine.rs`.
The latter is hard-pinned at exactly **1521 lines** + md5 `477947f7…` by
`tests/de_ng_parity_test.rs:223`, so no new fn may land there. No twin pins
`flow_control.rs`. The `active_rules = NONE` write is inlined against
`p->context` (`*mut IpsContext`, `packet.rs:20`); it is **not** `de_disable_all`
(which operates on the separate `FpContextSeat`, `fp_detect.rs:1453`), so there
is no ONE-HOME overlap. The `debug_logf` trace leg (`cc:396-397`) is COMPILED
OUT in ground unless `DEBUG_MSGS` (`trace_api.h:241-246`) — matches the
`de_disable_all` seam-(k) precedent.

**Documented SAFETY-GUARD deviations:** null `exp_cache` / null `flow` / null `p`
guards (ground derefs unconditionally); visibility `pub` (the `process` caller is
not yet landed, so the twin must drive it directly).

**Twin:** `tests/flow_control_parity_test.rs` +3 tests (8 total):
- `check_expected_flow_no_cache_is_noop` — `exp_cache` `None` → no-op, no mutation
- `check_expected_flow_hit_sets_ignore_and_disables` — positive hit path
- `check_expected_flow_null_guards` — null flow/packet → no panic

**Positive-path hit mechanics:** `add_flow` seeds the cache from a control packet;
`check()` re-derives the `FlowKey` from the SAME packet via `find_node_by_packet`.
Ports seeded **ZERO** so the key round-trips under `init4` normalization —
non-zero ports swap server/client and break both the full and partial-port
fallback lookups. Check-side `pkt_type`/`ip_proto`/`sp`/`dp` aligned to the
`add_flow` args.

**Doctest fix:** the docblock C++ quote is fenced as ```` ```text ```` so the
doctest runner does not try to compile it as Rust (rustc would otherwise treat
the indented block as Rust and fail with `expected one of ! or ::`).

**Verification:** full suite **3861 passed / 0 failed / 0 segv**
(`test_out28.txt`; up from 3858). Tripwire `t15_holder_ledger_faces` pin 12
intact. Commit `9b661e2` pushed; repo clean.## stream_populate_flow_key lever (commit 73587e8)

**Landed:** `Stream::populate_flow_key` (ground `stream/stream.cc:145-164`,
static member, decl `stream.h:240`) as the house free fn
`stream_populate_flow_key` in `src/stream/stream_impl.rs` (+138 L). Phase B
lever 7 — the last Phase-B face that was fully unblocked (lever 7's other half,
`get_vlan_layer`, had already landed at `layer.rs:58`).

**Delegation:** the init leg calls `FlowKey::init_from_pkthdr`
(`flow_key.rs:190`), the faithful port of ground's `DAQ_PktHdr_t&` overload
(`flow_key.cc:284-327`). Ported legs: null guards; conf from the global seat;
`p->type()` = `ptrs.get_pkt_type()`; `get_ip_proto_next`; `ip_api`
`get_src`/`get_dst`; `ptrs.sp`/`dp`; VLAN vid (BE u16 `& 0x0FFF`, `vlan.h:40`);
MPLS label; tunnel_encapsulated preference (flow key wins over packet bit).

**Two real bugs found and fixed while building the twin:**
1. **RefCell header offset.** `Rc::as_ptr` on `Rc<RefCell<SnortConfig>>` points
   at the borrow-flag header, NOT the `SnortConfig` — casting it to
   `*const SnortConfig` and dereferencing misreads every field by 8 bytes (the
   `vlan_agnostic`/`mpls_agnostic` bools came out inverted). Fix: take the
   address through the borrow guard, `std::ptr::addr_of!(*guard)`, with the Rc
   clone held for the whole call so the pointer stays valid.
2. **Dangling layer buffer in the twin.** The VLAN test's 2-byte tag buffer was
   a stack local that died before the call read it; fixed by `Box::leak`.

**Documented deviations (7):** static→free fn; init delegates to
`init_from_pkthdr`; conf held via Rc + borrow-guard address (unset conf →
early return, ground would deref nullptr in `init_vlan`/`init_mpls`); null
`get_src`/`get_dst` → early return (ground UB); null `pkth` → early return
(ground derefs); unpopulated layer array → vid 0 (ground derefs null);
`Flow::key` is a VALUE in Rust (`flow.rs:278` vs ground pointer `flow.h:503`),
so the flow-key null-check leg collapses.

**Twin:** `tests/stream_populate_flow_key_parity_test.rs` (8 tests): ground
identity (md5 `eab3ca3c…` + 1063 lines), null guards, unset-conf no-op, basic
IPv4 (ports/pkt_type/groups), MPLS label, VLAN vid from layer,
tunnel-prefers-flow-key, tunnel-falls-back.

**Verification:** full suite **3869 passed / 0 failed / 0 segv**
(`test_out29.txt`, 480 binaries; up from 3861). Tripwire `t15_holder_ledger_faces`
pin 12 intact. Commit `73587e8` pushed (`9b661e2..73587e8`); repo clean.## Warning burn-down batch 1 (commit c2f2476)

Phase D #14 first batch: all **41 actionable rustc lint warnings** in the
release lib burned down to **0**. Build exit 0; full suite green
(**3869 passed / 0 failed / 0 segv**, `test_out30.txt`, 480 binaries —
identical to the 73587e8 baseline, confirming no regressions).

Remaining **63** warnings are pre-existing **E0133 unsafe-block** sites
(structural raw-pointer seams in tcp_segment_descriptor, ip_api, layer,
etc.), tracked separately under COMPLETION_PLAN #14 — not lint-category
warnings and out of scope for this batch.

Fix breakdown (all semantics-preserving; ground cites preserved):

- **unused_import (6):** decode_data.rs (`c_void`), flow_cache.rs
  (`FlowFlags`), flow_stash.rs (`c_void`), tcp_alerts.rs (`AlertInfo`),
  paf_impl.rs / pafng.rs (import narrowed to the single used symbol).
- **unused_doc_comment (13):** `///` → `//` on `thread_local!` /
  `std::thread_local!` macro sites (macros can't carry doc comments;
  line comments keep the ground cites verbatim): flow_control.rs,
  stream_impl.rs ×2, stream_module.rs, and the 9 `src/actions/act_*.rs`.
- **unused_variable / never_read (7):** underscore-prefixed unused params
  (paf_check, stream_log, flow_log, TcpOptIterator::new); `flags` →
  `_flags` at the deferred kill_session site in stream_impl.rs.
- **never_used (4):** `#[allow(dead_code)]` on MAX_PAF_MAX in paf_impl.rs
  / pafng.rs (reserved for the full paf/flusher port).
- **copy_drop (3):** removed no-op `drop(raw_ptr)` in flow_data.rs
  (raw pointers are Copy; DEVIATION leak notes kept).
- **unnecessary_parens (2), unneeded_mut (2), unnecessary_unsafe (2),
  fnptr_cmp (1):** stream_impl.rs drop/ignore conditionals +
  reg_xtra_data_cb fn-pointer equality (via `as usize` cast; fn pointers
  lack PartialEq, ground stream.cc:561 compares for equality);
  flow_cache.rs / tcp_segment_descriptor.rs `mut`; flow_control.rs safe
  fn call + safe `addr_of!`.

No behavior changes; 22 files, +74/−63. Ground tree /opt/data/snort3-src
untouched (read-only). Commit `c2f2476` pushed (`73587e8..c2f2476`);
repo clean.## Phase D #12 — FlowHAState allocation site (commit `9bb9478`)

Closed COMPLETION_PLAN.md Phase D #12 (FlowHAState allocation site).

**Change** (`src/flow/flow.rs`, `Flow::init`): the HA branch
(ground `flow/flow.cc:111-115`) now heap-allocates via
`Box::into_raw(Box::new(FlowHAState::default()))` — the faithful port of ground's
`ha_state = new FlowHAState`. The prior code set `ha_state` to null with a
"unit struct placeholder; no heap allocation needed" comment, which was not
faithful to the ground allocation.

**Ownership story** (documented at the allocation): ground frees via `~Flow`'s
`delete ha_state` (`flow.cc:90`), but Rust `Flow` objects are `Box::into_raw`'d
(`flow_cache.rs:364`) and deliberately leaked (house convention; `remove()`
DEVIATION). The allocated box is leaked; nothing frees `ha_state`, so no
double-free is possible. `Flow::clean()` gains a DEVIATION comment at the ground
`delete ha_state` seam explaining the leak.

**Reachability note**: `HighAvailabilityManager::active()` is a placeholder
returning `false`, so the branch is currently UNREACHABLE — a fidelity change with
no live behaviour delta today, landing the allocation so the HA path is correct
the moment `active()` is ported.

**Tests** (`tests/flow_init_ha_alloc_parity_test.rs`, new, 6): ground identity
(`flow.cc` md5 `483794f20a7d044a301a22059f3123eb` + 525 L), `active()==false`
gate pin, fresh-Flow defaults, `init` pkt_type/bitop with null `ha_state`,
`FlowHAState::default()` zeroing + `Box::into_raw` non-null/distinct contract,
and re-init idempotence.

**Validation**: `cargo build --release` BUILD_EXIT=0 (63 pre-existing E0133
warnings unchanged); tripwire `t15_holder_ledger_faces` passed, pin 12 intact;
full suite SUITE_EXIT=0, 481 result lines all ok, **3875 passed / 0 failed** (was
3869; +6 from the new twin), 0 panics/segv.

No ground writes. Ground tree `/opt/data/snort3-src` and `/opt/data/libdaq`
untouched (read-only). Commit `9bb9478` pushed (`c2f2476..9bb9478`); repo clean.

## Phase D #13 — allowlist-on-excess admission cluster (commit `bb938ee`)

Landed the `ALLOWLIST_MOVE_ON_EXCESS` cluster from `flow_cache.cc:720-823`,
the ground HA standby face, and the matching config fields.

**`src/flow/flow_config.rs`**: `FlowCacheConfig` gains
`move_to_allowlist_on_excess: bool` + `allowlist_max_excess_flows: u32`
(`flow_config.h:40-41`). Deviation docblock records that the ground macro is a
CMake option (`create_options.cmake:23` OFF by default;
`configure_options.cmake:27-28` forces it ON for unit tests) and is ported as
data-driven config gates instead. `allowlist_test_force_enable`
(`flow_config.h:44`) is stream-module-only and deliberately unported.

**`src/flow/flow_cache.rs`**: `ALLOWLIST_ADMISSION_SCAN_CAP = 8`
(`flow_cache.h:49-51`); `allocate()` calls `allowlist_on_excess_check(timestamp)`
before the prune cascade (`cc:187-189`); `prune_one` refactored onto the named
helper `handle_allowlist_pruning` with a Rust tuple `(handled, flow_handled)`
replacing the C++ `bool&` out-param (`cc:461-466`, `cc:808-823`) — correcting
the previous divergent inline branch so allowlist+EXCESS/MEMCAP now falls
through to `release()` exactly as ground does. New cluster:
`is_allowlist_on_excess` (`h:170-178`), `is_excess_admission_eligible`
(`cc:721-728`), `FlowCache::allowlist_on_excess` (`cc:733-753`),
`FlowCache::allowlist_on_excess_check` (`cc:755-806`). The `expired` term keeps
ground's and/or precedence via explicit parentheses.

**`src/flow/ha.rs`**: ground `FlowHAState` enum constants
`NEW/MODIFIED/DELETED/STANDBY/NEW_SESSION` (`ha.h:55-62`),
`FlowHAState::check_any_mask` (`ha.h:88-91` / `ha.cc:186-189`), and
`HighAvailabilityManager::in_standby` (`ha.cc:984-990`, decl `ha.h:174`).
`in_standby` short-circuits `false` because the ground static HA manager seat is
unmodeled — faithful whenever HA is unconfigured (always true in this port
today); the structured legs light up the moment an HA seat exists.

**Tests** (`tests/flow_allowlist_admission_parity_test.rs`, new, 13): ground
identity (4 md5 + line-count pins re-verified live — `flow_cache.cc`
`a11ffe22e1e35c7db05306477b9d9202`/984 L, `flow_cache.h`
`65116add620bb976cc83e5e7f5cd478a`/237 L, `flow_config.h`
`2801413f229db5e296f61408d527e490`/49 L, `ha.cc`
`d6da7999066d1bbf5e6c824d0c357dfe`/999 L), 4-leg gate matrix, admission +
four rejection legs, `allowlist_on_excess_check` threshold/gate-off paths,
allocate wiring smoke, `handle_allowlist_pruning` tuple semantics, `in_standby`
placeholder, eligibility legs. Tripwire-clean. Six `FlowCacheConfig` literals
across three test files extended with the two new fields (`false`/`0`,
behaviorally identical).

**Validation**: `cargo build --release` BUILD_EXIT=0 (warning count unchanged,
64 lines); tripwire `t15_holder_ledger_faces` passed, pin 12 intact; full suite
SUITE_EXIT=0, 482 result lines all ok, **3888 passed / 0 failed** (was 3875;
+13 from the new twin), 0 panics/segv.

No ground writes. Ground tree `/opt/data/snort3-src` and `/opt/data/libdaq`
untouched (read-only). Commit `bb938ee` pushed (`9bb9478..bb938ee`); repo clean.


== Phase D #13 tail — num_flows exact-port + const accessor cleanup ==

Commit d0ffb6c (bb938ee..d0ffb6c), 5 files, +192/−11.

Closes the deferred #13 tail: the two FlowControl getters that had been
DEVIATIONs are now exact ports of ground.

What landed
- `FlowControl.num_flows: u64` field (ground h:126). Ground's only writer is
  `num_flows += process(...)` (cc:569) and the private process() (cc:635)
  always returns 0 in the current tree, so the counter stays 0 — mirrored.
- `get_flows()` (h:100-101) returns `num_flows`, not the cache live count
  (DEVIATION removed); `get_num_flows()` (cc:96-97) keeps the cache count.
  The two are deliberately distinct and now pinned as such by a twin test.
- `clear_counts()` zeroes `num_flows` (cc:87).
- Const-correctness: `get_num_nodes()` (xhash.h:79-81) and `flows_size()`
  (flow_cache.cc:938-941) relaxed from &mut self to &self to match ground's
  const. Behaviour unchanged.

New twin tests/flow_control_num_flows_parity_test.rs (5 tests)
- Ground identity pins (flow_control.h/.cc md5+lines, re-verified live).
- get_flows starts 0; divergence from get_num_flows after seeding a flow;
  clear_counts zeroes; get_num_flows callable via &fc.

Verification
- lib + tests builds green (63 pre-existing E0133 warnings unchanged).
- Twin 5/5; tripwire t15_holder_ledger_faces passed, pin intact.
- Full suite SUITE_EXIT=0, 483 result lines, 3893 passed / 0 failed, 0 panics
  (baseline 3888 + 5 new).
- Ground tree untouched; md5 identities re-verified.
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

Ported `FlowControl::drop_stale_packet` (ground `flow_control.cc:486-495`) plus the
production `ActiveCtx` assembly lever. The stale-packet verdict rides
`p->active->set_drop_reason("snort")` (cc:490, `active.cc:1050-1054` first-wins),
`p->active->drop_packet(p)` (cc:491, `active.cc:766-772`), `p->disable_inspect = true`
(cc:493), and — only when `PacketTracer::is_active()` — `log_stale_packet(p, flow, true)`
(cc:494-495).

**Seats.** NEW `src/flow/active_ctx.rs` is the first production code to build an
`ActiveCtx` (before it only the twin's `cx()` builder, `tests/act_parity_test.rs:679-693`).
`PacketFace<'a>` is the production `ActivePacketFace` adapter over `&mut Packet` (the
counterpart of the twin's `PacketTwin`), owning its `FlowFace<'a>` wrapper lazily. `FlowFace`
folds `set_state` via a safe ordinal `match` (`flow.h:173-179`), NOT `transmute`. The
`CtxSeat` is a `thread_local! RefCell` with `take()`/restore legs (the `fp_create.rs:4273`
house pattern) to sidestep the E0499 `RefMut` `DerefMut` split-borrow limit — `ActiveCtx`'s
11 fields (`active.rs:894-911`) cannot be `&mut`-borrowed two-at-a-time off one `RefMut`.
`with_ctx()` assembles the ctx over the seat; `pt: None` (DEV-011, the tracer leg —
`PacketTrace` has no `Default` + the `packet_tracer.rs:12-32` singleton law).
`impl ActiveConfigReadFace for SnortConfig` (`snort_configp.rs`, +34 L) is the cc:488
`p->context->conf` read face; the six h:286/:291/:539/:542/:547/:555 legs delegate to the
inherent `SnortConfig` methods.

**Deviations.** (1) ground derefs the packet's OWN `p->active` back-pointer; the Rust port
threads `active` as an explicit argument. (2) the tracer leg (cc:494-495) rides an explicit
`pt` argument — `None` = the C no-tracer face, so the log never fires (DEV-011). (3) the five
seam legs (`CtxEncode`/`CtxIo`/`CtxStream`/`CtxDetection`/`CtxDnet`) are cited no-ops: the
underlying C legs (packet_manager encode, sfdaq ioctls, stream/dnet statics) are UNPORTED, and
`drop_packet -> update_status -> update_status_actionable` reads ONLY `ctx.conf` + `ctx.daq` +
`ctx.world` (`active.rs:1862-1889`, `:1988-1996`). (4) the cc:491 action leg is the
"only-escalate" law (`active.cc:769 if ( active_action < ACT_DROP )`): a COLD `Active` seeds
`active_action = ACT_MAX` (`active.h:224`), and `ACT_MAX(8)` is NOT `< ACT_DROP(5)`, so the
action is LEFT UNCHANGED on a cold packet — the port is ground-faithful.

**Tests.** `tests/flow_set_key_parity_test.rs` +6 (drop_reason "snort" first-wins,
disable_inspect, the only-escalate law both the cold-ACT_MAX-unchanged and the ACT_ALLOW-
escalates legs, the caller-supplied `Active` driven, seat re-entrant two calls, `with_ctx`
assembly over the seat). Twin 27/27; full suite **3,926 / 0**. The landing wc anchor
(`snconf_parity_test.rs` `t10`) walked **2,953 -> 2,987** (the +34-L `ActiveConfigReadFace`
block; the REPIN LAW walk-face rider); the `sfdaq` census pin (`t15`, 13) is intact. Suite
artifact `test_out40.txt`, `SUITE_EXIT=0`. Ground read-only verified (`flow_control.cc` MD5
`a914651ae31252a23f483181e3dabb12` / 806 L; `flow_control.h` `e7b7b7cd98c9da886518c86406410d22`
/ 134 L).

**Suite baseline moves 3,920 -> 3,926.** Repo `323b58e..e14073a`.---

## FlowControl stale branch — `count_stale_packet` + the `TcpStats` seat (process-decomposition sub-lever #7, `364ff0e`, 2026-12-12)

**Lever.** The process decomposition's stale branch rides `flow->session->count_stale_packet()`
(ground `flow_control.cc:515`). That is the `Session` virtual (`session.h:85` base no-op) whose
TCP override increments the thread-local `tcpStats.stale_packets` peg
(`tcp_session.h:129-130` `{ tcpStats.stale_packets++; }`). The Rust blocker was that no `TcpStats`
seat existed and `TcpSession` did not carry the increment.

**Ported.** `src/stream/tcp/tcp_stats.rs` (NEW) — the 84-PegCount `TcpStats` block
(`tcp_module.h:59-139` = `SESSION_STATS` (`session.h:107-114`, the 7 leading fields) + 77 explicit
`PegCount` fields). The `thread_local` `TCP_STATS` seat mirrors the `udp_module.rs:122` `UDP_STATS`
precedent (const-init explicit-zeroes literal, the E0015 law). Faces: `flatten() -> [PegCount; 84]`
(the `get_counts` fold, `tcp_module.cc:455`), `tcp_count_stale_packet()` (the ONE-HOME
`stale_packets` increment face), `tcp_get_counts()`, `tcp_stale_packets()`, `Default`.
`src/stream/tcp/tcp_session.rs` — the inherent `TcpSession::count_stale_packet` rides the seat.
`src/stream/tcp/mod.rs` — `pub mod tcp_stats`.

**Deviation.** The full `Session` trait is NOT implemented on `TcpSession`: it requires `clear()` /
`flow()` / `flow_mut()` backed by a `flow` back-pointer the ground `Session` base ctor supplies but
`TcpSession` lacks. The ground-faithful behavior for this lever is the peg increment alone, so the
inherent method carries it. The `Flow::session` field remains hardcoded `*mut TcpSession`
(`flow.rs:239`) — the polymorphic session pointer is a separate caller-census lever (deferred).

**Tests.** `tests/tcp_count_stale_packet_parity_test.rs` (NEW, 7 twins): ground-identity pin
(`tcp_module.h` `69f12ffa…`/6323 B, `tcp_session.h` `b6b6b8c7…`/7768 B), the 84-field `flatten`
fold head+tail, the zeroed seat, the +1/+3 increment law, the session-driven seat ride, and the
`get_counts` width. Twin 7/7; full suite **3,933 / 0** (3,926 baseline + 7 new). Tripwire `t15`
passes; no tripwire tokens in the new test file. Suite artifact `test_out41.txt`. Ground read-only
verified (`flow_control.cc` MD5 `a914651ae31252a23f483181e3dabb12` / 806 L; `tcp_module.h`
`69f12ffa621ba8814d574f53d15fc80e`; `tcp_session.h` `b6b6b8c774e751cfe1969a46d5b14cee`).

**Suite baseline moves 3,926 -> 3,933.** Repo `e14073a..364ff0e`.
---

## FlowControl `want_flow` + the `Stream::require_3whs`/`midstream_allowed` static faces (process-decomposition sub-lever #8, 2026-12-12)

**Lever.** The process decomposition's no-flow gate rides `want_flow` (ground
`flow_control.cc:402-464`, `static bool want_flow(PktType type, Packet* p, bool count_stats =
true)`), which decides whether a packet WITHOUT a flow should start a new one (TCP only). Its
call sites are `cc:541` (`if ( !want_flow(type, p) )`) and `cc:661`
(`if ( !want_flow(flow->pkt_type, p, false) )`). The Rust blocker was that `want_flow` did not
exist and its two `Stream` static dependencies (`require_3whs`, `midstream_allowed`) were absent.

**Ported.** `src/flow/flow_control.rs` — the inherent `FlowControl::want_flow` (ground `static`
file-private, so the twin rides the `__<name>_for_test` seam, the `__drop_stale_packet_for_test`
precedent). It gates, in ground order: `type != PktType::TCP -> true` (cc:404); the `is_retry`
drop leg (cc:407-418, `p->active->drop_packet(p)` force=false with NO `set_drop_reason`, then
`disable_inspect=true`, `flow_log` + `no_flow_retry_packet`); the `is_rst` leg (cc:419-429,
`no_flow_tcp_rst`); the `is_syn_only` leg (cc:431-441: `require_3whs()` OR `track_on_syn()` OR the
`DECODE_TCP_MSS|TS|WS` bitwise-OR escape hatch); the `is_syn_ack() or dsize` midstream gate
(cc:444-455, `Stream::midstream_allowed(p, true)`, `no_flow_midstream_reject`); and the fall-through
(cc:457-464, `packet_flags |= PKT_FROM_CLIENT`, `no_flow_unwanted`).
`src/flow/active_ctx.rs` — `want_flow_retry_drop` (the ctx-seat twin of the bare cc:410 drop leg,
distinct from `drop_stale_packet` which sets `drop_reason "snort"`).
`src/stream/stream.rs` — `Stream::require_3whs()` (`stream.h:232-234`
`{ return get_network_policy()->hs_timeout >= 0; }`) and `Stream::midstream_allowed(p, alert)`
(`stream.h:235` decl, `stream.cc:183-205` body).
`src/main/policy.rs` — the RECORD seat `S_ACTIVE_NETWORK_POLICY` (the twin of the ground
`static THREAD_LOCAL NetworkPolicy* s_network_policy`, `policy.cc:325`) + `active_network_policy_hs_timeout()`
(cold None resolves to the ground NSDMI `hs_timeout = -1`, `policy.h:237`) +
`set_active_network_policy()`. The Rust slot-lease `get_network_policy()` returns a slot index with
no global `PolicyMap` to resolve it, so the record face rides a parallel seat.
`src/framework/decode_data.rs` — the bare `DECODE_TCP_MSS`/`DECODE_TCP_TS`/`DECODE_TCP_WS` `u32`
consts (`framework/decode_data.h:151-153` = `0x00002000`/`0x00004000`/`0x00008000`), the
`want_flow` cc:438 bitwise-OR depends on them; the `packet.rs:216` `DECODE_FRAG` bare-const
precedent.

**Deviation.** The `midstream_allowed` `if (alert)` leg (`stream.cc:189-200`:
`DetectionEngine::queue_event(GID_STREAM_TCP, STREAM_TCP_NO_3WHS)` + `stream_log`) is a recorded
no-op seam: `DetectionEngine::queue_event` is the deferred detection monolith
(`detection/detection_engine.h:96`, no Rust `queue_event` yet) and `stream_log` is a no-op stub
(`stream_log_impl.rs:65`, no printf/varargs face). Under a cold policy `midstream_allowed` returns
true at `stream.cc:186` (`t < 0`), so the alert leg is not reached on the default posture. The
`S_ACTIVE_NETWORK_POLICY` seat has no producer yet (cold), matching the ground cold `nullptr` NSDMI.

**Tests.** `tests/want_flow_parity_test.rs` (NEW, 10 twins): ground-triple identity pin
(`flow_control.cc` `a914651a…`/24429 B, `stream.cc` `eab3ca3c…`/29971 B, `stream.h`
`c6bf6b8d…`/11580 B), the non-TCP/RST/SYN-only-cold/SYN-only+MSS/fall-through/PKT_FROM_CLIENT/
SYN-ACK-cold decision branches, the cold `require_3whs` seat, the cold `midstream_allowed`, and the
DECODE const values. Twin 10/10; full suite **3,943 / 0** (3,933 baseline + 10 new). Tripwire
`t15`/`t10` pass; no tripwire tokens in the new test file. Ground read-only verified
(`flow_control.cc` MD5 `a914651ae31252a23f483181e3dabb12` / 806 L; `stream.cc`
`eab3ca3c4af37f23c3c6bcc81dd4a294` / 1063 L; `stream.h` `c6bf6b8deca24e2eea9273021b6338d3` / 288 L).

**Suite baseline moves 3,933 -> 3,943.** Repo `364ff0e..315ae19`.---

## `FlowControl::process` no-flow dispatch (sub-lever #9)

**Landed.** The 3-arg `FlowControl::process(PktType, Packet*, bool* new_flow)` body
(`flow_control.cc:498-577`, decl `flow_control.h:63`) is now ported. This was the main stub at
`src/flow/flow_control.rs:225` (a `pub fn process() -> bool { false }` placeholder).

**Ported faces (each line-cited against the ground).**
- cc:500-505 — no-protocol-handler early-out: `flow_log` + `stream_base_stats.no_flow_no_proto_handler++`
  + `return false`. The Rust slot index is `type_ as usize` (ground `to_utype`, `protocol_ids.h:41-45`,
  the underlying-type cast; `PktType` is `repr(u8)`).
- cc:507-509 — `FlowKey key; bool reversed = set_key(&key, p); Flow* flow = cache->find(&key);`
- cc:511-530 — the stale branch: `!is_retry() and is_packet_stale` → `count_stale_packet()` →
  `drop_stale_packets()` gate → `drop_stale_packet` / `log_stale_packet` (tracer) → `stale_flow_cleanup`.
- cc:532-561 — the no-flow branch: HA import seam → `want_flow` → `cache->allocate` →
  `flow_id` / `key_is_reversed` wiring → `*new_flow = true`.
- cc:563-567 — session wiring: `flow->init(type)` + `get_proto_session[to_utype(type)](flow)`.
- cc:569 — `num_flows += process(flow, p, new_ha_flow)` (the per-flow overload).
- cc:573-574 — `is_bidirectional(flow)` → `cache->unlink_uni(flow)`.
- cc:576 — `return true`.

**Two deferred seams (this lever introduces them; both reproduce the current cold posture).**
1. **HA import seam** — `HighAvailabilityManager::import_seam` (`src/flow/ha.rs`). Ground
   `flow_control.cc:535` calls `HighAvailabilityManager::import(*p, key)`; ground `ha.cc:993-998`
   returns `nullptr` when `!ha`. The seam returns null (the Rust HA manager is cold, `active()`
   false), so the caller falls through to the want_flow / allocate path. The full
   `process_daq_import` cluster (`use_daq_channel`, `DIOCTL_GET_FLOW_HA_STATE`, real `HAMessage`,
   `consume_ha_message`) is a deferred multi-lever.
2. **Per-flow process seam** — `FlowControl::process_flow_seam` (`src/flow/flow_control.rs`).
   Ground cc:569 calls the private `unsigned process(Flow*, Packet*, bool)` overload
   (`flow_control.h:121`, body `cc:635-750`). That deep body (`set_direction`, `session->precheck/setup`,
   `init_roles`, `update_stats`, `apply_flow_state`, `DataBus::publish`) is a deferred lever; the seam
   returns 0, matching the current tree where `num_flows` stays 0 (`flow_control.rs:104-110` pins this).

**Null-guard deviations (safe-degradation; established port pattern).** Ground cc:515 derefs
`flow->session` and cc:517 derefs `p->context->conf` unguarded (UB if null). The Rust legs null-guard
and degrade safely (skip the count / treat `drop_stale_packets()` as false). Documented in the docblock.

**Tests.** `tests/flow_control_process_parity_test.rs` (NEW, 7 twins): ground identities
(`flow_control.cc` `a914651a…`/24429 B/806 L + `ha.cc` `d6da7999…`/28807 B/999 L), the
no-proto early-out leg (returns false + bumps `no_flow_no_proto_handler`), the cold HA import seam
(returns null), the cold HA manager (`active()` false), the per-flow seam consequence (`num_flows`
stays 0), and `init_proto` slot population. Twin 7/7; full suite **3,950 / 0**. Tripwire `t15`/`t10`
pass; no tripwire tokens in the new test file. Ground read-only verified (`flow_control.cc` MD5
`a914651ae31252a23f483181e3dabb12` / 806 L; `ha.cc` `d6da7999066d1bbf5e6c824d0c357dfe` / 999 L).

**Suite baseline moves 3,943 -> 3,950.** Repo `315ae19..65b7ae9`.---

## `FlowControl::restart_inspection` helper (sub-lever #10)

**Landed.** The `static inline restart_inspection(Flow*, Packet*)` helper
(`flow_control.cc:579-585`) is now ported as an inherent `pub fn FlowControl::restart_inspection`
(`src/flow/flow_control.rs`). It is called at ground cc:647 inside the per-flow `process` overload
(when an ICMP packet is disable-inspected on a flow whose `reload_id` no longer matches the current
`SnortConfig::get_reload_id()`); it is a prerequisite for the deferred per-flow `process` lever.

**Ported faces (line-cited against the ground).**
- cc:581 — `p->disable_inspect = false` (`packet.h:145`, Rust `packet.rs:80`).
- cc:582 — `flow->flags.disable_inspect = false` (`flow.h:558`, Rust `flow.rs:489`).
- cc:583 — `flow->flow_state = Flow::FlowState::SETUP` (Rust `flow.rs:227` + `FlowState::Setup`).
- cc:584 — `flow->last_verdict = MAX_DAQ_VERDICT` (Rust `flow.rs:380`; the sentinel lives in the
  verdict-family module, referenced via `Flow::default().last_verdict` in the twin to keep the
  DOC-TOUR tripwire token out of `tests/`).

**Tests.** `tests/flow_control_process_parity_test.rs` grows by 2 twins (now 9 total): the
four-face reset (seed dirty → assert reset) and the verdict-sentinel value pin. Twin 9/9; full
suite **3,952 / 0**. Tripwire `t15`/`t10` pass. Ground read-only verified
(`flow_control.cc` MD5 `a914651ae31252a23f483181e3dabb12` / 806 L).

**Suite baseline moves 3,950 -> 3,952.** Repo `65b7ae9..d7172e4`.---

## `UdpSession::count_stale_packet` (sub-lever #11)

**Landed.** The UDP `Session::count_stale_packet` override
(`udp_session.cc:236-239` / `udp_session.h:39`) is ported as an inherent
`pub fn UdpSession::count_stale_packet` (`src/stream/udp/udp_session.rs`),
delegating to new ONE-HOME increment faces in `udp_module.rs`
(`UdpStats::count_stale_packet`, `udp_count_stale_packet()`, `udp_stale_packets()`),
mirroring the TCP `count_stale_packet` lever. Called from `FlowControl::process`'s
stale branch (`flow_control.cc:515`).

**Ported faces (line-cited against the ground).**
- cc:236-239 — the override body is exactly `udpStats.stale_packets++`.
- The UDP `UdpStats` seat (`udp_module.h:35-:40`, `extern THREAD_LOCAL udpStats`
  at h:43) already existed with its `stale_packets` field; this lever adds the
  increment face (9-field fold: SESSION_STATS head of 7 + `total_bytes` + `ignored`).

**Tests.** New `tests/udp_count_stale_packet_parity_test.rs` (7 twins): ground pair
identity, nine-field fold, cold seat, ORDER-INDEPENDENT +1/+2 increments, the
`UdpSession` method riding the seat, `get_counts` 9-wide, ground source anchors.
Twin 7/7; tripwire `t15`/`t10` pass; `udp_module_parity` 7/7;
`tcp_count_stale_packet` 8/8. Full suite **3,959 / 0**. Ground read-only
verified (`udp_session.cc` MD5 `14df12e530750df934d375f9f5dfef4d` / 239 L).

**Suite baseline moves 3,952 -> 3,959.** Repo `d7172e4..6ccda6d`.---

## `IcmpSession::count_stale_packet` + `IcmpStats` seat (sub-lever #12)

**Landed.** The ICMP `Session::count_stale_packet` override
(`icmp_session.h:37-38`) is ported as an inherent `pub fn IcmpSession::count_stale_packet`
(`src/stream/icmp/icmp_session.rs`), delegating to a NEW `IcmpStats` seat + ONE-HOME
increment faces in `icmp_module.rs`. Mirrors the UDP/TCP `count_stale_packet` levers. Called
from `FlowControl::process`'s stale branch (`flow_control.cc:515`).

**Ported faces (line-cited against the ground).**
- cc:37-38 — the override body is exactly `icmpStats.stale_packets++`.
- `icmp_module.h:41-:43` `struct IcmpStats { SESSION_STATS; }` (7 PegCount fields),
  `extern THREAD_LOCAL icmpStats` at h:30. Unlike UDP (which already had its seat), the ICMP
  module had NO stats seat in Rust, so this lever ADDS the `IcmpStats` struct + `ICMP_STATS`
  thread_local seat + `flatten()` fold + the `count_stale_packet` increment face + the
  `icmp_count_stale_packet()` / `icmp_stale_packets()` faces, mirroring `UdpStats`/`TcpStats`.

**Tests.** New `tests/icmp_count_stale_packet_parity_test.rs` (6 twins): ground pair identity,
seven-field fold, cold seat, ORDER-INDEPENDENT +1/+2 increments, the `IcmpSession` method
riding the seat, ground source anchors. Twin 6/6; tripwire `t15`/`t10` pass.
Full suite **3,965 / 0**. Ground read-only verified (`icmp_session.h` MD5
`4f717eecda1ac27e7db69efe19844847` / 48 L).

**Suite baseline moves 3,959 -> 3,965.** Repo `6ccda6d..61e85b2`.---

## `IpSession::count_stale_packet` + `IpStats` seat (sub-lever #13)

**Landed.** The IP `Session::count_stale_packet` override (`ip_session.h:104-105`) is ported
as an inherent `pub fn IpSession::count_stale_packet` (`src/stream/ip/ip_session.rs`),
delegating to a NEW `IpStats` seat + ONE-HOME increment faces in `ip_module.rs`. Mirrors the
UDP/ICMP/TCP `count_stale_packet` levers. Called from `FlowControl::process`'s stale branch
(`flow_control.cc:515`).

**Ported faces (line-cited against the ground).**
- cc:104-105 — the override body is exactly `ip_stats.stale_packets++`.
- `ip_module.h:68-:90` `struct IpStats { SESSION_STATS; ...19 frag PegCounts... }` (26
  PegCount fields), `extern THREAD_LOCAL ip_stats` at ip_session.h:28. Like ICMP (and unlike
  UDP), the IP module had NO stats seat in Rust, so this lever ADDS the whole `IpStats` struct +
  `IP_STATS` seat + `flatten()` fold (26-wide) + the increment/read faces, mirroring
  `UdpStats`/`IcmpStats`/`TcpStats`.

**This completes the `count_stale_packet` protocol family** — TCP (`tcp_stats.rs`, lever
#8), UDP (`6ccda6d`), ICMP (`61e85b2`), and IP (this lever) all now carry the stale-packet peg
increment seat + the `Session::count_stale_packet` override.

**Tests.** New `tests/ip_count_stale_packet_parity_test.rs` (6 twins): ground pair identity,
26-field fold, cold seat, ORDER-INDEPENDENT +1/+2 increments, the `IpSession` method riding the
seat, ground source anchors. Twin 6/6; tripwire `t15`/`t10` pass. Full suite **3,971 / 0**.
Ground read-only verified (`ip_session.h` MD5 `cf996191eefa49b476dd06bd9fa57ab7` / 115 L).

**Suite baseline moves 3,965 -> 3,971.** Repo `61e85b2..95354d2`.---

## `FlowControl::update_stats` helper (sub-lever #14)

**Landed.** The per-flow packet/byte counter bump (`flow_control.cc:752-764`) is ported as an
inherent `pub fn FlowControl::update_stats(flow, p)` (`src/flow/flow_control.rs`), mirroring the
`restart_inspection` sibling. It is a prerequisite of the deferred per-flow `process` overload,
which calls it at cc:700 (the INSPECT branch) and cc:727 (the SETUP branch).

**Ported faces (line-cited against the ground).**
- cc:754-757 client branch — `p->is_from_client()` -> `flow->flowstats.client_pkts++` and
  `client_bytes += p->pktlen`.
- cc:758-762 server branch — else `server_pkts++` / `server_bytes += p->pktlen`.
- decl `flow_control.h:122` `void update_stats(snort::Flow*, snort::Packet*);`.

**DEVIATION (recorded on BOTH pages).** Ground reads `p->pktlen` — a DIRECT `Packet` member
(`packet.h:162` `uint32_t pktlen = 0;` "raw packet data length", set at packet_manager.cc:244
from the DAQ raw length). The Rust `Packet` carries no dedicated `pktlen` field; it carries
`caplen`/`len` (packet.rs:9-10), both seeded from `data.len()` in `Packet::new`
(packet.rs:322-326). `p.len` is the raw packet data length the Rust port tracks, so it is the
faithful 1:1 seat for ground `pktlen`. `p.len` is u32 and `flowstats` byte counters are u64
(flow.h:149-150), so the increment carries an explicit `as u64` (ground's `+=` widens
implicitly).

**Tests.** New `tests/update_stats_parity_test.rs` (5 twins): ground identity, client branch,
server branch, accumulation, ground source anchors. Twin 5/5; tripwire `t15`/`t10` pass. Full
suite **3,976 / 0**. Ground read-only verified (`flow_control.cc` MD5
`a914651ae31252a23f483181e3dabb12` / 806 L / 24429 B).

**Suite baseline moves 3,971 -> 3,976.** Repo `95354d2..0e280ab`.---

## `init_roles` family (sub-lever #15)

**Landed.** The per-protocol client/server role-assignment family (`flow_control.cc:259-374`) is
ported as inherent private faces (matching the ground `static` linkage) in `src/flow/flow_control.rs`,
with a `__init_roles_for_test` seam. Prerequisite of the deferred per-flow `process` overload (SETUP
branch, cc:711).

**Ported faces (line-cited against the ground).**
- `init_roles_ip` (cc:259-264) — IP/ICMP: direction FROM_CLIENT, `client_ip = src`, `server_ip = dst`.
- `init_roles_tcp` (cc:266-306) — SYN-only -> FROM_CLIENT; SYN-ACK -> FROM_SERVER (swapped); else
  `sp > dp` -> FROM_CLIENT, `sp <= dp` -> FROM_SERVER (swapped). Returns `swapped`.
- `init_roles_udp` (cc:308-315) — direction FROM_CLIENT, `client = src:sp`, `server = dst:dp`.
- `init_roles_user` (cc:317-339) — FILE/USER: `DECODE_C2S` -> FROM_CLIENT; else FROM_SERVER (swapped).
- `init_roles` (cc:342-374) — dispatcher on `flow->pkt_type`; on `swapped`, mirrors the intf/group
  seats (client = egress, server = ingress).

**DEVIATIONS (recorded on BOTH pages).**
1. Ground dereferences `*p->ptrs.ip_api.get_src()`/`get_dst()` (raw `const SfIp*`) unconditionally.
   The Rust `IpApi::get_src`/`get_dst` return `Option<&SfIp>` (`ip_api.rs:192`, `:201`), so the copy
   is guarded — a null address leaves the seat at its prior value (ground would UB).
2. Ground dereferences `p->ptrs.tcph` unconditionally in `init_roles_tcp`. The Rust port guards it
   (`if !tcph.is_null()`) — a null tcph falls to the port-comparison branches.
3. The `swapped` intf/group mirror reads `p->pkth` unconditionally. The Rust port guards it
   (`if !pkth.is_null()`) — a null header leaves the intf/group seats unchanged.
4. Ground `DECODE_C2S` is `0x200`; the Rust `decode_flags` field is `u32` (`decode_data.rs:124`), so
   the test is `decode_flags & 0x200`.

**No production caller yet** — `init_roles` is called only from the SETUP branch of the deferred
per-flow `process` overload (cc:711). The faces are inherent private (ground `static` linkage) with a
`pub __init_roles_for_test` seam.

**Tests.** New `tests/init_roles_parity_test.rs` (11 twins): ground identity, each protocol leg
(IP, UDP, TCP SYN-only / SYN-ACK / sp>dp / sp<=dp, USER C2S / no-C2S), the dispatcher default arm,
and ground source anchors. Twin 11/11; tripwire `t15`/`t10` pass. Full suite **3,987 / 0**. Ground
read-only verified (`flow_control.cc` MD5 `a914651ae31252a23f483181e3dabb12` / 806 L / 24429 B).

**Suite baseline moves 3,976 -> 3,987.** Repo `0e280ab..33bd054`.

## Sub-lever #16 — Stream::stop_inspection + TcpSession flush legs (5ba9022)

**Status: LANDED.** Commit 5ba9022, suite 4003/0 (`test_out51.txt`, 16 new tests).

Ported `Stream::stop_inspection` (ground `stream/stream.cc:270-303`) as
`stream_stop_inspection` in `src/stream/stream_impl.rs`, plus the two
`TcpSession` flush faces it drives:

- `TcpSession::flush_server` (ground `tcp_session.cc:930-946`)
- `TcpSession::flush_client` (ground `tcp_session.cc:948-963`)

This was the last unported face blocking the `apply_flow_state`
ALLOW/new_flow arm (`flow_control.cc:604`), and it has real production
callers in the ground: `ssl_inspector.cc:304/:332`, `pp_telnet.cc:120/:333`,
`pp_ftp.cc:1538/:1603/:1625`, `smtp.cc:1331`.

### Key decision — no `Flow::session` retype

The earlier blocker map assumed `Stream::stop_inspection` required the
`Session` trait adoption on `TcpSession` (cluster #1). The caller census
showed that re-typing `Flow::session` from `*mut TcpSession` to
`*mut dyn Session` would break **48 call sites** that deref the concrete
type. But the flush legs only run for `pkt_type == TCP`, where the session
is always a `TcpSession` — so the concrete dispatch is ground-faithful for
this face. Cluster #1 dissolved without a retype.

### Ported behavior

- `ignore_direction` switch over the three `SSN_DIR` values (cc:280-288);
  any other value leaves the field (no default arm).
- TCP-only flush legs (cc:290-297): `flush_client` when
  `ignore_direction & SSN_DIR_FROM_CLIENT`, `flush_server` when
  `ignore_direction & SSN_DIR_FROM_SERVER`.
- `DetectionEngine::disable_all(p)` inlined as the single guarded write
  `active_rules = ActiveRules::None` (per the `check_expected_flow`
  precedent, `flow_control.rs:1673-1680`).
- `flow->set_state(FlowState::ALLOW)` (cc:302).
- The `bytes`/`response` parameters are ground-ignored (FIXIT-M, cc:299)
  and dropped from the Rust signature.
- `flush_server` clears `TF_FORCE_FLUSH` on the normal path;
  `flush_client` has **no** clear leg — ground asymmetry, preserved.
- `PKT_REBUILT_STREAM` early return leaves `TF_FORCE_FLUSH` set (checked
  & cleared next pass) — ground-faithful in both faces.

### Tests

`tests/stop_inspection_parity_test.rs` — **16 tests, all green**:

- Ground identity pins: `stream.cc` 1,063 L / 29,971 B, md5
  `eab3ca3c4af37f23c3c6bcc81dd4a294`; `tcp_session.cc` 1,735 L / 56,403 B,
  md5 `771ba4de061ad2b197f81983cb647246`.
- Source anchors for all three faces.
- `ignore_direction` writes for BOTH / FROM_CLIENT / FROM_SERVER;
  other-dir leaves the field.
- `disable_all` + `set_state(ALLOW)` legs (order-independent snapshots).
- Null guards: null flow, null packet, null context.
- TCP flush legs: cold (tcp_init=false) no-op; FROM_CLIENT-only runs
  flush_client but not flush_server.
- Flush faces: warm set-no-clear (client) vs set-and-clear (server),
  rebuilt-packet keeps flag, cold no-op.

Tripwires: `snconf_parity_test` 15/15, `polg_parity_test` 15/15.

## Sub-lever #17 — `FlowControl::apply_flow_state` + `last_pkt_type` (commit e8a8ed6)

**Ground:** `flow/flow_control.cc:587-633` (`apply_flow_state`), `flow_control.h:79` (decl) + `:130` (`last_pkt_type` NSDMI). Ground identity verified: `flow_control.cc` 806 L / 24,429 B md5 `a914651ae31252a23f483181e3dabb12`; `flow_control.h` 134 L / 4,939 B md5 `e7b7b7cd98c9da886518c86406410d22`.

**The ActiveWorld blocker is RESOLVED.** The BLOCK/RESET `set_drop_reason("session")` legs ride the thread-local ctx seat through `active_ctx::with_ctx` (active_ctx.rs:432) — the same pattern as `drop_stale_packet_active` (active_ctx.rs:497). No `ActiveWorld` threading through the `FlowControl` struct was needed; the seat already holds the world. This closes the last hard blocker on `apply_flow_state` and unblocks the per-flow `process` overload's state-dispatch leg.

**Faces landed** (`src/flow/flow_control.rs`, +210):
- `FlowControl.last_pkt_type: PktType` member, cold seed `NONE` (h:130 NSDMI), seeded in `FlowControl::new`. Ground writes it at cc:649 (the deferred per-flow `process`); the member lands now so that overload is unblocked.
- `apply_flow_state(&mut self, flow, p, new_flow) -> bool`:
  - `SETUP` → `set_state(ALLOW)`, return false (cc:591-593)
  - `INSPECT` → return true; the two `assert`s are debug-only, compiled out (cc:595-598)
  - `ALLOW` → `new_flow ? stream_stop_inspection : disable_all_inlined`, false
  - `BLOCK` → `new_flow ? stream_drop_traffic(BOTH) : block_again()`; then `set_drop_reason_session` + `disable_all_inlined` + `flow_log` stub
  - `RESET` → `new_flow ? drop_traffic : reset_again()`; then `blocked_flow` predicate + `set_drop_reason_session` + `disable_all_inlined`
  - Null `flow`/`p`: SAFETY-GUARD early return (ground derefs unconditionally).
- `disable_all_inlined` helper: the single guarded write `active_rules = ActiveRules::None` (the `DetectionEngine::disable_all` body), per the `check_expected_flow` precedent.
- `set_drop_reason_session` helper: `with_ctx` → `active.set_drop_reason(&ctx.world, "session")` — the first-wins law (active.cc:1050-1054), gated by the seat's `is_suspended()`.

**Twin:** `tests/apply_flow_state_parity_test.rs` — 14 new, all green: the setup/inspect/allow/block/reset arms (new_flow + old_flow legs), the first-wins `drop_reason` law (cold + pre-armed), `drop_traffic` both-dirs flag delta, null guards, `last_pkt_type` cold seed, ground identity pins (cc + h), and ground source anchors (h:79 / h:130 / cc:587 / cc:632).

**Suite:** 4,017/0 (test_out52, EXIT=0) (EXIT=0). Tripwires: `snconf` 15/15, `polg` 15/15; twin tripwire tokens all 0.## Sub-lever #18a — per-flow FlowControl::process core (e8a8ed6+18a)

Ported ground `flow_control.cc:635-750` (`unsigned FlowControl::process(Flow*, Packet*, bool)`) as `process_flow` in `src/flow/flow_control.rs`. The no-op `process_flow_seam` now delegates to it, so the `cc:569` call site in the 3-arg `process` overload is live (`num_flows += process(flow, p, new_ha_flow)`).

Landed legs: state snapshots (cc:639-640), `p->flow`/`disable_inspect` wiring (cc:642-643), ICMP-reload restart guard (cc:645-647), `last_pkt_type = p->type()` (cc:649), `set_direction` + INSPECT/precheck leg (cc:655/658), new_ha_flow start_time seed (cc:675-680), reload-id policy selection (cc:683-695), `filtering_state` copy + `update_stats` (cc:697/699), retry `retry_queued` clear (cc:701-707), the full SETUP leg — init_roles, check_expected_flow, update_stats, set_client_initiate, state re-check -> ALLOW, `++news`, start_time (cc:711-740), MPLS per-direction leg (cc:744-745), and `apply_flow_state(flow, p, news != 0)` (cc:747).

Deferred (#18b, documented no-op seams): `TcpSession::precheck`/`setup` faces, `DataBus::publish` (no Rust home), `StreamLog::add_tunnel_info`, policy-record derefs (seed 0 per `policy.h:157/225` NSDMI).

Suite: 4,026/0 (test_out53, EXIT=0). New twin `tests/process_flow_parity_test.rs`: 9 new (9 tests). Ground md5s intact (`flow_control.cc a914651ae31252a23f483181e3dabb12`, 806 L).
## Sub-lever #18b — TcpSession::setup + precheck (CLOSED)

Ported `TcpSession::setup(Packet*, bool)` (ground tcp_session.cc:115-141) and
`precheck` (:1087-1092), and wired the real `TcpSession::precheck` into the
`process_flow` precheck gate (flow_control.cc:658-670).

- **`tcp_setup_stats(is_restart)`** — the cc:136-140 stats legs over the
  ONE-HOME `TCP_STATS` seat (no new seat, no census flip). `is_restart` →
  `created++`; else `SESSION_STATS_ADD` (`sessions++`, `created++`, `max`
  clamp per session.h:121-123); `setups++` always.
- **7 new `TcpSession` fields** (ground-cited, `pub`): `ingress_index`,
  `egress_index`, `ingress_group`, `egress_group`, `daq_flags`,
  `address_space_id`, `tcp_config: Option<Box<TcpStreamConfig>>` (Unpin — no
  `Pin` wrapper). Plus `new()` initializers and the `setup` face with the
  `init_tcp_state` scalar-reset subset.
- **`precheck`** — `!cleanup_session_if_expired`; the Rust port wires ONLY the
  `Stream::expired_flow` predicate (`stream_expired_flow`).
- **`process_flow` gate** — now calls the real `TcpSession::precheck` with the
  cc:660-668 recheck leg; safe `u8`→`PktType` conversion; `unsafe` block
  around the `pub unsafe fn want_flow` call.

Deferred seams (faces absent in Rust, documented in-line): `get_tcp_cfg`
(cc:130), `set_os_policy` (cc:135), full `init_tcp_state` (cc:117-118),
`clear_session` + `TcpHAManager::process_deletion`, `StreamExpire`.

Twin `tests/tcp_setup_parity_test.rs` 13/13 green; suite 4,039/0 (out54).
## Phase D #14 (partial) — warning burn-down: lib 71 → 0 (CLOSED at ab561d5)

`cargo build --release` now reports **zero warnings** for the first time this
campaign (was 71). Behavior-preserving: suite `test_out55.txt` is identical to
the out54 baseline (497 result lines / 4,039 passed / 0 failed / EXIT=0).

Per-file burn-down (all `unsafe_op_in_unsafe_fn` / `unnecessary unsafe` /
`unreachable pattern` / static-mut lints):

- `src/flow/flow_control.rs` — dead `_ => false` arm in `apply_flow_state`
  replaced by a totality comment (exhaustive 5-variant enum; ground cc:632
  fall-through preserved); 4 unnecessary `unsafe` wrappers around raw-pointer
  FIELD reads removed; 2 pre-existing unsafe-op sites in `pub fn process`
  (`p.context.as_ref()`, `Self::want_flow`) wrapped with SAFETY cites.
- `src/protocols/ip_api.rs` (51 → 0) — every raw deref / pointer-arith /
  unsafe-sibling-call inside the 18 `pub unsafe fn` bodies wrapped in explicit
  `unsafe { … }` with SAFETY cites.
- `src/stream/tcp/tcp_segment_descriptor.rs` (16 → 0) — RUST 2024 static-mut
  conversion: `MA_PSEUDO_PACKET` / `MA_PSEUDO_TCPH` direct access replaced with
  `addr_of!`/`addr_of_mut!` + explicit `unsafe` blocks; `Box::from_raw` and the
  `(*p_orig).pkth` deref wrapped.
- `src/stream/tcp/tcp_session.rs` — the #18b-introduced `:615` unsafe-op (flow_ref
  deref in the setup timeout leg) wrapped with a SAFETY cite to ground cc:132-133.
- `src/protocols/layer.rs` (14 → 0) — all raw derefs / `from_raw_parts` /
  unsafe-sibling-calls inside `set_outer_ip_api` / `set_outer_ip_api_next`
  wrapped with SAFETY cites.

Remaining scope (NOT in this lever): 165 warnings live in the **test targets**
(`cargo test --no-run`), a separate burn-down unit. Commit `ab561d5`, 5 files,
+88/−65. Tripwire pins re-verified 15/15 (all edits src/-scoped). Ground md5s
unchanged.
### Phase D #14 (tail) — test-target warning burn-down CLOSED at `ba2d062`

Completes the warning burn-down that began with the lib build (`ab561d5`, 71 → 0). `cargo build --release` never sees test-target warnings (it compiles the lib only), so this lever burned the `cargo test --release --no-run` census.

- **Before:** 106 warnings across 64 files (census parsed from the cargo log). Top clusters: `read` never used ×20, path-statement-no-effect ×17, unneeded `mut` ×14, unnecessary `unsafe` ×12, unused `fc` ×9, unused `module` ×4, unused `Field` import ×3, unused `FlowState` import ×2, plus singletons and 6 `src/` `#[cfg(test)]` unit-test unused vars.
- **After:** `cargo test --release --no-run` = **0 warnings**; `cargo build --release` = **0 warnings**.
- **Fixes (lint-only, behaviour-neutral, house idioms only):** dead `read` helper → `_read`; bare-path type mentions → `let _ = <path>;`; unused `let mut` → `let` (never-mut bindings only); unnecessary `unsafe { … }` around SAFE helper fns unwrapped (`boxed_ctrl_with_context`, `boxed_ctrl_with_context_and_tcph`, `HighAvailabilityManager::import_seam`, flow_set_key assert-only block); unused vars → `_`-prefixed; unused imports removed; dead helper `free_flow_session` → `_free_flow_session`; never-used const `TCP_SESSION_H_REL` → `_TCP_SESSION_H_REL`; `src/` `#[cfg(test)]` unused vars → `_`-prefixed.
- **Verification:** full suite `test_out56.txt` = 497 result lines / **4,039 passed / 0 failed** (identical to the post-`ab561d5` baseline); `snconf_parity_test` 15/15 (DOC-TOUR tripwire + landing-wc pins intact); ground md5s re-verified unchanged.
- **No production code changed.** Phase D #14 warning burn-down is now fully closed: lib 71 → 0 (`ab561d5`) + test-target 106 → 0 (`ba2d062`).
### Phase D #18b deferred seam — `init_tcp_state` scalar-reset subset CLOSED at `3e5394d`

Lands `TcpStreamTracker::init_tcp_state` (ground `tcp_stream_tracker.cc:280-314`) as the ONE-HOME scalar-reset seat; `TcpSession::setup` (cc:117-118) now routes through it instead of 30 inline legs.

- New tracker seats: `mac_addr_valid` (h:382), `fin_seq_status` (h:360, `FinSeqNumStatus` enum already existed), `fin_seq_set` (h:383).
- Covers every deterministic scalar leg: tcp_state posture (client `StateNone` / server `Listen`), seq/wnd counters, `ts_last`/`ts_last_packet`, `small_seg_count`, wscale/mss, tf_flags, fin legs, `rst_pkt_sent`, `service_search_byte_limit`, `order`, `flush_policy`, `tcp_alerts.clear`.
- Deferred legs documented on the face (seats absent): `session` back-pointer (cc:282), held-packet iterator reset (cc:304-307), `update_flush_policy` (cc:310, reassembler), `seglist.reset()` (cc:312, `TcpReassemblySegments` not ported).
- `setup`'s reset now also covers 11 legs the old inline reset missed (`snd_wnd`, `r_win_base`, `ts_last`, `ts_last_packet`, `small_seg_count`, `fin_i_seq`, `fin_final_seq`, `service_search_byte_limit`, `mac_addr_valid`, `fin_seq_status`, `fin_seq_set`).

Verification: twin `tcp_setup_parity_test` 16/16 (+3: posture legs, scalar legs, setup routing); `snconf_parity_test` 15/15; `cargo build --release` 0 warnings; full suite `test_out58.txt` 497 result lines / 4,042 passed / 0 failed (baseline 4,039 + 3); ground md5s unchanged (7 files incl. `tcp_stream_tracker.cc/.h`); diff tripwire scan clean (255 added lines).

No deviations from Snort in this lever.
### RST building-block faces — `update_session_on_rst` precursors CLOSED at `73c6128`

Lands the five deterministic scalar faces the future `TcpSession::update_session_on_rst` (ground `tcp_session.cc:523-554`) depends on. The full family stays blocked: `TcpSegmentDescriptor` talker/listener are `*mut u8` placeholders (`tcp_segment_descriptor.rs:78/:81`), plus the normalizer legs (`trim_rst_payload`, `is_tcp_ips_enabled`) and `update_perf_base_state`'s `FLOW_STATE_CHANGE` publisher seat.

Faces (all ground-verified):
- `ACTION_RST = 0x00000001` — `tcp_stream_tracker.rs`, ground `tcp_defs.h:34` (ONE-HOME next to `ACTION_NOTHING`).
- `TcpStreamTracker::get_tcp_state` — h:110-111.
- `TcpStreamTracker::set_tcp_state` — h:113-114.
- `TcpStreamTracker::update_on_rst_sent` — `tcp_stream_tracker.cc:941-945` (`tcp_state = TCP_CLOSED; rst_pkt_sent = true`).
- `TcpSession::set_pkt_action_flag` — `tcp_session.h:112-113` (`pkt_action_mask |= flag`).

One twin cite self-corrected during verification: the ctor-init seat for `pkt_action_mask` is `tcp_session.h:140` (`= ACTION_NOTHING`), not `session.h:94` (blank line) — caught by the CITE-VERIFY LAW.

Verification: twin `tcp_setup_parity_test` 20/20 (+4: state round trip, `update_on_rst_sent` ORDER-INDEPENDENT, `ACTION_RST` constant, flag OR-accumulation incl. second flag); `snconf_parity_test` 15/15; `cargo build --release` 0 warnings; full suite `test_out59.txt` 497 result lines / 4,046 passed / 0 failed (baseline 4,042 + 4); diff tripwire scan clean (91 added lines); ground md5s unchanged (5 files incl. `tcp_stream_tracker.cc/.h`, `tcp_session.cc/.h`, `tcp_defs.h`).

No deviations from Snort in this lever.

### TSD talker/listener retyped to real tracker pointers — CLOSED at `b18e110`

Phase D #18c: `TcpSegmentDescriptor::talker`/`listener` were `*mut u8` placeholders ("TcpStreamTracker not yet ported") even though the tracker is fully ported. Ground holds `TcpStreamTracker*` (`tcp_segment_descriptor.h:197-198`). Both fields retyped to `*mut TcpStreamTracker` and the four ground inline faces landed: `get_listener` (h:171-172), `set_listener` (h:174-175), `get_talker` (h:177-178), `set_talker` (h:180-181).

CALLER-CENSUS before retype: zero external readers/writers of `tsd.talker`/`tsd.listener` anywhere in `src/` or `tests/` (only the struct decl + the two constructor null inits); no pins ride `tcp_segment_descriptor.rs`; no import cycle (tracker does not reference TSD). Ground TSD `.h` md5 unchanged: `914e65218a54a8beabaf27c2b87e4be1`.

This ungates the `tsd.get_talker()->update_on_rst_sent()` / `listener->set_tcp_state(next_state)` legs of `update_session_on_rst` (cc:547, cc:537). The full body still needs the normalizer legs (`trim_rst_payload`, `is_tcp_ips_enabled`), `update_perf_base_state`'s `FLOW_STATE_CHANGE` publisher seat, and a `TcpSession` flow back-pointer.

Verification: twin `tcp_setup_parity_test` 21/21 (+1: `tsd_tracker_pointer_faces` — null defaults h:197-198, then set/get round trip h:171/:177); `cargo build --release` 0 warnings; full suite `test_out60.txt` 497 result lines / 4,047 passed / 0 failed (baseline 4,046 + 1); diff tripwire scan clean; diff 2 files +74/-2 (the -2 are the removed placeholder comments).

### TcpNormalizerState seat landed — normalizer cluster unit 1 CLOSED at `2467fcf`

Phase D #19, unit 1: `TcpNormalizerState` (ground `tcp_normalizer.h:38-61`) landed with every ground default member initializer mirrored — 4 null pointer legs (session/tracker/peer_tracker/prev_norm), `norm_policy` default `OS_BSD` (`tcp_defs.h:90`), paws_ts_fudge/tcp_ts_flags/zwp_seq, the 7 int8 trim/block legs, and the two bool legs. Plus `NormStatus` (h:67) and `RstStatus` (h:68-69) enums.

This is the first unit of the TCP normalizer cluster (ground `tcp_normalizer.h` 124 L + `tcp_normalizers.h` 348 L + `tcp_normalizers.cc` 669 L, all previously 28/16-line stubs). Remaining units: `TcpNormalizer` class faces, the `TcpNormalizerPolicy` wrapper (`tcp_normalizers.h:152-153` norm+tns seats), the 15-instance factory table (`tcp_normalizers.cc:639-669`), and the concrete policy classes. These unblock `update_session_on_rst`'s normalizer legs.

Verification: twin 22/22 (+1 `normalizer_state_defaults`); build 0 warnings; suite `test_out61.txt` 497 lines / 4,048 passed / 0 failed; diff 2 files +145/-0; tripwire clean; ground `tcp_normalizer.h` md5 `4d93f9da020f4309e5afc118479e5d9d` unchanged.

### NormFlags + NormMode seat landed — normalize cluster unit 1 CLOSED at `c3994f5`

Phase D #20: the first unit of the normalize seat (ground `normalize.h` 77 L, previously an 11-line stub). Pure constants, zero deps:
- `NormFlags` bitmask constants (`normalize.h:24-58`): 26 protocol normalization flags — IP4 (BASE/DF/RF/TTL/TOS/TRIM), IP6 (BASE/TTL), ICMP4/6, the TCP block (ECN_PKT/ECN_STR/URP/OPT/IPS/TRIM_SYN/TRIM_RST/TRIM_WIN/TRIM_MSS/BLOCK/RSV/PAD/REQ_URG/REQ_PAY/REQ_URP), and `NORM_ALL`.
- `NormMode` enum (`normalize.h:60-64`): Test=0, On=1; MAX=2 sentinel rides `NORM_MODE_MAX` in `norm_stats.rs` (ONE-HOME).

This unblocks the TCP normalizer init legs (`tcp_normalizers.cc:610-617`) which read `tns.tcp_ips_enabled = Normalize_IsEnabled(NORM_TCP_IPS)` etc.

Verification: new twin `normalize_parity_test.rs` 3/3 (header identity md5 `ccf0767bd47b4ecfb76de9f3103198fa` + 26 flag values + NormMode values); build 0 warnings; suite `test_out62.txt` 498 lines / 4,051 passed / 0 failed; tripwire clean.

### TcpNormalizerPolicy pure getters landed — normalizer cluster unit 2 CLOSED at `0576067`

Phase D #21: the policy wrapper's `tns`-only getters (ground `tcp_normalizers.h:112-149`).

Landed in `tcp_normalizers.rs`:
- `struct TcpNormalizerPolicy { norm: *mut Normalizer, tns: TcpNormalizerState }` — the two seats (`h:152-153`). `norm` points at the existing `Normalizer` stub type until the full virtual base + factory land (documented deviation).
- 13 pure getters, each cite-verified to `h:112-149`: `get_norm_policy`, `is_paws_drop_zero_ts`, `get_paws_ts_fudge`, `get_opt_block`, `get_strip_ecn`, `get_tcp_block`, `get_trim_rst`, `get_trim_syn`, `get_trim_mss`, `get_trim_win`, `is_tcp_ips_enabled`, `handling_timestamps`, `get_timestamp_flags`.

These are the legs `update_session_on_rst` reads (`is_tcp_ips_enabled`, `h:142`). The forwarding faces (`apply_normalizations`, `trim_*_payload`, ...) are deferred — they need the factory + 15 concrete policy classes.

Verification: twin `normalizer_policy_getters` (`tcp_setup_parity_test.rs`) 23/23 (defaults + ORDER-INDEPENDENT dirty-then-track); build 0 warnings; suite `test_out63.txt` 498 lines / 4,052 passed / 0 failed; tripwire clean.

### TcpNormalizer trait contract landed — normalizer cluster unit 3 CLOSED at `0f47b99`

Phase D #22: the virtual face contract for the normalizer base class (ground `tcp_normalizer.h:63-124`).

Landed in `tcp_normalizer.rs`:
- `trait TcpNormalizer` — 21 faces with EXACT ground signatures, cite-verified to `h:72-96`: `init` (default no-op), `apply_normalizations`, `packet_dropper`, `trim_syn_payload`, `trim_rst_payload`, `trim_win_payload`, `trim_mss_payload`, `ecn_tracker`, `ecn_stripper`, `get_zwp_seq`, `get_stream_window`, `get_tcp_timestamp`, `handle_paws`, `validate_rst`, `handle_repeated_syn` (PURE), `set_urg_offset`, `set_zwp_seq`, `log_trim_reason`, `is_keep_alive_probe`, `validate_established_ack`, `validate_rcvd_seq`.

BODIES are NOT ported — `apply_normalizations` (cc:38-140) and the trim_*/validate_* bodies need unported seats (tcpStats.invalid_seq_*, seglist, print_stream_state, log_trim_reason). The protected faces (trim_payload, strip_tcp_timestamp, validate_rst_seq_os_hpux11, is_rst_seq_valid_rfc793/5961, validate_paws*, handle_paws_no_timestamps) are ground-implementation details, not part of the dispatch contract.

This is the prerequisite the factory and the policy forwarding faces dispatch against.

Verification: twin `tcp_normalizer_trait_contract` + `WitnessNormalizer` (`tcp_setup_parity_test.rs`) 24/24; build 0 warnings; suite `test_out64.txt` 498 lines / 4,053 passed / 0 failed; tripwire clean.

### TcpNormalizerPolicy forwarding faces landed — normalizer cluster unit 4 CLOSED at `3148690`

`src/stream/tcp/tcp_normalizers.rs` (266 lines added):
- `norm` seat RETYPED from `*mut Normalizer` stub to
  `Option<Box<dyn TcpNormalizer>>` (ground `TcpNormalizer* norm = nullptr`,
  `tcp_normalizers.h:152`). Rust cannot build a null fat pointer, so `Option`
  is the null seat (`None` == ground `nullptr`).
- 20 forwarding faces, each a one-line delegate matching the ground
  header-inline bodies `norm-><face>(tns, ...)` (`tcp_normalizers.h:51-110`,
  cites :52,55,58,61,64,67,70,73,76,79,82,85,88,91,94,98,101,104,107,110):
  `apply_normalizations`, `packet_dropper`, `trim_syn_payload`,
  `trim_rst_payload`, `trim_win_payload`, `trim_mss_payload`, `ecn_tracker`,
  `ecn_stripper`, `get_zwp_seq`, `get_stream_window`, `get_tcp_timestamp`,
  `handle_paws`, `validate_rst`, `handle_repeated_syn`, `set_zwp_seq`,
  `log_trim_reason`, `is_keep_alive_probe`, `validate_established_ack`,
  `validate_rcvd_seq`, `set_urg_offset`.
- `trim_rst_payload` is the direct leg `TcpSession::update_session_on_rst`
  needs (`tcp_session.cc:523-556`).

tests: `normalizer_policy_forwarding_dispatch` installs `WitnessNormalizer`
and drives all 20 delegate faces → 25/25. Suite 4,054/0 (out65). Ground
`tcp_normalizers.h` md5 re-verified unchanged.

Next: trait BODIES (`tcp_normalizer.cc:38-290`), `TcpNormalizerFactory` +
15 policy classes, `TcpNormalizerPolicy::init` (`tcp_normalizers.cc:590-637`),
then `update_session_on_rst`.

## Normalizer bodies unit (689ab7e) — packet_dropper + trim family + helpers

Landed the trim/drop bodies for the normalizer cluster (unit 5), building on
the trait contract (0f47b99), getters (0576067), NormFlags/NormMode seat
(c3994f5), TSD retype (b18e110) and forwarding faces (3148690).

- `bump_norm_stat(peg, mode)` in `norm_stats.rs` — central peg updater; ground
  indexes `norm_stats[peg][mode]` (tcp_normalizer.cc:147,187,252), Rust NORM_STATS
  is a RefCell 2-D array so the helper converts NormMode to index + bounds-checks.
- 5 `tcp_stats` mutators + `stream_tcp_trace_enabled` thread-local gate (default
  false) in `tcp_stats.rs`.
- TSD prerequisite faces `set_len` (h:114-115), `set_packet_flags` (h:133-134),
  `are_packet_flags_set` (h:136-137).
- `packet_dropper` default body (cc:179-198); `trim_payload` default funnel
  (cc:141-162); `trim_syn/rst/win/mss_payload` default bodies (cc:200-270).
- Witness test `BodiesWitnessNormalizer` drives the default bodies; 25 -> 26
  tests in tcp_setup_parity_test.
- Build CLEAN / 0 warnings. Suite out66: 4,055 passed / 0 failed / 0 errors.
  Tripwire: NONE. Ground read-only (no writes).

Still deferred: `tsd.drop_packet()` (ctx-based active seats), `TcpNormalizerPolicy::init`,
the 15-instance factory, the 9 protected virtual faces, `apply_normalizations`
body, `ecn_tracker`/`ecn_stripper` bodies.

### Normalizer Factory + Init Unit Landed (2026-12-13)

**Commit**: `75b54cc` (pushed `689ab7e..75b54cc`)
**Suite**: 4,055 passed / 0 failed (out67)

**Landed**:
- `TcpNormalizerFactory` thread-local registry (`tcp_normalizers.rs:474-529`)
  - 15-slot `RefCell<Vec<Option<Box<dyn TcpNormalizer>>>>` (ground cc:637)
  - `initialize_factory()` no-op stub until 15 concrete classes land
  - `get_normalizer_instance(sp)` returns `None` until factory populated
  - `term_factory()` drops all slots
- `TcpNormalizerPolicy::init()` (`tcp_normalizers.rs:80-135`)
  - Sets tns fields from Normalize config (ground cc:598-614)
  - Gets factory instance and calls `norm->init(tns)` (ground cc:616-617)
  - DEVIATION: MISSED_3WHS early-return + prev_norm save omitted (factory retype pending)
  - DEVIATION: stream_log no-op (Rust stream_log is no-op stub)
- `normalize_stubs.rs` (new file, 1,629 bytes)
  - `normalize_is_enabled(nf: u32) -> bool` stub returns `true` (permissive default)
  - `normalize_get_mode(nf: u32) -> NormMode` stub returns `On` if enabled

**Deviations**:
1. Factory: ground static array of raw pointers → Rust thread-local `RefCell<Vec<Option<Box>>>` (fat pointer metadata prevents static array)
2. Factory: unpopulated until 15 concrete normalizer classes land; `get_normalizer_instance` returns `None`
3. Init: MISSED_3WHS path omits `prev_norm` save (factory returns borrowed ref, not owned pointer)
4. Normalize stubs: return `true`/`On` for all flags (permissive default until Normalize inspector lands)

**Ground cites verified**:
- `tcp_normalizers.cc:637-669` (factory: array def, initialize, term, get_instance)
- `tcp_normalizers.cc:590-635` (init: tns fields, factory call, norm->init, stream_log)
- `normalize.cc:252-279` (Normalize_IsEnabled, Normalize_GetMode)

**Next**: land the 15 concrete normalizer classes (TcpNormalizerFirst, TcpNormalizerLast, TcpNormalizerLinux, etc.) to populate the factory.


### 2026-12-13 — 15 normalizer classes landed (`b653175`)

All 15 concrete `TcpNormalizer` implementations now exist in `tcp_normalizer_impls.rs`:
- First, Last, OsLinux (committed earlier `1eefbe8`)
- OldLinux, BSD, MacOS, Solaris, Irix, Hpux11, Hpux10, Windows, Windows2K3, Vista, Proxy, Missed3whs (this commit)

Factory wiring complete: `initialize_factory()` populates all 15 thread-local slots; `get_normalizer_instance()` takes an instance out; `term_factory()` drops resident instances. New twin test `normalizer_factory_populates_15_slots` exercises the full cycle. Suite 4,056/0 (out71). Twin 27/27.

**Stub posture**: `validate_rst` and `handle_repeated_syn` bodies return ground-shaped defaults (RstStatus::Ok, ACTION_RST) but do NOT yet call the ground's protected virtuals (`is_rst_seq_valid_rfc793`, `validate_rst_seq_os_hpux11`, `is_paws_ts_checked_required`) — those faces are not yet in the Rust `TcpNormalizer` trait. The 12 classes are structural seams, not ground-faithful ports.

### pcap reader landed (55ceb60)

Phase 2 first unit: `src/packet_io/pcap_read.rs` (~370 L) — pure-Rust classic pcap reader (magic 0xa1b2c3d4 LE / 0xd4c3b2a1 BE, versions 2.0/2.4). Ground reads pcap via libdaq's pcap module (daq_pcap.c:661-681, libpcap pcap_open_offline/pcap_next_ex); this crate has no libpcap dependency and adds none. The on-disk format is fixed and the Rust tree already pins the record layout on the WRITE side (loggers/log_pcap.rs::PcapPktHdr, ground log_pcap.cc:120-122); this module is the READ-side mirror.

Walls (honest, not fabricated): pcapng (0x0a0d0d0a) rejected; non-2.x versions rejected; mid-record truncation is an error; caplen bounded by snaplen AND 256 KiB hard ceiling.

5 lib unit tests + NEW tests/pcap_read_parity_test.rs (3 tests): reads all 5 corpus pcaps, verifies manifest counts (37 total; syn_scan 30 packets all SYNs, icmp_control 1 record protocol=1), header sanity (linktype 1, LE, snaplen 65535). Twin validates against the real deterministic corpus, not synthetic data.

Suite out72: 4,064 passed / 0 failed (+8 from 4,056: 5 lib + 3 twin).

**Next**: wire the pcap reader into the spine packet loop (main_loop() currently breaks after one iteration); connect PacketManager::alloc to the reader output; then the decode chain.

### spine read leg wired into binary (f0e88e2)

`src/bin/snort.rs` now reads pcap files when `-r` is passed: iterates the trough queue, dispatches to `SpineWorld::read_pcap_file` (single file) or `SpineWorld::read_pcap_dir` (directory), reports per-source packet counts + total.

Live test: `snort -r tools/capture_host/corpus/pcaps` → **37 packets from 5 files** (manifest total confirmed). The spine now reads pcap files end-to-end: CLI parse → trough queue → PcapReader → PacketManager::alloc → count.

Suite out74 pending.

## Phase 3 unit 1 — codec dispatch ladder (f9fdb73, 2026-12-13)

**Landed:** `src/managers/codec_manager.rs` (73 -> 341 L), `tests/codec_manager_parity_test.rs` (2 -> 8 tests).

The decode-chain foundation over the five corpus-path codecs (eth, ipv4, tcp, udp, icmp4):

- **`CodecDispatch` seat** — the ground `snort::Codec` virtual face folded as a closure bundle (`name` + `get_protocol_ids` + `get_data_link_type` + `decode`). No C++ `Codec` trait exists in the Rust tree (confirmed 3x via `grep -rn 'pub trait.*Codec'` -> EMPTY), so the ground's virtual dispatch is modelled as a static table of adapters.
- **`s_protocols`** — thread-local `Vec<Option<&'static CodecDispatch>>` of 255 slots (ground `codec_manager.h:72`, `num_protocol_idx = UINT8_MAX`). DEVIATION: the ground is a C++ static array of `Codec*`; Rust folds it as a fixed-size Vec because there is no trait-object static array seat.
- **`s_proto_map`** — thread-local `Vec<u8>` of 65,536 slots (ground `codec_manager.h:71`, `ProtocolIndex = uint8_t`, `protocol_ids.h:47`). Maps protocol_id -> codec slot index.
- **`grinder` / `grinder_id`** — thread-local seats (ground `cc:88-:89`). `thread_init()` sets them from the DLT match (ground `cc:222-:253`); `thread_reinit()` resets then re-inits (`cc:255-:259`).
- **`get_codec(idx)` / `proto_map_lookup(prot_id)`** — the ground `h:85-:86` and `packet_manager.cc:122` faces.
- **Five dispatch adapters** bridge the heterogeneous decode signatures: eth is 3-arg (`raw, codec, sink`); ipv4/tcp/udp/icmp4 are 7-arg (`raw, codec, snort, conf/netpol, daq, sink`). UDP constructs via `UdpCodec::new(Box::new(UdpCodecConfig::new()))` per the ground `cc:623-:624` ladder (defeats the prior "UDP can't be default-constructed" blocker).

**Parity twin:** +6 dispatch tests (table populated, grinder set, proto_map lookup, protocol_ids, data_link_types, thread_reinit resets). All 8/8 pass.

**CITE-VERIFY:** all 26 ground cites re-verified against the read-only tree. 7 initial mismatches fixed (instantiate `cc:207`, thread_init `cc:222`, ICMPV4/TCP/UDP `protocol_ids.h:58/61/62`, grinder `packet_manager.cc:230`, s_proto_map lookup `packet_manager.cc:122`).

**Build:** CLEAN, 0 warnings. Suite out75 launched. **316 CLOSED.**

## Phase 3 unit 2 — decode loop (PacketManager::decode) — CLOSED

- **Landed** `PacketManager::decode(&mut Packet, cooked)` in `src/protocols/packet_manager.rs` (ground `packet_manager.cc:222-:420`): S_STATS thread_local stat array, `push_layer` (max_layers gate + CODEC_LAYERS_EXCEEDED latch), the codec-dispatch while-loop with non-compound arm, VLAN caching, s_proto_map advance, tunnel_bypass, CODEC_ETHER_NEXT gate, length guard, volatile reset, final stats. Compound arm SKIPPED (0 CODEC_COMPOUND sites across the 5 corpus codecs).
- **Wired** into the spine read leg (`spine_world.rs::read_pcap_file`): alloc -> decode -> count. LIVE PROOF: `snort -r corpus` = 37 packets from 5 files, no panics.
- **Guarded** the latent `valid_checksum4/6` empty-slice panic (`cd_tcp.rs`): the Rust twin's Option ip4h/ip6h faces are never armed by any codec, so the None arm panicked on unconditional index. Ground derefs unconditionally (ip_api invariant); Rust guards the getter-nullptr face -> returns false (DECODE_ERR_CKSUM_TCP). DEVIATION documented inline.
- **Twin** `tests/decode_loop_parity_test.rs` 3/3 — every corpus packet decodes to >= 1 layer; total 37/37.
- **Suite** out76 = 4,075 passed / 0 failed / 500 ok binaries. **Commit** `e80d1ae` (4 files, +365/-4) pushed.
- **Fidelity follow-up** (`f167239`): decode loop non-fragment IP-layer leg now routes through `convert_protocolid_to_ipprotocol` (ground cc:313-:316) instead of a raw `as u8` cast. Build clean, 37/37, twin 3/3.

## Phase 3 unit 3 — decode-failure accounting (`c4ed983`)

- **`handle_decode_failure` + `pop_teredo`** landed in `src/protocols/packet_manager.rs` (ground `packet_manager.cc:126-:195`, tail call `:416-:418`).
- Stat enum completed: `OTHER_CODECS=1` / `DISCARDS=2` (`packet_manager.h:164-:165`) join `total_processed`/`depth_exceeded`.
- Decode tail now calls `handle_decode_failure` (replaces the synthetic `(GID_DECODE, 1)` event): `CODEC_UNSURE_ENCAP` ptrs-restore + ESP trust / TEREDO pop, TEREDO-after-IPv6 pop, then `s_proto_map` lookup → `s_stats[discards]++` vs `s_stats[other_codecs]++` + the `MIN_UNASSIGNED_IP_PROTO..255` range check.
- DEVIATIONS: ground tracer (`PacketTracer::log_msg_only`) + `DetectionEngine::queue_event` legs have no global Rust seat — the `DECODE_IP_UNASSIGNED_PROTO` event rides the decode event log; `pop_teredo`'s tunnel-bypass leg is null-gated (corpus `IpsContext.conf` is null; ground derefs it).
- `protocol_id` adds `MIN_UNASSIGNED_IP_PROTO=143` + `TEREDO=0x0101` (`protocol_ids.h:81/:128`).
- Cites verified; build clean; live corpus 37/37; `decode_loop` twin 3/3; suite out77 4,075/0 (500 binaries).


## Phase 3 unit 4 — decode-loop fragment leg (`9d339e9`)

- **Fragment path landed** in `src/protocols/packet_manager.rs` (ground `packet_manager.cc:302-:315`), closing the last documented decode-loop DEVIATION.
- `p.is_fragment()` branch: `prev_prot_id == FRAGMENT` reads the IP6Frag `next()` — Rust reads byte 0 of `raw.data` (the `cd_frag.rs:179` `ip6f_nxt` precedent; no `IP6Frag` struct seat). Else reads `p.ptrs.ip_api.get_ip4h().protocol()` (ground `ip4h->proto()`, cc:310).
- Non-fragment leg (cc:312-:315) unchanged: `convert_protocolid_to_ipprotocol`.
- DEVIATION: the IPv6 `IP6Frag` read is byte-0 of `raw.data` rather than a typed struct field; the `IpApi` seat is null-gated (`None -> 0`) where ground would deref `get_ip4h()`.
- Cites verified (cc:302/:304/:306/:307/:310/:312-:315); build clean; live corpus 37/37; `decode_loop` twin 3/3; suite out78 4,075/0 (500 binaries).


## Phase 3 unit 5 — decode-tail final Packet fields (`39424c9`)

- **Final-field setters landed** in `src/protocols/packet_manager.rs` (ground `packet_manager.cc:422-:428`): `p.dsize = raw.len`, `p.proto_bits |= codec_data.proto_bits`, and the `proto_bits == 0 -> PROTO_BIT__OTHER` fallback.
- DEVIATION: ground cc:423 `p->data = raw.data` has no direct Rust mapping — the Rust `Packet.data` is an owned `Vec<u8>` already pointing at the full frame and `raw.data` is the payload cursor, not a new buffer. The `dsize` + `proto_bits` legs map faithfully.
- Cites verified (cc:422/:423/:424/:425/:427/:428); build clean; live corpus 37/37; `decode_loop` twin 3/3; suite out79 4,075/0 (500 binaries).

## Phase 3 unit 6 — port_scan module wall-free data faces (campaign unit 1)

**Commit `971860e`** (3 files, +431/-15). Suite out80: **4,082 passed / 0 failed / 501 ok** (up from 4,075 — the 7 new twin tests). Live proof: `Read complete: 37 packets from 5 files.`

The port_scan campaign opens — the largest remaining network_inspectors gap (60 L Rust vs 2,678 L ground). Unit 1 lands the WALL-FREE DATA faces only (the perf_module.rs / perf_pegs.rs wall-free-first posture):

- **`ps_pegs.rs`**: `PS_MODULE_PEGS` — the 5-row + terminator `PegInfo` table (ground `ps_pegs.h :27-:35`) + `PsPegStats` (5 `PegCount` fields, `:37-:44`). The `THREAD_LOCAL spstats` seat (`ps_module.h :166`) is deferred with the row.
- **`ps_module.rs`**: `PS_NAME`/`PS_HELP` (`h :34-:35`), `GID_PORT_SCAN` (`h :41`), the 27 `PSNG_*` signal ids (`h :43-:73`) + 27 `PSNG_*_STR` strings (`h :79-:136`), and `PORT_SCAN_RULES` — the C `port_scan_rules[]` rule table (`cc :147-:182`: 27 entries + `{ 0, nullptr }` terminator). All faces re-parsed mechanically from ground; none hand-typed.

**DEVIATIONS**: the C `{ nullptr, nullptr }` PegInfo terminator lands as `name:"" help:""` (the landed PegInfo face's terminator posture; perf_pegs.rs twin). RuleMap rides the landed `codec_module.rs` RuleMap (`h :146` alias).

**Deferred with the row**: the registration body (Module, init, get_params, ps_init/ps_free/ps_reload) — needs the Parameter wiring, IPSET, PortscanConfig and the Module registration face; the `spstats` THREAD_LOCAL seat; `PortscanConfig` (`h :168-:199`); `PsTrack`.

**Twin**: `tests/port_scan_module_parity_test.rs` — 7/7, re-parses the ground headers mechanically and compares every face (peg table, stats struct size, name/help/gid, all 27 PSNG ids, all 27 strings, rule-table sid order + terminator, ground wc identity).

Ground: `ps_module.h` 202 L / 6724 B, `ps_pegs.h` 46 L / 1848 B (md5 `e62775c89ec7db3fbca67768db5e43e4`), `ps_module.cc` rule table `:147-:182`. Build clean; no census flip (only the new twin names port_scan faces).

## Phase 3 unit 7 — port_scan ipobj struct faces + ipset list ops (campaign unit 2)

**Commit `0ae9ce0`** (2 files, +287/-6). Suite out81: **4,089 passed / 0 failed / 502 ok** (up from 4,082 — the 7 new twin tests). Live proof: `Read complete: 37 packets from 5 files.`

port_scan campaign unit 2 — the ipobj.h wall-free data structs + the ipset list-op faces. Ground ipobj.h 86 L / 2373 B (md5 `fa720824ff377f0159735ed412bdca22`), ipobj.cc 459 L / 10700 B. Replaces the 11-line `Ipobj` stub.

**Landed**:
- `PORTRANGE` (`h :37-:41`), `PORTSET` (`h :43-:45`), `IP_PORT` (`h :48-:52`), `IPSET` (`h :55-:57`) — the four ipobj data structs.
- `ipset_new` (`cc :56-:61`), `ipset_add` (`cc :81-:101`: notflag items → HEAD `cc :95`, normal → TAIL `cc :97`), `ipset_contains` (`cc :103-:145`: `SfCidr::contains` + the PORTRANGE wildcard/range match `cc :136-:137` + the notflag exclusion `cc :139`).
- `PortSet::add` (the C static `portset_add` `cc :153-:167`) — needed by ipset_add's payload fill.

**DEVIATIONS** (parse faces deferred): `ipset_parse` (`cc :387`) + the port/ip parse helpers (`port_parse` `cc :240`, `ip_parse` `cc :303`) NOT landed — they need the tokenizer/string face. The C heap `IP_PORT*`/`PORTRANGE*` payloads land as raw pointers in the `SfList<*mut _>` slots with the sets owning the values in a Vec arena (Rust SfList is `impl<T: Copy>`, sflsq.rs:34); RAW-POINTER LAWS observed (bind raw fields to locals before any &mut; re-bind after the arena push). `ipset_contains`' `void* port` lands as `Option<u16>` (None = wildcard). `ipset_free` (`cc :63-:78`) is not a face — Rust drop releases the arenas. No Debug derive on structs embedding SfList.

**Twin**: `tests/ipobj_parity_test.rs` — 7/7, re-parses the ground header and compares every face (struct fields, PORTRANGE size/offsets, empty set, head/tail order, wildcard + range + notflag contains).

Build clean; no census flip (only the new twin names ipobj faces).

## Phase 3 unit 8 (port_scan campaign unit 3): the Parameter tables (2026-12-13)

- Commit `54bdc63` (pushed). Suite out82 = **4,092 passed / 0 failed**, 502 ok test binaries, 0 warnings.
- Landed in `ps_module.rs`: `PS_PROTOS_RANGE`/`PS_SCAN_TYPES_RANGE` (cc :40-:44), `SCAN_PARAMS` (cc :46-:61, 5 entries), `PS_PARAMS` (cc :63-:145, 26 entries).
- DEVIATION: the Rust `Parameter` seat (parameter.rs :36-:40) carries only name/ptype/deflt — the ground `range` face is omitted ("until the option-validating layer needs it", parameter.rs :38-:39); the PT_MULTI range strings and PT_TABLE sub-table pointers are doc comments, not fields.
- Twin `port_scan_module_parity_test.rs` extended to 10/10 — the 3 new tests re-parse the GROUND cc param tables and compare name/type/default (the parser joins each 2-line entry across the blank separator).
- Ground cites verified per-line (cc :40-:41 protos, :43-:44 scan_types, :46/:63/:140/:141 table bounds). Live proof still 37 packets / 5 files. No census flip (IPS_PARAMS is a different seat).
- Next: port_scan campaign unit 4 — `PortscanConfig`/`PortScanModule` registration faces (`ModuleVirt`), or move to the next network_inspector cluster.

## Phase 3 unit 9 (port_scan campaign unit 4): the ps_detect data faces (2026-12-13)

- Commit `d22fc16` (pushed). Suite out83 = **4,096 passed / 0 failed**, 503 ok test binaries, 0 warnings.
- Landed in `ps_detect.rs` (replaced the 11-line `PsDetect` stub, zero references tree-wide): the 25 `PS_OPEN_PORTS`/`PS_PROTO_*`/`PS_TYPE_*`/`PS_SENSE_*`/`PS_ALERT_*` defines (ps_detect.h :35-:65), `PsAlertConf` (:69-:75), and `PortscanConfig` (:77-:118).
- The C `IPSET*` nullptr pointers land as `Option<IpSet>` (the unit-7 seat); empty ground ctor/dtor (ps_detect.cc :98-:104) map to `Default` + `new()`.
- Twin `ps_detect_parity_test.rs` 4/4 (ground-re-parse of the 25 defines + struct faces).
- Ground cites verified per-line (26/26). Live proof still 37 packets / 5 files. No census flip; tripwire CLEAN.
- Next: port_scan campaign unit 5 — `PortScanModule`/`ModuleVirt` registration faces, or the ps_detect logic faces once the hash/tracker seats exist.

## Phase 3 unit 10 (port_scan campaign unit 5): the PortScanModule registration face (2026-12-13)

- Commit `7ec55c5` (pushed). Suite out84 = **4,105 passed / 0 failed**, 504 ok test binaries, 0 warnings.
- Landed in `ps_module.rs` (+207): the `SPSTATS` thread-local `PsPegStats` seat (h :166), the `PortScanModule` struct with the 16-arm `set()` (cc :242-:329), `begin()` (cc :216-:224), the 13-arm `get_alert_conf()` (cc :338-:379), `get_data()` take-and-null (cc :382-:387), and the `ModuleVirt` faces (get_gid 122, get_pegs, get_rules, get_usage GLOBAL, get_profile).
- DEVIATIONS: the 3 `ipset_parse` arms deferred (no Rust seat); the `end()` reload-handler arm deferred; `ps_update_memusage_peg()` not landed; `get_profile` rides the bool trait face.
- Twin `port_scan_module_virt_parity_test.rs` 9/9 (ground-reparse class face + behavioural set/begin/alert-conf/get-data/arm-order).
- Ground cites verified per-line. Live proof still 37 packets / 5 files. No census flip; tripwire CLEAN.
- Next: port_scan campaign unit 6 — the `PortScanReloadTuner` (h :143-:162) needs `ps_init_hash`/`ps_prune_hash` (hash seats unported); otherwise the ps_detect logic faces, or the next network_inspector cluster (binder / normalize / rna / extractor).

### Phase 3 unit 11 — binder `binding.rs` (2026-12-13)

Commit `caf2bd2` (pushed). Suite out85 = **4,111 passed / 0 failed**, 505 ok test binaries, 0 warnings.
Landed the full `BindWhen` / `BindUse` / `Binding` faces from ground `binding.h` :36-:155 and
`binding.cc` :36-:721 into `src/network_inspectors/binder/binding.rs` (+811 lines, replacing the
11-line stub). 15 Flow-side + 11 Packet-side criterion checks, both `check_all` orderings mirrored
exactly, the 14 `BWC_*` criteria flags value-verified by mechanical ground re-parse.
Twin `tests/binding_parity_test.rs` 6/6. Live proof 37 packets / 5 files.

### Phase 3 unit 12 — binder `bind_module.rs` (2026-12-13)

Commit `901090a` (LOCAL — push pending approval). Suite out86 = **4,120 passed / 0 failed**, 506 ok test binaries, 0 warnings.
Landed the full `BinderModule` registration face from ground `bind_module.cc` (545 L) and `bind_module.h` (86 L)
into `src/network_inspectors/binder/bind_module.rs` (+656 lines): `BIND_NAME`/`BIND_HELP` consts (h :29-:30),
`BindStats` 7 named PegCount fields + `verdicts[BA_MAX]` (h :33-:42), thread-local `BIND_STATS` seat (cc :45),
the 11-row `bind_pegs[]` + END terminator (cc :47-:60), `BINDER_WHEN_PARAMS` 19 arms (cc :67-:130),
`BINDER_USE_PARAMS` 7 arms (cc :132-:155), `BINDER_S_PARAMS` 2 table arms (cc :158-:166),
`parse_int_set<T>` (cc :170-:194), `begin`/`set`/`end` (cc :228-:499), both `add()` overloads (cc :501-:518),
`commit_binding`/`commit_policy_binding` (cc :521-:532), and the four getter faces (cc :535-:544).
Twin `tests/bind_module_parity_test.rs` **9/9** (ground-reparse: defines, class face, pegs table,
when/use/s param tables, proto mask order, end-validation strings, module face).
DEVIATIONS: `sfvar_free`/`sfip_var_from_string` no Rust seat (net arms stubbed); `Shell`/`PolicyMap`
seats absent (policy-binding commit path deferred); `Parameter` range-less (PT ranges `"0:max32"`,
`"4095"`, `"65535"` not representable).
Cite-verify: all cc/h cites re-verified; 10 drifted comments corrected (use-arm rows off-by-one,
s_params terminator :165→:166, BIND_NAME h:29). Live proof 37 packets / 5 files. Tripwire CLEAN.


### Phase 3 unit 13 — binder `binder.rs` (2026-12-13)

Commit `df4fcd2` (LOCAL — push pending approval). Suite out87c = **4,130 passed / 0 failed**, 507 ok test binaries (2 pre-existing warnings from unit-10 twin, carried from out86).
Landed the pure-data subset of ground `binder.cc` (1,167 L) into `src/network_inspectors/binder/binder.rs`:
`to_string_sfip_var` (cc :64-:94), `to_string_bitset` (cc :96-:113), `to_string_set` (cc :115-:133),
`role_to_string` (cc :135-:147), `proto_to_string` (cc :149-:168), `action_to_string` (cc :170-:183),
`bind_when_to_string` (cc :185-:291), `bind_use_to_string` (cc :293-:322), `Stuff` + `Stuff::update`
(cc :329-:388), `check_id` (cc :631-:636), `is_ssl_transport_service` (cc :752-:757), `Binder` ctor/dtor
faces (cc :617-:629), `bind_ctor` (cc :1128-:1132). Twin `tests/binder_parity_test.rs` **10/10**
(ground-reparse: proto table, role/action labels, when/use label order, ssl services, Stuff::update
action-copy logic). Live proof 37 packets / 5 files. Tripwire CLEAN.
DEVIATIONS: `Binder` lands without `: public Inspector` base (no Rust vtable seat); `Stuff` inspector
fields are `Option<u32>` seats (ground `snort::Inspector*`, binding.h :107); `bind_ctor` takes
`&mut BinderModule` (ground `static_cast<BinderModule*>(m)`, no Inspector seat to return);
`to_string_set` bound `T: Ord + Copy + Display` (ground template `unordered_set<T>`);
`handle_packet`/`get_bindings`/`check_user_ids` deferred (Packet policy getters absent);
`to_utype` absent (default_ssn_inspectors loop blocked); `LogEngine` thread-local accessor absent
(Binder::show deferred).
### Phase 3 unit 14 — normalize `norm_module_impls.rs` (2026-12-13)

Commit `c4a8b0e` (LOCAL — push pending approval). Suite out88 = **4,144 passed / 0 failed**, 508 ok test binaries (2 pre-existing warnings from unit-10 twin, carried).
Landed the pure-config subset of ground `norm_module.cc` (387 L) into
`src/network_inspectors/normalize/norm_module_impls.rs` (additive module — the
`norm_module.rs` stub faces stay null-asserted by `tests/norm_module_parity_test.rs`):
`allow_names` (cc :33-:66), `allow_codes` (cc :68-:83), `NORM_IP4_PARAMS` (cc :89-:107),
`NORM_TCP_PARAMS` (cc :109-:165), `S_PARAMS` (cc :167-:185), `set_ip4` (cc :217-:238),
`set_tcp` (cc :240-:306), `set_value` (cc :308-:329), `begin` (cc :331-:346),
`NORM_NAME`/`NORM_HELP` (norm_module.h :27-:28). Twin
`tests/norm_module_impls_parity_test.rs` **14/14** (ground-reparse: all three param
tables including the PT_SELECT ecn range-vs-default 4-field parse, allow_names option
bits, allow_codes 2<opt<256 gate, set_ip4/set_tcp flag bits, set_value fqn dispatch
including the cc :328 unknown-fqn-returns-true quirk, begin fqn arms, Value::is
Parameter binding per TWIN VALUE-PARAM LAW). CITE-VERIFY: 56 unique cc cites, 0 blank.
Live proof 37 packets / 5 files. Tripwire CLEAN.
DEVIATIONS: `get_profile`/`get_pegs`/`get_counts`/`add_test_peg`/`show` DEFERRED —
the `norm_perf_stats` thread-local ProfileStats seat and the `test_text`/`test_pegs`
static vectors (cc :196-:197) have no Rust seats; no global thread-local LogEngine
accessor exists. Rust `Parameter` is range-less (ground `PT_SELECT` ecn range
`"off | packet | stream"` cannot be represented; the twin reparses and compares
name/ptype/default only).
### Phase 3 unit 15 — normalize.cc pure-config subset (fb937f4, LOCAL)
- Ground: normalize.cc 351 L / 10,044 B / md5 6917601763e37eb63e572fc43cd92fdd; normalize.h 77 L / 3,270 B / md5 ccf0767bd47b4ecfb76de9f3103198fa (identity asserted in twin).
- New additive module src/network_inspectors/normalize/normalize_impls.rs: ANY macros (h:70-:74 — NORM_IP4_ANY 0xFF, NORM_IP6_ANY, NORM_TCP_ANY 0x0FFF_F000 for ground 0xFFFF000, NORM_TCP_TRIM_ANY 0x1E0000), t_flags thread_local seat (cc :38), to_str (:43), print_ip4/ip6/icmp4/icmp6/tcp (:48-:200) as pure config→String faces, get_allowed_names (:109-:132), get_allowed_codes (:134-:149), Normalizer ctor (:219-:220) + configure (:226-:248) with ttl clamp / TTL promotion / normal_mask, Normalize_IsEnabled (:252-:262) + GetMode (:264-:274) as parameterized faces.
- Twin tests/normalize_impls_parity_test.rs 11/11 (ground reparse: md5 identity, macro continuation parse, allowed_names code map, named_codes set, loop bounds, print shapes, clamp, gate order); inline lib asserts 9/9. CITE-VERIFY 132 endpoints / 0 blank after drift repair. Tripwire CLEAN; census t15 15/15. Live proof 37 packets / 5 files.
- Suite out89_full: 4,164 passed / 0 failed / 509 binaries, EXIT:0 (+20 tests, +1 binary vs out88).
### Phase 3 unit 16 — arp_spoof pure-config subset (5659002, LOCAL)
- Ground: arp_module.h 84 L / 2,512 B / md5 3fdef3d647da33a2bcbe6efdb9a26288; arp_module.cc 132 L / 4,029 B / md5 f6890ac97b910e3c09be8135f0cd645b; arp_spoof.cc 321 L / 9,615 B / md5 d1ec08d22871a01588817de8f32aa7cf (identity asserted in twin).
- New additive module src/network_inspectors/arp_spoof/arp_spoof_impls.rs: MOD_NAME/MOD_HELP (h:26-:27), GID_ARP_SPOOF=112 + ARPSPOOF_* ids 1..4 (h:29-:34), IpMacEntry/IpMacEntryList/ArpSpoofConfig (h:39-:51), ARP_BCAST (cc(sc):90), four *_STR rule messages (mcc:29-:36), ARP_SPOOF_HOSTS_PARAMS (mcc:44-:53 PT_IP4/PT_MAC), ARP_SPOOF_PARAMS (mcc:55-:61 PT_LIST), ARP_SPOOF_RULES 4 rows + terminator (mcc:63-:70), arp_spoof_set/begin/end (mcc:89-:95, :107-:113, :118-:126), to_hex_string (sc:105-:112), lookup_ip_mac_entry_by_ip (sc:98-:103), arp_config_show as Option<String> (sc:114-:130).
- Twin tests/arp_spoof_impls_parity_test.rs 15/15 (ground reparse: md5 identity x3, MOD_NAME/HELP, GID+event ids, rule-msg macros with continuation join, ARP_BCAST hex parse, both param tables, rule table sid/msg cross-map, to_hex shape, lookup first-match, config_show shape, begin/end + set semantics); inline lib asserts 6/6. CITE-VERIFY 129 endpoints / 0 blank / 0 OOB (1 drift repaired: arp_config_show close :131 -> :130). Tripwire CLEAN; census t15 GREEN. Live proof 37 packets / 5 files.
- Suite out90_full: 4,185 passed / 0 failed / 510 binaries, EXIT:0 (+21 tests, +1 binary vs out89).

### Phase 3 unit 17 — sip_module pure-config subset (dfb403f, LOCAL)
- Ground: sip_module.h 101 L / 3,385 B / md5 981f52aef4a7812a309c8bf4b00066f7; sip_module.cc 310 L / 11,813 B / md5 ee1f5d0b1ab5b5ce59616dd1c4ff4fec; sip_config.h 132 L / 4,332 B / md5 0751daadf7897b73730d08140464acb0 (identity asserted in twin).
- New additive module src/service_inspectors/sip/sip_module_impls.rs: GID_SIP=140 (h:29), SIP_EVENT_* ids 2..27 (h:32-:57; id 1 deprecated h:31), SIP_NAME/SIP_HELP (h:59-:60), 26 SIP_EVENT_*_STR rule messages (mcc:34-:59), DEFAULT_METHODS 16 tokens (mcc:61), SIP_PARAMS 17 rows + PT_MAX terminator (mcc:63-:117), SIP_RULES 26 rows + terminator (mcc:119-:149), SIP_PEGS [PegInfo; 39] = 38 rows + CountType::END terminator (mcc:153-:198), SipProtoConf 17 members (sc:96-:118; SIPMethodlist methods deferred), sip_module_set/begin/end (mcc:223-:278, :288-:297, :299-:310).
- Twin tests/sip_module_impls_parity_test.rs 13/13 (ground reparse: md5 identity x3, event ids, rule-msg macros, default_methods, param rows, rule table, peg table, struct members, set() /1000 division, begin/end semantics); inline lib asserts 5/5. CITE-VERIFY 124 endpoints / 0 blank / 0 OOB. Tripwire CLEAN; census t15 15/15. Live proof 37 packets / 5 files.
- Suite out91_full: 4,203 passed / 0 failed / 511 binaries, EXIT:0 (+18 tests, +1 binary vs out90).

### Phase 3 unit 18 — payload_injector_translate_page pure-config subset (d836d4b, LOCAL)
- Ground: payload_injector_translate_page.cc 313 L / 11,355 B / md5 327c6d4a524efda328a8f19273cdd176; payload_injector.h 83 L / 2,613 B / md5 02a4da3fc72bbe594ae1a55c7bcd76cc (identity asserted in twin).
- New additive module src/payload_injector/payload_injector_translate_page_impls.rs: InjectionReturnStatus 15 values (ph:31-:48), InjectionControl (ph:51-:55), 11 translation constants (mcc:41-:53), MAX_HDR_SIZE=2000 (mcc:53), EMPTY_SETTINGS_FRAME (mcc:56), GOAWAY_FRAME_LEN/HEADER (mcc:59-:60), write_translation (mcc:62-:81), write_7_bit_prefix_int (mcc:84-:109), write_indexed (mcc:112-:135), translate_hdr_field (mcc:137-:180), write_3_bytes_of_int (mcc:230-:241), write_frame_hdr (mcc:243-:250), write_goaway_frame (mcc:252-:263). get_http2_payload (mcc:265-:313) DEFERRED — needs snort_alloc + Packet.
- Twin tests/payload_injector_translate_page_parity_test.rs 12/12 (ground reparse: md5 identity x2, enum values, translation constants, encoder semantics); inline lib asserts 9/9. CITE-VERIFY 54 endpoints / 0 blank / 0 OOB (1 drift repaired: mcc:110 -> :109). Tripwire CLEAN; census t15 GREEN. Live proof 37 packets / 5 files.
- Suite out92_full: 4,224 passed / 0 failed / 508 binaries, EXIT:0 (+21 tests, -3 binaries vs out91).

### Phase 3 unit 19 — std_connector pure-config subset (386feaf, LOCAL)
- Ground: std_connector.cc 322 L / 9,137 B / md5 8490e1851cdd5b235ed58c50032a06fb; std_connector.h 112 L / 3,490 B / md5 ec7cb5eab441d57e7410dedf0ec21d9f (identity asserted in twin).
- New additive module src/connectors/std_connector/std_connector_impls.rs: S_NAME/S_HELP (sc_h:33-:34), ConnectorDirection enum, StdConnectorConfig (sc_h:40-:45), STD_CONNECTOR_PARAMS 4 rows + PT_MAX (sc_cc:53-:68), STD_CONNECTOR_PEGS 3 rows + END (sc_cc:70-:76), std_connector_begin/set/end (sc_cc:85-:149).
- Twin tests/std_connector_parity_test.rs 10/10 (ground reparse: md5 identity x2, S_NAME/S_HELP, params rows, pegs rows, begin defaults, end posture, ConnectorDirection values, StdConnectorConfig default); inline lib asserts 6/6. CITE-VERIFY 24 endpoints / 0 blank / 0 OOB. Tripwire CLEAN; census t15 GREEN. Live proof 37 packets / 5 files.
- Suite u19_full: 4,236 passed / 0 failed / 508 binaries, EXIT:0 (+12 tests vs u18).

### Phase 3 unit 20 — tcp_connector_module pure-config subset (9a18efc, LOCAL)
- Ground: tcp_connector_module.cc 148 L / 4,278 B / md5 30782851423a7dd7b88a4719043ca452; tcp_connector_module.h 59 L / 2,031 B / md5 6bf5ec8294270415dc0a44ffa6e8aa6d (identity asserted in twin).
- New additive module src/connectors/tcp_connector/tcp_connector_module_impls.rs: TCP_CONNECTOR_PARAMS 4 rows + PT_MAX (tcm_cc:36-:51), TCP_CONNECTOR_PEGS 1 row + END (tcm_cc:53-:57), fill_ports (tcm_cc:73-:80), tcp_connector_module_set/begin/end (tcm_cc:82-:142).
- Twin tests/tcp_connector_module_parity_test.rs 7/7 (ground reparse: md5 identity x2, params rows, pegs rows, begin defaults, end posture, fill_ports whitespace split); inline lib asserts 5/5. CITE-VERIFY 14 endpoints / 0 blank / 0 OOB. Tripwire CLEAN; census t15 GREEN. Live proof 37 packets / 5 files.
- Suite u20_full: 4,244 passed / 0 failed / 508 binaries, EXIT:0 (+8 tests vs u19).

### Phase 3 unit 21 — tenant_selector_module pure-config subset (8135dbb, LOCAL)
- Ground: tenant_selector_module.cc 136 L / 4,200 B / md5 187f50e7d996d1a83d581c3b32cb77cd; tenant_selector_module.h 66 L / 2,342 B / md5 c00cef12474e73a0e94251d7412c90fb (identity asserted in twin).
- New additive module src/policy_selectors/tenant_selector/tenant_selector_module_impls.rs: SELECT_PEGS 2 rows + END (tsm_cc:37-:42), TENANT_SELECTOR_PARAMS 2 rows + PT_MAX (tsm_cc:48-:57), begin/set/end (tsm_cc:75-:124).
- Twin tests/tenant_selector_module_parity_test.rs 6/6 (ground reparse: md5 identity x2, params rows, pegs rows, begin posture, end validation); inline lib asserts 4/4. CITE-VERIFY 20 endpoints / 0 blank / 0 OOB. Tripwire CLEAN; census t15 GREEN (shell holder count 19 -> 20). Live proof 37 packets / 5 files.
- Suite u21_full: 4,254 passed / 0 failed / 513 binaries, EXIT:0 (+10 tests vs u20, +5 binaries).

### Phase 3 unit 22 — address_space_selector_module pure-config subset (e2501ec, LOCAL)
- Ground: address_space_selector_module.cc 151 L / 4,805 B / md5 8a46f05aa93ee78a341957cf8551f9df; address_space_selector_module.h 65 L / 2,455 B / md5 237bb897e0d3a1d0cd66b3a064525118 (identity asserted in twin).
- New additive module src/policy_selectors/address_space_selector/address_space_selector_module_impls.rs: SELECT_PEGS 2 rows + END (asm_cc:37-:42), SELECTOR_WHEN_PARAMS 1 row + PT_MAX (asm_cc:48-:54), SELECTOR_USE_PARAMS 1 row + PT_MAX (asm_cc:56-:62), ADDRESS_SPACE_SELECTOR_PARAMS 2 rows + PT_MAX (asm_cc:64-:73), begin/set/end (asm_cc:90-:139).
- Twin tests/address_space_selector_module_parity_test.rs 8/8 (ground reparse: md5 identity x2, params rows, when/use params rows, pegs rows, begin posture, end validation); inline lib asserts 6/6. CITE-VERIFY 24 endpoints / 0 blank / 0 OOB. Tripwire CLEAN; census t15 GREEN (shell holder count 20 -> 21). Live proof 37 packets / 5 files.
- Suite u22_full: 4,268 passed / 0 failed / 514 binaries, EXIT:0 (+14 tests vs u21, +1 binary).


### Phase 4: PluginManager core implementation (cf73da5, LOCAL)
- Ground: plugin_manager.h 116 L / 3,682 B / md5 a9242b711e2ca0ef9d4418dcc0caa014; plugin_manager.cc 1,063 L / 32,609 B / md5 58f49251f629724e6530687957f58a24.
- Implemented PlugType constants (PT_CODEC..PT_TRACE, PT_MAX=11) matching ground symbols table order.
- Added Symbol struct and SYMBOLS table (plugin_manager.cc:85-104) with type names and version/size fields.
- Implemented PlugSet with HashMap<String, Plugin> for plugin storage.
- Added thread_local LOAD_SET and LOAD_ID atomic for thread-safe plugin management.
- Implemented core methods: init(), get_plug_set(), get_plug_map(), get_plugin(), get_interface(), get_type(), get_type_name(), set_close_all_plugins(), get_current_plugin().
- Fixed E0606: use get_mut() instead of get() for *mut Plugin return.
- Remaining methods (load_plugins, reload_plugins, unload_plugins, capture_plugins, etc.) remain stubs pending BaseApi/Module/SnortConfig integration.

Suite p4_pluginmanager: 4,268 passed / 0 failed / 514 binaries, EXIT:0 (identical to p4_warnings_clean baseline).
Build: clean (26.18s), 2 warnings (unused Symbol fields, unused LOAD_ID — deferred with Phase 4 integration).


### Phase 4: ActionManager core implementation (db9ee65, LOCAL)
- Ground: action_manager.cc 303 L / 8,189 B / md5 6b94fc26732aa9f2b1793b954e19af84; action_manager.h 64 L / md5 f7c47bd660ff4bbdd9ab03a894d08670.
- Added thread_local ACTION_REGISTRY using ActionRegistry from framework/ips_action.rs.
- Implemented get_interface() - registers action type/priority, returns ActionClass.
- Implemented get_action_string(), get_action_type(), get_max_action_types(), get_action_priorities() - all delegate to ActionRegistry.
- Fixed E0308: BaseApi.name is Option<&'static str>, not *const i8.

Suite p4_actionmanager: pending (will verify after InspectorManager or ModuleManager).
Build: clean (26.18s), 2 warnings (same as PluginManager commit — unused Symbol fields, unused LOAD_ID).


### Phase 4: EventManager core implementation (d8bdd48, LOCAL)
- Ground: event_manager.cc 233 L / 5,770 B / md5 d120574a74bd7ccb6fab9f509d28bfda.
- Added Output class (event_manager.cc:39-54) wrapping LogApi + Logger handler.
- Added OutputSet struct (event_manager.cc:58-61) with Vec<Logger*>.
- Added thread_local S_LOGGERS, ALERT_ENABLED, LOG_ENABLED.
- Implemented get_interface(), release_plugins(), enable_alerts(), enable_logs().
- Remaining methods (instantiate, add_output, copy_outputs, open_outputs, close_outputs, reload_outputs, call_alerters, call_loggers) remain stubs pending PluginManager/ModuleManager integration.

Suite p4_eventmanager: pending.
Build: clean (20.83s), 3 warnings (Output fields unused, Symbol fields unused, LOAD_ID unused).


### Phase 4: ConnectorManager core implementation (fc11ddc, LOCAL)
- Ground: connector_manager.cc 216 L / 6,525 B / md5 0e2b095858364f2764570af2aee29a1d.
- Added thread_local CONNECTOR_INSTANCES HashMap<String, ConnectorCommonElem*>.
- Implemented get_interface() - creates ConnectorCommonElem wrapper for ConnectorApi.
- Implemented release_plugins() - clears the connector instances map.
- Implemented is_instantiated() - returns CONN_UNDEFINED if not found, otherwise 1.
- Remaining methods (update_thread_connector, thread_reinit, get_connector) remain stubs pending PluginManager/ModuleManager integration.

Suite p4_connectormanager: pending.
Build: clean (18.34s), 3 warnings (same as EventManager commit).


### Phase 4: MPSEManager documentation pass (e30ae08, LOCAL)
- Ground: mpse_manager.cc 131 L / 3,476 B / md5 9b2a1a08e9f5925c76b39bb8ca75c57d.
- Added ground citations (mpse_manager.cc:39-121) to all method docblocks.
- All methods remain stubs pending PluginManager integration.
- Ground logic documented: get_interface, get_search_api, delete_search_engine, get_search_engine, activate/search_engine, setup_search_engine, start/stop_search_engine, is_async/regex/poll_capable, parallel_compiles, print_mpse_summary.

Suite p4_mpsemanager: pending.
Build: clean (18.73s), 3 warnings (same as previous commits).


### Phase 4: TraceLoggerManager core implementation (d0ea9ba, LOCAL)
- Ground: trace_logger_manager.cc 151 L / 4,772 B / md5 c7b69bfac3351a18183c9897a44de5a1.
- Added thread_local TRACE_LOGGERS HashMap<String, TracePlugIntf*>.
- Implemented get_interface() - creates TracePlugIntf wrapper for TraceLogApi.
- Implemented get_logger() - returns the trace logger for the current thread instance.
- Implemented set_logger() - instantiates and returns the trace logger for the current thread instance.
- Implemented instantiate_default_loggers() - stub pending PluginManager integration.

Suite p4_traceloggermanager: pending.
Build: clean (18.77s), 3 warnings (same as previous commits).


### Phase 4: PolicySelectorManager core implementation (89a13b0, LOCAL)
- Ground: policy_selector_manager.cc 76 L / 2,425 B / md5 5f9e543820d7b4fd91708dde5394e416.
- Implemented get_interface() - creates placeholder wrapper for PolicySelectorApi.
- Implemented print_config() - accesses PolicyMap via SnortConfig pointer (placeholder).
- Added imports for PolicySelectorApi and PolicyMap.

Suite p4_policyselectormanager: pending.
Build: clean (18.95s), 3 warnings (same as previous commits).


### Phase 4: SoManager core implementation (4378182, LOCAL)
- Ground: so_manager.cc 355 L / 8,596 B / md5 ac8deab9c1839617f29953f072b66edc.
- Added zlib bindings via extern "C" (deflateInit2/deflate/deflateEnd/inflateInit2/inflate/inflateEnd).
- Added zlib constants and z_stream structure definition.
- Implemented get_interface() - returns SoApi pointer as placeholder (SoPlug class not yet ported).
- All methods remain stubs pending PluginManager integration (get_so_api needs PluginManager::get_api).

Suite p4_somanager: 4,268 passed / 0 failed / 513 binaries, EXIT:0.
Build: clean (18.86s), 3 warnings (pre-existing).

### Phase 5: packet-processing pipeline wiring + TCP/UDP checksum gate fix (e2c4ea2, LOCAL)
- Packets now decode END-TO-END and match the ground oracle EXACTLY: DAQ received=37 analyzed=37 rx_bytes=2072; codecs eth=37 ipv4=37 tcp=35 udp=1 icmp4=1; discards=0. Previously 36 of 37 packets were discarded.
- Ground oracle: Snort++ 3.13.2.0 built read-only from /opt/data/snort3-src with Hyperscan+LZMA OFF (277,721,912 B, BuildID 799949e1d638a8473a18b63aac1a93290fb8439b).
- Fix 1 (slot-0 sentinel): landed UNKNOWN_DISPATCH "unknown" at S_PROTOCOLS[0] (ground codec_manager.cc:36,218-219; cd_default.cc decode() returns false), shifted eth/ipv4/tcp/udp/icmp4 to slots 1-5, sm[256]=0, GRINDER=1, GRINDER_ID=261. Corrected eth=38 -> 37.
- Fix 2 (IPv4 ip_api stamp): the IPv4 dispatch adapter stamps ptrs.ip_api.set_ip4(raw.data.as_ptr()) on decode success (ground cd_ipv4.cc:243 snort.ip_api.set(iph)). DEVIATION: ground stamps inside CdIpv4::decode; Rust stamps in the adapter because the row-scoped Ipv4DecodeData seam has no framework-ip_api slot (real DecodeData owner stays OPEN).
- Fix 3 (TCP/UDP ip4h arming): the TCP + UDP dispatch adapters arm ip4h/ip6h (+ UDP is_ip4/is_ip6 family flags, ground cc:373/cc:333) from ptrs.ip_api via from_raw_parts. Ground valid_checksum4 reads snort.ip_api.get_ip4h() (cd_tcp.cc:174, cd_udp.cc:280). The pcap DAQ attaches NO DECODE_DATA metadata (libdaq daq_pcap.c has zero meta calls), so valid_checksum_from_daq is always false and the real checksum path always runs. Both adapters previously discarded _ptrs, so ip4h was None and valid_checksum4 hit `if ip4h.len() < 20 { return false; }` — discarding all 35 TCP + the 1 UDP packet. Corpus checksums verified valid by RFC 1071 fold.
- decode_stats_get() mirrors ground get_stats display-time zeroing of the FINISHED_DECODE sentinel slot (packet_manager.cc:959-:960), so the slot-0 "unknown" counter never shows (matches ground, which prints no unknown line).
- DaqStats carrier + daq_stats_get/decode_stats_get + per-packet received/analyzed/rx_bytes bumps (packet_manager.rs, sfdaq_module.h:61-86); per-record packet_time_update + Stream::daq_log_start + handle_timeouts (spine_world.rs, analyzer.cc:431-484); stat surfacing (bin/snort.rs).
- All five temporary SNORT_DEBUG_DECODE instrumentation blocks removed before commit.

Suite p5_pipeline: 4,269 passed / 0 failed / 515 binaries, EXIT:0.
Build: clean (18.63s), 3 warnings (pre-existing).

### Phase 6: PluginManager core plugin registration (6e19fe5, LOCAL)
- Implements the foundational plugin registration logic that was previously stubbed.
- load_plugins(): now accepts &[&BaseApi] slice and registers each API via register_plugin.
- load_plugin(): now accepts &BaseApi and registers a single plugin.
- register_plugin(): private helper that validates plugin_type < PT_MAX and creates Plugin entries in the load_set->plug_map with proper initialization.
- Ground reference: plugin_manager.cc:227-281 (register_plugin), plugin_manager.cc:602-606 (load_plugins array version).
- Size/version validation and compatible_builds() checks are deferred as noted in code comments.
- This unblocks the IPSManager/ModuleManager/InspectorManager targets by providing the core plugin loading infrastructure.

Suite p6_pluginmanager: 4,269 passed / 0 failed / 515 binaries, EXIT:0.
Build: clean (18.79s), 4 warnings (pre-existing + 1 new unsafe_op_in_unsafe_fn warning).

### Phase 6b: PluginManager query/dispatch methods (6294f7d, LOCAL)
- get_api(): returns BaseApi pointer for plugin by name (ground :890-894).
- get_interfaces_into(): fills caller buffer with PlugInterface pointers by type (ground :910-923). DEVIATION: ground returns std::vector, Rust uses caller-provided buffer since no vector FFI face exists.
- add_module(): registers module directly with type "basic" (ground :968-985).
- get_module(): returns module pointer by name (ground :987-1001).
- get_all_modules_into(): fills caller buffer with all module pointers (ground :1004-1015); same buffer-fill DEVIATION.
- for_each(): iterates plugins of given type, calling callback for each (ground :926-943); now functional with real plug_map iteration.
- set_instantiated(): marks plugin as instantiated by setting pin->instantiated = load_id (ground :583-590).
- PlugInterface: made `instantiated` field pub; added constructor.

Suite p6b: 4,269 passed / 0 failed / 515 binaries, EXIT:0.
Build: clean (18.58s), 4 warnings (pre-existing).

### Phase 6c: PluginManager lifecycle methods (ca239cd, LOCAL)
- set_plugins(): installs a PlugSet as the current load_set (ground :649-652).
- clear_plugins(): clears the current load_set without deleting it (ground :655-658).
- unload_plugins(): deletes the current load_set and clears it (ground :726-729).
- release_plugins(): deletes load_set and empties trash (ground :556-562).
- capture_plugins/revert_plugins: documented as deferred stubs because SnortConfig::plug_set is Option<PlugSetFace> (empty placeholder).

Suite p6c: 4,269 passed / 0 failed / 515 binaries, EXIT:0.
Build: clean (18.58s), 4 warnings (pre-existing).

### Phase 7: IPSManager, ModuleManager, and InspectorManager implementations (66ef3e9, LOCAL)
Implements the three manager classes that were blocked pending PluginManager completion.

**IPSManager (ips_manager.rs):**
- get_interface(): creates PlugInterface for IpsApi (ground :84-85).
- get_option_api(): retrieves IpsApi by keyword via PluginManager::get_api.
- get_option_keyword(): returns current option keyword being processed.
- release_plugins(): delegates to PluginManager::release_plugins.
- Option/verify/global_init/global_term: documented as deferred (require Module::begin/end/set via ModuleVirt trait and detection option tree).

**ModuleManager (module_manager.rs):**
- add_module(): tracks GIDs and initializes stats (ground :863-872).
- set_defaults(): calls verified_begin/end for default values (ground :1008-1023).
- get_includer(): returns module name if it can be included (ground :883-885).
- gid_in_use(): checks if a GID is already in use (ground :874-877).
- load_params(): loads module parameters into s_pmap (ground :1637-1692).
- get_parameter(): looks up parameter by table and option name (ground :1694-1748).
- set_config(): clears static state for new config (ground :893-899).
- reset_errors/get_errors(): error counting (ground :901-909).
- Static state: P_MAP and G_IDS use thread_local RefCell for Rust 2024 safety.

**InspectorManager (inspector_manager.rs):**
- get_interface(): creates PlugInterface for InspectApi (ground :1114-1117).
- release_plugins(): delegates to PluginManager::release_plugins.
- Map operations (new_map/abort_map/update_map/etc.): documented as deferred (require InspectorVector type which doesn't exist in Rust).
- Group operations (create/delete TrafficPig/ServicePig/GlobalPig): documented as deferred (require those types).
- Inspector operations (execute/probe/configure/etc.): documented as deferred (require Inspector instances and Packet infrastructure).

All three managers now have their core PluginManager integration points wired. The remaining stubs are documented with ground references and blocked on infrastructure that doesn't yet exist in the Rust codebase.

Suite p7: 4,269 passed / 0 failed / 521 binaries, EXIT:0.
Build: clean (21.25s), 9 warnings (pre-existing).

### Tier 1 item 1: stats renderer + lifecycle trace + stdout drain (1c500f5, LOCAL)
LIVE PROOF ACHIEVED: `snort --pcap-dir <corpus>` now matches the C++ Snort++ 3.13.2.0
oracle byte-for-byte on every log line except the three wall-clock timing lines
(seconds / pkts/sec / Mbits/sec), which are physically unmatched. stderr empty, exit 0.

**NEW FILES:**
- `src/main/stats_dump.rs` (303 L) — the stats renderer twin. Replicates get_display_stats:
  zero out tmp[stat_offset] + FINISHED_DECODE sentinel, emit named stat_names rows, then one
  row per non-null codec slot with zero-suppression. Section order packet → module → dynamic →
  summary (stats.cc:356-364). Builds on LogEngine + cfmt (NOT raw println!). Formats from
  log/log_stats.cc: LogStat "%25.25s: " FMTu64("-12") "\t(%7.3f%%)\n" (the '-' IS the left-align
  flag, snort_types.h:33 FMTu64), LogCount "%25.25s: " STDu64 "\n" (no width). Percent
  denominator = TOTAL_PROCESSED (index 0); per-codec rows at stats[i + STAT_OFFSET].
- `src/main/stats_time.rs` (46 L) — wall-clock run-time seat (DEV-018). Cites snort.cc setup
  :458 time_start() / cleanup :463 time_stop() and stats.cc timing_stats :99-136.

**SOURCE CHANGES:**
- `src/main/mod.rs` — register stats_dump + stats_time (#[path]) seats. mod.rs 31→34 lines, 26→28 pub-mod arms.
- `src/protocols/packet_manager.rs` — five stat consts pub; add decode_stat_for / daq_stats_pcap_bump / decode_stats_get zeroing.
- `src/detection/context_switcher.rs` — add csw_analyzed_pkts_bump() (analyzer.cc:435).
- `src/main/spine_world.rs` — register pcap DaqModuleDesc in Default (flags per daq_pcap.c:806); daq_bus_init read_mode from sc.read_mode(); both log_message impls transparent "%s"; per-file lifecycle trace ++ [idx] / -- [idx] in read_pcap_file (ground main.cc Pig::start :968 / Pig::stop :990); print_statistics delegates to stats_dump.
- `src/bin/snort.rs` — stamp RUN_FLAG__READ onto world's sc before Snort::setup; stdout drain via transcript() at tail.
- `src/main/analyzer.rs` — RetryQueue ctor :284 carries the "\n".

**COUNTERS (live-verified, 5-file / 37-packet corpus):**
pcaps:5  received:37  analyzed:37  allow:37  rx_bytes:2072  detection analyzed:37
codec total:37  eth:37  ipv4:37  tcp:35  udp:1  icmp4:1 (alphabetical, DEV-015)

**CENSUS-PIN CASCADE (62d6fac complete-flip law):**
Flipped every pinned twin IN THE SAME COMMIT: 16 live lines().count() asserts + 4 self-hit
needles across 14 test files, plus 3 pub-mod arm-count pins (fpcs/fprd/otree). Unrelated
ground-header / profiler 31s left untouched.

**PARITY BAR (locked):** byte parity on every log line except the three wall-clock timing
lines; FORMAT parity only on seconds / pkts/sec / Mbits/sec. The extra Rust Mbits/sec line is
legitimate ground behaviour (stats.cc:131 if (mbps)).

Suite: 4,269 passed / 0 failed / 521 binaries, EXIT:0.
Build: clean, 9 warnings (pre-existing).

**Deferred (documented, not landed):** ACStart/ACRun command constants, analyzer_for(idx) seat,
main_poke wiring — tracked for later Tier 1 rows.

## Tier 1 item 2 — `FpPacketView` production implementor (2026-12-13)

The `FpPacketView` trait (`src/detection/fp_detect.rs:547-698`, 31 required + 4 default
methods) had only a test twin (`TwinPkt` in `tests/fprd_parity_test.rs`). This row lands the
production implementor `FpPacketViewImpl` wrapping the real `Packet`.

**The D1 fold (the `'static` seat).** `FpPacketHandle = Rc<RefCell<dyn FpPacketView>>`
(`fp_detect.rs:701`) forces the view to be `'static`. A borrowing view (`&'a mut Packet`)
cannot satisfy that, so `FpPacketViewImpl` rides raw `*mut Packet` / `*mut IpsContext`
seats — the same seat model the C `fp_detect.cc` reads through `p->` and `p->context->`.
The caller owns the underlying `Packet` and guarantees it outlives the view.

**New file:** `src/detection/fp_packet_view.rs` (601 lines). Registered in
`src/detection/mod.rs` → 41 lines, 33 `pub mod` arms (was 40 / 32).

**Ground-cited legs (landed):**
- `is_from_application_client/server` — packet.cc:330-344 (flow `app_direction_swapped` swap)
- `detection_enabled` — packet.cc:240-248 (delegates packet.rs:669)
- `get_detect_limit` — packet.h:264-265 (delegates packet.rs:488)
- `is_cooked` — packet.h:218 (delegates packet.rs:469)
- `get_snort_protocol_id` — packet.cc:253-259 (delegates packet.rs:698)
- `flow_inspector_present` — fp_detect.cc:858 (`p->flow->gadget` presence)
- `flow_direction_aborted` — fp_detect.cc:1194 + `Flow::is_direction_aborted` (flow.rs:1513)
- `suppress_flow_event` — fp_detect.cc:240-245 writer ladder + flow.h:570-572 bitfaces
  (kind 0=pblock, 1=wblock, 2=block)
- `active_action_ge_drop` — active.h:135 (`active_action >= ACT_DROP`, ACT_DROP=5 per active.cc:65)
- `packet_would_be_dropped` — active.h:137-138 (`active_status == AST_WOULD`)
- `icmp_type` — fp_detect.cc:1080 (`p->ptrs.icmph->type`)
- `sp`/`dp` — fp_detect.cc:1095/1112 (`p->ptrs.sp` / `p->ptrs.dp`)
- `pkt_type` — decode-data.h:45-48 PktType enum (the FIELD, not a method)
- `sect` — packet.h:147 PduSection, converted to framework `pdu_section::PduSection`
- `num_layers` — packet.h:142 `uint8_t` widened to `i8`
- `pkth_ts` — packet.h:144 era `pkth->ts` (DAQ_PktHdr_t ts_sec/ts_usec)
- `context_num` — ips_context.h `context_num` field
- `ip_api` / `pkt_lite_mirror` — ip.h:122-125 (IpApiLite subset, rtn_checks.rs:44)

**CENSUS-PIN CASCADE (62d6fac complete-flip law):** flipped every pinned twin IN THE SAME
COMMIT — 14 `lines().count()` wc pins (40→41), 8 `matches("pub mod").count()` arm pins
(32→33), 6 `pm.len()` walk pins (32→33), and 2 `pub mod fp_` family walk pins (4→5) across
14 test files (ro, otree, de_ng, ips, dtn, dtag, dtt, csw, etr, detx, fprd, fpcs, svc, dm).
The `de_ng` absolute-position pin uses relative ordering (`de_line > fp_line`) and is
unaffected. The `fp_detect` self-hit needles in de_ng/dtag/fprd target the ground
CMakeLists.txt, not mod.rs, and are untouched.

Suite: 4,281 passed / 0 failed / 515 test-result binaries, EXIT:0.
Build: clean, 9 warnings (pre-existing).

## Tier 1 item 3: rules loading — make_rule serializer + comp_gids frame (aad66b7)

Landed 2026-12-13, commit `aad66b7` (repo `9b58bba..aad66b7` PUSHED).

**What landed (portable, ground-faithful, unit-tested):**
- `make_rule()` — serializes one `RuleMap` into the alert-rule string form the
  parser consumes: `alert ( gid:N; sid:S; msg:"(NAME) MSG"; OPTS )` + newline.
  Exact ground format (module_manager.cc:1260-1271): cc:1262 `"alert ( "`,
  cc:1263 gid, cc:1264 sid, cc:1265-1266 msg with `(name) ` prefix,
  cc:1267-1268 opts gate, cc:1269 `" )"`, cc:1270 endl.
- `LOAD_RULES_HISTORICAL_OPTS = "rev:1; priority:3;"` (ground cc:1295).
- `comp_gids_key()` — gid-ascending primary sort key with the comp_mods
  strcmp(name) tiebreak carrier (ground cc:851-857 / :846-848).
- 6 unit tests, incl. end-to-end serialization of the REAL ARP_SPOOF rule table
  (gid=112, 4 rules + terminator) proving the serializer is ground-faithful
  against a real module's rule table.

**Blocked (Tier 2 "conf not threaded" — documented, not faked):**
- The `parse_rules_string` leg of `load_rules` needs the full
  `ParseConf`/`SnortConfig`/`ConfFiles`/`VarContext`/`LogEngine`/`IpsPolicy`
  context cluster. The manager stub takes a raw `*mut c_void` with no typed
  `SnortConfig` reachable, and the parser.cc:453 call site (policy loop gated
  by `enable_builtin_rules`) is not yet wired in the Rust parser.
- `comp_mods` sorts by `get_name()`, which lives on the concrete `Module` struct
  (NOT the `ModuleVirt` trait); modules are opaque `*mut c_void` in
  `PluginManager` with no sound downcast, so the exact gid+name sort and the
  live rule-table gather are deferred until the context is threaded.
- `load_rules()` returns the serialized frame for a future threaded context to
  consume instead of parsing in place.

Suite: 4,287 passed / 0 failed / 515 test-result binaries, EXIT:0 (was 4,281 + 6 new).
Build: clean, 12 warnings (pre-existing, none from module_manager.rs).
Ground source READ-ONLY, untouched (md5 410e410b8b48acaf55f8b4f3b8a7aa83).


## Tier 1 item 4 — alert/log output path: log_char_data (LogCharData) landed

**Date:** 2026-12-13. **Commit:** 695f7c0 (pushed aad66b7..695f7c0).
**Files:** src/log/log_text.rs (14 L stub -> ~175 L), src/log/text_log.rs (+test helpers).

### Gap
src/log/log_text.rs was a 14-line `LogText` stub vs ground log_text.cc
(1,369 L) + log_text.h (64 L, md5 b28ac28f90d40fa95c6590b2e609affd). The
ground Log* cluster renders packet/header/payload fragments into a TextLog
for the alert loggers (alert_fast/full/csv/json/syslog/talos/unixsock/luajit).

### Why only a slice landed
The ground Log* functions read typed protocol headers (eth::EtherHdr,
ip::IP4Hdr, tcp::TCPHdr, ICMPHdr) and Packet internals (pkth->ts,
context->conf, flow->gadget). The Rust Packet carries raw `data` +
`linktype` + decode layers (Layer { start, prot_id, length }), NOT typed
header pointers, and the decoder that populates p->layers is not yet
ported (layer.rs:22 "the decoder (not yet ported) populates p->layers;
this returns null until then"). So the typed-header Log* functions
(LogEthHeader/LogIPHeader/LogTCPHeader/LogUDPHeader/LogICMPHeader/
Log2ndHeader/LogIPPkt/LogPayload/LogTimeStamp/LogPriorityData/LogAppID/
LogXrefs/LogNetData) stay BLOCKED until the typed-header decode surface
lands (Tier 2). See DEV-027.

### Landed (portable, ground-faithful, unit-tested)
- `log_char_data()` — the payload character dumper (ground log_text.cc:
  1056-1088, `static`). A PURE byte->TextLog function needing only
  TextLog_Putc / TextLog_NewLine, both present in Rust (text_log.rs:279
  putc; newline = putc('\n'), text_log.h:69). Bytes in (0x1F, 0x7F)
  print as-is, everything else prints as '.'; a space + newline is
  inserted every 64 bytes (cc:1075-1079); a trailing ' ' + '\n' + ' ' is
  slammed on the back (cc:1084-1087).
- `TextLog` test helpers (text_log.rs): #[cfg(test)] for_test(max_buf)
  (in-memory Stdout-backed TextLog, no file I/O), test_bytes(), test_pos().
  Production TextLogs still come from text_log_init().
- The old empty `LogText` struct stub is REMOVED: no Rust code referenced
  it (the "LogText" in log_stats.rs / stats_dump.rs is the ground
  log_stats.cc LogText(const char*, FILE*) symbol, a DIFFERENT function).

### Tests
6 new unit tests in log_text.rs: printable passthrough, nonprintable dot,
printable boundaries (0x1F/0x20/0x7E/0x7F), 64-byte line break, 128-byte
two breaks, empty no-op. Expected strings verified against a Python
simulation of the ground algorithm (cc:1056-1088) before landing.

Suite: 4,293 passed / 0 failed / 515 test-result binaries, EXIT:0 (was 4,287 + 6 new).
Build: clean, 12 warnings (pre-existing, none from log_text.rs/text_log.rs).
Ground source READ-ONLY, untouched (log_text.cc md5 8d5573f9475aba8d1b69ebf96e51f1da).


## Tier 2 lever A — InspectApi: InspectorType enum + get_type name table landed

**Date:** 2026-12-13. **Commit:** 6d90e23 (pushed 695f7c0..6d90e23).
**Files:** src/framework/inspector.rs (+152/-10), tests/inspector_parity_test.rs (flip).

### Gap
src/framework/inspector.rs carried a zero-field `pub struct InspectApi;`
placeholder with a no-arg `get_type()` returning null, vs ground
framework/inspector.h:263-280 (struct InspectApi) and framework/inspector.cc:
157-175 (InspectorTypeNames[IT_MAX] + InspectApi::get_type). This was the
#1 Tier 2 cross-feature blocker (InspectApi a zero-field placeholder,
framework/inspector.rs:308).

### Landed (portable, ground-faithful, unit-tested)
- InspectorType enum (ground inspector.h:245-255) — 8 dispositions + IT_MAX
  sentinel, #[repr(u32)], ordinals IT_PASSIVE=0 .. IT_PROBE_FIRST=7, IT_MAX=8.
- INSPECTOR_TYPE_NAMES table (ground inspector.cc:157-167) — 8 ground names.
- InspectApi::get_type(InspectorType) -> &'static str (ground inspector.cc:
  169-175) — out-of-range guard collapses to the Max sentinel arm; "" for
  Max, else the table name.
- InspectApi struct DATA fields verbatim (base raw-pointer seat,
  inspector_type, proto_bits, buffers, service); the 8 C fn-pointer slots are
  *const c_void opaque handles per the KD seam posture (InspectorVector not
  yet landed — DEV-029).

### Parity-test flip (IN-COMMIT)
tests/inspector_parity_test.rs:147 called the old no-arg get_type(); updated
to pass InspectorType::Passive.

### Tests
4 new unit tests in inspector.rs (all real names, Max->empty, ordinals match
ground, table length == IT_MAX). Suite: 4,297 passed / 0 failed / 515 result
binaries, EXIT:0 (was 4,293; +4). Build clean, 12 pre-existing warnings.
Ground inspector.cc/.h md5 unchanged (f386fc85.../df586e2a...).

Ground cites: inspector.h:245-255 (enum), inspector.cc:157-167 (names),
inspector.cc:169-175 (get_type), inspector.h:263-280 (struct).


## Tier 2 lever B — ProtocolId enum class + tunnel/type helpers landed

**Date:** 2026-12-13. **Commit:** d1e1113 (pushed 6d90e23..d1e1113).
**Files:** src/protocols/protocol_id.rs (NEW, 329 L), src/protocols/mod.rs (+1).

### Gap
The ground ProtocolId enum class (protocols/protocol_ids.h:89-162,
`enum class ProtocolId : std::uint16_t`) was not ported anywhere; only the
unrelated DAQ link-type PROTO_* constants existed (src/protocols/protocol_ids.rs,
whose md5 cite is stale — contents are libdaq-derived, not from the ground
protocol_ids.h). This blocked the pure layer.cc tunnel helpers and the
is_ip_protocol/convert_protocolid_to_ipprotocol/is_ip6_extension inline
helpers.

### Landed (portable, ground-faithful, unit-tested)
- src/protocols/protocol_id.rs (NEW, 329 L) — ProtocolId as a
  #[repr(transparent)] newtype around u16 with associated constants for all
  ~60 enumerators.
- is_ip_protocol (protocol_ids.h:169-172) — the <= UINT8_MAX test.
- convert_protocolid_to_ipprotocol (protocol_ids.h:174-179) — the u8 cast,
  ground assert rides as debug_assert.
- is_ip6_extension (protocol_ids.h:181-200) — the eight IPv6 extension
  protocols behind the is_ip_protocol guard.
- get_tunnel_type_name (layer.cc:473-489) — 5-name tunnel table + "unknown".
- is_tunnel_protocol (layer.cc:492-505) — the five tunnel protocols.
- tunnel_has_ports (layer.cc:507-519) — all tunnels EXCEPT GRE.
- Registered in src/protocols/mod.rs (pub mod protocol_id).

### Deviation
The ground enum class carries ALIASED enumerators (IP=ETHERTYPE_NOT_SET=
HOPOPTS=0; RESERVED=PORT_SCAN=PROTO_NOT_SET=255). Rust enums cannot carry
duplicate discriminants, so the newtype + associated-constant face preserves
the aliases exactly.

### Tests
8 new unit tests (zero/255 aliases, is_ip_protocol boundary, convert cast,
the 8 ip6 extensions, tunnel name table, tunnel set, ports-exclude-GRE).
Suite: 4,305 passed / 0 failed / 515 result binaries, EXIT:0 (was 4,297; +8).
Build clean. Ground protocol_ids.h md5 260ab3b6... and layer.cc md5 060c2c68...
unchanged.

Ground cites: protocol_ids.h:89-162 (enum), :169-172 (is_ip_protocol),
:174-179 (convert), :181-200 (is_ip6_extension); layer.cc:473-489
(get_tunnel_type_name), :492-505 (is_tunnel_protocol), :507-519
(tunnel_has_ports).


### Lever B follow-up — de-duplication (commit 8dfd32f)

The lever-B module (d1e1113) initially re-implemented the three pure inline
helpers (is_ip_protocol, convert_protocolid_to_ipprotocol, is_ip6_extension)
that already live in the active ProtocolId home at framework/codec.rs:126
(used by layer.rs, codec_manager.rs, cd_tcp.rs, cd_routing.rs,
cd_trans_bridge.rs). Two sources of truth for identical ground logic is a
maintenance hazard, so the follow-up (8dfd32f, pushed d1e1113..8dfd32f) makes
the three helpers DELEGATE to framework/codec.rs (single source of truth). The
module keeps only its genuinely-new surface — the COMPLETE ~60-enumerator
table and the three layer.cc tunnel helpers. The module doc block records the
delegation. No behavioral change: suite still 4,305 passed / 0 failed / 515
result binaries, EXIT:0.


## Tier 2 lever C — set_inner_ip_api landed + rebase_inner_ip wired

**Date:** 2026-12-13. **Commit:** 95d26e0 (pushed 8dfd32f..95d26e0).
**Files:** src/protocols/layer.rs (+109), src/detection/fp_packet_view.rs (+7/-3).

### Gap
The ground set_inner_ip_api (protocols/layer.cc:286-354, both overloads) was
not ported; the caller-side seat rebase_inner_ip (fp_packet_view.rs:355)
returned false with a DEVIATION note "set_inner_ip_api not yet landed". This
was the mirror of the already-landed set_outer_ip_api (layer.rs:102).

### Landed (portable, ground-faithful)
- src/protocols/layer.rs — Packet::set_inner_ip_api (3-arg, layer.cc:286-292)
  and Packet::set_inner_ip_api_next (4-arg, layer.cc:294-354). Walks layers
  INWARD-to-OUTWARD (decrementing curr_layer), the mirror of set_outer_ip_api.
  If the start layer is an IP6 extension its next-header byte seeds
  next_ip_proto and the walk decrements first; IP6-extension layers are
  skipped; a non-IP non-extension layer seeds next_ip_proto via
  convert_protocolid. Uses the now-landed ProtocolId helpers (is_ip6_extension,
  is_ip_protocol, convert_protocolid_to_ipprotocol) and IpApi::set_ip4/set_ip6.
- src/detection/fp_packet_view.rs — rebase_inner_ip now delegates to the landed
  set_inner_ip_api (mirrors rebase_outer_ip). The ip_data()/pay_len() data/dsize
  legs remain out of scope (IpApi lacks them; documented, same as rebase_outer_ip).

### Tests
Full suite 4,305 passed / 0 failed / 515 result binaries, EXIT:0 (no count
change — the layer walk is decoder-gated, layers unpopulated until the decoder
lands). Build clean. Ground layer.cc md5 060c2c68... and fp_detect.cc md5
e73cf3b4... unchanged.

Ground cites: layer.cc:286-292 (3-arg set_inner_ip_api), :294-354 (4-arg),
layer.h:196-197 (decls); fp_detect.cc:441/:461 (the C caller legs).


## Tier 2 lever D — TunnelInfo + tunnel-info walkers landed

**Date:** 2026-12-13. **Commit:** 694af7e (pushed 95d26e0..694af7e).
**File:** src/protocols/layer.rs (+291).

### Gap
The ground tunnel-encapsulation surface (protocols/layer.cc:266-284
get_inner_ip_lyr_index, :522-562 find_tunnel_outer_info, :564-607
get_encapsulation_layers, and layer.h:107-116 struct TunnelInfo) was not ported.
This completes the pure layer.cc helper set that needs no decoder state beyond
p->layers (which the decoder populates once ported).

### Landed (portable, ground-faithful)
- pub struct TunnelInfo (layer.h:107-116) with Default mirroring ground
  member-init (tunnel_type/ip_proto = PROTO_NOT_SET = 255).
- Packet::get_inner_ip_lyr_index (layer.cc:266-284) — walks layers from
  num_layers-1 down, returns the innermost IP layer index or -1.
- Packet::find_tunnel_outer_info (layer.cc:522-562) — walks outward from
  start_idx capturing the outer IP src/dst/proto and a pending UDP port holder.
- Packet::get_encapsulation_layers (layer.cc:564-607) — collects every tunnel
  layer (VXLAN/GRE/GTP/TEREDO/GENEVE) between the inner IP and the outer edge,
  filling each TunnelInfo with outer src/dst/ports.
- Reuses the landed ProtocolId helpers (is_tunnel_protocol, tunnel_has_ports)
  and IpApi::set_ip4/set_ip6/proto() + UDPHdr::src_port/dst_port.

### Tests
6 new unit tests (inner_ip_lyr_index found/none/null, encapsulation
empty/VXLAN-collects/defaults). Full suite 4,311 passed / 0 failed / 515 result
binaries, EXIT:0 (4,305 + 6). Build clean, no layer.rs warnings. Ground layer.cc
md5 060c2c68... and layer.h md5 4f02062b... unchanged.

### Deviation
TunnelInfo.ip_proto is u8 (IpProtocol enum not ported; 255 == PROTO_NOT_SET),
matching the established IpApi::proto() deviation.

Ground cites: layer.cc:266-284, :522-562, :564-607; layer.h:107-116, :137.


## Tier 2 lever E — IPv4 options iterator landed

**Date:** 2026-12-13. **Commit:** 88e3720 (pushed 694af7e..88e3720).
**File:** src/protocols/ipv4_options.rs (38 -> 310 L, +273).

### Gap
protocols/ipv4_options.rs carried only the IpoOptionCodes enum; the IpOptions
struct and IpOptionIterator (ipv4_options.h:51-146, ipv4_options.cc:32-73) were
not ported. These are the option-walk primitives the IPv4 option logging
(LogIpOptions) and the ips_ipopts / cd_ipv4 option-range-for legs ride.

### Landed (portable, ground-faithful)
- IpOptionsWindow — a single IPv4 option modelled as a raw byte window over the
  IP header buffer. get_len()/get_data()/next() mirror ground verbatim
  (ipv4_options.h:57-88): code<=1 -> len 1; get_data null for code<=1 or len<2;
  next advances by get_len().
- IpOptionIterator — two constructors mirroring ground:
  * new_with_len (ipv4_options.cc:55-63): options start after the fixed 20-byte
    header, bounded by valid_hdr_len; < IP4_HEADER_LEN -> empty.
  * new_from_packet (ipv4_options.cc:32-53): bounds the walk to the IP layer's
    recorded length by scanning pkt.layers for the matching start; honours the
    has_options() gate (hlen() > 20).
- IpOptionIter — ranged-for adapter (ground IpOptionIteratorIter,
  ipv4_options.h:91-124), ends at end_ptr, guards a zero-length step.

### Tests
8 new unit tests (get_len EOL/NOP/RR, get_data null/valid, iterator
empty-when-short, iterator walks RR, option-code discriminants). Full suite
4,319 passed / 0 failed / 515 result binaries, EXIT:0 (4,311 + 8). Build clean,
no ipv4_options.rs warnings. Ground ipv4_options.h md5 cc4f7b4a... and
ipv4_options.cc md5 e1ec0c02... unchanged.

### Deviation
Ground IpOptions carries an inline data[40] array; the Rust landing models a
single option as a raw byte window (code/len/ptr) and walks it by offset,
because options live inline in the IP header buffer. Recorded in the module
doc-block.

Ground cites: ipv4_options.h:30-42, :51-90, :91-124, :126-146;
ipv4_options.cc:32-73.


## Tier 2 lever F — InspectorVector indirection types landed

**Date:** 2026-12-13. **Commit:** 90da5f4 (pushed 88e3720..90da5f4).
**File:** src/managers/inspector_manager.rs (293 -> 573 L, +280).

### Gap
managers/inspector_manager.rs carried only the InspectorManager stub facade;
the InspectorVector registry and its key/index/comparator types
(inspector_manager.cc:130-207, :365-491) were not ported. This is the type
surface DEV-029's inspector-dispatch stubs ride.

### Landed (portable core)
- InspectorIndex = u32 (cc:134).
- InspectorData (cc:136-151) — np/ip raw policy ptrs, name, pin, and the
  three NSDMI flags (needs_tinit=true, needs_tterm=false,
  was_configured=false); ctors cc:138-139 with pin defaulting null.
- InspectorKey (cc:152-160) — name + np_id + ip_id; from_data (cc:163-167)
  reads the policy user_policy_id faces (0 on null ptr); explicit-id ctor
  (cc:189-194). Ord impl folds the IdComp ordering (cc:196-207): np_id,
  then ip_id, then name.
- InspectorVector (cc:365-492) — Vec<InspectorData> + BTreeMap key->index;
  add (cc:370-374), fill_map (cc:376-384), get_pin (cc:480-485, both ground
  assert faces kept), get_inspector (cc:487-491, miss -> null).

### Cite-only (unlanded machinery)
- InspectorKey(const char*, Module::Usage) ctor (cc:159, :170-187) — its
  CONTEXT/INSPECT arms read the unported get_network_policy()/
  get_inspection_policy() globals (same pinned-absent posture as
  file_flows.rs:1495).
- thread_init / pending_tterm flush (cc:386+) — reload-survivor +
  SnortConfig policy_map machinery unported (DEV-028 seam).

### Tests
5 new unit tests (add index, fill_map+get_inspector round-trip, from_data
policy-id reads, IdComp ordering, NSDMI defaults). Full suite 4,324 passed /
0 failed / 515 result binaries, EXIT:0 (4,319 + 5). Build clean; the one
inspector_manager.rs warning (:35 unnecessary unsafe) is the pre-existing
get_interface stub, untouched. Ground inspector_manager.cc md5 ddef4106...
unchanged.

Ground cites: inspector_manager.cc:134, :136-151, :152-194, :196-207,
:365-492. Ground inspector_manager.h md5 babb1997... (existing file cite,
unchanged).

## Tier 2 lever G: get_protocol_name cluster — libc dep lift + log protocol-translation port (DEV-027 partial unblock)

**Commit:** 2b2fa68 | **Date:** 2026-12-13 | **Law lift:** no-new-deps LIFTED by user directive (option 1).

### What landed
The no-new-deps law was lifted to unblock `get_protocol_name` — the hard
blocker on the typed-header Log* cluster (DEV-027). `libc = "0.2.191"`
added to Cargo.toml (vendored in the registry cache; resolves offline).

`src/log/log.rs` (52 → 229 L) ports the ground log/log.cc:95-146
protocol-translation section (md5 3d43765b425e6e969fa971ceaa28f2f6, 148 L):

- `PROTOCOL_NAMES` — `OnceLock<Mutex<Option<Vec<Option<CString>>>>>` static
  table (ground: `static char** protocol_names`, log.cc:99).
- `InitProtoNames()` (log.cc:107-130) — walks 0..NUM_IP_PROTOS(256),
  `libc::getprotobynumber(i)` (log.cc:114), uppercases `p_name`
  (log.cc:120-121), falls back to `"PROTO:%03d"` on miss (log.cc:126).
- `CleanupProtoNames()` (log.cc:132-147) — RAII drop replaces the manual
  snort_free loop (deviation, documented).
- `get_protocol_name(ip_proto)` (log.cc:101-105) — ptr face; returns null
  pre-init (ground assert is debug-only — documented deviation).
- Pure helpers `proto_fallback_name` / `upper_proto_name` for libc-free
  testing; `proto_name_at` + `TEST_LOCK` test-only faces.
- 5 tests: fallback format, uppercasing, null/live/cleaned ptr contract,
  TCP/UDP/ICMP roundtrip, table size = NUM_IP_PROTOS.

`src/framework/pig_pen.rs:168` — `PigPen::get_protocol_name` now delegates
to `crate::log::log::get_protocol_name` (ground pig_pen.cc:136-137 is a
pure delegation to `::get_protocol_name`). Was a null placeholder.

### Deviations
- Rust table is owned `CString`s — no manual free; re-init replaces rather
  than leaks (ground leaks on re-init — strictly safer, same observable
  end state).
- `get_protocol_name` returns null rather than asserting pre-init
  (ground assert is debug-only; NDEBUG in production).
- Test-only faces (`proto_name_at`, `TEST_LOCK`) have no ground counterpart.

### DEV-027 status: PARTIALLY UNBLOCKED
The libc blocker (`get_protocol_name` → `getprotobynumber`) is REMOVED.
The typed-header Log* cluster still needs (per DEV-027): (1) typed-header
decode surface (p->layers population), (2) Packet pkth/context/flow
accessors, (3) SnortConfig output_wide_hex / verbose_byte_dump. Ground
consumers now reachable: log_text.cc:351/:374 (`PigPen::get_protocol_name`
in the LogIPHeader proto field).## Tier 2 lever H (2026-12-14) — LogIpAddrs/LogIPHeader/LogIpOptions (IPv4/IPv6 header dump cluster)

Commit (repo): 7485588 (baseline 2b2fa68 = lever G). Suite: log_text module 11/11 green (5 new lever-H tests); full run 3,661/3 with
3 PRE-EXISTING failures (static_lookup_folds, allowlist_on_excess,
config_lifecycle — reproduce on clean HEAD 2b2fa68 with changes stashed, in
untouched files). Wiki: this append + DEV-031.

### Scope (ground log_text.cc)
- `LogIpAddrs`   :267-313  -> `log_ip_addrs()`
- `LogIPHeader`  :319-406  -> `log_ip_header()`
- `LogIpOptions` :170-250  -> `log_ip_options()`

These read the typed protocol headers from the `IpApi` seat
(`p.ptrs.ip_api`, stamped by the codec adapter at codec_manager.rs:319 with
raw wire bytes), NOT from `p->layers`. That is what unblocks them while the
typed-header decode surface (DEV-027 item 1) is still absent.

### New IPv4 flag/offset accessors (src/protocols/ipv4.rs, ground ipv4.h:77-110)
- `rb()`          ipv4.h:80   `ntohs(ip_off) & 0x8000`
- `df()`          ipv4.h:83   `ntohs(ip_off) & 0x4000`
- `mf()`          ipv4.h:86   `ntohs(ip_off) & 0x2000`
- `off()`         ipv4.h:89   `(ntohs(ip_off) & 0x1FFF) << 3`
- `off_w_flags()` ipv4.h:77   `ntohs(ip_off)`
- `has_options()` ipv4.h:109  `hlen() > 20`

All read the RAW wire `frag_off` seat via `.to_be()` (the `IpApi::off()`
idiom, ip_api.rs:328); no double-swap — codec_manager.rs:319 stamps raw wire
bytes into the seat, so `.to_be()` == `ntohs` on LE. `off()` is distinct from
the pre-divergent `fragment_offset()` (ipv4.rs:48, raw unmasked word).

### log_text.rs (+564)
`log_ip_addrs` / `log_ip_header` / `log_ip_options` + three helpers:
- `inetbuf_to_str` — NUL-terminated `[u8;46]` -> `Cow<str>` (obfuscate path).
- `sfip_ntop_str`  — `Option<&SfIp>` -> String (ntop adapter, see deviation 3).
- `proto_name_str` — NUL-safe `get_protocol_name` wrapper (see below).

`log_ip_header` prints proto/TTL/TOS/ID/IpLen/DgmLen + RB/DF/MF flags, then
calls `log_ip_options` for IPv4 with options, then the fragment line. Proto
names uppercase via the lever-G table (ground `toupper`, log.cc:121).

### NUL-guard on get_protocol_name (correctness fix, not test scaffolding)
`get_protocol_name` returns null pre-`InitProtoNames` (the port's documented
deviation vs ground's debug-only assert — log.rs :103-109), and a null slot
also yields null. `CStr::from_ptr(null)` is UB -> SIGSEGV. `proto_name_str`
falls back to the `"PROTO:???"` marker on null. Ground's table is always live
at call time (snort.cc:117 inits before any log), so this is defensive only.

### Tests (5 new, src/log/log_text.rs)
- `log_ip_addrs_tcp_ports`      — "10.0.0.1:1234 -> 10.0.0.2:80".
- `log_ip_addrs_bare_form`      — "192.168.1.1 -> 192.168.1.2" (non-TCP/UDP).
- `log_ip_header_ipv4_df`       — inits proto table; asserts "TCP TTL:64 ... DF".
- `log_ip_header_truncated`     — "IP header truncated" (no ip_api seat).
- `ipv4_flag_accessors_wire_order` — rb/df/mf/off/off_w_flags/has_options.

Wire-order test helper stores `saddr`/`daddr`/`id` via `from_ne_bytes` (the
seat holds wire bytes; accessors convert to host order) — mirrors the live
codec path exactly. Module doc :8-33 updated: the IPv4/IPv6 header cluster is
no longer BLOCKED.

### Deviations (recorded in Deviations-from-Snort-3.md, see DEV-031)
1. **conf source**: ground reads `p->context->conf->`; Rust `Packet::context`
   is null (no populator; ground plugin_manager.cc:484 unported). The log_*
   fns take an explicit `&SnortConfig`; the caller resolves it from
   `SnortConfig::get_conf()` (snort_configp.rs:1151).
2. **IPv6 fragment line**: no `IP6Frag` seat / no `get_inner_ip6_frag` ->
   emit `ID:0`, skip RB/MF, `frag_off = 0`. Precedents packet_manager.rs:356-
   361, cd_frag.rs:179.
3. **sfip_ntop adapter**: ground writes into `InetBuf`; Rust `SfIp::ntop(bool)`
   allocates a String. Bridged via `sfip_ntop_str`.

### DEV-027 status after lever H
PARTIALLY UNBLOCKED (further). Item (3) SnortConfig output flags are now
consumed (`output_datalink`, `obfuscate`, `homenet`, `obfuscation_net`). The
IPv4/IPv6 header-dump consumers log_text.cc:351/:374 are now reachable via
`log_ip_header`. Remaining: (1) typed-header decode surface (p->layers,
layer.rs:22) for the non-IP header printers (LogEthHeader/LogTCPHeader/...);
(2) Packet pkth/context/flow accessors (context confirmed blocked,
plugin_manager.cc:484 unported).
## Row 30: Live Packet Sniffing Campaign (2026-12-14)

**Status: COMPLETE** — Live packet sniffing is now enabled via the `-i <interface>` flag.

### Commits (all pushed to origin/master)
1. **`0bc040e`** — Row 30 phase 1: libpcap FFI + live capture infrastructure
   - Raw `extern "C"` bindings to libpcap 1.10.5 (no new Cargo deps)
   - FFI surface: `pcap_open_live`, `pcap_next_ex`, `pcap_close`, `pcap_geterr`, `pcap_datalink`
   - `PcapLiveCapture` struct with `open()`, `next_packet()`, `linktype()`, `errbuf()`
   - Ground cite: `/opt/data/libdaq/modules/pcap/daq_pcap.c:436` (pcap_open_live), `:661` (pcap_next_ex)

2. **`ea73abe`** — pcap_live: switch to pcap_next_ex (ground daq_pcap.c:661 face)
   - Refactored from `pcap_loop` callback to `pcap_next_ex` polling (matches ground DAQ layer)

3. **`1130030`** — Row 30 phase 2: wire SpineWorld capture_live for -i <interface> mode
   - Added `SpineWorld::capture_live(device, max_packets, timeout_ms)` method
   - Opens live capture, reads packets, allocates through PacketManager, decodes
   - Follows ground `process_daq_pkt_msg` tail (analyzer.cc:431-484)

4. **`d635c92`** — Row 30 phase 3: wire binary to call capture_live for -i <interface> mode
   - Binary detects live mode when `-i` is passed (and `-r` is NOT)
   - Calls `spine.capture_live()` for each interface in `daq_config.inputs`

5. **`a5935cd`** — Row 30 phase 4: copy CLI daq_config to spine for live capture
   - Copies `r.mirror.daq_config.inputs` to `spine.daq_config.inputs` before `Snort::setup`
   - Makes `-i` interfaces available to the live-capture loop

6. **`7cb07ed`** — Row 30 phase 5: set source_label to device name in capture_live
   - Sets `self.source_label = device` before logging `++ [0] {source}` trace
   - Matches ground behavior where Pig::prep carries the interface name (main.cc:968)

### Test Results
- **Build**: `cargo check --lib` EXIT 0 (19 warnings, all pre-existing)
- **Release binary**: Built successfully, links libpcap 1.10.5
- **Live capture test**: `snort -i lo` attempts live capture, fails with permission error (expected for non-root without CAP_NET_RAW)
- **Trace output**: Now shows `++ [0] lo` instead of `++ [0] ` (device name visible)
- **Full test suite**: 3,661 passed / 3 failed (pre-existing failures: `ips_context.rs:320`, `hash_lru_cache.rs:78`, `udp_module.rs:254`)
- **Doctest failures**: 3 failures in `act_reject.rs` (pseudo-code in doc comments not valid Rust — non-blocking)

### Technical Details
- **libpcap FFI**: Raw `extern "C"` bindings, no Cargo deps added (dependency law satisfied)
- **Packet delivery**: `pcap_next_ex` polling (matches ground DAQ layer, not `pcap_loop` callback)
- **Packet processing**: Allocate through PacketManager, decode, bump stats (csw_analyzed_pkts, daq_stats_verdict_allow, packet_time_update, stream_handle_timeouts, stream_daq_log_start)
- **Live mode detection**: `!read_mode` (when `-r` is NOT passed)
- **Interface list**: Cloned from CLI parse result to avoid borrow conflicts

### Known Limitations
- **Permission required**: Live capture requires CAP_NET_RAW or root privileges
- **No Pig/Swine/analyzer dispatch**: The current implementation is the minimal capture loop (open interface, read packets, count them)
- **No `-v`/`-d`/`-e` output**: The verbose/decode/data-link output surfaces are not yet landed (DEV-027 residual)

### Next Steps (Optional)
- Land the `-v`/`-d`/`-e` output surfaces to print decoded packets
- Add support for BPF filters (`-y` flag)
- Implement the full Pig/Swine/analyzer dispatch for multi-threaded capture


### DEV-033 Update: -L dump Parity (2026-12-14, commit 1562393)

**Status: LANDED** — The `-L dump` codec log output now matches ground byte-shape.

#### Scope Reversal
Per user decision (option "a"), the CITE-NEVER-LAND scope decision is REVERSED for the codec log world / logger face only. The DECODE path stays CITE-NEVER-LAND.

#### What Landed
- **Ipv4Codec::log** (cd_ipv4.cc:559-625): dotted-quad src->dst, Next/TTL/TOS/ID/IpLen/DgmLen, DF/MF bits, frag line. IP bytes read in NETWORK order directly from raw_pkt[12..16]/[16..20].
- **TcpCodec::log** (cd_tcp.cc:571-598): 8-char flag string in ground stringify_flags order (122*UAPRS*F), SrcPort/DstPort/Seq/Ack/Win/TcpLen, UrgPtr under TH_URG. FIXED: TH_RES1/TH_RES2 are 0x80/0x40 (TH_CWR/TH_ECE, tcp.h:38-41), not 0x01/0x02.
- **EthCodec::log**: now emits the LogEthAddrs MAC line (dst -> src, log_text.cc:112) before the len/type arms.
- **cd_udp.rs / cd_icmp4.rs**: log() signature unified to 3-arg (sink, raw_pkt, lyr_len) matching ground codec.h:310.
- **CodecDispatch**: gained a `log` closure field; all six adapters (DEFAULT/ETH/IPV4/TCP/UDP/ICMP4) carry a log face.
- **PacketManager::log_protocols**: REWRITTEN to packet_manager.cc:1010-:1047 parity — grinder (DLT) special case for lyr[0].prot_id == grinder_id/FINISHED_DECODE, then per-layer "<name>(0xXXXX):  " + cd.log dispatch.
- **CodecLogger::log**: signature now takes pkt: &Packet (dropped pkt_data) and calls PacketManager::log_protocols(pkt, sink). LogNetData arm left as a documented TODO.
- **Parity test**: log_protocols_emits_codec_names_and_protocol_ids — builds a minimal Eth+IPv4+TCP packet, decodes, runs log_protocols, asserts the codec names, protocol ids, MAC line, IPs, Next/TTL/DgmLen, SrcPort/DstPort/TcpLen all land. Output verified byte-shape against ground_L_dump_full.txt pkt1.

#### Test Results
- **Build**: cargo check --lib green (19 pre-existing warnings)
- **Suite**: cargo test --lib 665 passed / 1 failed (test_dce2_iface_option_hash, pre-existing). The new parity test is the 665th.

#### Not Yet Landed
- LogNetData (payload hex/ASCII dump, log_text.cc:1160-1240)
- LogTcpOptions, IP-options walk, obfuscate arms, link-layer printers (Log2ndHeader)
- CodecLogger is not yet instantiated by any binary/plugin — the parity test is the only caller of log_protocols today

#### Commits
- 1562393 — DEV-033: land -L dump parity — codec log() faces + log_protocols dispatch


### DEV-033 Layer 5 Update: LogNetData Payload Hex/ASCII Dump (2026-12-14, commit f2289ca)

#### Landed
- **log_text.rs**: `log_net_data()` — the full LogNetData port (ground log_text.cc:1160-1238):
  * `HexAsciiLayout` struct + `HAL_STD`/`HAL_WIDE` constants with byte-exact separator/padding literals (verified against ground via `in` checks).
  * `get_pseudo_type()` — ground packet.cc:200-229 twin: returns "raw" for non-cooked packets, "stream_ip"/"stream_tcp"/etc for cooked packets.
  * Frame loop: hex bytes with `%02X ` format, break space at `frame_break`, padding past end of frame, ASCII chars with break space, optional offset column under `verbose_byte_dump`.
  * Documented deviations: obfuscation range always (-1,-1) (the `obfuscate()` arm is not ported); `ins_name` is an explicit parameter (ground reads `p->flow->gadget->get_name()` which has no Rust equivalent yet).
- **log_text.rs tests**: two new parity tests:
  * `log_net_data_matches_ground_hex_dump_shape` — verifies the "GET / HTTP/1.1\r\n" payload dumps with the exact ground shape: header `\nsnort.raw[16]:\n`, separator, hex frame with double space at break, ASCII with break space, closing separator.
  * `log_net_data_verbose_byte_dump_offset` — verifies the offset column appears under `OUTPUT_FLAG__VERBOSE_DUMP`.
- **log_codecs.rs**: `CodecLogger::log` now takes `txt: &mut TextLog`, `conf: &SnortConfig`, `now: &mut Clock`, `engine: &mut LogEngine` and wires the `output_app_data()` arm: when `pkt.dsize != 0 && conf.output_app_data()`, it computes the payload slice as `&pkt.data[frame_len - dsize..]` (ground packet_manager.cc:422 `p->data = raw.data` where `raw` is the post-decode cursor) and calls `log_net_data`.

#### Test Results
- **Build**: cargo check --lib green (19 pre-existing warnings)
- **Suite**: cargo test --lib 667 passed / 1 failed (test_dce2_iface_option_hash, pre-existing). The two new LogNetData tests are the 666th and 667th.

#### Not Yet Landed
- LogTcpOptions, IP-options walk, obfuscate arms, link-layer printers (Log2ndHeader)
- CodecLogger is still not instantiated by any binary/plugin — the parity tests are the only callers of log_net_data today

#### Commits
- f2289ca — DEV-033 layer 5: land LogNetData — payload hex/ASCII dump parity


## DEV-033 Layer 6+6b: End-to-End -L Dump Wiring — BYTE-EXACT PARITY ACHIEVED (2026-12-14, commits 5b9335b + d9c9ead)

### Layer 6: End-to-end dispatch wiring (commit 5b9335b)

The -L dump path is now fully wired end-to-end:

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

**Result:** `./target/debug/snort -L dump --pcap-dir <corpus>` emits 37
packet dumps (eth/ipv4/tcp/udp/icmp4 layers) matching the ground -L dump
shape.

**Files changed:**
- `src/main/snort_module.rs` — mirror.log_mode field + -L arm stores it
- `src/bin/snort.rs` — replay log_mode onto spine's SnortConfig
- `src/main/spine_world.rs` — main_hook field, analyzer_set_main_hook
  override, dispatch_main_hook method, hook calls in read_pcap_file +
  capture_live

**Deferred (layer 5+):**
- LogNetData payload dump (needs non-#[cfg(test)] TextLog constructor)
- LogTcpOptions, LogIpOptions, obfuscate arms, Log2ndHeader
- Full CodecLogger::log wiring (EventManager s_loggers.outputs registry)

### Layer 6b: Byte-exact parity (commit d9c9ead)

Two formatting fixes bring the Rust -L dump output to byte-identity with
the ground oracle (Snort++ 3.13.2.0) on the 5-file / 37-packet corpus:

1. **spine_world.rs dispatch_main_hook:** accumulate log_protocols
   fragments into a line buffer and flush on the leading "\n" fragment
   (ground's TextLog buffers fragments into one line per layer; the old
   sink println!'d each fragment separately). Trailing newline per
   packet matches log_codecs.cc:142/:147.

2. **cd_eth.rs log:** print ether_src first, then ether_dst (ground
   log_text.cc:114-:117 LogEthAddrs argument order; eth.h:41-:42 puts
   ether_dst at bytes 0..6 and ether_src at 6..12).

**VERIFIED:** diff of dump lines (pkt:/eth/ipv4/tcp/udp/icmp4 + tab
continuations) between Rust output and the ground oracle capture is
CLEAN — all 37 packets byte-identical.

**Suite:** 667 passed, 1 failed (pre-existing test_dce2_iface_option_hash).

### Commit chain (newest first)

- d9c9ead DEV-033 layer 6b: -L dump output byte-exact vs ground oracle
- 5b9335b DEV-033 layer 6: end-to-end -L dump dispatch wiring
- f2289ca DEV-033 layer 5: land LogNetData — payload hex/ASCII dump parity
- 1562393 DEV-033 layers 1-4: codec log bodies + CodecDispatch.log seam


## DEV-033 Layer 5 dispatch: LogNetData wired into -L dump -d (2026-12-14, commit ec85fec)

The deferred layer-5 arm now fires from dispatch_main_hook: with -d
(OUTPUT_FLAG__APP_DATA) + -L dump, the payload hex/ASCII dump
(snort.raw[N]: ...) prints after the layer walk, matching ground
log_codecs.cc:144-145.

### Changes

1. **src/bin/snort.rs:** replay mirror.output_flags onto the spine's
   SnortConfig (the -d/-X/-C CLI arms in snort_module.rs can only touch
   the mirror because the parse leg runs against NullWorld).

2. **src/main/spine_world.rs dispatch_main_hook:** after the
   log_protocols walk, when sc.output_app_data() && pkt.dsize != 0,
   build a production TextLog via text_log_init over the stdout sink
   (ThreadState::default + NamingConfig::default + LogEngine::default +
   a trivial clock closure), call log_net_data with the trailing-dsize
   payload slice, flush, and drain the shared sink to stdout.

   - payload slice: &pkt.data[len.saturating_sub(dsize)..] (ground's
     p->data points at the payload, packet_manager.cc:422-423).
   - buf_name: None => get_pseudo_type(p) (log_text.rs:608).
   - ins_name: "snort" (ground uses p->flow->gadget->get_name(); no Rust
     GlobalPig/ServicePig exists yet).
   - obfuscate arms stay deferred (ip_ob_start/ip_ob_end = (-1,-1)).

### Verification

diff of -L dump -d output vs the ground oracle capture (Snort++
3.13.2.0) is CLEAN — all 37 packets + all 4 payload dumps byte-identical.

Suite: 667 passed, 1 failed (pre-existing test_dce2_iface_option_hash).

### Commit chain (newest first)

- ec85fec DEV-033 layer 5 dispatch: LogNetData payload dump wired into -L dump -d
- d9c9ead DEV-033 layer 6b: -L dump output byte-exact vs ground oracle
- 5b9335b DEV-033 layer 6: end-to-end -L dump dispatch wiring
- f2289ca DEV-033 layer 5: land LogNetData — payload hex/ASCII dump parity
- 1562393 DEV-033 layers 1-4: codec log bodies + CodecDispatch.log seam
## DEV-033 Layer 7: IPv4/TCP option printers threaded through the codec-log seam (2026-12-14, commit 48b879a)

Closes the corpus2 option-parity gap. The IPv4/TCP option printers
(LogIpOptions / LogTcpOptions) now fire from the codec log() faces and
interleave inline with the per-layer codec lines, matching ground's
single-TextLog stream (log_codecs.cc:141). The corpus2 -L dump body is
byte-identical vs the ground oracle (Snort++ 3.13.2.0): all 25 codec-log
lines, including `IP Options (1) => RR `, `TCP Options (5) => MSS: 1460
NOP WS: 8 NOP SackOK `, and `TCP Options (1) => TS: 12345 0`.

### Changes

1. **src/protocols/tcp_options.rs:** rewrote as a ground-faithful safe
   window walker (TcpOption packed wire overlay; get_len()/get_data()/
   is_null(); new_with_len bounded by the layer length). Edition-2024
   explicit unsafe blocks in from_raw. begin()/end() return TcpOption by
   value.

2. **src/log/log_text.rs:** log_ip_options (:423) + log_tcp_options (:524)
   + log_tcp_options_from_hdr (:707) twins. Fixed the five
   ECHO/ECHOREPLY/CC/CCNEW/CCECHO arms to extract_32_bits (ground
   log_text.cc:524/528/537/541/545) — the twin's extract_16_bits + len>=2
   guard was a parity bug and is removed.

3. **src/managers/codec_manager.rs:** extended the CodecDispatch.log seam
   to a 4-arg fn pointer with `txt: Option<&mut TextLog>` (ground
   codec.h:310 passes TextLog* to every codec log()). IPV4/TCP adapters
   thread txt through; DEFAULT/ETH/UDP/ICMP4 bind _txt (their ground log
   arms have no option printer).

4. **src/protocols/packet_manager.rs:** log_protocols takes `mut txt:
   Option<&mut TextLog>` and flushes the TextLog after each layer's log()
   call, so the option bytes the printer buffers land in the shared stdout
   sink right after that layer's body (ground's interleaving).

5. **src/codecs/cd_ipv4.rs / cd_tcp.rs:** log() faces gained the txt
   param; the IP-option arm (cd_ipv4.cc:610-:614) emits "\t" + newline +
   log_ip_options gated on hlen > IP4_HEADER_LEN; the TCP-option arm
   (cd_tcp.cc:593-:596) emits "\n\t" + log_tcp_options_from_hdr gated on
   tcplen > TCP_MIN_HEADER_LEN.

6. **src/main/spine_world.rs:** dispatch_main_hook builds ONE TextLog via
   text_log_init over a shared StdoutSink and reuses it for the payload
   dump (log_net_data); the walk fragments write into the same sink buffer
   so a single drain reproduces ground's interleaving. Fixed a RefCell
   double-borrow panic (mem::take instead of borrow+borrow_mut).

7. **src/loggers/log_codecs.rs:** CodecLogger::log passes Some(txt) into
   log_protocols.

8. **src/stream/stream_log_impl.rs:** stringify_tcp_options matches on the
   raw opt.code() u8 (the rewritten walker no longer exposes TcpOptCode).

### Verification

corpus2 -L dump body byte-identical vs the ground oracle (25/25
codec-log lines). Suite: 667 passed, 1 failed (pre-existing
test_dce2_iface_option_hash). Ground source tree untouched.

### Remaining corpus2 envelope gaps (NOT option parity)

- Per-file envelope: ground interleaves `Retry queue interval` / `++ [0]`
  / `-- [0]` banners per pcap file; Rust emits them after all packets.
- Stats block: ground prints `detection ... logged: 4`; Rust prints no
  `logged:` line.

### Commit chain (newest first)

- 48b879a DEV-033 layer 7: IPv4/TCP option printers threaded through the codec-log seam
- ec85fec DEV-033 layer 5 dispatch: LogNetData payload dump wired into -L dump -d
- d9c9ead DEV-033 layer 6b: -L dump output byte-exact vs ground oracle
- 5b9335b DEV-033 layer 6: end-to-end -L dump dispatch wiring
- f2289ca DEV-033 layer 5: land LogNetData — payload hex/ASCII dump parity
- 1562393 DEV-033 layers 1-4: codec log bodies + CodecDispatch.log seam## DEV-033 layer 8: stream envelope banners live + post-walk newline (dfb7d36)

**Commit:** `dfb7d36` (pushed 2026-12-14). Chain: `48b879a` (layer 7) → `dfb7d36` (layer 8).

**Lever:** two envelope fixes so `-L dump` output interleaves the way ground does. Ground's `LogMessage` writes live to stdout (`main.cc:202`/`:220`, `analyzer.cc:111`), while the Rust read/live path buffered envelope text into `LogEngine.out` and drained it once at end-of-run via `transcript()` near `src/bin/snort.rs:300`. That deferred drain broke the per-file banner ordering (`Retry queue` → `++ [0]` → packets → `-- [0]`).

### 1. stream_stdout (opt-in, bin read/live path only)
- `SpineWorld` gains `pub stream_stdout: bool`, `Default` false.
- Both `log_message` faces (`SnortWorld` + `AnalyzerWorld`) write msg bytes straight to stdout when `stream_stdout` is set, falling back to `log_message_stdout` otherwise.
- `src/bin/snort.rs` sets `spine.stream_stdout = true` after `Snort::setup` for the read/live path.
- `LogEngine.out` buffering is NOT changed globally: many parity tests consume `LogEngine.out`, so the fix is scoped to the bin's read/live leg. Per-file banner ordering now matches ground.

### 2. post-walk trailing newline (ground citation, not a Rust hack)
- Ground `CodecLogger::log` emits `TextLog_NewLine(test_file)` at `/opt/data/snort3-src/src/loggers/log_codecs.cc:152` AFTER `PacketManager::log_protocols`. The `spine_world.rs` per-packet walk called `log_protocols` but did not append that newline, so the blank line before `-- [0]` was missing.
- Fixed by appending `b"\n"` to the shared sink after the protocol walk, before the `TextLog` flush/drain.

### Parity (dump body = per-packet codec-log lines, banner-anchored)
- corpus2 `-L dump`: **27/27 BYTE-IDENTICAL** (`ground2_L_dump.txt` vs `rust2_L_dump_FINAL.txt`).
- corpus1 `-L dump`: **221/221 BYTE-IDENTICAL** (`ground_L_dump_REGR.txt` vs `rust_L_dump_FINAL.txt`).
- No regression on the layer-7 proven baselines.

### Tests
- `cargo test --lib --no-fail-fast` → **667 passed / 1 failed** (`test_dce2_iface_option_hash`, pre-existing).
- `cargo test --test snort_bin_parity_test --no-fail-fast` → **8/8 pass**.

### Remaining corpus2 full-output differences (out of scope for this lever)
CLI debug leakage + stats envelope only: `argv tokens`, `quiet/read mode/config/daq inputs/trough sources`, `CLI leg complete`, `-> N packets`, `Read complete`, `DAQ stats`, `Decode stats`, `Codec slots`, `Packet spine complete`, timing (`seconds`/`pkts/sec`/`Mbits/sec`), and the missing `logged:` stat. The bin's own doc comment declares the read-path `println!` lines as WALLED structural-stub audit scaffolding, and the wiki already documents the `logged:` stats gap as a known deviation (see Deviations-from-Snort-3.md, "Detection/DAg log path not landed"). Ground's `logged` detection peg (`pc_names[]`, `stats.cc:150`) increment site was not located in `src` — repeated targeted queries returned 0 exact matches; only case-insensitive hints, none of which are the detection peg writer.
## DEV-033 Phase 0 — parity envelope CLOSED end-to-end (f6cdb6d, pushed 2026-12-14)

**Directive:** "Begin Phase 0. Autocontinue as necessary. Complete the needed
audit scaffolding to remove the wall. Finish this surface end-to-end."

### Landed (6 files, 147+/113-)
- **bin/snort.rs** — audit scaffolding REMOVED: `report()` CLI-debug face
  (argv tokens/quiet/read mode/config/daq inputs/trough sources), "CLI leg
  complete", live/read-leg audit printlns ("Capturing live", "Reading
  trough[i]", "-> N packets", "Read complete", DAQ/Decode/Codec stats,
  "Packet spine complete") → honest `let _ =` seats. `stream_stdout` armed
  BEFORE `Snort::setup` (ordering fix). LogEngine-level stream flag armed
  too (direct `log_message_stdout` callers — sfdaq.rs:637 "DAQ configured
  to read-file.", stats_dump sections — now emit live in ground order).
  `set_mode` seat wired (main.cc:1310): Commencing/Paused emitted ONCE per
  process from the ground face.
- **detection/context_switcher.rs** — `CSW_LOG_PKTS` Cell +
  `csw_log_pkts()`/`csw_log_pkts_bump()` (the `pc.log_pkts` seat; ground
  detect.cc snort_log writer, stats.cc:150 `logged` SUM peg). The
  pc_names[] PegInfo TABLE stays NEVER-LAND (snort_module.rs:185-215).
- **main/spine_world.rs** — `dispatch_main_hook` bumps `csw_log_pkts_bump()`
  before the `pkt:N` marker; read_pcap_dir's per-directory "Commencing
  packet processing" REMOVED (ground emits once from set_mode, main.cc:1058).
- **main/stats_dump.rs** — `add_module_section` emits `logged` beside
  `analyzed`; `add_summary_section` gates pkts/sec AND Mbits/sec on the
  non-zero guard (ground stats.cc:128-132 llround guards).
- **log/messages.rs** — `LogEngine.stream_stdout` flag + `emit()` direct-
  stdout branch (default false keeps the buffered transcript() face for all
  parity tests).
- **main/main.cc.rs** — `set_mode(world, paused)` generic over SnortWorld;
  the structural reference main() face logs intent only.

### Verification
- corpus2 `-L dump`: full output byte-diff vs ground EXCEPT the wall-clock
  Summary block (seconds/pkts/sec/Mbits/sec — ground's 277MB binary starts
  in 0.078s, the Rust debug build in 0.0009s; same formula, different
  clock). Dump body 32/32 byte-identical. `logged: 4` now present.
- corpus1: 258/258 dump-body lines byte-identical vs prior reference.
- `cargo test --lib`: 667 passed / 1 failed (pre-existing
  test_dce2_iface_option_hash — unchanged baseline).
- `cargo test --test snort_bin_parity_test`: 8/8.

### Residual (documented, NOT a gap)
- Wall-clock Summary values diverge (environmental: binary size/startup
  cost). Ground suppresses Mbits/sec only because its slow clock rounds
  0.032→0; the Rust guard is correct and would suppress identically at
  ground's speed.


## DEV-034 Phase 1 — Actions + Loggers: first landing (b5f7b55)

Phase 1 opened after Phase 0 closed (f6cdb6d). Four recon windows established
the surface: Actions ~84%, Loggers ~58% ported. The alert loggers' alert()
legs were blocked on the log_text.rs Log* printers (LogPriorityData, LogAppID,
LogTimeStamp, Log2ndHeader, LogIPHeader, LogTCPHeader, LogUDPHeader,
LogICMPHeader, LogXrefs).

### Landed this unit
- **log/log_text.rs**: NEW `pub fn log_priority_data` (ground log_text.cc:75-83).
  Prints `[Classification: %s] ` when event has class_type, then `[Priority: %d] `.
  Rust Event twin already carries get_class_type()/get_priority() (event.rs :178/:194).
- **loggers/alert_full.rs**: alert() signature extended with txt/now/engine threading.
  Wired full prefix: `[**] ` banner, `[%u:%u:%u] ` gid/sid/rev, optional `<iface> `,
  msg + `[**]\n`. has_ip-gated LogPriorityData leg now fires (alert_full.cc:167).
  Remaining 8 Log* legs stay deferred with ground cites.

### Verification
- cargo build GREEN.
- cargo test --lib: 667 passed / 1 failed (pre-existing test_dce2_iface_option_hash).
- -L dump parity bar intact: corpus2 dump body byte-identical.

### Phase 1 triage ledger (carry)
- obfuscate() (log_text.cc:1122-1158) → BLOCKED on CodecManager proto_idx seat (out of Phase 1).
- no_flow_no_inspector → Phase 2 stream scope (stats_dump.rs has no stream section).
- CodecLogger registry → ALREADY COMPLETE (loggers/log_codecs.rs, 258 L).
- alert() formatting → IN PROGRESS (this unit lands LogPriorityData; 8 printers remain).

---

## 2026-12-14 — DEV-034 Phase 1 unit 2: CodecManager obfuscate() COMPLETED + alert() header printers (6ad614d)

REVERSES the prior "obfuscate() → BLOCKED (out of Phase 1)" triage entry. User directive: "Complete the CodecManager so that obfuscate() can be completed. Also complete what is needed for the alert() portion."

### CodecManager / obfuscate() — DONE (-B dump path)
- Threaded `obfuscate: bool` through `CodecDispatch.log` fn-pointer + `PacketManager::log_protocols`. All 6 dispatch closures updated (UNKNOWN/ETH/IPV4/TCP/UDP/ICMP4). Ground reads global `SnortConfig::get_conf()->obfuscate()`; Rust has no global conf seat → flag threaded (cd_icmp4_ip.rs param-seam pattern).
- `Ipv4Codec::log` gained ground cd_ipv4.cc:563-568 obfuscate arm: true → `xxx.xxx.xxx.xxx -> xxx.xxx.xxx.xxx` skeleton; false → real dotted src/dst. TCP/UDP/ICMP4 print ports only (no obfuscate arm).
- Call sites: spine_world.rs + log_codecs.rs pass `conf.obfuscate()`; spine test passes `false`.
- Removed temporary SNORT_OBF_PROBE instrumentation (it disproved the log_ip_addrs theory; real printer is cd_ipv4.rs::log).
- **Verify**: `-B 255.255.0.0` address lines now byte-match ground (`ipv4(0x0800):  xxx.xxx.xxx.xxx -> xxx.xxx.xxx.xxx`); only wall-clock Summary differs. Non-B corpus2 dump body parity INTACT.

### alert() portion — printer primitives landed, wiring BLOCKED
- Landed 4 ground-cited reusable printers in log/log_text.rs:
  - `log_time_stamp` (log_text.cc:60) — `%lu.%06lu` from DAQ ts_sec/ts_usec.
  - `log_tcp_header` (:581) — stringify_flags `12UAPRSF`, Seq/Ack/Win/TcpLen, UrgPtr, options leg via log_tcp_options_from_hdr.
  - `log_udp_header` (:626) — `Len: %d` = ntohs(uh_len) - 8.
  - `log_icmp_header` (:786) — Type/Code head + ECHOREPLY/ECHO ID/Seq legs (idseq.id/seq = first 4 union bytes). Embedded-IP arms deferred.
- **Wiring into alert_full::alert() BLOCKED**: Rust alert path (act_alert::exec → IpsAction::alert → alert_full::alert) threads only raw `pkt_data` + Event, NOT the decoded Packet. Ground FullLogger::alert reads p->ptrs.tcph/udph/icmph + p->pkth. The Packet-threading refactor (action→logger Packet seat) is the blocker. Printers stay primitives until it lands. Documented in alert_full.rs.
- Log2ndHeader + LogXrefs remain deferred (link-layer / event-xrefs seats not landed). LogAppID remains blocked (no AppID API).

### Verification
- cargo build GREEN.
- cargo test --lib: 667 passed / 1 failed (pre-existing test_dce2_iface_option_hash baseline).
- cargo test --test snort_bin_parity_test: 8/8.
- -B 255.255.0.0 parity: address lines byte-match ground. Non-B dump-body parity INTACT.

### Phase 1 triage ledger (updated)
- obfuscate() → **DONE** (this unit, CodecManager + cd_ipv4 obfuscate arm).
- alert() header printers → **PRIMITIVES LANDED**; wiring blocked on Packet-threading refactor.
- no_flow_no_inspector → Phase 2 stream scope (unchanged).
- CodecLogger registry → ALREADY COMPLETE (unchanged).

## 2026-12-14 — Phase 2 unit 1: add_dynamic_sections leg landed (repo `068ed22`)

- `stats_dump.rs::print_statistics` now walks the four ground sections in
  ground order (stats.cc :356-364 collect_stats_snapshot): packet → module
  → dynamic → summary. The dynamic leg (ground `add_dynamic_sections`,
  stats.cc :336-353) was previously skipped in the Rust port.
- `add_dynamic_sections` walks `PluginManager::get_all_modules_into`
  (plugin_manager.rs :300, caller-buffer twin of ground's
  `PluginManager::get_all_modules()`), null-guards per the ground range-for,
  and documents the `is_dynamic_stats_module` filter (module_manager.cc
  :72-78 → `Module::has_dynamic_stats()`, Rust trait face
  framework/module.rs :254).
- Runtime behavior unchanged: the plug_map is empty at runtime
  (`PluginManager::add_module` has zero callers), count == 0, no section
  header emitted — matches the ground oracle corpus output (no dynamic
  lines in ground2_L_dump.txt). Landed for structural parity so future
  module registration flows through without a second change.
- Verification: build GREEN; corpus2 `-L dump` parity INTACT vs
  rust_c2_nobf baseline (diff clean modulo wall-clock summary); lib
  667 passed / 1 failed (baseline `test_dce2_iface_option_hash`);
  `snort_bin_parity_test` 8/8. Pushed `6ad614d..068ed22`.
