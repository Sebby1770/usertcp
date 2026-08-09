# Changelog

All notable changes to usertcp are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.3.0] - 2026-08-09

### Added
- **Out-of-order receive reassembly** (M6 receive side): fixed per-conn
  queue (`TCP_OOO_MAX=8`, `TCP_OOO_SEG=1460`). In-order segments deliver and
  drain the queue; OOO within the window is buffered with an immediate
  dup ACK; pure duplicates re-ACK; full queue drops. (`src/tcp.{c,h}`)
- **Active open** (`tcp_connect`): allocate TCB, enter `TCP_SYN_SENT`, emit
  SYN, arm RTO; on SYN-ACK → `ESTABLISHED` + final ACK + optional
  `on_connected` callback. Ephemeral local ports from 49152 when
  `local_port == 0`. SYN/SYN-ACK retransmit on RTO. (`src/tcp.{c,h}`)
- **Delayed ACK** (optional): `stack->delayed_ack` (default **0** for test
  compatibility). When enabled, pure data ACKs are held ~40 ms; OOO, FIN,
  and piggybacked data still ACK immediately. `tcp_tick` flushes; counter
  `delayed_acks`. CLI: `--delayed-ack`.
- **JSON metrics**: `stack_metrics_json()` and HTTP
  `GET /_admin/metrics` (also `/metrics`) → `application/json` counters +
  brief per-conn stats. Hand-built with `snprintf` (no JSON library).
  `GET /_admin/connections` text dump retained.

### Changed
- Per-conn app callbacks (`on_recv` / `on_close` / `on_connected`) live on
  the TCB (copied from the listener on passive open, set by `tcp_connect`
  on active open).
- Sequence numbers for outbound segments are advanced *before* emit so
  re-entrant input (two stacks bridged in-process) sees a consistent
  sequence space.
- README / roadmap: M6 receive done; active open under M8; metrics under
  M11.

### Tests
- OOO gap fill, `tcp_connect` + crafted SYN-ACK, two-stack connect/echo
  bridge, delayed ACK timer flush, metrics JSON + admin HTTP.
- Host suite: 134 checks (was 72).

## [0.2.0] - 2026-08-08

### Added
- **TCP Reno congestion control** (milestone 7, RFC 5681 / RFC 6928):
  per-connection `cwnd` / `ssthresh` / `dup_acks` / fast recovery with
  recovery point; effective flight limited by `min(cwnd, peer rwnd)`;
  IW = 10·MSS; slow start and congestion avoidance on new ACKs; 3 dup
  ACKs → fast retransmit + recovery (inflate on further dups); RTO →
  `cwnd = MSS` and slow start. (`src/tcp.{c,h}`)
- **Observability** (milestone 11 lite):
  - Global counters: `dup_acks`, `fast_retransmits`, `rto_events`
    (plus existing retransmits/resets/rx/tx).
  - Per-connection: `bytes_sent/acked`, `segs_sent/rexmit`, `max_cwnd_seen`.
  - `stack_dump(struct stack *, FILE *)` — text dump of counters and TCBs.
  - HTTP admin: `GET /_admin/connections` → `text/plain` dump.
  - Optional classic pcap writer (`src/pcap.{c,h}`); enable with
    `--pcap PATH` or `USERTCP_PCAP=PATH` (LINKTYPE_RAW).
  - `--verbose` / `-v` logs state transitions and cwnd changes; `--help`.
- Host-side tests for IW10 init, slow-start growth, fast retransmit,
  RTO cwnd collapse, `stack_dump`, and the admin HTTP endpoint.

### Changed
- README and roadmap updated: M7 done, M11 partial.
- HTTP home page links to `/_admin/connections`.

## [Unreleased]

### Added
- **IPv4** layer: header parse + validation, checksum verify and generate,
  addressed-to-us filtering, fragment drop. (`src/stack.c`, `src/net.{c,h}`)
- **ICMP** echo: replies to `ping 10.0.0.2` (milestone 1).
- **UDP**: port demux, pseudo-header checksum, echo server on port 7
  (milestone 2).
- **TCP** (`src/tcp.{c,h}`): passive open / three-way handshake, reliable
  in-order data transfer over a sliding send window that honours the peer's
  advertised window, Go-Back-N retransmission, RFC 6298 RTO estimation with
  Karn's algorithm, the full close sequence (FIN_WAIT_1/2, CLOSING,
  TIME_WAIT, CLOSE_WAIT, LAST_ACK), RST generation for unmatched segments,
  and multi-connection demux by 4-tuple (milestones 3–5, 8).
- **Apps** (`src/app.{c,h}`): TCP echo server (port 9999) and a minimal
  HTTP/1.0 `GET` server (port 80) (milestone 9).
- **Host-side test harness** (`tests/test_stack.c`): a packetdrill-style
  suite that drives crafted packets through the transport-agnostic core and
  checks every emitted packet — no TUN and no root required. `make test`.
- `poll()`-based event loop in `main.c` with a timer tick for retransmission
  and TIME_WAIT timers.

### Changed
- Reworked the stack around a transport-agnostic core (`stack_input` +
  output callback) so the protocol logic is unit-testable without a TUN
  device. `main.c` is no longer a hexdumper.
- `README.md` and `docs/roadmap.md` updated to reflect milestones 1–5/8/9.

### Fixed
- Stopped tracking stale build artifacts; `.gitignore` now also covers
  `*.dSYM/` and the test binary.

## [milestone-0] - 2026-05-24

### Added
- TUN device open/read/write on Linux and macOS; a read loop that hexdumps
  every inbound IP packet.
