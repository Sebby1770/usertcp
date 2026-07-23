# Changelog

All notable changes to usertcp are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- **TCP options** (`src/tcpopt.{c,h}`): a bounds-checked parser and emitters
  for MSS, window scaling (RFC 7323), SACK-permitted and SACK blocks
  (RFC 2018), and timestamps with PAWS (RFC 7323). Each option is negotiated
  only when the peer offers it first. Malformed option lists drop the whole
  segment (milestone 6).
- **Out-of-order reassembly** (`src/reasm.{c,h}`): a fixed-size segment queue
  with overlap trimming, duplicate rejection, and SACK-block derivation
  (milestone 6).
- **Flow control**: a real receive buffer, a window derived from actual free
  space with a non-retreating right edge, zero-window persist probing, silly-
  window-syndrome avoidance on both sides, and delayed ACKs (milestone 6).
- **Congestion control** (`src/tcp.c`): RFC 5681 slow start and congestion
  avoidance, the IW10 initial window (RFC 6928), fast retransmit on the third
  duplicate ACK, and NewReno fast recovery with partial-ACK handling
  (RFC 6582), plus Nagle (milestone 7).
- **Active open** (`tcp_connect`) and a **sockets-style pull API**
  (`tcp_accept` / `tcp_recv`) alongside the existing callback API
  (milestone 8).
- **Observability** (milestone 11): pcap capture in the classic file format
  (`src/pcap.{c,h}`, opens in Wireshark/`tcpdump`), leveled tracing behind
  `USERTCP_TRACE` (`src/trace.{c,h}`), and a per-connection stats dump
  (`tcp_dump_stats`).
- **Two-stack simulator** (`tests/test_sim.c`): two independent stacks run
  against each other over a seeded link with loss, reordering, duplication,
  jitter and a virtual clock. Byte-exact bulk transfers over 5% and 20% loss,
  a transfer spanning the 2³² sequence wrap, zero-window persist recovery,
  and a 60-seed sweep, with continuous invariant checks.
- Expanded `tests/test_stack.c`: option-parser fuzzing (malformed lengths),
  reassembly, pcap format, option negotiation, delayed-ACK timing, and
  out-of-order duplicate ACKs. 139 checks total across both binaries.

### Changed
- The TCP engine now advances `snd_nxt` by the bytes actually transmitted,
  validates ACKs against a `snd_max` high-water mark, and carries callbacks
  on the connection rather than the listener (needed for active open).
- `TCP_MAX_CONNS` lowered 64 → 16 and both `struct stack` instances made
  static: per-connection receive and reassembly buffers make the object too
  large for a default thread stack.
- `README.md`, `docs/roadmap.md` updated to the true state (M6, M7, M8, M11
  done; M10/TLS explicitly not).

### Fixed
- **Per-segment sequence hole**: `tcp_output` truncated the payload to fit
  the option block but the caller advanced `snd_nxt` by the requested length,
  leaving a gap on every segment once timestamps were enabled.
- **Nagle deadlock**: a segment held back only because the window was nearly
  closed would stall until the RTO fired.
- **ACK validation after an RTO rewind**: ACKs for data beyond the rewound
  `snd_nxt` were discarded as invalid, wedging the connection permanently.
  (Pre-existing; surfaced by the lossy-link simulator.)

### Added — earlier milestones (1–5, 8, 9)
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
  checks every emitted packet — 31 checks, no TUN and no root required.
  `make test`.
- `poll()`-based event loop in `main.c` with a timer tick for retransmission
  and TIME_WAIT timers.
- Reworked the stack around a transport-agnostic core (`stack_input` +
  output callback) so the protocol logic is unit-testable without a TUN
  device. `main.c` is no longer a hexdumper.

## [milestone-0] - 2026-05-24

### Added
- TUN device open/read/write on Linux and macOS; a read loop that hexdumps
  every inbound IP packet.
