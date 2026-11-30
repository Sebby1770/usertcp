# Changelog

All notable changes to usertcp are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.12.0] - 2026-12-01

### Added

- **Challenge ACK** (RFC 5961), off unless `stack->challenge_ack` or
  `usertcp --challenge-ack`. The flag does not turn timestamps or PAWS on.
  An RST whose sequence is inside the receive window but is not exactly
  `rcv_nxt` draws one pure ACK and increments `challenge_acks`. The
  connection stays up. An RST outside the window is still a silent drop.
  An RST at exactly `rcv_nxt`, and any RST in SYN-RECEIVED, still aborts.

### Tests

- With the flag off, an in-window RST that is not `rcv_nxt` leaves the
  connection established and emits nothing. With the flag on, the same
  RST is answered once, an out-of-window RST is ignored, and an exact
  `rcv_nxt` RST still frees the connection.

## [0.11.0] - 2026-11-30

### Added

- **PAWS** (RFC 7323), off unless `stack->paws` or `usertcp --paws`.
  `--paws` also turns timestamps on. After timestamps are negotiated, a
  segment whose TSval is older in signed 32-bit order is discarded before
  it can move the connection. `ts_recent` stays put, and `paws_drops`
  counts the drop. A missing timestamp is still accepted. SYN segments
  are not checked.

### Tests

- An old timestamp is delivered while PAWS is off, discarded while it is
  on, and a newer timestamp on the same sequence is then accepted.

## [0.10.0] - 2026-11-30

### Added

- **TCP timestamps** (RFC 7323), off unless `stack->timestamps` or
  `usertcp --timestamps`. The SYN carries kind 8 with TSecr 0. A SYN-ACK
  echoes the peer TSval. `ts_ok` is set only when both sides sent the
  option; later ACK segments then carry a NOP-padded timestamp ahead of
  any SACK blocks. `ts_recent` moves forward with a signed 32-bit compare.
  Old timestamps are kept and are not discarded (no PAWS).

### Tests

- The flag defaults off and a disabled connect sends no kind 8. An enabled
  SYN has TSecr 0, and the handshake ACK echoes the peer TSval.

## [0.9.0] - 2026-11-30

### Added

- **TCP keepalive** (RFC 1122), off unless `stack->keepalive` or
  `usertcp --keepalive`. After `keepalive_idle_ms` with nothing in flight
  (default 2 hours) the stack sends an ACK probe at `snd_nxt - 1`. Further
  probes follow `keepalive_int_ms` (default 75s). After `keepalive_max`
  unanswered probes (default 9) the connection is reset. A segment from
  the peer restarts the idle timer. Counters: `keepalive_probes`,
  `keepalive_drops`.

### Tests

- No probe before the idle time, probe sequence and empty payload, a peer
  ACK that cancels the unanswered run, and RST after the probe limit.

## [0.8.0] - 2026-11-30

### Added

- **Segment-size histogram**: `seg_hist[8]` counts payload bytes of emitted
  TCP data segments (`[1,32)`, `[32,64)`, `[64,128)`, `[128,256)`,
  `[256,512)`, `[512,1024)`, `[1024,1400)`, `≥1400`). Pure ACKs are
  omitted. A retransmission is counted again. Metrics JSON exports
  `"seg_hist"`.

### Tests

- 15-byte and full-MSS sends land in buckets 0 and 7. The handshake
  does not move the histogram.

## [0.7.0] - 2026-11-30

### Added
- **ICMP Port Unreachable** (type 3, code 3) when a checksum-valid UDP
  datagram arrives for a local port with no listener. Bad checksums stay
  silent. The quote matches Time Exceeded: original IP header plus up to
  8 payload bytes. Counter: `icmp_port_unreach`, also in the metrics JSON.

### Tests
- Closed UDP port 9, quote of the original header, and a corrupt checksum
  that produces no ICMP.

## [0.6.0] - 2026-11-30

### Added
- **SACK (RFC 2018)**: every SYN/SYN-ACK advertises SACK-permitted. If the
  peer does too, `sack_ok` is set. An ACK that is holding out-of-order
  data carries up to 3 SACK blocks (kind 5); an empty OOO queue does not.
  On retransmit, bytes covered by the peer's SACK blocks are skipped and
  the next hole is sent. Counters: `sack_blocks_sent`, `sack_bytes_skipped`.
- **ICMP Time Exceeded** (type 11, code 0) for a non-local IPv4 packet
  with TTL ≤ 1. Not generated for ICMP, and not for packets addressed to
  us (those are still delivered at TTL 1). The quote is the original IP
  header plus up to 8 payload bytes. Counter: `icmp_time_exceeded`.
- **RTT histogram**: `rtt_sample` bins Karn-safe samples into `rtt_hist[8]`
  (`[0,10)`, `[10,20)`, `[20,50)`, `[50,100)`, `[100,200)`, `[200,500)`,
  `[500,1000)`, `≥1000` ms). Metrics JSON exports `"rtt_hist":[…]`.

### Tests
- SACK-permitted on SYN-ACK, no SACK on an in-order ACK, SACK block for
  an OOO gap, retransmit skip of a sacked segment, ICMP Time Exceeded,
  and a 15 ms RTT sample in the `[10, 20)` bucket.
- Host suite: 248 checks (was 187).

## [0.5.0] - 2026-08-22

### Added
- **`tcp_accept()`** (M8): listeners without `on_accept` leave ESTABLISHED TCBs waiting; apps pull them. HTTP/echo auto-accept is unchanged.
- HTTP **HEAD**, **GET /health** JSON, and **404** for unknown paths. Method-aware request parsing.
- Richer `GET /` landing page that points at admin endpoints and the protocol lab.
- **Protocol lab website** (`web/`) and GitHub Pages: interactive walk of handshake, Reno, and teardown mapped to `src/tcp.c`.

### Tests
- `tcp_accept` queue, HEAD `/health` omits body, unknown path 404.

## [0.4.0] - 2026-08-10

### Added
- **MSS option**: advertise `TCP_MSS` on every SYN/SYN-ACK; parse peer
  MSS into `conn->peer_mss`; send chunks capped to
  `min(TCP_MSS, peer_mss)`. (`src/tcp.{c,h}`, `src/net.h`)
- **Window scale option** (M6 finish, RFC 7323): optional
  `stack->window_scale` (default **off**). When enabled (`--wscale`),
  advertise shift `TCP_WSCALE_SHIFT` (6 → ×64). Negotiate only if both
  sides offer; apply `snd_wnd = wire << snd_wscale` after the handshake
  (SYN windows unscaled).
- **Nagle** (optional): `stack->nagle` / CLI `--nagle` (default off).
  Hold a partial new segment while unacked data is in flight.
- **Zero-window probe**: formal timer (`TCP_ZWP_MS`); 1-byte probe when
  peer `rwnd == 0` with unsent data; counter `zwp_probes`.
- **HTTP/1.1 keep-alive** (M9 stretch): honour `Connection: keep-alive`
  / HTTP/1.1 default; do not always `tcp_close` after a response; reset
  request buffer for the next GET; cap 100 requests per connection.
- **Structured event ring** (M11): `src/trace.{c,h}` — fixed ring of 64
  events (STATE, CC, RTO, ACK, REXMIT, OPT, ZWP). `trace_event()` from
  key TCP paths when `stack->trace` is set. `stack_dump_trace()`,
  `GET /_admin/trace`, CLI `--trace`.

### Changed
- SYN/SYN-ACK now carry a TCP options section (at least MSS).
- HTTP status line may be `HTTP/1.1` when keep-alive is selected.
- README / roadmap: M6 window scale done; M9 keep-alive; M11 trace ring.

### Tests
- MSS on SYN-ACK + peer_mss storage, window-scale negotiation + scaled
  `snd_wnd`, Nagle coalesce, keep-alive second request, non-empty trace
  after traffic + admin dump.
- Host suite: 175 checks (was 134).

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
