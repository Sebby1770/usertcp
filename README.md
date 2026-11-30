# usertcp

A user-space TCP/IP stack written from scratch in C, on top of a TUN
device. A learning project: the goal is to understand what every kernel
TCP implementation does, by writing one.

Protocol lab (no TUN required): [https://sebby1770.github.io/usertcp/](https://sebby1770.github.io/usertcp/)

**Status:** the stack answers `ping`, echoes UDP, completes the full TCP
lifecycle (passive **and active** open → reliable data with **OOO
reassembly**, **SACK**, **MSS / window-scale options**, **TCP Reno**, optional
Nagle → teardown with TIME_WAIT), and serves **HTTP/1.1 keep-alive** —
all framed by hand from the IP header up. Live state is exposed via
`stack_dump`, JSON metrics, and a structured event ring
(`GET /_admin/trace`). Everything below the TUN glue is unit-tested on
the host without root.

```
ping 10.0.0.2          # ICMP echo reply
nc -u 10.0.0.2 7       # UDP echo
nc 10.0.0.2 9999       # TCP echo
curl http://10.0.0.2/  # HTTP served straight off the stack
curl http://10.0.0.2/_admin/connections  # live TCB / cwnd dump
curl http://10.0.0.2/_admin/metrics      # JSON metrics
curl http://10.0.0.2/_admin/trace        # event ring
```

The full project roadmap (12 milestones, ending in HTTPS) is in
[docs/roadmap.md](docs/roadmap.md).

## What's implemented

| Layer | Done |
|---|---|
| **IPv4** | header parse + validation, checksum verify/generate, addressed-to-us filtering, fragment drop |
| **ICMP** | echo request → echo reply (`ping` works); **Time Exceeded** (type 11) for non-local TTL ≤ 1 |
| **UDP** | demux by port, pseudo-header checksum, echo server on port 7 |
| **TCP** | passive + **active open**, **`tcp_accept()`**, sliding send window, **OOO reassembly**, **SACK**, **MSS option**, optional **window scale**, Go-Back-N + RTO (RFC 6298), **Reno**, optional delayed ACK / **Nagle**, **zero-window probe**, full close, RST, multi-connection demux |
| **Apps** | TCP echo, **HTTP/1.1 keep-alive** `GET`/`HEAD` server, `/health`, admin endpoints |
| **Obs** | counters, `stack_dump`, JSON metrics, **RTT histogram**, **trace ring**, pcap, CLI flags |

Not yet (see roadmap): sockets-style `accept()`, IPv6, TLS.

## TCP receive reassembly (M6)

A fixed per-connection OOO queue (`TCP_OOO_MAX=8` segments, each up to
`TCP_OOO_SEG=1460` bytes):

| Arrival | Action |
|---|---|
| `seq == rcv_nxt` | deliver to app, advance `rcv_nxt`, **drain** any buffered segments that are now contiguous |
| `seq > rcv_nxt` (in window) | store in a free OOO slot (drop if full / exact dup), **immediate** dup ACK |
| `seq < rcv_nxt` | pure duplicate → immediate ACK |

## Active open (M8)

```c
struct tcp_conn *tcp_connect(struct stack *s,
    uint32_t remote_ip, uint16_t remote_port,
    uint16_t local_port, /* 0 = ephemeral [49152, 65535] */
    tcp_conn_cb on_connected, tcp_recv_cb on_recv,
    tcp_close_cb on_close, void *user);
```

Allocates a TCB, enters `SYN_SENT`, emits SYN, arms RTO. On a matching
SYN-ACK the stack moves to `ESTABLISHED`, sends the final ACK, and fires
`on_connected` (may be NULL). SYN retransmits on RTO.

## Congestion control (M7 — TCP Reno)

Per-connection flight is limited by `min(cwnd, peer_rwnd)`:

| Event | Action |
|---|---|
| New connection | `cwnd = 10·MSS` (RFC 6928 IW10), `ssthresh = 65535` |
| New ACK, `cwnd < ssthresh` | slow start: `cwnd += MSS` |
| New ACK, `cwnd ≥ ssthresh` | congestion avoidance: `cwnd += max(1, MSS²/cwnd)` |
| 3 duplicate ACKs | fast retransmit; `ssthresh = max(flight/2, 2·MSS)`, `cwnd = ssthresh + 3·MSS`, enter recovery |
| Further dup ACKs in recovery | inflate `cwnd += MSS` |
| ACK covers `recover` | leave recovery, `cwnd = ssthresh` |
| RTO | `ssthresh = max(flight/2, 2·MSS)`, `cwnd = MSS`, exit recovery, exponential RTO backoff |

## TCP options (MSS + window scale)

Every SYN / SYN-ACK advertises **MSS = TCP_MSS** (1400). Peer MSS is
parsed and stored as `peer_mss`; send chunks are capped to
`min(TCP_MSS, peer_mss)`.

**Window scale** is off by default (`stack->window_scale = 0`) for test
compatibility. Enable with `usertcp --wscale`: we advertise shift
`TCP_WSCALE_SHIFT` (6 → ×64). Scaling is applied only when both sides
offer the option (RFC 7323); SYN windows are never scaled.
`snd_wnd = wire_window << snd_wscale`.

## SACK, ICMP errors, RTT histogram

Every SYN and SYN-ACK offers **SACK-permitted**. If the peer does too,
`sack_ok` is set: an ACK holding out-of-order data carries up to three
SACK blocks (kind 5), and a retransmission skips bytes those blocks
already cover instead of resending them (`sack_blocks_sent`,
`sack_bytes_skipped`). A non-local IPv4 packet with TTL ≤ 1 (other than
ICMP itself) draws **ICMP Time Exceeded** (type 11, code 0) quoting the
original header plus up to 8 payload bytes; packets to us are still
delivered at TTL 1 (`icmp_time_exceeded`). A checksum-valid UDP datagram
to a local port with no listener draws **ICMP Port Unreachable** (type 3,
code 3, `icmp_port_unreach`); a bad checksum is dropped with no reply.
Karn-safe RTT samples are
counted in `rtt_hist[8]` — `[0,10)`, `[10,20)`, `[20,50)`, `[50,100)`,
`[100,200)`, `[200,500)`, `[500,1000)`, `≥1000` ms — and exported as
`"rtt_hist"` in the metrics JSON. Payload bytes on emitted TCP data
segments (retransmits included, pure ACKs omitted) are counted in
`seg_hist[8]` — `[1,32)`, `[32,64)`, `[64,128)`, `[128,256)`,
`[256,512)`, `[512,1024)`, `[1024,1400)`, `≥1400` — and exported as
`"seg_hist"`.

## TCP keepalive

Off by default. `usertcp --keepalive` (or `stack->keepalive = 1`) sends an
ACK probe with sequence `snd_nxt - 1` and no payload after
`keepalive_idle_ms` of silence (default 2 hours) while nothing is in
flight. Further probes are `keepalive_int_ms` apart (default 75 seconds).
After `keepalive_max` unanswered probes (default 9) the stack sends RST
and drops the connection. Any segment from the peer restarts the timer.
Counters: `keepalive_probes`, `keepalive_drops`.

## TCP timestamps

Off by default. `usertcp --timestamps` (or `stack->timestamps = 1`) offers
RFC 7323 timestamps on the SYN and SYN-ACK. TSval is `now_ms`. The active
SYN sends TSecr 0; the SYN-ACK echoes the peer's TSval. Later ACK segments
carry the option only after both sides have sent it (`ts_ok`). A timestamp
that is older in signed 32-bit order does not update `ts_recent`, and the
segment is still accepted.

## PAWS

Off by default. `usertcp --paws` turns on timestamps and discards a
segment whose TSval is older than `ts_recent` in signed 32-bit order.
The handshake is not checked, and a segment with no timestamp is kept.
Counter: `paws_drops`.

## Challenge ACK

Off by default. `usertcp --challenge-ack` (or `stack->challenge_ack = 1`)
answers an in-window RST that is not exactly `rcv_nxt` with one pure ACK
(RFC 5961). The connection stays established. A RST outside the window is
dropped quietly. A RST at `rcv_nxt`, and any RST in SYN-RECEIVED, still
aborts the connection. The flag does not enable timestamps. Counter:
`challenge_acks`.

## Nagle

Off by default. With `usertcp --nagle` (or `stack->nagle = 1`), a new
partial segment (`< eff_mss`) is held while unacked data is in flight.
Full-MSS chunks, retransmits, and FIN still go out immediately.

## Zero-window probe

When the peer advertises `rwnd = 0` and we still have unsent data, the
stack sends a **1-byte probe**, then re-arms a ~1 s timer for further
probes until the window opens. Counter: `zwp_probes`.

## Delayed ACK

Off by default (`stack->delayed_ack = 0`) so host tests keep immediate
ACK behaviour. Enable with `usertcp --delayed-ack` (or set the flag in
code): pure data ACKs are held ~40 ms, then flushed by `tcp_tick`.
Out-of-order segments, FIN, and piggybacked data still ACK immediately.
Counter: `delayed_acks`.

## HTTP keep-alive

`GET` supports **HTTP/1.1** persistent connections (and HTTP/1.0 with
`Connection: keep-alive`). The connection stays open for subsequent
requests (capped at 100 per conn); `Connection: close` or HTTP/1.0
without keep-alive still tears down after the response.

## Observability (M11)

- **Counters** on `struct stack`: `rx/tx_packets`, `rx/tx_bytes`,
  `retransmits`, `resets`, `dup_acks`, `fast_retransmits`, `rto_events`,
  `delayed_acks`, `zwp_probes`, `sack_blocks_sent`, `sack_bytes_skipped`,
  `icmp_time_exceeded`, `icmp_port_unreach`, `keepalive_probes`,
  `keepalive_drops`, `paws_drops`, `challenge_acks`, `rtt_hist[8]`,
  `seg_hist[8]`. Timestamp
  negotiation is per connection (`ts_ok`), not a stack counter.
- **Per-connection**: `cwnd`, `ssthresh`, `peer_mss`, `wscale`,
  `bytes_sent/acked`, `segs_sent/rexmit`, `max_cwnd_seen`
- **`stack_dump(s, FILE*)`** — text dump of counters + every active TCB
- **`stack_metrics_json(s, buf, len)`** — compact JSON (no external lib)
- **Trace ring** (`src/trace.{c,h}`): 64 structured events (STATE, CC,
  RTO, ACK, REXMIT, OPT, ZWP). Enable with `--trace`; dump via
  `stack_dump_trace` or `GET /_admin/trace`
- **HTTP admin**:
  - `GET /_admin/connections` → `text/plain` dump
  - `GET /_admin/metrics` (or `/metrics`) → `application/json`
  - `GET /_admin/trace` → event ring
- **pcap**: `usertcp --pcap out.pcap` or `USERTCP_PCAP=out.pcap`
  (LINKTYPE_RAW / 101)
- **verbose**: `usertcp -v` logs state transitions and cwnd changes

## Architecture

The protocol core is deliberately transport-agnostic. `stack_input()`
consumes one inbound IPv4 packet; an output callback emits one outbound
IPv4 packet. `main.c` wires those to a TUN device; the test harness wires
them to in-memory buffers — so the entire stack is exercisable without a
TUN or root.

```
            ┌───────────────┐
 TUN fd ───▶│  stack_input  │──▶ IPv4 ─┬─▶ ICMP ─▶ echo reply
            └───────────────┘          ├─▶ UDP  ─▶ port table ─▶ app
            ┌───────────────┐          └─▶ TCP  ─▶ 4-tuple TCB ─▶ app
 TUN fd ◀───│ output(pkt)   │◀───────────────────────────────────┘
            └───────────────┘
```

| File | Responsibility |
|---|---|
| `src/net.{h,c}` | wire-format structs, TCP option kinds, checksums, seq arithmetic |
| `src/stack.{h,c}` | IPv4 parse/dispatch, ICMP echo, UDP, IP-send path, dump/metrics |
| `src/tcp.{h,c}` | TCP state machine, options, SACK, OOO, Reno, RTO, Nagle, ZWP, delayed ACK |
| `src/trace.{h,c}` | fixed event ring + `stack_dump_trace` |
| `src/app.{h,c}` | demo apps: UDP echo, TCP echo, HTTP/1.1 keep-alive + admin |
| `src/pcap.{h,c}` | optional classic pcap writer |
| `src/tun.{h,c}` | Linux + macOS TUN open/read/write |
| `src/main.c` | event loop, CLI (`--verbose`, `--pcap`, `--delayed-ack`, `--wscale`, `--nagle`, `--trace`) |
| `tests/test_stack.c` | host-side protocol tests (no root) |

## Building

```sh
make        # build ./usertcp
make test   # build and run the host-side protocol tests (no root needed)
```

Only standard libc + POSIX. No external dependencies.

```sh
./usertcp --help
./usertcp -v --pcap /tmp/usertcp.pcap   # verbose + capture
./usertcp --delayed-ack --wscale --nagle --trace
```

## Running

### Linux

```sh
./scripts/setup-linux.sh   # one-time: create tun0, assign 10.0.0.1/24
./usertcp tun0             # in one shell
```

### macOS

The utun control socket requires root:

```sh
sudo ./usertcp
```

It prints the `utunN` name the kernel assigned plus the exact
`ifconfig`/`route` commands to bring it up — copy them into another shell.

### Then, from any shell

```sh
ping 10.0.0.2             # replies now, instead of timing out
nc -u 10.0.0.2 7          # type a line, watch it bounce
nc 10.0.0.2 9999          # TCP echo
curl -v http://10.0.0.2/  # a page served by the stack itself
curl http://10.0.0.2/_admin/connections
curl http://10.0.0.2/_admin/metrics
```

## Testing

`make test` runs `tests/test_stack.c`, which redirects the stack's output
into an in-memory capture queue, pushes crafted packets through
`stack_input()`, and checks every emitted packet field by field — the same
idea as `packetdrill`, scoped down to one self-contained C file. It covers:

- the internet checksum (incl. the RFC 1071 worked example) and 32-bit
  sequence arithmetic across the wraparound point
- ICMP echo (address swap, checksum, id/seq echoed)
- UDP echo (pseudo-header checksum, payload round-trip)
- TCP: RST to a closed port, then the full SYN → SYN-ACK → ACK → data echo
  → FIN lifecycle with sequence-number bookkeeping verified at each step
- a corrupt IP checksum being dropped
- **Reno**: IW10 init, slow-start growth, 3-dup-ACK fast retransmit, RTO
  collapsing `cwnd` to one MSS
- **OOO reassembly**: late segment buffered, gap fill delivers both in order
- **Active open**: `tcp_connect` → SYN, inject SYN-ACK → ESTABLISHED; two
  stacks bridged in-process for a full connect + echo
- **Delayed ACK**: hold then flush via `tcp_tick`; OOO still immediate
- **observability**: `stack_dump`, metrics JSON, HTTP admin endpoints

Because the core has no I/O dependencies, these run in milliseconds and
need no privileges — ideal for CI.

## Debugging toolkit

- `curl http://10.0.0.2/_admin/connections` — live cwnd / TCB dump
- `curl http://10.0.0.2/_admin/metrics` — JSON counters
- `usertcp -v` — state and cwnd transitions on stderr
- `usertcp --pcap out.pcap` then open in Wireshark
- `tcpdump -i tun0 -nn -X -e` — kernel's view of the same packets
- `tc qdisc add dev tun0 root netem loss 5% delay 50ms` (Linux) — inject
  loss and latency to watch Reno and RTO paths fire
- `ss -tinp` — Linux's view of any kernel-side TCP connections

## References

- TCP/IP Illustrated, Vol. 1 (Stevens / Fall) — implementation companion
- RFC 9293 — TCP (the modern consolidated spec)
- RFC 1071 — computing the internet checksum
- RFC 6298 — RTO computation
- RFC 5681 — TCP congestion control (Reno)
- RFC 2018 — TCP Selective Acknowledgement (SACK)
- RFC 6928 — Increasing TCP's Initial Window (IW10)
- RFC 6582 — NewReno recovery point
- RFC 8446 — TLS 1.3

## License

MIT. See [LICENSE](LICENSE).
