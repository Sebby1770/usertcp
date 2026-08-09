# usertcp

A user-space TCP/IP stack written from scratch in C, on top of a TUN
device. A learning project: the goal is to understand what every kernel
TCP implementation does, by writing one.

**Status:** the stack answers `ping`, echoes UDP, completes the full TCP
lifecycle (passive **and active** open → reliable data with **OOO
reassembly** and **TCP Reno** → teardown with TIME_WAIT), and serves
HTTP/1.0 — all framed by hand from the IP header up. Live state is
exposed via `stack_dump`, `GET /_admin/connections`, and JSON
`GET /_admin/metrics`. Everything below the TUN glue is unit-tested on
the host without root.

```
ping 10.0.0.2          # ICMP echo reply
nc -u 10.0.0.2 7       # UDP echo
nc 10.0.0.2 9999       # TCP echo
curl http://10.0.0.2/  # HTTP/1.0 served straight off the stack
curl http://10.0.0.2/_admin/connections  # live TCB / cwnd dump
curl http://10.0.0.2/_admin/metrics      # JSON metrics
```

The full project roadmap (12 milestones, ending in HTTPS) is in
[docs/roadmap.md](docs/roadmap.md).

## What's implemented

| Layer | Done |
|---|---|
| **IPv4** | header parse + validation, checksum verify/generate, addressed-to-us filtering, fragment drop |
| **ICMP** | echo request → echo reply (`ping` works) |
| **UDP** | demux by port, pseudo-header checksum, echo server on port 7 |
| **TCP** | passive open (SYN/SYN-ACK/ACK), **active open (`tcp_connect` / SYN_SENT)**, reliable data with sliding send window, **fixed OOO receive reassembly**, Go-Back-N retransmission, RFC 6298 RTO with Karn's algorithm, **Reno congestion control**, optional delayed ACK, full close, RST generation, multi-connection demux by 4-tuple |
| **Apps** | TCP echo, HTTP/1.0 `GET` server, `/_admin/connections` dump, `/_admin/metrics` JSON |
| **Obs** | per-conn + global counters, `stack_dump`, `stack_metrics_json`, optional pcap writer, `--verbose`, `--delayed-ack` |

Not yet (see roadmap): SACK, window scaling, sockets-style `accept()`,
IPv6, TLS.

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

## Delayed ACK

Off by default (`stack->delayed_ack = 0`) so host tests keep immediate
ACK behaviour. Enable with `usertcp --delayed-ack` (or set the flag in
code): pure data ACKs are held ~40 ms, then flushed by `tcp_tick`.
Out-of-order segments, FIN, and piggybacked data still ACK immediately.
Counter: `delayed_acks`.

## Observability (M11 lite)

- **Counters** on `struct stack`: `rx/tx_packets`, `rx/tx_bytes`,
  `retransmits`, `resets`, `dup_acks`, `fast_retransmits`, `rto_events`,
  `delayed_acks`
- **Per-connection**: `cwnd`, `ssthresh`, `dup_acks`, `bytes_sent/acked`,
  `segs_sent/rexmit`, `max_cwnd_seen`
- **`stack_dump(s, FILE*)`** — text dump of counters + every active TCB
- **`stack_metrics_json(s, buf, len)`** — compact JSON (no external lib)
- **HTTP admin**:
  - `GET /_admin/connections` → `text/plain` dump
  - `GET /_admin/metrics` (or `/metrics`) → `application/json`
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
| `src/net.{h,c}` | wire-format structs, internet + pseudo-header checksums, 32-bit serial-number arithmetic |
| `src/stack.{h,c}` | IPv4 parse/dispatch, ICMP echo, UDP, IP-send path, `stack_dump`, `stack_metrics_json` |
| `src/tcp.{h,c}` | TCP state machine (passive + active open), OOO reassembly, Reno, RTO, delayed ACK |
| `src/app.{h,c}` | demo apps: UDP echo, TCP echo, HTTP/1.0 + admin |
| `src/pcap.{h,c}` | optional classic pcap writer |
| `src/tun.{h,c}` | Linux + macOS TUN open/read/write |
| `src/main.c` | event loop, CLI (`--verbose`, `--pcap`, `--delayed-ack`, `--help`) |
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
./usertcp --delayed-ack                 # demo delayed ACKs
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
- RFC 6928 — Increasing TCP's Initial Window (IW10)
- RFC 6582 — NewReno recovery point
- RFC 8446 — TLS 1.3

## License

MIT. See [LICENSE](LICENSE).
