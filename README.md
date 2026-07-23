# usertcp

A user-space TCP/IP stack written from scratch in C, on top of a TUN
device. A learning project: the goal is to understand what every kernel
TCP implementation does, by writing one.

**Status:** the stack answers `ping`, echoes UDP, and does real TCP — the
full lifecycle, out-of-order reassembly, flow control with window scaling,
and RFC 5681 congestion control with NewReno fast recovery — then serves
HTTP/1.0 on top, all framed by hand from the IP header up. Everything below
the TUN glue is unit-tested on the host without root, including two stacks
run against each other across a simulated lossy link.

```
ping 10.0.0.2          # ICMP echo reply
nc -u 10.0.0.2 7       # UDP echo
nc 10.0.0.2 9999       # TCP echo
curl http://10.0.0.2/  # HTTP/1.0 served straight off the stack
```

The full project roadmap (12 milestones, ending in HTTPS) is in
[docs/roadmap.md](docs/roadmap.md).

## What's implemented

| Layer | Done |
|---|---|
| **IPv4** | header parse + validation, checksum verify/generate, addressed-to-us filtering, fragment drop |
| **ICMP** | echo request → echo reply (`ping` works) |
| **UDP** | demux by port, pseudo-header checksum, echo server on port 7 |
| **TCP — connection** | passive open (SYN-ACK) and active open (`tcp_connect`), full close (FIN_WAIT_1/2, CLOSING, TIME_WAIT, CLOSE_WAIT, LAST_ACK), simultaneous close, RST generation and validation, multi-connection demux by 4-tuple |
| **TCP — data** | in-order reliable transfer, out-of-order reassembly with overlap trimming, a receive buffer with real flow control, zero-window persist probing, silly-window avoidance on both sides, delayed ACKs, Nagle |
| **TCP — options** | MSS, window scaling (RFC 7323), SACK-permitted + SACK block emission (RFC 2018), timestamps with PAWS (RFC 7323) — each negotiated only if the peer offers it first |
| **TCP — recovery** | RFC 6298 RTO with Karn's algorithm, RFC 5681 slow start / congestion avoidance, IW10 (RFC 6928), fast retransmit on the third dup-ACK, NewReno fast recovery (RFC 6582) with partial-ACK handling |
| **APIs** | callback (`tcp_listen`) and sockets-style pull (`tcp_accept`/`tcp_recv`) |
| **Observability** | pcap capture (opens in Wireshark), leveled tracing, per-connection stats dump |
| **Apps** | TCP echo, HTTP/1.0 `GET` server |

Honestly not done (see roadmap): SACK-based loss recovery (blocks are sent
and parsed, but retransmission is NewReno, not RFC 6675), IPv6, and TLS —
so milestone M10 (HTTPS) is **not** reached.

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
| `src/stack.{h,c}` | IPv4 parse/dispatch, ICMP echo, UDP, the shared IP-send path, pcap hook |
| `src/tcp.{h,c}` | the TCP state machine: send/receive paths, options, flow + congestion control, timers |
| `src/tcpopt.{h,c}` | TCP option parsing and emission (the one attacker-facing parser) |
| `src/reasm.{h,c}` | out-of-order segment queue and SACK-block derivation |
| `src/pcap.{h,c}` | classic-format capture writer (no libpcap) |
| `src/trace.{h,c}` | leveled tracing behind `USERTCP_TRACE` |
| `src/app.{h,c}` | demo apps: UDP echo, TCP echo, HTTP/1.0 |
| `src/tun.{h,c}` | Linux + macOS TUN open/read/write |
| `src/main.c` | event loop: `poll()` the TUN, feed the stack, tick timers |
| `tests/test_stack.c` | host-side packet- and module-level tests (no root) |
| `tests/test_sim.c` | two stacks over a seeded lossy link (no root) |

The whole engine is allocation-free: connections, listeners, and every
send/receive/reassembly buffer live in fixed arrays inside `struct stack`.
That is why the stack object is allocated statically rather than on the C
stack — it is a few megabytes — and why a full test run has nothing for a
leak checker to find.

## Building

```sh
make        # build ./usertcp
make test   # build and run the host-side protocol tests (no root needed)
```

Only standard libc + POSIX. No external dependencies.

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
```

## Testing

`make test` builds and runs two host-side binaries, both without root.

`tests/test_stack.c` redirects the stack's output into an in-memory capture
queue, pushes crafted packets through `stack_input()`, and checks every
emitted packet field by field — the same idea as `packetdrill`, scoped down
to one C file. It covers the internet checksum (incl. the RFC 1071 worked
example), sequence arithmetic across the wraparound, ICMP/UDP echo, the full
TCP lifecycle, option negotiation on the SYN, delayed-ACK timing,
out-of-order data drawing duplicate ACKs, and — the part that matters most —
the option parser refusing every malformed length it is fed.

`tests/test_sim.c` is the interesting one. It wires **two** independent
stacks together through a simulated link and makes them talk, so both ends
are this code. The link drops, reorders, duplicates, and delays packets from
a **seeded** PRNG, and time is a virtual clock driven through `tcp_tick`, so
every run is deterministic and a failure reproduces from its seed alone. The
receiver checks each byte against a stream function at its own offset, and
invariants (`snd_una <= snd_nxt`, cwnd never below one MSS, `rcv_nxt` never
rewinds, buffers within bounds) are asserted after every step. It runs a
256 KiB transfer over 5% loss, 64 KiB over 20% loss, a transfer straddling
the 2³² sequence wrap, zero-window persist recovery, and a 60-seed sweep —
all verified byte-exact.

Writing that simulator immediately turned up three real bugs (a per-segment
sequence hole once timestamps were on, a Nagle deadlock, and an ACK-
validation bug that predated this work); the fixes are in the git history.

Both binaries are clean under `-fsanitize=address,undefined`:

```sh
make test CFLAGS="-std=c11 -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes -g -fsanitize=address,undefined"
```

## Observability

The stack can narrate its own behaviour three ways, all off by default:

```sh
USERTCP_PCAP=/tmp/cap.pcap ./usertcp   # every packet in/out, in classic pcap
USERTCP_TRACE=debug ./usertcp          # leveled trace to stderr (error..trace)
```

The capture is written directly in the libpcap file format (LINKTYPE_RAW) —
no libpcap dependency — and opens cleanly in Wireshark or `tcpdump -r`, which
is the point: an independent dissector renders your segments and flags any
checksum *it* thinks is wrong, so when your stack and Wireshark disagree,
Wireshark is right. `tcp_dump_stats()` prints per-connection state, cwnd,
ssthresh, srtt, rto, byte counters, retransmit/dup-ACK counts, and
reassembly-queue depth.

### Debugging against the kernel

- `tcpdump -i tun0 -nn -X -e` — see the kernel's view of the same packets
- Wireshark on `tun0` — interactive inspection, "Follow TCP Stream"
- `tc qdisc add dev tun0 root netem loss 5% delay 50ms` (Linux) — inject
  loss and latency to watch the RTO and retransmission paths fire
- `ss -tinp` — Linux's view of any kernel-side TCP connections

## References

- TCP/IP Illustrated, Vol. 1 (Stevens / Fall) — implementation companion
- RFC 9293 — TCP (the modern consolidated spec)
- RFC 1071 — computing the internet checksum
- RFC 6298 — RTO computation
- RFC 5681 — TCP congestion control (slow start, congestion avoidance, fast retransmit)
- RFC 6582 — NewReno fast recovery
- RFC 6928 — the IW10 initial window
- RFC 7323 — window scaling, timestamps, and PAWS
- RFC 2018 — selective acknowledgements
- RFC 8446 — TLS 1.3 (the eventual M10)

## License

MIT. See [LICENSE](LICENSE).
