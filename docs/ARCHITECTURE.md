# usertcp — Structural plan (v0.5)

usertcp is a **user-space TCP/IP stack in C** on TUN. v0.4 already speaks ping, UDP echo, full TCP lifecycle, Reno, MSS/window scale, Nagle, ZWP, HTTP keep-alive, and a trace ring. Tests run on the host with no root.

GitHub Pages cannot run C or TUN. The visible product gap is: nobody can *see* the state machine without building the binary.

## Decisions

1. **Keep C as the stack.** Do not fake packets in the kernel. Add the missing M8 piece: `tcp_accept()` for listeners that did not register `on_accept`.
2. **Harden HTTP.** Parse method + path separately. Support `HEAD`, `GET /health`, and a real landing page instead of a one-line title.
3. **Ship a protocol lab website** (`web/`) that walks *this* stack's TCP states, sequence space, and Reno events. Pages hosts it. The TUN binary still serves `GET /` on 10.0.0.2.

## C changes (v0.5)

- `tcp_accept(stack, port)` — pull an ESTABLISHED TCB whose listener had a NULL `on_accept`. Auto-accept path for HTTP/echo is unchanged.
- HTTP: method-aware dispatch, HEAD (headers only), `/health` JSON, richer `GET /`.
- Tests for accept + HEAD + health.

## Website

Interactive handshake + data + teardown timeline. Click events; watch `snd_una` / `snd_nxt` / `rcv_nxt` / `cwnd`. Map each beat to the C function that implements it (`tcp_connect`, `segment_arrives`, `cc_on_dup_ack`, …).

## Out of scope

TLS (M10), SACK, IPv6, CUBIC. Those remain on the roadmap.
