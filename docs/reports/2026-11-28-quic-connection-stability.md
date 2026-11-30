# QUIC connection stability — "other side closed" on long requests

> Date: 2026-11-28 · Branch `fix/quic-connection-stability`
> Symptom: with a large context, every request to an overseas LLM API
> through the gateway died with
> `other side closed`; small requests worked.

## What the symptom actually was

`other side closed` is undici's `SocketError` when the local TCP socket gets
a FIN while a request is in flight. Through the tunnel that FIN comes from
the magicalane client closing the socks5/tproxy socket because the **shared
QUIC connection was lost** — the gateway logged ~300
`QUinn read exact error: connection lost` per hour, 24/7, in bursts (12
streams at the same second): one teardown, every tunneled TCP flow on the
connection severed at once.

So the rule was never "big bodies break". It was **"any request in flight
longer than the gap between teardowns dies"** — and a large-context LLM call
(slow upload + long prefill + long streaming) is exactly that. The gap:
~175 teardowns/hour, median 13 s between them.

## What it was not

- **Not body size / path instability.** 1 MB uploads complete on quic-bbr
  and tcp under every shaped profile (clean, `cn-kr`, `cn-kr-bad` = 60 ms +
  2 % loss + 10/50 Mbit, `mobile` = 2 % loss + 2 Mbit up). Heavy loss makes
  them slow (quic-bbr 1 MB in 6–8 s at 2 % loss; tcp 1.5–5.5 s — kernel
  loss recovery beats a still-ramping BBR on a short flow) but never fails.
- **Not UDP QoS / GFW blackholing** (in this session's evidence): two
  packet captures on the gateway (114 s and 142 s, the latter during a
  ~100 Mbit/s download) show packets in both directions every second and
  no receive gap ≥ 5 s. The connection reconnected ~250×/hour and every
  reconnect succeeded instantly.

## What it was

`transport_config()` never set liveness parameters, so quinn's stock
values applied: **30 s idle timeout, no keep-alive**. quinn resets the
idle timer only when a packet is *received*. A request waiting on a slow
origin (LLM prefill, hung connect) for 30 s therefore killed the whole
connection although both peers were fine. Reproduced in the lab on the
previous binary: a 300 KB request to an origin that answers after 45 s died
at **30.3 s** (`Empty reply from server`); it completes on the fixed one
(`env/tests/043-reg-quic-idle-wait.sh`).

Two amplifiers found on the way:

- **Server-side destination connects had no timeout.** One LAN client
  retries an unreachable endpoint (two A records, SYNs blackholed) every
  5 s; the kernel's SYN budget held each of its relay opens for ~2
  minutes, so those streams were always the ones waiting when a teardown
  came (93 % of the logged victims).
- **UDP receive buffer silently capped.** The code asks for 26 MB; Linux
  clamps `SO_RCVBUF` to `net.core.rmem_max` (stock 212 992), so the
  gateway's QUIC socket ran at 416 KB. The server had the sysctl raised,
  the gateway did not. Not the active killer (`RcvbufErrors = 0`) but below
  the path BDP under load; now reported in the log.

## Fix

| Change | Where |
|---|---|
| `keep_alive_interval = 15 s`, `max_idle_timeout = 60 s` (configurable `tuning.quic.keep_alive` / `idle_timeout`) | `transport_config()` |
| Dead cached connections replaced before use; discard+retry only on connection-level errors, and only the connection that actually failed | `quic/client.rs` |
| Relay-open handshake bounded (20 s, `RelayOpenTimeout`) | `quic/client.rs` |
| Server destination connect bounded (10 s) | `connector.rs` |
| Close reason + path stats logged on every connection death (streams only ever see a bare "connection lost") | `quic/mod.rs` watcher, both sides |
| Relay-open errors carry the full error chain | `quic/client.rs` |
| Kernel-capped UDP buffer reported | `quic/mod.rs` |
| `magabench serve /slow?delay=N` origin + regression test 043 | `magabench.rs`, `env/tests/` |

The effective idle timeout is `min(peer, local)`, so the client's keep-alive
alone fixes the tunnel against an unchanged server — which is how it was
validated in production.

### Liveness model (what the two numbers do and do not mean)

- `max_idle_timeout` (60 s) is the only "close it when idle" timer. It
  resets on **every received packet** (data or ACK). Under traffic it never
  fires; the connection has no length limit — the production gateway held
  one connection for 57+ hours across ~36 000 relays.
- `keep_alive_interval` (15 s) is a *cadence*, not a lifetime: a 1-packet
  PING is sent only when nothing has been received for 15 s. The ping's ACK
  re-arms the timer (quinn re-arms on receive, not on send); a lost ping is
  covered by loss recovery (PTO probes within ~0.2 s on this path).
- Why 15 s: the negotiated idle timeout is 30 s until the server runs this
  binary, and the ping must land well inside that window with margin for
  RTT and a loss-recovery round. With both ends at 60 s, 15 s gives three
  pings per window; raising it buys nothing (the cost is ~40 bytes per 15 s
  of silence) and only narrows the margin.
- When the path silently dies, nothing is received; the connection is given
  up after `idle_timeout`. Two bounds make recovery not wait for it: a
  relay open that receives **nothing** for its whole 20 s window is
  classified `ConnectionStalled` (the live connection's `udp_rx` counter
  is the witness) and the connection is discarded immediately; a fresh
  handshake is bounded at 10 s (`ConnectTimeout`) instead of the 60 s
  quinn would spend while holding the connection cache.

| failure | class | connection |
|---|---|---|
| destination slow/unreachable | `RelayOpenTimeout` / `OpenRemoteAddrError` | kept |
| path blacked out mid-open | `ConnectionStalled` | discarded, retried fresh |
| quinn declared it dead | `TimedOut` / `Reset` / `Closed` | discarded, retried fresh |
| handshake does not complete | `ConnectTimeout` | next open retries |

## Production validation

### Gateway client only (Nov 28 → Nov 30, server untouched)

| | before (v0.1.6) | after (this branch) |
|---|---|---|
| gateway `connection lost` | ~300/h, every hour | **0** for 57+ h (one connection, ~36 000 relays) |
| server accepts (reconnects) | 9–44 per 5 min, every bucket | **1** (the deploy's own) |
| server `open_connections` | 12–86 | **1** |
| unreachable-endpoint relay opens | hang, then die with the connection | fail fast (`RelayOpenTimeout`), connection untouched |

Note the intermediate result: a first cut retried on *any* relay-open error,
so each such timeout discarded a healthy connection (accepts rose to 44 per
5 min, `open_connections` to 86). The retry is now restricted to
connection-level failures (`is_connection_level`), pinned by a unit test.

### Server deploy — the restart as a live test

The production server was restarted onto the branch binary with the
gateway client already on it. The restart itself became the first real
test of the stale-connection recovery (read from both journals afterwards):

| T+ | what happened |
|---|---|
| 0 | server stopped (28 ms, no CONNECTION_CLOSE — QUIC has no FIN) and started on the new binary |
| 1.4 s | first relay opens land on the stale connection |
| 5.5 s | **server accepts the gateway's fresh connection** — the 5 s stall detection + handshake, as in the lab |
| 6 s+ | every new relay completes in < 1 s on the new connection |
| 27 s | the *retried* opens for the unreachable endpoint fail at 20 s: 2 A records × the per-address 10 s bound (fixed in the final commit: one deadline per destination) |
| 32 s | old connection buried by its 30 s idle timer (negotiated with the *old* server); first server-side close reason ever logged: `TimedOut, rtt 36 ms, 111 lost of 29 545 packets` |

Since then: 1 accept, 1 connection, no server-side closes; IP destinations
that blackhole fail in exactly 10 s server-side.

## Follow-ups

- `net.core.rmem_max` on the gateway host: set for the container via
  `linux.sysctl.net.core.rmem_max` (incus applies it at container start;
  a live `sysctl -w` is blocked in the unprivileged container). The log
  warning disappears once it is in effect.
- In-flight streams on a dead connection wait for the idle timer before
  failing; a stream-level read timeout could cut that to seconds.
- Live QUIC stats (rtt, cwnd, lost, connection uptime) on the status page.
- `quic-bbr × cake` stall and TCP session reuse remain open from
  `2026-09-20-transport-decision.md`; nothing here changes that picture.

## Reproduce

```sh
env/up.sh --transport quic
TEST_TRANSPORT=quic TESTS_DIR=$PWD/env/tests bash env/tests/043-reg-quic-idle-wait.sh
# red on 9dc12d2: "curl: (52) Empty reply from server" after ~30 s
env/badnet.sh apply cn-kr-bad      # or cn-kr / mobile
podman exec magicalane-client curl -sS --max-time 60 -o /dev/null -w '%{http_code} %{time_total}\n' \
  --socks5-hostname 127.0.0.1:1080 -X POST --data-binary @/tmp/bp.bin 'http://testsvc:8080/slow?delay=0'
env/badnet.sh clear
```
