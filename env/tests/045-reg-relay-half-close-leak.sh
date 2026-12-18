#!/usr/bin/env bash
# suites: regression
# transports: quic kcp
# regression: https://github.com/magicalne/magicalane/issues/31
#
# Half-closed TCP relays (CLOSE-WAIT when origin sends FIN first and the
# client never closes; FIN-WAIT-2 when client half-closes first and the
# origin never closes) used to park forever in Proxy::poll because it
# waited unboundedly for BOTH directions to see EOF. Over days of uptime
# on a persistent tunnel connection those stuck relays exhausted the
# server's file-descriptor limit (EMFILE -> OpenRemoteAddrError).
#
# Pins:
#   1) N origin-half-closed (CLOSE-WAIT) + N client-half-closed
#      (FIN-WAIT-2) relays are torn down after half_close_timeout of
#      inactivity on the remaining direction, returning server fds to
#      baseline and leaving 0 process-owned CLOSE-WAIT/FIN-WAIT-2 sockets.
#   2) Forced teardowns are observable in server logs.
#   3) A healthy full-duplex relay that stays completely silent for
#      longer than half_close_timeout (>2x the bound) and then exchanges
#      bytes in both directions is NOT torn down (no collateral damage).

source "$TESTS_DIR/helpers.sh"

PROTO="${TEST_TRANSPORT:-quic}"
[ "$PROTO" = "any" ] && PROTO="quic"

SRV_PORT=4536
SOCKS_PORT=1086
HALF_CLOSE_SECS=2
N_EACH=20

cleanup() {
    exec_c sh -c 'kill $(cat /tmp/client-reg31.pid 2>/dev/null) 2>/dev/null; pkill -f reg31-hold.py 2>/dev/null; rm -f /tmp/client-reg31.* /tmp/reg31-hold.*' >/dev/null 2>&1 || true
    exec_s sh -c 'kill $(cat /tmp/server-reg31.pid 2>/dev/null) 2>/dev/null; rm -f /tmp/server-reg31.*' >/dev/null 2>&1 || true
    $CE exec magicalane-origin sh -c 'kill $(cat /tmp/origin-reg31.pid 2>/dev/null) 2>/dev/null; rm -f /tmp/origin-reg31.*' >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

# 1. Start three tiny TCP behaviors on `origin`:
#    :19031 -> SHUT_WR immediately, hold socket open forever (server CLOSE-WAIT)
#    :19032 -> read discard, never send FIN or bytes (server FIN-WAIT-2)
#    :19033 -> bidirectional echo (healthy idle survival check)
$CE exec magicalane-origin sh -c 'cat > /tmp/origin-reg31.py << '\''PY'\''
import socket, threading, time

held = []
lock = threading.Lock()

def serve_close_wait():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", 19031))
    srv.listen(256)
    while True:
        conn, _ = srv.accept()
        try:
            conn.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        with lock:
            held.append(conn)

def drain_forever(conn):
    try:
        while conn.recv(4096):
            pass
    except OSError:
        pass
    # Intentionally do NOT close: simulates a vanished/wedged origin
    # that never sends its own FIN -> server stays in FIN-WAIT-2.
    with lock:
        held.append(conn)

def serve_fin_wait2():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", 19032))
    srv.listen(256)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=drain_forever, args=(conn,), daemon=True).start()

def echo_conn(conn):
    try:
        while True:
            data = conn.recv(4096)
            if not data:
                break
            conn.sendall(data)
    except OSError:
        pass
    finally:
        conn.close()

def serve_echo():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", 19033))
    srv.listen(64)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=echo_conn, args=(conn,), daemon=True).start()

for fn in (serve_close_wait, serve_fin_wait2, serve_echo):
    threading.Thread(target=fn, daemon=True).start()

while True:
    time.sleep(60)
PY
nohup python3 /tmp/origin-reg31.py >/tmp/origin-reg31.log 2>&1 &
echo $! > /tmp/origin-reg31.pid
'

for p in 19031 19032 19033; do
    wait_container_port magicalane-origin "$p"
done
pass "reg31 origin helpers listening (:19031 close-wait, :19032 fin-wait-2, :19033 echo)"

# 2. Dedicated server + client pair with half_close_timeout = 2s.
exec_s sh -c "cat > /tmp/server-reg31.toml << 'TOML'
password = \"test-password\"
bandwidth = 65536
verbose = true
kind = { Server = { port = $SRV_PORT, ca = \"/etc/magicalane/certs/server.pem\", key = \"/etc/magicalane/certs/server.key\", protocol = \"$PROTO\", tls = true } }

[tuning.relay]
half_close_timeout = $HALF_CLOSE_SECS
keepalive_idle = 30
keepalive_interval = 10
keepalive_retries = 3
TOML
MAGICALANE_DEBUG_COUNTERS=1 RUST_LOG=info nohup /usr/local/bin/magicalane --config /tmp/server-reg31.toml >/tmp/server-reg31.log 2>&1 &
echo \$! > /tmp/server-reg31.pid
"

for _ in $(seq 1 30); do
    exec_s sh -c "ss -Hlun | grep -q ':$SRV_PORT '" >/dev/null 2>&1 && break
    sleep 0.3
done
exec_s sh -c "ss -Hlun | grep -q ':$SRV_PORT '" >/dev/null 2>&1 \
    || fail "reg31 server ($PROTO) did not bind :$SRV_PORT"

exec_c sh -c "cat > /tmp/client-reg31.toml << 'TOML'
password = \"test-password\"
bandwidth = 65536
verbose = true
kind = { Client = { proxy = { host = \"magicalane-server\", port = $SRV_PORT, ca_path = \"/etc/magicalane/certs/ca.pem\", protocol = \"$PROTO\", tls = true }, socks5_port = $SOCKS_PORT, tproxy = { tcp_port = 7931, udp_port = 7932 } } }

[tuning.relay]
half_close_timeout = $HALF_CLOSE_SECS
keepalive_idle = 30
keepalive_interval = 10
keepalive_retries = 3
TOML
RUST_LOG=info nohup /usr/local/bin/magicalane --config /tmp/client-reg31.toml >/tmp/client-reg31.log 2>&1 &
echo \$! > /tmp/client-reg31.pid
"

wait_container_port magicalane-client "$SOCKS_PORT"

# Warm up the tunnel (establishes shared QUIC conn / KCP pool) before baseline.
exec_c python3 -c "
import socket

def recv_exact(s, n):
    buf = b''
    while len(buf) < n:
        c = s.recv(n - len(buf))
        if not c:
            raise RuntimeError('eof')
        buf += c
    return buf

def socks5_connect(port, host, dst_port):
    s = socket.create_connection(('127.0.0.1', port), timeout=10)
    s.sendall(b'\x05\x01\x00')
    assert recv_exact(s, 2) == b'\x05\x00'
    s.sendall(b'\x05\x01\x00\x03' + bytes([len(host)]) + host + dst_port.to_bytes(2, 'big'))
    hdr = recv_exact(s, 4)
    assert hdr[1] == 0, hdr
    atyp = hdr[3]
    if atyp == 1:
        recv_exact(s, 6)
    elif atyp == 3:
        ln = recv_exact(s, 1)[0]
        recv_exact(s, ln + 2)
    elif atyp == 4:
        recv_exact(s, 18)
    return s

s = socks5_connect($SOCKS_PORT, b'origin', 19033)
s.sendall(b'warmup')
assert recv_exact(s, 6) == b'warmup'
s.close()
" || fail "tunnel warmup over $PROTO failed"
sleep 1

SRV_PID="$(exec_s cat /tmp/server-reg31.pid | tr -d '[:space:]')"
baseline_fd="$(exec_s sh -c "ls /proc/$SRV_PID/fd | wc -l" | tr -d '[:space:]')"
pass "reg31 tunnel warmed up ($PROTO, server pid=$SRV_PID, baseline_fd=$baseline_fd)"

# 3. Open N_EACH CLOSE-WAIT relays + N_EACH FIN-WAIT-2 relays and keep
#    the client sockets open so neither relay can finish cleanly on its own.
exec_c sh -c "cat > /tmp/reg31-hold.py << 'PY'
import socket, sys, time

socks_port = int(sys.argv[1])
n_each = int(sys.argv[2])
socks = []

def recv_exact(s: socket.socket, n: int) -> bytes:
    buf = b''
    while len(buf) < n:
        c = s.recv(n - len(buf))
        if not c:
            raise RuntimeError('short read')
        buf += c
    return buf

def socks5_connect(host: bytes, port: int) -> socket.socket:
    s = socket.create_connection(('127.0.0.1', socks_port), timeout=10)
    s.sendall(b'\x05\x01\x00')
    if recv_exact(s, 2) != b'\x05\x00':
        raise RuntimeError('socks5 greeting failed')
    req = b'\x05\x01\x00\x03' + bytes([len(host)]) + host + port.to_bytes(2, 'big')
    s.sendall(req)
    hdr = recv_exact(s, 4)
    if hdr[1] != 0:
        raise RuntimeError(f'socks5 connect failed: {hdr[1]}')
    atyp = hdr[3]
    if atyp == 1:
        recv_exact(s, 6)
    elif atyp == 3:
        ln = recv_exact(s, 1)[0]
        recv_exact(s, ln + 2)
    elif atyp == 4:
        recv_exact(s, 18)
    return s

# Shape A (server CLOSE-WAIT): origin sends FIN immediately; wait until
# that EOF reaches us over the tunnel, then hold our write side open.
for _ in range(n_each):
    s = socks5_connect(b'origin', 19031)
    eof = s.recv(16)
    assert eof == b'', f'expected EOF from :19031, got {eof!r}'
    socks.append(s)

# Shape B (server FIN-WAIT-2): send request + SHUT_WR; origin never closes.
for _ in range(n_each):
    s = socks5_connect(b'origin', 19032)
    s.sendall(b'hello-half-close')
    s.shutdown(socket.SHUT_WR)
    socks.append(s)

with open('/tmp/reg31-hold.ready', 'w') as f:
    f.write(str(len(socks)))

time.sleep(30)
PY
nohup python3 /tmp/reg31-hold.py $SOCKS_PORT $N_EACH >/tmp/reg31-hold.log 2>&1 &
"

for _ in $(seq 1 40); do
    exec_c test -f /tmp/reg31-hold.ready >/dev/null 2>&1 && break
    sleep 0.25
done
exec_c test -f /tmp/reg31-hold.ready >/dev/null 2>&1 \
    || fail "client failed to open half-closed relays: $(exec_c cat /tmp/reg31-hold.log 2>/dev/null)"

total_opened=$((N_EACH * 2))
peak_fd="$(exec_s sh -c "ls /proc/$SRV_PID/fd | wc -l" | tr -d '[:space:]')"
pass "opened $total_opened half-closed relays (server peak_fd=$peak_fd vs baseline=$baseline_fd)"

# 4. Poll up to 10s (bound is 2s + KCP linger/poll slack) for server fds
#    to return to baseline while the client STILL holds its ends open.
after_fd="$peak_fd"
for _ in $(seq 1 20); do
    sleep 0.5
    after_fd="$(exec_s sh -c "ls /proc/$SRV_PID/fd | wc -l" | tr -d '[:space:]')"
    if [ "$after_fd" -le $((baseline_fd + 2)) ]; then
        break
    fi
done

stuck_states="$(exec_s sh -c "ss -Htanp | grep 'pid=$SRV_PID,' | awk '{print \$1}' | grep -E '^(CLOSE-WAIT|FIN-WAIT-2)\$' | wc -l" | tr -d '[:space:]')"

if [ "$after_fd" -gt $((baseline_fd + 2)) ] || [ "$stuck_states" -ne 0 ]; then
    diag="$(exec_s sh -c "ss -Htanp | grep 'pid=$SRV_PID,' | awk '{print \$1}' | sort | uniq -c" 2>/dev/null || true)"
    fail "half-closed relays leaked on server ($PROTO): baseline_fd=$baseline_fd peak_fd=$peak_fd after_fd=$after_fd stuck_close_or_fin2=$stuck_states states=[$diag]"
fi
pass "server fds returned to baseline ($after_fd <= $((baseline_fd + 2))) and 0 stuck CLOSE-WAIT/FIN-WAIT-2 sockets"

# 5. Observability: server log must record the forced half-close teardown.
srv_log="$(exec_s cat /tmp/server-reg31.log 2>/dev/null || true)"
assert_contains "$srv_log" "forced half-close teardown" "forced half-close teardown logged on server"

# 6. No collateral damage: a healthy full-duplex relay that stays idle
#    for >2x half_close_timeout (5s vs 2s) must still carry traffic in
#    both directions afterwards.
IDLE_WAIT=$((HALF_CLOSE_SECS * 2 + 1))
exec_c python3 -c "
import socket, time

def recv_exact(s, n):
    buf = b''
    while len(buf) < n:
        c = s.recv(n - len(buf))
        if not c:
            raise RuntimeError('eof')
        buf += c
    return buf

s = socket.create_connection(('127.0.0.1', $SOCKS_PORT), timeout=10)
s.sendall(b'\x05\x01\x00')
assert recv_exact(s, 2) == b'\x05\x00'
host = b'origin'
s.sendall(b'\x05\x01\x00\x03' + bytes([len(host)]) + host + (19033).to_bytes(2, 'big'))
hdr = recv_exact(s, 4)
assert hdr[1] == 0, hdr
atyp = hdr[3]
if atyp == 1:
    recv_exact(s, 6)
elif atyp == 3:
    ln = recv_exact(s, 1)[0]
    recv_exact(s, ln + 2)
elif atyp == 4:
    recv_exact(s, 18)
s.sendall(b'ping-before')
assert recv_exact(s, 11) == b'ping-before'
time.sleep($IDLE_WAIT)
s.sendall(b'pong-after!')
got = recv_exact(s, 11)
assert got == b'pong-after!', f'expected echo after idle, got {got!r}'
s.close()
" || fail "healthy full-duplex relay died during ${IDLE_WAIT}s idle (> ${HALF_CLOSE_SECS}s half_close_timeout)"
pass "healthy full-duplex relay survived ${IDLE_WAIT}s idle (> ${HALF_CLOSE_SECS}s half_close_timeout) and carried bidirectional traffic"
