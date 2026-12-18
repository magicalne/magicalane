# suites: regression
# transports: any
# regression: 9dc12d2 - the server's TCP connect to a destination had no
# bound of its own (the kernel's SYN retry budget is ~2 minutes). A
# silently blackholed destination therefore held the relay open — and the
# client's relay-open handshake with it — for minutes; the production
# server carried ~50 such zombie relay opens at a time for one LAN
# client's unreachable endpoint. The server now gives up after 10 s and reports
# the destination as unreachable; the tunnel connection must not be
# affected.
source "$TESTS_DIR/helpers.sh"

BLACKHOLE=203.0.113.1   # TEST-NET-3, dropped only inside the server container
exec_s iptables -I OUTPUT -d "$BLACKHOLE" -j DROP || fail "could not install blackhole rule in server"
trap 'exec_s iptables -D OUTPUT -d "$BLACKHOLE" -j DROP >/dev/null 2>&1' EXIT

start=$(date +%s)
if exec_c curl -fsS --max-time 60 --socks5-hostname "$SOCKS" "http://$BLACKHOLE:80/" >/dev/null 2>&1; then
    fail "silently blackholed destination unexpectedly succeeded"
fi
elapsed=$(( $(date +%s) - start ))
[ "$elapsed" -le 12 ] || fail "silently blackholed destination took ${elapsed}s (want <= 12 s: server-side connect bound is 10 s; the client-side fallbacks are 15 s kcp / 20 s quic)"
pass "silently blackholed destination fails in ${elapsed}s (server-side connect bound 10 s)"

# The failure belongs to the destination, not to the tunnel: the next relay
# goes through immediately on the same connection.
t0=$(date +%s%N)
curl_socks http://testsvc:8080/id >/dev/null || fail "tunnel broken after blackholed destination"
pass "tunnel still healthy right after ($(( ($(date +%s%N) - t0) / 1000000 )) ms)"
