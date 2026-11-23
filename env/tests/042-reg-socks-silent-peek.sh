# suites: regression
# transports: quic kcp
# regression: socks5-accept-wedge - the mixed-port first-byte peek ran
# inline in the socks5 accept loop, so a client that connected and sent
# nothing (browser speculative pre-connect / bare TCP probe) blocked
# peek() forever and every later inbound timed out. Production gateway
# .90 lost its whole SOCKS5 lane this way (accept queue pinned at
# backlog, connections time out instead of refused). A held-open silent
# TCP conn must not block the next real SOCKS5 request.
source "$TESTS_DIR/helpers.sh"

exec_c bash -c 'exec 3<>/dev/tcp/127.0.0.1/1080 && exec sleep 60' >/dev/null 2>&1 &
silent=$!
sleep 1

curl_socks http://testsvc:8080/id >/dev/null || fail "socks5 wedged by a silent (no-first-byte) client"
kill "$silent" 2>/dev/null
wait "$silent" 2>/dev/null
pass "socks5 survives a silent (no-first-byte) client"
