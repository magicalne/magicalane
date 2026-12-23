# suites: regression multi
# transports: quic kcp
# regression: socks5-routing-rules - socks5::server::Server previously
# received raw ProxyPool without RoutingEngine, so explicit SOCKS5 and
# HTTP proxy clients bypassed routing.rule and always dialed the pool
# default instead of honoring named server/group and direct rules.
source "$TESTS_DIR/helpers.sh"
MULTI_CFG="/etc/magicalane/client-ws-multi.toml"
FAKEIP_CFG="/etc/magicalane/client-ws-fakeip.toml"

ALT_PEER="$($CE exec magicalane-server2 sh -c 'curl -s --max-time 3 http://testsvc:8080/peer')"
DEF_PEER="$($CE exec magicalane-server sh -c 'curl -s --max-time 3 http://testsvc:8080/peer')"
[ -n "$ALT_PEER" ] || fail "server2 cannot reach testsvc (env problem)"
[ -n "$DEF_PEER" ] || fail "server1 cannot reach testsvc (env problem)"
[ "$ALT_PEER" != "$DEF_PEER" ] || fail "server1 and server2 reported same peer ($ALT_PEER)"

# --- 1. Named server rule via SOCKS5 + HTTP proxy (client-ws-multi:
#        socks5_port=1086, testsvc -> alt=server2, origin -> default=server1).
ws_stop >/dev/null 2>&1 || true
ws_start_cfg "$MULTI_CFG" 7903
wait_container_port magicalane-client 1086

socks_peer="$(exec_c curl -fsS --max-time 15 --socks5-hostname 127.0.0.1:1086 http://testsvc:8080/peer | tr -d '\r\n')"
assert_eq "$socks_peer" "$ALT_PEER" "socks5h: testsvc routed to alt (server2) by domain rule"

http_peer="$(exec_c curl -fsS --max-time 15 -x http://127.0.0.1:1086 http://testsvc:8080/peer | tr -d '\r\n')"
assert_eq "$http_peer" "$ALT_PEER" "http proxy: testsvc routed to alt (server2) by domain rule"

socks_origin="$(exec_c curl -fsS --max-time 15 --socks5-hostname 127.0.0.1:1086 http://origin/fixtures/hello.txt | tr -d '\r\n')"
assert_eq "$socks_origin" "magicalane-test-fixture-hello" "socks5h: unmatched origin still uses default target"

ws_stop

# --- 2. Direct rule via SOCKS5 + HTTP proxy (client-ws-fakeip:
#        socks5_port=1082, origin -> direct => origin sees CLIENT_NET_IP).
CLIENT_NET_IP="$($CE inspect magicalane-client --format '{{(index .NetworkSettings.Networks "magicalane-net").IPAddress}}')"
[ -n "$CLIENT_NET_IP" ] || fail "no client net ip"

ws_start_cfg "$FAKEIP_CFG" 7897
wait_container_port magicalane-client 1082

exec_c curl -fsS --max-time 15 --socks5-hostname 127.0.0.1:1082 "http://origin/fixtures/hostname?via=socks5-direct-reg" >/dev/null \
    || fail "socks5h direct fetch of origin failed"
exec_c curl -fsS --max-time 15 -x http://127.0.0.1:1082 "http://origin/fixtures/hostname?via=http-direct-reg" >/dev/null \
    || fail "http proxy direct fetch of origin failed"

ws_stop

for tag in socks5-direct-reg http-direct-reg; do
    logline="$($CE logs --since 2m magicalane-origin 2>&1 | grep "GET /fixtures/hostname?via=$tag" | tail -1)"
    peer="$(echo "$logline" | grep -oE '::ffff:([0-9]+\.){3}[0-9]+' | sed 's/::ffff://')"
    [ -n "$peer" ] || peer="$(echo "$logline" | grep -oE '^([0-9]+\.){3}[0-9]+')"
    [ -n "$peer" ] || fail "no origin access-log entry for $tag"
    assert_eq "$peer" "$CLIENT_NET_IP" "$tag: origin saw CLIENT ip (direct rule honored)"
done
