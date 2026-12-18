# suites: regression
# transports: quic
# regression: 9dc12d2 - the shared QUIC connection ran on quinn's stock
# liveness settings (30 s idle timeout, no keep-alive), which tear it down
# whenever no packet is *received* for 30 s — even though both peers are
# fine and a tunneled request is merely waiting on a slow origin (LLM
# prefill, hung connect). Every tunneled TCP flow on the connection dies
# with it; on the production gateway that was ~175 teardowns/hour, each
# one severing whatever was in flight ("other side closed" in the API
# client). This pins a tunneled request surviving a silent wait longer
# than the stock timeout.
source "$TESTS_DIR/helpers.sh"

DELAY=45   # > quinn's stock 30 s idle timeout
BYTES=300000

exec_c sh -c "head -c $BYTES /dev/urandom > /tmp/slow-body.bin"
out="$(exec_c sh -c "curl -fsS --max-time 120 --socks5-hostname $SOCKS \
    -X POST --data-binary @/tmp/slow-body.bin -H 'Content-Type: application/json' \
    'http://testsvc:8080/slow?delay=$DELAY'" 2>&1)" \
    || fail "tunneled request died during a ${DELAY}s silent origin wait: $out"
assert_contains "$out" "$BYTES bytes after ${DELAY}s" "large request survives a ${DELAY}s silent wait"
pass "tunneled request survived a ${DELAY}s silent wait (stock quinn idle timeout: 30s)"

# The connection must still be usable right after the wait, without a
# reconnect-shaped hiccup: a small follow-up goes through immediately.
curl_socks http://testsvc:8080/id >/dev/null || fail "follow-up request after the long wait failed"
pass "connection still carries traffic right after the long wait"
