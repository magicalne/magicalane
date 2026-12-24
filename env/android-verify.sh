#!/usr/bin/env bash
set -euo pipefail

# End-to-end virtual verification lab for the Magicalane Android client.
# Tests:
#   1. Compose UI instrumentation tests (connectedDebugAndroidTest)
#   2. Config sync via real `magicalane --share` (magicalane://fetch?url=...)
#   3. VPN Mode + QUIC tunnel to private --internal backend origin
#   4. Split routing (direct rule bypasses tunnel; proxy rule traverses tunnel)
#   5. Fake-IP DNS (198.18.x.x)
#   6. Simultaneous built-in Tailscale (tsnet) + Headscale + Go test peer
#      (100.64.x.y AND testpeer.lab.ts.net MagicDNS) inside active Magicalane VPN
#   7. Local Proxy Mode (SOCKS5 127.0.0.1:1080 without VPN)
#   8. Disconnect/reconnect stability + logcat crash/panic scan
#   9. Screenshots saved to env/android-verify-out/screens/ for visual audit

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SDK="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/Android/Sdk}}"
NDK="${ANDROID_NDK_HOME:-$(ls -1d "$SDK"/ndk/* 2>/dev/null | sort -V | tail -n 1)}"
ADB="$SDK/platform-tools/adb"
EMULATOR="$SDK/emulator/emulator"
AVD="${AVD_NAME:-magicalane_test}"
EMU_PORT="${EMU_PORT:-5560}"
SERIAL="emulator-$EMU_PORT"
PKG="com.magicalane.android"

HOST_IP="${HOST_IP:-$(ip -4 route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}' | head -n1)}"
OUT="$ROOT_DIR/env/android-verify-out"
SCREENS="$OUT/screens"
NET_NAME="mgl-android-backend"
FRONT_NET="mgl-android-front"
ORIGIN_CTR="mgl-android-origin"
SERVER_CTR="mgl-android-server"
HS_CTR="mgl-android-headscale"
ENGINE="${CONTAINER_ENGINE:-podman}"
APK_PATH="${APK_PATH:-$ROOT_DIR/android/app/build/outputs/apk/debug/app-debug.apk}"
SKIP_UI_TEST="${SKIP_UI_TEST:-0}"

SHARE_PID=""
DIRECT_PID=""
PEER_PID=""
EMU_PID=""

cleanup() {
  echo "=== Cleaning up Android virtual lab ==="
  [[ -n "$SHARE_PID" ]] && kill "$SHARE_PID" >/dev/null 2>&1 || true
  [[ -n "$DIRECT_PID" ]] && kill "$DIRECT_PID" >/dev/null 2>&1 || true
  [[ -n "$PEER_PID" ]] && kill "$PEER_PID" >/dev/null 2>&1 || true
  if [[ -n "$EMU_PID" ]]; then
    "$ADB" -s "$SERIAL" emu kill >/dev/null 2>&1 || true
    sleep 2
    kill "$EMU_PID" >/dev/null 2>&1 || true
    wait "$EMU_PID" >/dev/null 2>&1 || true
  fi
  "$ENGINE" rm -f "$SERVER_CTR" "$ORIGIN_CTR" "$HS_CTR" >/dev/null 2>&1 || true
  "$ENGINE" network rm "$NET_NAME" "$FRONT_NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  if [[ -n "$EMU_PID" ]]; then
    echo "=== logcat crash buffer ===" >&2
    "$ADB" -s "$SERIAL" logcat -d -b crash >&2 || true
    echo "=== logcat tail ===" >&2
    "$ADB" -s "$SERIAL" logcat -d -t 80 >&2 || true
  fi
  exit 1
}
pass() { echo "PASS: $*"; }

hide_kb() {
  if "$ADB" -s "$SERIAL" shell dumpsys input_method 2>/dev/null | grep -q "mInputShown=true"; then
    "$ADB" -s "$SERIAL" shell input keyevent 4
    sleep 0.5
  fi
}

# Dump UI XML and tap node whose text or content-desc matches $1.
# Pass "--bottom" as $2 to pick the lowest matching node (e.g. NavigationBar tabs).
ui_tap() {
  local match="$1"
  local pick="${2:-first}"
  local xml="$OUT/ui.xml"
  local coords=""
  for _ in $(seq 1 10); do
    rm -f "$xml"
    "$ADB" -s "$SERIAL" shell "rm -f /sdcard/ui.xml && uiautomator dump /sdcard/ui.xml" >/dev/null 2>&1 || { sleep 0.5; continue; }
    "$ADB" -s "$SERIAL" pull /sdcard/ui.xml "$xml" >/dev/null 2>&1 || continue
    coords="$(python3 - "$xml" "$match" "$pick" <<'PY'
import re, sys, xml.etree.ElementTree as ET
tree = ET.parse(sys.argv[1])
needle = sys.argv[2]
pick = sys.argv[3]
exact = []
partial = []
for node in tree.iter("node"):
    txt = node.attrib.get("text", "")
    desc = node.attrib.get("content-desc", "")
    b = node.attrib.get("bounds", "")
    m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", b)
    if not m:
        continue
    x = (int(m.group(1)) + int(m.group(3))) // 2
    y = (int(m.group(2)) + int(m.group(4))) // 2
    if txt == needle or desc == needle:
        exact.append((y, x))
    elif needle in txt or needle in desc:
        partial.append((y, x))
cands = exact if exact else partial
if not cands:
    sys.exit(1)
if pick == "bottom":
    y, x = max(cands, key=lambda p: p[0])
else:
    y, x = cands[0]
print(f"{x} {y}")
PY
)" && break
    sleep 1
  done
  [[ -n "${coords:-}" ]] || fail "UI element not found: $match"
  echo "  ui_tap '$match' ($pick) -> $coords"
  "$ADB" -s "$SERIAL" shell input tap $coords
  sleep 1
}

ui_wait_text() {
  local match="$1"
  local tries="${2:-20}"
  local xml="$OUT/ui.xml"
  for _ in $(seq 1 "$tries"); do
    rm -f "$xml"
    "$ADB" -s "$SERIAL" shell "rm -f /sdcard/ui.xml && uiautomator dump /sdcard/ui.xml" >/dev/null 2>&1 || { sleep 0.5; continue; }
    "$ADB" -s "$SERIAL" pull /sdcard/ui.xml "$xml" >/dev/null 2>&1 || continue
    if [[ -f "$xml" ]] && grep -q "$match" "$xml"; then
      return 0
    fi
    sleep 1
  done
  return 1
}

snap() {
  local name="$1"
  "$ADB" -s "$SERIAL" exec-out screencap -p > "$SCREENS/${name}.png"
  echo "  screenshot: $SCREENS/${name}.png"
}

echo "=== Preparing workspace (HOST_IP=$HOST_IP) ==="
rm -rf "$OUT"
mkdir -p "$OUT/certs" "$OUT/headscale/data" "$OUT/peer" "$SCREENS"

# 1. Generate test CA + server cert
openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
  -keyout "$OUT/certs/ca.key" -out "$OUT/certs/ca.pem" \
  -subj "/CN=Magicalane Android Lab CA" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes \
  -keyout "$OUT/certs/server.key" -out "$OUT/certs/server.csr" \
  -subj "/CN=$HOST_IP" >/dev/null 2>&1
printf 'subjectAltName=IP:%s,IP:10.0.2.2,IP:127.0.0.1,DNS:localhost\n' "$HOST_IP" > "$OUT/certs/ext.cnf"
openssl x509 -req -in "$OUT/certs/server.csr" -CA "$OUT/certs/ca.pem" -CAkey "$OUT/certs/ca.key" \
  -CAcreateserial -out "$OUT/certs/server.pem" -days 30 -extfile "$OUT/certs/ext.cnf" >/dev/null 2>&1

# 2. Build native Android probe helper (runs as UID shell -> goes through VPN)
echo "=== Compiling mgl-probe helper for Android x86_64 ==="
"$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/x86_64-linux-android26-clang" \
  -O2 -Wall -o "$OUT/mgl-probe" "$ROOT_DIR/env/android-probe.c"

# 3. Ensure magicalane desktop release binary exists
MGL_BIN="$ROOT_DIR/target/release/magicalane"
if [[ ! -x "$MGL_BIN" ]]; then
  echo "=== Building release magicalane binary ==="
  cargo build --release --features tun-mode --manifest-path "$ROOT_DIR/Cargo.toml"
fi

# 4. Private backend network + origin (unreachable directly from emulator!)
echo "=== Starting private backend + magicalane QUIC server ==="
"$ENGINE" rm -f "$SERVER_CTR" "$ORIGIN_CTR" "$HS_CTR" >/dev/null 2>&1 || true
"$ENGINE" network rm "$NET_NAME" "$FRONT_NET" >/dev/null 2>&1 || true
"$ENGINE" network create "$FRONT_NET" >/dev/null
"$ENGINE" network create --internal --subnet 10.99.0.0/24 "$NET_NAME" >/dev/null

cat > "$OUT/origin.py" <<'PY'
from http.server import BaseHTTPRequestHandler, HTTPServer
import sys
body = sys.argv[2].encode()
port = int(sys.argv[1])
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args): pass
HTTPServer(("0.0.0.0", port), H).serve_forever()
PY

"$ENGINE" run -d --name "$ORIGIN_CTR" --network "$NET_NAME" --ip 10.99.0.10 \
  -v "$OUT/origin.py:/origin.py:ro,Z" \
  localhost/magicalane:env python3 /origin.py 8080 "MAGICALANE_ANDROID_TUNNEL_OK" >/dev/null

cat > "$OUT/server.toml" <<EOF
password = "lab-android-password"
bandwidth = 65536
verbose = true
kind = { Server = { port = 14433, ca = "/certs/server.pem", key = "/certs/server.key", protocol = "quic" } }
EOF

# Server container gets front bridge (for published 14433/udp+tcp) + internal backend net
"$ENGINE" run -d --name "$SERVER_CTR" --network "$FRONT_NET" \
  -p 14433:14433/udp -p 14433:14433/tcp \
  -v "$MGL_BIN:/usr/local/bin/magicalane:ro,Z" \
  -v "$OUT/server.toml:/server.toml:ro,Z" \
  -v "$OUT/certs:/certs:ro,Z" \
  localhost/magicalane:env magicalane --config /server.toml >/dev/null
"$ENGINE" network connect "$NET_NAME" "$SERVER_CTR" >/dev/null

# 5. Direct HTTP origin on HOST_IP:18091
python3 "$OUT/origin.py" 18091 "DIRECT_ORIGIN_OK" &
DIRECT_PID=$!

# 6. Headscale + Go tsnet test peer
echo "=== Starting local Headscale & tsnet peer ==="
cat > "$OUT/headscale/config.yaml" <<EOF
server_url: http://${HOST_IP}:18080
listen_addr: 0.0.0.0:18080
metrics_listen_addr: 127.0.0.1:19090
grpc_listen_addr: 127.0.0.1:50443
grpc_allow_insecure: true
noise:
  private_key_path: /var/lib/headscale/noise_private.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
  allocation: sequential
derp:
  server:
    enabled: true
    region_id: 999
    region_code: "lab"
    region_name: "Lab DERP"
    stun_listen_addr: "0.0.0.0:3478"
    private_key_path: /var/lib/headscale/derp_server_private.key
    automatically_add_embedded_derp_region: true
    ipv4: ${HOST_IP}
  urls: []
  auto_update_enabled: false
database:
  type: sqlite
  sqlite:
    path: /var/lib/headscale/db.sqlite
dns:
  magic_dns: true
  base_domain: lab.ts.net
  nameservers:
    global: []
log:
  level: info
EOF

"$ENGINE" run -d --name "$HS_CTR" --network host \
  -v "$OUT/headscale/config.yaml:/etc/headscale/config.yaml:ro,Z" \
  -v "$OUT/headscale/data:/var/lib/headscale:Z" \
  docker.io/headscale/headscale:0.23.0 serve >/dev/null

HS_READY=0
for _ in $(seq 1 30); do
  if curl -sf "http://127.0.0.1:18080/health" >/dev/null 2>&1 || "$ENGINE" exec "$HS_CTR" headscale users list >/dev/null 2>&1; then
    HS_READY=1
    break
  fi
  sleep 1
done
[[ "$HS_READY" -eq 1 ]] || { "$ENGINE" logs "$HS_CTR"; fail "Headscale failed to start"; }

"$ENGINE" exec "$HS_CTR" headscale users create lab >/dev/null
AUTH_KEY_RAW="$("$ENGINE" exec "$HS_CTR" headscale preauthkeys create --user lab --reusable --expiration 1h -o json 2>/dev/null)"
AUTH_KEY="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d.get("key",""))' "$AUTH_KEY_RAW")"
[[ -n "$AUTH_KEY" ]] || { echo "Raw preauthkey output: $AUTH_KEY_RAW"; fail "Failed to generate Headscale pre-auth key"; }
echo "Headscale ready (pre-auth key len=${#AUTH_KEY})"

# Build & run Go tsnet test peer
echo "=== Building & starting Go tsnet test peer ==="
(cd "$ROOT_DIR/android/tailscale" && go build -o "$OUT/ts-peer" "$ROOT_DIR/env/android-ts-peer/main.go")
"$OUT/ts-peer" \
  -state-dir "$OUT/peer" \
  -hostname testpeer \
  -control-url "http://${HOST_IP}:18080" \
  -auth-key "$AUTH_KEY" \
  -listen :8080 \
  -ready-file "$OUT/peer.ready" > "$OUT/peer.log" 2>&1 &
PEER_PID=$!

for _ in $(seq 1 45); do
  if [[ -s "$OUT/peer.ready" ]]; then break; fi
  sleep 1
done
[[ -s "$OUT/peer.ready" ]] || { cat "$OUT/peer.log"; fail "tsnet test peer did not come up"; }
PEER_IP="$(awk '{print $1}' "$OUT/peer.ready")"
PEER_DNS="$(awk '{print $2}' "$OUT/peer.ready" | sed 's/\.$//')"
pass "tsnet test peer online: $PEER_IP ($PEER_DNS)"

# 7. Prepare desktop client config & start `magicalane --share`
cat > "$OUT/client-phone.toml" <<EOF
password = "lab-android-password"
bandwidth = 65536
verbose = true
kind = { Client = { proxy = { host = "${HOST_IP}", port = 14433, ca_path = "${OUT}/certs/ca.pem", protocol = "quic" }, socks5_port = 1080, tproxy = { mode = "tun", tcp_port = 0, udp_port = 0, dns_port = 0, dns_mode = "fakeip" }, routing = { default = "proxy", aaaa = "auto", fakeip_filter = ["stun.*.*", "*.ntp.org", "localhost"], rule = [ { ip_cidr = ["${HOST_IP}/32"], action = "direct" } ] } } }

[tuning.quic]
congestion = "bbr"
idle_timeout = 60
keep_alive = 15
EOF

"$MGL_BIN" --config "$OUT/client-phone.toml" --share > "$OUT/share.log" 2>&1 &
SHARE_PID=$!
for _ in $(seq 1 20); do
  if grep -q "Primary URL:" "$OUT/share.log"; then break; fi
  sleep 0.5
done
SHARE_URL="$(grep -m1 "Primary URL:" "$OUT/share.log" | awk '{print $3}')"
[[ -n "$SHARE_URL" ]] || { cat "$OUT/share.log"; fail "magicalane --share did not print URL"; }
echo "Share URL: $SHARE_URL"

# Also test `--export` produces valid .mgl
"$MGL_BIN" --config "$OUT/client-phone.toml" --export "$OUT/exported.mgl"
[[ -s "$OUT/exported.mgl" ]] || fail "--export produced empty file"
pass "magicalane --export produced $(stat -c%s "$OUT/exported.mgl") byte .mgl bundle"

# 8. Boot KVM Android 15 emulator
echo "=== Booting KVM Android 15 emulator ($AVD) ==="
"$EMULATOR" -avd "$AVD" -port "$EMU_PORT" -no-window -no-audio -gpu swiftshader_indirect -no-boot-anim -no-snapshot-save > "$OUT/emulator.log" 2>&1 &
EMU_PID=$!
"$ADB" -s "$SERIAL" wait-for-device
for _ in $(seq 1 120); do
  BOOT="$("$ADB" -s "$SERIAL" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')"
  if [[ "$BOOT" = "1" ]]; then break; fi
  sleep 1
done
[[ "${BOOT:-0}" = "1" ]] || { tail -n 30 "$OUT/emulator.log"; fail "Emulator boot timeout"; }
"$ADB" -s "$SERIAL" shell settings put global window_animation_scale 0
"$ADB" -s "$SERIAL" shell settings put global transition_animation_scale 0
"$ADB" -s "$SERIAL" shell settings put global animator_duration_scale 0
"$ADB" -s "$SERIAL" shell input keyevent 82 >/dev/null 2>&1 || true
pass "Emulator booted (Android $("$ADB" -s "$SERIAL" shell getprop ro.build.version.release | tr -d '\r'))"

# Clear logcat & install APK + probe helper (uninstall first so debug<->release signing switches work)
"$ADB" -s "$SERIAL" logcat -c
"$ADB" -s "$SERIAL" uninstall "$PKG" >/dev/null 2>&1 || true
"$ADB" -s "$SERIAL" install -r -g "$APK_PATH" >/dev/null
"$ADB" -s "$SERIAL" shell pm clear "$PKG" >/dev/null
"$ADB" -s "$SERIAL" shell pm grant "$PKG" android.permission.POST_NOTIFICATIONS >/dev/null 2>&1 || true
"$ADB" -s "$SERIAL" push "$OUT/mgl-probe" /data/local/tmp/mgl-probe >/dev/null
"$ADB" -s "$SERIAL" shell chmod +x /data/local/tmp/mgl-probe
"$ADB" -s "$SERIAL" shell appops set "$PKG" ACTIVATE_VPN allow

# Optional: run Compose instrumentation tests
if [[ "$SKIP_UI_TEST" -eq 0 ]]; then
  echo "=== Running Compose UI instrumentation test ==="
  (
    export ANDROID_SERIAL="$SERIAL"
    export ANDROID_SDK_ROOT="$SDK"
    export ANDROID_HOME="$SDK"
    cd "$ROOT_DIR/android"
    ./gradlew :app:connectedDebugAndroidTest --no-daemon
  )
  pass "connectedDebugAndroidTest passed"
  # Reinstall APK cleanly (androidTest runner may have cleared state)
  "$ADB" -s "$SERIAL" install -r -g "$APK_PATH" >/dev/null
  "$ADB" -s "$SERIAL" shell pm clear "$PKG" >/dev/null
  "$ADB" -s "$SERIAL" shell pm grant "$PKG" android.permission.POST_NOTIFICATIONS >/dev/null 2>&1 || true
  "$ADB" -s "$SERIAL" shell appops set "$PKG" ACTIVATE_VPN allow
fi

# 9. Screenshot launcher icon on home screen
"$ADB" -s "$SERIAL" shell input keyevent 3
sleep 1
snap "01-launcher"

# 10. Open app (Home disconnected screenshot)
"$ADB" -s "$SERIAL" shell am start -n "$PKG/.MainActivity" >/dev/null
ui_wait_text "Magicalane" 20 || fail "App did not render Home screen"
sleep 2
snap "02-home-disconnected"

# 11. Test Config Sync via `magicalane --share` deep link (with confirmation dialog)!
echo "=== Testing Config Sync via magicalane://fetch deep link ==="
"$ADB" -s "$SERIAL" shell am start -a android.intent.action.VIEW -d "magicalane://fetch?url=${SHARE_URL}" >/dev/null
ui_wait_text "Import from link?" 15 || fail "Deep-link confirmation dialog did not appear"
ui_tap "Import"
sleep 3
# Navigate to Profiles tab, assert imported profile is visible, & capture screenshot
ui_tap "Profiles" --bottom
ui_wait_text "client-phone" 15 || fail "Profile 'client-phone' not visible on Profiles tab after --share deep link"
if "$ADB" -s "$SERIAL" shell run-as "$PKG" true >/dev/null 2>&1; then
  PROFILES_JSON="$("$ADB" -s "$SERIAL" shell run-as "$PKG" cat files/profiles.json 2>/dev/null || true)"
  echo "$PROFILES_JSON" | grep -q "client-phone" || fail "Profile not persisted in profiles.json via --share deep link: $PROFILES_JSON"
fi
pass "Config sync via magicalane --share imported profile + bundled CA"
sleep 1
snap "03-profiles"

# 12. Return to Home, connect VPN, verify tunnel + split routing + FakeIP DNS
ui_tap "Home" --bottom
sleep 1
ui_tap "Connect"
# If system VPN dialog pops up despite appops, tap OK
if ui_wait_text "Connection request" 4; then
  ui_tap "OK"
fi
ui_wait_text "Connected" 20 || { "$ADB" -s "$SERIAL" logcat -d -t 80; fail "VPN did not reach Connected state"; }
sleep 2
snap "04-home-connected"

echo "=== Verifying private origin through VPN -> QUIC tunnel ==="
TUN_OUT="$("$ADB" -s "$SERIAL" shell /data/local/tmp/mgl-probe http 10.99.0.10 8080 / 2>&1 || true)"
echo "$TUN_OUT" | grep -q "MAGICALANE_ANDROID_TUNNEL_OK" || fail "Private origin unreachable via VPN: $TUN_OUT"
pass "VPN -> smoltcp -> QUIC -> private origin OK"

echo "=== Verifying split routing (direct rule -> HOST_IP:18091) ==="
DIR_OUT="$("$ADB" -s "$SERIAL" shell /data/local/tmp/mgl-probe http "$HOST_IP" 18091 / 2>&1 || true)"
echo "$DIR_OUT" | grep -q "DIRECT_ORIGIN_OK" || fail "Direct route failed: $DIR_OUT"
pass "Split-routing direct rule OK"

echo "=== Verifying Fake-IP DNS ==="
FAKE_IP="$("$ADB" -s "$SERIAL" shell /data/local/tmp/mgl-probe dns fakeip-check.example.com 2>&1 | head -n1 | tr -d '\r')"
echo "$FAKE_IP" | grep -qE '^198\.1[89]\.' || fail "Expected 198.18/19.x FakeIP, got: $FAKE_IP"
pass "Fake-IP DNS OK ($FAKE_IP)"

# 13. Simultaneous Tailscale (tsnet) + Headscale inside active VPN
echo "=== Configuring built-in Tailscale (Headscale) while VPN stays ON ==="
ui_tap "Tailscale" --bottom
ui_wait_text "Built-in Tailscale" 10 || fail "Failed to navigate to Tailscale tab"
sleep 1
ui_tap "Advanced (Pre-Auth Key / Headscale)"
sleep 1
"$ADB" -s "$SERIAL" shell input swipe 540 1800 540 600 300
sleep 0.5
# Fill Pre-Auth Key and Custom Control URL
ui_tap "Pre-Auth Key (optional)"
"$ADB" -s "$SERIAL" shell input text "$AUTH_KEY"
hide_kb
sleep 0.5
ui_tap "Custom Control URL (Headscale)"
"$ADB" -s "$SERIAL" shell input text "http://${HOST_IP}:18080"
hide_kb
sleep 0.5
"$ADB" -s "$SERIAL" shell input swipe 540 600 540 1900 300
sleep 0.5
ui_tap "Connect Tailnet"
if ui_wait_text "Running" 45; then
  pass "Built-in Tailscale tsnet reached Running state inside active VPN"
else
  snap "05-tailscale-debug"
  "$ADB" -s "$SERIAL" logcat -d -t 80
  fail "Tailscale did not reach Running state"
fi
sleep 2
snap "05-tailscale-connected"

echo "=== Verifying MagicDNS & Tailnet IP while Magicalane tunnel stays active ==="
TS_IP_DNS="$("$ADB" -s "$SERIAL" shell /data/local/tmp/mgl-probe dns "${PEER_DNS}" 2>&1 | head -n1 | tr -d '\r')"
echo "MagicDNS ${PEER_DNS} -> ${TS_IP_DNS}"
echo "$TS_IP_DNS" | grep -q "^${PEER_IP}$" || fail "Expected MagicDNS $PEER_IP, got: $TS_IP_DNS"
pass "MagicDNS bypassed FakeIP and returned real Tailscale IP ($TS_IP_DNS)"

TS_HTTP_IP=""
for attempt in 1 2 3; do
  TS_HTTP_IP="$("$ADB" -s "$SERIAL" shell /data/local/tmp/mgl-probe http "$PEER_IP" 8080 / 2>&1 || true)"
  if echo "$TS_HTTP_IP" | grep -q "TAILNET_PEER_OK"; then
    break
  fi
  echo "  attempt $attempt to reach $PEER_IP failed: $TS_HTTP_IP"
  sleep 2
done
if ! echo "$TS_HTTP_IP" | grep -q "TAILNET_PEER_OK"; then
  echo "=== logcat tail ==="
  "$ADB" -s "$SERIAL" logcat -d -t 60 || true
  echo "=== peer.log tail ==="
  strings "$OUT/peer.log" | tail -n 30 || true
  fail "Tailnet peer IP HTTP failed: $TS_HTTP_IP"
fi
pass "Tailnet peer reachable by 100.64.x.y IP inside VPN"

TS_HTTP_DNS="$("$ADB" -s "$SERIAL" shell /data/local/tmp/mgl-probe http "$PEER_DNS" 8080 / 2>&1 || true)"
echo "$TS_HTTP_DNS" | grep -q "TAILNET_PEER_OK" || fail "Tailnet peer MagicDNS HTTP failed: $TS_HTTP_DNS"
pass "Tailnet peer reachable by MagicDNS inside VPN"

TUN_STILL_OK="$("$ADB" -s "$SERIAL" shell /data/local/tmp/mgl-probe http 10.99.0.10 8080 / 2>&1 || true)"
echo "$TUN_STILL_OK" | grep -q "MAGICALANE_ANDROID_TUNNEL_OK" || fail "Magicalane tunnel broke while Tailscale was active: $TUN_STILL_OK"
pass "SIMULTANEOUS Tailscale + Magicalane VPN verified!"

# 14. Settings & Logs screenshots
ui_tap "Settings" --bottom
sleep 1
snap "06-settings"
"$ADB" -s "$SERIAL" shell input swipe 540 1700 540 500 300
sleep 0.5
ui_tap "Logs & Events"
sleep 1
snap "07-logs"
ui_tap "Back"
ui_wait_text "Diagnostics" 10 || fail "Failed to return from Logs to Settings"

# 15. Disconnect & test Local Proxy mode
ui_tap "Home" --bottom
ui_wait_text "Connected" 10 || fail "Failed to return to Home screen while Connected"
ui_tap "Disconnect"
ui_wait_text "Disconnected" 15 || fail "VPN failed to disconnect cleanly"
pass "VPN disconnected cleanly"

ui_tap "Local Proxy"
sleep 0.5
ui_tap "Connect"
ui_wait_text "Connected" 15 || fail "Local Proxy failed to start"
PROXY_OUT="$("$ADB" -s "$SERIAL" shell /data/local/tmp/mgl-probe socks5 127.0.0.1 1080 10.99.0.10 8080 / 2>&1 || true)"
echo "$PROXY_OUT" | grep -q "MAGICALANE_ANDROID_TUNNEL_OK" || fail "Local Proxy SOCKS5 failed: $PROXY_OUT"
pass "Local Proxy mode SOCKS5 -> QUIC -> private origin OK"
ui_tap "Disconnect"
ui_wait_text "Disconnected" 15 || fail "Local Proxy failed to stop"

# 16. Logcat crash / panic audit
echo "=== Scanning logcat for crashes or panics ==="
CRASH_LOG="$("$ADB" -s "$SERIAL" logcat -d | grep -E "FATAL EXCEPTION|AndroidRuntime.*FATAL|Fatal signal|panicked at|panic:" || true)"
if [[ -n "$CRASH_LOG" ]]; then
  echo "$CRASH_LOG"
  fail "Found crash or panic in logcat!"
fi
pass "Zero crashes or panics in logcat!"

echo ""
echo "============================================"
echo "ALL ANDROID E2E VERIFICATION CHECKS PASSED!"
echo "Screenshots: $SCREENS"
echo "============================================"
