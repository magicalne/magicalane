#!/usr/bin/env bash
set -euo pipefail

# Self-contained regression E2E test proving Android tsNode reaches a private
# Headscale control plane AND embedded DERP peer relay strictly through
# Magicalane's QUIC tunnel proxy on simulated Android 15 cellular interfaces.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ -n "${CONTAINER_ENGINE:-}" ]]; then
  ENGINE="$CONTAINER_ENGINE"
elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  ENGINE="docker"
elif command -v podman >/dev/null 2>&1; then
  ENGINE="podman"
else
  echo "Neither docker nor podman is available" >&2
  exit 1
fi

MOUNT_RO=":ro"
MOUNT_RW=""
if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled 2>/dev/null; then
  MOUNT_RO=":ro,Z"
  MOUNT_RW=":Z"
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/mgl-hs-e2e.XXXXXX")"
NET_FRONT="mgl-hs-front"
NET_BACK="mgl-hs-backend"
CTR_HS="mgl-hs-headscale"
CTR_SRV="mgl-hs-server"
CTR_PEER="mgl-hs-peer"
CLIENT_PID=""
HS_IMAGE="docker.io/headscale/headscale:0.23.0"
BASE_IMAGE="docker.io/library/debian:bookworm-slim"

cleanup() {
  local rc=$?
  set +e
  if [[ "$rc" -ne 0 ]]; then
    echo "=== E2E FAILED (rc=$rc) — dumping logs ===" >&2
    [[ -f "$WORK/client.log" ]] && { echo "--- client.log ---" >&2; tail -n 60 "$WORK/client.log" >&2; }
    "$ENGINE" logs "$CTR_SRV" 2>&1 | tail -n 60 >&2 || true
    "$ENGINE" logs "$CTR_HS" 2>&1 | tail -n 60 >&2 || true
    "$ENGINE" logs "$CTR_PEER" 2>&1 | tail -n 60 >&2 || true
  fi
  [[ -n "$CLIENT_PID" ]] && kill "$CLIENT_PID" >/dev/null 2>&1 || true
  "$ENGINE" rm -f "$CTR_PEER" "$CTR_SRV" "$CTR_HS" >/dev/null 2>&1 || true
  "$ENGINE" network rm "$NET_BACK" "$NET_FRONT" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

MGL_BIN="${MGL_BIN:-$ROOT_DIR/target/release/magicalane}"
if [[ ! -x "$MGL_BIN" ]]; then
  echo "=== Building release magicalane binary ==="
  cargo build --release --bin magicalane --manifest-path "$ROOT_DIR/Cargo.toml"
fi

mkdir -p "$WORK/certs" "$WORK/headscale/data" "$WORK/headscale/run" "$WORK/peer"

echo "=== Generating CA, Magicalane server cert, and Headscale TLS cert ==="
openssl req -x509 -newkey rsa:2048 -nodes -days 7 \
  -keyout "$WORK/certs/ca.key" -out "$WORK/certs/ca.pem" \
  -subj "/CN=Magicalane Headscale E2E CA" >/dev/null 2>&1

openssl req -newkey rsa:2048 -nodes \
  -keyout "$WORK/certs/mgl.key" -out "$WORK/certs/mgl.csr" \
  -subj "/CN=localhost" >/dev/null 2>&1
printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\n' > "$WORK/certs/mgl.ext"
openssl x509 -req -in "$WORK/certs/mgl.csr" -CA "$WORK/certs/ca.pem" -CAkey "$WORK/certs/ca.key" \
  -CAcreateserial -out "$WORK/certs/mgl.pem" -days 7 -extfile "$WORK/certs/mgl.ext" >/dev/null 2>&1

openssl req -newkey rsa:2048 -nodes \
  -keyout "$WORK/certs/hs.key" -out "$WORK/certs/hs.csr" \
  -subj "/CN=headscale.lab.internal" >/dev/null 2>&1
printf 'subjectAltName=DNS:headscale.lab.internal,IP:10.98.0.20\n' > "$WORK/certs/hs.ext"
openssl x509 -req -in "$WORK/certs/hs.csr" -CA "$WORK/certs/ca.pem" -CAkey "$WORK/certs/ca.key" \
  -CAcreateserial -out "$WORK/certs/hs.pem" -days 7 -extfile "$WORK/certs/hs.ext" >/dev/null 2>&1
chmod 644 "$WORK/certs/hs.key" "$WORK/certs/hs.pem" "$WORK/certs/ca.pem" "$WORK/certs/mgl.key" "$WORK/certs/mgl.pem"

echo "=== Building static ts-peer binary ==="
(
  cd "$ROOT_DIR/android/tailscale"
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o "$WORK/ts-peer" "$ROOT_DIR/env/android-ts-peer/main.go"
)

echo "=== Creating isolated container networks (engine=$ENGINE) ==="
"$ENGINE" rm -f "$CTR_PEER" "$CTR_SRV" "$CTR_HS" >/dev/null 2>&1 || true
"$ENGINE" network rm "$NET_BACK" "$NET_FRONT" >/dev/null 2>&1 || true
"$ENGINE" network create "$NET_FRONT" >/dev/null
"$ENGINE" network create --internal --subnet 10.98.0.0/24 "$NET_BACK" >/dev/null

cat > "$WORK/headscale/config.yaml" <<EOF
server_url: https://headscale.lab.internal
listen_addr: 0.0.0.0:443
metrics_listen_addr: 127.0.0.1:19090
grpc_listen_addr: 127.0.0.1:50443
grpc_allow_insecure: true
unix_socket: /var/run/headscale/headscale.sock
tls_cert_path: /certs/hs.pem
tls_key_path: /certs/hs.key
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
    ipv4: 10.98.0.20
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

echo "=== Starting internal Headscale HTTPS + embedded DERP ==="
"$ENGINE" run -d --name "$CTR_HS" --network "$NET_BACK" --ip 10.98.0.20 \
  -v "$WORK/headscale/config.yaml:/etc/headscale/config.yaml${MOUNT_RO}" \
  -v "$WORK/headscale/data:/var/lib/headscale${MOUNT_RW}" \
  -v "$WORK/headscale/run:/var/run/headscale${MOUNT_RW}" \
  -v "$WORK/certs:/certs${MOUNT_RO}" \
  "$HS_IMAGE" serve >/dev/null

HS_READY=0
for _ in $(seq 1 40); do
  if "$ENGINE" exec "$CTR_HS" headscale users list >/dev/null 2>&1; then
    HS_READY=1
    break
  fi
  sleep 1
done
[[ "$HS_READY" -eq 1 ]] || { echo "Headscale failed to become ready" >&2; exit 1; }

"$ENGINE" exec "$CTR_HS" headscale users create lab >/dev/null
AUTH_KEY_RAW="$("$ENGINE" exec "$CTR_HS" headscale preauthkeys create --user lab --reusable --expiration 1h -o json 2>/dev/null)"
AUTH_KEY="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("key",""))' "$AUTH_KEY_RAW")"
[[ -n "$AUTH_KEY" ]] || { echo "Failed to parse pre-auth key: $AUTH_KEY_RAW" >&2; exit 1; }

echo "=== Starting Magicalane QUIC server ==="
cat > "$WORK/server.toml" <<EOF
password = "hs-e2e-password"
bandwidth = 65536
verbose = true
kind = { Server = { port = 14443, ca = "/certs/mgl.pem", key = "/certs/mgl.key", protocol = "quic" } }
EOF

"$ENGINE" run -d --name "$CTR_SRV" --network "$NET_FRONT" \
  --add-host headscale.lab.internal:10.98.0.20 \
  -p 14443:14443/udp -p 14443:14443/tcp \
  -v "$MGL_BIN:/usr/local/bin/magicalane${MOUNT_RO}" \
  -v "$WORK/server.toml:/server.toml${MOUNT_RO}" \
  -v "$WORK/certs:/certs${MOUNT_RO}" \
  "$BASE_IMAGE" magicalane --config /server.toml >/dev/null
"$ENGINE" network connect "$NET_BACK" "$CTR_SRV" >/dev/null

echo "=== Starting internal ts-peer ==="
"$ENGINE" run -d --name "$CTR_PEER" --network "$NET_BACK" --ip 10.98.0.30 \
  --add-host headscale.lab.internal:10.98.0.20 \
  -e SSL_CERT_FILE=/certs/ca.pem \
  -e TS_NO_LOGS_NO_SUPPORT=true \
  -v "$WORK/ts-peer:/usr/local/bin/ts-peer${MOUNT_RO}" \
  -v "$WORK/peer:/var/lib/ts-peer${MOUNT_RW}" \
  -v "$WORK/certs:/certs${MOUNT_RO}" \
  "$BASE_IMAGE" /usr/local/bin/ts-peer \
  -state-dir /var/lib/ts-peer \
  -hostname testpeer \
  -control-url https://headscale.lab.internal \
  -auth-key "$AUTH_KEY" \
  -listen :8080 \
  -ready-file /var/lib/ts-peer/ready >/dev/null

PEER_READY=0
for _ in $(seq 1 45); do
  if "$ENGINE" exec "$CTR_PEER" test -s /var/lib/ts-peer/ready >/dev/null 2>&1; then
    PEER_READY=1
    break
  fi
  sleep 1
done
[[ "$PEER_READY" -eq 1 ]] || { echo "ts-peer did not become ready" >&2; exit 1; }
PEER_IP="$("$ENGINE" exec "$CTR_PEER" awk '{print $1}' /var/lib/ts-peer/ready | tr -d '\r')"
echo "ts-peer ready at $PEER_IP"

echo "=== Starting host Magicalane client (mixed SOCKS5+HTTP proxy on 127.0.0.1:18180) ==="
cat > "$WORK/client.toml" <<EOF
password = "hs-e2e-password"
bandwidth = 65536
verbose = true
kind = { Client = { proxy = { host = "127.0.0.1", port = 14443, ca_path = "${WORK}/certs/ca.pem", protocol = "quic" }, socks5_port = 18180, socks5_users = ["mgl:e2e-proxy-pass"], tproxy = { mode = "off", tcp_port = 0, udp_port = 0, dns_port = 0 }, routing = { default = "proxy" } } }
EOF

"$MGL_BIN" --config "$WORK/client.toml" > "$WORK/client.log" 2>&1 &
CLIENT_PID=$!

PROXY_UP=0
for _ in $(seq 1 30); do
  if python3 -c 'import socket; s=socket.create_connection(("127.0.0.1",18180),0.5); s.close()' 2>/dev/null; then
    PROXY_UP=1
    break
  fi
  sleep 0.5
done
[[ "$PROXY_UP" -eq 1 ]] || { echo "Host Magicalane client proxy did not start" >&2; exit 1; }

echo "=== Running TestHeadscaleViaMagicalaneProxy ==="
(
  cd "$ROOT_DIR/android/tailscale"
  SSL_CERT_FILE="$WORK/certs/ca.pem" \
  HEADSCALE_E2E_URL="https://headscale.lab.internal" \
  HEADSCALE_E2E_AUTHKEY="$AUTH_KEY" \
  HEADSCALE_E2E_PROXY_PORT="18180" \
  HEADSCALE_E2E_PROXY_USER="mgl" \
  HEADSCALE_E2E_PROXY_PASS="e2e-proxy-pass" \
  HEADSCALE_E2E_PEER_IP="$PEER_IP" \
  HEADSCALE_E2E_PEER_HOST="testpeer" \
  go test -v -count=1 -timeout 120s -run TestHeadscaleViaMagicalaneProxy .
)

echo "=== PASS: Headscale-over-Magicalane QUIC E2E succeeded ==="
