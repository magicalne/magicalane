# Magicalane for Android

Native Android client built with **Kotlin**, **Jetpack Compose**, **Material Design 3**, the embedded **Magicalane Rust core** (`quinn` / `kcp` / `tcp` / `smoltcp` / Fake-IP DNS / split routing), and built-in **Tailscale (`tsnet`)** so your tailnet and encrypted proxy work simultaneously inside a single Android `VpnService`.

## Install

Download `magicalane-android.apk` (universal: `arm64-v8a`, `armeabi-v7a`, `x86_64`) from the [GitHub Releases](../../releases) page and install it directly on your Android 8.0+ (API 26+) device.

Verify the checksum (optional):

```sh
sha256sum -c magicalane-android.apk.sha256
```

## Syncing Desktop Configs to Your Phone

### Option 1: One-tap QR pairing (Recommended)

On your computer (same Wi-Fi or Tailscale tailnet as your phone), run:

```sh
magicalane --config /path/to/client.toml --share
```

This packs your `client.toml` together with its referenced `ca_path` PEM certificates, `list_file` rule lists, and `geoip` CIDR tables into a portable `.mgl` bundle, serves it on a one-time ephemeral URL, and prints a scannable QR code in your terminal.

On Android: **Profiles → Import → Scan QR Code**.

### Option 2: Export / Import `.mgl` bundle file

```sh
magicalane --config /path/to/client.toml --export phone.mgl
```

Send `phone.mgl` via LocalSend, Syncthing, Drive, or messaging and tap it to open directly in Magicalane. All CA certificates and rule paths are unpacked and rewritten automatically.

### Option 3: Offline QR code (small configs)

```sh
magicalane --config /path/to/client.toml --qr-offline
```

### Option 4: Remote Subscription URL Sync

Host your `.mgl` bundle or `.toml` config over HTTPS (for example a private GitHub repo with a read-only fine-grained PAT) or a Tailscale URL and add it under **Profiles → Import → Add Remote Sync URL** (supports optional Bearer/custom `Authorization` headers, ETag caching, pull-to-refresh, periodic WorkManager background sync, and syncing through the local proxy).

## Tailscale Support

Because Android only permits one active `VpnService` at a time, Magicalane ships **two** ways to use Tailscale:

1. **Built-in Tailscale (`tsnet`) — Default & Recommended**: Open the **Tailscale** tab, enable **Built-in Tailscale (tsnet)**, and tap **Sign in with Tailscale** (opens Chrome Custom Tab) — or expand **Advanced** to supply a pre-auth key and/or custom **Headscale** control URL. Tailnet traffic (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`, approved subnet routes excluding default `/0` exit-node routes, and MagicDNS `*.ts.net`) goes straight to `tsnet` inside Magicalane's single VPN while internet traffic uses your Magicalane routing rules.
2. **Coexistence Fallback (Local Proxy Mode)**: On **Home**, switch the segmented toggle from **VPN** to **Local Proxy** (`127.0.0.1:1080` SOCKS5/HTTP) so you can run the official Tailscale app alongside Magicalane. You can also toggle **Tailnet via Proxy Server (Fallback)** when built-in `tsnet` is off.

### Syncing Tailscale / Headscale Settings in `client.toml`

Add an optional top-level `[tailscale]` section (after `kind = { Client = ... }`) so every Android device receives your Headscale/Tailscale configuration automatically when importing, selecting, or syncing the profile:

```toml
[tailscale]
enabled = true
control_url = "https://headscale.example.com"
accept_subnets = true
magic_dns = true
# auth_key = "hskey-..."   # optional; omit hostname so each device keeps its own name
```

On HTTP `304 Not Modified` syncs — or HTTP `200 OK` responses whose normalized TOML body is identical to the stored profile — existing local Tailscale settings are left untouched. Blank or omitted `auth_key`/`hostname` fields preserve the device's existing values; omitted fields also keep prior values across profile switches, so set `control_url = ""` explicitly if a profile needs to switch back from Headscale to official Tailscale.

## Release Signing (GitHub Actions)

`.github/workflows/release.yml` builds and uploads `magicalane-android.apk` + `magicalane-android.apk.sha256` on every `v*` tag.

To keep consistent upgrade signatures across versions, `.github/workflows/release.yml` **requires** these four repository Secrets (the release job fails loudly if any are missing):

- `ANDROID_KEYSTORE_BASE64`: base64-encoded `.jks`/`.keystore` file (`base64 -w0 release.jks`)
- `ANDROID_KEYSTORE_PASSWORD`
- `ANDROID_KEY_ALIAS`
- `ANDROID_KEY_PASSWORD`

Generate a keystore once and upload the secrets:

```sh
keytool -genkeypair -v -keystore release.jks -alias magicalane \
  -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=Magicalane,O=Magicalane,C=US"
gh secret set ANDROID_KEYSTORE_BASE64 < <(base64 -w0 release.jks)
gh secret set ANDROID_KEYSTORE_PASSWORD
gh secret set ANDROID_KEY_ALIAS --body magicalane
gh secret set ANDROID_KEY_PASSWORD
```

## Building Locally

```sh
# 1. Cross-compile Rust + Go JNI libs (all 3 ABIs; use --abis x86_64 for fast emulator dev)
./android/scripts/build-native.sh

# 2. Run JVM unit tests & build universal debug APK
cd android && ./gradlew :app:testDebugUnitTest :app:assembleDebug

# 3. Build release APK
cd android && ./gradlew :app:assembleRelease
```

## Virtual Emulator End-to-End Verification

Run the automated virtual lab (real Magicalane server + `--share` sync + local Headscale + Go `tsnet` peer + headless KVM Android 15 emulator):

```sh
./env/android-verify.sh
```
