//! Portable `.mgl` configuration bundle + desktop ephemeral QR sharing.
//!
//! A `.mgl` bundle is a gzip-compressed JSON document containing the
//! client TOML config plus all referenced external files (`ca_path` PEMs,
//! `list_file` rule lists, and `<geoip_dir>/*.txt` CIDR tables). Unpacking
//! writes those assets into an app-owned directory and rewrites the paths
//! inside the TOML so a desktop config imports cleanly onto Android (or
//! another machine) with zero manual file copying.

use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

pub const BUNDLE_VERSION: u32 = 1;
const MAX_BUNDLE_FILE_BYTES: usize = 8 * 1024 * 1024;
const MAX_OFFLINE_URI_BYTES: usize = 2400;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableBundle {
    pub version: u32,
    pub name: String,
    pub toml: String,
    /// Relative filename (e.g. `ca-0.pem`) -> PEM text.
    #[serde(default)]
    pub certs: BTreeMap<String, String>,
    /// Relative path (e.g. `lists/gfw.txt` or `geoip/cn.txt`) -> file text.
    #[serde(default)]
    pub files: BTreeMap<String, String>,
    /// Unix epoch seconds when packed.
    #[serde(default)]
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnpackResult {
    pub name: String,
    pub toml: String,
    pub certs_written: Vec<String>,
    pub files_written: Vec<String>,
    pub warnings: Vec<String>,
}

fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn sanitize_filename(raw: &str, fallback: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(fallback);
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        fallback.to_string()
    } else {
        cleaned
    }
}

fn resolve_asset_path(base_dir: Option<&Path>, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else if let Some(base) = base_dir {
        base.join(p)
    } else {
        p.to_path_buf()
    }
}

fn read_text_asset(path: &Path) -> Result<String> {
    let meta = std::fs::metadata(path)?;
    if meta.len() as usize > MAX_BUNDLE_FILE_BYTES {
        bail!("asset {} exceeds 8 MiB bundle limit", path.display());
    }
    Ok(std::fs::read_to_string(path)?)
}

/// Pack a client TOML config file (and its referenced CA certs / list files /
/// geoip files) into a `PortableBundle`.
pub fn pack_config_file(config_path: &Path) -> Result<PortableBundle> {
    let toml_text = std::fs::read_to_string(config_path)
        .with_context(|| format!("read config {}", config_path.display()))?;
    let name = config_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("magicalane")
        .to_string();
    pack_config_from_toml(&name, &toml_text, config_path.parent())
}

/// Pack an in-memory TOML string into a `PortableBundle`, resolving any
/// relative asset paths against `base_dir`.
pub fn pack_config_from_toml(
    name: &str,
    toml_text: &str,
    base_dir: Option<&Path>,
) -> Result<PortableBundle> {
    let cfg: crate::config::Config =
        toml::from_str(toml_text).context("config TOML failed to parse")?;
    let mut certs = BTreeMap::new();
    let mut files = BTreeMap::new();
    let mut cert_idx = 0usize;
    let mut file_idx = 0usize;

    let mut path_to_cert_key: BTreeMap<String, String> = BTreeMap::new();
    let mut path_to_file_key: BTreeMap<String, String> = BTreeMap::new();

    // Parse into `toml::Value` so we can rewrite only the referenced paths
    // while keeping every other field intact.
    let mut value: toml::Value = toml::from_str(toml_text)?;

    let mut bundle_cert = |raw_path: &str| -> Option<String> {
        if let Some(existing) = path_to_cert_key.get(raw_path) {
            return Some(existing.clone());
        }
        let resolved = resolve_asset_path(base_dir, raw_path);
        match read_text_asset(&resolved) {
            Ok(pem) => {
                let fname = format!("ca-{cert_idx}-{}", sanitize_filename(raw_path, "ca.pem"));
                cert_idx += 1;
                certs.insert(fname.clone(), pem);
                path_to_cert_key.insert(raw_path.to_string(), fname.clone());
                Some(fname)
            }
            Err(e) => {
                log::warn!("bundle: skipping ca_path {raw_path:?}: {e}");
                None
            }
        }
    };

    let mut bundle_file = |raw_path: &str| -> Option<String> {
        if let Some(existing) = path_to_file_key.get(raw_path) {
            return Some(existing.clone());
        }
        let resolved = resolve_asset_path(base_dir, raw_path);
        match read_text_asset(&resolved) {
            Ok(content) => {
                let key = format!(
                    "lists/{file_idx}-{}",
                    sanitize_filename(raw_path, "list.txt")
                );
                file_idx += 1;
                files.insert(key.clone(), content);
                path_to_file_key.insert(raw_path.to_string(), key.clone());
                Some(key)
            }
            Err(e) => {
                log::warn!("bundle: skipping list_file {raw_path:?}: {e}");
                None
            }
        }
    };

    // Walk `kind.Client` fields in `toml::Value` so we rewrite paths to
    // portable bundle-relative keys (`@bundle/ca-...`, `@bundle/lists/...`).
    if let crate::config::Kind::Client { .. } = &cfg.kind {
        if let Some(client) = value
            .get_mut("kind")
            .and_then(|v| v.as_table_mut())
            .and_then(|t| t.get_mut("Client"))
            .and_then(|v| v.as_table_mut())
        {
            if let Some(proxy) = client.get_mut("proxy").and_then(|v| v.as_table_mut()) {
                if let Some(raw) = proxy
                    .get("ca_path")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                {
                    if let Some(key) = bundle_cert(&raw) {
                        proxy.insert(
                            "ca_path".into(),
                            toml::Value::String(format!("@bundle/{key}")),
                        );
                    }
                }
            }
            if let Some(servers) = client.get_mut("server").and_then(|v| v.as_array_mut()) {
                for s in servers {
                    if let Some(tbl) = s.as_table_mut() {
                        if let Some(raw) = tbl
                            .get("ca_path")
                            .and_then(|v| v.as_str())
                            .map(str::to_string)
                        {
                            if let Some(key) = bundle_cert(&raw) {
                                tbl.insert(
                                    "ca_path".into(),
                                    toml::Value::String(format!("@bundle/{key}")),
                                );
                            }
                        }
                    }
                }
            }
            if let Some(routing) = client.get_mut("routing").and_then(|v| v.as_table_mut()) {
                let geoip_dir = routing
                    .get("geoip_dir")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                    .unwrap_or_else(|| "/etc/magicalane/geoip".to_string());
                let mut packed_geoip = false;
                let mut geoip_entries: Vec<(String, String)> = Vec::new();
                if let Some(rules) = routing.get_mut("rule").and_then(|v| v.as_array_mut()) {
                    for r in rules {
                        if let Some(tbl) = r.as_table_mut() {
                            if let Some(raw) = tbl
                                .get("list_file")
                                .and_then(|v| v.as_str())
                                .map(str::to_string)
                            {
                                if let Some(key) = bundle_file(&raw) {
                                    tbl.insert(
                                        "list_file".into(),
                                        toml::Value::String(format!("@bundle/{key}")),
                                    );
                                }
                            }
                            if let Some(cc) = tbl
                                .get("geoip")
                                .and_then(|v| v.as_str())
                                .map(str::to_string)
                            {
                                let cc_clean = sanitize_filename(&cc, "cn");
                                let geo_path = resolve_asset_path(
                                    base_dir,
                                    &format!("{geoip_dir}/{cc_clean}.txt"),
                                );
                                if let Ok(content) = read_text_asset(&geo_path) {
                                    geoip_entries.push((format!("geoip/{cc_clean}.txt"), content));
                                    packed_geoip = true;
                                } else {
                                    log::warn!(
                                        "bundle: skipping geoip file {}",
                                        geo_path.display()
                                    );
                                }
                            }
                        }
                    }
                }
                for (k, v) in geoip_entries {
                    files.insert(k, v);
                }
                if packed_geoip {
                    routing.insert(
                        "geoip_dir".into(),
                        toml::Value::String("@bundle/geoip".into()),
                    );
                }
            }
        }
    }

    if let Some(targets) = value
        .get_mut("status")
        .and_then(|v| v.as_table_mut())
        .and_then(|t| t.get_mut("target"))
        .and_then(|v| v.as_array_mut())
    {
        for t in targets {
            if let Some(tbl) = t.as_table_mut() {
                if let Some(raw) = tbl
                    .get("ca_path")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                {
                    if let Some(key) = bundle_cert(&raw) {
                        tbl.insert(
                            "ca_path".into(),
                            toml::Value::String(format!("@bundle/{key}")),
                        );
                    }
                }
            }
        }
    }

    let rewritten_toml = serialize_config_value(&value)?;
    // Sanity-check that the serialized TOML still parses under `crate::config::Config`.
    let _: crate::config::Config =
        toml::from_str(&rewritten_toml).context("rewritten bundle TOML failed validation")?;

    Ok(PortableBundle {
        version: BUNDLE_VERSION,
        name: name.to_string(),
        toml: rewritten_toml,
        certs,
        files,
        created_at: now_epoch(),
    })
}

/// Unpack a `PortableBundle` into `dest_dir`, writing bundled certs/files and
/// rewriting `@bundle/...` paths (plus healing desktop `/etc/magicalane/...`
/// and `/var/lib/magicalane/...` paths) to live inside `dest_dir`.
pub fn unpack_to_dir(bundle: &PortableBundle, dest_dir: &Path) -> Result<UnpackResult> {
    if bundle.version != BUNDLE_VERSION {
        bail!(
            "unsupported bundle version {} (expected {BUNDLE_VERSION})",
            bundle.version
        );
    }
    let certs_dir = dest_dir.join("certs");
    let lists_dir = dest_dir.join("lists");
    let geoip_dir = dest_dir.join("geoip");
    std::fs::create_dir_all(&certs_dir)?;
    std::fs::create_dir_all(&lists_dir)?;
    std::fs::create_dir_all(&geoip_dir)?;

    let mut certs_written = Vec::new();
    let mut files_written = Vec::new();
    let mut warnings = Vec::new();

    for (key, pem) in &bundle.certs {
        let fname = sanitize_filename(key, "ca.pem");
        let target = certs_dir.join(&fname);
        std::fs::write(&target, pem)?;
        certs_written.push(target.to_string_lossy().into_owned());
    }
    for (key, content) in &bundle.files {
        let rel_path = if let Some(rest) = key.strip_prefix("geoip/") {
            geoip_dir.join(sanitize_filename(rest, "geo.txt"))
        } else {
            let clean = key.strip_prefix("lists/").unwrap_or(key);
            lists_dir.join(sanitize_filename(clean, "list.txt"))
        };
        std::fs::write(&rel_path, content)?;
        files_written.push(rel_path.to_string_lossy().into_owned());
    }

    let mut value: toml::Value =
        toml::from_str(&bundle.toml).context("bundle TOML failed to parse")?;

    let rewrite_cert_val = |raw: &str, warnings: &mut Vec<String>| -> Option<String> {
        if let Some(key) = raw.strip_prefix("@bundle/") {
            let fname = sanitize_filename(key, "ca.pem");
            return Some(certs_dir.join(fname).to_string_lossy().into_owned());
        }
        // Smart path healing: if the desktop path matches a bundled cert filename, use it.
        let base = Path::new(raw).file_name().and_then(|s| s.to_str())?;
        for k in bundle.certs.keys() {
            if k == base || k.ends_with(&format!("-{base}")) {
                let fname = sanitize_filename(k, "ca.pem");
                return Some(certs_dir.join(fname).to_string_lossy().into_owned());
            }
        }
        if !Path::new(raw).exists() {
            warnings.push(format!("Missing CA certificate: {raw}"));
        }
        None
    };

    if let Some(client) = value
        .get_mut("kind")
        .and_then(|v| v.as_table_mut())
        .and_then(|t| t.get_mut("Client"))
        .and_then(|v| v.as_table_mut())
    {
        if let Some(proxy) = client.get_mut("proxy").and_then(|v| v.as_table_mut()) {
            if let Some(raw) = proxy
                .get("ca_path")
                .and_then(|v| v.as_str())
                .map(str::to_string)
            {
                if let Some(new_path) = rewrite_cert_val(&raw, &mut warnings) {
                    proxy.insert("ca_path".into(), toml::Value::String(new_path));
                }
            }
        }
        if let Some(servers) = client.get_mut("server").and_then(|v| v.as_array_mut()) {
            for s in servers {
                if let Some(tbl) = s.as_table_mut() {
                    if let Some(raw) = tbl
                        .get("ca_path")
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                    {
                        if let Some(new_path) = rewrite_cert_val(&raw, &mut warnings) {
                            tbl.insert("ca_path".into(), toml::Value::String(new_path));
                        }
                    }
                }
            }
        }
        if let Some(routing) = client.get_mut("routing").and_then(|v| v.as_table_mut()) {
            if let Some(raw) = routing
                .get("geoip_dir")
                .and_then(|v| v.as_str())
                .map(str::to_string)
            {
                if raw == "@bundle/geoip" || !Path::new(&raw).exists() {
                    routing.insert(
                        "geoip_dir".into(),
                        toml::Value::String(geoip_dir.to_string_lossy().into_owned()),
                    );
                }
            }
            if let Some(raw_cache) = routing
                .get("fakeip_cache")
                .and_then(|v| v.as_str())
                .map(str::to_string)
            {
                let parent_ok = Path::new(&raw_cache)
                    .parent()
                    .map(|p| p.exists())
                    .unwrap_or(false);
                if !parent_ok {
                    let cache_path = dest_dir.join("fakeip.map");
                    routing.insert(
                        "fakeip_cache".into(),
                        toml::Value::String(cache_path.to_string_lossy().into_owned()),
                    );
                }
            }
            if let Some(rules) = routing.get_mut("rule").and_then(|v| v.as_array_mut()) {
                for r in rules {
                    if let Some(tbl) = r.as_table_mut() {
                        if let Some(raw) = tbl
                            .get("list_file")
                            .and_then(|v| v.as_str())
                            .map(str::to_string)
                        {
                            if let Some(key) = raw.strip_prefix("@bundle/") {
                                let clean = key.strip_prefix("lists/").unwrap_or(key);
                                let new_path = lists_dir.join(sanitize_filename(clean, "list.txt"));
                                tbl.insert(
                                    "list_file".into(),
                                    toml::Value::String(new_path.to_string_lossy().into_owned()),
                                );
                            } else if !Path::new(&raw).exists() {
                                warnings.push(format!("Missing rule list_file: {raw}"));
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some(targets) = value
        .get_mut("status")
        .and_then(|v| v.as_table_mut())
        .and_then(|t| t.get_mut("target"))
        .and_then(|v| v.as_array_mut())
    {
        for t in targets {
            if let Some(tbl) = t.as_table_mut() {
                if let Some(raw) = tbl
                    .get("ca_path")
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                {
                    if let Some(new_path) = rewrite_cert_val(&raw, &mut warnings) {
                        tbl.insert("ca_path".into(), toml::Value::String(new_path));
                    }
                }
            }
        }
    }

    let final_toml = serialize_config_value(&value)?;
    let _: crate::config::Config =
        toml::from_str(&final_toml).context("unpacked config failed validation")?;

    Ok(UnpackResult {
        name: bundle.name.clone(),
        toml: final_toml,
        certs_written,
        files_written,
        warnings,
    })
}

/// Encode a `PortableBundle` into gzipped JSON bytes (`.mgl` format).
pub fn encode_mgl(bundle: &PortableBundle) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(bundle)?;
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&json)?;
    Ok(enc.finish()?)
}

/// Maximum encoded or decompressed `.mgl` bundle size (8 MiB).
pub const MAX_BUNDLE_BYTES: usize = 8 * 1024 * 1024;

/// Decode gzipped JSON `.mgl` bytes (or plain JSON bundle) into a `PortableBundle`.
pub fn decode_mgl(bytes: &[u8]) -> Result<PortableBundle> {
    if bytes.len() > MAX_BUNDLE_BYTES {
        bail!("bundle exceeds maximum size ({MAX_BUNDLE_BYTES} bytes)");
    }
    let json_bytes = if bytes.starts_with(&[0x1f, 0x8b]) {
        let dec = GzDecoder::new(bytes);
        let mut out = Vec::new();
        dec.take((MAX_BUNDLE_BYTES + 1) as u64)
            .read_to_end(&mut out)
            .context("invalid gzip in .mgl bundle")?;
        if out.len() > MAX_BUNDLE_BYTES {
            bail!("decompressed .mgl bundle exceeds maximum size ({MAX_BUNDLE_BYTES} bytes)");
        }
        out
    } else {
        bytes.to_vec()
    };
    let bundle: PortableBundle =
        serde_json::from_slice(&json_bytes).context("invalid JSON in .mgl bundle")?;
    Ok(bundle)
}

/// Encode a bundle as an offline `magicalane://import?b=<base64url>` URI.
pub fn encode_uri(bundle: &PortableBundle) -> Result<String> {
    let gz = encode_mgl(bundle)?;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(gz);
    Ok(format!("magicalane://import?b={b64}"))
}

/// Decode a `magicalane://import?b=<base64url>` URI into a `PortableBundle`.
pub fn decode_uri(uri: &str) -> Result<PortableBundle> {
    let trimmed = uri.trim();
    let Some(rest) = trimmed.strip_prefix("magicalane://import?") else {
        bail!("expected magicalane://import?b=... URI");
    };
    let b64 = rest
        .split('&')
        .find_map(|kv| kv.strip_prefix("b="))
        .ok_or_else(|| anyhow::anyhow!("missing b= payload in import URI"))?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(b64)
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(b64))
        .context("invalid base64 in import URI")?;
    decode_mgl(&bytes)
}

/// Serialize a `toml::Value` back into Magicalane's required inline-`kind` TOML syntax!
///
/// toml 0.5 rejects `[kind.Client]` header tables, so `kind = { Client = { ... } }`
/// MUST be emitted as a single-line inline table, followed by any top-level `[table]`
/// sections (`[dns]`, `[status]`, `[tuning.*]`).
pub fn serialize_config_value(value: &toml::Value) -> Result<String> {
    let root = value
        .as_table()
        .ok_or_else(|| anyhow::anyhow!("config root must be a TOML table"))?;
    let mut out = String::new();

    // 1. Scalar top-level keys (except `kind` and tables/arrays of tables).
    let mut tables = Vec::new();
    for (k, v) in root {
        if k == "kind" {
            continue;
        }
        match v {
            toml::Value::Table(_) => tables.push((k, v)),
            toml::Value::Array(arr) if arr.iter().all(|item| item.is_table()) => {
                tables.push((k, v));
            }
            _ => {
                out.push_str(&format!("{} = {}\n", format_key(k), format_inline(v)));
            }
        }
    }

    // 2. Inline `kind = { ... }` line (mandatory for toml 0.5 enum parsing).
    if let Some(kind) = root.get("kind") {
        out.push_str(&format!("kind = {}\n", format_inline(kind)));
    }

    // 3. Top-level `[table]` sections after all bare keys.
    for (k, v) in tables {
        out.push('\n');
        match v {
            toml::Value::Table(t) => emit_table_sections(&mut out, k, t),
            toml::Value::Array(arr) => {
                for item in arr {
                    if let Some(t) = item.as_table() {
                        out.push_str(&format!("[[{}]]\n", format_key(k)));
                        emit_table_entries(&mut out, k, t);
                        out.push('\n');
                    }
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

fn format_key(k: &str) -> String {
    if !k.is_empty()
        && k.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        k.to_string()
    } else {
        toml::Value::String(k.to_string()).to_string()
    }
}

fn format_inline(v: &toml::Value) -> String {
    match v {
        toml::Value::Table(t) => {
            let parts: Vec<String> = t
                .iter()
                .map(|(k, val)| format!("{} = {}", format_key(k), format_inline(val)))
                .collect();
            format!("{{ {} }}", parts.join(", "))
        }
        toml::Value::Array(arr) => {
            let parts: Vec<String> = arr.iter().map(format_inline).collect();
            format!("[{}]", parts.join(", "))
        }
        _ => v.to_string(),
    }
}

fn emit_table_sections(out: &mut String, prefix: &str, table: &toml::value::Table) {
    let has_scalars = table.values().any(|v| {
        !matches!(v, toml::Value::Table(_))
            && !matches!(v, toml::Value::Array(a) if !a.is_empty() && a.iter().all(|x| x.is_table()))
    });
    if has_scalars {
        out.push_str(&format!("[{prefix}]\n"));
        for (k, v) in table {
            match v {
                toml::Value::Table(_) => {}
                toml::Value::Array(a) if !a.is_empty() && a.iter().all(|x| x.is_table()) => {}
                _ => out.push_str(&format!("{} = {}\n", format_key(k), format_inline(v))),
            }
        }
    }
    for (k, v) in table {
        let sub = format!("{prefix}.{}", format_key(k));
        match v {
            toml::Value::Table(t) => {
                if !out.ends_with("\n\n") && !out.is_empty() {
                    out.push('\n');
                }
                emit_table_sections(out, &sub, t);
            }
            toml::Value::Array(a) if !a.is_empty() && a.iter().all(|x| x.is_table()) => {
                for item in a {
                    if let Some(t) = item.as_table() {
                        if !out.ends_with("\n\n") && !out.is_empty() {
                            out.push('\n');
                        }
                        out.push_str(&format!("[[{sub}]]\n"));
                        emit_table_entries(out, &sub, t);
                    }
                }
            }
            _ => {}
        }
    }
}

fn emit_table_entries(out: &mut String, _prefix: &str, table: &toml::value::Table) {
    for (k, v) in table {
        out.push_str(&format!("{} = {}\n", format_key(k), format_inline(v)));
    }
}

/// Render a QR code as compact UTF-8 half-block art for terminals.
pub fn render_terminal_qr(data: &str) -> Result<String> {
    let code = qrcode::QrCode::new(data.as_bytes()).context("data too large for QR code")?;
    let rendered = code
        .render::<qrcode::render::unicode::Dense1x2>()
        .dark_color(qrcode::render::unicode::Dense1x2::Light)
        .light_color(qrcode::render::unicode::Dense1x2::Dark)
        .quiet_zone(true)
        .build();
    Ok(rendered)
}

/// Collect candidate IPv4 addresses (LAN + Tailscale `100.64.0.0/10`) that a
/// phone on the same Wi-Fi or tailnet can reach.
pub fn detect_share_ips() -> Vec<Ipv4Addr> {
    let mut tailnet = Vec::new();
    let mut lan = Vec::new();
    if let Ok((ips, _)) = crate::udp::local_nets() {
        for ip in ips {
            if let IpAddr::V4(v4) = ip {
                if v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() {
                    continue;
                }
                let o = v4.octets();
                if o[0] == 100 && (64..=127).contains(&o[1]) {
                    if !tailnet.contains(&v4) {
                        tailnet.push(v4);
                    }
                } else if !lan.contains(&v4) {
                    lan.push(v4);
                }
            }
        }
    }
    lan.extend(tailnet);
    if lan.is_empty() {
        lan.push(Ipv4Addr::LOCALHOST);
    }
    lan
}

/// Random 128-bit hex token for ephemeral share URLs.
fn random_token() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Serve a `.mgl` bundle once (or until Ctrl+C / 5 min timeout) on an
/// ephemeral port, printing a scannable `magicalane://fetch?url=...` QR code.
/// Returns after serving the first matching GET request (or timing out).
pub async fn serve_ephemeral_share(config_path: &Path, offline_qr: bool) -> Result<()> {
    let bundle = pack_config_file(config_path)?;
    let mgl_bytes = encode_mgl(&bundle)?;

    if offline_qr {
        let uri = encode_uri(&bundle)?;
        if uri.len() > MAX_OFFLINE_URI_BYTES {
            bail!(
                "bundle URI is {} bytes (limit {MAX_OFFLINE_URI_BYTES} for reliable phone QR scanning). Use --share or --export instead.",
                uri.len()
            );
        }
        println!("Magicalane offline QR import ({} bytes):\n", uri.len());
        println!("{}", render_terminal_qr(&uri)?);
        println!("\nURI:\n{uri}");
        return Ok(());
    }

    let token = random_token();
    let req_path = format!("/{token}/profile.mgl");
    let listener = TcpListener::bind(SocketAddr::from(([0, 0, 0, 0], 0))).await?;
    let port = listener.local_addr()?.port();
    let ips = detect_share_ips();
    let primary_ip = ips[0];
    let primary_url = format!("http://{primary_ip}:{port}{req_path}");
    let share_uri = format!("magicalane://fetch?url={primary_url}");

    println!(
        "Sharing '{}' ({} cert(s), {} file(s), {} bytes gzipped)",
        bundle.name,
        bundle.certs.len(),
        bundle.files.len(),
        mgl_bytes.len()
    );
    println!();
    println!("{}", render_terminal_qr(&share_uri)?);
    println!();
    println!("Scan in Magicalane Android -> Profiles -> Scan QR");
    println!("Primary URL: {primary_url}");
    if ips.len() > 1 {
        println!("Alternate URLs (LAN / Tailscale):");
        for ip in &ips[1..] {
            println!("  http://{ip}:{port}{req_path}");
        }
    }
    println!(
        "NOTE: --share serves config (including proxy password) over unencrypted LAN/Tailscale HTTP."
    );
    println!("      Use --qr-offline or --export on untrusted networks.");
    println!("Waiting up to 5 minutes for download (one-time token, Ctrl+C to cancel)...");

    let deadline = tokio::time::sleep(std::time::Duration::from_secs(300));
    tokio::pin!(deadline);

    let mgl_bytes = std::sync::Arc::new(mgl_bytes);
    let req_path = std::sync::Arc::new(req_path);
    let bundle_name = std::sync::Arc::new(sanitize_filename(&bundle.name, "profile"));
    let delivered = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let done_notify = std::sync::Arc::new(tokio::sync::Notify::new());
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(16));

    loop {
        tokio::select! {
            _ = &mut deadline => {
                println!("Share session timed out.");
                return Ok(());
            }
            _ = done_notify.notified() => {
                return Ok(());
            }
            accepted = listener.accept() => {
                let (mut stream, peer) = accepted?;
                let Ok(permit) = sem.clone().try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let mgl = mgl_bytes.clone();
                let rpath = req_path.clone();
                let bname = bundle_name.clone();
                let delivered = delivered.clone();
                let done_notify = done_notify.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let mut buf = vec![0u8; 4096];
                    let n = tokio::time::timeout(
                        std::time::Duration::from_secs(5),
                        stream.read(&mut buf),
                    )
                    .await
                    .unwrap_or(Ok(0))
                    .unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    if (method == "GET" || method == "HEAD")
                        && path == rpath.as_str()
                        && !delivered.load(std::sync::atomic::Ordering::SeqCst)
                    {
                        if method == "GET"
                            && delivered.swap(true, std::sync::atomic::Ordering::SeqCst)
                        {
                            let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found";
                            let _ = stream.write_all(resp.as_bytes()).await;
                            let _ = stream.flush().await;
                            return;
                        }
                        let header = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\nContent-Disposition: attachment; filename=\"{}.mgl\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            bname,
                            mgl.len()
                        );
                        let _ = stream.write_all(header.as_bytes()).await;
                        if method == "GET" {
                            let _ = stream.write_all(&mgl).await;
                        }
                        let _ = stream.flush().await;
                        if method == "GET" {
                            println!("Delivered bundle to {peer}. Done.");
                            done_notify.notify_one();
                        }
                    } else {
                        let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found";
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.flush().await;
                    }
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_encode_decode_unpack_roundtrip() {
        let dir = std::env::temp_dir().join(format!("mgl-bundle-test-{}", now_epoch()));
        let src_dir = dir.join("src");
        let dst_dir = dir.join("dst");
        std::fs::create_dir_all(&src_dir).unwrap();
        let ca_path = src_dir.join("ca.pem");
        std::fs::write(
            &ca_path,
            "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let list_path = src_dir.join("direct.txt");
        std::fs::write(&list_path, "baidu.com\nqq.com\n").unwrap();
        let toml_text = format!(
            "password = \"secret\"\nbandwidth = 65536\nverbose = true\nkind = {{ Client = {{ proxy = {{ host = \"example.com\", port = 4433, ca_path = \"{}\" }}, socks5_port = 1080, tproxy = {{ mode = \"tproxy\", tcp_port = 7895, udp_port = 7896, dns_port = 15353, dns_mode = \"fakeip\" }}, routing = {{ default = \"proxy\", fakeip_cache = \"/var/lib/magicalane/fakeip.map\", rule = [ {{ list_file = \"{}\", action = \"direct\" }} ] }} }} }}\n\n[tuning.quic]\ncongestion = \"bbr\"\n",
            ca_path.display(),
            list_path.display()
        );
        let cfg_path = src_dir.join("phone.toml");
        std::fs::write(&cfg_path, &toml_text).unwrap();

        let bundle = pack_config_file(&cfg_path).unwrap();
        assert_eq!(bundle.certs.len(), 1);
        assert_eq!(bundle.files.len(), 1);

        let mgl = encode_mgl(&bundle).unwrap();
        let decoded = decode_mgl(&mgl).unwrap();
        assert_eq!(decoded.name, "phone");

        let uri = encode_uri(&bundle).unwrap();
        assert!(uri.starts_with("magicalane://import?b="));
        let from_uri = decode_uri(&uri).unwrap();
        assert_eq!(from_uri.certs, bundle.certs);

        let unpacked = unpack_to_dir(&decoded, &dst_dir).unwrap();
        assert!(unpacked.warnings.is_empty(), "{:?}", unpacked.warnings);
        assert!(
            unpacked
                .toml
                .contains(&dst_dir.join("certs").to_string_lossy().to_string())
        );
        assert!(
            unpacked
                .toml
                .contains(&dst_dir.join("lists").to_string_lossy().to_string())
        );
        assert!(unpacked.toml.contains("fakeip.map"));
        let parsed: crate::config::Config = toml::from_str(&unpacked.toml).unwrap();
        assert_eq!(parsed.password, "secret");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shipped_configs_survive_inline_reserialization() {
        for p in [
            "configs/client-full.toml",
            "configs/client-tun.toml",
            "configs/client.toml",
        ] {
            let text = std::fs::read_to_string(p).unwrap();
            let val: toml::Value = toml::from_str(&text).unwrap();
            let out = serialize_config_value(&val).unwrap();
            let parsed: Result<crate::config::Config, _> = toml::from_str(&out);
            assert!(
                parsed.is_ok(),
                "{p} failed after reserialization:\n{out}\nerr: {:?}",
                parsed.err()
            );
        }
    }

    #[test]
    fn terminal_qr_renders() {
        let qr =
            render_terminal_qr("magicalane://fetch?url=http://192.168.1.5:12345/abc/profile.mgl")
                .unwrap();
        assert!(!qr.is_empty());
        assert!(qr.contains('\n'));
    }

    #[test]
    fn decode_mgl_rejects_gzip_bomb() {
        let big = vec![b'A'; MAX_BUNDLE_BYTES + 1024];
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(&big).unwrap();
        let compressed = enc.finish().unwrap();
        assert!(compressed.len() < MAX_BUNDLE_BYTES);
        let err = decode_mgl(&compressed);
        assert!(err.is_err(), "oversized gzip payload must be rejected");
    }
}
