//! Android JNI bridge for the Magicalane Rust core.
//!
//! Design invariants:
//! - One process-wide Tokio runtime and one `rustls` crypto provider.
//! - Cooperative shutdown via `watch::Sender<bool>` + task aborts; NEVER calls
//!   `std::process::exit`.
//! - Desktop configs (`mode = "tproxy"` or `"off"`) run seamlessly in Android
//!   VPN mode (`tun::serve_fd`) or Local Proxy mode without mutating the saved TOML.

use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    os::unix::io::RawFd,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock, RwLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use jni::{
    JNIEnv,
    objects::{JByteArray, JClass, JObjectArray, JString},
    sys::{jboolean, jint, jstring},
};
use magicalane::{
    bundle,
    config::{Config, Kind, TproxyMode},
    connector::{Connector, DirectConnector},
    dns::{self, AaaaMode, FakeIpMap},
    httpfetch, proxy,
    routing::{Action, IpRanges, RoutingEngine, Target},
    socks5,
    tproxy::{Remote, TproxyRouter},
    tun::{RoutingModeOverride, TailscaleBridgeState, TunServeOptions},
    tunnel::{self, ProxyPool, TunnelStream},
};
use serde::{Deserialize, Serialize};
use tokio::{runtime::Runtime, sync::watch, task::JoinHandle};

const LOG_CAP: usize = 500;

struct LogRing {
    inner: Mutex<std::collections::VecDeque<String>>,
}

impl LogRing {
    fn new() -> Self {
        Self {
            inner: Mutex::new(std::collections::VecDeque::with_capacity(LOG_CAP)),
        }
    }

    fn push(&self, level: log::Level, target: &str, msg: &str) {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let h = (secs / 3600) % 24;
        let m = (secs / 60) % 60;
        let s = secs % 60;
        let line = format!("[{h:02}:{m:02}:{s:02}] [{level}] {target}: {msg}");
        let mut q = self.inner.lock().unwrap();
        if q.len() >= LOG_CAP {
            q.pop_front();
        }
        q.push_back(line);
    }

    fn tail(&self, limit: usize) -> Vec<String> {
        let q = self.inner.lock().unwrap();
        q.iter().rev().take(limit).rev().cloned().collect()
    }
}

struct CombinedLogger {
    android: android_logger::AndroidLogger,
    ring: Arc<LogRing>,
}

impl log::Log for CombinedLogger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.level() <= log::Level::Debug
    }

    fn log(&self, record: &log::Record<'_>) {
        if record.level() <= log::Level::Info
            || record.target().starts_with("magicalane")
            || record.target().starts_with("lib::")
        {
            self.ring
                .push(record.level(), record.target(), &record.args().to_string());
        }
        self.android.log(record);
    }

    fn flush(&self) {
        self.android.flush();
    }
}

struct ActiveSession {
    mode: &'static str,
    started_at: Instant,
    socks_port: u16,
    socks5_auth: Option<(String, String)>,
    shutdown_tx: watch::Sender<bool>,
    pool: ProxyPool,
    direct_resolver: Arc<dns::resolve::Resolver>,
    tailscale: Arc<RwLock<TailscaleBridgeState>>,
    routing_override: Arc<RwLock<RoutingModeOverride>>,
    handles: Vec<JoinHandle<()>>,
    running: Arc<std::sync::atomic::AtomicBool>,
    last_error: Arc<Mutex<Option<String>>>,
}

#[derive(Clone)]
struct AndroidRoutedConnector {
    pool: ProxyPool,
    router: TproxyRouter,
    tailscale: Arc<RwLock<TailscaleBridgeState>>,
    routing_override: Arc<RwLock<RoutingModeOverride>>,
}

impl Connector for AndroidRoutedConnector {
    type Connection = Remote<TunnelStream>;

    async fn connect(&self, a: socks5::proto::Addr) -> std::io::Result<Self::Connection> {
        let addr = match &a {
            socks5::proto::Addr::SocketAddr(sa) => {
                if let Some(dom) = self.router.fake_map.lookup_arc(sa.ip()) {
                    socks5::proto::Addr::DomainName(dom.as_bytes().to_vec(), sa.port())
                } else {
                    a
                }
            }
            socks5::proto::Addr::DomainName(_, _) => a,
        };
        let (ts_port, ts_token, is_ts, ts_fb) = {
            let ts = self.tailscale.read().unwrap();
            let hit = match &addr {
                socks5::proto::Addr::SocketAddr(sa) => ts.is_tailnet_ip(sa.ip()),
                socks5::proto::Addr::DomainName(h, _) => {
                    ts.is_tailnet_domain(&String::from_utf8_lossy(h))
                }
            };
            (
                ts.socks_port,
                ts.bridge_token.clone(),
                hit,
                ts.route_via_proxy_fallback,
            )
        };
        if is_ts {
            if ts_port != 0 {
                let s =
                    magicalane::tun::dial_local_socks5(ts_port, &addr, ts_token.as_deref()).await?;
                return Ok(Remote::Direct(s));
            }
            if ts_fb {
                let stream = self.pool.connect(None, addr, None).await?;
                return Ok(Remote::Tunnel(stream));
            }
        }
        let ov = *self.routing_override.read().unwrap();
        let decision = match ov {
            RoutingModeOverride::Global => magicalane::routing::Decision::proxy(),
            RoutingModeOverride::Direct => magicalane::routing::Decision::direct(),
            RoutingModeOverride::Rules => match &addr {
                socks5::proto::Addr::SocketAddr(sa) => {
                    self.router.routing.decide(Target::Ip(sa.ip()))
                }
                socks5::proto::Addr::DomainName(h, _) => self
                    .router
                    .routing
                    .decide(Target::Domain(&String::from_utf8_lossy(h))),
            },
        };
        match decision.action {
            Action::Direct => {
                let out = self.router.direct.connect(addr).await?;
                Ok(Remote::Direct(out))
            }
            Action::Proxy => {
                let stream = self
                    .pool
                    .connect(decision.server.as_deref(), addr, None)
                    .await?;
                Ok(Remote::Tunnel(stream))
            }
        }
    }
}

static RUNTIME: OnceLock<Runtime> = OnceLock::new();
static LOG_RING: OnceLock<Arc<LogRing>> = OnceLock::new();
static INIT_DONE: OnceLock<()> = OnceLock::new();
static SESSION: OnceLock<Mutex<Option<ActiveSession>>> = OnceLock::new();
static LIFECYCLE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static LAST_ERROR: OnceLock<Mutex<Option<String>>> = OnceLock::new();

fn lifecycle_lock() -> &'static Mutex<()> {
    LIFECYCLE_LOCK.get_or_init(|| Mutex::new(()))
}

fn runtime() -> &'static Runtime {
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .thread_name("mgl-rt")
            .build()
            .expect("create tokio runtime")
    })
}

fn log_ring() -> &'static Arc<LogRing> {
    LOG_RING.get_or_init(|| Arc::new(LogRing::new()))
}

fn session_slot() -> &'static Mutex<Option<ActiveSession>> {
    SESSION.get_or_init(|| Mutex::new(None))
}

fn global_err() -> &'static Mutex<Option<String>> {
    LAST_ERROR.get_or_init(|| Mutex::new(None))
}

fn ensure_init() {
    INIT_DONE.get_or_init(|| {
        magicalane::install_default_crypto_provider();
        let android = android_logger::AndroidLogger::new(
            android_logger::Config::default()
                .with_max_level(log::LevelFilter::Debug)
                .with_tag("MagicalaneCore"),
        );
        let logger = CombinedLogger {
            android,
            ring: log_ring().clone(),
        };
        if log::set_boxed_logger(Box::new(logger)).is_ok() {
            log::set_max_level(log::LevelFilter::Debug);
        }
        let _ = runtime();
        log::info!("Magicalane native core initialized");
    });
}

fn jstr(env: &mut JNIEnv, s: &JString) -> String {
    env.get_string(s).map(|v| v.into()).unwrap_or_default()
}

fn jstr_array(env: &mut JNIEnv, arr: &JObjectArray) -> Vec<String> {
    let Ok(len) = env.get_array_length(arr) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(len.max(0) as usize);
    for i in 0..len {
        if let Ok(obj) = env.get_object_array_element(arr, i)
            && !obj.is_null()
        {
            let js = JString::from(obj);
            if let Ok(s) = env.get_string(&js) {
                out.push(s.into());
            }
        }
    }
    out
}

fn parse_dns_addrs(raw: &[String]) -> Vec<SocketAddr> {
    raw.iter()
        .filter_map(|s| {
            let t = s.trim();
            if t.is_empty() {
                return None;
            }
            if let Ok(sa) = t.parse::<SocketAddr>() {
                return Some(sa);
            }
            if let Ok(ip) = t.parse::<IpAddr>() {
                return Some(SocketAddr::new(ip, 53));
            }
            None
        })
        .collect()
}

fn return_json<T: Serialize>(env: &mut JNIEnv, val: &T) -> jstring {
    let s = serde_json::to_string(val)
        .unwrap_or_else(|e| format!("{{\"ok\":false,\"error\":\"{e}\"}}"));
    env.new_string(s)
        .map(|js| js.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

fn override_from_int(v: jint) -> RoutingModeOverride {
    match v {
        1 => RoutingModeOverride::Global,
        2 => RoutingModeOverride::Direct,
        _ => RoutingModeOverride::Rules,
    }
}

struct CloseOnDrop(RawFd);

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.0);
        }
    }
}

fn stop_active_session() {
    let maybe = session_slot().lock().unwrap().take();
    if let Some(sess) = maybe {
        let _ = sess.shutdown_tx.send(true);
        let rt = runtime();
        rt.block_on(async {
            let deadline = tokio::time::Instant::now() + Duration::from_millis(600);
            while !sess.handles.iter().all(|h| h.is_finished())
                && tokio::time::Instant::now() < deadline
            {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            for h in &sess.handles {
                if !h.is_finished() {
                    h.abort();
                }
            }
            let _ = tokio::time::timeout(Duration::from_secs(1), async {
                for h in sess.handles {
                    let _ = h.await;
                }
            })
            .await;
        });
        sess.running
            .store(false, std::sync::atomic::Ordering::SeqCst);
        log::info!("Stopped {} session", sess.mode);
    }
}

#[derive(Serialize)]
struct ValidateServer {
    name: String,
    host: String,
    port: u16,
    protocol: String,
    #[serde(rename = "caPath")]
    ca_path: Option<String>,
    #[serde(rename = "hasCaPem")]
    has_ca_pem: bool,
    #[serde(rename = "caMissing")]
    ca_missing: bool,
}

#[derive(Serialize)]
struct ValidateGroup {
    name: String,
    gtype: String,
    members: Vec<String>,
}

#[derive(Serialize)]
struct ValidateTailscale {
    enabled: Option<bool>,
    #[serde(rename = "controlUrl")]
    control_url: Option<String>,
    #[serde(rename = "authKey")]
    auth_key: Option<String>,
    hostname: Option<String>,
    #[serde(rename = "magicDns")]
    magic_dns: Option<bool>,
    #[serde(rename = "acceptSubnets")]
    accept_subnets: Option<bool>,
    #[serde(rename = "proxyFallback")]
    proxy_fallback: Option<bool>,
}

#[derive(Serialize)]
struct ValidateResp {
    ok: bool,
    error: Option<String>,
    servers: Vec<ValidateServer>,
    groups: Vec<ValidateGroup>,
    #[serde(rename = "rulesCount")]
    rules_count: usize,
    #[serde(rename = "dnsMode")]
    dns_mode: String,
    mode: String,
    #[serde(rename = "socks5Port")]
    socks5_port: u16,
    warnings: Vec<String>,
    tailscale: Option<ValidateTailscale>,
}

#[derive(Serialize)]
struct UnpackResp {
    ok: bool,
    error: Option<String>,
    name: String,
    toml: String,
    #[serde(rename = "certsWritten")]
    certs_written: Vec<String>,
    #[serde(rename = "filesWritten")]
    files_written: Vec<String>,
    warnings: Vec<String>,
}

#[derive(Serialize)]
struct StartResp {
    ok: bool,
    error: Option<String>,
    #[serde(rename = "socksPort")]
    socks_port: u16,
    #[serde(rename = "socksUser")]
    socks_user: Option<String>,
    #[serde(rename = "socksPass")]
    socks_pass: Option<String>,
    #[serde(rename = "serverIps")]
    server_ips: Vec<String>,
}

#[derive(Serialize)]
struct StatsResp {
    running: bool,
    mode: String,
    #[serde(rename = "txBytes")]
    tx_bytes: u64,
    #[serde(rename = "rxBytes")]
    rx_bytes: u64,
    #[serde(rename = "activeRelays")]
    active_relays: usize,
    #[serde(rename = "uptimeSecs")]
    uptime_secs: u64,
    #[serde(rename = "socksPort")]
    socks_port: u16,
    #[serde(rename = "lastError")]
    last_error: Option<String>,
    pool: Option<tunnel::PoolSnapshot>,
}

#[derive(Serialize)]
struct SelfTestResp {
    ok: bool,
    #[serde(rename = "statusCode")]
    status_code: Option<u16>,
    #[serde(rename = "latencyMs")]
    latency_ms: u64,
    #[serde(rename = "bodySnippet")]
    body_snippet: Option<String>,
    error: Option<String>,
}

#[derive(Deserialize)]
struct CidrEntry {
    cidr: String,
}

fn parse_cidr_list(json: &str) -> IpRanges {
    let items: Vec<String> = serde_json::from_str::<Vec<String>>(json)
        .or_else(|_| {
            serde_json::from_str::<Vec<CidrEntry>>(json)
                .map(|v| v.into_iter().map(|e| e.cidr).collect())
        })
        .unwrap_or_default();
    magicalane::tun::parse_tailscale_subnets(&items)
}

#[allow(clippy::too_many_arguments)]
async fn start_common(
    toml_text: String,
    data_dir: String,
    tun_fd: Option<RawFd>,
    socks_port_override: Option<u16>,
    allow_lan_override: Option<bool>,
    routing_override_val: RoutingModeOverride,
    drop_dot_853: bool,
    mtu: usize,
    dns_servers: Vec<SocketAddr>,
) -> Result<(ActiveSession, Vec<String>), String> {
    if !dns_servers.is_empty() {
        dns::resolve::set_fallback_nameservers(dns_servers.clone());
    }
    proxy::reset_traffic_counters();

    let cfg: Config = toml::from_str(&toml_text).map_err(|e| format!("TOML parse error: {e}"))?;
    let Kind::Client {
        proxy: primary_cfg,
        server: extra_servers,
        group: groups,
        socks5_port,
        socks5_users,
        bind,
        allow_lan,
        tproxy: tproxy_cfg,
        routing,
    } = cfg.kind
    else {
        return Err("Config must use kind = { Client = { ... } }".into());
    };

    let tuning = cfg.tuning.clone().unwrap_or_default();
    let kcp_tuning = tuning.kcp.clone();
    let quic_tuning = tuning.quic.clone();
    let relay_tuning = tuning.relay.unwrap_or_default();

    let routing_ref = routing.as_ref();
    let primary_pin = routing_ref
        .and_then(|r| r.server_ip.as_deref())
        .and_then(|s| s.parse::<IpAddr>().ok());

    let primary = tunnel::build_connector_ext(
        &primary_cfg.host,
        primary_cfg.port,
        primary_cfg.protocol.as_deref().unwrap_or("quic"),
        primary_cfg.ca_path.clone(),
        primary_cfg.ca_pem.clone(),
        primary_pin,
        primary_cfg.tls.unwrap_or(true),
        cfg.password.as_bytes(),
        &kcp_tuning,
        &quic_tuning,
    )
    .await
    .map_err(|e| format!("primary server setup failed: {e}"))?;

    let mut entries: Vec<(Arc<str>, tunnel::TunnelConnector)> =
        vec![(Arc::from("default"), primary)];
    let mut server_ips = vec![
        primary_pin
            .map(|i| i.to_string())
            .unwrap_or_else(|| primary_cfg.host.clone()),
    ];

    for s in &extra_servers {
        let pin = s.ip.as_deref().and_then(|p| p.parse::<IpAddr>().ok());
        let c = tunnel::build_connector_ext(
            &s.host,
            s.port,
            s.protocol.as_deref().unwrap_or("quic"),
            s.ca_path.clone(),
            s.ca_pem.clone(),
            pin,
            s.tls.unwrap_or(true),
            cfg.password.as_bytes(),
            &kcp_tuning,
            &quic_tuning,
        )
        .await
        .map_err(|e| format!("server {:?} setup failed: {e}", s.name))?;
        entries.push((Arc::from(s.name.as_str()), c));
        server_ips.push(pin.map(|i| i.to_string()).unwrap_or_else(|| s.host.clone()));
    }

    let pool_default = match routing_ref.and_then(|r| r.default.as_deref()) {
        Some("direct") | Some("proxy") | None => None,
        Some(name) => Some(name),
    };
    let known_targets = routing_ref.map(|r| r.tunnel_targets()).unwrap_or_default();
    let pool = ProxyPool::build(entries, groups, pool_default, &known_targets)
        .map_err(|e| format!("server/group config error: {e}"))?;
    pool.log_layout();

    let mut routing_cfg = routing.unwrap_or_default();
    // Ensure fakeip cache (if configured) points to app-writable storage.
    let data_path = PathBuf::from(&data_dir);
    let _ = std::fs::create_dir_all(&data_path);
    if let Some(ref cpath) = routing_cfg.fakeip_cache
        && !Path::new(cpath)
            .parent()
            .map(|p| p.exists())
            .unwrap_or(false)
    {
        routing_cfg.fakeip_cache =
            Some(data_path.join("fakeip.map").to_string_lossy().into_owned());
    }
    let engine = Arc::new(
        RoutingEngine::from_config(&routing_cfg).map_err(|e| format!("routing error: {e}"))?,
    );
    let fake_map = Arc::new(FakeIpMap::new());
    if let Some(ref path) = routing_cfg.fakeip_cache {
        let restored = fake_map.load(path);
        log::info!("fakeip cache restored {restored} entries from {path}");
    }

    let explicit_dns: Vec<SocketAddr> = routing_cfg
        .direct_dns
        .as_ref()
        .map(|o| o.to_vec().iter().filter_map(|s| s.parse().ok()).collect())
        .unwrap_or_default();
    let initial_dns = if !explicit_dns.is_empty() {
        explicit_dns
    } else {
        dns_servers
    };
    let direct = DirectConnector::new(Some(initial_dns)).with_relay_tuning(relay_tuning);
    let direct_resolver = direct.resolver();

    let router = TproxyRouter {
        fake_map: fake_map.clone(),
        routing: engine.clone(),
        direct: direct.clone(),
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let tailscale_state = Arc::new(RwLock::new(TailscaleBridgeState::default()));
    let routing_override = Arc::new(RwLock::new(routing_override_val));
    let running = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let last_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let mut handles: Vec<JoinHandle<()>> = Vec::new();

    // Start probes (tracked so stop_active_session aborts them cleanly).
    handles.extend(tunnel::spawn_probes_handles(pool.clone()));

    // Start rule providers.
    for p in routing_cfg.provider.clone() {
        let engine = engine.clone();
        let direct = direct.clone();
        let pool = pool.clone();
        let interval = Duration::from_secs(p.interval.unwrap_or(86400));
        let via_direct = p.via.as_deref() == Some("direct");
        let name = p.name.clone();
        let url = p.url.clone();
        handles.push(tokio::spawn(async move {
            loop {
                let res = async {
                    let u = httpfetch::parse_url(&url)?;
                    let addr = httpfetch::url_addr(&u);
                    let body = if via_direct {
                        use magicalane::connector::Connector as _;
                        let stream = direct.connect(addr).await?;
                        if u.tls {
                            let tls = httpfetch::tls_wrap(stream, u.host).await?;
                            httpfetch::fetch_over(tls, &u).await?
                        } else {
                            httpfetch::fetch_over(stream, &u).await?
                        }
                    } else {
                        let stream = pool.connect(None, addr, None).await?;
                        if u.tls {
                            let tls = httpfetch::tls_wrap(stream, u.host).await?;
                            httpfetch::fetch_over(tls, &u).await?
                        } else {
                            httpfetch::fetch_over(stream, &u).await?
                        }
                    };
                    Result::<String, anyhow::Error>::Ok(String::from_utf8_lossy(&body).into_owned())
                }
                .await;
                match res {
                    Ok(text) => engine.update_provider(&name, &text),
                    Err(e) => log::warn!("provider {name:?} fetch failed: {e}"),
                }
                tokio::time::sleep(interval).await;
            }
        }));
    }

    // Start mixed SOCKS5 + HTTP proxy inbound (works in both VPN and Local Proxy mode).
    let listen_port =
        socks_port_override.unwrap_or(if socks5_port == 0 { 1080 } else { socks5_port });
    let listen_allow_lan = allow_lan_override.unwrap_or(allow_lan.unwrap_or(false));
    let users = socks5_users.unwrap_or_default();
    let socks5_auth = users
        .first()
        .and_then(|entry| entry.split_once(':'))
        .map(|(u, p)| (u.to_string(), p.to_string()));
    let mut socks = socks5::server::Server::new(
        Some(listen_port),
        if allow_lan_override.is_some() {
            None
        } else {
            bind.as_deref()
        },
        listen_allow_lan,
        users,
        AndroidRoutedConnector {
            pool: pool.clone(),
            router: router.clone(),
            tailscale: tailscale_state.clone(),
            routing_override: routing_override.clone(),
        },
        cfg.bandwidth,
    )
    .await
    .map_err(|e| format!("failed to bind local SOCKS5/HTTP port {listen_port}: {e}"))?
    .with_relay_tuning(relay_tuning);
    handles.push(tokio::spawn(async move {
        let _ = socks.run().await;
    }));

    let mode = if let Some(fd) = tun_fd {
        let dns_mode = match tproxy_cfg.dns_mode_enum() {
            magicalane::config::DnsMode::Off => magicalane::config::DnsMode::FakeIp,
            other => other,
        };
        let aaaa = routing_cfg
            .aaaa
            .as_deref()
            .and_then(AaaaMode::parse)
            .unwrap_or(AaaaMode::Auto);
        let fakeip_filter = Arc::new(RwLock::new(
            routing_cfg.fakeip_filter.clone().unwrap_or_default(),
        ));
        let opts = TunServeOptions {
            tun_v4: magicalane::tun::TUN_ADDR.parse().unwrap(),
            tun_v6: magicalane::tun::TUN_ADDR6.parse().unwrap(),
            mtu: mtu.max(1280),
            dns_mode,
            aaaa,
            v6_intercept: true,
            fakeip_filter,
            drop_dot_853,
            tailscale: tailscale_state.clone(),
            routing_override: routing_override.clone(),
            shutdown: Some(shutdown_rx),
        };
        let cache_path = routing_cfg.fakeip_cache.clone();
        let fake_for_save = fake_map.clone();
        let pool_for_tun = pool.clone();
        let running_flag = running.clone();
        let err_slot = last_error.clone();
        handles.push(tokio::spawn(async move {
            let _fd_guard = CloseOnDrop(fd);
            let res =
                magicalane::tun::serve_fd(fd, opts, pool_for_tun, router, cfg.bandwidth).await;
            if let Err(e) = res {
                let msg = format!("TUN loop exited with error: {e}");
                log::error!("{msg}");
                *err_slot.lock().unwrap() = Some(msg);
            }
            if let Some(path) = cache_path {
                fake_for_save.save(&path);
            }
            running_flag.store(false, std::sync::atomic::Ordering::SeqCst);
        }));
        "vpn"
    } else {
        "proxy"
    };

    Ok((
        ActiveSession {
            mode,
            started_at: Instant::now(),
            socks_port: listen_port,
            socks5_auth,
            shutdown_tx,
            pool,
            direct_resolver,
            tailscale: tailscale_state,
            routing_override,
            handles,
            running,
            last_error,
        },
        server_ips,
    ))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_magicalane_android_core_NativeCore_nativeInit(
    mut env: JNIEnv,
    _cls: JClass,
    files_dir: JString,
) {
    ensure_init();
    let dir = jstr(&mut env, &files_dir);
    if !dir.is_empty() {
        let _ = std::fs::create_dir_all(&dir);
    }
    log::info!("nativeInit filesDir={dir}");
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_magicalane_android_core_NativeCore_nativeValidateConfig(
    mut env: JNIEnv,
    _cls: JClass,
    toml_text: JString,
) -> jstring {
    ensure_init();
    let text = jstr(&mut env, &toml_text);
    let resp = match toml::from_str::<Config>(&text) {
        Err(e) => ValidateResp {
            ok: false,
            error: Some(e.to_string()),
            servers: vec![],
            groups: vec![],
            rules_count: 0,
            dns_mode: "fakeip".into(),
            mode: "off".into(),
            socks5_port: 1080,
            warnings: vec![],
            tailscale: None,
        },
        Ok(cfg) => {
            let tailscale_out = cfg.tailscale.map(|ts| ValidateTailscale {
                enabled: ts.enabled,
                control_url: ts.control_url,
                auth_key: ts.auth_key,
                hostname: ts.hostname,
                magic_dns: ts.magic_dns,
                accept_subnets: ts.accept_subnets,
                proxy_fallback: ts.proxy_fallback,
            });
            match cfg.kind {
                Kind::Server { .. } => ValidateResp {
                    ok: false,
                    error: Some(
                        "Server configs cannot run on Android client; import a Client config."
                            .into(),
                    ),
                    servers: vec![],
                    groups: vec![],
                    rules_count: 0,
                    dns_mode: "fakeip".into(),
                    mode: "off".into(),
                    socks5_port: 1080,
                    warnings: vec![],
                    tailscale: None,
                },
                Kind::Client {
                    proxy,
                    server,
                    group,
                    socks5_port,
                    tproxy,
                    routing,
                    ..
                } => {
                    let mut warnings = Vec::new();
                    let mut servers = Vec::new();
                    let check_ca = |name: &str,
                                    ca_path: &Option<String>,
                                    ca_pem: &Option<String>,
                                    warnings: &mut Vec<String>|
                     -> bool {
                        if ca_pem
                            .as_deref()
                            .map(|s| !s.trim().is_empty())
                            .unwrap_or(false)
                        {
                            return false;
                        }
                        if let Some(p) = ca_path
                            && !p.trim().is_empty()
                            && !Path::new(p).exists()
                        {
                            warnings.push(format!("Server '{name}' CA file missing: {p}"));
                            return true;
                        }
                        false
                    };
                    servers.push(ValidateServer {
                        name: "default".into(),
                        host: proxy.host,
                        port: proxy.port,
                        protocol: proxy.protocol.unwrap_or_else(|| "quic".into()),
                        ca_missing: check_ca(
                            "default",
                            &proxy.ca_path,
                            &proxy.ca_pem,
                            &mut warnings,
                        ),
                        has_ca_pem: proxy
                            .ca_pem
                            .as_deref()
                            .map(|s| !s.trim().is_empty())
                            .unwrap_or(false),
                        ca_path: proxy.ca_path,
                    });
                    for s in server {
                        let missing = check_ca(&s.name, &s.ca_path, &s.ca_pem, &mut warnings);
                        servers.push(ValidateServer {
                            name: s.name,
                            host: s.host,
                            port: s.port,
                            protocol: s.protocol.unwrap_or_else(|| "quic".into()),
                            ca_missing: missing,
                            has_ca_pem: s
                                .ca_pem
                                .as_deref()
                                .map(|v| !v.trim().is_empty())
                                .unwrap_or(false),
                            ca_path: s.ca_path,
                        });
                    }
                    let groups_out = group
                        .into_iter()
                        .map(|g| ValidateGroup {
                            name: g.name,
                            gtype: g.gtype,
                            members: g.servers,
                        })
                        .collect();
                    let mode_str = match tproxy.mode() {
                        TproxyMode::Off => "off",
                        TproxyMode::Tproxy => "tproxy",
                        TproxyMode::Tun => "tun",
                    };
                    let rules_count = routing.as_ref().map(|r| r.rule.len()).unwrap_or(0);
                    ValidateResp {
                        ok: true,
                        error: None,
                        servers,
                        groups: groups_out,
                        rules_count,
                        dns_mode: tproxy.dns_mode().to_string(),
                        mode: mode_str.to_string(),
                        socks5_port,
                        warnings,
                        tailscale: tailscale_out,
                    }
                }
            }
        }
    };
    return_json(&mut env, &resp)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_magicalane_android_core_NativeCore_nativeUnpackBundle(
    mut env: JNIEnv,
    _cls: JClass,
    raw_bytes: JByteArray,
    dest_dir: JString,
) -> jstring {
    ensure_init();
    let dest = jstr(&mut env, &dest_dir);
    let bytes = match env.convert_byte_array(raw_bytes) {
        Ok(b) => b,
        Err(e) => {
            return return_json(
                &mut env,
                &UnpackResp {
                    ok: false,
                    error: Some(e.to_string()),
                    name: String::new(),
                    toml: String::new(),
                    certs_written: vec![],
                    files_written: vec![],
                    warnings: vec![],
                },
            );
        }
    };
    let res = bundle::decode_mgl(&bytes).and_then(|b| bundle::unpack_to_dir(&b, Path::new(&dest)));
    let resp = match res {
        Ok(u) => UnpackResp {
            ok: true,
            error: None,
            name: u.name,
            toml: u.toml,
            certs_written: u.certs_written,
            files_written: u.files_written,
            warnings: u.warnings,
        },
        Err(e) => UnpackResp {
            ok: false,
            error: Some(e.to_string()),
            name: String::new(),
            toml: String::new(),
            certs_written: vec![],
            files_written: vec![],
            warnings: vec![],
        },
    };
    return_json(&mut env, &resp)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_magicalane_android_core_NativeCore_nativePackBundle(
    mut env: JNIEnv,
    _cls: JClass,
    name: JString,
    toml_text: JString,
    base_dir: JString,
) -> jni::sys::jbyteArray {
    ensure_init();
    let name_s = jstr(&mut env, &name);
    let toml_s = jstr(&mut env, &toml_text);
    let base_s = jstr(&mut env, &base_dir);
    let base = if base_s.is_empty() {
        None
    } else {
        Some(Path::new(&base_s))
    };
    match bundle::pack_config_from_toml(&name_s, &toml_s, base).and_then(|b| bundle::encode_mgl(&b))
    {
        Ok(bytes) => env
            .byte_array_from_slice(&bytes)
            .map(|a| a.into_raw())
            .unwrap_or(std::ptr::null_mut()),
        Err(e) => {
            log::error!("nativePackBundle failed: {e}");
            env.new_byte_array(0)
                .map(|a| a.into_raw())
                .unwrap_or(std::ptr::null_mut())
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_magicalane_android_core_NativeCore_nativeStartVpn(
    mut env: JNIEnv,
    _cls: JClass,
    tun_fd: jint,
    toml_text: JString,
    data_dir: JString,
    routing_override: jint,
    drop_dot_853: jboolean,
    mtu: jint,
    dns_servers: JObjectArray,
) -> jstring {
    ensure_init();
    let _lc = lifecycle_lock().lock().unwrap();
    stop_active_session();
    let text = jstr(&mut env, &toml_text);
    let dir = jstr(&mut env, &data_dir);
    let dns = parse_dns_addrs(&jstr_array(&mut env, &dns_servers));
    let res = runtime().block_on(start_common(
        text,
        dir,
        Some(tun_fd as RawFd),
        None,
        Some(false),
        override_from_int(routing_override),
        drop_dot_853 != 0,
        mtu.max(1280) as usize,
        dns,
    ));
    let resp = match res {
        Ok((sess, ips)) => {
            let port = sess.socks_port;
            let (socks_user, socks_pass) = sess
                .socks5_auth
                .clone()
                .map(|(u, p)| (Some(u), Some(p)))
                .unwrap_or((None, None));
            *global_err().lock().unwrap() = None;
            *session_slot().lock().unwrap() = Some(sess);
            StartResp {
                ok: true,
                error: None,
                socks_port: port,
                socks_user,
                socks_pass,
                server_ips: ips,
            }
        }
        Err(e) => {
            log::error!("nativeStartVpn failed: {e}");
            *global_err().lock().unwrap() = Some(e.clone());
            unsafe {
                libc::close(tun_fd as RawFd);
            }
            StartResp {
                ok: false,
                error: Some(e),
                socks_port: 0,
                socks_user: None,
                socks_pass: None,
                server_ips: vec![],
            }
        }
    };
    return_json(&mut env, &resp)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_magicalane_android_core_NativeCore_nativeStartLocalProxy(
    mut env: JNIEnv,
    _cls: JClass,
    toml_text: JString,
    data_dir: JString,
    socks_port_override: jint,
    allow_lan_override: jboolean,
    routing_override: jint,
    dns_servers: JObjectArray,
) -> jstring {
    ensure_init();
    let _lc = lifecycle_lock().lock().unwrap();
    stop_active_session();
    let text = jstr(&mut env, &toml_text);
    let dir = jstr(&mut env, &data_dir);
    let dns = parse_dns_addrs(&jstr_array(&mut env, &dns_servers));
    let port_opt = if socks_port_override > 0 {
        Some(socks_port_override as u16)
    } else {
        None
    };
    let res = runtime().block_on(start_common(
        text,
        dir,
        None,
        port_opt,
        Some(allow_lan_override != 0),
        override_from_int(routing_override),
        false,
        1500,
        dns,
    ));
    let resp = match res {
        Ok((sess, ips)) => {
            let port = sess.socks_port;
            let (socks_user, socks_pass) = sess
                .socks5_auth
                .clone()
                .map(|(u, p)| (Some(u), Some(p)))
                .unwrap_or((None, None));
            *global_err().lock().unwrap() = None;
            *session_slot().lock().unwrap() = Some(sess);
            StartResp {
                ok: true,
                error: None,
                socks_port: port,
                socks_user,
                socks_pass,
                server_ips: ips,
            }
        }
        Err(e) => {
            log::error!("nativeStartLocalProxy failed: {e}");
            *global_err().lock().unwrap() = Some(e.clone());
            StartResp {
                ok: false,
                error: Some(e),
                socks_port: 0,
                socks_user: None,
                socks_pass: None,
                server_ips: vec![],
            }
        }
    };
    return_json(&mut env, &resp)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_magicalane_android_core_NativeCore_nativeStop(
    _env: JNIEnv,
    _cls: JClass,
) -> jboolean {
    ensure_init();
    let _lc = lifecycle_lock().lock().unwrap();
    stop_active_session();
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_magicalane_android_core_NativeCore_nativeUpdateNetwork(
    mut env: JNIEnv,
    _cls: JClass,
    dns_servers: JObjectArray,
    reset_connections: jboolean,
) {
    ensure_init();
    let addrs = parse_dns_addrs(&jstr_array(&mut env, &dns_servers));
    if !addrs.is_empty() {
        dns::resolve::set_fallback_nameservers(addrs.clone());
    }
    let maybe_pool_and_resolver = {
        let guard = session_slot().lock().unwrap();
        guard
            .as_ref()
            .map(|s| (s.pool.clone(), s.direct_resolver.clone()))
    };
    if let Some((pool, resolver)) = maybe_pool_and_resolver {
        if !addrs.is_empty() {
            resolver.set_upstreams(addrs);
        }
        if reset_connections != 0 {
            runtime().spawn(async move {
                pool.reset_connections().await;
                log::info!("Network handover: reset transport connections");
            });
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_magicalane_android_core_NativeCore_nativeUpdateTailscale(
    mut env: JNIEnv,
    _cls: JClass,
    socks_port: jint,
    udp_port: jint,
    dns_port: jint,
    subnets_json: JString,
    magic_dns_suffix: JString,
    peer_hosts_json: JString,
    route_via_proxy_fallback: jboolean,
    bridge_token: JString,
) {
    ensure_init();
    let subnets_s = jstr(&mut env, &subnets_json);
    let suffix_s = jstr(&mut env, &magic_dns_suffix);
    let hosts_s = jstr(&mut env, &peer_hosts_json);
    let token_s = jstr(&mut env, &bridge_token);
    let peer_hosts: HashSet<String> = serde_json::from_str::<Vec<String>>(&hosts_s)
        .unwrap_or_default()
        .into_iter()
        .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();
    let extra_subnets = parse_cidr_list(&subnets_s);

    if let Some(sess) = session_slot().lock().unwrap().as_ref() {
        let mut st = sess.tailscale.write().unwrap();
        st.socks_port = socks_port.max(0) as u16;
        st.udp_port = udp_port.max(0) as u16;
        st.dns_port = dns_port.max(0) as u16;
        st.bridge_token = if token_s.trim().is_empty() {
            None
        } else {
            Some(token_s)
        };
        st.extra_subnets = extra_subnets;
        st.magic_dns_suffix = if suffix_s.trim().is_empty() {
            None
        } else {
            Some(suffix_s)
        };
        st.peer_hosts = peer_hosts;
        st.route_via_proxy_fallback = route_via_proxy_fallback != 0;
        log::info!(
            "Tailscale state updated: socks={} udp={} dns={} fallback={}",
            st.socks_port,
            st.udp_port,
            st.dns_port,
            st.route_via_proxy_fallback
        );
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_magicalane_android_core_NativeCore_nativeSetRoutingOverride(
    _env: JNIEnv,
    _cls: JClass,
    override_mode: jint,
) {
    ensure_init();
    if let Some(sess) = session_slot().lock().unwrap().as_ref() {
        *sess.routing_override.write().unwrap() = override_from_int(override_mode);
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_magicalane_android_core_NativeCore_nativeGetStatsJson(
    mut env: JNIEnv,
    _cls: JClass,
) -> jstring {
    ensure_init();
    let (tx, rx) = proxy::traffic_counters();
    let resp = {
        let guard = session_slot().lock().unwrap();
        match guard.as_ref() {
            Some(s) => StatsResp {
                running: s.running.load(std::sync::atomic::Ordering::SeqCst),
                mode: s.mode.to_string(),
                tx_bytes: tx,
                rx_bytes: rx,
                active_relays: proxy::active_relays(),
                uptime_secs: s.started_at.elapsed().as_secs(),
                socks_port: s.socks_port,
                last_error: s.last_error.lock().unwrap().clone(),
                pool: Some(s.pool.snapshot()),
            },
            None => StatsResp {
                running: false,
                mode: "stopped".into(),
                tx_bytes: tx,
                rx_bytes: rx,
                active_relays: proxy::active_relays(),
                uptime_secs: 0,
                socks_port: 0,
                last_error: global_err().lock().unwrap().clone(),
                pool: None,
            },
        }
    };
    return_json(&mut env, &resp)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_magicalane_android_core_NativeCore_nativeGetLogsJson(
    mut env: JNIEnv,
    _cls: JClass,
    limit: jint,
) -> jstring {
    ensure_init();
    let lines = log_ring().tail(limit.clamp(1, LOG_CAP as i32) as usize);
    return_json(&mut env, &lines)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_magicalane_android_core_NativeCore_nativeProbeNow(
    _env: JNIEnv,
    _cls: JClass,
) {
    ensure_init();
    let pool = session_slot()
        .lock()
        .unwrap()
        .as_ref()
        .map(|s| s.pool.clone());
    if let Some(pool) = pool {
        runtime().spawn(async move {
            pool.probe_once().await;
        });
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_magicalane_android_core_NativeCore_nativeRunSelfTest(
    mut env: JNIEnv,
    _cls: JClass,
    socks_port: jint,
    target_url: JString,
) -> jstring {
    ensure_init();
    let url = jstr(&mut env, &target_url);
    let socks5_auth = session_slot()
        .lock()
        .unwrap()
        .as_ref()
        .and_then(|s| s.socks5_auth.clone());
    let resp = runtime().block_on(async move {
        let started = Instant::now();
        let res = tokio::time::timeout(Duration::from_secs(10), async {
            let u = httpfetch::parse_url(&url).map_err(|e| e.to_string())?;
            let addr = httpfetch::url_addr(&u);
            let mut tcp = tokio::net::TcpStream::connect(SocketAddr::from((
                [127, 0, 0, 1],
                socks_port as u16,
            )))
            .await
            .map_err(|e| format!("local proxy connect failed: {e}"))?;
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            if let Some((user, pass)) = socks5_auth {
                tcp.write_all(&[0x05, 0x01, 0x02])
                    .await
                    .map_err(|e| e.to_string())?;
                let mut g = [0u8; 2];
                tcp.read_exact(&mut g).await.map_err(|e| e.to_string())?;
                if g != [0x05, 0x02] {
                    return Err("SOCKS5 auth method rejected".into());
                }
                let ub = user.as_bytes();
                let pb = pass.as_bytes();
                let mut auth = Vec::with_capacity(3 + ub.len() + pb.len());
                auth.push(0x01);
                auth.push(ub.len() as u8);
                auth.extend_from_slice(ub);
                auth.push(pb.len() as u8);
                auth.extend_from_slice(pb);
                tcp.write_all(&auth).await.map_err(|e| e.to_string())?;
                let mut ar = [0u8; 2];
                tcp.read_exact(&mut ar).await.map_err(|e| e.to_string())?;
                if ar != [0x01, 0x00] {
                    return Err("SOCKS5 auth failed".into());
                }
            } else {
                tcp.write_all(&[0x05, 0x01, 0x00])
                    .await
                    .map_err(|e| e.to_string())?;
                let mut g = [0u8; 2];
                tcp.read_exact(&mut g).await.map_err(|e| e.to_string())?;
                if g != [0x05, 0x00] {
                    return Err("SOCKS5 greeting rejected".into());
                }
            }
            let mut req = vec![0x05, 0x01, 0x00];
            match addr {
                socks5::proto::Addr::SocketAddr(sa) => match sa.ip() {
                    IpAddr::V4(v4) => {
                        req.push(0x01);
                        req.extend_from_slice(&v4.octets());
                    }
                    IpAddr::V6(v6) => {
                        req.push(0x04);
                        req.extend_from_slice(&v6.octets());
                    }
                },
                socks5::proto::Addr::DomainName(ref h, _) => {
                    req.push(0x03);
                    req.push(h.len() as u8);
                    req.extend_from_slice(h);
                }
            }
            let port = match &addr {
                socks5::proto::Addr::SocketAddr(sa) => sa.port(),
                socks5::proto::Addr::DomainName(_, p) => *p,
            };
            req.extend_from_slice(&port.to_be_bytes());
            tcp.write_all(&req).await.map_err(|e| e.to_string())?;
            let mut hdr = [0u8; 4];
            tcp.read_exact(&mut hdr).await.map_err(|e| e.to_string())?;
            if hdr[1] != 0x00 {
                return Err(format!("SOCKS5 reply code {}", hdr[1]));
            }
            match hdr[3] {
                0x01 => {
                    let mut b = [0u8; 6];
                    tcp.read_exact(&mut b).await.map_err(|e| e.to_string())?;
                }
                0x04 => {
                    let mut b = [0u8; 18];
                    tcp.read_exact(&mut b).await.map_err(|e| e.to_string())?;
                }
                0x03 => {
                    let mut l = [0u8; 1];
                    tcp.read_exact(&mut l).await.map_err(|e| e.to_string())?;
                    let mut b = vec![0u8; l[0] as usize + 2];
                    tcp.read_exact(&mut b).await.map_err(|e| e.to_string())?;
                }
                _ => {}
            }
            let body = if u.tls {
                let tls = httpfetch::tls_wrap(tcp, u.host)
                    .await
                    .map_err(|e| e.to_string())?;
                httpfetch::fetch_over(tls, &u)
                    .await
                    .map_err(|e| e.to_string())?
            } else {
                httpfetch::fetch_over(tcp, &u)
                    .await
                    .map_err(|e| e.to_string())?
            };
            Ok::<String, String>(String::from_utf8_lossy(&body).chars().take(160).collect())
        })
        .await;
        let latency_ms = started.elapsed().as_millis() as u64;
        match res {
            Ok(Ok(snippet)) => SelfTestResp {
                ok: true,
                status_code: Some(200),
                latency_ms,
                body_snippet: Some(snippet),
                error: None,
            },
            Ok(Err(e)) => SelfTestResp {
                ok: false,
                status_code: None,
                latency_ms,
                body_snippet: None,
                error: Some(e),
            },
            Err(_) => SelfTestResp {
                ok: false,
                status_code: None,
                latency_ms,
                body_snippet: None,
                error: Some("self-test timed out (10s)".into()),
            },
        }
    });
    return_json(&mut env, &resp)
}
