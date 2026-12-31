use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct Config {
    pub kind: Kind,
    pub password: String,
    /// Server-side DNS ([dns] upstream/cache_size).
    pub dns: Option<ServerDns>,
    pub bandwidth: usize,
    pub verbose: bool,
    pub tuning: Option<Tuning>,
    /// Live status page ([status]; client kind — see `StatusConfig`).
    pub status: Option<StatusConfig>,
    /// Optional embedded Tailscale/Headscale client settings synced with client configs.
    #[serde(default)]
    pub tailscale: Option<TailscaleConfig>,
}

/// Optional `[tailscale]` client configuration (used by Android embedded `tsnet`
/// and portable config sync so Headscale/Tailscale settings travel in `client.toml`).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct TailscaleConfig {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub control_url: Option<String>,
    #[serde(default)]
    pub auth_key: Option<String>,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub magic_dns: Option<bool>,
    #[serde(default)]
    pub accept_subnets: Option<bool>,
    #[serde(default)]
    pub proxy_fallback: Option<bool>,
}

/// Transport & relay tuning knobs (see `KcpTuning` / `QuicTuning` / `RelayTuning`).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Tuning {
    pub kcp: Option<KcpTuning>,
    pub quic: Option<QuicTuning>,
    pub relay: Option<RelayTuning>,
}

/// TCP relay lifecycle & dead-peer detection (`[tuning.relay]`).
///
/// Applies on both server and client (gateway tproxy, direct, socks5/http):
///
/// ```toml
/// [tuning.relay]
/// half_close_timeout = 60   # seconds idle after first FIN/EOF before teardown (0 = off)
/// keepalive_idle = 60       # seconds idle before TCP keepalive probes start (0 = off)
/// keepalive_interval = 15   # seconds between unacknowledged keepalive probes
/// keepalive_retries = 5     # unacknowledged probes before the kernel drops the peer
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct RelayTuning {
    #[serde(default = "d_half_close_timeout")]
    pub half_close_timeout: u64,
    #[serde(default = "d_keepalive_idle")]
    pub keepalive_idle: u64,
    #[serde(default = "d_keepalive_interval")]
    pub keepalive_interval: u64,
    #[serde(default = "d_keepalive_retries")]
    pub keepalive_retries: u32,
}

fn d_half_close_timeout() -> u64 {
    60
}
fn d_keepalive_idle() -> u64 {
    60
}
fn d_keepalive_interval() -> u64 {
    15
}
fn d_keepalive_retries() -> u32 {
    5
}

impl Default for RelayTuning {
    fn default() -> Self {
        Self {
            half_close_timeout: d_half_close_timeout(),
            keepalive_idle: d_keepalive_idle(),
            keepalive_interval: d_keepalive_interval(),
            keepalive_retries: d_keepalive_retries(),
        }
    }
}

impl RelayTuning {
    /// Idle grace on the remaining direction after the first EOF (`None` when 0).
    pub fn half_close_duration(&self) -> Option<std::time::Duration> {
        (self.half_close_timeout > 0)
            .then(|| std::time::Duration::from_secs(self.half_close_timeout))
    }
}

/// KCP parameters (mirrors kcp's classic tune knobs).
///
/// ```toml
/// [tuning.kcp]
/// interval = 10        # internal clock ms
/// nodelay = true       # turbo mode level 1
/// resend = 2           # fast retransmit aggressiveness (0 = off)
/// nc = true            # true = disable congestion control
/// sndwnd = 512         # send window (packets)
/// rcvwnd = 512         # receive window (packets)
/// mtu = 1200
/// ```
#[derive(Debug, Clone, Deserialize)]
pub struct KcpTuning {
    #[serde(default = "d_kcp_interval")]
    pub interval: i32,
    #[serde(default = "d_true")]
    pub nodelay: bool,
    #[serde(default = "d_kcp_resend")]
    pub resend: i32,
    #[serde(default = "d_true")]
    pub nc: bool,
    #[serde(default = "d_kcp_wnd")]
    pub sndwnd: u16,
    #[serde(default = "d_kcp_wnd")]
    pub rcvwnd: u16,
    #[serde(default = "d_kcp_mtu")]
    pub mtu: usize,
}

fn d_true() -> bool {
    true
}
fn d_kcp_interval() -> i32 {
    10
}
fn d_kcp_resend() -> i32 {
    2
}
fn d_kcp_wnd() -> u16 {
    512
}
fn d_kcp_mtu() -> usize {
    1200
}

impl Default for KcpTuning {
    fn default() -> Self {
        Self {
            interval: d_kcp_interval(),
            nodelay: true,
            resend: d_kcp_resend(),
            nc: true,
            sndwnd: d_kcp_wnd(),
            rcvwnd: d_kcp_wnd(),
            mtu: d_kcp_mtu(),
        }
    }
}

/// QUIC transport parameters.
///
/// ```toml
/// [tuning.quic]
/// congestion = "bbr"        # cubic (default) | bbr | new-reno
/// send_window = 16777216    # bytes; None keeps quinn's default
/// receive_window = 16777216
/// stream_receive_window = 8388608
/// max_concurrent_bi_streams = 1024
/// idle_timeout = 60         # seconds; drop a silent connection after this long
/// keep_alive = 15           # seconds; ping an idle connection so it never hits idle_timeout
/// ```
///
/// `max_concurrent_bi_streams` caps simultaneously open relay
/// streams per connection — every tunneled TCP connection is one
/// bi-stream, so a LAN gateway serving several devices holds far more
/// than quinn's stock 100; at the cap `open_bi` pends and every new
/// connection silently hangs until older ones close. Default 1024.
///
/// `idle_timeout` / `keep_alive` keep the shared connection alive
/// through long silent waits (LLM prefill, slow origins). quinn's
/// stock 30 s idle timeout with no keep-alive tears the connection —
/// and every tunneled TCP flow on it — down whenever no packet is
/// *received* for 30 s, even though both peers are fine. Defaults:
/// 60 s / 15 s. The effective idle timeout is the smaller of the two
/// peers' values, so a server on an older binary still benefits from
/// the client's keep-alive pings.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct QuicTuning {
    #[serde(default)]
    pub congestion: Option<String>,
    #[serde(default)]
    pub send_window: Option<u64>,
    #[serde(default)]
    pub receive_window: Option<u64>,
    #[serde(default)]
    pub stream_receive_window: Option<u64>,
    #[serde(default)]
    pub max_concurrent_bi_streams: Option<u32>,
    /// Seconds without a received packet before the connection is
    /// considered lost. Default 60.
    #[serde(default)]
    pub idle_timeout: Option<u64>,
    /// Seconds of silence between keep-alive pings. Default 15.
    /// `0` disables keep-alives.
    #[serde(default)]
    pub keep_alive: Option<u64>,
}

impl QuicTuning {
    pub fn congestion_name(&self) -> &str {
        self.congestion.as_deref().unwrap_or("bbr")
    }
}

/// Transport protocol carrying the tunnel.
///
/// - `quic` (default): QUIC with built-in TLS (quinn)
/// - `kcp`: reliable UDP, optionally wrapped in TLS (`tls` flag, default true)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum Protocol {
    #[default]
    Quic,
    Kcp,
    Tcp,
}

impl Protocol {
    pub fn from_opt(s: &Option<String>) -> Option<Self> {
        match s.as_deref() {
            None | Some("quic") => Some(Self::Quic),
            Some("kcp") => Some(Self::Kcp),
            Some("tcp") => Some(Self::Tcp),
            _ => None,
        }
    }
}

#[derive(Debug, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum Kind {
    Server {
        port: u16,
        ca: Option<String>,
        key: Option<String>,
        protocol: Option<String>,
        tls: Option<bool>,
    },
    Client {
        proxy: ProxyConfig,
        /// Additional tunnel servers (the primary in `proxy` is named
        /// "default"; groups/rules reference entries by name).
        #[serde(default)]
        server: Vec<ServerSpec>,
        /// Automatic proxy groups over servers (url-test / fallback /
        /// load-balance). No manual mode: the strategy always decides.
        #[serde(default)]
        group: Vec<GroupSpec>,
        socks5_port: u16,
        /// SOCKS5/HTTP users ("user:pass" entries); absent = no auth.
        /// NOTE: with no auth, bind defaults to 127.0.0.1 — set
        /// allow_lan (and auth!) to expose the port to the network.
        socks5_users: Option<Vec<String>>,
        /// Bind address override (wins over allow_lan).
        bind: Option<String>,
        /// true = bind 0.0.0.0 (LAN-exposed); default false (127.0.0.1).
        allow_lan: Option<bool>,
        tproxy: TransparentProxyConfig,
        routing: Option<RoutingSpec>,
    },
}

#[derive(Debug, Deserialize)]
pub struct ProxyConfig {
    pub host: String,
    pub port: u16,
    pub ca_path: Option<String>,
    #[serde(default)]
    pub ca_pem: Option<String>,
    pub protocol: Option<String>,
    pub tls: Option<bool>,
}

/// An additional tunnel server (`[[kind.Client.server]]`).
///
/// ```toml
/// [[kind.Client.server]]
/// name = "work"           # required, unique; referenced by rules/groups
/// host = "b.example.com"
/// port = 4433
/// protocol = "kcp"        # quic (default) | kcp — mixed freely
/// ip = "203.0.113.9"      # optional pin (skip DNS for this server)
/// ```
#[derive(Debug, Clone, Deserialize)]
pub struct ServerSpec {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub ca_path: Option<String>,
    #[serde(default)]
    pub ca_pem: Option<String>,
    pub protocol: Option<String>,
    pub tls: Option<bool>,
    /// Optional pinned IP (anti-pollution bootstrap, per server).
    pub ip: Option<String>,
}

/// An automatic proxy group (`[[kind.Client.group]]`).
///
/// ```toml
/// [[kind.Client.group]]
/// name = "auto"
/// type = "url-test"        # url-test | fallback | load-balance
/// servers = ["default", "work"]   # server or group names (no cycles)
/// url = "http://www.gstatic.com/generate_204"   # probe (default)
/// interval = 300          # seconds
/// tolerance = 50          # ms; url-test hysteresis
/// strategy = "round-robin"  # load-balance only: round-robin | sticky
/// ```
#[derive(Debug, Clone, Deserialize)]
pub struct GroupSpec {
    pub name: String,
    /// "url-test" | "fallback" | "load-balance".
    pub gtype: String,
    /// Ordered member names (servers or groups).
    pub servers: Vec<String>,
    /// Probe URL (HTTP 204-style; default gstatic).
    pub url: Option<String>,
    /// Probe interval seconds (default 300).
    pub interval: Option<u64>,
    /// url-test switch hysteresis in ms (default 50).
    pub tolerance: Option<u64>,
    /// load-balance strategy: "round-robin" (default) | "sticky".
    pub strategy: Option<String>,
}

/// Client-side transparent interception.
///
/// ```toml
/// [kind.Client.tproxy]
/// mode = "tproxy"     # off (default) | tproxy | tun
/// tcp_port = 7895     # transparent TCP listener (tproxy mode)
/// udp_port = 7896     # transparent UDP listener (tproxy mode)
/// dns_port = 15353    # DNS module listener; udp/53 is redirected here.
///                     # 0 disables DNS interception.
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TproxyMode {
    Off,
    Tproxy,
    Tun,
}

#[derive(Debug, Deserialize)]
pub struct TransparentProxyConfig {
    pub mode: Option<TproxyMode>,
    pub tcp_port: u16,
    pub udp_port: u16,
    pub dns_port: Option<u16>,
    /// Gateway mode (default `false`): intercept FORWARDED traffic too
    /// (iptables PREROUTING), turning the client into a transparent
    /// router for LAN devices. Workstation mode intercepts only local
    /// traffic. Tunnel-server traffic is exempted by address (v4+v6);
    /// single-NIC gateways rely on the source-address exemption since
    /// server responses share the LAN interface.
    pub gateway: Option<bool>,
    /// Bypass-router mode (default `false`, implies `gateway = true`):
    /// make the gateway usable as a LAN device's DEFAULT ROUTE and DNS
    /// server ("one-box bypass router"): enables IPv4 forwarding, a
    /// FORWARD accept rule and POSTROUTING MASQUERADE for traffic the
    /// transparent plane does not intercept (ICMP, other IP protocols),
    /// plus DNS-over-TCP on dns_port (udp/53 AND tcp/53 redirected).
    /// IPv4 plane only; the v6 plane keeps its own behavior.
    pub bypass_router: Option<bool>,
    /// `"tunnel"` (default) — queries relayed through the tunnel;
    /// `"fakeip"` — answered locally with fake tokens (see src/dns/fakeip.rs);
    /// `"off"` — dns_port is ignored.
    pub dns_mode: Option<String>,
}

/// DNS interception mode (`[kind.Client.tproxy] dns_mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DnsMode {
    #[default]
    Tunnel,
    FakeIp,
    Off,
}

impl DnsMode {
    pub fn parse(s: &str) -> Self {
        match s {
            "fakeip" => Self::FakeIp,
            "off" => Self::Off,
            _ => Self::Tunnel,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tunnel => "tunnel",
            Self::FakeIp => "fakeip",
            Self::Off => "off",
        }
    }
}

impl TransparentProxyConfig {
    pub fn mode(&self) -> TproxyMode {
        self.mode.unwrap_or(TproxyMode::Off)
    }
    pub fn gateway(&self) -> bool {
        // bypass_router implies gateway mode (field doc): a config with
        // only `bypass_router = true` must get the full gateway story
        // (PRINTEROUTING interception, wildcard DNS) plus the bypass
        // extras — previously it silently installed neither.
        self.gateway.unwrap_or(false) || self.bypass_router.unwrap_or(false)
    }
    /// Raw bypass-router flag (`gateway()` already includes it).
    pub fn bypass_router(&self) -> bool {
        self.bypass_router.unwrap_or(false)
    }
    pub fn dns_port(&self) -> u16 {
        self.dns_port.unwrap_or(0)
    }
    pub fn dns_mode(&self) -> &str {
        self.dns_mode.as_deref().unwrap_or("tunnel")
    }
    pub fn dns_mode_enum(&self) -> DnsMode {
        DnsMode::parse(self.dns_mode())
    }
}

/// Split-routing configuration (`[kind.Client.routing]`).
///
/// ```toml
/// [kind.Client.routing]
/// default = "proxy"                 # unmatched → proxy | direct
/// aaaa = "auto"                     # auto | fake | empty (fakeip mode)
/// direct_dns = "223.5.5.5:53"      # resolver for direct domains
/// server_ip = "203.0.113.10"       # pin server IP (anti-pollution bootstrap)
///
/// [[kind.Client.routing.rule]]
/// domain_suffix = ["cn", "baidu.com"]
/// action = "direct"
/// ```
#[derive(Debug, Default, Deserialize)]
pub struct RoutingSpec {
    /// `"proxy"` (default) or `"direct"` for unmatched connections.
    pub default: Option<String>,
    /// AAAA strategy in fakeip mode: `auto` (default) | `fake` | `empty`.
    pub aaaa: Option<String>,
    /// Resolver(s) for direct-routed domains: a single "ip:port" or a
    /// list (racing + failover). Default: all nameservers in resolv.conf.
    pub direct_dns: Option<OneOrMany>,
    /// Optional pinned server IP (bootstrapping without plaintext DNS).
    pub server_ip: Option<String>,
    /// Directory holding per-country CIDR lists for `geoip` rules
    /// (default "/etc/magicalane/geoip"; `geoip = "cn"` loads cn.txt).
    pub geoip_dir: Option<String>,
    /// Domains that must NOT get fake tokens (STUN/NTP/games/captive
    /// portals): answered with REAL resolution instead. Suffix match,
    /// leading "*." optional: ["stun.*.*", "*.ntp.org", "localhost"].
    pub fakeip_filter: Option<Vec<String>>,
    /// Persist the fake-IP map across restarts (path). Absent = off.
    pub fakeip_cache: Option<String>,
    /// Ordered rules; first match wins.
    #[serde(default)]
    pub rule: Vec<RoutingRule>,
    /// Remote rule providers (fetched by URL, refreshed on interval).
    #[serde(default)]
    pub provider: Vec<ProviderSpec>,
}

/// A remote rule list: fetched over HTTP(S), auto-refreshed, swapped
/// atomically into the engine (no restart).
///
/// ```toml
/// [[kind.Client.routing.provider]]
/// name = "china-domains"
/// url = "https://example.com/china.txt"
/// interval = 86400        # seconds (default: daily)
/// via = "proxy"           # fetch through the tunnel (default) | "direct"
/// action = "direct"
/// ```
#[derive(Debug, Clone, Deserialize)]
pub struct ProviderSpec {
    pub name: String,
    pub url: String,
    /// Refresh interval in seconds (default 86400).
    pub interval: Option<u64>,
    /// Fetch path: "proxy" (through the tunnel, default) or "direct".
    pub via: Option<String>,
    /// Action for matched entries: "direct" (default), "proxy", or a
    /// server/group name.
    pub action: Option<String>,
}

impl RoutingSpec {
    /// Names referenced by rules/providers/default (for pool
    /// validation at startup): every non-"proxy" action string and a
    /// named default. "direct" excluded (not a tunnel target).
    pub fn tunnel_targets(&self) -> Vec<String> {
        let mut out = Vec::new();
        for r in &self.rule {
            if let Some(a) = &r.action
                && a != "direct"
                && a != "proxy"
                && !out.contains(a)
            {
                out.push(a.clone());
            }
        }
        for p in &self.provider {
            if let Some(a) = &p.action
                && a != "direct"
                && a != "proxy"
                && !out.contains(a)
            {
                out.push(a.clone());
            }
        }
        if let Some(d) = &self.default
            && d != "direct"
            && d != "proxy"
            && !out.contains(d)
        {
            out.push(d.clone());
        }
        out
    }
}

/// One routing rule. Omitted fields don't match; a rule with several
/// match fields creates one matcher per field (each checked in order).
#[derive(Debug, Default, Deserialize)]
pub struct RoutingRule {
    /// Label-aligned suffix: `qq.com` matches `weixin.qq.com`.
    pub domain_suffix: Option<Vec<String>>,
    /// Exact domain match (case-insensitive).
    pub domain: Option<Vec<String>>,
    /// Real-IP connections in these CIDRs (v4 and v6).
    pub ip_cidr: Option<Vec<String>>,
    /// Loyalsoldier/v2ray suffix list file, one domain per line.
    /// Lines containing `/` are parsed as CIDRs, so one file may mix
    /// domains and IP ranges (auto-detected per line).
    pub list_file: Option<String>,
    /// Substring (keyword) match, case-insensitive.
    pub domain_keyword: Option<Vec<String>>,
    /// Country code rule (`geoip = "cn"`): loads `<geoip_dir>/<cc>.txt`
    /// (plain CIDR list, chnroutes2/gaoyifan format). Matches real-IP
    /// connections; inert with a warning if the file is missing.
    pub geoip: Option<String>,
    /// `"direct"` (default when omitted), `"proxy"`, or a SERVER /
    /// GROUP name from `[[server]]`/`[[group]]` (e.g. `"work"`):
    /// matched traffic uses that tunnel target.
    pub action: Option<String>,
}

/// A config value that accepts either a single string or a list
/// (`upstream = "1.1.1.1:53"` or `upstream = ["1.1.1.1:53", "8.8.8.8:53"]`).
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl OneOrMany {
    pub fn to_vec(&self) -> Vec<String> {
        match self {
            OneOrMany::One(s) => vec![s.clone()],
            OneOrMany::Many(v) => v.clone(),
        }
    }
}

/// Server-side DNS configuration (`[dns]`).
///
/// ```toml
/// [dns]
/// upstream = ["1.1.1.1:53", "8.8.8.8:53"]   # racing + failover
/// cache_size = 4096                          # answer cache cap (0 = off)
/// ```
#[derive(Debug, Default, Deserialize)]
pub struct ServerDns {
    /// Racing upstream list (default: every nameserver in resolv.conf).
    pub upstream: Option<OneOrMany>,
    /// Cache entry cap (default 4096; 0 disables caching).
    pub cache_size: Option<usize>,
}

/// Live status-page configuration (`[status]`, client kind).
///
/// Serves a read-only HTML view of client health on a localhost-only
/// listener: instance info, listeners, routing-pool health, a per-transport
/// probe matrix over `[[status.target]]` entries (with UDP-vs-TCP
/// divergence hints), and a ring of recent events. Absent = off.
///
/// ```toml
/// [status]
/// bind = "127.0.0.1:8280"        # listener (localhost-only default)
/// refresh = 5                    # page auto-refresh seconds
/// interval = 30                  # probe cadence per target (staggered)
/// timeout = 8                    # per-probe timeout seconds
/// url = "http://api.ipify.org/"  # through-tunnel probe (body = exit IP)
///
/// [[status.target]]
/// name = "korea-quic"            # unique row label
/// server = "korea"               # grouping key for divergence hints
/// transport = "quic"             # quic | kcp | tcp
/// host = "kr.example.com"
/// port = 4433
/// # password = "shared-or-own"   # default: top-level `password`
/// # ca_path = "certs/ca.pem"     # default: primary proxy's CA
/// # tls = true                   # kcp/tcp transport TLS (default true)
/// ```
#[derive(Debug, Clone, Deserialize)]
pub struct StatusConfig {
    /// HTTP listener for the status page (default "127.0.0.1:8280").
    /// Kept localhost-only by default: the page shows topology details
    /// the proxy ports intentionally keep behind auth.
    #[serde(default = "d_status_bind")]
    pub bind: String,
    /// Page auto-refresh in seconds (default 5).
    #[serde(default = "d_status_refresh")]
    pub refresh: u64,
    /// Probe cadence per target in seconds (default 30). Targets are
    /// staggered across the interval so probes never pile up.
    #[serde(default = "d_status_interval")]
    pub interval: u64,
    /// Per-probe timeout in seconds (default 8).
    #[serde(default = "d_status_timeout")]
    pub timeout: u64,
    /// Through-tunnel probe URL (default `http://api.ipify.org/`): the
    /// response body is parsed for the exit IP. Any URL works for a
    /// plain reachability probe.
    #[serde(default = "d_status_url")]
    pub url: String,
    /// Probe matrix rows. Unreferenced by routing — a private pool the
    /// status module probes on its own cadence.
    #[serde(default)]
    pub target: Vec<StatusTarget>,
}

fn d_status_bind() -> String {
    "127.0.0.1:8280".into()
}
fn d_status_refresh() -> u64 {
    5
}
fn d_status_interval() -> u64 {
    30
}
fn d_status_timeout() -> u64 {
    8
}
fn d_status_url() -> String {
    "http://api.ipify.org/".into()
}

impl Default for StatusConfig {
    fn default() -> Self {
        Self {
            bind: d_status_bind(),
            refresh: d_status_refresh(),
            interval: d_status_interval(),
            timeout: d_status_timeout(),
            url: d_status_url(),
            target: Vec::new(),
        }
    }
}

/// One status-probe row (`[[status.target]]`): a remote tunnel server
/// × transport to health-check independently of routing.
#[derive(Debug, Clone, Deserialize)]
pub struct StatusTarget {
    /// Unique row label (e.g. "korea-quic").
    pub name: String,
    /// Grouping key for divergence hints (e.g. "korea"); default = name.
    #[serde(default)]
    pub server: Option<String>,
    /// Transport: `quic` | `kcp` | `tcp`.
    pub transport: String,
    pub host: String,
    pub port: u16,
    /// Server password; default = top-level `password`.
    #[serde(default)]
    pub password: Option<String>,
    /// CA bundle for the tunnel TLS; default = primary proxy's CA.
    #[serde(default)]
    pub ca_path: Option<String>,
    /// Inline PEM CA certificate (alternative to `ca_path`).
    #[serde(default)]
    pub ca_pem: Option<String>,
    /// TLS for kcp/tcp transports (default true).
    #[serde(default)]
    pub tls: Option<bool>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tproxy(toml: &str) -> TransparentProxyConfig {
        let text = format!(
            "password = \"x\"\nbandwidth = 65536\nverbose = true\nkind = {{ Client = {{ proxy = {{ host = \"h\", port = 4433 }}, socks5_port = 1080, tproxy = {{ tcp_port = 7895, udp_port = 7896, {toml} }} }} }}"
        );
        let cfg: Config = toml::from_str(&text).unwrap();
        match cfg.kind {
            Kind::Client { tproxy, .. } => tproxy,
            _ => panic!("expected client"),
        }
    }

    /// PR #20 review: `bypass_router = true` is documented to imply
    /// gateway mode. Previously `bypass_router()` ANDed in `gateway()`,
    /// so a config with only `bypass_router = true` silently enabled
    /// NEITHER (no PREROUTING interception, loopback DNS, no
    /// forwarding/MASQ) — contradicting the field documentation.
    #[test]
    fn bypass_router_implies_gateway() {
        let t = tproxy("mode = \"tproxy\", bypass_router = true");
        assert!(t.bypass_router(), "raw bypass flag");
        assert!(t.gateway(), "bypass_router alone must imply gateway mode");

        let t = tproxy("mode = \"tproxy\", gateway = true");
        assert!(t.gateway());
        assert!(!t.bypass_router(), "gateway alone does not imply bypass");

        let t = tproxy("mode = \"tproxy\", gateway = true, bypass_router = true");
        assert!(t.gateway() && t.bypass_router());

        let t = tproxy("mode = \"tproxy\"");
        assert!(!t.gateway() && !t.bypass_router());
    }

    #[test]
    fn relay_tuning_defaults_and_overrides() {
        let base = "password = \"x\"\nbandwidth = 65536\nverbose = true\nkind = { Server = { port = 4433 } }\n";
        let cfg: Config = toml::from_str(base).unwrap();
        let def = cfg.tuning.unwrap_or_default().relay.unwrap_or_default();
        assert_eq!(def.half_close_timeout, 60);
        assert_eq!(def.keepalive_idle, 60);
        assert_eq!(def.keepalive_interval, 15);
        assert_eq!(def.keepalive_retries, 5);
        assert_eq!(
            def.half_close_duration(),
            Some(std::time::Duration::from_secs(60))
        );

        let partial = format!("{base}\n[tuning.relay]\nhalf_close_timeout = 15\n");
        let cfg: Config = toml::from_str(&partial).unwrap();
        let r = cfg.tuning.unwrap().relay.unwrap();
        assert_eq!(r.half_close_timeout, 15);
        assert_eq!(r.keepalive_idle, 60);
        assert_eq!(r.keepalive_interval, 15);
        assert_eq!(r.keepalive_retries, 5);

        let disabled =
            format!("{base}\n[tuning.relay]\nhalf_close_timeout = 0\nkeepalive_idle = 0\n");
        let cfg: Config = toml::from_str(&disabled).unwrap();
        let r = cfg.tuning.unwrap().relay.unwrap();
        assert_eq!(r.half_close_duration(), None);
        assert_eq!(r.keepalive_idle, 0);
    }

    #[test]
    fn tailscale_config_parses_optional_section() {
        let base = "password = \"x\"\nbandwidth = 65536\nverbose = false\nkind = { Client = { proxy = { host = \"h\", port = 4433 }, socks5_port = 1080, tproxy = { mode = \"tun\", tcp_port = 0, udp_port = 0 } } }\n";
        let cfg: Config = toml::from_str(base).unwrap();
        assert!(cfg.tailscale.is_none());

        let partial = format!(
            "{base}\n[tailscale]\nenabled = true\ncontrol_url = \"https://hs.example.com\"\n"
        );
        let cfg: Config = toml::from_str(&partial).unwrap();
        let ts = cfg.tailscale.unwrap();
        assert_eq!(ts.enabled, Some(true));
        assert_eq!(ts.control_url.as_deref(), Some("https://hs.example.com"));
        assert!(ts.auth_key.is_none());
        assert!(ts.hostname.is_none());
        assert!(ts.accept_subnets.is_none());

        let full = format!(
            "{base}\n[tailscale]\nenabled = true\ncontrol_url = \"https://hs.example.com\"\nauth_key = \"tskey-test\"\nhostname = \"phone\"\nmagic_dns = true\naccept_subnets = false\nproxy_fallback = true\n"
        );
        let cfg: Config = toml::from_str(&full).unwrap();
        let ts = cfg.tailscale.unwrap();
        assert_eq!(ts.enabled, Some(true));
        assert_eq!(ts.control_url.as_deref(), Some("https://hs.example.com"));
        assert_eq!(ts.auth_key.as_deref(), Some("tskey-test"));
        assert_eq!(ts.hostname.as_deref(), Some("phone"));
        assert_eq!(ts.magic_dns, Some(true));
        assert_eq!(ts.accept_subnets, Some(false));
        assert_eq!(ts.proxy_fallback, Some(true));
    }
}
