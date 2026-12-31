//! Shared resolution engine for BOTH sides of the tunnel:
//! cached `/etc/hosts`, cached `/etc/resolv.conf` search domains, cached
//! global-IPv6 check, concurrent AAAA+A upstream racing via `JoinSet`, and
//! `Arc<[IpAddr]>` cache entries.

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant},
};

use log::{debug, warn};
use tokio::task::JoinSet;

static FALLBACK_NAMESERVERS: RwLock<Vec<SocketAddr>> = RwLock::new(Vec::new());

pub fn set_fallback_nameservers(addrs: Vec<SocketAddr>) {
    *FALLBACK_NAMESERVERS.write().unwrap() = addrs;
}

const PROBE_TIMEOUT: Duration = Duration::from_millis(2500);
const TTL_MIN: u32 = 1;
const TTL_MAX: u32 = 600;
const DEFAULT_CACHE_CAP: usize = 4096;
const HOSTS_CACHE_TTL: Duration = Duration::from_secs(5);
const SEARCH_CACHE_TTL: Duration = Duration::from_secs(5);
const V6_ROUTE_CACHE_TTL: Duration = Duration::from_secs(30);

struct TimedCache<T> {
    fetched_at: Instant,
    value: T,
}

type HostsMap = HashMap<Box<str>, Arc<[IpAddr]>>;

static HOSTS_CACHE: Mutex<Option<TimedCache<HostsMap>>> = Mutex::new(None);
static SEARCH_CACHE: Mutex<Option<TimedCache<Arc<[String]>>>> = Mutex::new(None);
static V6_CACHE: Mutex<Option<TimedCache<bool>>> = Mutex::new(None);

// ---------------------------------------------------------------- probes

/// Build a minimal DNS query for `host` (label-encoded, fixed id).
pub fn build_probe_query(host: &str, qtype: u16) -> Vec<u8> {
    build_probe_query_with_id(host, qtype, 0x1234)
}

fn build_probe_query_with_id(host: &str, qtype: u16, id: u16) -> Vec<u8> {
    let [id_hi, id_lo] = id.to_be_bytes();
    let mut q = Vec::with_capacity(host.len() + 18);
    q.extend_from_slice(&[id_hi, id_lo, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in host.trim_end_matches('.').split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q
}

pub struct AnswerRecord {
    pub addr: SocketAddr,
    pub ttl: u32,
}

pub fn collect_answers(resp: &[u8]) -> (Vec<AnswerRecord>, Option<u32>) {
    let mut out = Vec::new();
    let mut min_ttl: Option<u32> = None;
    if resp.len() < 12 {
        return (out, min_ttl);
    }
    let ancount = u16::from_be_bytes([resp[6], resp[7]]);
    let mut rest = &resp[12..];
    {
        let mut r = rest;
        loop {
            let Some(&len) = r.first() else {
                return (out, min_ttl);
            };
            if len & 0xC0 == 0xC0 {
                if r.len() < 2 {
                    return (out, min_ttl);
                }
                r = &r[2..];
                break;
            }
            if len == 0 {
                r = &r[1..];
                break;
            }
            if r.len() < 1 + len as usize {
                return (out, min_ttl);
            }
            r = &r[1 + len as usize..];
        }
        if r.len() < 4 {
            return (out, min_ttl);
        }
        rest = &r[4..];
    }
    for _ in 0..ancount {
        let mut r = rest;
        loop {
            let Some(&len) = r.first() else {
                return (out, min_ttl);
            };
            if len & 0xC0 == 0xC0 {
                if r.len() < 2 {
                    return (out, min_ttl);
                }
                r = &r[2..];
                break;
            }
            if len == 0 {
                r = &r[1..];
                break;
            }
            if r.len() < 1 + len as usize {
                return (out, min_ttl);
            }
            r = &r[1 + len as usize..];
        }
        if r.len() < 10 {
            return (out, min_ttl);
        }
        let rtype = u16::from_be_bytes([r[0], r[1]]);
        let ttl = u32::from_be_bytes([r[4], r[5], r[6], r[7]]);
        let rdlen = u16::from_be_bytes([r[8], r[9]]) as usize;
        if r.len() < 10 + rdlen {
            return (out, min_ttl);
        }
        let rdata = &r[10..10 + rdlen];
        let addr = match rtype {
            1 if rdata.len() == 4 => SocketAddr::new(
                IpAddr::V4(std::net::Ipv4Addr::new(
                    rdata[0], rdata[1], rdata[2], rdata[3],
                )),
                0,
            ),
            28 if rdata.len() == 16 => {
                let mut o = [0u8; 16];
                o.copy_from_slice(rdata);
                SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::from(o)), 0)
            }
            _ => {
                rest = &r[10 + rdlen..];
                continue;
            }
        };
        min_ttl = Some(match min_ttl {
            Some(m) => m.min(ttl),
            None => ttl,
        });
        out.push(AnswerRecord { addr, ttl });
        rest = &r[10 + rdlen..];
    }
    (out, min_ttl)
}

/// Query one upstream for AAAA and A concurrently on the same socket
/// using a stack receive buffer within a single timeout deadline.
async fn probe_upstream(
    upstream: SocketAddr,
    host: &str,
) -> io::Result<(Vec<AnswerRecord>, Option<u32>)> {
    let bind: SocketAddr = match upstream {
        SocketAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
        SocketAddr::V6(_) => "[::]:0".parse().unwrap(),
    };
    let sock = crate::connector::udp_socket_marked(bind).await?;
    sock.connect(upstream).await?;
    sock.send(&build_probe_query_with_id(
        host,
        crate::dns::proto::QTYPE_AAAA,
        0x1234,
    ))
    .await?;
    sock.send(&build_probe_query_with_id(
        host,
        crate::dns::proto::QTYPE_A,
        0x1235,
    ))
    .await?;

    let deadline = tokio::time::Instant::now() + PROBE_TIMEOUT;
    let mut answers = Vec::new();
    let mut min_ttl: Option<u32> = None;
    let mut buf = [0u8; 1500];
    let mut got_aaaa = false;
    let mut got_a = false;

    while !(got_aaaa && got_a) {
        let n = match tokio::time::timeout_at(deadline, sock.recv(&mut buf)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => {
                if !answers.is_empty() {
                    break;
                }
                return Err(e);
            }
            Err(_) => {
                if !answers.is_empty() {
                    break;
                }
                return Err(io::Error::new(io::ErrorKind::TimedOut, "dns probe timeout"));
            }
        };
        if n >= 2 {
            let id = u16::from_be_bytes([buf[0], buf[1]]);
            if id == 0x1234 {
                got_aaaa = true;
            } else if id == 0x1235 {
                got_a = true;
            } else {
                continue;
            }
        }
        let (recs, ttl) = collect_answers(&buf[..n]);
        if !recs.is_empty() {
            answers.extend(recs);
            min_ttl = match (min_ttl, ttl) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
        }
    }
    if answers.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "no answers"));
    }
    Ok((answers, min_ttl))
}

// ---------------------------------------------------------------- helpers

fn load_search_domains() -> Arc<[String]> {
    let mut out = Vec::new();
    if let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in text.lines() {
            let line = line.trim();
            if let Some(rest) = line
                .strip_prefix("search")
                .or_else(|| line.strip_prefix("domain"))
            {
                for d in rest.split_whitespace() {
                    let t = d.trim_end_matches('.');
                    if !t.is_empty() {
                        out.push(t.to_string());
                    }
                }
            }
        }
    }
    out.into()
}

pub fn search_domains() -> Vec<String> {
    let now = Instant::now();
    let mut cache = SEARCH_CACHE.lock().unwrap();
    if let Some(entry) = cache.as_ref()
        && now.duration_since(entry.fetched_at) < SEARCH_CACHE_TTL
    {
        return entry.value.to_vec();
    }
    let val = load_search_domains();
    let res = val.to_vec();
    *cache = Some(TimedCache {
        fetched_at: now,
        value: val,
    });
    res
}

fn search_domains_arc() -> Arc<[String]> {
    let now = Instant::now();
    let mut cache = SEARCH_CACHE.lock().unwrap();
    if let Some(entry) = cache.as_ref()
        && now.duration_since(entry.fetched_at) < SEARCH_CACHE_TTL
    {
        return entry.value.clone();
    }
    let val = load_search_domains();
    *cache = Some(TimedCache {
        fetched_at: now,
        value: val.clone(),
    });
    val
}

pub fn nameservers() -> Vec<SocketAddr> {
    let mut out = Vec::new();
    if let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in text.lines() {
            if let Some(rest) = line.trim().strip_prefix("nameserver")
                && let Ok(ip) = rest.trim().parse::<IpAddr>()
            {
                out.push(SocketAddr::new(ip, 53));
            }
        }
    }
    if out.is_empty() {
        let fb = FALLBACK_NAMESERVERS.read().unwrap().clone();
        if !fb.is_empty() {
            return fb;
        }
        #[cfg(target_os = "android")]
        {
            out.push("223.5.5.5:53".parse().unwrap());
            out.push("1.1.1.1:53".parse().unwrap());
            out.push("8.8.8.8:53".parse().unwrap());
        }
        #[cfg(not(target_os = "android"))]
        {
            out.push("127.0.0.1:53".parse().unwrap());
        }
    }
    out
}

fn load_hosts_map() -> HashMap<Box<str>, Arc<[IpAddr]>> {
    let mut map: HashMap<Box<str>, Vec<IpAddr>> = HashMap::new();
    if let Ok(text) = std::fs::read_to_string("/etc/hosts") {
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut fields = line.split_whitespace();
            let (Some(ip_s), names) = (fields.next(), fields) else {
                continue;
            };
            let Ok(ip) = ip_s.parse::<IpAddr>() else {
                continue;
            };
            for n in names {
                map.entry(n.to_ascii_lowercase().into_boxed_str())
                    .or_default()
                    .push(ip);
            }
        }
    }
    map.into_iter().map(|(k, v)| (k, Arc::from(v))).collect()
}

pub fn hosts_lookup(name: &str) -> Vec<IpAddr> {
    hosts_lookup_arc(name)
        .map(|v| v.to_vec())
        .unwrap_or_default()
}

fn hosts_lookup_arc(name: &str) -> Option<Arc<[IpAddr]>> {
    let now = Instant::now();
    let mut cache = HOSTS_CACHE.lock().unwrap();
    if let Some(entry) = cache.as_ref()
        && now.duration_since(entry.fetched_at) < HOSTS_CACHE_TTL
    {
        return entry.value.get(name).cloned();
    }
    let val = load_hosts_map();
    let hit = val.get(name).cloned();
    *cache = Some(TimedCache {
        fetched_at: now,
        value: val,
    });
    hit
}

pub fn host_has_global_v6() -> bool {
    let now = Instant::now();
    let mut cache = V6_CACHE.lock().unwrap();
    if let Some(entry) = cache.as_ref()
        && now.duration_since(entry.fetched_at) < V6_ROUTE_CACHE_TTL
    {
        return entry.value;
    }
    let val = std::fs::read_to_string("/proc/net/ipv6_route")
        .map(|t| {
            t.lines().any(|l| {
                let mut f = l.split_whitespace();
                f.next() == Some("00000000000000000000000000000000") && f.next() == Some("00")
            })
        })
        .unwrap_or(false);
    *cache = Some(TimedCache {
        fetched_at: now,
        value: val,
    });
    val
}

pub fn order_addrs(mut addrs: Vec<SocketAddr>, prefer_v6: bool) -> Vec<SocketAddr> {
    addrs.sort_by_key(|a| if prefer_v6 && a.is_ipv6() { 0 } else { 1 });
    addrs
}

// ---------------------------------------------------------------- resolver

struct CacheEntry {
    addrs: Arc<[IpAddr]>,
    expiry: Option<Instant>,
    touched: Instant,
}

#[derive(Default)]
struct CacheInner {
    map: HashMap<Box<str>, CacheEntry>,
}

pub struct Resolver {
    upstreams: RwLock<Vec<SocketAddr>>,
    cache: Mutex<CacheInner>,
    cap: usize,
}

impl Resolver {
    pub fn new(upstreams: Vec<SocketAddr>, cache_cap: Option<usize>) -> Self {
        Self {
            upstreams: RwLock::new(upstreams),
            cache: Mutex::new(CacheInner::default()),
            cap: cache_cap.unwrap_or(DEFAULT_CACHE_CAP),
        }
    }

    pub fn from_config_list(list: Option<Vec<SocketAddr>>) -> Self {
        Self::new(list.unwrap_or_else(nameservers), None)
    }

    pub fn upstreams(&self) -> Vec<SocketAddr> {
        self.upstreams.read().unwrap().clone()
    }

    pub fn set_upstreams(&self, upstreams: Vec<SocketAddr>) {
        *self.upstreams.write().unwrap() = upstreams;
        self.cache.lock().unwrap().map.clear();
    }

    pub async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();

        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }

        if let Some(hit) = self.cache_get(&host) {
            debug!("resolve[{host}]: cache hit ({})", hit.len());
            return Ok(hit.iter().map(|ip| SocketAddr::new(*ip, port)).collect());
        }

        if let Some(hosts) = hosts_lookup_arc(&host) {
            debug!("resolve[{host}]: /etc/hosts ({})", hosts.len());
            let addrs = hosts.iter().map(|ip| SocketAddr::new(*ip, port)).collect();
            self.cache_put(host.into_boxed_str(), hosts, None);
            return Ok(order_addrs(addrs, host_has_global_v6()));
        }

        let suffixes = search_domains_arc();
        let mut candidates = Vec::with_capacity(1 + suffixes.len());
        candidates.push(host.clone());
        for suffix in suffixes.iter() {
            candidates.push(format!("{host}.{suffix}"));
        }
        for cand in &candidates {
            match self.race_upstreams(cand).await {
                Ok((answers, ttl)) if !answers.is_empty() => {
                    let ips: Arc<[IpAddr]> = answers.iter().map(|a| a.addr.ip()).collect();
                    let clamped = ttl.map(|t| t.clamp(TTL_MIN, TTL_MAX));
                    debug!(
                        "resolve[{host}] via {cand}: {} addrs (ttl {:?})",
                        ips.len(),
                        clamped
                    );
                    let addrs = ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect();
                    self.cache_put(
                        host.into_boxed_str(),
                        ips,
                        clamped.map(|s| Instant::now() + Duration::from_secs(s as u64)),
                    );
                    return Ok(order_addrs(addrs, host_has_global_v6()));
                }
                Ok(_) => continue,
                Err(err) => {
                    debug!("resolve[{cand}] upstreams failed: {err}");
                }
            }
        }

        match tokio::net::lookup_host((host.as_str(), port)).await {
            Ok(addrs) => {
                let addrs: Vec<SocketAddr> = addrs.collect();
                if !addrs.is_empty() {
                    debug!("resolve[{host}]: system resolver fallback");
                    return Ok(addrs);
                }
            }
            Err(err) => debug!("resolve[{host}]: system fallback failed: {err}"),
        }
        Err(io::Error::new(io::ErrorKind::NotFound, "no resolution"))
    }

    async fn race_upstreams(&self, host: &str) -> io::Result<(Vec<AnswerRecord>, Option<u32>)> {
        let upstreams = self.upstreams();
        if upstreams.is_empty() {
            return Err(io::Error::new(io::ErrorKind::NotFound, "no upstreams"));
        }
        let mut set = JoinSet::new();
        for up in upstreams {
            let h = host.to_string();
            set.spawn(async move { probe_upstream(up, &h).await });
        }
        let mut last_err: Option<io::Error> = None;
        while let Some(result) = set.join_next().await {
            match result {
                Ok(Ok(v)) => {
                    set.abort_all();
                    return Ok(v);
                }
                Ok(Err(e)) => {
                    warn!("dns race: upstream failed (continuing): {e}");
                    last_err = Some(e);
                }
                Err(e) => {
                    last_err = Some(io::Error::other(e.to_string()));
                }
            }
        }
        Err(last_err
            .unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "all upstreams failed")))
    }

    fn cache_get(&self, host: &str) -> Option<Arc<[IpAddr]>> {
        let now = Instant::now();
        let mut c = self.cache.lock().unwrap();
        let entry = c.map.get_mut(host)?;
        match entry.expiry {
            Some(exp) if now >= exp => {
                c.map.remove(host);
                None
            }
            _ => {
                entry.touched = now;
                Some(entry.addrs.clone())
            }
        }
    }

    fn cache_put(&self, host: Box<str>, addrs: Arc<[IpAddr]>, expiry: Option<Instant>) {
        if self.cap == 0 {
            return;
        }
        let now = Instant::now();
        let mut c = self.cache.lock().unwrap();
        if c.map.len() >= self.cap {
            c.map
                .retain(|_, e| e.expiry.map(|x| x > now).unwrap_or(true));
            while c.map.len() >= self.cap {
                let victim = c
                    .map
                    .iter()
                    .min_by_key(|(_, e)| e.touched)
                    .map(|(k, _)| k.clone());
                match victim {
                    Some(k) => {
                        c.map.remove(&k);
                    }
                    None => break,
                }
            }
        }
        c.map.insert(
            host,
            CacheEntry {
                addrs,
                expiry,
                touched: now,
            },
        );
    }
}
