//! Routing engine: first-match rule evaluation at connection time.

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::{Arc, RwLock},
};

use crate::{config::RoutingSpec, io_util::normalize_domain_into};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Proxy,
    Direct,
}

/// Full routing outcome: where AND through which tunnel target.
/// `server` names a server or proxy group (None = pool default).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub action: Action,
    pub server: Option<Arc<str>>,
}

impl Decision {
    pub fn direct() -> Self {
        Self {
            action: Action::Direct,
            server: None,
        }
    }
    pub fn proxy() -> Self {
        Self {
            action: Action::Proxy,
            server: None,
        }
    }
}

fn parse_action(name: &str) -> Decision {
    match name {
        "direct" | "" => Decision::direct(),
        "proxy" => Decision::proxy(),
        other => Decision {
            action: Action::Proxy,
            server: Some(Arc::from(other)),
        },
    }
}

/// What a connection is heading toward.
#[derive(Debug, Clone)]
pub enum Target<'a> {
    Domain(&'a str),
    Ip(IpAddr),
}

#[derive(Debug)]
enum Matcher {
    /// Label-aligned suffix: `qq.com` matches `weixin.qq.com`, not `notqq.com`.
    DomainSuffix(HashSet<Box<str>>),
    /// Exact match (case-insensitive).
    DomainExact(HashSet<Box<str>>),
    /// Substring match (case-insensitive).
    DomainKeyword(Box<[Box<str>]>),
    /// CIDR ranges for real-IP connections.
    IpCidr(IpRanges),
    /// Country-code CIDR set (`<geoip_dir>/<cc>.txt`).
    GeoIp(IpRanges),
    /// Remote provider list (hot-swappable, precompiled CIDRs + domains).
    Provider {
        name: Box<str>,
        set: Arc<RwLock<LoadedList>>,
    },
}

/// Sorted, merged intervals split by address family for cache-dense binary search:
/// IPv4 spans are 8 bytes each; IPv6 spans are 32 bytes each.
#[derive(Debug, Default)]
pub struct IpRanges {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl IpRanges {
    pub fn from_cidrs(cidrs: &[(IpAddr, u8)]) -> Self {
        let mut v4_raw = Vec::new();
        let mut v6_raw = Vec::new();
        for &(addr, len) in cidrs {
            match addr {
                IpAddr::V4(ip) => {
                    let bits = u32::from(ip);
                    let mask = if len == 0 {
                        0
                    } else if len >= 32 {
                        u32::MAX
                    } else {
                        u32::MAX << (32 - len)
                    };
                    v4_raw.push((bits & mask, bits | !mask));
                }
                IpAddr::V6(ip) => {
                    let bits = u128::from(ip);
                    let mask = if len == 0 {
                        0
                    } else if len >= 128 {
                        u128::MAX
                    } else {
                        u128::MAX << (128 - len)
                    };
                    v6_raw.push((bits & mask, bits | !mask));
                }
            }
        }
        Self {
            v4: merge_u32(v4_raw),
            v6: merge_u128(v6_raw),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let bits = u32::from(v4);
                match self.v4.partition_point(|&(start, _)| start <= bits) {
                    0 => false,
                    i => {
                        let (start, end) = self.v4[i - 1];
                        bits >= start && bits <= end
                    }
                }
            }
            IpAddr::V6(v6) => {
                let bits = u128::from(v6);
                match self.v6.partition_point(|&(start, _)| start <= bits) {
                    0 => false,
                    i => {
                        let (start, end) = self.v6[i - 1];
                        bits >= start && bits <= end
                    }
                }
            }
        }
    }
}

fn merge_u32(mut spans: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    spans.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(spans.len());
    for (start, end) in spans {
        match merged.last_mut() {
            Some((_, last_end)) if start <= last_end.saturating_add(1) => {
                *last_end = (*last_end).max(end);
            }
            _ => merged.push((start, end)),
        }
    }
    merged
}

fn merge_u128(mut spans: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    spans.sort_unstable();
    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(spans.len());
    for (start, end) in spans {
        match merged.last_mut() {
            Some((_, last_end)) if start <= last_end.saturating_add(1) => {
                *last_end = (*last_end).max(end);
            }
            _ => merged.push((start, end)),
        }
    }
    merged
}

#[derive(Debug)]
struct Rule {
    matcher: Matcher,
    outcome: Decision,
}

#[derive(Debug)]
struct CompiledRules {
    rules: Box<[Rule]>,
    default: Decision,
}

#[derive(Debug)]
pub struct RoutingEngine {
    compiled: RwLock<Arc<CompiledRules>>,
    providers: RwLock<HashMap<Box<str>, Arc<RwLock<LoadedList>>>>,
}

impl RoutingEngine {
    pub fn from_config(cfg: &RoutingSpec) -> std::io::Result<Self> {
        let engine = Self {
            compiled: RwLock::new(Arc::new(CompiledRules {
                rules: Box::new([]),
                default: Decision::proxy(),
            })),
            providers: RwLock::new(HashMap::new()),
        };
        engine.reload(cfg)?;
        Ok(engine)
    }

    pub fn reload(&self, cfg: &RoutingSpec) -> std::io::Result<()> {
        let mut rules = Vec::new();
        for r in &cfg.rule {
            let outcome = parse_action(r.action.as_deref().unwrap_or("direct"));
            if let Some(suffixes) = &r.domain_suffix {
                rules.push(Rule {
                    matcher: Matcher::DomainSuffix(
                        suffixes
                            .iter()
                            .map(|s| normalize_owned(s).into_boxed_str())
                            .collect(),
                    ),
                    outcome: outcome.clone(),
                });
            }
            if let Some(exact) = &r.domain {
                rules.push(Rule {
                    matcher: Matcher::DomainExact(
                        exact
                            .iter()
                            .map(|s| normalize_owned(s).into_boxed_str())
                            .collect(),
                    ),
                    outcome: outcome.clone(),
                });
            }
            if let Some(keywords) = &r.domain_keyword {
                rules.push(Rule {
                    matcher: Matcher::DomainKeyword(
                        keywords
                            .iter()
                            .map(|s| normalize_owned(s).into_boxed_str())
                            .collect(),
                    ),
                    outcome: outcome.clone(),
                });
            }
            if let Some(cidrs) = &r.ip_cidr {
                let mut parsed = Vec::with_capacity(cidrs.len());
                for c in cidrs {
                    parsed.push(parse_cidr(c)?);
                }
                rules.push(Rule {
                    matcher: Matcher::IpCidr(IpRanges::from_cidrs(&parsed)),
                    outcome: outcome.clone(),
                });
            }
            if let Some(cc) = &r.geoip {
                let dir = cfg.geoip_dir.as_deref().unwrap_or("/etc/magicalane/geoip");
                let path = format!("{dir}/{}.txt", cc.to_ascii_lowercase());
                let loaded = load_list_file(&path)?;
                if loaded.ranges.is_empty() {
                    log::warn!(
                        "routing: geoip {cc:?} has no ranges ({path} missing or empty) - rule inert"
                    );
                }
                rules.push(Rule {
                    matcher: Matcher::GeoIp(loaded.ranges),
                    outcome: outcome.clone(),
                });
            }
            if let Some(path) = &r.list_file {
                let loaded = load_list_file(path)?;
                if !loaded.domains.is_empty() {
                    rules.push(Rule {
                        matcher: Matcher::DomainSuffix(loaded.domains),
                        outcome: outcome.clone(),
                    });
                }
                if !loaded.ranges.is_empty() {
                    rules.push(Rule {
                        matcher: Matcher::IpCidr(loaded.ranges),
                        outcome: outcome.clone(),
                    });
                }
            }
        }
        for p in &cfg.provider {
            let key: Box<str> = p.name.clone().into_boxed_str();
            let set = {
                let mut provs = self.providers.write().unwrap();
                provs
                    .entry(key.clone())
                    .or_insert_with(|| Arc::new(RwLock::new(LoadedList::default())))
                    .clone()
            };
            rules.push(Rule {
                matcher: Matcher::Provider { name: key, set },
                outcome: parse_action(p.action.as_deref().unwrap_or("direct")),
            });
        }
        let next = Arc::new(CompiledRules {
            rules: rules.into_boxed_slice(),
            default: parse_action(cfg.default.as_deref().unwrap_or("proxy")),
        });
        *self.compiled.write().unwrap() = next;
        Ok(())
    }

    pub fn update_provider(&self, name: &str, text: &str) {
        let parsed = parse_list_content(text);
        let provs = self.providers.read().unwrap();
        if let Some(set) = provs.get(name) {
            let mut guard = set.write().unwrap();
            *guard = parsed;
            log::info!(
                "routing: provider {name:?} updated ({} domains, {} cidr spans)",
                guard.domains.len(),
                guard.ranges.len()
            );
        }
    }

    pub fn all(action: Action) -> Self {
        let default = match action {
            Action::Proxy => Decision::proxy(),
            Action::Direct => Decision::direct(),
        };
        Self {
            compiled: RwLock::new(Arc::new(CompiledRules {
                rules: Box::new([]),
                default,
            })),
            providers: RwLock::new(HashMap::new()),
        }
    }

    pub fn decide(&self, target: Target<'_>) -> Decision {
        match target {
            Target::Domain(d) => self.decide_domain(d),
            Target::Ip(ip) => self.decide_ip(ip),
        }
    }

    fn decide_domain(&self, domain: &str) -> Decision {
        let mut stack = [0u8; 255];
        let owned;
        let d = match normalize_domain_into(domain, &mut stack) {
            Some(s) => s,
            None => {
                owned = normalize_owned(domain);
                owned.as_str()
            }
        };
        let compiled = self.compiled.read().unwrap().clone();
        for rule in compiled.rules.iter() {
            match &rule.matcher {
                Matcher::DomainSuffix(set) => {
                    if suffix_match(d, set) {
                        return rule.outcome.clone();
                    }
                }
                Matcher::DomainExact(set) => {
                    if set.contains(d) {
                        return rule.outcome.clone();
                    }
                }
                Matcher::DomainKeyword(list) => {
                    if list.iter().any(|k| d.contains(k.as_ref())) {
                        return rule.outcome.clone();
                    }
                }
                Matcher::Provider { name, set } => {
                    let guard = set.read().unwrap();
                    if !guard.domains.is_empty() && suffix_match(d, &guard.domains) {
                        log::debug!("routing: matched provider {name} for {d}");
                        return rule.outcome.clone();
                    }
                }
                Matcher::IpCidr(_) | Matcher::GeoIp(_) => {}
            }
        }
        compiled.default.clone()
    }

    fn decide_ip(&self, ip: IpAddr) -> Decision {
        let compiled = self.compiled.read().unwrap().clone();
        for rule in compiled.rules.iter() {
            match &rule.matcher {
                Matcher::IpCidr(r) | Matcher::GeoIp(r) if r.contains(ip) => {
                    return rule.outcome.clone();
                }
                Matcher::Provider { name, set } => {
                    let guard = set.read().unwrap();
                    if guard.ranges.contains(ip) {
                        log::debug!("routing: matched provider {name} for {ip}");
                        return rule.outcome.clone();
                    }
                }
                _ => {}
            }
        }
        compiled.default.clone()
    }
}

fn normalize_owned(s: &str) -> String {
    let s = s.trim_start_matches('.').trim_end_matches('.');
    let s = s.strip_prefix("*.").unwrap_or(s).trim_start_matches('.');
    s.to_ascii_lowercase()
}

#[inline]
fn suffix_match(domain: &str, set: &HashSet<Box<str>>) -> bool {
    if set.contains(domain) {
        return true;
    }
    let mut rest = domain;
    while let Some(pos) = rest.find('.') {
        rest = &rest[pos + 1..];
        if set.contains(rest) {
            return true;
        }
    }
    false
}

fn parse_cidr(s: &str) -> std::io::Result<(IpAddr, u8)> {
    let (addr_str, len_str) = match s.split_once('/') {
        Some((a, l)) => (a, Some(l)),
        None => (s, None),
    };
    let addr: IpAddr = addr_str
        .parse()
        .map_err(|_| std::io::Error::other(format!("bad cidr address: {s}")))?;
    let max: u8 = match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    let len: u8 = match len_str {
        Some(l) => l
            .parse()
            .map_err(|_| std::io::Error::other(format!("bad cidr length: {s}")))?,
        None => max,
    };
    if len > max {
        return Err(std::io::Error::other(format!("cidr length too big: {s}")));
    }
    Ok((addr, len))
}

/// A loaded list file: domain suffixes and precompiled CIDR ranges.
#[derive(Debug, Default)]
pub struct LoadedList {
    domains: HashSet<Box<str>>,
    ranges: IpRanges,
}

fn load_list_file(path: &str) -> std::io::Result<LoadedList> {
    let text = std::fs::read_to_string(path)?;
    Ok(parse_list_content(&text))
}

pub fn parse_list_content(text: &str) -> LoadedList {
    let mut domains = HashSet::new();
    let mut cidrs = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.contains('/') {
            match parse_cidr(line) {
                Ok(cidr) => cidrs.push(cidr),
                Err(e) => log::warn!("routing: skipping bad cidr {line:?}: {e}"),
            }
            continue;
        }
        let dom = line
            .strip_prefix("domain:")
            .or_else(|| line.strip_prefix("full:"))
            .unwrap_or(line);
        if !dom.is_empty() {
            domains.insert(normalize_owned(dom).into_boxed_str());
        }
    }
    LoadedList {
        domains,
        ranges: IpRanges::from_cidrs(&cidrs),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ProviderSpec, RoutingRule, RoutingSpec};

    fn spec(rules: Vec<RoutingRule>, default: Option<&str>) -> RoutingSpec {
        RoutingSpec {
            default: default.map(|s| s.to_string()),
            aaaa: None,
            direct_dns: None,
            server_ip: None,
            geoip_dir: None,
            fakeip_filter: None,
            fakeip_cache: None,
            rule: rules,
            provider: Vec::new(),
        }
    }

    fn proxy() -> Decision {
        Decision::proxy()
    }
    fn direct() -> Decision {
        Decision::direct()
    }

    #[test]
    fn suffix_match_label_aligned() {
        let mut set: HashSet<Box<str>> = HashSet::new();
        set.insert("qq.com".into());
        assert!(suffix_match("qq.com", &set));
        assert!(suffix_match("weixin.qq.com", &set));
        assert!(!suffix_match("notqq.com", &set));
        assert!(!suffix_match("qq.com.evil.io", &set));
    }

    #[test]
    fn cidr_v4_and_v6() {
        let ranges = IpRanges::from_cidrs(&[
            parse_cidr("192.168.0.0/16").unwrap(),
            parse_cidr("10.0.0.5").unwrap(),
            parse_cidr("fc00::/7").unwrap(),
        ]);
        assert!(ranges.contains("192.168.1.100".parse::<IpAddr>().unwrap()));
        assert!(ranges.contains("10.0.0.5".parse::<IpAddr>().unwrap()));
        assert!(!ranges.contains("10.0.0.6".parse::<IpAddr>().unwrap()));
        assert!(ranges.contains("fd12::1".parse::<IpAddr>().unwrap()));
        assert!(!ranges.contains("2001:db8::1".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn mixed_list_file_domains_and_cidrs() {
        let dir = std::env::temp_dir().join("mgl-routing-mixed");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cn.txt");
        std::fs::write(
            &path,
            "# mixed china list\nbaidu.com\n1.0.1.0/24\n1.0.2.0/23\nnot a cidr /line\nqq.com\n240e:0:0::/20\n",
        )
        .unwrap();
        let loaded = load_list_file(path.to_str().unwrap()).unwrap();
        assert_eq!(loaded.domains.len(), 2);
        assert!(loaded.domains.contains("baidu.com"));
        assert_eq!(
            loaded.ranges.len(),
            2,
            "adjacent v4 CIDRs merge + 1 v6 span; bad line skipped"
        );
        assert!(
            loaded
                .ranges
                .contains("1.0.1.53".parse::<IpAddr>().unwrap())
        );
        assert!(
            loaded
                .ranges
                .contains("1.0.3.99".parse::<IpAddr>().unwrap())
        );
        assert!(
            loaded
                .ranges
                .contains("240e:1::1".parse::<IpAddr>().unwrap())
        );
        assert!(!loaded.ranges.contains("240f::1".parse::<IpAddr>().unwrap()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn provider_cidrs_are_precompiled_and_match() {
        let cfg = RoutingSpec {
            default: Some("proxy".into()),
            provider: vec![ProviderSpec {
                name: "cn".into(),
                url: "http://invalid".into(),
                interval: None,
                via: None,
                action: Some("direct".into()),
            }],
            ..Default::default()
        };
        let engine = RoutingEngine::from_config(&cfg).unwrap();
        engine.update_provider("cn", "1.0.1.0/24\n240e::/32\nbaidu.com\n");
        assert_eq!(
            engine.decide(Target::Ip("1.0.1.42".parse().unwrap())),
            direct()
        );
        assert_eq!(
            engine.decide(Target::Ip("240e::1".parse().unwrap())),
            direct()
        );
        assert_eq!(
            engine.decide(Target::Ip("8.8.8.8".parse().unwrap())),
            proxy()
        );
        assert_eq!(engine.decide(Target::Domain("map.BAIDU.com.")), direct());
    }

    #[test]
    fn geoip_real_china_snapshot() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/env/fixtures/china-snapshot.txt"
        );
        let loaded = load_list_file(path).expect("snapshot fixture");
        assert!(loaded.domains.is_empty(), "pure CIDR file");
        assert!(loaded.ranges.len() >= 9);

        for cn in [
            "223.5.5.5",
            "114.114.114.114",
            "39.156.69.79",
            "180.76.76.76",
            "119.29.29.29",
            "202.96.209.133",
            "240e:1::1",
            "2408:8000::1",
            "2001:250::1",
        ] {
            assert!(
                loaded.ranges.contains(cn.parse::<IpAddr>().unwrap()),
                "{cn} should be in the real China snapshot"
            );
        }
        for not_cn in [
            "8.8.8.8",
            "1.1.1.1",
            "104.244.42.1",
            "2606:4700::1",
            "2a00:1450::1",
        ] {
            assert!(
                !loaded.ranges.contains(not_cn.parse::<IpAddr>().unwrap()),
                "{not_cn} must NOT be in the China snapshot"
            );
        }
    }

    #[test]
    fn adjacent_spans_merge() {
        let ranges = IpRanges::from_cidrs(&[
            parse_cidr("10.0.1.0/24").unwrap(),
            parse_cidr("10.0.0.0/24").unwrap(),
        ]);
        assert_eq!(ranges.len(), 1);
        assert!(ranges.contains("10.0.0.0".parse::<IpAddr>().unwrap()));
        assert!(ranges.contains("10.0.1.255".parse::<IpAddr>().unwrap()));
        assert!(!ranges.contains("10.0.2.0".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn first_match_wins_with_default() {
        let r1 = RoutingRule {
            domain_suffix: Some(vec!["cn".into(), "baidu.com".into()]),
            action: Some("direct".into()),
            ..Default::default()
        };
        let r2 = RoutingRule {
            domain: Some(vec!["baidu.com".into()]),
            action: Some("proxy".into()),
            ..Default::default()
        };
        let engine = RoutingEngine::from_config(&spec(vec![r1, r2], Some("proxy"))).unwrap();
        assert_eq!(engine.decide(Target::Domain("weixin.qq.com")), proxy());
        assert_eq!(engine.decide(Target::Domain("map.baidu.com")), direct());
        assert_eq!(engine.decide(Target::Domain("baidu.com")), direct());
        assert_eq!(engine.decide(Target::Domain("twitter.com")), proxy());
        assert_eq!(
            engine.decide(Target::Ip("8.8.8.8".parse().unwrap())),
            proxy()
        );
    }

    #[test]
    fn named_target_and_wildcard_syntax() {
        let r1 = RoutingRule {
            domain_suffix: Some(vec!["*.corp.example.com".into()]),
            action: Some("work".into()),
            ..Default::default()
        };
        let r2 = RoutingRule {
            domain_keyword: Some(vec!["mirror".into()]),
            action: Some("mirror-pool".into()),
            ..Default::default()
        };
        let engine = RoutingEngine::from_config(&spec(vec![r1, r2], Some("auto-pool"))).unwrap();
        let d = engine.decide(Target::Domain("git.corp.example.com"));
        assert_eq!(d.action, Action::Proxy);
        assert_eq!(d.server.as_deref(), Some("work"));
        assert_eq!(
            engine
                .decide(Target::Domain("corp.example.com"))
                .server
                .as_deref(),
            Some("work")
        );
        let d = engine.decide(Target::Domain("fedora-mirror.example.net"));
        assert_eq!(d.server.as_deref(), Some("mirror-pool"));
        let d = engine.decide(Target::Domain("plain.example.org"));
        assert_eq!(d.action, Action::Proxy);
        assert_eq!(d.server.as_deref(), Some("auto-pool"));
    }

    #[test]
    fn ip_cidr_rule_directs_lan() {
        let r = RoutingRule {
            ip_cidr: Some(vec!["192.168.0.0/16".into(), "10.0.0.0/8".into()]),
            action: Some("direct".into()),
            ..Default::default()
        };
        let engine = RoutingEngine::from_config(&spec(vec![r], Some("proxy"))).unwrap();
        assert_eq!(
            engine.decide(Target::Ip("192.168.5.5".parse().unwrap())),
            direct()
        );
        assert_eq!(engine.decide(Target::Domain("internal.corp")), proxy());
    }

    #[test]
    fn list_file_loading() {
        let dir = std::env::temp_dir().join("mgl-routing-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("list.txt");
        std::fs::write(
            &path,
            "# comment\nbaidu.com\n domain:taobao.com\nfull:exact.example\n\nqq.com# trailing\n",
        )
        .unwrap();
        let loaded = load_list_file(path.to_str().unwrap()).unwrap();
        assert!(loaded.domains.contains("baidu.com"));
        assert!(loaded.domains.contains("taobao.com"));
        assert!(loaded.domains.contains("exact.example"));
        assert!(loaded.domains.contains("qq.com"));
        assert_eq!(loaded.domains.len(), 4);
        assert!(loaded.ranges.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
