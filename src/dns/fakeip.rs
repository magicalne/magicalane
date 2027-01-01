//! Fake-IP engine: instant, locally-answered DNS with bidirectional
//! domain↔IP mappings backed by an O(1) intrusive slab LRU.
//!
//! Each domain occupies a single slot holding both its optional IPv4 token
//! (`198.18.0.0/15`) and optional IPv6 token (`fc00::/18`), preventing
//! dual-stack leaks on eviction or reassignment.

use std::{
    collections::HashMap,
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, Mutex},
};

/// Fake IPv4 pool: 198.18.0.0/15 (131070 usable hosts).
pub const FAKE_V4_RANGE: (u32, u32) = (0xC612_0000, 0xC613_FFFF); // 198.18.0.0 ..= 198.19.255.255
/// Reserved addresses inside 198.18.0.0/15 that must never be handed out.
const RESERVED_V4: [u32; 2] = [0xC612_FFFD, 0xC612_FFFE];

/// Fake IPv6 pool: fc00::/18 (effectively inexhaustible).
pub const FAKE_V6_BASE: u128 = 0xfc00 << 112;
pub const FAKE_V6_PREFIX: u8 = 112;

/// Default mapping capacity (LRU evicts beyond this).
const CAPACITY: usize = 65536;
const NONE: u32 = u32::MAX;

#[derive(Debug)]
struct Slot {
    domain: Arc<str>,
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
    prev: u32,
    next: u32,
}

#[derive(Debug)]
struct Inner {
    slots: Vec<Option<Slot>>,
    free: Vec<u32>,
    head: u32, // oldest (eviction victim)
    tail: u32, // newest
    domain_to_slot: HashMap<Arc<str>, u32>,
    ip_to_slot: HashMap<IpAddr, u32>,
    v4_next: u32,
    v6_next: u128,
    capacity: usize,
}

/// Shared bidirectional fake-IP map.
#[derive(Debug, Default)]
pub struct FakeIpMap {
    inner: Mutex<Inner>,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            slots: Vec::new(),
            free: Vec::new(),
            head: NONE,
            tail: NONE,
            domain_to_slot: HashMap::new(),
            ip_to_slot: HashMap::new(),
            v4_next: FAKE_V4_RANGE.0 + 1,
            v6_next: FAKE_V6_BASE + 1,
            capacity: CAPACITY,
        }
    }
}

impl Inner {
    #[inline]
    fn unlink(&mut self, idx: u32) {
        let (prev, next) = {
            let s = self.slots[idx as usize].as_ref().unwrap();
            (s.prev, s.next)
        };
        if prev != NONE {
            self.slots[prev as usize].as_mut().unwrap().next = next;
        } else {
            self.head = next;
        }
        if next != NONE {
            self.slots[next as usize].as_mut().unwrap().prev = prev;
        } else {
            self.tail = prev;
        }
        let s = self.slots[idx as usize].as_mut().unwrap();
        s.prev = NONE;
        s.next = NONE;
    }

    #[inline]
    fn push_tail(&mut self, idx: u32) {
        let tail = self.tail;
        let s = self.slots[idx as usize].as_mut().unwrap();
        s.prev = tail;
        s.next = NONE;
        if tail != NONE {
            self.slots[tail as usize].as_mut().unwrap().next = idx;
        } else {
            self.head = idx;
        }
        self.tail = idx;
    }

    #[inline]
    fn touch(&mut self, idx: u32) {
        if self.tail == idx {
            return;
        }
        self.unlink(idx);
        self.push_tail(idx);
    }

    fn evict_if_full(&mut self) {
        while self.domain_to_slot.len() >= self.capacity {
            let victim = self.head;
            if victim == NONE {
                break;
            }
            self.unlink(victim);
            if let Some(slot) = self.slots[victim as usize].take() {
                self.domain_to_slot.remove(&slot.domain);
                if let Some(v4) = slot.v4 {
                    self.ip_to_slot.remove(&IpAddr::V4(v4));
                }
                if let Some(v6) = slot.v6 {
                    self.ip_to_slot.remove(&IpAddr::V6(v6));
                }
                self.free.push(victim);
            }
        }
    }

    fn get_or_alloc_slot(&mut self, domain: &str) -> u32 {
        if let Some(&idx) = self.domain_to_slot.get(domain) {
            self.touch(idx);
            return idx;
        }
        self.evict_if_full();
        let dom: Arc<str> = Arc::from(domain);
        let idx = if let Some(reused) = self.free.pop() {
            self.slots[reused as usize] = Some(Slot {
                domain: dom.clone(),
                v4: None,
                v6: None,
                prev: NONE,
                next: NONE,
            });
            reused
        } else {
            let idx = self.slots.len() as u32;
            self.slots.push(Some(Slot {
                domain: dom.clone(),
                v4: None,
                v6: None,
                prev: NONE,
                next: NONE,
            }));
            idx
        };
        self.domain_to_slot.insert(dom, idx);
        self.push_tail(idx);
        idx
    }

    fn next_free_v4(&mut self) -> Ipv4Addr {
        loop {
            let n = self.v4_next;
            self.v4_next = if n >= FAKE_V4_RANGE.1 {
                FAKE_V4_RANGE.0 + 1
            } else {
                n + 1
            };
            if RESERVED_V4.contains(&n) {
                continue;
            }
            let ip = Ipv4Addr::from(n);
            if !self.ip_to_slot.contains_key(&IpAddr::V4(ip)) {
                return ip;
            }
        }
    }

    fn next_free_v6(&mut self) -> Ipv6Addr {
        let max_v6 = FAKE_V6_BASE | ((1u128 << FAKE_V6_PREFIX) - 1);
        loop {
            let n = self.v6_next;
            self.v6_next = if n >= max_v6 { FAKE_V6_BASE + 1 } else { n + 1 };
            let ip = Ipv6Addr::from(n);
            if !self.ip_to_slot.contains_key(&IpAddr::V6(ip)) {
                return ip;
            }
        }
    }
}

impl FakeIpMap {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn is_fake_v4(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let n = u32::from(v4);
                (FAKE_V4_RANGE.0..=FAKE_V4_RANGE.1).contains(&n)
            }
            IpAddr::V6(_) => false,
        }
    }

    #[inline]
    pub fn is_fake_v6(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V6(v6) => {
                (u128::from(v6) >> FAKE_V6_PREFIX) == (FAKE_V6_BASE >> FAKE_V6_PREFIX)
            }
            IpAddr::V4(_) => false,
        }
    }

    #[inline]
    pub fn is_fake(ip: IpAddr) -> bool {
        Self::is_fake_v4(ip) || Self::is_fake_v6(ip)
    }

    /// Get (or assign) the fake IPv4 token for `domain`.
    pub fn assign_v4(&self, domain: &str) -> Ipv4Addr {
        let mut stack = [0u8; 255];
        let owned;
        let dom = match crate::io_util::normalize_domain_into(domain, &mut stack) {
            Some(s) => s,
            None => {
                owned = domain.to_ascii_lowercase();
                owned.as_str()
            }
        };
        let mut inner = self.inner.lock().unwrap();
        let idx = inner.get_or_alloc_slot(dom);
        if let Some(ip) = inner.slots[idx as usize].as_ref().unwrap().v4 {
            return ip;
        }
        let ip = inner.next_free_v4();
        inner.slots[idx as usize].as_mut().unwrap().v4 = Some(ip);
        inner.ip_to_slot.insert(IpAddr::V4(ip), idx);
        ip
    }

    /// Get (or assign) the fake IPv6 token for `domain`.
    pub fn assign_v6(&self, domain: &str) -> Ipv6Addr {
        let mut stack = [0u8; 255];
        let owned;
        let dom = match crate::io_util::normalize_domain_into(domain, &mut stack) {
            Some(s) => s,
            None => {
                owned = domain.to_ascii_lowercase();
                owned.as_str()
            }
        };
        let mut inner = self.inner.lock().unwrap();
        let idx = inner.get_or_alloc_slot(dom);
        if let Some(ip) = inner.slots[idx as usize].as_ref().unwrap().v6 {
            return ip;
        }
        let ip = inner.next_free_v6();
        inner.slots[idx as usize].as_mut().unwrap().v6 = Some(ip);
        inner.ip_to_slot.insert(IpAddr::V6(ip), idx);
        ip
    }

    /// Map a fake IP back to its domain (connect-time reverse lookup).
    /// Checks `is_fake(ip)` before acquiring the lock so real-IP traffic
    /// never contends on the fake-IP mutex.
    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        self.lookup_arc(ip).map(|s| s.to_string())
    }

    /// Zero-string-allocation reverse lookup returning `Arc<str>`.
    #[inline]
    pub fn lookup_arc(&self, ip: IpAddr) -> Option<Arc<str>> {
        if !Self::is_fake(ip) {
            return None;
        }
        let mut inner = self.inner.lock().unwrap();
        let &idx = inner.ip_to_slot.get(&ip)?;
        inner.touch(idx);
        inner.slots[idx as usize].as_ref().map(|s| s.domain.clone())
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().domain_to_slot.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Persist the map: one "ip domain" line per entry (atomic tmp+rename).
    pub fn save(&self, path: &str) {
        let inner = self.inner.lock().unwrap();
        let mut out = String::with_capacity(inner.ip_to_slot.len() * 40);
        for (&ip, &idx) in &inner.ip_to_slot {
            if let Some(slot) = &inner.slots[idx as usize] {
                let _ = writeln!(out, "{ip} {}", slot.domain);
            }
        }
        drop(inner);
        let tmp = format!("{path}.tmp");
        if std::fs::write(&tmp, out).is_ok() {
            let _ = std::fs::rename(&tmp, path);
        }
    }

    /// Load a previously saved map; allocators resume after the highest
    /// token. Returns the number of restored entries.
    pub fn load(&self, path: &str) -> usize {
        let Ok(text) = std::fs::read_to_string(path) else {
            return 0;
        };
        let mut inner = self.inner.lock().unwrap();
        let mut n = 0;
        let max_v6 = FAKE_V6_BASE | ((1u128 << FAKE_V6_PREFIX) - 1);
        for line in text.lines() {
            let mut it = line.splitn(2, ' ');
            let (Some(ip), Some(domain)) = (it.next(), it.next()) else {
                continue;
            };
            let Ok(ip) = ip.parse::<IpAddr>() else {
                continue;
            };
            if domain.is_empty() || !Self::is_fake(ip) {
                continue;
            }
            if let IpAddr::V4(v4) = ip
                && RESERVED_V4.contains(&u32::from(v4))
            {
                continue;
            }
            if inner.ip_to_slot.contains_key(&ip) {
                continue;
            }
            let idx = inner.get_or_alloc_slot(domain);
            let slot = inner.slots[idx as usize].as_mut().unwrap();
            match ip {
                IpAddr::V4(v4) => {
                    if slot.v4.is_some() {
                        continue;
                    }
                    slot.v4 = Some(v4);
                    let num = u32::from(v4);
                    if num >= inner.v4_next && num <= FAKE_V4_RANGE.1 {
                        inner.v4_next = num + 1;
                    }
                }
                IpAddr::V6(v6) => {
                    if slot.v6.is_some() {
                        continue;
                    }
                    slot.v6 = Some(v6);
                    let num = u128::from(v6);
                    if num >= inner.v6_next && num <= max_v6 {
                        inner.v6_next = num + 1;
                    }
                }
            }
            inner.ip_to_slot.insert(ip, idx);
            n += 1;
        }
        n
    }

    #[cfg(test)]
    fn lookup_by_domain(&self, domain: &str) -> bool {
        let mut stack = [0u8; 255];
        let key = crate::io_util::normalize_domain_into(domain, &mut stack).unwrap_or(domain);
        self.inner.lock().unwrap().domain_to_slot.contains_key(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assign_v4_is_in_range_and_stable() {
        let m = FakeIpMap::new();
        let a = m.assign_v4("twitter.com");
        let b = m.assign_v4("twitter.com");
        assert_eq!(a, b);
        assert!(FakeIpMap::is_fake_v4(IpAddr::V4(a)));
        assert!(FakeIpMap::is_fake(IpAddr::V4(a)));
        let c = m.assign_v4("example.com");
        assert_ne!(a, c);
    }

    #[test]
    fn assign_v6_is_in_range_and_stable() {
        let m = FakeIpMap::new();
        let a = m.assign_v6("twitter.com");
        assert_eq!(a, m.assign_v6("twitter.com"));
        assert!(FakeIpMap::is_fake_v6(IpAddr::V6(a)));
        assert!(a.to_string().starts_with("fc00:"));
    }

    #[test]
    fn roundtrip_both_families() {
        let m = FakeIpMap::new();
        let v4 = m.assign_v4("baidu.com");
        let v6 = m.assign_v6("baidu.com");
        assert_eq!(m.lookup(IpAddr::V4(v4)).as_deref(), Some("baidu.com"));
        assert_eq!(m.lookup(IpAddr::V6(v6)).as_deref(), Some("baidu.com"));
        assert_eq!(m.len(), 1, "dual-stack domain must occupy a single slot");
    }

    #[test]
    fn case_insensitive() {
        let m = FakeIpMap::new();
        let a = m.assign_v4("GitHub.com");
        assert_eq!(m.lookup(IpAddr::V4(a)).as_deref(), Some("github.com"));
    }

    #[test]
    fn lru_eviction_keeps_capacity_and_cleans_dual_stack() {
        let m = FakeIpMap::new();
        {
            let mut inner = m.inner.lock().unwrap();
            inner.capacity = 8;
        }
        let v4_0 = m.assign_v4("host0.example");
        let v6_0 = m.assign_v6("host0.example");
        for i in 1..20 {
            m.assign_v4(&format!("host{i}.example"));
            m.assign_v6(&format!("host{i}.example"));
        }
        assert!(m.len() <= 8, "capacity respected, len = {}", m.len());
        assert!(m.lookup_by_domain("host19.example"));
        assert!(!m.lookup_by_domain("host0.example"));
        assert!(
            m.lookup(IpAddr::V4(v4_0)).is_none(),
            "evicted v4 must be removed"
        );
        assert!(
            m.lookup(IpAddr::V6(v6_0)).is_none(),
            "evicted v6 must be removed"
        );
        let inner = m.inner.lock().unwrap();
        assert!(
            inner.ip_to_slot.len() <= 16,
            "no orphaned dual-stack IPs: {}",
            inner.ip_to_slot.len()
        );
    }

    #[test]
    fn real_ips_are_not_fake() {
        assert!(!FakeIpMap::is_fake(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(!FakeIpMap::is_fake(IpAddr::V6(
            "2001:db8::1".parse::<Ipv6Addr>().unwrap()
        )));
        assert!(!FakeIpMap::is_fake(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let m = FakeIpMap::new();
        assert!(m.lookup(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))).is_none());
    }
}
