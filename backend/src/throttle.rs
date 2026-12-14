//! Throttling of failed bearer checks on `/mcp` and `/api`, so an API key
//! can't be found by guessing.
//!
//! A token bucket per client, held in memory with a hard cap on entries: a
//! burst of [`FAIL_LIMIT`]`.burst` failures, then `per_minute` a minute.
//! Only failed checks use a token. Once a client has none left, every request
//! of its that carries an `Authorization` header gets 429 with `Retry-After`
//! before any key is looked at, valid or not, until the bucket refills.
//!
//! The client is the TCP peer, unless that peer is a trusted reverse proxy
//! (`TIDEMARK_TRUSTED_PROXIES`); then it's the right-most `X-Forwarded-For`
//! entry that isn't a trusted proxy, since everything to its left was written
//! by the client and could be forged. Clients are keyed by IPv4 address or
//! IPv6 /64.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Mutex,
    time::{Duration, Instant},
};

use axum::{
    Json,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde_json::json;

use crate::{
    AppState,
    auth::{self, Bearer},
    error::AppError,
};

/// Failed bearer checks: a burst of 10, then 10 a minute per client.
pub const FAIL_LIMIT: Limit = Limit {
    burst: 10,
    per_minute: 10,
};
/// Clients tracked at most.
pub const MAX_CLIENTS: usize = 4096;

#[derive(Clone, Copy, Debug)]
pub struct Limit {
    pub burst: u32,
    pub per_minute: u32,
}

/// A token bucket per client, bounded in memory.
pub struct RateLimiter {
    limit: Limit,
    max_clients: usize,
    /// Client → (tokens left, when last refilled).
    buckets: Mutex<HashMap<IpAddr, (f64, Instant)>>,
}

impl RateLimiter {
    pub fn new(limit: Limit, max_clients: usize) -> Self {
        Self {
            limit,
            max_clients,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn rate(&self) -> f64 {
        f64::from(self.limit.per_minute) / 60.0
    }

    fn refilled(&self, (tokens, at): (f64, Instant), now: Instant) -> f64 {
        let elapsed = now.saturating_duration_since(at).as_secs_f64();
        (tokens + elapsed * self.rate()).min(f64::from(self.limit.burst))
    }

    fn wait_for_token(&self, tokens: f64) -> Duration {
        Duration::from_secs_f64(((1.0 - tokens) / self.rate()).max(0.0))
    }

    /// Whether `client` has a token left, without using it; `Err` with the
    /// time until the next one otherwise.
    pub fn check(&self, client: IpAddr, now: Instant) -> Result<(), Duration> {
        let map = self.buckets.lock().unwrap();
        match map.get(&bucket_key(client)) {
            Some(b) => {
                let tokens = self.refilled(*b, now);
                if tokens >= 1.0 {
                    Ok(())
                } else {
                    Err(self.wait_for_token(tokens))
                }
            }
            None => Ok(()),
        }
    }

    /// Use one of `client`'s tokens; `Err` with the time until the next one
    /// when there is none left.
    pub fn hit(&self, client: IpAddr, now: Instant) -> Result<(), Duration> {
        let key = bucket_key(client);
        let mut map = self.buckets.lock().unwrap();
        if !map.contains_key(&key) && map.len() >= self.max_clients {
            // Full buckets carry no information: forget them first.
            let burst = f64::from(self.limit.burst);
            map.retain(|_, b| self.refilled(*b, now) < burst);
            if map.len() >= self.max_clients {
                // Still full (a flood from many addresses): stay bounded and
                // let this one through untracked.
                return Ok(());
            }
        }
        let b = map.entry(key).or_insert((f64::from(self.limit.burst), now));
        let tokens = self.refilled(*b, now);
        if tokens >= 1.0 {
            *b = (tokens - 1.0, now);
            Ok(())
        } else {
            *b = (tokens, now);
            Err(self.wait_for_token(tokens))
        }
    }

    /// Drop buckets that have refilled completely.
    pub fn sweep(&self, now: Instant) {
        let burst = f64::from(self.limit.burst);
        self.buckets
            .lock()
            .unwrap()
            .retain(|_, b| self.refilled(*b, now) < burst);
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.buckets.lock().unwrap().len()
    }
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new(FAIL_LIMIT, MAX_CLIENTS)
    }
}

/// One bucket per IPv4 address, and per /64 for IPv6 (one host usually has a
/// whole /64 to rotate through).
pub fn bucket_key(ip: IpAddr) -> IpAddr {
    match canonical(ip) {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
        v4 => v4,
    }
}

/// IPv4-mapped IPv6 addresses (`::ffff:1.2.3.4`) as plain IPv4.
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// A list of IP networks (`10.0.0.0/8`, `::1`, `fd00::/8`).
#[derive(Clone, Debug, Default)]
pub struct TrustedProxies(Vec<(IpAddr, u8)>);

impl TrustedProxies {
    /// A comma-separated list of IPs and CIDRs; empty means none.
    pub fn parse(s: &str) -> Result<Self, String> {
        let mut out = Vec::new();
        for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let (ip, bits) = match part.split_once('/') {
                Some((ip, bits)) => (ip, Some(bits)),
                None => (part, None),
            };
            let ip: IpAddr = ip
                .trim()
                .parse()
                .map_err(|_| format!("'{part}' is not an IP address or CIDR"))?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            let bits = match bits {
                Some(b) => b
                    .trim()
                    .parse::<u8>()
                    .ok()
                    .filter(|b| *b <= max)
                    .ok_or_else(|| format!("'{part}' has a bad prefix length"))?,
                None => max,
            };
            // Clients are matched as plain IPv4 (`canonical`), so an
            // IPv4-mapped network is stored that way too, its prefix counted
            // within the IPv4 part.
            let (ip, bits) = match (ip, canonical(ip)) {
                (IpAddr::V6(_), IpAddr::V4(v4)) => {
                    let bits = bits.checked_sub(96).ok_or_else(|| {
                        format!("'{part}': an IPv4-mapped network needs a prefix of 96 or more")
                    })?;
                    (IpAddr::V4(v4), bits)
                }
                _ => (ip, bits),
            };
            out.push((ip, bits));
        }
        Ok(Self(out))
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        self.0.iter().any(|(net, bits)| match (*net, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => prefix_eq(&n.octets(), &a.octets(), *bits),
            (IpAddr::V6(n), IpAddr::V6(a)) => prefix_eq(&n.octets(), &a.octets(), *bits),
            _ => false,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

fn prefix_eq(a: &[u8], b: &[u8], bits: u8) -> bool {
    let full = usize::from(bits / 8);
    if a[..full] != b[..full] {
        return false;
    }
    let rest = bits % 8;
    rest == 0 || {
        let mask = 0xffu8 << (8 - rest);
        a[full] & mask == b[full] & mask
    }
}

/// One `X-Forwarded-For` entry: a bare IP, or one with a port.
fn parse_hop(s: &str) -> Option<IpAddr> {
    let s = s.trim();
    s.parse::<IpAddr>()
        .ok()
        .or_else(|| s.parse::<SocketAddr>().ok().map(|a| a.ip()))
        .map(canonical)
}

/// The client's IP: the TCP peer, or behind trusted proxies the right-most
/// `X-Forwarded-For` entry that isn't one of them. An unreadable entry stops
/// the walk at the last trusted hop. `None` only without a peer (tests that
/// don't serve over TCP).
pub fn client_ip(
    peer: Option<IpAddr>,
    headers: &HeaderMap,
    trusted: &TrustedProxies,
) -> Option<IpAddr> {
    let peer = canonical(peer?);
    if !trusted.contains(peer) {
        return Some(peer);
    }
    let hops: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .collect();
    let mut client = peer;
    for hop in hops.iter().rev() {
        match parse_hop(hop) {
            Some(ip) if trusted.contains(ip) => client = ip,
            Some(ip) => return Some(ip),
            None => break,
        }
    }
    Some(client)
}

fn too_many(wait: Duration) -> Response {
    let secs = wait.as_secs_f64().ceil().max(1.0) as u64;
    let mut resp = (
        StatusCode::TOO_MANY_REQUESTS,
        Json(json!({ "error": "Too many failed attempts with an API key. Wait a moment and try again." })),
    )
        .into_response();
    resp.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(secs));
    resp
}

/// Middleware on `/api` and `/mcp`: check a request's bearer key once, and
/// throttle clients whose checks keep failing. The outcome goes into the
/// request's extensions for the [`auth::AuthUser`] extractor (a failed check
/// stays a 401, or "not signed in" for `/api/auth/status`).
pub async fn bearer(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    if !req.headers().contains_key(header::AUTHORIZATION) {
        return next.run(req).await;
    }
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip());
    // Without a TCP peer (in-process tests) everyone shares one bucket.
    let ip = client_ip(peer, req.headers(), &state.config.trusted_proxies)
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let now = Instant::now();
    if let Err(wait) = state.bearer_failures.check(ip, now) {
        return too_many(wait);
    }
    match auth::bearer_from_headers(&state, req.headers()).await {
        Some(Ok(user)) => {
            req.extensions_mut().insert(Bearer::Valid(user));
        }
        Some(Err(AppError::Unauthorized)) => {
            // Logged when this failure uses the client's last token, not on
            // every refused request after it.
            let _ = state.bearer_failures.hit(ip, now);
            if state.bearer_failures.check(ip, now).is_err() {
                tracing::warn!(%ip, path = req.uri().path(), "API key guessing throttled");
            }
            req.extensions_mut().insert(Bearer::Invalid);
        }
        Some(Err(e)) => return e.into_response(),
        None => {}
    }
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn bucket_allows_a_burst_then_refills() {
        let l = RateLimiter::new(FAIL_LIMIT, MAX_CLIENTS);
        let t = Instant::now();
        let a = ip("203.0.113.7");
        for _ in 0..10 {
            assert!(l.check(a, t).is_ok());
            assert!(l.hit(a, t).is_ok());
        }
        let wait = l.check(a, t).unwrap_err();
        assert!(
            wait.as_secs_f64() > 5.0 && wait.as_secs_f64() <= 6.0,
            "{wait:?}"
        );
        assert!(l.hit(a, t).is_err());
        // Another client is untouched.
        assert!(l.check(ip("203.0.113.8"), t).is_ok());
        // 10 a minute: one more token after 6 s.
        assert!(l.check(a, t + Duration::from_secs(6)).is_ok());
        // Fully refilled buckets are swept.
        l.sweep(t + Duration::from_secs(30));
        assert_eq!(l.len(), 1);
        l.sweep(t + Duration::from_secs(61));
        assert_eq!(l.len(), 0);
    }

    #[test]
    fn ipv6_shares_a_bucket_per_64() {
        let l = RateLimiter::new(
            Limit {
                burst: 1,
                per_minute: 1,
            },
            MAX_CLIENTS,
        );
        let t = Instant::now();
        assert!(l.hit(ip("2001:db8:1:2::1"), t).is_ok());
        assert!(l.check(ip("2001:db8:1:2:ffff::9"), t).is_err());
        assert!(l.check(ip("2001:db8:1:3::1"), t).is_ok());
        // IPv4-mapped is the same client as plain IPv4.
        assert!(l.hit(ip("192.0.2.1"), t).is_ok());
        assert!(l.check(ip("::ffff:192.0.2.1"), t).is_err());
    }

    #[test]
    fn tracked_clients_are_capped() {
        let l = RateLimiter::new(
            Limit {
                burst: 1,
                per_minute: 1,
            },
            2,
        );
        let t = Instant::now();
        assert!(l.hit(ip("192.0.2.1"), t).is_ok());
        assert!(l.hit(ip("192.0.2.2"), t).is_ok());
        // Full of empty buckets: a third client goes through untracked.
        assert!(l.hit(ip("192.0.2.3"), t).is_ok());
        assert!(l.hit(ip("192.0.2.3"), t).is_ok());
        assert_eq!(l.len(), 2);
    }

    #[test]
    fn trusted_proxies_parse_and_match() {
        let t =
            TrustedProxies::parse(" 10.0.0.0/8, 192.168.1.5 ,::1, fd00::/8,::ffff:172.16.0.0/108")
                .unwrap();
        assert!(t.contains(ip("10.1.2.3")));
        assert!(t.contains(ip("::ffff:10.1.2.3")));
        assert!(t.contains(ip("192.168.1.5")));
        assert!(!t.contains(ip("192.168.1.6")));
        assert!(t.contains(ip("::1")));
        assert!(t.contains(ip("fd12::1")));
        assert!(t.contains(ip("172.16.200.1")));
        assert!(!t.contains(ip("172.32.0.1")));
        assert!(TrustedProxies::parse("").unwrap().is_empty());
        for bad in [
            "nope",
            "10.0.0.0/33",
            "::1/129",
            "10.0.0.0/x",
            "::ffff:10.0.0.0/64",
        ] {
            assert!(TrustedProxies::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn client_ip_trusts_only_listed_proxies() {
        let trusted = TrustedProxies::parse("10.0.0.1, 10.0.0.2").unwrap();
        let mut h = HeaderMap::new();
        h.insert(
            "x-forwarded-for",
            "6.6.6.6, 198.51.100.4, 10.0.0.2".parse().unwrap(),
        );
        // From a trusted proxy: the right-most untrusted entry, not the forged left one.
        assert_eq!(
            client_ip(Some(ip("10.0.0.1")), &h, &trusted),
            Some(ip("198.51.100.4"))
        );
        // From anyone else, the header is ignored.
        assert_eq!(
            client_ip(Some(ip("198.51.100.9")), &h, &trusted),
            Some(ip("198.51.100.9"))
        );
        assert_eq!(
            client_ip(Some(ip("10.0.0.1")), &h, &TrustedProxies::default()),
            Some(ip("10.0.0.1"))
        );
        // A port is fine; garbage stops the walk at the last trusted hop.
        h.insert("x-forwarded-for", "198.51.100.4:5000".parse().unwrap());
        assert_eq!(
            client_ip(Some(ip("10.0.0.1")), &h, &trusted),
            Some(ip("198.51.100.4"))
        );
        h.insert(
            "x-forwarded-for",
            "198.51.100.4, junk, 10.0.0.2".parse().unwrap(),
        );
        assert_eq!(
            client_ip(Some(ip("10.0.0.1")), &h, &trusted),
            Some(ip("10.0.0.2"))
        );
        // No header behind a proxy: the proxy itself.
        assert_eq!(
            client_ip(Some(ip("10.0.0.1")), &HeaderMap::new(), &trusted),
            Some(ip("10.0.0.1"))
        );
        assert_eq!(client_ip(None, &h, &trusted), None);
    }
}
