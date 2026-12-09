//! The licence API's request limit per client (plan 27 ruling L13): at most [`LIMIT`] requests
//! in any [`WINDOW`] per IP on `/api/lisensi/*`, counted in process with no crate.
//!
//! The client is the last `X-Forwarded-For` entry, the one Caddy adds in front of `stb-web`, else
//! the peer address. An IPv6 client counts by its /64 (one subscriber's network), so a client
//! cannot pass the limit by walking its own addresses. The table of clients is bounded
//! ([`WindowCounter`]): when it is full, a new client takes the place of the least recently
//! seen one.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::RequestPartsExt as _;
use axum::extract::connect_info::ConnectInfo;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use super::AppState;
use super::licence_api::{ErrorCode, error_body};

/// Requests allowed per client in [`WINDOW`] (ruling L13).
pub const LIMIT: usize = 20;

/// The rolling window of [`LIMIT`]: ten minutes.
pub const WINDOW: Duration = Duration::from_secs(10 * 60);

/// The most clients the table holds at once: 10 000 clients of 20 instants each are a few MB.
pub const MAX_CLIENTS: usize = 10_000;

/// Counts what each key (a client, a licence key) did in a rolling window, holding at most a
/// set number of keys. When the table is full and a new key comes, the keys with nothing left in
/// the window are dropped; if it is still full, the least recently counted key is forgotten
/// (its count starts again), so a flood of new keys never locks out anyone.
#[derive(Debug)]
pub struct WindowCounter<K> {
    limit: usize,
    window: Duration,
    max_keys: usize,
    /// The instants of each key's allowed events in the window, oldest first.
    seen: Mutex<HashMap<K, VecDeque<Instant>>>,
}

impl<K: Eq + Hash + Copy> WindowCounter<K> {
    /// A counter allowing `limit` events per key in any `window`, holding at most `max_keys`
    /// keys (at least one).
    pub fn new(limit: usize, window: Duration, max_keys: usize) -> WindowCounter<K> {
        WindowCounter {
            limit,
            window,
            max_keys: max_keys.max(1),
            seen: Mutex::new(HashMap::new()),
        }
    }

    /// Whether `key` may have one more event at `now`; an allowed event is counted, a refused
    /// one is not.
    pub fn allow(&self, key: K, now: Instant) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        let times = self.times(&mut seen, key, now);
        if times.len() >= self.limit {
            return false;
        }
        times.push_back(now);
        true
    }

    /// Whether `key` has used every place of the window at `now`, counting nothing: the sign-in
    /// throttle asks before it verifies, and counts only a failure ([`WindowCounter::allow`]). A
    /// key the table does not hold is not full, and asking adds no key.
    pub fn is_full(&self, key: K, now: Instant) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(times) = seen.get_mut(&key) else {
            return false;
        };
        while times
            .front()
            .is_some_and(|first| now.saturating_duration_since(*first) >= self.window)
        {
            times.pop_front();
        }
        times.len() >= self.limit
    }

    /// Takes back one event of `key` counted at `at` by [`WindowCounter::allow`]: a place reserved
    /// for something that then did not happen (ruling Z28). Nothing changes when no such event
    /// is still counted.
    pub fn release(&self, key: K, at: Instant) {
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(times) = seen.get_mut(&key)
            && let Some(index) = times.iter().rposition(|time| *time == at)
        {
            times.remove(index);
        }
    }

    /// The instants of `key`'s events still in the window at `now`, making room for `key` in a
    /// full table first.
    fn times<'a>(
        &self,
        seen: &'a mut HashMap<K, VecDeque<Instant>>,
        key: K,
        now: Instant,
    ) -> &'a mut VecDeque<Instant> {
        if !seen.contains_key(&key) && seen.len() >= self.max_keys {
            seen.retain(|_, times| {
                times
                    .back()
                    .is_some_and(|last| now.saturating_duration_since(*last) < self.window)
            });
            if seen.len() >= self.max_keys {
                let least_recent = seen
                    .iter()
                    .min_by_key(|(_, times)| times.back().copied())
                    .map(|(key, _)| *key);
                if let Some(least_recent) = least_recent {
                    seen.remove(&least_recent);
                }
            }
        }
        let times = seen.entry(key).or_default();
        while times
            .front()
            .is_some_and(|first| now.saturating_duration_since(*first) >= self.window)
        {
            times.pop_front();
        }
        times
    }

    /// How many keys the table holds.
    pub fn len(&self) -> usize {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Whether the table holds no key.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Counts each client's requests to the licence API (ruling L13).
#[derive(Debug)]
pub struct RateLimiter(WindowCounter<IpAddr>);

impl Default for RateLimiter {
    /// The limit of ruling L13.
    fn default() -> RateLimiter {
        RateLimiter::new(LIMIT, WINDOW, MAX_CLIENTS)
    }
}

impl RateLimiter {
    /// A limiter allowing `limit` requests per client in any `window`, holding at most
    /// `max_clients` clients.
    pub fn new(limit: usize, window: Duration, max_clients: usize) -> RateLimiter {
        RateLimiter(WindowCounter::new(limit, window, max_clients))
    }

    /// Whether `client` may make a request at `now`; an allowed request is counted, a refused
    /// one is not.
    pub fn allow(&self, client: IpAddr, now: Instant) -> bool {
        self.0.allow(bucket(client), now)
    }

    /// How many clients the table holds.
    pub fn clients(&self) -> usize {
        self.0.len()
    }
}

/// The client of a request: the last `X-Forwarded-For` entry when it is an IP address, else
/// `peer`.
///
/// A last entry that is not an IP address means the proxy is set up wrongly: it is logged as a
/// warning (without the header's text) and the peer is counted instead.
pub fn client_ip(headers: &HeaderMap, peer: Option<IpAddr>) -> Option<IpAddr> {
    let Some(last) = headers.get_all("x-forwarded-for").iter().next_back() else {
        return peer;
    };
    let forwarded = last
        .to_str()
        .ok()
        .and_then(|value| value.rsplit(',').next())
        .and_then(|entry| entry.trim().parse::<IpAddr>().ok());
    if forwarded.is_none() {
        tracing::warn!("the last X-Forwarded-For entry is not an IP address; counting the peer");
    }
    forwarded.or(peer)
}

/// What a client is counted as: an IPv4 address (also when written IPv4-mapped), or the /64 of
/// an IPv6 address. Every per-address limit counts by it.
pub fn bucket(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let mut segments = v6.segments();
                segments[4..].fill(0);
                IpAddr::V6(Ipv6Addr::from(segments))
            }
        },
    }
}

/// The middleware on `/api/lisensi/*`: answers 429 with `{"result":"error","code":"busy"}` to a
/// client over the limit. A request with neither a forwarded address nor a peer address (only
/// in tests) is counted as one shared client.
pub async fn limit(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let (mut parts, body) = request.into_parts();
    let peer = parts
        .extract::<ConnectInfo<SocketAddr>>()
        .await
        .ok()
        .map(|ConnectInfo(addr)| addr.ip());
    let client = client_ip(&parts.headers, peer).unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    if state
        .licence
        .limiter
        .allow(client, state.licence.clock.now())
    {
        next.run(Request::from_parts(parts, body)).await
    } else {
        tracing::warn!(result = "rate_limited", "licence API request refused");
        (StatusCode::TOO_MANY_REQUESTS, error_body(ErrorCode::Busy)).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn twenty_in_the_window_then_refused_then_free_again() {
        let limiter = RateLimiter::default();
        let start = Instant::now();
        for i in 0..20 {
            assert!(limiter.allow(ip("203.0.113.7"), start + Duration::from_secs(i)));
        }
        assert!(!limiter.allow(ip("203.0.113.7"), start + Duration::from_secs(30)));
        assert!(limiter.allow(ip("203.0.113.8"), start + Duration::from_secs(30)));
        // The first request leaves the window ten minutes after it was made.
        assert!(!limiter.allow(ip("203.0.113.7"), start + WINDOW - Duration::from_millis(1)));
        assert!(limiter.allow(ip("203.0.113.7"), start + WINDOW));
        assert!(!limiter.allow(ip("203.0.113.7"), start + WINDOW));
    }

    #[test]
    fn a_refused_request_is_not_counted() {
        let limiter = RateLimiter::new(2, WINDOW, 10);
        let start = Instant::now();
        assert!(limiter.allow(ip("198.51.100.1"), start));
        assert!(limiter.allow(ip("198.51.100.1"), start + Duration::from_secs(300)));
        for second in 301..400 {
            assert!(!limiter.allow(ip("198.51.100.1"), start + Duration::from_secs(second)));
        }
        // Only the two allowed requests count: the first leaves the window at 10 minutes.
        assert!(limiter.allow(ip("198.51.100.1"), start + WINDOW));
    }

    #[test]
    fn a_full_table_drops_idle_clients_then_forgets_the_least_recent() {
        let limiter = RateLimiter::new(5, WINDOW, 3);
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        assert!(limiter.allow(ip("192.0.2.1"), at(0)));
        assert!(limiter.allow(ip("192.0.2.2"), at(60)));
        assert!(limiter.allow(ip("192.0.2.3"), at(120)));
        assert!(limiter.allow(ip("192.0.2.1"), at(150)));
        // Full, every client in its window: the new client takes the place of 192.0.2.2, seen
        // least recently (192.0.2.1 was seen again at 150).
        assert!(limiter.allow(ip("192.0.2.4"), at(180)));
        assert_eq!(limiter.clients(), 3);
        // 192.0.2.2 was forgotten, so its count starts again; that pushes out 192.0.2.3.
        for second in 181..186 {
            assert!(limiter.allow(ip("192.0.2.2"), at(second)));
        }
        assert!(!limiter.allow(ip("192.0.2.2"), at(186)));
        assert_eq!(limiter.clients(), 3);
        // 192.0.2.1 still has its two requests counted.
        for second in 190..193 {
            assert!(limiter.allow(ip("192.0.2.1"), at(second)));
        }
        assert!(!limiter.allow(ip("192.0.2.1"), at(193)));
    }

    #[test]
    fn a_full_table_drops_every_idle_client_first() {
        let counter: WindowCounter<i64> = WindowCounter::new(5, WINDOW, 3);
        let start = Instant::now();
        assert!(counter.allow(1, start));
        assert!(counter.allow(2, start));
        assert!(counter.allow(3, start + Duration::from_secs(300)));
        // At 10 minutes keys 1 and 2 are idle: both go, key 3 stays.
        assert!(counter.allow(4, start + WINDOW));
        assert_eq!(counter.len(), 2);
    }

    #[test]
    fn a_released_place_is_free_again() {
        let counter: WindowCounter<i64> = WindowCounter::new(2, WINDOW, 10);
        let start = Instant::now();
        let later = start + Duration::from_secs(60);
        assert!(counter.allow(1, start));
        assert!(counter.allow(1, later));
        assert!(!counter.allow(1, later));

        counter.release(1, later);
        assert!(counter.allow(1, later), "the released place is free");
        assert!(!counter.allow(1, later));
        // A release of nothing counted changes nothing.
        counter.release(1, start + Duration::from_secs(5));
        counter.release(2, start);
        assert!(!counter.allow(1, later));
        // The first event is still counted: it leaves the window an hour later, not before.
        assert!(!counter.allow(1, start + WINDOW - Duration::from_secs(1)));
        assert!(counter.allow(1, start + WINDOW));
    }

    #[test]
    fn is_full_counts_without_adding() {
        let counter: WindowCounter<i64> = WindowCounter::new(2, WINDOW, 10);
        let start = Instant::now();
        assert!(!counter.is_full(1, start));
        assert!(counter.is_empty(), "asking adds no key");
        assert!(counter.allow(1, start));
        assert!(!counter.is_full(1, start));
        assert!(!counter.is_full(1, start), "asking twice counts nothing");
        assert!(counter.allow(1, start + Duration::from_secs(60)));
        assert!(counter.is_full(1, start + Duration::from_secs(60)));
        assert!(!counter.is_full(2, start + Duration::from_secs(60)));
        // The first event leaves the window ten minutes after it.
        assert!(counter.is_full(1, start + WINDOW - Duration::from_millis(1)));
        assert!(!counter.is_full(1, start + WINDOW));
        assert!(counter.allow(1, start + WINDOW));
        assert!(counter.is_full(1, start + WINDOW));
    }

    #[test]
    fn ipv6_counts_by_its_64_and_mapped_ipv4_as_ipv4() {
        let limiter = RateLimiter::new(2, WINDOW, 10);
        let now = Instant::now();
        assert!(limiter.allow(ip("2001:db8:1:2::1"), now));
        assert!(limiter.allow(ip("2001:db8:1:2:ffff::9"), now));
        assert!(!limiter.allow(ip("2001:db8:1:2:abcd::5"), now));
        assert!(limiter.allow(ip("2001:db8:1:3::1"), now));

        assert!(limiter.allow(ip("::ffff:192.0.2.9"), now));
        assert!(limiter.allow(ip("192.0.2.9"), now));
        assert!(!limiter.allow(ip("::ffff:192.0.2.9"), now));
    }

    #[test]
    fn client_is_the_last_forwarded_entry_else_the_peer() {
        let peer = Some(ip("127.0.0.1"));
        let mut headers = HeaderMap::new();
        assert_eq!(client_ip(&headers, peer), peer);
        assert_eq!(client_ip(&headers, None), None);

        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("10.0.0.1, 203.0.113.7"),
        );
        assert_eq!(client_ip(&headers, peer), Some(ip("203.0.113.7")));

        headers.append("x-forwarded-for", HeaderValue::from_static(" 2001:db8::5 "));
        assert_eq!(client_ip(&headers, peer), Some(ip("2001:db8::5")));

        headers.insert("x-forwarded-for", HeaderValue::from_static("not-an-ip"));
        assert_eq!(client_ip(&headers, peer), peer);
    }
}
