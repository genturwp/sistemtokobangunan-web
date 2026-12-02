//! The licence API's request limit per client (plan 27 ruling L13): at most [`LIMIT`] requests
//! in any [`WINDOW`] per IP on `/api/lisensi/*`, counted in process with no crate.
//!
//! The client is the last `X-Forwarded-For` entry, the one Caddy adds in front of `stb-web`, else
//! the peer address. An IPv6 client counts by its /64 (one subscriber's network), so a client
//! cannot pass the limit by walking its own addresses. The table of clients is bounded: when it
//! is full, the clients with nothing left in the window are dropped, and if it is still full a
//! new client is refused until places free up.

use std::collections::{HashMap, VecDeque};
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

/// Counts each client's requests in the rolling window.
#[derive(Debug)]
pub struct RateLimiter {
    limit: usize,
    window: Duration,
    max_clients: usize,
    /// The instants of each client's allowed requests in the window, oldest first.
    seen: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
}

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
        RateLimiter {
            limit,
            window,
            max_clients,
            seen: Mutex::new(HashMap::new()),
        }
    }

    /// Whether `client` may make a request at `now`; an allowed request is counted, a refused
    /// one is not.
    pub fn allow(&self, client: IpAddr, now: Instant) -> bool {
        let client = bucket(client);
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        if !seen.contains_key(&client) && seen.len() >= self.max_clients {
            seen.retain(|_, times| {
                times
                    .back()
                    .is_some_and(|last| now.saturating_duration_since(*last) < self.window)
            });
            if seen.len() >= self.max_clients {
                return false;
            }
        }
        let times = seen.entry(client).or_default();
        while times
            .front()
            .is_some_and(|first| now.saturating_duration_since(*first) >= self.window)
        {
            times.pop_front();
        }
        if times.len() >= self.limit {
            return false;
        }
        times.push_back(now);
        true
    }

    /// How many clients the table holds.
    pub fn clients(&self) -> usize {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

/// The client of a request: the last `X-Forwarded-For` entry when it is an IP address, else
/// `peer`.
pub fn client_ip(headers: &HeaderMap, peer: Option<IpAddr>) -> Option<IpAddr> {
    let forwarded = headers
        .get_all("x-forwarded-for")
        .iter()
        .next_back()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.rsplit(',').next())
        .and_then(|entry| entry.trim().parse::<IpAddr>().ok());
    forwarded.or(peer)
}

/// What a client is counted as: an IPv4 address (also when written IPv4-mapped), or the /64 of
/// an IPv6 address.
fn bucket(ip: IpAddr) -> IpAddr {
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
    fn a_full_table_drops_idle_clients_then_refuses_new_ones() {
        let limiter = RateLimiter::new(5, WINDOW, 3);
        let start = Instant::now();
        assert!(limiter.allow(ip("192.0.2.1"), start));
        assert!(limiter.allow(ip("192.0.2.2"), start + Duration::from_secs(60)));
        assert!(limiter.allow(ip("192.0.2.3"), start + Duration::from_secs(120)));
        // Full, and every client is still in its window: a new client is refused, a known one
        // is not.
        assert!(!limiter.allow(ip("192.0.2.4"), start + Duration::from_secs(180)));
        assert!(limiter.allow(ip("192.0.2.1"), start + Duration::from_secs(180)));
        assert_eq!(limiter.clients(), 3);
        // Ten minutes after its last request 192.0.2.2 is idle and makes room.
        let later = start + Duration::from_secs(60) + WINDOW;
        assert!(limiter.allow(ip("192.0.2.4"), later));
        assert_eq!(limiter.clients(), 3);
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
