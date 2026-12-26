//! Limits that keep one client, or a crowd of machines, from taking the
//! proxy over: connections per address and in total, requests in flight and
//! requests a minute per client, and the memory request bodies may take.
//!
//! No program can stop a large distributed flood on its own: the network in
//! front of it (a firewall, a reverse proxy, a DDoS service) has to absorb
//! what never should reach it. These limits make sure that what does reach
//! Razorwire cannot exhaust its memory or file handles, or lock other agents
//! out.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, Instant},
};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Request bodies held in memory at once, in KiB. Bodies are read only
/// after the client is known and has a request slot.
const BODY_BUDGET_KIB: usize = 256 * 1024;

/// Clients remembered before idle ones are forgotten.
const MAX_TRACKED_CLIENTS: usize = 10_000;

pub const DEFAULT_MAX_CONNECTIONS: usize = 1024;
pub const DEFAULT_MAX_CONNECTIONS_PER_IP: usize = 256;
pub const DEFAULT_MAX_REQUESTS_PER_CLIENT: usize = 128;
pub const DEFAULT_RATE_PER_MINUTE: u32 = 600;

pub struct Limits {
    pub max_connections: usize,
    pub max_connections_per_ip: usize,
    /// Requests one client may have in flight. 0 means no limit.
    pub max_requests_per_client: usize,
    /// Requests one client may start a minute. 0 means no limit.
    pub rate_per_minute: u32,
    connections: Mutex<Connections>,
    clients: Mutex<HashMap<String, Client>>,
    bodies: Arc<Semaphore>,
}

#[derive(Default)]
struct Connections {
    total: usize,
    per_ip: HashMap<IpAddr, usize>,
}

struct Client {
    in_flight: usize,
    tokens: f64,
    refilled: Instant,
}

/// Why a request was turned away.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The client already has this many requests in flight.
    TooManyAtOnce(usize),
    /// The client used its requests for the minute; try again after this.
    RateLimited(Duration),
}

impl Limits {
    pub fn new(
        max_connections: usize,
        max_connections_per_ip: usize,
        max_requests_per_client: usize,
        rate_per_minute: u32,
    ) -> Limits {
        Limits {
            max_connections,
            max_connections_per_ip,
            max_requests_per_client,
            rate_per_minute,
            connections: Mutex::default(),
            clients: Mutex::default(),
            bodies: Arc::new(Semaphore::new(BODY_BUDGET_KIB)),
        }
    }

    /// Read the limits from the environment. `off` or 0 turns the per-client
    /// limits off; the connection limits always apply.
    pub fn from_settings(setting: impl Fn(&str) -> Option<String>) -> Result<Limits, String> {
        let number = |name: &str, default: usize, allow_off: bool| -> Result<usize, String> {
            match setting(name).as_deref().map(str::trim) {
                None => Ok(default),
                Some("off") if allow_off => Ok(0),
                Some(text) => match text.parse::<usize>() {
                    Ok(0) if !allow_off => Err(format!("{name} must be at least 1")),
                    Ok(value) => Ok(value),
                    Err(_) => Err(format!(
                        "{name} must be a whole number{}",
                        if allow_off { ", or off" } else { "" }
                    )),
                },
            }
        };
        let rate = number(
            "RATE_LIMIT_PER_MINUTE",
            DEFAULT_RATE_PER_MINUTE as usize,
            true,
        )?;
        Ok(Limits::new(
            number("MAX_CONNECTIONS", DEFAULT_MAX_CONNECTIONS, false)?,
            number(
                "MAX_CONNECTIONS_PER_IP",
                DEFAULT_MAX_CONNECTIONS_PER_IP,
                false,
            )?,
            number(
                "MAX_REQUESTS_PER_AGENT",
                DEFAULT_MAX_REQUESTS_PER_CLIENT,
                true,
            )?,
            u32::try_from(rate).map_err(|_| "RATE_LIMIT_PER_MINUTE is too large".to_string())?,
        ))
    }

    /// Admit a new connection from `ip`, or `None` when this address or the
    /// proxy as a whole has as many as it may hold. Dropping the guard ends it.
    pub fn connection(self: &Arc<Self>, ip: IpAddr) -> Option<ConnectionGuard> {
        let mut connections = lock(&self.connections);
        let from_ip = connections.per_ip.get(&ip).copied().unwrap_or(0);
        if connections.total >= self.max_connections || from_ip >= self.max_connections_per_ip {
            return None;
        }
        connections.total += 1;
        connections.per_ip.insert(ip, from_ip + 1);
        Some(ConnectionGuard {
            limits: self.clone(),
            ip,
        })
    }

    /// Start a request for `client`: one more in flight, one fewer left this
    /// minute. Dropping the guard ends it.
    pub fn request(self: &Arc<Self>, client: &str) -> Result<RequestGuard, Refusal> {
        let now = Instant::now();
        let mut clients = lock(&self.clients);
        if clients.len() >= MAX_TRACKED_CLIENTS && !clients.contains_key(client) {
            let rate = self.rate_per_minute as f64;
            clients.retain(|_, entry| entry.in_flight > 0 || entry.tokens + 1.0 < rate);
        }
        let capacity = self.rate_per_minute as f64;
        let entry = clients.entry(client.to_string()).or_insert(Client {
            in_flight: 0,
            tokens: capacity,
            refilled: now,
        });
        if self.max_requests_per_client > 0 && entry.in_flight >= self.max_requests_per_client {
            return Err(Refusal::TooManyAtOnce(self.max_requests_per_client));
        }
        if self.rate_per_minute > 0 {
            let per_second = capacity / 60.0;
            let elapsed = now.duration_since(entry.refilled).as_secs_f64();
            entry.tokens = (entry.tokens + elapsed * per_second).min(capacity);
            entry.refilled = now;
            if entry.tokens < 1.0 {
                let wait = (1.0 - entry.tokens) / per_second;
                return Err(Refusal::RateLimited(Duration::from_secs_f64(
                    wait.ceil().max(1.0),
                )));
            }
            entry.tokens -= 1.0;
        }
        entry.in_flight += 1;
        Ok(RequestGuard {
            limits: self.clone(),
            client: client.to_string(),
        })
    }

    /// Room in memory for a request body of `length` bytes, or of the largest
    /// allowed size when the length is not given. `None` when the budget is
    /// spent.
    pub fn body(&self, length: Option<u64>, max: usize) -> Option<OwnedSemaphorePermit> {
        let bytes = length.map_or(max, |length| (length as usize).min(max));
        let kib = u32::try_from(bytes.div_ceil(1024).max(1)).unwrap_or(u32::MAX);
        self.bodies.clone().try_acquire_many_owned(kib).ok()
    }

    #[cfg(test)]
    fn connections_from(&self, ip: IpAddr) -> usize {
        lock(&self.connections)
            .per_ip
            .get(&ip)
            .copied()
            .unwrap_or(0)
    }
}

/// A lock that a panic elsewhere cannot poison for good.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub struct ConnectionGuard {
    limits: Arc<Limits>,
    ip: IpAddr,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        let mut connections = lock(&self.limits.connections);
        connections.total = connections.total.saturating_sub(1);
        if let Some(count) = connections.per_ip.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                connections.per_ip.remove(&self.ip);
            }
        }
    }
}

pub struct RequestGuard {
    limits: Arc<Limits>,
    client: String,
}

impl Drop for RequestGuard {
    fn drop(&mut self) {
        if let Some(entry) = lock(&self.limits.clients).get_mut(&self.client) {
            entry.in_flight = entry.in_flight.saturating_sub(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, last])
    }

    #[test]
    fn connections_are_capped_per_address_and_in_total() {
        let limits = Arc::new(Limits::new(5, 2, 0, 0));
        let a1 = limits.connection(ip(1)).unwrap();
        let _a2 = limits.connection(ip(1)).unwrap();
        assert!(
            limits.connection(ip(1)).is_none(),
            "a third from one address"
        );
        let _b = limits.connection(ip(2)).unwrap();
        let _c = limits.connection(ip(3)).unwrap();
        let _d = limits.connection(ip(4)).unwrap();
        assert!(limits.connection(ip(5)).is_none(), "the sixth in total");
        drop(a1);
        assert_eq!(limits.connections_from(ip(1)), 1);
        assert!(
            limits.connection(ip(1)).is_some(),
            "room again once one closes"
        );
    }

    #[test]
    fn one_client_cannot_take_every_request_slot() {
        let limits = Arc::new(Limits::new(10, 10, 2, 0));
        let first = limits.request("agent:greedy").unwrap();
        let _second = limits.request("agent:greedy").unwrap();
        assert_eq!(
            limits.request("agent:greedy").err(),
            Some(Refusal::TooManyAtOnce(2))
        );
        assert!(limits.request("agent:other").is_ok(), "others still get in");
        drop(first);
        assert!(limits.request("agent:greedy").is_ok());
    }

    #[test]
    fn a_client_over_its_rate_waits() {
        let limits = Arc::new(Limits::new(10, 10, 0, 3));
        for _ in 0..3 {
            drop(limits.request("agent:fast").unwrap());
        }
        match limits.request("agent:fast") {
            Err(Refusal::RateLimited(wait)) => assert!(wait >= Duration::from_secs(1)),
            other => panic!("{:?}", other.err()),
        }
        assert!(limits.request("agent:slow").is_ok());
    }

    #[test]
    fn body_memory_has_a_budget() {
        let limits = Limits::new(10, 10, 0, 0);
        let max = 32 * 1024 * 1024;
        let held: Vec<_> = (0..8).map(|_| limits.body(None, max).unwrap()).collect();
        assert!(limits.body(Some(10), max).is_none(), "256 MB are taken");
        drop(held);
        assert!(limits.body(Some(10), max).is_some());
    }

    #[test]
    fn settings_are_read_and_checked() {
        let none = |_: &str| None;
        let limits = Limits::from_settings(none).unwrap();
        assert_eq!(limits.rate_per_minute, DEFAULT_RATE_PER_MINUTE);
        let off = |name: &str| (name == "RATE_LIMIT_PER_MINUTE").then(|| "off".to_string());
        assert_eq!(Limits::from_settings(off).unwrap().rate_per_minute, 0);
        let bad = |name: &str| (name == "MAX_CONNECTIONS").then(|| "0".to_string());
        assert!(Limits::from_settings(bad).is_err());
    }
}
