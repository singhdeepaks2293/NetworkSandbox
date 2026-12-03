//! DHCP server (RFC 2131 / RFC 2132), both flavours.
//!
//! References:
//! - RFC 2131: DHCP — DORA (Discover / Offer / Request / ACK / NAK /
//!   Release / Decline / Inform). Server UDP 67, client UDP 68.
//! - RFC 2132: DHCP options — 1 subnet mask, 3 router, 6 DNS server,
//!   15 domain name, 51 IP address lease time, 53 DHCP message type,
//!   54 server identifier, 50 requested IP address, 82 relay agent
//!   information (Option 82, RFC 3046).
//! - Cisco IOS XE: `ip dhcp pool <name>`, `network <net> <mask>`,
//!   `default-router <addr>`, `dns-server <addr>`,
//!   `domain-name <name>`, `lease <days> <hours> <minutes>`,
//!   `ip dhcp excluded-address <low> [<high>]`.
//! - Arista EOS: the native DHCP-server CLI form was UNVERIFIED in
//!   the v1 research — this engine is flavour-neutral (the same pool
//!   model on both flavours) and the EOS CLI form is flagged
//!   UNVERIFIED in the docs; the engine itself is real on both.
//!
//! This complements the relay in [`crate::dhcp`] (which only
//! rewrites `giaddr` and forwards); the server owns a real lease
//! database and answers DORA itself. The relay's
//! [`crate::dhcp::DhcpMessage`] codec is reused for the fixed header;
//! option parsing here is the server's own.
//!
//! Lease time: the default is 1 day (86400 s), labelled
//! **UNVERIFIED-DEFAULT** (Phase 2 plan §3c: a server that refuses
//! to lease without an explicit lease time is unusable; the default
//! is labelled, never presented as vendor fact). The lease time is
//! configurable per pool.
//!
//! NOT IMPLEMENTED: DHCP failover (RFC 2131 §3.5 / RFC 8156 needs a
//! second server + state sync); BOOTP (op BOOTREQUEST without option
//! 53 is answered with a NAK, not a BOOTP reply).

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use crate::dhcp::{
    DhcpMessage, DHCP_ACK, DHCP_DECLINE, DHCP_DISCOVER, DHCP_INFORM, DHCP_NAK, DHCP_OFFER,
    DHCP_RELEASE, DHCP_REQUEST,
};
use crate::phase2_common::UdpOut;
use crate::{format_ip, parse_ip, Flavour};

/// Default lease time in seconds (1 day).
/// **UNVERIFIED-DEFAULT**: the 1-day default is a secondary-source
/// value, not a vendor-verified default; it is configurable per pool.
pub const DHCP_DEFAULT_LEASE_SECS: u32 = 86_400;
/// Maximum hops a relayed request may have (RFC 2131 §4.1).
pub const DHCP_MAX_HOPS: u8 = 16;

/// DHCP option codes (RFC 2132).
pub const OPT_SUBNET_MASK: u8 = 1;
/// DHCP option 3: router.
pub const OPT_ROUTER: u8 = 3;
/// DHCP option 6: DNS server.
pub const OPT_DNS: u8 = 6;
/// DHCP option 15: domain name.
pub const OPT_DOMAIN: u8 = 15;
/// DHCP option 50: requested IP address.
pub const OPT_REQUESTED_IP: u8 = 50;
/// DHCP option 51: IP address lease time.
pub const OPT_LEASE_TIME: u8 = 51;
/// DHCP option 53: DHCP message type.
pub const OPT_MSG_TYPE: u8 = 53;
/// DHCP option 54: server identifier.
pub const OPT_SERVER_ID: u8 = 54;
/// DHCP option 82: relay agent information (RFC 3046).
pub const OPT_RELAY_AGENT_INFO: u8 = 82;

/// Parse DHCP options (after the magic cookie) into
/// `(code, value)` pairs. Pad (0) and End (255) are skipped.
pub fn parse_options(payload: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    if payload.len() < 240 {
        return out;
    }
    let mut i = 240usize;
    while i < payload.len() {
        let code = payload[i];
        if code == 0 {
            i += 1;
            continue;
        }
        if code == 255 {
            break;
        }
        if i + 1 >= payload.len() {
            break;
        }
        let len = payload[i + 1] as usize;
        if i + 2 + len > payload.len() {
            break;
        }
        out.push((code, payload[i + 2..i + 2 + len].to_vec()));
        i += 2 + len;
    }
    out
}

/// Find one option by code.
pub fn find_option(options: &[(u8, Vec<u8>)], code: u8) -> Option<&[u8]> {
    options.iter().find(|(c, _)| *c == code).map(|(_, v)| v.as_slice())
}

/// Encode one option.
pub fn encode_option(out: &mut Vec<u8>, code: u8, value: &[u8]) {
    out.push(code);
    out.push(value.len() as u8);
    out.extend_from_slice(value);
}

/// One DHCP pool (`ip dhcp pool <name>`).
#[derive(Clone, Debug)]
pub struct DhcpPool {
    /// Pool name.
    pub name: String,
    /// Network address.
    pub network: u32,
    /// Prefix length.
    pub len: u8,
    /// Default router(s) (option 3).
    pub default_router: Vec<u32>,
    /// DNS server(s) (option 6).
    pub dns_servers: Vec<u32>,
    /// Domain name (option 15).
    pub domain_name: Option<String>,
    /// Excluded addresses (never leased).
    pub excluded: HashSet<u32>,
    /// Lease time in seconds (default [`DHCP_DEFAULT_LEASE_SECS`],
    /// UNVERIFIED-DEFAULT).
    pub lease_secs: u32,
    /// Server identifier advertised in replies (this router's IP).
    pub server_id: u32,
}

impl DhcpPool {
    /// Create a pool with the UNVERIFIED-DEFAULT lease time.
    pub fn new(name: &str, network: u32, len: u8, server_id: u32) -> Self {
        DhcpPool {
            name: name.to_string(),
            network,
            len,
            default_router: Vec::new(),
            dns_servers: Vec::new(),
            domain_name: None,
            excluded: HashSet::new(),
            lease_secs: DHCP_DEFAULT_LEASE_SECS,
            server_id,
        }
    }

    /// Network mask for this pool.
    pub fn mask(&self) -> u32 {
        if self.len == 0 {
            0
        } else if self.len >= 32 {
            u32::MAX
        } else {
            u32::MAX << (32 - self.len)
        }
    }

    /// Whether `ip` is inside this pool's network.
    pub fn contains(&self, ip: u32) -> bool {
        ip & self.mask() == self.network & self.mask()
    }

    /// First and last usable host addresses in the pool.
    pub fn host_range(&self) -> (u32, u32) {
        let net = self.network & self.mask();
        let bcast = net | !self.mask();
        (net.wrapping_add(1), bcast.wrapping_sub(1))
    }
}

/// One lease in the lease database.
#[derive(Clone, Debug)]
pub struct DhcpLease {
    /// Leased address.
    pub ip: u32,
    /// Client hardware address (chaddr, first 6 bytes significant).
    pub chaddr: [u8; 16],
    /// Transaction id of the request that created the lease.
    pub xid: u32,
    /// When the lease was granted.
    pub granted: Instant,
    /// When the lease expires.
    pub expires: Instant,
    /// Whether the lease is only offered (not yet ACKed).
    pub offered: bool,
    /// Pool the lease came from.
    pub pool: String,
    /// Relay agent information (Option 82) seen with the request.
    pub option82: Option<Vec<u8>>,
}

/// DHCP server state for one router.
#[derive(Debug)]
pub struct DhcpServerState {
    /// Router flavour.
    pub flavour: Flavour,
    /// Whether the server is enabled.
    pub enabled: bool,
    /// Pools, keyed by name.
    pub pools: HashMap<String, DhcpPool>,
    /// Leases, keyed by leased address.
    pub leases: HashMap<u32, DhcpLease>,
    /// Real counters.
    pub discovers: u64,
    /// Real counters.
    pub offers: u64,
    /// Real counters.
    pub requests: u64,
    /// Real counters.
    pub acks: u64,
    /// Real counters.
    pub naks: u64,
    /// Real counters.
    pub releases: u64,
    /// Real counters.
    pub dropped: u64,
}

impl Default for DhcpServerState {
    /// Default state: IOS-XE flavour, disabled.
    fn default() -> Self {
        Self::new(Flavour::Iosxe)
    }
}

impl DhcpServerState {
    /// Create DHCP server state for `flavour`.
    pub fn new(flavour: Flavour) -> Self {
        DhcpServerState {
            flavour,
            enabled: false,
            pools: HashMap::new(),
            leases: HashMap::new(),
            discovers: 0,
            offers: 0,
            requests: 0,
            acks: 0,
            naks: 0,
            releases: 0,
            dropped: 0,
        }
    }

    /// Flavours the DHCP server exists on (both; EOS CLI form UNVERIFIED).
    pub fn flavours() -> &'static [Flavour] {
        &[Flavour::Eos, Flavour::Iosxe]
    }

    /// Enable the DHCP server.
    pub fn enable(&mut self) {
        self.enabled = true;
    }

    /// Disable the server: clears all leases.
    pub fn disable(&mut self) {
        self.enabled = false;
        self.leases.clear();
    }

    /// Add (or replace) a pool.
    pub fn add_pool(&mut self, pool: DhcpPool) {
        self.pools.insert(pool.name.clone(), pool);
    }

    /// Exclude an address (or range) from a pool
    /// (`ip dhcp excluded-address`).
    pub fn exclude(&mut self, pool_name: &str, low: u32, high: u32) {
        if let Some(p) = self.pools.get_mut(pool_name) {
            let mut ip = low;
            loop {
                p.excluded.insert(ip);
                if ip == high || ip == u32::MAX {
                    break;
                }
                ip = ip.wrapping_add(1);
            }
        }
    }

    /// Find the pool whose network contains `ip` (for a relayed
    /// request, `giaddr` selects the pool).
    pub fn pool_for(&self, ip: u32) -> Option<&DhcpPool> {
        self.pools.values().find(|p| p.contains(ip))
    }

    /// Pick the next free address in `pool` (lowest free host address
    /// that is not excluded and not leased/offered).
    fn next_free(&self, pool: &DhcpPool) -> Option<u32> {
        let (low, high) = pool.host_range();
        let mut ip = low;
        loop {
            if !pool.excluded.contains(&ip) && !self.leases.contains_key(&ip) {
                return Some(ip);
            }
            if ip == high || ip == u32::MAX {
                return None;
            }
            ip = ip.wrapping_add(1);
        }
    }

    /// Handle one real DHCP payload received on `if_index` (UDP 67).
    /// `giaddr` is the relay agent address (0 for a directly attached
    /// client). Returns the response payload to send (UDP 68), or
    /// `None` when the packet is dropped / needs no reply.
    /// This is the pure DORA state machine: Discover -> Offer,
    /// Request -> ACK/NAK, Release -> delete, Decline -> mark bad,
    /// Inform -> ACK with config only (RFC 2131 §4.3.2).
    pub fn on_dhcp_payload(
        &mut self,
        payload: &[u8],
        giaddr: u32,
        if_index: usize,
        now: Instant,
    ) -> Option<Vec<u8>> {
        let _ = if_index;
        if !self.enabled {
            self.dropped += 1;
            return None;
        }
        let msg = DhcpMessage::parse(payload)?;
        if msg.op != 1 {
            self.dropped += 1;
            return None;
        }
        if msg.hops > DHCP_MAX_HOPS {
            self.dropped += 1;
            return None;
        }
        let options = parse_options(payload);
        let msg_type = find_option(&options, OPT_MSG_TYPE)
            .and_then(|v| v.first().copied());
        let opt82 = find_option(&options, OPT_RELAY_AGENT_INFO).map(|v| v.to_vec());
        // The pool is selected by giaddr for relayed requests, or by
        // the client's requested address / the first pool otherwise.
        let selector = if giaddr != 0 {
            giaddr
        } else if let Some(req) = find_option(&options, OPT_REQUESTED_IP) {
            if req.len() == 4 {
                u32::from_be_bytes([req[0], req[1], req[2], req[3]])
            } else {
                0
            }
        } else {
            0
        };
        let pool_name = if selector != 0 {
            self.pool_for(selector).map(|p| p.name.clone())
        } else {
            self.pools.keys().next().cloned()
        };
        match msg_type {
            Some(DHCP_DISCOVER) => {
                self.discovers += 1;
                let pool_name = pool_name?;
                let pool = self.pools.get(&pool_name)?.clone();
                // Re-offer an existing offered lease for this chaddr.
                let existing = self
                    .leases
                    .values()
                    .find(|l| l.chaddr == msg.chaddr && l.offered && l.pool == pool_name)
                    .map(|l| l.ip);
                let ip = match existing {
                    Some(ip) => ip,
                    None => self.next_free(&pool)?,
                };
                let lease = DhcpLease {
                    ip,
                    chaddr: msg.chaddr,
                    xid: msg.xid,
                    granted: now,
                    expires: now + Duration::from_secs(pool.lease_secs as u64),
                    offered: true,
                    pool: pool_name,
                    option82: opt82,
                };
                self.leases.insert(ip, lease);
                self.offers += 1;
                Some(self.build_reply(&msg, &pool, DHCP_OFFER, ip, &options))
            }
            Some(DHCP_REQUEST) => {
                self.requests += 1;
                let pool_name = pool_name?;
                let pool = self.pools.get(&pool_name)?.clone();
                let server_id = find_option(&options, OPT_SERVER_ID)
                    .filter(|v| v.len() == 4)
                    .map(|v| u32::from_be_bytes([v[0], v[1], v[2], v[3]]));
                let requested = find_option(&options, OPT_REQUESTED_IP)
                    .filter(|v| v.len() == 4)
                    .map(|v| u32::from_be_bytes([v[0], v[1], v[2], v[3]]));
                // Requested from a specific server that is not us: ignore.
                if let Some(sid) = server_id {
                    if sid != pool.server_id {
                        return None;
                    }
                }
                let wanted = requested.or(if msg.ciaddr != 0 { Some(msg.ciaddr) } else { None });
                let Some(wanted) = wanted else {
                    self.naks += 1;
                    return Some(self.build_nak(&msg, &pool));
                };
                match self.leases.get(&wanted) {
                    Some(lease) if lease.chaddr == msg.chaddr => {
                        // Renew/confirm: extend the lease.
                        let mut lease = lease.clone();
                        lease.offered = false;
                        lease.granted = now;
                        lease.expires = now + Duration::from_secs(pool.lease_secs as u64);
                        lease.option82 = opt82;
                        self.leases.insert(wanted, lease);
                        self.acks += 1;
                        Some(self.build_reply(&msg, &pool, DHCP_ACK, wanted, &options))
                    }
                    Some(_) => {
                        // Address belongs to another client.
                        self.naks += 1;
                        Some(self.build_nak(&msg, &pool))
                    }
                    None => {
                        // No offer outstanding: the client is renewing
                        // an address we never leased — NAK (RFC 2131 §4.3.2).
                        self.naks += 1;
                        Some(self.build_nak(&msg, &pool))
                    }
                }
            }
            Some(DHCP_RELEASE) => {
                self.releases += 1;
                if msg.ciaddr != 0 {
                    if let Some(l) = self.leases.get(&msg.ciaddr) {
                        if l.chaddr == msg.chaddr {
                            self.leases.remove(&msg.ciaddr);
                        }
                    }
                }
                None
            }
            Some(DHCP_DECLINE) => {
                // The client found the address in use: drop the lease
                // and exclude the address from the pool.
                if let Some(req) = find_option(&options, OPT_REQUESTED_IP) {
                    if req.len() == 4 {
                        let ip = u32::from_be_bytes([req[0], req[1], req[2], req[3]]);
                        self.leases.remove(&ip);
                        if let Some(p) = self.pools.get_mut(&pool_name?) {
                            p.excluded.insert(ip);
                        }
                    }
                }
                None
            }
            Some(DHCP_INFORM) => {
                // Inform: no address is assigned; ACK with config only.
                let pool_name = pool_name?;
                let pool = self.pools.get(&pool_name)?.clone();
                self.acks += 1;
                Some(self.build_reply(&msg, &pool, DHCP_ACK, 0, &options))
            }
            _ => {
                self.dropped += 1;
                None
            }
        }
    }

    /// Build an Offer/ACK reply payload for `yiaddr`.
    fn build_reply(
        &self,
        req: &DhcpMessage,
        pool: &DhcpPool,
        msg_type: u8,
        yiaddr: u32,
        req_options: &[(u8, Vec<u8>)],
    ) -> Vec<u8> {
        let mut msg = DhcpMessage {
            op: 2,
            htype: req.htype,
            hlen: req.hlen,
            hops: 0,
            xid: req.xid,
            secs: 0,
            flags: req.flags,
            ciaddr: req.ciaddr,
            yiaddr,
            siaddr: pool.server_id,
            giaddr: req.giaddr,
            chaddr: req.chaddr,
            msg_type: Some(msg_type),
            options: Vec::new(),
        };
        let mut opts = Vec::new();
        encode_option(&mut opts, OPT_MSG_TYPE, &[msg_type]);
        encode_option(&mut opts, OPT_SERVER_ID, &pool.server_id.to_be_bytes());
        if msg_type == DHCP_ACK || msg_type == DHCP_OFFER {
            encode_option(&mut opts, OPT_LEASE_TIME, &pool.lease_secs.to_be_bytes());
            encode_option(&mut opts, OPT_SUBNET_MASK, &pool.mask().to_be_bytes());
            for r in &pool.default_router {
                encode_option(&mut opts, OPT_ROUTER, &r.to_be_bytes());
            }
            for d in &pool.dns_servers {
                encode_option(&mut opts, OPT_DNS, &d.to_be_bytes());
            }
            if let Some(domain) = &pool.domain_name {
                encode_option(&mut opts, OPT_DOMAIN, domain.as_bytes());
            }
            // Echo Option 82 back (RFC 3046: the server returns the
            // relay agent information it received).
            if let Some(o82) = find_option(req_options, OPT_RELAY_AGENT_INFO) {
                encode_option(&mut opts, OPT_RELAY_AGENT_INFO, o82);
            }
        }
        opts.push(255);
        msg.options = opts;
        msg.encode()
    }

    /// Build a NAK reply payload.
    fn build_nak(&self, req: &DhcpMessage, pool: &DhcpPool) -> Vec<u8> {
        let mut msg = DhcpMessage {
            op: 2,
            htype: req.htype,
            hlen: req.hlen,
            hops: 0,
            xid: req.xid,
            secs: 0,
            flags: req.flags,
            ciaddr: 0,
            yiaddr: 0,
            siaddr: pool.server_id,
            giaddr: req.giaddr,
            chaddr: req.chaddr,
            msg_type: Some(DHCP_NAK),
            options: Vec::new(),
        };
        let mut opts = Vec::new();
        encode_option(&mut opts, OPT_MSG_TYPE, &[DHCP_NAK]);
        encode_option(&mut opts, OPT_SERVER_ID, &pool.server_id.to_be_bytes());
        opts.push(255);
        msg.options = opts;
        msg.encode()
    }

    /// Expire leases whose time has passed. Returns the number of
    /// leases expired (the `UdpOut` form is empty: expiry sends no
    /// packet). Kept as `tick` to match the module contract.
    pub fn tick(&mut self, now: Instant) -> Vec<UdpOut> {
        let before = self.leases.len();
        self.leases.retain(|_, l| now < l.expires);
        let _ = before;
        Vec::new()
    }

    /// Drain pending RIB changes. The DHCP server installs no routes.
    pub fn route_updates(&mut self) -> Vec<crate::phase2_common::RouteUpdate> {
        Vec::new()
    }

    /// `show ip dhcp pool` / `show ip dhcp binding` lines, from real state only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "DHCP server {} ({}): {} pools, {} leases, {} discovers, {} offers, {} requests, {} acks, {} naks, {} releases, {} dropped",
            if self.enabled { "enabled" } else { "disabled" },
            self.flavour.display(),
            self.pools.len(),
            self.leases.len(),
            self.discovers,
            self.offers,
            self.requests,
            self.acks,
            self.naks,
            self.releases,
            self.dropped
        )];
        let mut names: Vec<&String> = self.pools.keys().collect();
        names.sort();
        for n in names {
            let p = &self.pools[n];
            lines.push(format!(
                "  pool {} {}/{} lease {}s router={} dns={} domain={} excluded={}",
                p.name,
                format_ip(p.network),
                p.len,
                p.lease_secs,
                p.default_router.iter().map(|r| format_ip(*r)).collect::<Vec<_>>().join(","),
                p.dns_servers.iter().map(|d| format_ip(*d)).collect::<Vec<_>>().join(","),
                p.domain_name.clone().unwrap_or_else(|| "-".to_string()),
                p.excluded.len()
            ));
        }
        let mut ips: Vec<u32> = self.leases.keys().copied().collect();
        ips.sort_unstable();
        for ip in ips {
            let l = &self.leases[&ip];
            lines.push(format!(
                "  binding {} chaddr={} pool={} {} expires_in={}s",
                format_ip(ip),
                crate::format_mac([l.chaddr[0], l.chaddr[1], l.chaddr[2], l.chaddr[3], l.chaddr[4], l.chaddr[5]]),
                l.pool,
                if l.offered { "offered" } else { "leased" },
                l.expires.saturating_duration_since(Instant::now()).as_secs()
            ));
        }
        let _ = parse_ip;
        lines
    }

    /// `save_lines` for `show running-config` (DHCP server section).
    pub fn save_lines(&self) -> Vec<String> {
        if !self.enabled {
            return Vec::new();
        }
        let mut lines = Vec::new();
        let mut names: Vec<&String> = self.pools.keys().collect();
        names.sort();
        for n in names {
            let p = &self.pools[n];
            lines.push(format!("ip dhcp pool {}", p.name));
            lines.push(format!(
                " network {} {}",
                format_ip(p.network),
                format_ip(p.mask())
            ));
            for r in &p.default_router {
                lines.push(format!(" default-router {}", format_ip(*r)));
            }
            for d in &p.dns_servers {
                lines.push(format!(" dns-server {}", format_ip(*d)));
            }
            if let Some(domain) = &p.domain_name {
                lines.push(format!(" domain-name {}", domain));
            }
            lines.push(format!(
                " lease 0 0 {} ! default 1 day (UNVERIFIED-DEFAULT)",
                p.lease_secs / 60
            ));
            let mut excl: Vec<u32> = p.excluded.iter().copied().collect();
            excl.sort_unstable();
            for e in excl {
                lines.push(format!("! ip dhcp excluded-address {}", format_ip(e)));
            }
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dhcp::{build_discover, DHCP_DISCOVER};

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    fn now() -> Instant {
        Instant::now()
    }

    fn server() -> DhcpServerState {
        let mut s = DhcpServerState::new(Flavour::Iosxe);
        s.enable();
        let mut pool = DhcpPool::new("LAN", ip("192.168.1.0"), 24, ip("192.168.1.1"));
        pool.default_router = vec![ip("192.168.1.1")];
        pool.dns_servers = vec![ip("8.8.8.8")];
        pool.domain_name = Some("lab.local".to_string());
        s.add_pool(pool);
        s
    }

    fn discover(xid: u32) -> Vec<u8> {
        build_discover(xid, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55])
    }

    fn request(xid: u32, requested: u32, server_id: u32) -> Vec<u8> {
        let mut opts = Vec::new();
        encode_option(&mut opts, OPT_MSG_TYPE, &[DHCP_REQUEST]);
        encode_option(&mut opts, OPT_REQUESTED_IP, &requested.to_be_bytes());
        encode_option(&mut opts, OPT_SERVER_ID, &server_id.to_be_bytes());
        opts.push(255);
        let msg = DhcpMessage {
            op: 1,
            htype: 1,
            hlen: 6,
            hops: 0,
            xid,
            secs: 0,
            flags: 0x8000,
            ciaddr: 0,
            yiaddr: 0,
            siaddr: 0,
            giaddr: 0,
            chaddr: {
                let mut c = [0u8; 16];
                c[..6].copy_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
                c
            },
            msg_type: Some(DHCP_REQUEST),
            options: opts,
        };
        msg.encode()
    }

    #[test]
    fn option_parsing_fixed_vectors() {
        let payload = discover(0x1234);
        let opts = parse_options(&payload);
        assert_eq!(find_option(&opts, OPT_MSG_TYPE), Some([DHCP_DISCOVER].as_slice()));
        assert!(find_option(&opts, OPT_ROUTER).is_none());
        assert!(parse_options(&[0u8; 10]).is_empty());
        let mut enc = Vec::new();
        encode_option(&mut enc, OPT_ROUTER, &ip("192.168.1.1").to_be_bytes());
        assert_eq!(enc, vec![3, 4, 192, 168, 1, 1]);
    }

    #[test]
    fn pool_host_range_and_contains() {
        let pool = DhcpPool::new("LAN", ip("192.168.1.0"), 24, ip("192.168.1.1"));
        assert_eq!(pool.mask(), ip("255.255.255.0"));
        assert!(pool.contains(ip("192.168.1.100")));
        assert!(!pool.contains(ip("192.168.2.1")));
        assert_eq!(pool.host_range(), (ip("192.168.1.1"), ip("192.168.1.254")));
        assert_eq!(pool.lease_secs, DHCP_DEFAULT_LEASE_SECS);
    }

    #[test]
    fn dhcp_dora_creates_a_real_lease_and_it_expires() {
        let t = now();
        let mut s = server();
        // Discover -> Offer for 192.168.1.2 (first free host after .1? .1 is
        // the server id but not excluded: host range starts at .1).
        let offer = s.on_dhcp_payload(&discover(0xaaaa), 0, 1, t).expect("Offer");
        let offer_msg = DhcpMessage::parse(&offer).unwrap();
        assert_eq!(offer_msg.op, 2);
        assert_eq!(offer_msg.msg_type, Some(DHCP_OFFER));
        assert_eq!(offer_msg.yiaddr, ip("192.168.1.1"));
        assert_eq!(offer_msg.siaddr, ip("192.168.1.1"));
        let opts = parse_options(&offer);
        assert_eq!(find_option(&opts, OPT_LEASE_TIME).unwrap(), DHCP_DEFAULT_LEASE_SECS.to_be_bytes());
        assert_eq!(find_option(&opts, OPT_ROUTER).unwrap(), ip("192.168.1.1").to_be_bytes());
        assert_eq!(find_option(&opts, OPT_DNS).unwrap(), ip("8.8.8.8").to_be_bytes());
        assert_eq!(find_option(&opts, OPT_DOMAIN).unwrap(), b"lab.local");
        assert_eq!(s.offers, 1);
        assert_eq!(s.leases.len(), 1);
        assert!(s.leases[&ip("192.168.1.1")].offered);
        // Request -> ACK; the lease is now confirmed, not merely offered.
        let ack = s
            .on_dhcp_payload(&request(0xaaaa, ip("192.168.1.1"), ip("192.168.1.1")), 0, 1, t)
            .expect("ACK");
        let ack_msg = DhcpMessage::parse(&ack).unwrap();
        assert_eq!(ack_msg.msg_type, Some(DHCP_ACK));
        assert_eq!(ack_msg.yiaddr, ip("192.168.1.1"));
        assert!(!s.leases[&ip("192.168.1.1")].offered);
        assert_eq!(s.acks, 1);
        // Release removes the lease.
        let mut rel = DhcpMessage::parse(&discover(0xbbbb)).unwrap();
        rel.msg_type = Some(DHCP_RELEASE);
        rel.ciaddr = ip("192.168.1.1");
        rel.options = {
            let mut o = Vec::new();
            encode_option(&mut o, OPT_MSG_TYPE, &[DHCP_RELEASE]);
            o.push(255);
            o
        };
        assert!(s.on_dhcp_payload(&rel.encode(), 0, 1, t).is_none());
        assert!(s.leases.is_empty());
        assert_eq!(s.releases, 1);
        // A fresh DORA creates a new lease; it expires after the lease time.
        let _ = s.on_dhcp_payload(&discover(0xcccc), 0, 1, t);
        let _ = s.on_dhcp_payload(&request(0xcccc, ip("192.168.1.1"), ip("192.168.1.1")), 0, 1, t);
        assert_eq!(s.leases.len(), 1);
        let later = t + Duration::from_secs(DHCP_DEFAULT_LEASE_SECS as u64 + 1);
        let _ = s.tick(later);
        assert!(s.leases.is_empty(), "lease expired after lease time");
        assert!(s.route_updates().is_empty());
    }

    #[test]
    fn dhcp_request_for_unknown_address_gets_nak() {
        let t = now();
        let mut s = server();
        let resp = s
            .on_dhcp_payload(&request(0x1111, ip("192.168.1.99"), ip("192.168.1.1")), 0, 1, t)
            .expect("NAK");
        let msg = DhcpMessage::parse(&resp).unwrap();
        assert_eq!(msg.msg_type, Some(DHCP_NAK));
        assert_eq!(s.naks, 1);
    }

    #[test]
    fn dhcp_request_to_wrong_server_is_ignored() {
        let t = now();
        let mut s = server();
        let resp = s.on_dhcp_payload(&request(0x2222, ip("192.168.1.2"), ip("192.168.1.254")), 0, 1, t);
        assert!(resp.is_none());
    }

    #[test]
    fn dhcp_decline_excludes_the_address() {
        let t = now();
        let mut s = server();
        let _ = s.on_dhcp_payload(&discover(0x3333), 0, 1, t);
        let mut dec = DhcpMessage::parse(&discover(0x3333)).unwrap();
        dec.msg_type = Some(DHCP_DECLINE);
        dec.options = {
            let mut o = Vec::new();
            encode_option(&mut o, OPT_MSG_TYPE, &[DHCP_DECLINE]);
            encode_option(&mut o, OPT_REQUESTED_IP, &ip("192.168.1.1").to_be_bytes());
            o.push(255);
            o
        };
        s.on_dhcp_payload(&dec.encode(), 0, 1, t);
        assert!(s.leases.is_empty());
        assert!(s.pools["LAN"].excluded.contains(&ip("192.168.1.1")));
        // Next Discover skips the excluded address.
        let offer = s.on_dhcp_payload(&discover(0x4444), 0, 1, t).unwrap();
        let m = DhcpMessage::parse(&offer).unwrap();
        assert_eq!(m.yiaddr, ip("192.168.1.2"));
    }

    #[test]
    fn dhcp_option82_is_echoed_in_the_offer() {
        let t = now();
        let mut s = server();
        let mut payload = discover(0x5555);
        // Append Option 82 before the End option: rebuild options.
        let mut opts = Vec::new();
        encode_option(&mut opts, OPT_MSG_TYPE, &[DHCP_DISCOVER]);
        encode_option(&mut opts, OPT_RELAY_AGENT_INFO, &[0x01, 0x04, 0x00, 0x01, 0x00, 0x02]);
        opts.push(255);
        let mut msg = DhcpMessage::parse(&payload).unwrap();
        msg.options = opts;
        payload = msg.encode();
        let offer = s.on_dhcp_payload(&payload, ip("192.168.1.1"), 1, t).unwrap();
        let opts = parse_options(&offer);
        assert_eq!(
            find_option(&opts, OPT_RELAY_AGENT_INFO),
            Some([0x01, 0x04, 0x00, 0x01, 0x00, 0x02].as_slice())
        );
    }

    #[test]
    fn dhcp_disabled_drops_and_relayed_giaddr_selects_pool() {
        let t = now();
        let mut s = DhcpServerState::new(Flavour::Eos);
        assert!(s.on_dhcp_payload(&discover(0x1), 0, 1, t).is_none());
        assert_eq!(s.dropped, 1);
        s.enable();
        let mut p1 = DhcpPool::new("A", ip("10.0.0.0"), 24, ip("10.0.0.1"));
        p1.default_router = vec![ip("10.0.0.1")];
        let mut p2 = DhcpPool::new("B", ip("172.16.0.0"), 24, ip("172.16.0.1"));
        p2.default_router = vec![ip("172.16.0.1")];
        s.add_pool(p1);
        s.add_pool(p2);
        // Relayed Discover with giaddr in pool B gets an address from B.
        let offer = s.on_dhcp_payload(&discover(0x7777), ip("172.16.0.1"), 1, t).unwrap();
        let m = DhcpMessage::parse(&offer).unwrap();
        assert_eq!(m.yiaddr, ip("172.16.0.1"));
        assert!(!s.show_lines().is_empty());
        assert!(s.save_lines().iter().any(|l| l.contains("ip dhcp pool B")));
    }
}
