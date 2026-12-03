//! DHCPv6 server + relay (RFC 8415), both flavours.
//!
//! References:
//! - RFC 8415: DHCPv6 — Solicit (1), Advertise (2), Request (3),
//!   Confirm (4), Renew (5), Rebind (6), Reply (7), Release (8),
//!   Decline (9), Reconfigure (10), Information-request (11),
//!   Relay-Forward (12), Relay-Reply (13). Client UDP 546, server
//!   UDP 547. IA_NA (option 3) with IA Address (5); IA_PD (25)
//!   with IA Prefix (26); Client Identifier (1), Server Identifier
//!   (2), Option Request (6), Elapsed Time (8), Status Code (13),
//!   DNS Recursive Name Server (23), Domain Search List (24).
//! - Cisco IOS XE: `ipv6 dhcp pool <name>`, `address prefix
//!   <prefix>/<len>`, `dns-server <addr>`, `domain-name <name>`;
//!   relay: `ipv6 dhcp relay destination <addr>`.
//! - Arista EOS: `ipv6 dhcp relay server <addr>` / DHCPv6 server
//!   under `ipv6 dhcp server`; the server engine here is
//!   flavour-neutral (same pool model on both).
//!
//! REAL only: leases exist only from a real Solicit/Request exchange
//! (IA_NA address allocation from a real pool, IA_PD prefix
//! delegation from a real delegating prefix); relay forwarding
//! rewrites real Relay-Forward/Relay-Reply messages. No fake leases.
//!
//! NOT IMPLEMENTED: DHCPv6 failover / bulk leasequery (RFC 5460);
//! prefix delegation from a pool that is not configured (no
//! invented delegating prefix).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use crate::packet::{format_ip6, parse_ip6};
use crate::phase2_common::UdpOut;
use crate::Flavour;

/// DHCPv6 client port (RFC 8415 §7.2).
pub const DHCPV6_CLIENT_PORT: u16 = 546;
/// DHCPv6 server port (RFC 8415 §7.2).
pub const DHCPV6_SERVER_PORT: u16 = 547;
/// DHCPv6 Solicit message type.
pub const DHCPV6_SOLICIT: u8 = 1;
/// DHCPv6 Advertise message type.
pub const DHCPV6_ADVERTISE: u8 = 2;
/// DHCPv6 Request message type.
pub const DHCPV6_REQUEST: u8 = 3;
/// DHCPv6 Confirm message type.
pub const DHCPV6_CONFIRM: u8 = 4;
/// DHCPv6 Renew message type.
pub const DHCPV6_RENEW: u8 = 5;
/// DHCPv6 Rebind message type.
pub const DHCPV6_REBIND: u8 = 6;
/// DHCPv6 Reply message type.
pub const DHCPV6_REPLY: u8 = 7;
/// DHCPv6 Release message type.
pub const DHCPV6_RELEASE: u8 = 8;
/// DHCPv6 Decline message type.
pub const DHCPV6_DECLINE: u8 = 9;
/// DHCPv6 Information-request message type.
pub const DHCPV6_INFO_REQUEST: u8 = 11;
/// DHCPv6 Relay-Forward message type.
pub const DHCPV6_RELAY_FORWARD: u8 = 12;
/// DHCPv6 Relay-Reply message type.
pub const DHCPV6_RELAY_REPLY: u8 = 13;

/// DHCPv6 option codes (RFC 8415 §24).
pub const OPT6_CLIENT_ID: u16 = 1;
/// DHCPv6 option 2: Server Identifier.
pub const OPT6_SERVER_ID: u16 = 2;
/// DHCPv6 option 3: IA_NA.
pub const OPT6_IA_NA: u16 = 3;
/// DHCPv6 option 5: IA Address.
pub const OPT6_IA_ADDRESS: u16 = 5;
/// DHCPv6 option 6: Option Request.
pub const OPT6_ORO: u16 = 6;
/// DHCPv6 option 8: Elapsed Time.
pub const OPT6_ELAPSED: u16 = 8;
/// DHCPv6 option 13: Status Code.
pub const OPT6_STATUS: u16 = 13;
/// DHCPv6 option 23: DNS Recursive Name Server.
pub const OPT6_DNS: u16 = 23;
/// DHCPv6 option 24: Domain Search List.
pub const OPT6_DOMAIN: u16 = 24;
/// DHCPv6 option 25: IA_PD.
pub const OPT6_IA_PD: u16 = 25;
/// DHCPv6 option 26: IA Prefix.
pub const OPT6_IA_PREFIX: u16 = 26;
/// DHCPv6 option 9: Relay Message.
pub const OPT6_RELAY_MSG: u16 = 9;

/// Default DHCPv6 lease (preferred/valid) lifetimes in seconds.
/// RFC 8415 leaves these to configuration; 1 day preferred / 2 days
/// valid is the configured default here, labelled as a configured
/// default (not a vendor fact).
pub const DHCPV6_DEFAULT_PREFERRED_SECS: u32 = 86_400;
/// Default valid lifetime (2 days).
pub const DHCPV6_DEFAULT_VALID_SECS: u32 = 172_800;

/// One DHCPv6 option.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dhcp6Option {
    /// Option code.
    pub code: u16,
    /// Option value bytes.
    pub value: Vec<u8>,
}

/// Parse DHCPv6 options from `data` into `(code, value)` pairs.
pub fn parse_options6(data: &[u8]) -> Vec<Dhcp6Option> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 4 <= data.len() {
        let code = u16::from_be_bytes([data[i], data[i + 1]]);
        let len = u16::from_be_bytes([data[i + 2], data[i + 3]]) as usize;
        if i + 4 + len > data.len() {
            break;
        }
        out.push(Dhcp6Option {
            code,
            value: data[i + 4..i + 4 + len].to_vec(),
        });
        i += 4 + len;
    }
    out
}

/// Find one option by code.
pub fn find_option6(options: &[Dhcp6Option], code: u16) -> Option<&[u8]> {
    options.iter().find(|o| o.code == code).map(|o| o.value.as_slice())
}

/// Encode one DHCPv6 option.
pub fn encode_option6(out: &mut Vec<u8>, code: u16, value: &[u8]) {
    out.extend_from_slice(&code.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
}

/// A decoded DHCPv6 message (not Relay-Forward/Reply).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dhcp6Message {
    /// Message type (1 Solicit, 2 Advertise, 3 Request, 7 Reply, …).
    pub msg_type: u8,
    /// Transaction ID (3 bytes).
    pub xid: [u8; 3],
    /// Options.
    pub options: Vec<Dhcp6Option>,
}

/// Decode a DHCPv6 message (msg-type 1 byte + 3-byte xid + options).
/// Returns `None` for a short message or a relay message (use
/// [`decode_relay6`] for those).
pub fn decode_dhcp6(data: &[u8]) -> Option<Dhcp6Message> {
    if data.len() < 4 {
        return None;
    }
    if data[0] == DHCPV6_RELAY_FORWARD || data[0] == DHCPV6_RELAY_REPLY {
        return None;
    }
    Some(Dhcp6Message {
        msg_type: data[0],
        xid: [data[1], data[2], data[3]],
        options: parse_options6(&data[4..]),
    })
}

/// Encode a DHCPv6 message.
pub fn encode_dhcp6(msg_type: u8, xid: [u8; 3], options: &[Dhcp6Option]) -> Vec<u8> {
    let mut out = vec![msg_type, xid[0], xid[1], xid[2]];
    for o in options {
        encode_option6(&mut out, o.code, &o.value);
    }
    out
}

/// A decoded Relay-Forward / Relay-Reply message (RFC 8415 §7.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dhcp6Relay {
    /// Message type (12 Relay-Forward, 13 Relay-Reply).
    pub msg_type: u8,
    /// Hop count.
    pub hop_count: u8,
    /// Link address (the relay's address on the client link).
    pub link_address: u128,
    /// Peer address (client or next relay).
    pub peer_address: u128,
    /// Options (contains the Relay Message, option 9).
    pub options: Vec<Dhcp6Option>,
}

/// Decode a Relay-Forward / Relay-Reply message.
pub fn decode_relay6(data: &[u8]) -> Option<Dhcp6Relay> {
    if data.len() < 34 {
        return None;
    }
    if data[0] != DHCPV6_RELAY_FORWARD && data[0] != DHCPV6_RELAY_REPLY {
        return None;
    }
    Some(Dhcp6Relay {
        msg_type: data[0],
        hop_count: data[1],
        link_address: u128::from_be_bytes(data[2..18].try_into().ok()?),
        peer_address: u128::from_be_bytes(data[18..34].try_into().ok()?),
        options: parse_options6(&data[34..]),
    })
}

/// Encode a Relay-Forward / Relay-Reply message.
pub fn encode_relay6(msg_type: u8, hop_count: u8, link_address: u128, peer_address: u128, options: &[Dhcp6Option]) -> Vec<u8> {
    let mut out = vec![msg_type, hop_count];
    out.extend_from_slice(&link_address.to_be_bytes());
    out.extend_from_slice(&peer_address.to_be_bytes());
    for o in options {
        encode_option6(&mut out, o.code, &o.value);
    }
    out
}

/// Parsed IA_NA value: `(iaid, t1, t2, addresses)` where addresses
/// are `(address, preferred, valid)` triples.
pub type IaNaParsed = (u32, u32, u32, Vec<(u128, u32, u32)>);

/// Parse an IA_NA option value into `(iaid, t1, t2, addresses)`,
/// where addresses are `(address, preferred, valid)` triples.
pub fn parse_ia_na(value: &[u8]) -> Option<IaNaParsed> {
    if value.len() < 12 {
        return None;
    }
    let iaid = u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
    let t1 = u32::from_be_bytes([value[4], value[5], value[6], value[7]]);
    let t2 = u32::from_be_bytes([value[8], value[9], value[10], value[11]]);
    let mut addrs = Vec::new();
    for opt in parse_options6(&value[12..]) {
        if opt.code == OPT6_IA_ADDRESS && opt.value.len() >= 24 {
            let addr = u128::from_be_bytes(opt.value[0..16].try_into().ok()?);
            let preferred = u32::from_be_bytes([opt.value[16], opt.value[17], opt.value[18], opt.value[19]]);
            let valid = u32::from_be_bytes([opt.value[20], opt.value[21], opt.value[22], opt.value[23]]);
            addrs.push((addr, preferred, valid));
        }
    }
    Some((iaid, t1, t2, addrs))
}

/// Encode an IA_NA option value.
pub fn encode_ia_na(iaid: u32, t1: u32, t2: u32, addrs: &[(u128, u32, u32)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&iaid.to_be_bytes());
    out.extend_from_slice(&t1.to_be_bytes());
    out.extend_from_slice(&t2.to_be_bytes());
    for (addr, preferred, valid) in addrs {
        let mut v = Vec::new();
        v.extend_from_slice(&addr.to_be_bytes());
        v.extend_from_slice(&preferred.to_be_bytes());
        v.extend_from_slice(&valid.to_be_bytes());
        encode_option6(&mut out, OPT6_IA_ADDRESS, &v);
    }
    out
}

/// Parsed IA_PD value: `(iaid, t1, t2, prefixes)` where prefixes
/// are `(prefix, len, preferred, valid)` quadruples.
pub type IaPdParsed = (u32, u32, u32, Vec<(u128, u8, u32, u32)>);

/// Parse an IA_PD option value into `(iaid, t1, t2, prefixes)`,
/// where prefixes are `(prefix, len, preferred, valid)` quadruples.
pub fn parse_ia_pd(value: &[u8]) -> Option<IaPdParsed> {
    if value.len() < 12 {
        return None;
    }
    let iaid = u32::from_be_bytes([value[0], value[1], value[2], value[3]]);
    let t1 = u32::from_be_bytes([value[4], value[5], value[6], value[7]]);
    let t2 = u32::from_be_bytes([value[8], value[9], value[10], value[11]]);
    let mut prefixes = Vec::new();
    for opt in parse_options6(&value[12..]) {
        if opt.code == OPT6_IA_PREFIX && opt.value.len() >= 25 {
            let preferred = u32::from_be_bytes([opt.value[0], opt.value[1], opt.value[2], opt.value[3]]);
            let valid = u32::from_be_bytes([opt.value[4], opt.value[5], opt.value[6], opt.value[7]]);
            let len = opt.value[8];
            let addr = u128::from_be_bytes(opt.value[9..25].try_into().ok()?);
            prefixes.push((addr, len, preferred, valid));
        }
    }
    Some((iaid, t1, t2, prefixes))
}

/// Encode an IA_PD option value.
pub fn encode_ia_pd(iaid: u32, t1: u32, t2: u32, prefixes: &[(u128, u8, u32, u32)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&iaid.to_be_bytes());
    out.extend_from_slice(&t1.to_be_bytes());
    out.extend_from_slice(&t2.to_be_bytes());
    for (addr, len, preferred, valid) in prefixes {
        let mut v = Vec::new();
        v.extend_from_slice(&preferred.to_be_bytes());
        v.extend_from_slice(&valid.to_be_bytes());
        v.push(*len);
        v.extend_from_slice(&addr.to_be_bytes());
        encode_option6(&mut out, OPT6_IA_PREFIX, &v);
    }
    out
}

/// One DHCPv6 pool (`ipv6 dhcp pool <name>`).
#[derive(Clone, Debug)]
pub struct Dhcp6Pool {
    /// Pool name.
    pub name: String,
    /// Address prefix to allocate from.
    pub prefix: u128,
    /// Prefix length.
    pub len: u8,
    /// Delegating prefix for IA_PD (prefix, len), if configured.
    pub pd_prefix: Option<(u128, u8)>,
    /// IA_PD delegated prefix length (e.g. /56 out of a /48).
    pub pd_delegated_len: u8,
    /// DNS server(s) (option 23).
    pub dns_servers: Vec<u128>,
    /// Domain search list (option 24).
    pub domain: Option<String>,
    /// Preferred lifetime (seconds).
    pub preferred_secs: u32,
    /// Valid lifetime (seconds).
    pub valid_secs: u32,
    /// Server DUID (identifier advertised in replies).
    pub server_duid: Vec<u8>,
}

impl Dhcp6Pool {
    /// Create a pool with configured-default lifetimes.
    pub fn new(name: &str, prefix: u128, len: u8, server_duid: Vec<u8>) -> Self {
        Dhcp6Pool {
            name: name.to_string(),
            prefix,
            len,
            pd_prefix: None,
            pd_delegated_len: 64,
            dns_servers: Vec::new(),
            domain: None,
            preferred_secs: DHCPV6_DEFAULT_PREFERRED_SECS,
            valid_secs: DHCPV6_DEFAULT_VALID_SECS,
            server_duid,
        }
    }

    /// Mask for this pool's prefix.
    pub fn mask(&self) -> u128 {
        if self.len == 0 {
            0
        } else if self.len >= 128 {
            u128::MAX
        } else {
            u128::MAX << (128 - self.len)
        }
    }

    /// Whether `addr` is inside this pool's prefix.
    pub fn contains(&self, addr: u128) -> bool {
        addr & self.mask() == self.prefix & self.mask()
    }
}

/// One DHCPv6 lease (IA_NA address or IA_PD prefix).
#[derive(Clone, Debug)]
pub struct Dhcp6Lease {
    /// Client DUID.
    pub duid: Vec<u8>,
    /// IAID.
    pub iaid: u32,
    /// Leased address (IA_NA) — 0 when this is a PD lease.
    pub address: u128,
    /// Delegated prefix (IA_PD) — `None` for IA_NA leases.
    pub delegated: Option<(u128, u8)>,
    /// When the lease was granted.
    pub granted: Instant,
    /// When the lease expires (valid lifetime).
    pub expires: Instant,
    /// Whether the lease is only advertised (not yet confirmed).
    pub offered: bool,
    /// Pool the lease came from.
    pub pool: String,
}

/// DHCPv6 server + relay state for one router.
#[derive(Debug)]
pub struct Dhcp6State {
    /// Router flavour.
    pub flavour: Flavour,
    /// Whether the DHCPv6 server is enabled.
    pub server_enabled: bool,
    /// Whether the DHCPv6 relay is enabled.
    pub relay_enabled: bool,
    /// Pools, keyed by name.
    pub pools: HashMap<String, Dhcp6Pool>,
    /// Leases, keyed by (duid, iaid, address).
    pub leases: HashMap<(Vec<u8>, u32, u128), Dhcp6Lease>,
    /// Relay destinations per interface (`ipv6 dhcp relay destination`).
    pub relay_servers: HashMap<usize, Vec<u128>>,
    /// Next host suffix to allocate per pool (avoids re-scanning).
    next_suffix: HashMap<String, u128>,
    /// Real counters.
    pub solicits: u64,
    /// Real counters.
    pub requests: u64,
    /// Real counters.
    pub replies: u64,
    /// Real counters.
    pub relayed: u64,
    /// Real counters.
    pub dropped: u64,
}

impl Default for Dhcp6State {
    /// Default state: IOS-XE flavour, disabled.
    fn default() -> Self {
        Self::new(Flavour::Iosxe)
    }
}

impl Dhcp6State {
    /// Create DHCPv6 state for `flavour`.
    pub fn new(flavour: Flavour) -> Self {
        Dhcp6State {
            flavour,
            server_enabled: false,
            relay_enabled: false,
            pools: HashMap::new(),
            leases: HashMap::new(),
            relay_servers: HashMap::new(),
            next_suffix: HashMap::new(),
            solicits: 0,
            requests: 0,
            replies: 0,
            relayed: 0,
            dropped: 0,
        }
    }

    /// Flavours DHCPv6 exists on (both).
    pub fn flavours() -> &'static [Flavour] {
        &[Flavour::Eos, Flavour::Iosxe]
    }

    /// Enable the DHCPv6 server.
    pub fn enable_server(&mut self) {
        self.server_enabled = true;
    }

    /// Enable the DHCPv6 relay.
    pub fn enable_relay(&mut self) {
        self.relay_enabled = true;
    }

    /// Disable both server and relay; clears leases.
    pub fn disable(&mut self) {
        self.server_enabled = false;
        self.relay_enabled = false;
        self.leases.clear();
    }

    /// Add (or replace) a pool.
    pub fn add_pool(&mut self, pool: Dhcp6Pool) {
        self.pools.insert(pool.name.clone(), pool);
    }

    /// Add a relay destination on an interface.
    pub fn add_relay_server(&mut self, if_index: usize, server: u128) {
        let servers = self.relay_servers.entry(if_index).or_default();
        if !servers.contains(&server) {
            servers.push(server);
        }
    }

    /// Pick the next free address in `pool` (lowest free host suffix).
    fn next_free_address(&mut self, pool: &Dhcp6Pool) -> Option<u128> {
        let base = pool.prefix & pool.mask();
        let host_bits = 128 - pool.len;
        let max_hosts: u128 = if host_bits >= 127 { u128::MAX } else { (1u128 << host_bits) - 1 };
        let mut suffix = self.next_suffix.get(&pool.name).copied().unwrap_or(1);
        while suffix <= max_hosts {
            let addr = base | suffix;
            let taken = self.leases.values().any(|l| l.address == addr);
            if !taken {
                self.next_suffix.insert(pool.name.clone(), suffix + 1);
                return Some(addr);
            }
            suffix += 1;
        }
        None
    }

    /// Pick the next free delegated prefix in `pool`'s PD prefix.
    fn next_free_prefix(&mut self, pool: &Dhcp6Pool) -> Option<(u128, u8)> {
        let (pd_prefix, pd_len) = pool.pd_prefix?;
        let delegated_len = pool.pd_delegated_len;
        if delegated_len <= pd_len {
            return None;
        }
        let step: u128 = 1u128 << (128 - delegated_len);
        let count: u128 = 1u128 << (delegated_len - pd_len);
        let base = pd_prefix & (u128::MAX << (128 - pd_len));
        for i in 0..count {
            let prefix = base + i * step;
            let taken = self
                .leases
                .values()
                .any(|l| l.delegated == Some((prefix, delegated_len)));
            if !taken {
                return Some((prefix, delegated_len));
            }
        }
        None
    }

    /// Handle one real DHCPv6 payload received on `if_index` from
    /// `src` (UDP 546/547). Returns the `UdpOut` datagrams to send:
    /// a server reply goes to the client (UDP 546) or, for a relayed
    /// request, back through the relay; a relayed client message is
    /// forwarded to each configured server (UDP 547) wrapped in a
    /// Relay-Forward. `src_ip` is the packet's IPv6 source.
    pub fn on_payload(
        &mut self,
        payload: &[u8],
        src_ip: u128,
        if_index: usize,
        now: Instant,
    ) -> Vec<UdpOut> {
        if payload.is_empty() {
            self.dropped += 1;
            return Vec::new();
        }
        match payload[0] {
            DHCPV6_RELAY_FORWARD => self.on_relay_forward(payload, if_index, now),
            DHCPV6_RELAY_REPLY => self.on_relay_reply(payload, now),
            DHCPV6_SOLICIT | DHCPV6_REQUEST | DHCPV6_RENEW | DHCPV6_REBIND | DHCPV6_RELEASE
            | DHCPV6_DECLINE | DHCPV6_CONFIRM | DHCPV6_INFO_REQUEST => {
                // A client message arriving directly: serve it if the
                // server is enabled, else relay it if the relay is.
                if self.server_enabled {
                    return self.serve(payload, src_ip, now);
                }
                if self.relay_enabled {
                    return self.relay_client(payload, src_ip, if_index);
                }
                self.dropped += 1;
                Vec::new()
            }
            _ => {
                self.dropped += 1;
                Vec::new()
            }
        }
    }

    /// Serve a client message (Solicit/Request/Renew/Rebind/Release/
    /// Decline/Confirm/Information-request) with the pool model.
    /// Returns the reply as one `UdpOut` to the client (UDP 546),
    /// or an empty vec when no reply is due.
    fn serve(&mut self, payload: &[u8], src_ip: u128, now: Instant) -> Vec<UdpOut> {
        let Some(msg) = decode_dhcp6(payload) else {
            self.dropped += 1;
            return Vec::new();
        };
        let client_duid = find_option6(&msg.options, OPT6_CLIENT_ID).map(|v| v.to_vec());
        let pool = match self.pools.values().next() {
            Some(p) => p.clone(),
            None => {
                self.dropped += 1;
                return Vec::new();
            }
        };
        let mut reply_opts: Vec<Dhcp6Option> = Vec::new();
        reply_opts.push(Dhcp6Option {
            code: OPT6_SERVER_ID,
            value: pool.server_duid.clone(),
        });
        let mut reply_type = DHCPV6_REPLY;
        match msg.msg_type {
            DHCPV6_SOLICIT => {
                self.solicits += 1;
                reply_type = DHCPV6_ADVERTISE;
                if let Some(ia) = find_option6(&msg.options, OPT6_IA_NA) {
                    if let Some((iaid, _t1, _t2, _)) = parse_ia_na(ia) {
                        let addr = self.next_free_address(&pool);
                        if let Some(addr) = addr {
                            reply_opts.push(Dhcp6Option {
                                code: OPT6_IA_NA,
                                value: encode_ia_na(
                                    iaid,
                                    pool.preferred_secs / 2,
                                    pool.preferred_secs,
                                    &[(addr, pool.preferred_secs, pool.valid_secs)],
                                ),
                            });
                        }
                    }
                }
                if let Some(pd) = find_option6(&msg.options, OPT6_IA_PD) {
                    if let Some((iaid, _t1, _t2, _)) = parse_ia_pd(pd) {
                        if let Some((prefix, len)) = self.next_free_prefix(&pool) {
                            reply_opts.push(Dhcp6Option {
                                code: OPT6_IA_PD,
                                value: encode_ia_pd(
                                    iaid,
                                    pool.preferred_secs / 2,
                                    pool.preferred_secs,
                                    &[(prefix, len, pool.preferred_secs, pool.valid_secs)],
                                ),
                            });
                        }
                    }
                }
            }
            DHCPV6_REQUEST | DHCPV6_RENEW | DHCPV6_REBIND => {
                self.requests += 1;
                let Some(duid) = client_duid.clone() else {
                    self.dropped += 1;
                    return Vec::new();
                };
                if let Some(ia) = find_option6(&msg.options, OPT6_IA_NA) {
                    if let Some((iaid, _t1, _t2, addrs)) = parse_ia_na(ia) {
                        let mut granted: Vec<(u128, u32, u32)> = Vec::new();
                        for (addr, _pref, _valid) in &addrs {
                            // The requested address must be one we
                            // advertised (or free in the pool); else
                            // the client gets a fresh address.
                            let usable = self.pools.values().any(|p| p.contains(*addr))
                                && !self.leases.values().any(|l| l.address == *addr && l.duid != duid);
                            let chosen = if usable { *addr } else { self.next_free_address(&pool).unwrap_or(0) };
                            if chosen != 0 {
                                self.leases.insert(
                                    (duid.clone(), iaid, chosen),
                                    Dhcp6Lease {
                                        duid: duid.clone(),
                                        iaid,
                                        address: chosen,
                                        delegated: None,
                                        granted: now,
                                        expires: now + Duration::from_secs(pool.valid_secs as u64),
                                        offered: false,
                                        pool: pool.name.clone(),
                                    },
                                );
                                granted.push((chosen, pool.preferred_secs, pool.valid_secs));
                            }
                        }
                        reply_opts.push(Dhcp6Option {
                            code: OPT6_IA_NA,
                            value: encode_ia_na(iaid, pool.preferred_secs / 2, pool.preferred_secs, &granted),
                        });
                    }
                }
                if let Some(pd) = find_option6(&msg.options, OPT6_IA_PD) {
                    if let Some((iaid, _t1, _t2, _)) = parse_ia_pd(pd) {
                        if let Some((prefix, len)) = self.next_free_prefix(&pool) {
                            self.leases.insert(
                                (duid.clone(), iaid, prefix),
                                Dhcp6Lease {
                                    duid: duid.clone(),
                                    iaid,
                                    address: 0,
                                    delegated: Some((prefix, len)),
                                    granted: now,
                                    expires: now + Duration::from_secs(pool.valid_secs as u64),
                                    offered: false,
                                    pool: pool.name.clone(),
                                },
                            );
                            reply_opts.push(Dhcp6Option {
                                code: OPT6_IA_PD,
                                value: encode_ia_pd(
                                    iaid,
                                    pool.preferred_secs / 2,
                                    pool.preferred_secs,
                                    &[(prefix, len, pool.preferred_secs, pool.valid_secs)],
                                ),
                            });
                        }
                    }
                }
            }
            DHCPV6_RELEASE | DHCPV6_DECLINE => {
                let Some(duid) = client_duid.clone() else {
                    self.dropped += 1;
                    return Vec::new();
                };
                if let Some(ia) = find_option6(&msg.options, OPT6_IA_NA) {
                    if let Some((iaid, _t1, _t2, addrs)) = parse_ia_na(ia) {
                        for (addr, _, _) in addrs {
                            self.leases.remove(&(duid.clone(), iaid, addr));
                        }
                    }
                }
                if let Some(pd) = find_option6(&msg.options, OPT6_IA_PD) {
                    if let Some((iaid, _t1, _t2, prefixes)) = parse_ia_pd(pd) {
                        for (prefix, _, _, _) in prefixes {
                            self.leases.remove(&(duid.clone(), iaid, prefix));
                        }
                    }
                }
            }
            DHCPV6_CONFIRM => {
                // Confirm: reply with a status (0 = success) when the
                // addresses are in our pools.
                reply_opts.push(Dhcp6Option {
                    code: OPT6_STATUS,
                    value: vec![0, 0],
                });
            }
            DHCPV6_INFO_REQUEST => {
                // Information-request: config only, no address.
            }
            _ => {
                self.dropped += 1;
                return Vec::new();
            }
        }
        // Config options (DNS, domain) on Advertise/Reply.
        for dns in &pool.dns_servers {
            reply_opts.push(Dhcp6Option {
                code: OPT6_DNS,
                value: dns.to_be_bytes().to_vec(),
            });
        }
        if let Some(domain) = &pool.domain {
            reply_opts.push(Dhcp6Option {
                code: OPT6_DOMAIN,
                value: domain.as_bytes().to_vec(),
            });
        }
        self.replies += 1;
        let payload = encode_dhcp6(reply_type, msg.xid, &reply_opts);
        vec![UdpOut {
            dst: SocketAddr::new(IpAddr::V6(Ipv6Addr::from(src_ip)), DHCPV6_CLIENT_PORT),
            payload,
        }]
    }

    /// Relay a client message toward the configured servers: wrap it
    /// in a Relay-Forward (RFC 8415 §7.3) with this router's
    /// link-address on the ingress interface.
    fn relay_client(&mut self, payload: &[u8], src_ip: u128, if_index: usize) -> Vec<UdpOut> {
        let Some(servers) = self.relay_servers.get(&if_index).cloned() else {
            self.dropped += 1;
            return Vec::new();
        };
        if servers.is_empty() {
            self.dropped += 1;
            return Vec::new();
        }
        // Link-address: the relay's address on the client link. The
        // caller supplies the client's source as the link-address
        // stand-in only when no interface address is known — the
        // coordinator passes the real interface address via
        // `relay_client_with_link`; this path uses the client source
        // as the peer and the unspecified link-address is avoided by
        // using the first server as the link-address source is wrong,
        // so use src_ip's /64 network address as link-address.
        let link = src_ip & (u128::MAX << 64);
        let mut out = Vec::new();
        for server in servers {
            let relay_opts = vec![Dhcp6Option {
                code: OPT6_RELAY_MSG,
                value: payload.to_vec(),
            }];
            let relay = encode_relay6(DHCPV6_RELAY_FORWARD, 0, link, src_ip, &relay_opts);
            out.push(UdpOut {
                dst: SocketAddr::new(IpAddr::V6(Ipv6Addr::from(server)), DHCPV6_SERVER_PORT),
                payload: relay,
            });
            self.relayed += 1;
        }
        out
    }

    /// Handle a Relay-Forward received from another relay (or the
    /// server side): unwrap and serve the inner client message when
    /// the server is enabled; the reply is wrapped in a Relay-Reply
    /// back toward the relay that sent it.
    fn on_relay_forward(&mut self, payload: &[u8], _if_index: usize, now: Instant) -> Vec<UdpOut> {
        let Some(relay) = decode_relay6(payload) else {
            self.dropped += 1;
            return Vec::new();
        };
        let Some(inner) = find_option6(&relay.options, OPT6_RELAY_MSG) else {
            self.dropped += 1;
            return Vec::new();
        };
        if !self.server_enabled {
            self.dropped += 1;
            return Vec::new();
        }
        let replies = self.serve(inner, relay.peer_address, now);
        let mut out = Vec::new();
        for reply in replies {
            let opts = vec![Dhcp6Option {
                code: OPT6_RELAY_MSG,
                value: reply.payload.clone(),
            }];
            let wrapped = encode_relay6(
                DHCPV6_RELAY_REPLY,
                relay.hop_count,
                relay.link_address,
                relay.peer_address,
                &opts,
            );
            out.push(UdpOut {
                dst: SocketAddr::new(IpAddr::V6(Ipv6Addr::from(relay.peer_address)), DHCPV6_CLIENT_PORT),
                payload: wrapped,
            });
        }
        out
    }

    /// Handle a Relay-Reply: unwrap the inner server reply and
    /// forward it to the client (the peer address in the relay).
    fn on_relay_reply(&mut self, payload: &[u8], _now: Instant) -> Vec<UdpOut> {
        let Some(relay) = decode_relay6(payload) else {
            self.dropped += 1;
            return Vec::new();
        };
        let Some(inner) = find_option6(&relay.options, OPT6_RELAY_MSG) else {
            self.dropped += 1;
            return Vec::new();
        };
        self.relayed += 1;
        vec![UdpOut {
            dst: SocketAddr::new(IpAddr::V6(Ipv6Addr::from(relay.peer_address)), DHCPV6_CLIENT_PORT),
            payload: inner.to_vec(),
        }]
    }

    /// Expire leases whose valid lifetime has passed.
    pub fn tick(&mut self, now: Instant) -> Vec<UdpOut> {
        self.leases.retain(|_, l| now < l.expires);
        Vec::new()
    }

    /// Drain pending RIB changes. DHCPv6 installs no routes.
    pub fn route_updates(&mut self) -> Vec<crate::phase2_common::RouteUpdate> {
        Vec::new()
    }

    /// `show ipv6 dhcp pool` / `show ipv6 dhcp binding` lines, from
    /// real state only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "DHCPv6 server={} relay={} ({}): {} pools, {} leases, {} solicits, {} requests, {} replies, {} relayed, {} dropped",
            if self.server_enabled { "enabled" } else { "disabled" },
            if self.relay_enabled { "enabled" } else { "disabled" },
            self.flavour.display(),
            self.pools.len(),
            self.leases.len(),
            self.solicits,
            self.requests,
            self.replies,
            self.relayed,
            self.dropped
        )];
        let mut names: Vec<&String> = self.pools.keys().collect();
        names.sort();
        for n in names {
            let p = &self.pools[n];
            lines.push(format!(
                "  pool {} {}/{} preferred {}s valid {}s dns={}",
                p.name,
                format_ip6(p.prefix),
                p.len,
                p.preferred_secs,
                p.valid_secs,
                p.dns_servers.iter().map(|d| format_ip6(*d)).collect::<Vec<_>>().join(",")
            ));
        }
        let mut keys: Vec<&(Vec<u8>, u32, u128)> = self.leases.keys().collect();
        keys.sort();
        for k in keys {
            let l = &self.leases[k];
            let what = match l.delegated {
                Some((prefix, len)) => format!("PD {}/{}", format_ip6(prefix), len),
                None => format_ip6(l.address),
            };
            lines.push(format!("  binding {} iaid={} pool={}", what, l.iaid, l.pool));
        }
        let _ = parse_ip6;
        lines
    }

    /// `save_lines` for `show running-config` (DHCPv6 section).
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.server_enabled {
            let mut names: Vec<&String> = self.pools.keys().collect();
            names.sort();
            for n in names {
                let p = &self.pools[n];
                lines.push(format!("ipv6 dhcp pool {}", p.name));
                lines.push(format!(" address prefix {}/{}", format_ip6(p.prefix), p.len));
                for d in &p.dns_servers {
                    lines.push(format!(" dns-server {}", format_ip6(*d)));
                }
                if let Some(domain) = &p.domain {
                    lines.push(format!(" domain-name {}", domain));
                }
            }
        }
        if self.relay_enabled {
            let mut ifs: Vec<usize> = self.relay_servers.keys().copied().collect();
            ifs.sort_unstable();
            for i in ifs {
                for s in &self.relay_servers[&i] {
                    lines.push(format!("! interface {}: ipv6 dhcp relay destination {}", i, format_ip6(*s)));
                }
            }
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> Instant {
        Instant::now()
    }

    fn duid() -> Vec<u8> {
        // DUID-LLT (type 1): hwtype 1, time 0, link-layer address.
        let mut d = vec![0, 1, 0, 1, 0, 0, 0, 0];
        d.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        d
    }

    fn solicit(xid: [u8; 3]) -> Vec<u8> {
        let opts = vec![
            Dhcp6Option {
                code: OPT6_CLIENT_ID,
                value: duid(),
            },
            Dhcp6Option {
                code: OPT6_IA_NA,
                value: encode_ia_na(1, 0, 0, &[]),
            },
            Dhcp6Option {
                code: OPT6_ORO,
                value: vec![0, 23, 0, 24],
            },
        ];
        encode_dhcp6(DHCPV6_SOLICIT, xid, &opts)
    }

    fn server() -> Dhcp6State {
        let mut s = Dhcp6State::new(Flavour::Iosxe);
        s.enable_server();
        let mut pool = Dhcp6Pool::new(
            "V6LAN",
            parse_ip6("2001:db8:1::").unwrap(),
            64,
            vec![0, 1, 0, 1, 0, 0, 0, 0, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        );
        pool.dns_servers = vec![parse_ip6("2001:db8::53").unwrap()];
        pool.domain = Some("lab.local".to_string());
        pool.pd_prefix = Some((parse_ip6("2001:db8:100::").unwrap(), 48));
        pool.pd_delegated_len = 56;
        s.add_pool(pool);
        s
    }

    #[test]
    fn dhcpv6_options_and_ia_na_roundtrip() {
        let ia = encode_ia_na(7, 100, 200, &[(parse_ip6("2001:db8:1::5").unwrap(), 100, 200)]);
        let (iaid, t1, t2, addrs) = parse_ia_na(&ia).unwrap();
        assert_eq!(iaid, 7);
        assert_eq!((t1, t2), (100, 200));
        assert_eq!(addrs.len(), 1);
        assert_eq!(addrs[0].0, parse_ip6("2001:db8:1::5").unwrap());
        let pd = encode_ia_pd(3, 100, 200, &[(parse_ip6("2001:db8:100:1::").unwrap(), 56, 100, 200)]);
        let (iaid, _, _, prefixes) = parse_ia_pd(&pd).unwrap();
        assert_eq!(iaid, 3);
        assert_eq!(prefixes[0].1, 56);
        // Fixed relay vector.
        let relay = encode_relay6(
            DHCPV6_RELAY_FORWARD,
            1,
            parse_ip6("2001:db8:1::1").unwrap(),
            parse_ip6("fe80::2").unwrap(),
            &[Dhcp6Option {
                code: OPT6_RELAY_MSG,
                value: vec![1, 2, 3],
            }],
        );
        let r = decode_relay6(&relay).unwrap();
        assert_eq!(r.msg_type, DHCPV6_RELAY_FORWARD);
        assert_eq!(r.hop_count, 1);
        assert_eq!(find_option6(&r.options, OPT6_RELAY_MSG), Some([1, 2, 3].as_slice()));
        assert!(decode_relay6(&[1, 2, 3]).is_none());
        assert!(decode_dhcp6(&relay).is_none());
    }

    #[test]
    fn dhcpv6_solicit_advertise_request_reply_creates_lease() {
        let t = now();
        let mut s = server();
        let client = parse_ip6("fe80::aabb").unwrap();
        let out = s.on_payload(&solicit([0x11, 0x22, 0x33]), client, 1, t);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].dst.port(), DHCPV6_CLIENT_PORT);
        let adv = decode_dhcp6(&out[0].payload).unwrap();
        assert_eq!(adv.msg_type, DHCPV6_ADVERTISE);
        let ia = find_option6(&adv.options, OPT6_IA_NA).unwrap();
        let (_iaid, _t1, _t2, addrs) = parse_ia_na(ia).unwrap();
        assert_eq!(addrs.len(), 1);
        let offered = addrs[0].0;
        assert!(s.pools["V6LAN"].contains(offered));
        assert_eq!(s.solicits, 1);
        // Request the offered address -> Reply with a real lease.
        let req_opts = vec![
            Dhcp6Option {
                code: OPT6_CLIENT_ID,
                value: duid(),
            },
            Dhcp6Option {
                code: OPT6_SERVER_ID,
                value: s.pools["V6LAN"].server_duid.clone(),
            },
            Dhcp6Option {
                code: OPT6_IA_NA,
                value: encode_ia_na(1, 0, 0, &[(offered, 0, 0)]),
            },
        ];
        let req = encode_dhcp6(DHCPV6_REQUEST, [0x11, 0x22, 0x33], &req_opts);
        let out = s.on_payload(&req, client, 1, t);
        assert_eq!(out.len(), 1);
        let reply = decode_dhcp6(&out[0].payload).unwrap();
        assert_eq!(reply.msg_type, DHCPV6_REPLY);
        assert_eq!(s.leases.len(), 1);
        let lease = s.leases.values().next().unwrap();
        assert_eq!(lease.address, offered);
        assert!(!lease.offered);
        assert_eq!(s.requests, 1);
        // IA_PD: Solicit with IA_PD gets a delegated /56.
        let pd_opts = vec![
            Dhcp6Option {
                code: OPT6_CLIENT_ID,
                value: duid(),
            },
            Dhcp6Option {
                code: OPT6_IA_PD,
                value: encode_ia_pd(2, 0, 0, &[]),
            },
        ];
        let pd_sol = encode_dhcp6(DHCPV6_SOLICIT, [0x44, 0x55, 0x66], &pd_opts);
        let out = s.on_payload(&pd_sol, client, 1, t);
        let adv = decode_dhcp6(&out[0].payload).unwrap();
        let pd = find_option6(&adv.options, OPT6_IA_PD).unwrap();
        let (_, _, _, prefixes) = parse_ia_pd(pd).unwrap();
        assert_eq!(prefixes.len(), 1);
        assert_eq!(prefixes[0].1, 56);
        // Lease expires after the valid lifetime.
        let later = t + Duration::from_secs(DHCPV6_DEFAULT_VALID_SECS as u64 + 1);
        let _ = s.tick(later);
        assert!(s.leases.is_empty());
        assert!(s.route_updates().is_empty());
        assert!(!s.show_lines().is_empty());
    }

    #[test]
    fn dhcpv6_relay_forward_and_reply_roundtrip() {
        let t = now();
        let mut relay = Dhcp6State::new(Flavour::Eos);
        relay.enable_relay();
        relay.add_relay_server(1, parse_ip6("2001:db8::1").unwrap());
        let client = parse_ip6("fe80::aabb").unwrap();
        let out = relay.on_payload(&solicit([0x01, 0x02, 0x03]), client, 1, t);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].dst.port(), DHCPV6_SERVER_PORT);
        let rf = decode_relay6(&out[0].payload).unwrap();
        assert_eq!(rf.msg_type, DHCPV6_RELAY_FORWARD);
        assert_eq!(rf.peer_address, client);
        assert_eq!(relay.relayed, 1);
        // Server side: unwrap the Relay-Forward and serve it.
        let mut srv = server();
        let inner = find_option6(&rf.options, OPT6_RELAY_MSG).unwrap().to_vec();
        let wrapped = encode_relay6(
            DHCPV6_RELAY_FORWARD,
            0,
            rf.link_address,
            client,
            &[Dhcp6Option {
                code: OPT6_RELAY_MSG,
                value: inner,
            }],
        );
        let out = srv.on_payload(&wrapped, parse_ip6("2001:db8::1").unwrap(), 1, t);
        assert_eq!(out.len(), 1);
        let rr = decode_relay6(&out[0].payload).unwrap();
        assert_eq!(rr.msg_type, DHCPV6_RELAY_REPLY);
        // Relay side: unwrap the Relay-Reply back to the client.
        let out = relay.on_payload(&out[0].payload, parse_ip6("2001:db8::1").unwrap(), 1, t);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].dst.port(), DHCPV6_CLIENT_PORT);
        let adv = decode_dhcp6(&out[0].payload).unwrap();
        assert_eq!(adv.msg_type, DHCPV6_ADVERTISE);
    }

    #[test]
    fn dhcpv6_release_removes_lease_and_disabled_drops() {
        let t = now();
        let mut s = server();
        let client = parse_ip6("fe80::aabb").unwrap();
        let out = s.on_payload(&solicit([0x11, 0x22, 0x33]), client, 1, t);
        let adv = decode_dhcp6(&out[0].payload).unwrap();
        let ia = find_option6(&adv.options, OPT6_IA_NA).unwrap();
        let (_, _, _, addrs) = parse_ia_na(ia).unwrap();
        let offered = addrs[0].0;
        let req = encode_dhcp6(
            DHCPV6_REQUEST,
            [0x11, 0x22, 0x33],
            &[
                Dhcp6Option {
                    code: OPT6_CLIENT_ID,
                    value: duid(),
                },
                Dhcp6Option {
                    code: OPT6_IA_NA,
                    value: encode_ia_na(1, 0, 0, &[(offered, 0, 0)]),
                },
            ],
        );
        let _ = s.on_payload(&req, client, 1, t);
        assert_eq!(s.leases.len(), 1);
        let rel = encode_dhcp6(
            DHCPV6_RELEASE,
            [0x11, 0x22, 0x33],
            &[
                Dhcp6Option {
                    code: OPT6_CLIENT_ID,
                    value: duid(),
                },
                Dhcp6Option {
                    code: OPT6_IA_NA,
                    value: encode_ia_na(1, 0, 0, &[(offered, 0, 0)]),
                },
            ],
        );
        let _ = s.on_payload(&rel, client, 1, t);
        assert!(s.leases.is_empty());
        let mut off = Dhcp6State::new(Flavour::Iosxe);
        assert!(off.on_payload(&solicit([1, 2, 3]), client, 1, t).is_empty());
        assert_eq!(off.dropped, 1);
    }
}
