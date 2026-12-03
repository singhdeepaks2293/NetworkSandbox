//! DHCP relay ONLY (RFC 2131 / RFC 2132) — no DHCP server.
//!
//! References:
//! - Cisco IOS XE: `ip helper-address <server>` on the ingress
//!   interface (the relay agent); a DHCP server is configured with
//!   `ip dhcp pool` — that server is NOT IMPLEMENTED here (v1 has no
//!   DHCP server; the CLI must reject `ip dhcp pool` honestly).
//! - RFC 2131 §4.1: a relay agent receiving a client broadcast sets
//!   `giaddr` to its own address on the receiving interface (if
//!   `giaddr` is 0), increments `hops`, and forwards the message
//!   unicast to the configured server(s) on UDP/67. Replies from the
//!   server (BOOTREPLY, `op = 2`) are relayed back to the client:
//!   the relay uses the `giaddr` it recorded (and the `chaddr` /
//!   broadcast flag) to deliver the reply on the client's subnet.
//! - DHCP message (RFC 2131 §2): `op` (1 = BOOTREQUEST, 2 =
//!   BOOTREPLY), `htype`, `hlen`, `hops`, `xid`, `secs`, `flags`,
//!   `ciaddr`, `yiaddr`, `siaddr`, `giaddr` (offset 24), `chaddr`
//!   (offset 28, 16 bytes), `sname` (64), `file` (128), options
//!   (magic cookie 99.130.83.99, option 53 = message type,
//!   1 = DHCPDISCOVER, 2 = DHCPOFFER, 3 = DHCPREQUEST, 5 = DHCPACK,
//!   6 = DHCPNAK, 7 = DHCPRELEASE, 8 = DHCPINFORM).
//!
//! REAL only: relaying rewrites the `giaddr` of a real received
//! DHCP packet and returns a real IPv4/UDP packet addressed to a
//! real configured server; replies are relayed back using the
//! `xid -> (ingress interface, giaddr)` record created when the
//! request was forwarded. No lease is ever created, no address is
//! ever assigned — a DHCP server is NOT IMPLEMENTED, and
//! [`DhcpState::serve`] returns an honest error.

use std::collections::HashMap;
use std::time::Instant;

use crate::{format_ip, ip_checksum, transport_checksum};

/// DHCP server port (RFC 2131).
pub const DHCP_SERVER_PORT: u16 = 67;
/// DHCP client port (RFC 2131).
pub const DHCP_CLIENT_PORT: u16 = 68;
/// DHCP magic cookie (RFC 2132).
pub const DHCP_MAGIC: [u8; 4] = [99, 130, 83, 99];
/// DHCP message types (option 53, RFC 2132).
pub const DHCP_DISCOVER: u8 = 1;
pub const DHCP_OFFER: u8 = 2;
pub const DHCP_REQUEST: u8 = 3;
pub const DHCP_DECLINE: u8 = 4;
pub const DHCP_ACK: u8 = 5;
pub const DHCP_NAK: u8 = 6;
pub const DHCP_RELEASE: u8 = 7;
pub const DHCP_INFORM: u8 = 8;

/// Error returned by the (not implemented) DHCP server path.
pub const DHCP_SERVER_NOT_IMPLEMENTED: &str =
    "no DHCP server in v1: dhcp-relay only (ip dhcp pool is not implemented)";

/// A DHCP message, decoded from a real UDP payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhcpMessage {
    pub op: u8,
    pub htype: u8,
    pub hlen: u8,
    pub hops: u8,
    pub xid: u32,
    pub secs: u16,
    pub flags: u16,
    pub ciaddr: u32,
    pub yiaddr: u32,
    pub siaddr: u32,
    pub giaddr: u32,
    pub chaddr: [u8; 16],
    /// DHCP message type (option 53), if present.
    pub msg_type: Option<u8>,
    /// Raw options bytes after the magic cookie (preserved verbatim
    /// on relay so the server sees the client's exact options).
    pub options: Vec<u8>,
}

impl DhcpMessage {
    /// Decode a DHCP message from a UDP payload. Returns `None` for
    /// a short payload or a bad magic cookie.
    pub fn parse(payload: &[u8]) -> Option<Self> {
        if payload.len() < 240 {
            return None;
        }
        if payload[236..240] != DHCP_MAGIC {
            return None;
        }
        let mut chaddr = [0u8; 16];
        chaddr.copy_from_slice(&payload[28..44]);
        let mut msg_type = None;
        let mut i = 240;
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
            if code == 53 && len == 1 {
                msg_type = Some(payload[i + 2]);
            }
            i += 2 + len;
        }
        Some(DhcpMessage {
            op: payload[0],
            htype: payload[1],
            hlen: payload[2],
            hops: payload[3],
            xid: u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]),
            secs: u16::from_be_bytes([payload[8], payload[9]]),
            flags: u16::from_be_bytes([payload[10], payload[11]]),
            ciaddr: u32::from_be_bytes([payload[12], payload[13], payload[14], payload[15]]),
            yiaddr: u32::from_be_bytes([payload[16], payload[17], payload[18], payload[19]]),
            siaddr: u32::from_be_bytes([payload[20], payload[21], payload[22], payload[23]]),
            giaddr: u32::from_be_bytes([payload[24], payload[25], payload[26], payload[27]]),
            chaddr,
            msg_type,
            options: payload[240..].to_vec(),
        })
    }

    /// Encode the message back to wire bytes (fixed 236-byte header
    /// + magic cookie + options, zero-filled `sname`/`file`).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![0u8; 240 + self.options.len()];
        out[0] = self.op;
        out[1] = self.htype;
        out[2] = self.hlen;
        out[3] = self.hops;
        out[4..8].copy_from_slice(&self.xid.to_be_bytes());
        out[8..10].copy_from_slice(&self.secs.to_be_bytes());
        out[10..12].copy_from_slice(&self.flags.to_be_bytes());
        out[12..16].copy_from_slice(&self.ciaddr.to_be_bytes());
        out[16..20].copy_from_slice(&self.yiaddr.to_be_bytes());
        out[20..24].copy_from_slice(&self.siaddr.to_be_bytes());
        out[24..28].copy_from_slice(&self.giaddr.to_be_bytes());
        out[28..44].copy_from_slice(&self.chaddr);
        out[236..240].copy_from_slice(&DHCP_MAGIC);
        out[240..].copy_from_slice(&self.options);
        out
    }
}

/// Relayed client requests: (server, bare IPv4 packet) pairs.
pub type RelayedRequests = Vec<(u32, Vec<u8>)>;
/// Relayed server replies: (egress port, bare IPv4 packet) pairs.
pub type RelayedReplies = Vec<(usize, Vec<u8>)>;

/// One forwarded request, remembered so the reply can be relayed
/// back to the right interface/subnet.
#[derive(Clone, Copy, Debug)]
struct PendingRelay {
    in_port: usize,
    giaddr: u32,
    created: Instant,
}

/// DHCP relay state for one router.
#[derive(Debug, Default)]
pub struct DhcpState {
    /// Relay servers per ingress interface index
    /// (`ip helper-address <server>` on that interface).
    pub relay_servers: HashMap<usize, Vec<u32>>,
    /// Pending requests by transaction id (private: the xid ->
    /// ingress mapping is relay internals, not config).
    pending: HashMap<u32, PendingRelay>,
    /// Real relay statistics.
    pub relayed_requests: u64,
    pub relayed_replies: u64,
    pub dropped: u64,
}

impl DhcpState {
    /// Create empty DHCP relay state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Configure a relay server on an interface
    /// (`ip helper-address <server>`).
    pub fn add_relay_server(&mut self, if_index: usize, server: u32) {
        let servers = self.relay_servers.entry(if_index).or_default();
        if !servers.contains(&server) {
            servers.push(server);
        }
    }

    /// Remove a relay server. Returns true if one was removed.
    pub fn remove_relay_server(&mut self, if_index: usize, server: u32) -> bool {
        let Some(servers) = self.relay_servers.get_mut(&if_index) else {
            return false;
        };
        let before = servers.len();
        servers.retain(|s| *s != server);
        before != servers.len()
    }

    /// The DHCP server: NOT IMPLEMENTED. Always returns the honest
    /// error; the CLI rejects `ip dhcp pool` with it.
    pub fn serve(&self, _msg: &DhcpMessage) -> Result<Vec<u8>, &'static str> {
        Err(DHCP_SERVER_NOT_IMPLEMENTED)
    }

    /// Relay a client request (BOOTREQUEST) received on `in_port`
    /// from `src_ip`, whose interface address is `ingress_ip`.
    /// Rewrites `giaddr` to `ingress_ip` when it is 0, increments
    /// `hops`, and returns one real IPv4/UDP packet per configured
    /// server (src = `ingress_ip`, dst = server, UDP 67->67).
    /// Returns an empty vec when no relay server is configured on
    /// the interface (the packet is dropped and counted).
    pub fn relay_request(
        &mut self,
        in_port: usize,
        ingress_ip: u32,
        msg: &DhcpMessage,
        now: Instant,
    ) -> Vec<(u32, Vec<u8>)> {
        let Some(servers) = self.relay_servers.get(&in_port).cloned() else {
            self.dropped += 1;
            return Vec::new();
        };
        if servers.is_empty() {
            self.dropped += 1;
            return Vec::new();
        }
        let mut relayed = msg.clone();
        if relayed.giaddr == 0 {
            relayed.giaddr = ingress_ip;
        }
        relayed.hops = relayed.hops.saturating_add(1);
        self.pending.insert(
            relayed.xid,
            PendingRelay {
                in_port,
                giaddr: relayed.giaddr,
                created: now,
            },
        );
        self.relayed_requests += 1;
        let payload = relayed.encode();
        servers
            .iter()
            .map(|server| {
                (
                    *server,
                    build_ipv4_udp(
                        ingress_ip,
                        *server,
                        DHCP_SERVER_PORT,
                        DHCP_SERVER_PORT,
                        &payload,
                    ),
                )
            })
            .collect()
    }

    /// Relay a server reply (BOOTREPLY) back toward the client.
    /// The reply is matched to a forwarded request by `xid`; the
    /// returned `(port, ipv4-packet)` goes out the recorded ingress
    /// interface to the recorded `giaddr` (the client's subnet),
    /// UDP 67->68. Returns `None` when no request with that `xid`
    /// was relayed (the reply is not for us — dropped and counted).
    /// The packet is a bare IPv4 packet (no Ethernet header — the
    /// dataplane adds it, as for relayed requests).
    pub fn relay_reply(&mut self, msg: &DhcpMessage, now: Instant) -> Option<(usize, Vec<u8>)> {
        // Expire stale pending records (60 s — a reply arriving
        // later than that is not a reply to a live request).
        self.pending.retain(|_, p| {
            now.saturating_duration_since(p.created) < std::time::Duration::from_secs(60)
        });
        let pending = self.pending.get(&msg.xid).copied()?;
        self.relayed_replies += 1;
        let payload = msg.encode();
        // Source is this relay's giaddr-side address: the server
        // addressed the reply to giaddr, so the relay sources the
        // client-bound packet from that same address.
        let src = pending.giaddr;
        let pkt = build_ipv4_udp(
            src,
            pending.giaddr,
            DHCP_SERVER_PORT,
            DHCP_CLIENT_PORT,
            &payload,
        );
        Some((pending.in_port, pkt))
    }

    /// Handle one real UDP/67-68 packet: `payload` is the UDP
    /// payload, `src_ip` the IP source, `in_port` the ingress
    /// interface, `ingress_ip` that interface's IP. Requests are
    /// relayed to servers (returned as `(server, ipv4-packet)`
    /// pairs); replies are relayed back (returned as
    /// `(port, ipv4-packet)` pairs). Both are bare IPv4 packets —
    /// the dataplane wraps them in Ethernet with the next-hop MAC
    /// from the ARP table.
    pub fn on_packet(
        &mut self,
        in_port: usize,
        src_ip: u32,
        ingress_ip: u32,
        payload: &[u8],
        now: Instant,
    ) -> (RelayedRequests, RelayedReplies) {
        let Some(msg) = DhcpMessage::parse(payload) else {
            self.dropped += 1;
            return (Vec::new(), Vec::new());
        };
        match msg.op {
            1 => (
                self.relay_request(in_port, ingress_ip, &msg, now),
                Vec::new(),
            ),
            2 => {
                let _ = src_ip;
                match self.relay_reply(&msg, now) {
                    Some(frame) => (Vec::new(), vec![frame]),
                    None => {
                        self.dropped += 1;
                        (Vec::new(), Vec::new())
                    }
                }
            }
            _ => {
                self.dropped += 1;
                (Vec::new(), Vec::new())
            }
        }
    }

    /// `show ip dhcp relay` lines, from real state only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "DHCP relay: {} requests relayed, {} replies relayed, {} dropped",
            self.relayed_requests, self.relayed_replies, self.dropped
        )];
        let mut idx: Vec<usize> = self.relay_servers.keys().copied().collect();
        idx.sort_unstable();
        for i in idx {
            let servers: Vec<String> = self.relay_servers[&i]
                .iter()
                .map(|s| format_ip(*s))
                .collect();
            lines.push(format!(
                "  interface {}: helper-address {}",
                i,
                servers.join(", ")
            ));
        }
        lines
    }

    /// `save_lines` for `show running-config` (DHCP relay section).
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let mut idx: Vec<usize> = self.relay_servers.keys().copied().collect();
        idx.sort_unstable();
        for i in idx {
            for s in &self.relay_servers[&i] {
                lines.push(format!(
                    "! interface {}: ip helper-address {}",
                    i,
                    format_ip(*s)
                ));
            }
        }
        lines
    }
}

/// Build a real IPv4/UDP packet (no Ethernet header — the dataplane
/// adds it). Checksums are computed for real.
pub fn build_ipv4_udp(src: u32, dst: u32, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let total = 20 + 8 + payload.len();
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&1u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src.to_be_bytes());
    pkt[16..20].copy_from_slice(&dst.to_be_bytes());
    pkt[20..22].copy_from_slice(&sport.to_be_bytes());
    pkt[22..24].copy_from_slice(&dport.to_be_bytes());
    pkt[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    let c = ip_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&c.to_be_bytes());
    let mut udp = pkt[20..].to_vec();
    udp[6] = 0;
    udp[7] = 0;
    let uc = transport_checksum(src, dst, 17, &udp);
    let uc = if uc == 0 { 0xffff } else { uc };
    pkt[26..28].copy_from_slice(&uc.to_be_bytes());
    pkt
}

/// Build a real DHCPDISCOVER message (test/helper use).
pub fn build_discover(xid: u32, chaddr: [u8; 6]) -> Vec<u8> {
    let msg = DhcpMessage {
        op: 1,
        htype: 1,
        hlen: 6,
        hops: 0,
        xid,
        secs: 0,
        flags: 0x8000, // broadcast
        ciaddr: 0,
        yiaddr: 0,
        siaddr: 0,
        giaddr: 0,
        chaddr: {
            let mut c = [0u8; 16];
            c[..6].copy_from_slice(&chaddr);
            c
        },
        msg_type: Some(DHCP_DISCOVER),
        options: vec![53, 1, DHCP_DISCOVER, 255],
    };
    msg.encode()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_ip;

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    #[test]
    fn dhcp_relay_rewrites_giaddr_and_forwards_to_server() {
        let mut dhcp = DhcpState::new();
        dhcp.add_relay_server(1, ip("10.0.0.5"));
        let discover = build_discover(0x1234_5678, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        let t = Instant::now();
        let (to_servers, _) = dhcp.on_packet(1, ip("0.0.0.0"), ip("192.168.1.1"), &discover, t);
        assert_eq!(to_servers.len(), 1);
        let (server, pkt) = &to_servers[0];
        assert_eq!(*server, ip("10.0.0.5"));
        // Real IPv4/UDP packet: src = relay (ingress) IP, dst = server.
        assert_eq!(
            u32::from_be_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]),
            ip("192.168.1.1")
        );
        assert_eq!(
            u32::from_be_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]),
            ip("10.0.0.5")
        );
        assert_eq!(u16::from_be_bytes([pkt[20], pkt[21]]), 67);
        assert_eq!(u16::from_be_bytes([pkt[22], pkt[23]]), 67);
        // giaddr inside the DHCP payload is rewritten to the ingress IP.
        let relayed = DhcpMessage::parse(&pkt[28..]).unwrap();
        assert_eq!(relayed.giaddr, ip("192.168.1.1"));
        assert_eq!(relayed.hops, 1);
        assert_eq!(relayed.xid, 0x1234_5678);
        assert_eq!(relayed.msg_type, Some(DHCP_DISCOVER));
        assert_eq!(dhcp.relayed_requests, 1);
        assert_eq!(ip_checksum(&pkt[..20]), 0, "IPv4 checksum valid");
    }

    #[test]
    fn dhcp_relay_reply_goes_back_to_client_subnet() {
        let mut dhcp = DhcpState::new();
        dhcp.add_relay_server(1, ip("10.0.0.5"));
        let t = Instant::now();
        let discover = build_discover(0xabcd, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        dhcp.on_packet(1, ip("0.0.0.0"), ip("192.168.1.1"), &discover, t);
        // Server replies with an OFFER for the same xid.
        let mut offer = DhcpMessage::parse(&discover).unwrap();
        offer.op = 2;
        offer.yiaddr = ip("192.168.1.100");
        offer.siaddr = ip("10.0.0.5");
        offer.giaddr = ip("192.168.1.1");
        offer.msg_type = Some(DHCP_OFFER);
        offer.options = vec![53, 1, DHCP_OFFER, 255];
        let payload = offer.encode();
        let (_, back) = dhcp.on_packet(1, ip("10.0.0.5"), ip("10.0.0.5"), &payload, t);
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].0, 1);
        let pkt = &back[0].1;
        assert_eq!(
            u32::from_be_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]),
            ip("192.168.1.1")
        );
        assert_eq!(u16::from_be_bytes([pkt[22], pkt[23]]), 68);
        let relayed = DhcpMessage::parse(&pkt[28..]).unwrap();
        assert_eq!(relayed.yiaddr, ip("192.168.1.100"));
        assert_eq!(dhcp.relayed_replies, 1);
    }

    #[test]
    fn dhcp_no_server_configured_means_drop() {
        let mut dhcp = DhcpState::new();
        let t = Instant::now();
        let discover = build_discover(0x1, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        let (to_servers, back) = dhcp.on_packet(2, ip("0.0.0.0"), ip("192.168.2.1"), &discover, t);
        assert!(to_servers.is_empty());
        assert!(back.is_empty());
        assert_eq!(dhcp.dropped, 1);
    }

    #[test]
    fn dhcp_server_is_honestly_not_implemented() {
        let dhcp = DhcpState::new();
        let msg = DhcpMessage::parse(&build_discover(0x1, [0; 6])).unwrap();
        assert_eq!(dhcp.serve(&msg), Err(DHCP_SERVER_NOT_IMPLEMENTED));
    }

    #[test]
    fn dhcp_message_codec_roundtrip() {
        let raw = build_discover(0xdead_beef, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        let m = DhcpMessage::parse(&raw).unwrap();
        assert_eq!(m.op, 1);
        assert_eq!(m.xid, 0xdead_beef);
        assert_eq!(m.msg_type, Some(DHCP_DISCOVER));
        assert_eq!(m.encode(), raw);
        assert!(DhcpMessage::parse(&[0u8; 10]).is_none());
    }
}
