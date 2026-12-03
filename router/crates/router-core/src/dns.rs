//! DNS client (RFC 1035), both flavours.
//!
//! `ip name-server <addr>`, `ip domain-name <name>`,
//! `ip domain-lookup` / `no ip domain-lookup`, `show hosts`.
//!
//! Transport is split at the socket boundary (Phase 2 plan §5): the
//! coordinator owns the UDP socket. [`DnsState::lookup`] returns a
//! [`phase2_common::UdpOut`] to send (or a cache hit);
//! [`DnsState::on_response`] feeds a received datagram back in and
//! returns the answers. Query encoding ([`encode_query`]) and
//! response decoding ([`decode_response`]) are pure functions over
//! fixed byte vectors, including label compression, CNAME chains,
//! NXDOMAIN and SERVFAIL.
//!
//! The cache holds only entries from real responses, with real TTL
//! expiry. Unqualified names get the configured domain appended
//! (Cisco `ip domain-name` behaviour). No entry is ever invented.
//!
//! This module never references `crate::model::Router` (Phase 2 plan
//! §5).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use crate::flavour::Flavour;
use crate::phase2_common::UdpOut;

/// DNS port (RFC 1035).
pub const DNS_PORT: u16 = 53;
/// Query type A (IPv4 address, RFC 1035 §3.2.2).
pub const QTYPE_A: u16 = 1;
/// Query type CNAME (canonical name, RFC 1035 §3.2.2).
pub const QTYPE_CNAME: u16 = 5;
/// Query type PTR (pointer, RFC 1035 §3.2.2).
pub const QTYPE_PTR: u16 = 12;
/// Query type AAAA (IPv6 address, RFC 3596).
pub const QTYPE_AAAA: u16 = 28;
/// DNS class IN (Internet, RFC 1035 §3.2.4).
pub const QCLASS_IN: u16 = 1;
/// Response code: no error (RFC 1035 §4.1.1).
pub const RCODE_NOERROR: u8 = 0;
/// Response code: name does not exist (RFC 1035 §4.1.1).
pub const RCODE_NXDOMAIN: u8 = 3;
/// Response code: server failure (RFC 1035 §4.1.1).
pub const RCODE_SERVFAIL: u8 = 2;
/// How long a query may stay pending before it is dropped.
pub const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum label-compression jumps while decoding a name (RFC 1035
/// §4.1.4; bounds malicious pointer loops).
pub const MAX_NAME_JUMPS: usize = 128;

/// One decoded DNS answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnsAnswer {
    /// A record: IPv4 address.
    A(u32),
    /// AAAA record: IPv6 address.
    Aaaa(u128),
    /// PTR record: domain name.
    Ptr(String),
    /// CNAME record: canonical name.
    Cname(String),
}

/// One resource record in a decoded response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsRr {
    /// Owner name.
    pub name: String,
    /// Record type (1 = A, 5 = CNAME, 12 = PTR, 28 = AAAA).
    pub rtype: u16,
    /// TTL, seconds.
    pub ttl: u32,
    /// Decoded record data.
    pub answer: DnsAnswer,
}

/// A decoded DNS response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsResponse {
    /// Query ID (matches the request).
    pub id: u16,
    /// Response code (0 = NOERROR, 3 = NXDOMAIN, 2 = SERVFAIL, …).
    pub rcode: u8,
    /// Answer records.
    pub answers: Vec<DnsRr>,
}

/// One cache entry: answers from a real response, with real TTL expiry.
#[derive(Clone, Debug)]
pub struct DnsCacheEntry {
    /// Queried name (lowercased, no trailing dot).
    pub name: String,
    /// Query type.
    pub qtype: u16,
    /// Answers.
    pub answers: Vec<DnsAnswer>,
    /// When this entry expires.
    pub expires: Instant,
}

/// One outstanding query awaiting a response.
#[derive(Clone, Debug)]
pub struct PendingQuery {
    /// Query ID.
    pub id: u16,
    /// Queried name.
    pub name: String,
    /// Query type.
    pub qtype: u16,
    /// When the query was sent.
    pub sent_at: Instant,
}

/// What [`DnsState::lookup`] returns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LookupOutcome {
    /// Answered from the cache (real TTL still valid).
    Cached(Vec<DnsAnswer>),
    /// Query datagram to send (the coordinator owns the socket).
    Sent(UdpOut),
    /// No name-server is configured.
    NoServer,
    /// `ip domain-lookup` is off.
    LookupDisabled,
}

/// DNS client state for one router.
#[derive(Debug)]
pub struct DnsState {
    /// Configured name-servers (`ip name-server`), in order.
    pub servers: Vec<u32>,
    /// Default domain (`ip domain-name`).
    pub domain_name: Option<String>,
    /// `ip domain-lookup` enabled (default true on both vendors).
    pub lookup_enabled: bool,
    /// Answer cache (real responses only).
    pub cache: Vec<DnsCacheEntry>,
    /// Outstanding queries.
    pub pending: Vec<PendingQuery>,
    /// Next query ID.
    pub next_id: u16,
    /// Statistics (real queries only).
    pub queries_sent: u64,
    /// Cache hits.
    pub cache_hits: u64,
}

impl Default for DnsState {
    fn default() -> Self {
        DnsState {
            servers: Vec::new(),
            domain_name: None,
            lookup_enabled: true,
            cache: Vec::new(),
            pending: Vec::new(),
            next_id: 1,
            queries_sent: 0,
            cache_hits: 0,
        }
    }
}

impl DnsState {
    /// Create DNS client state with lookup enabled and no servers.
    pub fn new() -> Self {
        Self::default()
    }

    /// Flavours this module serves: both.
    pub fn flavours() -> &'static [Flavour] {
        &[Flavour::Eos, Flavour::Iosxe]
    }

    /// Add a name-server (`ip name-server <addr>`). Duplicates are
    /// ignored.
    pub fn add_server(&mut self, server: u32) {
        if !self.servers.contains(&server) {
            self.servers.push(server);
        }
    }

    /// Remove a name-server. Returns true when one was removed.
    pub fn remove_server(&mut self, server: u32) -> bool {
        let before = self.servers.len();
        self.servers.retain(|s| *s != server);
        before != self.servers.len()
    }

    /// Set the default domain (`ip domain-name <name>`).
    pub fn set_domain_name(&mut self, domain: &str) {
        self.domain_name = Some(domain.to_string());
    }

    /// Enable/disable lookups (`ip domain-lookup` / `no …`).
    pub fn set_lookup_enabled(&mut self, enabled: bool) {
        self.lookup_enabled = enabled;
    }

    /// Normalise a queried name: lowercase, strip one trailing dot,
    /// and append the configured domain for unqualified names.
    pub fn qualify(&self, name: &str) -> String {
        let mut n = name.trim_end_matches('.').to_lowercase();
        if !n.contains('.') {
            if let Some(domain) = &self.domain_name {
                n.push('.');
                n.push_str(&domain.to_lowercase());
            }
        }
        n
    }

    /// Look up `name` for `qtype` (see `QTYPE_*`). A live cache entry
    /// answers immediately; otherwise a query is built for the first
    /// configured name-server and the query is recorded as pending.
    /// Returns [`LookupOutcome::NoServer`] when no server is
    /// configured and [`LookupOutcome::LookupDisabled`] when lookups
    /// are off.
    pub fn lookup(&mut self, name: &str, qtype: u16, now: Instant) -> LookupOutcome {
        if !self.lookup_enabled {
            return LookupOutcome::LookupDisabled;
        }
        let qname = self.qualify(name);
        self.cache.retain(|e| e.expires > now);
        if let Some(entry) = self
            .cache
            .iter()
            .find(|e| e.name == qname && e.qtype == qtype)
        {
            self.cache_hits += 1;
            return LookupOutcome::Cached(entry.answers.clone());
        }
        let Some(server) = self.servers.first().copied() else {
            return LookupOutcome::NoServer;
        };
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        if self.next_id == 0 {
            self.next_id = 1;
        }
        let payload = encode_query(&qname, qtype, id);
        self.pending.push(PendingQuery {
            id,
            name: qname,
            qtype,
            sent_at: now,
        });
        self.queries_sent += 1;
        LookupOutcome::Sent(UdpOut {
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::from(server)), DNS_PORT),
            payload,
        })
    }

    /// Feed a received DNS datagram back in. Matches it to a pending
    /// query by ID, decodes it, caches the answers with their real
    /// TTL, and returns the resolved answers (following CNAME chains
    /// inside the message). Errors: unmatched ID, malformed packet,
    /// NXDOMAIN, SERVFAIL, or any other non-zero rcode.
    pub fn on_response(&mut self, bytes: &[u8], now: Instant) -> Result<Vec<DnsAnswer>, String> {
        let resp = decode_response(bytes)?;
        let pos = self.pending.iter().position(|p| p.id == resp.id);
        let Some(pos) = pos else {
            return Err(format!("no pending query with id {}", resp.id));
        };
        let pending = self.pending.remove(pos);
        match resp.rcode {
            RCODE_NOERROR => {}
            RCODE_NXDOMAIN => {
                return Err(format!("NXDOMAIN for {}", pending.name));
            }
            RCODE_SERVFAIL => {
                return Err(format!("SERVFAIL for {}", pending.name));
            }
            other => {
                return Err(format!("DNS error rcode {} for {}", other, pending.name));
            }
        }
        let answers = resolve_chain(&resp.answers, &pending.name, pending.qtype);
        // Cache the resolved answers with the minimum TTL of the
        // records that produced them (0 TTL = do not cache).
        let min_ttl = resp
            .answers
            .iter()
            .filter(|r| {
                r.name.eq_ignore_ascii_case(&pending.name)
                    || matches!(r.answer, DnsAnswer::Cname(_))
            })
            .map(|r| r.ttl)
            .min()
            .unwrap_or(0);
        if min_ttl > 0 && !answers.is_empty() {
            self.cache.retain(|e| !(e.name == pending.name && e.qtype == pending.qtype));
            self.cache.push(DnsCacheEntry {
                name: pending.name,
                qtype: pending.qtype,
                answers: answers.clone(),
                expires: now + Duration::from_secs(u64::from(min_ttl)),
            });
        }
        Ok(answers)
    }

    /// Expire cache entries and drop stale pending queries (called
    /// from the 1 s tick).
    pub fn tick(&mut self, now: Instant) {
        self.cache.retain(|e| e.expires > now);
        self.pending
            .retain(|p| now.duration_since(p.sent_at) < DNS_QUERY_TIMEOUT);
    }

    /// `show hosts` lines, from the cache only.
    pub fn show_lines(&self, now: Instant) -> Vec<String> {
        let mut lines = vec![
            "Default domain is ".to_string()
                + self.domain_name.as_deref().unwrap_or("(none)"),
            format!(
                "Name servers are {}",
                if self.servers.is_empty() {
                    "(none)".to_string()
                } else {
                    self.servers
                        .iter()
                        .map(|s| Ipv4Addr::from(*s).to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            ),
            "Host                     Type  Address            Expires".to_string(),
        ];
        let mut entries: Vec<&DnsCacheEntry> = self
            .cache
            .iter()
            .filter(|e| e.expires > now)
            .collect();
        entries.sort_by_key(|e| (e.name.clone(), e.qtype));
        for e in entries {
            let ttl = e.expires.duration_since(now).as_secs();
            for a in &e.answers {
                let (ty, addr) = match a {
                    DnsAnswer::A(ip) => ("A", Ipv4Addr::from(*ip).to_string()),
                    DnsAnswer::Aaaa(ip) => ("AAAA", format_ipv6(*ip)),
                    DnsAnswer::Ptr(n) => ("PTR", n.clone()),
                    DnsAnswer::Cname(n) => ("CNAME", n.clone()),
                };
                lines.push(format!("{:<25}{:<6}{:<19}{}s", e.name, ty, addr, ttl));
            }
        }
        lines.push(format!(
            "Queries sent: {}  Cache hits: {}",
            self.queries_sent, self.cache_hits
        ));
        lines
    }

    /// `save_lines` for `show running-config` (the DNS section).
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for s in &self.servers {
            lines.push(format!("ip name-server {}", Ipv4Addr::from(*s)));
        }
        if let Some(d) = &self.domain_name {
            lines.push(format!("ip domain-name {}", d));
        }
        if !self.lookup_enabled {
            lines.push("no ip domain-lookup".to_string());
        }
        lines
    }
}

/// Format an IPv6 address in compressed form (RFC 5952 style, via the
/// shared packet helper's rules: longest run of zero groups as `::`).
fn format_ipv6(ip: u128) -> String {
    crate::packet::format_ip6(ip)
}

/// Follow a CNAME chain inside one response: starting at `name`,
/// follow CNAME records (up to 8 hops) and return the terminal
/// answers of type `qtype` for the final name. When the chain ends
/// without a terminal answer, the CNAME answer itself is returned.
/// When the response holds a direct answer, it is returned as-is.
fn resolve_chain(answers: &[DnsRr], name: &str, qtype: u16) -> Vec<DnsAnswer> {
    let mut current = name.to_string();
    for _ in 0..8 {
        // Direct answer for the current name?
        let direct: Vec<DnsAnswer> = answers
            .iter()
            .filter(|r| r.name.eq_ignore_ascii_case(&current) && r.rtype == qtype)
            .map(|r| r.answer.clone())
            .collect();
        if !direct.is_empty() {
            return direct;
        }
        // CNAME hop?
        let Some(target) = answers.iter().find_map(|r| {
            if r.name.eq_ignore_ascii_case(&current) {
                if let DnsAnswer::Cname(t) = &r.answer {
                    return Some(t.clone());
                }
            }
            None
        }) else {
            break;
        };
        current = target;
    }
    // No terminal answer: return whatever the queried name has (e.g.
    // the CNAME itself, so the caller can re-query the target).
    answers
        .iter()
        .filter(|r| r.name.eq_ignore_ascii_case(name))
        .map(|r| r.answer.clone())
        .collect()
}

/// Encode a domain name as DNS labels (`example.com` ->
/// `\x07example\x03com\x00`). Pure function. Labels over 63 octets
/// are truncated to 63 (RFC 1035 §2.3.4).
pub fn encode_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        let take = bytes.len().min(63);
        out.push(take as u8);
        out.extend_from_slice(&bytes[..take]);
    }
    out.push(0);
    out
}

/// Encode a DNS query (RFC 1035 §4.1): header with RD set, one
/// question. Pure function.
pub fn encode_query(name: &str, qtype: u16, id: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + name.len() + 6);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD set.
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    out.extend_from_slice(&encode_name(name));
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&QCLASS_IN.to_be_bytes());
    out
}

/// Minimal DNS packet reader with label-compression support
/// (RFC 1035 §4.1.4).
struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Reader { data, pos: 0 }
    }

    fn u8(&mut self) -> Result<u8, String> {
        let b = *self.data.get(self.pos).ok_or("short packet")?;
        self.pos += 1;
        Ok(b)
    }

    fn u16(&mut self) -> Result<u16, String> {
        let hi = self.u8()? as u16;
        let lo = self.u8()? as u16;
        Ok((hi << 8) | lo)
    }

    fn u32(&mut self) -> Result<u32, String> {
        let mut v: u32 = 0;
        for _ in 0..4 {
            v = (v << 8) | u32::from(self.u8()?);
        }
        Ok(v)
    }

    fn bytes(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.pos.checked_add(n).ok_or("short packet")?;
        let slice = self.data.get(self.pos..end).ok_or("short packet")?;
        self.pos = end;
        Ok(slice)
    }

    /// Read a domain name, following compression pointers. Pointer
    /// jumps are bounded by [`MAX_NAME_JUMPS`].
    fn name(&mut self) -> Result<String, String> {
        let mut labels: Vec<String> = Vec::new();
        let mut jumps = 0usize;
        let mut jumped = false;
        let mut next_after_jump = 0usize;
        loop {
            let len = self.u8()?;
            if len == 0 {
                break;
            }
            if len & 0xc0 == 0xc0 {
                // Compression pointer: 14-bit offset.
                let lo = self.u8()? as usize;
                let offset = ((len as usize & 0x3f) << 8) | lo;
                if offset >= self.data.len() {
                    return Err("bad compression pointer".to_string());
                }
                if !jumped {
                    next_after_jump = self.pos;
                    jumped = true;
                }
                jumps += 1;
                if jumps > MAX_NAME_JUMPS {
                    return Err("too many compression jumps".to_string());
                }
                self.pos = offset;
                continue;
            }
            if len & 0xc0 != 0 {
                return Err("bad label length".to_string());
            }
            let label = self.bytes(len as usize)?;
            labels.push(String::from_utf8_lossy(label).into_owned());
        }
        if jumped {
            self.pos = next_after_jump;
        }
        Ok(labels.join("."))
    }
}

/// Decode a DNS response (RFC 1035 §4.1): header, questions
/// (skipped), answers (A/AAAA/PTR/CNAME; other types are skipped but
/// counted). Returns the response with its rcode — the caller
/// decides what a non-zero rcode means. Pure function.
pub fn decode_response(bytes: &[u8]) -> Result<DnsResponse, String> {
    if bytes.len() < 12 {
        return Err("short DNS packet".to_string());
    }
    let mut r = Reader::new(bytes);
    let id = r.u16()?;
    let flags = r.u16()?;
    let qdcount = r.u16()?;
    let ancount = r.u16()?;
    let nscount = r.u16()?;
    let arcount = r.u16()?;
    let rcode = (flags & 0x0f) as u8;
    // Skip the question section.
    for _ in 0..qdcount {
        let _ = r.name()?;
        let _ = r.u16()?; // QTYPE
        let _ = r.u16()?; // QCLASS
    }
    let mut answers = Vec::new();
    for _ in 0..ancount {
        let name = r.name()?;
        let rtype = r.u16()?;
        let _class = r.u16()?;
        let ttl = r.u32()?;
        let rdlen = r.u16()? as usize;
        let rdata_start = r.pos;
        let rdata = r.bytes(rdlen)?;
        let answer = match rtype {
            QTYPE_A => {
                if rdlen != 4 {
                    return Err("bad A record length".to_string());
                }
                DnsAnswer::A(u32::from_be_bytes([rdata[0], rdata[1], rdata[2], rdata[3]]))
            }
            QTYPE_AAAA => {
                if rdlen != 16 {
                    return Err("bad AAAA record length".to_string());
                }
                let mut v: u128 = 0;
                for b in rdata {
                    v = (v << 8) | u128::from(*b);
                }
                DnsAnswer::Aaaa(v)
            }
            QTYPE_PTR => {
                let mut sub = Reader::new(bytes);
                sub.pos = rdata_start;
                DnsAnswer::Ptr(sub.name()?)
            }
            QTYPE_CNAME => {
                let mut sub = Reader::new(bytes);
                sub.pos = rdata_start;
                DnsAnswer::Cname(sub.name()?)
            }
            _ => {
                // Unknown type: skip it (counted, not decoded).
                continue;
            }
        };
        answers.push(DnsRr {
            name,
            rtype,
            ttl,
            answer,
        });
    }
    // Skip authority + additional sections (counted, not decoded).
    for _ in 0..(nscount + arcount) {
        let _ = r.name()?;
        let _ = r.u16()?;
        let _ = r.u16()?;
        let _ = r.u32()?;
        let rdlen = r.u16()? as usize;
        let _ = r.bytes(rdlen)?;
    }
    Ok(DnsResponse {
        id,
        rcode,
        answers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_ip;
    use std::time::Duration;

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    fn now() -> Instant {
        Instant::now()
    }

    /// Fixed response for `example.com A`, id 0x1234, TTL 3600,
    /// 93.184.216.34 — hand-written wire bytes (RFC 1035).
    fn example_com_response() -> Vec<u8> {
        vec![
            0x12, 0x34, // ID
            0x81, 0x80, // flags: response, RD+RA, NOERROR
            0x00, 0x01, // QDCOUNT
            0x00, 0x01, // ANCOUNT
            0x00, 0x00, // NSCOUNT
            0x00, 0x00, // ARCOUNT
            // Question: example.com, A, IN
            0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00,
            0x00, 0x01, 0x00, 0x01,
            // Answer: pointer to offset 12, A, IN, TTL 3600, 93.184.216.34
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0e, 0x10, 0x00, 0x04, 0x5d, 0xb8,
            0xd8, 0x22,
        ]
    }

    /// Build a response from parts (test helper): header + question +
    /// the given answer RRs, each `(name_bytes, rtype, ttl, rdata)`.
    fn build_response(
        id: u16,
        flags: u16,
        qname: &str,
        qtype: u16,
        answers: Vec<(Vec<u8>, u16, u32, Vec<u8>)>,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&encode_name(qname));
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&QCLASS_IN.to_be_bytes());
        for (name, rtype, ttl, rdata) in answers {
            out.extend_from_slice(&name);
            out.extend_from_slice(&rtype.to_be_bytes());
            out.extend_from_slice(&QCLASS_IN.to_be_bytes());
            out.extend_from_slice(&ttl.to_be_bytes());
            out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(&rdata);
        }
        out
    }

    #[test]
    fn dns_encode_query_fixed_bytes() {
        let q = encode_query("example.com", QTYPE_A, 0x1234);
        assert_eq!(
            q,
            vec![
                0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07,
                b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01,
                0x00, 0x01,
            ]
        );
        // AAAA query type encodes too (QTYPE is at bytes 25..27:
        // 12-byte header + 13-byte encoded name).
        let q6 = encode_query("example.com", QTYPE_AAAA, 0x0001);
        assert_eq!(q6[25..27], [0x00, 0x1c]);
    }

    #[test]
    fn dns_decode_fixed_response() {
        let resp = decode_response(&example_com_response()).unwrap();
        assert_eq!(resp.id, 0x1234);
        assert_eq!(resp.rcode, RCODE_NOERROR);
        assert_eq!(resp.answers.len(), 1);
        let rr = &resp.answers[0];
        assert_eq!(rr.name, "example.com");
        assert_eq!(rr.rtype, QTYPE_A);
        assert_eq!(rr.ttl, 3600);
        assert_eq!(rr.answer, DnsAnswer::A(ip("93.184.216.34")));
        // Short / truncated packets are refused.
        assert!(decode_response(&example_com_response()[..11]).is_err());
        assert!(decode_response(&[]).is_err());
    }

    #[test]
    fn dns_decode_nxdomain_and_servfail() {
        // NXDOMAIN: flags 0x8183, no answers.
        let mut pkt = example_com_response();
        pkt[3] = 0x83;
        pkt[6] = 0x00;
        pkt[7] = 0x00;
        let resp = decode_response(&pkt[..29]).unwrap();
        assert_eq!(resp.rcode, RCODE_NXDOMAIN);
        assert!(resp.answers.is_empty());
        // SERVFAIL: flags 0x8182.
        let mut pkt2 = example_com_response();
        pkt2[3] = 0x82;
        pkt2[6] = 0x00;
        pkt2[7] = 0x00;
        assert_eq!(decode_response(&pkt2[..29]).unwrap().rcode, RCODE_SERVFAIL);
    }

    #[test]
    fn dns_cname_chain_resolves() {
        let mut dns = DnsState::new();
        dns.add_server(ip("8.8.8.8"));
        let t = now();
        let outcome = dns.lookup("www.example.com", QTYPE_A, t);
        let LookupOutcome::Sent(out) = outcome else {
            panic!("expected a query to be sent");
        };
        assert_eq!(out.dst.port(), DNS_PORT);
        // Response: www.example.com CNAME example.com, then
        // example.com A 93.184.216.34.
        let resp = build_response(
            1,
            0x8180,
            "www.example.com",
            QTYPE_A,
            vec![
                (
                    vec![0xc0, 0x0c],
                    QTYPE_CNAME,
                    300,
                    encode_name("example.com"),
                ),
                (
                    encode_name("example.com"),
                    QTYPE_A,
                    300,
                    ip("93.184.216.34").to_be_bytes().to_vec(),
                ),
            ],
        );
        let answers = dns.on_response(&resp, t).unwrap();
        assert_eq!(answers, vec![DnsAnswer::A(ip("93.184.216.34"))]);
        // The resolved answer is cached under the queried name.
        let LookupOutcome::Cached(cached) = dns.lookup("www.example.com", QTYPE_A, t) else {
            panic!("expected a cache hit");
        };
        assert_eq!(cached, vec![DnsAnswer::A(ip("93.184.216.34"))]);
    }

    #[test]
    fn dns_lookup_cache_ttl_expiry() {
        let mut dns = DnsState::new();
        dns.add_server(ip("8.8.8.8"));
        let t = now();
        assert!(matches!(
            dns.lookup("example.com", QTYPE_A, t),
            LookupOutcome::Sent(_)
        ));
        let resp = build_response(
            1,
            0x8180,
            "example.com",
            QTYPE_A,
            vec![(
                vec![0xc0, 0x0c],
                QTYPE_A,
                60,
                ip("93.184.216.34").to_be_bytes().to_vec(),
            )],
        );
        assert_eq!(
            dns.on_response(&resp, t).unwrap(),
            vec![DnsAnswer::A(ip("93.184.216.34"))]
        );
        // Within TTL: cache hit.
        assert!(matches!(
            dns.lookup("example.com", QTYPE_A, t + Duration::from_secs(59)),
            LookupOutcome::Cached(_)
        ));
        // Past TTL: a fresh query goes out (new id).
        let outcome = dns.lookup("example.com", QTYPE_A, t + Duration::from_secs(61));
        let LookupOutcome::Sent(out) = outcome else {
            panic!("expected a fresh query after TTL expiry");
        };
        assert_ne!(out.payload[..2], example_com_response()[..2]);
        // show hosts renders the cache (empty now) honestly.
        dns.tick(t + Duration::from_secs(61));
        assert!(dns.cache.is_empty());
    }

    #[test]
    fn dns_nxdomain_error_and_unmatched_id() {
        let mut dns = DnsState::new();
        dns.add_server(ip("8.8.8.8"));
        let t = now();
        assert!(matches!(
            dns.lookup("nope.example.com", QTYPE_A, t),
            LookupOutcome::Sent(_)
        ));
        // NXDOMAIN response for the pending id.
        let mut pkt = example_com_response();
        pkt[0] = 0x00;
        pkt[1] = 0x01; // id 1
        pkt[3] = 0x83;
        pkt[6] = 0x00;
        pkt[7] = 0x00;
        let err = dns.on_response(&pkt[..29], t).unwrap_err();
        assert!(err.contains("NXDOMAIN"));
        assert!(dns.cache.is_empty());
        // A response for an unknown id is refused.
        let err = dns.on_response(&example_com_response(), t).unwrap_err();
        assert!(err.contains("no pending query"));
    }

    #[test]
    fn dns_no_server_and_lookup_disabled() {
        let mut dns = DnsState::new();
        let t = now();
        assert_eq!(dns.lookup("example.com", QTYPE_A, t), LookupOutcome::NoServer);
        dns.add_server(ip("8.8.8.8"));
        dns.set_lookup_enabled(false);
        assert_eq!(
            dns.lookup("example.com", QTYPE_A, t),
            LookupOutcome::LookupDisabled
        );
        // Unqualified names get the domain appended.
        dns.set_lookup_enabled(true);
        dns.set_domain_name("example.com");
        assert_eq!(dns.qualify("host"), "host.example.com");
        assert_eq!(dns.qualify("host.example.com"), "host.example.com");
        assert_eq!(dns.qualify("HOST.EXAMPLE.COM."), "host.example.com");
    }

    #[test]
    fn dns_aaaa_and_ptr_decode() {
        // AAAA response: 2001:db8::1.
        let resp = build_response(
            7,
            0x8180,
            "ipv6.example.com",
            QTYPE_AAAA,
            vec![(
                vec![0xc0, 0x0c],
                QTYPE_AAAA,
                300,
                0x20010db8000000000000000000000001u128.to_be_bytes().to_vec(),
            )],
        );
        let decoded = decode_response(&resp).unwrap();
        assert_eq!(
            decoded.answers[0].answer,
            DnsAnswer::Aaaa(0x20010db8000000000000000000000001)
        );
        // PTR response.
        let resp = build_response(
            8,
            0x8180,
            "34.216.184.93.in-addr.arpa",
            QTYPE_PTR,
            vec![(
                vec![0xc0, 0x0c],
                QTYPE_PTR,
                300,
                encode_name("example.com"),
            )],
        );
        let decoded = decode_response(&resp).unwrap();
        assert_eq!(
            decoded.answers[0].answer,
            DnsAnswer::Ptr("example.com".to_string())
        );
    }

    #[test]
    fn dns_save_lines() {
        let mut dns = DnsState::new();
        dns.add_server(ip("8.8.8.8"));
        dns.add_server(ip("8.8.4.4"));
        dns.set_domain_name("example.com");
        let lines = dns.save_lines();
        assert!(lines.contains(&"ip name-server 8.8.8.8".to_string()));
        assert!(lines.contains(&"ip name-server 8.8.4.4".to_string()));
        assert!(lines.contains(&"ip domain-name example.com".to_string()));
        dns.set_lookup_enabled(false);
        assert!(dns.save_lines().contains(&"no ip domain-lookup".to_string()));
    }

    #[test]
    fn dns_flavours_both() {
        assert_eq!(DnsState::flavours(), &[Flavour::Eos, Flavour::Iosxe]);
    }
}
