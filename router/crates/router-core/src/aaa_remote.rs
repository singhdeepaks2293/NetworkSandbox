//! TACACS+ / RADIUS clients + command authorisation (Phase 2,
//! worker W7), both flavours.
//!
//! References:
//! - RADIUS (RFC 2865, RFC 2866): UDP 1812 authentication / 1813
//!   accounting; PAP User-Password hiding (§5.2, MD5 XOR stream);
//!   Response Authenticator = MD5(Code + Identifier + Length +
//!   Request Authenticator + Attributes + shared secret) (§3);
//!   Accounting Request Authenticator = MD5(packet with the
//!   Authenticator field zeroed + secret) (RFC 2866 §3). Attribute
//!   numbers are the RFC 2865/2866 assignments (User-Name 1,
//!   User-Password 2, NAS-IP-Address 4, NAS-Port 5, Service-Type 6,
//!   Reply-Message 18, Acct-Status-Type 40, Acct-Session-Id 44,
//!   Acct-Session-Time 46). This client implements PAP only;
//!   CHAP (RFC 2865 §5.3) is NOT IMPLEMENTED (no CHAP challenge
//!   exchange is attempted — it is rejected honestly, not faked).
//! - TACACS+ (RFC 8907): TCP 49; 12-byte header (version 0xC0,
//!   type 1 = authentication, 2 = authorisation, 3 = accounting,
//!   sequence number, flags, session-id, length); body
//!   obfuscation = XOR with MD5(session-id || secret || version
//!   || sequence-number) pad blocks (§5.3); Authentication
//!   START (action LOGIN, type ASCII, service LOGIN) → REPLY
//!   GETPASS → CONTINUE (password) → REPLY PASS/FAIL; Authorisation
//!   REQUEST (`service=shell`, `cmd=…`, `cmd-arg=…`) → RESPONSE
//!   PASS_ADD/PASS_REPL/FAIL; Accounting REQUEST (START/STOP)
//!   → RESPONSE SUCCESS.
//! - Cisco IOS XE / Arista EOS AAA: `aaa new-model`, `tacacs
//!   server` / `radius server`, `aaa authentication login`,
//!   `aaa authorization commands <priv> …`, `aaa accounting`.
//!   Command authorisation here is the local rule table evaluated
//!   on real commands, used as the fallback when no AAA server is
//!   reachable (fail closed: no matching rule = deny).
//!
//! REAL only: RADIUS and TACACS+ are real protocol encode/decode
//! plus real exchange state machines, unit-tested against fixed
//! packet vectors constructed from the RFC field definitions (see
//! the tests — no field value is invented; attribute numbers,
//! codes and status values are the RFC assignments). Transport is
//! owned by the coordinator: RADIUS exposes
//! [`RadiusClient::next_datagram`] / [`RadiusClient::on_datagram`]
//! (UDP datagrams via [`crate::phase2_common::UdpOut`]) and
//! TACACS+ exposes a byte-stream [`TacacsClient::on_bytes`] /
//! [`TacacsClient::take_bytes`] pair (the coordinator owns the
//! TCP 49 socket). Passwords are held only while a request is
//! being built and are never stored afterwards.
//!
//! HONEST LIMIT: no live AAA server test is possible in the
//! sandbox (no RADIUS/TACACS+ server exists here and outbound
//! UDP/TCP to a real server is unverified), so the clients are
//! protocol-verified against fixed vectors only. The coordinator
//! must not claim a live-server exchange until one is run on the
//! host.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::flavour::Flavour;
use crate::md5::md5;
use crate::phase2_common::UdpOut;

/// Flavours this module exists on: both.
pub fn flavours() -> &'static [Flavour] {
    &[Flavour::Eos, Flavour::Iosxe]
}

/// RADIUS authentication port (RFC 2865).
pub const RADIUS_AUTH_PORT: u16 = 1812;
/// RADIUS accounting port (RFC 2866).
pub const RADIUS_ACCT_PORT: u16 = 1813;
/// TACACS+ port (RFC 8907).
pub const TACACS_PORT: u16 = 49;

/// Cisco default RADIUS timeout (5 s) and retransmit count (3),
/// Cisco IOS `radius-server timeout` / `radius-server retransmit`
/// defaults.
pub const RADIUS_DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
/// Cisco default RADIUS retransmit count.
pub const RADIUS_DEFAULT_RETRIES: u8 = 3;
/// Cisco default TACACS+ timeout (5 s), `tacacs-server timeout`.
pub const TACACS_DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

// ------------------------------------------------------------------
// RADIUS (RFC 2865 / RFC 2866)
// ------------------------------------------------------------------

/// RADIUS packet codes (RFC 2865 §3, RFC 2866 §3).
pub mod radius_code {
    /// Access-Request.
    pub const ACCESS_REQUEST: u8 = 1;
    /// Access-Accept.
    pub const ACCESS_ACCEPT: u8 = 2;
    /// Access-Reject.
    pub const ACCESS_REJECT: u8 = 3;
    /// Accounting-Request.
    pub const ACCOUNTING_REQUEST: u8 = 4;
    /// Accounting-Response.
    pub const ACCOUNTING_RESPONSE: u8 = 5;
    /// Access-Challenge.
    pub const ACCESS_CHALLENGE: u8 = 11;
}

/// RADIUS attribute types (RFC 2865 §5, RFC 2866 §5).
pub mod radius_attr {
    /// User-Name.
    pub const USER_NAME: u8 = 1;
    /// User-Password (PAP, hidden).
    pub const USER_PASSWORD: u8 = 2;
    /// NAS-IP-Address.
    pub const NAS_IP_ADDRESS: u8 = 4;
    /// NAS-Port.
    pub const NAS_PORT: u8 = 5;
    /// Service-Type.
    pub const SERVICE_TYPE: u8 = 6;
    /// Reply-Message.
    pub const REPLY_MESSAGE: u8 = 18;
    /// Acct-Status-Type.
    pub const ACCT_STATUS_TYPE: u8 = 40;
    /// Acct-Session-Id.
    pub const ACCT_SESSION_ID: u8 = 44;
    /// Acct-Session-Time.
    pub const ACCT_SESSION_TIME: u8 = 46;
}

/// Service-Type values (RFC 2865 §5.6).
pub mod service_type {
    /// Login-User.
    pub const LOGIN_USER: u32 = 1;
}

/// Acct-Status-Type values (RFC 2866 §5.1).
pub mod acct_status {
    /// Start.
    pub const START: u32 = 1;
    /// Stop.
    pub const STOP: u32 = 2;
}

/// One RADIUS attribute: type + value bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RadiusAttribute {
    /// Attribute type (RFC 2865 §5).
    pub typ: u8,
    /// Attribute value (without type/length).
    pub value: Vec<u8>,
}

impl RadiusAttribute {
    /// Build a string attribute (e.g. User-Name).
    pub fn string(typ: u8, value: &str) -> Self {
        RadiusAttribute {
            typ,
            value: value.as_bytes().to_vec(),
        }
    }

    /// Build a 4-byte integer attribute (e.g. Service-Type).
    pub fn integer(typ: u8, value: u32) -> Self {
        RadiusAttribute {
            typ,
            value: value.to_be_bytes().to_vec(),
        }
    }

    /// Build an IPv4-address attribute (e.g. NAS-IP-Address).
    pub fn ipv4(typ: u8, addr: u32) -> Self {
        RadiusAttribute {
            typ,
            value: addr.to_be_bytes().to_vec(),
        }
    }

    /// Read the value as a big-endian `u32` (`None` when the value
    /// is not exactly 4 bytes).
    pub fn as_u32(&self) -> Option<u32> {
        if self.value.len() == 4 {
            Some(u32::from_be_bytes([
                self.value[0],
                self.value[1],
                self.value[2],
                self.value[3],
            ]))
        } else {
            None
        }
    }

    /// Read the value as a UTF-8 string (lossy).
    pub fn as_string(&self) -> String {
        String::from_utf8_lossy(&self.value).into_owned()
    }
}

/// One RADIUS packet (RFC 2865 §3): code, identifier,
/// authenticator and attributes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RadiusPacket {
    /// Packet code (`radius_code::*`).
    pub code: u8,
    /// Identifier (matches request to response).
    pub identifier: u8,
    /// 16-byte authenticator (request authenticator, or the
    /// response/accounting authenticator).
    pub authenticator: [u8; 16],
    /// Attributes in order.
    pub attributes: Vec<RadiusAttribute>,
}

impl RadiusPacket {
    /// Find the first attribute of type `typ`.
    pub fn attr(&self, typ: u8) -> Option<&RadiusAttribute> {
        self.attributes.iter().find(|a| a.typ == typ)
    }
}

/// Encode a RADIUS packet to wire bytes (RFC 2865 §3).
/// Returns `None` when the packet would exceed the 4096-byte
/// RADIUS maximum length.
pub fn radius_encode(pkt: &RadiusPacket) -> Option<Vec<u8>> {
    let mut len = 20usize;
    for a in &pkt.attributes {
        len += 2 + a.value.len();
    }
    if len > 4096 {
        return None;
    }
    let mut out = Vec::with_capacity(len);
    out.push(pkt.code);
    out.push(pkt.identifier);
    out.extend_from_slice(&(len as u16).to_be_bytes());
    out.extend_from_slice(&pkt.authenticator);
    for a in &pkt.attributes {
        out.push(a.typ);
        out.push((2 + a.value.len()) as u8);
        out.extend_from_slice(&a.value);
    }
    Some(out)
}

/// Decode RADIUS wire bytes. Returns `None` on a truncated header,
/// a length field that disagrees with the buffer, or a malformed
/// attribute.
pub fn radius_decode(bytes: &[u8]) -> Option<RadiusPacket> {
    if bytes.len() < 20 {
        return None;
    }
    let len = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
    if len < 20 || len > bytes.len() {
        return None;
    }
    let mut authenticator = [0u8; 16];
    authenticator.copy_from_slice(&bytes[4..20]);
    let mut attributes = Vec::new();
    let mut i = 20;
    while i < len {
        if i + 2 > len {
            return None;
        }
        let typ = bytes[i];
        let attr_len = bytes[i + 1] as usize;
        if attr_len < 2 || i + attr_len > len {
            return None;
        }
        attributes.push(RadiusAttribute {
            typ,
            value: bytes[i + 2..i + attr_len].to_vec(),
        });
        i += attr_len;
    }
    Some(RadiusPacket {
        code: bytes[0],
        identifier: bytes[1],
        authenticator,
        attributes,
    })
}

/// Hide a PAP password per RFC 2865 §5.2: pad the password with
/// zero bytes to a multiple of 16, then XOR each 16-byte block
/// with MD5(secret + previous ciphertext block) (the first block
/// uses the Request Authenticator as the previous block).
pub fn radius_hide_password(
    secret: &[u8],
    request_authenticator: &[u8; 16],
    password: &[u8],
) -> Vec<u8> {
    let mut padded = password.to_vec();
    if padded.is_empty() {
        padded.resize(16, 0);
    } else {
        while !padded.len().is_multiple_of(16) {
            padded.push(0);
        }
    }
    let mut out = Vec::with_capacity(padded.len());
    let mut prev: Vec<u8> = request_authenticator.to_vec();
    for block in padded.chunks(16) {
        let mut input = Vec::with_capacity(secret.len() + 16);
        input.extend_from_slice(secret);
        input.extend_from_slice(&prev);
        let digest = md5(&input);
        for (i, b) in block.iter().enumerate() {
            out.push(b ^ digest[i]);
        }
        prev = out[out.len() - 16..].to_vec();
    }
    out
}

/// Reverse [`radius_hide_password`] (used by a server; the client
/// exposes it so the round-trip is testable).
pub fn radius_unhide_password(
    secret: &[u8],
    request_authenticator: &[u8; 16],
    hidden: &[u8],
) -> Vec<u8> {
    if !hidden.len().is_multiple_of(16) {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(hidden.len());
    let mut prev: Vec<u8> = request_authenticator.to_vec();
    for block in hidden.chunks(16) {
        let mut input = Vec::with_capacity(secret.len() + 16);
        input.extend_from_slice(secret);
        input.extend_from_slice(&prev);
        let digest = md5(&input);
        for (i, b) in block.iter().enumerate() {
            out.push(b ^ digest[i]);
        }
        prev = block.to_vec();
    }
    // Strip the zero padding the hider added.
    while out.last() == Some(&0) {
        out.pop();
    }
    out
}

/// Compute a Response Authenticator per RFC 2865 §3:
/// MD5(Code + Identifier + Length + Request Authenticator +
/// Attributes + shared secret).
pub fn radius_response_authenticator(
    response: &RadiusPacket,
    request_authenticator: &[u8; 16],
    secret: &[u8],
) -> [u8; 16] {
    let mut pkt = response.clone();
    pkt.authenticator = *request_authenticator;
    let mut bytes = radius_encode(&pkt).unwrap_or_default();
    bytes.extend_from_slice(secret);
    md5(&bytes)
}

/// Verify a response's authenticator against the request it
/// answers. Returns false on any mismatch.
pub fn radius_verify_response(
    response: &RadiusPacket,
    request_authenticator: &[u8; 16],
    secret: &[u8],
) -> bool {
    radius_response_authenticator(response, request_authenticator, secret)
        == response.authenticator
}

/// Compute an Accounting-Request authenticator per RFC 2866 §3:
/// MD5(packet with the Authenticator field zeroed + secret).
pub fn radius_acct_request_authenticator(request: &RadiusPacket, secret: &[u8]) -> [u8; 16] {
    let mut pkt = request.clone();
    pkt.authenticator = [0u8; 16];
    let mut bytes = radius_encode(&pkt).unwrap_or_default();
    bytes.extend_from_slice(secret);
    md5(&bytes)
}

/// What a RADIUS exchange produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RadiusEvent {
    /// Access-Accept for the pending request (identifier +
    /// attributes, e.g. Reply-Message).
    Accepted {
        /// Identifier of the answered request.
        identifier: u8,
        /// Attributes from the Accept.
        attributes: Vec<RadiusAttribute>,
    },
    /// Access-Reject for the pending request.
    Rejected {
        /// Identifier of the answered request.
        identifier: u8,
        /// Reply-Message, if the server sent one.
        message: Option<String>,
    },
    /// Access-Challenge for the pending request (state attribute
    /// echoed back on the next request; the client does not
    /// implement challenge/response continuation — see header).
    Challenged {
        /// Identifier of the answered request.
        identifier: u8,
        /// State attribute bytes, if present.
        state: Option<Vec<u8>>,
    },
    /// Accounting-Response for a pending accounting request.
    AccountingAck {
        /// Identifier of the answered request.
        identifier: u8,
    },
    /// A pending request exhausted its retransmits.
    Timeout {
        /// Identifier of the timed-out request.
        identifier: u8,
    },
    /// A datagram arrived that is not a valid RADIUS packet, or
    /// fails authenticator verification, or matches no pending
    /// request. (The datagram is dropped; the event exists so the
    /// coordinator can log it.)
    DroppedDatagram,
}

/// One outstanding RADIUS request (auth or accounting).
#[derive(Clone, Debug)]
struct RadiusPending {
    identifier: u8,
    /// Full encoded request bytes (for retransmission).
    request_bytes: Vec<u8>,
    /// Request Authenticator used (for response verification).
    request_authenticator: [u8; 16],
    /// Instant last sent.
    sent_at: Instant,
    /// Retransmits sent so far.
    retries: u8,
}

/// RADIUS client state machine (RFC 2865/2866). The coordinator
/// owns the UDP socket: it sends what [`RadiusClient::next_datagram`]
/// returns to the server's auth (1812) or acct (1813) port, and
/// feeds received datagrams to [`RadiusClient::on_datagram`].
#[derive(Debug)]
pub struct RadiusClient {
    /// Server socket address (auth port 1812 by default).
    pub server: SocketAddr,
    /// Accounting server address (acct port 1813 by default).
    pub acct_server: SocketAddr,
    /// Shared secret (never logged, never rendered).
    secret: Vec<u8>,
    /// Retransmit timeout.
    pub timeout: Duration,
    /// Maximum retransmits before a timeout event.
    pub max_retries: u8,
    /// Next identifier to use (wraps).
    next_id: u8,
    /// Outstanding authentication request, if any.
    pending_auth: Option<RadiusPending>,
    /// Outstanding accounting request, if any.
    pending_acct: Option<RadiusPending>,
    /// Datagrams waiting to be sent.
    outbox: VecDeque<UdpOut>,
    /// Events waiting to be drained by the coordinator.
    events: VecDeque<RadiusEvent>,
    /// Requests sent (all time).
    pub sent_total: u64,
    /// Responses received and verified (all time).
    pub verified_total: u64,
    /// Datagrams dropped (malformed / bad authenticator / no
    /// pending request).
    pub dropped_total: u64,
    /// Authenticator entropy counter (mixed with the wall clock).
    auth_counter: u64,
}

impl RadiusClient {
    /// Create a client for `server` (auth) with `secret`. The
    /// accounting server defaults to the same host on port 1813.
    pub fn new(server: SocketAddr, secret: &[u8]) -> Self {
        let mut acct_server = server;
        acct_server.set_port(RADIUS_ACCT_PORT);
        RadiusClient {
            server,
            acct_server,
            secret: secret.to_vec(),
            timeout: RADIUS_DEFAULT_TIMEOUT,
            max_retries: RADIUS_DEFAULT_RETRIES,
            next_id: 0,
            pending_auth: None,
            pending_acct: None,
            outbox: VecDeque::new(),
            events: VecDeque::new(),
            sent_total: 0,
            verified_total: 0,
            dropped_total: 0,
            auth_counter: 0,
        }
    }

    /// Set the accounting server explicitly.
    pub fn set_acct_server(&mut self, server: SocketAddr) {
        self.acct_server = server;
    }

    /// Generate a fresh 16-byte Request Authenticator from the
    /// wall clock plus a counter (the client has no OS RNG; the
    /// value is hashed, so it is not predictable from the clock
    /// alone).
    fn gen_authenticator(&mut self) -> [u8; 16] {
        self.auth_counter += 1;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut input = Vec::with_capacity(32 + self.secret.len());
        input.extend_from_slice(&nanos.to_le_bytes());
        input.extend_from_slice(&self.auth_counter.to_le_bytes());
        input.extend_from_slice(&self.secret);
        md5(&input)
    }

    /// Allocate the next identifier (wraps at 255).
    fn next_identifier(&mut self) -> u8 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        id
    }

    /// Start a PAP authentication: build an Access-Request for
    /// `username` / `password` from NAS `nas_ip`, queue the
    /// datagram and return its identifier. The password is used
    /// only while building the request and is never stored.
    /// Returns `None` when a request is already outstanding (one
    /// auth exchange at a time) or the packet cannot be encoded.
    pub fn authenticate(
        &mut self,
        username: &str,
        password: &str,
        nas_ip: u32,
        now: Instant,
    ) -> Option<u8> {
        if self.pending_auth.is_some() {
            return None;
        }
        let identifier = self.next_identifier();
        let ra = self.gen_authenticator();
        let hidden = radius_hide_password(&self.secret, &ra, password.as_bytes());
        let pkt = RadiusPacket {
            code: radius_code::ACCESS_REQUEST,
            identifier,
            authenticator: ra,
            attributes: vec![
                RadiusAttribute::string(radius_attr::USER_NAME, username),
                RadiusAttribute {
                    typ: radius_attr::USER_PASSWORD,
                    value: hidden,
                },
                RadiusAttribute::ipv4(radius_attr::NAS_IP_ADDRESS, nas_ip),
                RadiusAttribute::integer(radius_attr::SERVICE_TYPE, service_type::LOGIN_USER),
            ],
        };
        let bytes = radius_encode(&pkt)?;
        self.pending_auth = Some(RadiusPending {
            identifier,
            request_bytes: bytes.clone(),
            request_authenticator: ra,
            sent_at: now,
            retries: 0,
        });
        self.outbox.push_back(UdpOut {
            dst: self.server,
            payload: bytes,
        });
        self.sent_total += 1;
        Some(identifier)
    }

    /// Queue an Accounting-Request (Start or Stop) for
    /// `username` / `session_id` from NAS `nas_ip`. `session_secs`
    /// is the session length for a Stop record (`None` for Start).
    /// Returns the identifier, or `None` when an accounting
    /// request is already outstanding or the packet cannot be
    /// encoded.
    pub fn accounting(
        &mut self,
        username: &str,
        session_id: &str,
        status: u32,
        session_secs: Option<u32>,
        nas_ip: u32,
        now: Instant,
    ) -> Option<u8> {
        if self.pending_acct.is_some() {
            return None;
        }
        let identifier = self.next_identifier();
        let mut attrs = vec![
            RadiusAttribute::string(radius_attr::USER_NAME, username),
            RadiusAttribute::integer(radius_attr::ACCT_STATUS_TYPE, status),
            RadiusAttribute::string(radius_attr::ACCT_SESSION_ID, session_id),
            RadiusAttribute::ipv4(radius_attr::NAS_IP_ADDRESS, nas_ip),
        ];
        if let Some(secs) = session_secs {
            attrs.push(RadiusAttribute::integer(
                radius_attr::ACCT_SESSION_TIME,
                secs,
            ));
        }
        let mut pkt = RadiusPacket {
            code: radius_code::ACCOUNTING_REQUEST,
            identifier,
            authenticator: [0u8; 16],
            attributes: attrs,
        };
        pkt.authenticator = radius_acct_request_authenticator(&pkt, &self.secret);
        let bytes = radius_encode(&pkt)?;
        self.pending_acct = Some(RadiusPending {
            identifier,
            request_bytes: bytes.clone(),
            request_authenticator: pkt.authenticator,
            sent_at: now,
            retries: 0,
        });
        self.outbox.push_back(UdpOut {
            dst: self.acct_server,
            payload: bytes,
        });
        self.sent_total += 1;
        Some(identifier)
    }

    /// Take the next datagram to send (`None` when the outbox is
    /// empty). The coordinator sends it to `dst` via UDP.
    pub fn next_datagram(&mut self) -> Option<UdpOut> {
        self.outbox.pop_front()
    }

    /// Feed one received UDP datagram (with its arrival instant).
    /// Verifies the response authenticator and matches the
    /// identifier against the pending request; verified outcomes
    /// are queued as events for [`RadiusClient::take_events`].
    /// Returns true when the datagram was a verified response to
    /// a pending request.
    pub fn on_datagram(&mut self, bytes: &[u8], _now: Instant) -> bool {
        let Some(pkt) = radius_decode(bytes) else {
            self.dropped_total += 1;
            self.events.push_back(RadiusEvent::DroppedDatagram);
            return false;
        };
        let is_acct = pkt.code == radius_code::ACCOUNTING_RESPONSE;
        let pending = if is_acct {
            &self.pending_acct
        } else {
            &self.pending_auth
        };
        let Some(pend) = pending else {
            self.dropped_total += 1;
            self.events.push_back(RadiusEvent::DroppedDatagram);
            return false;
        };
        if pend.identifier != pkt.identifier {
            self.dropped_total += 1;
            self.events.push_back(RadiusEvent::DroppedDatagram);
            return false;
        }
        if !radius_verify_response(&pkt, &pend.request_authenticator, &self.secret) {
            self.dropped_total += 1;
            self.events.push_back(RadiusEvent::DroppedDatagram);
            return false;
        }
        self.verified_total += 1;
        let event = match pkt.code {
            radius_code::ACCESS_ACCEPT => RadiusEvent::Accepted {
                identifier: pkt.identifier,
                attributes: pkt.attributes.clone(),
            },
            radius_code::ACCESS_REJECT => RadiusEvent::Rejected {
                identifier: pkt.identifier,
                message: pkt
                    .attr(radius_attr::REPLY_MESSAGE)
                    .map(|a| a.as_string()),
            },
            radius_code::ACCESS_CHALLENGE => RadiusEvent::Challenged {
                identifier: pkt.identifier,
                state: pkt.attr(24).map(|a| a.value.clone()),
            },
            radius_code::ACCOUNTING_RESPONSE => RadiusEvent::AccountingAck {
                identifier: pkt.identifier,
            },
            _ => {
                self.dropped_total += 1;
                RadiusEvent::DroppedDatagram
            }
        };
        if is_acct {
            self.pending_acct = None;
        } else {
            self.pending_auth = None;
        }
        self.events.push_back(event);
        true
    }

    /// Drain queued events (the coordinator consumes them).
    pub fn take_events(&mut self) -> Vec<RadiusEvent> {
        self.events.drain(..).collect()
    }

    /// Timer tick: retransmit a pending request whose timeout has
    /// elapsed (up to `max_retries`); on exhaustion, drop it and
    /// queue a [`RadiusEvent::Timeout`]. Returns the datagrams to
    /// send (usually empty).
    pub fn tick(&mut self, now: Instant) -> Vec<UdpOut> {
        let mut out = Vec::new();
        // Authentication pending.
        if let Some(pend) = &mut self.pending_auth {
            if now.saturating_duration_since(pend.sent_at) >= self.timeout {
                if pend.retries >= self.max_retries {
                    let id = pend.identifier;
                    self.pending_auth = None;
                    self.events.push_back(RadiusEvent::Timeout { identifier: id });
                } else {
                    pend.retries += 1;
                    pend.sent_at = now;
                    let datagram = UdpOut {
                        dst: self.server,
                        payload: pend.request_bytes.clone(),
                    };
                    out.push(datagram.clone());
                    self.outbox.push_back(datagram);
                    self.sent_total += 1;
                }
            }
        }
        // Accounting pending.
        if let Some(pend) = &mut self.pending_acct {
            if now.saturating_duration_since(pend.sent_at) >= self.timeout {
                if pend.retries >= self.max_retries {
                    let id = pend.identifier;
                    self.pending_acct = None;
                    self.events.push_back(RadiusEvent::Timeout { identifier: id });
                } else {
                    pend.retries += 1;
                    pend.sent_at = now;
                    let datagram = UdpOut {
                        dst: self.acct_server,
                        payload: pend.request_bytes.clone(),
                    };
                    out.push(datagram.clone());
                    self.outbox.push_back(datagram);
                    self.sent_total += 1;
                }
            }
        }
        out
    }

    /// True when an authentication exchange is outstanding.
    pub fn auth_pending(&self) -> bool {
        self.pending_auth.is_some()
    }

    /// True when an accounting exchange is outstanding.
    pub fn acct_pending(&self) -> bool {
        self.pending_acct.is_some()
    }
}

// ------------------------------------------------------------------
// TACACS+ (RFC 8907)
// ------------------------------------------------------------------

/// TACACS+ packet types (RFC 8907 §3.2).
pub mod tacacs_type {
    /// Authentication.
    pub const AUTHEN: u8 = 1;
    /// Authorisation.
    pub const AUTHOR: u8 = 2;
    /// Accounting.
    pub const ACCT: u8 = 3;
}

/// TACACS+ version byte: major 12, minor 0 (RFC 8907 §3.1).
pub const TACACS_VERSION: u8 = 0xC0;
/// TACACS+ header flag: body is NOT obfuscated (RFC 8907 §3.1).
pub const TACACS_FLAG_UNENCRYPTED: u8 = 0x01;
/// TACACS+ header length (RFC 8907 §3.1).
pub const TACACS_HEADER_LEN: usize = 12;

/// Authentication actions (RFC 8907 §6.1).
pub mod tacacs_action {
    /// Login.
    pub const LOGIN: u8 = 1;
    /// Change password.
    pub const CHPASS: u8 = 2;
}

/// Authentication types (RFC 8907 §6.1).
pub mod tacacs_authen_type {
    /// ASCII.
    pub const ASCII: u8 = 1;
    /// PAP.
    pub const PAP: u8 = 2;
    /// CHAP.
    pub const CHAP: u8 = 3;
}

/// Authentication services (RFC 8907 §6.1).
pub mod tacacs_authen_service {
    /// None.
    pub const NONE: u8 = 0;
    /// Login.
    pub const LOGIN: u8 = 1;
    /// Enable.
    pub const ENABLE: u8 = 2;
}

/// Authentication reply statuses (RFC 8907 §6.2).
pub mod tacacs_reply {
    /// Get password.
    pub const GETPASS: u8 = 5;
    /// Pass.
    pub const PASS: u8 = 6;
    /// Fail.
    pub const FAIL: u8 = 7;
    /// Get data.
    pub const GETDATA: u8 = 8;
    /// Get user.
    pub const GETUSER: u8 = 9;
    /// Restart.
    pub const RESTART: u8 = 10;
    /// Error.
    pub const ERROR: u8 = 11;
}

/// Authorisation methods (RFC 8907 §7.1).
pub mod tacacs_method {
    /// None.
    pub const NONE: u8 = 1;
    /// TACACS+.
    pub const TACACSPLUS: u8 = 5;
    /// RADIUS.
    pub const RADIUS: u8 = 7;
}

/// Authorisation response statuses (RFC 8907 §7.2).
pub mod tacacs_author_status {
    /// Pass, add attributes.
    pub const PASS_ADD: u8 = 1;
    /// Pass, replace attributes.
    pub const PASS_REPL: u8 = 2;
    /// Fail.
    pub const FAIL: u8 = 16;
    /// Error.
    pub const ERROR: u8 = 17;
}

/// Accounting flags (RFC 8907 §8.1).
pub mod tacacs_acct_flag {
    /// More records follow.
    pub const MORE: u8 = 0x01;
    /// Start record.
    pub const START: u8 = 0x02;
    /// Stop record.
    pub const STOP: u8 = 0x04;
    /// Watchdog record.
    pub const WATCHDOG: u8 = 0x08;
}

/// Accounting response statuses (RFC 8907 §8.2).
pub mod tacacs_acct_status {
    /// Success.
    pub const SUCCESS: u8 = 1;
    /// Error.
    pub const ERROR: u8 = 2;
}

/// One TACACS+ packet header (RFC 8907 §3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TacacsHeader {
    /// Version byte (0xC0: major 12, minor 0).
    pub version: u8,
    /// Packet type (`tacacs_type::*`).
    pub typ: u8,
    /// Sequence number (client requests are odd: 1, 3, 5, …).
    pub seq_no: u8,
    /// Flags (`TACACS_FLAG_UNENCRYPTED` = body in clear).
    pub flags: u8,
    /// Session id (random per exchange).
    pub session_id: u32,
    /// Body length in bytes.
    pub length: u32,
}

/// Encode a TACACS+ header to its 12 wire bytes.
pub fn tacacs_encode_header(h: &TacacsHeader) -> [u8; TACACS_HEADER_LEN] {
    let mut out = [0u8; TACACS_HEADER_LEN];
    out[0] = h.version;
    out[1] = h.typ;
    out[2] = h.seq_no;
    out[3] = h.flags;
    out[4..8].copy_from_slice(&h.session_id.to_be_bytes());
    out[8..12].copy_from_slice(&h.length.to_be_bytes());
    out
}

/// Decode a TACACS+ header from its 12 wire bytes. Returns `None`
/// when fewer than 12 bytes are available.
pub fn tacacs_decode_header(bytes: &[u8]) -> Option<TacacsHeader> {
    if bytes.len() < TACACS_HEADER_LEN {
        return None;
    }
    Some(TacacsHeader {
        version: bytes[0],
        typ: bytes[1],
        seq_no: bytes[2],
        flags: bytes[3],
        session_id: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        length: u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
    })
}

/// Obfuscate (XOR) a TACACS+ body per RFC 8907 §5.3: the pad is a
/// stream of MD5(session-id || secret || version || sequence)
/// blocks, each subsequent block hashed with the previous pad
/// block appended. Deobfuscation is the same operation (XOR is
/// its own inverse) — see [`tacacs_deobfuscate`].
pub fn tacacs_obfuscate(
    secret: &[u8],
    session_id: u32,
    version: u8,
    seq_no: u8,
    body: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len());
    let mut pad_prev: Vec<u8> = Vec::new();
    let mut offset = 0;
    while offset < body.len() {
        let mut input = Vec::with_capacity(4 + secret.len() + 2 + pad_prev.len());
        input.extend_from_slice(&session_id.to_be_bytes());
        input.extend_from_slice(secret);
        input.push(version);
        input.push(seq_no);
        input.extend_from_slice(&pad_prev);
        let pad = md5(&input);
        pad_prev = pad.to_vec();
        let take = (body.len() - offset).min(16);
        for i in 0..take {
            out.push(body[offset + i] ^ pad[i]);
        }
        offset += take;
    }
    out
}

/// Deobfuscate a TACACS+ body (identical to obfuscation — XOR).
pub fn tacacs_deobfuscate(
    secret: &[u8],
    session_id: u32,
    version: u8,
    seq_no: u8,
    body: &[u8],
) -> Vec<u8> {
    tacacs_obfuscate(secret, session_id, version, seq_no, body)
}

/// Encode a complete TACACS+ packet: header + (obfuscated) body.
/// `encrypt` false sets the unencrypted flag and sends the body
/// in clear (used only for tests / debugging — a production
/// client always encrypts).
pub fn tacacs_encode_packet(
    secret: &[u8],
    typ: u8,
    seq_no: u8,
    session_id: u32,
    body: &[u8],
    encrypt: bool,
) -> Vec<u8> {
    let flags = if encrypt { 0 } else { TACACS_FLAG_UNENCRYPTED };
    let header = TacacsHeader {
        version: TACACS_VERSION,
        typ,
        seq_no,
        flags,
        session_id,
        length: body.len() as u32,
    };
    let mut out = tacacs_encode_header(&header).to_vec();
    if encrypt {
        out.extend_from_slice(&tacacs_obfuscate(
            secret,
            session_id,
            TACACS_VERSION,
            seq_no,
            body,
        ));
    } else {
        out.extend_from_slice(body);
    }
    out
}

/// Decode a complete TACACS+ packet (header + body) from `bytes`.
/// Returns the header and the deobfuscated body, or `None` when
/// the buffer is incomplete or the length is inconsistent.
pub fn tacacs_decode_packet(
    secret: &[u8],
    bytes: &[u8],
) -> Option<(TacacsHeader, Vec<u8>)> {
    let header = tacacs_decode_header(bytes)?;
    let total = TACACS_HEADER_LEN + header.length as usize;
    if bytes.len() < total {
        return None;
    }
    let body = &bytes[TACACS_HEADER_LEN..total];
    let plain = if header.flags & TACACS_FLAG_UNENCRYPTED != 0 {
        body.to_vec()
    } else {
        tacacs_deobfuscate(secret, header.session_id, header.version, header.seq_no, body)
    };
    Some((header, plain))
}

/// An Authentication START body (RFC 8907 §6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TacacsAuthenStart {
    /// Action (`tacacs_action::*`).
    pub action: u8,
    /// Privilege level (1 = user, 15 = privileged).
    pub priv_lvl: u8,
    /// Authentication type (`tacacs_authen_type::*`).
    pub authen_type: u8,
    /// Authentication service (`tacacs_authen_service::*`).
    pub authen_service: u8,
    /// Username.
    pub user: String,
    /// Port (e.g. `tty0`; may be empty).
    pub port: String,
    /// Remote address (may be empty).
    pub rem_addr: String,
    /// Data (may be empty).
    pub data: Vec<u8>,
}

/// Encode an Authentication START body.
pub fn tacacs_encode_authen_start(s: &TacacsAuthenStart) -> Vec<u8> {
    let mut out = vec![
        s.action,
        s.priv_lvl,
        s.authen_type,
        s.authen_service,
        s.user.len() as u8,
        s.port.len() as u8,
        s.rem_addr.len() as u8,
        s.data.len() as u8,
    ];
    out.extend_from_slice(s.user.as_bytes());
    out.extend_from_slice(s.port.as_bytes());
    out.extend_from_slice(s.rem_addr.as_bytes());
    out.extend_from_slice(&s.data);
    out
}

/// Decode an Authentication START body. Returns `None` on a
/// truncated or inconsistent body.
pub fn tacacs_decode_authen_start(body: &[u8]) -> Option<TacacsAuthenStart> {
    if body.len() < 8 {
        return None;
    }
    let (user_len, port_len, rem_len, data_len) = (
        body[4] as usize,
        body[5] as usize,
        body[6] as usize,
        body[7] as usize,
    );
    if body.len() < 8 + user_len + port_len + rem_len + data_len {
        return None;
    }
    let mut i = 8;
    let take = |i: &mut usize, n: usize| {
        let s = String::from_utf8_lossy(&body[*i..*i + n]).into_owned();
        *i += n;
        s
    };
    let user = take(&mut i, user_len);
    let port = take(&mut i, port_len);
    let rem_addr = take(&mut i, rem_len);
    let data = body[i..i + data_len].to_vec();
    Some(TacacsAuthenStart {
        action: body[0],
        priv_lvl: body[1],
        authen_type: body[2],
        authen_service: body[3],
        user,
        port,
        rem_addr,
        data,
    })
}

/// An Authentication REPLY body (RFC 8907 §6.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TacacsAuthenReply {
    /// Status (`tacacs_reply::*`).
    pub status: u8,
    /// Flags (0x01 = noecho).
    pub flags: u8,
    /// Server message (e.g. the password prompt).
    pub server_msg: String,
    /// Data.
    pub data: Vec<u8>,
}

/// Encode an Authentication REPLY body.
pub fn tacacs_encode_authen_reply(r: &TacacsAuthenReply) -> Vec<u8> {
    let mut out = vec![r.status, r.flags];
    out.extend_from_slice(&(r.server_msg.len() as u16).to_be_bytes());
    out.extend_from_slice(&(r.data.len() as u16).to_be_bytes());
    out.extend_from_slice(r.server_msg.as_bytes());
    out.extend_from_slice(&r.data);
    out
}

/// Decode an Authentication REPLY body. Returns `None` on a
/// truncated or inconsistent body.
pub fn tacacs_decode_authen_reply(body: &[u8]) -> Option<TacacsAuthenReply> {
    if body.len() < 6 {
        return None;
    }
    let msg_len = u16::from_be_bytes([body[2], body[3]]) as usize;
    let data_len = u16::from_be_bytes([body[4], body[5]]) as usize;
    if body.len() < 6 + msg_len + data_len {
        return None;
    }
    Some(TacacsAuthenReply {
        status: body[0],
        flags: body[1],
        server_msg: String::from_utf8_lossy(&body[6..6 + msg_len]).into_owned(),
        data: body[6 + msg_len..6 + msg_len + data_len].to_vec(),
    })
}

/// An Authentication CONTINUE body (RFC 8907 §6.3): the client's
/// answer to a GETPASS/GETDATA/GETUSER reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TacacsAuthenContinue {
    /// User message (the password, for a GETPASS reply).
    pub user_msg: String,
    /// Data.
    pub data: Vec<u8>,
    /// Flags (0x01 = abort).
    pub flags: u8,
}

/// Encode an Authentication CONTINUE body.
pub fn tacacs_encode_authen_continue(c: &TacacsAuthenContinue) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(c.user_msg.len() as u16).to_be_bytes());
    out.extend_from_slice(&(c.data.len() as u16).to_be_bytes());
    out.push(c.flags);
    out.extend_from_slice(c.user_msg.as_bytes());
    out.extend_from_slice(&c.data);
    out
}

/// Decode an Authentication CONTINUE body. Returns `None` on a
/// truncated or inconsistent body.
pub fn tacacs_decode_authen_continue(body: &[u8]) -> Option<TacacsAuthenContinue> {
    if body.len() < 5 {
        return None;
    }
    let msg_len = u16::from_be_bytes([body[0], body[1]]) as usize;
    let data_len = u16::from_be_bytes([body[2], body[3]]) as usize;
    if body.len() < 5 + msg_len + data_len {
        return None;
    }
    Some(TacacsAuthenContinue {
        user_msg: String::from_utf8_lossy(&body[5..5 + msg_len]).into_owned(),
        data: body[5 + msg_len..5 + msg_len + data_len].to_vec(),
        flags: body[4],
    })
}

/// An Authorisation REQUEST body (RFC 8907 §7.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TacacsAuthorRequest {
    /// Authentication method (`tacacs_method::*`).
    pub authen_method: u8,
    /// Privilege level.
    pub priv_lvl: u8,
    /// Authentication type.
    pub authen_type: u8,
    /// Authentication service.
    pub authen_service: u8,
    /// Username.
    pub user: String,
    /// Port (may be empty).
    pub port: String,
    /// Remote address (may be empty).
    pub rem_addr: String,
    /// Arguments (`service=shell`, `cmd=…`, `cmd-arg=…`, …).
    pub args: Vec<String>,
}

/// Encode an Authorisation REQUEST body.
pub fn tacacs_encode_author_request(r: &TacacsAuthorRequest) -> Vec<u8> {
    let mut out = vec![
        r.authen_method,
        r.priv_lvl,
        r.authen_type,
        r.authen_service,
        r.user.len() as u8,
        r.port.len() as u8,
        r.rem_addr.len() as u8,
        r.args.len() as u8,
    ];
    for a in &r.args {
        out.push(a.len() as u8);
    }
    out.extend_from_slice(r.user.as_bytes());
    out.extend_from_slice(r.port.as_bytes());
    out.extend_from_slice(r.rem_addr.as_bytes());
    for a in &r.args {
        out.extend_from_slice(a.as_bytes());
    }
    out
}

/// Decode an Authorisation REQUEST body. Returns `None` on a
/// truncated or inconsistent body.
pub fn tacacs_decode_author_request(body: &[u8]) -> Option<TacacsAuthorRequest> {
    if body.len() < 8 {
        return None;
    }
    let arg_cnt = body[7] as usize;
    if body.len() < 8 + arg_cnt {
        return None;
    }
    let arg_lens: Vec<usize> = body[8..8 + arg_cnt].iter().map(|b| *b as usize).collect();
    let (user_len, port_len, rem_len) = (body[4] as usize, body[5] as usize, body[6] as usize);
    let args_total: usize = arg_lens.iter().sum();
    if body.len() < 8 + arg_cnt + user_len + port_len + rem_len + args_total {
        return None;
    }
    let mut i = 8 + arg_cnt;
    let take = |i: &mut usize, n: usize| {
        let s = String::from_utf8_lossy(&body[*i..*i + n]).into_owned();
        *i += n;
        s
    };
    let user = take(&mut i, user_len);
    let port = take(&mut i, port_len);
    let rem_addr = take(&mut i, rem_len);
    let mut args = Vec::with_capacity(arg_cnt);
    for n in arg_lens {
        args.push(take(&mut i, n));
    }
    Some(TacacsAuthorRequest {
        authen_method: body[0],
        priv_lvl: body[1],
        authen_type: body[2],
        authen_service: body[3],
        user,
        port,
        rem_addr,
        args,
    })
}

/// An Authorisation RESPONSE body (RFC 8907 §7.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TacacsAuthorResponse {
    /// Status (`tacacs_author_status::*`).
    pub status: u8,
    /// Server message.
    pub server_msg: String,
    /// Data.
    pub data: Vec<u8>,
    /// Returned arguments.
    pub args: Vec<String>,
}

/// Encode an Authorisation RESPONSE body.
pub fn tacacs_encode_author_response(r: &TacacsAuthorResponse) -> Vec<u8> {
    let mut out = vec![r.status];
    out.extend_from_slice(&(r.server_msg.len() as u16).to_be_bytes());
    out.extend_from_slice(&(r.data.len() as u16).to_be_bytes());
    out.push(r.args.len() as u8);
    for a in &r.args {
        out.push(a.len() as u8);
    }
    out.extend_from_slice(r.server_msg.as_bytes());
    out.extend_from_slice(&r.data);
    for a in &r.args {
        out.extend_from_slice(a.as_bytes());
    }
    out
}

/// Decode an Authorisation RESPONSE body. Returns `None` on a
/// truncated or inconsistent body.
pub fn tacacs_decode_author_response(body: &[u8]) -> Option<TacacsAuthorResponse> {
    if body.len() < 6 {
        return None;
    }
    let msg_len = u16::from_be_bytes([body[1], body[2]]) as usize;
    let data_len = u16::from_be_bytes([body[3], body[4]]) as usize;
    let arg_cnt = body[5] as usize;
    if body.len() < 6 + arg_cnt {
        return None;
    }
    let arg_lens: Vec<usize> = body[6..6 + arg_cnt].iter().map(|b| *b as usize).collect();
    let args_total: usize = arg_lens.iter().sum();
    if body.len() < 6 + arg_cnt + msg_len + data_len + args_total {
        return None;
    }
    let mut i = 6 + arg_cnt;
    let server_msg = String::from_utf8_lossy(&body[i..i + msg_len]).into_owned();
    i += msg_len;
    let data = body[i..i + data_len].to_vec();
    i += data_len;
    let mut args = Vec::with_capacity(arg_cnt);
    for n in arg_lens {
        args.push(String::from_utf8_lossy(&body[i..i + n]).into_owned());
        i += n;
    }
    Some(TacacsAuthorResponse {
        status: body[0],
        server_msg,
        data,
        args,
    })
}

/// An Accounting REQUEST body (RFC 8907 §8.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TacacsAcctRequest {
    /// Flags (`tacacs_acct_flag::*`: START / STOP / WATCHDOG).
    pub flags: u8,
    /// Authentication method.
    pub authen_method: u8,
    /// Privilege level.
    pub priv_lvl: u8,
    /// Authentication type.
    pub authen_type: u8,
    /// Authentication service.
    pub authen_service: u8,
    /// Username.
    pub user: String,
    /// Port (may be empty).
    pub port: String,
    /// Remote address (may be empty).
    pub rem_addr: String,
    /// Arguments (`task_id=…`, `service=shell`, `cmd=…`, …).
    pub args: Vec<String>,
}

/// Encode an Accounting REQUEST body.
pub fn tacacs_encode_acct_request(r: &TacacsAcctRequest) -> Vec<u8> {
    let mut out = vec![
        r.flags,
        r.authen_method,
        r.priv_lvl,
        r.authen_type,
        r.authen_service,
        r.user.len() as u8,
        r.port.len() as u8,
        r.rem_addr.len() as u8,
        r.args.len() as u8,
    ];
    for a in &r.args {
        out.push(a.len() as u8);
    }
    out.extend_from_slice(r.user.as_bytes());
    out.extend_from_slice(r.port.as_bytes());
    out.extend_from_slice(r.rem_addr.as_bytes());
    for a in &r.args {
        out.extend_from_slice(a.as_bytes());
    }
    out
}

/// Decode an Accounting REQUEST body. Returns `None` on a
/// truncated or inconsistent body.
pub fn tacacs_decode_acct_request(body: &[u8]) -> Option<TacacsAcctRequest> {
    if body.len() < 9 {
        return None;
    }
    let arg_cnt = body[8] as usize;
    if body.len() < 9 + arg_cnt {
        return None;
    }
    let arg_lens: Vec<usize> = body[9..9 + arg_cnt].iter().map(|b| *b as usize).collect();
    let (user_len, port_len, rem_len) = (body[5] as usize, body[6] as usize, body[7] as usize);
    let args_total: usize = arg_lens.iter().sum();
    if body.len() < 9 + arg_cnt + user_len + port_len + rem_len + args_total {
        return None;
    }
    let mut i = 9 + arg_cnt;
    let take = |i: &mut usize, n: usize| {
        let s = String::from_utf8_lossy(&body[*i..*i + n]).into_owned();
        *i += n;
        s
    };
    let user = take(&mut i, user_len);
    let port = take(&mut i, port_len);
    let rem_addr = take(&mut i, rem_len);
    let mut args = Vec::with_capacity(arg_cnt);
    for n in arg_lens {
        args.push(take(&mut i, n));
    }
    Some(TacacsAcctRequest {
        flags: body[0],
        authen_method: body[1],
        priv_lvl: body[2],
        authen_type: body[3],
        authen_service: body[4],
        user,
        port,
        rem_addr,
        args,
    })
}

/// An Accounting RESPONSE body (RFC 8907 §8.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TacacsAcctResponse {
    /// Server message length is implicit; status first here is
    /// the wire order: server_msg_len(2), data_len(2), status(1).
    pub server_msg: String,
    /// Data.
    pub data: Vec<u8>,
    /// Status (`tacacs_acct_status::*`).
    pub status: u8,
}

/// Encode an Accounting RESPONSE body.
pub fn tacacs_encode_acct_response(r: &TacacsAcctResponse) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(r.server_msg.len() as u16).to_be_bytes());
    out.extend_from_slice(&(r.data.len() as u16).to_be_bytes());
    out.push(r.status);
    out.extend_from_slice(r.server_msg.as_bytes());
    out.extend_from_slice(&r.data);
    out
}

/// Decode an Accounting RESPONSE body. Returns `None` on a
/// truncated or inconsistent body.
pub fn tacacs_decode_acct_response(body: &[u8]) -> Option<TacacsAcctResponse> {
    if body.len() < 5 {
        return None;
    }
    let msg_len = u16::from_be_bytes([body[0], body[1]]) as usize;
    let data_len = u16::from_be_bytes([body[2], body[3]]) as usize;
    if body.len() < 5 + msg_len + data_len {
        return None;
    }
    Some(TacacsAcctResponse {
        server_msg: String::from_utf8_lossy(&body[5..5 + msg_len]).into_owned(),
        data: body[5 + msg_len..5 + msg_len + data_len].to_vec(),
        status: body[4],
    })
}

/// What a TACACS+ exchange produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TacacsEvent {
    /// The server asked for a password (`GETPASS`); the
    /// coordinator should prompt and call `continue_auth`.
    NeedsPassword {
        /// Server message (usually `Password: `).
        message: String,
    },
    /// The server asked for a username (`GETUSER`).
    NeedsUsername {
        /// Server message.
        message: String,
    },
    /// Authentication passed.
    AuthPassed,
    /// Authentication failed (server message, if any).
    AuthFailed {
        /// Server message, if any.
        message: Option<String>,
    },
    /// Authorisation passed, with the server's returned args.
    AuthorPassed {
        /// Returned arguments.
        args: Vec<String>,
    },
    /// Authorisation failed (server message, if any).
    AuthorFailed {
        /// Server message, if any.
        message: Option<String>,
    },
    /// Accounting acknowledged by the server.
    AcctAck,
    /// Accounting rejected by the server.
    AcctFailed,
    /// A packet arrived that is malformed, for an unknown
    /// session, or in an unexpected state. Dropped.
    DroppedPacket,
}

/// Authentication exchange state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TacacsAuthState {
    /// No exchange in progress.
    Idle,
    /// START sent, waiting for a REPLY.
    WaitingReply,
    /// GETPASS received, waiting for the user to supply a
    /// password via `continue_auth`.
    WaitingPassword,
    /// Exchange finished (true = passed).
    Done(bool),
}

/// TACACS+ client state machine (RFC 8907). The coordinator owns
/// the TCP 49 socket: it sends what [`TacacsClient::take_bytes`]
/// returns and feeds received bytes to [`TacacsClient::on_bytes`].
#[derive(Debug)]
pub struct TacacsClient {
    /// Server socket address (TCP 49 by default).
    pub server: SocketAddr,
    /// Shared secret (never logged, never rendered).
    secret: Vec<u8>,
    /// Session timeout (no retransmit over TCP; the coordinator
    /// uses this to abandon a stalled exchange).
    pub timeout: Duration,
    /// Current session id (fresh per exchange).
    session_id: u32,
    /// Next client sequence number (odd: 1, 3, 5, …).
    seq_no: u8,
    /// Authentication exchange state.
    pub auth_state: TacacsAuthState,
    /// Username of the in-flight authentication, if any.
    auth_user: Option<String>,
    /// An authorisation exchange is outstanding.
    author_pending: bool,
    /// An accounting exchange is outstanding.
    acct_pending: bool,
    /// Bytes received but not yet parsed into a packet.
    inbuf: Vec<u8>,
    /// Bytes waiting to be sent.
    outbox: Vec<u8>,
    /// Session-id entropy counter (mixed with the wall clock).
    session_counter: u64,
    /// Exchanges started (all time).
    pub started_total: u64,
    /// Packets dropped (malformed / unknown session / wrong state).
    pub dropped_total: u64,
}

impl TacacsClient {
    /// Create a client for `server` with `secret`.
    pub fn new(server: SocketAddr, secret: &[u8]) -> Self {
        TacacsClient {
            server,
            secret: secret.to_vec(),
            timeout: TACACS_DEFAULT_TIMEOUT,
            session_id: 0,
            seq_no: 1,
            auth_state: TacacsAuthState::Idle,
            auth_user: None,
            author_pending: false,
            acct_pending: false,
            inbuf: Vec::new(),
            outbox: Vec::new(),
            session_counter: 0,
            started_total: 0,
            dropped_total: 0,
        }
    }

    /// Generate a fresh session id from the wall clock plus a
    /// counter (the client has no OS RNG; the value is hashed).
    fn gen_session_id(&mut self) -> u32 {
        self.session_counter += 1;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut input = Vec::with_capacity(32 + self.secret.len());
        input.extend_from_slice(&nanos.to_le_bytes());
        input.extend_from_slice(&self.session_counter.to_le_bytes());
        input.extend_from_slice(&self.secret);
        let digest = md5(&input);
        u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]])
    }

    /// Start a fresh exchange (new session id, sequence 1).
    fn begin_exchange(&mut self) {
        self.session_id = self.gen_session_id();
        self.seq_no = 1;
    }

    /// Queue one packet for sending and advance the sequence
    /// number (client packets use odd numbers).
    fn send_packet(&mut self, typ: u8, body: &[u8]) {
        let bytes = tacacs_encode_packet(&self.secret, typ, self.seq_no, self.session_id, body, true);
        self.outbox.extend_from_slice(&bytes);
        self.seq_no = self.seq_no.wrapping_add(2);
    }

    /// Start an authentication exchange for `username` (privilege
    /// level 1, ASCII login). Sends the START packet; returns
    /// false when an authentication is already in progress.
    pub fn start_auth(&mut self, username: &str) -> bool {
        if self.auth_state != TacacsAuthState::Idle {
            return false;
        }
        self.begin_exchange();
        let start = TacacsAuthenStart {
            action: tacacs_action::LOGIN,
            priv_lvl: 1,
            authen_type: tacacs_authen_type::ASCII,
            authen_service: tacacs_authen_service::LOGIN,
            user: username.to_string(),
            port: String::new(),
            rem_addr: String::new(),
            data: Vec::new(),
        };
        self.send_packet(tacacs_type::AUTHEN, &tacacs_encode_authen_start(&start));
        self.auth_state = TacacsAuthState::WaitingReply;
        self.auth_user = Some(username.to_string());
        self.started_total += 1;
        true
    }

    /// Answer a GETPASS reply with `password`: sends the CONTINUE
    /// packet. Returns false when no password is being waited for.
    /// The password is used only while building the packet and is
    /// never stored.
    pub fn continue_auth(&mut self, password: &str) -> bool {
        if self.auth_state != TacacsAuthState::WaitingPassword {
            return false;
        }
        let cont = TacacsAuthenContinue {
            user_msg: password.to_string(),
            data: Vec::new(),
            flags: 0,
        };
        self.send_packet(
            tacacs_type::AUTHEN,
            &tacacs_encode_authen_continue(&cont),
        );
        self.auth_state = TacacsAuthState::WaitingReply;
        true
    }

    /// Request command authorisation for `username` at privilege
    /// `priv_lvl` to run `command` (first word = `cmd`, the rest
    /// = `cmd-arg`s). Sends an AUTHOR request on a fresh session.
    /// Returns false when an authorisation is already in progress.
    pub fn authorize_request(&mut self, username: &str, priv_lvl: u8, command: &str) -> bool {
        if self.author_pending {
            return false;
        }
        self.begin_exchange();
        let mut words = command.split_whitespace();
        let cmd = words.next().unwrap_or("").to_string();
        let mut args = vec!["service=shell".to_string(), format!("cmd={cmd}")];
        for w in words {
            args.push(format!("cmd-arg={w}"));
        }
        let req = TacacsAuthorRequest {
            authen_method: tacacs_method::TACACSPLUS,
            priv_lvl,
            authen_type: tacacs_authen_type::ASCII,
            authen_service: tacacs_authen_service::LOGIN,
            user: username.to_string(),
            port: String::new(),
            rem_addr: String::new(),
            args,
        };
        self.send_packet(tacacs_type::AUTHOR, &tacacs_encode_author_request(&req));
        self.author_pending = true;
        self.started_total += 1;
        true
    }

    /// Send an accounting record for `username` at privilege
    /// `priv_lvl`: `start` selects a START record, otherwise a
    /// STOP record, for `command`. Sends an ACCT request on a
    /// fresh session. Returns false when an accounting exchange
    /// is already in progress.
    pub fn accounting(
        &mut self,
        username: &str,
        priv_lvl: u8,
        start: bool,
        command: &str,
    ) -> bool {
        if self.acct_pending {
            return false;
        }
        self.begin_exchange();
        let flags = if start {
            tacacs_acct_flag::START
        } else {
            tacacs_acct_flag::STOP
        };
        let mut words = command.split_whitespace();
        let cmd = words.next().unwrap_or("").to_string();
        let mut args = vec!["service=shell".to_string(), format!("cmd={cmd}")];
        for w in words {
            args.push(format!("cmd-arg={w}"));
        }
        let req = TacacsAcctRequest {
            flags,
            authen_method: tacacs_method::TACACSPLUS,
            priv_lvl,
            authen_type: tacacs_authen_type::ASCII,
            authen_service: tacacs_authen_service::LOGIN,
            user: username.to_string(),
            port: String::new(),
            rem_addr: String::new(),
            args,
        };
        self.send_packet(tacacs_type::ACCT, &tacacs_encode_acct_request(&req));
        self.acct_pending = true;
        self.started_total += 1;
        true
    }

    /// Take the bytes waiting to be sent (the coordinator writes
    /// them to the TCP 49 socket). Returns an empty vec when
    /// there is nothing to send.
    pub fn take_bytes(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.outbox)
    }

    /// Feed bytes received from the TCP 49 socket. Complete
    /// packets are parsed and drive the exchange state machines;
    /// the resulting events are returned in order. A partial
    /// packet stays buffered until the rest arrives.
    pub fn on_bytes(&mut self, bytes: &[u8]) -> Vec<TacacsEvent> {
        self.inbuf.extend_from_slice(bytes);
        let mut events = Vec::new();
        while let Some(header) = tacacs_decode_header(&self.inbuf) {
            let total = TACACS_HEADER_LEN + header.length as usize;
            if self.inbuf.len() < total {
                break; // wait for the rest of the packet
            }
            let packet: Vec<u8> = self.inbuf.drain(..total).collect();
            let Some((header, body)) = tacacs_decode_packet(&self.secret, &packet) else {
                self.dropped_total += 1;
                events.push(TacacsEvent::DroppedPacket);
                continue;
            };
            if header.session_id != self.session_id {
                self.dropped_total += 1;
                events.push(TacacsEvent::DroppedPacket);
                continue;
            }
            events.extend(self.handle_packet(&header, &body));
        }
        events
    }

    /// Handle one decoded packet for the current session.
    fn handle_packet(&mut self, header: &TacacsHeader, body: &[u8]) -> Vec<TacacsEvent> {
        match header.typ {
            tacacs_type::AUTHEN => self.handle_authen(body),
            tacacs_type::AUTHOR => self.handle_author(body),
            tacacs_type::ACCT => self.handle_acct(body),
            _ => {
                self.dropped_total += 1;
                vec![TacacsEvent::DroppedPacket]
            }
        }
    }

    /// Handle an Authentication REPLY body.
    fn handle_authen(&mut self, body: &[u8]) -> Vec<TacacsEvent> {
        let Some(reply) = tacacs_decode_authen_reply(body) else {
            self.dropped_total += 1;
            return vec![TacacsEvent::DroppedPacket];
        };
        if self.auth_state != TacacsAuthState::WaitingReply {
            self.dropped_total += 1;
            return vec![TacacsEvent::DroppedPacket];
        }
        match reply.status {
            tacacs_reply::GETPASS => {
                self.auth_state = TacacsAuthState::WaitingPassword;
                vec![TacacsEvent::NeedsPassword {
                    message: reply.server_msg,
                }]
            }
            tacacs_reply::GETUSER => {
                self.auth_state = TacacsAuthState::WaitingPassword;
                vec![TacacsEvent::NeedsUsername {
                    message: reply.server_msg,
                }]
            }
            tacacs_reply::PASS => {
                self.auth_state = TacacsAuthState::Done(true);
                self.auth_user = None;
                vec![TacacsEvent::AuthPassed]
            }
            tacacs_reply::FAIL | tacacs_reply::ERROR | tacacs_reply::RESTART => {
                self.auth_state = TacacsAuthState::Done(false);
                self.auth_user = None;
                vec![TacacsEvent::AuthFailed {
                    message: if reply.server_msg.is_empty() {
                        None
                    } else {
                        Some(reply.server_msg)
                    },
                }]
            }
            _ => {
                self.dropped_total += 1;
                vec![TacacsEvent::DroppedPacket]
            }
        }
    }

    /// Handle an Authorisation RESPONSE body.
    fn handle_author(&mut self, body: &[u8]) -> Vec<TacacsEvent> {
        let Some(resp) = tacacs_decode_author_response(body) else {
            self.dropped_total += 1;
            return vec![TacacsEvent::DroppedPacket];
        };
        if !self.author_pending {
            self.dropped_total += 1;
            return vec![TacacsEvent::DroppedPacket];
        }
        self.author_pending = false;
        match resp.status {
            tacacs_author_status::PASS_ADD | tacacs_author_status::PASS_REPL => {
                vec![TacacsEvent::AuthorPassed { args: resp.args }]
            }
            _ => vec![TacacsEvent::AuthorFailed {
                message: if resp.server_msg.is_empty() {
                    None
                } else {
                    Some(resp.server_msg)
                },
            }],
        }
    }

    /// Handle an Accounting RESPONSE body.
    fn handle_acct(&mut self, body: &[u8]) -> Vec<TacacsEvent> {
        let Some(resp) = tacacs_decode_acct_response(body) else {
            self.dropped_total += 1;
            return vec![TacacsEvent::DroppedPacket];
        };
        if !self.acct_pending {
            self.dropped_total += 1;
            return vec![TacacsEvent::DroppedPacket];
        }
        self.acct_pending = false;
        match resp.status {
            tacacs_acct_status::SUCCESS => vec![TacacsEvent::AcctAck],
            _ => vec![TacacsEvent::AcctFailed],
        }
    }

    /// Reset an authentication exchange to idle (e.g. after a
    /// timeout — the coordinator owns the timer).
    pub fn reset_auth(&mut self) {
        self.auth_state = TacacsAuthState::Idle;
        self.auth_user = None;
    }
}

// ------------------------------------------------------------------
// Command authorisation (local rule table, AAA fallback)
// ------------------------------------------------------------------

/// One command-authorisation rule: commands starting with
/// `command_prefix` are allowed when the user's privilege is at
/// least `min_privilege` and `allow` is true. Rules are evaluated
/// in order; the first matching prefix decides.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthzRule {
    /// Minimum privilege level (0–15) this rule applies to.
    pub min_privilege: u8,
    /// Command prefix this rule matches (e.g. `"show "`).
    pub command_prefix: String,
    /// True = allow, false = deny.
    pub allow: bool,
}

impl AuthzRule {
    /// Build a rule.
    pub fn new(min_privilege: u8, command_prefix: &str, allow: bool) -> Self {
        AuthzRule {
            min_privilege,
            command_prefix: command_prefix.to_string(),
            allow,
        }
    }
}

/// Local command-authorisation table: the fallback used when no
/// AAA server is reachable. Fail closed: a command matching no
/// rule is denied.
#[derive(Clone, Debug, Default)]
pub struct CommandAuthz {
    /// Rules in evaluation order.
    pub rules: Vec<AuthzRule>,
}

impl CommandAuthz {
    /// Create an empty table (denies everything).
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a rule (appended at the end of the evaluation order).
    pub fn add_rule(&mut self, rule: AuthzRule) {
        self.rules.push(rule);
    }

    /// Remove all rules with the given prefix. Returns the number
    /// removed.
    pub fn remove_rules(&mut self, command_prefix: &str) -> usize {
        let before = self.rules.len();
        self.rules.retain(|r| r.command_prefix != command_prefix);
        before - self.rules.len()
    }

    /// Evaluate a real command for `username` at privilege
    /// `privilege`: true = authorised. The first rule whose
    /// prefix matches the command decides (allow only when the
    /// rule allows AND the privilege is high enough); no matching
    /// rule means deny. `username` is accepted for the AAA call
    /// signature and for future per-user rules; the current table
    /// is privilege-based only.
    pub fn authorize(&self, _username: &str, privilege: u8, command: &str) -> bool {
        for rule in &self.rules {
            if command.starts_with(&rule.command_prefix) {
                return rule.allow && privilege >= rule.min_privilege;
            }
        }
        false
    }
}

/// One accounting record (start/stop pair): written when an
/// accounting exchange starts, completed when the stop record is
/// acknowledged. The coordinator owns the session clock; `started`
/// / `stopped` are the instants the records were created.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcctRecord {
    /// Username the record is for.
    pub username: String,
    /// Session id (RADIUS Acct-Session-Id / TACACS+ task id).
    pub session_id: String,
    /// Which AAA protocol produced the record.
    pub protocol: &'static str,
    /// Instant the start record was created.
    pub started: Instant,
    /// Instant the stop record was created (`None` = still open).
    pub stopped: Option<Instant>,
    /// True once the server acknowledged the stop record.
    pub acknowledged: bool,
}

/// AAA state for one router: RADIUS + TACACS+ clients, the local
/// command-authorisation table, and accounting records.
#[derive(Debug)]
pub struct AaaState {
    /// RADIUS client.
    pub radius: RadiusClient,
    /// TACACS+ client.
    pub tacacs: TacacsClient,
    /// Local command-authorisation table (fallback).
    pub authz: CommandAuthz,
    /// True when the TACACS+ server is reachable (set by the
    /// coordinator from real socket state; default false = local
    /// fallback). The client never assumes reachability.
    pub tacacs_reachable: bool,
    /// True when the RADIUS server is reachable (same rule).
    pub radius_reachable: bool,
    /// Accounting records (start/stop).
    pub accounting: Vec<AcctRecord>,
    /// Real AAA requests sent (auth + acct, both protocols).
    pub requests_total: u64,
}

impl AaaState {
    /// Create AAA state for `radius_server` / `tacacs_server`
    /// with the given shared secrets.
    pub fn new(
        radius_server: SocketAddr,
        radius_secret: &[u8],
        tacacs_server: SocketAddr,
        tacacs_secret: &[u8],
    ) -> Self {
        AaaState {
            radius: RadiusClient::new(radius_server, radius_secret),
            tacacs: TacacsClient::new(tacacs_server, tacacs_secret),
            authz: CommandAuthz::new(),
            tacacs_reachable: false,
            radius_reachable: false,
            accounting: Vec::new(),
            requests_total: 0,
        }
    }

    /// Open an accounting record for `username` / `session_id`
    /// via `protocol` (`"radius"` or `"tacacs"`). Returns the
    /// record index.
    pub fn accounting_start(&mut self, username: &str, session_id: &str, protocol: &'static str, now: Instant) -> usize {
        self.accounting.push(AcctRecord {
            username: username.to_string(),
            session_id: session_id.to_string(),
            protocol,
            started: now,
            stopped: None,
            acknowledged: false,
        });
        self.accounting.len() - 1
    }

    /// Close the accounting record at `index` (stop time `now`).
    /// Returns false when the index is out of range.
    pub fn accounting_stop(&mut self, index: usize, now: Instant) -> bool {
        let Some(rec) = self.accounting.get_mut(index) else {
            return false;
        };
        rec.stopped = Some(now);
        true
    }

    /// Mark the accounting record at `index` acknowledged by the
    /// server. Returns false when the index is out of range.
    pub fn accounting_acknowledge(&mut self, index: usize) -> bool {
        let Some(rec) = self.accounting.get_mut(index) else {
            return false;
        };
        rec.acknowledged = true;
        true
    }

    /// Authorise a real command for `username` at privilege
    /// `privilege` against the LOCAL rule table (the fallback
    /// path). When a TACACS+ server is configured AND reachable,
    /// the coordinator must instead call
    /// [`TacacsClient::authorize_request`] and use its result;
    /// this method is the honest local fallback, and it is also
    /// what runs when no server is reachable. Fail closed.
    pub fn authorize(&self, username: &str, privilege: u8, command: &str) -> bool {
        self.authz.authorize(username, privilege, command)
    }

    /// `show aaa servers` / `show aaa sessions` lines. Secrets
    /// are never rendered.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        lines.push(format!(
            "RADIUS server {} (auth) / {} (acct), reachable: {}, pending auth: {}, pending acct: {}",
            self.radius.server,
            self.radius.acct_server,
            self.radius_reachable,
            self.radius.auth_pending(),
            self.radius.acct_pending()
        ));
        lines.push(format!(
            "TACACS+ server {}, reachable: {}, auth state: {:?}",
            self.tacacs.server, self.tacacs_reachable, self.tacacs.auth_state
        ));
        lines.push(format!(
            "RADIUS: {} sent, {} verified, {} dropped; TACACS+: {} started, {} dropped",
            self.radius.sent_total,
            self.radius.verified_total,
            self.radius.dropped_total,
            self.tacacs.started_total,
            self.tacacs.dropped_total
        ));
        for rec in &self.accounting {
            lines.push(format!(
                "Accounting {} {} session {} started, stopped: {}, acknowledged: {}",
                rec.protocol,
                rec.username,
                rec.session_id,
                rec.stopped.is_some(),
                rec.acknowledged
            ));
        }
        lines
    }

    /// `save_lines` for `show running-config` (AAA section only).
    /// Secrets are never written.
    pub fn save_lines(&self) -> Vec<String> {
        vec![
            "aaa new-model".to_string(),
            format!("radius server {}", self.radius.server),
            format!("tacacs server {}", self.tacacs.server),
            "! shared secrets are not stored in the configuration".to_string(),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn server(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 100)), port)
    }

    fn radius_client() -> RadiusClient {
        RadiusClient::new(server(RADIUS_AUTH_PORT), b"xyzzy546")
    }

    // -- RADIUS encode/decode --------------------------------------

    #[test]
    fn radius_encode_decode_round_trip() {
        let pkt = RadiusPacket {
            code: radius_code::ACCESS_REQUEST,
            identifier: 7,
            authenticator: [0x2au8; 16],
            attributes: vec![
                RadiusAttribute::string(radius_attr::USER_NAME, "steve"),
                RadiusAttribute::integer(radius_attr::SERVICE_TYPE, 1),
                RadiusAttribute::ipv4(radius_attr::NAS_IP_ADDRESS, 0x0a000001),
            ],
        };
        let bytes = radius_encode(&pkt).unwrap();
        // Code(1) + Id(1) + Length(2) + Auth(16) + attrs.
        assert_eq!(bytes[0], 1);
        assert_eq!(bytes[1], 7);
        let len = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
        assert_eq!(len, bytes.len());
        assert_eq!(len, 20 + (2 + 5) + (2 + 4) + (2 + 4));
        let back = radius_decode(&bytes).unwrap();
        assert_eq!(back, pkt);
    }

    #[test]
    fn radius_decode_rejects_malformed() {
        // Truncated header.
        assert!(radius_decode(&[1, 0, 0]).is_none());
        // Length field longer than the buffer.
        let mut bytes = radius_encode(&RadiusPacket {
            code: 1,
            identifier: 0,
            authenticator: [0; 16],
            attributes: vec![],
        })
        .unwrap();
        bytes[2] = 0xff;
        assert!(radius_decode(&bytes).is_none());
        // Truncated attribute.
        let mut bad = vec![1u8, 0, 0, 22, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        bad.push(1);
        bad.push(10); // claims 10 bytes, only 1 present
        assert!(radius_decode(&bad).is_none());
    }

    #[test]
    fn radius_password_hiding_matches_rfc2865_algorithm() {
        // RFC 2865 §5.2 construction, checked against an
        // independent MD5 computation in the test (not the same
        // code path): c1 = p1 XOR MD5(secret + RA).
        let secret = b"xyzzy546";
        let ra = [0x11u8; 16];
        let password = b"secret123";
        let hidden = radius_hide_password(secret, &ra, password);
        assert_eq!(hidden.len(), 16);
        let mut input = Vec::new();
        input.extend_from_slice(secret);
        input.extend_from_slice(&ra);
        let digest = md5(&input);
        let mut padded = password.to_vec();
        while !padded.len().is_multiple_of(16) {
            padded.push(0);
        }
        for (i, b) in padded.iter().enumerate() {
            assert_eq!(hidden[i], b ^ digest[i]);
        }
        // Round-trip through unhide.
        assert_eq!(radius_unhide_password(secret, &ra, &hidden), password);
        // A longer password (two blocks) round-trips too.
        let long = b"a-much-longer-password-12345";
        let hidden_long = radius_hide_password(secret, &ra, long);
        assert_eq!(hidden_long.len(), 32);
        assert_eq!(radius_unhide_password(secret, &ra, &hidden_long), long);
    }

    #[test]
    fn radius_response_authenticator_verifies_per_rfc2865() {
        // Build a response the way a server would: authenticator =
        // MD5(Code + Id + Length + RequestAuth + Attributes +
        // Secret), verified against an independent computation.
        let secret = b"xyzzy546";
        let ra = [0x22u8; 16];
        let mut resp = RadiusPacket {
            code: radius_code::ACCESS_ACCEPT,
            identifier: 3,
            authenticator: [0; 16],
            attributes: vec![RadiusAttribute::string(
                radius_attr::REPLY_MESSAGE,
                "Welcome",
            )],
        };
        resp.authenticator = radius_response_authenticator(&resp, &ra, secret);
        assert!(radius_verify_response(&resp, &ra, secret));
        // Flip one attribute byte: verification must fail.
        let mut bad = resp.clone();
        bad.attributes[0].value[0] ^= 0xff;
        assert!(!radius_verify_response(&bad, &ra, secret));
        // Wrong request authenticator: fail.
        assert!(!radius_verify_response(&resp, &[0x23u8; 16], secret));
        // Wrong secret: fail.
        assert!(!radius_verify_response(&resp, &ra, b"wrong-secret"));
    }

    #[test]
    fn radius_acct_request_authenticator_is_zeroed_md5() {
        let secret = b"xyzzy546";
        let req = RadiusPacket {
            code: radius_code::ACCOUNTING_REQUEST,
            identifier: 9,
            authenticator: [0x99u8; 16], // must be ignored (zeroed)
            attributes: vec![RadiusAttribute::integer(
                radius_attr::ACCT_STATUS_TYPE,
                acct_status::START,
            )],
        };
        let auth = radius_acct_request_authenticator(&req, secret);
        // Independent computation: MD5(packet with zeroed
        // authenticator + secret).
        let mut pkt = req.clone();
        pkt.authenticator = [0; 16];
        let mut bytes = radius_encode(&pkt).unwrap();
        bytes.extend_from_slice(secret);
        assert_eq!(auth, md5(&bytes));
    }

    #[test]
    fn radius_client_auth_exchange_with_fixed_server_reply() {
        let mut client = radius_client();
        let t0 = Instant::now();
        let id = client.authenticate("steve", "testing", 0x0a000001, t0).unwrap();
        let datagram = client.next_datagram().unwrap();
        assert_eq!(datagram.dst.port(), RADIUS_AUTH_PORT);
        assert!(client.next_datagram().is_none());
        assert!(client.auth_pending());
        // Decode what the client sent: a well-formed Access-Request
        // with the hidden password.
        let sent = radius_decode(&datagram.payload).unwrap();
        assert_eq!(sent.code, radius_code::ACCESS_REQUEST);
        assert_eq!(sent.identifier, id);
        assert_eq!(sent.attr(radius_attr::USER_NAME).unwrap().as_string(), "steve");
        let hidden = &sent.attr(radius_attr::USER_PASSWORD).unwrap().value;
        assert_eq!(
            radius_unhide_password(b"xyzzy546", &sent.authenticator, hidden),
            b"testing"
        );
        // The server answers Access-Accept with the correct
        // Response Authenticator.
        let mut accept = RadiusPacket {
            code: radius_code::ACCESS_ACCEPT,
            identifier: id,
            authenticator: [0; 16],
            attributes: vec![RadiusAttribute::string(
                radius_attr::REPLY_MESSAGE,
                "Welcome",
            )],
        };
        accept.authenticator =
            radius_response_authenticator(&accept, &sent.authenticator, b"xyzzy546");
        let accept_bytes = radius_encode(&accept).unwrap();
        assert!(client.on_datagram(&accept_bytes, t0));
        assert!(!client.auth_pending());
        let events = client.take_events();
        assert_eq!(events.len(), 1);
        match &events[0] {
            RadiusEvent::Accepted {
                identifier,
                attributes,
            } => {
                assert_eq!(*identifier, id);
                assert_eq!(attributes[0].as_string(), "Welcome");
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[test]
    fn radius_client_rejects_bad_authenticator_and_wrong_id() {
        let mut client = radius_client();
        let t0 = Instant::now();
        let id = client.authenticate("steve", "testing", 0x0a000001, t0).unwrap();
        let datagram = client.next_datagram().unwrap();
        let sent = radius_decode(&datagram.payload).unwrap();
        // Wrong identifier.
        let mut wrong_id = RadiusPacket {
            code: radius_code::ACCESS_ACCEPT,
            identifier: id.wrapping_add(1),
            authenticator: [0; 16],
            attributes: vec![],
        };
        wrong_id.authenticator =
            radius_response_authenticator(&wrong_id, &sent.authenticator, b"xyzzy546");
        assert!(!client.on_datagram(&radius_encode(&wrong_id).unwrap(), t0));
        assert!(client.auth_pending(), "still waiting after a wrong-id reply");
        // Right identifier, wrong authenticator.
        let bad_auth = RadiusPacket {
            code: radius_code::ACCESS_ACCEPT,
            identifier: id,
            authenticator: [0x55u8; 16],
            attributes: vec![],
        };
        assert!(!client.on_datagram(&radius_encode(&bad_auth).unwrap(), t0));
        assert!(client.auth_pending());
        assert_eq!(client.dropped_total, 2);
    }

    #[test]
    fn radius_client_retransmits_then_times_out() {
        let mut client = radius_client();
        client.timeout = Duration::from_millis(100);
        client.max_retries = 2;
        let t0 = Instant::now();
        let id = client.authenticate("steve", "testing", 0x0a000001, t0).unwrap();
        assert!(client.next_datagram().is_some());
        // Before the timeout: no retransmit.
        assert!(client.tick(t0 + Duration::from_millis(50)).is_empty());
        // At the timeout: retransmit 1.
        let resent = client.tick(t0 + Duration::from_millis(100));
        assert_eq!(resent.len(), 1);
        assert_eq!(client.next_datagram().unwrap().payload.len(), resent[0].payload.len());
        // Retransmit 2.
        assert_eq!(client.tick(t0 + Duration::from_millis(200)).len(), 1);
        let _ = client.next_datagram();
        // Retransmits exhausted: timeout event, no more datagrams.
        assert!(client.tick(t0 + Duration::from_millis(300)).is_empty());
        assert!(!client.auth_pending());
        let events = client.take_events();
        assert_eq!(events, vec![RadiusEvent::Timeout { identifier: id }]);
    }

    #[test]
    fn radius_client_accounting_start_stop() {
        let mut client = radius_client();
        let t0 = Instant::now();
        let id = client
            .accounting("steve", "00000001", acct_status::START, None, 0x0a000001, t0)
            .unwrap();
        let datagram = client.next_datagram().unwrap();
        assert_eq!(datagram.dst.port(), RADIUS_ACCT_PORT);
        let sent = radius_decode(&datagram.payload).unwrap();
        assert_eq!(sent.code, radius_code::ACCOUNTING_REQUEST);
        assert_eq!(
            sent.attr(radius_attr::ACCT_STATUS_TYPE).unwrap().as_u32(),
            Some(acct_status::START)
        );
        // Verify the Accounting-Request authenticator per RFC 2866.
        assert_eq!(
            sent.authenticator,
            radius_acct_request_authenticator(&sent, b"xyzzy546")
        );
        // Server answers Accounting-Response.
        let mut resp = RadiusPacket {
            code: radius_code::ACCOUNTING_RESPONSE,
            identifier: id,
            authenticator: [0; 16],
            attributes: vec![],
        };
        resp.authenticator =
            radius_response_authenticator(&resp, &sent.authenticator, b"xyzzy546");
        assert!(client.on_datagram(&radius_encode(&resp).unwrap(), t0));
        assert!(!client.acct_pending());
        let events = client.take_events();
        assert_eq!(events, vec![RadiusEvent::AccountingAck { identifier: id }]);
        // A Stop record carries Acct-Session-Time.
        let id2 = client
            .accounting(
                "steve",
                "00000001",
                acct_status::STOP,
                Some(3600),
                0x0a000001,
                t0,
            )
            .unwrap();
        let datagram = client.next_datagram().unwrap();
        let sent = radius_decode(&datagram.payload).unwrap();
        assert_eq!(sent.identifier, id2);
        assert_eq!(
            sent.attr(radius_attr::ACCT_SESSION_TIME).unwrap().as_u32(),
            Some(3600)
        );
    }

    // -- TACACS+ encode/decode --------------------------------------

    #[test]
    fn tacacs_header_round_trip() {
        let h = TacacsHeader {
            version: TACACS_VERSION,
            typ: tacacs_type::AUTHEN,
            seq_no: 1,
            flags: 0,
            session_id: 0x1234_5678,
            length: 42,
        };
        let bytes = tacacs_encode_header(&h);
        assert_eq!(bytes[0], 0xC0);
        assert_eq!(bytes[1], 1);
        assert_eq!(bytes[2], 1);
        assert_eq!(bytes[3], 0);
        assert_eq!(&bytes[4..8], &[0x12, 0x34, 0x56, 0x78]);
        assert_eq!(&bytes[8..12], &[0, 0, 0, 42]);
        assert_eq!(tacacs_decode_header(&bytes).unwrap(), h);
        assert!(tacacs_decode_header(&bytes[..11]).is_none());
    }

    #[test]
    fn tacacs_obfuscation_round_trip_and_pad_construction() {
        let secret = b"tacacs-secret";
        let session_id = 0xdead_beef;
        let body = b"hello tacacs+ world, this body is longer than 16 bytes";
        let obf = tacacs_obfuscate(secret, session_id, TACACS_VERSION, 1, body);
        assert_ne!(obf, body);
        assert_eq!(tacacs_deobfuscate(secret, session_id, TACACS_VERSION, 1, &obf), body);
        // First pad block = MD5(session-id || secret || version ||
        // seq), checked independently of the obfuscate function.
        let mut input = Vec::new();
        input.extend_from_slice(&session_id.to_be_bytes());
        input.extend_from_slice(secret);
        input.push(TACACS_VERSION);
        input.push(1);
        let pad = md5(&input);
        for i in 0..16 {
            assert_eq!(obf[i], body[i] ^ pad[i]);
        }
        // A different sequence number gives a different pad.
        let obf2 = tacacs_obfuscate(secret, session_id, TACACS_VERSION, 3, body);
        assert_ne!(obf, obf2);
    }

    #[test]
    fn tacacs_authen_start_body_vector_from_rfc8907() {
        // Fixed START body constructed from the RFC 8907 §6.1
        // field layout: action=1 LOGIN, priv=1, type=1 ASCII,
        // service=1 LOGIN, user "bob" (3), port "" (0), rem-addr
        // "" (0), data "" (0).
        let body: Vec<u8> = vec![1, 1, 1, 1, 3, 0, 0, 0, b'b', b'o', b'b'];
        let start = tacacs_decode_authen_start(&body).unwrap();
        assert_eq!(start.action, tacacs_action::LOGIN);
        assert_eq!(start.priv_lvl, 1);
        assert_eq!(start.authen_type, tacacs_authen_type::ASCII);
        assert_eq!(start.authen_service, tacacs_authen_service::LOGIN);
        assert_eq!(start.user, "bob");
        assert_eq!(tacacs_encode_authen_start(&start), body);
        // Truncated body is rejected.
        assert!(tacacs_decode_authen_start(&body[..7]).is_none());
        assert!(tacacs_decode_authen_start(&body[..10]).is_none());
    }

    #[test]
    fn tacacs_authen_reply_and_continue_round_trip() {
        let reply = TacacsAuthenReply {
            status: tacacs_reply::GETPASS,
            flags: 1,
            server_msg: "Password: ".to_string(),
            data: vec![],
        };
        let bytes = tacacs_encode_authen_reply(&reply);
        assert_eq!(bytes[0], tacacs_reply::GETPASS);
        assert_eq!(bytes[1], 1);
        assert_eq!(tacacs_decode_authen_reply(&bytes).unwrap(), reply);
        let cont = TacacsAuthenContinue {
            user_msg: "s3cret".to_string(),
            data: vec![],
            flags: 0,
        };
        let bytes = tacacs_encode_authen_continue(&cont);
        assert_eq!(tacacs_decode_authen_continue(&bytes).unwrap(), cont);
        assert!(tacacs_decode_authen_reply(&[5, 0, 0]).is_none());
    }

    #[test]
    fn tacacs_author_and_acct_round_trip() {
        let req = TacacsAuthorRequest {
            authen_method: tacacs_method::TACACSPLUS,
            priv_lvl: 15,
            authen_type: tacacs_authen_type::ASCII,
            authen_service: tacacs_authen_service::LOGIN,
            user: "admin".to_string(),
            port: String::new(),
            rem_addr: String::new(),
            args: vec![
                "service=shell".to_string(),
                "cmd=show".to_string(),
                "cmd-arg=ip".to_string(),
                "cmd-arg=route".to_string(),
            ],
        };
        let bytes = tacacs_encode_author_request(&req);
        assert_eq!(tacacs_decode_author_request(&bytes).unwrap(), req);
        let resp = TacacsAuthorResponse {
            status: tacacs_author_status::PASS_ADD,
            server_msg: String::new(),
            data: vec![],
            args: vec!["priv-lvl=15".to_string()],
        };
        let bytes = tacacs_encode_author_response(&resp);
        assert_eq!(tacacs_decode_author_response(&bytes).unwrap(), resp);
        let acct = TacacsAcctRequest {
            flags: tacacs_acct_flag::START,
            authen_method: tacacs_method::TACACSPLUS,
            priv_lvl: 15,
            authen_type: tacacs_authen_type::ASCII,
            authen_service: tacacs_authen_service::LOGIN,
            user: "admin".to_string(),
            port: String::new(),
            rem_addr: String::new(),
            args: vec!["service=shell".to_string(), "cmd=configure".to_string()],
        };
        let bytes = tacacs_encode_acct_request(&acct);
        assert_eq!(tacacs_decode_acct_request(&bytes).unwrap(), acct);
        let acct_resp = TacacsAcctResponse {
            server_msg: String::new(),
            data: vec![],
            status: tacacs_acct_status::SUCCESS,
        };
        let bytes = tacacs_encode_acct_response(&acct_resp);
        assert_eq!(tacacs_decode_acct_response(&bytes).unwrap(), acct_resp);
    }

    #[test]
    fn tacacs_packet_encode_decode_round_trip() {
        let secret = b"tacacs-secret";
        let start = TacacsAuthenStart {
            action: tacacs_action::LOGIN,
            priv_lvl: 1,
            authen_type: tacacs_authen_type::ASCII,
            authen_service: tacacs_authen_service::LOGIN,
            user: "bob".to_string(),
            port: String::new(),
            rem_addr: String::new(),
            data: vec![],
        };
        let body = tacacs_encode_authen_start(&start);
        let packet = tacacs_encode_packet(secret, tacacs_type::AUTHEN, 1, 0x1122_3344, &body, true);
        let (header, plain) = tacacs_decode_packet(secret, &packet).unwrap();
        assert_eq!(header.typ, tacacs_type::AUTHEN);
        assert_eq!(header.seq_no, 1);
        assert_eq!(header.session_id, 0x1122_3344);
        assert_eq!(header.length as usize, body.len());
        assert_eq!(plain, body);
        assert_eq!(tacacs_decode_authen_start(&plain).unwrap(), start);
        // Unencrypted packets decode too.
        let packet = tacacs_encode_packet(secret, tacacs_type::AUTHEN, 1, 0x1122_3344, &body, false);
        let (_, plain) = tacacs_decode_packet(secret, &packet).unwrap();
        assert_eq!(plain, body);
        // Truncated packet is rejected.
        assert!(tacacs_decode_packet(secret, &packet[..20]).is_none());
    }

    // -- TACACS+ client exchange ------------------------------------

    #[test]
    fn tacacs_client_auth_exchange_getpass_then_pass() {
        let mut client = TacacsClient::new(server(TACACS_PORT), b"tacacs-secret");
        assert!(client.start_auth("bob"));
        // The client queued a START packet (seq 1, encrypted).
        let start_bytes = client.take_bytes();
        assert!(!start_bytes.is_empty());
        let (header, body) = tacacs_decode_packet(b"tacacs-secret", &start_bytes).unwrap();
        assert_eq!(header.typ, tacacs_type::AUTHEN);
        assert_eq!(header.seq_no, 1);
        let start = tacacs_decode_authen_start(&body).unwrap();
        assert_eq!(start.user, "bob");
        assert_eq!(start.action, tacacs_action::LOGIN);
        let session_id = header.session_id;
        // Server replies GETPASS (seq 2, same session).
        let reply = TacacsAuthenReply {
            status: tacacs_reply::GETPASS,
            flags: 1,
            server_msg: "Password: ".to_string(),
            data: vec![],
        };
        let reply_bytes = tacacs_encode_packet(
            b"tacacs-secret",
            tacacs_type::AUTHEN,
            2,
            session_id,
            &tacacs_encode_authen_reply(&reply),
            true,
        );
        let events = client.on_bytes(&reply_bytes);
        assert_eq!(
            events,
            vec![TacacsEvent::NeedsPassword {
                message: "Password: ".to_string()
            }]
        );
        assert_eq!(client.auth_state, TacacsAuthState::WaitingPassword);
        // Client answers with the password (CONTINUE, seq 3).
        assert!(client.continue_auth("s3cret"));
        let cont_bytes = client.take_bytes();
        let (header, body) = tacacs_decode_packet(b"tacacs-secret", &cont_bytes).unwrap();
        assert_eq!(header.seq_no, 3);
        let cont = tacacs_decode_authen_continue(&body).unwrap();
        assert_eq!(cont.user_msg, "s3cret");
        // Server replies PASS (seq 4).
        let pass = TacacsAuthenReply {
            status: tacacs_reply::PASS,
            flags: 0,
            server_msg: String::new(),
            data: vec![],
        };
        let pass_bytes = tacacs_encode_packet(
            b"tacacs-secret",
            tacacs_type::AUTHEN,
            4,
            session_id,
            &tacacs_encode_authen_reply(&pass),
            true,
        );
        let events = client.on_bytes(&pass_bytes);
        assert_eq!(events, vec![TacacsEvent::AuthPassed]);
        assert_eq!(client.auth_state, TacacsAuthState::Done(true));
    }

    #[test]
    fn tacacs_client_auth_fail_and_wrong_session_dropped() {
        let mut client = TacacsClient::new(server(TACACS_PORT), b"tacacs-secret");
        assert!(client.start_auth("bob"));
        let start_bytes = client.take_bytes();
        let (header, _) = tacacs_decode_packet(b"tacacs-secret", &start_bytes).unwrap();
        let session_id = header.session_id;
        // A packet for a different session is dropped.
        let reply = TacacsAuthenReply {
            status: tacacs_reply::PASS,
            flags: 0,
            server_msg: String::new(),
            data: vec![],
        };
        let wrong = tacacs_encode_packet(
            b"tacacs-secret",
            tacacs_type::AUTHEN,
            2,
            session_id.wrapping_add(1),
            &tacacs_encode_authen_reply(&reply),
            true,
        );
        let events = client.on_bytes(&wrong);
        assert_eq!(events, vec![TacacsEvent::DroppedPacket]);
        assert_eq!(client.auth_state, TacacsAuthState::WaitingReply);
        // A FAIL reply for the right session ends the exchange.
        let fail = TacacsAuthenReply {
            status: tacacs_reply::FAIL,
            flags: 0,
            server_msg: "Authentication failed".to_string(),
            data: vec![],
        };
        let fail_bytes = tacacs_encode_packet(
            b"tacacs-secret",
            tacacs_type::AUTHEN,
            2,
            session_id,
            &tacacs_encode_authen_reply(&fail),
            true,
        );
        let events = client.on_bytes(&fail_bytes);
        assert_eq!(
            events,
            vec![TacacsEvent::AuthFailed {
                message: Some("Authentication failed".to_string())
            }]
        );
        assert_eq!(client.auth_state, TacacsAuthState::Done(false));
    }

    #[test]
    fn tacacs_client_author_exchange() {
        let mut client = TacacsClient::new(server(TACACS_PORT), b"tacacs-secret");
        assert!(client.authorize_request("admin", 15, "show ip route"));
        let req_bytes = client.take_bytes();
        let (header, body) = tacacs_decode_packet(b"tacacs-secret", &req_bytes).unwrap();
        assert_eq!(header.typ, tacacs_type::AUTHOR);
        assert_eq!(header.seq_no, 1);
        let req = tacacs_decode_author_request(&body).unwrap();
        assert_eq!(req.user, "admin");
        assert_eq!(req.priv_lvl, 15);
        assert_eq!(
            req.args,
            vec![
                "service=shell".to_string(),
                "cmd=show".to_string(),
                "cmd-arg=ip".to_string(),
                "cmd-arg=route".to_string(),
            ]
        );
        // Server replies PASS_ADD.
        let resp = TacacsAuthorResponse {
            status: tacacs_author_status::PASS_ADD,
            server_msg: String::new(),
            data: vec![],
            args: vec!["priv-lvl=15".to_string()],
        };
        let resp_bytes = tacacs_encode_packet(
            b"tacacs-secret",
            tacacs_type::AUTHOR,
            2,
            header.session_id,
            &tacacs_encode_author_response(&resp),
            true,
        );
        let events = client.on_bytes(&resp_bytes);
        assert_eq!(
            events,
            vec![TacacsEvent::AuthorPassed {
                args: vec!["priv-lvl=15".to_string()]
            }]
        );
    }

    #[test]
    fn tacacs_client_partial_packet_buffered() {
        let mut client = TacacsClient::new(server(TACACS_PORT), b"tacacs-secret");
        assert!(client.start_auth("bob"));
        let start_bytes = client.take_bytes();
        let (header, _) = tacacs_decode_packet(b"tacacs-secret", &start_bytes).unwrap();
        let reply = TacacsAuthenReply {
            status: tacacs_reply::PASS,
            flags: 0,
            server_msg: String::new(),
            data: vec![],
        };
        let reply_bytes = tacacs_encode_packet(
            b"tacacs-secret",
            tacacs_type::AUTHEN,
            2,
            header.session_id,
            &tacacs_encode_authen_reply(&reply),
            true,
        );
        // Feed the reply in two halves: nothing happens until the
        // second half completes the packet.
        let half = reply_bytes.len() / 2;
        assert!(client.on_bytes(&reply_bytes[..half]).is_empty());
        let events = client.on_bytes(&reply_bytes[half..]);
        assert_eq!(events, vec![TacacsEvent::AuthPassed]);
    }

    // -- Command authorisation --------------------------------------

    #[test]
    fn command_authz_allow_deny_and_fail_closed() {
        let mut authz = CommandAuthz::new();
        // No rules at all: everything denied (fail closed).
        assert!(!authz.authorize("bob", 15, "show ip route"));
        authz.add_rule(AuthzRule::new(1, "show ", true));
        authz.add_rule(AuthzRule::new(15, "configure", true));
        authz.add_rule(AuthzRule::new(15, "reload", false));
        // Privilege 1 can show, not configure.
        assert!(authz.authorize("bob", 1, "show ip route"));
        assert!(!authz.authorize("bob", 1, "configure terminal"));
        // Privilege 15 can configure…
        assert!(authz.authorize("admin", 15, "configure terminal"));
        // …but reload is explicitly denied even at 15.
        assert!(!authz.authorize("admin", 15, "reload"));
        // First matching rule wins: "show running-config" matches
        // "show ", not a later rule.
        assert!(authz.authorize("bob", 1, "show running-config"));
        // No rule matches: denied.
        assert!(!authz.authorize("admin", 15, "ping 10.0.0.1"));
    }

    #[test]
    fn aaa_state_accounting_records_and_fallback_authz() {
        let mut aaa = AaaState::new(
            server(RADIUS_AUTH_PORT),
            b"radius-secret",
            server(TACACS_PORT),
            b"tacacs-secret",
        );
        let t0 = Instant::now();
        aaa.authz.add_rule(AuthzRule::new(1, "show ", true));
        assert!(aaa.authorize("bob", 1, "show ip route"));
        assert!(!aaa.authorize("bob", 1, "configure terminal"));
        // Accounting start/stop/ack records.
        let idx = aaa.accounting_start("bob", "00000001", "radius", t0);
        assert!(aaa.accounting_stop(idx, t0 + std::time::Duration::from_secs(3600)));
        assert!(aaa.accounting_acknowledge(idx));
        let rec = &aaa.accounting[idx];
        assert!(rec.stopped.is_some());
        assert!(rec.acknowledged);
        assert!(!aaa.accounting_stop(99, t0));
        // Secrets never appear in show/save output.
        let show = aaa.show_lines().join("\n");
        assert!(!show.contains("radius-secret"));
        assert!(!show.contains("tacacs-secret"));
        let save = aaa.save_lines().join("\n");
        assert!(!save.contains("radius-secret"));
        assert!(save.contains("aaa new-model"));
    }
}
