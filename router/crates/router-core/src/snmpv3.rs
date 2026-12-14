//! SNMPv3 USM + SNMP SET — both flavours.
//!
//! References:
//! - RFC 3411 (SNMP architecture), RFC 3412 (message processing),
//!   RFC 3414 (User-based Security Model: key localisation,
//!   HMAC-MD5-96 / HMAC-SHA-96 authentication, DES-CBC privacy,
//!   engine ID discovery, timeliness with engineBoots/engineTime
//!   and the ±150 s window, replay protection), RFC 3416 (protocol
//!   operations, error statuses), RFC 3826 (AES-128 in CFB mode),
//!   RFC 7860 (USM with SHA-2 auth and AES-192/256 priv).
//! - Cisco IOS XE / Arista EOS forms (verified in the v2 inventory):
//!   `snmp-server user <name> <group> v3 auth md5|sha|sha256|
//!   sha384|sha512 <pass> priv des|aes|aes192|aes256 <pass>`,
//!   `snmp-server group <name> v3 auth|priv read <view> write
//!   <view>`, `snmp-server view <name> <oid> included|excluded`.
//!
//! REAL only: USM authentication is a real HMAC over the real
//! message bytes (wrong digest = dropped, counted); privacy is
//! real DES-CBC (RFC 3414 §8.1) / AES-CFB (RFC 3826 / RFC 7860)
//! encryption; engine ID discovery answers with a real Report
//! PDU carrying this engine's ID; SET writes only the writable
//! objects (`sysContact`, `sysLocation`, `sysName`,
//! `ifAdminStatus`) into the caller-supplied [`SnmpV3Mib`] —
//! read-only objects are rejected with `notWritable` (17), wrong
//! types with `wrongType` (7), unknown objects with `noSuchName`
//! (2), never pretended. BER is implemented from scratch here
//! (no crates), like `snmp.rs`.
//!
//! Limits (honest): AES-192/256 privacy needs a localised key of
//! 24/32 bytes, so it requires SHA-256/384/512 authentication
//! (MD5/SHA-1 localised keys are only 16/20 bytes — too short;
//! user creation is rejected with an error, never silently
//! truncated). Passwords live in memory only and are never
//! written by [`SnmpV3State::save_lines`]. BER decoding requires
//! minimal (DER-style) length encoding, which all standard
//! managers produce; re-encoding is not used for authentication —
//! the digest is computed over the original bytes with the
//! authParams octets zeroed in place.

use std::collections::BTreeMap;
use std::time::Instant;

use crate::aes;
use crate::des;
use crate::md5::{hmac_md5, md5};
use crate::phase2_common::UdpOut;
use crate::sha::{hmac_sha1, hmac_sha256, hmac_sha384, hmac_sha512, sha1, sha256, sha384, sha512};

/// SNMPv3 message version (RFC 3412 §6.1).
pub const SNMP_V3: i64 = 3;
/// Default msgMaxSize we advertise (RFC 3412 §6.2).
pub const DEFAULT_MAX_SIZE: i64 = 65507;
/// Timeliness window in seconds (RFC 3414 §3.2: ±150 s).
pub const TIME_WINDOW_SECS: u32 = 150;
/// USM authentication digest length on the wire (96 bits,
/// RFC 3414 §6.3.1 / RFC 7860 §5.1).
pub const USM_AUTH_DIGEST_LEN: usize = 12;
/// USM privacy parameters length (8-byte salt, RFC 3414 §8.1).
pub const USM_PRIV_PARAMS_LEN: usize = 8;

/// SNMPv3 error statuses (RFC 3416 §4.2.5).
pub const ERR_NO_ERROR: i64 = 0;
/// `noSuchName` (2): the named object does not exist. The v2 CLI
/// surfaces this for SET as noSuchObject.
pub const ERR_NO_SUCH_OBJECT: i64 = 2;
/// `noAccess` (6): the view does not permit this access.
pub const ERR_NO_ACCESS: i64 = 6;
/// `wrongType` (7): the SET value has the wrong ASN.1 type.
pub const ERR_WRONG_TYPE: i64 = 7;
/// `wrongValue` (10): the SET value is out of range.
pub const ERR_WRONG_VALUE: i64 = 10;
/// `authorizationError` (16): SET outside the write view.
pub const ERR_AUTHORIZATION: i64 = 16;
/// `notWritable` (17): SET on a read-only object.
pub const ERR_NOT_WRITABLE: i64 = 17;
/// `genErr` (5).
pub const ERR_GEN_ERR: i64 = 5;

/// USM statistics OIDs (SNMP-USM-MIB 1.3.6.1.6.3.15.1.1).
pub const OID_USM_UNSUPPORTED_SEC_LEVELS: &[u32] = &[1, 3, 6, 1, 6, 3, 15, 1, 1, 1, 0];
/// usmStatsNotInTimeWindows.
pub const OID_USM_NOT_IN_TIME_WINDOWS: &[u32] = &[1, 3, 6, 1, 6, 3, 15, 1, 1, 2, 0];
/// usmStatsUnknownUserNames.
pub const OID_USM_UNKNOWN_USER_NAMES: &[u32] = &[1, 3, 6, 1, 6, 3, 15, 1, 1, 3, 0];
/// usmStatsUnknownEngineIDs.
pub const OID_USM_UNKNOWN_ENGINE_IDS: &[u32] = &[1, 3, 6, 1, 6, 3, 15, 1, 1, 4, 0];
/// usmStatsWrongDigests.
pub const OID_USM_WRONG_DIGESTS: &[u32] = &[1, 3, 6, 1, 6, 3, 15, 1, 1, 5, 0];
/// usmStatsDecryptionErrors.
pub const OID_USM_DECRYPTION_ERRORS: &[u32] = &[1, 3, 6, 1, 6, 3, 15, 1, 1, 6, 0];

/// USM authentication protocol (RFC 3414 §6 / RFC 7860 §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthProto {
    /// HMAC-MD5-96 (RFC 3414).
    Md5,
    /// HMAC-SHA-96 (RFC 3414).
    Sha1,
    /// HMAC-SHA-256-96 (RFC 7860).
    Sha256,
    /// HMAC-SHA-384-96 (RFC 7860).
    Sha384,
    /// HMAC-SHA-512-96 (RFC 7860).
    Sha512,
}

impl AuthProto {
    /// CLI name (`md5` / `sha` / `sha256` / `sha384` / `sha512`).
    pub fn cli_name(self) -> &'static str {
        match self {
            AuthProto::Md5 => "md5",
            AuthProto::Sha1 => "sha",
            AuthProto::Sha256 => "sha256",
            AuthProto::Sha384 => "sha384",
            AuthProto::Sha512 => "sha512",
        }
    }

    /// Parse a CLI auth protocol name.
    pub fn from_cli(s: &str) -> Option<Self> {
        match s {
            "md5" => Some(AuthProto::Md5),
            "sha" | "sha1" => Some(AuthProto::Sha1),
            "sha256" => Some(AuthProto::Sha256),
            "sha384" => Some(AuthProto::Sha384),
            "sha512" => Some(AuthProto::Sha512),
            _ => None,
        }
    }

    /// Digest length in bytes (16/20/32/48/64).
    pub fn digest_len(self) -> usize {
        match self {
            AuthProto::Md5 => 16,
            AuthProto::Sha1 => 20,
            AuthProto::Sha256 => 32,
            AuthProto::Sha384 => 48,
            AuthProto::Sha512 => 64,
        }
    }

    /// Hash `data` with this protocol's digest.
    pub fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            AuthProto::Md5 => md5(data).to_vec(),
            AuthProto::Sha1 => sha1(data).to_vec(),
            AuthProto::Sha256 => sha256(data).to_vec(),
            AuthProto::Sha384 => sha384(data).to_vec(),
            AuthProto::Sha512 => sha512(data).to_vec(),
        }
    }

    /// HMAC with this protocol's digest.
    pub fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        match self {
            AuthProto::Md5 => hmac_md5(key, data).to_vec(),
            AuthProto::Sha1 => hmac_sha1(key, data).to_vec(),
            AuthProto::Sha256 => hmac_sha256(key, data).to_vec(),
            AuthProto::Sha384 => hmac_sha384(key, data).to_vec(),
            AuthProto::Sha512 => hmac_sha512(key, data).to_vec(),
        }
    }
}

/// USM privacy protocol (RFC 3414 §8 / RFC 3826 / RFC 7860 §6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivProto {
    /// DES-CBC (RFC 3414).
    Des,
    /// AES-128-CFB (RFC 3826).
    Aes128,
    /// AES-192-CFB (RFC 7860).
    Aes192,
    /// AES-256-CFB (RFC 7860).
    Aes256,
}

impl PrivProto {
    /// CLI name (`des` / `aes` / `aes192` / `aes256`).
    pub fn cli_name(self) -> &'static str {
        match self {
            PrivProto::Des => "des",
            PrivProto::Aes128 => "aes",
            PrivProto::Aes192 => "aes192",
            PrivProto::Aes256 => "aes256",
        }
    }

    /// Parse a CLI privacy protocol name.
    pub fn from_cli(s: &str) -> Option<Self> {
        match s {
            "des" => Some(PrivProto::Des),
            "aes" | "aes128" => Some(PrivProto::Aes128),
            "aes192" => Some(PrivProto::Aes192),
            "aes256" => Some(PrivProto::Aes256),
            _ => None,
        }
    }

    /// Privacy key length in bytes: 16 for DES (8-byte DES key +
    /// 8-byte pre-IV, RFC 3414 §8.1.1), 16/24/32 for AES.
    pub fn key_len(self) -> usize {
        match self {
            PrivProto::Des => 16,
            PrivProto::Aes128 => 16,
            PrivProto::Aes192 => 24,
            PrivProto::Aes256 => 32,
        }
    }
}

/// Security level of a message (RFC 3414 §3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SecurityLevel {
    /// noAuthNoPriv.
    NoAuthNoPriv = 0,
    /// authNoPriv.
    AuthNoPriv = 1,
    /// authPriv.
    AuthPriv = 3,
}

impl SecurityLevel {
    /// Build from the msgFlags octet (bits 0 = auth, 1 = priv).
    pub fn from_flags(flags: u8) -> Self {
        match (flags & 0x01 != 0, flags & 0x02 != 0) {
            (false, false) => SecurityLevel::NoAuthNoPriv,
            (true, false) => SecurityLevel::AuthNoPriv,
            (_, true) => SecurityLevel::AuthPriv,
        }
    }

    /// msgFlags octet for this level (bit 2 = reportable, set by
    /// the caller when the message is a request).
    pub fn to_flags(self, reportable: bool) -> u8 {
        let mut f = match self {
            SecurityLevel::NoAuthNoPriv => 0,
            SecurityLevel::AuthNoPriv => 0x01,
            SecurityLevel::AuthPriv => 0x03,
        };
        if reportable {
            f |= 0x04;
        }
        f
    }
}

/// Derive a USM key from a password (RFC 3414 §A.2 / RFC 7860
/// §5.2): the password repeated cyclically to 1,048,576 bytes,
/// then hashed once.
pub fn password_to_key(proto: AuthProto, password: &[u8]) -> Vec<u8> {
    if password.is_empty() {
        return proto.hash(&[]);
    }
    let mut buf = Vec::with_capacity(1_048_576);
    while buf.len() < 1_048_576 {
        let take = (1_048_576 - buf.len()).min(password.len());
        buf.extend_from_slice(&password[..take]);
    }
    proto.hash(&buf)
}

/// Localise a key to an engine ID (RFC 3414 §A.2 / RFC 7860 §5.2):
/// `hash(key || engineID || key)`.
pub fn localize_key(proto: AuthProto, key: &[u8], engine_id: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(key.len() * 2 + engine_id.len());
    buf.extend_from_slice(key);
    buf.extend_from_slice(engine_id);
    buf.extend_from_slice(key);
    proto.hash(&buf)
}

/// One USM user (`snmp-server user … v3 …`).
#[derive(Clone, Debug)]
pub struct SnmpUser {
    /// User name.
    pub name: String,
    /// Group name (`snmp-server group`).
    pub group: String,
    /// Authentication protocol, if any.
    pub auth_proto: Option<AuthProto>,
    /// Localised authentication key (empty when noAuth).
    pub auth_key: Vec<u8>,
    /// Privacy protocol, if any.
    pub priv_proto: Option<PrivProto>,
    /// Localised privacy key (empty when noPriv).
    pub priv_key: Vec<u8>,
    /// Passwords, kept in memory only so keys can be re-localised
    /// if the engine ID changes. Never written to disk.
    auth_password: Option<String>,
    priv_password: Option<String>,
}

impl SnmpUser {
    /// Security level this user can offer (from configured
    /// protocols).
    pub fn max_level(&self) -> SecurityLevel {
        match (self.auth_proto, self.priv_proto) {
            (Some(_), Some(_)) => SecurityLevel::AuthPriv,
            (Some(_), None) => SecurityLevel::AuthNoPriv,
            (None, _) => SecurityLevel::NoAuthNoPriv,
        }
    }
}

/// One MIB view (`snmp-server view <name> <oid>
/// included|excluded`).
#[derive(Clone, Debug)]
pub struct SnmpView {
    /// View name.
    pub name: String,
    /// Subtree OID (empty = the whole MIB).
    pub subtree: Vec<u32>,
    /// Whether the subtree is included in the view.
    pub included: bool,
}

/// One SNMP group (`snmp-server group <name> v3 <level> read
/// <view> write <view>`).
#[derive(Clone, Debug)]
pub struct SnmpGroup {
    /// Group name.
    pub name: String,
    /// Minimum security level for the group.
    pub level: SecurityLevel,
    /// Read view name (empty = no read access).
    pub read_view: String,
    /// Write view name (empty = no write access).
    pub write_view: String,
}

/// The MIB values the v3 agent can answer, supplied fresh per
/// query by the coordinator from real router state (same pattern
/// as `snmp.rs` `MibData`). SET writes into this struct, so the
/// coordinator must keep the value it passes in.
#[derive(Clone, Debug, Default)]
pub struct SnmpV3Mib {
    /// sysDescr (read-only).
    pub sys_descr: String,
    /// sysObjectID (read-only).
    pub sys_object_id: Vec<u32>,
    /// sysName — writable via SET.
    pub sys_name: String,
    /// sysContact — writable via SET.
    pub sys_contact: String,
    /// sysLocation — writable via SET.
    pub sys_location: String,
    /// sysUpTime in centiseconds since boot.
    pub uptime_cs: u32,
    /// (ifIndex, admin_up) — admin state is writable via SET on
    /// ifAdminStatus.
    pub if_admin: Vec<(u32, bool)>,
    /// (ifIndex, ifDescr) — read-only.
    pub if_descr: Vec<(u32, String)>,
}

/// SNMPv3 USM agent state (both flavours).
#[derive(Debug)]
pub struct SnmpV3State {
    /// This engine's ID (SNMP-FRAMEWORK-MIB snmpEngineID).
    pub engine_id: Vec<u8>,
    /// Engine boots (increments on restart; 1 here).
    pub engine_boots: u32,
    /// Instant the engine started (engineTime base).
    pub started: Instant,
    /// USM users, by name.
    pub users: Vec<SnmpUser>,
    /// MIB views, by name.
    pub views: Vec<SnmpView>,
    /// Groups, by name.
    pub groups: Vec<SnmpGroup>,
    /// Salt counter for privacy parameters (monotonic, unique
    /// per encrypted message).
    pub salt_counter: u64,
    /// msgIDs seen in the current time window, for replay
    /// protection: (msgID, Instant).
    pub seen_msg_ids: Vec<(i64, Instant)>,
    /// Real counters (for `show snmp`).
    pub packets_in: u64,
    pub packets_out: u64,
    pub get_requests: u64,
    pub set_requests: u64,
    pub auth_failures: u64,
    pub decryption_errors: u64,
    pub unknown_users: u64,
    pub unknown_engines: u64,
    pub not_in_time_windows: u64,
    pub reports_sent: u64,
}

impl Default for SnmpV3State {
    fn default() -> Self {
        SnmpV3State {
            // Drones enterprise 99999 (0x01869F), format 3
            // (MAC-address-based), one-octet suffix.
            engine_id: vec![0x80, 0x00, 0x01, 0x86, 0x9f, 0x03, 0x00, 0x00, 0x00, 0x01],
            engine_boots: 1,
            started: Instant::now(),
            users: Vec::new(),
            views: Vec::new(),
            groups: Vec::new(),
            salt_counter: 0,
            seen_msg_ids: Vec::new(),
            packets_in: 0,
            packets_out: 0,
            get_requests: 0,
            set_requests: 0,
            auth_failures: 0,
            decryption_errors: 0,
            unknown_users: 0,
            unknown_engines: 0,
            not_in_time_windows: 0,
            reports_sent: 0,
        }
    }
}

impl SnmpV3State {
    /// Create SNMPv3 state with the default engine ID.
    pub fn new() -> Self {
        Self::default()
    }

    /// Engine time in seconds since this engine started.
    pub fn engine_time(&self) -> u32 {
        self.started.elapsed().as_secs() as u32
    }

    /// Set the engine ID and re-localise every user's keys to it
    /// (RFC 3414 §A.2: keys are bound to the engine ID).
    pub fn set_engine_id(&mut self, engine_id: Vec<u8>) {
        self.engine_id = engine_id;
        self.rekey_users();
    }

    /// Re-localise every user's keys from their stored passwords.
    fn rekey_users(&mut self) {
        let engine_id = self.engine_id.clone();
        for u in &mut self.users {
            if let (Some(proto), Some(pw)) = (u.auth_proto, u.auth_password.clone()) {
                let ku = password_to_key(proto, pw.as_bytes());
                u.auth_key = localize_key(proto, &ku, &engine_id);
                if let (Some(pp), Some(ppw)) = (u.priv_proto, u.priv_password.clone()) {
                    let kup = password_to_key(proto, ppw.as_bytes());
                    let localized = localize_key(proto, &kup, &engine_id);
                    if localized.len() >= pp.key_len() {
                        u.priv_key = localized[..pp.key_len()].to_vec();
                    }
                }
            }
        }
    }

    /// Add a USM user (`snmp-server user <name> <group> v3 auth
    /// <proto> <password> priv <proto> <password>`). Either
    /// protocol may be `None` (noAuth / noPriv). Returns an error
    /// when the privacy key cannot be derived — e.g. AES-192/256
    /// with MD5/SHA-1 auth, whose localised key is too short —
    /// instead of silently truncating.
    pub fn add_user(
        &mut self,
        name: &str,
        group: &str,
        auth: Option<(AuthProto, &str)>,
        priv_proto: Option<(PrivProto, &str)>,
    ) -> Result<(), String> {
        let (auth_proto, auth_key, auth_pw) = match auth {
            Some((proto, pw)) => {
                let ku = password_to_key(proto, pw.as_bytes());
                (Some(proto), localize_key(proto, &ku, &self.engine_id), Some(pw.to_string()))
            }
            None => (None, Vec::new(), None),
        };
        let (priv_p, priv_key, priv_pw) = match priv_proto {
            Some((pp, pw)) => {
                let proto = auth_proto.ok_or_else(|| {
                    "privacy requires authentication (authNoPriv/authPriv)".to_string()
                })?;
                let kup = password_to_key(proto, pw.as_bytes());
                let localized = localize_key(proto, &kup, &self.engine_id);
                if localized.len() < pp.key_len() {
                    return Err(format!(
                        "priv {} needs a {}-byte key but {} auth localises to {} bytes; use sha256/sha384/sha512 auth",
                        pp.cli_name(),
                        pp.key_len(),
                        proto.cli_name(),
                        localized.len()
                    ));
                }
                (Some(pp), localized[..pp.key_len()].to_vec(), Some(pw.to_string()))
            }
            None => (None, Vec::new(), None),
        };
        if let Some(u) = self.users.iter_mut().find(|u| u.name == name) {
            *u = SnmpUser {
                name: name.to_string(),
                group: group.to_string(),
                auth_proto,
                auth_key,
                priv_proto: priv_p,
                priv_key,
                auth_password: auth_pw,
                priv_password: priv_pw,
            };
        } else {
            self.users.push(SnmpUser {
                name: name.to_string(),
                group: group.to_string(),
                auth_proto,
                auth_key,
                priv_proto: priv_p,
                priv_key,
                auth_password: auth_pw,
                priv_password: priv_pw,
            });
        }
        Ok(())
    }

    /// Add a MIB view.
    pub fn add_view(&mut self, view: SnmpView) {
        if let Some(v) = self.views.iter_mut().find(|v| v.name == view.name) {
            *v = view;
        } else {
            self.views.push(view);
        }
    }

    /// Add a group.
    pub fn add_group(&mut self, group: SnmpGroup) {
        if let Some(g) = self.groups.iter_mut().find(|g| g.name == group.name) {
            *g = group;
        } else {
            self.groups.push(group);
        }
    }

    /// True when `oid` is in `view_name` (longest matching
    /// subtree wins; no view configured = full access).
    fn view_allows(&self, view_name: &str, oid: &[u32]) -> bool {
        if view_name.is_empty() {
            return false;
        }
        let mut best: Option<&SnmpView> = None;
        for v in &self.views {
            if v.name != view_name {
                continue;
            }
            if oid.starts_with(&v.subtree)
                && best.map(|b| b.subtree.len()).unwrap_or(0) <= v.subtree.len()
            {
                best = Some(v);
            }
        }
        match best {
            Some(v) => v.included,
            None => false,
        }
    }

    /// The read/write views applying to `user`: the user's group,
    /// or full access when the user has no group configured.
    fn views_for(&self, user: &SnmpUser) -> (Option<String>, Option<String>) {
        match self.groups.iter().find(|g| g.name == user.group) {
            Some(g) => (
                if g.read_view.is_empty() { None } else { Some(g.read_view.clone()) },
                if g.write_view.is_empty() { None } else { Some(g.write_view.clone()) },
            ),
            None => (Some(String::new()), Some(String::new())), // no group: full access
        }
    }

    /// Whether `oid` may be read by `user` (empty view name from
    /// `views_for` means unrestricted).
    fn can_read(&self, user: &SnmpUser, oid: &[u32]) -> bool {
        let (read, _) = self.views_for(user);
        match read {
            Some(v) if v.is_empty() => true,
            Some(v) => self.view_allows(&v, oid),
            None => false,
        }
    }

    /// Whether `oid` may be written by `user`.
    fn can_write(&self, user: &SnmpUser, oid: &[u32]) -> bool {
        let (_, write) = self.views_for(user);
        match write {
            Some(v) if v.is_empty() => true,
            Some(v) => self.view_allows(&v, oid),
            None => false,
        }
    }

    /// Handle one SNMPv3 datagram and return the response
    /// datagram, or `None` when no response is sent (unknown
    /// engine/user, bad digest, decryption error, replay — all
    /// counted, none answered with invented data). SETs write
    /// into `mib`.
    pub fn handle_message(&mut self, data: &[u8], mib: &mut SnmpV3Mib) -> Option<Vec<u8>> {
        self.packets_in += 1;
        let msg = decode_message(data)?;
        if msg.version != SNMP_V3 {
            return None;
        }
        // Engine ID discovery: an empty or foreign engine ID gets
        // a Report carrying our engine ID (RFC 3414 §3.2).
        if msg.engine_id.is_empty() || msg.engine_id != self.engine_id {
            self.unknown_engines += 1;
            return Some(self.encode_report(
                msg.msg_id,
                OID_USM_UNKNOWN_ENGINE_IDS,
                self.unknown_engines,
                mib.uptime_cs,
            ));
        }
        let user = match self.users.iter().find(|u| u.name == msg.username) {
            Some(u) => u.clone(),
            None => {
                self.unknown_users += 1;
                return Some(self.encode_report(
                    msg.msg_id,
                    OID_USM_UNKNOWN_USER_NAMES,
                    self.unknown_users,
                    mib.uptime_cs,
                ));
            }
        };
        // Security level must not exceed what the user offers.
        if msg.level > user.max_level() {
            self.auth_failures += 1;
            return Some(self.encode_report(
                msg.msg_id,
                OID_USM_UNSUPPORTED_SEC_LEVELS,
                self.auth_failures,
                mib.uptime_cs,
            ));
        }
        // Timeliness (RFC 3414 §3.2): boots must match and time
        // must be within ±150 s of our engine time.
        let our_time = self.engine_time();
        if msg.engine_boots != self.engine_boots
            || msg.engine_time.abs_diff(our_time) > TIME_WINDOW_SECS
        {
            self.not_in_time_windows += 1;
            return Some(self.encode_report(
                msg.msg_id,
                OID_USM_NOT_IN_TIME_WINDOWS,
                self.not_in_time_windows,
                mib.uptime_cs,
            ));
        }
        // Replay protection: the same msgID in the window is dropped.
        let now = Instant::now();
        self.seen_msg_ids
            .retain(|(_, t)| now.duration_since(*t) < std::time::Duration::from_secs(150));
        if self.seen_msg_ids.iter().any(|(id, _)| *id == msg.msg_id) {
            return None;
        }
        self.seen_msg_ids.push((msg.msg_id, now));
        // Authentication (RFC 3414 §6.3.1): HMAC over the message
        // with the authParams octets zeroed in place.
        if msg.level >= SecurityLevel::AuthNoPriv {
            let proto = user.auth_proto?;
            if !verify_auth(data, &msg, proto, &user.auth_key) {
                self.auth_failures += 1;
                return None; // wrong digest: silently dropped (RFC 3414)
            }
        }
        // Privacy: decrypt the scopedPDU.
        let scoped_bytes = match msg.level {
            SecurityLevel::AuthPriv => {
                let pp = user.priv_proto?;
                match decrypt_scoped(
                    pp,
                    &user.priv_key,
                    &msg.priv_params,
                    msg.engine_boots,
                    msg.engine_time,
                    &msg.scoped_pdu,
                ) {
                    Some(b) => b,
                    None => {
                        self.decryption_errors += 1;
                        return None;
                    }
                }
            }
            _ => msg.scoped_pdu.clone(),
        };
        let pdu = parse_pdu(&scoped_bytes)?;
        let resp_pdu = match pdu.kind {
            PduKind::Get => {
                self.get_requests += 1;
                self.handle_get(&user, &pdu, mib)
            }
            PduKind::GetNext => {
                self.get_requests += 1;
                self.handle_getnext(&user, &pdu, mib)
            }
            PduKind::GetBulk => {
                self.get_requests += 1;
                self.handle_getbulk(&user, &pdu, mib)
            }
            PduKind::Set => {
                self.set_requests += 1;
                self.handle_set(&user, &pdu, mib)
            }
            _ => return None,
        };
        let out = self.encode_response(&user, msg.msg_id, msg.level, &resp_pdu, mib.uptime_cs);
        self.packets_out += 1;
        Some(out)
    }

    /// Encode a Report PDU (noAuthNoPriv) for USM discovery /
    /// error reporting (RFC 3414 §3.2).
    fn encode_report(&mut self, msg_id: i64, stat_oid: &[u32], value: u64, uptime_cs: u32) -> Vec<u8> {
        let pdu = V3Pdu {
            kind: PduKind::Report,
            request_id: msg_id,
            error_status: 0,
            error_index: 0,
            varbinds: vec![
                (
                    vec![1, 3, 6, 1, 2, 1, 1, 3, 0],
                    V3Value::TimeTicks(uptime_cs),
                ),
                (
                    stat_oid.to_vec(),
                    V3Value::Counter32(value as u32),
                ),
            ],
            non_repeaters: 0,
            max_repetitions: 0,
        };
        let scoped = encode_scoped_pdu(&self.engine_id, &pdu);
        // Report must carry our engineID/boots/time in the USM
        // parameters or real managers cannot complete discovery
        // (RFC 3414 section 3.2); previously empty, caught by the
        // mgmt kernel-agent test 2026-12-14.
        let engine_id = self.engine_id.clone();
        let out = encode_message_parts(
            msg_id,
            SecurityLevel::NoAuthNoPriv,
            &engine_id,
            self.engine_boots,
            self.engine_time(),
            "",
            &[],
            &[],
            &scoped,
        );
        self.reports_sent += 1;
        self.packets_out += 1;
        out
    }

    /// Encode a response to a request: same msgID, same security
    /// level, authenticated/encrypted as the request was.
    fn encode_response(
        &mut self,
        user: &SnmpUser,
        msg_id: i64,
        level: SecurityLevel,
        pdu: &V3Pdu,
        _uptime_cs: u32,
    ) -> Vec<u8> {
        let scoped_plain = encode_scoped_pdu(&self.engine_id, pdu);
        let (scoped, priv_params) = match level {
            SecurityLevel::AuthPriv => {
                let salt = self.next_salt();
                let enc = encrypt_scoped(
                    user.priv_proto.unwrap(),
                    &user.priv_key,
                    &salt,
                    self.engine_boots,
                    self.engine_time(),
                    &scoped_plain,
                )
                .unwrap_or_default();
                (enc, salt.to_vec())
            }
            _ => (scoped_plain, Vec::new()),
        };
        let auth_key = user.auth_key.clone();
        let engine_id = self.engine_id.clone();
        let boots = self.engine_boots;
        let time = self.engine_time();
        let username = user.name.clone();
        encode_message_parts(
            msg_id,
            level,
            &engine_id,
            boots,
            time,
            &username,
            &priv_params,
            &auth_key,
            &scoped,
        )
    }

    /// Next unique 8-byte privacy salt (monotonic counter).
    fn next_salt(&mut self) -> [u8; 8] {
        self.salt_counter += 1;
        self.salt_counter.to_be_bytes()
    }

    /// `show snmp` (v3 section) lines, from real counters only.
    pub fn show_lines(&self) -> Vec<String> {
        vec![
            format!("SNMPv3 engine ID: {}", hex_bytes(&self.engine_id)),
            format!("Engine boots: {}, engine time: {}s", self.engine_boots, self.engine_time()),
            format!("{} packets input, {} packets output", self.packets_in, self.packets_out),
            format!("{} Get requests, {} Set requests", self.get_requests, self.set_requests),
            format!("{} authentication failures", self.auth_failures),
            format!("{} decryption errors", self.decryption_errors),
            format!("{} unknown users, {} unknown engine IDs", self.unknown_users, self.unknown_engines),
            format!("{} not in time window", self.not_in_time_windows),
            format!("Users: {}", self.users.iter().map(|u| u.name.clone()).collect::<Vec<_>>().join(", ")),
        ]
    }

    /// `show running-config` lines. Passwords are NEVER written
    /// (memory only, like `enable secret`); the operator must
    /// re-enter them after a reload.
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for v in &self.views {
            lines.push(format!(
                "snmp-server view {} {} {}",
                v.name,
                v.subtree.iter().map(|n| n.to_string()).collect::<Vec<_>>().join("."),
                if v.included { "included" } else { "excluded" }
            ));
        }
        for g in &self.groups {
            lines.push(format!(
                "snmp-server group {} v3 {} read {} write {}",
                g.name,
                match g.level {
                    SecurityLevel::NoAuthNoPriv => "noauth",
                    SecurityLevel::AuthNoPriv => "auth",
                    SecurityLevel::AuthPriv => "priv",
                },
                g.read_view,
                g.write_view
            ));
        }
        for u in &self.users {
            let mut line = format!("snmp-server user {} {} v3", u.name, u.group);
            if let Some(a) = u.auth_proto {
                line.push_str(&format!(" auth {}", a.cli_name()));
            }
            if let Some(p) = u.priv_proto {
                line.push_str(&format!(" priv {}", p.cli_name()));
            }
            line.push_str("  # passwords not stored; re-enter auth/priv passwords after reload");
            lines.push(line);
        }
        lines
    }
}

/// Format bytes as hex (for `show snmp` engine ID).
fn hex_bytes(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

// ---------------------------------------------------------------------------
// MIB view + GET/GETNEXT/GETBULK/SET
// ---------------------------------------------------------------------------

/// All OIDs the v3 agent can answer, with their values — built
/// fresh from `mib` on every query. Writable objects are
/// `sysContact` (.4.0), `sysName` (.5.0), `sysLocation` (.6.0)
/// and `ifAdminStatus` (2.2.1.7.<idx>); everything else is
/// read-only.
fn all_oids(mib: &SnmpV3Mib) -> BTreeMap<Vec<u32>, V3Value> {
    let mut map: BTreeMap<Vec<u32>, V3Value> = BTreeMap::new();
    let sys = [1, 3, 6, 1, 2, 1, 1];
    map.insert(
        [sys.as_slice(), &[1, 0]].concat(),
        V3Value::OctetString(mib.sys_descr.clone().into_bytes()),
    );
    map.insert(
        [sys.as_slice(), &[2, 0]].concat(),
        V3Value::Oid(mib.sys_object_id.clone()),
    );
    map.insert(
        [sys.as_slice(), &[3, 0]].concat(),
        V3Value::TimeTicks(mib.uptime_cs),
    );
    map.insert(
        [sys.as_slice(), &[4, 0]].concat(),
        V3Value::OctetString(mib.sys_contact.clone().into_bytes()),
    );
    map.insert(
        [sys.as_slice(), &[5, 0]].concat(),
        V3Value::OctetString(mib.sys_name.clone().into_bytes()),
    );
    map.insert(
        [sys.as_slice(), &[6, 0]].concat(),
        V3Value::OctetString(mib.sys_location.clone().into_bytes()),
    );
    map.insert(
        vec![1, 3, 6, 1, 2, 1, 2, 1, 0],
        V3Value::Integer(mib.if_admin.len() as i64),
    );
    for (idx, descr) in &mib.if_descr {
        map.insert(
            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 2, *idx],
            V3Value::OctetString(descr.clone().into_bytes()),
        );
    }
    for (idx, up) in &mib.if_admin {
        map.insert(
            vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 7, *idx],
            V3Value::Integer(if *up { 1 } else { 2 }),
        );
    }
    map
}

/// True when `oid` is a writable object.
fn is_writable(oid: &[u32]) -> bool {
    oid == [1, 3, 6, 1, 2, 1, 1, 4, 0]
        || oid == [1, 3, 6, 1, 2, 1, 1, 5, 0]
        || oid == [1, 3, 6, 1, 2, 1, 1, 6, 0]
        || (oid.len() == 11
            && oid[..10] == [1, 3, 6, 1, 2, 1, 2, 2, 1, 7])
}

/// Apply one SET varbind to `mib`. Returns the error status (0 on
/// success) for this varbind.
fn apply_set(mib: &mut SnmpV3Mib, oid: &[u32], value: &V3Value) -> i64 {
    match oid {
        [1, 3, 6, 1, 2, 1, 1, 4, 0] => match value {
            V3Value::OctetString(b) => {
                mib.sys_contact = String::from_utf8_lossy(b).into_owned();
                ERR_NO_ERROR
            }
            _ => ERR_WRONG_TYPE,
        },
        [1, 3, 6, 1, 2, 1, 1, 5, 0] => match value {
            V3Value::OctetString(b) => {
                mib.sys_name = String::from_utf8_lossy(b).into_owned();
                ERR_NO_ERROR
            }
            _ => ERR_WRONG_TYPE,
        },
        [1, 3, 6, 1, 2, 1, 1, 6, 0] => match value {
            V3Value::OctetString(b) => {
                mib.sys_location = String::from_utf8_lossy(b).into_owned();
                ERR_NO_ERROR
            }
            _ => ERR_WRONG_TYPE,
        },
        _ if oid.len() == 11 && oid[..10] == [1, 3, 6, 1, 2, 1, 2, 2, 1, 7] => {
            let idx = oid[10];
            match value {
                V3Value::Integer(v) if *v == 1 || *v == 2 => {
                    match mib.if_admin.iter_mut().find(|(i, _)| *i == idx) {
                        Some((_, up)) => {
                            *up = *v == 1;
                            ERR_NO_ERROR
                        }
                        None => ERR_NO_SUCH_OBJECT,
                    }
                }
                V3Value::Integer(_) => ERR_WRONG_VALUE,
                _ => ERR_WRONG_TYPE,
            }
        }
        _ => ERR_NOT_WRITABLE,
    }
}

impl SnmpV3State {
    /// Handle a GetRequest: every varbind must exist and be
    /// readable, else the whole request fails (RFC 3416 §4.2.1).
    fn handle_get(&self, user: &SnmpUser, pdu: &V3Pdu, mib: &SnmpV3Mib) -> V3Pdu {
        let table = all_oids(mib);
        let mut varbinds = Vec::new();
        for (i, (oid, _)) in pdu.varbinds.iter().enumerate() {
            if !self.can_read(user, oid) {
                return error_pdu(pdu, ERR_NO_ACCESS, (i + 1) as i64);
            }
            match table.get(oid) {
                Some(v) => varbinds.push((oid.clone(), v.clone())),
                None => return error_pdu(pdu, ERR_NO_SUCH_OBJECT, (i + 1) as i64),
            }
        }
        V3Pdu {
            kind: PduKind::Response,
            request_id: pdu.request_id,
            error_status: ERR_NO_ERROR,
            error_index: 0,
            varbinds,
            non_repeaters: 0,
            max_repetitions: 0,
        }
    }

    /// Handle a GetNextRequest: the next readable OID in the table
    /// after each requested OID (unreadable OIDs are skipped, per
    /// the view; endOfMibView at the end of the MIB).
    fn handle_getnext(&self, user: &SnmpUser, pdu: &V3Pdu, mib: &SnmpV3Mib) -> V3Pdu {
        let table = all_oids(mib);
        let mut varbinds = Vec::new();
        for (oid, _) in &pdu.varbinds {
            match self.next_readable(user, &table, oid) {
                Some((o, v)) => varbinds.push((o, v)),
                None => varbinds.push((oid.clone(), V3Value::EndOfMibView)),
            }
        }
        V3Pdu {
            kind: PduKind::Response,
            request_id: pdu.request_id,
            error_status: ERR_NO_ERROR,
            error_index: 0,
            varbinds,
            non_repeaters: 0,
            max_repetitions: 0,
        }
    }

    /// The next OID after `oid` in `table` that `user` may read,
    /// or `None` at the end of the (readable) MIB.
    fn next_readable(
        &self,
        user: &SnmpUser,
        table: &BTreeMap<Vec<u32>, V3Value>,
        oid: &[u32],
    ) -> Option<(Vec<u32>, V3Value)> {
        table
            .iter()
            .filter(|(k, _)| k.as_slice() > oid)
            .find(|(k, _)| self.can_read(user, k))
            .map(|(k, v)| (k.clone(), v.clone()))
    }

    /// Handle a GetBulkRequest (RFC 3416 §4.2.3): non-repeaters
    /// get one GETNEXT each, repeaters get max_repetitions rounds
    /// (capped at 50).
    fn handle_getbulk(&self, user: &SnmpUser, pdu: &V3Pdu, mib: &SnmpV3Mib) -> V3Pdu {
        let table = all_oids(mib);
        let non_rep = pdu.non_repeaters.max(0) as usize;
        let max_rep = pdu.max_repetitions.clamp(0, 50) as usize;
        let mut varbinds: Vec<(Vec<u32>, V3Value)> = Vec::new();
        for (oid, _) in pdu.varbinds.iter().take(non_rep) {
            match self.next_readable(user, &table, oid) {
                Some((o, v)) => varbinds.push((o, v)),
                None => varbinds.push((oid.clone(), V3Value::EndOfMibView)),
            }
        }
        let mut current: Vec<Vec<u32>> = pdu
            .varbinds
            .iter()
            .skip(non_rep)
            .map(|(o, _)| o.clone())
            .collect();
        for _ in 0..max_rep {
            let mut next_current = Vec::with_capacity(current.len());
            for oid in &current {
                match self.next_readable(user, &table, oid) {
                    Some((o, v)) => {
                        varbinds.push((o.clone(), v));
                        next_current.push(o);
                    }
                    None => {
                        varbinds.push((oid.clone(), V3Value::EndOfMibView));
                        next_current.push(oid.clone());
                    }
                }
            }
            current = next_current;
            if varbinds.len() > 200 {
                break;
            }
        }
        V3Pdu {
            kind: PduKind::Response,
            request_id: pdu.request_id,
            error_status: ERR_NO_ERROR,
            error_index: 0,
            varbinds,
            non_repeaters: 0,
            max_repetitions: 0,
        }
    }

    /// Handle a SetRequest: each varbind is checked in order —
    /// view, existence, writability, type, value — and the first
    /// failure aborts the whole SET (RFC 3416 §4.2.5: SET is
    /// atomic; nothing is applied on failure).
    fn handle_set(&self, user: &SnmpUser, pdu: &V3Pdu, mib: &mut SnmpV3Mib) -> V3Pdu {
        // Validate everything first on a scratch copy (atomicity).
        let mut scratch = mib.clone();
        for (i, (oid, value)) in pdu.varbinds.iter().enumerate() {
            let idx = (i + 1) as i64;
            if !self.can_write(user, oid) {
                return error_pdu(pdu, ERR_AUTHORIZATION, idx);
            }
            if !is_writable(oid) {
                // The object exists but is read-only, or does not
                // exist at all: distinguish via the MIB table.
                let table = all_oids(mib);
                if table.contains_key(oid) {
                    return error_pdu(pdu, ERR_NOT_WRITABLE, idx);
                }
                return error_pdu(pdu, ERR_NO_SUCH_OBJECT, idx);
            }
            let err = apply_set(&mut scratch, oid, value);
            if err != ERR_NO_ERROR {
                return error_pdu(pdu, err, idx);
            }
        }
        *mib = scratch;
        V3Pdu {
            kind: PduKind::Response,
            request_id: pdu.request_id,
            error_status: ERR_NO_ERROR,
            error_index: 0,
            varbinds: pdu.varbinds.clone(),
            non_repeaters: 0,
            max_repetitions: 0,
        }
    }
}

/// Build an error Response PDU echoing the request varbinds.
fn error_pdu(req: &V3Pdu, status: i64, index: i64) -> V3Pdu {
    V3Pdu {
        kind: PduKind::Response,
        request_id: req.request_id,
        error_status: status,
        error_index: index,
        varbinds: req.varbinds.clone(),
        non_repeaters: 0,
        max_repetitions: 0,
    }
}

// ---------------------------------------------------------------------------
// USM crypto helpers
// ---------------------------------------------------------------------------

/// Verify the USM authentication digest: HMAC over the message
/// with the authParams octets zeroed in place (RFC 3414 §6.3.1).
/// `msg.auth_params_range` is the (offset, length) of the digest
/// content inside `data`.
pub fn verify_auth(data: &[u8], msg: &DecodedV3Message, proto: AuthProto, key: &[u8]) -> bool {
    if msg.auth_params_range.1 != USM_AUTH_DIGEST_LEN {
        return false;
    }
    let mut copy = data.to_vec();
    for i in 0..USM_AUTH_DIGEST_LEN {
        copy[msg.auth_params_range.0 + i] = 0;
    }
    let digest = proto.hmac(key, &copy);
    digest[..USM_AUTH_DIGEST_LEN] == msg.auth_params[..]
}

/// Encrypt a scopedPDU (RFC 3414 §8.1 DES, RFC 3826 / RFC 7860
/// AES-CFB). Returns the encrypted octets.
pub fn encrypt_scoped(
    proto: PrivProto,
    priv_key: &[u8],
    salt: &[u8; 8],
    engine_boots: u32,
    engine_time: u32,
    scoped: &[u8],
) -> Option<Vec<u8>> {
    match proto {
        PrivProto::Des => {
            if priv_key.len() < 16 {
                return None;
            }
            let key: [u8; 8] = priv_key[..8].try_into().ok()?;
            let pre_iv: [u8; 8] = priv_key[8..16].try_into().ok()?;
            let mut iv = [0u8; 8];
            for i in 0..8 {
                iv[i] = pre_iv[i] ^ salt[i];
            }
            // DES needs a multiple of 8: pad with zero octets
            // (RFC 3414 §8.1.1); the BER parser ignores trailing
            // padding after the SEQUENCE.
            let mut padded = scoped.to_vec();
            while !padded.len().is_multiple_of(8) {
                padded.push(0);
            }
            des::cbc_encrypt_raw(&key, &iv, &padded).ok()
        }
        PrivProto::Aes128 | PrivProto::Aes192 | PrivProto::Aes256 => {
            let key_len = proto.key_len();
            if priv_key.len() < key_len {
                return None;
            }
            let mut iv = [0u8; 16];
            iv[..4].copy_from_slice(&engine_boots.to_be_bytes());
            iv[4..8].copy_from_slice(&engine_time.to_be_bytes());
            iv[8..16].copy_from_slice(salt);
            aes_cfb_crypt(&priv_key[..key_len], &iv, scoped, true)
        }
    }
}

/// Decrypt a scopedPDU. Returns the plaintext (BER SEQUENCE).
pub fn decrypt_scoped(
    proto: PrivProto,
    priv_key: &[u8],
    salt: &[u8],
    engine_boots: u32,
    engine_time: u32,
    scoped: &[u8],
) -> Option<Vec<u8>> {
    if salt.len() != USM_PRIV_PARAMS_LEN {
        return None;
    }
    let salt_arr: [u8; 8] = salt.try_into().ok()?;
    match proto {
        PrivProto::Des => {
            if priv_key.len() < 16 || !scoped.len().is_multiple_of(8) {
                return None;
            }
            let key: [u8; 8] = priv_key[..8].try_into().ok()?;
            let pre_iv: [u8; 8] = priv_key[8..16].try_into().ok()?;
            let mut iv = [0u8; 8];
            for i in 0..8 {
                iv[i] = pre_iv[i] ^ salt_arr[i];
            }
            des::cbc_decrypt_raw(&key, &iv, scoped).ok()
        }
        PrivProto::Aes128 | PrivProto::Aes192 | PrivProto::Aes256 => {
            let key_len = proto.key_len();
            if priv_key.len() < key_len {
                return None;
            }
            let mut iv = [0u8; 16];
            iv[..4].copy_from_slice(&engine_boots.to_be_bytes());
            iv[4..8].copy_from_slice(&engine_time.to_be_bytes());
            iv[8..16].copy_from_slice(&salt_arr);
            aes_cfb_crypt(&priv_key[..key_len], &iv, scoped, false)
        }
    }
}

/// AES in CFB-128 mode (RFC 3826 §3.1.2.1): the shift register is
/// the previous ciphertext block; `encrypt` selects whether the
/// input is plaintext (encrypt) or ciphertext (decrypt) — the
/// keystream step is identical either way.
fn aes_cfb_crypt(key: &[u8], iv: &[u8; 16], data: &[u8], encrypt: bool) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len());
    let mut shift = *iv;
    for chunk in data.chunks(16) {
        let keystream = aes::encrypt_block(key, &shift).ok()?;
        let mut block = [0u8; 16];
        for i in 0..chunk.len() {
            block[i] = chunk[i] ^ keystream[i];
        }
        out.extend_from_slice(&block[..chunk.len()]);
        // Shift register = the ciphertext block (full 16 bytes;
        // a partial final block has no successor).
        let cipher_block: &[u8] = if encrypt { &block[..chunk.len()] } else { chunk };
        let mut next = shift;
        next[..cipher_block.len()].copy_from_slice(cipher_block);
        shift = next;
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// BER (from scratch, DER-minimal encoding)
// ---------------------------------------------------------------------------

/// An SNMP value (same tags as `snmp.rs`).
#[derive(Clone, Debug, PartialEq)]
pub enum V3Value {
    Integer(i64),
    OctetString(Vec<u8>),
    Null,
    Oid(Vec<u32>),
    IpAddress(u32),
    Counter32(u32),
    Gauge32(u32),
    TimeTicks(u32),
    NoSuchObject,
    NoSuchInstance,
    EndOfMibView,
}

impl V3Value {
    fn tag(&self) -> u8 {
        match self {
            V3Value::Integer(_) => 0x02,
            V3Value::OctetString(_) => 0x04,
            V3Value::Null => 0x05,
            V3Value::Oid(_) => 0x06,
            V3Value::IpAddress(_) => 0x40,
            V3Value::Counter32(_) => 0x41,
            V3Value::Gauge32(_) => 0x42,
            V3Value::TimeTicks(_) => 0x43,
            V3Value::NoSuchObject => 0x80,
            V3Value::NoSuchInstance => 0x81,
            V3Value::EndOfMibView => 0x82,
        }
    }

    fn content(&self) -> Vec<u8> {
        match self {
            V3Value::Integer(v) => ber_integer_content(*v),
            V3Value::OctetString(b) => b.clone(),
            V3Value::Null
            | V3Value::NoSuchObject
            | V3Value::NoSuchInstance
            | V3Value::EndOfMibView => Vec::new(),
            V3Value::Oid(o) => ber_oid_content(o),
            V3Value::IpAddress(ip) => ip.to_be_bytes().to_vec(),
            V3Value::Counter32(v) | V3Value::Gauge32(v) | V3Value::TimeTicks(v) => {
                ber_unsigned_content(*v)
            }
        }
    }
}

fn ber_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&ber_length(content.len()));
    out.extend_from_slice(content);
    out
}

fn ber_length(len: usize) -> Vec<u8> {
    if len < 128 {
        vec![len as u8]
    } else if len < 256 {
        vec![0x81, len as u8]
    } else if len < 65536 {
        vec![0x82, (len >> 8) as u8, len as u8]
    } else {
        vec![0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]
    }
}

fn ber_integer_content(mut v: i64) -> Vec<u8> {
    if v == 0 {
        return vec![0];
    }
    if v == -1 {
        return vec![0xff];
    }
    let mut bytes = Vec::new();
    let negative = v < 0;
    while v != 0 && v != -1 {
        bytes.push((v & 0xff) as u8);
        v >>= 8;
    }
    let top = *bytes.last().unwrap();
    if !negative && top & 0x80 != 0 {
        bytes.push(0);
    } else if negative && top & 0x80 == 0 {
        bytes.push(0xff);
    }
    bytes.reverse();
    bytes
}

fn ber_unsigned_content(v: u32) -> Vec<u8> {
    if v == 0 {
        return vec![0];
    }
    let mut bytes = Vec::new();
    let mut x = v;
    while x > 0 {
        bytes.push((x & 0xff) as u8);
        x >>= 8;
    }
    if bytes.last().unwrap() & 0x80 != 0 {
        bytes.push(0);
    }
    bytes.reverse();
    bytes
}

fn ber_oid_content(oid: &[u32]) -> Vec<u8> {
    if oid.len() < 2 {
        return Vec::new();
    }
    let mut out = Vec::new();
    ber_subid(&mut out, oid[0] * 40 + oid[1]);
    for sub in &oid[2..] {
        ber_subid(&mut out, *sub);
    }
    out
}

fn ber_subid(out: &mut Vec<u8>, mut v: u32) {
    let mut tmp = [0u8; 5];
    let mut n = 0;
    loop {
        tmp[n] = (v & 0x7f) as u8;
        n += 1;
        v >>= 7;
        if v == 0 {
            break;
        }
    }
    for i in (0..n).rev() {
        let mut b = tmp[i];
        if i != 0 {
            b |= 0x80;
        }
        out.push(b);
    }
}

/// BER reader that also reports byte offsets (needed to locate
/// the authParams octets inside the original message).
struct BerReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BerReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        BerReader { data, pos: 0 }
    }

    /// Read one TLV: (tag, tag start, content start, content end).
    /// The TLV spans `tag_start..content_end`.
    fn read_tlv(&mut self) -> Option<(u8, usize, usize, usize)> {
        if self.pos + 2 > self.data.len() {
            return None;
        }
        let tag_start = self.pos;
        let tag = self.data[self.pos];
        self.pos += 1;
        let first = self.data[self.pos];
        self.pos += 1;
        let len = if first & 0x80 == 0 {
            first as usize
        } else {
            let n = (first & 0x7f) as usize;
            if n == 0 || n > 4 || self.pos + n > self.data.len() {
                return None;
            }
            let mut l = 0usize;
            for _ in 0..n {
                l = (l << 8) | self.data[self.pos] as usize;
                self.pos += 1;
            }
            l
        };
        if self.pos + len > self.data.len() {
            return None;
        }
        let start = self.pos;
        let end = self.pos + len;
        self.pos = end;
        Some((tag, tag_start, start, end))
    }

    fn rest(&self) -> usize {
        self.data.len() - self.pos
    }
}

fn ber_decode_integer(content: &[u8]) -> Option<i64> {
    if content.is_empty() || content.len() > 8 {
        return None;
    }
    let mut v: i64 = if content[0] & 0x80 != 0 { -1 } else { 0 };
    for b in content {
        v = (v << 8) | *b as i64;
    }
    Some(v)
}

fn ber_decode_unsigned(content: &[u8]) -> Option<u32> {
    if content.is_empty() || content.len() > 5 {
        return None;
    }
    let mut v: u64 = 0;
    for b in content {
        v = (v << 8) | *b as u64;
    }
    if v > u32::MAX as u64 {
        return None;
    }
    Some(v as u32)
}

fn ber_decode_oid(content: &[u8]) -> Option<Vec<u32>> {
    if content.is_empty() {
        return None;
    }
    let mut subs: Vec<u32> = Vec::new();
    let mut v: u32 = 0;
    for (i, b) in content.iter().enumerate() {
        v = (v << 7) | (b & 0x7f) as u32;
        if b & 0x80 == 0 {
            subs.push(v);
            v = 0;
        } else if i == content.len() - 1 {
            return None;
        }
    }
    if subs.is_empty() {
        return None;
    }
    let first = subs[0];
    let (a, b) = if first < 40 {
        (0, first)
    } else if first < 80 {
        (1, first - 40)
    } else {
        (2, first - 80)
    };
    let mut oid = vec![a, b];
    oid.extend_from_slice(&subs[1..]);
    Some(oid)
}

fn ber_decode_value(tag: u8, content: &[u8]) -> Option<V3Value> {
    match tag {
        0x02 => ber_decode_integer(content).map(V3Value::Integer),
        0x04 => Some(V3Value::OctetString(content.to_vec())),
        0x05 => Some(V3Value::Null),
        0x06 => ber_decode_oid(content).map(V3Value::Oid),
        0x40 => {
            if content.len() == 4 {
                Some(V3Value::IpAddress(u32::from_be_bytes([
                    content[0], content[1], content[2], content[3],
                ])))
            } else {
                None
            }
        }
        0x41 => ber_decode_unsigned(content).map(V3Value::Counter32),
        0x42 => ber_decode_unsigned(content).map(V3Value::Gauge32),
        0x43 => ber_decode_unsigned(content).map(V3Value::TimeTicks),
        0x80 => Some(V3Value::NoSuchObject),
        0x81 => Some(V3Value::NoSuchInstance),
        0x82 => Some(V3Value::EndOfMibView),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// PDU + message encoding/decoding
// ---------------------------------------------------------------------------

/// PDU kinds (RFC 3416 §4.1): Get 0xA0, GetNext 0xA1, Response
/// 0xA2, Set 0xA3, GetBulk 0xA5, Report 0xA8.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PduKind {
    Get,
    GetNext,
    Response,
    Set,
    GetBulk,
    Report,
}

impl PduKind {
    fn tag(self) -> u8 {
        match self {
            PduKind::Get => 0xa0,
            PduKind::GetNext => 0xa1,
            PduKind::Response => 0xa2,
            PduKind::Set => 0xa3,
            PduKind::GetBulk => 0xa5,
            PduKind::Report => 0xa8,
        }
    }

    fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            0xa0 => Some(PduKind::Get),
            0xa1 => Some(PduKind::GetNext),
            0xa2 => Some(PduKind::Response),
            0xa3 => Some(PduKind::Set),
            0xa5 => Some(PduKind::GetBulk),
            0xa8 => Some(PduKind::Report),
            _ => None,
        }
    }
}

/// One PDU (request or response).
#[derive(Clone, Debug)]
pub struct V3Pdu {
    /// PDU kind.
    pub kind: PduKind,
    /// Request ID.
    pub request_id: i64,
    /// Error status (response only).
    pub error_status: i64,
    /// Error index (response only).
    pub error_index: i64,
    /// Varbinds: (OID, value).
    pub varbinds: Vec<(Vec<u32>, V3Value)>,
    /// GetBulk non-repeaters.
    pub non_repeaters: i64,
    /// GetBulk max-repetitions.
    pub max_repetitions: i64,
}

/// Encode a PDU body (inside its context-specific tag).
pub fn encode_pdu_body(pdu: &V3Pdu) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&ber_tlv(0x02, &ber_integer_content(pdu.request_id)));
    let (second, third) = match pdu.kind {
        PduKind::GetBulk => (pdu.non_repeaters, pdu.max_repetitions),
        _ => (pdu.error_status, pdu.error_index),
    };
    out.extend_from_slice(&ber_tlv(0x02, &ber_integer_content(second)));
    out.extend_from_slice(&ber_tlv(0x02, &ber_integer_content(third)));
    let mut vbs = Vec::new();
    for (oid, value) in &pdu.varbinds {
        let mut vb = Vec::new();
        vb.extend_from_slice(&ber_tlv(0x06, &ber_oid_content(oid)));
        vb.extend_from_slice(&ber_tlv(value.tag(), &value.content()));
        vbs.extend_from_slice(&ber_tlv(0x30, &vb));
    }
    out.extend_from_slice(&ber_tlv(0x30, &vbs));
    out
}

/// Parse a PDU body (content inside the PDU tag).
pub fn parse_pdu_body(kind: PduKind, content: &[u8]) -> Option<V3Pdu> {
    let mut r = BerReader::new(content);
    let (tag, _, s, e) = r.read_tlv()?;
    if tag != 0x02 {
        return None;
    }
    let request_id = ber_decode_integer(&content[s..e])?;
    let (tag, _, s, e) = r.read_tlv()?;
    if tag != 0x02 {
        return None;
    }
    let first = ber_decode_integer(&content[s..e])?;
    let (tag, _, s, e) = r.read_tlv()?;
    if tag != 0x02 {
        return None;
    }
    let second = ber_decode_integer(&content[s..e])?;
    let (error_status, error_index, non_repeaters, max_repetitions) = match kind {
        PduKind::GetBulk => (0, 0, first, second),
        _ => (first, second, 0, 0),
    };
    let (tag, _, s, e) = r.read_tlv()?;
    if tag != 0x30 {
        return None;
    }
    let mut varbinds = Vec::new();
    let mut vr = BerReader::new(&content[s..e]);
    while vr.rest() > 0 {
        let (tag, _, vs, ve) = vr.read_tlv()?;
        if tag != 0x30 {
            return None;
        }
        let vb = &content[s + vs..s + ve];
        let mut br = BerReader::new(vb);
        let (tag, _, os, oe) = br.read_tlv()?;
        if tag != 0x06 {
            return None;
        }
        let oid = ber_decode_oid(&vb[os..oe])?;
        let (vtag, _, vs2, ve2) = br.read_tlv()?;
        let value = ber_decode_value(vtag, &vb[vs2..ve2])?;
        varbinds.push((oid, value));
    }
    Some(V3Pdu {
        kind,
        request_id,
        error_status,
        error_index,
        varbinds,
        non_repeaters,
        max_repetitions,
    })
}

/// Encode a scopedPDU: SEQUENCE { contextEngineID, contextName,
/// PDU } (RFC 3412 §6.3).
pub fn encode_scoped_pdu(engine_id: &[u8], pdu: &V3Pdu) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&ber_tlv(0x04, engine_id));
    body.extend_from_slice(&ber_tlv(0x04, &[]));
    body.extend_from_slice(&ber_tlv(pdu.kind.tag(), &encode_pdu_body(pdu)));
    ber_tlv(0x30, &body)
}

/// Parse a plaintext scopedPDU when the contextEngineID is raw
/// octets (not an OID): returns the PDU only.
pub fn parse_pdu(data: &[u8]) -> Option<V3Pdu> {
    let mut r = BerReader::new(data);
    let (tag, _, s, e) = r.read_tlv()?;
    if tag != 0x30 {
        return None;
    }
    let content = &data[s..e];
    let mut cr = BerReader::new(content);
    let (tag, _, _, _) = cr.read_tlv()?; // contextEngineID
    if tag != 0x04 {
        return None;
    }
    let (tag, _, _, _) = cr.read_tlv()?; // contextName
    if tag != 0x04 {
        return None;
    }
    let (ptag, _, ps, pe) = cr.read_tlv()?;
    let kind = PduKind::from_tag(ptag)?;
    parse_pdu_body(kind, &content[ps..pe])
}

/// A decoded SNMPv3 message (RFC 3412 §6.1).
#[derive(Clone, Debug)]
pub struct DecodedV3Message {
    /// SNMP version (3).
    pub version: i64,
    /// Message ID.
    pub msg_id: i64,
    /// Security level from msgFlags.
    pub level: SecurityLevel,
    /// Authoritative engine ID (USM).
    pub engine_id: Vec<u8>,
    /// Authoritative engine boots.
    pub engine_boots: u32,
    /// Authoritative engine time.
    pub engine_time: u32,
    /// User name.
    pub username: String,
    /// Authentication digest (12 bytes, empty when noAuth).
    pub auth_params: Vec<u8>,
    /// (offset, length) of the auth digest content in the
    /// original message bytes (for in-place zeroing).
    pub auth_params_range: (usize, usize),
    /// Privacy parameters (8-byte salt, empty when noPriv).
    pub priv_params: Vec<u8>,
    /// ScopedPDU bytes (plaintext, or ciphertext when priv).
    pub scoped_pdu: Vec<u8>,
}

/// Decode an SNMPv3 message. Returns `None` on malformed input.
pub fn decode_message(data: &[u8]) -> Option<DecodedV3Message> {
    let mut r = BerReader::new(data);
    let (tag, _, s, e) = r.read_tlv()?;
    if tag != 0x30 || r.rest() != 0 {
        return None;
    }
    let content = &data[s..e];
    let mut cr = BerReader::new(content);
    // version
    let (tag, _, vs, ve) = cr.read_tlv()?;
    if tag != 0x02 {
        return None;
    }
    let version = ber_decode_integer(&content[vs..ve])?;
    // headerData SEQUENCE { msgID, msgMaxSize, msgFlags, msgSecurityModel }
    let (tag, _, hs, he) = cr.read_tlv()?;
    if tag != 0x30 {
        return None;
    }
    let header = &content[hs..he];
    let mut hr = BerReader::new(header);
    let (tag, _, s2, e2) = hr.read_tlv()?;
    if tag != 0x02 {
        return None;
    }
    let msg_id = ber_decode_integer(&header[s2..e2])?;
    let (tag, _, _, _) = hr.read_tlv()?; // msgMaxSize
    if tag != 0x02 {
        return None;
    }
    let (tag, _, s2, e2) = hr.read_tlv()?; // msgFlags
    if tag != 0x04 || e2 - s2 != 1 {
        return None;
    }
    let flags = header[s2];
    let level = SecurityLevel::from_flags(flags);
    let (tag, _, s2, e2) = hr.read_tlv()?; // msgSecurityModel
    if tag != 0x02 || ber_decode_integer(&header[s2..e2])? != 3 {
        return None;
    }
    // msgSecurityParameters OCTET STRING (USM SEQUENCE).
    let (tag, _, ss, se) = cr.read_tlv()?;
    if tag != 0x04 {
        return None;
    }
    let usm = &content[ss..se];
    let mut ur = BerReader::new(usm);
    let (tag, _, us, ue) = ur.read_tlv()?;
    if tag != 0x30 {
        return None;
    }
    let usm_body = &usm[us..ue];
    let mut br = BerReader::new(usm_body);
    let (tag, _, s3, e3) = br.read_tlv()?; // msgAuthoritativeEngineID
    if tag != 0x04 {
        return None;
    }
    let engine_id = usm_body[s3..e3].to_vec();
    let (tag, _, s3, e3) = br.read_tlv()?; // engineBoots
    if tag != 0x02 {
        return None;
    }
    let engine_boots = ber_decode_integer(&usm_body[s3..e3])? as u32;
    let (tag, _, s3, e3) = br.read_tlv()?; // engineTime
    if tag != 0x02 {
        return None;
    }
    let engine_time = ber_decode_integer(&usm_body[s3..e3])? as u32;
    let (tag, _, s3, e3) = br.read_tlv()?; // userName
    if tag != 0x04 {
        return None;
    }
    let username = String::from_utf8(usm_body[s3..e3].to_vec()).ok()?;
    let (tag, _, s3, e3) = br.read_tlv()?; // authenticationParameters
    if tag != 0x04 {
        return None;
    }
    let auth_params = usm_body[s3..e3].to_vec();
    let auth_params_len = auth_params.len();
    // Absolute offset of the auth digest content in `data`:
    // content offset + usm octet-string offset + sequence offset.
    let auth_abs = (s + ss) + us + s3;
    let (tag, _, s3, e3) = br.read_tlv()?; // privacyParameters
    if tag != 0x04 {
        return None;
    }
    let priv_params = usm_body[s3..e3].to_vec();
    // scopedPDU: SEQUENCE (plaintext) or OCTET STRING (encrypted).
    let (tag, ts, ps, pe) = cr.read_tlv()?;
    let scoped_pdu = match tag {
        // Plaintext: keep the whole SEQUENCE TLV (tag..content end).
        0x30 => content[ts..pe].to_vec(),
        // Encrypted: the OCTET STRING content is the ciphertext.
        0x04 => content[ps..pe].to_vec(),
        _ => return None,
    };
    Some(DecodedV3Message {
        version,
        msg_id,
        level,
        engine_id,
        engine_boots,
        engine_time,
        username,
        auth_params,
        auth_params_range: (auth_abs, auth_params_len),
        priv_params,
        scoped_pdu,
    })
}

/// Encode a full SNMPv3 message (RFC 3412 §6.1). When `auth_key`
/// is non-empty the message is authenticated: the digest is
/// computed over the message with authParams zeroed, then patched
/// in. `scoped` is the (already encrypted, when priv)
/// scopedPDU bytes; when priv, pass the encrypted octets and they
/// are wrapped in an OCTET STRING, otherwise pass the plaintext
/// SEQUENCE bytes directly.
#[allow(clippy::too_many_arguments)]
pub fn encode_message_parts(
    msg_id: i64,
    level: SecurityLevel,
    engine_id: &[u8],
    engine_boots: u32,
    engine_time: u32,
    username: &str,
    priv_params: &[u8],
    auth_key: &[u8],
    scoped: &[u8],
) -> Vec<u8> {
    // headerData
    let mut header = Vec::new();
    header.extend_from_slice(&ber_tlv(0x02, &ber_integer_content(msg_id)));
    header.extend_from_slice(&ber_tlv(0x02, &ber_integer_content(DEFAULT_MAX_SIZE)));
    header.extend_from_slice(&ber_tlv(0x04, &[level.to_flags(true)]));
    header.extend_from_slice(&ber_tlv(0x02, &ber_integer_content(3))); // USM
    let header_tlv = ber_tlv(0x30, &header);
    // USM security parameters with zeroed authParams.
    let mut usm = Vec::new();
    usm.extend_from_slice(&ber_tlv(0x04, engine_id));
    usm.extend_from_slice(&ber_tlv(0x02, &ber_integer_content(i64::from(engine_boots))));
    usm.extend_from_slice(&ber_tlv(0x02, &ber_integer_content(i64::from(engine_time))));
    usm.extend_from_slice(&ber_tlv(0x04, username.as_bytes()));
    usm.extend_from_slice(&ber_tlv(0x04, &[0u8; USM_AUTH_DIGEST_LEN]));
    usm.extend_from_slice(&ber_tlv(0x04, priv_params));
    let usm_tlv = ber_tlv(0x30, &usm);
    // Assemble the message with a placeholder digest.
    let mut msg = Vec::new();
    msg.extend_from_slice(&ber_tlv(0x02, &ber_integer_content(SNMP_V3)));
    msg.extend_from_slice(&header_tlv);
    msg.extend_from_slice(&ber_tlv(0x04, &usm_tlv));
    match level {
        SecurityLevel::AuthPriv => msg.extend_from_slice(&ber_tlv(0x04, scoped)),
        _ => msg.extend_from_slice(scoped),
    }
    let mut out = ber_tlv(0x30, &msg);
    // Authenticate: locate the digest in the encoded bytes and
    // patch it (the digest is computed over the message with the
    // digest octets zeroed).
    if !auth_key.is_empty() {
        if let Some(dec) = decode_message(&out) {
            let proto = auth_proto_for_key(auth_key);
            let mut copy = out.clone();
            for i in 0..USM_AUTH_DIGEST_LEN {
                copy[dec.auth_params_range.0 + i] = 0;
            }
            let digest = proto.hmac(auth_key, &copy);
            let (off, _) = dec.auth_params_range;
            out[off..off + USM_AUTH_DIGEST_LEN].copy_from_slice(&digest[..USM_AUTH_DIGEST_LEN]);
        }
    }
    out
}

/// The auth protocol is not stored with the key, so the digest
/// length selects it: 16 = MD5, 20 = SHA-1, 32 = SHA-256,
/// 48 = SHA-384, 64 = SHA-512. (Callers that know the protocol
/// should use [`AuthProto::hmac`] directly.)
fn auth_proto_for_key(key: &[u8]) -> AuthProto {
    match key.len() {
        16 => AuthProto::Md5,
        20 => AuthProto::Sha1,
        32 => AuthProto::Sha256,
        48 => AuthProto::Sha384,
        _ => AuthProto::Sha512,
    }
}

/// Build a client request message for `user` (test/helper use,
/// and for the coordinator's own SNMPv3 manager checks). The
/// caller supplies the authoritative engine data; `salt` is
/// advanced by the caller for priv messages.
#[allow(clippy::too_many_arguments)]
pub fn build_request(
    user: &SnmpUser,
    engine_id: &[u8],
    engine_boots: u32,
    engine_time: u32,
    msg_id: i64,
    pdu: &V3Pdu,
    salt_counter: &mut u64,
) -> Vec<u8> {
    let level = user.max_level();
    let scoped_plain = encode_scoped_pdu(engine_id, pdu);
    let (scoped, priv_params) = match level {
        SecurityLevel::AuthPriv => {
            *salt_counter += 1;
            let salt = salt_counter.to_be_bytes();
            let enc = encrypt_scoped(
                user.priv_proto.unwrap(),
                &user.priv_key,
                &salt,
                engine_boots,
                engine_time,
                &scoped_plain,
            )
            .unwrap_or_default();
            (enc, salt.to_vec())
        }
        _ => (scoped_plain, Vec::new()),
    };
    encode_message_parts(
        msg_id,
        level,
        engine_id,
        engine_boots,
        engine_time,
        &user.name,
        &priv_params,
        &user.auth_key,
        &scoped,
    )
}

/// Build a Get request PDU for `oids`.
pub fn build_get_pdu(request_id: i64, oids: &[Vec<u32>]) -> V3Pdu {
    V3Pdu {
        kind: PduKind::Get,
        request_id,
        error_status: 0,
        error_index: 0,
        varbinds: oids.iter().map(|o| (o.clone(), V3Value::Null)).collect(),
        non_repeaters: 0,
        max_repetitions: 0,
    }
}

/// Build a Set request PDU for `varbinds`.
pub fn build_set_pdu(request_id: i64, varbinds: Vec<(Vec<u32>, V3Value)>) -> V3Pdu {
    V3Pdu {
        kind: PduKind::Set,
        request_id,
        error_status: 0,
        error_index: 0,
        varbinds,
        non_repeaters: 0,
        max_repetitions: 0,
    }
}

/// Decode a response message's PDU (auth/priv already handled by
/// the caller). Returns the PDU, or `None` when the scopedPDU is
/// encrypted (the caller must decrypt first).
pub fn parse_response_pdu(data: &[u8]) -> Option<V3Pdu> {
    let msg = decode_message(data)?;
    if msg.level == SecurityLevel::AuthPriv {
        return None;
    }
    parse_pdu(&msg.scoped_pdu)
}

/// A [`UdpOut`] for an SNMPv3 request (helper for the coordinator:
/// the manager side sends to UDP/161).
pub fn request_udp_out(dst: std::net::SocketAddr, payload: Vec<u8>) -> UdpOut {
    UdpOut { dst, payload }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_mib() -> SnmpV3Mib {
        SnmpV3Mib {
            sys_descr: "Drones router".to_string(),
            sys_object_id: vec![1, 3, 6, 1, 4, 1, 99999],
            sys_name: "router".to_string(),
            sys_contact: String::new(),
            sys_location: String::new(),
            uptime_cs: 12345,
            if_admin: vec![(1, true), (2, false)],
            if_descr: vec![
                (1, "Ethernet1".to_string()),
                (2, "Ethernet2".to_string()),
            ],
        }
    }

    fn agent_with_user() -> SnmpV3State {
        let mut st = SnmpV3State::new();
        st.add_user(
            "admin",
            "admin-group",
            Some((AuthProto::Sha256, "auth-password")),
            Some((PrivProto::Aes256, "priv-password")),
        )
        .unwrap();
        st.add_view(SnmpView {
            name: "all".to_string(),
            subtree: vec![1, 3, 6, 1],
            included: true,
        });
        st.add_group(SnmpGroup {
            name: "admin-group".to_string(),
            level: SecurityLevel::AuthPriv,
            read_view: "all".to_string(),
            write_view: "all".to_string(),
        });
        st
    }

    fn user_of(st: &SnmpV3State) -> SnmpUser {
        st.users.iter().find(|u| u.name == "admin").unwrap().clone()
    }

    #[test]
    fn password_to_key_and_localisation_rfc3414() {
        // RFC 3414 §A.3.1 worked example: password "maplesyrup",
        // engine ID 00:00:00:00:00:00:00:00:00:00:00:02.
        // Ku  = 9faf3283884e92834ebc9847d8edd963
        // Kul = 526f5eed9fcce26f8964c2930787d82b
        // (cross-checked against Python hashlib).
        let engine = [0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02];
        let ku = password_to_key(AuthProto::Md5, b"maplesyrup");
        assert_eq!(hex_bytes(&ku), "9faf3283884e92834ebc9847d8edd963");
        let localized = localize_key(AuthProto::Md5, &ku, &engine);
        assert_eq!(hex_bytes(&localized), "526f5eed9fcce26f8964c2930787d82b");
        // Localisation is engine-specific: a different engine ID
        // gives a different key.
        let other = localize_key(AuthProto::Md5, &ku, &[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_ne!(localized, other);
        // SHA-256 password-to-key is 32 bytes.
        assert_eq!(password_to_key(AuthProto::Sha256, b"pw").len(), 32);
    }

    #[test]
    fn usm_authpriv_get_roundtrip() {
        let mut st = agent_with_user();
        let user = user_of(&st);
        let mut mib = test_mib();
        let engine_id = st.engine_id.clone();
        let mut salt = 0u64;
        // GET sysName.0 + ifAdminStatus.1, authPriv (SHA-256/AES-256).
        let pdu = build_get_pdu(
            1,
            &[
                vec![1, 3, 6, 1, 2, 1, 1, 5, 0],
                vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 7, 1],
            ],
        );
        let req = build_request(&user, &engine_id, 1, st.engine_time(), 100, &pdu, &mut salt);
        let resp = st.handle_message(&req, &mut mib).expect("response");
        // Decrypt + verify the response with the same user.
        let dec = decode_message(&resp).expect("response decodes");
        assert_eq!(dec.msg_id, 100);
        assert_eq!(dec.level, SecurityLevel::AuthPriv);
        let plain = decrypt_scoped(
            PrivProto::Aes256,
            &user.priv_key,
            &dec.priv_params,
            dec.engine_boots,
            dec.engine_time,
            &dec.scoped_pdu,
        )
        .expect("response decrypts");
        let rpdu = parse_pdu(&plain).expect("response PDU parses");
        assert_eq!(rpdu.error_status, 0);
        assert_eq!(rpdu.varbinds.len(), 2);
        assert_eq!(rpdu.varbinds[0].1, V3Value::OctetString(b"router".to_vec()));
        assert_eq!(rpdu.varbinds[1].1, V3Value::Integer(1));
        assert_eq!(st.get_requests, 1);
        assert_eq!(st.packets_out, 1);
    }

    #[test]
    fn usm_auth_digest_rejects_tampering() {
        let mut st = agent_with_user();
        let user = user_of(&st);
        let mut mib = test_mib();
        let engine_id = st.engine_id.clone();
        let mut salt = 0u64;
        let pdu = build_get_pdu(1, &[vec![1, 3, 6, 1, 2, 1, 1, 5, 0]]);
        let mut req = build_request(&user, &engine_id, 1, st.engine_time(), 101, &pdu, &mut salt);
        // Flip a byte in the scopedPDU: the digest no longer matches.
        let last = req.len() - 1;
        req[last] ^= 0xff;
        assert!(st.handle_message(&req, &mut mib).is_none());
        assert_eq!(st.auth_failures, 1);
        assert_eq!(st.packets_out, 0);
    }

    #[test]
    fn usm_replay_is_dropped() {
        let mut st = agent_with_user();
        let user = user_of(&st);
        let mut mib = test_mib();
        let engine_id = st.engine_id.clone();
        let mut salt = 0u64;
        let pdu = build_get_pdu(1, &[vec![1, 3, 6, 1, 2, 1, 1, 5, 0]]);
        let req = build_request(&user, &engine_id, 1, st.engine_time(), 102, &pdu, &mut salt);
        assert!(st.handle_message(&req, &mut mib).is_some());
        // Same msgID again: replay, dropped silently.
        assert!(st.handle_message(&req, &mut mib).is_none());
    }

    #[test]
    fn engine_discovery_returns_report_with_engine_id() {
        let mut st = agent_with_user();
        let mut mib = test_mib();
        // Discovery request: empty engine ID, empty username.
        let pdu = build_get_pdu(1, &[vec![1, 3, 6, 1, 2, 1, 1, 5, 0]]);
        let req = encode_message_parts(
            200,
            SecurityLevel::NoAuthNoPriv,
            &[],
            0,
            0,
            "",
            &[],
            &[],
            &encode_scoped_pdu(&[], &pdu),
        );
        let resp = st.handle_message(&req, &mut mib).expect("report");
        let dec = decode_message(&resp).expect("report decodes");
        assert_eq!(dec.level, SecurityLevel::NoAuthNoPriv);
        let rpdu = parse_pdu(&dec.scoped_pdu).expect("report PDU parses");
        assert_eq!(rpdu.kind, PduKind::Report);
        // The Report's varbinds carry usmStatsUnknownEngineIDs.
        assert_eq!(rpdu.varbinds[1].0, OID_USM_UNKNOWN_ENGINE_IDS.to_vec());
        assert_eq!(rpdu.varbinds[1].1, V3Value::Counter32(1));
        assert_eq!(st.unknown_engines, 1);
        // Unknown user also gets a Report.
        let req2 = encode_message_parts(
            201,
            SecurityLevel::NoAuthNoPriv,
            &st.engine_id.clone(),
            1,
            st.engine_time(),
            "nobody",
            &[],
            &[],
            &encode_scoped_pdu(&st.engine_id.clone(), &pdu),
        );
        let resp2 = st.handle_message(&req2, &mut mib).expect("report");
        let dec2 = decode_message(&resp2).unwrap();
        let rpdu2 = parse_pdu(&dec2.scoped_pdu).unwrap();
        assert_eq!(rpdu2.varbinds[1].0, OID_USM_UNKNOWN_USER_NAMES.to_vec());
    }

    #[test]
    fn timeliness_rejects_stale_engine_time() {
        let mut st = agent_with_user();
        let user = user_of(&st);
        let mut mib = test_mib();
        let engine_id = st.engine_id.clone();
        let mut salt = 0u64;
        let pdu = build_get_pdu(1, &[vec![1, 3, 6, 1, 2, 1, 1, 5, 0]]);
        // Engine time 10_000 s: outside the ±150 s window around
        // our engine time (~0 s, just started).
        let stale = build_request(&user, &engine_id, 1, 10_000, 103, &pdu, &mut salt);
        let resp = st.handle_message(&stale, &mut mib).expect("report");
        let dec = decode_message(&resp).unwrap();
        let rpdu = parse_pdu(&dec.scoped_pdu).unwrap();
        assert_eq!(rpdu.varbinds[1].0, OID_USM_NOT_IN_TIME_WINDOWS.to_vec());
        assert_eq!(st.not_in_time_windows, 1);
    }

    #[test]
    fn des_priv_roundtrip_md5() {
        // MD5 auth + DES priv (RFC 3414 classic combination).
        let mut st = SnmpV3State::new();
        st.add_user(
            "des-user",
            "g",
            Some((AuthProto::Md5, "maplesyrup")),
            Some((PrivProto::Des, "maplesyrup")),
        )
        .unwrap();
        let user = st.users[0].clone();
        let mut mib = test_mib();
        let engine_id = st.engine_id.clone();
        let mut salt = 0u64;
        let pdu = build_get_pdu(1, &[vec![1, 3, 6, 1, 2, 1, 1, 3, 0]]);
        let req = build_request(&user, &engine_id, 1, st.engine_time(), 104, &pdu, &mut salt);
        let resp = st.handle_message(&req, &mut mib).expect("DES response");
        let dec = decode_message(&resp).unwrap();
        let plain = decrypt_scoped(
            PrivProto::Des,
            &user.priv_key,
            &dec.priv_params,
            dec.engine_boots,
            dec.engine_time,
            &dec.scoped_pdu,
        )
        .expect("DES decrypts");
        let rpdu = parse_pdu(&plain).unwrap();
        assert_eq!(rpdu.error_status, 0);
        assert_eq!(rpdu.varbinds[0].1, V3Value::TimeTicks(12345));
    }

    #[test]
    fn set_accepts_writable_and_rejects_readonly() {
        let mut st = agent_with_user();
        let user = user_of(&st);
        let mut mib = test_mib();
        let engine_id = st.engine_id.clone();
        let mut salt = 0u64;
        let req_id = 105;
        // SET sysLocation.0 = "rack-4" (writable) + ifAdminStatus.2 = 1 (up).
        let set = build_set_pdu(
            req_id,
            vec![
                (
                    vec![1, 3, 6, 1, 2, 1, 1, 6, 0],
                    V3Value::OctetString(b"rack-4".to_vec()),
                ),
                (
                    vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 7, 2],
                    V3Value::Integer(1),
                ),
            ],
        );
        let req = build_request(&user, &engine_id, 1, st.engine_time(), 105, &set, &mut salt);
        let resp = st.handle_message(&req, &mut mib).expect("SET response");
        let dec = decode_message(&resp).unwrap();
        let plain = decrypt_scoped(
            PrivProto::Aes256,
            &user.priv_key,
            &dec.priv_params,
            dec.engine_boots,
            dec.engine_time,
            &dec.scoped_pdu,
        )
        .unwrap();
        let rpdu = parse_pdu(&plain).unwrap();
        assert_eq!(rpdu.error_status, 0);
        assert_eq!(mib.sys_location, "rack-4");
        assert_eq!(mib.if_admin, vec![(1, true), (2, true)]);
        // SET sysDescr.0 (read-only) -> notWritable (17), nothing applied.
        let bad_set = build_set_pdu(
            req_id + 1,
            vec![(
                vec![1, 3, 6, 1, 2, 1, 1, 1, 0],
                V3Value::OctetString(b"hacked".to_vec()),
            )],
        );
        let req2 = build_request(&user, &engine_id, 1, st.engine_time(), 106, &bad_set, &mut salt);
        let resp2 = st.handle_message(&req2, &mut mib).expect("SET error response");
        let dec2 = decode_message(&resp2).unwrap();
        let plain2 = decrypt_scoped(
            PrivProto::Aes256,
            &user.priv_key,
            &dec2.priv_params,
            dec2.engine_boots,
            dec2.engine_time,
            &dec2.scoped_pdu,
        )
        .unwrap();
        let rpdu2 = parse_pdu(&plain2).unwrap();
        assert_eq!(rpdu2.error_status, ERR_NOT_WRITABLE);
        assert_eq!(rpdu2.error_index, 1);
        assert_eq!(mib.sys_descr, "Drones router");
        // SET sysName.0 with the wrong type (Integer) -> wrongType (7).
        let wrong_type = build_set_pdu(
            req_id + 2,
            vec![(vec![1, 3, 6, 1, 2, 1, 1, 5, 0], V3Value::Integer(1))],
        );
        let req3 = build_request(&user, &engine_id, 1, st.engine_time(), 107, &wrong_type, &mut salt);
        let resp3 = st.handle_message(&req3, &mut mib).expect("SET error response");
        let dec3 = decode_message(&resp3).unwrap();
        let plain3 = decrypt_scoped(
            PrivProto::Aes256,
            &user.priv_key,
            &dec3.priv_params,
            dec3.engine_boots,
            dec3.engine_time,
            &dec3.scoped_pdu,
        )
        .unwrap();
        assert_eq!(parse_pdu(&plain3).unwrap().error_status, ERR_WRONG_TYPE);
        // SET an unknown OID -> noSuchName (2).
        let unknown = build_set_pdu(
            req_id + 3,
            vec![(vec![1, 3, 6, 1, 2, 1, 1, 99, 0], V3Value::OctetString(b"x".to_vec()))],
        );
        let req4 = build_request(&user, &engine_id, 1, st.engine_time(), 108, &unknown, &mut salt);
        let resp4 = st.handle_message(&req4, &mut mib).expect("SET error response");
        let dec4 = decode_message(&resp4).unwrap();
        let plain4 = decrypt_scoped(
            PrivProto::Aes256,
            &user.priv_key,
            &dec4.priv_params,
            dec4.engine_boots,
            dec4.engine_time,
            &dec4.scoped_pdu,
        )
        .unwrap();
        assert_eq!(parse_pdu(&plain4).unwrap().error_status, ERR_NO_SUCH_OBJECT);
        assert_eq!(st.set_requests, 4);
    }

    #[test]
    fn set_outside_write_view_is_authorization_error() {
        let mut st = SnmpV3State::new();
        st.add_user(
            "ro-user",
            "ro-group",
            Some((AuthProto::Sha1, "auth-pw")),
            None,
        )
        .unwrap();
        st.add_view(SnmpView {
            name: "ro".to_string(),
            subtree: vec![1, 3, 6, 1, 2, 1, 1],
            included: true,
        });
        st.add_group(SnmpGroup {
            name: "ro-group".to_string(),
            level: SecurityLevel::AuthNoPriv,
            read_view: "ro".to_string(),
            write_view: String::new(), // no write view
        });
        let user = st.users[0].clone();
        let mut mib = test_mib();
        let engine_id = st.engine_id.clone();
        let mut salt = 0u64;
        let set = build_set_pdu(
            1,
            vec![(
                vec![1, 3, 6, 1, 2, 1, 1, 6, 0],
                V3Value::OctetString(b"rack-9".to_vec()),
            )],
        );
        let req = build_request(&user, &engine_id, 1, st.engine_time(), 109, &set, &mut salt);
        let resp = st.handle_message(&req, &mut mib).expect("SET error response");
        let dec = decode_message(&resp).unwrap();
        let rpdu = parse_pdu(&dec.scoped_pdu).unwrap();
        assert_eq!(rpdu.error_status, ERR_AUTHORIZATION);
        assert_eq!(mib.sys_location, "");
    }

    #[test]
    fn aes192_with_md5_auth_is_rejected_at_user_creation() {
        let mut st = SnmpV3State::new();
        let err = st
            .add_user(
                "bad",
                "g",
                Some((AuthProto::Md5, "pw")),
                Some((PrivProto::Aes256, "pw")),
            )
            .expect_err("MD5 cannot supply a 32-byte AES-256 key");
        assert!(err.contains("32-byte"));
        // SHA-256 auth + AES-256 priv is fine.
        assert!(st
            .add_user(
                "good",
                "g",
                Some((AuthProto::Sha256, "pw")),
                Some((PrivProto::Aes256, "pw")),
            )
            .is_ok());
        // Privacy without auth is rejected.
        assert!(st
            .add_user("noauth", "g", None, Some((PrivProto::Aes128, "pw")))
            .is_err());
    }

    #[test]
    fn getnext_walks_and_getbulk_works() {
        let mut st = agent_with_user();
        let user = user_of(&st);
        let mut mib = test_mib();
        let engine_id = st.engine_id.clone();
        let mut salt = 0u64;
        // GETNEXT on sysDescr.0 -> sysObjectID.0.
        let pdu = V3Pdu {
            kind: PduKind::GetNext,
            request_id: 1,
            error_status: 0,
            error_index: 0,
            varbinds: vec![(vec![1, 3, 6, 1, 2, 1, 1, 1, 0], V3Value::Null)],
            non_repeaters: 0,
            max_repetitions: 0,
        };
        let req = build_request(&user, &engine_id, 1, st.engine_time(), 110, &pdu, &mut salt);
        let resp = st.handle_message(&req, &mut mib).expect("GETNEXT response");
        let dec = decode_message(&resp).unwrap();
        let plain = decrypt_scoped(
            PrivProto::Aes256,
            &user.priv_key,
            &dec.priv_params,
            dec.engine_boots,
            dec.engine_time,
            &dec.scoped_pdu,
        )
        .unwrap();
        let rpdu = parse_pdu(&plain).unwrap();
        assert_eq!(rpdu.varbinds[0].0, vec![1, 3, 6, 1, 2, 1, 1, 2, 0]);
        // GETBULK from sysDescr.0, 0 non-repeaters, 3 repetitions.
        let bulk = V3Pdu {
            kind: PduKind::GetBulk,
            request_id: 2,
            error_status: 0,
            error_index: 0,
            varbinds: vec![(vec![1, 3, 6, 1, 2, 1, 1, 1, 0], V3Value::Null)],
            non_repeaters: 0,
            max_repetitions: 3,
        };
        let req2 = build_request(&user, &engine_id, 1, st.engine_time(), 111, &bulk, &mut salt);
        let resp2 = st.handle_message(&req2, &mut mib).expect("GETBULK response");
        let dec2 = decode_message(&resp2).unwrap();
        let plain2 = decrypt_scoped(
            PrivProto::Aes256,
            &user.priv_key,
            &dec2.priv_params,
            dec2.engine_boots,
            dec2.engine_time,
            &dec2.scoped_pdu,
        )
        .unwrap();
        let rpdu2 = parse_pdu(&plain2).unwrap();
        assert_eq!(rpdu2.varbinds.len(), 3);
        assert_eq!(rpdu2.varbinds[0].0, vec![1, 3, 6, 1, 2, 1, 1, 2, 0]);
        assert_eq!(rpdu2.varbinds[1].0, vec![1, 3, 6, 1, 2, 1, 1, 3, 0]);
        assert_eq!(rpdu2.varbinds[2].0, vec![1, 3, 6, 1, 2, 1, 1, 4, 0]);
    }

    #[test]
    fn ber_roundtrip_and_message_vectors() {
        // Fixed byte vector: a noAuthNoPriv GET for sysDescr.0
        // encodes and decodes to the same fields.
        let pdu = build_get_pdu(42, &[vec![1, 3, 6, 1, 2, 1, 1, 1, 0]]);
        let scoped = encode_scoped_pdu(&[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 1], &pdu);
        let msg = encode_message_parts(
            42,
            SecurityLevel::NoAuthNoPriv,
            &[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            1,
            5,
            "guest",
            &[],
            &[],
            &scoped,
        );
        let dec = decode_message(&msg).expect("message decodes");
        assert_eq!(dec.version, 3);
        assert_eq!(dec.msg_id, 42);
        assert_eq!(dec.level, SecurityLevel::NoAuthNoPriv);
        assert_eq!(dec.username, "guest");
        assert_eq!(dec.engine_boots, 1);
        assert_eq!(dec.engine_time, 5);
        let parsed = parse_pdu(&dec.scoped_pdu).expect("scopedPDU parses");
        assert_eq!(parsed.kind, PduKind::Get);
        assert_eq!(parsed.request_id, 42);
        // OID + integer BER round-trips.
        for oid in [vec![1, 3, 6, 1, 2, 1, 1, 1, 0], vec![1, 3, 6, 1, 4, 1, 99999]] {
            assert_eq!(ber_decode_oid(&ber_oid_content(&oid)), Some(oid));
        }
        for v in [0i64, 1, 127, 128, -1, -128, 65535] {
            assert_eq!(ber_decode_integer(&ber_integer_content(v)), Some(v));
        }
        assert!(decode_message(&[]).is_none());
        assert!(decode_message(&msg[..10]).is_none());
    }

    #[test]
    fn save_lines_never_leak_passwords() {
        let st = agent_with_user();
        let save = st.save_lines();
        assert!(save.iter().any(|l| l.contains("snmp-server user admin admin-group v3")));
        assert!(save.iter().all(|l| !l.contains("auth-password") && !l.contains("priv-password")));
        assert!(st.show_lines().iter().any(|l| l.contains("Engine boots")));
    }
}
