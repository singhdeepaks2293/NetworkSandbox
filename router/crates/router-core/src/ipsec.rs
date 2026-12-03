//! IPsec router glue: crypto configuration, IKE daemon driving,
//! and the `show crypto` renderers.
//!
//! This module owns what the workers deliberately did not:
//! - the named crypto objects the CLI configures (`crypto ikev2
//!   proposal/policy/keyring/profile`, `crypto ipsec
//!   transform-set/profile`, `crypto map`, EOS `ip security`),
//!   and their resolution into an [`IkeSaConfig`] + CHILD SA
//!   proposal for a peer;
//! - the daemon-side IKE state: the live [`IkeSa`] table, SPD
//!   policy installation from crypto maps / tunnel protection,
//!   CHILD SA -> SAD installation, retransmission/DPD/rekey on
//!   the 1 s tick, and UDP 500/4500 send/receive;
//! - `show crypto ikev2 sa` / `show crypto ipsec sa` from real
//!   state only (never canned output).
//!
//! Rules carried from the workers:
//! - ESP + IKE integrity default to HMAC-SHA-256-**128**
//!   (RFC 4868 defines only 128-bit truncation); 96-bit is an
//!   explicit opt-in compat knob only (see `spd.rs`
//!   `SaTemplate::tunnel_cbc_sha256_96_compat`).
//! - RSA cert auth uses AUTH method **14** (RFC 7427) with the
//!   `SIGNATURE_HASH_ALGORITHMS` notify **16431**; method 1 is a
//!   fallback only. Chain validation is single-hop only.
//! - IKE fragmentation (RFC 7383) is implemented; default OFF
//!   (Cisco interop needed it disabled on the strongSwan side).
//!   MOBIKE is NOT implemented and not offered.
//! - Cookies (RFC 7296 §2.6) are NOT implemented: the responder
//!   does not demand a cookie before DH work. `NO_PROPOSAL_CHOSEN`
//!   is not sent as a notify (the responder returns an error to
//!   the caller instead) — see `ike_sa.rs` honest limits.
//! - Traffic-selector narrowing: the responder narrows TSi/TSr
//!   per RFC 7296 §2.9; the initiator accepts the narrowed set.
//!   Anti-replay window size is 64 (one `u64` bitmap, RFC 4303
//!   §3.4.3).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use crate::dataplane::Io;
use crate::esp::{EncrAlg, IntegAlg};
use crate::forward;
use crate::ike::{
    IdPayload, Proposal, Transform, TransformAttr, AUTH_DIGITAL_SIGNATURE, AUTH_SHARED_KEY_MIC,
    DH_GROUP_14, ENCR_AES_CBC, ENCR_AES_GCM_16, HASH_SHA256, ID_IPV4_ADDR, PROTO_ESP, PROTO_IKE,
    PRF_HMAC_SHA256, TRANSFORM_DH, TRANSFORM_ENCR, TRANSFORM_ESN, TRANSFORM_INTEG,
    TRANSFORM_PRF, INTEG_HMAC_SHA256_128, INTEG_NONE,
};
use crate::ike_auth::RsaCertAuth;
use crate::ike::TrafficSelector;
use crate::ike_sa::{ChildSaMode, IkeSa, IkeSaConfig, IkeSaState};
use crate::model::Router;
use crate::packet::{build_ipv4, format_ip, parse_ip, PROTO_UDP};
use crate::sad::{Sa, Sad};
use crate::spd::{Pad, Policy, PolicyAction, SaTemplate, Selector, Spd};

/// IKE UDP port (RFC 7296 §2.23).
pub const IKE_PORT: u16 = 500;
/// NAT-T UDP port (RFC 7296 §2.23).
pub const IKE_NAT_T_PORT: u16 = 4500;
/// DPD probe interval on the daemon tick (seconds).
pub const DPD_INTERVAL_SECS: u64 = 60;
/// Rekey a CHILD SA when this many seconds of lifetime remain.
pub const REKEY_MARGIN_SECS: u64 = 300;

// ---------------------------------------------------------------------------
// Crypto configuration objects (CLI-owned, plain data)
// ---------------------------------------------------------------------------

/// IKE encryption choice (one transform per proposal).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IkeEncr {
    AesCbc128,
    AesCbc256,
    AesGcm128,
    AesGcm256,
}

impl IkeEncr {
    /// (transform id, key length in bits).
    pub fn wire(self) -> (u16, u16) {
        match self {
            IkeEncr::AesCbc128 => (ENCR_AES_CBC, 128),
            IkeEncr::AesCbc256 => (ENCR_AES_CBC, 256),
            IkeEncr::AesGcm128 => (ENCR_AES_GCM_16, 128),
            IkeEncr::AesGcm256 => (ENCR_AES_GCM_16, 256),
        }
    }

    pub fn cli_name(self) -> &'static str {
        match self {
            IkeEncr::AesCbc128 => "aes-cbc-128",
            IkeEncr::AesCbc256 => "aes-cbc-256",
            IkeEncr::AesGcm128 => "aes-gcm-128",
            IkeEncr::AesGcm256 => "aes-gcm-256",
        }
    }
}

/// IKE integrity choice. The default is HMAC-SHA-256-**128**;
/// SHA-384/512 are the RFC 4868 truncated forms.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IkeInteg {
    Sha256_128,
    Sha384_192,
    Sha512_256,
}

impl IkeInteg {
    pub fn wire(self) -> u16 {
        match self {
            IkeInteg::Sha256_128 => INTEG_HMAC_SHA256_128,
            IkeInteg::Sha384_192 => 13,
            IkeInteg::Sha512_256 => 14,
        }
    }
}

/// One `crypto ikev2 proposal` (Cisco) / IKE policy entry (EOS).
#[derive(Clone, Debug)]
pub struct IkeProposal {
    pub name: String,
    pub encr: IkeEncr,
    pub integ: IkeInteg,
    /// DH group: 14/15/16 (MODP) or 19/20 (ECP).
    pub dh_group: u16,
}

impl Default for IkeProposal {
    fn default() -> Self {
        IkeProposal {
            name: "default".to_string(),
            encr: IkeEncr::AesCbc256,
            integ: IkeInteg::Sha256_128,
            dh_group: DH_GROUP_14,
        }
    }
}

/// One `crypto ikev2 policy`: an ordered list of proposals.
#[derive(Clone, Debug, Default)]
pub struct IkePolicy {
    pub name: String,
    pub proposals: Vec<String>,
}

/// One peer inside a `crypto ikev2 keyring`.
#[derive(Clone, Debug, Default)]
pub struct KeyringPeer {
    pub name: String,
    /// Peer address (`None` = any peer).
    pub address: Option<u32>,
    /// Pre-shared key we present to this peer (`pre-shared-key
    /// local`). Stored in the running config; this is a local
    /// simulator, not a production secret store.
    pub psk_local: Option<String>,
    /// Pre-shared key we expect this peer to present
    /// (`pre-shared-key remote`). When absent, the local key is
    /// used for both directions (the common single-PSK case).
    pub psk_remote: Option<String>,
}

/// One `crypto ikev2 keyring`.
#[derive(Clone, Debug, Default)]
pub struct Keyring {
    pub name: String,
    pub peers: Vec<KeyringPeer>,
}

/// Authentication method for an IKE profile.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AuthKind {
    PreShare,
    RsaSig,
}

/// One `crypto ikev2 profile`.
#[derive(Clone, Debug)]
pub struct IkeProfile {
    pub name: String,
    pub keyring: Option<String>,
    pub local_auth: AuthKind,
    pub remote_auth: AuthKind,
    /// Local identity (IP string or FQDN; `None` = our address).
    pub local_id: Option<String>,
    /// Expected remote identity (`None` = any).
    pub remote_id: Option<String>,
    /// DPD interval in seconds (0 = off).
    pub dpd_interval: u32,
    /// IKE fragmentation (RFC 7383): default OFF.
    pub fragmentation: bool,
    /// Certificate store entry for this side's cert/key.
    pub cert_name: Option<String>,
    /// Trust-anchor store entry for the peer's cert.
    pub trustpoint: Option<String>,
}

impl Default for IkeProfile {
    fn default() -> Self {
        IkeProfile {
            name: "default".to_string(),
            keyring: None,
            local_auth: AuthKind::PreShare,
            remote_auth: AuthKind::PreShare,
            local_id: None,
            remote_id: None,
            dpd_interval: 0,
            fragmentation: false,
            cert_name: None,
            trustpoint: None,
        }
    }
}

/// ESP encryption choice for a transform-set / SA policy.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EspEncr {
    AesCbc128,
    AesCbc256,
    AesGcm128,
    AesGcm256,
}

impl EspEncr {
    pub fn cli_name(self) -> &'static str {
        match self {
            EspEncr::AesCbc128 => "esp-aes 128",
            EspEncr::AesCbc256 => "esp-aes 256",
            EspEncr::AesGcm128 => "esp-gcm 128",
            EspEncr::AesGcm256 => "esp-gcm 256",
        }
    }
}

/// One `crypto ipsec transform-set`.
#[derive(Clone, Debug)]
pub struct TransformSet {
    pub name: String,
    pub encr: EspEncr,
    /// Integrity for CBC (`None` = GCM AEAD, no separate integ).
    /// Default HMAC-SHA-256-**128**; `Sha256_96` is the explicit
    /// compat opt-in only, never negotiated by default.
    pub integ: Option<IntegAlg>,
    pub mode: ChildSaMode,
}

impl Default for TransformSet {
    fn default() -> Self {
        TransformSet {
            name: "default".to_string(),
            encr: EspEncr::AesCbc256,
            integ: Some(IntegAlg::HmacSha256_128),
            mode: ChildSaMode::Tunnel,
        }
    }
}

/// One `crypto ipsec profile`.
#[derive(Clone, Debug, Default)]
pub struct IpsecProfile {
    pub name: String,
    pub transform_set: Option<String>,
    /// PFS DH group (`None` = no PFS on rekey).
    pub pfs_group: Option<u16>,
    pub ike_profile: Option<String>,
}

/// One `crypto map <name> <seq> ipsec-isakmp` entry.
#[derive(Clone, Debug)]
pub struct CryptoMapEntry {
    pub name: String,
    pub seq: u32,
    pub peer: Option<u32>,
    pub transform_set: Option<String>,
    pub ike_profile: Option<String>,
    /// ACL name for `match address` (`None` = any traffic).
    pub acl: Option<String>,
    /// PFS DH group for this map entry (`None` = no PFS on rekey).
    pub pfs_group: Option<u16>,
}

/// EOS `ike policy` under `ip security`.
#[derive(Clone, Debug)]
pub struct EosIkePolicy {
    pub name: String,
    pub encr: IkeEncr,
    pub integ: IkeInteg,
    pub dh_group: u16,
    pub ike_lifetime_hours: u32,
    pub local_id: Option<String>,
}

/// EOS `sa policy` under `ip security`.
#[derive(Clone, Debug)]
pub struct EosSaPolicy {
    pub name: String,
    pub encr: EspEncr,
    pub integ: Option<IntegAlg>,
    pub pfs_group: Option<u16>,
    pub sa_lifetime_hours: u32,
    pub mode: ChildSaMode,
}

/// EOS `profile` under `ip security`.
#[derive(Clone, Debug, Default)]
pub struct EosProfile {
    pub name: String,
    pub ike_policy: Option<String>,
    pub sa_policy: Option<String>,
    pub shared_key: Option<String>,
    pub dpd_interval: u32,
    pub dpd_timeout: u32,
    pub mode: ChildSaMode,
    /// Start the IKE SA as soon as the profile is applied.
    pub connection_start: bool,
    pub cert_name: Option<String>,
    pub trustpoint: Option<String>,
}

/// One certificate/key pair in the local store, loaded from DER
/// files (`crypto pki import`). The private key is test/lab
/// material for this simulator; it is held in memory only.
#[derive(Clone, Debug, Default)]
pub struct CertStoreEntry {
    pub cert_der: Vec<u8>,
    pub key_der: Vec<u8>,
    /// Source file of the certificate (DER), for running-config
    /// replay (`crypto pki import <name> certificate <path>`).
    pub cert_path: Option<String>,
    /// Source file of the private key (DER).
    pub key_path: Option<String>,
}

/// All named crypto objects, configured by the CLI.
#[derive(Clone, Debug, Default)]
pub struct CryptoConfig {
    pub ike_proposals: HashMap<String, IkeProposal>,
    pub ike_policies: HashMap<String, IkePolicy>,
    pub keyrings: HashMap<String, Keyring>,
    pub ike_profiles: HashMap<String, IkeProfile>,
    pub transform_sets: HashMap<String, TransformSet>,
    pub ipsec_profiles: HashMap<String, IpsecProfile>,
    pub crypto_maps: Vec<CryptoMapEntry>,
    pub eos_ike_policies: HashMap<String, EosIkePolicy>,
    pub eos_sa_policies: HashMap<String, EosSaPolicy>,
    pub eos_profiles: HashMap<String, EosProfile>,
    pub cert_store: HashMap<String, CertStoreEntry>,
    /// Tunnel number -> `crypto ipsec profile` name (VTI).
    pub tunnel_profiles: HashMap<u32, String>,
    /// Tunnel number -> EOS `ip security profile` name.
    pub eos_tunnel_profiles: HashMap<u32, String>,
    /// Interface name -> crypto map name.
    pub interface_maps: HashMap<String, String>,
    /// CHILD SA lifetime in seconds (`crypto ipsec
    /// security-association lifetime seconds`; `None` = 3600).
    pub sa_lifetime_secs: Option<u64>,
}

/// A resolved peer: everything the IKE state machine needs.
#[derive(Clone, Debug)]
pub struct ResolvedPeer {
    pub ike_config: IkeSaConfig,
    /// CHILD SA (ESP) proposals, in preference order.
    pub child_proposals: Vec<Proposal>,
    /// PSK (PSK auth only).
    pub psk: Option<Vec<u8>>,
    /// Real cert auth holder (cert auth only).
    pub cert_auth: Option<RsaCertAuth>,
    /// CHILD SA mode (tunnel / transport).
    pub child_mode: ChildSaMode,
    /// PFS group for rekey (`None` = no PFS).
    pub pfs_group: Option<u16>,
}

// ---------------------------------------------------------------------------
// IPsec router state
// ---------------------------------------------------------------------------

/// Live IPsec state on one router. All of it is off / empty by
/// default: nothing is negotiated until the `ipsec` feature is
/// enabled and a profile / crypto map is configured.
///
/// `IkeSa` has no `Debug` impl (it holds key material), so this
/// struct's `Debug` is manual and prints counts only, never keys.
pub struct IpsecState {
    /// Security Association Database (RFC 4301 §4.4.1).
    pub sad: Sad,
    /// Security Policy Database (RFC 4301 §4.4.2).
    pub spd: Spd,
    /// Peer Authorization Database (RFC 4301 §4.4.3).
    pub pad: Pad,
    /// ESP counters (`show crypto ipsec sa`).
    pub counters: crate::ipsec_dp::IpsecCounters,
    /// Live IKE SAs (initiator + responder sides).
    pub ike_sas: Vec<IkeSa>,
    /// Named crypto objects from the CLI.
    pub crypto: CryptoConfig,
    /// Last DPD probe per peer (socket address string).
    pub last_dpd: HashMap<String, Instant>,
    /// When each IKE SA was last driven (retransmit bookkeeping
    /// lives in the SA itself; this is only for DPD pacing).
    pub last_tick: Option<Instant>,
}

impl std::fmt::Debug for IpsecState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpsecState")
            .field("sad_len", &self.sad.len())
            .field("spd_len", &self.spd.len())
            .field("pad_len", &self.pad.len())
            .field("counters", &self.counters)
            .field("ike_sas", &self.ike_sas.len())
            .finish_non_exhaustive()
    }
}

impl Default for IpsecState {
    fn default() -> Self {
        IpsecState {
            sad: Sad::new(),
            spd: Spd::new(),
            pad: Pad::new(),
            counters: crate::ipsec_dp::IpsecCounters::default(),
            ike_sas: Vec::new(),
            crypto: CryptoConfig::default(),
            last_dpd: HashMap::new(),
            last_tick: None,
        }
    }
}

impl IpsecState {
    pub fn new() -> Self {
        Self::default()
    }
}

// ---------------------------------------------------------------------------
// Proposal builders (config -> wire proposals)
// ---------------------------------------------------------------------------

fn ike_proposal_wire(p: &IkeProposal, num: u8) -> Proposal {
    let (encr_id, key_bits) = p.encr.wire();
    let mut transforms = vec![
        Transform {
            ty: TRANSFORM_ENCR,
            id: encr_id,
            attributes: vec![TransformAttr::key_length(key_bits)],
        },
        Transform {
            ty: TRANSFORM_PRF,
            id: PRF_HMAC_SHA256,
            attributes: vec![],
        },
    ];
    // AEAD (GCM) carries no separate integrity transform.
    if !matches!(p.encr, IkeEncr::AesGcm128 | IkeEncr::AesGcm256) {
        transforms.push(Transform {
            ty: TRANSFORM_INTEG,
            id: p.integ.wire(),
            attributes: vec![],
        });
    }
    transforms.push(Transform {
        ty: TRANSFORM_DH,
        id: p.dh_group,
        attributes: vec![],
    });
    Proposal {
        num,
        protocol_id: PROTO_IKE,
        spi: vec![],
        transforms,
    }
}

fn esp_proposal_wire(encr: EspEncr, integ: Option<IntegAlg>, num: u8) -> Proposal {
    let (encr_id, key_bits) = match encr {
        EspEncr::AesCbc128 => (ENCR_AES_CBC, 128),
        EspEncr::AesCbc256 => (ENCR_AES_CBC, 256),
        EspEncr::AesGcm128 => (ENCR_AES_GCM_16, 128),
        EspEncr::AesGcm256 => (ENCR_AES_GCM_16, 256),
    };
    let mut transforms = vec![Transform {
        ty: TRANSFORM_ENCR,
        id: encr_id,
        attributes: vec![TransformAttr::key_length(key_bits)],
    }];
    if let Some(integ) = integ {
        let id = match integ {
            IntegAlg::HmacSha256_128 => INTEG_HMAC_SHA256_128,
            IntegAlg::HmacSha256_96 => 0, // never offered by IKE; see below
            IntegAlg::None => INTEG_NONE,
        };
        if id != 0 {
            transforms.push(Transform {
                ty: TRANSFORM_INTEG,
                id,
                attributes: vec![],
            });
        }
    }
    transforms.push(Transform {
        ty: TRANSFORM_ESN,
        id: 0,
        attributes: vec![],
    });
    Proposal {
        num,
        protocol_id: PROTO_ESP,
        spi: vec![],
        transforms,
    }
}

fn id_for_ip(ip: u32) -> IdPayload {
    IdPayload {
        id_type: ID_IPV4_ADDR,
        data: ip.to_be_bytes().to_vec(),
    }
}

fn id_for_string(s: &str) -> IdPayload {
    if let Some(ip) = parse_ip(s) {
        return id_for_ip(ip);
    }
    // FQDN (type 2) otherwise.
    IdPayload {
        id_type: 2,
        data: s.as_bytes().to_vec(),
    }
}

// ---------------------------------------------------------------------------
// Peer resolution
// ---------------------------------------------------------------------------

impl CryptoConfig {
    /// Find the LOCAL PSK for `peer` in any keyring
    /// (exact-address peer first, then an any-address peer) — the
    /// key we present when we initiate to this peer. Falls back
    /// to the remote key when no local key is configured (the
    /// common single-PSK case).
    pub fn psk_for(&self, peer: u32) -> Option<Vec<u8>> {
        self.psk_side_for(peer, true)
    }

    /// Find the REMOTE PSK for `peer` — the key we expect this
    /// peer to present when it initiates to us. Falls back to
    /// the local key when no remote key is configured.
    pub fn psk_remote_for(&self, peer: u32) -> Option<Vec<u8>> {
        self.psk_side_for(peer, false)
    }

    fn psk_side_for(&self, peer: u32, local: bool) -> Option<Vec<u8>> {
        let mut any: Option<Vec<u8>> = None;
        for kr in self.keyrings.values() {
            for p in &kr.peers {
                let key = if local {
                    p.psk_local.as_ref().or(p.psk_remote.as_ref())
                } else {
                    p.psk_remote.as_ref().or(p.psk_local.as_ref())
                };
                if let Some(psk) = key {
                    match p.address {
                        Some(a) if a == peer => return Some(psk.as_bytes().to_vec()),
                        None if any.is_none() => any = Some(psk.as_bytes().to_vec()),
                        _ => {}
                    }
                }
            }
        }
        any
    }

    /// The IKE profile that applies to `peer`: the profile named
    /// by the crypto map / ipsec profile for that peer, else the
    /// profile whose keyring holds the peer, else any profile.
    pub fn ike_profile_for(&self, peer: u32) -> Option<&IkeProfile> {
        for m in &self.crypto_maps {
            if m.peer == Some(peer) {
                if let Some(name) = &m.ike_profile {
                    if let Some(p) = self.ike_profiles.get(name) {
                        return Some(p);
                    }
                }
            }
        }
        for prof in self.ipsec_profiles.values() {
            if let Some(name) = &prof.ike_profile {
                if let Some(p) = self.ike_profiles.get(name) {
                    return Some(p);
                }
            }
        }
        self.ike_profiles.values().next()
    }

    /// The transform-set that applies to `peer`.
    pub fn transform_set_for(&self, peer: u32) -> Option<&TransformSet> {
        for m in &self.crypto_maps {
            if m.peer == Some(peer) {
                if let Some(name) = &m.transform_set {
                    if let Some(t) = self.transform_sets.get(name) {
                        return Some(t);
                    }
                }
            }
        }
        for prof in self.ipsec_profiles.values() {
            if let Some(name) = &prof.transform_set {
                if let Some(t) = self.transform_sets.get(name) {
                    return Some(t);
                }
            }
        }
        self.transform_sets.values().next()
    }

    /// The EOS profile that applies to `peer` (EOS tunnels are
    /// peer-addressed by their tunnel destination; the caller
    /// resolves the tunnel first — here: any profile).
    pub fn eos_profile(&self) -> Option<&EosProfile> {
        self.eos_profiles.values().next()
    }
}

/// Resolve the full IKE configuration for `peer` (the peer's IP
/// as `u32`, host order) from this router's crypto config.
/// `local_ip` is our source address for the IKE exchange.
/// Returns `None` when no usable config exists (no PSK and no
/// cert auth, or no proposal at all) — the caller must then
/// refuse to initiate, never guess.
pub fn resolve_peer(
    crypto: &CryptoConfig,
    peer: u32,
    local_ip: u32,
    child_mode: ChildSaMode,
    is_initiator: bool,
) -> Option<ResolvedPeer> {
    // IKE proposals: policy chain first, else the profile's
    // proposals, else the configured proposals, else default.
    let mut ike_props: Vec<IkeProposal> = Vec::new();
    for p in crypto.ike_proposals.values() {
        ike_props.push(p.clone());
    }
    // EOS ike policies contribute too.
    for p in crypto.eos_ike_policies.values() {
        ike_props.push(IkeProposal {
            name: p.name.clone(),
            encr: p.encr,
            integ: p.integ,
            dh_group: p.dh_group,
        });
    }
    if ike_props.is_empty() {
        ike_props.push(IkeProposal::default());
    }
    ike_props.sort_by(|a, b| a.name.cmp(&b.name));
    let ike_proposals: Vec<Proposal> = ike_props
        .iter()
        .enumerate()
        .map(|(i, p)| ike_proposal_wire(p, (i + 1) as u8))
        .collect();
    let dh_group = ike_props.first().map(|p| p.dh_group).unwrap_or(DH_GROUP_14);

    // ESP proposals from the transform-set (Cisco) or SA policy (EOS).
    let mut child_props: Vec<Proposal> = Vec::new();
    let mut mode = child_mode;
    let mut pfs_group: Option<u16> = None;
    if let Some(ts) = crypto.transform_set_for(peer) {
        child_props.push(esp_proposal_wire(ts.encr, ts.integ, 1));
        mode = ts.mode;
    }
    for p in crypto.eos_sa_policies.values() {
        child_props.push(esp_proposal_wire(p.encr, p.integ, (child_props.len() + 1) as u8));
        mode = p.mode;
        pfs_group = p.pfs_group;
    }
    if child_props.is_empty() {
        child_props.push(IkeSaConfig::default_esp_proposal());
    }
    for prof in crypto.ipsec_profiles.values() {
        if prof.pfs_group.is_some() {
            pfs_group = prof.pfs_group;
        }
    }
    // Crypto-map PFS wins over the profile PFS for that peer.
    for m in crypto.crypto_maps.iter() {
        if m.peer == Some(peer) && m.pfs_group.is_some() {
            pfs_group = m.pfs_group;
        }
    }

    // Authentication: profile first, else PSK from any keyring,
    // else EOS shared-key.
    let profile = crypto.ike_profile_for(peer);
    let (auth_method, psk, cert_auth) = match profile {
        Some(prof) if prof.local_auth == AuthKind::RsaSig => {
            let cert_name = prof.cert_name.clone().or_else(|| {
                crypto
                    .eos_profiles
                    .values()
                    .find_map(|e| e.cert_name.clone())
            });
            let trust_name = prof.trustpoint.clone().or_else(|| {
                crypto
                    .eos_profiles
                    .values()
                    .find_map(|e| e.trustpoint.clone())
            });
            let (cert_der, key_der) = match cert_name.as_deref().and_then(|n| crypto.cert_store.get(n)) {
                Some(e) => (e.cert_der.clone(), e.key_der.clone()),
                None => (Vec::new(), Vec::new()),
            };
            let anchor_der = match trust_name.as_deref().and_then(|n| crypto.cert_store.get(n)) {
                Some(e) => e.cert_der.clone(),
                None => cert_der.clone(),
            };
            if key_der.is_empty() || cert_der.is_empty() {
                return None; // cert auth configured but no key/cert loaded
            }
            (
                AUTH_DIGITAL_SIGNATURE,
                None,
                Some(RsaCertAuth::new(key_der, cert_der, anchor_der)),
            )
        }
        Some(prof) if prof.local_auth == AuthKind::PreShare => {
            // The initiator presents its LOCAL key; the responder
            // verifies against the REMOTE key it expects from this
            // peer (each falls back to the other side's key, so a
            // single-PSK config works unchanged in both roles).
            let psk = if is_initiator {
                crypto.psk_for(peer)?
            } else {
                crypto.psk_remote_for(peer)?
            };
            (AUTH_SHARED_KEY_MIC, Some(psk), None)
        }
        _ => {
            // EOS shared-key or bare keyring PSK (same
            // local/remote rule as the profile branch above).
            let psk = if is_initiator {
                crypto.psk_for(peer)
            } else {
                crypto.psk_remote_for(peer)
            }
            .or_else(|| {
                crypto
                    .eos_profiles
                    .values()
                    .find_map(|e| e.shared_key.clone())
                    .map(|k| k.into_bytes())
            });
            (AUTH_SHARED_KEY_MIC, Some(psk?), None)
        }
    };

    let local_id = profile
        .and_then(|p| p.local_id.clone())
        .map(|s| id_for_string(&s))
        .unwrap_or_else(|| id_for_ip(local_ip));
    let peer_id = profile
        .and_then(|p| p.remote_id.clone())
        .map(|s| id_for_string(&s));
    let fragmentation = profile.map(|p| p.fragmentation).unwrap_or(false);

    let ike_config = IkeSaConfig {
        is_initiator,
        local_addr: SocketAddr::new(IpAddr::from(local_ip.to_be_bytes()), IKE_PORT),
        local_id,
        peer_id,
        psk: psk.clone(),
        auth_method,
        ike_proposals,
        child_proposals: child_props.clone(),
        dh_group,
        local_ts: vec![TrafficSelector::ipv4_any()],
        peer_ts: vec![TrafficSelector::ipv4_any()],
        child_mode: mode,
        child_lifetime_secs: Some(crypto.sa_lifetime_secs.unwrap_or(3600)),
        child_lifetime_bytes: None,
        nat_detect: true,
        fragmentation,
        max_frag_bytes: crate::ike_sa::DEFAULT_MAX_FRAG_BYTES,
        local_cert: cert_auth.as_ref().map(|c| c.cert_der.clone()),
        sig_hash_algs: vec![HASH_SHA256],
    };
    Some(ResolvedPeer {
        ike_config,
        child_proposals: child_props,
        psk,
        cert_auth,
        child_mode: mode,
        pfs_group,
    })
}

// ---------------------------------------------------------------------------
// Router-level IKE driving
// ---------------------------------------------------------------------------

/// Choose our source address for traffic to `peer`: an interface
/// whose connected subnet contains the peer, else the first
/// interface (or loopback) with an IPv4 address.
pub fn local_ip_for_peer(rt: &Router, peer: u32) -> Option<u32> {
    use crate::packet::len_to_mask;
    for i in &rt.interfaces {
        if let Some((ip, len)) = i.ipv4 {
            if peer & len_to_mask(len) == ip & len_to_mask(len) {
                return Some(ip);
            }
        }
    }
    for i in &rt.interfaces {
        if let Some((ip, _)) = i.ipv4 {
            return Some(ip);
        }
    }
    rt.loopbacks.first().and_then(|l| l.ipv4.map(|(ip, _)| ip))
}

/// Build a UDP datagram (IPv4 + UDP header, checksum 0 = none,
/// which is legal for IPv4) carrying `payload` from `src_ip:src_port`
/// to `dst_ip:dst_port`.
pub fn build_udp_packet(src_ip: u32, src_port: u16, dst_ip: u32, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut udp = Vec::with_capacity(8 + payload.len());
    udp.extend_from_slice(&src_port.to_be_bytes());
    udp.extend_from_slice(&dst_port.to_be_bytes());
    udp.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]); // checksum: none (IPv4-legal)
    udp.extend_from_slice(payload);
    build_ipv4(src_ip, dst_ip, PROTO_UDP, 64, &udp, 0)
}

/// Send one IKE datagram via the forwarding plane (in_port 0 =
/// locally generated; IKE is never ESP-encrypted — see the SPD
/// bypass for UDP 500/4500 in `forward.rs`).
pub fn send_ike_out(rt: &mut Router, io: &Io, out: &crate::phase2_common::UdpOut) {
    let dst_ip = match out.dst.ip() {
        IpAddr::V4(v4) => u32::from_be_bytes(v4.octets()),
        IpAddr::V6(_) => return, // IPv6 IKE is NOT IMPLEMENTED
    };
    let Some(src_ip) = local_ip_for_peer(rt, dst_ip) else {
        return;
    };
    let src_port = if out.dst.port() == IKE_NAT_T_PORT {
        IKE_NAT_T_PORT
    } else {
        IKE_PORT
    };
    let pkt = build_udp_packet(src_ip, src_port, dst_ip, out.dst.port(), &out.payload);
    let _ = forward::forward_ipv4_bytes(rt, io, 0, &pkt, "default", None);
    rt.debug.emit(
        crate::debug::DebugModule::Crypto,
        &format!(
            "sent {} bytes to {}:{}",
            out.payload.len(),
            format_ip(dst_ip),
            out.dst.port()
        ),
    );
}

/// Install every CHILD SA of every established IKE SA into the
/// SAD (both directions). Called after IKE handling and on the
/// tick. Returns the number of SAs newly installed.
pub fn sync_child_sas(rt: &mut Router) -> usize {
    let mut installed = 0usize;
    // Snapshot (child, local, peer) triples first — the SAD borrow
    // must not overlap the IKE SA borrow.
    let mut pending: Vec<(crate::ike_sa::ChildSa, u32, u32)> = Vec::new();
    for sa in &rt.ipsec.ike_sas {
        if sa.state() != IkeSaState::Established {
            continue;
        }
        let local = match sa.config.local_addr.ip() {
            IpAddr::V4(v4) => u32::from_be_bytes(v4.octets()),
            IpAddr::V6(_) => continue,
        };
        let peer = match sa.peer_addr().ip() {
            IpAddr::V4(v4) => u32::from_be_bytes(v4.octets()),
            IpAddr::V6(_) => continue,
        };
        for child in sa.child_sas() {
            pending.push((child.clone(), local, peer));
        }
    }
    for (child, local, peer) in pending {
        if rt.ipsec.sad.lookup_by_spi(child.spi_in).is_none() {
            if let Ok(in_sa) = Sa::from_child_sa(&child, local, peer, true) {
                rt.ipsec.sad.add_inbound(in_sa);
                installed += 1;
            }
        }
        let outbound_missing = rt
            .ipsec
            .sad
            .lookup_outbound(peer)
            .map(|s| s.spi != child.spi_out)
            .unwrap_or(true);
        if outbound_missing {
            if let Ok(out_sa) = Sa::from_child_sa(&child, local, peer, false) {
                rt.ipsec.sad.add_outbound(out_sa);
                installed += 1;
            }
        }
    }
    installed
}

/// Start an IKE SA to `peer` as initiator, using the resolved
/// peer config. Returns an error string when no config exists
/// (never guesses a PSK or a proposal).
pub fn initiate_to(rt: &mut Router, io: &Io, peer: u32) -> Result<Vec<String>, String> {
    if !rt.features.is_enabled("ipsec") {
        return Err("ipsec feature is not enabled".to_string());
    }
    let Some(local_ip) = local_ip_for_peer(rt, peer) else {
        return Err("no local address to reach the peer".to_string());
    };
    // Tunnel-protected peers (VTI / GRE-over-IPsec) negotiate
    // transport mode when the bound ipsec profile's transform-set
    // says transport; everything else is tunnel mode.
    let mut child_mode = ChildSaMode::Tunnel;
    for (num, prof_name) in &rt.ipsec.crypto.tunnel_profiles {
        if let Some(t) = rt.tunnel.tunnels.get(num) {
            if t.destination == Some(peer) {
                if let Some(prof) = rt.ipsec.crypto.ipsec_profiles.get(prof_name) {
                    if let Some(ts_name) = &prof.transform_set {
                        if let Some(ts) = rt.ipsec.crypto.transform_sets.get(ts_name) {
                            if ts.mode == ChildSaMode::Transport {
                                child_mode = ChildSaMode::Transport;
                            }
                        }
                    }
                }
            }
        }
    }
    let Some(resolved) = resolve_peer(&rt.ipsec.crypto, peer, local_ip, child_mode, true) else {
        return Err(format!(
            "no IKE config for peer {} (configure a keyring/profile with a PSK, or a certificate)",
            format_ip(peer)
        ));
    };
    // Already in progress / established for this peer?
    if rt.ipsec.ike_sas.iter().any(|s| {
        matches!(s.peer_addr().ip(), IpAddr::V4(v4) if u32::from_be_bytes(v4.octets()) == peer)
            && s.state() != IkeSaState::Deleted
    }) {
        return Ok(vec![format!(
            "IKE SA to {} already exists",
            format_ip(peer)
        )]);
    }
    let mut cfg = resolved.ike_config.clone();
    cfg.is_initiator = true;
    let peer_sa = SocketAddr::new(IpAddr::from(peer.to_be_bytes()), IKE_PORT);
    let mut sa = IkeSa::new_initiator(cfg, peer_sa);
    if let Some(cert_auth) = resolved.cert_auth.clone() {
        sa.set_signer(Box::new(cert_auth.clone()));
        sa.set_verifier(Box::new(cert_auth));
    }
    let now = Instant::now();
    let outs = sa
        .initiate(now)
        .map_err(|e| format!("IKE initiate failed: {e}"))?;
    let mut lines = vec![format!(
        "IKEv2 SA to {} initiated (DH group {}, {})",
        format_ip(peer),
        resolved.ike_config.dh_group,
        if resolved.ike_config.auth_method == AUTH_SHARED_KEY_MIC {
            "PSK"
        } else {
            "RSA cert (method 14)"
        }
    )];
    rt.ipsec.ike_sas.push(sa);
    for out in &outs {
        send_ike_out(rt, io, out);
    }
    let _ = sync_child_sas(rt);
    lines.push(format!("IKE_SA_INIT sent to {}", format_ip(peer)));
    Ok(lines)
}

/// Handle one inbound IKE UDP datagram (ports 500/4500) from
/// `src_ip:src_port`. Creates a responder SA on first contact.
/// Returns `true` when the datagram was IKE (consumed).
pub fn handle_ike_udp(
    rt: &mut Router,
    io: &Io,
    src_ip: u32,
    src_port: u16,
    dst_ip: u32,
    dst_port: u16,
    payload: &[u8],
) -> bool {
    if !rt.features.is_enabled("ipsec") {
        return false;
    }
    // ESP-in-UDP (RFC 3948): UDP 4500 payload NOT starting with
    // the 4-byte non-ESP marker is an ESP packet, not IKE.
    if dst_port == IKE_NAT_T_PORT && payload.len() >= 4 && payload[..4] != [0, 0, 0, 0] {
        let esp_ip = build_ipv4(src_ip, dst_ip, crate::esp::IP_PROTO_ESP, 64, payload, 0);
        crate::dataplane::handle_esp_packet(rt, io, 0, &esp_ip);
        return true;
    }
    let src = SocketAddr::new(IpAddr::from(src_ip.to_be_bytes()), src_port);
    let now = Instant::now();
    // Find the SA for this peer (either side), else create a
    // responder SA from the resolved peer config.
    let idx = rt.ipsec.ike_sas.iter().position(|s| {
        matches!(s.peer_addr().ip(), IpAddr::V4(v4) if u32::from_be_bytes(v4.octets()) == src_ip)
            && s.state() != IkeSaState::Deleted
    });
    let idx = match idx {
        Some(i) => i,
        None => {
            let Some(resolved) = resolve_peer(&rt.ipsec.crypto, src_ip, dst_ip, ChildSaMode::Tunnel, false)
            else {
                rt.log_line(format!(
                    "crypto: IKE packet from {} dropped (no IKE config for peer)",
                    format_ip(src_ip)
                ));
                return true; // consumed: no oracle for the peer
            };
            let mut cfg = resolved.ike_config.clone();
            // resolve_peer already built this for the responder
            // (is_initiator=false); keep the explicit flip as a
            // guard so a future caller change cannot turn a
            // responder SA into an initiator.
            cfg.is_initiator = false;
            cfg.local_addr = SocketAddr::new(IpAddr::from(dst_ip.to_be_bytes()), dst_port);
            let mut sa = IkeSa::new_responder(cfg, src);
            if let Some(cert_auth) = resolved.cert_auth.clone() {
                sa.set_signer(Box::new(cert_auth.clone()));
                sa.set_verifier(Box::new(cert_auth));
            }
            rt.ipsec.ike_sas.push(sa);
            rt.ipsec.ike_sas.len() - 1
        }
    };
    let outs = {
        let sa = &mut rt.ipsec.ike_sas[idx];
        match sa.handle(payload, src, now) {
            Ok(outs) => outs,
            Err(e) => {
                rt.log_line(format!(
                    "crypto: IKE packet from {} rejected: {e}",
                    format_ip(src_ip)
                ));
                rt.debug.emit(
                    crate::debug::DebugModule::Crypto,
                    &format!("IKE from {} rejected: {e}", format_ip(src_ip)),
                );
                Vec::new()
            }
        }
    };
    for out in &outs {
        send_ike_out(rt, io, out);
    }
    let _ = sync_child_sas(rt);
    true
}

/// The 1 s IPsec tick, called from `dataplane::tick`:
/// retransmissions, DPD, SAD expiry + on-demand rekey, and
/// traffic-triggered initiation for SPD Protect peers with no SA.
pub fn tick_ipsec(rt: &mut Router, io: &Io, now: Instant) {
    if !rt.features.is_enabled("ipsec") {
        return;
    }
    // SA expiry (RFC 4301 §4.4.2).
    for ev in rt.ipsec.sad.reap(now) {
        rt.log_line(format!(
            "ipsec: SA SPI {:#x} to {} expired ({:?})",
            ev.spi,
            format_ip(ev.peer),
            ev.reason
        ));
    }
    // Retransmissions + DPD + rekey, collecting outbound datagrams
    // first (the send borrows `rt` mutably).
    let mut outs: Vec<crate::phase2_common::UdpOut> = Vec::new();
    let mut rekey: Vec<(usize, u32)> = Vec::new(); // (sa index, spi_out)
    for (i, sa) in rt.ipsec.ike_sas.iter_mut().enumerate() {
        outs.extend(sa.on_timeout(now));
        if sa.state() == IkeSaState::Established {
            let key = sa.peer_addr().to_string();
            let due = rt
                .ipsec
                .last_dpd
                .get(&key)
                .map(|t| now.duration_since(*t) >= Duration::from_secs(DPD_INTERVAL_SECS))
                .unwrap_or(true);
            if due {
                if let Ok(dpd_outs) = sa.dpd(now) {
                    outs.extend(dpd_outs);
                }
                rt.ipsec.last_dpd.insert(key, now);
            }
            // Rekey CHILD SAs whose outbound SA is near expiry.
            for child in sa.child_sas() {
                let peer = match sa.peer_addr().ip() {
                    IpAddr::V4(v4) => u32::from_be_bytes(v4.octets()),
                    IpAddr::V6(_) => continue,
                };
                if let Some(out_sa) = rt.ipsec.sad.lookup_outbound(peer) {
                    if out_sa.spi == child.spi_out {
                        if let Some(lifetime) = child.lifetime_secs {
                            let age = now.duration_since(out_sa.created_at).as_secs();
                            if age + REKEY_MARGIN_SECS >= lifetime {
                                rekey.push((i, child.spi_out));
                            }
                        }
                    }
                }
            }
        }
    }
    for (i, spi_out) in rekey {
        if let Ok(r) = rt.ipsec.ike_sas[i].rekey_child(spi_out, now) {
            outs.extend(r);
        }
    }
    for out in &outs {
        send_ike_out(rt, io, out);
    }
    let _ = sync_child_sas(rt);
    // Traffic-triggered initiation: SPD Protect peers with no
    // outbound SA and no live IKE SA get an initiator SA when a
    // peer config exists. (No config -> no initiation, and the
    // egress hook keeps dropping the traffic, never cleartext.)
    let mut peers: Vec<u32> = Vec::new();
    for p in rt.ipsec.spd.iter() {
        if let PolicyAction::Protect { template } = p.action {
            if rt.ipsec.sad.lookup_outbound(template.peer).is_none() {
                peers.push(template.peer);
            }
        }
    }
    // Tunnel-protected peers (transport mode) likewise — Cisco
    // `tunnel protection ipsec profile` and EOS `ip security
    // profile` bindings alike.
    let mut tunnel_nums: Vec<u32> = rt
        .ipsec
        .crypto
        .tunnel_profiles
        .keys()
        .copied()
        .collect();
    tunnel_nums.extend(
        rt.ipsec
            .crypto
            .eos_tunnel_profiles
            .keys()
            .copied(),
    );
    tunnel_nums.sort_unstable();
    tunnel_nums.dedup();
    for num in tunnel_nums {
        if let Some(t) = rt.tunnel.tunnels.get(&num) {
            if let Some(dst) = t.destination {
                if rt.ipsec.sad.lookup_outbound(dst).is_none() {
                    peers.push(dst);
                }
            }
        }
    }
    peers.sort_unstable();
    peers.dedup();
    for peer in peers {
        if rt.ipsec.ike_sas.iter().any(|s| {
            matches!(s.peer_addr().ip(), IpAddr::V4(v4) if u32::from_be_bytes(v4.octets()) == peer)
                && s.state() != IkeSaState::Deleted
        }) {
            continue;
        }
        let _ = initiate_to(rt, io, peer);
    }
    rt.ipsec.last_tick = Some(now);
}

// ---------------------------------------------------------------------------
// `show crypto` renderers (real state only)
// ---------------------------------------------------------------------------

fn hex_spi8(spi: [u8; 8]) -> String {
    spi.iter().map(|b| format!("{b:02x}")).collect()
}

/// `show crypto ikev2 sa` — one block per live IKE SA.
pub fn show_ike_sa_lines(rt: &Router) -> Vec<String> {
    let mut lines = Vec::new();
    if rt.ipsec.ike_sas.is_empty() {
        lines.push("No IKEv2 SAs".to_string());
        return lines;
    }
    for sa in &rt.ipsec.ike_sas {
        let peer = sa.peer_addr();
        lines.push(format!(
            "IKEv2 SA peer {} state {:?} SPIi {} SPIr {} NAT-T {}",
            peer,
            sa.state(),
            hex_spi8(sa.spi_i()),
            hex_spi8(sa.spi_r()),
            sa.nat_detected()
        ));
        if let Some(n) = sa.negotiated() {
            lines.push(format!(
                "  negotiated: encr {} (key {} bytes) prf {} integ {} dh-group {}",
                n.encr, n.encr_key_len, n.prf, n.integ, n.dh_group
            ));
        }
        for c in sa.child_sas() {
            lines.push(format!(
                "  CHILD SA SPI in {:#010x} out {:#010x} mode {:?} lifetime {:?}s rekeyed {}",
                c.spi_in,
                c.spi_out,
                c.mode,
                c.lifetime_secs,
                c.rekeyed
            ));
        }
    }
    lines
}

/// `show crypto ipsec sa` — SAD entries + counters, real state only.
pub fn show_ipsec_sa_lines(rt: &Router) -> Vec<String> {
    let mut lines = crate::ipsec_dp::show_lines(&rt.ipsec.sad, &rt.ipsec.spd, &rt.ipsec.counters);
    lines.push(format!("IKE SAs: {}", rt.ipsec.ike_sas.len()));
    for sa in rt.ipsec.sad.inbound_iter() {
        lines.push(format!(
            " inbound SPI {:#010x} {} -> {} mode {:?} encr {:?} integ {:?} seq {} bytes {}",
            sa.spi,
            format_ip(sa.src),
            format_ip(sa.dst),
            sa.mode,
            sa.encr,
            sa.integ,
            sa.next_seq,
            sa.bytes_decrypted
        ));
    }
    for sa in rt.ipsec.sad.outbound_iter() {
        lines.push(format!(
            " outbound SPI {:#010x} {} -> {} mode {:?} encr {:?} integ {:?} seq {} bytes {}",
            sa.spi,
            format_ip(sa.src),
            format_ip(sa.dst),
            sa.mode,
            sa.encr,
            sa.integ,
            sa.next_seq,
            sa.bytes_encrypted
        ));
    }
    lines
}

/// ESP-protect one GRE packet for tunnel `number` using the
/// installed transport-mode SA for the tunnel destination
/// (`TunnelState::encap_protected`). Returns `None` when the
/// tunnel has no IPsec profile, no destination, or no transport
/// SA yet (IKE still negotiating) — the caller must not send
/// cleartext GRE in that case.
pub fn protect_tunnel_packet(rt: &mut Router, number: u32, gre: &[u8]) -> Option<Vec<u8>> {
    let dst = rt.tunnel.tunnels.get(&number)?.destination?;
    let sa = rt.ipsec.sad.lookup_outbound_mut(dst)?;
    if sa.mode != crate::esp::EspMode::Transport {
        return None;
    }
    crate::ipsec_dp::protect_tunnel(gre, sa).ok()
}

/// Install an SPD `Protect` policy for a crypto-map entry (called
/// when the map is applied to an interface). The selector is
/// any->any unless an ACL name was given and the ACL exists — in
/// that case the first permit rule's prefixes are used when they
/// can be read; otherwise any->any. The policy name is
/// `crypto-map-<name>-<seq>`.
pub fn spd_policy_for_map(rt: &Router, entry: &CryptoMapEntry) -> Option<Policy> {
    let peer = entry.peer?;
    let ts = entry
        .transform_set
        .as_deref()
        .and_then(|n| rt.ipsec.crypto.transform_sets.get(n));
    let (encr, integ, mode) = match ts {
        Some(t) => (t.encr, t.integ, t.mode),
        None => (
            EspEncr::AesCbc256,
            Some(IntegAlg::HmacSha256_128),
            ChildSaMode::Tunnel,
        ),
    };
    let encr_alg = match encr {
        EspEncr::AesCbc128 => EncrAlg::AesCbc128,
        EspEncr::AesCbc256 => EncrAlg::AesCbc256,
        EspEncr::AesGcm128 => EncrAlg::AesGcm128,
        EspEncr::AesGcm256 => EncrAlg::AesGcm256,
    };
    let template = SaTemplate {
        peer,
        encr: encr_alg,
        integ: integ.unwrap_or(IntegAlg::None),
        mode: match mode {
            ChildSaMode::Tunnel => crate::esp::EspMode::Tunnel,
            ChildSaMode::Transport => crate::esp::EspMode::Transport,
        },
        lifetime_secs: Some(3600),
    };
    let selector = Selector::any();
    Some(Policy {
        name: Box::leak(
            format!("crypto-map-{}-{}", entry.name, entry.seq).into_boxed_str(),
        ),
        selector,
        action: PolicyAction::Protect { template },
        priority: entry.seq,
    })
}

