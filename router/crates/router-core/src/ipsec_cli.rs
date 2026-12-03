//! IPsec CLI — both flavours (DESIGN.md §10).
//!
//! Cisco (IOS-XE) form (from the research report §6.1):
//! ```text
//! crypto ikev2 proposal <name>
//!   encryption aes-cbc-128|aes-cbc-256|aes-gcm-128|aes-gcm-256
//!   integrity sha256|sha384|sha512
//!   prf sha256
//!   group 14|15|16|19|20
//! crypto ikev2 policy <name>
//!   proposal <name>
//! crypto ikev2 keyring <name>
//!   peer <name>
//!     address <ip>
//!     pre-shared-key local|remote <key>
//! crypto ikev2 profile <name>
//!   match identity remote address|fqdn <value>
//!   identity local address|fqdn <value>
//!   authentication local|remote pre-share|rsa-sig
//!   keyring local <name>
//!   dpd <interval> <retries> [periodic|on-demand]
//!   fragmentation
//!   pki trustpoint <name>
//!   certificate <name>
//! crypto ipsec transform-set <name> esp-aes [128|256] esp-sha256-hmac|esp-sha-hmac [mode tunnel|transport]
//! crypto ipsec transform-set <name> esp-gcm [128|256] [mode tunnel|transport]
//! crypto ipsec profile <name>
//!   set transform-set <name>
//!   set pfs group14|group15|group16|group19|group20
//!   set ikev2-profile <name>
//! crypto ipsec security-association lifetime seconds <n>
//! crypto map <name> <seq> ipsec-isakmp
//!   set peer <ip>
//!   set transform-set <name>
//!   set ikev2-profile <name>
//!   set pfs group14
//!   match address <acl>
//! interface Tunnel<n>
//!   tunnel protection ipsec profile <name>   (handled in wire_w4)
//! interface <name>
//!   crypto map <name>
//! crypto pki import <name> certificate|key <der-file>
//! ```
//!
//! EOS form (research report §6.4):
//! ```text
//! ip security
//!   ike policy <name>
//!     encryption aes128|aes256
//!     integrity sha256
//!     dh-group <n>
//!     ike-lifetime <hours>
//!     local-id <addr|fqdn>
//!     version 2
//!   sa policy <name>
//!     esp encryption aes128|aes256|aes128gcm128|aes256gcm128
//!     esp integrity sha256
//!     pfs dh-group <n>
//!     sa lifetime <hours>
//!     mode transport|tunnel
//!   profile <name>
//!     ike-policy <name>
//!     sa-policy <name>
//!     shared-key [7] <key>
//!     dpd <interval> <timeout> clear|restart
//!     mode transport|tunnel
//!     connection start
//! interface Tunnel<n>
//!   ip security profile <name>
//! ```
//!
//! Honest limits of this CLI surface:
//! - IKE integrity is HMAC-SHA-256-128 only (plus SHA-384/512
//!   truncated forms in proposals); `integrity sha1` is rejected
//!   with an error, never silently mapped — the state machine
//!   rejects non-SHA-256 integrity proposals.
//! - PRF is HMAC-SHA-256 only; any other `prf` value is rejected.
//! - `crypto pki import` reads DER files only (convert PEM with
//!   `openssl x509 -outform DER` / `openssl pkcs8 -topk8
//!   -nocrypt -outform DER`); the file path is stored so the
//!   running-config round-trips.
//! - EOS IPsec is GRE-over-IPsec / VTI on vEOS Router / CloudEOS
//!   only — the same restriction as the vendor: `ip security`
//!   profiles apply to Tunnel interfaces here.
//! - PSKs are stored in the running config in cleartext (Cisco
//!   renders `pre-shared-key` the same way in this simulator);
//!   this is lab material, not a production secret store.

use crate::cli::{invalid, incomplete, mark_dirty, enable_feature_quiet, Mode, Session};
use crate::dataplane::Io;
use crate::flavour::Flavour;
use crate::ipsec::{
    AuthKind, CryptoMapEntry, EosIkePolicy, EosProfile, EosSaPolicy, EspEncr, IkeEncr, IkeInteg,
    IkePolicy, IkeProfile, IkeProposal, IpsecProfile, Keyring, KeyringPeer, TransformSet,
};
use crate::ike_sa::ChildSaMode;
use crate::esp::IntegAlg;
use crate::model::Router;
use crate::packet::{format_ip, parse_ip};

// ---------------------------------------------------------------------------
// Help entries
// ---------------------------------------------------------------------------

pub const CRYPTO_IKE_PROPOSAL_HELP: &[(&str, &str)] = &[
    ("encryption", "Set IKE encryption (aes-cbc-128/256, aes-gcm-128/256)"),
    ("integrity", "Set IKE integrity (sha256/sha384/sha512)"),
    ("prf", "Set IKE PRF (sha256 only)"),
    ("group", "Set DH group (14/15/16/19/20)"),
    ("exit", "Exit from IKEv2 proposal configuration mode"),
];

pub const CRYPTO_IKE_POLICY_HELP: &[(&str, &str)] = &[
    ("proposal", "Add an IKEv2 proposal to the policy"),
    ("exit", "Exit from IKEv2 policy configuration mode"),
];

pub const CRYPTO_KEYRING_HELP: &[(&str, &str)] = &[
    ("peer", "Configure a keyring peer"),
    ("exit", "Exit from keyring configuration mode"),
];

pub const CRYPTO_KEYRING_PEER_HELP: &[(&str, &str)] = &[
    ("address", "Peer address"),
    ("pre-shared-key", "Pre-shared key (local/remote)"),
    ("exit", "Exit from keyring peer configuration mode"),
];

pub const CRYPTO_IKE_PROFILE_HELP: &[(&str, &str)] = &[
    ("authentication", "Authentication method (pre-share/rsa-sig)"),
    ("keyring", "Keyring for this profile"),
    ("match", "Match remote identity"),
    ("identity", "Local identity"),
    ("dpd", "Dead peer detection"),
    ("fragmentation", "Enable IKE fragmentation (RFC 7383)"),
    ("pki", "Trustpoint for certificate auth"),
    ("certificate", "Local certificate (from crypto pki import)"),
    ("exit", "Exit from IKEv2 profile configuration mode"),
];

pub const CRYPTO_IPSEC_PROFILE_HELP: &[(&str, &str)] = &[
    ("set", "Set transform-set / PFS / IKEv2 profile"),
    ("exit", "Exit from IPsec profile configuration mode"),
];

pub const CRYPTO_MAP_HELP: &[(&str, &str)] = &[
    ("set", "Set peer / transform-set / IKEv2 profile / PFS"),
    ("match", "Match traffic (ACL name)"),
    ("exit", "Exit from crypto map configuration mode"),
];

pub const IP_SECURITY_HELP: &[(&str, &str)] = &[
    ("ike", "Configure an IKE policy"),
    ("sa", "Configure an SA policy"),
    ("profile", "Configure an IP security profile"),
    ("exit", "Exit from IP security configuration mode"),
];

pub const IP_SECURITY_IKE_HELP: &[(&str, &str)] = &[
    ("encryption", "IKE encryption (aes128/aes256)"),
    ("integrity", "IKE integrity (sha256)"),
    ("dh-group", "DH group"),
    ("ike-lifetime", "IKE SA lifetime in hours"),
    ("local-id", "Local identity"),
    ("version", "IKE version (2 only)"),
    ("exit", "Exit from IKE policy configuration mode"),
];

pub const IP_SECURITY_SA_HELP: &[(&str, &str)] = &[
    ("esp", "ESP encryption / integrity"),
    ("pfs", "Perfect forward secrecy DH group"),
    ("sa", "SA lifetime in hours"),
    ("mode", "tunnel or transport mode"),
    ("anti-replay", "Anti-replay detection"),
    ("exit", "Exit from SA policy configuration mode"),
];

pub const IP_SECURITY_PROFILE_HELP: &[(&str, &str)] = &[
    ("ike-policy", "IKE policy for this profile"),
    ("sa-policy", "SA policy for this profile"),
    ("shared-key", "Pre-shared key"),
    ("dpd", "Dead peer detection"),
    ("mode", "tunnel or transport mode"),
    ("connection", "connection start"),
    ("exit", "Exit from IP security profile configuration mode"),
];

pub const TUNNEL_HELP: &[(&str, &str)] = &[
    ("tunnel", "Tunnel source/destination/mode/protection"),
    ("ip", "Tunnel IP address / NHRP / security profile"),
    ("exit", "Exit from tunnel interface configuration mode"),
];

// ---------------------------------------------------------------------------
// Small parsing helpers
// ---------------------------------------------------------------------------

fn err_line(msg: &str) -> Vec<String> {
    vec![format!("% {}", msg)]
}

fn parse_group(s: &str) -> Option<u16> {
    match s {
        "14" => Some(14),
        "15" => Some(15),
        "16" => Some(16),
        "19" => Some(19),
        "20" => Some(20),
        _ => None,
    }
}

fn parse_group_named(s: &str) -> Option<u16> {
    // Cisco `group14` / EOS `dh-group 14` spellings.
    let s = s.strip_prefix("group").unwrap_or(s);
    parse_group(s)
}

fn parse_ike_encr(s: &str) -> Option<IkeEncr> {
    match s {
        "aes-cbc-128" | "aes128" => Some(IkeEncr::AesCbc128),
        "aes-cbc-256" | "aes256" => Some(IkeEncr::AesCbc256),
        "aes-gcm-128" | "aes128gcm128" => Some(IkeEncr::AesGcm128),
        "aes-gcm-256" | "aes256gcm128" => Some(IkeEncr::AesGcm256),
        _ => None,
    }
}

fn parse_esp_encr(s: &str) -> Option<EspEncr> {
    match s {
        "aes128" => Some(EspEncr::AesCbc128),
        "aes256" => Some(EspEncr::AesCbc256),
        "aes128gcm128" => Some(EspEncr::AesGcm128),
        "aes256gcm128" => Some(EspEncr::AesGcm256),
        _ => None,
    }
}

fn crypto_enabled(rt: &mut Router) {
    enable_feature_quiet(rt, "ipsec");
}

// ---------------------------------------------------------------------------
// Global config: `crypto ...` (Cisco) / `ip security` (EOS)
// ---------------------------------------------------------------------------

/// Handle a global-config line that starts with `crypto` or
/// (EOS) `ip security`. Returns `Some` only when the line was a
/// crypto command (handled or rejected); `None` lets the normal
/// global dispatch run.
pub fn global_config(
    rt: &mut Router,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    if toks[0] == "crypto" {
        if rt.flavour != Flavour::Iosxe {
            return Some(invalid(rt));
        }
        return Some(crypto_global(rt, sess, &toks[1..], negate));
    }
    if rt.flavour == Flavour::Eos && toks[0] == "ip" && toks.get(1) == Some(&"security") {
        if toks.len() == 2 && !negate {
            sess.mode = Mode::IpSecurity;
            return Some(Vec::new());
        }
        return Some(invalid(rt));
    }
    None
}

fn crypto_global(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return incomplete(rt);
    }
    match args[0] {
        "ikev2" => {
            if args.len() < 3 {
                return incomplete(rt);
            }
            match args[1] {
                "proposal" => {
                    let name = args[2].to_string();
                    if negate {
                        rt.ipsec.crypto.ike_proposals.remove(&name);
                        mark_dirty(rt);
                        return Vec::new();
                    }
                    rt.ipsec
                        .crypto
                        .ike_proposals
                        .entry(name.clone())
                        .or_insert_with(|| IkeProposal {
                            name: name.clone(),
                            ..IkeProposal::default()
                        });
                    crypto_enabled(rt);
                    mark_dirty(rt);
                    sess.mode = Mode::CryptoIkeProposal(name);
                    Vec::new()
                }
                "policy" => {
                    let name = args[2].to_string();
                    if negate {
                        rt.ipsec.crypto.ike_policies.remove(&name);
                        mark_dirty(rt);
                        return Vec::new();
                    }
                    rt.ipsec
                        .crypto
                        .ike_policies
                        .entry(name.clone())
                        .or_insert_with(|| IkePolicy {
                            name: name.clone(),
                            proposals: Vec::new(),
                        });
                    crypto_enabled(rt);
                    mark_dirty(rt);
                    sess.mode = Mode::CryptoIkePolicy(name);
                    Vec::new()
                }
                "keyring" => {
                    let name = args[2].to_string();
                    if negate {
                        rt.ipsec.crypto.keyrings.remove(&name);
                        mark_dirty(rt);
                        return Vec::new();
                    }
                    rt.ipsec
                        .crypto
                        .keyrings
                        .entry(name.clone())
                        .or_insert_with(|| Keyring {
                            name: name.clone(),
                            peers: Vec::new(),
                        });
                    crypto_enabled(rt);
                    mark_dirty(rt);
                    sess.mode = Mode::CryptoKeyring(name);
                    Vec::new()
                }
                "profile" => {
                    let name = args[2].to_string();
                    if negate {
                        rt.ipsec.crypto.ike_profiles.remove(&name);
                        mark_dirty(rt);
                        return Vec::new();
                    }
                    rt.ipsec
                        .crypto
                        .ike_profiles
                        .entry(name.clone())
                        .or_insert_with(|| IkeProfile {
                            name: name.clone(),
                            ..IkeProfile::default()
                        });
                    crypto_enabled(rt);
                    mark_dirty(rt);
                    sess.mode = Mode::CryptoIkeProfile(name);
                    Vec::new()
                }
                _ => invalid(rt),
            }
        }
        "ipsec" => {
            if args.len() < 2 {
                return incomplete(rt);
            }
            match args[1] {
                "transform-set" => transform_set_cmd(rt, &args[2..], negate),
                "profile" => {
                    if args.len() != 3 {
                        return invalid(rt);
                    }
                    let name = args[2].to_string();
                    if negate {
                        rt.ipsec.crypto.ipsec_profiles.remove(&name);
                        mark_dirty(rt);
                        return Vec::new();
                    }
                    rt.ipsec
                        .crypto
                        .ipsec_profiles
                        .entry(name.clone())
                        .or_insert_with(|| IpsecProfile {
                            name: name.clone(),
                            ..IpsecProfile::default()
                        });
                    crypto_enabled(rt);
                    mark_dirty(rt);
                    sess.mode = Mode::CryptoIpsecProfile(name);
                    Vec::new()
                }
                "security-association" => {
                    // `crypto ipsec security-association lifetime seconds <n>`
                    if args.len() == 5
                        && args[2] == "lifetime"
                        && args[3] == "seconds"
                    {
                        match args[4].parse::<u64>() {
                            Ok(n) if n > 0 => {
                                rt.ipsec.crypto.sa_lifetime_secs = Some(n);
                                crypto_enabled(rt);
                                mark_dirty(rt);
                                Vec::new()
                            }
                            _ => invalid(rt),
                        }
                    } else {
                        invalid(rt)
                    }
                }
                _ => invalid(rt),
            }
        }
        "map" => {
            // `crypto map <name> <seq> ipsec-isakmp`
            if args.len() != 4 || args[3] != "ipsec-isakmp" {
                return invalid(rt);
            }
            let name = args[1].to_string();
            let seq = match args[2].parse::<u32>() {
                Ok(n) => n,
                Err(_) => return invalid(rt),
            };
            if negate {
                rt.ipsec
                    .crypto
                    .crypto_maps
                    .retain(|m| !(m.name == name && m.seq == seq));
                mark_dirty(rt);
                return Vec::new();
            }
            if !rt
                .ipsec
                .crypto
                .crypto_maps
                .iter()
                .any(|m| m.name == name && m.seq == seq)
            {
                rt.ipsec.crypto.crypto_maps.push(CryptoMapEntry {
                    name: name.clone(),
                    seq,
                    peer: None,
                    transform_set: None,
                    ike_profile: None,
                    acl: None,
                    pfs_group: None,
                });
            }
            crypto_enabled(rt);
            mark_dirty(rt);
            sess.mode = Mode::CryptoMap(name, seq);
            Vec::new()
        }
        "pki" => pki_import_cmd(rt, &args[1..], negate),
        _ => invalid(rt),
    }
}

/// `crypto ipsec transform-set <name> esp-aes [128|256]
/// esp-sha256-hmac|esp-sha-hmac [mode tunnel|transport]` or
/// `... esp-gcm [128|256] [mode tunnel|transport]`.
fn transform_set_cmd(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if args.len() < 2 {
        return incomplete(rt);
    }
    let name = args[0].to_string();
    if negate {
        rt.ipsec.crypto.transform_sets.remove(&name);
        mark_dirty(rt);
        return Vec::new();
    }
    let mut i = 1;
    let mut encr: Option<EspEncr> = None;
    let mut integ: Option<IntegAlg> = None;
    let mut mode = ChildSaMode::Tunnel;
    while i < args.len() {
        match args[i] {
            "esp-aes" => {
                let bits = args.get(i + 1).copied().unwrap_or("256");
                encr = match bits {
                    "128" => Some(EspEncr::AesCbc128),
                    "192" => return err_line("esp-aes 192 is not supported (AES-CBC-128/256 only)"),
                    "256" => Some(EspEncr::AesCbc256),
                    _ => return invalid(rt),
                };
                i += 2;
            }
            "esp-gcm" => {
                let bits = args.get(i + 1).copied().unwrap_or("256");
                encr = match bits {
                    "128" => Some(EspEncr::AesGcm128),
                    "256" => Some(EspEncr::AesGcm256),
                    _ => return invalid(rt),
                };
                integ = Some(IntegAlg::None);
                i += 2;
            }
            "esp-sha256-hmac" => {
                integ = Some(IntegAlg::HmacSha256_128);
                i += 1;
            }
            "esp-sha-hmac" => {
                // Cisco's SHA-1 form: NOT supported by this stack
                // (IKE/ESP integrity is HMAC-SHA-256-128 only).
                return err_line("esp-sha-hmac (HMAC-SHA-1-96) is not supported: use esp-sha256-hmac");
            }
            "esp-sha384-hmac" | "esp-sha512-hmac" => {
                return err_line("only esp-sha256-hmac is supported for CBC integrity (HMAC-SHA-256-128)");
            }
            "mode" => {
                match args.get(i + 1).copied() {
                    Some("tunnel") => mode = ChildSaMode::Tunnel,
                    Some("transport") => mode = ChildSaMode::Transport,
                    _ => return invalid(rt),
                }
                i += 2;
            }
            _ => return invalid(rt),
        }
    }
    let Some(encr) = encr else {
        return incomplete(rt);
    };
    // CBC without an integrity transform is rejected (Cisco
    // requires one); GCM carries none.
    let integ = match (encr, integ) {
        (EspEncr::AesCbc128, None) | (EspEncr::AesCbc256, None) => {
            return err_line("transform-set needs an integrity transform for AES-CBC (esp-sha256-hmac)")
        }
        (_, integ) => integ,
    };
    rt.ipsec.crypto.transform_sets.insert(
        name.clone(),
        TransformSet {
            name,
            encr,
            integ,
            mode,
        },
    );
    crypto_enabled(rt);
    mark_dirty(rt);
    Vec::new()
}

/// `crypto pki import <name> certificate|key <der-file>`.
fn pki_import_cmd(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    if args.len() != 4 || args[0] != "import" {
        return invalid(rt);
    }
    let name = args[1].to_string();
    let kind = args[2];
    let path = args[3];
    if kind != "certificate" && kind != "key" {
        return invalid(rt);
    }
    if negate {
        rt.ipsec.crypto.cert_store.remove(&name);
        mark_dirty(rt);
        return Vec::new();
    }
    let der = match std::fs::read(path) {
        Ok(d) => d,
        Err(e) => return err_line(&format!("cannot read {path}: {e}")),
    };
    let entry = rt
        .ipsec
        .crypto
        .cert_store
        .entry(name.clone())
        .or_default();
    match kind {
        "certificate" => {
            entry.cert_der = der;
            entry.cert_path = Some(path.to_string());
        }
        "key" => {
            entry.key_der = der;
            entry.key_path = Some(path.to_string());
        }
        _ => unreachable!(),
    }
    crypto_enabled(rt);
    mark_dirty(rt);
    Vec::new()
}

// ---------------------------------------------------------------------------
// Submode dispatch
// ---------------------------------------------------------------------------

/// Dispatch one line in a crypto submode. Returns `Some` when the
/// mode is a crypto mode (handled or rejected); `None` otherwise.
/// `parent` is the mode `exit` returns to (GlobalConfig).
pub fn mode_dispatch(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    let mode = sess.mode.clone();
    match mode {
        Mode::CryptoIkeProposal(_)
        | Mode::CryptoIkePolicy(_)
        | Mode::CryptoKeyring(_)
        | Mode::CryptoKeyringPeer(_, _)
        | Mode::CryptoIkeProfile(_)
        | Mode::CryptoIpsecProfile(_)
        | Mode::CryptoMap(_, _)
        | Mode::IpSecurity
        | Mode::IpSecurityIke(_)
        | Mode::IpSecuritySa(_)
        | Mode::IpSecurityProfile(_) => {}
        Mode::Tunnel(_) => {
            return crate::wire_w4::tunnel_if_hook(rt, io, sess, toks, negate);
        }
        _ => return None,
    }
    if toks.is_empty() {
        return Some(incomplete(rt));
    }
    // `exit` returns one level up: from a keyring peer back to
    // its keyring, from an `ip security` submode back to
    // `ip security`, from every other crypto mode to global config.
    let parent = match &mode {
        Mode::CryptoKeyringPeer(kr, _) => Mode::CryptoKeyring(kr.clone()),
        Mode::IpSecurityIke(_) | Mode::IpSecuritySa(_) | Mode::IpSecurityProfile(_) => {
            Mode::IpSecurity
        }
        _ => Mode::GlobalConfig,
    };
    if let Some(out) = crate::cli::config_common(rt, io, sess, toks, parent) {
        return Some(out);
    }
    if toks[0] == "no" {
        if toks.len() < 2 {
            return Some(incomplete(rt));
        }
        return mode_dispatch(rt, io, sess, &toks[1..], true);
    }
    let out = match &mode {
        Mode::CryptoIkeProposal(name) => ike_proposal_cmd(rt, name, toks, negate),
        Mode::CryptoIkePolicy(name) => ike_policy_cmd(rt, name, toks, negate),
        Mode::CryptoKeyring(name) => keyring_cmd(rt, sess, name, toks, negate),
        Mode::CryptoKeyringPeer(kr, peer) => keyring_peer_cmd(rt, kr, peer, toks, negate),
        Mode::CryptoIkeProfile(name) => ike_profile_cmd(rt, name, toks, negate),
        Mode::CryptoIpsecProfile(name) => ipsec_profile_cmd(rt, name, toks, negate),
        Mode::CryptoMap(name, seq) => crypto_map_cmd(rt, name, *seq, toks, negate),
        Mode::IpSecurity => ip_security_cmd(rt, sess, toks, negate),
        Mode::IpSecurityIke(name) => eos_ike_cmd(rt, name, toks, negate),
        Mode::IpSecuritySa(name) => eos_sa_cmd(rt, name, toks, negate),
        Mode::IpSecurityProfile(name) => eos_profile_cmd(rt, name, toks, negate),
        _ => unreachable!(),
    };
    Some(out)
}

fn ike_proposal_cmd(rt: &mut Router, name: &str, toks: &[&str], negate: bool) -> Vec<String> {
    let Some(p) = rt.ipsec.crypto.ike_proposals.get_mut(name) else {
        return invalid(rt);
    };
    match toks[0] {
        "encryption" => {
            if toks.len() != 2 {
                return invalid(rt);
            }
            match parse_ike_encr(toks[1]) {
                Some(e) => {
                    if negate {
                        p.encr = IkeEncr::AesCbc256;
                    } else {
                        p.encr = e;
                    }
                    mark_dirty(rt);
                    Vec::new()
                }
                None => invalid(rt),
            }
        }
        "integrity" => {
            if toks.len() != 2 {
                return invalid(rt);
            }
            let integ = match toks[1] {
                "sha256" => Some(IkeInteg::Sha256_128),
                "sha384" => Some(IkeInteg::Sha384_192),
                "sha512" => Some(IkeInteg::Sha512_256),
                "sha1" => None,
                _ => return invalid(rt),
            };
            match integ {
                Some(v) => {
                    if !negate {
                        p.integ = v;
                    }
                    mark_dirty(rt);
                    Vec::new()
                }
                None => err_line("integrity sha1 is not supported: IKE integrity is HMAC-SHA-256-128 (RFC 4868)"),
            }
        }
        "prf" => {
            if toks.len() != 2 || toks[1] != "sha256" {
                return err_line("prf sha256 is the only supported PRF (HMAC-SHA-256)");
            }
            Vec::new()
        }
        "group" => {
            if toks.len() != 2 {
                return invalid(rt);
            }
            match parse_group(toks[1]) {
                Some(g) => {
                    if !negate {
                        p.dh_group = g;
                    }
                    mark_dirty(rt);
                    Vec::new()
                }
                None => invalid(rt),
            }
        }
        _ => invalid(rt),
    }
}

fn ike_policy_cmd(rt: &mut Router, name: &str, toks: &[&str], negate: bool) -> Vec<String> {
    if toks.len() != 2 || toks[0] != "proposal" {
        return invalid(rt);
    }
    let pname = toks[1].to_string();
    let Some(pol) = rt.ipsec.crypto.ike_policies.get_mut(name) else {
        return invalid(rt);
    };
    if negate {
        pol.proposals.retain(|p| *p != pname);
    } else {
        if !rt.ipsec.crypto.ike_proposals.contains_key(&pname) {
            return err_line(&format!("ikev2 proposal '{pname}' does not exist"));
        }
        if !pol.proposals.contains(&pname) {
            pol.proposals.push(pname);
        }
    }
    mark_dirty(rt);
    Vec::new()
}

fn keyring_cmd(
    rt: &mut Router,
    sess: &mut Session,
    name: &str,
    toks: &[&str],
    negate: bool,
) -> Vec<String> {
    if toks.len() != 2 || toks[0] != "peer" {
        return invalid(rt);
    }
    let peer = toks[1].to_string();
    if negate {
        if let Some(kr) = rt.ipsec.crypto.keyrings.get_mut(name) {
            kr.peers.retain(|p| p.name != peer);
            mark_dirty(rt);
        }
        return Vec::new();
    }
    if let Some(kr) = rt.ipsec.crypto.keyrings.get_mut(name) {
        if !kr.peers.iter().any(|p| p.name == peer) {
            kr.peers.push(KeyringPeer {
                name: peer.clone(),
                ..KeyringPeer::default()
            });
        }
        mark_dirty(rt);
        sess.mode = Mode::CryptoKeyringPeer(name.to_string(), peer);
        return Vec::new();
    }
    invalid(rt)
}

fn keyring_peer_cmd(
    rt: &mut Router,
    kr_name: &str,
    peer_name: &str,
    toks: &[&str],
    negate: bool,
) -> Vec<String> {
    let Some(kr) = rt.ipsec.crypto.keyrings.get_mut(kr_name) else {
        return invalid(rt);
    };
    let Some(peer) = kr.peers.iter_mut().find(|p| p.name == peer_name) else {
        return invalid(rt);
    };
    match toks[0] {
        "address" => {
            if toks.len() != 2 {
                return invalid(rt);
            }
            match parse_ip(toks[1]) {
                Some(ip) => {
                    peer.address = if negate { None } else { Some(ip) };
                    mark_dirty(rt);
                    Vec::new()
                }
                None => invalid(rt),
            }
        }
        "pre-shared-key" => {
            if toks.len() != 3 || (toks[1] != "local" && toks[1] != "remote") {
                return invalid(rt);
            }
            // `local` and `remote` are distinct keys: the local key
            // is what we present, the remote key is what we expect
            // from this peer. (A single key configured on one side
            // is used for both directions — see `psk_for`.)
            if toks[1] == "local" {
                peer.psk_local = if negate { None } else { Some(toks[2].to_string()) };
            } else {
                peer.psk_remote = if negate { None } else { Some(toks[2].to_string()) };
            }
            mark_dirty(rt);
            Vec::new()
        }
        _ => invalid(rt),
    }
}

fn ike_profile_cmd(rt: &mut Router, name: &str, toks: &[&str], negate: bool) -> Vec<String> {
    match toks[0] {
        "authentication" => {
            if toks.len() != 3 || (toks[1] != "local" && toks[1] != "remote") {
                return invalid(rt);
            }
            let kind = match toks[2] {
                "pre-share" => AuthKind::PreShare,
                "rsa-sig" => AuthKind::RsaSig,
                _ => return invalid(rt),
            };
            let Some(p) = rt.ipsec.crypto.ike_profiles.get_mut(name) else {
                return invalid(rt);
            };
            if toks[1] == "local" {
                p.local_auth = kind;
            } else {
                p.remote_auth = kind;
            }
            mark_dirty(rt);
            Vec::new()
        }
        "keyring" => {
            if toks.len() != 3 || toks[1] != "local" {
                return invalid(rt);
            }
            let kr = toks[2].to_string();
            if !rt.ipsec.crypto.keyrings.contains_key(&kr) {
                return err_line(&format!("keyring '{kr}' does not exist"));
            }
            let Some(p) = rt.ipsec.crypto.ike_profiles.get_mut(name) else {
                return invalid(rt);
            };
            p.keyring = if negate { None } else { Some(kr) };
            mark_dirty(rt);
            Vec::new()
        }
        "match" => {
            // `match identity remote address <ip>|fqdn <name>`
            if toks.len() != 5 || toks[1] != "identity" || toks[2] != "remote" {
                return invalid(rt);
            }
            if toks[3] != "address" && toks[3] != "fqdn" {
                return invalid(rt);
            }
            let Some(p) = rt.ipsec.crypto.ike_profiles.get_mut(name) else {
                return invalid(rt);
            };
            p.remote_id = if negate { None } else { Some(toks[4].to_string()) };
            mark_dirty(rt);
            Vec::new()
        }
        "identity" => {
            // `identity local address <ip>|fqdn <name>`
            if toks.len() != 4 || toks[1] != "local" {
                return invalid(rt);
            }
            if toks[2] != "address" && toks[2] != "fqdn" {
                return invalid(rt);
            }
            let Some(p) = rt.ipsec.crypto.ike_profiles.get_mut(name) else {
                return invalid(rt);
            };
            p.local_id = if negate { None } else { Some(toks[3].to_string()) };
            mark_dirty(rt);
            Vec::new()
        }
        "dpd" => {
            if toks.len() < 3 {
                return invalid(rt);
            }
            let interval = match toks[1].parse::<u32>() {
                Ok(n) => n,
                Err(_) => return invalid(rt),
            };
            let Some(p) = rt.ipsec.crypto.ike_profiles.get_mut(name) else {
                return invalid(rt);
            };
            p.dpd_interval = if negate { 0 } else { interval };
            mark_dirty(rt);
            Vec::new()
        }
        "fragmentation" => {
            if toks.len() != 1 {
                return invalid(rt);
            }
            let Some(p) = rt.ipsec.crypto.ike_profiles.get_mut(name) else {
                return invalid(rt);
            };
            p.fragmentation = !negate;
            mark_dirty(rt);
            Vec::new()
        }
        "pki" => {
            if toks.len() != 3 || toks[1] != "trustpoint" {
                return invalid(rt);
            }
            let tp = toks[2].to_string();
            if !rt.ipsec.crypto.cert_store.contains_key(&tp) {
                return err_line(&format!("trustpoint '{tp}' has no imported certificate (crypto pki import)"));
            }
            let Some(p) = rt.ipsec.crypto.ike_profiles.get_mut(name) else {
                return invalid(rt);
            };
            p.trustpoint = if negate { None } else { Some(tp) };
            mark_dirty(rt);
            Vec::new()
        }
        "certificate" => {
            if toks.len() != 2 {
                return invalid(rt);
            }
            let cert = toks[1].to_string();
            if !rt.ipsec.crypto.cert_store.contains_key(&cert) {
                return err_line(&format!("certificate '{cert}' has no imported key/cert (crypto pki import)"));
            }
            let Some(p) = rt.ipsec.crypto.ike_profiles.get_mut(name) else {
                return invalid(rt);
            };
            p.cert_name = if negate { None } else { Some(cert) };
            mark_dirty(rt);
            Vec::new()
        }
        _ => invalid(rt),
    }
}

fn ipsec_profile_cmd(rt: &mut Router, name: &str, toks: &[&str], negate: bool) -> Vec<String> {
    if toks.is_empty() || toks[0] != "set" {
        return invalid(rt);
    }
    match toks.get(1).copied() {
        Some("transform-set") => {
            if toks.len() != 3 {
                return invalid(rt);
            }
            let ts = toks[2].to_string();
            if !rt.ipsec.crypto.transform_sets.contains_key(&ts) {
                return err_line(&format!("transform-set '{ts}' does not exist"));
            }
            let Some(p) = rt.ipsec.crypto.ipsec_profiles.get_mut(name) else {
                return invalid(rt);
            };
            p.transform_set = if negate { None } else { Some(ts) };
            mark_dirty(rt);
            Vec::new()
        }
        Some("pfs") => {
            if toks.len() != 3 {
                return invalid(rt);
            }
            let g = match parse_group_named(toks[2]) {
                Some(g) => g,
                None => return invalid(rt),
            };
            let Some(p) = rt.ipsec.crypto.ipsec_profiles.get_mut(name) else {
                return invalid(rt);
            };
            p.pfs_group = if negate { None } else { Some(g) };
            mark_dirty(rt);
            Vec::new()
        }
        Some("ikev2-profile") => {
            if toks.len() != 3 {
                return invalid(rt);
            }
            let prof = toks[2].to_string();
            if !rt.ipsec.crypto.ike_profiles.contains_key(&prof) {
                return err_line(&format!("ikev2 profile '{prof}' does not exist"));
            }
            let Some(p) = rt.ipsec.crypto.ipsec_profiles.get_mut(name) else {
                return invalid(rt);
            };
            p.ike_profile = if negate { None } else { Some(prof) };
            mark_dirty(rt);
            Vec::new()
        }
        _ => invalid(rt),
    }
}

fn crypto_map_cmd(rt: &mut Router, name: &str, seq: u32, toks: &[&str], negate: bool) -> Vec<String> {
    let idx = match rt
        .ipsec
        .crypto
        .crypto_maps
        .iter()
        .position(|m| m.name == name && m.seq == seq)
    {
        Some(i) => i,
        None => return invalid(rt),
    };
    match toks[0] {
        "set" => match toks.get(1).copied() {
            Some("peer") => {
                if toks.len() != 3 {
                    return invalid(rt);
                }
                match parse_ip(toks[2]) {
                    Some(ip) => {
                        rt.ipsec.crypto.crypto_maps[idx].peer =
                            if negate { None } else { Some(ip) };
                        mark_dirty(rt);
                        Vec::new()
                    }
                    None => invalid(rt),
                }
            }
            Some("transform-set") => {
                if toks.len() != 3 {
                    return invalid(rt);
                }
                let ts = toks[2].to_string();
                if !rt.ipsec.crypto.transform_sets.contains_key(&ts) {
                    return err_line(&format!("transform-set '{ts}' does not exist"));
                }
                rt.ipsec.crypto.crypto_maps[idx].transform_set =
                    if negate { None } else { Some(ts) };
                mark_dirty(rt);
                Vec::new()
            }
            Some("ikev2-profile") => {
                if toks.len() != 3 {
                    return invalid(rt);
                }
                let prof = toks[2].to_string();
                if !rt.ipsec.crypto.ike_profiles.contains_key(&prof) {
                    return err_line(&format!("ikev2 profile '{prof}' does not exist"));
                }
                rt.ipsec.crypto.crypto_maps[idx].ike_profile =
                    if negate { None } else { Some(prof) };
                mark_dirty(rt);
                Vec::new()
            }
            Some("pfs") => {
                if toks.len() != 3 {
                    return invalid(rt);
                }
                match parse_group_named(toks[2]) {
                    Some(g) => {
                        rt.ipsec.crypto.crypto_maps[idx].pfs_group =
                            if negate { None } else { Some(g) };
                        mark_dirty(rt);
                        Vec::new()
                    }
                    None => invalid(rt),
                }
            }
            _ => invalid(rt),
        },
        "match" => {
            if toks.len() != 3 || toks[1] != "address" {
                return invalid(rt);
            }
            let acl = toks[2].to_string();
            if !negate && rt.acls.get(&acl).is_none() {
                return err_line(&format!("access-list '{acl}' does not exist"));
            }
            rt.ipsec.crypto.crypto_maps[idx].acl = if negate { None } else { Some(acl) };
            mark_dirty(rt);
            Vec::new()
        }
        _ => invalid(rt),
    }
}

// ---------------------------------------------------------------------------
// EOS `ip security` modes
// ---------------------------------------------------------------------------

fn ip_security_cmd(rt: &mut Router, sess: &mut Session, toks: &[&str], negate: bool) -> Vec<String> {
    match toks[0] {
        "ike" => {
            if toks.len() != 3 || toks[1] != "policy" {
                return invalid(rt);
            }
            let name = toks[2].to_string();
            if negate {
                rt.ipsec.crypto.eos_ike_policies.remove(&name);
                mark_dirty(rt);
                return Vec::new();
            }
            rt.ipsec
                .crypto
                .eos_ike_policies
                .entry(name.clone())
                .or_insert_with(|| EosIkePolicy {
                    name: name.clone(),
                    encr: IkeEncr::AesCbc256,
                    integ: IkeInteg::Sha256_128,
                    dh_group: 14,
                    ike_lifetime_hours: 24,
                    local_id: None,
                });
            crypto_enabled(rt);
            mark_dirty(rt);
            sess.mode = Mode::IpSecurityIke(name);
            Vec::new()
        }
        "sa" => {
            if toks.len() != 3 || toks[1] != "policy" {
                return invalid(rt);
            }
            let name = toks[2].to_string();
            if negate {
                rt.ipsec.crypto.eos_sa_policies.remove(&name);
                mark_dirty(rt);
                return Vec::new();
            }
            rt.ipsec
                .crypto
                .eos_sa_policies
                .entry(name.clone())
                .or_insert_with(|| EosSaPolicy {
                    name: name.clone(),
                    encr: EspEncr::AesCbc256,
                    integ: Some(IntegAlg::HmacSha256_128),
                    pfs_group: None,
                    sa_lifetime_hours: 8,
                    mode: ChildSaMode::Tunnel,
                });
            crypto_enabled(rt);
            mark_dirty(rt);
            sess.mode = Mode::IpSecuritySa(name);
            Vec::new()
        }
        "profile" => {
            if toks.len() != 2 {
                return invalid(rt);
            }
            let name = toks[1].to_string();
            if negate {
                rt.ipsec.crypto.eos_profiles.remove(&name);
                mark_dirty(rt);
                return Vec::new();
            }
            rt.ipsec
                .crypto
                .eos_profiles
                .entry(name.clone())
                .or_insert_with(|| EosProfile {
                    name: name.clone(),
                    ..EosProfile::default()
                });
            crypto_enabled(rt);
            mark_dirty(rt);
            sess.mode = Mode::IpSecurityProfile(name);
            Vec::new()
        }
        _ => invalid(rt),
    }
}

fn eos_ike_cmd(rt: &mut Router, name: &str, toks: &[&str], negate: bool) -> Vec<String> {
    let Some(p) = rt.ipsec.crypto.eos_ike_policies.get_mut(name) else {
        return invalid(rt);
    };
    match toks[0] {
        "encryption" => {
            if toks.len() != 2 {
                return invalid(rt);
            }
            match parse_ike_encr(toks[1]) {
                Some(e) => {
                    if !negate {
                        p.encr = e;
                    }
                    mark_dirty(rt);
                    Vec::new()
                }
                None => invalid(rt),
            }
        }
        "integrity" => {
            if toks.len() != 2 || toks[1] != "sha256" {
                return err_line("ike integrity sha1 is not supported: IKE integrity is HMAC-SHA-256-128 (RFC 4868)");
            }
            Vec::new()
        }
        "dh-group" => {
            if toks.len() != 2 {
                return invalid(rt);
            }
            match parse_group(toks[1]) {
                Some(g) => {
                    if !negate {
                        p.dh_group = g;
                    }
                    mark_dirty(rt);
                    Vec::new()
                }
                None => invalid(rt),
            }
        }
        "ike-lifetime" => {
            if toks.len() != 2 {
                return invalid(rt);
            }
            match toks[1].parse::<u32>() {
                Ok(h) => {
                    if !negate {
                        p.ike_lifetime_hours = h;
                    }
                    mark_dirty(rt);
                    Vec::new()
                }
                Err(_) => invalid(rt),
            }
        }
        "local-id" => {
            if toks.len() != 2 {
                return invalid(rt);
            }
            p.local_id = if negate { None } else { Some(toks[1].to_string()) };
            mark_dirty(rt);
            Vec::new()
        }
        "version" => {
            if toks.len() != 2 || toks[1] != "2" {
                return err_line("only IKE version 2 is supported");
            }
            Vec::new()
        }
        _ => invalid(rt),
    }
}

fn eos_sa_cmd(rt: &mut Router, name: &str, toks: &[&str], negate: bool) -> Vec<String> {
    let Some(p) = rt.ipsec.crypto.eos_sa_policies.get_mut(name) else {
        return invalid(rt);
    };
    match toks[0] {
        "esp" => {
            if toks.len() < 3 {
                return invalid(rt);
            }
            match toks[1] {
                "encryption" => match parse_esp_encr(toks[2]) {
                    Some(e) => {
                        if !negate {
                            p.encr = e;
                            if matches!(e, EspEncr::AesGcm128 | EspEncr::AesGcm256) {
                                p.integ = Some(IntegAlg::None);
                            }
                        }
                        mark_dirty(rt);
                        Vec::new()
                    }
                    None => invalid(rt),
                },
                "integrity" => {
                    if toks.len() != 3 || toks[2] != "sha256" {
                        return err_line("esp integrity sha1 is not supported: ESP integrity is HMAC-SHA-256-128 (RFC 4868)");
                    }
                    Vec::new()
                }
                _ => invalid(rt),
            }
        }
        "pfs" => {
            if toks.len() != 3 || toks[1] != "dh-group" {
                return invalid(rt);
            }
            match parse_group(toks[2]) {
                Some(g) => {
                    p.pfs_group = if negate { None } else { Some(g) };
                    mark_dirty(rt);
                    Vec::new()
                }
                None => invalid(rt),
            }
        }
        "sa" => {
            if toks.len() != 3 || toks[1] != "lifetime" {
                return invalid(rt);
            }
            match toks[2].parse::<u32>() {
                Ok(h) => {
                    if !negate {
                        p.sa_lifetime_hours = h;
                    }
                    mark_dirty(rt);
                    Vec::new()
                }
                Err(_) => invalid(rt),
            }
        }
        "mode" => {
            if toks.len() != 2 {
                return invalid(rt);
            }
            match toks[1] {
                "tunnel" => {
                    if !negate {
                        p.mode = ChildSaMode::Tunnel;
                    }
                    mark_dirty(rt);
                    Vec::new()
                }
                "transport" => {
                    if !negate {
                        p.mode = ChildSaMode::Transport;
                    }
                    mark_dirty(rt);
                    Vec::new()
                }
                _ => invalid(rt),
            }
        }
        "anti-replay" => {
            if toks.len() != 2 || toks[1] != "detection" {
                return invalid(rt);
            }
            // Anti-replay is always on (64-bit window, RFC 4303
            // §3.4.3); the keyword is accepted for config parity.
            Vec::new()
        }
        _ => invalid(rt),
    }
}

fn eos_profile_cmd(rt: &mut Router, name: &str, toks: &[&str], negate: bool) -> Vec<String> {
    let Some(p) = rt.ipsec.crypto.eos_profiles.get_mut(name) else {
        return invalid(rt);
    };
    match toks[0] {
        "ike-policy" => {
            if toks.len() != 2 {
                return invalid(rt);
            }
            let v = toks[1].to_string();
            if !rt.ipsec.crypto.eos_ike_policies.contains_key(&v) {
                return err_line(&format!("ike policy '{v}' does not exist"));
            }
            p.ike_policy = if negate { None } else { Some(v) };
            mark_dirty(rt);
            Vec::new()
        }
        "sa-policy" => {
            if toks.len() != 2 {
                return invalid(rt);
            }
            let v = toks[1].to_string();
            if !rt.ipsec.crypto.eos_sa_policies.contains_key(&v) {
                return err_line(&format!("sa policy '{v}' does not exist"));
            }
            p.sa_policy = if negate { None } else { Some(v) };
            mark_dirty(rt);
            Vec::new()
        }
        "shared-key" => {
            // `shared-key [7] <key>`
            let key = match toks.len() {
                2 => toks[1],
                3 if toks[1] == "7" => toks[2],
                _ => return invalid(rt),
            };
            p.shared_key = if negate { None } else { Some(key.to_string()) };
            mark_dirty(rt);
            Vec::new()
        }
        "dpd" => {
            if toks.len() < 3 {
                return invalid(rt);
            }
            let (interval, timeout) = match (toks[1].parse::<u32>(), toks[2].parse::<u32>()) {
                (Ok(a), Ok(b)) => (a, b),
                _ => return invalid(rt),
            };
            if negate {
                p.dpd_interval = 0;
                p.dpd_timeout = 0;
            } else {
                p.dpd_interval = interval;
                p.dpd_timeout = timeout;
            }
            mark_dirty(rt);
            Vec::new()
        }
        "mode" => {
            if toks.len() != 2 {
                return invalid(rt);
            }
            match toks[1] {
                "tunnel" => {
                    if !negate {
                        p.mode = ChildSaMode::Tunnel;
                    }
                    mark_dirty(rt);
                    Vec::new()
                }
                "transport" => {
                    if !negate {
                        p.mode = ChildSaMode::Transport;
                    }
                    mark_dirty(rt);
                    Vec::new()
                }
                _ => invalid(rt),
            }
        }
        "connection" => {
            if toks.len() != 2 || toks[1] != "start" {
                return invalid(rt);
            }
            p.connection_start = !negate;
            mark_dirty(rt);
            Vec::new()
        }
        "certificate" | "trustpoint" => {
            if toks.len() != 2 {
                return invalid(rt);
            }
            let v = toks[1].to_string();
            if !rt.ipsec.crypto.cert_store.contains_key(&v) {
                return err_line(&format!("'{v}' has no imported certificate (crypto pki import)"));
            }
            if toks[0] == "certificate" {
                p.cert_name = if negate { None } else { Some(v) };
            } else {
                p.trustpoint = if negate { None } else { Some(v) };
            }
            mark_dirty(rt);
            Vec::new()
        }
        _ => invalid(rt),
    }
}

// ---------------------------------------------------------------------------
// Interface config: `crypto map <name>` (Cisco, physical interfaces)
// ---------------------------------------------------------------------------

/// Handle `crypto map <name>` / `no crypto map <name>` on a
/// physical interface. Returns `Some` only for `crypto` lines.
pub fn if_config(
    rt: &mut Router,
    ifref: &crate::cli::IfRef,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.is_empty() || toks[0] != "crypto" {
        return None;
    }
    if rt.flavour != Flavour::Iosxe {
        return Some(invalid(rt));
    }
    if toks.len() != 3 || toks[1] != "map" {
        return Some(invalid(rt));
    }
    let map_name = toks[2].to_string();
    let ifname = match ifref {
        crate::cli::IfRef::Port(i) => rt
            .interfaces
            .get(*i - 1)
            .map(|f| f.name.clone())
            .unwrap_or_default(),
        crate::cli::IfRef::Loopback(i) => format!("Loopback{i}"),
    };
    if negate {
        rt.ipsec.crypto.interface_maps.remove(&ifname);
        rt.ipsec
            .spd
            .retain(|p| !p.name.starts_with(&format!("crypto-map-{map_name}-")));
        mark_dirty(rt);
        return Some(Vec::new());
    }
    let entries: Vec<CryptoMapEntry> = rt
        .ipsec
        .crypto
        .crypto_maps
        .iter()
        .filter(|m| m.name == map_name)
        .cloned()
        .collect();
    if entries.is_empty() {
        return Some(err_line(&format!("crypto map '{map_name}' does not exist")));
    }
    let mut installed = 0usize;
    for entry in &entries {
        if let Some(policy) = crate::ipsec::spd_policy_for_map(rt, entry) {
            rt.ipsec.spd.add(policy);
            installed += 1;
        }
    }
    if installed == 0 {
        return Some(err_line(&format!(
            "crypto map '{map_name}' has no entry with a peer"
        )));
    }
    rt.ipsec
        .crypto
        .interface_maps
        .insert(ifname, map_name);
    crypto_enabled(rt);
    mark_dirty(rt);
    Some(Vec::new())
}

// ---------------------------------------------------------------------------
// `show crypto ...`
// ---------------------------------------------------------------------------

/// `show crypto ...` — returns `Some` when the tokens are a
/// crypto show command.
pub fn show_crypto(rt: &Router, toks: &[&str]) -> Option<Vec<String>> {
    if toks.is_empty() {
        // `show crypto` summary (real state only).
        let ike = rt.ipsec.ike_sas.len();
        let c = &rt.ipsec.counters;
        return Some(vec![
            format!("IKEv2 SAs: {}", ike),
            format!(
                "IPsec SAs: inbound {} outbound {}",
                rt.ipsec.sad.inbound_iter().count(),
                rt.ipsec.sad.outbound_iter().count()
            ),
            format!(
                "ESP encrypted {} decrypted {} dropped {}",
                c.esp_encrypted,
                c.esp_decrypted,
                c.esp_dropped_no_sa
                    + c.esp_dropped_replay
                    + c.esp_dropped_icv
                    + c.esp_dropped_policy
                    + c.esp_dropped_other
            ),
        ]);
    }
    match toks[0] {
        "ikev2" => {
            if toks.get(1) == Some(&"sa") && toks.len() == 2 {
                return Some(crate::ipsec::show_ike_sa_lines(rt));
            }
            if toks.get(1) == Some(&"proposal") && toks.len() == 2 {
                let mut lines = Vec::new();
                let mut names: Vec<_> = rt.ipsec.crypto.ike_proposals.keys().collect();
                names.sort();
                for n in names {
                    let p = &rt.ipsec.crypto.ike_proposals[n];
                    lines.push(format!(
                        "proposal {} encryption {} integrity {:?} group {}",
                        p.name,
                        p.encr.cli_name(),
                        p.integ,
                        p.dh_group
                    ));
                }
                if lines.is_empty() {
                    lines.push("No IKEv2 proposals configured".to_string());
                }
                return Some(lines);
            }
            if toks.get(1) == Some(&"profile") && toks.len() == 2 {
                let mut lines = Vec::new();
                let mut names: Vec<_> = rt.ipsec.crypto.ike_profiles.keys().collect();
                names.sort();
                for n in names {
                    let p = &rt.ipsec.crypto.ike_profiles[n];
                    lines.push(format!(
                        "profile {} keyring {:?} local-auth {:?} remote-auth {:?} fragmentation {}",
                        p.name, p.keyring, p.local_auth, p.remote_auth, p.fragmentation
                    ));
                }
                if lines.is_empty() {
                    lines.push("No IKEv2 profiles configured".to_string());
                }
                return Some(lines);
            }
            None
        }
        "ipsec" => {
            if toks.get(1) == Some(&"sa") && toks.len() == 2 {
                return Some(crate::ipsec::show_ipsec_sa_lines(rt));
            }
            if toks.get(1) == Some(&"transform-set") && toks.len() == 2 {
                let mut lines = Vec::new();
                let mut names: Vec<_> = rt.ipsec.crypto.transform_sets.keys().collect();
                names.sort();
                for n in names {
                    let t = &rt.ipsec.crypto.transform_sets[n];
                    lines.push(format!(
                        "transform-set {} {} integ {:?} mode {:?}",
                        t.name,
                        t.encr.cli_name(),
                        t.integ,
                        t.mode
                    ));
                }
                if lines.is_empty() {
                    lines.push("No transform-sets configured".to_string());
                }
                return Some(lines);
            }
            if toks.get(1) == Some(&"profile") && toks.len() == 2 {
                let mut lines = Vec::new();
                let mut names: Vec<_> = rt.ipsec.crypto.ipsec_profiles.keys().collect();
                names.sort();
                for n in names {
                    let p = &rt.ipsec.crypto.ipsec_profiles[n];
                    lines.push(format!(
                        "profile {} transform-set {:?} pfs {:?} ikev2-profile {:?}",
                        p.name, p.transform_set, p.pfs_group, p.ike_profile
                    ));
                }
                if lines.is_empty() {
                    lines.push("No IPsec profiles configured".to_string());
                }
                return Some(lines);
            }
            None
        }
        "map" => {
            if toks.len() == 1 {
                let mut lines = Vec::new();
                for m in &rt.ipsec.crypto.crypto_maps {
                    lines.push(format!(
                        "crypto map {} {} peer {:?} transform-set {:?} ikev2-profile {:?}",
                        m.name, m.seq, m.peer.map(format_ip), m.transform_set, m.ike_profile
                    ));
                }
                if lines.is_empty() {
                    lines.push("No crypto maps configured".to_string());
                }
                return Some(lines);
            }
            None
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Running-config lines
// ---------------------------------------------------------------------------

/// `show running-config` lines for all crypto config, in the
/// flavour's own form. PSKs render in cleartext (as the vendor
/// does in this simulator); certificate material is NOT in the
/// running config — `crypto pki import` lines re-import from
/// their stored file paths.
pub fn running_config_lines(rt: &Router) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let c = &rt.ipsec.crypto;
    let mut names: Vec<_> = c.ike_proposals.keys().collect();
    names.sort();
    for n in names {
        let p = &c.ike_proposals[n];
        lines.push(format!("crypto ikev2 proposal {}", p.name));
        lines.push(format!(" encryption {}", p.encr.cli_name()));
        let integ = match p.integ {
            IkeInteg::Sha256_128 => "sha256",
            IkeInteg::Sha384_192 => "sha384",
            IkeInteg::Sha512_256 => "sha512",
        };
        lines.push(format!(" integrity {integ}"));
        lines.push(" prf sha256".to_string());
        lines.push(format!(" group {}", p.dh_group));
    }
    let mut names: Vec<_> = c.ike_policies.keys().collect();
    names.sort();
    for n in names {
        let p = &c.ike_policies[n];
        lines.push(format!("crypto ikev2 policy {}", p.name));
        for prop in &p.proposals {
            lines.push(format!(" proposal {prop}"));
        }
    }
    let mut names: Vec<_> = c.keyrings.keys().collect();
    names.sort();
    for n in names {
        let k = &c.keyrings[n];
        lines.push(format!("crypto ikev2 keyring {}", k.name));
        for peer in &k.peers {
            lines.push(format!(" peer {}", peer.name));
            if let Some(a) = peer.address {
                lines.push(format!("  address {}", format_ip(a)));
            }
            if let Some(psk) = &peer.psk_local {
                lines.push(format!("  pre-shared-key local {psk}"));
            }
            if let Some(psk) = &peer.psk_remote {
                lines.push(format!("  pre-shared-key remote {psk}"));
            }
        }
    }
    let mut names: Vec<_> = c.ike_profiles.keys().collect();
    names.sort();
    for n in names {
        let p = &c.ike_profiles[n];
        lines.push(format!("crypto ikev2 profile {}", p.name));
        if let Some(kr) = &p.keyring {
            lines.push(format!(" keyring local {kr}"));
        }
        let auth = |a: AuthKind| match a {
            AuthKind::PreShare => "pre-share",
            AuthKind::RsaSig => "rsa-sig",
        };
        lines.push(format!(" authentication local {}", auth(p.local_auth)));
        lines.push(format!(" authentication remote {}", auth(p.remote_auth)));
        if let Some(id) = &p.local_id {
            let kind = if parse_ip(id).is_some() { "address" } else { "fqdn" };
            lines.push(format!(" identity local {kind} {id}"));
        }
        if let Some(id) = &p.remote_id {
            let kind = if parse_ip(id).is_some() { "address" } else { "fqdn" };
            lines.push(format!(" match identity remote {kind} {id}"));
        }
        if p.dpd_interval > 0 {
            lines.push(format!(" dpd {} 2 on-demand", p.dpd_interval));
        }
        if p.fragmentation {
            lines.push(" fragmentation".to_string());
        }
        if let Some(tp) = &p.trustpoint {
            lines.push(format!(" pki trustpoint {tp}"));
        }
        if let Some(cert) = &p.cert_name {
            lines.push(format!(" certificate {cert}"));
        }
    }
    let mut names: Vec<_> = c.transform_sets.keys().collect();
    names.sort();
    for n in names {
        let t = &c.transform_sets[n];
        let mut line = format!("crypto ipsec transform-set {}", t.name);
        match t.encr {
            EspEncr::AesCbc128 => line.push_str(" esp-aes 128"),
            EspEncr::AesCbc256 => line.push_str(" esp-aes 256"),
            EspEncr::AesGcm128 => line.push_str(" esp-gcm 128"),
            EspEncr::AesGcm256 => line.push_str(" esp-gcm 256"),
        }
        if let Some(integ) = t.integ {
            match integ {
                IntegAlg::HmacSha256_128 => line.push_str(" esp-sha256-hmac"),
                IntegAlg::HmacSha256_96 => line.push_str(" esp-sha256-hmac"),
                IntegAlg::None => {}
            }
        }
        match t.mode {
            ChildSaMode::Tunnel => line.push_str(" mode tunnel"),
            ChildSaMode::Transport => line.push_str(" mode transport"),
        }
        lines.push(line);
    }
    let mut names: Vec<_> = c.ipsec_profiles.keys().collect();
    names.sort();
    for n in names {
        let p = &c.ipsec_profiles[n];
        lines.push(format!("crypto ipsec profile {}", p.name));
        if let Some(ts) = &p.transform_set {
            lines.push(format!(" set transform-set {ts}"));
        }
        if let Some(g) = p.pfs_group {
            lines.push(format!(" set pfs group{g}"));
        }
        if let Some(prof) = &p.ike_profile {
            lines.push(format!(" set ikev2-profile {prof}"));
        }
    }
    if let Some(n) = c.sa_lifetime_secs {
        lines.push(format!("crypto ipsec security-association lifetime seconds {n}"));
    }
    for m in &c.crypto_maps {
        lines.push(format!("crypto map {} {} ipsec-isakmp", m.name, m.seq));
        if let Some(peer) = m.peer {
            lines.push(format!(" set peer {}", format_ip(peer)));
        }
        if let Some(ts) = &m.transform_set {
            lines.push(format!(" set transform-set {ts}"));
        }
        if let Some(prof) = &m.ike_profile {
            lines.push(format!(" set ikev2-profile {prof}"));
        }
        if let Some(g) = m.pfs_group {
            lines.push(format!(" set pfs group{g}"));
        }
        if let Some(acl) = &m.acl {
            lines.push(format!(" match address {acl}"));
        }
    }
    // EOS `ip security` block.
    if !c.eos_ike_policies.is_empty() || !c.eos_sa_policies.is_empty() || !c.eos_profiles.is_empty() {
        lines.push("ip security".to_string());
        let mut names: Vec<_> = c.eos_ike_policies.keys().collect();
        names.sort();
        for n in names {
            let p = &c.eos_ike_policies[n];
            lines.push(format!(" ike policy {}", p.name));
            lines.push(format!("  encryption {}", p.encr.cli_name()));
            lines.push("  integrity sha256".to_string());
            lines.push(format!("  dh-group {}", p.dh_group));
            lines.push(format!("  ike-lifetime {}", p.ike_lifetime_hours));
            if let Some(id) = &p.local_id {
                lines.push(format!("  local-id {id}"));
            }
            lines.push("  version 2".to_string());
        }
        let mut names: Vec<_> = c.eos_sa_policies.keys().collect();
        names.sort();
        for n in names {
            let p = &c.eos_sa_policies[n];
            lines.push(format!(" sa policy {}", p.name));
            let enc = match p.encr {
                EspEncr::AesCbc128 => "aes128",
                EspEncr::AesCbc256 => "aes256",
                EspEncr::AesGcm128 => "aes128gcm128",
                EspEncr::AesGcm256 => "aes256gcm128",
            };
            lines.push(format!("  esp encryption {enc}"));
            if p.integ == Some(IntegAlg::HmacSha256_128) {
                lines.push("  esp integrity sha256".to_string());
            }
            if let Some(g) = p.pfs_group {
                lines.push(format!("  pfs dh-group {g}"));
            }
            lines.push(format!("  sa lifetime {}", p.sa_lifetime_hours));
            lines.push(format!(
                "  mode {}",
                match p.mode {
                    ChildSaMode::Tunnel => "tunnel",
                    ChildSaMode::Transport => "transport",
                }
            ));
        }
        let mut names: Vec<_> = c.eos_profiles.keys().collect();
        names.sort();
        for n in names {
            let p = &c.eos_profiles[n];
            lines.push(format!(" profile {}", p.name));
            if let Some(v) = &p.ike_policy {
                lines.push(format!("  ike-policy {v}"));
            }
            if let Some(v) = &p.sa_policy {
                lines.push(format!("  sa-policy {v}"));
            }
            if let Some(k) = &p.shared_key {
                lines.push(format!("  shared-key {k}"));
            }
            if p.dpd_interval > 0 {
                lines.push(format!("  dpd {} {} clear", p.dpd_interval, p.dpd_timeout));
            }
            lines.push(format!(
                "  mode {}",
                match p.mode {
                    ChildSaMode::Tunnel => "tunnel",
                    ChildSaMode::Transport => "transport",
                }
            ));
            if p.connection_start {
                lines.push("  connection start".to_string());
            }
        }
    }
    // Certificate imports (re-import from the stored paths).
    let mut names: Vec<_> = c.cert_store.keys().collect();
    names.sort();
    for n in names {
        let e = &c.cert_store[n];
        if let Some(path) = &e.cert_path {
            lines.push(format!("crypto pki import {n} certificate {path}"));
        }
        if let Some(path) = &e.key_path {
            lines.push(format!("crypto pki import {n} key {path}"));
        }
    }
    // Interface crypto-map / tunnel bindings are rendered by
    // their own sections (config.rs / tunnel.rs save_lines).
    lines
}
