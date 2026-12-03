//! Minimal SNMPv2c agent (std-only UDP, BER encode/decode).
//!
//! Supports GET (0xA0) and GETNEXT (0xA1) only. SET is NOT IMPLEMENTED.
//! Served objects: sysDescr, sysObjectID, sysUpTime, sysContact, sysName,
//! sysLocation, sysServices, ifNumber and an ifTable subset (ifIndex,
//! ifDescr, ifType, ifMtu, ifSpeed, ifPhysAddress, ifAdminStatus,
//! ifOperStatus). Community strings come from the router config
//! (`snmp-server community …`); a wrong community is counted and dropped
//! silently, per SNMP convention.

use std::net::UdpSocket;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::flavour::Flavour;
use crate::state::RouterState;

// BER helpers ---------------------------------------------------------------

fn read_len(data: &[u8], pos: &mut usize) -> Option<usize> {
    let b = *data.get(*pos)?;
    *pos += 1;
    if b & 0x80 == 0 {
        Some(b as usize)
    } else {
        let n = (b & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for _ in 0..n {
            len = (len << 8) | (*data.get(*pos)? as usize);
            *pos += 1;
        }
        Some(len)
    }
}

fn read_tlv(data: &[u8], pos: &mut usize) -> Option<(u8, Vec<u8>)> {
    let tag = *data.get(*pos)?;
    *pos += 1;
    let len = read_len(data, pos)?;
    let end = pos.checked_add(len)?;
    let val = data.get(*pos..end)?.to_vec();
    *pos = end;
    Some((tag, val))
}

fn write_len(out: &mut Vec<u8>, len: usize) {
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    }
}

fn tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    write_len(&mut out, val.len());
    out.extend_from_slice(val);
    out
}

fn encode_oid(oid: &[u32]) -> Vec<u8> {
    let mut out = Vec::new();
    if oid.len() >= 2 {
        out.push((oid[0] * 40 + oid[1]) as u8);
        for sub in &oid[2..] {
            let mut stack = vec![(*sub & 0x7f) as u8];
            let mut v = *sub >> 7;
            while v > 0 {
                stack.push(((v & 0x7f) as u8) | 0x80);
                v >>= 7;
            }
            stack.reverse();
            out.extend_from_slice(&stack);
        }
    }
    out
}

fn decode_oid(data: &[u8]) -> Option<Vec<u32>> {
    if data.is_empty() {
        return None;
    }
    let mut oid = vec![(data[0] / 40) as u32, (data[0] % 40) as u32];
    let mut i = 1;
    while i < data.len() {
        let mut v: u32 = 0;
        loop {
            let b = *data.get(i)?;
            i += 1;
            v = (v << 7) | ((b & 0x7f) as u32);
            if b & 0x80 == 0 {
                break;
            }
        }
        oid.push(v);
    }
    Some(oid)
}

fn encode_int(v: i64) -> Vec<u8> {
    if v == 0 {
        return vec![0];
    }
    let mut bytes = Vec::new();
    let mut x = v;
    while x != 0 && x != -1 {
        bytes.push((x & 0xff) as u8);
        x >>= 8;
    }
    if (x == 0 && bytes.last().unwrap() & 0x80 != 0) || (x == -1 && bytes.last().unwrap() & 0x80 == 0) {
        bytes.push(if x == 0 { 0 } else { 0xff });
    }
    bytes.reverse();
    bytes
}

fn decode_int(data: &[u8]) -> i64 {
    let mut v: i64 = 0;
    for b in data {
        v = (v << 8) | (*b as i64);
    }
    if !data.is_empty() && data[0] & 0x80 != 0 {
        v -= 1i64 << (data.len() * 8);
    }
    v
}

// MIB -----------------------------------------------------------------------

/// One scalar or table cell: (OID, value-tag, value-bytes).
pub struct MibEntry {
    pub oid: Vec<u32>,
    pub tag: u8,
    pub value: Vec<u8>,
}

fn octet(s: &str) -> (u8, Vec<u8>) {
    (0x04, s.as_bytes().to_vec())
}

fn oid_val(oid: &[u32]) -> (u8, Vec<u8>) {
    (0x06, encode_oid(oid))
}

fn int(v: i64) -> (u8, Vec<u8>) {
    (0x02, encode_int(v))
}

fn timeticks(v: u64) -> (u8, Vec<u8>) {
    (0x43, encode_int(v as i64))
}

fn gauge(v: u64) -> (u8, Vec<u8>) {
    (0x42, encode_int(v as i64))
}

/// Build the MIB view from current router state. OIDs are sorted, which is
/// what GETNEXT relies on.
pub fn build_mib(state: &RouterState) -> Vec<MibEntry> {
    let mut mib: Vec<MibEntry> = Vec::new();
    let sys = [1, 3, 6, 1, 2, 1, 1];
    let descr = match state.flavour {
        Flavour::Eos => format!(
            "Drones {} Router, Drones {} 1.0.0",
            state.flavour.model(),
            state.flavour.display()
        ),
        Flavour::Iosxe => format!(
            "Drones {} Software, Version 1.0.0, DRN-9300",
            state.flavour.display()
        ),
    };
    let mut add = |suffix: &[u32], v: (u8, Vec<u8>)| {
        let mut oid = sys.to_vec();
        oid.extend_from_slice(suffix);
        oid.push(0);
        mib.push(MibEntry {
            oid,
            tag: v.0,
            value: v.1,
        });
    };
    add(&[1], octet(&descr)); // sysDescr
    add(
        &[2],
        oid_val(&[1, 3, 6, 1, 4, 1, 99999]),
    ); // sysObjectID (Drones enterprise placeholder)
    add(&[3], timeticks(state.uptime_secs() * 100)); // sysUpTime
    add(
        &[4],
        octet(state.config.snmp.contact.as_deref().unwrap_or("")),
    ); // sysContact
    add(&[5], octet(&state.config.hostname)); // sysName
    add(
        &[6],
        octet(state.config.snmp.location.as_deref().unwrap_or("")),
    ); // sysLocation
    add(&[7], int(6)); // sysServices (internet + end-to-end = 6)

    let ifs = &state.config.interfaces;
    let if_table = [1, 3, 6, 1, 2, 1, 2, 2, 1];
    // ifNumber
    mib.push(MibEntry {
        oid: vec![1, 3, 6, 1, 2, 1, 2, 1, 0],
        tag: 0x02,
        value: encode_int(ifs.len() as i64),
    });
    for (idx, iface) in ifs.iter().enumerate() {
        let i = (idx + 1) as u32;
        let (admin_up, oper_up) = crate::state::iface_oper(&state.config, iface);
        let mut cell = |col: u32, v: (u8, Vec<u8>)| {
            let mut oid = if_table.to_vec();
            oid.push(col);
            oid.push(i);
            mib.push(MibEntry {
                oid,
                tag: v.0,
                value: v.1,
            });
        };
        cell(1, int(i as i64)); // ifIndex
        cell(2, octet(&iface.name)); // ifDescr
        cell(3, int(6)); // ifType ethernetCsmacd
        cell(4, int(iface.mtu_effective(state.flavour) as i64)); // ifMtu
        cell(5, gauge((iface.speed_mbps as u64) * 1_000_000)); // ifSpeed
        cell(6, octet(&state.mac)); // ifPhysAddress
        cell(7, int(if admin_up { 1 } else { 2 })); // ifAdminStatus
        cell(8, int(if oper_up { 1 } else { 2 })); // ifOperStatus
    }
    mib.sort_by(|a, b| a.oid.cmp(&b.oid));
    mib
}

// Agent ---------------------------------------------------------------------

/// Handle one SNMP packet. Returns the response packet, or None (drop).
pub fn handle_packet(state: &mut RouterState, pkt: &[u8]) -> Option<Vec<u8>> {
    state.snmp.packets_in += 1;
    let mut pos = 0usize;
    let (tag, msg) = read_tlv(pkt, &mut pos)?;
    if tag != 0x30 {
        state.snmp.encoding_errors += 1;
        return None;
    }
    let mut p = 0usize;
    let (_t, ver) = read_tlv(&msg, &mut p)?;
    if decode_int(&ver) != 1 {
        // Only SNMPv2c (version 1) is served.
        state.snmp.bad_version += 1;
        return None;
    }
    let (_t, comm) = read_tlv(&msg, &mut p)?;
    let community = String::from_utf8_lossy(&comm).to_string();
    let known = state
        .config
        .snmp
        .communities
        .iter()
        .any(|(c, _, _)| *c == community);
    if !known {
        state.snmp.unknown_community += 1;
        return None;
    }
    let (pdu_tag, pdu) = read_tlv(&msg, &mut p)?;
    if pdu_tag != 0xA0 && pdu_tag != 0xA1 {
        // GET / GETNEXT only. SET (0xA3) and others are NOT IMPLEMENTED.
        state.snmp.bad_community_use += 1;
        return None;
    }
    let is_getnext = pdu_tag == 0xA1;
    let mut q = 0usize;
    let (_t, req_id_b) = read_tlv(&pdu, &mut q)?;
    let req_id = decode_int(&req_id_b);
    let (_t, _err_status) = read_tlv(&pdu, &mut q)?;
    let (_t, _err_index) = read_tlv(&pdu, &mut q)?;
    let (_t, vb_list) = read_tlv(&pdu, &mut q)?;
    // Parse varbinds.
    let mut varbinds: Vec<Vec<u32>> = Vec::new();
    let mut v = 0usize;
    while v < vb_list.len() {
        let (_t, vb) = read_tlv(&vb_list, &mut v)?;
        let mut w = 0usize;
        let (_t, oid_b) = read_tlv(&vb, &mut w)?;
        if let Some(oid) = decode_oid(&oid_b) {
            varbinds.push(oid);
        }
    }
    if is_getnext {
        state.snmp.getnext_requests += 1;
    } else {
        state.snmp.get_requests += 1;
    }
    state.snmp.vars_requested += varbinds.len() as u64;

    let mib = build_mib(state);
    let mut resp_vb: Vec<u8> = Vec::new();
    let mut error_status = 0u8;
    let mut error_index = 0u8;
    for (i, oid) in varbinds.iter().enumerate() {
        let found: Option<&MibEntry> = if is_getnext {
            mib.iter().find(|e| e.oid > *oid)
        } else {
            mib.iter().find(|e| e.oid == *oid)
        };
        match found {
            Some(e) => {
                let mut vb = Vec::new();
                vb.extend_from_slice(&tlv(0x06, &encode_oid(&e.oid)));
                vb.extend_from_slice(&tlv(e.tag, &e.value));
                resp_vb.extend_from_slice(&tlv(0x30, &vb));
            }
            None => {
                // noSuchObject (0x80) for GET, endOfMibView (0x82) for GETNEXT.
                let err_tag = if is_getnext { 0x82 } else { 0x80 };
                let mut vb = Vec::new();
                vb.extend_from_slice(&tlv(0x06, &encode_oid(oid)));
                vb.extend_from_slice(&tlv(err_tag, &[]));
                resp_vb.extend_from_slice(&tlv(0x30, &vb));
                if !is_getnext {
                    error_status = 2; // noSuchName
                    error_index = (i + 1) as u8;
                    state.snmp.no_such_name += 1;
                }
            }
        }
    }
    // Response PDU (0xA2).
    let mut pdu_out = Vec::new();
    pdu_out.extend_from_slice(&tlv(0x02, &encode_int(req_id)));
    pdu_out.extend_from_slice(&tlv(0x02, &encode_int(error_status as i64)));
    pdu_out.extend_from_slice(&tlv(0x02, &encode_int(error_index as i64)));
    pdu_out.extend_from_slice(&tlv(0x30, &resp_vb));
    let pdu_out = tlv(0xA2, &pdu_out);
    let mut msg_out = Vec::new();
    msg_out.extend_from_slice(&tlv(0x02, &encode_int(1))); // version 1 = v2c
    msg_out.extend_from_slice(&tlv(0x04, community.as_bytes()));
    msg_out.extend_from_slice(&pdu_out);
    state.snmp.packets_out += 1;
    state.snmp.responses += 1;
    Some(tlv(0x30, &msg_out))
}

/// Run the SNMP agent thread (blocking). Binds UDP `port` on all interfaces.
pub fn run_agent(state: Arc<Mutex<RouterState>>, port: u16) {
    let sock = match UdpSocket::bind(("0.0.0.0", port)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("SNMP agent: cannot bind UDP {}: {} (agent disabled)", port, e);
            return;
        }
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
    let mut buf = [0u8; 4096];
    loop {
        match sock.recv_from(&mut buf) {
            Ok((n, src)) => {
                let resp = {
                    let mut st = state.lock().unwrap();
                    handle_packet(&mut st, &buf[..n])
                };
                if let Some(r) = resp {
                    let _ = sock.send_to(&r, src);
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock
                || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

/// Build a GET request packet (used by unit tests).
pub fn build_get(community: &str, req_id: i64, oids: &[Vec<u32>]) -> Vec<u8> {
    let mut vb = Vec::new();
    for oid in oids {
        let mut pair = Vec::new();
        pair.extend_from_slice(&tlv(0x06, &encode_oid(oid)));
        pair.extend_from_slice(&tlv(0x05, &[])); // NULL
        vb.extend_from_slice(&tlv(0x30, &pair));
    }
    let mut pdu = Vec::new();
    pdu.extend_from_slice(&tlv(0x02, &encode_int(req_id)));
    pdu.extend_from_slice(&tlv(0x02, &encode_int(0)));
    pdu.extend_from_slice(&tlv(0x02, &encode_int(0)));
    pdu.extend_from_slice(&tlv(0x30, &vb));
    let pdu = tlv(0xA0, &pdu);
    let mut msg = Vec::new();
    msg.extend_from_slice(&tlv(0x02, &encode_int(1)));
    msg.extend_from_slice(&tlv(0x04, community.as_bytes()));
    msg.extend_from_slice(&pdu);
    tlv(0x30, &msg)
}

/// One SNMP varbind: (OID, value tag, value bytes).
pub type Varbind = (Vec<u32>, u8, Vec<u8>);

/// Decode a response packet's varbinds (used by unit tests).
pub fn decode_response(pkt: &[u8]) -> Option<Vec<Varbind>> {
    let mut pos = 0usize;
    let (tag, msg) = read_tlv(pkt, &mut pos)?;
    if tag != 0x30 {
        return None;
    }
    let mut p = 0usize;
    let _ = read_tlv(&msg, &mut p)?;
    let _ = read_tlv(&msg, &mut p)?;
    let (ptag, pdu) = read_tlv(&msg, &mut p)?;
    if ptag != 0xA2 {
        return None;
    }
    let mut q = 0usize;
    let _ = read_tlv(&pdu, &mut q)?;
    let _ = read_tlv(&pdu, &mut q)?;
    let _ = read_tlv(&pdu, &mut q)?;
    let (_t, vb_list) = read_tlv(&pdu, &mut q)?;
    let mut out = Vec::new();
    let mut v = 0usize;
    while v < vb_list.len() {
        let (_t, vb) = read_tlv(&vb_list, &mut v)?;
        let mut w = 0usize;
        let (_t, oid_b) = read_tlv(&vb, &mut w)?;
        let (vtag, val) = read_tlv(&vb, &mut w)?;
        out.push((decode_oid(&oid_b)?, vtag, val));
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Config;
    use std::path::PathBuf;

    fn test_state() -> RouterState {
        let mut st = RouterState::new(
            Flavour::Iosxe,
            Config::new(Flavour::Iosxe),
            PathBuf::from("/tmp/drones-snmp-test"),
            PathBuf::from("/tmp/drones-snmp-test/lab"),
            1.0,
            161,
        );
        st.config.snmp.communities.push((
            "public".to_string(),
            "ro".to_string(),
            None,
        ));
        st
    }

    #[test]
    fn get_sysdescr_and_getnext() {
        let mut st = test_state();
        let sys_descr = vec![1, 3, 6, 1, 2, 1, 1, 1, 0];
        let req = build_get("public", 1, std::slice::from_ref(&sys_descr));
        let resp = handle_packet(&mut st, &req).expect("response");
        let vb = decode_response(&resp).unwrap();
        assert_eq!(vb.len(), 1);
        assert_eq!(vb[0].0, sys_descr);
        assert_eq!(vb[0].1, 0x04);
        assert!(String::from_utf8_lossy(&vb[0].2).contains("Drones"));
        // Wrong community: dropped.
        let bad = build_get("wrong", 2, &[sys_descr]);
        assert!(handle_packet(&mut st, &bad).is_none());
        assert_eq!(st.snmp.unknown_community, 1);
        // GETNEXT from sysDescr.0 -> sysObjectID.0
        let p = 0usize;
        let _ = p;
        let req2 = {
            let mut vb = Vec::new();
            let mut pair = Vec::new();
            pair.extend_from_slice(&tlv(0x06, &encode_oid(&[1, 3, 6, 1, 2, 1, 1, 1, 0])));
            pair.extend_from_slice(&tlv(0x05, &[]));
            vb.extend_from_slice(&tlv(0x30, &pair));
            let mut pdu = Vec::new();
            pdu.extend_from_slice(&tlv(0x02, &encode_int(7)));
            pdu.extend_from_slice(&tlv(0x02, &encode_int(0)));
            pdu.extend_from_slice(&tlv(0x02, &encode_int(0)));
            pdu.extend_from_slice(&tlv(0x30, &vb));
            let pdu = tlv(0xA1, &pdu);
            let mut msg = Vec::new();
            msg.extend_from_slice(&tlv(0x02, &encode_int(1)));
            msg.extend_from_slice(&tlv(0x04, b"public"));
            msg.extend_from_slice(&pdu);
            tlv(0x30, &msg)
        };
        let resp2 = handle_packet(&mut st, &req2).expect("response");
        let vb2 = decode_response(&resp2).unwrap();
        assert_eq!(vb2[0].0, vec![1, 3, 6, 1, 2, 1, 1, 2, 0]);
    }

    #[test]
    fn ber_roundtrip() {
        let oid = vec![1, 3, 6, 1, 2, 1, 1, 1, 0];
        assert_eq!(decode_oid(&encode_oid(&oid)).unwrap(), oid);
        assert_eq!(decode_int(&encode_int(123456)), 123456);
        assert_eq!(decode_int(&encode_int(-5)), -5);
    }
}
