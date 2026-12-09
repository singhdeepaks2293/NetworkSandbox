//! Linux `AF_PACKET` dataplane + frame dispatch (DESIGN.md §6).
//!
//! Mirrors `switch/src/dataplane.rs`: one RX socket and one TX socket
//! per port, `recvmsg` with VLAN auxdata re-insertion, `poll_links`,
//! `tick`. Port index = interface index (1-based). `--no-dataplane`
//! mode opens no sockets and invents no peers.
//!
//! Dispatch order in `handle_frame` (DESIGN.md §6):
//! ARP → LLDP → CDP → IPv4 (OSPF / BGP-TCP ignored / SNMP / DHCP /
//! HA / local delivery / forward) → IPv6 (ND / local / forward) → drop.
//! Neighbours (LLDP/CDP/OSPF/BGP) appear ONLY after real protocol
//! packets on the wire. The sender MAC is NOT learned from IPv4
//! frames — ARP entries come only from real ARP frames (`arp.rs`).

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::unix::io::RawFd;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::arp;
use crate::forward;
use crate::icmp;
use crate::model::Router;
use crate::packet::{
    build_eth, build_tagged, format_mac, parse_arp, parse_eth, parse_ipv4, parse_ipv6,
    EthFrame, ETHERTYPE_ARP, ETHERTYPE_IPV4, ETHERTYPE_IPV6, ETHERTYPE_LLDP, ETHERTYPE_VLAN,
    ICMPV6_NA, ICMPV6_NS, ICMPV6_RA, ICMPV6_RS, MAC_BROADCAST, PROTO_ICMP, PROTO_ICMPV6,
    PROTO_OSPF, PROTO_TCP, PROTO_UDP, PROTO_VRRP,
};

const ETH_P_ALL: u16 = 0x0003;
const PACKET_IGNORE_OUTGOING: libc::c_int = 23;
const PACKET_AUXDATA: libc::c_int = 8;
const TP_STATUS_VLAN_VALID: u32 = 1 << 4;
const TP_STATUS_VLAN_TPID_VALID: u32 = 1 << 6;

/// All-SPF-routers multicast (RFC 2328 §9.5.1).
pub const OSPF_ALL_SPF_ROUTERS: u32 = 0xe000_0005;
/// All-D-routers multicast (RFC 2328 §9.5.1).
pub const OSPF_ALL_D_ROUTERS: u32 = 0xe000_0006;
/// LLDP nearest-bridge multicast (IEEE 802.1AB).
pub const MAC_LLDP: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e];
/// CDP multicast destination (Cisco).
pub const MAC_CDP: [u8; 6] = [0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc];
/// HSRP multicast (RFC 2281): 224.0.0.2.
pub const HSRP_MULTICAST: u32 = 0xe000_0002;
/// VRRP multicast (RFC 5798): 224.0.0.18.
pub const VRRP_MULTICAST: u32 = 0xe000_0012;
/// CDP transmit interval, seconds (Cisco default 60 s).
pub const CDP_TX_INTERVAL_SECS: u64 = 60;
/// CDP hold time advertised, seconds (Cisco default 180 s).
pub const CDP_TTL_SECS: u16 = 180;

/// Kernel auxiliary data attached to a packet: VLAN tags are stripped
/// by the NIC/veth before the frame reaches an AF_PACKET socket, and
/// the tag is delivered here instead.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct TpacketAuxdata {
    tp_status: u32,
    tp_len: u32,
    tp_snaplen: u32,
    tp_mac: u16,
    tp_net: u16,
    tp_vlan_tci: u16,
    tp_vlan_tpid: u16,
}

/// Read the stripped 802.1Q tag from a `recvmsg()` control message, if any.
fn aux_vlan(msg: &libc::msghdr) -> Option<(u16, u16)> {
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(msg) };
    while !cmsg.is_null() {
        let hdr = unsafe { &*cmsg };
        if hdr.cmsg_level == libc::SOL_PACKET && hdr.cmsg_type == PACKET_AUXDATA {
            let aux = unsafe {
                std::ptr::read_unaligned(libc::CMSG_DATA(cmsg) as *const TpacketAuxdata)
            };
            if aux.tp_status & TP_STATUS_VLAN_VALID != 0 {
                let tpid = if aux.tp_status & TP_STATUS_VLAN_TPID_VALID != 0 {
                    aux.tp_vlan_tpid
                } else {
                    ETHERTYPE_VLAN
                };
                return Some((tpid, aux.tp_vlan_tci));
            }
            return None;
        }
        cmsg = unsafe { libc::CMSG_NXTHDR(msg, cmsg) };
    }
    None
}

/// Raw-socket I/O for one router (DESIGN.md §6).
pub struct Io {
    /// AF_PACKET enabled (false in `--no-dataplane` mode).
    enabled: bool,
    /// Test mode: record frames instead of sending them.
    capture: bool,
    /// Transmit sockets by port.
    tx: Mutex<HashMap<usize, RawFd>>,
    /// Captured (port, frame) pairs in test mode.
    captured: Mutex<Vec<(usize, Vec<u8>)>>,
    /// Ports whose sockets could not be opened; retried only on demand.
    warned: Mutex<HashSet<usize>>,
    /// UDP/4789 sink socket (VXLAN): bound while VXLAN is enabled so
    /// the kernel does not answer ICMP port-unreachable for VXLAN
    /// packets addressed to our VTEP loopback. Decapsulation itself
    /// happens on the AF_PACKET path; this socket only drains.
    vxlan_sink: Mutex<Option<std::net::UdpSocket>>,
    /// Sink bind failure already logged.
    vxlan_sink_warned: Mutex<bool>,
}

impl Io {
    /// Production I/O (AF_PACKET sockets attached separately).
    pub fn new(enabled: bool) -> Arc<Self> {
        Arc::new(Io {
            enabled,
            capture: false,
            tx: Mutex::new(HashMap::new()),
            captured: Mutex::new(Vec::new()),
            warned: Mutex::new(HashSet::new()),
            vxlan_sink: Mutex::new(None),
            vxlan_sink_warned: Mutex::new(false),
        })
    }

    /// True when the AF_PACKET dataplane is enabled (false in
    /// `--no-dataplane` mode). The CLI uses this to answer `ping`
    /// honestly instead of faking replies.
    ///
    /// CLI-contract addition (cli.rs).
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Test/simulation I/O that records every transmitted frame instead
    /// of writing to a socket.
    ///
    /// NOT `#[cfg(test)]`: integration tests (`tests/interop.rs`,
    /// DESIGN.md §12) drive two routers over this in-memory wire, so
    /// it must be callable outside unit tests.
    pub fn capture() -> Arc<Self> {
        Arc::new(Io {
            enabled: false,
            capture: true,
            tx: Mutex::new(HashMap::new()),
            captured: Mutex::new(Vec::new()),
            warned: Mutex::new(HashSet::new()),
            vxlan_sink: Mutex::new(None),
            vxlan_sink_warned: Mutex::new(false),
        })
    }

    /// Drain the captured frames (test mode only).
    ///
    /// NOT `#[cfg(test)]`: see [`Io::capture`].
    pub fn take_captured(&self) -> Vec<(usize, Vec<u8>)> {
        match self.captured.lock() {
            Ok(mut c) => std::mem::take(&mut *c),
            Err(_) => Vec::new(),
        }
    }

    /// Transmit socket for a port, if attached.
    pub fn tx_socket(&self, port: usize) -> Option<RawFd> {
        self.tx.lock().ok().and_then(|m| m.get(&port).copied())
    }

    /// True when a transmit socket is attached for `port`.
    pub fn has_port(&self, port: usize) -> bool {
        self.tx_socket(port).is_some()
    }

    fn warn_once(&self, port: usize) {
        if let Ok(mut w) = self.warned.lock() {
            w.insert(port);
        }
    }

    /// Detach a port whose RX thread died fatally, so the periodic
    /// attach_missing re-scan re-attaches it when the interface
    /// (re)appears. Without this the TX map entry made has_port
    /// true forever and RX never restarted (EVPN lab Entry 5).
    fn detach(&self, port: usize) {
        if let Ok(mut m) = self.tx.lock() {
            if let Some(fd) = m.remove(&port) {
                unsafe { libc::close(fd) };
            }
        }
        if let Ok(mut w) = self.warned.lock() {
            w.remove(&port);
        }
    }

    fn is_warned(&self, port: usize) -> bool {
        self.warned.lock().map(|w| w.contains(&port)).unwrap_or(false)
    }

    /// Send a frame out of `port` (1-based interface index). In
    /// capture mode the frame is recorded; otherwise it goes to the
    /// AF_PACKET socket for the port when one is attached.
    pub fn send(&self, port: usize, frame: &[u8]) {
        if self.capture {
            if let Ok(mut c) = self.captured.lock() {
                c.push((port, frame.to_vec()));
            }
        }
        if !self.enabled {
            return;
        }
        let Some(fd) = self.tx_socket(port) else {
            return;
        };
        unsafe {
            libc::send(fd, frame.as_ptr() as *const libc::c_void, frame.len(), 0);
        }
    }

    /// Close all transmit sockets.
    pub fn close_all(&self) {
        if let Ok(mut m) = self.tx.lock() {
            for (_, fd) in m.drain() {
                unsafe {
                    libc::close(fd);
                }
            }
        }
    }
}

fn cstring(s: &str) -> Option<CString> {
    CString::new(s).ok()
}

/// Linux interface index for `ifname`, if the kernel knows it.
pub fn ifindex(ifname: &str) -> Option<u32> {
    let c = cstring(ifname)?;
    let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
    if idx == 0 {
        None
    } else {
        Some(idx)
    }
}

/// Is the interface administratively up and has carrier?
pub fn iface_up(ifname: &str) -> bool {
    let admin = fs::read_to_string(format!("/sys/class/net/{}/flags", ifname))
        .ok()
        .and_then(|s| {
            let s = s.trim();
            let s = s.strip_prefix("0x").unwrap_or(s);
            u32::from_str_radix(s, 16).ok()
        })
        .map(|f| f & 0x1 != 0)
        .unwrap_or_else(|| ifindex(ifname).is_some());
    if !admin {
        return false;
    }
    match fs::read_to_string(format!("/sys/class/net/{}/operstate", ifname)) {
        Ok(s) => {
            let s = s.trim();
            s == "up" || s == "unknown"
        }
        Err(_) => ifindex(ifname).is_some(),
    }
}

/// All non-loopback interfaces, sorted naturally by their trailing number.
pub fn list_interfaces() -> Vec<String> {
    let mut names = Vec::new();
    if let Ok(rd) = fs::read_dir("/sys/class/net") {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            // Predictable defaults: eth* / en* only; use --ports for anything
            // else. eth0 is normally the management interface.
            if name == "eth0" || !(name.starts_with("eth") || name.starts_with("en")) {
                continue;
            }
            names.push(name);
        }
    }
    names.sort_by_key(|n| {
        let num: String = n.chars().rev().take_while(|c| c.is_ascii_digit()).collect();
        let num: String = num.chars().rev().collect();
        num.parse::<u32>().unwrap_or(u32::MAX)
    });
    names
}

fn open_socket(ifname: &str) -> io::Result<RawFd> {
    let idx = ifindex(ifname).ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, format!("interface {} not found", ifname))
    })?;

    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, ETH_P_ALL.to_be() as libc::c_int) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    // Don't loop our own transmitted frames back into the RX path.
    let one: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_PACKET,
            PACKET_IGNORE_OUTGOING,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        // Ask the kernel to tell us about VLAN tags it stripped on receive.
        libc::setsockopt(
            fd,
            libc::SOL_PACKET,
            PACKET_AUXDATA,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

    // Wake up periodically so the thread can notice shutdown.
    let tv = libc::timeval { tv_sec: 0, tv_usec: 500_000 };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
        // Deep receive queue: jumbo/burst traffic must not overflow
        // into ENOBUFS frame loss (EVPN lab Entry 5).
        let rcvbuf: libc::c_int = 4 * 1024 * 1024;
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            &rcvbuf as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

    let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    addr.sll_family = libc::AF_PACKET as u16;
    addr.sll_protocol = ETH_P_ALL.to_be();
    addr.sll_ifindex = idx as libc::c_int;
    let rc = unsafe {
        libc::bind(
            fd,
            &addr as *const libc::sockaddr_ll as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }

    // Promiscuous receive: L2 bridging (access VLAN -> VNI) must see
    // host-to-host unicast whose destination MAC is not ours. Without
    // PACKET_MR_PROMISC the kernel only delivers frames addressed to
    // this interface's MAC, broadcast, or subscribed multicast.
    // Failure is non-fatal (routed operation still works); bridging
    // of foreign unicast then silently degrades, so log via errno
    // being ignored here — attach() has no error channel for it.
    let mut mreq: libc::packet_mreq = unsafe { std::mem::zeroed() };
    mreq.mr_ifindex = idx as libc::c_int;
    mreq.mr_type = libc::PACKET_MR_PROMISC as u16;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_PACKET,
            libc::PACKET_ADD_MEMBERSHIP,
            &mreq as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::packet_mreq>() as libc::socklen_t,
        );
    }
    Ok(fd)
}

/// Open the sockets for a port and start its RX thread.
pub fn attach(rt: &Arc<Mutex<Router>>, io: &Arc<Io>, port: usize, ifname: &str) {
    if !io.enabled {
        if let Ok(mut r) = rt.lock() {
            r.log_line(format!("dataplane: simulation mode, not attaching {}", ifname));
        }
        return;
    }
    let rx = match open_socket(ifname) {
        Ok(fd) => fd,
        Err(e) => {
            if let Ok(mut r) = rt.lock() {
                r.log_line(format!("dataplane: cannot open {}: {}", ifname, e));
            }
            io.warn_once(port);
            return;
        }
    };
    let tx = match open_socket(ifname) {
        Ok(fd) => fd,
        Err(e) => {
            if let Ok(mut r) = rt.lock() {
                r.log_line(format!("dataplane: cannot open TX {}: {}", ifname, e));
            }
            unsafe { libc::close(rx) };
            io.warn_once(port);
            return;
        }
    };
    if let Ok(mut m) = io.tx.lock() {
        m.insert(port, tx);
    }

    let rt2 = Arc::clone(rt);
    let io2 = Arc::clone(io);
    let name = ifname.to_string();
    let _ = thread::Builder::new()
        .name(format!("rx-{}", ifname))
        .spawn(move || rx_loop(rt2, io2, port, rx, &name));
}

/// Attach any configured port whose Linux interface now exists.
/// Containers often create their data interfaces after the daemon
/// has started, so this is called periodically (and at startup).
pub fn attach_missing(rt: &Arc<Mutex<Router>>, io: &Arc<Io>) {
    if !io.enabled {
        return;
    }
    let ports: Vec<(usize, String)> = match rt.lock() {
        Ok(r) => r.interfaces.iter().map(|p| (p.index, p.ifname.clone())).collect(),
        Err(_) => return,
    };
    for (idx, ifname) in ports {
        if io.has_port(idx) || io.is_warned(idx) {
            continue;
        }
        if ifindex(&ifname).is_none() {
            continue;
        }
        attach(rt, io, idx, &ifname);
    }
}

fn rx_loop(rt: Arc<Mutex<Router>>, io: Arc<Io>, port: usize, fd: RawFd, ifname: &str) {
    let mut buf = vec![0u8; 65_536];
    // Aligned control buffer for the PACKET_AUXDATA cmsg (VLAN tag).
    let mut control = [0 as libc::c_long; 16];
    let mut last_err_log: Option<Instant> = None;
    loop {
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: buf.len(),
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = std::mem::size_of_val(&control) as _;
        let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
        if n < 0 {
            let err = io::Error::last_os_error();
            match err.kind() {
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => continue,
                _ => {
                    // ENOBUFS (receive queue overflow, e.g. jumbo
                    // burst) and friends are transient: the kernel
                    // dropped frames, the socket is fine. Breaking
                    // here killed RX permanently while TX/control
                    // plane stayed healthy (EVPN lab Entry 5).
                    // Only a dead fd/interface is fatal, and then
                    // detach so attach_missing can re-attach.
                    let fatal = matches!(
                        err.raw_os_error(),
                        Some(libc::EBADF) | Some(libc::ENODEV) | Some(libc::EINVAL)
                    );
                    let now = Instant::now();
                    if last_err_log
                        .map(|t| now.duration_since(t) >= Duration::from_secs(60))
                        .unwrap_or(true)
                    {
                        last_err_log = Some(now);
                        if let Ok(mut r) = rt.lock() {
                            r.log_line(format!(
                                "dataplane: {} RX error: {}{}",
                                ifname,
                                err,
                                if fatal { " (detaching)" } else { " (continuing)" }
                            ));
                        }
                    }
                    if fatal {
                        io.detach(port);
                        break;
                    }
                    continue;
                }
            }
        }
        if n == 0 {
            continue;
        }
        let mut n = n as usize;
        // Re-insert the 802.1Q header stripped by the kernel.
        if n >= 14 && n + 4 <= buf.len() {
            if let Some((tpid, tci)) = aux_vlan(&msg) {
                buf.copy_within(12..n, 16);
                buf[12..14].copy_from_slice(&tpid.to_be_bytes());
                buf[14..16].copy_from_slice(&tci.to_be_bytes());
                n += 4;
            }
        }
        if let Ok(mut r) = rt.lock() {
            handle_frame(&mut r, &io, port, &buf[..n]);
        }
    }
    unsafe { libc::close(fd) };
}

/// Poll carrier state for every port; returns true if anything changed.
/// On a transition the connected routes are rebuilt.
pub fn poll_links(rt: &mut Router) -> bool {
    let mut changed = false;
    let now = Instant::now();
    for i in 0..rt.interfaces.len() {
        let up = iface_up(&rt.interfaces[i].ifname);
        if up != rt.interfaces[i].link_up {
            rt.interfaces[i].link_up = up;
            rt.interfaces[i].last_change = now;
            changed = true;
        }
        // Adopt the kernel MAC once the interface exists in /sys
        // (ports created before the link was wired carry a derived
        // MAC; dual ARP identity breaks transit kernel delivery —
        // EVPN lab Entry 4).
        if let Some(sys_mac) = crate::model::read_iface_mac(&rt.interfaces[i].ifname) {
            if rt.interfaces[i].mac != sys_mac {
                rt.interfaces[i].mac = sys_mac;
                changed = true;
            }
        }
    }
    if changed {
        rt.rebuild_connected();
    }
    changed
}


/// Bind/drain the UDP/4789 sink while VXLAN is enabled (see Io).
fn vxlan_sink_tick(rt: &mut Router, io: &Io) {
    if !io.enabled || io.capture {
        return;
    }
    let want = rt.features.is_enabled("vxlan") && rt.vxlan.source_ip.is_some();
    if let Ok(mut slot) = io.vxlan_sink.lock() {
        if want && slot.is_none() {
            match std::net::UdpSocket::bind(("0.0.0.0", crate::vxlan::VXLAN_PORT)) {
                Ok(sock) => {
                    let _ = sock.set_nonblocking(true);
                    *slot = Some(sock);
                    rt.log_line("vxlan: UDP 4789 sink bound (kernel ICMP-unreachable suppression)".to_string());
                }
                Err(e) => {
                    if let Ok(mut warned) = io.vxlan_sink_warned.lock() {
                        if !*warned {
                            *warned = true;
                            rt.log_line(format!("vxlan: cannot bind UDP 4789 sink: {e}"));
                        }
                    }
                }
            }
        }
        if !want {
            *slot = None;
        }
        if let Some(sock) = slot.as_ref() {
            let mut buf = [0u8; 65536];
            while sock.recv(&mut buf).is_ok() {}
        }
    }
}

/// Periodic dataplane work (1 s tick): ARP/ND expiry, protocol ticks,
/// LLDP/CDP advertisements, HA tick, syslog flush.
pub fn tick(rt: &mut Router, io: &Io, now: Instant) {
    arp::tick(rt, now);
    // MAC ageing before BGP so EVPN withdrawals go out this tick.
    crate::bridge::tick(rt, now);
    vxlan_sink_tick(rt, io);
    crate::ospf::tick(rt, io, now);
    crate::bgp::tick(rt, io, now);
    // Groups configured while their interface was down start when
    // the interface comes up (see `HaState::enable_up_groups`).
    {
        let mut out = Vec::new();
        rt.ha.enable_up_groups(&rt.interfaces, now, &mut out);
        crate::ha::HaState::send_out(io, &out);
    }
    rt.ha.tick_io(io, now);
    // VARP: sync virtual-address activation with real link state
    // (gratuitous ARP on activation). Previously never wired, so
    // VARP addresses stayed Inactive and ARP went unanswered.
    {
        let ups: Vec<(usize, bool)> = rt
            .interfaces
            .iter()
            .map(|i| (i.index, i.oper_up()))
            .collect();
        let mut out = Vec::new();
        for (idx, up) in ups {
            if rt.varp.interface(idx).is_some() {
                rt.varp.set_link_up(idx, up, &mut out);
                if up {
                    rt.varp.activate(idx, &mut out);
                }
            }
        }
        crate::ha::HaState::send_out(io, &out);
    }
    rt.nat.expire(now);
    // LLDP advertisements (IEEE 802.1AB): only when the feature is
    // enabled, on oper-up interfaces with LLDP transmit on.
    if rt.features.is_enabled("lldp") {
        let due = rt
            .last_lldp_tx
            .map(|t| now.duration_since(t) >= Duration::from_secs(rt.lldp.tx_interval as u64))
            .unwrap_or(true);
        if due {
            rt.last_lldp_tx = Some(now);
            let frames: Vec<(usize, Vec<u8>)> = rt
                .interfaces
                .iter()
                .filter(|i| i.oper_up() && i.lldp_tx)
                .map(|i| (i.index, encode_lldp(rt, i.index)))
                .collect();
            for (port, frame) in frames {
                io.send(port, &frame);
                if let Some(iface) = rt.interface_mut(port) {
                    iface.counters.tx_packets += 1;
                    iface.counters.tx_bytes += frame.len() as u64;
                }
            }
        }
    }
    // CDP advertisements (IOS-XE only, Cisco default 60 s).
    if rt.flavour == crate::flavour::Flavour::Iosxe && rt.features.is_enabled("cdp") {
        let due = rt
            .last_cdp_tx
            .map(|t| now.duration_since(t) >= Duration::from_secs(CDP_TX_INTERVAL_SECS))
            .unwrap_or(true);
        if due {
            rt.last_cdp_tx = Some(now);
            let frames: Vec<(usize, Vec<u8>)> = rt
                .interfaces
                .iter()
                .filter(|i| i.oper_up() && i.cdp_enabled)
                .map(|i| (i.index, encode_cdp(rt, i.index)))
                .collect();
            for (port, frame) in frames {
                io.send(port, &frame);
                if let Some(iface) = rt.interface_mut(port) {
                    iface.counters.tx_packets += 1;
                    iface.counters.tx_bytes += frame.len() as u64;
                }
            }
        }
    }
    // Expire stale LLDP/CDP neighbours.
    rt.lldp
        .neighbours
        .retain(|_, n| n.expires > now);
    rt.cdp
        .neighbours
        .retain(|_, n| n.expires > now);
    // Flush pending syslog lines to configured hosts.
    rt.syslog.flush();
    // SNMP traps (traps.rs): diff real state against the baseline,
    // sample real CPU, and send anything queued. Skipped while a
    // saved config is being loaded (`rt.loading`): the baseline
    // snapshot is taken by the caller after the load.
    if !rt.loading {
        crate::traps::sync_traps(rt, now);
        crate::traps::sample_cpu(rt, now);
        let _ = crate::traps::flush_traps(rt, now);
        crate::traps::poll_inform_acks(rt, now);
    }
    // Phase 2 protocol timers (OSPFv3/IS-IS/RIP/EIGRP/BFD/PIM/IGMP/
    // MSDP/LDP/DHCP/NTP/IP SLA/EEM/Kron/traceroute ...).
    crate::phase2_wire::tick_hook(rt, io, now);
    // IPsec: SAD expiry, IKE retransmission/DPD/rekey, and
    // traffic-triggered initiation (only when enabled).
    crate::ipsec::tick_ipsec(rt, io, now);
}

// ---------------------------------------------------------------------------
// LLDP / CDP codecs (real frames only)
// ---------------------------------------------------------------------------

/// Build the LLDPDU advertised on interface `port` (IEEE 802.1AB):
/// Chassis ID (system MAC), Port ID (CLI name), TTL, System Name,
/// System Description, System Capabilities (bridge).
pub fn encode_lldp(rt: &Router, port: usize) -> Vec<u8> {
    let Some(iface) = rt.interface(port) else {
        return Vec::new();
    };
    let mut du = Vec::with_capacity(128);
    let mut chassis = vec![4u8]; // MAC address subtype
    chassis.extend_from_slice(&rt.system_mac);
    write_lldp_tlv(&mut du, 1, &chassis);
    let mut port_id = vec![5u8]; // interface name subtype
    port_id.extend_from_slice(iface.name.as_bytes());
    write_lldp_tlv(&mut du, 2, &port_id);
    let ttl = (rt.lldp.tx_interval * rt.lldp.hold).to_be_bytes();
    write_lldp_tlv(&mut du, 3, &ttl);
    write_lldp_tlv(&mut du, 5, rt.hostname.as_bytes());
    write_lldp_tlv(
        &mut du,
        6,
        format!("Drones router {}", rt.flavour.model()).as_bytes(),
    );
    let mut caps = Vec::with_capacity(4);
    caps.extend_from_slice(&0x0004u16.to_be_bytes()); // bridge
    caps.extend_from_slice(&0x0004u16.to_be_bytes());
    write_lldp_tlv(&mut du, 7, &caps);
    write_lldp_tlv(&mut du, 0, &[]);
    crate::packet::pad(build_eth(MAC_LLDP, rt.system_mac, ETHERTYPE_LLDP, &du))
}

fn write_lldp_tlv(out: &mut Vec<u8>, typ: u8, value: &[u8]) {
    let value = &value[..value.len().min(511)];
    let header = (((typ as u16) & 0x7f) << 9) | value.len() as u16;
    out.extend_from_slice(&header.to_be_bytes());
    out.extend_from_slice(value);
}

/// Decode an LLDPDU payload into (chassis, port, ttl, system_name).
/// Unknown/organisational TLVs are ignored; the mandatory TLVs must
/// be present.
pub fn decode_lldp(payload: &[u8]) -> Option<(String, String, u16, Option<String>)> {
    let mut off = 0usize;
    let mut chassis: Option<Vec<u8>> = None;
    let mut chassis_subtype = 0u8;
    let mut port: Option<Vec<u8>> = None;
    let mut port_subtype = 0u8;
    let mut ttl: Option<u16> = None;
    let mut system_name = None;
    while off + 2 <= payload.len() {
        let header = u16::from_be_bytes([payload[off], payload[off + 1]]);
        let typ = (header >> 9) as u8;
        let len = (header & 0x01ff) as usize;
        off += 2;
        if off + len > payload.len() {
            return None;
        }
        let value = &payload[off..off + len];
        match typ {
            0 => break,
            1 if !value.is_empty() => {
                chassis_subtype = value[0];
                chassis = Some(value[1..].to_vec());
            }
            2 if !value.is_empty() => {
                port_subtype = value[0];
                port = Some(value[1..].to_vec());
            }
            3 if value.len() == 2 => ttl = Some(u16::from_be_bytes([value[0], value[1]])),
            5 => system_name = Some(String::from_utf8_lossy(value).to_string()),
            _ => {}
        }
        off += len;
    }
    let chassis = chassis?;
    let port = port?;
    let ttl = ttl?;
    let chassis_text = if chassis_subtype == 4 && chassis.len() == 6 {
        let mut m = [0u8; 6];
        m.copy_from_slice(&chassis);
        format_mac(m)
    } else {
        String::from_utf8_lossy(&chassis).to_string()
    };
    let port_text = if port_subtype == 3 && port.len() == 6 {
        let mut m = [0u8; 6];
        m.copy_from_slice(&port);
        format_mac(m)
    } else {
        String::from_utf8_lossy(&port).to_string()
    };
    Some((chassis_text, port_text, ttl, system_name))
}

/// Build the CDP packet advertised on interface `port` (Cisco CDP):
/// SNAP header + version/TTL/checksum + Device-ID, Addresses,
/// Port-ID, Capabilities, Version, Platform TLVs.
pub fn encode_cdp(rt: &Router, port: usize) -> Vec<u8> {
    let Some(iface) = rt.interface(port) else {
        return Vec::new();
    };
    let mut pkt = Vec::with_capacity(128);
    pkt.push(2); // CDP version 2
    pkt.push(CDP_TTL_SECS as u8); // TTL (seconds; 180 fits in a byte)
    pkt.extend_from_slice(&[0, 0]); // checksum, filled below
    let tlv = |pkt: &mut Vec<u8>, typ: u16, value: &[u8]| {
        pkt.extend_from_slice(&typ.to_be_bytes());
        pkt.extend_from_slice(&((value.len() + 4) as u16).to_be_bytes());
        pkt.extend_from_slice(value);
    };
    tlv(&mut pkt, 1, rt.hostname.as_bytes()); // Device-ID
    // Addresses TLV: count (4), then one address: type 1 (NLPID), len, protocol, address.
    let mut addrs = Vec::new();
    addrs.extend_from_slice(&1u32.to_be_bytes());
    if let Some((ip, _)) = iface.ipv4 {
        addrs.push(1); // address type: NLPID
        addrs.push(1); // protocol length
        addrs.push(0xcc); // NLPID for IPv4
        addrs.extend_from_slice(&4u16.to_be_bytes());
        addrs.extend_from_slice(&ip.to_be_bytes());
    }
    tlv(&mut pkt, 2, &addrs);
    tlv(&mut pkt, 3, iface.name.as_bytes()); // Port-ID
    tlv(&mut pkt, 4, &0x00000001u32.to_be_bytes()); // Capabilities: router
    tlv(&mut pkt, 5, format!("Drones {}", rt.flavour.model()).as_bytes()); // Version
    tlv(&mut pkt, 6, rt.flavour.model().as_bytes()); // Platform
    let csum = crate::ip_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    // SNAP header: AA AA 03, OUI 00:00:0C, PID 0x2000.
    let mut payload = vec![0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x00];
    payload.extend_from_slice(&pkt);
    // CDP frames carry an 802.3 length field, not an EtherType.
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.extend_from_slice(&MAC_CDP);
    frame.extend_from_slice(&rt.system_mac);
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(&payload);
    crate::packet::pad(frame)
}

/// Decode a CDP packet payload (after the SNAP header) into
/// (device-id, port-id, platform, ttl). Returns `None` for a
/// malformed packet.
pub fn decode_cdp(payload: &[u8]) -> Option<(String, String, Option<String>, u16)> {
    if payload.len() < 4 {
        return None;
    }
    let ttl = payload[1] as u16;
    let mut off = 4usize;
    let mut device_id = None;
    let mut port_id = None;
    let mut platform = None;
    while off + 4 <= payload.len() {
        let typ = u16::from_be_bytes([payload[off], payload[off + 1]]);
        let len = u16::from_be_bytes([payload[off + 2], payload[off + 3]]) as usize;
        if len < 4 || off + len > payload.len() {
            return None;
        }
        let value = &payload[off + 4..off + len];
        match typ {
            1 => device_id = Some(String::from_utf8_lossy(value).to_string()),
            3 => port_id = Some(String::from_utf8_lossy(value).to_string()),
            6 => platform = Some(String::from_utf8_lossy(value).to_string()),
            _ => {}
        }
        off += len;
    }
    Some((
        device_id?,
        port_id?,
        platform,
        ttl,
    ))
}

// ---------------------------------------------------------------------------
// Frame dispatch (DESIGN.md §6)
// ---------------------------------------------------------------------------

fn drop(rt: &mut Router, port: usize) {
    rt.counters.dropped += 1;
    if let Some(iface) = rt.interface_mut(port) {
        iface.counters.drops += 1;
    }
}

/// Build a UDP packet (IPv4 header + UDP header + payload) with real
/// checksums. Used for locally generated replies (SNMP responses).
pub fn build_ipv4_udp(src: u32, dst: u32, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut udp = Vec::with_capacity(8 + payload.len());
    udp.extend_from_slice(&sport.to_be_bytes());
    udp.extend_from_slice(&dport.to_be_bytes());
    udp.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]); // checksum, filled below
    udp.extend_from_slice(payload);
    let csum = crate::transport_checksum(src, dst, PROTO_UDP, &udp);
    udp[6..8].copy_from_slice(&csum.to_be_bytes());
    crate::packet::build_ipv4(src, dst, PROTO_UDP, 64, &udp, 0)
}

/// Handle one received frame on `port` (index starts at 1).
pub fn handle_frame(rt: &mut Router, io: &Io, port: usize, data: &[u8]) {
    handle_frame_with_bypass(rt, io, port, data, false)
}

/// Frame dispatch with an IPsec SPD-bypass flag: when `true` the
/// frame's IPv4 packet skips SPD protection on egress (used only
/// for packets `decrypt_ingress` just delivered — without it the
/// inner packet would match the same `Protect` policy again and
/// be ESP-wrapped a second time).
pub fn handle_frame_with_bypass(
    rt: &mut Router,
    io: &Io,
    port: usize,
    data: &[u8],
    bypass_spd: bool,
) {
    // 1. rx counter++, parse_eth else rx_errors++ and return.
    let Some(eth) = parse_eth(data) else {
        if let Some(iface) = rt.interface_mut(port) {
            iface.counters.rx_errors += 1;
        }
        rt.counters.rx_errors += 1;
        rt.counters.dropped += 1;
        return;
    };
    // 2. If port not oper_up -> drop counter, return.
    let Some(iface) = rt.interface(port) else {
        rt.counters.dropped += 1;
        return;
    };
    if !iface.oper_up() {
        drop(rt, port);
        return;
    }
    if let Some(iface) = rt.interface_mut(port) {
        iface.counters.rx_packets += 1;
        iface.counters.rx_bytes += data.len() as u64;
    }
    rt.counters.rx_packets += 1;

    // 2b. L2 bridging on access ports (IEEE 802.1Q): learn, forward,
    // flood, VXLAN-encapsulate. Link-local control and frames
    // addressed to this router fall through to the L3 stack.
    if crate::bridge::on_frame(rt, io, port, data, &eth) {
        return;
    }

    // 3. ARP (ethertype 0x0806).
    if eth.ethertype == ETHERTYPE_ARP {
        if !rt.features.is_enabled("arp") {
            drop(rt, port);
            return;
        }
        let Some(arp_pkt) = parse_arp(eth.payload) else {
            drop(rt, port);
            return;
        };
        // Phase 2 frame hook FIRST (DAI): it returns true only when
        // it consumed the frame (an ARP that fails DAI validation
        // against the snooping binding DB); a passing ARP returns
        // false and falls through to `arp::on_frame` below. The
        // hook is also called at step 8 for non-IP frames, so an
        // ARP frame reaches it exactly once (here, never step 8).
        if crate::phase2_wire::frame_hook(rt, io, port, &eth) {
            return;
        }
        arp::on_frame(rt, io, port, &eth, &arp_pkt);
        return;
    }

    // 4. LLDP multicast 01:80:C2:00:00:0E ethertype 0x88CC.
    if eth.dst == MAC_LLDP && eth.ethertype == ETHERTYPE_LLDP {
        if !rt.features.is_enabled("lldp") {
            drop(rt, port);
            return;
        }
        let rx = rt.interface(port).map(|i| i.lldp_rx).unwrap_or(false);
        if !rx {
            drop(rt, port);
            return;
        }
        let now = Instant::now();
        if let Some((chassis, port_id, ttl, system_name)) = decode_lldp(eth.payload) {
            if ttl == 0 {
                rt.lldp.neighbours.retain(|(p, c), _| !(*p == port && *c == chassis));
            } else {
                rt.lldp.neighbours.insert(
                    (port, chassis.clone()),
                    crate::model::LldpNeighbour {
                        chassis_id: chassis,
                        port_id,
                        ttl,
                        expires: now + Duration::from_secs(ttl as u64),
                        if_index: port,
                        system_name,
                    },
                );
            }
        } else {
            drop(rt, port);
        }
        return;
    }

    // 5. CDP multicast 01:00:0C:CC:CC:CC SNAP PID 0x2000 (IOS-XE only).
    if eth.dst == MAC_CDP {
        if rt.flavour != crate::flavour::Flavour::Iosxe || !rt.features.is_enabled("cdp") {
            drop(rt, port);
            return;
        }
        let rx = rt.interface(port).map(|i| i.cdp_enabled).unwrap_or(false);
        if !rx {
            drop(rt, port);
            return;
        }
        let payload = eth.payload;
        let is_cdp = payload.len() >= 8
            && payload[0..3] == [0xaa, 0xaa, 0x03]
            && payload[3..6] == [0x00, 0x00, 0x0c]
            && u16::from_be_bytes([payload[6], payload[7]]) == 0x2000;
        if !is_cdp {
            drop(rt, port);
            return;
        }
        let now = Instant::now();
        if let Some((device_id, port_id, platform, ttl)) = decode_cdp(&payload[8..]) {
            rt.cdp.neighbours.insert(
                (port, device_id.clone()),
                crate::model::CdpNeighbour {
                    device_id,
                    port_id,
                    platform,
                    expires: now + Duration::from_secs(ttl as u64),
                    if_index: port,
                },
            );
        } else {
            drop(rt, port);
        }
        return;
    }

    // 6. IPv4 (0x0800).
    if eth.ethertype == ETHERTYPE_IPV4 {
        handle_ipv4_with_bypass(rt, io, port, &eth, bypass_spd);
        return;
    }

    // 7. IPv6 (0x86DD).
    if eth.ethertype == ETHERTYPE_IPV6 {
        handle_ipv6(rt, io, port, &eth);
        return;
    }

    // 8. Phase 2 non-IP protocols (IS-IS LLC multicast).
    if crate::phase2_wire::frame_hook(rt, io, port, &eth) {
        return;
    }

    // 9. Anything else: drop counter, return.
    drop(rt, port);
}

/// IPv4 dispatch (DESIGN.md §6 step 6), with an IPsec
/// SPD-bypass flag (see [`handle_frame_with_bypass`]).
fn handle_ipv4_with_bypass(
    rt: &mut Router,
    io: &Io,
    port: usize,
    eth: &EthFrame,
    bypass_spd: bool,
) {
    let Some(ip) = parse_ipv4(eth.payload) else {
        drop(rt, port);
        return;
    };
    let now = Instant::now();
    // CoPP first: control-plane traffic (including unicast OSPF
    // to one of our addresses) is policed before any protocol
    // dispatch. Multicast OSPF is not locally-destined and is
    // never policed here.
    if crate::phase2_wire::copp_check(rt, io, &ip) {
        return;
    }
    // ESP (proto 50) — IPsec ingress, before any other dispatch.
    if ip.proto == crate::esp::IP_PROTO_ESP {
        if rt.features.is_enabled("ipsec") {
            handle_esp_packet(rt, io, port, &eth.payload[..ip.total_len as usize]);
        } else {
            drop(rt, port);
        }
        return;
    }
    // OSPF multicast + proto 89. Unicast OSPF (DBD/LSR/LSU/LSAck, RFC
    // 2328 §10) is addressed to the neighbour, so it must be delivered
    // too when the destination is one of ours — protocol-worker fix;
    // the multicast-only form dropped every unicast OSPF packet into
    // local delivery (ICMP port-unreachable) and no adjacency could
    // ever complete.
    if ip.proto == PROTO_OSPF
        && (ip.dst == OSPF_ALL_SPF_ROUTERS
            || ip.dst == OSPF_ALL_D_ROUTERS
            || rt.is_our_ipv4(ip.dst).is_some())
    {
        if rt.features.is_enabled("ospf") && rt.ospf.enabled {
            crate::ospf::on_packet(rt, io, port, ip.src, ip.payload);
        } else {
            drop(rt, port);
        }
        return;
    }
    // Phase 2 IPv4 protocols (EIGRP/RIP/BFD/LDP/GRE/VXLAN/PIM/IGMP/
    // DHCP server/MSDP ...): consumed packets return early.
    if crate::phase2_wire::ipv4_hook(rt, io, port, &ip) {
        return;
    }
    // TCP dst port 179 addressed to us: the kernel TCP stack
    // delivers to the BGP listener; do not count, just return.
    // Transit BGP (loopback-to-loopback eBGP across this router,
    // e.g. EVPN VTEP sessions) must fall through to forwarding —
    // swallowing it made such sessions impossible (lab
    // CAPTURE-LOG Entry 3).
    if ip.proto == PROTO_TCP && ip.payload.len() >= 4 {
        let dport = u16::from_be_bytes([ip.payload[2], ip.payload[3]]);
        if dport == crate::bgp::BGP_PORT && rt.is_our_ipv4(ip.dst).is_some() {
            return;
        }
    }
    // UDP dispatch: SNMP (161/162), DHCP (67/68), HSRP (1985).
    if ip.proto == PROTO_UDP && ip.payload.len() >= 8 {
        let dport = u16::from_be_bytes([ip.payload[2], ip.payload[3]]);
        let sport = u16::from_be_bytes([ip.payload[0], ip.payload[1]]);
        let udp_payload = &ip.payload[8..];
        match dport {
            161 | 162 => {
                handle_snmp(rt, io, port, eth, &ip, sport, udp_payload);
                return;
            }
            67 | 68 => {
                handle_dhcp(rt, io, port, &ip, udp_payload);
                return;
            }
            1985 => {
                handle_ha(rt, io, port, ip.src, PROTO_UDP, dport, udp_payload, now);
                return;
            }
            500 | 4500 => {
                // IKEv2 (RFC 7296) / NAT-T (RFC 7296 §2.23). The
                // packet must be addressed to us (local delivery
                // is checked by the caller only for other protos);
                // IKE for a transit destination is not ours to
                // answer, so it falls through to forwarding below.
                if rt.is_our_ipv4(ip.dst).is_some() {
                    crate::ipsec::handle_ike_udp(
                        rt,
                        io,
                        ip.src,
                        sport,
                        ip.dst,
                        dport,
                        udp_payload,
                    );
                    return;
                }
            }
            _ => {}
        }
    }
    // VRRP (proto 112).
    if ip.proto == PROTO_VRRP {
        handle_ha(rt, io, port, ip.src, PROTO_VRRP, 0, ip.payload, now);
        return;
    }
    // Local delivery: dst is one of ours (or broadcast/limited).
    let is_local = rt.is_our_ipv4(ip.dst).is_some() || rt.is_broadcast_ipv4(ip.dst);
    if is_local {
        handle_local_ipv4(rt, io, port, eth, &ip);
        return;
    }
    // Transit: forward.
    forward::route_packet_with_bypass(rt, io, port, eth, &ip, bypass_spd);
}

/// Handle one received outer IPv4 packet carrying ESP
/// (RFC 4303): decrypt via the SAD and re-inject the inner
/// packet as a received frame (same pattern as
/// `wire_w4::reinject_ipv4`: src MAC from the ARP table for the
/// outer sender, dst MAC ours), with SPD bypass so the inner
/// packet is not double-wrapped. Drops (unknown SPI, bad ICV,
/// replay, expired SA, policy) are counted in
/// `rt.ipsec.counters`, never answered with ICMP.
pub fn handle_esp_packet(rt: &mut Router, io: &Io, port: usize, ip_bytes: &[u8]) {
    match crate::ipsec_dp::decrypt_ingress(ip_bytes, &mut rt.ipsec.sad, &mut rt.ipsec.counters) {
        crate::ipsec_dp::IngressDecision::Deliver(inner) => {
            let Some(ip) = parse_ipv4(ip_bytes) else {
                drop(rt, port);
                return;
            };
            let our_mac = rt.interface(port).map(|i| i.mac).unwrap_or(rt.system_mac);
            let src_mac = crate::arp::lookup(rt, ip.src).unwrap_or(our_mac);
            let frame = build_eth(our_mac, src_mac, ETHERTYPE_IPV4, &inner);
            handle_frame_with_bypass(rt, io, port, &frame, true);
        }
        crate::ipsec_dp::IngressDecision::Drop(_) => {
            drop(rt, port);
        }
    }
}

/// Local IPv4 delivery: ICMP echo reply, SNMP, else port-unreachable.
fn handle_local_ipv4(
    rt: &mut Router,
    io: &Io,
    port: usize,
    eth: &EthFrame,
    ip: &crate::packet::Ipv4Packet,
) {
    // ICMP echo request -> real echo reply (unicast to us only;
    // broadcast echo is dropped without a reply).
    if ip.proto == PROTO_ICMP
        && ip.payload.len() >= 8
        && ip.payload[0] == icmp::ICMP_ECHO_REQUEST
        && rt.is_our_ipv4(ip.dst).is_some()
    {
        if !rt.features.is_enabled("icmp") {
            drop(rt, port);
            return;
        }
        let total = ip.total_len as usize;
        if let Some(reply) = icmp::build_echo_reply(&eth.payload[..total.min(eth.payload.len())]) {
            let (if_index, our_mac, _) = rt.is_our_ipv4(ip.dst).unwrap();
            let _ = if_index;
            send_local_ipv4(rt, io, port, eth, our_mac, &reply);
        }
        return;
    }
    // UDP 161 to us is handled in handle_ipv4's UDP dispatch; a UDP
    // packet that reaches here is not SNMP (wrong port) — fall through
    // to port-unreachable.
    if rt.features.is_enabled("icmp") {
        let total = ip.total_len as usize;
        let Some((src_ip, src_mac)) = rt
            .interface(port)
            .and_then(|i| i.ipv4.map(|(ip, _)| (ip, i.mac)))
            .or_else(|| rt.own_ipv4s().into_iter().next().map(|(ip, _, mac, _)| (ip, mac)))
        else {
            drop(rt, port);
            return;
        };
        let pkt = icmp::build_unreachable(
            src_ip,
            ip.src,
            icmp::ICMP_PORT_UNREACHABLE,
            &eth.payload[..total.min(eth.payload.len())],
        );
        send_local_ipv4(rt, io, port, eth, src_mac, &pkt);
        return;
    }
    drop(rt, port);
}

/// Send a locally generated IPv4 packet (ICMP echo reply,
/// port-unreachable, SNMP reply) to its sender, honouring the
/// IPsec SPD exactly as transit traffic is honoured:
///
/// - `ipsec` on and an SPD policy matches the packet:
///   `Protect` ESP-encrypts it (the outer packet is forwarded
///   through the normal forwarding plane) and `Discard` drops
///   it — a reply to a protected peer never crosses the link
///   in cleartext.
/// - Otherwise (IPsec off, or no policy matches) the
///   long-standing direct-send behaviour is kept: out the
///   ingress port to the sender's MAC, with no RIB/ARP lookup.
///   That is what lets a router answer a host it has no route
///   to (MPLS/VXLAN/SRv6 decap tests depend on it); routing
///   these replies through the RIB instead would be a behaviour
///   change far outside the IPsec merge.
fn send_local_ipv4(
    rt: &mut Router,
    io: &Io,
    port: usize,
    eth: &EthFrame,
    src_mac: [u8; 6],
    pkt: &[u8],
) {
    if rt.features.is_enabled("ipsec") {
        if let Some(info) = crate::spd::PacketInfo::from_ipv4_packet(pkt) {
            if rt.ipsec.spd.lookup(&info).is_some() {
                match crate::ipsec_dp::encrypt_egress(
                    pkt,
                    "",
                    &mut rt.ipsec.sad,
                    &rt.ipsec.spd,
                    &mut rt.ipsec.counters,
                ) {
                    crate::ipsec_dp::EgressDecision::Transmit(outer) => {
                        let vrf = rt
                            .interface(port)
                            .map(|i| i.vrf.clone())
                            .unwrap_or_else(|| "default".to_string());
                        let _ =
                            forward::forward_ipv4_bytes(rt, io, 0, &outer, &vrf, None);
                        return;
                    }
                    crate::ipsec_dp::EgressDecision::PassThrough(_) => {}
                    crate::ipsec_dp::EgressDecision::Drop(_) => {
                        drop(rt, port);
                        return;
                    }
                }
            }
        }
    }
    let frame = build_tagged(eth.src, src_mac, eth.vlan, ETHERTYPE_IPV4, pkt);
    io.send(port, &frame);
    if let Some(iface) = rt.interface_mut(port) {
        iface.counters.tx_packets += 1;
        iface.counters.tx_bytes += frame.len() as u64;
    }
    rt.counters.tx_packets += 1;
}

/// SNMP datagram handling: build the real MIB from router state and
/// answer via the v2c agent (only when the `snmp` feature is enabled
/// and a community is configured).
fn handle_snmp(
    rt: &mut Router,
    io: &Io,
    port: usize,
    eth: &EthFrame,
    ip: &crate::packet::Ipv4Packet,
    sport: u16,
    udp_payload: &[u8],
) {
    if !rt.features.is_enabled("snmp") || !rt.snmp.enabled() {
        drop(rt, port);
        return;
    }
    let uptime_cs = rt.started.elapsed().as_millis() as u32 / 10;
    let mib = crate::snmp::mib_from_router(rt, uptime_cs);
    let resp = rt.snmp.handle_datagram(udp_payload, &mib);
    let Some(resp) = resp else {
        // No response (bad community/version, SET, v3, malformed) —
        // counted by the agent, not an error here.
        return;
    };
    // Reply: UDP 161 -> sender's port, IP src = our address on the
    // ingress interface (else the packet's destination).
    let src_ip = rt
        .interface(port)
        .and_then(|i| i.ipv4.map(|(ip, _)| ip))
        .unwrap_or(ip.dst);
    let src_mac = rt
        .interface(port)
        .map(|i| i.mac)
        .unwrap_or(rt.system_mac);
    let udp = build_ipv4_udp(src_ip, ip.src, 161, sport, &resp);
    // SPD-aware like every other locally generated reply (see
    // `send_local_ipv4`): an SNMP answer to a protected peer is
    // ESP-encrypted, never cleartext.
    send_local_ipv4(rt, io, port, eth, src_mac, &udp);
}

/// DHCP relay handling: requests are relayed to servers (forwarded
/// via the RIB as locally generated packets); replies are sent out
/// the recorded ingress interface as an Ethernet broadcast (the
/// services worker's reply packet is addressed to the relay's own
/// giaddr on the client subnet — see the core report).
fn handle_dhcp(rt: &mut Router, io: &Io, port: usize, ip: &crate::packet::Ipv4Packet, udp_payload: &[u8]) {
    if !rt.features.is_enabled("dhcp-relay") {
        drop(rt, port);
        return;
    }
    let now = Instant::now();
    let ingress_ip = rt
        .interface(port)
        .and_then(|i| i.ipv4.map(|(ip, _)| ip))
        .unwrap_or(0);
    let vrf = rt
        .interface(port)
        .map(|i| i.vrf.clone())
        .unwrap_or_else(|| "default".to_string());
    let (requests, replies) = rt.dhcp.on_packet(port, ip.src, ingress_ip, udp_payload, now);
    for (_server, pkt) in requests {
        // Locally generated: in_port 0 (no ingress ACL/NAT/ICMP).
        let _ = forward::forward_ipv4_bytes(rt, io, 0, &pkt, &vrf, None);
    }
    for (out_port, pkt) in replies {
        let Some(iface) = rt.interface(out_port) else {
            continue;
        };
        let src_mac = iface.mac;
        let frame = build_eth(MAC_BROADCAST, src_mac, ETHERTYPE_IPV4, &pkt);
        io.send(out_port, &frame);
        if let Some(iface) = rt.interface_mut(out_port) {
            iface.counters.tx_packets += 1;
            iface.counters.tx_bytes += frame.len() as u64;
        }
        rt.counters.tx_packets += 1;
    }
}

/// HA handling: HSRP (UDP 1985) / VRRP (proto 112) via the real HA
/// state machine; outbound advertisements / gratuitous ARPs are sent
/// through `Io` by the `send_out` adapter.
//
// Eight parameters because the dispatch site already has every piece
// of the packet context; grouping them would only add a wrapper type
// for this one call.
#[allow(clippy::too_many_arguments)]
fn handle_ha(
    rt: &mut Router,
    io: &Io,
    port: usize,
    src_ip: u32,
    proto: u8,
    dport: u16,
    payload: &[u8],
    now: Instant,
) {
    if !(rt.features.is_enabled("hsrp") || rt.features.is_enabled("vrrp")) {
        drop(rt, port);
        return;
    }
    let mut out = Vec::new();
    let handled = rt.ha.on_packet(port, src_ip, proto, dport, payload, now, &mut out);
    crate::ha::HaState::send_out(io, &out);
    if !handled {
        drop(rt, port);
    }
}

/// IPv6 dispatch (DESIGN.md §6 step 7).
fn handle_ipv6(rt: &mut Router, io: &Io, port: usize, eth: &EthFrame) {
    let Some(ip) = parse_ipv6(eth.payload) else {
        drop(rt, port);
        return;
    };
    // ICMPv6 ND: NS/NA/RS/RA.
    if ip.next_header == PROTO_ICMPV6 && !ip.payload.is_empty() {
        match ip.payload[0] {
            ICMPV6_NS | ICMPV6_NA | ICMPV6_RS | ICMPV6_RA => {
                if !rt.features.is_enabled("nd") {
                    drop(rt, port);
                    return;
                }
                arp::nd_on_frame(rt, io, port, ip.src, ip.payload);
                return;
            }
            crate::packet::ICMPV6_ECHO_REQUEST if rt.is_our_ipv6(ip.dst) => {
                if !rt.features.is_enabled("icmp") {
                    drop(rt, port);
                    return;
                }
                let total = 40 + ip.payload.len();
                if let Some(reply) =
                    icmp::build_echo_reply_v6(&eth.payload[..total.min(eth.payload.len())])
                {
                    let src_mac = rt
                        .interface(port)
                        .map(|i| i.mac)
                        .unwrap_or(rt.system_mac);
                    let frame = build_tagged(eth.src, src_mac, eth.vlan, ETHERTYPE_IPV6, &reply);
                    io.send(port, &frame);
                    if let Some(iface) = rt.interface_mut(port) {
                        iface.counters.tx_packets += 1;
                        iface.counters.tx_bytes += frame.len() as u64;
                    }
                    rt.counters.tx_packets += 1;
                }
                return;
            }
            _ => {}
        }
    }
    // Phase 2 IPv6 protocols (OSPFv3/RIPng/PIM/MLD/DHCPv6 ...).
    if crate::phase2_wire::ipv6_hook(rt, io, port, &ip) {
        return;
    }
    // Local delivery (non-ND ICMPv6 to us): port-unreachable is not
    // generated for ND-adjacent traffic; drop with a counter.
    if rt.is_our_ipv6(ip.dst) {
        drop(rt, port);
        return;
    }
    // Transit: forward via the IPv6 FIB.
    forward::route_packet_v6(rt, io, port, eth, &ip);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flavour::Flavour;
    use crate::packet::{
        build_arp_request, build_ipv4, parse_ip, ETHERTYPE_ARP, PROTO_ICMP,
    };

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    fn test_router() -> Router {
        let mut rt = Router::with_test_ports(Flavour::Eos, 2);
        rt.features.enable_with_deps("ipv4-routing").unwrap();
        rt.features.enable_with_deps("icmp").unwrap();
        rt.features.enable_with_deps("arp").unwrap();
        rt.interfaces[0].ipv4 = Some((ip("10.0.0.1"), 30));
        rt.interfaces[1].ipv4 = Some((ip("10.0.1.1"), 30));
        rt.rebuild_connected();
        rt
    }

    #[test]
    fn icmp_echo_reply_is_real() {
        let io = Io::capture();
        let mut rt = test_router();
        let host_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
        let mut echo = vec![8u8, 0, 0, 0, 0, 1, 0, 1];
        echo.extend_from_slice(b"hello");
        let c = crate::ip_checksum(&echo);
        echo[2..4].copy_from_slice(&c.to_be_bytes());
        let req = build_ipv4(ip("10.0.0.2"), ip("10.0.0.1"), PROTO_ICMP, 64, &echo, 1);
        let frame = build_eth(rt.interfaces[0].mac, host_mac, ETHERTYPE_IPV4, &req);
        handle_frame(&mut rt, &io, 1, &frame);
        let cap = io.take_captured();
        assert_eq!(cap.len(), 1);
        assert_eq!(cap[0].0, 1);
        let f = parse_eth(&cap[0].1).unwrap();
        assert_eq!(f.dst, host_mac);
        let rep = parse_ipv4(f.payload).unwrap();
        assert_eq!(rep.src, ip("10.0.0.1"));
        assert_eq!(rep.dst, ip("10.0.0.2"));
        assert_eq!(rep.payload[0], 0); // echo reply
        assert_eq!(&rep.payload[8..], b"hello");
    }

    #[test]
    fn port_down_drops_and_unknown_ethertype_drops() {
        let io = Io::capture();
        let mut rt = test_router();
        rt.interfaces[0].admin_up = false;
        let host_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
        let req = build_ipv4(ip("10.0.0.2"), ip("10.0.0.1"), PROTO_ICMP, 64, &[8, 0, 0, 0, 0, 0, 0, 0], 1);
        let frame = build_eth(rt.interfaces[0].mac, host_mac, ETHERTYPE_IPV4, &req);
        handle_frame(&mut rt, &io, 1, &frame);
        assert!(io.take_captured().is_empty());
        assert_eq!(rt.counters.dropped, 1);

        rt.interfaces[0].admin_up = true;
        let weird = build_eth(host_mac, host_mac, 0x1234, &[0; 20]);
        handle_frame(&mut rt, &io, 1, &weird);
        assert!(io.take_captured().is_empty());
        assert_eq!(rt.counters.dropped, 2);
    }

    #[test]
    fn arp_disabled_drops_arp() {
        let io = Io::capture();
        let mut rt = test_router();
        rt.features.disable_with_dependents("arp").unwrap();
        let host_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
        let req = build_arp_request(host_mac, ip("10.0.0.2"), ip("10.0.0.1"));
        let frame = build_eth(MAC_BROADCAST, host_mac, ETHERTYPE_ARP, &req);
        handle_frame(&mut rt, &io, 1, &frame);
        assert!(io.take_captured().is_empty());
        assert!(rt.arp.lookup(ip("10.0.0.2"), Instant::now()).is_none());
    }

    #[test]
    fn lldp_neighbour_recorded_from_real_frame_only() {
        let io = Io::capture();
        let mut rt = test_router();
        rt.features.enable_with_deps("lldp").unwrap();
        rt.interfaces[0].lldp_rx = true;
        // A peer router advertises itself.
        let mut peer = Router::with_test_ports(Flavour::Eos, 1);
        peer.hostname = "peer".to_string();
        let frame = encode_lldp(&peer, 1);
        handle_frame(&mut rt, &io, 1, &frame);
        assert!(io.take_captured().is_empty(), "LLDP must not be flooded");
        assert_eq!(rt.lldp.neighbours.len(), 1);
        let n = rt.lldp.neighbours.values().next().unwrap();
        assert_eq!(n.system_name.as_deref(), Some("peer"));
        assert_eq!(n.chassis_id, format_mac(peer.system_mac));
        // ... and expires.
        tick(&mut rt, &io, Instant::now() + Duration::from_secs(1000));
        assert!(rt.lldp.neighbours.is_empty());
    }

    #[test]
    fn lldp_tick_sends_advertisements() {
        let io = Io::capture();
        let mut rt = test_router();
        rt.features.enable_with_deps("lldp").unwrap();
        rt.interfaces[0].lldp_tx = true;
        rt.interfaces[1].lldp_tx = true;
        tick(&mut rt, &io, Instant::now());
        let cap = io.take_captured();
        assert_eq!(cap.len(), 2);
        for (_, f) in &cap {
            let p = parse_eth(f).unwrap();
            assert_eq!(p.dst, MAC_LLDP);
            assert_eq!(p.ethertype, ETHERTYPE_LLDP);
        }
        // Second tick within the interval sends nothing.
        tick(&mut rt, &io, Instant::now());
        assert!(io.take_captured().is_empty());
    }

    #[test]
    fn cdp_neighbour_recorded_on_iosxe_only() {
        let io = Io::capture();
        let mut rt = Router::with_test_ports(Flavour::Iosxe, 1);
        rt.features.enable_with_deps("cdp").unwrap();
        rt.interfaces[0].cdp_enabled = true;
        rt.interfaces[0].admin_up = true; // IOS-XE interfaces default down
        rt.interfaces[0].ipv4 = Some((ip("10.0.0.1"), 30));
        let frame = encode_cdp(&rt, 1);
        handle_frame(&mut rt, &io, 1, &frame);
        assert_eq!(rt.cdp.neighbours.len(), 1);
        let n = rt.cdp.neighbours.values().next().unwrap();
        assert_eq!(n.device_id, "Router");
        assert_eq!(n.platform.as_deref(), Some("DRN-9300"));

        // EOS drops CDP even with the feature flag forced on.
        let mut eos = Router::with_test_ports(Flavour::Eos, 1);
        eos.features.extra.insert("cdp".to_string(), true);
        handle_frame(&mut eos, &io, 1, &frame);
        assert!(eos.cdp.neighbours.is_empty());
    }

    #[test]
    fn tcp_179_is_ignored_not_counted() {
        let io = Io::capture();
        let mut rt = test_router();
        let host_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
        // TCP SYN to port 179: 20-byte TCP header, dst port 179.
        let mut tcp = vec![0u8; 20];
        tcp[2..4].copy_from_slice(&179u16.to_be_bytes());
        let pkt = build_ipv4(ip("10.0.0.2"), ip("10.0.0.1"), PROTO_TCP, 64, &tcp, 1);
        let frame = build_eth(rt.interfaces[0].mac, host_mac, ETHERTYPE_IPV4, &pkt);
        let before = rt.counters.dropped;
        handle_frame(&mut rt, &io, 1, &frame);
        assert!(io.take_captured().is_empty());
        assert_eq!(rt.counters.dropped, before);
    }

    #[test]
    fn transit_tcp_179_is_forwarded_not_swallowed() {
        // Regression (EVPN lab Entry 3): loopback-to-loopback eBGP
        // across a transit router was swallowed by the dst-port-179
        // early return, which did not check whether the packet was
        // addressed to us. Transit BGP must be forwarded.
        let io = Io::capture();
        let mut rt = test_router();
        let host_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
        let nh_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
        rt.arp.learn(ip("10.0.1.2"), nh_mac, 2, Instant::now());
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&49152u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&179u16.to_be_bytes());
        tcp[13] = 0x02; // SYN
        // 10.0.0.2 -> 10.0.1.2:179, transit via port 2's subnet.
        let pkt = build_ipv4(ip("10.0.0.2"), ip("10.0.1.2"), PROTO_TCP, 64, &tcp, 1);
        let frame = build_eth(rt.interfaces[0].mac, host_mac, ETHERTYPE_IPV4, &pkt);
        handle_frame(&mut rt, &io, 1, &frame);
        let cap = io.take_captured();
        assert_eq!(cap.len(), 1, "transit SYN must be forwarded");
        assert_eq!(cap[0].0, 2);
        let f = parse_eth(&cap[0].1).unwrap();
        assert_eq!(f.dst, nh_mac);
        let out = parse_ipv4(f.payload).unwrap();
        assert_eq!(out.src, ip("10.0.0.2"));
        assert_eq!(out.dst, ip("10.0.1.2"));
        assert_eq!(out.ttl, 63);
    }

    #[test]
    fn dhcp_relay_forwards_request_via_rib() {
        let io = Io::capture();
        let mut rt = test_router();
        rt.features.enable_with_deps("dhcp-relay").unwrap();
        // Relay server 10.0.1.2 is on port 2's subnet (connected).
        rt.dhcp.add_relay_server(1, ip("10.0.1.2"));
        let nh_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
        rt.arp.learn(ip("10.0.1.2"), nh_mac, 2, Instant::now());
        // Real DHCPDISCOVER from a client (broadcast).
        let discover = crate::dhcp::build_discover(0x12345678, [0x02, 0, 0, 0, 0, 0x0a]);
        let host_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
        let udp = build_ipv4_udp(ip("0.0.0.0"), ip("255.255.255.255"), 68, 67, &discover);
        let frame = build_eth(MAC_BROADCAST, host_mac, ETHERTYPE_IPV4, &udp);
        handle_frame(&mut rt, &io, 1, &frame);
        let cap = io.take_captured();
        // Relayed unicast to the server on port 2.
        assert_eq!(cap.len(), 1);
        assert_eq!(cap[0].0, 2);
        let f = parse_eth(&cap[0].1).unwrap();
        assert_eq!(f.dst, nh_mac);
        let out = parse_ipv4(f.payload).unwrap();
        assert_eq!(out.dst, ip("10.0.1.2"));
        assert_eq!(out.src, ip("10.0.0.1")); // giaddr = ingress IP
        assert_eq!(rt.dhcp.relayed_requests, 1);
    }
}
