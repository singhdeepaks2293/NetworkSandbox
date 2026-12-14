//! Real router core library (DESIGN.md).
//!
//! Module owners: core worker owns `lib` (this file, `run()`),
//! `flavour`, `features`, `model`, `packet`, `md5`, `dataplane`,
//! `forward`, `arp`, `icmp`, `config` (minimal scaffold) and `show`
//! (minimal scaffold); services worker owns `nat`, `acl`, `qos`,
//! `ha`, `dhcp`, `snmp`, `syslog`; protocol worker owns `ospf`,
//! `bgp`; CLI worker owns `cli`.
//!
//! The daemon (`run()`, DESIGN.md §11) mirrors `switch/src/main.rs`:
//! subcommands `daemon` (default) / `cli` / `version` / `help`,
//! `Arc<Mutex<Router>>` + `Io`, a 1 s tick thread (link poll every
//! 2 s, autosave when dirty every 2 s), a Unix-socket CLI server plus
//! an optional TCP CLI, and SIGINT/SIGTERM clean shutdown.

pub mod aaa_remote;
pub mod acl;
pub mod acl2;
pub mod aes;
pub mod archive;
pub mod arp;
pub mod banners;
pub mod bridge;
pub mod bfd;
pub mod bgp;
pub mod bignum;
pub mod cli;
pub mod clock;
pub mod config;
pub mod copp;
pub mod dataplane;
pub mod debug;
pub mod der;
pub mod des;
pub mod dh;
pub mod dhcp;
pub mod dhcp_server;
pub mod dhcpv6;
pub mod dns;
pub mod ec;
pub mod eem;
pub mod eigrp;
pub mod esp;
pub mod evpn;
pub mod features;
pub mod flavour;
pub mod forward;
pub mod gcm;
pub mod glbp;
pub mod gr;
pub mod ha;
pub mod icmp;
pub mod igmp;
pub mod ike;
pub mod ike_auth;
pub mod ike_sa;
pub mod ipsec;
pub mod ipsec_cli;
pub mod ipsec_dp;
pub mod ipsg;
pub mod ipsla;
pub mod ipv6;
pub mod isis;
pub mod kron;
pub mod md5;
pub mod mgmt;
pub mod mib2;
pub mod model;
pub mod mpbgp;
pub mod mpls;
pub mod mqc;
pub mod msdp;
pub mod multipath;
pub mod nat;
pub mod nat_ext;
pub mod netflow;
pub mod ntp;
pub mod ospf;
pub mod ospfv3;
pub mod packet;
pub mod pbr;
pub mod pcap;
pub mod phase2_common;
pub mod phase2_wire;
pub mod pim;
pub mod pipes;
pub mod portchannel;
pub mod prefixlist;
pub mod prf;
pub mod qos;
pub mod qos_police2;
pub mod queue;
pub mod ranges;
pub mod redist;
pub mod reflexive;
pub mod reload;
pub mod rip;
pub mod routemap;
pub mod rsa;
pub mod sad;
pub mod sessions;
pub mod sflow;
pub mod sha;
pub mod shape;
pub mod show;
pub mod snmp;
pub mod snmpv3;
pub mod spd;
pub mod sr;
pub mod srv6;
pub mod svi;
pub mod syslog;
pub mod sysinfo;
pub mod tftp;
pub mod traceroute;
pub mod track;
pub mod traps;
pub mod tunnel;
pub mod urpf;
pub mod varp;
pub mod vrf2;
pub mod vxlan;
pub mod x509;
pub mod wire_w1;
pub mod wire_w2;
pub mod wire_w3;
pub mod wire_w4;
pub mod wire_w5;
pub mod wire_w6;
pub mod wire_w7;
pub mod wire_w8;
pub mod wire_w9;
pub mod wire_w10a;
pub mod wire_w10b;
pub mod wred;
pub mod zbfw;

pub use flavour::Flavour;

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use dataplane::Io;
use model::Router;

pub use acl::AclState;
pub use dhcp::DhcpState;
pub use ha::HaState;
pub use nat::NatState;
pub use qos::QosState;
pub use snmp::SnmpState;
pub use syslog::SyslogState;

/// One outbound Ethernet frame, to be sent on `port` (1-based interface
/// index, as in DESIGN.md §6) by the dataplane via `Io::send`.
/// Services modules return these instead of taking an `Io` in their
/// core state-machine methods; see `ha::HaState::send_out` /
/// `tick_io` for the `Io` adapter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutFrame {
    /// 1-based interface (port) index the frame leaves on.
    pub port: usize,
    /// Complete Ethernet frame bytes.
    pub frame: Vec<u8>,
}

/// Format an IPv4 address (host-order `u32`) as dotted decimal.
pub fn format_ip(ip: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        (ip >> 24) & 0xff,
        (ip >> 16) & 0xff,
        (ip >> 8) & 0xff,
        ip & 0xff
    )
}

/// Parse dotted-decimal IPv4 into a host-order `u32`. Returns `None` on
/// any malformed input.
pub fn parse_ip(s: &str) -> Option<u32> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut out: u32 = 0;
    for p in parts {
        let v: u32 = p.parse().ok()?;
        if v > 255 {
            return None;
        }
        out = (out << 8) | v;
    }
    Some(out)
}

/// Internet checksum (RFC 1071) over `data`. Used for IPv4 headers,
/// ICMP, and (with a pseudo-header) TCP/UDP.
pub fn ip_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// TCP/UDP checksum (RFC 768 / RFC 793): IPv4 pseudo-header
/// (src, dst, zero, protocol, length) + `payload` (header with the
/// checksum field zeroed, plus data).
pub fn transport_checksum(src: u32, dst: u32, proto: u8, payload: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + payload.len());
    pseudo.extend_from_slice(&src.to_be_bytes());
    pseudo.extend_from_slice(&dst.to_be_bytes());
    pseudo.push(0);
    pseudo.push(proto);
    pseudo.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(payload);
    ip_checksum(&pseudo)
}

/// Format a MAC address in Cisco dotted form `0011.2233.4455`.
pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}{:02x}.{:02x}{:02x}.{:02x}{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

// ---------------------------------------------------------------------------
// Entry point (DESIGN.md §11)
// ---------------------------------------------------------------------------

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_sig: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

/// Prompt marker the CLI server prefixes the prompt with, so clients
/// can tell output from the next prompt (mirrors switch `main.rs`).
const PROMPT_MARKER: &str = "@@PROMPT@@ ";

/// Binary name for this flavour (`router-eos` / `router-iosxe`).
fn bin_name(flavour: Flavour) -> &'static str {
    match flavour {
        Flavour::Eos => "router-eos",
        Flavour::Iosxe => "router-iosxe",
    }
}

/// Daemon entry point (DESIGN.md §11): `daemon` (default) / `cli` /
/// `version` / `help`. `args` is argv[1..].
pub fn run(flavour: Flavour, args: &[String]) {
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("daemon");
    match cmd {
        "daemon" | "start" | "run" => run_daemon(flavour, &args[1..]),
        "cli" | "console" | "attach" => run_cli(flavour, &args[1..]),
        "version" | "-V" | "--version" => println!(
            "{} {} (Drones {} router)",
            bin_name(flavour),
            env!("CARGO_PKG_VERSION"),
            flavour.model()
        ),
        "help" | "-h" | "--help" => print_help(flavour),
        other if other.starts_with('-') => run_daemon(flavour, args),
        other => {
            eprintln!("{}: unknown command '{}'", bin_name(flavour), other);
            print_help(flavour);
            std::process::exit(2);
        }
    }
}

fn print_help(flavour: Flavour) {
    println!(
        "{} - real two-flavour router ({} flavour, model {})

Usage:
  {} daemon [options]        run the router (default)
  {} cli [options]           attach to a running router
  {} version

Daemon options:
  --ports LIST        comma separated interfaces (default: all eth*/en*)
  --hostname NAME     system hostname
  --mac MAC           system MAC (aabb.ccdd.eeff), default from first port
  --config PATH       startup-config path
  --socket PATH       Unix control socket (default /run/router/console.sock)
  --tcp PORT          also listen for CLI clients on TCP (telnet-style)
  --no-dataplane      simulation mode: CLI and timers, no raw sockets
  --no-startup        ignore the startup configuration

CLI options:
  --socket PATH       Unix socket to connect to
  --host HOST --port PORT   connect over TCP instead (default port 2200)
  -c \"COMMAND\"        run a command (repeatable) and exit

Examples:
  {} daemon --ports eth1,eth2
  {} daemon --ports eth1,eth2 --tcp 2200 --no-dataplane
  {} cli -c \"show ip route\"
  {} cli --host 10.0.0.5 --port 2200
",
        bin_name(flavour),
        flavour,
        flavour.model(),
        bin_name(flavour),
        bin_name(flavour),
        bin_name(flavour),
        bin_name(flavour),
        bin_name(flavour),
        bin_name(flavour),
        bin_name(flavour),
    );
}

// ---------------------------------------------------------------------------
// Daemon
// ---------------------------------------------------------------------------

struct DaemonOpts {
    hostname: Option<String>,
    ports: Option<Vec<String>>,
    config: Option<PathBuf>,
    socket: Option<PathBuf>,
    tcp: Option<u16>,
    dataplane: bool,
    startup: bool,
    mac: Option<[u8; 6]>,
}

fn parse_daemon_opts(args: &[String]) -> Result<DaemonOpts, String> {
    let mut o = DaemonOpts {
        hostname: None,
        ports: None,
        config: None,
        socket: None,
        tcp: None,
        dataplane: true,
        startup: true,
        mac: None,
    };
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let need = |n: usize| -> Result<&str, String> {
            args.get(i + n)
                .map(|s| s.as_str())
                .ok_or_else(|| format!("option '{}' needs a value", a))
        };
        match a {
            "--ports" | "-p" => {
                let v = need(1)?;
                o.ports = Some(
                    v.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect(),
                );
                i += 2;
            }
            "--hostname" | "-n" => {
                o.hostname = Some(need(1)?.to_string());
                i += 2;
            }
            "--config" => {
                o.config = Some(PathBuf::from(need(1)?));
                i += 2;
            }
            "--socket" => {
                o.socket = Some(PathBuf::from(need(1)?));
                i += 2;
            }
            "--tcp" => {
                o.tcp = Some(
                    need(1)?
                        .parse()
                        .map_err(|_| "invalid TCP port".to_string())?,
                );
                i += 2;
            }
            "--mac" => {
                o.mac = Some(
                    packet::parse_mac(need(1)?)
                        .ok_or_else(|| "invalid MAC address".to_string())?,
                );
                i += 2;
            }
            "--no-dataplane" | "--simulate" => {
                o.dataplane = false;
                i += 1;
            }
            "--no-startup" => {
                o.startup = false;
                i += 1;
            }
            "--autosave" | "-v" | "--verbose" => i += 1,
            other => return Err(format!("unknown option '{}'", other)),
        }
    }
    Ok(o)
}

fn default_config_path() -> PathBuf {
    let etc = PathBuf::from("/etc/router/startup-config");
    if let Some(parent) = etc.parent() {
        if fs::create_dir_all(parent).is_ok() {
            return etc;
        }
    }
    PathBuf::from("/tmp/router/startup-config")
}

fn default_socket_path() -> PathBuf {
    let run = PathBuf::from("/run/router/console.sock");
    if let Some(parent) = run.parent() {
        if fs::create_dir_all(parent).is_ok() {
            return run;
        }
    }
    PathBuf::from("/tmp/router/console.sock")
}

/// Locally-administered fallback MAC (FNV-1a over the hostname),
/// mirroring switch `main.rs`.
fn fallback_mac(seed: &str) -> [u8; 6] {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in seed.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    [
        0x02,
        (h >> 40) as u8,
        (h >> 32) as u8,
        (h >> 24) as u8,
        (h >> 16) as u8,
        (h >> 8) as u8,
    ]
}

fn run_daemon(flavour: Flavour, args: &[String]) {
    let opts = match parse_daemon_opts(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{}: {}", bin_name(flavour), e);
            std::process::exit(2);
        }
    };

    unsafe {
        libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    let config_path = opts.config.clone().unwrap_or_else(default_config_path);
    let socket_path = opts.socket.clone().unwrap_or_else(default_socket_path);

    let interfaces: Vec<String> = match &opts.ports {
        Some(p) => p.clone(),
        None => dataplane::list_interfaces(),
    };

    let hostname = opts
        .hostname
        .clone()
        .unwrap_or_else(|| flavour.prompt_base().to_string());
    let system_mac = opts.mac.unwrap_or_else(|| {
        interfaces
            .iter()
            .find_map(|i| model::read_iface_mac(i))
            .unwrap_or_else(|| fallback_mac(&hostname))
    });

    let mut rt = Router::new(flavour, system_mac, config_path.clone());
    rt.hostname = hostname.clone();
    for ifname in &interfaces {
        rt.add_port(ifname);
    }
    // Non-existent interfaces are kept so configuration can refer to them.
    if opts.dataplane {
        dataplane::poll_links(&mut rt);
    } else {
        for p in rt.interfaces.iter_mut() {
            p.link_up = true;
        }
    }

    let io = Io::new(opts.dataplane);
    if opts.startup {
        if let Ok(text) = fs::read_to_string(&config_path) {
            config::load_config(&mut rt, &io, &text);
            eprintln!("routerd: loaded {}", config_path.display());
        }
    }
    // SNMP traps (traps.rs): snapshot the real state as the baseline
    // (first `sync_traps` call only snapshots, never fires), then
    // queue coldStart — it fires only when a trap host is configured.
    {
        let now = std::time::Instant::now();
        crate::traps::sync_traps(&mut rt, now);
        crate::traps::queue_cold_start(&mut rt);
        let _ = crate::traps::flush_traps(&mut rt, now);
    }

    let rt = Arc::new(Mutex::new(rt));
    // BGP listener (stub: spawns nothing until the protocol worker
    // lands the real TCP/179 listener).
    {
        let mut guard = match rt.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        bgp::start(&mut guard, &io);
    }

    let ports_explicit = opts.ports.is_some();
    if opts.dataplane {
        // Interfaces may not exist yet (containerlab creates veths after
        // the container starts); the periodic thread keeps retrying.
        dataplane::attach_missing(&rt, &io);
    }

    {
        let guard = match rt.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        let p = guard.interfaces.len();
        eprintln!(
            "routerd: {} {} ({} port{}) starting, dataplane={}",
            guard.hostname,
            flavour.model(),
            p,
            if p == 1 { "" } else { "s" },
            if opts.dataplane { "on" } else { "disabled (--no-dataplane)" }
        );
        for port in &guard.interfaces {
            eprintln!("routerd:   {} -> {}", port.ifname, port.name);
        }
    }

    // ---- control sockets ---------------------------------------------------
    if UnixStream::connect(&socket_path).is_ok() {
        eprintln!(
            "routerd: another instance is already listening on {}",
            socket_path.display()
        );
        std::process::exit(1);
    }
    let _ = fs::remove_file(&socket_path);
    if let Some(parent) = socket_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let unix_listener = match UnixListener::bind(&socket_path) {
        Ok(l) => {
            eprintln!("routerd: console on unix:{}", socket_path.display());
            Some(l)
        }
        Err(e) => {
            eprintln!(
                "routerd: cannot bind unix:{} ({}); use TCP or --socket",
                socket_path.display(),
                e
            );
            None
        }
    };

    if let Some(l) = unix_listener {
        let rt2 = Arc::clone(&rt);
        let io2 = Arc::clone(&io);
        thread::spawn(move || {
            for conn in l.incoming() {
                match conn {
                    Ok(stream) => {
                        let rt3 = Arc::clone(&rt2);
                        let io3 = Arc::clone(&io2);
                        thread::spawn(move || serve(stream, rt3, io3));
                    }
                    Err(_) => {
                        if STOP.load(Ordering::SeqCst) {
                            break;
                        }
                    }
                }
            }
        });
    }

    // The TCP console is opt-in via --tcp (no feature gate: the flag
    // itself is the operator's explicit choice).
    if let Some(port) = opts.tcp {
        match TcpListener::bind(("0.0.0.0", port)) {
            Ok(l) => {
                eprintln!("routerd: console on tcp:0.0.0.0:{}", port);
                let rt2 = Arc::clone(&rt);
                let io2 = Arc::clone(&io);
                thread::spawn(move || {
                    for conn in l.incoming() {
                        match conn {
                            Ok(stream) => {
                                let _ = stream.set_nodelay(true);
                                let rt3 = Arc::clone(&rt2);
                                let io3 = Arc::clone(&io2);
                                thread::spawn(move || serve(stream, rt3, io3));
                            }
                            Err(_) => {
                                if STOP.load(Ordering::SeqCst) {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
            Err(e) => eprintln!("routerd: cannot listen on tcp:{}: {}", port, e),
        }
    }

    // Management-plane kernel listeners (SSH/eAPI/SNMP): reconciled
    // against configuration, off until configured (mgmt.rs).
    {
        let rt2 = Arc::clone(&rt);
        let io2 = Arc::clone(&io);
        thread::spawn(move || mgmt::reconcile_loop(rt2, io2, &STOP));
    }

    // ---- periodic engine ---------------------------------------------------
    {
        let rt2 = Arc::clone(&rt);
        let io2 = Arc::clone(&io);
        let dataplane_on = opts.dataplane;
        thread::spawn(move || {
            let mut last_link = Instant::now();
            let mut last_save = Instant::now();
            let mut last_tick = Instant::now();
            let mut last_attach = Instant::now()
                .checked_sub(Duration::from_secs(5))
                .unwrap_or_else(Instant::now);
            while !STOP.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(200));
                let now = Instant::now();

                // Late interface creation / hot-plug (must run without
                // holding the router lock: attach_missing takes it itself).
                if dataplane_on && now.duration_since(last_attach) >= Duration::from_secs(1) {
                    last_attach = now;
                    if !ports_explicit {
                        let names = dataplane::list_interfaces();
                        if let Ok(mut g) = rt2.lock() {
                            for n in names {
                                g.add_port(&n);
                            }
                        }
                    }
                    dataplane::attach_missing(&rt2, &io2);
                }

                let mut guard = match rt2.lock() {
                    Ok(g) => g,
                    Err(_) => break,
                };
                if dataplane_on && now.duration_since(last_link) >= Duration::from_secs(2) {
                    last_link = now;
                    if dataplane::poll_links(&mut guard) {
                        guard.log_line("link state changed, rebuilding connected routes".to_string());
                    }
                }
                if now.duration_since(last_tick) >= Duration::from_secs(1) {
                    last_tick = now;
                    dataplane::tick(&mut guard, &io2, now);
                }
                if guard.dirty && now.duration_since(last_save) >= Duration::from_secs(2) {
                    last_save = now;
                    let _ = config::save_to_file(&mut guard, "startup-config");
                }
            }
        });
    }

    // ---- wait for shutdown -------------------------------------------------
    while !STOP.load(Ordering::SeqCst) {
        thread::sleep(Duration::from_millis(200));
    }

    {
        let mut guard = match rt.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        if guard.dirty {
            let _ = config::save_to_file(&mut guard, "startup-config");
        }
        guard.log_line("shutting down".to_string());
    }
    io.close_all();
    let _ = fs::remove_file(&socket_path);
    eprintln!("routerd: stopped");
}

// ---------------------------------------------------------------------------
// CLI server
// ---------------------------------------------------------------------------

/// Login banner (the CLI worker owns `cli::banner` eventually; this is
/// the daemon's minimal banner).
fn banner(rt: &Router) -> String {
    format!(
        "Drones {} router ({})\nSoftware version {}, model {}\n",
        rt.flavour,
        rt.hostname,
        env!("CARGO_PKG_VERSION"),
        rt.flavour.model()
    )
}

fn serve<S: Read + Write>(stream: S, rt: Arc<Mutex<Router>>, io: Arc<Io>) {
    let mut reader = BufReader::new(stream);
    // One CLI session per connection: mode, privilege, history and the
    // `ended` flag must never leak between console users (previously a
    // single shared session meant `exit` at user EXEC killed the
    // console for everyone until daemon restart).
    let mut sess = cli::Session::new();

    let (banner_text, prompt) = {
        let guard = match rt.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        (banner(&guard), cli::prompt_with(&guard, &sess))
    };
    let mut out = String::new();
    out.push_str(&banner_text);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(PROMPT_MARKER);
    out.push_str(&prompt);
    out.push('\n');
    if reader.get_mut().write_all(out.as_bytes()).is_err() {
        return;
    }
    let _ = reader.get_mut().flush();

    loop {
        let mut raw = Vec::new();
        match read_telnet_line(&mut reader, &mut raw) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }
        let line = String::from_utf8_lossy(&raw)
            .trim_end_matches(['\r', '\n'])
            .to_string();
        if line.len() > 512 {
            let _ = reader.get_mut().write_all(b"% line too long\n");
            continue;
        }

        let (output, prompt, ended) = {
            let mut guard = match rt.lock() {
                Ok(g) => g,
                Err(_) => break,
            };
            let lines = if line.trim().is_empty() {
                Vec::new()
            } else {
                cli::execute_with_session(&mut guard, &io, &mut sess, &line)
            };
            let prompt = cli::prompt_with(&guard, &sess);
            let ended = sess.ended;
            (lines, prompt, ended)
        };

        let mut response = String::new();
        for l in output {
            response.push_str(&l);
            response.push('\n');
        }
        if !ended {
            response.push_str(PROMPT_MARKER);
            response.push_str(&prompt);
            response.push('\n');
        }
        if reader.get_mut().write_all(response.as_bytes()).is_err() {
            break;
        }
        let _ = reader.get_mut().flush();
        if ended {
            break;
        }
    }
}

/// Read one line, dropping telnet IAC negotiation bytes (0xFF + 2 bytes).
fn read_telnet_line<R: BufRead>(reader: &mut R, out: &mut Vec<u8>) -> io::Result<usize> {
    let mut buf = Vec::new();
    let n = reader.read_until(b'\n', &mut buf)?;
    out.clear();
    let mut i = 0;
    while i < buf.len() {
        if buf[i] == 0xff {
            i += 3;
        } else {
            out.push(buf[i]);
            i += 1;
        }
    }
    Ok(n)
}

// ---------------------------------------------------------------------------
// CLI client
// ---------------------------------------------------------------------------

enum Target {
    Unix(PathBuf),
    Tcp(String, u16),
}

fn run_cli(flavour: Flavour, args: &[String]) {
    let mut socket: Option<PathBuf> = None;
    let mut host: Option<String> = None;
    let mut port: u16 = 2200;
    let mut commands: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--socket" | "-s" => {
                if i + 1 >= args.len() {
                    eprintln!("{}: --socket needs a path", bin_name(flavour));
                    std::process::exit(2);
                }
                socket = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--host" | "-H" => {
                if i + 1 >= args.len() {
                    eprintln!("{}: --host needs a value", bin_name(flavour));
                    std::process::exit(2);
                }
                host = Some(args[i + 1].clone());
                i += 2;
            }
            "--port" | "-p" => {
                if i + 1 >= args.len() {
                    eprintln!("{}: --port needs a value", bin_name(flavour));
                    std::process::exit(2);
                }
                port = args[i + 1].parse().unwrap_or(2200);
                i += 2;
            }
            "-c" | "--command" => {
                if i + 1 >= args.len() {
                    eprintln!("{}: -c needs a command", bin_name(flavour));
                    std::process::exit(2);
                }
                commands.push(args[i + 1].clone());
                i += 2;
            }
            "--help" | "-h" => {
                print_help(flavour);
                return;
            }
            _other => {
                // Bare words are treated as one command (router cli show ip route).
                commands.push(args[i..].join(" "));
                i = args.len();
            }
        }
    }

    let target = if let Some(h) = host {
        Target::Tcp(h, port)
    } else {
        Target::Unix(socket.unwrap_or_else(default_socket_path))
    };

    let stream: Box<dyn ReadWrite> = match &target {
        Target::Unix(path) => match UnixStream::connect(path) {
            Ok(s) => Box::new(s),
            Err(e) => {
                eprintln!(
                    "{}: cannot connect to {}: {} (is '{} daemon' running?)",
                    bin_name(flavour),
                    path.display(),
                    e,
                    bin_name(flavour)
                );
                std::process::exit(1);
            }
        },
        Target::Tcp(host, port) => match TcpStream::connect((host.as_str(), *port)) {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                Box::new(s)
            }
            Err(e) => {
                eprintln!("{}: cannot connect to {}:{}: {}", bin_name(flavour), host, port, e);
                std::process::exit(1);
            }
        },
    };

    if run_client(stream, commands).is_err() {
        std::process::exit(1);
    }
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

fn run_client(stream: Box<dyn ReadWrite>, commands: Vec<String>) -> io::Result<()> {
    let mut reader = BufReader::new(stream);
    let one_shot = !commands.is_empty();
    let mut prompt = String::new();
    read_response(&mut reader, &mut prompt, !one_shot)?;

    if one_shot {
        for cmd in commands {
            reader.get_mut().write_all(cmd.as_bytes())?;
            reader.get_mut().write_all(b"\n")?;
            reader.get_mut().flush()?;
            let mut p = String::new();
            read_response(&mut reader, &mut p, true)?;
            prompt = p;
            if prompt.is_empty() {
                break;
            }
        }
        return Ok(());
    }

    let stdin = io::stdin();
    let mut line = String::new();
    loop {
        print!("{}", prompt);
        io::stdout().flush()?;
        line.clear();
        let n = stdin.lock().read_line(&mut line)?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed == "quit" {
            break;
        }
        reader.get_mut().write_all(trimmed.as_bytes())?;
        reader.get_mut().write_all(b"\n")?;
        reader.get_mut().flush()?;
        let mut p = String::new();
        read_response(&mut reader, &mut p, true)?;
        prompt = p;
        if prompt.is_empty() {
            break;
        }
    }
    Ok(())
}

/// Print all server output until the prompt marker; returns the prompt text.
fn read_response<R: BufRead>(
    reader: &mut R,
    prompt: &mut String,
    print_output: bool,
) -> io::Result<()> {
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            prompt.clear();
            return Ok(());
        }
        if let Some(rest) = line.strip_prefix(PROMPT_MARKER) {
            *prompt = rest.trim_end_matches(['\r', '\n']).to_string();
            return Ok(());
        }
        if print_output || line.starts_with('%') {
            print!("{}", line);
            io::stdout().flush()?;
        }
    }
}
