//! lab-gui — EVE-NG-style topology GUI for containerlab.
//!
//! Std-only Rust: hand-rolled HTTP, WebSocket (RFC 6455), SHA-1/base64
//! handshake, telnet IAC filtering, and a containerlab YAML subset
//! parser. Click a node in the topology, get its console in a
//! terminal tab. See README.md.

mod crypto;
mod telnet;
mod ws;
mod yaml;

use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use yaml::Lab;

const UI_HTML: &str = include_str!("ui.html");

#[derive(Clone)]
struct Config {
    labs: Vec<Lab>,
    token: Option<String>,
}

fn usage() -> &'static str {
    "lab-gui — EVE-NG-style topology GUI for containerlab\n\
     \n\
     USAGE:\n\
     \x20 lab-gui [--bind 0.0.0.0:7690] --labs a.clab.yml,b.clab.yml [--token SECRET]\n\
     \x20 lab-gui [--bind 0.0.0.0:7690] --lab-dir examples/ [--token SECRET]\n\
     \n\
     OPTIONS:\n\
     \x20 --bind <addr:port>   listen address (default 0.0.0.0:7690)\n\
     \x20 --labs <a,b,...>     comma-separated .clab.yml files\n\
     \x20 --lab-dir <dir>      scan dir (one level) for *.clab.yml\n\
     \x20 --token <secret>     require ?token=<secret> (sets a cookie)\n\
     \x20 -h, --help           this help\n"
}

fn load_lab(path: &str) -> io::Result<Lab> {
    let text = std::fs::read_to_string(path)?;
    Ok(yaml::parse_lab(&text, path))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut bind = "0.0.0.0:7690".to_string();
    let mut lab_paths: Vec<String> = Vec::new();
    let mut lab_dir: Option<String> = None;
    let mut token: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        let take = |i: &mut usize| -> String {
            *i += 1;
            args.get(*i).cloned().unwrap_or_else(|| {
                eprintln!("missing value for {arg}\n\n{}", usage());
                std::process::exit(2);
            })
        };
        match arg {
            "-h" | "--help" => {
                print!("{}", usage());
                return;
            }
            "--bind" => bind = take(&mut i),
            "--labs" => {
                let v = take(&mut i);
                lab_paths.extend(
                    v.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty()),
                );
            }
            "--lab-dir" => lab_dir = Some(take(&mut i)),
            "--token" => token = Some(take(&mut i)),
            other => {
                eprintln!("unknown argument: {other}\n\n{}", usage());
                std::process::exit(2);
            }
        }
        i += 1;
    }

    if let Some(dir) = &lab_dir {
        match scan_lab_dir(dir) {
            Ok(mut found) => lab_paths.append(&mut found),
            Err(e) => {
                eprintln!("cannot scan --lab-dir {dir}: {e}");
                std::process::exit(1);
            }
        }
    }
    if lab_paths.is_empty() {
        eprintln!("no labs given (--labs or --lab-dir)\n\n{}", usage());
        std::process::exit(2);
    }

    let mut labs = Vec::new();
    for path in &lab_paths {
        match load_lab(path) {
            Ok(lab) => {
                println!(
                    "lab {:<20} {} nodes, {} links  ({})",
                    lab.name,
                    lab.nodes.len(),
                    lab.links.len(),
                    path
                );
                labs.push(lab);
            }
            Err(e) => {
                eprintln!("cannot read lab file {path}: {e}");
                std::process::exit(1);
            }
        }
    }

    let listener = TcpListener::bind(&bind).unwrap_or_else(|e| {
        eprintln!("cannot bind {bind}: {e}");
        std::process::exit(1);
    });
    println!("lab-gui listening on http://{bind}/");
    if token.is_none() {
        println!(
            "WARNING: no --token set; anyone who can reach {bind} gets node consoles. LAN only."
        );
    }

    let cfg = Arc::new(Config { labs, token });
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let cfg = Arc::clone(&cfg);
                thread::spawn(move || {
                    let _ = handle_conn(stream, &cfg);
                });
            }
            Err(e) => eprintln!("accept error: {e}"),
        }
    }
}

fn scan_lab_dir(dir: &str) -> io::Result<Vec<String>> {
    let mut found = Vec::new();
    let mut stack = vec![PathBuf::from(dir)];
    // One level of subdirectories: examples/<lab>/<lab>.clab.yml.
    for _ in 0..2 {
        let mut next = Vec::new();
        for d in stack {
            for entry in std::fs::read_dir(&d)? {
                let entry = entry?;
                let path = entry.path();
                if path.is_dir() {
                    next.push(path);
                } else if path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".clab.yml"))
                {
                    found.push(path.to_string_lossy().into_owned());
                }
            }
        }
        stack = next;
    }
    found.sort();
    Ok(found)
}

// ---------------------------------------------------------------- HTTP

struct Request {
    path: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
}

fn read_request(stream: &TcpStream) -> io::Result<Option<Request>> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut first = String::new();
    if reader.read_line(&mut first)? == 0 {
        return Ok(None);
    }
    let mut parts = first.split_whitespace();
    let _method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("/").to_string();
    let mut headers = HashMap::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
        if headers.len() > 64 {
            break;
        }
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), parse_query(q)),
        None => (target, HashMap::new()),
    };
    Ok(Some(Request {
        path: url_decode(&path),
        query,
        headers,
    }))
}

fn parse_query(q: &str) -> HashMap<String, String> {
    q.split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(k, v)| (url_decode(k), url_decode(v)))
        .collect()
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(v) => {
                        out.push(v);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn authorized(cfg: &Config, req: &Request) -> bool {
    let Some(token) = &cfg.token else {
        return true;
    };
    if req.query.get("token").is_some_and(|t| t == token) {
        return true;
    }
    if let Some(cookie) = req.headers.get("cookie") {
        for part in cookie.split(';') {
            if let Some((k, v)) = part.trim().split_once('=') {
                if k == "lab_token" && v == token {
                    return true;
                }
            }
        }
    }
    false
}

fn respond(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    extra_headers: &str,
) -> io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n{extra_headers}Connection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body)?;
    stream.flush()
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn labs_json(cfg: &Config) -> String {
    let mut out = String::from("{\"labs\":[");
    for (li, lab) in cfg.labs.iter().enumerate() {
        if li > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"name\":\"{}\",\"source\":\"{}\",\"nodes\":[",
            json_escape(&lab.name),
            json_escape(&lab.source)
        ));
        for (ni, node) in lab.nodes.iter().enumerate() {
            if ni > 0 {
                out.push(',');
            }
            let opt = |v: Option<u16>| v.map(|p| p.to_string()).unwrap_or_else(|| "null".into());
            out.push_str(&format!(
                "{{\"name\":\"{}\",\"kind\":\"{}\",\"image\":\"{}\",\"type\":\"{}\",\"console_port\":{},\"ssh_port\":{}}}",
                json_escape(&node.name),
                json_escape(&node.kind),
                json_escape(&node.image),
                node.node_type(),
                opt(node.console_port()),
                opt(node.ssh_port()),
            ));
        }
        out.push_str("],\"links\":[");
        for (ki, link) in lab.links.iter().enumerate() {
            if ki > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"a\":\"{}\",\"a_iface\":\"{}\",\"b\":\"{}\",\"b_iface\":\"{}\"}}",
                json_escape(&link.a_node),
                json_escape(&link.a_iface),
                json_escape(&link.b_node),
                json_escape(&link.b_iface),
            ));
        }
        out.push_str("]}");
    }
    out.push_str("]}");
    out
}

/// Names of running containers, or None if docker is unavailable.
fn docker_running() -> Option<Vec<String>> {
    let out = Command::new("docker")
        .args(["ps", "--format", "{{.Names}}"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(|l| l.trim().to_string())
            .collect(),
    )
}

fn probe_console(port: u16) -> bool {
    let addr = format!("127.0.0.1:{port}");
    match addr.parse() {
        Ok(sock) => TcpStream::connect_timeout(&sock, Duration::from_millis(300)).is_ok(),
        Err(_) => false,
    }
}

/// Honest status: console probe result and container state are
/// reported separately; "unknown" when neither source can tell.
fn status_json(cfg: &Config, lab_name: &str) -> Option<String> {
    let lab = cfg.labs.iter().find(|l| l.name == lab_name)?;
    let running = docker_running();
    let mut out = format!("{{\"lab\":\"{}\",\"nodes\":{{", json_escape(&lab.name));
    for (i, node) in lab.nodes.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let container_name = format!("clab-{}-{}", lab.name, node.name);
        let container = match &running {
            Some(names) if names.iter().any(|n| n == &container_name) => "running",
            Some(_) => "stopped",
            None => "unknown",
        };
        let console = match node.console_port() {
            Some(port) if probe_console(port) => "up",
            Some(_) => "down",
            None => "none",
        };
        let state = if console == "up" || container == "running" {
            "up"
        } else if console == "down" || container == "stopped" {
            "down"
        } else {
            "unknown"
        };
        out.push_str(&format!(
            "\"{}\":{{\"state\":\"{state}\",\"console\":\"{console}\",\"container\":\"{container}\"}}",
            json_escape(&node.name)
        ));
    }
    out.push_str("}}");
    Some(out)
}

fn handle_conn(mut stream: TcpStream, cfg: &Config) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    let Some(req) = read_request(&stream)? else {
        return Ok(());
    };

    if !authorized(cfg, &req) {
        return respond(
            &mut stream,
            "401 Unauthorized",
            "text/plain; charset=utf-8",
            b"unauthorized: append ?token=<secret> to the URL\n",
            "",
        );
    }

    match req.path.as_str() {
        "/" | "/index.html" => {
            // Valid ?token= on the page load becomes a cookie so the
            // API/WebSocket calls that follow are authorized.
            let cookie = match &cfg.token {
                Some(t) if req.query.get("token").is_some_and(|q| q == t) => {
                    format!("Set-Cookie: lab_token={t}; Path=/; HttpOnly; SameSite=Strict\r\n")
                }
                _ => String::new(),
            };
            respond(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                UI_HTML.as_bytes(),
                &cookie,
            )
        }
        "/api/labs" => respond(
            &mut stream,
            "200 OK",
            "application/json",
            labs_json(cfg).as_bytes(),
            "",
        ),
        "/api/status" => {
            let lab = req.query.get("lab").cloned().unwrap_or_default();
            match status_json(cfg, &lab) {
                Some(json) => respond(
                    &mut stream,
                    "200 OK",
                    "application/json",
                    json.as_bytes(),
                    "",
                ),
                None => respond(
                    &mut stream,
                    "404 Not Found",
                    "application/json",
                    b"{\"error\":\"unknown lab\"}",
                    "",
                ),
            }
        }
        "/ws" => handle_ws(stream, cfg, &req),
        _ => respond(
            &mut stream,
            "404 Not Found",
            "text/plain; charset=utf-8",
            b"not found\n",
            "",
        ),
    }
}

// ------------------------------------------------------------- console

enum Console {
    Tcp(TcpStream),
    DockerExec {
        child: Child,
        stdin: std::process::ChildStdin,
        stdout: std::process::ChildStdout,
        stderr: Option<std::process::ChildStderr>,
    },
}

fn open_console(lab: &Lab, node: &yaml::Node) -> io::Result<Console> {
    if let Some(port) = node.console_port() {
        let stream = TcpStream::connect(("127.0.0.1", port))?;
        let _ = stream.set_nodelay(true);
        return Ok(Console::Tcp(stream));
    }
    // No published console: shell into the container. No PTY (std
    // cannot allocate one), so no echo/job control — see README.
    let container = format!("clab-{}-{}", lab.name, node.name);
    let mut child = Command::new("docker")
        .args(["exec", "-i", &container, "sh", "-i"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdin = child.stdin.take().expect("piped stdin");
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take();
    Ok(Console::DockerExec {
        child,
        stdin,
        stdout,
        stderr,
    })
}

fn handle_ws(mut stream: TcpStream, cfg: &Config, req: &Request) -> io::Result<()> {
    let lab_name = req.query.get("lab").cloned().unwrap_or_default();
    let node_name = req.query.get("node").cloned().unwrap_or_default();
    let Some(lab) = cfg.labs.iter().find(|l| l.name == lab_name) else {
        return respond(
            &mut stream,
            "404 Not Found",
            "text/plain",
            b"unknown lab\n",
            "",
        );
    };
    let Some(node) = lab.node(&node_name).cloned() else {
        return respond(
            &mut stream,
            "404 Not Found",
            "text/plain",
            b"unknown node\n",
            "",
        );
    };
    let Some(key) = req.headers.get("sec-websocket-key") else {
        return respond(
            &mut stream,
            "400 Bad Request",
            "text/plain",
            b"missing Sec-WebSocket-Key\n",
            "",
        );
    };
    let accept = crypto::ws_accept_key(key);
    write!(
        stream,
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    )?;
    stream.flush()?;

    let ws_writer = Arc::new(Mutex::new(stream.try_clone()?));
    let send_text = |writer: &Arc<Mutex<TcpStream>>, text: &str| {
        if let Ok(mut w) = writer.lock() {
            let _ = ws::write_frame(&mut *w, ws::OP_TEXT, text.as_bytes());
        }
    };

    let console = match open_console(lab, &node) {
        Ok(c) => c,
        Err(e) => {
            let via = match node.console_port() {
                Some(p) => format!("telnet 127.0.0.1:{p}"),
                None => format!("docker exec clab-{}-{}", lab.name, node.name),
            };
            send_text(
                &ws_writer,
                &format!(
                    "\r\n[lab-gui] cannot open console for {} ({via}): {e}\r\n",
                    node.name
                ),
            );
            if let Ok(mut w) = ws_writer.lock() {
                let _ = ws::write_frame(&mut *w, ws::OP_CLOSE, &[]);
            }
            return Ok(());
        }
    };

    // Split console into reader/writer halves. TCP consoles also
    // hand the reader thread a clone so it can write telnet
    // negotiation replies (WONT/DONT) back to the device.
    type ConsoleHalves = (
        Box<dyn Read + Send>,
        Box<dyn Write + Send>,
        Option<Child>,
        Option<TcpStream>,
    );
    let (mut console_read, mut console_write, mut child, telnet_reply): ConsoleHalves =
        match console {
            Console::Tcp(s) => {
                let reply = s.try_clone().ok();
                (Box::new(s.try_clone()?), Box::new(s), None, reply)
            }
            Console::DockerExec {
                child,
                stdin,
                stdout,
                stderr,
            } => {
                // Merge stderr (interactive sh prints its prompt there)
                // into the same WebSocket stream.
                if let Some(mut err) = stderr {
                    let writer = Arc::clone(&ws_writer);
                    thread::spawn(move || {
                        let mut buf = [0u8; 4096];
                        loop {
                            match err.read(&mut buf) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if let Ok(mut w) = writer.lock() {
                                        if ws::write_frame(&mut *w, ws::OP_BINARY, &buf[..n])
                                            .is_err()
                                        {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    });
                }
                (Box::new(stdout), Box::new(stdin), Some(child), None)
            }
        };

    // Console -> browser thread (telnet-filtered).
    let writer = Arc::clone(&ws_writer);
    let mut telnet_reply = telnet_reply;
    let reader_thread = thread::spawn(move || {
        let mut filter = telnet::TelnetFilter::new();
        let mut buf = [0u8; 8192];
        loop {
            match console_read.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let (data, replies) = filter.process(&buf[..n]);
                    if !replies.is_empty() {
                        if let Some(reply) = telnet_reply.as_mut() {
                            let _ = reply.write_all(&replies);
                            let _ = reply.flush();
                        }
                    }
                    if !data.is_empty() {
                        if let Ok(mut w) = writer.lock() {
                            if ws::write_frame(&mut *w, ws::OP_BINARY, &data).is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        }
        if let Ok(mut w) = writer.lock() {
            let _ = ws::write_frame(&mut *w, ws::OP_CLOSE, &[]);
        }
    });

    // Browser -> console (this thread).
    let mut ws_reader = BufReader::new(stream);
    loop {
        match ws::read_event(&mut ws_reader) {
            Ok(Some(ws::Event::Message(data))) => {
                if console_write.write_all(&data).is_err() {
                    break;
                }
                let _ = console_write.flush();
            }
            Ok(Some(ws::Event::Ping(payload))) => {
                if let Ok(mut w) = ws_writer.lock() {
                    let _ = ws::write_frame(&mut *w, ws::OP_PONG, &payload);
                }
            }
            Ok(Some(ws::Event::Pong)) => {}
            Ok(Some(ws::Event::Close)) | Ok(None) | Err(_) => break,
        }
    }

    // Tear down: closing the write half ends docker exec stdin;
    // kill the child so no orphan shells accumulate.
    drop(console_write);
    if let Some(mut child) = child.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
    if let Ok(w) = ws_writer.lock() {
        let _ = w.shutdown(std::net::Shutdown::Both);
    }
    let _ = reader_thread.join();
    Ok(())
}
