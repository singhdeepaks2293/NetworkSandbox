//! drones-junos: Drones virtual router, Junos-flavour CLI (DRN-JUN).
//!
//! Usage:
//!   drones-junos [--host 0.0.0.0] [--port 2227] [--snmp-port 161]
//!                [--data-dir DIR] [--registry-dir DIR]
//!                [--first-boot-config FILE]
//!                [--ports eth1,eth2,eth3,eth4] [--no-dataplane]
//!                [--console-port 2200]
//!
//! With --ports the committed config drives a router-core engine
//! (dataplane/BGP/EVPN/VXLAN); ge-0/0/N maps to the Nth listed port.
//! --console-port starts the unauthenticated lab TCP console
//! (@@PROMPT@@ framing, same as router-core consoles); 0 = off.
//!
//! Environment:
//!   DRONES_SSH_PORT       default SSH port override
//!   DRONES_SNMP_PORT      accepted, unused (no SNMP agent in v1)
//!   DRONES_TIMER_SCALE    accepted, unused in v1 (no tick thread)
//!   DRONES_ADMIN_PASSWORD seed password for the lab admin user when
//!                         the config has no login users
//!
//! Default lab credentials (LAB USE ONLY): admin / droneslab.

use std::path::PathBuf;

use drones_junos::model::MODEL;
use drones_junos::server::{build_state, default_data_dir, JunOptions};

fn arg_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let host = arg_value(&args, "--host").unwrap_or_else(|| "0.0.0.0".to_string());
    let port: u16 = arg_value(&args, "--port")
        .or_else(|| std::env::var("DRONES_SSH_PORT").ok())
        .and_then(|v| v.parse().ok())
        .unwrap_or(2227);
    let _snmp_port: u16 = arg_value(&args, "--snmp-port")
        .or_else(|| std::env::var("DRONES_SNMP_PORT").ok())
        .and_then(|v| v.parse().ok())
        .unwrap_or(161);
    let data_dir = arg_value(&args, "--data-dir")
        .map(PathBuf::from)
        .unwrap_or_else(default_data_dir);
    let _registry_dir = arg_value(&args, "--registry-dir").map(PathBuf::from);
    let first_boot = arg_value(&args, "--first-boot-config").map(PathBuf::from);
    let _timer_scale: f64 = std::env::var("DRONES_TIMER_SCALE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1.0);

    let ports: Vec<String> = arg_value(&args, "--ports")
        .map(|v| {
            v.split(',')
                .map(|p| p.trim().to_string())
                .filter(|p| !p.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let dataplane = !args.iter().any(|a| a == "--no-dataplane");
    let console_port: u16 = arg_value(&args, "--console-port")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let opts = JunOptions {
        data_dir: data_dir.clone(),
        first_boot_config: first_boot,
        ssh_host: host.clone(),
        ssh_port: port,
        ports,
        dataplane,
    };
    let (state, boot_log) = build_state(&opts);
    for line in &boot_log {
        println!("[boot] {}", line);
    }
    println!(
        "[drones-junos] Drones {} listening: SSH {}:{}, data {}",
        MODEL,
        host,
        port,
        data_dir.display()
    );
    if console_port != 0 {
        let console_state = std::sync::Arc::clone(&state);
        let console_host = host.clone();
        std::thread::spawn(move || {
            drones_junos::server::run_console(console_state, &console_host, console_port)
        });
    }
    if let Err(e) = drones_junos::ssh::run_ssh_server(state, data_dir, &host, port).await {
        eprintln!("[drones-junos] SSH server failed: {}", e);
        std::process::exit(1);
    }
}
