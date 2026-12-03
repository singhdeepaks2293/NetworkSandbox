//! drones-fortigate: Drones virtual firewall, FortiOS-flavour CLI.
//!
//! Usage:
//!   drones-fortigate [--host 0.0.0.0] [--port 2224] [--snmp-port 161]
//!                    [--data-dir DIR] [--registry-dir DIR]
//!                    [--first-boot-config FILE]
//!
//! Environment:
//!   DRONES_SSH_PORT      default SSH port override
//!   DRONES_SNMP_PORT     default SNMP port override (accepted, unused:
//!                        no SNMP agent in Phase 1)
//!   DRONES_TIMER_SCALE   accepted, unused in Phase 1 (no tick thread)
//!
//! Default lab credentials (LAB USE ONLY): admin / droneslab.

use std::path::PathBuf;

use drones_fortigate::model::MODEL;
use drones_fortigate::server::{build_state, default_data_dir, FgtOptions};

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
        .unwrap_or(2224);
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

    let opts = FgtOptions {
        data_dir: data_dir.clone(),
        first_boot_config: first_boot,
        ssh_host: host.clone(),
        ssh_port: port,
    };
    let (state, boot_log) = build_state(&opts);
    for line in &boot_log {
        println!("[boot] {}", line);
    }
    println!(
        "[drones-fortigate] Drones {} listening: SSH {}:{}, data {}",
        MODEL,
        host,
        port,
        data_dir.display()
    );
    if let Err(e) = drones_fortigate::ssh::run_ssh_server(state, data_dir, &host, port).await {
        eprintln!("[drones-fortigate] SSH server failed: {}", e);
        std::process::exit(1);
    }
}
