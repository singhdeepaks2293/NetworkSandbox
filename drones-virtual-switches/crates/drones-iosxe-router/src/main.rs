//! drones-iosxe-router: Drones virtual router, IOS-XE-flavour CLI.
//!
//! Usage:
//!   drones-iosxe-router [--host 0.0.0.0] [--port 2223] [--snmp-port 161]
//!                       [--data-dir DIR] [--registry-dir DIR]
//!                       [--first-boot-config FILE]
//!
//! Environment:
//!   DRONES_TIMER_SCALE   timer acceleration (1.0 = real time; 0.1 for tests)
//!   DRONES_SSH_PORT      default SSH port override
//!   DRONES_SNMP_PORT     default SNMP port override

use std::path::PathBuf;

use drones_core::flavour::Flavour;
use drones_core::server::{build_state, default_data_dir, default_registry_dir, start_background_threads, RouterOptions};

fn arg_value(args: &[String], name: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].clone())
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let flavour = Flavour::Iosxe;
    let host = arg_value(&args, "--host").unwrap_or_else(|| "0.0.0.0".to_string());
    let port: u16 = arg_value(&args, "--port")
        .or_else(|| std::env::var("DRONES_SSH_PORT").ok())
        .and_then(|v| v.parse().ok())
        .unwrap_or(2223);
    let snmp_port: u16 = arg_value(&args, "--snmp-port")
        .or_else(|| std::env::var("DRONES_SNMP_PORT").ok())
        .and_then(|v| v.parse().ok())
        .unwrap_or(161);
    let data_dir = arg_value(&args, "--data-dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| default_data_dir(flavour));
    let registry_dir = arg_value(&args, "--registry-dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| default_registry_dir(&data_dir));
    let first_boot = arg_value(&args, "--first-boot-config").map(PathBuf::from);
    let timer_scale: f64 = std::env::var("DRONES_TIMER_SCALE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1.0);

    let opts = RouterOptions {
        flavour,
        data_dir: data_dir.clone(),
        registry_dir,
        first_boot_config: first_boot,
        ssh_host: host.clone(),
        ssh_port: port,
        snmp_port,
        timer_scale,
    };
    let (state, boot_log) = build_state(&opts);
    for line in &boot_log {
        println!("[boot] {}", line);
    }
    println!(
        "[drones-iosxe-router] Drones {} listening: SSH {}:{}, SNMP UDP {}, data {}",
        flavour.model(),
        host,
        port,
        snmp_port,
        data_dir.display()
    );
    start_background_threads(&state);
    if let Err(e) = drones_core::ssh::run_ssh_server(state, data_dir, &host, port).await {
        eprintln!("[drones-iosxe-router] SSH server failed: {}", e);
        std::process::exit(1);
    }
}
