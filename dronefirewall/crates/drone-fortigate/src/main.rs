//! Drones Firewall — DRN-FGT flavour binary.
//!
//! Thin flavour wrapper: default CLI dialect, hostname, model string and
//! ports for this flavour, plus its GUI skin assets. All behaviour lives
//! in `dronefirewall-core`; this binary only selects the flavour.

use dronefirewall_core::gui::UiAssets;
use dronefirewall_core::{run, Flavour};

const ASSETS: UiAssets = UiAssets {
    html: include_str!("../ui/index.html"),
    js: include_str!("../ui/app.js"),
    model_js: include_str!("../ui/model.js"),
    css: include_str!("../ui/app.css"),
};

fn main() {
    run(Flavour {
        id: "drone-fortigate",
        label: "DRN-FGT",
        style: "fortios",
        hostname: "drone-fgt",
        model: "DRN-FGT",
        version_label: "Drones OS 7.4",
        ssh_port: 2225,
        gui_port: 8081,
        cli_port: 2201,
        assets: ASSETS,
    });
}
