//! Drones Firewall — DRN-PAN flavour binary.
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
        id: "drone-paloalto",
        label: "DRN-PAN",
        style: "panos",
        hostname: "drone-pan",
        model: "DRN-PAN",
        version_label: "Drones OS 11.1",
        ssh_port: 2226,
        gui_port: 8082,
        cli_port: 2202,
        assets: ASSETS,
    });
}
