//! Minimal containerlab `.clab.yml` parser (no serde).
//!
//! Extracts only what the GUI needs: lab `name`, `topology.nodes`
//! (name / kind / image / published ports) and `topology.links`
//! endpoints. Indentation-driven line parser; handles the shapes
//! containerlab files actually use:
//!
//! ```yaml
//! name: evpn-vxlan
//! topology:
//!   defaults:            # optional, image/kind inherited by nodes
//!     image: alpine:3.19
//!   nodes:
//!     switch1:
//!       kind: linux
//!       image: networksandbox-router-eos:latest
//!       ports:
//!         - 2231:2200
//!         - "127.0.0.1:2251:2227/tcp"
//!   links:
//!     - endpoints: ["switch1:eth1", "switch2:eth1"]
//!     - endpoints:
//!         - "switch1:eth2"
//!         - "host1:eth1"
//! ```
//!
//! Unknown sections/keys are ignored. This is deliberately not a
//! general YAML parser (no anchors, flow maps, multiline strings).

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortMap {
    /// Host-side published port, if the mapping pins one.
    pub host: Option<u16>,
    /// Container-side port.
    pub container: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub name: String,
    pub kind: String,
    pub image: String,
    pub ports: Vec<PortMap>,
}

impl Node {
    /// Console port: first published port that is not an SSH port
    /// (container 22 / 2227), else the first published port.
    pub fn console_port(&self) -> Option<u16> {
        self.ports
            .iter()
            .find(|p| p.host.is_some() && p.container != 22 && p.container != 2227)
            .or_else(|| self.ports.iter().find(|p| p.host.is_some()))
            .and_then(|p| p.host)
    }

    pub fn ssh_port(&self) -> Option<u16> {
        self.ports
            .iter()
            .find(|p| p.container == 22 || p.container == 2227)
            .and_then(|p| p.host)
    }

    /// "switch" | "host" | "node" — drives the icon/colour in the UI.
    pub fn node_type(&self) -> &'static str {
        let name = self.name.to_ascii_lowercase();
        let image = self.image.to_ascii_lowercase();
        if name.starts_with("host")
            || image.contains("alpine")
            || image.contains("busybox")
            || image.contains("ubuntu")
            || image.contains("debian")
        {
            "host"
        } else if name.starts_with("switch")
            || name.starts_with("router")
            || name.starts_with("rtr")
            || image.contains("router")
            || image.contains("junos")
            || image.contains("eos")
            || image.contains("ios")
            || image.contains("srlinux")
            || image.contains("ceos")
        {
            "switch"
        } else {
            "node"
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub a_node: String,
    pub a_iface: String,
    pub b_node: String,
    pub b_iface: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lab {
    pub name: String,
    /// Source file path as given on the command line (display only).
    pub source: String,
    pub nodes: Vec<Node>,
    pub links: Vec<Link>,
}

impl Lab {
    pub fn node(&self, name: &str) -> Option<&Node> {
        self.nodes.iter().find(|n| n.name == name)
    }
}

fn unquote(s: &str) -> &str {
    let s = s.trim();
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

/// Strip a trailing ` # comment` (only when the `#` is outside quotes
/// and preceded by whitespace, so values like `cmd: echo a#b` survive).
fn strip_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    for i in 0..bytes.len() {
        match bytes[i] {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single && !in_double && (i == 0 || bytes[i - 1].is_ascii_whitespace()) => {
                return line[..i].trim_end();
            }
            _ => {}
        }
    }
    line.trim_end()
}

/// Split `key: value` on the first `: ` (or trailing `:`).
/// Returns None for list items / plain scalars.
fn split_key(s: &str) -> Option<(&str, &str)> {
    if let Some(idx) = s.find(": ") {
        Some((s[..idx].trim(), s[idx + 2..].trim()))
    } else if let Some(key) = s.strip_suffix(':') {
        Some((key.trim(), ""))
    } else {
        None
    }
}

/// Parse a ports entry: `2231:2200`, `"127.0.0.1:2251:2227/tcp"`,
/// `2200` (container only), `2231:2200/udp`.
fn parse_port(raw: &str) -> Option<PortMap> {
    let raw = unquote(raw.trim());
    let raw = raw.split('/').next().unwrap_or(raw);
    let parts: Vec<&str> = raw.split(':').collect();
    let num = |s: &str| s.trim().parse::<u16>().ok();
    match parts.len() {
        1 => Some(PortMap {
            host: None,
            container: num(parts[0])?,
        }),
        2 => Some(PortMap {
            host: Some(num(parts[0])?),
            container: num(parts[1])?,
        }),
        3 => Some(PortMap {
            host: Some(num(parts[1])?),
            container: num(parts[2])?,
        }),
        _ => None,
    }
}

fn parse_endpoint(raw: &str) -> Option<(String, String)> {
    let raw = unquote(raw.trim());
    let (node, iface) = raw.split_once(':')?;
    if node.is_empty() || iface.is_empty() {
        return None;
    }
    Some((node.trim().to_string(), iface.trim().to_string()))
}

#[derive(PartialEq, Clone, Copy)]
enum Section {
    Root,
    Topology,
    Defaults,
    Nodes,
    NodeBody,
    NodePorts,
    Links,
    LinkEndpoints,
    Other,
}

pub fn parse_lab(text: &str, source: &str) -> Lab {
    let mut lab = Lab {
        name: String::new(),
        source: source.to_string(),
        nodes: Vec::new(),
        links: Vec::new(),
    };
    let mut section = Section::Root;
    let mut defaults_image = String::new();
    let mut defaults_kind = String::new();
    // Indent of the current node's name line / links list, so nested
    // blocks (binds, sysctls, cap-add...) don't confuse the machine.
    let mut node_indent = usize::MAX;
    let mut pending_endpoints: Vec<(String, String)> = Vec::new();

    let flush_link = |lab: &mut Lab, pending: &mut Vec<(String, String)>| {
        if pending.len() >= 2 {
            let (a_node, a_iface) = pending[0].clone();
            let (b_node, b_iface) = pending[1].clone();
            lab.links.push(Link {
                a_node,
                a_iface,
                b_node,
                b_iface,
            });
        }
        pending.clear();
    };

    for raw_line in text.lines() {
        let line = strip_comment(raw_line);
        if line.trim().is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let content = line.trim_start();

        // Top level.
        if indent == 0 {
            flush_link(&mut lab, &mut pending_endpoints);
            match split_key(content) {
                Some(("name", v)) => {
                    lab.name = unquote(v).to_string();
                    section = Section::Root;
                }
                Some(("topology", _)) => section = Section::Topology,
                _ => section = Section::Other,
            }
            continue;
        }

        match section {
            Section::Topology
            | Section::Defaults
            | Section::Nodes
            | Section::Links
            | Section::LinkEndpoints
            | Section::NodeBody
            | Section::NodePorts => {}
            _ => continue,
        }

        // Direct children of `topology:` sit at the shallowest indent
        // seen under it (2 in practice). Detect section switches by
        // key name at indent <= 2, or when we are not inside a node.
        if indent <= 2 {
            if let Some((key, _)) = split_key(content) {
                match key {
                    "defaults" => {
                        section = Section::Defaults;
                        continue;
                    }
                    "nodes" => {
                        section = Section::Nodes;
                        continue;
                    }
                    "links" => {
                        section = Section::Links;
                        continue;
                    }
                    "kinds" => {
                        section = Section::Other;
                        continue;
                    }
                    _ => {}
                }
            }
        }

        match section {
            Section::Defaults => {
                if let Some((key, v)) = split_key(content) {
                    match key {
                        "image" => defaults_image = unquote(v).to_string(),
                        "kind" => defaults_kind = unquote(v).to_string(),
                        _ => {}
                    }
                }
            }
            Section::Nodes => {
                // Node name: a key with empty value. Record its indent;
                // anything deeper is the node body.
                if let Some((key, "")) = split_key(content) {
                    node_indent = indent;
                    lab.nodes.push(Node {
                        name: unquote(key).to_string(),
                        kind: defaults_kind.clone(),
                        image: defaults_image.clone(),
                        ports: Vec::new(),
                    });
                    section = Section::NodeBody;
                }
            }
            Section::NodeBody | Section::NodePorts => {
                if indent <= node_indent {
                    // Next node (or a topology-level key handled above).
                    if let Some((key, "")) = split_key(content) {
                        node_indent = indent;
                        lab.nodes.push(Node {
                            name: unquote(key).to_string(),
                            kind: defaults_kind.clone(),
                            image: defaults_image.clone(),
                            ports: Vec::new(),
                        });
                        section = Section::NodeBody;
                        continue;
                    }
                }
                if section == Section::NodePorts {
                    if let Some(item) = content.strip_prefix("- ") {
                        if let (Some(node), Some(p)) = (lab.nodes.last_mut(), parse_port(item)) {
                            node.ports.push(p);
                        }
                        continue;
                    }
                    section = Section::NodeBody;
                }
                if indent == node_indent + 2 {
                    if let Some((key, v)) = split_key(content) {
                        match key {
                            "image" => {
                                if let Some(n) = lab.nodes.last_mut() {
                                    n.image = unquote(v).to_string();
                                }
                            }
                            "kind" => {
                                if let Some(n) = lab.nodes.last_mut() {
                                    n.kind = unquote(v).to_string();
                                }
                            }
                            "ports" => {
                                // Flow style `ports: ["2231:2200"]` or block.
                                if v.starts_with('[') {
                                    for item in v.trim_matches(['[', ']']).split(',') {
                                        if let (Some(node), Some(p)) =
                                            (lab.nodes.last_mut(), parse_port(item))
                                        {
                                            node.ports.push(p);
                                        }
                                    }
                                } else {
                                    section = Section::NodePorts;
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            Section::Links | Section::LinkEndpoints => {
                if let Some(item) = content.strip_prefix("- ") {
                    // New link item or a block-style endpoint item.
                    if section == Section::LinkEndpoints && !item.starts_with("endpoints") {
                        if let Some(ep) = parse_endpoint(item) {
                            pending_endpoints.push(ep);
                            if pending_endpoints.len() == 2 {
                                flush_link(&mut lab, &mut pending_endpoints);
                                section = Section::Links;
                            }
                        }
                        continue;
                    }
                    flush_link(&mut lab, &mut pending_endpoints);
                    if let Some(rest) = item.strip_prefix("endpoints:") {
                        let rest = rest.trim();
                        if rest.starts_with('[') {
                            for part in rest.trim_matches(['[', ']']).split(',') {
                                if let Some(ep) = parse_endpoint(part) {
                                    pending_endpoints.push(ep);
                                }
                            }
                            flush_link(&mut lab, &mut pending_endpoints);
                            section = Section::Links;
                        } else {
                            section = Section::LinkEndpoints;
                        }
                    }
                    // Other link keys (labels, vars...) are ignored.
                }
            }
            _ => {}
        }
    }
    flush_link(&mut lab, &mut pending_endpoints);
    if lab.name.is_empty() {
        lab.name = source
            .rsplit('/')
            .next()
            .unwrap_or(source)
            .trim_end_matches(".clab.yml")
            .trim_end_matches(".yml")
            .to_string();
    }
    lab
}

#[cfg(test)]
mod tests {
    use super::*;

    const EOS_LAB: &str =
        include_str!("../../../examples/containerlab-evpn-vxlan/evpn-vxlan.clab.yml");
    const JUNOS_LAB: &str =
        include_str!("../../../examples/containerlab-evpn-vxlan-junos/evpn-vxlan-junos.clab.yml");

    #[test]
    fn parses_eos_lab() {
        let lab = parse_lab(EOS_LAB, "evpn-vxlan.clab.yml");
        assert_eq!(lab.name, "evpn-vxlan");
        assert_eq!(lab.nodes.len(), 8);
        let names: Vec<&str> = lab.nodes.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(
            names,
            ["switch1", "switch2", "switch3", "host1", "host2", "host3", "host4", "host5"]
        );
        assert_eq!(lab.node("switch1").unwrap().console_port(), Some(2231));
        assert_eq!(lab.node("switch2").unwrap().console_port(), Some(2232));
        assert_eq!(lab.node("switch3").unwrap().console_port(), Some(2233));
        assert_eq!(lab.node("switch1").unwrap().ssh_port(), None);
        assert_eq!(lab.node("host1").unwrap().console_port(), None);
        assert_eq!(lab.node("switch1").unwrap().node_type(), "switch");
        assert_eq!(lab.node("host1").unwrap().node_type(), "host");
        assert_eq!(
            lab.node("switch3").unwrap().image,
            "networksandbox-router-iosxe:latest"
        );
        assert_eq!(lab.links.len(), 7);
        assert_eq!(lab.links[0].a_node, "switch1");
        assert_eq!(lab.links[0].a_iface, "eth1");
        assert_eq!(lab.links[0].b_node, "switch2");
        assert_eq!(lab.links[0].b_iface, "eth1");
        assert_eq!(lab.links[6].a_node, "switch3");
        assert_eq!(lab.links[6].b_node, "host5");
    }

    #[test]
    fn parses_junos_lab() {
        let lab = parse_lab(JUNOS_LAB, "evpn-vxlan-junos.clab.yml");
        assert_eq!(lab.name, "evpn-vxlan-junos");
        assert_eq!(lab.nodes.len(), 8);
        assert_eq!(lab.node("switch1").unwrap().console_port(), Some(2241));
        assert_eq!(lab.node("switch2").unwrap().console_port(), Some(2242));
        assert_eq!(lab.node("switch3").unwrap().console_port(), Some(2243));
        assert_eq!(lab.node("switch1").unwrap().ssh_port(), Some(2251));
        assert_eq!(lab.node("switch3").unwrap().ssh_port(), Some(2253));
        assert_eq!(lab.links.len(), 7);
    }

    #[test]
    fn generic_shapes() {
        let text = "\
name: demo
topology:
  defaults:
    kind: linux
    image: alpine:3.19
  nodes:
    r1:
      image: vrnetlab/vr-csr:17
      ports:
        - \"127.0.0.1:5001:22/tcp\"
        - 5002:23
    h1:
      ports: [\"8080:80\"]
  links:
    - endpoints:
        - \"r1:eth1\"
        - \"h1:eth1\"
";
        let lab = parse_lab(text, "demo.clab.yml");
        assert_eq!(lab.name, "demo");
        assert_eq!(lab.nodes.len(), 2);
        // SSH port skipped for console; telnet 5002 wins.
        assert_eq!(lab.node("r1").unwrap().console_port(), Some(5002));
        assert_eq!(lab.node("r1").unwrap().ssh_port(), Some(5001));
        assert_eq!(lab.node("h1").unwrap().image, "alpine:3.19");
        assert_eq!(lab.node("h1").unwrap().console_port(), Some(8080));
        assert_eq!(lab.links.len(), 1);
        assert_eq!(lab.links[0].b_node, "h1");
    }
}
