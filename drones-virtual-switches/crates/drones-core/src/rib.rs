//! RIB: route candidates and best-path selection.
//!
//! Routes are candidates from connected / static / OSPF / BGP sources.
//! Best-path is by administrative distance, then metric. All ADs come from
//! the flavour table.

use std::net::Ipv4Addr;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Proto {
    Connected,
    Local,
    Static,
    Ospf,
    Bgp,
}

impl Proto {
    pub fn code(&self) -> &'static str {
        match self {
            Proto::Connected => "C",
            Proto::Local => "L",
            Proto::Static => "S",
            Proto::Ospf => "O",
            Proto::Bgp => "B",
        }
    }

    /// Ordering used as a final tie-break (connected first).
    pub fn order(&self) -> u8 {
        match self {
            Proto::Connected => 0,
            Proto::Local => 1,
            Proto::Static => 2,
            Proto::Ospf => 3,
            Proto::Bgp => 4,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Route {
    pub prefix: Ipv4Addr,
    pub len: u8,
    pub nexthop: Option<Ipv4Addr>,
    pub iface: Option<String>,
    pub proto: Proto,
    pub ad: u8,
    pub metric: u32,
    pub vrf: String,
    /// BGP only: "iBGP" / "eBGP" marker for `show ip route` (IOS renders
    /// "B I" / "B E"; EOS renders "B I" / "B E" as well).
    pub bgp_kind: Option<&'static str>,
}

impl Route {
    /// `[AD/metric]` rendering, e.g. `[1/0]`.
    pub fn ad_metric(&self) -> String {
        format!("[{}/{}]", self.ad, self.metric)
    }
}

#[derive(Clone, Debug, Default)]
pub struct Rib {
    pub routes: Vec<Route>,
}

impl Rib {
    pub fn new() -> Rib {
        Rib { routes: Vec::new() }
    }

    /// Best route per (prefix, len, vrf): lowest AD, then lowest metric,
    /// then proto order. Returns routes sorted by prefix then length.
    pub fn best(&self) -> Vec<&Route> {
        let mut best: Vec<&Route> = Vec::new();
        for r in &self.routes {
            let key = (r.prefix, r.len, r.vrf.as_str());
            match best.iter().position(|b| (b.prefix, b.len, b.vrf.as_str()) == key) {
                Some(idx) => {
                    let b = best[idx];
                    if (r.ad, r.metric, r.proto.order()) < (b.ad, b.metric, b.proto.order()) {
                        best[idx] = r;
                    }
                }
                None => best.push(r),
            }
        }
        best.sort_by(|a, b| {
            (a.prefix, a.len, a.vrf.as_str()).cmp(&(b.prefix, b.len, b.vrf.as_str()))
        });
        best
    }

    /// Longest-prefix-match lookup for an address in a VRF.
    pub fn lookup(&self, ip: Ipv4Addr, vrf: &str) -> Option<&Route> {
        self.best()
            .into_iter()
            .filter(|r| r.vrf == vrf && crate::net::in_prefix(ip, r.prefix, r.len))
            .max_by_key(|r| r.len)
    }

    pub fn routes_in_vrf(&self, vrf: &str) -> Vec<&Route> {
        self.best().into_iter().filter(|r| r.vrf == vrf).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(prefix: &str, len: u8, ad: u8, metric: u32, proto: Proto) -> Route {
        Route {
            prefix: prefix.parse().unwrap(),
            len,
            nexthop: None,
            iface: None,
            proto,
            ad,
            metric,
            vrf: "default".to_string(),
            bgp_kind: None,
        }
    }

    #[test]
    fn best_path_prefers_lower_ad_then_metric() {
        let mut rib = Rib::new();
        rib.routes.push(route("10.0.0.0", 24, 110, 20, Proto::Ospf));
        rib.routes.push(route("10.0.0.0", 24, 1, 0, Proto::Static));
        rib.routes.push(route("10.0.0.0", 24, 110, 10, Proto::Ospf));
        let best = rib.best();
        assert_eq!(best.len(), 1);
        assert_eq!(best[0].ad, 1);
        assert_eq!(best[0].proto, Proto::Static);
    }

    #[test]
    fn longest_prefix_lookup() {
        let mut rib = Rib::new();
        rib.routes.push(route("10.0.0.0", 8, 1, 0, Proto::Static));
        rib.routes.push(route("10.1.0.0", 16, 1, 0, Proto::Static));
        let r = rib.lookup("10.1.2.3".parse().unwrap(), "default").unwrap();
        assert_eq!(r.len, 16);
    }
}
