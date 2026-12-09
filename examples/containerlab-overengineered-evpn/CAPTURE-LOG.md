# Capture log — over-engineered EVPN lab

Standing rule: packet capture for every protocol/feature test,
documented as you go (symptom, capture evidence, how root cause was
found, root cause, fix, verification capture).

## Verified (sandbox, 2026-12-10)
- Registry audit: router-core features.rs 119 implemented /
  20 not-implemented; lab uses only implemented features.
- Boot configs load into real router-eos/router-iosxe binaries
  (--no-dataplane): running-config retains eBGP/OSPF/PIM/BFD/EVPN/
  VARP/VRRP/HSRP/GRE/VRF/ACL/QoS/PBR/NAT/route-maps; feature shows
  render real state (BFD session Down pre-wire, VRRP Backup, ACL
  0 matches, VXLAN VNIs flood [] pre-session).
- Scripts bash -n clean.

## To verify (parent live run on lab host)
Capture switch1 eth1 spanning deploy+test, e.g.:
  docker exec -d clab-overeng-evpn-switch1 sh -c \
    "timeout 300 tcpdump -i eth1 -nne -w /tmp/cap-overeng.pcap \
     'arp or udp port 4789 or tcp port 179 or proto 89 or proto 103 or udp port 3784 or udp port 1985 or udp port 112'"
Expect on the wire: BGP TCP/179, OSPF proto 89 hellos, PIM proto 103
hellos, BFD UDP/3784, HSRP UDP/1985, VRRP proto 112, LLDP ethertype
0x88cc, VXLAN UDP/4789 carrying host ICMP. Save pcap into lab-state/
and record per-stage results here, pass or fail.

## Entry 1 — first live run
Pending.
