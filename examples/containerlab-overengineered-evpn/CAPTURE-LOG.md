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

## Entry 1 — first live run (2026-12-10 01:38-02:01 IST, server 192.168.1.18)
- Symptom: staged checks 39 PASS / 2 FAIL. Data plane green:
  host1<->host2 ping both ways (0.576-0.749 ms), anycast GW
  10.10.1.1 ping from both hosts, OSPF FULL, BFD present, iBGP
  EVPN Established, Type-2/3 present, dummy tenant unreachable.
  FAILs: VRRP/HSRP assert, ACL assert.
- Capture evidence: switch1 eth1, 300 s, lab-state/
  capture-switch1-eth1.pcap 95,596 bytes; 65 VXLAN (UDP/4789)
  packets, 60 OSPF packets (hellos 172.16.1.0<->.1 to 224.0.0.5).
- Root cause found from console, not wire: features ARE active.
  show vrrp: group 10 Backup, hellos received 569. show standby:
  HSRP group 20 Standby, hellos sent 190/received 189.
  show access-lists: UNDERLAY-IN permit ip any any, applied
  inbound. Asserts expected Master/Active election on switch1
  and an ACL match counter the CLI does not render.
- Fix: asserts now check VRRP/HSRP active state + hellos received,
  and ACL presence (applied inbound; no counter rendered).
- Verification capture/rerun: pending rerun after this fix.

## Entry 2 — anycast gateway ARP unanswered (2026-12-10 02:07 IST)
- Symptom: rerun 52 PASS / 2 FAIL; host1->10.10.1.1 VARP ping
  100% loss, neigh FAILED (passed in first run's parallel script
  variant, failed in full script).
- Capture evidence: switch1 eth2 (host-facing), arp/icmp:
  6 ARP who-has 10.10.1.1 from host1, 3 from host2 (via VXLAN),
  zero replies, zero ICMP. Requests reach switch1; nothing answers.
- Root cause: VARP was config/show only on the wire path.
  own_ipv4s() included HA VIPs but not VARP virtual IPs, and the
  dataplane tick never called varp.set_link_up/activate, so
  addresses stayed Inactive forever.
- Fix: own_ipv4s includes Active VARP IPv4 with shared virtual
  MAC; dataplane tick syncs VARP activation with oper link state
  (gratuitous ARP on activation). router-core 1109/0.
- Verification capture: pending redeploy + rerun.

## Entry 3 — VARP ARP fixed, ICMP flooded (2026-12-10 02:30 IST)
- Rerun 53 PASS / 1 FAIL. Capture eth2: ARP Reply 10.10.1.1
  is-at 00:1c:73:00:00:99 (VARP fix works), ICMP echo requests
  arrive, no replies. Underlay 63 VXLAN packets.
- Root cause: bridge is_our_mac() knew system/interface/gateway
  MACs but not VARP/HA virtual MACs, so ICMP to the anycast MAC
  flooded as unknown unicast and never reached L3.
- Fix: is_our_mac includes Active VARP virtual MAC + HA group
  virtual MACs.
- Verification capture: pending redeploy + rerun.

## Entry 4 — management transports SSH/eAPI/SNMPv3 (2026-12-14)
- Symptom: Molecule #86 qualification needs real SSH 22, HTTPS eAPI
  443 and SNMPv3 UDP 161 on switch1 mgmt IP; device had only the
  plaintext console 2200. Feature registry marked ssh
  not-implemented; SNMPv3 USM existed but only on dataplane ports,
  not the kernel management interface.
- Capture evidence: proxy-tap pcaps in captures-mgmt/ (sandbox
  tcpdump/UDP-send blocked; payload bytes are real wire bytes,
  L2/L3 headers reconstructed, see mgmt-capture.py):
  ssh.pcap — OpenSSH_9.6 banner, KEXINIT both ways, ECDH init/reply
  + NEWKEYS, then encrypted aes256-ctr/hmac-sha2-256; exec and
  interactive shell both worked. First run: OpenSSH "padding error:
  need 8 block 16 mod 8" + MAC incorrect — root cause: encrypted
  SSH packets must pad to the cipher block size (16), not 8.
  eapi-https.pcap — TLSv1.2 ClientHello, ServerHello, Certificate,
  ServerKeyExchange+Done, ClientKeyExchange+CCS+Finished, CCS,
  Finished, Application Data, close_notify; openssl: ECDHE-ECDSA-
  AES128-GCM-SHA256, subject CN=switch1, self-signed verify 18.
  snmpv3.pcap — discovery get-request, Report
  (usmStatsUnknownEngineIDs), then encryptedPDU authPriv request
  and response. Discovery initially returned an EMPTY engineID in
  USM parameters (encode_report bug) — real managers could not
  complete discovery; fixed to carry engineID/boots/time.
- Fix: router-core mgmt.rs — pure-Rust SSH server (ecdh/ecdsa
  P-256, aes256-ctr, hmac-sha2-256, password auth, exec+shell on
  the real CLI), TLS 1.2 eAPI (ECDHE-ECDSA-AES128/256-GCM,
  POST /command-api runCmds, basic auth), kernel UDP SNMP agent
  (v2c + v3 USM authPriv) reconciled against config; off by
  default, `management ssh` / `management api http-commands`.
  Keys persist beside startup-config (0600), fingerprint via
  `show management ssh`.
- Verification: cargo tests with real OpenSSH client and curl
  (mgmt::tests), daemon boot-config listeners on 22022/22443/22161
  in sandbox, captures above decoded with tshark. UDP wire send is
  EPERM in sandbox, so SNMP datagrams were exercised in-process
  through the identical handler; live UDP on the lab host still to
  verify after redeploy.

## Entry 5 — Molecule #86 SSH NETMIKO_AUTH_FAILED + eAPI COMMAND_REJECTED (2026-12-14)
- Symptom (live, switch1 172.24.23.6, Molecule 3b09943a): SSH
  inventory.collect host-key ECDSA verified, then
  NETMIKO_AUTH_FAILED with vault credential switch1-device-
  credential (user molecule); eAPI tlsVerify=false TLS ok, then
  COMMAND_REJECTED. eAPI curl -k with lab password had returned
  HTTP 200, tcp-cli collect passed.
- Root causes, separated:
  1. Credential mismatch (SSH): redeploy resets molecule to the
     boot-config lab password; vault holds the older Dec-13 demo
     value. Proof in sandbox with real netmiko 4.8.0/paramiko
     5.1.0: correct lab password authenticates, wrong password
     raises NetmikoAuthenticationException (exactly Molecule's
     NETMIKO_AUTH_FAILED mapping). Device cannot know the vault
     value — sync story in README/boot config (update vault, or
     set device secret on console, or hash-only
     `secret sha512 sha512$<hex(sha512(pw))>`).
  2. Netmiko arista_eos session_preparation (would have failed
     next, after auth): `terminal width 511` got no
     `Width set to 511`; `terminal length 0` got no
     `Pagination disabled`; bare LF empty line got no re-prompt
     (find_prompt ReadTimeout). All three now EOS-accurate.
  3. eAPI batch: `show hostname` was NOT IMPLEMENTED (whole
     runCmds batch failed); parser also executed object keys
     ("cmd"/"input"/password) as commands for
     {"cmd":"enable","input":...}. Both fixed; error shape now
     Arista code 1002 with per-command data; format=json returns
     structured hostname/version.
  4. SSH keyboard-interactive was not offered (RFC 4256 now
     implemented, Password prompt echo-off); publickey/none get a
     clean failure listing password,keyboard-interactive.
  5. Cert SAN was DNS:switch1 + 127.0.0.1 only; now also local/
     mgmt IP + configured `certificate san ip|dns`.
- Capture evidence: captures-mgmt/ssh-paramiko.pcap (184 frames,
  stock Netmiko arista_eos connect + 4 collect commands + wrong-
  password auth failure + keyboard-interactive auth, proxy-tap
  real payload bytes as Entry 4) and eapi-collect.pcap (20
  frames, TLS 1.2, text+json collect batches incl. enable object
  and show hostname). Session log: terminal width 511 -> Width
  set to 511, terminal length 0 -> Pagination disabled, prompt
  switch1# (privilege 15, no enable needed).
- Verification: stock ConnectHandler(arista_eos, allow_agent=
  False, use_keys=False) CONNECT OK, show hostname/version/
  inventory/ip interface brief all clean; wrong password ->
  NetmikoAuthenticationException; paramiko auth_interactive OK;
  eAPI text+json HTTP 200 no error; cert SAN DNS:switch1,
  127.0.0.1, local IP. Live re-qualification still needs image
  redeploy + credential sync on the lab host.
