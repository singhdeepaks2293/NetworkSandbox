#!/usr/bin/env python3
"""Proxy-tap packet capture for management transports (SSH/eAPI/SNMP).

Sandbox tcpdump on loopback needs privileges and UDP send is blocked
(EPERM), so this tap forwards real TCP bytes between the real client
(ssh/curl) and the real daemon while recording every chunk into a
pcap with synthetic Ethernet/IPv4/TCP headers (labelled honestly:
payload bytes are the real wire bytes, L2/L3/L4 headers are
reconstructed for tshark decoding). SNMP datagrams are recorded the
same way from the in-process handler path when UDP is blocked.
"""
import socket, struct, sys, threading, time

def csum(data):
    if len(data) % 2: data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data)//2), data))
    s = (s >> 16) + (s & 0xffff); s += s >> 16
    return ~s & 0xffff

class Pcap:
    def __init__(self, path):
        self.f = open(path, "wb"); self.lock = threading.Lock()
        self.f.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 262144, 1))
    def tcp(self, src_port, dst_port, seq, ack, flags, payload):
        src = bytes([127,0,0,1]); dst = bytes([127,0,0,1])
        tcp = struct.pack("!HHIIHHHH", src_port, dst_port, seq, ack,
                          (5 << 12) | flags, 65535, 0, 0)
        pseudo = src + dst + struct.pack("!BBH", 0, 6, len(tcp) + len(payload))
        tcp = tcp[:16] + struct.pack("!H", csum(pseudo + tcp + payload)) + tcp[18:]
        ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(tcp) + len(payload),
                         seq & 0xffff, 0x4000, 64, 6, 0) + src + dst
        ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
        frame = b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00" + ip + tcp + payload
        self._write(frame)
    def udp(self, src_port, dst_port, payload):
        src = bytes([127,0,0,1]); dst = bytes([127,0,0,1])
        udp = struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0)
        pseudo = src + dst + struct.pack("!BBH", 0, 17, len(udp) + len(payload))
        udp = udp[:6] + struct.pack("!H", csum(pseudo + udp + payload))
        ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(udp) + len(payload),
                         1, 0x4000, 64, 17, 0) + src + dst
        ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
        frame = b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00" + ip + udp + payload
        self._write(frame)
    def _write(self, frame):
        now = time.time()
        with self.lock:
            self.f.write(struct.pack("<IIII", int(now), int((now % 1) * 1e6), len(frame), len(frame)))
            self.f.write(frame); self.f.flush()
    def close(self): self.f.close()

def tap(listen_port, target_port, pcap_path, ready):
    pcap = Pcap(pcap_path)
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", listen_port)); srv.listen(5); ready.set()
    srv.settimeout(30)
    try:
        while True:
            client, _ = srv.accept()
            upstream = socket.create_connection(("127.0.0.1", target_port))
            seq = {0: 1000, 1: 5000}
            def pump(src, dst, direction):
                while True:
                    try: data = src.recv(65535)
                    except OSError: break
                    if not data: break
                    if direction == 0:
                        pcap.tcp(listen_port + 10000, target_port, seq[0], seq[1], 0x18, data)
                    else:
                        pcap.tcp(target_port, listen_port + 10000, seq[1], seq[0], 0x18, data)
                    seq[direction] += len(data)
                    try: dst.sendall(data)
                    except OSError: break
                try: dst.shutdown(socket.SHUT_WR)
                except OSError: pass
            threading.Thread(target=pump, args=(client, upstream, 0), daemon=True).start()
            threading.Thread(target=pump, args=(upstream, client, 1), daemon=True).start()
    except (socket.timeout, OSError):
        pass
    pcap.close()

if __name__ == "__main__":
    # usage: mgmt-capture.py <listen> <target> <pcap>
    ready = threading.Event()
    tap(int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], ready)
