#!/usr/bin/env python3
import os
import struct
import sys
import time

BASE = time.mktime((2026, 11, 27, 9, 15, 0, 0, 0, -1))
DST_MAC = b"\x02\x00\x00\x00\x00\x02"
SRC_MAC = b"\x02\x00\x00\x00\x00\x01"


def ipv4_bytes(text):
    return bytes(int(x) for x in text.split("."))


def ethernet(payload, ethertype=0x0800):
    return DST_MAC + SRC_MAC + struct.pack("!H", ethertype) + payload


def ipv4_header(src, dst, proto, payload, ident=1):
    total = 20 + len(payload)
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, ident, 0, 64, proto, 0,
                       ipv4_bytes(src), ipv4_bytes(dst)) + payload


def tcp_header(sport, dport, flags, seq=1):
    return struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 0x50, flags,
                       65535, 0, 0)


def tcp_packet(src, dst, dport, flags=0x02, sport=40000):
    payload = tcp_header(sport, dport, flags)
    return ethernet(ipv4_header(src, dst, 6, payload))


def tcp_data_packet(src, dst, dport, payload, sport=40000, flags=0x18):
    segment = tcp_header(sport, dport, flags)
    return ethernet(ipv4_header(src, dst, 6, segment + payload))


def dns_encode_name(name):
    out = b""
    for label in name.split("."):
        raw = label.encode("ascii")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def dns_query_packet(src, dst, name, txid=1, sport=53000):
    payload = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    payload += dns_encode_name(name) + struct.pack("!HH", 1, 1)
    udp = struct.pack("!HHHH", sport, 53, 8 + len(payload), 0) + payload
    return ethernet(ipv4_header(src, dst, 17, udp))


def tls_client_hello(host):
    name = host.encode("ascii")
    sni_body = struct.pack("!H", len(name) + 3) + b"\x00" + struct.pack("!H", len(name)) + name
    sni_ext = struct.pack("!HH", 0, len(sni_body)) + sni_body
    body = (b"\x03\x03" + b"\x00" * 32 + b"\x00" + struct.pack("!H", 2) + b"\x00\x2f" +
            b"\x01\x00" + struct.pack("!H", len(sni_ext)) + sni_ext)
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def http_get_payload(host):
    return ("GET / HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: sosv-demo\r\n\r\n").encode("ascii")


def icmp_packet(src, dst, seq):
    payload = struct.pack("!BBHHH", 8, 0, 0, 0x1234, seq & 0xFFFF)
    return ethernet(ipv4_header(src, dst, 1, payload))


def write_pcap(path, packets):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, data in packets:
            sec = int(ts)
            usec = int(round((ts - sec) * 1000000))
            if usec >= 1000000:
                sec += 1
                usec -= 1000000
            f.write(struct.pack("<IIII", sec, usec, len(data), len(data)))
            f.write(data)


def build(outdir):
    os.makedirs(outdir, exist_ok=True)

    def path(name):
        return os.path.join(outdir, name)

    scan = [(BASE + i * 0.15, tcp_packet("10.0.0.5", "10.0.0.10", i + 1))
            for i in range(20)]
    write_pcap(path("scan.pcap"), scan)

    brute = [(BASE + i * 0.8,
              tcp_packet("192.168.1.50", "10.0.0.10", 22, 0x02, 50000 + i))
             for i in range(5)]
    write_pcap(path("brute.pcap"), brute)

    ddos = [(BASE + i * 0.02, tcp_packet("198.51.100.7", "10.0.0.10", 80))
            for i in range(100)]
    write_pcap(path("ddos.pcap"), ddos)

    write_pcap(path("c2.pcap"),
               [(BASE, tcp_packet("10.0.0.66", "203.0.113.5", 4444))])

    icmp = [(BASE + i * 0.04, icmp_packet("10.0.0.77", "10.0.0.10", i))
            for i in range(50)]
    write_pcap(path("icmp.pcap"), icmp)

    write_pcap(path("xmas.pcap"),
               [(BASE, tcp_packet("10.0.0.88", "10.0.0.10", 80, 0x29))])

    clean = [(BASE + i * 0.5,
              tcp_packet("10.1.0.%d" % (1 + i // 2), "10.0.0.10", 80))
             for i in range(6)]
    write_pcap(path("clean.pcap"), clean)

    with open(path("corrupt.pcap"), "w", encoding="ascii") as f:
        f.write("not a pcap file\n")

    attack = []
    for i in range(20):
        attack.append((BASE + i * 0.15,
                       tcp_packet("10.0.0.5", "10.0.0.10", i + 1, 0x02, 41000 + i)))
    for i in range(5):
        attack.append((BASE + 4 + i * 0.8,
                       tcp_packet("192.168.1.50", "10.0.0.10", 22, 0x02, 50000 + i)))
    for i in range(100):
        attack.append((BASE + 8 + i * 0.02,
                       tcp_packet("198.51.100.7", "10.0.0.10", 80, 0x02, 42000 + i)))
    attack.append((BASE + 1, tcp_packet("10.0.0.66", "203.0.113.5", 4444)))
    for i in range(25):
        attack.append((BASE + 10 + i * 0.5,
                       dns_query_packet("10.0.0.77", "10.0.0.10", "n%d.tunnel.example" % i,
                                        txid=100 + i, sport=53000 + i)))
    attack.append((BASE + 2, dns_query_packet("10.0.0.88", "10.0.0.10",
                                               "update.bad-c2.example", txid=200)))
    attack.append((BASE + 3, tcp_data_packet("10.0.0.89", "203.0.113.10", 443,
                                             tls_client_hello("update.bad-c2.example"),
                                             sport=43000)))
    attack.append((BASE + 4, tcp_data_packet("10.0.0.90", "203.0.113.10", 80,
                                             http_get_payload("update.bad-c2.example"),
                                             sport=43001)))
    for i in range(50):
        attack.append((BASE + 20 + i * 0.04,
                       icmp_packet("10.0.0.91", "10.0.0.10", i)))
    attack.append((BASE + 30, dns_query_packet("10.1.0.2", "10.0.0.10", "example.org",
                                               txid=300, sport=53100)))
    attack.sort(key=lambda item: item[0])
    write_pcap(path("demo_attack.pcap"), attack)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Использование: python3 tests/make_pcap.py <каталог>")
        sys.exit(2)
    build(sys.argv[1])
