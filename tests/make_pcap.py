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


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Использование: python3 tests/make_pcap.py <каталог>")
        sys.exit(2)
    build(sys.argv[1])
