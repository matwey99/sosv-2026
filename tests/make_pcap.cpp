#include <algorithm>
#include <cmath>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

void put16(Bytes& out, uint16_t v) {
    out.push_back(static_cast<unsigned char>((v >> 8) & 0xFF));
    out.push_back(static_cast<unsigned char>(v & 0xFF));
}

void put32(Bytes& out, uint32_t v) {
    out.push_back(static_cast<unsigned char>((v >> 24) & 0xFF));
    out.push_back(static_cast<unsigned char>((v >> 16) & 0xFF));
    out.push_back(static_cast<unsigned char>((v >> 8) & 0xFF));
    out.push_back(static_cast<unsigned char>(v & 0xFF));
}

void append(Bytes& out, const Bytes& part) {
    out.insert(out.end(), part.begin(), part.end());
}

void appendText(Bytes& out, const std::string& text) {
    out.insert(out.end(), text.begin(), text.end());
}

Bytes ipv4Bytes(const std::string& text) {
    Bytes out;
    std::size_t start = 0;
    while (start <= text.size()) {
        const std::size_t dot = text.find('.', start);
        const std::string part = text.substr(start, dot == std::string::npos ? std::string::npos : dot - start);
        out.push_back(static_cast<unsigned char>(std::stoi(part)));
        if (dot == std::string::npos) break;
        start = dot + 1;
    }
    return out;
}

Bytes ethernet(const Bytes& payload, uint16_t ethertype = 0x0800) {
    Bytes out = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x02,
                  0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
    put16(out, ethertype);
    append(out, payload);
    return out;
}

Bytes ipv4Header(const std::string& src, const std::string& dst, int proto,
                 const Bytes& payload, uint16_t ident = 1) {
    Bytes out;
    out.push_back(0x45);
    out.push_back(0);
    put16(out, static_cast<uint16_t>(20 + payload.size()));
    put16(out, ident);
    put16(out, 0);
    out.push_back(64);
    out.push_back(static_cast<unsigned char>(proto));
    put16(out, 0);
    append(out, ipv4Bytes(src));
    append(out, ipv4Bytes(dst));
    append(out, payload);
    return out;
}

Bytes tcpHeader(uint16_t sport, uint16_t dport, unsigned flags, uint32_t seq = 1) {
    Bytes out;
    put16(out, sport);
    put16(out, dport);
    put32(out, seq);
    put32(out, 0);
    out.push_back(0x50);
    out.push_back(static_cast<unsigned char>(flags));
    put16(out, 65535);
    put16(out, 0);
    put16(out, 0);
    return out;
}

Bytes tcpPacket(const std::string& src, const std::string& dst, uint16_t dport,
                unsigned flags = 0x02, uint16_t sport = 40000) {
    const Bytes tcp = tcpHeader(sport, dport, flags);
    return ethernet(ipv4Header(src, dst, 6, tcp));
}

Bytes tcpDataPacket(const std::string& src, const std::string& dst, uint16_t dport,
                    const Bytes& payload, uint16_t sport = 40000, unsigned flags = 0x18) {
    Bytes tcp = tcpHeader(sport, dport, flags);
    append(tcp, payload);
    return ethernet(ipv4Header(src, dst, 6, tcp));
}

Bytes icmpPacket(const std::string& src, const std::string& dst, uint16_t seq) {
    Bytes icmp;
    icmp.push_back(8);
    icmp.push_back(0);
    put16(icmp, 0);
    put16(icmp, 0x1234);
    put16(icmp, seq);
    return ethernet(ipv4Header(src, dst, 1, icmp));
}

Bytes dnsEncodeName(const std::string& name) {
    Bytes out;
    std::size_t start = 0;
    while (start <= name.size()) {
        const std::size_t dot = name.find('.', start);
        const std::string label = name.substr(start, dot == std::string::npos ? std::string::npos : dot - start);
        out.push_back(static_cast<unsigned char>(label.size()));
        appendText(out, label);
        if (dot == std::string::npos) break;
        start = dot + 1;
    }
    out.push_back(0);
    return out;
}

Bytes dnsQueryPacket(const std::string& src, const std::string& dst,
                     const std::string& name, uint16_t txid = 1, uint16_t sport = 53000) {
    Bytes payload;
    put16(payload, txid);
    put16(payload, 0x0100);
    put16(payload, 1);
    put16(payload, 0);
    put16(payload, 0);
    put16(payload, 0);
    append(payload, dnsEncodeName(name));
    put16(payload, 1);
    put16(payload, 1);

    Bytes udp;
    put16(udp, sport);
    put16(udp, 53);
    put16(udp, static_cast<uint16_t>(8 + payload.size()));
    put16(udp, 0);
    append(udp, payload);
    return ethernet(ipv4Header(src, dst, 17, udp));
}

Bytes tlsClientHello(const std::string& host) {
    Bytes name(host.begin(), host.end());
    Bytes sniBody;
    put16(sniBody, static_cast<uint16_t>(name.size() + 3));
    sniBody.push_back(0);
    put16(sniBody, static_cast<uint16_t>(name.size()));
    append(sniBody, name);
    Bytes sniExt;
    put16(sniExt, 0);
    put16(sniExt, static_cast<uint16_t>(sniBody.size()));
    append(sniExt, sniBody);

    Bytes body;
    body.push_back(0x03);
    body.push_back(0x03);
    for (int i = 0; i < 32; ++i) body.push_back(0);
    body.push_back(0);
    put16(body, 2);
    body.push_back(0x00);
    body.push_back(0x2F);
    body.push_back(1);
    body.push_back(0);
    put16(body, static_cast<uint16_t>(sniExt.size()));
    append(body, sniExt);

    Bytes handshake;
    handshake.push_back(1);
    handshake.push_back(static_cast<unsigned char>((body.size() >> 16) & 0xFF));
    handshake.push_back(static_cast<unsigned char>((body.size() >> 8) & 0xFF));
    handshake.push_back(static_cast<unsigned char>(body.size() & 0xFF));
    append(handshake, body);

    Bytes out = { 0x16, 0x03, 0x01 };
    put16(out, static_cast<uint16_t>(handshake.size()));
    append(out, handshake);
    return out;
}

Bytes httpGetPayload(const std::string& host) {
    const std::string text = "GET / HTTP/1.1\r\nHost: " + host +
                             "\r\nUser-Agent: sosv-demo\r\n\r\n";
    return Bytes(text.begin(), text.end());
}

void writePcap(const std::string& path,
               const std::vector<std::pair<double, Bytes>>& packets) {
    std::ofstream f(path, std::ios::out | std::ios::binary | std::ios::trunc);
    if (!f) throw std::runtime_error("не удалось открыть " + path);
    Bytes hdr;
    hdr.push_back(0xD4);
    hdr.push_back(0xC3);
    hdr.push_back(0xB2);
    hdr.push_back(0xA1);
    hdr.push_back(2);
    hdr.push_back(0);
    hdr.push_back(4);
    hdr.push_back(0);
    for (int i = 0; i < 8; ++i) hdr.push_back(0);
    hdr.push_back(0xFF);
    hdr.push_back(0xFF);
    hdr.push_back(0);
    hdr.push_back(0);
    hdr.push_back(1);
    hdr.push_back(0);
    hdr.push_back(0);
    hdr.push_back(0);
    f.write(reinterpret_cast<const char*>(hdr.data()), static_cast<std::streamsize>(hdr.size()));

    for (const auto& item : packets) {
        const double ts = item.first;
        const Bytes& data = item.second;
        uint32_t sec = static_cast<uint32_t>(ts);
        uint32_t usec = static_cast<uint32_t>(std::llround((ts - static_cast<double>(sec)) * 1000000.0));
        if (usec >= 1000000U) {
            ++sec;
            usec -= 1000000U;
        }
        Bytes rec;
        rec.push_back(static_cast<unsigned char>(sec & 0xFF));
        rec.push_back(static_cast<unsigned char>((sec >> 8) & 0xFF));
        rec.push_back(static_cast<unsigned char>((sec >> 16) & 0xFF));
        rec.push_back(static_cast<unsigned char>((sec >> 24) & 0xFF));
        rec.push_back(static_cast<unsigned char>(usec & 0xFF));
        rec.push_back(static_cast<unsigned char>((usec >> 8) & 0xFF));
        rec.push_back(static_cast<unsigned char>((usec >> 16) & 0xFF));
        rec.push_back(static_cast<unsigned char>((usec >> 24) & 0xFF));
        const uint32_t len = static_cast<uint32_t>(data.size());
        for (int i = 0; i < 4; ++i) rec.push_back(static_cast<unsigned char>((len >> (8 * i)) & 0xFF));
        for (int i = 0; i < 4; ++i) rec.push_back(static_cast<unsigned char>((len >> (8 * i)) & 0xFF));
        f.write(reinterpret_cast<const char*>(rec.data()), static_cast<std::streamsize>(rec.size()));
        f.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    }
    if (!f) throw std::runtime_error("ошибка записи " + path);
}

class Builder {
public:
    explicit Builder(const std::string& dir) : dir_(dir) {
        std::filesystem::create_directories(dir_);
    }

    std::string path(const std::string& name) const {
        return (std::filesystem::path(dir_) / name).string();
    }

    void build() const {
        std::vector<std::pair<double, Bytes>> scan;
        for (int i = 0; i < 20; ++i)
            scan.emplace_back(base_ + i * 0.15,
                              tcpPacket("10.0.0.5", "10.0.0.10", static_cast<uint16_t>(i + 1),
                                        0x02, static_cast<uint16_t>(41000 + i)));
        writePcap(path("scan.pcap"), scan);

        std::vector<std::pair<double, Bytes>> brute;
        for (int i = 0; i < 5; ++i)
            brute.emplace_back(base_ + 4 + i * 0.8,
                               tcpPacket("192.168.1.50", "10.0.0.10", 22, 0x02,
                                         static_cast<uint16_t>(50000 + i)));
        writePcap(path("brute.pcap"), brute);

        std::vector<std::pair<double, Bytes>> ddos;
        for (int i = 0; i < 100; ++i)
            ddos.emplace_back(base_ + 8 + i * 0.02,
                              tcpPacket("198.51.100.7", "10.0.0.10", 80, 0x02,
                                        static_cast<uint16_t>(42000 + i)));
        writePcap(path("ddos.pcap"), ddos);

        std::vector<std::pair<double, Bytes>> c2;
        c2.emplace_back(base_ + 1.0, tcpPacket("10.0.0.66", "203.0.113.5", 4444));
        writePcap(path("c2.pcap"), c2);

        std::vector<std::pair<double, Bytes>> icmp;
        for (int i = 0; i < 50; ++i)
            icmp.emplace_back(base_ + 20 + i * 0.04,
                              icmpPacket("10.0.0.77", "10.0.0.10", static_cast<uint16_t>(i)));
        writePcap(path("icmp.pcap"), icmp);

        std::vector<std::pair<double, Bytes>> xmas;
        xmas.emplace_back(base_ + 30, tcpPacket("10.0.0.88", "10.0.0.10", 80, 0x29));
        writePcap(path("xmas.pcap"), xmas);

        std::vector<std::pair<double, Bytes>> clean;
        for (int i = 0; i < 6; ++i) {
            const std::string host = "10.1.0." + std::to_string(1 + i / 2);
            clean.emplace_back(base_ + 40 + i * 0.5, tcpPacket(host, "10.0.0.10", 80));
        }
        writePcap(path("clean.pcap"), clean);

        std::ofstream corrupt(path("corrupt.pcap"), std::ios::out | std::ios::binary | std::ios::trunc);
        corrupt << "not a pcap file\n";

        std::vector<std::pair<double, Bytes>> attack;
        for (int i = 0; i < 20; ++i)
            attack.emplace_back(base_ + i * 0.15,
                                tcpPacket("10.0.0.5", "10.0.0.10", static_cast<uint16_t>(i + 1),
                                          0x02, static_cast<uint16_t>(41000 + i)));
        for (int i = 0; i < 5; ++i)
            attack.emplace_back(base_ + 4 + i * 0.8,
                                tcpPacket("192.168.1.50", "10.0.0.10", 22, 0x02,
                                          static_cast<uint16_t>(50000 + i)));
        for (int i = 0; i < 100; ++i)
            attack.emplace_back(base_ + 8 + i * 0.02,
                                tcpPacket("198.51.100.7", "10.0.0.10", 80, 0x02,
                                          static_cast<uint16_t>(42000 + i)));
        attack.emplace_back(base_ + 1.0, tcpPacket("10.0.0.66", "203.0.113.5", 4444));
        for (int i = 0; i < 25; ++i)
            attack.emplace_back(base_ + 10 + i * 0.5,
                                dnsQueryPacket("10.0.0.77", "10.0.0.10",
                                               "n" + std::to_string(i) + ".tunnel.example",
                                               static_cast<uint16_t>(100 + i),
                                               static_cast<uint16_t>(53000 + i)));
        attack.emplace_back(base_ + 2.0,
                            dnsQueryPacket("10.0.0.88", "10.0.0.10", "update.bad-c2.example", 200));
        attack.emplace_back(base_ + 3.0,
                            tcpDataPacket("10.0.0.89", "203.0.113.10", 443,
                                          tlsClientHello("update.bad-c2.example"), 43000));
        attack.emplace_back(base_ + 4.0,
                            tcpDataPacket("10.0.0.90", "203.0.113.10", 80,
                                          httpGetPayload("update.bad-c2.example"), 43001));
        for (int i = 0; i < 50; ++i)
            attack.emplace_back(base_ + 20 + i * 0.04,
                                icmpPacket("10.0.0.91", "10.0.0.10", static_cast<uint16_t>(i)));
        attack.emplace_back(base_ + 30.0,
                            dnsQueryPacket("10.1.0.2", "10.0.0.10", "example.org", 300, 53100));
        std::stable_sort(attack.begin(), attack.end(),
                         [](const auto& a, const auto& b) { return a.first < b.first; });
        writePcap(path("demo_attack.pcap"), attack);
    }

private:
    std::string dir_;
    double base_ = []() {
        std::tm t {};
        t.tm_year = 126;
        t.tm_mon = 10;
        t.tm_mday = 27;
        t.tm_hour = 9;
        t.tm_min = 15;
        t.tm_sec = 0;
        t.tm_isdst = -1;
        return static_cast<double>(std::mktime(&t));
    }();
};

}

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cout << "Использование: tests/make_pcap <каталог>\n";
        return 2;
    }
    try {
        Builder(argv[1]).build();
    } catch (const std::exception& e) {
        std::cerr << "Ошибка: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
