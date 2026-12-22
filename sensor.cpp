#include "sensor.h"

#include "core.h"
#include "fileio.h"

#include <algorithm>
#include <arpa/inet.h>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <deque>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>

#ifdef HAVE_SENSOR
#include <pcap.h>
#endif

namespace sensor {

namespace {

std::string trim(const std::string& s) {
    const std::size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return "";
    const std::size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

std::string lowerStr(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::vector<std::string> splitComma(const std::string& text) {
    std::vector<std::string> out;
    std::size_t start = 0;
    while (start <= text.size()) {
        const std::size_t comma = text.find(',', start);
        const std::string part = trim(text.substr(start, comma == std::string::npos
                                                          ? std::string::npos
                                                          : comma - start));
        if (!part.empty()) out.push_back(part);
        if (comma == std::string::npos) break;
        start = comma + 1;
    }
    return out;
}

bool parseIntValue(const std::string& s, int& out) {
    if (s.empty()) return false;
    char* end = nullptr;
    errno = 0;
    const long v = std::strtol(s.c_str(), &end, 10);
    if (errno != 0 || end == s.c_str() || *end != '\0' ||
        v < static_cast<long>(INT_MIN) || v > static_cast<long>(INT_MAX))
        return false;
    out = static_cast<int>(v);
    return true;
}

bool parseIntRange(const std::string& s, int minV, int maxV, int& out) {
    int v = 0;
    if (!parseIntValue(s, v) || v < minV || v > maxV) return false;
    out = v;
    return true;
}

std::string rulesLineError(int lineNo, const std::string& key) {
    return "rules.ini, строка " + std::to_string(lineNo) + ": неверное значение " + key;
}

std::string stripTrailingDot(std::string s) {
    while (!s.empty() && s.back() == '.') s.pop_back();
    return s;
}

bool domainMatches(const std::string& host, const std::string& domain) {
    const std::string h = stripTrailingDot(lowerStr(host));
    const std::string d = stripTrailingDot(lowerStr(domain));
    if (h.empty() || d.empty()) return false;
    if (h == d) return true;
    return h.size() > d.size() + 1 &&
           h.compare(h.size() - d.size(), d.size(), d) == 0 &&
           h[h.size() - d.size() - 1] == '.';
}

bool matchesAnyDomain(const std::string& host, const std::vector<std::string>& domains) {
    for (const std::string& d : domains)
        if (domainMatches(host, d)) return true;
    return false;
}

std::string baseDomain(const std::string& name) {
    const std::string h = stripTrailingDot(lowerStr(name));
    const std::size_t last = h.rfind('.');
    if (last == std::string::npos) return h;
    const std::size_t prev = h.rfind('.', last - 1);
    if (prev == std::string::npos) return h;
    return h.substr(prev + 1);
}

#ifdef HAVE_SENSOR

constexpr std::size_t kMaxObservations = 5000;

struct Observation {
    double ts = 0.0;
    int proto = 0;
    int dstPort = 0;
    unsigned flags = 0;
    int icmpType = 0;
    int icmpCode = 0;
    std::string dnsName;
};

struct PacketInfo {
    char srcIp[16] = "";
    char dstIp[16] = "";
    int proto = 0;
    int srcPort = 0;
    int dstPort = 0;
    unsigned tcpFlags = 0;
    int icmpType = 0;
    int icmpCode = 0;
    const unsigned char* payload = nullptr;
    std::size_t payloadLen = 0;
};

void put16le(std::vector<unsigned char>& out, uint16_t v) {
    out.push_back(static_cast<unsigned char>(v & 0xFF));
    out.push_back(static_cast<unsigned char>((v >> 8) & 0xFF));
}

void put32le(std::vector<unsigned char>& out, uint32_t v) {
    out.push_back(static_cast<unsigned char>(v & 0xFF));
    out.push_back(static_cast<unsigned char>((v >> 8) & 0xFF));
    out.push_back(static_cast<unsigned char>((v >> 16) & 0xFF));
    out.push_back(static_cast<unsigned char>((v >> 24) & 0xFF));
}

bool appendAlertFrame(const std::string& path, int dlt, double ts,
                      const unsigned char* data, std::size_t len, int origLen,
                      std::string& err) {
    if (data == nullptr || len == 0) return true;
    std::ifstream in(path, std::ios::binary);
    bool exists = in.good();
    std::streamoff fileSize = 0;
    if (exists) {
        in.seekg(0, std::ios::end);
        fileSize = in.tellg();
    }
    std::ofstream f(path, std::ios::binary | std::ios::app);
    if (!f) {
        err = "не удалось открыть alerts.pcap для записи";
        return false;
    }
    if (!exists || fileSize == 0) {
        std::vector<unsigned char> hdr;
        put32le(hdr, 0xA1B2C3D4U);
        put16le(hdr, 2);
        put16le(hdr, 4);
        put32le(hdr, 0);
        put32le(hdr, 0);
        put32le(hdr, 65535);
        put32le(hdr, static_cast<uint32_t>(dlt));
        f.write(reinterpret_cast<const char*>(hdr.data()),
                static_cast<std::streamsize>(hdr.size()));
    }
    uint32_t sec = static_cast<uint32_t>(ts);
    uint32_t usec = static_cast<uint32_t>((ts - static_cast<double>(sec)) * 1000000.0 + 0.5);
    if (usec >= 1000000U) {
        ++sec;
        usec -= 1000000U;
    }
    std::vector<unsigned char> rh;
    put32le(rh, sec);
    put32le(rh, usec);
    put32le(rh, static_cast<uint32_t>(len));
    put32le(rh, static_cast<uint32_t>(origLen > 0 ? origLen : static_cast<int>(len)));
    f.write(reinterpret_cast<const char*>(rh.data()),
            static_cast<std::streamsize>(rh.size()));
    f.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(len));
    if (!f) {
        err = "ошибка записи alerts.pcap";
        return false;
    }
    return true;
}

void copyDescription(char dst[128], const std::string& src) {
    const std::size_t limit = 127;
    std::size_t n = 0;
    while (n < src.size() && n < limit) {
        const unsigned char c = static_cast<unsigned char>(src[n]);
        std::size_t seq = 1;
        if ((c & 0xE0) == 0xC0) seq = 2;
        else if ((c & 0xF0) == 0xE0) seq = 3;
        else if ((c & 0xF8) == 0xF0) seq = 4;
        if (n + seq > limit) break;
        n += seq;
    }
    std::memcpy(dst, src.data(), n);
    dst[n] = '\0';
}

uint64_t packDateTime(double ts) {
    const time_t t = static_cast<time_t>(ts);
    struct tm tmv {};
    localtime_r(&t, &tmv);
    return static_cast<uint64_t>(tmv.tm_year + 1900) * 100000000ULL
         + static_cast<uint64_t>(tmv.tm_mon + 1) * 1000000ULL
         + static_cast<uint64_t>(tmv.tm_mday) * 10000ULL
         + static_cast<uint64_t>(tmv.tm_hour) * 100ULL
         + static_cast<uint64_t>(tmv.tm_min);
}

bool supportedDataLink(int dlt) {
    return dlt == DLT_EN10MB || dlt == DLT_NULL || dlt == DLT_LOOP ||
           dlt == DLT_LINUX_SLL || dlt == DLT_RAW;
}

bool dataLinkIpv4Offset(int dlt, const unsigned char* data, std::size_t len,
                        std::size_t& off) {
    off = 0;
    if (dlt == DLT_EN10MB) {
        if (len < 14) return false;
        unsigned et = (static_cast<unsigned>(data[12]) << 8) | data[13];
        std::size_t pos = 14;
        int tags = 0;
        while ((et == 0x8100 || et == 0x88A8 || et == 0x9100) && tags < 4) {
            if (pos + 4 > len) return false;
            et = (static_cast<unsigned>(data[pos + 2]) << 8) | data[pos + 3];
            pos += 4;
            ++tags;
        }
        if (et != 0x0800) return false;
        off = pos;
        return true;
    }
    if (dlt == DLT_NULL) {
        if (len < 4) return false;
        uint32_t family = 0;
        std::memcpy(&family, data, sizeof family);
        if (family != static_cast<uint32_t>(AF_INET)) return false;
        off = 4;
        return true;
    }
    if (dlt == DLT_LOOP) {
        if (len < 4) return false;
        uint32_t family = 0;
        std::memcpy(&family, data, sizeof family);
        if (ntohl(family) != static_cast<uint32_t>(AF_INET)) return false;
        off = 4;
        return true;
    }
    if (dlt == DLT_LINUX_SLL) {
        if (len < 16) return false;
        unsigned et = (static_cast<unsigned>(data[14]) << 8) | data[15];
        std::size_t pos = 16;
        int tags = 0;
        while ((et == 0x8100 || et == 0x88A8 || et == 0x9100) && tags < 4) {
            if (pos + 4 > len) return false;
            et = (static_cast<unsigned>(data[pos + 2]) << 8) | data[pos + 3];
            pos += 4;
            ++tags;
        }
        if (et != 0x0800) return false;
        off = pos;
        return true;
    }
    if (dlt == DLT_RAW) {
        if (len < 1) return false;
        if ((data[0] >> 4) != 4) return false;
        off = 0;
        return true;
    }
    return false;
}

bool parseIpv4(const unsigned char* data, std::size_t len, std::size_t off,
               PacketInfo& p) {
    if (off + 20 > len) return false;
    const unsigned char* b = data + off;
    if ((b[0] >> 4) != 4) return false;
    const std::size_t ihl = static_cast<std::size_t>(b[0] & 0x0F) * 4;
    if (ihl < 20) return false;
    if (off + ihl > len) return false;
    const std::size_t totalLen = (static_cast<std::size_t>(b[2]) << 8) | b[3];
    if (totalLen < ihl) return false;
    const unsigned frag = (static_cast<unsigned>(b[6]) << 8) | b[7];
    if ((frag & 0x1FFF) != 0) return false;
    p.proto = b[9];
    std::snprintf(p.srcIp, sizeof p.srcIp, "%u.%u.%u.%u", b[12], b[13], b[14], b[15]);
    std::snprintf(p.dstIp, sizeof p.dstIp, "%u.%u.%u.%u", b[16], b[17], b[18], b[19]);

    const std::size_t l4 = off + ihl;
    const std::size_t end = (off + totalLen < len) ? off + totalLen : len;
    if (p.proto == 6) {
        if (l4 + 20 > end) return false;
        const unsigned char* t = data + l4;
        p.srcPort = (static_cast<int>(t[0]) << 8) | t[1];
        p.dstPort = (static_cast<int>(t[2]) << 8) | t[3];
        p.tcpFlags = t[13];
        const std::size_t thl = static_cast<std::size_t>((t[12] >> 4) & 0x0F) * 4;
        if (thl >= 20 && l4 + thl <= end) {
            p.payload = data + l4 + thl;
            p.payloadLen = end - (l4 + thl);
        }
    } else if (p.proto == 17) {
        if (l4 + 8 > end) return false;
        const unsigned char* u = data + l4;
        p.srcPort = (static_cast<int>(u[0]) << 8) | u[1];
        p.dstPort = (static_cast<int>(u[2]) << 8) | u[3];
        p.payload = data + l4 + 8;
        p.payloadLen = end - (l4 + 8);
    } else if (p.proto == 1) {
        if (l4 + 2 > end) return false;
        const unsigned char* ic = data + l4;
        p.icmpType = ic[0];
        p.icmpCode = ic[1];
    }
    return true;
}

bool parseDnsQuestion(const unsigned char* msg, std::size_t len, std::string& name) {
    name.clear();
    if (msg == nullptr || len < 12) return false;
    if ((msg[2] & 0x80U) != 0) return false;
    const unsigned qd = (static_cast<unsigned>(msg[4]) << 8) | msg[5];
    if (qd == 0) return false;
    std::size_t pos = 12;
    std::string result;
    while (pos < len) {
        const unsigned b = msg[pos];
        if (b == 0) {
            ++pos;
            if (result.empty()) return false;
            if (pos + 4 > len) return false;
            name = lowerStr(result);
            return true;
        }
        if ((b & 0xC0U) != 0) return false;
        if (b > 63 || pos + 1 + b > len) return false;
        if (!result.empty()) result.push_back('.');
        result.append(reinterpret_cast<const char*>(msg + pos + 1), b);
        pos += 1 + b;
        if (result.size() > 255) return false;
    }
    return false;
}

bool extractTlsSni(const unsigned char* p, std::size_t len, std::string& sni) {
    sni.clear();
    if (p == nullptr || len < 9) return false;
    if (p[0] != 0x16) return false;
    const std::size_t recLen = (static_cast<std::size_t>(p[3]) << 8) | p[4];
    if (5 + recLen > len) return false;
    const std::size_t end = 5 + recLen;
    if (end < 6 || p[5] != 0x01) return false;
    const std::size_t hsLen = (static_cast<std::size_t>(p[6]) << 16) |
                              (static_cast<std::size_t>(p[7]) << 8) | p[8];
    if (9 + hsLen > end) return false;
    const std::size_t hsEnd = 9 + hsLen;
    std::size_t pos = 9;
    if (pos + 2 + 32 > hsEnd) return false;
    pos += 34;
    if (pos + 1 > hsEnd) return false;
    const std::size_t sid = p[pos++];
    if (pos + sid > hsEnd) return false;
    pos += sid;
    if (pos + 2 > hsEnd) return false;
    const std::size_t cs = (static_cast<std::size_t>(p[pos]) << 8) | p[pos + 1];
    pos += 2;
    if (pos + cs > hsEnd) return false;
    pos += cs;
    if (pos + 1 > hsEnd) return false;
    const std::size_t cm = p[pos++];
    if (pos + cm > hsEnd) return false;
    pos += cm;
    if (pos + 2 > hsEnd) return false;
    const std::size_t extLen = (static_cast<std::size_t>(p[pos]) << 8) | p[pos + 1];
    pos += 2;
    if (pos + extLen > hsEnd) return false;
    const std::size_t extEnd = pos + extLen;
    while (pos + 4 <= extEnd) {
        const unsigned type = (static_cast<unsigned>(p[pos]) << 8) | p[pos + 1];
        const std::size_t l = (static_cast<std::size_t>(p[pos + 2]) << 8) | p[pos + 3];
        pos += 4;
        if (pos + l > extEnd) return false;
        if (type == 0x0000U) {
            if (l < 2) return false;
            const std::size_t listLen = (static_cast<std::size_t>(p[pos]) << 8) | p[pos + 1];
            std::size_t q = pos + 2;
            const std::size_t qEnd = q + listLen;
            if (qEnd > pos + l) return false;
            while (q + 3 <= qEnd) {
                const unsigned nt = p[q];
                const std::size_t nl = (static_cast<std::size_t>(p[q + 1]) << 8) | p[q + 2];
                q += 3;
                if (q + nl > qEnd) return false;
                if (nt == 0 && nl > 0) {
                    sni.assign(reinterpret_cast<const char*>(p + q), nl);
                    sni = stripTrailingDot(lowerStr(sni));
                    return !sni.empty();
                }
                q += nl;
            }
        }
        pos += l;
    }
    return false;
}

bool extractHttpHost(const unsigned char* p, std::size_t len, std::string& host) {
    host.clear();
    if (p == nullptr || len < 8) return false;
    const std::size_t n = std::min<std::size_t>(len, 4096);
    const std::string s(reinterpret_cast<const char*>(p), n);
    if (s.compare(0, 4, "GET ") != 0 && s.compare(0, 5, "POST ") != 0 &&
        s.compare(0, 5, "HEAD ") != 0 && s.compare(0, 4, "PUT ") != 0 &&
        s.compare(0, 8, "CONNECT ") != 0)
        return false;
    std::size_t pos = 0;
    while (pos < s.size()) {
        const std::size_t eol = s.find("\r\n", pos);
        if (eol == std::string::npos) break;
        if (eol == pos) break;
        const std::string line = s.substr(pos, eol - pos);
        if (line.size() >= 5 && lowerStr(line.substr(0, 5)) == "host:") {
            std::string value = trim(line.substr(5));
            if (!value.empty() && value[0] != '[') {
                const std::size_t colon = value.find(':');
                if (colon != std::string::npos) value = value.substr(0, colon);
            }
            value = stripTrailingDot(lowerStr(value));
            if (!value.empty()) {
                host = value;
                return true;
            }
            return false;
        }
        pos = eol + 2;
    }
    return false;
}

int countDistinctSynPorts(const std::deque<Observation>& q, double now, int windowSec) {
    std::set<int> ports;
    const double from = now - windowSec;
    for (auto it = q.rbegin(); it != q.rend(); ++it) {
        if (it->ts < from) break;
        if (it->proto == 6 && (it->flags & 0x02U) && !(it->flags & 0x10U))
            ports.insert(it->dstPort);
    }
    return static_cast<int>(ports.size());
}

int countSynToPort(const std::deque<Observation>& q, double now, int windowSec,
                   int port) {
    int n = 0;
    const double from = now - windowSec;
    for (auto it = q.rbegin(); it != q.rend(); ++it) {
        if (it->ts < from) break;
        if (it->proto == 6 && (it->flags & 0x02U) && !(it->flags & 0x10U) &&
            it->dstPort == port)
            ++n;
    }
    return n;
}

int countIcmpEcho(const std::deque<Observation>& q, double now, int windowSec) {
    int n = 0;
    const double from = now - windowSec;
    for (auto it = q.rbegin(); it != q.rend(); ++it) {
        if (it->ts < from) break;
        if (it->proto == 1 && it->icmpType == 8 && it->icmpCode == 0)
            ++n;
    }
    return n;
}

int countUniqueDnsNames(const std::deque<Observation>& q, double now, int windowSec,
                        const std::string& base) {
    std::set<std::string> names;
    const double from = now - windowSec;
    for (auto it = q.rbegin(); it != q.rend(); ++it) {
        if (it->ts < from) break;
        if (it->proto == 17 && it->dstPort == 53 && !it->dnsName.empty() &&
            baseDomain(it->dnsName) == base)
            names.insert(it->dnsName);
    }
    return static_cast<int>(names.size());
}

class Analyzer {
public:
    Analyzer(const std::string& eventsPath, Summary& summary, int dlt)
        : eventsPath_(eventsPath), summary_(summary), dlt_(dlt) {}

    bool prepare(std::string& err) {
        if (!loadRules("rules.ini", rules_, err)) return false;
        const long n = countEvents(eventsPath_.c_str());
        if (n == -2) {
            err = "файл " + eventsPath_ + " не соответствует формату записей";
            return false;
        }
        try {
            if (n == -1) core::createEmpty(eventsPath_.c_str());
            nextId_ = core::nextId(eventsPath_.c_str());
        } catch (const std::exception& e) {
            err = e.what();
            return false;
        }
        loadBlacklist();
        return true;
    }

    bool feed(const PacketInfo& p, double ts, const unsigned char* raw,
              std::size_t rawLen, int origLen, std::string& err, std::string& rule) {
        rawData_ = raw;
        rawLen_ = rawLen;
        rawOrigLen_ = origLen;
        frameHasAlert_ = false;
        rule.clear();

        const std::string ip(p.srcIp);
        std::deque<Observation>& q = sources_[ip];
        const int maxWindow = std::max({ 60, rules_.portScanWindowSec,
            rules_.bruteWindowSec, rules_.synFloodWindowSec, rules_.icmpFloodWindowSec,
            rules_.dnsTunnelWindowSec });
        while (!q.empty() && q.front().ts < ts - maxWindow) q.pop_front();
        while (q.size() >= kMaxObservations) q.pop_front();

        Observation o;
        o.ts = ts;
        o.proto = p.proto;
        o.dstPort = p.dstPort;
        o.flags = p.tcpFlags;
        o.icmpType = p.icmpType;
        o.icmpCode = p.icmpCode;
        if (p.proto == 17 && p.dstPort == 53 && p.payload != nullptr && p.payloadLen > 0)
            parseDnsQuestion(p.payload, p.payloadLen, o.dnsName);
        q.push_back(o);

        if (p.proto == 6) {
            const bool syn = (p.tcpFlags & 0x02U) != 0;
            const bool ack = (p.tcpFlags & 0x10U) != 0;
            if (!syn && (p.tcpFlags == 0x00U || p.tcpFlags == 0x29U)) {
                const char* desc = (p.tcpFlags == 0x29U)
                    ? "TCP-пакет с флагами FIN+PSH+URG"
                    : "TCP-пакет с нулевыми флагами";
                if (!emit(ip, 5, 2, desc, ts, "bad_tcp", err, rule)) return false;
            }
            if (syn && !ack) {
                if (blacklist_.count(p.dstPort)) {
                    if (!emit(ip, 4, 4, "Обращение к C2-порту " +
                              std::to_string(p.dstPort), ts, "c2_port", err, rule)) return false;
                }
                const int distinct = countDistinctSynPorts(q, ts, rules_.portScanWindowSec);
                if (distinct >= rules_.portScanPorts) {
                    if (!emit(ip, 1, 3, "SYN-сканирование: " +
                              std::to_string(distinct) + " портов", ts, "port_scan", err, rule))
                        return false;
                }
                for (int bp : rules_.brutePorts) {
                    if (p.dstPort != bp) continue;
                    const int attempts = countSynToPort(q, ts, rules_.bruteWindowSec, bp);
                    if (attempts >= rules_.bruteAttempts) {
                        if (!emit(ip, 2, 4, "Подбор пароля: " +
                                  std::to_string(attempts) + " попыток, порт " +
                                  std::to_string(bp), ts, "brute", err, rule)) return false;
                    }
                }
                const int flood = countSynToPort(q, ts, rules_.synFloodWindowSec, p.dstPort);
                if (flood >= rules_.synFloodPackets) {
                    if (!emit(ip, 3, 5, "SYN-флуд: " + std::to_string(flood) +
                              " пакетов, порт " + std::to_string(p.dstPort),
                              ts, "syn_flood", err, rule)) return false;
                }
            }
            if (p.payload != nullptr && p.payloadLen > 0 &&
                !rules_.c2Domains.empty()) {
                std::string host;
                if (p.dstPort == 443 && extractTlsSni(p.payload, p.payloadLen, host)) {
                    if (matchesAnyDomain(host, rules_.c2Domains)) {
                        if (!emit(ip, 4, 5, "Обращение к C2-домену: " + host,
                                  ts, "c2_domain", err, rule)) return false;
                    }
                } else if (p.dstPort == 80 && extractHttpHost(p.payload, p.payloadLen, host)) {
                    if (matchesAnyDomain(host, rules_.c2Domains)) {
                        if (!emit(ip, 4, 5, "Обращение к C2-домену: " + host,
                                  ts, "c2_domain", err, rule)) return false;
                    }
                }
            }
        } else if (p.proto == 17) {
            if (blacklist_.count(p.dstPort)) {
                if (!emit(ip, 4, 4, "Обращение к C2-порту " +
                          std::to_string(p.dstPort), ts, "c2_port", err, rule)) return false;
            }
            if (p.dstPort == 53 && !o.dnsName.empty()) {
                if (!rules_.c2Domains.empty() &&
                    matchesAnyDomain(o.dnsName, rules_.c2Domains)) {
                    if (!emit(ip, 4, 5, "Обращение к C2-домену: " + o.dnsName,
                              ts, "c2_domain", err, rule)) return false;
                }
                const std::string base = baseDomain(o.dnsName);
                const int names = countUniqueDnsNames(q, ts, rules_.dnsTunnelWindowSec, base);
                if (names >= rules_.dnsTunnelNames) {
                    if (!emit(ip, 5, 3, "DNS-туннель: " + std::to_string(names) +
                              " имён", ts, "dns_tunnel", err, rule)) return false;
                }
            }
        } else if (p.proto == 1) {
            if (p.icmpType == 8 && p.icmpCode == 0) {
                const int n = countIcmpEcho(q, ts, rules_.icmpFloodWindowSec);
                if (n >= rules_.icmpFloodPackets) {
                    if (!emit(ip, 5, 2, "ICMP-флуд: " + std::to_string(n) +
                              " пакетов", ts, "icmp_flood", err, rule)) return false;
                }
            }
        }
        return true;
    }

private:
    void loadBlacklist() {
        for (int p : rules_.c2Ports) blacklist_.insert(p);
        std::ifstream f("blacklist.txt");
        if (!f) return;
        std::string line;
        while (std::getline(f, line)) {
            const std::size_t a = line.find_first_not_of(" \t\r\n");
            if (a == std::string::npos || line[a] == '#') continue;
            std::istringstream is(line.substr(a));
            std::string word;
            int port = 0;
            if (is >> word >> port && word == "port" && port > 0 && port <= 65535)
                blacklist_.insert(port);
        }
    }

    bool emit(const std::string& ip, int type, int severity,
              const std::string& desc, double ts, const std::string& ruleName,
              std::string& err, std::string& rule) {
        const unsigned bit = 1U << (type - 1);
        auto it = emitted_.find(ip);
        if (it != emitted_.end() && (it->second & bit)) return true;

        if (!frameHasAlert_) {
            if (!appendAlertFrame("alerts.pcap", dlt_, ts, rawData_, rawLen_,
                                  rawOrigLen_, err))
                return false;
            frameHasAlert_ = true;
        }

        SecurityEvent ev {};
        ev.id = nextId_;
        ev.dateTime = packDateTime(ts);
        std::strncpy(ev.srcIp, ip.c_str(), sizeof(ev.srcIp) - 1);
        ev.threatType = type;
        ev.severity = severity;
        ev.status = 0;
        copyDescription(ev.description, desc);

        try {
            core::appendEvent(eventsPath_.c_str(), ev);
        } catch (const std::exception& e) {
            err = e.what();
            return false;
        }
        ++nextId_;
        emitted_[ip] |= bit;
        if (rule.empty()) rule = ruleName;
        summary_.generated.push_back(ev);
        summary_.events = static_cast<long>(summary_.generated.size());
        ++summary_.appended;
        return true;
    }

    std::string eventsPath_;
    Summary& summary_;
    int dlt_ = 0;
    Rules rules_;
    int nextId_ = 1;
    std::map<std::string, std::deque<Observation>> sources_;
    std::map<std::string, unsigned> emitted_;
    std::set<int> blacklist_;
    const unsigned char* rawData_ = nullptr;
    std::size_t rawLen_ = 0;
    int rawOrigLen_ = 0;
    bool frameHasAlert_ = false;
};

bool processFrame(int dlt, const unsigned char* data, std::size_t len, double ts,
                  long number, int frameLen, Analyzer& analyzer, Summary& out,
                  std::string& err, const PacketCallback& onPacket) {
    PacketRecord rec;
    rec.number = number;
    rec.ts = ts;
    rec.length = frameLen;

    std::size_t off = 0;
    PacketInfo p {};
    if (dataLinkIpv4Offset(dlt, data, len, off) &&
        parseIpv4(data, len, off, p)) {
        ++out.ipv4;
        rec.ipv4 = true;
        std::strncpy(rec.srcIp, p.srcIp, sizeof(rec.srcIp) - 1);
        std::strncpy(rec.dstIp, p.dstIp, sizeof(rec.dstIp) - 1);
        rec.protocol = p.proto;
        rec.srcPort = p.srcPort;
        rec.dstPort = p.dstPort;
        rec.tcpFlags = p.tcpFlags;
        rec.icmpType = p.icmpType;
        rec.icmpCode = p.icmpCode;
        if (p.proto == 6) ++out.tcp;
        else if (p.proto == 17) ++out.udp;
        else if (p.proto == 1) ++out.icmp;
        bool ok = true;
        if (p.proto == 6 || p.proto == 17 || p.proto == 1) {
            std::string rule;
            ok = analyzer.feed(p, ts, data, len, frameLen, err, rule);
            if (!rule.empty()) {
                rec.alert = true;
                std::strncpy(rec.rule, rule.c_str(), sizeof(rec.rule) - 1);
            }
        }
        if (onPacket) onPacket(rec);
        return ok;
    }
    if (onPacket) onPacket(rec);
    return true;
}

bool runLoop(pcap_t* handle, int dlt, bool live, int seconds,
             const std::function<bool()>& keepRunning,
             Analyzer& analyzer, Summary& out, std::string& err,
             const PacketCallback& onPacket) {
    const auto start = std::chrono::steady_clock::now();
    for (;;) {
        if (live) {
            const auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::steady_clock::now() - start).count();
            if (elapsed >= seconds) break;
            if (keepRunning && !keepRunning()) break;
        }
        struct pcap_pkthdr* hdr = nullptr;
        const u_char* data = nullptr;
        const int rc = pcap_next_ex(handle, &hdr, &data);
        if (rc == 0) continue;
        if (rc == -2) break;
        if (rc == -1) {
            err = pcap_geterr(handle);
            return false;
        }
        ++out.packets;
        const double ts = static_cast<double>(hdr->ts.tv_sec)
                        + static_cast<double>(hdr->ts.tv_usec) / 1000000.0;
        if (!processFrame(dlt, data, hdr->caplen, ts, out.packets,
                          static_cast<int>(hdr->len), analyzer, out, err, onPacket))
            return false;
    }
    return true;
}

bool applyIpFilter(pcap_t* handle, std::string& err) {
    struct bpf_program prog {};
    if (pcap_compile(handle, &prog, "ip", 1, PCAP_NETMASK_UNKNOWN) != 0) {
        err = pcap_geterr(handle);
        return false;
    }
    if (pcap_setfilter(handle, &prog) != 0) {
        err = pcap_geterr(handle);
        pcap_freecode(&prog);
        return false;
    }
    pcap_freecode(&prog);
    return true;
}

#endif

}

Rules defaultRules() {
    return Rules();
}

bool parsePortList(const std::string& text, std::vector<int>& out, std::string& err) {
    out.clear();
    err.clear();
    std::set<int> seen;
    for (const std::string& token : splitComma(text)) {
        int port = 0;
        if (!parseIntRange(token, 1, 65535, port)) {
            err = "неверный номер порта: " + token;
            return false;
        }
        if (seen.insert(port).second) out.push_back(port);
    }
    return true;
}

bool parseDomainList(const std::string& text, std::vector<std::string>& out) {
    out.clear();
    for (std::string token : splitComma(text)) {
        token = stripTrailingDot(lowerStr(token));
        if (token.empty()) continue;
        if (token.size() > 253) return false;
        for (char c : token) {
            const unsigned char uc = static_cast<unsigned char>(c);
            if (!(std::isalnum(uc) || c == '-' || c == '.' || c == '_')) return false;
        }
        out.push_back(token);
    }
    return true;
}

std::string formatPortList(const std::vector<int>& ports) {
    std::string out;
    for (std::size_t i = 0; i < ports.size(); ++i) {
        if (i) out += ",";
        out += std::to_string(ports[i]);
    }
    return out;
}

std::string formatDomainList(const std::vector<std::string>& domains) {
    std::string out;
    for (std::size_t i = 0; i < domains.size(); ++i) {
        if (i) out += ",";
        out += domains[i];
    }
    return out;
}

bool loadRules(const std::string& path, Rules& out, std::string& err) {
    out = Rules();
    err.clear();
    std::ifstream f(path);
    if (!f) return true;
    std::string line;
    int lineNo = 0;
    while (std::getline(f, line)) {
        ++lineNo;
        const std::string t = trim(line);
        if (t.empty() || t[0] == '#') continue;
        const std::size_t eq = t.find('=');
        if (eq == std::string::npos) {
            err = "rules.ini, строка " + std::to_string(lineNo) + ": ожидается ключ=значение";
            return false;
        }
        const std::string key = trim(t.substr(0, eq));
        const std::string val = trim(t.substr(eq + 1));
        bool ok = true;
        if (key == "port_scan_ports") ok = parseIntRange(val, 1, 100000, out.portScanPorts);
        else if (key == "port_scan_window") ok = parseIntRange(val, 1, 86400, out.portScanWindowSec);
        else if (key == "brute_ports") ok = parsePortList(val, out.brutePorts, err);
        else if (key == "brute_attempts") ok = parseIntRange(val, 1, 100000, out.bruteAttempts);
        else if (key == "brute_window") ok = parseIntRange(val, 1, 86400, out.bruteWindowSec);
        else if (key == "syn_flood_packets") ok = parseIntRange(val, 1, 1000000, out.synFloodPackets);
        else if (key == "syn_flood_window") ok = parseIntRange(val, 1, 86400, out.synFloodWindowSec);
        else if (key == "icmp_flood_packets") ok = parseIntRange(val, 1, 1000000, out.icmpFloodPackets);
        else if (key == "icmp_flood_window") ok = parseIntRange(val, 1, 86400, out.icmpFloodWindowSec);
        else if (key == "c2_ports") ok = parsePortList(val, out.c2Ports, err);
        else if (key == "c2_domains") ok = parseDomainList(val, out.c2Domains);
        else if (key == "dns_tunnel_names") ok = parseIntRange(val, 1, 100000, out.dnsTunnelNames);
        else if (key == "dns_tunnel_window") ok = parseIntRange(val, 1, 86400, out.dnsTunnelWindowSec);
        else {
            err = "rules.ini, строка " + std::to_string(lineNo) + ": неизвестный параметр " + key;
            return false;
        }
        if (!ok) {
            if (err.empty()) err = rulesLineError(lineNo, key);
            return false;
        }
    }
    return true;
}

bool saveRules(const std::string& path, const Rules& rules, std::string& err) {
    err.clear();
    std::ofstream f(path, std::ios::out | std::ios::trunc);
    if (!f) {
        err = "не удалось открыть rules.ini для записи";
        return false;
    }
    f << "port_scan_ports=" << rules.portScanPorts << "\n"
      << "port_scan_window=" << rules.portScanWindowSec << "\n"
      << "brute_ports=" << formatPortList(rules.brutePorts) << "\n"
      << "brute_attempts=" << rules.bruteAttempts << "\n"
      << "brute_window=" << rules.bruteWindowSec << "\n"
      << "syn_flood_packets=" << rules.synFloodPackets << "\n"
      << "syn_flood_window=" << rules.synFloodWindowSec << "\n"
      << "icmp_flood_packets=" << rules.icmpFloodPackets << "\n"
      << "icmp_flood_window=" << rules.icmpFloodWindowSec << "\n"
      << "c2_ports=" << formatPortList(rules.c2Ports) << "\n"
      << "c2_domains=" << formatDomainList(rules.c2Domains) << "\n"
      << "dns_tunnel_names=" << rules.dnsTunnelNames << "\n"
      << "dns_tunnel_window=" << rules.dnsTunnelWindowSec << "\n";
    if (!f) {
        err = "ошибка записи rules.ini";
        return false;
    }
    return true;
}

bool isAvailable() {
#ifdef HAVE_SENSOR
    return true;
#else
    return false;
#endif
}

bool importPcap(const std::string& pcapPath, const std::string& eventsPath,
                Summary& out, std::string& err) {
    out = Summary();
    err.clear();
#ifdef HAVE_SENSOR
    char errbuf[PCAP_ERRBUF_SIZE] = {};
    pcap_t* handle = pcap_open_offline(pcapPath.c_str(), errbuf);
    if (handle == nullptr) {
        err = errbuf[0] ? std::string(errbuf) : "не удалось открыть файл " + pcapPath;
        return false;
    }
    const int dlt = pcap_datalink(handle);
    if (!supportedDataLink(dlt)) {
        err = "тип канального уровня " + std::to_string(dlt) + " не поддерживается";
        pcap_close(handle);
        return false;
    }
    if (!applyIpFilter(handle, err)) {
        pcap_close(handle);
        return false;
    }
    Analyzer analyzer(eventsPath, out, dlt);
    if (!analyzer.prepare(err)) {
        pcap_close(handle);
        return false;
    }
    const bool ok = runLoop(handle, dlt, false, 0, nullptr, analyzer, out, err,
                            PacketCallback());
    pcap_close(handle);
    return ok;
#else
    (void)pcapPath;
    (void)eventsPath;
    err = "libpcap не найдена при сборке";
    return false;
#endif
}

bool captureLive(const std::string& iface, int seconds, const std::string& eventsPath,
                 Summary& out, std::string& err,
                 const std::function<bool()>& keepRunning,
                 const PacketCallback& onPacket) {
    out = Summary();
    err.clear();
#ifdef HAVE_SENSOR
    if (seconds < 1 || seconds > MAX_CAPTURE_SECONDS) {
        err = "длительность захвата вне диапазона 1-" +
              std::to_string(MAX_CAPTURE_SECONDS) + " с";
        return false;
    }
    char errbuf[PCAP_ERRBUF_SIZE] = {};
    pcap_t* handle = pcap_create(iface.c_str(), errbuf);
    if (handle == nullptr) {
        err = errbuf[0] ? std::string(errbuf) : "не удалось открыть интерфейс " + iface;
        return false;
    }
    pcap_set_snaplen(handle, 256);
    pcap_set_promisc(handle, 0);
    pcap_set_timeout(handle, 100);
    const int status = pcap_activate(handle);
    if (status < 0) {
        std::string msg = pcap_geterr(handle);
        if (msg.empty()) msg = pcap_statustostr(status);
        if (status == PCAP_ERROR_PERM_DENIED ||
            msg.find("permitted") != std::string::npos ||
            msg.find("Permission") != std::string::npos ||
            msg.find("permission") != std::string::npos) {
#ifdef __APPLE__
            msg += " (проверьте группу access_bpf или запустите через sudo)";
#else
            msg += " (нужны права root или CAP_NET_RAW)";
#endif
        }
        err = msg;
        pcap_close(handle);
        return false;
    }
    const int dlt = pcap_datalink(handle);
    if (!supportedDataLink(dlt)) {
        err = "тип канального уровня " + std::to_string(dlt) + " не поддерживается";
        pcap_close(handle);
        return false;
    }
    if (!applyIpFilter(handle, err)) {
        pcap_close(handle);
        return false;
    }
    Analyzer analyzer(eventsPath, out, dlt);
    if (!analyzer.prepare(err)) {
        pcap_close(handle);
        return false;
    }
    const bool ok = runLoop(handle, dlt, true, seconds, keepRunning, analyzer, out,
                            err, onPacket);
    pcap_close(handle);
    return ok;
#else
    (void)iface;
    (void)seconds;
    (void)eventsPath;
    (void)keepRunning;
    (void)onPacket;
    err = "libpcap не найдена при сборке";
    return false;
#endif
}

std::vector<std::string> interfaces(std::string& err) {
    err.clear();
    std::vector<std::string> names;
#ifdef HAVE_SENSOR
    pcap_if_t* devices = nullptr;
    char errbuf[PCAP_ERRBUF_SIZE] = {};
    if (pcap_findalldevs(&devices, errbuf) != 0) {
        err = errbuf[0] ? std::string(errbuf)
                        : "не удалось получить список интерфейсов";
        return names;
    }
    for (pcap_if_t* d = devices; d != nullptr; d = d->next)
        if (d->name != nullptr) names.push_back(d->name);
    pcap_freealldevs(devices);
#else
    err = "libpcap не найдена при сборке";
#endif
    return names;
}

}
