#pragma once
#include "record.h"

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace sensor {

constexpr int MAX_CAPTURE_SECONDS = 300;

struct Rules {
    int portScanPorts = 15;
    int portScanWindowSec = 60;
    std::vector<int> brutePorts { 21, 22, 23, 445, 3389 };
    int bruteAttempts = 5;
    int bruteWindowSec = 60;
    int synFloodPackets = 100;
    int synFloodWindowSec = 10;
    int icmpFloodPackets = 50;
    int icmpFloodWindowSec = 10;
    std::vector<int> c2Ports { 4444, 6667, 31337 };
    std::vector<std::string> c2Domains;
    int dnsTunnelNames = 20;
    int dnsTunnelWindowSec = 60;
};

Rules defaultRules();
bool loadRules(const std::string& path, Rules& out, std::string& err);
bool saveRules(const std::string& path, const Rules& rules, std::string& err);
bool parsePortList(const std::string& text, std::vector<int>& out, std::string& err);
bool parseDomainList(const std::string& text, std::vector<std::string>& out);
std::string formatPortList(const std::vector<int>& ports);
std::string formatDomainList(const std::vector<std::string>& domains);

struct Summary {
    long packets = 0;
    long ipv4 = 0;
    long tcp = 0;
    long udp = 0;
    long icmp = 0;
    long events = 0;
    long appended = 0;
    std::vector<SecurityEvent> generated;
};

struct PacketRecord {
    long number = 0;
    double ts = 0.0;
    bool ipv4 = false;
    char srcIp[16] = "";
    char dstIp[16] = "";
    int protocol = 0;
    int srcPort = 0;
    int dstPort = 0;
    unsigned tcpFlags = 0;
    int icmpType = 0;
    int icmpCode = 0;
    int length = 0;
    bool alert = false;
    char rule[32] = "";
};

using PacketCallback = std::function<void(const PacketRecord&)>;

bool isAvailable();

bool importPcap(const std::string& pcapPath, const std::string& eventsPath,
                Summary& out, std::string& err);

bool captureLive(const std::string& iface, int seconds, const std::string& eventsPath,
                 Summary& out, std::string& err,
                 const std::function<bool()>& keepRunning = nullptr,
                 const PacketCallback& onPacket = nullptr);

std::vector<std::string> interfaces(std::string& err);

}
