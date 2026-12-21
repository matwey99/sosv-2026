#pragma once
#include "record.h"

#include <functional>
#include <string>
#include <vector>

namespace sensor {

constexpr int PORT_SCAN_PORTS = 15;
constexpr int PORT_SCAN_WINDOW_SEC = 60;
constexpr int BRUTE_FORCE_ATTEMPTS = 5;
constexpr int BRUTE_FORCE_WINDOW_SEC = 60;
constexpr int SYN_FLOOD_PACKETS = 100;
constexpr int SYN_FLOOD_WINDOW_SEC = 10;
constexpr int ICMP_FLOOD_PACKETS = 50;
constexpr int ICMP_FLOOD_WINDOW_SEC = 10;
constexpr int MAX_CAPTURE_SECONDS = 300;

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
