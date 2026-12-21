#pragma once
#include <cstdint>
#include <string>

struct SecurityEvent {
    int id;
    uint64_t dateTime;
    char srcIp[16];
    int threatType;
    int severity;
    int status;
    char description[128];
};

extern const char* const THREAT_NAMES[6];

extern const char* const STATUS_NAMES[3];

bool parseDateTime(const std::string& text, uint64_t& out);

std::string dateTimeToString(uint64_t v);

bool parseIp(const std::string& text, char out[16]);

uint64_t inputDateTimeField();
void inputIpField(char out[16]);

void inputEvent(SecurityEvent& ev, int id);

void printEventHeader();
void printEventRow(const SecurityEvent& ev);
