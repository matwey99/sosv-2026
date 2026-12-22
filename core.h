#pragma once
#include "record.h"

#include <functional>
#include <string>
#include <vector>

namespace core {

extern const int REACT_THRESHOLD;

bool loadEvents(const char* path, std::vector<SecurityEvent>& out, std::string& err);

void createEmpty(const char* path);

int nextId(const char* path);

void appendEvent(const char* path, const SecurityEvent& ev,
                 const char* openError = "не удалось открыть файл для добавления записи",
                 const char* writeError = "ошибка записи при добавлении записи");

bool findById(const char* path, int id, SecurityEvent& out, long& index);

void updateEvent(const char* path, long index, const SecurityEvent& ev);

void deleteEvent(const char* path, int id, long& remaining);

long findByIp(const char* path, const char* ip,
              const std::function<void(const SecurityEvent&)>& onMatch);

void sortEvents(std::vector<SecurityEvent>& v, int field, bool asc);

struct FilterSpec {
    int field = 2;
    int op = 1;
    uint64_t date = 0;
    int value = 0;
    char ip[16] = "";
};

std::vector<SecurityEvent> filterEvents(const std::vector<SecurityEvent>& v,
                                        const FilterSpec& spec);

long buildCritical(const char* src, const char* dst);

struct RespondResult {
    long events = 0;
    int maxSeverity = 0;
    bool blocked = false;
    long changed = 0;
};

RespondResult respondToIp(const char* path, const char* ip);

std::vector<std::string> blockedIps(const char* path);

bool exportCsv(const char* path, const std::string& outPath, std::string& err);

bool exportBlockRules(const char* path, const std::string& format,
                      const std::string& outPath, std::string& err);

}
