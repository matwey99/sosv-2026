#include "core.h"
#include "fileio.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <set>
#include <sstream>
#include <stdexcept>

namespace core {

const int REACT_THRESHOLD = 3;

static bool openRead(const char* path, std::ifstream& f) {
    f.open(path, std::ios::in | std::ios::binary);
    return f.is_open();
}

static bool readOne(std::istream& f, SecurityEvent& ev) {
    f.read(reinterpret_cast<char*>(&ev), sizeof(SecurityEvent));
    return f.gcount() == (std::streamsize)sizeof(SecurityEvent);
}

bool loadEvents(const char* path, std::vector<SecurityEvent>& out, std::string& err) {
    std::ifstream f;
    if (!openRead(path, f)) {
        err = std::string("не удалось открыть файл ") + path;
        return false;
    }
    SecurityEvent ev;
    while (readOne(f, ev)) out.push_back(ev);
    return true;
}

void createEmpty(const char* path) {
    std::ofstream f(path, std::ios::out | std::ios::binary | std::ios::trunc);
    if (!f) throw std::runtime_error(std::string("не удалось открыть для записи файл ") + path);
}

int nextId(const char* path) {
    std::ifstream rf(path, std::ios::in | std::ios::binary);
    int maxId = 0;
    SecurityEvent tmp;
    while (readOne(rf, tmp))
        if (tmp.id > maxId) maxId = tmp.id;
    return maxId + 1;
}

void appendEvent(const char* path, const SecurityEvent& ev,
                 const char* openError, const char* writeError) {
    std::ofstream f(path, std::ios::out | std::ios::binary | std::ios::app);
    if (!f) throw std::runtime_error(openError);
    f.write(reinterpret_cast<const char*>(&ev), sizeof ev);
    if (!f) throw std::runtime_error(writeError);
}

bool findById(const char* path, int id, SecurityEvent& out, long& index) {
    std::ifstream f;
    if (!openRead(path, f)) return false;
    long i = 0;
    while (readOne(f, out)) {
        if (out.id == id) { index = i; return true; }
        ++i;
    }
    return false;
}

void updateEvent(const char* path, long index, const SecurityEvent& ev) {
    std::fstream f(path, std::ios::in | std::ios::out | std::ios::binary);
    if (!f) throw std::runtime_error("не удалось открыть файл для изменения записи");

    f.seekp((std::streamoff)index * (std::streamoff)sizeof(SecurityEvent), std::ios::beg);
    f.write(reinterpret_cast<const char*>(&ev), sizeof ev);
    if (!f) throw std::runtime_error("ошибка записи при изменении записи");
}

void deleteEvent(const char* path, int id, long& remaining) {

    const std::string tmpPath = std::string(path) + ".tmp";
    std::ifstream in(path, std::ios::in | std::ios::binary);
    std::ofstream out(tmpPath, std::ios::out | std::ios::binary | std::ios::trunc);
    if (!out) throw std::runtime_error("не удалось создать временный файл");

    remaining = 0;
    SecurityEvent cur;
    while (readOne(in, cur)) {
        if (cur.id == id) continue;
        out.write(reinterpret_cast<char*>(&cur), sizeof cur);
        ++remaining;
    }
    in.close();
    out.close();

    if (remove(path) != 0) {
        remove(tmpPath.c_str());
        throw std::runtime_error("не удалось заменить исходный файл");
    }
    if (rename(tmpPath.c_str(), path) != 0)
        throw std::runtime_error("не удалось переименовать временный файл");
}

long findByIp(const char* path, const char* ip,
              const std::function<void(const SecurityEvent&)>& onMatch) {
    std::ifstream f;
    if (!openRead(path, f))
        throw std::runtime_error("ошибка открытия файла при поиске");

    long found = 0;
    SecurityEvent ev;
    while (readOne(f, ev)) {
        if (strcmp(ev.srcIp, ip) == 0) {
            onMatch(ev);
            ++found;
        }
    }
    return found;
}

void sortEvents(std::vector<SecurityEvent>& v, int field, bool asc) {

    std::sort(v.begin(), v.end(), [field, asc](const SecurityEvent& a, const SecurityEvent& b) {
        int r = 0;
        switch (field) {
            case 1: r = (a.dateTime < b.dateTime) ? -1 : (a.dateTime > b.dateTime ? 1 : 0); break;
            case 2: r = a.severity - b.severity; break;
            case 3: r = a.threatType - b.threatType; break;
            case 4: r = strcmp(a.srcIp, b.srcIp); break;
        }
        return asc ? (r < 0) : (r > 0);
    });
}

std::vector<SecurityEvent> filterEvents(const std::vector<SecurityEvent>& v,
                                        const FilterSpec& spec) {
    std::vector<SecurityEvent> result;
    for (const auto& ev : v) {
        bool match = false;
        switch (spec.field) {
            case 1: {
                const uint64_t day = ev.dateTime / 10000;
                match = (spec.op == 1) ? (day == spec.date)
                      : (spec.op == 2) ? (day > spec.date)
                                       : (day < spec.date);
                break;
            }
            case 2: {
                const int x = ev.severity;
                match = (spec.op == 1) ? (x == spec.value)
                      : (spec.op == 2) ? (x > spec.value) : (x < spec.value);
                break;
            }
            case 3: {
                const int x = ev.threatType;
                match = (spec.op == 1) ? (x == spec.value)
                      : (spec.op == 2) ? (x > spec.value) : (x < spec.value);
                break;
            }
            case 4: {
                const int x = ev.status;
                match = (spec.op == 1) ? (x == spec.value)
                      : (spec.op == 2) ? (x > spec.value) : (x < spec.value);
                break;
            }
            case 5:
                match = (strcmp(ev.srcIp, spec.ip) == 0);
                break;
        }
        if (match) result.push_back(ev);
    }
    return result;
}

long buildCritical(const char* src, const char* dst) {
    std::ifstream in;
    if (!openRead(src, in))
        throw std::runtime_error("ошибка открытия исходного файла");

    std::ofstream out(dst, std::ios::out | std::ios::binary | std::ios::trunc);
    if (!out) throw std::runtime_error("не удалось создать второй файл");

    long taken = 0;
    SecurityEvent ev;
    while (readOne(in, ev)) {
        if (ev.severity >= 4) {
            out.write(reinterpret_cast<char*>(&ev), sizeof ev);
            ++taken;
        }
    }
    return taken;
}

RespondResult respondToIp(const char* path, const char* ip) {
    RespondResult res;

    std::ifstream in;
    if (!openRead(path, in))
        throw std::runtime_error("ошибка открытия файла при реагировании");

    SecurityEvent ev;
    while (readOne(in, ev)) {
        if (strcmp(ev.srcIp, ip) == 0) {
            ++res.events;
            if (ev.severity > res.maxSeverity) res.maxSeverity = ev.severity;
        }
    }
    in.close();

    if (res.events == 0) return res;
    res.blocked = (res.events >= REACT_THRESHOLD) || (res.maxSeverity == 5);
    if (!res.blocked) return res;

    std::fstream f(path, std::ios::in | std::ios::out | std::ios::binary);
    if (!f) throw std::runtime_error("не удалось открыть файл для реагирования");

    const long total = countEvents(path);
    const std::streamsize recSize = (std::streamsize)sizeof(SecurityEvent);
    for (long idx = 0; idx < total; ++idx) {
        f.clear();
        f.seekg((std::streamoff)idx * recSize, std::ios::beg);
        f.read(reinterpret_cast<char*>(&ev), recSize);
        if (f.gcount() != recSize)
            throw std::runtime_error("ошибка чтения файла при реагировании");
        if (strcmp(ev.srcIp, ip) == 0 && ev.status != 2) {
            ev.status = 2;
            f.seekp((std::streamoff)idx * recSize, std::ios::beg);
            f.write(reinterpret_cast<char*>(&ev), recSize);
            if (!f) throw std::runtime_error("ошибка записи при изменении статуса");
            f.flush();
            ++res.changed;
        }
    }
    return res;
}

std::vector<std::string> blockedIps(const char* path) {
    std::set<std::string> unique;
    std::ifstream f;
    if (!openRead(path, f)) return {};
    SecurityEvent ev;
    while (readOne(f, ev)) {
        if (ev.status == 2) unique.insert(ev.srcIp);
    }
    return std::vector<std::string>(unique.begin(), unique.end());
}

static std::string csvField(const std::string& s) {
    if (s.find_first_of(";\"\r\n") == std::string::npos) return s;
    std::string out = "\"";
    for (char c : s) {
        if (c == '"') out += "\"\"";
        else out += c;
    }
    out += "\"";
    return out;
}

bool exportCsv(const char* path, const std::string& outPath, std::string& err) {
    err.clear();
    std::ifstream in;
    if (!openRead(path, in)) {
        err = "не удалось открыть файл журнала";
        return false;
    }
    std::ofstream out(outPath, std::ios::out | std::ios::binary | std::ios::trunc);
    if (!out) {
        err = "не удалось открыть файл CSV для записи";
        return false;
    }
    out.write("\xEF\xBB\xBF", 3);
    out << "№;Дата и время;IP-адрес;Тип угрозы;Критичность;Статус;Описание\r\n";
    SecurityEvent ev;
    while (readOne(in, ev)) {
        const std::string type = (ev.threatType >= 1 && ev.threatType <= 5)
                                     ? THREAT_NAMES[ev.threatType] : "";
        const std::string status = (ev.status >= 0 && ev.status <= 2)
                                       ? STATUS_NAMES[ev.status] : "";
        out << ev.id << ';'
            << dateTimeToString(ev.dateTime) << ';'
            << csvField(ev.srcIp) << ';'
            << csvField(type) << ';'
            << ev.severity << ';'
            << csvField(status) << ';'
            << csvField(ev.description) << "\r\n";
    }
    if (!out) {
        err = "ошибка записи CSV";
        return false;
    }
    return true;
}

bool exportBlockRules(const char* path, const std::string& format,
                      const std::string& outPath, std::string& err) {
    err.clear();
    const std::vector<std::string> ips = blockedIps(path);
    std::ofstream out(outPath, std::ios::out | std::ios::trunc);
    if (!out) {
        err = "не удалось открыть файл для записи правил";
        return false;
    }
    if (format == "nft") {
        out << "table inet sosv {\n"
            << "    set blocked {\n"
            << "        type ipv4_addr\n"
            << "        elements = { ";
        for (std::size_t i = 0; i < ips.size(); ++i) {
            if (i) out << ", ";
            out << ips[i];
        }
        out << " }\n"
            << "    }\n"
            << "}\n";
    } else if (format == "pf") {
        out << "table <sosv_block> persist { ";
        for (std::size_t i = 0; i < ips.size(); ++i) {
            if (i) out << ", ";
            out << ips[i];
        }
        out << " }\n"
            << "block drop quick from <sosv_block> to any\n";
    } else if (format == "iptables") {
        for (const std::string& ip : ips)
            out << "iptables -A INPUT -s " << ip << " -j DROP\n";
    } else {
        err = "неизвестный формат правил блокировки";
        return false;
    }
    if (!out) {
        err = "ошибка записи правил блокировки";
        return false;
    }
    return true;
}

}
