#include "record.h"
#include "util.h"

#include <cctype>
#include <cstdio>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <sstream>

const char* const THREAT_NAMES[6] = {
    "", "сканирование портов", "подбор пароля", "DDoS-атака",
    "вредоносное ПО", "подозрительная активность"
};
const char* const STATUS_NAMES[3] = { "новое", "в обработке", "заблокировано" };

bool parseDateTime(const std::string& text, uint64_t& out) {
    int d = 0, m = 0, y = 0, hh = 0, mm = 0;
    if (std::sscanf(text.c_str(), "%2d.%2d.%4d %2d:%2d", &d, &m, &y, &hh, &mm) != 5)
        return false;
    if (y < 2000 || y > 2100 || m < 1 || m > 12 || d < 1) return false;
    static const int daysInMonth[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    int maxDay = daysInMonth[m - 1];
    if (m == 2 && (y % 4 == 0 && (y % 100 != 0 || y % 400 == 0))) maxDay = 29;
    if (d > maxDay || hh > 23 || mm > 59) return false;

    const uint64_t date = y * 10000ULL + m * 100ULL + d;
    out = date * 10000ULL + hh * 100ULL + mm;
    return true;
}

std::string dateTimeToString(uint64_t v) {
    const uint64_t minutes = v % 100; v /= 100;
    const uint64_t hours   = v % 100; v /= 100;
    const uint64_t day     = v % 100; v /= 100;
    const uint64_t month   = v % 100; v /= 100;
    const uint64_t year    = v;
    std::ostringstream os;
    os << std::setw(2) << std::setfill('0') << day   << '.'
       << std::setw(2) << std::setfill('0') << month << '.'
       << std::setw(4) << std::setfill('0') << year  << ' '
       << std::setw(2) << std::setfill('0') << hours << ':'
       << std::setw(2) << std::setfill('0') << minutes;
    return os.str();
}

bool parseIp(const std::string& text, char out[16]) {
    if (text.size() > 15) return false;
    int part[4];
    std::size_t i = 0;
    for (int n = 0; n < 4; ++n) {
        if (i >= text.size() || !std::isdigit((unsigned char)text[i])) return false;
        int val = 0, digits = 0;
        while (i < text.size() && std::isdigit((unsigned char)text[i])) {
            val = val * 10 + (text[i] - '0');
            ++i; ++digits;
            if (digits > 3) return false;
        }
        if (val > 255) return false;
        part[n] = val;
        if (n < 3) {
            if (i >= text.size() || text[i] != '.') return false;
            ++i;
        }
    }
    if (i != text.size()) return false;
    std::snprintf(out, 16, "%d.%d.%d.%d", part[0], part[1], part[2], part[3]);
    return true;
}

uint64_t inputDateTimeField() {
    while (true) {
        std::string s = inputLine("Дата и время события (ДД.ММ.ГГГГ ЧЧ:ММ): ", 32);
        uint64_t v = 0;
        if (parseDateTime(s, v)) return v;
        std::cout << "Ошибка: неверный формат даты. Пример: 27.11.2026 10:45.\n";
    }
}

void inputIpField(char out[16]) {
    while (true) {
        std::string s = inputLine("IP-адрес источника (например, 192.168.1.7): ", 15);
        if (parseIp(s, out)) return;
        std::cout << "Ошибка: неверный IPv4-адрес (пример: 192.168.1.7).\n";
    }
}

void inputEvent(SecurityEvent& ev, int id) {
    std::cout << "\n--- Ввод события № " << id << " ---\n";
    ev.id = id;
    ev.dateTime = inputDateTimeField();
    inputIpField(ev.srcIp);
    std::cout << "Типы угроз: 1 — " << THREAT_NAMES[1]
              << ", 2 — " << THREAT_NAMES[2]
              << ", 3 — " << THREAT_NAMES[3]
              << ", 4 — " << THREAT_NAMES[4]
              << ", 5 — " << THREAT_NAMES[5] << "\n";
    ev.threatType = inputIntInRange("Тип угрозы (1-5): ", 1, 5);
    ev.severity = inputIntInRange("Критичность (1-5, 5 — самая высокая): ", 1, 5);
    ev.status = inputIntInRange("Статус (0 — новое, 1 — в обработке, 2 — заблокировано): ", 0, 2);
    std::string desc = inputLine("Описание (до 127 символов): ", 127);
    std::strncpy(ev.description, desc.c_str(), sizeof(ev.description) - 1);
    ev.description[sizeof(ev.description) - 1] = '\0';
}

void printEventHeader() {
    std::cout << "  №  | Дата и время      | IP-адрес       | Тип угрозы            | Крит. | Статус        | Описание\n";
    std::cout << "-----+------------------+----------------+-----------------------+-------+---------------+---------------------\n";
}

void printEventRow(const SecurityEvent& ev) {
    std::cout << " " << std::setw(3) << std::right << ev.id << " | "
              << dateTimeToString(ev.dateTime) << " | "
              << std::setw(15) << std::left << ev.srcIp << " | "
              << std::setw(21) << std::left << THREAT_NAMES[ev.threatType] << " | "
              << std::setw(5) << ev.severity << " | "
              << std::setw(13) << std::left << STATUS_NAMES[ev.status] << " | "
              << ev.description << "\n";
}
