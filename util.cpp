#include "util.h"

#include <cstdint>
#include <iostream>
#include <stdexcept>

static std::string trim(const std::string& s) {
    std::size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return "";
    std::size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

static char firstAnswerLetter(const std::string& s) {
    if (s.empty()) return '?';
    unsigned char b0 = (unsigned char)s[0];
    if (b0 < 0x80) return (char)std::tolower(b0);
    if (b0 == 0xD0 && s.size() >= 2) {
        unsigned char b1 = (unsigned char)s[1];
        if (b1 == 0xB4 || b1 == 0x94) return 'd';
        if (b1 == 0xBD || b1 == 0x9D) return 'n';
    }
    return '?';
}

int inputIntInRange(const std::string& prompt, int lo, int hi) {
    while (true) {
        std::cout << prompt;
        std::string line;
        if (!std::getline(std::cin, line))
            throw std::runtime_error("поток ввода закрыт (EOF)");
        line = trim(line);
        bool ok = !line.empty();
        int64_t value = 0;
        if (ok) {
            try {
                std::size_t pos = 0;
                value = std::stoll(line, &pos);
                ok = (pos == line.size());
            } catch (...) {
                ok = false;
            }
        }
        if (ok && value >= lo && value <= hi)
            return (int)value;
        std::cout << "Ошибка: введите целое число от " << lo << " до " << hi << ".\n";
    }
}

std::string inputLine(const std::string& prompt, std::size_t maxLen) {
    while (true) {
        std::cout << prompt;
        std::string line;
        if (!std::getline(std::cin, line))
            throw std::runtime_error("поток ввода закрыт (EOF)");
        line = trim(line);
        if (line.empty()) {
            std::cout << "Ошибка: значение не может быть пустым.\n";
            continue;
        }
        if (line.size() > maxLen) {
            std::cout << "Ошибка: слишком длинное значение (не более "
                      << maxLen << " символов).\n";
            continue;
        }
        return line;
    }
}

bool askYesNo(const std::string& prompt) {
    while (true) {
        std::string line;
        std::cout << prompt;
        if (!std::getline(std::cin, line))
            throw std::runtime_error("поток ввода закрыт (EOF)");
        line = trim(line);
        char c = firstAnswerLetter(line);
        if (c == 'd' || c == 'y') return true;
        if (c == 'n') return false;
        std::cout << "Ошибка: введите «д» (да) или «н» (нет).\n";
    }
}

void waitEnter() {
    std::cout << "\nНажмите Enter для возврата в меню... ";
    std::string s;
    if (!std::getline(std::cin, s))
        throw std::runtime_error("поток ввода закрыт (EOF)");
}
