#include "auth.h"

#include "fileio.h"
#include "util.h"

#include <cstdint>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>

namespace {

uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

}

std::string sha256Hex(const std::string& msg) {
    uint32_t h[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };

    std::string data = msg;
    const uint64_t bitLen = (uint64_t)data.size() * 8;
    data.push_back((char)0x80);
    while (data.size() % 64 != 56) data.push_back('\0');
    for (int i = 7; i >= 0; --i)
        data.push_back((char)((bitLen >> (i * 8)) & 0xFF));

    uint32_t w[64];
    for (std::size_t chunk = 0; chunk < data.size(); chunk += 64) {

        for (int t = 0; t < 16; ++t) {
            w[t] = ((uint32_t)(unsigned char)data[chunk + t * 4] << 24)
                 | ((uint32_t)(unsigned char)data[chunk + t * 4 + 1] << 16)
                 | ((uint32_t)(unsigned char)data[chunk + t * 4 + 2] << 8)
                 |  (uint32_t)(unsigned char)data[chunk + t * 4 + 3];
        }
        for (int t = 16; t < 64; ++t) {
            uint32_t s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >> 3);
            uint32_t s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >> 10);
            w[t] = w[t - 16] + s0 + w[t - 7] + s1;
        }

        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int t = 0; t < 64; ++t) {
            uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = hh + S1 + ch + K[t] + w[t];
            uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    std::ostringstream os;
    os << std::hex << std::setfill('0');
    for (int i = 0; i < 8; ++i) os << std::setw(8) << h[i];
    return os.str();
}

namespace {

std::string hashPassword(const std::string& salt, const std::string& password) {
    return sha256Hex(salt + password);
}

std::string makeSalt() {
    static std::mt19937 gen((unsigned)std::time(nullptr));
    std::uniform_int_distribution<int> dist(0, 15);
    std::string s;
    for (int i = 0; i < 8; ++i) s += "0123456789abcdef"[dist(gen)];
    return s;
}

bool loadUser(std::string& login, std::string& salt, std::string& hash) {
    std::ifstream f(AUTH_FILE);
    if (!f) return false;
    return (bool)(f >> login >> salt >> hash);
}

bool noSpaces(const std::string& s) {
    return s.find_first_of(" \t") == std::string::npos;
}

std::string inputWord(const std::string& prompt, std::size_t maxLen) {
    while (true) {
        std::string s = inputLine(prompt, maxLen);
        if (noSpaces(s)) return s;
        std::cout << "Ошибка: значение не должно содержать пробелов.\n";
    }
}

}

bool authFileExists() {
    std::ifstream f(AUTH_FILE);
    return f.is_open();
}

void createAccount(const std::string& login, const std::string& password) {
    const std::string salt = makeSalt();
    const std::string hash = hashPassword(salt, password);
    std::ofstream out(AUTH_FILE);
    if (!out) throw std::runtime_error("не удалось создать файл учётных данных");
    out << login << '\t' << salt << '\t' << hash << '\n';
}

bool checkCredentials(const std::string& login, const std::string& password) {
    std::string savedLogin, salt, hash;
    if (!loadUser(savedLogin, salt, hash)) return false;
    return login == savedLogin && hashPassword(salt, password) == hash;
}

void ensureFirstRun() {
    if (authFileExists()) return;

    std::cout << "\nУчётные данные не найдены — выполним первичную настройку.\n";
    const std::string login = inputWord("Придумайте логин (без пробелов): ", 32);
    while (true) {
        const std::string p1 = inputWord("Придумайте пароль (без пробелов): ", 64);
        const std::string p2 = inputWord("Повторите пароль: ", 64);
        if (p1 != p2) {
            std::cout << "Ошибка: пароли не совпадают, попробуйте ещё раз.\n";
            continue;
        }
        createAccount(login, p1);
        break;
    }
    std::cout << "Учётная запись создана (пароль сохранён только в виде хеша).\n";
}

bool loginSession() {
    std::string login, salt, hash;
    if (!loadUser(login, salt, hash)) {
        std::cout << "Ошибка чтения учётных данных. Работа невозможна.\n";
        return false;
    }
    for (int attempt = 1; attempt <= 3; ++attempt) {
        const std::string l = inputWord("Логин: ", 32);
        const std::string p = inputWord("Пароль: ", 64);
        if (checkCredentials(l, p)) {
            std::cout << "Вход выполнен. Добро пожаловать, " << login << "!\n";
            return true;
        }
        std::cout << "Неверные учётные данные. Осталось попыток: "
                  << (3 - attempt) << ".\n";
    }
    std::cout << "Доступ к записям закрыт.\n";
    return false;
}
