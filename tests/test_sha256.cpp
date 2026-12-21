#include "../auth.h"

#include <cstdio>
#include <string>

int main() {
    struct Vector { const char* message; const char* hash; };
    const Vector vectors[] = {
        { "",
          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" },
        { "abc",
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" },
        { "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1" },
    };

    int failed = 0;
    for (const Vector& v : vectors) {
        const std::string got = sha256Hex(v.message);
        const bool ok = (got == v.hash);
        std::printf("%s  SHA-256(\"%s\")\n", ok ? "PASS" : "FAIL", v.message);
        if (!ok) {
            std::printf("  ожидалось: %s\n  получено:  %s\n", v.hash, got.c_str());
            ++failed;
        }
    }

    const std::string longMsg(1000, 'a');
    const std::string longHash = sha256Hex(longMsg);
    const bool longOk = (longHash.size() == 64 && longHash == sha256Hex(longMsg));
    std::printf("%s  SHA-256(1000 x 'a'): воспроизводимость и длина хеша\n",
                longOk ? "PASS" : "FAIL");
    if (!longOk) ++failed;

    std::printf(failed ? "ИТОГ: FAIL (%d)\n" : "ИТОГ: PASS\n", failed);
    return failed ? 1 : 0;
}
