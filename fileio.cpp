#include "fileio.h"

#include <cstdint>
#include <sys/stat.h>

const char* const EVENTS_FILE = "events.bin";
const char* const SECONDARY_FILE = "critical.bin";
const char* const AUTH_FILE = "auth.txt";

uint64_t fileSizeBytes(const char* path) {
    struct stat st;
    if (stat(path, &st) != 0) return UINT64_MAX;
    return (uint64_t)st.st_size;
}

long countEvents(const char* path) {
    uint64_t size = fileSizeBytes(path);
    if (size == UINT64_MAX) return -1;

    if (size % (uint64_t)sizeof(SecurityEvent) != 0) return -2;
    return (long)(size / (uint64_t)sizeof(SecurityEvent));
}
