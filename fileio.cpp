#include "fileio.h"

#include <sys/stat.h>

const char* const EVENTS_FILE = "events.bin";
const char* const SECONDARY_FILE = "critical.bin";
const char* const AUTH_FILE = "auth.txt";

long long fileSizeBytes(const char* path) {
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    return (long long)st.st_size;
}

long countEvents(const char* path) {
    long long size = fileSizeBytes(path);
    if (size < 0) return -1;

    if (size % (long long)sizeof(SecurityEvent) != 0) return -2;
    return (long)(size / (long long)sizeof(SecurityEvent));
}
