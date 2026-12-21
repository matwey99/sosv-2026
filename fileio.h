#pragma once
#include "record.h"

#include <cstdint>

extern const char* const EVENTS_FILE;
extern const char* const SECONDARY_FILE;
extern const char* const AUTH_FILE;

uint64_t fileSizeBytes(const char* path);

long countEvents(const char* path);
