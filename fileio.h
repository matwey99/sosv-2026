#pragma once
#include "record.h"

extern const char* const EVENTS_FILE;
extern const char* const SECONDARY_FILE;
extern const char* const AUTH_FILE;

long long fileSizeBytes(const char* path);

long countEvents(const char* path);
