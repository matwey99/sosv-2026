#pragma once
#include <string>

int inputIntInRange(const std::string& prompt, int lo, int hi);

std::string inputLine(const std::string& prompt, std::size_t maxLen);

bool askYesNo(const std::string& prompt);

void waitEnter();
