#pragma once
#include <string>

std::string sha256Hex(const std::string& message);

bool authFileExists();

void createAccount(const std::string& login, const std::string& password);

bool checkCredentials(const std::string& login, const std::string& password);

void ensureFirstRun();

bool loginSession();
