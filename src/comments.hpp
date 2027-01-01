#pragma once
#include <string>

// Only the October VM requires a fixed compiler optimization level.
std::string removeComments(const std::string& source, bool useVmSettings = false);
