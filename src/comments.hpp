#pragma once
#include <string>
#include <unordered_map>

// Only the October VM requires a fixed compiler optimization level.
std::string removeComments(const std::string& source, bool useVmSettings = false);

// Only real header comments are declarations. Keep the line for diagnostics.
using CompileTimeRequirements = std::unordered_map<std::string, unsigned>;
CompileTimeRequirements compileTimeRequirements(const std::string& source);
