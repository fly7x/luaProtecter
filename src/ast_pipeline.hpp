#pragma once

#include <string>
#include <cstdint>

namespace Protect {

struct AstOptions {
    bool validateCompile = true;  // also run official Luau compile
    bool stripComments = false;   // keep false for pure pass-through tests
    bool addBanner = true;
};

struct AstResult {
    bool success = false;
    std::string code;
    std::string error;
};

// Step 1: parse with Luau AST. Zero transforms → output runs like original.
AstResult astPassThrough(const std::string& source, const AstOptions& options = {});

// Only records with direct dot or constant-string accesses can be lowered.
// Slot-only lowering preserves the number of locals in crowded functions.
std::string lowerPrivateRecords(const std::string& source, bool allowScalars = true);

} // namespace Protect
