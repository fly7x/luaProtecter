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

// Lower private record fields to locals or slots only when every use is a
// direct dot access. Public, reflected and dynamically indexed tables stay intact.
std::string lowerPrivateRecords(const std::string& source);

} // namespace Protect
