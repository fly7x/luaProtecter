#pragma once

#include <cstddef>
#include <unordered_map>
#include <vector>

namespace Luau {
class Allocator;
struct AstLocal;
class AstExpr;
class AstExprCall;
class AstExprFunction;
}

namespace Protect {
// One budget for the entire compilation, including unsuccessful attempts.
// Only scalar literals, local functions and closed arrays enter this map.
struct StaticInputs {
    std::unordered_map<Luau::AstLocal*, Luau::AstExpr*> bindings;
    std::unordered_map<Luau::AstLocal*, size_t> arrayReads;
    std::unordered_map<Luau::AstLocal*, size_t> ranges;
    std::unordered_map<Luau::AstLocal*, Luau::AstExpr*> arguments;
    // A single consumer can replace the selector's private labels in place.
    std::unordered_map<Luau::AstLocal*, Luau::AstExpr**> selectors;
    bool standardLibraries = false;
    size_t work = 65536;
    size_t output = 4096;
};

struct StaticCall {
    Luau::AstExprCall* call;
    Luau::AstExpr** slot;
};

bool specializeValues(StaticInputs& inputs, Luau::AstExprFunction* fn,
                      const std::vector<StaticCall>& calls, Luau::Allocator& arena, bool required);
}
