#pragma once
#include "comments.hpp"

namespace Luau {
class Allocator;
class AstStatBlock;
}

namespace Protect {
// Eliminate private implementation details before Luau builds its constants.
// The parsed tree and all replacement nodes belong to the same arena.
void minimizePrivateData(Luau::AstStatBlock* root, Luau::Allocator& arena, bool inlineHelpers,
                         const CompileTimeRequirements& required);
}
