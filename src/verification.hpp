#pragma once

#include "program.hpp"
#include <iosfwd>

namespace Protect {
// Emit the structural checks used by both VM entry points.
void emitVerifier(std::ostream& out, const OpcodeMap& map, const ProgramUsage* usage);
} // namespace Protect
