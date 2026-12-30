#pragma once

#include "isa.hpp"
#include <bitset>
#include <optional>

namespace Protect {

// Build-only representation. A target refers to a Luau instruction until
// finalization. Auxiliary values never become instruction labels.
struct Instruction {
    Op op;
    uint8_t a;
    uint32_t b = 0;
    uint32_t c = 0;
    std::optional<uint32_t> aux = std::nullopt;
    std::optional<int> target = std::nullopt;
};

using OpcodeMap = std::array<uint8_t, size_t(Op::COUNT)>;

// Build-only liveness data. Never serialize it into the application.
struct ProgramUsage {
    static constexpr size_t count = size_t(Op::COUNT);
    std::bitset<count> used;
    std::array<std::bitset<count>, count> adjacent;
};

bool finalizeProgram(std::vector<Instruction>& instructions, const std::vector<size_t>& labels,
                     const OpcodeMap& map, FlyProto& proto, std::string& error,
                     ProgramUsage* usage = nullptr);

} // namespace Protect
