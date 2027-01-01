#pragma once

#include "bytecode.hpp"
#include <cstdint>
#include <string>

namespace Protect {

struct ProgramUsage;

class Virtualizer {
public:
    struct Options {
        int heads = 1;
        bool watchdog = true;
        bool strictEnv = true;    // Legacy fields. Environment scope and verification are mandatory.
        bool safeParse = true;
        bool dense = true;
        // Internal differential tests use the same loader and interpreter.
        enum class Cache { Adaptive, Off, Immediate };
        Cache cache = Cache::Adaptive;
        uint32_t stepLimit = 50000000;
    };

    explicit Virtualizer(uint32_t seed = 0);

    std::string emitVirtualizedScript(const Bytecode& encryptedBlob) const;
    std::string emitVirtualizedScript(const Bytecode& encryptedBlob,
                                      const Options& options, const ProgramUsage* usage = nullptr) const;

private:
    uint32_t seed_;
};

} // namespace Protect
