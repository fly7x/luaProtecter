#pragma once

#include <string>
#include <cstdint>

class Transformer {
public:
    struct Options {
        bool removeComments = true;
        // Reserved legacy options retained for C++ callers. The VM always
        // validates the program and uses script-local global bindings.
        bool encodeStrings = false;
        bool encodeNumbers = false;
        bool decoys = false;
        bool antiDebug = false;
        bool polymorphic = true;
        bool virtualize = true;
        bool wholeScriptEncrypt = false; // hybrid path
        int vmHeads = 2;                 // 1 = compact, 2 = full interpreter
        bool strictEnv = true;
        bool safeParse = true;
        uint64_t seed = 0;
    };

    Transformer();
    explicit Transformer(uint64_t seed);

    std::string protect(const std::string& source) const;
    std::string protect(const std::string& source, const Options& options) const;

private:
    uint64_t seed_;
    uint64_t generateSeed() const;
    std::string emitHybrid(const std::string& source, uint32_t seed) const;
};