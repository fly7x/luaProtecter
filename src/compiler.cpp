#include "compiler.hpp"
#include "ast_pipeline.hpp"
#include "luacode.h"
#include "Luau/Bytecode.h"
#include <cstring>
#include <cstdlib>
#include <cstdint>

Compiler::Result Compiler::compile(const std::string& source) const {
    Result result;
    if (source.empty()) {
        result.error = "Source is empty";
        return result;
    }

    lua_CompileOptions options{};
    // Inline eligible local functions before translating to VM instructions.
    // The custom pool has no vector type, so keep vector.create as a call.
    static const char* const disabledBuiltins[] = {"vector.create", nullptr};
    options.disabledBuiltins = disabledBuiltins;
    options.optimizationLevel = 2;
    options.debugLevel = 0;
    options.typeInfoLevel = 0;
    options.coverageLevel = 0;

    const std::string lowered = Protect::lowerPrivateRecords(source);
    size_t bytecodeSize = 0;
    char* compiled = luau_compile(lowered.data(), lowered.size(), &options, &bytecodeSize);

    // Scalar replacement can exhaust Luau's local register budget. Retry
    // with slots first so a crowded function needn't expose private names.
    if (lowered != source && (!compiled || !bytecodeSize || compiled[0] == 0)) {
        const auto slots = Protect::lowerPrivateRecords(source, false);
        if (slots != lowered && slots != source) {
            std::free(compiled);
            compiled = luau_compile(slots.data(), slots.size(), &options, &bytecodeSize);
        }
        if (!compiled || !bytecodeSize || compiled[0] == 0) {
            std::free(compiled);
            compiled = luau_compile(source.data(), source.size(), &options, &bytecodeSize);
        }
    }

    if (!compiled || bytecodeSize == 0) {
        result.error = "Luau compile returned nothing";
        if (compiled) std::free(compiled);
        return result;
    }

    unsigned char version = static_cast<unsigned char>(compiled[0]);
    bool looksLikeBytecode = version >= LBC_VERSION_MIN && version <= LBC_VERSION_MAX;

    if (!looksLikeBytecode) {
        // Luau prefixes diagnostics with a zero byte, which truncates what().
        result.error.assign(compiled + (version == 0 ? 1 : 0), compiled + bytecodeSize);
        std::free(compiled);
        return result;
    }

    result.bytecode = Bytecode(std::vector<uint8_t>(
        reinterpret_cast<uint8_t*>(compiled),
        reinterpret_cast<uint8_t*>(compiled) + bytecodeSize
    ));
    result.success = true;
    std::free(compiled);
    return result;
}
