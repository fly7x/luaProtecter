#include "compiler.hpp"
#include "private_data.hpp"

#include "Luau/BytecodeBuilder.h"
#include "Luau/Compiler.h"
#include "Luau/Parser.h"
#include <stdexcept>

static Compiler::Result compileProgram(const std::string& source, bool inlineHelpers) {
    Compiler::Result result;
    if (source.empty()) {
        result.error = "Source is empty";
        return result;
    }

    Luau::Allocator arena;
    Luau::AstNameTable names(arena);
    auto parsed = Luau::Parser::parse(source.data(), source.size(), names, arena);
    auto diagnostic = [&](const auto& e) {
        result.error = ":" + std::to_string(e.getLocation().begin.line + 1) + ": " + e.what();
    };
    if (!parsed.errors.empty()) {
        diagnostic(parsed.errors.front());
        return result;
    }

    Luau::CompileOptions options;
    options.optimizationLevel = 1;
    options.debugLevel = 0;
    options.typeInfoLevel = 0;
    options.coverageLevel = 0;

    CompileTimeRequirements required;
    try {
        required = compileTimeRequirements(source);
        Protect::minimizePrivateData(parsed.root, arena, inlineHelpers, required);
        Luau::BytecodeBuilder builder;
        Luau::compileOrThrow(builder, parsed, names, options);
        const auto& bytes = builder.getBytecode();
        result.bytecode = Bytecode(std::vector<uint8_t>(bytes.begin(), bytes.end()));
        result.success = true;
    } catch (const Luau::CompileError& error) {
        // Inlining can exhaust Luau's per-function local/register budget.
        // Retry on a fresh AST without inlining, still minimizing private data.
        if (inlineHelpers && required.empty()) return compileProgram(source, false);
        diagnostic(error);
    } catch (const std::invalid_argument& error) {
        result.error = error.what();
    }
    return result;
}

Compiler::Result Compiler::compile(const std::string& source) const {
    return compileProgram(source, true);
}
