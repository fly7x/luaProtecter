#include "comments.hpp"
#include "Luau/Allocator.h"
#include "Luau/Lexer.h"
#include <stdexcept>
#include <string_view>

CompileTimeRequirements compileTimeRequirements(const std::string& source) {
    constexpr std::string_view tag = "!compiletime";
    CompileTimeRequirements requirements;
    if (source.find(tag) == std::string::npos) return requirements;
    Luau::Allocator allocator;
    Luau::AstNameTable names(allocator);
    Luau::Lexer lexer(source.data(), source.size(), names);
    lexer.setSkipComments(false);
    lexer.setReadNames(false);
    bool header = true;
    for (;;) {
        const auto& token = lexer.next();
        if (token.type == Luau::Lexeme::Eof) return requirements;
        if (token.type == Luau::Lexeme::BlockComment) continue;
        if (token.type != Luau::Lexeme::Comment) {
            header = false;
            continue;
        }
        std::string_view comment(token.data, token.getLength());
        if (comment.substr(0, tag.size()) != tag) continue;
        unsigned line = token.location.begin.line + 1;
        auto fail = [line](const char* message) {
            throw std::invalid_argument("Line " + std::to_string(line) + " --!compiletime " + message);
        };
        if (!header) fail("must precede all code");
        comment.remove_prefix(tag.size());
        constexpr auto spaces = " \t\r\n\v\f";
        size_t first = comment.find_first_not_of(spaces);
        if (!first || first == std::string_view::npos) fail("requires one local function name");
        auto name = comment.substr(first, comment.find_last_not_of(spaces) - first + 1);
        for (size_t i = 0; i < name.size(); ++i) {
            char c = name[i];
            if (!(c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (i && c >= '0' && c <= '9')))
                fail("requires one local function name");
        }
        if (!requirements.emplace(name, line).second) fail("is duplicated");
    }
}

std::string removeComments(const std::string& source, bool useVmSettings) {
    Luau::Allocator allocator;
    Luau::AstNameTable names(allocator);
    Luau::Lexer lexer(source.data(), source.size(), names);
    lexer.setSkipComments(false);
    lexer.setReadNames(false);

    std::string out = source;
    for (;;) {
        const size_t previous = lexer.getOffset();
        const auto type = lexer.next().type;
        if (type == Luau::Lexeme::Eof)
            return out;
        if (type != Luau::Lexeme::Comment && type != Luau::Lexeme::BlockComment)
            continue;

        // Only whitespace separates the previous token from this comment.
        // Keep positions intact for diagnostics and avoid merging adjacent tokens.
        const size_t end = lexer.getOffset();
        const size_t start = source.find("--", previous);
        if (source.compare(start, 3, "--!") == 0) {
            // October compiled at level 1. Native and optimization directives
            // can override this and produce bytecode its translator mishandles.
            if (!useVmSettings || (source.compare(start, 12, "--!optimize ") != 0 &&
                                   source.compare(start, 9, "--!native") != 0))
                continue;
        }
        for (size_t i = start; i < end; ++i)
            if (out[i] != '\n' && out[i] != '\r')
                out[i] = ' ';
    }
}
