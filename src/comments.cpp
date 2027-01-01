#include "comments.hpp"
#include "Luau/Allocator.h"
#include "Luau/Lexer.h"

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
