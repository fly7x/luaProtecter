#include "comments.hpp"
#include <iostream>

int main() {
    const std::string cases[][2] = {
        {"return [=[-- literal]=]--x", "return [=[-- literal]=]   "},
        {"return `-- {1} --`", "return `-- {1} --`"},
        {"return `{1--x\n+2}`", "return `{1   \n+2}`"},
        {"local--[[x]]a=1", "local       a=1"},
        {"--[=[x\r\ny]=]return 2", "      \r\n    return 2"},
        {"--!strict\nreturn '--'", "--!strict\nreturn '--'"},
        {"--[[unfinished", "--[[unfinished"},
    };
    for (const auto& test : cases) {
        if (removeComments(test[0]) != test[1]) {
            std::cerr << "Failed for " << test[0] << '\n';
            return 1;
        }
    }
}
