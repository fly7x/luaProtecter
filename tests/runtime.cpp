#include "transformer.hpp"
#include "Luau/Compiler.h"
#include "lua.h"
#include "lualib.h"

#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>

namespace {
constexpr const char* marker = "vm-test-marker-8d9c21";

// Require a result: a loader that silently returns early must fail the test.
void run(const std::string& script, const std::string& name) {
    std::unique_ptr<lua_State, decltype(&lua_close)> state(luaL_newstate(), lua_close);
    if (!state) throw std::runtime_error("could not allocate Luau state");
    lua_State* L = state.get();
    luaL_openlibs(L);
    luaL_sandbox(L);
    luaL_sandboxthread(L);
    const std::string bytes = Luau::compile(script);
    if (luau_load(L, name.c_str(), bytes.data(), bytes.size(), 0) != 0 ||
        lua_pcall(L, 0, LUA_MULTRET, 0) != 0) {
        const char* message = lua_tostring(L, -1);
        throw std::runtime_error(name + ": " + (message ? message : "runtime error"));
    }
    if (lua_gettop(L) != 3 || lua_type(L, 1) != LUA_TSTRING ||
        std::string(lua_tostring(L, 1)) != marker || !lua_isnil(L, 2) ||
        !lua_isboolean(L, 3) || lua_toboolean(L, 3))
        throw std::runtime_error(name + ": missing or incorrect return values");
}

void check(const std::string& source) {
    run(source, "original");
    for (int mode : {1, 2}) {
        Transformer::Options options;
        options.vmHeads = mode;
        std::string previous;
        for (uint32_t seed : {1u, 0x12345678u, 0xffffffffu}) {
            auto generated = Transformer(seed).protect(source, options);
            if (generated.find(marker) != std::string::npos)
                throw std::runtime_error("test literal exposed in generated source");
            if (generated == previous)
                throw std::runtime_error("different seeds produced identical output");
            run(generated, "mode " + std::to_string(mode) + " seed " + std::to_string(seed));
            previous = std::move(generated);
        }
    }
}

void checkLargeFunction() {
    std::string source = "local rows, fields = {}, {}\n";
    for (int i = 1; i <= 100; ++i) {
        const auto n = std::to_string(i);
        source += "rows[" + n + "] = {a=" + n + ", b=" + std::to_string(i * 2) + ", c='key'}\n";
    }
    // Cross the compact field index boundary, including a method call.
    for (int i = 1; i <= 300; ++i) {
        const auto n = std::to_string(i);
        source += "fields.field" + n + " = " + n + "\n";
    }
    check(source + R"luau(
        for i,row in ipairs(rows) do
            assert(row.a == i and row.b == i*2 and row.c == 'key', 'table template')
        end
        for i=1,300 do assert(fields['field'..i] == i, 'field index') end
        function fields:readLast() return self.field300 end
        assert(fields:readLast() == 300, 'method index')
        return "vm-test-marker-8d9c21", nil, false
    )luau");
}

void checkHotFunction() {
    // Ensure a hot loop uses extended field indices. AUX data must never
    // be treated as the second instruction of a pair, regardless of seed.
    std::string source = "local keys = {";
    for (int i = 1; i <= 270; ++i)
        source += "'key" + std::to_string(i) + "',";
    check(source + R"luau(}
        local row = {first = 3, second = 8}
        local sum = 0
        for i = 1, 2400 do
            row.first = i
            sum += row.first + row.second
        end
        assert(sum == 2900400 and keys[270] == 'key270', "extended index in hot loop")
        return "vm-test-marker-8d9c21", nil, false
    )luau");
}

void checkStrings() {
    // Cover one-call string construction and the bounded unpack fallback.
    // Expected bytes are computed independently inside the running program.
    std::string source = "local strings = {";
    for (int length : {0, 1, 2, 3, 4, 5, 63, 64, 65, 256, 4097}) {
        source += "{" + std::to_string(length) + ", '";
        for (int i = 0; i < length; ++i)
            source += "\\" + std::to_string((i * 53 + length) % 256);
        source += "'},";
    }
    check(source + R"luau(}
        for _, pair in ipairs(strings) do
            local n, s = pair[1], pair[2]
            assert(#s == n, "literal length")
            for i=1,n do
                assert(string.byte(s, i) == ((i-1)*53+n)%256, "literal byte")
            end
        end
        return "vm-test-marker-8d9c21", nil, false
    )luau");
}

void checkRejected(const std::string& source, const std::string& expected) {
    try {
        Transformer(1).protect(source);
    } catch (const std::runtime_error& e) {
        if (std::string(e.what()).find(expected) != std::string::npos) return;
        throw;
    }
    throw std::runtime_error("expected rejection: " + expected);
}
} // namespace

int main(int argc, char** argv) {
    try {
        if (argc != 2) throw std::runtime_error("expected a test name or Luau file");
        const std::string name = argv[1];
        if (name == "large") {
            checkLargeFunction();
        } else if (name == "hot") {
            checkHotFunction();
        } else if (name == "strings") {
            checkStrings();
        } else if (name == "limits") {
            checkRejected("return '" + std::string(100001, 'x') + "'", "length limit");
            checkRejected("local = 1", "Compilation failed: :1:");
            std::string functions = "local t = {}\n";
            for (int i = 1; i <= 512; ++i)
                functions += "t[" + std::to_string(i) + "] = function() return " + std::to_string(i) + " end\n";
            checkRejected(functions + "return t", "too many functions");
        } else if (name == "recursion") {
            Transformer::Options mode2;
            mode2.vmHeads = 2;
            const std::string recursion = R"luau(
                local function deep(n)
                    if n == 0 then return 101 end
                    return deep(n - 1)
                end
                assert(deep(10000) == 101)
                return "vm-test-marker-8d9c21", nil, false
            )luau";
            run(recursion, "direct recursion");
            run(Transformer(1).protect(recursion, mode2), "VM recursion");
        } else {
            std::ifstream file(name);
            if (!file) throw std::runtime_error("cannot open Luau test file");
            const std::string source(std::istreambuf_iterator<char>(file), {});
            check(source);
            check("--!optimize 0\n" + source);
            check("--!optimize 1\n" + source);
        }
    } catch (const std::exception& ex) {
        std::cerr << ex.what() << '\n';
        return 1;
    }
}
