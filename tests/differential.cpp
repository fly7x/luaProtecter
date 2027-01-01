#include "comments.hpp"
#include "compiler.hpp"
#include "obfuscator.hpp"
#include "transformer.hpp"
#include "translator.hpp"
#include "virtualizer.hpp"
#include "Luau/Compiler.h"
#include "lua.h"
#include "lualib.h"

#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using namespace Protect;

std::string read(const std::string& file) {
    std::ifstream in(file, std::ios::binary);
    if (!in) throw std::runtime_error("cannot read " + file);
    return {std::istreambuf_iterator<char>(in), {}};
}

std::string scalar(lua_State* L, int i) {
    if (lua_type(L, i) == LUA_TNUMBER) {
        const double x = lua_tonumber(L, i);
        return std::string("number") + std::string(reinterpret_cast<const char*>(&x), sizeof(x));
    }
    size_t len;
    const char* s = luaL_tolstring(L, i, &len);
    std::string value = std::string(lua_typename(L, lua_type(L, i))) + ":" + std::string(s, len);
    lua_pop(L, 1);
    return value;
}

int capture(lua_State* L) {
    auto& out = *static_cast<std::string*>(lua_touserdata(L, lua_upvalueindex(1)));
    const int argc = lua_gettop(L);
    for (int i = 1; i <= argc; ++i) {
        if (i > 1) out += '\t';
        size_t n;
        const char* text = luaL_tolstring(L, i, &n);
        out.append(text, n);
        lua_pop(L, 1);
    }
    out += '\n';
    return 0;
}

struct Result {
    std::string output;
    std::vector<std::string> returns;
};

Result execute(const std::string& src, const std::string& label, const std::string& setup = {}) {
    Result observed;
    std::unique_ptr<lua_State, decltype(&lua_close)> state(luaL_newstate(), lua_close);
    auto* L = state.get();
    if (!L) throw std::runtime_error("out of memory");
    luaL_openlibs(L);
    luaL_sandbox(L);
    luaL_sandboxthread(L);
    lua_pushlightuserdata(L, &observed.output);
    lua_pushcclosure(L, capture, "print", 1);
    lua_setglobal(L, "print");
    auto run = [&](const std::string& code, int results) {
        auto bytes = Luau::compile(code);
        if (luau_load(L, "=audit", bytes.data(), bytes.size(), 0) || lua_pcall(L, 0, results, 0)) {
            const char* reason = lua_tostring(L, -1);
            throw std::runtime_error(label + " " + (reason ? reason : "non-string error"));
        }
    };
    if (!setup.empty()) run(setup, 0);
    run(src, LUA_MULTRET);
    for (int i = 1; i <= lua_gettop(L); ++i)
        observed.returns.push_back(scalar(L, i));
    if (!setup.empty()) {
        lua_getglobal(L, "flyxWritten");
        if (!lua_isnil(L, -1)) throw std::runtime_error(label + " leaked write to host");
    }
    return observed;
}

const std::string scores =
    "========== RESULTS ==========\nScore A:\t147\nScore B:\t132\nVerification A:\t24922\nVerification "
    "B:\t24367\n"
    "Round 1 | Score 38 | Combo 0\nRound 2 | Score 66 | Combo 1\nRound 3 | Score 72 | Combo 0\n"
    "Round 4 | Score 114 | Combo 1\nRound 5 | Score 123 | Combo 0\nRound 6 | Score 147 | Combo 1\n"
    "ALL TESTS PASSED\n";

int compare(const std::string& src, const std::string& name, const std::string& setup = {}) {
    auto reference = execute(src, name + " plain", setup);
    if (name == "scoring" && (reference.output != scores || !reference.returns.empty()))
        throw std::runtime_error("scoring transcript mismatch");
    if (reference.output.empty() && reference.returns.empty()) throw std::runtime_error("empty reference");
    int total = 0;
    for (std::string directive : {"", "--!optimize 0", "--!optimize 1", "--!optimize 2", "--!native"}) {
        auto input = directive.empty() ? src : directive + "\n" + src;
        const auto compiled = Compiler().compile(removeComments(input, true));
        if (!compiled.success) throw std::runtime_error(name + " " + compiled.error);
        for (uint32_t seed : {1u, 0x5acd5a13u, 0xffffffffu}) {
            auto ir = Translator(seed).translate(compiled.bytecode);
            if (!ir.success) throw std::runtime_error(name + " " + ir.error);
            auto data = Obfuscator(seed).obfuscate(ir.encoded);
            for (int mode : {1, 2}) {
                Virtualizer::Options opt;
                opt.heads = mode;
                auto label = name + (directive.empty() ? "" : " " + directive) + " mode " + std::to_string(mode) +
                             " seed " + std::to_string(seed);
                auto code = Virtualizer(seed).emitVirtualizedScript(data, opt);
                Transformer::Options options;
                options.vmHeads = mode;
                if (Transformer(seed).protect(input, options) != code)
                    throw std::runtime_error(label + " different production path");
                if (mode == 2 && Transformer(seed).protect(input) != code)
                    throw std::runtime_error(label + " wrong default mode");
                auto got = execute(code, label, setup);
                if (got.output != reference.output || got.returns != reference.returns)
                    throw std::runtime_error(label + " different output or return values");
                ++total;
            }
        }
    }
    std::cout << name << " " << total << " comparisons passed\n";
    return total;
}

void environment() {
    const std::string host = R"(
hostScriptToken="host only"
script={Name="Local"}
game={lookups=0}
function game:GetService(k) self.lookups+=1 return {Name=k} end
getgenv=function() game.lookups+=100 return {} end
)";
    const std::string src = R"(
assert(game.lookups==0 and script.Name=="Local","unexpected host access on startup")
assert(hostScriptToken==nil and _G.hostScriptToken==nil,"host key visible")
assert(getgenv==nil and getfenv==nil and setfenv==nil and loadstring==nil and load==nil)
assert(Players.Name=="Players" and Players==Players and game.lookups==1)
flyxWritten=73
assert(flyxWritten==73 and _G.flyxWritten==73)
Players=nil
assert(Players==nil)
return "isolated"
)";
    for (int mode : {1, 2}) {
        Transformer::Options options;
        options.vmHeads = mode;
        auto out = execute(Transformer(1).protect(src, options), "host", host);
        if (out.returns != std::vector<std::string>{"string:isolated"}) throw std::runtime_error("host result");
    }
    std::cout << "environment 2 policies passed\n";
}
} // namespace

int main(int argc, char** argv) {
    if (argc != 2 && argc != 3) return 2;
    const std::string selected = argc == 3 ? argv[2] : "all";
    int ran = 0;
    std::string root = std::string(argv[1]) + "/";
    if (selected == "october1" || selected == "october2") {
        Transformer::Options options;
        options.vmHeads = selected.back() - '0';
        std::cout << Transformer(1).protect(read(root + "scoring.luau"), options);
        return 0;
    }
    int failures = 0;
    auto test = [&](const std::string& name, auto fn) {
        if (selected != "all" && selected != name) return;
        ++ran;
        try {
            fn();
        } catch (const std::exception& e) {
            ++failures;
            std::cerr << e.what() << '\n';
        }
    };
    for (std::string name : {"scoring", "edge_cases", "semantics"})
        test(name, [&] { compare(read(root + name + ".luau"), name); });
    test("constructors", [] {
        // Simulate the engine's type tags. The constructor must see the
        // caller's original table, even for invalid or long keypoint lists.
        compare(R"(
local list=table.create(80,"keypoint")
local result=ColorSequence.new(list)
assert(result==list and #result==80,"changed sequence argument")
local mixed={"numberkey","invalid"}
assert(not pcall(NumberSequence.new,mixed))
assert(not pcall(function() NumberSequence.new(mixed) end),"discarded invalid keypoint")
return #result
)",
                "constructors", R"(
local original=typeof
typeof=function(v) return if v=="keypoint" then "ColorSequenceKeypoint" elseif v=="numberkey" then "NumberSequenceKeypoint" else original(v) end
ColorSequence={new=function(t) return t end}
NumberSequence={new=function(t) assert(t[2]~="invalid") return t end}
)");
    });
    test("environment", environment);
    return ran == 0 || failures ? 1 : 0;
}
