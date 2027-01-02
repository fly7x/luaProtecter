#include "comments.hpp"
#include "compiler.hpp"
#include "obfuscator.hpp"
#include "transformer.hpp"
#include "translator.hpp"
#include "virtualizer.hpp"
#include "Luau/Compiler.h"
#include "lua.h"
#include "lualib.h"

#include <algorithm>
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

Result execute(const std::string& src, const std::string& label, const std::string& setup = {},
               const std::string& after = {}) {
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
    if (!after.empty()) run(after, 0);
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

int compare(const std::string& src, const std::string& name, const std::string& setup = {},
            const std::string& after = {}) {
    auto reference = execute(src, name + " plain", setup, after);
    if (name == "studio_hub" && reference.output !=
        "ready\nopening\tSettings\nopened\tSettings\nopening\tMissing\nattempt to index nil with 'Visible'\n")
        throw std::runtime_error("unexpected reference navigation trace");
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
                auto got = execute(code, label, setup, after);
                if (got.output != reference.output || got.returns != reference.returns)
                    throw std::runtime_error(label + " different output or return values");
                ++total;
            }
        }
    }
    std::cout << name << " " << total << " comparisons passed\n";
    return total;
}

Translator::Result translate(const std::string& input, uint32_t seed) {
    auto compiled = Compiler().compile(removeComments(input, true));
    if (!compiled.success) throw std::runtime_error(compiled.error);
    auto ir = Translator(seed).translate(compiled.bytecode);
    if (!ir.success) throw std::runtime_error(ir.error);
    return ir;
}

void privacy(const std::string& source) {
    std::string renamed = source;
    for (auto from : {std::string("Internal"), std::string("Discarded"), std::string("removed")}) {
        for (size_t at = renamed.find(from); at != std::string::npos; at = renamed.find(from, at + 1))
            renamed.replace(at, from.size(), "CompletelyDifferent");
    }
    const std::string folded = "local function fee(x) return (x*331+1231)%7993 end return fee(6)";
    for (uint32_t seed : {1u, 0x5acd5a13u, 0xffffffffu}) {
        const auto original = translate(source, seed);
        if (original.encoded.data() != translate(renamed, seed).encoded.data())
            throw std::runtime_error("private edits changed the compiled program");
        for (const auto& proto : original.protos)
            for (const auto& constant : proto.constants)
                if (constant.s.find("Internal") != std::string::npos ||
                    constant.s.find("Discarded") != std::string::npos ||
                    constant.s.find("removed") != std::string::npos)
                    throw std::runtime_error("private constant retained");
        if (translate(folded, seed).encoded.data() != translate("return 3217", seed).encoded.data())
            throw std::runtime_error("constant helper was retained");
        for (int mode : {1, 2}) {
            Transformer::Options options;
            options.vmHeads = mode;
            Transformer tool(seed);
            if (tool.protect(source, options) != tool.protect(renamed, options))
                throw std::runtime_error("private edits changed the generated script");
        }
    }
    std::cout << "Private fields, unused data and arithmetic helper elimination passed\n";
}

// These comparisons concern the compiler's output before packaging. A
// smaller file by itself is not evidence that a calculation was removed.
void specialization(const std::string& root) {
    const auto closed = read(root + "closed_values.luau");
    const auto finite = read(root + "finite_inputs.luau");
    auto variant = closed;
    const auto predicate = variant.find("if n < 3 then");
    if (predicate == std::string::npos) throw std::runtime_error("missing threshold fixture");
    variant.replace(predicate, std::string("if n < 3 then").size(), "if n == 1 or n == 2 then");
    auto alternate = finite;
    const auto rate = alternate.find("i * 7393");
    if (rate == std::string::npos) throw std::runtime_error("missing rate fixture");
    alternate.replace(rate, 8, "i * 7000 + i * 393");
    auto removed = [](const Translator::Result& result, std::initializer_list<double> values) {
        for (const auto& proto : result.protos)
            for (const auto& k : proto.constants)
                if (k.type == FlyConstant::NUMBER && std::find(values.begin(), values.end(), k.n) != values.end())
                    throw std::runtime_error("calculation operand retained");
    };
    for (uint32_t seed : {1u, 0x5acd5a13u, 0xffffffffu}) {
        auto data = translate(closed, seed);
        if (data.protos.size() != 2) throw std::runtime_error("private factory still present");
        removed(data, {7517, 3727, 4723, 22591});
        removed(translate(finite, seed), {41321, 7393, 47111, 24191, 1237});
        for (int mode : {1, 2}) {
            Transformer::Options options;
            options.vmHeads = mode;
            Transformer tool(seed);
            if (tool.protect(closed, options) != tool.protect(variant, options) ||
                tool.protect(finite, options) != tool.protect(alternate, options))
                throw std::runtime_error("equivalent recipes retained distinct implementations");
        }
    }

    const std::string chain = R"(
local function inner(n)
    local x = 839451
    for i=1,n do x += i * 77531 end
    return x
end
local function middle(n) return inner(n) + 1 end
local function outer(n) return middle(n) - 1 end
return outer(4)
)";
    if (translate(chain, 1).encoded.data() != translate("return 1614761", 1).encoded.data())
        throw std::runtime_error("unreachable helper chain retained");

    // Compile only. A giant loop must stop folding and stay in the program.
    auto unbounded = translate(
        "local function long(n) local t=0 for i=1,n do t+=i end return t end return long(100000000)", 1);
    if (unbounded.protos.size() < 2) throw std::runtime_error("loop bound was ignored");
    std::cout << "Static and finite-domain privacy checks passed\n";
}

void compileTimeChecks(const std::string& root) {
    const auto input = read(root + "compiletime.luau");
    compare(input, "compiletime");
    const std::string marker = "--!compiletime calc\n";
    const std::string decl = "local function calc(x) return x*57 end\n";
    const std::string basic = decl + "return calc(2)";
    auto refuse = [](const std::string& source, Transformer::Options options = {}) {
        try {
            Transformer(1).protect(source, options);
        } catch (const std::exception& e) {
            if (std::string(e.what()).find("--!compiletime") != std::string::npos) return;
            throw;
        }
        throw std::runtime_error("required calculation was allowed to ship");
    };
    for (const auto& header : {"--!compiletime\n", "--!compiletime 2bad\n", "--!compiletime missing\n",
                               "--!compiletime calc extra\n", "--!compiletime calc\n--!compiletime calc\n"})
        refuse(header + basic);
    refuse(decl + marker + "return calc(2)");
    refuse(marker + decl + basic);
    refuse(marker + "do " + basic + " end");
    refuse(marker + "local calc=4\n" + basic);
    refuse(marker + "local calc = function() return 2 end return calc()");
    refuse(marker + decl + "local alias=calc return alias(2)");
    refuse(marker + decl + "calc=print return calc(2)");
    refuse(marker + decl + "return calc(script:GetAttribute('Live'))");
    refuse(marker + decl + "local a=calc(42) return a, calc(script.Live)");
    refuse(marker + "local function calc(n,x) local y=53 for i=1,n do y+=i end return x*y end "
                    "local z=script.Live return calc(3,z)");
    refuse(marker + "local function calc() local t={} table.insert(t,t) return t end return calc()");
    refuse(marker + "local function calc() local t={} return {t,t} end return calc()");
    refuse(marker + "local t={9} local function calc() return t end return calc()");
    refuse(marker + "local function calc() local x=0 for i=1,10000000 do x+=i end return x end return calc()");
    refuse(marker + "local function calc() print('effect') return 7 end return calc()");
    refuse(marker + "local function calc() local function change() script.Live=45 end change() return 7 end return calc()");
    refuse(marker + "local t={} local function calc() table.insert(t,7) return 7 end return calc()");
    refuse(marker + "local function calc() local t={} table.insert(t,7) return t end local q=table return calc(),q");
    refuse(marker + "local function calc() local t={} for i=1,129 do table.insert(t,i) end return t end return calc()");
    Transformer::Options hybrid;
    hybrid.virtualize = false;
    hybrid.wholeScriptEncrypt = true;
    refuse(marker + basic, hybrid);
    hybrid.removeComments = false;
    refuse(marker + basic, hybrid);
    const std::string inert = R"(--[==[--!compiletime nope]==]
local a = "--!compiletime another"
local b = [=[--!compiletime unknown]=]
return a, b, `--!compiletime {a}`
)";
    compare(inert, "directive inside data");
    Transformer(1).protect(inert, hybrid);
    if (Transformer(1).protect("--!strict\r\n--!compiletime\tcalc  \r\n" + basic) !=
        Transformer(1).protect("return 114"))
        throw std::runtime_error("closed helper should reduce to its result");
}

void projectionChecks(const std::string& root) {
    const auto source = read(root + "projection.luau");
    compare(source, "projection");
    const auto tables = read(root + "compiletime.luau");
    auto replace = [](std::string s, const std::string& from, const std::string& to) {
        s.replace(s.find(from), from.size(), to);
        return s;
    };
    auto different = replace(source, "6511", "6521");
    auto equivalent = replace(different, "7521", "7531");
    equivalent = replace(equivalent, "8421", "8431");
    equivalent = replace(equivalent, "n * 5 + 37", "(n - 10) * 5 + 37");
    equivalent = replace(equivalent, "rate % 31", "(rate + 31) % 31");
    auto otherTable = replace(tables, "i * 233", "i * 208 + i * 25");
    auto changedTable = replace(tables, "i * 233", "i * 234");
    for (uint32_t seed : {1u, 0x5acd5a13u, 0xffffffffu}) {
        for (int mode : {1, 2}) {
            Transformer::Options opts;
            opts.vmHeads = mode;
            Transformer tool(seed);
            auto out = tool.protect(source, opts);
            auto chart = tool.protect(tables, opts);
            if (out != tool.protect(equivalent, opts) || chart != tool.protect(otherTable, opts))
                throw std::runtime_error("private selector labels or calculation retained");
            if (out == tool.protect(different, opts) || chart == tool.protect(changedTable, opts))
                throw std::runtime_error("different public results need different programs");
        }
    }
}

void rejection() {
    constexpr uint32_t seed = 97;
    const auto original = translate("return 314", seed);
    int count = 0;
    auto reject = [&](const std::string& src) {
        try {
            execute(src, "damaged");
        } catch (const std::runtime_error& e) {
            if (std::string(e.what()) != "damaged invalid VM package") throw;
            ++count;
            return;
        }
        throw std::runtime_error("bad VM input accepted");
    };
    for (int mode : {1, 2}) {
        Virtualizer::Options options;
        options.heads = mode;
        auto build = [&](const Bytecode& bytes) {
            return Virtualizer(seed).emitVirtualizedScript(Obfuscator(seed).obfuscate(bytes), options);
        };
        auto src = build(original.encoded);
        if (execute(src, "valid").returns != execute("return 314", "plain").returns)
            throw std::runtime_error("missing valid fixture result");
        // Single accidental digit change in the first emitted data array.
        const size_t start = src.find("={", src.find("end)()\n"));
        if (start == std::string::npos) throw std::runtime_error("missing fixture array");
        auto badByte = src;
        badByte.replace(start + 2, src.find(',', start) - start - 2, "256");
        reject(badByte);
        auto badLength = src;
        badLength.insert(start + 2, "0,");
        reject(badLength);
        char& digit = src.at(start + 2);
        digit = digit == '1' ? '2' : '1';
        reject(src);

        for (size_t n = 1; n < original.encoded.size(); ++n) {
            auto cut = original.encoded;
            cut.data().resize(n);
            reject(build(cut));
        }
        auto extra = original.encoded;
        extra.data().push_back(0);
        reject(build(extra));
        auto stale = original.encoded;
        stale.data()[8] = 3;
        reject(build(stale));
        auto self = original.protos;
        self[0].childProtos.push_back(0);
        reject(build(Translator(seed).encodeCustom(self, 0)));

        // Well-formed transport, invalid program. Use the production
        // encoder to ensure these reach structural validation.
        const auto& leaf = original.protos.front();
        auto parent = leaf;
        parent.childProtos = {0};
        auto duplicate = leaf;
        duplicate.childProtos = {0, 0};
        auto shared = leaf;
        shared.childProtos = {0, 1};
        auto program = [&](std::vector<FlyProto> protos, uint32_t root) {
            return build(Translator(seed).encodeCustom(protos, root));
        };
        reject(program({leaf, parent}, 0));          // non-root entry
        reject(program({leaf, leaf}, 1));            // disconnected child
        reject(program({leaf, leaf, duplicate}, 2)); // duplicate slot and orphan
        reject(program({leaf, parent, shared}, 2));  // two parents

        // Damage an unused slot in the final 64-entry opcode metadata block.
        // A valid-program run never dispatches through that slot.
        auto damaged = build(original.encoded);
        auto endOfArrays = damaged.find("local function invalidPackage");
        auto last = damaged.rfind("={", endOfArrays);
        auto end = damaged.find('}', last);
        if (last == std::string::npos || end == std::string::npos ||
            std::count(damaged.begin() + last, damaged.begin() + end, ',') != 63)
            throw std::runtime_error("missing opcode metadata fixture");
        auto slot = damaged.rfind(',', end) + 1;
        auto badSlot = damaged;
        badSlot.replace(slot, end - slot, "false");
        reject(badSlot);
        auto wrongSlot = damaged;
        wrongSlot.replace(slot, end - slot, "0");
        reject(wrongSlot);
        damaged.erase(slot - 1, end - slot + 1);
        reject(damaged);
    }
    std::cout << count << " damaged fixtures rejected\n";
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
    for (std::string name : {"scoring", "edge_cases", "semantics", "private_records", "public_records", "calculations",
                            "closed_values", "finite_inputs", "static_fallbacks"})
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
    test("privacy", [&] { privacy(read(root + "private_records.luau")); });
    test("specialization", [&] { specialization(root); });
    test("compiletime", [&] { compileTimeChecks(root); });
    test("projection", [&] { projectionChecks(root); });
    test("portable_ops", [&] {
        const auto src = read(root + "portable_ops.luau");
        compare(src, "portable_ops");
        for (int mode : {1, 2}) {
            Transformer::Options opts;
            opts.vmHeads = mode;
            const auto generated = Transformer(1).protect(src, opts);
            for (auto token : {"//", "!=", "&&", "||", "<<", ">>", "++", "continue"})
                if (generated.find(token) != std::string::npos)
                    throw std::runtime_error(std::string("nonportable output token: ") + token);
        }
    });
    test("ui_errors", [&] {
        compare(read(root + "studio_hub.luau"), "studio_hub", read(root + "hub_host.luau"), "testNavigation()");
        compare(read(root + "ui_errors.luau"), "synthetic UI errors");
        auto mustFail = [](const std::string& src, const std::string& expected) {
            try {
                execute(src, "uncaught");
            } catch (const std::runtime_error& e) {
                if (std::string(e.what()).find(expected) != std::string::npos) return;
                throw;
            }
            throw std::runtime_error("uncaught error was swallowed");
        };
        for (const auto& expr : {std::string("v.Visible"), std::string("v()")}) {
            std::string src = "local v=nil return " + expr;
            auto reason = expr == "v()" ? "attempt to call a nil value" : "attempt to index nil";
            mustFail(src, reason);
            for (int mode : {1, 2}) {
                Transformer::Options opts;
                opts.vmHeads = mode;
                mustFail(Transformer(1).protect(src, opts), reason);
            }
        }
    });
    test("live_inputs", [] {
        const auto src = R"(
local function curve(n)
    local price = 6847
    for i=1,n do price = (price * 7 + i) % 18671 end
    return price
end
local selected = if script:GetAttribute("Level") == 1 then 5 else 7
local value = curve(selected)
return value, script:GetAttribute("Reads")
)";
        for (int level : {1, 2})
            compare(src, "changing attribute", "script={reads=0} function script:GetAttribute(k) "
                    "if k=='Reads' then return self.reads end assert(k=='Level') self.reads+=1 return " + std::to_string(level) + " end");
        compare(R"(
local original = math
math = {min=function(x,y) return original.max(x,y) end}
local function custom(x) return math.min(x,4) end
return custom(7)
)", "rebound global");
    });
    test("rejection", rejection);
    test("environment", environment);
    return ran == 0 || failures ? 1 : 0;
}
