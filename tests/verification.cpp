#include "ast_pipeline.hpp"
#include "compiler.hpp"
#include "obfuscator.hpp"
#include "program.hpp"
#include "transformer.hpp"
#include "translator.hpp"
#include "virtualizer.hpp"

#include "Luau/Compiler.h"
#include "lua.h"
#include "lualib.h"

#include <algorithm>
#include <iostream>
#include <memory>
#include <numeric>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using namespace Protect;
constexpr uint32_t seed = 0x127af8u;
const Translator translator(seed);
using Options = Virtualizer::Options;
int checks = 0;

void require(bool ok, const std::string& reason) {
    if (!ok) throw std::runtime_error(reason);
}

void run(const std::string& script, const std::string& expectedError = {}) {
    std::unique_ptr<lua_State, decltype(&lua_close)> state(luaL_newstate(), lua_close);
    lua_State* L = state.get();
    require(L != nullptr, "out of memory");
    luaL_openlibs(L);
    luaL_sandbox(L);
    luaL_sandboxthread(L);
    std::string bytes = Luau::compile(script);
    if (luau_load(L, "=test", bytes.data(), bytes.size(), 0))
        throw std::runtime_error(std::string("failed to compile fixture: ") + lua_tostring(L, -1));
    int status = lua_pcall(L, 0, LUA_MULTRET, 0);
    const char* message = status ? lua_tostring(L, -1) : nullptr;
    std::string reason = message ? message : "";
    if (expectedError.empty()) {
        require(!status, "unexpected failure: " + reason);
        require(lua_gettop(L) == 1 && lua_type(L, 1) == LUA_TNUMBER && lua_tonumber(L, 1) == 73,
                "fixture did not return its sentinel");
    } else {
        require(status && reason.find("FLYX ") == 0 && reason.find(expectedError) != std::string::npos,
                "expected " + expectedError + ", got " + reason);
        lua_getglobal(L, "sideEffect");
        require(lua_isnil(L, -1), "payload ran before validation finished");
    }
    ++checks;
}

std::string generate(const Bytecode& program, const Options& options = {}) {
    return Virtualizer(seed).emitVirtualizedScript(Obfuscator(seed).obfuscate(program), options);
}

Translator::Result compile(const std::string& source) {
    auto compiled = Compiler().compile(source);
    require(compiled.success, compiled.error);
    auto ir = translator.translate(compiled.bytecode);
    require(ir.success, ir.error);
    return ir;
}

uint32_t word(Op op, uint8_t a = 0, uint8_t b = 0, uint8_t c = 0) {
    return packABC(translator.map()[size_t(op)], a, b, c);
}

FlyProto fixture() {
    FlyProto p;
    p.maxstack = 1;
    p.code = {word(Op::LOADN, 0, 73), word(Op::RETURN, 0, 2)};
    return p;
}

void reject(const FlyProto& p, const std::string& reason) {
    run(generate(translator.encodeCustom({p}, 0)), reason);
}

void envelopeTests() {
    auto valid = translator.encodeCustom({fixture()}, 0);
    auto outer = Obfuscator(seed).obfuscate(valid);
    for (size_t offset : {0, 4, 5, 8, 12, 15}) {
        auto copy = outer;
        copy.data()[offset] ^= 1;
        bool failed = false;
        try {
            Virtualizer(seed).emitVirtualizedScript(copy);
        } catch (const std::runtime_error&) {
            failed = true;
        }
        require(failed, "bad envelope accepted");
    }
    std::string emitted = generate(valid);
    run(emitted);
    // Change one byte of the printed literal without breaking Luau syntax.
    const std::string prefix = "buffer.fromstring(\"";
    auto start = emitted.find(prefix);
    require(start != std::string::npos, "payload missing");
    start += prefix.size();
    auto longer = emitted;
    longer.insert(start, "X");
    run(longer, "payload length");
    if (emitted[start] == '\\') start += 3;
    emitted[start] = emitted[start] == '0' ? '1' : '0';
    run(emitted, "payload checksum");

    // Build intentionally malformed programs using the normal serializer.
    // Each must fail on the inner syntax even with a fresh envelope.
    for (size_t i = 1; i < valid.size(); ++i) {
        auto shorter = valid;
        shorter.data().resize(i);
        run(generate(shorter), "truncated payload");
    }
    auto change = [&](size_t at, uint8_t value, const char* reason) {
        auto malformed = valid;
        malformed.data().at(at) = value;
        run(generate(malformed), reason);
    };
    change(0, 0, "format");
    change(4, 0, "build mismatch");
    change(8, VM_VERSION - 1, "unsupported version");
    change(9, 0, "prototype header");
    change(13, 1, "prototype header");
    auto effects = compile("sideEffect = 1 return 73").encoded;
    effects.data().push_back(0);
    run(generate(effects), "trailing data");
}

void mode2Tests() {
    // Different inputs below the same frame boundary must not change the
    // verifier, candidate pairs or interpreter emitted for a given build.
    size_t fileSize = 0;
    for (auto build : {1u, seed, 0xffffffffu}) {
        Transformer transformer(build);
        Transformer::Options full;
        full.vmHeads = 2;
        auto compact = full;
        compact.vmHeads = 1;
        std::string runtime;
        for (std::string source : {
            "return 73", "print('Hello from FLY') return 73",
            "local n=7 for i=1,11 do n+=i end return n",
            "local n=70 local function add(x) n+=x end add(3) return n",
            "local t={x=70} function t:get(x) return self.x+x end return t:get(3)",
            "local n=0 for _,x in {8, 65} do if x>0 then n+=x end end return n"
        }) {
            require(compile(source).encoded.size() <= 1020, "fixture crossed a frame boundary");
            const auto script = transformer.protect(source, full);
            require(script == transformer.protect(source), "unexpected default VM");
            if (!fileSize) fileSize = script.size();
            require(script.size() == fileSize, "Mode 2 file size varied within a frame");
            const auto start = script.find("local function verify(P,fn)");
            require(start != std::string::npos, "verifier missing");
            if (runtime.empty()) runtime = script.substr(start);
            require(script.substr(start) == runtime, "Mode 2 specialized the runtime by program");
            run(script);
        }
        auto small = transformer.protect("return 73", compact);
        require(small.size() < fileSize, "Mode 1 lost compact output");
        run(small);
    }

    Options options;
    options.heads = 2;
    auto p = fixture();
    p.constants = {{FlyConstant::STRING, false, 0, {}}};
    const size_t base = translator.encodeCustom({p}, 0).size();
    for (size_t size : {1020, 1021, 2044, 2045}) {
        p.constants[0].s.assign(size - base, 'a');
        auto program = translator.encodeCustom({p}, 0);
        require(program.size() == size, "incorrect boundary fixture");
        auto script = generate(program, options);
        const size_t expected = size <= 1020 ? 1024 : size <= 2044 ? 2048 : 3072;
        require(script.find("if n~=" + std::to_string(expected) + " or n>") != std::string::npos,
                "wrong Mode 2 frame size");
        run(script);
    }
    auto program = compile("sideEffect = true return 73").encoded;
    auto script = generate(program, options);
    auto end = script.find("\")\nlocal n=buffer.len(e)");
    require(end != std::string::npos && end >= 20 && script[end - 20] == '\\', "missing framed literal");
    // Corruption of the last padding byte must be detected as well.
    script[end - 17] = script[end - 17] == '0' ? '1' : '0';
    run(script, "payload checksum");
    program.data().push_back(0);
    run(generate(program, options), "trailing data");
    program.data().resize(program.size() - 2);
    run(generate(program, options), "truncated payload");
}

void structuralTests() {
    FlyProto p = fixture();
    p.isvararg = 2;
    reject(p, "frame header");
    p = fixture();
    p.numparams = 2;
    reject(p, "frame header");
    p = fixture();
    p.nups = 1;
    reject(p, "frame header");
    p = fixture();
    p.code.clear();
    p.constants = {{FlyConstant::NUMBER, false, 0, {}}};
    reject(p, "instruction limit");
    p = fixture();
    p.constants.resize(MAX_CONSTANTS + 1);
    reject(p, "constant limit");
    p = fixture();
    p.constants = {{FlyConstant::STRING, false, 0, std::string(MAX_STRING_BYTES + 1, 'X')}};
    reject(p, "string limit");
    p.constants = {{FlyConstant::BOOL, true, 0, {}}};
    auto invalid = translator.encodeCustom({p}, 0);
    invalid.data().at(invalid.size() - 5) = 2;
    run(generate(invalid), "invalid boolean");
    invalid.data().at(invalid.size() - 6) = 5;
    run(generate(invalid), "constant tag");

    auto bad = [&](std::vector<uint32_t> words, const char* reason) {
        auto f = fixture();
        f.code = std::move(words);
        reject(f, reason);
    };
    uint32_t ret = word(Op::RETURN, 0, 1);
    bad({255, ret}, "invalid opcode");
    bad({word(Op::LOADN)}, "missing terminator");
    bad({word(Op::LOADN, 1, 10), ret}, "invalid operand");
    bad({word(Op::ADDK), ret}, "invalid operand");
    bad({word(Op::LOADK), ret}, "invalid operand");
    bad({word(Op::CALL, 0, 2), ret}, "invalid operand");
    bad({word(Op::GETUPVAL), ret}, "invalid operand");
    bad({word(Op::VARARG), ret}, "invalid operand");
    bad({word(Op::LOADBOOL, 0, 2), ret}, "invalid operand");
    bad({word(Op::GETTABLEKS, 0, 0, 255), 0, ret}, "field operand");
    bad({word(Op::JMP, 0, 42), ret}, "branch range");
    bad({word(Op::JMPX, 33), ret}, "branch range");
    bad({word(Op::EQ), 2, ret}, "branch into data");
    bad({word(Op::JEQK), 0, ret}, "branch into data");
    bad({word(Op::JMP, 0, 1), word(Op::SETLIST, 0, 0, 1), 1, ret}, "branch into data");
    bad({word(Op::CAPTURE), ret}, "invalid instruction placement");
    bad({word(Op::CLOSURE), 0, ret}, "invalid operand");

    auto child = fixture(), root = fixture();
    run(generate(translator.encodeCustom({child, root}, 1)), "orphan prototype");
    root.childProtos = {1};
    run(generate(translator.encodeCustom({child, root}, 1)), "child reference");
    root.childProtos = {0, 0};
    run(generate(translator.encodeCustom({child, child, root}, 2)), "child reference");
    root.childProtos = {0};
    child.nups = 1;
    auto capture = [&](std::vector<uint32_t> code, const char* reason) {
        root.code = std::move(code);
        run(generate(translator.encodeCustom({child, root}, 1)), reason);
    };
    capture({word(Op::CLOSURE), 0, ret}, "missing capture");
    capture({word(Op::CLOSURE), 0, word(Op::CAPTURE, 3), ret}, "invalid operand");
    capture({word(Op::CLOSURE), 0, word(Op::CAPTURE, 2), ret}, "invalid operand");
    capture({word(Op::CLOSURE), 0, word(Op::CAPTURE, 1, 3), ret}, "invalid operand");
    capture({word(Op::JMP, 0, 2), word(Op::CLOSURE), 0, word(Op::CAPTURE), ret}, "branch into data");
    auto method = fixture();
    method.maxstack = 2;
    method.constants = {{FlyConstant::STRING, false, 0, "method"}};
    method.code = {word(Op::NAMECALL), ret};
    reject(method, "invalid operand");
    method.code = {word(Op::NAMECALL), word(Op::CALL, 1, 1, 1), ret};
    reject(method, "invalid operand");
    method.maxstack = 4;
    method.code = {word(Op::FORGPREP), ret};
    reject(method, "invalid operand");
}

void resultListTests() {
    const auto done = word(Op::RETURN, 0, 1);
    const auto open = word(Op::VARARG, 1, 0);
    const auto finish = word(Op::RETURN, 1, 0);
    const auto call = word(Op::CALL, 0, 0, 1);
    auto invalid = [&](std::vector<uint32_t> code, const char* message) {
        auto p = fixture();
        p.maxstack = 4;
        p.isvararg = 1;
        p.constants = {{FlyConstant::STRING, false, 0, "method"}};
        p.code = std::move(code);
        for (int heads : {1, 2}) {
            Options opts;
            opts.heads = heads;
            run(generate(translator.encodeCustom({p}, 0), opts), message);
        }
    };
    invalid({finish}, "invalid result range");
    invalid({call, done}, "invalid result range");
    invalid({word(Op::SETLIST, 0, 1, 0), 1, done}, "invalid result range");
    invalid({open, word(Op::RETURN, 2, 0)}, "invalid result range");
    invalid({open, word(Op::CALL, 1, 0, 1), done}, "invalid result range");
    invalid({open, word(Op::SETLIST, 0, 2, 0), 1, done}, "invalid result range");
    invalid({open, done}, "interrupted result list");
    invalid({open, open, finish}, "interrupted result list");
    invalid({open, word(Op::LOADN, 0, 2), finish}, "interrupted result list");
    invalid({open, word(Op::MOVE, 1, 0), finish}, "interrupted result list");
    invalid({open, word(Op::NAMECALL, 0, 0, 0), call, done}, "interrupted result list");
    invalid({word(Op::JMPIF, 0, 1), open, finish}, "branch into result list");
    invalid({word(Op::JMPIF, 0, 1), open, word(Op::CLOSEUPVALS), finish}, "branch into result list");
    invalid({open, finish, word(Op::JMP, 0, 254, 255)}, "branch into result list");
    auto zero=fixture();
    zero.isvararg=1;
    zero.maxstack=2;
    zero.code={word(Op::LOADN,0,73), open, word(Op::CLOSEUPVALS),word(Op::RETURN,0,0)};
    run(generate(translator.encodeCustom({zero},0)));
}

void livenessTests() {
    FlyProto p;
    p.constants = {{FlyConstant::STRING, false, 0, "discarded"}, {FlyConstant::NUMBER, false, 73, {}}};
    p.childProtos = {9, 10};
    std::vector<Instruction> code{
        {Op::JMP, 0, 0, 0, {}, 3},
        {Op::LOADK, 0, 0},
        {Op::CLOSURE, 0, 0, 0, 0},
        {Op::LOADK, 0, 1},
        {Op::RETURN, 0, 2}
    };
    std::string error;
    require(finalizeProgram(code, {0, 1, 2, 3, 4}, translator.map(), p, error), error);
    require(p.code.size() == 3 && p.constants.size() == 1 && p.constants[0].n == 73 && p.childProtos.empty(),
            "unreachable instructions or metadata survived");
    run(generate(translator.encodeCustom({p}, 0)));
    code = {{Op::JMP, 0, 0, 0, {}, 1}, {Op::CAPTURE, 0}, {Op::RETURN, 0, 1}};
    require(!finalizeProgram(code, {0, 1, 2}, translator.map(), p, error), "branch to capture");
    code = {{Op::JMP, 0, 0, 0, {}, -2}};
    require(!finalizeProgram(code, {0}, translator.map(), p, error), "negative branch");
    code = {{Op::LOADK, 0, 3}, {Op::RETURN, 0, 2}};
    require(!finalizeProgram(code, {0, 1}, translator.map(), p, error), "out of range constant");
}

void layoutTests() {
    // One live extended key becomes compact after unused constants disappear.
    FlyProto p;
    p.constants.resize(300);
    p.constants[299] = {FlyConstant::STRING, false, 0, "publicField"};
    std::vector<Instruction> code{
        {Op::NEWTABLE, 0},
        {Op::LOADN, 1, 73},
        {Op::SETTABLEKS, 1, 0, 255, 0x80000000u | 299},
        {Op::GETTABLEKS, 2, 0, 255, 0x80000000u | 299},
        {Op::RETURN, 2, 2}
    };
    std::string error;
    ProgramUsage usage;
    require(finalizeProgram(code, {0, 1, 2, 3, 4}, translator.map(), p, error, &usage), error);
    require(p.constants.size() == 1 && p.code.size() == 5, "extended field did not shrink");
    auto script = [&](const FlyProto& fn, const ProgramUsage& profile) {
        auto sealed = Obfuscator(seed).obfuscate(translator.encodeCustom({fn}, 0));
        return Virtualizer(seed).emitVirtualizedScript(sealed, Options{}, &profile);
    };
    run(script(p, usage));

    // The conditional edge keeps the middle of the function reachable, so
    // the other edge must use a long jump in the specialized interpreter.
    FlyProto wide;
    code = {{Op::LOADBOOL, 0}, {Op::JMPIF, 0, 0, 0, {}, 3}, {Op::JMP, 0, 0, 0, {}, 33003}};
    code.resize(33003, {Op::LOADN, 0, 42});
    code.push_back({Op::LOADN, 0, 73});
    code.push_back({Op::RETURN, 0, 2});
    std::vector<size_t> labels(code.size());
    std::iota(labels.begin(), labels.end(), 0);
    ProgramUsage longUsage;
    require(finalizeProgram(code, labels, translator.map(), wide, error, &longUsage), error);
    require(longUsage.used[size_t(Op::JMPX)], "long branch handler missing");
    run(script(wide, longUsage));
}

void recordTests() {
    const std::string control = R"luau(
local config = {
    PrivateFieldFactor = 7,
    PrivateFieldOffset = 3,
    PrivateFieldNote = "config-unused-7283",
    PrivateFieldActive = true
}
if config.PrivateFieldActive then return config.PrivateFieldFactor * 10 + config.PrivateFieldOffset end
return 0
)luau";
    auto folded = compile(control);
    require(folded.protos.size() == 1 && folded.protos[0].constants.empty(),
            "unused private configuration survived constant folding");
    run(control);
    run(generate(folded.encoded));

    const std::string assignments = R"luau(
local one = {a=4, b=6, c=true, text=[[hi
there]]}
one.a, one.b = one.b, one.a
local two = {a=1,b=4}
one.a+=two.a
assert(one.text=="hi\nthere" and one.b==4 and one.c)
local extra = {a=2}
extra.b=3
return one.a * 10 + extra.b
)luau";
    run(assignments);
    run(generate(compile(assignments).encoded));
    run(generate(compile("local __lpRecord0_1=1 local t={f=72} return t.f+__lpRecord0_1").encoded));
    run(generate(compile("local t={a=1,a=73} return t.a").encoded));
    run(generate(compile("local x=0 local function f() x+=1 return x end local t={a=f(), b=f()} return t.a*71 + t.b").encoded));
    std::string crowded;
    for (int i = 0; i < 36; ++i)
        crowded += "local t" + std::to_string(i) + "={a=73,b=2,c=3,d=4,e=5,f=6}\n";
    auto crowdedIR = compile(crowded + "return t35.a");
    for (const auto& proto : crowdedIR.protos)
        for (const auto& k : proto.constants)
            require(k.type != FlyConstant::STRING, "private field leaked after register limit retry");
    run(generate(crowdedIR.encoded));

    const std::string source = R"luau(--!strict
local cache: {PrivateRate:number} = { PrivateRate = 3 }
local function increment(delta:number)
    cache . PrivateRate += delta
    return cache.PrivateRate
end
do
    local cache = { VisibleKey = 4 }
    local alias = cache
    for k, v in alias do assert(k == "VisibleKey" and v == 4) end
end
assert(increment(12) == 15)
assert(`rate={cache.PrivateRate}` == "rate=15")
return increment(58)
)luau";
    auto ir = compile(source);
    bool visible = false;
    for (const auto& proto : ir.protos) {
        for (const auto& k : proto.constants) {
            require(k.s != "PrivateRate", "private key retained");
            visible |= k.s == "VisibleKey";
        }
    }
    require(visible, "observable key removed");
    run(source);
    run(generate(ir.encoded));
    // Constant strings, including escapes, share a slot with their dot
    // spelling. Reads through a closure preserve the original shared state.
    const std::string captured = R"luau(
local count = 0
local function effect(i)
    count = count * 10 + i
    return i
end
local t = {["PrivateFieldRate"]=58, PrivateFieldNote="unused-internal-canary",
           ["PrivateFieldOne"]=effect(1), PrivateFieldTwo=effect(2)}
local function increment(x)
    t["Private\x46ieldRate"] += x
    return t.PrivateFieldRate
end
return increment(3) + count
)luau";
    auto capturedIR = compile(captured);
    for (const auto& proto : capturedIR.protos)
        for (const auto& k : proto.constants)
            require(k.s.find("PrivateField") == std::string::npos && k.s != "unused-internal-canary",
                    "captured record retained private data");
    run(captured);
    run(generate(capturedIR.encoded));
    // A read-only top-level record need not carry any layout or
    // placeholder fields through a closure.
    const std::string settingsRead = R"luau(
local settings={initial=31,threshold=12,ignored="unused"}
local function read(x) return settings.initial+settings.threshold+x end
return read(30)
)luau";
    require(lowerPrivateRecords(settingsRead).find('{') == std::string::npos, "retained static settings table");
    run(generate(compile(settingsRead).encoded));
    for (const auto* body :
         {"local t={x=1} local function read() return t.x end t.x=73 return read()",
          "local t={x=1} local function read() return t.x end t['x']+=72 return read()",
          "local t={x=1} local function write() t.x=73 end write() return t.x",
          "local function build() local t={x=73} return function() return t.x end end return build()()"}) {
        require(lowerPrivateRecords(body).find('{') != std::string::npos, "shared instance replaced");
        run(generate(compile(body).encoded));
    }
    // With a fixed seed, changing only private names and discarded data
    // must leave no trace anywhere in the delivered file.
    auto settings = [](const std::string& key, const std::string& note) {
        return "local t={['" + key + "']=70,Note='" + note + "',"
               "Extra={labels={'" + note + "'},['" + key + "']=false}}\n"
               "local function add(x) t." + key + "+=x return t['" + key + "'] end\n"
               "return add(3)";
    };
    auto a = settings("Rate", "internal-label-8993");
    auto b = settings("Adjustment", "different private note");
    auto first = Transformer(seed).protect(a);
    require(first == Transformer(seed).protect(b), "discarded settings affected the generated file");
    run(a);
    run(b);
    run(first);
    const std::string effects = R"luau(
local n=0
local function effect()
    n+=1
    return "x"
end
local t={used=71, ignored={{effect()}}, other={[effect()]=42}}
return t.used+n
)luau";
    run(effects);
    run(generate(compile(effects).encoded));
    for (std::string body : {
        "local t={Field=1}\nreturn t['Field']+72",
        "local t={['Field']=1} return t.Field+72",
        "local t={Field=true} return t['Field']and 73 or 0",
        "local t={['']=2,['x\\0y']=71} return t['']+t['x\\000y']",
        "local t={Field=1,['Field']=73} return t['Field']",
        "local t={['x']=70} t['y']=3 return t.x+t.y",
        "local t={['Field']=2,Unused=73} local alias=t return alias['Unused']",
        "local t={['Field']=1,Unused=73} local k='Unused' return t[k]"
    }) {
        run(body);
        run(generate(compile(body).encoded));
    }
    for (std::string use : {
        "return t", "local other=t return other.Field", "return t['F'..suffix]", "return t[key]",
        "return t:Field()", "function t.Field() end", "function t:Field() end", "return #t",
        "for k in t do print(k) end", "return rawget(t, 'Field')", "return setmetatable(t,{})",
        "t={Field=44} return t.Field", "return function() return t end", "return {saved=t}",
        "return (if foo then t else nil)", "return `{t}`", "return t :: any"}) {
        std::string observable = "local t={Field=1}\n" + use;
        require(lowerPrivateRecords(observable) == observable, "unsafe record rewrite: " + use);
    }
    for (std::string body : {"1,Field=2", "['F'..suffix]=1", "[2]=1,Field=2"}) {
        std::string mixed = "local t={" + body + "} return t.Field";
        require(lowerPrivateRecords(mixed) == mixed, "mixed key rewrite");
    }
    auto crlf = std::string("local t = {\r\n  Internal = 73\r\n}\r\nreturn t.Internal");
    run(generate(compile(crlf).encoded));
}

void cacheTests() {
    const std::string source = R"luau(
local private = {total=0,scale=1}
local function count(n)
    local sum=0
    for i=1,n do
        if i%2==0 then sum+=i else sum-=1 end
    end
    private.total+=sum
end
for i=1,30 do count(200) end
assert(private.total==300000)
local function zero() end
zero()
return 73
)luau";
    auto ir = compile(source);
    auto program = ir.encoded;
    auto loop = compile("while true do end").encoded;
    auto simple = fixture();
    simple.maxstack = 2;
    simple.code = {word(Op::LOADN, 0, 73), word(Op::LOADN, 1, 1), word(Op::RETURN, 0, 2)};
    auto pair = translator.encodeCustom({simple}, 0);
    run(source);
    for (auto cache : {Options::Cache::Off, Options::Cache::Immediate, Options::Cache::Adaptive}) {
        Options options;
        options.heads = 2;
        options.cache = cache;
        run(generate(program, options));
        run(Virtualizer(seed).emitVirtualizedScript(Obfuscator(seed).obfuscate(program), options, &ir.usage));
        // Exercise both edges entering the second word of a potential pair.
        for (uint8_t cond : {0, 1}) {
            auto split = fixture();
            split.maxstack = 2;
            split.code = {word(Op::LOADBOOL, 0, cond), word(Op::JMPIF, 0, 1),
                          word(Op::LOADN, 0, 11), word(Op::LOADN, 1, 73), word(Op::RETURN, 1, 2)};
            run(generate(translator.encodeCustom({split}, 0), options));
        }
        options.stepLimit = 300;
        run(generate(loop, options), "instruction budget");
        options.stepLimit = 1;
        run(generate(pair, options), "instruction budget at word 2");
        options.stepLimit = 3;
        run(generate(pair, options));
    }
    require(Transformer(seed).protect(source) == Transformer(seed).protect(source), "unstable fixed-seed output");
}
} // namespace

int main() {
    try {
        envelopeTests();
        mode2Tests();
        structuralTests();
        resultListTests();
        livenessTests();
        layoutTests();
        recordTests();
        cacheTests();
        std::cout << checks << " execution checks passed\n";
    } catch (const std::exception& e) {
        std::cerr << "After " << checks << " checks: " << e.what() << '\n';
        return 1;
    }
}
