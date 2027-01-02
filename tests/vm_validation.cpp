// Build malformed programs from our own ISA, then use the normal packager.
// Put every fault after a return. A check that only runs in the dispatcher
// would already have let the script call the host and missed the fault.
#include "translator.hpp"
#include "obfuscator.hpp"
#include "virtualizer.hpp"
#include "Luau/Bytecode.h"
#include "Luau/Compiler.h"
#include "lua.h"
#include "lualib.h"

#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using namespace Protect;

void require(bool ok, const std::string& what) {
    if (!ok) throw std::runtime_error(what);
}

int called(lua_State* L) {
    ++*static_cast<int*>(lua_touserdata(L, lua_upvalueindex(1)));
    return 0;
}

void run(const std::string& src, const std::string& name, bool valid) {
    int calls = 0;
    std::unique_ptr<lua_State, decltype(&lua_close)> state(luaL_newstate(), lua_close);
    auto* L = state.get();
    require(L != nullptr, "cannot allocate state");
    luaL_openlibs(L);
    luaL_sandbox(L);
    luaL_sandboxthread(L);
    lua_pushlightuserdata(L, &calls);
    lua_pushcclosure(L, called, "print", 1);
    lua_setglobal(L, "print");
    auto bytes = Luau::compile(src);
    require(luau_load(L, "=validation", bytes.data(), bytes.size(), 0) == 0, name + " failed to compile");
    int status = lua_pcall(L, 0, 0, 0);
    auto* reason = status ? lua_tostring(L, -1) : nullptr;
    if (valid) {
        require(status == 0 && calls == 1, name + " failed control: " + (reason ? reason : ""));
    } else {
        require(calls == 0, name + " guest ran before rejection");
        require(status && reason && std::string(reason) == "invalid VM package", name + " unexpected error");
    }
}

int verify(uint32_t seed, int mode) {
    using O = Op;
    const Translator translator(seed);
    auto word = [&](Op op, uint8_t a = 0, uint8_t b = 0, uint8_t c = 0) {
        return packABC(translator.map()[size_t(op)], a, b, c);
    };
    auto jump = [&](int16_t delta) { return packAD(translator.map()[size_t(Op::JMP)], 0, delta); };
    const uint32_t k = 0x80000000u;
    const auto ret = word(O::RETURN, 0, 1);
    const auto load = word(O::LOADK);
    const auto closure = word(O::CLOSURE);
    const auto capture = word(O::CAPTURE, 1, 0);
    const auto many = word(O::VARARG, 3, 0);
    const auto send = word(O::CALL, 1, 0, 1);
    FlyProto leaf;
    leaf.maxstack = 1;
    leaf.nups = 1;
    leaf.code = {ret};
    FlyProto base;
    base.maxstack = 6;
    base.isvararg = 1;
    base.constants.resize(2);
    base.constants[0].type = FlyConstant::STRING;
    base.constants[0].s = "print";
    base.constants[1].type = FlyConstant::NUMBER;
    base.constants[1].n = 72;
    base.code = {word(O::GETGLOBAL), k, word(O::CALL, 0, 1, 1), ret};

    int rejected = 0;
    auto check = [&](std::string name, std::initializer_list<uint32_t> tail, bool valid = false,
                     bool child = false, bool variadic = true) {
        auto main = base;
        main.isvararg = variadic;
        main.code.insert(main.code.end(), tail);
        std::vector<FlyProto> protos;
        if (child) {
            protos.push_back(leaf);
            main.childProtos.push_back(0);
        }
        protos.push_back(main);
        auto bytes = translator.encodeCustom(protos, uint32_t(protos.size() - 1));
        Virtualizer::Options opts;
        opts.heads = mode;
        auto text = Virtualizer(seed).emitVirtualizedScript(Obfuscator(seed).obfuscate(bytes), opts);
        run(text, name, valid);
        if (!valid) ++rejected;
    };
    check("control", {}, true);
    check("legal forward jump", {jump(2), load, k + 1, ret}, true);
    check("legal backward edge", {load, k + 1, jump(-3)}, true);
    check("legal capture", {closure, 0, capture, ret}, true, true);
    check("legal open call with neutral move", {many, word(O::MOVE, 0, 1), send, ret}, true);
    check("unknown opcode", {255, ret});
    check("fallthrough", {word(O::MOVE)});
    check("jump before entry", {jump(-6), ret});
    check("jump past end", {jump(1), ret});
    check("forward into auxiliary word", {jump(1), load, k, ret});
    check("backward into auxiliary word", {load, k, jump(-2), ret});
    check("compare without jump", {word(O::EQ), ret});
    check("compare skips outside program", {word(O::LE), jump(-2)});
    check("missing auxiliary", {load});
    check("invalid constant tag", {load, 1, ret});
    check("unknown constant", {load, k + 2, ret});
    check("numeric global name", {word(O::GETGLOBAL), k + 1, ret});
    check("numeric field name", {word(O::SETTABLEKS), k + 1, ret});
    check("bad destination", {word(O::LOADNIL, 6), ret});
    check("bad source", {word(O::MOVE, 0, 6), ret});
    check("bad right operand", {word(O::ADD, 0, 0, 6), ret});
    check("inverted range", {word(O::CONCAT, 0, 3, 2), ret});
    check("missing method receiver", {word(O::NAMECALL, 5), k, ret});
    check("upvalue read", {word(O::GETUPVAL), ret});
    check("upvalue write", {word(O::SETUPVAL), ret});
    check("numeric loop range", {word(O::FORPREP, 4), ret});
    check("generic loop range", {word(O::FORGPREP, 3), ret});
    check("excess iterator results", {word(O::FORGLOOP, 0, 1), 4, ret});
    check("empty iterator results", {word(O::FORGLOOP, 0, 1), 0, ret});
    check("invalid list offset", {word(O::SETLIST, 0, 1, 2), 0, ret});
    check("invalid list range", {word(O::SETLIST, 0, 4, 4), 1, ret});
    check("arguments outside frame", {word(O::CALL, 4, 3, 1), ret});
    check("results outside frame", {word(O::CALL, 4, 1, 4), ret});
    check("return outside frame", {word(O::RETURN, 5, 3)});
    check("varargs outside frame", {word(O::VARARG, 4, 4), ret});
    check("not variadic", {many, send, ret}, false, false, false);
    check("open call without producer", {send, ret});
    check("open return without producer", {word(O::RETURN)});
    check("open list without producer", {word(O::SETLIST), 1, ret});
    check("open call missing fixed prefix", {many, word(O::CALL, 3, 0, 1), ret});
    check("double consumption", {many, send, send, ret});
    check("unconsumed results", {many, ret});
    check("jump into open chain", {jump(1), many, send, ret});
    check("stray capture", {capture, ret});
    check("missing child", {closure, 0, ret});
    check("missing capture", {closure, 0, ret}, false, true);
    check("excess capture", {closure, 0, capture, capture, ret}, false, true);
    check("invalid capture mode", {closure, 0, word(O::CAPTURE, 3), ret}, false, true);
    check("invalid captured register", {closure, 0, word(O::CAPTURE, 1, 6), ret}, false, true);
    check("invalid inherited slot", {closure, 0, word(O::CAPTURE, 2), ret}, false, true);
    check("jump into capture", {jump(2), closure, 0, capture, ret}, false, true);
    check("inconsistent captures", {closure, 0, capture, closure, 0, ret}, false, true);
    return rejected;
}

void translation() {
    auto check = [](const std::vector<uint32_t>& code, bool expected) {
        FlyProto fn;
        fn.constants.resize(1);
        std::string error;
        require(Translator(1).remapPublic(code, fn, error) == expected, "unexpected translation: " + error);
    };
    auto ret = packABC(LOP_RETURN, 0, 1, 0);
    auto load = packABC(LOP_LOADKX, 0, 0, 0);
    check({packAD(LOP_JUMP, 0, 2), load, 0, ret}, true);
    check({packAD(LOP_JUMP, 0, 1), load, 0, ret}, false);
    check({packAD(LOP_JUMP, 0, 0), LOP_CAPTURE, ret}, false);
    check({packAD(LOP_JUMP, 0, 0)}, false);
    check({packAD(LOP_JUMP, 0, 0), LOP_NOP}, false);
    check({255, ret}, false);
}
} // namespace

int main() {
    try {
        translation();
        int count = 0;
        for (uint32_t seed : {1u, 0x5acd5a13u, 0xffffffffu})
            for (int mode : {1, 2}) count += verify(seed, mode);
        std::cout << count << " malformed programs rejected before first host call\n";
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
