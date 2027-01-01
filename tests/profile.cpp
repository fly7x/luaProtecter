// Benchmarks trusted fixtures in a fresh standalone Luau state. The custom
// allocator measures VM bytes, excluding the C++ compiler and process RSS.
#include "Luau/Compiler.h"
#include "lua.h"
#include "lualib.h"
#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <string>

namespace {
using Clock = std::chrono::steady_clock;
struct Metrics {
    size_t live = 0, peak = 0, entryPeak = 0;
    Clock::time_point entry{};
};

void* track(void* ud, void* ptr, size_t old, size_t size) {
    auto& m = *static_cast<Metrics*>(ud);
    if (!ptr) old = 0;
    if (!size) {
        m.live -= old;
        std::free(ptr);
        return nullptr;
    }
    void* p = std::realloc(ptr, size);
    if (p) {
        m.live = m.live - old + size;
        m.peak = std::max(m.peak, m.live);
    }
    return p;
}

int output(lua_State* L) {
    auto& m = *static_cast<Metrics*>(lua_touserdata(L, lua_upvalueindex(1)));
    if (m.entry == Clock::time_point{}) {
        m.entry = Clock::now();
        m.entryPeak = m.peak;
    }
    for (int i = 1, n = lua_gettop(L); i <= n; ++i) {
        if (i > 1) std::cout << '\t';
        size_t size;
        auto text = luaL_tolstring(L, i, &size);
        std::cout.write(text, size);
        lua_pop(L, 1);
    }
    std::cout << '\n';
    return 0;
}

double ms(Clock::duration time) {
    return std::chrono::duration<double, std::milli>(time).count();
}
} // namespace

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    std::ifstream file(argv[1], std::ios::binary);
    if (!file) return 2;
    std::string source{std::istreambuf_iterator<char>(file), {}};
    Metrics m;
    std::unique_ptr<lua_State, decltype(&lua_close)> state(lua_newstate(track, &m), lua_close);
    auto L = state.get();
    if (!L) return 2;
    luaL_openlibs(L);
    luaL_sandbox(L);
    luaL_sandboxthread(L);
    lua_pushlightuserdata(L, &m);
    lua_pushcclosure(L, output, "print", 1);
    lua_setglobal(L, "print");
    lua_gc(L, LUA_GCCOLLECT, 0);
    const size_t base = m.peak = m.live;
    const auto start = Clock::now();
    auto bytes = Luau::compile(source);
    const auto compiled = Clock::now();
    int status = luau_load(L, "=profile", bytes.data(), bytes.size(), 0);
    const auto loaded = Clock::now();
    if (status || lua_pcall(L, 0, 0, 0)) {
        std::cerr << (lua_tostring(L, -1) ? lua_tostring(L, -1) : "runtime error") << '\n';
        return 1;
    }
    const auto end = Clock::now();
    if (m.entry == Clock::time_point{}) return 1;
    std::cout << "PROFILE " << source.size() << " " << bytes.size() << " " << ms(compiled - start) << " "
              << ms(loaded - compiled) << " " << ms(m.entry - loaded) << " " << ms(end - m.entry) << " "
              << (m.entryPeak - base) / 1024.0 << " " << (m.peak - base) / 1024.0 << '\n';
}
