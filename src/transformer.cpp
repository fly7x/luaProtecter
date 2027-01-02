#include "comments.hpp"
#include "transformer.hpp"
#include "compiler.hpp"
#include "translator.hpp"
#include "obfuscator.hpp"
#include "virtualizer.hpp"
#include "isa.hpp"

#include <chrono>
#include <random>
#include <stdexcept>
#include <sstream>
#include <cstdint>
#include <vector>
#include <string>
#include <cstdio>

using Protect::mix32;
Transformer::Transformer() : seed_(0) {}
Transformer::Transformer(uint64_t seed) : seed_(seed) {}

uint64_t Transformer::generateSeed() const {
    if (seed_) return seed_;
    std::random_device rd;
    uint64_t s = (uint64_t(rd()) << 32) ^ uint64_t(rd());
    s ^= uint64_t(std::chrono::high_resolution_clock::now().time_since_epoch().count());
    if (!s) s = 0xA341316C9E3779B9ULL;
    return s;
}

static std::string flyBanner(const char* modeLine) {
    std::ostringstream o;
    o << "--[[\n"
         "  ╔══════════════════════════════════════════╗\n"
         "  ║          FŁÝ  ·  FLYX  Protection         ║\n"
         "  ║  " << modeLine << "\n"
         "  ╚══════════════════════════════════════════╝\n"
         "]]\n";
    return o.str();
}

std::string Transformer::emitHybrid(const std::string& source, uint32_t seed) const {
    std::vector<uint8_t> plain(source.begin(), source.end());

    // 3-pass XOR (must match Lua decrypt + umul32 mix32)
    uint32_t s1 = seed;
    for (size_t i = 0; i < plain.size(); ++i) {
        s1 = mix32(s1 + uint32_t(i) + 0x9E3779B9u);
        uint8_t k = uint8_t(s1 ^ (s1 >> 8) ^ uint8_t(i * 131u + 17u));
        plain[i] = uint8_t(plain[i] ^ k);
    }
    uint32_t s2 = seed ^ 0xC2B2AE35u;
    for (size_t i = plain.size(); i-- > 0;) {
        s2 = mix32(s2 + uint32_t(i) * 0x85EBCA6Bu);
        uint8_t k = uint8_t(s2 ^ (s2 >> 16) ^ uint8_t(i * 47u + 91u));
        plain[i] = uint8_t(plain[i] ^ k);
    }
    uint32_t s3 = mix32(seed ^ 0xDEADBEEFu);
    for (size_t i = 0; i < plain.size(); ++i) {
        s3 = mix32(s3 + uint32_t(i) * 0x27D4EB2Du + 0x165667B1u);
        uint8_t k = uint8_t(s3 ^ (s3 >> 11) ^ uint8_t(i * 19u + 63u));
        plain[i] = uint8_t(plain[i] ^ k);
    }

    uint32_t sum = 0;
    for (uint8_t b : plain)
        sum = (sum + b + ((sum << 3) & 0xFFFFFFFFu)) ^ (sum >> 5);

    uint32_t psum = 0;
    for (size_t i = 0; i < source.size(); ++i)
        psum = (psum + uint8_t(source[i]) * (1u + uint32_t(i % 7))) & 0xFFFFFFFFu;

    size_t n = plain.size();
    size_t n1 = n / 4, n2 = n / 4, n3 = n / 4, n4 = n - n1 - n2 - n3;

    auto hid = [&](uint32_t tag) {
        uint32_t h = mix32(seed ^ tag ^ 0x811C9DC5u);
        char buf[16];
        std::snprintf(buf, sizeof(buf), "_%x", h & 0xFFFFFFu);
        return std::string(buf);
    };
    std::string A = hid(1), B = hid(2), C = hid(3), D = hid(4), go = hid(5);

    std::ostringstream o;
    o << flyBanner("Hybrid  ·  3-pass  ·  sealed  ·  native");

    auto emitChunk = [&](const std::string& name, size_t off, size_t len) {
        o << "local " << name << "={";
        for (size_t i = 0; i < len; ++i) {
            if (i) o << ",";
            if (i && (i % 18) == 0) o << "\n";
            o << int(plain[off + i]);
        }
        o << "}\n";
    };
    emitChunk(A, 0, n1);
    emitChunk(B, n1, n2);
    emitChunk(C, n1 + n2, n3);
    emitChunk(D, n1 + n2 + n3, n4);

    o << "local K={" << seed << "," << (seed ^ 0xC2B2AE35u) << ","
      << mix32(seed ^ 0xDEADBEEFu) << "," << psum << "," << sum << "}\n";

    o << "local function " << go << "()\n";
    o << "local sealed={}\n";
    o << "for i=1,#" << A << " do sealed[#sealed+1]=" << A << "[i] end\n";
    o << "for i=1,#" << B << " do sealed[#sealed+1]=" << B << "[i] end\n";
    o << "for i=1,#" << C << " do sealed[#sealed+1]=" << C << "[i] end\n";
    o << "for i=1,#" << D << " do sealed[#sealed+1]=" << D << "[i] end\n";
    o << "do local a=0 for i=1,#sealed do local c=sealed[i] "
         "a=bit32.bxor(a+c+bit32.band(bit32.lshift(a,3),0xFFFFFFFF),bit32.rshift(a,5)) end "
         "if a~=K[5] then error(\"hybrid sealed\") end end\n";
    o << A << "," << B << "," << C << "," << D << "=nil,nil,nil,nil\n";

    o << "local function umul32(a,b)\n"
         "local aL=bit32.band(a,0xFFFF) local aH=bit32.rshift(a,16)\n"
         "local bL=bit32.band(b,0xFFFF) local bH=bit32.rshift(b,16)\n"
         "local lo=aL*bL local mid=aL*bH+aH*bL\n"
         "return bit32.band(lo+bit32.lshift(bit32.band(mid,0xFFFF),16),0xFFFFFFFF)\n"
         "end\n"
         "local function mix(x)\n"
         "x=bit32.bxor(x,bit32.rshift(x,16))\n"
         "x=umul32(x,0x7FEB352D)\n"
         "x=bit32.bxor(x,bit32.rshift(x,15))\n"
         "x=umul32(x,0x846CA68B)\n"
         "x=bit32.bxor(x,bit32.rshift(x,16))\n"
         "return x\n"
         "end\n";

    o << "local function decBytes(chunk)\n"
         "local o={} for i=1,#chunk do o[i]=chunk[i] end\n"
         "local s=K[3]\n"
         "for i=1,#o do\n"
         "s=mix(s+(i-1)*0x27D4EB2D+0x165667B1)\n"
         "local k=bit32.band(bit32.bxor(s,bit32.rshift(s,11),(i-1)*19+63),255)\n"
         "o[i]=bit32.band(bit32.bxor(o[i],k),255)\n"
         "end\n"
         "s=K[2]\n"
         "for i=#o,1,-1 do\n"
         "s=mix(s+(i-1)*0x85EBCA6B)\n"
         "local k=bit32.band(bit32.bxor(s,bit32.rshift(s,16),(i-1)*47+91),255)\n"
         "o[i]=bit32.band(bit32.bxor(o[i],k),255)\n"
         "end\n"
         "s=K[1]\n"
         "for i=1,#o do\n"
         "s=mix(s+(i-1)+0x9E3779B9)\n"
         "local k=bit32.band(bit32.bxor(s,bit32.rshift(s,8),(i-1)*131+17),255)\n"
         "o[i]=bit32.band(bit32.bxor(o[i],k),255)\n"
         "end\n"
         "local t={} for i=1,#o do t[i]=string.char(o[i]) end return table.concat(t)\n"
         "end\n";

    o << "local src=decBytes(sealed) sealed=nil\n";
    o << "local function psum(s)\n"
         "local sum=0 for i=1,#s do sum=bit32.band(sum+string.byte(s,i)*(1+(i-1)%7),0xFFFFFFFF) end return sum\n"
         "end\n";
    o << "if psum(src)~=K[4] then error(\"hybrid psum\") end\n";
    o << "local ld=loadstring or load\n";
    o << "if type(ld)~=\"function\" then error(\"no loadstring\") end\n";
    o << "local fn,err=ld(src) src=nil\n";
    o << "if not fn then error(tostring(err)) end\n";
    o << "return fn()\n";
    o << "end\n";
    o << "return " << go << "()\n";
    return o.str();
}

std::string Transformer::protect(const std::string& source) const {
    Options opts;
    return protect(source, opts);
}

// Check per-function and aggregate limits before generating a LocalScript.
static void checkProgramSize(const Translator::Result& program) {
    using Protect::VmLimits;
    if (program.protos.size() > VmLimits::functions)
        throw std::runtime_error("too many functions for the generated VM");
    size_t words = 0, constants = 0, strings = 0;
    for (const auto& proto : program.protos) {
        if (proto.code.size() > VmLimits::functionWords || proto.constants.size() > VmLimits::functionConstants)
            throw std::runtime_error("function exceeds VM limits");
        words += proto.code.size();
        constants += proto.constants.size();
        for (const auto& constant : proto.constants) {
            if (constant.s.size() > VmLimits::literalBytes)
                throw std::runtime_error("string literal exceeds VM length limit");
            strings += constant.s.size();
        }
    }
    if (words > VmLimits::words || constants > VmLimits::constants || strings > VmLimits::stringBytes ||
        program.encoded.size() > VmLimits::packageBytes)
        throw std::runtime_error("program exceeds aggregate VM limits");
}

std::string Transformer::protect(const std::string& source, const Options& options) const {
    if (source.empty())
        throw std::runtime_error("empty source");

    uint32_t seed = options.polymorphic
        ? uint32_t(generateSeed())
        : (options.seed ? uint32_t(options.seed) : 0xA341316Cu);
    if (!seed) seed = 0xA341316C;

    std::string processed = source;
    if (options.removeComments)
        processed = removeComments(processed, options.virtualize);

    if (options.wholeScriptEncrypt && !options.virtualize) {
        if (!compileTimeRequirements(processed).empty())
            throw std::invalid_argument("--!compiletime requires VM Mode 1 or 2");
        return emitHybrid(processed, seed);
    }

    Compiler compiler;
    auto compiled = compiler.compile(processed);
    if (!compiled.success)
        throw std::runtime_error(std::string("Compilation failed: ") + compiled.error);

    Translator translator(seed);
    auto translated = translator.translate(compiled.bytecode);
    if (!translated.success)
        throw std::runtime_error(std::string("Translate failed: ") + translated.error);
    checkProgramSize(translated);

    Obfuscator obfuscator(seed);
    Bytecode sealed = obfuscator.obfuscate(translated.encoded);

    Protect::Virtualizer::Options vopts;
    vopts.heads = (options.vmHeads <= 1) ? 1 : 2;
    vopts.watchdog = true;
    vopts.safeParse = options.safeParse;
    vopts.dense = true;

    Protect::Virtualizer virtualizer(seed);
    return virtualizer.emitVirtualizedScript(sealed, vopts);
}
