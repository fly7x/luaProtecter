#include "translator.hpp"
#include "isa.hpp"
#include "Luau/Bytecode.h"
#include "Luau/BytecodeUtils.h"

#include "lua.h"
#include "lualib.h"
#include "luacode.h"

#define LUA_CORE
#include "lobject.h"
#include "lstate.h"
#include "ltable.h"

#include <algorithm>
#include <cstring>
#include <cstdio>
#include <functional>
#include <sstream>
#include <unordered_map>
#include <utility>

using Protect::Op;
using Protect::FlyProto;
using Protect::FlyConstant;
using Protect::packABC;
using Protect::packAD;
using Protect::sealInsn;
using Protect::sealStringBytes;
using Protect::makeOpcodeMap;
using Protect::FLY_MAGIC;
using Protect::mix32;

static uint8_t insnOp(uint32_t w) { return uint8_t(w & 255u); }
static uint8_t insnA(uint32_t w) { return uint8_t((w >> 8) & 255u); }

Translator::Translator(uint32_t seed)
    : seed_(seed ? seed : 0xA341316Cu), map_(makeOpcodeMap(seed_)) {}

uint8_t Translator::Reader::u8() { return 0; }
uint32_t Translator::Reader::u32() { return 0; }
uint32_t Translator::Reader::varint() { return 0; }
std::string Translator::Reader::bytes(uint32_t) { return {}; }

static FlyConstant convertConstRaw(int tt, const Value& v) {
    FlyConstant c;
    if (tt == LUA_TBOOLEAN) {
        c.type = FlyConstant::BOOL;
        c.b = v.b != 0;
    } else if (tt == LUA_TNUMBER) {
        c.type = FlyConstant::NUMBER;
        c.n = v.n;
    } else if (tt == LUA_TSTRING) {
        c.type = FlyConstant::STRING;
        TString* ts = reinterpret_cast<TString*>(v.gc);
        const char* s = getstr(ts);
        c.s.assign(s, s + ts->len);
    } else {
        c.type = FlyConstant::NIL;
    }
    return c;
}

static FlyConstant convertConst(const TValue* o) {
    return convertConstRaw(ttype(o), o->value);
}

static uint32_t resolveDupChild(Proto* parent, int constIndex) {
    if (!parent || constIndex < 0 || constIndex >= parent->sizek)
        return 0;
    const TValue* o = &parent->k[constIndex];
    if (ttisfunction(o)) {
        Closure* cl = clvalue(o);
        if (cl && !cl->isC && cl->l.p) {
            for (int i = 0; i < parent->sizep; ++i) {
                if (parent->p[i] == cl->l.p)
                    return uint32_t(i);
            }
        }
    }
    if (constIndex >= 0 && constIndex < parent->sizep)
        return uint32_t(constIndex);
    return 0;
}

bool Translator::remapFunction(const std::vector<uint32_t>& luauCode,
                               FlyProto& proto,
                               std::string& err,
                               Proto* luauProto) const {
    auto mop = [&](Op o) { return map_[static_cast<size_t>(o)]; };
    struct Jump {
        size_t patchIndex;
        int oldTarget;
        bool absolute = false;
    };
    std::vector<size_t> oldToNew(luauCode.size() + 1, 0);
    std::vector<Jump> jumps;

    auto emitABC = [&](Op o, uint8_t a, uint8_t b, uint8_t c) {
        proto.code.push_back(packABC(mop(o), a, b, c));
    };
    auto emitJump = [&](Op o, uint8_t a, int oldTarget) {
        jumps.push_back({proto.code.size(), oldTarget});
        proto.code.push_back(packAD(mop(o), a, 0));
    };
    auto emitK = [&](uint32_t idx) { proto.code.push_back(idx | 0x80000000u); };

    // Luau uses a 16-bit constant id for LOADK. The runtime accepts at
    // most 10,000 constants per prototype, so this also covers LOADKX.
    auto emitAD = [&](Op op, uint8_t a, uint32_t idx) {
        proto.code.push_back(packAD(mop(op), a, int16_t(idx)));
    };
    auto emitField = [&](Op op, uint8_t a, uint8_t b, uint32_t idx) {
        if (idx < 255) {
            emitABC(op, a, b, uint8_t(idx));
        } else {
            emitABC(op, a, b, 255);
            emitK(idx);
        }
    };
    auto emitCompare = [&](Op op, uint8_t a, uint8_t b, bool invert, int target) {
        emitABC(op, a, b, invert);
        jumps.push_back({proto.code.size(), target, true});
        proto.code.push_back(0);
    };

    // DUPTABLE templates can repeat hundreds of times in UI code. Intern
    // their keys and values, using the bit representation for signed zero.
    std::unordered_map<std::string, uint32_t> strings;
    std::unordered_map<uint64_t, uint32_t> numbers;
    auto intern = [&](const FlyConstant& c, uint32_t index) {
        if (c.type == FlyConstant::STRING)
            return strings.emplace(c.s, index).first->second;
        if (c.type == FlyConstant::NUMBER) {
            uint64_t bits;
            std::memcpy(&bits, &c.n, sizeof(bits));
            return numbers.emplace(bits, index).first->second;
        }
        return index;
    };
    bool indexed = false;
    auto constantId = [&](FlyConstant c) {
        if (!indexed) {
            for (uint32_t i = 0; i < proto.constants.size(); ++i)
                intern(proto.constants[i], i);
            indexed = true;
        }
        uint32_t idx = intern(c, uint32_t(proto.constants.size()));
        if (idx == proto.constants.size())
            proto.constants.push_back(std::move(c));
        return idx;
    };

    // A scalar template entry uses no scratch registers. Only recursive
    // sub-tables need temporary storage, reused by all siblings at that depth.
    const unsigned firstTemp = proto.maxstack;
    std::function<void(LuaTable*, uint8_t, unsigned)> emitConstTable;
    emitConstTable = [&](LuaTable* h, uint8_t dest, unsigned temp) {
        emitABC(Op::NEWTABLE, dest, 0, 0);
        if (!h) return;
        auto entry = [&](FlyConstant key, const TValue* val) {
            uint32_t k = constantId(std::move(key));
            if (ttistable(val)) {
                if (temp >= 255) {
                    err = "nested table exceeds VM register range";
                    return;
                }
                proto.maxstack = std::max(proto.maxstack, uint8_t(temp + 1));
                emitConstTable(hvalue(val), uint8_t(temp), temp + 1);
                emitField(Op::SETTABLEKS, uint8_t(temp), dest, k);
            } else {
                uint32_t v = constantId(convertConst(val));
                emitABC(Op::INITFIELD, dest, 0, 0);
                proto.code.push_back(k | (v << 16));
            }
        };
        for (int i = 0; i < h->sizearray; ++i) {
            if (ttisnil(&h->array[i])) continue;
            FlyConstant key;
            key.type = FlyConstant::NUMBER;
            key.n = i + 1;
            entry(std::move(key), &h->array[i]);
        }
        for (int i = 0; i < (1 << h->lsizenode); ++i) {
            const LuaNode* node = &h->node[i];
            const TKey* key = gkey(node);
            if (key->tt != LUA_TNIL && !ttisnil(gval(node)))
                entry(convertConstRaw(key->tt, key->value), gval(node));
        }
    };

    size_t pc = 0;
    while (pc < luauCode.size()) {
        oldToNew[pc] = proto.code.size();
        uint32_t insn = luauCode[pc];
        uint8_t op = uint8_t(LUAU_INSN_OP(insn));
        uint8_t A = uint8_t(LUAU_INSN_A(insn));
        uint8_t B = uint8_t(LUAU_INSN_B(insn));
        uint8_t C = uint8_t(LUAU_INSN_C(insn));
        int16_t D = int16_t(LUAU_INSN_D(insn));
        int len = Luau::getOpLength(LuauOpcode(op));
        uint32_t aux = 0;
        if (len == 2) {
            if (pc + 1 >= luauCode.size()) {
                err = "truncated aux";
                return false;
            }
            aux = luauCode[pc + 1];
        }
        int nextOld = int(pc + size_t(len));
        // For 2-word (aux-carrying) instructions whose D field is itself a jump
        // offset (JUMPIFEQ/LE/LT/NOTEQ/NOTLE/NOTLT, JUMPXEQK*, FORGLOOP), Luau's
        // own VM applies that offset relative to the pc *right after the first
        // word* (it has only pre-incremented past the opcode word; the aux word
        // is peeked, not consumed, before the jump is taken) -- NOT relative to
        // pc+len. Using nextOld (pc+len) here overcounts the aux word and lands
        // one instruction too far forward. auxJumpBase is the correct base for
        // exactly those cases; every other jump keeps using nextOld as before.
        int auxJumpBase = int(pc) + 1;

        switch (op) {
        case LOP_NOP:
        case LOP_BREAK:
        case LOP_PREPVARARGS:
        case LOP_COVERAGE:
        case LOP_NATIVECALL:
            break;

        case LOP_CLOSEUPVALS:
            emitABC(Op::CLOSEUPVALS, A, 0, 0);
            break;

        // Luau supplies an ordinary call sequence after every FASTCALL hint.
        // Translate it exactly once, preserving local aliases and overrides.
        case LOP_FASTCALL:
        case LOP_FASTCALL1:
        case LOP_FASTCALL2:
        case LOP_FASTCALL2K:
        case LOP_FASTCALL3:
            break;

        case LOP_CAPTURE:
            emitABC(Op::CAPTURE, A, B, 0);
            break;

        case LOP_LOADNIL:
            emitABC(Op::LOADNIL, A, A, 0);
            break;
        case LOP_LOADB:
            emitABC(Op::LOADBOOL, A, B, 0);
            if (C != 0)
                emitJump(Op::JMP, 0, nextOld + int(C));
            break;
        case LOP_LOADN:
            proto.code.push_back(packAD(mop(Op::LOADN), A, D));
            break;
        case LOP_LOADK:
            emitAD(Op::LOADK, A, uint32_t(D));
            break;
        case LOP_LOADKX:
            emitAD(Op::LOADK, A, aux);
            break;
        case LOP_MOVE:
            emitABC(Op::MOVE, A, B, 0);
            break;

        case LOP_GETGLOBAL:
            emitAD(Op::SUPER_GETK, A, aux);
            break;
        case LOP_SETGLOBAL:
            emitAD(Op::SETGLOBAL, A, aux);
            break;
        case LOP_GETIMPORT: {
            // Fold common two-part paths into one VM dispatch. Always read
            // the live field so the imported value itself is never cached.
            uint32_t count = aux >> 30;
            uint32_t root = (aux >> 20) & 1023;
            uint32_t field = (aux >> 10) & 1023;
            if (count > 1 && root < 256 && field < 256) {
                emitABC(Op::GETIMPORT, A, uint8_t(root), uint8_t(field));
            } else {
                emitAD(Op::SUPER_GETK, A, root);
                if (count > 1) emitField(Op::GETTABLEKS, A, A, field);
            }
            if (count > 2) emitField(Op::GETTABLEKS, A, A, aux & 1023);
            break;
        }

        case LOP_GETTABLE:
            emitABC(Op::GETTABLE, A, B, C);
            break;
        case LOP_SETTABLE:
            emitABC(Op::SETTABLE, A, B, C);
            break;
        case LOP_GETTABLEKS:
            emitField(Op::GETTABLEKS, A, B, aux);
            break;
        case LOP_SETTABLEKS:
            emitField(Op::SETTABLEKS, A, B, aux);
            break;
        case LOP_GETTABLEN:
            emitABC(Op::GETTABLEN, A, B, C);
            break;
        case LOP_SETTABLEN:
            emitABC(Op::SETTABLEN, A, B, C);
            break;
        case LOP_NAMECALL:
            emitField(Op::NAMECALL, A, B, aux);
            break;

        case LOP_GETUPVAL:
            emitABC(Op::GETUPVAL, A, B, 0);
            break;
        case LOP_SETUPVAL:
            emitABC(Op::SETUPVAL, A, B, 0);
            break;

        case LOP_NEWTABLE:
            emitABC(Op::NEWTABLE, A, B, C);
            break;
        case LOP_DUPTABLE: {
            LuaTable* tmpl = nullptr;
            if (luauProto && int(D) >= 0 && int(D) < luauProto->sizek) {
                const TValue* kv = &luauProto->k[int(D)];
                if (ttistable(kv))
                    tmpl = hvalue(kv);
            }
            emitConstTable(tmpl, A, firstTemp);
            if (!err.empty()) return false;
            break;
        }
        case LOP_SETLIST:
            emitABC(Op::SETLIST, A, B, C);
            proto.code.push_back(aux == 0 ? 1u : aux);
            break;

        case LOP_ADD: emitABC(Op::ADD, A, B, C); break;
        case LOP_SUB: emitABC(Op::SUB, A, B, C); break;
        case LOP_MUL: emitABC(Op::MUL, A, B, C); break;
        case LOP_DIV: emitABC(Op::DIV, A, B, C); break;
        case LOP_MOD: emitABC(Op::MOD, A, B, C); break;
        case LOP_POW: emitABC(Op::POW, A, B, C); break;
        case LOP_ADDK: emitABC(Op::ADDK, A, B, C); break;
        case LOP_SUBK: emitABC(Op::SUBK, A, B, C); break;
        case LOP_MULK: emitABC(Op::MULK, A, B, C); break;
        case LOP_DIVK: emitABC(Op::DIVK, A, B, C); break;
        case LOP_MODK: emitABC(Op::MODK, A, B, C); break;
        case LOP_POWK: emitABC(Op::POWK, A, B, C); break;

        case LOP_AND: emitABC(Op::AND, A, B, C); break;
        case LOP_OR:  emitABC(Op::OR, A, B, C); break;
        case LOP_ANDK: emitABC(Op::ANDK, A, B, C); break;
        case LOP_ORK:  emitABC(Op::ORK, A, B, C); break;

        case LOP_NOT:    emitABC(Op::NOT, A, B, 0); break;
        case LOP_MINUS:  emitABC(Op::UNM, A, B, 0); break;
        case LOP_LENGTH: emitABC(Op::LEN, A, B, 0); break;
        case LOP_CONCAT: emitABC(Op::CONCAT, A, B, C); break;

        case LOP_JUMP:
        case LOP_JUMPBACK:
            emitJump(Op::JMP, 0, nextOld + D);
            break;
        case LOP_JUMPIF:
            emitJump(Op::JMPIF, A, nextOld + D);
            break;
        case LOP_JUMPIFNOT:
            emitJump(Op::JMPIFNOT, A, nextOld + D);
            break;

        case LOP_JUMPIFEQ:
            emitCompare(Op::EQ, A, uint8_t(aux), false, auxJumpBase + D);
            break;
        case LOP_JUMPIFLE:
            emitCompare(Op::LE, A, uint8_t(aux), false, auxJumpBase + D);
            break;
        case LOP_JUMPIFLT:
            emitCompare(Op::LT, A, uint8_t(aux), false, auxJumpBase + D);
            break;
        case LOP_JUMPIFNOTEQ:
            emitCompare(Op::EQ, A, uint8_t(aux), true, auxJumpBase + D);
            break;
        case LOP_JUMPIFNOTLE:
            emitCompare(Op::LE, A, uint8_t(aux), true, auxJumpBase + D);
            break;
        case LOP_JUMPIFNOTLT:
            emitCompare(Op::LT, A, uint8_t(aux), true, auxJumpBase + D);
            break;

        case LOP_JUMPX:
            emitJump(Op::JMP, 0, nextOld + int(LUAU_INSN_E(insn)));
            break;

        case LOP_CALL:
        case LOP_CALLFB:
            emitABC(Op::CALL, A, B, C);
            break;

        case LOP_RETURN:
            emitABC(Op::RETURN, A, B, 0);
            break;

        case LOP_FORNPREP:
            emitJump(Op::FORPREP, A, nextOld + D);
            break;
        case LOP_FORNLOOP:
            emitJump(Op::FORLOOP, A, nextOld + D);
            break;

        case LOP_FORGLOOP:
            emitJump(Op::FORGLOOP, A, auxJumpBase + D);
            proto.code.push_back(aux & 255u); // exact number of loop variables
            break;

        case LOP_FORGPREP_INEXT:
        case LOP_FORGPREP_NEXT:
        case LOP_FORGPREP:
            emitJump(Op::FORGPREP, A, nextOld + D);
            break;

        case LOP_JUMPXEQKNIL:
        case LOP_JUMPXEQKB:
        case LOP_JUMPXEQKN:
        case LOP_JUMPXEQKS: {
            // A comparison and its branch share one dispatch. The branch is
            // relative to the word immediately after the opcode, i.e. its AUX.
            emitJump(LUAU_INSN_AUX_NOT(aux) ? Op::JNEK : Op::JEQK, A, auxJumpBase + D);
            if (op == LOP_JUMPXEQKNIL || op == LOP_JUMPXEQKB) {
                // Non-reference AUX values denote nil (0), false (1), true (2).
                proto.code.push_back(op == LOP_JUMPXEQKNIL ? 0u : 1u + LUAU_INSN_AUX_KB(aux));
            } else {
                emitK(LUAU_INSN_AUX_KV(aux));
            }
            break;
        }

        case LOP_IDIV:  emitABC(Op::IDIV, A, B, C); break;
        case LOP_IDIVK: emitABC(Op::IDIVK, A, B, C); break;
        case LOP_SUBRK: emitABC(Op::SUBRK, A, B, C); break;
        case LOP_DIVRK: emitABC(Op::DIVRK, A, B, C); break;

        case LOP_GETUDATAKS:
            emitField(Op::GETTABLEKS, A, B, LUAU_INSN_AUX_KV16(aux));
            break;
        case LOP_SETUDATAKS:
            emitField(Op::SETTABLEKS, A, B, LUAU_INSN_AUX_KV16(aux));
            break;
        case LOP_NAMECALLUDATA:
            emitField(Op::NAMECALL, A, B, LUAU_INSN_AUX_KV16(aux));
            break;
        case LOP_NEWCLASSMEMBER:
            emitField(Op::SETTABLEKS, C, A, aux);
            break;

        case LOP_NEWCLOSURE:
            emitABC(Op::CLOSURE, A, 0, 0);
            proto.code.push_back(uint32_t(int32_t(D)));
            break;
        case LOP_DUPCLOSURE: {
            uint32_t childIndex = resolveDupChild(luauProto, int(D));
            emitABC(Op::CLOSURE, A, 0, 0);
            proto.code.push_back(childIndex);
            break;
        }

        case LOP_GETVARARGS:
            emitABC(Op::VARARG, A, B, 0);
            break;

        default: {
            std::ostringstream os;
            os << "unhandled LOP_" << int(op) << " at pc " << pc;
            err = os.str();
            return false;
        }
        }
        pc += size_t(len);
    }
    oldToNew[luauCode.size()] = proto.code.size();

    for (const Jump& j : jumps) {
        int t = j.oldTarget;
        size_t target = (t < 0) ? 0
                                : (t >= int(oldToNew.size()) ? proto.code.size()
                                                             : oldToNew[size_t(t)]);
        if (j.absolute) {
            proto.code[j.patchIndex] = uint32_t(target + 1); // 1-based Luau PC
            continue;
        }
        int32_t rel = int32_t(target) - int32_t(j.patchIndex + 1);
        uint32_t word = proto.code[j.patchIndex];
        if (rel < -32768 || rel > 32767) {
            // Never silently truncate a translated jump into a different block.
            if (insnOp(word) != mop(Op::JMP) || rel < -8388608 || rel > 8388607) {
                err = "translated jump offset exceeds instruction range";
                return false;
            }
            proto.code[j.patchIndex] = mop(Op::JMPX) | (uint32_t(rel) << 8);
            continue;
        }
        proto.code[j.patchIndex] = packAD(insnOp(word), insnA(word), int16_t(rel));
    }
    return true;
}

bool Translator::remapPublic(const std::vector<uint32_t>& code, FlyProto& proto, std::string& err) const {
    return remapFunction(code, proto, err, nullptr);
}

bool Translator::remapPublic(const std::vector<uint32_t>& code, FlyProto& proto, std::string& err, Proto* luauProto) const {
    return remapFunction(code, proto, err, luauProto);
}

static uint32_t pullProto(const Translator* self, Proto* p, std::vector<FlyProto>& out, std::string& err) {
    std::vector<uint32_t> kids;
    for (int i = 0; i < p->sizep; ++i) {
        uint32_t id = pullProto(self, p->p[i], out, err);
        if (!err.empty()) return 0;
        kids.push_back(id);
    }
    if (out.size() >= Protect::MAX_PROTOS) {
        err = "too many functions for the generated VM";
        return 0;
    }
    FlyProto dst;
    dst.maxstack = p->maxstacksize;
    dst.numparams = p->numparams;
    dst.nups = p->nups;
    dst.isvararg = p->is_vararg ? 1 : 0;
    dst.childProtos = kids;
    for (int i = 0; i < p->sizek; ++i)
        dst.constants.push_back(convertConst(&p->k[i]));
    std::vector<uint32_t> code;
    code.reserve(size_t(p->sizecode));
    for (int i = 0; i < p->sizecode; ++i)
        code.push_back(uint32_t(p->code[i]));
    if (!self->remapPublic(code, dst, err, p))
        return 0;
    // Reject oversized programs here instead of emitting a script that
    // silently exits at the matching bounds check in its bundled loader.
    if (dst.constants.size() > Protect::MAX_CONSTANTS)
        err = "too many constants in a single function";
    else if (dst.code.empty() || dst.code.size() > Protect::MAX_WORDS)
        err = "invalid translated function size";
    else if (std::any_of(dst.constants.begin(), dst.constants.end(), [](const FlyConstant& c) {
                 return c.s.size() > Protect::MAX_STRING_BYTES;
             }))
        err = "string literal exceeds VM length limit";
    if (!err.empty()) return 0;
    uint32_t id = uint32_t(out.size());
    out.push_back(std::move(dst));
    return id;
}

bool Translator::parseLuau(const std::vector<uint8_t>& data,
                           std::vector<FlyProto>& out,
                           uint32_t& mainId,
                           std::string& err) const {
    if (data.empty()) {
        err = "empty bytecode";
        return false;
    }
    lua_State* L = luaL_newstate();
    if (!L) {
        err = "luaL_newstate failed";
        return false;
    }
    luaL_openlibs(L);
    int st = luau_load(L, "=fly", reinterpret_cast<const char*>(data.data()), data.size(), 0);
    if (st != 0) {
        const char* msg = lua_tostring(L, -1);
        err = std::string("luau_load failed: ") + (msg ? msg : "?");
        lua_close(L);
        return false;
    }
    const TValue* fo = L->top - 1;
    if (!ttisfunction(fo)) {
        err = "loaded value is not a function";
        lua_close(L);
        return false;
    }
    Closure* cl = clvalue(fo);
    if (cl->isC || !cl->l.p) {
        err = "loaded closure has no proto";
        lua_close(L);
        return false;
    }
    mainId = pullProto(this, cl->l.p, out, err);
    lua_close(L);
    return err.empty() && !out.empty();
}

Translator::Result Translator::translate(const Bytecode& luauBlob) const {
    Result r;
    if (luauBlob.empty()) {
        r.error = "empty luau bytecode";
        return r;
    }
    if (!parseLuau(luauBlob.data(), r.protos, r.mainId, r.error))
        return r;
    r.encoded = encodeCustom(r.protos, r.mainId);
    r.success = true;
    return r;
}

Bytecode Translator::encodeCustom(const std::vector<FlyProto>& protos, uint32_t mainId) const {
    std::vector<uint8_t> blob;
    auto w8 = [&](uint8_t v) { blob.push_back(v); };
    auto w32 = [&](uint32_t v) {
        blob.push_back(uint8_t(v));
        blob.push_back(uint8_t(v >> 8));
        blob.push_back(uint8_t(v >> 16));
        blob.push_back(uint8_t(v >> 24));
    };
    w32(FLY_MAGIC);
    w32(seed_);
    w8(Protect::VM_VERSION);
    w32(uint32_t(protos.size()));
    w32(mainId);
    for (const auto& p : protos) {
        w8(p.maxstack);
        w8(p.numparams);
        w8(p.nups);
        w8(p.isvararg ? uint8_t(1) : uint8_t(0));
        w32(uint32_t(p.code.size()));
        for (uint32_t i = 0; i < p.code.size(); ++i)
            w32(sealInsn(p.code[i], seed_, i));
        w32(uint32_t(p.constants.size()));
        for (const auto& c : p.constants) {
            w8(uint8_t(c.type));
            if (c.type == FlyConstant::BOOL) {
                w8(c.b ? 1 : 0);
            } else if (c.type == FlyConstant::NUMBER) {
                uint64_t bits = 0;
                std::memcpy(&bits, &c.n, 8);
                for (int i = 0; i < 8; ++i)
                    w8(uint8_t(bits >> (8 * i)));
            } else if (c.type == FlyConstant::STRING) {
                std::vector<uint8_t> sb(c.s.begin(), c.s.end());
                sealStringBytes(sb, seed_);
                w32(uint32_t(sb.size()));
                for (uint8_t b : sb)
                    w8(b);
            }
        }
        w32(uint32_t(p.childProtos.size()));
        for (uint32_t id : p.childProtos)
            w32(id);
    }
    return Bytecode(std::move(blob));
}