#include "translator.hpp"
#include "isa.hpp"
#include "Luau/Bytecode.h"
#include "Luau/BytecodeUtils.h"
#include <unordered_map>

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
        return UINT32_MAX;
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
    return UINT32_MAX;
}

bool Translator::remapFunction(const std::vector<uint32_t>& luauCode,
                               FlyProto& proto,
                               std::string& err,
                               Proto* luauProto) const {
    auto mop = [&](Op o) { return map_[static_cast<size_t>(o)]; };
    struct Jump {
        size_t patchIndex;
        int oldTarget;
    };
    // Auxiliary words and closure captures are not branch destinations.
    // Zero is a valid destination, so it cannot double as "unmapped".
    std::vector<size_t> oldToNew(luauCode.size(), SIZE_MAX);
    std::vector<Jump> jumps;

    auto emitABC = [&](Op o, uint8_t a, uint8_t b, uint8_t c) {
        proto.code.push_back(packABC(mop(o), a, b, c));
    };
    auto emitJump = [&](Op o, uint8_t a, int oldTarget) {
        jumps.push_back({proto.code.size(), oldTarget});
        proto.code.push_back(packAD(mop(o), a, 0));
    };
    // Build the transmitted constant pool from actual uses. Template values
    // and compiler-only import slots have no reason to leave the build host.
    std::vector<FlyConstant> live;
    std::unordered_map<uint64_t, uint32_t> numbers;
    std::unordered_map<std::string, uint32_t> strings;
    std::vector<uint32_t> indices;
    auto emitK = [&](uint32_t idx) {
        if (idx >= proto.constants.size()) {
            err = "invalid constant reference";
            return;
        }
        if (indices.size() <= idx) indices.resize(size_t(idx) + 1, UINT32_MAX);
        if (indices[idx] == UINT32_MAX) {
            const auto& c = proto.constants[idx];
            uint32_t slot = uint32_t(live.size());
            if (c.type == FlyConstant::NUMBER) {
                // Preserve signed zero and the exact floating-point bits.
                uint64_t bits;
                std::memcpy(&bits, &c.n, sizeof(bits));
                slot = numbers.emplace(bits, slot).first->second;
            } else if (c.type == FlyConstant::STRING) {
                slot = strings.emplace(c.s, slot).first->second;
            }
            if (slot == live.size()) live.push_back(c);
            indices[idx] = slot;
        }
        proto.code.push_back(indices[idx] | 0x80000000u);
    };

    std::vector<uint32_t> children;
    std::unordered_map<uint32_t, uint32_t> childSlots;
    auto emitChild = [&](uint32_t idx) {
        if (idx >= proto.childProtos.size()) {
            err = "invalid closure reference";
            return;
        }
        auto slot = childSlots.emplace(idx, uint32_t(children.size()));
        if (slot.second) children.push_back(proto.childProtos[idx]);
        proto.code.push_back(slot.first->second);
    };

    // A scratch register lives for one original instruction only. Reserving
    // one forever per key used to alias keys with values in large functions.
    const unsigned firstTemp = proto.maxstack;
    unsigned nextTemp = firstTemp;
    auto allocTmp = [&]() -> uint8_t {
        if (nextTemp >= 255) {
            err = "insufficient VM temporary registers";
            return 0;
        }
        uint8_t tmp = uint8_t(nextTemp++);
        proto.maxstack = std::max(proto.maxstack, uint8_t(nextTemp));
        return tmp;
    };

    auto emitBinK = [&](Op arith, uint8_t a, uint8_t b, uint8_t kc) {
        uint8_t tmp = allocTmp();
        emitABC(Op::LOADK, tmp, 0, 0);
        emitK(kc);
        emitABC(arith, a, b, tmp);
    };
    auto emitBinRK = [&](Op arith, uint8_t a, uint8_t kb, uint8_t c) {
        uint8_t tmp = allocTmp();
        emitABC(Op::LOADK, tmp, 0, 0);
        emitK(kb);
        emitABC(arith, a, tmp, c);
    };

    // DUPTABLE/DUPCLOSURE-adjacent: Luau compiles an all-constant table literal
    // ({x=1,y=2,z=3}, {1,2,3}, etc.) into a single DUPTABLE that clones a
    // template table living directly in the constant pool (a real LUA_TTABLE
    // TValue), rather than a sequence of NEWTABLE+SETTABLE* instructions. We
    // don't have a native "table constant" we can clone, so we expand the
    // template back into explicit construction code at translation time:
    // NEWTABLE, then one LOADK+LOADK+SETTABLE per entry (array part first,
    // then hash part), recursing for any nested constant sub-tables.
    std::function<void(LuaTable*, uint8_t)> emitConstTable = [&](LuaTable* h, uint8_t destReg) {
        emitABC(Op::NEWTABLE, destReg, 0, 0);
        if (!h) return;
        const unsigned base = nextTemp;
        auto emitValue = [&](const TValue* v) -> uint8_t {
            uint8_t vReg = allocTmp();
            if (ttistable(v)) {
                emitConstTable(hvalue(v), vReg);
            } else {
                emitABC(Op::LOADK, vReg, 0, 0);
                FlyConstant c = convertConst(v);
                uint32_t ki = uint32_t(proto.constants.size());
                proto.constants.push_back(c);
                emitK(ki);
            }
            return vReg;
        };
        auto emitKeyNumber = [&](double n) -> uint8_t {
            uint8_t kReg = allocTmp();
            emitABC(Op::LOADK, kReg, 0, 0);
            FlyConstant c;
            c.type = FlyConstant::NUMBER;
            c.n = n;
            uint32_t ki = uint32_t(proto.constants.size());
            proto.constants.push_back(c);
            emitK(ki);
            return kReg;
        };
        for (int i = 0; i < h->sizearray; ++i) {
            const TValue* v = &h->array[i];
            if (ttisnil(v)) continue;
            uint8_t vReg = emitValue(v);
            uint8_t kReg = emitKeyNumber(double(i + 1));
            emitABC(Op::SETTABLE, vReg, destReg, kReg);
            nextTemp = base;
        }
        int nodeCount = 1 << h->lsizenode;
        for (int i = 0; i < nodeCount; ++i) {
            const LuaNode* n = &h->node[i];
            const TKey* k = gkey(n);
            if (k->tt == LUA_TNIL) continue;
            const TValue* v = gval(n);
            if (ttisnil(v)) continue;
            uint8_t vReg = emitValue(v);
            uint8_t kReg;
            if (k->tt == LUA_TNUMBER) {
                kReg = emitKeyNumber(k->value.n);
            } else {
                kReg = allocTmp();
                emitABC(Op::LOADK, kReg, 0, 0);
                FlyConstant c = convertConstRaw(k->tt, k->value);
                uint32_t ki = uint32_t(proto.constants.size());
                proto.constants.push_back(c);
                emitK(ki);
            }
            emitABC(Op::SETTABLE, vReg, destReg, kReg);
            nextTemp = base;
        }
    };

    size_t pc = 0;
    while (pc < luauCode.size()) {
        nextTemp = firstTemp;
        uint32_t insn = luauCode[pc];
        uint8_t op = uint8_t(LUAU_INSN_OP(insn));
        if (op >= LOP__COUNT) {
            err = "invalid Luau opcode";
            return false;
        }
        if (op != LOP_CAPTURE) oldToNew[pc] = proto.code.size();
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

        // Each hint already has a complete Luau fallback sequence. Keep that
        // sequence, including its real function reference and argument order.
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
        case LOP_LOADN: {
            FlyConstant c;
            c.type = FlyConstant::NUMBER;
            c.n = double(D);
            uint32_t ki = uint32_t(proto.constants.size());
            proto.constants.push_back(c);
            emitABC(Op::LOADK, A, 0, 0);
            emitK(ki);
            break;
        }
        case LOP_LOADK:
            emitABC(Op::LOADK, A, 0, 0);
            emitK(uint32_t(D));
            break;
        case LOP_LOADKX:
            emitABC(Op::LOADK, A, 0, 0);
            emitK(aux);
            break;
        case LOP_MOVE:
            emitABC(Op::MOVE, A, B, 0);
            break;

        case LOP_GETGLOBAL:
            emitABC(Op::SUPER_GETK, A, 0, 0);
            emitK(aux);
            break;
        case LOP_SETGLOBAL:
            emitABC(Op::SETGLOBAL, A, 0, 0);
            emitK(aux);
            break;
        case LOP_GETIMPORT: {
            int count = int(aux >> 30);
            int id0 = int((aux >> 20) & 1023);
            int id1 = int((aux >> 10) & 1023);
            int id2 = int(aux & 1023);
            emitABC(Op::SUPER_GETK, A, 0, 0);
            emitK(uint32_t(id0));
            if (count > 1) {
                emitABC(Op::GETTABLEKS, A, A, 0);
                emitK(uint32_t(id1));
            }
            if (count > 2) {
                emitABC(Op::GETTABLEKS, A, A, 0);
                emitK(uint32_t(id2));
            }
            break;
        }

        case LOP_GETTABLE:
            emitABC(Op::GETTABLE, A, B, C);
            break;
        case LOP_SETTABLE:
            emitABC(Op::SETTABLE, A, B, C);
            break;
        case LOP_GETTABLEKS:
            emitABC(Op::GETTABLEKS, A, B, 0);
            emitK(aux);
            break;
        case LOP_SETTABLEKS:
            emitABC(Op::SETTABLEKS, A, B, 0);
            emitK(aux);
            break;
        case LOP_GETTABLEN:
            emitABC(Op::GETTABLEN, A, B, C);
            break;
        case LOP_SETTABLEN:
            emitABC(Op::SETTABLEN, A, B, C);
            break;
        case LOP_NAMECALL:
            emitABC(Op::NAMECALL, A, B, 0);
            emitK(aux);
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
            emitConstTable(tmpl, A);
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
        case LOP_ADDK: emitBinK(Op::ADD, A, B, C); break;
        case LOP_SUBK: emitBinK(Op::SUB, A, B, C); break;
        case LOP_MULK: emitBinK(Op::MUL, A, B, C); break;
        case LOP_DIVK: emitBinK(Op::DIV, A, B, C); break;
        case LOP_MODK: emitBinK(Op::MOD, A, B, C); break;
        case LOP_POWK: emitBinK(Op::POW, A, B, C); break;

        case LOP_AND: emitABC(Op::AND, A, B, C); break;
        case LOP_OR:  emitABC(Op::OR, A, B, C); break;
        case LOP_ANDK: {
            uint8_t tmp = allocTmp();
            emitABC(Op::LOADK, tmp, 0, 0); emitK(C);
            emitABC(Op::AND, A, B, tmp);
            break;
        }
        case LOP_ORK: {
            uint8_t tmp = allocTmp();
            emitABC(Op::LOADK, tmp, 0, 0); emitK(C);
            emitABC(Op::OR, A, B, tmp);
            break;
        }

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
            emitABC(Op::EQ, A, uint8_t(aux), 0);
            emitJump(Op::JMP, 0, auxJumpBase + D);
            break;
        case LOP_JUMPIFLE:
            emitABC(Op::LE, A, uint8_t(aux), 0);
            emitJump(Op::JMP, 0, auxJumpBase + D);
            break;
        case LOP_JUMPIFLT:
            emitABC(Op::LT, A, uint8_t(aux), 0);
            emitJump(Op::JMP, 0, auxJumpBase + D);
            break;
        case LOP_JUMPIFNOTEQ:
            emitABC(Op::EQ, A, uint8_t(aux), 1);
            emitJump(Op::JMP, 0, auxJumpBase + D);
            break;
        case LOP_JUMPIFNOTLE:
            emitABC(Op::LE, A, uint8_t(aux), 1);
            emitJump(Op::JMP, 0, auxJumpBase + D);
            break;
        case LOP_JUMPIFNOTLT:
            emitABC(Op::LT, A, uint8_t(aux), 1);
            emitJump(Op::JMP, 0, auxJumpBase + D);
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
            proto.code.push_back(aux & 255u);
            break;
        case LOP_FORGPREP_INEXT:
        case LOP_FORGPREP_NEXT:
        case LOP_FORGPREP:
            emitJump(Op::FORGPREP, A, nextOld + D);
            break;

        case LOP_JUMPXEQKNIL: {
            bool isNot = (aux >> 31) != 0;
            uint8_t tmp = allocTmp();
            emitABC(Op::LOADNIL, tmp, tmp, 0);
            emitABC(Op::EQ, A, tmp, isNot ? 1 : 0);
            emitJump(Op::JMP, 0, auxJumpBase + D);
            break;
        }

        case LOP_JUMPXEQKB: {
            bool isNot = (aux >> 31) != 0;
            bool val = (aux & 1) != 0;
            uint8_t tmp = allocTmp();
            emitABC(Op::LOADBOOL, tmp, val ? 1 : 0, 0);
            emitABC(Op::EQ, A, tmp, isNot ? 1 : 0);
            emitJump(Op::JMP, 0, auxJumpBase + D);
            break;
        }

        case LOP_JUMPXEQKN:
        case LOP_JUMPXEQKS: {
            bool isNot = (aux >> 31) != 0;
            uint32_t kidx = aux & 0xFFFFFFu;
            uint8_t tmp = allocTmp();
            emitABC(Op::LOADK, tmp, 0, 0);
            emitK(kidx);
            emitABC(Op::EQ, A, tmp, isNot ? 1 : 0);
            emitJump(Op::JMP, 0, auxJumpBase + D);
            break;
        }

        case LOP_IDIV:
            emitABC(Op::IDIV, A, B, C);
            break;
        case LOP_IDIVK:
            emitBinK(Op::IDIV, A, B, C);
            break;

        case LOP_SUBRK:
            emitBinRK(Op::SUB, A, B, C);
            break;
        case LOP_DIVRK:
            emitBinRK(Op::DIV, A, B, C);
            break;

        case LOP_GETUDATAKS:
            emitABC(Op::GETTABLEKS, A, B, 0);
            emitK(aux & 0xFFFFu);
            break;
        case LOP_SETUDATAKS:
            emitABC(Op::SETTABLEKS, A, B, 0);
            emitK(aux & 0xFFFFu);
            break;
        case LOP_NAMECALLUDATA:
            emitABC(Op::NAMECALL, A, B, 0);
            emitK(aux & 0xFFFFu);
            break;

        case LOP_NEWCLASSMEMBER:
            emitABC(Op::SETTABLEKS, C, A, 0);
            emitK(aux);
            break;

        case LOP_NEWCLOSURE:
            emitABC(Op::CLOSURE, A, 0, 0);
            emitChild(uint32_t(D));
            break;
        case LOP_DUPCLOSURE: {
            uint32_t childIndex = resolveDupChild(luauProto, int(D));
            emitABC(Op::CLOSURE, A, 0, 0);
            emitChild(childIndex);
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
        if (!err.empty()) return false;
        pc += size_t(len);
    }
    for (const Jump& j : jumps) {
        int t = j.oldTarget;
        if (t < 0 || size_t(t) >= oldToNew.size() || oldToNew[size_t(t)] >= proto.code.size()) {
            err = "invalid branch target";
            return false;
        }
        size_t target = oldToNew[size_t(t)];
        int32_t rel = int32_t(target) - int32_t(j.patchIndex + 1);
        if (rel < -32768 || rel > 32767) {
            err = "branch exceeds October VM range";
            return false;
        }
        uint32_t word = proto.code[j.patchIndex];
        proto.code[j.patchIndex] = packAD(insnOp(word), insnA(word), int16_t(rel));
    }
    proto.constants = std::move(live);
    proto.childProtos = std::move(children);
    return true;
}

bool Translator::remapPublic(const std::vector<uint32_t>& code, FlyProto& proto, std::string& err) const {
    return remapFunction(code, proto, err, nullptr);
}

bool Translator::remapPublic(const std::vector<uint32_t>& code, FlyProto& proto, std::string& err, Proto* luauProto) const {
    return remapFunction(code, proto, err, luauProto);
}

static uint32_t pullProto(const Translator* self, Proto* p, std::vector<FlyProto>& out, std::string& err) {
    FlyProto dst;
    dst.maxstack = p->maxstacksize;
    dst.numparams = p->numparams;
    dst.nups = p->nups;
    dst.isvararg = p->is_vararg ? 1 : 0;
    for (int i = 0; i < p->sizep; ++i)
        dst.childProtos.push_back(uint32_t(i));
    for (int i = 0; i < p->sizek; ++i)
        dst.constants.push_back(convertConst(&p->k[i]));
    std::vector<uint32_t> code;
    code.reserve(size_t(p->sizecode));
    for (int i = 0; i < p->sizecode; ++i)
        code.push_back(uint32_t(p->code[i]));
    if (!self->remapPublic(code, dst, err, p))
        return 0;
    // Translate only children referenced by an emitted closure.
    for (auto& child : dst.childProtos) {
        child = pullProto(self, p->p[child], out, err);
        if (!err.empty()) return 0;
    }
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
