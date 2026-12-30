#include "program.hpp"
#include <algorithm>
#include <utility>

namespace Protect {
namespace {

// Visit every constant reference, including fields embedded in AUX words.
// Stable compaction only decreases indices, preserving narrow operands.
template<class Map>
void constants(Instruction& insn, Map map) {
    switch (insn.op) {
    case Op::LOADK:
    case Op::GETGLOBAL:
    case Op::SUPER_GETK:
    case Op::SETGLOBAL:
    case Op::SUBRK:
    case Op::DIVRK:
        insn.b = map(insn.b);
        break;
    case Op::GETIMPORT:
        insn.b = map(insn.b);
        [[fallthrough]];
    case Op::ADDK:
    case Op::SUBK:
    case Op::MULK:
    case Op::DIVK:
    case Op::MODK:
    case Op::POWK:
    case Op::IDIVK:
    case Op::ANDK:
    case Op::ORK:
        insn.c = map(insn.c);
        break;
    case Op::GETTABLEKS:
    case Op::SETTABLEKS:
    case Op::NAMECALL:
        if (!insn.aux) {
            insn.c = map(insn.c);
            break;
        }
        [[fallthrough]];
    case Op::JEQK:
    case Op::JNEK:
        if (insn.aux && (*insn.aux & 0x80000000u))
            insn.aux = map(*insn.aux & 0x7fffffffu) | 0x80000000u;
        break;
    case Op::INITFIELD: {
        uint32_t key = map(*insn.aux & 65535u);
        uint32_t value = map(*insn.aux >> 16);
        insn.aux = key | (value << 16);
        break;
    }
    default:
        break;
    }
}
} // namespace

bool finalizeProgram(std::vector<Instruction>& instructions, const std::vector<size_t>& labels,
                     const OpcodeMap& map, FlyProto& proto, std::string& error,
                     ProgramUsage* usage) {
    auto fail = [&](const char* reason) { error = reason; return false; };
    if (instructions.empty()) return fail("empty function");
    const size_t count = instructions.size();
    std::vector<bool> live(count);
    std::vector<size_t> work{0};
    std::vector<uint32_t> ids(proto.constants.size());
    std::vector<uint32_t> children(proto.childProtos.size());
    // Follow both successors of conditional branches. Calls, including calls
    // through metamethods, are never discarded based on an unused result.
    while (!work.empty()) {
        size_t i = work.back();
        work.pop_back();
        if (live[i]) continue;
        live[i] = true;
        auto& insn = instructions[i];
        if (size_t(insn.op) >= map.size()) return fail("invalid instruction");
        if (insn.target) {
            int t = *insn.target;
            if (t < 0 || size_t(t) >= labels.size() || labels[t] >= count ||
                instructions[labels[t]].op == Op::CAPTURE)
                return fail("invalid branch target");
            insn.target = int(labels[t]);
            work.push_back(labels[t]);
        }
        if (insn.op != Op::RETURN && insn.op != Op::JMP && insn.op != Op::FORGPREP) {
            if (i + 1 == count) return fail("missing function terminator");
            work.push_back(i + 1);
        }
        if (insn.op == Op::CLOSURE) {
            if (!insn.aux || *insn.aux >= children.size()) return fail("invalid child reference");
            children[*insn.aux] = 1;
        }
        if (insn.op == Op::INITFIELD && !insn.aux) return fail("missing field operands");
        bool valid = true;
        constants(insn, [&](uint32_t k) {
            if (k < ids.size()) ids[k] = 1;
            else valid = false;
            return k;
        });
        if (!valid) return fail("invalid constant reference");
    }

    auto compact = [](auto& items, auto& index) {
        uint32_t n = 0;
        for (size_t i = 0; i < items.size(); ++i) {
            if (!index[i]) continue;
            if (n != i) items[n] = std::move(items[i]);
            index[i] = n++;
        }
        items.resize(n);
    };
    compact(proto.constants, ids);
    compact(proto.childProtos, children);
    if (proto.constants.size() > MAX_CONSTANTS) return fail("too many constants in a single function");

    // Resolve offsets only after removing unreachable code. Absolute branch
    // operands are one-based. Relative offsets begin after the opcode word.
    std::vector<size_t> address(count);
    size_t size = 0;
    for (size_t i = 0; i < count; ++i) {
        if (!live[i]) continue;
        auto& insn = instructions[i];
        constants(insn, [&](uint32_t k) { return ids[k]; });
        // Compact an extended key if pruning reduced its slot below 255.
        if ((insn.op == Op::GETTABLEKS || insn.op == Op::SETTABLEKS || insn.op == Op::NAMECALL) &&
            insn.aux && (*insn.aux & 0x7fffffffu) < 255) {
            insn.c = *insn.aux & 0x7fffffffu;
            insn.aux.reset();
        }
        address[i] = size;
        size += 1 + insn.aux.has_value();
    }
    if (size > MAX_WORDS) return fail("translated function too large");
    proto.code.clear();
    proto.code.reserve(size);
    Op previous = Op::COUNT;
    for (size_t i = 0; i < count; ++i) {
        if (!live[i]) continue;
        auto& insn = instructions[i];
        if (insn.op == Op::CLOSURE) insn.aux = children[*insn.aux];
        Op emitted = insn.op;
        uint8_t op = map[size_t(emitted)];
        uint32_t word = packABC(op, insn.a, uint8_t(insn.b), uint8_t(insn.c));
        if (insn.op == Op::LOADK || insn.op == Op::GETGLOBAL || insn.op == Op::SETGLOBAL || insn.op == Op::SUPER_GETK)
            word = packAD(op, insn.a, int16_t(insn.b));
        if (insn.target) {
            size_t target = address[*insn.target];
            if (insn.op == Op::EQ || insn.op == Op::LT || insn.op == Op::LE) {
                insn.aux = uint32_t(target + 1);
            } else {
                int32_t rel = int32_t(target) - int32_t(address[i] + 1);
                if (rel >= -32768 && rel <= 32767)
                    word = packAD(op, insn.a, int16_t(rel));
                else if (insn.op == Op::JMP && rel >= -8388608 && rel <= 8388607) {
                    emitted = Op::JMPX;
                    word = map[size_t(emitted)] | (uint32_t(rel) << 8);
                } else
                    return fail("translated jump offset exceeds instruction range");
            }
        }
        if (usage) {
            usage->used.set(size_t(emitted));
            if (previous != Op::COUNT)
                usage->adjacent[size_t(previous)].set(size_t(emitted));
            previous = insn.aux ? Op::COUNT : emitted;
        }
        proto.code.push_back(word);
        if (insn.aux) proto.code.push_back(*insn.aux);
    }
    return true;
}
} // namespace Protect
