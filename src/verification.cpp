#include "verification.hpp"
#include "isa.hpp"

#include <array>
#include <initializer_list>
#include <ostream>
#include <stdexcept>
#include <string>

namespace Protect {

void emitVerifier(std::ostream& out, const OpcodeMap& map, const ProgramUsage* usage) {
    // Keep the generated size independent of which opcode IDs happen to
    // occur more than once in the verifier.
    auto opcode = [&](Op op) {
        unsigned id = map[size_t(op)];
        return (id < 10 ? " " : "") + std::to_string(id);
    };
    // Like Luau's BytecodeBuilder::validateVariadic, validate the entire
    // sequence between a dynamic result producer and its consumer. A byte
    // marks data (0), ordinary instructions (1), targets (2) and open
    // sequence interiors (3). Only the first instruction may be entered.
    out << R"luau(local function verify(P,fn)
    local code,K,ms,nk,nu=fn.c,fn.k,fn.ms,fn.nk,fn.nu
    local n=#code
    local starts=buffer.create(n)
    local targets={}
    local i=1
    local open,incoming
    local function consume(base)
        if not incoming or incoming<base then fault("invalid result range",i) end
        incoming=nil
    end
    local function operand(ok)
        if not ok then fault("invalid operand",i) end
    end
    local function key(k)
        operand(k<nk and type(K[k+1])=="string")
    end
    local function num(k)
        operand(k<nk and type(K[k+1])=="number")
    end
    local function jump(target)
        if target<1 or target>n then fault("branch range",i) end
        targets[#targets+1]=target
    end
    while i<=n do
        local word=code[i]
        local op=word%256
        local a,d=word//256%256,word//65536
        local b,c=d%256,d//256
        local dest=i+1+(if d>32767 then d-65536 else d)
        local nextPC=i+1
        local aux=code[nextPC]
        local terminal=false
        incoming,open=open,nil
        buffer.writeu8(starts,i-1,if incoming then 3 else 1)
)luau";

    // Refer to the canonical enum throughout. Unused legacy opcodes and
    // CAPTURE outside a closure are explicitly rejected.
    std::array<bool, size_t(Op::COUNT)> covered{};
    bool first = true;
    auto rule = [&](std::initializer_list<Op> ops, const char* body) {
        bool enabled = false;
        for (Op op : ops) {
            if (covered[size_t(op)]) throw std::logic_error("duplicate VM verification rule");
            covered[size_t(op)] = true;
            if (usage && !usage->used[size_t(op)]) continue;
            if (enabled) out << " or ";
            else out << (first ? "        if " : "        elseif ");
            enabled = true;
            first = false;
            out << "op==" << opcode(op);
        }
        if (enabled) out << " then " << body << "\n";
        return enabled;
    };
    rule({Op::MOVE, Op::UNM, Op::NOT, Op::LEN}, "operand(a<ms and b<ms and c==0)");
    rule({Op::ADD, Op::SUB, Op::MUL, Op::DIV, Op::MOD, Op::POW, Op::IDIV,
          Op::AND, Op::OR, Op::GETTABLE, Op::SETTABLE}, "operand(a<ms and b<ms and c<ms)");
    rule({Op::ADDK, Op::SUBK, Op::MULK, Op::DIVK, Op::MODK, Op::POWK, Op::IDIVK},
         "operand(a<ms and b<ms) num(c)");
    rule({Op::SUBRK, Op::DIVRK}, "operand(a<ms and c<ms) num(b)");
    rule({Op::ANDK, Op::ORK}, "operand(a<ms and b<ms and c<nk)");
    rule({Op::LOADK}, "operand(a<ms and d<nk)");
    rule({Op::LOADBOOL}, "operand(a<ms and b<=1 and c==0)");
    rule({Op::LOADNIL}, "operand(a<ms and b==a and c==0)");
    rule({Op::LOADN, Op::NEWTABLE}, "operand(a<ms)");
    rule({Op::CONCAT}, "operand(a<ms and b<=c and c<ms)");
    rule({Op::GETGLOBAL, Op::SETGLOBAL, Op::SUPER_GETK}, "operand(a<ms) key(d)");
    rule({Op::GETIMPORT}, "operand(a<ms) key(b) key(c)");
    rule({Op::GETTABLEN, Op::SETTABLEN}, "operand(a<ms and b<ms)");
    if (rule({Op::GETTABLEKS, Op::SETTABLEKS, Op::NAMECALL}, R"luau(
            operand(a<ms and b<ms)
            if c==255 then
                if not aux or aux<2147483648 then fault("field operand",i) end
                c=aux-2147483648
                nextPC+=1
            end
)luau")) {
        out << "            if op==" << opcode(Op::NAMECALL) << " then\n"
            << "                local call=code[nextPC]\n"
            << "                operand(a+1<ms and call and call%256==" << opcode(Op::CALL)
            << " and call//256%256==a and call//65536%256~=1)\n"
            << "            end\n"
            << "            if op==" << opcode(Op::SETTABLEKS) << " and type(K[c+1])==\"number\" then num(c) else key(c) end\n";
    }
    rule({Op::INITFIELD}, R"luau(
            operand(a<ms and d==0 and aux~=nil and aux%65536<nk and aux//65536<nk)
            local index=K[aux%65536+1]
            operand(index~=nil and index==index)
            nextPC+=1)luau");
    rule({Op::JMP}, "operand(a==0) jump(dest) terminal=true");
    rule({Op::JMPX}, "jump(i+1+(word//256+8388608)%16777216-8388608) terminal=true");
    rule({Op::JMPIF, Op::JMPIFNOT}, "operand(a<ms) jump(dest)");
    rule({Op::LT, Op::LE, Op::EQ}, "operand(a<ms and b<ms and c<=1 and aux~=nil) jump(aux) nextPC+=1");
    rule({Op::JEQK, Op::JNEK}, R"luau(
            operand(a<ms and aux~=nil)
            if aux>=2147483648 then
                local k=aux-2147483648
                if type(K[k+1])=="number" then num(k) else key(k) end
            else operand(aux<=2) end
            jump(dest) nextPC+=1)luau");
    rule({Op::CALL}, R"luau(
            operand(a<ms and a+b<=ms and a+c-1<=ms)
            if b==0 then consume(a+1) end
            if c==0 then open=a end)luau");
    rule({Op::RETURN}, R"luau(
            operand(a<=ms and a+b-1<=ms and c==0)
            if b==0 then consume(a) end
            terminal=true)luau");
    rule({Op::FORPREP, Op::FORLOOP}, "operand(a+2<ms) jump(dest)");
    if (rule({Op::FORGPREP}, "operand(a+2<ms) jump(dest) terminal=true")) {
        out << "            local loop=code[dest]\n"
            << "            operand(loop%256==" << opcode(Op::FORGLOOP) << " and loop//256%256==a)\n";
    }
    rule({Op::FORGLOOP}, "operand(aux and aux>0 and a+3+aux<=ms) jump(dest) nextPC+=1");
    rule({Op::SETLIST}, R"luau(
            operand(a<ms and b<=ms and b+c-1<=ms and aux and aux>=1 and aux<=16777216)
            if c==0 then consume(b) end
            nextPC+=1)luau");
    rule({Op::VARARG}, R"luau(
            operand(fn.va and a<=ms and a+b-1<=ms and c==0)
            if b==0 then open=a end)luau");
    rule({Op::GETUPVAL, Op::SETUPVAL}, "operand(a<ms and b<nu and c==0)");
    rule({Op::CLOSEUPVALS}, "operand(a<=ms and d==0)");
    if (rule({Op::CLOSURE}, R"luau(
            operand(a<ms and d==0 and aux and aux<#fn.ch)
            local child=P[fn.ch[aux+1]+1]
            nextPC+=1
            for j=1,child.nu do
                local cap=code[nextPC])luau")) {
        out << "                if not cap or cap%256~=" << opcode(Op::CAPTURE)
            << " then fault(\"missing capture\",nextPC) end\n";
        out << R"luau(                local mode,slot=cap//256%256,cap//65536
                operand(mode<=2 and slot<(if mode==2 then nu else ms))
                nextPC+=1
            end
)luau";
    }
    rule({Op::CAPTURE, Op::JUNK, Op::EQK, Op::SUPER_CALLK}, "fault(\"invalid instruction placement\",i)");
    for (bool seen : covered)
        if (!seen) throw std::logic_error("missing VM verification rule");
    // After FASTCALL lowering, only call setup and CLOSEUPVALS may
    // intervene. Their destinations cannot overwrite the pending list.
    out << R"luau(        else fault("invalid opcode",i) end
        if incoming then
            local safe=op==)luau" << opcode(Op::CLOSEUPVALS)
        << " or (op==" << opcode(Op::NAMECALL) << " and a+1<incoming)\n"
        << "            if not safe and a<incoming then\n"
        << "                safe=op==" << opcode(Op::MOVE) << " or op==" << opcode(Op::GETUPVAL)
        << " or op==" << opcode(Op::GETIMPORT) << " or op==" << opcode(Op::GETGLOBAL)
        << " or op==" << opcode(Op::SUPER_GETK) << " or op==" << opcode(Op::GETTABLEKS) << "\n"
        << R"luau(            end
            if not safe then fault("interrupted result list",i) end
            open=incoming
        end
        if nextPC>n and not terminal then fault("missing terminator",i) end
        i=nextPC
    end
    for _,target in targets do
        local kind=buffer.readu8(starts,target-1)
        if kind==0 then fault("branch into data",target) end
        if kind==3 then fault("branch into result list",target) end
        buffer.writeu8(starts,target-1,2)
    end
    if n<=maxCached then fn.starts=buffer.tostring(starts) end
end
)luau";
}

} // namespace Protect
