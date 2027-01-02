#include "virtualizer.hpp"
#include "isa.hpp"

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <unordered_set>
#include <sstream>
#include <stdexcept>
#include <vector>

namespace Protect {

Virtualizer::Virtualizer(uint32_t seed) : seed_(seed ? seed : 0xA341316Cu) {}

static void decryptBlock(std::vector<uint8_t>& data, uint32_t seed) {
    uint32_t s = seed ^ 0xC2B2AE35u;
    for (size_t i = data.size(); i-- > 0;) {
        s = mix32(s + uint32_t(i) * 0x85EBCA6Bu);
        uint8_t k = uint8_t(s ^ (s >> 16) ^ uint8_t(i * 47u + 91u));
        data[i] = uint8_t(data[i] ^ k);
    }
    s = seed;
    for (size_t i = 0; i < data.size(); ++i) {
        s = mix32(s + uint32_t(i) + 0x9E3779B9u);
        uint8_t k = uint8_t(s ^ (s >> 8) ^ uint8_t(i * 131u + 17u));
        data[i] = uint8_t(data[i] ^ k);
    }
}

// Validate every word in the existing decode pass, before any guest code
// can run. The temporary buffer records instruction interiors (1), branch
// destinations (2), and which constant slots must contain names. Checking
// both on arrival and on branch handles forward and backward edges alike.
// Nothing from this scratch space is retained in the frozen program.
static_assert(unsigned(Op::COUNT) == 50, "Review the VM6 operand rules for new opcodes");
static constexpr const char* wordChecks = R"luau(
local marks=buffer.create(ncode+slots)
local captures=table.create(math.min(pi-1,ncode))
local highK,highChild=-1,0
local pending,base,child,ncap,openBase,last
local function interior(i)
    if buffer.readu8(marks,i-1)==2 then invalidPackage() end
    buffer.writeu8(marks,i-1,1)
end
local function target(i)
    if i<1 or i>ncode or buffer.readu8(marks,i-1)==1 then invalidPackage() end
    buffer.writeu8(marks,i-1,2)
end
local function checkWord(i,w)
    if pending then
        interior(i)
        if pending==31 then
            if w>=pi-1 or w>=ncode then invalidPackage() end
            child,ncap=w+1,0
            highChild=math.max(highChild,child)
        elseif pending==36 then
            if w<1 or w>1000000 then invalidPackage() end
        elseif pending==37 then
            if w<1 or base+3+w>ms then invalidPackage() end
        else
            local k=w-0x80000000
            if k<0 or k>=slots then invalidPackage() end
            highK=math.max(highK,k)
            if pending~=1 then buffer.writeu8(marks,ncode+k,1) end
        end
        pending=nil
        return
    end
    local op=inv[bit32.band(w,255)]
    local a,b,c=bit32.extract(w,8,8),bit32.extract(w,16,8),bit32.extract(w,24,8)
    if op<0 then invalidPackage() end
    if op==38 then
        interior(i)
        if not child or ncap>=255 or a>2 or b>=(if a==2 then nu else ms) then invalidPackage() end
        ncap+=1
        return
    end
    if child then
        if captures[child] and captures[child]~=ncap then invalidPackage() end
        captures[child]=ncap
        child=nil
    end
    if last==17 or last==18 or last==19 or last==44 then
        if op~=14 then invalidPackage() end
        target(i+1)
    end
    last=op
    if op==14 or op==15 or op==16 or op==29 or op==30 or op==37 or op==49 then
        local delta=b+c*256
        if delta>=32768 then delta-=65536 end
        target(i+1+delta)
    end
    if op==1 or op==20 or op==21 or op==24 or op==25 or op==31 or op==33 or op==36 or op==37 or op==46 then
        pending,base=op,a
    end
    if op==28 or op==32 then
        if a+math.max(0,b-1)>ms or (op==32 and iv==0) then invalidPackage() end
    elseif op~=14 and op~=45 and a>=ms then invalidPackage() end
    if (op>=4 and op<=9) or op==13 or op==22 or op==23 or op==39 or op==40 or op==43 then
        if b>=ms or c>=ms or (op==13 and b>c) then invalidPackage() end
    elseif op==0 or (op>=10 and op<=12) or (op>=17 and op<=19) or op==24 or op==25
        or op==33 or op==41 or op==42 or op==44 or op==47 then
        if b>=ms or (op==33 and a+1>=ms) then invalidPackage() end
    elseif op==34 or op==35 then
        if b>=nu then invalidPackage() end
    elseif op==29 or op==30 then
        if a+2>=ms then invalidPackage() end
    elseif op==49 then
        if a+3>=ms then invalidPackage() end
    elseif op==27 then
        if a+b>ms or a+c-1>ms then invalidPackage() end
    elseif op==36 then
        if b+math.max(0,c-1)>ms then invalidPackage() end
    end
    if openBase then interior(i) end
    if (op==27 or op==28) and b==0 then
        if not openBase or (if op==27 then a+1 else a)>openBase then invalidPackage() end
        openBase=nil
    elseif op==36 and c==0 then
        if not openBase or b>openBase then invalidPackage() end
        openBase=nil
    elseif openBase and op~=0 and op~=20 and op~=24 and op~=33 and op~=34 and op~=46 and op~=48 then
        invalidPackage()
    end
    if (op==27 and c==0) or (op==32 and b==0) then openBase=a end
end
)luau";

std::string Virtualizer::emitVirtualizedScript(const Bytecode& encryptedBlob) const {
    Options o;
    o.safeParse = true;
    o.dense = true;
    o.watchdog = true;
    o.heads = 2;
    return emitVirtualizedScript(encryptedBlob, o);
}

std::string Virtualizer::emitVirtualizedScript(const Bytecode& encryptedBlob,
                                               const Options& options) const {
    const auto& rawIn = encryptedBlob.data();
    if (rawIn.empty())
        throw std::runtime_error("empty VM package");

    std::vector<uint8_t> raw = rawIn;
    if (raw.size() >= 16) {
        uint32_t mag = uint32_t(raw[0]) | (uint32_t(raw[1]) << 8) |
                       (uint32_t(raw[2]) << 16) | (uint32_t(raw[3]) << 24);
        if (mag == FLY_MAGIC || mag == LPR2_MAGIC) {
            uint32_t outerSeed = uint32_t(raw[8]) | (uint32_t(raw[9]) << 8) |
                                 (uint32_t(raw[10]) << 16) | (uint32_t(raw[11]) << 24);
            uint32_t osz = uint32_t(raw[12]) | (uint32_t(raw[13]) << 8) |
                           (uint32_t(raw[14]) << 16) | (uint32_t(raw[15]) << 24);
            if (osz == raw.size() - 16) {
                std::vector<uint8_t> payload(raw.begin() + 16, raw.begin() + 16 + osz);
                decryptBlock(payload, outerSeed);
                raw = std::move(payload);
            }
        }
    }

    uint32_t s = seed_;
    std::vector<uint8_t> bytes = raw;
    uint32_t st = mix32(s ^ 0xA5A5A5A5u);
    uint32_t sum = 0;
    for (size_t i = 0; i < bytes.size(); ++i) {
        uint8_t k = uint8_t(st ^ (st >> 8) ^ (st >> 16));
        uint8_t c = uint8_t(bytes[i] ^ k);
        bytes[i] = c;
        st = mix32(st + uint32_t(c) + uint32_t(i) * 0x9E3779B9u + 17u);
        sum = (sum + c + ((sum << 3) & 0xFFFFFFFFu)) ^ (sum >> 5);
    }

    uint32_t sum2 = 0x811C9DC5u;
    for (size_t i = 0; i < bytes.size(); ++i) {
        sum2 ^= uint32_t(bytes[i]) + uint32_t(i) * 0x01000193u;
        sum2 = mix32(sum2);
    }

    uint32_t fakeSum = mix32(sum ^ 0xBADF00Du);
    uint32_t fakeSum2 = mix32(sum2 ^ 0xC0FFEE);

    size_t n = bytes.size();
    size_t n1 = n / 4, n2 = n / 4, n3 = n / 4, n4 = n - n1 - n2 - n3;

    int heads = (options.heads <= 1) ? 1 : 2;
    bool watchdog = options.watchdog;

    auto map = makeOpcodeMap(s);
    std::array<int, 256> invtbl{};
    for (int i = 0; i < 256; ++i)
        invtbl[static_cast<size_t>(i)] = -1;
    for (size_t logical = 0; logical < map.size(); ++logical)
        invtbl[map[logical]] = int(logical);

    uint32_t bound = mix32(s ^ sum ^ 0xC0DEC0DEu);
    uint32_t invSeal = mix32(bound ^ 0xD00DFEED);
    std::array<int, 256> invEnc{};
    for (int i = 0; i < 256; ++i)
        invEnc[static_cast<size_t>(i)] =
            int(uint32_t(invtbl[static_cast<size_t>(i)] + 1) ^ (invSeal + uint32_t(i) * 17u));

    std::unordered_set<std::string> identifiers;
    auto hid = [&](uint32_t tag) {
        uint32_t h = mix32(s ^ sum ^ tag ^ 0x811C9DC5u);
        char buf[16];
        std::snprintf(buf, sizeof(buf), "_%x", h & 0xFFFFFFu);
        std::string name(buf);
        while (!identifiers.insert(name).second) name += "_";
        return name;
    };

    const std::string A = hid(1), B = hid(2), C = hid(3), D = hid(4);
    const std::string Dx = hid(5), Dy = hid(6);
    const std::string nQ0 = hid(20), nQ1 = hid(21), nQ2 = hid(22), nQ3 = hid(23);
    const std::string nSum = hid(30), nSeed = hid(31), nIsk = hid(32), nSum2 = hid(33);
    const std::string nFake1 = hid(34), nFake2 = hid(35);
    const std::string nJoin = hid(40), nDec = hid(41), nParse = hid(42);
    const std::string nEnv = hid(50), nOpen = hid(52), nKn = hid(53);
    const std::string nX = hid(60), nMain = hid(61);
    const std::string nGate = hid(71), nPoison = hid(72), nRT = hid(73);
    const std::string nWm = hid(90);

    uint32_t gateXor = s ^ 0x51EED;
    uint32_t gateArg = s ^ sum;
    uint32_t gateExpect = mix32(gateArg ^ gateXor) & 255u;
    uint32_t buildId = mix32(s ^ sum ^ 0xF1F0F1F0u);

    std::ostringstream o;

    o << "--[[\n"
         "  ╔══════════════════════════════════════════╗\n"
         "  ║          FŁÝ  ·  FLYX  Protection         ║\n"
         "  ║   October VM " << unsigned(VM_VERSION) << "  ·  sealed ISA  ·  Mode " << heads << "   ║\n"
         "  ║   Build " << std::hex << (buildId & 0xFFFFFFFFu) << std::dec
      << "  ·  do not redistribute      ║\n"
         "  ╚══════════════════════════════════════════╝\n"
         "]]\n";

    o << "local function umul32(a,b)\n"
         "local aL=bit32.band(a,0xFFFF) local aH=bit32.rshift(a,16)\n"
         "local bL=bit32.band(b,0xFFFF) local bH=bit32.rshift(b,16)\n"
         "local lo=aL*bL local mid=aL*bH+aH*bL\n"
         "return bit32.band(lo+bit32.lshift(bit32.band(mid,0xFFFF),16),0xFFFFFFFF)\n"
         "end\n"
         "local function mix32(x)\n"
         "x=bit32.bxor(x,bit32.rshift(x,16))\n"
         "x=umul32(x,0x7FEB352D)\n"
         "x=bit32.bxor(x,bit32.rshift(x,15))\n"
         "x=umul32(x,0x846CA68B)\n"
         "x=bit32.bxor(x,bit32.rshift(x,16))\n"
         "return x\n"
         "end\n";

    o << "local function " << nPoison << "()\n"
         "local t={} for i=1,16 do t[i]=mix32(" << s << "+i)%256 end return t\n"
         "end\n";

    o << "local " << nRT << "=(function()\n"
         "local r=" << (s & 0xFFFF) << "\n"
         "pcall(function() if tick then r=bit32.bxor(r,bit32.band(math.floor(tick()*1e6),0xFFFF)) end end)\n"
         "return bit32.band(r,0xFFFF)\n"
         "end)()\n";

    auto emitArr = [&](const std::string& name, size_t off, size_t len) {
        o << "local " << name << "={";
        for (size_t i = 0; i < len; ++i) {
            if (i) o << ",";
            if (i && (i % 32) == 0) o << "\n";
            o << int(bytes[off + i]);
        }
        o << "}\n";
    };
    auto emitDecoy = [&](const std::string& name, size_t len, uint32_t tag) {
        o << "local " << name << "={";
        for (size_t i = 0; i < len; ++i) {
            if (i) o << ",";
            o << int(mix32(tag + uint32_t(i) * 0x9E3779B9u) & 255u);
        }
        o << "}\n";
    };

    emitArr(A, 0, n1);
    emitDecoy(Dx, (n1 > 8 ? n1 / 2 : 8), s ^ 0x1111);
    emitArr(B, n1, n2);
    emitDecoy(Dy, (n2 > 8 ? n2 / 2 : 8), s ^ 0x2222);
    emitArr(C, n1 + n2, n3);
    emitArr(D, n1 + n2 + n3, n4);

    auto emitInvSlice = [&](const std::string& name, int start) {
        o << "local " << name << "={";
        for (int i = 0; i < 64; ++i) {
            if (i) o << ",";
            o << invEnc[static_cast<size_t>(start + i)];
        }
        o << "}\n";
    };
    emitInvSlice(nQ0, 0);
    emitInvSlice(nQ1, 64);
    emitInvSlice(nQ2, 128);
    emitInvSlice(nQ3, 192);

    o << "local " << nSum << "=" << sum
      << " local " << nSum2 << "=" << sum2
      << " local " << nFake1 << "=" << fakeSum
      << " local " << nFake2 << "=" << fakeSum2
      << " local " << nSeed << "=" << s
      << " local " << nIsk << "=" << invSeal
      << " local " << nWm << "=" << buildId << "\n";

    o << "local function " << nGate << "(x)\n"
         "local v=mix32(bit32.bxor(x or 0," << gateXor << "))\n"
         "return bit32.band(v,255)==" << gateExpect << "\n"
         "end\n";

    // Check both original transport sums while joining the four parts.
    // Reject malformed lengths before allocating the joined payload.
    o << "local function invalidPackage() error(\"invalid VM package\",0) end\n";
    o << "local function " << nJoin << "()\n"
         "if not " << nGate << "(" << gateArg << ") then return " << nPoison << "() end\n"
         "if #" << A << "~=" << n1 << " or #" << B << "~=" << n2 << " or #"
      << C << "~=" << n3 << " or #" << D << "~=" << n4 << " or "
      << "#" << A << "+#" << B << "+#" << C << "+#" << D << ">" << VmLimits::packageBytes
      << " then invalidPackage() end\n"
         "local e={} local n,a,b=0,0,0x811C9DC5\n"
         "local function append(part)\n"
         "for i=1,#part do local c=part[i]\n"
         "if type(c)~=\"number\" or bit32.band(c,255)~=c then invalidPackage() end\n"
         "a=bit32.bxor(a+c+bit32.band(bit32.lshift(a,3),0xFFFFFFFF),bit32.rshift(a,5))\n"
         "b=bit32.bxor(b,c+n*0x01000193) b=mix32(b)\n"
         "n+=1 e[n]=c end end\n"
         "append(" << A << ") append(" << B << ") append(" << C << ") append(" << D << ")\n"
      << A << "," << B << "," << C << "," << D << "=nil,nil,nil,nil\n"
         "if a~=" << nSum << " then invalidPackage() end\n"
         "if b~=" << nSum2 << " then invalidPackage() end\n"
         "if a==" << nFake1 << " or b==" << nFake2 << " then return " << nPoison << "() end\n"
         "return e\n"
         "end\n";

    o << "local function " << nDec << "(e)\n"
         "if type(e)~=\"table\" or #e<16 then return " << nPoison << "() end\n"
         "local sd=" << nSeed << " local st=mix32(bit32.bxor(sd,0xA5A5A5A5)) local t={}\n"
         "for i=1,#e do\n"
         "local k=bit32.band(bit32.bxor(st,bit32.rshift(st,8),bit32.rshift(st,16)),255)\n"
         "local c=e[i] t[i]=bit32.band(bit32.bxor(c,k),255)\n"
         "st=mix32(st+c+(i-1)*0x9E3779B9+17)\n"
         "end return t\n"
         "end\n";

    o << "local function " << nParse << "(t)\n"
         "if type(t)~=\"table\" then invalidPackage() end\n"
         "local p,size=1,#t\n"
         "local function u8() if p>size then invalidPackage() end local v=t[p] p+=1 return v end\n"
         "local function u32() return u8()+u8()*256+u8()*65536+u8()*16777216 end\n"
         "local magic=u32()\n"
         "local sd=" << nSeed << " local sm=" << nSum << "\n"
         "local bs=mix32(bit32.bxor(sd,sm,0xC0DEC0DE))\n"
         "local mm=mix32(bit32.bxor(bs,0xBADC0FFE))\n"
         "if bit32.bxor(magic,mm)~=bit32.bxor(" << FLY_MAGIC << ",mm) and bit32.bxor(magic,mm)~=bit32.bxor(" << LPR2_MAGIC
      << ",mm) then invalidPackage() end\n"
         "local bseed=u32() local ver=u8() local nproto=u32() local mainId=u32()\n"
         "if bseed~=sd or ver~=" << unsigned(VM_VERSION) << " or nproto<1 or nproto>" << VmLimits::functions
      << " or mainId~=nproto-1 then invalidPackage() end\n"
         // All active slots must form one permutation. Unused slots are
         // invalid, including those that this particular script never uses.
         "local inv,seen={},{} local isk=" << nIsk << " local count=" << unsigned(Op::COUNT) << "\n"
         "local function readSlots(part,base)\n"
         "if #part~=64 then invalidPackage() end\n"
         "for j=1,64 do local i=base+j-1 local v=part[j]\n"
         "if type(v)~=\"number\" or v%1~=0 or v< -2147483648 or v>2147483647 then invalidPackage() end\n"
         "local op=bit32.bxor(v,isk+i*17)-1\n"
         "if i<count then\n"
         "if op<0 or op>=count or seen[op] then invalidPackage() end\n"
         "seen[op]=true\n"
         "elseif op~=-1 then invalidPackage() end\n"
         "inv[i]=op end end\n"
         "readSlots(" << nQ0 << ",0) readSlots(" << nQ1 << ",64) readSlots("
      << nQ2 << ",128) readSlots(" << nQ3 << ",192)\n"
      << nQ0 << "," << nQ1 << "," << nQ2 << "," << nQ3 << "=nil,nil,nil,nil\n"
         "local wordsLeft,constantsLeft,bytesLeft=" << VmLimits::words << "," << VmLimits::constants
      << "," << VmLimits::stringBytes << "\n"
         "local P,owned,edges={},{},0\n"
         "for pi=1,nproto do\n"
         "local ms=u8() local np=u8() local nu=u8() local iv=u8() if iv>1 or np>ms then invalidPackage() end\n"
         "local ncode=u32()\n"
         "wordsLeft-=ncode\n"
         "if ncode<1 or ncode>" << VmLimits::functionWords
      << " or wordsLeft<0 or 4*ncode+8>size-p+1 then invalidPackage() end\n"
         "local slots=math.min(ncode," << VmLimits::functionConstants << ")\n"
      << wordChecks
      << "local code,csum={},0\n"
         "for i=1,ncode do\n"
         "local w=u32()\n"
         "local r=bit32.band(bit32.rshift(bseed,3),7)+1\n"
         "w=bit32.bor(bit32.rshift(w,r),bit32.lshift(w,32-r))\n"
         "local k=bit32.bxor(bseed,(i-1)*0x9E3779B9)\n"
         "k=bit32.bxor(k,bit32.lshift(k,13))\n"
         "k=bit32.bxor(k,bit32.rshift(k,17))\n"
         "k=bit32.bxor(k,bit32.lshift(k,5))\n"
         "code[i]=bit32.bxor(w,k)\n"
         "checkWord(i,code[i])\n"
         "csum=bit32.bxor(csum,code[i])\n"
         "end\n"
         "if pending or openBase or (last~=28 and last~=14) then invalidPackage() end\n"
         "local nk=u32()\n"
         "constantsLeft-=nk\n"
         "if nk>slots or nk<=highK or constantsLeft<0 or nk+4>size-p+1 then invalidPackage() end\n"
         "local K={}\n"
         "for i=1,nk do\n"
         "if buffer.readu8(marks,ncode+i-1)==1 and t[p]~=3 then invalidPackage() end\n"
         "local ty=u8()\n"
         "if ty==0 then K[i]=nil\n"
         "elseif ty==1 then local b=u8() if b>1 then invalidPackage() end K[i]=(b~=0)\n"
         "elseif ty==2 then\n"
         "local b0,b1,b2,b3,b4,b5,b6,b7=u8(),u8(),u8(),u8(),u8(),u8(),u8(),u8()\n"
         "local ok,num=pcall(function() return string.unpack(\"<d\",string.char(b0,b1,b2,b3,b4,b5,b6,b7)) end)\n"
         "if not ok then invalidPackage() end K[i]=num\n"
         "elseif ty==3 then\n"
         "local len=u32()\n"
         "bytesLeft-=len\n"
         "if len>" << VmLimits::literalBytes
      << " or bytesLeft<0 or len>size-p+1 then invalidPackage() end\n"
         "local bb={} for j=1,len do bb[j]=u8() end\n"
         "K[i]=table.freeze({__s=1,b=table.freeze(bb)})\n"
         "else invalidPackage() end\n"
         "end\n"
         "local nc=u32()\n"
         // pullProto emits a postorder tree. Each non-root ID occurs once
         // as a child. Counting edges rules out orphans without a tree walk.
         "edges+=nc\n"
         "if nc~=highChild or nc>=pi or edges>=nproto or 4*nc>size-p+1 then invalidPackage() end\n"
         "local ch={} for i=1,nc do local child=u32()\n"
         "if child>=pi-1 or owned[child] or captures[i]~=P[child+1].nu then invalidPackage() end\n"
         "ch[i]=child owned[child]=true end\n"
         // Cap periodic integrity checks at 16 words per function.
         // Sampling can miss corruption and cannot authenticate a publisher.
         "local sidx,sval={},{}\n"
         "do\n"
         "local scnt=16 if scnt>#code then scnt=#code end\n"
         "if scnt>0 then\n"
         "local step=math.floor(#code/scnt) if step<1 then step=1 end\n"
         "local pos=1+(bseed%step)\n"
         "for si=1,scnt do\n"
         "if pos>#code then pos=((pos-1)%#code)+1 end\n"
         "sidx[si]=pos sval[si]=code[pos]\n"
         "pos=pos+step\n"
         "end\n"
         "end\n"
         "end\n"
         "P[pi]=table.freeze({a=np,c=table.freeze(code),k=table.freeze(K),ch=table.freeze(ch),nu=nu,va=iv~=0,ms=ms,cs=csum,bs=bseed,nk=nk,si=table.freeze(sidx),sv=table.freeze(sval)})\n"
         "end\n"
         "if p~=size+1 or edges~=nproto-1 or P[mainId+1].nu~=0 then invalidPackage() end\n"
         "return table.freeze(P),mainId,table.freeze(inv)\n"
         "end\n";

    // Match Luau's numeric coercion and __idiv lookup without emitting the
    // floor-division token. For guest tables the real metatable may later
    // be hidden by __metatable. Weak entries don't keep either object alive.
    o << R"luau(local assignedMeta=setmetatable({},{__mode="kv"})
local function setGuestMeta(...)
    local t=setmetatable(...)
    assignedMeta[t]=select(2,...)
    return t
end
local function idivMethod(value)
    local mt=assignedMeta[value] or getmetatable(value)
    if type(mt)=="table" then return rawget(mt,"__idiv") end
    return nil
end
local function floorDivide(a,b)
    if type(a)=="number" and type(b)=="number" then return math.floor(a/b) end
    local x,y=tonumber(a),tonumber(b)
    if x and y then return math.floor(x/y) end
    if (x or type(a)=="vector") and (y or type(b)=="vector") then
        -- Match the native scalar-to-vector conversion before division.
        local make=if vector then vector.create else Vector3.new
        local l=if x then make(x,x,x) else a
        local r=if y then make(y,y,y) else b
        return make(math.floor(l.x/r.x),math.floor(l.y/r.y),math.floor(l.z/r.z))
    end
    local op=idivMethod(a)
    if op==nil then op=idivMethod(b) end
    if op~=nil then return op(a,b) end
    local first,second=typeof(a),typeof(b)
    error("attempt to perform arithmetic (idiv) on "..first..(if first==second then "" else " and "..second))
end
)luau";

    // The original Roblox globals are an explicit capability list. Keep
    // global assignments local and never enumerate a host environment.
    // The ten legacy service aliases are requested only on first use.
    o << "local function " << nEnv << "()\n"
         "local G={}\n"
         "G.print=print G.warn=warn G.error=error G.pcall=pcall G.xpcall=xpcall\n"
         "G.typeof=typeof G.type=type G.tostring=tostring G.tonumber=tonumber\n"
         "G.pairs=pairs G.ipairs=ipairs G.next=next G.select=select\n"
         "G.unpack=unpack or table.unpack\n"
         "G.rawget=rawget G.rawset=rawset G.rawequal=rawequal G.rawlen=rawlen\n"
         "G.setmetatable=setGuestMeta G.getmetatable=getmetatable\n"
         "G.bit32=bit32 G.math=math G.string=string G.table=table G.task=task G.utf8=utf8\n"
         "G.coroutine=coroutine G.os=os G.tick=tick G.time=time G.DateTime=DateTime\n"
         "G.game=game G.workspace=workspace G.Workspace=workspace G.script=script\n"
         "G.Vector2=Vector2 G.Vector3=Vector3 G.CFrame=CFrame G.UDim=UDim G.UDim2=UDim2\n"
         "G.Color3=Color3 G.ColorSequence=ColorSequence G.ColorSequenceKeypoint=ColorSequenceKeypoint\n"
         "G.NumberSequence=NumberSequence G.NumberSequenceKeypoint=NumberSequenceKeypoint\n"
         "G.NumberRange=NumberRange G.Rect=Rect G.Region3=Region3 G.Ray=Ray\n"
         "G.BrickColor=BrickColor G.Enum=Enum G.Instance=Instance G.TweenInfo=TweenInfo\n"
         "G.Random=Random G.require=require G.shared=shared\n"
      << R"luau(G.assert=assert G._VERSION=_VERSION G.gcinfo=gcinfo G.newproxy=newproxy
G.buffer=buffer G.vector=vector G.collectgarbage=collectgarbage
G.wait=wait G.spawn=spawn G.delay=delay G.elapsedTime=elapsedTime G.version=version
G.Game=game G.UserSettings=UserSettings
G.Font=Font G.Axes=Axes G.Faces=Faces G.CatalogSearchParams=CatalogSearchParams
G.Vector2int16=Vector2int16 G.Vector3int16=Vector3int16 G.Region3int16=Region3int16
G.PhysicalProperties=PhysicalProperties G.RaycastParams=RaycastParams G.OverlapParams=OverlapParams
G.PathWaypoint=PathWaypoint
G.FloatCurveKey=FloatCurveKey G.RotationCurveKey=RotationCurveKey
G.SharedTable=SharedTable G.Content=Content
if debug then
    G.debug=table.freeze({info=debug.info,traceback=debug.traceback,profilebegin=debug.profilebegin,
        profileend=debug.profileend,setmemorycategory=debug.setmemorycategory,resetmemorycategory=debug.resetmemorycategory})
end
G._G=G G._ENV=G
local services={Players=true,RunService=true,ReplicatedStorage=true,TweenService=true,
    UserInputService=true,CoreGui=true,HttpService=true,CollectionService=true,Lighting=true,Debris=true}
return setmetatable(G,{
    __metatable="private globals",
    __index=function(t,k)
        if services[k] then
            services[k]=nil
            local ok,v=pcall(function() return game:GetService(k) end)
            if ok then rawset(t,k,v) return v end
        end
        return nil
    end,
    __newindex=function(t,k,v)
        services[k]=nil
        rawset(t,k,v)
    end
})
end
)luau";

    o << "local function " << nOpen << "(cell,bs)\n"
         "if type(cell)~=\"table\" or cell.__s~=1 then return cell end\n"
         "local bb=cell.b if not bb then return \"\" end\n"
         "local c={}\n"
         "for j=1,#bb do\n"
         "local ch=bb[j]\n"
         "local k1=bit32.band(bs+(j-1)*13,255)\n"
         "local k2=bit32.band(bit32.rshift(bs,8)+(j-1)*37+91,255)\n"
         "c[j]=string.char(bit32.band(bit32.bxor(ch,k1,k2),255))\n"
         "end return table.concat(c)\n"
         "end\n";

    o << "local function " << nKn << "(proto,word)\n"
         "if type(word)~=\"number\" then return word end\n"
         "if bit32.band(word,0x80000000)==0 then return word end\n"
         "local raw=bit32.band(word,0x7FFFFFFF)\n"
         "local nK=proto.nk or (proto.k and #proto.k) or 0\n"
         "if raw>=nK then invalidPackage() end\n"
         "return " << nOpen << "(proto.k[raw+1],proto.bs or 0)\n"
         "end\n";

    // A VM closure owns its captures. Each call gets separate registers.
    // A private reference list avoids confusing user tables with VM cells.
    o << "local function " << nX << R"luau((P,inv,E,pid,ups)
local proto=P[pid+1]
if not proto then invalidPackage() end
local nparam=proto.a
return function(...)
local reg={} local top
local varargs=table.pack(...)
table.move(varargs,1,nparam,1,reg)
local boxes
local function closeRefs(first)
    if not boxes then return end
    for i,box in pairs(boxes) do
        if i>=first then
            box.value=reg[i]
            box.frame=nil
            boxes[i]=nil
        end
    end
end
local function setR(i,v)
    if i<1 or i>proto.ms then invalidPackage() end
    reg[i]=v
end
local function uvget(i)
    local ref=ups.refs and ups.refs[i]
    if not ref then return ups[i] end
    if ref.frame then return ref.frame[ref.slot] end
    return ref.value
end
local function uvset(i,v)
    local ref=ups.refs and ups.refs[i]
    if not ref then ups[i]=v
    elseif ref.frame then ref.frame[ref.slot]=v
    else ref.value=v end
end
)luau"
         "local pc,code,steps,lim,tickchk=1,proto.c,0," << (watchdog ? "50000000" : "1e15") << ",0\n"
         "local Z={}\n"
         "Z[0]=function(A,B,C,Dd,Ra,Rb) setR(Ra,reg[Rb]) end\n"
         "Z[1]=function(A,B,C,Dd,Ra) pc+=1 if pc>#code then invalidPackage() end setR(Ra," << nKn << "(proto,code[pc])) end\n"
         "Z[2]=function(A,B,C,Dd,Ra) setR(Ra,nil) end\n"
         "Z[3]=function(A,B,C,Dd,Ra) setR(Ra,B~=0) end\n"
         "Z[4]=function(A,B,C,Dd,Ra,Rb,Rc) setR(Ra,reg[Rb]+reg[Rc]) end\n"
         "Z[5]=function(A,B,C,Dd,Ra,Rb,Rc) setR(Ra,reg[Rb]-reg[Rc]) end\n"
         "Z[6]=function(A,B,C,Dd,Ra,Rb,Rc) setR(Ra,reg[Rb]*reg[Rc]) end\n"
         "Z[7]=function(A,B,C,Dd,Ra,Rb,Rc) setR(Ra,reg[Rb]/reg[Rc]) end\n"
         "Z[8]=function(A,B,C,Dd,Ra,Rb,Rc) setR(Ra,reg[Rb]%reg[Rc]) end\n"
         "Z[9]=function(A,B,C,Dd,Ra,Rb,Rc) setR(Ra,reg[Rb]^reg[Rc]) end\n"
         "Z[10]=function(A,B,C,Dd,Ra,Rb) setR(Ra,-reg[Rb]) end\n"
         "Z[11]=function(A,B,C,Dd,Ra,Rb) setR(Ra,not reg[Rb]) end\n"
         "Z[12]=function(A,B,C,Dd,Ra,Rb) setR(Ra,#reg[Rb]) end\n"
         "Z[13]=function(A,B,C,Dd,Ra,Rb,Rc) local v=reg[Rc] for i=Rc-1,Rb,-1 do v=reg[i]..v end setR(Ra,v) end\n"
         "Z[14]=function(A,B,C,Dd) pc+=Dd end\n"
         "Z[15]=function(A,B,C,Dd,Ra) if reg[Ra] then pc+=Dd end end\n"
         "Z[16]=function(A,B,C,Dd,Ra) if not reg[Ra] then pc+=Dd end end\n"
         "Z[17]=function(A,B,C,Dd,Ra,Rb) local ok=(reg[Ra]==reg[Rb]) if C~=0 then ok=not ok end if not ok then pc+=1 end end\n"
         "Z[18]=function(A,B,C,Dd,Ra,Rb) local ok=reg[Ra]<reg[Rb] if C~=0 then ok=not ok end if not ok then pc+=1 end end\n"
         "Z[19]=function(A,B,C,Dd,Ra,Rb) local ok=reg[Ra]<=reg[Rb] if C~=0 then ok=not ok end if not ok then pc+=1 end end\n"
         "Z[20]=function(A,B,C,Dd,Ra) pc+=1 if pc>#code then invalidPackage() end setR(Ra,E[" << nKn << "(proto,code[pc])]) end\n"
         "Z[21]=function(A,B,C,Dd,Ra) pc+=1 if pc>#code then invalidPackage() end E[" << nKn << "(proto,code[pc])]=reg[Ra] end\n"
         // GETTABLE/SETTABLE and friends used to guard every access with
         // "if t then ... else <silently do nothing> end". That's wrong:
         // real Lua raises "attempt to index a nil value" here, and
         // scripts routinely rely on pcall() to catch exactly that (e.g.
         // networkingFolder:FindFirstChild(name) returning nil, then code
         // doing remote:InvokeServer() inside a pcall). Silently no-oping
         // instead of erroring meant pcall() never saw a failure at all --
         // the call just vanished and execution carried on with stale/nil
         // registers, which looks like "nothing happens, no errors" from
         // outside. Let real Lua indexing semantics apply so these raise
         // naturally and propagate to whatever pcall the script itself set
         // up, exactly like unobfuscated code.
         "Z[22]=function(A,B,C,Dd,Ra,Rb,Rc) setR(Ra,reg[Rb][reg[Rc]]) end\n"
         "Z[23]=function(A,B,C,Dd,Ra,Rb,Rc) reg[Rb][reg[Rc]]=reg[Ra] end\n"
         "Z[24]=function(A,B,C,Dd,Ra,Rb) pc+=1 if pc>#code then invalidPackage() end local key=" << nKn << "(proto,code[pc]) setR(Ra,reg[Rb][key]) end\n"
         "Z[25]=function(A,B,C,Dd,Ra,Rb) pc+=1 if pc>#code then invalidPackage() end local key=" << nKn << "(proto,code[pc]) reg[Rb][key]=reg[Ra] end\n"
         "Z[26]=function(A,B,C,Dd,Ra) setR(Ra,{}) end\n"
         "Z[41]=function(A,B,C,Dd,Ra,Rb) setR(Ra,reg[Rb][C+1]) end\n"
         "Z[42]=function(A,B,C,Dd,Ra,Rb) reg[Rb][C+1]=reg[Ra] end\n"
         "Z[34]=function(A,B) setR(A+1,uvget(B+1)) end\n"
         "Z[35]=function(A,B) uvset(B+1,reg[A+1]) end\n"
         "Z[39]=function(A,B,C,Dd,Ra,Rb,Rc) if reg[Rb] then setR(Ra,reg[Rc]) else setR(Ra,reg[Rb]) end end\n"
         "Z[40]=function(A,B,C,Dd,Ra,Rb,Rc) if reg[Rb] then setR(Ra,reg[Rb]) else setR(Ra,reg[Rc]) end end\n"
         "Z[43]=function(A,B,C,Dd,Ra,Rb,Rc) setR(Ra,floorDivide(reg[Rb],reg[Rc])) end\n"
         "Z[33]=function(A,B,C,Dd,Ra,Rb) pc+=1 if pc>#code then invalidPackage() end local key=" << nKn << "(proto,code[pc]) local obj=reg[Rb] setR(Ra+1,obj) setR(Ra,obj[key]) end\n"
         // SETLIST: A = table reg, B = source start reg, C = count+1 (0 = top), AUX = start index, values at Rb..
         "Z[36]=function(A,B,C,Dd,Ra,Rb)\n"
         "pc+=1 if pc>#code then invalidPackage() end\n"
         "local start=code[pc]\n"
         "if type(start)~=\"number\" or start<1 or start>1000000 then invalidPackage() end\n"
         "local t=reg[Ra]\n"
         "local cnt\n"
         "if C==0 then if not top or top<Rb-1 then invalidPackage() end cnt=top-Rb+1 top=nil else cnt=C-1 end\n"
         "if type(t)~=\"table\" then invalidPackage() end\n"
         "if cnt>0 then\n"
         "for i=1,cnt do rawset(t,start+i-1,reg[Rb+i-1]) end\n"
         "end\n"
         "end\n"
      << R"luau(Z[32]=function(A,B,C,Dd,Ra)
    local n=if B==0 then math.max(0,varargs.n-nparam) else B-1
    table.move(varargs,nparam+1,nparam+n,Ra,reg)
    if B==0 then top=Ra+n-1 end
end
Z[28]=function(A,B,C,Dd,Ra)
    if B==0 and (not top or top<Ra-1) then invalidPackage() end
    local n=if B==0 then top-Ra+1 else B-1
    closeRefs(1)
    return true,Ra,n
end
Z[30]=function(A,B,C,Dd,Ra)
    local limit,step,idx=tonumber(reg[Ra]),tonumber(reg[Ra+1]),tonumber(reg[Ra+2])
    if not (limit and step and idx) then error("invalid numeric range") end
    reg[Ra],reg[Ra+1],reg[Ra+2]=limit,step,idx
    if not (if step>0 then idx<=limit else idx>=limit) then pc+=Dd end
end
Z[29]=function(A,B,C,Dd,Ra)
    local limit,step=reg[Ra],reg[Ra+1]
    local idx=reg[Ra+2]+step
    reg[Ra+2]=idx
    if (if step>0 then idx<=limit else idx>=limit) then pc+=Dd end
end
Z[49]=function(A,B,C,Dd,Ra)
    local gen=reg[Ra]
    if type(gen)~="function" then
        local mt=getmetatable(gen)
        local iter=type(mt)=="table" and rawget(mt,"__iter")
        if iter then
            reg[Ra],reg[Ra+1],reg[Ra+2]=iter(gen)
        elseif type(gen)=="table" and not (type(mt)=="table" and rawget(mt,"__call")) then
            reg[Ra],reg[Ra+1],reg[Ra+2]=pairs(gen)
        end
    end
    pc+=Dd
end
Z[37]=function(A,B,C,Dd,Ra)
    local n=code[pc+1]
    local values=table.pack(reg[Ra](reg[Ra+1],reg[Ra+2]))
    table.move(values,1,n,Ra+3,reg)
    if values[1]~=nil then reg[Ra+2]=values[1] pc+=Dd else pc+=1 end
end
Z[48]=function(A,B,C,Dd,Ra) closeRefs(Ra) end
Z[31]=function(A,B,C,Dd,Ra)
    pc+=1
    local cid=proto.ch[code[pc]+1]
    if not cid then invalidPackage() end
    local stored={}
    -- Install before capturing self for recursive definitions.
    setR(Ra,)luau" << nX << R"luau((P,inv,E,cid,stored))
    for i=1,P[cid+1].nu do
        pc+=1
        local w=code[pc]
        if not w or inv[bit32.band(w,255)]~=38 then invalidPackage() end
        local mode,slot=bit32.extract(w,8,8),bit32.extract(w,16,8)+1
        local ref
        if mode==2 then
            if slot>proto.nu then invalidPackage() end
            ref=ups.refs and ups.refs[slot]
            stored[i]=ups[slot]
        elseif mode==1 and slot<=proto.ms then
            boxes=boxes or {}
            ref=boxes[slot]
            if not ref then ref={frame=reg,slot=slot} boxes[slot]=ref end
        elseif mode==0 and slot<=proto.ms then
            stored[i]=reg[slot]
        else invalidPackage() end
        if ref then
            stored.refs=stored.refs or {}
            stored.refs[i]=ref
        end
    end
end
)luau"
         "Z[38]=invalidPackage\n"
         "Z[44]=function(A,B,C,Dd,Ra,Rb) local ok=(reg[Ra]==reg[Rb]) if C~=0 then ok=not ok end if not ok then pc+=1 end end\n"
         "Z[45]=function() end\n"
         "Z[46]=function(A,B,C,Dd,Ra) pc+=1 if pc>#code then invalidPackage() end setR(Ra,E[" << nKn << "(proto,code[pc])]) end\n"
         "Z[47]=function(A,B,C,Dd,Ra,Rb) local fn=reg[Ra] local ret=fn(reg[Rb]) if C~=0 then setR(Ra,ret) end end\n"
         "while true do\n"
         "steps+=1 if steps>lim then error(\"VM instruction limit\",0) end\n"
         "tickchk+=1 if tickchk>=16384 then tickchk=0 local si,sv=proto.si,proto.sv if si then for i=1,#si do if code[si[i]]~=sv[i] then invalidPackage() end end end end\n"
         "local inst=code[pc] if not inst then invalidPackage() end\n"
         "local op=inv[bit32.band(inst,255)]\n"
         "if op==nil or op<0 then invalidPackage() end\n"
         "local A=bit32.band(bit32.rshift(inst,8),255)\n"
         "local B=bit32.band(bit32.rshift(inst,16),255)\n"
         "local C=bit32.band(bit32.rshift(inst,24),255)\n"
         "local Dd=bit32.band(bit32.rshift(inst,16),65535) if Dd>=32768 then Dd-=65536 end\n"
         "local Ra,Rb,Rc=A+1,B+1,C+1\n"
      << R"luau(if op==27 then
    -- Invoke from the interpreter frame so recursion does not add another
    -- handler frame per call. Open lists can extend past the static registers.
    if B==0 and (not top or top<Ra) then invalidPackage() end
    local n=if B==0 then top-Ra else B-1
    local result=table.pack(reg[Ra](table.unpack(reg,Ra+1,Ra+n)))
    local count=if C==0 then result.n else C-1
    table.move(result,1,count,Ra,reg)
    top=if C==0 then Ra+count-1 else nil
else
    local h=Z[op]
    if not h then invalidPackage() end
    local done,first,count=h(A,B,C,Dd,Ra,Rb,Rc)
    if done then return table.unpack(reg,first,first+count-1) end
end
pc+=1
end
end
end
)luau";

    o << "local function " << nMain << "()\n"
         "local e=" << nJoin << "()\n"
         "local t=" << nDec << "(e) e=nil\n"
         "if type(t)~=\"table\" then invalidPackage() end\n"
         "local P,mainId,inv=" << nParse << "(t) t=nil\n"
         "if type(P)~=\"table\" or not P[mainId+1] then invalidPackage() end\n"
         "local E=" << nEnv << "()\n"
         "return " << nX << "(P,inv,E,mainId,{})()\n"
         "end\n";

    if (heads == 2)
        o << "return (function() return " << nMain << "() end)()\n";
    else
        o << "return " << nMain << "()\n";

    // Per-build identifier scrambling: several of the VM's own internal
    // identifiers (the opcode dispatch table, register array, upvalue
    // accessors, ...) were still literal fixed strings above, which is
    // exactly the kind of stable signature a generic/cross-obfuscator
    // deobfuscator pattern-matches on. Rename them here to fresh
    // per-build random names derived from the same seed-based hid()
    // scheme already used elsewhere, via a whole-word text substitution
    // over the fully assembled source. This only renames local
    // identifiers that are internal to the emitted interpreter itself
    // (never Lua keywords, never real Roblox/global API names, never
    // string-literal content), so it changes no runtime behavior.
    static const char* kRenameTokens[] = {
        "Z", "reg", "uvget", "uvset", "setR", "varargs", "tickchk",
        "parentReg", "parentUps", "stored", "nparam",
    };
    std::string src = o.str();
    uint32_t nameIndex = 0x5000u;
    for (const char* tok : kRenameTokens) {
        std::string newName = hid(nameIndex++);
        std::string out;
        out.reserve(src.size());
        size_t i = 0;
        size_t tokLen = std::strlen(tok);
        auto isWordChar = [](char c) {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9') || c == '_';
        };
        while (i < src.size()) {
            if (src.compare(i, tokLen, tok) == 0 &&
                (i == 0 || !isWordChar(src[i - 1])) &&
                (i + tokLen >= src.size() || !isWordChar(src[i + tokLen]))) {
                out += newName;
                i += tokLen;
            } else {
                out += src[i];
                ++i;
            }
        }
        src = std::move(out);
    }
    return src;
}

} // namespace Protect
