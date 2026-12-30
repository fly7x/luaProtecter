#include "virtualizer.hpp"
#include "isa.hpp"

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <sstream>
#include <vector>

namespace Protect {

namespace {
// These pairs use the existing instruction bodies. The first must always
// fall through with no AUX word. The cache skips extended field accesses.
// The second instruction keeps its own entry, even if it is a jump target.
struct OpPair {
    Op first;
    Op second;
};

constexpr OpPair pairs[] = {
    {Op::ADD, Op::FORLOOP}, {Op::ADDK, Op::FORLOOP}, {Op::SUBK, Op::FORLOOP},
    {Op::SETTABLE, Op::FORLOOP}, {Op::SETTABLEKS, Op::FORLOOP},
    {Op::GETUPVAL, Op::GETTABLE}, {Op::GETUPVAL, Op::GETTABLEKS}, {Op::GETUPVAL, Op::LOADK},
    {Op::GETTABLEKS, Op::GETTABLEKS}, {Op::GETTABLEKS, Op::LEN}, {Op::GETTABLEKS, Op::EQ},
    {Op::MULK, Op::ADDK}, {Op::MUL, Op::ADD}, {Op::ADD, Op::MODK},
    {Op::MODK, Op::JEQK}, {Op::MODK, Op::JNEK}, {Op::LOADN, Op::LE}, {Op::LOADN, Op::LT},
    {Op::LOADN, Op::LOADN}, {Op::MOVE, Op::MOVE}, {Op::MOVE, Op::ADDK}, {Op::LOADK, Op::MOVE},
    {Op::GETIMPORT, Op::LOADK}, {Op::LEN, Op::ADD}, {Op::LOADBOOL, Op::JMP}, {Op::LOADBOOL, Op::LOADN}
};
constexpr size_t normalCount = size_t(Op::COUNT);
constexpr size_t numPairs = sizeof(pairs) / sizeof(pairs[0]);
} // namespace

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

std::string Virtualizer::emitVirtualizedScript(const Bytecode& encryptedBlob) const {
    Options o;
    o.strictEnv = false;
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
        return "return\n";

    std::vector<uint8_t> raw = rawIn;
    if (raw.size() >= 16) {
        uint32_t mag = uint32_t(raw[0]) | (uint32_t(raw[1]) << 8) |
                       (uint32_t(raw[2]) << 16) | (uint32_t(raw[3]) << 24);
        if (mag == FLY_MAGIC || mag == LPR2_MAGIC) {
            uint32_t outerSeed = uint32_t(raw[8]) | (uint32_t(raw[9]) << 8) |
                                 (uint32_t(raw[10]) << 16) | (uint32_t(raw[11]) << 24);
            uint32_t osz = uint32_t(raw[12]) | (uint32_t(raw[13]) << 8) |
                           (uint32_t(raw[14]) << 16) | (uint32_t(raw[15]) << 24);
            if (16 + osz <= raw.size()) {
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

    auto hid = [&](uint32_t tag) {
        uint32_t h = mix32(s ^ sum ^ tag ^ 0x811C9DC5u);
        char buf[16];
        std::snprintf(buf, sizeof(buf), "_%x", h & 0xFFFFFFu);
        return std::string(buf);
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
         "  ║   Custom VM  ·  sealed ISA  ·  dual-head  ║\n"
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

    o << "local function " << nJoin << "()\n"
         "if not " << nGate << "(" << gateArg << ") then return " << nPoison << "() end\n"
         "local e=table.create(#" << A << "+#" << B << "+#" << C << "+#" << D << ") local n=1\n";
    for (const auto& chunk : {A, B, C, D})
        o << "table.move(" << chunk << ",1,#" << chunk << ",n,e) n+=#" << chunk << "\n";
    o << A << "," << B << "," << C << "," << D << "=nil,nil,nil,nil\n"
         "local a=0\n"
         "for i=1,#e do local c=e[i] a=bit32.bxor(a+c+bit32.band(bit32.lshift(a,3),0xFFFFFFFF),bit32.rshift(a,5)) end\n"
         "if a~=" << nSum << " then for i=1,#e do e[i]=bit32.band(bit32.bxor(e[i]," << (s & 255) << "),255) end end\n"
         "local b=0x811C9DC5\n"
         "for i=1,#e do b=bit32.bxor(b,e[i]+(i-1)*0x01000193) b=mix32(b) end\n"
         "if b~=" << nSum2 << " then for i=1,#e do e[i]=bit32.band(e[i]+i,255) end end\n"
         "if a==" << nFake1 << " or b==" << nFake2 << " then return " << nPoison << "() end\n"
         "return e\n"
         "end\n";

    // Integrity checks are complete. The transformation reads each byte once
    // in ascending order, so the joined array can be reused in place.
    o << "local function " << nDec << "(e)\n"
         "if type(e)~=\"table\" or #e<16 then return " << nPoison << "() end\n"
         "local sd=" << nSeed << " local st=mix32(bit32.bxor(sd,0xA5A5A5A5)) local t=e\n"
         "for i=1,#e do\n"
         "local k=bit32.band(bit32.bxor(st,bit32.rshift(st,8),bit32.rshift(st,16)),255)\n"
         "local c=e[i] t[i]=bit32.band(bit32.bxor(c,k),255)\n"
         "st=mix32(st+c+(i-1)*0x9E3779B9+17)\n"
         "end return t\n"
         "end\n";

    o << "local function " << nParse << "(t)\n"
         "if type(t)~=\"table\" then return nil,0,{} end\n"
         "local p=1\n"
         "local function u8() if p>#t then return 0 end local v=t[p] or 0 p+=1 return v end\n"
         "local function u32() return u8()+u8()*256+u8()*65536+u8()*16777216 end\n"
         "local magic=u32()\n"
         "local sd=" << nSeed << " local sm=" << nSum << "\n"
         "local bs=mix32(bit32.bxor(sd,sm,0xC0DEC0DE))\n"
         "local mm=mix32(bit32.bxor(bs,0xBADC0FFE))\n"
         "if bit32.bxor(magic,mm)~=bit32.bxor(" << FLY_MAGIC << ",mm) and bit32.bxor(magic,mm)~=bit32.bxor(" << LPR2_MAGIC
      << ",mm) then return nil,0,{} end\n"
         "local bseed=u32() local ver=u8() local nproto=u32() local mainId=u32()\n"
         "if ver~=" << int(VM_VERSION) << " or nproto<1 or nproto>" << MAX_PROTOS << " or mainId>=nproto then return nil,0,{} end\n"
         "local P={}\n"
         "for pi=1,nproto do\n"
         "local ms=u8() local np=u8() local nu=u8() local iv=u8() if iv~=0 then iv=1 end\n"
         "local ncode=u32()\n"
         "if ncode<1 or ncode>" << MAX_WORDS << " then return nil,0,{} end\n"
         "local code=table.create(ncode)\n"
         "for i=1,ncode do\n"
         "local w=u32()\n"
         "local r=bit32.band(bit32.rshift(bseed,3),7)+1\n"
         "w=bit32.bor(bit32.rshift(w,r),bit32.lshift(w,32-r))\n"
         "local k=bit32.bxor(bseed,(i-1)*0x9E3779B9)\n"
         "k=bit32.bxor(k,bit32.lshift(k,13))\n"
         "k=bit32.bxor(k,bit32.rshift(k,17))\n"
         "k=bit32.bxor(k,bit32.lshift(k,5))\n"
         "code[i]=bit32.bxor(w,k)\n"
         "end\n"
         "local nk=u32()\n"
         "if nk>" << MAX_CONSTANTS << " then return nil,0,{} end\n"
         "local K=table.create(nk) local strings=false\n"
         "for i=1,nk do\n"
         "local ty=u8()\n"
         "if ty==0 then K[i]=nil\n"
         "elseif ty==1 then K[i]=(u8()~=0)\n"
         "elseif ty==2 then\n"
         "local b0,b1,b2,b3,b4,b5,b6,b7=u8(),u8(),u8(),u8(),u8(),u8(),u8(),u8()\n"
         "local ok,num=pcall(function() return string.unpack(\"<d\",string.char(b0,b1,b2,b3,b4,b5,b6,b7)) end)\n"
         "K[i]=ok and num or 0\n"
         "elseif ty==3 then\n"
         "local len=u32()\n"
         "if len>" << MAX_STRING_BYTES << " then return nil,0,{} end\n"
         "local bb=table.create(len) for j=1,len do bb[j]=u8() end\n"
         "K[i]={__s=1,b=bb} strings=true\n"
         "else K[i]=nil end\n"
         "end\n"
         "local nc=u32()\n"
         "if nc>" << MAX_PROTOS << " then return nil,0,{} end\n"
         "local ch={} for i=1,nc do ch[i]=u32() if ch[i]>=nproto then return nil,0,{} end end\n"
         "local csum=0 for i=1,#code do csum=bit32.bxor(csum,code[i]) end\n"
         // Integrity re-check during execution used to rescan the whole
         // code array every 4096 instructions -- O(#code) per check, so a
         // long-running loop inside a large function paid for a full
         // rescan of that function's entire bytecode over and over,
         // dominating runtime for exactly the kind of multi-second
         // Heartbeat-driven loops real scripts run. Replace the full scan
         // with a small set of positions sampled across the function
         // (evenly spaced, with a per-build pseudo-random starting
         // offset so the sampled set isn't predictable), checked in O(1)
         // relative to function size. Still practically effective: any
         // in-place patch has to avoid every sampled slot, and the
         // sampled set differs per build/per function.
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
         "P[pi]={a=np,c=code,runs=0,k=K,ch=ch,va=iv~=0,ms=ms,cs=csum,bs=bseed,nk=nk,strings=strings,si=sidx,sv=sval}\n"
         "end\n"
         "local inv={} local isk=" << nIsk << "\n"
         "for i=0,63 do inv[i]=bit32.bxor(" << nQ0 << "[i+1],isk+i*17)-1 end\n"
         "for i=64,127 do inv[i]=bit32.bxor(" << nQ1 << "[i-63],isk+i*17)-1 end\n"
         "for i=128,191 do inv[i]=bit32.bxor(" << nQ2 << "[i-127],isk+i*17)-1 end\n"
         "for i=192,255 do inv[i]=bit32.bxor(" << nQ3 << "[i-191],isk+i*17)-1 end\n"
      << nQ0 << "," << nQ1 << "," << nQ2 << "," << nQ3 << "=nil,nil,nil,nil\n"
         // Cache-only indices are outside the 8-bit opcode space.
         "for i=0," << numPairs - 1 << " do inv[256+i]=" << normalCount << "+i end\n"
         "return P,mainId,inv\n"
         "end\n";

    o << "local function " << nEnv << "()\n"
         "local G={}\n"
         "G.print=print G.warn=warn G.error=error G.pcall=pcall G.xpcall=xpcall\n"
         "G.typeof=typeof G.type=type G.tostring=tostring G.tonumber=tonumber\n"
         "G.pairs=pairs G.ipairs=ipairs G.next=next G.select=select\n"
         "G.unpack=unpack or table.unpack\n"
         "G.rawget=rawget G.rawset=rawset G.rawequal=rawequal G.rawlen=rawlen\n"
         "G.setmetatable=setmetatable G.getmetatable=getmetatable\n"
         "G.bit32=bit32 G.math=math G.string=string G.table=table G.task=task G.utf8=utf8\n"
         "G.coroutine=coroutine G.os=os G.tick=tick G.time=time G.DateTime=DateTime\n"
         "G.game=game G.workspace=workspace G.Workspace=workspace G.script=script\n"
         "G.Vector2=Vector2 G.Vector3=Vector3 G.CFrame=CFrame G.UDim=UDim G.UDim2=UDim2\n"
         "G.Color3=Color3 G.ColorSequence=ColorSequence G.ColorSequenceKeypoint=ColorSequenceKeypoint\n"
         "G.NumberSequence=NumberSequence G.NumberSequenceKeypoint=NumberSequenceKeypoint\n"
         "G.NumberRange=NumberRange G.Rect=Rect G.Region3=Region3 G.Ray=Ray\n"
         "G.BrickColor=BrickColor G.Enum=Enum G.Instance=Instance G.TweenInfo=TweenInfo\n"
         "G.Random=Random G.require=require G.shared=shared\n"
         "G.loadstring=loadstring or load G.load=load or loadstring\n"
         "pcall(function() G.Players=game:GetService(\"Players\") end)\n"
         "pcall(function() G.RunService=game:GetService(\"RunService\") end)\n"
         "pcall(function() G.ReplicatedStorage=game:GetService(\"ReplicatedStorage\") end)\n"
         "pcall(function() G.TweenService=game:GetService(\"TweenService\") end)\n"
         "pcall(function() G.UserInputService=game:GetService(\"UserInputService\") end)\n"
         "pcall(function() G.CoreGui=game:GetService(\"CoreGui\") end)\n"
         "pcall(function() G.HttpService=game:GetService(\"HttpService\") end)\n"
         "pcall(function() G.CollectionService=game:GetService(\"CollectionService\") end)\n"
         "pcall(function() G.Lighting=game:GetService(\"Lighting\") end)\n"
         "pcall(function() G.Debris=game:GetService(\"Debris\") end)\n"
         // Eager best-effort seeding: merge RAW/enumerable keys from every
         // candidate executor environment we can see (pairs() only walks own
         // keys, so this alone is not enough -- it's just a fast path; the
         // __index fallback below is what actually guarantees coverage).
         "pcall(function()\n"
         "local sources={}\n"
         "if getfenv then local ok,e=pcall(getfenv,0) if ok and type(e)==\"table\" then sources[#sources+1]=e end end\n"
         "if getgenv then local ok,e=pcall(getgenv) if ok and type(e)==\"table\" then sources[#sources+1]=e end end\n"
         "if type(_G)==\"table\" then sources[#sources+1]=_G end\n"
         "for _,eg in ipairs(sources) do\n"
         "local ok=pcall(function() for k,v in pairs(eg) do if rawget(G,k)==nil then rawset(G,k,v) end end end)\n"
         "end\n"
         "end)\n"
         // Named fast-path for common executor APIs scripts reach for directly
         // (harmless even when the __index fallback would also catch them).
         "pcall(function() if setclipboard then G.setclipboard=setclipboard end end)\n"
         "pcall(function() if toclipboard then G.toclipboard=toclipboard G.setclipboard=G.setclipboard or toclipboard end end)\n"
         "pcall(function() if fireproximityprompt then G.fireproximityprompt=fireproximityprompt end end)\n"
         "pcall(function() if gethui then G.gethui=gethui end end)\n"
         "pcall(function() if setfpscap then G.setfpscap=setfpscap end end)\n"
         "pcall(function() if getgenv then G.getgenv=getgenv end end)\n"
         "pcall(function() if getrenv then G.getrenv=getrenv end end)\n"
         "pcall(function() if identifyexecutor then G.identifyexecutor=identifyexecutor end end)\n"
         "G._G=G G._ENV=G\n"
         // __index fallback: this is the real guarantee. getgenv() is often a
         // separate script-shared scratch table, NOT a proxy to the executor's
         // built-in API set, so it must never be the only (or last, clobbering)
         // source -- try getfenv(0) first (the actual calling environment,
         // most likely to expose executor globals), then _G, then getgenv(),
         // querying each by direct index (which, unlike pairs(), does trigger
         // any metatable/__index chain the executor itself uses).
         "local RG1,RG2,RG3\n"
         "pcall(function() if getfenv then local e=getfenv(0) if type(e)==\"table\" then RG1=e end end end)\n"
         "if type(_G)==\"table\" then RG2=_G end\n"
         "pcall(function() if getgenv then local e=getgenv() if type(e)==\"table\" then RG3=e end end end)\n"
         "return setmetatable({},{__index=function(_,k)\n"
         "local v=rawget(G,k) if v~=nil then return v end\n"
         "if RG1 then local ok,r=pcall(function() return RG1[k] end) if ok and r~=nil then return r end end\n"
         "if RG2 then local ok,r=pcall(function() return RG2[k] end) if ok and r~=nil then return r end end\n"
         "if RG3 then local ok,r=pcall(function() return RG3[k] end) if ok and r~=nil then return r end end\n"
         "return nil end,\n"
         "__newindex=function(_,k,v) rawset(G,k,v) pcall(function() if RG1 then RG1[k]=v end end) end})\nend\n";

    // Small field names are common in callbacks. Use one string.char call,
    // with no scratch table for up to four bytes. Longer strings use the
    // same byte transform and avoid large variable argument lists.
    o << "local band,bxor,shift=bit32.band,bit32.bxor,bit32.rshift\n"
         "local char,concat,unpackBytes=string.char,table.concat,table.unpack\n"
         "local function " << nOpen << R"luau((cell,bs)
local bb=cell.b
local n,high=#bb,shift(bs,8)
if n==0 then return "" end
if n<=4 then
    local a=band(bxor(bb[1],bs,high+91),255)
    if n==1 then return char(a) end
    local b=band(bxor(bb[2],bs+13,high+128),255)
    if n==2 then return char(a,b) end
    local c=band(bxor(bb[3],bs+26,high+165),255)
    if n==3 then return char(a,b,c) end
    return char(a,b,c,band(bxor(bb[4],bs+39,high+202),255))
end
local bytes=table.create(n)
for j=1,n do
    local byte=band(bxor(bb[j],bs+(j-1)*13,high+(j-1)*37+91),255)
    bytes[j]=if n<=64 then byte else char(byte)
end
if n<=64 then return char(unpackBytes(bytes,1,n)) end
return concat(bytes)
end
)luau";

    // Do not replace sealed entries in the prototype. Reuse only short strings
    // in the active call, with a fixed bound even for large constant pools.
    o << "local " << nKn << "={__index=function(t,idx)\n"
         "local cell=t.pool[idx]\n"
         "if type(cell)~=\"table\" then return cell end\n"
         "local v=" << nOpen << "(cell,t.bs)\n"
         "if t.n<64 and #v<=64 then t[idx]=v t.n+=1 end\n"
         "return v\n"
         "end}\n";

    // Open reference captures read the live slot. A register write therefore
    // needs neither a helper call nor a search for a matching captured value.
    // On CLOSEUPVALS detach the cell before Luau reuses that slot.
    o << R"luau(local function uvget(box)
    if box.frame then return box.frame[box.slot] end
    return box.value
end
local function uvset(box,v)
    if box.frame then box.frame[box.slot]=v else box.value=v end
end
local function closeRefs(boxes,first)
    for slot,box in boxes do
        if slot>=first then
            box.value=box.frame[slot]
            box.frame=nil
            boxes[slot]=nil
        end
    end
end
local CSNew,NSNew
pcall(function() CSNew=ColorSequence.new end)
pcall(function() NSNew=NumberSequence.new end)
local function okp(t,kind)
    local o={}
    for i=1,64 do
        local v=rawget(t,i)
        if v==nil then break end
        if typeof(v)==kind then o[#o+1]=v end
    end
    return #o>0 and o or t
end
local create,pack,unpackRange,move=table.create,table.pack,table.unpack,table.move
local freeze=table.freeze
local remaining=if freeze then 4096 else 0
local maxCached=1024
)luau";

    // Cache numeric operands for repeatedly visited prototypes only.
    // No arguments, live closures, resolved globals or strings are retained.
    o << "local joins={";
    for (size_t i = 0; i < numPairs; ++i)
        o << "[" << int(pairs[i].first) * 256 + int(pairs[i].second) << "]=" << 256 + i << ",";
    o << "}\n";
    o << R"luau(local function operands(proto,inv)
    if proto.ops then return proto.ops end
    local code=proto.c
    local size=#code
    if size>remaining or size>maxCached then return nil end
    local ids,a,b,c,d=create(size),create(size),create(size),create(size),create(size)
    for i=1,size do
        local word=code[i]
        local hi=word//65536
        ids[i]=word%256
        a[i]=word//256%256+1
        b[i]=hi%256+1
        c[i]=hi//256+1
        d[i]=if hi>=32768 then hi-65536 else hi
    end
    for i=1,size-1 do
        if c[i]~=256 then
            local combined=joins[inv[ids[i]]*256+inv[ids[i+1]]]
            if combined then ids[i]=combined end
        end
    end
    remaining-=size
    proto.ops=freeze({freeze(ids),freeze(a),freeze(b),freeze(c),freeze(d)})
    return proto.ops
end
)luau";

    // Only open-ended CALL and VARARG produce a dynamic stack top. Fixed
    // instructions have explicit counts, including zero results. Never infer
    // the number of arguments or returns from a table with possible nil holes.
    // Build a closure once instead of adding a forwarding frame to every
    // call. Registers, varargs and short string caches are still call-local.
    o << "local function " << nX << "(P,inv,E,proto,ups)\n"
      << R"luau(return function(...)
local code,K,bs,nparam=proto.c,proto.k,proto.bs,proto.a
local reg=create(proto.ms)
local top=nparam
local varargs,boxes
local refs=ups.refs
if proto.va then
    varargs=pack(...)
    if nparam>0 then move(varargs,1,nparam,1,reg) end
elseif nparam==1 then reg[1]=...
elseif nparam==2 then reg[1],reg[2]=...
elseif nparam==3 then reg[1],reg[2],reg[3]=...
elseif nparam>3 then move({...},1,nparam,1,reg) end
local keys=if proto.strings then setmetatable({pool=K,bs=bs,n=0},)luau" << nKn << R"luau() else K
local pc,last,steps,tickchk=1,#code,0,16384
local ids,aa,bb,cc,dd
local ops=proto.ops
if ops then
    ids,aa,bb,cc,dd=ops[1],ops[2],ops[3],ops[4],ops[5]
elseif last<=remaining and last<=maxCached then
    proto.runs+=1
    tickchk=if proto.runs>=8 then 1 else 256+last*2
end
while pc<=last do
    steps+=1
)luau";
    if (watchdog)
        o << "    if steps>50000000 then return end\n";
    o << R"luau(    if steps==tickchk then
        if tickchk<16384 then
            tickchk=16384
            local cache=operands(proto,inv)
            if cache then ids,aa,bb,cc,dd=cache[1],cache[2],cache[3],cache[4],cache[5] end
        else
            tickchk+=16384
            local si,sv=proto.si,proto.sv
            for i=1,#si do if code[si[i]]~=sv[i] then return end end
        end
    end
    local op,Ra,Rb,Rc,D
    if ids then
        op,Ra,Rb,Rc,D=inv[ids[pc]],aa[pc],bb[pc],cc[pc],dd[pc]
    else
        local inst=code[pc]
        op=inv[inst%256]
        Ra=inst//256%256+1
        D=inst//65536
        Rb=D%256+1
        Rc=D//256+1
        if D>=32768 then D-=65536 end
    end
    pc+=1
)luau";

    // D is signed. Constant pool indices fit in its positive range.
    // pc denotes the first AUX word or the following instruction.
    std::array<std::ostringstream, normalCount + numPairs> handlers;
    auto branch = [&](Op opcode) -> std::ostream& {
        return handlers[size_t(opcode)];
    };
    const char* field = "if Rc==256 then Rc=code[pc]-2147483647 pc+=1 end ";

    branch(Op::MOVE) << "reg[Ra]=reg[Rb]\n";
    branch(Op::ADD) << "reg[Ra]=reg[Rb]+reg[Rc]\n";
    branch(Op::ADDK) << "reg[Ra]=reg[Rb]+K[Rc]\n";
    branch(Op::FORLOOP) << R"luau(
        local limit,step=reg[Ra],reg[Ra+1]
        local idx=reg[Ra+2]+step
        reg[Ra+2]=idx
        if (if step>0 then idx<=limit else idx>=limit) then
            pc+=D
        end
)luau";
    branch(Op::GETUPVAL) << "local box=refs and refs[Rb] if box then reg[Ra]=uvget(box) else reg[Ra]=ups[Rb] end\n";
    branch(Op::LOADN) << "reg[Ra]=D\n";
    branch(Op::LOADK) << "reg[Ra]=keys[D+1]\n";
    branch(Op::GETTABLE) << "reg[Ra]=reg[Rb][reg[Rc]]\n";
    branch(Op::SETTABLE) << "reg[Rb][reg[Rc]]=reg[Ra]\n";
    branch(Op::GETTABLEKS) << field << "reg[Ra]=reg[Rb][keys[Rc]]\n";
    branch(Op::SETTABLEKS) << field << "reg[Rb][keys[Rc]]=reg[Ra]\n";
    branch(Op::NAMECALL) << field << "local obj=reg[Rb] reg[Ra+1]=obj reg[Ra]=obj[keys[Rc]]\n";
    branch(Op::GETIMPORT) << "reg[Ra]=E[keys[Rb]][keys[Rc]]\n";
    branch(Op::SUPER_GETK) << "reg[Ra]=E[keys[D+1]]\n";

    // Common fixed arities need no temporary result table. Keep the general
    // path for variable arities, including calls ending in one or more nils.
    branch(Op::CALL) << R"luau(
        local fn=reg[Ra]
        local narg=if Rb==1 then top-Ra else Rb-2
        local first=reg[Ra+1]
        local ret
        if narg>=1 and (fn==CSNew or fn==NSNew) and type(fn)=="function" and type(first)=="table" then
            first=okp(first,if fn==CSNew then "ColorSequenceKeypoint" else "NumberSequenceKeypoint")
            ret=pack(fn(first,unpackRange(reg,Ra+2,Ra+narg)))
        elseif Rc==3 then
            if narg==1 then reg[Ra]=fn(first)
            elseif narg==2 then reg[Ra]=fn(first,reg[Ra+2])
            elseif narg==0 then reg[Ra]=fn()
            elseif narg==3 then reg[Ra]=fn(first,reg[Ra+2],reg[Ra+3])
            else reg[Ra]=fn(unpackRange(reg,Ra+1,Ra+narg)) end
            continue
        elseif Rc==2 then
            if narg==1 then fn(first)
            elseif narg==2 then fn(first,reg[Ra+2])
            elseif narg==0 then fn()
            else fn(unpackRange(reg,Ra+1,Ra+narg)) end
            continue
        elseif Rc==4 then
            reg[Ra],reg[Ra+1]=fn(unpackRange(reg,Ra+1,Ra+narg))
            continue
        else
            ret=pack(fn(unpackRange(reg,Ra+1,Ra+narg)))
        end
        local n=if Rc==1 then ret.n else Rc-2
        move(ret,1,n,Ra,reg)
        if Rc==1 then top=Ra+n-1 end
)luau";
    branch(Op::RETURN) << R"luau(
        if boxes then closeRefs(boxes,1) end
        if Rb==3 then return reg[Ra] end
        if Rb==2 then return end
        if Rb==4 then return reg[Ra],reg[Ra+1] end
        return unpackRange(reg,Ra,if Rb==1 then top else Ra+Rb-3)
)luau";
    branch(Op::MULK) << "reg[Ra]=reg[Rb]*K[Rc]\n";
    branch(Op::MODK) << "reg[Ra]=reg[Rb]%K[Rc]\n";
    branch(Op::SUBK) << "reg[Ra]=reg[Rb]-K[Rc]\n";
    branch(Op::JMP) << "pc+=D\n";
    for (Op op : {Op::JEQK, Op::JNEK}) {
        branch(op) << "local aux=code[pc] local value\n"
            "        if aux>=2147483648 then value=keys[aux-2147483647]\n"
            "        elseif aux~=0 then value=aux==2 end\n"
            "        if reg[Ra]" << (op == Op::JEQK ? "==" : "~=")
            << "value then pc+=D else pc+=1 end\n";
    }
    branch(Op::LOADNIL) << "reg[Ra]=nil\n";
    branch(Op::LOADBOOL) << "reg[Ra]=Rb~=1\n";
    branch(Op::SUB) << "reg[Ra]=reg[Rb]-reg[Rc]\n";
    branch(Op::MUL) << "reg[Ra]=reg[Rb]*reg[Rc]\n";
    branch(Op::DIV) << "reg[Ra]=reg[Rb]/reg[Rc]\n";
    branch(Op::MOD) << "reg[Ra]=reg[Rb]%reg[Rc]\n";
    branch(Op::POW) << "reg[Ra]=reg[Rb]^reg[Rc]\n";
    branch(Op::IDIV) << "reg[Ra]=reg[Rb]//reg[Rc]\n";
    branch(Op::DIVK) << "reg[Ra]=reg[Rb]/K[Rc]\n";
    branch(Op::POWK) << "reg[Ra]=reg[Rb]^K[Rc]\n";
    branch(Op::IDIVK) << "reg[Ra]=reg[Rb]//K[Rc]\n";
    branch(Op::SUBRK) << "reg[Ra]=K[Rb]-reg[Rc]\n";
    branch(Op::DIVRK) << "reg[Ra]=K[Rb]/reg[Rc]\n";
    branch(Op::UNM) << "reg[Ra]=-reg[Rb]\n";
    branch(Op::NOT) << "reg[Ra]=not reg[Rb]\n";
    branch(Op::LEN) << "reg[Ra]=#reg[Rb]\n";
    // String allocation may run the collector. Drop a dead destination
    // before allocating, unless a captured variable or an input aliases it.
    branch(Op::CONCAT) << R"luau(
        if (Ra<Rb or Ra>Rc) and (not boxes or not boxes[Ra]) then reg[Ra]=nil end
        if Rc==Rb+1 then reg[Ra]=reg[Rb]..reg[Rc] continue end
        local v=reg[Rc]
        for i=Rc-1,Rb,-1 do v=reg[i]..v end
        reg[Ra]=v
)luau";
    branch(Op::JMPIF) << "if reg[Ra] then pc+=D end\n";
    branch(Op::JMPIFNOT) << "if not reg[Ra] then pc+=D end\n";
    branch(Op::JMPX) << "pc+=(code[pc-1]//256+8388608)%16777216-8388608\n";
    branch(Op::EQ) << "pc=if (reg[Ra]==reg[Rb])==(Rc==1) then code[pc] else pc+1\n";
    branch(Op::LT) << "pc=if (reg[Ra]<reg[Rb])==(Rc==1) then code[pc] else pc+1\n";
    branch(Op::LE) << "pc=if (reg[Ra]<=reg[Rb])==(Rc==1) then code[pc] else pc+1\n";
    branch(Op::GETGLOBAL) << "reg[Ra]=E[keys[D+1]]\n";
    branch(Op::SETGLOBAL) << "E[keys[D+1]]=reg[Ra]\n";
    branch(Op::NEWTABLE) << "reg[Ra]={}\n";
    branch(Op::INITFIELD) << "local pair=code[pc] pc+=1 reg[Ra][keys[pair%65536+1]]=keys[pair//65536+1]\n";
    branch(Op::GETTABLEN) << "reg[Ra]=reg[Rb][Rc]\n";
    branch(Op::SETTABLEN) << "reg[Rb][Rc]=reg[Ra]\n";
    branch(Op::SETUPVAL) << "local box=refs and refs[Rb] if box then uvset(box,reg[Ra]) else ups[Rb]=reg[Ra] end\n";
    branch(Op::AND) << "reg[Ra]=reg[Rb] and reg[Rc]\n";
    branch(Op::OR) << "reg[Ra]=reg[Rb] or reg[Rc]\n";
    branch(Op::ANDK) << "reg[Ra]=reg[Rb] and keys[Rc]\n";
    branch(Op::ORK) << "reg[Ra]=reg[Rb] or keys[Rc]\n";
    branch(Op::SETLIST) << R"luau(
        local start=code[pc] pc+=1
        local finish=if Rc==1 then top else Rb+Rc-3
        move(reg,Rb,finish,start,reg[Ra])
)luau";
    branch(Op::VARARG) << R"luau(
        local n=if Rb==1 then math.max(0,varargs.n-nparam) else Rb-2
        move(varargs,nparam+1,nparam+n,Ra,reg)
        if Rb==1 then top=Ra+n-1 end
)luau";
    branch(Op::FORPREP) << R"luau(
        local limit,step,idx=tonumber(reg[Ra]),tonumber(reg[Ra+1]),tonumber(reg[Ra+2])
        if not (limit and step and idx) then error("invalid numeric for loop") end
        reg[Ra],reg[Ra+1],reg[Ra+2]=limit,step,idx
        if not (if step>0 then idx<=limit else idx>=limit) then pc+=D end
)luau";
    branch(Op::FORGPREP) << R"luau(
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
        pc+=D
)luau";
    branch(Op::FORGLOOP) << R"luau(
        local gen,state,idx=reg[Ra],reg[Ra+1],reg[Ra+2]
        local n=code[pc]
        if n==2 then reg[Ra+3],reg[Ra+4]=gen(state,idx)
        elseif n==1 then reg[Ra+3]=gen(state,idx)
        else move(pack(gen(state,idx)),1,n,Ra+3,reg) end
        local nextIndex=reg[Ra+3]
        if nextIndex~=nil then reg[Ra+2]=nextIndex pc+=D else pc+=1 end
)luau";
    branch(Op::CLOSEUPVALS) << "if boxes then closeRefs(boxes,Ra) end\n";
    // Install the closure before capturing its own register for recursion.
    branch(Op::CLOSURE) << R"luau(
        local child=P[proto.ch[code[pc]+1]+1] pc+=1
        local stored={}
        reg[Ra]=)luau" << nX << R"luau((P,inv,E,child,stored)
        local ui=1
        while pc<=last do
            local ni=code[pc]
            if inv[ni%256]~=)luau" << int(Op::CAPTURE) << R"luau( then break end
            pc+=1
            local ca,slot=ni//256%256,ni//65536%256+1
            local ref
            if ca==2 then
                ref=refs and refs[slot]
                stored[ui]=ups[slot]
            elseif ca==1 then
                boxes=boxes or {}
                local box=boxes[slot]
                if not box then
                    box={frame=reg,slot=slot}
                    boxes[slot]=box
                end
                ref=box
            else stored[ui]=reg[slot] end
            if ref then
                stored.refs=stored.refs or {}
                stored.refs[ui]=ref
            end
            ui+=1
        end
)luau";
    branch(Op::CAPTURE) << "continue\n";
    branch(Op::EQK) << "if (reg[Ra]==reg[Rb])==(Rc~=1) then pc+=1 end\n";
    branch(Op::JUNK) << "continue\n";
    branch(Op::SUPER_CALLK) << "local ret=reg[Ra](reg[Rb]) if Rc~=1 then reg[Ra]=ret end\n";
    // Stop between the two instructions at periodic integrity checks or
    // the watchdog limit. The regular dispatch then handles the next word.
    for (size_t i = 0; i < numPairs; ++i) {
        auto& out = handlers[normalCount + i];
        const auto& pair = pairs[i];
        out << handlers[size_t(pair.first)].str();
        out << "if steps+1==tickchk";
        if (watchdog) out << " or steps==50000000";
        out << " then continue end steps+=1 ";
        const auto& body = handlers[size_t(pair.second)].str();
        if (body.find("Ra") != std::string::npos) out << "Ra=aa[pc] ";
        if (body.find("Rb") != std::string::npos) out << "Rb=bb[pc] ";
        if (body.find("Rc") != std::string::npos) out << "Rc=cc[pc] ";
        if (body.find("D") != std::string::npos) out << "D=dd[pc] ";
        out << "pc+=1 " << body;
    }
    // Bound the length of the comparison chain for less common operations.
    // This tree is generated once in C++; there is no Luau handler allocation.
    auto dispatch = [&](auto&& self, size_t first, size_t last) -> void {
        if (last - first > 5) {
            size_t mid = (first + last) / 2;
            o << "if op<" << mid << " then\n";
            self(self, first, mid);
            o << "else\n";
            self(self, mid, last);
            o << "end\n";
            return;
        }
        for (size_t i = first; i < last; ++i)
            o << (i == first ? "if" : "elseif") << " op==" << i << " then " << handlers[i].str();
        o << "else return end\n";
    };
    dispatch(dispatch, 0, handlers.size());
    o << "end\nend\nend\n";

    o << "local function " << nMain << "()\n"
         "local e=" << nJoin << "()\n"
         "local t=" << nDec << "(e) e=nil\n"
         "if type(t)~=\"table\" then return end\n"
         "local P,mainId,inv=" << nParse << "(t) t=nil\n"
         "if type(P)~=\"table\" then return end\n"
         "local E=" << nEnv << "()\n"
         "return " << nX << "(P,inv,E,P[mainId+1],{})()\n"
         "end\n";

    if (heads == 2)
        o << "return (function() return " << nMain << "() end)()\n";
    else
        o << "return " << nMain << "()\n";

    // Keep per-build substitutions limited to the VM's private identifiers.
    static const char* kRenameTokens[] = {
        "reg", "uvget", "uvset", "closeRefs", "varargs", "tickchk",
        "refs", "boxes", "stored", "nparam",
    };
    std::string src = o.str();
    for (const char* tok : kRenameTokens) {
        std::string newName = hid(0x5000u + uint32_t(std::hash<std::string>{}(tok) & 0xFFFu));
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