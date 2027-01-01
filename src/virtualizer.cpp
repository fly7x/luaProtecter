#include "virtualizer.hpp"
#include "program.hpp"
#include "verification.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iomanip>
#include <stdexcept>
#include <unordered_set>
#include <sstream>
#include <vector>

namespace Protect {

namespace {
// These pairs use the existing instruction bodies. The first must always
// fall through with no AUX word. The cache skips extended field accesses.
// Pairing is confined to basic blocks verified at load time.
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
constexpr size_t cacheLimit = 1024;
constexpr size_t normalCount = size_t(Op::COUNT);
constexpr size_t numPairs = sizeof(pairs) / sizeof(pairs[0]);

// Mode 2 stores the exact byte count inside the checked data. Only a
// multiple of frameUnit is visible in the generated length check.
constexpr size_t frameUnit = 1024;
constexpr size_t frameSize(size_t n) {
    return (n + sizeof(uint32_t) + frameUnit - 1) / frameUnit * frameUnit;
}

void frameProgram(std::vector<uint8_t>& bytes) {
    const auto length = uint32_t(bytes.size());
    bytes.resize(frameSize(length), 0);
    for (unsigned i = 0; i < 4; ++i)
        bytes[bytes.size() - 4 + i] = uint8_t(length >> (8 * i));
}

std::string hexWord(uint32_t word) {
    char text[9];
    std::snprintf(text, sizeof(text), "%08x", word);
    return text;
}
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
                                               const Options& options, const ProgramUsage* profile) const {
    // A specialized handler set, verifier and pair table disclose which
    // operations the application uses. Only compact Mode 1 specializes.
    const bool full = options.heads > 1;
    const ProgramUsage* usage = full ? nullptr : profile;
    // Dispatch directly on the same byte values used by the assembler.
    // Neither path needs a second lookup or a normalized instruction cache.
    const OpcodeMap map = makeOpcodeMap(seed_);
    auto opcode = [&](Op op) { return unsigned(map[size_t(op)]); };
    struct Handler { size_t id, index; };
    std::vector<Handler> active;
    for (size_t i = 0; i < normalCount; ++i)
        if (!usage || usage->used[i]) active.push_back({map[i], i});
    if (active.empty()) throw std::runtime_error("empty VM instruction set");
    auto enabledPair = [&](size_t i) {
        return !usage || usage->adjacent[size_t(pairs[i].first)][size_t(pairs[i].second)];
    };
    for (size_t i = 0; i < numPairs; ++i)
        if (enabledPair(i)) active.push_back({256 + i, normalCount + i});
    std::sort(active.begin(), active.end(), [](auto a, auto b) { return a.id < b.id; });

    const auto& rawIn = encryptedBlob.data();
    if (rawIn.size() <= 16 || rawIn.size() - 16 > MAX_PAYLOAD_BYTES)
        throw std::runtime_error("invalid VM envelope size");
    auto header = [&](size_t i) {
        return uint32_t(rawIn[i]) | (uint32_t(rawIn[i+1]) << 8) |
               (uint32_t(rawIn[i+2]) << 16) | (uint32_t(rawIn[i+3]) << 24);
    };
    if (header(0) != FLY_MAGIC || header(4) != 3 || header(8) != seed_ ||
        header(12) != rawIn.size() - 16)
        throw std::runtime_error("invalid VM envelope");
    std::vector<uint8_t> bytes(rawIn.begin() + 16, rawIn.end());
    decryptBlock(bytes, seed_);
    if (full) frameProgram(bytes);
    const uint32_t s = seed_;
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

    const bool watchdog = options.watchdog;
    const uint64_t stop = watchdog ? uint64_t(options.stepLimit) + 1 : 0;
    // Avoid collisions between the private names within a build.
    std::unordered_set<std::string> names;
    auto hid = [&](uint32_t tag) {
        uint32_t h = mix32(s ^ (full ? 0 : sum) ^ tag ^ 0x811C9DC5u);
        std::string name;
        do {
            name = "_" + hexWord(h++);
        } while (!names.emplace(name).second);
        return name;
    };

    const std::string nJoin = hid(40), nParse = hid(42);
    const std::string nEnv = hid(50), nOpen = hid(52), nKn = hid(53);
    const std::string nX = hid(60), nMain = hid(61);
    const auto buildId = hexWord(mix32(s ^ sum ^ 0xF1F0F1F0u));

    std::ostringstream o;

    o << "--[[\n"
         "  ╔══════════════════════════════════════════╗\n"
         "  ║         FŁÝ  ·  FLYX  Protection         ║\n"
         "  ║   Custom VM · verified bytecode · v5.1   ║\n"
         "  ║   Build " << buildId
      << " · do not redistribute   ║\n"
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

    // A single binary string avoids building several large Luau number
    // arrays. In Mode 2 each byte always occupies four source characters.
    o << "local function fault(kind,pc) error(\"FLYX " << buildId
      << " \"..kind..(if pc then \" at word \"..pc else \"\"),0) end\n"
         "if not buffer or not table.freeze then fault(\"Luau buffer and table.freeze required\") end\n"
         "local freeze=table.freeze\n"
         "local maxCached=" << (options.cache == Options::Cache::Off ? 0 : cacheLimit) << "\n"
         "local function " << nJoin << "()\n"
         "local e=buffer.fromstring(\"";
    for (size_t i = 0; i < bytes.size(); ++i) {
        unsigned char value = bytes[i];
        if (i && i % 64 == 0) o << "\\z\n";
        if (!full && value >= 33 && value <= 126 && value != '\\' && value != '"')
            o << char(value);
        else
            o << '\\' << char('0' + value / 100) << char('0' + value / 10 % 10) << char('0' + value % 10);
    }
    o << "\")\n"
         "local n=buffer.len(e)\n"
         "if n~=" << bytes.size() << " or n>" << (full ? frameSize(MAX_PAYLOAD_BYTES) : MAX_PAYLOAD_BYTES)
      << " then fault(\"payload length\") end\n"
         "local a,b=0,0x811C9DC5\n"
         "for i=0,n-1 do\n"
         "local c=buffer.readu8(e,i)\n"
         "a=bit32.bxor(a+c+bit32.lshift(a,3),bit32.rshift(a,5))\n"
         "b=mix32(bit32.bxor(b,c+i*0x01000193))\n"
         "end\n"
         "if a~=0x" << hexWord(sum) << " or b~=0x" << hexWord(sum2) << " then fault(\"payload checksum\") end\n"
         "local st=mix32(bit32.bxor(0x" << hexWord(s) << ",0xA5A5A5A5))\n"
         "for i=0,n-1 do\n"
         "local k=bit32.band(bit32.bxor(st,bit32.rshift(st,8),bit32.rshift(st,16)),255)\n"
         "local c=buffer.readu8(e,i) buffer.writeu8(e,i,bit32.bxor(c,k))\n"
         // Products beyond this range can exceed the 53 bits of a Luau
         // number. Match the C++ 32-bit arithmetic for large programs.
         "local term=if i<3300000 then i*0x9E3779B9 else umul32(i,0x9E3779B9)\n"
         "st=mix32(st+c+term+17)\n"
         "end return e end\n";

    emitVerifier(o, map, usage);
    o << "local function " << nParse << "(t)\n"
         "local size,p=buffer.len(t),0\n";
    if (full) {
        // The literal size and both checksums were already checked. Reject
        // surplus frames, nonzero padding and out-of-bounds inner lengths.
        o << "local last=size-4\n"
             "size=buffer.readu32(t,last)\n"
             "if size<1 or size>" << MAX_PAYLOAD_BYTES << " or size>last or last-size>=" << frameUnit
          << " then fault(\"frame length\") end\n"
             "for i=size,last-1 do if buffer.readu8(t,i)~=0 then fault(\"frame padding\") end end\n";
    }
    o << R"luau(local function need(n)
    if n>size-p then fault("truncated payload") end
end
local function u8()
    need(1)
    local v=buffer.readu8(t,p)
    p+=1
    return v
end
local function u32()
    need(4)
    local v=buffer.readu32(t,p)
    p+=4
    return v
end
)luau"
         "if u32()~=" << FLY_MAGIC << " then fault(\"format\") end\n"
         "local bseed=u32()\n"
         "if bseed~=0x" << hexWord(s) << " then fault(\"build mismatch\") end\n"
         "if u8()~=" << int(VM_VERSION) << " then fault(\"unsupported version\") end\n"
         "local nproto,mainId=u32(),u32()\n"
         "if nproto<1 or nproto>" << MAX_PROTOS << " or mainId~=nproto-1 then fault(\"prototype header\") end\n"
         "local words,constants,stringsLeft=" << MAX_TOTAL_WORDS << "," << MAX_TOTAL_CONSTANTS << "," << MAX_TOTAL_STRING_BYTES << "\n"
         "local P,parents=table.create(nproto),{}\n"
         "local r=bit32.band(bit32.rshift(bseed,3),7)+1\n"
         "need(nproto*20)\n"
         "for pi=1,nproto do\n"
         "local ms,np,nu,iv=u8(),u8(),u8(),u8()\n"
         // Empty closures legitimately need zero registers.
         "if np>ms or iv>1 or (pi==nproto and nu~=0) then fault(\"frame header\") end\n"
         "local ncode=u32()\n"
         "if ncode<1 or ncode>" << MAX_WORDS << " or ncode>words then fault(\"instruction limit\") end\n"
         "words-=ncode need(4*ncode+8)\n"
         "local code=table.create(ncode)\n"
         "for i=1,ncode do\n"
         "local w=buffer.readu32(t,p) p+=4\n"
         "w=bit32.bor(bit32.rshift(w,r),bit32.lshift(w,32-r))\n"
         "local k=bit32.bxor(bseed,(i-1)*0x9E3779B9)\n"
         "k=bit32.bxor(k,bit32.lshift(k,13))\n"
         "k=bit32.bxor(k,bit32.rshift(k,17))\n"
         "k=bit32.bxor(k,bit32.lshift(k,5))\n"
         "code[i]=bit32.bxor(w,k)\n"
         "end\n"
         "local nk=u32()\n"
         "if nk>" << MAX_CONSTANTS << " or nk>constants then fault(\"constant limit\") end\n"
         "constants-=nk need(nk+4)\n"
         "local K=table.create(nk) local strings=false\n"
         "for i=1,nk do\n"
         "local ty=u8()\n"
         "if ty==0 then K[i]=nil\n"
         "elseif ty==1 then local v=u8() if v>1 then fault(\"invalid boolean\") end K[i]=v==1\n"
         "elseif ty==2 then need(8) K[i]=buffer.readf64(t,p) p+=8\n"
         "elseif ty==3 then\n"
         "local len=u32()\n"
         "if len>" << MAX_STRING_BYTES << " or len>stringsLeft then fault(\"string limit\") end\n"
         "stringsLeft-=len need(len) K[i]=buffer.readstring(t,p,len) p+=len strings=true\n"
         "else fault(\"constant tag\") end end\n"
      << R"luau(local nc=u32()
if nc>=pi then fault("child count") end
need(4*nc)
local ch=table.create(nc)
for i=1,nc do
    local child=u32()
    if child>=pi-1 or parents[child] then fault("child reference") end
    parents[child]=true
    ch[i]=child
end
local fn={a=np,nu=nu,c=freeze(code),state={runs=0},k=freeze(K),ch=freeze(ch),
    va=iv==1,ms=ms,bs=bseed,nk=nk,strings=strings}
verify(P,fn)
P[pi]=freeze(fn)
end
for i=0,nproto-2 do if not parents[i] then fault("orphan prototype") end end
if p~=size then fault("trailing data") end
return freeze(P),mainId
end
)luau";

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
         "local char,unpackBytes,at=string.char,table.unpack,string.byte\n"
         "local function " << nOpen << R"luau((bb,bs)
local n,high=#bb,shift(bs,8)
if n==0 then return "" end
if n<=4 then
    local x,y,z,w=at(bb,1,n)
    local a=band(bxor(x,bs,high+91),255)
    if n==1 then return char(a) end
    local b=band(bxor(y,bs+13,high+128),255)
    if n==2 then return char(a,b) end
    local c=band(bxor(z,bs+26,high+165),255)
    if n==3 then return char(a,b,c) end
    return char(a,b,c,band(bxor(w,bs+39,high+202),255))
end
if n<=64 then
    local bytes=table.create(n)
    for j=0,n-1 do
        bytes[j+1]=band(bxor(at(bb,j+1),bs+j*13,high+j*37+91),255)
    end
    return char(unpackBytes(bytes,1,n))
end
local bytes=buffer.fromstring(bb)
for j=0,n-1 do
    buffer.writeu8(bytes,j,bxor(buffer.readu8(bytes,j),bs+j*13,high+j*37+91))
end
return buffer.tostring(bytes)
end
)luau";

    // Do not replace sealed entries in the prototype. Reuse only short strings
    // in the active call, with a fixed bound even for large constant pools.
    o << "local " << nKn << "={__index=function(t,idx)\n"
         "local cell=t.pool[idx]\n"
         "if type(cell)~=\"string\" then return cell end\n"
         "local v=" << nOpen << "(cell,t.bs)\n"
         "if t.n<64 and #v<=64 then t[idx]=v t.n+=1 end\n"
         "return v\n"
         "end}\n";

    // Open reference captures read the live slot. A register write therefore
    // needs neither a helper call nor a search for a matching captured value.
    // On CLOSEUPVALS detach the cell before Luau reuses that slot.
    const auto runtimeStart = size_t(o.tellp());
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
local remaining=4096
)luau";

    // Full verification and frozen code replace the old periodic comparison
    // of a handful of words. Cache numeric operands for hot prototypes only.
    // No arguments, live closures, resolved globals or strings are retained.
    o << "local joins={";
    for (size_t i = 0; i < numPairs; ++i)
        if (enabledPair(i))
            o << "[" << std::setw(5) << opcode(pairs[i].first) * 256 + opcode(pairs[i].second) << "]=" << 256 + i << ",";
    o << "}\n";
    o << R"luau(local function operands(proto)
    if proto.state.ops then return proto.state.ops end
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
        if at(proto.starts,i)~=0 and at(proto.starts,i+1)==1 then
            local combined=joins[ids[i]*256+ids[i+1]]
            if combined then ids[i]=combined end
        end
    end
    remaining-=size
    proto.state.ops=freeze({freeze(ids),freeze(a),freeze(b),freeze(c),freeze(d)})
    return proto.state.ops
end
)luau";

    // Only open-ended CALL and VARARG produce a dynamic stack top. Fixed
    // instructions have explicit counts, including zero results. Never infer
    // the number of arguments or returns from a table with possible nil holes.
    // Build a closure once instead of adding a forwarding frame to every
    // call. Registers, varargs and short string caches are still call-local.
    o << "local function " << nX << "(P,E,proto,ups)\n"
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
local pc,last,steps,tickchk=1,#code,0,)luau" << stop << R"luau(
local ids,aa,bb,cc,dd
local state=proto.state
local ops=state.ops
if ops then
    ids,aa,bb,cc,dd=ops[1],ops[2],ops[3],ops[4],ops[5]
elseif last<=remaining and last<=maxCached then
    state.runs+=1
    tickchk=if state.runs>=)luau" << (options.cache == Options::Cache::Immediate ? 1 : 8)
      << " then 1 else 256+last*2\n";
    // At most 2304 instructions before promotion. A smaller test budget
    // must still stop execution before the promotion point.
    if (watchdog && stop <= 256 + cacheLimit * 2)
        o << "    if tickchk>" << stop << " then tickchk=" << stop << " end\n";
    // Structural verification guarantees a return or a valid branch at the
    // end of every path. Share a single check for promotion and the budget.
    o << R"luau(end
while true do
    steps+=1
    if steps==tickchk then
)luau";
    if (watchdog)
        o << "        if steps==" << stop << " then fault(\"instruction budget\",pc) end\n";
    o << "        tickchk=" << stop << R"luau(
        local cache=operands(proto)
        if cache then ids,aa,bb,cc,dd=cache[1],cache[2],cache[3],cache[4],cache[5] end
    end
    local op,Ra,Rb,Rc,D
    if ids then
        op,Ra,Rb,Rc,D=ids[pc],aa[pc],bb[pc],cc[pc],dd[pc]
    else
        local inst=code[pc]
        op=inst%256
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
    auto branch = [&](Op op) -> std::ostream& {
        return handlers[size_t(op)];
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
        reg[Ra]=)luau" << nX << R"luau((P,E,child,stored)
        for ui=1,child.nu do
            local ni=code[pc]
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
        end
)luau";
    branch(Op::CAPTURE) << "fault(\"misplaced capture\",pc-1)\n";
    branch(Op::EQK) << "if (reg[Ra]==reg[Rb])==(Rc~=1) then pc+=1 end\n";
    branch(Op::JUNK) << "continue\n";
    branch(Op::SUPER_CALLK) << "local ret=reg[Ra](reg[Rb]) if Rc~=1 then reg[Ra]=ret end\n";
    // A pair runs only after cache promotion. Account for its second word
    // separately so a budget violation reports the same PC in both paths.
    for (size_t i = 0; i < numPairs; ++i) {
        if (!enabledPair(i)) continue;
        auto& out = handlers[normalCount + i];
        const auto& pair = pairs[i];
        out << handlers[size_t(pair.first)].str();
        if (watchdog) out << "if steps==" << options.stepLimit << " then fault(\"instruction budget\",pc) end ";
        out << "steps+=1 ";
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
            o << "if op<" << active[mid].id << " then\n";
            self(self, first, mid);
            o << "else\n";
            self(self, mid, last);
            o << "end\n";
            return;
        }
        for (size_t i = first; i < last; ++i)
            o << (i == first ? "if" : "elseif") << " op==" << active[i].id << " then " << handlers[active[i].index].str();
        o << "else fault(\"dispatch\",pc-1) end\n";
    };
    dispatch(dispatch, 0, active.size());
    o << "end\nend\nend\n";

    o << "local function " << nMain << "()\n"
         "local P,mainId=" << nParse << "(" << nJoin << "())\n"
         "local E=" << nEnv << "()\n"
         "return " << nX << "(P,E,P[mainId+1],{})()\n"
         "end\n";

    if (full)
        o << "return (function() return " << nMain << "() end)()\n";
    else
        o << "return " << nMain << "()\n";

    // Keep per-build substitutions limited to the VM's private identifiers.
    static const char* kRenameTokens[] = {
        "reg", "uvget", "uvset", "closeRefs", "varargs", "tickchk",
        "refs", "boxes", "stored", "nparam",
    };
    // Keep binary data out of the identifier pass. Copy the (potentially
    // multi-megabyte) prefix once, irrespective of the number of tokens.
    std::string prefix = o.str();
    std::string src = prefix.substr(runtimeStart);
    prefix.resize(runtimeStart);
    uint32_t tokenId = 0x5000u;
    for (const char* tok : kRenameTokens) {
        std::string newName = hid(tokenId++);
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
    prefix += src;
    return prefix;
}

} // namespace Protect
