-- Keys here are observable even when all direct reads look static.
local function getRecord()
    return {PublicRecord = "visible"}
end
local function consumer(t)
    return t.Mixed
end
local read = consumer
local localRecord = {Mixed = 25}
assert(read(localRecord) == consumer({Mixed = 25}))
local function direct(arg)
    return arg.Mixed
end
assert(direct(localRecord) == 25 and direct({Mixed=17}) == 17)
local rec = getRecord()
local alias = rec
local key = string.reverse("droceRcilbuP")
assert(alias[key] == "visible" and next(rec) == "PublicRecord")
local function getState()
    local counter = {Count = 7}
    return counter
end
assert(rawget(getState(), "Count") == 7)
local function twice(f) return f(),f() end
local r,s = twice(getRecord)
assert(r.PublicRecord == "visible" and next(s) == "PublicRecord")
local object = {X = 2}
function object:apply(n)
    return self.X * n
end
assert(object:apply(4) == 8)
local mt = {__index = {Y=8}}
local item = {X=12}
setmetatable(item,mt)
assert(item.Y == 8 and item.X == 12)
local pair = {A = 7, B = 5}
local total = 0
for k, v in pairs(pair) do
    assert(k == "A" or k == "B")
    total += v
end
-- One observable use of a child prevents folding all reads of that child.
local style = {Nested = {Display = "text", Ticks = 1}, Outer = {Color = "blue"}}
local function getText() return style.Nested.Display end
local child = style.Nested
assert(getText() == "text")
child.Display = "changed"
assert(getText() == "changed" and rawget(child, "Ticks") == 1)
assert(style.Outer[string.reverse("roloC")] == "blue")
local mutableTree = {Left = {Right = {Amount = 3}}}
local function amount() return mutableTree.Left.Right.Amount end
assert(amount() == 3)
mutableTree.Left["Right"].Amount += 4
assert(amount() == 7)
mutableTree.Left.Right = {Amount = 9}
assert(amount() == 9)
local count = 0
local function effect()
    count += 1
    return count
end
local t = {unused = effect(), same = 5, same = effect(), ["A\000B"] = false}
assert(t.same == 2 and t["A\000B"] == false)
local replace = {Before=7}
replace = {Before=9}
assert(replace.Before == 9)
local mutable = {X = 4}
local function get() return mutable.X end
mutable.X = 8
assert(get() == 8)
local mixed = {5, key = 94}
assert(#mixed == 1 and mixed.key == 94)
local function formula(value) return value + value end
assert(formula(effect()) == 6 and count == 3)
local function retain(x) return x * x end
local callback = retain
assert(callback(5) == 25 and retain(2) == 4)
local shadow = {mode = 1}
do
    local shadow = {mode = 2}
    assert(shadow.mode == 2)
end
assert(shadow.mode == 1)
return total, count, alias[key], object:apply(2), rec.PublicRecord
