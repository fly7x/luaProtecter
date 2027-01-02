-- The profile runner measures elapsed time independently of this script.
local total, hits = 0, 0
for i = 1, 200000 do
    total += i
    if i % 4 == 0 then
        hits += 1
        total -= i % 97
    end
end
assert(total == 19997700057 and hits == 50000)
print("loop", total, hits)
