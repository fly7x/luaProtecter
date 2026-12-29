-- Non-rendering UI update workload. Run unchanged before and after protection.
-- Each timed sample runs four updates back to back, without a scheduler yield.
local rows = {}
for i = 1, 128 do
    rows[i] = {value = i, rate = i%9 + 1, visible = false, label = ""}
end

local function update(step)
    local total = 0
    for i = 1, #rows do
        local row = rows[i]
        local value = (row.value + row.rate * step) % 256
        row.value = value
        local visible = value >= 96 and i%3 ~= 0
        if row.visible ~= visible then
            row.visible = visible
            row.label = if visible then string.format("Row %d", i) else ""
        end
        if visible then total += value + #row.label end
    end
    return total
end

local samples = {}
local checksum = 0
for batch = 1, 10 do
    local start = os.clock()
    for step = 1, 4 do
        checksum += update(step)
    end
    local elapsed = (os.clock() - start) * 1000
    if batch > 1 then table.insert(samples, elapsed) end
end
table.sort(samples)
assert(checksum == 390429, "UI updates produced an incorrect result")
print("checksum", checksum)
print(string.format("01 Four UI updates %.4f ms", samples[5]))
