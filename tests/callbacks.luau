-- A short callback invoked many times. Only row data is updated.
local rows = {}
for i = 1, 64 do
    rows[i] = {t=i, x=0, y=0, w=i%4+2, dx=i%5, dy=i%11, visible=false}
end

local callbacks = {}
function callbacks.update(row, step)
    local t = (row.t + step) % 500
    row.t = t
    row.x = (row.x + t * row.dx) % 300
    row.y = (row.y + t * row.dy) % 100
    row.visible = row.x < 150 and row.y > 30
    return if row.visible then row.x + row.w else row.y
end

local function updateAll(step)
    local total = 0
    for _, row in rows do total += callbacks.update(row, step) end
    return total
end

local samples = {}
local checksum = 0
for trial = 1, 11 do
    local start = os.clock()
    for step = 1, 16 do checksum += updateAll(step) end
    local elapsed = (os.clock() - start) * 1000
    if trial > 2 then table.insert(samples, elapsed) end
end
table.sort(samples)
assert(checksum == 468377, "Incorrect callback result")
print("checksum", checksum)
print(string.format("01 Short callbacks %.4f ms", samples[5]))
