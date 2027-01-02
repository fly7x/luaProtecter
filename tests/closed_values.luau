-- A private factory shares state between two closures. Only the resulting
-- data crosses into the UI calls. Each invocation must own fresh records.
local function make(first)
    local state = first
    local history = {}
    local function step(n)
        if n < 3 then
            state += 7517
            return false
        end
        state += math.min(7, n) * 3727
        table.insert(history, {Cost = n, Value = state})
        return true
    end
    local function read()
        return state, history
    end
    return step, read
end

local sequence = {2, 5, 8, 3, 1}
local function render(first, name)
    local step, read = make(first)
    for i = 1, #sequence do
        step(sequence[i])
    end
    local value, rows = read()
    print(name, value, #sequence)
    for i, row in ipairs(rows) do
        print(i, row.Cost, row.Value)
    end
    return rows
end

local previous
for i = 1, 3 do
    local now = render(4723, i)
    assert(now ~= previous and now[1].Cost == 5 and now[2].Value == 56964)
    now[1].Cost = 90
    previous = now
end
return render(22591, "B")[1].Cost, #previous
