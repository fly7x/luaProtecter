-- FLYX Protection Test
local config = {
    StartingScore = 31,
    Threshold = 12,
    PrivateMarker = "FLYX_TEST_839271",
    UnusedSecret = "HIDDEN_DATA_582913"
}

local function createCalculator(initialScore)
    local score = initialScore
    local streak = 0

    return function(points)
        if points >= config.Threshold then
            streak += 1
        else
            streak = 0
        end

        score += points * (streak + 1)

        return score, streak
    end
end

local function calculate(values)
    local update = createCalculator(config.StartingScore)
    local history = {}
    local finalScore = 0

    for i, value in ipairs(values) do
        local score, streak = update(value)

        history[i] = {
            Score = score,
            Combo = streak
        }

        finalScore = score
    end

    return finalScore, history
end

local function verify(number)
    return ((number * 37 + 19483) % 100000)
end

local first = {7, 14, 6, 21, 9, 12}
local second = {12, 12, 5, 18}

local resultA, historyA = calculate(first)
local resultB, historyB = calculate(second)

print("========== RESULTS ==========")
print("Score A:", resultA)
print("Score B:", resultB)
print("Verification A:", verify(resultA))
print("Verification B:", verify(resultB))

for index, entry in ipairs(historyA) do
    print(string.format(
        "Round %d | Score %d | Combo %d",
        index,
        entry.Score,
        entry.Combo
    ))
end

if resultA == 147 and resultB == 132 then
    print("ALL TESTS PASSED")
else
    error("Calculation mismatch")
end
