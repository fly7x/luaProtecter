-- Unprotected LocalScript in StarterPlayerScripts. Open Output before Play.
-- Run once with your original UI, then once with the protected UI.
local run = game:GetService("RunService")
local frame = run.RenderStepped

local function sample(seconds)
    local times, elapsed, slow, stalled = {}, 0, 0, 0
    frame:Wait() -- Drop the frame containing the previous print or wait.
    repeat
        local dt = frame:Wait()
        local ms = dt * 1000
        times[#times + 1] = ms
        elapsed += dt
        if ms > 33 then slow += 1 end
        if ms > 100 then stalled += 1 end
    until elapsed >= seconds
    table.sort(times)
    local n = #times
    local function p(q) return times[math.ceil(q * n)] end
    return string.format(
        "%.1f FPS | p50 %.2f ms | p95 %.2f ms | p99 %.2f ms | worst %.2f ms | >33 ms %d | >100 ms %d | %d frames",
        n / elapsed, p(0.50), p(0.95), p(0.99), times[n], slow, stalled, n)
end

print("Keep the toggle OFF. Measurement starts in 10 seconds.")
task.wait(10)
print("Measuring OFF for 10 seconds. Keep the camera still.")
local off = sample(10)
print("Turn the toggle ON now and leave it on for 15 seconds.")
local change = sample(5)
local active = sample(10)
print("OFF     | " .. off)
print("SWITCH  | " .. change)
print("ON      | " .. active)
