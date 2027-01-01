-- This file also drives the fixed-seed disclosure checks in differential.cpp.
local settings = {
    InternalRate = 13,
    InternalPanel = {
        InternalColors = {InternalAccent = 42, InternalLabel = "removed nested value"},
        InternalScale = 3,
    },
    DiscardedSection = {InternalNote = "removed private value"},
}
local theme = settings
local function readScale()
    return theme["InternalPanel"].InternalScale
end
assert(settings.InternalPanel.InternalColors["InternalAccent"] == 42 and readScale() == 3)
local calls = 0
local function touch()
    calls += 1
    return 123
end
local function make(value)
    return {
        InternalValue = value,
        ["InternalLimit"] = 12,
        InternalSideEffect = touch(),
        InternalUnused = "removed report value",
    }
end
local function change(arg)
    local alias = arg
    alias.InternalValue += settings["InternalRate"]
    return function()
        return arg.InternalValue, alias["InternalLimit"]
    end
end
local first, second = 1, 9
local a = make(first)
local b = make(second)
local read = change(a)
local other = change(b)
a["InternalValue"] += 2
local x, y = read()
assert(x == 16 and y == 12 and other() == 22 and calls == 2)
local function unused()
    return "removed function value"
end
local function fee(n)
    return (n * 331 + 1231) % 7993
end
return fee(6), x, y, calls, other()
