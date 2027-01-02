-- Host for studio_hub.luau in the pinned interpreter. Only mock the
-- services and events that the UI exercises.
local tap, tab
game = {}
function game:GetService(name)
    assert(name == "Players")
    return {LocalPlayer = {WaitForChild = function(_, child)
        assert(child == "PlayerGui")
        return {}
    end}}
end
script = {GetAttribute = function(_, name)
    assert(name == "Tab")
    return tab
end}
UDim2 = {fromOffset = function(x, y) return {x, y} end}
Instance = {new = function(class)
    if class == "TextButton" then
        return {Activated = {Connect = function(_, callback) tap = callback end}}
    end
    assert(class == "TextLabel" or class == "ScreenGui")
    return {}
end}
function testNavigation()
    tap()
    tab = "Missing"
    local ok, reason = pcall(tap)
    local failure = "attempt to index nil with 'Visible'"
    assert(not ok and string.find(reason, failure, 1, true), reason)
    print(failure)
end
