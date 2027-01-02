-- Synthetic UI fixture with a missing child, missing callback, and a
-- bad argument. No Roblox services or network calls are made.
local panel = {Name = "Options", Visible = false}
function panel:FindFirstChild(name)
    if name == "Switch" then return self end
    return nil
end
local trace = {}
local function toggle(name)
    table.insert(trace, "lookup")
    local row = panel:FindFirstChild(name)
    row.Visible = true
    table.insert(trace, "visible")
    local notify = row.OnChanged
    notify(row)
    table.insert(trace, "sent")
end

local function fails(expected, name)
    local ok, message = pcall(toggle, name)
    assert(not ok and string.find(message, expected, 1, true), message)
    print(expected, table.concat(trace, ","))
    table.clear(trace)
end
fails("attempt to index nil", "Missing")
fails("attempt to call a nil value", "Switch")
panel.OnChanged = function(row) return string.find("Switch", row) end
fails("string expected", "Switch")
panel.OnChanged = function(row) assert(row == panel) end
toggle("Switch")
assert(table.concat(trace, ",") == "lookup,visible,sent")
local token = {}
local ok, message = pcall(function() error(token, 0) end)
assert(not ok and message == token)
return panel.Visible, table.concat(trace, ",")
