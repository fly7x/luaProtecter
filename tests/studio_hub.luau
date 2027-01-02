-- Standalone LocalScript for StarterPlayerScripts. The navigation button
-- normally opens Settings. Set the Tab attribute to Missing to exercise
-- the failure path for a stale page name.
local player = game:GetService("Players").LocalPlayer
local hub = Instance.new("ScreenGui")
hub.Name = "NavigationTest"
hub.Parent = player:WaitForChild("PlayerGui")
local pages = {}
for _, name in ipairs({"Home", "Settings"}) do
    local page = Instance.new("TextLabel")
    page.Name = name
    page.Text = name
    page.Size = UDim2.fromOffset(260, 120)
    page.Position = UDim2.fromOffset(16, 70)
    page.Visible = name == "Home"
    page.Parent = hub
    pages[name] = page
end
local open = Instance.new("TextButton")
open.Text = "Open tab"
open.Position = UDim2.fromOffset(16, 20)
open.Size = UDim2.fromOffset(260, 40)
open.Parent = hub
open.Activated:Connect(function()
    local name = script:GetAttribute("Tab") or "Settings"
    print("opening", name)
    local page = pages[name]
    if not page.Visible then
        pages.Home.Visible = false
        page.Visible = true
    end
    print("opened", page.Name)
end)
print("ready")
