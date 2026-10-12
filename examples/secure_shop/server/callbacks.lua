-- TEST FIXTURE — hardened counterpart of vulnerable_shop/server/callbacks.lua.
local ESX = exports['es_extended']:getSharedObject()

local pending = {}      -- ['<target>:<requestId>'] = { cb = fn, timeout = handle }
local verified = {}     -- [src] = license, cleared on drop and re-checked on use
local nextRequestId = 0

local function askClient(name, target, cb)
    nextRequestId = nextRequestId + 1
    local requestId = ('%d-%d'):format(nextRequestId, math.random(1, 2147483647))
    local key = ('%s:%s'):format(target, requestId)

    pending[key] = {
        cb = cb,
        timeout = SetTimeout(10000, function() pending[key] = nil end),
    }
    TriggerClientEvent('vshop:ask', target, name, requestId)
end

RegisterNetEvent('vshop:answer', function(requestId, ...)
    local src = source
    if type(requestId) ~= 'string' or #requestId > 32 then return end

    local key = ('%s:%s'):format(src, requestId)
    local entry = pending[key]
    if not entry then return end

    pending[key] = nil
    ClearTimeout(entry.timeout)
    entry.cb(...)
end)

RegisterNetEvent('vshop:verify', function()
    local src = source
    local license = GetPlayerIdentifierByType(src, 'license')
    if not license then return end

    askClient('hasLicense', src, function(ok)
        -- The reply is only a UI hint; the decision below is made from server data.
        local xPlayer = ESX.GetPlayerFromId(src)
        if ok == true and xPlayer and xPlayer.getInventoryItem('shop_license').count > 0 then
            verified[src] = license
        end
    end)
end)

RegisterNetEvent('vshop:deposit', function(amount)
    local src = source
    local xPlayer = ESX.GetPlayerFromId(src)
    if not xPlayer or type(amount) ~= 'number' then return end
    if amount ~= amount or amount == math.huge or amount == -math.huge then return end
    amount = math.floor(amount)
    if amount < 1 or amount > Config.MaxDeposit then return end

    -- The cached flag must still belong to the same player (ids are reused on Enhanced).
    if verified[src] ~= GetPlayerIdentifierByType(src, 'license') then return end
    xPlayer.addAccountMoney('bank', amount)
end)

-- Server-side integration event: AddEventHandler, so clients cannot fire it.
AddEventHandler('txAdmin:events:scheduledRestart', function(eventData)
    if type(eventData) ~= 'table' or eventData.secondsRemaining ~= 60 then return end
    print('[vshop] restart in 60s, closing the shop')
end)

AddEventHandler('playerDropped', function()
    local src = source
    verified[src] = nil
    local prefix = ('%s:'):format(src)
    for key, entry in pairs(pending) do
        if key:sub(1, #prefix) == prefix then
            ClearTimeout(entry.timeout)
            pending[key] = nil
        end
    end
end)

-- Price quotes are returned through the server-side callback system; the handler never calls a
-- value received from the network.
RegisterNetEvent('vshop:quote', function(itemName)
    local src = source
    if type(itemName) ~= 'string' or #itemName > 32 then return end
    local item = Config.Items[itemName]
    TriggerClientEvent('vshop:quote', src, itemName, item and item.price or nil)
end)

-- Billboards only show images from an allowlisted host, so other clients never fetch a
-- player-chosen server.
local ALLOWED_IMAGE_PREFIX = 'https://r2.example-cdn.com/billboards/'

RegisterNetEvent('vshop:setBillboard', function(url)
    local src = source
    if not IsPlayerAceAllowed(src, 'vshop.billboard') then return end
    if type(url) ~= 'string' or #url > 200 then return end
    if url:sub(1, #ALLOWED_IMAGE_PREFIX) ~= ALLOWED_IMAGE_PREFIX or url:find('..', 1, true) then return end
    TriggerClientEvent('vshop:billboard', -1, url)
end)
