# Phase 4: Compatibility & Manifest Checks

## 4.1 fxmanifest.lua (MEDIUM)

```
[ ] fx_version 'cerulean' (latest stable)
[ ] `lua54 'yes'` is optional: deprecated since June 2025, every script runs on 5.4. Its absence is not
    a finding
[ ] game 'gta5' (or 'rdr3' if applicable)
[ ] version declared, and true to the code that ships: Cfx advisories match on it (4.6b)
[ ] author declared
[ ] description declared
[ ] File order: shared_scripts → client_scripts → server_scripts → ui_page/nui
[ ] Sensitive config files in server_scripts only (not shared or client)
[ ] All referenced files exist on disk
[ ] dependency declared for required resources (ox_lib, oxmysql, es_extended, etc.)
[ ] No __resource.lua (deprecated — migrate to fxmanifest.lua)
[ ] No wildcard includes (*.lua) that could load injected files
[ ] nui_callback_strict_mode 'true' if NUI is used — and exactly ONE ui_page declared, or the
    client silently ignores the opt-in (security 1.5)
[ ] Server-side JS resources: `node_version '22'` only matters on pre-Feb-2026 artifacts (current
    servers run all JS on a bundled Node 22 or later regardless; malware M.15d)
[ ] No dotfile script entries and no entries hidden behind long whitespace runs or block comments
    (malware M.9 hidden-injection variant)
```

**Wildcard risk:**
```lua
-- RISKY: loads ANY .lua file, including injected backdoors
server_scripts { 'server/*.lua' }

-- SAFER: explicit file list
server_scripts {
    'server/main.lua',
    'server/commands.lua',
}
```

## 4.2 Framework Isolation (MEDIUM)

```
[ ] Framework code centralized in bridge.lua or bridge/ directory (not scattered)
[ ] Auto-detect pattern preferred over Config.Framework hard-coding
[ ] Bridge functions include input validation
[ ] pcall on framework initialization (graceful failure if framework missing)
[ ] No mixing of framework APIs (e.g., ESX + QBCore calls in same file)
[ ] Framework dependency declared in fxmanifest
```

Auto-detect pattern:
```lua
-- bridge/init.lua
local framework
if GetResourceState('es_extended') == 'started' then
    framework = 'esx'
elseif GetResourceState('qbx_core') == 'started' then
    framework = 'qbox'      -- before qb-core: qbx_core declares `provide 'qb-core'`
elseif GetResourceState('qb-core') == 'started' then
    framework = 'qbcore'
elseif GetResourceState('ox_core') == 'started' then
    framework = 'ox'
elseif GetResourceState('ND_Core') == 'started' then
    framework = 'nd'
end

if not framework then
    print('[resource] No supported framework detected')
    return
end

-- Load framework-specific bridge
local bridge = require(('bridge.%s'):format(framework))
```

## 4.3 SQL Schema Files (MEDIUM)

```
[ ] No DROP TABLE in migration files (data loss risk)
[ ] No CREATE USER / GRANT statements (security misconfiguration)
[ ] No TRUNCATE TABLE without confirmation logic
[ ] Schema matches code expectations (column names, types)
[ ] AUTO_INCREMENT on primary keys
[ ] Appropriate indexes on frequently queried columns
[ ] CHARSET utf8mb4 for Unicode support
[ ] NOT NULL constraints where appropriate
[ ] DEFAULT values specified for optional columns
[ ] Foreign keys or application-level referential integrity
```

## 4.4 Lua Version Compatibility (LOW)

Lua 5.3 is gone: Legacy runs every script on 5.4, **Enhanced runs Lua 5.5**.
```
[ ] No Lua 5.1-only patterns: unpack (use table.unpack), setfenv, getfenv
[ ] Integer division operator (//) used correctly
[ ] Bitwise operators (& | ~ << >>) used instead of bit32 library
[ ] goto/labels used appropriately
[ ] String library differences handled
[ ] No assignment to a `for` control variable (`i` in `for i = 1, n`, `k` in `for k, v in pairs(t)`;
    `v` is still writable). Lua 5.5 makes it read-only, so the file fails to COMPILE on Enhanced and none of its handlers exist, including any
    security check it held. Copy to a local first
[ ] Metatables used with `<=` / `>=` define `__le`. The 5.3 fallback that derived it from `__lt` was
    removed from Legacy in Oct 2026 and does not exist in 5.5
```

## 4.5 Deprecated Patterns (LOW)

```
[ ] No TriggerEvent('esx:getSharedObject') — use exports
[ ] No QBCore:Server:UseItem — deprecated and exploitable
[ ] No __resource.lua — use fxmanifest.lua
[ ] No RegisterServerEvent (use RegisterNetEvent for net events)
[ ] No mysql-async raw calls if oxmysql available (performance)
[ ] No GetDistanceBetweenCoords (use vector math: #(v1 - v2))
[ ] No Citizen.CreateThread (use CreateThread)
[ ] No Citizen.Wait (use Wait)
[ ] No msgpack.unpack for event data (automatic since recent builds)
[ ] No Mumble natives — ALL deprecated and slated for removal; migrate to the server-side Voice API.
    (`pma-voice` wraps the built-in system and is still the community standard; flag direct Mumble
    native use in resource code, and flag legacy voice resources: esx_voice, vdk_voice, mumble-voip)
[ ] No `sv_useAccurateSends` — deprecated, replaced by `sv_syncTickRate`
[ ] No removed / no-op convars referenced in configs or docs (each verified, Oct 2026):
    - `sv_endpointPrivacy`, `sv_exposePlayerIdentifiersInHttpEndpoint` — removed July 2026 (FXServer
      prints "has been removed"); endpoints are never exposed now, identifiers need `sv_playersToken`
    - `sv_protectServerEntities`, `onesync_enableBeyond`, `sv_enhancedHostSupport` — compatibility
      only, no effect (use `sv_entityLockdown`)
    - `sv_netHttp2`, `onesync_automaticResend` — removed on Enhanced
    - `sv_useAccurateSends` — deprecated on Enhanced, replaced by `sv_syncTickRate`
[ ] No `steam_webApiKey` / `steam_webApiDomain` — no effect since 2026-11-04 (security 1.20)
[ ] No `sv_enableDevtools` — never existed (request #2667 closed as not planned); the real control
    is `sv_devMode` (Enhanced)
[ ] No raised rate limiters (`rateLimiter_stateBag*`, `rateLimiter_netEvent*` above their defaults)
    added to quiet a noisy resource
```

**Verified convar reference.** Only these security-relevant convars are confirmed to exist (FXServer
source or official Cfx docs, Dec 2026). If a server.cfg or a guide uses something else, verify it before
repeating it: `sv_entityLockdown`, `sv_filterRequestControl`, `sv_filterRequestControlSettleTimer`,
`sv_stateBagStrictMode`, `sv_enableNetworkedSounds`, `sv_enableNetworkedScriptEntityStates`,
`sv_enableNetworkedPhoneExplosions`, `sv_enableNetEventReassembly`,
`sv_netEventReassemblyMaxPendingEvents`, `sv_pureLevel`, `sv_scriptHookAllowed`, `sv_authMaxVariance`,
`sv_authMinTrust`, `sv_pure_verify_client_settings`, `sv_kick_players_cnl_timeout_sec`,
`sv_kick_players_cnl_update_rate_sec`, `sv_kick_players_cnl_consecutive_failures`,
`sv_disableClientReplays`, `sv_forceIndirectListing`, `sv_requestParanoia`, `sv_playersToken`, `sv_enforceSteamAuth`,
`sv_httpFileServerProxyOnly`, `sv_proxyIPRanges`, `sv_prometheusBasicAuthUser`/`Password`,
`rcon_password`, `add_convar_permission`, `add_filesystem_permission`, `add_unsafe_worker_permission`,
`add_unsafe_child_process_permission` (server.cfg commands, sandbox), `sv_devMode` (Enhanced), `sv_syncTickRate` (Enhanced), `sv_resourceFileDownloadTimeout`
(Enhanced), `sv_enforceGameBuild`, and the `rateLimiter_<name>_rate|burst` family (`stateBag`,
`stateBagFlood`, `stateBagSize`, `netEvent`, `netEventFlood`, `netCommand*`, `res_http_handler`, ...).

## 4.6 Resource Dependencies (LOW)

```
[ ] All used exports have corresponding dependency in fxmanifest
[ ] Optional dependencies checked with GetResourceState before use
[ ] Circular dependencies avoided
[ ] Minimum resource version specified if API changed between versions
```

### 4.6a Dependency maintenance status (MEDIUM — check the upstream is alive)

A pinned version is only safe while somebody is still shipping fixes for it. Verify at review time
that each third-party dependency's upstream is **maintained**, and which org the deployed copy
actually came from.

```
[ ] Upstream repo not archived / abandoned. An archived dependency means the current version is the
    LAST version — a future vulnerability has no patch, only a migration
[ ] The deployed copy's origin org matches the maintained tree (see below)
[ ] Version pins are current against the tree the resource is actually on, and advisories are
    checked at review time rather than assumed from a version number in a README
```

**ox ecosystem specifically — establish where the copy came from.** These resources are de-facto
dependencies for much of the ecosystem and they have changed hands:

- `overextended/ox_lib` was archived after 3.30.6 (Apr 2025).
- `CommunityOx/*` forked to keep them maintained and shipped ox_lib 3.31.x–3.32.3 (incl. the
  progress-prop crash fix in 3.32.0); **the organization was archived in April 2026 and is read-only**.
- `overextended/*` resumed in April 2026 (ox_lib 3.32.5) **with the fork's fixes merged back**, and
  has shipped all later fixes (ox_lib 3.40.0, ox_inventory 2.48.0 at the time of writing).

So the version numbers form one continuous line — a CommunityOx 3.32.x is simply an old version. The
risk is the update channel: a copy that still tracks the archived CommunityOx repositories will never
receive another fix. Report that as MEDIUM (HIGH for `ox_inventory`, given its dupe history) and
compare the shipped version against the floors in security 1.9.

### 4.6b Cfx resource advisories (HIGH — the server itself blocks these)

Since late 2026 FXServer downloads a list of resources with known vulnerabilities, warns when one is
installed, and later refuses to start it (critical: 7 days after publication, high: 30 days). Entries
match on the **resource folder name plus the manifest `version`**.

```
[ ] No installed resource matches a published advisory. On a current Legacy build run
    `resource_advisories list` in the server console, or read the public feed:
    https://gss.cfx-services.net/v1/public/advisories
[ ] Renamed folders and vendored copies checked by hand: neither matches the feed, so the server stays
    silent about them
[ ] `version` in the manifest is present and honest. A missing version cannot be matched, and one
    edited to silence the warning is a finding by itself (HIGH)
```
Published as of 2026-12-28: `wk_wars2x` < 1.3.2 (CRITICAL, XSS on other players) and `ox_lib`
>= 3.18.0 < 3.37.2 (MEDIUM, crashes nearby players).

## 4.7 Escrow & Asset Protection (MEDIUM)

FiveM/RedM Asset Escrow encrypts source into `.fxap`; escrowed files are **unreadable** to a static audit and to runtime scanners (`LoadResourceFile` returns nothing usable).

```
[ ] If `.fxap` present / source encrypted → report escrowed files as UNAUDITED, not "clean"
[ ] escrow_ignore directive lists the files that SHOULD remain readable (config, locales) — audit those
[ ] Entitlement: resource needs the buyer's CFX account; a leaked/cracked escrow (decrypted source where escrow is expected) is a piracy/tamper red flag
[ ] Trust boundary: an escrowed resource is only as safe as its vendor — recommend buying from the official Tebex/keymaster, not leak sites
[ ] Escrow is "not implemented yet" on the Enhanced build (Cfx, Oct 2026) — a resource sold as
    "escrow protected" cannot be protected there yet. If a server is migrating to Enhanced, escrowed paid resources are a
    blocking dependency, not a detail
```

## 4.8 RedM (rdr3) Support (LOW)

Same engine and security model as FiveM; every check in this skill applies unchanged. RedM is not
a lighter threat environment — it is a smaller one, with less scrutiny per resource.

```
[ ] game 'rdr3' for RedM resources
[ ] Framework detection covers VORP (vorp_core), RSG (rsg-core, QBCore-derived), RedEM
[ ] RDR3 natives differ from GTA5 — verify native names against the RDR3 natives DB, not the GTA5
    set. A GTA5 native name that "looks right" may not exist on rdr3
[ ] Server authority, event validation and dupe rules identical to FiveM (1.1, 1.3, 1.10, 1.16)
```

**Framework-specific:**
```
[ ] VORP: item/inventory manipulation validated SERVER-side — public write-ups exist demonstrating
    inventory item exploitation against the framework's own callbacks; do not assume core handles it
[ ] VORP: character/user data fetched by server source, never by a client-sent character id
    (VORP is multi-character by default — the character id is an obvious forgery target)
[ ] VORP inventory operations that split, stack or move items are atomic and locked (split-stack
    handling is the documented dupe surface)
[ ] RSG: it is QBCore-derived — every QBCore pitfall in security 1.9 applies verbatim, including
    ACE-over-job-string admin gating
[ ] Inventory resource is the framework's matching one (a VORP inventory is not an RSG inventory);
    a cross-framework graft is both a break and a validation gap
```

**Reporting note:** when auditing RedM, state the framework explicitly. "Works on RedM" is not a
finding; "uses a GTA5-only native" and "trusts a client-sent character id" are.

## 4.9 GTA V Enhanced Migration (HIGH — the big 2026 platform split)

FiveM now targets two game builds: **Legacy** and **Enhanced** (server early access since
2026-07-21). Core APIs are backward compatible and most Lua carries over, but a working Legacy
resource is **not** automatically an Enhanced resource. When auditing, first establish which target
the server runs — several findings change meaning between them.

### 4.9a Removed / always-on platform behavior
```
[ ] Pure mode is ALWAYS enabled on Enhanced and cannot be turned off — an `sv_pureLevel` finding is
    Legacy-only; on Enhanced, verify the resource's client files survive pure mode instead
[ ] P2P sync removed (client-server model only) — code assuming peer sync behavior is dead
[ ] OneSync "big mode" only; non-big-mode assumptions about player event scope no longer hold
[ ] ARQ / `onesync_automaticResend` removed
[ ] HTTP/2 (`sv_netHttp2`) removed
[ ] Server ImGui removed; DevCon ports 29200/29300 gone; `+set moo 31337` no longer works
[ ] Dev tools require `sv_devMode true` SERVER-side (caps the server at 8 slots) — no client command
[ ] Remote Console (formerly DevCon, port 29200) disabled by default
[ ] **Player ids are released on disconnect and REUSED** (Legacy only ever incremented them). Any
    source-keyed state that survives a drop is inherited by the next player — security 1.26
```

### 4.9b Breaking changes that need code or config edits
```
[ ] Lua is **5.5**: assigning to a `for` control variable is a compile error (4.4)
[ ] Manifest keys are read more loosely: `server_scripts 'x.lua'` (plural key, bare string) is ignored
    on Legacy but EXECUTED on Enhanced. A file that looked dead in review may run after migrating
[ ] `GetResourceState` answers `loaded` where Legacy answers `starting` (inside `onResourceStarting`)
    or `stopped`. Security code that compares against those exact strings silently stops working
[ ] `nui_callback_strict_mode` is ON by default (blocked calls get a 403), so cross-resource NUI
    callbacks break. The fix is an export; `nui_callback_strict_mode 'false'` is a finding
[ ] Handshake key (`generate_handshake_key` / `load_handshake_key`) kept private and never stored
    inside a resource folder
[ ] Resource builders NO LONGER SUPPORTED — a resource relying on yarn/webpack builders at runtime
    breaks. Ship a prebuilt bundle instead. (Security upside: this removes the *_builder.js
    injection vector on Enhanced — see malware M.14b — but it stays live on Legacy)
[ ] Mono replaced by .NET (requires the .NET 10 SDK) — C# resources must be rebuilt; old
    Mono-compiled assemblies will not load at all
[ ] C# resources ship a compiled `.dll`, which is **unreadable to this audit** — apply the
    UNAUDITED rule (same as escrow and minified bundles). Audit the C# SOURCE if it is present;
    if only the assembly ships, say so rather than implying coverage. Server-side C# is also
    outside the script sandbox (malware M.15d), so an unreadable server `.dll` is high risk
[ ] Key-value store files must be migrated (migration script provided) — resources using KVP
    server-side need the migration run, or data is lost
[ ] Remote command output requires an explicit `PrintRemoteCommandLog()` call to be client-visible
[ ] `endpoint_add_tcp` / `endpoint_add_udp` accept ONE endpoint each, not multiple
[ ] State bag callbacks fire only when the entity exists; replicated values must be set explicitly
    (see security 1.12) — silent no-op otherwise
[ ] Only the latest gamebuild is supported; `sv_enforceGameBuild 1` loads the base game without DLCs
[ ] Custom assets are NOT natively compatible — YDR/YTD/YFT/YPT/YDD must go through Alchemist;
    Enhanced reads a `stream_enhanced` folder when present (`stream` still works, deprecated)
[ ] File/binary names changed: `server.7z` → `cfx-server_win_x64`, `FXServer.exe` → `cfx-server.exe`
    (startup scripts, Docker images, and monitoring configs referencing the old names break)
```

### 4.9c Natives that need Enhanced testing
Scripts touching these areas must be verified on an Enhanced staging server before migration —
behavior differs even where the native still exists:
```
[ ] Streaming (request/release, asset residency)
[ ] Entity ownership and control transfer
[ ] Weapons
[ ] Collisions
[ ] Population / ambient spawning (relaxed lockdown now restricts pop spawn to owned grid areas)
[ ] Network sync
```

New Enhanced convars worth knowing: `sv_syncTickRate` (1–120, default 60, replaces
`sv_useAccurateSends`), `sv_resourceFileDownloadTimeout` (milliseconds, default 2 min),
`sv_entityLockdown full`, and the documented connection timeouts
`sv_clientConnectingTimeoutMilliseconds` / `sv_clientConnectedTimeoutMilliseconds`.

Reference: [What's Changed in FiveM for GTAV Enhanced](https://docs.fivem.net/docs/developers/legacy-vs-enhanced/).
