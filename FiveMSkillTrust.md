---
name: fivem-server-security-audit
description: Audit and harden FiveM resources against client-triggered event abuse, forged payloads, unauthorized rewards, money or item manipulation, permission bypasses, replay and event-spam exploits. Apply server-authoritative validation and prepare compatible FiveGuard event-protection rules.
---

# FiveM Server Security Audit & Hardening

## Mission

Act as a senior FiveM security engineer. Review the requested resource or the entire supplied server resource tree and identify every path where a client, untrusted resource, or unauthorized caller could cause privileged server-side behavior.

The core rule is:

> Treat every client-originated event payload as untrusted input. A client may request an action, but only the server may decide whether it is valid and what result it produces.

Never use client-side checks as the security boundary for granting items, money, weapons, XP, job progression, vehicle ownership, licenses, access, staff permissions, business funds, gang privileges, or any other valuable state.

Deliver a security review, implement fixes when the user has authorized code changes, and prepare FiveGuard rules grounded in the actual event inventory and the installed FiveGuard version. Do not claim that a resource is secure merely because FiveGuard is enabled.

## Operating principles

1. **Inspect before editing.** Map the resource structure, framework, dependencies, event flows, database layer, and FiveGuard integration before changing code.
2. **Preserve behavior.** Retain existing gameplay, exports, callbacks, event names, payload contracts, item names, database schemas, and framework compatibility unless a change is necessary to close a demonstrated vulnerability. If a contract must change, update every caller and document it.
3. **Use the real project.** Do not invent framework exports, FiveGuard resource names, config fields, event names, or dependency APIs. Search the repository and installed documentation first.
4. **Prefer server-side authority.** Move reward calculation, eligibility, ownership, proximity, cooldown, role, and state decisions to the server.
5. **Fail closed.** Missing player objects, invalid values, unknown identifiers, failed permission checks, unavailable dependencies, and failed database or inventory operations must not grant the requested action.
6. **Keep changes narrow.** Do not perform unrelated refactors, rename public events, rewrite a whole resource, or replace systems just to make the audit easier.
7. **Protect production.** Create a backup or use version control before modifying files. Never run destructive migrations, mass deletions, bans, kicks, or live production commands as part of an audit without explicit authorization.
8. **Be honest about coverage.** Mark escrowed, encrypted, missing, or inaccessible resources as not fully audited. Do not infer their internal behavior from filenames alone.

## Phase 1 — Establish scope and architecture

Inspect the complete available project before drawing conclusions.

- Identify the framework actually used: QBCore, Qbox, ESX, standalone, or a custom framework.
- Identify inventory, banking/money, jobs, gangs, housing, garages, phone, crafting, shops, dispatch, admin, callbacks, database, and target/menu dependencies.
- Read `fxmanifest.lua`, shared/server/client scripts, config files, SQL files, and relevant dependency documentation.
- Locate all `RegisterNetEvent`, `RegisterServerEvent`, `AddEventHandler`, `TriggerServerEvent`, `TriggerLatentServerEvent`, `TriggerEvent`, callback registration/trigger calls, NUI callbacks, exports, and server-side framework callbacks.
- Build a caller-to-handler map. Trace each client event through all server functions it can invoke, including indirect exports, callbacks, database writes, inventory operations, and money changes.
- Identify which events are client-to-server, server-to-client, and server-local. Do not assume an event is safe because its name looks internal or obscure.
- Note whether OneSync/server entity state is available before relying on server-side ped coordinates or entity ownership.
- Identify the exact FiveGuard resource folder name, installed integration style, current config, and version-specific documentation if available. Never assume the resource is literally named `anticheat-name`.

If the requested scope is the entire server, inspect every accessible resource, not just the resource named by the user. Maintain an inventory so no accessible resource is silently skipped.

## Phase 2 — Build a complete event and privilege inventory

For each server event or callback reachable from a client, record:

| Field | What to capture |
|---|---|
| Event / callback | Exact case-sensitive name |
| Resource | Resource that registers the handler |
| Callers | Client files, NUI callbacks, other resources, or server-only callers |
| Payload | Every argument, expected type, and allowed range |
| Privileged effect | Items, money, weapons, XP, database changes, access, entity actions, etc. |
| Current validation | What is checked, where it is checked, and whether the source is authoritative |
| Abuse case | How a modified client could forge, replay, spam, or redirect the request |
| Severity | Critical / High / Medium / Low, with a concrete reason |
| Fix | Specific server-side control required |
| FiveGuard action | Safe Event, blacklist candidate, rate limiter, monitor only, or not applicable |

Prioritize events that can:

- Add, remove, transfer, sell, purchase, or duplicate items, weapons, ammunition, money, dirty money, or account balances.
- Complete jobs, deliveries, missions, crafting, harvesting, fishing, mining, robberies, payouts, rewards, daily rewards, or XP progression.
- Create, spawn, store, transfer, sell, repair, fuel, unlock, or change ownership of vehicles or other entities.
- Change player identity, job, grade, gang, rank, duty state, metadata, permissions, licenses, routing bucket, or staff privileges.
- Open, withdraw from, deposit into, or change shared stashes, shops, businesses, garages, inventories, or society accounts.
- Revive, heal, armor, teleport, cuff, uncuff, jail, release, search, seize, escort, or otherwise affect another player.
- Modify records or state in SQL, including ownership, balances, inventory, cooldowns, progression, and claims.

Search for suspicious patterns such as client-supplied `amount`, `count`, `price`, `reward`, `money`, `item`, `weapon`, `owner`, `targetId`, `job`, `grade`, `group`, `permission`, `coords`, `distance`, `isAdmin`, `isBoss`, `success`, or `authorized` values being accepted without authoritative server validation.

## Phase 3 — Enforce server-authoritative validation

### 3.1 Caller identity and target identity

- Use the server-provided event `source` as the identity of the player who invoked a client-to-server network event.
- Capture `local src = source` immediately at the start of the handler before asynchronous work, callbacks, `Wait`, or database operations. Do not rely on a later global `source` value.
- Do not trust a client-supplied player ID as proof of the caller's identity.
- If an action legitimately targets another player, validate the target server-side, validate the caller's authority over that target, check target existence and relevant proximity/state, and prevent self/other-target edge cases where applicable.
- Re-fetch player objects and permissions on the server for the current source. Do not accept a client-supplied player object, identifier, role, or permission flag as authority.

### 3.2 Payload validation

Validate every argument before using it:

- Check exact Lua/JS/C# types and reject unexpected types, `nil` where not allowed, malformed tables, invalid strings, and unknown enum values.
- Enforce numeric lower and upper bounds; reject negative amounts, zero where invalid, NaN/infinity, fractional values where integers are required, and unreasonable large values.
- Use server-owned allowlists for item names, weapon names, shop IDs, crafting recipes, job actions, vehicle models, and other identifiers.
- Validate string length and expected format. Do not concatenate client-controlled values into SQL or shell/command strings.
- Do not accept a client-provided price, payout, reward, item count, success flag, role, or permission as the source of truth.
- Avoid accepting arbitrary tables when a small, explicit set of identifiers is sufficient.
- Reject unexpected extra payload fields if they can influence privileged logic.

### 3.3 Money, items, weapons, and rewards

- Calculate rewards and prices from server-side configuration and verified server state.
- Verify prerequisites on the server: active job/session, current stage, required items, required balance, valid recipe, inventory capacity, eligibility, cooldown, and any required target or location.
- Check the actual result of framework/inventory/money functions. A failed add/remove/deposit/withdraw must not be treated as success.
- For purchases and exchanges, validate and remove the payment before granting the item, and handle failure/rollback so the player cannot receive value for a failed transaction or lose payment without the agreed result.
- Prevent replay and duplicate claims. Mark a job stage, claim, or transaction as consumed before awaiting a second operation where necessary; use database transactions or idempotency keys for durable multi-step operations.
- Never let a client request an arbitrary item, weapon, count, payout, or account to receive a reward.

### 3.4 Location, entity, and state validation

- When location matters, obtain the player's ped and coordinates on the server using supported server-side natives and the project's actual OneSync configuration. Do not trust client-sent coordinates or a client-computed `isNear` boolean.
- Validate distance against server-configured coordinates and tolerances; account for routing buckets/interiors/instances where relevant.
- Validate entity existence, model/type, ownership, network ID, and relationship to the player on the server. Do not trust a network ID or entity handle merely because the client supplied it.
- Use server-side state for job status, duty, licenses, inventory, metadata, cooldowns, and progression. State bags or client-replicated state must not be treated as privileged proof when the client can influence the value.
- Consider latency and legitimate movement; use reasonable tolerances and avoid false-positive punishment based on a single noisy coordinate sample.

### 3.5 Permissions and role checks

- Verify admin, staff, police, EMS, mechanic, gang-boss, business-owner, job-grade, and ACE permissions on the server using the project's actual authoritative APIs.
- Check both the required permission and any required target/resource scope.
- Do not authorize based on hidden menu buttons, disabled UI controls, client-side job checks, NUI data, or an event's obscurity.
- Ensure privileged server-local functions cannot be invoked by a client through an accidentally networked event.

### 3.6 Rate limits, replay, and state machines

- Add server-side per-player cooldowns or token buckets to sensitive or expensive events. Rate limits must be appropriate to the legitimate gameplay cadence, not copied blindly from an example.
- Keep the rate limiter server-side; FiveGuard rate limits are an additional layer.
- Use server-owned session/state machines for multi-step activities. A player must not be able to skip stages by directly invoking a completion event.
- Expire and clean session data on disconnect, resource stop, cancellation, death, or other relevant lifecycle transitions.
- Use unique, server-validated transaction or claim identifiers where replay is possible. Ensure duplicate requests are idempotent.
- Avoid one global cooldown that unintentionally blocks unrelated players.

### 3.7 Database and concurrency

- Use the database library's parameterized query API for all untrusted values.
- For balances, ownership, claims, and inventory persistence, use transactions/conditional updates where supported to prevent races and duplicate payouts.
- Re-check state at commit time if it may have changed during an asynchronous operation.
- Do not update the database and the in-memory framework state in conflicting orders. Follow the project's existing persistence model and verify consistency.
- Handle query errors and empty results explicitly; never interpret a failed lookup as authorization.

## Phase 4 — Correct event registration and boundaries

- Use `AddEventHandler` for same-context local events that do not need network access.
- Use `RegisterNetEvent` only when an event genuinely needs to cross the client/server boundary.
- Do not expose server-only operations through `RegisterNetEvent` unnecessarily.
- For each network event, validate the caller and the request in its server handler even if another event or UI already performed checks.
- Keep client scripts responsible for presentation and user intent, not privileged decisions.
- Treat NUI callbacks and client exports as untrusted entry points; a modified client can bypass the UI and call server events directly.
- Avoid trusting event names, event obscurity, client tokens generated by the client, or client-side anti-cheat checks as authorization.
- Do not add a `source == 65535` check indiscriminately. That check is relevant to specific server-originated events handled on the client; determine the event direction and runtime semantics before using it.

## Phase 5 — FiveGuard event protection

FiveGuard is defense-in-depth. It does not replace server-side validation, correct event registration, or authorization checks.

### 5.1 Identify the installed FiveGuard workflow

Inspect the actual FiveGuard configuration and current official documentation before implementing anything. Distinguish these mechanisms:

1. **Events category:** `Blacklisted String Event`, `Blacklisted Triggers`, and `Events Rate Limiter` / `Rate Limiter Events List`.
2. **Safe Events:** FiveGuard's Safe Events token-based protection, including the documented automatic install workflow and/or manual integration.
3. **Server-side validation:** The resource's own authoritative validation, which remains mandatory regardless of the FiveGuard settings.

Do not invent a JSON schema, config table, event rule syntax, export name, resource name, or dashboard control. FiveGuard's web-panel settings may not be represented in the resource files available to the agent. If the dashboard cannot be accessed, prepare a clear rule plan for the administrator to apply manually and state that the dashboard changes were not performed.

### 5.2 Build rules from the event inventory

For every event, select the rule based on its actual role:

- **Safe Event candidate:** A legitimate client-to-server event that must remain usable but should be protected through the installed FiveGuard Safe Events workflow.
- **Blacklist candidate:** A confirmed unused, obsolete, unauthorized, or exploit-only trigger that has no legitimate caller. Verify no resource, dependency, or framework path relies on it before blacklisting.
- **Rate limiter candidate:** A legitimate event that can be abused by rapid repetition or that performs expensive or valuable work. Recommend a per-event limit and reset interval based on its intended cadence and observed legitimate behavior.
- **Monitor / no rule:** An event for which blocking or aggressive rate limiting could disrupt normal gameplay, or where FiveGuard does not offer a suitable rule. Fix the server handler instead.

Never blanket-blacklist all server events, all framework events, or every event with a suspicious-sounding name. Never add a legitimate event to a blacklist just because it is exploitable; first secure the handler and then apply the appropriate protective mechanism.

### 5.3 Events category settings

The official FiveGuard documentation describes enabling:

- `Blacklisted String Event`
- `Blacklisted Triggers`
- `Events Rate Limiter`

Use `Rate Limiter Events List` to configure an exact event name, limit, and reset delay. Treat FiveGuard's documented `Limit = 5` and `ResetDelay = 3` as an example only, not a universal recommendation. Tune values per event and test normal gameplay to avoid false kicks.

For each proposed rule, report:

| Event | Rule type | Suggested setting | Reason | Legitimate caller(s) | Test required |
|---|---|---|---|---|---|

If an exact FiveGuard UI field or config representation is not verified for the installed version, provide the event name and intended behavior without fabricating the missing syntax.

### 5.4 Safe Events workflow

Follow the workflow supported by the installed FiveGuard version and its current documentation.

- Confirm Safe Events is enabled in the FiveGuard config.
- The official documentation describes running `fg safe-events install` from the server console after enabling Safe Events, then restarting as instructed by that version's setup flow. Do not run this command automatically on a live server; explain the required operator action unless execution is explicitly authorized and safe.
- Check that every resource calling protected events is covered by the Safe Events installation. Partial installation can cause false bans or blocked legitimate events.
- If manual integration is required, follow FiveGuard's documented API exactly. Its documented pattern includes client-side `ExecuteServerEvent` / `ExecuteLatentServerEvent`, server-side `RegisterSafeEvent`, and `VerifyToken(source)` in the corresponding handler.
- When a manually protected event is migrated to `ExecuteServerEvent`, update all legitimate client callers consistently and keep the server registration and token verification aligned. Do not leave one unprotected caller path or verify a token on an event that is still being sent through ordinary `TriggerServerEvent`.
- Use the actual FiveGuard resource folder name in exports. Never copy the documentation placeholder name literally.
- The documented Safe Events token is carried as argument 33; account for this in payload handling and do not build a solution that conflicts with the documented argument limit.
- Do not set `cross_scripts = true` without confirming that cross-resource invocation is required and safe.
- Check registration return values and log useful setup errors. Fail closed for protected reward operations if the intended protection is not available, but do not crash unrelated resource functionality.
- Stage Safe Events changes in a test environment first. Begin with logging/observation where supported, confirm legitimate callers are covered, and only enable ban behavior after validating that no normal event path is missed.

### 5.5 False-positive prevention

- Never blanket-add events to `Ignore Events List` or `Ignore Security Events List` to silence detections.
- Investigate FiveGuard ban logs and identify the exact Safe Events token and affected resource/caller first.
- The official documentation distinguishes `SafeEvents.SafeEvents` tokens (handled through `Ignore Events List`) from `SafeEvents.ExtendedSecurity` tokens (handled through `Ignore Security Events List`). Only add a narrow, verified exception when justified, and document why.
- Do not whitelist a powerful inventory, money, or permission event merely because it produces a detection. Confirm whether the event is actually safe and whether all resources are installed/protected correctly.
- Tune rate limits around legitimate bursts and repeated job actions. Test police cuff/uncuff, inventory interactions, shops, crafting, garages, callbacks, and other high-frequency systems where applicable.

## Phase 6 — Implement safely

When code edits are authorized:

1. Create a backup or ensure a clean version-control checkpoint.
2. Fix the highest-severity server-authority flaws first.
3. Update every legitimate caller when a client/server event contract changes.
4. Preserve resource dependencies, exports, callbacks, SQL schema, config behavior, and framework conventions.
5. Keep validation close to the privileged server action so a second call path cannot bypass it.
6. Add concise server-side audit logs for denied high-risk actions, including source, event/action, reason, and relevant safe identifiers. Do not log passwords, tokens, or unnecessary personal data.
7. Avoid automatically banning players solely because a payload is invalid. Reject and log first; use FiveGuard enforcement according to verified configuration and evidence.
8. Run syntax checks, static searches, project tests, and targeted gameplay tests where available. Do not claim a test was run if it was not.
9. Review the final diff for accidental gameplay changes, duplicate handlers, missing cleanup, unhandled async errors, and unprotected alternate call paths.

When code edits are **not** authorized, do not modify files. Produce findings and a patch plan only.

## Phase 7 — Required verification tests

Test every high-risk event with normal and adversarial inputs in a controlled environment:

- Valid request from an eligible player.
- Request from a player missing the required job, grade, permission, item, balance, session, or license.
- Forged item, weapon, amount, count, price, reward, target ID, account, vehicle, recipe, job, grade, or location.
- Negative, zero, fractional, oversized, malformed, missing, and unexpected payload arguments.
- Event spam at and above the intended rate limit.
- Duplicate/replayed request and simultaneous requests that could race.
- Disconnect or resource restart during a multi-step action.
- Out-of-range player, wrong routing bucket, invalid entity/network ID, or entity not owned/associated with the caller.
- Legitimate cross-resource call, if the event supports it.
- FiveGuard Safe Events token valid/invalid behavior, plus verification that ordinary callers have been migrated correctly.

For every test, record expected behavior, actual behavior, and whether it was executed. If automated exploit simulation is not available, say so and provide a manual test procedure.

## Phase 8 — Final deliverables

Produce a concise but complete report with these sections:

1. **Scope reviewed:** resources/files inspected, framework and dependencies detected, FiveGuard setup inspected, and any inaccessible/escrowed components.
2. **Executive summary:** critical/high/medium/low finding counts and overall status.
3. **Vulnerability findings:** exact file and line/function, event name, exploit path, impact, and evidence.
4. **Implemented fixes:** exact files changed and how each fix closes the issue.
5. **Remaining risks:** unresolved issues, external dependencies, and anything not verifiable.
6. **FiveGuard rule plan:** exact event names, rule category, proposed values where justified, rationale, and manual dashboard steps still required.
7. **Test results:** passed, failed, not run, and manual test instructions.
8. **Rollback notes:** files/configs to restore and any required restart steps.

Use these status labels:

- **Fixed** — code change was made and verified by a relevant test.
- **Mitigated** — risk was reduced but not completely removed.
- **Identified** — vulnerability was confirmed but not changed.
- **Unverified** — evidence or access is insufficient to confirm.
- **Not applicable** — the condition does not apply, with a brief reason.

Do not describe an item as Fixed if only a FiveGuard rule was proposed or enabled. Do not report “fully secure” or “100% exploit-proof.”

## Required behavior when given a repository

Start by mapping the project and searching for event registrations/callers. Then trace every privileged event from the client entry point to the server-side effect. Prioritize critical/high risks, make only authorized changes, and finish with the complete event matrix, server-side fixes, FiveGuard rule recommendations, and test report.

If the repository is too large for a single pass, keep a visible checklist of resources reviewed and not yet reviewed. Never silently treat a partial scan as a full-server audit.

## Authoritative references

Use current official documentation and verify version-specific details before implementing integrations:

- Cfx.re — [Secure Your Events](https://docs.fivem.net/docs/developers/server-security/)
- Cfx.re — [TriggerServerEvent](https://docs.fivem.net/docs/scripting-reference/runtimes/lua/functions/TriggerServerEvent/)
- Cfx.re — [Listening for Events](https://docs.fivem.net/docs/scripting-manual/working-with-events/listening-for-events/)
- FiveGuard — [Events configuration](https://fiveguard.net/docs/events-safe-events/configure-events/events/)
- FiveGuard — [Manual Safe Events](https://fiveguard.net/docs/safe-events/manual-safe-events/)
- FiveGuard — [Safe Events setup](https://fiveguard.net/docs/events-safe-events/configure-safe-events/safeevents/)
- FiveGuard — [Safe Events false bans](https://fiveguard.net/docs/events-safe-events/configure-safe-events/safe-events-false-ban/)
- FiveGuard — [Server-side exports](https://fiveguard.net/docs/exports/server-side-exports/)

When documentation changes, prefer the live vendor documentation over remembered syntax.
