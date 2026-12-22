// The projection's scripts (DESIGN-COMPUTE §9.7, §14.4; BAL-M12-02): Lua that runs on the network's slot alone, each
// acting once per operation key, a repeat answering its first outcome. compute_projection.go builds every call's
// KEYS and ARGV and reads every reply; the layout of each is written above its script.
//
// What the scripts keep, every key under {cmp_<network_id>}, so production's Redis Cluster takes each call whole:
//
//	KEYS[1]  {cmp_<network_id>}, a hash: settled, unsettled (the open charges' sum), holds (the open holds' sum),
//	         promo, floor, accrued (the running enclaves' time in their current interval, BAL-M14-01's), state,
//	         version (a decimal string), rebuild (the mark: present while a rebuild is due), search_clause (the web
//	         search clause's version the network accepted, BAL-M13-03's, compute_terms.go); dx and ds, the open direct
//	         calls' sums the exposure rule reads (BAL-M12-21, compute_hold_direct.go): dx each one's costliest worst
//	         case past its hold, ds each one's shortfall, its costliest worst case past its reservation; per operation key,
//	         h:<op> a hold, c:<op> an unsettled charge and x:<op> a finished operation's memo (v voided, s swept
//	         unconfirmed, d dropped once booked), which expires after ProjectionMemoTtl; ur:<subject>:<budget>:<period>
//	         the reservations of holds not yet confirmed; s:<subject> each subject with counters
//	KEYS[2]  {cmp_<network_id>}:u, a sorted set: the unconfirmed holds' operation keys by the Redis TIME each was
//	         taken, so a script finds those past UnconfirmedHoldMaxAge without reading every hold
//	KEYS[3…] {cmp_<network_id>}:b:<subject_id>, a hash per subject: r:<budget>:<period> its confirmed holds'
//	         reservations and c:<budget>:<period> its charges, per budget and UTC period (d:YYYYMMDD, m:YYYYMM),
//	         and k:<period> the cap a kind-21 raise lifted every budget of the subject to for that period
//	         (BAL-M12-16), today's and yesterday's, this month's and the last, kept BudgetCounterTtl past the last
//	         write
//
// A hold field is state|kind|amount|reserve|time_ms|line count|subject|budget|period…, and a direct call's then
// |costliest, its provider's costliest worst case: state u while unconfirmed, c once its operation row committed.
// A running interval confirmed while SQL is uncertain uses state p and stores the grid start in time. An
// unconfirmed hold's reservations sit in the projection's own ur: fields, so a script drops one past its age with no
// other key; confirm moves them into the subjects' counters. Every release of a direct call's hold, whichever script
// makes it, takes its exposure back out of dx and ds, so the sums hold the open direct calls alone.
//
// Numbers: Lua holds numbers as doubles, exact below 2^53, so every amount, cap and time here stays below it
// (compute_projection.go refuses larger), sums move through HINCRBY, which Redis keeps in 64 bits, a number becomes
// a string through cmp_str and never Lua's own formatting, and the version stays a decimal string, compared by
// length and then by bytes (sidecar/host_redis.go's rule). An unconfirmed hold's age reads Redis TIME, never a
// caller's clock, and so do the hold's UTC day and month.
//
// No script reads or builds a key its call did not declare: a subject's counters are found among KEYS by name, and a
// call that declares none of a hold's subjects is an error, which changes nothing it has not already. The helpers
// take a key by its index in KEYS (cmp_get(1, …) for the projection, cmp_budget_index's answer for a subject's
// counters), so every command names KEYS[…] itself, which sidecartest/crossslot's lint reads.

package model

import (
	operator "github.com/urnetwork/operator-core"
)

// The Lua every hold script starts with, so the direct, search and interval branches are scripts of their own
// (BAL-M12-21, BAL-M13-02, BAL-M14-01) over one set of rules: numbers, periods, holds, the sweep of unconfirmed holds,
// the balance's and the budgets' checks, the take and a repeat's answer. Each is a local function, as Redis runs a
// script with no globals.
//
// cmp_check_balance takes a class: call (a remote call: held down to zero, refused in grace or worse), search (as a
// call, less the unexpired promotional credit, which pays no search, §9.11) and interval (an enclave interval: down
// to minus the floor, kept running in grace, refused once suspended); cmp_check_budgets bounds calls and searches,
// never an enclave's running time (§16.4), and answers budget with the index, from 0, of the first line refused, so
// the refusal names its budget and period (§6.6); cmp_budget_room gives a line's room, before and after the open
// reservations, which the direct path's reservation is cut to (compute_hold_direct.go). A direct call's hold carries
// its costliest worst case, which cmp_take adds to dx and ds and every release takes back out (cmp_direct_add).
// A rebuild mark keeps its captured interval witnesses across ownership and dirty-state changes.
const computeRebuildMarkPrelude = `
local function cmp_rebuild_mark_tag(mark)
	return mark and string.match(mark, '^([^|]*)')
end

local function cmp_rebuild_mark(tag, previous)
	local separator = previous and string.find(previous, '|', 1, true)
	if separator then
		return tag .. string.sub(previous, separator)
	end
	return tag
end

-- Transfer ownership can also queue an independent whole rebuild.
local function cmp_interval_transfer_tag(mark)
	local tag = cmp_rebuild_mark_tag(mark)
	if tag and string.sub(tag, 1, 2) == '1:' then
		tag = string.sub(tag, 3)
	end
	if tag and string.sub(tag, 1, 9) == 'interval:' then
		return tag
	end
end

local function cmp_interval_transfer_contains(mark, op)
	local tag = cmp_interval_transfer_tag(mark)
	if not tag then
		return false
	end
	local from, to = string.match(tag, '^interval:([0-9a-f]+):([0-9a-f]+):')
	-- An unreadable owner provides no safe terminal acknowledgment.
	return not from or #from ~= 32 or #to ~= 32 or op == from or op == to
end

-- The manifest keeps each raw witness with an optional receipt of an exact durable terminal claim.
local function cmp_rebuild_manifest(mark)
	local separator = mark and string.find(mark, '|', 1, true)
	if not separator then
		return {}
	end
	local ok, manifest = pcall(cjson.decode, string.sub(mark, separator + 1))
	if not ok or type(manifest) ~= 'table' or #manifest == 0 or #manifest % 3 ~= 0 then
		return nil
	end
	local seen = {}
	for i = 1, #manifest, 3 do
		local field, value, receipt = manifest[i], manifest[i + 1], manifest[i + 2]
		if type(field) ~= 'string' or type(value) ~= 'string' or string.sub(field, 1, 2) ~= 'h:' or seen[field]
			or type(receipt) ~= 'string' or (receipt ~= '' and not string.match(receipt, '^[bv]|[1-9]%d*$')) then
			return nil
		end
		seen[field] = true
	end
	return manifest
end

local function cmp_rebuild_mark_with_manifest(tag, manifest)
	if #manifest > 0 then
		return tag .. '|' .. cjson.encode(manifest)
	end
	return tag
end
`

const computeHoldPrelude = computeRebuildMarkPrelude + `
local function cmp_int(value, what)
	if type(value) ~= 'string' or 16 < #value or not string.match(value, '^%-?%d+$') then
		return error('compute: ' .. what .. ' is no integer')
	end
	return tonumber(value)
end

local function cmp_str(number)
	if number == 0 then
		return '0'
	end
	return string.format('%.0f', number)
end

local function cmp_get(ki, field)
	local value = redis.call('HGET', KEYS[ki], field)
	if not value then
		return 0
	end
	return cmp_int(value, field)
end

local function cmp_add(ki, field, delta)
	if delta == 0 then
		return cmp_get(ki, field)
	end
	return redis.call('HINCRBY', KEYS[ki], field, cmp_str(delta))
end

local function cmp_add_or_delete(ki, field, delta)
	local value = cmp_add(ki, field, delta)
	if value <= 0 then
		redis.call('HDEL', KEYS[ki], field)
	end
	return value
end

local function cmp_now()
	local time = redis.call('TIME')
	return tonumber(time[1]) * 1000 + math.floor(tonumber(time[2]) / 1000)
end

local function cmp_civil(days)
	local z = days + 719468
	local era = math.floor(z / 146097)
	local doe = z - era * 146097
	local yoe = math.floor((doe - math.floor(doe / 1460) + math.floor(doe / 36524) - math.floor(doe / 146096)) / 365)
	local doy = doe - (365 * yoe + math.floor(yoe / 4) - math.floor(yoe / 100))
	local mp = math.floor((5 * doy + 2) / 153)
	local d = doy - math.floor((153 * mp + 2) / 5) + 1
	local m = mp + 3
	if 10 <= mp then
		m = mp - 9
	end
	local y = yoe + era * 400
	if m <= 2 then
		y = y + 1
	end
	return y, m, d
end

local function cmp_periods(ms)
	local days = math.floor(ms / 86400000)
	local y, m, d = cmp_civil(days)
	local py, pm, pd = cmp_civil(days - 1)
	local ly, lm = y, m - 1
	if lm == 0 then
		ly, lm = y - 1, 12
	end
	return {
		d = string.format('d:%04d%02d%02d', y, m, d),
		m = string.format('m:%04d%02d', y, m),
		pd = string.format('d:%04d%02d%02d', py, pm, pd),
		pm = string.format('m:%04d%02d', ly, lm),
	}
end

local function cmp_split(value, separator)
	local parts = {}
	local start = 1
	while true do
		local stop = string.find(value, separator, start, true)
		if not stop then
			table.insert(parts, string.sub(value, start))
			return parts
		end
		table.insert(parts, string.sub(value, start, stop - 1))
		start = stop + 1
	end
end

local function cmp_hold_parse(value)
	local parts = cmp_split(value, '|')
	local count = cmp_int(parts[6], 'a hold line count')
	local direct = #parts == 7 + 3 * count
	if #parts ~= 6 + 3 * count and not direct then
		return error('compute: a malformed hold')
	end
	local hold = {
		state = parts[1], kind = parts[2], amount = cmp_int(parts[3], 'a hold amount'),
		reserve = cmp_int(parts[4], 'a hold reserve'), time = cmp_int(parts[5], 'a hold time'), lines = {},
	}
	for i = 0, count - 1 do
		table.insert(hold.lines, {subject = parts[7 + 3 * i], budget = parts[8 + 3 * i], period = parts[9 + 3 * i]})
	end
	if direct then
		hold.costliest = cmp_int(parts[#parts], 'a hold costliest worst case')
	end
	return hold
end

local function cmp_hold_format(hold)
	local parts = {hold.state, hold.kind, cmp_str(hold.amount), cmp_str(hold.reserve), cmp_str(hold.time), tostring(#hold.lines)}
	for _, line in ipairs(hold.lines) do
		table.insert(parts, line.subject)
		table.insert(parts, line.budget)
		table.insert(parts, line.period)
	end
	if hold.costliest then
		table.insert(parts, cmp_str(hold.costliest))
	end
	return table.concat(parts, '|')
end

-- a direct call's exposure in the projection's sums (BAL-M12-21's exposure rule): dx, its costliest worst case past its
-- hold, and ds, its shortfall, its costliest worst case past its reservation; sign 1 as it is taken, -1 as it is
-- released. A sum at or below zero is deleted, so it reads zero and never loosens the rule
local function cmp_direct_add(hold, sign)
	if hold.costliest then
		cmp_add_or_delete(1, 'dx', sign * (hold.costliest - hold.amount))
		cmp_add_or_delete(1, 'ds', sign * (hold.costliest - hold.reserve))
	end
end

local function cmp_budget_index(subject)
	local wanted = KEYS[1] .. ':b:' .. subject
	for i = 3, #KEYS do
		if KEYS[i] == wanted then
			return i
		end
	end
	return error('compute: the counters of ' .. subject .. ' are not declared')
end

local function cmp_prune(ki, now)
	local periods = cmp_periods(now)
	for _, field in ipairs(redis.call('HKEYS', KEYS[ki])) do
		local period = string.match(field, '^[rc]:[%w_]+:(.+)$') or string.match(field, '^k:(.+)$')
		if period ~= periods.d and period ~= periods.pd and period ~= periods.m and period ~= periods.pm then
			redis.call('HDEL', KEYS[ki], field)
		end
	end
end

local function cmp_touch(ki, now, ttl)
	cmp_prune(ki, now)
	if redis.call('EXISTS', KEYS[ki]) == 1 then
		redis.call('PEXPIRE', KEYS[ki], ttl)
	end
end

local function cmp_memo(op, outcome, ttl)
	redis.call('HSET', KEYS[1], 'x:' .. op, outcome)
	redis.call('HPEXPIRE', KEYS[1], ttl, 'FIELDS', 1, 'x:' .. op)
end

local function cmp_release_unconfirmed(hold)
	cmp_add(1, 'holds', -hold.amount)
	cmp_direct_add(hold, -1)
	for _, line in ipairs(hold.lines) do
		cmp_add_or_delete(1, 'ur:' .. line.subject .. ':' .. line.budget .. ':' .. line.period, -hold.reserve)
	end
end

local function cmp_release_confirmed(hold)
	cmp_add(1, 'holds', -hold.amount)
	cmp_direct_add(hold, -1)
	for _, line in ipairs(hold.lines) do
		cmp_add_or_delete(cmp_budget_index(line.subject), 'r:' .. line.budget .. ':' .. line.period, -hold.reserve)
	end
end

local function cmp_sweep(now, max_age, memo_ttl)
	local stale = redis.call('ZRANGEBYSCORE', KEYS[2], '-inf', '(' .. cmp_str(now - max_age))
	for _, op in ipairs(stale) do
		local value = redis.call('HGET', KEYS[1], 'h:' .. op)
		if value then
			local hold = cmp_hold_parse(value)
			if hold.state == 'u' then
				cmp_release_unconfirmed(hold)
				redis.call('HDEL', KEYS[1], 'h:' .. op)
				cmp_memo(op, 's', memo_ttl)
			end
		end
		redis.call('ZREM', KEYS[2], op)
	end
end

local function cmp_present()
	return redis.call('HEXISTS', KEYS[1], 'version') == 1
end

local function cmp_admits()
	return cmp_present() and redis.call('HEXISTS', KEYS[1], 'rebuild') == 0
end

-- A Redis mutation after a rebuild's SQL transaction ended makes its pending publication stale.
local function cmp_invalidate_rebuild()
	local mark = redis.call('HGET', KEYS[1], 'rebuild')
	if mark and string.sub(mark, 1, 2) == 'r:' then
		redis.call('HSET', KEYS[1], 'rebuild', cmp_rebuild_mark('1', mark))
	end
end

local function cmp_enclave_hold_state(field, value, kind)
	local state, amount, reserve, at = string.match(value, '^([cpu])|' .. kind .. '|([1-9]%d*)|([1-9]%d*)|([1-9]%d*)|0$')
	local max = 2 ^ 53 - 1
	if state and amount == reserve and #amount <= 16 and tonumber(amount) <= max and #at <= 16 and tonumber(at) <= max
		and #field == 34 and string.match(field, '^h:[0-9a-f]+$') then
		return state, at
	end
end

-- The caller supplies only committed SQL interval claims while holding the network fence. Keep their
-- receipts with the observed amounts even when their operation rows or Redis holds disappear.
local function cmp_rebuild_record_terminal(terminal, starts, kind)
	if not next(starts) then
		return true
	end
	local mark = redis.call('HGET', KEYS[1], 'rebuild')
	local present = cmp_present()
	if not mark and present then
		return true
	end
	local manifest = cmp_rebuild_manifest(mark)
	if not manifest then
		return false
	end
	local changed = false
	for i = 1, #manifest, 3 do
		local field, witness, prior = manifest[i], manifest[i + 1], manifest[i + 2]
		local start = starts[field]
		if start then
			local observed = redis.call('HGET', KEYS[1], field)
			local receipt = terminal .. '|' .. start
			local state, at = cmp_enclave_hold_state(field, witness, kind)
			if (observed and observed ~= witness) or (state ~= 'c' and (state ~= 'p' or at ~= start))
				or (prior ~= '' and prior ~= receipt) then
				return false
			end
			if prior == '' then
				manifest[i + 2] = receipt
				changed = true
			end
			starts[field] = nil
		end
	end
	if not present then
		-- An incomplete projection does not drop surviving holds. Record their exact booked or void claim
		-- before the caller can retire its operation row.
		for field, start in pairs(starts) do
			local value = redis.call('HGET', KEYS[1], field)
			if value then
				local state, at = cmp_enclave_hold_state(field, value, kind)
				if state == 'c' or (state == 'p' and at == start) then
					table.insert(manifest, field)
					table.insert(manifest, value)
					table.insert(manifest, terminal .. '|' .. start)
					changed = true
				elseif state ~= 'u' then
					return false
				end
			end
		end
	end
	if changed then
		local tag = cmp_rebuild_mark_tag(mark)
		if not tag or string.sub(tag, 1, 2) == 'r:' then
			tag = '1'
		end
		redis.call('HSET', KEYS[1], 'rebuild', cmp_rebuild_mark_with_manifest(tag, manifest))
	end
	return true
end

local function cmp_lines(first)
	local count = cmp_int(ARGV[first], 'a line count')
	local lines = {}
	for i = 0, count - 1 do
		local at = first + 1 + 4 * i
		local letter = ARGV[at + 2]
		if letter ~= 'd' and letter ~= 'm' then
			return error('compute: a line period is d or m')
		end
		table.insert(lines, {subject = ARGV[at], budget = ARGV[at + 1], letter = letter, cap = cmp_int(ARGV[at + 3], 'a line cap')})
	end
	return lines
end

local function cmp_check_balance(class, amount)
	local state = cmp_get(1, 'state')
	local floor = 0
	if class == 'interval' then
		if state ~= 1 and state ~= 2 and state ~= 3 then
			return 'balance'
		end
		floor = cmp_get(1, 'floor')
	elseif state ~= 1 and state ~= 2 then
		return 'balance'
	end
	local promo = 0
	if class == 'search' then
		promo = cmp_get(1, 'promo')
	end
	local settled = cmp_get(1, 'settled')
	local unsettled = cmp_get(1, 'unsettled')
	local holds = cmp_get(1, 'holds')
	if settled - unsettled - holds - promo - amount < -floor then
		if -floor <= settled - unsettled - promo - amount then
			return 'held'
		end
		return 'balance'
	end
	return nil
end

-- a line's room in its period: what its cap leaves past the charges, and past the charges and every open
-- reservation, confirmed or not; a kind-21 raise lifts every budget of its subject for the period, never lowering one
-- (BAL-M12-16)
local function cmp_budget_room(line, periods)
	local period = periods[line.letter]
	local ki = cmp_budget_index(line.subject)
	local charged = cmp_get(ki, 'c:' .. line.budget .. ':' .. period)
	local reserved = cmp_get(ki, 'r:' .. line.budget .. ':' .. period) +
		cmp_get(1, 'ur:' .. line.subject .. ':' .. line.budget .. ':' .. period)
	local cap = line.cap
	local raised = cmp_get(ki, 'k:' .. period)
	if cap < raised then
		cap = raised
	end
	return cap - charged, cap - charged - reserved
end

local function cmp_check_budgets(lines, reserve, periods)
	local held = false
	for i, line in ipairs(lines) do
		local free, room = cmp_budget_room(line, periods)
		if free < reserve then
			return 'budget', i - 1
		end
		if room < reserve then
			held = true
		end
	end
	if held then
		return 'held'
	end
	return nil
end

-- costliest is a direct call's alone, nil for every other hold
local function cmp_take(op, kind, amount, reserve, lines, periods, now, costliest)
	local hold = {state = 'u', kind = kind, amount = amount, reserve = reserve, time = now, lines = {}, costliest = costliest}
	for _, line in ipairs(lines) do
		local period = periods[line.letter]
		table.insert(hold.lines, {subject = line.subject, budget = line.budget, period = period})
		cmp_add(1, 'ur:' .. line.subject .. ':' .. line.budget .. ':' .. period, reserve)
		redis.call('HSET', KEYS[1], 's:' .. line.subject, '1')
	end
	redis.call('HSET', KEYS[1], 'h:' .. op, cmp_hold_format(hold))
	cmp_add(1, 'holds', amount)
	cmp_direct_add(hold, 1)
	redis.call('ZADD', KEYS[2], cmp_str(now), op)
end

local function cmp_repeat_hold(op)
	local value = redis.call('HGET', KEYS[1], 'h:' .. op)
	if value then
		return {'taken', '0', cmp_str(cmp_hold_parse(value).time)}
	end
	if redis.call('HEXISTS', KEYS[1], 'c:' .. op) == 1 then
		return {'taken', '0', '0'}
	end
	local memo = redis.call('HGET', KEYS[1], 'x:' .. op)
	if memo == 'd' then
		return {'dropped', '0', '0'}
	end
	if memo then
		return {'void', '0', '0'}
	end
	return nil
end
`

// The prelude's source: for a hold script of another path, and for the private stack's tests of the classes no built
// path takes yet.
func ComputeHoldPrelude() string {
	return computeHoldPrelude
}

var (
	// A remote TEE call's hold (§9.7, step 2): its worst case against the balance, held down to zero and refused in
	// grace or worse, and its reservation against each budget line, taken unconfirmed.
	//
	// KEYS: the projection, the unconfirmed set, each line's subject's counters.
	// ARGV: op, kind, amount, reserve, unconfirmed max age ms, memo ttl ms, held retry ms, rebuild retry ms, the line
	// count, then per line its subject, budget, period letter (d or m) and cap.
	// Reply: {outcome, retry ms, time ms}: taken (time is the hold's Redis TIME), held (with its retry: the
	// projection absent or marked, or open holds or reservations in the way), balance, budget, whose reply adds a
	// fourth value, the index of the line refused; a repeat answers taken, or void or dropped once the operation was
	// released or booked.
	computeProjectionHoldScript = &operator.RedisScript{
		Name: "compute-projection-hold",
		Source: computeHoldPrelude + `
local op = ARGV[1]
local kind = ARGV[2]
local amount = cmp_int(ARGV[3], 'the amount')
local reserve = cmp_int(ARGV[4], 'the reserve')
local max_age = cmp_int(ARGV[5], 'the unconfirmed age')
local memo_ttl = cmp_int(ARGV[6], 'the memo ttl')
local lines = cmp_lines(9)
local now = cmp_now()
if not cmp_admits() then
	return {'held', ARGV[8], cmp_str(now)}
end
cmp_sweep(now, max_age, memo_ttl)
local first = cmp_repeat_hold(op)
if first then
	return first
end
local periods = cmp_periods(now)
local refused = cmp_check_balance('call', amount)
local refusedLine = nil
if not refused then
	refused, refusedLine = cmp_check_budgets(lines, reserve, periods)
end
if refused == 'held' then
	return {'held', ARGV[7], cmp_str(now)}
end
if refused == 'budget' then
	return {refused, '0', cmp_str(now), cmp_str(refusedLine)}
end
if refused then
	return {refused, '0', cmp_str(now)}
end
cmp_take(op, kind, amount, reserve, lines, periods, now)
return {'taken', '0', cmp_str(now)}
`,
	}

	// The handoff's confirm (D-BAL-13): once the operation's row committed, its hold's reservations move into its
	// subjects' counters and it leaves the unconfirmed set.
	//
	// KEYS: the projection, the unconfirmed set, the counters of every subject the hold may name.
	// ARGV: op, unconfirmed max age ms, memo ttl ms, counter ttl ms.
	// Reply: {outcome}: confirmed (a repeat too, and a hold already settled), void (released, or swept past its
	// age before this ran), dropped, absent (no projection, or no hold of this key).
	computeProjectionConfirmScript = &operator.RedisScript{
		Name: "compute-projection-confirm",
		Source: computeHoldPrelude + `
local op = ARGV[1]
local now = cmp_now()
if not cmp_present() then
	cmp_invalidate_rebuild()
	return {'absent'}
end
cmp_sweep(now, cmp_int(ARGV[2], 'the unconfirmed age'), cmp_int(ARGV[3], 'the memo ttl'))
local value = redis.call('HGET', KEYS[1], 'h:' .. op)
if not value then
	if redis.call('HEXISTS', KEYS[1], 'c:' .. op) == 1 then
		return {'confirmed'}
	end
	local memo = redis.call('HGET', KEYS[1], 'x:' .. op)
	if memo == 'd' then
		return {'dropped'}
	end
	if memo then
		return {'void'}
	end
	cmp_invalidate_rebuild()
	return {'absent'}
end
local hold = cmp_hold_parse(value)
if hold.state == 'c' or hold.state == 'p' then
	return {'confirmed'}
end
cmp_invalidate_rebuild()
local ttl = cmp_int(ARGV[4], 'the counter ttl')
for _, line in ipairs(hold.lines) do
	local ki = cmp_budget_index(line.subject)
	cmp_add_or_delete(1, 'ur:' .. line.subject .. ':' .. line.budget .. ':' .. line.period, -hold.reserve)
	cmp_add(ki, 'r:' .. line.budget .. ':' .. line.period, hold.reserve)
	cmp_touch(ki, now, ttl)
end
hold.state = 'c'
redis.call('HSET', KEYS[1], 'h:' .. op, cmp_hold_format(hold))
redis.call('ZREM', KEYS[2], op)
return {'confirmed'}
`,
	}

	// Settlement's first script (§9.7): the hold becomes an unsettled charge of the outcome's amount, never above the
	// hold for a kind held at its worst case (cap 1), each counter moving from reservation to charge, capped at the
	// reservation, which is that hold. A direct call (cap 0; BAL-M12-21) is charged the provider's whole charge, past its
	// reservation where it runs over, and every counter takes the whole of it, the network paying the overrun past its
	// budgets (Q-BAL-16 by the owner, QD-1678). With no hold, as after a sweep or a lost write, the charge is still
	// counted, at the periods of its start, since its row committed.
	//
	// KEYS: the projection, the unconfirmed set, the counters of every subject the operation names.
	// ARGV: op, kind, amount, cap at the hold (1 or 0), reserve, start ms, unconfirmed max age ms, memo ttl ms,
	// counter ttl ms, the line count, then per line its subject, budget, period letter and cap (unread).
	// Reply: {outcome}: settled (a repeat too), void (released before it settled), dropped (booked), absent (no
	// projection).
	computeProjectionSettleScript = &operator.RedisScript{
		Name: "compute-projection-settle",
		Source: computeHoldPrelude + `
local op = ARGV[1]
local kind = ARGV[2]
local amount = cmp_int(ARGV[3], 'the amount')
if cmp_interval_transfer_contains(redis.call('HGET', KEYS[1], 'rebuild'), op) then
	return {'held'}
end
local now = cmp_now()
if not cmp_present() then
	cmp_invalidate_rebuild()
	return {'absent'}
end
cmp_sweep(now, cmp_int(ARGV[7], 'the unconfirmed age'), cmp_int(ARGV[8], 'the memo ttl'))
if redis.call('HEXISTS', KEYS[1], 'c:' .. op) == 1 then
	return {'settled'}
end
local memo = redis.call('HGET', KEYS[1], 'x:' .. op)
if memo == 'd' then
	return {'dropped'}
end
if memo == 'v' then
	return {'void'}
end
cmp_invalidate_rebuild()
local charged = amount
local reserve
local lines
local value = redis.call('HGET', KEYS[1], 'h:' .. op)
if value then
	local hold = cmp_hold_parse(value)
	if ARGV[4] == '1' and hold.amount < charged then
		charged = hold.amount
	end
	if hold.state == 'u' then
		cmp_release_unconfirmed(hold)
		redis.call('ZREM', KEYS[2], op)
	else
		cmp_release_confirmed(hold)
	end
	redis.call('HDEL', KEYS[1], 'h:' .. op)
	reserve = hold.reserve
	lines = hold.lines
else
	reserve = cmp_int(ARGV[5], 'the reserve')
	local periods = cmp_periods(cmp_int(ARGV[6], 'the start'))
	lines = {}
	for _, line in ipairs(cmp_lines(10)) do
		table.insert(lines, {subject = line.subject, budget = line.budget, period = periods[line.letter]})
	end
end
local counted = charged
if ARGV[4] == '1' and reserve < counted then
	counted = reserve
end
local ttl = cmp_int(ARGV[9], 'the counter ttl')
for _, line in ipairs(lines) do
	local ki = cmp_budget_index(line.subject)
	if 0 < counted then
		cmp_add(ki, 'c:' .. line.budget .. ':' .. line.period, counted)
	end
	redis.call('HSET', KEYS[1], 's:' .. line.subject, '1')
	cmp_touch(ki, now, ttl)
end
cmp_add(1, 'unsettled', charged)
redis.call('HSET', KEYS[1], 'c:' .. op, kind .. '|' .. cmp_str(charged))
return {'settled'}
`,
	}

	// A release at no charge (§9.7): the hold and its reservations dropped, the operation remembered as voided.
	//
	// KEYS: the projection, the unconfirmed set, the counters of every subject the hold may name.
	// ARGV: op, unconfirmed max age ms, memo ttl ms, the exact committed void interval start or 0, enclave kind.
	// Reply: {outcome}: void (a repeat too, and one with no hold), settled (its charge stands: a settled operation
	// is never voided), dropped, absent (no projection) or held (unresolved projection evidence).
	computeProjectionVoidScript = &operator.RedisScript{
		Name: "compute-projection-void",
		Source: computeHoldPrelude + `
local op = ARGV[1]
if cmp_interval_transfer_contains(redis.call('HGET', KEYS[1], 'rebuild'), op) then
	return {'held'}
end
local now = cmp_now()
local starts = {}
if ARGV[4] ~= '0' then
	starts['h:' .. op] = ARGV[4]
end
local function record_void()
	return cmp_rebuild_record_terminal('v', starts, ARGV[5])
end
if not cmp_present() then
	cmp_invalidate_rebuild()
	if redis.call('HEXISTS', KEYS[1], 'h:' .. op) == 1 or redis.call('HEXISTS', KEYS[1], 'c:' .. op) == 1
		or not record_void() then
		return {'held'}
	end
	return {'absent'}
end
local memo_ttl = cmp_int(ARGV[3], 'the memo ttl')
cmp_sweep(now, cmp_int(ARGV[2], 'the unconfirmed age'), memo_ttl)
if redis.call('HEXISTS', KEYS[1], 'c:' .. op) == 1 then
	return {'settled'}
end
local memo = redis.call('HGET', KEYS[1], 'x:' .. op)
local value = redis.call('HGET', KEYS[1], 'h:' .. op)
if memo == 'd' then
	if value or not record_void() then
		return {'held'}
	end
	return {'dropped'}
end
if not record_void() then
	return {'held'}
end
if memo == 'v' and not value then
	return {'void'}
end
cmp_invalidate_rebuild()
if value then
	local hold = cmp_hold_parse(value)
	if hold.state == 'u' then
		cmp_release_unconfirmed(hold)
		redis.call('ZREM', KEYS[2], op)
	else
		cmp_release_confirmed(hold)
	end
	redis.call('HDEL', KEYS[1], 'h:' .. op)
end
cmp_memo(op, 'v', memo_ttl)
return {'void'}
`,
	}

	// Settlement's last script (§9.7): for a booked batch, each operation's unsettled charge dropped, a hold it still
	// held released with its charge counted, capped at the hold's reservation but for a direct call's, which counts
	// whole (QD-1678), and settled, promo, floor and state set from the committed account only when the version passed
	// is newer than the projection's.
	//
	// KEYS: the projection, the unconfirmed set, the counters of every subject the batch's operations name.
	// ARGV: version, settled, promo, floor, state, unconfirmed max age ms, memo ttl ms, counter ttl ms, the
	// operation count, then per operation its key, booked amount and committed interval start or 0, then enclave kind.
	// Reply: {outcome, dropped count, applied}: dropped, with how many charges it dropped and 1 where the account's
	// values were newer and taken; absent (no projection, which a rebuild makes).
	computeProjectionDropScript = &operator.RedisScript{
		Name: "compute-projection-drop",
		Source: computeHoldPrelude + `
local version = ARGV[1]
if not string.match(version, '^%d+$') or (1 < #version and string.sub(version, 1, 1) == '0') then
	return error('compute: the version is no decimal string')
end
local count = cmp_int(ARGV[9], 'the operation count')
local mark = redis.call('HGET', KEYS[1], 'rebuild')
local starts = {}
for i = 0, count - 1 do
	local at = 10 + 3 * i
	if cmp_interval_transfer_contains(mark, ARGV[at]) then
		return {'held', '0', '0'}
	end
	if ARGV[at + 2] ~= '0' then
		starts['h:' .. ARGV[at]] = ARGV[at + 2]
	end
end
if not cmp_rebuild_record_terminal('b', starts, ARGV[10 + 3 * count]) then
	return error('compute: cannot record the committed interval booking')
end
local now = cmp_now()
if not cmp_present() then
	cmp_invalidate_rebuild()
	return {'absent', '0', '0'}
end
local memo_ttl = cmp_int(ARGV[7], 'the memo ttl')
cmp_sweep(now, cmp_int(ARGV[6], 'the unconfirmed age'), memo_ttl)
local ttl = cmp_int(ARGV[8], 'the counter ttl')
local dropped = 0
local held = redis.call('HGET', KEYS[1], 'version')
local newer = #held < #version or (#held == #version and held < version)
if newer then
	cmp_invalidate_rebuild()
end
local invalidated = newer
for i = 0, count - 1 do
	local at = 10 + 3 * i
	local op = ARGV[at]
	local amount = cmp_int(ARGV[at + 1], 'a booked amount')
	local charge = redis.call('HGET', KEYS[1], 'c:' .. op)
	local value = redis.call('HGET', KEYS[1], 'h:' .. op)
	if not invalidated and (charge or value or redis.call('HGET', KEYS[1], 'x:' .. op) ~= 'd') then
		cmp_invalidate_rebuild()
		invalidated = true
	end
	if charge then
		cmp_add(1, 'unsettled', -cmp_int(cmp_split(charge, '|')[2], 'a charge'))
		redis.call('HDEL', KEYS[1], 'c:' .. op)
		dropped = dropped + 1
	end
	if value then
		local hold = cmp_hold_parse(value)
		if hold.state == 'u' then
			cmp_release_unconfirmed(hold)
			redis.call('ZREM', KEYS[2], op)
		else
			cmp_release_confirmed(hold)
		end
		redis.call('HDEL', KEYS[1], 'h:' .. op)
		local counted = amount
		if not hold.costliest and hold.reserve < counted then
			counted = hold.reserve
		end
		for _, line in ipairs(hold.lines) do
			local ki = cmp_budget_index(line.subject)
			if 0 < counted then
				cmp_add(ki, 'c:' .. line.budget .. ':' .. line.period, counted)
			end
			cmp_touch(ki, now, ttl)
		end
	end
	cmp_memo(op, 'd', memo_ttl)
end
local applied = '0'
if newer then
	redis.call('HSET', KEYS[1], 'version', version, 'settled', ARGV[2], 'promo', ARGV[3], 'floor', ARGV[4], 'state', ARGV[5])
	applied = '1'
end
return {'dropped', cmp_str(dropped), applied}
`,
	}

	// A lost cache's rebuild (§9.7, D-BAL-13): the whole projection, its holds, unsettled charges and counters,
	// written from a snapshot read under the network's fence. Reset the declared projection data while keeping
	// the mark and its witnesses until publication finishes.
	//
	// KEYS: the projection, the unconfirmed set, the counters of every subject the snapshot names or the projection
	// listed.
	// ARGV: version, settled, promo, floor, state, accrued, counter ttl ms, the hold count, then per hold its key,
	// kind, amount, reserve, costliest worst case (a direct call's, which dx and ds take back; 0 for every other hold),
	// time ms and line count, then per line its subject, budget and period letter; the charge
	// count, then per charge its key, kind and amount; the counter count, then per counter its subject, budget,
	// period (d:YYYYMMDD or m:YYYYMM) and charged amount; the raise count, then per raise in force its subject, period
	// and raised cap (BAL-M12-16); the web search clause's version accepted, then the rebuild generation followed by
	// each witnessed interval's key, current hold value (empty for missing) and keep bit, and the interval count.
	// Reply: {rebuilt} or {held}.
	computeProjectionRebuildScript = &operator.RedisScript{
		Name: "compute-projection-rebuild",
		Source: computeHoldPrelude + `
local version = ARGV[1]
if not string.match(version, '^%d+$') or (1 < #version and string.sub(version, 1, 1) == '0') then
	return error('compute: the version is no decimal string')
end
local evidence_count = cmp_int(ARGV[#ARGV], 'the interval evidence count')
local generation_at = #ARGV - 3 * evidence_count - 1
local generation = ARGV[generation_at]
local survivors = {}
local mark = redis.call('HGET', KEYS[1], 'rebuild')
if cmp_interval_transfer_tag(mark) then
	return {'held'}
end
if generation == '' then
	if redis.call('EXISTS', KEYS[1]) == 1 then
		return {'held'}
	end
elseif mark ~= generation then
	return {'held'}
end
for i = 0, evidence_count - 1 do
	local at = generation_at + 1 + 3 * i
	local field = 'h:' .. ARGV[at]
	local value = ARGV[at + 1]
	local expected = value ~= '' and value or false
	if redis.call('HGET', KEYS[1], field) ~= expected then
		-- Keep the witnesses available for the next fenced SQL adjudication.
		redis.call('HSET', KEYS[1], 'rebuild', cmp_rebuild_mark('1', generation))
		return {'held'}
	end
	if ARGV[at + 2] == '1' then
		local hold = cmp_hold_parse(value)
		if hold.state ~= 'p' or redis.call('HEXISTS', KEYS[1], 'c:' .. ARGV[at]) == 1
			or redis.call('HEXISTS', KEYS[1], 'x:' .. ARGV[at]) == 1 then
			redis.call('HSET', KEYS[1], 'rebuild', cmp_rebuild_mark('1', generation))
			return {'held'}
		end
		table.insert(survivors, {field = field, value = value, amount = hold.amount})
	end
end
local incomplete = '1'
if evidence_count > 0 then
	incomplete = cmp_rebuild_mark('interval-recovery', generation)
end
redis.call('HSET', KEYS[1], 'rebuild', incomplete)
redis.call('PERSIST', KEYS[1])
for _, field in ipairs(redis.call('HKEYS', KEYS[1])) do
	if field ~= 'rebuild' then
		redis.call('HDEL', KEYS[1], field)
	end
end
for i = 2, #KEYS do
	redis.call('DEL', KEYS[i])
end
redis.call('HSET', KEYS[1], 'version', version, 'settled', ARGV[2], 'promo', ARGV[3], 'floor', ARGV[4], 'state', ARGV[5],
	'accrued', ARGV[6], 'unsettled', '0', 'holds', '0')
local ttl = cmp_int(ARGV[7], 'the counter ttl')
local at = 8
local count = cmp_int(ARGV[at], 'the hold count')
at = at + 1
for _ = 1, count do
	local op = ARGV[at]
	local hold = {
		state = 'c', kind = ARGV[at + 1], amount = cmp_int(ARGV[at + 2], 'a hold amount'),
		reserve = cmp_int(ARGV[at + 3], 'a hold reserve'), time = cmp_int(ARGV[at + 5], 'a hold time'), lines = {},
	}
	local costliest = cmp_int(ARGV[at + 4], 'a hold costliest worst case')
	if 0 < costliest then
		hold.costliest = costliest
	end
	local periods = cmp_periods(hold.time)
	local lineCount = cmp_int(ARGV[at + 6], 'a hold line count')
	at = at + 7
	for _ = 1, lineCount do
		local letter = ARGV[at + 2]
		if letter ~= 'd' and letter ~= 'm' then
			return error('compute: a line period is d or m')
		end
		local line = {subject = ARGV[at], budget = ARGV[at + 1], period = periods[letter]}
		table.insert(hold.lines, line)
		cmp_add(cmp_budget_index(line.subject), 'r:' .. line.budget .. ':' .. line.period, hold.reserve)
		redis.call('HSET', KEYS[1], 's:' .. line.subject, '1')
		at = at + 3
	end
	redis.call('HSET', KEYS[1], 'h:' .. op, cmp_hold_format(hold))
	cmp_add(1, 'holds', hold.amount)
	cmp_direct_add(hold, 1)
end
for _, survivor in ipairs(survivors) do
	redis.call('HSET', KEYS[1], survivor.field, survivor.value)
	cmp_add(1, 'holds', survivor.amount)
end
count = cmp_int(ARGV[at], 'the charge count')
at = at + 1
for _ = 1, count do
	local amount = cmp_int(ARGV[at + 2], 'a charge amount')
	redis.call('HSET', KEYS[1], 'c:' .. ARGV[at], ARGV[at + 1] .. '|' .. cmp_str(amount))
	cmp_add(1, 'unsettled', amount)
	at = at + 3
end
count = cmp_int(ARGV[at], 'the counter count')
at = at + 1
for _ = 1, count do
	local period = ARGV[at + 2]
	if not string.match(period, '^[dm]:%d+$') then
		return error('compute: a counter period is d:YYYYMMDD or m:YYYYMM')
	end
	cmp_add(cmp_budget_index(ARGV[at]), 'c:' .. ARGV[at + 1] .. ':' .. period, cmp_int(ARGV[at + 3], 'a counter'))
	redis.call('HSET', KEYS[1], 's:' .. ARGV[at], '1')
	at = at + 4
end
count = cmp_int(ARGV[at], 'the raise count')
at = at + 1
for _ = 1, count do
	local period = ARGV[at + 1]
	if not string.match(period, '^[dm]:%d+$') then
		return error('compute: a raise period is d:YYYYMMDD or m:YYYYMM')
	end
	local raised = cmp_int(ARGV[at + 2], 'a raised cap')
	local ki = cmp_budget_index(ARGV[at])
	if cmp_get(ki, 'k:' .. period) < raised then
		redis.call('HSET', KEYS[ki], 'k:' .. period, cmp_str(raised))
	end
	redis.call('HSET', KEYS[1], 's:' .. ARGV[at], '1')
	at = at + 3
end
local clause = cmp_int(ARGV[at], 'the clause version')
if 0 < clause then
	redis.call('HSET', KEYS[1], 'search_clause', cmp_str(clause))
end
for i = 3, #KEYS do
	if redis.call('EXISTS', KEYS[i]) == 1 then
		redis.call('PEXPIRE', KEYS[i], ttl)
	end
end
redis.call('HDEL', KEYS[1], 'rebuild')
return {'rebuilt'}
`,
	}

	// The mark a possibly lost projection carries until its rebuild (§9.7): admit nothing.
	//
	// KEYS: the projection. Reply: {marked}.
	computeProjectionMarkScript = &operator.RedisScript{
		Name: "compute-projection-mark",
		Source: computeRebuildMarkPrelude + `
local mark = redis.call('HGET', KEYS[1], 'rebuild')
local tag = cmp_rebuild_mark_tag(mark)
local transfer = cmp_interval_transfer_tag(mark)
if transfer then
	if tag == transfer then
		redis.call('HSET', KEYS[1], 'rebuild', cmp_rebuild_mark('1:' .. transfer, mark))
	end
elseif not tag or tag == '1' or string.sub(tag, 1, 2) == 'r:' then
	redis.call('HSET', KEYS[1], 'rebuild', cmp_rebuild_mark('1', mark))
end
return {'marked'}
`,
	}

	// A kind-21 raise's cap into its subject's counters (BAL-M12-16): k:<period>, every budget of the subject for that
	// UTC day or month capped at the larger of its line's own and this, never lowering a cap the field holds; a raise of
	// a period past this one and the last writes nothing, as the prune would drop it. A marked projection takes it too,
	// since the raise's row committed before this ran and the rebuild that clears the mark reads it under the network's
	// fence; an absent one takes it from that rebuild.
	//
	// KEYS: the projection, the unconfirmed set (unread), the subject's counters.
	// ARGV: subject, period (d:YYYYMMDD or m:YYYYMM), raised cap, counter ttl ms.
	// Reply: {outcome}: raised (a repeat too, and a cap the field already held), absent (no projection).
	computeProjectionRaiseScript = &operator.RedisScript{
		Name: "compute-projection-raise",
		Source: computeHoldPrelude + `
local now = cmp_now()
if not cmp_present() then
	cmp_invalidate_rebuild()
	return {'absent'}
end
local period = ARGV[2]
if not string.match(period, '^[dm]:%d+$') then
	return error('compute: a raise period is d:YYYYMMDD or m:YYYYMM')
end
local raised = cmp_int(ARGV[3], 'the raised cap')
local ttl = cmp_int(ARGV[4], 'the counter ttl')
local ki = cmp_budget_index(ARGV[1])
local periods = cmp_periods(now)
if period ~= periods.d and period ~= periods.pd and period ~= periods.m and period ~= periods.pm then
	return {'raised'}
end
local raise = cmp_get(ki, 'k:' .. period) < raised
if raise or redis.call('HEXISTS', KEYS[1], 's:' .. ARGV[1]) == 0 then
	cmp_invalidate_rebuild()
end
if raise then
	redis.call('HSET', KEYS[ki], 'k:' .. period, cmp_str(raised))
end
redis.call('HSET', KEYS[1], 's:' .. ARGV[1], '1')
cmp_touch(ki, now, ttl)
return {'raised'}
`,
	}

	// The projection's summary, for admission's and the states' readers (§9.7): no hold or charge field.
	//
	// KEYS: the projection.
	// Reply: {version, rebuild, settled, unsettled, holds, promo, floor, accrued, state}, nil for a field it lacks.
	computeProjectionReadScript = &operator.RedisScript{
		Name: "compute-projection-read",
		Source: `
return redis.call('HMGET', KEYS[1], 'version', 'rebuild', 'settled', 'unsettled', 'holds', 'promo', 'floor', 'accrued', 'state')
`,
	}

	// What subjects' budgets of one name count in a UTC day and month, read in one step with the projection's version
	// and rebuild mark, so counters a lost projection took with it never read as an unspent budget.
	//
	// KEYS: the projection, then each subject's counters.
	// ARGV: the budget's name, the day's field and the month's.
	// Reply: {version, rebuild}, then per subject its day's reservations and charges and its month's, nil for none.
	computeProjectionBudgetReadScript = &operator.RedisScript{
		Name: "compute-projection-budget-read",
		Source: `
local reply = redis.call('HMGET', KEYS[1], 'version', 'rebuild')
for i = 2, #KEYS do
	local counted = redis.call('HMGET', KEYS[i], 'r:' .. ARGV[1] .. ':' .. ARGV[2], 'c:' .. ARGV[1] .. ':' .. ARGV[2],
		'r:' .. ARGV[1] .. ':' .. ARGV[3], 'c:' .. ARGV[1] .. ':' .. ARGV[3])
	for j = 1, 4 do
		table.insert(reply, counted[j])
	end
end
return reply
`,
	}
)
