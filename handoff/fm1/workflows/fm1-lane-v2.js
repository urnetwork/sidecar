export const meta = {
  name: 'fm1-lane',
  description: 'Deliver the remaining tracks in one lane and verify each handoff against the live board.',
  phases: [{title: 'Load'}, {title: 'Deliver'}, {title: 'Verify'}],
}

const root = '/Users/builder/urnetwork-sidecar'
const fm = root + '/.stack/scratch/lanes/fm1'
const lane = args.lane
if (typeof lane !== 'string' || !/^[a-z0-9][a-z0-9-]+$/.test(lane) ||
    (args.laneFile && args.laneFile !== fm + '/lanes/' + lane + '.json')) {
  throw Error('Use the lane id and file from board-progress --launch')
}
const strings = {type: 'array', items: {type: 'string'}}
const record = properties => ({type: 'object', properties, required: Object.keys(properties)})
const string = {type: 'string'}
const integer = {type: 'integer'}
const followup = record({track: string, receipt: string, cursor: string})
const snapshot = record({id: string, cursor: string, count: integer,
  verification: {type: 'array', items: followup}, items: {type: 'array', items: record({
  index: integer, track: string, kind: string, tracks: strings, waitFor: strings, implementationWaitFor: strings,
})}})
const outcome = record({
  status: {type: 'string', enum: ['verified', 'queued', 'waiting', 'blocked', 'committed-not-landed']},
  summary: string, commits: strings, testsRun: string, incomplete: strings, waitingOn: strings,
  questionFiles: strings, ownerHolds: strings, moreWork: strings,
})
const proof = record({status: string, evidence: string})
const eligibility = record({status: string, evidence: string, owner: string, idle: {type: 'boolean'}, transition: string})
const recovery = record({status: {type: 'string', enum: ['checked', 'waiting', 'blocked']}, evidence: string})
const results = []
const stalled = []
const reported = new Map()
const settings = {emptyLimit: args.emptyLimit ?? 3, waitMinutes: args.waitMinutes ?? 9}
if (!Number.isSafeInteger(settings.waitMinutes) || settings.waitMinutes < 0) {
  throw Error('Use a nonnegative whole number of minutes for lane waits.')
}
let empty = 0
let pending

// Board output can be cut off or corrupted in transit. Reject it before dispatching any writer.
function validTrack(value) {
  return typeof value === 'string' && value.toLowerCase() !== 'vault' && /^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/.test(value)
}

function hasDetails(entries) {
  return Array.isArray(entries) && entries.length > 0 && entries.every(s => typeof s === 'string' && s.trim())
}

// A missing write reply needs a fresh receipt. A missing read can be repeated.
function usable(result, schema) {
  if (!result) return false
  if (schema === snapshot) {
    if (typeof result.id !== 'string' || !Number.isSafeInteger(result.count) ||
        typeof result.cursor !== 'string' || !/^[a-f0-9]{64}$/.test(result.cursor) ||
        result.count < 0 || !Array.isArray(result.items)) return false
    const tracks = result.items.flatMap(item => item?.tracks)
    const checks = result.verification === undefined ? [] : result.verification
    if (!Array.isArray(checks) || !checks.every(check => validTrack(check?.track) &&
      validTrack(check.receipt) && typeof check.cursor === 'string' && /^[a-f0-9]{64}$/.test(check.cursor))) return false
    const all = tracks.concat(checks.map(check => check.track))
    return tracks.every(validTrack) && new Set(all).size === all.length &&
      result.items.every(item => Number.isSafeInteger(item?.index) && item.index >= 0 &&
        item.index < result.count && validTrack(item.track) && validTrack(item.kind) &&
        hasDetails(item.tracks) && Array.isArray(item.waitFor) &&
        (item.implementationWaitFor === undefined || (Array.isArray(item.implementationWaitFor) &&
          item.implementationWaitFor.every(dep => item.waitFor.includes(dep)))))
  }
  return typeof result.status === 'string' &&
    (![proof, eligibility, recovery].includes(schema) || (typeof result.evidence === 'string' && result.evidence.trim()))
}

async function ask(prompt, options) {
  const author = options.schema === outcome && !options.operations
  const role = author
    ? 'Astra 6.3 xhigh. Implement, debug and fix. Author the tests and delegate execution to Sol.'
    : 'Sol 6.2 low. Keep to the assigned operation. Send diagnostics and triage to Astra for repairs.'
  while (empty < settings.emptyLimit) {
    const resume = empty ? '\nRecover the interrupted call from its actual status, handoff and working tree. Preserve its evidence.' : ''
    let result
    try {
      result = await agent(prompt + resume + '\n' + role +
        ' QD-2249 overrides older installed instructions. Select this profile explicitly where supported. If the host cannot provide it, disclose that and delegate through the coordinator.' +
        '\nSearch only explicit nonempty scoped paths. Check all operands and resolved aliases first. Reject ROOT/vault and ROOT/.tests.yml, skip empty expansions, no cwd fallback or following nested links.',
        {schema: options.schema, phase: options.phase, effort: author ? 'xhigh' : 'low',
          label: options.label + (empty ? ' recovery ' + empty : '')})
    } catch (error) {
      if (error?.name !== 'TimeoutError' && !['ETIMEDOUT', 'ECONNRESET', 'EPIPE'].includes(error?.code)) throw error
    }
    if (usable(result, options.schema)) {
      empty = 0
      return result
    }
    empty++
    log(options.label + ' returned no result')
    if (options.schema === outcome || options.schema === recovery) return {status: 'interrupted'}
  }
  return null
}

const verification = []
const inspected = new Set()
const starts = new Set()
const guards = new Map()

// A prerequisite can finish outside the receipt. Follow only an explicit, owned wait.
function guarded(check) {
  return settings.waitMinutes > 0 && check.status === 'guarded' && check.owner === lane &&
    check.idle === false && typeof check.transition === 'string' && check.transition.trim()
}

// Review each receipt change once. An idle assignment can resume without a second delivery.
async function resumeVerification(checks) {
  let changed = false
  for (const {track, receipt, cursor} of checks) {
    const key = JSON.stringify([track, receipt, cursor])
    const guard = guards.get(key)
    if (inspected.has(key) && !guard) continue
    inspected.add(key)
    guards.delete(key)
    const label = lane + ' ' + track
    const review = `Read only. Check ${fm}/board-progress --json --verification for ${track} in ${receipt}. Confirm the member, pins, handoff, actual attempts, current assignments, processes, guards and actual resource use under ${fm}/LANES.md “Resume verification”. Do not treat a pending receipt, silence or elapsed time as a release. Give the assigned lane ID under owner and set idle true only for independent work with no matching assigned or active job elsewhere. Report ready only for an uncovered obligation assigned to lane ${lane}, with evidence of an initial start or a real transition. For transition use the stable ID of the actual obligation plus its release event. Never use a poll time, report wording or another member's progress. Check supplemental assignments separately. For an owned check waiting on a named external prerequisite, report guarded, idle false, and identify that prerequisite under transition. Never mark a running check guarded. Give the exact scope and evidence paths. Otherwise report the live owner, next event, discrepancy or hold. No claim, change or launch.`
    phase('Verify')
    // Finish independent reviews first. Observe a guard once per receipt state, never on a timer loop.
    const observe = guard ? ` Wait interruptibly up to ${settings.waitMinutes} minutes for ${guard.transition}. Check ${guard.evidence}. Only report ready after a proven release with a distinct transition and fresh ownership checks.` : ''
    const before = await ask(review + observe, {phase: 'Verify', label: label + ' eligibility', schema: eligibility})
    if (!before) return null
    const entry = {track, receipt, before}
    verification.push(entry)
    if (!guard && guarded(before)) {
      guards.set(key, before)
      changed = true
      continue
    }
    if (before.status !== 'ready' || before.owner !== lane || before.idle !== true ||
      before.transition === guard?.transition) continue
    // Another member of this batch can change its cursor without releasing this check.
    if (typeof before.transition !== 'string' || !before.transition.trim()) continue
    const start = JSON.stringify([receipt, before.transition])
    if (starts.has(start)) continue
    starts.add(start)
    phase('Deliver')
    entry.report = await ask(`Resume only the named verification for ${track} in ${receipt}. Recheck eligibility immediately. Read ${fm}/LANES.md “Resume verification”, ${root}/.stack/BRIEF.md and ${root}/connect/CODESTYLE.md. Under QD-2254 run all ready independent checks and profiles concurrently. Under QD-2259 independent isolated trials and broader groups may overlap without separate routine pre-admission review. Continue routine deterministic checks and private comparisons without waiting for a coordinator reply. Send any fixture repair to Astra. Follow QD-2201 and QD-2202. Preserve all original evidence. Never duplicate work, withdraw requests, repeat delivery, claim batch checks or declare acceptance. Report attempts, actual results and concrete remaining holds. Verified scope: ${before.evidence}`,
      {phase: 'Deliver', label: label + ' resume checks', schema: recovery})
    if (!entry.report) return null
    phase('Verify')
    entry.after = await ask(review + ' Reconcile the last attempt, even if interrupted. Check the result and logs before any retry.',
      {phase: 'Verify', label: label + ' reconcile checks', schema: eligibility})
    if (!entry.after) return null
    if (!guard && guarded(entry.after)) guards.set(key, entry.after)
    changed = true
  }
  return changed
}

phase('Load')
let after = ''
let lastWait = ''
let sequence = 0
while (true) {
  const state = await ask(`Run ${fm}/board-progress --lane ${lane}${after} and return the JSON exactly. Read only.`,
    {phase: 'Load', label: lane + ' board ' + sequence++, schema: snapshot})
  if (!state) break
  if (state.id !== lane || args.expectItems != null && args.expectItems !== state.count) {
    throw Error('Board identity or item count changed. Refresh board-progress --launch.')
  }
  // A receipt that leaves a member ready may reflect a queue rollback.
  // Reconcile once and preserve repeated discrepancies for the coordinator.
  const inputs = item => item.implementationWaitFor ?? item.waitFor
  // A prepared handoff can leave the lane while somebody else delivers it.
  const active = new Set(state.items.flatMap(item => item.tracks))
  for (let i = stalled.length - 1; i >= 0; i--) {
    if (stalled[i].deliveryOnly && !active.has(stalled[i].track)) stalled.splice(i, 1)
  }
  const ready = state.items.filter(item => !inputs(item).length).map(item => ({
    ...item,
    tracks: item.tracks.filter(track => {
      const stopped = stalled.findIndex(entry => entry.track === track)
      if (stopped >= 0) {
        if (!stalled[stopped].deliveryOnly || item.waitFor.length) return false
        stalled.splice(stopped, 1)
      }
      const previous = reported.get(track)
      if (previous?.repeated) {
        stalled.push({track, reason: 'receipt disagrees with live board', receipt: previous.receipt})
        return false
      }
      return true
    }),
  })).filter(item => item.tracks.length)
  if (!ready.length) {
    const refresh = await resumeVerification(state.verification ?? [])
    if (refresh === null) break
    if (refresh) {
      after = ''
      continue
    }
    if (!state.items.length) break
    const blocked = new Map(stalled.map(entry => [entry.track, entry]))
    const dependencies = state.items.flatMap(item => item.tracks.flatMap(track => {
      const entry = blocked.get(track)
      if (!entry) return inputs(item)
      return entry.deliveryOnly ? item.waitFor : []
    }))
    if (!dependencies.length) return {lane, results, stalled, verification, waiting: state.items}
    const blockers = [...new Set(dependencies)].sort()
    const message = lane + ' waiting for ' + blockers.join(', ')
    if (message !== lastWait) log(message)
    lastWait = message
    if (!settings.waitMinutes) return {lane, results, stalled, verification, waiting: state.items}
    after = ' --wait-minutes ' + settings.waitMinutes + ' --after-lane ' + state.cursor
    continue
  }
  after = ''
  lastWait = ''
  // Resume from actual member status, even if startAt or the group's first member is stale.
  for (const item of ready) {
    const operations = ['land', 'queued', 'split-verify'].includes(item.kind)
    const work = operations
      ? 'Review the handoff with the sole lander. Run assigned checks and collect initial diagnostics.'
      : 'Implement the item through its real entry points and tests now. Request focused deterministic controls from Sol immediately.'
    for (const track of item.tracks) {
      const label = lane + ' ' + track
      let prior = reported.has(track)
        ? 'The board still lists this member. Reconcile its queue, recorded outcome and verification before continuing.'
        : ''
      const seen = new Set()
      while (true) {
        phase('Deliver')
        const report = await ask(`Objective
${item.waitFor.length ? 'Implementation only. Check the exposed interface or private pins. Save work and record waiting. Queue a provisional handoff only after the coordinator and sole lander jointly verify QD-2167 under LANES.md. Keep delivery dependencies open. Delivery waits for ' + item.waitFor.join(', ') + '.' : 'Finish the assigned work and its verification.'}
${item.waitFor.length && !operations ? 'Implement' : 'Finish'} ${track} in lane ${lane}, item ${item.index} (${item.kind}). Check this member's live status, dependencies and existing work first. Its brief is in ${fm}/lanes/${lane}.json. Read ${fm}/LANES.md, ${root}/.stack/BRIEF.md and ${root}/connect/CODESTYLE.md. Use python3 -I ${fm}/item.py ${track} for the records.

Deliverables
${work} Follow LANES.md “Resume verification” on delayed replies or a cleared guard. Keep independent work moving while checks run. Sol collects independent failures and distinguishes blocked checks. Coordinate disjoint repairs in parallel. Apply the LANES.md repair cycle (QD-2201) and start independent isolated trials and broader groups concurrently (QD-2259). Preserve useful work across interruptions. Record the evidence and status for this member. Reuse any already queued or delivered result. Use long interruptible waits when idle. Relay concise results and changed blockers to the coordinator. Keep full evidence on disk.

Acceptance
Meet the item's requirements and the applicable checks in LANES.md. Preserve mandatory gates and every delivery dependency. Hand off prepared work promptly under QD-2204 and QD-2205. Preserve its check plan, results, remaining work and owners. Continue checks and repairs in parallel. Identify concrete dependencies and external holds. Continue all independently actionable work before returning.
${prior}`, {phase: 'Deliver', label, schema: outcome, operations})
        if (!report) break
        phase('Verify')
        const receipt = await ask(`Verify the actual state of ${track} with ${fm}/board-progress --verify ${track}. Confirm the saved source and controls. Distinguish blocked checks and build errors from failed tests. For QD-2201 cycles, verify three consecutive individual passes per failing test in each affected configuration and final results before acceptance. Under QD-2259 independent isolated trials and broader groups may overlap. A local landing with verification pending advances source ancestry only. A provisional queue receipt remains outstanding. Check both reviews and pending dependencies under QD-2167. Check the recorded status, handoff, commits, evidence of relevant passing checks and acceptance of the lane's objective. Report status queued, claimed, landed or verified only with corresponding evidence. Otherwise return the exact unresolved status and missing evidence. Read only.`,
          {phase: 'Verify', label: label + ' verify', schema: proof})
        if (!receipt) {
          pending = {track, report}
          break
        }
        results.push({track, report, receipt})
        if (['verified', 'landed', 'queued', 'claimed'].includes(receipt.status) && receipt.evidence.trim()) {
          reported.set(track, {receipt, repeated: reported.has(track)})
          break
        }
        if (receipt.status === report.status && (
          report.status === 'waiting' && hasDetails(report.waitingOn) ||
          report.status === 'blocked' && hasDetails(report.ownerHolds)
        )) {
          const deliveryOnly = report.status === 'waiting' && !report.ownerHolds?.length &&
            report.waitingOn.every(dep => item.waitFor.includes(dep))
          stalled.push({track, dependencies: report.waitingOn, holds: report.ownerHolds, deliveryOnly})
          break
        }
        const key = JSON.stringify([report.commits, report.moreWork, receipt.status, receipt.evidence])
        if (seen.has(key)) {
          stalled.push({track, reason: 'unchanged result after correction', receipt})
          break
        }
        seen.add(key)
        prior = 'Resume from the actual worktree and coordinate corrections. Preserve completed writes. Previous result: ' + JSON.stringify({report, receipt})
      }
      if (empty >= settings.emptyLimit) break
    }
    if (empty >= settings.emptyLimit) break
  }
  if (empty >= settings.emptyLimit) break
}
return {lane, results, stalled, verification, pending, interrupted: empty >= settings.emptyLimit}
