export const meta = {
  name: 'fm1-batch-lander',
  description: 'Integrate the queue in order, qualify the combined change and verify each receipt.',
  phases: [{title: 'Claim'}, {title: 'Batch'}, {title: 'Verify'}],
}

const root = '/Users/builder/urnetwork-sidecar'
const fm = root + '/.stack/scratch/lanes/fm1'
const queue = root + '/.stack/state/fm1/landq'
const strings = {type: 'array', items: {type: 'string'}}
const record = properties => ({type: 'object', properties, required: Object.keys(properties)})
const claim = record({tracks: strings, next: {type: 'integer'}, complete: {type: 'boolean'}, error: {type: 'string'}})
const result = record({landed: strings, dropped: strings, commits: strings, checks: {type: 'string'}, notes: {type: 'string'}})
const validation = record({missing: strings, evidence: {type: 'string'}})
const batches = []
let next = args.start ?? 1
let idle = 0
const settings = {maxIdle: args.maxIdle ?? Infinity, recoveries: args.recoveries ?? 3}

// A lost claim can be read again. A lost audit gives no reason to repeat a merge.
let sequence = 0
async function request(prompt, options) {
  try {
    return await agent(prompt, {...options, effort: 'xhigh'})
  } catch (error) {
    if (error?.name !== 'TimeoutError' && !['ETIMEDOUT', 'ECONNRESET', 'EPIPE'].includes(error?.code)) throw error
    return null
  }
}

async function observe(prompt, options, usable) {
  let response
  for (let retry = 0; retry <= settings.recoveries; retry++) {
    response = await request(prompt, {...options, label: options.label + ' ' + sequence++})
    if (response && usable(response)) return response
    log(options.label + ' needs reconciliation: ' + (response?.error || 'missing evidence'))
  }
  return {error: response?.error || 'missing ' + options.phase + ' evidence'}
}

// Validate the whole claim before sending its names into a delivery prompt.
function usableClaim(value) {
  return !value.error && Number.isSafeInteger(value.next) && value.next > 0 &&
    (value.complete === undefined || typeof value.complete === 'boolean') &&
    Array.isArray(value.tracks) && new Set(value.tracks).size === value.tracks.length &&
    value.tracks.every(track => typeof track === 'string' && track.toLowerCase() !== 'vault' && /^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/.test(track))
}

while (idle < settings.maxIdle) {
  phase('Claim')
  const take = await observe(`Run ${fm}/landq-batch-claim --max 30 --minutes 9 --json as the sole lander. Return its JSON exactly. If the command fails, report its error and no tracks.`,
    {phase: 'Claim', label: 'claim ' + next, schema: claim}, usableClaim)
  if (take.error) return {batches, interrupted: true, error: take.error}
  if (!take.tracks.length) {
    if (take.complete) break
    idle++
    continue
  }
  idle = 0
  const members = take.tracks
  const batch = 'land-batch-' + Math.max(next, take.next)
  next = Math.max(next, take.next) + 1
  let correction = ''
  const gaps = new Set()
  while (true) {
    phase('Batch')
    const report = await request(`Objective
Deliver ${batch} for ${members.join(', ')} in that order. Apply ${fm}/LANES.md, ${root}/.stack/BRIEF.md, ${root}/connect/CODESTYLE.md and FINALIZE2 §§5,7. Reconcile actual branches, BATCH.md and ${queue} before resuming. Never repeat a completed landing or task-draft. Use long interruptible waits when idle. Relay concise results and changed blockers to the coordinator. Keep full evidence on disk.

Deliverables
Read each claimed entry and LAND-HANDOFF.md. Check dependencies, use track-new for the union of repos, merge sc/<track> with --no-ff and rerere enabled in order and regenerate shared outputs. Keep both intents. Defer an unsatisfied dependency. Correct integration faults, recheck, and rebuild a fresh suffixed batch without any unsafe member, including its changes in earlier repos.

Acceptance
Under QD-2121, reuse only passing checks with identical inputs, settings, tools, profile, selectors and coverage. Keep track-specific gates and the full final pass. Build and vet each affected Go module in both profiles once per candidate, add root rules, wasm vet when needed, fast rules and named platform checks. Under QD-1959, run the shared 2c selector from LANES.md on the combined sidecar Go tree under heavy-slot. A lane may leave that selector to the batch. Associate its log with each member and repeat it on a changed batch. Repair failures before landing. Confirm track-land --merge and ancestry per repo. Record task-draft, done landed with commits, then move each claimed receipt to done/. Record the reason for a drop and requeue it, or move a repeated drop to failed/ with a reason and committed-not-landed status. Record all members, conflicts, fixes, checks, drops, commits and outcomes in ${root}/.stack/scratch/${batch}/BATCH.md, naming the final candidate.
Apply QD-1993 to declared shared full landchecks. Freeze bases, members, generated inputs, merged heads and companion pins. Prove the union of individual and merged requirements per LANES.md and link each result to the member. Repeat full verification after any input or membership change. No landing with incomplete coverage.
${correction}`, {phase: 'Batch', label: batch, schema: result})
    phase('Verify')
    const audit = await observe(`Read only. Compare ${batch}/BATCH.md under ${root}/.stack/scratch with every original member ${members.join(', ')}. For each, verify its recorded repo commits and membership via git merge-base and ${fm}/board-progress --verify, or its documented requeue or failure. Check queue locations and actual test results. List every discrepancy under missing. Evidence must identify outcomes per member.`,
      {phase: 'Verify', label: 'verify ' + batch, schema: validation},
      value => Array.isArray(value.missing) && value.missing.every(s => typeof s === 'string' && s.trim()) &&
        (value.missing.length || (typeof value.evidence === 'string' && value.evidence.trim())))
    if (audit.error) return {batches, interrupted: true, batch, members, reason: audit.error}
    if (!audit.missing.length) {
      batches.push({batch, members, report, evidence: audit.evidence})
      break
    }
    const reason = JSON.stringify(audit.missing.slice().sort())
    if (gaps.has(reason)) {
      return {batches, interrupted: true, batch, members, reason}
    }
    gaps.add(reason)
    correction = 'Resume from live receipts. Correct these verified gaps and retest: ' + reason
  }
}
return {batches}
