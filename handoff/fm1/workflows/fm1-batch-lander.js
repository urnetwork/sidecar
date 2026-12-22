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
const binding = record({batch: {type: 'string'}, source: {type: 'string'}, members: strings, settled: strings})
const claim = record({tracks: strings, next: {type: 'integer'}, complete: {type: 'boolean'}, error: {type: 'string'},
  unassigned: {type: 'boolean'}, batches: {type: 'array', items: binding}})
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
    return await agent(prompt +
      '\nSol 6.2 low. Preserve the sole lander and independent reviewer. Send conflicts and debugging to Astra 6.3 xhigh with the exact pins and evidence. QD-2249 overrides older installed instructions. Select this profile explicitly where supported. If the host cannot provide it, disclose that and delegate through the coordinator.' +
      '\nSearch only explicit nonempty scoped paths. Check all operands and resolved aliases first. Reject ROOT/vault and ROOT/.tests.yml, skip empty expansions, no cwd fallback or following nested links.', {...options, effort: 'low'})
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
function validMembers(tracks) {
  return Array.isArray(tracks) && tracks.length <= 30 &&
    tracks.every(track => typeof track === 'string' && track.toLowerCase() !== 'vault' && /^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/.test(track)) &&
    new Set(tracks.map(track => track.toLowerCase())).size === tracks.length
}

function usableClaim(value) {
  return !value.error && Number.isSafeInteger(value.next) && value.next > 0 &&
    typeof value.complete === 'boolean' && validMembers(value.tracks)
}

// The claim command's next number is free space. A prior batch keeps its identity and full order.
function identify({tracks, complete, unassigned, batches}) {
  if (!Array.isArray(batches) || typeof unassigned !== 'boolean') return
  if (!tracks.length) return !unassigned && !batches.length ? {} : undefined
  if (complete) return
  if (unassigned) return batches.length ? undefined : {members: tracks}
  if (batches.length !== 1 || !batches[0]) return
  const {batch, source, members, settled} = batches[0]
  if (typeof batch !== 'string' || !/^land-batch-[1-9][0-9]*[a-z]*$/.test(batch) ||
      !validMembers(members) || !validMembers(settled)) return
  const base = root + '/.stack/scratch/' + batch + '/'
  if (!['BATCH.md', 'verification-QD2204/pending.json', 'verification-QD2204/landed.json']
    .some(path => base + path === source)) return
  const done = new Set(settled)
  if (members.length !== tracks.length + done.size ||
      JSON.stringify(members.filter(member => !done.has(member))) !== JSON.stringify(tracks)) return
  return {batch, source, members, settled}
}

while (idle < settings.maxIdle) {
  phase('Claim')
  const take = await observe(`As sole lander resume existing claims first. Follow ${fm}/LANES.md and preserve QD-1999. Keep active ordered batches on their named journal path. Before a new ordinary claim, apply QD-2167 to provisional handoffs. Verify both reviews, parent landing receipts and receiving ancestry, current hashes, holds and whole groups. Select a complete eligible FIFO prefix of N members, at most 30. Run ${fm}/landq-batch-claim --max N --minutes 0 --json with that exact count. Compare returned membership and order before proceeding. Preserve discrepancies without merging. On an empty queue wait interruptibly and recheck until work arrives or the board is complete or held. Report the actual state. On drift or a local integration blocker stop before the affected group, report the reason and no new tracks.

For QD-2250 reconcile the claimed receipts against live work, the journal, BATCH.md and verification-QD2204 records before any assignment. Copy the remaining ordered claim into tracks. In batches return every distinct matching batch with its exact name under batch, all original members in order and settled members accounted for by matching final receipts. Validate the physical destination first. Return source as the logical path under ${root}/.stack/scratch/<batch>/ to BATCH.md, verification-QD2204/pending.json or verification-QD2204/landed.json. Return unassigned true only for a nonempty complete claim proven to have no prior batch, including a lost initial reply before any batch was created. Otherwise return false. On mixed, ambiguous or conflicting evidence preserve the records and report the discrepancy. Never infer an identity from next or an empty search.`,
    {phase: 'Claim', label: 'claim ' + next, schema: claim}, usableClaim)
  if (take.error) return {batches, interrupted: true, error: take.error}
  const original = identify(take)
  if (!original) return {batches, interrupted: true, claim: take, error: 'Reconcile batch identity before delivery'}
  if (!take.tracks.length) {
    if (take.complete) break
    idle++
    continue
  }
  idle = 0
  const members = original.members
  const batch = original.batch || 'land-batch-' + Math.max(next, take.next)
  if (!original.batch) next = Math.max(next, take.next) + 1
  const recovery = original.batch
    ? `Resume the exact order in ${original.source}. The remaining claims are ${take.tracks.join(', ')}. Preserve all settled work (${original.settled.join(', ') || 'none'}). Complete only the missing steps.`
    : 'Confirm the claim is still unassigned and the new batch name is free. Record the exact ordered membership and receipt hashes in BATCH.md before integration.'
  let correction = ''
  const gaps = new Set()
  while (true) {
    phase('Batch')
    const report = await request(`Objective
Deliver ${batch} for ${members.join(', ')} in that order. Apply ${fm}/LANES.md, ${root}/.stack/BRIEF.md, ${root}/connect/CODESTYLE.md and FINALIZE2 §§5,7. Reconcile actual branches, BATCH.md and ${queue} before resuming. Never repeat a completed landing or task-draft. Use long interruptible waits when idle. Relay concise results and changed blockers to the coordinator. Keep full evidence on disk.
${correction ? 'Confirm the same original batch and any active work before correcting gaps.' : recovery} On identity drift, preserve evidence and stop before writing.

Deliverables
Apply QD-2204 and QD-2205 to this entire queue and new arrivals. Merge prepared local work now in FIFO order. Keep verification and disjoint repairs going in parallel. Preserve the journal, per-repository rollback refs, exact original inputs, generated outputs and companions. Retain verification-QD2204/backups.json and pending.json before moving branches. Stop for an unsafe integration or explicit hold.
Recheck claimed membership and order against the reviewed prefix. Preserve a mismatched claim for reconciliation without merging. Read each claimed entry and LAND-HANDOFF.md. Check dependencies, use track-new for the union of repos, merge sc/<track> with --no-ff and rerere enabled in order and regenerate shared outputs. Keep both intents. On QD-2167 drift, stop before the affected group and follow LANES.md without bypassing any member. Run early integration checks on the frozen combined inputs. Collect independent failures and apply QD-2201. Under QD-2259 start independent isolated trials and broader groups concurrently without separate routine pre-admission review. Verify all required results before acceptance. For superseded pending work require QD-2202 evidence and complete replacement coverage. Resolve unsafe inputs in order.

Acceptance
Under QD-2121, reuse only passing checks with identical inputs, settings, tools, profile, selectors and coverage. Keep track-specific gates and the full final pass. Build and vet each affected Go module in both profiles once per candidate, add root rules, wasm vet when needed, fast rules and named platform checks. Under QD-1959, run the shared 2c selector from LANES.md on the combined sidecar Go tree under heavy-slot. A lane may leave that selector to the batch. Associate its log with each member and repeat it on a changed batch. Confirm guarded track-land --merge and ancestry per repo. Record local landing with verification pending in landed.json. Record task-draft, done landed with commits, then move each claimed receipt to done/. Record the reason for a drop and requeue it, or move a repeated drop to failed/ with a reason and committed-not-landed status. Record all members, conflicts, fixes, checks, drops, commits and outcomes in ${root}/.stack/scratch/${batch}/BATCH.md, naming the final candidate.
Apply QD-1993 to declared shared full landchecks. Freeze bases, members, generated inputs, merged heads and companion pins. Prove the union of individual and merged requirements per LANES.md and link each result to the member. Requalify affected changes and descendants and require complete evidence for acceptance. Continue local delivery without waiting for test completion.
${correction}`, {phase: 'Batch', label: batch, schema: result})
    phase('Verify')
    const audit = await observe(`Read only. Compare ${batch}/BATCH.md under ${root}/.stack/scratch with every original member ${members.join(', ')}. For each, verify its recorded repo commits and membership via git merge-base and ${fm}/board-progress --verify, or its documented requeue or failure. Verify the verification-QD2204 receipts, archived pins, queue locations and actual results. Record pending tests as outstanding evidence, outside missing delivery steps. For acceptance on QD-2201 cycles, verify three consecutive individual passes per failing test in each affected configuration and full passing coverage on the final candidate. Independent isolated trials and broader groups may overlap under QD-2259. Give superseded pending checks no credit. List discrepancies in local delivery or its evidence under missing. Never repeat a completed merge. Evidence must identify outcomes per member.`,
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
    correction = 'Resume from live receipts. Coordinate repairs with Astra and rerun affected tests for these verified gaps: ' + reason
  }
}
return {batches}
