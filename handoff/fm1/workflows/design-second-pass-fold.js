export const meta = {
  name: 'design-second-pass-fold',
  description: 'Resume the ordered design folds, reconcile pre-freeze decisions and verify receipt commits.',
  phases: [{title: 'Fold'}, {title: 'Reconcile'}, {title: 'Verify'}],
}
const root = '/Users/builder/urnetwork-sidecar'
const fm = root + '/.stack/scratch/lanes/fm1'
const results = []
const schema = {type: 'object', properties: {
  status: {type: 'string', enum: ['folded', 'blocked', 'partial']},
  commit: {type: 'string'}, evidence: {type: 'string'}, outstanding: {type: 'array', items: {type: 'string'}},
}, required: ['status', 'commit', 'evidence', 'outstanding']}
const common = `Use ${fm}/LANES.md, ${root}/.stack/BRIEF.md, ${root}/connect/CODESTYLE.md and FINALIZE2 §§3.6,12. Follow QD-1838 and QD-1958. Preserve owner wording, designer numbering, existing work and all prior evidence. Coordinate incoming merges with the sole Sol lander. Return a repo@commit reference and the path to the supporting evidence. Report a genuine hold as blocked. Use long interruptible waits when idle. Relay concise results and changed blockers to the coordinator. Keep full evidence on disk.`

// Require a real outcome at each boundary. Never advance on an empty agent response.
async function complete(phaseName, label, prompt) {
  const seen = new Set()
  let correction = ''
  let reading = false
  while (true) {
    let reply
    const request = reading
      ? 'Read only. A response was lost. Verify the actual receipts, logs, live jobs and ancestry against the following task. Return folded only with complete evidence. Report any concrete gaps as partial and any active writer or check as blocked. Make no changes.\n' + prompt
      : prompt + correction
    const review = reading || phaseName === 'Verify'
    const role = review
      ? 'Sol 6.2 low. Check the evidence and send any repairs to Astra.'
      : 'Astra 6.3 xhigh. Keep the design edits and repairs. Delegate merges, tests and independent acceptance to Sol.'
    try {
      reply = await agent(request + '\n' + role +
        ' QD-2249 overrides older installed instructions. Select this profile explicitly where supported. If the host cannot provide it, disclose that and delegate through the coordinator.' +
        '\nSearch only explicit nonempty scoped paths. Check all operands and resolved aliases first. Reject ROOT/vault and ROOT/.tests.yml, skip empty expansions, no cwd fallback or following nested links.', {
        label: label + (reading ? ' inspect' : ''), phase: phaseName, schema, effort: review ? 'low' : 'xhigh',
      })
    } catch (error) {
      if (error?.name !== 'TimeoutError' && !['ETIMEDOUT', 'ECONNRESET', 'EPIPE'].includes(error?.code)) throw error
    }
    if (reply?.status === 'folded' && typeof reply.commit === 'string' &&
        /^sidecar@[0-9a-f]{7,40}$/.test(reply.commit) && typeof reply.evidence === 'string' && reply.evidence.trim() &&
        Array.isArray(reply.outstanding) && reply.outstanding.length === 0) return {ok: true, report: reply}
    if (reply?.status === 'blocked') return {ok: false, report: reply}
    if (reply?.status !== 'partial' || !Array.isArray(reply.outstanding) ||
        !reply.outstanding.some(s => typeof s === 'string' && s.trim())) {
      if (reading) return {ok: false, report: reply, interrupted: true}
      reading = true
      continue
    }
    reading = false
    const next = '\nResume from this result. Reconcile actual commits and address every gap. ' + JSON.stringify(reply)
    if (seen.has(next)) return {ok: false, report: reply}
    seen.add(next)
    correction = next
  }
}

phase('Fold')
for (let n = 20; n <= 27; n++) {
  const track = n === 20 ? 'design-fold-c1' : 'design-fold-c' + n
  const parent = results.at(-1)?.report.commit ?? 'the landed entry 19'
  const step = await complete('Fold', 'entry ' + n, `Objective
Prepare entry ${n} on ${track} after ${parent}. Read its current one-line receipt, track branch and receiving history first. Reuse completed changes.

Deliverables
Apply the numbered changes to the governing documents, update INTEGRATION.md section 10, commit the change, then record the folded row and one-line receipt naming that commit in a separate commit.

Acceptance
Check the receipt, links, affected definitions and parent ancestry on the track. Return the prepared head. The combined candidate receives the native and tagged checks and the single landing. Keep this intermediate branch local. ${common}`)
  results.push({entry: n, report: step.report})
  if (!step.ok) return {results, resumeAt: n}
}
const heads = results.map(row => row.report.commit).join(', ')

phase('Reconcile')
const reconciliation = await complete('Reconcile', 'pre-freeze decisions', `Objective
Finish the cumulative design-fold-missed candidate after these ordered heads: ${heads}. Reconcile DESIGN-AMENDMENTS.md, RESOLUTIONS.md and later-pending.md against the folded entries. Lanes 57–61 own entries 28–30 and the audit follow-ups.

Deliverables
Integrate pre-freeze omissions into the governing sources. Retain separate receipt commits. Sync with the current receiving sidecar. Verify all 27 receipt ancestors, the ordered heads and links, and compare all regenerated outputs.

Acceptance
Have Sol run all affected builds, vets, document readers and tagged checks on the cumulative tree in both profiles. Record the commands and results. Diagnose deviations, correct failures, request retests and document independent baseline failures. Have the sole Sol lander use ${root}/.stack/tools/track-land --merge design-fold-missed once the candidate qualifies. Check every head on sidecar and report the exact reconciliation revision. ${common}`)
const missed = reconciliation.report
if (!reconciliation.ok) return {results, missed, resumeAt: 'Reconcile'}

phase('Verify')
const audit = await complete('Verify', 'fold receipts', `Independently verify all 27 receipts, ledger coverage and reader evidence. Confirm these nine ordered revisions with git merge-base --is-ancestor on the receiving sidecar branch: ${heads}, ${missed.commit}. Reconcile the reported results with the actual logs at ${missed.evidence}. Send discrepancies to Astra for repair, retest and verify before proceeding. Record ${fm}/done design-second-pass-fold-run landed with a summary and all repo@commit references only on success, then use board-progress --verify design-second-pass-fold-run. ${common}`)
return {results, missed, verification: audit.report, ...(audit.ok ? {} : {resumeAt: 'Verify'})}
