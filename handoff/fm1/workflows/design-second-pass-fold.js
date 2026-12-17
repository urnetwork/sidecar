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
const common = `Use ${fm}/LANES.md, ${root}/.stack/BRIEF.md, ${root}/connect/CODESTYLE.md and FINALIZE2 §§3.6,12. Consult DESIGN-SECOND-PASS.md's instructions. Resume existing commits. Respect designer numbering, owner wording and document sources. Preserve unrelated edits. Check all changed links, anchors and document readers in both profiles, plus tagged rules. Correct drift at its source and rerun. Preserve the checks in the track notes. Use the direct design-fold landing path with track-sync and track-land --merge before reporting a fold. Return folded only after verifying ancestry and completeness.`

phase('Fold')
for (let n = 20; n <= 27; n++) {
  const track = n === 20 ? 'design-fold-c1' : 'design-fold-c' + n
  const task = `Objective
Fold entry ${n} completely on ${track}. First check whether its one-line receipt already names a commit on sidecar and verify that work. Check existing branches and queue before touching the track.

Deliverables
Apply each numbered change, including the new material, in the specified design documents. Update INTEGRATION.md section 10 with its tests. Commit the entry as its own change. In a separate commit mark the table row folded and replace the body with the line naming the first commit.

Acceptance
${common}`
  let previous = ''
  while (true) {
    const report = await agent(task + previous, {label: 'entry ' + n, phase: 'Fold', schema, model: 'opus', effort: 'xhigh'})
    results.push({entry: n, report})
    if (report?.status === 'folded' && report.commit && report.evidence && !report.outstanding.length) break
    const correction = '\nResume the saved work and address the remaining issues. ' + JSON.stringify(report)
    if (report?.status === 'blocked' || previous === correction) return {results, resumeAt: n}
    previous = correction
  }
}
phase('Reconcile')
const missed = await agent(`Reconcile pre-freeze omissions in design-fold-missed. Check DESIGN-AMENDMENTS.md, RESOLUTIONS.md and later-pending.md against the landed entries. Integrate outstanding pre-freeze decisions in the governing documents and leave receipt lines. Coordinate with lanes 57–61, which own entries 28–30 and audit rows. ${common}`,
  {label: 'pre-freeze decisions', phase: 'Reconcile', schema, model: 'opus', effort: 'xhigh'})
if (!missed || missed.status !== 'folded' || missed.outstanding.length) return {results, missed}
phase('Verify')
const verification = await agent(`Independently check entries 1–27 and pre-freeze reconciliation against actual sidecar commits, ledger and reader evidence. Record ${fm}/done design-second-pass-fold-run landed with summary and repo@commit evidence only after this scope is complete. Lanes 57–61 follow. ${common}`,
  {label: 'fold receipts', phase: 'Verify', schema, model: 'opus', effort: 'xhigh'})
return {results, missed, verification}
