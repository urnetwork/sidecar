export const meta = {
  name: 'tip-fix-1200',
  description: 'Resolve the recorded root, module and check failures and verify the local landings.',
  phases: [{title: 'Fix'}, {title: 'Verify'}],
}
const root = '/Users/builder/urnetwork-sidecar'
const fm = root + '/.stack/scratch/lanes/fm1'
const scopes = {
  'tip-reds-root-tier-1200': 'Root storage, follower, tier, TLS publication, FS-97, FS-129 and EVS failures. Keep Community tests distinct from hosted fixtures.',
  'tip-reds-root-identity-1200': 'CloudRevoke, SupportSent, HostedSockets and P2pPair. Check identity reuse and route transitions. Coordinate shared fixtures with tier and module workers.',
  'tip-reds-check-rules-1200': 'TestMetadataListIsSection2sBlock, TestDeps, TestX9 and release rules. Check recorded metadata, module graph and wire reservations against the actual merged pins. Include landcheck.',
  'tip-reds-sidecartest-1200': 'Bridge contract numbering and stream continuity. Repeat the affected cases on plain, hooks and leak builds and retain failure counts.',
}
phase('Fix')
const reports = await parallel(Object.entries(scopes).map(([track, scope]) => () => agent(`Objective
Finish ${track}. ${scope}

Deliverables
Use ${fm}/LANES.md, ${root}/.stack/BRIEF.md, ${root}/connect/CODESTYLE.md and FINALIZE2 §§3.4,8. Check actual status, WIP and shard evidence. Reproduce on current pins, repair the cause, check sibling paths and rerun.

Acceptance
Verify unchanged passing work with evidence. For fixes, land directly after qualification and record done and the causal explanation in tip-red.md. Return revisions, checks and outstanding dependencies.`,
  {label: track, phase: 'Fix', model: 'opus', effort: 'xhigh'})))
phase('Verify')
const evidence = await agent(`For each of ${Object.keys(scopes).join(', ')}, run ${fm}/board-progress --verify for that track. Compare against actual test results, tip-red.md and landed commits. Flag missing evidence for correction before restarting shards.`,
  {label: 'verify fixes', phase: 'Verify', model: 'sonnet', effort: 'low'})
return {reports, evidence}
