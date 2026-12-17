export const meta = {
  name: 'main-merge-1216',
  description: 'Finish the remaining server merge against the pinned main commits. Android has its own workflow.',
  phases: [{title: 'Merge'}, {title: 'Verify'}],
}
const root = '/Users/builder/urnetwork-sidecar'
const fm = root + '/.stack/scratch/lanes/fm1'
const track = 'main-merge-server-1216'
phase('Merge')
const result = await agent(`Objective
Complete ${track} from its saved merge. Follow ${fm}/LANES.md, ${root}/.stack/BRIEF.md, ${root}/connect/CODESTYLE.md and FINALIZE2 §§3.3,12. Check the existing receipt first. Preserve the pinned main commits sn aa44b5ec0c and server 7c5b372e05 and both sides' intended behavior.

Deliverables
Review ${root}/.stack/scratch/${track}/, including checks2.sh and the previous logs. Resolve merge defects, update affected callers, regenerate shared files and provide KNOWN-REDS.md with pinned baseline evidence (QD-1486). Preserve the release lock and toolchain. The rest of the completed merge groups and beta lane plans remain in place.

Acceptance
Build and vet the merged modules and sidecar against the merged graph, run focused tests of affected packages, both profiles. Check all of sn on Linux and the supported Darwin graph. Demonstrate platform-specific exclusions against the pinned sources. Fix failures introduced here, retest and land via track-land --merge. Record each repo revision with done. Return checks, commits and outstanding holds.`,
  {label: track, phase: 'Merge', model: 'opus', effort: 'xhigh'})
phase('Verify')
const evidence = await agent(`Check ${fm}/board-progress --verify ${track}, all pinned ancestors, checks and KNOWN-REDS.md. Return the exact evidence or remaining issues.`,
  {label: 'check server merge', phase: 'Verify', model: 'sonnet', effort: 'low'})
return {result, evidence}
