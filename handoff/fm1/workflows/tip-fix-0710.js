export const meta = {
  name: 'tip-fix-0710',
  description: 'Finish SDK and connect merge repairs and check the generated clients.',
  phases: [{title: 'Fix'}],
}
const root = '/Users/builder/urnetwork-sidecar'
const fm = root + '/.stack/scratch/lanes/fm1'
phase('Fix')
return await agent(`Objective
Finish tip-reds-sdk-tail-0710 per FINALIZE2 §§3.4,8. Read ${fm}/LANES.md, ${root}/.stack/BRIEF.md and ${root}/connect/CODESTYLE.md. Check status, existing branches, saved work and main-merge-core-1216/KNOWN-REDS.md.

Deliverables
Resolve mobile handle inventory and strict exports, the js/wasm test build, JavaScript OpenAPI generation and the Apple size check under trimpath. Verify the admin route comparison after the server merge. Preserve the toolchain, exported contracts and upstream tests.

Acceptance
Build and vet both profiles, run affected SDK tests, sdk/build, offline bind, js/wasm vet and test build, schema and route checks. Repair remaining defects and rerun. Land verified work directly, record done, update the known failure list and tip-red.md and run ${fm}/board-progress --verify tip-reds-sdk-tail-0710. Return exact checks, commits and remaining issues.`,
  {label: 'SDK fixes', phase: 'Fix', model: 'opus', effort: 'xhigh'})
