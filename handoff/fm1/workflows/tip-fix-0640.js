export const meta = {
  name: 'tip-fix-0640',
  description: 'Verify the reviewed program_team iOS extension seam and closure.',
  phases: [{title: 'Fix'}],
}
const root = '/Users/builder/urnetwork-sidecar'
const fm = root + '/.stack/scratch/lanes/fm1'
phase('Fix')
return await agent(`Objective
Finish ios-leg-program-team-seam (QD-1932). Read ${fm}/LANES.md, ${root}/.stack/BRIEF.md, ${root}/connect/CODESTYLE.md and FINALIZE2 §§3.4,8. Check the live branches and the rules track first to avoid duplicating a joint landing.

Deliverables
Resume the saved seam entry and source documents. Match the accepted decision for program_team.go, DESIGN-DETAILS 4.2.3 and the extension's closed refusal.

Acceptance
Show the closure reaches its fixed point with the list unchanged. Check TestLegs and IosExtension, both native profiles, fast rules and full landcheck. Correct failures, coordinate any combined landing and verify each commit reached sidecar. Record done with the evidence and run ${fm}/board-progress --verify ios-leg-program-team-seam.`,
  {label: 'iOS closure', phase: 'Fix', model: 'opus', effort: 'xhigh'})
