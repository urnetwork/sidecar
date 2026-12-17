export const meta = {
  name: 'land-android-merge',
  description: 'Verify and land Android and localizations against the merged SDK.',
  phases: [{title: 'Land'}, {title: 'Verify'}],
}
const root = '/Users/builder/urnetwork-sidecar'
const fm = root + '/.stack/scratch/lanes/fm1'
const track = 'main-merge-android-1216'
phase('Land')
const result = await agent(`Objective
Finish ${track} following ${fm}/LANES.md, ${root}/.stack/BRIEF.md, ${root}/connect/CODESTYLE.md and FINALIZE2 §§3.3,12. Check status and resume the committed RouteLookupTest.kt WIP.

Deliverables
Read ${root}/.stack/scratch/${track}/{BLOCKED,KNOWN-REDS}.md, sync both repos, resolve new conflicts, verify theme intent and correct any new failures. Keep Android and localization work together. Document required missing artifacts for owner approval.

Acceptance
Compare root tests to the recorded baseline. Build the merged SDK AAR. Run offline :app:testGithubDebugUnitTest, :app:assembleGithubDebug and :app:compilePlayDebugKotlin through heavy-slot. Document baseline failures separately, including QD-1717. Check the server merge before landing in order, use track-land --merge and record both commits with done. Return checks, commits and genuine holds.`,
  {label: track, phase: 'Land', model: 'opus', effort: 'xhigh'})
phase('Verify')
const evidence = await agent(`Run ${fm}/board-progress --verify ${track}. Check both actual repo heads and test evidence including both Gradle legs. Report remaining work.`,
  {label: 'check Android merge', phase: 'Verify', model: 'sonnet', effort: 'low'})
return {result, evidence}
