// Standalone Workflow scripts cannot import a shared runner. Generate all direct
// launchers from one routine so their acceptance and recovery behavior stays identical.
import {writeFileSync} from 'node:fs'

export const roles = {
  'land-android-merge': {
    phase: 'Land',
    description: 'Verify and land Android and localizations against the merged SDK.',
    tracks: {
      'main-merge-android-1216': `Read FINALIZE2 §§3.3,12 and the track's BLOCKED.md and KNOWN-REDS.md. Have Astra finish the RouteLookupTest.kt changes and preserve the theme intent. Keep Android and localization together. Compare root tests to the pinned baseline. Build the merged SDK AAR. Run offline :app:testGithubDebugUnitTest, :app:assembleGithubDebug and :app:compilePlayDebugKotlin under heavy-slot. Separate QD-1717 baseline failures and identify missing artifacts. Confirm the server merge before landing. Verify both repo heads.`,
    },
  },
  'main-merge-1216': {
    phase: 'Merge',
    description: 'Finish the remaining server merge against the pinned main commits.',
    tracks: {
      'main-merge-server-1216': `Read FINALIZE2 §§3.3,12, checks2.sh and the previous logs in track scratch. Preserve the pinned main commits sn aa44b5ec0c and server 7c5b372e05. Have Astra resolve conflicts and update callers. Regenerate shared files. Preserve the toolchain and release lock. Build, vet and run affected tests in both profiles on the merged graph including sidecar. Check all of sn on Linux and the supported Darwin graph. Verify pinned ancestry and justify platform exclusions and baseline failures in KNOWN-REDS.md (QD-1486).`,
    },
  },
  'tip-fix-0640': {
    phase: 'Fix',
    description: 'Verify the reviewed program_team iOS extension seam and closure.',
    tracks: {
      'ios-leg-program-team-seam': `Follow QD-1932 and DESIGN-DETAILS 4.2.3 for program_team.go, its source documents and the extension's closed refusal. Coordinate a joint landing with the rules track when applicable. Verify fixed-point closure with the list unchanged. Have Sol run TestLegs and IosExtension, both native profiles, fast rules and full landcheck.`,
    },
  },
  'tip-fix-0710': {
    phase: 'Fix',
    description: 'Finish SDK and connect merge repairs and check the generated clients.',
    tracks: {
      'tip-reds-sdk-tail-0710': `Read main-merge-core-1216/KNOWN-REDS.md. Resolve mobile handle inventory and strict exports, the js/wasm test build, JavaScript OpenAPI generation and Apple size under trimpath. Preserve exported contracts and upstream tests. Have Sol run affected SDK tests, sdk/build, offline bind, js/wasm vet and test build, schema checks and the admin route comparison after the server merge. Update the known failures.`,
    },
  },
  'tip-fix-1200': {
    phase: 'Fix',
    description: 'Resolve the recorded root, module and check failures and verify local landings.',
    tracks: {
      'tip-reds-root-tier-1200': 'Root storage, follower, tier, TLS publication, FS-97, FS-129 and EVS failures. Keep Community tests distinct from hosted fixtures.',
      'tip-reds-root-identity-1200': 'CloudRevoke, SupportSent, HostedSockets and P2pPair. Check identity reuse and route transitions. Coordinate shared fixtures with tier and module workers.',
      'tip-reds-check-rules-1200': 'TestMetadataListIsSection2sBlock, TestDeps, TestX9 and release rules. Check metadata, module graph and wire reservations against the actual merged pins. Include full landcheck.',
      'tip-reds-sidecartest-1200': 'Bridge contract numbering and stream continuity. Have Sol repeat affected cases on plain, hooks and leak builds and retain failure counts.',
    },
  },
}

// Keep this function self-contained. The Workflow host supplies the globals.
async function deliver(tracks, stage) {
  const root = '/Users/builder/urnetwork-sidecar'
  const fm = root + '/.stack/scratch/lanes/fm1'
  const evidence = {type: 'string'}
  const schema = {type: 'object', required: ['status', 'member', 'acceptance', 'evidence', 'missing'], properties: {
    status: {type: 'string', enum: ['verified', 'landed', 'waiting', 'blocked', 'incomplete']},
    member: {type: 'string'},
    acceptance: {type: 'string', enum: ['accepted', 'legacy', 'pending', 'reconcile', 'undelivered']},
    evidence, missing: {type: 'array', items: evidence},
  }}
  const completed = []
  const outstanding = []
  const fixes = stage === 'Fix' ? ' Follow FINALIZE2 §§3.4,8. Record causes and outcomes in tip-red.md.' : ''

  // A lost write is always followed by an independent read.
  async function request(prompt, options) {
    const repair = options.phase === 'Fix'
    const role = repair
      ? 'Astra 6.3 xhigh. Debug, repair and author regression tests. Give Sol the exact candidate for testing and landing.'
      : 'Sol 6.2 low. Keep to the assigned operation. Send conflicts and defects to Astra with the evidence.'
    try {
      return await agent(prompt + '\n' + role +
        ' QD-2249 overrides older installed instructions. Select this profile explicitly where supported. If the host cannot provide it, disclose that and delegate through the coordinator.' +
        '\nSearch only explicit nonempty scoped paths. Check all operands and resolved aliases first. Reject ROOT/vault and ROOT/.tests.yml, skip empty expansions, no cwd fallback or following nested links.', {...options, effort: repair ? 'xhigh' : 'low'})
    } catch (error) {
      if (error?.name !== 'TimeoutError' && !['ETIMEDOUT', 'ECONNRESET', 'EPIPE'].includes(error?.code)) throw error
    }
  }

  let pending = Object.keys(tracks).map(track => ({track, seen: new Set(), correction: ''}))
  while (pending.length) {
    phase(stage)
    const reports = await parallel(pending.map(({track, correction}) => () => request(`Objective
Finish ${track}. Read ${fm}/LANES.md, ${root}/.stack/BRIEF.md and ${root}/connect/CODESTYLE.md. Check status, existing work, running jobs and earlier evidence first. Reuse any proven result. Use long interruptible waits when idle. Relay concise results and changed blockers to the coordinator. Keep full evidence on disk.

Deliverables
${tracks[track]}${fixes}

Acceptance
Sol runs checks on current pins, collects initial diagnostics and triages failures. Astra fixes causes and checks sibling paths. Sol retests. Apply the individual checks for direct delivery in LANES.md. For prepared direct work coordinate guarded local track-land --merge with the sole lander under QD-2204. Keep the named pending record, rollback refs and exact pins. Record local ancestry and continue all required checks in parallel. Return commits, executed checks, evidence paths and exact holds.
${correction}`, {phase: stage, label: track})))

    phase('Verify')
    const retry = []
    for (const [i, member] of pending.entries()) {
      const {track, seen} = member
      let proof
      for (let attempt = 1; attempt <= 3; attempt++) {
        const reply = await request(`Read only. Run ${fm}/board-progress --verify ${track} and ${fm}/board-progress --json --verification. Verify ancestry and actual log results against ${fm}/LANES.md and this objective: ${tracks[track]}${fixes}
Copy the exact receipt track into member. Include repo@commit and test evidence for each landing. Report acceptance as accepted only when verification.accepted includes ${track} with matching independent review of the exact candidate. For a local landing with verification pending return landed with pending or reconcile and each outstanding check under missing. Keep the receipt and do not repeat the merge. Use legacy only for an established verified result with checked evidence, ancestry for any recorded revisions and no local landing or conflicting history. Use undelivered for work still awaiting delivery. List exact gaps under missing. For active work, dependencies or external holds, return waiting or blocked and name them.`,
          {phase: 'Verify', label: 'verify ' + track + ' ' + attempt, schema})
        if (!reply || typeof reply.evidence !== 'string' || !reply.evidence.trim() ||
            !Array.isArray(reply.missing) || !reply.missing.every(s => typeof s === 'string' && s.trim())) continue
        if (reply.missing.length && ['waiting', 'blocked', 'incomplete', 'landed'].includes(reply.status) ||
            !reply.missing.length && ['verified', 'landed'].includes(reply.status)) {
          proof = reply
          break
        }
      }
      const result = {track, report: reports[i], proof}
      const reviewed = proof?.status === 'landed' && proof.acceptance === 'accepted' &&
        /[a-zA-Z0-9_.-]+@[0-9a-f]{7,40}\b/.test(proof.evidence)
      const legacy = proof?.status === 'verified' && proof.acceptance === 'legacy'
      if (proof?.member === track && !proof.missing.length && (reviewed || legacy)) {
        completed.push(result)
        continue
      }
      const gaps = proof && JSON.stringify(proof.missing.slice().sort())
      if (proof?.status !== 'incomplete' || proof.member !== track ||
          proof.acceptance !== 'undelivered' || seen.has(gaps)) {
        outstanding.push(result)
        continue
      }
      seen.add(gaps)
      member.correction = 'Resume from the live evidence. Resolve these discrepancies: ' + gaps
      retry.push(member)
    }
    pending = retry
  }
  return {completed, outstanding}
}

// Preserve the five historical script names and the Workflow metadata shape.
export function render(name) {
  const {phase, description, tracks} = roles[name]
  const meta = {name, description, phases: [{title: phase}, {title: 'Verify'}]}
  return `// Generated by node handoff/fm1/direct.mjs --write
export const meta = ${JSON.stringify(meta, null, 2)}
const tracks = ${JSON.stringify(tracks, null, 2)}

${deliver.toString()}
return await deliver(tracks, meta.phases[0].title)
`
}

if (process.argv[2] === '--write') {
  for (const name of Object.keys(roles)) {
    writeFileSync(new URL('./workflows/' + name + '.js', import.meta.url), render(name))
  }
}
