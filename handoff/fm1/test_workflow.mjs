// Run the Workflow bodies against deterministic agent results. No account or board access.
import {readFileSync, readdirSync} from 'node:fs'
import {strict as assert} from 'node:assert'
import {test} from 'node:test'
import {roles} from './direct.mjs'

const scripts = new URL('./workflows/', import.meta.url)
const AsyncFunction = Object.getPrototypeOf(async () => {}).constructor

// Workflow supplies these globals and accepts a top-level return from the script.
function compile(file) {
  const body = readFileSync(new URL(file, scripts), 'utf8').replace('export const meta', 'const meta')
  return new AsyncFunction('args', 'agent', 'log', 'phase', 'parallel', body)
}

for (const file of readdirSync(scripts)) {
  test(file + ' compiles', () => compile(file))
}

// Fail on unexpected calls, including retries of already delivered work.
async function run(file, args, replies) {
  const events = []
  const calls = []
  const agent = async (prompt, options) => {
    assert.match(prompt, /explicit nonempty scoped paths/)
    assert.match(prompt, /resolved aliases/)
    assert.match(prompt, /no cwd fallback/)
    calls.push({prompt, ...options})
    assert.ok(replies.length, 'unexpected request: ' + options.label)
    const reply = replies.shift()
    if (reply instanceof Error) throw reply
    return reply
  }
  const result = await compile(file)(args, agent, message => events.push(message), () => {},
    tasks => Promise.all(tasks.map(task => task())))
  assert.equal(replies.length, 0)
  return {result, calls, events}
}

const args = {lane: '67-plans', expectItems: 1}
const item = {index: 0, track: 'delivered', kind: 'component', tracks: ['child'], waitFor: []}
const ready = {id: args.lane, cursor: '0'.repeat(64), count: 1, items: [item]}
const done = {...ready, items: []}
const lane = 'fm1-lane-v2.js'
const report = {status: 'queued', commits: ['example@1234567'], moreWork: []}
const missing = {status: 'waiting', evidence: 'no queue record'}
const receipt = {status: 'queued', evidence: 'handoff matches'}

test('continues until the actual queue entry exists, including after a lost audit', async () => {
  const {result, calls} = await run(lane, args, [
    ready, report, null, missing, report, {...missing, evidence: 'missing handoff'}, report, receipt, done,
  ])
  assert.equal(result.results.length, 3)
  assert.ok(calls[3].prompt.includes('Recover'))
  assert.ok(calls[3].prompt.includes('--verify child'))
  assert.equal(result.interrupted, false)
})

const timedOut = () => Object.assign(new Error('reply timed out'), {code: 'ETIMEDOUT'})

test('a lost delivery reply checks the receipt before any new write', async () => {
  const {result, calls} = await run(lane, args, [ready, null, receipt, done])
  assert.deepEqual(calls.map(c => c.phase), ['Load', 'Deliver', 'Verify', 'Load'])
  assert.equal(result.results[0].receipt.status, 'queued')
  assert.equal(result.interrupted, false)
})

test('an interrupted write with no receipt resumes from the live evidence', async () => {
  const {calls} = await run(lane, args, [ready, timedOut(), missing, report, receipt, done])
  assert.deepEqual(calls.map(c => c.phase), ['Load', 'Deliver', 'Verify', 'Deliver', 'Verify', 'Load'])
  assert.match(calls[3].prompt, /no queue record/)
})

test('a broken board or proof retries that read without repeating delivery', async () => {
  const {calls} = await run(lane, args, [
    {...ready, items: null}, ready, report, {status: 'queued'}, timedOut(), receipt, done,
  ])
  assert.deepEqual(calls.map(c => c.phase), ['Load', 'Load', 'Deliver', 'Verify', 'Verify', 'Verify', 'Load'])
})

test('explicit cancellation still ends the workflow', async () => {
  const cancelled = Object.assign(new Error('cancelled'), {name: 'AbortError'})
  await assert.rejects(run(lane, args, [ready, cancelled]), {name: 'AbortError'})
})

test('does not spin on an unchanged failure', async () => {
  const {result} = await run(lane, args, [ready, report, missing, report, missing, ready])
  assert.equal(result.stalled[0].track, 'child')
})

test('a wait uses a fresh board instead of a paid implementation retry', async () => {
  const waiting = {...ready, items: [{...item, waitFor: ['provider']}]}
  const {calls} = await run(lane, args, [waiting, ready, report, receipt, done])
  assert.ok(calls[1].prompt.includes('--wait-minutes'))
  assert.equal(calls.filter(call => call.phase === 'Deliver').length, 1)
})

test('an interrupted lane preserves the pending result', async () => {
  const {result} = await run(lane, args, [ready, null, null, null])
  assert.equal(result.interrupted, true)
  assert.deepEqual(result.results, [])
})

test('a missed batch response is reconciled before claiming more', async () => {
  const claim = {...claimed, next: 43}
  const {result, calls} = await run('fm1-batch-lander.js', {maxIdle: 1}, [
    claim, null, {missing: ['child'], evidence: ''}, {landed: ['child']},
    {missing: [], evidence: 'child in batch 43'}, {...finished, complete: false},
  ])
  assert.equal(result.batches.length, 1)
  assert.equal(result.batches[0].batch, 'land-batch-43')
  assert.equal(calls[3].phase, 'Batch')
})

test('a stale positive receipt is reconciled before repeating the work', async () => {
  const {result} = await run(lane, args, [ready, report, receipt, ready, report, receipt, ready])
  assert.equal(result.stalled[0].track, 'child')
  assert.equal(result.waiting[0].tracks[0], 'child')
})

test('one stalled track cannot hide a newly released sibling', async () => {
  const sibling = {...item, tracks: ['released']}
  const {calls, result} = await run(lane, args, [
    ready, report, missing, report, missing, {...ready, items: [item, sibling]}, report, receipt, ready,
  ])
  assert.ok(calls.some(call => call.prompt.includes('--verify released')))
  assert.equal(result.stalled.length, 1)
  assert.equal(result.stalled[0].track, 'child')
})

test('a quiet queue stays available for later work until the board is finished', async () => {
  const empty = {...finished, next: 43, complete: false}
  const {result} = await run('fm1-batch-lander.js', {}, [
    ...Array(41).fill(empty), {...claimed, next: 43}, {landed: ['child']},
    {missing: [], evidence: 'child in batch 43'}, {...empty, next: 44, complete: true},
  ])
  assert.equal(result.batches.length, 1)
  assert.equal(result.batches[0].batch, 'land-batch-43')
})

const fold = 'design-second-pass-fold.js'
function checkedFold(index) {
  return {status: 'folded', commit: 'sidecar@' + String(index).repeat(4), evidence: 'checked ' + index, outstanding: []}
}

test('the ordered fold hands one complete candidate to independent verification', async () => {
  const heads = Array.from({length: 8}, (_, i) => checkedFold(i + 20))
  const missed = checkedFold(28)
  const {result, calls} = await run(fold, {}, [...heads, missed, missed])
  assert.equal(result.verification.commit, missed.commit)
  for (const [i, head] of heads.entries()) {
    assert.doesNotMatch(calls[i].prompt, /track-land/)
    assert.ok(calls[8].prompt.includes(head.commit))
    assert.ok(calls[9].prompt.includes(head.commit))
  }
  assert.ok(calls[9].prompt.includes(missed.commit))
  assert.match(calls[8].prompt, /track-land --merge design-fold-missed/)
})

test('a missing receipt cannot unlock the following design lanes', async () => {
  const bad = {...checkedFold(20), commit: ''}
  const {result} = await run(fold, {}, [bad, bad])
  assert.equal(result.resumeAt, 20)
  assert.equal(result.verification, undefined)
})

test('reconciliation resumes from its own failed evidence', async () => {
  const heads = Array.from({length: 8}, (_, i) => checkedFold(i + 20))
  const missed = checkedFold(28)
  const gap = {...missed, status: 'partial', outstanding: ['anchor drift']}
  const {result, calls} = await run(fold, {}, [...heads, gap, missed, missed])
  assert.equal(result.verification.commit, missed.commit)
  assert.match(calls[9].prompt, /anchor drift/)
  assert.equal(calls[9].phase, 'Reconcile')
})

const lander = 'fm1-batch-lander.js'
const claimed = {tracks: ['child'], next: 44, error: '', complete: false, unassigned: true, batches: []}
const finished = {...claimed, tracks: [], next: 45, complete: true, unassigned: false}
const integrated = {landed: ['child']}
const audited = {missing: [], evidence: 'child in batch 44'}

test('batch transport errors preserve the original claim and audit only once per retry', async () => {
  const {calls, result} = await run(lander, {}, [
    timedOut(), claimed, timedOut(), timedOut(), audited, finished,
  ])
  assert.deepEqual(calls.map(c => c.phase), ['Claim', 'Claim', 'Batch', 'Verify', 'Verify', 'Claim'])
  assert.deepEqual(result.batches[0].members, ['child'])
})

test('a string in the completion field cannot stop the batch lander', async () => {
  const {result} = await run(lander, {}, [
    {...finished, complete: 'false'}, claimed, integrated, audited, finished,
  ])
  assert.equal(result.batches.length, 1)
})

test('a lost claim reply reloads the outstanding claim before delivery', async () => {
  const {calls, result} = await run(lander, {}, [null, claimed, integrated, audited, finished])
  assert.deepEqual(calls.map(c => c.phase), ['Claim', 'Claim', 'Batch', 'Verify', 'Claim'])
  assert.equal(result.batches[0].batch, 'land-batch-44')
  assert.notEqual(calls[0].label, calls[1].label)
  assert.match(calls[1].prompt, /unassigned/)
})

const original = {batch: 'land-batch-42b', members: ['parent', 'child'], settled: ['parent'],
  source: '/Users/builder/urnetwork-sidecar/.stack/scratch/land-batch-42b/verification-QD2204/pending.json'}
const resumed = {...claimed, unassigned: false, batches: [original]}

test('a lost claim reply retains the original batch and all members after partial delivery', async () => {
  const {calls, result} = await run(lander, {start: 99}, [timedOut(), resumed, integrated, audited, finished])
  assert.equal(result.batches[0].batch, original.batch)
  assert.deepEqual(result.batches[0].members, original.members)
  assert.match(calls[2].prompt, /land-batch-42b.*parent, child/)
  assert.ok(calls[2].prompt.includes(original.source))
  assert.match(calls[3].prompt, /land-batch-42b.*parent, child/)
  assert.doesNotMatch(calls[2].prompt, /land-batch-(44|99)/)
  assert.match(calls[1].prompt, /QD-1999/)
})

test('ambiguous batch identity cannot dispatch a writer or consume another claim', async () => {
  const conflicts = [
    {unassigned: true}, {unassigned: 'false'}, {batches: []}, {batches: [original, original]},
    {batches: [{...original, batch: 'land-batch-42a'}]}, {batches: [{...original, source: ''}]},
    {batches: [{...original, settled: []}]}, {batches: [{...original, settled: ['unrelated']}]},
    {batches: [{...original, members: ['parent', 'child', 'child']}]},
    {batches: [{...original, members: ['parent', 'child', 'other']}], tracks: ['other', 'child']},
    {batches: [{...original, members: ['parent', 'child', 'alien']}], tracks: ['child', 'other']},
    {batches: [{...original, batch: '../land-batch-42b'}]}, {batches: [{...original, members: null}]},
    {batches: [{...original, members: ['parent', 'child', 'VaUlt']}]},
    {batches: undefined, unassigned: undefined}, {complete: true},
  ]
  for (const conflict of conflicts) {
    const {calls, result} = await run(lander, {}, [{...resumed, ...conflict}])
    assert.equal(result.interrupted, true)
    assert.deepEqual(calls.map(call => call.phase), ['Claim'])
    assert.match(result.error, /identity/i)
  }
})

test('recoverable claim errors do not lose a batch, persistent errors surface', async () => {
  const failed = {...finished, complete: false, error: 'queue temporarily unavailable'}
  const {result} = await run(lander, {}, [failed, claimed, integrated, audited, finished])
  assert.equal(result.batches.length, 1)
  const stopped = await run(lander, {recoveries: 1}, [failed, failed])
  assert.equal(stopped.result.interrupted, true)
  assert.equal(stopped.result.error, failed.error)
})

test('missing audit responses only retry the read-only verification', async () => {
  const {calls, result} = await run(lander, {}, [
    claimed, integrated, null, {missing: [], evidence: ' '}, audited, finished,
  ])
  assert.deepEqual(calls.map(c => c.phase), ['Claim', 'Batch', 'Verify', 'Verify', 'Verify', 'Claim'])
  assert.equal(result.batches[0].evidence, audited.evidence)
})

test('a lost audit keeps the original members and cannot authorize another delivery', async () => {
  const {calls, result} = await run(lander, {recoveries: 1}, [claimed, integrated, null, null])
  assert.equal(calls.filter(c => c.phase === 'Batch').length, 1)
  assert.equal(result.interrupted, true)
  assert.equal(result.batch, 'land-batch-44')
  assert.deepEqual(result.members, ['child'])
})

test('a malformed claim is read again before a batch number or member is used', async () => {
  const {calls, result} = await run(lander, {}, [
    {...claimed, next: undefined}, {...claimed, tracks: ['']}, claimed, integrated, audited, finished,
  ])
  assert.equal(result.batches[0].batch, 'land-batch-44')
  assert.equal(calls.filter(c => c.phase === 'Batch').length, 1)
})

test('case variants of reserved names never reach a writer', async () => {
  const board = await run(lane, args, [
    {...ready, items: [{...item, tracks: ['VaUlt']}]}, ready, report, receipt, done,
  ])
  assert.deepEqual(board.calls.map(c => c.phase), ['Load', 'Load', 'Deliver', 'Verify', 'Load'])
  const queue = await run(lander, {}, [
    {...claimed, tracks: ['VAULT']}, claimed, integrated, audited, finished,
  ])
  assert.deepEqual(queue.calls.map(c => c.phase), ['Claim', 'Claim', 'Batch', 'Verify', 'Claim'])
})

test('implementation is distinct from merging and verification despite stale launch settings', async () => {
  const stale = {model: 'old-provider', effort: 'low'}
  const {calls} = await run(lane, {...args, ...stale}, [ready, report, receipt, done])
  const batch = await run(lander, {...stale, effort: 'xhigh'}, [claimed, integrated, audited, finished])
  assert.deepEqual(calls.map(c => c.effort), ['low', 'xhigh', 'low', 'low'])
  assert.ok(batch.calls.every(c => c.effort === 'low'))
  for (const call of [...calls, ...batch.calls]) {
    assert.equal(call.model, undefined)
    assert.match(call.prompt, call.effort === 'low' ? /Sol 6\.2 low/ : /Astra 6\.3 xhigh/)
    assert.match(call.prompt, /host/i)
  }
})

test('a delivery-only member uses Sol in the same lane as an implementation', async () => {
  const merge = {...item, track: 'prepared', tracks: ['prepared'], kind: 'land'}
  const state = {...ready, count: 2, items: [merge, {...item, index: 1}]}
  const {calls} = await run(lane, {...args, expectItems: 2}, [
    state, report, receipt, report, receipt, {...done, count: 2},
  ])
  assert.deepEqual(calls.map(c => c.effort), ['low', 'low', 'low', 'xhigh', 'low', 'low'])
  assert.doesNotMatch(calls[1].prompt, /Implement the item/)
  assert.match(calls[1].prompt, /sole lander/)
})

test('a board read cannot silently omit or duplicate work on a malformed row', async () => {
  const {calls} = await run(lane, args, [
    {...ready, items: [{...item, tracks: ['child', 'child']}]},
    {...ready, items: [{...item, tracks: ['../invalid']}]},
    ready, report, receipt, done,
  ])
  assert.deepEqual(calls.map(call => call.phase), ['Load', 'Load', 'Load', 'Deliver', 'Verify', 'Load'])
})

test('an empty dependency list cannot turn missing evidence into a hold', async () => {
  const wait = {status: 'waiting', waitingOn: [], ownerHolds: []}
  const {calls} = await run(lane, args, [ready, wait, missing, report, receipt, done])
  assert.equal(calls.filter(c => c.phase === 'Deliver').length, 2)
})

test('one lane can repair changing gaps with a single read-retry budget', async () => {
  const {result} = await run(lander, {recoveries: 1}, [
    claimed, integrated, {missing: ['first coverage gap'], evidence: ''},
    integrated, {missing: ['second coverage gap'], evidence: ''}, integrated, audited, finished,
  ])
  assert.equal(result.batches.length, 1)
})

test('repeating a gap after another correction preserves the claim without cycling', async () => {
  const failed = missing => ({missing: [missing], evidence: ''})
  const {result} = await run(lander, {}, [
    claimed, integrated, failed('a'), integrated, failed('b'), integrated, failed('a'),
  ])
  assert.equal(result.interrupted, true)
  assert.deepEqual(result.members, ['child'])
})

test('a damaged fold reference cannot authorize the next entry', async () => {
  const invalid = {...checkedFold(20), commit: 'unverified'}
  const {result} = await run(fold, {}, [invalid, invalid])
  assert.equal(result.resumeAt, 20)
})

test('a lost fold write reads the actual receipt before resuming the chain', async () => {
  const heads = Array.from({length: 8}, (_, i) => checkedFold(i + 20))
  const missed = checkedFold(28)
  const {calls, result} = await run(fold, {}, [timedOut(), ...heads, missed, missed])
  assert.match(calls[1].prompt, /Read only/)
  assert.equal(result.verification.commit, missed.commit)
  assert.equal(calls[0].effort, 'xhigh')
  assert.equal(calls[1].effort, 'low')
  assert.equal(calls.at(-1).effort, 'low')
  assert.ok(calls.slice(2, -1).every(c => c.model === undefined && c.effort === 'xhigh'))
})

const direct = ['land-android-merge', 'main-merge-1216', 'tip-fix-0640', 'tip-fix-0710', 'tip-fix-1200']
const accepted = {status: 'landed', member: 'main-merge-server-1216', evidence: 'checked example@1234567',
  missing: [], acceptance: 'accepted'}
const acceptedMembers = name => Object.keys(roles[name].tracks).map(member => ({...accepted, member}))
const rejected = {status: 'incomplete', member: 'main-merge-android-1216', acceptance: 'undelivered',
  evidence: 'no receipt', missing: ['absent test']}

for (const name of direct) {
  test(name + ' checks actual results after a lost write and repairs only the failed member', async () => {
    const count = name === 'tip-fix-1200' ? 4 : 1
    const sequence = new Array(count).fill(report)
    const [first, ...others] = acceptedMembers(name)
    sequence[0] = timedOut()
    const {calls, result} = await run(name + '.js', {model: 'old', effort: 'low'}, [
      ...sequence, {...rejected, member: first.member}, ...others, report, first,
    ])
    assert.equal(result.completed.length, count)
    assert.deepEqual(result.outstanding, [])
    for (const call of calls) {
      assert.equal(call.model, undefined)
      assert.equal(call.effort, call.phase === 'Fix' ? 'xhigh' : 'low')
    }
    assert.match(calls[count].prompt, /Read only/)
    assert.match(calls[count * 2].prompt, /absent test/)
    assert.equal(calls[0].label, calls[count * 2].label)
  })
}

test('a missing direct audit retries the read and retains unresolved evidence', async () => {
  const {calls, result} = await run('tip-fix-0640.js', {}, [
    report, null, timedOut(), {...accepted, evidence: ' '},
  ])
  assert.equal(result.completed.length, 0)
  assert.equal(result.outstanding.length, 1)
  assert.deepEqual(calls.map(c => c.phase), ['Fix', 'Verify', 'Verify', 'Verify'])
})

test('an explicit dependency or a repeated direct failure preserves its evidence', async () => {
  const wait = {...rejected, status: 'waiting'}
  const {result} = await run('land-android-merge.js', {}, [report, wait])
  assert.deepEqual(result.outstanding[0].proof, wait)
  const retry = await run('land-android-merge.js', {}, [report, rejected, report, rejected])
  assert.deepEqual(retry.result.outstanding[0].proof, rejected)
})

test('the interrupted lane preserves the exact unaudited report for reconciliation', async () => {
  const {result} = await run(lane, args, [ready, report, null, null, null])
  assert.deepEqual(result.pending, {track: 'child', report})
})

test('each direct entry point is generated from the same runner and role objectives', async () => {
  const {render} = await import('./direct.mjs')
  assert.deepEqual(Object.keys(roles).sort(), direct)
  for (const name of direct) {
    assert.equal(readFileSync(new URL(name + '.js', scripts), 'utf8'), render(name))
  }
})

test('unchanged waits stay quiet and a changed blocker still reaches the coordinator', async () => {
  const waiting = (...waitFor) => ({...ready, items: [{...item, waitFor}]})
  const {calls, events, result} = await run(lane, args, [
    waiting('sdk', 'server'), waiting('server', 'sdk'), waiting('sdk'), waiting('sdk'),
    ready, report, receipt, done,
  ])
  assert.equal(events.length, 2)
  assert.match(events[0], /server/)
  assert.match(events[1], /waiting for sdk$/)
  assert.ok(calls.slice(1, 5).every(c => c.prompt.includes('--wait-minutes 9')))
  assert.deepEqual(calls.filter(c => c.phase !== 'Load').map(c => c.phase), ['Deliver', 'Verify'])
  assert.deepEqual(result.results.map(r => r.track), ['child'])
})

test('a dependency that returns after work resumed is a new blocker', async () => {
  const waiting = {...ready, items: [{...item, waitFor: ['provider']}]}
  const {events, calls} = await run(lane, args, [waiting, ready, report, receipt, waiting, done])
  assert.deepEqual(events, Array(2).fill('67-plans waiting for provider'))
  assert.equal(calls.filter(c => c.phase === 'Verify').length, 1)
})

test('delivery prompts relay events and keep complete evidence on disk', async () => {
  const jobs = [
    run(lane, args, [ready, report, receipt, done]),
    run(lander, {}, [claimed, integrated, audited, finished]),
    run(fold, {}, Array.from({length: 10}, (_, i) => checkedFold(i + 20))),
    ...direct.map(name => {
      const count = name === 'tip-fix-1200' ? 4 : 1
      return run(name + '.js', {}, [...Array(count).fill(report), ...acceptedMembers(name)])
    }),
  ]
  for (const {calls} of await Promise.all(jobs)) {
    const writers = calls.filter(c => !['Load', 'Claim', 'Verify'].includes(c.phase))
    assert.ok(writers.length)
    for (const {prompt, effort, phase} of writers) {
      assert.equal(effort, ['Land', 'Merge', 'Batch'].includes(phase) ? 'low' : 'xhigh')
      assert.match(prompt, /long interruptible waits/)
      assert.match(prompt, /changed blockers/)
      assert.match(prompt, /full evidence on disk/)
    }
    assert.ok(calls.some(c => c.phase === 'Verify'))
  }
})

test('private inputs permit implementation while delivery stays dependent', async () => {
  const projected = {...item, waitFor: ['child-input'], implementationWaitFor: []}
  const wait = {status: 'waiting', waitingOn: ['child-input'], ownerHolds: []}
  const state = {...ready, items: [projected]}
  const {calls, result} = await run(lane, {...args, waitMinutes: 0}, [state, wait, missing, state])
  const prompt = calls.find(c => c.phase === 'Deliver').prompt
  assert.match(prompt, /Implementation only/)
  assert.match(prompt, /child-input/)
  assert.match(prompt, /focused/)
  assert.match(prompt, /queue/i)
  assert.equal(result.stalled[0].track, 'child')
})

test('an outstanding implementation dependency still waits', async () => {
  const held = {...item, waitFor: ['provider', 'child-input'], implementationWaitFor: ['provider']}
  const {calls, events} = await run(lane, {...args, waitMinutes: 0}, [{...ready, items: [held]}])
  assert.equal(calls.length, 1)
  assert.deepEqual(events, ['67-plans waiting for provider'])
})

test('implementation resumes delivery when all original dependencies clear', async () => {
  const projected = {...item, waitFor: ['input'], implementationWaitFor: []}
  const wait = {status: 'waiting', waitingOn: ['input'], ownerHolds: []}
  const {calls, result} = await run(lane, args, [
    {...ready, items: [projected]}, wait, missing, ready, report, receipt, done,
  ])
  const work = calls.filter(c => c.phase === 'Deliver')
  assert.match(work[0].prompt, /Implementation only/)
  assert.match(work[1].prompt, /Finish child in lane/)
  assert.equal(result.stalled.length, 0)
  assert.equal(result.results.length, 2)
})

test('prepared work waits for delivery without repeating implementation or returning early', async () => {
  const state = {...ready, cursor: 'a'.repeat(64), items: [
    {...item, waitFor: ['sdk', 'server'], implementationWaitFor: []},
  ]}
  const partial = {...state, cursor: 'b'.repeat(64), items: [{...state.items[0], waitFor: ['sdk']}]}
  const wait = {status: 'waiting', waitingOn: ['sdk', 'server'], ownerHolds: []}
  const {calls, result, events} = await run(lane, args, [
    state, wait, missing, state, state, partial, ready, report, receipt, done,
  ])
  assert.deepEqual(events, ['67-plans waiting for sdk, server', '67-plans waiting for sdk'])
  assert.equal(calls.filter(c => c.phase === 'Deliver').length, 2)
  assert.ok(calls[4].prompt.includes('--wait-minutes 9 --after-lane ' + state.cursor))
  assert.ok(calls[6].prompt.includes('--after-lane ' + partial.cursor))
  assert.deepEqual(result.stalled, [])
})

test('an unchanged failure does not strand another item behind a dependency', async () => {
  const second = {...item, tracks: ['second'], waitFor: ['sdk']}
  const initial = {...ready, cursor: 'd'.repeat(64), items: [item, second]}
  const unlocked = {...ready, items: [item, {...second, waitFor: []}]}
  const {calls, result} = await run(lane, args, [
    initial, report, missing, report, missing, initial, unlocked, report, receipt, ready,
  ])
  assert.ok(calls[6].prompt.includes('--after-lane ' + initial.cursor))
  assert.equal(result.results.at(-1).track, 'second')
  assert.deepEqual(result.stalled.map(row => row.track), ['child'])
})

test('a prepared track delivered elsewhere leaves no outstanding wait', async () => {
  const state = {...ready, cursor: 'c'.repeat(64), items: [
    {...item, waitFor: ['sdk'], implementationWaitFor: []},
  ]}
  const wait = {status: 'waiting', waitingOn: ['sdk'], ownerHolds: []}
  const {calls, result} = await run(lane, args, [state, wait, missing, state, done])
  assert.equal(calls.filter(c => c.phase === 'Deliver').length, 1)
  assert.deepEqual(result.stalled, [])
})

test('delivery waits reject a malformed board cursor and invalid minute values', async () => {
  const {calls} = await run(lane, args, [
    {...ready, cursor: ready.cursor + ' --watch 1'}, done,
  ])
  assert.deepEqual(calls.map(call => call.phase), ['Load', 'Load'])
  assert.doesNotMatch(calls[1].prompt, /--watch/)
  for (const waitMinutes of [-1, 0.1, '9 --watch 1']) {
    await assert.rejects(run(lane, {...args, waitMinutes}, []), /whole number/)
  }
})

test('only the coordinator and lander can approve an early handoff, still outstanding', async () => {
  const projected = {...item, waitFor: ['parent'], implementationWaitFor: []}
  const {calls, result} = await run(lane, args, [{...ready, items: [projected]}, report, receipt, done])
  assert.match(calls[1].prompt, /QD-2167/)
  assert.match(calls[1].prompt, /coordinator and sole lander/)
  assert.match(calls[2].prompt, /outstanding/)
  assert.match(calls[2].prompt, /QD-2167/)
  assert.equal(result.results[0].receipt.status, 'queued')
})

test('ordinary claims stop before an unready or split group and preserve earlier receipts', async () => {
  const {calls} = await run(lander, {}, [claimed, integrated, audited, finished])
  const claim = calls[0].prompt
  assert.match(claim, /QD-2167/)
  assert.match(claim, /receiving ancestry/)
  assert.match(claim, /complete.*FIFO prefix/)
  assert.match(claim, /--max N --minutes 0 --json/)
  assert.match(claim, /QD-1999/)
  assert.doesNotMatch(claim, /--max 30 --minutes 9/)
  assert.match(calls[1].prompt, /recheck.*membership/i)
})

test('a replacement candidate gets early checks and a complete independent recovery audit', async () => {
  const gap = {missing: ['route coverage'], evidence: 'old candidate superseded'}
  const {calls} = await run(lander, {}, [claimed, integrated, gap, integrated, audited, finished])
  const attempts = calls.filter(c => c.phase === 'Batch')
  assert.equal(attempts.length, 2)
  for (const {prompt} of attempts) {
    assert.match(prompt, /early.*frozen/i)
    assert.match(prompt, /QD-2201/)
    assert.match(prompt, /QD-2202/)
    assert.match(prompt, /complete replacement coverage/i)
    assert.match(prompt, /independent isolated trials and broader groups concurrently/i)
    assert.doesNotMatch(prompt, /before a full rerun/i)
  }
  assert.match(attempts[1].prompt, /route coverage/)
  for (const c of calls.filter(c => c.phase === 'Verify')) {
    assert.match(c.prompt, /three consecutive/i)
    assert.match(c.prompt, /independent isolated trials and broader groups may overlap/i)
    assert.doesNotMatch(c.prompt, /before the full rerun/i)
    assert.match(c.prompt, /superseded/i)
    assert.match(c.prompt, /full.*pass/i)
  }
})

const pendingReview = {...done, verification: [{track: 'child', receipt: 'land-batch-1', cursor: 'a'.repeat(64)}]}
const uncovered = {status: 'ready', owner: args.lane, idle: true, transition: 'child-plain/request-1', evidence: 'assigned independent check and unreplayed fixture'}
const activeReview = {status: 'running', owner: args.lane, idle: false, transition: '', evidence: 'attempt is active'}

test('a drained lane resumes assigned verification without repeating delivery or unchanged work', async () => {
  const {result, calls} = await run(lane, args, [
    pendingReview, uncovered, {status: 'checked', evidence: 'new attempt'}, activeReview, pendingReview,
  ])
  assert.equal(result.results.length, 0)
  assert.equal(result.verification.length, 1)
  assert.equal(result.verification[0].after, activeReview)
  assert.match(calls[1].prompt, /Read only.*--json --verification.*land-batch-1/)
  assert.match(calls[1].prompt, /independent work with no matching assigned or active job/)
  assert.doesNotMatch(calls[1].prompt, /released slot/)
  assert.match(calls[2].prompt, /Resume only.*child.*QD-2202/)
  assert.match(calls[2].prompt, /QD-2254.*independent checks and profiles concurrently/)
  assert.ok(calls.every(c => c.effort === 'low'))
  assert.match(calls[2].prompt, /Sol 6\.2 low/)
  assert.match(calls[2].prompt, /Astra/)
  assert.equal(calls.filter(c => c.phase === 'Deliver').length, 1)
})

test('recovery leaves active, unassigned and held work with its owners', async () => {
  for (const before of [activeReview, {...uncovered, idle: false}, {...uncovered, owner: 'other'},
    {...uncovered, status: 'blocked'}, {...uncovered, transition: ''}, {...uncovered, status: 'accepted'}]) {
    const {calls, result} = await run(lane, args, [pendingReview, before])
    assert.ok(calls.every(call => call.phase !== 'Deliver'))
    assert.equal(result.verification[0].before, before)
  }
})

test('only a released prerequisite can retry a check after a batch update', async () => {
  const updated = {...done, verification: [{...pendingReview.verification[0], cursor: 'c'.repeat(64)}]}
  for (const changed of [false, true]) {
    const second = {...uncovered, transition: changed ? 'child-plain/guard-release-2' : uncovered.transition}
    const held = {status: 'waiting', evidence: 'attempt held by guard'}
    const {calls} = await run(lane, args, [pendingReview, uncovered, held, activeReview, updated, second,
      ...(changed ? [held, activeReview, updated] : [])])
    assert.equal(calls.filter(call => call.phase === 'Deliver').length, changed ? 2 : 1)
  }
})

test('a cleared guard can release work without changing the landing receipt', async () => {
  const guard = {...activeReview, status: 'guarded', transition: 'waiting-for-job-7'}
  for (const next of [guard, activeReview, {...uncovered, transition: guard.transition}, uncovered]) {
    const {calls} = await run(lane, args, [pendingReview, guard, pendingReview, next,
      ...(next === uncovered ? [{status: 'checked', evidence: 'completed'}, activeReview, pendingReview] : [])])
    assert.match(calls[3].prompt, /Read only.*waiting-for-job-7/)
    assert.equal(calls.filter(call => call.phase === 'Deliver').length, next === uncovered ? 1 : 0)
  }
  const {calls} = await run(lane, {...args, waitMinutes: 0}, [pendingReview, guard])
  assert.equal(calls.length, 2)
})

test('a lost verification reply is reconciled before another eligible step', async () => {
  const next = {...done, verification: [{...pendingReview.verification[0], cursor: 'b'.repeat(64)}]}
  const {calls, result} = await run(lane, args, [pendingReview, uncovered, timedOut(), activeReview, next, activeReview])
  assert.match(calls[3].prompt, /Read only.*Reconcile the last attempt/)
  assert.equal(result.verification[0].report.status, 'interrupted')
  assert.equal(calls.filter(call => call.phase === 'Deliver').length, 1)
  assert.equal(result.verification.length, 2)
})

test('lane delivery and evidence review distinguish failures from blocked checks', async () => {
  const {calls} = await run(lane, args, [ready, report, receipt, done])
  assert.match(calls[1].prompt, /independent failures/i)
  assert.match(calls[1].prompt, /disjoint.*parallel/i)
  assert.match(calls[1].prompt, /QD-2201/)
  assert.match(calls[1].prompt, /independent isolated trials and broader groups concurrently/i)
  assert.doesNotMatch(calls[1].prompt, /before a full rerun/i)
  assert.match(calls[2].prompt, /blocked checks/i)
  assert.match(calls[2].prompt, /three consecutive/i)
  assert.match(calls[2].prompt, /independent isolated trials and broader groups may overlap/i)
  assert.match(calls[2].prompt, /before acceptance/i)
})

test('only superseded pending work may retire with evidence and all checks retained', () => {
  const guide = readFileSync(new URL('./LANES.md', import.meta.url), 'utf8')
  assert.doesNotMatch(guide, /Let a live job finish\./)
  assert.match(guide, /QD-2202/)
  assert.match(guide, /Only the verified owner.*specifically authorized pending request/)
  assert.match(guide, /still waiting without admission/)
  assert.match(guide, /Stop on ambiguity, drift or admission/)
  assert.match(guide, /each affected configuration/)
  assert.match(guide, /Reset the affected count on failure or relevant change/)
  assert.match(guide, /no acceptance credit/i)
  assert.match(guide, /slots.*locks/i)
  assert.match(guide, /existing comparable passes/i)
  assert.match(guide, /three consecutive/i)
  assert.match(guide, /independent isolated trials and broader groups may overlap/i)
  assert.doesNotMatch(guide, /before the next full rerun/i)
})

test('local landing advances FIFO with verification outstanding', async () => {
  const {calls, result} = await run(lander, {}, [
    claimed, integrated, audited, {...claimed, tracks: ['next']}, {landed: ['next']}, audited, finished,
  ])
  assert.equal(result.batches.length, 2)
  for (const {prompt} of calls.filter(c => c.phase === 'Batch')) {
    assert.match(prompt, /QD-2205/)
    assert.match(prompt, /verification pending/i)
    assert.match(prompt, /rollback/i)
    assert.doesNotMatch(prompt, /Repair failures before landing|No landing with incomplete coverage/)
  }
  assert.match(calls[2].prompt, /verification-QD2204/)
})

test('a direct landing still awaiting qualification stays outstanding without repeating a merge', async () => {
  const receipt = {status: 'landed', evidence: 'example@1234567', missing: ['verification pending']}
  const {calls, result} = await run('tip-fix-0640.js', {}, [report, receipt])
  assert.equal(calls.length, 2)
  assert.match(calls[0].prompt, /QD-2204/)
  assert.deepEqual(result.completed, [])
  assert.equal(result.outstanding[0].proof, receipt)
})

test('a direct delivery needs independent acceptance even when all test logs are green', async () => {
  for (const verdict of [undefined, 'pending', 'reconcile', 'legacy', true]) {
    const proof = {...accepted, acceptance: verdict}
    const {calls, result} = await run('main-merge-1216.js', {}, [report, proof])
    assert.deepEqual(result.completed, [])
    assert.equal(result.outstanding[0].proof, proof)
    assert.deepEqual(calls.map(c => c.phase), ['Merge', 'Verify'])
    assert.match(calls[1].prompt, /--json --verification/)
    assert.match(calls[1].prompt, /independent/)
  }
  const wrong = await run('main-merge-1216.js', {}, [report, {...accepted, member: 'other'}])
  assert.equal(wrong.result.outstanding.length, 1)
})

test('only a confirmed gap on the same undelivered track can trigger a direct retry', async () => {
  for (const fields of [{member: 'other'}, {member: undefined}, {acceptance: 'pending'},
    {acceptance: 'accepted'}, {acceptance: 'reconcile'}, {acceptance: undefined}]) {
    const {calls, result} = await run('land-android-merge.js', {}, [report, {...rejected, ...fields}])
    assert.deepEqual(calls.map(c => c.phase), ['Land', 'Verify'])
    assert.equal(result.outstanding.length, 1)
  }
})

test('an established legacy verification needs no new local landing or acceptance receipt', async () => {
  const proof = {status: 'verified', member: 'main-merge-android-1216', acceptance: 'legacy',
    evidence: 'recorded equivalent path, controls checked', missing: []}
  const {calls, result} = await run('land-android-merge.js', {}, [report, proof])
  assert.equal(result.completed[0].proof, proof)
  assert.deepEqual(result.outstanding, [])
  assert.match(calls[1].prompt, /legacy/)
  const disputed = await run('land-android-merge.js', {}, [report, {...proof, acceptance: 'reconcile'}])
  assert.equal(disputed.result.outstanding.length, 1)
})
