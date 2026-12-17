// Run the Workflow bodies against deterministic agent results. No account or board access.
import {readFileSync, readdirSync} from 'node:fs'
import {strict as assert} from 'node:assert'
import {test} from 'node:test'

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
  const calls = []
  const agent = async (prompt, options) => {
    calls.push({prompt, ...options})
    assert.ok(replies.length, 'unexpected request: ' + options.label)
    return replies.shift()
  }
  const result = await compile(file)(args, agent, () => {}, () => {},
    tasks => Promise.all(tasks.map(task => task())))
  assert.equal(replies.length, 0)
  return {result, calls}
}

const args = {lane: '67-plans', expectItems: 1}
const item = {index: 0, track: 'delivered', kind: 'component', tracks: ['child'], waitFor: []}
const ready = {id: args.lane, count: 1, items: [item]}
const done = {...ready, items: []}
const lane = 'fm1-lane-v2.js'
const report = {status: 'queued', commits: ['example@1234567'], moreWork: []}
const missing = {status: 'waiting', evidence: 'no queue record'}
const receipt = {status: 'queued', evidence: 'handoff matches'}

test('continues until the actual queue entry exists, including after an interruption', async () => {
  const {result, calls} = await run(lane, args, [
    ready, null, report, missing, report, {...missing, evidence: 'missing handoff'}, report, receipt, done,
  ])
  assert.equal(result.results.length, 3)
  assert.ok(calls[2].prompt.includes('Recover'))
  assert.ok(calls[3].prompt.includes('--verify child'))
  assert.equal(result.interrupted, false)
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
  const claim = {tracks: ['child'], next: 43, error: ''}
  const {result, calls} = await run('fm1-batch-lander.js', {maxIdle: 1}, [
    claim, null, {missing: ['child'], evidence: ''}, {landed: ['child']},
    {missing: [], evidence: 'child in batch 43'}, {...claim, tracks: []},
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
  const empty = {tracks: [], next: 43, error: '', complete: false}
  const {result} = await run('fm1-batch-lander.js', {}, [
    ...Array(41).fill(empty), {...empty, tracks: ['child']}, {landed: ['child']},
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
const claimed = {tracks: ['child'], next: 44, error: '', complete: false}
const finished = {...claimed, tracks: [], next: 45, complete: true}
const integrated = {landed: ['child']}
const audited = {missing: [], evidence: 'child in batch 44'}

test('a lost claim reply reloads the outstanding claim before delivery', async () => {
  const {calls, result} = await run(lander, {}, [null, claimed, integrated, audited, finished])
  assert.deepEqual(calls.map(c => c.phase), ['Claim', 'Claim', 'Batch', 'Verify', 'Claim'])
  assert.equal(result.batches[0].batch, 'land-batch-44')
  assert.notEqual(calls[0].label, calls[1].label)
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
