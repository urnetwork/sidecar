// Exercise the local preview with synthetic session authority only.
import assert from "node:assert/strict"
import test from "node:test"
import { deliver } from "./claude/mod.js"

test("only the verified session submits or interrupts a turn", async () => {
  const calls = []
  const fake = {
    prompt: { submit: async (...args) => calls.push(args) },
    turn: { abort: async () => calls.push(["stop"]) },
  }
  const session = "local"
  const task = { version: 1, session, kind: "task", text: "review only" }
  for (const event of [null, { ...task, session: "foreign" }, { ...task, version: 0 },
      { ...task, kind: "answer" }, { ...task, text: "" }]) {
    assert.equal(await deliver(fake, session, async () => event), false)
  }
  assert.deepEqual(calls, [])
  const queue = [task, { ...task, kind: "steer", text: "also check this" },
    { version: 1, session, kind: "stop" }]
  const next = async id => {
    assert.equal(id, session)
    return queue.shift()
  }
  for (const expected of [true, true, true, false]) {
    assert.equal(await deliver(fake, session, next), expected)
  }
  assert.deepEqual(calls, [
    ["review only", { wait: false }],
    ["also check this", { wait: false }],
    ["stop"],
  ])
})
