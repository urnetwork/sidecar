// How many conversations may wait, their caches kept, beside the one that runs (CO-294; ur-engine-fork's KEPT-CONVERSATIONS.md, section 3).
// A browser says neither how much memory there is nor when it runs short, so the number is fixed for each model and length of context: as
// many as follow from what each one more cost, under the trial's limit for the whole engine, and no more than anywhere else.

import {limits} from "./limits.js";

export const mostKept = 8;

// rounds: [{waiting, bytes, alive}], with 0, 1, 2, .. conversations waiting, each context nearly full: what the browser grew by, and what the
// engine holds on the graphics chip by its own requests, where that was counted. The first is what the limit is about, but another program can
// move it by more than one conversation costs; the second is exact and leaves out the rest. So the dearer one counts for each conversation, and
// of several runs the most. failedAt is the number of waiting conversations at which a run broke, where one did. {count, each, running}: count
// is undefined where the runs don't show what one more costs.
export function keptCount(rounds, failedAt = Infinity, most = limits.bytesAt32k) {
  const highest = (name) => {
    const by = new Map();
    for (const round of rounds) if (round[name] !== undefined) by.set(round.waiting, Math.max(round[name], by.get(round.waiting) ?? 0));
    return by;
  };
  const running = highest("bytes").get(0);
  if (running === undefined) return {};
  if (most <= running || failedAt <= 1) return {count: 0, running};
  const costs = ["bytes", "alive"].flatMap((name) => {
    const by = highest(name), alone = by.get(0);
    return alone === undefined ? [] : [...by].filter(([waiting]) => 0 < waiting).map(([waiting, bytes]) => (bytes - alone) / waiting);
  });
  const each = Math.max(...costs);
  // a measurement that shows no cost shows nothing
  if (!(0 < each)) return {running};
  return {count: Math.min(mostKept, failedAt - 1, Math.floor((most - running) / each)), each, running};
}
