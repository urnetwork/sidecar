// Is one answer to a tool-call question whole, and is it right: the rules of our LiteRT-LM fork's toolset.py in JavaScript, with
// the same questions (toolset.json), so that the browser's count stands beside the native engine's.

export const callsOf = (answer) => (answer.tool_calls ?? []).map((call) => [call.function.name, call.function.arguments]);
export const textOf = (answer) => typeof answer.content === "string" ? answer.content
  : (answer.content ?? []).map((part) => part.text ?? "").join("");
const isObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value);

// What is broken in an answer's form; undefined for a whole one
export function broken(answer, {tools, marks}) {
  if (![undefined, null, "stop", "tool_calls"].includes(answer.finish_reason)) return "ended by " + answer.finish_reason;
  const known = new Map(tools.map((tool) => [tool.function.name, tool.function.parameters.properties]));
  for (const [name, values] of callsOf(answer)) {
    if (!known.has(name)) return "no such tool: " + name;
    if (!isObject(values)) return "the arguments are no object";
    const kinds = known.get(name);
    if (Object.keys(values).sort().join() !== Object.keys(kinds).sort().join()) return "arguments: " + Object.keys(values).sort();
    for (const [key, value] of Object.entries(values)) {
      if ((kinds[key].type === "integer") !== Number.isInteger(value)) return key + " is " + JSON.stringify(value);
      if (typeof value === "string" && marks.some((mark) => value.includes(mark))) return "a mark in " + key;
    }
  }
  if (marks.some((mark) => textOf(answer).includes(mark))) return "a mark in the text";
  if (callsOf(answer).length === 0 && textOf(answer).trim() === "") return "empty";
}

// a name counts with or without its capitals, everywhere
export const holds = (text, word) => text.toLowerCase().includes(word.toLowerCase());

// An answer in words says a number only where that is the whole number: 425 and 42.5 aren't 42. A number in letters counts where the
// question's list of right words has it, as "three" beside "3".
export const says = (text, word) => /^\d+$/.test(word)
  ? (text.match(/(?<![A-Za-z0-9])(?:(?<!\d\s*)-)?\d+(?:[.,:]\d+)*(?![A-Za-z0-9])/g) ?? []).includes(word) : holds(text, word);

function fits(want, have) {
  if (!isObject(want)) return want === have;
  if (typeof have !== "string") return false;
  if (want.near !== undefined) return want.near.every((word) => holds(have, word));
  if (want.end !== undefined) return have.replace(/\n+$/, "") === want.end;
  return have.replace(/^\/+|\/+$/g, "").replace(/^\.\//, "") === want.folder;
}

export function right(want, answer) {
  if (want.words !== undefined) return callsOf(answer).length === 0 && want.words.some((word) => says(textOf(answer), word));
  const left = [...want.calls];
  for (const [name, values] of callsOf(answer)) {
    const found = left.findIndex((call) => call.name === name && isObject(values)
      && Object.keys(values).sort().join() === Object.keys(call.arguments).sort().join()
      && Object.entries(call.arguments).every(([key, value]) => fits(value, values[key])));
    if (found < 0) return false;
    left.splice(found, 1);
  }
  return left.length === 0;
}
