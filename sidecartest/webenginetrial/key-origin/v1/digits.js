// Texts with one id and one amount in them, to be copied out exactly. Older files of Gemma 4 double, drop or swap digits on
// graphics chips once a text is long: rotary positions held in FP16 (LiteRT-LM #3913), from position 2,048 on, on an M1 Max
// from about 1,650. Each text is digit-free but for its two values, so that a wrong digit can only come from the copying.

const filler = ("the boat house stands at the quiet end of the harbour and its lamps are lit before the first ferry leaves . "
  + "in the morning someone sweeps the slipway , carries the oars inside and hangs the wet ropes over the rail to dry . "
  + "the keeper writes down who took a boat , what the weather was like and whether every cushion came back . "
  + "when the wind turns the small boats are pulled up the ramp and covered , and nobody rows until the flag is down again . "
  + "visitors leave their coats in the hall , ask for the way to the island and are given a map with the shallows marked . ").trim().split(" ");

// a stream of digits that is the same in every run (Park and Miller's generator)
function* digitsFrom(seed) {
  for (let state = seed; ;) { state = state * 48271 % 2147483647; yield String(Math.floor(state / 2147483647 * 10)); }
}

// ids of these lengths and amounts of these, two decimals counted: 12 to 26 digits
const idLengths = [12, 16, 20, 26], amountLengths = [18, 14, 26, 12];
const places = [[0.10, 0.85], [0.35, 0.60], [0.60, 0.35], [0.85, 0.10]];
export const digitAsks = {
  id: "What is the payment id in these notes? Write it exactly as it stands there, and nothing else.",
  amount: "What is the amount due in these notes? Write it exactly as it stands there, and nothing else.",
};

// The four texts of about wordCount words, each with its two values
export function digitTexts(wordCount) {
  return places.map(([idAt, amountAt], n) => {
    const digits = digitsFrom(7919 * wordCount + 104729 * (n + 1));
    const take = (count) => { let all = ""; while (all.length < count) { const one = digits.next().value; if (all !== "" || one !== "0") all += one; } return all; };
    const id = take(idLengths[n]), amount = take(amountLengths[n]).replace(/(..)$/, ".$1");
    const words = Array.from({length: wordCount}, (_, at) => filler[(at + 17 * n) % filler.length]);
    const lines = [[idAt, `\nPayment id: ${id}\n`], [amountAt, `\nAmount due: ${amount}\n`]].sort(([a], [b]) => b - a);
    for (const [at, line] of lines) words.splice(Math.floor(at * wordCount), 0, line);
    return {text: "Notes:\n" + words.join(" "), values: {id, amount}};
  });
}

// Whether said holds value as it was written, and no digit beside it
export const copied = (value, said) => said.includes(value) && said.replace(/\D/g, "") === value.replace(/\D/g, "");
