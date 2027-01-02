// What passes. Fixed on 2026-12-30, before anything ran; README.md has the same numbers in words. A change after a run makes
// that run's result void and is written down there.

const gib = 1024 ** 3;
export const limits = {
  secondsToLoad: 60,             // from the checked file in the browser's storage to a loaded model
  bytesAfterLoad: 4.0 * gib,     // what the browser grew by; the file held twice would be 4.45
  bytesWhileAsked: 5.0 * gib,    // the most at 8,192 tokens of context
  bytesAt32k: 6.5 * gib,
  bytesKeptByReload: 0.5 * gib,  // more after the fourth load than after the first
  tokensASecond: 8,              // the design's floor (6.5, probe), on a turn of 32 tokens
  secondsToFirstWord: 3,         // from a kept opening
  keptOpeningShare: 0.5,         // of the first word's time without a kept opening
  digitTokens: [1000, 2500, 4000], // the texts' lengths, 8 values in each: every one of the 24 has to be right
  wholeOf40: 40,
  rightOf40: 34,
  sameAsAlone: 8,                // of the 8 questions that are asked in a conversation of their own as well
  secondsToCancel: 2,
  secondsToRecover: 30,          // after a cancel: the next right answer from the saved messages
  secondsToNoticeLoss: 5,
  quietSeconds: 30,              // with no event is a failed engine, as the design has it
  drafterCopies: 60,             // no limit: how many copies the drafter is asked with, which is only written down
};

// The same with no limit of time or speed: what passes these alone was missed by time, on a computer that did other work
export const limitsButTime = {...limits, secondsToLoad: Infinity, tokensASecond: 0, secondsToFirstWord: Infinity, keptOpeningShare: Infinity,
  secondsToCancel: Infinity, secondsToRecover: Infinity, secondsToNoticeLoss: Infinity};
