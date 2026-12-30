# Handoff to the integration test developer: the console's and the CLI page's tests

*2026-12-04, evening. For the developer who writes INTEGRATION.md section 10's tests in `server/sidecare2e`. No code has changed. The implementation developer's note for the same design is [CONSOLE-HANDOFF.md](CONSOLE-HANDOFF.md).*

## What's new

Section 10 now plans 133 tests, up from 131. Two are new:

| Test | What it proves | Priority | Milestone | Legs | File |
|---|---|---|---|---|---|
| [BOT-13](INTEGRATION.md#bot-13) | `ur harness` opens the console, and bare `ur` prints help (CO-257): the welcome, history from the person's records on every device, Ctrl-R search, each pill's takeover, Escape always to the prompt, Ctrl-C clearing only the prompt, a run stopped only from the Stop pill, Ctrl-D leaving it running and the next `ur harness` coming back | P1 | M11 | stack (a pseudo-terminal, ScriptedModel) | `user_bot_test.go` |
| [SITE-7](INTEGRATION.md#site-7) | ur.io/cli leads with "Get more from your AI", shows no figure the bench hasn't measured, says "private inference in verified hardware", and its boxes link to their docs | P2 | M13a | stack (Node, headless) | `user_site_test.go` |

The map in 10.5 now has rows for CO-61 to CO-63 and UI-32 to UI-42, and the screens table maps the console's screens, CN1 to CN8, to BOT-13.

**A correction to the amplifiers' note.** [AMPLIFIERS-E2E-HANDOFF.md](AMPLIFIERS-E2E-HANDOFF.md) gave BOT-10 and SAFE-4 as P0 and BOT-12 as P2, but section 10 had rendered all three as P1, since it takes priorities from its own lists. It now matches the note: BOT-10 and SAFE-4 are P0, and BOT-12 is P2.

## What the tests need

- **A pseudo-terminal** for BOT-13, driving `ur` as a person's keyboard would, with its screen read back after each key. Check what each key does in each state the test reaches, not just the end state.
- **Two devices' records** for BOT-13's history, one of them a phone's, and another member's prompts that must never show.
- **A scripted model with a long task**, so a run is going while the keys are pressed.
- **A headless browser** for SITE-7, which already serves SITE-2, and a way to publish and withdraw a bench figure, so the page can be checked with none and with one.

## What to compare against

- **The welcome's exact text**, in DESIGN-UI.md's "The terminal" and DESIGN-COMPUTE.md §7.11.
- **The keys table** in §7.11. Each key's meaning is the same in every state; a key that does something else anywhere is a failure.
- **The CLI page's words** in DESIGN-UI.md's CLI page, with Q-UI-109's rule for figures.

## Rules

- Every test runs from Go (10.9, decision 3). SITE-7's browser is driven from Go, as SITE-2's is.
- Section 10 is generated on the design side, so a hand edit there is lost at the next regeneration. Send changes to the design owner.
- No AI attribution in commits.

## When

- **BOT-13:** wave 5, once the console lands in M11 (CONSOLE-HANDOFF.md items 1 to 8).
- **SITE-7:** wave 5 too, with ur.io's pages (item 10). It checks the figures once the bench publishes them.
