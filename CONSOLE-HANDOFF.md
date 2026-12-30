# Handoff to the implementation developer: the console, and ur.io's CLI page

*2026-12-04. For the developer who builds `ur`'s terminal Harness, and for whoever builds ur.io's CLI page. The design is DESIGN-COMPUTE.md §7.11 and DESIGN-UI.md's "The terminal" and "CLI page". No code has changed. The end-to-end tests are the integration test developer's: [CONSOLE-E2E-HANDOFF.md](CONSOLE-E2E-HANDOFF.md).*

## What was decided

On 2026-12-04 the owner asked for three things (CO-61 to CO-63; DESIGN-UI.md UI-32 to UI-36):

- **The console.** `ur harness`, in a terminal, opens the Harness full screen. Plain `ur` did until 2026-12-29, and prints help alone since (CO-257). From top to bottom it shows the session's text, the prompt and the pills. Each pill is a full-screen takeover. The owner's rules: "escape always goes to the prompt. ctrl-c always clears the prompt", and then "A key does one thing no matter the context."
- **Stopping a run.** The owner chose a Stop pill (Q-UI-108). It is the only way to stop a run. Escape at an empty prompt stops nothing: the owner called that "a horrible modal anti-pattern".
- **The welcome.** The console opens with "Get more from your AI" and a guide to the reviewer, focus on delivery, mixing and matching models, coordinating across harnesses, and the private tools built in. Under it, five lines tell how to work with tools (CO-257, 2026-12-29).
- **The focus.** "Get more from your AI": cheaper and easier value from AI. ur.io's CLI page leads with it, and so do README.md, the pitch (now design/pitch6.html) and a dated line in design/PLAN.md (Q-UI-110).
- **The CLI page's figures.** Since 2026-12-08 the mentor point shows the model picker's number, projected until the bench measures it, and "Fewer deviations" shows none (CO-90; DESIGN-COMPUTE §40.16). The TEE point says "private inference in verified hardware", not "complete privacy".

## Read first

1. [DESIGN-COMPUTE.md §7.11](DESIGN-COMPUTE.md#711-the-console): the console, its keys, pills, history and search, the welcome, and the line renderer it keeps behind `--plain`.
2. DESIGN-UI.md's [The terminal](DESIGN-UI.md#the-terminal), with screens CN1 to CN8 and the welcome's exact text, and its **CLI page** under ur.io.
3. D-HARN-32 to D-HARN-36, and §7.13's three new rejected alternatives.
4. DESIGN-COMPUTE.md Appendix D and Appendix H. Bare `ur` prints help, with a terminal and without one, `ur harness` opens the console, and `ur mcp` alone speaks MCP ([owner decision 57](DESIGN.md#od-57), as CO-257 changed it).
5. INTEGRATION.md's BOT-13 and SITE-7.

## Build this

| # | What | In the design | In the code |
|---|---|---|---|
| 1 | `ur harness` on a terminal opens the console, with its flags, and with a prompt it answers that alone; bare `ur` prints help; `ur harness --plain` gives the line renderer; `ur mcp` alone speaks MCP (CO-257) | §7.11, D-HARN-32 | `cli/`'s dispatch, which `cli/ur/main.go` calls |
| 2 | The screen: raw mode and size from `golang.org/x/term`, the alternate screen, three regions redrawn on events and on resize, bracketed paste; no terminal-UI framework | §7.11 | new console files beside `harness_render_terminal.go`, which renders the session's text |
| 3 | The keys, each with one meaning wherever focus is: Esc, Ctrl-C, Up and Down, Left and Right, Enter, Ctrl-R, Ctrl-D, PgUp and PgDn, Tab, Alt-Enter, Ctrl-G | §7.11's table, D-HARN-33 | the console's key decoder |
| 4 | The pills and their takeovers: Session, Model, Harness, Agents, Balance; Needs you when something waits; Stop while a run goes | §7.11, D-HARN-34; DESIGN-UI.md's pill table | each takeover reads the sdk's views, as the apps' screens do; Stop calls `Abort` |
| 5 | History from the person's records in the vault, on every device of theirs, never a file of its own; Ctrl-R search | §7.11, D-HARN-35, §24 | the record's reader (`harness_record.go`) |
| 6 | Steering while a run goes; a `ui_request`, a disclosure or the model-failure offer as a takeover, left unanswered under Needs you on Escape | §7.11 | `harness_ui.go` |
| 7 | The welcome, `/guide`, and the config's `console.guide` (`full` or `short`) | §7.11, D-HARN-36; DESIGN-UI.md CN2 | the console |
| 8 | Leaving with Ctrl-D: runs keep going in the daemon, the draft is kept, and the next `ur harness` comes back to the session | §7.11 | the console; the daemon's Harness (§20.7) |
| 9 | A `## ur` section in `cli/UI.md` for the console's keys and pills | — | `cli/UI.md` |
| 10 | ur.io's CLI page: the headline, the six points with figures only from the bench, the install box, and the technical features as boxes linking to their docs, the console's and the amplifiers' among them | DESIGN-UI.md's CLI page; the `w-cli` mock in design/mocks/ui-site.html | the ur.io site |

Items 1 to 9 come with the loop in M11. Item 10 comes with ur.io's pages, and its figures come from the bench's measured results before launch (DESIGN-COMPUTE.md §31.4).

## Rules

- A key does one thing, whatever has focus. Escape never stops or quits anything. Ctrl-C clears the prompt and nothing else. No key needs pressing twice.
- Only the Stop pill stops a run, and Ctrl-D never stops one.
- History comes only from the person's own records, never from another member's, and never from a plaintext file on disk.
- Untrusted text keeps the line renderer's sanitizing: ESC, C0 and C1 removed, and OSC 8 links only to URLs the renderer checked.
- On the CLI page and in README.md, no figure appears unless the bench measured it, and no figure compares URnetwork with anyone else.
- No AI attribution in commits.

## Tests

The end-to-end tests are BOT-13 and SITE-7 ([CONSOLE-E2E-HANDOFF.md](CONSOLE-E2E-HANDOFF.md)). BOT-13 drives the console through a pseudo-terminal with a scripted model.

Unit tests are yours:

- Each key in every state: the prompt, history, search, the pills, each takeover, a run going, a run stopped.
- Ctrl-C with a draft, with an empty prompt, and in a takeover.
- The Stop pill with sub-agents.
- Ctrl-D and coming back, with the draft restored.
- History merged from two devices' records, and another member's prompts never shown.
- Resize mid-run, and bracketed paste of several lines.
- `--plain` output matching today's renderer.

No Go test was run for this change.

## Estimate

About 1 to 1.5 engineer-months in M11 on track H ([DESIGN-COMPUTE.md §19.4](DESIGN-COMPUTE.md#194-effort-and-staffing)). The whole build is now about 114 to 158 engineer-months, and the first release's path grows by about a quarter to a third of a month unless track H grows.

## Keyboard and terminal drawings

[Console and terminal](design/mocks/ui-app.html#console) links the console drawings, including
[CN1 to CN8](design/mocks/ui-app.html#console-states), other pill states and CN21.
The terminal mockups illustrate the visible result. They never start a process.

## Not done yet

- The CLI page's number stays projected until the bench measures it (DESIGN-COMPUTE §40.16).
