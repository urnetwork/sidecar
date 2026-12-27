# Handoff: program progress and busy indicators

*2026-12-04. For the build. The design is in DESIGN-UI.md. No code has changed.*

## What was decided

The owner asked for this on 2026-12-03 (UI-27) and decided every choice one at a time (UI-28).

- **A progress bar for every program.** It shows how far the program has got toward its current goal. The program reports a plan: a goal and its steps. Each step is one unit of work.
- **A busy dot for every program.** The Harness measures it from real model calls and tool calls, so the program can't fake it. It shows Working, Waiting, Idle or Offline. A separate "Needs you" chip shows when something is waiting on the person.
- **Indefinite programs** have no end or no goal. They get a striped bar that never moves, plus a count of open work. Only the busy dot moves.
- **A time-left guess**, such as "about 10 min left".
- **Size tiers.** A plan shows in one of three forms, by size: small (up to 12 steps), medium (up to 100 steps) and large (a step's list of up to 10,000 items). The owner made this a rule for every list in the apps.
- **The desktop menu** gets a Programs submenu (D4).
- **Reminders.** The Harness reminds an agent that has worked for five turns without a plan, at most twice in a run. Since 2026-12-04, only models in guided mode get reminders (DESIGN-COMPUTE.md §7.4, Q-HARN-33).

## Read first

1. DESIGN-UI.md, "Size-adaptive display", then "Program progress and activity". That section has the tool shapes, the sdk object, the limits and the busy states.
2. DESIGN-UI.md's screens: T1, T2, T5, T8, T13 to T17 and T25 to T27, and D1 and D4 in the desktop menu.
3. Q-UI-84 to Q-UI-106 in DESIGN-UI.md, each with the owner's answer.
4. INTEGRATION.md's PROG-3, the end-to-end test (added 2026-12-04).

DESIGN-COMPUTE.md doesn't have these changes yet. Until it does, follow DESIGN-UI.md's section. Its "What this changes in other documents" table lists each change.

## Build this

| # | What | In the design | In the code |
|---|---|---|---|
| 1 | Two tools. `work_plan` sends the whole plan each time, up to 100 steps. `work_items` adds or updates a step's items, up to 10,000 in a step and 500 in a call. Both check the limits, add up the totals, keep earlier goals and accept `pending`, `in_progress` and `completed` | "The plan", "A step's items", "Limits" | `agents_tools.go`, beside the `agent_*` tools |
| 2 | The `work_update` event | "Where the numbers come from" | `harness_event_sidecar.go` |
| 3 | A `work` field in the agent's status file, written whenever the status is written (at most once a minute) | the same | `agents_status.go`. Make the field `omitempty`, so a status with no plan keeps today's bytes and `agents_status_test.go` still passes |
| 4 | The busy state and Needs you, for each agent and each program | "The busy indicator" | the Harness's events; on the person's other devices, the status file |
| 5 | The time-left guess | "Time left" | beside the totals |
| 6 | Plan reminders, for models in guided mode only | Q-UI-101; DESIGN-COMPUTE.md Q-HARN-33 | beside the summary reminders: `agents_summary.go`, `harness.go`, `skill_settings.go` |
| 7 | `ur harness` prints the plan as a checklist. `ur program ls` and a new `ur program show`, with `--items`, print the bar and the dot | "Where they show" | `cli/cmd_harness.go`; `ur program` arrives with programs |
| 8 | With programs (M13a): `Programs()`'s status object and `Subscribe`; `work` in the program and in `.agentx`; export for a goal writes steps; the import sheet and the share page list a program's steps | the sdk object; Q-UI-87, Q-UI-105 | not written yet |
| 9 | The desktop menu's Programs submenu | D4 | the sdk's `NetworkMenuViewController` |
| 10 | "Tell me when it finishes" notifications, sent as content-free wakes | Q-UI-99 | the same path approval notifications use |

Items 1 to 7 don't need programs. They work for any agent in the Harness, and the plan card in the bot (T26) uses them.

## Rules

- The Harness measures busy. A program never reports it.
- Only the plan of the agent each run starts with fills the program's bar. Other agents' plans show on their own cards.
- Only the busy dot and, since 2026-12-23, the Bot and Burner tab icons ([DESIGN-ICON.md](DESIGN-ICON.md)) move. An indefinite bar never animates.
- No bare percentages. A plan is steps, counts or items.
- Plan text is plain text, with no links or formatting. Text from an agent that read untrusted input reaches other agents only as a short stub (DESIGN-COMPUTE.md §20.6).
- The sdk sends numbers, and the apps write the words in each language.
- No progress on the lock screen. Notifications are content-free wakes (DESIGN.md owner decision 88).
- No URnetwork server reads a plan.
- No AI attribution in commits.

## Who does what

- **The build** does items 1 to 10, in sidecar, the sdk and the CLI.
- **The UI developer** draws the screens (UI-HANDOFF.md). Since 2026-12-16 that handoff's section 4.2 and Appendix A.3 list
  T25 to T27 and D4, and [design/mocks/progress-wireframes.html](design/mocks/progress-wireframes.html) draws them with
  fixtures, with each screen's checks and the sdk it binds in [progress-wireframes.md](design/mocks/progress-wireframes.md).
- **The design owner** adds the changes to DESIGN-COMPUTE.md.

The [list gallery](design/mocks/ui-app.html#list-layouts) now covers the other screens and their size tiers (DESIGN-UI.md, Next 9).

[Run progress](design/mocks/ui-app.html#run-progress) shows activity, requests and reported counts side by side on T13
and T14, the bar in T1, all three T25 plan sizes, T26, T27 and the Programs menu (DESIGN-UI.md, Next 7). The
[wireframes](design/mocks/progress-wireframes.html) also show parallel work, First pass, Later, cuts and Left open.

## Not done yet

- The DESIGN-COMPUTE.md changes (DESIGN-UI.md, Next 1).
- An estimate of the work.
