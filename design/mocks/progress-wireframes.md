# Program progress wireframes: T25, T26, T27 and D4

[progress-wireframes.html](progress-wireframes.html) shows UI-27, UI-28 and UI-45 with synthetic fixtures, including
a program's plan (T25), a plan in the run (T26), a step's items (T27) and the desktop menu's Programs submenu (D4).
Open it in a browser. It loads nothing from outside: its content security policy allows only its own inline style and
script and `data:` images. The selectors at the top pick a screen, a fixture and a status read (Ready, Loading or
Error), and a log under them names where each click would go.

It was drawn on 2026-12-04 from DESIGN-UI.md at `7a2e5bea` (UI-27, UI-28, Q-UI-84 to Q-UI-106) and mmm's
DESIGNSTYLE.md at `f0f493d6a`, outside the repos, and added here on 2026-12-16 byte for byte (sha256 `7605954c…`,
the build's ledger revision for track program-progress-ui-design). The rest of this file is its screen hand-off and
its browser inspection, brought up to date. [PROGRESS-HANDOFF.md](../../PROGRESS-HANDOFF.md) says what the build does
for these screens, and [UI-HANDOFF.md](../../UI-HANDOFF.md) Appendix A.3 maps them to the sdk.

The original inspection and image hashes below describe the December 4 version. This revision adds the parallel
and deadline states and the desktop menu’s Left open row from second-pass entries 1, 3 and 4 (QD-1838).
See [Run progress](ui-app.html#run-progress) for the phone and wide views in context.

## Parallel work, deadlines and Left open

- In T25 and T26 select **Parallel steps**. The skeleton is marked, steps 2 and 3 work at the same time and step
  4 waits for both. T25 marks the critical path and shows estimates under First pass and Later. In **Dependency
  failed**, validation blocks its dependants while the independent form step continues.
- Select **A cut and its reason**. T26 shows the cut and “2 running at once”. Open the card to see the same T25
  plan. Drag steps under Later, or use their Earlier and Later buttons with a keyboard or touch. Move back returns
  OAuth login to First pass and updates the estimate and critical path. The review log announces each change.
  Selecting a different fixture resets the example.
- Choose **First pass delivered** to see “First pass ready at 2:14 pm” and open the delivered version from T25.
  The activity selector still covers pending and failed status reads independently of the reported plan.
- In the desktop menu choose **D1 · Left open**. Programs opens D4 and the following row routes to T35.
  Signed out, these program and thread controls are absent.

## Screens

The existing UI-HANDOFF.md Appendix A.3 holds the Bot's first screens, and section 6 the program screens T13 to T18.
The rows below sit beside them. The screens' sources in DESIGN-UI.md are the Bot's table (T1, T2, T5, T8, T13 to
T17, T25 to T27), "Program progress and activity", "Desktop menu bar" (D1, D4) and Q-UI-84 to Q-UI-106.

| Screen | Implementation and navigation | Fixture assertion |
|---|---|---|
| T1 / T26 · The bot and a plan in the run | Keep the session pill and its context share. Put the session program's thin bar and busy dot under the pill. A reported plan change adds a card in the run with what changed, such as "2 done, 1 added". The card opens T25 for that plan. | At 12 steps the card holds the whole checklist. At 13 it shows only the changed steps. A step's items show as counts. Replaying the same revision, refreshing the time left, or changing only busy adds no card. |
| T2 · Harnesses | Each harness gets its measured dot. Any agent working there makes the harness Working. Keep the existing reachability and island attach rules. | One waiting and one working agent on a reachable harness give Working. An unpaired Community island never gains an attach action from the dot. |
| T5 · The agents' feed | In time order, add a program's new goal, goal done, and each step that newly failed or blocked. Keep the harness tag and the feed's actions. | An ordinary step finishing adds no feed entry. A step blocking and a later goal done add two distinct entries. |
| T8 · An agent | The program bar opens T14. The agent's own plan, when it has one, opens T25. Keep the harness tag and Message. | Changing only a helper's plan changes its own card and its T14 node. The program bar still shows the entry agent's plan. |
| T13 · Programs | Entered from T1 or T5. Running and scheduled first, then favorites, then recent. Beside the row's existing fields, the run's goal, bar, words, dot and Needs you. Between runs, how the last run ended. | With two runs going, the row shows the newest running run's bar and dot and "+1 run". A tap on the bar opens T25. T14 lists both runs. |
| T14 · A program | The header bar opens T25. Show the Harness's activity line and Needs you apart from the dot. Each node has its role, model, dot and its own plan's bar when it has one, and opens T8. Show the declared steps, and each run's bar and spend. Keep the program's actions. | "Tell me when it finishes" starts off. Turned on, it sends goal done, run stopped and run failed. Needs-you wakes stay separate. Vendor wakes carry no content, and the words are written on the device. No live progress on the lock screen. |
| T15 / T16 / T17 · Export, share and import | T15 keeps the verbatim export and its review. Export for a goal takes its steps from the run's plan where there is one, and reviews them in the existing graph and diff. T16 starts with Include history off. After sign-in the share page lists the declared steps under its graph. T17 reviews the declared steps, flags refused models and untrusted history, and imports the schedule off. | A later run never changes an exported or shared declaration. A signed-out visitor sees the existing public summary. An import waits for the person to start a run. A missing declaration is allowed. |
| T25 · A program's plan | The goal, the bar, its words, the time left when there is a guess, and "Reported by the program". Each step with its state, its agent where known, its count or its items' counts, and a Blocked step's reason. A step with items opens T27. Earlier goals of this run, each with how it ended. Steer opens a message to the entry agent. | A new goal moves the old one to Earlier goals. Sending a Steer message leaves the checklist as it was until the agent reports a change. "This run reported no plan" and the run's counts show only for a real no-goal report. |
| T27 · A step's items | The step's title, bar and counts by state, the strip, filters with Failed and Blocked first, search by name, then the items, loading as the list scrolls, each with its state word and note. A cell opens the item or group it stands for. Keep the run's activity line. | With 10,000 known items, grouped cells cover the list, and choosing one opens its items. A new search or filter starts a new page stream. The query and the reading position survive a resize. |
| D1 / D4 · Desktop menu | Signed in, D1 puts Programs after Devices and Listeners. D4 lists the person's running programs and any that wait on them: Needs you first, then Working, Waiting and Idle, by name in each group. A row has its dot, name, the bar's words and any Needs you. A row opens T14. "N more" opens T13. | On open, List and Subscribe on this device. Closing ends the subscription. At 20 show every row; at 21, 20 and "1 more". Check Loading, "No programs running" and "Couldn't load your programs." Signed out, D1 has today's items only. Choosing a row changes no program's state. |

Native D4 is the macOS menu bar extra's menu, the Windows icon's right-click popup, and the Linux tray's dbusmenu with
`AboutToShow` and `LayoutUpdated`. On the web, the wide owner Bot view keeps its run and feed, and the phone web-app
route keeps its app referral. Who sees what on the shared program's page is DESIGN-UI.md's ur.io entry "A shared
program's page" with Q-UI-105: the declared steps only after sign-in.

## States and acceptance

The fixtures say what the screen shows. The sdk supplies numbers, identities, states and times. The apps write the
state words, plurals, units and relative times, in the 30 shared locales (DESIGN-UI.md, Q-UI-104;
localizations/README.md, "Locales"). Try a right-to-left locale and a long translation.

| Given | The screen shows |
|---|---|
| 1 or 12 steps | Every step, on every window, one bar segment per step. The state words, seen and spoken, are To do, Doing, Done, Failed, Skipped and Blocked. Failed also takes the error color. |
| 13 or 100 steps | One bar. Compact windows show Doing and Blocked first, then the next three To do, the rest folded under their counts. Wide windows show every step. A step with items opens T27 even in a one-step plan. A 101st top-level step is past the report's limit. |
| 20 steps: 10 done, 1 failed, 1 skipped, 8 open; 600 seconds left | Bar at 0.6, "12 of 20 · 1 failed · about 10 min left". Spoken (Q-UI-104): "12 of 20 steps done, 1 failed, about 10 minutes left". Every finished state counts, and the failure stays in sight. |
| A step with 250 of 500 items finished | The step adds half a step, with its own unit and counts. A total that isn't known never becomes a guessed percentage. The 500 item updates a call may carry is the producer's limit, not a page size. |
| The same goal grows from 20 to 28, 12 finished | The fill moves back to the new total. T25 says "8 added". |
| Open-ended goal, 5 open, 31 done in the last day | Still stripes and "5 open · 31 done in 24 h". The bar reads "5 open, no end set". Finished steps leave the active list after 24 hours. |
| A confirmed report of no goal, two agents running | Still stripes and what the run did so far: "12 files read · 3 written · 41 tool calls · 2 agents running" (DESIGN-UI.md, "What a run did"). A count of nothing is left out. A run whose device says nothing of its counts shows only the agents running. External harnesses use their hook and run state for the dot and this last form until their own plans are designed. A missing reply or a partial status is a different input. |
| Time left absent or present | Show a guess only when one is supplied. It needs one working minute and two finished steps or a tenth of an item list. Guesses read "about" 1, 2, 5, 10, 15, 30 or 45 minutes, then hours. None for indefinite work or while waiting on the person. |
| Run ended `done`, `stopped`, `failed` or `ended` | The fill freezes, the time left goes, open steps stay open. "Done", "Stopped at 12 of 20", "Failed at 12 of 20" or "Ended at 12 of 20", as supplied. |
| Working, Waiting, Idle, Offline | Working pulses during measured work. Waiting is a hollow dot: a queue, a retry, a wait-only tool or a wait on a person. Idle is a grey dot with when it was last active. Offline is a slashed grey dot with when it was last seen. Each dot has its word. With reduced motion Working stands still. |
| A working helper, a waiting entry agent, a device out of reach | The run is Working. T14 names the device out of reach. Working wins over Waiting, then Idle. Offline only when no agent can be reached. The helper's plan stays on its own node. |
| A running program with two actions waiting on the person | Needs you shows its own count beside the dot. A tap opens the oldest approval, question, harness prompt, plan limit or paused schedule. D4's row still opens T14. |
| Linked view, status fallback, replay or a refused attach | Linked views get updates at most twice a second per agent. The fallback is the authorized encrypted status, at its once-a-minute pace. Full items need the live view or the record. Keep the supplied counts when data is partial. Plan text stays plain text, links and markup included. The owner's live state stays apart from a signed-in visitor's share declaration. |

## Visual rules

From mmm's DESIGNSTYLE.md, at `f0f493d6a` (unchanged on 2026-12-16):

| Section | What these screens do |
|---|---|
| Placeholders, not pop-in | Reserve the measured box for content that arrives later, with the shared low-contrast skeleton, and name the busy region for assistive technology. Content or an error replaces it in place. Skeletons stand still with reduced motion. Once data is in, only Working moves. D4 uses its native Loading item. |
| One primary button per screen | The filled button goes to the flow's forward action, such as T17's Add to programs. Utilities keep their secondary style and icon. T27's filters and cells and D4's rows keep their own roles. |
| Layout follows the window, not the device; Split layouts | Compact, medium or expanded by the window and the fold: on Android 600 and 840 dp, short under 480 dp; on iOS compact or regular, with 840 pt. Navigation stays in sight, safe areas are respected, and the unsplit column is 540 pt on iOS and 640 dp on Android. Sheets and popovers stay on one side of a fold. Selection, query, scroll and open sheets survive a resize. |
| Supported form factors | Keyboard activation and a visible focus ring. T27's strip groups its cells so each target is at least 48 × 48 dp on Android and 44 × 44 pt on iOS and doesn't overlap, each labeled with its item's or group's states and counts. Capture phones, tablets and minis, both foldable displays, half-folded book and tabletop, split, short and resized windows in both orientations, and a tri-fold emulator. On the web, 360 to 430, 1280 to 1440 and 1920+ px; a phone web-app capture shows the referral. |
| Long ranked lists; Code; Modern web | T27 is a filtered list with its strip and lazy pages; the draggable position indicator belongs to ranked lists. Program text is plain text. Command blocks keep the guide's JetBrains Mono, wrapping, language bar and Copy. ur.io follows the guide's modern-web standard; check Chromium, WebKit and Firefox. |

## What the sdk gives these screens

Checked on 2026-12-16 at sidecar `67a5fdcba` and sdk `75c6466e`. Re-check before you bind.

- **T25, T26 and T27 on this device.** The sdk's `Harness.Work(agentId, runId)` opens a read-only view of one agent's
  run (sdk sidecar_harness_work.go): `State`, `Subscribe` (the state, then each later accepted update), `EarlierGoals`
  (pages of earlier goals, each with its last states and when it closed) and `Items` (a step's items by state, search
  and cursor, with the whole step's tallies). It needs an in-process Harness: a remote-mode app gets "harness: work
  views require an in-process Harness". Steer is `Harness.Steer`. Sidecar's `ProjectAgentWorkRun`
  (agents_work_activity.go) gives a run's dot, its oldest Needs-you target and the devices out of reach.
- **T25's agent on each step.** A step (`AgentWorkStep`) has an id, title, state, note and count, and no assignee.
  Show the reporting agent apart from a step's assignee until the sdk projects one. The second pass's fields
  (estimates, First pass and Later, cuts, "after", the critical path) aren't in the plan's format yet. Titles are one
  line of at most 120 characters, notes at most 200 (Q-UI-93); keep the whole title for assistive technology.
- **T26's cards and T5's entries.** Views get a bounded latest update (harness_work.go), so changes in between
  coalesce. A card or feed entry for each change needs record-backed change data or deltas the sdk projects. Never
  make history out of a refreshed time-left guess.
- **T27's strip.** `Items` pages a step's items with the whole step's tallies, but nothing projects the strip: the
  counts of each group of cells and a cursor into each group. The page's fixture supplies them. A loaded page can't
  stand in for the whole list.
- **T13, T14 and D4.** The sdk's `Programs()` has `List`, `Show`, `Run`, `Stop`, `Favorite` and `AddListener`. Its rows
  and pages carry no bar, dot or Needs you yet, and there is no `Subscribe`. Track program-progress-sdk-cli, queued
  for landing on 2026-12-16, brings the Harness work's close path, not the programs' half. D4 isn't in sdk sidecar's
  `NetworkMenuViewController` yet: its reviewed projection is on the sdk branch
  `sc/program-progress-desktop-menu-recovery` (track program-progress-desktop-menu). Don't put fixture rows where a
  production provider is missing.
- **Remote detail.** The status file's `work` field carries the plan with each item list's counts and up to 20 failed
  or blocked items, within its own 32 KiB budget (agents_status.go; DESIGN-UI.md's "What this changes in other
  documents"). An older status with no `work` field can't say that there is no plan: ask the live view or the record. The status's `counts` field carries what the run did so far, as numbers with a version; one without it says nothing of that.
- **Navigation.** DESIGN-UI.md's T25 lists T8 and D4 among the bars that open it. T8's program bar and D4's row open
  T14, whose bar opens T25; T8's own-plan bar opens T25 directly. D4 sorts Needs you, Working, Waiting and Idle, and
  gives no place to a running program that is wholly Offline with nothing waiting: keep it in the list, show Offline,
  and leave its place to the shared menu projection.

## Original browser inspection

| Excerpt | What was checked |
|---|---|
| T25 | At 390 CSS pixels a 13-step plan shows Doing and Blocked first, then three To do and the remaining counts; at 1024, all 13. A 12-step plan shows 12 segments. A group opens by keyboard and stays open through a resize. [Compact](previews/progress-t25-compact.png) · [Wide](previews/progress-t25-wide.png) |
| T26 | A 12-step update shows its whole checklist. The 13-step fixture shows only the four changed steps, an item count change among them. Keyboard selection opens T25 for the same plan. [Checklist](previews/progress-t26-checklist.png) · [Changed steps](previews/progress-t26-changes.png) |
| T27 | Four groups cover 10,000 fixture items. Choosing the third by keyboard opens 2,500 items from 5,001. The list draws a window of up to 12 rows. Search, the state filter and the scroll position survive a resize. Group targets measured at least 48 CSS pixels at 390 px wide. A four-item fixture uses one cell per item. [Selected group](previews/progress-t27-selected-group.png) |
| D4 | Loading, empty, error, signed out, 20 programs and 21. At 21, the item after the first 20 reads "1 more" and goes to T13; program rows go to T14. Arrow keys, Home, End, Enter and Escape. [Loading](previews/progress-d4-loading.png) · [21 programs](previews/progress-d4-overflow.png) |

Widths 360, 390, 599, 600, 839, 840, 1024, 1440 and 1920 CSS pixels, with a 400 px tall window among them; the plan
fit each. T25's status slot measured 608 × 64 CSS pixels at the same place in its ready, loading and error states.
With reduced motion the Working pulse stopped, and the skeletons and indefinite stripes stood still. "Something went
wrong." is the shared localization, used for the error state's size. The first keyboard pass found a fold control
that lost focus when the wide layout hid it; focus now follows the step on expanding and returns to the fold on
folding, and the state filter has a name of its own.

Runs: 2026-12-04, the original, and 2026-12-16, of this copy, each in a local headless Chrome 147.0.7727.138 with a
fresh throwaway profile, driven over the DevTools protocol by Playwright from mmm/ur.io/react. Both passed every check,
with no page errors and no outside page requests, and left no browser process behind. The captures here are the
2026-12-16 run's; six of the seven are byte for byte the 2026-12-04 ones, and T26's changed-steps capture differs only
in antialiasing. The scripts and logs are kept with the build's evidence, outside the repos
(`.stack/scratch/program-ui-design/`).

What is not checked: native geometry, screen-reader speech, the OS menus, folds on real devices, any locale but
English, and the production controllers and data. The page uses Android-sized CSS thresholds as a review choice, and
HTML keyboard behavior to stand in for the native menu.
