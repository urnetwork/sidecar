# The Harness as its own package: what the dependency rules allow

The owner, 2026-12-11, while answering entry 21's questions: "our harness can just be sidecar/harness", then, asked what was meant: "it's own package, if we can follow the dependency rules in connect/CODESTYLE.md" (CO-117). This note checks whether the Harness's files, `harness_*.go` in sidecar's root package, can become `github.com/urnetwork/sidecar/harness` under those rules, and what would make it possible. DESIGN-SECOND-PASS.md's entry 22 asked the owner Q-HIMP-19, and the owner chose "Keep it in the root" (CO-117): the Harness stays `harness_*.go` in the root package, and no seams are built (D-HIMP-19). What follows is the reason, kept for the record.

Read 2026-12-11 at sidecar `2aef0615`, declaration by declaration, with no build: every non-test `.go` file of the root package was parsed for its top-level declarations and the identifiers each one names, methods joining their type's declaration. Struct field names and composite-literal keys were skipped, so a field that happens to be called `Harness` doesn't count as a use. The counts are a reading of the code, not a compiler's: a name used only through reflection or a build tag no file sets would be missed.

## The rules

connect/CODESTYLE.md, "Package layering", which sidecar's CODESTYLE.md repeats word for word:

- "A package must never import its own subpackages. Dependencies point one way: a subpackage may import its parent or a peer, never a child."
- "The package clause, not just the directory, determines this boundary. An internal `_test.go` file declaring `package connect` is part of connect and must obey the same rule."
- "If a parent and a child need to share code, that code belongs in the **parent**, not in a child the parent then imports. Do not reach for `internal/` to get around this"
- "Shared code that several files in one package need is just a file in that package. Name it for what it is, and prefix the files of a cohesive group so the grouping survives the flattening". The `harness_` prefix is that rule at work today.
- "An identifier that no longer crosses a package boundary should be unexported."

sidecar holds itself to them in `check/layering_test.go`: R-REPO-5's check that no parent package imports a child, and DESIGN.md §4.4's root rule: "Of this module's packages, the root imports only `protocol` and `protocol/bridge`", the one exception owner decision 52 allows.

## The measurements

| What | Count |
|---|---|
| The root package's non-test files | 1,508 |
| The Harness's non-test files, `harness_*.go` | 47, 18,053 lines |
| The Harness's test files | 42, 41 of them `package sidecar` and one `package sidecar_test` |
| The Harness's top-level declarations | 932, 269 exported, 16,483 lines of declarations |
| Root declarations the Harness uses | 265, 21 unexported |
| Harness declarations root code uses directly | 95: 37 types, 40 values, 18 functions; 27 unexported |
| Root declarations that use them | 68 |
| Root files that declare methods on the Harness's types | 2: session_continue.go (the recorder and the session journal) and session_daemon.go (`(*Harness).OpenView`) |
| Root files that declare a Harness type again | 1: sidecar_compute_leg.go, an empty `HarnessSettings` for the legs that run no compute |
| Other packages naming the Harness's identifiers | `cli` 36 names (146 uses), `sidecartest` 35 (78), `mcp` 1 (`HarnessUntrustedText`); the sdk's `SidecarHarness` on its sidecar branch |
| Root internal test files outside the Harness that use its names | 62 |

What root code reaches into, by example: `Sidecar`'s methods; `SidecarSettings`' `Harness *HarnessSettings` field; the sessions' continue (`SessionContinue` holds a `*Harness`), storage (`func() *Harness`), export to Pi's format and rendering; `GitTool` and `NewGitTool(harness *Harness, …)`; the web search, compute, agents and models-list tools, all written against `HarnessTool`, `HarnessCall`, `HarnessToolResult` and `HarnessToolUpdate`; and type assertions on the concrete agent, `agent.(*harnessAgent)`, in agents_status.go and compute_tools.go. The Harness is started as a compute component: harness_component.go registers `sidecarHarness` through `registerComputeComponent`.

## Why the files can't simply move

- **As they are.** The 95 declarations would be in the child, and the 68 root declarations that use them would make the root import its child. The root rule and R-REPO-5 both refuse that.
- **With what reaches in.** Moving the 68 users along, and then what uses them, closes over 1,332 more of the root's 1,508 files, leaving 129. That is the root package moved under a new name.
- **Leaving in the root whatever root code reaches.** The closure of what root code reaches keeps 489 of the Harness's 932 declarations, 8,936 of its 16,483 lines of declarations, in the root: about half the Harness, its agent, its `Harness` type and its recorder among them.

## What would make it possible: seams in the parent

The rules say where shared code goes: in the parent. So:

- **Stays in the root**, under the `harness_` prefix: Pi's formats (entries, messages and their JSON), the event types, the tool API every tool is written against (`HarnessTool`, `HarnessToolSpec`, `HarnessCall`, `HarnessToolResult`, `HarnessToolUpdate`, the tiers and profiles, `RegisterHarnessTool`), the settings and budgets, approval and UI requests, the run store and its marks, the untrusted-text markers and sanitizers, and the send targets.
- **Interfaces the root declares**, for what root code asks of the loop today through concrete types: the Harness (a view, a session to continue or store), an agent (its budget, its end, its turn's writers), the recorder and the session journal, and the workspace. Root code calls only these.
- **Started without being named**: the Harness registers itself as a compute component, as it does today.
- **Moves to `harness/`**: the loop and what only it uses, its agents, turns, tool runner, retries and compaction, record writer, attach server, renderer, UI broker and the daemon's side, with their internal tests. Inside the package the files drop the `harness_` prefix.
- **Wired by** `cli/` (package main, a child), `sidecartest/` (a peer) and the sdk (another module), each of which the rules let import both.
- **Checked by** what exists: the root rule and R-REPO-5 refuse a root file that imports `harness`, so the move needs no new check; the goldens and the tests that drive the Harness show that no behavior changed.

By inference, about 1 to 1.5 engineer-months: the seams, the move, the internal tests that follow their code, and the legs' and layering checks' lists. The exact list of seams is settled when the move is made, since the code changes meanwhile.

## When

Track H is building M11 to M14 on these files now. Moving them, and changing what 68 declarations and 62 test files reach, before the merge would collide with that work, and nothing before the merge needs the package. Entry 22 recommended the second pass (Q-HIMP-19's (a)); (b) was the same before the merge; (c) keeps the Harness in the root, grouped by its prefix, which the rules also allow. The owner chose (c): "Keep it in the root".
