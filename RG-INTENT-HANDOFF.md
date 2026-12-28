# Handoff to the implementation developer: rg over EVS, and the intent amplifiers

*2026-12-05. For the developer who builds the Harness, its tools and its screens in the apps. The design is DESIGN-COMPUTE.md §32 and §33. Smaller changes are in §7.4 to §7.8, §15, §18, §18.1, §19, §31.6, §31.8 and §31.12, and in DESIGN-UI.md's T30, T32 to T34 and CN6. No code has changed. The end-to-end tests are the integration test developer's: [RG-INTENT-E2E-HANDOFF.md](RG-INTENT-E2E-HANDOFF.md).*

## What was decided

On 2026-12-05 the owner gave two more pieces of feedback on the Harness:

- **rg** (CO-64). In the owner's words: "our default EVS tools will need something like `rg` built in. If we can implement the rg spec but accelerate it with the search index, that would be super useful for models." The owner then asked that the integration tests cover searching files with rg, and "making sure updates get reflected in the local searches".
- **Intent** (CO-65). The owner asked what Claude Code's harness does to help a model "explore/think around the user intent". Claude Code does this better, "widening the intent to hone in on meaningful goals".

The answer to the second question, in §33.3: most of what Claude Code does is supply context and keep it. It gives the model:
- the person's own guidance: instruction files, and a memory of their corrections, each with the reason;
- the person's situation;
- a cheap way to ask, with a recommended answer;
- room to think;
- a summary after compaction that keeps the person's words.

The rest is the model's training. For cheap models, the Harness makes those steps explicit, and the bench measures each one per model.

The owner answered the eight questions that were theirs one at a time, each as recommended (CO-66):

- **Where rg searches** (Q-RG-1): EVS and the workspace, beside `grep`. Then: "grep should just alias the rg with grep syntax". So `grep` is the same engine behind GNU grep's command line.
- **When the index can't narrow** (Q-RG-3): read within a limit per call, then stop and say how to narrow.
- **Untrusted files** (Q-RG-4): withheld and counted; `--ur-untrusted=include` shows them, after tainting the run.
- **rg's patterns in `search`** (Q-RG-7). The owner asked: "can evs search index support rg query syntax directly?" It can narrow, but it can't print lines, since it holds trigrams, not text. So `search` gets a regex mode: the index narrows, and the text confirms.
- **Asking** (Q-INTENT-1): `ask_person`, with a recommended choice that a run no one attends takes.
- **What it understood** (Q-INTENT-2): required in guided mode before the first write.
- **Standing guidance** (Q-INTENT-3): the person's instructions, AGENTS.md by provenance, and preferences from the person's words.
- **Plan first** (Q-INTENT-4): per prompt and per program.

## Read first

1. [DESIGN-COMPUTE.md §32](DESIGN-COMPUTE.md#32-the-bundled-rg), the bundled rg, all of it. 32.4 is what you build.
2. [DESIGN-COMPUTE.md §33](DESIGN-COMPUTE.md#33-intent-from-what-the-person-asks-to-what-they-want), intent. 33.5 to 33.12 are what you build; 33.3 and 33.4 are why.
3. In §7: the Tool budget row of §7.4, the new rows in §7.5 (`rg`, `ask_person`, `memory_note`), the `question` events in §7.6, and the new bullet in §7.8.
4. In §15: `ur rg` and `ur harness instructions` in §15.1, and `evs_rg` in §15.2.
5. In §31: the summary's sections in §31.6, the two new settings in §31.8, and the third kind of memory entry in §31.12.
6. DESIGN.md §11.14, the index: normalizer 1, trigrams, chunks, coverage and the plan. Then §16.10, whose trust rules `rg` follows.
7. In DESIGN-UI.md: the plan's new fields under "Program progress and activity", T30, T32 to T34, the Amplifiers row "Understands your goal", and CN6.
8. INTEGRATION.md's FIND-3, FIND-4 and BOT-14. These are the end-to-end tests your code has to pass.

## Build this

| # | What | In the design | In the code |
|---|---|---|---|
| 1 | `rg`'s argument parser: ripgrep 15.2.0's grammar; the flags it takes, accepts or refuses; `-h` and `-V` | §32.4 | a new `harness_tool_rg.go` beside `harness_tool_grep.go`, over one engine in new `rg_*.go` files that the tool, `ur rg` and MCP share |
| 1a | `grep` as `rg`'s alias: GNU grep's command line, basic and extended patterns with leftmost-longest matching, its output and exit statuses, and Claude Code's file rules; Pi's object arguments still accepted | §32.4 (CO-66) | `harness_tool_grep.go`, rewritten over the `rg_*.go` engine |
| 2 | Patterns: Rust's regex syntax lowered onto Go's `regexp/syntax`, run on a copy of Go's `regexp` with Unicode word boundaries | §32.4 | `rg_pattern*.go`; the copy and its license in `third_party/` |
| 3 | Files: EVS refs and the workspace walked in `--sort path`'s order; `.ignore`, `.rgignore`, and `.gitignore` inside git repositories; hidden files, binary files, encodings and links | §32.4 | `git_ignore.go`'s gitignore(5) matcher, reused; the path rules of `harness_tool_files.go` |
| 4 | Output: ripgrep's formats as it writes to a pipe, every output mode, stderr, the status line, and `details` for the UI | §32.4 | `rg_print*.go` |
| 5 | Narrowing: the trigram query built from the parsed pattern, from safe runs through normalizer 1, tested per file over its chunks under the plan's newest and masking rules; uncovered files read | §32.4; DESIGN §11.14 | a candidate query in `search_plan.go` and `search_intersect.go`, over `evs_index_trigram.go` and the normalizer; coverage from `search_status.go` |
| 6 | Freshness: each call reads the refs' heads first; offline, it uses the last pin and says how old it is | §32.4 | the evs client's head read (DESIGN §11.9) |
| 7 | Limits and trust: read limits by device and `--ur-max-read`; the stop at the result cap; untrusted writers withheld, and `--ur-untrusted=include` tainting first; the private mark; refusals | §32.4, §7.8 | `harness_untrusted.go`; the rules of `search_trust.go` |
| 8 | `ur rg`, and MCP's `evs_rg` | §15.1, §15.2 | the CLI's command table; `mcp/` beside `tools_search.go` |
| 8a | `search`'s regex mode: `regex: true` and `ur search --regex`; the index narrows per document, a host with the text confirms against the extracted text, and elsewhere a candidate is a possible match | §32.4 (Q-RG-7); DESIGN §16.10, Appendix D | `search_query.go`, `search_plan.go`, `search_confirm.go`; `harness_tool_search.go` and `mcp/tools_search.go` take the flag |
| 9 | `ask_person`: the tool, the wait, the `question` events, a run no one attends, the cap, taint, and the relay from enclaves | §33.5, §7.6, §7.10 | a new `harness_tool_ask.go`; `harness_event_sidecar.go`; `harness_turn.go` |
| 10 | The plan's intent fields, and guided mode's gate on writes until they are written | §33.6; DESIGN-UI.md's plan | `work_plan`, not written yet; the tool gate in `harness_turn.go` |
| 11 | The person's instructions in the vault, `ur harness instructions`, and AGENTS.md read by provenance | §33.7 | the prompt's order in `harness_agent.go`; the record's provenance reads |
| 12 | The situation note | §33.8 | `harness_turn.go` |
| 13 | The summary's two new sections; `result_read` reading the person's messages | §33.9, §31.6 | `harness_compact.go`; `harness_tool_record.go` |
| 14 | Checks against the goal: the report check takes `also`; the judge and the reviewer get the person's words and the intent fields; the final message's lines | §33.10 | the check file from AMPLIFIERS-HANDOFF.md's item 9 |
| 15 | Preferences: `memory_note`, Undo, and Settings › Memory | §33.7; DESIGN-UI.md T30 | the memory file from AMPLIFIERS-HANDOFF.md's item 18, built earlier |
| 16 | Plan first: `/plan`, `ur harness --plan` and a program's `plan_first` | §33.11; DESIGN-UI.md T33 | `harness_turn.go`; the manifest's keys (§29.8) |
| 17 | The screens: T32's question card, T33, T34, the preferences in T30, and the questions in CN6 | DESIGN-UI.md | the apps; the console |
| 18 | The bench: the 8 intent tasks, the 4 held-out ones, and the settings per model they set | §18.1, §33.12, §31.8 | the bench, its tasks in this repository under `bench/` ([owner decision 1137](DESIGN.md#od-1137), 2026-12-23; first a private repository) |

Items 1, 1a, 2 to 7 and 9 to 14 come in M11, with the `rg` flags 32.9 lists. Items 8 and 8a, the rest of `rg`'s flags, and items 15 and 16 come in M13a. Item 17 follows each item's milestone, and item 18 comes with the bench in M11. Until the bench has measured a model, it runs guided, with the intent fields required and the default question cap.

## Rules that are easy to miss

- **The index only narrows.** Never print a line that the file doesn't hold, and never skip a file the index doesn't cover at its listed version. The outputs must be identical with the index on and off; test both.
- **Safe runs only.** A required string gives trigrams only from its safe runs; any other code point ends a run. A property test must hold that every generated text a generated pattern matches passes its query.
- **Fresh every call.** Each `rg` call reads the refs' heads first. A changed file is newer than the index's coverage, so it is read whole.
- **An answer approves nothing.** The question card never shows Approve. In a tainted run, the question's options stay the run's text for `untrusted_target`.
- **Preferences.** One is written only in an untainted run, only from a message of the person's, which it names.
- **AGENTS.md.** If any of its versions came from somewhere other than the member's devices or untainted runs, it is untrusted text, and reading it taints the run.
