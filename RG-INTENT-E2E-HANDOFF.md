# Handoff to the integration test developer: rg, fresh searches, and intent

*2026-12-05. For the developer who writes INTEGRATION.md section 10's tests in `server/sidecare2e`. Three tests joined: FIND-3, FIND-4 and BOT-14. The design is DESIGN-COMPUTE.md §32 and §33. The implementation developer's note is [RG-INTENT-HANDOFF.md](RG-INTENT-HANDOFF.md).*

## What changed

- On 2026-12-05 the owner asked for rg in the default EVS tools (CO-64). Then: "I want to add searching files with rg, and making sure updates get reflected in the local searches, to the INTEGRATION.md cases". That gave FIND-3 and FIND-4.
- The intent amplifiers (CO-65) gave BOT-14.
- The owner's answers (CO-66) made `grep` an alias of `rg` with grep's syntax, and gave `search` a regex mode. FIND-3 covers both.
- Section 10 now plans 136 tests: 45 P0, 80 P1 and 11 P2. FIND-4 is P0, because a search that misses a change misleads every agent that relies on it.

## The tests

| Test | What it proves | It needs |
|---|---|---|
| [FIND-3](INTEGRATION.md#find-3) | rg's output and exit status equal ripgrep 15.2.0's for every flag the design takes, with the index on and off; `grep`'s equal GNU grep's. A phone reads only the files the index can't rule out. The read limit stops with a notice. Untrusted writers' files are withheld. `search` with a regex finds every matching document | ripgrep 15.2.0 and GNU grep as oracles; a corpus repo of 5,000 files; ScriptedModel; Claude Code through MCP |
| [FIND-4](INTEGRATION.md#find-4) | Every write, edit, rename, removal and erasure shows in the next rg on every device. It shows in `search` at once on a device that holds the text, and within one index round elsewhere | the hosted and Community stores; a git-mode repo whose companion index push can be held back; a phone the test can take offline |
| [BOT-14](INTEGRATION.md#bot-14) | `ask_person`, the plan's intent fields, instructions and preferences, compaction keeping the person's words, and a run no one attends | ScriptedModel; a scheduled program; an enclave, for the relay |

## What the harness needs (section 10.8)

- **ripgrep 15.2.0 in the test image, as the oracle only.** The tests run it with `--sort path` over a checkout of the same version, and compare bytes. It never runs inside the system under test. Its license is MIT or the Unlicense.
- **GNU grep, the release the enclave image carries, as the second oracle.** Run it over the files ripgrep would search, since `grep` keeps Claude Code's file rules: ignore files respected, binary files skipped, hidden files searched.
- **A read log.** A way to see which files each device read from EVS, to prove the phone read only candidates.
- **A held companion push.** A way to hold back a git-mode repo's companion index push, so a file stays newer than the index's coverage.
- **Offline and back.** A way to take a device offline and bring it back.
- **Scripts.** ScriptedModel scripts that call `ask_person`, `work_plan` with the intent fields, and `memory_note`.

## Rules

- **FIND-4's `search` holds follow DESIGN §11.14.** The phone says "not yet searchable" until its round lands, and never shows a removed line as a confirmed match. Don't assert more than that for `search`; `rg` reads what the index doesn't cover, so it shows every change at once.
- **`--json`.** Compare rg's JSON output without its timing fields.
- **The gate.** All three tests gate version 0, as every test in section 10 does (10.9, decision 1).
