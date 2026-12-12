# Handoff to the integration test developer: frontier labs before the merge, FL-7 and FL-9

*2026-12-11. For the developer who writes INTEGRATION.md section 10's tests in `server/sidecare2e`. Ten tests joined for entry 20 of [DESIGN-SECOND-PASS.md](DESIGN-SECOND-PASS.md#20-frontier-labs-every-route-named-first-and-tee-only-closing-them-co-112), frontier labs: FL-1 to FL-10. Two of them, FL-7 and FL-9, gate version 0 and are built now; this note covers those two. The other eight gate the second pass. No existing test changed. The entry's Tests section holds every test's text. The implementation developer's note is [FRONTIER-LABS-HANDOFF.md](FRONTIER-LABS-HANDOFF.md).*

## What changed

- The owner chose a line per harness at `ur install` (CO-115, Q-FL-2): "A line per harness (Recommended)". Its option read: "a line for each harness in its one preview, above the approval: "Anthropic reads what Claude Code reads through ur: the files, mail and history it opens with ur's tools, under your Anthropic account's terms", the approval covering it, and the harness's disclosure saying it too".
- The owner chose that each lab's disclosure names its training setting (Q-FL-4): "Yes, checked (Recommended)".
- The owner chose to build those two before the merge (Q-FL-5): "Two small now (Recommended)".
- So FL-7 and FL-9 gate version 0, as entry 10's TEEP and entry 17's UPD tests do:
  - FL-7's milestone is M3, and wave 1 orders it. Antigravity's, Gemini CLI's and Copilot CLI's legs join as each lands, by M10's exit.
  - FL-9's milestone is M11, and wave 5 orders it. The plans' legs join at M12a.
- FL-1 to FL-6, FL-8 and FL-10 gate the second pass, in wave 8 after entry 19's BW. FL-8 holds `ur install`'s `--yes` and `--dry-run` legs, since those flags are entry 8's.
- Once entries 1 to 20 are folded, section 10 plans 449 tests: 182 P0, 250 P1 and 17 P2.
  - Version 0's gate grows from 159 tests to 161.
  - The `stack` leg-runs come to 761, at most 100 hours.
- FL-7 and FL-9 are both P0. Each guards what a person is told before a lab reads their work.

## The tests

| Test | What it proves | It needs |
|---|---|---|
| [FL-7](DESIGN-SECOND-PASS.md#fl-7) | `ur install <binary>` prints its company's line after the diff and above the question; Grok Build's names another company for another company's model; an n writes nothing, and the next install shows the line again; Antigravity's, Gemini CLI's and Copilot CLI's come as each lands | a home with Claude Code's, Codex's and Grok Build's files, and the other three's from M10; a pseudo-terminal |
| [FL-9](DESIGN-SECOND-PASS.md#fl-9) | The six harness texts, and from M12a the two plans', name each lab's training setting, where it is and its default, or say the lab doesn't; the first task still shows the text after the install's line; the conformance run's check finds a renamed setting; a changed default is a new version with grace 0 | the hosted stack; the release's signed policy with the texts, under test keys; a static check over its `disclosures` line; fakes of the labs' pages; recorded harnesses |

## The changed tests

None.

## patch30, and how to render it

- `patch30_fl.py` goes into e2e-plan when the entry is folded. It runs only after `patch29_bw.py`, whose words it anchors on, and so after patches 14 to 29 in order.
- On a copy: apply patches 14 to 29, then run `python3 patch30_fl.py --into DIR`, then `render.py` and `check.py` in DIR.
- It refuses before patch29, a second time, and without `--into`, writing nothing.
- It adds `specs21.txt`, which spec.py reads after `specs20.txt` in their numbers' order.
- Never run e2e-plan's `insert.py`.
- Until the fold, build FL-7 and FL-9 from the entry's Tests section. Its text is what the patch renders.

## What the harness needs (section 10.8)

- **Homes for `ur install`.** Each test gets a temporary home holding each harness's own files, the way `user_record_test.go`'s install lays out Claude Code's. FL-7 needs Claude Code's, Codex's and Grok Build's at M3, and Antigravity's, Gemini CLI's and Copilot CLI's as each lands. INST's fuller fixture homes, which find harnesses on three systems, come with the second pass.
- **A pseudo-terminal,** `github.com/creack/pty`, as `user_record_test.go` uses for the install's question.
- **The signed policy with the texts.** Build it with test keys on sidecar's `attest_policy_build.go` builder, as sidecartest's fakes build theirs. It holds the six `harness:<binary>` texts and, from M12a, `plan:chatgpt`'s and `plan:grok`'s. A second policy changes the default's fact in `harness:codex`'s text.
- **A static check** over the policy's `disclosures` line:
  - each text of a route whose reader is a lab names the lab's setting, or says the lab names none;
  - it says so where a default isn't stated;
  - each harness text says what the harness reads through ur's tools.
- **Fakes of the labs' pages** (new): one for each page the implementation note lists, as each read on 2026-12-11, and one of OpenAI's Data controls page with "Improve the model for everyone" renamed. The conformance run's check reads these in place of the labs' sites.
- **Recorded harnesses,** as [BOT-6](INTEGRATION.md#bot-6) uses them, for Dana's first tasks to Claude Code and Codex.

## Rules

- **Fakes only.** No test reaches a lab's site, and neither FL-7 nor FL-9 has a live leg.
- **Test keys only.** No fixture holds a production policy key.
- **The words are the entry's.** Assert the line and the training phrases as §47.7 and §47.8 give them, never as the code writes them.
- **Nothing is written before y.** Compare each harness's files byte for byte before the question and after an n, as `user_record_test.go` checks them before its y.
- **The install acknowledges nothing.** After the installs, `ur disclosures` shows no acknowledgment of any `harness:<binary>` text, and the first task shows the text whole.
- **No TEE-only line in version 0.** The install's second line and the texts' Private line on TEE only come in the second pass, with FL-1, FL-2, FL-4 and FL-8. FL-7 and FL-9 don't look for them, and a version-0 text that carries one is wrong.
- **The gate.** FL-7 and FL-9 gate version 0 with the rest (10.7):
  - FL-7 from M3's exit, its other three harnesses' legs as each lands;
  - FL-9 from M11's exit, its plans' legs from M12a's.
- **Names.** Until the rename lands, the stack's `ur` answers to `install-harness` with `claude-code`, `codex` and `cursor` ([HARNESS-HANDOFF-RENAME.md](HARNESS-HANDOFF-RENAME.md)). FL-7 uses `ur install claude`, `ur install codex` and `ur install grok`, as the version-0 tests already do.
