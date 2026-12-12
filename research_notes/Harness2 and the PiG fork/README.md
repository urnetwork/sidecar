# Harness2 and the PiG fork: research notes

For the owner's question of 2026-12-11 (CO-114): "can we include the learnings from Google Harness2 in our harness? `https://github.com/google-research/harness2` would it be easier for us to maintain a fork of PiGo that includes additional features like Harness2 recursive harness improvement?" "PiGo" is PiG, github.com/Pi-in-Go/PiG, formerly github.com/MichaelKinsy/PiG, which DESIGN-COMPUTE.md §7.3 reads. DESIGN-SECOND-PASS.md's entry 22 designs the answer, and design/reports/Harness2 and the PiG fork.md sums it up. The owner answered the entry's questions the same day (CO-117), and asked for the Harness as its own package, "our harness can just be sidecar/harness", "if we can follow the dependency rules in connect/CODESTYLE.md"; harness-package.md checks that.

Read 2026-12-11. Harness2's repository at commit `6868817518876de8fd170c6a8354daca273b6191` (2026-11-02, its last push), read and never run; its paper, arXiv 2610.14224v1 (submitted 2026-10-09, 37 pages), read in full; its issues and pull requests through GitHub's API. PiG at `69c7e798` (v0.9.5, 2026-12-11), against the `40b509fb` (2026-11-18) that DESIGN-COMPUTE.md §7.3 cites, read and never built; upstream Pi's releases. Sidecar's own Harness measured at `2aef0615`. The downloads, a clone of each repository, the API's JSON and the papers' PDFs, were kept with the research, outside the repository, and none was executed.

**Checked again for entry 22 (2026-12-11).** The quotes entry 22 and its report use were found again in the local copies: Harness2's prompts and code at 6868817 and its docs; its paper's text; the matched-budget study, DGM, STOP and AHE in their PDFs; and PiG's CONTRIBUTING.md and SECURITY.md at 69c7e798. Figures marked "read off" were read from rendered figures and are approximate.

## Files

| File | What it holds |
|---|---|
| [harness2-release.md](harness2-release.md) | What the repository is: README and docs, layout, configs, license, maintenance (commits, contributors, issues, pull requests, dates) |
| [harness2-recursion.md](harness2-recursion.md) | Precisely what "recursive harness improvement" changes, with what, judged how, and with which guardrails, from the code and the paper |
| [harness2-results.md](harness2-results.md) | Measured gains, compute, failure modes, independent attempts to reproduce, and the matched-budget critique |
| [harness2-mapping.md](harness2-mapping.md) | Each learning against sidecar's Harness: adopt, adapt or skip, why, and where; what a loop may change on a person's device and what only a signed release may change; goodput; what entry 22 took differently |
| [harness2-papers.md](harness2-papers.md) | The papers Harness2 builds on and those that test the same idea, which have notes in factury's research/papers, and which were only skimmed |
| [harness2-questions.md](harness2-questions.md) | The questions, as entry 22 numbers them, with the recommended option first, the owner's answers (CO-117), the two questions those answers raised, and what is still unknown |
| [pig-recheck.md](pig-recheck.md) | PiG at v0.9.5 against 40b509fb: size, commits and releases, contributors, API breaks, each of §7.3's findings checked again, license, and upstream Pi's release pace |
| [sidecar-harness-measured.md](sidecar-harness-measured.md) | Sidecar's Harness at 2aef0615: files, lines and tests; which part does what Pi does and which is sidecar's own rules; how much of §7 is built |
| [fork-options.md](fork-options.md) | Forking PiG, keeping the Harness, an extension, or Harness2 as an outer loop, compared on lines to own, merge cadence, size, wasm, security patches, licences and time to first value |
| [harness-package.md](harness-package.md) | Whether the Harness's files can become github.com/urnetwork/sidecar/harness under connect/CODESTYLE.md's layering rules: what the root package and the Harness use of each other, why a plain move breaks the rules, the seams in the parent that would keep them, and the owner's choice to keep it in the root |

The paper notes, in factury's format, are in factury's research/papers: `harness2-2610.14224.md`, `rethinking-harness-evolution-eval-2607.12227.md`, `darwin-godel-machine-2505.22954.md`, `stop-2310.02304.md`, `llm-self-preference-2404.13076.md` and `agentic-harness-engineering-2604.25850.md`.

## In brief

- **What Harness2 is.** An outer loop, not a harness. It wraps an existing coding agent, OpenCode or Codex, and edits eight files the agent reads. For each task an improver model proposes two scoped edits, both run, and it composes a successor from what the runs show; adopted harnesses and lessons go into a per-domain library. No answer key is used. Apache-2.0 research code, "not an officially supported Google product".
- **Gains and costs.** One step raised all twelve benchmark settings, by 1.2 to 11.8 points, at about 6 to 8 times a plain run's tokens and at least three runs' wait; on a person's task that is about a fifteenth to a twentieth of a plain run's goodput.
- **Doubts.** At equal runs, about even with best-of-4; behind plain parallel sampling at matched budgets in an independent study (arXiv 2607.12227); no gain in an independent port (issue #201); its own selector chose a 55-point output over a 95.
- **For sidecar.** Not on people's tasks by default; the owner made it an opt-in per program, metered, its edits that run's alone and its improver sessions tainted with no outward tool (CO-117). On URnetwork's bench, as the harness search's proposer, admitted only by the bench's checkers on held-out tasks and shipped signed. In a person's eval suite, as drafts of their own rules and skills, each waiting for their tap. A dozen smaller lessons, and a pinned set no loop may edit.
- **The fork.** Harness2 needs no fork: it works beside a harness through a five-method adapter. A fork of PiG owns 145,000 to 1.23 million lines that changed by about 330,000 in 23 days, merges a Pi release about weekly, keeps §7.3's four code findings, and has no js build; sidecar's Harness is 18,053 lines. The owner kept sidecar's own Harness and dropped PiG from the enclave image (CO-117): attach reaches the `ur` Harness alone, and PiG stays only the source of the Pi 1.5.0 goldens.
- **The Harness's own package.** It can't move as it is: 68 declarations elsewhere in the root package use 95 of the Harness's, so the root would import its child. With the shared types kept in the root and interfaces the root declares for the loop, it could, in about 1 to 1.5 engineer-months. The owner chose "Keep it in the root" (Q-HIMP-19): the Harness stays `harness_*.go`, and no seams are built.
- **PiG, before the merge.** The owner had the current build drop PiG now (Q-HIMP-20, "Drop it now (Recommended)"): attach's hello takes `ur` alone, dependencies.yml and NOTICE name PiG only as the goldens' source, and M14 never builds PiG into the image.

Not kept here: the static import-closure scanner used for pig-recheck.md's counts and the declaration reader used for harness-package.md's, scripts kept with the research outside the repository, and the downloads.
