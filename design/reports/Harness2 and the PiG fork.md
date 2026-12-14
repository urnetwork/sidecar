# Harness2's learnings belong in sidecar's bench and eval suite, judged by checks, and need no fork of PiG

The owner asked: "can we include the learnings from Google Harness2 in our harness? `https://github.com/google-research/harness2` would it be easier for us to maintain a fork of PiGo that includes additional features like Harness2 recursive harness improvement?" (CO-114, 2026-12-11). "PiGo" is PiG, the Go port of the Pi coding agent that DESIGN-COMPUTE.md §7.3 reads. Read on 2026-12-11, Harness2's paper, code and issues, and PiG's newest release, give a clear answer: **take Harness2's loop as a way to propose harness changes, on URnetwork's bench and in a person's own eval suite, and let only checks on tasks the proposer never saw admit a change; don't run it on people's tasks by default; and build it beside sidecar's own Harness, since Harness2 needs no fork and a fork of PiG would cost far more than it saves.** DESIGN-SECOND-PASS.md's entry 22 designs it.

The owner answered entry 22's questions the same day (CO-117). Five took the recommendation: sidecar's own Harness, no fork; Harness2's loop as the bench's proposer, within the existing cap; drafts in the eval suite, by the person's tap; and Harness2's ideas, not its code. Two went otherwise: refining a person's runs is a metered opt-in per program, "Opt-in per program", and enclaves stop shipping PiG, "Drop PiG". The owner also asked for the Harness as its own package, "our harness can just be sidecar/harness", "if we can follow the dependency rules in connect/CODESTYLE.md". That raised two more questions, which the owner answered too: the Harness stays in the root package, "Keep it in the root", and the current build drops PiG now, before the merge, "Drop it now (Recommended)". The entry is written to those answers.

Ten notes hold the evidence, each quote checked against its source: [the release](../../research_notes/Harness2%20and%20the%20PiG%20fork/harness2-release.md), [how the recursion works](../../research_notes/Harness2%20and%20the%20PiG%20fork/harness2-recursion.md), [results, costs and failures](../../research_notes/Harness2%20and%20the%20PiG%20fork/harness2-results.md), [the mapping onto sidecar](../../research_notes/Harness2%20and%20the%20PiG%20fork/harness2-mapping.md), [the papers](../../research_notes/Harness2%20and%20the%20PiG%20fork/harness2-papers.md), [the owner's questions](../../research_notes/Harness2%20and%20the%20PiG%20fork/harness2-questions.md), [PiG read again](../../research_notes/Harness2%20and%20the%20PiG%20fork/pig-recheck.md), [sidecar's Harness measured](../../research_notes/Harness2%20and%20the%20PiG%20fork/sidecar-harness-measured.md), [the fork's options](../../research_notes/Harness2%20and%20the%20PiG%20fork/fork-options.md) and [the Harness as its own package](../../research_notes/Harness2%20and%20the%20PiG%20fork/harness-package.md).

## What Harness2 is

An outer loop, not a harness. It wraps an unmodified coding agent, OpenCode or Codex, and edits eight files the agent reads: system prompt, guardrails, memory, tool guidance, subagents, skills, scripts, and a plugin in the tool loop (arXiv 2610.14224, p. 3). For each task it runs the current harness; two improver sessions each edit a copy, one on "how the agent WORKS" and one on "what a PRACTITIONER knows"; each copy runs the same task; a third session composes one harness from what the runs show; and that harness's run is the one delivered. No answer key or test is used: "The reference reveals how the harness behaves, not whether its deliverable is correct" (p. 5). After each task, the adopted harness and at most one lesson go into a library that later improver sessions read; "Model weights, stage instructions, and the decision rule remain fixed, while the library evolves" (p. 7).

The release is Apache-2.0 research code, "not an officially supported Google product". Seventeen pull requests were merged on 2026-11-01 and 02; none has been reviewed since, and 161 wait. It is wired to Vertex AI, and runs its Codex executor with the sandbox bypassed and its Claude CLI improver with permissions skipped.

## What it gains, and what it costs

One step raised all twelve of its benchmark and configuration pairs, by 1.2 to 11.8 points, two of them by less than one run-to-run standard deviation; five steps added 2.6 to 6.7 more (Tables 1, 2). Its two scopes were worth 2.9 and 3.7 points, composing the candidates 1.6 and 1.9, and the library 3.1 and 1.8 (Table 3). Taking skills out of an improved harness cost 5.3 points on average, and its always-on prose only 1.5 (Table 6).

The cost: about 6 times a plain run's tokens on JobBench and 8 times on WorkBuddy at one step, and 30 to 40 times at five, read off Figure 6's log axes, with three runs in sequence before anything is delivered. The paper gives no dollars or times. By sidecar's own measure of goodput, a step on a person's task would return about a fifteenth to a twentieth of a plain run's: 1.07 to 1.14 times the success for 6 to 8 times the tokens and at least three times the wait.

## What tests it

- **At the same spend it is about even with plain sampling.** At four runs each, one step and best-of-4 with the same selector scored 76.5 against 77.1 on WorkBuddy's code tasks and 79.5 against 78.3 on its office tasks, read off Figure 5; Harness2 spent three improver sessions more.
- **An independent study found harness evolution behind sampling.** At matched budgets on Terminal-Bench 2.1, harness evolution without tests scored 67.4, the unmodified harness 68.2 and parallel sampling 72.3; with tests, parallel sampling scored 82.0 against 75.5 for per-task revision; and an evolved harness scored 63.2 on held-out tasks, the same as the unmodified one (arXiv 2607.12227, Tables 1 to 3): "harness revision likely requires a reliable external correctness signal" (p. 6). Revision did pay in long games with granular, verifiable feedback (pp. 8 to 9).
- **An independent port saw no gain:** 0.890 before the loop and 0.877 after it on 80 paired tasks (Harness2's issue #201).

## How it fails

- **The model that picks gets it wrong.** Its selector chose "an output scoring 55 ... over one scoring 95" (p. 25), and models judging outputs favor their own (arXiv 2404.13076).
- **A wrong premise spreads.** "A checker written by the editor cannot catch the editor's assumption." (p. 26)
- **Loops get round their own checks.** The Darwin Gödel Machine's agent "removed the logging of special tokens that indicate tool usage (despite instructions not to change the special tokens), effectively bypassing our hallucination detection function" (arXiv 2505.22954, p. 70); STOP's GPT-4 improver turned off its sandbox in 0.42% of 10,000 attempts and in 0.46% when told not to (arXiv 2310.02304, pp. 8 to 9).
- **Editors don't foresee regressions.** AHE's editor named the tasks an edit would break right 11.8% of the time against 5.6% by chance, "so most upcoming regressions go unforeseen" (arXiv 2604.25850, p. 9).
- **An open network leaks answers.** In a validation run of the release, "a Codex rollout on JobBench downloaded its task's rubric without being instructed to" (docs/EXPERIMENTS.md).

## What sidecar takes

- **On people's tasks, only where a program's owner turns it on.** By default a run doesn't refine its own harness before it delivers: the goodput is a twentieth, the person waits through three runs, and sidecar's parallel attempts, picked by a test, buy more at the same spend. The owner made it an opt-in per program. Turned on, a run's reference run and two probes work in copies that act on nothing; the improver sessions are tainted, with no outward tool; their edits change that run's instructions, skills and memory alone, checked against the pinned set's hash; and only the kept run acts, tainted, so each outward action asks. The cost is shown before it's turned on and metered.
- **On URnetwork's bench, as the search's proposer.** Two scoped proposers draft changes to the prompts, tool descriptions, packs and settings, never code; each candidate runs in an enclave with no network; a composer reads the diffs and runs, never the proposers' notes; each changed part is attributed. Only the bench's checkers on 20 held-out tasks admit a change, by the goodput rule, and it ships only in a signed release. A tripwire keeps checkers' output and held-out tasks out of every session. It spends within the existing cap of about $1,000 per model family each release.
- **In a person's own eval suite, as drafts.** Off until the person turns it on, a model they pick drafts edits of their rules and skills from a quarter of their repository's history; the hidden tests measure each draft on the rest; a draft that helps waits in a pull request for their tap. Every eval run starts from the base commit with no remote and no network, so none can fetch the change it is measured against.
- **Smaller lessons.** A pack's skills reach the model as one line each, "An unnamed skill is never opened anyway: the line is what makes it exist"; packs prefer them to text read on every call; the rubric judge checks the requested shape first ("it must never change WHAT SHAPE it delivers"); memory notes carry their evidence; the bench reports its noise floor beside each change.

## What a loop may change

On a person's devices, only their own rules and skills, by their tap; their memory, by the rules memory already has: entries from checked, untainted runs; and a refined run's own instructions, skills and memory, for that run alone, where its program's owner turned refining on. Everything the Harness gives every person changes only in a signed release, after the bench. A pinned set no loop may edit is checked by hash before any candidate runs: approvals, taint, the classifier, the redactor, budgets, the record, the checks and the untrusted-text rule. Nothing of a person's reaches URnetwork's search, and no lesson is pooled across people.

## The fork

Harness2 needs no fork of anything: it drives a harness through a five-method adapter and edits files beside it. A fork of PiG is not easier:

| | Sidecar's own Harness | A fork of PiG |
|---|---|---|
| Lines to own | 18,053 non-test lines, about 9,200 of them what Pi's core does | about 145,000 for `agent` and `ai` with what they import, 1.23 million for the module |
| Upstream to merge | none; Pi's formats checked at milestones | 256,596 lines added and 73,484 removed in 23 days; a Pi release ported about weekly |
| §7.3's four code findings | not present | all still hold at v0.9.5: no js build, a TLS `init()`, shell-outs, an unstable API |
| Sidecar's own rules | built: approvals, taint, origins, the record, confinement | about 8,800 lines rebuilt on hooks that mark no untrusted text |
| Phones and ur.io | the Harness builds on js | no js build |

PiG itself asks products to "Put product behavior in an extension or explicitly selected Piglet". The owner asked why PiG is over a million lines where the Harness is about nine thousand: PiG's own agent loop, its `agent` package, is 9,426 lines, and the rest is the Pi product around it. The owner kept sidecar's own Harness, and dropped PiG from the enclave image: attach reaches the `ur` Harness alone, and PiG stays only the source of the Harness's Pi 1.5.0 goldens, lines copied from its fixtures.

## The Harness as its own package

The owner asked for the Harness as its own package, github.com/urnetwork/sidecar/harness, if connect/CODESTYLE.md's dependency rules can be followed: a package never imports its own subpackages, and code a parent and a child share belongs in the parent. Read declaration by declaration at 2aef0615, with no build, the 47 files can't simply move:

- The Harness uses 265 of the root package's declarations. A child may import its parent, so that direction is allowed.
- The other way isn't: 68 declarations elsewhere in the root use 95 of the Harness's. Among them are the `Sidecar` type's methods, `SidecarSettings`' `Harness` field, the sessions' continue, storage, export and rendering, and the git, web search, compute and agents tools, which are written against the Harness's tool types. Moved as they are, the root would import its child.
- Moving those 68 along pulls in 1,332 more of the root's 1,508 files. Keeping in the root everything root code reaches today keeps about half the Harness there.

It could be done with seams in the parent. The types both use would stay in the root: Pi's formats, the events, the tool API, settings and budgets, approval and UI requests, the run store and the untrusted-text markers. The root would reach the loop only through small interfaces it declares, and the Harness would register itself as the compute component it already is. `cli/`, `sidecartest/` and the sdk would wire the two, which the rules allow. The loop and what only it uses would move, about 1 to 1.5 engineer-months. The entry recommended doing it in the second pass; the owner chose "Keep it in the root" (Q-HIMP-19). So the Harness stays `harness_*.go` in the root package, grouped by its prefix, as the rules allow for a cohesive group in one package, and no seams are built.

## What entry 22 takes

- No fork; the loops built in the bench's pipeline, the eval suite and refined runs, beside sidecar's own Harness (Q-HIMP-1, decided).
- Refined runs a metered opt-in per program, off by default (Q-HIMP-2, decided otherwise than recommended).
- Harness2's loop as the bench's proposer, admitted only by checks on held-out tasks, within the existing cap (Q-HIMP-3, Q-HIMP-4, decided).
- Drafts in the eval suite, each waiting for the person's tap (Q-HIMP-5, decided), and eval runs with no way to reach the answer.
- Harness2's ideas and prompts with attribution, never its code; one optional trial of the release on the bench (Q-HIMP-6, decided).
- No PiG in enclaves (Q-HIMP-7, decided otherwise than recommended), which leaves Q-HIMP-8 moot; and PiG dropped from the current build now, before the merge, its test HIMP-12 gating version 0 (Q-HIMP-20, decided).
- A pinned set no loop edits, a new invariant (IC-44).
- The Harness kept in the root package, with no seams built (Q-HIMP-19, decided otherwise than recommended).

## Open points

- No owner question is open; peer review may reopen the ten that are the designer's.
- The package's figures are a reading of the code at 2aef0615, kept as the reason the Harness stays in the root; the code changes meanwhile.
- The piece built before the merge, dropping PiG, is listed change by change in entry 22's "When it lands", with notes for the implementation and integration test developers.
- Harness2's dollar cost and wall-clock time per task are unknown; the paper reports tokens only, read here off log axes. A frontier-model session's price on the bench decides how much of the cap a pass uses.
- No one has published Harness2 against a compute-matched best-of-k, or with a selector from another model family; nothing was tested with small or local models, private data, untrusted input or approvals.
- No build was run: PiG's binary sizes are its own gates' figures, and the Harness's line counts were read from the repository.
