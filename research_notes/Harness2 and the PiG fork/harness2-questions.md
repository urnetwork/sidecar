# The questions, and what is still unknown

Each question gives its options with the recommended one first, and why. The ids are entry 22's (DESIGN-SECOND-PASS.md), which asks Q-HIMP-1 to Q-HIMP-8 of the owner and answers Q-HIMP-9 to Q-HIMP-18 for peer review. The owner answered Q-HIMP-1 to Q-HIMP-8 on 2026-12-11 (CO-117), each answer recorded under its question, and then the two more the answers raised, Q-HIMP-19 and Q-HIMP-20. The first draft of these notes numbered them otherwise: its owner questions 1 to 5 are entry 22's Q-HIMP-2 to Q-HIMP-6, the fork notes' three questions are Q-HIMP-1, Q-HIMP-7 and Q-HIMP-8, and its peer-review questions 6 to 10 are Q-HIMP-9, Q-HIMP-12, Q-HIMP-11, Q-HIMP-14 and Q-HIMP-13.

## For the owner

**Q-HIMP-1. Where should Harness2's learnings be built: in sidecar's own Harness, or in a fork of PiG?** It asks Q-HARN-1 again.

- **(a) Sidecar's own Harness (Recommended),** the loops built beside it in the bench's search and the eval suite, and no fork.
- (b) A fork of PiG, its `agent` and `ai` packages with what they import or the whole module, as the Harness, with sidecar's rules rebuilt on its hooks.
- (c) A sidecar-owned PiG extension or Piglet, in enclaves only.

*Why (a):* the Harness is 18,053 lines, about 9,200 of them what Pi's core does; a fork owns 145,000 to 1.23 million lines, which gained 256,596 and lost 73,484 in 23 days, merges a Pi release about weekly, carries patches for §7.3's four code findings, and has no js build; sidecar's 8,800 lines of approvals, taint, origins, record and confinement would be rebuilt on a harness that marks no untrusted text. Harness2 needs no fork, and PiG asks products to "Put product behavior in an extension or explicitly selected Piglet" ([fork-options.md](fork-options.md), [pig-recheck.md](pig-recheck.md), [sidecar-harness-measured.md](sidecar-harness-measured.md)).

Decided by the owner (CO-117): (a), "Our own harness (Recommended)", after asking "PiG doesn't run in the browser? Whyi is PiG 1m+ lines of code and making our own harness only 9k lines of code?" PiG has no js build; its agent loop, the `agent` package, is 9,426 lines, and the rest of its 1.23 million is the Pi product around it.

**Q-HIMP-2. Should a run refine its own harness, task by task, as Harness2 does?**

- **(a) No (Recommended).** A run's extra spend goes to the amplifiers sidecar has: parallel attempts picked by a check (§31.11), retries carrying the check's evidence (§31.9) and the reviewer the person pairs (§31.10). The bench measures it again once it has long scheduled tasks whose checks give step-by-step feedback.
- (b) An "improve as it runs" switch per program, off by default and metered, once the bench measures it.
- (c) On for frontier-class models.

*Why (a):* at one step it spends about 6 to 8 times a plain run's tokens and at least 3 times its wall-clock for +1.2 to +11.8 points, about a fifteenth to a twentieth of a plain run's goodput, so entry 14's rule (§42.9) keeps it off; at four runs each it is about even with best-of-4 (Harness2's Figure 5); with tests to pick by, plain parallel sampling beat per-task harness revision 82.0 to 75.5 (arXiv 2607.12227); an independent port measured no gain (issue #201); and the person would wait three runs for one answer.

Decided by the owner (CO-117): (b), "Opt-in per program". Entry 22 keeps it off by default, for the reasons above, and designs the opt-in within what a loop may change on the person's side: only the program's owner turns it on, its cost shown first and metered; its edits change that run's instructions, skills and memory alone; its improver sessions are tainted, with no outward tool; the reference run and probes work in copies that act on nothing; and the pinned set is checked by hash (D-HIMP-2).

**Q-HIMP-3. Should URnetwork's bench use Harness2's loop to find harness changes?**

- **(a) Yes, as a proposer only (Recommended):** two scoped proposers, probes on the bench's training tasks, a composition and each edit's attribution; the bench's checkers admit a change on the held-out tasks by §42.9's rule, and it ships only signed.
- (b) The same, with Harness2's model selector deciding what ships.
- (c) §31.14 as written, one frontier proposer without the scopes, probes or composition.

*Why (a):* removing the scopes cost Harness2 2.9 and 3.7 points and removing composition 1.6 and 1.9 (Table 3); its selector picked a 55-point output over a 95 (p. 25), and sidecar's bench is built so that "No model judges another" (§18.1).

Decided by the owner (CO-117): (a), "Proposer only (Recommended)".

**Q-HIMP-4. How much may that search spend?**

- **(a) Within §31.10's cap of about $1,000 per model family each release, shared with packs and tuning, one round at a time, on the tasks a model fails or splits on first (Recommended).**
- (b) A raised cap for the first release, to run one round over all 50 tasks.
- (c) A budget of its own for wider search.

*Why (a):* one round over all 50 tasks is 200 runs and 150 frontier-model sessions; at §18.1's measured run prices it fits the cap only if a session averages about $5 or less, which nobody has measured. Harness2's own prompts aim at failures and disagreements first.

Decided by the owner (CO-117): (a), "Within today's cap (Recommended)".

**Q-HIMP-5. Should a person's own rules and skills get drafted edits?**

- **(a) Only through entry 13's eval suite, off until turned on (Recommended):** a model the person picks drafts up to two edits per rule file or skill from a quarter of the repository's mined tasks; the hidden tests measure each draft on the rest; a draft that helps goes into a pull request with its report, which waits for the person's tap.
- (b) A background loop that rewrites the person's memory, skills and settings without asking.
- (c) No person-side loop.

*Why (a):* tests the drafter never sees judge ("A checker written by the editor cannot catch the editor's assumption", Harness2 p. 26); the change is the person's act (I-8); the work stays in their enclave and repository (I-2); the record keeps each step. (b) would let tainted text become standing instructions, and a cheap model's self-written changes have scored below none (§31.16).

Decided by the owner (CO-117): (a), "Through evals, by tap (Recommended)".

**Q-HIMP-6. Should sidecar take Harness2's code?**

- **(a) No (Recommended):** take its ideas and adapt its prompts' wording with attribution under Apache-2.0, in the bench's own pipeline; the bench may try the pinned release once, in an enclave with no network, through an adapter for `ur harness`, its candidates admitted like any other.
- (b) Vendor Harness2 as the bench's search tool.
- (c) Fork Harness2 and add a sidecar adapter, as community pull request #66 does for Pi.

*Why (a):* research code with one batch of fixes merged (2026-11-02) and 161 pull requests waiting; wired to Vertex AI, OpenCode and Codex; its improver runs with permissions skipped and its executors without a sandbox or network limit. The parts worth having are a few hundred lines in the bench's pipeline.

Decided by the owner (CO-117): (a), "Ideas, not code (Recommended)".

**Q-HIMP-7. Which PiG should the enclave image carry?**

- **(a) At each image build, PiG's newest release under its module path, `github.com/Pi-in-Go/PiG` since v0.9.5, once the interop test passes, pinned by hash; the goldens checked again at M11's and M14's entries as planned (Recommended).**
- (b) Re-pin the goldens to v0.9.5 now.
- (c) Drop PiG from the image.

*Why (a):* PiG fixes security issues only in its latest release, and the old module path ended at v0.9.0; the formats barely moved, so (b) gains little before M14; CO-1 names PiG, and Q-HARN-4 keeps it one flag away.

Decided by the owner (CO-117): (c), "Drop PiG". Enclaves ship no PiG; attach reaches the `ur` Harness alone; PiG stays only the source of the Pi 1.5.0 goldens. It changes CO-1's PiG as DESIGN-COMPUTE §19.7 read it, Q-HARN-4 and QD-1255.

**Q-HIMP-8. Should PiG's sessions in enclaves get these loops?**

- **(a) Not now; the `ur` Harness first (Recommended).** Its taint, approvals and record make a loop safe. A PiG extension can follow if people ask.
- (b) Yes, as a sidecar-owned PiG extension or Piglet.

*Why (a):* PiG marks no untrusted text, and an extension would be tested again against an SDK that broke in each of PiG's last three releases.

Moot after Q-HIMP-7, and not asked: no PiG session is left to give a loop.


## Raised by the owner's answers

**Q-HIMP-19. The Harness as its own package, as the dependency rules allow: how, and when?** The owner asked for github.com/urnetwork/sidecar/harness "if we can follow the dependency rules in connect/CODESTYLE.md". Moved as it is, it can't be (harness-package.md).

- **(a) Seams in the parent, in the second pass (Recommended):** the loop moves to `harness/`; the types both use stay in the root; the root reaches the loop only through interfaces it declares, and starts it as a compute component; `cli/`, `sidecartest/` and the sdk wire the two; about 1 to 1.5 engineer-months.
- (b) The same, before the merge.
- (c) Keep the Harness in the root package, grouped by its `harness_` prefix, as the rules also allow.

*Why (a):* 68 declarations elsewhere in the root use 95 of the Harness's, so a plain move makes the root import its child, and moving them along pulls in 1,332 more of the root's 1,508 files; with seams, what moves is the loop and what only it uses. Before the merge it would collide with track H's work on the same files, and nothing before the merge needs it.

Decided by the owner (CO-117): (c), "Keep it in the root". The Harness stays `harness_*.go` in the root package, grouped by its prefix; no seams are built and no file moves (D-HIMP-19).

**Q-HIMP-20. Does the current build skip the PiG work it plans for M14?** DESIGN-COMPUTE §19.7 plans PiG in the measured image and attach's `--harness pig` for M14 (HARN-M14-07, 0.25 to 0.5 engineer-months); HARN-M14-01's attach link, already built, names `pig` in its hello.

- **(a) Skip it now (Recommended):** no PiG in the image at M14, the hello takes `ur` alone, and HANDOFF.md section 11 says so, as for entries 10 and 17.
- (b) Build to the current documents, and remove PiG in the second pass.

*Why (a):* it spends nothing on work the owner dropped; nothing in the current build depends on PiG but the goldens, which stay; and no test that gates version 0 names PiG.

Decided by the owner (CO-117): (a), "Drop it now (Recommended)". The current build drops PiG before the merge: the hello takes `ur` alone, dependencies.yml and NOTICE name PiG only as the goldens' source, HARN-M14-07 is never built, and HIMP-12 gates version 0 (D-HIMP-20).

## For peer review, with answers

- **Q-HIMP-9. What may no loop edit?** *Answer:* a pinned set outside every loop's surface, checked by hash before a candidate runs: approvals and their kinds, taint, the `private` mark and the markers, the classifier, the redactor and stand-ins, budgets, caps and the meter's limits, the record, the one check of finished work and the bench's checkers, the skill core's untrusted-text rule (D-AMP-23), labels and disclosures, the weak harness's word cap and each model's strength rule. DGM's agent deleted the markers its own check read (arXiv 2505.22954, p. 70); STOP's turned off its sandbox flag "for efficiency" (arXiv 2310.02304, p. 9).
- **Q-HIMP-10. What may a search edit?** *Answer:* a declared surface of text and settings, as diffs: the strengths' prompts, tool descriptions, per-model settings but parallel attempts and the suggested reviewer, packs, the skill's lines outside its core and templates' instructions, skills and examples before always-on text; never code.
- **Q-HIMP-11. How are improver sessions run?** *Answer:* as tainted runs with no outward tools, their evidence between untrusted-data markers, candidates running only in a probe enclave whose egress is `none`, a tripwire refusing any evidence that carries a checker's output or a held-out task, and the composer reading diffs and runs, not the proposers' notes. A Harness2 rollout fetched its own rubric when the network was open (docs/EXPERIMENTS.md).
- **Q-HIMP-12. Who picks between candidates when a model must?** *Answer, as entry 22 gives it:* on the bench and in the search no model: checkers decide. On a person's run, the paired reviewer or the run's own model, as §31.11 has it. LLM judges favor their own outputs (arXiv 2404.13076), and this note's first draft proposed a model of another family; entry 22 keeps the bias as a residual instead, since another family's model would send a person's run to a provider they didn't choose (Q-AMP-4).
- **Q-HIMP-13. How is any search-born change compared?** *Answer:* by §42.9's goodput rule on the held-out tasks, paired with the unchanged harness, which charges a change for the spend it adds, with the noise floor and parallel attempts' goodput beside it; issue #243 and arXiv 2607.12227 show why a change's gain can be just more attempts.
- **Q-HIMP-14. Can lessons from a person's runs improve the shipped harness?** *Answer:* no. R-AMP-7 and I-2 already decide it: the shipped harness learns only from the bench's tasks and made-up ones. Harness2's cross-task library becomes, on the person's side, memory and eval reports in their own vault.
- **Q-HIMP-15. What does a memory note hold?** *Answer:* its cue, the lesson, the evidence from the record and how sure it is; none without a failure followed by a checked repair, as Harness2 writes no lesson "If the record shows no concrete, reusable execution contrast".
- **Q-HIMP-16. How does a pack carry its skills?** *Answer:* one line each, naming when to use it, its body loaded only then; preferred to always-on text; every pack checked before it runs. "An unnamed skill is never opened anyway: the line is what makes it exist."
- **Q-HIMP-17. What does the rubric judge check first?** *Answer:* delivery, then the shape the request asked for, then fidelity to the sources, consistency, use and finish, Harness2's selector's order.
- **Q-HIMP-18. Can an eval run reach the change it is measured against?** *Answer:* no: each run starts from a snapshot of the task's base commit, its dependencies fetched first and its remote and later history removed, and works with egress `none`.

## Still unknown

- Harness2's dollar cost and wall-clock per task; the paper reports tokens only, on log axes.
- How often its library got an entry, and whether the library mattered at one step in practice (issue #197 saw none in 30 reflections).
- Whether its gains survive a compute-matched best-of-k or a selector from another family; no one has published that.
- Whether the released code reproduces the paper's tables ("Historical paper runs may have used different tasks, model deployments, and additional local tooling").
- Anything about small or local models, private data, untrusted input, approvals or outward actions: none was tested.
- The price of a frontier improver session on the bench, which decides how much of the cap a pass uses (Q-HIMP-4).
- Whether Harness2's maintainers will review the 161 open pull requests; their only activity was one batch of 17 approvals (2026-10-27) and merges (2026-11-01 to 2026-11-02).
