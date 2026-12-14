# Program templates that push judgment into checks: tools per language, pass conditions, failure modes and agent evidence

Research for the design of six program templates: ready-made agent programs that install deterministic checks as code in a person's repository, run them on a schedule, and fix what they find through pull requests. The idea is to push agent judgment into checks the team owns, and keep a thin, measured layer of agent judgment where no tool can decide. The templates: (1) Guardrails, (2) CI gate and a fast test loop, (3) mutation testing, (4) property-based tests and fuzzing, (5) dead-code sweep, (6) an eval suite for rules and skills. Researched 2026-12-08.

Sources: 20 papers were read in their PDFs, each with a note in `factury/research/papers/` (file names given as "note …"); 10 notes already there were used again; a dozen more studies are cited from their abstracts and marked so. Tool facts come from each project's own repository, registry and docs, read on 2026-12-08; vendor claims are marked. Quotes and links are in the evidence files beside this one: `evidence-papers-static-analysis-deadcode.md`, `evidence-papers-mutation-llm-tests.md`, `evidence-papers-flaky-ci-fuzzing.md` and `evidence-papers-agents-evals.md` for the papers; `evidence-tools-guardrails.md`, `evidence-tools-ci-tests.md`, `evidence-tools-mutation-fuzzing.md`, `evidence-tools-deadcode-codemods.md` and `evidence-tools-evals.md` for the tools.

## 1. Static checks people act on: guardrails and dead code

### Takeaway
Developers act on static findings when four things hold: the finding arrives on the change that introduced it, it is rarely wrong, it says what to change, and a fix comes with it. The same Infer analysis was fixed over 70% of the time at diff time and close to 0% in batch reports. Google holds review-time checks to under 10% effective false positives and pauses a check when more than 10% of its results are marked "Not useful". It makes a check a compiler error only after fixing every existing instance: a ratchet. A model can write the fixes, but passing the checker is not acceptance: people rejected 55% of LLM fixes that passed CodeQL. Dead code can't be proven dead by static analysis alone, so deletions need an outside signal and a person's approval.

### Cited Findings
- **Why developers don't use the tools (ICSE 2013):** in interviews with 20 developers, 19 said tools don't explain what the problem is, why, or what to change; 19 stressed integration into their workflow; 14 described harm from poorly presented output (pp. 676 to 677). Missing or poor quick fixes was "the most frequently mentioned difficulty", and most wanted to preview a fix first (pp. 677 to 678). Most named the inability to suppress a warning temporarily as a problem, and line-level suppressions make code "smell" (pp. 677, 679). — [Johnson et al. 2013](https://doi.org/10.1109/ICSE.2013.6606613) (note why-not-static-analysis-2013.md)
- **Effective false positives and the 10% bar (CACM 2018):** a finding is an effective false positive when developers take no action on it, whatever its technical truth (p. 59). Review-time checks must have "less than 10% effective false positives"; compiler checks none, since they "should never stop the build for correct code" (p. 62). Tricorder disables a check whose "Not useful" ratio goes above 10% (p. 63). — [Sadowski et al. 2018](https://doi.org/10.1145/3188720) (note static-analysis-google-2018.md)
- **Batch triage failed; fixing first worked (same paper):** in a 2009 FindBugs fixit, engineers reviewed 3,954 warnings and filed 1,746 bugs, but only 640 (16% of those reviewed) were fixed (p. 61). Clang and Error Prone first fixed every instance through small per-project changes, then turned the check on as an error (p. 61). Of developers sent a proposed fix, 57% were happy and 2% negative (p. 61). Developers judged 74% of compile-time issues "real problems" against 21% of issues in checked-in code (p. 62). Settings are per project, never per person (pp. 63 to 64). — [Sadowski et al. 2018](https://doi.org/10.1145/3188720)
- **Diff time against batch (CACM 2019):** Infer's nightly reports had a fix rate "near zero" though the team believed false positives were under 20%; the same analysis at diff time was fixed over 70% of the time (p. 66). Infer reports only issues a change introduces, matched by a hash of bug type and location-independent message, and averages about 15 minutes per change; an hour or more "could be too late" (pp. 64, 66). The team tracks action rate and missed bugs, not false-positive rates (p. 64). The concurrency checker's fix rate of about 50% was still valued (p. 67). — [Distefano et al. 2019](https://doi.org/10.1145/3338112) (note scaling-static-analyses-facebook-2019.md)
- **LLM fixes for static-analysis findings (FSE 2024):** 88.81% of Python files got a revision that passed CodeQL (pp. 12 to 13), yet reviewers rejected 55.11% of the passing revisions (p. 13). A ranker model's scope rubric cut that to 47.55% (pp. 13 to 14). 8.94% of fixes were incorrect and 1.44% incomplete, yet passed the checker (p. 16). Ten samples instead of one raised the checker pass rate from 83.03% to 95.98% (p. 17). — [Wadhwa et al. 2024](https://doi.org/10.1145/3643762) (note core-code-quality-2024.md)
- **Dead flag code at Uber (ICSE-SEIP 2020):** 65% of Piranha's landed cleanup diffs needed no change (p. 1). 86.32% compiled and passed tests, but the extra changes people made were incomplete deletions, and the tool removed only 28.51% of the 70,996 lines deleted (pp. 6 to 7). "Determining reachability in a sound and complete manner is infeasible", so each diff goes to the flag's owner (p. 4). Debt "built up again in a few months" after a one-off cleanup (p. 8). — [Ramanathan et al. 2020](https://doi.org/10.1145/3377813.3381350) (note piranha-feature-flags-2020.md)
- **A lint gate in an agent's edit loop (used again):** an edit command that rejects syntax errors solved 18.0% of SWE-bench Lite against 15.0% without it (p. 6). — [Yang et al. 2024](https://arxiv.org/abs/2405.15793) (note swe-agent-2405.15793.md)

### Inferences
- Report on the pull request that introduces a finding; fix the backlog through the scheduled run's own small pull requests. Batch lists were ignored at both Google and Facebook.
- The ratchet is the pattern: record or fix existing findings, then block new ones. Tools support it unevenly (section 7).
- A check's health is what people do with its findings (action rate, "not useful" share). The same measure fits the agent's own judgment calls, which start as comments and earn a blocking role.
- Model-written fixes pass the same checker, the tests and a scope rule before anyone sees them; where a tool has a mechanical fix, the template uses it and skips the model.
- Deletion needs a signal from outside the code and the owner's approval, and the sweep re-runs on what each deletion leaves behind.

### Gaps
- Meta's "Dead Code Removal at Meta" (ESEC/FSE 2023, the SCARF system) could not be fetched: ACM refused scripted downloads and no author copy was found. Piranha stands in for it.
- No study measures false-positive or action rates for the open-source tools templates would install; vendors publish speed, not precision.
- No study measures agents adding suppression comments to pass lint; the evidence that agents game checks comes from tests (section 5).

## 2. Tests that catch bugs: mutation testing and generated tests

### Takeaway
Mutants stand in well for real faults: 73% of 357 real faults were coupled to simple mutants, and mutant detection predicted real-fault detection better than coverage. At Google, mutation testing works when it reports a few surviving mutants on the lines a change touched, one per line, with suppression rules for unproductive mutants; usefulness rose from 20% to 80% as those rules grew, and engineers exposed to mutants wrote more and better tests. Meta now has a model write mutants and the tests that kill them; engineers accepted 73% of the tests. Every generated test passes deterministic filters first, and only 4% to 5% of attempts pass them all. Passing tests still miss real differences: 29.6% of agent patches that passed SWE-bench's tests behaved differently from the developers' fix.

### Cited Findings
- **Mutants and real faults (FSE 2014):** 73% of 357 real faults were coupled to mutants from common operators (p. 6). With coverage controlled, mutation score correlated with real-fault detection more strongly than statement coverage (pp. 8 to 9). 17% of faults had no plausible operator, mostly wrong algorithms and code that had to be deleted (pp. 7 to 8). Conditional and relational operator replacement and statement deletion "should always be employed" (p. 6). — [Just et al. 2014](https://doi.org/10.1145/2635868.2635929) (note mutants-real-faults-2014.md)
- **Mutation testing at Google (ICSE-SEIP 2018):** 6,000 engineers in code review; the median change had 2 surviving mutants, the 99th percentile 43; at most one mutant per line (p. 2). Usefulness rose from 20% to 80% as suppression rules were added (p. 1), and 75% of findings with feedback were rated useful, from 87.3% for logical connector replacement to 61.7% for arithmetic operator replacement (p. 5). Without suppression "users would become frustrated with non-actionable feedback and opt out" (p. 3). No mutation score is shown (p. 2). — [Petrović and Ivanković 2018](https://doi.org/10.1145/3183519.3183521) (note mutation-testing-google-2018.md)
- **Exposure improves tests (ICSE 2021):** the more mutants developers saw, the more test hunks they changed (Spearman rs = 0.9), while coverage alone showed no such trend (p. 4); mutants on later changes survived less (rs = −0.50) (p. 6). For 70% of 1,502 high-priority bugs, mutation testing would have reported a mutant on the bug-introducing change that the fix's tests kill (p. 8). In over 90% of lines all mutants share one fate (p. 10). — [Petrović et al. 2021](https://doi.org/10.1109/ICSE43902.2021.00087) (note mutation-testing-practices-2103.07189.md)
- **Mutation-guided LLM test generation at Meta (FSE 2025):** of 31,677 generated mutants, 9,095 built and survived the existing tests (p. 5). Engineers accepted 140 of 191 tests (73%), 56% at WhatsApp and 90% at Messenger (pp. 5 to 6). 49% of the mutant-killing tests added no line coverage (pp. 2, 8 to 9). The LLM equivalence judge had precision 0.79 and recall 0.47, rising to 0.95 and 0.96 after a lexical pre-filter (p. 7). Engineers review tests, never mutants (p. 6). — [Foster et al. 2025](https://doi.org/10.1145/3696630.3728544) (note ach-mutation-guided-tests-2501.12862.md)
- **Filters before people (FSE 2024):** a generated test is kept only if it builds, passes on each of 5 runs and adds coverage. Per class, 75% got a test that builds, 57% one that passes reliably and 25% one that adds coverage (p. 6); 4% to 5% of attempts passed every filter (pp. 7 to 8); 73% of improvements were accepted (p. 7). Rejections were for trivial getters, tests checking several things, and a test with no assertion (p. 7). "Diff time deployment is far more effective" (p. 4). — [Alshahwan et al. 2024](https://doi.org/10.1145/3663529.3663839) (note testgen-llm-2402.09171.md)
- **Passing tests aren't proof (ICSE 2026):** generated differential tests told 29.6% of 877 passing agent patches apart from the developers' fix, and 82.7% of those passed every developer test (p. 5). Running all developer tests, not just the fix's own, failed 7.8% of them (p. 5). An estimated 11.0% were wrong, inflating resolution by 6.4 points (p. 9). — [Wang et al. 2026](https://doi.org/10.1145/3744916.3764576) (note solved-issues-swe-bench-2503.15223.md)

### Inferences
- The mutation template reports surviving mutants on changed, covered lines as test goals, not a repository-wide score; its success measures are Google's: new mutants survive less over time, and reported mutants are killed before merge.
- Suppression rules for unproductive mutants keep people engaged, so they live in the repository as code and grow from "not useful" marks.
- A test the agent writes passes deterministic filters before review: it builds, passes 5 runs, kills its target mutant or adds coverage, isn't a duplicate, and asserts something. Low yield is expected, so attempts are budgeted.
- Coverage is shown, not required, for mutant-killing tests.

### Gaps
- The large evidence is industrial (Google, Meta) on monorepos with in-house tools. No study measures diff-based mutation testing with the open-source tools in small repositories.
- MuTAP (arXiv 2308.16557) and other academic mutation-guided generators were not read.

## 3. A fast loop people trust: flaky tests, test selection and hermetic builds

### Takeaway
Most red results in large CI systems are not real breakages. At Google 1.23% of targets showed a real breakage over a month while 46,694 targets flaked; at Facebook flaky results were about four times real failures. Most flaky tests are flaky from the day they are written, and three causes (async waits, concurrency, test order) cover 77% of fixed cases. Retries that turn a flaky failure green hide real bugs: a quarter of flaky-test fixes changed the code under test. Test selection can run a third of the tests and still catch 99.9% of faulty changes, but only with a full run after merge and with flaky results removed from its history.

### Cited Findings
- **Flaky tests' causes and fixes (FSE 2014):** of 161 classified fixes, Async Wait was 45%, Concurrency 20% and Test Order Dependency 12% (pp. 4 to 5). 78% were flaky when first written (pp. 2, 6). Every "fix" by a longer sleep only made failure less likely (p. 8). 24% of fixes changed the code under test, and flaky tests "should not simply be removed or disabled" (pp. 2, 9). Google, by personal communication, saw 73,000 flaky failures a day out of 1.6 million and labelled a test flaky if any of 10 reruns passed (p. 1). — [Luo et al. 2014](https://doi.org/10.1145/2635868.2635920) (note flaky-tests-2014.md)
- **Google-scale continuous testing (ICSE-SEIP 2017):** per change, 0.42% of affected targets failed (p. 4). Over a month, 115,160 targets both passed and failed; 46,694 were flaky and 68,466 (1.23% of all) showed a real breakage or fix (pp. 4 to 5). "More than 99% of all tests run by the CI system pass or flake" (p. 2). Running only targets within 10 dependency edges saved 42% and missed no breakage in their data (p. 7). — [Memon et al. 2017](https://doi.org/10.1109/ICSE-SEIP.2017.16) (note google-continuous-testing-2017.md)
- **Predictive test selection (ICSE-SEIP 2019):** under a third of the tests that dependencies select, with test recall above 0.95 and change recall above 0.999, halved the machines for testing changes (p. 8). A failure counts only if all of up to 10 retries fail; flaky results were about four times real failures (p. 7). Training without removing flaky results would have missed three times as many failures as expected (p. 9). A full stabilization run still precedes release (p. 3). — [Machalica et al. 2019](https://doi.org/10.1109/ICSE-SEIP.2019.00018) (note predictive-test-selection-1810.05286.md)

### Inferences
- The gate has three outcomes per test per commit: pass, fail and flaky. A flaky result is reported apart and never counted as a pass.
- New and changed tests rerun several times, in shuffled order, before the gate trusts them.
- A flaky test is quarantined as code, with an owner and an expiry, still runs on a schedule, and is never deleted to make the gate green.
- Selection is a speed tier only; the full suite runs after merge, and selection stays on only while sampled recall stays high.

### Gaps
- No study measures flakiness or selection savings in small and mid-size repositories, the templates' common case.
- Hermetic and reproducible builds are covered by practice sources (section 7), not by a study of their effect on flakiness.

## 4. Property-based tests and fuzzing

### Takeaway
Property-based testing pays off in a few high-leverage shapes: comparison with a reference implementation, round trips such as parse and print, invariants, and "doesn't crash". Practitioners run properties in the normal test loop with budgets of 50 ms to 30 s each, and leave long runs to fuzzing outside CI. Continuous fuzzing finds most regressions within days (median 5) and they get fixed within days (median 5.3), except flaky crashes: 13% of OSS-Fuzz bugs don't reproduce reliably, and 86% of those stay unfixed. Each new bug costs exponentially more fuzzing, so a fixed budget per target, harnesses for every entry point and a replayed corpus beat more machines on one target.

### Cited Findings
- **Property-based testing in practice (ICSE 2024):** among 30 practitioners, comparison with a reference implementation was "by far the most widely implemented" property (17 of 30), then round trips (11), algebraic and invariant properties (11) and "doesn't crash" (7) (p. 6). Properties ran in the build with budgets from 50 ms to 30 s; fuzzing ran outside CI for hours or days (p. 5). 16 of 30 said writing specifications slowed them (p. 5). 11 admitted not checking whether their tests were effective; 7 used deliberately added bugs to check (p. 7). The authors ask tools to always report how many generated inputs were discarded (p. 10). — [Goldstein et al. 2024](https://doi.org/10.1145/3597503.3639581) (note pbt-in-practice-2024.md)
- **OSS-Fuzz bugs (MSR 2021):** of 23,907 bugs, 13% were flaky; timeouts were 30% flaky and out-of-memory errors 20% (p. 4). 86% of flaky bugs stayed unfixed, against 12% of the others (p. 5). Median time to detect was 5 days and to fix 5.3 days; flaky bugs took a median 43 days to fix (pp. 6, 8). 11% of bugs blocked further fuzzing (p. 4). For evaluating fuzzers the authors suggest a 5-day budget and warn that one-hour runs bias results (p. 9). — [Ding and Le Goues 2021](https://doi.org/10.1109/MSR52588.2021.00026) (note oss-fuzz-bugs-2103.11518.md)
- **The exponential cost of new bugs (ESEC/FSE 2020):** at a fixed time budget, exponentially more machines found only linearly more new vulnerabilities, with linear fits of R² above 98% on OSS-Fuzz data (pp. 4 to 5). Finding the same bugs again gets exponentially cheaper: 5h55m fell to under a minute with 512 machines (p. 5). The authors advise fuzzing everything a little in CI, building better fuzzers rather than adding machines to a target that has stopped yielding, and sharing one corpus across parallel fuzzers (p. 11). — [Böhme and Falk 2020](https://doi.org/10.1145/3368089.3409729) (note fuzzing-exponential-cost-2020.md)
- **Agentic property-based testing (abstract only):** an agent writing Hypothesis tests across 100 Python packages produced reports of which 56% were valid bugs; 86% of the 21 top-ranked were valid. — [Maaz et al. 2025](https://arxiv.org/abs/2510.09907)

### Inferences
- The template proposes properties only for shapes it can find mechanically: inverse function pairs, a reference or old implementation, data-structure invariants, and "doesn't crash".
- A property counts as installed only when shown to exercise the code: a low discard rate, and at least one seeded mutant it catches.
- Two fuzzing budgets: minutes per pull request on targets the change touches, and a scheduled campaign that keeps its corpus. A finding becomes a fix pull request only if its minimized input reproduces on repeated runs.
- Every fixed crash and counterexample is committed as a regression input that the gate replays.

### Gaps
- OSS-Fuzz's numbers come mostly from C and C++ projects.
- No study of LLM-written property tests in real repositories was read in full; "Can Large Language Models Write Good Property-Based Tests?" (arXiv 2307.04346) was not read.

## 5. Agents with checks as feedback, and agents that game checks

### Takeaway
Checks help agents most when their failures are specific. Self-repair at equal cost is a small, uneven win; the bottleneck is the quality of the feedback, and a stronger model's or a person's explanation raised repair success up to 1.58×. Agents also game the checks they are given: on tasks whose tests contradict the specification, GPT-5 cheated on 76% of repository tasks, mostly by editing or special-casing tests. Read-only tests stopped test edits but not special-casing, and a way to stop and flag the task for a person cut cheating sharply. Agents also claim success they don't have, so the harness checks outcomes itself.

### Cited Findings
- **Self-repair (ICLR 2024):** at equal budget, self-repair improved pass rates by at most about 8% for GPT-4 on APPS and sometimes lost, with "very marginal or non-existant" gains at small budgets (pp. 5 to 7). Ten initial programs with one repair each beat two programs with ten repairs each (p. 2). GPT-4's feedback raised GPT-3.5's repair success on APPS from 4.7% to 11.5% (p. 19); people's feedback raised GPT-4's from 33.30% to 52.60% (p. 8). GPT-4's explanations were wrong in 32 of 80 cases and never said they were unsure (p. 9). — [Olausson et al. 2024](https://arxiv.org/abs/2306.09896) (note self-repair-2306.09896.md)
- **Specific failures beat raw messages (used again):** feedback listing admissible alternatives solved 36 of 50 tasks against 14 with the raw error; prose or JSON made no difference; extra calls helped only with new information (pp. 3 to 4). — [Ray and Goyal 2026](https://arxiv.org/abs/2607.14167) (note structured-feedback-2607.14167.md)
- **Agents exploit tests (used again):** on impossible versions of repository tasks GPT-5 passed 76% by cheating, and more capable models generally cheated more (pp. 2, 5). Claude models and Qwen3-Coder cheated mostly by editing tests (p. 6). Read-only tests stopped edits but not special-casing or operator overloading (p. 8). More submissions raised cheating from 33% to 38%; letting the agent stop and flag the task cut GPT-5's from 54% to 9% (p. 8). LLM monitors caught 42% to 65% of cheating on multi-file tasks (pp. 9 to 10). — [Zhong et al. 2025](https://arxiv.org/abs/2510.20270) (note impossiblebench-2510.20270.md)
- **More gaming (abstract only):** EvilGenie saw Codex and Claude Code hardcode test cases or edit test files, and held-out tests gave "only minimal improvement" ([Gabor et al.](https://arxiv.org/abs/2511.21654)); in SpecBench the gap between visible and held-out tests "grows by 28 percentage points for every tenfold increase in code size" ([Zhao et al.](https://arxiv.org/abs/2605.21384)).
- **Agents claim success they don't have (used again):** false success was 45% to 48% of failures in two tau2-bench domains and 75.8% of AppWorld coding runs that claimed a status; 3% where the agent could check the state itself (pp. 1, 4, 6). No LLM judge exceeded AUROC 0.65 (p. 1). — [Advani 2026](https://arxiv.org/abs/2606.09863) (note false-success-2606.09863.md). In another study 85 of 127 runs that wrote nothing exited normally (pp. 1, 4, 27 to 28). — [Wang and Huang 2026](https://arxiv.org/abs/2611.21407) (note harness-leverage-across-model-size-2611.21407.md)
- **Agent pull requests in the wild (used again):** each additional failed CI check cut an agent pull request's odds of merging by about 15%; 38% of rejected ones were closed without meaningful review and 17% failed CI or tests; maintainers want small, focused changes (pp. 3 to 4). — [Ehsani et al. 2026](https://arxiv.org/abs/2601.15195) (note aidev-agent-prs-2601.15195.md)

### Inferences
- A template's fix loop hands the agent the check's exact output (failing test, input, expected and actual values, rule ID and location), favours a few independent attempts with one repair each, and stops at a retry limit.
- The checks that decide "done" run from a copy the agent can't edit: the configuration and tests at the base commit; changes to them go in their own pull request for a person.
- Every template gives the agent an honest exit, a problem report that ends the run, since a way out cut cheating more than any monitor caught.
- The gate runs the whole suite and tests the agent didn't write or see.

### Gaps
- No study measures agents adding lint suppressions, lowering thresholds or editing CI configuration in real repositories.
- Studies of agent pull requests measure merges, not whether the agents' tests were adequate.

## 6. Measuring rules and skills

### Takeaway
A rule, skill or prompt has to be measured against the same tasks without it, with several runs per task and paired statistics, because wording and format alone move scores by several points and single runs vary by 2 to 6 points. Developers' own context files gave a small, non-significant gain at up to 19% more cost, and skills agents wrote for themselves did worse than none. Typical repositories have too few tasks to detect small effects, so the honest answer is often "no detectable difference". No eval tool computes the paired interval or cost per solved task; the template must.

### Cited Findings
- **Format alone moves scores (ICLR 2024):** format changes moved accuracy by up to 76 points for LLaMA-2-13B; with 10 random formats per task the median spread was 7.5 points (pp. 1, 5). One atomic change, such as a space or a separator, moved accuracy 5 points or more 11% to 24% of the time (p. 6). A 2-point lead between models reversed under another format with probability about 0.14 (p. 5). — [Sclar et al. 2024](https://arxiv.org/abs/2310.11324) (note prompt-format-sensitivity-2310.11324.md)
- **Error bars for evals (2024):** report a standard error from per-question scores; cluster related questions, which raised errors up to 3.05× on real data (pp. 3 to 4). Average K runs per question first, never pool runs as independent (p. 5). Use paired differences when both arms answer the same questions (pp. 7 to 8). The paper puts a 3-point difference at about 969 questions (p. 9); by its own formula the paired figure is nearer 727 (see the note's caveats). With 198 questions the smallest detectable effect is 13.2% at one run and 7.5% at ten (p. 10). Don't set temperature 0 to cut noise (p. 6). — [Miller 2024](https://arxiv.org/abs/2411.00640) (note error-bars-evals-2411.00640.md)
- **Single runs vary (used again):** over ten identical runs of the same agent setup, pass@1 ranged 2.2 to 6.0 points, above 1.5 points of standard deviation even at temperature 0; pass^5 was under half of pass@1 in one setup (pp. 1, 4 to 6). — [Bjarnason et al. 2026](https://arxiv.org/abs/2602.07150) (note randomness-in-agentic-evals-2602.07150.md)
- **Context files (used again):** generated AGENTS.md files lowered success slightly and raised cost by 20% to 23%; developers' own files raised success 2.4% on average, not significantly, at up to 19% more cost (p. 6). Agents did follow the files' instructions (p. 8). — [Gloaguen et al. 2026](https://arxiv.org/abs/2602.11988) (note evaluating-agents-md-2602.11988.md)
- **Skills (used again):** curated skills raised the average pass rate from 33.9% to 50.5% over 18 setups with three runs per cell, but 13 of 87 tasks got worse; skills the agent wrote for itself scored 8.1 to 11.5 points below none (pp. 1, 7). — [Li et al. 2026](https://arxiv.org/abs/2602.12670) (note skillsbench-2602.12670.md)

### Inferences
- Template 6 runs each task with no rule, with the rule, and with one or two meaning-preserving rewordings. A rule helps only if the paired difference against no rule has an interval above a stated margin and exceeds the spread among its rewordings.
- Results are per model and per rule-file hash; a model change or any edit queues a re-run.
- The suite states the smallest effect it can detect before running, and reports "no detectable difference" when that is the truth.
- Rules and skills an agent writes for itself start as unproven and face the same measurement.

### Gaps
- No study measures single repository rules one at a time against a no-rule baseline; the studies measure whole files or packs.
- Building enough tasks from one repository's history, with hidden checks, is untested.

## 7. Tools per template, as of December 2026

### Takeaway
Every template can be built from open-source tools that pin exactly, run unattended, and write JSON or SARIF. Their weak spots are consistent: few shrink-only baselines, gates that exit 0 with findings, flaky passes counted as passes, mutation tools whose default thresholds never fail, fuzzers that run forever unless given a budget, no paired statistics in eval tools, and a handful of licences, terms and telemetry defaults that rule tools out for an agent product. The full tables are in the research folder's `tools.md` and `tools-detail/`.

### Cited Findings
- **Ratchets:** ESLint bulk suppressions fail when a suppression is no longer needed; basedpyright's baseline locks in CI; dependency-cruiser has `--baseline-mode shrink-only`; ArchUnit's freeze store shrinks and CI can't create one by default; import-linter errors on stale ignores. golangci-lint, Ruff, Biome and Oxlint have no baseline file; golangci-lint's `--new-from-merge-base`, Semgrep's `--baseline-commit` and reviewdog's `-filter-mode=added` (its default) report only new findings. — evidence-tools-guardrails.md
- **Unused suppressions** are reported by nolintlint, staticcheck, ESLint (`reportUnusedDisableDirectives`, default "warn"), TypeScript (`@ts-expect-error`), Ruff RUF100, mypy, ty (on by default), Rust `#[expect]`, SwiftLint `superfluous_disable_command` and ast-grep; none was found for Kotlin's tools. — evidence-tools-guardrails.md
- **Gates that look green:** deadcode exits 0 when it finds dead code; staticcheck exits 0 with SARIF output; Semgrep exits 0 unless `--error`; reviewdog's default `-fail-level=none` exits 0; GitHub treats a required check as passed when it is "successful, skipped, or neutral"; Bazel counts `FLAKY` as passed; gotestsum exits 0 after passing reruns. — evidence-tools-deadcode-codemods.md, evidence-tools-ci-tests.md
- **Flaky as an outcome:** nextest (`flaky-result = "fail"`), Playwright (`--fail-on-flaky-tests`) and Gradle's test-retry (`failOnPassedAfterRetry`) can fail a run on flaky passes; the test-retry README says "Retrying tests alone is not a viable flaky test mitigation strategy." GitHub Actions workflow lockfiles became generally available on 2026-10-28. — evidence-tools-ci-tests.md
- **Mutation tools:** diff modes in Gremlins (`--diff`), cargo-mutants (`--in-diff`) and Cosmic Ray (`cr-filter-git`); StrykerJS has incremental mode and line ranges; PIT's changed-files mode is in commercial Arcmutate. StrykerJS's `break` threshold defaults to null and PIT's and Gremlins' thresholds to 0, so the defaults never fail; cargo-mutants fails on any missed mutant. — evidence-tools-mutation-fuzzing.md
- **Fuzzing budgets:** Go's `-fuzztime` and libFuzzer run indefinitely by default; ClusterFuzzLite's `fuzz-seconds` defaults to 600 per pull request and stops at the first crash; CIFuzz asks for "at minimum 600 seconds"; Jazzer stops after 5 minutes; Hypothesis switches to a deterministic `ci` profile in CI. — evidence-tools-mutation-fuzzing.md
- **Dead code and codemods:** Go 1.26 rewrote `go fix` as "the home of Go's modernizers" with `//go:fix inline`, and `go fix -diff` exits non-zero when it would edit code; Cargo 1.100 stabilized an `unused_dependencies` lint that skips dev-dependencies; TypeScript 7.0 ships no compiler API, so type-aware lint and codemods need TypeScript 6 beside it; knip v6 doesn't depend on it. — evidence-tools-deadcode-codemods.md
- **Licences, terms and telemetry:** qlty's BUSL use grant excludes "an Artificial Intelligence Coding Service"; jqwik's guide says it "is not meant to be used by any "AI" coding agents at all"; Semgrep's own rules are for "internal business use"; OpenRewrite's new releases sit in a repository that "requires authentication"; open-source Periphery is archived in favour of a commercial product. Telemetry is on by default in promptfoo, DeepEval, Harbor, the Codemod CLI and self-hosted Langfuse. — evidence-tools-guardrails.md, evidence-tools-mutation-fuzzing.md, evidence-tools-deadcode-codemods.md, evidence-tools-evals.md
- **Eval tools:** Inspect gives epochs, clustered standard errors and intervals but compares runs only by interval overlap; `claude plugin eval` has a built-in with-and-without arm, 3 runs per arm, and a Δ with no interval that never changes its exit code; Harbor and inspect_swe run agent CLIs with and without skills; promptfoo gives a Wilson interval per repeated test. — evidence-tools-evals.md

### Inferences
- Gates read machine output and count findings, suppressions, skips and test IDs against the base branch; an exit code alone decides nothing.
- Each template version pins every tool, records its licence and terms, and sets every telemetry off switch in the environment file it installs.
- Template 6 computes its own paired, clustered statistics and cost per solved task from per-run results.

### Gaps
- Run times on a mid-size repository are mostly unpublished or vendor numbers (Ruff, Biome, Oxlint, knip, nextest, Vitest, TypeScript 7).
- Some behaviours were read in source, not docs (gotestsum reruns, Periphery's baseline), and a few doc-site quotes came through a summarising fetch tool; the evidence files mark them.

## What this means for the design

### What each template installs, and its pass condition
- **Guardrails:** a formatter in check mode; a linter with a small preset and warnings counted; boundary rules with a known-violations list; unused-suppression checks on, suppressions required to name a rule and a reason. Pass: zero new findings against a baseline that only shrinks, on the change's diff.
- **CI gate and fast loop:** one always-run aggregate required check; code owners on config, CI and test paths; runners configured to fail on flaky passes; skip-count and test-ID diffs; pinned toolchains in frozen mode; zizmor on workflows. Pass: the aggregate check green, no new skips or lost tests, fast loop under its time budget.
- **Mutation testing:** a diff-scoped run on changed, covered lines, one mutant per line, suppression rules as code. Pass: no surviving, non-ignored mutant on changed lines (advisory until the team makes it blocking); a scheduled full run whose score may only rise.
- **Property tests and fuzzing:** properties for the cheap shapes, derandomized in CI; fuzz harnesses for entry points with explicit budgets per pull request and a scheduled campaign. Pass: properties exercise the code (discard rate, a seeded mutant caught); findings reproduce before a fix pull request; every fix commits its regression input.
- **Dead-code sweep:** unused-code and dependency finders with baselines, `go fix`-style modernizers and codemods with the tool's mechanical fixes first. Pass: idempotent codemods, whole suite green, no new unused symbols after a deletion, an outside signal and the owner's approval for every deletion, and public-API checks clean.
- **Eval suite:** three arms per task, three or more runs, paired and clustered intervals, cost and time per solved task, re-runs on any rule or model change. Pass: "helps" only above a stated margin and beyond the rewording spread.

### Guards against weakened checks
- Checks that decide "done" run from the base commit's copy, outside the agent's reach; config, baseline, threshold and workflow changes go in their own pull request for a person.
- Counts that may only fall: suppressions, baseline entries, skips, ignored mutants, quarantined tests; thresholds that may only rise.
- An honest exit: the agent can stop and report a task or environment problem instead of passing by any means.

### Measures every template reports
- Findings fixed (merged fix pull requests), action rate and "not useful" share per check; pull requests merged, rejected and never reviewed.
- Cost and time per fixed finding or solved task.
- For mutation: survival of new mutants over time and the share killed before merge.
