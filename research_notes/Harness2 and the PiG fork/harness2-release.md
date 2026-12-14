# 01. The release: what google-research/harness2 is

Sources: the repository at https://github.com/google-research/harness2, commit `6868817518876de8fd170c6a8354daca273b6191` (permalinks below use it as `@6868817`), read 2026-12-11; GitHub's API for metadata, issues and pull requests, fetched 2026-12-11; the paper, arXiv 2610.14224v1 (https://arxiv.org/abs/2610.14224); the project site https://harness2.github.io (an animated explainer of the paper, no data beyond it). The README's "Video overview" (a GitHub-hosted MP4, also `assets/harness2-video.mp4`) was not watched. No Google blog post was found; web coverage is secondary (blogs summarizing the README and paper).

## Identity

- **Name and claim.** "Harness²: Recursive Agent Harnessing for an Open World". The README: "A **harness** is the system around a model that enables it to act as an agent: prompts, tools, memory, skills, orchestration, and more. **Harnessing** is the process of optimizing that system." ([README @6868817](https://github.com/google-research/harness2/blob/6868817518876de8fd170c6a8354daca273b6191/README.md))
- **Authors.** Ruiyao Xu (Northwestern University, intern at Google), Yanfei Chen, Zhongying CuiZhu, Bhavana Dalvi Mishra, Yifei Ming, Han Yu, Rujun Han, Chen-Yu Lee, Tomas Pfister (Google Cloud AI Research) (paper p. 1). Seven of them (Chen, CuiZhu, Ming, Yu, Han, Lee, Pfister) are also authors of RRSI (arXiv 2609.24972), already in factury, an offline method from the same group.
- **Status.** "This is not an officially supported Google product. This project is not eligible for the Google Open Source Software Vulnerability Rewards Program." (README, Disclaimer). Package version 0.1.0 (`pyproject.toml`).
- **License.** Apache-2.0 (`LICENSE`, `pyproject.toml`). Third-party runners and patches keep their upstream licenses: harvey-labs, job-bench-eval, OpenCode, and WorkBuddy-Bench, whose "custom Tencent license includes a territorial limitation" ([docs/BENCHMARKS.md](https://github.com/google-research/harness2/blob/6868817518876de8fd170c6a8354daca273b6191/docs/BENCHMARKS.md)). The paper is CC BY 4.0 (arXiv abstract page, "Rights to this article"), so a copy may be kept with attribution.

## Maintenance (as of 2026-12-11)

| Fact | Value | Source |
|---|---|---|
| Created | 2026-10-06 | GitHub API `created_at` |
| Initial commit | 2026-10-08, "Initial commit of Harness2 open-source release", by a google.com address | `git log` |
| Last push to `main` | 2026-11-02 | GitHub API `pushed_at`; `git log` |
| Commits on `main` | 21 | `git log` |
| Authors in the history | 11, mostly outside Google (community fixes) | `git shortlog -sne` |
| Merged pull requests | 17, all merged 2026-11-01 to 2026-11-02 in one batch | API, closed pulls with `merged_at` |
| Pull requests | 205 in all: 161 open, 44 closed | API, issues endpoint, 2026-12-11 |
| Issues | 62 in all: 54 open, 8 closed; none labeled | API |
| Comments on issues and pull requests | 304; none by an owner, member or collaborator of the repository (259 "NONE", 45 "CONTRIBUTOR", i.e. people with a merged pull request) | API, `author_association` |
| Maintainer activity | one collaborator (`rux001`) approved the 17 pull requests on 2026-10-27, within about five minutes; another account (`cuizy3`) merged them 2026-11-01 to 2026-11-02; neither has reviewed, merged or commented since | API, pull request reviews and `merged_by`; search `reviewed-by:` and `commenter:` |
| Stars, forks | 28,017 and 2,792 | API |

So: a research code release with one batch of fixes merged a month after launch and none since; community pull requests keep arriving (20 opened in December) with no maintainer reviewing them since 2026-11-02. One community contributor, 2026-10-20, on unreviewed pull requests: "The maintainers decide what lands and when." (comment on PR #66).

## What it supports

From the README and docs:

- **Two recursion modes.** "Parallel recursion explores wider; sequential recursion refines deeper." `--k` is the task-level recursion budget.
- **Two executors ("substrates").** OpenCode (pinned commit `23fb5e05`, v1.14.18) and Codex CLI 0.144.6 (`harness2/config.py`).
- **Three benchmarks.** LAB (Harvey's legal agent benchmark), JobBench (professional tasks) and WorkBuddy-Bench (office, web and code subsets), each with an adapter in `harness2/benchmarks/`.
- **Models through Google Cloud.** `.env.example` asks for a Vertex AI project and three models: `HARNESS2_SOLVER_MODEL` (the executor), `HARNESS2_IMPROVER_MODEL` (defaults to the executor) and `HARNESS2_JUDGE_MODEL`. The improver runs either as an OpenCode session or through the Claude CLI on Vertex (`harness2/core/proposer.py`).
- **An offline demo** with deterministic editors and no model calls: `harness2-demo --output runs/demo --k 2`.

## Layout

| Path | Lines | Role |
|---|---|---|
| `harness2/core/` | about 5,600 | the method: `recursion.py` (the two modes), `prompts.py` (every prompt, 1,163 lines), `context.py` (the evidence tree the improver reads), `tree.py` (the editable surface and its validators), `selection.py` (final pick and reflection), `library.py` (the per-domain library), `schedule.py` (task streams, resume), `proposer.py` (improver sessions), `ledger.py` (budget identity), `judge.py` and `report.py` (scoring after the fact), `spec.py` (the benchmark seam), `runmark.py` (run identity) |
| `harness2/substrate/` | about 1,000 | the OpenCode and Codex adapters: each surface's paths and caps, installation, the trajectory renderer |
| `harness2/benchmarks/` | about 4,200 | LAB, JobBench and WorkBuddy adapters with their prompt profiles, leak globs and launchers |
| `harness2/cli/` | about 900 | seven commands: `harness2`, `-judge`, `-report`, `-setup`, `-check`, `-demo`, `-bridge` |
| `third_party/` | | runner overlays, patches for the upstream benchmarks and OpenCode, license copies; the JobBench base harness tree (`jb_runner/harness_baseline_oc/`), whose eight component files are empty placeholders |
| `tests/` | 15 files | regression tests, mostly for the community fixes |
| `docs/` | 3 files | SETUP, BENCHMARKS, EXPERIMENTS |

Total about 13,600 lines of Python, shell and Markdown in the files read. The core has no runtime dependencies; extras add `openpyxl`, `python-pptx` and, for the Codex bridge, `litellm[proxy]==1.95.0`.

## Configuration that matters

From `harness2/config.py`, `harness2/core/spec.py` and the substrates (`@6868817`):

- Improver channel `opencode` by default, effort `high`, 120 steps, 3,600-second timeout per session; at most 2 improver sessions at once; 2 transport attempts.
- Always-on text capped at 24,000 characters on OpenCode and 8,000 on Codex ([opencode.py L50](https://github.com/google-research/harness2/blob/6868817518876de8fd170c6a8354daca273b6191/harness2/substrate/opencode.py#L50), [codex.py L42](https://github.com/google-research/harness2/blob/6868817518876de8fd170c6a8354daca273b6191/harness2/substrate/codex.py#L42)).
- Observations shown to the improver are truncated at 50,000 characters each, and a value under 10,000 is refused as "in the range that fabricates defects" (`spec.py`).
- Each executor rollout capped at 200 model turns and 3,600 seconds (paper, p. 21).
- Two prompt packs, `adapt` and `tts`. LAB and WorkBuddy use `adapt`, the prompts printed in the paper's Appendix H. JobBench uses `tts`, whose wording differs ([jobbench.py L146](https://github.com/google-research/harness2/blob/6868817518876de8fd170c6a8354daca273b6191/harness2/benchmarks/jobbench.py#L146)). The paper says its appendix prints "the part shared by every benchmark" (p. 30); for JobBench the release does not use it.

## What the release says about itself

- **Not the paper's exact pipeline.** "These inputs support the public execution workflow. Historical paper runs may have used different tasks, model deployments, and additional local tooling" ([dependencies/PINNED.md L40](https://github.com/google-research/harness2/blob/6868817518876de8fd170c6a8354daca273b6191/dependencies/PINNED.md#L40)).
- **Unsandboxed executors.** "Executor network access is unrestricted, and Codex runs with its sandbox disabled." ([README L168](https://github.com/google-research/harness2/blob/6868817518876de8fd170c6a8354daca273b6191/README.md#L168)). Codex runs with `--dangerously-bypass-approvals-and-sandbox` ([codex.py L166](https://github.com/google-research/harness2/blob/6868817518876de8fd170c6a8354daca273b6191/harness2/substrate/codex.py#L166)); the Claude CLI improver runs with `--dangerously-skip-permissions` ([proposer.py L207](https://github.com/google-research/harness2/blob/6868817518876de8fd170c6a8354daca273b6191/harness2/core/proposer.py#L207)).
- **Answer leakage seen in testing.** "In a validation run of this release, a Codex rollout on JobBench downloaded its task's rubric without being instructed to." ([docs/EXPERIMENTS.md L98](https://github.com/google-research/harness2/blob/6868817518876de8fd170c6a8354daca273b6191/docs/EXPERIMENTS.md#L98)). The docs ask users to block Hugging Face and GitHub at the network level.
- **Costs are the user's.** "Model-backed runs incur API costs; start with a small task selection." The LAB stream alone is 1,143 tasks (docs/EXPERIMENTS.md).

## Community threads that bear on sidecar

All opened by people outside the project; none answered by a maintainer as of 2026-12-11 (the replies quoted are other users').

- **#149, production use** (2026-10-28): "It seems impractical to run the full Propose–Probe–Compose loop every time a new user request arrives." A non-maintainer's reply: the release has no promotion path into the base harness; "Promotion to production is an operator decision". Another reports a sweep takes "from a few minutes to tens of minutes" and "for short tasks of ~30 seconds the overhead ratio is clearly high" (anecdote, no data).
- **#201, an independent port with no gain** (2026-11-12): 80 paired WorkBuddy tasks at k = 1, two executors: base 0.890, after the loop 0.877, "Δ −0.013 [−0.028, −0.001]"; a second round of 28 tasks at k = 3, filtered for headroom: "0.827 → 0.824 (Δ −0.003, p = 0.523)". The loop worked mechanically (71% to 79% of tasks adopted a changed harness; tokens 0.91 times base) but "The effect is the same size as the noise", and adopted edits "mostly change process, not the artifact".
- **#197, the library rarely fills at k = 1** (2026-11-09): on WorkBuddy Office, 22 of 22 and 8 of 8 completed reflections returned `NO_ENTRY` with two improver models; the paper reports no entry rate.
- **#243, unfair best-of-k** (2026-11-28): "k used in best-of-k is one task execution / But k in the paper incurs more task executions".
- **#94, pinning** (2026-10-20): "is there a way to pin them? So Propose-Probe-Compose can edit around a pinned component but can't trim or delete it." There is none: the always-on files are all editable.
- **#199, premise propagation** (2026-11-10): proposes "Blind compose: keep the proposers' notes out of later sessions" and a selector from another model family.
- **#2, human feedback** (2026-10-16): an opt-in file per task naming a preferred candidate and marking lessons `source: human`.
- **#219, credentials** (2026-11-18): the environment scrub is a blocklist of 21 names, so other providers' keys "ride into the unsandboxed executor".
- **#64 and PR #66, Pi and Claude Code substrates** (2026-10-18): adds `substrate/pi.py` for Pi 1.3.0 and `substrate/claude.py`; open, unreviewed. A reviewer found "Pi receives all of it unfiltered" (the host environment).
