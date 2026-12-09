# Evidence: eval tools for rules and skills

Sources were fetched on 2026-12-08. They are the projects' own repositories, docs (read as raw markdown or from their source files where possible), the GitHub API, PyPI and npm, plus a few vendor and news pages. This file backs `tools-detail/evals.md` in the research folder.

How to read the quotes:

- Quotes are exact. Where I removed markdown link syntax, bold or a leading list marker inside a quote, the words are unchanged. Code in backticks is quoted exactly too.
- Table rows are quoted as they appear in the markdown source, pipes included; a long row may end in "...".
- Bullets marked "(via fetch tool)" were read through a summarizing fetch tool, not as raw text; their wording was not re-checked against the raw page.
- "Vendor claim" marks a statement a company made about its own product.
- "Source-read" marks a quote from code rather than docs.
- Several Braintrust doc pages embed instructions addressed to AI assistants. They were ignored.

---

## 1. promptfoo

Pages: https://www.promptfoo.dev/docs/usage/command-line/, https://www.promptfoo.dev/docs/configuration/telemetry/, https://www.promptfoo.dev/docs/configuration/expected-outputs/, https://www.promptfoo.dev/docs/providers/claude-agent-sdk/, https://www.promptfoo.dev/docs/usage/self-hosting/, https://promptfoo.dev/blog/promptfoo-joining-openai. All read from their sources under `site/` at tag 0.127.0, https://github.com/promptfoo/promptfoo/tree/0.127.0/site. Registry: GitHub API, MIT, release 0.127.0 published 2026-12-02; npm `promptfoo` 0.127.0 the same day.

- Output formats — "| `-o, --output <paths...>` | Path(s) to output file (csv, txt, json, jsonl, yaml, yml, html, xml, junit.xml) |" — https://www.promptfoo.dev/docs/usage/command-line/
- Repeats — "| `--repeat <number>` | Number of times to run each test |" — https://www.promptfoo.dev/docs/usage/command-line/
- Cache — "| `--no-cache` | Do not read or write results to disk cache |" — https://www.promptfoo.dev/docs/usage/command-line/
- Config file — "| `-c, --config <paths...>` | Path to configuration file(s). Automatically loads promptfooconfig.yaml |" — https://www.promptfoo.dev/docs/usage/command-line/
- Exit codes — "The `eval` command will return exit code `100` when there is at least 1 test case failure or when the pass rate is below the threshold set by `PROMPTFOO_PASS_RATE_THRESHOLD`. It will return exit code `1` for any other error." — https://www.promptfoo.dev/docs/usage/command-line/
- Telemetry on by default — "`promptfoo` collects basic usage telemetry by default." / "Telemetry does not include prompts, model outputs, test cases, provider API keys, or full configuration files." / "export PROMPTFOO_DISABLE_TELEMETRY=1" — https://www.promptfoo.dev/docs/configuration/telemetry/
- Account data in hosted telemetry — "When account information is present in the local promptfoo config, hosted telemetry also includes the promptfoo user ID, email address, cloud login status, and authentication method." — https://www.promptfoo.dev/docs/configuration/telemetry/
- Local by default — "The server component is optional; you can run evals locally or in CI/CD without it." / "By default, `promptfoo eval` stores results locally (run `promptfoo view` to view them)" — https://www.promptfoo.dev/docs/usage/self-hosting/
- Cost and latency assertions — "| cost | Cost is below a threshold, or recorded as a zero-weight named metric |" / "| latency | Latency is below a threshold (milliseconds) |" (link syntax removed from the first column) — https://www.promptfoo.dev/docs/configuration/expected-outputs/
- Agent trajectories — `trajectory:tool-used`: "Ensure a traced agent trajectory used specific tools" — https://www.promptfoo.dev/docs/configuration/expected-outputs/
- Claude Agent SDK provider — "`anthropic:claude-agent-sdk` (full name)" / "By default, the Claude Agent SDK provider does not look for settings files, CLAUDE.md, or slash commands. You can enable this by specifying `setting_sources`:" — https://www.promptfoo.dev/docs/providers/claude-agent-sdk/
- Skill assertion — "Promptfoo normalizes Claude `Skill` tool invocations into `response.metadata.skillCalls`, so skill evals can use the same `skill-used` assertion style as Codex." — https://www.promptfoo.dev/docs/providers/claude-agent-sdk/
- Agent cost cap — "Limit the maximum cost of an agent execution with `max_budget_usd`:" — https://www.promptfoo.dev/docs/providers/claude-agent-sdk/
- Repeat stability (source-read) — `const WILSON_Z_95 = 1.959963984540054;` / `group.unstable = group.passed > 0 && group.failed > 0;` — https://github.com/promptfoo/promptfoo/blob/0.127.0/src/util/eval/repeatStability.ts ; summary line `${summary.cachedResults} cached result${summary.cachedResults === 1 ? '' : 's'} detected; confidence intervals are omitted for affected groups` — `src/util/eval/summary.ts` at the same tag. Added by commit "feat(eval): report stability across repeated tests (#11416)", 2026-10-09 (commits API).
- Acquisition (vendor claim; post dated 2026-03-09) — "Today we are announcing that Promptfoo has agreed to be acquired by OpenAI." / "Promptfoo will remain open source and we will continue to serve users and customers." — https://promptfoo.dev/blog/promptfoo-joining-openai

## 2. Inspect (`inspect_ai`)

Pages: README at https://github.com/UKGovernmentBEIS/inspect_ai; docs sources `docs/options.qmd`, `docs/metrics.qmd` (commit e2dc4b54, 2026-12-06), `docs/eval-logs.qmd` and `docs/agent-bridge.qmd`, served at https://inspect.aisi.org.uk/options.html, /metrics.html, /eval-logs.html and /agent-bridge.html; `src/inspect_ai/hooks/_legacy.py`. Registry: MIT, release 0.3.296 published 2026-12-08.

- Origin — "Welcome to Inspect, a framework for large language model evaluations created by the UK AI Security Institute." — https://github.com/UKGovernmentBEIS/inspect_ai (README)
- Epochs — "| `--epochs` | Number of times to repeat each sample (defaults to 1). This preserves any reducer defined by the task. |" — https://inspect.aisi.org.uk/options.html
- Reducers — "Built in reducers include `mean`, `median`, `mode`, `max`, `at_least_{n}`, `pass_at_{k}`, and `pass_k_{k}`." (from the `--epochs-reducer` row) — https://inspect.aisi.org.uk/options.html
- pass^k — "| pass_k\_{k} | Probability that all `k` epoch attempts succeed (<https://arxiv.org/pdf/2406.12045>) |" — https://inspect.aisi.org.uk/metrics.html
- Metrics on the reduced view — "If a task is run over more than one `epoch`, multiple scores will be generated for each sample. Metrics normally operate on a reduced score view, where epoch scores for each sample are combined into a single score." — https://inspect.aisi.org.uk/metrics.html
- Clustered standard errors — "The `stderr()` metric supports computing clustered standard errors via the `cluster` parameter." — https://inspect.aisi.org.uk/metrics.html
- Confidence intervals — `ci()`: "Confidence interval for the mean, reported as a mapping with `lower` and `upper` bounds. Defaults to a 95% Student-t interval (`mean ± t · stderr`, with `n - 1` degrees of freedom, or `clusters - 1` when `cluster=` is set)" ... "Useful for deciding, for example, whether two models' accuracy intervals overlap." — https://inspect.aisi.org.uk/metrics.html
- Judge agreement — "Krippendorff's α coefficient of inter-rater agreement across multiple judges or scorers." — https://inspect.aisi.org.uk/metrics.html
- Limits — "| `--cost-limit` | Limit on total cost (in dollars) for each sample. Requires model cost data via `set_model_cost()` or `--model-cost-config`. |" / "| `--time-limit` | Limit on total running time for each sample. |" / "| `--working-limit` | Limit on total working time (model generation, tool calls, etc.) for each sample. While a wait is open, only model calls, sandbox commands and tool calls are charged, so also set `--time-limit`. |" — https://inspect.aisi.org.uk/options.html
- Run config — "| `--run-config` | YAML or JSON file with the complete run configuration — task, model, model roles, generate config, solver, and eval config — in one place. ..." — https://inspect.aisi.org.uk/options.html
- Log format — "| `--log-format` / `INSPECT_LOG_FORMAT` | Values: `eval`, `json` Format for writing log files (defaults to `eval`). |" — https://inspect.aisi.org.uk/options.html; "| `inspect log dump` | Print log file contents as JSON. |" — https://inspect.aisi.org.uk/eval-logs.html
- Agent CLIs — "You can also use CLI based agents that run within sandboxes (e.g. Claude Code, Codex CLI, or Gemini CLI)." — https://inspect.aisi.org.uk/agent-bridge.html
- Telemetry is opt-in (source-read) — "# Telemetry can be optionally enabled by setting an INSPECT_TELEMETRY" / "# environment variable that points to a function in a package which" / "# conforms to the TelemetrySend signature below." — https://github.com/UKGovernmentBEIS/inspect_ai/blob/main/src/inspect_ai/hooks/_legacy.py
- No JUnit — GitHub code search for "junit" in the repository returned 0 results; for "posthog OR sentry OR analytics" in its Python files, 0 results.

## 3. inspect_swe

Pages: https://github.com/meridianlabs-ai/inspect_swe (`docs/claude_code.qmd`, served at https://meridianlabs-ai.github.io/inspect_swe/claude_code.html; `examples/skills/task.py`). Registry: MIT, release 0.3.5 published 2026-12-08; GitHub description "Software Engineering Agents for Inspect AI".

- Skills option — "| `skills` | Additional skills to make available to the agent. |" (link removed) — https://github.com/meridianlabs-ai/inspect_swe/blob/main/docs/claude_code.qmd
- Prompt option — "| `system_prompt` | Additional instructions to append to Claude Code's built-in prompt. |" — https://github.com/meridianlabs-ai/inspect_swe/blob/main/docs/claude_code.qmd
- Version pin — "| `"x.x.x"` | Download and use a specific version number. |" — https://github.com/meridianlabs-ai/inspect_swe/blob/main/docs/claude_code.qmd
- The example's with-skill arm (source-read) — `solver = claude_code(system_prompt=system_prompt, skills=skills, attempts=2)` — https://github.com/meridianlabs-ai/inspect_swe/blob/main/examples/skills/task.py

## 4. inspect_evals

Page: README at https://github.com/UKGovernmentBEIS/inspect_evals. Registry: MIT, release v0.30.0 published 2026-11-23.

- Maintainer — "Inspect Evals is maintained by Generality Labs, a London-based nonprofit which builds tools for evaluating risks and mitigations in frontier AI. Inspect Evals was founded in 2024, with contributions from the UK AI Security Institute, Arcadia Impact, and the Vector Institute." (bold and links removed) — https://github.com/UKGovernmentBEIS/inspect_evals
- When — README commits: "Add MAINTAINERS.md and link from README (#1155)", 2026-02-24; "Lead external eval attribution with maintainer (#1594)", 2026-05-01 (commits API).
- Contributions — "We've updated our contribution policy to only accept PRs from pre-approved contributors" (link removed) — https://github.com/UKGovernmentBEIS/inspect_evals
- Contents — the GitHub API's listing of `src/inspect_evals` includes `swe_bench`, `gaia`, `mle_bench`, `swe_lancer` and `agent_bench` (137 entries).

## 5. OpenAI Evals

Pages: README, LICENSE.md and `docs/run-evals.md` at https://github.com/openai/evals. Registry: no GitHub releases; PyPI `evals` 3.0.1.post1 uploaded 2024-05-01 (its repository link is github.com/openai/evals); GitHub reports the licence as NOASSERTION.

- Hosted path — "You can now configure and run Evals directly in the OpenAI Dashboard." — https://github.com/openai/evals (README)
- Licence — "NOTE: This license applies to all parts of this repository except for the datasets specified below. See the respective datasets for their individual licenses." (after the MIT text) — https://github.com/openai/evals/blob/main/LICENSE.md
- Data — "Our evals registry is stored using Git-LFS." (link removed) — https://github.com/openai/evals (README)
- Logs — "By default, `oaieval` records events into local JSONL logs which can be inspected using a text editor or analyzed programmatically." (link removed) / "By default, logging locally or to Snowflake will write to `tmp/evallogs`, and you can change this by setting a different `--record_path`." — https://github.com/openai/evals/blob/main/docs/run-evals.md
- No repeat option (source-read) — `oaieval`'s arguments are `completion_fn`, `eval`, `--extra_eval_params`, `--completion_args`, `--max_samples`, `--cache`, `--visible`, `--seed`, `--user`, `--record_path`, `--log_to_file`, `--registry_path`, `--debug`, `--local-run`, `--http-run`, `--http-run-url`, `--http-batch-size`, `--http-fail-percent-threshold`, `--dry-run` and `--dry-run-logging` — https://github.com/openai/evals/blob/main/evals/cli/oaieval.py
- Activity — latest commits: "Pin pre-commit hook revisions to immutable commits (#1644)", 2026-04-14; "[codex] Pin GitHub Actions workflow references (#1637)", 2026-04-06; "Remove incontext_rl suite with defunct dependencies (#1605)", 2025-11-03 (commits API).

## 6. DeepEval

Pages: https://deepeval.com/docs/data-privacy, https://deepeval.com/docs/evaluation-flags-and-configs, https://deepeval.com/docs/metrics-arena-g-eval; sources under `docs/content/docs/` in https://github.com/confident-ai/deepeval. Registry: Apache-2.0; PyPI 4.3.7 uploaded 2026-12-01; GitHub's latest release tag python-v4.2.4, 2026-09-22.

- Telemetry on by default — "By default, `deepeval` uses **PostHog** to track only very basic telemetry data." / "export DEEPEVAL_TELEMETRY_OPT_OUT=1" — https://deepeval.com/docs/data-privacy
- Vendor claim — "PostHog is the only place this data goes. `deepeval` does not report crashes or exceptions anywhere." — https://deepeval.com/docs/data-privacy
- Repeats — "Repeat each test case by providing a number to the `-r` flag to specify how many times to rerun each test case." — https://deepeval.com/docs/evaluation-flags-and-configs
- Parallel — "Evaluate each test case in parallel by providing a number to the `-n` flag to specify how many processes to use." — https://deepeval.com/docs/evaluation-flags-and-configs
- Saved results — "`results_folder`: a string path to a directory where each call to `evaluate()` (or `evals_iterator()`) will be persisted as a `test_run_<YYYYMMDD_HHMMSS>.json` file." / "Each run is also written to `.deepeval/.latest_test_run.json` regardless, which is what `npx deepeval view` uploads and `npx deepeval inspect` reads." — https://deepeval.com/docs/evaluation-flags-and-configs
- Pairwise judging — "To ensure non-bias, `ArenaGEval` utilizes a blinded, randomized positioned, n-pairwise LLM-as-a-Judge approach to pick the best performing iteration of your LLM app by representing them as "contestants"." — https://deepeval.com/docs/metrics-arena-g-eval

## 7. autoevals

Page: README at https://github.com/braintrustdata/autoevals. Registry: MIT; release py-0.6.1 published 2026-12-08; npm `autoevals` 0.6.1 the same day.

- What it is — "Autoevals is a tool to quickly and easily evaluate AI model outputs." / "It bundles together a variety of automatic evaluation methods including:" / "LLM-as-a-judge" / "Heuristic (e.g. Levenshtein distance)" / "Statistical (e.g. BLEU)" — https://github.com/braintrustdata/autoevals (README)
- Maker — "Autoevals is developed by the team at Braintrust." (link removed) — https://github.com/braintrustdata/autoevals (README)
- Telemetry — GitHub code search for "telemetry OR posthog" in the repository returned 0 results.

## 8. Braintrust and the `bt` CLI

Pages (raw markdown at the `.md` URLs): https://docs.braintrust.dev/reference/cli, https://docs.braintrust.dev/reference/cli/eval, https://docs.braintrust.dev/evaluate/advanced-evaluations, https://docs.braintrust.dev/evaluate/compare-experiments, https://docs.braintrust.dev/admin/self-hosting. Registry: `braintrustdata/bt` Apache-2.0, release v0.36.0 published 2026-12-08; npm `@braintrust/bt` 0.36.0; SDK `braintrust` on PyPI 0.55.2 and npm 4.0.0, MIT.

- Install — "npm install --save-dev @braintrust/bt" — https://docs.braintrust.dev/reference/cli
- Discovery — "`bt eval` — discover and run all eval files in the current directory (recursive)" — https://docs.braintrust.dev/reference/cli/eval
- Local run — "| `--no-send-logs` | `BRAINTRUST_EVAL_LOCAL` | Run without sending results to Braintrust |" — https://docs.braintrust.dev/reference/cli/eval
- JSON — "| `--jsonl` | `BRAINTRUST_EVAL_JSONL` | Output one JSON summary per evaluator (for scripts). ..." — https://docs.braintrust.dev/reference/cli/eval
- Parameter sweeps — `--matrix-param`: "Run one experiment per Cartesian-product combination of parameter values (repeatable)." — https://docs.braintrust.dev/reference/cli/eval
- Trials — "Run each input multiple times to measure variance and get more robust scores." / "Per-case values take precedence over the global `trialCount` / `trial_count` / `TrialCount`. If neither is set, the input runs once." — https://docs.braintrust.dev/evaluate/advanced-evaluations
- Baseline — "Set a baseline experiment to align test cases and compare score deltas side by side." / "When you select a baseline, Braintrust aligns test cases across experiments and adds score deltas to every row" — https://docs.braintrust.dev/evaluate/compare-experiments
- Self-hosting — "Your team deploys and operates the data plane that stores your sensitive AI data, while Braintrust provides the managed UI, authentication, and platform updates." / "By default, your self-hosted data plane automatically sends the following telemetry back to the Braintrust-managed control plane:" / "If you disable telemetry, Braintrust's ability to proactively monitor your deployment and diagnose issues will be significantly limited." — https://docs.braintrust.dev/admin/self-hosting
- Security incident (headline only; the article was not read) — TechCrunch, 2026-05-06, URL slug "ai-evaluation-startup-braintrust-confirms-breach-tells-every-customer-to-rotate-sensitive-keys" — https://techcrunch.com/2026/05/06/ai-evaluation-startup-braintrust-confirms-breach-tells-every-customer-to-rotate-sensitive-keys/

## 9. Harbor

Pages: README at https://github.com/harbor-framework/harbor; docs sources under `docs-mintlify/` (tasks/overview, tasks/verifier, tasks/configuration, jobs/skills, jobs/run-a-job, jobs/configs, agents/pre-integrated-agents, results/view-job-results, telemetry/telemetry), served at https://harborframework.com/docs; `src/harbor/telemetry.py` (commit 86f2367, 2026-12-01); `src/harbor/viewer/scanner.py`; `adapters/swebench/README.md`. Registry: Apache-2.0, release v0.28.0 published 2026-12-04; PyPI `harbor` 0.28.0 uploaded 2026-12-03. The GitHub API resolves `repos/laude-institute/harbor` to `harbor-framework/harbor`.

- What it is — "Harbor is a framework from the creators of Terminal-Bench for evaluating and optimizing agents and language models." (link removed) / "Evaluate arbitrary agents like Claude Code, OpenHands, Codex CLI, and more." — https://github.com/harbor-framework/harbor (README)
- Terminal-Bench — "Harbor is the official harness for Terminal-Bench-2.0" (link removed) — https://github.com/harbor-framework/harbor (README)
- Install — "uv tool install harbor" — https://github.com/harbor-framework/harbor (README)
- Task — "A Harbor task is an instruction, environment, and test script." — https://github.com/harbor-framework/harbor/blob/main/docs-mintlify/tasks/overview.mdx
- Reward — "It must produce a numerical reward at `/logs/verifier/reward.txt` or `/logs/verifier/reward.json`." — https://github.com/harbor-framework/harbor/blob/main/docs-mintlify/tasks/verifier.mdx
- Skills — "Skills let you inject context files, prompts, rules, and reference documentation into agent trials. A skill is a directory containing a `SKILL.md` file." / usage, as two lines in the doc: `harbor run -d <dataset> -a <agent> \` and `--skill <path/to/skill>` — https://github.com/harbor-framework/harbor/blob/main/docs-mintlify/jobs/skills.mdx
- Repeats — the flags tab shows `-n "<concurrent>" -k "<attempts>" -r "<retries>"` — https://github.com/harbor-framework/harbor/blob/main/docs-mintlify/jobs/run-a-job.mdx; `n_samples`: "Number of samples for every task and agent combination." (default 1) — https://github.com/harbor-framework/harbor/blob/main/docs-mintlify/jobs/configs.mdx
- Results — viewer caption "Inspect a trial's trajectory, reward, cost, and timing" — https://github.com/harbor-framework/harbor/blob/main/docs-mintlify/results/view-job-results.mdx; (source-read) `result_path = self.jobs_dir / job_name / "result.json"` — https://github.com/harbor-framework/harbor/blob/main/src/harbor/viewer/scanner.py
- Agent version — "`claude-code`, `codex`, `opencode`, and `opencode-v2` reuse the version installed in the image if it matches the requested `version`, or if no version is specified. Otherwise, they install the requested version (latest if unspecified)." — https://github.com/harbor-framework/harbor/blob/main/docs-mintlify/agents/pre-integrated-agents.mdx; example `--ak version=2.1.0` — https://github.com/harbor-framework/harbor/blob/main/adapters/swebench/README.md
- No internet in the sandbox — "If the task image already contains the agent, for example because the sandbox has no internet access, skip the install with `skip_install`:" — https://github.com/harbor-framework/harbor/blob/main/docs-mintlify/agents/pre-integrated-agents.mdx
- Verifier timeout — `verifier.timeout_sec`, default "600" — https://github.com/harbor-framework/harbor/blob/main/docs-mintlify/tasks/configuration.mdx
- Telemetry on by default — "Harbor collects limited usage telemetry to improve reliability and prioritize development. It is enabled by default." / "Events are sent to PostHog by a detached process." / "HARBOR_TELEMETRY=off harbor run ..." — https://github.com/harbor-framework/harbor/blob/main/docs-mintlify/telemetry/telemetry.mdx
- What a job event carries — "| `harbor.job_finished` | Job ID, agents and models, environment and resources, task and trial counts, enabled features, public sources, outcome, token usage, cost, duration, and reward |" — https://github.com/harbor-framework/harbor/blob/main/docs-mintlify/telemetry/telemetry.mdx
- Off values (source-read) — `_DISABLED_VALUES = {"0", "false", "no", "off", "disabled"}` — https://github.com/harbor-framework/harbor/blob/main/src/harbor/telemetry.py

## 10. SWE-bench harness

Page: README at https://github.com/SWE-bench/SWE-bench. Registry: MIT; no GitHub releases; PyPI `swebench` 5.0.2 uploaded 2026-08-18.

- Command — "swebench eval verified -p <path_to_predictions> --run-id <run_id> -j <num_workers>" — https://github.com/SWE-bench/SWE-bench (README)
- Output — "The run summary is written to `logs/evaluation/<run_id>/results.json`." — https://github.com/SWE-bench/SWE-bench (README)
- Caching — "The evaluation harness caches results by `run_id` and `instance_id` only. If you run the same instance with the same `run_id` multiple times, even with different prediction diffs, the harness will reuse the cached results from the first run and will not re-evaluate." — https://github.com/SWE-bench/SWE-bench (README)
- Resources — "We recommend running on an `x86_64` machine with at least 120GB of free storage, 16GB of RAM, and 8 CPU cores." / "Support for `arm64` machines is experimental." — https://github.com/SWE-bench/SWE-bench (README)
- Old entry point — "The previous `python -m swebench.harness.run_evaluation ...` form still works and takes the same arguments as before." — https://github.com/SWE-bench/SWE-bench (README)
- Telemetry — GitHub code search for "telemetry OR posthog" in the repository returned 0 results.

## 11. LangSmith

Pages: https://docs.langchain.com/langsmith/repetition and https://docs.langchain.com/langsmith/self-hosted (sources `src/langsmith/repetition.mdx` and `src/langsmith/self-hosted.mdx` in https://github.com/langchain-ai/docs); README of https://github.com/langchain-ai/langsmith-sdk. Registry: `langsmith-sdk` archived; `langchain-ai/langsmith-python` MIT; PyPI `langsmith` 0.16.10 uploaded 2026-12-08.

- Repetitions — "Add the optional `num_repetitions` param to the `evaluate` / `aevaluate` function ... to specify how many times to evaluate over each example in your dataset." (the "..." stands for two reference links) — https://docs.langchain.com/langsmith/repetition
- Variance shown — "When you run an experiment with repetitions, LangSmith displays the average for each feedback score in the table. Click on the feedback score to view the feedback scores from individual runs, or to view the standard deviation across repetitions." — https://docs.langchain.com/langsmith/repetition
- Self-hosting — "Self-hosted LangSmith is an add-on to the Enterprise plan designed for LangChain's largest, most security-conscious customers." — https://docs.langchain.com/langsmith/self-hosted
- SDK move — "The LangSmith SDKs now live in their own repositories and this one is now archived." — https://github.com/langchain-ai/langsmith-sdk (README)

## 12. Langfuse

Pages: https://langfuse.com/blog/joining-clickhouse and https://langfuse.com/self-hosting/security/telemetry (sources `content/blog/joining-clickhouse.mdx` and `content/self-hosting/security/telemetry.mdx` in https://github.com/langfuse/langfuse-docs); LICENSE at https://github.com/langfuse/langfuse. Registry: server release v4.95.0 published 2026-12-08; PyPI `langfuse` 5.3.0, MIT.

- Acquisition (post dated 2026/01/16) — "ClickHouse has acquired Langfuse." / vendor claim: "There are no planned changes to licensing." — https://langfuse.com/blog/joining-clickhouse
- Telemetry — "Langfuse self-hosted sends a small amount of deployment telemetry to Langfuse." / "Langfuse does not send raw traces, prompts, observations, scores, or dataset contents from your self-hosted deployment." / "Yes. Set `TELEMETRY_ENABLED=false` on all Langfuse application containers." / "Enterprise self-hosted telemetry is used for license compliance and cannot be disabled." — https://langfuse.com/self-hosting/security/telemetry
- Licence — "Copyright (c) 2023-2026 ClickHouse, Inc." / "Content outside of the above mentioned directories or restrictions above is available under the "MIT Expat" license as defined below." — https://github.com/langfuse/langfuse/blob/main/LICENSE

## 13. Arize Phoenix

Pages: README and LICENSE at https://github.com/Arize-ai/phoenix; https://dynatrace.com/news/blog/dynatrace-completes-acquisition-of-arize. Registry: PyPI `arize-phoenix` 22.2.0 uploaded 2026-12-08, licence Elastic-2.0.

- Telemetry — "By default, Phoenix collects basic web analytics (e.g., page views, UI interactions) to help us understand how Phoenix is used and improve the product." / "You can opt-out of telemetry by setting the environment variable: `PHOENIX_TELEMETRY_ENABLED=false`" — https://github.com/Arize-ai/phoenix (README)
- Licence — "Elastic License 2.0 (ELv2)" — https://github.com/Arize-ai/phoenix/blob/main/LICENSE, first line
- Experiments — "Track and evaluate changes to prompts, LLMs, and retrieval." — https://github.com/Arize-ai/phoenix (README)
- Acquisition (via fetch tool; "Published October 1, 2026") — "Dynatrace has completed its acquisition of Arize." / vendor claim: "Phoenix remains available as an open-source project." — https://dynatrace.com/news/blog/dynatrace-completes-acquisition-of-arize

## 14. W&B Weave

Page: https://www.coreweave.com/companies/weights-and-biases. Registry: `wandb/weave` Apache-2.0, release v0.54.1 published 2026-11-05.

- Acquisition (via fetch tool, from the page's structured data) — "completed the acquisition on May 5, 2025." — https://www.coreweave.com/companies/weights-and-biases

## 15. Claude Code: `claude plugin eval`

Page: https://code.claude.com/docs/en/plugin-evals (raw markdown at the `.md` URL). Registry: npm `@anthropic-ai/claude-code` 2.1.337 published 2026-12-04 (dist-tags: stable 2.1.332, next 2.1.340); licence field "SEE LICENSE IN README.md".

- Purpose — "The `claude plugin eval` shell command runs your plugin against a suite of test cases and scores the results." (link removed) — https://code.claude.com/docs/en/plugin-evals
- Version — "Claude Code v2.1.269 or later." — https://code.claude.com/docs/en/plugin-evals
- Runs — "One run of a non-deterministic agent tells you little, so each case runs three times by default." — https://code.claude.com/docs/en/plugin-evals
- Why a baseline — "A high score on its own doesn't tell you the plugin helped, because Claude might do as well without it." — https://code.claude.com/docs/en/plugin-evals
- Model calls (vendor claim) — "In model calls, a suite makes roughly cases × runs agent runs with the plugin and the same number again for the no-plugin baseline, plus three short judge calls per `llm` or `baseline` grader per run." (link removed) — https://code.claude.com/docs/en/plugin-evals
- Ablation — "| `--ablation <mode>` | Decided per case; see Score against the no-plugin baseline | Whether to also run each case without the plugin to measure what it adds. `none` runs one arm; `with-without` adds the no-plugin baseline |" (link removed) — https://code.claude.com/docs/en/plugin-evals
- Pin the model — "Model for the agent under test. Pin it in CI so a model rollout isn't mistaken for a plugin regression" (`--model` row) — https://code.claude.com/docs/en/plugin-evals
- Unscored graders — "A check like "the skill was invoked" can never pass without the plugin, so counting it would push the without-arm toward zero and inflate `Δ`." — https://code.claude.com/docs/en/plugin-evals
- Judge noise — "An `llm` grader asks a model for a verdict, so its answer can differ between runs, and it differs more the longer the text it has to read." / "A small judge model can mark a correct answer wrong because it's formatted differently from what the rubric describes." — https://code.claude.com/docs/en/plugin-evals
- Exit codes — "The with-minus-without delta is reported but never changes the exit code" / "| 2 | Partial run: the `--max-cost-usd` ceiling was hit, or your credential was rejected before or at the first run. `results.json` is still written with `partial: true` and the reason |" — https://code.claude.com/docs/en/plugin-evals
- JSON — "`aggregate-result.json`, and `--json` output, is a versioned document with `schemaVersion: 1` for CI scripts to parse." / "| `costUsd`, `durationSeconds`, `claudeVersion` | Estimated cost at list price including judge calls, wall-clock seconds, and the Claude Code version that ran the suite |" — https://code.claude.com/docs/en/plugin-evals
- Partial runs — "| `partial`, `partialReason` | `true` with `cost_ceiling`, `interrupted`, or `auth_failed` when the suite didn't finish. Leave partial results out of trend charts |" / "| `cases[].arms.with[].skippedPaidGraders` | `true` when the cost ceiling skipped this run's judge graders, so its score isn't comparable |" — https://code.claude.com/docs/en/plugin-evals
- Per-run limits — "| `max_turns` | `10` | Turn cap, up to 200. ..." / "| `timeout_seconds` | `300` | Wall-clock cap per run, up to 3600 |" — https://code.claude.com/docs/en/plugin-evals
- Concurrency — "| `-j`, `--concurrency <n>` | `1` | Run up to this many agent runs at once, from 1 to 8. ..." — https://code.claude.com/docs/en/plugin-evals
- Publishing — "If you're signed in with a claude.ai subscription and artifacts are available for your account, Claude Code also publishes the report as a private artifact and prints `Published: <url>`. Pass `--no-publish` to keep it local." (link removed) — https://code.claude.com/docs/en/plugin-evals
- Isolation caveat — "When the plugin includes hooks you didn't write, or you start its real MCP servers, treat its scores as advisory unless you ran it in an isolated environment such as a container or CI runner, since hooks and servers run outside the agent's sandbox and could modify the files the graders read." — https://code.claude.com/docs/en/plugin-evals

## 16. Claude Code skills docs and the skill-creator plugin

Pages: https://code.claude.com/docs/en/skills (raw markdown at the `.md` URL); https://github.com/anthropics/claude-plugins-official/blob/e05013d229d375d7a8b7c2b39899f40a22828ca7/plugins/skill-creator/skills/skill-creator/scripts/aggregate_benchmark.py (last changed 2026-02-25). Registry: `anthropics/claude-plugins-official` Apache-2.0, pushed 2026-12-08.

- Triggering isn't success — "Seeing a skill trigger tells you Claude found it, not that it did what you intended." — https://code.claude.com/docs/en/skills
- Baseline comparison — "The check for both is a baseline comparison. Collect a few realistic prompts, run each one in a fresh session with the skill available and again with it turned off, and compare the results." — https://code.claude.com/docs/en/skills
- skill-creator runs — "Isolated runs: spawns a subagent per test case so each run starts with a clean context, and records token count and duration" (bold and link removed) — https://code.claude.com/docs/en/skills
- skill-creator benchmark — "Benchmark: aggregates pass rate, time, and tokens for with-skill versus without-skill into `benchmark.json` so you can compare the pass-rate improvement against the token and time overhead" (bold removed) — https://code.claude.com/docs/en/skills
- skill-creator A/B — "Version comparison: runs a blind A/B between two versions of the skill so you can confirm an edit is an improvement before committing it" (bold removed) — https://code.claude.com/docs/en/skills
- Rules that must always hold belong in hooks — "Claude skipped a rule that must hold every time: move the rule into a hook in a settings file or a plugin's `hooks/hooks.json`." (bold and links removed) — https://code.claude.com/docs/en/skills
- Benchmark statistics (source-read) — "- run_summary with mean, stddev, min, max for each metric" / "- delta between with_skill and without_skill configurations" — https://github.com/anthropics/claude-plugins-official/blob/e05013d229d375d7a8b7c2b39899f40a22828ca7/plugins/skill-creator/skills/skill-creator/scripts/aggregate_benchmark.py (docstring)

## 17. Claude Code telemetry

Page: https://code.claude.com/docs/en/data-usage (raw markdown at the `.md` URL).

- Metrics — "Metrics: latency, reliability, and usage patterns, sent to Anthropic and to third-party logging infrastructure over TLS. Metrics never include your code, prompts, or file paths. Set `DISABLE_TELEMETRY=1` to opt out." (bold removed) — https://code.claude.com/docs/en/data-usage
- Default on the Claude API — "| **Metrics** | Default on. `DISABLE_TELEMETRY=1` to disable. | Default off. `CLAUDE_CODE_USE_VERTEX` must be 1. | ..." — https://code.claude.com/docs/en/data-usage
- Other providers — "By default, error reporting, telemetry, and bug reporting are disabled when using Amazon Bedrock, Google Cloud's Agent Platform, Microsoft Foundry, or Claude Platform on AWS." — https://code.claude.com/docs/en/data-usage
- One switch — "You can opt out of all non-essential traffic, including surveys, at once by setting `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`." — https://code.claude.com/docs/en/data-usage

## 18. OpenAI: testing Codex skills with evals

Page: https://developers.openai.com/blog/eval-skills (raw markdown at `/blog/eval-skills.md`). The copy read shows no date; search results date it 22 January 2026 (not checked). Registry: npm `@openai/codex` 0.174.0 published 2026-12-04, Apache-2.0.

- How many prompts — "For a single skill, a small set of 10–20 prompts is enough to surface regressions and confirm improvements early." — https://developers.openai.com/blog/eval-skills
- Trace, not output — "use `codex exec --json` so your eval harness can score _what actually happened_, not just whether the final output looks right." — https://developers.openai.com/blog/eval-skills
- Runner — "For each prompt, run `codex exec --json --sandbox workspace-write "<prompt>"`" — https://developers.openai.com/blog/eval-skills
- Rubric grading — "Codex supports this directly via `--output-schema`, which constrains the final response to a JSON Schema you define." — https://developers.openai.com/blog/eval-skills
- Time limits in the samples — `timeout=300,` (Python runner) / `ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)` (Go runner) — https://developers.openai.com/blog/eval-skills
