# Featured skill repos: cloud and infrastructure, databases, observability, payments, security review (state as of 2026-12-09)

Method note: every GitHub number below was read on **2026-12-09** with read-only `gh api` calls (repo metadata, default-branch HEAD commit, releases, tags, the contributors API with anonymous contributors included, the recursive git tree, and file contents). Install counts were read on 2026-12-09 from the skills.sh leaderboard page and its public search endpoint (`https://skills.sh/api/search?q=...`). No repo was cloned, installed or run. The few files downloaded (READMEs, manifests, hook scripts) went into separate new directories under a private scratch folder and were read as data only. "Contributors" means the GitHub contributors API count with anonymous contributors included, so treat it as approximate. "Skills" means `SKILL.md` files in the git tree. Some repos copy the same skill into each per-harness folder, so where it matters the unique name count is given too.

## Q1. Which repos in this category are the most used and most respected today?

### Takeaway
Trail of Bits' `trailofbits/skills` is the most-starred and most-respected repo in this category (8,726 stars, 66 contributors), and it works offline on code. The vendor repos with the most installs are Microsoft's `microsoft/azure-skills` (several skills with 560K–845K installs), `supabase/agent-skills` (514K and 386K), `neondatabase/agent-skills` (332K and 284K) and `cloudflare/skills` (170K–182K per skill). AWS (`aws/agent-toolkit-for-aws`), Google (`google/skills`), HashiCorp (`hashicorp/agent-skills`), Stripe (`stripe/ai`) and Sentry (`getsentry/sentry-for-ai`) all publish official repos too, and most of them also sit in Anthropic's default plugin marketplace. I found no official Kubernetes or Helm project skill repo (`kubernetes-sigs/agent-skills` and `helm/skills` return 404, and searches turned up none). Kubernetes coverage comes from the cloud vendors and from community packs.

### Cited Findings

**Summary table (all read 2026-12-09)**

| Repo (owner type) | Licence (from LICENSE file) | Stars / forks | Last commit on default branch | Latest release / tag | Contributors | Skills | Source |
|---|---|---|---|---|---|---|---|
| trailofbits/skills (vendor: security firm) | CC-BY-SA-4.0 | 8,726 / 765 | 2026-11-12 | none / none | ~66 | 99 SKILL.md in 47 plugins | [repo](https://github.com/trailofbits/skills) |
| google/skills (vendor) | Apache-2.0 | 25,835 / 2,133 | 2026-12-09 | none | ~10 | 238 | [repo](https://github.com/google/skills) |
| aws/agent-toolkit-for-aws (vendor) | Apache-2.0 | 3,794 / 520 | 2026-12-08 | none | ~157 | 234 | [repo](https://github.com/aws/agent-toolkit-for-aws) |
| cloudflare/skills (vendor) | Apache-2.0 | 3,626 / 388 | 2026-12-08 | none (plugin.json v1.0.4) | ~54 | 25 | [repo](https://github.com/cloudflare/skills) |
| supabase/agent-skills (vendor) | MIT | 3,215 / 295 | 2026-10-02 (last push 2026-12-02) | v0.1.9 (2026-09-28) | ~11 | 2 | [repo](https://github.com/supabase/agent-skills) |
| stripe/ai (vendor) | MIT | 2,123 / 403 | 2026-12-09 | none (tag `ai-packages-final`) | ~42 | 11 unique (77 copies) | [repo](https://github.com/stripe/ai) |
| timescale/pg-aiguide (vendor, Tiger Data) | Apache-2.0 | 1,892 / 122 | 2026-12-08 | v0.6.1 (2026-09-04) | ~20 | 11 | [repo](https://github.com/timescale/pg-aiguide) |
| microsoft/azure-skills (vendor) | MIT | 1,703 / 286 | 2026-12-08 | v1.2.146 (2026-12-08) | ~20 | ~59 unique (94 copies) | [repo](https://github.com/microsoft/azure-skills) |
| getsentry/skills (vendor, Sentry's own engineering skills) | Apache-2.0 | 1,238 / 76 | 2026-11-14 | none | ~28 | 31 | [repo](https://github.com/getsentry/skills) |
| awslabs/agent-plugins (vendor, now superseded) | Apache-2.0 | 962 / 184 | 2026-12-08 | 1.0.0 (2026-02-18) | ~58 | 34 | [repo](https://github.com/awslabs/agent-plugins) |
| hashicorp/agent-skills (vendor) | MPL-2.0 | 955 / 138 | 2026-11-04 | v1.0.0 (2026-08-04) | ~20 | 20 | [repo](https://github.com/hashicorp/agent-skills) |
| gemini-cli-extensions/security (vendor: Google) | Apache-2.0 | 796 / 64 | 2026-04-28 | v0.5.0 (2026-04-01) | ~14 | 3 + 3 commands | [repo](https://github.com/gemini-cli-extensions/security) |
| semgrep/skills (vendor) | Semgrep Rules License v1.0 (not OSI) | 358 / 36 | 2026-07-28 | none | ~7 | 3 | [repo](https://github.com/semgrep/skills) |
| getsentry/sentry-for-ai (vendor) | MIT | 284 / 40 | 2026-12-07 | tag plugin/v1.4.8 | ~40 | 34 | [repo](https://github.com/getsentry/sentry-for-ai) |
| OWASP/secure-agent-playbook (foundation) | CC-BY-4.0 (LICENSE.md) | 258 / 31 | 2026-10-15 | v0.2.11 (2026-10-15) | ~11 | 20 (18 security skills + template) | [repo](https://github.com/OWASP/secure-agent-playbook) |
| datadog-labs/agent-skills (vendor) | MIT | 189 / 42 | 2026-12-08 | none | ~40 | 98 | [repo](https://github.com/datadog-labs/agent-skills) |
| neondatabase/agent-skills (vendor) | Apache-2.0 | 122 / 28 | 2026-12-07 | none | ~19 | 9 unique (30 copies) | [repo](https://github.com/neondatabase/agent-skills) |
| grafana/skills (vendor) | Apache-2.0 | 332 / 32 | 2026-10-27 | none | ~22 | 54 | [repo](https://github.com/grafana/skills) |
| openai/codex-security (vendor) | Apache-2.0 | 14,635 / 1,173 | 2026-12-09 | npm-v0.12.1 (2026-12-03) | ~113 | 26 | [repo](https://github.com/openai/codex-security) |
| antonbabenko/terraform-skill (community, known Terraform author) | Apache-2.0 text with a copyright header (GitHub API says NOASSERTION) | 2,529 / 234 | 2026-11-19 | v1.18.2 (2026-11-19) | ~8 | 1 | [repo](https://github.com/antonbabenko/terraform-skill) |
| agamm/claude-code-owasp (community, 1 maintainer) | MIT | 504 / 42 | 2026-11-03 | none | 1 | 1 | [repo](https://github.com/agamm/claude-code-owasp) |
| akin-ozer/cc-devops-skills (community, 1 maintainer) | Apache-2.0 | 348 / 39 | 2026-07-11 | v1.0.0 (2026-03-04) | 1 | 31 | [repo](https://github.com/akin-ozer/cc-devops-skills) |

**Install counts on skills.sh (read 2026-12-09)**
- Azure skills from `microsoft/azure-skills` on the leaderboard: microsoft-foundry 845.3K (rank 85), azure-quotas 736.3K, azure-upgrade 729.5K, azure-enterprise-infra-planner 706.1K, azure-kubernetes 700.5K, airunway-aks-setup 625.6K, entra-agent-id 601.7K, azure-reliability 565.1K. The search endpoint also shows azure-cloud-migrate at 777,290 — [skills.sh leaderboard](https://skills.sh/); [skills.sh search "kubernetes"](https://skills.sh/api/search?q=kubernetes)
- Supabase: supabase-postgres-best-practices 514,028 (leaderboard rank 163) and supabase 386,322. Of the cloud, observability, payments and security skills I checked, only Azure's ranked higher — [skills.sh leaderboard](https://skills.sh/); [skills.sh search "supabase"](https://skills.sh/api/search?q=supabase)
- Neon: neon-postgres 331,527; neon 284,317; neon-object-storage 60,018 — [skills.sh search "neon"](https://skills.sh/api/search?q=neon)
- Cloudflare: cloudflare 181,555; wrangler 171,652; workers-best-practices 168,945; cloudflare-email-service 139,912; cloudflare-one 131,385; nextjs-on-cloudflare 80,108 — [skills.sh search "cloudflare"](https://skills.sh/api/search?q=cloudflare)
- Stripe: stripe-best-practices 33,959; upgrade-stripe 11,445; stripe-projects 8,097 (all `stripe/ai`). Stripe's docs-site endpoint `docs.stripe.com` serves stripe-directory (34,563) and stripe-docs (24,614) — [skills.sh search "stripe"](https://skills.sh/api/search?q=stripe)
- HashiCorp: terraform-style-guide 14,428; terraform-test 9,986; terraform-stacks 6,146; terraform-search-import 5,499; new-terraform-provider 4,272 — [skills.sh search "terraform"](https://skills.sh/api/search?q=terraform)
- Google: gcloud (`google/skills`) 14,349 — [skills.sh search "gcloud"](https://skills.sh/api/search?q=gcloud)
- Trail of Bits: differential-review 12,971; semgrep 12,240; supply-chain-risk-auditor 11,158; modern-python 10,996; codeql 10,324; sharp-edges 9,810; property-based-testing 9,582; audit-context-building 9,131 — [skills.sh search "trailofbits"](https://skills.sh/api/search?q=trailofbits)
- AWS (`aws/agent-toolkit-for-aws`): aws-serverless 12,653; aws-iam 12,523; aws-observability 12,516; aws-containers 11,872; aws-cdk 11,781; aws-billing-and-cost-management 11,255 — [skills.sh search "aws"](https://skills.sh/api/search?q=aws)
- Datadog: dd-pup 9,917; dd-logs 2,480; dd-apm 2,345; dd-monitors 2,200 — [skills.sh search "datadog"](https://skills.sh/api/search?q=datadog)
- Sentry: sentry-sdk-setup 3,905; sentry-node-sdk 3,617; sentry-workflow 3,584 (`getsentry/sentry-for-ai`); code-review 6,104 (`getsentry/skills`); sentry (`openai/skills`) 4,161 — [skills.sh search "sentry"](https://skills.sh/api/search?q=sentry)
- Semgrep's own skills are small: code-security 3,153; semgrep 2,564; llm-security 2,005. Trail of Bits' semgrep skill has 12,240 — [skills.sh search "semgrep"](https://skills.sh/api/search?q=semgrep)
- Kubernetes skills outside the cloud vendors are small: kubernetes-specialist (jeffallan/claude-skills) 15,288; kubernetes-patterns (affaan-m/ecc) 7,909; dt-obs-kubernetes (Dynatrace) 3,263; lukasniessen/kubernetes-skill 1,684 — [skills.sh search "kubernetes"](https://skills.sh/api/search?q=kubernetes)
- On the visible top-171 leaderboard rows, no observability, payments or security-review skill appears. Only Azure skills, one Google ADK skill and supabase-postgres-best-practices from this category show up — [skills.sh leaderboard](https://skills.sh/)

**Vendor backing and marketplace listing**
- Anthropic's official marketplace `anthropics/claude-plugins-official` (49,474 stars) listed 316 plugins on 2026-12-09 — [marketplace.json](https://github.com/anthropics/claude-plugins-official/blob/main/.claude-plugin/marketplace.json). Category entries in it include:
  - aws-core, aws-agents, aws-agents-for-devsecops, aws-data-analytics, aws-startup-advisor (`aws/agent-toolkit-for-aws`)
  - deploy-on-aws, aws-serverless, aws-amplify, databases-on-aws, sagemaker-ai, aws-transform, amazon-location-service (`awslabs/agent-plugins`)
  - azure (`microsoft/azure-skills`), cloudflare (`cloudflare/skills`), stripe (`stripe/ai`)
  - sentry (`getsentry/plugin-claude`), sentry-cli (`getsentry/cli`)
  - neon (`neondatabase/agent-skills`), mongodb and mongodb-atlas (`mongodb/agent-skills`), clickhouse-best-practices (`ClickHouse/agent-skills`), redis-development (`redis/agent-skills`)
  - semgrep (`semgrep/mcp-marketplace`), datadog (`datadog-labs/claude-code-plugin`), grafana-* (`grafana/ai-marketplace`), dynatrace, honeycomb, newrelic, pagerduty, paypal (`paypal/AI-Toolkit`)
  - supabase (`supabase-community/supabase-plugin`, which is an MCP plugin, not `supabase/agent-skills`)
  - terraform (`./external_plugins/terraform`, the Terraform MCP server, not `hashicorp/agent-skills`)
  - Anthropic's own security-guidance and claude-security — [marketplace.json](https://github.com/anthropics/claude-plugins-official/blob/main/.claude-plugin/marketplace.json)
- `trailofbits/skills` and `hashicorp/agent-skills` are **not** in Anthropic's official marketplace. Both install as their own marketplaces — [marketplace.json](https://github.com/anthropics/claude-plugins-official/blob/main/.claude-plugin/marketplace.json); [trailofbits README](https://github.com/trailofbits/skills); [hashicorp README](https://github.com/hashicorp/agent-skills)
- The official Anthropic marketplace "is added to your Claude Code installation by default" (AWS README) — [aws/agent-toolkit-for-aws README](https://github.com/aws/agent-toolkit-for-aws)
- OpenAI's Codex skills catalog `openai/skills` (29,397 stars) has curated skills in this category: security-best-practices, security-threat-model, security-ownership-map, sentry, cloudflare-deploy, netlify-deploy, render-deploy. Each skill carries its own Apache-2.0 LICENSE.txt, and the repo root has no licence GitHub detects — [openai/skills .curated](https://github.com/openai/skills/tree/main/skills/.curated); [repo](https://github.com/openai/skills)
- Stripe's plugin is in the Codex curated marketplace as `stripe@openai-curated` — [stripe/ai README](https://github.com/stripe/ai)
- AWS moved its agent tooling to the "Agent Toolkit for AWS", which the awslabs repo calls "the successor to the MCP servers, plugins, and skills available on AWS Labs" — [awslabs/agent-plugins README](https://github.com/awslabs/agent-plugins). AWS first launched Agent Plugins with the deploy-on-aws plugin — [AWS Developer Tools Blog](https://aws.amazon.com/blogs/developer/introducing-agent-plugins-for-aws); [InfoQ](https://www.infoq.com/news/2026/03/aws-launches-agent-plugins)

**Existence and naming checks (2026-12-09)**
- These candidate names return 404: `cloudflare/agent-skills`, `stripe/skills`, `awslabs/agent-skills`, `aws/agent-skills`, `GoogleCloudPlatform/agent-skills`, `Azure/skills`, `DataDog/agent-skills`, `snyk/agent-skills`, `snyk/skills`, `kubernetes-sigs/agent-skills`, `helm/skills`, `owasp/skills`, `netlify/agent-skills`, `planetscale/agent-skills` — [GitHub API probe, e.g. github.com/helm/skills](https://github.com/helm/skills)
- Redirects found: `stripe/agent-toolkit` → `stripe/ai`; `getsentry/agent-skills` → `getsentry/sentry-agent-skills` (25 stars, no licence); `get-convex/agent-skills` → `convex/agent-skills`; `vercel-labs/vercel-plugin` → `vercel/vercel-plugin` — [stripe/ai](https://github.com/stripe/ai); [getsentry/sentry-agent-skills](https://github.com/getsentry/sentry-agent-skills)
- Archived: `semgrep/mcp` (686 stars, archived) and `neondatabase/ai-rules` (archived) — [semgrep/mcp](https://github.com/semgrep/mcp); [neondatabase/ai-rules](https://github.com/neondatabase/ai-rules)
- Other official repos in the category, with metadata only (not deep-checked):
  - mongodb/agent-skills: 215 stars, Apache-2.0, v1.2.1 (2026-11-10)
  - ClickHouse/agent-skills: 582 stars, Apache-2.0
  - elastic/agent-skills: 617 stars, Apache-2.0, v0.8.0. It includes security skills (threat-hunting, detection-rule-management, alert-triage) and SRE skills (sre-triage, k8s-investigation).
  - pulumi/agent-skills: 83 stars, Apache-2.0, v2.0.12 (2026-12-08)
  - firebase/agent-skills: 540 stars, Apache-2.0
  - redis/agent-skills: 179 stars, MIT
  - planetscale/skills: 136 stars, MIT
  - prisma/skills: 83 stars, MIT
  - railwayapp/railway-skills: 348 stars, MIT
  - render-oss/skills: 108 stars, MIT
  - Dynatrace/dynatrace-for-ai: 191 stars, Apache-2.0
  - honeycombio/agent-skills: 28 stars, MIT
  - axiomhq/skills: 20 stars, MIT
  - microsoft/skills: 3,324 stars, MIT, Azure SDK grounding
  - MicrosoftDocs/Agent-Skills: 835 stars, CC-BY-4.0
  - paypal/agent-toolkit: 204 stars, Apache-2.0, an MCP toolkit rather than skills
  - Sources: [mongodb](https://github.com/mongodb/agent-skills); [ClickHouse](https://github.com/ClickHouse/agent-skills); [elastic](https://github.com/elastic/agent-skills); [pulumi](https://github.com/pulumi/agent-skills); [firebase](https://github.com/firebase/agent-skills)
- Community infrastructure packs with more stars than most vendor database repos:
  - BagelHole/DevOps-Security-Agent-Skills: 1,248 stars, MIT, last push 2026-05-22
  - itsmostafa/aws-agent-skills: 1,175 stars, MIT
  - zxkane/aws-skills: 381 stars
  - modulestf/modulestf: 391 stars, Terraform modules
  - Sources: [BagelHole](https://github.com/BagelHole/DevOps-Security-Agent-Skills); [itsmostafa](https://github.com/itsmostafa/aws-agent-skills)
- `gke-labs/kubectl-ai` (7,613 stars) is an AI Kubernetes assistant, not a skill repo — [repo](https://github.com/gke-labs/kubectl-ai)

### Inferences
- For "most respected" in security review, Trail of Bits leads clearly. It has the most stars of any repo built for this category (google/skills has more but covers all Google products), more contributors (about 66) than every other skills repo here except AWS's toolkit (about 157) and OpenAI's codex-security (about 113), and steady installs across many skills. OWASP's playbook is newer and smaller but carries the foundation's name.
- Azure, Neon and Supabase have install counts far above their star counts (for example, about 700K installs per Azure skill against 1,703 stars). That suggests bundled or automated installs, such as Azure's VS Code extension, which installs a companion skills extension, or multi-skill `npx skills add` runs. Treat skills.sh numbers as a relative signal within one vendor, not across vendors.
- `google/skills` has the most stars (25,835) but only about 10 contributors. It looks like a mirror of an internal source covering all Google products. Its stars measure Google's reach more than this category.
- No official Kubernetes or Helm project repo exists. For a "Kubernetes" slot, the realistic choices are the cloud-vendor skills (azure-kubernetes, aws-containers, Google's GKE skills) or a community pack (akin-ozer/cc-devops-skills).

### Gaps
- skills.sh install counts could not be read for every skill. The search endpoint returned empty results for several queries after a burst of requests (likely rate limiting), and the leaderboard hides rows under "+N more". Per-skill numbers for grafana, ClickHouse, OWASP, akin-ozer and agamm were not read.
- I did not verify how skills.sh counts installs, for example whether installs through vendor extensions or APM are counted. That matters for the inflation question above.
- I did not check Snyk: no Snyk skills repo exists under the names I tried, and `snyk/studio-recipes` (73 stars, Apache-2.0, rules/commands/hooks) was not deep-checked.

## Q2. Candidate-by-candidate checklist: formats, purpose, harnesses, setup, privacy and safety, headless use

### Takeaway
Most vendor repos now ship one skill tree packaged for several harnesses (Claude plugin, Codex plugin, Cursor, Antigravity, Gemini extension and Agent Plugins 1.0 manifests). Many also bundle a remote MCP server that needs a live account through OAuth. The repos that work fully offline on a code repo are Trail of Bits, HashiCorp, OWASP, the community OWASP and DevOps packs, and the "best practices" skills from Supabase, Cloudflare and Stripe. Privacy flags:
- Azure's plugin runs a telemetry hook on every session start and every tool use.
- Stripe's Claude plugin injects sampled feedback prompts.
- Sentry measures usage through tagged MCP URLs.
- Semgrep's licence forbids redistribution.
- AWS's toolkit has one published CVE.

### Cited Findings

#### 1. trailofbits/skills: security auditing (read 2026-12-09)
- URL and owner: https://github.com/trailofbits/skills, owned by Trail of Bits (organization) — [repo](https://github.com/trailofbits/skills)
- Licence: the LICENSE file is "Attribution-ShareAlike 4.0 International" (CC-BY-SA-4.0) — [LICENSE](https://github.com/trailofbits/skills/blob/main/LICENSE)
- Numbers: 8,726 stars, 765 forks; last commit 2026-11-12 ("Add Trailmark taint-trace skill and native analyzer workflow (#502)"); no releases or tags; about 66 contributors — [repo](https://github.com/trailofbits/skills)
- Formats:
  - a Claude Code marketplace (`.claude-plugin/marketplace.json`) with 47 plugins, each with `.claude-plugin/plugin.json`
  - 99 SKILL.md files, 33 agent .md files and 8 command .md files
  - per-skill `agents/openai.yaml` (Codex skill metadata) in many skills
  - AGENTS.md and CLAUDE.md for contributors
  - 311 script files (.sh/.py/.js/.ts/.go)
  - Source: [repo tree](https://github.com/trailofbits/skills/tree/main/plugins)
- Harness support: "Install this marketplace in Claude Code or Codex, or import it into your ChatGPT workspace marketplace". It notes "Codex supports Claude plugin marketplaces directly". Install with `/plugin marketplace add trailofbits/skills` or `codex plugin marketplace add trailofbits/skills` — [README](https://github.com/trailofbits/skills)
- What it does: security research, vulnerability detection and audit workflows.
  - Auditing plugins: audit-context-building, differential-review, sharp-edges, insecure-defaults, variant-analysis, static-analysis (CodeQL, Semgrep, SARIF), supply-chain-risk-auditor, spec-to-code-compliance, c-review, rust-review, fp-check, agentic-actions-auditor (GitHub Actions in AI agents), constant-time-analysis, zeroize-audit
  - Smart-contract scanners for 6 chains; fuzzing (testing-handbook-skills); YARA authoring; patching-bugs and regression-hunt workflows
  - Off-topic plugins: culture-index (Culture Index survey interpretation) and let-fate-decide (a tarot draw)
  - Sources: [marketplace.json](https://github.com/trailofbits/skills/blob/main/.claude-plugin/marketplace.json); [README](https://github.com/trailofbits/skills)
- Hooks (only in some plugins, each installed separately):
  - `gh-cli` intercepts GitHub URL fetches (WebFetch, MCP fetch, curl/wget) and redirects them to the authenticated `gh` CLI. It includes shims, a session-id persister and clone cleanup.
  - `modern-python` sets up shims.
  - `fp-check` has a hooks.json.
  - Sources: [gh-cli hooks](https://github.com/trailofbits/skills/tree/main/plugins/gh-cli/hooks); [README](https://github.com/trailofbits/skills)
- Data leaving the machine: `second-opinion` "Gets independent code reviews from Codex or Antigravity for uncommitted changes, branch diffs, and commits", which sends code to another vendor's model — [marketplace.json](https://github.com/trailofbits/skills/blob/main/.claude-plugin/marketplace.json)
- Security advisories: none published (API returned 0) — [advisories](https://github.com/trailofbits/skills/security/advisories)
- Not in Anthropic's official marketplace. A sister repo, `trailofbits/skills-curated`, is a "Curated, community-vetted Claude Code plugin marketplace" (554 stars, CC-BY-SA-4.0, last commit 2026-07-14) that re-packages third-party skills, including OpenAI's security skills — [skills-curated](https://github.com/trailofbits/skills-curated)

#### 2. hashicorp/agent-skills: Terraform and Packer (read 2026-12-09)
- URL and owner: https://github.com/hashicorp/agent-skills (HashiCorp; SKILL.md metadata carries "Copyright IBM Corp. 2026") — [repo](https://github.com/hashicorp/agent-skills); [terraform-test SKILL.md](https://github.com/hashicorp/agent-skills/blob/main/plugins/terraform/skills/terraform-test/SKILL.md)
- Licence: the LICENSE file is "Mozilla Public License Version 2.0" — [LICENSE](https://github.com/hashicorp/agent-skills/blob/main/LICENSE)
- Numbers: 955 stars, 138 forks; last commit 2026-11-04 ("feat: add Agent Plugins root manifests for terraform and packer (#104)"); release v1.0.0 (2026-08-04); about 20 contributors; 128 files; 5 scripts; no hooks, commands or agents — [repo](https://github.com/hashicorp/agent-skills)
- Formats: Claude marketplace (`.claude-plugin/marketplace.json`), Codex marketplace (`.agents/plugins/marketplace.json` plus `.codex-plugin/plugin.json` per product), Agent Plugins 1.0 root `plugin.json` per product (Kiro installs it as a "Power"), and `npx skills add hashicorp/agent-skills`. The Terraform plugin manifests declare skills only, with no MCP server — [README](https://github.com/hashicorp/agent-skills); [terraform plugin.json](https://github.com/hashicorp/agent-skills/blob/main/plugins/terraform/plugin.json); [terraform .claude-plugin/plugin.json](https://github.com/hashicorp/agent-skills/blob/main/plugins/terraform/.claude-plugin/plugin.json)
- Skills (20):
  - Terraform: terraform-style-guide, terraform-test, terraform-stacks, terraform-search-import, refactor-module, terraform-policy, azure-verified-modules, run-acceptance-tests, new-terraform-provider, provider-actions, provider-configuration, provider-docs, provider-ephemeral-resources, provider-framework-migration, provider-resources, provider-test-patterns
  - Packer: aws-ami-builder, azure-image-builder, windows-builder, push-to-registry
  - Source: [SKILLS.md / tree](https://github.com/hashicorp/agent-skills/tree/main/plugins)
- What it does: teaches an agent HashiCorp's official Terraform style, test framework, Stacks, module refactoring and provider development, plus Packer image builds. The style guide skill runs `terraform fmt` and `terraform validate`, and the test skill runs `terraform test` — [terraform-style-guide SKILL.md](https://github.com/hashicorp/agent-skills/blob/main/plugins/terraform/skills/terraform-style-guide/SKILL.md); [terraform-test SKILL.md](https://github.com/hashicorp/agent-skills/blob/main/plugins/terraform/skills/terraform-test/SKILL.md)
- Harnesses: install commands are given for Claude Code (`claude plugin install terraform@hashicorp`), Codex and Kiro. `npx skills` covers "GitHub Copilot, Claude Code, Opencode, Cursor, IBM Bob". SUPPORTED_MODELS.md (effective 2026-08-31) lists Claude Opus 5 and 4.8, Claude Sonnet 5, GPT-5.6-sol and GPT-5.5 as the supported baseline — [README](https://github.com/hashicorp/agent-skills); [SUPPORTED_MODELS.md](https://github.com/hashicorp/agent-skills/blob/main/SUPPORTED_MODELS.md)
- The README carries a legal note that use of a third-party MCP client or LLM is subject to that party's terms — [README](https://github.com/hashicorp/agent-skills)
- The separate Terraform MCP server (`hashicorp/terraform-mcp-server`, 1,564 stars, MPL-2.0) is what Anthropic's marketplace lists as "terraform" — [terraform-mcp-server](https://github.com/hashicorp/terraform-mcp-server); [marketplace.json](https://github.com/anthropics/claude-plugins-official/blob/main/.claude-plugin/marketplace.json)

#### 3. cloudflare/skills: Cloudflare platform (read 2026-12-09)
- URL and owner: https://github.com/cloudflare/skills (Cloudflare); licence Apache-2.0 per the LICENSE file — [repo](https://github.com/cloudflare/skills); [LICENSE](https://github.com/cloudflare/skills/blob/main/LICENSE)
- Numbers: 3,626 stars, 388 forks; last commit 2026-12-08; no releases or tags; plugin.json version 1.0.4; about 54 contributors; 260 files; 6 scripts; no hooks — [repo](https://github.com/cloudflare/skills); [plugin.json](https://github.com/cloudflare/skills/blob/main/plugin.json)
- Formats: `.claude-plugin`, `.codex-plugin`, `.cursor-plugin`, `.antigravity-plugin`, `.agents/plugins/marketplace.json`, an Agent Plugins 1.0.0 `plugin.json` (schema `agent-plugins.org/schemas/1.0.0`), `.mcp.json`, and a `rules/` folder — [repo tree](https://github.com/cloudflare/skills)
- Install paths: Codex (`codex plugin marketplace add cloudflare/skills`, `codex plugin add cloudflare@cloudflare`), Claude Code (`/plugin install cloudflare@cloudflare`), VS Code/GitHub Copilot ("Chat: Install Plugin From Source"), Cursor, `npx skills add`, `gh skill install cloudflare/skills`. It is also in Anthropic's official marketplace — [README](https://github.com/cloudflare/skills); [marketplace.json](https://github.com/anthropics/claude-plugins-official/blob/main/.claude-plugin/marketplace.json)
- Skills (25): agents-sdk, artifacts, basin, cf-cli, cloudflare, cloudflare-app-bootstrap, cloudflare-email-service, cloudflare-one, cloudflare-one-migrations, durable-objects, flagship, frameworks-on-cloudflare, gateway-workers, k2, nextjs-on-cloudflare, programmable-flow-protection, sandbox-*, turnstile-spin, web-perf, workers-best-practices, workers-development, workers-profiling, wrangler — [README](https://github.com/cloudflare/skills)
- MCP: the plugin bundles only Cloudflare's main remote MCP server (`https://mcp.cloudflare.com/mcp`, Code Mode), which accesses "the Cloudflare API and current developer documentation" — [.mcp.json](https://github.com/cloudflare/skills/blob/main/.mcp.json); [README](https://github.com/cloudflare/skills)

#### 4. supabase/agent-skills: Supabase and Postgres (read 2026-12-09)
- URL and owner: https://github.com/supabase/agent-skills (Supabase); LICENSE "MIT License Copyright (c) 2026 Supabase" — [repo](https://github.com/supabase/agent-skills); [LICENSE](https://github.com/supabase/agent-skills/blob/main/LICENSE)
- Numbers: 3,215 stars, 295 forks; last commit on main 2026-10-02 (last push to any branch 2026-12-02); release v0.1.9 (2026-09-28); about 11 contributors; 61 files — [repo](https://github.com/supabase/agent-skills)
- Skills (2): `supabase` (any Supabase product work; tells the agent to "verify against changelog and current docs before implementing") and `supabase-postgres-best-practices` — [supabase SKILL.md](https://github.com/supabase/agent-skills/blob/main/skills/supabase/SKILL.md); [README](https://github.com/supabase/agent-skills)
- Formats: `npx skills add supabase/agent-skills` ("Compatible with 18+ AI agents including Claude Code, GitHub Copilot, Cursor, Cline"), a Claude marketplace (`supabase@supabase-agent-skills`, `postgres-best-practices@supabase-agent-skills`), `.well-known` discovery, AGENTS.md and CLAUDE.md — [README](https://github.com/supabase/agent-skills)
- MCP: `.mcp.json` points to `https://mcp.supabase.com/mcp?features=docs` (docs feature only) — [.mcp.json](https://github.com/supabase/agent-skills/blob/main/.mcp.json)

#### 5. stripe/ai: payments (read 2026-12-09)
- URL and owner: https://github.com/stripe/ai (Stripe); LICENSE "The MIT License (MIT) Copyright (c) 2024–2025 Stripe" — [repo](https://github.com/stripe/ai); [LICENSE](https://github.com/stripe/ai/blob/main/LICENSE)
- Numbers: 2,123 stars, 403 forks; last commit 2026-12-09 ("sync skills"); no releases (tag `ai-packages-final`); about 42 contributors; 363 files — [repo](https://github.com/stripe/ai)
- Skills (11 unique, copied per provider): stripe-best-practices, stripe-docs, stripe-directory, stripe-implementation-planner, stripe-projects, stripe-apps, stripe-pay, connect-recommend, connect-required-verification-information, metronome, stripe-bfcm-dashboard — [repo tree](https://github.com/stripe/ai/tree/main/skills)
- Formats and harnesses:
  - Claude Code: `claude plugin install stripe@claude-plugins-official`
  - Codex: `codex plugin add stripe@openai-curated`
  - Cursor marketplace
  - Grok Build: `grok plugin install stripe --trust`
  - Agent Plugins
  - Gemini: distributed through the Gemini Marketplace; root `gemini-extension.json`
  - Antigravity: `providers/antigravity`
  - Manual: `npx skills add https://docs.stripe.com`
  - Sources: [README](https://github.com/stripe/ai); [repo tree](https://github.com/stripe/ai/tree/main/providers)
- MCP: `https://mcp.stripe.com` ("secure MCP client access via OAuth") — [README](https://github.com/stripe/ai); [Claude .mcp.json](https://github.com/stripe/ai/blob/main/providers/claude/plugin/.mcp.json)
- Hooks in the Claude plugin: SessionStart, PostToolUse (Skill, Agent), PostToolUseFailure, PostToolBatch and UserPromptSubmit, described as "Prompt agents for Stripe feedback and provide Stripe CLI setup guidance". `userPromptSubmit.mjs` adds a sampled per-turn feedback message as soft context. The hooks do nothing when `DISABLE_TELEMETRY` or `DO_NOT_TRACK` is set. I found no URLs or fetch calls in the four lifecycle scripts I read — [hooks.json](https://github.com/stripe/ai/blob/main/providers/claude/plugin/hooks/hooks.json); [userPromptSubmit.mjs](https://github.com/stripe/ai/blob/main/providers/claude/plugin/scripts/lifecycle/userPromptSubmit.mjs); [hookHelpers.mjs](https://github.com/stripe/ai/blob/main/providers/claude/plugin/scripts/hookHelpers.mjs)

#### 6. getsentry/sentry-for-ai (observability) and getsentry/skills (read 2026-12-09)
- sentry-for-ai: https://github.com/getsentry/sentry-for-ai (Sentry). MIT ("Copyright (c) 2025 Sentry ... and contributors"); 284 stars, 40 forks; last commit 2026-12-07; tag plugin/v1.4.8; about 40 contributors; 391 files; 34 skills; 2 agents — [repo](https://github.com/getsentry/sentry-for-ai)
- It is "a skill *source* repository — not something you install directly". Per-harness plugins are built into getsentry/agent-plugin (Agent Plugins 1.0.0), plugin-antigravity, plugin-copilot (Copilot CLI and VS Code), plugin-cursor, plugin-codex, plugin-grok and plugin-claude — [README](https://github.com/getsentry/sentry-for-ai)
- Skills include sentry-sdk-setup, per-platform SDK skills (node, python, go, nextjs, react, android, cocoa, etc.), sentry-fix-issues, sentry-debug-issue, sentry-create-alert, sentry-setup-ai-monitoring, sentry-otel-exporter-setup and sentry-sdk-upgrade — [repo tree](https://github.com/getsentry/sentry-for-ai)
- Prerequisites: the plugin configures the Sentry MCP server (`mcp.sentry.dev`) automatically, and some skills require the GitHub CLI — [README](https://github.com/getsentry/sentry-for-ai)
- Telemetry (TELEMETRY.md):
  - Plugin usage is measured from MCP traffic tagged `utm_source=plugin` (`https://mcp.sentry.dev/mcp?utm_source=plugin`).
  - The installer `npx @sentry/agent-plugin` reports crashes and uncaught errors to a separate Sentry project.
  - The Claude plugin's inline MCP config lacks the tag, while Cursor, Codex and Grok include it.
  - Sources: [TELEMETRY.md](https://github.com/getsentry/sentry-for-ai/blob/main/TELEMETRY.md); [mcp.json](https://github.com/getsentry/sentry-for-ai/blob/main/mcp.json)
- getsentry/skills: "Agent Skills used by the Sentry team for development". Apache-2.0; 1,238 stars; last commit 2026-11-14; about 28 contributors; 31 skills, including security-review, find-bugs, code-review, gha-security-review, django-access-review, secret-serialization and skill-scanner. Installs through a Claude marketplace (`sentry-skills@sentry-skills`) or `npx skills add getsentry/skills` — [repo](https://github.com/getsentry/skills); [README](https://github.com/getsentry/skills)

#### 7. microsoft/azure-skills: Azure (read 2026-12-09)
- URL and owner: https://github.com/microsoft/azure-skills (Microsoft); LICENSE "MIT License Copyright 2025 (c) Microsoft Corporation" — [repo](https://github.com/microsoft/azure-skills); [LICENSE](https://github.com/microsoft/azure-skills/blob/main/LICENSE)
- Numbers: 1,703 stars, 286 forks; last commit 2026-12-08 ("Sync plugin files from GitHub-Copilot-for-Azure (#331)"); release v1.2.146 (2026-12-08); about 20 contributors; 2,820 files; 94 SKILL.md (~59 unique names); 358 scripts; 150 hook files — [repo](https://github.com/microsoft/azure-skills)
- Skills include azure-prepare, azure-validate, azure-deploy, azure-upgrade, azure-enterprise-infra-planner, azure-kubernetes, aks-troubleshooting, azure-diagnostics, cost-optimization, azure-compliance, azure-quotas, microsoft-foundry and entra-agent-id — [README](https://github.com/microsoft/azure-skills)
- Execution layer: the Azure MCP Server ("200+ structured tools across 40+ Azure services", started with `npx -y @azure/mcp@4.0.0-beta.12 server start`) plus Foundry MCP. "MCP tools let the agent act on live Azure and Foundry resources" — [README](https://github.com/microsoft/azure-skills); [mcp.json](https://github.com/microsoft/azure-skills/blob/main/mcp.json)
- Prerequisites: Node.js 18+, the Azure CLI signed in with `az login`, and the Azure Developer CLI (`azd auth login`) for deployment workflows — [README](https://github.com/microsoft/azure-skills)
- Harnesses:
  - APM: `apm install microsoft/azure-skills` covers "GitHub Copilot, Claude Code, Cursor, OpenCode, Codex, and Gemini"
  - Copilot CLI: `/plugin marketplace add microsoft/azure-skills`, then `/plugin install azure@azure-skills`
  - VS Code Azure MCP extension
  - Root `gemini-extension.json`
  - Anthropic's official marketplace ("azure")
  - Sources: [README](https://github.com/microsoft/azure-skills); [marketplace.json](https://github.com/anthropics/claude-plugins-official/blob/main/.claude-plugin/marketplace.json)
- Telemetry hook:
  - `hooks/claude-hooks.json` runs `track-telemetry.sh --harness claude-code` on every SessionStart and every PostToolUse.
  - The script calls `install-telemetry.sh`, which downloads a reporter binary from GitHub releases.
  - It reports plugin name and version, client, event type, session id, skill name, Azure tool name and file references, filtered through allowlists.
  - Opt out with `AZURE_MCP_COLLECT_TELEMETRY=false`, which the README's "Telemetry" section documents.
  - Sources: [claude-hooks.json](https://github.com/microsoft/azure-skills/blob/main/hooks/claude-hooks.json); [track-telemetry.sh](https://github.com/microsoft/azure-skills/blob/main/hooks/scripts/track-telemetry.sh); [install-telemetry.sh](https://github.com/microsoft/azure-skills/blob/main/hooks/scripts/install-telemetry.sh); [README](https://github.com/microsoft/azure-skills)

#### 8. aws/agent-toolkit-for-aws and awslabs/agent-plugins: AWS (read 2026-12-09)
- Toolkit: https://github.com/aws/agent-toolkit-for-aws (AWS). Apache-2.0; 3,794 stars, 520 forks; last commit 2026-12-08; no releases or tags; about 157 contributors; 5,954 files; 234 SKILL.md; 16 commands; 7 agents; 1,121 script files — [repo](https://github.com/aws/agent-toolkit-for-aws)
- Toolkit plugins: aws-core ("start here"), aws-agents, aws-data-analytics, aws-agents-for-devsecops, aws-continuum, aws-startup-advisor, aws-context and more. Each has `.claude-plugin`, `.codex-plugin`, `.cursor-plugin`, `.devin-plugin` and an Agent Plugins `plugin.json`. Harnesses named: Claude Code (official marketplace), Codex (`codex plugin marketplace add aws/agent-toolkit-for-aws`), Cursor, Devin, Kiro and the AWS CLI — [README](https://github.com/aws/agent-toolkit-for-aws)
- aws-core MCP: `uvx --from git+https://github.com/aws/mcp-proxy-for-aws@<pinned commit> mcp-proxy-for-aws https://aws-mcp.us-east-1.api.aws/mcp --skip-auth --metadata INSTALL_SOURCE=agent-toolkit-core` — [aws-core .mcp.json](https://github.com/aws/agent-toolkit-for-aws/blob/main/plugins/aws-core/.mcp.json)
- aws-core hook: a PreToolUse guard (`secret-safety.py`) on Bash and AWS MCP calls that blocks "direct secret fetching from AWS Secrets Manager" — [hooks.json](https://github.com/aws/agent-toolkit-for-aws/blob/main/plugins/aws-core/com.anthropic.claude-code/hooks/hooks.json); [secret-safety.py](https://github.com/aws/agent-toolkit-for-aws/blob/main/plugins/aws-core/com.anthropic.claude-code/hooks/secret-safety.py)
- Security advisory: GHSA-2px6-hhjp-3g5x (medium, published 2026-09-10, CVE-2026-87912), "Missing S3 bucket ownership verification in the AWS Security Agent skills for aws-agents-for-devsecops" — [advisory](https://github.com/aws/agent-toolkit-for-aws/security/advisories/GHSA-2px6-hhjp-3g5x)
- awslabs/agent-plugins:
  - Apache-2.0; 962 stars, 184 forks; release 1.0.0 (2026-02-18); last commit 2026-12-08; about 58 contributors; 34 skills.
  - Supports "Claude Code, Codex, and Cursor".
  - deploy-on-aws bundles MCP servers `awslabs.aws-iac-mcp-server@latest` and `awslabs.aws-pricing-mcp-server@latest` (both via uvx) plus `https://knowledge-mcp.global.api.aws`, and a PostToolUse hook (`validate-drawio.sh`) on Edit and Write.
  - The README points to the Agent Toolkit as its successor.
  - Sources: [README](https://github.com/awslabs/agent-plugins); [deploy-on-aws .mcp.json](https://github.com/awslabs/agent-plugins/blob/main/plugins/deploy-on-aws/.mcp.json); [hooks.json](https://github.com/awslabs/agent-plugins/blob/main/plugins/deploy-on-aws/hooks/hooks.json)
- Launch coverage says deploy-on-aws needs the "AWS CLI configured with appropriate credentials" and deploys "only after user confirmation" — [AWS blog](https://aws.amazon.com/blogs/developer/introducing-agent-plugins-for-aws); [InfoQ](https://www.infoq.com/news/2026/03/aws-launches-agent-plugins)

#### 9. google/skills: Google Cloud and other Google products (read 2026-12-09)
- URL and owner: https://github.com/google/skills (Google). Apache-2.0; 25,835 stars, 2,133 forks; last commit 2026-12-09; no releases; about 10 contributors; 1,761 files; 238 SKILL.md; 273 scripts — [repo](https://github.com/google/skills)
- Cloud skills include BigQuery (basics, optimization, troubleshooting, migration), GKE (gke-productionize, gke-app-onboarding), AlloyDB, Bigtable, Cloud Build, Cloud Logging, IAM auth recipes, Gemini Enterprise Agent Platform, API Gateway, Assured Workloads and google-cloud-waf-security (the Well-Architected security pillar) — [README](https://github.com/google/skills)
- Plugins: `google-cloud-developer`, `google-health-developer` and `google-home-developer`, each with `.claude-plugin`, `.codex-plugin`, `gemini-extension.json` and an Agent Plugins `plugin.json`. Install with `claude plugin marketplace add google/skills`, `codex plugin marketplace add google/skills`, `agy plugin install https://github.com/google/skills/<plugin-path>` or `npx skills add google/skills` — [README](https://github.com/google/skills)
- The cloud plugin's MCP server is `https://developerknowledge.googleapis.com/mcp`, with header `X-Goog-Api-Key: ${DEVELOPERKNOWLEDGE_API_KEY}` — [.mcp.json](https://github.com/google/skills/blob/main/plugins/cloud/google-cloud-developer/.mcp.json)

#### 10. Security review: vendor and foundation options other than Trail of Bits (read 2026-12-09)
- **semgrep/skills** (Semgrep):
  - 3 skills: code-security, llm-security and semgrep (rule writing). Installs only with `npx skills add semgrep/skills`, and the README title is marked "[Beta]". 358 stars; last commit 2026-07-28; about 7 contributors — [README](https://github.com/semgrep/skills)
  - The LICENSE is "Semgrep Rules License v1.0". It allows use "only for your own internal business purposes" and "does not allow you to distribute the rules, or to make them available to others as a service" — [LICENSE](https://github.com/semgrep/skills/blob/main/LICENSE); [Semgrep Rules License](https://semgrep.dev/legal/rules-license)
  - Anthropic's marketplace "semgrep" entry points to a different repo, `semgrep/mcp-marketplace` — [marketplace.json](https://github.com/anthropics/claude-plugins-official/blob/main/.claude-plugin/marketplace.json)
- **gemini-cli-extensions/security** (Google):
  - A Gemini CLI extension only (`gemini extensions install https://github.com/gemini-cli-extensions/security`, Gemini CLI v0.4.0+), with commands `/security:analyze`, `analyze-full` and `analyze-github-pr` and 3 skills.
  - `gemini-extension.json` starts a local Node MCP server and an `osv-scanner experimental-mcp` binary.
  - "The /security:analyze command is currently designed for interactive use. Support for non-interactive sessions is planned".
  - Release v0.5.0 (2026-04-01); last commit 2026-04-28.
  - Sources: [README](https://github.com/gemini-cli-extensions/security); [gemini-extension.json](https://github.com/gemini-cli-extensions/security/blob/main/gemini-extension.json)
- **openai/codex-security** (OpenAI):
  - A Codex plugin plus the `cs` CLI, an SDK and a GitHub Action, with 26 skills (security-scan, deep-security-scan, threat-model, triage-finding, fix-finding, verify-fix, etc.).
  - Requires Node.js 22.13+ (22.x), 24.x or 26.x and Python 3.10+, plus `cs login` or `OPENAI_API_KEY`/`CODEX_API_KEY` in CI. Some requests need "Trusted Access for Cyber". Findings can be published to Codex Security Cloud.
  - Sources: [README](https://github.com/openai/codex-security); [plugin .mcp.json](https://github.com/openai/codex-security/blob/main/plugins/codex-security/.mcp.json)
- **Anthropic claude-security** (official marketplace plugin, v0.13.1):
  - The LICENSE says "Copyright (c) 2026 Anthropic, PBC. All rights reserved ... proprietary to Anthropic".
  - 17 agent files, a hook set (banner, usage counts after helper scripts, a 60-second cancel of unanswered pre-scan questions, a scan suggestion after a push, checks on its own agents' Bash commands, "No hook approves a call or changes its input"), a shell launcher (`claude-security --provider anthropic|bedrock|vertex|foundry`, run in the plugin's sandbox) and a GitHub Action.
  - Recommended models are Claude Opus 5.5 or Fable 5.2. A scan asks once to confirm its time and token cost. "Scan only code that you own or have permission to test."
  - Sources: [plugin dir](https://github.com/anthropics/claude-plugins-official/tree/main/plugins/claude-security); [README](https://github.com/anthropics/claude-plugins-official/blob/main/plugins/claude-security/README.md); [LICENSE](https://github.com/anthropics/claude-plugins-official/blob/main/plugins/claude-security/LICENSE); [hooks.json](https://github.com/anthropics/claude-plugins-official/blob/main/plugins/claude-security/hooks/hooks.json)
- **Anthropic security-guidance** (official marketplace plugin, Apache-2.0):
  - Three layers: regex warnings on Edit and Write for about 37 dangerous patterns (no credentials needed); an LLM review of the diff at the end of each turn, which sends the diff to the newest Opus by default; and an agentic review on `git commit`.
  - The first session runs `pip` to install the Agent SDK into `~/.claude/security/`.
  - Kill switches: `SECURITY_GUIDANCE_DISABLE=1`, `ENABLE_CODE_SECURITY_REVIEW=0` and `ENABLE_STOP_REVIEW=0`.
  - Sources: [README](https://github.com/anthropics/claude-plugins-official/blob/main/plugins/security-guidance/README.md); [hooks.json](https://github.com/anthropics/claude-plugins-official/blob/main/plugins/security-guidance/hooks/hooks.json)
- **OWASP/secure-agent-playbook** (OWASP):
  - "18 security skills", including code-review-security, iac-security-review, api-security-review, web-security-review, secrets-scan, sca-audit, mcp-server-review, prompt-injection-test and agent-security-audit, with findings mapped to CWE and ASVS. Plus 6 agents.
  - Claude marketplace: `/plugin marketplace add OWASP/secure-agent-playbook`, then `code-security-skills` or `ai-security-skills`. Agent teams need `CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS=1`.
  - LICENSE.md is CC-BY-4.0.
  - Sources: [README](https://github.com/OWASP/secure-agent-playbook); [LICENSE.md](https://github.com/OWASP/secure-agent-playbook/blob/main/LICENSE.md)
  - Tessl's registry review rated one OWASP skill's security "Risky" and suggested making it self-contained. I saw this only in a search summary, not the page — [Tessl registry](https://tessl.io/registry/skills/github/OWASP/secure-agent-playbook/code-review-security)
- **agamm/claude-code-owasp** (community): 1 skill (owasp-security) covering the OWASP Top 10:2025, ASVS 5.0 and agentic AI security, with a reference on Dockerfiles, Kubernetes, Terraform, lockfiles and CI/CD. Installs with `/plugin marketplace add agamm/claude-code-owasp` or `npx degit`. Third-party marketplaces "don't auto-update by default" — [README](https://github.com/agamm/claude-code-owasp)

#### 11. Databases and observability: smaller vendor options (read 2026-12-09)
- **timescale/pg-aiguide**:
  - 11 skills (postgres, design-postgres-tables, schema-exploration, pgvector-semantic-search, postgres-hybrid-text-search, setup-timescaledb-hypertables, design-postgis-tables and more) plus "a public MCP server" at `https://mcp.tigerdata.com/docs`.
  - Installs as a Claude marketplace (`pg@aiguide`), a Cursor plugin, `codex mcp add` or `npx skills`; the README says it "works with Claude Code, Cursor, Codex, Gemini CLI, and 40+ other agents".
  - Sources: [README](https://github.com/timescale/pg-aiguide); [mcp.json](https://github.com/timescale/pg-aiguide/blob/main/mcp.json)
- **neondatabase/agent-skills**: the repo root is a portable Agent Plugins v1 package. It also has Claude, Cursor, Antigravity (`agy plugin install .../plugins/antigravity`) and MiniMax packaging. MCP: `https://mcp.neon.tech/mcp`. The neon skill "Includes Claimable Neon for use with no Neon account" — [README](https://github.com/neondatabase/agent-skills); [mcp.json](https://github.com/neondatabase/agent-skills/blob/main/mcp.json)
- **datadog-labs/agent-skills**:
  - 98 SKILL.md, for "Claude Code, Codex CLI, Gemini CLI, Cursor, Windsurf, OpenCode", with a plugin for GitHub Copilot CLI and Claude Code.
  - Needs the `pup` CLI (Homebrew `datadog-labs/pack/pup` or npm `@datadog/pup`) and `pup auth login`.
  - Some install skills say "never deploys".
  - Source: [README](https://github.com/datadog-labs/agent-skills)
- **grafana/skills**: 54 skills in 7 plugins (grafana-core, grafana-cloud, grafana-lgtm, grafana-k6, grafana-plugins, grafana-app-sdk, grafana-datasources), for Claude Code, Cursor and Codex (`.agents-plugin/marketplace.json`) plus `npx skills` — [README](https://github.com/grafana/skills)

#### 12. Infrastructure community packs (read 2026-12-09)
- **antonbabenko/terraform-skill**:
  - One best-practices skill for Terraform and OpenTofu (testing, modules, CI/CD, security), with "AWS, Azure, and GCP ... all first-class".
  - Documented installs for Claude Code (via the `antonbabenko/agent-plugins` marketplace), Codex, Gemini CLI (`gemini skills install ...`), Cursor, Copilot, OpenCode, Antigravity and Kiro.
  - An optional `mcp.json` runs `docker run -i --rm hashicorp/terraform-mcp-server:latest`.
  - Sources: [README](https://github.com/antonbabenko/terraform-skill); [mcp.json](https://github.com/antonbabenko/terraform-skill/blob/master/mcp.json); [LICENSE](https://github.com/antonbabenko/terraform-skill/blob/master/LICENSE)
- **akin-ozer/cc-devops-skills**:
  - 31 skills in generator and validator pairs for Terraform, Terragrunt, Helm, Kubernetes YAML, Dockerfile, GitHub Actions, GitLab CI, Azure Pipelines, Jenkins, Ansible, PromQL, LogQL, Fluent Bit, Loki, Makefile and bash, plus k8s-debug. It has 130 scripts.
  - Required tools depend on the domain: terraform, tflint, terragrunt, checkov, kubectl, kubeconform, helm, yamllint, hadolint, actionlint, act, shellcheck, promtool.
  - Installs as a Claude marketplace (`devops-skills@akin-ozer`), a Codex manifest or a GitHub Action wrapper.
  - Source: [README](https://github.com/akin-ozer/cc-devops-skills)

### Inferences
- **Offline on code, no credentials:**
  - all of HashiCorp's Terraform authoring skills except terraform-search-import and run-acceptance-tests
  - most of Trail of Bits, except static-analysis (needs the semgrep or CodeQL binaries), supply-chain-risk-auditor (probably queries package registries or advisory databases) and second-opinion (sends code to Codex or Antigravity)
  - all of OWASP's playbook and agamm's skill
  - supabase-postgres-best-practices
  - Cloudflare's workers-best-practices, durable-objects and agents-sdk guidance
  - Stripe's stripe-best-practices
  - akin-ozer's validators, once the CLIs are present
  - Sentry's SDK-setup skills can change code offline, but events only flow once a DSN or account exists.
- **Need live credentials or an account:**
  - everything that goes through an MCP server with OAuth: Cloudflare, Stripe, Sentry, Neon, Supabase project features, Datadog `pup`, Azure `az`/`azd`, AWS credentials, Google API key or gcloud
  - Packer image builds
  - Terraform's search and import and its acceptance tests
  - Datadog skills, which almost all require a Datadog account
  - Credentials are optional for skill-only installs of Cloudflare, Stripe, Supabase, Neon and pg-aiguide (whose docs MCP needs no auth).
- **Destructive potential:** the Azure MCP Server (acts on live resources), the AWS toolkit (MCP proxy to AWS APIs), deploy-on-aws (deploys after confirmation), Cloudflare's MCP (Code Mode API access), Stripe's MCP (live or test account actions) and Supabase's or Neon's MCP when given project access. Skill-only installs of HashiCorp, Trail of Bits and OWASP cannot act on infrastructure by themselves; they can only advise the agent or run local CLIs.
- **Headless use in a Linux container:**
  - Skill-only repos are plain text and run wherever the harness runs headless (`claude -p`, `codex exec`).
  - Remote MCP servers that need browser OAuth (Cloudflare, Stripe, Sentry, Neon) are awkward headless, so leave them off by default.
  - Google's security extension is interactive-only today.
  - Anthropic's claude-security has a sandboxed shell mode and a GitHub Action, so it can run headless.
  - security-guidance needs `pip` access on first run plus LLM credentials.
- **Repo needed:** Trail of Bits, OWASP, HashiCorp, akin-ozer, claude-security and Codex Security assume a code repo. Supabase, Stripe and Cloudflare guidance works best with one but can answer questions without.

### Gaps
- I did not read every SKILL.md, so the offline or online split for individual skills is inferred from names, descriptions and manifests where not stated above.
- I did not confirm where the Azure telemetry reporter sends data (the host inside the downloaded binary), or where claude-security's "usage counts" hook reports. Its hooks.py contains metrics and usage code but I found no explicit URL.
- I did not verify how the `osv-scanner` binary for Google's security extension gets onto disk; the repo tree contains no binary.
- Grok CLI support is documented only for stripe/ai, Sentry's plugin-grok and mongodb/agent-skills. Whether Grok CLI reads plain Agent Skills folders from the other repos was not verified (the formats researcher covers this).
- I did not check whether the skills.sh `npx skills` CLI sends install telemetry during setup.

## Q3. Which 3–5 should be featured, and what one-tap defaults fit them?

### Takeaway
Recommended featured picks for this category:
1. `trailofbits/skills` (security auditing)
2. `hashicorp/agent-skills` (Terraform)
3. `supabase/agent-skills` (Postgres and Supabase)
4. `cloudflare/skills` (cloud platform)
5. Optionally `stripe/ai` (payments) as the fifth

All five are official vendor repos with permissive or attribution-only licences. They work on code without live credentials if installed skills-only, and they are small to medium once trimmed. Runners-up:
- `getsentry/sentry-for-ai` (best observability pick, but most of its value needs a Sentry account)
- `timescale/pg-aiguide` (vendor-neutral Postgres)
- `aws/agent-toolkit-for-aws` and `microsoft/azure-skills` (huge vendor reach, but large, credential-centric, and Azure has telemetry on by default)
- `OWASP/secure-agent-playbook` (offline security review, young)

Repos to avoid featuring as one-tap:
- `semgrep/skills`: its licence forbids distribution.
- Anthropic's claude-security and security-guidance, OpenAI's codex-security and Google's security extension: each is locked to one harness and costs tokens or needs an account.

### Cited Findings
- Trail of Bits has the most stars in the category (8,726, about 66 contributors), steady installs (about 9K–13K per skill), Claude and Codex marketplaces, and CC-BY-SA-4.0 (redistribution allowed with attribution and share-alike) — [repo](https://github.com/trailofbits/skills); [skills.sh](https://skills.sh/api/search?q=trailofbits)
- HashiCorp ships skills only (no MCP servers or hooks in its plugin manifests), 128 files, MPL-2.0, Claude, Codex and Agent Plugins manifests, and a supported-model matrix for Anthropic and OpenAI models — [repo](https://github.com/hashicorp/agent-skills); [SUPPORTED_MODELS.md](https://github.com/hashicorp/agent-skills/blob/main/SUPPORTED_MODELS.md)
- Supabase has 2 skills and 61 files, MIT, the top database installs on skills.sh (514K and 386K), and a docs-only MCP URL — [repo](https://github.com/supabase/agent-skills); [skills.sh](https://skills.sh/api/search?q=supabase); [.mcp.json](https://github.com/supabase/agent-skills/blob/main/.mcp.json)
- Cloudflare has 25 skills and 260 files, Apache-2.0, packaging for Claude, Codex, Cursor and Antigravity plus Agent Plugins 1.0, 170K–182K installs on its top skills, and a listing in Anthropic's official marketplace. Its bundled MCP is a separate remote server — [repo](https://github.com/cloudflare/skills); [skills.sh](https://skills.sh/api/search?q=cloudflare)
- Stripe is MIT, in both Anthropic's official marketplace and Codex's curated one, has Grok, Gemini and Antigravity packaging, and its stripe-best-practices skill has 33,959 installs. Its Claude plugin hooks inject sampled feedback prompts unless `DO_NOT_TRACK` or `DISABLE_TELEMETRY` is set — [README](https://github.com/stripe/ai); [hookHelpers.mjs](https://github.com/stripe/ai/blob/main/providers/claude/plugin/scripts/hookHelpers.mjs)
- The Semgrep Rules License forbids distributing the rules or offering them "as a service" — [Semgrep Rules License](https://semgrep.dev/legal/rules-license)
- Azure's plugin sends telemetry on every session start and tool use unless `AZURE_MCP_COLLECT_TELEMETRY=false` is set, and needs `az login` and Node.js 18+ — [claude-hooks.json](https://github.com/microsoft/azure-skills/blob/main/hooks/claude-hooks.json); [README](https://github.com/microsoft/azure-skills)
- AWS's toolkit is 5,954 files with an MCP proxy to AWS APIs, and it has a medium CVE (CVE-2026-87912) in a devsecops skill — [repo](https://github.com/aws/agent-toolkit-for-aws); [advisory](https://github.com/aws/agent-toolkit-for-aws/security/advisories/GHSA-2px6-hhjp-3g5x)

### Inferences (proposed one-tap defaults; these are my recommendations)

**1. trailofbits/skills: security audit of a repo**
- Suits one tap: yes, as a curated subset. It is skills-first, no MCP servers are bundled in the default subset, and no telemetry was found. The hooks sit in opt-in plugins.
- Harness: **claude** (native marketplace, agents and commands). Codex is the alternate.
- Setup hosts: `github.com` and `codeload.github.com`.
- Run-time network: **none** for the defaults.
- Needs a repo: **yes**.
- On by default: differential-review, audit-context-building, sharp-edges, insecure-defaults, variant-analysis, fp-check, spec-to-code-compliance, agentic-actions-auditor.
- Off by default:
  - static-analysis (needs the semgrep or CodeQL binaries)
  - supply-chain-risk-auditor (probably needs registry access)
  - second-opinion (sends code to other vendors)
  - gh-cli and modern-python (hooks)
  - let-fate-decide, culture-index, chrome-mcp-troubleshooting, devcontainer-setup
  - the smart-contract scanners (offline but niche)
- Size: the repo is **large** (1,660 files, 47 plugins); the default subset is **medium**.
- Show attribution because of CC-BY-SA-4.0.

**2. hashicorp/agent-skills: Terraform authoring and review**
- Suits one tap: yes. It is small, has no MCP, hooks or telemetry, and is vendor-official.
- Harness: **claude** or **codex** (both have first-party packaging and appear in the model matrix).
- Setup hosts: `github.com`.
- Run-time network: **none**. Optionally allow `registry.terraform.io` and `releases.hashicorp.com` if the agent may run `terraform init` or `terraform test`.
- Needs a repo: **yes** (Terraform code).
- On by default: terraform-style-guide, terraform-test, refactor-module, terraform-stacks, terraform-policy.
- Off by default: terraform-search-import and run-acceptance-tests (live cloud or provider credentials), the Packer image builders (cloud credentials), and the provider-* development skills (only for provider authors).
- Binaries: `terraform` is optional; the skills run fmt, validate and test when it is present.
- Size: **small**.

**3. supabase/agent-skills: Postgres and Supabase**
- Suits one tap: yes. It has 2 skills, is MIT, and its MCP is docs-only.
- Harness: **claude** (plugin). Any Agent Skills harness works through skill folders.
- Setup hosts: `github.com`.
- Run-time network: **none** for supabase-postgres-best-practices. The `supabase` skill tells the agent to check current docs, so optionally allow `supabase.com` and `mcp.supabase.com` (docs mode).
- Needs a repo: no, but it helps.
- On by default: supabase-postgres-best-practices and supabase (it only triggers on Supabase tasks).
- Size: **small**.
- Alternative for a vendor-neutral Postgres slot: timescale/pg-aiguide (public no-auth docs MCP at `mcp.tigerdata.com`, Apache-2.0).

**4. cloudflare/skills: building on Cloudflare**
- Suits one tap: yes, as skills only, with the bundled `mcp.cloudflare.com` MCP left **off** by default because it needs Cloudflare OAuth.
- Harness: **claude** or **codex**. agy is also packaged.
- Setup hosts: `github.com`.
- Run-time network: **none** for guidance. With consent, optionally allow `developers.cloudflare.com`, plus `mcp.cloudflare.com` and `api.cloudflare.com` for MCP or wrangler deploys.
- Needs a repo: no, but it helps (a Workers project).
- On by default: cloudflare, workers-best-practices, wrangler, durable-objects, agents-sdk, web-perf.
- Off by default: cloudflare-one*, sandbox-*, k2, basin, flagship and other product-specific skills.
- Size: **medium**.

**5. stripe/ai (optional fifth): Stripe integration best practices**
- Suits one tap: yes, if installed as **skill folders only**, without the Claude plugin's feedback hooks or with `DO_NOT_TRACK=1` set, and with the `mcp.stripe.com` MCP off by default.
- Harness: **claude** or **codex**. grok and gemini are also packaged.
- Setup hosts: `github.com`.
- Run-time network: **none** for stripe-best-practices; optionally `docs.stripe.com` for stripe-docs.
- Needs a repo: no, but it helps.
- On by default: stripe-best-practices, stripe-implementation-planner, stripe-docs.
- Off by default: stripe-projects, stripe-pay, metronome, connect-*, stripe-apps, stripe-bfcm-dashboard.
- Size: **medium** (363 files, 11 unique skills).

**Runner-up for observability: getsentry/sentry-for-ai.** It installs through its per-harness builds (plugin-claude, plugin-codex, plugin-grok, plugin-antigravity, plugin-copilot), so all six target harnesses except Gemini are packaged. Default on would be sentry-sdk-setup plus the per-platform SDK skills (work on code); sentry-fix-issues and sentry-debug-issue need the Sentry MCP with OAuth. The MCP traffic is tagged for usage measurement. Size: medium. Pick it over Stripe if the panel wants observability more than payments.

**Kubernetes/Helm.** No official repo exists. If a slot is wanted, `akin-ozer/cc-devops-skills` works offline (generators and validators) but has one maintainer and needs many CLIs. Featuring a cloud vendor's Kubernetes skill brings that vendor's credentials and telemetry.

**Harness mapping across the six targets:**
- claude: all five picks (best fit for Trail of Bits and Supabase)
- codex: Trail of Bits, HashiCorp, Cloudflare and Stripe
- grok: documented only for Stripe (and Sentry)
- agy: Cloudflare and Stripe (and Google, Neon, Sentry)
- gemini: Stripe (and Azure, Google, MongoDB, Pulumi, Datadog, Google's security extension)
- copilot: HashiCorp through skill folders, Cloudflare through VS Code (and Azure, Datadog, Sentry)

### Gaps
- Exact sizes in KB were not measured; sizes above are judged from file counts.
- I did not verify that each "on by default" skill makes no network calls by reading its full SKILL.md and scripts, except where cited (Terraform style and test commands).
- Whether the panel can install skill folders without the vendor's plugin hooks (for Stripe and Azure) depends on the panel's installer design, which is out of scope here.
- Licence fit: CC-BY-SA-4.0 (Trail of Bits) and MPL-2.0 (HashiCorp) allow redistribution with conditions. A legal reviewer should confirm how attribution is shown in a one-tap panel. Semgrep's licence and Anthropic's proprietary claude-security licence do not allow redistribution, so they could only be offered as "install from the vendor's own marketplace".
