# Google AI Pro/Ultra and Antigravity: how another program can use a person's plan (technical)

Researched 2026-12-10. Technical paths only; Google's terms are covered in a separate note.
Labels: **[Official]** = shipped or documented by Google for anyone; **[Pilot, allowlisted]** = Google program open only to apps Google lists; **[Unofficial]** = community work, not sanctioned by Google.
Local copies of every page and file quoted here were kept with the research, outside the repository; Gemini CLI's source was read at `35ffa2f5` (2026-12-09, version `0.75.0-nightly.20261208`).

## 0. Bottom line

1. **Gemini CLI "Login with Google" no longer reaches consumer plans.** Since 2026-06-18, Gemini CLI and the Code Assist IDE extensions stopped serving free individuals, Google AI Pro and Google AI Ultra; those accounts moved to Antigravity. Gemini CLI now serves Code Assist Standard/Enterprise licences and API keys only. The OAuth and backend details below are still accurate as code, but they are not a route to a person's Pro/Ultra plan.
2. **The supported way for another program to use any Pro/Ultra (or free) plan is to run Google's unmodified Antigravity CLI (`agy`) on the person's machine and drive it**, either over the Agent Client Protocol (`agy acp`, JSON-RPC over stdio, since v1.5.0, 2026-11-04) or headless (`agy -p`, `--output-format stream-json`, `--input-format stream-json`). Google's FAQ names both as permitted. You get whole agent turns in Google's harness, model choice from the account's list (Gemini 4 Neon/Carbon/Hydrogen, Orchestrator, Claude Sonnet/Opus 5.5 on paid plans), streaming, and the plan's Antigravity quota (five-hour windows plus a weekly cap). You do not get raw model calls; Google forbids using the harness as a model proxy for an outside agent loop.
3. **Raw model calls billed to a consumer plan exist only as a pilot**: "Use your Google AI Ultra plan in eligible coding agents" (Google's guide is `ai.dev/connect`; apps call it "Connect with Gemini"). Ultra only, seven listed apps, through 2027-01-09, separate monthly allowance, OAuth scope `generative-language.peruserquota`, Interactions API method `interactions:createPerUserQuota`, device-bound (DPoP) tokens that must be renewed every 7 days. There is no public way to get an app allowlisted, and requests fall under the Gemini API **Unpaid** Services data terms (Google may log and train on prompts).
4. **No other official API bills a consumer subscription.** Pro/Ultra include monthly Google Cloud credits ($10 Pro; $40 or $100 Ultra) that can be applied to the person's own paid Gemini API key, which is still API-key billing. Jules (plan-billed async agent with an API) wound down: read-only since 2026-11-11, gone 2026-12-31.

## 1. Timeline (2026)

| Date | Event | Source |
| --- | --- | --- |
| 2026-02-27 | Gemini CLI docs add: using Gemini CLI OAuth from third-party software to reach Code Assist violates terms; use an API key instead | gemini-cli PR #20488 (commit `83a3851dfd`), `docs/resources/tos-privacy.md`, `docs/resources/faq.md` |
| Feb 2026 | Wave of Antigravity suspensions of accounts used through OpenClaw and other OAuth-reusing tools (press and forum reports) | The Register 2026-02-23; VentureBeat; discuss.ai.google.dev threads |
| 2026-05-19 | Antigravity 2.0 and Antigravity CLI for everyone; new $100 Ultra (5x Pro limits in Gemini app and Antigravity), $200 Ultra (20x Pro); transition post announces Gemini CLI consumer cutoff | Google blog 2026-05-19; Google Developers Blog 2026-05-19 |
| 2026-06-18 | Gemini CLI and Code Assist IDE extensions stop serving Google AI Pro/Ultra and free individuals | Developers Blog post; gemini-cli `README.md` (banner since 2026-10-28) |
| 2026-10-29 | Jules turndown: read-only after 2026-11-11, ends 2026-12-31 | jules.google/docs/changelog |
| 2026-11-04 | `agy` v1.5.0 adds `agy acp` (ACP server) | Antigravity changelog |
| 2026-11-05 | `agy` v1.5.1: every model on the account offered to every ACP client (before: non-Gemini models only to listed editors) | Antigravity changelog |
| 2026-11-23 | Antigravity App v2.35.0: "Conversation Management API" for agents/scripts to manage local conversations | Antigravity changelog |
| ~2026-12-09 | Google opens the 30-day Ultra pilot for seven third-party coding agents (through 2027-01-09) | aistudio.google.com/docs/google-ai-plan-in-other-apps; AlphaSignal 2026-12-09 |

## 2. Gemini CLI "Login with Google" (question 1) [Official, but consumer plans cut off]

### 2.1 Status
- `README.md` (edited 2026-10-28, PR #29995): "Free individual access and Google AI Pro / Ultra (Google One) moved to Antigravity CLI on June 18, 2026"; Gemini CLI is "designed for Gemini Code Assist Standard / Enterprise licenses and Code Assist for GitHub"; "Not optimized for Gemini 4+".
- Developers Blog, 2026-05-19 (Lyalin, Mullen): "On June 18, 2026, Gemini CLI and Gemini Code Assist IDE extensions will stop serving requests for Google AI Pro and Ultra"; enterprise access unchanged; "Gemini CLI will remain accessible via paid Gemini and Gemini Enterprise Agent Platform API keys."
- Some repo docs are stale: `docs/resources/quota-and-pricing.md` (last edited 2026-03-26) still lists AI Pro 1,500 and AI Ultra 2,000 requests/day. The live Code Assist quotas page (docs.cloud.google.com/gemini/docs/quotas, fetched 2026-12-10) lists only Standard (1,500/user/day) and Enterprise (2,000/user/day).

### 2.2 OAuth flow (`packages/core/src/code_assist/oauth2.ts`)
- **Client**: Google OAuth "installed application" client `681255809395-oo8ft2oprdrnp9e3aqf6av3hmdib135j.apps.googleusercontent.com` (L76); its non-confidential client secret is embedded in source (L78-86, comment cites Google's installed-app guidance).
- **Scopes** (L88-92): `https://www.googleapis.com/auth/cloud-platform`, `.../userinfo.email`, `.../userinfo.profile`.
- **Browser flow** (`authWithWeb`, L535+): loopback redirect `http://127.0.0.1:<free port>/oauth2callback` (`OAUTH_CALLBACK_PORT`, `OAUTH_CALLBACK_HOST` override), random 32-byte `state`, `access_type=offline`, no PKCE in this path; code exchanged via `google-auth-library`; success page `developers.google.com/gemini-code-assist/auth_success_gemini`; 5-minute timeout (L366). A consent prompt precedes it, skipped in ACP mode (L316-321).
- **No-browser flow** (`authWithUserCode`, L441+; `NO_BROWSER=true`, interactive only): PKCE S256 + `state`, redirect `https://codeassist.google.com/authcode`, user pastes the code. Non-interactive runs without cached credentials fail with "Manual authorization is required" (L262-268).
- **Other inputs**: `GOOGLE_GENAI_USE_GCA` + `GOOGLE_CLOUD_ACCESS_TOKEN` (raw access token), `GOOGLE_APPLICATION_CREDENTIALS`/ADC, Compute Engine metadata (`compute-default-credentials`), Cloud Shell.
- **Storage**: `~/.gemini/oauth_creds.json`, mode 0600, atomic write (`cacheCredentials`); or OS keychain service `gemini-cli-oauth` when `GEMINI_FORCE_ENCRYPTED_FILE_STORAGE=true` (`oauth-credential-storage.ts`, `mcp/token-storage/index.ts`). Email cached from `https://www.googleapis.com/oauth2/v2/userinfo`.
- **Lifetime and refresh**: `OAuth2Client` refreshes the short-lived access token (Google returns `expires_in` of about 3,600 s) from the offline refresh token and emits `tokens`, which the CLI re-caches; on start it checks cached tokens with `getAccessToken()` + `getTokenInfo()`. Google refresh tokens for a production client have no fixed expiry but stop working on revoke, six months unused, or past 100 live tokens per account per client (developers.google.com/identity/protocols/oauth2).

### 2.3 Backend (`packages/core/src/code_assist/server.ts`, `converter.ts`)
- **Not the Gemini API.** It is the private Cloud Code API: `https://cloudcode-pa.googleapis.com/v1internal:<method>` (L73-74; `CODE_ASSIST_ENDPOINT`/`CODE_ASSIST_API_VERSION` override).
- Methods: `loadCodeAssist`, `onboardUser` (+ operation polling), `generateContent`, `streamGenerateContent?alt=sse`, `countTokens`, `retrieveUserQuota`, `fetchAdminControls`, `listExperiments`, `recordCodeAssistMetrics`, `getCodeAssistGlobalUserSetting`/`set...`; `embedContent` unsupported.
- Request wrapper `{model, project, user_prompt_id, request:{contents, systemInstruction, tools, toolConfig, generationConfig, session_id}, enabled_credit_types}`; response `{response, traceId, consumedCredits, remainingCredits}`.
- User-Agent `GeminiCLI[-<client>]/<version>/<model> (<platform>; <arch>; <surface>)`, e.g. `GeminiCLI-acp-zed` (`core/contentGenerator.ts` L245-281).
- API-key and Vertex modes go to the public Gemini API / Vertex instead.

### 2.4 Plan tier and quota detection
- `loadCodeAssist({cloudaicompanionProject, metadata:{ideType, platform, pluginType:"GEMINI", duetProject}})` returns `currentTier`, `allowedTiers`, `ineligibleTiers` (reason codes such as `INELIGIBLE_ACCOUNT`, `UNSUPPORTED_LOCATION`, `RESTRICTED_AGE`, `VALIDATION_REQUIRED`), `cloudaicompanionProject`, and `paidTier` (`id`, `name`, `availableCredits` of type `GOOGLE_ONE_AI`) (`types.ts` L82+, `setup.ts`).
- Only `free-tier`, `legacy-tier`, `standard-tier` are hard-coded (`types.ts` L151-153); paid tiers come from the server. The CLI recognises Ultra only by the tier **name** containing "ultra" (`packages/cli/src/utils/tierUtils.ts`; test names like "Advanced Ultra").
- No tier yet: `onboardUser(tierId)` long-running operation; the free tier uses a Google-managed Cloud project.
- Quotas: `retrieveUserQuota({project})` returns `buckets[] {modelId, remainingAmount, remainingFraction, resetTime, tokenType}`; the CLI turns them into per-model remaining/limit, refreshes when older than 30 s, and grants "preview" models only if a preview model has a bucket (`core/config/config.ts` L2330-2400).
- Errors (`utils/googleQuotaErrors.ts`): 429 with `RATE_LIMIT_EXCEEDED` (retry after delay) vs `QUOTA_EXHAUSTED` (terminal); `MODEL_CAPACITY_EXHAUSTED`; `INSUFFICIENT_G1_CREDITS_BALANCE`; 403 `VALIDATION_REQUIRED` with a validation URL.
- Overage: Google One AI credits (`enabled_credit_types: ["GOOGLE_ONE_AI"]`) on eligible models when the user allows it, minimum balance 50 (`core/billing/billing.ts`).

### 2.5 Models
- Code (`core/config/models.ts`): `gemini-3.1-pro-preview` (+ `-customtools`), `gemini-3-pro-preview`, `gemini-3-flash-preview`, `gemini-2.5-pro` (stable default), `gemini-3.5-flash` / `gemini-3.8-flash` (experiment-gated), `gemini-3-flash`, `gemini-3.1-flash-lite` / `gemini-3.5-flash-lite`, `gemma-4-31b-it`, `gemma-4-26b-a4b-it`; aliases `auto`, `pro`, `flash`, `flash-lite`.
- What a plan unlocks is decided server-side by which models have quota buckets. For consumer Pro/Ultra this is now nothing (cut off). Historically Pro/Ultra raised daily request limits and gave Gemini 3 Pro preview access (`docs/resources/faq.md`, `docs/get-started/gemini-3.md`).

### 2.6 Programmatic surfaces
- Headless: `gemini -p`, `--output-format json|stream-json`, exit codes 0/1/42/53 (`docs/cli/headless.md`).
- ACP: `gemini --acp` (`--experimental-acp` deprecated) (`packages/cli/src/config/config.ts` L373-381; section 4).
- SDK: `@google/gemini-cli-sdk` (`packages/sdk`, `GeminiCliAgent`); uses Login with Google when `GOOGLE_GENAI_USE_GCA=true`, else ADC (`packages/sdk/src/session.ts` L115).
- `gemini models list -o json` lists models for the signed-in account (v0.67.0, 2026-11-04; `packages/cli/src/commands/models/list.ts`).

## 3. Antigravity (question 2) [Official]

### 3.1 Surfaces
- **Antigravity App** (desktop; v2.39.0, 2026-12-08), **Antigravity CLI** `agy` (changelog latest v1.5.16, 2026-11-24; docs already cite v1.5.22/1.5.23 features), **IDE extensions** (VS Code, Visual Studio, Eclipse, JetBrains, Android Studio, Zed, Xcode), **Python SDK** `google-antigravity` (v0.1.24, alpha), **Web** (Remote Control dashboard, Remote Agents).
- CLI install: `curl -fsSL https://antigravity.google/cli/install.sh | bash` (also `install.ps1`); `agy update`. Runs on macOS, Linux, Windows, and Android/Termux (native binaries since v1.2.15); no iOS. T3 Code's managed copy of the runtime needs 1.25+ GiB of free disk (T3 Code docs).
- Separate product: the Gemini API's managed **Antigravity agent** (`antigravity-preview-09-2026`, Interactions API, API key billing; AI plans give it no subscription quota: aistudio.google.com/docs/google-ai-plans).

### 3.2 Sign-in (antigravity.google/docs/install)
- One sign-in per machine, shared by App, CLI and IDE extensions ("unified authentication layer"). The CLI keeps a token profile in the OS keyring (Keychain, Secret Service, Credential Manager) and signs in silently when one exists.
- Methods: Google OAuth (personal; Free, Plus, Pro, Ultra); "Use a Google Cloud project" (Gemini Enterprise licence, or Pay As You Go on `aiplatform.googleapis.com` with `roles/aiplatform.user`); SSH or no browser: printed URL + pasted code, or `agy acp --login`; Gemini API key: `"modelProvider": "gemini"` in `~/.gemini/antigravity-cli/settings.json` + `GEMINI_API_KEY` (optional `GOOGLE_GEMINI_BASE_URL`); ADC: `AGY_ADC_AUTH=true`.
- Workspace accounts get only a "limited starter quota" (FAQ). Antigravity requires age 18+ and a supported country.

### 3.3 Headless mode (antigravity.google/docs/cli/headless)
- `agy -p "<prompt>"` (`--print`, `--prompt`); response on stdout, diagnostics on stderr. Uses cached credentials; a non-interactive run without them exits with `authentication required`.
- `--output-format text|json|stream-json`. JSON envelope: `conversation_id, status, response, error, duration_seconds, num_turns, structured_output, json_schema, usage{input_tokens, output_tokens, thinking_tokens, cache_read_tokens, total_tokens}`. stream-json: `init`, `step_update` (`user_input`, `agent_response` with `text_delta`, `tool` with `tool_info`, `checkpoint`; `ACTIVE`/`DONE`), `result`.
- Multi-turn in one process: `--input-format stream-json` with `{"event":"user","message":{"content":"..."}}` lines on stdin; text blocks only; slash commands not allowed in the stream.
- `--json-schema` for structured output; `--model <slug>` (unknown model fails, no fallback); `--effort low|medium|high|xhigh|max`; `--agent`; `-c`/`--conversation <id>`/`-r`; `--print-timeout` (exit 3 on timeout); `--sandbox`; `--dangerously-skip-permissions`; `--disable-slash-commands`. Unapprovable actions are soft-denied (exit 0, notice on stderr). Since v1.5.7, `-p` defaults to `auto` mode where available.
- Status values: `SUCCESS, ERROR, CANCELED, INTERRUPTED, INVALID, WAITING, RUNNING`.
- Every turn carries Antigravity's own prompt and tools (the doc's one-sentence examples show about 10,000 input tokens per turn).

### 3.4 ACP server (antigravity.google/docs/ide/extensions/acp, docs/cli/acp)
- `agy acp` speaks ACP **protocol version 1** over stdio, identifies as `Antigravity ACP Server`; launch with the project directory as working directory.
- Auth methods advertised: `oauth-personal`, `oauth-business`, `gemini-api-key`, `agent-platform`, `terminal-login` (ACP terminal auth; only for clients that support it). Without cached credentials, requests fail `Authentication required` (-32000).
- Two session config options: **Model** ("the models available to your account") and **Thinking level** (`Low, Medium, High, Extra, Max`). A third-party client reads them from `configOptions` (`id: "model"`, category `thought_level`) and sets them with `session/set_config_option` (T3 Code `apps/server/src/provider/acp/AntigravityAcpSupport.ts`, 2026-12).
- Third-party models: the setup page says they are offered only to JetBrains, Android Studio, Android Performance Analyzer, Zed and Xcode; the newer v1.5.1 changelog (2026-11-05) says every ACP client now gets every model on the account. Verify on a live install.
- Features: images and embedded context in prompts, steering a running turn, permission requests, elicitation forms, slash commands, session load/resume/list/close, modes `default`, `accept-edits`, `plan`, `auto`, context-window usage updates, subagent prompts forwarded.
- Flags: `--add-dir`, `--agent`, `--sandbox`, `--dangerously-skip-permissions`, `--process-per-session` (needed for HTTP MCP servers the client passes), `--ide-mcp-port`, `--login`, `--log-file`, `--disable-telemetry`. Logs: `~/.gemini/antigravity-cli/log/acp-*.log`.

### 3.5 MCP, SDK, local APIs
- **MCP**: client only. Servers in `~/.gemini/config/mcp_config.json` or `.agents/mcp_config.json` (`serverUrl` key), `agy mcp add|remove|list|enable|disable`; ACP clients can pass MCP servers per session. No documented MCP server mode.
- **SDK** (`google-antigravity`, Apache-2.0, alpha): Python API over a bundled Go `localharness` binary on a local WebSocket (JSON-serialised protobuf). Auth: Gemini API key, Vertex/Agent Platform (API key or ADC), or local models (LiteRT, Ollama, LM Studio, vLLM). **No consumer-plan sign-in** (docs/sdk/authentication).
- **Local API**: none documented for model access. App v2.35.0 (2026-11-23) has a "Conversation Management API" for agents, scripts and plugins to manage local conversations (changelog only). **Remote Control** drives App/CLI sessions from Google's web dashboard (`agy remote-control start` daemon); **Remote Agents** run conversations on Google's cloud for Pro/Ultra (`agy --remote-agent`). Neither is a third-party API.

### 3.6 Models by plan (antigravity.google/docs/models, fetched 2026-12-10)

| Model | Free and AI Plus | AI Pro | AI Ultra | Enterprise |
| --- | --- | --- | --- | --- |
| Gemini 4 Neon (512K context; default where included) | no | yes (paid, or trial with eligible device) | yes | yes |
| Gemini 4 Carbon | no | yes (same) | yes | yes |
| Gemini 4 Hydrogen | yes | yes | yes | yes |
| Orchestrator (planner + executor) | no | yes (same) | yes | Carbon+Hydrogen only |
| Gemini 4 Argon; Gemini 3.8/3.7/3.6 Flash; Gemini 3.1 Pro | no | no | no | yes |
| Claude Sonnet 5.5 (thinking), Claude Opus 5.5 (thinking) | no | paid Pro only (not trials) | yes | yes |

- CLI slugs from `agy models`: `gemini-4-neon-{low,medium,high,xhigh}`, `gemini-4-carbon-{low,medium,high}`, `gemini-4-hydrogen-{low..xhigh}`, `gemini-pro-orchestrator-neon`, `gemini-pro-orchestrator`, and Enterprise models. Docs also mention a "Claude and GPT" quota group and "OpenAI" partner models without naming GPT models; check `agy models` on a live account.

### 3.7 Quotas and rate limits
- Plans page: Ultra "highest, most generous quota, refreshed every five hours" plus "highest weekly rate limits"; paid Pro "high, generous quota, refreshed every five hours until the weekly limit is reached"; Pro trials lower; Free and Plus "refreshed weekly". Limits track agent work, not prompt count; no absolute numbers published.
- $100 Ultra = 5x Pro usage limits in Antigravity; $200 Ultra = 20x Pro (Google blog, 2026-05-19).
- Models are metered in groups (Gemini; Claude/GPT), each with a five-hour and a weekly window (`/usage` doc). `agy usage --json` (docs: v1.5.22+) returns `groups[].buckets[] {id, name, window: "5h"|"weekly", remaining_fraction, reset_time}` (fractions only; parsed by T3 Code `antigravityUsageLimits.ts`). Not available with an API key.
- Overage: purchased Google One AI credits after the baseline runs out, only if `useG1Credits: true` (default false); charged at Gemini Enterprise consumption pricing.

### 3.8 What Google documents as allowed (antigravity.google/docs/faq, fetched 2026-12-10)
- Allowed: "Running the unmodified Antigravity harness through its supported interfaces ... including wrapping it with a third-party UI (for example, via Agent Client Protocol), calling it as a tool or subagent from another harness, using the Antigravity CLI in headless mode", plus MCP, skills, rules, hooks, plugins.
- Not allowed: using Antigravity OAuth tokens outside the official runtime, modifying or bypassing the runtime, "repurpose the Antigravity harness as a raw model proxy for an external agent loop or inference backend", sharing or pooling entitlements. Sanction: suspension of Antigravity access with appeal.
- Note: a forum reply on 2026-11-02 said wrapping Antigravity in third-party coordinators is unsupported; the current FAQ wording above is the later and more specific source.

## 4. Agent Client Protocol (question 3)

### 4.1 Protocol
- JSON-RPC 2.0, newline-delimited, over the agent's stdin/stdout; the client spawns the agent as a subprocess; stderr is for logs (agentclientprotocol.com/protocol/v1/transports). Streamable HTTP transport is still an RFD. ACP v1 is stable; v2 exists (consolidation release, `session/prompt` no longer ends the turn).
- Flow: `initialize` -> `authenticate` (if needed) -> `session/new` (`cwd`, `mcpServers`) or `session/load`/`resume` -> `session/prompt` -> agent sends `session/update` notifications and calls client methods (`session/request_permission`, optional `fs/*`, `terminal/*`) -> prompt result with stop reason; `session/cancel` to interrupt.
- Model choice: **Session Config Options** (`configOptions`, category `model`; set with `session/set_config_option {sessionId, configId, value}`); `model_config` category stable since 2026-06-24. Older agents expose `models` + `session/set_model` (unstable).
- Login: terminal authentication (`type: "terminal"`) stable since 2026-08-20; `auth/status` stable since 2026-12-07.

### 4.2 Google agents that implement ACP
| | Gemini CLI | Antigravity CLI |
| --- | --- | --- |
| Command | `gemini --acp` (`--experimental-acp` deprecated) | `agy acp` (v1.5.0+, 2026-11-04) |
| Code / docs | `packages/cli/src/acp/*` (`@agentclientprotocol/sdk` 0.16.1); `docs/cli/acp-mode.md` | closed binary; antigravity.google/docs/ide/extensions/acp |
| Auth methods | `oauth-personal`, `gemini-api-key` (key in `_meta`), `vertex-ai`, `gateway` (`acpRpcDispatcher.ts` L43-110) | `oauth-personal`, `oauth-business`, `gemini-api-key`, `agent-platform`, `terminal-login` |
| Model choice | `session/new` returns `models{availableModels, currentModelId}`; `unstable_setSessionModel` | `configOptions` Model + Thinking level; `session/set_config_option` |
| Modes | Default, Auto Edit, YOLO, Plan | default, accept-edits, plan, auto |
| Own login | cached `~/.gemini/oauth_creds.json`; `authenticate` reruns OAuth, opens browser without the consent prompt in ACP mode | cached keyring token from any local Antigravity surface; `agy acp --login`; `authenticate`/terminal login |
| Consumer plan | no (cut off 2026-06-18) | yes: Free, Plus, Pro, Ultra |
| ACP Registry | listed | listed ("Google Antigravity") |

- Clients doing this today: Zed, JetBrains AI Chat, Xcode, Android Studio (registry), VS Code via a community extension, and T3 Code (`pingdotgg/t3code`, MIT), which Google's pilot page names as an allowed integration: it installs or finds `agy`, signs in with `oauth-personal`, reads models from `configOptions`, and reads limits with `agy usage --json` (requires `agy` 1.5.1+, recommends 1.5.22+).

## 5. Official APIs that bill a consumer subscription (question 4)

### 5.1 Ultra plan in eligible coding agents ("Connect with Gemini") [Pilot, allowlisted]
Google's description (aistudio.google.com/docs/google-ai-plan-in-other-apps, = `ai.dev/connect`, fetched 2026-12-10):
- Personal Google AI Ultra only (individual or paying family manager, `@gmail.com`, age-verified 18+, supported region). Not Pro, Plus, family members, Workspace, Education, or Ultra for Business.
- Fixed 30-day pilot through **2027-01-09**; eligible apps: Amp, fx (Vercel), Hermes Agent, omp, OpenClaw, OpenCode, Pi. "Using your subscription in unlisted apps, unofficial plugins, or proxies may result in permanent loss of access to this feature."
- Inference-only grant; the consent screen shows the app's own name. Models: `gemini-4-neon`, `gemini-4-carbon`, `gemini-4-hydrogen`, `gemini-3.5-flash-lite`, `gemini-flash-lite-latest`.
- Quota: one added **monthly** allowance shared across all apps and models, separate from Antigravity/Gemini app/AI Studio limits; larger models use it faster; meter "coming soon"; plus a 1-minute burst limit (429, wait 15-60 s). Not supported: Google Search grounding, server-side Deep Research, File Search, image generation, TTS (400/403/zero-quota 429).
- Session is bound to the machine where setup ran; copying the credential file fails; reconnect every 7 days (`invalid_grant`/`invalid_dpop_proof`). Disconnect at myaccount.google.com/connections.
- Data: Gemini API Additional Terms, **Unpaid Services**; prompts, code, tool calls and responses may be logged and used to improve Google products and models.

How eligible apps implement it (their open-source code, 2026-12-02 to 12-10: OpenCode `packages/core/src/plugin/provider/google-ai-plan.ts`; OpenClaw `extensions/google/plan-oauth.ts`, `packages/ai/src/providers/google-interactions*.ts`; Pi `packages/ai/src/api/google-interactions.ts`):
- Each app has its **own Google-allowlisted Desktop OAuth client** ("allowlisted by Google for OpenClaw only; forks must register their own"); code comments cite a non-public "Google's partner guide".
- OAuth 2.0 authorization code + PKCE S256, loopback `127.0.0.1` redirect, `access_type=offline`, `nonce`; scope `openid email profile https://www.googleapis.com/auth/generative-language.peruserquota` (consent text: "Use your Google Account to access generative AI capabilities").
- Token calls to `https://oauth2.googleapis.com/token` carry a **DPoP** proof (RFC 9449, ES256, P-256 key generated on the device); first refresh gets `use_dpop_nonce`; clock skew over about 10 s gives `invalid_dpop_proof`; response includes `refresh_token_expires_in`. Google's guidance per the code: refresh once right after sign-in; omit `prompt=consent` unless no refresh token came back.
- Inference: `POST https://generativelanguage.googleapis.com/v1beta/interactions:createPerUserQuota`, `Authorization: Bearer <access token>` (no API key, no `x-goog-user-project`, no DPoP header), `User-Agent: <app>/<semver>`; body is an Interactions API request (`model`, `input` steps, `system_instruction`, function `tools`, `generation_config.thinking_level`, `store:false`, `stream:true`), answered as SSE; allow requests up to 60 minutes. Retries per guidance: 401 refresh and replay once; 503/504 twice (2 s, 4 s), since admitted requests are charged.
- Non-allowlisted clients: `404 Method not found` on `createPerUserQuota` (forum report, 2026-12-03). Forum replies (Google staff 2026-12-06; Antigravity support 2026-12-09): the forum does not handle and "cannot review or grant OAuth client allowlisting"; no public intake was found.
- `createPerUserQuota` is not in the public API reference (aistudio.google.com/llms.txt, 2026-12-10).

### 5.2 Monthly Google Cloud credits [Official]
- Pro $10/month; Ultra $40 (Ultra 5x) or $100 (Ultra 20x); claimed in AI Studio by the primary subscriber, valid 12 months, applied to a Cloud Billing account and the person's **paid Gemini API key** (aistudio.google.com/docs/google-ai-plans). A program can then use that key like any API key. Subscription-funded, but API-key billed.

### 5.3 Others
- Google One AI credits: consumer credits for overage in Antigravity (and formerly Gemini CLI); "do not work in AI Studio" (google-ai-plans). No API.
- Jules API: plan-billed async coding agent; read-only since 2026-11-11, ends 2026-12-31 (jules.google/docs/changelog, 2026-10-29).
- Everything else (Gemini API, Vertex/Agent Platform, Gemini API Antigravity agent) bills an API key or a Cloud project.

## 6. Community projects that reuse these logins [Unofficial]

| Project | What it does | How |
| --- | --- | --- |
| `NoeFabris/opencode-antigravity-auth` (11k stars, pushed 2026-11-13) | Antigravity and Gemini CLI OAuth in OpenCode; multi-account rotation | Reuses Antigravity's OAuth client; scopes `cloud-platform`, `userinfo.*`, `cclog`, `experimentsandconfigs`; calls `daily-cloudcode-pa.googleapis.com` / `cloudcode-pa.googleapis.com` (`v1internal`) with an `antigravity/hub/<version>` User-Agent (`src/constants.ts`). README: "Google may restrict accounts using third-party clients." |
| `jenslys/opencode-gemini-auth` | Gemini CLI OAuth in OpenCode | Embeds Gemini CLI's public client ID; calls `cloudcode-pa` (`src/constants.ts`) |
| `router-for-me/CLIProxyAPI` (60k stars, pushed 2026-12-10) | Wraps Antigravity, Codex, Claude Code, Grok logins as OpenAI/Gemini/Claude-compatible APIs | Same Cloud Code private API for Antigravity (`internal/auth/antigravity/*`) |
| `GewoonJaap/gemini-cli-openai` | Cloudflare Worker exposing Gemini CLI OAuth as an OpenAI API | Embeds Gemini CLI's client ID; calls `cloudcode-pa` (`src/config.ts`) |
| `badrisnarayanan/antigravity-claude-proxy` | Antigravity models for Claude Code and OpenClaw | Proxy over Antigravity OAuth to `cloudcode-pa` (`src/cloudcode/request-builder.js`, `src/format/client-identity.js`) |
| `lbjlaq/Antigravity-Manager` (35k stars) | Account manager and switcher for Antigravity, with a local proxy | Stores and swaps account tokens; proxy calls `cloudcode-pa` (`src-tauri/src/proxy/`) |
| `shubzkothekar/antigravity-acp`, `jiridanek/agy-acp` | ACP adapters for `agy` or the SDK before `agy acp` shipped | Wrap the official runtime; superseded by `agy acp` |

- Mechanism: take the public installed-app OAuth client of Gemini CLI or Antigravity, request its scopes, and call the private Cloud Code API while imitating the official client's User-Agent and version. Google's docs prohibit exactly this (Gemini CLI FAQ 2026-02-27; Antigravity FAQ; the pilot page says reusing an Antigravity login inside an eligible app still violates the Antigravity terms). Reported enforcement: Feb-Apr 2026 suspensions.

## 7. What this means for a product with its own harness (technical)

- **Antigravity path (all paid plans)**: ship an ACP client in the product; on each device, install or find `agy`, sign in once (`oauth-personal` via `authenticate`, `agy acp --login`, or terminal login), list models from `configOptions`, stream `session/update`, answer `session/request_permission`, read limits with `agy usage --json`. The product's harness does not run the inner loop: Antigravity's agent, prompt and tools do; the product can add tools only through MCP servers. Calls go from the device to Google. One sign-in per machine; no iOS runtime.
- **Ultra raw-model path**: identical in shape to the ChatGPT/Grok plan logins (device-held OAuth, direct HTTPS to the provider, the product's own harness), but only if Google allowlists the product's own OAuth client, only for Ultra, only until 2027-01-09 unless extended, re-consent every 7 days per device, and under unpaid data terms.
- **Gemini CLI path**: not usable for consumer plans.

## 8. Verify on a live account
- Whether `agy acp` offers Claude (and any GPT) models to an unlisted ACP client (docs and changelog disagree).
- `agy models` output on Pro vs Ultra; `agy usage --json` shape on the current release.
- Whether Google extends the Ultra pilot past 2027-01-09 or opens an intake for new apps.

## Sources
Fetched 2026-12-10 unless a date is given.

Google: Gemini CLI (github.com/google-gemini/gemini-cli, main `35ffa2f5`, 2026-12-09)
- `README.md` (2026-10-28, PR #29995): https://github.com/google-gemini/gemini-cli/blob/main/README.md
- `packages/core/src/code_assist/oauth2.ts`, `server.ts`, `setup.ts`, `types.ts`, `converter.ts`, `codeAssist.ts`, `oauth-credential-storage.ts`
- `packages/core/src/core/contentGenerator.ts`, `config/config.ts`, `config/models.ts`, `config/storage.ts`, `billing/billing.ts`, `utils/googleQuotaErrors.ts`, `mcp/token-storage/index.ts`
- `packages/cli/src/acp/acpRpcDispatcher.ts`, `acpSessionManager.ts`, `acpUtils.ts`, `README.md`; `packages/cli/src/config/config.ts`; `packages/cli/src/utils/tierUtils.ts`; `packages/cli/src/commands/models/list.ts`
- `packages/sdk/README.md`, `SDK_DESIGN.md`, `src/session.ts`
- `docs/get-started/authentication.mdx`, `docs/cli/acp-mode.md`, `docs/cli/headless.md`, `docs/resources/quota-and-pricing.md` (2026-03-26), `docs/resources/tos-privacy.md` and `docs/resources/faq.md` (PR #20488, 2026-02-27), `docs/changelogs/index.md` (v0.73.0, 2026-12-08)
- Transition post, 2026-05-19: https://developers.googleblog.com/an-important-update-transitioning-gemini-cli-to-antigravity-cli/
- Code Assist quotas: https://docs.cloud.google.com/gemini/docs/quotas
- OAuth token expiry: https://developers.google.com/identity/protocols/oauth2

Google: Antigravity (antigravity.google, `.md` versions, index at https://antigravity.google/llms.txt)
- https://antigravity.google/docs/overview/ , /docs/install/ , /docs/models/ , /docs/plans/ , /docs/pay-as-you-go/ , /docs/faq/
- https://antigravity.google/docs/cli/headless/ , /docs/cli/acp/ , /docs/ide/extensions/acp/ , /docs/cli/reference/ , /docs/cli/credits/ , /docs/cli/commands/usage/ , /docs/cli/gcli-migration/
- https://antigravity.google/docs/sdk/overview/ , /docs/sdk/authentication/ , /docs/mcp/ , /docs/remote-control/ , /docs/remote-agents/ , /docs/learn/choosing-a-surface/
- Changelog (App v2.39.0 2026-12-08; CLI v1.5.0 2026-11-04, v1.5.1 2026-11-05, v1.5.16 2026-11-24; App v2.35.0 2026-11-23): https://antigravity.google/docs/changelog/

Google: AI Studio, plans, Jules
- Ultra plan in eligible coding agents: https://aistudio.google.com/docs/google-ai-plan-in-other-apps (redirect from https://ai.dev/connect)
- Google AI plans and monthly credits: https://aistudio.google.com/docs/google-ai-plans
- Gemini API Antigravity agent: https://aistudio.google.com/docs/antigravity-agent ; https://aistudio.google.com/docs/models/antigravity-preview-09-2026
- Gemini API OAuth (project-billed): https://aistudio.google.com/docs/oauth ; docs index https://aistudio.google.com/llms.txt
- Google AI subscriptions, 2026-05-19: https://blog.google/products-and-platforms/products/google-one/google-ai-subscriptions/
- Jules turndown, 2026-10-29: https://jules.google/docs/changelog
- Gemini API CLI (API keys only): https://github.com/google-gemini/gemini-api-cli (`internal/cli/custom/auth_login.go`)

Agent Client Protocol (agentclientprotocol.com, index at /llms.txt)
- /protocol/v1/overview , /protocol/v1/transports , /protocol/v1/initialization , /protocol/v1/authentication , /protocol/v1/session-setup , /protocol/v1/session-config-options , /protocol/v2/migration
- Registry: /get-started/registry ; announcements: model_config stable 2026-06-24, terminal auth stable 2026-08-20, auth status stable 2026-12-07

Third-party implementations (used for how the pilot and ACP work in practice)
- OpenCode `packages/core/src/plugin/provider/google-ai-plan.ts` (dev, 2026-12-09): https://github.com/anomalyco/opencode
- OpenClaw `extensions/google/plan-oauth.ts`, `packages/ai/src/providers/google-interactions.ts`, `google-interactions-request.ts` (2026-12-02 to 12-09); docs https://docs.openclaw.ai/providers/google-ai-ultra-plan
- Pi `packages/ai/src/api/google-interactions.ts` (2026-12-09): https://github.com/earendil-works/pi
- T3 Code `docs/user/providers-antigravity.md` (2026-12-08), `apps/server/src/provider/acp/AntigravityAcpSupport.ts`, `apps/server/src/provider/antigravityUsageLimits.ts`: https://github.com/pingdotgg/t3code
- Codewhale issue #7750 (2026-12-09), design notes on the pilot: https://github.com/codewhale-hq/Codewhale/issues/7750
- AlphaSignal, 2026-12-09: https://alphasignal.ai/news/google-lets-seven-coding-agents-run-gemini-4-without-an-api-key

Forum and press (secondary)
- Allowlisting requests and staff replies, 2026-12-03 to 12-09: https://discuss.ai.google.dev/t/requesting-connect-with-gemini-oauth-client-approval-for-astral/208958 ; https://discuss.ai.google.dev/t/requesting-oauth-client-authorization-for-generative-language-peruserquota-personal-gemini-client/209101
- Jules discontinuation thread, 2026-10-30: https://discuss.ai.google.dev/t/jules-discontinuation/197011
- Suspensions, Feb 2026: https://www.theregister.com/2026/02/23/google_antigravity_compute_burden/ ; https://venturebeat.com/orchestration/google-clamps-down-on-antigravity-malicious-usage-cutting-off-openclaw-users

Community projects [Unofficial]
- https://github.com/NoeFabris/opencode-antigravity-auth ; https://github.com/jenslys/opencode-gemini-auth ; https://github.com/router-for-me/CLIProxyAPI ; https://github.com/GewoonJaap/gemini-cli-openai ; https://github.com/badrisnarayanan/antigravity-claude-proxy ; https://github.com/lbjlaq/Antigravity-Manager ; https://github.com/shubzkothekar/antigravity-acp ; https://github.com/jiridanek/agy-acp
