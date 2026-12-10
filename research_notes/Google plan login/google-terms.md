# Google AI subscriptions in other programs: Google's terms, December 2026

Research notes for CO-108 (connect Google AI Ultra / Antigravity the way ChatGPT and Grok connect). Every live page
below was fetched on **2026-12-10, between about 07:30 and 08:00 UTC**, unless a line says otherwise. Archived copies
are Internet Archive (Wayback) captures, timestamps in UTC. Quotes are verbatim from the fetched text; `[…]` marks an
omission. Raw copies of each page were kept with the research, outside the repository.

Caveats on the sources:
- x.com answers automated fetches with HTTP 402, so posts on X (Varun Mohan, @antigravity, @NewsFromGoogle, Sundar
  Pichai, Logan Kilpatrick) appear only as the press quoted them, marked **reported**.
- The Internet Archive went offline several times during the work; the captures that loaded are listed in Sources.
- On the Google AI Developers Forum, Google staff carry the title and group "Google". The three accounts that answer
  most terms questions there carry the title "Regular" and no Google badge. Their answers are marked **forum support reply, affiliation
  unverified**. Before 2026-12-01 they contradicted each other (see 3.4).

## 0. In brief

1. **The 2026-12-03 finding still holds, word for word.** Antigravity's terms bar (a) using Antigravity "entitlements
   or credentials (such as OAuth tokens) […] directly within third-party software", (b) "repurposing the Antigravity
   harness to act as a raw model proxy for an external agent loop or inference backend", and (c) "sharing, pooling, or
   reselling individual entitlements across multiple users". They permit "running the unmodified Antigravity harness
   through its supported interfaces": a third-party UI over ACP, "calling it as a tool or subagent from another
   harness", "using the Antigravity CLI in headless mode", and hooks, MCP servers, skills and plugins. **That clause is
   new**: between 2026-11-28 09:50 and 2026-12-01 17:13 UTC it replaced one that barred "using the Service in
   connection with products not provided by us" and any "third party software, tools, or services to access the
   Service".
2. **Google now has a "same as ChatGPT and Grok" sign-in, but not for us.** Since 2026-12-09, "Use your Google AI
   Ultra plan in eligible coding agents" lets personal Google AI Ultra subscribers sign in with Google inside seven
   listed apps: Amp, fx, Hermes Agent, omp, OpenClaw, OpenCode and Pi. It is a "fixed 30-day pilot (through January 9,
   2027)". It covers Ultra only, not Pro, and draws on a separate monthly allowance. The data falls under the Gemini
   API's Unpaid Services terms, so prompts may be logged and used to improve Google's models. Each connection is bound
   to one machine and renewed every 7 days. Google says using the plan in unlisted apps "violates our Terms of
   Service", and it publishes no way for an app to join.
3. **Two compliant paths exist for a third-party harness today:**
   - Run the person's unmodified `agy` (`agy -p`, `agy acp`, hooks, MCP) on each of their own devices, under their own
     agy sign-in, as a tool or subagent that runs whole tasks in its own loop. This has been permitted since about
     2026-12-01.
   - Use the person's own Gemini API key. Google AI Pro and Ultra fund it with monthly Google Cloud credits: $10 for
     Pro, $40 for Ultra 5x and $100 for Ultra 20x.

   Neither is "sign in once, and the plan's models run in our own loop on every device".
4. **Enforcement is real and continuing.**
   - February 2026: a ban wave. Google reset it on 2026-02-27 and confirmed the reset on 2026-03-12.
   - Since then: a self-service appeal, with a permanent ban for a second offence.
   - User reports of suspensions continue through 2026-12-10. One user says the ban came while running the unmodified
     `agy -p` from Claude Code after the new terms took effect.

## 1. The current text, product by product

### 1.1 Google Antigravity Additional Terms of Service

https://antigravity.google/terms (301 to `/terms/`). The page carries no effective or last-modified date.

Scope paragraph (current):
> "If you are accessing the Service through Gemini for business, Gemini Team Standard, Google Cloud Platform, or Google
> Workspace, then you are subject to the terms of use accepted or signed by your administrator applicable to such
> service. Your use of Antigravity Marketplace remains subject to the terms below."

Governing documents:
> "The following documents govern your use of the Service: a. the Google Terms of Service (the “Universal Terms”); b.
> these Google Antigravity Additional Terms of Service (the “Google Antigravity Terms”); and c. the Google Privacy
> Policy (the “Privacy Policy”)."

**The decisive clause** (sixth bullet, current, verbatim):
> "Do not abuse, harm, interfere with, or disrupt the Service. This includes, but is not limited to: (a) using
> entitlements or credentials (such as OAuth tokens) provided by the Antigravity service directly within third-party
> software, tools, or services outside the official Antigravity runtime; (b) modifying or bypassing the Antigravity
> runtime, or repurposing the Antigravity harness to act as a raw model proxy for an external agent loop or inference
> backend; or (c) sharing, pooling, or reselling individual entitlements across multiple users. However, running the
> unmodified Antigravity harness through its supported interfaces—such as wrapping it with a third-party user interface
> (e.g., via agent client protocol), calling it as a tool or subagent from another harness, using the Antigravity CLI
> in headless mode, or configuring it through supported customization and extension mechanisms (such as custom agents,
> MCP servers, skills, rules, hooks, plugins, or supported prompt extensions)—is permitted. Violations may result in
> suspension of your Antigravity access with an appeal path for re-enablement. This will have no impact on your broader
> Google account."

AI Agents bullet:
> "You are solely responsible for: (a) the actions and tasks performed by an AI Agent; (b) determining whether the use
> an AI Agent is fit for its use case; (c) authorizing an AI Agent’s access and connection to data, applications, and
> systems; and (d) exercising judgment and supervision when and if an AI Agent is used in production environments to
> avoid any potential harm the AI Agent may cause."

**The text in force on 2026-11-01.** Wayback capture of 2026-10-30 21:41, the same in the capture of 2026-11-28 09:50:
> "You must not abuse, harm, interfere with, or disrupt the Service. This includes, but is not limited to, using the
> Service in connection with products not provided by us. Using third party software, tools, or services to access the
> Service (e.g. using OpenClaw with Antigravity OAuth) is a breach of this Agreement. Such actions may be grounds for
> suspension or termination of your Antigravity and/or Gemini CLI accounts."

The scope paragraph then read:
> "If you are accessing the Service through Gemini Enterprise (Google Cloud), Gemini Enterprise for Business or a
> Google Workspace subscription on the Google Cloud Pre-GA Offering Terms, or with an API Key in Gemini for business,
> then you are subject to the terms of use accepted or signed by your administrator applicable to such service
> (including its applicable terms for downloadable software)."

When it changed, from the Wayback captures:

| Capture (UTC) | Clause text |
|---|---|
| 2026-10-30 21:41, 2026-11-28 09:50 | the old clause above |
| 2026-12-01 17:13 | the new clause, with "a third-party UI (e.g., via agent client protocol)"; old scope paragraph |
| 2026-12-05 04:33, live 2026-12-10 | the new clause, with "a third-party user interface"; new scope paragraph |

9to5Google published the change at 2026-11-30 20:30 PT, which is 2026-12-01 04:30 UTC. Forum posters date it "December
1, 2026".

**What the clause allows** (the asker's four uses):

| Use | Antigravity terms today |
|---|---|
| Antigravity OAuth tokens or entitlements in other software | barred: (a), "outside the official Antigravity runtime" |
| Automating or scripting the official tool | permitted: "using the Antigravity CLI in headless mode" |
| The unmodified tool as a subprocess driven by another program (CLI, headless, MCP, ACP) | permitted: "wrapping it with a third-party user interface (e.g., via agent client protocol), calling it as a tool or subagent from another harness". The limit is (b): not "a raw model proxy for an external agent loop or inference backend" |
| One login across a person's devices | the terms bar sharing "across multiple users" (c) and say nothing about one person's devices. Google's own surfaces sign in on each device (1.3) |

### 1.2 Antigravity FAQ

https://antigravity.google/docs/faq/

Current text (2026-12-10):

> **"Can I use third-party software (such as Hermes, OpenClaw, OpenCode, or Claude Code) with my Antigravity
> account?"**
> "A Google AI Ultra plan can be used independently of your Antigravity login for Gemini inference in participating
> third-party apps (such as Hermes, OpenClaw, OpenCode, and others) when signing in with Google. To learn how, refer to
> using Google AI Ultra plans in participating apps. If you don’t have a Google AI Ultra plan, you can subscribe on
> Google One, or connect directly to Gemini models using a Gemini API key from Google AI Studio or Gemini Enterprise
> Agent Platform."
> "Under our Terms of Service, you may not use Antigravity entitlements or credentials (such as OAuth tokens) directly
> inside third-party software, tools, or services outside the official Antigravity runtime. You also may not modify or
> bypass the Antigravity runtime, repurpose the Antigravity harness as a raw model proxy for an external agent loop or
> inference backend, or share, pool, or resell individual entitlements across multiple users."
> "Running the unmodified Antigravity harness through its supported interfaces is permitted—including wrapping it with
> a third-party UI (for example, via Agent Client Protocol), calling it as a tool or subagent from another harness,
> using the Antigravity CLI in headless mode, or configuring it through supported customization and extension
> mechanisms (such as custom agents, MCP servers, skills, rules, hooks, plugins, or supported prompt extensions)."
> "Violations may result in suspension of your Antigravity access with an appeal path for re-enablement, and have no
> impact on your broader Google account."

> **"Can I use Antigravity CLI headless mode from another harness or share accounts?"**
> "Yes, running the unmodified Antigravity CLI in headless mode (agy -p)—including calling it as a tool or subagent
> from another harness—is permitted under our Terms of Service. However, repurposing the Antigravity harness as a raw
> model proxy for an external agent loop or sharing, pooling, or reselling individual entitlements across multiple
> users is not permitted."

The "using Google AI Ultra plans in participating apps" link goes to
https://aistudio.google.com/docs/google-ai-plan-in-other-apps.

Text in force on 2026-11-01 (Wayback 2026-11-04 19:44, the same on 2026-11-28 09:51):

> **"Why can’t I use third-party software (such as Claude Code, OpenClaw, or OpenCode) with my Antigravity login?"**
> "Using third-party software, tools, or services to access Antigravity is a violation of our Terms of Service and
> severely degrades the experience for legitimate product users. Such actions can result in suspension or termination
> of your account. To use a third-party coding agent with Gemini, we recommend using a Gemini Enterprise or Google AI
> Studio API key."

> **"Can I use Antigravity CLI headless mode in third-party coding agents or automate account switching?"**
> "Antigravity CLI headless mode (agy -p) is intended for direct scripting and CI workflows. Wrapping agy inside
> third-party coding agents or applications, or automating account rotation, is not supported under consumer plans."

The live page still carries that old question's anchor, now pointing at the new question.

When it changed:
- Between 2026-11-28 09:51 and 2026-12-01 05:06 UTC, the FAQ was rewritten. The 2026-12-01 version ended the
  third-party answer with: "To connect a third-party coding agent directly to Gemini models outside Antigravity, use a
  Gemini API key from Google AI Studio or Gemini Enterprise Agent Platform."
- After the 2026-12-09 07:44 UTC capture, the Ultra-pilot paragraph was added at the top.

### 1.3 Antigravity docs on the supported interfaces

**Headless mode**, https://antigravity.google/docs/cli/headless/:
> "Run Antigravity CLI non-interactively to script agent tasks, integrate with CI pipelines, and capture
> machine-readable output."
> "Note: Headless mode uses your cached credentials. Authenticate once with an interactive agy session first. In a
> non-interactive environment with no terminal (for example, CI), a run that isn’t already authenticated exits with an
> authentication required error instead of hanging."

It documents `--input-format stream-json` and a section "Drive a session programmatically", with a Python
`subprocess.Popen(["agy", "--input-format", "stream-json", "--output-format", "stream-json"], …)` example.

**ACP**, https://antigravity.google/docs/cli/acp/:
> "Your editor launches agy acp as a subprocess and talks to it with JSON-RPC over stdin and stdout. You don’t run the
> command yourself. The agent, its tools, your sign-in, and your settings come from Antigravity CLI, so the agent
> behaves the same in the editor as it does in the terminal."

https://antigravity.google/docs/ide/extensions/acp/:
> "Any ACP client can launch Antigravity CLI."
> "Gemini models are available in every client. Third-party models are only offered to JetBrains IDEs (including
> JetBrains Air), Android Studio, Android Performance Analyzer, Zed, and Xcode."

Its sign-in methods include "Log in with Google | oauth-personal | Opens a browser sign-in for a personal Google
account". Third-party ACP clients therefore get the person's Gemini models only, not the plan's Claude models.

**Sign-in and devices**, https://antigravity.google/docs/install/:
> "Antigravity uses a unified authentication layer across Antigravity App, Antigravity CLI, and Antigravity for IDEs,
> so signing in on one local surface shares your credentials across your local environment. The Antigravity SDK
> authenticates per application using API keys, Google Cloud Application Default Credentials (ADC), or local models."

On a remote host, the person pastes a sign-in URL into a local browser and the code back into the SSH terminal.

https://antigravity.google/docs/remote-control/:
> "Antigravity Remote Control allows you to securely connect to and drive your Antigravity desktop sessions and CLI
> instances running across your machines from any web browser."
> "Sign in with the same Google Account that you used on your desktop application."

**SDK**, https://antigravity.google/docs/sdk/authentication/:
> "The Google Antigravity SDK supports four authentication paths: the Gemini Developer API, Gemini Enterprise Agent
> Platform (formerly Vertex AI) in Express Mode or Standard Mode, and offline local model inference with no
> credentials."

No Google-account or plan sign-in exists for the SDK. The pricing page does list "Python SDK" under each plan's access.

**Plans**, https://antigravity.google/docs/plans/:
> "If you have a personal Google Account, you can use your own Gemini API key from Google AI Studio to bill local
> conversation model usage directly at Gemini Developer API pricing instead of using your Antigravity plan quota"
> "Users on Google AI Pro or Ultra plans can use purchased AI credits (or any one-time promotional credits) for
> additional overage usage above the baseline quota."

### 1.4 Gemini CLI terms and its "Sign in with Google" policy

https://geminicli.com/docs/resources/tos-privacy/ (live page "Last updated: Apr 10, 2026"; the same text is in
`docs/resources/tos-privacy.md` at google-gemini/gemini-cli `35ffa2f5c`, 2026-12-09):
> "Directly accessing the services powering Gemini CLI (for example, the Gemini Code Assist service) using third-party
> software, tools, or services (for example, using OpenClaw with Gemini CLI OAuth) is a violation of applicable terms
> and policies. Such actions may be grounds for suspension or termination of your account."

https://geminicli.com/docs/resources/faq/, "Why can’t I use third-party software like Claude Code, OpenClaw, or
OpenCode with Gemini CLI?":
> "Using third-party software, tools, or services to harvest or piggyback on Gemini CLI’s OAuth authentication to
> access our backend services is a direct violation of our applicable terms and policies. Doing so bypasses our
> intended authentication and security structures, and such actions may be grounds for immediate suspension or
> termination of your account. If you would like to use a third-party coding agent with Gemini, the supported and
> secure method is to use a Vertex AI or Google AI Studio API key."

Repo history (`gh api …/commits?path=`):
- Commit `83a3851df`, "Docs: Update to Terms of Service & FAQ (#20488)", 2026-02-27, added both texts.
- Commit `6a0f4d3bd`, "Docs: FAQ update (#20585)", the same day, gave the FAQ its current wording.
- Commit `e09410b6e`, 2026-04-10, made style edits only.

Nothing has changed since 2026-11-01.

The same page names the terms for each sign-in:
> "Gemini Code Assist for individuals: Google Terms of Service and Gemini Code Assist for individuals Privacy Notice."
> "Gemini Code Assist with Google AI Pro or Ultra subscription: Google Terms of Service, Google One Additional Terms of
> Service and Google Privacy Policy."

**Consumer sign-in is gone.** Google Developers Blog, "An important update: Transitioning Gemini CLI to Antigravity
CLI", MAY 19, 2026, https://developers.googleblog.com/an-important-update-transitioning-gemini-cli-to-antigravity-cli/:
> "On June 18, 2026, Gemini CLI and Gemini Code Assist IDE extensions will stop serving requests for Google AI Pro and
> Ultra, as well as those using it free of charge using Gemini Code Assist for individuals."

https://developers.google.com/gemini-code-assist/docs/deprecations/code-assist-individuals (page "Last updated
2026-12-05 UTC"):
> "As part of the deprecation, you can no longer use the Login with Google option to access the IDE extensions or
> Gemini CLI."

What remains on Gemini CLI is Code Assist Standard and Enterprise (organization sign-in) and API keys. It documents
headless mode ("a programmatic interface to Gemini CLI") and `gemini --acp` ("designed for programmatic control").
Its terms bar only "Directly accessing the services powering Gemini CLI" from other software, not driving the CLI.

### 1.5 Gemini Code Assist: individuals, Standard and Enterprise

https://developers.google.com/gemini-code-assist/resources/privacy-notices ("Last updated 2026-10-09 UTC") now lists
only:
> "Gemini Code Assist Standard and Enterprise editions: Terms of Service [https://cloud.google.com/terms] and Privacy
> Notice"

**Individuals.** https://developers.google.com/gemini-code-assist/resources/privacy-notice-gemini-code-assist-individuals
opens:
> "Gemini Code Assist IDE Extensions and Gemini CLI will stop serving requests for Gemini Code Assist for individuals,
> Google AI Pro, and Google AI Ultra tiers starting June 18, 2026."

The tier is shut down.

**Standard and Enterprise.** These fall under Google Cloud terms and are being sunset. From
https://developers.google.com/gemini-code-assist/docs/deprecations and
https://docs.cloud.google.com/gemini/docs/codeassist/sunset:
> "Starting October 9, 2026, you can no longer purchase new Gemini Code Assist Standard or Enterprise subscriptions."

Annual renewals end 2027-01-31 and monthly renewals end 2027-12-31. The pages add:
> "Going forward, agentic coding assistance will be available through Antigravity, which is included in Gemini
> Enterprise editions."

Neither page addresses third-party apps. For OAuth use in other tools, the Gemini CLI clause in 1.4 applies, and per
Google's 2026-02-27 post (3.1), "bans for Antigravity usage also blocked access to Gemini CLI and Gemini Code Assist".

### 1.6 Google AI Pro and Ultra subscriptions

**Google One Additional Terms of Service**, https://one.google.com/terms-of-service ("Last Modified: October 1, 2026").
The terms have no clause on third-party apps; they defer to each benefit's terms:
> "Google One also offers subscription plans and AI credits for paid access to certain AI features built by Google.
> Your use of additional Google or third-party benefits is governed by the terms of service applicable to such
> benefits."
> "You may not sell or transfer AI credits to another user or account, or attempt to sell or transfer AI credits."
> "AI credits are only redeemable for the specified AI features within the Google ecosystem."

**Google Terms of Service**, https://policies.google.com/terms ("Effective July 30, 2026"), the "Universal Terms" that
Antigravity builds on:
> "You must not abuse, harm, interfere with, or disrupt our services or systems — for example, by: […] spamming,
> hacking, or bypassing our systems or protective measures […] providing services that encourage others to violate
> these terms"
> "Google may suspend or terminate your access to the services or delete your Google Account if any of these things
> happen: you materially or repeatedly breach these terms, service-specific additional terms, or policies"

**Google AI Ultra benefits**, https://support.google.com/googleone/answer/16286513:
> "Based on your specific Google AI Ultra plan, you get 5x or 20x usage quota in Gemini and Google Antigravity compared
> to the Google AI Pro plan."
> "Google Cloud credits: Depending on your Ultra tier, Google Cloud credits are included each month."
> "Important: You can't share the Google Developer Program premium benefit with the members of your family group."

### 1.7 Gemini API and Google AI Studio terms

**Gemini API Additional Terms of Service**, https://ai.google.dev/gemini-api/terms (redirects to
https://aistudio.google.com/docs/terms), "Effective March 23, 2026". The archive's newest earlier version is December
18, 2025, so nothing has changed since 2026-11-01.
> "Use of Google AI Studio and Gemini API is for developers building with Google AI models for professional or business
> purposes, not for consumer use."
> "Any Services that are offered free of charge like direct interactions with Google AI Studio or unpaid quota in Gemini
> API are unpaid Services"
> "When you use Unpaid Services […] Google uses the content you submit to the Services and any generated responses to
> provide, improve, and develop Google products and services and machine learning technologies"
> "Your access to Gemini API is a "Paid Service" only when accessing the API through a Cloud Project associated with an
> active billing account."
> "When you use Paid Services […] Google doesn't use your prompts […] or responses to improve our products"

**Google APIs Terms of Service**, https://developers.google.com/terms ("Last modified: November 9, 2021"):
> "You will only access (or attempt to access) an API by the means described in the documentation of that API. If
> Google assigns you developer credentials (e.g. client IDs), you must use them with the applicable APIs. You will not
> misrepresent or mask either your identity or your API Client's identity when using the APIs or developer accounts."
> "You agree to, and will not attempt to circumvent, such limitations documented with each API."
> "Developer credentials (such as passwords, keys, and client IDs) are intended to be used by you and identify your API
> Client. You will keep your credentials confidential and make reasonable efforts to prevent and discourage other API
> Clients from using your credentials. Developer credentials may not be embedded in open source projects."

Using another app's OAuth client (Antigravity's, Gemini CLI's, or a pilot app's) from our own program would
"misrepresent or mask […] your API Client's identity".

The API is programmatic by design. A person's own key in a third-party agent is Google's recommended route: the Gemini
CLI FAQ in 1.4, the Antigravity FAQ in 1.2, and the pilot page in 2.1.

## 2. Official routes for a third-party app to use the person's plan

### 2.1 "Use your Google AI Ultra plan in eligible coding agents": the only sign-in route

https://aistudio.google.com/docs/google-ai-plan-in-other-apps (Markdown twin at `….md`; https://ai.dev/connect
redirects here). The earliest Wayback capture is 2026-12-09 20:04 UTC. Coverage dates the launch to 2026-12-09, via a
Google AI Studio post on X, status 2130800978324578457.

> "Use your personal Google AI Ultra plan to access Gemini 4 models inside eligible third-party coding tools and agents.
> During this fixed 30-day pilot (through January 9, 2027), Ultra subscribers receive an added monthly allowance with
> zero impact on existing usage limits in the Gemini app, Google AI Studio, or Google Antigravity."
> "Eligible apps, model availability, quotas, eligible plans, and future pilot duration may change based on what we
> learn."
> "To get started, open an eligible coding agent's model provider settings, select **Google AI Ultra plan**, and connect
> the personal Google Account (`@gmail.com`) linked to your subscription."
> "You can connect your personal Google AI Ultra plan in these officially listed eligible apps:" Amp (Amp Frontier),
> fx (Vercel), Hermes Agent (Nous Research), omp (Stencil Labs), OpenClaw (OpenClaw Foundation), OpenCode (Anomaly), Pi
> (Earendil).
> "Only connect your Google AI Ultra plan to the officially listed eligible apps above. Using your subscription in
> unlisted apps, unofficial plugins, or proxies may result in permanent loss of access to this feature."
> "No. Only connect your Google AI Ultra plan to the officially listed eligible apps on this page (Amp, fx from Vercel,
> Hermes Agent, omp, OpenClaw, OpenCode, and Pi). Using unlisted apps, unofficial plugins, or proxies violates our Terms
> of Service and may result in permanent loss of access to this feature. For any other coding tool, connect a Gemini
> API key."
> "No. This pilot is available only to personal Google AI Ultra subscribers."
> "Confirm the consent screen shows the eligible app's name and logo, then select **Connect** to grant inference-only
> access to Gemini models on your plan."
> "Google binds each connection session to the machine where you start setup. Copying a saved credential file to
> another machine does not work."
> "Google requires reconnecting every 7 days to renew access."
> "**Inference-only Gemini plan permission** to run Gemini model requests that you start in that app on your device."
> "**Data terms**: Requests made with your Google AI Ultra plan in eligible third-party apps follow the Gemini API
> Additional Terms of Service for Unpaid Services. Prompts, code context, tool calls, and responses may be logged and
> used to improve and develop Google products and models."
> "Connecting your Google AI Ultra plan in eligible apps does not support Google Search grounding (`google_search`),
> server-side Deep Research, File Search, image generation, or text-to-speech (TTS)."
> "Reusing a Google Antigravity login, OAuth token, or unofficial plugin or proxy outside the official Antigravity
> runtime violates the Google Antigravity Additional Terms of Service, even inside an eligible app."

It names one integration that needs no pilot:
> "You don't need this pilot to use T3 Code. T3 Code runs the official Google Antigravity runtime over the Agent Client
> Protocol (ACP)."

**Mechanism.** No Google page documents the scope or the client registration. Pi's open-source code (PR #12614,
merged 2026-12-09, https://github.com/earendil-works/pi/pull/12614) shows:
- A Google "Desktop app" OAuth client per app, with PKCE and DPoP (RFC 9449).
- Scopes `openid email profile https://www.googleapis.com/auth/generative-language.peruserquota`.
- Its own comments: the client is "approved by Google for pi only. Forks and other apps must register their own
  client", and "Google approves each app's client separately and does not allow one app to use another's".

Google's OAuth scope list (https://developers.google.com/identity/protocols/oauth2/scopes) lists no Generative Language
scope.

**How to join: none published.** A forum post of 2026-12-10, "How can third-party coding agent developers apply for the
next cohort of Google AI Ultra (ai.dev/connect)?" (topic 211743), had no answer when fetched. A forum support reply of
2026-10-19 (affiliation unverified) said "there is no partner OAuth program for consumer Google One AI plans".

### 2.2 Plan-funded API credits: a key, not a sign-in

https://aistudio.google.com/docs/google-ai-plans:
> "Both plans also include monthly promotional Google Cloud credits from the Google Developer Program. You can claim
> these credits in AI Studio and apply them to any paid Gemini API key."
> "Each monthly grant lasts 12 months and works with your paid Gemini API keys in Playground, Build mode, external
> applications, and other Google Cloud services."
> "Monthly API credits": "AI Pro […] $10/month"; "AI Ultra […] $40/month (Ultra 5x) or $100/month (Ultra 20x)"
> "Monthly API credits are issued only to the primary subscriber's Google Account and can be applied to a single Cloud
> Billing account."
> "Google AI plans do not include subscription quota for agents like Deep Research or Antigravity Preview. These
> features require a paid API key, which can draw from your claimed API credits."

The key is the person's own and falls under Paid Services: no training on prompts. A $5 Prepay deposit is needed for a
new billing account.

### 2.3 The person's own unmodified Antigravity, driven by our program

Clause 6 and the FAQ in 1.1 and 1.2. The pilot page lists the official integrations as "Agent Client Protocol (ACP)
in supported editors and apps like T3 Code, or CLI headless mode". This uses the person's Antigravity quota, so the
plan pays, but `agy` runs the loop: clause (b) forbids using it as "a raw model proxy for an external agent loop".

A forum support reply of 2026-12-09 (affiliation unverified), on a local open-source harness that "spawns the official
agy binary as worker processes":
> "Yes—under the current Terms of Service and FAQ, running the unmodified official agy binary in headless mode (agy -p)
> as a child process from a local single-user harness is permitted on Google AI Pro and Ultra plans. Running multiple
> agy processes in parallel or unattended does not change this, though Google does not endorse or provide support for
> third-party harnesses."

### 2.4 Not routes to the plan

- **The Antigravity SDK** takes API keys, ADC or local models only (1.3).
- **Gemini API OAuth** (https://aistudio.google.com/docs/oauth) needs "A Google Cloud project" and bills that project.
- **The Gemini CLI consumer sign-in** has been removed (1.4).

## 3. Enforcement

### 3.1 Confirmed by Google (primary)

| Date | What | Source |
|---|---|---|
| 2026-02-26 | Antigravity v1.19.6: "Account Remediation Pathway: Introduced a formal remediation process for accounts suspended due to Terms of Service violations." | https://antigravity.google/docs/changelog/ (links the @antigravity X post 2027435365275967591) |
| 2026-02-27 | Jack Wotherspoon (Developer Experience @ Google DeepMind), "Addressing Antigravity Bans & Reinstating Access" (quotes below) | https://github.com/google-gemini/gemini-cli/discussions/20632 |
| 2026-03-12 | Forum post by a Google staff account (title "Google", group google, admin), "Update on Antigravity ToS Ban!" (quotes below) | https://discuss.ai.google.dev/t/update-on-antigravity-tos-ban/131424 |
| 2026-09-30 to 12-03 | Antigravity changelog entries on the ban itself: "Improved the sign-in error shown to accounts blocked for a Terms of Service violation, which now includes a link to submit an appeal." (release of 2026-09-30); "Fixed an issue where accounts blocked during a model request did not see the full-screen appeal page while cached sign-in status was still active." (v2.38.0, 2026-12-03) | https://antigravity.google/docs/changelog/ |
| from ~2026-12-01 | The terms themselves: "Violations may result in suspension of your Antigravity access with an appeal path for re-enablement." | 1.1 |

The 2026-02-27 GitHub discussion:
> "Over the past week, we saw reports from Gemini CLI users experiencing account disruptions. These were the result of
> a series of **Antigravity bans** rolled out to address violations of the Antigravity Terms of Service (ToS),
> specifically the use of 3rd party tools or proxies to access Antigravity resources and quotas."
> "Because of the backend layer where abuse prevention occurs, bans for Antigravity usage also blocked access to
> **Gemini CLI** and **Gemini Code Assist**."
> "In coordination with Antigravity we are conducting a **system-wide automated unban** for accounts recently flagged
> for breaking ToS."
> "If an account is flagged for a second violation of ToS, it will be permanently banned."
> "Using third-party software, tools, or services to harvest or piggyback on Gemini CLI's OAuth authentication to
> access our backend services is a direct violation of Gemini CLI’s applicable terms and policies."

The 2026-03-12 forum post:
> "We are also un-banning every single user affected by the initial wave of ToS bans, as if they were never banned to
> begin with, so that we can start fresh."
> "To maintain the integrity of Antigravity and ensure a great user experience for everyone, using third-party tools
> with your Antigravity login remains against our terms."

### 3.2 Google staff on X, as reported by the press

- **2026-02-22/23, Varun Mohan (leads Antigravity).** The Register, 2026-02-23:
  https://www.theregister.com/2026/02/23/google_antigravity_compute_burden/. VentureBeat, 2026-02-23:
  https://venturebeat.com/orchestration/google-clamps-down-on-antigravity-malicious-usage-cutting-off-openclaw-users.
  Quoted:
  > "We've been seeing a massive increase in malicious usage of the Antigravity backend"
  > "It is not intended to use the Antigravity backend as a proxy for other products"
  > "We needed to find a path to quickly shut off access to these users that are not using the product as intended."
  > "We understand that a subset of these users were not aware that this was against our ToS"
- **2026-02-27, @antigravity.** "To the builders: we heard you." The same words appear in the confirmed 2026-03-12
  forum post.
- **2026-11-29/30, @NewsFromGoogle and Sundar Pichai.** A widely shared account lock was "not the result of
  Antigravity or Gemini usage" (InfoWorld, 2026-12-02); it was caused by "automated account security signals, not
  Antigravity usage" (Pichai, as quoted at https://flaviocopes.com/google-ai-account-bans/, updated 2026-12-09).
- **2026-11-30/12-01, Varun Mohan, announcing the new terms.** "We've updated them to be more clear about what's
  acceptable use" (Android Authority, 2026-12-01:
  https://www.androidauthority.com/google-antigravity-terms-changes-account-ban-3741555/). Also "would only impact AGY
  access with an appeal path for reenablement" (flaviocopes).
- **2026-12-02, Patrick Loeber (Google DeepMind).** A third-party-harness launch "not today but very soon"
  (flaviocopes only: treat as unconfirmed). Borne out by the 2026-12-09 pilot.

### 3.3 User reports (not confirmed by Google)

- **2026-02-11.** OpenClaw issue #14203 (https://github.com/openclaw/openclaw/issues/14203) quotes the Gemini CLI
  error: "Gemini has been disabled in this account for violation of Terms of Service."
- **2026-02-14 onward.** Forum threads 123015 and 124508 report Ultra and Pro accounts disabled after OpenClaw or
  OpenCode use of Antigravity OAuth.
- **2026-11-19.** A forum user: "my Antigravity AI Pro account was banned for being used in OpenCode" (topic 202355).
- **2026-12-04 to 12-09.** Comments on gemini-cli discussion #20632 report new suspensions with "This service has been
  disabled in this account for violation of Terms of Service. Please submit an appeal to continue using this product.
  Submit Appeal: https://antigravity.google.com/appeal". One of them (2026-12-06): "I just use the regular ACP which
  seems to be within TOS".
- **2026-12-10.** Forum topic 211789: suspended since 2026-12-05 while running "the official, unmodified Antigravity
  CLI (agy.exe […]) in headless mode, “agy -p”, called as a subagent from Claude Code". That use is now explicitly
  permitted, so enforcement may lag the terms.

### 3.4 Forum support replies, affiliation unverified

These replies quote an appeal limit: "One-Time Appeal Policy: Each account is eligible for only a single appeal
remediation, and repeat violations after a previous reinstatement result in a permanent suspension." (2026-11-09 and
after.) Google's own 2026-02-27 post says the same of a second violation.

Before 2026-12-01 they contradicted each other:
- **2026-10-08.** "Running the official agy program from your app […] for your own development work is fine".
- **2026-10-19.** On a paid desktop app running the unmodified CLI: "no, this is not permitted under consumer plans,
  and it can get your users’ Google accounts suspended".
- **2026-11-09.** On Claude Code invoking `agy -p`: "violates Section 6 of the Terms of Service".
- **2026-12-09.** The same setups are "permitted".

## 4. Comparison: OpenAI and xAI

**OpenAI, "Sign in with ChatGPT" with ChatGPT plan usage.** A documented, open program.

https://developers.openai.com/siwc/token-sharing-open-source:
> "ChatGPT plan usage is an optional capability within Sign in with ChatGPT. In addition to identity scopes, your
> open-source app can request permission to use the user’s ChatGPT plan for eligible Responses API requests."
> "These docs explain ChatGPT plan usage for open-source and locally hosted apps. If you’re interested in offering it
> in a paid or remotely hosted app, complete the interest form."
> "A single client can have multiple hosts for the same user and workspace. For example, the same user’s laptop and
> self-hosted VM can use one issued `client_id` for that workspace to share ChatGPT plan usage settings and limits,
> while each has its own host ID."

…/self-hosted-vms:
> "Transfer the selected registration's protected credential file to the tool's documented VM path over a secure
> channel such as SSH."

Terms of Use (https://openai.com/policies/row-terms-of-use/, "Effective: January 1, 2026"):
> "You may not share your account credentials or make your account available to anyone else"

**xAI, Grok plans in third-party apps.** Announced per app, with no published program or application.

https://grok.com/news/grok-opencode (21 May 2026):
> "Use your SuperGrok or X Premium subscription inside OpenCode."
> "More open-source agents and integrations are coming soon."

https://grok.com/news/grok-hermes (15 May 2026):
> "Connecting Grok to your Hermes agent is available on every tier."

Terms (https://spacexsi.com/legal/terms-of-service, "Last Updated: October 27, 2026"):
> "You may not share your account credentials or make your account available to anyone else"

Acceptable Use Policy (https://spacexsi.com/legal/acceptable-use-policy, "Effective: August 14, 2026"):
> "Accessing the Services through unauthorized automated or non-human means, whether through a bot, script, or
> otherwise"

**How the three compare:**
- **OpenAI** documents a sign-in any open-source or local app may use, and lets one login span a person's hosts.
- **xAI** names apps and publishes the sign-in those apps use.
- **Google** now does what xAI does for seven named apps, for Ultra only and only for 30 days. It binds each login to
  one machine and keeps the data terms that allow training. Everywhere else it confines the plan to Google's own
  runtime.

## 5. What changed since 2026-11-01

1. **Antigravity terms, sixth bullet.** Rewritten between 2026-11-28 09:50 and 2026-12-01 17:13 UTC (1.1).
   - Old: "using the Service in connection with products not provided by us" and "Using third party software, tools,
     or services to access the Service […] is a breach", with "suspension or termination of your Antigravity and/or
     Gemini CLI accounts".
   - New: three specific prohibitions, explicit permission for ACP wrappers, tool and subagent calls, headless mode and
     extensions, and a penalty limited to "suspension of your Antigravity access with an appeal path".
   - Between 2026-12-01 and 2026-12-05: "third-party UI" became "third-party user interface", and the enterprise scope
     paragraph was rewritten.
   - Between 2026-10-30 and 2026-11-28: a Remote Agents data-deletion sentence was added.
2. **Antigravity FAQ.** Rewritten between 2026-11-28 09:51 and 2026-12-01 05:06 UTC. The old answer, headless `agy -p`
   "is intended for direct scripting and CI workflows. Wrapping agy inside third-party coding agents or applications
   […] is not supported under consumer plans", became "Yes […] is permitted". The Ultra-pilot paragraph was added
   after 2026-12-09 07:44 UTC.
3. **New, 2026-12-09.** The Google AI Ultra pilot for seven apps, through 2027-01-09 (2.1). The Google AI plans page
   now points to it.
4. **Enforcement.** The 2026-11-28/30 lock scare, with Google's statements that it was not Antigravity-related. The
   appeal page https://antigravity.google.com/appeal is in use (user reports from 2026-12-06). Suspensions are still
   being reported (3.3).
5. **Unchanged since before 2026-11-01:**

   | Document | Date |
   |---|---|
   | Gemini CLI terms and FAQ | 2026-04-10 |
   | Gemini API Additional Terms | effective 2026-03-23 |
   | Google APIs Terms | 2021-11-09 |
   | Google One Additional Terms | 2026-10-01 |
   | Google Terms of Service | effective 2026-07-30 |
   | Code Assist terms page | 2026-10-09 |
   | OpenAI Terms of Use | effective 2026-01-01 |
   | xAI Terms | 2026-10-27 |
   | xAI AUP | effective 2026-08-14 |

   OpenAI's SIWC pages carry the same sentences that DESIGN-COMPUTE §30.3 quoted on 2026-12-03; no archive comparison
   was made for them.
6. **Dated after 2026-11-01, change not identified:**
   - The Code Assist consumer deprecation page shows "Last updated 2026-12-05"; its text still describes the June 18
     shutdown.
   - Google Cloud Service Specific Terms show "Last modified December 7, 2026"; section 33 covers "Antigravity in Gemini
     for business".

## 6. For the design entry

- **"Sign in once, and the plan's models run in sidecar's own Harness on all devices" is not available for Google.**
  - Doing it with Antigravity's login breaks (a) and (b), and Google enforces both.
  - The only Google sign-in that feeds a third-party loop (2.1) is limited: Ultra only, seven named apps, ending
    2027-01-09, unknown after.
  - Its credentials are bound to one machine and renewed every 7 days, and cannot be copied. That rules out EVS-sealed
    sharing.
  - Its requests fall under Unpaid Services terms, so Google may train on them, which conflicts with I-2 and the
    privacy promises.
  - sidecar could not use another app's client (Google APIs Terms, 1.7), and Google publishes no way to apply.
- **The §7.12 approach of the person's own open `agy` session is now plainly within the terms.** That means hooks, MCP,
  skills, `agy -p` and `agy acp` on the person's own devices, under their own agy sign-in, each running whole tasks with
  its own loop. DESIGN-COMPUTE §30.3's Google row ("no Antigravity login here; §7.12's open sessions") still fits, and
  its quote is still current.
  - Third-party ACP clients get Gemini models only.
  - One user reports a ban for exactly this use after 2026-12-01, so the disclosure should say so.
- **A fully compliant "Google" provider in sidecar's own loop is a person's own Gemini API key.** Pro and Ultra fund it
  with monthly credits ($10, $40, $100). It falls under Paid Services terms, with no training.

## Sources

Fetched 2026-12-10 unless noted.

Google, Antigravity:
- https://antigravity.google/terms
- https://antigravity.google/docs/faq/
- https://antigravity.google/docs/cli/headless/
- https://antigravity.google/docs/cli/acp/
- https://antigravity.google/docs/ide/extensions/acp/
- https://antigravity.google/docs/install/
- https://antigravity.google/docs/remote-control/
- https://antigravity.google/docs/sdk/authentication/
- https://antigravity.google/docs/sdk/overview/
- https://antigravity.google/docs/plans/
- https://antigravity.google/pricing/
- https://antigravity.google/product/antigravity-sdk/
- https://antigravity.google/docs/changelog/
- https://antigravity.google/docs/learn/permissions-and-unattended-runs/

Wayback captures:
- https://web.archive.org/web/20261030214112/https://antigravity.google/terms
- https://web.archive.org/web/20261128095024/https://antigravity.google/terms
- https://web.archive.org/web/20261201171334/https://antigravity.google/terms
- https://web.archive.org/web/20261205043332/https://antigravity.google/terms/
- https://web.archive.org/web/20261104194439/https://antigravity.google/docs/faq
- https://web.archive.org/web/20261128095111/https://antigravity.google/docs/faq
- https://web.archive.org/web/20261201050611/https://antigravity.google/docs/faq
- https://web.archive.org/web/20261209074416/https://antigravity.google/docs/faq

Google, Gemini CLI and Code Assist:
- https://geminicli.com/docs/resources/tos-privacy/
- https://geminicli.com/docs/resources/faq/
- google-gemini/gemini-cli at `35ffa2f5c` (2026-12-09): docs/resources/tos-privacy.md, docs/resources/faq.md,
  docs/get-started/authentication.mdx, docs/cli/headless.md, docs/cli/acp-mode.md
- Commits 83a3851df, 6a0f4d3bd and e09410b6e (via `gh api`)
- https://github.com/google-gemini/gemini-cli/discussions/20632 (2026-02-27, with comments to 2026-12-09)
- https://developers.googleblog.com/an-important-update-transitioning-gemini-cli-to-antigravity-cli/ (2026-05-19)
- https://developers.google.com/gemini-code-assist/docs/deprecations/code-assist-individuals
- https://developers.google.com/gemini-code-assist/docs/deprecations
- https://docs.cloud.google.com/gemini/docs/codeassist/sunset
- https://developers.google.com/gemini-code-assist/resources/privacy-notices
- https://developers.google.com/gemini-code-assist/resources/privacy-notice-gemini-code-assist-individuals

Google, AI Studio and Gemini API:
- https://aistudio.google.com/docs/google-ai-plan-in-other-apps (and https://ai.dev/connect)
- https://aistudio.google.com/docs/google-ai-plans
- https://aistudio.google.com/docs/terms (from https://ai.google.dev/gemini-api/terms)
- https://aistudio.google.com/docs/terms-archive/index
- https://aistudio.google.com/docs/oauth
- https://aistudio.google.com/docs/partner-integration
- https://aistudio.google.com/llms.txt
- https://developers.google.com/terms
- https://developers.google.com/identity/protocols/oauth2/scopes

Google, policies, Google One and Cloud:
- https://policies.google.com/terms
- https://policies.google.com/terms/generative-ai
- https://policies.google.com/terms/generative-ai/use-policy
- https://one.google.com/terms-of-service
- https://support.google.com/googleone/answer/16286513
- https://cloud.google.com/terms/service-terms

Google AI Developers Forum (JSON via `/t/<id>.json`):
- staff: 131424
- support replies and user posts: 189889, 190447, 199021, 187536, 175462, 175577, 200310, 201491, 202355, 207032,
  208261, 208377, 209003, 210470, 210790, 207703, 211743, 211789, 123015, 124508, 130338, 130360

Eligible apps' code and issues:
- https://github.com/earendil-works/pi/pull/12614 (merged 2026-12-09)
- https://github.com/openclaw/openclaw/issues/14203
- https://github.com/pingdotgg/t3code/discussions/23268

Press (for X posts):
- The Register, 2026-02-23
- VentureBeat, 2026-02-23
- MetricNexus (2026-03-02, updated 2026-11-09)
- 9to5Google, 2026-11-30
- Android Authority, 2026-12-01
- InfoWorld, 2026-12-02
- Mango Developer, 2026-12-02
- flaviocopes.com, updated 2026-12-09

OpenAI:
- https://developers.openai.com/siwc (and `.md`)
- https://developers.openai.com/siwc/token-sharing-open-source.md
- …/self-hosted-vms.md
- …/profiles-and-sessions.md
- https://openai.com/policies/row-terms-of-use/

xAI:
- https://grok.com/news/grok-opencode
- https://grok.com/news/grok-hermes
- https://spacexsi.com/legal/terms-of-service
- https://spacexsi.com/legal/acceptable-use-policy

Not fetched:
- x.com posts (HTTP 402); fetching them through a third-party mirror was refused.
- archive.ph (unreachable).
