# Google AI plans (Plus, Pro, Ultra) and how Google treats the data: research notes

Fetched 2026-12-10 between 07:38 and 07:52 UTC, from Google's own plan pages, terms, privacy notices, help-center
articles, docs and blog posts. Searches named only the products. Each quote is copied from the page text (whitespace
normalised). Source IDs [S#] map to the source list at the end, which gives the URL, the fetch time and the page's own
"last updated" date where it shows one. Raw HTML/markdown, extracted text and the fetch log were kept with the research,
outside the repository.

Model names: as of this date Google's pages name the current Gemini models **Gemini 4 Hydrogen** (fast), **Gemini 4
Neon** (frontier, fast) and **Gemini 4 Carbon** (strongest). "Gemini 3.x Pro" and "Deep Think" are no longer how the
consumer plans are described (see 1.3).

---

## 0. The short answer for the design

* Google AI Plus, Pro and Ultra are sold **only to personal Google Accounts**. A Workspace (work/school) account cannot
  buy them [S11].
* There are exactly three Google-sanctioned ways to use a person's own Google AI plan outside Google's apps:
  1. **Run Google's own, unmodified Antigravity harness** (Antigravity CLI headless `agy -p`, or ACP) as a tool or
     subagent of another harness. Allowed on every personal plan (Free, Plus, Pro, Ultra) [S16][S17].
  2. **The Google AI Ultra third-party coding agents pilot**: 30 days, through **January 9, 2027**, **seven listed apps
     only** (Amp, fx, Hermes Agent, omp, OpenClaw, OpenCode, Pi), Ultra plan managers only, separate monthly
     allowance [S26][S31]. Unlisted apps: "may result in permanent loss of access to this feature" [S26].
  3. **A Gemini API key**, which can draw on the plan's **monthly Google Cloud credits** (Pro $10, Ultra 5x $40,
     Ultra 20x $100) [S27].
* Forbidden: using Antigravity (or Gemini CLI) OAuth tokens or entitlements directly in third-party software,
  repurposing the harness as a raw model proxy, or pooling entitlements across users [S16][S17][S39].
* Data: on a personal account, Google keeps and can use every conversation. Gemini app chats train Google's models
  **by default**, with human review of a subset. Antigravity "Interactions" are used to improve Google's models, and
  employees and contractors can review them, unless the person turns **Enable Telemetry** off. Pilot traffic falls
  under the Gemini API **Unpaid** terms (logged, used to improve, human review), except in the EEA, Switzerland and
  the UK, where those terms apply the Paid data-use rules (my reading of the terms; see 2.3). A **paid** API key or a Workspace/Cloud contract means no
  training on prompts.

---

## 1. Plans

### 1.1 The tiers and US prices

The Gemini subscriptions page (US, 2026-12-10) [S10]:

| Plan | US price | Headline model | Storage |
|---|---|---|---|
| Free | "$0 per month with a Google Account" | (Auto / Hydrogen) | 15 GB |
| Google AI Plus | "$4.99 per month" | "Gemini 4 Hydrogen for everyday help" | 400 GB |
| Google AI Pro | "$19.99 per month" (Google One calculator: "Monthly ($19.99)", "Annual ($199.99)" [S11]) | "Gemini 4 Neon for deeper analysis" | 5 TB |
| Google AI Ultra 5x | "$99.99 per month" | "Gemini 4 Carbon for coding & complex work" | 20 TB |
| Google AI Ultra 20x | "$199.99 per month" | same | 30 TB |

* Ultra on the Google One page: "$99.99/mo - Ultra plans are billed monthly only" [S11].
* Ultra's two tiers come from May 2026: "We are now introducing a new $100/month Google AI Ultra plan for users with
  lighter, regular development needs, and reducing the price of our top-tier AI Ultra plan from $250 to $200 per
  month." [S23]
* Business (not personal) pricing on the same page: Team Standard "Starting at $20 … USD per seat per month, billed
  annually. $25 if billed monthly."; Team Premium "$100 … $125 if billed monthly. Coming soon."; Enterprise "$30 … $35
  if billed monthly." [S10]

### 1.2 Prices by region (monthly, as each country page showed them on 2026-12-10)

From the gemini.google country pages [S10]:

| Country | Plus | Pro | Ultra 5x | Ultra 20x |
|---|---|---|---|---|
| United States | $4.99 | $19.99 | $99.99 | $199.99 |
| United Kingdom | £4.49 | £18.99 | £79.99 | £189.99 |
| Germany / France | €4,99 | €21,99 | €99,99 | €219,99 |
| Switzerland | CHF5 | CHF17 | CHF100 | CHF170 |
| Canada | 6.99 $CA | 26.99 $CA | 139.99 $CA | 279.99 $CA |
| Australia | $7.99 AUD | $32.99 AUD | $149.99 AUD | $329.99 AUD |
| India | ₹399 | ₹1,950 | ₹6,500 | ₹19,500 |
| Japan | ￥725 | ￥2,900 | ￥14,500 | ￥32,000 |
| South Korea | ₩7,500 | (no price shown on the page) | ₩119,000 | ₩300,000 |
| Brazil | R$ 24,99 | R$ 96,99 | R$ 779,9 | R$ 999,9 |
| Mexico | MXN 99 | MXN 395 | MXN 1,999 | MXN 3,949 |
| Indonesia | Rp 75.000 | Rp 309.000 | Rp 1.579.000 | Rp 3.399.000 |
| Singapore | SGD 6.98 | SGD 28.99 | SGD 139.99 | SGD 289.98 |

Prices include whatever local tax the page shows; the pages do not say. Annual billing was seen only for Pro in the US.

### 1.3 What each plan includes for developers and agents

**Google Antigravity** (Google's agent platform: desktop App, CLI `agy`, IDE extensions, Python SDK; it replaced Gemini
CLI and Code Assist for consumers, see below).

Plans doc [S13]:

> "The plans on this page apply to personal Google Accounts. Google Workspace plans don’t include Antigravity plans or
> higher rate limits."

(The page's bullet lists are reproduced as bullets; each bullet is exact.)

> All plans receive the following baseline features:
> - Use of Gemini models, including Gemini 4 Hydrogen, as the core agent model
> - Unlimited Tab completions
> - Access to all product features, such as scheduled tasks and the CLI

> Google AI Ultra subscribers receive the following benefits:
> - The highest, most generous quota, refreshed every five hours
> - The highest weekly rate limits
> - Full access to frontier Gemini models and third-party partner models

> Paid Google AI Pro subscribers (and trials bundled with eligible premium devices) receive the following benefits:
> - A high, generous quota, refreshed every five hours until the weekly limit is reached
> - A higher weekly rate limit
> - Access to frontier Gemini models—including Gemini 4 Neon, Gemini 4 Carbon, and Gemini 4 Hydrogen—within your
>   shared Gemini quota, plus paid-tier third-party models (refer to Models for availability)

> Google AI Pro trial subscribers (standard free and promotional trials) receive different entitlements from paid
> Google AI Pro plans:
> - A lower quota entitlement and a more limited set of models (including Gemini 4 Hydrogen) than paid Google AI Pro
>   subscriptions, subject to available capacity

> Free and Google AI Plus users (not on Google AI Pro or Ultra plans) receive the following benefits:
> - A meaningful quota, refreshed weekly
> - A weekly rate limit
> - Access to Gemini 4 Hydrogen

> "The baseline rate limits are primarily determined by available capacity and exist to prevent abuse. Under the hood,
> the rate limits correlate with the amount of work done by the agent … Usage limits for this service are subject to
> modification."

Ratios (May 2026 post) [S23]: "The $100/month Ultra plan has a rate limit of 5X worth of tokens compared to the
$20/month Pro plan, and the $200/month Ultra plan has a rate limit of 20X worth of tokens compared to the $20/month
Pro plan." Gemini models share one pool "drawn down according to API pricing"; "Because of capacity limitations for
non-Gemini models, they remain on a separate fixed rate limit." CLI `/usage`: "The models in a group share a weekly
limit and a five-hour limit." [S22] **Google publishes no absolute numbers.**

Overages: "Users on Google AI Pro or Ultra plans can use purchased AI credits … AI credits are consumed at standard
Gemini Enterprise consumption pricing." [S13] AI credits are not supported in Japan for Gemini Apps, Flow or
Antigravity [S9].

Bring your own key: "If you have a personal Google Account, you can use your own Gemini API key from Google AI Studio
to bill local conversation model usage directly at Gemini Developer API pricing instead of using your Antigravity plan
quota" (App v2.38.0+; CLI `modelProvider: "gemini"`) [S13].

**Models in Antigravity by plan** (Models doc table [S15], pricing page [S14]):

| Model | Free & Plus | Pro (paid) | Ultra | Enterprise |
|---|---|---|---|---|
| Gemini 4 Neon | no | yes (paid, or device trials) | yes | yes |
| Gemini 4 Carbon | no | yes (paid, or device trials) | yes | yes |
| Gemini 4 Hydrogen | yes | yes | yes | yes |
| Orchestrator (planner + executor) | no | yes | yes | yes (Carbon + Hydrogen only) |
| Gemini 4 Argon, 3.8/3.7/3.6 Flash, 3.1 Pro | no | no | no | yes |
| Claude Sonnet 5.5 (thinking) | no | yes (non-trial only) | yes | yes (admin opt-in) |
| Claude Opus 5.5 (thinking) | no | yes (non-trial only) | yes | yes (admin opt-in) |

* Gemini 4 Neon: "Context window: Up to 512K tokens." [S15]
* Third-party models: the Ultra help page says "AI Ultra members get the highest usage limits for Gemini, remote
  agents, and other Vertex AI Model Garden models (e.g., Claude Sonnet) within the Antigravity platform." [S6] The
  Antigravity terms say: "If you select a third party or open source model as your main agent model, you will be
  subject to the terms of that model. For Anthropic specifically, you agree to be bound by its terms and conditions
  found at https://www.anthropic.com/legal/commercial-terms." [S17]
* 3.x models remain only in Gemini Enterprise; Gemini 4 Argon is deprecated: "Effective December 15, 2026, all API
  requests to `gemini-4-argon` will automatically route to `gemini-4-carbon`." [S47]

**Gemini CLI and Gemini Code Assist (consumer): ended June 18, 2026.**

> "Starting June 18, 2026, Gemini Code Assist IDE extensions stopped serving requests for the Gemini Code Assist for
> individuals, Google AI Pro, and Google AI Ultra tiers. This also applies to usage of Gemini CLI. As part of the
> deprecation, you can no longer use the Login with Google option to access the IDE extensions or Gemini CLI." [S34]

> "On June 18, 2026, Gemini CLI and Gemini Code Assist IDE extensions will stop serving requests for Google AI Pro and
> Ultra, as well as those using it free of charge using Gemini Code Assist for individuals." [S35]

> geminicli.com banner: "Unpaid tier and Google One users: Gemini CLI was replaced by Antigravity CLI on June 18th,
> 2026." [S39]

Still served: Code Assist Standard and Enterprise licences, and API keys [S35]. Their quota: "Maximum requests per user
per day | Standard | 1500 | Enterprise | 2000" [S37]. Unpaid Gemini API key: "250 maximum model requests / user / day"
[S39]. Code Assist Standard and Enterprise are themselves being sunset: "Starting October 9, 2026, you can no longer
purchase new Gemini Code Assist Standard or Enterprise subscriptions" (annual renewals until January 31, 2027, monthly
until December 31, 2027) [S36].

*Stale pages:* the Gemini CLI repo's `quota-and-pricing.md` (commit of 2026-12-09) still lists "Google AI Pro | 1,500
requests" and "Google AI Ultra | 2,000 requests" [S39]. The Google One help pages still list "Gemini Code Assist: Get
higher quotas…" under Developer Program premium [S6][S7]. Both contradict the deprecation notice above.

**Jules: winding down.**

> "Jules will wind down on December 31, 2026. You have until November 11, 2026 to continue finishing up sessions.
> After November 11, 2026, we will be turning Jules to read-only until the end of the year." (Jules Turndown, October
> 29, 2026) [S40]

Jules was on the Pro and Ultra plan pages on Oct 27, 2026 [S46], and it is gone now [S10]. Its last published limits
were Free 15 tasks/day and 3 concurrent, Pro 100 and 15, Ultra 300 and 60 [S40].

**Deep Think**: no current Google plan, help or model page lists Deep Think (2026-12-10). In the Gemini app the
models are Hydrogen, Neon (Pro and up) and Carbon (Ultra only) [S4]. The only mention found is the stale geminicli.com
plans page ("Access to Deep Think for complex reasoning through Gemini App") [S39].

**Google AI Studio and monthly API credits** [S27]:

| Plan | AI Studio daily quota | Model access | Monthly API credits |
|---|---|---|---|
| Free | Modest quota | Gemini 4 Hydrogen | None |
| AI Pro | Higher quota | Gemini 4 Neon, Nano Banana 3, Lyria 3.5 | $10/month |
| AI Ultra | Highest quota | Gemini 4 Carbon and Neon | "$40/month (Ultra 5x) or $100/month (Ultra 20x)" |

> "Each monthly grant lasts 12 months and works with your paid Gemini API keys in Playground, Build mode, external
> applications, and other Google Cloud services." … "Monthly API credits are issued only to the primary subscriber's
> Google Account and can be applied to a single Cloud Billing account. Family plan members and Google AI Plus plans
> are not eligible for Google Developer Program API credits." … "Google AI plans do not include
> subscription quota for agents like Deep Research or Antigravity Preview." [S27]

**Third-party coding agents pilot (Ultra only)** [S26][S31]:

> "Use your personal Google AI Ultra plan to access Gemini 4 models inside eligible third-party coding tools and
> agents. During this fixed 30-day pilot (through January 9, 2027), Ultra subscribers receive an added monthly
> allowance with zero impact on existing usage limits in the Gemini app, Google AI Studio, or Google Antigravity."

* Eligible apps: Amp, fx (Vercel), Hermes Agent (Nous Research), omp (Stencil Labs), OpenClaw, OpenCode, Pi.
  "Only connect your Google AI Ultra plan to the officially listed eligible apps above. Using your subscription in
  unlisted apps, unofficial plugins, or proxies may result in permanent loss of access to this feature."
* Models: `gemini-4-neon`, `gemini-4-carbon`, `gemini-4-hydrogen`, `gemini-3.5-flash-lite`. Not supported: Search
  grounding, server-side Deep Research, File Search, image generation, TTS.
* Limits: "All available models and connected eligible apps draw from one shared monthly third-party quota
  allowance." "Fast tool-calling loops can hit a 1-minute burst limit". "Google requires reconnecting every 7 days to
  renew access." "A usage meter is coming soon." No number is published.
* Mechanics: inference-only OAuth consent naming the partner app; "Google binds each connection session to the
  machine where you start setup. Copying a saved credential file to another machine does not work."
* "Reusing a Google Antigravity login, OAuth token, or unofficial plugin or proxy outside the official Antigravity
  runtime violates the Google Antigravity Additional Terms of Service, even inside an eligible app."

**Gemini app limits** [S3]:

> "Gemini Apps have compute-based usage limits … Your limit refreshes every 5 hours until you reach your weekly
> limit."

| Plan | Limit | Context window |
|---|---|---|
| No plan | Standard limits | 32k tokens |
| AI Plus | 2x higher than standard limits | 128k tokens |
| AI Pro | 4x higher than standard limits | 1 million tokens |
| AI Ultra | "5x or 20x higher than AI Pro limits depending on your subscription" | 1 million tokens |

"If you have a Google AI subscription and reach your limit, you can continue your conversation with Flash-Lite." [S3]
Ultra: "Understand large books and reports with 1,500 pages of file uploads" [S6].

Other per-plan allowances from the comparison table [S10]: Colab compute units Plus 50/mo, Pro 200/mo, Ultra 5x
1,000/mo, Ultra 20x 2,000/mo. Google Flow credits Free "100/mo + 50/day", Plus 200/mo, Pro 1,000/mo, Ultra 5x
10,000/mo, Ultra 20x 25,000/mo. Third-party agents (pilot):
Ultra only.

### 1.4 Family sharing

* Up to 5 family members: "You can share Google One with up to 5 family members." [S8]
* Shared (two consecutive bullets on the page): "Access to AI benefits such as Gemini App, Google Antigravity, Gemini
  Notebook, and other AI features." and "Important: For some products like Google Flow and Google Antigravity, usage
  limits are shared by the entire family group rather than each member having their own separate limit." [S8]
* Not shared, under the heading "Google Developer Program premium:": "This is only available for plan managers. You
  can't share this benefit with the members of your family group." (Colab has the same wording) [S8]
* AI credits: "You can share AI credits with your Google One family group. However, only the plan manager can buy
  additional AI credits" [S9].
* Pilot: "Shared Google Family group plans are not eligible during the pilot." Only "the individual subscriber or the
  paying family plan manager" [S26].
* Family visibility: "other members of (and invitees to) the family group may see your name, photo, email address,
  the devices you have backed up, AI credits consumed, and the amount of storage space you are using." [S12]

### 1.5 Personal accounts versus Google Workspace accounts

* "Only personal Google Accounts can sign up for Google AI plans. Workspace customers can sign up for a Gemini add-on
  to their existing subscription." [S11]
* Antigravity with a Workspace account: "Google Workspace plans don’t currently include Antigravity plans, higher rate
  limits, or AI credits … By default, a Workspace account signed in with Continue with Google gets a limited starter
  quota, unless your Workspace administrator has turned off access for individuals." [S16] The options are a personal
  account, a Google Cloud project (pay per token, Cloud terms, "Telemetry is always off"), or Gemini Enterprise [S20].
* "Google AI Pro and Ultra plans require a personal Google Account." [S14]
* Workspace's AI Ultra add-on is gone: "AI Ultra Access is no longer available for purchase. Only customers who
  purchased this add-on with an annual/fixed-term plan before May 5, 2026, still have access … Your subscription will
  automatically transition to AI Expanded Access on the next subscription renewal after July 7, 2026." [S42]
* The pilot excludes "Google Workspace, Education, or Google AI Ultra for Business" accounts [S26].

---

## 2. How Google treats the data

### 2.1 Personal account, Gemini app (Free, Plus, Pro and Ultra alike)

The Gemini Apps Privacy Notice (last updated November 16, 2026) makes no exception for paid plans; it lists only
"Subscription information: if you have a paid subscription to a Google AI plan, subscription related information."
[S1]

Use and human review [S1]:

> Google uses this data, as described in our Privacy Policy, to:
> - Provide our services
> - Maintain and improve our services
> - Develop new services
> - Personalize our services
> - Customize our services
> - Communicate with you
> - Measure performance
> - Protect Google, our users, and the public
>
> These uses extend to the generative AI models and other machine-learning technologies powering our services.

> "Human reviewers (including trained reviewers from our service providers) review some of the data we collect for
> these purposes. Please don’t enter confidential information that you wouldn’t want a reviewer to see or Google to
> use to improve our services, including machine-learning technologies."

> "A subset of chats are reviewed by human reviewers (including Google’s trained service providers) to help improve
> Google services. … Reviewed chats are retained for up to three years."

> "Chats are disconnected from your account before being sent to service providers."

> "Regardless of your settings, Google uses your chats to respond to you and help protect Google, our users, and the
> public, including with help from human reviewers."

Training control (new "Chat content" setting) [S1]:

> If this setting is on:
>
> Google uses the content of your chats to train generative AI models.
>
> This includes:
> - What you say to Gemini Apps, including your prompts and transcripts of audio
> - What you share with Gemini Apps, like photos, files, audio or video attachments, and screens you ask about
> - Gemini Apps’ responses
> - Tasks and tool calls
> - Info about your location
> - Data from apps you connect to Gemini
> - Related product usage data, like your language and device type
>
> To protect your privacy, chats are separated from your account before being sent to service providers to help
> improve generative AI models.

> "If this setting is off: Your future chats won’t be used to train generative AI models, unless you provide feedback.
> Future chats will be reviewed and used to improve Google services in other ways, and to protect Google, its users,
> and the public. Chats reviewed by service providers are separated from your account and kept for up to 3 years."

> "Your Gemini settings don’t control processing of your chats to create anonymized data to improve Google services."

Defaults [S2]:

> "Important: If you’re 18 or over, History is on by default."

> - To turn on these settings, you must have History on.
> - You can turn these settings on or off at any time
> - "Chat content including text & attachments" is on by default if you are over 18.
> - "Audio and Gemini Live videos & screenshares" is off by default

Retention [S1]:

> "You can change your auto-delete setting in Gemini History from the default of 18 months to 3 months, 36 months, or
> indefinite."

> "Chats reviewed by human reviewers (and related data like your language, device type, location info, or feedback)
> are not deleted when you delete your history. Instead, they are retained for up to three years."

> "Even if Gemini History is turned off, future chats will still be saved for around 2 months and used to respond to
> you, process your feedback, and protect Google, its users, and the public, with help from human reviewers."

> "Temporary chats and chats you have when your History setting is off are retained with your account for around two
> months … Temporary chats are not used to train Google’s AI models. If History is off and you don’t submit feedback,
> Google also does not use your future chats to train generative AI models."

Feedback: "Reviewed by specially trained teams … Retained for up to 3 years. Reviewed feedback, associated
conversations, and related data are retained for up to 3 years, disconnected from your Google Account." [S1]

Ads: "By default, your Gemini Apps chats are not being used to show you ads. If this changes, we will clearly
communicate it to you." It adds "(Coming soon)": if the person connects Gemini chats to Personal Intelligence in AI
Mode, "Gemini chats data may also be used to show you ads" [S1].

EU/UK legal basis: training and improvement rest on "legitimate interests" (e.g. "using chats to improve models"),
not consent [S1].

### 2.2 Personal account, Antigravity (Free, Plus, Pro and Ultra; App, CLI, IDE extensions, SDK)

Antigravity Additional Terms of Service (no date on the page) [S17]:

> "When you use the Service, we record and store your user data, interaction data pertaining to your usage of the
> Service, related metadata connected to the Service, and any feedback you provide (“Interactions”). … You will have
> the option to delete your Interactions. If you would like to request that your Interactions be deleted, you can
> email [Antigravity's support address]."

> "We use Interactions to evaluate, develop, and improve Google and Alphabet research, products, services and machine
> learning technologies. Interactions are collected and used in accordance with this Agreement and the Privacy Policy.
> Google employees and contractors may access, view, review and use Interactions. Please don’t submit confidential
> information or any data you wouldn’t want a reviewer to see or Google to use to improve our products, services and
> machine-learning technologies. If you don’t want your Interactions used in this way, navigate to settings to change
> your preference on how such data is used. Even when your Telemetry is toggled off, Google still uses your data to
> provide the service, process any feedback and help keep Antigravity safe."

Opt-out control [S19]:

> "The Enable Telemetry setting is located in the Settings panel under the Account section. When toggled on,
> Antigravity collects interactions for use in evaluating, developing, and improving Antigravity and models that
> support Antigravity."

> CLI: "Enable Telemetry: When enabled (on), the CLI collects usage data to help Google improve Antigravity. This
> choice is saved with your account instead of in settings.json, and it’s always off for business accounts."

The default state of Enable Telemetry on personal accounts is **not stated** in the docs read. First launch asks the
user to "confirm **Terms & Data Use**" [S48]. FAQ: "Refer to the Terms of Service. You can opt out of data collection
at any point from the Settings panel." [S16] No retention period is stated for Interactions.

Privacy notice that applies [S18]:

> Privacy Policies
> - Google Antigravity Free Tier: Google Privacy Policy
> - Google Antigravity with a Google AI Pro or Ultra subscription: Google Privacy Policy
> - Google Antigravity for business: Google Cloud Privacy Notice
>
> Note: Regardless of subscription type, all product analytics data (e.g., general usage patterns such as feature
> adoption and active user counts) is handled in accordance with the Google Privacy Policy.

The paid Pro and Ultra plans do not change the Antigravity data terms; only "for business" moves to the Cloud notice.

### 2.3 Personal Google AI Ultra in a third-party app (pilot)

[S26]:

> "Data terms: Requests made with your Google AI Ultra plan in eligible third-party apps follow the Gemini API
> Additional Terms of Service for Unpaid Services. Prompts, code context, tool calls, and responses may be logged and
> used to improve and develop Google products and models."

> "Commercial data governance: Do not send confidential or regulated enterprise code using a personal Google AI Ultra
> plan. Connect a paid Gemini API key backed by Google Cloud Billing under the Paid Services terms instead."

Gemini API Additional Terms, Unpaid Services (Effective March 23, 2026) [S28]:

> "When you use Unpaid Services … Google uses the content you submit to the Services and any generated responses to
> provide, improve, and develop Google products and services and machine learning technologies, including Google's
> enterprise features, products, and services, consistent with our Privacy Policy."

> "To help with quality and improve our products, human reviewers may read, annotate, and process your API input and
> output. Google takes steps to protect your privacy as part of this process. This includes disconnecting this data
> from your Google Account, API key, and Cloud project before reviewers see or annotate it. Do not submit sensitive,
> confidential, or personal information to the Unpaid Services."

> "If you're in the European Economic Area, Switzerland, or the United Kingdom, the terms under "How Google uses Your
> Data" in "Paid Services" apply to all Services, including Google AI Studio and unpaid quota in the Gemini API, even
> though they are offered free of charge."

On those terms, pilot traffic from EEA/CH/UK users gets the Paid data-use rules (2.4). That is my reading of the two
pages together; the pilot page does not say it.

### 2.4 Personal account with a paid Gemini API key (including the plan's monthly Cloud credits)

[S28]:

> "When you use Paid Services, including, for example, the paid quota of the Gemini API, Google doesn't use your
> prompts (including associated system instructions, cached content, and files such as images, videos, or documents)
> or responses to improve our products … For Paid Services, Google logs prompts and responses for a limited period of
> time, solely for detecting and preventing violations of the Prohibited Use Policy … This data may be stored
> transiently or cached in any country in which Google or its agents maintain facilities."

Abuse monitoring [S29]: "Google retains the following data for fifty-five (55) days for the purposes of detecting and
preventing violations of the Prohibited Use Policy … When prompts or model outputs are flagged by safety filters and
abuse detection systems … authorized Google employees may assess the flagged content … It is not used to train or
fine-tune any AI/ML models besides those used specifically for policy enforcement."

AI Studio itself counts as paid "as long as the account you are using to access Google AI Studio has access to a Cloud
Project with an associated and active Cloud Billing account or is a Workspace enterprise account" [S28]. Without that,
AI Studio use under a Google AI plan falls under the Unpaid terms.

### 2.5 Workspace and enterprise accounts

Gemini app on a work or school account, by edition [S5]:

* Additional-service editions (Android Enterprise, Cloud Identity, Chrome Enterprise, Business Base, Essentials
  Starter, G Suite, Workspace Individual): "Your chats in Gemini Apps may be reviewed by human reviewers and used to
  improve Google's products, services, and machine-learning technologies." Terms: "Google Terms of Service and Gemini
  Apps Privacy Notice".
* Core-service editions (Business Starter/Standard/Plus, Enterprise, Frontline, Nonprofits, etc.): "Your chats and
  uploaded files in Gemini Apps won’t be reviewed by human reviewers or otherwise used to improve generative AI
  models." Terms: "Google Workspace Terms".

Generative AI in Google Workspace Privacy Hub (last updated December 7, 2026) [S41]:

> "Your content is not used for any other customers. Your content is not human reviewed or otherwise used for
> Generative AI model training outside your domain without permission."

> "Does Google use my data (including prompts) to train generative AI models? No. User prompts are considered customer
> data under the Cloud Data Processing Addendum. Workspace does not use customer data for training models without
> customer's prior permission or instruction."

> Retention: Gemini app "Up to 36 months, as determined by admins"; "When Gemini conversation history is off, new
> chats are saved in user accounts for up to 72 hours so Google can provide the service and process any user
> feedback."

Antigravity under Google Cloud terms [S20][S21]: a Cloud project means "Usage is covered by the Google Cloud Terms of
Service, and Antigravity doesn’t collect telemetry." Under Gemini Enterprise, "Your customer telemetry and model
interactions are logged directly to the Google Cloud project corresponding to the license you select."

Gemini for Google Cloud, including Code Assist Standard and Enterprise [S38]: "Gemini doesn't use your prompts or its
responses as data to train its models."

Gemini Enterprise and business plans [S10]: "Your data—including prompts, outputs, and training—isn’t used to train
Google models or models for any other customer".

**Not documented**: which data terms cover the Antigravity "limited starter quota" a Workspace account gets through
"Continue with Google". The Antigravity terms open with: "If you are accessing the Service through Gemini for
business, Gemini Team Standard, Google Cloud Platform, or Google Workspace, then you are subject to the terms of use
accepted or signed by your administrator applicable to such service." [S17] The Workspace doc's option table has no
row for the starter quota [S20].

### 2.6 Gemini CLI and Code Assist individuals versus Standard and Enterprise

* Consumer Gemini CLI and Code Assist (individuals, Pro, Ultra) stopped serving on June 18, 2026 [S34]. The old
  "Gemini Code Assist for individuals" privacy-notice URL now redirects to the deprecation page.
* When it was live, the CLI docs named the terms for "Gemini Code Assist with Google AI Pro or Ultra subscription:
  Google Terms of Service, Google One Additional Terms of Service and Google Privacy Policy*" [S39].
* Standard and Enterprise: "Google Cloud Platform Terms of Service and Google Cloud Privacy Notice" [S39], with no
  training on prompts or responses [S38].
* Third-party use of CLI credentials: "Directly accessing the services powering Gemini CLI (for example, the Gemini
  Code Assist service) using third-party software, tools, or services (for example, using OpenClaw with Gemini CLI
  OAuth) is a violation of applicable terms and policies. Such actions may be grounds for suspension or termination of
  your account." [S39]

### 2.7 Third-party access rules (Antigravity)

Antigravity Terms [S17]:

> "Do not abuse, harm, interfere with, or disrupt the Service. This includes, but is not limited to: (a) using
> entitlements or credentials (such as OAuth tokens) provided by the Antigravity service directly within third-party
> software, tools, or services outside the official Antigravity runtime; (b) modifying or bypassing the Antigravity
> runtime, or repurposing the Antigravity harness to act as a raw model proxy for an external agent loop or inference
> backend; or (c) sharing, pooling, or reselling individual entitlements across multiple users. However, running the
> unmodified Antigravity harness through its supported interfaces—such as wrapping it with a third-party user
> interface (e.g., via agent client protocol), calling it as a tool or subagent from another harness, using the
> Antigravity CLI in headless mode, or configuring it through supported customization and extension mechanisms (such
> as custom agents, MCP servers, skills, rules, hooks, plugins, or supported prompt extensions)—is permitted.
> Violations may result in suspension of your Antigravity access with an appeal path for re-enablement. This will have
> no impact on your broader Google account."

FAQ [S16]: "Yes, running the unmodified Antigravity CLI in headless mode (agy -p)—including calling it as a tool or
subagent from another harness—is permitted under our Terms of Service. However, repurposing the Antigravity harness as
a raw model proxy for an external agent loop or sharing, pooling, or reselling individual entitlements across multiple
users is not permitted."

Headless needs cached credentials: "Headless mode uses your cached credentials. Authenticate once with an interactive
`agy` session first." [S49]

---

## 3. Regions

Positive lists only; "not available" below means absent from the list.

* **Google AI Pro & Ultra**: 161 countries and territories ("Where Google AI Pro & Google AI Ultra are available")
  [S3]. Plus: 168. The plans page: "Google AI Plus is available in over 160 countries. Google AI Pro is available in
  over 150 countries. Google AI Ultra is available in more than 150 countries" [S11].
* **Antigravity**: 224 countries and territories, listed by continent [S16]. "If you’re not in one of these countries
  or territories, you can’t use Google Antigravity at this time". The country is the one on the Google Terms of
  Service page for the account. Age: "Antigravity is unavailable to users under 18." Language: "Only English is
  supported for prompts and instructions." [S6]
* **Pilot**: "Available globally in countries and territories where both Google AI Ultra and the Gemini API are
  supported" [S31]; 18+ with verified age, including in the EU/EEA and UK [S26].
* Absent from every list (Plus, Pro/Ultra, Antigravity, Gemini API): mainland **China, Russia, Belarus, Iran, North
  Korea, Cuba, Myanmar, Afghanistan**. **Syria** is absent from all but the Gemini API list.
* Pro/Ultra sold but **no Antigravity**: Moldova, Monaco, San Marino, and the French overseas territories French
  Polynesia, Guadeloupe, Martinique, Mayotte and Réunion.
* Pro/Ultra sold but **no Gemini API, so no pilot**: Hong Kong, Macau (and French Polynesia, Guadeloupe, Martinique,
  Mayotte).
* Antigravity available but **no Google AI plans** (Free tier only), per the FAQ list: e.g. Brunei, Kosovo, Montenegro,
  Sudan, South Sudan, The Gambia, Faroe Islands, Greenland, Jersey, Guernsey, Isle of Man, Curaçao [S16].
* **Conflict**: the Antigravity FAQ lists **Türkiye** among regions without Google One AI plans [S16]. The Gemini help
  page lists Türkiye under both Plus and Pro/Ultra [S3].
* **Japan**: AI credits are not supported for Gemini Apps, Flow or Antigravity [S9].
* **EEA, Switzerland, UK**: 18+ needed for a Google AI plan in the Gemini app [S3]. Under the Gemini API terms, "You
  may use only Paid Services when making API Clients available to users in the European Economic Area, Switzerland,
  or the United Kingdom." [S28] "Tasks in Gemini" is unavailable in "the European Union, Iceland, Liechtenstein,
  Nigeria, Norway, Switzerland, and the United Kingdom" [S6].

---

## 4. What changed since 2026-11-01

| Date | Change | Source |
|---|---|---|
| Oct 29 → **Nov 11** | Jules turned read-only on Nov 11, winds down Dec 31, 2026. It was on the Pro/Ultra plan pages on Oct 27 and is gone now | [S40][S46] |
| **Nov 10 / 12 / 18** | Gemini 4 Carbon (with /swarm), Gemini 4 Hydrogen (with Orchestrator) and Gemini 4 Neon reached Antigravity and the plans; the plan pages now say Plus=Hydrogen, Pro=Neon, Ultra=Carbon (Oct 27: Gemini 4 Argon for Pro and Ultra) | [S24][S33][S10][S46] |
| **Nov 16** (notice) / Dec 2 (hub) | Gemini app: "Keep Activity" and "Gemini Apps Activity" became **History** plus a separate **"Chat content"** training setting (on by default for 18+). Chats kept with History off or in temporary chats went from **72 hours** to **"around two months"** | [S32][S1][S2][S46] |
| Nov 30 | Google Privacy Policy updated: Search "Services Personalization" and location wording; nothing on Gemini training | [S43] |
| between Oct 30 and Dec 10 | **Antigravity Terms rewritten.** Old: "Using third party software, tools, or services to access the Service (e.g. using OpenClaw with Antigravity OAuth) is a breach of this Agreement. Such actions may be grounds for suspension or termination of your Antigravity and/or Gemini CLI accounts." New: the specific bans plus explicit permission to run the unmodified harness (ACP, subagent, headless). Violations now suspend Antigravity access only, with appeal. The data-use clause is unchanged except Remote Agents deletion | [S17][S46] |
| between Nov 1 and Dec 10 | Antigravity plans doc: Workspace exclusion stated; paid-Pro vs trial split; "Full access to … third-party partner models" for Ultra; bring-your-own Gemini API key (App v2.38.0 Dec 3, enabled v2.39.0 Dec 8) | [S13][S25][S46] |
| between Nov 8 and Dec 10 | Ultra's bundled YouTube Premium went from "Individual Plan" to "Family Plan"; Ultra help gained "Use third-party coding agents (pilot)" | [S6][S46] |
| Dec 3 | Antigravity App v2.38.0 added an account "Hide name and email" toggle (display only) | [S25] |
| Dec 5 | Code Assist consumer deprecation and Standard/Enterprise sunset pages last updated (no new purchases since Oct 9; renewals end Jan 31, 2027 annual / Dec 31, 2027 monthly) | [S34][S36] |
| Dec 7 | Workspace Generative AI Privacy Hub: Standard Team plan in Gemini for business coverage added | [S41] |
| **Dec 9** | **Google AI Ultra third-party coding agents pilot** launched (7 apps, through Jan 9, 2027) | [S31][S26] |
| Dec 15 (coming) | Gemini 4 Argon API requests route to Gemini 4 Carbon | [S47] |
| unchanged | US prices ($4.99 / $19.99 / $99.99 / $199.99) the same on Oct 27 and Dec 10 | [S10][S46] |

---

## 5. One-line privacy labels for "a person's own Google AI plan"

| Account type and route | Label |
|---|---|
| Personal account, any plan, Antigravity harness (App, CLI, ACP) | Google reads every conversation and, unless the person turns off Antigravity telemetry, uses it to improve its models; Google employees and contractors may review it. |
| Personal account, Gemini app | Google reads every conversation and by default trains its models on it, with humans reviewing a sample. Turning off "Chat content" stops training but not human review for safety; with History off, chats are still kept about two months. |
| Personal Ultra in a listed pilot app | Google logs every conversation and may use it, with human reviewers, to improve its models (EEA, Switzerland and UK: logged for abuse checks only). |
| Personal account, paid Gemini API key (plan credits) | Google sees every conversation but does not train on it; it keeps logs 55 days for abuse checks, and authorized staff may review flagged items. |
| Workspace account (core-service editions, Gemini Enterprise, Cloud project) | Google processes every conversation under the organization's contract and does not train on it or have humans review it without the organization's permission. |
| Workspace account (additional-service editions, e.g. Workspace Individual, Business Base) | Same as a personal account: chats may be human-reviewed and used to improve Google's products and models. |

Google AI Plus, Pro and Ultra cannot be bought on a Workspace account. A Workspace account reaches Antigravity only
through the starter quota (data terms undocumented), a Cloud project, or Gemini Enterprise.

---

## 6. Open points

* Antigravity telemetry default for personal accounts: not documented.
* Data terms for the Workspace "starter quota" in Antigravity: not documented.
* Absolute quotas: none are published (Antigravity 5-hour and weekly limits, the pilot's monthly allowance, Gemini app
  limits).
* Whether the pilot is extended or opened to more apps after January 9, 2027: Google says it depends on "what we learn
  from developers over the next month" [S31].
* Türkiye's Google AI plan availability: Google's pages conflict (section 3).

---

## Sources (all fetched 2026-12-10, UTC)

| ID | Page | URL | Fetched | Page date |
|---|---|---|---|---|
| S1 | Gemini Apps Privacy Hub (incl. Gemini Apps Privacy Notice) | https://support.google.com/gemini/answer/13594961?hl=en | 07:38:38Z | Hub "Last updated: December 2, 2026"; Notice "Last updated: November 16, 2026" |
| S2 | Manage & delete your history in Gemini Apps | https://support.google.com/gemini/answer/13278892?hl=en | 07:44:58Z | — |
| S3 | Gemini Apps limits & feature availability | https://support.google.com/gemini/answer/16275805?hl=en | 07:39:18Z | — |
| S4 | About Gemini models | https://support.google.com/gemini/answer/18648722?hl=en | 07:43:51Z | — |
| S5 | Use Gemini Apps with a work or school Google Account | https://support.google.com/gemini/answer/14620100?hl=en | 07:44:58Z | — |
| S6 | Use Google AI Ultra benefits | https://support.google.com/googleone/answer/16286513?hl=en | 07:38:38Z | — |
| S7 | Use Google AI Pro benefits | https://support.google.com/googleone/answer/14534406?hl=en | 07:38:38Z | — |
| S8 | Share Google One with family | https://support.google.com/googleone/answer/9004015?hl=en | 07:44:49Z | — |
| S9 | Manage your AI credits with Google One | https://support.google.com/googleone/answer/16287445?hl=en | 07:44:49Z | — |
| S10 | Gemini subscriptions (US) and country pages | https://gemini.google/us/subscriptions/?hl=en ; /gb/ /de/ /fr/ /ch/ /ca/ /au/ /in/ /jp/ /kr/ /br/ /mx/ /id/ /sg/ `subscriptions/` | 07:38:38Z; countries 07:42:47Z | — |
| S11 | Google AI plans (Google One, US) | https://one.google.com/about/google-ai-plans/?hl=en-US | 07:38:37Z | — |
| S12 | Google One Additional Terms of Service | https://one.google.com/terms-of-service?hl=en | 07:40:35Z | "Last Modified: October 1, 2026" |
| S13 | Antigravity: Plans | https://antigravity.google/docs/plans/ | 07:38:37Z | — |
| S14 | Antigravity: Pricing | https://antigravity.google/pricing/ | 07:39:49Z | — |
| S15 | Antigravity: Choose a model | https://antigravity.google/docs/models/ | 07:39:49Z | — |
| S16 | Antigravity: FAQ | https://antigravity.google/docs/faq/ | 07:39:49Z | — |
| S17 | Google Antigravity Additional Terms of Service | https://antigravity.google/terms/ | 07:40:36Z | no date shown |
| S18 | Antigravity: Privacy Policies | https://antigravity.google/privacy/ | 07:41:42Z | — |
| S19 | Antigravity: Settings | https://antigravity.google/docs/settings/ (and `.md`) | 07:41:37Z, 07:50:25Z | — |
| S20 | Antigravity for Google Workspace accounts | https://antigravity.google/docs/workspace/ | 07:39:49Z | — |
| S21 | Antigravity in Gemini Enterprise | https://antigravity.google/docs/enterprise/ | 07:39:49Z | — |
| S22 | Antigravity CLI: Model quotas (/usage) | https://antigravity.google/docs/cli/commands/usage.md | 07:50:03Z | — |
| S23 | Antigravity blog: Changes to Antigravity plans | https://antigravity.google/blog/changes-to-antigravity-plans/ | 07:38:37Z | May 19, 2026 |
| S24 | Antigravity blog: Gemini 4 Carbon / Hydrogen / Neon | https://antigravity.google/blog/gemini-4-carbon-in-google-antigravity/ ; …/gemini-4-hydrogen-in-google-antigravity/ ; …/gemini-4-neon-in-google-antigravity/ | 07:44:34Z | Nov 10, Nov 12, Nov 18, 2026 |
| S25 | Antigravity changelog | https://antigravity.google/docs/changelog/ | 07:41:37Z | v2.39.0 Dec 8, 2026 |
| S26 | AI Studio: Use your Google AI Ultra plan in eligible coding agents | https://aistudio.google.com/docs/google-ai-plan-in-other-apps (markdown: same URL + `.md`) | 07:40:55Z | — |
| S27 | AI Studio: Google AI plans | https://aistudio.google.com/docs/google-ai-plans.md | 07:41:12Z | — |
| S28 | Gemini API Additional Terms of Service | https://aistudio.google.com/docs/terms.md | 07:41:12Z | "Effective March 23, 2026" |
| S29 | Gemini API: Abuse monitoring | https://aistudio.google.com/docs/usage-policies.md | 07:41:13Z | — |
| S30 | Available regions for Google AI Studio and Gemini API | https://aistudio.google.com/docs/available-regions.md | 07:41:13Z | — |
| S31 | Google blog: Try your Google AI Ultra plan in eligible coding agents | https://blog.google/innovation-and-ai/technology/developers-tools/google-ai-ultra-eligible-coding-agents/ | 07:51:47Z | Dec 09, 2026 |
| S32 | Google blog: We’re updating controls in the Gemini app | https://blog.google/innovation-and-ai/products/gemini-app/updated-controls/ | 07:51:47Z | Nov 16, 2026 |
| S33 | Google blog: The latest AI news we announced in November 2026 | https://blog.google/innovation-and-ai/technology/ai/google-ai-updates-november-2026/ | 07:51:56Z | Dec 03, 2026 |
| S34 | Gemini Code Assist consumer accounts (deprecation) | https://developers.google.com/gemini-code-assist/docs/deprecations/code-assist-individuals (redirect from …/resources/privacy-notice-gemini-code-assist-individuals) | 07:39:18Z | "Last updated 2026-12-05 UTC" |
| S35 | Google Developers Blog: Transitioning Gemini CLI to Antigravity CLI | https://developers.googleblog.com/an-important-update-transitioning-gemini-cli-to-antigravity-cli/ | 07:39:50Z | May 19, 2026 |
| S36 | Gemini Code Assist Standard and Enterprise subscriptions (sunset) | https://docs.cloud.google.com/gemini/docs/codeassist/sunset | 07:39:49Z | "Last updated 2026-12-05 UTC" |
| S37 | Gemini for Google Cloud quotas | https://docs.cloud.google.com/gemini/docs/quotas | 07:39:18Z | "Last updated 2026-12-03 UTC" |
| S38 | Gemini for Google Cloud data governance | https://docs.cloud.google.com/gemini/docs/discover/data-governance | 07:43:52Z | "Last updated 2026-12-03 UTC" |
| S39 | Gemini CLI docs: quota-and-pricing.md, tos-privacy.md (repo commit 35ffa2f, 2026-12-09); geminicli.com/plans | https://github.com/google-gemini/gemini-cli/tree/main/docs/resources ; https://geminicli.com/plans/ | local clone; 07:39:18Z | — |
| S40 | Jules: Limits and Plans; Jules changelog "Jules Turndown" | https://jules.google/docs/usage-limits ; https://jules.google/docs/changelog/ | 07:43:51Z; 07:43:59Z | Turndown Oct 29, 2026 |
| S41 | Generative AI in Google Workspace Privacy Hub | https://knowledge.workspace.google.com/admin/generative-ai/generative-ai-in-google-workspace-privacy-hub (from https://support.google.com/a/answer/15706919) | 07:39:18Z | "Last updated: December 7, 2026" |
| S42 | Workspace admin help: AI Ultra Access | https://knowledge.workspace.google.com/admin/generative-ai/workspace-with-gemini/ai-ultra-access | 07:50:16Z | — |
| S43 | Google Privacy Policy; comparison Oct 16 → Nov 30, 2026 | https://policies.google.com/privacy?hl=en ; https://policies.google.com/privacy/archive/20261016-20261130?hl=en | 07:45:22Z; 07:45:37Z | "Effective November 30, 2026" |
| S44 | Google Terms of Service | https://policies.google.com/terms?hl=en | 07:40:36Z | "Effective July 30, 2026" |
| S45 | Generative AI Additional Terms of Service (no longer apply since May 22, 2024) | https://policies.google.com/terms/generative-ai?hl=en | 07:38:38Z | — |
| S46 | Earlier copies via the Internet Archive, for change detection only: Privacy Hub 2026-11-02; Antigravity terms 2026-10-30; plans doc 2026-11-01; pricing 2026-10-30; Gemini subscriptions US 2026-10-27; Ultra help 2026-11-08 | https://web.archive.org/web/20261102035505/https://support.google.com/gemini/answer/13594961?hl=en ; …/20261030214112/https://antigravity.google/terms ; …/20261101053153/https://antigravity.google/docs/plans/ ; …/20261030025328/https://antigravity.google/pricing ; …/20261027074555/https://gemini.google/us/subscriptions/?hl=en ; …/20261108222025/https://support.google.com/googleone/answer/16286513?hl=en | 07:46–07:50Z | snapshot dates as listed |
| S47 | AI Studio: What's new in Gemini 4 Carbon | https://aistudio.google.com/docs/whats-new-gemini-4-carbon.md | 07:49:35Z | — |
| S48 | Antigravity: Authenticate / Get started | https://antigravity.google/docs/install.md ; https://antigravity.google/docs/getting-started.md | 07:50:25Z | — |
| S49 | Antigravity CLI: Headless mode; ACP | https://antigravity.google/docs/cli/headless.md ; https://antigravity.google/docs/cli/acp.md | 07:50:03Z | — |
