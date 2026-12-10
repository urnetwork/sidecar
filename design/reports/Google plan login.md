# A Google AI plan reaches sidecar only through the person's own Antigravity

The owner asked to let people "connect their google ultra antigravity subscriptions the same way we do grok and openai" (CO-108, 2026-12-10). Read on 2026-12-10, Google's pages allow one route that uses the plan itself: **the person's own, unmodified Antigravity, signed in on their own machine and run by another program as a tool or subagent, over the Agent Client Protocol (ACP) or in headless mode.** A login that another app holds, the way sidecar holds a ChatGPT or Grok login, is barred, and Google enforces the bar with suspensions. Google's own sign-in for other apps admits seven named apps until 2027-01-09, with no way to apply. A Gemini API key, which the plan's monthly credits fund, is allowed everywhere but isn't the plan's allowance. DESIGN-SECOND-PASS.md's entry 18 is written to the first route, which the owner chose among the four (CO-109).

Three notes hold the evidence, each quote copied from Google's pages and earlier copies from the Internet Archive: [Google's terms](../../research_notes/Google%20plan%20login/google-terms.md), [the technical routes](../../research_notes/Google%20plan%20login/google-technical.md), and [the plans and what Google does with their data](../../research_notes/Google%20plan%20login/google-plans-data.md).

## Google's terms bar a held login and allow a run Antigravity

Antigravity's terms were rewritten between 2026-11-28 and 2026-12-01. Their sixth bullet now bars three things and permits one ([Antigravity terms](https://antigravity.google/terms)):

- **barred**: "(a) using entitlements or credentials (such as OAuth tokens) provided by the Antigravity service directly within third-party software, tools, or services outside the official Antigravity runtime; (b) modifying or bypassing the Antigravity runtime, or repurposing the Antigravity harness to act as a raw model proxy for an external agent loop or inference backend; or (c) sharing, pooling, or reselling individual entitlements across multiple users";
- **permitted**: "running the unmodified Antigravity harness through its supported interfaces—such as wrapping it with a third-party user interface (e.g., via agent client protocol), calling it as a tool or subagent from another harness, using the Antigravity CLI in headless mode, or configuring it through supported customization and extension mechanisms".

The penalty is now "suspension of your Antigravity access with an appeal path for re-enablement", which "will have no impact on your broader Google account". Before the rewrite the same bullet barred "Using third party software, tools, or services to access the Service (e.g. using OpenClaw with Antigravity OAuth)", with "suspension or termination of your Antigravity and/or Gemini CLI accounts". Antigravity's FAQ says it plainly: "Yes, running the unmodified Antigravity CLI in headless mode (agy -p)—including calling it as a tool or subagent from another harness—is permitted under our Terms of Service" ([Antigravity FAQ](https://antigravity.google/docs/faq/)).

Gemini CLI is no route to a personal plan: "On June 18, 2026, Gemini CLI and Gemini Code Assist IDE extensions will stop serving requests for Google AI Pro and Ultra" ([Google Developers Blog, 2026-05-19](https://developers.googleblog.com/an-important-update-transitioning-gemini-cli-to-antigravity-cli/)), and its terms bar the same reuse of its login.

## Google's own sign-in for other apps is a closed pilot

Since 2026-12-09, a personal Google AI Ultra subscriber may sign in with Google inside seven listed apps, Amp, fx, Hermes Agent, omp, OpenClaw, OpenCode and Pi, "During this fixed 30-day pilot (through January 9, 2027)" ([Google AI Studio](https://aistudio.google.com/docs/google-ai-plan-in-other-apps)). It is the one sign-in that feeds a third-party loop, and it differs from ChatGPT's and Grok's in every way that matters here:

| | Google's pilot |
|---|---|
| Who | personal Ultra subscribers only, not Pro |
| Which apps | seven named; "Using unlisted apps, unofficial plugins, or proxies violates our Terms of Service and may result in permanent loss of access to this feature" |
| How an app joins | no page says; each app has its own client that Google approves, and Google's forum staff answered that the forum "cannot review or grant OAuth client allowlisting" |
| Where a login works | "Google binds each connection session to the machine where you start setup. Copying a saved credential file to another machine does not work." |
| How long | "Google requires reconnecting every 7 days" |
| The data | the Gemini API's terms for unpaid services: "Prompts, code context, tool calls, and responses may be logged and used to improve and develop Google products and models" |

## Enforcement is real, and it lags the terms

Google suspended accounts that used Antigravity's login in other apps in February 2026. Its own post of 2026-02-27 said "bans for Antigravity usage also blocked access to Gemini CLI and Gemini Code Assist" and "If an account is flagged for a second violation of ToS, it will be permanently banned" ([gemini-cli discussion 20632](https://github.com/google-gemini/gemini-cli/discussions/20632)). Suspensions are still reported to 2026-12-10, one of them, since 2026-12-05, for running "the official, unmodified Antigravity CLI ... in headless mode" as a subagent, which the rewritten terms permit. So even the permitted route carries a small risk while Google's systems catch up with its words.

## Four routes, and what each risks

| Route | Uses the plan | Google's terms | Risk to the person's Google account | What Google does with the work |
|---|---|---|---|---|
| The person's own Antigravity, run by sidecar | yes, its five-hour and weekly allowance | permitted in words | low, not none; a suspension stops Antigravity alone, with an appeal | used to improve Google's models and read by its staff, unless the person turns off Antigravity's Enable Telemetry |
| The person's own Gemini API key | no: the plan's monthly credits, $10 on Pro and $40 or $100 on Ultra, then the key's billing | Google's own advice: "For any other coding tool, connect a Gemini API key" | none | paid terms: "Google doesn't use your prompts ... or responses to improve our products"; kept 55 days for abuse checks |
| A login held like ChatGPT's and Grok's | yes | barred by (a) and (b) | high: suspension, one appeal, then permanent | unknown: Google's private service |
| Google's pilot sign-in | yes, a separate monthly allowance, Ultra alone | open to seven named apps | high for an unlisted app | unpaid terms: may be logged and used to improve Google's models |

## What the person's own Antigravity can do for another program

Antigravity's CLI, `agy`, has spoken ACP since 1.5.0 (2026-11-04): a client starts `agy acp` over stdio, and "The agent, its tools, your sign-in, and your settings come from Antigravity CLI" ([Antigravity ACP](https://antigravity.google/docs/cli/acp/)). It offers the account's models and a thinking level as session options, asks the client before acting, takes a message mid-turn, and cancels, loads and closes sessions. Headless mode, `agy -p` with JSON streams, can't ask: what needs approval is denied. `agy usage --json` (1.5.22 and later) gives each limit's share left and its reset. One sign-in serves a machine, kept in its keyring; a machine with no browser prints Google's address and takes the code back ([Antigravity install](https://antigravity.google/docs/install/)). Antigravity runs on macOS, Linux, Windows and Android's Termux, not on iOS.

What it can't do is just as clear: it is no model API. Every task runs in Antigravity's own loop with its own prompt and tools, and another program adds tools only through MCP. Whether every ACP client gets the plan's Claude models is unsettled: the setup page names five IDEs, and the 1.5.1 changelog says every client.

## The plans, and the data

Google AI Pro is $19.99 a month in the US; Ultra is $99.99 (5× Pro's limits) or $199.99 (20×) ([Gemini subscriptions](https://gemini.google/us/subscriptions/)). In Antigravity every plan gets Gemini 4 Hydrogen, Pro and Ultra get Gemini 4 Neon and Carbon, and paid Pro and Ultra get Claude Sonnet 5.5 and Opus 5.5, within limits that refresh every five hours up to a weekly cap, with no numbers published ([Antigravity plans](https://antigravity.google/docs/plans/)). The plans are for personal Google accounts only.

On a personal account, Antigravity's terms say: "We use Interactions to evaluate, develop, and improve Google and Alphabet research, products, services and machine learning technologies", and "Google employees and contractors may access, view, review and use Interactions", unless the person turns off Enable Telemetry, whose default no page states. Pro and Ultra don't change this.

## What entry 18 takes

- The route: the person's own Antigravity, which sidecar starts over ACP on a computer the person connects or in their enclave, given whole tasks; headless mode only as a read-only fallback.
- No Google login in sidecar: Antigravity signs in through Google's own page and keeps its login on that machine; in the enclave, in a container no agent reaches; a machine away signs in by a relay that carries only Google's address and code.
- The rules of the plans sidecar already has: Plans, the picker on every device, one person's devices alone, every prompt to the person, a spent limit that stops and asks, no charge.
- What differs, said plainly in the disclosure and the screens: a sign-in on each machine, a whole task in Antigravity's loop, no gateway, and calls from that machine.
- The route the owner chose among the four: "Their own Antigravity, run by sidecar" (CO-109).

## Open points

- Antigravity's telemetry default on a personal account, and the data terms of a Workspace account's starter allowance: no page states them.
- Whether Google extends its pilot past 2027-01-09 or opens it to apps that apply: Google says it depends on "what we learn from developers over the next month".
- Whether Antigravity offers Claude models to every ACP client: checked on a live install by the conformance run.
