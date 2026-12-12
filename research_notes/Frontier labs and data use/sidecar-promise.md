# What sidecar can promise a reader who fears the frontier labs

Read 2026-12-11 from the sidecar repo at `2aef0615` (branch `sidecar`) and mmm's outbound folder at `d5c791297`. Line numbers are as of those commits. D = sidecar/DESIGN.md, C = sidecar/DESIGN-COMPUTE.md, UI = sidecar/DESIGN-UI.md, SP = sidecar/DESIGN-SECOND-PASS.md, PLAN = mmm/outbound/PLAN.md.

## The short answer

- **What holds.** In sidecar's own catalog, no model belongs to a frontier lab. URnetwork's servers never see prompts or files in plaintext. A run with no pick takes the free model the device fits, or asks. A model that can read the work asks before it is first used.
- **Where work reaches a lab.** Only by the person's own act:
  - their own ChatGPT or Grok plan;
  - a reviewer or fallback that runs on such a plan;
  - a task sent to their own Claude Code, Codex, Grok Build, Antigravity, Gemini CLI or Copilot session;
  - their own harness reading through sidecar's MCP tools;
  - their Google AI plan, through their own Antigravity;
  - support mail, whose triage model is Anthropic's.
- **What the copy can say.** "A frontier lab sees your work only if you choose to send it there, and you're told who reads it first." Two conditions apply:
  - The second half holds once the MCP route is disclosed (gap 4 below).
  - It can't promise that a switch keeps every route closed: as written, nothing in the design binds runs sent to attached sessions.

## What holds, with sources

1. **The owner's directive.** "End to end encryption is a must. The storage, tls edge, mail must only see encrypted bytes and some small header values like sni and spam headers." (D L11).
2. **The trust statement, D-TRUST-4** (D L1364): "URnetwork's servers never receive plaintext content or keys, in any mode, except" the report and role-mail listener and "the support conversation, which a person or their agents choose to send to URnetwork's support". I-2 says the same (D L2576).
3. **No prompt passes a URnetwork server in plaintext,** in a TEE or not: R-CCTX-24 (C L208), "No inference call, in a TEE or not, passes a prompt through a URnetwork server in plaintext". C §2.8 (C L472) adds: "URnetwork's servers never receive prompts, outputs, tool calls, enclave files or enclave keys in plaintext".
4. **The catalog's remote models are open-weight models at Bittensor providers.** Those are Chutes in a TEE (AP), and engy and SayGM without one (C L1010, CO-28). Partner P joins in a TEE at launch (SP entry 10, R-TEEP-6, L17621: "Launch holds until a TEE provider, Partner P or Chutes, passes its gate").
   - Frontier models resold through Bittensor are excluded: "Their frontier models, served with miners' own upstream keys, stay out (Q-PROV-7)" (C L1018).
   - Q-PROV-7's answer: "(a) no, until an upstream provider approves the resale in writing … frontier models can come in when one of those providers … offers them" (C L1129).
5. **A person's own API keys for OpenAI, Anthropic or Google stay out of the gateway** (Q-GW-4, C L225). It was amended only for the ChatGPT and Grok plans, and only by the person's switch (C L2856, §30.10).
6. **Local models.** `inference:local`: "On this device: the model runs here, and no server takes part in a call." (C L512). In the picker: "Local · free: no charge per token, and nothing it reads leaves the device" (SP entry 12). The run's history syncs as EVS ciphertext (IC-5, C L360).
7. **Defaults.**
   - "A run with no pick takes the free model the device fits, or asks, and nothing changes a run's model or mentor by itself." (SP L22806).
   - A reviewer on by default was rejected: "a second provider reads the run without the person choosing it" (C L9604, Q-AMP-4).
   - Plans are connected only by the person's act, after their disclosure (C §30.5).
   - Runs go to attached sessions only after `harness:<binary>`'s disclosure, once a network (C L500, UI T22).
8. **Every route that can read the work is labelled, and asks before its first use** (C §2.8's table, C L476 onward):
   - `inference:engy` and `inference:saygm` ask before the first call;
   - `plan:chatgpt` and `plan:grok` ask before connecting;
   - `harness:*` asks before the first run;
   - `support:urnetwork` asks before the first message.

   A pair's privacy is its weaker member's: "a TEE worker with a plan mentor reads 'OpenAI sees what it reviews'" (SP entry 12, 40.7).
9. **URnetwork never tunes on anyone's work.** R-AMP-7: "What URnetwork tunes per model comes only from the bench's tasks and made-up ones, never from anyone's runs" (C L9461). Teacher packs are built "with a frontier model on the bench's tasks … never on anyone's runs" (C §31.10).
10. **A private way to get more from your AI exists.**
    - The picker's combinations include "a local or TEE worker with a stronger TEE model as its mentor, so a pair stays private" (SP L22954).
    - The projection table offers, for files and data, "Gemma 4 26B, 35×, alone or reviewed by Qwen3.5 397B in a TEE" (SP L22868).
    - Under TEE only, "plan and `none` rows, and pairs with such a mentor, leave the list and the recommendations together" (SP L23086). PICK-6: "the picker lists only local and TEE rows" (SP L24290).
11. **What "verified hardware" means.** AP is "in a TEE: protected from the provider's miners short of a physical attack; the provider itself is trusted" (C L418).
    - `inference:chutes`' summary: "In a TEE that keeps Chutes' miners out, short of a physical attack; Chutes itself is trusted." (C L531).
    - The plan's copy rule: an email naming the TEE carries Q-OB-10's line, the check "proves the machine, not the code that reads your words" (PLAN L308).

## Where work reaches a frontier lab

| Route | Who reads it | What opens it | Disclosure | Does TEE only stop it? |
|---|---|---|---|---|
| The person's ChatGPT or Grok plan (C §30, CO-53 to CO-55) | OpenAI or xAI: "the whole conversation in plaintext, under the person's account" (C L9330) | connecting the plan, the person's act (C §30.5) | `plan:chatgpt`: "OpenAI reads everything in these conversations… Your plan's terms and your ChatGPT settings decide what is kept or used for training." (C L9337-9342) | yes: "`tee_only` refuses a plan's model, as it does every `none` one" (C L9273); a network's `providers` may leave out `chatgpt` and `grok` |
| A reviewer or fallback on a plan model (C §31.10; SP entry 12) | that plan's company, for what it reviews: each consult "sends the run's context to the reviewer's provider through the router" (C L9553) | pairing, the person's act; a reviewer with another label is acknowledged once (UI T28) | the row reads "OpenAI sees what it reviews" (SP 40.7) | yes, with its worker's row (SP L23086) |
| A task sent to an attached session (C §7.12, CO-52): `claude`, `codex`, `grok`, `agy`, `gemini`, `copilot` | "Anthropic for `claude`, OpenAI for `codex`, SpaceXSI for `grok`, Google for `agy` and `gemini`, GitHub for `copilot` … It reads the task and everything the session reads, writes and runs for it" (C L348) | the person's run, after `harness:<binary>`'s disclosure, once a network | T22 (UI L263); the text says "<vendor>'s terms and your account's settings decide what is kept or used for training" (C L609 onward) | **not as written**: "no budget, floor, provider list or `models` key binds it" (C L4784); the picker hides such rows under TEE only (SP L24290). Q-PICK-19: these rows get no tags |
| What the person's own harness reads through sidecar's MCP tools, outside any sidecar run | the harness's company, as the person's own use of that harness | `ur install <binary>`, which attaches sidecar's MCP server; the external harness gets `evs_repos`, `evs_list`, `evs_history` and `evs_read`, among others, from D §16.5's MCP catalog (D L18035) | no specific line found: T22 covers runs sent from sidecar, and the install checklist names no company (SP entry 8) | no |
| The person's Google AI plan, through their own Antigravity (SP entry 18, CO-108, CO-109) | Google, under Antigravity's terms: "We use Interactions to evaluate, develop, and improve … machine learning technologies", and staff "may access, view, review and use Interactions", unless Enable Telemetry is off (SP L39688). The plan's Claude models too | connecting the plan, the person's act | R-GPLAN-3: what the route risks, and what Google does with the conversations | runs in Antigravity's loop, like an attached session |
| Another harness using a plan through the gateway (C §30.10) | the plan's company | off at first; the person's switch per plan and harness | the switch's warning | the plan's own rule |
| Support (C §28) | URnetwork's support service and triage workspace, and "Anthropic for it": "URnetwork's support uses Anthropic's Claude to sort messages and draft replies … URnetwork's agreement with Anthropic bars training on it" (C L8748-8760) | the person's first message, or an agent's, after `support:urnetwork`; then "Your agents can write to support for you … without asking you when their work has read nothing someone else wrote", while a file, or work that read mail, calendar, accounts or files, "always asks you" | `support:urnetwork` | no; settings can stop agents' messages |
| A `none` provider's upstream (SayGM, after its gate) | "the upstream service that miner calls, which the signed policy names for each model … An upstream may keep or train on what it is sent, as its terms allow: Moonshot's do." (C L590-595, the `inference:saygm` text; its upstreams in C L1003) | the person picks the model, after the disclosure | `inference:saygm` | yes (`none`) |

These sit outside the work itself but touch this answer:
- **Replies to campaign emails** go to support@ur.io, where the AI agent on Anthropic's model helps sort and answer. PLAN Q-OB-21 has every email that invites a reply say "an AI agent helps sort and answer mail", naming no company, and the trust page names the provider.
- **The answer page's call invite** reads "an AI agent helps sort and answer mail" too (PLAN L422).

## Conflicts and gaps the copy has to respect

1. **"True privacy" holds only on the device.**
   - A TEE at AP trusts its provider (C L418). `none` providers read everything. The plan's rules forbid "complete privacy", "fully private" for Bot and "verifiably private" for TEE models (PLAN L320-365).
   - So the follow-up can tie "true privacy" only to a model on the reader's own device, where nothing it reads leaves it.
   - Files and mail encrypted with the keys on the person's devices fit the owner's directive. Their crypto isn't audited yet (Q-OB-29), so the security page must say so before an email claims it (as the general follow-up's needs require).
2. **ur.io/cli's flagship pair sends work to OpenAI.** Its mentor point is projected for "Gemma 4 26B on a 48 GiB desktop reviewed by GPT-6 Luna on a ChatGPT plan" (SP L22807), and its "Works with" lists OpenAI, Grok, Claude* and Antigravity* (UI L696). So:
   - the CLI page is the wrong starting page for this answer;
   - the follow-up's "more from your AI" line has to use the private pair: a local worker with a TEE reviewer.
3. **TEE only and attached sessions disagree.** C L4784 says no floor or `models` key binds a run on an attached session's model, while SP's PICK-6 lists only local and TEE rows under TEE only. Until the design says whether TEE only refuses `ur run` and `harness_run` to attached sessions, no copy may say a switch keeps all work off the labs. This is a second-pass fix (DESIGN-SECOND-PASS.md), for the designer.
4. **Attaching sidecar to a harness discloses no company.** `ur install <binary>` attaches sidecar's MCP server. That gives the harness D §16.5's MCP tools, `evs_read` among them (D L18035), so the harness's company reads whatever it reads through them. T22's text covers runs sent from sidecar, but not this. For the promise "only if you send it there" to hold plainly, `ur install`'s preview should say once, per harness, that its company reads what it reads through sidecar. This too is a second-pass item for the designer.
5. **The support inbox's AI runs on a frontier lab's model.**
   - A reader who taps this answer and later replies (step 3, or the answer page's call invite) sends their reply to a mailbox that Anthropic's model helps read.
   - The house line names no company, and "No email mentions another company" (PLAN L162, L269).
   - This is the draft's owner question 3.
6. **"Where your words go" lacks the plan and harness rows.** The table on the Bot page's mock (design/mocks/ui-site.html L1488 onward) has rows for On your device, In a TEE, Direct, Web search and URnetwork. It predates CO-52 and CO-54, so it has no row for a person's own plan or harness. The starting page needs both rows.
7. **Web search is not this fix.** Parallel "may keep and train" on queries (C L323). It's no frontier lab, but it isn't "true privacy" either, so the follow-up leaves search out.
8. **TEE models are paid** from the compute balance (PLAN L309; Q-OB-17). "At a small cost" covers the reviewer (UI-31). Nothing may suggest TEE models are free.
