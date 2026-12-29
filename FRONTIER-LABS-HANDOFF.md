# Handoff to the implementation developer: frontier labs, the install's line and the labs' training settings

*2026-12-11. For the developer who builds `ur install`, the disclosures of harnesses and plans, and the per-release conformance run. The design is entry 20 of [DESIGN-SECOND-PASS.md](DESIGN-SECOND-PASS.md#20-frontier-labs-every-route-named-first-and-tee-only-closing-them-co-112), which adds DESIGN-COMPUTE.md §47. Most of entry 20 waits for the second pass. Two small pieces are built now, before the merge, as entries 10 and 17 are: the line `ur install <binary>` prints above its question, with DESIGN's M3, and the training lines in the labs' disclosure texts, `harness:<binary>`'s with M11 and `plan:chatgpt`'s and `plan:grok`'s with M12a. This note covers those two alone. No code has changed. The end-to-end tests are the integration test developer's: [FRONTIER-LABS-E2E-HANDOFF.md](FRONTIER-LABS-E2E-HANDOFF.md).*

## What was decided

On 2026-12-11 the owner asked for a new answer to the Team launch email's one-tap question: "i want to include this option as a choice in the what the user cases about path: `Disconnect your data from front the frontier labs with true privacy` I hear people are concerned with frontier models taking their ip and killing their business." (CO-112). Entry 20 is sidecar's side of that answer: every route by which a frontier lab reads a person's work is named before its first use, and TEE only closes the routes sidecar opens.

The owner answered the entry's five questions the same day, each with its recommended option (CO-115). Three of them decide what is built now:
- **Q-FL-2**, how `ur install` says who reads what a harness reads through ur: "A line per harness (Recommended)", whose option read: "a line for each harness in its one preview, above the approval: "Anthropic reads what Claude Code reads through ur: the files, mail and history it opens with ur's tools, under your Anthropic account's terms", the approval covering it, and the harness's disclosure saying it too".
- **Q-FL-4**, whether each lab's disclosure names the setting that stops it training on the person's work: "Yes, checked (Recommended)", whose option read: "yes: its name, where it is, and its default where the lab says, such as ChatGPT's "Improve the model for everyone", on by default on Free, Plus and Pro, and plainly where a lab doesn't say, read again before each release".
- **Q-FL-5**, when it lands: "Two small now (Recommended)", whose option read: "`ur install <binary>`'s line and the disclosure texts before the merge, with M3 and M11, so the launch's frontier-labs follow-up can say "you're told who reads it first"; TEE only's wider reach, the lines that state it and the checklist's line in the second pass".

What the design does with that ([§47.7](DESIGN-COMPUTE.md#477-who-reads-it-said-at-ur-install), [§47.8](DESIGN-COMPUTE.md#478-each-labs-training-setting-named)):
- **The install's line** (D-FL-4). `ur install <binary>` prints, after its diff and above its question: "<vendor> reads what <harness> reads through ur: the files, mail and history it opens with ur's tools, under your <vendor> account's terms. <harness> also reads this computer's files without ur." Where `<readers>` names more than the vendor, the line names them too. The person's y acknowledges no disclosure.
- **The training lines** (D-FL-6). Each `harness:<binary>` text names the lab's training setting in the lab's own words, where it is and its default, or says the lab doesn't state it. It also gains a line on what the harness reads through ur's tools. `plan:chatgpt` and `plan:grok` gain their own training sentences. §18's conformance run reads the labs' pages again before each release. A changed name or default is a new version, with grace 0 where a lab starts training by default.
- **Now, and later** (D-FL-7). The line comes with M3's install and the harness texts with M11's attached sessions. The plans' texts come with M12a, which brings the plans. Everything else in entry 20 is the second pass's, starting with TEE only's wider reach.

## Read first

1. [§47.1](DESIGN-COMPUTE.md#471-purpose-and-scope) and [§47.16](DESIGN-COMPUTE.md#4716-phasing).
2. [§47.7](DESIGN-COMPUTE.md#477-who-reads-it-said-at-ur-install) and [§47.8](DESIGN-COMPUTE.md#478-each-labs-training-setting-named): the install's line, and the texts with their `<training>` fills.
3. [§47.13](DESIGN-COMPUTE.md#4713-decisions) and [§47.14](DESIGN-COMPUTE.md#4714-questions): D-FL-4, D-FL-6 and D-FL-7, and Q-FL-2, Q-FL-4 and Q-FL-5. Then the "Before the merge" point of [§47.16](DESIGN-COMPUTE.md#4716-phasing).
4. The entry's items:
   - 2: DESIGN.md §16.7;
   - 15, 16, 18 and 19: §2.8's harness texts;
   - 39 and 40: §30.13's plan texts;
   - 33 and 34: §18's and §19.1's rows;
   - 61: K-136.

   Items 17, 41 and 42 belong to the second pass.
5. The entry's tests [FL-7](DESIGN-SECOND-PASS.md#fl-7) and [FL-9](DESIGN-SECOND-PASS.md#fl-9). These are the end-to-end tests your code has to pass.

## Build this

| # | What | In the design | In the code |
|---|---|---|---|
| 1 | The words by harness: `<harness>`, `<vendor>` and `<readers>` for each binary, as §2.8's lists give them | §47.7; §2.8 | a method on `harnessInstallAdapter` in `mcp/harness_install.go`, so an adapter without its words doesn't compile; a test holding them to DESIGN-COMPUTE.md §2.8's three lists, as `TestAclPolicyFixturesAreTheDesigns` holds its fixtures to the design |
| 2 | The line, for one name: after the diff, above the question; none where nothing changes and nothing is asked | §47.7; D-FL-4; DESIGN §16.7 (item 2) | `mcp.HarnessInstallPlan` carries the line; `runUrInstallHarness` in `cli/cmd_install_harness.go` prints it after `plan.Diff()` and before `confirmOnTty` |
| 3 | Antigravity's, Gemini CLI's and Copilot CLI's lines, each with its install, in the first release after its install code and conformance tests pass, all three by M10's exit | §47.7; DESIGN §16.7 | their adapters, through item 1 |
| 4 | The six `harness:<binary>` texts: the training sentence ending in `<training>`, the new line on what the harness reads through ur's tools, every fill made before signing, still version 1 drafts | §47.8; §2.8 (items 15, 16, 18, 19); D-CTRUST-5 | the sitting's change set that first carries the `harness` family's texts (the server's `sidecarctl compute policy build --changes`, on sidecar's `attest_policy_build.go`), after the M11 release whose registry knows the family; in that release `computeDisclosureFormPlaceholders` in `disclosure_registry.go` gains `<harness>`, `<vendor>`, `<readers>` and `<training>` |
| 5 | `plan:chatgpt`'s and `plan:grok`'s training sentences | §47.8; §30.13 (items 39, 40) | the change set that first carries the `plan` family's texts, with M12a's plans |
| 6 | The labs' pages read again before each release. Every fact a text states must be found on its page as stated, and K-136's points are checked again. A mismatch is reported with the text's id and the words not found | §47.8; D-FL-6; §18's row (item 33); K-136 | a check in the compute rota's per-release run, beside `sidecartest/conformance`'s live run (live.go). Its pages and words sit in a table, as below, whose addresses a test can point at fakes |

All of it is built before the merge. The order:
1. Items 1 and 2, with M3.
2. Item 3, as each harness lands.
3. Item 6, before the first release that shows a text.
4. Item 4 with M11, and item 5 with M12a.

M3's exit adds FL-7 passing. M11's exit adds FL-9, whose plans' legs join at M12a's exit. The line costs about 0.05 to 0.1 engineer-months, and the texts with the pages' reading about 0.1 to 0.2 (§47.16).

## The pages the texts rest on

§47.4's research read these on 2026-12-11. Item 6 reads them again before each release.
- **`harness:claude`:**
  - [How do I change my model improvement privacy settings?](https://privacy.claude.com/en/articles/12109829-how-do-i-change-my-model-improvement-privacy-settings): "Help Improve our AI models".
  - [Claude Code: Data usage](https://code.claude.com/docs/en/data-usage): Free, Pro, Max and Ultra trained on while the setting is on, and the 5 years.
  - [Is my data used for model training?](https://privacy.claude.com/en/articles/7996868-is-my-data-used-for-model-training): commercial products, not trained on by default.
- **`harness:codex` and `plan:chatgpt`:**
  - [Data controls in ChatGPT](https://help.openai.com/en/articles/7730893-data-controls-in-chatgpt): "Improve the model for everyone", Settings › Data controls, on by default on Free, Plus and Pro.
  - [How your data is used to improve model performance](https://help.openai.com/en/articles/5722486-how-your-data-is-used-to-improve-model-performance): Codex on a personal account follows that setting.
  - [Using your ChatGPT plan in other apps and sites](https://help.openai.com/en/articles/20001542-using-your-chatgpt-plan-in-other-apps-and-sites): nothing on training (K-136).
  - [ChatGPT Business overview](https://help.openai.com/en/articles/8792828-chatgpt-business-overview): Business.
- **`harness:grok` and `plan:grok`:**
  - [SpaceXSI's consumer FAQ](https://spacexsi.com/legal/faq): "Improve the model", Settings › Data Controls; no default stated (K-136).
  - [Grok Build](https://grok.com/product/build): nothing on where its choice is (K-136).
  - [The Enterprise FAQ](https://spacexsi.com/legal/faq-enterprise): Enterprise.
- **`harness:agy`:**
  - [Antigravity's settings](https://antigravity.google/docs/settings/): Enable Telemetry under Account; no default stated for a person (K-136); always off in the CLI for a business account.
  - [Antigravity's terms](https://antigravity.google/terms): its staff and contractors may read.
- **`harness:gemini`:**
  - [How Gemini products in Google Cloud use your data](https://docs.cloud.google.com/gemini/docs/discover/data-governance): Code Assist Standard and Enterprise.
  - [The Gemini API terms](https://ai.google.dev/gemini-api/terms): paid and free keys.
- **`harness:copilot`:**
  - [Managing Copilot policies as an individual subscriber](https://docs.github.com/en/copilot/how-tos/manage-your-account/manage-policies): "Allow GitHub to use my data for AI model training" for Free, Pro, Pro+ and Max, and Business and Enterprise not trained on.

## What waits for the second pass

- **TEE only's wider reach** (D-FL-1 to D-FL-3), and with it the lines that state it:
  - the install's second line, "With TEE only on, ur gives it none of them until its model calls go through ur: ur install <binary> --gateway";
  - the texts' Private line on what TEE only keeps (item 17).

  Each text then takes a new version, with 14 days' grace.
- **The line in `ur install`'s one preview, and on standard output with `--yes` and `--dry-run`.** These are entry 8's checklist and flags (§38.8, §38.9; items 41, 42). Until then, `ur install <binary>` asks on the terminal as it does today, and without one it writes nothing.
- **Where your words go's two rows** (§47.9).

## What follows the current documents until the fold

- DESIGN.md and DESIGN-COMPUTE.md stay as they are until the second pass folds entry 20. Build these two pieces from the entry, as entry 10's and entry 17's are built. Where they disagree, the entry governs only these parts:
  - DESIGN.md §16.7's "shows a diff, then writes", which gains the line between;
  - §2.8's `harness:<binary>` form: its training sentence, and its new line;
  - the `<training>` fills;
  - §30.13's two training sentences.
- Everything else follows the current documents. TEE only doesn't yet keep runs from a person's harness sessions. So no text built now says anything about TEE only and the harnesses.
- The code still has `ur install-harness <claude-code|codex|cursor>`. The line follows the adapters through the rename to `ur install <binary>` ([HARNESS-HANDOFF-RENAME.md](HARNESS-HANDOFF-RENAME.md)). FL-7 uses the new names, as the version-0 tests already do.
- `plan:google` has no text: no Google AI plan is offered ([owner decision 1599](DESIGN.md#od-1599)). `support:urnetwork` and `inference:saygm` take no training line (§47.8).

## What waits, and on whom

K-136 (new) waits outside, on the labs' word on what their own pages leave out:
- whether ChatGPT's "Improve the model for everyone" covers apps that use a plan through Sign in with ChatGPT;
- where Grok Build keeps its training choice, and whether Grok's "Improve the model" starts on;
- whether Antigravity's Enable Telemetry starts on for a person's account.

Each text ships saying the point isn't stated, and item 6 checks the point again at each release's cut. Nothing else in these two pieces waits on another company.

## Rules that are easy to miss

- **The line goes with the question.** It comes with one name, after the diff and above the question. It goes to standard output with the diff, while the question stays on /dev/tty. An install that finds nothing to change asks nothing, so it prints no line.
- **It acknowledges nothing.** y writes the entries and nothing more. `harness:<binary>` still asks before the first run sidecar sends there (§7.12).
- **Name every reader.** Where `<readers>` names more than the vendor, as Grok Build's, Antigravity's and Copilot CLI's do, the line opens with all of it: "SpaceXSI, and for another company's model, that company, reads what Grok Build reads through ur: …".
- **Every one-name install prints it,** `--project` and `--gateway` included. The design makes no exception, and a session can still run on the company's own models.
- **Fill before signing.** No text goes into a policy with `<harness>`, `<vendor>`, `<readers>` or `<training>` in it. Once the registry knows the family, it refuses one that does.
- **Version 1 until a release shows it.** The training lines join the texts' version 1 drafts, so they need no new version now.
  - After a release has shown a text, a changed setting name or default is a changed fact. It takes a new version, with grace 0 where a lab starts training by default.
  - New words for the same facts are a revision.
  - The builder refuses a changed fact whose version wasn't raised.
- **Use the labs' own words.** Write setting names exactly as the labs do, and say "not stated" plainly where a page is silent. `harness:grok`'s fills say SpaceXSI and `plan:grok`'s text says xAI, as the design has them.
- **Make no TEE-only claim yet.** Item 17's Private line and the install's second line state facts that D-FL-1 and D-FL-2 make true. Until those are built, no text, line or page says TEE only keeps anything from a harness.
