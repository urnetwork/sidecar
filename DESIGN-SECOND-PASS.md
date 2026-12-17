# Design addendum: changes for the second pass

The owner, 2026-12-06: "this design change will be implemented after the current design lands. Can we mark design changes going forward in an addendum of changes to land in the second pass?"

Then, asked whether fixes the current build needs go here too: "yes all fixes in design should go into the second pass design".

This file holds every design change made from that date on, fixes included. **None of it governs the current build.** [DESIGN.md](DESIGN.md), [DESIGN-COMPUTE.md](DESIGN-COMPUTE.md), [DESIGN-UI.md](DESIGN-UI.md), [INTEGRATION.md](INTEGRATION.md) and the files that amend them now, [DESIGN-AMENDMENTS.md](DESIGN-AMENDMENTS.md) and [DESIGN-COMPUTE-AMENDMENTS.md](DESIGN-COMPUTE-AMENDMENTS.md), govern until the current design lands. The second pass starts after that, and folds these entries into those documents, in order.

On 2026-12-15 the owner lifted the freeze for one fold (QD-1834): DESIGN-COMPUTE-AMENDMENTS.md's answers were folded into DESIGN-COMPUTE.md where each governs, and that file keeps only what the fold could not place, with an index of where each answer now stands. The entries quote DESIGN-COMPUTE.md as that fold left it: an item whose quote, or whose pointer to the amendments file, the fold changed says so ("Updated for the compute amendments fold").

Until then, build to the current documents. A fix whose design flaw stops the current build is still an entry here: it is marked "blocks the current build" and goes to the owner ([HANDOFF.md](HANDOFF.md) section 11).

## How to read an entry

Each entry gives:

- the owner's words, verbatim, and its status: drafted, decided or folded;
- a short summary;
- the text it adds, written as it will stand once folded in ("To become DESIGN-COMPUTE.md §34");
- the changes to the current text, one numbered item per edit, quoting enough of the current words to find them, so that folding it in is mechanical;
- where it changes a position the owner took before, the earlier words and the change;
- its tests, in INTEGRATION.md section 10's format, with the gate "second pass", which [INTEGRATION-SECOND-PASS.md](INTEGRATION-SECOND-PASS.md) indexes with notes for the integration test developer;
- the research it rests on, filed in factury's research/papers.

IDs continue the current documents' series. CO-67 follows DESIGN-COMPUTE.md's CO-66, for example, so an entry folds in without renumbering. An entry that changes text an earlier entry also changes says so.

## Folding an entry in

When the second pass starts, a track takes one entry at a time, in order. In one commit, it:

1. applies the entry's changes to the current documents;
2. adds its tests to INTEGRATION.md section 10;
3. replaces the entry's body here with one line naming that commit.

## Entries

| # | Change | Owner's words | Date | Changes | Status |
|---|---|---|---|---|---|
| 1 | [Parallel by default: no bottlenecks, no blockers](#1-parallel-by-default-no-bottlenecks-no-blockers-co-67) | CO-67, CO-68 | 2026-12-06 | DESIGN-COMPUTE.md: a new §34 and Appendix K, and 121 edits across §2, §6, §7, §15, §16, §18 to §25, §29 to §31, §33 and the registers; DESIGN-UI.md: 13 edits; INTEGRATION.md section 10: PAR-1 to PAR-17. It changes five earlier owner positions, each approved by the owner (CO-68) | folded |
| 2 | [ur.io/cli: "Zero waits"](#2-uriocli-zero-waits-ui-44) | UI-44 | 2026-12-06 | DESIGN-UI.md's owner statements and CLI page; the site mockup's CLI page; FOCUS-SITE-HANDOFF.md; INTEGRATION.md's SITE-7. It lands with entry 1, whose scheduler it names | folded |
| 3 | [Deadlines, the critical first pass, and every host's resources](#3-deadlines-the-critical-first-pass-and-every-hosts-resources-co-69-co-70) | CO-69, CO-70, CO-71 | 2026-12-06 | DESIGN-COMPUTE.md: a new §35, 104 edits across §1, §2, §6, §7, §15, §16, §18 to §20, §24, §29, §31, §33, §34 and the registers, and 10 to Appendix K; DESIGN-UI.md: 16 edits; INTEGRATION.md section 10: DUE-1 to DUE-30. It folds in after entry 1, and changes six earlier owner positions, each approved by the owner (CO-71) | folded |
| 4 | [No work left behind: open questions and unmerged work](#4-no-work-left-behind-open-questions-and-unmerged-work-co-72-ui-45) | CO-72, UI-45, CO-73 | 2026-12-07 | DESIGN-COMPUTE.md: a new §36, 69 edits across the front matter, §2, §7, §13, §15, §16, §18, §19, §24, §29, §31, §33 to §35 and the registers, and 6 to Appendix K; DESIGN-UI.md: 15 edits; INTEGRATION.md section 10: THR-1 to THR-17, with SITE-7's change for entries 2 and 5; its notes in research_notes/No work left behind/. It folds in after entries 1 and 3, and changes one earlier owner position, approved by the owner (CO-73) | folded |
| 5 | [ur.io/cli: "No work left behind"](#5-uriocli-no-work-left-behind-ui-46) | UI-46 | 2026-12-07 | DESIGN-UI.md's owner statements and CLI page; the site mockup's CLI page; FOCUS-SITE-HANDOFF.md; INTEGRATION.md's SITE-7. It lands with entry 4, whose tracking it names | folded |
| 6 | [Redaction and human-only input](#6-redaction-and-human-only-input-co-74-co-76) | CO-74, CO-76, CO-75 | 2026-12-07 | DESIGN-COMPUTE.md: a new §37, 64 edits across the front matter, §2, §7, §15, §18 to §21, §24, §31, §32, §36 and the registers, and 3 to Appendix K; DESIGN.md: 3 edits to §16.7 and §16.8; RECORD.md: 3 edits to its file hashes; DESIGN-UI.md: 6 edits; INTEGRATION.md section 10: SCRUB-1 to SCRUB-18 and HUMAN-1 to HUMAN-10, with SITE-7's change for entry 7. It folds in after entry 4, changes no earlier owner position, and records the owner's decision of Q-CTXH-10 (CO-75) | folded |
| 7 | [ur.io/cli: "Secrets stay secret"](#7-uriocli-secrets-stay-secret-ui-47) | UI-47 | 2026-12-07 | DESIGN-UI.md's owner statements and CLI page; the site mockup's CLI page; FOCUS-SITE-HANDOFF.md; INTEGRATION.md's SITE-7. It lands with entry 6, whose human-only input and redaction it names | folded |
| 8 | [Getting started: `ur setup`, the harness checklist, the uninstall script and `ur doctor`](#8-getting-started-ur-setup-the-harness-checklist-the-uninstall-script-and-ur-doctor-co-77-co-81) | CO-77, CO-81, CO-79 | 2026-12-07 | DESIGN-COMPUTE.md: a new §38, 32 edits across the front matter, §2, §7, §8, §15, §18 to §20 and the registers, and 3 to Appendix K; DESIGN.md: 10 edits to §4.10, §5.8, §16.7 and §16.16; DESIGN-UI.md: 3 edits, and the site mockup's install box; INTEGRATION.md section 10: INST-1 to INST-27, with SITE-7's change for the install box's `ur setup`; its notes in research_notes/Getting started with ur install/. It folds in after entry 6, changes no earlier owner position, and records the owner's answers (CO-79) | folded |
| 9 | [Files: names indexed, mentions linked, and `open`](#9-files-names-indexed-mentions-linked-and-open-co-78-ui-48) | CO-78, UI-48, CO-80 | 2026-12-07 | DESIGN-COMPUTE.md: a new §39, 57 edits across the front matter, §2, §7, §15, §18 to §20, §24, §32, §33, §36, §37 and the registers, and 3 to Appendix K; DESIGN.md: 11 edits to §11.14, §16.5, §16.7, §16.10 and §18.5; RECORD.md: 7 edits to section 6.4's bodies and section 7's search text; DESIGN-UI.md: 8 edits; INTEGRATION.md section 10: FILE-1 to FILE-11 and OPEN-1 to OPEN-11. It folds in after entry 8, changes no earlier owner position, and records the owner's answers to its two questions (CO-80) | folded |
| 10 | [TEE inference at launch: Partner P, and Chutes paid in gamma](#10-tee-inference-at-launch-partner-p-and-chutes-paid-in-gamma-co-82-co-84-co-85-co-97) | CO-82, CO-84, CO-85, CO-83, CO-97 | 2026-12-07, amended 2026-12-08 | DESIGN-COMPUTE.md: 159 edits across the front matter, §2 to §6, §9, §10, §14, §18, §19, §34 and the registers, and 2 to Appendix K; INTEGRATION.md section 10: TEEP-1 to TEEP-11, which gate version 0, with MODEL-4, GATE-1, MAIL-6, BOT-2 and PAR-14 changed. Built before the merge, it folds in after entry 9, changes six earlier owner positions, three approved by the owner and one by the owner's own words, the other two as the designer reads CO-82 and CO-84, and records the owner's answers to its eight questions (CO-83), CO-85, and CO-97, which pays Chutes in gamma, as every Bittensor provider, with USDC a fallback once Chutes confirms it in writing | folded |
| 11 | [Burner mail: email-security records checked, with tap to fix](#11-burner-mail-email-security-records-checked-with-tap-to-fix-co-86-ui-49-co-88) | CO-86, UI-49, CO-88, CO-87 | 2026-12-08 | DESIGN.md: a new §15.9.1, and 90 edits across the front matter, §2, §5, §7, §12 to §15, §18, §19, §22 and Appendices A, B and E; DESIGN-COMPUTE.md: 4 edits to the owner statements and Appendices D and F, and 2 rows to Appendix K; DESIGN-UI.md: 7 edits, among them B21, B22, TM10 and TM11; INTEGRATION.md section 10: MAILDNS-1 to MAILDNS-23; its notes in research_notes/Burner mail security records and checks/. It folds in after entry 10, changes two earlier owner positions, both accepted by the owner, records the owner's answers to its four questions (CO-87), and designs "Manage for me" for a Team's DMARC (CO-88) | folded |
| 12 | [Model picker: recommended combinations with N× tags](#12-model-picker-recommended-combinations-with-n-tags-co-89-ui-50-co-90-co-91-co-92) | CO-89, UI-50, CO-90, CO-91, CO-92 | 2026-12-08 | DESIGN-COMPUTE.md: a new §40, 50 edits across the front matter, §2, §5 to §7, §15, §16, §18, §19, §30, §31 and Appendices A to I, and a row to Appendix K; DESIGN-UI.md: 17 edits, T4 rewritten as the picker, T47 to T49, CN18 and the CLI page's numbers among them; the CLI page's mock, FOCUS-SITE-HANDOFF.md, CONSOLE-HANDOFF.md, README.md and design/pitch6.html: the projected number, its local worker marked local and free, and "Fewer deviations" without one; INTEGRATION.md section 10: PICK-1 to PICK-18, with BOT-11's "also" and SITE-7 changed. It folds in after entry 11, changes two earlier owner positions, one by the owner's answers and one as the designer reads them, records the owner's answers to its six questions (CO-90), among them the projection's number on ur.io/cli, and puts the device's own local model in every listing, marked "Local · free" (CO-92) | folded |
| 13 | [Program templates: checks that carry the judgment](#13-program-templates-checks-that-carry-the-judgment-co-93) | CO-93, CO-94 | 2026-12-08 | DESIGN-COMPUTE.md: a new §41, 47 edits across the front matter, §2, §7, §15, §16, §18, §19, §29, §31, §33, §36 and Appendices A to G and I, and 2 to Appendix K; DESIGN-UI.md: 9 edits, T50 to T53 and CN19 among them; INTEGRATION.md section 10: TMPL-1 to TMPL-19, with no existing test changed; its notes in research_notes/Program templates that push judgment into checks/. It folds in after entry 12, changes no earlier owner position, and records the owner's choice of the first six templates and answers to its four other questions, each the recommended option (CO-94) | folded |
| 14 | [Strong and weak harnesses: structure set per model by measurement](#14-strong-and-weak-harnesses-structure-set-per-model-by-measurement-co-95) | CO-95, CO-96 | 2026-12-08 | DESIGN-COMPUTE.md: a new §42, 292 edits across the front matter, §2, §6, §7, §15, §18 to §20, §29, §31, §33 to §37, §39 to §41 and Appendices A to I, 164 of them renaming the Harness's two modes the strong and the weak harness, and 2 to Appendix K; DESIGN-UI.md: 12 edits, T1, T8, T14, T33, T35, T48 and CN18 among them; INTEGRATION.md section 10: HSTR-1 to HSTR-19, with BOT-7, BOT-8, PAR-17 and DUE-3 changed and 23 tests renamed. It folds in after entry 13, changes five earlier owner positions, each by the owner's own answer (CO-96), and gives a weak harness a few general primitives, `bash` in an enclave and `ur` on devices, never a shell | folded |
| 15 | [Import: skill repos in their own enclave, and Featured skills](#15-import-skill-repos-in-their-own-enclave-and-featured-skills-co-98) | CO-98, CO-99, CO-100, CO-101, CO-102, UI-51 | 2026-12-09 | DESIGN-COMPUTE.md: a new §43, 85 edits across the front matter, §2, §7, §8, §11, §15, §16, §18 to §20, §29, §36, §38, §41 and Appendices A to I, and 3 to Appendix K; DESIGN-UI.md: 17 edits, T54 to T59 and CN20 among them; README.md's services image; INTEGRATION.md section 10: IMP-1 to IMP-23, with no existing test changed; its notes in research_notes/Featured skill repos/ and its report in design/reports/Featured skill repos.md. It folds in after entry 14 and changes three earlier owner positions, two by the owner's own words and one as the designer reads them. The owner decided its seven questions one at a time (CO-101), five with the recommended option: after setup an import has the network's default internet, its private data crossing only by the person's approval, and a pulled featured skill warns and keeps running; and a licence is checked only at install and at upgrade (CO-102) | folded |
| 16 | [Direct-call overruns: charged to the network, the person asked, and watched](#16-direct-call-overruns-charged-to-the-network-the-person-asked-and-watched-co-103-co-104) | CO-103, CO-104, UI-52, CO-106 | 2026-12-09 | DESIGN-COMPUTE.md: a new §44, 72 edits across the front matter, §2, §6, §9, §14 to §19 and Appendices A to I, and 1 to Appendix K; DESIGN-UI.md: 7 edits, T60 among them; INTEGRATION.md section 10: OVR-1 to OVR-10, with MODEL-3 and PAY-4 changed at the fold; server's inference dashboard and overrun signal. It folds in after entry 15 and changes two earlier owner positions by the owner's own words, the budget caps and the second-mismatch refusal (CO-103, CO-104). The owner decided its one question: it is built in the second pass (CO-106), so until then M12b builds the absorption the current design describes | folded |
| 17 | [Linux updates: `ur` checks the signed sums and updates itself](#17-linux-updates-ur-checks-the-signed-sums-and-updates-itself-co-105) | CO-105, CO-107 | 2026-12-09 | DESIGN-COMPUTE.md: a new §45, 34 edits across the front matter, §2, §11, §18, §19, §38 and Appendices A to H, and 1 to Appendix K; DESIGN.md: 23 edits, Q-REPO-6 decided, §2.8's EX7, ext-11 and a new ext-17, and §4.10's packages, paths and release integrity among them; DESIGN-DEFER.md: apt and yum repositories Later; DESIGN-UI.md: 3 edits, CN21 among them; INTEGRATION.md section 10: UPD-1 to UPD-13, with no existing test changed. It folds in after entry 16 and changes one earlier owner position, the rule that design changes land after the current design, by the owner's answer to its question: it is built before the merge with DESIGN's M6 (CO-107) | folded |
| 18 | [Google AI plans: the person's own Antigravity, run by sidecar](#18-google-ai-plans-the-persons-own-antigravity-run-by-sidecar-co-108) | CO-108, CO-109 | 2026-12-10 | DESIGN-COMPUTE.md: a new §46, 56 edits across the front matter, §2, §6 to §8, §15, §16, §18, §19, §30, §40, §43 and Appendices A to I, and 5 to Appendix K; DESIGN-UI.md: 11 edits, T61 among them; INTEGRATION.md section 10: GPLAN-1 to GPLAN-10, with SITE-7 changed at the fold; its notes in research_notes/Google plan login/ and its report in design/reports/Google plan login.md. It folds in after entry 17 and changes three earlier owner positions, two by the owner's answer to its question (CO-109) and one as the designer reads CO-108. The owner decided its one question, which route ships, with the recommended option: the person's own Antigravity, run by sidecar, since Google's terms bar a login held like ChatGPT's and Grok's (CO-109) | folded |
| 19 | [Block Wizard: clean up Burner's inbox, one sender at a time](#19-block-wizard-clean-up-burners-inbox-one-sender-at-a-time-co-110) | CO-110, CO-111 | 2026-12-10 | DESIGN.md: a new §15.9.2, and 25 edits across the front matter, §8, §15, §16, §18 and Appendices A and B; DESIGN-COMPUTE.md: 3 edits to the owner statements and Appendix F, and 4 rows to Appendix K; DESIGN-UI.md: 9 edits, among them UI-53 and B23 to B26; INTEGRATION.md section 10: BW-1 to BW-16; its notes in research_notes/Block Wizard/ and its report in design/reports/Block Wizard.md. It folds in after entry 18 and changes no earlier owner position. The owner decided its one question, whether blocking a person bounces their mail, with "Bounce everyone": every block is refused, a person's included (CO-111) | folded |
| 20 | [Frontier labs: every route named first, and TEE only closing them](#20-frontier-labs-every-route-named-first-and-tee-only-closing-them-co-112) | CO-112, CO-115 | 2026-12-11 | DESIGN-COMPUTE.md: a new §47, 58 edits across the front matter, §2, §3, §6, §7, §15, §16, §18, §19, §28, §30, §38, §40, §46 and Appendices A to G and I, and 1 to Appendix K; DESIGN.md: 2 edits to §16.5 and §16.7; DESIGN-UI.md: 7 edits, T4, T22, T49 and CN12 among them; INTEGRATION.md section 10: FL-1 to FL-10, with no existing test changed; its notes in research_notes/Frontier labs and data use/. It folds in after entry 19 and changes no earlier owner position. The owner decided its five questions with the recommended options (CO-115): TEE only and a Team's floor close every route sidecar opens to a frontier lab, `ur install` names who reads what a harness reads through ur, Where your words go gains the person's own plans and harnesses, each lab's disclosure names the setting that stops its training, and `ur install <binary>`'s line and the labs' texts are built before the merge, so the Team launch's frontier-labs follow-up can name who reads first (mmm/outbound/PLAN.md Q-OB-55) | folded |
| 21 | [Where TEE work runs: verified sellers compete, and the device shows who holds the machine](#21-where-tee-work-runs-verified-sellers-compete-and-the-device-shows-who-holds-the-machine-co-113) | CO-113, CO-116 | 2026-12-11 | DESIGN-COMPUTE.md: two new subsections, §4.3.1 and §6.6.1, and 72 edits across the front matter, §2, §4 to §7, §11, §16, §18, §19, §29 and Appendices A to C and F to I, and 2 to Appendix K, K-137 and K-138 among them; DESIGN-UI.md: 9 edits, T62 among them; INTEGRATION.md section 10: TEE-1 to TEE-14; its notes in research_notes/TEE placement and trust/ and its report in design/reports/TEE placement and trust.md. It folds in after entry 20 and changes two earlier owner positions, each by the owner's answer (CO-18 and Q-INFER-6 by Q-TEE-2, Q-TEEP-13 by Q-TEE-13). The owner decided its thirteen questions one at a time (CO-116), nine with the recommended option, the claim among them, "Verified sellers compete for your work, so you can pay the lowest verified price"; four otherwise: the asks to TEE sellers wait until after launch, enclaves and partner weights may run on any attested TEE with the risk disclosed, and all of it is built in the second pass | folded |
| 22 | [Harness2's learnings: improvement loops that checks admit, in sidecar's own Harness](#22-harness2s-learnings-improvement-loops-that-checks-admit-in-sidecars-own-harness-co-114) | CO-114, CO-117 | 2026-12-11 | DESIGN-COMPUTE.md: a new §31.14.1, and 96 edits across the front matter, §2.4, §3.2, §7, §8, §11, §15, §18, §19, §24, §29, §31, §41.19, §42.10, §42.19 and Appendices A to C and E to I, and none to Appendix K; DESIGN.md: 2 edits, §4.4's layering and §4.5's compute row, recording that the Harness stays in the root package; DESIGN-UI.md: 6 edits, to T14, T51, T53 and the words; INTEGRATION.md section 10: HIMP-1 to HIMP-14, HIMP-12 gating version 0, with no existing test changed; its notes in research_notes/Harness2 and the PiG fork/ and its report in design/reports/Harness2 and the PiG fork.md. It folds in after entry 21 and changes three earlier owner positions: CO-1's PiG in enclaves with Q-HARN-4, and QD-1255's PiG pin, by the owner's answer to Q-HIMP-7, and the rule that design changes land after the current design, for its one piece built before the merge, by the answer to Q-HIMP-20; Q-HARN-1, asked again, is kept. The owner decided its ten questions (CO-117): the learnings built in sidecar's own Harness, with no fork of PiG; Harness2's loop as the bench's proposer, within the existing cap; drafts in the eval suite, each waiting for the person's tap; Harness2's ideas, not its code; refined runs as a metered opt-in per program; no PiG in enclaves, which left the eighth moot; the Harness kept in the root package, since the dependency rules allow a package of its own only with new seams; and PiG dropped from the current build now, before M14, with DROP-PIG-HANDOFF.md and DROP-PIG-E2E-HANDOFF.md for its developers | folded |
| 23 | [Compute plans: tiers that include Pro, $5 credits, pay as you go, and a month reserved](#23-compute-plans-tiers-that-include-pro-5-credits-pay-as-you-go-and-a-month-reserved-co-118) | CO-118 to CO-128, CO-129, CO-130, CO-131, CO-138 to CO-140 | 2026-12-15, amended 2026-12-16 | DESIGN-COMPUTE.md: a new §48, and 54 edits across the front matter, §9, §11, §14, §15 and Appendices A to D, F, H and I, Appendix D's six amendments carrying DESIGN.md's storage, Team billing, custom domains and storage's transfer, and none to Appendix K; DESIGN-UI.md: 13 edits, UI-54 to UI-60, UI-62 to UI-85, T63 to T68, B21, ST3, the products page, its stack and Q-UI-19 among them, mocked in design/mocks/ui-products-compute.html and ui-products-stack.html, combined in ui-products-final.html; one price list, §48.12; INTEGRATION.md section 10: TIER-1 to TIER-29, which gate version 0, with PAY-1 and PAY-3 changed now. Built before the merge with M9, M12a, M13a and M14, it folds in after entry 22 and changes eighteen earlier owner positions, each by the owner's own words or answers, among them Pro's hosted storage, custom domains Team only, and the rule that design changes land after the current design. The owner set the plans, their prices and what each includes (CO-118 to CO-128), answered its twenty-seven questions one at a time (CO-124, CO-129), twenty with the recommended option, and otherwise kept Mini at 5 credits, deleted unpaid hosted storage after 30 days, put storage's transfer on the transfer balance, wrote the encryption line, put credits for enclaves and models and local and self-hosted on every plan, and kept "Local islands"; and put custom domains (CO-130) and the TLS edge, mail, IP routing and connected harnesses (CO-131) on every plan. Amended 2026-12-16: the owner asked that hosted storage reserve its retention ahead (CO-138), 48.11's retention reserve, 30 days of held bytes in `compute_reserve`, with TIER-23 to TIER-29, and answered its nine questions, all as recommended (CO-139), so hosted copies after a fall stay charged and reserved; and changed the stack (UI-69, UI-74) and the encryption line (UI-70); refreshed the price list from Chutes' TEE catalog with input blended at each model's expected cache use and each model's context (UI-72, UI-73, UI-75); and added a two-row comparison with the frontier labs, its "Good for" cost-center lines and per-token multiples, the local model first (UI-71, UI-76, UI-79, UI-81, UI-82); and put the person's own local model first in the list, its context a range by device, named Gemma 4 (UI-77, UI-78, UI-80); and made credits expire a year after the last credit added (CO-140) | folded |
| 24 | [An independent reviewer at delivery, apart from the mentor](#24-an-independent-reviewer-at-delivery-apart-from-the-mentor-co-133) | CO-132, CO-133, CO-134 | 2026-12-15 | DESIGN-COMPUTE.md: a new §49, and 26 edits across the front matter, §6.3, §7.5, §16.3, §31.10, §31.11, §31's Q-AMP-4, §40.7, §42.13 and Appendices A to C, F, H and I, one of them a rule renaming §31.10's paired reviewer the mentor, and 1 to Appendix K, K-139; DESIGN-UI.md: 9 edits, UI-61, T18 and T69 to T71 among them, T28 becoming Add a mentor; INTEGRATION.md section 10: IREV-1 to IREV-12, with the tests that name §31.10's reviewer renamed at the fold. It folds in after entry 23 and changes two earlier owner positions, by the owner's answers: the word "reviewer" for the paired model (UI-29, UI-31), and Q-AMP-4's "The person names it" for the independent reviewer. The owner decided the reviewer: optional, at delivery only, on programs and unattended runs, another family by default (CO-133); then answered its fourteen questions (CO-134), thirteen as recommended, the names (Q-IREV-9) and the second pass (Q-IREV-14) among them, and Q-IREV-7 otherwise: on by default for every program and every unattended run | folded |
| 25 | [The prompt cache: maximized to minimize cost](#25-the-prompt-cache-maximized-to-minimize-cost-co-135-co-136) | CO-135, CO-136, CO-137 | 2026-12-15 | DESIGN-COMPUTE.md: a new §50, and 34 edits across the front matter, §4's D-TEE-8, §6.3, §6.4, §6.6, §6.6.1, §7.4, §8.3, §9.4, §9.6, §15.1, §31.6, §31.11, §48.12 and Appendices A to C, F, H and I, and 1 to Appendix K, K-140; DESIGN-UI.md: 4 edits, T7, T49 and the products page's cached line among them; INTEGRATION.md section 10: CACHE-1 to CACHE-25, and entry 21's TEE-1 changed. Its core is built before the merge, the TEE pin, the meter and its 95% and 80% alarms, the prefix contract with its release test and summary fork, affinity and the markers, on M11, M12a, M12b and M13b; the fan-out, program heads, pauses and pings in the second pass. It folds in after entry 24 and changes one earlier owner position by the owner's answer: D-TEE-8's pin, in the second pass by CO-116, is built before the merge. The owner asked that the prompt cache be maximized to minimize cost (CO-135, CO-136) and answered all eighteen questions with the recommended option (CO-137), three as the research revised them, keeping the salt first; the research is design/reports/Harness prompt cache utilization.md | folded |
| 26 | [Devices, mail, support and model calls after the December decisions](#26-devices-mail-support-and-model-calls-after-the-december-decisions) | CO-143 and the 39 decisions listed below | 2026-11-27 to 2026-12-14 | Enrollment, inboxes, spam reports, support, plan logins and routing, the chain stop, provider checks and the Harness's mode record. Adds DEC-1 through DEC-16 and changes MODEL-7 after entry 25. | decided |
| 27 | [Peer identity, TLS sign-in and sharing programs](#27-peer-identity-tls-sign-in-and-sharing-programs) | CO-50, CO-51 and decisions below | 2026-11-30 to 2026-12-14 | Peer checks, network data, visitor access and billing, programs and listener commands. Adds MERGE-1 through MERGE-17 after entry 26. | decided |
| 28 | [First-release choices for compute, mail and support](#28-first-release-choices-for-compute-mail-and-support) | CO-144 and the decisions below | 2026-12-02 | Connected services, model access, enclaves, approvals, payments and the support conversation. Adds SCOPE-1 through SCOPE-15 after entry 27. | draft, cache-salt assertions and entry 10's Chutes spend job need review |
| 29 | [Running work in attached harnesses and managing integrations](#29-running-work-in-attached-harnesses-and-managing-integrations) | CO-52 and the decisions below | 2026-11-30 to 2026-12-14 | Harness installation, attached sessions, program review, calendar retries, connections and enclave setup. Adds ATTACH-1 through ATTACH-17 after entry 28. | draft, live conformance pending |
| 30 | [Launch disclosures, team accounts and Android mail](#30-launch-disclosures-team-accounts-and-android-mail) | CO-145 and the decisions below | 2026-11-27 to 2026-12-14 | Launch scope, service notices, Team and personal accounts, Android, mail and search. Adds NOTICE-1 through NOTICE-14 and revises MERGE-6. | draft, service and SDK dependencies pending |

Entries 26-30 were numbered 23-27 on sidecar before 2026-12-16 (unpublished); a reference dated before then to entry 23-27 or its sections from this run's code, tests, questions or ledger means the entry now numbered three higher. Their owner statements were renumbered twice on 2026-12-16, their test IDs unchanged both times: in the morning CO-118, CO-119 and CO-120 became CO-140, CO-141 and CO-142, since entries 23 to 25 use CO-118 to CO-139; and at 13:35's amendment of entry 23, which defines CO-140 as credit expiry (D-TIER-39), CO-140, CO-141 and CO-142 became CO-143, CO-144 and CO-145, above every CO number the designer's text and the repo use. So CO-118 to CO-120 → CO-140 to CO-142 → CO-143 to CO-145, in order: entry 26's statement is CO-143, entry 28's CO-144 and entry 30's CO-145. A reference by this run dated 2026-12-16 before that amendment to CO-140, CO-141 or CO-142 means CO-143, CO-144 or CO-145; CO-140 is the designer's from then on, and this run uses neither CO-141 nor CO-142. They were written without sight of entries 23 to 25: where they quote text that those entries also change, they quote it as entries 1 to 22 leave it.

## 1. Parallel by default: no bottlenecks, no blockers (CO-67)

Folded on 2026-12-15 (QD-1838) in commit dec003cab: DESIGN-COMPUTE.md §34 and Appendix K with the entry's 121 edits, DESIGN-UI.md's 13 edits, and [PAR-1 to PAR-17](INTEGRATION.md#par-1) in INTEGRATION.md section 10, with BOT-6 and PROG-3 changed; the PAR anchors here keep later entries' links working. <a id="par-1"></a><a id="par-2"></a><a id="par-3"></a><a id="par-4"></a><a id="par-5"></a><a id="par-6"></a><a id="par-7"></a><a id="par-8"></a><a id="par-9"></a><a id="par-10"></a><a id="par-11"></a><a id="par-12"></a><a id="par-13"></a><a id="par-14"></a><a id="par-15"></a><a id="par-16"></a><a id="par-17"></a>

## 2. ur.io/cli: "Zero waits" (UI-44)

Folded on 2026-12-15 (QD-1838) in commit 272d05a37: UI-44 among DESIGN-UI.md's owner statements and the CLI page's seventh point, "Zero waits", in DESIGN-UI.md, the site mockup's CLI page (`w-cli`) and FOCUS-SITE-HANDOFF.md, and [SITE-7](INTEGRATION.md#site-7)'s sources and first step, with UI-44's row in INTEGRATION.md section 10.5's map; no new test.

## 3. Deadlines, the critical first pass, and every host's resources (CO-69, CO-70)

Folded on 2026-12-15 (QD-1838) in commit a1f04c138: DESIGN-COMPUTE.md §35 with the entry's 104 edits and its 10 to Appendix K (K-97 and K-98 new), Appendix H gaining the six changed owner positions (CO-71), DESIGN-UI.md's 16 edits with its "to mock" list as Next item 11, and [DUE-1 to DUE-30](INTEGRATION.md#due-1) in INTEGRATION.md section 10; the DUE anchors here keep later entries' links working. <a id="due-1"></a><a id="due-2"></a><a id="due-3"></a><a id="due-4"></a><a id="due-5"></a><a id="due-6"></a><a id="due-7"></a><a id="due-8"></a><a id="due-9"></a><a id="due-10"></a><a id="due-11"></a><a id="due-12"></a><a id="due-13"></a><a id="due-14"></a><a id="due-15"></a><a id="due-16"></a><a id="due-17"></a><a id="due-18"></a><a id="due-19"></a><a id="due-20"></a><a id="due-21"></a><a id="due-22"></a><a id="due-23"></a><a id="due-24"></a><a id="due-25"></a><a id="due-26"></a><a id="due-27"></a><a id="due-28"></a><a id="due-29"></a><a id="due-30"></a>

## 4. No work left behind: open questions and unmerged work (CO-72, UI-45)

Folded on 2026-12-15 (QD-1838) in commit 22b6defa5: DESIGN-COMPUTE.md §36 with the entry's 69 edits and its 6 to Appendix K (K-99 new), Appendix H gaining the changed owner position (CO-73, Q-HARN-19), DESIGN-UI.md's 15 edits (T35 to T37 and CN9 new) with its "to mock" list as Next item 12, and [THR-1 to THR-17](INTEGRATION.md#thr-1) in INTEGRATION.md section 10, with [SITE-7](INTEGRATION.md#site-7)'s sources and first step changed for UI-46 as its Tests have it, so entry 5's fold makes only its DESIGN-UI.md, mock and handoff changes; the THR anchors here keep later entries' links working. <a id="thr-1"></a><a id="thr-2"></a><a id="thr-3"></a><a id="thr-4"></a><a id="thr-5"></a><a id="thr-6"></a><a id="thr-7"></a><a id="thr-8"></a><a id="thr-9"></a><a id="thr-10"></a><a id="thr-11"></a><a id="thr-12"></a><a id="thr-13"></a><a id="thr-14"></a><a id="thr-15"></a><a id="thr-16"></a><a id="thr-17"></a>

## 5. ur.io/cli: "No work left behind" (UI-46)

Folded on 2026-12-15 (QD-1838) in commit b2401bd0d: UI-46 among DESIGN-UI.md's owner statements and the CLI page's eighth point, "No work left behind", in DESIGN-UI.md, the site mockup's CLI page (`w-cli`) and FOCUS-SITE-HANDOFF.md; [SITE-7](INTEGRATION.md#site-7)'s sources and first step, with UI-46's row in INTEGRATION.md section 10.5's map, were changed at entry 4's fold (22b6defa5); no new test.

## 6. Redaction and human-only input (CO-74, CO-76)

Folded on 2026-12-15 (QD-1838) in commit c4f0e75e2: DESIGN-COMPUTE.md §37 with the entry's 64 edits (item 69, Appendix G.2's, needing none) and its 3 to Appendix K (K-100 and K-101 new), Q-CTXH-10 decided by the owner (CO-75) and no change to Appendix H, DESIGN.md's 3 edits to §16.7 and §16.8, RECORD.md's 3 edits to its file hashes, DESIGN-UI.md's 6 edits (T38 to T42, CN10 and CN11 new) with its "to mock" list as Next item 13, and [SCRUB-1 to SCRUB-18](INTEGRATION.md#scrub-1) and [HUMAN-1 to HUMAN-10](INTEGRATION.md#human-1) in INTEGRATION.md section 10, with [SITE-7](INTEGRATION.md#site-7)'s sources and first step and UI-47's map row changed for entry 7 as its Tests have it, so entry 7's fold makes only its DESIGN-UI.md, mock and handoff changes; the SCRUB and HUMAN anchors here keep later entries' links working. <a id="scrub-1"></a><a id="scrub-2"></a><a id="scrub-3"></a><a id="scrub-4"></a><a id="scrub-5"></a><a id="scrub-6"></a><a id="scrub-7"></a><a id="scrub-8"></a><a id="scrub-9"></a><a id="scrub-10"></a><a id="scrub-11"></a><a id="scrub-12"></a><a id="scrub-13"></a><a id="scrub-14"></a><a id="scrub-15"></a><a id="scrub-16"></a><a id="scrub-17"></a><a id="scrub-18"></a><a id="human-1"></a><a id="human-2"></a><a id="human-3"></a><a id="human-4"></a><a id="human-5"></a><a id="human-6"></a><a id="human-7"></a><a id="human-8"></a><a id="human-9"></a><a id="human-10"></a>

## 7. ur.io/cli: "Secrets stay secret" (UI-47)

Folded on 2026-12-15 (QD-1838) in commit e765611d9: UI-47 among DESIGN-UI.md's owner statements and the CLI page's ninth point, "Secrets stay secret", in DESIGN-UI.md, the site mockup's CLI page (`w-cli`, its grid now three by three) and FOCUS-SITE-HANDOFF.md; [SITE-7](INTEGRATION.md#site-7)'s sources and first step, with UI-47's row in INTEGRATION.md section 10.5's map, were changed at entry 6's fold (c4f0e75e2); no new test.

## 8. Getting started: `ur setup`, the harness checklist, the uninstall script and `ur doctor` (CO-77, CO-81)

Folded on 2026-12-16 (QD-1838) in commit 77d55fefa: DESIGN-COMPUTE.md §38 with the entry's 32 edits (IC-28, R-HARN-22, D-INST-1 to D-INST-19 and Q-INST-1 to Q-INST-20 new, Q-INST-1 to Q-INST-3 decided by the owner in CO-79) and its 3 to Appendix K (K-51 changed), no change to Appendix H, DESIGN.md's 10 edits to §4.10, §5.8, §16.7 and §16.16, DESIGN-UI.md's 3 edits (CN12 to CN14 new) with its "to mock" list as Next item 14, the site mockup's install box (`https://ur.io/app/install.sh`, then `ur setup`), and [INST-1 to INST-27](INTEGRATION.md#inst-1) in INTEGRATION.md section 10, with [SITE-7](INTEGRATION.md#site-7)'s sources, second hold and surfaces changed for the install box's `ur setup` and a CO-79 row in the map; the INST anchors here keep later entries' links working. <a id="inst-1"></a><a id="inst-2"></a><a id="inst-3"></a><a id="inst-4"></a><a id="inst-5"></a><a id="inst-6"></a><a id="inst-7"></a><a id="inst-8"></a><a id="inst-9"></a><a id="inst-10"></a><a id="inst-11"></a><a id="inst-12"></a><a id="inst-13"></a><a id="inst-14"></a><a id="inst-15"></a><a id="inst-16"></a><a id="inst-17"></a><a id="inst-18"></a><a id="inst-19"></a><a id="inst-20"></a><a id="inst-21"></a><a id="inst-22"></a><a id="inst-23"></a><a id="inst-24"></a><a id="inst-25"></a><a id="inst-26"></a><a id="inst-27"></a>

## 9. Files: names indexed, mentions linked, and `open` (CO-78, UI-48)

Folded on 2026-12-16 (QD-1838) in commit 8170b7c05: DESIGN-COMPUTE.md §39 with the entry's 57 edits (IC-29, R-HARN-23, R-CTXH-10, D-FILE-1 to D-FILE-9, D-OPEN-1 to D-OPEN-8, Q-FILE-1 to Q-FILE-9 and Q-OPEN-1 to Q-OPEN-11 new, Q-FILE-1 and Q-OPEN-1 decided by the owner in CO-80) and its 3 to Appendix K (K-102 and K-103 new), no change to Appendix H, DESIGN.md's 11 edits to §11.14, §16.5, §16.7, §16.10 and §18.5, RECORD.md's 7 edits to section 6.4's bodies and section 7's search text, DESIGN-UI.md's 8 edits (T43 to T46 and CN15 to CN17 new) with its "to mock" list as Next item 15, and [FILE-1 to FILE-11](INTEGRATION.md#file-1) and [OPEN-1 to OPEN-11](INTEGRATION.md#open-1) in INTEGRATION.md section 10, with a CO-80 row in the map. Three corrections the reader tests asked for: `SessionEntryBody.links` is field 15, since QD-1516 gave record.proto's `program_id` 13 and `schedule_id` 14; RECORD.md cites DESIGN-COMPUTE.md's sections in its own form, without §; and RECORD.md section 5.1 names `FileLink.sha256`. The FILE and OPEN anchors here keep later entries' links working. <a id="file-1"></a><a id="file-2"></a><a id="file-3"></a><a id="file-4"></a><a id="file-5"></a><a id="file-6"></a><a id="file-7"></a><a id="file-8"></a><a id="file-9"></a><a id="file-10"></a><a id="file-11"></a><a id="open-1"></a><a id="open-2"></a><a id="open-3"></a><a id="open-4"></a><a id="open-5"></a><a id="open-6"></a><a id="open-7"></a><a id="open-8"></a><a id="open-9"></a><a id="open-10"></a><a id="open-11"></a>

## 10. TEE inference at launch: Partner P, and Chutes paid in gamma (CO-82, CO-84, CO-85, CO-97)

Folded on 2026-12-16 (QD-1838) in commit 5d52c7d81: DESIGN-COMPUTE.md's 159 edits (CO-82 to CO-85 and CO-97 among the owner statements and in Appendix F, E5d, G-PROV-partner-p, D-TEEP-1 to D-TEEP-10 and Q-TEEP-1 to Q-TEEP-14 new, Q-CPHASE-2 decided (a), the TEE path at M12b for every TEE provider, Chutes paid in gamma with USDC its fallback), its six rows to Appendix H and its 2 edits to Appendix K (K-104 to K-112 new, of cause `outside`), DESIGN-UI.md's Q-OB-10 follow-on marked done for TEE models and nothing else there until Partner P is named, and [TEEP-1 to TEEP-11](INTEGRATION.md#teep-1) in INTEGRATION.md section 10, which gate version 0, with MODEL-4, GATE-1, MAIL-6 and BOT-2 moved to M12b, PAR-14's hold changed, and CO-83 and CO-97 rows in the map. Built before the merge, as the owner agreed (Q-TEEP-9). Two files that encoded the pre-fold text follow the folded one: the disclosure fixture's `inference:chutes` (the audit and terms lines) and the custody table's TEE provider row. The TEEP anchors here keep earlier links working. <a id="teep-1"></a><a id="teep-2"></a><a id="teep-3"></a><a id="teep-4"></a><a id="teep-5"></a><a id="teep-6"></a><a id="teep-7"></a><a id="teep-8"></a><a id="teep-9"></a><a id="teep-10"></a><a id="teep-11"></a>

## 11. Burner mail: email-security records checked, with tap to fix (CO-86, UI-49, CO-88)

Folded on 2026-12-16 (QD-1838) in commit 60938c7dc: DESIGN.md §15.9.1, after §15.9's App seams, with the entry's 90 edits across the front matter, §2.8 (EX2, dns-1, smtp-5, smtp-6, ext-3 and ext-16 new, the list's version note as v82, since the list had reached v81), §2.14 (D-TRUST-9), §5.4, §7.6, §12.1 to §12.16, §13.8, §14.6, §14.8, §14.11, §14.14, §15 (R-MAILDNS-1 to R-MAILDNS-11, D-MAILDNS-1 to D-MAILDNS-18 and Q-MAILDNS-1 to Q-MAILDNS-22 new, Q-MAILDNS-1 to Q-MAILDNS-4 decided by the owner in CO-87), §18.5 (`GetMailRecords`, `FixMailRecords`), §19.5, §19.8, §19.10, §22 (FS-151 new) and Appendices A, B and E; DESIGN-COMPUTE.md's 4 edits (CO-86 to CO-88 among the owner statements and in Appendices D and F) and K-113 and K-114 in Appendix K, of cause `outside`; DESIGN-UI.md's 7 edits (UI-49, B21, B22, TM10 and TM11 new) with its "to mock" list as Next item 16; and [MAILDNS-1 to MAILDNS-23](INTEGRATION.md#maildns-1) in INTEGRATION.md section 10, which gate the second pass, with the fake DNS host among the outside parties and CO-86, CO-87, CO-88 and UI-49 rows in the map. The MAILDNS anchors here keep earlier links working. <a id="maildns-1"></a><a id="maildns-2"></a><a id="maildns-3"></a><a id="maildns-4"></a><a id="maildns-5"></a><a id="maildns-6"></a><a id="maildns-7"></a><a id="maildns-8"></a><a id="maildns-9"></a><a id="maildns-10"></a><a id="maildns-11"></a><a id="maildns-12"></a><a id="maildns-13"></a><a id="maildns-14"></a><a id="maildns-15"></a><a id="maildns-16"></a><a id="maildns-17"></a><a id="maildns-18"></a><a id="maildns-19"></a><a id="maildns-20"></a><a id="maildns-21"></a><a id="maildns-22"></a><a id="maildns-23"></a>

## 12. Model picker: recommended combinations with N× tags (CO-89, UI-50, CO-90, CO-91, CO-92)

Folded on 2026-12-16 (QD-1838) in commit 128bb8446: DESIGN-COMPUTE.md §40, "The model picker: recommended combinations and their N× tags", after §39, with the entry's 50 edits across the front matter (CO-89 to CO-92 among the owner statements, PICK among the codes, IC-30, §40 in the contents), §2.4 (IC-30), §2.8, §5.4 (the policy's `tags` line), §6.3, §7.2 (R-HARN-24), §7.4, §7.5, §7.9, §15.1 (`ur models`, `ur models show`, `ur models set`, `ur harness`), §15.3 (`Picker`), §15.4, §16.4 (`picks`), §18, §18.1, §19.1, §19.4, §30.7, §31.4, §31.8, §31.10, §31.15 and Appendices A (D-PICK-1 to D-PICK-18), B (Q-PICK-1 to Q-PICK-21, Q-PICK-1 to Q-PICK-6 decided by the owner in CO-90), C, D, E, F (CO-89 to CO-92), G, H (the entry's two rows) and I, and K-115 in Appendix K, of cause `outside`; DESIGN-UI.md's 17 edits (UI-50, T4 rewritten as the picker, T47 to T49 and CN18 new, the CLI page's number) with its "to mock" list as Next item 17; the CLI page's mock, FOCUS-SITE-HANDOFF.md, CONSOLE-HANDOFF.md and design/pitch6.html, with design/pitch6.pdf printed again from it; README.md's footnote link pointed at §40, its two edits having been applied on 2026-12-09; and [PICK-1 to PICK-18](INTEGRATION.md#pick-1) in INTEGRATION.md section 10, which gate the second pass, with BOT-11's "also" and SITE-7 changed and CO-89 to CO-92 and UI-50 rows in the map. The PICK anchors here keep earlier links working. <a id="pick-1"></a><a id="pick-2"></a><a id="pick-3"></a><a id="pick-4"></a><a id="pick-5"></a><a id="pick-6"></a><a id="pick-7"></a><a id="pick-8"></a><a id="pick-9"></a><a id="pick-10"></a><a id="pick-11"></a><a id="pick-12"></a><a id="pick-13"></a><a id="pick-14"></a><a id="pick-15"></a><a id="pick-16"></a><a id="pick-17"></a><a id="pick-18"></a>

## 13. Program templates: checks that carry the judgment (CO-93)

Folded on 2026-12-16 (QD-1838) in commit 9d204be4e: DESIGN-COMPUTE.md §41, "Program templates: checks that carry the judgment", after §40, with the entry's 47 edits across the front matter (CO-93 and CO-94 among the owner statements, TMPL among the codes, IC-1 to IC-34, §41 in the contents), §2.4 (IC-31 to IC-34), §2.8, §7.5, §15.1 (`ur program templates`, `ur program new --template`, `ur program checks`, `ur program update`), §15.4, §16.3 (kind 29), §18, §18.1 (the template tasks TT-1 to TT-12), §19.1, §19.4, §29.1, §29.2 (R-PROG-13), §29.4 (kind `template`, `Goal`, `Why`, `Done`, `Task`, `Repos`, `Checks`, `Template`), §29.6, §29.8, §29.9, §29.10, §29.13, §29.18, §31.7, §33.8, §36.16 and Appendices A (D-TMPL-1 to D-TMPL-20), B (Q-TMPL-1 to Q-TMPL-21, Q-TMPL-1 to Q-TMPL-5 decided by the owner in CO-94), C, D, E, F (CO-93, CO-94), G, G.1 and I, and K-83 changed and K-116 to K-119 new in Appendix K; Appendix H gains no row, since the entry changes no earlier owner position; DESIGN-UI.md's 9 edits (T13, T14, T17, T18, T50 to T53 and CN19 new) with its "to mock" list as Next item 18; and [TMPL-1 to TMPL-19](INTEGRATION.md#tmpl-1) in INTEGRATION.md section 10, which gate the second pass, with CO-93 and CO-94 rows in the map and no existing test changed. The TMPL anchors here keep earlier links working. <a id="tmpl-1"></a><a id="tmpl-2"></a><a id="tmpl-3"></a><a id="tmpl-4"></a><a id="tmpl-5"></a><a id="tmpl-6"></a><a id="tmpl-7"></a><a id="tmpl-8"></a><a id="tmpl-9"></a><a id="tmpl-10"></a><a id="tmpl-11"></a><a id="tmpl-12"></a><a id="tmpl-13"></a><a id="tmpl-14"></a><a id="tmpl-15"></a><a id="tmpl-16"></a><a id="tmpl-17"></a><a id="tmpl-18"></a><a id="tmpl-19"></a>

## 14. Strong and weak harnesses: structure set per model by measurement (CO-95)

Folded on 2026-12-16 (QD-1838) in commit d56f06393: DESIGN-COMPUTE.md §42, "Strong and weak harnesses: structure set per model by measurement", after §41, with the entry's 292 edits across the front matter (CO-95 and CO-96 among the owner statements, HSTR among the codes, IC-1 to IC-36, §42 in the contents), §2.4 (IC-35 and IC-36), §6.3, §7.2, §7.4, §7.5 (`report_problem`, a weak harness's tools), §7.13 to §7.15, §7.17, §15.1, §18, §18.1, §19.1, §19.4, §20.6, §20.9, §29.10, §31, §33.5, §33.8, §34.10, §34.12, §34.16, §34.17, §35.6 to §35.8, §35.11, §35.17, §35.21, §35.23 to §35.25, §36.5, §36.16, §39.12, §39.13, §39.25, §40.8, §40.11, §40.12 and Appendices A (D-HSTR-1 to D-HSTR-20), B (Q-HSTR-1 to Q-HSTR-24, Q-HSTR-1 to Q-HSTR-5 decided by the owner in CO-96), C, D, E, F (CO-57 renamed; CO-95, CO-96), G, G.1, H (the five changed owner positions) and I, 164 of them renaming the Harness's two modes the strong and the weak harness, and K-91 and K-92 changed in Appendix K; DESIGN-UI.md's 12 edits (T1, T8, T14, T33, T35, T48 and CN18 among them) with its "to mock" line as Next item 19; and [HSTR-1 to HSTR-19](INTEGRATION.md#hstr-1) in INTEGRATION.md section 10, which gate the second pass, with BOT-7, BOT-8, PAR-17 and DUE-3 changed in full, 23 tests renamed, CO-95 and CO-96 rows in the map and CO-57's renamed. The HSTR anchors here keep earlier links working. <a id="hstr-1"></a><a id="hstr-2"></a><a id="hstr-3"></a><a id="hstr-4"></a><a id="hstr-5"></a><a id="hstr-6"></a><a id="hstr-7"></a><a id="hstr-8"></a><a id="hstr-9"></a><a id="hstr-10"></a><a id="hstr-11"></a><a id="hstr-12"></a><a id="hstr-13"></a><a id="hstr-14"></a><a id="hstr-15"></a><a id="hstr-16"></a><a id="hstr-17"></a><a id="hstr-18"></a><a id="hstr-19"></a>

## 15. Import: skill repos in their own enclave, and Featured skills (CO-98)

Folded on 2026-12-16 (QD-1838) in commit b071855a0: DESIGN-COMPUTE.md §43, "Import: skill repos in their own enclave, and Featured skills", after §42, with the entry's 85 edits across the front matter (CO-98 to CO-102 among the owner statements, IMP among the codes, IC-1 to IC-39, §43 in the contents), §2.4 (IC-37 to IC-39), §2.8 (`import:enclave` and its text), §7.5, §7.8, §7.10, §7.12, §8.3, §8.7, §8.8, §8.12 (Q-GW-2, Q-GW-3), §11.4, §11.6, §11.8, §11.10, §11.13, §11.14, §15.1 (`ur import` and its subcommands), §15.4, §16.3 (kinds 19, 22, 24 and 26, and `CanonicalActionDetail5`'s field 5, `ImportFields`), §18, §18.1, §19.1, §19.4, §20.9, §20.12, §29.1, §29.2 (R-PROG-14), §29.4 (kind `import`, `ProgramImport`), §29.6, §29.8, §29.9, §29.11, §29.13, §29.18, §36.16, §38.7, §38.8, §41.5, §41.7 and Appendices A (D-IMP-1 to D-IMP-20, D-IMP-4 deferred by the owner), B (Q-IMP-1 to Q-IMP-28; Q-GW-2 and Q-GW-3), C, D, E, F (CO-98 to CO-102), G, G.1, H (the three changed owner positions) and I, and K-51 and K-54 changed and K-121 to K-128 new in Appendix K; DESIGN-UI.md's 17 edits (UI-51 among the owner statements, T1, T2, T8, T13, T17, T21, T32, T35, CN12, T54 to T59 and CN20 new) with its "to mock" list as Next item 20; README.md's services image, its Enclaves card naming the skill packs you import; and [IMP-1 to IMP-23](INTEGRATION.md#imp-1) in INTEGRATION.md section 10, which gate the second pass, with CO-98 to CO-102 and UI-51 rows in the map and no existing test changed. The IMP anchors here keep earlier links working. <a id="imp-1"></a><a id="imp-2"></a><a id="imp-3"></a><a id="imp-4"></a><a id="imp-5"></a><a id="imp-6"></a><a id="imp-7"></a><a id="imp-8"></a><a id="imp-9"></a><a id="imp-10"></a><a id="imp-11"></a><a id="imp-12"></a><a id="imp-13"></a><a id="imp-14"></a><a id="imp-15"></a><a id="imp-16"></a><a id="imp-17"></a><a id="imp-18"></a><a id="imp-19"></a><a id="imp-20"></a><a id="imp-21"></a><a id="imp-22"></a><a id="imp-23"></a>

## 16. Direct-call overruns: charged to the network, the person asked, and watched (CO-103, CO-104)

Folded on 2026-12-16 (QD-1838) in commit 0e5a84bd8: DESIGN-COMPUTE.md §44, "Direct-call overruns: charged to the network, the person asked, and watched", after §43, with the entry's 72 edits across the front matter (item 2 of the additions; CO-103, CO-104 and CO-106 among the owner statements, OVR among the codes, IC-1 to IC-40, §44 in the contents), §2's threats, §2.4 (IC-6; IC-40), §2.8, §6.6 (settlement in full, `provider_stopped` and `provider_paused`), §9.4 (`overrun_nano_usd` and `declared_id` in place of `absorbed_nano_usd`, and `compute_overrun_question`), §9.7, §9.9, §9.10, §9.11, §9.13, D-BAL-5, D-BAL-15, Q-BAL-14, Q-BAL-16 (decided by the owner in CO-103), §9's risks, §14.3 (`GET api/compute/overruns`, `POST api/compute/overruns/answer`), §14.5, §14.6 (compute-3, compute-6), §14.7, §15.1 (`ur compute providers`), §15.3, §16.4 (`direct_stopped`), §16.6, §17, §18, §19.1, §19.4 (187.5 to 270.5 engineer-months) and Appendices A (D-OVR-1 to D-OVR-12), B (Q-OVR-1 to Q-OVR-15, Q-OVR-1 decided by the owner in CO-106), C, D (`direct_stopped` and the `compute` topic's hint), F (CO-103, CO-104, CO-106), G (Q-BAL-16 settled, G.2's M12b row gone), G.1, H (the two changed owner positions) and I, and K-129 new in Appendix K; DESIGN-UI.md's 7 edits (UI-52 among the owner statements, T4, T7, T60 new, the terminal's Needs you, CN6 and the overrun's words) with its "to mock" list as Next item 21; INTEGRATION.md Appendix A's CTEST-M12-07, its test `TestComputeDirectOverrunAsksAndPauses`; and [OVR-1 to OVR-10](INTEGRATION.md#ovr-1) in INTEGRATION.md section 10, which gate the second pass, with [MODEL-3](INTEGRATION.md#model-3) and [PAY-4](INTEGRATION.md#pay-4) changed in full and CO-103, CO-104, CO-106 and UI-52 rows in the map. The dashboard, its test, the monitor signal and the counters are server's, built with §44 in the second pass, on M12b. The OVR anchors here keep earlier links working. <a id="ovr-1"></a><a id="ovr-2"></a><a id="ovr-3"></a><a id="ovr-4"></a><a id="ovr-5"></a><a id="ovr-6"></a><a id="ovr-7"></a><a id="ovr-8"></a><a id="ovr-9"></a><a id="ovr-10"></a>

## 17. Linux updates: `ur` checks the signed sums and updates itself (CO-105)

Folded on 2026-12-16 (QD-1838) in commit c8f8f8efc: DESIGN-COMPUTE.md §45, "Linux updates: ur checks the signed sums and updates itself", after §44, with the entry's edits across the front matter (item 15 of the additions; CO-105 and CO-107 among the owner statements, UPD among the codes, IC-1 to IC-41, entry 17 among what is built before the merge, §45 in the contents), §2.4 (IC-41), §2.8, §11.3 and D-ENC-22, §18, §19.1, §19.4 (188.5 to 272 engineer-months), §38.14, §38.16 (the Updates check), §38.17 and Appendices A (D-UPD-1 to D-UPD-17), B (Q-UPD-1 to Q-UPD-17, Q-UPD-1 decided by the owner in CO-107), F (CO-105, CO-107), G (Q-UPD-1 settled), G.1 and H, and K-51 changed in Appendix K; DESIGN.md's 23 edits (Q-REPO-6 decided by CO-105, so no owner question is open; §2.8's EX7, ext-11, and ext-17 new, the metadata list at v83; §4.10's Linux row, release integrity, uninstall, harness configs and updates; §4.14, §4.16 to §4.18, §5.8's units, §16.7's path, §18.9's hosts and the register); DESIGN-DEFER.md's apt and yum repositories, now Later; DESIGN-UI.md's 3 edits (CN1's update line, CN21 new, the docs' Update part) with its "to mock" list as Next item 22; and [UPD-1 to UPD-13](INTEGRATION.md#upd-1) in INTEGRATION.md section 10, UPD-1 to UPD-11 and UPD-13 gating version 0 at M6 and UPD-12 the second pass, with CO-105 and CO-107 rows in the map and no existing test changed. It is built before the merge, with DESIGN's M6 (CO-107; HANDOFF.md section 11; [UPDATES-HANDOFF.md](UPDATES-HANDOFF.md)), `ur doctor`'s Updates check and the uninstall script's part with entry 8. The UPD anchors here keep earlier links working. <a id="upd-1"></a><a id="upd-2"></a><a id="upd-3"></a><a id="upd-4"></a><a id="upd-5"></a><a id="upd-6"></a><a id="upd-7"></a><a id="upd-8"></a><a id="upd-9"></a><a id="upd-10"></a><a id="upd-11"></a><a id="upd-12"></a><a id="upd-13"></a>

## 18. Google AI plans: the person's own Antigravity, run by sidecar (CO-108)

Folded on 2026-12-16 (QD-1838) in commit 17a51bc4e: DESIGN-COMPUTE.md §46, "Google AI plans: the person's own Antigravity, run by sidecar", after §45, with the entry's edits across the front matter (item 16 of the additions; CO-108 and CO-109 among the owner statements, GPLAN among the codes, IC-1 to IC-42, entry 18 among the sections added, §46 in the contents), §2.3, §2.4 (IC-42), §2.7, §2.8, §6.3, §7.12, §7.13, §8.12 (Q-GW-4), §15.1, §15.3, §15.4, §16.4, §18, §19.1, §19.4, §30.1, §30.3, §30.4, §30.10, §40.7, §43.10 and Appendices A (D-GPLAN-1 to D-GPLAN-14), B (Q-GPLAN-1 to Q-GPLAN-17, Q-GPLAN-1 decided by the owner in CO-109), C, D, F (CO-108, CO-109), G (Q-GPLAN-1 settled), G.1, H (three positions) and I, and K-37, K-87, K-89 and K-90 changed and K-130 and K-131 new in Appendix K; DESIGN-UI.md's 11 edits (T4, T19, T21, T23, T24, A6, the CLI page's "Works with" and the follow-on changes, T61 new) with its "to mock" list as Next item 23; and [GPLAN-1 to GPLAN-10](INTEGRATION.md#gplan-1) in INTEGRATION.md section 10, gating the second pass in wave 8 after UPD-12, with SITE-7 changed and CO-108 and CO-109 rows in the map. It is built in the second pass, on M11, M12a, M13a and M14 (§46.20). The GPLAN anchors here keep earlier links working. <a id="gplan-1"></a><a id="gplan-2"></a><a id="gplan-3"></a><a id="gplan-4"></a><a id="gplan-5"></a><a id="gplan-6"></a><a id="gplan-7"></a><a id="gplan-8"></a><a id="gplan-9"></a><a id="gplan-10"></a>

## 19. Block Wizard: clean up Burner's inbox, one sender at a time (CO-110)

Folded on 2026-12-17 (QD-1838) in commit 5c0f94f91: DESIGN.md §15.9.2, "Block Wizard: clean up Burner's inbox, one sender at a time", after §15.9.1 and before §15.10, with the entry's edits across the front matter (BW among the codes), §8.5 (the `secret` kind holding the block set), §15.2 (R-BW-1 to R-BW-10), §15.5 (refusals at RCPT and at the message's last byte, before `250`), §15.7 (the block key, `bw/`, the index's exclusions), §15.9 (Spam, App seams), §15.10 (approved recipients), §15.11, §15.12 (D-BW-1 to D-BW-16), §15.13 (Q-BW-1 to Q-BW-18, Q-BW-1 decided by the owner in CO-111), §15.15, §15.16, §15.17, §16.5, §16.6, §16.13 (D-MCP-17), §18.5 (`SidecarMail`'s Block Wizard calls and types) and Appendices A (613 D- items) and B (257 Q- items); DESIGN-COMPUTE.md's owner statements and Appendix F (CO-110, CO-111), and K-132 to K-135 new in Appendix K; DESIGN-UI.md's 9 edits (UI-53, Burner's lead, B12, B18, B19, B20, the follow-on changes, B23 to B26 new) with its "to mock" list as Next item 24; and [BW-1 to BW-16](INTEGRATION.md#bw-1) in INTEGRATION.md section 10, gating the second pass in wave 8 after GPLAN, with CO-110, CO-111 and UI-53 rows in the map. It is built in the second pass, on M7, M8 and M9 (§15.17). The BW anchors here keep earlier links working. <a id="bw-1"></a><a id="bw-2"></a><a id="bw-3"></a><a id="bw-4"></a><a id="bw-5"></a><a id="bw-6"></a><a id="bw-7"></a><a id="bw-8"></a><a id="bw-9"></a><a id="bw-10"></a><a id="bw-11"></a><a id="bw-12"></a><a id="bw-13"></a><a id="bw-14"></a><a id="bw-15"></a><a id="bw-16"></a>

## 20. Frontier labs: every route named first, and TEE only closing them (CO-112)

Folded on 2026-12-17 (QD-1838) in commit 4884eb88a: DESIGN-COMPUTE.md §47, "Frontier labs: every route named first, and TEE only closing them", after §46 and before Appendix A, with the entry's edits across the front matter (item 1 of the additions and the disclosures' paragraph; CO-112 and CO-115 among the owner statements, FL among the codes, IC-1 to IC-43, entry 20 among the sections added and the pieces built before the merge, §47 in the contents), §2.3, §2.4 (IC-43), §2.7, §2.8 (the servers' paragraph, `harness:<binary>`'s row, its form's training, tools and TEE only lines, and `<training>, by harness:`), §3.4 (CF-23), §6.3, §7.5, §7.12 (Asking, the floor at the session, `refused`, billing), §15.2, §16.4, §16.7 (D-CACL-10), §18, §19.1, §19.4, §28.8, §28.13, §30.13 (the plans' training lines), §38.8, §40.13, §40.16, §46.8, §46.18 (Q-GPLAN-6) and Appendices A (D-CACL-10; D-FL-1 to D-FL-7, decided by the owner in CO-115), B (Q-FL-1 to Q-FL-5, decided by the owner in CO-115), C (Frontier lab), D, E, F (CO-112, CO-115), G (Q-FL-1 to Q-FL-5 settled), G.1 and I, and K-136 new in Appendix K; DESIGN.md's §16.5 (TEE only and the floor) and §16.7 (the install's line); DESIGN-UI.md's 7 edits (T4, T22, T49, CN12, the Bot page and two follow-on rows) with its "to mock" list as Next item 25; and [FL-1 to FL-10](INTEGRATION.md#fl-1) in INTEGRATION.md section 10, FL-7 and FL-9 gating version 0 in waves 1 and 5 and the rest the second pass in wave 8 after BW, with CO-112 and CO-115 rows in the map. As the owner decided (CO-115, Q-FL-5), `ur install <binary>`'s line (M3) and the labs' disclosure texts (M11, M12a) are built before the merge, and the rest in the second pass (§47.16). The FL anchors here keep earlier links working. <a id="fl-1"></a><a id="fl-2"></a><a id="fl-3"></a><a id="fl-4"></a><a id="fl-5"></a><a id="fl-6"></a><a id="fl-7"></a><a id="fl-8"></a><a id="fl-9"></a><a id="fl-10"></a>

## 21. Where TEE work runs: verified sellers compete, and the device shows who holds the machine (CO-113)

Folded on 2026-12-17 (QD-1838) in commit 6fb4dcdce. See DESIGN-COMPUTE.md §4.3.1 and §6.6.1 and DESIGN-UI.md T62 and [the TEE tests](INTEGRATION.md#tee-1) in INTEGRATION.md §10.10. <a id="tee-1"></a><a id="tee-2"></a><a id="tee-3"></a><a id="tee-4"></a><a id="tee-5"></a><a id="tee-6"></a><a id="tee-7"></a><a id="tee-8"></a><a id="tee-9"></a><a id="tee-10"></a><a id="tee-11"></a><a id="tee-12"></a><a id="tee-13"></a><a id="tee-14"></a>

## 22. Harness2's learnings: improvement loops that checks admit, in sidecar's own Harness (CO-114)

Folded on 2026-12-17 (QD-1838) in commit 07676b2aa. See DESIGN-COMPUTE.md §31.14.1, DESIGN.md §4 and DESIGN-UI.md T14, T51 and T53 and [the HIMP tests](INTEGRATION.md#himp-1) in INTEGRATION.md §10.10. <a id="himp-1"></a><a id="himp-2"></a><a id="himp-3"></a><a id="himp-4"></a><a id="himp-5"></a><a id="himp-6"></a><a id="himp-7"></a><a id="himp-8"></a><a id="himp-9"></a><a id="himp-10"></a><a id="himp-11"></a><a id="himp-12"></a><a id="himp-13"></a><a id="himp-14"></a>

## 23. Compute plans: tiers that include Pro, $5 credits, pay as you go, and a month reserved (CO-118)

Folded on 2026-12-17 (QD-1838) in commit 02b972d2d. See DESIGN-COMPUTE.md §48 and DESIGN-UI.md and [the TIER tests](INTEGRATION.md#tier-1) in INTEGRATION.md §10.10. <a id="tier-1"></a><a id="tier-2"></a><a id="tier-3"></a><a id="tier-4"></a><a id="tier-5"></a><a id="tier-6"></a><a id="tier-7"></a><a id="tier-8"></a><a id="tier-9"></a><a id="tier-10"></a><a id="tier-11"></a><a id="tier-12"></a><a id="tier-13"></a><a id="tier-14"></a><a id="tier-15"></a><a id="tier-16"></a><a id="tier-17"></a><a id="tier-18"></a><a id="tier-19"></a><a id="tier-20"></a><a id="tier-21"></a><a id="tier-22"></a><a id="tier-23"></a><a id="tier-24"></a><a id="tier-25"></a><a id="tier-26"></a><a id="tier-27"></a><a id="tier-28"></a><a id="tier-29"></a><a id="tier-30"></a>

## 24. An independent reviewer at delivery, apart from the mentor (CO-133)

Folded on 2026-12-17 (QD-1838) in commit 1f5b42c3a. See DESIGN-COMPUTE.md §49 and DESIGN-UI.md T69 to T71 and [the IREV tests](INTEGRATION.md#irev-1) in INTEGRATION.md §10.10. <a id="irev-1"></a><a id="irev-2"></a><a id="irev-3"></a><a id="irev-4"></a><a id="irev-5"></a><a id="irev-6"></a><a id="irev-7"></a><a id="irev-8"></a><a id="irev-9"></a><a id="irev-10"></a><a id="irev-11"></a><a id="irev-12"></a>

## 25. The prompt cache: maximized to minimize cost (CO-135, CO-136)

Folded on 2026-12-17 (QD-1838) in commit 79b5cf66a. See DESIGN-COMPUTE.md §50 and DESIGN-UI.md and [the CACHE tests](INTEGRATION.md#cache-1) in INTEGRATION.md §10.10. <a id="cache-1"></a><a id="cache-2"></a><a id="cache-3"></a><a id="cache-4"></a><a id="cache-5"></a><a id="cache-6"></a><a id="cache-7"></a><a id="cache-8"></a><a id="cache-9"></a><a id="cache-10"></a><a id="cache-11"></a><a id="cache-12"></a><a id="cache-13"></a><a id="cache-14"></a><a id="cache-15"></a><a id="cache-16"></a><a id="cache-17"></a><a id="cache-18"></a><a id="cache-19"></a><a id="cache-20"></a><a id="cache-21"></a><a id="cache-22"></a><a id="cache-23"></a><a id="cache-24"></a><a id="cache-25"></a>

## 26. Devices, mail, support and model calls after the December decisions

**Status** — Decisions of 27 November and 2, 3, 8 and 14 December 2026. The rules below are decided, the Burner report’s notice and retention among them (QD-1819). This entry adds no current release gate. Code status is separate from the decisions below.

**Summary.** This entry separates signing out from erasure, identifies the device that holds a session, and tells a person who can read their data before they act. It also settles what a spam report carries and keeps, how a plan uses a device, how chain payments stop, which provider checks remain closed and where a Harness run records its mode. Fold these changes after entries 1–25, keeping their independent requirements.

### Decisions and their sources

The owner chose the answers to QD-1758 through QD-1777 on 8 December. The earlier plan and inbox answers, QD-1727 and QD-1737 through QD-1744, took the recommended option under the owner’s standing acceptance on 3 December. The same rule applied on 8 December to QD-1753, QD-1754, QD-1784, QD-1785, QD-1786, QD-1788, QD-1789, QD-1792 and QD-1794, and on 14 December to QD-1819. QD-1819 answers what QD-1768 asked for first: what a Burner report carries, how long it is kept and its notice. QD-1768 asked for the owner’s word on them, and QD-1819 gives it under that standing acceptance. Those answers were accepted without asking the owner individually. The quoted choices and user-facing words below come from those decisions and [Cathedral’s integration report](design/reports/Cathedral%20enclave%20integration.md#what-the-owner-decided). The earlier draft in that report used CO-50, since assigned to programs. CO-143 below records the existing choices, including the owner’s override of “Ship the screens, gated (Recommended)”.

| Owner statement | Words and date | Where it applies |
|---|---|---|
| CO-143 | “Enclaves are not gated. We have two providers at merge. Just reword to what we have.” For Cathedral, “As offered today”. For its mail indexer, “Allow it, with the disclosure”. “USD key at launch, gamma later (Recommended)”, “Pay per use first (Recommended)”, “Public terms for now” and “Accept them all (Recommended)” (27 November 2026, Q-OB-35 and Q-CATH-2 through Q-CATH-13). | DESIGN-COMPUTE §§2.6, 4.4, 4.7, 11 and 19, DESIGN-UI B10 and item 12 below. |

### Changes to the current text

#### Devices and accounts

1. **DESIGN §§5.6, 5.9 and 7.9, QD-1764.** In D-CORE-15’s Absent row, after “the person confirms re-enrollment as a new device”, add the following rule to enrollment and recovery too. If one network loses its keychain, offer its recovery code first. Before starting over, tell the person that the old device’s data on this phone is lost, that the old device stays listed until revoked and that this phone starts fresh. Only the person’s confirmation in the app or on the terminal may start over. Refuse MCP, a harness ancestor, a healthy keychain, a locked or failed store and a revoked device. Keep the old sealed files out of the live network. A restart sees either the original loss or an unenrolled network awaiting a new device. Remove the retained files only after that network’s new enrollment commits. A failed attempt cannot expose a candidate’s identity or anchor. Return the old device ID and offer “Revoke the old device” on another device. Starting over never revokes it. The whole-instance loss rule is unchanged.

2. **DESIGN §§5.6, 18.5 and 18.6, QD-1767.** Distinguish account sign-out from the device action in the devices list and transitions. Account sign-out closes the Sidecar and keeps its state. The phone stays admitted until the person signs the device out or another device revokes it. Only “Sign out” on this device’s row calls `Logout`. First explain what will be lost. If this phone holds a repo’s only copy, identify it and offer to move it before confirmation.

3. **DESIGN §§7.5, 7.8 and 15.8, I-18 and DESIGN-UI TM4, B15, B17 and Q-UI-38, QD-1763 and QD-1766.** Keep each auth key’s name under its ID in the network’s encrypted config. Other readers see it after sync. The server stores no name, so §2.8 gains no field. Only a Team may invite. In a personal network B15 and B17 offer the owner alone and say “Create a team to add people”. This supersedes the personal-network invitation wording in Q-UI-38.

4. **DESIGN §§20.4, 20.5 and 20.9, Seats, QD-1786.** Until owner decision 929’s purchased seats land, `GET /network/team-settings` reports `paid` as `team.included_seats` while the Team has a live `team_subscription`, otherwise zero. Read `used` with `CountTeamSeatsInTx` at the time of the request. Usage above the base is metered. When billing changes, change the read in the same release. Paid then counts the store and Stripe seats together, and used counts members holding one.

#### Burner, repositories and tags

5. **DESIGN §§15.7–15.9, QD-1727 and QD-1765.** Beside the spam model `s/model`, keep one sealed `s/inboxes` file in the member’s own mailbox. For each address it holds the name in Burner, the All inboxes switch and the notification switch. Only the person’s devices read these settings. The mailbox format owner supplies the corresponding message and format row. In DESIGN-COMPUTE §11.10 retain a single dependency for Mail tools items 2 and 4. The design owner supplies §11.10 and §23’s mail text before the indexer or the SDK’s `Mail().Tools()` is built.

6. **DESIGN §§5.4 and 15.9 item 1, I-8, DESIGN-COMPUTE §22.4 and entry 19, QD-1753.** The confirmed one-click unsubscribe is an outward action. Bind the approved effect to the stored message and the exact destination. Require a verified DKIM signature covering both `List-Unsubscribe` and `List-Unsubscribe-Post`. Send the fixed RFC 8058 control value `List-Unsubscribe=One-Click` through the network’s egress as entry 19 specifies. Keep the incoming body local. An unrelated valid signature, a changed destination or missing approval authorizes nothing. The live action waits for the gate, signature checks and passkey prerequisite.

7. **DESIGN §15.9 item 3, §21.8 and §2.8’s api-14, QD-1768 and QD-1819.** Replace “Its route and the words §2.8 needs for what it carries come with its code.” with what a report carries and keeps. QD-1768 asked for the §2.8 words and the notice first, with the owner’s word. QD-1819 settles them under the owner’s standing acceptance: the headers stay only until the join, as §21.8 already treats every report’s third-party data. A Burner report sends URnetwork only the headers of a message URnetwork carried whose sending network’s DKIM signature verifies (§14.8), never the body or attachments. api reads them only to join the report to the sending network and then drops them. The case keeps what every report’s case keeps, and never the headers, the person’s address, or which network or account reported. A route that authenticates the device keeps that promise too. §21.8’s two promises hold unchanged: third-party data is dropped after the join, and a reporter’s address is never kept. A reviewer therefore sees the case’s join and not the sender or subject, and an appeal cannot recheck the headers.

    In §2.8, api-14’s *sees* gains: “Burner's spam reports (§21.8): the headers of a message URnetwork carried whose sending network's DKIM signature verifies (§14.8), sent by the person's device on the person's Report spam, never the body or attachments. They name the person's own receiving address, the sender's, the subject and the route. api reads them only to join the report to the sending network. The case then keeps what every report's case keeps: the sending network, the join keys with the Message-ID hash, and reporter class `burner`. It never keeps the headers, the person's address, or which network or account reported.” Its *ttl* gains: “a Burner report's headers only until its join, as every report's third-party data”.

    Show this notice before the first report and beside Burner’s report switch: “When you report spam that was sent through URnetwork, this device sends URnetwork the message's headers, never its text or attachments. Headers name the sender, the subject, your address and the servers the message passed through. URnetwork uses them only to find the network that sent the message, then deletes them, your address included. The report is not linked to your account. Reporting is on at first; you can turn it off here. If you also turn on reporting to the sender's provider, that provider gets the whole message and your address.”

    Then build the route and the SDK calls. The api-14 words go into §2.8 and `metadata_list.yml` with the route’s code, not before it. Until the row exists, offer the tools with reporting off. The separate choice to tell the sender’s provider still governs that report, which carries the whole message and so the person’s address.

8. **DESIGN §§11.11 and 12, Git access and D-DNS-2, QD-1758.** In `ur://<net>/<repo>` use a network label or alias when one exists. For an unlabeled hosted network, `evs_repos` gives `ur://<network-id>/<repo>` using the canonical network ID, and the daemon’s git resolver accepts that ID. The ID grants no access. The listing and resolver are separate implementation steps.

9. **DESIGN §§7.7, 7.9, 8.4 and 8.8 and DESIGN-COMPUTE §§16.6, 26.6 and 26.7, QD-1754.** With the feature active and no document, read the exact tags file as a canonical `ConfigAtomTable` in strict name order, with no unknown field. Match the inventory commitment sealed in signed settings. Refuse collisions with groups, fixed or derived selectors, the network wildcard and enclave claims. Leave the mail indexer’s tag, `enclave` and `enclave-*` to their own authorizers. Project eligible ordinary IDs in byte order into a separate direct-admission set. Only direct `SidecarAdmit` reads it. At the statement’s position, its sole signer must be a standing device of a current Owner or Admin. A document suppresses the set. No implicit tag owner enters an atom, `CanApplyTag`, a confirmation, a revocation or a Delegation. Until both fields, registration, activation, the bootstrap exception and admission checks exist, refuse a flagged head without a document. Unflagged compilation stays byte-for-byte unchanged.

#### Sessions and support

10. **DESIGN-COMPUTE §§7.10 and 24.7, QD-1759.** One harness at a time runs the agent. Others may join to watch and add prompts. A claim is a sealed record in the session’s own repo. The harness renews its lease while it holds the session. The lease ends shortly after renewals stop. The harness settings contain the lease duration and set its default. Any device with access can see who holds it. A competing claim is refused and the refusal names the holder. Add `claimed_by` only after the lease is implemented. A claim changes no existing rule about which device may resume the original run.

11. **DESIGN-COMPUTE §§2.8, 28.7, 28.12 and 28.13, DESIGN-UI S1–S3 and RECORD §8, QD-1760 to QD-1762.** After Delete, offer “Erase my record of it too” separately. Ask again, use the record’s own erasure and show progress. In a Team say the Team keeps its row and an admin can erase it. For `support:urnetwork` version 2, add the owner’s words of 27 November, “a person runs and reviews support every day and is copied on every message, with an AI agent helping sort and answer”. In the summary and list use “its model's provider”. Name the company only in the support line’s subprocessor list. The policy signers publish the text at their next signing. Update the SDK test copy then and show the whole signed text. Each person acknowledges version 2 before their next message. At launch, device logs still go through the feedback form. S2 shows “This phone's logs” as coming. Keep entry 20’s separate approval for an agent’s message under TEE only or a network floor above `none`. QD-1762 puts the device-log notice in a later version than QD-1760 originally proposed. Only after that notice warns that device logs may hold names and addresses may support take a log archive, and only from a person’s own message.

#### Plan logins and model calls

The plan login and gateway rules here cover ChatGPT and Grok. Entry 18 still keeps a Google AI login in the person’s own Antigravity installation and bars borrowing it through the gateway. Entry 20’s route disclosures and floor checks still apply.

12. **DESIGN-COMPUTE §§2.6, 4.4, 4.7, 11, 19, 30.6, 30.12 and 30.13, CO-143 and QD-1769.** Replace the proposed gated-only launch and DESIGN-UI B10’s “only enclave offered” reading. For launch, QD-1632 on 2 December clarified “Own cloud + Cathedral as offered”. A person may use their own Google Cloud or AWS account, or choose Cathedral. This exception opens no other broker provider. Its rooms on the dedicated host are containers sharing one SEV-SNP guest across networks. No room has an individual attestation. While command access exists, give it no TEE assurance label. On the create sheet, label, Bot page, trust page and disclosures say “Cathedral: URnetwork and Cathedral can run commands inside”. This is an exception to I-2 and D-TRUST-4. For the mail indexer, disclose that URnetwork’s account key and Cathedral can read indexed mail, including password resets. The indexer gets no plan login.

    In §30.12 qualify “so it holds a copy”. A Cathedral agents’ enclave receives a ChatGPT or Grok login only if the person enables that enclave individually. Start off. Before any copy, say “So on Cathedral, URnetwork's account key and Cathedral's staff could read the login.” Carry the same exception into the promise in §30.13. An enclave’s copy and its use as an exit are separate choices.

    Use the cpu-2 and cpu-4 sizes and request 64 GiB of disk. Pilot on test data in staging. Rotate the account key and keep the replacement in the vault. Under the dated exception to CO-32, pay the dedicated host in USD at launch and agree a written date to move to gamma. Use per-second or per-minute billing where offered until measured use favors a reservation. Show which public terms apply and seek a signed agreement after merge. Entry 10’s requirements for TEE inference and entry 21’s custody checks do not grant these rooms an attestation.

13. **DESIGN-COMPUTE §§30.3–30.5, 30.12, 30.17 and 18, QD-1771, QD-1772 and QD-1777.** Keep CO-54’s Q-PLAN-4 “Yes, and say so (Recommended)” for Grok sign-in alone. Keep the advance warning about Grok Build, the referrer identifying URnetwork, the disclosure and the signed policy’s off switch. The 2 December rule on undocumented interfaces continues everywhere else. Before sign-in work, the owner or a named delegate records a fresh check of both companies’ terms and sign-in details. For OpenAI check registration, return addresses including fragment support, token renewal and reuse, revocation, models, storage and limit replies. For xAI first check for an official application route and use it if available. Otherwise confirm the issuer, device flow, app identity and scopes against two published apps. Check renewal, refusals, limits, removal and suspension terms. Other work uses fakes.

    At launch, ur.io uses a ChatGPT login created in an app or with `ur`. It accepts no ChatGPT browser redirect. Without another such device, or on a Community island without a store indexer to share the copy, ChatGPT is unavailable there. Grok sign-in works in ur.io. Keep §30.12’s sealed key-origin copy usable while other devices are off. Only a later verified return of the code after `#` may open a ChatGPT redirect on the key origin.

14. **DESIGN-COMPUTE §§25.7, 30.6 and 18, QD-1773.** In “A member who leaves”, distinguish the person’s own Leave, which ends the login at the company as Disconnect does, from removal by another member. The latter cuts off the shared copy and lets the login lapse. It sends no revocation to the company. In the Plans test row replace “Replace, disconnect and a removed member end it at the company” with “Replace, Disconnect and the person’s own Leave end it at the company. Removal by another person does not.” This applies QD-1629. Make the same distinction in MODEL-7 below.

15. **DESIGN-COMPUTE §§5.4, 6.4, 24.5, 24.8, 25.4, 25.10, 30.4 and 30.7, QD-1742 through QD-1744.** A plan call needs no hardware proof ticket. Its newest signed policy must still enable that plan and be within `not_after` (90 days). A run marked `limited_use` cannot use a plan model. Return `service_model` and offer a local model. Preserve opaque reasoning as a provider slug and bytes in `InferMessage`. Record the item whole in the sealed record, and replay it only to that provider. Never show it to the person or another model.

16. **DESIGN-COMPUTE §§6.8, 11.8, 12.8, 24.5, 30.7 and 30.8 and RECORD §12, QD-1737, QD-1740 and QD-1775.** Replace “this device’s own address” in the This device row with the address used by that device’s current route. On computers and phones the picker says “through your VPN while it is on”. For the person’s own enclave, its daemon outside the agents’ container relays one private stream per call, only from that person’s devices to signed-policy plan and direct-provider hosts on port 443 through its own exit. Encryption runs from device to company. The relay sees the host, times and sizes. Show the choice as unavailable until implemented.

    Record the plan route as `plan`. For a remote call retain the chosen exit as `device`, `auto`, `auto:<country>`, `exit:<name>` or `enclave:<name>`. Local calls and hooks leave it empty. Keep it on the usage entry until C-26 declares field 16 on `ModelCallBody`. Only then add the field to the fence.

17. **DESIGN-COMPUTE §§8.9, 24.8, 30.6 and 30.10, QD-1741 and QD-1770.** After “Off at first, for each plan and each harness”, add “on each device”. Keep the switch with that device’s gateway grant. The phone shows the switches reported by desktops and cannot change them. Keep CO-25’s whole encrypted record of gateway calls by default. End the warning for another program with “URnetwork keeps a full, encrypted copy of these calls in your own vault.”

#### Payments, hooks and provider checks

18. **DESIGN-COMPUTE §§5.4, 10.4, 14.4, 14.10 and 21.5, PAY-7, QD-1738, QD-1739 and QD-1774.** The platform keeps one durable stop in Postgres. The broker checks it before every admission, stops asking for signatures immediately and tells the signer over their existing link until it acknowledges its own durable `operator` stop. Show both states in `sidecarctl compute chains status`. Propagate a clear the same way. Two distinct configured operators must sign the same identified stop with their own keys within the configured window (default 24 hours), using decision 821’s two-part signatures. Refuse clear until the release signing tool supports them. A stop can still be set at once. No `compute_chain_stop` table or metadata fence is added here.

    With GAMMA-M12-02’s chain reader, check every Bittensor wallet’s transaction count against the recorded transactions on a timer set to one hour. An unexplained count pages and stops all chain payments. The web search watcher triggers that same stop. Detection can take an hour.

19. **DESIGN-COMPUTE §§10.4, 10.5 and 10.9 and Appendix I, QD-1776.** In the provider spend row replace the 1.5-day threshold and 3-day target. Separate providers’ prepaid balances from the chain wallets. For gamma providers set the treasury to page below three forecast days and replenish to seven. Providers paid by card or otherwise marked `method: manual` retain five and fourteen days respectively. A gamma provider can hold a week’s spending. CO-53’s two-day statement about a wallet does not cap that prepaid balance. Web search keeps its two-day wallet limit.

20. **DESIGN §16.7 and DESIGN-COMPUTE §7.12, QD-1784 and QD-1789.** Both adapters have `recorded: design`. These readings under QD-1592 use handwritten fixtures. Keep each adapter off the install list until a pinned release passes live conformance. Version any corrections. Neither adapter issues allow, waits for a presence prompt or holds edits for restore. An unforeseen field causes a tainting `hook_failure` gap. Only `mcp__<server>__<tool>` names MCP. Other names count as web tools and taint. For both, write command groups under `hooks.<event>` with no matcher or timeout. Another pre-tool hook competes when its matcher covers an outward `mcp__ur__<tool>`. The outward call remains pending for `ur approve`.

    | Event or result | Gemini CLI | Antigravity |
    |---|---|---|
    | Common | `session_id`, `hook_event_name`, `cwd`, `transcript_path` | `conversationId`, `transcriptPath`, `hookEventName`, `cwd`, `modelName` |
    | Session | SessionStart `source` startup or clear is fresh, otherwise resumed. SessionEnd reads `reason`. | Same start rule, missing source resumes. Coverage closes at idle. |
    | User prompt and turn end | BeforeAgent `prompt`, then AfterAgent | PreInvocation `prompt`, then Stop |
    | Tools | BeforeTool and AfterTool read `tool_name` and `tool_input`. AfterTool adds `tool_response`. | PreToolUse and PostToolUse read `toolName` and `toolInput`. PostToolUse adds `toolResponse`. |
    | Coverage alone | BeforeModel and AfterModel produce no model call. | PostInvocation |
    | Answer for outward or unknown UR tools | BeforeTool gives `{"decision":"ask"}`. No answer for other tools, including `mail_send` in tier W. | PreToolUse gives `{"decision":"force_ask"}`. No answer for any other tool or event. |

    Antigravity’s `hooks.json` keeps the 30-second default. Set `Ingest.HookExitTimeout` below it. The `mcp_config.json` entry names the command and its arguments beginning with `mcp`, without a transport. In both configurations each event has groups of command hooks, each with a type and command. The design side must still confirm both MCP spellings and answer shapes, Gemini’s session, tool and argument fields and timeout unit, and Antigravity’s event, directory, tool, argument, result and hook entry fields.

21. **DESIGN-COMPUTE §§5.4, 5.5, 6.6 and 14.10 and entry 10 item 52, QD-1788, QD-1792 and QD-1794.** For each verified instance use weight `1/(1 + hint)` floored at the largest weight divided by `InferTeeSettings.LoadWeightMaxRatio` (default 2). At that default the largest possible first-draw share among n verified choices is `2/(n+1)`. A ratio of one is uniform. After a 429 continue in the same weighted order without replacement.

    A production refusal identifies the registry line and the policy field’s end byte, or the corpus line, without emitting the matching text. In the policy pipeline, `ComputePolicyBuildSettings.TeeTransportSignable` defaults to false. While off, Build and CheckSignable refuse any provider line carrying `transport` and identify the provider. Enable signing deliberately only when the oldest release in use understands the descriptor.

#### The Harness’s record

22. **DESIGN-COMPUTE §§7.4 and 24.4 and Q-HARN-33, QD-1785.** A run records its mode in its own record. Every `model_change` the Harness journals, the run’s first included, carries a `harnessMode` member, `"guided"` or `"lean"`. Where only the selected model’s verified record changed its mode, because a signed policy refresh repinned the name or measured another mode, journal a `model_change` of the same name with `changedBy: "policy"`. Where the mode changes, a system message hanging from that `model_change` gives the new mode’s skill section and adds the new mode’s tools. A later system message cannot take a tool back, so the run keeps the tools it had. Reopen reads the newest `model_change` on the path. A record without the member ran guided, as every earlier release did. The next call records any change the current policy makes.

    The member is sidecar’s addition to Pi’s entry, which sidecar already extends with `previousModelId` and `changedBy`. harness-2 and the recorder ignore it, so no renderer ID changes and earlier records stay valid. The context owners confirm the member’s name when they review the patch encoding for `tools_load` and `context_edit`. The answer named no entry for an interrupted change. The build’s reading adds one: before a `model_change` that changes the mode, a custom entry `ur-harness-mode-transition` names the change’s last system message, so Reopen can recover the earlier path after an interruption. The mode itself is read only from the `model_change`. Entry 14 renames the two modes the strong and the weak harness, and its fold decides whether new records write those names. Earlier records keep `"guided"` and `"lean"` and stay valid.

### Tests

Add the tests below to section 10 after entry 25. All run in the second pass on synthetic data. They add no live permission. In MODEL-7’s **Also** replace “A removed member's devices end their own login.” with “The person’s own Leave ends the login. Removal by another member prevents further reads of the shared copy and sends nothing to the company.” Keep its other cases.

<a id="dec-1"></a>

##### DEC-1. Starting over retains one network until enrollment commits

*P0 · second pass, on M8 · stack (fake devices and stores) · from QD-1764*

**Who** — Two enrolled phones and two networks on one phone.

1. Remove the first network’s wrap and reopen the phone. Show recovery first, explain the loss and require confirmation. A healthy, locked, revoked or harness-originated attempt changes no file.
2. Stop once after moving the old files and once before the new enrollment commits. Reopen each time. The old data stays sealed, the other network still opens and a pending candidate can neither disclose nor set an anchor.
3. Enroll a new device in the first network. Only then do its old sealed files disappear. The old ID is still listed on the second phone, which can revoke it.

<a id="dec-2"></a>

##### DEC-2. Account sign-out keeps the device admitted

*P0 · second pass, on M8 · stack (fake devices and repo) · from QD-1767*

**Who** — A phone with a repo’s only copy and another admitted device.

1. Sign out of the account and sign back in. The same device opens the same repo. Its peer still sees it listed.
2. On the phone’s own device row choose Sign out. Check the loss warning and offer to move the repo, then cancel and reopen it.
3. Move the copy and confirm the device action. Only this action logs out the Sidecar. The moved copy still opens.

<a id="dec-3"></a>

##### DEC-3. Teams alone invite and the settings screen agrees with billing

*P1 · second pass, on M8 · stack (billing fixtures) · from QD-1763, QD-1766, QD-1786*

**Who** — A personal network, two Team admins and a fake billing service.

1. Open B15 and B17 in the personal network. Only the owner appears with “Create a team to add people”. A Team admin can invite.
2. Name an auth key on one admin’s device. Its name reaches the other after encrypted config sync. Inspect requests and server rows for the absence of that name.
3. Check the seat read with no subscription, a live base and metered overage. Compare the counts to the invoice at that instant, switching both expectations together when decision 929 lands.

<a id="dec-4"></a>

##### DEC-4. The mailbox keeps private settings and sends only a confirmed unsubscribe

*P0 · second pass, on M9 · stack (signed mail and fake exit) · from QD-1727, QD-1753, QD-1765, QD-1768, QD-1819*

**Who** — Two devices, a team peer, a signed list fixture and a fake exit.

1. Change the name and switches for one inbox. They follow its member across devices. Neither the team peer nor a server can read the file.
2. Tap unsubscribe on messages with a missing signature, an unsigned target and a changed destination. Observe no egress. With both headers signed and the action approved, capture only the fixed control value at the approved URL via the exit.
3. Mark a message as spam before the report route and its api-14 row exist. No report goes to either recipient. With them, the notice comes before the first report and the report carries only the headers. After the join the case holds the sending network, the join keys and reporter class `burner`, and no header, address or reporting account. Keep the model tools closed pending the owner’s mail design.

<a id="dec-5"></a>

##### DEC-5. A repo URL grants nothing and the direct-admission set cannot delegate

*P0 · second pass, on M13a · stack (git and ACL fixtures) · from QD-1754, QD-1758*

**Who** — An unlabeled hosted network, an admin and a delegated device.

1. List a repo and clone the canonical-ID URL. Add a label or alias and repeat. A device without access gets no data from either URL.
2. Check that a flagged head without a document refuses until the direct-admission prerequisites exist. Then test a malformed, unsorted, colliding or uncommitted inventory. Each fails closed.
3. With an eligible inventory, only a single standing Owner or Admin signer at that statement can admit directly. Demotion, delegation or a document removes this path. Ordinary tag ownership stays unchanged.

<a id="dec-6"></a>

##### DEC-6. The session lease identifies the current holder

*P0 · second pass, on M14 · stack (lease clock) · from QD-1759*

**Who** — Two authorized devices and a controlled lease clock.

1. Claim a session on the first device. The second reads the holder and a conflicting attempt names that holder. A store observer cannot read the sealed record.
2. Renew near expiry and advance past the original deadline. The holder remains the same.
3. Stop renewals and advance past the configured lease. The second device can now claim. A claim alone cannot resume a run bound to another daemon.

<a id="dec-7"></a>

##### DEC-7. Support asks again for version two and separately for record erasure

*P0 · second pass, on M13b · stack (test signer and fake support) · from QD-1760, QD-1761, QD-1762*

**Who** — A Team member, an admin, a test policy signer and a fake support service.

1. Acknowledge version one, then install signed version two. Block the next message until the whole new text is shown and acknowledged. Verify the daily human review and generic provider wording.
2. Confirm the phone log option stays unavailable and only feedback accepts device logs at launch. No attached device archive crosses through the support composer.
3. Delete the conversation. The member’s record remains until a separate confirmation and erasure with progress. The screen explains who can erase the independent Team row.

<a id="dec-8"></a>

##### DEC-8. Design fixtures cannot enable an unverified harness

*P1 · second pass, on M3 · stack (hook fixtures) · from QD-1784, QD-1789*

**Who** — Handwritten Gemini CLI and Antigravity events and a fake daemon.

1. Feed each adapter its event spelling and a complete turn. Check the session ID, user prompt, tool inputs, results, turn end and coverage. No coverage-only event becomes a model call.
2. Ask an outward tool and an unknown UR tool. Gemini answers ask and Antigravity force_ask. Both return pending immediately. Neither approves or restores an edit.
3. Try an extra field and a web tool. Both taint. Verify a competing matcher is detected and design-only recordings never put either adapter on the install list.

<a id="dec-9"></a>

##### DEC-9. The Cathedral disclosure precedes any login copy

*P0 · second pass, on M14 · stack (fake rooms and indexer) · from CO-143, QD-1769*

**Who** — A sponsor, two fake Cathedral rooms and a mail indexer.

1. Inspect the provider choice, badge and trust text. They describe command access and claim no per-room attestation. Check the indexer’s password-reset mail warning.
2. Offer the same plan to both rooms. Neither gets a login before consent. Show the login warning and turn on one room.
3. Only the chosen room gets a sealed copy. The other room and the indexer get none. Selecting a room solely as an exit sends it no login copy.

<a id="dec-10"></a>

##### DEC-10. Plan sign-in and calls obey policy on every device

*P0 · second pass, on M12a · stack (fake issuers and browser) · from QD-1742, QD-1744, QD-1771, QD-1772, QD-1777*

**Who** — Fake issuers, a phone, the ur.io key origin and a controlled policy clock.

1. Show the Grok Build notice and verify the identifying referrer. The browser accepts Grok sign-in, refuses a ChatGPT redirect and uses a sealed ChatGPT copy synced from the phone while that phone is off.
2. Use an enabled plan under a current policy without a ticket. Disable it or pass the policy deadline. Both stop the call before the provider. Carry a limited-use mark and check service_model and the local-model offer.
3. Repeat on an isolated Community island with no shared copy. ChatGPT stays unavailable. Use no company services or real accounts for this test.

<a id="dec-11"></a>

##### DEC-11. An exit follows the selected device route and is recorded

*P1 · second pass, on M12a · stack (fake router and relay) · from QD-1737, QD-1740, QD-1775*

**Who** — Two devices, fake exits, a fake enclave relay and an instrumented plan endpoint.

1. Choose This device on phone and computer. Toggle their VPNs independently. Check the picker text and the observed address for each call.
2. Choose the sponsor’s running enclave. Check one encrypted stream per call, no visible content at the relay, and refusal of an unrelated device or an unlisted host.
3. Compare each recorded exit with the choice. Check the usage entry during transition. A local call or a hook records no exit.

<a id="dec-12"></a>

##### DEC-12. A gateway grant stays on its device and hidden reasoning stays with its provider

*P0 · second pass, on M12a · stack (scripted providers) · from QD-1741, QD-1743, QD-1770*

**Who** — Two desktops, a phone, two scripted providers and a vault reader.

1. Enable a plan for one program on one desktop after reading the encrypted-record warning. The second desktop remains off. The phone can see the reported switch but cannot change it.
2. Make a call through that gateway. Verify the full encrypted record and replay opaque reasoning only to its originating provider.
3. Switch models to the other provider and inspect the request and display. Neither contains the hidden item. The sealed record still contains it.

<a id="dec-13"></a>

##### DEC-13. The payment stop survives restart and two operators clear one incident

*P0 · second pass, on M12a · stack (simulated chain and signer) · from QD-1738, QD-1739, QD-1774, QD-1776*

**Who** — A fake ledger, two test operators, a broker, a signer and a controlled clock.

1. Exercise gamma balances just below and exactly at three forecast days. Page only below three and replenish to seven. Manual accounts use five and fourteen.
2. Introduce an unexplained transaction. By the next hourly poll the stop pages and closes admission. Restart with the signer link down, restore it and check both durable states. Repeat using the web search watcher.
3. Refuse missing signing support, one key twice, different incidents and expired approvals. Two valid operator approvals for this stop within the window clear it on both sides.

<a id="dec-14"></a>

##### DEC-14. Load hints, release refusals and transport signing stay bounded

*P0 · second pass, on M12b · stack (test policies and sampler) · from QD-1788, QD-1792, QD-1794*

**Who** — Verified test instances, a deterministic sampler and an offline policy builder.

1. Use extreme hints. Inspect the draw weights at ratios one and two, then inject a 429. No draw exceeds the configured ratio or repeats a previous choice.
2. Feed a synthetic registry marker through policy and corpus checks. Only the registry line and field end byte or corpus line identify the failure. The marker never appears in output.
3. Both builder checks refuse a transport descriptor by default and identify the provider. A compatible fixture policy passes with the setting enabled.

<a id="dec-15"></a>

##### DEC-15. Removal and a person’s own Leave have distinct effects

*P1 · second pass, on M12a · stack (fake issuer and Team) · from QD-1773*

**Who** — A Team member on two devices, an admin and a fake plan issuer.

1. Remove the member through the admin. Both devices lose access to the shared copy, and the issuer sees no revocation.
2. Repeat under fresh memberships with the person choosing Leave, Disconnect and Replace separately. Each ends the old login at the issuer.
3. Check both devices after sync. No remaining device uses the old shared copy to renew after an explicit end.

<a id="dec-16"></a>

##### DEC-16. A run records its mode at each selection and reopens in it

*P1 · second pass, on M11 · stack (ScriptedModel and a test policy) · from QD-1785*

**Who** — One device, a scripted model the test policy measures for a weak harness, and a policy refresh that changes only that model’s strength.

1. Start a run. Its first `model_change` names its mode in `harnessMode`. Reopen a record whose `model_change` lacks the member. It runs in a strong harness, as every earlier release did.
2. Refresh the policy so the same name is measured for a strong harness. The next call journals a `model_change` of the same name with `changedBy: "policy"`, then a system message giving the strong harness’s skill section and tools. No tool the run had is taken back.
3. Stop the run after a mode change’s `model_change` is journaled and before its system message, then reopen it. It resumes on one consistent path, in the mode that path records. Renderer IDs and earlier records are unchanged.

#### Section 10 totals after entry 26

The sixteen DEC cases add eleven P0 and five P1 tests. With the entries through 25, section 10 then has 559 tests in 46 areas, with 246 P0, 292 P1 and 21 P2. The change to MODEL-7 replaces one assertion. It adds no test or release gate.

## 27. Peer identity, TLS sign-in and sharing programs

**Status** — Draft for the second pass. The decisions below stand as recorded, C23’s field number among them (QD-1822). This draft allocates no wire field and changes no current declaration, metadata list, release gate or user interface.

**Summary.** A receiver checks its adjacent peer before handing a message to the application. A published service states who may visit and who pays. Sharing a program makes its description public, while the graph and file require sign-in. A schedule can use only the authority a person approved in advance.

### Decisions and their sources

The owner’s standing acceptance of recommended options applied to QD-1501 through QD-1511 and QD-1515 through QD-1524 on 30 November 2026, QD-1530 through QD-1532 and QD-1583 on 1 December, QD-1618 and QD-1620 through QD-1622 on 2 December, QD-1711, QD-1712, QD-1719 and QD-1724 on 3 December, and QD-1822 on 14 December. The owner was not asked individually. The earlier wording in CO-50 and CO-51 comes from [DESIGN-COMPUTE](DESIGN-COMPUTE.md). Keep those numbers and the owner’s words when folding CA-108. The later answers cited under programs take precedence wherever they changed the original plan. Section 7 of the TLS sign-in plan predates two later owner decisions, which govern where they differ: [owner decision 821](DESIGN.md#od-821)’s answer 3 (3 December) signs charge grants under the `chg-` pair, and QD-1781 (8 December) makes the visitor token a MAC under a secret the front and the service share. Items 10 and 11 follow them.

| Owner statement | Words and date | Where it applies |
|---|---|---|
| CO-50 | "2. i want to explore the idea of exporting a "program" from a harness that supercedes the idea of a "loop" in the harness. The program is the complete set of instructions that kick off agents and guide agents. I want our harness to be able to associate each agent with a program that created it - either a prompt or an imported program. I want to create a "program list" in the harness screen that shows all the programs running. I want the program list to have an "export" that can export the program verbatum (for prompts that would be the enitre promotp context/history) or to export a piece of the program for a given goal (user input). It should be possible to "favorite" a program, share a program, and import a program. I think we should use a simple tar.gz format, called ".agentx" for programs. Sharing a program should have a tls edge service that gives a permalink, be available to anyone who has the link, and a description of the program, and lets someone who logs in to view the link see a visual representation of the agent graph and how they work together." (2026-11-30; the second of two use cases the owner opened with "There are a couple sharing use cases i want to make sure sidecar makes super easy "one click"", the first being DESIGN.md's owner decisions 811 to 813) | §29; §7.2, §7.4, §7.9, §15.1, §16.3, §18, §19; Appendices A, B, C, D, F, I |
| CO-51 | Asked CO-50's owner questions one at a time: Q-PROG-1 "Also on a schedule"; Q-PROG-2 "Approve ahead, pause otherwise (Recommended)"; Q-PROG-3 "Sharer's devices via TLS edge (Recommended)"; Q-PROG-4 "Yes, on every plan (Recommended)"; Q-PROG-5 "See the graph and import (Recommended)" (2026-11-30) | the questions named; §29.10, §29.11; §16.3, §23; Appendices B, D, F, I |

This entry uses the merge decisions, section 7 of the TLS sign-in plan, CA-108 through CA-121 and the two CSURF-M11-02 corrections. Fold after entry 26. Keep entry 26’s rules for tag owners and plan logins. The enclave claims below have their own derivation and the visitor’s sign-in is for one published origin.

### Changes to the current text

#### Receivers, network policy and the merge

1. **DESIGN §4.6 and Appendix E, C3, C15 and C21 (QD-1522, QD-1524).** Replace the reading that a default P2P receiver takes any source. Each receive lane binds the adjacent peer. Under the default setting count a different source, the control id or the client’s own id in `ForgedSourceDropCount` and drop the frame. `P2pPeerSourceOnly` remains a separate opt-in with its own counter.

    Check key history on every inbound session. For key delivery the `receiveItem` needs only the Pack’s `Unwrapped` flag. A true value means plaintext. At delivery, hand the Peer the held session’s first cached key only for a session-opened item with `ExposeVerifiedPeerClientKey` enabled and the session verified, admitted by history and still current in the manager for its key. Otherwise deliver no key. Under URN-01, proof of an unanswered attempt opens no epoch. Open an older attempt only after the current epoch ends.

2. **DESIGN §4.6 and Appendix E, C23 (QD-1522, QD-1822).** C23 records `Ack.nothing_delivered` as field 18. Keep QD-1522’s answer and the field reading it accepted as history, quoted exactly.

    > Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options (QD-1462's merge of connect's and sdk's main): design-records folds each reading above into DESIGN.md and DESIGN-COMPUTE.md as written here. Why: the field number and the module list are facts other tracks build on, and every other reading records main's behaviour that the sidecar branch now runs.

    > C23, §4.6: `Ack.nothing_delivered` is field 17, not 13. Main took 13 (`delivered_immediately`), 14, 15 and 16. The field is declared beside `delivered_immediately` so the generated struct keeps main's size; the wire meaning is unchanged.

    **Source drift.** In Connect `4eb10206b6ff`, `protocol/transfer.proto` assigns field 13 to `delivered_immediately`, field 17 to `connected_race_reset_predecessors` (length-delimited bytes) and field 18 to `nothing_delivered` (boolean varint). The generated `protocol/transfer.pb.go` and both fast readers in `frame_protobuf.go` agree with this source. A boolean at 17 cannot be read as the reset list. A peer expecting the flag at 17 can miss it at 18. A sender that misses the flag can wait for its usual resend timer after a restart. QD-1822 (14 December) settles the number by QD-1522’s own rule: main keeps its numbers, and the sidecar line’s additive flag takes the next free one. So C23’s text and Appendix E name `nothing_delivered` as field 18, as Connect has carried it since its merge f49e5f1f, and keep `connected_race_reset_predecessors` at 17. No code changes. Connect’s `transfer_ack_nothing_delivered_wire_test.go` proves the assignment: `TestAckCarriesNothingDeliveredAndResetPredecessorsTogether` carries both fields through the encoder and every decoder, `TestAckFieldsAnOldPeerDoesNotKnowAreIgnored` shows a peer without field 18 reads the rest as sent, and `TestAckVarintField17IsNeitherField` shows a varint at 17, the flag’s development number, is neither field. No released peer ever sent the flag. A development build of the sidecar line that sent it at 13 or 17 falls back to the resend timers against a current peer, as a legacy peer does.

3. **DESIGN §§4.6 and 17.6, C6a, and DESIGN-COMPUTE §22.4 (QD-1522, QD-1523).** Replace “isPublicUnicast stays as it is”. The IANA tables exclude shared addresses. With C6a enabled, the shared-address drop replaces the incident. With it disabled, count the shadow drop alongside the incident. `CfaaSecurityPolicySettings.PublicUnicastPrefixes` defaults to empty. Only the overlay block is added on the clients and hosts Sidecar builds, including bridge windows, links and host NATs. That gets the flow to the host hook. It leaves the rest of `100.64.0.0/10` under the ordinary policy. An exit enforcing C6a still drops it. The bridge privacy fixture’s ordinary provider refuses the overlay too. In the address corpus, `3fff::/20` and `2001:db8::/32` are documentation ranges. The corpus contains no public IPv6 example.

4. **DESIGN §§4.7, 4.9 and 23.9 (QD-1522, QD-1583, QD-1530, QD-1618).** Add `github.com/urnetwork/quic-go` to the first-party modules beside connect, glog and operator-core. Use the sibling `../quic-go` relative to the root module, with the corresponding relative path from each nested module and in release simulation. Allow MIT-0, keep its license text with the other allowed licenses and identify `github.com/segmentio/asm` v1.2.1 as MIT-0 in the dependency list. Root and CLI use the same version. Use protobuf and `protoc-gen-go` v1.36.12 for regeneration.

    Merge sn before server and recheck the resolved server merge after syncing. For historical producers, wait for main’s producers to settle before a single new cut. Keep the affected failures attributed to main and the re-cut in the owner’s qualification checklist. Changing a producer or seal gives no qualification to `sidecar/1`.

5. **DESIGN §§2.8, 7.4, 7.7, 7.8 and 20.8 (QD-1620, QD-1622).** In `connect-1` name `contract_origin_linger` beside `transfer_contract`. Remove each origin row at its contract’s deadline. Server’s `model/contract_origin_linger.go` reads that table. The metadata list still needs the matching text at the fold.

    Register an `auth_key_client` as a client session in the same class as `api_key_client`. Removing the client frees its sessions. Exempt a top-level client that declares no egress for its entire life from the session cap. It still consumes the §20.8 `sidecar_clients` allowance. This rule does not enable enforcement.

6. **DESIGN §§2.8 and 12.5, I-14 and I-18 (QD-1621).** In the deletion transaction, each group under a hold first copies the rows in scope. Remove `network_dns_custom_host` through `DnsRemoveDomainCustomHostsInTx` before deleting the domain so the map version advances. Delete `network_tls_account` with the domain. After the compute account closes, one function in sidecar/model removes `compute_account`, `compute_charge_total`, `compute_charge_pruned`, `compute_terms`, `compute_auto_renew`, `compute_abuse_hold` and `compute_direct_mismatch` in that same transaction.

7. **DESIGN §§2.8 and 8.5, `api-7` (QD-1531, QD-1532).** Derive `tag:enclave` with `AclDerivedAtom(7, "")` and `tag:enclave-<id>` with `AclDerivedAtom(7, enclave_id)`. A sponsor’s device can compute them without a save. The compiler needs no `tagOwners` entry. The common atom identifies an enclave admission. The other atom is claimed there and readers refuse a later admission by another claimant.

    Once `enclaves` is enabled, add the following to the ids and positions visible to api. `IndexerSet.enclave_id` identifies the designated enclave by its 16-byte id. `IndexerRow.enclave_id` carries that id and `IndexerRow.time_ms` dates the effective entry, starting Team’s 24 hours for reception. Each `ProjectionRows.tag_claims` row gives the tag atom, claiming member or “the Owners and Admins”, admitting sidecar and position. For `KeyRow` purpose `ssh`, the sidecar signs for itself. Its member is the device’s member, the sponsor for an agents’ enclave, or absent for a tagged sidecar.

#### TLS sign-in

8. **DESIGN §§6.11, 8.4, 8.5 example 5, 8.8, 16.6 and 16.8 (QD-1506, QD-1510).** In the edge codes table, `TlsChargeBindResult.status` is field 1 of type `TlsChargeBindStatus`. Under `TLS_CHARGE_BIND_STATUS_`, values 0 through 6 are `UNSPECIFIED`, `BOUND`, `BAD_GRANT`, `OTHER_ENDPOINT`, `OUTSIDE_PREFIX`, `REVOKED` and `BALANCE_EMPTY` in that order. Treat zero and unknown values as protocol errors.

    Add `accounts` (5) and `invited` (6) to the grant audiences. The HuJSON publish grant can set `open_routes` to true and `visitor_pays` to `off`, `ask` or `required`. `AclRule` carries boolean `open_routes` at 13 and `AclVisitorPays visitor_pays` at 14. Its values are unspecified (0, reads as off), off (1), ask (2) and required (3). In example 5 show the **filed request** with destination, allow, audience, app mode, the pin only for a raw link, `open_routes`, `visitor_pays` and expiry. Keep the rule’s existing evidence requirement.

    For `tls_publish` alone, `CanonicalAction` carries `open_routes` at 120 and the `visitor_pays` number at 121. Setting either requires version 6. An approver unable to render that version refuses the whole action. A publish setting neither keeps its version. Like `public`, `accounts` and any request with `open_routes` require admin approval. For `invited` with no open routes apply the members rule.

9. **DESIGN §§7.9, 8.8, 13.7 and 13.10 (QD-1508, QD-1711).** Place `tls` in `policy.hujson`, or in a block-alone `tls.hujson` at the config head where no policy document stands. Each `tls/<port>/<host>` maps `routes` from path prefixes to `required`, `optional` or `public` and has an `invites` list of emails. Compile into `AclLocalPolicy`. Keep the table out of the projected rows. A config writer confirms `--route` and `--invite` on `/dev/tty` or in BR5. There is no `--yes`. A script can publish with `--sign-in`, which requires sign-in everywhere until a person sets the routes.

    Without an `open_routes` grant all paths are required. A path containing an encoded slash or backslash, a dot segment or a double slash is always required. Check for ambiguity before cleaning. Match the percent-decoded, cleaned path against prefixes beginning with `/`, longest first. A prefix matches itself and descendants at a segment boundary. Thus `/api` covers `/api/x` and excludes `/apix`. The root covers all paths.

    On required and optional routes strip incoming `Authorization` and every `Ur-` header regardless of case. Add `Authorization: Bearer <TlsVisitorToken>` only for a signed-in session. On public routes preserve the caller’s authorization and `Ur-` headers. On every route remove the front’s cookies and client-supplied `Forwarded` and `X-Forwarded-` headers. Supply the HTTPS scheme and SNI host as `X-Forwarded-Proto` and `X-Forwarded-Host`.

10. **DESIGN §§7.8 and 13.7 (QD-1502, QD-1503, QD-1712).** Repeat `ur_invite` on the authorize request, up to 64 per endpoint by default. In one function shared by the issuer and the front, hash `urnetwork-sidecar-v1/tls-invite`, a zero byte, the origin, a zero byte and the lowercase email in sequence with SHA-256. Encode the first 16 bytes as unpadded base64url. Admit on a match against a verified email. The front also sends `ur_visitor_pays` from its grant as `ask` or `required`, omitted for off. The issuer uses that hint only where there is no network head row. Its own publish grant governs wherever it holds one.

    For accounts and invited sign-ins the ID token has the user id as `sub`, plus `network_id` and `network_name`. For members and members-device include `ur_user_id` and `network_name` alongside the existing member identity. Include `ur_client_id` only for a session with a signing-in client. With no client show no device in Connected apps. In the app builders’ documentation say `client_id` is present only for sign-in from a URnetwork app. The visitor token’s `sub` is always the user id.

    Reuse the visitor token per session, minute, route (`required` or `optional`) and charge (`none` or `visitor`). Its default lifetime is five minutes. Its key follows QD-1781 (8 December), not the plan’s Ed25519 key. The owner answered “we must use post quantum everywhere now” and chose an HS256 JWT under a per-endpoint secret the front and the local service share, so `/.well-known/ur/jwks.json` carries no key for it. That answer is the signature plan’s to fold, together with §13.7’s sentence on the EdDSA key. This entry adds no Ed25519, `EdDSA` or JWKS text.

11. **DESIGN §§7.8, 13.7, 19.4 and 19.5 (QD-1501, QD-1509, QD-1724).** The consent response includes `edge_audience`, `visitor_pays` when enabled, `endpoint_name` (the host) and `endpoint_network_name`. A consent taking `accept_charge` returns `charge_grant` beside `id_token` at redemption. API stamps `visitor_pays` from the publish grant at consent and renewal. The `TlsChargeGrant` is a JWS under the `chg-` pair that §7.8 gives it under [owner decision 821](DESIGN.md#od-821)’s answer 3, an RSA-3072 and an ML-DSA-65 key with `alg` `PS256+ML-DSA-65`, not the plan’s earlier ES256 key set. It carries a `chg-` key id and the claims `iss`, `jti` (grant UUID), `sub` (user), `network_id`, optional `ur_client_id`, `endpoint_network_id`, `host` (SNI), `port`, `prefix`, `visitor_pays`, `iat` and `exp`. Its lifetime is at most 30 days. One IPv4 /32 or IPv6 /64 binds it. Keep the app builders’ warning and operational guidance from QD-1724.

    > Keep one prefix for the first release. Say in the app builders' docs that a `required` site can turn away visitors on VPNs or on networks with both IPv4 and IPv6, so `ask` is the safer choice, and watch tlsedge's OUTSIDE_PREFIX count.

    A successful bind sets `charge` to `visitor`. A counted request from a different session on that connection gets 421. Under `ask` a refused bind leaves the site paying. Under `required`, prompt again for a missing grant or renewed consent, show the top-up page for `BALANCE_EMPTY`, and return 503 with `Retry-After` on a timeout or missing edge. Offer the top-up page at `/.well-known/ur/top-up` on every route. Keep the service out of those failures.

    In the key rotation procedure, `warpctl oauth keygen|promote <env> --set=chg` writes `oauth-jwks-chg.json`. List it in tlsedge’s `secret_files`. Load it at startup and every ten minutes by default. Deploy tlsedge between generation and promotion and retain the retired key for 30 days after its successor.

12. **DESIGN §§2.8, 7.8, 13.6 and 19.7 (QD-1504, QD-1505, QD-1507, QD-1719).** Ask at first sign-in and again for added consent. `GET /oauth/charge-grants` lists every remembered origin, including those without a grant. `POST /oauth/charge-grant-revoke` by id revokes the grant and clears the sign-in’s `accept_charge` so another charge needs consent. By origin it revokes the grant and forgets the sign-in.

    For MG5’s §13 part include `network_tls_charge_grant` and `network_tls_sign_in`. Add `ur_client_id` and `charge_grant_seal` to `oauth_authorization_code`, and `grant_id`, `payer_network_id` and `bound_byte_count` to `tls_connection_record`. In the transaction that retires hourly records, add bound bytes per grant to `month_byte_count` with `month_start`, resetting for a new month. The listing adds only the unretired hours for that month. The Redis revocation key `{tcr_<grant_id>}` holds 1 until the grant expires.

    In `api-11` include the code columns and edge logins for members, accounts and invited visitors. API sees the member or user, network id and name, signing-in client when present, origin, time and nonce. The code holds the charge grant sealed under a key derived from that code until redemption or expiry. Tokens are never stored. In `tls-5` include the sign-in table, a visitor’s network and client, origin, first and last sign-in and charge consent. Keep the row for 90 days after last sign-in and the grant row for 30 days after expiry or revocation. Include this month’s bytes per grant. The signed grant carries the prefix. Its database row holds no address. Keep `tls-3` and I-13 as written. Reconcile the six existing additions with the metadata list at the fold.

#### Programs and device commands

13. **DESIGN owner decisions and DESIGN-COMPUTE §§23 and 29 (CA-108).** Place the CO-50 and CO-51 statements above with the numbered owner decisions, carrying their existing identifiers. Amend “Nothing runs on a clock” and Q-MAILCAL-12. A person may schedule a digest as a program. The built-in summary remains on request.

14. **DESIGN §§5.4, 16.3 and 16.8, RECORD §6.2 (CA-109, CA-110, QD-1511).** Add kind 28 `program_share` and kind 29 `program_schedule`. Creating a schedule or widening its scope takes kind 29. Use `Sidecar.Authorize` at action version 5 on an approval-capable device. Neither the safety classifier nor a server gate decides these actions. Look up the effect key on the kind-60 share or the kind-59 schedule naming the approval.

    For sharing show the program and manifest, whole file or goal, inclusion of history, category counts and removals, audience, link, share id and file hash. For scheduling show the program and manifest, trigger, zone, runner, catch-up and pause limits, schedule id, agents, models, disclosure versions, tools, recipients, domains, calendars, connections and methods, fetch hosts and per-run and monthly budgets. Treat user text as untrusted and show hosts and domains in punycode. QD-1675 supersedes the separate fields proposed for 90 and 100–105. The source uses `DeviceActionFields` at 90 and reserves 91–119. Keep the full review bound to the effect bytes and their hash.

15. **DESIGN §6.11 and DESIGN-COMPUTE §§29.7–29.9 (CA-111, QD-1519).** The proposed `SIGNED_PROGRAM_EXPORT` for `.agentx` was reversed by QD-1642. Leave it out. Identify the import source by the file’s SHA-256. As QD-1645 requires, import only agents and instructions. Any exported history stays in the file.

16. **DESIGN §§8.5, 9.4, 12.7, 13.8 and 13.9 (CA-112, CA-116–118, QD-1517, QD-1518, QD-1521).** Reserve every `programs-` label in host grammar, refused DNS owners, `ScreenHost` and `ValidateListen`. Refuse an ordinary `tls/` entry for one. The share sheet uses `programs-<h>.<net>.<root>`, or `programs-<h>.<scope>.<net>.<root>` with the member scope’s own certificate. Take the first eight characters of lowercase unpadded base32 of SHA-256 of the member’s 16-byte id for `<h>`.

    In the `compute_policy` feature, an Owner or Admin sets the compute block’s `programs.share` to `anyone` (default), `team` or `off`. Devices, sockets and DNS read the same projection. QD-1521 specifies `AclComputeRows.programs_share` at 8, with 0 reading as anyone, 1 anyone, 2 team and 3 off. **Decided ahead of code.** The pinned declaration ends at 7. Under `off` refuse kind 28 and registration and withdraw active shares. A verified zone with sharing enabled answers its wildcard and each Team scope’s wildcard even when no other service is published. Apply on the first set, config sync and hourly refresh. DNS does not follow listeners. A name without a listener finds no service.

17. **DESIGN §§13.7, 13.9, 20.7 and 21.6 (CA-113, CA-114, CA-121, QD-1515).** While the member has an active share, their own consented devices running `ur daemon` and their agents’ enclave may register the fixed HTTP page as a system publish on port 443. Require `network_verified`. The member’s consent suffices on every plan. It activates no `tls/` grant, uses no `tls_endpoints` unit and has no interstitial or time box. A downgrade does not count or remove it.

    The built-in routes replace configurable routes on this host. Anyone with `/<share id>` sees its description. Require `accounts` for `/<share id>/graph` and `/<share id>/program.agentx`, or `members` under `team`. Match the issuer’s audience to the page. Other page paths return 404. Keep the kill switch. In each network page of the hourly `ListAbuseScanNames` check, include the `programs-` hosts with live leases from the sockets store. A hit kills the host as for any published name.

18. **RECORD §§6.1–6.4, 7.2 and 8 and DESIGN-COMPUTE §§20.5 and 24.5 (CA-115, QD-1516).** Add `program` (58), `program_schedule` (59) and `program_share` (60) under §6.1’s exception. Each is class 2, action, owner-bound, sealed and V only in both modes. A member’s device writes them. Personal acts use the approver source. Observe the prompt at start and record the person’s acts, reading launches from the run as QD-1647 requires. Each version names the entry it replaces, empty on the first. Use §5.5’s newest row.

    Use `protocol/program.proto` for the body field order. `ProgramBody` holds id, prior entry, kind (prompt, imported or derived), name, description, parent, source, entry, agents with canonical spec and role, edges, inputs, trust, favorite and manifest hash. `ProgramScheduleBody` holds schedule and program ids, prior entry, trigger, zone, runner, catch-up and pause limits, approval id, manifest hash, state (active, paused or off), off reason and last run id, outcome and time. `ProgramShareBody` holds share and program ids, prior entry, host, piece, history choice, file hash and size, blob entry ids, description, creation and revocation times.

    A frozen file uses up to eight kind-55 `session_blob` pieces of at most 8 MiB each, 64 MiB total by default, with the file hash in `part_sha256`. A pruned piece makes the share unavailable and its download returns 404. Only the root `SessionEntryBody` of an agent’s run sets `program_id` at 13 and, when scheduled, `schedule_id` at 14. Its agent card shows `program` as 32 hex digits or the empty string. Older readers skip the addition.

19. **DESIGN §§16.6 and 16.8 (CA-119, QD-1520).** At `ApprovalDecision` version 4, channel 5 means standing. `StandingBasis` at 17 carries the approval id and SHA-256 of the stored kind-29 action. The runner files the request and signs the decision in one push. Check the runner’s signature, run root and schedule id, the same member’s unrevoked approval from an approval-capable device, the current manifest hash, scope and both budgets. Use the basis decision’s own channel for the rule’s evidence. Standing alone never supplies evidence or passes a server gate. Pause for anything outside the approval.

20. **DESIGN §§18.5 and 18.7 and DESIGN-COMPUTE §15.3 (CA-120).** For DESIGN-UI T13–T18 the SDK’s `Programs()` controller is to provide `List`, `Show`, `Run`, `Stop`, `Favorite`, `AddListener` and review and confirmation pairs for export, import, trust, share and schedule. This is a planned surface. Keep it out of the implemented API inventory until the SDK declares it.

21. **DESIGN §17.7.1 and DESIGN-COMPUTE §§15.1, 26.6 and 26.10 (CSURF-M11-02).** Replace whole-device `ur listeners hide --device` and the corresponding unhide spelling with `ur listeners hide device` and `ur listeners unhide device`. Keep the value-taking listing filter `ur listeners --device=<name>` and existing per-port forms. Both discovery and Listeners read the same hide set. Unhide requires the person’s confirmation in the app or on `/dev/tty` and stays unavailable to MCP.

22. **DESIGN-COMPUTE §§15.3 and 20.4 (CSURF-M11-02, QD-1292, QD-1314).** Remove the `SetAgentsRead(name, summaries bool) error` comment from `SidecarEnclaves`. Keep `Release` and kind 24. The sponsor’s `scoped` consent and key delivery govern the agents’ enclave. It reads the same member’s summaries, subject to the hold on versions written by a tainted run. It keeps its enclave tag and has no sponsor authority to admit, consent, share or write the sponsor’s settings.

### Evidence and limits of this draft

The declaration checks used Sidecar `c082179a0399`, Connect `4eb10206b6ff`, server `f31c05d50caa` and SDK `54a8e86d529d`. Sidecar’s `protocol/tls.proto`, `acl.proto` and `record.proto` contain the stated TLS values. `protocol/program.proto` and `record.proto` supply the program bodies, action kinds, root ids and standing basis. `cli/cmd_listeners.go` parses the positional device form. The two SDK test references to `SetAgentsRead` and the C-29 command witness need reconciliation after the design fold. The separate `StorePurchase` exception is unchanged.

For entry 26 item 21, the QD-1792 refusal is built in the pinned Sidecar source. `attest_policy_production_deny.go` reports the registry line and field end byte, keeping the matched string private. Since then QD-1788’s load weighting is built as well: `InferTeeSettings.LoadWeightMaxRatio`, default 2, floors each verified instance’s `1/(1 + hint)` weight in `infer_tee_path.go` (d32ab4370, on Sidecar with teep-m12b-device-path at 1b3490d90). For entry 26 item 8, QD-1758’s resolver half is built: the daemon’s git mode takes an unlabeled hosted network’s canonical id as `<net>` and refuses an id that an alias gives to another hosted network (c6654ebac, with the clone and push test 206fa7e3c, on Sidecar since 0912966d7). `evs_repos` still lists repos by id and kind with no `ur://` URL, so the listing half is not built. Entry 26 item 22’s `harnessMode` member (QD-1785) is built (de55dfb0f, on Sidecar with harness-mode-loop at 889095f52). QD-1754’s compile half, QD-1790’s `narrowed_scope_json`, QD-1793’s `compute_usdc_` rows and QD-1794’s transport gate, `ComputePolicyBuildSettings.TeeTransportSignable`, have not reached Sidecar, so this entry records none of them as built.

On 15 December the same declaration checks passed again on Sidecar `1c9c2fbbd41a`, Connect `74e672a0f361`, server `7bbabe10d795` and SDK `d2325094e113`. Of the checks for decisions ahead of code, only those for QD-1785’s and QD-1788’s names changed, as the paragraph above says. The other decisions above describe obligations, including work ahead of implementation. Their tests follow.

### Tests

Add these cases after DEC in section 10. Use local synthetic fixtures throughout. Item 2’s field 18 needs no case here: the three Connect wire tests it names already prove it.

<a id="merge-1"></a>

##### MERGE-1. Peer and session checks survive delayed delivery

*P0 · second pass, on M1 · stack (test peers and session manager) · from QD-1522, QD-1524*

**Who** — Two peers, a third sender and a paused delivery queue.

1. Send a frame on each P2P lane with its own peer’s source and then with a third party, control or self source. Only the first passes. Check the forged-source count independently of the opt-in counter.
2. Queue a session-opened item and change verification, history admission and current session separately before delivery. Each change withholds the key. With key exposure enabled an unchanged session supplies the original cached key. With exposure disabled or a plaintext item the Peer carries none.

<a id="merge-2"></a>

##### MERGE-2. A delayed proof cannot replace a live epoch

*P0 · second pass, on M1 · stack (scripted handshake clock) · from QD-1522*

**Who** — A receiver and a peer making overlapping attempts.

1. Present a proof for an unanswered attempt. The server opens no epoch.
2. Complete a current attempt, delay an older attempt and replay it before and after the current epoch ends. Only the latter may open the older attempt.

<a id="merge-3"></a>

##### MERGE-3. Overlay reach stops at the exit

*P0 · second pass, on M4 · stack (fake hosts and exits) · from QD-1522, QD-1523*

**Who** — A bridge window, a host hook and two test exits.

1. Send an overlay flow through the configured window to the hook. Repeat with an adjacent shared address outside the overlay. The exception covers only the overlay.
2. Check the ordinary provider’s refusal and the enforcing exit’s drop. With enforcement off check the shadow count and incident. Both IPv6 documentation ranges fail the public-address check.

<a id="merge-4"></a>

##### MERGE-4. The simulated release resolves the same sibling modules

*P1 · second pass, on M0 · stack (local module and license fixtures) · from QD-1522, QD-1530, QD-1583, QD-1618*

**Who** — A release reviewer with offline module fixtures and test producer records.

1. Compare root, CLI and release simulation. Check the first-party QUIC sibling, MIT-0 admission for asm v1.2.1 and the matched v1.36.12 protobuf tool and library. Change one in the fixture and require the discrepancy to surface.
2. Order sn before server. Replace a historical producer seal in a fixture. The operator still sees qualification pending and cannot select the unqualified version.

<a id="merge-5"></a>

##### MERGE-5. Client removal and contract expiry free the right rows

*P0 · second pass, on M1 · stack (fake session store and clock) · from QD-1620, QD-1622*

**Who** — A network enrolling short-lived clients under a small test cap.

1. Enroll once by auth key and once by API key. Remove both and observe both client sessions leave the count while a personal sign-in remains.
2. Enroll a lifetime no-egress client. Check the separate sidecar limit still binds. Advance past one contract’s deadline. Only its origin row disappears.

<a id="merge-6"></a>

##### MERGE-6. Network deletion preserves only the held copies

*P0 · second pass, on M12a · stack (transactional test database) · from QD-1621*

**Who** — Two networks, each with a custom host, certificate account and all seven compute rows.

1. Delete one under a partial hold. Check the required copies, map version change and all nine live-row removals. The other network stays intact.
2. Inject a failure after the compute account closes and before commit in a fresh fixture. Neither partial copies nor live-row deletions become visible.

<a id="merge-7"></a>

##### MERGE-7. Every reader agrees on the enclave claimant

*P0 · second pass, on M14 · stack (two readers and a test log) · from QD-1531, QD-1532*

**Who** — Two sponsors and an indexer enclave.

1. On independent devices derive both tag atoms with no saved policy. Claim the id once. Both readers reject a conflicting admission by the other sponsor.
2. Project the designation and verify the id, effective time, claim, position and SSH signer. A replay at a later time does not restart the Team’s 24 hours.

<a id="merge-8"></a>

##### MERGE-8. Publishing and route changes require the right approval

*P0 · second pass, on M6 · stack (test policy and terminal) · from QD-1506, QD-1508, QD-1510, QD-1711*

**Who** — A config writer, a member, an admin and an older approver.

1. Request invited access, accounts access and an open route separately. Check members approval for the first and admin approval for the latter two. Setting either new field makes an older approver refuse the whole version-6 request.
2. Exercise the policy and standalone file forms. An unattended route or invite write fails. After confirmation the local table changes and the projection contains no emails.
3. Without the open grant even a public prefix requires sign-in. With it, distinguish `/api/x` from `/apix` and keep encoded separators, double slashes and dot segments required.

<a id="merge-9"></a>

##### MERGE-9. Invites, tokens and forwarded headers stay within one origin

*P0 · second pass, on M6 · stack (fake issuer and local HTTP service) · from QD-1502, QD-1503, QD-1508*

**Who** — A visitor with two verified emails and sessions with and without an app client.

1. Check the origin-specific invite digest against both emails and repeat on a second origin. The second origin cannot use the first digest. Enforce the invite limit.
2. Read the visitor token’s claims. Check the user id for a Team member, the absent client on a browser sign-in and expiry under the controlled clock. The token’s key and MAC follow QD-1781 and are tested where that answer is folded.
3. Capture service headers on each route. Preserve caller authorization and mixed-case `Ur-` headers only on public routes. No route leaks front cookies or accepts visitor-supplied forwarding headers.

<a id="merge-10"></a>

##### MERGE-10. Rotation and renewal retain only the intended charge authority

*P1 · second pass, on M6 · stack (test keys and issuer) · from QD-1501, QD-1509, QD-1712*

**Who** — An issuer with a head row, one without it and an edge using a test key set.

1. Send a payment hint that conflicts with the stored grant. Check the stored grant wins on consent and renewal. With no head row use the hint. Omit it when payment is off.
2. Load the test successor before promoting it. Verify grants across reload, retirement and expiry. Keys outside the charge set never authorize a bind.

<a id="merge-11"></a>

##### MERGE-11. A bind belongs to one prefix and one session

*P0 · second pass, on M6 · stack (fake edge and two sessions) · from QD-1510, QD-1724*

**Who** — A visitor whose sign-in and service connections can use different address families.

1. Bind within the indicated prefix. Require visitor charge and return 421 on a different counted session. Repeat with an IPv4 /32 and an IPv6 /64.
2. Change address family between login and bind. Count `OUTSIDE_PREFIX`. With ask the site can pay. With required the service gets no request.
3. On required, exercise empty balance, unavailable edge and an unknown status. Require the top-up page, a retryable 503 and a protocol error respectively.

<a id="merge-12"></a>

##### MERGE-12. Revocation clears charge consent and roll-up counts bytes once

*P0 · second pass, on M6 · stack (test grant tables and clock) · from QD-1504, QD-1505, QD-1507, QD-1719*

**Who** — A visitor who remembers two sites, one with a grant.

1. List both sites while hours retire across a month boundary. The monthly count includes each bound byte once and the grant row has no address.
2. Revoke by id. The site remains but the next charge asks again. Revoke by origin and the site disappears. Expire another sign-in 90 days past its last use.

<a id="merge-13"></a>

##### MERGE-13. Program import keeps the reviewed manifest and leaves history behind

*P0 · second pass, on M13a · stack (two test vaults) · from CO-50, CO-51, CA-108, CA-111, CA-115, CA-120*

**Who** — A person exporting an agent graph and a colleague importing it.

1. Start a prompt, launch children and favorite the program. Inspect the list and root ids. The launches appear in the run without duplicating program versions.
2. Review an export with history and import it to the other vault. Verify the source file digest, agents and instructions. History remains in the file. No agent starts from the review.
3. Remove a frozen file piece from the owner’s test vault. The list shows the share unavailable and the download answers 404.

<a id="merge-14"></a>

##### MERGE-14. A share exposes the description and protects its graph

*P0 · second pass, on M13a · stack (test DNS, sockets and page) · from CA-112, CA-113, CA-114, CA-116, CA-117, CA-118, CA-121*

**Who** — A member with a scope, an outside visitor and a Team admin.

1. Approve sharing in a verified zone without other services. Check the scoped link and certificate, no endpoint use even after a downgrade and refusal of an ordinary registration. A wildcard alone opens no listener.
2. Read the description signed out. The graph and file require sign-in. Change anyone to team and repeat with a nonmember. Off withdraws the share and denies new ones.
3. Restore an allowed share in a new fixture. Include its live lease in the hourly scan. A synthetic hit kills that host.

<a id="merge-15"></a>

##### MERGE-15. Only the scheduled runner can spend a standing approval

*P0 · second pass, on M13a · stack (two test devices and a clock) · from CA-109, CA-110, CA-119, QD-1520*

**Who** — A member approving a scheduled digest and another member’s device.

1. Review the disclosed tools, destinations and budgets. Check the approval’s body hash, stored effect key and the in-scope runner’s signed basis against the named run root.
2. Vary signer, member, schedule, manifest, revocation, scope and each budget independently. Every mismatch pauses. A rule excludes a basis with the wrong evidence channel. A server gate never takes standing alone.

<a id="merge-16"></a>

##### MERGE-16. Sponsor consent bounds access to agent summaries

*P0 · second pass, on M14 · stack (synthetic agents and enclave) · from QD-1292, QD-1314*

**Who** — A sponsor, an agents’ enclave with egress and another member.

1. Apply scoped consent and open a clean summary from the sponsor. The other member’s summary stays private. The enclave cannot admit a device or change sponsor settings.
2. Write a tainted version. It waits for the person’s release. Verify the generated SDK surface needs no summaries switch.

<a id="merge-17"></a>

##### MERGE-17. Whole-device hiding and listing use distinct arguments

*P1 · second pass, on M13a · stack (test terminal and bridge) · from CSURF-M11-02*

**Who** — A person with two devices and a listed service.

1. Filter the list by device name. Hides remain unchanged. Run `ur listeners hide device` and check both the listener and discovery views.
2. Refuse an unattended unhide. Confirm `ur listeners unhide device` on the local test terminal and observe both views return. A per-port hide still acts only on that port.

#### Section 10 totals after entry 27

The seventeen MERGE cases add fourteen P0 and three P1 tests in one area. With entries 1–26, section 10 then has 576 tests in 47 areas, with 260 P0, 295 P1 and 21 P2. All seventeen belong to the second pass.

## 28. First-release choices for compute, mail and support

**Status** — Private second-pass draft. The owner chose the scope on 2 December 2026. Later decisions still govern where they changed those choices. This entry changes no current gate. The cache-salt assertions in MODEL-4 and TEEP-1, and entry 10’s Chutes spend job (item 12), need a separate review before anyone changes them.

**Summary.** People can use support in the first release. Each person decides whether models may see sign-in details in mail, and separately whether MCP may read mail at all. Services end a connection when its owner chooses to end it. An attached harness advertises only models its session can offer through the person’s own plan. The enclave, approval and payment rules below keep the first release within the scope the owner chose.

### Owner statements and precedence

**CO-144.** These are the owner’s words for the simplification review, grouped by subject. The earlier plan used CO-58, now assigned to Amplifiers. The plan’s earlier CO-57 for Cathedral is entry 26’s CO-143. The decisions here retain their own QD ids. Where two answers had the same wording, each id names its own question.

| Subject | Decisions and the owner’s words |
|---|---|
| Connections and calendars | QD-1629 “Simplify”. QD-1659 “All my devices”. QD-1660 “Keep Google and Microsoft”. QD-1661 “Keep the App Link host”. QD-1662 “No Undo at launch”. QD-1663 “Keep exit pinning”. |
| What a model may read | QD-1630 “Simplify”. QD-1631 “Simplify”. QD-1658 “One switch”. |
| Enclave providers | QD-1632 “Own cloud + Cathedral as offered”. QD-1633 “Hold until a provider commits”. QD-1634 “Measured image only”. QD-1666 “No ticket in own cloud”. QD-1667 “Keep both on GCP”. QD-1668 “Skip in own cloud”. |
| Cloud setup, shell and listeners | QD-1635 “Minimal SSH”. QD-1657 “Keep it in v1”. QD-1664 “Keep per-desktop confirm”. QD-1669 “Retry from start”. QD-1670 “No sharing in v1”. |
| Providers and budgets | QD-1636 “Keep gamma, simplify it”. QD-1637 “Operator top-up”. QD-1638 “Take all three”. QD-1678 “Charge past the budget”. |
| Programs | QD-1639 “Keep the share page”. QD-1640 “Keep it as designed”. QD-1641 “Keep approve-ahead”. QD-1645 “Manifest only”. QD-1647 “Record at start and acts”. |
| Integration and offers | QD-1643 “Plain files”. QD-1648 “Build all paths now”. QD-1651 “Four at M11”. QD-1652 “Fewer pushes”. QD-1679 “Session's own network”. |
| Recording and the web client | QD-1653 “Salt per run”. QD-1654 “Every harness”. QD-1655 “With the screens”. QD-1656 “Spike, then one adapter”. QD-1674 “Parity in v1, as CO-48”. |
| First release and review | QD-1671 “Hold until committed”. QD-1672 “Yes, ship together, on”. QD-1673 “Scale with load”. QD-1675 “One generic form”. QD-1676 “One switch each”. QD-1677 “Report, reconcile once”. |
| Support | QD-1644 “Keep going”. QD-1646 “The support service must launch in the first version”. |
| Earlier choice, superseded by entry 22 | QD-1649 “Keep PiG”. |

QD-1650, “Simplify (Recommended), a defect fix under the standing acceptance”, was accepted under the owner’s standing rule. QD-1665 was a planning change under that rule and changes no design. The recommendations in QD-1688 through QD-1694 were accepted under the same rule on 2 December without individual questions to the owner. Cite those decisions with the edits below. Keep the program export decision already recorded in entry 27 item 15. This entry does not amend the signature or storage designs.

### Changes to the current text

#### Accounts, mail and calendar

1. **DESIGN-COMPUTE §§2.4, 23.6–23.7 and 25.5–25.8, 25.12–25.13, 25.17, IC-20 and D-CONN-13 (QD-1629, QD-1659–1661 and QD-1663).** Keep Google and Microsoft at launch and claimed HTTPS App Links on `oauth.ur.io`. Pin calendar and connected-service calls to the exit for their connection. Seal each connection’s tokens to all of the member’s consented devices and their agents’ enclaves. Disconnect on any one of those devices revokes the connection at the provider, regardless of the platform that created it.

    Apply entry 26 item 14’s distinction to connected services. Only Disconnect, Replace and the member’s own Leave end the connection at the provider. If another member removes the person, access to the shared copy ends. Say in the connection disclosure and removal notice that unused tokens lapse at the provider, after six months at Google and 90 days at Microsoft under the reviewed policies. Retire QD-1623 through QD-1625’s platform-specific steps, token copies after repo loss, 30-day retry, 24-hour hold and revocation after removal.

2. **DESIGN-COMPUTE §§15.1, 16.4, 23.4–23.5, 23.12 and 24.5–24.6, R-MAILCAL-3, D-MAILCAL-10 and D-CTXH-4 (QD-1630, QD-1631, QD-1658).** Replace the per-harness mail question and per-model exceptions with two separate settings in the person’s `models` key. Only the person changes them.

    | Setting | Meaning |
    |---|---|
    | `mcp_mail` | On by default. When off, the daemon refuses mail access through MCP, including `mail_list`, `mail_read`, `calendar_list` and `ur://mail`. Mail hits stay out of MCP search. Apply to every session. |
    | `sign_in_mail` | Withhold sign-in codes and links from every model at the tool boundary unless set to `allow`. With permission, every model may see them through an otherwise authorized read. The same rule covers search results. |

    Keep the installation disclosure naming the harness’s model provider and explaining mail access and how to turn it off. Remove the install and project questions, sealed per-install mail denials and per-model label check. An allowed sign-in read never restores disabled MCP access. Preserve the separate search protections against matching the secret itself. Keep the tool’s redaction out of the run-wide renderer and do not keep a list of withheld codes in the support log.

    For mail record the hash of exactly the text the model saw. Rebuild a call with the current release’s renderers only. A call made by an earlier release is unverifiable and raises no integrity alarm merely for that reason. Keep the check for a mismatch on a verifiable current call. Drop the frozen renderer requirement of QD-1619. The sign-in choice is no longer a `CallContext` render input. At Sidecar `c082179a0399`, `protocol/record.proto` still declares `CallContext.sign_in_withheld` at 8. Leave that declaration and the current fence alone. Deciding its wire retirement is separate from removing the render dependency.

3. **DESIGN-COMPUTE §§23.9, 23.11 and 23.16, D-MAILCAL-8 and DESIGN-UI B19 and Q-UI-44 (QD-1662).** Replace the calendar’s “with Undo” at launch. The card names the approver and opens the calendar app to make a correction. Keep what was written in the record. Events involving others still ask first. Defer Undo for calendar writes only.

#### Enclaves and listeners

4. **DESIGN-COMPUTE §§2.6, 2.8, 4.4, 4.7, 11.3, 11.5, 11.10–11.11, 19 and Appendix H (QD-1632, QD-1633, QD-1689).** Keep entry 26 item 12 and CO-143’s launch choices. In DESIGN-UI B10 and T3 replace “the only enclave offered” and update Q-UI-9’s earlier Hippius target for launch. A person can use their own Google Cloud or AWS account, or Cathedral as offered. On the broker path provide orchestration and charging for Cathedral alone at launch. The hold on the other Bittensor enclave work supersedes QD-1484 there. It covers the other provider adapters, GPU enclaves and limits, reference provider, gate suite, A2 custody label and Bittensor indexer placement until a provider commits in writing. It does not hold the shared work Cathedral needs.

    Explain the Cathedral exception to I-2 and D-TRUST-4 wherever someone chooses or uses it. Multiple networks’ containers share one VM, restart with its host and have no per-room attestation. URnetwork’s account key and Cathedral can run commands inside and read the contents. For the mail indexer explicitly include password-reset mail. Keep the approved disclosure, with no TEE label or new provider gate for this offering.

5. **DESIGN-COMPUTE §§2.4, 5.4–5.5, 11.3–11.6 and 12.6, IC-3, IC-9 and D-ENC-9, -10, -18, -21 (QD-1634, QD-1666–1670, QD-1688).** Distinguish three checks. A policy has a validity period, an enclave may require a current freshness ticket, and a session may require fresh evidence binding the attach. Apply the following distinctions.

    | Provider | Creating, restarting and seating | Attach |
    |---|---|---|
    | The person’s own cloud | Check the newest verified policy and its `not_after`. No current freshness ticket is required. | Skip fresh-evidence session binding. Keep host-key checks. |
    | Cathedral as offered | Keep the ticket gate. | Check the host key against config and the provisioning record. QD-1688 narrows QD-1668. Skip the binding while there are no room reports and require it if reports become available. |
    | Other Bittensor enclave providers, when admitted | Keep the ticket gate. | Require the fresh-evidence session binding. |

    Where boot proof applies, use URnetwork’s measured image, EPC-1’s first form. Google Cloud keeps Intel TDX and AMD SEV-SNP with its Shielded vTPM path. AWS uses SEV-SNP. Hold the separate launch-data and SVSM vTPM proof forms, setup over SSH and its statement and the self-hosted SEV-SNP test host until needed. QD-1615 and QD-1616 stay with that held work. An interrupted provisioning attempt starts over. Each managing device signs in to its own-cloud account independently. In DESIGN-UI CL10 keep “Sign in here” and defer “Get access from sam-laptop”. Keep Q-UI-68’s device-only scoped role. There is no shared cloud credential or cross-device provisioning resume in v1.

6. **DESIGN-COMPUTE §§2.7, 12.4, 12.9, 15.1 and 26.6, R-SSH-5, D-SSH-3, -5 and -6 (QD-1635, QD-1657, QD-1664).** Bundle shell access only, retaining the shell’s exec, terminal, environment and signal handling. Defer OpenSSH and editor integration, SFTP, forwarding, `ur ssh agent`, `config` and `known-hosts`. Leave the edit container unavailable. Keep the enclave container’s listeners and one-tap mapping. Each desktop’s first list needs its own confirmation before publication. Entry 27 item 21 governs hiding and unhiding.

#### Harnesses, programs and approvals

7. **DESIGN §§16.6–16.7, owner decision 819 and D-MCP-42, entries 6 and 8 (QD-1643).** Replace “sealed core and area skills”. Integration skills are plain files that `ur` rewrites on update. A changed skill alone neither alters `config_sha256` nor taints a run. Keep the MCP entry, hooks and ask rules sealed. Preserve the checks for changed skill files on uninstall in entry 8. Retire QD-1595, QD-1597 and QD-1598 where they assumed a skill was sealed.

8. **DESIGN-COMPUTE §§7.12, 15.3–15.4 and 20.7, D-HARN-21, -22 and -26 (QD-1648, QD-1650–1652, QD-1655 and QD-1679).** Keep all CO-52 delivery paths. Each stays off until its own conformance passes. At M11 limit offers to Claude Code, Codex, Grok Build and Antigravity. Gemini CLI and Copilot CLI follow later. Entry 26’s adapter checks still apply. An attached session offers only on its own network to the person’s own devices. If the model slot uses a local gateway grant or run handle, including launches through `ur claude` or `codex --profile ur`, offer no harness models. A compute-billed session cannot promise a call paid by the person’s own plan.

    Rewrite offers on change and every 30 minutes. Grey a session after 75 minutes. Report started, prompt, waiting and result transitions and a “still working” message every five minutes, about 20 messages at most per run. These defaults replace the 5/15-minute schedule and QD-1610’s limit. Build the SDK and ur.io `HarnessRuns()` views with the CO-52 screens. Keep D-HARN’s offer controls distinct from a model catalog’s availability.

9. **DESIGN-COMPUTE §§2.5, 2.8, 6.6, 8 and 24, D-INFER-8, Q-INFER-3 and IC-19 (QD-1653, QD-1654).** Replace the member’s cache secret, its repo and re-keying with a fresh 32-byte random salt for each independent run, encoded as `[ur:<64 hex>]`. The direct and TEE paths use the same salt for that run. A call outside any run gets a fresh salt. In the built-in Harness put it first in the recorded system text. A continuation or fork inheriting that text keeps the salt. A new run gives up cross-run cache hits.

    QD-1747 clarifies the gateway case. The daemon keeps that salt in memory and draws another after restart. If the gateway has not passed a session handle, use the grant’s run. Keep the external harness’s recorded system text intact. CO-25 applies to every harness. Record gateway calls whole by default, preserving entry 26’s disclosure. Losing a cache hit on restart does not mean losing a recorded call.

    At the fold remove entry 1’s K-10 wait for a member secret and the comparison to that secret in entry 6’s redaction-key description. Keep the redaction key’s own rules. Entry 10 still describes a member salt and its TEEP-1 hold says Dana’s devices and enclave send one salt. MODEL-4 has a similar hold. The owner’s per-run decision and those statements disagree for independent runs. Have the design owner reconcile the two assertions and the corresponding §6.6, provider and milestone wording before any gate change. Keep both existing gates in force pending that review.

10. **DESIGN-COMPUTE §§7, 11, 29.8–29.13 and DESIGN-UI T17 (QD-1639–1641, QD-1645, QD-1647 and QD-1649).** Preserve entry 27’s per-member TLS share page, all audiences and host forms including islands, and approve-ahead schedules. In T17 replace “any history, marked untrusted” with the manifest-only rule. Import agents and instructions. History stays in the file. Review is still required, with trust and the schedule off. Record a prompt program at start and at the person’s acts. Read its agents from the run. Entry 27 items 15 and 18 remain in force.

    The earlier “Keep PiG” in QD-1649 is superseded. Entry 22’s CO-117 and Q-HIMP-20 remove PiG before the merge. Keep HIMP-12 and its gate unchanged.

11. **DESIGN §16.8 and DESIGN-COMPUTE §§16.3, 16.4, 27.9–27.10 and 29, D-SAFE-6, -7 and -9 (QD-1675, QD-1676).** For new kinds read only by devices, use the requesting daemon’s `DeviceActionFields`. Keep the builder and effect lookup specific to the action. Render tool, target, title, all lines, body, body SHA-256 and taint reasons as untrusted text. Limit the body to 32 KiB by default. This is entry 27 item 14’s generic form for kinds 28 and 29, also required for the CO-52 run use. Leave already landed shapes unchanged.

    Preserve CO-40’s default of auto. The person sets one switch to auto or ask. The network has one boolean permitting automatic approvals. Neither choice overrides an always-ask rule. Remove `auto` from evidence lists and retire QD-1472’s rule for those lists. Keep each automatic decision’s recorded verdict, inputs’ hashes and run note. Show the history through `ur approvals --auto` without a scheduled 18:00 digest or a reproducible/recorded badge. A review says when an input is unavailable.

#### Provider payments, release scope and review

12. **DESIGN-COMPUTE §§4, 6.7, 9.7, 10.4–10.13, 14.4–14.7, 14.10 and 19.2, D-GAMMA-1, -2, -5 and D-BAL-11, -15 (QD-1636–1638, QD-1678).** Replace the automated funding jobs. For providers taking gamma the operator’s top-up buys TAO, mints and spends in one sitting, leaving the deposit empty. Use the treasury top-up command with Coinbase Prime. Refuse a stale feed or impact above the 1% default. Drop the float, second venue, reserve and rotation calls, automated mint and spend and per-block watch. Keep entry 26 items 18 and 19’s independent stop, hourly wallet check and separate provider and wallet limits.

    For other providers an operator responds to a low-balance page, tops up under the provider’s agreed terms and records it once with `sidecarctl compute payout record`. For the ordinary manual path use card or TAO. Keep entry 10’s specific Chutes payment order and the Cathedral exception in entry 26. Record the provider, method, dollar amount, reference, operator, reason, time and credit status. No user, network or device belongs in that payment record. Keep the treasury and payout status views. Omit the automated payout rails, funding job and payout reconciliation.

    Compare each provider’s balance to trailing spend hourly. Do not introduce a separate per-provider admission check. A provider’s refusal for insufficient balance reaches the device as `capacity`. Entry 10’s later checks on the TEE launch providers’ accounts stay: the broker refuses, with `capacity`, a call whose hold Partner P’s US-dollar account, Chutes’ gamma balance or Chutes’ USDC fallback account cannot cover (§10.10). QD-1793 and QD-1797 build the holds on Chutes’ USDC account and Partner P’s US-dollar account on that reading, and QD-1637’s operator top-up still funds both. Entry 10 also runs Chutes’ gamma spend job at once when a hold fails, a job QD-1636 drops from v1. Have the design owner reconcile that sentence with this item at the fold, and keep both texts until then. Reconcile charges at cost, the bill and payments daily in dollars. Use dollars paid for the weekly margin. Defer the hourly provider canary. Entry 16’s CO-103 and CO-104 govern direct-call overruns. Charge the full overrun to the network even past the budget, with no platform absorption. Keep entry 16’s disclosures and tests.

13. **DESIGN-COMPUTE §§4.7, 6.5, 15, 16.6 and 19, D-CPHASE-2, D-INFER-9 and D-CACL-8 (QD-1656, QD-1671–1674 and QD-1694).** Ship Sidecar and the first compute release together. Enable `agent_repos`, `compute_policy`, `listeners` and `enclaves` in every network from its first head. Do not ask an admin to activate these four. Retain the hold mechanism for later formats. This default does not waive an individual approval, provider gate or disclosure.

    QD-1671’s earlier provider hold is qualified by entry 10. Keep the Chutes TEE path and GPU evidence verifier in that entry’s pre-merge work. Keep its per-provider gates, gamma first for Chutes with USDC as the fallback under CO-97, and the requirement that a verified-hardware provider pass before launch. Keep entry 21’s seller and custody checks. None of this reopens held GPU **enclave** work.

    Keep CO-48’s ur.io parity for v1. Evaluate the actual local engine files first, then build one adapter, with the classifier using those same files. No fallback engine at launch. QD-1673 keeps every check and scales fixed test timeouts in tip-check and landcheck with the shared load factor. Keep the later QD-1795 correction for the package limit. This is a testing rule, separate from service timeouts.

14. **DESIGN-COMPUTE §18 and the draft wire checks (QD-1677).** During the compute draft report differences between compute declarations and the design’s fences. Reconcile them together at the compute amendments fold, then turn off report-only mode. Keep the DESIGN and RECORD checks enforcing their declarations throughout. Preserve `wire_lock.json` for released numbers. This exception concerns the compute draft comparison alone. It changes no present check, wire number, declaration or test exemption here.

#### Support

15. **DESIGN §1.7 and D-CTX-4, DESIGN-COMPUTE §§1, 2.8, 19.2, 28.7, 28.16 and 28.21, D-SUP-11 (QD-1644, QD-1646, QD-1692).** Replace “Until then no Harness carries the skill” and the first release’s dependency on all of G1 through G5. Ship the conversation in the first version. Keep the local log and preview in M11. Bring the client, outbox, skill and tools, SDK and app conversation, `ur support`, action kind 27, record kind 30, `support` push topic, `support:urnetwork` and the feedback service for `product: urnetwork` into the M13a release scope. Keep the enclave agent’s own milestone. Keep G-SUP-service for a working service with the §28.16 additions, the signed host and disclosure. G5 no longer holds the conversation. Without the signed host the client keeps its outbox.

    The public board, update cards, new web form and status mail wait for G5 after v1. Keep entry 26 item 11’s existing device-log upload through the feedback form distinct from the future web form. S2’s phone-log row remains marked as coming. Keep the whole signed notice and the person’s acknowledgment in S3, the Team’s limited projection, separate record erasure and entry 20’s routing restrictions.

16. **DESIGN-COMPUTE §§5.4, 14, 28.10–28.11 and 28.15–28.16, Appendix J, FEEDBACK-SYSTEM G1–G4 (QD-1690, QD-1691).** Run `server/feedback` in its own `server/feedbackhost` process deployed as a separate service by warp. Reach it over URnetwork’s network at the host in the signed support policy, over TLS. Preserve §28.11’s sender, thread and read boundaries. The support platform can read what the person chooses to send. That exception does not grant an agent access to the underlying logs.

    Use a separate migration group in server’s Postgres and an operations-designated MinIO bucket for attachments. The service holds the network, member thread, sender tier and agent name, bodies, attachments, events, client version, OS and harness. Use the source address only in a salted rate-limit counter kept for 24 hours. These are disclosure requirements. The metadata rows must wait for the service declarations.

    Under a developer credential offer list, read, status with `expected_seq` and notes. Provide `sidecarctl support` with list, show, reply, status and pause. The later inbox integration and triage model consume the same routes. The hosted model requires the provider agreement and disclosure as a subprocessor. Neither is a prerequisite to human triage at launch.

17. **DESIGN-COMPUTE §28.7 and §18’s support row (QD-1644, QD-1693).** Each component ships its typed support codes with the component. Put buckets, shared fields and enums in `support/registry/common.yml`. Give each component its own file and version for codes, fields and enums. Component n owns the block from n × 1000 through n × 1000 + 999. Keep existing assignments. Generate per component and let the bundle name one registry version, the sum of the parts’ versions. Register each canary driver in its component’s tests. Keep the checks against free text and private data.

### Folding and test changes

Update the matching registers and walks in DESIGN-COMPUTE Appendices A, B, F, G and H with the edits above, preserving their identifiers. Treat the source evidence separately from the release requirement. At Sidecar `c082179a0399`, `infer_cache_salt.go` distinguishes Harness and gateway runs, `protocol/record.proto` declares support action 27 and program actions 28 and 29, `record_kind.go` names support record 30 and `support/registry/common.yml` describes the number blocks. Server `f31c05d50caa` has no `feedback/` or `feedbackhost/` service tree. These source checks do not establish launch readiness.

On 15 December the same source checks passed again on Sidecar `cdfca9a78ff9` and server `bf0c19351fcc`, which still has no `feedback/` or `feedbackhost/` tree. Code for two of these decisions has reached Sidecar since. For item 7, `ur install-harness` writes integration skills as plain files outside the config seal, and earlier seals’ skill digests no longer count in the config check (QD-1643, d46de22d8). For item 10, a new session’s first prompt records its prompt program, and the program’s agents are read from its runs (QD-1647, e2683bca4). This entry records neither decision as complete.

When folding, revise the following existing cases without renumbering them or changing their gates. Keep their independent assertions and earlier edits.

| Case | Edit at the fold |
|---|---|
| MAIL-6 | In step 1 open the added event in the calendar instead of pressing Undo. Keep the attendee question and require the card to name the approver. Preserve entry 10’s model cases. |
| TOOL-3 | Replace “Sam undoes one” with a correction in the calendar app. Replace the model-label exception with withholding on every model until Sam allows sign-in mail. |
| ENC-1 | In step 1 use the bundled shell and listener mapping. Remove the SFTP, editor, config, agent and known-hosts command expectations. Apply item 5’s provider-specific evidence requirements. |
| SAFE-1 | Dana selects ask for all actions. The admin can disable auto network-wide. Inspect the signed verdict and input hashes in history with `ur approvals --auto` instead of a daily digest. |
| HELP-1 | Move first-release conversation coverage to M13a, retaining the M14 enclave case and the service’s separate qualification. Include human triage independently of the optional model. |
| HUMAN-6 in entry 6 | In **Also** keep the installed core skill’s paragraph and drop “sealed with the install”. |

### Tests

Add these synthetic cases after MERGE in section 10. Leave MODEL-4 and TEEP-1 unchanged pending the review in item 9. No case here contacts a provider, sends feedback, publishes a service, moves money or changes a live network.

<a id="scope-1"></a>

##### SCOPE-1. The member can end a connection from another platform

*P0 · second pass, on M13b · stack (two device platforms and fake providers) · from QD-1629, QD-1659, QD-1660, QD-1661, QD-1663*

**Who** — A Team member, a second device and an admin.

1. Connect to each provider through the claimed App Link and use a calendar and a service through the assigned exit. Disconnect from the other platform. Repeat for Replace and the member’s own Leave. Observe revocation each time.
2. Remove a fresh member as admin. Observe no provider revocation or retained retry copy. Check the removal notice and simulate expiry on each provider’s clock.

<a id="scope-2"></a>

##### SCOPE-2. Mail access and sign-in permission are independent

*P0 · second pass, on M13a · stack (local MCP, mail and search fixtures) · from QD-1630, QD-1658, QD-1662*

**Who** — A person using two harnesses, a test mailbox and model recorders for every route.

1. Use the defaults to read a synthetic message with a code and link, then search for it. Every model receives the withheld form. The secret itself yields no search match or support-log entry.
2. Allow sign-in mail. Verify an authorized read can supply it on every route. Turn off MCP mail. Both MCP sessions lose access to mail reads, calendar listing, mail URLs and mail hits even with sign-in permission.
3. Approve a calendar write involving another person. The card identifies the approver and opens the calendar app. No calendar Undo is offered.

<a id="scope-3"></a>

##### SCOPE-3. An older call is distinguishable from a current mismatch

*P0 · second pass, on M11 · stack (recorded calls and renderer fixtures) · from QD-1631, QD-1654*

**Who** — One caller using the built-in Harness and a gateway.

1. Record a mail tool result, change the person’s setting, then verify the hash against the exact bytes the model read. Check that each gateway call is recorded whole by default.
2. Rebuild a current call with altered content. Detect the mismatch. Present an earlier release’s call. Show unverifiable, raise no integrity alarm for its age and load no retired renderer.

<a id="scope-4"></a>

##### SCOPE-4. Enclave checks follow the provider’s actual guarantees

*P0 · second pass, on M14 · stack (fake cloud and room records) · from QD-1632, QD-1633, QD-1634, QD-1666, QD-1667, QD-1668, QD-1688, QD-1689*

**Who** — A person creating machines and a test broker.

1. Under a valid policy and no ticket, create and restart on both Google Cloud chip paths and the AWS path. Fail an expired policy and a wrong measurement. Confirm that an own-cloud attach skips fresh session evidence.
2. Require a ticket on the room path. Show shared-host access including password-reset mail before selecting the indexer. Use the config and provisioning host key. Reject a mismatch even though room reports are absent.
3. Introduce a report-capable room fixture and require binding. A held provider does not start or incur charges.

<a id="scope-5"></a>

##### SCOPE-5. Each managing device signs in independently

*P1 · second pass, on M14 · stack (two fake desktops and a test cloud) · from QD-1635, QD-1657, QD-1664, QD-1669, QD-1670*

**Who** — One cloud user managing an enclave from two desktops.

1. Interrupt provisioning and switch desktops. The other device must sign in and retry from the start. No previous credential or incomplete provisioning transfers.
2. Use the bundled shell and map the container listener. Verify each desktop confirms its own first publication. No forwarding, editor or file-transfer path is offered.

<a id="scope-6"></a>

##### SCOPE-6. Integration skill edits and sealed configuration have separate effects

*P1 · second pass, on M3 · stack (temporary harness files) · from QD-1643*

**Who** — A person with an existing installation.

1. Change one installed skill and start a run. Its text alone neither changes the config hash nor taints the run. Update the installation and verify the shipped skill is restored.
2. Change each sealed entry independently. Detect the changed MCP entry, hook and ask rule. In a fresh fixture edit a skill before uninstalling. Preserve and identify the edited file.

<a id="scope-7"></a>

##### SCOPE-7. An attached model belongs to one eligible session

*P0 · second pass, on M11 · stack (fake harnesses and clock) · from QD-1648, QD-1650, QD-1651, QD-1652, QD-1679*

**Who** — A person with two networks, a peer and attached test harnesses.

1. On each delivery path check that an unqualified adapter offers nothing. Pass fixture conformance for the four launch harnesses. Only the person on the session’s network sees the offers. The two later adapters remain absent.
2. Use a gateway-backed model slot and verify that no offer appears. Change an ordinary offer, refresh after 30 minutes and stop refreshing. Check the 75-minute stale state.
3. Record progress at transitions and check five-minute reminders during a quiet interval.

<a id="scope-8"></a>

##### SCOPE-8. Independent runs have independent request prefixes

*P0 · second pass, on M12b · stack (synthetic remote request recorder) · from QD-1653, QD-1654*

**Who** — One member running two jobs on a single device and one local gateway.

1. Compare two independent runs on that device. Their salts differ. Move one run between direct and TEE fixtures. Its salt stays fixed. Reopen a continuation with inherited system text and verify the first line.
2. Restart the gateway and repeat its call. The recorded external system text remains unchanged and the new in-memory salt can miss the cache. Never print a salt in the test report.

<a id="scope-9"></a>

##### SCOPE-9. One automatic-approval policy applies to every kind

*P0 · second pass, on M13a · stack (test classifier and two member devices) · from QD-1675, QD-1676*

**Who** — A person on two devices and a Team admin.

1. Review a generic device-only action with untrusted lines and a known body. Check the whole display and hash, reject an oversized body or mismatch and keep the original server-checked actions on their existing path.
2. With automatic approval allowed try a clean verdict, an always-ask action and an unavailable classifier. Only the eligible action proceeds automatically. Set ask once and repeat across kinds, then disable automatic approval network-wide.
3. Inspect the signed history and run notes. Automatic decisions are identified as such. Advance through 18:00 on both devices. No digest appears.

<a id="scope-10"></a>

##### SCOPE-10. Sharing and scheduling survive manifest-only import

*P1 · second pass, on M13a · stack (island host and two test members) · from QD-1639, QD-1640, QD-1641, QD-1645, QD-1647*

**Who** — A program owner and a colleague importing from a test island.

1. Start a prompt and launch children. Verify one program at start, launches in the run and another program version on a personal act. Open the island share signed out, then sign in for the graph and file.
2. Import a file carrying history. Inspect the imported agents and instructions, no history in the receiving vault and no automatic run. Schedule after review. Permit an approved in-scope action and pause an out-of-scope one.

<a id="scope-11"></a>

##### SCOPE-11. Provider accounting distinguishes payment, capacity and overrun

*P0 · second pass, on M12a · stack (simulated provider, wallet and accounting tables) · from QD-1636, QD-1637, QD-1638, QD-1678*

**Who** — A treasury operator and a test network.

1. Use a test ledger for one operator top-up. Refuse stale input. Complete a permitted top-up with an empty ending deposit. No background spend or float is created. Keep the separate wallet stop.
2. Trigger a low-balance page on a manual provider. Record one credited payment and reconcile in dollars. A provider balance refusal yields capacity. A served direct overrun charges the network in full.

<a id="scope-12"></a>

##### SCOPE-12. Feature defaults grant no personal permission

*P0 · second pass, on M11 · stack (test network head and approval recorder) · from QD-1672, QD-1675, QD-1676*

**Who** — An admin creating a network and a member adding a new device.

1. Read the first head from both devices. Agent repos, compute policy, listeners and enclaves are on with no enable prompt.
2. Check that publication, always-ask actions and provider disclosures still wait for their own consent. Exercise the hold mechanism on a later test format.

<a id="scope-13"></a>

##### SCOPE-13. Registry changes preserve existing component codes

*P1 · second pass, on M11 · stack (two fixture registries and canary drivers) · from QD-1644, QD-1693*

**Who** — Two components adding typed support events.

1. Generate each component independently. Add an event to one block, increment that component’s version and verify the sum changes once. Keep all earlier assignments.
2. Reject a code outside the assigned block and a free-text field. Run both components’ synthetic canaries and verify no canary text reaches the ring or bundle.

<a id="scope-14"></a>

##### SCOPE-14. A support conversation works with human triage alone

*P0 · second pass, on M13a · stack (local feedback service and test policy) · from QD-1646, QD-1690, QD-1691, QD-1692*

**Who** — A member, an agent and a human support operator using test credentials.

1. With no host in the signed policy queue a message locally. Install a test policy, acknowledge the disclosure and approve the agent’s message with a previewed attachment. Only the selected test host receives it.
2. List, read, reply and change status with the expected sequence. Reject an old sequence and an unauthorized reader. The member sees the reply in the same thread without a triage model or public board.
3. Inspect the Team projection and rate-limit fixture. No body enters the projection. The address is confined to the salted counter, which expires at 24 hours.

<a id="scope-15"></a>

##### SCOPE-15. The web client uses one engine for local inference and classification

*P1 · second pass, on M13a · stack (local engine fixture and scripted browser) · from QD-1655, QD-1656, QD-1674, QD-1694*

**Who** — One member on the app and a test web client.

1. Drive the same eligible local task and classifier checks through the app and web surfaces. Verify the web client uses the adapter selected against the actual engine files.
2. Remove that adapter in the fixture. No fallback engine starts. Keep the attached-run controller tied to the corresponding screens.

#### Section 10 totals after entry 28

The fifteen SCOPE cases add ten P0 and five P1 tests in one area. Through entry 28, section 10 then has 591 tests in 48 areas, with 270 P0, 300 P1 and 21 P2. The six revisions to existing tests add no cases. The version 0 total stays at 211.

## 29. Running work in attached harnesses and managing integrations

**Status** — Second-pass draft. These are the remaining planning and implementation decisions from 30 November through 3 December 2026. Item 1 also records QD-1824 of 14 December, which reads Copilot CLI’s hooks. A decision to add a field, tool or adapter does not qualify it for release. No live conformance, policy signing, deployment or current declaration change follows from this entry.

**Summary.** A person can send a task to an eligible harness session on one of their devices. They see who will receive it, how it can be stopped and where a permission prompt will appear. The host’s own approval rules still apply. Calendar retries, program review and interrupted local operations retain their own checks.

### Source and precedence

Carry the existing CO-52 identifier and these words from [DESIGN-COMPUTE](DESIGN-COMPUTE.md) into the owner register at the fold. Q-HARN-14 through Q-HARN-21 are the owner’s choices. The design supplied Q-HARN-22 through Q-HARN-25. Later decisions on busy sessions, limited approvals, launch scope and the managed Google AI plan are identified below.

| Owner statement | Words and date | Where it applies |
|---|---|---|
| CO-52 | "When running the sidecar cli from within another harness, that harness should advertise the models is can run, so that those models show up in the available models list, and using those models can run remotely in the attached harness through message passing. In other words, some models are available in remote harnesses, which may be running sidecare as a subprocess. the model list needs to account for this. concretely if i run sidecar in my claude code, i should see the claude models in my list. same for codex, grok, antigravity, etc. From my harness if i say "run on opus 5.5 max, ... " it should know how to send that to the remote harness. Does that make sense?" (2026-12-01; sent twice, the first time without its second-to-last sentence). Then, asked its owner questions one at a time: Q-HARN-14 "Run the task there (Recommended)": "Claude Code on that device runs it as its own session: its own agent loop and tools on that device, under your login. Progress, approval prompts and the result come back to you, and you can steer, follow up or stop it. Works with what each harness already supports."; Q-HARN-15 "Only your own devices (Recommended)": "Your Claude, ChatGPT, Grok or Google plan is personal, so only devices that are yours see your harness's models, on any network you belong to. Other members run their own harnesses with their own plans."; Q-HARN-16 "Inside the attached session": "The task joins the open session that runs sidecar and shows in that terminal. Its models are offered only while that session is open."; Q-HARN-17 "Ship it, disclose it": "Ship for every harness. Each harness's disclosure says your own plan's terms apply and that following them is up to you."; Q-HARN-21 "Documented, preview included (Recommended)": "Use documented interfaces even when experimental or in preview (Codex's control channel, Claude Code's channels), each behind conformance tests that fall back to end-of-turn hooks when it breaks. Never use undocumented ones like the inbox socket."; Q-HARN-18 "Wait until idle (Recommended)": "The run queues and starts when the session finishes its current work. Your phone shows it waiting, naming the device and session, and you can withdraw it at any time."; Q-HARN-19 "Ask me where I am (Recommended)": "Where the harness can relay its permission prompts (Codex's control channel, Claude Code's channels), the prompt comes to the device you sent the run from. Where it can't, the run waits at the prompt on the laptop and your phone tells you it's waiting there."; Q-HARN-20 "Ask me which (Recommended)": "You get the matches listed by device and project and pick one. With a single match it just runs. You can always name one up front ('… on the desktop')."; Q-CPHASE-6 "First compute release (Recommended)": "`ur models`, the run tool and 'run on …' from any harness ship with M11, and the apps' picker lists harness models when the picker lands. It's free to URnetwork (your plan pays), so it shouldn't wait for M14." (2026-12-01) | §7.12; the questions named; §1, §2, §3, §6.3, §6.4, §7.5, §15, §16, §18, §19, §20.7, §24.8; Appendices A, B, C, D, E, F, H, I |

The owner’s standing acceptance of the recommended options applies to the following decisions. The owner was not asked individually.

- 2026-11-30 — QD-1500, QD-1512, QD-1514, QD-1525.
- 2026-12-01 — QD-1526, QD-1582, QD-1584, QD-1585, QD-1586.
- 2026-12-02 — QD-1588, QD-1589, QD-1590, QD-1592, QD-1593, QD-1594, QD-1596, QD-1599, QD-1600, QD-1601, QD-1602, QD-1603, QD-1604, QD-1605, QD-1606, QD-1607, QD-1608, QD-1609, QD-1611, QD-1612, QD-1613, QD-1614, QD-1617, QD-1627, QD-1687, QD-1695, QD-1698, QD-1699.
- 2026-12-03 — QD-1703, QD-1704, QD-1723, QD-1748.
- 2026-12-14 — QD-1824.

Fold after entries 1–28. Keep entry 26’s tag-owner and adapter rules, entry 27’s program, enrolment and listener rules, and entry 28’s changes to skills, mail access, personal connections and the release scope. Earlier proposals that those entries retired stay retired.

### Changes to the current text

#### Installation and conformance

1. **DESIGN §§16.6, 16.7, 16.18 and 22.5, D-MCP-9 and owner decision 819 (QD-1589, QD-1590, QD-1592, QD-1594).** Use the release’s `Ingest.InstallHarnesses` for the list offered by `ur install`. The planned initial list is `claude`, `codex` and `grok`. Require a pinned live conformance directory with a manifest marked `recorded: live` for each listed binary. A release adding another binary includes its passing record. Replaying a hand-written fixture cannot establish this.

    Develop the Antigravity, Gemini CLI and Copilot CLI adapters from documented names and hand-written fixtures marked `recorded: design`. Read only named fields. An unbound event leaves a gap and taints the run. An unknown answer conveys no approval. Version corrected schemas. Preserve entry 26 item 20’s more specific Gemini and Antigravity rules. Until §16.6 names an evidence event for each adapter, its outward calls await a device or presence decision, or the person’s terminal for a typed command. A hook alone supplies no such evidence. Reject `--project` for the three and name the user install form until §16.7 specifies their project files.

    On 14 December QD-1824 read Copilot CLI’s hooks the same way. Read only the camelCase fields its eight event names use, with `sessionId` for the session and `hookEventName` for the event. The adapter reads no transcript, so every Copilot run carries a `missed_event` gap for it. Any other field is a tainting `hook_failure` gap, and any tool name other than `mcp__<server>__<tool>` counts as a web tool and taints. Answer `{"permissionDecision":"ask"}` for an outward tool of ur’s and for a tool of ur’s the binary’s catalog does not name, and nothing for anything else. `permissionRequest` is read, never answered and never evidence. Write ur’s whole `~/.copilot/hooks/ur.json` at `version: 1`, sealed by its bytes, with one command entry per event and no timeout. These keys are the build’s reading, not read from Copilot’s published reference, so the adapter stays `recorded: design` and off the install list until a live run at a pinned release confirms or corrects them.

2. **DESIGN §16.5, DESIGN-COMPUTE §§7.5, 15.2, 20.9–20.10 and 28.4, C-29 (QD-1596, QD-1599, QD-1600).** Add `skill_read(name)` as a read in both the MCP and Harness catalogs. Assign the planned compute read to `harness-skill-read` and leave its catalog row pending until it exists. Keep `sidecar` first. For each area list its name and description and load its body through that read when needed. Apply this to `sidecar-support` as well. End §28.4’s description with “or when your person asks for support.” The resulting 294 characters fit the 300-character limit. Keep the plain-file update and uninstall rules of entry 28 item 7.

3. **DESIGN §16.7 and DESIGN-COMPUTE §§8.5 and 8.8 (QD-1525, QD-1601).** The Claude gateway install writes `CLAUDE_CODE_DISABLE_NONSTREAMING_FALLBACK` with string value `1` in the environment of `~/.claude/ur-settings.json` and in the `--default` merge. Include it in the expected configuration and seal. A streaming retry with the same body joins the original call by its exact SHA-256. Avoid a second, non-streaming call that could repeat tool execution and charges.

    `ur uninstall <binary> [--project]` removes the full selected install under entry 8’s preview and changed-file rules. `ur uninstall <binary> --gateway` removes only the gateway configuration, restores what the default replaced, updates the remaining seal and revokes the matching grant when the daemon answers. Keep the MCP entry, hooks and skills. Entry 28’s `mcp_mail` decision supersedes the mail question in the earlier gateway-only answer.

4. **DESIGN §§4.10, 12.4, 12.7, 13.4, 18.9, 18.15 and 19.5 W10, owner decision 820 (QD-1588, QD-1593).** The web app’s server block in mmm owns the apex redirect. Every path and method on `ur.network` receives 301 to `https://ur.io/app`. Leave `www.ur.network` and `www.bringyour.com` unchanged. Keep the page, release tree, release key, hosts list, install script, SMTP proof keys and their web tests together in the UI owner’s move. Coordinate the build paths in the same release window. Warp’s changes concern the labels and service text. This resolves ownership of the paths without changing the signed-out destination in DESIGN-UI.

#### Attached sessions

5. **DESIGN §§2.9, 5.8, 16.5–16.7 and DESIGN-COMPUTE §§2.4, 6.4, 7.12 and 15.1–15.2, IC-25 (QD-1607, QD-1608, QD-1612).** Bind the MCP relay to the session reported by its hooks. Install `ur mcp --harness <binary> --agent <name>`. Default the name to the binary, then use the registered card name including any device suffix. Treat MCP `clientInfo` as a cross-check only. A missing or mismatched harness word leaves ordinary MCP service available but supplies no offer. Reinstall older entries before they can offer a model.

    Resolve the session’s network from its directory’s `.ur`, otherwise from the sole hosted network. With several hosted networks and no selection, offer nothing and explain why in `ur status`. List offers and use threads only on the chosen network. A shared label can share one card and inbox. Identify the exact session by the offer `<sidecar id>/<session id>`. Offer only models and efforts the session can run, by switching or through a subagent. Only the device’s daemon writes its vault file `offers/<sidecar_id>.json`. Reject writes and deletes there through the Harness and MCP. Keep ordinary vault read rules.

    Parse `ur models` by the first word. The listing form uses `--harness` as a flag. The `set` form takes a value for that option. `pull`, `remove` and `settings` have their own forms. Retain the four M11 harnesses and the gateway exclusion from entry 28 item 8. A managed Antigravity session under entry 18 is a separate path.

6. **DESIGN §§16.5–16.8, DESIGN-COMPUTE §§7.12, 11.4, 11.10, 16.3, 25.10 and 27.7, C-29 (QD-1602, QD-1605, QD-1606).** Both Harness profiles and MCP offer `harness_models` and `harness_run_wait` as reads, `harness_run`, `harness_run_steer` and `harness_run_stop` as writes. Treat a returned result as untrusted. These tools send a task to the person’s own eligible session. They do not expose a general inference endpoint. The session’s daemon accepts a request only from the same member’s untagged consented devices or agents’ enclave. A session in the enclave container neither offers models nor accepts a run. The enclave may ask through its Harness or container socket as a tainted sender.

    A tainted run’s request and steer are outward kind 24 under rule 17. Count MCP requests and steers as tainted for this purpose. For `harness_run`, `harness_run_steer`, `ur run` and `ur run steer`, show the harness, device, session label, target agent, model `harness/<binary>/<model>`, effort, mode and whole task. Apply the offer’s label bound and its own word for effort. Mode 1 requests, 2 steers and 3 follows up. Preserve the review content from QD-1602. Entry 28’s QD-1675 replaces the separate `SendFields` proposal with the generic device action for this use. A `limited_use` run receives `service_model` before any push. If it reads a restricted result after sending, it can no longer steer or follow up.

7. **DESIGN-COMPUTE §§7.12 and 20.7, CF-23 (QD-1611).** A run uses its thread’s 32-hex id. A prompt uses its message’s 32-hex id. Put the operation in the `run` object. Reject a missing or unknown `op`, a required member that is absent, or a member belonging to another operation. Keep subject, body and message-level refs empty. Bound the text by settings. Entry 1 limits the Markdown task to 32 KiB. Use these members with the later additions from entry 1 items 52–54.

    | Operation | Members and meaning |
    |---|---|
    | `request` | `model`, `effort`, `task`, `offer`, optional `refs` inside the request, and entry 1’s optional `when_busy`, `dir` and `read_only`. |
    | `queued` | `device`, `label`, `place`. Show why the run queued under entry 1. |
    | `started` | `path`. Show why that delivery was chosen under entry 1. |
    | `progress` | `state` (working or waiting), optional `tool`, `text` and `notice` (cannot stop, after the turn, starts after the next turn). Keep tool output out of progress. |
    | `prompt` | `tool`, `text` and `at` (relay or session). |
    | `answer` | `prompt` and `decision` (allow or deny) for that one prompt. |
    | `steer` | `mode` (steer or follow_up) and `text`. |
    | `stop` | No other member. Withdraw before start or stop where the harness supports it. |
    | `result` | `text`, `stop_reason` and optional `limit`. Close the thread. |
    | `refused` | `code` and `reason`. |

    Keep the sender’s choice of Auto, New session or Queue under CO-68, with Auto the default. Keep entry 28’s state changes and five-minute reminder schedule. The earlier progress budget in QD-1610 no longer governs. Leave room for the result.

8. **DESIGN §16.7 and DESIGN-COMPUTE §§7.12 and 18, Appendix E (QD-1603, QD-1609, QD-1613, QD-1614).** Separate installation conformance from permission to use a delivery path. Embed `harness_attached_paths.json` and sign it with the release as for `infer_manifest.json`. For each binary, pinned version and path list its state and supporting conformance row. Cross-check the version the hooks report. An unlisted version may use only stable paths and the end-of-turn fallback, each still subject to entry 28’s conformance gate. Keep preview, experimental and unconfirmed paths off until a live pass for the exact version. Refuse an enabled path without its passing evidence. Restrict adapters to documented interfaces.

    Offer the embedded Claude Code plugin in `ur install claude`. Write it only with `--plugin` after showing the diff. Install the manifest, channel-capable MCP entry, mod and monitor from `plugin/claude/` in the documented plugin directory. Bind those plugin files to the configuration hash. A changed plugin taints the run. On uninstall, remove the plugin under entry 8’s rules and name the changed files. The plain integration skills in item 2 have a different rule. Marketplace publication and allowlisting remain the owner’s acts.

    `ur hook <binary> --wait [--session <id>] [--follow]` waits on the daemon for a queued run, bounded by settings and ending with the session. A monitor gets lines, a shell gets an exit and a pull gets hook text. For the attached Antigravity App use `ur hook agy --sidecar` with `agentapi send-message` and the conversation id as its only outgoing command. Keep entry 18’s managed plan path separate.

9. **DESIGN §§16.6, 16.7 and 18.5, DESIGN-COMPUTE §§7.12, 15.3 and 24.8, RECORD §§4.3, 6.3 and 6.4 (QD-1604, QD-1609, QD-1611).** At start record a stage-2 context entry in the session. Include at most one `AttachedRun`. The proposed fields are `thread_id` (1, 16 bytes), the asking device’s `sidecar_id` (2), the asker’s `member_id` (3), `agent` (4, name or empty for the person) and `tainted` (5). Record no task text in this object. Keep it in the vault and clear it from the Team projection. Preserve entry 6’s ingest redaction. The proposed `ContextBody.run` at 18 is ahead of the pinned declaration.

    Only the person can answer a relayed prompt. Use `PromptRelayTimeout` with a 70-second default, below the 75-second limit in CA-135. Keep the answer out of the evidence store. An outward tool still needs its own approval. Preserve entry 3’s narrow Finish all authorization for the exact previewed commands, repository and run. Keep unknown prompts out of that exception.

    When the corresponding screens are ready, `HarnessRuns()` supplies offers, start, list, steer, stop, answer and a listener for T4 and T19–T22. Multiple matches require a choice. Show where a prompt waits and preserve the full harness disclosure. A planned screen or controller cannot qualify an adapter.

#### Programs, connections and local state

10. **DESIGN-COMPUTE §§6.4, 7.5, 16.4, 24.4, 29.6–29.7 and D-PROG-2, -3, -5 (QD-1512).** For a goal export, the editor uses the person’s default model through the ordinary router. Apply any required disclosure for a `none` model in the attached run. Use fixed instructions in the binary and the local profile with no general tool. Only this editor has the following tools.

    | Tool | Authority |
    |---|---|
    | `program_manifest` | Read the manifest. |
    | `program_history` | Read history only with permission. Preserve the source nodes’ taint. Omit the tool if history was withheld. |
    | `program_propose` | Return a candidate derived program locally for §29.4 validation with citations to the session nodes used. |

    Nothing is saved, exported or shared by the editor. The person edits, accepts or discards the proposal on the preview. Reject malformed proposals back to the editor up to `ProgramSettings.EditorProposalMaxCount` (default three), then fail the export. A tainted editor run produces an untrusted derived program.

11. **DESIGN-COMPUTE §§29.4, 29.10 and 29.11, D-PROG-1, -7 and -8 (QD-1514).** The standing approval covers SHA-256 of the RFC 8785 canonical JSON for format 1. Include `format`, `kind`, `entry`, `inputs`, `agents` and `edges`. Preserve each input’s name, kind and prompt. Order agents by name and include their name, model, profile, tools, budget, instructions and role. Order edges by source, destination and kind using `from`, `to` and `kind`.

    Changing behavior requires a fresh approval. A program’s display name, description, favorite, trust, source, parent and seen counts stay outside this hash. Keep the host derivation in entry 27 item 16. A share id uses 16 random bytes in the same lowercase unpadded RFC 4648 base32 encoding, giving 26 characters. This id and the manifest hash serve different purposes.

12. **DESIGN-COMPUTE §§23.4, 23.8 and 23.9, D-MAILCAL-9 to -11 and DESIGN AU4 (QD-1500, QD-1617).** For every calendar add, including an outward write, use the call’s existing action id and the event’s original index to derive the UID. Keep the index when the person deselects another event. The UID is 32 hex digits from SHA-256 followed by `@ur.io`. A retry within the same use targets the same resource. Preserve CalDAV’s create-only condition, Google’s client-chosen id and Graph’s transaction id from those digits. A new tool call gets new ids. Before writing, check for the same title and start and answer `exists` on a match. For effect lookup read the UIDs on the stored calendar action, never infer them from an effect key.

    Unless `sign_in_mail` is `allow`, a withheld sign-in hit under entry 28’s mail permissions has the snippet `a sign-in code from <domain> (withheld)`. Keep the subject and other fields with any repeated code or secret link masked. Apply to Harness and MCP hits, including served results as the asking device shapes them. The separate rules for an unavailable local message, protected search indexing and disabled MCP mail still apply.

13. **DESIGN-COMPUTE §§25.4–25.5, D-CONN-2 and DESIGN §§7.4, 7.7, 18.4 and 20.8 (QD-1584, QD-1699).** For a person’s own issuer, `ur connect --issuer` requires an OpenID provider supplying an ID token. Refuse an RFC 8414-only issuer at discovery and explain the OpenID requirement before opening the browser. Keep entry 28’s member-wide connection scope and removal policy.

    Narrow entry 27 item 5’s session exemption. At a top-level mint reject a no-egress declaration without `strict_exp`. This keeps each eligible lifetime no-egress client subject to the `sidecar_clients` limit. No other mint acquires a new exemption.

14. **DESIGN §§17.6–17.8 and DESIGN-COMPUTE §§16.2, 26.6–26.7, D-BRIDGE-21 and D-LSTN-5, -12 (QD-1582, QD-1585, QD-1586, QD-1695).** Allow port restrictions on an `AclResourceListener` destination. Carry them through validation and compilation to `AclLocalPolicy` and `ListenerReach`. On a device, swap in a narrowed listed set and advance its generation before closing the removed ports’ listener flows. Leave unrelated flows and published rules alone.

    Refuse an edit that grows discovery hides past `HideCount` or grows the listener labels or hides past `LabelMaxCount`, comparing the two sets separately. Allow the edit to return an error from `commitState`. A refused edit changes neither the sealed set nor the listener hook. An already-held hide, a whole-device hide, an unhide and clearing a label remain possible at the limit. Preserve entry 27’s confirmation requirement. For networks without a document use entry 26 item 9’s resolved tag ownership.

15. **DESIGN-COMPUTE §§6 and 7.4 (QD-1687, QD-1748).** A running model pull keeps an automatically started daemon busy. On shutdown `InferPulls.Close` cancels the derived context and waits for all pulls before the daemon releases the instance lock. In manual compaction, stop the backward read at `cut == len(nodes)`. An idle run or one ending with a tool result must not index past the last node.

#### Provider policy and page builds

16. **DESIGN-COMPUTE §§4.6, 5.4, 11.3, 11.7, 11.8 and 14.3, DESIGN §17.9 (QD-1698, QD-1703, QD-1704).** For enclave egress use the following precedence. Check the sidecar’s own row first, then the network’s `tag:enclave` row, then the sponsor’s `tag:enclave-<id>` row. The sponsor’s choice applies only if the network has no row there.

    Under the Cathedral disclosure in entries 26 and 28, take the dedicated host, `amd_chip_id` and room image version and digest from the broker’s newest verified policy. The v1 policy builder and `ComputePolicy` need a signed `enclaves` line. Every device must parse that line, with provider contents decoded strictly by the enclave component. The policy authors must publish the pins before the first room. Refuse creation without matching pins. Adapter settings confer no authority. Host pins do not supply a room attestation.

    Limit the room’s launch environment to the per-VM token, enclave id and broker URL. Return bootstrap B on the broker’s reply to the first empty evidence post. Check the enclave id and broker URL against the launch environment before continuing. Reject either mismatch. Keep bootstrap bytes out of the launch environment visible to the provider. Reconcile the `compute-5` disclosure with the actual launch path at the fold.

17. **DESIGN-COMPUTE §§5.3, 6.5–6.6 and 11, DESIGN §§4.7 and 18.10, C-28 (QD-1526, QD-1627, QD-1723).** For an AMD VLEK report, carry the extended certificate table as the host supplied it alongside the report, including attach and setup server reports. Pass it to the verifier in `AttestEvidence.CertificateTable`. Leave the table empty for Intel TDX and a VCEK report. Require the needed table for VLEK. Keep the held proof and setup forms in entry 28 item 5 out of this change.

    For JavaScript verification use a local `github.com/google/logger` compatibility module at `third_party/logger`. Supply the API used by the two libraries and write nowhere, even on initialization. The modules already replacing the guest verifier libraries must also select this module. Preserve the upstream verifier sources and document the replacement in dependencies and NOTICE. Retire the JS-only verifier stub with that change. This is a requirement ahead of the pinned source.

    For the ur.io page Worker keep owner decision 794’s stripped-size measurement plus 10% margin. QD-1723 calls for a new measurement with the additional parts and again at M13a entry. Record the reason and measured bytes each time. The approximate 110.9 MB in the answer does not establish a replacement threshold or a passing measurement.

### What the pinned sources establish

Sidecar `c082179a0399` declares `CanonicalAction.calendar_events` at 53, `EnclaveEvidenceAnswer.certificate_table` at 6 and `EnclaveVmEvidencePoll.bootstrap` at 3. The calendar UID and manifest hash helpers are present. The `ContextBody` declaration ends at `prompts` (17). The proposed attached-run context, rule 17, delivery manifest, installer conformance list, signed `enclaves` line and new tools still need their own source and qualification checks. The checked-in harness manifests describe synthetic sessions. None establishes a live pass. The page size setting still reads 100,347,536 bytes. Reconcile it with a separately recorded measurement before changing it.

On 15 December the source checks above passed again on Sidecar `a358d0628f7f`, except item 1’s: its code has reached Sidecar since, with the split history received that day. `Ingest.InstallHarnesses` holds the release’s list, by default `claude`, `codex` and `grok`, and `ur install` refuses any other registered harness as not in this release (60b415eec). Gemini CLI, Antigravity and Copilot CLI are registered with their hook readers and installs but kept off that list, each with a hand-written manifest marked `recorded: design` (60b415eec, 91458b354 and 3a7f5d626, the last to QD-1824). No checked-in manifest is marked `recorded: live`, so the live conformance item 1 requires of `claude`, `codex` and `grok` is still pending. This entry records no decision as complete.

### Tests

Add the cases below after SCOPE. Use local fixtures and synthetic data. A synthetic conformance fixture establishes only the behavior of the checker. It cannot qualify an actual harness. Keep all current release gates and earlier entries’ independent test cases.

<a id="attach-1"></a>

##### ATTACH-1. Installation and delivery require separate evidence

*P0 · second pass, on M3 · stack (synthetic manifests and adapter fixtures) · from QD-1589, QD-1590, QD-1592, QD-1594, QD-1609, QD-1613*

**Who** — A release reviewer and three unqualified test adapters.

1. Present a design fixture or a missing session directory for a listed binary. The checker refuses the list. An event that cannot bind taints the run and an unknown answer supplies no evidence.
2. Try the unsupported project forms. Each refusal names the user form without writing files. For an unlisted version show only qualified stable delivery and the turn fallback. A preview without version-specific evidence stays off.
3. Even with an install fixture present, exercise an outward action with no named evidence event. It waits for an independent decision.

<a id="attach-2"></a>

##### ATTACH-2. A support skill loads only for the task

*P1 · second pass, on M11 · stack (test catalog and Harness prompt recorder) · from QD-1596, QD-1599, QD-1600*

**Who** — A person with the support skill enabled and an unrelated task.

1. Inspect the initial prompt. The core comes first. The support name and short description appear without its body. Verify the final clause and description length.
2. Request the body by name through each read tool. Both supply the same skill. No support message or attachment leaves the fixture.

<a id="attach-3"></a>

##### ATTACH-3. A gateway retry and uninstall preserve the original session

*P0 · second pass, on M13b · stack (fake streaming endpoint and temporary install) · from QD-1525, QD-1601*

**Who** — A user comparing an explicit gateway profile and a default install.

1. Inspect both configurations and their seals. Interrupt the synthetic stream and resend the identical bytes. Count one call, one tool effect and no separate non-streaming fallback.
2. Remove only the gateway. Check the default is restored and the integration still works without a new mail question. Remove the full install separately and preserve a changed skill.

<a id="attach-4"></a>

##### ATTACH-4. The apex redirect and release paths move together

*P1 · second pass, on M3 · stack (local HTTP routing and release tree) · from QD-1588, QD-1593*

**Who** — A web maintainer with two local site configurations.

1. Replay several methods and paths against the apex route. Each redirects to the exact app URL. The two existing www hosts keep their old responses.
2. Resolve the install script, release tree and verification files from the new app paths. Introduce an old path in one build fixture and detect the mismatch.

<a id="attach-5"></a>

##### ATTACH-5. An offer identifies a session on the correct network

*P0 · second pass, on M11 · stack (two networks and an MCP relay) · from QD-1607, QD-1608, QD-1612*

**Who** — Two devices of one member, a peer and two same-label sessions.

1. Exercise the default agent label and a device suffix. Bind both same-label sessions to their registered card and choose the intended offer. A forged client name cannot change the hook binding.
2. With two hosted networks and no selection, check the empty list and status reason. Add the local network selection. Check that listings and outgoing threads stay on that network. Parse both forms of the harness option.
3. Attempt to write or delete the offers file through each tool surface. Only the daemon’s own write succeeds.

<a id="attach-6"></a>

##### ATTACH-6. Tainted and restricted senders cannot silently start work

*P0 · second pass, on M11 · stack (fake attached sessions and an enclave socket) · from QD-1602, QD-1605, QD-1606*

**Who** — A member, a different member and an agents’ enclave.

1. Check the five tools in both profiles and MCP. Refuse a cross-member request. A container session offers nothing and accepts no run. An enclave’s outgoing request requires tainted-action review.
2. Inspect the whole task, agent, mode, harness, session, device, offered model and effort on a tainted review. A restricted request returns the refusal before a push.
3. After a permitted request read a restricted result and try to steer or follow up. Neither sends a message. A wait result stays untrusted.

<a id="attach-7"></a>

##### ATTACH-7. A run thread accepts only the operation being sent

*P0 · second pass, on M11 · stack (local thread recorder) · from QD-1611, CO-68*

**Who** — A sender and a busy receiving session.

1. Exercise the three busy choices. Verify the queue reason and place or the selected delivery path. Withdraw one queued job and steer another after it starts.
2. Check each operation’s required and optional members. Refuse an unknown operation, a prompt field on a stop and refs outside the request. Verify the run and prompt use the thread and message ids.
3. Show progress without tool output. Exercise a stopped run and a plan limit. The final message fits and closes the thread.

<a id="attach-8"></a>

##### ATTACH-8. A relayed answer stays with its prompt

*P0 · second pass, on M11 · stack (two scripted devices and a clock) · from QD-1609, QD-1611, QD-1614*

**Who** — A person sending a task to a session with two permission prompts.

1. Answer one prompt from the sending device. Check that the other prompt and an independent outward call still wait. Inspect the evidence store for unintended approval credit.
2. Advance to the relay timeout. Keep the unresolved action closed. Exercise the monitor, shell and pull forms and end the session. Every wait terminates.
3. Use the attached App fixture. It receives only the documented send command for the selected conversation. The managed plan fixture is not called.

<a id="attach-9"></a>

##### ATTACH-9. A plugin install and run context disclose only their intended data

*P1 · second pass, on M11 · stack (temporary plugin tree and two ledgers) · from QD-1603, QD-1604*

**Who** — A member on two devices and an admin viewing the Team projection.

1. Decline the optional plugin. No files appear. Review and accept it separately. A changed plugin file taints a later run and is named at uninstall.
2. Start a permitted attached run. Inspect the stage-2 entry for one thread, asking device, member, optional agent name and taint. The object contains no task text and is absent from the Team projection.

<a id="attach-10"></a>

##### ATTACH-10. A goal export ends at a reviewed proposal

*P0 · second pass, on M13a · stack (scripted editor and local program vault) · from QD-1512*

**Who** — A person selecting an export goal with history initially withheld.

1. Verify the default model and applicable disclosure. Only the manifest and proposal tools appear. No proposal can save, export or share a program.
2. Allow history and provide tainted nodes. Verify source citations and untrusted status on the derived candidate. Discard it. No file remains.
3. Return malformed proposals up to the configured limit. Export stops without changing the original program.

<a id="attach-11"></a>

##### ATTACH-11. Only changes to program behavior invalidate a schedule hash

*P1 · second pass, on M13a · stack (canonical JSON fixtures) · from QD-1514*

**Who** — A member editing a reviewed program.

1. Reorder agents and edges and change only display and review metadata. Check the manifest hash stays fixed.
2. Change an input, role, instruction, model, budget, tool or edge independently. Check the hash changes each time. Verify the share id’s length and alphabet separately.

<a id="attach-12"></a>

##### ATTACH-12. Calendar retries retain the original event identity

*P0 · second pass, on M13a · stack (fake calendar services and mail search) · from QD-1500, QD-1617*

**Who** — A person selecting two events from a larger list and a synthetic sign-in message.

1. Deselect an earlier event. Interrupt a write after acceptance and retry the same use. Verify unchanged provider-specific ids and a single event per selection. Resolve the effect from the stored UIDs.
2. Submit a new call for the same title and start. Observe the duplicate response before writing. Search the mailbox through local and served queries. Check snippet withholding and repeated-secret masking in every field.

<a id="attach-13"></a>

##### ATTACH-13. Unsupported issuers and invalid client declarations fail early

*P0 · second pass, on M13b · stack (local issuer, mint and quota fixtures) · from QD-1584, QD-1699*

**Who** — A member configuring a custom issuer and a test network enrolling a client.

1. Return OAuth metadata alone. Verify the OpenID error precedes the browser. Repeat with a supported test issuer.
2. Request top-level no-egress without strict expiry. Check refusal. Repeat with strict expiry and verify that the enrolled sidecar still consumes its own client allowance.

<a id="attach-14"></a>

##### ATTACH-14. Narrowing listeners closes only affected flows

*P0 · second pass, on M13a · stack (test bridge and a controlled store) · from QD-1582, QD-1585, QD-1586, QD-1695*

**Who** — Two devices, a port-restricted listener rule and two existing flows.

1. Follow ports through validation, compilation and reach. Remove one listed port. Observe the set swap, generation advance and close in order. The other flow stays open and there is no rule republication.
2. Fill discovery hides and the separate label and hide lists. Refuse a growing edit with no write. Repeat an existing hide, hide the device, confirm unhide and clear a label at the limit.

<a id="attach-15"></a>

##### ATTACH-15. Model pulls and manual compaction end cleanly

*P1 · second pass, on M11 · stack (controlled local daemon and session fixtures) · from QD-1687, QD-1748*

**Who** — A person downloading a test model and two idle sessions.

1. Keep a pull running through the daemon’s idle deadline. Request shutdown. Verify cancellation and completion before the instance lock is released.
2. Compact an idle session, then one ending in a tool result with no node beyond the cut. Preserve the tool exchange and avoid an out-of-range read.

<a id="attach-16"></a>

##### ATTACH-16. A room takes its launch data and egress from the approved sources

*P0 · second pass, on M14 · stack (test policy, broker and guest) · from QD-1698, QD-1703, QD-1704*

**Who** — A sponsor and a network admin using a synthetic room.

1. Vary the dedicated host, chip and image pins in the newest test policy. Reject missing or inconsistent pins even where adapter settings would permit them.
2. Inspect the launch environment for the three permitted fields only. Obtain the bootstrap from the reply to the first empty post. Reject either id or URL mismatch. Keep the disclosure about rooms sharing a VM on the dedicated host.
3. Set conflicting sidecar, network and sponsor rows. Remove the first two in order and verify the selected egress at each step.

<a id="attach-17"></a>

##### ATTACH-17. Verifier inputs and Worker size checks remain independent

*P1 · second pass, on M14 · stack (synthetic reports and local build metadata) · from QD-1526, QD-1627, QD-1723*

**Who** — A verifier maintainer with test report fixtures and a recorded page size.

1. Pass through the VLEK certificate table exactly. Refuse a required table that is missing. Verify the empty table on the TDX and VCEK fixtures.
2. Check the JavaScript verifier dependency selection and the absence of logger output. A verifier that cannot check a report must refuse it.
3. Use a synthetic stripped size to check the 10% margin. A new baseline needs its own measured bytes and recorded reason. An approximate value cannot qualify it.

#### Section 10 totals after entry 29

The seventeen ATTACH cases add eleven P0 and six P1 tests in one area. Through entry 29, section 10 then has 608 tests in 49 areas, with 281 P0, 306 P1 and 21 P2. The version 0 total stays at 211.

## 30. Launch disclosures, team accounts and Android mail

**Status** — Second-pass draft. The dates below are the decisions’ dates. Item 9 also records QD-1828 and QD-1829 of 14 December, which settle which apps and browsers an Android fill answers. The cases specify behavior to check. They establish no release, policy signature, migration, new declaration or change to the current screens.

**Summary.** People should know what a service sees, when an approval sends a message and which account a Team action affects. The launch material needs to distinguish a local model from an online service. Android needs to show what is still waiting, even when another device has the next decision.

### Sources and precedence

- In the launch plan on 27 November 2026 the owner answered Q-OB-23 “Disclose; retire it at Bot launch”. On 30 November the answer to QD-1498 was “Split by repo again (Recommended)”. Only the disclosure and product boundary belong here.
- For QD-1628 on 2 December the owner chose “option 1”. Keep DESIGN §4.7’s “shared modules match connect, sdk and server” and entry 27 item 4. The integration instruction to take server main’s dependency versions once merged adds no product setting or new pin.
- **CO-145, QD-1697, 2 December 2026.** The owner’s words for DESIGN-COMPUTE §19, CA-181, were “i think we should just lock in version 1 with what we have, and defer these until a future version”. Item 1 records which work this meant. Keep subsequent express decisions about the current build.
- On QD-1722 the owner confirmed option 1 on 8 December. The option starts “Give a person left with no network a new, empty personal network, and make deletion work by role.” The account stranded without a network in the question’s opening example describes the problem. The confirmed option and its full resolution govern.
- For Q-UI-49 the owner said “Keep it generic”, then “Yes keep it generic because we want to move to our own private open models soon.” For Q-OB-21 the owner said “Yes to both (Recommended)” and “I want to be clear that a human drives and reviews the support loop every day, and that a human is cc'd on every support inbox message.” Keep the whole disclosure and the signed version change in entry 26 item 11.

The following recommendations carry the owner’s standing acceptance. They were not individual replies.

- 2026-11-30 — QD-1493, QD-1494, QD-1495, QD-1496, QD-1497.
- 2026-12-02 — QD-1686, QD-1696, QD-1700, QD-1701, QD-1702.
- 2026-12-03 — QD-1705, QD-1707, QD-1710, QD-1716, QD-1718, QD-1720, QD-1721, QD-1725, QD-1745, QD-1746, QD-1749, QD-1750.
- 2026-12-14 — QD-1828, QD-1829.

### Changes to the current text

#### Launch scope and disclosures

1. **DESIGN-COMPUTE §§6.5, 15, 19 and Appendix H, CO-48, CO-52, CA-181 (QD-1697).** In entry 28 item 13 qualify “Keep CO-48’s ur.io parity for v1”. Retain the page’s role as a full member device and the parity goal. Defer the local browser engine and its classifier. In entry 28 item 8 and entry 29 items 5 and 9, the remaining two harnesses and the attached-session SDK screens come after v1. Availability of an engine, a screen or a provider alone cannot move any of the twelve held tracks into v1.

    | Work as held on 2 December | Tracks |
    |---|---|
    | Browser engine and classifier | `infer-m13-01`, `safe-m13-16` |
    | Attached-session SDK and web screens | `harn-m11-21`, `harn-m13-05` |
    | Later harnesses and SSH additions | `harn-m11-22`, `ssh-m14-06` |
    | Provider canary and provider-dependent enclave, inference and attestation work | `prov-m12-04`, the held part of `enc-m14-18`, `enc-m15-01`, `infer-m15-02`, `attest-m15-02`, `ctest-m15-01` |

    Apply entry 10’s later, specific decision for TEE inference before the merge, including its provider and verification gates. That exception leaves the other GPU enclave work deferred. Keep entry 21’s holder rules, entry 28’s support conversation and all other express pre-merge decisions in HANDOFF §11. SCOPE-15 remains a second-pass test of the later adapter. Do not turn these proposed tests into version 0 gates.

    QD-1784 of 8 December and QD-1824 of 14 December read Gemini CLI’s and Copilot CLI’s hooks, and each keeps its adapter off the install list until a live run at a pinned release confirms the reading (entry 26 item 20, entry 29 item 1). Those readings stand. Such a run meets only that condition: under CO-145 both harnesses still come after v1.

2. **DESIGN-COMPUTE §§20.4 and 22, R-FETCH-3, launch plan §7, Q-OB-22 and Q-OB-23 (QD-1496, QD-1497, QD-1498).** Beside “urnetwork/skill: the published copy” identify the earlier MCP `fetch` service separately. The published skill, `server.json`, plugin manifests and ur.io’s `agents.md` explain that it runs on URnetwork’s server, which reads the page and its cookies, and that it goes away at Bot launch. At that launch retire `fetch` and its `mcp:fetch` scope, remove the tool from the skill and registries, and keep `providerLocations`. The device’s `web_fetch` follows §22. Never extend its privacy claim to the server tool.

    In place of “100% open source and transparent”, the reviewed source line for `open_source_transparent` is “App and server source on GitHub”. Keep the key, description and platforms. Match the line in all 28 locales, using the site’s six reviewed translations where available. A public repository does not prove what runs. The skill checkout, publication, site text and generated app strings stay with their owners.

3. **DESIGN-COMPUTE §§2.4, 6.5 and 9, IC-5 and R-BAL-5, outbound plan §§3–4 (QD-1493, QD-1494, QD-1710).** Replace “a first local-model run in Bot” as a measure by campaign arm. For Bot report reactivation at 7 and 90 days and whether the release has reached the reader’s platform. Label local-model figures as aggregate only. Never join a local run or model download to a reader or campaign arm.

    For Team and Burner distinguish `teams_21d`, `burner_address_14d`, `cli_two_devices_21d` and `teammates_invited_21d`. If a source table is absent, omit that measure and say so. An unavailable measure cannot count as zero. Keep the relaunch’s consent, suppression, holdout and timing checks. Require a recorded last connection at least 31 days old. Later waves fill as the record ages. Keep the legacy backlog off.

4. **Outbound plan §§5 and 9, Q-OB-21, DESIGN-COMPUTE §28.13 (QD-1495, QD-1498).** Asking for a call is a separate choice after answering. The invitation says “I'll write from support@ur.io within two working days. A person is copied on every message to our support inbox, and an AI agent helps sort and answer mail. The call is just us.” Save the yes only on that press, with the network and the answer, retained like the answer. Use the address only to arrange the call.

    The campaign sender routes one transactional message to the support inbox, with the reader’s address as Reply-To. The body says only that the reader asked for a call about Team and which answer they tapped. A repeat press in the same campaign produces no second message. Keep the scheduling message separate from the conversation. Supply the campaign strings in all 28 locales without an English fallback. Only the owner enables the campaign.

5. **DESIGN §§2.8 and 19.8, D-OPS-8, I-13 and DESIGN-COMPUTE §§5.7 and 14.6, compute-5, IC-13 (QD-1686).** Distinguish what a tunnel relays from what metrics retain. Use the allowlist entry’s `kind`, either `evidence` or `setup`, for the opened count, bytes and duration. Keep direction on bytes. Leave the host, destination address and session contents out of metrics. No provider name substitutes for a host. This changes no rule about when setup is available.

6. **DESIGN §2.8, DESIGN-COMPUTE §§9.5, 9.9, 9.12–9.13, 14.5–14.6 and entry 27 item 6 (QD-1700).** Replace the instruction to remove all seven compute records in the network deletion transaction. Keep its hold and rollback rules. An open account still blocks deletion. After closure, remove the terms, auto-renewal, abuse hold and direct mismatch records as there specified. Retain only the other three of those seven for the later sweep.

    Until then the closed account refuses late credits and can book late settlements. Keep its lifetime totals and pruned sums to reconcile the books. When the last daily row is pruned and no operation is open, remove `compute_account`, `compute_charge_total` and `compute_charge_pruned` together in that prune transaction. Skip a network on hold. The ordinary bound is the 400-day window plus one day.

    When the declaring work is verified, replace “deleted with the network” for those totals in compute-3 with the retention decision “for the network's life, and a deleted network's closed account with its lifetime totals and pruned sums until its last day row goes”. Apply the open-operation and hold conditions above. Preserve compute-1’s separate charge and daily limits and entry 16 item 32’s overrun disclosure. The pinned deletion inventory still calls the three records owed. No present metadata row changes here.

#### Personal accounts and Android

7. **DESIGN §§7.5 and 7.8, “Networks”, “Members”, “The last Owner” and “Notices”, D-TEAM-2, DESIGN-UI A1, A3 and A4 (QD-1716, QD-1722).** Creating a Team converts the person’s network in place, as in owner decisions 911, 920 and 934. Each member retains authority over their own account, including the first Owner. `RolePermissionAccount` applies only to the caller’s own user. The synthetic owner of record has no sign-in. A password reset retires the resetting person’s sessions and credentials in every network. Send the notice of a sign-in change to that person’s own addresses. Keep role-based Team notices separate.

    | Choice or event | What happens |
    |---|---|
    | Remove a member who owns no other network and belongs to no other Team | In that removal transaction give the person a new, empty personal network. Every later sign-in can land there. Do this also after SCIM or config removal. Keep the old Team’s data and authority out of the new network. |
    | Remove a member who still has a network | Keep that network. Create no extra one. |
    | Delete my account | A member can do this from a Team credential. Remove their memberships, sign-ins and user row. Keep the Team. Refuse before changing anything if the member is the last Owner of any Team. Identify it and explain the handover or Team deletion choices. |
    | Delete the Team | Require the Owner role. The personal-network deletion check remains the personal network’s `admin_user_id`. Apply the retention rules in item 6. |

    A3 should make the account and the Team distinct targets. Preserve entry 26’s separate account sign-out and device sign-out actions. No sign-out deletes an account.

8. **DESIGN §§5.9, 7.4, 18.4, 18.6, 18.17 and 19.11, DP1, DESIGN-UI Tabs, A1 and A2, Q-UI-16 to Q-UI-18 (QD-1707, QD-1720).** With Android’s `SidecarAppGate` closed by default, keep the existing four-tab app and Feedback as Support. Create no app Sidecar. Only debug builds show the Developer switch. In any build the SDK’s network availability answer can open the gate when AN-2 is present. Preserve all server and preview-network checks.

    An open gate shows Connect, Burner, Bot, Support and Account with titles. Keep the Leaderboard under Account and the survey under Settings. Until the service is ready, say what is coming or unavailable. The app switch governs the screens and entry into setup. It never enables forwarding.

    After AN-34 and before enabling forwarding, supply the key store and directory on devices under either gate state. Before setup the SDK creates no key and writes no file. Only `EnableBridge` controls forwarding. Preserve the interim behavior with forwarding disabled until its prerequisites are met.

9. **DESIGN §§15.8, 18.4 and 18.15, owner decision 197, DESIGN-UI B8, Q-UI-10 and Q-UI-82 (QD-1705).** Include Android fill in the “OS-granted windows”. Open the Sidecar for one fill request, use the key store and any device unlock or biometric check required by the system’s flow, answer from `Book()` and `Codes`, and close it immediately. Passwords, one-time codes and passkeys share that window. Keep the vault in the Sidecar’s store. Budget for cold start. Preserve B8’s separate pairing and receiver availability limits on creating addresses. Do not infer an iOS change.

    On 14 December QD-1828 and QD-1829 settled which requests that window answers. A native app’s form names no site, so the person first picks a login in Burner’s sheet. The app then fetches that login’s site’s `assetlinks.json` over HTTPS and fills only if it delegates `get_login_creds` to the requesting package and every current signer. It keeps nothing of the fetch. A web domain counts only when a listed browser reports it. The list is a settings default of browser packages and release-certificate SHA-256 values, taken from the privileged-browser list Android’s Credential Manager uses, and the owner reviews it each release. Any other app or browser gets no fill.

10. **DESIGN-UI S1, S3 and Q-UI-49, DESIGN-COMPUTE §§2.8 and 28.13, D-CTRUST-6 (QD-1725).** Before acknowledging `support:urnetwork`, the person sees the whole signed text. “I understand” acknowledges the version shown. Keep the company name wherever that text contains it. The version 1 fixture names Anthropic, including in its summary. Until the replacement is signed, do not shorten the notice or substitute a generic summary in the composer.

    Entry 26 item 11 governs version 2. The summary and list use “its model's provider”. The support line’s subprocessor list and the trust page identify the company. Retain the daily human review, copy on every message and AI assistance. Ask again on the new version. A mockup, translation or version 1 acknowledgment cannot stand in for showing the replacement policy. Keep entry 28 item 15’s release and device-log limits.

#### Burner and search

11. **DESIGN §15.7, DESIGN-UI B4, B12 and Q-UI-21 (QD-1745, QD-1746).** Keep remote images off by default. Tapping an HTTP or HTTPS address in a message asks before opening. Show the host in ASCII, including the encoded form of an internationalized name, with the full address below. Offer Open link, Copy and Cancel. Fetch nothing until Open link hands the address to the browser. Leave an address with a user name hiding its host as plain text.

    In B4 keep Inbox, Sent, Spam and Archive. Always offer Trash in the inbox menu. Show it as a fifth folder only while the person is viewing Trash. B12’s Delete moves the message there. After the brief Undo prompt, offer Put back on the trashed message until §15.7’s 30-day erasure.

12. **DESIGN §§15.10, 16.6 and 18.5, I-8, D-SDK-31, DESIGN-UI B1, B12 and B14 (QD-1749, QD-1750).** Below search in B1 show Outbox only while something needs attention or is on its way. A tap opens a draft, an approval in progress, a failed send or delivery in progress. Offer continued editing, a retry or the available outcomes by domain as appropriate. Say when a draft lives in memory alone. Once AN-73 and AN-74 supply both capabilities, show Drafts in the inbox and outcomes on the copy in Sent. Outbox then keeps only work still on its way. Keep B1’s offline and B14’s current-address rules.

    For mail waiting on approval, until AN-75 is available say explicitly to press Send again on the unchanged message after approval. Do not poll and resubmit. With that capability the original Send asks for exactly the reviewed words, sender and recipients. Tell the approver that approval sends it. When the yes reaches the core, send it once and report the outcome through `mail_send`. A refusal or any change to the approved content or parties cannot cause that send. Apply the same decision to a waiting address under AN-58. These are screen and approval requirements. They do not declare an SDK event, a new mail format or a storage path.

13. **DESIGN §§11.14, 15.7, 15.9 and 16.10, DESIGN-COMPUTE §§16.4 and 23.4, R-MAILCAL-9, D-MAILCAL-10 (QD-1701, QD-1702).** Keep entry 28 item 2’s `mcp_mail` exclusion from search. It is QD-1696’s answer of 2 December: while the person’s `mcp_mail` switch is off, MCP’s search tools leave mail documents’ hits out. Keep entry 29 item 12’s sign-in hit wording. Never fetch a message entry because a query matched it. Where the device already holds the entry, merge its classification, codes and links with those on the hit before withholding. Otherwise use the hit’s own text.

    For both local and served search, a sign-in code or secret part of its link must not match, even when the snippet itself is withheld. Mask those values before indexing. The app’s `GetOneTimeCodes` and an authorized read remain separate. Neither permission to read a code nor a choice to withhold it changes what can match.

14. **DESIGN §16.10, “Pages” and coverage, D-MCP-25 (QD-1718, QD-1721).** A sync that changes nothing a scan reads cannot end that scan or its cursor. Wait out a read already in progress before treating a stream as absent. Respect a changed entry or state, erasure, expiry, invalidated body or loss of read authority. Keep the existing pinned versions and refusal rules.

    Apply one bounded wait across the whole query for built record indexes, the Team directory and validation of remote record and directory hits. Use a search setting. The answer suggests two seconds to match `wait_ms`. Report any remaining gap after the limit. Never report complete coverage while skipping a source. The storage and signature owners retain the reader, index and synchronization changes behind these requirements.

### Tests

#### Revision to an earlier case

At the fold, rename [MERGE-6](#merge-6) “Network deletion separates immediate cleanup from the closed account”. In step 1 replace “all nine live-row removals” with “the two domain and certificate removals and the four immediate compute removals. Keep the three closed-account rows for the later prune and keep their hold protections”. Preserve step 2’s rollback check. The revision adds no case. NOTICE-6 below checks the later transaction.

#### New cases

Use synthetic accounts, local clocks, a scripted browser and an in-memory message sink. The Android screens are references for their owner. These cases request no app build, service contact, campaign activation, owner action or live sign-in. They supply no release evidence.

<a id="notice-1"></a>

##### NOTICE-1. Readiness alone does not change launch scope

*P1 · second pass, on M13a · stack (two release manifests and a local catalog) · from QD-1697, CO-145*

**Who** — A reviewer with an engine that passed its spike, completed screens and a willing provider.

1. Apply the twelve deferrals. Make each prerequisite true in turn. The affected work stays deferred in the v1 manifest.
2. Apply the later express TEE decision. Preserve its qualification gates, keep other GPU enclave work deferred and keep the launch support conversation. Compare both manifests with the version 0 test list.

<a id="notice-2"></a>

##### NOTICE-2. A fetch disclosure follows the service that handles the page

*P0 · second pass, on M11 · stack (two skill versions and a fake tool catalog) · from QD-1496, QD-1497, QD-1498*

**Who** — A person reading the published skill and the site before and after the Bot launch.

1. Check that the earlier service names the server and discloses the page and cookies on every listed surface. Check the reviewed source claim and its locale coverage without generating app files.
2. In the launch fixture check that the earlier tool and scope are absent and the unrelated location tool remains. Check the device tool against its own disclosure. Contact no site.

<a id="notice-3"></a>

##### NOTICE-3. An aggregate count cannot identify local model use by campaign arm

*P0 · second pass, on M13a · stack (synthetic launch reports and a test clock) · from QD-1493, QD-1494, QD-1710*

**Who** — A reviewer comparing a campaign group and its holdout.

1. Include one recorded connection at 30 days, one at 31 and one with no history. Apply the other eligibility rules. Only the 31-day record can qualify. Age the first by a day. Leave the missing history out.
2. Remove one source and leave a second present with a count of zero. The first is named as unavailable. The second reads zero.
3. Change only local model use. The aggregate may move. The per-arm Bot report stays fixed. Check both reactivation windows and platform availability.

<a id="notice-4"></a>

##### NOTICE-4. A request for a Team call is a separate choice

*P0 · second pass, on M6 · stack (local answer page and in-memory sink) · from QD-1495, QD-1498*

**Who** — A reader who answers a launch question before deciding about a call.

1. Check that the invitation names the human copy and AI assistance. Record only the initial answer. No request or message appears.
2. Press the call button twice in the same campaign. Check a single yes and one local message with only the agreed body and reply address. The yes expires with the answer. Exercise every locale without a fallback.

<a id="notice-5"></a>

##### NOTICE-5. Evidence and setup metrics identify no host

*P0 · second pass, on M14 · stack (local metrics registry and scripted relay) · from QD-1686*

**Who** — A reviewer with two evidence hosts and one setup host.

1. Record activity at each endpoint. Both evidence hosts contribute to the same kind. Setup has its own kind. Bytes retain the permitted direction.
2. Inspect every label and value on the opened count, bytes and duration. Check for exactly the two kinds and the absence of host, address, provider and session content.

<a id="notice-6"></a>

##### NOTICE-6. The last daily row and the last operation govern cleanup

*P0 · second pass, on M12a · stack (transactional ledger fixture and test clock) · from QD-1700, QD-1621*

**Who** — Two closed network accounts, one under hold, and a third network with an open account.

1. Refuse deletion of the open account. For a closed account retain the three rows after deletion. Refuse a late credit, settle a prior operation and reconcile against the totals.
2. Keep an operation open after the last daily row goes. Then close it. Interrupt the prune transaction during cleanup. All three records survive rollback.
3. Retry successfully. All three leave together. Verify the ordinary 400-day window plus a day in a separate idle case. Preserve the held account through the same sweep.

<a id="notice-7"></a>

##### NOTICE-7. Removal, personal deletion and Team deletion have different effects

*P0 · second pass, on M6 · stack (local Team and identity fixtures) · from QD-1716, QD-1722*

**Who** — The first Owner of a converted network, another Owner and an ordinary member.

1. Change a member’s sign-in details and reset their password. Check the notice addresses and the affected sessions across networks. The synthetic owner and unrelated people are unaffected.
2. Remove the first Owner through each supported removal path on a fresh fixture. Create exactly one empty personal network inside the transaction only if no other network remains. Roll back once. Check sign-in after successful removal without access to the old Team.
3. Delete an ordinary member’s own account and keep the Team. Refuse account deletion for the last Owner with a remedy. A non-Owner cannot delete the Team. The Owner can.

<a id="notice-8"></a>

##### NOTICE-8. The Android shell and forwarding have separate controls

*P0 · second pass, on M6 · stack (scripted Android navigation and fake SDK) · from QD-1707, QD-1720*

**Who** — A person opening the app before setup, after setup and while forwarding is enabled.

1. Start closed. Verify the four tabs and Feedback, no app Sidecar and no setup key or file. Only the debug fixture offers the manual switch.
2. Change the SDK availability answer. Inspect the five titled tabs, the Account destinations and honest unavailable states. No screen switch enables forwarding.
3. After the device prerequisites are present, close the app gate on a configured device. Keep its forwarding state subject to the SDK’s independent switch.

<a id="notice-9"></a>

##### NOTICE-9. An Android fill ends with the operating system request

*P0 · second pass, on M9 · stack (test fill service and local vault) · from QD-1705, QD-1828, QD-1829*

**Who** — One consented device receiving a password, code or passkey request.

1. Exercise each request with the required unlock. Only the one request’s window opens. Check closure on success, cancellation and failed unlock. No second vault copy appears.
2. Try creating an address on a phone for which the required receiver is offline. Show the applicable B8 state. No address is promised.
3. Ask from a native app and from a browser. The app fills only after the person picks a login whose site’s local `assetlinks.json` delegates `get_login_creds` to its package and every current signer. The browser fills only if the pinned list names its package and every current signer. Drop the delegation or a signer, or take the browser off the list. Each refuses, and the app keeps nothing of the fetch.

<a id="notice-10"></a>

##### NOTICE-10. The support acknowledgment follows the whole signed version

*P0 · second pass, on M13a · stack (two policy fixtures and a local composer) · from QD-1725, QD-1762*

**Who** — A person who saw version 1 before the support wording changed.

1. Show version 1 including its company name. A short preview alone gives no acknowledgment. Keep the displayed version’s wording above the composer.
2. Introduce version 2. Require the complete replacement before the next message. Verify human review, the copy and AI assistance. The generic summary and named subprocessor remain consistent with the same policy.

<a id="notice-11"></a>

##### NOTICE-11. Mail links ask first and Trash remains reachable

*P1 · second pass, on M9 · stack (scripted message viewer and local clock) · from QD-1745, QD-1746*

**Who** — A reader viewing a test message with remote images and links.

1. Open the question for each supported scheme. Show the ASCII host and full address. Copy and Cancel trigger no fetch. Only Open link invokes the test browser. Leave the disguised host as text and the remote image unloaded.
2. Delete the message and let Undo disappear. Open Trash from the menu and put the message back. Check the four normal folders. Leave a second message in Trash for its 30-day expiry.

<a id="notice-12"></a>

##### NOTICE-12. The approval screen says when Send takes effect

*P0 · second pass, on M9 · stack (scripted Outbox and two devices) · from QD-1749, QD-1750*

**Who** — One person composing and a person reviewing the exact message on another device.

1. Exercise memory-only drafts, approval, a failed send and per-domain outcomes. Show the home row only while needed. With the later capabilities use Drafts and the matching Sent copy.
2. Before support for sending on approval, display the need to press Send again. Keep the message unchanged. Verify there is no timed retry.
3. With the new behavior, display the consequence before approval. A yes sends once and updates the view. Repeating the notification cannot send twice. Test denial and changes to sender, recipient or words separately. No old answer sends a changed message.

<a id="notice-13"></a>

##### NOTICE-13. Withheld mail cannot be found by searching for the secret

*P0 · second pass, on M13a · stack (synthetic local and served search) · from QD-1696, QD-1701, QD-1702*

**Who** — A reader with a sign-in message and one locally retained index entry.

1. Use a hit whose own text misses the classification. Apply the local entry’s class, codes and links before shaping the hit. Repeat without the local entry. No query causes a remote message read.
2. Try the test code and secret link part as queries. Neither matches locally or at an indexer, under either sign-in setting. Ordinary text still matches. Disabled MCP mail returns no mail hit. The person’s separate code view still works.

<a id="notice-14"></a>

##### NOTICE-14. Search waits once and preserves a cursor across unchanged sync

*P1 · second pass, on M10 · stack (controlled search views and clock) · from QD-1718, QD-1721*

**Who** — A member paging through a vault while synchronization is in progress.

1. Pause a no-change sync during a read. Resume it. Check scan results and the next page. Repeat with an erasure or a lost read in scope and check the cursor ends.
2. Delay the built index, Team directory and remote result checks together. Finish within the shared budget and check coverage. Exceed it and report the gap without spending a fresh budget per source.

#### Section 10 totals after entry 30

The fourteen NOTICE cases add eleven P0 and three P1 tests in one area. The change to MERGE-6 adds no case. Through entry 30, section 10 then has 622 tests in 50 areas, with 292 P0, 309 P1 and 21 P2. The version 0 total stays at 211.
