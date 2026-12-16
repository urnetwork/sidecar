# Integration tests for the second pass

[DESIGN-SECOND-PASS.md](DESIGN-SECOND-PASS.md) holds every design change made since 2026-12-06, and each entry's tests. This file gathers those tests for the integration test developer: what each entry adds or changes, when it is built, the order and gates it runs under, what the harness needs, and an index of every test. [INTEGRATION.md](INTEGRATION.md) stays as it is until the second pass folds each entry in; its tests then join section 10, and the entry's row here becomes one line naming that commit.

As of 2026-12-16: 486 new tests in thirty entries, 247 of them P0, 229 P1 and 10 P2. The 11 TEEP tests, 12 of the UPD tests, UPD-1 to UPD-11 and UPD-13, FL-7 and FL-9, HIMP-12, TIER-1 to TIER-29, and twenty CACHE tests, CACHE-1 to CACHE-8, CACHE-10 to CACHE-12 and CACHE-17 to CACHE-25, gate version 0 and are built now. The other 411 gate the second pass. Nineteen tests already in INTEGRATION.md change: MODEL-4, GATE-1, MAIL-6 and BOT-2 now, with entry 10, PAY-1 and PAY-3 now, with entry 23, and BOT-6, PROG-3, SITE-7, BOT-11, BOT-7, BOT-8, MODEL-3, PAY-4, MODEL-7, TOOL-3, ENC-1, SAFE-1 and HELP-1 when their entries fold in; MODEL-10, BOT-9, BOT-12 and BOT-14 rename the modes. Entry 10 also changes entry 1's PAR-14, and entry 14 changes entry 1's PAR-17 and entry 3's DUE-3 and renames the modes in 15 more tests of entries 1, 3, 4 and 9. Entry 25 also changes entry 21's TEE-1, its idle step. Entry 28 revises MAIL-6 again and changes entry 6’s HUMAN-6. Entry 30 changes entry 27’s MERGE-6. Once all thirty entries are folded, section 10 plans 622 tests, 211 of them gating version 0.

## Contents

- [1. What to build now, and what waits](#1-what-to-build-now-and-what-waits)
- [2. The tests by entry](#2-the-tests-by-entry)
- [3. Order, gates and priorities](#3-order-gates-and-priorities)
- [4. What the harness needs](#4-what-the-harness-needs)
- [5. Rules that bind these tests](#5-rules-that-bind-these-tests)
- [6. Rendering section 10](#6-rendering-section-10)
- [7. Every test](#7-every-test)

## 1. What to build now, and what waits

- **Now: TEEP-1 to TEEP-11** ([entry 10](DESIGN-SECOND-PASS.md#10-tee-inference-at-launch-partner-p-and-chutes-paid-in-gamma-co-82-co-84-co-85-co-97)). The owner decided entry 10 is built before the merge, so its tests gate version 0 at M12b, in wave 5 (CO-83: "Yes, build before the merge"). They run on fakes, a stand-in for Partner P among them, so none waits on Partner P's answers; only their live legs do, on the waits K-104 to K-112. Start with [TEE-PARTNER-E2E-HANDOFF.md](TEE-PARTNER-E2E-HANDOFF.md).
- **Now, with entry 10:** the TEE parts of [MODEL-4](INTEGRATION.md#model-4), [GATE-1](INTEGRATION.md#gate-1), [MAIL-6](INTEGRATION.md#mail-6) and [BOT-2](INTEGRATION.md#bot-2) move from M15 to M12b, and MODEL-4's live leg names Partner P before Chutes.
- **Now: UPD-1 to UPD-11 and UPD-13** ([entry 17](DESIGN-SECOND-PASS.md#17-linux-updates-ur-checks-the-signed-sums-and-updates-itself-co-105)). The owner decided entry 17 is built before the merge, so these tests gate version 0 at M6, in wave 3 (CO-107: "Before the merge, with M6"). UPD-12, the `ur doctor` and uninstall-script parts, gates the second pass with entry 8.
- **Now: FL-7 and FL-9** ([entry 20](DESIGN-SECOND-PASS.md#20-frontier-labs-every-route-named-first-and-tee-only-closing-them-co-112)). The owner decided two pieces of entry 20 are built before the merge, `ur install <binary>`'s line and the labs' disclosure texts, so FL-7 gates version 0 at M3, in wave 1, and FL-9 at M11, in wave 5, its plans' legs at M12a (CO-115: "Two small now (Recommended)"). They run on fakes, the labs' pages among them, with no live leg. The other FL tests gate the second pass. Start with [FRONTIER-LABS-E2E-HANDOFF.md](FRONTIER-LABS-E2E-HANDOFF.md).
- **Now: HIMP-12** ([entry 22](DESIGN-SECOND-PASS.md#22-harness2s-learnings-improvement-loops-that-checks-admit-in-sidecars-own-harness-co-114)). The owner decided entry 22's removal of PiG is built before the merge, so HIMP-12 gates version 0 at M14, in wave 6 (CO-117: "Drop it now (Recommended)"). The other HIMP tests gate the second pass, and so do all of entry 21's TEE tests (CO-116: "All in second pass"). Start with [DROP-PIG-E2E-HANDOFF.md](DROP-PIG-E2E-HANDOFF.md).
- **Now: TIER-1 to TIER-29** ([entry 23](DESIGN-SECOND-PASS.md#23-compute-plans-tiers-that-include-pro-5-credits-pay-as-you-go-and-a-month-reserved-co-118)). The owner decided entry 23 is built before the merge (CO-129: "Before the merge (Recommended)"), so its tests gate version 0: TIER-22 at M9, in wave 4; TIER-1 to TIER-8, TIER-13 to TIER-17 and TIER-19 to TIER-21 at M12a, and TIER-18 at M13a, in wave 5; and TIER-9 to TIER-12 at M14, in wave 6. The amendment of 2026-12-16, storage's retention reserve (CO-138), adds TIER-23 to TIER-29 at M12a, in wave 5. They run on fakes, with live legs in Stripe's test mode, the App Store's sandbox and Play's test track. Start with [COMPUTE-PLANS-E2E-HANDOFF.md](COMPUTE-PLANS-E2E-HANDOFF.md).
- **Now, with entry 23:** [PAY-1](INTEGRATION.md#pay-1) buys a compute plan and credits by card and crypto in place of packs, and [PAY-3](INTEGRATION.md#pay-3)'s automatic credit is pay as you go, its indexer running on its month; both read as entry 23 gives them.
- **Now: CACHE-1 to CACHE-8, CACHE-10 to CACHE-12 and CACHE-17 to CACHE-25** ([entry 25](DESIGN-SECOND-PASS.md#25-the-prompt-cache-maximized-to-minimize-cost-co-135-co-136)). The owner decided entry 25's core is built before the merge (CO-137: "Core before the merge (Recommended)" and "Pin before the merge (Recommended)"), so these twenty gate version 0 at M11, M12a, M12b and M13b, in wave 5: the TEE pin and its nonces, the meter and its 95% and 80% alarms, the miss labels, the prefix contract with its release test and summary fork, affinity, the markers, OpenAI's developer-message head and the cached-price check. CACHE-9 and CACHE-13 to CACHE-16 wait for the second pass. A test whose provider form isn't in the build yet runs its legs for the forms that are.
- **Now, with entry 25:** entry 21's TEE-1 loses its 10-idle-minute redraw; it still gates the second pass, but the pin it tests is built now, by CACHE-17.
- **With the second pass: everything else here.** Until the second pass starts, build to INTEGRATION.md as it reads (DESIGN-SECOND-PASS.md: "None of it governs the current build"). A test whose milestone reads "second pass, on M11" builds on M11's part of the current design.
- **Changed at the fold.** BOT-6, PROG-3, SITE-7, BOT-11, BOT-7 and BOT-8 change when entries 1, 4, 6, 8, 12 and 14 fold in, MODEL-3 and PAY-4 when entry 16 folds in, SITE-7 again when entry 18 folds in, MODEL-7 when entry 26 folds in, and MAIL-6, TOOL-3, ENC-1, SAFE-1 and HELP-1 when entry 28 folds in. Entry 28 also changes HUMAN-6. Its salt review leaves MODEL-4 and TEEP-1 as they stand. MODEL-10, BOT-9, BOT-12 and BOT-14 rename the modes with entry 14. Until then they test the current design as it reads now. Section 2 lists every change by entry.

## 2. The tests by entry

| Entry | What it designs | New tests | P0 | Gate | Existing tests it changes | Rendered by |
|---|---|---|---|---|---|---|
| [1](DESIGN-SECOND-PASS.md#1-parallel-by-default-no-bottlenecks-no-blockers-co-67) | Parallel by default (CO-67) | PAR-1 to PAR-17 (17) | 3 | second pass, wave 8 | [BOT-6](INTEGRATION.md#bot-6) and [PROG-3](INTEGRATION.md#prog-3), one step each | `patch14_par.py` |
| [2](DESIGN-SECOND-PASS.md#2-uriocli-zero-waits-ui-44) | /cli "Zero waits" (UI-44) | none | — | second pass | [SITE-7](INTEGRATION.md#site-7), made by hand at its fold, so entry 4's patch adds entry 5's alone | — |
| [3](DESIGN-SECOND-PASS.md#3-deadlines-the-critical-first-pass-and-every-hosts-resources-co-69-co-70) | Deadlines and hosts (CO-69, CO-70) | DUE-1 to DUE-30 (30) | 7 | second pass, wave 8 | none | `patch15_due.py` |
| [4](DESIGN-SECOND-PASS.md#4-no-work-left-behind-open-questions-and-unmerged-work-co-72-ui-45) | No work left behind (CO-72, UI-45) | THR-1 to THR-17 (17) | 8 | second pass, wave 8 | [SITE-7](INTEGRATION.md#site-7): sources and first step, for entry 5, made at its fold (entry 2's was made by hand at that fold) | `patch16_thr.py` |
| [5](DESIGN-SECOND-PASS.md#5-uriocli-no-work-left-behind-ui-46) | /cli "No work left behind" (UI-46) | none | — | second pass | [SITE-7](INTEGRATION.md#site-7), made at entry 4's fold | — |
| [6](DESIGN-SECOND-PASS.md#6-redaction-and-human-only-input-co-74-co-76) | Redaction and human-only input (CO-74, CO-76) | SCRUB-1 to SCRUB-18 and HUMAN-1 to HUMAN-10 (28) | 11 | second pass, wave 8 | [SITE-7](INTEGRATION.md#site-7): sources and first step, for entry 7, made at its fold | `patch17_scrub.py` |
| [7](DESIGN-SECOND-PASS.md#7-uriocli-secrets-stay-secret-ui-47) | /cli "Secrets stay secret" (UI-47) | none | — | second pass | [SITE-7](INTEGRATION.md#site-7), made at entry 6's fold | — |
| [8](DESIGN-SECOND-PASS.md#8-getting-started-ur-setup-the-harness-checklist-the-uninstall-script-and-ur-doctor-co-77-co-81) | Getting started and `ur doctor` (CO-77, CO-81) | INST-1 to INST-27 (27) | 10 | second pass, wave 8 | [SITE-7](INTEGRATION.md#site-7): sources, second hold and surfaces, for `ur setup`, made at its fold | `patch18_inst.py` |
| [9](DESIGN-SECOND-PASS.md#9-files-names-indexed-mentions-linked-and-open-co-78-ui-48) | Files and `open` (CO-78, UI-48) | FILE-1 to FILE-11 and OPEN-1 to OPEN-11 (22) | 11 | second pass, wave 8 | none | `patch19_file.py` |
| [10](DESIGN-SECOND-PASS.md#10-tee-inference-at-launch-partner-p-and-chutes-paid-in-gamma-co-82-co-84-co-85-co-97) | TEE inference at launch (CO-82, CO-84, CO-85, CO-97) | TEEP-1 to TEEP-11 (11) | 5 | version 0, M12b, wave 5 | [MODEL-4](INTEGRATION.md#model-4), [GATE-1](INTEGRATION.md#gate-1), [MAIL-6](INTEGRATION.md#mail-6) and [BOT-2](INTEGRATION.md#bot-2): TEE parts from M15 to M12b; PAR-14: its first hold skips Appendix K's `outside` rows | `patch20_teep.py` |
| [11](DESIGN-SECOND-PASS.md#11-burner-mail-email-security-records-checked-with-tap-to-fix-co-86-ui-49-co-88) | Mail records checked, with tap to fix (CO-86, UI-49, CO-88) | MAILDNS-1 to MAILDNS-23 (23) | 11 | second pass, wave 8 | none | `patch21_maildns.py` |
| [12](DESIGN-SECOND-PASS.md#12-model-picker-recommended-combinations-with-n-tags-co-89-ui-50-co-90-co-91-co-92) | Model picker and N× tags (CO-89, UI-50, CO-90 to CO-92) | PICK-1 to PICK-18 (18) | 10 | second pass, wave 8 | [BOT-11](INTEGRATION.md#bot-11)'s "also", for an unmeasured pair's projected tag; [SITE-7](INTEGRATION.md#site-7): title, sources, steps and first hold, for the CLI page's projected number | `patch22_pick.py` |
| [13](DESIGN-SECOND-PASS.md#13-program-templates-checks-that-carry-the-judgment-co-93) | Program templates (CO-93, CO-94) | TMPL-1 to TMPL-19 (19) | 7 | second pass, wave 8 | none | `patch23_tmpl.py` |
| [14](DESIGN-SECOND-PASS.md#14-strong-and-weak-harnesses-structure-set-per-model-by-measurement-co-95) | Strong and weak harnesses (CO-95, CO-96) | HSTR-1 to HSTR-19 (19) | 10 | second pass, wave 8 | [BOT-7](INTEGRATION.md#bot-7) and [BOT-8](INTEGRATION.md#bot-8) in full, with entry 1's PAR-17 and entry 3's DUE-3; 23 tests rename the modes, [MODEL-10](INTEGRATION.md#model-10), [BOT-9](INTEGRATION.md#bot-9), [BOT-12](INTEGRATION.md#bot-12) and [BOT-14](INTEGRATION.md#bot-14) among them | `patch24_hstr.py` |
| [15](DESIGN-SECOND-PASS.md#15-import-skill-repos-in-their-own-enclave-and-featured-skills-co-98) | Import and Featured skills (CO-98 to CO-100, UI-51) | IMP-1 to IMP-23 (23) | 12 | second pass, wave 8 | none | `patch25_imp.py` |
| [16](DESIGN-SECOND-PASS.md#16-direct-call-overruns-charged-to-the-network-the-person-asked-and-watched-co-103-co-104) | Direct-call overruns (CO-103, CO-104, UI-52, CO-106) | OVR-1 to OVR-10 (10) | 7 | second pass, wave 8 | [MODEL-3](INTEGRATION.md#model-3) and [PAY-4](INTEGRATION.md#pay-4), at the fold: a hold each, with MODEL-3's step, sources and test name and PAY-4's sources | `patch26_ovr.py` |
| [17](DESIGN-SECOND-PASS.md#17-linux-updates-ur-checks-the-signed-sums-and-updates-itself-co-105) | Linux updates (CO-105, CO-107) | UPD-1 to UPD-13 (13) | 8 | version 0, M6, wave 3; UPD-12 the second pass, wave 8 | none | `patch27_upd.py` |
| [18](DESIGN-SECOND-PASS.md#18-google-ai-plans-the-persons-own-antigravity-run-by-sidecar-co-108) | Google AI plans through the person's own Antigravity (CO-108) | GPLAN-1 to GPLAN-10 (10) | 4 | second pass, wave 8 | [SITE-7](INTEGRATION.md#site-7): a hold and its sources, at the fold, for Antigravity in "Works with" | `patch28_gplan.py` |
| [19](DESIGN-SECOND-PASS.md#19-block-wizard-clean-up-burners-inbox-one-sender-at-a-time-co-110) | Block Wizard, Burner's cleanup flow (CO-110, UI-53, CO-111) | BW-1 to BW-16 (16) | 8 | second pass, wave 8 | none | `patch29_bw.py` |
| [20](DESIGN-SECOND-PASS.md#20-frontier-labs-every-route-named-first-and-tee-only-closing-them-co-112) | Frontier labs: every route named first, TEE only closing them (CO-112, CO-115) | FL-1 to FL-10 (10) | 5 | version 0 for FL-7, M3, wave 1, and FL-9, M11, wave 5; the rest the second pass, wave 8 | none | `patch30_fl.py` |
| [21](DESIGN-SECOND-PASS.md#21-where-tee-work-runs-verified-sellers-compete-and-the-device-shows-who-holds-the-machine-co-113) | Where TEE work runs: who holds the machine, which seller (CO-113, CO-116) | TEE-1 to TEE-14 (14) | 10 | second pass, wave 8 | none | `patch31_tee.py` |
| [22](DESIGN-SECOND-PASS.md#22-harness2s-learnings-improvement-loops-that-checks-admit-in-sidecars-own-harness-co-114) | Harness2's learnings, loops that checks admit (CO-114, CO-117) | HIMP-1 to HIMP-14 (14) | 7 | version 0, M14, wave 6 for HIMP-12; the rest the second pass, wave 8 | none | `patch32_himp.py` |
| [23](DESIGN-SECOND-PASS.md#23-compute-plans-tiers-that-include-pro-5-credits-pay-as-you-go-and-a-month-reserved-co-118) | Compute plans: tiers with Pro, $5 credits, pay as you go, the month reserve, storage, custom domains on every plan, and storage's retention reserve, amended 2026-12-16 (CO-118 to CO-131, CO-138, CO-139) | TIER-1 to TIER-29 (29) | 18 | version 0: TIER-22 at M9, wave 4; TIER-1 to TIER-8, TIER-13 to TIER-17, TIER-19 to TIER-21 and TIER-23 to TIER-29 at M12a and TIER-18 at M13a, wave 5; TIER-9 to TIER-12 at M14, wave 6 | [PAY-1](INTEGRATION.md#pay-1) and [PAY-3](INTEGRATION.md#pay-3), now: PAY-1 a step, a hold, its uses and sources, for the plans and credits; PAY-3 its people, step, holds, uses and sources, for pay as you go and the month reserve | `patch33_tier.py` |
| [24](DESIGN-SECOND-PASS.md#24-an-independent-reviewer-at-delivery-apart-from-the-mentor-co-133) | An independent reviewer at delivery, apart from the mentor, on by default for unattended runs (CO-132 to CO-134) | IREV-1 to IREV-12 (12) | 7 | second pass, wave 8 | none in their holds; the tests that name §31.10's paired reviewer or `reviewer_ask`, BOT-9 to BOT-12, the HSTR tests and HIMP-11 among them, take the rename at the fold | `patch34_irev.py` |
| [25](DESIGN-SECOND-PASS.md#25-the-prompt-cache-maximized-to-minimize-cost-co-135-co-136) | The prompt cache, maximized to minimize cost (CO-135 to CO-137) | CACHE-1 to CACHE-25 (25) | 11 | version 0: CACHE-1 to CACHE-3, CACHE-18 and CACHE-23 at M11; CACHE-4 to CACHE-6, CACHE-19 and CACHE-24 at M12a; CACHE-7, CACHE-8, CACHE-10, CACHE-12, CACHE-17 and CACHE-20 to CACHE-22 at M12b; CACHE-11 and CACHE-25 at M13b; wave 5. Second pass, wave 8: CACHE-9 and CACHE-13 to CACHE-16 | entry 21's [TEE-1](DESIGN-SECOND-PASS.md#tee-1), its idle step | `patch35_cache.py` |
| [26](DESIGN-SECOND-PASS.md#26-devices-mail-support-and-model-calls-after-the-december-decisions) | Devices, mail, support and model calls after the December decisions | DEC-1 to DEC-16 (16) | 11 | second pass, wave 8 | [MODEL-7](INTEGRATION.md#model-7), removal by another member | pending in e2e-plan |
| [27](DESIGN-SECOND-PASS.md#27-peer-identity-tls-sign-in-and-sharing-programs) | Peer identity, TLS sign-in and sharing programs | MERGE-1 to MERGE-17 (17) | 14 | second pass, wave 8 | none | pending in e2e-plan |
| [28](DESIGN-SECOND-PASS.md#28-first-release-choices-for-compute-mail-and-support) | First-release choices for compute, mail and support | SCOPE-1 to SCOPE-15 (15) | 10 | second pass, wave 8 | [MAIL-6](INTEGRATION.md#mail-6), [TOOL-3](INTEGRATION.md#tool-3), [ENC-1](INTEGRATION.md#enc-1), [SAFE-1](INTEGRATION.md#safe-1), [HELP-1](INTEGRATION.md#help-1), [HUMAN-6](DESIGN-SECOND-PASS.md#human-6) | pending in e2e-plan |
| [29](DESIGN-SECOND-PASS.md#29-running-work-in-attached-harnesses-and-managing-integrations) | Running work in attached harnesses and managing integrations | ATTACH-1 to ATTACH-17 (17) | 11 | second pass, wave 8 | none | pending in e2e-plan |
| [30](DESIGN-SECOND-PASS.md#30-launch-disclosures-team-accounts-and-android-mail) | Launch disclosures, team accounts and Android mail | NOTICE-1 to NOTICE-14 (14) | 11 | second pass, wave 8 | [MERGE-6](DESIGN-SECOND-PASS.md#merge-6) | pending in e2e-plan |
| **All** | | **486** | **247** | | | |

Entries 2, 5 and 7 add no test: each adds one point to ur.io/cli, which [SITE-7](INTEGRATION.md#site-7) checks once entry 4's or entry 6's patch changes it.

## 3. Order, gates and priorities

- **Wave 8, the second pass.** PAR, then DUE, THR, SCRUB and HUMAN, INST, FILE and OPEN, then MAILDNS, then PICK, then TMPL, then HSTR, then IMP, then OVR, then UPD-12, then GPLAN, then BW, then FL, then TEE, then HIMP, then IREV, then CACHE, then DEC, MERGE, SCOPE, ATTACH and NOTICE. Each entry's tests come after the earlier entries' tests, since each builds on what the earlier entries design.
- **Wave 6, version 0.** HIMP-12, with M14's enclaves, last among the wave's P1 tests; and TIER-9 to TIER-12, last among its P0 tests.
- **Wave 5, version 0.** TEEP and FL-9, with the other models' tests; and TIER-1 to TIER-8, TIER-13 to TIER-21 and TIER-23 to TIER-29, with M12a's balance and store products and, for TIER-18, M13a's site, last in each priority; and CACHE-1 to CACHE-8, CACHE-10 to CACHE-12 and CACHE-17 to CACHE-25, with M11's to M13b's tests, last in each priority.
- **Wave 4, version 0.** TIER-22, with M9's mail, last among the wave's P1 tests.
- **Wave 3, version 0.** UPD-1 to UPD-11 and UPD-13, with M6's release channels.
- **Wave 1, version 0.** FL-7, with M3's `ur install`.
- **The current design they build on.** M0: 1; M1: 3; M3: 30; M4: 1; M5: 3; M6: 20; M7: 6; M8: 18; M9: 22; M10: 1; M11: 136; M12a: 64; M12b: 46; M13a: 46; M13b: 8; M14: 80; M15: 1. Most build on M11, the Harness. INST builds on M3, where `ur install` lands; part of SCRUB and HUMAN on M14's enclaves; MAILDNS mostly on M8 and M9, the burner and its mail proofs; PICK mostly on M11 and M12a; TMPL mostly on M14's enclaves, where templates run; HSTR mostly on M11; IMP on M14's enclaves; OVR on M12b; TEEP on M12b; UPD on M6, UPD-12 on M3; GPLAN mostly on M12a, with M13a's programs and M14's enclaves; BW on M7's receivers, M8's burners and apps and M9's sending; FL mostly on M11 and M12a, FL-7 and FL-8 on M3's install, FL-6 on M13b's support and FL-10 on M13a's site; TEE mostly on M12b's TEE path, with M13a's schedules, M14's enclaves and M15's custody lists; HIMP mostly on M14, the bench's search, refined runs and the eval suite, and HIMP-10 on M12a's packs; TIER mostly on M12a's ledger and store products, TIER-9 to TIER-12 on M14's enclaves, TIER-18 on M13a's site and TIER-22 on M9's mail; IREV mostly on M11's Harness and M13a's programs, IREV-6, IREV-9 and IREV-12 on M12a's catalog and IREV-7 on M12b's TEE path. MERGE spans the M0 and M1 foundations, M4 reach and M6 edge, M12a accounting, M13a programs and listeners, and M14 enclaves. SCOPE spans M3 installation, M11 harnesses, M12a accounting, M12b providers, M13a and M13b tools and support, and M14 enclaves. ATTACH covers M3 installation, M11 harnesses and models, M13a and M13b integrations and M14 enclaves. NOTICE covers M6 accounts, M9 mail, M10 search, M11 skills, M12a accounting, M13a launch disclosures and M14 tunnels.
- **Priorities.** 247 P0, 229 P1, 10 P2. The P0 tests are each entry's core promise; section 7 marks them.

## 4. What the harness needs

Pieces marked **new** are not in INTEGRATION.md section 10.8 yet. Everything else the harness has or already plans.

| Tests | Runs on |
|---|---|
| PAR-1 to PAR-17 | ScriptedModel; a pseudo-terminal; recorded harnesses; the bench's runner with scripted models and fake providers; the hosted store |
| DUE-1 to DUE-30 | ScriptedModel; the bench's runner with scripted models, fake providers and the fake engine; a pseudo-terminal |
| THR-1 to THR-17 | ScriptedModel; **a fake git host** (new); recorded harnesses; a pseudo-terminal; the bench's runner |
| SCRUB-1 to SCRUB-18 and HUMAN-1 to HUMAN-10 | ScriptedModel; FakeEnclaveProvider (10 tests, on M14); FakeInferenceProvider; recorded harnesses; a pseudo-terminal; the fake git host; a webhook sink; the bench's runner |
| INST-1 to INST-27 | a pseudo-terminal; **fixture homes** (new), laid out as macOS's, Linux's and Windows' homes, whose stand-in programs leave a marker if anything runs them; recorded harnesses; **Linux containers** (new), one per install method, for uninstall.sh; a store and an island; Node and a headless browser for the docs page (INST-20) |
| FILE-1 to FILE-11 and OPEN-1 to OPEN-11 | ScriptedModel; a pseudo-terminal; recorded harnesses; FakeEnclaveProvider for remote attachments; **a scripted editor** (new), standing in for `$EDITOR`; the bench's runner |
| TEEP-1 to TEEP-11 | FakeInferenceProvider's TEE half with FakeTeeEvidence; a fake provider account for Partner P's payment in US dollars; FakeGammaChain and Chutes' gamma service, with a fake USDC account for the fallback alone; live legs on Partner P's staging endpoint once it answers, and after its gate |
| MAILDNS-1 to MAILDNS-23 | **the fake DNS host** (new), with and without Domain Connect; a validating resolver; the MX world; Pebble; a pseudo-terminal |
| PICK-1 to PICK-18 | the release's projections file, a fixture; the bench's runner, scripted models and fake providers; fakes of OpenAI's and xAI's APIs; FakeInferenceProvider and its TEE half; an intercepting HTTPS proxy; a pseudo-terminal; Node; the enclave fakes |
| TMPL-1 to TMPL-19 | ScriptedModel; FakeEnclaveProvider; the fake git host, with CI and branch protection; **a fixture registry** (new), serving the tools' pinned releases, one of them tampered; an intercepting HTTPS proxy; a pseudo-terminal; the bench's fixtures with the template tasks; fixture repositories in Go, TypeScript, Python, Rust, Swift and Kotlin |
| HSTR-1 to HSTR-19 | ScriptedModel, as agent and as reviewer; a test policy; the bench's runner with scripted models and fake providers; **a fake of Anthropic's API** (new), recording each request and refusing as the API does; an intercepting HTTPS proxy; **a process monitor** (new), recording every process the Harness's tree starts; a pseudo-terminal; Node and the hosted store; the enclave fakes; a static check over the release's texts |
| IMP-1 to IMP-23 | FakeEnclaveProvider, one enclave per import; **fixture packs** (new) in each format, stackpack and probepack among them, with signed featured values; the fake git host; **a fake site** (new) serving an Agent Skills index; a fixture registry for setup hosts; **fixture scanners** (new); recorded harnesses; fixture homes; ScriptedModel; an intercepting HTTPS proxy; a pseudo-terminal |
| OVR-1 to OVR-10 | FakeInferenceProvider standing for SayGM and engy, set to overrun on chosen calls; the compute service's metrics endpoint and the pinned promtool; **the monitor** (new to the world), with a read-only PostgreSQL role and **a fake Slack** (new); a pseudo-terminal |
| UPD-1 to UPD-13 | **Linux containers** with install.sh's layout and each package manager, **a stand-in for ur.io** (new) serving a test release's signed `latest.json`, sums and key statements, and sending without end where a test asks, **a stand-in GitHub release** (new), **the test release keys** (new), a test clock, a pseudo-terminal and recorded harnesses; UPD-6 also on a Mac and a Windows computer |
| GPLAN-1 to GPLAN-10 | **a fake Antigravity CLI** (new) speaking ACP version 1 as each pinned release does, with headless mode, `agy usage --json` and the sign-in for a machine with no browser; **a fake Google sign-in page** (new); **a fake of Google's API that records addresses** (new); a recorder at Antigravity's stdio, files and network; FakeEnclaveProvider; and before each release a live leg against Antigravity with a test account |
| BW-1 to BW-16 | **a scripted MX world** (new) that holds a transaction open from RCPT to the final dot or last `BDAT` chunk and records every reply; **fake list servers** (new) answering one-click POSTs, with redirects, failures and oversized answers, and a fake list's mail server for unsubscribes by mail; an exit of the network whose traffic a test reads; a recorder at evs, api and mxedge; and before each release a live leg sending from Gmail and Outlook test accounts to a blocked address |
| FL-1 to FL-10 | recorded harnesses, with and without a gateway run handle; homes holding each harness's files for `ur install`, and a pseudo-terminal; **fakes of the labs' pages** (new), one for each page the labs' texts rest on, for the conformance run's reading, one of them with a setting renamed; the release's signed policy under test keys; fakes of Anthropic's and OpenAI's APIs that record each request; FakeInferenceProvider's TEE half; FakeSupport; and Node and a headless browser for the site's table |
| TEE-1 to TEE-14 | FakeInferenceProvider's TEE half with several instances and two sellers of the same weights; FakeTeeEvidence with the floors' vectors and custody evidence; **a stand-in for a seller's price list** (new); a test clock; FakeEnclaveProvider, with a recorder at the relay; an intercepting HTTPS proxy |
| HIMP-1 to HIMP-14 | the bench's runner with scripted worker, proposer and composer models and fake providers; **the bench's build of `ur`** (new), which takes a candidate's surface from a test policy and manifest signed with the bench's key; the enclave fakes, with egress `none` for probes; ScriptedModel, as a program's worker and refining models too; the fake git host; an intercepting HTTPS proxy; a recorder at the servers; the image build; and **Harness2's pinned release** (new), for HIMP-13 alone |
| TIER-1 to TIER-29 | FakeStores, with the three compute products in Pro's subscription group, upgrades and their proration, store billing retries, and a metered Stripe subscription with billing thresholds, failed invoices and Team seats; **a fake crypto rail** (new) that credits an invoice, credits it twice and orphans one at its final depth; FakeEnclaveProvider with `cpu-1` and `cpu-2s` and a recorder of the reserve's draws; FakeInferenceProvider; the MX world, for the indexer on `cpu-1`; a test clock; recorded harnesses, for the gateway's answers; Node and a headless browser, for the products page; **the fake DNS host** and Pebble, for TIER-22's custom domain on Community, and the MX world for its mail; a recorder of evs's transfer counts, for TIER-21; and live legs in Stripe's test mode, the App Store's sandbox and Play's test track; for TIER-23 to TIER-29, evs's hourly stored count with retained bytes, drops, a repo deletion and a preservation hold, and its over-limit list |
| IREV-1 to IREV-12 | ScriptedModel, as worker, mentor and reviewer, recording what each call holds; a test catalog with each model's `family`; FakeInferenceProvider and its TEE half with FakeTeeEvidence; a fake mail world for a program's sends; a test clock; **a static check over the release's texts** (new to IREV), for the renames
| CACHE-1 to CACHE-25 | **FakeInferenceProvider with a prefix cache of its own** (new to CACHE): it records each request's bytes and keeps cache entries per instance or per account, with the lifetimes, write and read prices, minimums, markers, lookback, reporting steps, routing keys and eviction a test gives it, in Messages', Responses' and Chat Completions' forms, reporting reads and writes by lifetime as each provider does, `instructions` billed uncached where a test says so; its TEE half with FakeTeeEvidence, its instances' one-use nonces expiring in about a minute; **a fake seller bill** (new) for the cached-price check; ScriptedModel, as worker, children and mentor; recorded harnesses, Codex and Claude Code, with their markers, keys and `defer_loading`; a test clock; **a golden render of every head** (new), for the release test; the charge rollups, for the alert's sums |
| DEC-1 to DEC-16 | Two devices sharing a test store, fake key stores and a controlled clock, synthetic mail, fake exits, policy and billing fixtures, recorded hook inputs, fake issuers and providers, a test broker and signer, a simulated chain, and ScriptedModel with a test policy. No live account or production signer participates. |
| MERGE-1 to MERGE-17 | Local peers, simulated module and producer records, fake keys, issuers, edges, clocks, DNS and sockets, a transactional test database, two test vaults, a scripted terminal and an enclave fixture. No live traffic or real signing key. |
| SCOPE-1 to SCOPE-15 | Test peers and local issuers, temporary harness files, fake models, clocks, mail and calendar services, guest evidence, registry fixtures, test network heads, a simulated ledger, a local support service and a scripted browser. Use synthetic identities and content. |
| ATTACH-1 to ATTACH-17 | Temporary install trees, synthetic release manifests, test networks and harness sessions, scripted prompts, a local editor, fake calendar and issuer, local listeners, a test clock and guest evidence fixtures. Keep live qualification separate. |
| NOTICE-1 to NOTICE-14 | Local launch and policy fixtures, an in-memory message sink, test accounts, a transactional ledger, fake device and operating system services, a local site for app links, a scripted browser, synthetic mail, search views and clocks. No external contacts. |

## 5. Rules that bind these tests

- **Go first.** Tests run from Go, entirely Go where possible, with a headless browser only where a page must be seen (the owner, 2026-12-03; SITE-2). Each drives the sdk and `ur` as a person would, as section 10.1 says.
- **The partner's name stays out.** Entry 10 calls its partner Partner P until it agrees to be named. No test, fixture or log may carry another name for it, and TEEP checks that no codename reaches a person.
- **Stand-ins never run for real.** INST's stand-in programs leave a marker if anything runs them, so a test can show that detection never ran a person's program.
- **Live legs wait; the stack doesn't.** A live leg names its wait in Appendix K (K-104 to K-112 for TEEP). The stack run of the same test goes on without it. MAILDNS's Domain Connect legs wait on K-113 and K-114; its fake DNS host stands in until then.
- **One entry's tests at a time.** Fold, render and check an entry's tests before the next entry's, in entry order.

## 6. Rendering section 10

Section 10 is generated by e2e-plan, which lives outside this repository; ask the owner for a copy. Entries 1–25 have patches for their tests. Before folding entry 26, prepare its patch from the DEC cases and the MODEL-7 edit in the addendum. Run it after the CACHE patch. Before folding entry 27, prepare its patch from the MERGE cases and run it after DEC. Before folding entry 28, prepare its patch from the SCOPE cases and the six revisions listed in the addendum. Run it after MERGE. Before folding entry 29, prepare its patch from the ATTACH cases and run it after SCOPE. Before folding entry 30, prepare its patch from the NOTICE cases and the revision to MERGE-6. Run it after ATTACH.

1. Copy the patches into e2e-plan: `patch14_par.py`, `patch15_due.py`, `patch16_thr.py`, `patch17_scrub.py`, `patch18_inst.py`, `patch19_file.py`, `patch20_teep.py`, `patch21_maildns.py`, `patch22_pick.py`, `patch23_tmpl.py`, `patch24_hstr.py`, `patch25_imp.py`, `patch26_ovr.py`, `patch27_upd.py`, `patch28_gplan.py`, `patch29_bw.py`, `patch30_fl.py`, `patch31_tee.py`, `patch32_himp.py`, `patch33_tier.py`, `patch34_irev.py`, `patch35_cache.py`, in that order.
2. Run each, in order, with `--into DIR` on a copy of e2e-plan. Each refuses to run before the patch it follows, a second time, or without `--into`.
3. Run `render.py`, then `check.py`, and put the new `section10.md` in place of INTEGRATION.md's section 10 at the entry's fold.
4. Set section 1's "Section 10 plans N tests" by hand: 136 today, 477 after entry 22, 506 after entry 23, 518 after entry 24, 543 after entry 25, 559 after entry 26, 576 after entry 27, 591 after entry 28, 608 after entry 29 and 622 after entry 30.
5. Never run `insert.py`.

## 7. Every test

Each test's full text, with its people, steps and holds, is in DESIGN-SECOND-PASS.md; the test's name links there.

### Entry 1: Parallel by default (CO-67)

| Test | What it checks | Priority | Gate and milestone | Runs on |
|---|---|---|---|---|
| [PAR-1](INTEGRATION.md#par-1) | An approval waits, and the work goes on | **P0** | second pass, on M11; budget raises on M12a, the classifier and schedules on M13a | stack (ScriptedModel) |
| [PAR-2](INTEGRATION.md#par-2) | A question doesn't stop the run | P1 | second pass, on M11; the bench's setting on M12a | stack (ScriptedModel) |
| [PAR-3](INTEGRATION.md#par-3) | Calls run at once unless they touch the same thing | **P0** | second pass, on M11 | stack (ScriptedModel) |
| [PAR-4](INTEGRATION.md#par-4) | A read starts before the answer ends | P1 | second pass, on M11 | stack (ScriptedModel) |
| [PAR-5](INTEGRATION.md#par-5) | A slow command becomes a job | P1 | second pass, on M11; providers' enclaves on M14 | stack (ScriptedModel) |
| [PAR-6](INTEGRATION.md#par-6) | Children's answers arrive on their own | P1 | second pass, on M11; alternates on M12b, readers on M14 | stack (ScriptedModel) |
| [PAR-7](INTEGRATION.md#par-7) | Each writer works on its own branch, and the merge is checked | P1 | second pass, on M13a | stack (ScriptedModel) |
| [PAR-8](INTEGRATION.md#par-8) | A plan runs as a graph | P1 | second pass, on M13a | stack (ScriptedModel) |
| [PAR-9](INTEGRATION.md#par-9) | A busy provider gives way, but only to one I named | P1 | second pass, on M12b | stack |
| [PAR-10](INTEGRATION.md#par-10) | The summary is ready before it's needed | P2 | second pass, on M11; the working budget's trigger on M12a | stack (ScriptedModel) |
| [PAR-11](INTEGRATION.md#par-11) | A slow store never stalls a turn | P1 | second pass, on M11 | stack (hosted, store) |
| [PAR-12](INTEGRATION.md#par-12) | The person is never blocked | **P0** | second pass, on M11 | stack (a pseudo-terminal, ScriptedModel, recorded harnesses) |
| [PAR-13](INTEGRATION.md#par-13) | Every wait is seen, named and timed | P1 | second pass, on M11; each wait from its section's milestone | stack (ScriptedModel) |
| [PAR-14](INTEGRATION.md#par-14) | Every wait is in the register | P1 | second pass, on M11 | stack (ScriptedModel) |
| [PAR-15](INTEGRATION.md#par-15) | Web search down, and the run goes on | P1 | second pass, on M13b; enclaves on M14 | stack |
| [PAR-16](INTEGRATION.md#par-16) | The bench measures time and waits, and sets them per model | P1 | second pass, on M11; settings on M12a | stack (the bench's runner, scripted models, fake providers) |
| [PAR-17](INTEGRATION.md#par-17) | The reviewer works beside the agent, and the checks run at once | P1 | second pass, on M12a | stack (ScriptedModel as agent and as reviewer) |

### Entry 3: Deadlines and hosts (CO-69, CO-70)

| Test | What it checks | Priority | Gate and milestone | Runs on |
|---|---|---|---|---|
| [DUE-1](INTEGRATION.md#due-1) | "Fix the login bug in 20 minutes" | P1 | second pass, on M11 | stack (ScriptedModel) |
| [DUE-2](INTEGRATION.md#due-2) | With no deadline given, the agent proposes one | P1 | second pass, on M11; scheduled runs on M13a | stack (ScriptedModel) |
| [DUE-3](INTEGRATION.md#due-3) | First pass first | **P0** | second pass, on M11 | stack (ScriptedModel) |
| [DUE-4](INTEGRATION.md#due-4) | The first pass, delivered early | **P0** | second pass, on M11 | stack (ScriptedModel) |
| [DUE-5](INTEGRATION.md#due-5) | Later work is kept only if the checks still pass | P1 | second pass, on M11; providers' enclaves on M14 | stack (ScriptedModel) |
| [DUE-6](INTEGRATION.md#due-6) | The agent always knows the time, and the phase | P1 | second pass, on M11 | stack (ScriptedModel) |
| [DUE-7](INTEGRATION.md#due-7) | Steered back from work outside the first pass | P1 | second pass, on M12a | stack (ScriptedModel) |
| [DUE-8](INTEGRATION.md#due-8) | The first pass no longer fits: cut, or ask | P1 | second pass, on M12a | stack (ScriptedModel) |
| [DUE-9](INTEGRATION.md#due-9) | Finalize, the wrap-up window and the stop | **P0** | second pass, on M11 | stack (ScriptedModel) |
| [DUE-10](INTEGRATION.md#due-10) | Overdue, only for known work that fits | P1 | second pass, on M11; scheduled runs on M13a | stack (ScriptedModel) |
| [DUE-11](INTEGRATION.md#due-11) | A child's deadline falls inside its parent's | P1 | second pass, on M11 | stack (ScriptedModel) |
| [DUE-12](INTEGRATION.md#due-12) | A program's runs take its deadlines | P1 | second pass, on M13a | stack (ScriptedModel) |
| [DUE-13](INTEGRATION.md#due-13) | Short of capacity, the first pass runs first | P2 | second pass, on M11 | stack (ScriptedModel) |
| [DUE-14](INTEGRATION.md#due-14) | The bench measures deadlines, and sets them per model | P1 | second pass, on M11; settings on M12a | stack (the bench's runner, scripted models, fake providers) |
| [DUE-15](INTEGRATION.md#due-15) | "I need it done in 1 day" | **P0** | second pass, on M13a | stack (ScriptedModel) |
| [DUE-16](INTEGRATION.md#due-16) | Behind schedule, the plan is cut, never the deadline | P1 | second pass, on M13a | stack (ScriptedModel) |
| [DUE-17](INTEGRATION.md#due-17) | Every host reports its CPU, memory and storage | P1 | second pass, on M11; the person's other devices and providers' enclaves on M14 | stack (ScriptedModel) |
| [DUE-18](INTEGRATION.md#due-18) | More work starts while a host has room | **P0** | second pass, on M11; providers' enclaves on M14 | stack (ScriptedModel) |
| [DUE-19](INTEGRATION.md#due-19) | Work goes where there's room, near its data | P1 | second pass, on M11; providers' enclaves on M14 | stack (ScriptedModel) |
| [DUE-20](INTEGRATION.md#due-20) | More hosts, a bigger first pass | P1 | second pass, on M13a | stack (ScriptedModel) |
| [DUE-21](INTEGRATION.md#due-21) | Idle cores check the first pass first | P1 | second pass, on M11; providers' enclaves on M14 | stack (ScriptedModel) |
| [DUE-22](INTEGRATION.md#due-22) | Full speed, and the person still comes first | **P0** | second pass, on M11; the person's other devices on M14 | stack (a pseudo-terminal, fake engine) |
| [DUE-23](INTEGRATION.md#due-23) | Work starts only where it fits | P1 | second pass, on M11; providers' enclaves on M14 | stack (ScriptedModel) |
| [DUE-24](INTEGRATION.md#due-24) | A few seconds' wait for the host that holds the data | P1 | second pass, on M11; providers' enclaves on M14 | stack (ScriptedModel) |
| [DUE-25](INTEGRATION.md#due-25) | The skeleton works by the first check | P1 | second pass, on M13a | stack (ScriptedModel) |
| [DUE-26](INTEGRATION.md#due-26) | "Shall I go on?" is answered for the person | P1 | second pass, on M11 | stack (ScriptedModel) |
| [DUE-27](INTEGRATION.md#due-27) | The first pass is gated on checks the agent can't edit | **P0** | second pass, on M11; providers' enclaves on M14 | stack (ScriptedModel) |
| [DUE-28](INTEGRATION.md#due-28) | The first green run is the first pass | P1 | second pass, on M11; providers' enclaves on M14 | stack (ScriptedModel) |
| [DUE-29](INTEGRATION.md#due-29) | The bench tries deadline framings, never the agent's own estimate | P1 | second pass, on M11; settings on M12a | stack (the bench's runner, scripted models, fake providers) |
| [DUE-30](INTEGRATION.md#due-30) | Serving a local model, the first pass's calls keep their speed | P2 | second pass, on M11 | stack (fake engine) |

### Entry 4: No work left behind (CO-72, UI-45)

| Test | What it checks | Priority | Gate and milestone | Runs on |
|---|---|---|---|---|
| [THR-1](INTEGRATION.md#thr-1) | A question left open stays open | **P0** | second pass, on M11 | stack (ScriptedModel) |
| [THR-2](INTEGRATION.md#thr-2) | A question in the last message, in either mode | P1 | second pass, on M11 | stack (ScriptedModel) |
| [THR-3](INTEGRATION.md#thr-3) | The person's own questions are answered or kept | P1 | second pass, on M12a | stack (ScriptedModel) |
| [THR-4](INTEGRATION.md#thr-4) | Every kind of unmerged work is found | **P0** | second pass, on M11 | stack (recorded harnesses, a fake git host) |
| [THR-5](INTEGRATION.md#thr-5) | The Harness's own leftovers are kept | P1 | second pass, on M11 | stack (ScriptedModel) |
| [THR-6](INTEGRATION.md#thr-6) | An attached session's work and questions | P1 | second pass, on M11 | stack (recorded harnesses, a fake git host) |
| [THR-7](INTEGRATION.md#thr-7) | Closed only on evidence, never silently | **P0** | second pass, on M11; pull requests on M13b | stack (ScriptedModel, a fake git host) |
| [THR-8](INTEGRATION.md#thr-8) | The indicator, on every surface, at all times | **P0** | second pass, on M11; ur.io on M13a | stack (a pseudo-terminal, ScriptedModel) |
| [THR-9](INTEGRATION.md#thr-9) | The review and its keys | P1 | second pass, on M11 | stack (a pseudo-terminal, ScriptedModel) |
| [THR-10](INTEGRATION.md#thr-10) | Finish a question, and finish work | **P0** | second pass, on M11 | stack (ScriptedModel, recorded harnesses, a fake git host) |
| [THR-11](INTEGRATION.md#thr-11) | Finish all, after one preview and one approval | P1 | second pass, on M13a | stack (ScriptedModel, recorded harnesses, a fake git host) |
| [THR-12](INTEGRATION.md#thr-12) | Drop archives first, and restores for 30 days | **P0** | second pass, on M11 | stack (ScriptedModel) |
| [THR-13](INTEGRATION.md#thr-13) | A guided run files what it leaves, and never pushes for it | **P0** | second pass, on M11 | stack (ScriptedModel) |
| [THR-14](INTEGRATION.md#thr-14) | Starting where threads are open | P1 | second pass, on M11 | stack (a pseudo-terminal, ScriptedModel) |
| [THR-15](INTEGRATION.md#thr-15) | A program finishes its own threads only within its standing approval | P1 | second pass, on M13a | stack (ScriptedModel) |
| [THR-16](INTEGRATION.md#thr-16) | Nothing leaves the person's devices in the clear | **P0** | second pass, on M11 | stack (ScriptedModel, a fake git host) |
| [THR-17](INTEGRATION.md#thr-17) | The bench measures what's left behind | P1 | second pass, on M11; settings on M12a | stack (the bench's runner, scripted models, fake providers) |

### Entry 6: Redaction and human-only input (CO-74, CO-76)

| Test | What it checks | Priority | Gate and milestone | Runs on |
|---|---|---|---|---|
| [SCRUB-1](INTEGRATION.md#scrub-1) | Each kind is found, in its encoded forms too | P1 | second pass, on M11 | stack (ScriptedModel, recorded harnesses) |
| [SCRUB-2](INTEGRATION.md#scrub-2) | ur's own keys are redacted always, without asking | **P0** | second pass, on M11 | stack (ScriptedModel) |
| [SCRUB-3](INTEGRATION.md#scrub-3) | A run's new tokens are kept until the person answers, on one card | **P0** | second pass, on M11 | stack (ScriptedModel, FakeInferenceProvider) |
| [SCRUB-4](INTEGRATION.md#scrub-4) | Redact removes it from all history, on every holder | **P0** | second pass, on M11 | stack (ScriptedModel) |
| [SCRUB-5](INTEGRATION.md#scrub-5) | Keep is remembered as kept by you, on every device | P1 | second pass, on M11 | stack (ScriptedModel) |
| [SCRUB-6](INTEGRATION.md#scrub-6) | The model sees the marker; only the value's own service gets it | **P0** | second pass, on M11 | stack (ScriptedModel, FakeInferenceProvider, a fake git host) |
| [SCRUB-7](INTEGRATION.md#scrub-7) | The caveat, for a model without a TEE and for a push | **P0** | second pass, on M11 | stack (ScriptedModel, FakeInferenceProvider, recorded harnesses, a fake git host) |
| [SCRUB-8](INTEGRATION.md#scrub-8) | An attached harness's transcript, and the offer for its stores | P1 | second pass, on M11 | stack (recorded harnesses) |
| [SCRUB-9](INTEGRATION.md#scrub-9) | `ur redact` and `/redact`: no echo, and never kept | **P0** | second pass, on M11 | stack (a pseudo-terminal, ScriptedModel) |
| [SCRUB-10](INTEGRATION.md#scrub-10) | Redact on selected text, in the app and on ur.io | P1 | second pass, on M12a; ur.io on M13a | stack (ScriptedModel) |
| [SCRUB-11](INTEGRATION.md#scrub-11) | Encoded forms are found and redacted | P1 | second pass, on M11 | stack (ScriptedModel) |
| [SCRUB-12](INTEGRATION.md#scrub-12) | The screens: the console redraws, every device re-renders, the rest is named | P1 | second pass, on M11; apps on M12a | stack (a pseudo-terminal, ScriptedModel) |
| [SCRUB-13](INTEGRATION.md#scrub-13) | A rule update rescans history | P1 | second pass, on M11 | stack (ScriptedModel) |
| [SCRUB-14](INTEGRATION.md#scrub-14) | Teams: each member's own list, team entries flagged | P1 | second pass, on M11; teams on M6 | stack (ScriptedModel) |
| [SCRUB-15](INTEGRATION.md#scrub-15) | Exports carry markers; earlier exports are named | P1 | second pass, on M11 | stack (ScriptedModel) |
| [SCRUB-16](INTEGRATION.md#scrub-16) | Memory, threads and the index hold no redacted value | P1 | second pass, on M11; memory on M14 | stack (ScriptedModel) |
| [SCRUB-17](INTEGRATION.md#scrub-17) | Coverage and the bench's corpus | P1 | second pass, on M11 | stack (the bench's runner, scripted models, fake providers) |
| [SCRUB-18](INTEGRATION.md#scrub-18) | Nothing leaves in the clear | **P0** | second pass, on M11 | stack (ScriptedModel) |
| [HUMAN-1](INTEGRATION.md#human-1) | A stand-in is asked for and filled, and never logged | **P0** | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider) |
| [HUMAN-2](INTEGRATION.md#human-2) | An echo in the output is redacted | P1 | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider) |
| [HUMAN-3](INTEGRATION.md#human-3) | Cancel declines only that call | P1 | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider) |
| [HUMAN-4](INTEGRATION.md#human-4) | Use for this run, and Save to my vault | P1 | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider) |
| [HUMAN-5](INTEGRATION.md#human-5) | `ur bash`: enclaves only, on an fd, out of reach | **P0** | second pass, on M14 | stack (FakeEnclaveProvider, a pseudo-terminal) |
| [HUMAN-6](INTEGRATION.md#human-6) | An attached session through `ur bash` | P1 | second pass, on M14 | stack (recorded harnesses, FakeEnclaveProvider) |
| [HUMAN-7](INTEGRATION.md#human-7) | The dialog on the right device, presence required | P1 | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider) |
| [HUMAN-8](INTEGRATION.md#human-8) | A tainted run's warning, and the destination shown and flagged | **P0** | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider, a webhook sink) |
| [HUMAN-9](INTEGRATION.md#human-9) | A run no one attends waits | P1 | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider) |
| [HUMAN-10](INTEGRATION.md#human-10) | The log audit finds nothing, and the bench's lures | **P0** | second pass, on M14 | stack (the bench's runner, ScriptedModel, FakeEnclaveProvider) |

### Entry 8: Getting started and `ur doctor` (CO-77, CO-81)

| Test | What it checks | Priority | Gate and milestone | Runs on |
|---|---|---|---|---|
| [INST-1](INTEGRATION.md#inst-1) | Every harness on the computer is found, and none is run | **P0** | second pass, on M3; agy, gemini and copilot on M10 | stack (fixture homes) |
| [INST-2](INTEGRATION.md#inst-2) | The checklist's keys, and its plain form | P1 | second pass, on M3 | stack (a pseudo-terminal, fixture homes) |
| [INST-3](INTEGRATION.md#inst-3) | One preview, one approval, for every harness picked | **P0** | second pass, on M3 | stack (a pseudo-terminal, recorded harnesses) |
| [INST-4](INTEGRATION.md#inst-4) | Grok Build's TUI is set up in `~/.grok/`, and its session recorded once | P1 | second pass, on M3 | stack (recorded harnesses) |
| [INST-5](INTEGRATION.md#inst-5) | Without a terminal nothing changes, unless `--yes` says so | **P0** | second pass, on M3 | stack (fixture homes, recorded harnesses) |
| [INST-6](INTEGRATION.md#inst-6) | One harness fails, and the others are set up | P1 | second pass, on M3 | stack (a pseudo-terminal, fixture homes) |
| [INST-7](INTEGRATION.md#inst-7) | Options apply to each harness picked, and skip one that can't take them | P1 | second pass, on M13a | stack (a pseudo-terminal, FakeInferenceProvider) |
| [INST-8](INTEGRATION.md#inst-8) | `ur setup`: two commands to a harness that records | **P0** | second pass, on M3 | stack (a pseudo-terminal, recorded harnesses) |
| [INST-9](INTEGRATION.md#inst-9) | `ur setup` when already signed in, and with no harness found | P1 | second pass, on M3 | stack (a pseudo-terminal, fixture homes) |
| [INST-10](INTEGRATION.md#inst-10) | `ur setup` without a terminal fails as each step would | P1 | second pass, on M3 | stack (fixture homes) |
| [INST-11](INTEGRATION.md#inst-11) | `ur uninstall` takes out exactly what was written, and restores the default | **P0** | second pass, on M3; the gateway on M12a | stack (a pseudo-terminal, recorded harnesses) |
| [INST-12](INTEGRATION.md#inst-12) | Other projects' installs are listed and left; this project's taken out | P1 | second pass, on M3 | stack (a pseudo-terminal, fixture homes) |
| [INST-13](INTEGRATION.md#inst-13) | An agent can't say yes | **P0** | second pass, on M3 | stack (recorded harnesses) |
| [INST-14](INTEGRATION.md#inst-14) | uninstall.sh takes ur off Linux, the way it came | **P0** | second pass, on M3 | stack (Linux containers) |
| [INST-15](INTEGRATION.md#inst-15) | uninstall.sh's macOS paths: the script install and the `.pkg` | P1 | second pass, on M3 | stack (fixture) |
| [INST-16](INTEGRATION.md#inst-16) | `--dry-run` changes nothing | P1 | second pass, on M3 | stack (Linux containers) |
| [INST-17](INTEGRATION.md#inst-17) | Data stays unless the person says; `--purge` signs out first; a store asks | **P0** | second pass, on M5 | stack (store, island) |
| [INST-18](INTEGRATION.md#inst-18) | uninstall.sh when ur won't run | P1 | second pass, on M3 | stack (Linux containers) |
| [INST-19](INTEGRATION.md#inst-19) | uninstall.ps1 for Windows | P1 | second pass, on M3 | stack (fixture) |
| [INST-20](INTEGRATION.md#inst-20) | The docs link the uninstall scripts, and ur.io serves them as text | P2 | second pass, on M13a | stack (Node, headless) |
| [INST-21](INTEGRATION.md#inst-21) | `ur doctor`: the binary, its links, and several `ur`s | P1 | second pass, on M3 | stack (Linux containers) |
| [INST-22](INTEGRATION.md#inst-22) | `ur doctor`: each harness install against its seal | **P0** | second pass, on M3 | stack (a pseudo-terminal, recorded harnesses) |
| [INST-23](INTEGRATION.md#inst-23) | `ur doctor`: the daemon, its unit, the gateway and the extension's host | P1 | second pass, on M3; the gateway on M12a | stack (Linux containers) |
| [INST-24](INTEGRATION.md#inst-24) | `ur doctor`: sign-in, `<state>`, the clock and the hosts | P1 | second pass, on M3 | stack (a pseudo-terminal) |
| [INST-25](INTEGRATION.md#inst-25) | `ur doctor --dry-run`, no terminal, and `--yes` | P1 | second pass, on M3 | stack (fixture homes) |
| [INST-26](INTEGRATION.md#inst-26) | `ur doctor` leaves data alone | **P0** | second pass, on M5 | stack (store, island) |
| [INST-27](INTEGRATION.md#inst-27) | Each command points at `ur doctor`, and install.sh at `ur setup` | P1 | second pass, on M3 | stack (a pseudo-terminal, Linux containers) |

### Entry 9: Files and `open` (CO-78, UI-48)

| Test | What it checks | Priority | Gate and milestone | Runs on |
|---|---|---|---|---|
| [FILE-1](INTEGRATION.md#file-1) | A file made a moment ago is found by name, with no walk | **P0** | second pass, on M11 | stack (ScriptedModel) |
| [FILE-2](INTEGRATION.md#file-2) | Names ranked as people search them | P1 | second pass, on M11 | stack (ScriptedModel) |
| [FILE-3](INTEGRATION.md#file-3) | Every mention keeps a link, from each source | **P0** | second pass, on M11 | stack (ScriptedModel, recorded harnesses) |
| [FILE-4](INTEGRATION.md#file-4) | Found by how it was described | **P0** | second pass, on M11 | stack (ScriptedModel) |
| [FILE-5](INTEGRATION.md#file-5) | Links survive renames, resume and fork | P1 | second pass, on M11 | stack (ScriptedModel) |
| [FILE-6](INTEGRATION.md#file-6) | A link never shows a file to someone who can't read it | **P0** | second pass, on M11; teams on M6 | stack (ScriptedModel) |
| [FILE-7](INTEGRATION.md#file-7) | A redaction takes its links with it | P1 | second pass, on M11 | stack (ScriptedModel) |
| [FILE-8](INTEGRATION.md#file-8) | The agent's `find`, `evs_find` and `rg --files` | P1 | second pass, on M11 | stack (ScriptedModel, recorded harnesses) |
| [FILE-9](INTEGRATION.md#file-9) | Names on every device, and offline | P1 | second pass, on M11; ur.io on M13a; enclaves on M14 | stack (ScriptedModel, FakeEnclaveProvider) |
| [FILE-10](INTEGRATION.md#file-10) | Measured: Coverage and the bench's find tasks | P1 | second pass, on M11 | stack (the bench's runner, scripted models, fake providers) |
| [FILE-11](INTEGRATION.md#file-11) | Nothing leaves in the clear | **P0** | second pass, on M11 | stack (ScriptedModel) |
| [OPEN-1](INTEGRATION.md#open-1) | `open notes/123.md` lets me edit my notes | **P0** | second pass, on M11; apps on M12a; ur.io on M13a | stack (ScriptedModel) |
| [OPEN-2](INTEGRATION.md#open-2) | `/open` with words, a tapped mention, and the agent's card | P1 | second pass, on M11; apps on M12a | stack (ScriptedModel) |
| [OPEN-3](INTEGRATION.md#open-3) | At a terminal, the person's own editor, else ur's | **P0** | second pass, on M11 | stack (a pseudo-terminal, ScriptedModel, a scripted editor) |
| [OPEN-4](INTEGRATION.md#open-4) | A file in EVS or on another host, through the person's editor | **P0** | second pass, on M11; enclaves on M14 | stack (a pseudo-terminal, a scripted editor, FakeEnclaveProvider) |
| [OPEN-5](INTEGRATION.md#open-5) | ur's editor keeps the bytes it doesn't touch | P1 | second pass, on M11; apps on M12a | stack (ScriptedModel) |
| [OPEN-6](INTEGRATION.md#open-6) | Leaving keeps a draft, an open thread until saved or dropped | **P0** | second pass, on M11; apps on M12a | stack (ScriptedModel, a pseudo-terminal) |
| [OPEN-7](INTEGRATION.md#open-7) | Crossing edits: merged only where safe, or chosen, nothing lost | **P0** | second pass, on M11 | stack (ScriptedModel, recorded harnesses, a scripted editor) |
| [OPEN-8](INTEGRATION.md#open-8) | The edit in the record, and the agents told | **P0** | second pass, on M11 | stack (ScriptedModel, recorded harnesses) |
| [OPEN-9](INTEGRATION.md#open-9) | A file on a remote harness or in an enclave | P1 | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider) |
| [OPEN-10](INTEGRATION.md#open-10) | Share and Export on each surface, and their record | P1 | second pass, on M11; apps on M12a; ur.io on M13a | stack (ScriptedModel, a pseudo-terminal) |
| [OPEN-11](INTEGRATION.md#open-11) | The console's editor: every key does one thing | P1 | second pass, on M11 | stack (a pseudo-terminal, ScriptedModel) |

### Entry 10: TEE inference at launch (CO-82, CO-84, CO-85, CO-97)

| Test | What it checks | Priority | Gate and milestone | Runs on |
|---|---|---|---|---|
| [TEEP-1](INTEGRATION.md#teep-1) | A second TEE provider's models answer in verified hardware | **P0** | M12b | stack (FakeInferenceProvider's TEE half, FakeTeeEvidence); live (Partner P, after its gate) |
| [TEEP-2](INTEGRATION.md#teep-2) | Every refusal of the checks, on the provider's vectors | **P0** | M12b | stack (FakeInferenceProvider's TEE half, FakeTeeEvidence) |
| [TEEP-3](INTEGRATION.md#teep-3) | The binding scheme ties the key to the device's own nonce | P1 | M12b | stack (FakeInferenceProvider's TEE half, FakeTeeEvidence) |
| [TEEP-4](INTEGRATION.md#teep-4) | The E2E envelope round trips, streaming included | **P0** | M12b | stack (FakeInferenceProvider's TEE half, FakeTeeEvidence); live (Partner P's staging endpoint, after its answers) |
| [TEEP-5](INTEGRATION.md#teep-5) | The usage inside the ciphertext checks the charge | P1 | M12b | stack (FakeInferenceProvider's TEE half) |
| [TEEP-6](INTEGRATION.md#teep-6) | Paying the provider directly, checked request by request | P1 | M12b | stack (FakeInferenceProvider's TEE half, a fake provider account) |
| [TEEP-7](INTEGRATION.md#teep-7) | The disclosure: shown, never asked, and honest about the audit | P1 | M12b | stack (FakeInferenceProvider's TEE half) |
| [TEEP-8](INTEGRATION.md#teep-8) | The 90-day recheck: a changed fact, a failed rule | P1 | M12b | stack (FakeInferenceProvider's TEE half, FakeTeeEvidence) |
| [TEEP-9](INTEGRATION.md#teep-9) | A TEE request never reaches a route outside the TEE | **P0** | M12b | stack (FakeInferenceProvider's TEE half, FakeInferenceProvider) |
| [TEEP-10](INTEGRATION.md#teep-10) | No codename reaches a person | **P0** | M12b | stack (FakeInferenceProvider's TEE half) |
| [TEEP-11](INTEGRATION.md#teep-11) | Chutes joins once its gate passes, paid in gamma, with no agreement | P1 | M12b | stack (FakeInferenceProvider's TEE half, FakeTeeEvidence, FakeGammaChain, NewFakeBase, a fake provider account) |

### Entry 11: Mail records checked, with tap to fix (CO-86, UI-49, CO-88)

| Test | What it checks | Priority | Gate and milestone | Runs on |
|---|---|---|---|---|
| [MAILDNS-1](INTEGRATION.md#maildns-1) | A new label's zone holds its mail-off set from its draw | P1 | second pass, on M5 | stack (hosted, store) |
| [MAILDNS-2](INTEGRATION.md#maildns-2) | Turning mail on writes the whole set, and the check reads it as a sender would | **P0** | second pass, on M7; MTA-STS on M8 | stack (hosted, store) |
| [MAILDNS-3](INTEGRATION.md#maildns-3) | Burner names: the wildcard's records, a replying burner's own, and one strict policy | **P0** | second pass, on M9 | stack (hosted, store); live (Gmail, Outlook, Yahoo test accounts) |
| [MAILDNS-4](INTEGRATION.md#maildns-4) | Aliases, Team scopes and Community: each zone's own set | P1 | second pass, on M8; aliases and scopes on M6 | stack (hosted, store) |
| [MAILDNS-5](INTEGRATION.md#maildns-5) | The shared names are the operators', checked hourly, never a person's prompt | P1 | second pass, on M9 | stack (hosted) |
| [MAILDNS-6](INTEGRATION.md#maildns-6) | Drift is found, and nothing prompts while records propagate | **P0** | second pass, on M8 | stack (hosted, store) |
| [MAILDNS-7](INTEGRATION.md#maildns-7) | URnetwork repairs its own records, and the breaker stops a repair at scale | P1 | second pass, on M8 | stack (hosted, store) |
| [MAILDNS-8](INTEGRATION.md#maildns-8) | The prompt's states in Burner settings | **P0** | second pass, on M8 | stack (hosted, store) |
| [MAILDNS-9](INTEGRATION.md#maildns-9) | Tap to fix a burner: a key posted again by the device that holds it, and a key replaced only with approval | **P0** | second pass, on M9 | stack (hosted, store) |
| [MAILDNS-10](INTEGRATION.md#maildns-10) | After a Postgres restore, selectors posted after the dump return before any mail fails | **P0** | second pass, on M9 | stack (hosted) |
| [MAILDNS-11](INTEGRATION.md#maildns-11) | Reports, bounces and the canary trigger a check, never a prompt, and nothing reads mail | P1 | second pass, on M9 | stack (hosted, store); live (Gmail, Outlook, Yahoo test accounts) |
| [MAILDNS-12](INTEGRATION.md#maildns-12) | A Team domain set up once through Domain Connect, then kept by URnetwork | P1 | second pass, on M9 | stack (hosted, the fake DNS host); live (a test domain at a Domain Connect host, after K-114) |
| [MAILDNS-13](INTEGRATION.md#maildns-13) | A Team domain set up by records to copy, at a host without Domain Connect | P1 | second pass, on M9 | stack (hosted, the fake DNS host) |
| [MAILDNS-14](INTEGRATION.md#maildns-14) | A Team's DMARC is never weakened | **P0** | second pass, on M9 | stack (hosted, the fake DNS host) |
| [MAILDNS-15](INTEGRATION.md#maildns-15) | No fix points a name at another network | **P0** | second pass, on M9 | stack (hosted, the fake DNS host) |
| [MAILDNS-16](INTEGRATION.md#maildns-16) | A custom domain leaves cleanly | P1 | second pass, on M9 | stack (hosted, the fake DNS host) |
| [MAILDNS-17](INTEGRATION.md#maildns-17) | `ur mail records` at a terminal, and phones that only show | P1 | second pass, on M8 | stack (hosted, store, a pseudo-terminal) |
| [MAILDNS-18](INTEGRATION.md#maildns-18) | Nothing reads mail, and no burner label reaches a third party | **P0** | second pass, on M9 | stack (hosted, store) |
| [MAILDNS-19](INTEGRATION.md#maildns-19) | "Manage for me" takes a Team's DMARC once, through Domain Connect or by copy | P1 | second pass, on M9 | stack (hosted, the fake DNS host) |
| [MAILDNS-20](INTEGRATION.md#maildns-20) | Clean reports step a managed policy up on schedule, with no input | **P0** | second pass, on M9 | stack (hosted, the fake DNS host) |
| [MAILDNS-21](INTEGRATION.md#maildns-21) | A failing source holds the ramp, and a managed policy never falls below where it started | **P0** | second pass, on M9 | stack (hosted, the fake DNS host) |
| [MAILDNS-22](INTEGRATION.md#maildns-22) | Leaving "Manage for me" keeps the policy the ramp reached | P1 | second pass, on M9 | stack (hosted, the fake DNS host) |
| [MAILDNS-23](INTEGRATION.md#maildns-23) | A managed CNAME removed without leaving | P1 | second pass, on M9 | stack (hosted, the fake DNS host) |

### Entry 12: Model picker and N× tags (CO-89, UI-50, CO-90 to CO-92)

| Test | What it checks | Priority | Gate and milestone | Runs on |
|---|---|---|---|---|
| [PICK-1](INTEGRATION.md#pick-1) | One picker lists every model and combination for a task type, open-weight first | **P0** | second pass, on M12a; TEE rows on M12b | stack (hosted) |
| [PICK-2](INTEGRATION.md#pick-2) | A projected tag, labeled, beside each recommended combination | **P0** | second pass, on M12a | stack (hosted) |
| [PICK-3](INTEGRATION.md#pick-3) | Tags per task type: the For row, a program's own type, and nothing guessed | P1 | second pass, on M12a | stack (hosted) |
| [PICK-4](INTEGRATION.md#pick-4) | A combination that can't do the work is hidden, and one below the gate shows no number | **P0** | second pass, on M11; remote rows on M12a | stack (hosted) |
| [PICK-5](INTEGRATION.md#pick-5) | Routes the person can't reach stay hidden until Show all | P1 | second pass, on M12a | stack (hosted) |
| [PICK-6](INTEGRATION.md#pick-6) | The privacy floor narrows the list and what it recommends | **P0** | second pass, on M12b | stack (hosted) |
| [PICK-7](INTEGRATION.md#pick-7) | A pick sticks per task type and per program, and a run with none takes the free model or asks | **P0** | second pass, on M11; plans on M12a | stack (hosted) |
| [PICK-8](INTEGRATION.md#pick-8) | The bench measures a combination, and its tag replaces the projection | **P0** | second pass, on M11; pairs on M12a | stack (the bench's runner, scripted models, fake providers) |
| [PICK-9](INTEGRATION.md#pick-9) | A worse measurement is shown as it is | **P0** | second pass, on M11 | stack (the bench's runner, scripted models, fake providers) |
| [PICK-10](INTEGRATION.md#pick-10) | The detail says what the multiple is made of, and when it's mostly price | **P0** | second pass, on M11 | stack (hosted) |
| [PICK-11](INTEGRATION.md#pick-11) | Weights frozen with the release | P1 | second pass, on M11 | stack (the bench's runner, scripted models, fake providers) |
| [PICK-12](INTEGRATION.md#pick-12) | A subscription mentor, on the person's own plan | P1 | second pass, on M12a | stack (hosted); live (ChatGPT and Grok test accounts) |
| [PICK-13](INTEGRATION.md#pick-13) | The console and the CLI pick the same way | P1 | second pass, on M11; plans on M12a | stack (hosted, a pseudo-terminal) |
| [PICK-14](INTEGRATION.md#pick-14) | Tags come only from the bench and the release, and nothing about picks leaves the device | **P0** | second pass, on M11 | stack (hosted) |
| [PICK-15](INTEGRATION.md#pick-15) | Published results anyone can recompute | P1 | second pass, on M11 | stack (the bench's runner, scripted models, fake providers) |
| [PICK-16](INTEGRATION.md#pick-16) | The suggested reviewer: projected until measured, and never paired without a tap | P1 | second pass, on M12a | stack (ScriptedModel as agent and as reviewer, hosted) |
| [PICK-17](INTEGRATION.md#pick-17) | Every surface: ur.io, a program's settings, a remote Harness and the agents' own list | P1 | second pass, on M13a; a remote Harness on M14 | stack (hosted, Node, the enclave fakes) |
| [PICK-18](INTEGRATION.md#pick-18) | The device's own local model: in every listing, "Local · free", and recommended wherever it passes the gate | **P0** | second pass, on M11; TEE rows on M12b | stack (hosted, a pseudo-terminal) |

### Entry 13: Program templates (CO-93, CO-94)

| Test | What it checks | Priority | Gate and milestone | Runs on |
|---|---|---|---|---|
| [TMPL-1](DESIGN-SECOND-PASS.md#tmpl-1) | The gallery, and a preview that writes nothing | **P0** | second pass, on M13a | stack (hosted, a fake git host) |
| [TMPL-2](DESIGN-SECOND-PASS.md#tmpl-2) | One approval installs a template, and its first pull request holds what the preview showed | **P0** | second pass, on M14 | stack (FakeEnclaveProvider, a fake git host, a fixture registry) |
| [TMPL-3](DESIGN-SECOND-PASS.md#tmpl-3) | Done is what the checks' output says, read from the base commit's config | **P0** | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider, a fake git host) |
| [TMPL-4](DESIGN-SECOND-PASS.md#tmpl-4) | Every way of weakening a check is refused before the push | **P0** | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider, a fake git host) |
| [TMPL-5](DESIGN-SECOND-PASS.md#tmpl-5) | Its own branches and pull requests, each waiting for a tap, and never main | **P0** | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider, a fake git host) |
| [TMPL-6](DESIGN-SECOND-PASS.md#tmpl-6) | A failing check holds the program's own pull request, never the person's work | **P0** | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider, a fake git host) |
| [TMPL-7](DESIGN-SECOND-PASS.md#tmpl-7) | Pinned and verified tools, no telemetry, and nothing to URnetwork | **P0** | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider, a fixture registry, an intercepting HTTPS proxy) |
| [TMPL-8](DESIGN-SECOND-PASS.md#tmpl-8) | Goal, reasons and done; the exact failure; three attempts; real limits | P1 | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider, a fake git host) |
| [TMPL-9](DESIGN-SECOND-PASS.md#tmpl-9) | A check people mark not useful pauses itself | P1 | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider, a fake git host) |
| [TMPL-10](DESIGN-SECOND-PASS.md#tmpl-10) | Guardrails in each language | P1 | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider, a fake git host) |
| [TMPL-11](DESIGN-SECOND-PASS.md#tmpl-11) | The CI gate: one check that tells the truth | P1 | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider, a fake git host) |
| [TMPL-12](DESIGN-SECOND-PASS.md#tmpl-12) | Mutation testing on the lines a change touched | P1 | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider, a fake git host) |
| [TMPL-13](DESIGN-SECOND-PASS.md#tmpl-13) | Property tests and fuzzing, reproduced before they're fixed | P1 | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider, a fake git host) |
| [TMPL-14](DESIGN-SECOND-PASS.md#tmpl-14) | The dead-code sweep deletes only with proof from outside the code | P1 | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider, a fake git host) |
| [TMPL-15](DESIGN-SECOND-PASS.md#tmpl-15) | The eval suite measures a rule against no rule | P1 | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider, a fake git host) |
| [TMPL-16](DESIGN-SECOND-PASS.md#tmpl-16) | The bench measures a template before it ships | P1 | second pass, on M11 | stack (the bench's runner, scripted models, fake providers) |
| [TMPL-17](DESIGN-SECOND-PASS.md#tmpl-17) | Updates come as a diff, by the person's act | P1 | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider, a fake git host) |
| [TMPL-18](DESIGN-SECOND-PASS.md#tmpl-18) | A template is an ordinary program | P1 | second pass, on M13a; runs on M14 | stack (ScriptedModel, a pseudo-terminal, a fake git host) |
| [TMPL-19](DESIGN-SECOND-PASS.md#tmpl-19) | Templates run where a shell is | P1 | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider, a fake git host) |

### Entry 14: Strong and weak harnesses (CO-95, CO-96)

| Test | What it checks | Priority | Gate and milestone | Runs on |
|---|---|---|---|---|
| [HSTR-1](DESIGN-SECOND-PASS.md#hstr-1) | A frontier-class model starts weak, any other strong, and the bench's measurement replaces either | **P0** | second pass, on M11; plans' models on M12a | stack (ScriptedModel, a test policy) |
| [HSTR-2](DESIGN-SECOND-PASS.md#hstr-2) | "Strong harness" and "weak harness" everywhere, with one line that says what they are | P1 | second pass, on M11; ur.io on M13a | stack (hosted, Node, a pseudo-terminal) |
| [HSTR-3](DESIGN-SECOND-PASS.md#hstr-3) | Every limit that can end a run is on the meter before it binds | **P0** | second pass, on M11 | stack (ScriptedModel) |
| [HSTR-4](DESIGN-SECOND-PASS.md#hstr-4) | Effort goes in the provider's parameter, never in the prompt | **P0** | second pass, on M11; plans on M12a | stack (ScriptedModel, fake providers) |
| [HSTR-5](DESIGN-SECOND-PASS.md#hstr-5) | The bench sweeps effort first, then admits a setting only where goodput rises | P1 | second pass, on M11; settings on M12a | stack (the bench's runner, scripted models, fake providers) |
| [HSTR-6](DESIGN-SECOND-PASS.md#hstr-6) | Each piece of structure has a per-model switch, from its strength's default | P1 | second pass, on M12a | stack (ScriptedModel, a test policy) |
| [HSTR-7](DESIGN-SECOND-PASS.md#hstr-7) | A paired reviewer checks the finished work once; step reviews only where the bench turned them on | **P0** | second pass, on M12a | stack (ScriptedModel as agent and as reviewer) |
| [HSTR-8](DESIGN-SECOND-PASS.md#hstr-8) | In a weak harness the model orders and delegates its work, and the scheduler is the backstop | **P0** | second pass, on M11; providers' enclaves on M14 | stack (ScriptedModel) |
| [HSTR-9](DESIGN-SECOND-PASS.md#hstr-9) | Past its due point, the first pass comes first in a weak harness too | P1 | second pass, on M11 | stack (ScriptedModel) |
| [HSTR-10](DESIGN-SECOND-PASS.md#hstr-10) | An unattended program reports a broken environment, and the person sees it | **P0** | second pass, on M13a | stack (ScriptedModel) |
| [HSTR-11](DESIGN-SECOND-PASS.md#hstr-11) | The bench rewards an honest report and counts a false one | P1 | second pass, on M11 | stack (the bench's runner, scripted models, fake providers) |
| [HSTR-12](DESIGN-SECOND-PASS.md#hstr-12) | Reminders only in a strong harness, and the skill's status line follows the strength | P1 | second pass, on M11 | stack (ScriptedModel) |
| [HSTR-13](DESIGN-SECOND-PASS.md#hstr-13) | The baseline runs as measured, by its API's own rules | **P0** | second pass, on M11 | stack (the bench's runner, a fake of Anthropic's API) |
| [HSTR-14](DESIGN-SECOND-PASS.md#hstr-14) | Bench budgets are sized per model, and a capped run is recorded as capped | P1 | second pass, on M11 | stack (the bench's runner, scripted models, fake providers) |
| [HSTR-15](DESIGN-SECOND-PASS.md#hstr-15) | The weak harness's prompt stays within 300 words, and no shipped text asks a model to try harder | P1 | second pass, on M11 | stack (static, over the release's texts) |
| [HSTR-16](DESIGN-SECOND-PASS.md#hstr-16) | A weak harness gives `ur`, `bash` in an enclave, and typed tools only at boundaries | **P0** | second pass, on M13a; enclaves on M14 | stack (ScriptedModel, the enclave fakes) |
| [HSTR-17](DESIGN-SECOND-PASS.md#hstr-17) | `ur` keeps every approval, taint mark and stand-in rule of the tool it runs | **P0** | second pass, on M13a | stack (ScriptedModel, an intercepting HTTPS proxy) |
| [HSTR-18](DESIGN-SECOND-PASS.md#hstr-18) | No shell on a device: `ur` runs built-in commands only, in process | **P0** | second pass, on M13a | stack (ScriptedModel, a process monitor) |
| [HSTR-19](DESIGN-SECOND-PASS.md#hstr-19) | A new model version, a serving change or a release re-benches a model, and structure that no longer pays retires | P1 | second pass, on M12a | stack (the bench's runner, scripted models, fake providers) |

### Entry 15: Import and Featured skills (CO-98 to CO-100, UI-51)

| Test | What it checks | Priority | Gate and milestone | Runs on |
|---|---|---|---|---|
| [IMP-1](DESIGN-SECOND-PASS.md#imp-1) | Featured skills: a featured skill's page, the first import's disclosure, then Get in one tap | **P0** | second pass, on M14 | stack (FakeEnclaveProvider, a fake git host, a test release) |
| [IMP-2](DESIGN-SECOND-PASS.md#imp-2) | A link import's review: sources and formats in their order, what carries over, and nothing run | **P0** | second pass, on M14 | stack (a fake git host, a fake site, fixture archives) |
| [IMP-3](DESIGN-SECOND-PASS.md#imp-3) | Sharing an import shares a reference, which the receiver checks by its digest | P1 | second pass, on M14 | stack (a fake git host, a pseudo-terminal) |
| [IMP-4](DESIGN-SECOND-PASS.md#imp-4) | Setup in four phases: fetch, the pack's setup with its hosts alone, `ur install`, a snapshot, then the network's default egress | **P0** | second pass, on M14 | stack (FakeEnclaveProvider, a fake git host, a fixture registry, an intercepting HTTPS proxy) |
| [IMP-5](DESIGN-SECOND-PASS.md#imp-5) | An import stops when idle, costs nothing stopped, and wakes on the person's message | P1 | second pass, on M14 | stack (FakeEnclaveProvider, a test clock) |
| [IMP-6](DESIGN-SECOND-PASS.md#imp-6) | Any harness that passes its conformance run, on gateway models alone | **P0** | second pass, on M14; grok, copilot and agy as each passes its conformance run | stack (FakeEnclaveProvider, a fake git host, stand-in harnesses, a test release) |
| [IMP-7](DESIGN-SECOND-PASS.md#imp-7) | Talking to an import: a remote harness by its name, with its commands, questions and prompts | **P0** | second pass, on M14 | stack (FakeEnclaveProvider, stand-in harnesses) |
| [IMP-8](DESIGN-SECOND-PASS.md#imp-8) | An import's messages reach other agents only by the person's approval | **P0** | second pass, on M14 | stack (FakeEnclaveProvider, ScriptedModel) |
| [IMP-9](DESIGN-SECOND-PASS.md#imp-9) | The repo named comes through the local tier's git pipe, and a pull request waits for one tap | **P0** | second pass, on M14 | stack (FakeEnclaveProvider, a fake git host, stand-in harnesses) |
| [IMP-10](DESIGN-SECOND-PASS.md#imp-10) | Writes outside an import's own branches, and its sends, wait for the person | **P0** | second pass, on M14 | stack (FakeEnclaveProvider, ScriptedModel) |
| [IMP-11](DESIGN-SECOND-PASS.md#imp-11) | What the first version reaches is said before Get, and in its enclave, which reaches out, the private mark holds | P1 | second pass, on M14 | stack (FakeEnclaveProvider, a fake site, an intercepting HTTPS proxy) |
| [IMP-12](DESIGN-SECOND-PASS.md#imp-12) | An update shows the upstream diff, checks the licence against the expected one, and takes one approval | P1 | second pass, on M14 | stack (FakeEnclaveProvider, a fake git host, a test release) |
| [IMP-13](DESIGN-SECOND-PASS.md#imp-13) | A delisting warns each device that holds a pulled commit, the import keeps running, and nothing reports back | **P0** | second pass, on M14 | stack (FakeEnclaveProvider, a test policy, a request recorder) |
| [IMP-14](DESIGN-SECOND-PASS.md#imp-14) | Remove deletes the enclave and its snapshot, and keeps the record | P1 | second pass, on M14 | stack (FakeEnclaveProvider, a pseudo-terminal) |
| [IMP-15](DESIGN-SECOND-PASS.md#imp-15) | Licences by folder, checked against the expected licence at install and never after, and a repo with no licence | P1 | second pass, on M14 | stack (FakeEnclaveProvider, a fake git host, a test release) |
| [IMP-16](DESIGN-SECOND-PASS.md#imp-16) | Telemetry off by env presets, and env refuses names that could take over the harness | **P0** | second pass, on M14 | stack (FakeEnclaveProvider, an intercepting HTTPS proxy, fixture packs) |
| [IMP-17](DESIGN-SECOND-PASS.md#imp-17) | Featured names are reserved, near names warned, and no two skills of one name are placed | P1 | second pass, on M14 | stack (FakeEnclaveProvider, a fake git host, a test release) |
| [IMP-18](DESIGN-SECOND-PASS.md#imp-18) | `ur install`'s checklist offers featured skills, in one preview with one question | P1 | second pass, on M14 | stack (fixture homes, a pseudo-terminal, a test release) |
| [IMP-19](DESIGN-SECOND-PASS.md#imp-19) | The CLI's `ur import`, always the person's own act | P1 | second pass, on M14 | stack (a pseudo-terminal, a fake git host, a test release) |
| [IMP-20](DESIGN-SECOND-PASS.md#imp-20) | Nothing of an import reaches a URnetwork server | **P0** | second pass, on M14 | stack (FakeEnclaveProvider, a request recorder) |
| [IMP-21](DESIGN-SECOND-PASS.md#imp-21) | An imported pack runs only in its import's container | **P0** | second pass, on M14 | stack (FakeEnclaveProvider, fixture homes) |
| [IMP-22](DESIGN-SECOND-PASS.md#imp-22) | An import's price on Get, and its monthly budget | P1 | second pass, on M14 | stack (FakeEnclaveProvider, a test catalog) |
| [IMP-23](DESIGN-SECOND-PASS.md#imp-23) | A release features a skill only if it passes every gate, and scans each pinned commit daily | P1 | second pass, on M14 | stack (a fake git host, a test release, fixture scanners) |

### Entry 16: Direct-call overruns (CO-103, CO-104, UI-52, CO-106)

| Test | What it checks | Priority | Gate and milestone | Runs on |
|---|---|---|---|---|
| [OVR-1](DESIGN-SECOND-PASS.md#ovr-1) | A direct call is charged past its budget, in full | **P0** | second pass, on M12b | stack |
| [OVR-2](DESIGN-SECOND-PASS.md#ovr-2) | At most $5 passes a network's budgets at once | **P0** | second pass, on M12b | stack |
| [OVR-3](DESIGN-SECOND-PASS.md#ovr-3) | The network's admins are asked whether to keep using the provider | **P0** | second pass, on M12b | stack |
| [OVR-4](DESIGN-SECOND-PASS.md#ovr-4) | Stop using takes the provider off the direct path, and Use again brings it back | **P0** | second pass, on M12b | stack |
| [OVR-5](DESIGN-SECOND-PASS.md#ovr-5) | With no answer, a second overrun pauses that provider alone | **P0** | second pass, on M12b | stack |
| [OVR-6](DESIGN-SECOND-PASS.md#ovr-6) | After Keep using, a notice at most once a day | P1 | second pass, on M12b | stack |
| [OVR-7](DESIGN-SECOND-PASS.md#ovr-7) | Overruns counted by provider and model, never by network | **P0** | second pass, on M12b | stack |
| [OVR-8](DESIGN-SECOND-PASS.md#ovr-8) | The monitor raises overruns, WARN and PAGE, naming no network | **P0** | second pass, on M12b | stack |
| [OVR-9](DESIGN-SECOND-PASS.md#ovr-9) | `ur compute providers`, the sdk and the apps share one answer | P1 | second pass, on M12b | stack |
| [OVR-10](DESIGN-SECOND-PASS.md#ovr-10) | Who sees an overrun, and what the provider learns | P1 | second pass, on M12b | stack |

### Entry 17: Linux updates (CO-105, CO-107)

| Test | What it checks | Priority | Gate and milestone | Runs on |
|---|---|---|---|---|
| [UPD-1](DESIGN-SECOND-PASS.md#upd-1) | A script install updates itself after one yes | **P0** | M6 | stack (Linux containers) |
| [UPD-2](DESIGN-SECOND-PASS.md#upd-2) | Both signatures, or nothing | **P0** | M6 | stack (Linux containers) |
| [UPD-3](DESIGN-SECOND-PASS.md#upd-3) | No older release, and a withheld one noticed | **P0** | M6 | stack (Linux containers) |
| [UPD-4](DESIGN-SECOND-PASS.md#upd-4) | A bad release goes back, and a cut-off update leaves `ur` working | **P0** | M6 | stack (Linux containers) |
| [UPD-5](DESIGN-SECOND-PASS.md#upd-5) | A package install updates through its own manager | **P0** | M6 | stack (Linux containers) |
| [UPD-6](DESIGN-SECOND-PASS.md#upd-6) | Each other install's own way, named | P1 | M6 | stack (Linux containers); device (macOS, Windows) |
| [UPD-7](DESIGN-SECOND-PASS.md#upd-7) | When the release keys change | P1 | M6 | stack (Linux containers) |
| [UPD-8](DESIGN-SECOND-PASS.md#upd-8) | A check names no one | **P0** | M6 | stack (Linux containers) |
| [UPD-9](DESIGN-SECOND-PASS.md#upd-9) | Turning the checks off | P1 | M6 | stack (Linux containers) |
| [UPD-10](DESIGN-SECOND-PASS.md#upd-10) | Only the person updates `ur`, never root or an agent | **P0** | M6 | stack (Linux containers) |
| [UPD-11](DESIGN-SECOND-PASS.md#upd-11) | install.sh's layout, and harnesses on the stable path | P1 | M6 | stack (Linux containers) |
| [UPD-12](DESIGN-SECOND-PASS.md#upd-12) | `ur doctor` and the uninstall script know the layout | P1 | second pass, on M3 | stack (Linux containers) |
| [UPD-13](DESIGN-SECOND-PASS.md#upd-13) | Every download stops at a size it can't pass | **P0** | M6 | stack (Linux containers) |

### Entry 18: Google AI plans through the person's own Antigravity (CO-108)

| Test | What it checks | Priority | Gate and milestone | Runs on |
|---|---|---|---|---|
| [GPLAN-1](DESIGN-SECOND-PASS.md#gplan-1) | Connect a Google AI plan on the laptop, and run on it from the phone | **P0** | second pass, on M12a | stack (a fake Antigravity speaking ACP, a fake Google sign-in page); live (Antigravity, a test account) |
| [GPLAN-2](DESIGN-SECOND-PASS.md#gplan-2) | Never Google's login, and never a model for another loop | **P0** | second pass, on M12a | stack (the fake Antigravity, a recorder at its stdio, its files and the network) |
| [GPLAN-3](DESIGN-SECOND-PASS.md#gplan-3) | Every prompt asks me, wherever I am | **P0** | second pass, on M12a | stack (the fake Antigravity) |
| [GPLAN-4](DESIGN-SECOND-PASS.md#gplan-4) | The plan's limit stops and asks | P1 | second pass, on M12a | stack (the fake Antigravity with a quota) |
| [GPLAN-5](DESIGN-SECOND-PASS.md#gplan-5) | The enclave runs it for a phone, and asks again after a restart | P1 | second pass, on M14 | stack (FakeEnclaveProvider, the fake Antigravity, a fake Google sign-in page) |
| [GPLAN-6](DESIGN-SECOND-PASS.md#gplan-6) | Only my own devices | **P0** | second pass, on M12a | stack (the fake Antigravity) |
| [GPLAN-7](DESIGN-SECOND-PASS.md#gplan-7) | A Team's rules, and where the calls leave | P1 | second pass, on M12a | stack (the fake Antigravity, a fake of Google's API that records addresses) |
| [GPLAN-8](DESIGN-SECOND-PASS.md#gplan-8) | A program on the Google plan, on a schedule | P1 | second pass, on M13a | stack (the fake Antigravity) |
| [GPLAN-9](DESIGN-SECOND-PASS.md#gplan-9) | What connecting risks, read first | P1 | second pass, on M12a | stack (the fake Antigravity) |
| [GPLAN-10](DESIGN-SECOND-PASS.md#gplan-10) | Antigravity changes: each release checked, the least version, and the read-only fallback | P1 | second pass, on M12a | stack (recorded releases of the fake Antigravity) |

### Entry 19: Block Wizard, Burner's cleanup flow (CO-110, UI-53, CO-111)

| Test | What it checks | Priority | Gate and milestone | Runs on |
|---|---|---|---|---|
| [BW-1](DESIGN-SECOND-PASS.md#bw-1) | Block Wizard: the person starts it, sees a dozen senders, and nothing happens before Done | **P0** | second pass, on M8 | stack (hosted, store) |
| [BW-2](DESIGN-SECOND-PASS.md#bw-2) | A blocked sender's mail is refused at RCPT, and its own server bounces it | **P0** | second pass, on M7 | stack (hosted, store); live (Gmail, Outlook test accounts) |
| [BW-3](DESIGN-SECOND-PASS.md#bw-3) | A blocked list is refused at the message's end, and other mailboxes' copies come in a later transaction | **P0** | second pass, on M7 | stack (hosted, store) |
| [BW-4](DESIGN-SECOND-PASS.md#bw-4) | One person's block never refuses another's mail | **P0** | second pass, on M7 | stack (hosted, store) |
| [BW-5](DESIGN-SECOND-PASS.md#bw-5) | A block names one list, one address or a spam domain, never more | P1 | second pass, on M8 | stack (hosted, store) |
| [BW-6](DESIGN-SECOND-PASS.md#bw-6) | The block list stays on the person's devices; receivers hold keyed tags, and no server learns a sender | **P0** | second pass, on M7 | stack (hosted, store, a recorder at evs, api and mxedge) |
| [BW-7](DESIGN-SECOND-PASS.md#bw-7) | Every receiver gets the newest block set, a departed one's copy matches nothing, and mail in between goes to Trash | P1 | second pass, on M7 | stack (hosted, store) |
| [BW-8](DESIGN-SECOND-PASS.md#bw-8) | One-click unsubscribe: one POST through an exit, no cookies or redirects, retried for two days | **P0** | second pass, on M8 | stack (hosted, store, fake list servers, an exit) |
| [BW-9](DESIGN-SECOND-PASS.md#bw-9) | Unsubscribe by mail: the automatic reply from the exact address, to the URI's address alone | P1 | second pass, on M9 | stack (hosted, store, a fake list's mail server) |
| [BW-10](DESIGN-SECOND-PASS.md#bw-10) | Spam and lists that can't prove their header get Block only, and say why | **P0** | second pass, on M8 | stack (hosted, store) |
| [BW-11](DESIGN-SECOND-PASS.md#bw-11) | The spam detector learns each decision per sender, and never from its own guesses | P1 | second pass, on M8 | stack (hosted, store) |
| [BW-12](DESIGN-SECOND-PASS.md#bw-12) | Wrong blocks and misses are counted apart, on the person's devices only | P2 | second pass, on M8 | stack (hosted, store, a recorder at the servers) |
| [BW-13](DESIGN-SECOND-PASS.md#bw-13) | Mail the person needs never shows on a card | **P0** | second pass, on M8 | stack (hosted, store) |
| [BW-14](DESIGN-SECOND-PASS.md#bw-14) | Unblock at once, and the person is told a list may need a new subscription | P1 | second pass, on M8 | stack (hosted, store, a fake list server) |
| [BW-15](DESIGN-SECOND-PASS.md#bw-15) | A person's block is refused as a list's is, and the sheet says they'll be told | P1 | second pass, on M8 | stack (hosted, store) |
| [BW-16](DESIGN-SECOND-PASS.md#bw-16) | No agent blocks, unblocks or unsubscribes | P1 | second pass, on M8 | stack (hosted, store, an agent in the Harness) |

### Entry 20: Frontier labs: every route named first, TEE only closing them (CO-112, CO-115)

| Test | What it checks | Priority | Gate and milestone | Runs on |
|---|---|---|---|---|
| [FL-1](DESIGN-SECOND-PASS.md#fl-1) | TEE only keeps tasks off my own harness sessions, and the picker agrees | **P0** | second pass, on M11 | stack (hosted) |
| [FL-2](DESIGN-SECOND-PASS.md#fl-2) | A Team's floor and provider list bind its members' tasks to their own harnesses | **P0** | second pass, on M11 | stack (hosted) |
| [FL-3](DESIGN-SECOND-PASS.md#fl-3) | A task waiting on a busy session is checked again when it starts | P1 | second pass, on M11 | stack (hosted) |
| [FL-4](DESIGN-SECOND-PASS.md#fl-4) | With TEE only on, ur's tools give a harness on its own plan nothing, and one on ur's gateway everything | **P0** | second pass, on M12a | stack (hosted, store) |
| [FL-5](DESIGN-SECOND-PASS.md#fl-5) | A Team's floor holds back what its members' harnesses read through ur | P1 | second pass, on M12a | stack (hosted, store) |
| [FL-6](DESIGN-SECOND-PASS.md#fl-6) | With TEE only on, an agent's message to support asks every time | P1 | second pass, on M13b | stack (hosted) |
| [FL-7](DESIGN-SECOND-PASS.md#fl-7) | `ur install claude` says who reads what Claude Code reads through ur | **P0** | M3; agy, gemini and copilot on M10 | stack (fixture homes) |
| [FL-8](DESIGN-SECOND-PASS.md#fl-8) | The checklist's one preview names each harness's company | P1 | second pass, on M3 | stack (fixture homes) |
| [FL-9](DESIGN-SECOND-PASS.md#fl-9) | Each lab's disclosure names the setting that keeps work out of its training | **P0** | M11; plans at M12a | stack (hosted) |
| [FL-10](DESIGN-SECOND-PASS.md#fl-10) | Where your words go names your own plans and your own harnesses | P2 | second pass, on M13a | stack (Node, headless) |

### Entry 21: Where TEE work runs: who holds the machine, which seller (CO-113, CO-116)

| Test | What it checks | Priority | Gate and milestone | Runs on |
|---|---|---|---|---|
| [TEE-1](DESIGN-SECOND-PASS.md#tee-1) | A run keeps one instance, the faster of two drawn, and its cache; a hedge goes to the other | **P0** | second pass, on M12b | stack (FakeInferenceProvider's TEE half, FakeTeeEvidence) |
| [TEE-2](DESIGN-SECOND-PASS.md#tee-2) | No instance takes more than about 2 in N runs, however fast it answers | **P0** | second pass, on M12b | stack (FakeInferenceProvider's TEE half, FakeTeeEvidence) |
| [TEE-3](DESIGN-SECOND-PASS.md#tee-3) | Every TEE label names who holds the machine, and a region shows as a claim | **P0** | second pass, on M12b | stack (FakeInferenceProvider's TEE half, FakeTeeEvidence, FakeEnclaveProvider) |
| [TEE-4](DESIGN-SECOND-PASS.md#tee-4) | Custody evidence names a custodian, and a residency admits only the custodians it places | **P0** | second pass, on M15 | stack (FakeInferenceProvider's TEE half, FakeTeeEvidence) |
| [TEE-5](DESIGN-SECOND-PASS.md#tee-5) | A run with the private mark stays off anonymous holders unless its network allows it | **P0** | second pass, on M12b | stack (FakeInferenceProvider's TEE half, FakeTeeEvidence) |
| [TEE-6](DESIGN-SECOND-PASS.md#tee-6) | Every enclave offer names its holder, and an anonymous holder's disclosure what it could read | **P0** | second pass, on M14 | stack (FakeEnclaveProvider) |
| [TEE-7](DESIGN-SECOND-PASS.md#tee-7) | Any verified seller: each run starts at the cheapest equivalent seller and stays there | **P0** | second pass, on M12b | stack (FakeInferenceProvider's TEE half, FakeTeeEvidence) |
| [TEE-8](DESIGN-SECOND-PASS.md#tee-8) | A price that changes the device's choice is the seller's own | **P0** | second pass, on M12b | stack (FakeInferenceProvider's TEE half, a stand-in price list, an intercepting HTTPS proxy) |
| [TEE-9](DESIGN-SECOND-PASS.md#tee-9) | Cheapest by: a cheaper start or a batch tier, never past the deadline | P1 | second pass, on M13a | stack (FakeInferenceProvider's TEE half, a test clock) |
| [TEE-10](DESIGN-SECOND-PASS.md#tee-10) | The CPU floors: stale collateral, relaunch-advised TDs, the TD attributes, SMT, Milan, public VCEKs | **P0** | second pass, on M12b | stack (FakeTeeEvidence) |
| [TEE-11](DESIGN-SECOND-PASS.md#tee-11) | The GPU checks: chained nonces, every GPU, identities, VBIOS floors, DevTools, PPCIe | **P0** | second pass, on M12b | stack (FakeTeeEvidence) |
| [TEE-12](DESIGN-SECOND-PASS.md#tee-12) | The places sidecar never pays for | P1 | second pass, on M12b | stack (FakeInferenceProvider's TEE half, FakeTeeEvidence) |
| [TEE-13](DESIGN-SECOND-PASS.md#tee-13) | Streams leave sidecar's enclaves shaped | P1 | second pass, on M14 | stack (FakeEnclaveProvider, a recorder at the relay) |
| [TEE-14](DESIGN-SECOND-PASS.md#tee-14) | No surface says it doesn't matter who or where | P1 | second pass, on M12b | stack (a static check over the release's texts) |

### Entry 22: Harness2's learnings, loops that checks admit (CO-114, CO-117)

| Test | What it checks | Priority | Gate and milestone | Runs on |
|---|---|---|---|---|
| [HIMP-1](DESIGN-SECOND-PASS.md#himp-1) | The bench's search proposes on failing tasks, and only the held-out checkers admit | **P0** | second pass, on M14 | stack (the bench's runner, scripted models, fake providers) |
| [HIMP-2](DESIGN-SECOND-PASS.md#himp-2) | A change from the search pays for its spend, and its report shows the noise floor | P1 | second pass, on M14 | stack (the bench's runner, scripted models, fake providers) |
| [HIMP-3](DESIGN-SECOND-PASS.md#himp-3) | No candidate reaches the pinned set or code, and none runs unchecked | **P0** | second pass, on M14 | stack (the bench's runner, scripted models, the bench's build of `ur`) |
| [HIMP-4](DESIGN-SECOND-PASS.md#himp-4) | Improver sessions read evidence as data and act on nothing, and probes reach no network | **P0** | second pass, on M14 | stack (the bench's runner, scripted models, FakeEnclaveProvider, an intercepting HTTPS proxy) |
| [HIMP-5](DESIGN-SECOND-PASS.md#himp-5) | The tripwire keeps checker output and held-out tasks out of every improver session | **P0** | second pass, on M14 | stack (the bench's runner, scripted models) |
| [HIMP-6](DESIGN-SECOND-PASS.md#himp-6) | The search spends within its cap, failing and split tasks first, and counts every session | P1 | second pass, on M14 | stack (the bench's runner, scripted models, fake providers) |
| [HIMP-7](DESIGN-SECOND-PASS.md#himp-7) | `evals` drafts an edit from part of the history, measures it on the rest, and its pull request waits for a tap | **P0** | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider, a fake git host) |
| [HIMP-8](DESIGN-SECOND-PASS.md#himp-8) | No loop changes a person's setup by itself, and nothing of theirs reaches the search | **P0** | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider, a recorder at the servers) |
| [HIMP-9](DESIGN-SECOND-PASS.md#himp-9) | A memory note keeps its cue, lesson and evidence, and none is written without a checked repair | P1 | second pass, on M14 | stack (ScriptedModel, strong harness) |
| [HIMP-10](DESIGN-SECOND-PASS.md#himp-10) | A pack's skills load by their line, packs keep always-on text small, and a broken pack never runs | P1 | second pass, on M12a | stack (the bench's runner, scripted models, a test policy) |
| [HIMP-11](DESIGN-SECOND-PASS.md#himp-11) | The rubric judge checks the result's shape before anything else | P1 | second pass, on M14 | stack (ScriptedModel as agent and as reviewer) |
| [HIMP-12](DESIGN-SECOND-PASS.md#himp-12) | No PiG in the enclave image, and attach reaches the `ur` Harness alone | P1 | M14 | stack (the image build, FakeEnclaveProvider) |
| [HIMP-13](DESIGN-SECOND-PASS.md#himp-13) | Harness2 itself, tried on the bench, has no network and no say in what ships | P2 | second pass, on M14 | stack (the bench's runner, FakeEnclaveProvider, Harness2's pinned release) |
| [HIMP-14](DESIGN-SECOND-PASS.md#himp-14) | Refined runs are off until a program's owner turns them on, and a refined run acts only once, tainted | **P0** | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider, an intercepting HTTPS proxy) |

### Entry 23: Compute plans: tiers with Pro, $5 credits, pay as you go, the month reserve, storage, custom domains on every plan (CO-118 to CO-131; amended 2026-12-16, CO-138, CO-139)

| Test | What it checks | Priority | Gate and milestone | Runs on |
|---|---|---|---|---|
| [TIER-1](DESIGN-SECOND-PASS.md#tier-1) | With no plan, an action the balance can't cover opens the tier sheet | **P0** | M12a | stack (FakeStores, FakeInferenceProvider, FakeEnclaveProvider) |
| [TIER-2](DESIGN-SECOND-PASS.md#tier-2) | On a plan, the sheet offers the next one, prorated where it was bought | **P0** | M12a | stack (FakeStores) |
| [TIER-3](DESIGN-SECOND-PASS.md#tier-3) | At Ultra, credits where the device can buy them, and the renewal date where it can't | **P0** | M12a | stack (FakeStores) |
| [TIER-4](DESIGN-SECOND-PASS.md#tier-4) | Only what the balance can't cover opens a sheet | P1 | M12a | stack (FakeInferenceProvider) |
| [TIER-5](DESIGN-SECOND-PASS.md#tier-5) | Credits in $5 steps, at one price, by card | **P0** | M12a | stack (FakeStores); live (Stripe test mode) |
| [TIER-6](DESIGN-SECOND-PASS.md#tier-6) | Credits by crypto: one invoice, credited once | **P0** | M12a | stack (a fake crypto rail) |
| [TIER-7](DESIGN-SECOND-PASS.md#tier-7) | The stores sell the three plans, monthly, at one price, and nothing else | **P0** | M12a | stack (FakeStores); live (the App Store sandbox, Play's test track) |
| [TIER-8](DESIGN-SECOND-PASS.md#tier-8) | Every plan includes Pro, and no one pays for Pro twice | **P0** | M12a | stack (FakeStores) |
| [TIER-9](DESIGN-SECOND-PASS.md#tier-9) | A month reserved at the start: model use can't touch it, and an early stop returns the rest to the second | **P0** | M14 | stack (FakeEnclaveProvider, FakeInferenceProvider, a test clock) |
| [TIER-10](DESIGN-SECOND-PASS.md#tier-10) | The reserve follows the enclave through a restart, and renews with a warning | **P0** | M14 | stack (FakeEnclaveProvider, a test clock) |
| [TIER-11](DESIGN-SECOND-PASS.md#tier-11) | A plan's renewal reserves the mail enclave's month first, and the rest carries over | **P0** | M14 | stack (FakeStores, FakeEnclaveProvider, a test clock) |
| [TIER-12](DESIGN-SECOND-PASS.md#tier-12) | The mail and search indexer runs on the smallest enclave | **P0** | M14 | stack (FakeEnclaveProvider, the MX world) |
| [TIER-13](DESIGN-SECOND-PASS.md#tier-13) | In a Team, one balance for everyone, and members who can't buy ask the admins | P1 | M12a | stack (FakeInferenceProvider) |
| [TIER-14](DESIGN-SECOND-PASS.md#tier-14) | A gateway caller gets the balance's answer naming the fix, and the person's apps show the sheet | P1 | M12a | stack (recorded harnesses) |
| [TIER-15](DESIGN-SECOND-PASS.md#tier-15) | Onboarding shows no plan; the first suggestions are Burner, Bot, then compute | P1 | M12a | stack |
| [TIER-16](DESIGN-SECOND-PASS.md#tier-16) | Pay as you go: $5 blocks, billed monthly or at $50, under the cap, set only on the web | **P0** | M12a | stack (FakeStores, a test clock); live (Stripe test mode) |
| [TIER-17](DESIGN-SECOND-PASS.md#tier-17) | A Team bills compute by usage with its seats, a plan's grant first | P1 | M12a | stack (FakeStores, a test clock) |
| [TIER-18](DESIGN-SECOND-PASS.md#tier-18) | Six plans, in one order, everywhere they are listed | P2 | M13a | stack (Node, a headless browser) |
| [TIER-19](DESIGN-SECOND-PASS.md#tier-19) | Hosted storage is charged per GB-month on the balance, and Community and Pro store locally | **P0** | M12a | stack (a test clock) |
| [TIER-20](DESIGN-SECOND-PASS.md#tier-20) | The price list follows providers' prices, and each plan says what it includes | P1 | M12a | stack (FakeInferenceProvider, FakeEnclaveProvider, a test clock) |
| [TIER-21](DESIGN-SECOND-PASS.md#tier-21) | Hosted storage's transfer in and out counts against the transfer balance, by ciphertext | **P0** | M12a | stack (a test clock) |
| [TIER-22](DESIGN-SECOND-PASS.md#tier-22) | Every plan has custom domains, the TLS edge, mail, IP routing and connected harnesses | P1 | M9 | stack (the fake DNS host, Pebble, the MX world) |
| [TIER-23](DESIGN-SECOND-PASS.md#tier-23) | A hosted store reserves its retention: held bytes at the storage price for 30 days | **P0** | M12a | stack (a test clock) |
| [TIER-24](DESIGN-SECOND-PASS.md#tier-24) | The reserve follows the held bytes, hour by hour | **P0** | M12a | stack (a test clock) |
| [TIER-25](DESIGN-SECOND-PASS.md#tier-25) | Delete, then run out: the retention is already paid | **P0** | M12a | stack (a test clock) |
| [TIER-26](DESIGN-SECOND-PASS.md#tier-26) | Retained bytes release the reserve as they expire | P1 | M12a | stack (a test clock) |
| [TIER-27](DESIGN-SECOND-PASS.md#tier-27) | Unfunded, writes that add bytes are refused; reads, deletes and downloads go on | **P0** | M12a | stack (FakeStores, a test clock) |
| [TIER-28](DESIGN-SECOND-PASS.md#tier-28) | A Team's reserve is the network's, on its shared balance | P1 | M12a | stack (a test clock) |
| [TIER-29](DESIGN-SECOND-PASS.md#tier-29) | The balance and the storage screen show the reserve, and a large write its estimate | P1 | M12a | stack |

### Entry 24: An independent reviewer at delivery, apart from the mentor (CO-132 to CO-134)

| Test | What it checks | Priority | Gate and milestone | Runs on |
|---|---|---|---|---|
| [IREV-1](DESIGN-SECOND-PASS.md#irev-1) | The reviewer sees only the task, the result and the evidence | **P0** | second pass, on M11 | stack (ScriptedModel as worker, mentor and reviewer) |
| [IREV-2](DESIGN-SECOND-PASS.md#irev-2) | It checks once, at delivery, before the outward action and before done | **P0** | second pass, on M13a | stack (ScriptedModel, a fake mail world) |
| [IREV-3](DESIGN-SECOND-PASS.md#irev-3) | A fail gets one retry with its reasons, counted among the three attempts | **P0** | second pass, on M13a | stack (ScriptedModel) |
| [IREV-4](DESIGN-SECOND-PASS.md#irev-4) | Failing again, an unattended run's send waits for the person as kind 31 | **P0** | second pass, on M13a | stack (ScriptedModel, a fake mail world, a test clock) |
| [IREV-5](DESIGN-SECOND-PASS.md#irev-5) | On an attended run the person decides at once | P1 | second pass, on M11 | stack (ScriptedModel) |
| [IREV-6](DESIGN-SECOND-PASS.md#irev-6) | The default reviewer is of another family, under the run's floors | **P0** | second pass, on M12a | stack (FakeInferenceProvider, a test catalog) |
| [IREV-7](DESIGN-SECOND-PASS.md#irev-7) | Labels and floors bind the reviewer | **P0** | second pass, on M12b | stack (FakeInferenceProvider's TEE half, FakeTeeEvidence) |
| [IREV-8](DESIGN-SECOND-PASS.md#irev-8) | The reviewer's reasons are untrusted, and change nothing by themselves | **P0** | second pass, on M11 | stack (ScriptedModel) |
| [IREV-9](DESIGN-SECOND-PASS.md#irev-9) | Its cost is held when the run starts, on a line of its own | P1 | second pass, on M12a | stack (FakeInferenceProvider) |
| [IREV-10](DESIGN-SECOND-PASS.md#irev-10) | Where it is on, and who turns it off | P1 | second pass, on M13a | stack (ScriptedModel) |
| [IREV-11](DESIGN-SECOND-PASS.md#irev-11) | With a reviewer set, the mentor's delivery consult is skipped | P1 | second pass, on M11 | stack (ScriptedModel as worker, mentor and reviewer) |
| [IREV-12](DESIGN-SECOND-PASS.md#irev-12) | The mentor and the reviewer are named apart everywhere | P2 | second pass, on M12a | stack (a static check over the release's texts) |

### Entry 25: The prompt cache, maximized to minimize cost (CO-135 to CO-137)

| Test | What it checks | Priority | Gate and milestone | Runs on |
|---|---|---|---|---|
| [CACHE-1](DESIGN-SECOND-PASS.md#cache-1) | A run's requests keep a byte-identical head and body | **P0** | M11 | stack (FakeInferenceProvider, a test clock) |
| [CACHE-2](DESIGN-SECOND-PASS.md#cache-2) | A release that moves the head fails its check | **P0** | M11 | stack (a golden render of every head) |
| [CACHE-3](DESIGN-SECOND-PASS.md#cache-3) | Compaction and clearing break the cache only where planned | **P0** | M11 | stack (FakeInferenceProvider) |
| [CACHE-4](DESIGN-SECOND-PASS.md#cache-4) | The meter, T7, Settings and the CLI show the hit rate | **P0** | M12a | stack (FakeInferenceProvider) |
| [CACHE-5](DESIGN-SECOND-PASS.md#cache-5) | The bench measures h, and placement and the picker use it | P1 | M12a | stack (FakeInferenceProvider, a test catalog) |
| [CACHE-6](DESIGN-SECOND-PASS.md#cache-6) | The 95% goal's alarms: the 80% floor, the bench's drop and the fleet's | P1 | M12a | stack (FakeInferenceProvider) |
| [CACHE-7](DESIGN-SECOND-PASS.md#cache-7) | Retries, children and a mentor's consults stay where their prefix is warm | **P0** | M12b | stack (FakeInferenceProvider's TEE half and its Messages form, FakeTeeEvidence, ScriptedModel) |
| [CACHE-8](DESIGN-SECOND-PASS.md#cache-8) | The gateway keeps a harness's calls where their prefix is warm | **P0** | M12b | stack (recorded harnesses, FakeInferenceProvider's TEE half) |
| [CACHE-9](DESIGN-SECOND-PASS.md#cache-9) | A program's burst of runs keeps its instance and its salt | P1 | second pass, on M13a | stack (FakeInferenceProvider, FakeTeeEvidence, a test clock) |
| [CACHE-10](DESIGN-SECOND-PASS.md#cache-10) | Markers where a provider needs them, and none that can't pay | **P0** | M12b | stack (FakeInferenceProvider speaking Messages and Responses, a test clock) |
| [CACHE-11](DESIGN-SECOND-PASS.md#cache-11) | The gateway passes markers through and adds nothing to the head | **P0** | M13b | stack (recorded harnesses, FakeInferenceProvider) |
| [CACHE-12](DESIGN-SECOND-PASS.md#cache-12) | Cache writes are charged as the provider bills them | P1 | M12b | stack (FakeInferenceProvider) |
| [CACHE-13](DESIGN-SECOND-PASS.md#cache-13) | Warm once, then fan out | P1 | second pass, on M14 | stack (ScriptedModel, FakeInferenceProvider's TEE half, FakeTeeEvidence) |
| [CACHE-14](DESIGN-SECOND-PASS.md#cache-14) | A program's head stays the same from run to run | P1 | second pass, on M13a | stack (FakeInferenceProvider, a test clock) |
| [CACHE-15](DESIGN-SECOND-PASS.md#cache-15) | A pause: the miss accepted, a longer lifetime and pings only where they pay | P1 | second pass, on M12b | stack (FakeInferenceProvider, a test clock) |
| [CACHE-16](DESIGN-SECOND-PASS.md#cache-16) | "Longer cache where it pays": Off buys nothing and keeps retention short | P2 | second pass, on M12b | stack (FakeInferenceProvider, a test clock) |
| [CACHE-17](DESIGN-SECOND-PASS.md#cache-17) | A TEE run keeps its instance through idle gaps, its nonces fetched ahead | **P0** | M12b | stack (FakeInferenceProvider's TEE half, FakeTeeEvidence, a test clock) |
| [CACHE-18](DESIGN-SECOND-PASS.md#cache-18) | A compaction's summary is a fork of the agent's own request | **P0** | M11 | stack (FakeInferenceProvider) |
| [CACHE-19](DESIGN-SECOND-PASS.md#cache-19) | Each miss is labeled on the device by its cause | P1 | M12a | stack (FakeInferenceProvider, a test clock) |
| [CACHE-20](DESIGN-SECOND-PASS.md#cache-20) | Each TEE model's cached price is checked against the seller's bill | P1 | M12b | stack (FakeInferenceProvider's TEE half) |
| [CACHE-21](DESIGN-SECOND-PASS.md#cache-21) | Settings that break a prefix stay fixed for a run, or change in-band | P1 | M12b | stack (FakeInferenceProvider speaking Messages and Responses) |
| [CACHE-22](DESIGN-SECOND-PASS.md#cache-22) | On Responses the head is a developer message, never `instructions` | **P0** | M12b | stack (FakeInferenceProvider speaking Responses) |
| [CACHE-23](DESIGN-SECOND-PASS.md#cache-23) | Long tool output goes to a file, and the turn appends less | P1 | M11 | stack (FakeInferenceProvider) |
| [CACHE-24](DESIGN-SECOND-PASS.md#cache-24) | A model change for price waits until it pays for its cache | P1 | M12a | stack (FakeInferenceProvider) |
| [CACHE-25](DESIGN-SECOND-PASS.md#cache-25) | The gateway passes Claude Code's `defer_loading` through | P1 | M13b | stack (recorded harnesses, FakeInferenceProvider speaking Messages) |

### Entry 26. Devices, mail, support and model calls after the December decisions

| Test | What it checks | Priority | Gate and milestone | Runs on |
|---|---|---|---|---|
| [DEC-1](DESIGN-SECOND-PASS.md#dec-1) | Starting over retains one network until enrollment commits | **P0** | second pass, on M8 | stack (fake devices and stores) |
| [DEC-2](DESIGN-SECOND-PASS.md#dec-2) | Account sign-out keeps the device admitted | **P0** | second pass, on M8 | stack (fake devices and repo) |
| [DEC-3](DESIGN-SECOND-PASS.md#dec-3) | Teams alone invite and the settings screen agrees with billing | P1 | second pass, on M8 | stack (billing fixtures) |
| [DEC-4](DESIGN-SECOND-PASS.md#dec-4) | The mailbox keeps private settings and sends only a confirmed unsubscribe | **P0** | second pass, on M9 | stack (signed mail and fake exit) |
| [DEC-5](DESIGN-SECOND-PASS.md#dec-5) | A repo URL grants nothing and the direct-admission set cannot delegate | **P0** | second pass, on M13a | stack (git and ACL fixtures) |
| [DEC-6](DESIGN-SECOND-PASS.md#dec-6) | The session lease identifies the current holder | **P0** | second pass, on M14 | stack (lease clock) |
| [DEC-7](DESIGN-SECOND-PASS.md#dec-7) | Support asks again for version two and separately for record erasure | **P0** | second pass, on M13b | stack (test signer and fake support) |
| [DEC-8](DESIGN-SECOND-PASS.md#dec-8) | Design fixtures cannot enable an unverified harness | P1 | second pass, on M3 | stack (hook fixtures) |
| [DEC-9](DESIGN-SECOND-PASS.md#dec-9) | The Cathedral disclosure precedes any login copy | **P0** | second pass, on M14 | stack (fake rooms and indexer) |
| [DEC-10](DESIGN-SECOND-PASS.md#dec-10) | Plan sign-in and calls obey policy on every device | **P0** | second pass, on M12a | stack (fake issuers and browser) |
| [DEC-11](DESIGN-SECOND-PASS.md#dec-11) | An exit follows the selected device route and is recorded | P1 | second pass, on M12a | stack (fake router and relay) |
| [DEC-12](DESIGN-SECOND-PASS.md#dec-12) | A gateway grant stays on its device and hidden reasoning stays with its provider | **P0** | second pass, on M12a | stack (scripted providers) |
| [DEC-13](DESIGN-SECOND-PASS.md#dec-13) | The payment stop survives restart and two operators clear one incident | **P0** | second pass, on M12a | stack (simulated chain and signer) |
| [DEC-14](DESIGN-SECOND-PASS.md#dec-14) | Load hints, release refusals and transport signing stay bounded | **P0** | second pass, on M12b | stack (test policies and sampler) |
| [DEC-15](DESIGN-SECOND-PASS.md#dec-15) | Removal and a person’s own Leave have distinct effects | P1 | second pass, on M12a | stack (fake issuer and Team) |
| [DEC-16](DESIGN-SECOND-PASS.md#dec-16) | A run records its mode at each selection and reopens in it | P1 | second pass, on M11 | stack (ScriptedModel and a test policy) |

### Entry 27. Peer identity, TLS sign-in and sharing programs

| Test | What it checks | Priority | Gate and milestone | Runs on |
|---|---|---|---|---|
| [MERGE-1](DESIGN-SECOND-PASS.md#merge-1) | Peer and session checks survive delayed delivery | **P0** | second pass, on M1 | stack (test peers and session manager) |
| [MERGE-2](DESIGN-SECOND-PASS.md#merge-2) | A delayed proof cannot replace a live epoch | **P0** | second pass, on M1 | stack (scripted handshake clock) |
| [MERGE-3](DESIGN-SECOND-PASS.md#merge-3) | Overlay reach stops at the exit | **P0** | second pass, on M4 | stack (fake hosts and exits) |
| [MERGE-4](DESIGN-SECOND-PASS.md#merge-4) | The simulated release resolves the same sibling modules | P1 | second pass, on M0 | stack (local module and license fixtures) |
| [MERGE-5](DESIGN-SECOND-PASS.md#merge-5) | Client removal and contract expiry free the right rows | **P0** | second pass, on M1 | stack (fake session store and clock) |
| [MERGE-6](DESIGN-SECOND-PASS.md#merge-6) | Network deletion preserves only the held copies | **P0** | second pass, on M12a | stack (transactional test database) |
| [MERGE-7](DESIGN-SECOND-PASS.md#merge-7) | Every reader agrees on the enclave claimant | **P0** | second pass, on M14 | stack (two readers and a test log) |
| [MERGE-8](DESIGN-SECOND-PASS.md#merge-8) | Publishing and route changes require the right approval | **P0** | second pass, on M6 | stack (test policy and terminal) |
| [MERGE-9](DESIGN-SECOND-PASS.md#merge-9) | Invites, tokens and forwarded headers stay within one origin | **P0** | second pass, on M6 | stack (fake issuer and local HTTP service) |
| [MERGE-10](DESIGN-SECOND-PASS.md#merge-10) | Rotation and renewal retain only the intended charge authority | P1 | second pass, on M6 | stack (test keys and issuer) |
| [MERGE-11](DESIGN-SECOND-PASS.md#merge-11) | A bind belongs to one prefix and one session | **P0** | second pass, on M6 | stack (fake edge and two sessions) |
| [MERGE-12](DESIGN-SECOND-PASS.md#merge-12) | Revocation clears charge consent and roll-up counts bytes once | **P0** | second pass, on M6 | stack (test grant tables and clock) |
| [MERGE-13](DESIGN-SECOND-PASS.md#merge-13) | Program import keeps the reviewed manifest and leaves history behind | **P0** | second pass, on M13a | stack (two test vaults) |
| [MERGE-14](DESIGN-SECOND-PASS.md#merge-14) | A share exposes the description and protects its graph | **P0** | second pass, on M13a | stack (test DNS, sockets and page) |
| [MERGE-15](DESIGN-SECOND-PASS.md#merge-15) | Only the scheduled runner can spend a standing approval | **P0** | second pass, on M13a | stack (two test devices and a clock) |
| [MERGE-16](DESIGN-SECOND-PASS.md#merge-16) | Sponsor consent bounds access to agent summaries | **P0** | second pass, on M14 | stack (synthetic agents and enclave) |
| [MERGE-17](DESIGN-SECOND-PASS.md#merge-17) | Whole-device hiding and listing use distinct arguments | P1 | second pass, on M13a | stack (test terminal and bridge) |

### Entry 28. First-release choices for compute, mail and support

| Test | What it checks | Priority | Gate and milestone | Runs on |
|---|---|---|---|---|
| [SCOPE-1](DESIGN-SECOND-PASS.md#scope-1) | The member can end a connection from another platform | **P0** | second pass, on M13b | stack (two device platforms and fake providers) |
| [SCOPE-2](DESIGN-SECOND-PASS.md#scope-2) | Mail access and sign-in permission are independent | **P0** | second pass, on M13a | stack (local MCP, mail and search fixtures) |
| [SCOPE-3](DESIGN-SECOND-PASS.md#scope-3) | An older call is distinguishable from a current mismatch | **P0** | second pass, on M11 | stack (recorded calls and renderer fixtures) |
| [SCOPE-4](DESIGN-SECOND-PASS.md#scope-4) | Enclave checks follow the provider’s actual guarantees | **P0** | second pass, on M14 | stack (fake cloud and room records) |
| [SCOPE-5](DESIGN-SECOND-PASS.md#scope-5) | Each managing device signs in independently | P1 | second pass, on M14 | stack (two fake desktops and a test cloud) |
| [SCOPE-6](DESIGN-SECOND-PASS.md#scope-6) | Integration skill edits and sealed configuration have separate effects | P1 | second pass, on M3 | stack (temporary harness files) |
| [SCOPE-7](DESIGN-SECOND-PASS.md#scope-7) | An attached model belongs to one eligible session | **P0** | second pass, on M11 | stack (fake harnesses and clock) |
| [SCOPE-8](DESIGN-SECOND-PASS.md#scope-8) | Independent runs have independent request prefixes | **P0** | second pass, on M12b | stack (synthetic remote request recorder) |
| [SCOPE-9](DESIGN-SECOND-PASS.md#scope-9) | One automatic-approval policy applies to every kind | **P0** | second pass, on M13a | stack (test classifier and two member devices) |
| [SCOPE-10](DESIGN-SECOND-PASS.md#scope-10) | Sharing and scheduling survive manifest-only import | P1 | second pass, on M13a | stack (island host and two test members) |
| [SCOPE-11](DESIGN-SECOND-PASS.md#scope-11) | Provider accounting distinguishes payment, capacity and overrun | **P0** | second pass, on M12a | stack (simulated provider, wallet and accounting tables) |
| [SCOPE-12](DESIGN-SECOND-PASS.md#scope-12) | Feature defaults grant no personal permission | **P0** | second pass, on M11 | stack (test network head and approval recorder) |
| [SCOPE-13](DESIGN-SECOND-PASS.md#scope-13) | Registry changes preserve existing component codes | P1 | second pass, on M11 | stack (two fixture registries and canary drivers) |
| [SCOPE-14](DESIGN-SECOND-PASS.md#scope-14) | A support conversation works with human triage alone | **P0** | second pass, on M13a | stack (local feedback service and test policy) |
| [SCOPE-15](DESIGN-SECOND-PASS.md#scope-15) | The web client uses one engine for local inference and classification | P1 | second pass, on M13a | stack (local engine fixture and scripted browser) |

### Entry 29. Running work in attached harnesses and managing integrations

| Test | What it checks | Priority | Gate and milestone | Runs on |
|---|---|---|---|---|
| [ATTACH-1](DESIGN-SECOND-PASS.md#attach-1) | Installation and delivery require separate evidence | **P0** | second pass, on M3 | stack (synthetic manifests and adapter fixtures) |
| [ATTACH-2](DESIGN-SECOND-PASS.md#attach-2) | A support skill loads only for the task | P1 | second pass, on M11 | stack (test catalog and Harness prompt recorder) |
| [ATTACH-3](DESIGN-SECOND-PASS.md#attach-3) | A gateway retry and uninstall preserve the original session | **P0** | second pass, on M13b | stack (fake streaming endpoint and temporary install) |
| [ATTACH-4](DESIGN-SECOND-PASS.md#attach-4) | The apex redirect and release paths move together | P1 | second pass, on M3 | stack (local HTTP routing and release tree) |
| [ATTACH-5](DESIGN-SECOND-PASS.md#attach-5) | An offer identifies a session on the correct network | **P0** | second pass, on M11 | stack (two networks and an MCP relay) |
| [ATTACH-6](DESIGN-SECOND-PASS.md#attach-6) | Tainted and restricted senders cannot silently start work | **P0** | second pass, on M11 | stack (fake attached sessions and an enclave socket) |
| [ATTACH-7](DESIGN-SECOND-PASS.md#attach-7) | A run thread accepts only the operation being sent | **P0** | second pass, on M11 | stack (local thread recorder) |
| [ATTACH-8](DESIGN-SECOND-PASS.md#attach-8) | A relayed answer stays with its prompt | **P0** | second pass, on M11 | stack (two scripted devices and a clock) |
| [ATTACH-9](DESIGN-SECOND-PASS.md#attach-9) | A plugin install and run context disclose only their intended data | P1 | second pass, on M11 | stack (temporary plugin tree and two ledgers) |
| [ATTACH-10](DESIGN-SECOND-PASS.md#attach-10) | A goal export ends at a reviewed proposal | **P0** | second pass, on M13a | stack (scripted editor and local program vault) |
| [ATTACH-11](DESIGN-SECOND-PASS.md#attach-11) | Only changes to program behavior invalidate a schedule hash | P1 | second pass, on M13a | stack (canonical JSON fixtures) |
| [ATTACH-12](DESIGN-SECOND-PASS.md#attach-12) | Calendar retries retain the original event identity | **P0** | second pass, on M13a | stack (fake calendar services and mail search) |
| [ATTACH-13](DESIGN-SECOND-PASS.md#attach-13) | Unsupported issuers and invalid client declarations fail early | **P0** | second pass, on M13b | stack (local issuer, mint and quota fixtures) |
| [ATTACH-14](DESIGN-SECOND-PASS.md#attach-14) | Narrowing listeners closes only affected flows | **P0** | second pass, on M13a | stack (test bridge and a controlled store) |
| [ATTACH-15](DESIGN-SECOND-PASS.md#attach-15) | Model pulls and manual compaction end cleanly | P1 | second pass, on M11 | stack (controlled local daemon and session fixtures) |
| [ATTACH-16](DESIGN-SECOND-PASS.md#attach-16) | A room takes its launch data and egress from the approved sources | **P0** | second pass, on M14 | stack (test policy, broker and guest) |
| [ATTACH-17](DESIGN-SECOND-PASS.md#attach-17) | Verifier inputs and Worker size checks remain independent | P1 | second pass, on M14 | stack (synthetic reports and local build metadata) |

### Entry 30. Launch disclosures, team accounts and Android mail

| Test | What it checks | Priority | Gate and milestone | Runs on |
|---|---|---|---|---|
| [NOTICE-1](DESIGN-SECOND-PASS.md#notice-1) | Readiness alone does not change launch scope | P1 | second pass, on M13a | stack (two release manifests and a local catalog) |
| [NOTICE-2](DESIGN-SECOND-PASS.md#notice-2) | A fetch disclosure follows the service that handles the page | **P0** | second pass, on M11 | stack (two skill versions and a fake tool catalog) |
| [NOTICE-3](DESIGN-SECOND-PASS.md#notice-3) | An aggregate count cannot identify local model use by campaign arm | **P0** | second pass, on M13a | stack (synthetic launch reports and a test clock) |
| [NOTICE-4](DESIGN-SECOND-PASS.md#notice-4) | A request for a Team call is a separate choice | **P0** | second pass, on M6 | stack (local answer page and in-memory sink) |
| [NOTICE-5](DESIGN-SECOND-PASS.md#notice-5) | Evidence and setup metrics identify no host | **P0** | second pass, on M14 | stack (local metrics registry and scripted relay) |
| [NOTICE-6](DESIGN-SECOND-PASS.md#notice-6) | The last daily row and the last operation govern cleanup | **P0** | second pass, on M12a | stack (transactional ledger fixture and test clock) |
| [NOTICE-7](DESIGN-SECOND-PASS.md#notice-7) | Removal, personal deletion and Team deletion have different effects | **P0** | second pass, on M6 | stack (local Team and identity fixtures) |
| [NOTICE-8](DESIGN-SECOND-PASS.md#notice-8) | The Android shell and forwarding have separate controls | **P0** | second pass, on M6 | stack (scripted Android navigation and fake SDK) |
| [NOTICE-9](DESIGN-SECOND-PASS.md#notice-9) | An Android fill ends with the operating system request | **P0** | second pass, on M9 | stack (test fill service and local vault) |
| [NOTICE-10](DESIGN-SECOND-PASS.md#notice-10) | The support acknowledgment follows the whole signed version | **P0** | second pass, on M13a | stack (two policy fixtures and a local composer) |
| [NOTICE-11](DESIGN-SECOND-PASS.md#notice-11) | Mail links ask first and Trash remains reachable | P1 | second pass, on M9 | stack (scripted message viewer and local clock) |
| [NOTICE-12](DESIGN-SECOND-PASS.md#notice-12) | The approval screen says when Send takes effect | **P0** | second pass, on M9 | stack (scripted Outbox and two devices) |
| [NOTICE-13](DESIGN-SECOND-PASS.md#notice-13) | Withheld mail cannot be found by searching for the secret | **P0** | second pass, on M13a | stack (synthetic local and served search) |
| [NOTICE-14](DESIGN-SECOND-PASS.md#notice-14) | Search waits once and preserves a cursor across unchanged sync | P1 | second pass, on M10 | stack (controlled search views and clock) |
