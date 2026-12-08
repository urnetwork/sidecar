# Compute amendments fold review

2026-12-07. QD-1483 asked for a design-records fold after the Compute draft, with each original owner statement preserved. This review records which queued edits already have a durable home, where the design text still differs, and which decisions need the designer's reconciliation.

## Reviewed revisions and authority

| Input | Revision or location |
| --- | --- |
| Canonical Sidecar and the fold's original target | `a1a8231bbb511635f2e01b16f361d864b7db3927`, [Compute design](../../DESIGN-COMPUTE.md) and [Compute amendment ledger](../../DESIGN-COMPUTE-AMENDMENTS.md) |
| Designer's locally available `origin/sidecar` | `bc9e7a171c229b669473a720212d8233c0c76a7c`, including the frozen Compute text and the second-pass integration index |
| Design freeze | `dbf87b964c1ab88b8169bffaab2fb12680b7f3e0`, `DESIGN-SECOND-PASS.md` and `HANDOFF.md` §11 |
| Pre-merge TEE exception | `afd81e70` and `ee4f7106043076f217ccef289df69457ba38f646`, second-pass entry 10 and its handoff |
| Current TEE gate | The later designer handoff supplied with the build, reflected in `.stack/plan/TEE-LAUNCH-M12B.md` under “Integration index and launch-gate precedence” and “Latest handoff and repository status” |
| Queue and fold inputs | `.stack/scratch/lanes/pending-fix-tracks.json`, `.stack/questions/owner-compute-amendments-fold.md`, `.stack/decisions/RESOLUTIONS.md`, and `.stack/plan/COMPUTE-AMENDMENTS.md` |

The December 6 owner direction puts design changes and fixes in the second pass. The December 7 exception puts entry 10's implementation and integration coverage before the merge. The later supplied handoff governs the current Chutes gate. It does not change the designer's document-fold order.

The queue's original prerequisite is for every track in `.stack/plan/compute-lanes.json` to land or be handed off. The waiting roster points to an explicit `prog-m13-03` handoff at `.stack/scratch/prog-m13-03/prompt-owner-native-c0781d98/README.md` and records pending stock qualification for `safe-m13-10`. Full prerequisite closure remains unverified in the reviewed records. The December 6 freeze governs the documents independently of that status.

## Owner statement and launch conflicts

| Queued text | Reviewed evidence | Disposition |
| --- | --- | --- |
| CR-1 and CA-107 assign QD-1479 to CO-56 | On November 30 the owner said “We can drop the gamma requirement and pay these in usdc or whatever they need.” The original statement is in [owner decision 906, source lines 5741–5742](../source/owner/DECISIONS.md) and the [Compute amendment ledger, line 111](../../DESIGN-COMPUTE-AMENDMENTS.md). The designer assigned CO-56 to the Freehand-inspired Harness changes in `8d6598e6`. | Preserve the existing quotation and the designer's CO-56. Cite QD-1479 and decision 906 when tracing the payment decision. A new owner-statement number requires the designer's numbering. |
| CA-138 assigns the November 27 Cathedral decision to CO-57 | The Cathedral evaluation and the [owner decision 927](../../DESIGN.md#od-927) handoff already identify the subject. The designer assigned CO-57 to the Guided and Lean answers in `8d6598e6`. Canonical commits `ddc2a80f` and `4e29e5a5` use the planner's CO-57 in comments. | Preserve the designer's CO-57. Refer to the Cathedral evaluation and QD-1632–1634 until the designer assigns a citation. |
| CA-139 assigns QD-1629–1684 to CO-58 | The designer assigned CO-58 to the Harness amplifier research and direction in `3bf12f76`. The frozen design takes the CO series through CO-66 and the second-pass entries continue it. | Preserve the designer's CO-58 and the individual ledger answers. A bulk renumber would collide with later owner statements. |
| CR-8, CR-10, CR-11 and CR-29 revise Chutes' terms in the old §4 and §19 plan | Frozen Compute §4.7 and §19 still name SN64 gamma and a signed agreement. At `bc9e7a17`, entry 10, `TEE-PARTNER-HANDOFF.md`, and `INTEGRATION-SECOND-PASS.md` still carry the earlier gamma gate. The integration index's TEEP-11 names `FakeGammaChain`. | The supplied handoff and current TEE plan require a verified Chutes USDC account and technical checks. Gamma and a Chutes agreement are outside the current gate. An approved provider must qualify for launch. Preserve the unnamed provider's written commitment and its independent production gate. Refer the designer and integration owner to K-112 and TEEP-11 for the eventual text correction. |
| CA-143 and CA-181 carry the December 2 hold and scope lock | QD-1671 held Chutes and GPU verification during the original simplification. CO-83 and the later handoff move the common TEE path, attestations and applicable adapters to M12b. The later handoff also places beacon nonces there. | Apply the current TEE plan to the pre-merge entry 10 slice. The other second-pass entries retain their existing timing. |

For TEEP-11 the plan calls for independent fake account and technical evidence. Each input alone must leave Chutes unavailable. Both inputs allow policy and catalog admission. Expiry or failure withdraws admission. The launch still holds if neither provider qualifies. The older index's gamma-based TEEP-11 remains a discrepancy to reconcile in the integration owner's patch19 then patch20 order.

## Material already recorded or implemented

| Decision or request | Evidence and remaining documentation |
| --- | --- |
| QD-1479, CA-107 and the central point of CR-1 | Owner decision 906 already holds the original words and the change to CO-10 and CO-32. The Compute-specific §§4, 9, 10 and 19 and the related registers still contain older text. The latest TEE handoff governs the Chutes-specific portions. |
| CO-52 design follow-ups | `26a871a8` added §7.12. `77ac67cb` adds the run-context prose and Appendix D row, the CA-131 estimate and the CA-132 handoff text. The estimate still needs the later rollout and timing review. CA-127's Record fence and CA-133–137's follow-up decisions have separate checks below. |
| QD-1382 | `e5add97d` already carried `ur web-search` into the design and amended its ledger handling. The older web-search CLI wording does not need a second fold. |
| QD-1388, QD-1390, QD-1431, QD-1433–1435, QD-1438 and QD-1452 | The amendment index records their existing folds into DESIGN.md. Their Compute-facing prose and corresponding Appendix D entries need comparison against that history before any removal from the ledger. |
| QD-1366 | The amendment ledger records the prior RECORD.md folds for session kinds 54 and 55, kind 56, class 8, separated bodies and coverage ranges. The Compute fence reconciliation remains separate under QD-1677. |
| QD-1500 | [Calendar UID code](../../calendar_uid.go) and [write path](../../calendar_tool_write.go) derive both W and O additions from the call's action ID and the event index. Frozen §23.8's UIDs row still distinguishes the O effect key. |
| QD-1630, QD-1631, QD-1653 and QD-1658 | Canonical source includes the one sign-in rule, current-release-only rebuild checks, random run cache salts and the daemon's MCP mail switch. Examples are `378cc6bf`, `42abb2ad`, `abc96269` and [the MCP switch](../../mcp/tools_mail_switch.go). The matching design prose is still outstanding. |
| QD-1677 | [The protocol draft reader](../../protocol/design_fence_report_test.go) already reports Compute differences while preserving release-number locks. Its strict-mode transition is part of the single eventual reconciliation. |

The canonical ledger has 201 distinct QD headings and the designer revision has 184. The canonical-only headings are QD-1456, QD-1460, QD-1461, QD-1465–1473, QD-1475, QD-1476, QD-1478, QD-1479 and QD-1491. The designer revision adds no QD heading absent from the canonical ledger. This is a difference between branch snapshots. Each canonical-only item still needs its own placement check before a fold deletes it.

## Outstanding by section

| Compute section or register | Pending approved edit or question for the designer |
| --- | --- |
| Front matter, §1 and §19.1 | Keep CO-10, CO-32 and all later owner rows verbatim. Reference decision 906 for QD-1479 and CR-2's provider-payment summary. CA-140 records the single first release, four initial compute features and support in that release. Apply the current M12b exception when reconciling the earlier scope lock. |
| §§2.4, 2.6 and 2.8 | CA-141 and CA-142 record Cathedral's as-offered trust boundary and disclosure, own-cloud ticket treatment, the current renderer rule and consented-device connection token distribution. Reconcile disclosures and accepted risks with the applicable provider path. |
| §§4 and 5 | CR-4–12 and CA-143–144 need provider-gate and evidence terminology matched to the latest TEE handoff. Keep the independent Chutes USDC and technical gates distinct from the unnamed provider's prerequisites. Keep Google's Shielded vTPM path and own-cloud ticket and attach exceptions within their respective QD-1666–1668 scope. |
| §§6.5–6.7 | CA-145–147 cover the browser engine spike before selecting the adapter, per-run cache salts, and deferral of the recurring provider canary. Frozen §6.6 and D-INFER-8 still describe the member cache secret on the TEE path. Reconcile D-ATTEST-4 and Q-INFER-3 with the same decision when placing CA-146. |
| §7.12, §15.3, §15.4 and §20.7 | CA-148–149 and CA-159 cover the four-harness M11 rollout, gateway-backed sessions offering no hosted model, 30-minute offer refresh and 75-minute ageing, state-change progress with five-minute updates, and the SDK/UI delivery dependency. CA-159 supersedes CA-134 and QD-1610. |
| §8.8 | QD-1525 adds `CLAUDE_CODE_DISABLE_NONSTREAMING_FALLBACK` with value `"1"` to the gateway-managed Claude Code settings and their default merge. The variable appears in research notes, but the two checked design snapshots and canonical installer code lack the setting. Coordinate its documentation with GW-M13-02 and the installer golden and seal. |
| §9.7, D-BAL-15 and Q-BAL-16 | CA-150 and QD-1678 charge direct-call overruns to the network and preserve its bounded outstanding exposure. Frozen §9.7 and the risk table still describe URnetwork absorbing the rest. Preserve the newer payment-stop design while updating the related Appendix H explanation. |
| §§2.5, 9.4, 9.6, 10, 14, 18 and 19 | CR-3 and CR-13–30 proposed automated treasury and payout operations. CA-151–153 replace that design with operator top-ups or recorded payments and dollar reconciliation under QD-1636–1638. In particular, the old five-minute payout job, independently managed payout portfolio and chain watcher, automated mint and spend jobs, TAO float, secondary venue and capacity work are outside the simplified scope. Preserve direct-payment accounting in the current TEE plan and keep provider-specific rail and account authority open pending their evidence. |
| §§11 and 12 | CA-154–155 record own-cloud enclaves, Cathedral as offered, deferred provider-bound forms and minimal shell SSH. QD-1633–1635 supersede the earlier disabled-draft permission for the specified enclave work and move SSH extras out of the initial launch. Subsections describing older forms and the Cathedral gate still need reconciliation. |
| §§15.1, 16.4 and 23.5 | CA-156 and CA-161 use one daemon-enforced `mcp_mail` switch under QD-1658. The queue's earlier QD-1529 project ask and the QD-1527/1528 seal or uninstall questions are superseded. Frozen prose still describes the separate install decision. |
| §§16.3, 16.6, 29.10 and 29.11 | CA-157–158 cover the generic `DeviceActionFields` form for new kinds without server checks and the initial feature defaults. Compare only already-declared fields in the eventual QD-1677 wire fold. Released numbers and the existing checked-kind forms retain their own authority. |
| §§23.4, 23.8, 23.11, 23.12 and 23.16 | QD-1500 would replace the UIDs row's write-key parenthetical with “the call's action ID in both W and O.” The original event index and retry behavior still apply. CA-160 and CA-162 require the one sign-in rule, a hash of the text read for mail references and no calendar Undo in the first release. QD-1619's renderer plan is superseded. |
| §§24.5 and 24.6 | CA-163 applies current-release renderers, keeps older calls readable as unverifiable, reserves field 8 and preserves whole gateway recording. Verify the record fences and the released lock before changing their published descriptions. |
| §§25.6, 25.7, 25.12 and 25.17 | CA-164 records ending connections by the person's own acts and sealing to all consented devices and their agents' enclaves. QD-1623–1625 and their earlier per-platform token handling should not be carried forward into new prose. |
| §§27.9 and 27.10 | CA-165 narrows auto approval to the person and network switches and plain history under QD-1676. Retain the existing approval semantics and scope boundaries when reconciling the evidence-list and history descriptions. |
| §§28.7 and 28.21 and Appendix J | CA-166 and QD-1646 put the support service in the first release. FEEDBACK-SYSTEM.md still describes its original design-only state. QD-1485's §28 precedence and CA-180 call for the designer's corresponding feedback-system and launch-scope update. |
| §§29.8, 29.9 and 29.13 | CA-167–168 replace the signed export/import and history import readings with the unsigned manifest and no history import, preserve the share page and standing approvals, and specify recording at program start and person actions. Frozen §29.8 still lists the optional `SIGNATURE`. |
| §18 and Appendices A, B, F, G and H | CA-169–170 and CA-179 update tests, register answers, first-release phasing, and the earlier positions moved by the accepted decisions. Apply each register row with its owning paragraph and check the later designer sections through §33. CA-171–178 concern DESIGN.md and its separate ownership, including transferred storage work. |

## Subscription plans and the payment stop

| Amendment | Outstanding placement |
| --- | --- |
| CA-188, Compute §§6.4 and 7.6 | The router and event tables still omit `egress_unavailable`, `plan_not_allowed`, `paused` and `plan_limit` from their respective lists. §30 describes the limit event and the person's choices. Carry the plan and reset time into the UI event contract with the choices to wait, continue locally or continue with a priced model. |
| CA-189, Compute §9.13 | The frozen Spend table is fed by `GET api/compute/spend` and lacks the plan row. §30.7 already describes no-charge usage. Add “Your plans: no charge” from the person's device-local record, with calls and tokens kept outside totals, statements and budgets. |
| CA-190, Compute §6.8 and Record §12 | QD-1737 was accepted under standing acceptance on December 3. It specifies `ModelCallBody.exit = 16` and the `plan` route. The canonical proto ends at field 15, and the Record §12 fence still relies on the Compute amendments for fields above 10. Keep the Record owner and PLAN-M12-19 together for the declaration, fence and released-number checks. The accepted interim record is the usage entry. |
| CA-191, Compute §§10.4 and 10.5 | The frozen text still assigns the stop to the former gamma mint, spend and watch jobs and describes the older wallet limits. QD-1636–1637 govern the operator top-up and recorded-payment forms. QD-1738 settles the durable stop flag and signer relay, and QD-1739 settles two-operator clearing. The automatic stop's replacement watchers and the generic two-day limits still lack answers in the reviewed `plans30-stop-watchers` and `plans30-two-day-limits` records. |
| CA-192, Compute §11.7 | QD-1736 was accepted under standing acceptance on December 3. The enclave uses the same double identity key as a sidecar, the attestation field and `H` carry its 32-byte hash, and the setup statement carries the whole key in `Signed.public_key`. Frozen provisioning still feeds the identity key directly into `H`. Route wire and signing changes to the SPLIT1 signature owner. |
| CA-193, Compute §30 and connected sections | Separate the outstanding text backed by standing acceptance from questions still awaiting an owner decision. The five accepted ancillary answers are QD-1740, enclave exit relay (§§11.8 and 30.8), QD-1741, device-local gateway switch (§30.10), QD-1742, plan policy expiry and no freshness ticket (§§5.4 and 30.7), QD-1743, opaque provider reasoning (§§6.4 and 30.7), and QD-1744, refusal of plans for a `limited_use` run (§§5.4 and 30.7). The reviewed records leave the five owner questions open for removed-member revocation (§30.6 and MODEL-7), ur.io redirect (§§30.5 and 30.12), Cathedral token copies (§30.12), “this device” while its VPN is on (§30.8), and gateway recording disclosure (§30.10). |

## Earlier rows and separate design owners

The placement review enumerated all 193 CA and 30 CR rows. CA-1–105, CA-106–130, CA-171–178, and CA-182–187 principally route through the owner ledger, DESIGN.md section sources or the named Record and handoff owners. CA-127, CA-180 and CA-190 need cross-document coordination. CA-181's original phasing lock remains subject to the pre-merge TEE exception above.

| Amendment | Review or destination |
| --- | --- |
| CA-69, CA-75 and CA-78–85 | Record §21 already covers gateway bindings, separated session bodies, kinds 54–56, tool-result content references and coverage ranges. Placement spans Record §§4.3, 5.2–5.7, 6.3–6.4, 8 and 12. Check the remaining continuation, batching and fence language with the Record owner against the current proto. |
| CA-115 and CA-119 | Route the program kinds 58–60 and session program field to Record and DESIGN §16.7. Route channel 5 and the standing-decision basis to Record §6.2 and DESIGN §§16.6 and 16.8. The canonical approval proto already declares the channel and version 4 basis. Preserve CA-168's separate prompt-program recording rule. |
| CA-127 | Record §21 and Compute §§7.12 and 24.8 gained the attached-run explanation in `77ac67cb`. The designer's Appendix D row uses fields 18–20 for thread, asking device and agent. The older planner row proposed one structured field 18. Coordinate the Record §6.4 fence with the designer and the adopted wire. |
| CA-133 and CA-134 | The strict run-object operations and thread and prompt identifiers in QD-1611 belong in §§7.12 and 20.7. The older progress-spacing proposal in CA-134 gives way to CA-159 and QD-1652. |
| CA-135 and CA-136 | §§7.12, 15.2, 18 and 25.10 and Appendix E still need the detailed release-switch, watcher, plugin, relay evidence and offer-binding follow-ups. Keep the release manifest, vendor conformance, session network and agent, enclave-session exclusion and marked-run refusals aligned with the accepted CO-52 lane answers. |
| CA-137 | §15.1 lists both `ur models --harness` spellings. QD-1607 settles separate subcommand parsing of them. The CLI owner's follow-up and eventual fold should preserve both spellings. |
| CA-182 | DESIGN owner-ledger fold for CO-53 through CO-55 and Q-PLAN-1 through Q-PLAN-9. The current Compute front matter and §30 already hold the owner text. |
| CA-183 | DESIGN §8.5, the ACL and Team compute-policy owners' `egress` and provider settings. |
| CA-184 | DESIGN §16.6, the Record and MCP owners' secret handling for plan logins and host IDs. |
| CA-185 | DESIGN §17.11, the bridge owner's model-call-specific exit choice. |
| CA-186 | DESIGN §18.8, the SDK and page Worker owners' sealed plan login. |
| CA-187 | DESIGN §2.18 and the security page, the Trust and website owners' plan privacy disclosures. |

## Verification boundary

This review makes no source or wire changes. The existing QD headings and owner statements remain available for an eventual designer-led fold. The pending reconciliation must verify each decision against the owning implementation and active gates before removing it from the ledger. It should also keep the existing Compute section references stable and check the [protocol fence reporting](../../protocol/design_fence_report_test.go), [field placement](../../protocol/design_fence_test.go) and the released [wire lock](../../protocol/wire_lock.json) on its final source.
