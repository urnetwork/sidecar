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

The queue names the end of the Compute draft as the original prerequisite. The local waiting roster still records open work in `prog-m13-03` and stock qualification for `safe-m13-10`, both listed in `.stack/plan/compute-lanes.json`. No closure of the full prerequisite is recorded in the reviewed inputs. The frozen design, the amendment ledger, and the protocol fence readers are preserved for the designer's review.

## Owner statement and launch conflicts

| Queued text | Reviewed evidence | Disposition |
| --- | --- | --- |
| CR-1 and CA-107 assign QD-1479 to CO-56 | The November 30 statement about dropping the gamma requirement is already quoted in [owner decision 906](../../DESIGN.md#od-906). The designer assigned CO-56 to the Freehand-inspired Harness changes in `8d6598e6`. | Preserve the existing quotation and the designer's CO-56. Cite QD-1479 and decision 906 when tracing the payment decision. A new owner-statement number requires the designer's numbering. |
| CA-138 assigns the November 27 Cathedral decision to CO-57 | The Cathedral evaluation and the [owner decision 927](../../DESIGN.md#od-927) handoff already identify the subject. The designer assigned CO-57 to the Guided and Lean answers in `8d6598e6`. Canonical commits `ddc2a80f` and `4e29e5a5` use the planner's CO-57 in comments. | Preserve the designer's CO-57. Refer to the Cathedral evaluation and QD-1632–1634 until the designer assigns a citation. |
| CA-139 assigns QD-1629–1684 to CO-58 | The designer assigned CO-58 to the Harness amplifier research and direction in `3bf12f76`. The frozen design takes the CO series through CO-66 and the second-pass entries continue it. | Preserve the designer's CO-58 and the individual ledger answers. A bulk renumber would collide with later owner statements. |
| CR-8, CR-10, CR-11 and CR-29 revise Chutes' terms in the old §4 and §19 plan | Frozen Compute §4.7 and §19 still name SN64 gamma and a signed agreement. At `bc9e7a17`, entry 10, `TEE-PARTNER-HANDOFF.md`, and `INTEGRATION-SECOND-PASS.md` still carry the earlier gamma gate. The integration index's TEEP-11 names `FakeGammaChain`. | The supplied handoff and current TEE plan require a verified Chutes USDC account and technical checks. Gamma and a Chutes agreement are outside the current gate. An approved provider must qualify for launch. Preserve the unnamed provider's written commitment and its independent production gate. Refer the designer and integration owner to K-112 and TEEP-11 for the eventual text correction. |
| CA-143 and CA-181 carry the December 2 hold and scope lock | QD-1671 held Chutes and GPU verification during the original simplification. CO-83 and the later handoff move the common TEE path, attestations and applicable adapters to M12b. The later handoff also places beacon nonces there. | Apply the current TEE plan to the pre-merge entry 10 slice. The other second-pass entries retain their existing timing. |

For TEEP-11 the plan calls for independent fake account and technical evidence. Each input alone must leave Chutes unavailable. Both inputs allow policy and catalog admission. Expiry or failure withdraws admission. The launch still holds if neither provider qualifies. The older index's gamma-based TEEP-11 remains a discrepancy to reconcile in the integration owner's patch19 then patch20 order.

## Material already recorded or implemented

| Decision or request | Evidence and remaining documentation |
| --- | --- |
| QD-1479, CA-107 and the central point of CR-1 | Owner decision 906 already holds the original words and the change to CO-10 and CO-32. The Compute-specific §§4, 9, 10 and 19 and the related registers still contain older text. The latest TEE handoff governs the Chutes-specific portions. |
| CO-52 design follow-ups | `26a871a8` added §7.12 and `77ac67cb` closed design follow-ups, including the run context fields, the estimate and UI handoff. The later rollout, offer refresh, run progress and gateway-backed session rules in CA-148, CA-149 and CA-159 still need their own review. |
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

## Verification boundary

This review makes no source or wire changes. The existing QD headings and owner statements remain available for an eventual designer-led fold. The pending reconciliation must verify each decision against the owning implementation and active gates before removing it from the ledger. It should also keep the existing Compute section references stable and check the [protocol fence reporting](../../protocol/design_fence_report_test.go), [field placement](../../protocol/design_fence_test.go) and the released [wire lock](../../protocol/wire_lock.json) on its final source.
