# Handoff to the implementation developer: PiG dropped before the merge

*2026-12-11. For the developer who builds the Harness's attach link and M14's enclave image, track H's. The design is entry 22 of [DESIGN-SECOND-PASS.md](DESIGN-SECOND-PASS.md#22-harness2s-learnings-improvement-loops-that-checks-admit-in-sidecars-own-harness-co-114). Most of entry 22 waits for the second pass. One piece, dropping PiG, is built now, before the merge, as entries 10 and 17 and two pieces of entry 20 are. No code has changed. The end-to-end test is the integration test developer's: [DROP-PIG-E2E-HANDOFF.md](DROP-PIG-E2E-HANDOFF.md).*

## What was decided

CO-1 names PiG: "Look at `https://github.com/MichaelKinsy/PiG` for the harness." The design read that as PiG shipped in enclaves, one flag away: attach's `--harness pig`, and PiG pinned in the measured image (DESIGN-COMPUTE §7.3, §7.10, §11.5 and §19.7; QD-1255, QD-1318). HARN-M14-01, already built, carries it in the attach hello; HARN-M14-07, PiG in the image, isn't built.

On 2026-12-11 the owner answered entry 22's questions (CO-117):
- **Q-HIMP-7, which PiG the enclave image carries:** "Drop PiG". Enclaves stop shipping PiG as an alternative harness.
- **Q-HIMP-20, whether the current build drops it now or builds it for the second pass to remove:** "Drop it now (Recommended)".
- **Q-HIMP-19, the Harness as a package of its own:** "Keep it in the root". The Harness stays `harness_*.go`; nothing moves.

What stays:
- **Pi's formats.** The Harness keeps Pi's three formats, its events, the RPC of Pi 1.5.0 and the JSONL v3 sessions, and attach still speaks Pi's RPC to the enclave's `ur` Harness.
- **The goldens.** The Pi 1.5.0 goldens stay as they are, lines copied from PiG v0.7.0's fixtures and the Pi documentation it embeds, under their MIT licenses (`third_party/pig/`, `testdata/harness/pi-1.5.0/`, `testdata/harness/rpc/`). PiG is still never linked into `ur`.
- **The rest of entry 22** waits for the second pass: the bench's harness search, the eval suite's drafts, refined runs and the pinned set.

## Read first

1. Entry 22's "When it lands": the list of changes this build makes, which this note follows.
2. §31.14.1's paragraph "No PiG in enclaves", D-HIMP-7 and D-HIMP-20, and Q-HIMP-7 and Q-HIMP-20.
3. The entry's PiG items, 11, 15, 17 to 24, 26, 27, 29 to 41, 43 to 46, 48 to 52, 54 to 56 and 84: what DESIGN-COMPUTE.md says once the entry folds in. Until then they govern wherever the current documents ship, pin or attach PiG.
4. The entry's HIMP-12, the end-to-end test this piece has to pass.

## Change this

| # | What | In the design | In the code |
|---|---|---|---|
| 1 | The attach hello takes `ur` alone. `HarnessRpcHarnessPig` goes; the hello keeps its `harness` member, whose one value is `ur`, so a hello naming any other harness is refused by the mismatch rule it has. The file's comment names the receiving `ur harness rpc` alone, and its handshake row reads "and ur" for "and ur or pig" | §7.10 (items 18 to 23); D-HARN-4 (items 26, 27); D-HIMP-7, D-HIMP-20 | harness_rpc.go: the constant, line 64, and the comment's lines 5 and 12 |
| 2 | The hello's test: the harness-mismatch case names `"pig"` as a literal, a harness no receiver answers | §7.10's hello (item 19) | harness_rpc_test.go, line 219 |
| 3 | §15.1's form loses `--harness`: `harness rpc --session --new` | §15.1 (item 41) | cli/compute_surface_test.go: in its forms (line 37) and its unbuilt list (line 156) |
| 4 | Fixtures that name `pig` as a harness. The container socket's process outside the container, and its run, take a neutral name; what they test, a caller outside the container refused and a run above it never tainted, stands. Kind 19's sealed `harness` becomes `ur` | §8.9 (item 33); §11.10 (items 36 to 40) | enclave_container_socket_test.go (lines 208, 249, 286); approval_compute_kinds_test.go (line 140); approval_compute_detail_test.go (lines 257, 267); testdata/approval_compute/render/v5_19_enclave_create.txt (line 12) |
| 5 | A comment: "HARN's bash, git and pig" reads "HARN's bash and git" | §11.10 (item 40) | enclave_container.go, line 27 |
| 6 | The conformance ledger's Harness row drops its quote "RPC interop with pinned `pig --mode rpc`", its `pig --mode rpc` peer and HARN-M14-07 from its owners | §18's Harness row (item 43) | testdata/conformance/peers.yml, the row "The Harness" |
| 7 | PiG named only as the goldens' source: the row drops "and the pig the enclave image builds (HARN-M14-07)", and the notice drops "and the enclave image's pig" | QD-1255 (Appendix H's row) | dependencies.yml, PiG's row; NOTICE, lines 42 and 43 |
| 8 | The plan: M14 never builds HARN-M14-07, PiG in the measured image and attach's `--harness pig`; QD-1255's and QD-1318's "Builds" read without it | §19.1, §19.3, §19.4, §19.7 (items 48 to 52, 54, 55); §11.5 (item 35) | M14's plan and image recipe; no other file of the repository names the task but those in changes 6 and 7 |

HANDOFF.md section 11 already names this piece, beside entries 10 and 17 and entry 20's two pieces, and points here.

All of it is one change, made before M14's image work starts. Nothing in it waits on anything else, and Appendix K gains no row.

## What follows the current documents until the fold

- DESIGN-COMPUTE.md and DESIGN-COMPUTE-AMENDMENTS.md keep their words until the second pass folds entry 22. Build this piece from the entry, as entries 10 and 17 are built. Where they disagree, the entry governs these parts alone: PiG in the image (§11.5, §19.7), attach's `--harness pig` (§7.10, §15.1), PiG in the gateway's, the run handles' and the container's text (§8.7, §8.9, §11.10, §24.8), Q-HARN-4's "one flag away", and the "Builds" of QD-1255 and QD-1318 that name HARN-M14-07.
- Everything else follows the current documents. The Harness's files don't move (Q-HIMP-19).
- check/conformance_test.go reads DESIGN-COMPUTE.md §18 as it stands. After change 6 the ledger's remaining quote, "event JSON goldens against Pi 1.5.0", is still there, so the check holds. At the fold the row's new words, "RPC lines against Pi 1.5.0's recorded ones", can be quoted too.

## Rules that are easy to miss

- **Keep the hello's `harness` member.** Its one value is `ur`, so the wire format doesn't change, and a caller that names anything else is refused as a mismatch, as now.
- **Don't touch the goldens.** `third_party/pig/`, `testdata/harness/pi-1.5.0/` and `testdata/harness/rpc/` stay as they are, and so do their SOURCES files and NOTICE's lines about them.
- **Leave PiG where it names a reader of Pi's formats.** Comments such as "which Pi and PiG open" stay true: PiG still opens an export.
- **No PiG anywhere in the image.** Not in the recipe, the package list or the image's tools.
