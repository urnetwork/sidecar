# Handoff to the integration test developer: PiG dropped before the merge

*2026-12-11. For the developer who writes INTEGRATION.md section 10's tests in `server/sidecare2e`. Entry 22 adds HIMP-1 to HIMP-14. One of them, HIMP-12, gates version 0, since the owner had the current build drop PiG before the merge; the other thirteen gate the second pass. No existing test changed. The design is entry 22 of [DESIGN-SECOND-PASS.md](DESIGN-SECOND-PASS.md#22-harness2s-learnings-improvement-loops-that-checks-admit-in-sidecars-own-harness-co-114), whose Tests section holds every test's text. The implementation developer's note is [DROP-PIG-HANDOFF.md](DROP-PIG-HANDOFF.md).*

## What changed

- The owner dropped PiG from enclaves (CO-117, Q-HIMP-7: "Drop PiG"), and had the current build drop it now (Q-HIMP-20: "Drop it now (Recommended)").
- So HIMP-12 gates version 0, like entry 10's TEEP, entry 17's UPD and entry 20's FL-7 and FL-9 tests. Its milestone is M14, and wave 6, "M14 to M16: enclaves and TEE models", orders it, last among that wave's P1 tests.
- HIMP-1 to HIMP-11, HIMP-13 and HIMP-14 gate the second pass, in wave 8 after the tests of entries 19 to 21. There is nothing to build for them before the second pass.
- Once entries 1 to 22 are folded, section 10 plans 477 tests: 199 P0, 260 P1 and 18 P2.
  - Version 0's gate grows from 161 tests, with entry 20's FL-7 and FL-9, to 162.
  - HIMP adds 38 `stack` leg-runs and no device leg; all 825 take at most 107 hours.

## The test

| Test | What it proves | It needs |
|---|---|---|
| [HIMP-12](DESIGN-SECOND-PASS.md#himp-12) | The enclave image carries no PiG, and no module `ur` builds requires it on any leg. Attach reaches the enclave's `ur` Harness, whose hello names `ur`; a hello naming `pig` is refused as a mismatch, and `ur harness rpc --harness pig` as an unknown option. Exports, events and RPC lines still match the Pi 1.5.0 goldens. `harness_list` names only the `ur` Harness, and `ur harness rpc --manage` reaches every agent as before | a test release's image, from the image pipeline, with its recipe and measured package list; an enclave of it on FakeEnclaveProvider; a laptop attaching with `ur harness --enclave`; the Pi 1.5.0 goldens |

## The changed tests

None. No test in INTEGRATION.md names PiG.

## patch32, and how to render it

- `patch32_himp.py` goes into e2e-plan when entry 22 is folded. It runs only after the patches of entries 20 and 21, whose words it anchors on, and so after patches 14 to 31 in order.
- It writes HIMP-12, its milestone M14, into wave 6, and the other thirteen into wave 8. It adds `specs23.txt`, which spec.py reads after `specs22.txt` in their numbers' order. CO-117, the owner's answers, stays outside the check's universe, as CO-111 does, so the tests name CO-114.
- Until the fold, build HIMP-12 from the entry's Tests section, as entry 10's, 17's and 20's version-0 tests are built. Its text is what the patch renders.
- Never run e2e-plan's `insert.py`.

## What the harness needs (section 10.8)

- **The image pipeline's output for a test release:** the image, its recipe and its measured package list, readable by the test.
- **FakeEnclaveProvider,** booting that image under QEMU where the hardware allows, as 10.2's enclave leg does.
- **The Pi 1.5.0 goldens:** testdata/harness/pi-1.5.0/ and testdata/harness/rpc/.
- Nothing new. No fixture module proxy, and no PiG binary anywhere.

## Rules

- **No PiG in any fixture.** The test proves an absence: assert that no `pig` file, package or process is in the image or the agents' container.
- **The goldens are the reference.** Compare exports, events and RPC lines with the Pi 1.5.0 goldens, never with a running PiG.
- **A refusal changes nothing.** A refused hello ends the session with nothing applied; assert that no command reached the Harness.
- **The gate.** HIMP-12 gates version 0 with the rest (10.7). The other HIMP tests wait for the second pass.
