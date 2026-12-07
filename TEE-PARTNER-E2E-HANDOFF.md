# Handoff to the integration test developer: TEE inference at launch, Partner P and Chutes

*2026-12-07. For the developer who writes INTEGRATION.md section 10's tests in `server/sidecare2e`. Eleven tests joined: TEEP-1 to TEEP-11. Five existing tests changed: MODEL-4, GATE-1, MAIL-6, BOT-2 and PAR-14. The design is entry 10 of [DESIGN-SECOND-PASS.md](DESIGN-SECOND-PASS.md#10-tee-inference-at-launch-partner-p-and-chutes-paid-in-usdc-co-82-co-84-co-85), whose Tests section holds every test's text. The implementation developer's note is [TEE-PARTNER-HANDOFF.md](TEE-PARTNER-HANDOFF.md).*

## What changed

- The owner wants a second TEE provider's models at launch (CO-82). The partner's name is withheld until it agrees to be named, so the design calls it Partner P, slug `partner-p`.
- The owner wants Chutes at launch too (CO-84). It is paid in USDC through its own account (CO-85: "we can pay chutes with usdc. unblock it"), and runs under its public terms with no signed agreement (CO-83: "No, launch under their public terms").
- The owner agreed that this entry is built before the merge, and that its tests gate launch (CO-83: "Yes, build before the merge (Recommended)"). Launch holds until Partner P or Chutes passes its gate.
- So the TEEP tests gate version 0, unlike the second pass's other tests. Their milestone is M12b, and wave 5 orders them with the other models' tests.
- Section 10 now plans 288 tests: 100 P0, 173 P1 and 15 P2. Version 0's gate grows from 136 tests to 147.
- TEEP-1, TEEP-2, TEEP-4, TEEP-9 and TEEP-10 are P0. Each guards what a person trusts a TEE label for, or keeps a codename from ever reaching them.

## The tests

| Test | What it proves | It needs |
|---|---|---|
| [TEEP-1](DESIGN-SECOND-PASS.md#teep-1) | A second provider's models answer attested through the Harness, the gateway and the apps, after its gate passes on recorded vectors; the record carries the result | FakeInferenceProvider's TEE half as a stand-in provider, slug `ptest`; FakeTeeEvidence; live: Partner P after its gate |
| [TEEP-2](DESIGN-SECOND-PASS.md#teep-2) | Every refusal of §5.3: an unpinned measurement, a TCB not UpToDate, debug on, an unbound key, an instance not on the model's list, failing GPU evidence, another nonce | FakeTeeEvidence's negative vectors |
| [TEEP-3](DESIGN-SECOND-PASS.md#teep-3) | The binding scheme: keys only from evidence that binds them with the device's nonce; a `prepare` under half the instances refused; the device picks the instance | a broker fake that swaps or withholds keys |
| [TEEP-4](DESIGN-SECOND-PASS.md#teep-4) | The E2E envelope matches its vectors and streams; a flipped, dropped or replayed chunk stops the stream; a nonce used twice is refused | the provider's test vectors; live: Partner P's staging endpoint |
| [TEEP-5](DESIGN-SECOND-PASS.md#teep-5) | The usage inside the ciphertext against the charge: a 5% gap raises `charge_mismatch`, and the usage record by request id settles it | a provider fake whose clear usage can differ from its sealed usage |
| [TEEP-6](DESIGN-SECOND-PASS.md#teep-6) | Paying directly: top-ups sized by the forecast and the rail's lead time, reconciliation request by request, `capacity`, the stop; Chutes' USDC top-ups go from the treasury's account to Chutes' deposit address alone | a fake provider account whose top-ups land 2 days late; NewFakeBase |
| [TEEP-7](DESIGN-SECOND-PASS.md#teep-7) | The disclosure asks nothing; it names the provider at AP and says the audit is pending; versions 2 and 3 drop those lines | a staging policy whose texts the test sets |
| [TEEP-8](DESIGN-SECOND-PASS.md#teep-8) | The 90-day recheck: a new subprocessor makes a new version; an image rolled without notice takes the models out until reviewed; a change in Chutes' public terms that bars embedding takes its models out | the stack's clock |
| [TEEP-9](DESIGN-SECOND-PASS.md#teep-9) | A TEE request never reaches a route outside the TEE, even when the broker misroutes it | FakeInferenceProvider's plain half recording what it gets; a broker fake that rewrites routes |
| [TEEP-10](DESIGN-SECOND-PASS.md#teep-10) | No codename reaches a person: the production signer refuses one, the slug rule refuses `partner-p`, and the release scan finds none | the policy pipeline's staging and production keys, and its codename list |
| [TEEP-11](DESIGN-SECOND-PASS.md#teep-11) | Chutes is refused until its gate passes, then joins by a policy and a catalog with no release: a USDC account credited and the technical checks, with no agreement and no gamma; a 429 from its evidence endpoint is met by beacon nonces and `capacity`; if Chutes objects to our reading of its terms, its line comes out at once | a fake Chutes account taking USDC on NewFakeBase; Chutes' formats on the TEE half |

## The changed tests

- **MODEL-4** moves from M15 to M12b. Its live leg is "Partner P, then Chutes, each after its gate", and its people use a model of each of two TEE providers.
- **GATE-1, MAIL-6 and BOT-2.** Their TEE parts move from M15 to M12b.
- **PAR-14.** Its first hold leaves out Appendix K's rows of cause `outside`. K-104 to K-112 hold the build, not a run, and no code's `Wait` names them.

## patch20, and how to render it

- `patch20_teep.py` goes into e2e-plan when the entry is folded. It runs only after `patch19_file.py`, whose words it anchors on.
- On a copy: apply patches 14 to 19, then run `python3 patch20_teep.py --into DIR`, then `render.py` and `check.py` in DIR.
- It refuses before patch19, a second time, and without `--into`, writing nothing.
- It adds `specs11.txt`, which spec.py reads after `specs10.txt` in their numbers' order.
- Never run e2e-plan's `insert.py`.
- Until the fold, build the tests from the entry's Tests section. Its text is what the patch renders.

## What the harness needs (section 10.8)

- **FakeInferenceProvider's TEE half for two providers.**
  - A stand-in for Partner P, slug `ptest`, with a scheme that binds the nonce and the key's hash in the report data.
  - Chutes' own formats: its per-VM certificate, its RSA signature over the attested body, its `chute_id`s and its ML-KEM-768 envelope.
  - A plain route beside the TEE one, to prove nothing reaches it.
  - An evidence endpoint that can answer 429 past a rate.
- **FakeTeeEvidence's negative vectors** for every refusal in TEEP-2, NRAS tokens under a wrong root among them.
- **Beacon nonces:** drand rounds the broker fetches per instance per window, and that the device checks.
- **A broker fake** that can swap or withhold the keys `prepare` returns, and rewrite a call's route.
- **A fake provider account** that takes top-ups with a lead time, answers usage records by request id, and can fail to credit one.
- **A fake Chutes account taking USDC on NewFakeBase**, credited from the treasury's account and reconciled against its usage exports. It replaces FakeGammaChain for Chutes.
- **The codename scan.** A list holding "Partner P" and `partner-p`, run over the release's catalog, disclosure texts in every locale, model names, `ur` output and the apps' strings.

## Rules

- **The stack runs on fakes, so no test waits on Partner P's answers or Chutes' account.** The live legs run once Partner P's gate passes, or Chutes'. Version 0 waits for one of them, its provider of models in verified hardware (10.7).
- **No fixture outside staging holds the codename.** TEEP-10 must find it nowhere a production build renders.
- **The gate.** TEEP-1 to TEEP-11 gate version 0 with the rest (10.7). Only Partner P's live leg, or Chutes', holds that provider's models.
- **A refusal never falls back.** Assert that no other model, provider, route or label is tried after a failed check.
- **No agreement for Chutes.** No test asserts a signed agreement for Chutes; its gate is its USDC account and the technical checks.
