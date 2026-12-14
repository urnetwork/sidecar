# TEE placement and trust: does it matter who or where it runs?

*Filed 2026-12-11 for DESIGN-SECOND-PASS.md entry 21 (CO-113), whose questions Q-TEE-1 to Q-TEE-16 merge placement-and-policy.md's Q-PLACE-1 to Q-PLACE-7 and policy.md's Q-TT-1 to Q-TT-9. Local copies of the sources were kept with the research, outside the repository; paper notes are in factury's research/papers.*

This is the research for DESIGN-SECOND-PASS.md's entry 21, from the owner's feedback of 2026-12-11 (CO-113). The owner's words: "using tee you can find the cheapest energy to run models any where in the world, it doesn't matter who or where it runs".

This folder holds both halves. The trust claim is tested in this file, policy.md and the five files the table below names. Economics and placement are placement-and-policy.md, with electricity-prices.md, gpu-cost-inputs.md and tee-gpu-supply.md.

**How it was done.** Read-only on every repository; no builds. Every quote was checked against a downloaded copy of its source, with page numbers, and the copies were kept with the research, outside the repository. The shared web-search budget ran out mid-afternoon, and each file marks what it couldn't verify.

## The verdict

**It matters who, and it matters where.** A TEE keeps the host's software and staff out, mostly.

- **The physical holder.** No CPU or GPU vendor counts the machine's physical holder in scope:
  - AMD: "on-line DRAM integrity attacks ... are out of scope" (2020 white paper, p.6), restated in AMD-SB-3024, 3040 and 3048;
  - Intel: "does not change Intel's previous out of scope statement" (2025-10-28-001);
  - Arm: "beyond the security guarantees";
  - NVIDIA: "Invasive package probing and fault injection are outside this GPU threat model" (2026-10-13).
- **What a holder can do.**
  - With a $159-$1,000 memory-bus interposer and brief access, they can read memory and take keys (TEE.fail, DDRop).
  - On Intel they can then sign attestation that passes as UpToDate, for machines with no TEE at all.
  - They can relay fresh NVIDIA GPU evidence from a GPU elsewhere.
  - Even without touching the machine, the host can:
    - recover prompts on TDX from the tokenizer's memory trace (TDXRay, S&P 2026);
    - single-step both TEEs;
    - roll back disks;
    - watch the token stream's shape;
    - withhold the work;
    - on Milan, forge reports from software.
- **No location in the evidence.** Attestation names a chip and its firmware, not a place or an owner. Intel's own advice: "Relying parties should understand the physical protection properties of the platforms they are trusting."
- **The law.** Sanctions, the US Data Security Program, export controls, the GDPR's processor rules, Russian localization and DORA all turn on where the host is and who it is. Encryption changes none of that.

**The honest claim is narrower:** "Your work can run where power is cheapest. Your device checks the hardware first, and tells you who holds it and what they could see."

## Files

| File | What | Written by |
|---|---|---|
| [placement-and-policy.md](placement-and-policy.md) | the economics of "cheapest energy": the cost model, latency, the cache, weights, the literature, a placement policy, and the owner's questions Q-PLACE-1 to Q-PLACE-7 | the economics researcher |
| [electricity-prices.md](electricity-prices.md) | power prices by region, their hourly swings, and what a data centre pays | the economics researcher |
| [gpu-cost-inputs.md](gpu-cost-inputs.md) | GPU servers' capex, power, depreciation, rents, PUE and published cost shares | the economics researcher |
| [tee-gpu-supply.md](tee-gpu-supply.md) | who sells attested GPU TEE capacity, where, at what price, and who reads prompts | the economics researcher |
| [policy.md](policy.md) | the recommended policy: host classes (own, custodian, anonymous holder, no TEE), what data may go where, hardware and evidence floors, keys and weights, residency, what can't be promised, and the owner's decisions Q-TT-1 to Q-TT-9 | the trust researcher |
| [attestation-proves.md](attestation-proves.md) | what SEV-SNP and TDX evidence proves (measured boot, TCB versions, revocation, the vendors as roots, the P-256 question), Arm CCA briefly | the trust researcher |
| [physical-attacks-and-custody.md](physical-attacks-and-custody.md) | BadRAM, Battering RAM, WireTap, TEE.fail and DDRop; each vendor's scope statement verbatim; custody evidence (Intel POE, AMD VLEK, cloud vTPM, DCEA, the Proof of Cloud registry) | the trust researcher |
| [side-channels-host-control-rollback.md](side-channels-host-control-rollback.md) | host-only attacks: side channels incl. LLM-specific leaks, availability, single-stepping, time, migration, rollback, revocation in practice, the vendors as roots; verdicts on DESIGN-COMPUTE §5.3 and §5.5 | the side-channel researcher |
| [gpu-cc.md](gpu-cc.md) | NVIDIA GPU CC: what the evidence proves, the absent VM binding, bounce buffers, unencrypted HBM, PPCIe's plaintext NVLink, no TEE-I/O yet, NVIDIA as a root; verdicts on the design's GPU claims; verifier minimums | the GPU researcher |
| [law-and-location.md](law-and-location.md) | GDPR transfers and processors, localization, lawful access (CLOUD Act, FISA 702's lapse, UK IPA, China, Australia), the DOJ Data Security Program, export controls (the BIS rule of 19 Nov 2026), sanctions, the cheap-power map against the flags, residency expectations, 14 questions for counsel | the law researcher |

### Paper notes for this research (in factury's research/papers)

- **The trust researcher's:** `badram-2025.md`, `battering-ram-2025.md`, `wiretap-2025.md`, `teefail-2026.md`, `ddrop-2026.md`, `mind-the-gap-proof-of-cloud-2026.md`, `amd-sev-snp-primer-2026.md`, `amd-sev-snp-whitepaper-2020.md`, `intel-tdx-whitepaper-2020.md`.
- **Shared:** `rezabek-proof-of-cloud-2025.md`, which the economics research wrote first and the trust research extended, so there is one note per paper. The economics research's notes are named in placement-and-policy.md.
- **The GPU agent's:** `gu-gpu-confidential-computing-2507.02770.md`, `zhou-openpcc-2026.md`, `song-cross-gpu-host-memory-timing-2026.md`, `wang-cpu-gpu-tee-survey-2026.md`, `kostal-tdx-cgpu-ear-profile-2026.md`, `nvidia-hopper-cc-whitepaper-2023.md`, `nvidia-secure-ai-whitepaper-2025.md`. It also extended `zhu-hopper-confidential-computing-2024.md`.
- **The side-channel agent's:** `stackwarp-2026.md`, `tdxray-2026.md`, `mior-2026.md`, `aspbreaker-2026.md`, `whisper-leak-2025.md`, `heckler-2024.md`, `cachewarp-2024.md`, `llm-keylogging-2024.md`.
- **Filed with the entry:** `remote-timing-attacks-llm-inference-2410.17175.md` (quoted in §4.3.1 and D-TEE-15's reasons) and `milan-root-vcek-seed-2605.12990.md` (quoted in the report), written when the notes were filed, with every quote checked against the PDF.

**Licenses that allow a copy in factury:**
- DDRop (CC BY 4.0);
- Proof of Cloud (CC BY-SA 4.0);
- Mior (CC BY 4.0);
- Whisper Leak (CC0);
- WireTap (CC BY-NC-SA 4.0, non-commercial only): link only.

Every other note says to link only.

## Findings that change the current design

These are pointers only. Entry 21 of DESIGN-SECOND-PASS.md carries every change, since the current design documents are frozen.

1. **A2 broadened into a host class.**
   - A2 today is a custody registry alone (DESIGN-COMPUTE §4.3, §5.4's `custody`). Broaden it to any evidenced custodian: the person's own cloud, Intel POE, AMD VLEK, cloud TPM bound DCEA-style, or Proof of Cloud.
   - Add "anonymous holder" to every TEE label that lacks one.
2. **Long-lived secrets off anonymous holders.** That covers agents' enclaves, the mail indexer and Community store holders. This narrows CO-43 and Q-PROV-2 for Hippius and Lium, and it is the owner's call (Q-TT-2).
3. **§5.3's checks.**
   - Refuse Milan.
   - PAGE_SWAP_DISABLE is guest policy bit 25, not platform info.
   - SMT off for key-holding enclaves.
   - RAPL_DIS, and ciphertext hiding on Zen 5.
   - Each family's maximum floor across all AMD bulletins, with the mitigation bits.
   - Reject VMPL 0xffffffff.
   - TDX:
     - early collateral (evaluation number 22 or above; the default returned 20 live);
     - refuse TD_RELAUNCH_ADVISED and the two "…ConfigurationNeeded" statuses;
     - all TUD and TUP bits zero;
     - MIGRATABLE 0;
     - ICSSD where available.
   - Widen §5.5's session-binding wording from "a physical attack" to "physical, transient-execution or side-channel attack" (CVE-2026-33697's own text).
4. **GPU.**
   - Chain the GPU nonce to the CPU session, and check every GPU.
   - Track GPU identities.
   - Refuse Hopper PPCIe on anonymous hosts.
   - Set the VBIOS floors at CVE-2025-23301.
   - Correct "reuses NVIDIA evidence" to "relays fresh NVIDIA evidence".
   - Correct "no pure-Go local verifier": Google's go-nvattest-tools exists since 2026-04-29, though it uses cgo and NVIDIA's online services by default.
   - The legacy evidence has no signed "CC mode" field, and OCSP doesn't cover the device leaf certificate.
5. **Inference streams.** Shape them inside the TEE, with batches of at least 5 tokens or a constant rate. Tokenize on the client or with a data-oblivious tokenizer (TDXRay). Ask providers for both.
6. **A residency setting, `compute.residency`,** beside CO-55's egress choice. Narrow values admit only evidenced custodians.
7. **Legal exclusions, always on:**
   - no host in a comprehensive-sanctions jurisdiction;
   - none resident in a DSP country of concern;
   - none running unlicensed advanced GPUs;
   - EU and UK persons' data to named hosts until counsel answers the GDPR processor-identity question.

   Today the design screens buyers' IPs and payees' wallets, not hosts.
8. **Revocation.** AMD's CRL can't revoke a chip's VCEK. The policy's own `revoked` list and a denylist of known-public VCEKs carry the weight.

## The owner's decisions

The full text, options and reasons are in [policy.md §8](policy.md). In short, recommendation first:
- **Q-TT-1, the claim:** "cheapest power, checked hardware, holder shown", not "anyone, anywhere".
- **Q-TT-2, long-lived secrets:** custodian hosts only. That narrows CO-43 and Q-PROV-2 for the initial version.
- **Q-TT-3, anonymous-holder TEEs for prompts:** yes for per-request work, labeled. No by default for `private`-marked runs, and for EU and UK persons pending counsel.
- **Q-TT-4, custody evidence:** any named, evidenced custodian: own cloud, POE, VLEK, cloud TPM, or Proof of Cloud at Level 2 or above.
- **Q-TT-5, a residency choice:** yes, opt-in. Narrow values admit only custodian hosts.
- **Q-TT-6, floors:** adopt the CPU, GPU and side-channel minimums.
- **Q-TT-7, proprietary weights:** custodian hosts only.
- **Q-TT-8, host location:** never pay for work in sanctioned or DSP-country hosts. Make anonymous-host providers commit and screen. Counsel reviews the payment path before launch.
- **Q-TT-9, the stream's shape:** shape it inside sidecar's enclaves, ask providers, disclose otherwise.

**Decided 2026-12-11, as entry 21's questions (CO-116).** Q-TT-1 as recommended, the claim reading "Verified sellers compete for your work, so you can pay the lowest verified price. Your device checks each machine before it sends anything, and shows who holds it." (Q-TEE-1). Q-TT-2 otherwise: "Any TEE, disclosed": long-lived secrets may run on any attested TEE, anonymous holders included, the risk disclosed (Q-TEE-6). Q-TT-3, Q-TT-4, Q-TT-5 and Q-TT-8 as recommended (Q-TEE-7, Q-TEE-8, Q-TEE-9, Q-TEE-13), the written commitment asked after launch (Q-TEE-5). Q-TT-6 and Q-TT-9 are peer review's, answered as recommended (Q-TEE-10, Q-TEE-14), but Hopper's multi-GPU mode is allowed and disclosed on anonymous holders, not refused (Q-TEE-11), and the asks to providers wait until after launch. Q-TT-7 otherwise: "Any TEE": partner or proprietary weights may run on any attested TEE, the weights' owner told (Q-TEE-12).

## Unknowns

- **No production exploitation found.** None of the physical attacks has a public report of use against a production deployment as of 2026-12-11. Secret compelled access wouldn't be public either.
- **Intel's P-256 response.** Nothing found on moving TDX attestation off P-256 after the NSA advisory of 1-2 Dec 2026. Intel's quote chain is P-256 (DCAP API, p.9).
- **When the physical-attack gap closes.** Nothing ships against $159-$1,000 interposers. Intel says it is "evaluating additional architectural hardening options and detection mechanisms" (2026-09-14-001).
- **POE's reach.** Its uptake by data centers that rent GPUs, and Intel's planned POE checks in its attestation service: no date.
- **What custody the Bittensor providers could offer.** Whether any (Chutes, Lium, Hippius) can show POE, VLEK or Proof of Cloud custody. That needs asking.
- **The GPU's own gaps:** GPU-to-VM binding; TDX Connect and SEV-TIO availability with Blackwell; any direct physical attack on the GPU package (gpu-cc.md, Unknowns).
- **No Intel fix for TDXploit.** Skyfall's venue year is unconfirmed (side-channels-host-control-rollback.md).
- **The legal questions for counsel:** GDPR roles for TEE hosts; whether anonymous miners can be engaged at all; the DSP's counterparty and knowledge tests; sanctions for paying through protocol emissions; GP10 for possibly diverted chips (law-and-location.md, Questions for counsel).
- **Arm CCA:** no rented CCA capacity found; not usable for "anywhere" yet.
