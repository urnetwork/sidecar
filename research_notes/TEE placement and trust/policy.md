# A policy that makes "anywhere" safe enough

*Filed 2026-12-11 for DESIGN-SECOND-PASS.md entry 21 (CO-113), whose questions Q-TEE-1 to Q-TEE-16 merge placement-and-policy.md's Q-PLACE-1 to Q-PLACE-7 and policy.md's Q-TT-1 to Q-TT-9. Local copies of the sources were kept with the research, outside the repository; paper notes are in factury's research/papers.*

The recommendation for the trust half of the owner's feedback of 2026-12-11: "using tee you can find the cheapest energy to run models any where in the world, it doesn't matter who or where it runs". It draws on:
- [attestation-proves.md](attestation-proves.md) and [physical-attacks-and-custody.md](physical-attacks-and-custody.md), the trust researcher's;
- [gpu-cc.md](gpu-cc.md), [side-channels-host-control-rollback.md](side-channels-host-control-rollback.md) and [law-and-location.md](law-and-location.md), written by other researchers for this task.

Placement and prices are the other researcher's (placement-and-policy.md and its three companions).

## 0. The claim, tested

| Part of the claim | Holds? | Why |
|---|---|---|
| A TEE lets work run on someone else's machine without trusting their software | **Partly** | A verified report proves vendor silicon, firmware at a known level, a measured image and a key made inside it. On current non-Milan firmware a host with software control can't read guest memory directly. But even without physical access, a host can: recover prompts on TDX from the memory-access trace of CPU-side tokenization (TDXRay, IEEE S&P 2026); single-step both TEEs; see the stream's sizes and timing; and withhold the work at will. Some firmware fixes can't be seen in any report (side-channels-host-control-rollback.md). |
| It doesn't matter **who** runs it | **No** | Every vendor puts the machine's physical holder outside its threat model. A holder with $159-$1,000 of parts and brief access can read memory, extract keys, and on Intel forge attestation that passes as UpToDate for machines with no TEE at all (TEE.fail, DDRop). Attestation can't tell an honest holder from one who did this. Intel's own advice is that "Relying parties should understand the physical protection properties of the platforms they are trusting". |
| It doesn't matter **where** it runs | **No** | (1) "Where" decides who can physically reach the machine, and whose law can order them to. (2) Attestation carries no location, so "where" can't even be checked without custody evidence. (3) Sanctions, export controls and data-transfer law attach to the place and the payee whatever the encryption (law-and-location.md). (4) The person may care, and the design already lets them choose where calls *leave* from (CO-55), but not where they *run*. |
| So the cheapest energy anywhere is fine | **Only for work whose exposure the person accepts** | The cheapest operator can also be one who skipped the TEE and forged the evidence. Without custody evidence, cheapness is no signal of honesty. |

The defensible claim is narrower: **"Your work can run where power is cheapest. Your device checks the hardware first, and tells you who holds it and what they could see."**

## 1. Principles

1. **Who holds the machine is part of the label.** The design's labels (A1, A2, AP, none) already say what is inside the boundary. Every TEE label must also say whether the holder is *named and accountable* or *anonymous*.
2. **Location is evidence or nothing.** A place counts only where custody evidence binds the chip to a named custodian in a known facility. An IP address, a provider's region field or a miner's claim never does.
3. **Exposure follows the data's lifetime.** A request whose keys die with it exposes one conversation to a physical attacker. An enclave holding a person's vault exposes everything their devices hold (CO-43). Long-lived secrets therefore go only where custody is evidenced.
4. **Law follows place and payee, not encryption.** Sanctioned places and export-controlled hardware stay excluded whatever the TEE (law-and-location.md).
5. **Say what can't be promised** (section 7).

## 2. Host classes

| Class | Who it covers | Evidence the device checks | What it can hold |
|---|---|---|---|
| **H1, own** | the person's own devices, local models | none needed | everything |
| **H2, custodian** | (a) a confidential VM in the person's own cloud account (owner decision 817); (b) a provider machine whose chip identity is bound to a named data-center custodian by Intel POE, AMD VLEK, cloud vTPM or TPM evidence (DCEA-style), or a Proof of Cloud registry entry the policy accepts, at a level and freshness the policy sets; (c) hardware URnetwork owns, only if it sits in a third party's colocation under POE or registry evidence, which still makes URnetwork the trusted custodian and breaks I-2's spirit ("even in a TEE"), so it is not recommended | the TEE evidence (§5 as today), plus the custody evidence, checked on the device against the signed policy's `custody` line (DESIGN-COMPUTE §5.4 already has one) | per-request work, long-lived secrets (enclaves, the indexer, Community store holders), proprietary weights; residency rules can be met |
| **H3, anonymous holder** | a TEE on a machine whose holder is unknown: Bittensor miners today (Chutes, Lium, Hippius), and any provider without custody evidence | the TEE evidence alone | per-request work whose keys die with it, labeled "anonymous holder", for data the person allows there; no long-lived secrets by default; no residency rule can be met |
| **H4, no TEE** | providers labeled `none` (engy, SayGM) | none | what the person sends, as today (CO-18, CO-34) |
| **Cathedral, as the owner excepted it** | containers in one shared VM, with a command channel | none per enclave | as the owner decided (Q-CATH-2), always disclosed; outside this policy |

H2 is the design's A2 label, broadened. Today A2 means only "chip identity in a custody registry the policy names" (DESIGN-COMPUTE §4.3). The broadening admits POE, VLEK and cloud-TPM custody. The A1/AP axis (whose code is inside) stays separate from H2/H3 (who holds the machine). A label then reads, for example, "AP · anonymous holder" or "A1 · custodian: Google Cloud, us-central1".

## 3. What may go where (defaults; a network may tighten them)

| Data | H2 custodian | H3 anonymous holder | Why |
|---|---|---|---|
| A one-off prompt and its answer, ephemeral keys | yes | yes, labeled, if the network allows H3 | Exposure is the request itself. The person sees "anonymous holder" and the physical-attack line before the first use (CO-33, CO-34 pattern). |
| A run carrying the `private` mark (vault, mail, calendars, connected services' data) | yes | **no by default**; the person may opt in per network | One extraction reads it all, and such data is exactly what an attacker would target |
| An agents' enclave (holds everything its sponsor's devices hold, CO-43) | yes | **no** | A physical attack there exposes the person's whole record and live tokens until they are replaced (DESIGN-COMPUTE Appendix I) |
| The network's mail indexer | yes | **no** | Every member's incoming mail, password resets included |
| A Community store on an indexer volume | yes | **no** | The store's keys and sizes over its whole life |
| Proprietary or partner model weights | yes | no | Weights in an anonymous holder's GPU memory can be copied by whoever breaks the TEE |
| Open-weight models | anywhere | anywhere | Weights are public; only the prompt matters |

*Decided otherwise (CO-116): agents' enclaves, the mail indexer, store holders and partner or proprietary weights may run on an anonymous holder's machine too, the holder and the risk disclosed (entry 21's Q-TEE-6 and Q-TEE-12). The table is the research's recommendation as proposed.*

**Where this departs from the owner's earlier positions.** It narrows CO-43 and Q-PROV-2's AP enclaves on Hippius and Lium: agents' enclaves would need H2, which today means the person's own cloud. That is owner decision Q-TT-2 below.

## 4. Minimum hardware and TCB

**CPU**
- **No Milan (EPYC 7003, DDR4) in H3, for anything.** Battering RAM costs under $50. A software-only chain extracts Milan's root VCEK seed and forges reports "for any firmware version" (arXiv 2605.12990; primer, p.41), and ASPBreaker forges the alias-check bit there. So a Milan report from an anonymous host proves nothing. In H2, Milan is the custodian's risk; Google's SEV-SNP N2D is Milan only (DESIGN-COMPUTE §11.3), acceptable only with Google as custodian. For the person's own cloud it still sits behind TDX on C3, as the design already prefers. The side-channel agent goes further and refuses Milan for any secret.
- **SEV-SNP:**
  - firmware floors per family as DESIGN-COMPUTE §5.3, minus Milan in H3;
  - ALIAS_CHECK_COMPLETE required (BadRAM; AMD-SB-3015 says the report carries it);
  - the REPORTED_TCB checked against the VCEK certificate (as today);
  - the CRL checked and the ARK pinned (as today).
- **TDX:**
  - accept OK; accept SW_HARDENING_NEEDED only for named advisories (as today);
  - **refuse TD_RELAUNCH_ADVISED** and re-provision instead (new);
  - **keep the minimum TCB evaluation data number at Intel's `update=early` level** within a short grace, e.g. 30 days from an early release, never the ~12-month `update=standard` lag (attestation-proves.md, section 3).
- **P-256.** While the NSA advisory of Dec 2026 leaves Intel's P-256 chain in doubt, long-lived secrets in H2 go to AMD first where both are offered. This extends CO-53's ordering from the enclave wizard to every long-lived secret.

**Side channels, host control and rollback** (from [side-channels-host-control-rollback.md](side-channels-host-control-rollback.md) §1.4 and §5, checked by that agent)
- **SEV-SNP: floors and mitigation bits.**
  - Hold each family's maximum floor across every AMD bulletin, microcode included: StackWarp's TCB[MICROCODE] in AMD-SB-3027, EntrySign's and RMPocalypse's SPLs, and Mior's TCB[SNP] (0x1F, 0x1E, 0x08 in AMD-SB-3059).
  - Require that bulletin's mitigation bit in CURRENT_MIT_VECTOR, and in LAUNCH_MIT_VECTOR for enclaves.
  - Re-read the bulletins: AMD edits them.
- **SEV-SNP: policy bits.**
  - Require guest policy bit 25, PAGE_SWAP_DISABLE, for every guest. It is a guest policy bit, not platform info as §5.3 says.
  - Require PLATFORM_INFO bit 5, the alias check.
  - Require RAPL_DIS where supported.
  - Refuse a VMPL of 0xffffffff.
  - Pin SEV_FEATURES in the expected launch digest.
- **SEV-SNP: key-holding enclaves.** Require SMT off (POLICY.SMT = 0; StackWarp). On Zen 5, also require ciphertext hiding (policy bit 24).
- **TDX.**
  - Use early collateral, at evaluation number 22 or above as of Dec 2026. Live, the default `standard` collateral returned 20.
  - Refuse ConfigurationAndSWHardeningNeeded and OutOfDateConfigurationNeeded.
  - Require all TUD and TUP attribute bits zero, MIGRATABLE = 0 and SERVTD_HASH = 0 (CVE-2025-30513: a migratable TD imported as debuggable).
  - Require ICSSD where the module supports it, and a module floor of 1.5.06 or above. TDXploit beat 1.5.06 even with ICSSD on, and no Intel fix was found.
- **Inference, inside the TEE.** This is where who runs the machine bites without any physical attack.
  - Send fixed-size records in batches of at least 5 tokens, or at a constant rate, and pad totals. Random padding alone didn't work (Whisper Leak).
  - Keep a per-person cache salt (the design has it), and no cross-person batches where scheduling depends on the batch.
  - Give each VM a whole GPU.
  - Tokenize on the client, or with a data-oblivious tokenizer pinned in the measurement (TDXRay).
- **Say what no report can show:**
  - Fabricked's, BreakFAST's and Skyfall's fixes, and the platform-firmware half of Mior's;
  - side channels, stream shape and availability.
- **Revocation is weaker than verifiers assume.** AMD's KDS CRL can revoke only ASKs, never a single VCEK; Trail of Bits found public VCEKs from compromised chips still certified. The policy's own `revoked` list of chip identities (§5.4) and a denylist of known-public VCEKs carry the weight.

**GPU** (from [gpu-cc.md](gpu-cc.md) §5, checked by the GPU researcher)
- **Require CPU and GPU evidence both, every GPU in the VM, with the count and topology pinned.** Chain the nonces: GPU nonce = H(client challenge ‖ CVM session key), and the CPU report data covers the challenge, the session key and the hash of every GPU report. That shows the GPU evidence was made for this session by an accepted guest. It doesn't show the GPU is in that host: nothing shipping binds the two, and TEE.fail relayed fresh evidence from a rented H100.
- **Track GPU identities beside CPU chip identities.** Flag one GPU behind several hosts.
- **Refuse Hopper PPCIe (multi-GPU) on H3.** Its NVLink traffic is plaintext on a board the holder can touch. On anonymous hosts that caps Hopper at one GPU (80-141 GB) per VM. Large models there need Blackwell's multi-GPU mode, which encrypts NVLink, or H2.
- **Version floors.** VBIOS at the CVE-2025-23301 fixes (HGX Hopper bundle 1.8.0, HGX Blackwell 1.2.1) and a driver floor. Pin NVIDIA's device and RIM roots. OCSP is checked through a relay, so NVIDIA doesn't learn each person's IP and GPU choice.
- **HBM isn't encrypted on Hopper or Blackwell.** NVIDIA relies on access control and excludes "Invasive package probing and fault injection". That is one more reason the holder matters.

## 5. Keys and weights

- **Keys made inside, never exported, bound to the session.** Every key is generated in the TEE, bound in report data, and every session bound to fresh evidence. The design already does this for enclaves (§5.5). For Chutes-style per-instance keys, the instance key's lifetime is the exposure window, so the policy should cap it, e.g. a day, and refuse older instance keys where the provider's evidence shows the key's age.
- **No shared master secret on H3.** No key that unlocks more than one person's data, or more than one incarnation's, is ever provisioned to an anonymous holder. TEE.fail's Secret Network case took one network-wide seed from one machine.
- **Count chip identities.** Watch how many instances stand behind one chip identity, and revoke the extras (DESIGN-COMPUTE §5.12). A key extracted once can serve forged evidence from any number of machines, and this is the only signal of it on H3.
- **Spread the work.** Random choice among verified instances (§5.5) limits how much any one broken machine sees. Keep it, and weight against concentration by holder where the holder is known. Entry 21 keeps the spreading across runs but draws once per run, not per call, since each call of an agent's run carries the whole context so far (placement-and-policy.md section 7.1; D-TEE-8).
- **Weights.** Open weights anywhere. Partner or proprietary weights only on H2, delivered sealed to a key bound in H2 evidence. Export rules on weights are in law-and-location.md; check them before any closed model is placed outside the US.

## 6. Residency and the person's choice

- **A new setting: where the person's TEE work may run.**
  - Called `compute.residency`; it sits beside CO-55's `models.egress`, which only chooses where calls leave from.
  - Values: `anywhere` (default), `custodian-only`, or an allow-list or deny-list of countries or blocs (`EU/EEA`, `US`, `my country`).
  - A Team's admin may set a floor, as for `compute.egress`.
- **Any value but `anywhere` admits only H2 hosts,** since only H2 has a location the device can check.
- **Legal exclusions, always on, needing no person's choice** (from [law-and-location.md](law-and-location.md), checked by that agent):
  - **No host in a comprehensive-sanctions jurisdiction:** Iran, Cuba, North Korea, Crimea, or the so-called DNR and LNR.
    - Buying a host's work there is a prohibited import or dealing under strict liability, whatever pays for it and whatever the TEE (31 CFR 560.206 and 560.306 for Iran; 515.201 for Cuba).
    - Screening payee wallets against OFAC's lists doesn't screen where a host is.
    - OFAC's cases (BitGo 2020, Kraken 2022, CoinList 2023) treat IP data the company holds as "reason to know", and expect continuous, region-level geolocation.
  - **No host resident in a DOJ Data Security Program country of concern** for US persons' data: China (with Hong Kong and Macau), Russia, Iran, Cuba, North Korea and Venezuela. Coverage turns on residence, encrypted data counts, and "access" is judged "without regard for" security measures (28 CFR Part 202).
  - **No advanced-GPU host without licensed chips** in a country where US export rules require a licence. An H2 custodian can show its licences; an anonymous H3 holder can't.
  - **No inference or GPU compute for Russian entities by EU persons or from the EU** (Reg. 833/2014, Art. 5n(1)(g)-(h), from 25 Nov 2025).
- **EU and UK persons' data needs a named host.** Under the GDPR the controller must know the "name, address, contact person" of every processor and sub-processor (EDPB Opinion 22/2024), and a transfer tool needs a named importer. An anonymous miner fails that before location comes up. No EU body has said whether processing inside a TEE abroad is a "transfer", and Sweden's IMY (Mar 2026) gave a narrow argument that a host with no access path is not a processor. Until counsel answers (law-and-location.md's questions 1-3), EU and UK persons' runs default to H2 or the person's own cloud.
- **Regulated customers need a named location.** DORA Art. 30(2)(b) requires "the locations, namely the regions or countries" in every ICT contract with an EU financial entity, and the Data Act (Art. 28) requires a cloud provider to publish its infrastructure's jurisdiction. `compute.residency` on H2 is how a Team meets these.
- **H3 hosts can't prove where they are.** So for H3, sidecar can't guarantee the exclusions above; it can only require them of the provider in writing, and screen what it can see. Whether that is enough is counsel's question (law-and-location.md's questions 4-6).
- **The cheap-power map.** Of the 27 countries with the cheapest business electricity, 12 carry no chip-licence, sanctions or DSP flag (GlobalPetrolPrices, Q3 2026). Most of the rest need a chip licence, are presumed-denial destinations, or are DSP countries (law-and-location.md §6). The cheapest power and the cleanest legal position overlap only in part.

## 7. What can't be promised, in plain words

- **No protection from the machine's holder.** No TEE sold in 2026 stops a holder with a $159-$1,000 interposer and brief access from reading memory, and on Intel from forging the check itself. On H3 the holder is unknown.
- **No location without custody evidence.** Even with it, the custodian is trusted, not verified.
- **Availability isn't part of any TEE's promise.** The host can stop, slow or starve the work: "a malicious hypervisor can always choose never to run some or all of a guest VM" (AMD, 2020, p.6).
- **Metadata leaks.** Sizes and timing reach the host and the network. Token-length and cache-timing channels are in side-channels-host-control-rollback.md.
- **The vendors' roots are trusted:** Intel, AMD and NVIDIA. That includes their keys, firmware and revocation services, and whatever their governments can compel. The P-256 question is open for Intel's chain.
- **Encryption doesn't move the law.** A TEE doesn't take work outside sanctions, export rules or data-transfer law (law-and-location.md).

## 8. Owner decisions

Each lists the options, the recommendation first.

*Decided 2026-12-11, as entry 21's questions (CO-116): Q-TT-1 as recommended, worded as entry 21's Q-TEE-1; Q-TT-2 otherwise, "Any TEE, disclosed" (Q-TEE-6); Q-TT-3, Q-TT-4, Q-TT-5 and Q-TT-8 as recommended, the written commitment asked after launch (Q-TEE-5); Q-TT-6 and Q-TT-9 peer review's, as recommended, with Hopper PPCIe allowed and disclosed on anonymous holders (Q-TEE-11) and the asks to providers after launch; Q-TT-7 otherwise, "Any TEE" (Q-TEE-12).*

**Q-TT-1. What does the product claim?**
- **(a), recommended.** "Runs where power is cheapest; your device checks the hardware first and shows who holds it and what they could see." It is true, and it is still a strong pitch.
- (b) "Anywhere, it doesn't matter who or where": false today by the vendors' own threat models.
- (c) Make no claim about place.

**Q-TT-2. Where may long-lived secrets live** (agents' enclaves, the mail indexer, store holders)?
- **(a), recommended.** H2 only (custodian evidenced). Until a Bittensor provider offers custody evidence, that means the person's own cloud. This narrows CO-43 and Q-PROV-2 for the initial version.
  - One $159-$1,000 attack on an anonymous miner's machine would expose a person's whole vault and live tokens.
  - Even without touching the machine, its holder can single-step the guest, withhold it, roll back its disk, and on Milan forge its reports from software (side-channels-host-control-rollback.md §6, items 1, 2, 5 and 6).
- (b) Any TEE (A1 or AP) as today, with the physical-attack disclosure.
- (c) H2 by default, with H3 a person's opt-in per enclave, behind a stark warning.

  If the owner wants Bittensor enclaves at launch, (c) is the fallback.

**Q-TT-3. Are anonymous-holder TEEs (H3) allowed for prompts?**
- **(a), recommended.**
  - Yes for per-request work, labeled "anonymous holder".
  - No by default for runs carrying the `private` mark, with a per-network opt-in.
  - No by default for EU and UK persons until counsel answers the GDPR processor-identity question.

  This keeps cheap capacity for most prompts. It keeps mail, vault and connected-service data off machines anyone could have broken, and it doesn't stake EU users' data on an unanswered legal question.
- (b) Yes for everything, labeled, as today.
- (c) No: TEE work only on H2.

**Q-TT-4. What counts as custody evidence** (the policy's `custody` line)?
- **(a), recommended.** All of these, each with its own freshness and the custodian named in the label:
  - the person's own cloud;
  - Intel POE from a named data-center operator under written terms;
  - AMD VLEK;
  - cloud vTPM or TPM evidence bound to the TEE (DCEA-style);
  - Proof of Cloud registry entries at Level 2 or above.
- (b) Only the Proof of Cloud registry (A2 as now).
- (c) Only clouds.

  (a) gives providers several ways in, and every one of them names an accountable party.

**Q-TT-5. Should the person be able to choose where TEE work runs** (`compute.residency`)?
- **(a), recommended.** Yes, opt-in: `anywhere` by default; any narrower value admits only H2 hosts in the allowed places. Sanctions and export exclusions are always on.
- (b) No choice; the legal exclusions only.
- (c) Residency on by default (the person's own region).

  (a) costs nothing for people who don't care, and gives Teams and EU customers a checkable answer.

**Q-TT-6. Hardware and evidence floors.**
- **(a), recommended:** section 4's list. That fixes holes in today's checks that a host can use without touching the machine.
  - Refuse Milan on H3.
  - Take each SEV-SNP family's maximum floor across all AMD bulletins, with the mitigation bits.
  - Require guest policy bit 25, the alias-check bit, RAPL_DIS, and SMT off with ciphertext hiding (Zen 5) for key-holding enclaves.
  - Use Intel's early TCB collateral, at evaluation number 22 or above, with TD_RELAUNCH_ADVISED refused, all TUD and TUP bits zero, and MIGRATABLE 0.
  - Prefer AMD for long-lived secrets while P-256 is in doubt.
  - Require CPU and GPU evidence chained by nonce, every GPU checked, no Hopper PPCIe on H3, and the VBIOS floors.
- (b) Keep §5.3 as is.

**Q-TT-7. Proprietary or partner weights.**
- **(a), recommended.** Only on H2, sealed to H2 evidence.
- (b) Any TEE.

**Q-TT-8. Where may hosts be, and who checks?**
- **(a), recommended.**
  - Sidecar never pays for work on a host in a comprehensive-sanctions jurisdiction or resident in a DSP country of concern (section 6).
  - Each H3 provider commits in writing to exclude them, and shows continuous host geolocation screening.
  - Counsel reviews the H3 payment path (gamma, emissions, USDC) before launch.

  Strict liability, and OFAC's IP-based "reason to know" cases, make silence the costliest option.
- (b) As today: buyers screened by IP and payees by wallet only.
- (c) H3 off until counsel clears it.

**Q-TT-9. Should the conversation's shape be hidden from the host?**
- **(a), recommended.**
  - In sidecar's own enclaves: shape every stream inside the TEE, with fixed-size records in batches of at least 5 tokens or at a constant rate, and padded totals.
  - Ask each TEE inference provider to do the same, and to accept client-side token IDs, so that no tokenizer runs on the CPU where TDXRay reads it.
  - Disclose the leak wherever a provider doesn't.

  Weiss et al. and Whisper Leak show the stream's shape alone reveals topics, and much of the text.
- (b) Disclose only.
- (c) Nothing.

## 9. How the other researchers' findings were folded in

All three reports were in by 2026-12-11 and are folded in above:
- **GPU** ([gpu-cc.md](gpu-cc.md)): section 4's GPU list, and Q-TT-6.
- **Side channels, host control and rollback** ([side-channels-host-control-rollback.md](side-channels-host-control-rollback.md)): section 0's first row (now "Partly"), section 4's lists, Q-TT-2's reasons, Q-TT-6 and Q-TT-9.
- **Law** ([law-and-location.md](law-and-location.md)): section 6's exclusions and the EU and UK default, Q-TT-3 and Q-TT-8.

[README.md](README.md) lists every change the design would need.
