# Side channels, host control and rollback: what the party running the machine can still do to SEV-SNP and TDX

*Filed 2026-12-11 for DESIGN-SECOND-PASS.md entry 21 (CO-113), whose questions Q-TEE-1 to Q-TEE-16 merge placement-and-policy.md's Q-PLACE-1 to Q-PLACE-7 and policy.md's Q-TT-1 to Q-TT-9. Local copies of the sources were kept with the research, outside the repository; paper notes are in factury's research/papers.*

This is research for the trust half of the owner's feedback of 2026-12-11: "using tee you can find the cheapest energy to run models any where in the world, it doesn't matter who or where it runs".

**Scope.** An untrusted host or hypervisor attacks an AMD SEV-SNP or Intel TDX confidential VM using control it already has: root, the hypervisor, and for some attacks the BIOS, the BMC, or a PCIe card it plugs in. The workloads are remote LLM inference and long-lived enclave VMs that hold a person's keys. The verifier is the person's device.

**Covered elsewhere:**
- physical memory-bus attacks: [physical-attacks-and-custody.md](physical-attacks-and-custody.md);
- what a passing report proves, TDX's status list and Intel's TCB-R dates: [attestation-proves.md](attestation-proves.md);
- GPU evidence: gpu-cc.md.

**Method:**
- Every quote was read verbatim in a downloaded copy: curl, then `pdftotext -layout`, or HTML converted to text. The copies were kept with the research, outside the repository.
- Page numbers are PDF pages, unless a proceedings page (USENIX, CCS, four digits) or a printed page is named.
- "Unverified" and "not found" mean exactly that.
- All sources were accessed 2026-12-11.
- The shared web-search budget ran out during the work, so a few identifiers stay unverified (section 7).
- Three parallel parts fed this file: A (hardware side channels), B (LLM leaks) and C (rollback, TCB, roots); their working notes were kept with the research.

## In short

1. **The host decides whether the work runs at all.**
   - AMD: guest availability "is not part of any of the SEV technology threat models as a malicious hypervisor can always choose never to run some or all of a guest VM" (SEV-SNP white paper, Jan 2020, p.6).
   - Intel: "Protecting a TD against denial of service by the VMM is not a security objective of Intel TDX" (TDX white paper, doc 690419, p.2).
   - An enclave's keys can be withheld for good.
2. **A TDX host can read prompts.**
   - TDXRay (IEEE S&P 2026) "can reliably recover user prompts from a single memory access trace" (p.1), with 91.5% and 94.2% average similarity (p.11). A GPU TEE doesn't help, because tokenization runs on the CPU (p.9).
   - SparSEEty (arXiv, Aug 2026) recovers prompt and response tokens from sparse CPU serving inside a TDX CVM, at BLEU >0.95.
   - On SEV-SNP, Relocate-Vote (USENIX Sec 2025) leaks "token information during sparse LLM inference".
3. **The shape of the token stream leaks, and the host sees it first.**
   - Weiss et al. reconstructed 27% of responses and inferred the topic of 53% from packet sizes (USENIX Sec 2024).
   - Whisper Leak reaches "often >98% AUPRC" on 28 models (Nov 2025).
   - Random padding as deployed only moved that from 97.5% to 92.9%. Batches of 5 or more tokens, or a constant rate, inside the TEE are what work.
4. **Users of one instance leak to each other inside the TEE.**
   - KV-cache sharing leaks other users' prompts at 95-99% success (NDSS 2025).
   - Global prompt caches were found at 7 of 17 API providers (ICML 2025).
   - On an anonymous host, the operator can be one of the users.
5. **Milan and Genoa hosts can read guest ciphertext.**
   - AMD: SNP on 3rd and 4th gen EPYC does "not limit the hypervisor's ability to view guest ciphertext" (AMD-SB-3021). Heracles (CCS 2025) turns that into a chosen-plaintext oracle.
   - The checkable defenses are PAGE_SWAP_DISABLE (guest policy bit 25, ABI 1.58) and, on Zen 5 only, ciphertext hiding (policy bit 24, PLATFORM_INFO bit 4).
6. **SMT is an integrity hole on SEV-SNP.**
   - StackWarp (USENIX Sec 2026): "leaving SMT enabled undermines SEV-SNP integrity guarantees today" (p.5691).
   - The microcode fix shows as a TCB[MICROCODE] floor per family (AMD-SB-3027). POLICY.SMT = 0 is checkable in the report.
7. **Single-stepping still works on both.**
   - SEV-SNP has no defense in its documents.
   - TDX's defense in the TDX module has been beaten twice: TDXdown (CCS 2024; fixed in module 1.5.06), then TDXploit (USENIX Sec 2025), which beat 1.5.06 with instruction counting (ICSSD) enabled. No Intel fix was found for TDXploit.
8. **Host-side firmware attacks have forged attestation, and some fixes can't be seen in a report.**
   - RMPocalypse (CCS 2025), Fabricked (USENIX Sec 2026), BreakFAST (S&P 2026) and Mior (CCS 2026) all forge attestation from host software, BIOS or a PCIe card.
   - On Milan, a software-only chain extracts the root VCEK seed and forges "valid attestation reports for any firmware version" (arXiv 2605.12990). AMD answered that no action was "necessary".
   - Fabricked's and BreakFAST's fixes are BIOS-only, and AMD removed their TCB values from the bulletins on 2026-09-24. Skyfall's bulletin lists no attestation value.
9. **Revocation doesn't work as verifiers assume.**
   - AMD's KDS CRLs are signed by the ARK, so they can only revoke ASKs. No VCEK is or can be listed.
   - Trail of Bits found public VCEKs from compromised chips that AMD keeps certifying (report p.54).
   - AMD shipped Mior's fixed firmware about 90 days before it published the threshold.
   - Intel's default ("standard") TDX collateral is about 12 months behind. Live today, it returned evaluation number 20, where `update=early` returned 22, so a host that skipped both 2026 TCB recoveries reads UpToDate.
10. **Nothing gives stored state freshness.**
    - SNP's derived keys and TDX's new platform-bound sealing keys are deterministic, with no counter.
    - The dm-integrity authors on authenticated disk encryption: "we present algorithms that do not protect from the replay attack" (Brož et al., p.5). A host can return an old disk, an old sealed blob or an old snapshot.
11. **Migration is a back door.** CVE-2025-30513 (Google's TDX review, Feb 2026) let a compromised destination VMM run "an exploit in which a migratable TD is imported as a debuggable TD".
12. **The vendors are roots for firmware, microcode and keys.**
    - EntrySign broke AMD's microcode signature check on Zen 1 to Zen 5 (Google, Feb to Mar 2025).
    - Trail of Bits: "AMD personnel can modify SEV-SNP firmware and control CPU attestation mechanisms" (report p.25).

## 1. Side channels

Both vendors put this class out of scope.
- **AMD.** "Architectural side channel attacks on CPU data structures are not specifically prevented by any hardware means." And: "Fingerprinting attack protection is also not supported in the current generation of these technologies." (SEV-SNP white paper, Jan 2020, p.6.) Table 1 (p.7) marks "Architectural Side Channels", "Page-level Side Channels" and "Performance Counter Tracking" as not mitigated for SEV-SNP; the marks were read from the rendered page.
- **The Linux kernel's threat model** for SNP and TDX guests counts them in the attack surface left to the guest: "This includes any possible side-channels, as well as transient execution side channels."
- **AMD on TDXRay's techniques:** "AMD believes that all side-channel techniques demonstrated in the paper fall within the category of already known, documented, and out-of-scope behaviors as defined in the published Secure Encrypted Virtualization – Secure Nested Paging (SEV-SNP) threat model." (AMD-SB-3044, 2026-05-12.)

### 1.1 Table: microarchitectural, ciphertext and injection attacks by the host

"Visible in attestation" says what a verifier can require from a signed report: a TCB SVN, a policy or platform-info bit, a VMSA feature that only the launch measurement covers, or nothing.

| Work | Date, venue | Host capability needed | Leaks or breaks | Vendor ids | Visible in attestation |
|---|---|---|---|---|---|
| SEV-Step | arXiv Jul 2023; TCHES 2024(1) | Hypervisor: APIC timer, nested page faults, cache probing | Single-steps SEV VMs; LUKS2 volume key by a cache attack | None (out of scope) | Nothing |
| CacheWarp | USENIX Sec 2024; AMD-SB-3005 (2023-11-14) | Hypervisor interrupts the VM and runs INVD | Integrity: guest writes undone. RSA-CRT key, OpenSSH login, sudo | CVE-2023-20592 | TCB: Milan TCB[SNP] >= 0x14 and TCB[MICROCODE] >= 0xD1 (B1) or 0x34 (B2). Genoa not affected; "CacheWarp is not possible on Intel CPUs" (p.1138) |
| WeSee | IEEE S&P 2024 | Hypervisor injects #VC (vector 29) | Arbitrary read and write, kTLS keys, root shell | CVE-2024-25742 (Linux before 6.9); AMD-SB-3008 | Guest kernel only, through the launch measurement |
| Heckler | USENIX Sec 2024 | Hypervisor injects int 0x80, int 0, int 14 | OpenSSH and sudo authentication bypass on SNP **and TDX** | CVE-2024-25744 (Linux 6.6.7), CVE-2024-25743 (Linux "through 6.9"); AMD-SB-3008 | Guest kernel only |
| TDXdown | ACM CCS 2024 | APIC timer plus lowered CPU frequency fools the TDX module's heuristic | Single-steps TDs; StumbleStepping counts instructions (ECDSA nonce bits) | CVE-2024-27457 (module before 1.5.06); INTEL-SA-01099 per the CVE record | TDX module SVN for single-stepping; nothing for StumbleStepping |
| TDXploit | USENIX Sec 2025 | Host runs its own TD to read the mitigation's RNG state; APIC timer; clflush | Single-steps module 1.5.06 at ">99.99 %" with ICSSD on; Flush+Flush on TD memory; ECDSA key | Intel advisory id: not found | Unknown |
| CounterSEVeillance | NDSS 2025; AMD-SB-3013 (2024-10-14) | Hypervisor reads 228 exposed performance events while single-stepping | RSA-4096 key from one Mbed TLS signature "in less than 8 minutes" | AMD-SB-3013: "Performance counters are not protected" | Nothing on Zen 3/4; Zen 5 PMC virtualization: unverified |
| CipherLeaks | USENIX Sec 2021 | Hypervisor reads VMSA ciphertext | Register values, so constant-time RSA and ECDSA keys | CVE-2020-12966; AMD-SB-1013 | VmsaRegProt in the measured VMSA, plus TCB |
| Generic ciphertext channel | IEEE S&P 2022; AMD-SB-1033 | Hypervisor watches any page's ciphertext over time | Data values in crypto code | CVE-2021-46744 | Nothing before Zen 5 |
| CIPHERSTEAL | IEEE S&P 2025 | Ciphertext plus write tracking | Inputs to TEE-shielded neural networks | Same class as AMD-SB-1033/3021 | Zen 5 ciphertext hiding: policy bit 24, PLATFORM_INFO bit 4 |
| Relocate-Vote | USENIX Sec 2025 | SNP_PAGE_MOVE plus ciphertext | ASLR offsets, OpenVDB data, "token information during sparse LLM inference" | AMD-SB-3021 (2025-08-12), no CVE | Policy bit 25 PAGE_SWAP_DISABLE; on Zen 5 also bit 24 and PLATFORM_INFO bit 4 |
| Heracles | ACM CCS 2025 | Page move and swap commands plus ciphertext, as a chosen-plaintext oracle | Kernel memory, keys, passwords, web sessions | AMD-SB-3021 | As Relocate-Vote |
| PowerHooK | AMD-SB-3032 (2026-08-10) | "a software-based power –side-channel attack targeting AMD SEV technologies, including SEV‑ES and SEV‑SNP" (bulletin; paper not read) | Not read | AMD-SB-3032 | Policy bit 23 RAPL_DIS ("restrict or disable hypervisor access to RAPL, which mitigates this attack vector") |
| StackWarp | USENIX Sec 2026; AMD-SB-3027 (2026-01-15, TCB values added 2026-02-27) | Hypervisor on the SMT sibling sets bit 19 of MSR 0xC0011029 | Integrity: stack-pointer shift. RSA-CRT key, OpenSSH bypass, sudo, ring-0 ROP | CVE-2025-29943 | TCB[MICROCODE] >= DE (Milan), 47 (Milan-X), 56 (Genoa), 51 (Genoa-X), 1B (Bergamo), 51 (Turin), 4E (Turin Dense); "N/A for Siena". Also POLICY.SMT, PLATFORM_INFO.SMT_EN, and SMT protection in the measured VMSA |
| TDXRay | IEEE S&P 2026; Intel announcement 2026-04-02; AMD-SB-3044 | Host: SEPT block and unblock, Load+Probe, TSX-Probe, MWAIT-Probe | Cache-line memory traces; AES key; LLM prompts from the tokenizer in one trace | Intel INTEL-2026-04-02-001 (read only through a summarizer), no CVE | Nothing |
| Skyfall | IEEE S&P (accepted per The Hacker News; the year is unverified, CSA says 2027); AMD-SB-3061 (2026-11-10) | Hypervisor forces VMRUN failures and samples state through Transient Scheduler Attacks and counters | Guest registers (a disk key in a test), three cache lines per page; also microcode and SMM data | CVE-2026-40671 | Microcode level only. The bulletin lists no TCB value, so a verifier has nothing to require |
| QoS channels | AMD-SB-3035 (2026-05-12) | CAT, CMT, MBA, MBM, CDP | Not described | AMD: out of scope | Nothing |
| RMP entry caching | AMD-SB-3036 (2025-10-20) | Unprivileged process on an SNP host | "up to six bits of physical address information" | AMD: no immediate impact | Nothing |

AMD's attestation report gained a mitigation vector in ABI 1.58 (May 2025): LAUNCH_MIT_VECTOR and CURRENT_MIT_VECTOR (section 2.6). No side-channel bulletin above assigns a bit. AMD-SB-3027's "SEV Table" reads "CVE-2025-29943 | N/A | N/A | N/A", and AMD-SB-3029's column reads N/A. Firmware-level bulletins do assign bits (section 3.6).

### 1.2 Detail

**Single-stepping and instruction counting**
- **SEV-Step** (TCHES 2024): "In this paper, we demonstrate that SEV VMs can also be reliably single-stepped." And: "We demonstrate SEV-Step's capabilities by carrying out an end-to-end cache attack against SEV that leaks the volume key of a LUKS2-encrypted disk." (arXiv 2307.14757, p.1.) AMD keeps the timer interrupt as a feature. The hypervisor "can always regain control when it desires (e.g., via a physical timer interrupt)" (white paper, p.6).
- **TDXdown** (CCS 2024): "We reliably single-step TDX-protected VMs by deluding the TDX security monitor about the elapsed processing time used as part of the detection heuristic." On instruction counting: "Intel will not provide countermeasures against instruction counting attacks like StumbleStepping as part of the TDX module and instead refers to their Software Security Guidance information" (preprint, pp.1 and 2).
- **TDXploit** (USENIX Sec 2025):
  - "TDXploit exploits a fundamental flaw in Intel's single-stepping mitigation, ironically, achieving a higher (>99.99 %) single-stepping accuracy than without mitigations. We recover the mitigation's internal state using an attacker-controlled TD." And: "A key finding is that clflush bypasses Intel's defenses, allowing Flush+Flush attacks on TDX guest physical memory." (p.1207.)
  - Its setup is the strongest configuration: "The victim guest enforces that the ICSSD method for single-stepping detection is enabled and that hyper-threading is disabled." (p.1211.)
  - Intel confirmed the issue on 22 January 2025 (p.1208). No advisory id or fixed module version was found.
- **CounterSEVeillance** (NDSS 2025): "Our attack is the first to exploit performance counter side-channel leakage with single-instruction resolution from SEV-SNP VMs and works on fully patched systems." (p.1.) AMD-SB-3013: "Performance counters are not protected by SEV, SEV-ES, or SEV-SNP." And: "PMC virtualization, planned for availability on AMD products starting with "Zen 5", is designed to protect performance counters from the type of monitoring described by the researchers."

**State corruption**
- **CacheWarp** (USENIX Sec 2024): "CacheWarp only has to interrupt the VM at an attacker-chosen point to invalidate modified cache lines without them being written back to memory. Consequently, the VM continues with architecturally stale data." (p.1135.)
  - AMD-SB-3005 gives "TCB Values for SNP Attestation": "TCB[SNP]>=0x14 AND B1 – TCB[MICROCODE]>=0xD1 B2 –TCB[MICROCODE]>=0x34".
  - It also says "This issue has not been found to impact AMD 4th generation "Genoa" EPYC™ processors".
- **StackWarp** (USENIX Sec 2026):
  - "Our reverse engineering shows that the state of the stack engine is not correctly synchronized across the logical cores, allowing an attacker to deterministically adjust the stack pointer on the sibling logical core across Zen generations, including fully patched Zen 5." And: "Disabling SMT is an immediate, effective stopgap." (pp.5691-5692.)
  - "AMD announces an SEV feature called SMT protection, which forces the sibling thread to remain idle while an SEV-SNP VM is running [46]. This feature is enabled by setting a specific bit in the Virtual Machine Save Area (VMSA) before launching the SEV-SNP VM. Its status is included in the attestation report" (p.5703). A verifier sees that bit only through the launch measurement, which covers the VMSA.
  - AMD-SB-3027: "This attack could allow a malicious hypervisor to manipulate the configuration of the CPU pipeline, potentially resulting in corruption of the stack pointer inside an SEV-SNP guest running on the sibling (Simultaneous Multithreading) SMT thread."
  - The authors found "no unexpected effects" on TDX (p.5703).

**Interrupt injection**
- **WeSee** (S&P 2024):
  - "We present [WeSee] attack, where the hypervisor injects malicious #VC into a victim VM's CPU to compromise the security guarantees of AMD SEV-SNP." (p.1.)
  - "All SEV SNP-capable processors support restricted and alternate injection modes which can be used to prevent [WeSee]. Currently, the software support to enable these modes are not available in the Linux kernel." (p.15.)
  - AMD-SB-3008: "AMD believes that this vulnerability lies in the Linux® kernel implementation of SEV-SNP".
- **Heckler** (USENIX Sec 2024):
  - "With AMD SEV-SNP and Intel TDX, we demonstrate [Heckler] on OpenSSH and sudo to bypass authentication." (p.3459.)
  - On AMD's injection modes: "it does not fundamentally introduce any filtering or dropping rules" (p.3471).
  - TDX blocks injected vectors 0-30 only (section 2.2). int 0x80 is above that range.

**Ciphertext**
- **AMD-SB-3021** (2025-08-12):
  - "The security features of SEV-SNP for 3rd and 4th generation EPYC™ processors do not limit the hypervisor's ability to view guest ciphertext."
  - "The ability of the hypervisor to move or swap guest pages can be disabled via guest-specific policy controls in SEV-SNP."
  - "Ciphertext hiding limits the hypervisor's ability to view guest ciphertext during guest execution, reducing the potential risk of ciphertext side channels."
- **Relocate-Vote** (USENIX Sec 2025): "In this work, we demonstrate the generality of this attack primitive by using it to de-randomize Address Space Layout Randomization, extract 3D object data from OpenVDB, and leak token information during sparse LLM inference." (p.1.) It contrasts TDX: "Intel TDX enforces access control over memory reads as a mandatory security measure, preventing the hypervisor from accessing ciphertexts in CVM's memory." (p.2.)
- **Heracles** (CCS 2025):
  - "By re-encrypting guest data at precisely chosen DRAM locations, we can create a chosen plaintext oracle allowing us to leak guest memory at block granularity." (p.1.)
  - On PAGE_SWAP_DISABLE, AMD told the authors "this is a feature update, and not a mitigation in response to our disclosure, that limits Heracles. This feature was made public in May 2025 (SEV-SNP ABI version 1.58 [7])." (p.2.)
  - On Zen 5: "The CPUID flag, on our Zen 5 CPU, indicates support for ciphertext hiding, yet the SNP initialization fails if we enable it." (p.12.)
- **Ciphertext hiding's conditions** (ABI 1.58):
  - "Ciphertext hiding for DRAM prevents host accesses from reading the ciphertext of SNP guest private memory. Instead of reading ciphertext, the host will see constant default values." And: "A platform is capable of ciphertext hiding if DDR-BF mode is configured." (p.80.)
  - It also requires no CXL memory: "If there is CXL memory present in the system, the firmware returns INVALID_CONFIG." (p.82.)
- **CipherLeaks** (USENIX Sec 2021) is fixed by VMSA register protection: "AMD has developed mitigation in the VMSA Register Protection feature to help protect against a malicious hypervisor." (AMD-SB-1013.)

**Memory traces on TDX: TDXRay** (IEEE S&P 2026)
- "TDXRay can reliably recover user prompts from a single memory access trace, thus posing a severe threat to private LLM inference." And: "the host retains operational control over scheduling, memory management, and I/O." (p.1.)
- "Because this attack targets tokenization, which typically occurs exclusively in the CPU, it requires no shared CPU/GPU memory or access to GPU internals. The LLM's inference could occur in a GPU, and our attack would remain successful." (p.9.)
- "For Llama 3.2, we achieve an average similarity score of 91.5 % in this experiment, with 287 of 500 prompts being recovered perfectly. The scores for Gemma 3 are even higher, with an average similarity score of 94.2 % and 316 perfect recoveries." (p.11.)
- Secrets inside prompts: credit-card details "in 79.2 % of samples with Llama 3.2 and 93.6 % with Gemma 3" (p.12).
- The S&P meta-review: "System-level mitigations beyond data-oblivious tokenization are not empirically validated." (p.18.)
- Intel's announcement (2026-04-02) points to software practices inside the TEE. It was read only through a summarizer (intel.com refused curl), so it isn't quoted here.

**Skyfall** (AMD-SB-3061, 2026-11-10)
- "A security researcher reported a flaw in VMRUN error handling that may expose Secure Encrypted Virtualization -Secure Nested Paging (SEV-SNP) guest register data to a privileged attacker via a Transient Scheduler Attacks (TSA) side channel attack resulting in a loss of confidentiality."
- The bulletin lists microcode of 2026-08-12 (for example Milan-B1 0x0A0011E1, Turin 0x0B002176), with PI firmware "Target release planned for Nov'26". It gives no TCB value.

### 1.3 LLM-specific leaks a host or network observer can use

A TEE ends TLS inside the guest, but every record's size and send time leave through the host's virtual NIC. The host sees them first, then any on-path observer. Cross-user cache leaks come from the serving software inside the TEE, and the TEE's boundary encloses all users of the instance.

| Work | Date, venue | Attacker | Leaks | TEE hides it? | Mitigation and cost |
|---|---|---|---|---|---|
| Weiss et al., "What Was Your Prompt?" | USENIX Sec 2024 | Passive network observer | Responses from per-token packet sizes: 27% reconstructed, topic of 53% | No | Random padding, token grouping, whole-response batching. Vendors patched "Within the first month". Cloudflare added a random `"p"` field (2024-03-14) |
| Whisper Leak (Microsoft) | arXiv 2511.03675, 2025-11-05 | Passive network observer | Prompt topic, "often >98% AUPRC" on 28 models; 17 of 28 at 100% precision at 5-20% recall with 10,000:1 noise | No | Random `obfuscation` field (OpenAI Aug 2025, Azure Oct 2025) is partial: 97.5% to 92.9%. Batches of 5 or more tokens "mitigates the majority of risk". Packet injection costs 2-3× traffic |
| Carlini & Nasr, remote timing | arXiv 2410.17175, 2024-10-22 | Network observer (passive or active) | Topic at 90%+ precision from speculative-decoding timing; distinguishes messages on production systems | No | A constant output rate "will thwart our attacks completely" |
| Wei et al., "When Speculation Spills Secrets" | arXiv 2411.01076 (v4 2026-02-11); venue unverified | Network observer | Query fingerprint (1 of 50) >75% | No | Fixed 1024-byte padding: random guessing at 230× payload |
| Zhang et al., "Time Will Tell" | arXiv 2412.15431, 2024-12-19 | Network timing | Output language >75% precision, from token count | No; non-streaming still shows totals | Pad output token count and length to the longest expected |
| Gu et al., prompt-caching audit | ICML 2025 | Another API user | Global cache sharing at 7 of 17 providers | No | Per-organization or per-request isolation |
| Wu et al., "I Know What You Asked" | NDSS 2025 | Ordinary user of a shared server | Others' prompts: 99% input, 98% template, 95% with no prior knowledge | No | Hide KV-cache activity; randomize scheduling |
| Song et al., "Early Bird"; InputSnatch | arXiv 2409.20002; 2411.18191 | Co-tenant | System and peer prompts (89% success) | No | Share prefix caches only in blocks; per-user isolation |
| Yona et al., MoE prompt stealing | arXiv 2410.22884, 2024-10-30 | Co-tenant in the same batch | Whole prompt via expert-choice routing | No | Don't batch people where routing depends on the batch |
| Nuriyev & Kulp, MoE routing | arXiv 2602.04105; ICLR 2026 workshop | Host running part of a model | 91.2% of tokens from expert selections | Not across hosts | Keep a person's model on one trusted boundary |
| SparSEEty | arXiv 2608.02995, 2026-08-04 | Malicious host against a TDX CVM | Prompt and response tokens, BLEU >0.95 | No | Avoid sparse or CPU-offloaded inference in a CVM |
| Behind Bars | USENIX Sec 2026 | Attacker in another MIG slice | Output token count | No, where MIG is shared | Whole GPU per CVM (NVIDIA's CC configurations exclude MIG) |

Key quotes:
- Weiss et al., p.3367: "Using these methods, we were able to accurately reconstruct 27% of an AI assistant's responses and successfully infer the topic from 53% of them." The attacker "is capable of observing the encrypted network packets, either within the Local Area Network (LAN) of Bob or somewhere in the internet infrastructure between Alice and Bob" (p.3370).
- Whisper Leak, printed p.11: "This suggests that random padding alone, as currently implemented, provides only partial mitigation." And p.13: "Importantly, no single mitigation eliminates the vulnerability entirely."
- Microsoft's blog (2025-11-07) on the deployed fix: "OpenAI, and later mirrored by Microsoft Azure, implemented an additional field in the streaming responses under key "obfuscation," where a random sequence of text of variable length is added to each response."
- Carlini & Nasr, p.13: "Specifically, we apply a simple constant output rate defense which will thwart our attacks completely". Its cost: "If no data is ready, we send an empty message (wasting bandwidth). If more data is ready than can be sent, we send just one message (increasing latency)."
- NDSS 2025, p.4: "The adversary's capabilities are the same as those of an ordinary user, with no direct control over the inference server."
- SparSEEty, p.1: "We instantiate SparSEEty against an LLM serving system protected inside an Intel TDX confidential virtual machine (CVM)".
- vLLM's prefix-caching design doc: "By including a cache_salt in the request, this value is injected into the hash of the first block, ensuring that only requests with the same salt can reuse cached KV blocks."
- The cost of full isolation: "With every request isolated, however, this forfeits all reuse and much of the throughput it provides." (Isonomy, arXiv 2611.27596, Dec 2026 preprint, p.1.)
- NVIDIA's CVM threat model v1.0.0: "Protect data that leaves the CVM and its assigned GPUs separately, including network connections and stored artifacts." Also: "This model assumes whole-GPU assignment to one CVM."

Not verified: the venue of "When Speculation Spills Secrets". Seen in snippets only: NDSS 2026 "Cache me, catch you", OptiLeak and CachePrune. Also unverified is whether Google, Anthropic or Alibaba pad; Whisper Leak says only that they batch. No paper was found that recovers prompts from CPU-to-GPU transfer sizes in GPU CC mode.

### 1.4 What a TEE hides for inference, and what the design must add

- **Hidden from a software-only host:** memory contents, as long as the CPU fixes hold (section 3.6).
- **Not hidden:**
  - stream shape (sizes, timing, totals);
  - cross-user cache and batch effects;
  - CPU-side token-dependent memory access: tokenization (TDXRay), sparse or offloaded inference (SparSEEty, Relocate-Vote);
  - routing traces that cross hosts.
- **What the design can apply inside the TEE:**
  - fixed-size records in batches of at least 5 tokens, or a constant rate;
  - padded totals;
  - a per-person cache salt and no cross-person batches where routing or scheduling depends on the batch;
  - one person's model on one boundary;
  - a whole GPU per CVM;
  - a data-oblivious tokenizer pinned in the measurement, or tokenization on the client.

## 2. Host control

The party that runs the machine keeps the scheduler, the interrupt controller, the timers, every device and the power switch.

### 2.1 Availability is excluded, in the vendors' words

- **AMD.** "The second aspect of availability is whether the guest enjoys any guarantees of availability such as a minimum run-time. This is not part of any of the SEV technology threat models as a malicious hypervisor can always choose never to run some or all of a guest VM." (SEV-SNP white paper, Jan 2020, p.6.) Table 1 (p.7) marks "Denial of Service on Guest (Example attack: Malicious hypervisor refuses to run guest)" as not mitigated.
- **Intel.** "The VMM continues to be the resource manager, and TDs do not have privileges to deny service to the VMM. Protecting a TD against denial of service by the VMM is not a security objective of Intel TDX." (Intel TDX white paper, doc 690419, p.2.) Page 8: "providing protection against denial-of-service attack from compromised VMM is out of scope for TDX."
- **Intel's guest-hardening spec** (last updated 2026-04-02): "The denial-of-service (DoS) attacks towards the TDX guest kernel is out of scope here since the TDX guest resources are fully under the control of the VMM and are able to perform DoS towards the TDX guest by default."
- **Google's TDX review** (Feb 2026, p.4): "Availability is not included in the security objectives because a host VMM can simply deny the Intel TDX Module and TDs the platform resources required for operation."
- **The Linux kernel's threat model** for SNP and TDX guests: "The host retains full control over the CoCo guest resources, and can deny access to them at any time. Examples of resources include CPU time, memory that the guest can consume, network bandwidth, etc."

For an enclave that holds a person's keys, this means the host can withhold the keys at any moment, for good.

### 2.2 Single-stepping, interrupts, pages and scheduling

**TDX's defense lives in the TDX module.**
- Intel names the attack class: "Single-step attacks, zero-step attacks and EPT fault attacks are techniques that provide an adversary with access to a class of powerful, low-noise side channel attacks. They do so by exploiting control over hardware such as fine resolution APIC timers and using TDX Module memory management interface functions." (TDX Module Base Spec 348549-009US, Nov 2026, p.197.)
- The original detector is a timing heuristic: an interruption is suspect unless "More than enough time (around 2 to 3 usec) has passed since the last TD entry" or "RIP has changed by more than 32 bytes since the last TD entry" (p.198). TDXdown beat this heuristic.
- The successor counts instructions: "This attack detection method is applicable if the TDX Module implements Instruction-Count Single-Step Defense (ICSSD)" ... "If the TD's ATTRIBUTES.ICSSD bit is set, then the TD will only be allowed to execute if instruction counting can be used." (p.198.)
- On detection, the module runs the TD "for a small random number of instructions" before delivering the exit (p.198). TDXploit beat that randomness with ICSSD on (section 1.2).
- ICSSD is TD attribute bit 16, marked "Positive" (ABI spec 348551-009US, Nov 2026, p.43; read from a mirror, because Intel's copy refused curl). "If ATTRIBUTES.ICSSD is set to 1, the following condition must be true: • ATTRBIBUTES.PERFMON must be 0." (p.44, sic.)

**SEV-SNP has no single-step defense.** A search of ABI rev 1.58 and the white paper for "single-step" and "zero-step" found nothing.
- What AMD offers is an optional injection limit: "The first mode, called Restricted Injection, disables the virtual interrupt queuing and partially disables the interrupt injection interface. In this mode, the hypervisor is only allowed to inject a single newly defined exception vector, #HV, to act as a doorbell." (white paper, p.15.)
- KVM host support was still being posted on 2026-06-08: "[PATCH 06/60] KVM: SVM: Enable Restricted Injection for an SEV-SNP guest", which enables it "by setting the corresponding bit in the VMSA SEV features field (SEV_FEATURES[3]) from QEMU". Whether it is merged as of Dec 2026 is unverified.
- Restricted Injection does not stop the timer exits that single-stepping uses.

**TDX interrupts and IPIs.** From Intel's guest spec:
- "Untrusted VMM can inject both non-NMI interrupts (via posted-interrupt mechanism) or NMI interrupts. However, TDX module does not allow VMM injecting interrupt vectors in range 0-30 via posted-interrupt mechanism".
- "The host controls the delivery of the IPI, so IPIs might get lost."

**Pages.** The host keeps the guest's page mappings in both designs.
- SEV-SNP: Table 1 marks "Page-level Side Channels" as not mitigated.
- TDX: "The host VMM can block TD private pages and perform the following GPA-to-HPA mapping updates without coordination with the guest TD" (TDX Base Spec 009, p.199). A blocked page exits to the host on access; TDXRay's SEPTrace uses this.

**Entropy.** "The Linux RNG uses timing from interrupts as the default entropy source; this can be a problem for the TDX guest because timing of the interrupts is controlled by the untrusted host/VMM." (Intel guest spec.) Linux therefore requires RDRAND seeding on CoCo guests, so the CPU vendor is also the entropy source (section 4).

**Scheduling and SMT.** Nothing constrains when vCPUs run, or what runs on the sibling hyperthread.
- SEV-SNP reports SMT (PLATFORM_INFO.SMT_EN) and lets a guest refuse it: VMs "may opt into a policy which restricts them to only being run on SMT-disabled systems" (white paper, p.19).
- StackWarp makes this an integrity issue.

### 2.3 Time

**SEV-SNP: Secure TSC, which is opt-in.**
- Without it: "Security concern: TSC reporting is hypervisor controlled, a malicious hypervisor can prevent guest TSC from moving forward." (AMD, Secure TSC talk, LPC 2023, p.3.)
- With it: "Secure TSC enabled SEV-SNP guest does not depend on hypervisor-controlled parameters" (p.4).
- The host still chooses the rate: "DESIRED_TSC_FREQ Hypervisor-desired mean TSC frequency in kHz of the guest. This field has no effect if guests do not enable Secure TSC in the VMSA." (ABI 1.58, p.92.)
- The feature bit sits in the VMSA, which "can be enabled by the hypervisor" (kernel docs on SEV_FEATURES). It is covered by the measurement, but "The firmware ignores the values of GUEST_TSC_SCALE and GUEST_TSC_OFFSET and measures the VMSA as if those fields contained zero." (ABI 1.58, p.99.)

**TDX: the TSC is always virtualized by the module.**
- "The virtual TSC frequency is specified by the host VMM as an input to TDH.MNG.INIT in units of 25MHz" ... "The virtual TSC starts counting from 0 at TDH.MNG.INIT time." ... "Guest TDs are not allowed to modify the TSC." (TDX Base Spec 348549-008US, May 2026, pp.138-139.)
- Intel's guest spec: "The TSC inside a TD is guaranteed to be synchronized and monotonous, but not necessarily matching real time. A guest can turn it into truly secure wall time by using a remote authenticated time server."
- Also: "The TSC deadline timer inside the TDX guest is not secure and fully under the control of host/VMM."
- Its threat table: "Host/VMM can modify/affect the time visible inside TDX guest and break security of all guest mechanisms depending on a secure time (rollback prevention, etc.)"

**Net.** At best there is a monotonic elapsed-time counter: always on TDX, and on SNP only with Secure TSC on, which the verifier checks through the measured VMSA. There is no wall-clock time, no timer the host can't delay, and no progress the host can't stall. Expiry checks and "rollback prevention" in an enclave need an authenticated outside time source, which the host can delay but not forge.

### 2.4 Network and storage I/O

- The kernel's threat model: "A misbehaving host retains full control of the CoCo guest's data in-transit between the guest and the host-managed physical or virtual devices. This allows any attack against confidentiality, integrity or freshness of such data."
- Intel: the module and platform "cannot protect the TDX guest from host/VMM attacks that leverage existing communication interfaces between the host/VMM and the guest: TDVMCALL hypercalls (through the TDX-module) Shared memory for IO".
- So every packet, disk block and GPU transfer crosses host-visible shared memory. The host sees sizes and timing (section 1.3), and can drop, delay, reorder or replay anything (section 3).
- Trusted device I/O (SEV-TIO, "TIO_EN Indicates that SEV-TIO is enabled", ABI p.61; TDX Connect) moves device DMA inside the boundary. It doesn't take the host off the network path.

### 2.5 Live migration

- **SEV-SNP.** "MIGRATE_MA 0: Association with a migration agent is disallowed." (ABI 1.58, p.32.) An MA "is part of the TCB of the guest" (white paper, p.18). Export is a guest message (ABI §7.4-7.7), so with MIGRATE_MA = 0 the host can't move a guest without its help.
- **TDX.** Attribute bit 29 "MIGRATABLE", marked "Negative": "TD is migratable (using a Migration TD)." (ABI 009, p.43.)
- **A real break.** Google's review (Feb 2026, pp.14-15) found CVE-2025-30513 (score 7.9): "In certain Intel TDX modules, the TDH.MNG.INIT API may be executed after the TDH.IMPORT.STATE.IMMUTABLE state is initiated, potentially enabling an exploit in which a migratable TD is imported as a debuggable TD." And: "Once the TD is marked debuggable the host VMM is given complete access to the TD's private memory and non-memory state." Intel shipped the fix in IPU 2026.1 and announced a TCB Recovery after the 2026-02-10 disclosure (p.14).

### 2.6 What a verifier can and cannot check

**Can check: SEV-SNP report** (ABI 1.58, Tables 9 and 23-25):
- POLICY bits: 16 SMT, 18 MIGRATE_MA, 19 DEBUG, 20 SINGLE_SOCKET, 21 CXL_ALLOW, 22 MEM_AES_256_XTS, 23 RAPL_DIS, 24 CIPHERTEXT_HIDING_DRAM, 25 PAGE_SWAP_DISABLE (pp.31-32).
- PLATFORM_INFO bits: 0 SMT_EN, 1 TSME_EN, 2 ECC_EN, 3 RAPL_DIS, 4 CIPHERTEXT_HIDING_DRAM_EN, 5 ALIAS_CHECK_COMPLETE ("Contains mitigation for CVE-2024-21944"), 7 TIO_EN (p.61).
- VMPL. Guest-requested reports carry "The VMPL to put in the attestation report. Must be greater than or equal to the current VMPL" (p.58). And: "A Host requested attestation report will have a value of 0xffffffff" (p.59). A host-requested report has zero-filled REPORT_DATA (p.60).
- The four TCBs.
- LAUNCH_MIT_VECTOR and CURRENT_MIT_VECTOR. "The Guest information contains only the mitigation vector values that are currently verified/enabled on the platform"; the bits are defined per bulletin (p.25).
- MEASUREMENT, which also fixes the VMSA's SEV_FEATURES: Secure TSC, Restricted Injection, SMT protection and VmsaRegProt.
- HOST_DATA, REPORT_DATA, CHIP_ID, REPORT_ID_MA and the signing key.

**Can check: TDX quote.**
- ATTRIBUTES (ABI 009, pp.41-43):
  - "If any bit in the TUD group is set to 1, the guest TD is under off-TD debug and is untrusted."
  - TUP group, bits 4-6 (HGS_PLUS_PROF, PERF_PROF, PMT_PROF): "The TD is subject to profiling, which may expose side channel information to untrusted entities", and "It is up to the remote verifier to decide whether the impact on TD trustworthiness is acceptable."
  - SEC group: ICSSD (16), SEPT_VE_DISABLE (28, marked "Negative"), MIGRATABLE (29).
- XFAM, MRTD, RTMRs, MRCONFIGID, MROWNER, MROWNERCONFIG, TEE_TCB_SVN with its collateral status, and REPORTDATA.
- The service-TD binding: "If there is one or more bound or pre-bound service TDs, SERVTD_HASH is the SHA384 hash of the TDINFO_STRUCTs of those service TDs bound. Else, SERVTD_HASH is 0." (p.67.)

**Cannot check:**
- whether, when or where the guest runs, or what runs beside it beyond the SMT flag;
- what the host does with I/O;
- whether side-channel observation is happening. SNP has no field for it; TDX declares only the profiling modes in TUP;
- who or where the host is (see physical-attacks-and-custody.md);
- SNP's host-chosen TSC rate and offset;
- TDX's runtime #VE control. The Linux commit that disables SEPT #VEs dynamically says the attribute "reflects the initial state of the control for the TD, but it will not be updated if someone (e.g. bootloader) changes it before the kernel starts" (f65aa0ad79fc, 2024-11-04);
- the platform's past (section 3).

## 3. Rollback and replay

### 3.1 Memory: access control, not cryptographic freshness

**SEV-SNP** stops replay by ownership checks in the RMP. "In the case of Replay Protection and Data Corruption based attacks, these attacks rely on untrusted code being able to write to the memory of a protected VM. SEV-SNP addresses this by enforcing that only the owner of a memory page (e.g., the SEV-SNP VM to which the page was assigned) may write to that page." (white paper, p.8.)
- That protection lasts only while the RMP and the guest context are intact. RMPocalypse lists "VMSA state replay" among its results (CCS 2025, p.1).
- Mior and Fabricked replay a snapshotted guest-context ciphertext to transplant a launch measurement (Mior p.11; Fabricked p.11).

**TDX** uses a 28-bit MAC or an ownership bit, with no physical anti-replay.
- "Intel TDX does not defend against replay of memory through physical attacks." (TDX white paper, p.2.)
- "The cryptographic-integrity scheme uses a SHA-3-based, message-authentication code (MAC) (28-bit) that helps prevent host/system software accesses as well as detects state-tamper from software (e.g., rowhammer) and some hardware attacks. The logical-integrity protection scheme is designed to prevent host/system software accesses only." (same page.)
- Intel's 2026 table (*Intel Architecture Memory Protections for Confidential Computing*, doc 869103, Apr 2026, p.18, Table 4-1) gives Anti-Replay "Yes" against SW for both modes and "No" against physical attacks for both.
- "There is no defense against physical attacks that roll back arbitrary memory regions." (*Intel TDX Demystified*, arXiv 2303.15540, p.5.)

**SGX had more, and scalable SGX and TDX dropped it.**
- WireTap (CCS 2025, p.3): the client MEE "employs Merkle trees, stored on-die, to guarantee integrity" and "uses a "tweaked" AES counter mode to guarantee freshness".
- Battering RAM (p.9): "Intel has moved away from these strong protections due to their inherent limitations: integrity and freshness require cryptographic Message Authentication Codes (MACs) and an integrity tree, creating performance and storage overhead and severely limiting the protected memory size".
- Intel's own MEE paper (Gueron, ePrint 2016/204) was blocked and not read.

### 3.2 Persistent state: sealing without freshness

**SEV-SNP's derived keys are deterministic.**
- "The guest can ask the firmware to provide a key derived from a root key. This key may be used by the guest for any purpose it chooses such as sealing keys or communicating with external entities." (ABI 1.58, p.55.)
- The inputs are VCEK, VLEK or VMRK, VMPL, host data, keys, and optional TCB, SVN, measurement, policy and mitigation vector (pp.55-56). There is no nonce or counter.

**TDX now has sealing keys, which are platform-bound.**
- "The TDG.MR.KEY.GET interface function allows a TD to request a persistent sealing key to be derived for the TD."
- Support is enumerated by "TDX_FEATURES0.HW_SEALING (bit 12)".
- "TDX sealing keys are bound to the current platform and are not migratable." (TDX Base Spec 348549-008US, May 2026, §12.8, p.152; read from a mirror.)
- The host enables it at TD creation through "TD_PARAMS.CONFIG_FLAGS.SEALING". A search of the spec for "monotonic", "anti-rollback" and "replay" finds no counter for sealed data.
- So a premise of the brief needs updating: TDX does seal now, but without freshness.

**Disks.**
- "The content of the entire storage can always be completely replaced with an older snapshot. Without additional and trusted information, users cannot recognize such a situation." And: "In this text, we present algorithms that do not protect from the replay attack." (Brož, Patočka and Matyáš, the dm-integrity and cryptsetup authors, arXiv 1807.00309, p.5.)
- `cryptsetup(8)` calls authenticated modes "EXPERIMENTAL". The kernel's dm-integrity doc has no replay statement.

**For the design.** Anything an enclave keeps outside its memory can be rolled back undetected: keys, counters, logs, sealed blobs. Freshness needs a counter or version held off the host, such as the person's device or a quorum of other hosts.

### 3.3 Attestation replay

- **REPORT_DATA is the only freshness hook.** "The message contains data provided by the guest in REPORT_DATA to be included in the report; the firmware does not interpret this data." (ABI p.58.) The report has no time field.
- **The documented failure** is Trail of Bits' TOB-WAPI-7 on Meta's Private Processing. "this report didn't include any timestamp or random value from the client (TOB-WAPI-7). This meant that an attacker who compromised a TEE once could save its attestation report and TLS keys, then replay them indefinitely." (ToB blog, 2026-04-07.)
  - The fix: "Servers now include the TLS client_random nonce in AMD-SEV attestation reports. Clients enforce matching nonces to ensure attestation freshness." (report, 2025-08-26, p.112.)
- **Session binding.** A key in REPORT_DATA proves where the key was made, not where the session ends. CVE-2026-33697 (NVD, 2026-03-27): "Because the attestation evidence is bound to the ephemeral key but not to the TLS channel, possession of that key is sufficient to relay or divert the attested TLS session." And: "Exploitation requires the attacker to first extract the ephemeral TLS private key, which is possible through physical access to the server hardware, transient execution attacks, or side-channel attacks."
  - An IETF individual draft of 2026-12-07 (draft-intra-handshake-fail-68) reports that "most implementations of early attestation have been archived, withdrawn, or moved to post-handshake attestation".
- **Intel collateral freshness.** On TCB evaluation numbers, nextUpdate is "Not intended to convey any guarantee of "valid until" – the tcbEvalNumbers array can be updated at any time by Intel (e.g., to add a new entry at the time of a TCB-R Event)." (PCS API documentation, Appendix C.)

### 3.4 Firmware and TCB rollback

**SEV-SNP.**
- **VCEK per TCB.** "The construction of the VCEK uses cryptographic hash functions so that a given TCB version cannot fake being a newer TCB." (white paper, p.16.) The chain only works downward: "a newer seed can deterministically compute the seeds of older versions" (arXiv 2605.12990, p.4).
- **The host may report a lower TCB, never a higher one.** "The firmware uses the systemwide ReportedTcb value as the TCB version to derive the VCEK or VLEK. This value is set by the hypervisor. The firmware guarantees that the ReportedTcb value is never greater than the installed TCB version." (ABI p.59.) And: "The firmware checks that the REPORTED_TCB parameter is less than or equal to CommittedTcb." (p.78.)
- **Provisional firmware** "never exceeds the CommittedTcb" in attestation (p.24).
- **The TCB layout differs by family** (p.21). Turin puts SNP at bits 31:24 and adds FMC at 7:0. Milan and Genoa put SNP at 55:48. A verifier must parse per family.
- **The certificate check** (Trail of Bits, TOB-WAPI-8, High, report p.48): "Compromised AMD Secure Processor (ASP) firmware at a particular patch level can impersonate higher TCB patch levels during remote attestation, due to a missing check during VCEK certificate validation." The resolution: "All RA-TLS connections now correctly validate the bootloader, TEE, SNP, and microcode X.509 extension fields in the VCEK certificates." (p.112.)
- **Where the construction itself falls: Milan.**
  - **MilanLaunchy + BadFuse** (arXiv 2605.12990, 2026-05-13). The attacker "possesses complete root-level control over the host environment" and can "arbitrarily update, downgrade, or modify the firmware contents stored in the SPI-Flash ... via software-accessible interfaces such as the BMC or the UEFI Shell" (p.4).
    - Result: "This end-to-end attack chain enables an adversary to forge valid attestation reports for any firmware version, thereby effectively undermining the security model of SEV-SNP." (p.1.) It achieves "full extraction of the 256-bit secret" (p.10).
    - Why it lasts: "Because the ASP BootROM is physically immutable and the Milan architecture lacks an anti-rollback mechanism for the off-chip bootloader, the foundational vulnerability remains permanently exploitable." (p.7.)
    - AMD's reply of 2026-04-29 (p.16): "The internal SME stated that he doesn't believe any action is necessary on this ticket."
  - **ASPBreaker** (USENIX Sec 2026, pp.5593-5611): "we demonstrate how achieving arbitrary code execution on a vulnerable firmware version can be used to subvert the security of a subsequent, fully-patched one" (p.2).
    - It needs a downgrade path plus one aliased DIMM: "a one-time physical access to a DIMM module before it is installed", or software where "the system BIOS exposes an interface for modifying memory SPD data" (p.6).
    - It extracts VCEK seeds (p.11) and forges the mitigation bit: "AMD's fix relied on the mitigation bit to the attestation report, shifting trust to this single, forgeable bit" (p.12).
    - AMD-SB-3033 (2026-08-11): "The attack requires physical access and falls outside the SEV-SNP threat model."
- **Rollback fuses exist but aren't advanced.** On Zen 4 and 5, "while the rollback prevention mechanism is technically enabled, the enforced minimum version is not being actively incremented" (ASPBreaker, p.14). AMD's own downgrade bug, CVE-2025-52536 (AMD-SB-3023): "could allow a privileged attacker to downgrade firmware". So a host can boot old firmware. Only the verifier's floor stops old firmware being trusted, and only while the seed hierarchy holds.

**Intel.**
- **TCB recovery replaces keys.** The SGX TCB Recovery white paper (2018, p.3) states the objective: "Make using a compromised TCB to access the sensitive data of a newer TCB revision computationally infeasible for a software adversary, simple hardware, a skilled hardware attacker."
- **Statuses** (PCS TCB Info): UpToDate, SWHardeningNeeded, ConfigurationNeeded, ConfigurationAndSWHardeningNeeded, OutOfDate, OutOfDateConfigurationNeeded and Revoked ("TCB level of SGX platform is revoked. The platform is not trustworthy."). Each level can carry advisory IDs. The QVL's further results, TD_RELAUNCH_ADVISED among them, are in attestation-proves.md.
- **Early versus standard.** "early indicates an early access to updated TCB Info provided as part of a TCB recovery event (commonly the day of public disclosure of the items in scope**)" versus "standard ... (commonly 12 months after public disclosure of the items in scope**)". And: "If not provided standard is assumed." (PCS documentation.)
- **Live check, 2026-12-11,** TDX TCB Info for FMSPC 00806F050000:

  | | update=standard (the default) | update=early |
  |---|---|---|
  | tcbEvaluationDataNumber | 20 | 22 |
  | UpToDate platform level | tcbDate 2025-08-13 | tcbDate 2026-08-12 |
  | the 2026-02-11 level | not listed | OutOfDate (INTEL-DOC-10003, INTEL-SA-01439, INTEL-SA-01442) |
  | TDX_01 module | isvsvn 11 UpToDate | isvsvn 15 UpToDate; 13 and 11 OutOfDate |

- **Recovery cadence.** The live list of evaluation numbers maps them to TCB recovery dates: 22 = 2026-08-11, 21 = 2026-02-10, 20 = 2025-08-12, 19 = 2025-05-13, 18 = 2024-11-12. That is two or three a year.

### 3.5 Revocation in practice, and what a stale cache does

**AMD: the KDS CRL can't revoke a VCEK.** Live fetch of `https://kdsintf.amd.com/vcek/v1/{product}/crl`:

| Product | Issuer | Last update | Next update | Revoked |
|---|---|---|---|---|
| Milan | CN=ARK-Milan | 2026-11-24 | 2027-01-09 | "No Revoked Certificates." |
| Genoa | CN=ARK-Genoa | 2026-11-24 | 2027-01-09 | one: serial 020001, the ASK replaced in 2022 |
| Turin | CN=ARK-Turin | 2026-11-24 | 2027-01-09 | "No Revoked Certificates." |

- The ARK signs these CRLs, so they can list only ASKs. VCEKs are signed by the ASK. (This corrects attestation-proves.md, where the primer says the verifier "consults the CRL to ensure the VCEK has not been revoked".)
- Trail of Bits, TOB-WAPI-10 (High), p.54: "VCEKs from compromised AMD SEV-SNP processors are freely available online and can be used to sign fraudulent attestation reports [1]. AMD continues to issue VCEK certificates with seven-year validity for these chips." Their remedy: "Validate the hwID in the VCEK certificate extension (OID 1.3.6.1.4.1.3704.1.4)."
- **AMD's floors live in bulletins, and they lag and change.**
  - Mior's fixed SEV firmware is dated 2026-08-12 in AMD-SB-3059, but its TCB values appeared with the bulletin on 2026-11-10.
  - AMD-SB-3034 (Fabricked), revision of 2026-09-24: "Removed TCB values".
  - AMD-SB-3030 (BreakFAST), same date: "Removed mitigation bits and TCB values".

**Intel.**
- PCK CRLs are live and used: 13 entries (Processor CA) and 57 (Platform CA), all dated 2026, next update 2027-01-10.
- A TCB Info cached to its nextUpdate (30 days) can miss a recovery for 30 days. A verifier on `standard` collateral misses each one for about 12 months.

**Stale caches.**
- AMD: a stale CRL can't miss a VCEK revocation, since none exist. What goes stale is the verifier's own floor table, which accepts what a newer bulletin condemns until someone updates it.
- Intel: a stale TCB Info or PCK CRL accepts what Intel has since downgraded or revoked.

### 3.6 The 2025-2026 host-side firmware advisories

| Name | Date, venue | Host capability | Effect | AMD-SB / CVE | Fixed version (verbatim) | Visible in attestation as |
|---|---|---|---|---|---|---|
| RMPocalypse | CCS 2025 | Hypervisor, software only; Zen 3-5 | "enabling debug on production-mode CVMs, faking attestation, VMSA state replay, and code injection" (p.1) | AMD-SB-3020 (2025-10-13); CVE-2025-0033 | Milan "SEV FW Milan: hex 1.37.23 SPL=0x1B" plus microcode; Genoa "1.37.31 SPL=0x1B"; Turin "1.37.41 SPL=0x04" | TCB[SNP] SPL plus "SEV Mitigation Vector Bit" 1 (Milan, Genoa) |
| Fabricked | Disclosed **2026-04-14** (AMD-SB-3034); USENIX Sec 2026 | Malicious UEFI plus hypervisor | Corrupts the RMP: arbitrary CVM read and write, debug after attestation, forged attestation | AMD-SB-3034; CVE-2025-54510 | PI only (MilanPI 1.0.0.J, GenoaPI 1.0.0.H, TurinPI 1.0.0.8) | **Nothing**: "Removed TCB values" (2026-09-24) |
| BreakFAST | IEEE S&P 2026; 2026-05-12 | Hypervisor, "fully software-based" | PSP writes disable IOMMU protection: forged attestation, debug | AMD-SB-3030; CVE-2025-61971, -61972 | PI | **Nothing**: "Removed mitigation bits and TCB values" |
| STALEUS | USENIX Sec 2026 | Hypervisor makes the PSP cache-incoherent; Zen 4-5 | "arbitrary read and write primitives within a fully attested CVM" (p.2) | CVE-2025-54509; bulletin not found | not found | not found |
| ASPBreaker | USENIX Sec 2026 | Admin plus firmware downgrade plus an aliased DIMM (once physically, or by BIOS SPD edits); Milan tested | ASP code execution, VCEK seeds, forged mitigation bit | AMD-SB-3033 (2026-08-11), "outside the SEV-SNP threat model" | PI with "Platform Info Bit=5" | PLATFORM_INFO bit 5, which the paper forges on Milan (p.12) |
| MilanLaunchy + BadFuse | arXiv 2605.12990 (2026-05-13) | Root plus SPI-flash writes via BMC or UEFI shell; software only; Milan | Root VCEK seed: reports "for any firmware version" | No bulletin; AMD: no action "necessary" | **None** (immutable BootROM) | **Nothing** |
| Mior | Disclosed 2026-11-10; CCS 2026 | Hypervisor plus BIOS plus "commodity PCIe devices under its control (e.g., GPUs or NICs)" (p.4); Zen 5 tested | Arbitrary CVM read and write; measurement transplant: "Any attestation now requested by the CVM will attest that the image is benign" (p.11); works with ciphertext hiding on (p.9) | AMD-SB-3059; CVE-2026-0462 | 7003 "1.3A.03" "TCB[SNP]=0x1F" "Mitigation Bit=8"; 8004/9004 "1.3A.4" "TCB[SNP]=0x1E" "Mitigation Bit=6"; 8005/9005 "1.3A.0A" "TCB[SNP]=0x8" "Mitigation Bit=12". PI "Target release planned for Dec'26" | TCB[SNP] **and** a mitigation bit; the PI half is not visible |
| Skyfall | 2026-11-10 | Hypervisor, scheduling, counters | Registers and three cache lines per page | AMD-SB-3061; CVE-2026-40671 | Microcode of 2026-08-12 | **Unknown**: no TCB value published |
| EntrySign | Google GHSA, 2025-02-03 (Zen 5 key recovered 2025-03-07) | Ring 0 outside the VM | Loads unsigned microcode | AMD-SB-3019, CVE-2024-56161; AMD-SB-7033, CVE-2024-36347 | Milan "SEV FW 1.55.29 (hex 1.37.1D) TCB[SNP] = 0x18" with microcode 0x0A0011DB; Genoa "TCB[SNP] = 0x17" | TCB[SNP] and microcode: "A confidential guest can verify the mitigation has been enabled on the target platform through the SEV-SNP attestation report." (AMD-SB-3019) |

- **What a mitigation bit means.** It is set only by a host-run check: "If the verification process is successful, the firmware sets the corresponding vector bit to 1 in the internal completed vector value." (ABI p.150.) A patched host that never ran the check shows 0.
- **Mior's capability matters for GPU hosts:** a GPU or NIC is enough.
- **Mior's PI half, per CSA (2026-11-14):** the advisories "do not say whether the microcode or SEV firmware updates are effective on their own or only in combination with the PI/BIOS update, which leaves open whether a platform reporting the fixed TCB is fully mitigated before the November and December BIOS releases".

## 4. Roots of trust and collusion (CPU side)

The vendors' roles, and the 2026 statements on compulsion (Intel's RISAA reply and BSI's view via The Register, the NSA's P-256 advisory), are in attestation-proves.md §4. What follows adds what the part C research found.

- **AMD controls firmware and attestation.** Trail of Bits' threat-actor row "Hardware and Supply Chain Vendors (AMD, NVIDIA)": "AMD personnel can modify SEV-SNP firmware and control CPU attestation mechanisms." (report p.25.) The same report puts "The security of vendor PKIs" out of scope (p.22).
- **AMD's key service holds key material.**
  - VLEK: "the VLEK is derived from a seed maintained by the AMD Key Derivation Service (KDS)" (ABI p.26).
  - VCEK: KDS issues certificates for any chip ID at any TCB, including TCBs released after the chip shipped (ASPBreaker p.4). With a chain where only newer seeds derive older ones, that implies AMD keeps derivation material for every chip. **This is an inference; no AMD document read states it.** If it holds, AMD, or whoever compels or breaches the KDS, can sign reports for any chip at any TCB without the hardware.
- **Intel can escrow platform keys, and says so in the certificate.** For multi-socket platforms, one registration flow "requires that platform root keys for a given platform are persistently stored in the backend (Registration Service)". And: "The fact of storing keys in the backend is reflected by CachedKeys flag in PCK Certificates set to 'true'." (PCS documentation.) A verifier can read the flag.
- **Microcode signing was broken.**
  - EntrySign: "We have demonstrated the ability to craft arbitrary malicious microcode patches on Zen 1 through Zen 4 CPUs. The vulnerability is that the CPU uses an insecure hash function in the signature validation for microcode updates." And: "We were then able to recover the Zen 5 key on March 7, 2025." (Google, GHSA-4xq7-4mgh-gp6w.)
  - Microcode is host-loaded and vendor-signed, and attestation reports its SVN. A vendor key, a compelled signature or a flaw like this makes a malicious microcode report as patched.
- **The CPU is also the entropy root** for CoCo Linux, which must seed from RDRAND (section 2.2).
- **No AMD statement on compelled access was found.**

## 5. Verdicts on the design's choices

The rows below check DESIGN-COMPUTE.md §5.3 and §5.5 (read-only) against the evidence above.

| Design choice | Verdict | Evidence | What a verifier should add |
|---|---|---|---|
| SNP: "the reported TCB checked against the VCEK certificate's own TCB extensions, never the report's claim alone (the Trail of Bits finding on Meta's system)" | **Confirmed** | TOB-WAPI-8 (High), report pp.48 and 112; ToB blog 2026-04-07 | Compare every component the certificate carries (bootloader, TEE, SNP, microcode; FMC on Turin, where an FMC extension is unverified). Parse TCB_VERSION per family (ABI p.21). Keep a denylist of hwIDs whose VCEKs are public (TOB-WAPI-10). **Refuse EPYC 7003 (Milan) for any secret**: its reports are forgeable at any TCB from software (arXiv 2605.12990) and by ASPBreaker |
| SNP firmware minimums "0x1F (EPYC 7003), 0x1E (8004/9004), 0x08 (8005/9005), as CSA's Mior guidance gives (2026-11)" | **Confirmed as values, corrected in scope** | They are TCB[SNP] values in AMD-SB-3059 (2026-11-10), quoted by CSA's note of 2026-11-14 | (a) Also require the same bulletin's mitigation bit, 8, 6 or 12, in CURRENT_MIT_VECTOR, and in LAUNCH_MIT_VECTOR for enclaves; a bit means the host ran the check. (b) Hold each family's maximum across all bulletins, including microcode floors: StackWarp's TCB[MICROCODE] per AMD-SB-3027, CacheWarp's, EntrySign's, RMPocalypse's SPLs. (c) Say plainly that some fixes can't be attested: Fabricked, BreakFAST, Mior's PI half, Skyfall. (d) Re-read bulletins, since AMD edits them. (e) Milan is refused anyway |
| SNP policy: "DEBUG 0" | **Confirmed** | Policy bit 19 (ABI p.32) | none |
| SNP policy: "MIGRATE_MA 0" | **Confirmed** | Bit 18 (p.32); the MA is in the guest's TCB (white paper p.18) | Also check REPORT_ID_MA shows no migration agent |
| SNP policy: "SINGLE_SOCKET as the profile says" | **No evidence either way** | Bit 20 (p.32) | none |
| SNP policy: "PAGE_SWAP_DISABLE and ALIAS_CHECK_COMPLETE set where the platform info reports them (Heracles, BadRAM)" | **Corrected** | PAGE_SWAP_DISABLE is **guest policy bit 25**, chosen at launch, not a platform-info bit (ABI 1.58 p.31). Heracles' authors were told it is "a feature update, and not a mitigation" (p.2). ALIAS_CHECK_COMPLETE is **PLATFORM_INFO bit 5** (p.61) | Require policy bit 25 for every SNP guest; firmware without ABI 1.58 then can't launch it, which acts as a floor. Require PLATFORM_INFO bit 5 on Genoa and Turin; on Milan, ASPBreaker forges it. On Zen 5 key enclaves, also require CIPHERTEXT_HIDING_DRAM (policy bit 24, PLATFORM_INFO bit 4). That needs DDR-BF memory and no CXL memory, and it doesn't stop Mior |
| SNP policy: "SMT reported, not refused (StackWarp: disclosed)" | **Corrected for key-holding enclaves** | StackWarp: "leaving SMT enabled undermines SEV-SNP integrity guarantees today" (p.5691); the fix is microcode (AMD-SB-3027) | Always require AMD-SB-3027's TCB[MICROCODE] floor. For enclaves holding keys, require POLICY.SMT = 0, or SMT protection in the measured VMSA where the stack supports it. Inference may run with SMT on at the floor, disclosed |
| SNP: "VMPL 0" | **Confirmed** | Guest reports carry a VMPL >= the requester's (p.58); host-requested reports carry 0xffffffff and zero REPORT_DATA (pp.59-60) | Reject 0xffffffff explicitly |
| SNP, not in the design | **Add** | RAPL_DIS mitigates PowerHooK per AMD-SB-3032; the VMSA features are in MEASUREMENT | Require POLICY.RAPL_DIS (bit 23) where supported. Fix SEV_FEATURES in the expected launch digest: Secure TSC for enclaves that need time, Restricted Injection where the stack supports it, VmsaRegProt |
| TDX: "status UpToDate; a policy may allow SWHardeningNeeded for named advisories only; never OutOfDate, Revoked or ConfigurationNeeded" | **Confirmed in vocabulary, corrected in collateral** | PCS statuses and advisoryIDs exist. Default collateral is `standard`, about 12 months late; live, it returned eval number 20 where early returned 22 | Fetch `update=early`, or pin a minimum tcbEvaluationDataNumber, 22 today. Also refuse ConfigurationAndSWHardeningNeeded and OutOfDateConfigurationNeeded. Handle TD_RELAUNCH_ADVISED (attestation-proves.md). Refresh at each TCB recovery, not only at nextUpdate. Check the PCK CRL. Treat CachedKeys=true as Intel-escrowed |
| TDX: "DEBUG 0" | **Confirmed, widen** | "If any bit in the TUD group is set to 1, the guest TD is under off-TD debug and is untrusted." (ABI 009 p.41) | Require all TUD bits (3:0) zero. Require TUP bits (15:4: HGS+, PERF_PROF, PMT_PROF) zero, since profiling "may expose side channel information to untrusted entities". Require RESERVED_N (26:23) zero |
| TDX: "SEPT_VE_DISABLE set" | **Confirmed for Linux guests, with a caveat** | Intel marks bit 28 "Negative" (p.43). Since late 2024, Linux disables SEPT #VEs itself where allowed, and the attribute then "reflects the initial state of the control" only | Keep it, and rely on the measured kernel. The attribute alone doesn't prove the runtime state |
| TDX, not in the design | **Add** | CVE-2025-30513 (migratable TD imported as debuggable); TDXdown fixed in module 1.5.06; ICSSD; SERVTD_HASH | Require MIGRATABLE = 0 and SERVTD_HASH = 0 unless the profile names a service TD. Require ICSSD = 1 where the module supports it (needs PERFMON = 0), knowing TDXploit beat 1.5.06 with it on. Set a module floor at or above 1.5.06 through the TCB evaluation |
| Session binding: "A key bound in report data proves the key was made in the TEE, not that the session ends there now: whoever extracts that key with a physical attack can answer as the TEE (the construction CVE-2026-33697 describes)" | **Confirmed, widen the wording** | The CVE names "physical access to the server hardware, transient execution attacks, or side-channel attacks" | Replace "with a physical attack" with "by physical, transient-execution or side-channel attack". The design's per-attach evidence bound to the SSH exchange hash (§5.5) is the right fix for enclaves. Providers without session binding keep the residual, now larger given StackWarp's key extraction and TDXRay |
| "Mior" and "Skyfall" (Nov 2026) | **Confirmed** | AMD-SB-3059 (CVE-2026-0462) and AMD-SB-3061 (CVE-2026-40671), both 2026-11-10. Mior is at CCS 2026. Skyfall: IEEE S&P, year unverified | Skyfall has no TCB value: "not checkable" |
| "Fabricked" (May 2026) | **Corrected date** | AMD-SB-3034's initial publication is 2026-04-14 (CVE-2025-54510); the paper is at USENIX Sec 2026. BreakFAST is the 2026-05-12 one | Its fix is PI-only and not attestable |
| "ASPBreaker" (USENIX Security '26) | **Confirmed** | pp.5593-5611; AMD-SB-3033 calls it physical | Milan refusal; bit 5 is evidence, not proof |
| "StackWarp" (USENIX Security '26) | **Confirmed** | pp.5691-5709; CVE-2025-29943; AMD-SB-3027 (2026-01-15) | see the SMT row |
| "TDXRay" (Apr 2026) | **Confirmed** | Intel's announcement is 2026-04-02; the paper is at IEEE S&P 2026; AMD-SB-3044 is 2026-05-12 | No attestable fix; tokenization in the TEE leaks |
| "RMPocalypse" (CCS 2025) | **Confirmed** | AMD-SB-3020, CVE-2025-0033 | SPL and mitigation bit 1 (Milan, Genoa) |
| Milan root-seed chain (arXiv 2605.12990) | **Confirmed** | 2026-05-13; software-only with SPI-flash writes; reports "for any firmware version" | Milan refusal |
| "Heracles" | **Confirmed** | ACM CCS 2025; AMD-SB-3021 | Policy bit 25; ciphertext hiding on Zen 5 |
| EntrySign / CVE-2024-56161 (Google, 2025) | **Confirmed** | GHSA-4xq7-4mgh-gp6w (2025-02-03); AMD-SB-3019; also AMD-SB-7033 / CVE-2024-36347 | TCB[SNP] and microcode floors |

**For the design, in one list:**
1. Milan gets no secrets.
2. Per-family floors from every bulletin, plus mitigation bits.
3. Policy bit 25, RAPL_DIS, and SMT off for key enclaves.
4. Ciphertext hiding on Zen 5 key enclaves.
5. VMPL 0xffffffff refused.
6. Expected SEV_FEATURES in the measurement.
7. TDX on early collateral at eval number 22 or above, with all TUD and TUP bits zero, MIGRATABLE 0, SERVTD_HASH 0 and ICSSD where available.
8. A disclosure for what no report can show: Fabricked, BreakFAST, Mior's PI half, Skyfall, side channels, stream shape and availability.

## 6. What can't be promised

These hold for an anonymous host that runs the machine, with no physical attack at all. Each is a limit of the hardware's threat model, not a gap in the design's checks.

1. **That the work runs, finishes or stays reachable.** Both vendors exclude availability (2.1). Keys that live only in one host's enclave can be lost; they need a copy the person controls.
2. **That nothing leaks through side channels.**
   - Since 2024, host-only attacks have:
     - single-stepped both TEEs (SEV-Step, TDXdown, TDXploit);
     - corrupted state (CacheWarp, StackWarp);
     - injected interrupts (WeSee, Heckler);
     - read ciphertext patterns (CipherLeaks, Relocate-Vote, Heracles);
     - recovered prompts and tokens (TDXRay, SparSEEty).
   - Some fixes are attestable and many are not (1.1). Constant-time and data-oblivious code is the guest's job, and today's inference stacks are not data-oblivious.
3. **That the conversation's shape stays private.** Sizes and timing leave through the host first. Shaping inside the TEE reduces this at a bandwidth or latency cost; random padding alone does not (1.3).
4. **That other users of the same instance learn nothing.** Shared caches and batches leak inside the TEE, and the operator can be one of the users. Only isolation removes it (1.3).
5. **That stored state is fresh.** No sealing with freshness on either platform; disks are the host's (3.2).
6. **That a passing report means the platform is sound now.** A report shows firmware levels and a launch image. Where the attestation keys can be extracted (Milan, from software), the report itself is forgeable. Revocation lags the fixes, and AMD can't revoke a VCEK (3.4, 3.5).
7. **That the clock is right.** A monotonic counter at best; wall-clock time, timers and progress belong to the host (2.3).
8. **That the vendor is honest and free.** AMD and Intel sign firmware and microcode and issue attestation keys. A compelled or compromised vendor can pass a report for anything (4).
9. **Who and where.** See physical-attacks-and-custody.md and attestation-proves.md.

**What remains true** on current non-Milan firmware with the checks in section 5:
- a host with software control alone cannot read or rewrite guest memory directly, except through the bugs in 3.6 that reports can't show;
- it cannot pass a debug or migratable guest as a production one;
- it cannot pass an image other than the measured one.

The question for each workload is whether the residuals above are acceptable on a host nobody vouches for. For long-lived keys on anonymous hosts, items 1, 2, 5 and 6 say they are not, unless the keys also exist elsewhere and the enclave's state is anchored off the host.

## 7. Sources

All were accessed 2026-12-11. Local copies were kept with the research, outside the repository, each named in brackets. "Not read" marks a source known only by reference or a summarizer.

**Vendor documents and specifications**
- AMD, *SEV-SNP: Strengthening VM Isolation with Integrity Protection and More* (doc 70366), Jan 2020. Read at the SAS mirror, https://www.sas.com/content/dam/SAS/documents/marketing-whitepapers-ebooks/third-party-whitepapers/en/amd-sev-snp-strengthening-vm-isolation-with-integrity-protection-and-more.pdf ; official listing https://docs.amd.com/v/u/en-US/SEV-SNP-strengthening-vm-isolation-with-integrity-protection-and-more [sc-amd-snp-wp-sas]
- AMD, *SEV Secure Nested Paging Firmware ABI Specification*, pub. 56860 rev 1.58, May 2025, https://www.amd.com/content/dam/amd/en/documents/developer/56860.pdf [sc-amd-snp-abi-dev]. AMD's SEV page lists rev 1.59 (Aug 2026); it couldn't be downloaded and was not read.
- AMD (N. Dadhania), "Secure TSC for AMD SEV-SNP guests", Linux Plumbers Conference, Nov 2023, https://lpc.events/event/17/contributions/1525/attachments/1351/2702/Secure%2520TSC%2520for%2520AMD%2520SEV-SNP%2520guests.pdf [sc-lpc23-securetsc]
- Intel, *Intel Trust Domain Extensions* white paper, doc 690419 (PDF created 2025-06-05), https://cdrdv2.intel.com/v1/dl/getContent/690419 [sc-intel-tdx-wp-690419]. Part C read the copy at https://cdrdv2-public.intel.com/690419/TDX-Whitepaper-February2022.pdf (PDF created 2023-02-22) [sc-c-intel-tdx-wp2].
- Intel, *TDX Module Base Architecture Specification*, 348549-009US change-marked, dated 2026-11-01, https://cdrdv2-public.intel.com/867556/intel-tdx-module-base-spec-348549009.change-marks.pdf [sc-intel-tdx-module-base-009cm]; 348549-008US, May 2026, mirror https://kib.kiev.ua/x86docs/Intel/TDX/348549-008.pdf [sc-kib-tdx-module-base-008]
- Intel, *TDX Module ABI Reference Specification*, 348551-009US, Nov 2026, mirror https://kib.kiev.ua/x86docs/Intel/TDX/intel-tdx-module-abi-spec-348551009.pdf [sc-kib-tdx-abi-009]. Intel's own copy refused curl.
- Intel, *Intel TDX Linux Guest Kernel Security Specification*, last updated 2026-04-02, https://intel.github.io/ccc-linux-guest-hardening-docs/security-spec.html [sc-intel-tdx-guest-spec]
- Intel, *Intel Architecture Memory Protections for Confidential Computing*, doc 869103, Apr 2026 [sc-c-intel-socmem]; *Intel SGX TCB Recovery*, 2018 [sc-c-intel-tcbr]; PCS API documentation, https://api.portal.trustedservices.intel.com/content/documentation.html [sc-c-intel-pcs-doc]
- Linux kernel docs: "Confidential Computing in Linux for x86 virtualization", https://docs.kernel.org/security/snp-tdx-threat-model.html [sc-kernel-coco-threat]; "AMD Memory Encryption", https://docs.kernel.org/arch/x86/amd-memory-encryption.html [sc-kernel-amd-mem-enc]
- Linux commit f65aa0ad79fc, "x86/tdx: Dynamically disable SEPT violations from causing #VEs", 2024-11-04 [sc-kernel-sept-ve-commit]; "[PATCH 06/60] KVM: SVM: Enable Restricted Injection for an SEV-SNP guest", 2026-06-08, https://lkml.iu.edu/2606.1/01543.html [sc-lkml-restricted-injection]
- NVIDIA, *Trust and Threat Model*, CVM docs v1.0.0, https://docs.nvidia.com/confidential-computing/virtual-machines/v1.0.0/threat-model.md [sc-b-nv-threat-model]

**Live data (fetched 2026-12-11)**
- AMD KDS CRLs and chains, https://kdsintf.amd.com/vcek/v1/{Milan,Genoa,Turin}/crl [sc-c-kds-crl-*, sc-c-kds-chain-*]
- Intel PCS: `/tdx/certification/v4/tcbevaluationdatanumbers`, `/tdx/certification/v4/tcb?fmspc=00806F050000&update={standard,early}`, `/sgx/certification/v4/pckcrl?ca={processor,platform}` [sc-c-intel-tcbevalnums, sc-c-intel-tdx-tcbinfo, sc-c-intel-pckcrl]
- NVD CVE-2026-33697 (published 2026-03-27), https://nvd.nist.gov/vuln/detail/CVE-2026-33697 [sc-nvd-cve-2026-33697]

**AMD bulletins** (https://www.amd.com/en/resources/product-security/bulletin/amd-sb-NNNN.html)
- 1013, 1033 (2022-05-10), 3005 (2023-11-14), 3008 (2024-04-05), 3013 (2024-10-14) [sc-a-amdsb*]
- 3016, 3019 (2025-02-03), 3020 (2025-10-13), 3021 (2025-08-12) [sc-c-amd-sb-*, sc-a-amdsb3021]
- 3023 (2026-02-10), 3027 (2026-01-15, rev. 2026-02-27), 3029 (2025-11-11) [sc-c-amd-sb-*, sc-a-amdsb3027, sc-a-amdsb3029]
- 3030 (2026-05-12, rev. 2026-09-24), 3032 (2026-08-10), 3033 (2026-08-11), 3034 (2026-04-14, rev. 2026-09-24) [sc-c-amd-sb-*]
- 3035 (2026-05-12), 3036 (2025-10-20), 3044 (2026-05-12), 3059 (2026-11-10), 3061 (2026-11-10) [sc-a-amdsb*, sc-c-amd-sb-3059, sc-c-amd-sb-3061]
- 7033 (2025-03-05) [sc-c-amd-sb-7033]

**Other advisories and reviews**
- Google, GHSA-4xq7-4mgh-gp6w (EntrySign), 2025-02-03, https://github.com/google/security-research/security/advisories/GHSA-4xq7-4mgh-gp6w [sc-c-ghsa-entrysign]
- Google, *Security Assessment of Intel TDX with support for Live Migration*, Feb 2026, https://services.google.com/fh/files/misc/intel_tdx_1.5-full_report.pdf [sc-google-tdx15-review]
- Trail of Bits, *Meta WhatsApp Private Processing Security Assessment with Fix Review*, 2025-08-26, https://raw.githubusercontent.com/trailofbits/publications/master/reviews/2025-08-meta-whatsapp-privateprocessing-securityreview.pdf [sc-c-tob-report]; blog, 2026-04-07, https://blog.trailofbits.com/2026/04/07/what-we-learned-about-tee-security-from-auditing-whatsapps-private-inference/ [sc-c-tob-blog]
- CSA, "Mior and Skyfall: Malicious Hosts Break AMD SEV-SNP Attestation", 2026-11-14, https://labs.cloudsecurityalliance.org/research/csa-research-note-mior-skyfall-sev-snp-confidential-ai-20261/ [sc-c-csa-mior]; CSA, "Confidential AI Under Pressure", 2026-11-16 [sc-a-csa-conf-ai]
- The Hacker News, "New Mior and Skyfall Attacks ...", 2026-11-13 [sc-a-thn-mior-skyfall]
- Intel, INTEL-2026-04-02-001 (TDXRay). Read only through a summarizer; not quoted.
- IETF draft-intra-handshake-fail-68, 2026-12-07, https://www.ietf.org/archive/id/draft-intra-handshake-fail-68.txt [sc-ietf-ihf-68]
- CVE records (MITRE API): CVE-2024-27457, -25742, -25743, -25744 [sc-a-cve-*]

**Papers: side channels and injection**
- SEV-Step, arXiv 2307.14757 (TCHES 2024) [sc-a-sevstep]
- CacheWarp, USENIX Sec 2024, https://www.usenix.org/system/files/usenixsecurity24-zhang-ruiyi.pdf [sc-a-cachewarp]
- WeSee, IEEE S&P 2024, arXiv 2404.03526 [sc-a-wesee]
- Heckler, USENIX Sec 2024, https://www.usenix.org/system/files/usenixsecurity24-schluter.pdf [sc-a-heckler]
- TDXdown, CCS 2024, https://uzl-its.github.io/tdxdown/tdxdown_preprint.pdf [sc-a-tdxdown]
- TDXploit, USENIX Sec 2025, https://www.usenix.org/system/files/usenixsecurity25-rauscher.pdf [sc-a-tdxploit]
- CounterSEVeillance, NDSS 2025, https://www.ndss-symposium.org/wp-content/uploads/2025-1038-paper.pdf [sc-a-cs-paper]
- CipherLeaks, USENIX Sec 2021 [sc-a-cipherleaks]
- CipherSteal, IEEE S&P 2025, https://yuanyuan-yuan.github.io/files/sp25-Cipher-Steal.pdf [sc-a-ciphersteal]
- Relocate-Vote, USENIX Sec 2025, https://aasthakm.github.io/files/sec25-relocatevote.pdf [sc-a-relocatevote]
- Heracles, CCS 2025, https://www.shwetashinde.org/publications/heracles_ccs25.pdf [sc-a-heracles]
- StackWarp, USENIX Sec 2026, https://www.usenix.org/system/files/usenixsecurity26-zhang-ruiyi.pdf [sc-a-stackwarp-final]
- TDXRay, IEEE S&P 2026, https://tdxray.cpusec.org/assets/tdxray_sp26.pdf [sc-a-tdxray]
- Skyfall, https://skyfall-attack.github.io/assets/skyfall.pdf [sc-a-skyfall]
- Lost in the Pages, arXiv 2512.14376 [sc-a-arxivabs-lostpages]

**Papers: LLM leaks** (part B's file lists each with its version and licence)
- Weiss et al., USENIX Sec 2024 [sc-b-weiss-usenix]
- Whisper Leak, arXiv 2511.03675 [sc-b-whisper-pdf], and Microsoft's blog of 2025-11-07 [sc-b-whisper-blog]
- Cloudflare blog, 2024-03-14 [sc-b-cf-blog]
- Carlini & Nasr, arXiv 2410.17175 [sc-b-carlini-pdf]
- Wei et al., arXiv 2411.01076 [sc-b-specspill-pdf]
- Time Will Tell, arXiv 2412.15431 [sc-b-timewilltell-pdf]
- Gu et al., ICML 2025 [sc-b-gu-pdf]
- I Know What You Asked, NDSS 2025 [sc-b-ndss-ikwya]
- Early Bird, arXiv 2409.20002 [sc-b-earlybird-pdf]
- InputSnatch, arXiv 2411.18191 [sc-b-inputsnatch-pdf]
- vLLM prefix-caching doc [sc-b-vllm-prefix-latest]
- Isonomy, arXiv 2611.27596 [sc-b-isonomy-pdf]
- Yona et al., arXiv 2410.22884 [sc-b-moesteal-pdf]
- Nuriyev & Kulp, arXiv 2602.04105 [sc-b-moesel-pdf]
- Spill The Beans, arXiv 2505.00817 [sc-b-spillbeans-pdf]
- SparSEEty, arXiv 2608.02995 [sc-b-sparseety-pdf]
- Behind Bars, USENIX Sec 2026 [sc-b-behindbars-pdf]
- Smahi & Mühlberg SoK, HS3 2026 [sc-b-hs3sok-pdf]
- Forough et al. survey, arXiv 2605.03213 [sc-b-agentsurvey-pdf]

**Papers: firmware, rollback, freshness**
- RMPocalypse, CCS 2025, https://rmpocalypse.github.io/rmpocalypse-CCS2025.pdf [sc-c-rmpocalypse]
- FABRICKED, USENIX Sec 2026 [sc-c-fabricked]
- STALEUS, USENIX Sec 2026 [sc-c-staleus]
- Mior, CCS 2026, https://www.shwetashinde.org/publications/mior_ccs26.pdf [sc-c-mior-paper]
- ASPBreaker, USENIX Sec 2026, https://www.usenix.org/system/files/usenixsecurity26-shen.pdf [sc-c-aspbreaker]
- Shen & Qin, arXiv 2605.12990 [sc-c-arxiv-2605-12990]
- Intel TDX Demystified, arXiv 2303.15540 [sc-c-tdx-demystified]
- Brož, Patočka, Matyáš, arXiv 1807.00309 [sc-c-broz-dmintegrity]
- `cryptsetup(8)` [sc-c-man-cryptsetup]
- WireTap and Battering RAM: sibling downloads, read-only [tee-paper-wiretap, tee-paper-batteringram]

**Not read**
- Gueron, ePrint 2016/204: Cloudflare challenge.
- AMD 57230, the VCEK spec: 404.
- AMD APM vol. 2: moved to a JavaScript portal.
- INTEL-SA-01099 and Intel's TDXRay announcement: intel.com refused curl.
- SNP ABI rev 1.59.
- The QoS paper behind AMD-SB-3035.
- The PowerHooK paper.

**Paper notes written or extended for this file** (in factury's research/papers)
- New: `stackwarp-2026.md`, `tdxray-2026.md`, `mior-2026.md`, `aspbreaker-2026.md`, `whisper-leak-2025.md`, `heckler-2024.md`, `cachewarp-2024.md`, and `llm-keylogging-2024.md` (Weiss et al., written beside Whisper Leak; one more than the 4-7 asked).
- Extended with a "Used in" line: `amd-sev-snp-whitepaper-2020.md` and `intel-tdx-whitepaper-2020.md`.
