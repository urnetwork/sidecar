# NVIDIA GPU confidential computing: what the evidence proves, and what it doesn't

*Filed 2026-12-11 for DESIGN-SECOND-PASS.md entry 21 (CO-113), whose questions Q-TEE-1 to Q-TEE-16 merge placement-and-policy.md's Q-PLACE-1 to Q-PLACE-7 and policy.md's Q-TT-1 to Q-TT-9. Local copies of the sources were kept with the research, outside the repository; paper notes are in factury's research/papers.*

Research for the trust half of the owner's feedback of 2026-12-11: "using tee you can find the cheapest energy to run models any where in the world, it doesn't matter who or where it runs". This file covers NVIDIA GPU confidential computing (CC) for remote LLM inference served from an Intel TDX or AMD SEV-SNP confidential VM (CVM), on H100, H200, B200, B300 and RTX PRO 6000 Blackwell, where anonymous third parties hold the machines and a client device checks the evidence itself before it sends a prompt. The CPU side is in [attestation-proves.md](attestation-proves.md), and physical attacks on the CPU TEEs are in [physical-attacks-and-custody.md](physical-attacks-and-custody.md); both were written by other researchers for this task.

Everything below was read on 2026-12-11 unless a different date is given. Quotes are verbatim from pages or PDFs downloaded and kept with the research, outside the repository, with PDF page numbers. The session's web-search budget ran out partway through. After that, only known URLs were fetched, so a few questions below are marked "not found" or "unverified" where more searching might have settled them.

## The short answer

- **A GPU report proves a genuine NVIDIA GPU, its firmware and its mode. It does not prove where that GPU is.** The report is signed by a per-device key that chains to NVIDIA's root, and it answers the verifier's nonce. Nothing in it names the CVM, the CPU or the host it is attached to. TEE.fail (Oct 2025) used exactly this. Once the CPU TEE was broken, the authors passed NVIDIA attestation with evidence relayed from an H100 they rented elsewhere.
- **Nothing shipping binds the two.** NVIDIA's own threat model treats CPU and GPU evidence as separate checks that the tenant's policy must join. The TDISP path, where the CPU TEE itself admits the GPU, is not yet in NVIDIA's CC release notes. Its guest side isn't in mainline Linux for either TDX or SEV-SNP either.
- **Binding wouldn't save an "anyone, anywhere" policy anyway.** Every chain here starts at the CPU TEE. A holder who extracts the CPU's attestation key (TEE.fail did on TDX, with an interposer under $1,000) can claim any binding. On SEV-SNP the same interposer read secrets out of a guest. NVIDIA's own scope excludes "sophisticated physical attacks", and today's wording is that "Invasive package probing and fault injection are outside this GPU threat model".
- **Inside the boundary, some data stays in plaintext.** Hopper and Blackwell HBM is not encrypted; NVIDIA relies on access control instead. Hopper's multi-GPU mode (PPCIe) sends NVLink traffic in plaintext. The bounce buffers leak transfer sizes and timing and some metadata.
- **A local verifier is possible but not offline.** A Go verifier from Google has existed since April 2026. NVIDIA's own C++ SDK can read reference manifests (RIMs) from local files. But fresh revocation status needs NVIDIA's OCSP service. Every NRAS call tells NVIDIA which GPU is being checked and from which IP address (NVIDIA's privacy notice says so), and an OCSP check on the device certificate does the same by how OCSP works.

## 1. What GPU attestation proves

### 1.1 Identity: a per-device key that chains to NVIDIA

- Each GPU has a key fused at manufacture. "This device-unique private Identity Key (IK) is burned into fuses of each H100; the public key is retained, but all copies of these private keys are destroyed during the manufacturing process" (NVIDIA, *Confidential Compute on NVIDIA Hopper H100*, WP-11459-001 v1.0, July 2023, p. 22).
- The report is signed by an attestation key (AK) the GPU derives at boot. "The AK, for a GPU, is generated deterministically at each full chip reset" (same whitepaper, p. 24). The MLSys 2026 study says how: "The GPU mathematically mixes its fused secret with specific firmware measurements to derive the Attestation Key (AK) pair" (Gu et al., arXiv 2507.02770v2, p. 8).
- On H100 the chain has five certificates. The AK certificate and the device identity certificate come from the GPU, and the provisioner, model and root certificates come from the driver (Gu et al. v2, p. 8). The v1 paper's Figure 7 (v1, p. 12) names them: "GH100 A01 GSP FMC LF", "GH100 A01 GSP BROM", "NVIDIA GH100 Provisioner ICA 1", "NVIDIA GH100 Identity" and "NVIDIA Device Identity CA". A verifier must pin the root itself: "The verifier replaces the Root Certificate with a local one to prevent a compromised driver from undermining the certificate chain" (v2, p. 9).
- The keys are P-384. NVIDIA's SDK 2.1.0 (2026-11-24) states that "COSE ES384 and SPDM evidence require P-384 signing keys" and that "Certificate chains must use at least 3072-bit RSA keys or 384-bit EC keys" (github.com/NVIDIA/attestation-sdk release 2026.11.23).

### 1.2 What the report contains and what is measured

- The report is a DMTF SPDM MEASUREMENTS response. NVIDIA's SDK describes the signed part exactly: "An SPDM 1.1 transcript is the GET_MEASUREMENTS request followed by the MEASUREMENTS response. Its trailing 96 bytes are an ECDSA P-384 signature over the rest, checked against the companion certificate chain" (NVAT CoRIM verifier guide, docs.nvidia.com, last updated 2026-11-20). So the signature covers the verifier's request, which holds the nonce, and the GPU's response. It covers no session key and no requester identity.
- "The measurement data consists of 64 structured records, each containing a measurement specification, a size field, and a cryptographic hash of a measured component (e.g., firmware, configuration)" (Gu et al. v2, p. 9). Alongside them is an opaque block that names the driver and VBIOS versions. Newer drivers add more fields, such as an FSP microcode minimum SVN. NVIDIA's spec for this data says "NVIDIA drivers released with CUDA 13.5 and later will emit versioned opaque data. Older verifiers cannot process this format" (Opaque Data Format spec, docs.nvidia.com/attestation/specs).
- The verifier compares the records with golden values from two signed manifests (RIMs), one for the VBIOS and one for the driver's GPU firmware. It "compiles a list of golden measurements from the RIM files. It compares each measurement in the attestation report with the allowed values from the golden list" (Gu et al. v2, p. 9).
- The driver RIM covers what the driver ships to the GPU, notably the GSP firmware, which the driver hands to the GPU's FSP and which the FSP checks before launch (Gu et al. v2, p. 4). It does not cover the kernel module in the guest. That is an inference: NVIDIA does not publish a list of the 64 measured components. NVIDIA: "Trust and measurement coverage are distinct: guest software remains trusted even when a particular attestation flow does not measure every component" (CVM Trust and Threat Model, docs.nvidia.com, modified 2026-10-13). So the guest driver's integrity comes from the CPU TEE's measurement of the guest image, not from the GPU report.

### 1.3 Verifying a report: RIMs, OCSP, NRAS, and which NVIDIA services a verifier calls

- **NVIDIA's three cloud services.** NVIDIA runs NRAS (a remote verifier), the RIM service (golden values) and OCSP (revocation). "The suite includes NVIDIA Remote Attestation Service (NRAS), the Reference Integrity Manifest (RIM) Service, and the NVIDIA OCSP Service" (docs.nvidia.com/attestation).
- **"Local" still means online.** NVIDIA's own page on its local option: "This model balances local control with cloud-based support, allowing for local comparison & verification of values while still utilizing NVIDIA cloud services". The services it lists are "NVIDIA RIM and OCSP services" (POC-to-production guide, Integration Options, last updated 2026-12-08). NVIDIA labels NRAS "Attestation using NRAS (Most Secure)" on the same site.
- **Offline is possible only in part.** In 2023 NVIDIA promised air-gapped verification "(noting of course, that stale local data regarding revocation status or integrity of the verifier may occur)" (HCC whitepaper p. 22). Today:
  - NVIDIA's C++ SDK (NVAT, which replaces the deprecated Python nvTrust tools) can "Create a RIM store backed by the local filesystem" (NVAT API, RIM Store) and can cache OCSP responses.
  - Its experimental CoRIM path has `--no-verify-revocation`. The docs say "Certificate revocation checking is enabled by default" (NVAT CLI reference).
  - NVIDIA's "Trust Outpost" is an on-premises cache: "This on-premises implementation efficiently caches RIM and OCSP data, ideal for environments with strict data sovereignty or air-gapped systems. Access requires appropriate agreements with NVIDIA" (Integration Options, Customer-Managed Attestation).
- **The RIM service is public and can be mirrored.** On 2026-12-11, `https://rim.attestation.nvidia.com/v1/rim/ids` returned 769 IDs (`last_updated` 2026-12-11T05:44Z). They include CC driver RIMs for GH100, GB100 and GB202, up to driver 620.70.10. A verifier can therefore mirror RIMs ahead of time. Gaps break attestation, though. A user's H200 failed with "Error 104: RIM Not Found" because the RIM for its VBIOS 96.00.B7.00.02 was not published (NVIDIA forum, "RIM Bundle Not Found on H200 Attestation", 2026-09-08).
- **OCSP needs a live connection.** NVIDIA's default evidence policy requires every certificate chain to show `"x-nvidia-cert-ocsp-status" == "good"`, `"x-nvidia-cert-ocsp-nonce-matches" == true` and a valid response. "The evidence policy (and thus the default rego policy used to evaluate the overall result) cannot be modified" (NVAT Configuring attestation). A nonce-matched OCSP answer has to be fetched fresh, so this default can't be met offline. The AK certificate at the bottom of the chain is never checked: a comment in NVIDIA's own example policy says the evidence chain is the one "whose device leaf the SDK never checks over OCSP" (`relying_party_policy_examples/cc_tdisp_allow_rim_cert_hold.rego`, attestation-sdk main).
- **Every NVIDIA call reveals the GPU.** NRAS's privacy notice: "NVIDIA will collect IP addresses and information about your GPU, including the device’s unique identity and device certificates that uniquely identify your GPU, in order to provide this GPU Attestation Service and for security, debugging, and troubleshooting purposes" (NRAS introduction). An OCSP query for the device identity certificate likewise names the GPU. That is inference from how OCSP works, not an NVIDIA statement.

### 1.4 The nonce, the mode and debug state

- **The nonce.** The verifier supplies it and the GPU signs it. NVAT generates "a 32-byte nonce when omitted", and its CoRIM input requires "at least 32 decoded bytes for each nonce that is present" (NVAT CLI reference; CoRIM verifier guide). The claim `x-nvidia-gpu-attestation-report-nonce-match` reports the check (GPU Claims, version 3.0).
- **CC-on versus DevTools.** The legacy claims carry no named mode claim. NVIDIA's release notes say "The GPUs booted in devtools mode are clearly identified, and attestation fails" (R590 and R595 TRD1). So the mode shows up as a measurement mismatch. The current threat model says "CC-DevTools permits profiling access and must be excluded from a production policy that requires these restrictions". The Python tools read the mode from NVML inside the guest (`nvmlSystemGetConfComputeState`, `devToolsMode`). That value is not signed, and the tool only logs "GPU is running in DevTools mode!!" (nvTrust `verifier/cc_admin.py`). NVIDIA's newer results (EAR, experimental) carry a signed-by-the-verifier `ear_nvidia_purpose` of "CC SPT", "CC MPT" or "TDISP" (attestation-sdk `relying_party_policy_v2.cpp`).
- **Debug state.** The claims schema has an optional `"dbgstat"` ("Debug status (optional)") and an optional `"secboot"`. NVIDIA's example relying-party policy checks `result.dbgstat == "disabled"` (NVAT CLI reference).
- **The ready gate.** In the CVM, "The GPU doesn't accept work until a user in the CVM sets the ready state" (Attesting the GPU, modified 2026-10-09). A remote client can't see this gate except through the measured guest code that sets it.

### 1.5 Is anything binding GPU evidence to a particular CVM or CPU? (2025–2026)

No mechanism was found on Hopper or Blackwell in the bounce-buffer modes.

- **NVIDIA keeps the checks separate.** "A successful GPU attestation does not validate the CPU TEE or the tenant's workload. Likewise, CPU evidence alone does not establish the state of the attached GPUs. The release policy must cover both and reject configurations that do not meet the tenant's requirements" (CVM Trust and Threat Model, 2026-10-13).
- **The signature covers no session.** It covers only the GET_MEASUREMENTS request and response (1.2). Nothing ties the report to the SPDM session that carries the bounce-buffer keys, or to the VM that asked. A forum thread asked NVIDIA for exactly this: "whether NVIDIA provides a supported mechanism that cryptographically binds verified GPU attestation evidence ... to the actual CUDA execution context". It drew one clarifying question. As of 2026-12-11 no answer had named a binding primitive; the last post was on 2026-11-03 ("Cryptographic binding between NVIDIA GPU attestation and actual CUDA execution context", forums.developer.nvidia.com, opened 2026-10-05).
- **What deployments do instead is chain nonces.** The CVM puts a hash of the client's challenge (and its own key) into the TDX REPORTDATA or the SNP report data, and uses a hash of the same challenge as the GPU nonce. A GPU rental provider describes doing exactly this in the same forum thread. OpenPCC (Ohio State, June 2026) binds its session key through the CPU quote: "OpenPcc uses the attestation report itself as the binding" (arXiv 2606.11145, p. 5). It sends the CPU and GPU evidence together to Intel Trust Authority, which calls NRAS (p. 8). Chaining proves the GPU evidence was made for this challenge, as long as the CPU TEE is intact. It does not prove the GPU is plugged into that host.
- **A standard composite profile states the goal without the mechanism.** An IETF draft by Microsoft, Intel and NVIDIA wants all components "cryptographically bound and jointly trusted". It defines result claims for TDX plus NVIDIA GPUs in Azure but specifies no binding mechanism (draft-kykdxy-rats-tdx-cgpu-ear-profile-02, 2026-07-19, p. 2).
- **TDISP would change this, and it isn't here yet.** With TDISP the CPU's security manager (the TDX module, or AMD's PSP) authenticates the device and admits it to the CVM. NVIDIA's verifier is getting ready for it: NVAT 2.1.0 (2026-11-24) ships "The built-in policies are `cc-bounce-buffer` and `cc-tdisp`". The rest of the stack has not shipped (2.5).

### 1.6 NVIDIA as a root of trust, and what revocation looks like

- **What NVIDIA supplies.** NVIDIA's own table: "GPU hardware, root of trust, signed firmware, guest driver, and attestation reference values". The trusted computing base includes "The verifier, its reference values and policies, and services that hold or release secrets, even when they run outside the CVM" (CVM Trust and Threat Model). A verifier that accepts a report trusts NVIDIA's device CA, its firmware signing, its RIM signing and its OCSP responder.
- **Revocation in practice is certificate hold on RIMs.** NVIDIA's compatibility matrix has a "RIM Status" column with a "CERTHOLD" status (Secure AI Compatibility Matrix). NVIDIA's claims guide fills `x-nvidia-attestation-warning` "when the certificate is revoked with reason “CERT_HOLD”" (GPU Claims). Its SDK ships example policies that accept a held RIM leaf (`cc_bounce_buffer_allow_rim_cert_hold.rego`, `cc_tdisp_allow_rim_cert_hold.rego`), and Google's Go verifier has an `AllowOCSPCertHold` option.
- **Not every failure is a security event.** NVIDIA repairs HBM3 channels by blowing fuses, which "alters the device's physical measurements that are verified during attestation". It says "Any attestation failures that result from this change are not a security vulnerability" (SecureAI Attestation Advisory: HBM3 Resiliency, drivers r550.0 to r550.90.12). A fail-closed client will reject some honest machines, and the policy needs a way to handle that.
- **Version floors are the tenant's job.** NVIDIA: "A valid signature alone does not establish that a firmware version is acceptable. The tenant's policy must reject disallowed versions" (CVM Trust and Threat Model).
- **Not found:** any public record of NVIDIA revoking an individual GPU's identity certificate.

## 2. What it doesn't prove: the gaps

### 2.1 Borrowed evidence (TEE.fail)

- TEE.fail extracted Intel's provisioning key from a fully patched Xeon with a DDR5 interposer and forged TDX quotes. It then answered GPU attestation requests with evidence from a rented H100: "As NVIDIA does not bind the H100 to identities of specific VMs" the fake service passed both checks (Chuang et al., IEEE S&P 2026, p. 12).
- The GPU evidence was genuine and fresh. "We note that this TDX VM honestly performs the CC attestation process on the cloud server, returning the results to us" (p. 12, footnote 2). The authors add that "a provider could multiplex a single H100 to provide attestations for hundreds of instances" (p. 12).
- The site puts it plainly: "Although Nvidia CC provides remotely verifiable attestation quotes, they are not bound to the identity of a specific CVM or even the CPU running it", and "As TEE.fail does not directly attack any Nvidia CC elements, there are no mitigations from the Nvidia CC side" (tee.fail, FAQ).
- The authors told NVIDIA in June 2025 (p. 3). No NVIDIA statement was found.
- The factury note is `tee-fail-ddr5-interposition-2025.md`, written by another researcher.

### 2.2 Bounce buffers: what the host still sees, and what they cost

- **The setup.** The GPU can't read the CVM's private memory, so data passes through shared pages as ciphertext. "In the bounce-buffer path, shared CPU memory carries ciphertext between the guest and GPU, while private VM memory remains protected by the CPU TEE" (CVM Trust and Threat Model). The 2023 whitepaper is blunter: data "must pass through unprotected bounce buffers where entities outside the TCB (for example. the hypervisor) could read/write them" (HCC whitepaper p. 21). The engines "use 256-bit AES-GCM encryption" (HCC whitepaper p. 16), and "The H100 CC modes use a 96-bit deterministic IV for each virtual copy engine" (R595 TRD1, known issues).
- **What leaks: sizes.** AES-GCM ciphertext is as long as the plaintext, so the host sees each transfer's size and time. This follows from the cipher; it is not a vendor statement.
- **What leaks: timing and metadata.** The MLSys 2026 study found the following (Gu et al. v2, Table 2, p. 10):
  - "Timing channels for leaking memory transfer sizes".
  - "only the command and status payloads are encrypted, while most RPC metadata items in the staging buffers remain in plaintext and are exposed to potential attackers". An attacker can also edit queue pointers, "altering the order, repetition, or omission of RPC calls".
  - "SEC2’s command queue structures, specifically GPPUT, GPFIFO, and tracking semaphores, remain unprotected in shared memory" (p. 11), although "the SEC2’s method-signing mechanism may still prevent modified GPU methods from being executed" (p. 11).
  - The authors disclosed these findings to NVIDIA PSIRT. No outcome was found.
- **What leaks: an LLM's output length.** For inference this likely means the host can count and time output tokens. That is inference: no paper measured it in CC mode.
- **What it costs.** In 2023 NVIDIA wrote that "CPU-GPU interconnect bandwidth is limited by CPU encryption performance to approximately 4 GBytes/sec" (HCC whitepaper p. 29). On Hopper, measured LLM serving overhead was under 7% for typical queries and near zero for large models. Time to first token rose 18–26% for 8B and 14B models (Zhu et al., arXiv 2409.03992v4, pp. 1, 4; factury note `zhu-hopper-confidential-computing-2024.md`). No measurement for Blackwell was found.

### 2.3 GPU memory: HBM is not encrypted

- **Hopper.** "The on-package HBM memory is considered secure against common physical attack tools, such as interposers, and is not encrypted" (HCC whitepaper p. 28).
- **Hopper and Blackwell, current docs.** "Within GPU memory, hardware access controls protect plaintext data; GPU memory encryption is not the protection mechanism" (CVM Trust and Threat Model, 2026-10-13). The assumption that replaces encryption is that the package is hard to probe. That is the "invasive package probing" NVIDIA excludes (section 3), and it is why Gu et al. put "decapsulation to probe internal interconnects or on-package HBM" out of scope (p. 3).
- **RTX PRO 6000 Blackwell Server Edition (GDDR7, off-package) is the exception.** "Transactions between the GPU and external video memory DRAM are encrypted" (R580 TRD1 release notes). NVIDIA doesn't say whether this has integrity or replay protection. TEE.fail shows why that matters on the CPU side.
- **A survey gets this wrong.** A 2026 survey says "NVIDIA H100 [127] and TNPU [89] support hardware-based memory encryption" (Wang and Oswald, arXiv 2408.11601v3, ACM Computing Surveys, p. 12). NVIDIA's own documents say otherwise, so cite NVIDIA on this point.

### 2.4 PCIe and NVLink by mode

Per NVIDIA's CVM threat model table and the R595 release notes:

| Mode | GPUs | CPU↔GPU | GPU↔GPU | Notes |
| --- | --- | --- | --- | --- |
| SPT CC (one GPU per CVM) | H100, H200, B200, B300 (new in R595), RTX PRO 6000 Server Edition | encrypted (bounce buffer) | n/a | "Multiple CVMs may be hosted on the same node, each with one GPU passed through" |
| PPCIe (Hopper multi-GPU) | HGX H100/H800/H20A/H200 8-GPU, air cooled | encrypted (bounce buffer) | **plaintext over NVLink/NVSwitch** | "In this mode, GPU-GPU communications over the NVLink or NVSwitch interconnect are not encrypted" |
| MPT CC (Blackwell multi-GPU) | HGX B200, B200-850, B300 | encrypted (bounce buffer) | encrypted NVLink | "GPUs that are part of the same CVM can communicate peer-to-peer over encrypted NVLink connections" |

- **PPCIe trusts NVLink by design.** NVIDIA's PPCIe docs: "To minimize performance impact, NVIDIA’s ‘PPCIE’ mode adjusts the security model to trust NVLink data, enabling plain-text traffic without CEs while preserving a Confidential Virtual Machine" (PPCIE Verifier introduction). The threat model adds: "For Hopper PPCIe, the unencrypted NVLink path means that the assessment must also account for protection of the fabric, including NVSwitch and physical access." PPCIe also lacks key rotation. "A sophisticated attacker with physical or logical superuser access to the system can act as a passive adversary to capture the ciphertext and execute an attempt to break it or the key" (R595 TRD1, known issues).
- **Key rotation.** It arrived for Hopper SPT in R570. R580 said "Key Rotation is not currently supported in this mode for Blackwell", and later notes are silent on it.
- **Hardware PCIe link encryption (IDE) is not used.** In the bounce-buffer modes only the protected protocols are encrypted. NVIDIA's bare-metal doc says of its Grace Blackwell baseline that "Hardware PCIe Integrity and Data Encryption (IDE) is unavailable" (Confidential Bare Metal threat model).

### 2.5 Blackwell TEE-I/O and the CPU side (TDX Connect, SEV-TIO): not shipping in December 2026

- **NVIDIA's plan.** The Aug 2025 whitepaper: "In the future, as an alternative to the bounce buffer method, inline encryption can be used with systems that have Blackwell B100/B200 GPUs and TDISP/IDE-compatible CPUs" (*NVIDIA Secure AI with Blackwell and Hopper GPUs*, v1.3, p. 21).
- **NVIDIA's releases so far.** The CC release notes through R595 (CUDA 13.2, driver 595.58.03) list SPT, PPCIe and MPT only. Gu et al. report that "Based on the release notes of NVIDIA kernel driver 590, both Hopper and Blackwell currently only support encrypted data transfers through staging buffers" (v2, p. 22).
- **NVIDIA's verifier.** It is ahead of the hardware: NVAT 2.1.0 ships a `cc-tdisp` policy, and the EAR "purpose" can be "TDISP". But "Live GPU evidence collection through NVML does not yet support current-generation devices because their CoRIMs are not published" (CoRIM verifier guide).
- **Linux mainline, checked on 7.4-rc6 via the GitHub mirror on 2026-12-11.**
  - Merged: the PCI TSM core (`drivers/pci/tsm.c`, `ide.c`, with bind helpers committed 2025-11-14) and AMD's host-side link encryption ("crypto/ccp: Implement SEV-TIO PCIe IDE (phase1)", 2025-12-02).
  - Not merged: the guest side. `sev-guest.c` has no TIO code, although AMD posted the guest TDISP patches ("phase2") on 2026-02-25. `tdx-host.c` has no link-encryption code either, and `tdx-guest.c` has no TDISP code. Intel's TDX Connect series "only implements Link Encryption. It is a pre-requisite for trusted device assignment in TDX system" (posted 2026-03-28). Its VT-d trusted DMA work was still being posted "as groundwork for TEE I/O trusted DMA (e.g. TDX Connect)" on 2026-09-15.
  - AMD's cover letter says TDISP is "defined in PCIe r6.0+".
- **Unverified:** which shipping Xeon or EPYC parts support TDX Connect or SEV-TIO, and whether any distribution or cloud ships guest TDISP with NVIDIA GPUs. The search budget ran out before this could be checked.

### 2.6 Sharing: MIG, MPS, time-slicing and co-tenants

- **No GPU sharing between CVMs.** "This model assumes whole-GPU assignment to one CVM. MIG, MPS, and GPUDirect RDMA are not supported in the CC configurations described here" (CVM Trust and Threat Model). Time-slicing between CVMs is impossible, because the whole GPU belongs to one CVM.
- **No isolation inside a CVM.** Processes in one CVM share one CC session. NVIDIA says "Guest administrators and software inside the CVM remain trusted", and "The CVM boundary does not isolate that user's data from the tenant or from software the tenant runs". So the guest must be single-purpose, and isolating the client's prompt from other guest code is the guest image's job.
- **CC closes some channels.** Performance counters, a known side channel, "are disabled in full CC-On mode" (HCC whitepaper p. 18).
- **Separate GPUs on one host still share it.** A Nov 2026 preprint shows "an unprivileged co-tenant on one GPU can time its own reads to pinned host memory to detect contention from a victim on another GPU". It recovers an LLM's per-request output length at a Spearman correlation of 0.99 (Song et al., arXiv 2611.27115, p. 1). It did not test CC mode, and "Only pinned-memory DMA produces a signal, while pageable and bounce-buffered DMA does not (AUC 0.41)" (p. 5). CC's bounce buffers may therefore blunt this particular channel. Untested.

### 2.7 NVIDIA advisories 2023–2026

None of NVIDIA's bulletins in its GitHub archive (github.com/NVIDIA/product-security, 2022–2026, checked 2026-12-11) contains the words "confidential computing". NVIDIA notes that older bulletins "will be added gradually", so the archive may be incomplete before automated publication. These bulletins touch parts in the GPU CC trust base or the host around it:

- **CVE-2025-23301** (Sept 2025). "NVIDIA HGX and DGX contain a vulnerability where a misconfiguration of the VBIOS could enable an attacker to set an unsafe debug access level." Hopper VBIOS through 1.7.1 is fixed in 1.8.0; Blackwell through 1.2.0 is fixed in 1.2.1. CVE-2025-23302 is the same for the LS10 NVSwitch.
- **CVE-2024-0141** (Mar 2025). Hopper HGX vBIOS: "a malicious actor with tenant level GPU access" could cause a bad state (denial of service).
- **Management controllers.** CVE-2024-0114 (Hopper HGX HMC, Mar 2025) and CVE-2025-23337 (GB200, GB300 and B300 HMC, Sept 2025) let an attacker with "administrative access on the BMC" act as HMC administrator. CVE-2025-33242 (B300 CX8 MCU, Mar 2026) could cause a "bad state".
- **Not a bulletin, but attestation-relevant.** The HBM3 repair advisory in 1.6.
- **Also not bulletins.** The Gu et al. disclosures and the TEE.fail disclosure produced no NVIDIA bulletin that could be found.
- **The guest driver.** NVIDIA's guest driver is in the CVM's trusted base, so the Linux "GPU Display Driver" bulletins apply as well: 3 or 4 a year from 2023 to 2026. The latest, of 2026-12-09, lists CVE-2026-65152, a kernel-mode driver flaw open to "a local,  unprivileged attacker with access to GPU  device  interfaces" (spacing as in the bulletin). A single-purpose guest image with a floor on the driver version limits what these can reach. They were not reviewed one by one.

### 2.8 Physical attacks on GPU CC, 2025–2026

- **TEE.fail is the only demonstrated one found.** It attacks the CPU TEE that anchors GPU CC, not the GPU itself (2.1).
- **None found directly on the GPU.** No PCIe interposer, HBM probe, fault-injection or forged-GPU-key attack on Hopper or Blackwell CC turned up before the search budget ran out. An extended search for a 2026 GPU CC side-channel or physical attack found none.
- **What "none found" doesn't mean.** It is not evidence of safety. The vendor excludes these attacks, so it makes no claim against them (section 3).

## 3. The vendor's scope, in NVIDIA's words

| Source (date) | Exact wording | Where |
| --- | --- | --- |
| *Confidential Compute on NVIDIA Hopper H100*, WP-11459-001 v1.0 (July 25, 2023) | Goals: "Basic Physical Attacks" / "Interposers on buses such as PCIe and DDR memory cannot leak data or code." | p. 13 |
| same | Figure 6, "In-Scope Threat Vectors": "Software attacks", "Basic physical attacks", "Software Roll back attacks", "Cryptographical attacks", "Data Roll-back & replay attacks"; "Out-of-Scope Threat Vectors": "Sophisticated Physical attacks", "Denial of Service attacks" | p. 15 |
| same | "The on-package HBM memory is considered secure against common physical attack tools, such as interposers, and is not encrypted." | p. 28 |
| *NVIDIA Secure AI with Blackwell and Hopper GPUs*, WP-12554-001 v1.3 (Aug 14, 2025) | "Protection against basic physical attacks" / "Ensure that interposers on buses such as PCIe and DDR memory cannot leak data or code." | printed p. 12 (PDF p. 16) |
| same | "Out-of-scope threat vectors" / "Sophisticated physical attacks" / "Denial of service attacks" | printed p. 15 (PDF p. 19) |
| Confidential VMs, Trust and Threat Model (docs.nvidia.com, modified 2026-10-13) | "**Physical attacks and side channels:** Invasive package probing and fault injection are outside this GPU threat model. CPU side-channel coverage follows the CPU vendor's model. Interconnect protection must be assessed for the selected GPU mode." | Limits and Exclusions |
| same | "The CPU TEE is provided by Intel TDX or AMD SEV-SNP; its protections and exclusions follow the CPU vendor's threat model." (links removed) | Scope and GPU Modes |
| same | "**Availability:** ... Confidential Computing does not guarantee service availability against that operator." | Limits and Exclusions |
| NVIDIA Confidential Computing overview (docs.nvidia.com) | "These boundaries do not automatically protect end-user data from the model owner or eliminate shared-hardware, fabric, physical, or side-channel risks." | Trust Boundaries |
| R550–R595 TRD1 release notes | "A sophisticated attacker with physical or logical superuser access to the system can act as a passive adversary to capture the ciphertext and execute an attempt to break it or the key." (PPCIe, no key rotation) | Known Issues |

URLs: https://images.nvidia.com/aem-dam/en-zz/Solutions/data-center/HCC-Whitepaper-v1.0.pdf, https://docs.nvidia.com/nvidia-secure-ai-with-blackwell-and-hopper-gpus-whitepaper.pdf, https://docs.nvidia.com/confidential-computing/virtual-machines/v1.0.0/threat-model, https://docs.nvidia.com/confidential-computing/overview, https://docs.nvidia.com/confidential-computing/release-notes/r595-trd1.

**Reading.** "Basic" physical attacks in scope means bus interposers. But the DDR half of that claim rests on the CPU TEE, and Intel and AMD exclude interposer attacks (TEE.fail; see physical-attacks-and-custody.md). NVIDIA defers to them ("follow the CPU vendor's threat model"). For a machine whose holder has physical access, the vendors together promise nothing against a cheap DDR5 interposer on the CPU side, and nothing against probing the GPU package.

## 4. Verdicts on the design's claims

| Design's claim | Verdict | What the sources say |
| --- | --- | --- |
| On TEE.fail (Oct 2025): "reuses NVIDIA evidence, since GPU reports are not bound to a VM" | **Confirmed, one word corrected** | TEE.fail *relays fresh* evidence, on demand, from a rented H100 in the attackers' own honest TDX VM (p. 12 and its footnote 2). The nonce prevents replaying old evidence; it does not prevent relaying new evidence. The precondition is a forged CPU attestation (TDX PCK extraction). Suggested wording: "relays fresh NVIDIA evidence from another machine, since GPU reports are not bound to a VM". |
| "Borrowed GPU evidence (GPU reports not bound to the VM) ... none complete on current Hopper and Blackwell; disclosed" | **Confirmed** | NVIDIA's threat model makes CPU and GPU evidence separate checks. The signed SPDM transcript covers only the request and response. NVIDIA publishes no binding primitive (a forum request opened 2026-10-05 had no answer naming one by 2026-12-11). TDISP is not in the CC release notes through R595, and guest TDISP is not in mainline Linux 7.4-rc6. Add: even TDISP binding would not survive a CPU attestation-key extraction, because the forged CPU quote can claim the binding. That is this file's analysis, not a published result. Partial measures that remain are nonce chaining and GPU-identity tracking (section 5). |
| "NVIDIA excludes 'sophisticated' physical attacks" | **Confirmed; give the exact wording and the current one** | "Sophisticated Physical attacks" is listed under "Out-of-Scope Threat Vectors" (HCC whitepaper v1.0, July 2023, p. 15, Figure 6), and "Sophisticated physical attacks" under "Out-of-scope threat vectors" (Secure AI whitepaper v1.3, Aug 2025, printed p. 15). The current text is more specific: "Invasive package probing and fault injection are outside this GPU threat model" (CVM Trust and Threat Model, 2026-10-13). Also record that "basic physical attacks" (bus interposers, PCIe and DDR) are in scope, and that the DDR part depends on the CPU vendor. |
| "No pure-Go local verifier of NVIDIA evidence existed on 2026-11-23; NVIDIA's own SDK still calls NVIDIA's reference-value and OCSP services, and go-nvtrust sends the evidence to NVIDIA's NRAS" | **Corrected in part** | (1) **google/go-nvattest-tools** (Apache-2.0) existed by then. The repository was created 2026-04-28, and its verifier code was first committed 2026-04-29. Its README says it "offers libraries for fetching and verifying NVIDIA GPU and NVSwitch attestation reports". It checks signatures, chains to embedded NVIDIA device and RIM roots, the nonce, RIM measurements, OCSP and PPCIe topology. It is *not pure Go*: RIM schema validation imports `lestrrat-go/libxml2` (cgo). Its default RIM and OCSP clients call `rim.attestation.nvidia.com` and `ocsp.ndis.nvidia.com`, but both are pluggable and the checks can be switched off. "This is not an officially supported Google product." (2) An experimental Go SPIRE plugin, sch0tten/spire-nvidia-gpu-attestor (created 2026-12-01, after the date), claims it "Works air-gapped: the server calls no vendor service at attestation time", and lists revocation among its known limits. (3) NVIDIA's NVAT calls the RIM service and OCSP by default, but has a filesystem RIM store, caching, a no-revocation switch in its experimental CoRIM path, and the Trust Outpost cache under agreement. (4) go-nvtrust: confirmed. It verifies "through NVIDIA Remote Attestation Service (NRAS)" (README; v0.2.2, 2025-12-04). |
| Client checks: "the device-certificate chain to NVIDIA's root, OCSP not revoked, the evidence answering the nonce, CC mode on and not DevTools, debug off, and measurements equal to the RIM for the driver and VBIOS" | **Right direction; needs additions and two corrections** | Corrections: (a) The legacy evidence has no signed "CC mode" field. DevTools shows up as a RIM measurement mismatch, and the EAR path carries `ear_nvidia_purpose`. Don't rely on NVML's local mode flag, which is unsigned. (b) OCSP covers intermediates and the RIM chains, not the device leaf, and NVIDIA's default needs nonce-matched (live) OCSP. Additions: RIM signature chain to NVIDIA's RIM root, RIM revocation and schema; FWID match; architecture check; `secboot`; version floors; reject PPCIe; every GPU's evidence; and binding to the CPU quote (section 5.1). "Driver" in "driver RIM" most likely means the GPU firmware that ships with the driver, not the guest kernel module (inference, 1.2). The guest driver's integrity comes from the CPU evidence. |

## 5. What a verifier should require, and what can't be promised

### 5.1 Minimums for a client device (bounce-buffer CC on Hopper or Blackwell)

1. **Pin NVIDIA's roots.** Embed the NVIDIA device-identity root and the RIM-signing root. Ignore any root sent with the evidence. Check the expected chain length (five for GH100), P-384 keys, and that the AK certificate's FWID matches the report.
2. **Signature and freshness.** Verify the SPDM MEASUREMENTS signature (ECDSA P-384 over the GET_MEASUREMENTS request and response). The nonce must be one the client made, at least 32 bytes, and derived from the client's session challenge (item 7).
3. **Measurements.** Fetch the driver and VBIOS RIMs by the IDs in the opaque data, from a mirror or NVIDIA. Verify each RIM's signature chain and schema, require version match and no index conflict, then require every active measurement to match (`measres == success`). Apply opaque-data minimum SVNs (FSP microcode, CUDA 13.5+ drivers).
4. **Mode and debug.** Accept only CC-on single-GPU (SPT) or Blackwell MPT. Where an EAR is available, require purpose "CC SPT" or "CC MPT". Require `dbgstat == "disabled"` and `secboot == true` where present. Reject DevTools (it fails RIM matching) and reject **PPCIe** for any host whose holder isn't trusted with plaintext, since NVLink carries plaintext there.
5. **Revocation.** OCSP-check the device intermediates and RIM chains. Decide what to do with "unknown" and "certificateHold": reject by default, and allow a held RIM leaf only by explicit policy. Revocation can't be both fresh and offline. To avoid telling NVIDIA each client's IP and GPU choice, have a relay or the directory fetch OCSP and pass the responses on. Whether NVIDIA's responder issues responses a client could accept without its own nonce is unverified.
6. **Version floors.** VBIOS at or above the CVE-2025-23301 fixes: HGX Hopper bundle 1.8.0, which NVIDIA also says can't be rolled back to 1.7.1 or earlier, and HGX Blackwell 1.2.1. Set a driver floor too, and update it as RIMs are put on hold.
7. **Tie it to the CPU evidence (necessary, not sufficient).**
   - GPU nonce = H(client challenge ‖ CVM session key).
   - CPU report data = H(client challenge ‖ session key ‖ hash of every GPU report).
   - The CPU evidence must show the measured, single-purpose guest image: it contains the NVIDIA guest driver, sets the ready state only after its own attestation passes, has no shell, and serves only through the attested key.
   - This shows the GPU evidence was made for this session by a guest you accept. It does not show the GPU is in that host.
8. **Track GPU identity across the network.** Record each host's GPU identity (the device certificate, or the `ueid` claim) next to its CPU chip identity. Flag one GPU identity behind several hosts, or a host whose GPU identity keeps changing. This catches the cheap TEE.fail-style multiplexing ("a single H100 ... for hundreds of instances"). It does not catch an attacker who rents one real GPU per fake host.
9. **Every GPU.** In multi-GPU CVMs, verify every GPU's evidence and pin the expected count and topology.

### 5.2 What the findings imply for a policy on where GPU inference may run

- **On hosts held by anonymous third parties, GPU CC can't keep the holder from reading prompts.** The CPU TEE that anchors it falls to a sub-$1,000 DDR5 interposer, which Intel and AMD rule out of scope. TEE.fail forged TDX quotes with it, and read signing keys out of an SEV-SNP guest. The GPU package itself is out of scope ("Invasive package probing"). Under these conditions GPU evidence can be borrowed (shown on TDX), and a forged CPU quote can claim any binding. The honest claim for such hosts is narrower: protection against remote software attackers and the host's non-physical administrators, provided the holder never opens the machine. Nothing in the evidence shows whether the holder did.
- **"It doesn't matter who or where it runs" needs physical custody to be true.** For prompts that must stay private, the policy should require hosts with evidence of custody: a known operator in an audited facility, with contracts. The custody options are in physical-attacks-and-custody.md. Anonymous hosts should get only work whose disclosure is acceptable, and the client should say so.
- **Hopper multi-GPU (PPCIe) is out for untrusted holders.** Its NVLink is plaintext on a baseboard the holder can touch. That caps Hopper at one GPU, 80 to 141 GB, per CVM. Blackwell MPT encrypts NVLink.

### 5.3 What can't be promised (Dec 2026)

- Confidentiality against whoever has physical access to the CPU host (TEE.fail), or to the GPU package (out of scope).
- That GPU evidence comes from the GPU inside the attested CVM: no binding exists in the bounce-buffer modes, and TDISP has not shipped.
- That transfer sizes, timing and output lengths stay hidden from the host.
- Fresh revocation status without NVIDIA's OCSP service, and attestation without trusting NVIDIA's CA, firmware signing and RIMs.
- Availability: the operator can stop the CVM at any time.
- Isolation between processes inside one CVM.

## Unknowns

- **Binding.** Whether NVIDIA's MEASUREMENTS report ties to the SPDM session that carries the bounce-buffer keys. It is not documented; the SPDM 1.1 transcript NVIDIA describes holds only GET_MEASUREMENTS and its response.
- **TEE-I/O hardware.** Which CPU parts and which clouds support TDX Connect or SEV-TIO with Blackwell GPUs, and when NVIDIA's TDISP mode ships (search budget ran out).
- **GPU-side physical attacks.** Any 2025–2026 PCIe-interposer, HBM-probing, fault-injection or key-extraction result against Hopper or Blackwell CC: none found, and the search was not exhaustive.
- **RTX PRO 6000 memory encryption.** Its cipher, and whether it has integrity or replay protection.
- **NVIDIA's responses.** Any response to TEE.fail or to the Gu et al. disclosures.
- **Device revocation.** Whether NVIDIA has ever revoked a GPU's device identity certificate.
- **Offline OCSP.** Whether NVIDIA's OCSP responder will answer without a nonce, so a server can staple the response.
- **Overhead.** CC overhead on B200, B300 and RTX PRO 6000; no measurement found.
- **B300 support.** NVIDIA's Supported Platforms page (2026-10-08) lists B200 and RTX PRO 6000 for Blackwell, while R595 TRD1 adds HGX B300 for SPT and MPT. The two lists disagree.

## 6. Sources (all accessed 2026-12-11 unless noted)

NVIDIA documentation:
- Confidential VMs: Trust and Threat Model, v1.0.0 (dateModified 2026-10-13). https://docs.nvidia.com/confidential-computing/virtual-machines/v1.0.0/threat-model (and `.md`).
- Supported Platforms (2026-10-08), Attesting the GPU (2026-10-09), Configuring the GPUs, Licensing. https://docs.nvidia.com/confidential-computing/virtual-machines/v1.0.0/
- Confidential Bare Metal: Trust and Threat Model, v1.0.0. https://docs.nvidia.com/confidential-computing/bare-metal/v1.0.0/threat-model.md
- NVIDIA Confidential Computing overview. https://docs.nvidia.com/confidential-computing/overview.md
- Release notes R550 TRD1 to R595 TRD1, undated pages; R595 = CUDA 13.2 with driver 595.58.03. https://docs.nvidia.com/confidential-computing/release-notes/r595-trd1.md (and r590, r580, r575, r570, r550-trd3, r550-trd1).
- *Confidential Compute on NVIDIA Hopper H100*, WP-11459-001 v1.0, July 25, 2023. https://images.nvidia.com/aem-dam/en-zz/Solutions/data-center/HCC-Whitepaper-v1.0.pdf
- *NVIDIA Secure AI with Blackwell and Hopper GPUs*, WP-12554-001 v1.3, Aug 14, 2025 (PDF built 2026-01-07). https://docs.nvidia.com/nvidia-secure-ai-with-blackwell-and-hopper-gpus-whitepaper.pdf
- NVIDIA Attestation index, NVAT overview, CLI command reference, C API (RIM Store, OCSP Client), Configuring attestation, Claims schema, CoRIM verifier guide (last updated 2026-11-20). https://docs.nvidia.com/attestation/ and https://docs.nvidia.com/attestation/nv-attestation-sdk-cpp/latest/
- GPU Claims reference, Troubleshooting Guide, POC to Production and Integration Options, Trust Outpost (last updated 2026-12-08). https://docs.nvidia.com/attestation/advanced-documentation/latest/claims-guide/gpu_claims.html and https://docs.nvidia.com/attestation/poc-to-production/latest/
- NRAS introduction (privacy notice). https://docs.nvidia.com/attestation/cloud-services/latest/nras/nras_introduction.html
- PPCIE Verifier introduction. https://docs.nvidia.com/attestation/attestation-client-tools-ppcie/latest/ppcie_introduction.html
- Opaque Data Format spec. https://docs.nvidia.com/attestation/specs/latest/opaque-data-format.html
- SecureAI Attestation Advisory: HBM3 Resiliency. https://docs.nvidia.com/attestation/secureai-advisory-hbm3-resiliency-impact-on-driver-versions-r550-0-r550-90-12/index.html
- Secure AI Compatibility Matrix (table loads by script; read notes and column names only). https://www.nvidia.com/en-us/data-center/solutions/confidential-computing/secure-ai-compatibility-matrix/
- RIM ID list (`last_updated` 2026-12-11T05:44Z). https://rim.attestation.nvidia.com/v1/rim/ids

NVIDIA code and bulletins:
- NVIDIA/attestation-sdk releases 2026.10.02 (2.0.0, published 2026-10-07) and 2026.11.23 (2.1.0, published 2026-11-24); `relying_party_policy_v2.cpp` and `relying_party_policy_examples/*.rego` on main. https://github.com/NVIDIA/attestation-sdk
- NVIDIA/nvtrust README (deprecation notice) and `guest_tools/gpu_verifiers/local_gpu_verifier/src/verifier/cc_admin.py`, `nvml/__init__.py` (repository last pushed 2026-11-16). https://github.com/NVIDIA/nvtrust
- NVIDIA/product-security bulletin archive, 2022–2026: bulletins 5561 (2025-03-04), 5674 (2025-09-02), 5692 (2025-09-16), 5768 (2026-03-24) and 5950 (GPU Display Driver Update, 2026-12-09). https://github.com/NVIDIA/product-security
- NVIDIA developer forums: "Cryptographic binding between NVIDIA GPU attestation and actual CUDA execution context" (opened 2026-10-05; last post 2026-11-03), https://forums.developer.nvidia.com/t/cryptographic-binding-between-nvidia-gpu-attestation-and-actual-cuda-execution-context/385119; "RIM Bundle Not Found on H200 Attestation" (2026-09-08), https://forums.developer.nvidia.com/t/rim-bundle-not-found-on-h200-attestation/382686

Papers and drafts (factury notes in factury's research/papers):
- Z. Gu et al., "Blueprint, Bootstrap, and Bridge: A Security Look at NVIDIA GPU Confidential Computing", MLSys 2026, arXiv 2507.02770v2 (2026-04-17); v1 (2025-07-03) was titled "NVIDIA GPU Confidential Computing Demystified". CC BY 4.0. Note: `gu-blueprint-bootstrap-bridge-gpu-cc-2026.md`.
- J. Chuang et al., "TEE.fail: Breaking Trusted Execution Environments via DDR5 Memory Bus Interposition", IEEE S&P 2026; PDF dated 2025-10-26. https://tee.fail/files/paper.pdf and https://tee.fail/. Note by another researcher: `tee-fail-ddr5-interposition-2025.md`.
- J. Zhu et al., "Confidential Computing on NVIDIA Hopper GPUs: A Performance Benchmark Study", arXiv 2409.03992v4 (2024-11-05). Note by another researcher, extended: `zhu-hopper-confidential-computing-2024.md`.
- H. Zhou et al., "OpenPCC: Open and Confidential LLM Serving on Commodity TEEs", arXiv 2606.11145v1 (2026-06-09). CC BY-NC-ND 4.0. Note: `zhou-openpcc-2026.md`.
- W. Song et al., "A Footprint-Sensitive Cross-GPU Timing Channel Through the Shared Host Memory Subsystem", arXiv 2611.27115v1 (2026-11-20). CC BY 4.0. Note: `song-cross-gpu-host-memory-timing-2026.md`.
- Q. Wang and D. Oswald, "Confidential Computing on Heterogeneous CPU-GPU Systems: Survey and Future Directions", ACM Computing Surveys, arXiv 2408.11601v3 (2026-01-26). Note: `wang-cpu-gpu-tee-survey-2026.md`.
- G. Kostal et al., "EAT Attestation Result (EAR) profile for Intel TDX + Confidential GPU (C-GPU) composite attestation", draft-kykdxy-rats-tdx-cgpu-ear-profile-02 (2026-07-19). https://www.ietf.org/archive/id/draft-kykdxy-rats-tdx-cgpu-ear-profile-02.txt. Note: `kostal-tdx-cgpu-ear-profile-2026.md`.
- NVIDIA whitepapers as above. Notes: `nvidia-hopper-cc-whitepaper-2023.md`, `nvidia-secure-ai-whitepaper-2025.md`.

Third-party code:
- google/go-nvattest-tools (Apache-2.0; created 2026-04-28; last pushed 2026-12-03): README, `go.mod`, `server/verify/verify.go`, `server/rim/rim.go`, `server/ocsp/ocsp.go`. https://github.com/google/go-nvattest-tools
- confidentsecurity/go-nvtrust (Apache-2.0; v0.2.2, 2025-12-04): README, `pkg/gonvtrust/attestation.go`. https://github.com/confidentsecurity/go-nvtrust
- sch0tten/spire-nvidia-gpu-attestor (Apache-2.0; created 2026-12-01; v0.2.0): README only, code not reviewed. https://github.com/sch0tten/spire-nvidia-gpu-attestor

Linux kernel (TEE-I/O status):
- Mainline at 7.4-rc6 via the GitHub mirror: `drivers/pci/tsm.c`, `drivers/crypto/ccp/sev-dev-tio.c`, `drivers/virt/coco/sev-guest/sev-guest.c`, `drivers/virt/coco/tdx-host/tdx-host.c`, `drivers/virt/coco/tdx-guest/tdx-guest.c`, plus commit history. https://github.com/torvalds/linux
- A. Kardashevskiy, "[PATCH kernel 0/9] PCI/TSM: coco/sev-guest: Implement SEV-TIO PCIe TDISP (phase2)", 2026-02-25. https://lwn.net/Articles/1060211/
- Y. Xu, "[PATCH v2 00/31] PCI/TSM: PCIe Link Encryption Establishment via TDX platform services", 2026-03-28. https://lwn.net/Articles/1065081/
- B. Lu, "[PATCH 0/5] iommu/vt-d: Introduce trusted DMA initialization support", 2026-09-15. https://lwn.net/Articles/1094492/
