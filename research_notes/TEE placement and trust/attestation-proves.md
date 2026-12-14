# What attestation proves, and what a pass is worth

*Filed 2026-12-11 for DESIGN-SECOND-PASS.md entry 21 (CO-113), whose questions Q-TEE-1 to Q-TEE-16 merge placement-and-policy.md's Q-PLACE-1 to Q-PLACE-7 and policy.md's Q-TT-1 to Q-TT-9. Local copies of the sources were kept with the research, outside the repository; paper notes are in factury's research/papers.*

Research for the trust half of the owner's feedback of 2026-12-11 ("it doesn't matter who or where it runs"). This file covers the CPU side: AMD SEV-SNP, Intel TDX and, briefly, Arm CCA. It looks at measured boot, TCB versions, revocation, and the vendors as roots of trust. NVIDIA's GPU evidence is in [gpu-cc.md](gpu-cc.md). Host control, rollback, revocation timing and the vendors' failure cases are in [side-channels-host-control-rollback.md](side-channels-host-control-rollback.md). Physical attacks are in [physical-attacks-and-custody.md](physical-attacks-and-custody.md).

PDF quotes were checked against `pdftotext` output, and page numbers count from the PDF's first page. The downloaded copies were kept with the research, outside the repository.

## 1. In one paragraph

**What a verified report from SEV-SNP or TDX proves:**
- a chip whose key chains to the vendor's root signed it;
- the chip's firmware, and its microcode or TDX module, were at or above stated security version numbers (SVNs);
- the guest started from a given measured initial image, under a given policy (debug off and so on);
- the guest put a given 64-byte value, such as a nonce and a public key, into this report.

**What it doesn't prove:**
- where the chip is, or who holds it;
- that nobody has physically attacked it (see the physical-attacks file);
- that the code is correct, or that later-loaded code is what you think, unless the measurement chain covers it;
- that your TLS session ends in that guest, unless the session itself is bound;
- that the vendor's keys and firmware are sound, or that the host will keep running the guest.

The SEV-SNP primer: "SEV-SNP protects the execution environment, not the program running inside it ... Attestation proves what code was loaded, not that the code is correct" (Asad, McClurg and Woodhead, arXiv 2608.04039, Aug 2026, p.4).

## 2. AMD SEV-SNP

- **The report.** About 1 KB, with these fields:
  - MEASUREMENT, a SHA-384 launch digest;
  - HOST_DATA, "Hypervisor supplied bytes";
  - REPORT_DATA, "Guest supplied bytes";
  - POLICY, PLATFORM_INFO and CHIP_ID;
  - four TCB fields: CURRENT, REPORTED, COMMITTED and LAUNCH;
  - an ECDSA P-384 signature (primer, p.38, Figure 21).
- **What MEASUREMENT covers.** It is built at launch: "SNP_LAUNCH_UPDATE is invoked once per page of initial memory; each call extends the digest ... The final digest ... is the value that appears as MEASUREMENT" (primer, p.36). So it measures only what the host loaded before the guest started.
- **Measured boot past launch** needs one of three things:
  - the whole image in the launch digest (direct boot with hashes);
  - an SVSM vTPM inside the guest;
  - the cloud's own vTPM, outside the TEE.

  The design already records that on Google Cloud's SEV-SNP "the launch measurement covers Google's firmware alone" and the vTPM is Google's. On AWS "the boot volume is not covered" (DESIGN-COMPUTE §11.3). Both clouds are therefore AP, the cloud inside the boundary.
- **TCB versions.** AMD tracks the "Security processor boot loader", "Security processor operating system", "SEV-SNP firmware" and "x86 Microcode" (AMD, *SEV-SNP attestation*, Linux Security Summit deck, Sept 2022, p.10, [PDF](https://www.amd.com/content/dam/amd/en/documents/developer/lss-snp-attestation.pdf)). The four TCB fields mean:
  - COMMITTED_TCB is the "Anti-rollback limit" (p.10);
  - REPORTED_TCB: the "Hypervisor has option to report a lower version to ease continuity on TCB update" (p.11).
- **The signing key.** "REPORTED_TCB is mixed into the chip unique secret to derive the Versioned Chip Endorsement Key (VCEK), which is used as the attestation key" (p.16). A report therefore proves at least REPORTED_TCB, and a verifier must check that TCB against the VCEK certificate's extensions, as DESIGN-COMPUTE §5.3 does.
- **The chain and revocation.**
  - "The ARK is AMD's ultimate trust anchor, kept in HSMs and used only to sign the per-family ASK. The ASK signs per-chip VCEK certificates, which are unique to a physical chip and TCB version" (primer, p.40).
  - AMD's KDS serves the chain, the VCEK and a CRL (`/vcek/v1/{product}/crl`).
  - The verifier "consults the CRL to ensure the VCEK has not been revoked" (p.41).
  - The ARK "should be pinned", the CRL "should be checked", and "A minimum REPORTED_TCB should be enforced" (p.43).
  - **Correction from the side-channel researcher:** the CRL can't do what the primer says. AMD's KDS CRLs are signed by the ARK, so they can revoke only ASKs, and no VCEK is or can be listed. Fetched live on 2026-12-11, Milan and Turin listed nothing and Genoa one 2022 ASK. Trail of Bits found public VCEKs from compromised chips that AMD keeps certifying (side-channels-host-control-rollback.md §3.5). So a chip known to be broken stays valid unless the verifier's own policy refuses it, through DESIGN-COMPUTE §5.4's `revoked` list and a denylist of known-public VCEKs.
- **VLEK.** It replaces the per-chip key with a per-cloud key. "AMD maintains VLEK seeds for enrolled cloud providers ... VLEK certificates are issued by AMD but do not contain CHIP_ID", and VCEK and VLEK "differ only in whether the specific chip is identifiable" (p.41). A VLEK-signed report is therefore, in effect, a statement by AMD that an enrolled cloud provider's fleet signed it. That is a custody signal (physical-attacks file, section 4).
- **The root's own weakness.** The primer, on what is out of scope: "Trust anchor compromise. If AMD's manufacturing process is compromised, or if ASP firmware contains a vulnerability that allows the boundary to be bypassed, the guarantees fail ... A SEV-SNP deployment trades trust in many parties for concentrated trust in one" (p.6). Its example is a software-only extraction of "the root VCEK seed on Milan parts", "enough to forge attestation reports at arbitrary TCB versions on affected parts" (p.41). That is arXiv 2605.12990, which the side-channel file covers.

## 3. Intel TDX

- **The quote.**
  - MRTD measures the initial TD, including its firmware.
  - RTMR0-3 are runtime registers that the firmware and OS extend.
  - MRCONFIGID, MROWNER and MROWNERCONFIG are set at TD creation.
  - REPORTDATA is 64 bytes the TD chooses.
  - It also carries TD attributes such as DEBUG, and the TDX module's SVN.
- **The signing key and chain.** The TD Quoting Enclave signs the quote. "the TDQE uses a FIPS 186-4 and RFC 6090 compliant algorithm to generate the Attestation Key (AK)—a 256-bit, asymmetric ECC key on the p256 curve" (Intel, *TDX DCAP: Quote Library API*, PDF of 2026-12-02, p.9, [PDF](https://download.01.org/intel-sgx/latest/dcap-latest/linux/docs/Intel_TDX_DCAP_Quoting_Library_API.pdf)). The QE's key is certified by the platform's PCK certificate, which chains to Intel's SGX root. TEE.fail's site: "a per-CPU attestation key and ends at Intel's public root of trust" (https://tee.fail/).
- **Intel checks the signature, not the content.** "The Intel® TDX Quote Verification Library (QVL) verifies that the TD Quote was generated by an TD running with TDX protections and that the TCB level is up to date. However, the QVL does not verify the data contained in the TD Quote Body. The quote verifier is responsible to define what data needs to be checked to establish trust in a TD" (p.15). DESIGN-COMPUTE §5.3 does that body check itself.
- **TCB status.** Eleven results (p.24):
  - non-terminal: OK, SW_HARDENING_NEEDED, CONFIG_NEEDED, CONFIG_AND_SW_HARDENING_NEEDED, OUT_OF_DATE, OUT_OF_DATE_CONFIG_NEEDED, TD_RELAUNCH_ADVISED and TD_RELAUNCH_ADVISED_CONFIG_NEEDED;
  - terminal: INVALID_SIGNATURE, REVOKED and UNSPECIFIED.

  For strict compliance a caller should "only accept results when ... *p_quote_verification_result is SGX_QL_QV_RESULT_OK" (p.24). TD_RELAUNCH_ADVISED means the platform is current, but "the TD was launched prior to the application of new TDX TCB components using a TD Preserving update" (p.25).
- **Gap: DESIGN-COMPUTE §5.3 doesn't name TD_RELAUNCH_ADVISED.** It accepts `UpToDate` and, for named advisories, `SWHardeningNeeded`. It should state that a relaunch-advised TD is refused, or re-provisioned, so that a TD-preserving module update can't leave an old module's TD passing.
- **TCB recovery cadence.** Intel's TCB-R page, read through WebFetch on 2026-12-11, lists:
  - TCB-R 19 (2025-05-13);
  - TCB-R 20 (2025-08-12);
  - TCB-R 21 (2026-02-10);
  - TCB-R 22 (2026-08-11): "Collateral corresponding to TCB-R 22 is returned starting August 11, 2026".
- **The 12-month lag.** The page's `update=standard` collateral follows the early release "Unless otherwise specified ... approximately 12 months" later ([Intel, TCB Recovery Attestation](https://www.intel.com/content/www/us/en/developer/topic-technology/software-security-guidance/trusted-computing-base-recovery-attestation.html)). A verifier on standard collateral keeps calling a platform UpToDate for months after Intel shipped its fix. The side-channel agent fetched both live on 2026-12-11: standard collateral returned evaluation number 20 and `update=early` returned 22, so a host that skipped both 2026 recoveries still reads UpToDate on the default (side-channels-host-control-rollback.md §3.5). The design's minimum TCB evaluation data number (§5.4) is the right control; it should track `update=early`, 22 today.
- **Sealing.** TDX now has platform-bound sealing keys (TDG.MR.KEY.GET, TDX module spec, May 2026), but like SEV-SNP's derived keys they carry no counter, so neither gives stored state freshness (side-channels-host-control-rollback.md §3.2).
- **Physical attacks.** Intel's 2020 white paper: TDX "augments defense of the TD against limited forms of attacks that use physical access to the platform memory", but "Intel TDX does not defend against replay of memory through physical attacks" (Intel TDX white paper, 2020, p.1).

## 4. The roots of trust are three US companies, and one rests on P-256

- **Who the roots are.** AMD (ARK and ASK, KDS), Intel (the SGX root CA, PCS, the PCK certificates) and NVIDIA (the device CA, OCSP, RIMs, NRAS; see gpu-cc.md). A verifier that passes a report trusts that vendor's keys, its firmware and its revocation service. The design's TB4 says so: "Trusted: the vendors' roots" (DESIGN-COMPUTE §2.2).
- **Compulsion.** Asked by The Register whether its attestation infrastructure is a sovereignty risk under RISAA, the 2024 US law, Intel said it does "not consider its attestation infrastructure to be a limitation to sovereignty guarantees", calling the reliance "bounded". The Register reports that the RISAA question itself "went unanswered".
- **BSI.** Germany's BSI told the same reporter that confidential computing is "a defense-in-depth component", not covering availability, and that "CC alone cannot satisfy the requirements for digital sovereignty" (The Register, 2026-07-04, https://www.theregister.com/a/5266056).
- **P-256, Dec 2026.** The NSA advised on 1-2 Dec 2026 an "immediate transition to post-quantum cryptography". It asked owners to inventory "elliptic curves other than P-384 or P-521", which Filippo Valsorda reads as "256-bit elliptic curves (P-256 and Curve25519/X25519/Ed25519) are likely broken or significantly weaker than we thought" (https://words.filippo.io/nsa-advisory/, 2 Dec 2026). Valsorda quotes the joint statement: "Frontier SI companies have engaged with the U.S. government to responsibly disclose recent discoveries that impact the security of some cryptographic systems currently in use." A search result headlined "NSA urges immediate post-quantum shift after AI labs report cryptography breakthroughs" (CSO Online, https://www.csoonline.com/article/4256210/) says the same; I saw the headline only and didn't read the article.
- **What that means for TDX.** Intel's TDX evidence is P-256 from the QE up (above). AMD's reports are P-384 under an RSA root, and NVIDIA's evidence is P-384, which the design already records (DESIGN-COMPUTE §2.6, CO-53). If the reading is right, a TDX quote may be forgeable with no machine in hand, wherever the work "runs". I found no Intel statement on moving TDX attestation off P-256 before the search budget ran out on 2026-12-11; that is unknown. The owner's answer (CO-53) keeps Intel's verified label with a disclosure.

## 5. Arm CCA, briefly

- **The vendor's scope.** Arm told the Battering RAM authors in June 2025 that "physical attacks are beyond the security guarantees provided by their intellectual property, including CCA" (Battering RAM, p.3).
- **Hardware.** BadRAM (Dec 2024) could assess CCA "Only based on design documents as hardware is not yet available" (BadRAM, p.9, table note).
- **Status today.** A search on 2026-12-11 found a Fujitsu post on CCA in its MONAKA server CPU (Oct 2025), which I did not read. It found no rented-GPU or confidential-VM market on CCA. For "anywhere" in 2026, CCA adds nothing the policy can use yet; it's worth a look when such hosts appear.

## 6. What a pass is worth, against the claim

| The claim needs | Attestation gives | Gap filled by |
|---|---|---|
| The right code | The initial image's digest, plus RTMRs or a vTPM for later stages, if the image measures them | EPC-1's measured payload; reproducible images; the policy's profiles (DESIGN-COMPUTE §5.4, §11.3) |
| Current firmware | SVNs, and TDX's TCB status, if the verifier uses fresh, strict collateral | A TCB floor that tracks `update=early`; refusing TD_RELAUNCH_ADVISED (new); collateral age limits, as the design has (§5.7) |
| No physical attack | Nothing | Custody evidence (POE, VLEK, cloud TPM, Proof of Cloud) and the holder's accountability, never cryptography alone |
| The machine is where they say | Nothing | The same custody evidence; IP geolocation can be faked (law-and-location.md) |
| Your session ends there | Nothing, unless bound | Session binding (§5.5's `ur-enclave-session-v1`); TEE.fail and the relay papers show what happens without it |
| The vendor is sound and uncompelled | Nothing | Diversity: prefer AMD's P-384 chain while P-256 is in doubt; two vendors for the most sensitive work, where available |
| It keeps running | Nothing: "Protecting a TD against denial of service by the VMM is not a security objective of Intel TDX" (Intel TDX white paper, p.1); for SEV-SNP, "a malicious hypervisor can always choose never to run some or all of a guest VM" (AMD white paper, 2020, p.6) | Redundancy, make-before-break (DESIGN-COMPUTE §11.11) |

## Sources (read 2026-12-11)

- A. Asad, P. McClurg, P. Woodhead, *AMD SEV-SNP: A Confidential Computing Primer*, arXiv 2608.04039v1, 3 Aug 2026 (arXiv's non-exclusive license): https://arxiv.org/abs/2608.04039
- AMD, *SEV-SNP Attestation*, Linux Security Summit deck, Sept 2022: https://www.amd.com/content/dam/amd/en/documents/developer/lss-snp-attestation.pdf
- AMD, *SEV-SNP: Strengthening VM Isolation with Integrity Protection and More*, Jan 2020 (doc 70366); copy read at https://www.databricks.com/sites/default/files/2023-09/sev-snp-strengthening-vm-isolation-with-integrity-protection-and-more.pdf
- Intel, *TDX DCAP: Quote Library API* (PDF built 2026-12-02): https://download.01.org/intel-sgx/latest/dcap-latest/linux/docs/Intel_TDX_DCAP_Quoting_Library_API.pdf
- Intel, *Intel Trust Domain Extensions* white paper, 2020: https://www.intel.com/content/dam/develop/external/us/en/documents/tdx-whitepaper-final9-17.pdf
- Intel, Trusted Computing Base Recovery Attestation page (WebFetch): https://www.intel.com/content/www/us/en/developer/topic-technology/software-security-guidance/trusted-computing-base-recovery-attestation.html
- The Register, 2026-07-04: https://www.theregister.com/a/5266056
- F. Valsorda, "What to Make of the NSA Advisory", 2 Dec 2026: https://words.filippo.io/nsa-advisory/
- DESIGN-COMPUTE.md §2.2, §2.6, §5.3-§5.7, §11.3 (sidecar repo, read-only)
