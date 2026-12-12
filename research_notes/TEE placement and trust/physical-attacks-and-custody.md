# Physical attacks, the vendors' scope, and custody evidence

*Filed 2026-12-11 for DESIGN-SECOND-PASS.md entry 21 (CO-113), whose questions Q-TEE-1 to Q-TEE-16 merge placement-and-policy.md's Q-PLACE-1 to Q-PLACE-7 and policy.md's Q-TT-1 to Q-TT-9. Local copies of the sources were kept with the research, outside the repository; paper notes are in factury's research/papers.*

Research for the trust half of the owner's feedback of 2026-12-11: "using tee you can find the cheapest energy to run models any where in the world, it doesn't matter who or where it runs". This file covers what a machine's holder can do with physical access, whether each vendor counts that as in scope, and what evidence of custody exists. Side channels, host control, rollback and the vendors as roots of trust are in [side-channels-host-control-rollback.md](side-channels-host-control-rollback.md), and NVIDIA's GPUs are in [gpu-cc.md](gpu-cc.md); both were written by other researchers for this task.

The downloaded copies were kept with the research, outside the repository. Quotes from PDFs were checked against `pdftotext` output, with page numbers counted from the PDF's first page. Quotes from Intel's web pages come through WebFetch, which refuses long verbatim extracts, so they are short fragments the tool returned as exact; curl of intel.com is refused (HTTP 403, Akamai).

## 1. The short answer

**Who holds the machine matters, and attestation can't tell you who that is.**
- **Every published memory-bus attack of 2024-2026 works on current confidential-computing CPUs and costs a hobbyist budget.** Three reached server DDR5:
  - TEE.fail, at under $1,000;
  - DDRop, at $159 of parts;
  - BadRAM, at about $10, though AMD's alias check now stops it (section 2).
- **None of them shows in attestation.** Two of them forge attestation itself, TEE.fail for Intel and DDRop for TDX, and DDRop also forces any TD into debug mode.
- **Intel, AMD and Arm all place these attacks outside their products' threat models, and NVIDIA does the same for its GPUs.** NVIDIA's current wording: "Invasive package probing and fault injection are outside this GPU threat model". For the plain DDR4 and DDR5 interposers, AMD and Intel ship no fix.
- **Intel's own guidance for relying parties is to know the platforms they trust:** "Relying parties should understand the physical protection properties of the platforms they are trusting." Intel's answer to DDRop points to Platform Ownership Endorsements, which "enable remote parties to establish who is in physical possession of the hardware".
- **The researchers say the same.** TEE.fail's authors: "TEE developers should either limit deployment to highly reputable cloud providers with strong physical security practices, or they must accept the possibility of a breach" (TEE.fail, p.15).
- **The research community's answer is evidence of custody.** Intel's POE, AMD's VLEK, the Proof of Cloud registry and DCEA each bind a chip identity to a named owner or facility. None of them proves the owner won't attack its own machine.

So "it doesn't matter who" fails for any machine whose holder is anonymous or unaccountable. "It doesn't matter where" fails for any workload whose assurance depends on the facility's physical security, which today is every workload.

## 2. The attacks

| Attack | Public | Venue | Memory | Cost | What it breaks | Seen by attestation |
|---|---|---|---|---|---|---|
| BadRAM | 10 Dec 2024 (AMD-SB-3015, CVE-2024-21944) | IEEE S&P 2025 | DDR4 and DDR5, via the SPD chip | "approximately $10", "brief, one-time physical access" (p.2) | SEV-SNP: replays the launch digest, so "arbitrarily modified VM images" pass "without altering their attestation report" (p.2) | no. AMD's fix adds a boot-time alias check, reported in the report's PLATFORM_INFO (AMD-SB-3015) |
| Battering RAM | 30 Sep 2025 (AMD-SB-3024; Intel's statement) | IEEE S&P 2026 | DDR4 | "less than $50" (p.6) | Scalable SGX: arbitrary plaintext read and write, and the provisioning key extracted. SEV-SNP: "re-enable a full attestation breach on up-to-date AMD SEV-SNP platforms, bypassing recent firmware defenses against static aliases" (p.1) | no. It acts after boot, so the boot-time alias check passes (p.1) |
| WireTap | autumn 2025: the PDF is dated 18 Sep 2025, and Intel's guidance covers it with Battering RAM. The exact public date is unverified: the search budget ran out. | ACM CCS 2025 | DDR4, passive | "under $1000" (p.2) | Scalable SGX attestation keys, from machines "in fully trusted status" (p.2) | no |
| TEE.fail | 28 Oct 2025 (Intel 2025-10-28-001; AMD-SB-3040) | IEEE S&P 2026 | DDR5, passive | "under $1000" (p.1) | TDX and SGX: extracts the Provisioning Certification Key "from a Xeon server in a fully trusted status" (p.3), then signs "arbitrary SGX or TDX reports without any TEE protections" (p.2). SEV-SNP on Zen 5, with ciphertext hiding on: ECDSA signing keys taken from a guest (p.3). NVIDIA CC: borrowed GPU attestations (p.2, pp.11-12; see gpu-cc.md) | no |
| DDRop | 14 Sep 2026 (Intel 2026-09-14-001; AMD-SB-3048) | ACM CCS 2026 | DDR5, active | BOM "totaling $159" (p.6); "<200$" (abstract) | TDX, Scalable SGX and SEV-SNP integrity: "copy arbitrary victim pages, and inject malicious secure page-table entries"; on TDX, "forcing any TD into debug mode and forging attestation reports" (p.1) | no |

Sources: [BadRAM](https://badram.eu/badram.pdf); [Battering RAM](https://batteringram.eu/batteringram.pdf); [WireTap](https://wiretap.fail/files/wiretap.pdf); [TEE.fail](https://tee.fail/files/paper.pdf); [DDRop](https://ddropattack.eu/ddrop.pdf). Each has a paper note in factury's research/papers; the Proof of Cloud paper's note is `rezabek-proof-of-cloud-2025.md`, shared with the energy research.

**Why they work.** Server TEEs gave up memory freshness to scale.
- **DDRop:** "modern TEEs omit cryptographic freshness guarantees, leaving them vulnerable to replay attacks by adversaries with physical memory access" (p.1).
- **TEE.fail:** the move to confidential VMs removed "integrity guarantees and protections against replay attacks" (p.1).
- **Intel's own TDX white paper** says so at the outset: "Intel TDX does not defend against replay of memory through physical attacks" (Intel, *Intel Trust Domain Extensions*, white paper, 2020, p.1).
- **TDX's optional cryptographic-integrity mode** stores a 28-bit MAC per cache line, but DDRop's replayed writes carry valid ciphertext "under the correct memory encryption key", so "it should have a valid MAC, leaving it undetected by the integrity check". The authors tested only logical integrity (DDRop, p.9).

**DDR4 against DDR5.**
- Battering RAM's active aliasing primitive is DDR4-only. Its reviewers note it "only works on Zen3 processors (> 4 years old), and not on Zen4 or Zen5 (DDR5)", and on Intel "does not work for 4th generation and above, which includes all CPUs with TDX support" (Battering RAM, p.17, reviewers' summary).
- DDRop closes that gap for DDR5 at $159.
- Choosing DDR5 hosts therefore raises the bar slightly. It doesn't close the hole.

**Who the authors expect to attack.**
- Battering RAM, p.2: "adversaries may include untrusted cloud operators, rogue personnel, supply-chain providers, or even local law enforcement with temporary access to server hardware".
- WireTap, p.1: "many current real world SGX deployments are actually done in potentially adversarial environments, where node operators have a financial incentive to subvert computations performed inside SGX enclaves".
- BadRAM, p.2: "certain DRAM vendors incidentally leave SPD unlocked, potentially enabling software-only attacks without any need for physical access".

**One extraction serves many machines.**
- With TEE.fail's extracted PCK, the authors "sign our own attestation keys which do not originate from an Intel-signed QE", and so sign reports "without any TEE protections" (p.2).
- Its site, on dstack: "a malicious server provider can execute a user's workload in a non-confidential VM but forge all attestation information such that the user nonetheless believes that their workload has been run in a real TDX CVM" (https://tee.fail/, read 2026-12-11).
- So a holder who breaks one machine can then serve work from machines with no TEE at all, which is the cheapest way to "run anywhere".
- The only fix is to revoke that platform's PCK, and that needs someone to notice first.

**In the wild.**
- I found no public report of any of these attacks used against a production deployment as of 2026-12-11. The deployments the papers attacked were testnets or non-production instances, by the authors' account.
- The deployments changed course anyway:
  - Secret Network: "Since the publication of WireTap, Secret has limited trusted operators to joining the network" (https://tee.fail/, Secret Network Q&A).
  - BuilderNet "is currently permissioned and considering approaches to mitigate malicious operator risk" (same page).
- Permissionless TEE networks answered these papers by restricting who may run a node.

## 3. Is a physical attack in scope? The vendors' own words

| Vendor | Statement | Source and date |
|---|---|---|
| AMD (SEV-SNP) | "on-line DRAM integrity attacks, such as attacking the DDR bus while the VM is actively running, are out of scope. These attacks are very complex and require a significant level of local access and resources to perform." | *AMD SEV-SNP: Strengthening VM Isolation with Integrity Protection and More*, white paper, Jan 2020, p.6 ([official listing, doc 70366](https://docs.amd.com/v/u/en-US/SEV-SNP-strengthening-vm-isolation-with-integrity-protection-and-more); the copy read is the [one Databricks hosts](https://www.databricks.com/sites/default/files/2023-09/sev-snp-strengthening-vm-isolation-with-integrity-protection-and-more.pdf), its PDF metadata naming AMD's author, David Kaplan) |
| AMD, on Battering RAM | "AMD does not plan to release any mitigations in response to this report because the reported exploit is outside the scope of the published threat model for SEV-SNP, as detailed in Table 1 of the AMD SEV-SNP technical paper." | [AMD-SB-3024](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-3024.html), initial publication 2025-09-30 |
| AMD, on TEE.fail | "AMD does not plan to provide mitigations since physical vector attacks are out of scope for AMD SEV-SNP." | [AMD-SB-3040](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-3040.html), 2025-10-28 |
| AMD, on DDRop | "the described technique relies on a physical attack against the memory bus, which falls outside the scope of the published threat model for SEV-SNP. AMD does not plan to assign a CVE or release mitigations in response to this report." | [AMD-SB-3048](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-3048.html), 2026-09-14 |
| AMD, on BadRAM (the exception) | Mitigated by firmware: "AMD recommends utilizing memory modules that lock SPD, as well as following physical security best practices"; the fix is reported in "ATTESTATION_REPORT Structure PLATFORM_INFO field in Byte offset 0h bit 5" | [AMD-SB-3015](https://www.amd.com/en/resources/product-security/bulletin/amd-sb-3015.html) (CVE-2024-21944) |
| Intel (TDX) | "Intel TDX does not defend against replay of memory through physical attacks." And: "More sophisticated attacks involving replay of memory contents using physical access are not detected and/ or protected against by the current generation of memory protections for Intel TDX." | [Intel TDX white paper](https://www.intel.com/content/dam/develop/external/us/en/documents/tdx-whitepaper-final9-17.pdf), 2020, pp.1 and 4 |
| Intel, to the Battering RAM team | "physical attacks are currently considered out of scope for Intel Scalable SGX and Intel TDX" (the authors' account of Intel's reply) | Battering RAM, p.3 |
| Intel, on TEE.fail | "does not change Intel's previous out of scope statement for these types of physical attacks." | [Intel security announcement 2025-10-28-001](https://www.intel.com/content/www/us/en/security-center/announcement/intel-security-announcement-2025-10-28-001.html), via WebFetch |
| Intel, on DDRop | The attacks "fall outside Intel's standard threat model for confidential computing deployments"; Intel is "evaluating additional architectural hardening options and detection mechanisms"; it advises customers to "Restrict and monitor physical access to servers"; and it points to "Platform Owner Endorsements", which "enable remote parties to establish who is in physical possession of the hardware". | Intel announcement 2026-09-14-001, rev. 1.0, 2026-09-14 (the link on ddropattack.eu reads [2026-08-11-001](https://intel.com/content/www/us/en/security-center/announcement/intel-security-announcement-2026-08-11-001.html)), via WebFetch |
| Intel, general guidance | Memory encryption gives "limited confidentiality protection" and "no integrity or anti-replay protection against attackers with physical capabilities"; "Relying parties should understand the physical protection properties of the platforms they are trusting."; "Platform owners can demonstrate which platforms they control (and thereby their physical protection)," "by identifying which platform certificates they hold during attestation." | [More Information on Encrypted Memory Frameworks for Intel Confidential Computing](https://www.intel.com/content/www/us/en/developer/articles/news/more-information-encrypted-memory-frameworks.html), ID 865767, v1.0, updated 2025-10-27, via WebFetch. The page speaks of SGX and TME-MK and doesn't name TDX. |
| Arm (CCA) | "physical attacks are beyond the security guarantees provided by their intellectual property, including CCA" (the authors' account of Arm's reply, June 2025) | Battering RAM, p.3 |
| NVIDIA (GPU CC) | "Sophisticated Physical attacks" and "Denial of Service attacks" are listed under "Out-of-Scope Threat Vectors". The current docs: "Invasive package probing and fault injection are outside this GPU threat model. CPU side-channel coverage follows the CPU vendor's model. Interconnect protection must be assessed for the selected GPU mode." | NVIDIA Hopper Confidential Computing white paper v1.0, July 2023, p.15 (Figure 6); NVIDIA *Confidential VMs, Trust and Threat Model*, docs.nvidia.com, modified 2026-10-13. Both are from [gpu-cc.md](gpu-cc.md) section 3, checked by the GPU researcher. |

**Where the line is moving.**
- **AMD:** the SEV-SNP primer notes that "AMD has begun narrowing the category". Firmware now runs a boot-time DRAM alias check "whose completion is reported in attestation", answering BadRAM (Asad, McClurg and Woodhead, *AMD SEV-SNP: A Confidential Computing Primer*, arXiv 2608.04039, Aug 2026, p.4).
- **Intel:** DDRop cites "Intel's recent plans to explore improved memory-encryption designs for its next-generation cloud computing platforms", referencing Simon Johnson's 2026 OC3 keynote, "Memory Interposer Attacks: Out of scope, but not out of mind" (DDRop, p.14).
- **No shipping product:** none sold in 2026 defends against a $159-$1,000 interposer. I found no date for a part that would.

## 4. What attestation can and can't say about who and where

**What attestation can say.**
- **The quote names a chip, not a place or an owner.**
  - TEE.fail's site: "The attestation report is signed by a cryptographic signature chain that starts at a per-CPU attestation key and ends at Intel's public root of trust" (https://tee.fail/).
  - The Proof of Cloud paper: "existing CVM attestation mechanisms only certify what code is running, not where it is running" (Rezabek et al., arXiv 2510.12469v2, 3 Mar 2026, p.1).
  - The same paper again: it "carries no evidence of where the processor is installed. A determined operator who does have physical custody can therefore migrate or, by default, operate an otherwise certified workload onto hardware in an uncontrolled environment, leaving the verifier with no cryptographic way to detect this change" (p.1).
- **The vendors' models quietly trust the physical host.**
  - The SEV-SNP primer: "The model also trusts the party that physically hosts the running hardware to refrain from invasive physical attacks against the silicon", and in clouds "the model trusts that company in its physical-host role while explicitly distrusting it in its hypervisor-operator role" (arXiv 2608.04039, p.4).
  - Rezabek and Passerat-Palmbach: "The shift towards CVMs essentially morphed TEEs into a cloud-only technology, thus conveniently ruling out attackers with physical access from the threat model, at the cost of trusting the cloud provider" (*Mind the Gap*, SysTEX 2026, p.1).

**What can be shown about custody today.**

| Mechanism | What it binds | Who vouches | What it doesn't prove | Status |
|---|---|---|---|---|
| **Intel Platform Ownership Endorsement (POE)** | a TDX or SGX platform's Platform Instance Identity (PIID) to a named owner | the owner itself, a CSP or a fleet manager: "POEs are signed by platform owners, CSPs, or fleet managers -- not by Intel" | It is "only as trustworthy as the COSE_Sign1 signer" and defines "no in-band revocation mechanism for individual POEs". Intel's page: "No platform can be absolutely secure from physical attacks". The owner is someone "trusted to provide physical protection to the platform". | [IETF draft-bzb-rats-intel-poe-endorsements-02](https://www.ietf.org/archive/id/draft-bzb-rats-intel-poe-endorsements-02.html), 28 Sep 2026, Informational, work in progress; [Intel POE page](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/technical-documentation/platform-ownership-endorsements.html), doc 871281, updated 2026-10-23 (WebFetch): tools "available now as open source", and Intel plans POE checks in its attestation service later |
| **AMD VLEK** | the report's signing key to an enrolled cloud provider | AMD, which "maintains VLEK seeds for enrolled cloud providers" | It shows which provider's fleet, not which building, and the chip can't be identified: VLEK certificates "do not contain CHIP_ID" | shipping; AWS signs SEV-SNP reports with a VLEK on shared tenancy (DESIGN-COMPUTE §11.3, from AWS's documentation); primer p.41 |
| **Cloud vTPM and TPM evidence** (Google's vTPM, Azure's TPM) | the boot chain to the cloud's own CA | the cloud | It is only as strong as the binding: TEE.fail forged BuilderNet's Azure TPM data "because the Azure TPM attestation as implemented in BuilderNet fully relies on TDX attestation" (https://tee.fail/) | shipping, cloud-specific |
| **DCEA (Proof of Cloud, Flashbots)** | the CVM's evidence to the platform TPM, so that "CVM execution, vTPM quotes, and platform provenance all originate from the same physical chassis" | the TEE vendor and the infrastructure provider, two roots | It trusts the provider for physical integrity; the authors' own boundary: "CPU vendors (e.g., Intel, AMD) issue authentic microcode and root keys; the TPM is genuine" (p.6) | prototype on Google Cloud bare-metal TDX with Intel TXT (abstract) |
| **Proof of Cloud Alliance registry** | chip IDs (Intel PPID, AMD chip ID) to a verified facility | a crypto-industry alliance (Secret, Phala, Automata, Primus, Nillion, zkP2P, Oasis, Flashbots, zkVerify, iExec, Aleph Cloud), with entries by quorum | "The alliance does not guarantee protection against all physical attacks, certify full operational security, or coordinate pricing/capacity". Level 1 is "Human-Assisted", e.g. through "a cloud control plane (e.g., OVH serial console)". | live registry, https://proofofcloud.org/ (read 2026-12-11) |

**What none of them do.**
- **No custody evidence stops the custodian.** It turns "anyone, anywhere" into "a named party in a known facility" and makes that party accountable. Rezabek and Passerat-Palmbach: "As long as TEEs cannot defend against physical adversaries, a verifiable signal that a specific machine is owned and operated by a known data center provider will be part of the threat model" (*Mind the Gap*, p.2).
- **Permissionless settings defeat the per-cloud mechanisms.** Rezabek and Passerat-Palmbach: "They break down entirely in settings where the three roles are filled by independent, mutually untrusted, and potentially pseudonymous parties, as is common in permissionless systems" (p.2). That describes Bittensor's miners.

## 5. Relay and diversion: "anywhere in the world" is the attack

- **The attack.** Research reported by The Register on 4 Jul 2026 says attested TLS can be diverted. "A connection intended for one server can be silently redirected to a different, compromised machine running identical software, anywhere in the world, without the client ever knowing ... The attacker simply exploits the fact that the protocol checks the software's integrity, not its location."
- **The papers.** *Identity Crisis in Confidential Computing* (AsiaCCS 2026) and *Intra-handshake.fail* (ESORICS 2026; CVE-2026-33697, CVSS 7.5), both reported in The Register, ["Confidential computing attestation flaw ..."](https://www.theregister.com/a/5266056), 2026-07-04. I read the article, not the papers.
- **The design's answer.** Keys bound in report data, plus evidence bound to each enclave session (DESIGN-COMPUTE §5.5), answer this for enclaves. Chutes offers no session binding, and the design states that residual.

## 6. What this means for the claim

1. **The attacks.** A TEE keeps the software stack, the hypervisor and the provider's staff out. It doesn't keep out whoever holds the machine and wants in: $159-$1,000 and minutes of access, by the papers' own accounts. The vendors say so and ship no fix.
2. **Anonymous holders.** For a holder who is anonymous and paid per job, as on Bittensor, nothing in the evidence distinguishes an honest machine from a broken one, or a real TEE from a forged quote served from a machine with none. The only signals are revocation after the fact, and statistics: one chip identity seen behind more instances than it could host, which the design's staging client watches for (DESIGN-COMPUTE §5.12).
3. **Where custody comes from.** The available evidence of custody is a named owner's signature (POE), a cloud's key (VLEK, vTPM), or an alliance's visit (Proof of Cloud). Each restores "who" as a named, accountable party, and through it "where".
4. **The cheapest energy.** The places with the cheapest power are not, in general, the places with this evidence. Placement and prices are the other agent's subject (placement-and-policy.md and its three companions). Where these overlap with sanctions and export controls is in [law-and-location.md](law-and-location.md).

## Sources (read 2026-12-11 unless noted)

- BadRAM: J. De Meulemeester, L. Wilke, D. Oswald, T. Eisenbarth, I. Verbauwhede, J. Van Bulck, IEEE S&P 2025, https://badram.eu/badram.pdf; https://badram.eu/
- Battering RAM: J. De Meulemeester, D. Oswald, I. Verbauwhede, J. Van Bulck, IEEE S&P 2026, https://batteringram.eu/batteringram.pdf; https://batteringram.eu/
- WireTap: A. Seto, O. K. Duran, S. Amer, J. Chuang, S. van Schaik, D. Genkin, C. Garman, ACM CCS 2025, https://wiretap.fail/files/wiretap.pdf; https://wiretap.fail/
- TEE.fail: J. Chuang, A. Seto, N. Berrios, S. van Schaik, C. Garman, D. Genkin, IEEE S&P 2026, https://tee.fail/files/paper.pdf; https://tee.fail/
- DDRop: J. De Meulemeester, S. Gloor, P. Jattke, D. Moghimi, D. Oswald, M. Thompson, K. Razavi, I. Verbauwhede, J. Van Bulck, ACM CCS 2026, https://ddropattack.eu/ddrop.pdf; https://ddropattack.eu/
- AMD-SB-3015, AMD-SB-3024, AMD-SB-3040 and AMD-SB-3048, at https://www.amd.com/en/resources/product-security/bulletin/amd-sb-30NN.html
- AMD SEV-SNP white paper, January 2020 (AMD doc 70366)
- Intel TDX white paper, 2020: https://www.intel.com/content/dam/develop/external/us/en/documents/tdx-whitepaper-final9-17.pdf
- Intel announcements 2025-10-28-001 and 2026-09-14-001, and Intel's "More Information on Encrypted Memory Frameworks" page (WebFetch)
- Intel POE: https://www.ietf.org/archive/id/draft-bzb-rats-intel-poe-endorsements-02.txt; Intel's POE page (WebFetch)
- F. Rezabek et al., Proof of Cloud, arXiv 2510.12469v2 (CC BY-SA 4.0)
- F. Rezabek, J. Passerat-Palmbach, *Mind the Gap: Where TEE Attestations Fall Short and Why We Need Proof of Cloud*, SysTEX 2026, https://www.net.in.tum.de/fileadmin/bibtex/publications/papers/Rezabek-SysTEX-2026.pdf
- A. Asad, P. McClurg, P. Woodhead, *AMD SEV-SNP: A Confidential Computing Primer*, arXiv 2608.04039, 3 Aug 2026
- Proof of Cloud Alliance: https://proofofcloud.org/
- The Register, 2026-07-04: https://www.theregister.com/a/5266056
