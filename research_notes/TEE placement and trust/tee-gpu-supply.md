# Attested GPU TEE capacity: who has it, where, at what price (as of 2026-12-11)

*Filed 2026-12-11 for DESIGN-SECOND-PASS.md entry 21 (CO-113), whose questions Q-TEE-1 to Q-TEE-16 merge placement-and-policy.md's Q-PLACE-1 to Q-PLACE-7 and policy.md's Q-TT-1 to Q-TT-9. Local copies of the sources were kept with the research, outside the repository; paper notes are in factury's research/papers.*

Part of: "with TEEs, can LLM inference run wherever energy is cheapest, regardless of who or where?" This file covers only the supply of attested GPU TEE capacity. Every page below was accessed 2026-12-11 unless noted. "Derived" marks numbers computed here.

## Summary

1. GPU TEEs today are an NVIDIA-only market. Hopper (H100, H200, H20, H800) and Blackwell (B200, B300, RTX PRO 6000 Server Edition) support CC mode. A100, L40S and other pre-Hopper parts do not. GH200 has no CPU TEE. Grace Blackwell NVL72 and Vera Rubin get "Confidential Bare Metal", which keeps the infrastructure owner out but trusts the tenant's own admins. Vera Rubin also claims a rack-scale TEE, shipping from fall 2026. No AMD Instinct, Intel Gaudi, Google TPU or AWS Trainium/Inferentia part offers a customer-verifiable GPU TEE (no evidence found).
2. Multi-GPU CC works on 8-GPU HGX boards: Hopper "Protected PCIe", where NVLink traffic is not encrypted, and Blackwell multi-GPU passthrough, where NVLink is encrypted. TEE-I/O (TDISP/IDE, TDX Connect, SEV-TIO) is not in production anywhere I found. Azure only showcases TDX Connect, and NVIDIA's own 2026 benchmarks still use encrypted bounce buffers.
3. NVIDIA measures CC overhead at about 1–8% on B200/B300 inference (DGX B200: 1.8–3.9% throughput loss; HGX B300: 1.0–7.5% throughput, up to 8.1% TPOT; Sept/July 2026, vendor benchmarks). Its "nearly identical throughput" line on the Blackwell page is marketing.
4. Hyperscaler self-serve TEE GPUs are single-GPU only. Azure sells one confidential SKU (1× H100 NVL; price listings in East US 2, Central US, South Central US and West Europe) at no premium over the non-confidential twin. GCP sells 1× H100 (A3, TDX, three zones, spot and flex-start only) and 1× RTX PRO 6000 (G4, preview, all G4 regions; about +10–13% with NVIDIA's $0.08/GPU-h CC licence fee). GCP's 8× B200 confidential A4 is for "select customers". Alibaba sells 1-GPU and 8-GPU gn8v-tee (TDX, a 96 GB card) through sales.
5. Neocloud TEE rentals with list prices: Phala (H100 $3.08, H200 $5.50, B300 $9.00 per GPU-h; US and India only; "no GPU machines in Europe"), Tinfoil (H200 $5.90, B200 $8.12, B300 $9.23 per GPU-h, monthly commitment), Super Protocol (H100 $2.49 to B300 $7.39) and Chutes private TEE chutes (RTX PRO 6000 $2.25/h, search snippet). CoreWeave, Lambda, Nebius, Nscale, IREN, Firmus, Vultr, GMI and IBM are named by NVIDIA as "adopting" or "supporting" CC, but none publishes a CC product with a price. CoreWeave's is "coming" with Rubin NVL8 in Q4 2026.
6. Services where the customer can verify attestation and no intermediary reads prompts, if the customer uses the verifying client: Tinfoil, Privatemode, Confident Security (OpenPCC), NEAR AI Cloud (TEE models only: 11 of 62), Phala/RedPill (with the ACI verifier or Private AI Proxy), Chutes (opt-in E2EE, and the client must check the evidence itself), Venice in "E2EE" mode only, and Cohere's Azure beta. Default SDKs often skip verification. Routers (RedPill, Venice "TEE" mode, NEAR's non-TEE models, Chutes' non-TEE models) can read prompts.
7. TEE per-token prices overlap with non-TEE prices. On the same model the premium runs from 0% (NEAR and Phala DeepSeek V4.1 Flash = Chutes non-TEE $0.30/$1.20) to about 50% (Tinfoil and NEAR GLM-5.3 output $5.75 vs Chutes non-TEE $3.85).
8. Capacity is small and lumpy. Chutes (all-TEE since 2026) shows 364 GPUs serving or starting work on 2026-12-11: H200 168, RTX PRO 6000 156, B300 24, B200 16 (derived from its /nodes/ API). Cocoon had about 4–16 workers and about 250 TON/day of revenue in Feb 2026. Super Protocol claims 250,000 confidential GPU-hours in total. No market-wide count exists.
9. Supply is tight. Chutes reported a "global shortage" (Feb 2026) and cut its inventory by about two-thirds (May 2026). Targon VMs "may be out of stock". GCP confidential A3 has no on-demand option and no reservations.
10. Energy-first hosts: no CC product is published by Crusoe, Nscale, IREN, Firmus, Hut 8, TeraWulf, Core Scientific, atNorth, Verne, QScale, Core42 or any Johor operator. IREN, Nscale and Firmus appear on NVIDIA's "adopting/supporting CC" lists. Bare metal is the opening: Privatemode runs CC on Scaleway and Lyceum (EU) bare metal, and Spheron enables CC at BIOS level with partners on reserved terms. Any TDX/SNP host with a Hopper or Blackwell GPU can join Chutes, Cocoon or Phala as a miner.
11. TEE does not make the served code safe. NEAR AI's Nov 8 2026 incident ran attacker code inside a confidential VM through SGLang ("a software-mediated leak rather than a breach of hardware isolation").

## Method and limits

- Sources: vendor docs, pricing pages, release notes, official blogs, public APIs (Chutes /nodes/ and /v1/models, Phala/RedPill /v1/models) and, where noted, press or third-party price trackers. Raw downloads and the small parsers that read the public APIs were kept with the research, outside the repository.
- The shared web-search budget ran out partway through. Later checks were direct fetches of known vendor URLs: Cocoon proxy, Lium, Targon, Nillion, Atoma, Secret, Marlin, io.net and the energy hosts. Tencent, Baidu, Together, Fluidstack, Vultr, OVHcloud, Hut 8, Core Scientific and the Johor operators got no dedicated check, so "no evidence found" for them is weak.
- "Customer-verifiable" means the buyer (not only the operator) can fetch fresh evidence (TDX/SNP quote plus NVIDIA GPU report) and check it against published measurements.

---

## Table 1: Accelerators and confidential-computing support

| Accelerator | CC/TEE status today | Modes | Host CPU TEE needed | Customer-verifiable attestation | Main source (date) |
|---|---|---|---|---|---|
| H100 PCIe / H100 NVL, H800 PCIe/NVL, H200 NVL | Supported | Single-GPU passthrough (SPT) per CVM | Intel TDX or AMD SEV-SNP | Yes: GPU report via NVIDIA NRAS or a local RIM check, verified alongside the CPU quote | NVIDIA R595 TRD1 notes (undated; CUDA 13.2) |
| HGX H100 / H200 8-GPU (SXM), HGX H800, HGX H20A 96 GB / H20 141 GB | Supported | SPT; **Protected PCIe (PPCIe)**: all 8 GPUs and 4 NVSwitches in one CVM, **NVLink not encrypted** | TDX or SEV-SNP | Yes (GPUs and NVSwitch) | R595/R590 notes; PPCIe GA blog 2025-04-23 |
| GH200 | Not supported (not on any NVIDIA list); Grace lacks Arm CCA per forum replies | none | n/a | No | NVIDIA forum (unofficial) |
| HGX B200 (incl. B200-850), HGX B300 8-GPU | Supported | SPT; **multi-GPU passthrough (MPT CC)**, up to 8 GPUs, encrypted NVLink; bounce buffer for host↔GPU; no NVLS multicast | TDX or SEV-SNP | Yes | R595 notes; NVIDIA blog 2026-09-22 |
| RTX PRO 6000 Blackwell Server Edition | Supported since R580 | SPT only in NVIDIA's notes (Chutes claims multi-GPU without NVLink: unverified) | TDX or SEV-SNP (GCP uses "AMD SEV", see note A9) | Yes | R580/R595 notes; GCP docs |
| RTX PRO 4500 Blackwell, GB10 / DGX Spark | Not working / not supported (forum reports) | none | n/a | No | NVIDIA forum |
| GB200 NVL72 / Grace Blackwell rack-scale, GB300 NVL72 | **Confidential Bare Metal (CBM) v1.0.0**: tenant-built host, infrastructure owner outside the boundary, DRTM launch; no CVM TEE on Grace | CBM | Grace (no CCA) → CBM, not CVM | Tenant's verifier only; end users must trust the tenant | NVIDIA CBM docs; NVIDIA blog 2026-10-21 |
| Vera Rubin NVL72, HGX/DGX Rubin NVL8 | "Full-stack ... rack scale" CC announced; shipping "starting this fall" (2026); Azure VR72 multi-GPU CC "in preview" | CBM; CVM on x86 NVL8 | Vera CPU CC (NVL72), x86 TEE (NVL8) | Claimed | NVIDIA press 2026-05-31; Azure products page 2026-12-09 |
| A100, L40S, older | Not supported (NVIDIA CC lists "Hopper or Blackwell GPUs" only) | none | n/a | No | NVIDIA CVM supported platforms v1.0.0 |
| AMD Instinct MI300X / MI325X | No GPU TEE found | none | n/a | No evidence found | (search, no hits) |
| AMD Instinct MI350 / MI355X | DICE identity and attestation of the GPU, Infinity Fabric link security; no confidential GPU TEE or SEV-TIO binding documented | none | n/a | Device identity only (marketing) | AMD MI355X brochure (snippet) |
| AMD Instinct MI400 (MI450X / MI455X, Helios) | "Encrypted GPU-to-GPU links", memory encryption, "expanded device-level attestation" (marketing); no SEV-TIO binding documented | unclear | (SEV-TIO preview spec under NDA) | Unverified | AMD newsroom 2026-07-23; Helios brief (snippet) |
| Intel Gaudi 3 | No CC/TEE mention | none | n/a | No evidence found | Intel Gaudi page |
| Google TPU | No customer-rentable TEE. Google's own Private AI Compute uses TPUs plus "Titanium Intelligence Enclaves" | internal | n/a | Device-side only (Google products) | Google blog 2025-11-11 |
| AWS Trainium / Inferentia | NitroTPM instance attestation (boot measurements, KMS gating) covers "instances with AI chips and GPUs"; no memory-encryption TEE claim on that page | instance attestation | Nitro (no SEV/TDX) | Yes for boot measurements; protection from AWS rests on AWS's Nitro design claim | AWS What's New 2025-09-23 |
| Host CPUs | Intel TDX: NVIDIA names Emerald Rapids (5th gen) and Granite Rapids (Xeon 6); clouds also run 4th-gen Sapphire Rapids (GCP A3, Alibaba gn8v-tee). AMD SEV-SNP: Milan, Genoa, Turin (Hopper table lists Milan and Genoa only) | | | | NVIDIA supported platforms; GCP; Alibaba |
| TEE-I/O (TDISP/IDE) | NVIDIA: Blackwell "first TEE-I/O capable GPU". Intel TDX Connect: Azure "tech showcase" (Ignite 2026). AMD SEV-TIO: technical preview spec (Rev 0.91, July 2025, NDA). No production deployment found; 2026 NVIDIA benchmarks still use bounce buffers | | | | NVIDIA Blackwell page; Azure; AMD |

## Table 2: Sellers of attested GPU TEE capacity

Column key: **Verify** = can the customer fetch and check evidence themselves. **E2E** = is traffic encrypted end to end to the attested TEE, or does a gateway or proxy read prompts. **Operator inside** = whether the seller's own unmeasured code is inside the boundary.

### 2a. Clouds and neoclouds

| Seller / product | GPU | Regions | Price (date) | Verify | E2E / who reads prompts | Operator inside |
|---|---|---|---|---|---|---|
| **Azure NCCads_H100_v5** (GA Sept 2024) | 1× H100 NVL 94 GB per VM, AMD Genoa SEV-SNP; no multi-GPU SKU | Price listed: East US 2, Central US, South Central US, West Europe (GA blog: East US 2, West Europe) | $6.98/h East US 2, $7.89 Central/South Central US, $8.90 West Europe (azurespeed, undated); non-CC NC40ads_H100_v5: $6.98 / $8.585 / $8.38 / $9.08, so no CC premium | Yes (customer's CVM; Azure Attestation or NRAS) | Customer terminates TLS in own CVM, so E2E is up to the customer | Azure guest firmware/paravisor in TCB (general knowledge, not re-verified) |
| Azure VR72 multi-GPU CC | Vera Rubin NVL72 | n/a | n/a | Preview (Ignite 2026) | n/a | n/a |
| Azure confidential inferencing (Azure OpenAI Whisper) | H100 CVMs | n/a | n/a | Private preview | OHTTP; prompts decrypted in confidential GPU VM gateways | Microsoft gateway code (attested) |
| **Cohere confidential inference (on Azure)** | H100; B200 "in progress" | Azure (unspecified) | not published | Yes, client-side policy check before sending (claim) | OHTTP; "only the gateway inside the attested environment holds the decryption key"; API key and model id visible | Cohere's stack, open-sourcing planned, not yet |
| **GCP Confidential A3** (a3-highgpu-1g) | 1× H100, Intel TDX (Sapphire Rapids) | europe-west4-c, us-central1-a, us-east5-a | CC surcharge: spot +$0.439/h, flex-start +$0.512/h; **no on-demand**, no reservations; base 1g approx. $11/h on-demand, $2.55 spot (third-party) | Yes | Customer-controlled | Google vTPM AK in chain (per OpenPCC whitepaper) |
| **GCP Confidential G4** (preview) | 1× RTX PRO 6000 (g4-standard-48), AMD EPYC Turin, listed as "AMD SEV" | Every region with standard G4 | Base $4.49993/h + CC $0.45 + NVIDIA licence $0.08 = **$5.03/h (+11.8%, derived)**; spot $1.91 (+9.8%, derived) | Yes | Customer-controlled | As above |
| GCP Confidential A4 (8× B200, TDX); A4X Max Confidential Bare Metal (GB300 NVL72) | B200; GB300 | not named | not published | "select customers" (A4); "introducing" (A4X Max) | Customer-controlled | CBM: tenant runs host |
| GCP Confidential Space with H100 | H100 | n/a | n/a | GA (June 2026) | Customer workload | Google Confidential Space image |
| **Alibaba Cloud gn8v-tee / gn8v-tee-8x** | 96 GB HBM3, 4 TB/s card (model unnamed; matches H20, an inference); 1 or 8 GPUs (8-GPU = PPCIe); Intel TDX, 4th-gen Xeon | China (Beijing) Zone L named; "select regions, including those outside the Chinese mainland" | not published ("contact your Alibaba Cloud sales representative") | Local `nvattest` documented; no remote service described | Customer-controlled | Only Alibaba Cloud Linux 3 images |
| Oracle OCI | CPU CVMs (SEV-SNP E5/E6); Cohere Model Vault on Blackwell CC (up to 8 GPUs) described as planned | n/a | n/a | n/a | n/a | n/a |
| IBM Cloud | Named "adopting" by NVIDIA (May 2026) | n/a | n/a | no product found | n/a | n/a |
| AWS | No NVIDIA CC; NitroTPM attestation only | n/a | n/a | boot-state only | n/a | n/a |
| Tencent / Baidu | not found (not searched in depth) | | | | | |
| **CoreWeave** | HGX Rubin NVL8 "coming ... in Q4 2026", "select bare metal" first | n/a | none | promised | n/a | n/a |
| **Lambda** | "announced support for Confidential Bare Metal" (Oct 2026), plus confidential VMs/containers | not stated | none | status not stated | n/a | n/a |
| Nebius, Nscale, IREN, Firmus, GMI Cloud, Vultr | Named by NVIDIA as supporting/adopting CC | none found | none | no product page found | n/a | n/a |
| Scaleway, Lyceum (EU bare metal) | Host Privatemode's CC servers; no CC product of their own | France / Finland (Lyceum DCs: Paris, Finland) | n/a | via tenant | via tenant | n/a |
| Spheron | CC on H100, H200, B200, **reserved commitments only** via a partner DC that sets BIOS/VBIOS | "partner data center network globally" (unnamed) | quoted per deal | unstated | customer-controlled | n/a |
| Together, Fluidstack, OVHcloud, Crusoe | No CC product found (OVHcloud is a Super Protocol hardware partner) | | | | | |

### 2b. TEE inference / API providers

| Seller | GPU / TEE | Regions | Price (date) | Verify | E2E / who reads prompts | Operator inside |
|---|---|---|---|---|---|---|
| **Tinfoil** | Hopper and Blackwell; containers up to 8× H200/B200; SEV-SNP or TDX; bare metal | not published | Tokens, e.g. GLM-5.3 $1.80/$5.75, DeepSeek V4.1 Flash $0.60/$1.45, Kimi K3.1 Pro $4/$20, gpt-oss $0.15/$0.60 per 1M; GPUs **H200 $5.90, B200 $8.12, B300 $9.23 per GPU-h**, monthly commitment (pricing page, undated) | Yes, open-source client SDK; Sigstore measurements | **E2E**: TLS terminates in the enclave; the router is an attested enclave | Billing closed-source, metadata only; security code open, reproducible |
| **Privatemode** (Edgeless) | H100 or B200 workers in CCEs | EU: Scaleway and Lyceum | GLM-5.3 €1.55/€5.74; gpt-oss-120b €0.20/€0.65; GLM-5.3-Flash €0.20/€0.65 per 1M (undated) | Yes, local proxy or SDK verifies before key exchange | **E2E** to the AI worker | Open source, reproducible builds |
| **Confident Security (CONFSEC / OpenPCC)** | NVIDIA CC GPUs with TDX or SEV-SNP and a vTPM; images for GCP, Azure and bare metal | not published | "base fees pinned to current market prices per model" (no numbers) | Yes, transparency log and attestation bundle | **E2E**: OHTTP via a third-party relay, HPKE to a TPM-held key; gateway and router cannot decrypt | "Source-available core"; cloud vTPM AK certificates in chain |
| **NEAR AI Cloud** | TDX + NVIDIA CC (GPU model unnamed) | not published | Qwen3.8-27B $0.04/$1.35, GLM 5.3 Flash $0.08/$0.50, DeepSeek V4.1 Flash $0.30/$1.20, GLM 5.3 $1.80/$5.75, Kimi K3 $3.30/$16.50 per 1M; "same per-token price as ordinary inference" | Yes, per-response quotes, open verifier, Intel Trust Authority tokens (Aug 2026) | E2E for TEE models (client-held keys); **only 11 of 62 models in TEEs**; others may run at external providers without attestation | Open-source claims; **SGLang RCE inside a CVM on 2026-11-08** |
| **Phala Cloud** (GPU TEE rental) | H100, H200, B300 (8× H200, up to 8× B300); TDX + NVIDIA CC | US-West, US-East, India; "There are no GPU machines in Europe." | **H100 $3.08** (US-West, 24 h min); **H200 $5.50** on-demand, $5.00 30-day, $4.40 180-day; 8× H200 $44.20/h; **B300 $9.00** ($8.50 commit) per GPU-h (pricing page updated 2026-10-06) | Yes (dual attestation, dstack) | Customer-controlled CVM | dstack base |
| **Phala Confidential AI API / RedPill** (same company) | Aggregates 36 TEE models from upstreams: phala 19, chutes 11, tinfoil 7, near-ai 6, privatemode 2, 0g 1 (derived from /v1/models, 2026-12-11) | as upstreams | GLM-5.3 $1.40/$4.40; DeepSeek V4.1 Flash $0.30/$1.20; Kimi K3.1 Pro $2/$10; Qwen3.8-27B $0.20/$2.50 per 1M | Only with the ACI verifier or Private AI Proxy; "Ordinary SDK clients and cURL do not verify" | **Gateway in a TEE reads prompts** and forwards over a second RA-TLS hop to the upstream | Gateway code open (third party points to Dstack-TEE/private-ai-gateway) |
| **Chutes** (Bittensor SN64) | All GPU workers in TDX CVMs (TEE-exclusive); Hopper PPCIe, Blackwell MPT; serving fleet H200, RTX PRO 6000, B300, B200 | wherever miners are (unstated) | TEE models e.g. Qwen3.8-27B-TEE $0.06/$1.25, GLM-5.2-TEE $1.25/$3.95, Kimi-K3-TEE $1.85/$9.50, Gemma-4-26B-TEE $0.032/$0.117 per 1M (API 2026-12-11); private TEE chute RTX PRO 6000 $2.25/h + 3× deploy fee (search snippet) | Yes: `GET /chutes/{id}/evidence?nonce=` (anonymous for public chutes) | **Opt-in E2E** (ML-KEM-768 + ChaCha20-Poly1305). The client must verify and pin the instance itself; "Chutes can still see authentication, routing headers, timing, and billing usage"; 8 of 23 catalog models are not TEE | sek8s open-sourced May 2026 (Dec 2025 post said key parts closed) |
| **Venice** | Backed by NEAR AI and Phala TEEs | as upstreams | e2ee-glm-5-3-flash $0.16/$0.54; e2ee-deepseek-v4-flash $0.182/$0.373; e2ee-kimi-k3-p $3.75/$18.75 per 1M (third-party snapshot, Nov 2026) | Via a third-party proxy (checks TDX, NVIDIA, nonce) | **E2EE mode**: Venice "cannot read your prompts"; **TEE mode**: Venice's proxy sees plaintext ("still trust based"); reply key not bound to the client | n/a |
| Secret Network "Secret SI" | TDX + attested H100 (docs index line) | unknown | unknown | unverified (doc page 404) | unverified | unverified |
| Nillion nilAI | not found on current site (now "Encrypted Markets") | | | status unknown | | |
| Atoma | homepage empty; docs TLS certificate expired 2026-12-11 | | | status unknown, likely inactive (unverified) | | |
| Fortanix | Software: NVIDIA CC on Azure, Google and on-prem; composite CPU+GPU attestation | customer's cloud | n/a | Yes (claim) | Customer-controlled | Fortanix key release service |
| Anjuna (Seaglass) | Software supporting SEV-SNP, TDX, "NVIDIA Confidential GPUs" on AWS, Azure and GCP | customer's cloud | n/a | Yes (claim) | Customer-controlled | Anjuna runtime |
| Opaque Systems | Winding down; team joining Anthropic; open-source work continues as AgenTrust | | | | | |
| Super Protocol | B200, B300, H100, H200, RTX PRO 6000; TDX, SEV-SNP, NVIDIA CC; partner GPUs (Nebius, OVHcloud, Gcore, Google Cloud, Microsoft...) | not listed | **H100 $2.49, H200 $3.99, B200 $5.99, B300 $7.39, RTX PRO 6000 $1.99 per GPU-h**, CC included; router gpt-oss-120b $0.03/$0.17, Llama 3.3 70B $0.10/$0.32, Qwen3.5-397B $0.39/$2.34, DeepSeek-R1 $0.70/$2.50 per 1M ("launch pricing") | "Anyone can check it over HTTPS, without our software" (claim) | Router path not documented here | unknown |

### 2c. Decentralized markets

| Market | TEE? | GPU / requirements | Where | Price | Verify | E2E | Notes |
|---|---|---|---|---|---|---|---|
| **Telegram Cocoon** (TON) | Yes: TDX guest per GPU | H100 or newer with CC; H200 NVL "tested"; "Currently only one GPU per guest is supported"; kernel 6.16+, QEMU 10.1+ | wherever a GPU owner is | market-set in TON; proxy fee about 5% (Feb 2026) | Worker image reproducible; GPU attestation at boot "not currently included in TLS certificate user claims" | Proxy role not documented | About 4–16 workers, 2 models, about 250 TON/day (Habr, Feb 2026) |
| **Chutes** | Yes (above) | TDX-capable bare metal plus supported GPUs; "will not work on Runpod, Vast" | miners' sites | above | above | above | 364 GPUs serving or starting (derived, 2026-12-11) |
| **Targon** (SN4) | Confidential VMs: TDX + NVIDIA CC, up to 8 GPUs; "Bare metal servers are not confidential"; VMs in beta | docs list H200, H100, A100, RTX (A100 and RTX cannot run NVIDIA CC) | not stated | live page did not render | Boot-time attestation releases the disk key; customer access to quotes not documented | customer VM | "may be out of stock" |
| **Lium** (SN51) | A "Confidential Computing" filter appears on lium.io; docs and llms-full.txt say nothing about it | H100, H200, B200 etc. | Las Vegas, Athens, Frankfurt, Austin... (non-TEE listings) | n/a | unverified | unverified | |
| **Phala GPU TEE marketplace** | Yes | H100, H200, B300 | US-West, US-East, India | above | yes | customer | |
| **Super Protocol** | Yes | above | partners | above | claim | | |
| iExec | TDX CPU enclaves; GPU not mentioned | | | | | | no GPU TEE evidence |
| Oasis ROFL | SGX/TDX only per docs | | | | | | no GPU TEE evidence |
| Marlin Oyster | docs URL 404 | | | | | | unverified |
| Akash, io.net, Aethir, Hyperbolic | No TEE or CC on homepages (io.net page did not render) | | | | | | no evidence found |

### 2d. Not-sold references

| System | Hardware | Verification | E2E | Sold? |
|---|---|---|---|---|
| Apple Private Cloud Compute | Apple silicon in Apple DCs; since June 2026 also Google Cloud with NVIDIA CC GPUs (Blackwell per NVIDIA and Google), Intel TDX and Titan | Append-only ledger of the Google hardware; "all binaries will be published"; research access via bounty | Device to node | No |
| Google Private AI Compute | TPUs + Titanium Intelligence Enclaves | Remote attestation from the device | Device to enclave | No (Google features) |
| Meta WhatsApp Private Processing | CPU CVMs + "Confidential Compute mode GPUs" | RA-TLS against a third-party ledger; third-party OHTTP relay | Device to TEE | No |

## Table 3: Energy-first GPU hosts and CC

| Host | Energy angle | CC product or customer attestation? | Source |
|---|---|---|---|
| Crusoe | wind, solar, hydro, geothermal, gas | No evidence found | crusoe.ai |
| Nscale | Norway (Glomfjord, Narvik), UK, US, Portugal, Iceland; "abundant and renewable power" | No product evidence; **named by NVIDIA** as adopting (May 2026) / supporting (Oct 2026) CC | nscale.com; NVIDIA |
| IREN | Texas (Childress 750 MW, Sweetwater 2 GW), British Columbia; "100% Renewable*" (RECs allowed) | No product evidence; **named by NVIDIA** | iren.com; NVIDIA |
| Firmus | Tasmania, South Australia, Melbourne, Batam, Malaysia, Singapore | Security page: tenant isolation only, no CC; **named by NVIDIA** | firmus.co |
| Hut 8, Core Scientific | mining-turned-AI hosting | No evidence found (no dedicated check; CoreWeave's Q4 2026 Rubin CC could land at hosted sites, speculative) | — |
| TeraWulf | NY and MD campuses | No evidence found (infrastructure, not a GPU cloud) | terawulf.com |
| atNorth | Iceland, Denmark, Sweden, Finland, Norway | No evidence found (colocation) | atnorth.com |
| Verne | Iceland and Nordics | No evidence found (site redirected; not checked) | — |
| QScale | Quebec, renewable, PUE < 1.2 | No evidence found (colocation) | qscale.com |
| G42 / Core42 | UAE sovereign cloud on Azure | No CC mention | core42.ai |
| Johor (Malaysia) operators | — | No evidence found (not checked) | — |
| Spheron (partner DCs) | — | CC on H100, H200, B200 via reserved commitments with a DC partner | spheron blog |

## Table 4: Capacity signals and stock-outs

| Signal | Value | Date | Source |
|---|---|---|---|
| Chutes GPUs "serving or starting work" (provisioned) | **364**: H200 168, RTX PRO 6000 156, B300 24, B200 16; all other types 0 (derived sum) | 2026-12-11 | api.chutes.ai/nodes/ (the "idle" field is undefined; not counted) |
| Chutes network | "now TEE-exclusive"; 15 of 23 catalog models `confidential_compute: true` | 2026-12-11 | chutes-miner README; llm.chutes.ai/v1/models |
| Chutes supply | "limited due to a global shortage" (Feb); inventory "cut by roughly two-thirds since December" (May); H200 nodes once about $0.77/h via emissions | 2026-02-27; 2026-05-15 | Chutes; TAO Daily |
| Chutes volume | 100–120 B tokens/day, 20–25% via OpenRouter | 2026-05-30 | KuCoin news (press) |
| NEAR AI Cloud | 11 of 62 models in TEEs | 2026-12-11 | near.ai/cloud |
| Phala/RedPill | 36 TEE models via one API (6 upstreams) | 2026-12-11 | /v1/models |
| Phala GPUs | count not published; "no GPU machines in Europe" | 2026-10-06 | pricing page |
| Cocoon | about 4–16 workers, 2 models, about 250 TON/day | 2026-02-02 | Habr |
| Super Protocol | "250,000 GPU-hours in confidential mode", "2,000+ confidential deployments" (claim) | undated | superprotocol.com |
| Azure | one confidential GPU SKU (1× H100) | 2026-12-09 | Azure products page |
| GCP | A3 confidential: no on-demand, no reservations, 3 zones; no multi-node GPU clusters | 2026-12-11 | GCP docs and pricing |
| Targon | VMs in beta, "may be out of stock" | 2026-12-11 | Targon docs |

## Price comparison: TEE vs comparable non-TEE

| Item | TEE | Non-TEE comparator | Gap |
|---|---|---|---|
| Azure 1× H100 NVL VM, East US 2 | NCC40ads $6.98/h | NC40ads $6.98/h | 0% |
| Azure, West Europe | $8.90 | $9.08 | −2% |
| GCP 1× RTX PRO 6000, on-demand | $5.03/h (derived) | $4.50/h | +11.8% |
| GCP 1× RTX PRO 6000, spot | $1.91/h (derived) | $1.74/h | +9.8% |
| GCP 1× H100 confidential, flex-start | base + $0.512/h | a3-highgpu-8g flex $38.32/8 = $4.79/GPU-h (derived; the 1g base is not on Google's page) | about +11% (derived, approximate) |
| H200 per GPU-h, TEE rentals | Phala $5.50 (on-demand) / $4.40 (180-day); Tinfoil $5.90 (monthly); Super Protocol $3.99 | Chutes miners via emissions about $0.77 (May 2026); other non-TEE H200 rates are in the GPU-cost researcher's file | — |
| B300 per GPU-h, TEE | Phala $9.00; Tinfoil $9.23; Super Protocol $7.39 | GCP A4 (B200) spot $5.45, flex $8.06 per GPU-h (derived, not B300) | — |
| DeepSeek V4.1 Flash, per 1M in/out | NEAR $0.30/$1.20; Phala $0.30/$1.20; Tinfoil $0.60/$1.45 | Chutes non-TEE $0.30/$1.20 | 0% (NEAR, Phala); +100% input / +21% output (Tinfoil) (derived) |
| GLM-5.3, per 1M in/out | Phala $1.40/$4.40; Tinfoil and NEAR $1.80/$5.75; Privatemode €1.55/€5.74 | Chutes non-TEE $1.225/$3.85 | +14% to +49% output |
| gpt-oss-120b, per 1M | Tinfoil $0.15/$0.60; Privatemode €0.20/€0.65; Super Protocol $0.03/$0.17 (launch) | — | — |

---

## Per-claim notes

### A. Accelerators

A1. NVIDIA's current release notes (R595 TRD1, CUDA 13.2, driver 595.58.03; no date shown) list three modes. SPT CC: "one GPU can be passed through for each Confidential VM (CVM)". It covers H100 PCIe, H800 PCIe, H100 NVL, H800 NVL, H200 NVL, HGX H100/H800/H200, HGX H20A HBM3 96 GB and H20 141 GB 8-GPU, HGX B200, B200-850, HGX B300 and RTX PRO 6000 Blackwell Server Edition. PPCIe is Hopper only, on HGX 8-GPU air-cooled boards. MPT CC is Blackwell only: "up to eight GPUs can be passed through for each Confidential VM (CVM)" on HGX B200, B200-850 and B300. GH200, GB200, GB300 and TEE-IO are not listed. Hosts: Intel TDX or AMD SEV-SNP. https://docs.nvidia.com/confidential-computing/release-notes/r595-trd1.md

A2. In PPCIe, NVLink is clear: "GPU-GPU communications over the NVLink or NVSwitch interconnect are not encrypted." In MPT, "GPUs that are part of the same CVM can communicate peer-to-peer over encrypted NVLink connections." Both from R590 TRD1 (CUDA 13.1, driver 590.48.01). https://docs.nvidia.com/confidential-computing/release-notes/r590-trd1 . R595 adds that PPCIe has no key rotation and that "IV exhaustion crashes the application in PPCIe mode."

A3. NVIDIA made PPCIe GA on HGX H100/H200 8-GPU on 2025-04-23 (r570, FW 1.7.0+). NVLink encryption was removed "To improve performance." https://developer.nvidia.com/blog/announcing-nvidia-secure-ai-general-availability

A4. NVIDIA's CVM docs v1.0.0 say "GPU: NVIDIA Hopper or Blackwell GPUs". Intel TDX examples are Emerald Rapids and Granite Rapids; AMD SEV-SNP examples are Milan, Genoa and Turin. The Hopper table lists Milan, Genoa and Emerald Rapids. Multi-GPU CC is listed for B200 only. A100, L40S, H20, GH200 and GB200 do not appear. https://docs.nvidia.com/confidential-computing/virtual-machines/v1.0.0/supported-platforms.md

A5. RTX PRO 6000 Server Edition was added in R580 under SPT (search snippet of https://docs.nvidia.com/confidential-computing/release-notes/r580-trd1.md). Chutes (2026-05-11) says its network "also includes multi-GPU configurations without NVLink, like the RTX PRO 6000". That conflicts with NVIDIA's SPT-only listing: unverified. https://chutes.ai/news/i-built-an-open-source-tee-stack-for-confidential-gpu-compute

A6. Forum reports (not official): RTX PRO 4500 Blackwell fails in TDX CC-on (https://forums.developer.nvidia.com/t/rtx-pro-4500-blackwell-fails-in-tdx-cc-on-0x622119-which-trd-release-will-add-support/381959). GB10/DGX Spark: "Confidential Compute is not supported" (https://forums.developer.nvidia.com/t/confidential-computing-support-for-dgx-spark-gb10/347945). Grace/GH200 lack Arm CCA (https://forums.developer.nvidia.com/t/does-the-grace-cpu-support-arm-cca/272111). All from search snippets.

A7. Confidential Bare Metal v1.0.0: "This release introduces CBM for NVIDIA Grace Blackwell rack-scale and NVIDIA Vera Rubin platforms." "The infrastructure owner remains outside the tenant's runtime trust boundary". The tenant's own admins and software stay trusted, and the tenant runs the verifier and key service. Launch uses DRTM. https://docs.nvidia.com/confidential-computing/bare-metal . NVIDIA's docs index names three options: Confidential Bare Metal, Confidential VMs and Confidential Containers. https://docs.nvidia.com/confidential-computing/

A8. NVIDIA blog, 2026-10-21 (John Fanelli): "Support now extends to NVIDIA Grace Blackwell NVL72". It also covers x86 HGX/DGX Rubin NVL8. "CoreWeave, Firmus, GMI Cloud, Google Cloud, IREN, Lambda, Microsoft Azure Infrastructure, Nebius, Nscale and Vultr" "support NVIDIA Confidential Computing deployments" (no now-vs-planned split). Cohere "plans to integrate Confidential Bare Metal". https://blogs.nvidia.com/blog/confidential-computing-model-builders-infrastructure/

A9. Vera Rubin press release, 2026-05-31: "Cloud providers CoreWeave, Firmus, GMI Cloud, IBM Cloud, IREN, Lambda, Microsoft Azure, Nebius, Nscale, SpaceXAI and Vultr are adopting NVIDIA Confidential Computing." Also: "Production shipments of Vera Rubin are set to begin starting this fall." https://nvidianews.nvidia.com/news/vera-rubin-full-production-agentic-ai-factory

A10. Throughput, vendor benchmarks:
- 2026-09-22, DGX B200, DeepSeek-R1, Intel TDX: "CC on retained 96.1– 98.2% of CC off output-token throughput". Also "NVLS (NVLink SHARP) multicast is not available in B200 CC configurations", and host-to-device copies still go through an encrypted bounce buffer. https://developer.nvidia.com/blog/enabling-private-high-performance-production-ai-inference-with-nvidia-confidential-computing/
- 2026-07-02, HGX B300, Qwen3.5-397B FP8, SGLang, TDX: "NVIDIA Confidential Computing delivers security at 98% of performance of solutions that don't enable CC". The table shows −1.0% to −7.5% throughput across concurrency (the worst TPOT is −8.1%). https://developer.nvidia.com/blog/hardware-rooted-ai-security-that-wont-slow-you-down/
- Marketing, no stated benchmark: "NVIDIA Blackwell is the first TEE-I/O capable GPU in the industry" and "NVIDIA Blackwell Confidential Computing delivers nearly identical throughput performance compared to unencrypted modes." https://www.nvidia.com/en-us/data-center/technologies/blackwell-architecture/

A11. TEE-I/O status:
- Azure Ignite 2026: "Intel TDX v7 confidential VMs with TDX Connect are being showcased" (tech showcase, not GA). https://learn.microsoft.com/azure/confidential-computing/overview-azure-products (updated 2026-12-09)
- AMD SEV-TIO whitepaper: technical preview, Rev 0.91, July 2025, spec under NDA (search snippet). https://www.amd.com/content/dam/amd/en/documents/epyc-business-docs/white-papers/sev-tio-whitepaper.pdf
- No production TEE-I/O GPU deployment found.

A12. AMD Instinct:
- MI355X brochure: "Platform-Level DICE Identity and Attestation verify GPU authenticity" plus Infinity Fabric link security (search snippet). https://www.amd.com/content/dam/amd/en/documents/instinct-tech-docs/product-briefs/amd-instinct-mi355x-gpu-brochure.pdf
- Helios/MI455X brief: "expanded device-level attestation, support for universal link encryption, memory encryption, and secure multi-GPU scaling" (search snippet, marketing). https://www.amd.com/content/dam/amd/en/documents/products/rackscale-solutions/amd-helios-instinct-mi455X-5-reasons-why.pdf
- AMD newsroom, 2026-07-23: MI400 "incorporate advanced security capabilities, secure boot, encrypted GPU-to-GPU links". https://newsroom.amd.com/news/aai-2026-mi400-instinct-update/
- No customer-attestable GPU TEE or SEV-TIO binding is documented for MI300X through MI400.

A13. Intel Gaudi 3: no CC/TEE mention on the product page. https://www.intel.com/content/www/us/en/products/details/processors/ai-accelerators/gaudi.html

A14. AWS, 2025-09-23: EC2 instance attestation is "powered by Nitro Trusted Platform Module (NitroTPM)". It works with "instances with AI chips and GPUs" and lets customers "restrict key operations to instances that pass specific attestation conditions". The page makes no memory-encryption claim. https://aws.amazon.com/about-aws/whats-new/2025/09/aws-announces-ec2-instance-attestation . AWS's confidential computing page says no AWS operator can access Nitro instances or data sent to ML accelerators or GPUs (AWS claim, search snippet). https://aws.amazon.com/es/confidential-computing/

A15. Google Private AI Compute, 2025-11-11: runs on TPUs with Titanium Intelligence Enclaves. "Remote attestation and encryption are used to connect your device". It is for Google's own features; no third-party sale is stated. https://blog.google/technology/ai/google-private-ai-compute/

### B. Clouds and neoclouds

B1. Azure: "Azure confidential GPUs are based on AMD 4th Gen EPYC processors with SEV-SNP technology and NVIDIA H100 Tensor Core GPUs." The only size family is NCCadsH100v5 (page updated 2026-02-02). https://learn.microsoft.com/en-us/azure/confidential-computing/gpu-options . The only size is Standard_NCC40ads_H100_v5: 1× H100 NVL 94 GB, 40 vCPU, 320 GiB (updated 2026-07-28). https://learn.microsoft.com/en-us/azure/virtual-machines/sizes/gpu-accelerated/nccadsh100v5-series . At GA (Sept 2024) it was "currently only available in East US2 and West Europe regions" (search snippet). https://techcommunity.microsoft.com/t5/azure-confidential-computing/general-availability-azure-confidential-vms-with-nvidia-h100/ba-p/4242644

B2. Azure prices, Linux pay-as-you-go, undated, accessed 2026-12-11:
- NCC40ads: East US 2 $6.98, Central US $7.89, South Central US $7.89, West Europe $8.90. https://www.azurespeed.com/AzureVmPricing/Standard_NCC40ads_H100_v5
- Non-CC NC40ads: East US 2 $6.98, Central US $8.585, South Central US $8.38, West Europe $9.08, across 28 regions. https://www.azurespeed.com/AzureVmPricing/Standard_NC40ads_H100_v5
- Vantage (updated 12/11/2026) shows NCC40ads at $8.90 on-demand and $1.645 spot, no region given. https://instances.vantage.sh/azure/vm/ncc40adsh100-v5

B3. Azure portfolio, updated 2026-12-09: "Confidential GPU VMs (generally available): NCCadsH100v5". "VR72 multi-GPU confidential computing is in preview". "Confidential inferencing with Azure OpenAI Whisper (private preview)" uses OHTTP. https://learn.microsoft.com/azure/confidential-computing/overview-azure-products

B4. Cohere confidential inference public beta, 2026-10-22, press: H100 on Azure, Blackwell "in progress". Customer-side software checks evidence and refuses to send if the checks fail. OHTTP; only the gateway inside the attested environment holds the key. Open-sourcing the stack is planned. https://www.unite.ai/?p=492761 . OCI: a planned Cohere Model Vault on OCI supports "up to eight Blackwell GPUs" (search snippet; the page returned 403). https://blogs.oracle.com/cloud-infrastructure/confidential-ai-oci-cohere-nvidia-blackwell

B5. GCP supported configurations:
- a3-highgpu-1g: "Intel TDX ... NVIDIA" on Sapphire Rapids, zones europe-west4-c, us-central1-a, us-east5-a.
- g4-standard-48: "AMD SEV ... NVIDIA" on EPYC Turin (not SEV-SNP; NVIDIA's docs name SEV-SNP for AMD, so this is an open question).
- "GPU-accelerated VM instances don't support the creation of clusters for multi-node workloads."
- https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/supported-configurations
- A3 High "Supports spot and flex-start provisioning models". G4 supports on-demand, spot, flex-start and reservations. "NVIDIA HGX B200 and GB300 NVL72" access "is available to specific eligible customers". https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/create-a-confidential-vm-instance-with-gpu

B6. GCP Confidential VM pricing (downloaded 2026-12-11):
- G4 CC add-on: $0.45/h on-demand, $0.09 spot, $0.22 DWS flex-start.
- A3 CC add-on: on-demand "N/A", spot $0.4391592, flex-start $0.512173102.
- "Using NVIDIA RTX Pro 6000 GPUs with Confidential G4 VM instances automatically incurs a license fee for NVIDIA Confidential Computing software and services" of $0.08 per GPU-hour, not discountable.
- These are add-ons "on top of Compute Engine Accelerator-optimized VM pricing".
- https://cloud.google.com/confidential-computing/confidential-vm/pricing
- Base prices (accelerator page, downloaded 2026-12-11; us-central1 default view): g4-standard-48 $4.49993/h on-demand, $2.25 flex-start, $1.73788 spot. a3-highgpu-8g $88.49 on-demand, $38.32 flex, $52.70 spot. a4-highgpu-8g (B200) on-demand N/A, $64.44 flex, $43.60 spot. https://cloud.google.com/products/compute/pricing/accelerator-optimized
- Third-party a3-highgpu-1g in us-central1: about $10.92–11.06/h on-demand, $2.55 spot (holori, gcloud-compute.com, undated).

B7. GCP blog, 2026-06-23: "Confidential G4 VMs with NVIDIA RTX PRO 6000 Blackwell GPUs in preview". "Confidential G4 is available in every Google Cloud region that the standard G4 is available." "Confidential Space support for NVIDIA Hopper GPUs is now generally available." https://cloud.google.com/blog/products/identity-security/verifiable-trust-in-the-ai-era-whats-new-in-confidential-computing

B8. GCP, 2026-10-21: "Confidential Computing is available today to select customers on A4 instances enabled by NVIDIA HGX B200 and Intel TDX." It also introduces Confidential Bare Metal on A4X Max (GB300 NVL72) with "encrypted DDR and NVLink interconnects". https://cloud.google.com/blog/topics/ai-infrastructure/google-cloud-infrastructure-at-nvidia-gtc-berlin-2026

B9. Apple PCC on Google Cloud, 2026-06-08: built on "NVIDIA Confidential Computing with NVIDIA GPUs, Intel CPUs with TDX, and Google's Titan chip". Apple keeps a "cryptographically verifiable, append-only ledger of all Google Cloud hardware that is part of the PCC fleet" and says "all binaries will be published". https://security.apple.com/blog/expanding-pcc . Google, 2026-06-11: an "open-source host stack" for PCC. https://cloud.google.com/blog/products/identity-security/powering-the-next-era-of-confidential-ai/

B10. Alibaba gn8v-tee:
- "CPU confidential computing with Intel® Trust Domain Extensions (TDX)" and "GPU confidential computing with NVIDIA Confidential Computing (CC)".
- 96 GB HBM3 per GPU, 4 TB/s; "available in select regions, including those outside the Chinese mainland"; "contact your Alibaba Cloud sales representative"; Alibaba Cloud Linux 3 only (updated 2026-12-07). https://www.alibabacloud.com/help/en/egs/gpu-accelerated-compute-optimized-instance-families
- Heterogeneous CC guide (updated 2026-12-02): example region China (Beijing) Zone L. The 8-GPU instances use Protected PCIe. Attestation is local via `nvattest`. Alibaba says performance is lower than non-confidential instances. https://www.alibabacloud.com/help/en/ecs/user-guide/build-a-heterogeneous-confidential-computing-environment
- CPU is Xeon 8469C (4th gen). https://sparecores.com/server/alicloud/ecs.gn8v-tee.4xlarge
- GPU model unnamed. 96 GB HBM3 at 4 TB/s matches H20 (inference). The NVIDIA list includes "HGX H20A HBM3 96GB".

B11. CoreWeave, 2026-10-21: HGX Rubin NVL8 is "coming to CoreWeave Cloud in Q4 2026", starting with "select bare metal environments". Nothing is described as GA. https://www.coreweave.com/news/coreweave-launches-the-coreweave-zero-trust-ai-framework-keeping-customers-in-control-of-access-to-their-models-data-and-runtime-environments

B12. Lambda, 2026-10-21 (updated 2026-11-16): "announced support for Confidential Bare Metal", "Alongside Confidential Containers and Confidential Virtual Machines". No status, regions or prices. https://lambda.com/blog/lambda-with-nvidia-at-gtc-berlin-2026

B13. Spheron, 2026-04-23 (modified 2026-10-19): "Spheron does not expose CC mode on the on-demand GPU marketplace." "CC mode is available only through reserved commitments". H100, H200 and B200 are configured by a DC partner at BIOS/VBIOS level. https://www.spheron.network/blog/confidential-gpu-computing-nvidia-tee-encrypted-vram/

B14. Scaleway: no CC product found (search). Its H100 pages mention only "Secure MIG". https://www.scaleway.com/en/h100/ . Lyceum: European data centers in Paris and Finland (search snippet). https://lyceum.technology/about . Both host Privatemode (C2).

### C. TEE inference and API providers

C1. Tinfoil pricing (undated, © 2026):
- Tokens: GLM-5.3 $1.80/$5.75; DeepSeek V4.1 Flash $0.60/$1.45; Kimi K3.1 Pro $4.00/$20.00; Llama 3.3 $1.75/$2.75; gpt-oss $0.15/$0.60.
- GPUs: H200 $5.90, B200 $8.12, B300 $9.23 per GPU-hour. "GPUs are dedicated, never preempted, and require a monthly commitment."
- https://tinfoil.sh/pricing
- Architecture: the enclave "terminates TLS inside the enclave (inside the CVM) with a non-exportable private key that never leaves enclave memory". The client SDK verifies the router enclave, which verifies the model enclaves. Billing is closed-source and gets no prompt text. Builds are reproducible with Sigstore-logged measurements. https://docs.tinfoil.sh/verification/attestation-architecture
- Containers: "up to eight H200 or B200 GPUs per container" (search snippet). https://tinfoil.sh/blog/2026-03-10-tinfoil-containers
- Hosting location is not published. https://tinfoil.sh/technology

C2. Privatemode:
- Prices in EUR, excl. VAT, undated: GLM-5.3 €1.55/€5.74; gpt-oss-120b €0.20/€0.65. https://www.privatemode.ai/pricing
- The client proxy "Verifies the integrity and authenticity of the service before any inference communication begins". Workers are "the NVIDIA H100 or B200". "Privatemode's server-side components run on infrastructure from Scaleway and Lyceum Technology in the EU." "The public source code, combined with reproducible builds, ensures complete transparency." https://docs.privatemode.ai/architecture/overview

C3. NEAR AI Cloud:
- "Models run on NVIDIA confidential computing inside Intel TDX." 11 of 62 models are "private, in TEEs". TEE is priced "at the same per-token price as ordinary inference". Price examples are in Table 2b. https://near.ai/cloud
- The client verifies hardware evidence for the Gateway and, "for supported models, the model service". https://docs.near.ai/cloud/verification
- Some models may run at external providers without hardware attestation (Korean press, search snippet). https://www.tokenpost.kr/news/ai/406539
- Incident (2026-11-09, updated 2026-11-25): attacker code ran inside one inference server's CVM via SGLang. It was "a software-mediated leak rather than a breach of hardware isolation". Attestation "cannot establish that the image is free of vulnerabilities". https://near.ai/blog/security-incident-report-sglang-vulnerability
- Brave Leo (2026-10-15): the browser verifies TDX against Intel and the GPUs against NVIDIA, and rebuilds the code: "No pass, no key." https://near.ai/blog/near-ai-cloud-brings-private-inference-to-brave-leo

C4. Phala:
- Pricing page (updated 2026-10-06): H200 $5.50 on-demand / $5.00 30-day / $4.40 180-day; 8× H200 $44.20/h; B300 $9.00 ($8.50 commit). On-demand has a 24-hour minimum. "There are no GPU machines in Europe." https://cloud.phala.com/about/pricing
- Marketplace: H100 $3.08 (US-West, "Trial ready"); H200 $5.50 (US-West / India); B300 $8.50 (US-East / US-West, "Quote now"). "Prices include Intel TDX + NVIDIA confidential computing readiness." https://phala.com/gpu-tee
- API: "The gateway runs in a TEE, publishes an attestation report, and signs a per-response receipt". "Ordinary SDK clients and cURL do not verify the gateway or each response." https://docs.phala.com/phala-cloud/confidential-ai/confidential-model/confidential-ai-api
- The model list from https://inference.phala.com/v1/models?tee=true is byte-identical to https://api.redpill.ai/v1/models. It has 36 models, all `is_tee`. Upstreams: phala 19, chutes 11, tinfoil 7, near-ai 6, privatemode 2, 0g-private-computer 1 (derived, 2026-12-11).

C5. Chutes:
- Docs: "End-to-end encryption keeps request and response bodies encrypted while Chutes relays them to a model instance." "Chutes can still see authentication, routing headers, timing, and billing usage." The encryption clients "don't check hardware evidence", so the client must verify and pin. Evidence: `GET https://api.chutes.ai/chutes/$CHUTE_ID/evidence?nonce=` (anonymous for public chutes). https://www.chutes.ai/tee
- Miner README: "The chutes network is now TEE-exclusive." Hosts need "Intel TDX-enabled CPUs + supported GPUs" and must be bare metal ("will not work on Runpod, Vast, etc."). https://github.com/chutesai/chutes-miner
- Dec 2025 blog: uses Protected PCIe. Chutes was "building toward real-time, public access" to quotes. "a TEE protects you from the host, but it doesn't inherently protect you from malicious code inside the TEE." https://chutes.ai/news/confidential-compute-for-ai-inference-how-chutes-delivers-verifiable-privacy-with-trusted-execution-environments
- Catalog (2026-12-11): 23 models, 15 with confidential_compute true. Non-TEE entries include closed-weight "Qwen4-Max" and "Qwen3.8-Max-0902", which are likely proxied (inference). https://llm.chutes.ai/v1/models
- Private TEE chute: RTX Pro 6000 at $2.25/h plus a deploy fee of 3× the hourly rate (search snippet; the page renders by JS). https://chutes.ai/pricing

C6. Confident Security:
- "Verifiably-private Inference API"; "Pay only for what you use, with base fees pinned to current market prices per model"; "source-available core". https://confident.security/
- OpenPCC (Apache-2.0): clients use an "OHTTP Relay, operated by a third party". https://github.com/openpcc/openpcc
- Whitepaper (Nov 2025): "only the user's client and the compute instance may decrypt the contents of an inference request or response". Compute nodes are TDX or SEV-SNP with a vTPM and NVIDIA GPUs in CC mode. Images are built for GCP, Azure and bare metal, and the attestation chain includes GceAk and AzureAk certificates. https://github.com/openpcc/openpcc/blob/main/whitepaper/openpcc.pdf (read in a local copy)

C7. Venice:
- E2EE: Venice "cannot read your prompts or responses". TEE mode via NEAR AI and Phala: privacy through Venice's proxy "is still trust based". https://venice.ai/privacy
- Third-party proxy README (probes 2026-11-06 and 2026-11-12): the E2EE protocol "does not bind the reply key to you". Receipts' body-hash checks fail behind api.venice.ai. Prices are in Table 2b. https://github.com/jooray/venice-e2ee-proxy

C8. Super Protocol:
- "Confidential mode, attestation and Deployment Evidence are included in every GPU-hour and token." Prices are in Table 2b (undated). https://superprotocol.com/pricing
- Partners: Nebius, OVHcloud, Gcore, Google Cloud, Microsoft. Claims "≥97% of standard throughput on NVIDIA B200 and B300" and "250,000 GPU-hours in confidential mode". https://superprotocol.com/

C9. Others:
- Fortanix: NVIDIA CC on Azure, Google and on-prem; "Verify exactly what AI workload is running with hardware-signed proof." https://www.fortanix.com/platform/confidential-ai
- Anjuna Seaglass: supports "AMD SEV-SNP, Intel TDX, and NVIDIA Confidential GPUs". https://www.anjuna.io/
- Opaque: winding down, team joining Anthropic. https://www.opaque.co/
- Secret Network: docs index lists "Secret SI: Confidential AI inference on Intel TDX with attested NVIDIA H100 GPUs"; the page returns 404. https://docs.scrt.network/llms.txt
- Nillion: the homepage has no nilAI mention. https://nillion.com/
- Atoma: empty homepage, and docs.atoma.network served an expired TLS certificate on 2026-12-11.

### D. Decentralized markets

D1. Cocoon:
- GPU docs: "Currently only one GPU per guest is supported." H200 NVL is tested. GPU verification "happens at boot, result not currently included in TLS certificate user claims". https://cocoon.org/docs/gpu
- Owners need an Intel TDX CPU and "H100+" with CC. https://cocoon.org/gpu-owners
- Launched 2025-11-30. https://cointelegraph.com/news/telegram-durov-cocoon-decentralized-ai-live
- Feb 2026 developer write-up: "about four workers" / "roughly 16 workers"; models Qwen3-32B and Seed-X-PPO-7B; proxy fee "around 5%"; "The entire network generates only about 250 Toncoin in revenue per day." https://habr.com/en/articles/991634

D2. Targon: "Confidential TVM VMs" on TDX with NVIDIA CC, up to 8 GPUs. "Bare metal servers are not confidential." https://targon.com/ . VMs are beta and "may be out of stock". The docs list H200, H100, A100 and RTX. https://docs.targon.com/guides/virtual-machines

D3. Lium: a "Confidential Computing" filter appears on https://lium.io/ . https://docs.lium.io/ and https://lium.io/llms-full.txt do not mention it.

D4. Akash (https://akash.network/), Aethir (https://aethir.com/) and Hyperbolic (https://www.hyperbolic.ai/): no TEE or CC on their homepages. io.net (https://io.net/): page did not render.
- iExec: Intel TDX, no GPU. https://www.iex.ec/
- Oasis ROFL: "Intel SGX/TDX" only. https://docs.oasis.io/build/rofl/
- Marlin Oyster: docs 404. https://docs.marlin.org/oyster/

D5. Meta Private Processing (2025-04-29): CPU confidential VMs plus "Confidential Compute mode GPUs"; OHTTP through a third-party relay; RA-TLS checked against a third-party ledger. https://engineering.fb.com/2025/04/29/security/whatsapp-private-processing-ai-tools/

### E. Energy-first hosts

E1. These homepages show no CC, TEE or attestation:
- Crusoe: https://www.crusoe.ai/
- Nscale: https://www.nscale.com/
- IREN: https://iren.com/
- Firmus: https://firmus.co/ and https://firmus.co/aicloud/security (tenant isolation and certifications only)
- Core42: https://www.core42.ai/
- atNorth: https://www.atnorth.com/
- QScale: https://www.qscale.com/
- TeraWulf: https://www.terawulf.com/

E2. IREN, Nscale and Firmus appear on NVIDIA's CC adopter/supporter lists (A8, A9). Treat that as intent, not a product.

E3. Bare metal is the route by which energy-cheap sites could host TEEs: Privatemode on Scaleway and Lyceum (C2), Spheron's reserved CC (B13), and Chutes and Cocoon miners on any TDX host. Requirements: a TDX or SEV-SNP CPU, a CC-capable VBIOS (Cocoon: "must come from NVIDIA support"), and BIOS control.

## Biggest unknowns

- No market-wide count of CC-mode GPUs exists. Chutes' 364 serving GPUs is the only live number found.
- Hosting locations are not published for Tinfoil, NEAR AI, Chutes miners or Super Protocol.
- Phala's GPU count is not published.
- Whether NVIDIA's named adopters (CoreWeave, Lambda, Nebius, Nscale, IREN, Firmus, Vultr, GMI, IBM) sell CC today. None publishes a product with a price.
- Whether GCP's G4 really uses plain AMD SEV rather than SEV-SNP.
- Azure's full NCC region list (CLI query not run).
- Alibaba's non-Beijing regions and GPU model.
- AMD MI-series GPU TEE timing.
- When TEE-I/O reaches production.
- The meaning of Chutes' "idle" inventory field.
- Cocoon's current scale and proxy trust model.
- Status of Secret SI, nilAI and Atoma.
