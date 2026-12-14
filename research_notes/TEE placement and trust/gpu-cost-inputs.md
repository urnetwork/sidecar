# GPU inference server cost inputs, 2025-2026

*Filed 2026-12-11 for DESIGN-SECOND-PASS.md entry 21 (CO-113), whose questions Q-TEE-1 to Q-TEE-16 merge placement-and-policy.md's Q-PLACE-1 to Q-PLACE-7 and policy.md's Q-TT-1 to Q-TT-9. Local copies of the sources were kept with the research, outside the repository; paper notes are in factury's research/papers.*

Cost structure of running GPU inference servers, gathered 2026-12-11 to size energy's share against hardware, networking, cooling/PUE, space and operations. Every source was accessed 2026-12-11. "Derived" marks arithmetic done here, not by the source. Electricity prices by region and TEE GPU supply are covered by other notes.

## Summary

1. **Energy is a minor cost line in every published breakdown found.** Epoch AI's 1 GW GB200 campus model (May 2026) spends ~7% of annual TCO on electricity at 8.34 c/kWh (derived). Epoch's frontier-training paper (2025) puts energy at 9% of hardware+energy cost. CloudRift (Jan 2026) puts it at 11-12% of an 8-GPU H100/H200/B200 server's run cost at 13.4 c/kWh and PUE 1.3, and 16% for RTX PRO 6000 (derived). For a GB300 NVL72 rack, five years of power at 15 c is "under a fifth" of deployed capex (Wing VC, Aug 2026). The IEA (2026) calls electricity "a small share of the total costs".
2. **Capex dominates.** In the Epoch model, servers are ~59% of annual TCO, the facility ~16% and the network ~14% (derived). AI data centres cost $40k-50k per kW including IT (IEA 2026). Networking is ~13-19% of cluster or IT capex and storage ~1-3%.
3. **8-GPU server prices:**
   - HGX H100: ~$190k-270k new (2024-25); used $195k (Aug 2026).
   - H200: ~$290k-340k.
   - B200: $360k-470k; DGX B200 was listed at $515k in 2024.
   - B300: $400k-450k (Oct 2026).
   - 8x RTX PRO 6000: ~$105k (Jan 2026); UK retail now from £174k.
   - Racks: GB200 NVL72 ~$3.1M rack-only, ~$3.9M all-in; GB300 NVL72 ~$4.0-5.0M, ~$5.7M deployed.
4. **Rated power:**
   - GPUs: H100/H200 SXM 700 W; B200 1,000 W (HGX) or 1,200 W (GB200); B300 1,100 W (HGX) or up to 1,400 W (GB300); RTX PRO 6000 SE 400-600 W.
   - Systems: DGX H100 10.2 kW; DGX B200 14.3 kW; DGX B300 14-15 kW; 8x RTX PRO node 8.6-9.1 kW; GB200 NVL72 ~120 kW; GB300 NVL72 132-142 kW.
   - Actual draw runs below these. LBNL models AI servers at 70% of rated power (60-80%) and idle at ~18-20%. Saturated MLPerf 8x B200 runs drew 9.0-10.4 kW, about 63-73% of DGX B200's 14.3 kW (derived). Azure inference peaked at 79% of provisioned power.
5. **Depreciation lives.**
   - Book lives for servers are 5-6 years: Microsoft, Alphabet, Oracle and CoreWeave 6; Meta 5.5 (from 2025); Amazon 5-6. Amazon cut a subset of servers and network gear from 6 to 5 years from 2025, citing AI's pace; that cost $1.0B of 2025 net income. Nebius planned to move from 4 to 5 years from 2026; a secondary source says it did.
   - Economic life is disputed: ~3 years (Burry; Research Affiliates) against 5-6 (Jassy). NVIDIA says six-year-old A100s are still fully used. The IEA says IT gear can be obsolete in 4-6 years.
6. **Rental prices.** H100 is $2.9-3.2/GPU-hr on neocloud indices (Dec 2026). That is up 57% year on year from $1.96 (Nov 2025), after $6.6-8+ in 2023. B200 indices run $7.2-8.6. Hyperscaler on-demand H100 runs $6.88 (AWS) to $11-12.3 (GCP, Azure). SemiAnalysis's *owned* TCO per GPU-hour is $1.17 for H100, $1.73 for B200 and $2.31 for GB300.
7. **PUE.**
   - Uptime averages: 1.56 (2024), 1.54 (2025), 1.52 (2026); capacity-weighted 1.36 (2026).
   - Fleets: Google 1.09, Meta 1.08, AWS 1.14, Microsoft 1.17.
   - AWS by region: 1.06-1.09 in Spain and Stockholm, 1.30 in Singapore, 1.40-1.43 in India.
   - No annual PUE has been published for any liquid-cooled GB200 or GB300 hall.
8. **What cheaper power saves (derived).** Take SemiAnalysis's all-in 1.37-2.12 kW per GPU, PUE 1.2 and 70-100% load. Energy then costs $0.10-0.21 per GPU-hr at 8.34 c/kWh. Moving to 3 c power saves ~$0.06-0.14 per GPU-hr: ~4-7.5% of owned TCO and ~1-3% of today's H100/B200 rental indices. Colocation at $185-196 per kW-month (~$0.35-0.46 per GPU-hr) is a larger power-linked cost than energy itself.
9. **Selling idle capacity.**
   - Deferred work is priced at 50% off at OpenAI Batch, Anthropic Message Batches, Gemini Batch and Flex, Bedrock batch and Flex, and Azure OpenAI Global Batch. OpenAI Flex is being wound down.
   - DeepSeek's 2025 off-peak discount ended on 2025-09-05. Its 2026 V4 pricing charges peak hours at 2x off-peak.
   - GPU spot lists 40-82% below on-demand.
   - Utilization: the IEA puts accelerated servers at ~90%; Epoch assumes 71%.
10. **Biggest unknowns:**
    - Fleet-average inference power per GPU and per-GPU idle watts.
    - Measured PUE of liquid-cooled AI halls.
    - The true economic life of the hardware.
    - SemiAnalysis's paywalled TCO inputs.
    - How much the non-energy costs (construction, colocation, network, staff, latency) change with location.

## Table 1. Capex: 8-GPU servers, racks, GPUs

| Item | Price | Scope / unit | Date | Source | Type |
|---|---|---|---|---|---|
| HGX H100 8-GPU, compute node | $270k reference, $256.4k optimized | per server; cluster all-in $318k (ref) or $283k (optimized) per server, excl. storage | 2024-10-03 | [SemiAnalysis, AI Neocloud Playbook](https://newsletter.semianalysis.com/p/ai-neocloud-playbook-and-anatomy) | analyst (public part) |
| H100 server | ~$190k; ~$250k all-in upfront per server for a typical hyperscaler | per 8-GPU server | 2025-08-20 | [SemiAnalysis, H100 vs GB200 NVL72](https://newsletter.semianalysis.com/p/h100-vs-gb200-nvl72-training-benchmarks) | analyst (public part) |
| HGX H100 8-GPU | $240,000 | "modest" spec, Exxact/Supermicro | 2026-01-21 | [CloudRift](https://www.cloudrift.ai/blog/the-true-cost-of-gpu-ownership) | GPU-cloud vendor blog |
| HGX H100 8-GPU, used | $195,000 per node ($24,400/GPU); orderly liquidation $173k | fair market value; node without fabric, racks, installation or support | data Aug 2026; page 2026-10-17 | [American Compute](https://www.amcompute.com/gpu-server-values/h100) | marketplace analyst |
| HGX H100 (Supermicro, Newegg) | $306,672 | last listed price, retrieved 2026-09-21 | 2026-12-01 | [IntuitionLabs guide (PDF)](https://intuitionlabs.ai/pdfs/data-center-gpu-prices.pdf) | aggregator |
| HGX H200 8-GPU | $290,000 | server | 2026-01-21 | [CloudRift](https://www.cloudrift.ai/blog/the-true-cost-of-gpu-ownership) | vendor blog |
| HGX H200 8-GPU | new ~$340k at volume; used $348,500 ($43,600/GPU, "limited sample") | node | data Aug 2026; page 2026-10-17 | [American Compute](https://www.amcompute.com/gpu-server-values/h200) | marketplace analyst |
| DGX B200 | $515,410.43 | Broadberry reseller listing | 2024-10-12 | [Wccftech](https://wccftech.com/nvidia-blackwell-dgx-b200-price-half-a-million-dollars-top-of-the-line-ai-hardware/) | press (reseller list) |
| HGX B200 8-GPU | $375,000 | server | 2026-01-21 | [CloudRift](https://www.cloudrift.ai/blog/the-true-cost-of-gpu-ownership) | vendor blog |
| HGX B200 8-GPU | new $360k-$470k | node | 2026-10-17 | [American Compute](https://www.amcompute.com/gpu-server-values/b200) | marketplace analyst |
| HGX B300 8-GPU | new $400k-$450k | node, no fabric, racks, installation or support | 2026-10-17 | [American Compute](https://www.amcompute.com/gpu-server-values/b300) | marketplace analyst |
| GB200 NVL72 rack | ~$3.1M rack-only; ~$3.9M all-in with networking, storage and other items | per rack, typical hyperscaler | 2025-08-20 | [SemiAnalysis](https://newsletter.semianalysis.com/p/h100-vs-gb200-nvl72-training-benchmarks) | analyst |
| GB200 NVL72 rack | ~$5.9M: $3.4M compute hardware + $2.5M physical infrastructure | per rack, incl. facility share | 2025-11-01 | [Investing.com on Bernstein](https://www.investing.com/news/stock-market-news/how-much-does-a-gw-of-data-center-capacity-actually-cost-4314046) | analyst via press |
| GB300 NVL72 rack | "just under $5.0M" (purchase orders, without in-rack CDU); ~$5.68M deployed | per rack, small orders | 2026-08 | [Wing VC / Data Gravity](https://www.wing.vc/content/how-much-does-an-nvidia-nvl72-cost) | VC blog |
| GB300 NVL72 rack | $4.0M per integrated system (assumption); $4.8M installed with network, storage and integration | per rack | draft 2026-09-04 | [Van Nieuwerburgh, BPEA](https://www.brookings.edu/wp-content/uploads/2026/09/4c_Van-Nieuwerburgh.pdf) | academic (conference draft) |
| 8x RTX PRO 6000 Server Edition server | $105,000 (6.8 kW) | server | 2026-01-21 | [CloudRift](https://www.cloudrift.ai/blog/the-true-cost-of-gpu-ownership) | vendor blog |
| 8x RTX PRO 6000 server, UK retail | from £174,162.53 ex VAT (2x Xeon 6767P, 1 TB, ConnectX-7); from £193,812.53 (2x EPYC 9575F, 1.5 TB, ConnectX-8) | server | live, acc. 2026-12-11 | [Scan 3XS](https://www.scan.co.uk/3xs/enterprise/ai/rtx-pro-servers) | retail list |
| RTX PRO 6000 Server Edition card | $11,989 (Newegg); $13,824.99 (CDW) | per card | undated search snippets | Newegg / CDW (CDW refused automated fetch) | retail, unverified |

Per-GPU price trend:

| GPU | Price per GPU | Date | Source | Type |
|---|---|---|---|---|
| H100/H200 (modeled) | $30,000 (2023), $28,000 (2024), $26,000 (2025) | 2026-08-13 | [Epoch AI, chip performance per dollar](https://epoch.ai/data-insights/chip-performance-per-dollar) | research org (model input) |
| Hopper average | ~$25,000 (derived: $100B revenue from 4M Hopper GPUs through Oct 2025, per Huang) | 2025 | [Epoch AI chip-sales methodology](https://epoch.ai/data/ai-chip-sales-documentation/methodology) | research org citing the CEO |
| H100, used | ~$24,400 per GPU, node basis | Aug 2026 | [American Compute](https://www.amcompute.com/gpu-server-values/h100) | marketplace analyst |
| B200 | $30k-40k standalone (Huang, Mar 2024); Epoch BOM estimate $25k-32k | 2024-2026 | [Epoch AI chip-sales methodology](https://epoch.ai/data/ai-chip-sales-documentation/methodology) | CEO statement + research model |
| GB200 (in NVL72) | $33k-42k per GPU (Epoch); HSBC $36k; SemiAnalysis $44k-49k | 2024-2026 | same | analysts, via Epoch |
| GB300 (in NVL72) | $38k-49k per GPU | 2026 | same | research estimate |
| MI300X / MI355X | $10k-15k / $25k-30k | 2024-2026 | same | press/analyst via Epoch |
| Price-performance | +49%/yr (90% CI 36-66%); doubles every 1.7 years, Q1 2023-Q4 2025 | 2026-08-13 | [Epoch AI](https://epoch.ai/data-insights/chip-performance-per-dollar) | research org |

## Table 1b. Networking, storage and facility shares of capex

| Source | Networking | Storage | Other splits | Basis | Date |
|---|---|---|---|---|---|
| [SemiAnalysis Neocloud Playbook](https://newsletter.semianalysis.com/p/ai-neocloud-playbook-and-anatomy) | non-compute-node share 15% (reference), 9% (optimized) (derived from $318k vs $270k and $283k vs $256.4k per server) | excluded; 2 PB recommended per 1,024 GPUs | networking is "the largest cluster cost driver after compute nodes" | H100 1,024-GPU cluster, excl. facility | 2024-10-03 |
| [Epoch AI, Cottier et al.](https://arxiv.org/abs/2405.21015) | 19% of hardware acquisition cost assumed for server-to-server networking; 17% on average of amortized hardware+energy | n/a | server = 1.64x GPU cost (mean of P100, V100, A100) | frontier training clusters | v2 2025-02-07 |
| [Bernstein via Investing.com](https://www.investing.com/news/stock-market-news/how-much-does-a-gw-of-data-center-capacity-actually-cost-4314046) | ~13% (switches ~3%; DPUs, NICs, copper 2-3% each) | ~1-1.5% (~$20k per rack) | GPUs 39%; mechanical and electrical ~1/3; thermal ~4%; CPUs ~3% | 1 GW campus, capex ~$35B | 2025-11-01 |
| [Epoch AI, 1 GW cost breakdown](https://epoch.ai/data-insights/ai-datacenter-cost-breakdown) | $4.9B of $37.9B upfront = 13% (derived); 19% of IT capex (derived) | not broken out | servers $21.2B (56%), facility $11.4B (30%) (derived) | 1 GW GB200 NVL72 hyperscale campus | 2026-05-14 |
| [Van Nieuwerburgh, BPEA](https://www.brookings.edu/wp-content/uploads/2026/09/4c_Van-Nieuwerburgh.pdf) | external fabric and fiber 10% of rack cost = 5.7% of campus (NVLink is inside the rack price) | 5% of rack cost = 2.8% | facility 26.8%; power infrastructure 4.9%; IT 68.4%; integration 2.8% | 200 MW GB300 NVL72 campus, $8.2B | 2026-09-04 |
| [NVIDIA Q4 FY26 call](https://www.fool.com/earnings/call-transcripts/2026/02/25/nvidia-nvda-q4-2026-earnings-call-transcript) | networking $11B of $62.3B Data Center revenue = ~18% (derived) | n/a | NVIDIA only; excludes third-party switches and optics | quarter to Jan 2026 | 2026-02-25 |
| [IEA Key Questions on Energy and AI](https://www.iea.org/reports/key-questions-on-energy-and-ai) | n/a | n/a | all-in AI DC capex $40k-50k per kW incl. IT; IT ~80% of DC investment 2026-30 | global | 2026-04 |
| [IEA Energy and AI](https://www.iea.org/reports/energy-and-ai) | allocated to servers | allocated to servers | accelerated servers up to $30k/kW; construction $6k (emerging economies) to >$10k (advanced) per kW of IT | global | 2025-04-10 |
| [McKinsey](https://www.mckinsey.com/industries/technology-media-and-telecommunications/our-insights/the-cost-of-compute-a-7-trillion-dollar-race-to-scale-data-centers) | n/a | n/a | 60% ($3.1T) of $5.2T AI DC capex to 2030 goes to "technology developers and designers" (chips, computing hardware) | global to 2030 | 2025-04 |

## Table 2. Power: ratings and measurements

Ratings:

| Item | Max / TDP | Typical or measured | Unit | Year | Source | Type |
|---|---|---|---|---|---|---|
| H100 SXM | up to 700 (configurable) | - | W | 2022- | [NVIDIA H100](https://www.nvidia.com/en-us/data-center/h100/) | vendor |
| H100 NVL (PCIe) | 350-400 (configurable) | - | W | 2023- | same | vendor |
| H200 SXM / H200 NVL | up to 700 / up to 600 (configurable) | - | W | 2024- | [NVIDIA H200](https://www.nvidia.com/en-us/data-center/h200/) | vendor |
| B200 in HGX B200 | configurable up to 1,000 | - | W | 2025 | [HGX B200 PCF summary](https://images.nvidia.com/aem-dam/Solutions/documents/HGX-B200-PCF-Summary.pdf); [Lenovo LP2226](https://lenovopress.lenovo.com/lp2226) | vendor / OEM |
| Blackwell GPU in GB200 | up to 1,200 | - | W | 2025 | [NVIDIA dev blog, Table 2](https://developer.nvidia.com/blog/inside-nvidia-blackwell-ultra-the-chip-powering-the-ai-factory-era/) | vendor |
| B300 in HGX B300 | 1,100 | - | W | 2025-26 | [Lenovo SR680a V4, LP2264](https://lenovopress.lenovo.com/lp2264) | OEM |
| Blackwell Ultra in GB300 | up to 1,400 (NVIDIA); Lenovo lists TGP 1,100 (conflict) | - | W | 2025-26 | NVIDIA dev blog; [Lenovo LP2357](https://lenovopress.lenovo.com/lp2357) | vendor / OEM |
| RTX PRO 6000 Blackwell Server Edition | up to 600, configurable 400-600; Lenovo also sells it capped at 450 | - | W | 2025 | [NVIDIA](https://www.nvidia.com/en-us/data-center/rtx-pro-6000-blackwell-server-edition/); [Lenovo LP2263](https://lenovopress.lenovo.com/lp2263) | vendor / OEM |
| DGX H100 / DGX H200 | 10.2 max (6x3.3 kW PSUs, 4+2) | - | kW | 2022-26 | [DGX H100/H200 user guide](https://docs.nvidia.com/dgx/dgxh100-user-guide/introduction-to-dgxh100.html) | vendor |
| Dell XE9680, 8x H100 | ~11.5 approximate max | rack of 8 servers stays at or under 70 kW "at the highest workloads", ~8.75 kW per server (derived) | kW | 2024 | [Dell infohub](https://www.dell.com/en-us/infohub/articles/poweredge-xe9680-rack-integration); [Dell blog](https://www.dell.com/en-us/blog/be-dell-smart-when-powering-and-cooling-your-ai-factory) | OEM |
| DGX B200 | ~14.3 max | - | kW | 2025-26 | [DGX B200 user guide](https://docs.nvidia.com/dgx/dgxb200-user-guide/introduction-to-dgxb200.html) | vendor |
| DGX B300 | 15 "system max"; 14.5 in the spec table; "~14 kW" on the product page | - | kW | 2025-26 | [DGX B300 user guide](https://docs.nvidia.com/dgx/dgxb300-user-guide/introduction-to-dgxb300.html) | vendor |
| 8x RTX PRO 6000 SE node | - | 9.1 "full load power draw" (SYS-522GA-NRT, SYS-422GL-NR); 8.6 (AS-5126GS-TNRT2) | kW | 2025-26 | [Supermicro SRS-48UAC-RTXPRO](https://www.supermicro.com/en/products/supercluster/srs-48uac-rtxpro) | OEM |
| GB200 NVL72 rack | ~120 | - | kW | 2025-26 | [DGX GB200 user guide](https://docs.nvidia.com/dgx/dgxgb200-user-guide/hardware.html) | vendor |
| GB300 NVL72 rack | up to 142 (NVIDIA); 135 TDP and 155 peak (Lenovo) | 132-140 operating (Supermicro) | kW | 2025-26 | [NVIDIA reference architecture](https://docs.nvidia.com/enterprise-reference-architectures/nvl72-ai-factory/latest/components.html); Lenovo LP2357; [Supermicro datasheet via Cisco](https://www.cisco.com/site/us/en/solutions/global-partners/supermicro/nvidia-gb300-nvl72-ds.html) | vendor / OEM |
| "All-in" power per GPU (host, NICs, network share) | H100 1.37, H200 1.37, B200 1.71, B300 1.9, GB200 1.87, GB300 2.12, MI355X 2.09 | - | kW/GPU | 2026 | [InferenceX](https://inferencex.semianalysis.com/chips/h100) | analyst; pages carry an "unofficial deployment" notice |

Rated power per GPU and the GPUs' share of rated system power (derived): DGX H100 1.275 kW (55%); DGX B200 1.79 kW (56%); DGX B300 1.81-1.875 kW (59-61%); 8x RTX PRO node 1.14 kW (53%); GB200 NVL72 1.67 kW (72%); GB300 NVL72 1.83-1.97 kW (71-76%).

Measurements of average draw against rated power:

| Study | Hardware | Workload | Average vs rated | Idle | Source |
|---|---|---|---|---|---|
| MLPerf Inference v5.1 (Sep 2025), Lenovo SR680a V3, air-cooled | 8x B200 (1,000 W), 2x Xeon 8568Y+ | Llama2-70B Offline / Server, saturated | 10.40 / 10.44 kW at the wall (~1.30 kW per GPU), ~73% of DGX B200's 14.3 kW (derived, cross-vendor) | - | [MLCommons results](https://github.com/mlcommons/inference_results_v5.1) |
| Same round, Lenovo SR780a V3, water-cooled | 8x B200 | Llama3.1-405B Offline / Server; Llama3.1-8B Offline / Server | 9.89 / 9.57 kW; 9.44 / 9.01 kW = 63-69% of 14.3 kW (derived) | - | same |
| MLPerf v5.0 (Apr 2025), Fujitsu PRIMERGY CDI | 8x H100 NVL | Llama2-70B Offline / Server | 4.95 / 4.99 kW at the wall | - | [MLCommons results](https://github.com/mlcommons/inference_results_v5.0) |
| ML.ENERGY v3.0 via Chen et al. (Mar 2026) | H100 SXM, GPU only | decode at batch 1 / batch 128 | ~300 W (43% of TDP) / ~600 W (86%) | the 300 W point has one request running, so it is not idle | [arXiv 2603.17280](https://arxiv.org/html/2603.17280v1) (secondary) |
| ML.ENERGY Benchmark (May 2025, rev. Oct 2025) | A100, H100 | 40 models | LLM draw "much lower" than maximum; TDP-based estimates overstate energy by up to 4.1x | - | [arXiv 2505.06371](https://arxiv.org/html/2505.06371v2) |
| POLCA, Microsoft/UW (ASPLOS 2024) | 8x A100 DGX + Azure production | inference and training | production inference peak at 79% of provisioned power (training 97%); DGX-A100 never above 5.7 of 6.5 kW; GPUs ~60% of server power | A100 ~20% of TDP | [paper](https://foci.uw.edu/papers/asplos24-llmpower.pdf) |
| Splitwise (ISCA 2024) | DGX-H100 | token generation | capping GPU power by over 50% costs almost no latency | - | [arXiv 2311.18677](https://arxiv.org/html/2311.18677v2) |
| Latif et al., Brookhaven (Dec 2024; IEEE Access 2025) | 8x H100 HGX, 2x EPYC 9354 | training and stress | Llama2-13B median 7.92 kW = 78% of 10.2 kW (derived); peak 18% below rating | node idle 1.86 kW (18%) | [arXiv 2412.08602](https://arxiv.org/html/2412.08602v2) |
| LBNL US Data Center Energy Usage Report (Dec 2024) | modeled US AI servers | mixed | 70% of rated (range 60-80%); inference servers busy 40% of the time, training 80% | ~18-20% of rated | [LBNL-2001637](https://eta-publications.lbl.gov/sites/default/files/2024-12/us_data_center_energy_usage_report_lbnl-2001637.pdf) |
| Google, Gemini energy per prompt (Aug 2025) | TPU fleet | median text prompt, May 2025 | 0.24 Wh: accelerators 58%, host CPU and DRAM 25%, idle machines 10%, DC overhead 8% (PUE 1.09) | idle reserve = 10% of energy | [arXiv 2508.15734](https://arxiv.org/html/2508.15734v1) |
| Epoch AI ChatGPT estimate (2025-02-07) | DGX H100 | inference | assumes 70% of peak (from POLCA); ~1,500 W per GPU with overhead | - | [Epoch](https://epoch.ai/gradient-updates/how-much-energy-does-chatgpt-use) |
| DynamoLLM (HPCA 2025) | Azure LLM traces | Conversation / Coding | peak load 1.7x / 2.8x average, so the average is ~59% / ~36% of peak (derived) | - | [arXiv 2408.00741](https://arxiv.org/html/2408.00741v1) |

## Table 3. Depreciation lives (book useful lives of servers and network gear)

| Operator | Asset class | Useful life (old -> new) | Effective | Stated $ effect | Source | Type |
|---|---|---|---|---|---|---|
| Amazon | servers | 3 -> 4 y | 2020-01-01 | 2020: D&A -$2.7B, NI +$2.0B | [FY2020 10-K note](https://www.sec.gov/Archives/edgar/data/1018724/000101872421000004/R9.htm) | 10-K, filed 2021-02-03 |
| Amazon | servers 4 -> 5; networking 5 -> 6 | | 2022-01-01 | 2022: D&A -$3.6B, net loss -$2.8B | [FY2023 10-K](https://www.sec.gov/Archives/edgar/data/1018724/000101872424000008/amzn-20231231.htm) (servers); networking and $ figures from [Hudson Labs](https://www.hudson-labs.com/research/amazon-server-depreciation-amzn) | 10-K + secondary |
| Amazon | servers | 5 -> 6 y | 2024-01-01 | expected +$3.1B operating income; actual D&A -$3.2B, NI +$2.5B | FY2023 10-K; [FY2024 10-K](https://www.sec.gov/Archives/edgar/data/1018724/000101872425000004/amzn-20241231.htm) | 10-K, filed 2024-02-02 and 2025-02-07 |
| Amazon | a subset of servers and networking | 6 -> 5 y | 2025-01-01 | expected -$0.7B operating income; actual D&A +$1.4B, NI -$1.0B. Separately, early retirements: ~$920M accelerated depreciation in Q4 2024, plus ~-$0.6B operating income in 2025 | FY2024 10-K; [FY2025 10-K](https://www.sec.gov/Archives/edgar/data/1018724/000101872426000004/0001018724-26-000004-index.htm) | 10-K, filed 2025-02-07 and 2026-02-06 |
| Microsoft | server equipment | 3 -> 4 y (network 2 -> 4, secondary only) | FY2021 (2020-07-01) | operating income +$2.7B, NI +$2.3B | [FY2021 10-K Note 1](https://www.sec.gov/Archives/edgar/data/789019/000156459021039151/R8.htm) | 10-K, filed 2021-07-29 |
| Microsoft | server and network equipment | 4 -> 6 y | FY2023 (2022-07-01) | operating income +$3.7B, NI +$3.0B | [FY2023 10-K Note 1](https://www.sec.gov/Archives/edgar/data/789019/000095017023035122/R10.htm) | 10-K, filed 2023-07-27 |
| Microsoft | servers and network "two to six years"; buildings 15 -> 25 y | | buildings from FY2027 (2026-07-01) | buildings: "a minimal benefit" to FY27 operating income | [FY2026 10-K copy](https://fortune.com/company-assets/1861/quartr/annual-report-10-k-83e73ff4ec29a490befb68812eb1b111-2026-07-29-20-09-47.pdf); [CFO Dive, 2026-07-30](https://www.cfodive.com/news/microsoft-holds-line-ai-spending-plans/) | 10-K, filed 2026-07-29; buildings change from press coverage of the call |
| Alphabet | servers 3 -> 4; certain network 3 -> 5 | | 2021 | depreciation -$2.6B, NI +$2.0B | [FY2021 10-K note](https://www.sec.gov/Archives/edgar/data/1652044/000165204422000019/R10.htm) | 10-K, filed 2022-02-02 |
| Alphabet | servers and certain network -> 6 y | | 2023 | expected ~-$3.4B; actual depreciation -$3.9B, NI +$3.0B | [Q4 2022 release](https://www.sec.gov/Archives/edgar/data/1652044/000165204423000013/googexhibit991q42022.htm); [Q4 2023 release](https://sec.gov/Archives/edgar/data/1652044/000165204424000014/googexhibit991q42023.htm) | releases, 2023-02-02 and 2024-01-30 |
| Alphabet | servers and network "generally … six years" (unchanged) | | as of 2025-12-31 | - | [FY2025 10-K](https://www.sec.gov/Archives/edgar/data/1652044/000165204426000018/goog-20251231.htm) | 10-K, filed 2026-02-05 |
| Meta | most servers and network | 4 -> 4.5 -> 5 y | Q2 2022, then Q4 2022 | 2022: depreciation -$860M, NI +$693M | [FY2022 10-K note](https://www.sec.gov/Archives/edgar/data/1326801/000132680123000013/R9.htm) | 10-K, filed 2023-02-02 |
| Meta | most servers and network | -> 5.5 y (table: "Five to 5.5 years") | 2025-01-01 | expected ~-$2.9B; actual depreciation -$2.92B, NI +$2.59B | [Q4 2024 release](https://investor.atmeta.com/investor-news/press-release-details/2025/Meta-Reports-Fourth-Quarter-and-Full-Year-2024-Results/default.aspx); [FY2025 10-K](https://www.sec.gov/Archives/edgar/data/1326801/000162828026003942/meta-20251231.htm) | release 2025-01-29; 10-K filed 2026-01-29 |
| Oracle | servers | 4 -> 5 y | FY2023 (2022-06-01) | opex -$434M | [FY2025 10-K policy](https://www.sec.gov/Archives/edgar/data/1341439/000095017025087926/R27.htm) | 10-K |
| Oracle | servers and networking | 5 -> 6 y | FY2025 (2024-06-01) | opex -$733M, NI +$573M | same | 10-K, filed 2025-06-18 |
| Oracle | 6 years; no FY2026 change found | | as of 2026-05-31 | depreciation $7.6B in FY2026 vs $3.9B in FY2025 | [FY2026 10-K copy](https://fortune.com/company-assets/1744/quartr/annual-report-10-k-13b73e9da8dc7704ee6eb61cab54860c-2026-06-22-20-13-49.pdf) | 10-K, filed 2026-06-22 |
| CoreWeave | data-center computing equipment ("Technology equipment 6 years") | 5 -> 6 y | 2023-01-01 | 2023 expenses -$20M | [FY2025 10-K](https://s205.q4cdn.com/133937190/files/doc_financials/2025/q4/CoreWeave-Inc-FY25-10-K-7.pdf); [Q2 2025 10-Q](https://www.sec.gov/Archives/edgar/data/1769628/000114036125032095/R32.htm) | 10-K, filed 2026-03-02 |
| Nebius | "Server and network equipment" | 4.0 -> 5 y | 2026-01-01, prospective | not quantified | [FY2025 20-F Note 1](https://www.sec.gov/Archives/edgar/data/1513845/000110465926052948/R10.htm); [sec-api.io, 2026-11-13](https://sec-api.io/insights/nebius-group-nbis-q3-2026-earnings-980-8m-revenue-38-7bn-rpo-and-a-12bn-to-13bn-2027-outlook-sec-filing-analysis) (says it was applied) | 20-F, filed 2026-04-30; secondary |
| Lambda | - | 5 y (reported) | - | - | [SiliconANGLE, 2025-11-22](https://siliconangle.com/2025/11/22/resetting-gpu-depreciation-ai-factories-bend-dont-break-useful-life-assumptions/) | press only; no filing found |
| Model lives used in TCO studies | | Epoch 1 GW: IT 5 y (sensitivity 3 and 7), facility 14 y; BPEA: IT 6 y (sensitivity 3), other assets 20 y; CloudRift 4 y; Wing VC 5 y | | | see Table 6 | research / blogs |

Derived: straight-line depreciation charges 1/life of cost per year, so 25% at 4 years, 20% at 5 and 16.7% at 6. Going from 6 years to 3 doubles the annual charge. In Epoch's 1 GW model that moves annual TCO from $8.5B to $12B (3 y) or $7B (7 y).

## Table 4. Rental prices ($/GPU-hour)

Per-GPU prices for 8-GPU instances are the instance price ÷ 8 (derived).

| GPU | Provider / index | $/GPU-hr | Terms | Date | Source | Type |
|---|---|---|---|---|---|---|
| H100 | Silicon Data SDH100RT (neocloud) | 3.19 | daily index; neoclouds and marketplaces | 2026-12-10 | [Silicon Data](https://www.silicondata.com/products/silicon-index/h100) | index publisher |
| H100 / B200 | Silicon Data | 1.96 -> 3.08 / 4.59 -> 7.21 (both +57%) | year on year | 2025-11-28 -> 2026-11-29 | [Silicon Data blog, 2026-12-01](https://www.silicondata.com/blog/gpu-rents-outrun-forward-curve-h100-b200) | index publisher |
| H200 / B200 / B300 / A100 | Silicon Data | 3.69 / 7.68 / 9.03 / 1.75 | neocloud | 2026-12-10 | [Silicon Data](https://www.silicondata.com/products/silicon-index/h100) | index publisher |
| H100 | Silicon Data hyperscaler on-demand index | 7.40-7.52 | on-demand | 2026-03-01 -> 04-20 | [Silicon Data blog, 2026-04-27](https://www.silicondata.com/blog/h100-hyperscaler-index-april-2026) | index publisher |
| H100 SXM / H200 / B200 / B300 / RTX PRO 6000 / A100 | Ornn OCPI | 2.93 / 6.55 / 8.56 / 10.98 / 1.52 / 0.97 | transacted neocloud on-demand deals | settled 2026-12-10 | [Ornn](https://data.ornn.com/) | index publisher |
| H100 | SemiAnalysis spot-contract composite | 6.62 (2H 2023) -> 2.80 (Mar 2026); B200 3.68 (Apr 2026) | weighted; hyperscalers weighted most | monthly | [SemiAnalysis GPU index](https://gpu-index.semianalysis.com/) | analyst |
| H100 | SemiAnalysis 1-year contract index | ~1.70 (Oct 2025) -> ~2.35 (Mar 2026) | 1-year contracts | 2026-04-02 | [SemiAnalysis](https://newsletter.semianalysis.com/p/the-great-gpu-shortage-rental-capacity) | analyst; detail paywalled |
| H100 | AWS p5.48xlarge | 6.88 ($55.04 per instance-hr) | on-demand, us-east-1, Linux | live | [AWS price file](https://b0.p.awsstatic.com/pricing/2.0/meteredUnitMaps/ec2/USD/current/ec2-ondemand-without-sec-sel/US%20East%20(N.%20Virginia)/Linux/index.json) | vendor |
| H100 | AWS p5.48xlarge before the June 2025 cut | 12.29 ($98.32 per instance-hr) | on-demand until 2025-05-31 | snapshot 2024-07-20 | [Vantage via Wayback](https://web.archive.org/web/20240720181730/https://instances.vantage.sh/aws/ec2/p5.48xlarge) | third party, from AWS data |
| H200 / B200 / B300 / RTX PRO 6000 | AWS p5e and p5en / p6-b200 / p6-b300 / g7e.48xlarge | 7.91 / 14.24 / 17.80 / 4.14 | on-demand, us-east-1 | live | same AWS file | vendor |
| H100 / H200 / B200 / B300 / GB200 | AWS Capacity Blocks | 5.97 / 6.87 (p5e), 7.90 (p5en) / 14.21 / 16.15 / 10.58 (u-p6e-gb200, Dallas Local Zone) | short reserved blocks; dynamic pricing | live; next update Jan 2027 | [AWS Capacity Blocks](https://aws.amazon.com/ec2/capacityblocks/pricing/) | vendor |
| H100 | Azure ND96isr H100 v5 | pay-as-you-go 12.29 / spot 2.27 / 1-yr RI 7.87 / 3-yr RI 5.40 | eastus, eastus2 | PAYG effective 2023-12-01; spot 2026-01-01 | [Azure Retail Prices API](https://prices.azure.com/api/retail/prices) | vendor |
| H200 | Azure ND96isr H200 v5 | 10.60 / 1-yr 5.82 / 3-yr 5.28 | eastus2 | RI effective 2026-08-01 | same | vendor |
| GB200 | Azure ND128isr GB200 v6 (4 GPUs per VM) | 27.04 / 1-yr 17.31 / 3-yr 11.90 | eastus, eastus2 | | same | vendor |
| H100 | GCP a3-highgpu-8g | on-demand 11.06 / Spot 6.59 / DWS Flex-start 4.79 / Calendar 5.20 / 1-yr CUD 7.67 / 3-yr CUD 4.86 | us-central1 | live | [GCP](https://cloud.google.com/products/compute/pricing/accelerator-optimized) | vendor |
| H200 | GCP a3-ultragpu-8g | 10.60 / 6.36 / 5.30 / 7.42 / 7.31 / 4.65 | us-central1 | live | same | vendor |
| B200 | GCP a4-highgpu-8g | on-demand "N/A"; Spot 5.45 / Flex-start 8.06 / Calendar 11.28 / 1-yr 11.12 / 3-yr 7.09 | us-central1 | live | same | vendor |
| RTX PRO 6000 | GCP g4-standard-384 | on-demand 4.50 / Spot 1.74 / 3-yr 1.98 | us-central1 | live | same | vendor |
| H100 / H200 / B200 / B300 / GB200 / GB300 / RTX PRO 6000 | OCI | 10 / 10 / 14 / 15 / 16 / 18 / 4.50 | pay-as-you-go, per GPU | API lastUpdated 2026-12-10 | [OCI price list](https://www.oracle.com/cloud/price-list/) | vendor |
| H100 / H200 / B200 / B300 / GB200 / RTX PRO 6000 | CoreWeave | 8.07 / 8.14 / 14.38 / 18.80 / 13.77 / 4.90 | on-demand | undated | [CoreWeave](https://www.coreweave.com/pricing) | vendor |
| H100 SXM / B200 | Lambda | 4.59 / 7.69 (8x on-demand); 1-Click Clusters 5.54-6.16 / 8.87-9.86 | | undated | [Lambda](https://lambda.com/pricing) | vendor |
| H100 / H200 / B200 / B300 / RTX PRO 6000 | Nebius | on-demand 4.50 / 5.40 / 8.50 / 9.50 / 1.80; spot "from" 0.79 (H100, H200, RTX PRO 6000), 0.99 (B200, B300) | spot price is dynamic | undated | [Nebius](https://nebius.com/prices) | vendor |
| H100 / H200 / B200 / B300 | Crusoe | 4.50 / 5.40 / 8.50 / 9.90 | on-demand | undated | [Crusoe](https://www.crusoe.ai/cloud/pricing) | vendor |
| H100 / H200 / B200 | Together | preemptible 2.00 / 3.00 / 4.65; on-demand 3.99 / 5.99 / 9.29; reserved 31-90 days 3.45 / 4.15 / 7.99 | | undated | [Together](https://www.together.ai/pricing) | vendor |
| H100 SXM / H200 / B200 / RTX PRO 6000 | RunPod | Secure Cloud 4.39 / 5.29 / 8.99 / 2.69; Community Cloud 2.69 / 3.59 / 5.98 / 1.69 | on-demand | updated 2026-12-03 | [RunPod](https://www.runpod.io/pricing) | vendor |
| H100 SXM / H200 / B200 / RTX PRO 6000 | Vast.ai unrented listings | on-demand medians 3.33 / 4.96 / 7.74 / 1.58; interruptible min-bid medians 1.92 / 1.58 / 7.50 / 0.80 (derived; n = 16 / 12 / 21 / 64) | marketplace snapshot | 2026-12-11 | [Vast API](https://console.vast.ai/api/v0/bundles/) | marketplace data |
| Owned TCO, not rent: H100 / H200 / B200 / B300 / GB200 / GB300 / MI355X / RTX 6000 Pro | SemiAnalysis AI Cloud TCO model | owned at large hyperscaler volume 1.17 / 1.22 / 1.73 / 2.26 / 1.86 / 2.31 / 1.50 / 0.68; "retail" tier 2.00 / 2.90 / 3.70 / 4.25 / 4.00 / 5.00 / - / - | July 2026 pricing surveys | 2026 | [InferenceX chip pages](https://inferencex.semianalysis.com/chips/h100) | analyst |

Trend, 2023 to 2026:
- **2023:** H100 on-demand went "over $8"/hr, and 3-5 year reservations ran $4+/hr ([Latent Space, 2024-10-10](https://www.latent.space/p/gpu-bubble); press).
- **AWS p5:** $98.32/hr ($12.29/GPU) from its 2023 launch, then $55.04 from 2025-06-01, a 44% cut (derived).
- **SemiAnalysis composite:** $6.62 (2H 2023), falling to a $2.79-2.90 band from July 2025.
- **Silicon Data neocloud H100:**
  - $2.37 on 2025-05-27 ([IEEE Spectrum](https://spectrum.ieee.org/gpu-prices); this was before Silicon Data revised its method).
  - $2.13-2.26 in Aug-Sep 2025.
  - $1.96 on 2025-11-28.
  - $3.19 on 2026-12-10.
- **Hyperscaler H100 quarterly medians** ([Silicon Data, 2026-07-31](https://www.silicondata.com/blog/h100-rental-prices-by-region-q3-2026)):
  - US East went from ~$7.25 (Q1 2025) to ~$5.40, and Asia-Pacific from ~$10.40 to ~$4.80.
  - The hyperscaler-to-neocloud multiple fell from 3-4.5x to ~2-2.5x.
- **2026 reversal:** CoreWeave said on its Q3 2026 call (2026-11-10) that prior-generation pricing rose "30 to 50% quarter over quarter" ([Silicon Data, 2026-11-16](https://www.silicondata.com/blog/hopper-ampere-gpu-rents-coreweave-repricing)).

## Table 5. PUE (and WUE where given)

| Scope | PUE (WUE, L/kWh IT) | Year / period | Basis | Source | Type |
|---|---|---|---|---|---|
| Uptime global survey | 1.56 | 2024 survey | self-reported annual figure for the largest DC, n=526 | [GDCS 2024](https://datacenter.uptimeinstitute.com/rs/711-RIA-145/images/2024.GlobalDataCenterSurvey.Report.pdf) | survey |
| Uptime | 1.54 weighted; built in the last 5 years 1.48; sites of 20 MW and up 1.44 | 2025 survey | self-reported annual figure for "your data center", n=681 | [GDCS 2025](https://datacenter.uptimeinstitute.com/rs/711-RIA-145/images/2025.Annual.Survey.Report.pdf?version=0) | survey |
| Uptime | 1.52 per facility; largest DCs 1.45; capacity-weighted 1.36 | 2026 survey | self-reported annual, n=644 | [GDCS 2026](https://datacenter.uptimeinstitute.com/rs/711-RIA-145/images/UptimeInstitute.GlobalDataCenterSurvey.2026.pdf?version=0); [Update 518](https://intelligence.uptimeinstitute.com/resource/growing-pue-advantage-larger-data-centers) | survey |
| EU, DCs of 500 kW and up | 1.36 (national range 1.15-1.66); WUE 0.58 (range 0.07-1.28) | CY2024 | reported, energy-weighted; 681 sites for PUE, 458 for WUE | [COM(2026) 500, Council ST 13443/26](https://data.consilium.europa.eu/doc/document/ST-13443-2026-INIT/en/pdf) | regulator |
| US, all DCs | 1.4 (1.6 in 2014); 1.15-1.35 projected for 2028; WUE ~0.36, rising to 0.45-0.48 | 2023 | modeled | [LBNL, Dec 2024](https://eta-publications.lbl.gov/sites/default/files/2024-12/us_data_center_energy_usage_report_lbnl-2001637.pdf) | government lab |
| Global | 1.41, falling to 1.29 by 2030 (Base Case) | 2024 -> 2030 | modeled | [IEA Energy and AI](https://www.iea.org/reports/energy-and-ai) | IEA |
| Best hyperscale vs older/enterprise | ~1.1-1.2 vs 1.5-1.7 | 2026 | IEA characterization | [IEA Key Questions](https://www.iea.org/reports/key-questions-on-energy-and-ai) | IEA |
| Google fleet | 1.09 (2024), 1.09 (2025); 1.10 in 2021-23 | calendar year, trailing 12 months | measured; all owned sites; all overhead | [2026 Environmental Report](https://sustainability.google/files/google-2026-environmental-report.pdf); [efficiency page](https://datacenters.google/efficiency/) | company |
| Microsoft owned fleet | 1.16 (FY24), 1.17 (FY25); WUE 0.30 -> 0.27 | fiscal year, July-June | sites owned and operating for 12 months | [Microsoft efficiency page](https://datacenters.microsoft.com/sustainability/efficiency/) | company |
| Microsoft by region, FY25 | Americas 1.16 (WUE 0.34); EMEA 1.16 (0.03); APAC 1.28 (0.25) | FY25 | same | same | company |
| Meta | 1.08 (flat since 2022); WUE 0.19 (0.18 in 2023) | 2024 | annual; WUE counts water withdrawn | [2025 Environmental Data Index](https://sustainability.atmeta.com/asset/2025-environmental-data-index) | company |
| AWS global | 1.15 (2024, WUE 0.15); 1.14 (2025, WUE 0.12) | calendar year | WUE counts water withdrawn | [2024 AWS summary](https://sustainability.aboutamazon.com/2024-amazon-sustainability-report-aws-summary.pdf); [AWS page](https://aws.amazon.com/sustainability/) | company |
| AWS by region | Spain 1.06, Melbourne 1.07, Stockholm 1.09, Ireland 1.10, Oregon 1.12, N. Virginia 1.15, Cape Town 1.19, UAE 1.25, Tokyo 1.25, Tel Aviv 1.27, Singapore 1.30, Bahrain 1.33, Mumbai 1.40, Hyderabad 1.43; WUE Stockholm 0.02, Virginia 0.06, Tokyo 1.22, Singapore 1.57 | 2025 | site fact sheets | e.g. [Singapore](https://sustainability.aboutamazon.com/aws-sustainability-fact-sheets/aws-fact-sheet-singapore.pdf), [Sweden](https://sustainability.aboutamazon.com/aws-sustainability-fact-sheets/aws-fact-sheet-sweden.pdf) | company |
| "Public cloud average" vs on-premises enterprise | 1.25 vs 1.63 | 2024 | IDC estimate, quoted by AWS | 2024 AWS summary | analyst |
| Nebius (GPU cloud) | portfolio 1.25; Finland-1 annual 1.20 (best month 1.15); France-1 (colocation) 1.23; Finland-1 WUE 0.018 | 2025 | annual, IT-load-weighted; commissioning months excluded | [Nebius 2025 Sustainability Report](https://assets.nebius.com/assets/79cf11ba-bb23-4cb8-802e-21dc155be31c/Nebius%202025%20Sustainability%20Report.pdf) | company |
| Earlier capacity cases (SemiAnalysis) | colocation "~1.4+"; new GPU-cloud facilities ~1.25 | 2023 | analyst | [SemiAnalysis](https://newsletter.semianalysis.com/p/gpu-cloud-economics-explained-the) | analyst |
| Liquid-cooled GB200/GB300 halls (Fairwater, CoreWeave, Stargate Norway, Vertiv RD020) | not published | - | - | see notes | - |

## Table 6. Published estimates of power's share of GPU cost

| Source | Energy share | Share of what | Key assumptions | Date | Type |
|---|---|---|---|---|---|
| [Epoch AI, Cottier et al.](https://arxiv.org/html/2405.21015v2) | 9% on average (varies by model); 2-6% of total development cost incl. staff | amortized hardware capex + energy of frontier final training runs | average industrial electricity price in the publication year; PUE 1.1 (hyperscaler) or 1.25; GPU average power 75% of TDP (TPU 43%); hardware value falls 0.14 orders of magnitude per year | v2 2025-02-07 | research paper |
| [Epoch AI, Michael & Cottier](https://epoch.ai/data-insights/ai-datacenter-cost-breakdown) | ~7% (derived: $594M of $8.51B per year); ~5% with a 3-yr IT life, ~8.5% with 7 yr (derived) | annual TCO of a 1 GW GB200 NVL72 hyperscale campus | 8.34 c/kWh (EIA industrial 2024); PUE 1.14; utilization 71%; IT life 5 yr; facility 14 yr; WACC of the computer services industry | 2026-05-14 | research data insight |
| [SemiAnalysis, GPU cloud economics](https://newsletter.semianalysis.com/p/gpu-cloud-economics-explained-the) | all hosting (colocation incl. power) 21% (derived: $1,871 vs $7,025 capital per month) | monthly TCO of an HGX H100 server | 13% debt; all-in $1.525/GPU-hr; other inputs paywalled | 2023-12-04 | analyst |
| [SemiAnalysis, 100k H100 clusters](https://newsletter.semianalysis.com/p/100000-h100-clusters-power-network) | electricity $123.9M/yr against >$4B server capex = 3.1% of capex per year; ~13% of (5-yr straight-line server depreciation + electricity) (both derived) | server capex only (no facility, network or financing) | 150 MW critical IT; 1.59 TWh/yr (implies PUE ~1.21, derived); $0.078/kWh | 2024-06-17 | analyst |
| [SemiAnalysis InferenceX TCO tiers](https://inferencex.semianalysis.com/chips/h100) | not published; ~6-12% in the derived illustration below | owned TCO per GPU-hr: H100 $1.17 ... GB300 $2.31 | "server capex, power, colocation and cost of capital"; July 2026 pricing surveys; inputs not public | 2026 | analyst dashboard |
| [Bernstein via Investing.com](https://www.investing.com/news/stock-market-news/how-much-does-a-gw-of-data-center-capacity-actually-cost-4314046) | ~$1.3B/yr electricity, "the largest" operating cost; = 3.7% of capex per year (derived) | 1 GW campus, capex ~$35B | $0.15/kWh | 2025-11-01 | analyst via press |
| [Wing VC / Data Gravity](https://www.wing.vc/content/how-much-does-an-nvidia-nvl72-cost) | 5 years of electricity ~$1.1M, "under a fifth of deployed capex" ($5.68M); "the five-year facility bill is 18-26% of total cost" | GB300 NVL72 rack | $0.05-0.15/kWh; colocation ~$196/kW-month; 5-yr straight line; $2.56-2.88 per utilized GPU-hr at 80-90% utilization, $3.84 at 60% | 2026-08 | VC blog |
| [CloudRift](https://www.cloudrift.ai/blog/the-true-cost-of-gpu-ownership) | 11.7% H100, 10.8% H200, 11.6% B200, 16.0% RTX PRO 6000 SE (derived from its per-hour lines); colocation another 16.9% (H100) | 8-GPU server run cost per hour | 13.41 c/kWh (US commercial, Nov 2025); PUE 1.3; colocation $185/kW-month; 4-yr life, 20-30% residual (50% for RTX); 20% APR; 100% utilization | 2026-01-21 | GPU-cloud vendor blog |
| [IEA Key Questions on Energy and AI](https://www.iea.org/reports/key-questions-on-energy-and-ai) | "a small share" (no number) | total costs of a data centre | capex $40k-50k/kW | 2026-04 | intergovernmental |
| [IEA Energy and AI](https://www.iea.org/reports/energy-and-ai) | no share given; shifting load by overbuilding servers costs ~$700 per MWh shifted | accelerated servers | servers up to $30k/kW; ~90% utilization | 2025-04-10 | intergovernmental |
| [Van Nieuwerburgh, BPEA](https://www.brookings.edu/wp-content/uploads/2026/09/4c_Van-Nieuwerburgh.pdf) | not given | required revenue $5.5 per installed GPU-hr (6-yr IT life), $8.8 (3-yr) | 10% return; 50% operating margin; PUE 1.2; 100% utilization | draft 2026-09-04 | academic |
| McKinsey (2025), a16z (2023), Uptime, Lazard, Dell'Oro | no energy share found | see notes | | | |

### Derived illustration: energy cost per GPU-hour and what cheaper power saves

Inputs are SemiAnalysis's all-in power per GPU, PUE 1.2, and load at 100% (upper bound) or 70% (LBNL/Epoch anchor) of that power. This is arithmetic for orientation only. SemiAnalysis's TCO already includes power at an unstated price, and actual inference draw varies (Table 2).

| GPU | All-in kW | Energy $/GPU-hr at 3 / 8.34 / 15 c/kWh, 100% load | Same at 70% load | Energy share of owned TCO at 8.34 c (100% / 70%) | Saving from 8.34 c to 3 c as share of owned TCO (100% / 70%) |
|---|---|---|---|---|---|
| H100 | 1.37 | 0.049 / 0.137 / 0.247 | 0.035 / 0.096 / 0.173 | 11.7% / 8.2% | 7.5% / 5.3% |
| H200 | 1.37 | 0.049 / 0.137 / 0.247 | 0.035 / 0.096 / 0.173 | 11.2% / 7.9% | 7.2% / 5.0% |
| B200 | 1.71 | 0.062 / 0.171 / 0.308 | 0.043 / 0.120 / 0.215 | 9.9% / 6.9% | 6.3% / 4.4% |
| B300 | 1.90 | 0.068 / 0.190 / 0.342 | 0.048 / 0.133 / 0.239 | 8.4% / 5.9% | 5.4% / 3.8% |
| GB200 | 1.87 | 0.067 / 0.187 / 0.337 | 0.047 / 0.131 / 0.236 | 10.1% / 7.0% | 6.4% / 4.5% |
| GB300 | 2.12 | 0.076 / 0.212 / 0.382 | 0.053 / 0.149 / 0.267 | 9.2% / 6.4% | 5.9% / 4.1% |

Against rental prices, energy at 8.34 c is 3.0-4.3% of the H100 neocloud index ($3.19) and 1.6-2.2% of the B200 index ($7.68) (derived). Colocation, which is priced per kW of capacity whether or not it is used, costs more per hour than the energy itself. At $185-196 per kW-month it is $0.25-0.27 per kW-hour of capacity: $0.35-0.37 per GPU-hr for an H100 (30-31% of owned TCO) and $0.43-0.46 for a B200 (25-27%) (derived; CloudRift and Wing VC/Encor rates). Construction cost also varies by place, from $6k/kW of IT in some emerging economies to over $10k in advanced ones (IEA 2025). So a cheap-energy site can save more on facility cost than on electricity, if one is available there.

## Table 7. Batch, off-peak and spare-capacity discounts

| Provider | Product | Discount | Terms | Available now? | Source |
|---|---|---|---|---|---|
| OpenAI | Batch API | 50% | 24-hour window | yes | [guide](https://developers.openai.com/api/docs/guides/batch.md) |
| OpenAI | Flex processing | Batch rates (~50%) | slower; returns 429 at no charge when capacity is short | being wound down: not on GPT-6.2 Astra/Sol or future models; no end date | [guide](https://developers.openai.com/api/docs/guides/flex-processing.md) |
| OpenAI | Background-mode completion windows | 30% off (2-hour), 40% off (8-hour) | Responses API | yes | same |
| OpenAI | Fast (renamed from Priority 2026-07-30) / Ultrafast | premium: ~2x Standard on new models (gpt-4o 1.7x); Ultrafast ~6x | | yes | [pricing](https://developers.openai.com/api/docs/pricing.md) |
| Anthropic | Message Batches | 50% | most finish in under 1 hour; expire at 24 hours; up to 100k requests or 256 MB | yes | [docs](https://platform.claude.com/docs/en/build-with-claude/batch-processing) |
| Google | Gemini API Batch / Flex / Priority | Batch -50%; Flex -50% (synchronous); Priority ~1.8x | Batch launched 2025-07-07; Flex and Priority 2026-04-02 | yes | [pricing](https://aistudio.google.com/docs/pricing); [Batch launch](https://developers.googleblog.com/en/scale-your-ai-workloads-batch-mode-gemini-api/); [Flex/Priority](https://blog.google/innovation-and-ai/technology/developers-tools/introducing-flex-and-priority-inference/) |
| Google | Vertex AI batch for Gemini | 50% | most finish within 24 hours of starting; up to 72 hours in queue | yes | [docs](https://docs.cloud.google.com/vertex-ai/generative-ai/docs/multimodal/batch-prediction-gemini) |
| AWS | Bedrock batch / Flex / Priority | batch -50% on select models; Flex -50%; Priority +75% | | yes | [pricing](https://aws.amazon.com/bedrock/pricing/) |
| Azure | Azure OpenAI Global Batch | 50% vs Global Standard | 24-hour target; separate quota | yes | [docs, updated 2026-06-05](https://learn.microsoft.com/en-us/azure/ai-foundry/openai/how-to/batch) |
| DeepSeek | Off-peak discount (2025) | V3 -50%, R1 -75% | 16:30-00:30 UTC daily | **ended 2025-09-05 16:00 UTC** | [DeepSeek V3.1 notice](https://api-docs.deepseek.com/news/news250821); Reuters via [The News](https://thenews.com.pk/latest/1286953-chinese-ai-deepseek-cuts-off-peak-pricing-for-developers-by-up-to-75) |
| DeepSeek | V4 peak / off-peak (2026) | off-peak = 50% of peak (peak is a 2x surcharge) | peak 01:00-04:00 and 06:00-10:00 UTC, Mon-Fri; weekends and Chinese holidays off-peak | **yes** | [pricing](https://api-docs.deepseek.com/quick_start/pricing); [TNW, 2026-07-01](https://thenextweb.com/news/deepseek-peak-hour-api-surcharge-v4-price-war) |
| AWS GPUs | Spot | below on-demand: p5 57-74%, p5en 67-76%, p6-b200 79-82%, g7e 68-82% | Spot Instance Advisor; data Last-Modified 2026-03-20 | | [advisor JSON](https://spot-bid-advisor.s3.amazonaws.com/spot-advisor-data.json) |
| Azure GPUs | Spot | H100 v5 81.5% below pay-as-you-go (derived); H200 and GB200 spot meters equal pay-as-you-go | eastus | | Azure Retail Prices API |
| GCP GPUs | Spot / DWS Flex-start | A3 High -40% / -57%; A3 Ultra -40% / -50% (derived) | us-central1 | | GCP |
| Microsoft, Amazon, Google (IEA) | spare capacity | "discounts of up to 90%" for interruptible use | | | [IEA Energy and AI](https://www.iea.org/reports/energy-and-ai), Sec. 2.6 |

### Utilization: published figures, and what each measures

- **IEA Energy and AI** (2025-04-10), Box 2.9: "the utilisation rate of accelerated servers is much higher than conventional servers, reaching around 90%". This is a server utilization rate; the IEA does not define it further. acc. 2026-12-11.
- **Epoch AI 1 GW model** (2026-05-14): "The utilization rate is 71% based on the average of four estimates collected by Tyler Norris." This is used as the average power or load factor in the electricity calculation. acc. 2026-12-11.
- **IEA Key Questions** (2026-04): data centres have "relatively high load factors, in the order of 75-90%". EPRI found hyperscale facilities "operated at an average annual capacity factor of 75% of their grid-connected capacity, compared with 57% across smaller co-location facilities". These measure power against the grid connection, not GPU busy time. acc. 2026-12-11.
- **LBNL** (Dec 2024): inference servers are modeled as busy 40% of the time, training servers 80% (Table 2). acc. 2026-12-11.
- **Alibaba, Aegaeon** (SOSP 2025, production Model Studio): "allocating 17.7% of our GPUs to serve only 1.35% of requests" (figure labels: 17.7% of 30K GPUs, 1.35% of 167.6M requests). Per-instance GPU utilization rose "from an average of 13.3%∼33.9% to 48.1%" after pooling; the metric is not defined and is not MFU. H20 GPUs needed fell from 1,192 to 213. [PDF](https://ennanzhai.github.io/pub/sosp25-aegaeon.pdf); acc. 2026-12-11.
- **DynamoLLM** (HPCA 2025, a week of Azure traces): peak load is ≈1.7x average for conversation and 2.8x for coding. A fleet sized for peak would therefore average ~59% / ~36% (derived), which the paper calls "heavy underutilization". [arXiv](https://arxiv.org/html/2408.00741v1); acc. 2026-12-11.
- **POLCA** (ASPLOS 2024): inference clusters have ~21% cluster-level power headroom against ~3% for training. This is power, not compute. [arXiv](https://arxiv.org/abs/2308.12908); acc. 2026-12-11.
- **Google Gemini energy paper** (Aug 2025): idle machines held for traffic spikes and failover are 10% of per-prompt energy. [arXiv](https://arxiv.org/html/2508.15734v1); acc. 2026-12-11.
- **Cast AI, via [TechRadar, 2026-04-21](https://www.techradar.com/pro/5-utilization-is-a-math-fail-millions-of-gpus-worth-billions-are-mostly-sitting-idle-report-finds):** average GPU utilization of 5% across Kubernetes clusters; the metric is undefined (press only). **VB Pulse** ([VentureBeat, 2026-10-23](https://venturebeat.com/ai/ai-bubble-update-79-of-companies-say-their-gpus-sit-idle-at-least-half-the-time-yet-most-plan-new-ai-platforms)): 79% of 218 companies say their GPUs are busy half the time or less (self-reported, enterprise). acc. 2026-12-11.
- **Rental market** (SemiAnalysis, 2026-04-02): on-demand capacity is "sold out across all GPU types". Capacity is nearly fully rented in 2026, but that says nothing about compute use inside it. acc. 2026-12-11.
- No public figure for production inference MFU was found.

## Per-claim notes

### Capex

- **SemiAnalysis, "AI Neocloud Playbook and Anatomy"** (Patel, Nishball; pub. 2024-10-03; acc. 2026-12-11; [link](https://newsletter.semianalysis.com/p/ai-neocloud-playbook-and-anatomy)). This is the public part; the economics sections are paywalled.
  - Compute node cost is cut from $270k to $256.4k.
  - Reference design: "the all-in cost for the cluster comes up to ~$318k per compute server (excluding storage)". Optimized design: "$283k per compute server (also excluding storage)".
  - Networking is "the largest cluster cost driver after compute nodes".
  - Storage: 2 PB for 1,024 GPUs. "Most of the storage cost is in the storage software license."
  - NVIDIA software MSRP is "$4,500 per GPU per year".
  - Reliability: a top operator sees a "mean time between failures of 7 days for a cluster that has 512 H100s".
- **SemiAnalysis, "H100 vs GB200 NVL72 Training Benchmarks"** (pub. 2025-08-20; acc. 2026-12-11; [link](https://newsletter.semianalysis.com/p/h100-vs-gb200-nvl72-training-benchmarks)).
  - "The price of an H100 server has dropped somewhat in the past 18 months to around $190k per server."
  - "the total upfront capital cost per server comes up to $250k for a typical hyperscaler."
  - GB200: "the rack scale server alone costs $3.1M for a typical hyperscaler." "Including networking, storage and other items, all in cost comes up to about $3.9M per rack."
  - "TCO for the GB200 NVL72 is about 1.6x higher than TCO for the H100", with "Opex per GPU ... not that much higher than that of the H100".
  - It assumes $1.42/hr/GPU for H100, excluding rental margin.
- **CloudRift, "The True Cost of GPU Ownership"** (pub. 2026-01-21; acc. 2026-12-11; [link](https://www.cloudrift.ai/blog/the-true-cost-of-gpu-ownership)). The vendor sells GPU cloud capacity. See Table 6 for its capex, power and run-cost lines. "We assume a 4-year useful life with a 10-20% salvage value at the end of life." On hyperscalers: "true run costs could be 30-50% lower than what we estimate here."
- **American Compute, GPU server values** (Rack Report Oct 2026, data through Aug 2026; page 2026-10-17; acc. 2026-12-11; [H100](https://www.amcompute.com/gpu-server-values/h100), [H200](https://www.amcompute.com/gpu-server-values/h200), [B200](https://www.amcompute.com/gpu-server-values/b200), [B300](https://www.amcompute.com/gpu-server-values/b300)).
  - Scope: "Whole node in a standard configuration (CPUs, memory, storage, node NICs; no fabric, racks, installation or support)." "Indicative, not an appraisal."
  - H200: new nodes at ~$340k sit below used listings because new supply is scarce.
  - B200: "New, a node ran $360K-$470K in the October 2026 Rack Report."
  - B300: "No used HGX B300 sales exist yet to put a dollar figure on it."
  - H100 residual forecasts for deals signed in 2026, as % of original price: 12-month term 11-42%, 36-month term 2-6%. Today's H100 node value is "58% of an original price estimated from the GPU list price".
- **DGX B200 listing** (Wccftech, pub. 2024-10-12; acc. 2026-12-11; [link](https://wccftech.com/nvidia-blackwell-dgx-b200-price-half-a-million-dollars-top-of-the-line-ai-hardware/)): "The listing at Broadberry has put a price tag of $515,410.43 on the Blackwell DGX B200 AI system." NVIDIA publishes no official DGX/HGX list price. I found no primary DGX H100 launch price.
- **Wing VC / Data Gravity, "How Much Does an NVIDIA NVL72 Cost?"** (Chris Zeoli; pub. 2026-08; acc. 2026-12-11; [link](https://www.wing.vc/content/how-much-does-an-nvidia-nvl72-cost)).
  - "recent purchase orders put it at just under $5.0M without an in-rack CDU". "the 72 GPU modules alone are ~$3.4M". Compute trays are ~87% of rack value.
  - Media estimates are $6-6.5M (GB300) and $2.8-3.4M (GB200, Tom's Hardware); Barron's gives ~$3M (GB200). In-rack liquid cooling is ~$49,860 per GB300 rack (Morgan Stanley via Tom's Hardware).
  - "The purchase price of an NVL72 tells you surprisingly little about the cost of the compute it produces."
- **Bernstein, as reported by Investing.com** (pub. 2025-11-01; acc. 2026-12-11; [link](https://www.investing.com/news/stock-market-news/how-much-does-a-gw-of-data-center-capacity-actually-cost-4314046)).
  - "Building one gigawatt of AI data center capacity costs around $35 billion, according to Bernstein's analysis", against NVIDIA's own $50-60B.
  - GPUs 39%; networking ~13%; storage ~1-1.5%; mechanical and electrical close to one third; thermal ~4%.
  - "Power is the largest, with a gigawatt-scale site consuming about $1.3 billion in electricity annually at $0.15 per kWh."
  - This is secondary coverage of a paywalled note. Later coverage cites Bernstein ranges of $34.6-39.5B per GW by architecture (not verified).
- **Van Nieuwerburgh, "Financing the AI Buildout"** (BPEA conference draft, dated 2026-09-04, conference 2026-09-24/25; acc. 2026-12-11; [PDF](https://www.brookings.edu/wp-content/uploads/2026/09/4c_Van-Nieuwerburgh.pdf)).
  - "We estimate that a 1 GW AI campus costs about $41 billion."
  - "We assume a cost of $4.0 million per integrated GB300 NVL72 system". A 200 MW campus costs $8.2B (Table 1b shares).
  - "IT equipment is 68 percent of cost and has a six-year economic life; other assets have a 20-year economic life."
- **Epoch AI** (acc. 2026-12-11).
  - Chip performance per dollar (pub. 2026-08-13; [link](https://epoch.ai/data-insights/chip-performance-per-dollar)): "Since 2023, the average dollar spent on AI chips each quarter has yielded about 49% more performance each year." "At that rate, the performance a dollar buys doubles every 1.7 years."
  - Chip-sales methodology ([link](https://epoch.ai/data/ai-chip-sales-documentation/methodology); undated): "Nvidia made a total of $100B in revenue from selling 4 million Hopper GPUs through October 2025". "standalone B200s would be priced between 30k and 40k each" (Huang, Mar 2024). "We use a price range of 33k to 42k for GB200s". GB300 "suggests a GB300 price range of 38k to 49k".
- **NVIDIA Q4 FY26 earnings call** (pub. 2026-02-25; acc. 2026-12-11; [transcript](https://www.fool.com/earnings/call-transcripts/2026/02/25/nvidia-nvda-q4-2026-earnings-call-transcript); [press release](https://investor.nvidia.com/news/press-release-details/2026/NVIDIA-Announces-Financial-Results-for-Fourth-Quarter-and-Fiscal-2026/default.aspx)).
  - Kress on networking: "generating $11,000,000,000 in revenue, up more than 3.5x year over year". Q4 Data Center revenue was $62.3B (press release).
  - Kress on older GPUs: "even Hopper and much of the six-year-old Ampere-based products are sold out in the cloud".
  - The press release itself gives no compute/networking split.
- **IntuitionLabs data-center GPU price guide** (PDF dated 2026-12-01; acc. 2026-12-11; [link](https://intuitionlabs.ai/pdfs/data-center-gpu-prices.pdf)). This is an aggregator of vendor-blog ranges: H100 $25k-31k and 8-GPU HGX $250k-320k (Aug 2026); H200 $30k-55k and $320k-420k; B200 $30k-50k and $400k-500k. Some of its entries conflict, e.g. DGX B300 at $300k-350k, below HGX B300 node prices elsewhere. Use only as a cross-check.
- **Scan 3XS RTX PRO servers** (live prices, acc. 2026-12-11; [link](https://www.scan.co.uk/3xs/enterprise/ai/rtx-pro-servers)): "Price from" £174,162.53 ex VAT (8x RTX PRO 6000, 2x Xeon 6767P, 1 TB, ConnectX-7). An earlier search snippet showed £82,918.19 for a similar Xeon configuration. Prices have moved; the cause is not verified.
- **IEA Energy and AI** (pub. 2025-04-10; acc. 2026-12-11; [report](https://www.iea.org/reports/energy-and-ai); a PDF copy kept with the research).
  - Accelerated servers' "investment costs can reach USD 30 000/kW, around ten times higher than an aluminium smelter" (Box 2.9).
  - Construction "ranges from USD 6 000 per kilowatt of IT load in some emerging market and developing economies to over USD 10 000 in many advanced economies".
  - Accelerated servers are "typically 10-30 times more expensive than conventional servers".
  - "IT equipment can become obsolete four to six years after installation".
  - "AI training and some kinds of inference are less sensitive to latency than traditional workloads, creating the potential to site data centres in locations with better access to grid and generation capacity".
- **IEA Key Questions on Energy and AI** (PDF created 2026-04-16; acc. 2026-12-11; [report](https://www.iea.org/reports/key-questions-on-energy-and-ai)).
  - "Cutting-edge data centres for AI can have capital costs, including information technology (IT) equipment, of USD 40 000 to 50 000 per kilowatt (kW)".
  - "Investment in non-energy components, such as IT equipment, accounts for 80% of total data centre investment in the Base Case."
- **McKinsey, "The cost of compute: a $7 trillion race to scale data centers"** (pub. 2025-04; [link](https://www.mckinsey.com/industries/technology-media-and-telecommunications/our-insights/the-cost-of-compute-a-7-trillion-dollar-race-to-scale-data-centers)). It projects $6.7T of data-centre capex by 2030, $5.2T of it for AI, with "60 percent ($3.1 trillion)" going to technology developers and designers. This was verified from search snippets only: the McKinsey site did not answer on 2026-12-11, so the energizer and builder split is unverified. These are capex shares; McKinsey gives no energy opex share.

### Depreciation lives and economic life

All accessed 2026-12-11.

- **Amazon:**
  - FY2024 10-K (filed 2025-02-07), on the 6 -> 5 change and the early retirements: "These two changes above are due to an increased pace of technology development, particularly in the area of artificial intelligence and machine learning."
  - FY2025 10-K (filed 2026-02-06) lists "Servers and networking equipment — Five to six years" and describes no 2026 change.
  - On the 2020 change: "The longer useful life is due to continuous improvements in our hardware, software, and data center designs."
- **Meta, FY2022 10-K:** the changes "were due to expected longer refresh cycles in our data centers."
- **Alphabet, FY2025 10-K risk factor:** "expected technology advancements, and future network deployment plans could change the period over which we expect to benefit from the asset."
- **Oracle, FY2026 10-K risk factor:** useful lives "could be shortened should our cloud strategies change."
- **CoreWeave, FY2025 10-K:**
  - The 2023 change reflected "continuous advancements in hardware performance, software optimization, and data center design improvements."
  - Risk factor: "cycling out older components of our infrastructure and replacing them with the latest technology available."
- **Nebius:**
  - Q1 2025 shareholder letter ([PDF](https://assets.nebius.com/assets/c0669639-37f2-4317-80d5-0c633e8e3186/Nebius%20Group_Letter%20to%20shareholders_Q12025.pdf)): "we depreciate our hardware over a four-year period which we believe is conservative when compared to some other cloud providers."
  - FY2025 20-F: lives "should be extended from four to five years", "based on updated information and usage patterns obtained subsequent to year-end". No separate GPU life is disclosed.
- **Michael Burry** (on X, week of 2025-11-10; press only, via [Fortune, 2025-11-13](https://fortune.com/2025/11/13/the-big-short-investor-closing-scion-ai-bubble-depreciation-explained/) and [Motley Fool, 2025-11-11](https://www.fool.com/investing/2025/11/11/michael-burrys-latest-warning-could-be-bad-news-fo/)):
  - The five largest hyperscalers will understate depreciation by $176B over 2026-2028.
  - That inflates reported profits "by 26.9% at Oracle and 20.8% at Meta".
  - Lives were stretched "from roughly three years to as many as six".
- **NVIDIA's rebuttal** (earnings call, via [Motley Fool, 2025-11-22](https://www.fool.com/investing/2025/11/22/understand-michael-burry-bet-against-ai-means/)): the A100s "we shipped six years ago are still running at full utilization today." On the Q4 FY26 call (2026-02-25), Kress said "even Hopper and much of the six-year-old Ampere-based products are sold out in the cloud".
- **Satya Nadella** ([Dwarkesh Podcast, 2025-11-12](https://www.dwarkesh.com/p/satya-nadella-2)): "I didn't want to go get stuck for four or five years of depreciation on one generation."
- **Amy Hood**, Microsoft FY26 Q1 call ([2025-10-29](https://www.microsoft.com/en-us/investor/events/fy-2026/earnings-fy-2026-q1)): "roughly half of our spend was on short-lived assets, primarily GPUs and CPUs". The other assets serve "the next 15 years and beyond".
- **Andy Jassy**, Amazon shareholder letter ([2026-04-09](https://www.aboutamazon.com/news/company-news/amazon-ceo-andy-jassy-2025-letter-to-shareholders)): "5-6 years for chips, servers, and networking gear". FCF and ROIC are "cumulatively quite attractive a couple years after being in service".
- **CoreWeave Q4 2025 call** (via [MarketBeat on Yahoo, 2026-02-26](https://finance.yahoo.com/news/coreweave-q4-earnings-call-highlights-030733529.html); press summary): demand for older generations is "largely for inference use cases". Average H100 pricing in Q4 was within 10% of where it started the year, and A100 pricing "increased in 2025". On the Q3 2026 call (2026-11-10), it said prior-generation pricing rose "30 to 50% quarter over quarter" (see Rental prices).
- **Short-life side:**
  - Jensen Huang (Mar 2025) said that once Blackwell arrived you "couldn't give Hoppers away". [Tom's Hardware (2025-11-18)](https://www.tomshardware.com/tech-industry/gpu-depreciation-could-be-the-next-big-crisis-coming-for-ai-hyperscalers-after-spending-billions-on-buildouts-next-gen-upgrades-may-amplify-cashflow-quirks) notes he was being facetious.
  - A late-2024 report, resting on an anonymous source, said GPUs at 60-70% utilization "may only have useful lifetimes of one to three years".
  - Research Affiliates (Chris Brightman, via [Fortune, 2026-04-15](https://fortune.com/2026/04/15/data-centers-hyperscalers-spending-billions-on-hardware-thats-worthless-in-3-years/)) puts the economic life at ~3 years. An H100 earned ~$36,000 (137% ROI) in its second year and lost more than $4,400 (-34%) by year 4.
- **Middle positions:**
  - Dave Vellante ([SiliconANGLE, 2025-11-22](https://siliconangle.com/2025/11/22/resetting-gpu-depreciation-ai-factories-bend-dont-break-useful-life-assumptions/)) describes a cascade of uses: training in years 1-2, real-time inference in years 3-4, batch work in years 5-6. "A five-year cycle is emerging as the balance point."
  - Olga Usvyatsky ([National Law Review, 2025-12-15](https://natlawreview.com/article/deep-quarry-useful-lives-gpus-key-considerations)): extending lives "is not 'fraud'"; "Straight-line depreciation is an industry convention, not a GAAP mandate". She cites reporting that H100 systems resell for less than half their new price by year 3.
- **Market and research signals gathered with the capex work:**
  - American Compute (2026-10-17): a used HGX H100 node was worth "58% of an original price estimated from the GPU list price" in Aug 2026. Its forecast residuals for H100 deals signed in 2026 fall to 2-6% of original price on 36-month terms, and to 16-46% for B200.
  - IEA (2025): "IT equipment can become obsolete four to six years after installation".
  - SemiAnalysis (2023-12-04): "We have even seen CoreWeave try to pitch 8 year lifecycles to people, but that math is utter nonsense."
  - BPEA draft (2026-09-04): 6-year IT economic life. A 3-year life raises the weighted capital charge "from 19.37 percent to 31.10 percent".

### Power

All accessed 2026-12-11. Publication or update dates are shown where the source gives them.

- **NVIDIA H100 and H200 pages:** H100 is "Up to 700W (configurable) | 350-400W (configurable)" (SXM and NVL). H200 SXM is "Up to 700W (configurable)" and H200 NVL "Up to 600W (configurable)".
- **HGX B200 and B300:**
  - NVIDIA's HGX B200 PCF summary (file dated 2025-07-24): "Per individual GPU: Configurable up to 1000 W". Lenovo LP2226 (pub. 2025-05-28, upd. 2026-01-13): TGP 1000W.
  - NVIDIA developer blog (2025-08-22), Table 2: "Max power (TGP) | Up to 700W | Up to 1,200W | Up to 1,400W" (Hopper, Blackwell, Blackwell Ultra).
  - Lenovo LP2264 (upd. 2026-10-05): "Eight NVIDIA B300 1100W GPUs".
  - Lenovo LP2357 (GB300 NVL72, upd. 2026-08-30): "Each rack consumes 135 kW TDP; up to 155 kW peak depending on workload and EDP behavior."
- **RTX PRO 6000 Server Edition:** Lenovo LP2263 (upd. 2026-07-28): "600 W (can also be power capped to 450 W to support increased density)".
- **DGX system ratings:**
  - DGX H100/H200 guide: "10.2 kW max."
  - DGX B200 guide (upd. 2026-10-17): "14.3 kW max.", with PSUs "configured for 5+1 redundancy".
  - DGX B300 guide (upd. 2026-11-10): "15 kW system max".
  - DGX GB200 guide (upd. 2026-09-17): "The rack power consumption is approximately 120kW."
  - NVIDIA NVL72 reference architecture: "Full rack requiring up to 142 kW".
- **Supermicro and Dell:**
  - Supermicro GB300 datasheet via Cisco (upd. 2026-12-02): "operating power approx. 132 to 140 kW".
  - Dell infohub: XE9680 "approximate maximum power draw of 11.5kW". Dell blog (2024-08-01): a rack of eight H100 XE9680s "operates at 70 kW or less at the highest workloads."
- **POLCA** (ASPLOS 2024; [PDF](https://foci.uw.edu/papers/asplos24-llmpower.pdf)):
  - "the rated power for the DGX-A100 machine is 6500W… peak power on our machine never exceeded 5700W".
  - "GPU power constitutes on average 60% of server-level power consumption".
  - Fans are "nearly 25% of the server power" in an air-cooled A100 server.
  - Inference clusters have "about 21%" power headroom.
- **Splitwise** ([arXiv](https://arxiv.org/html/2311.18677v2)): "the token generation phase incurs almost no latency impact when power capping by over 50%".
- **LBNL** (Dec 2024): the 70% assumption rests on "8 H100 GPU nodes averaged 74% of manufacturer rated thermal design power in workload" (training). It gives "idle power draw of approximately 18% of the manufacturer-rated maximum".
- **Google** (Aug 2025): active accelerators are "0.14 Wh, 58% of total". Idle reserve is kept "ready to handle traffic spikes or failover".
- **Epoch AI** (2025-02-07): "inference GPUs may consume around 70% of peak power on average." Its separate 10% utilization figure is FLOP utilization, not power.
- **ML.ENERGY** (2025): "Estimations using TDP are nearly always an overestimation".
- **MLPerf power figures:**
  - What they measure: the system under test's average AC wall power at full throughput. This is IT only, with no PUE.
  - Llama2-70B Offline on 8x B200 works out to ~0.10 J per token (10,401 W ÷ 102,909 tok/s; derived).
  - The water-cooled B200 system draws 0.5-1.4 kW less than the air-cooled one, consistent with fan power, but the two runs used different models.
- **GB300 power smoothing:** NVIDIA (2025-07-28) says it can "reduce peak grid demand by up to 30%".
- **nvidia-smi accuracy** ([arXiv 2312.02741](https://arxiv.org/html/2312.02741v3)): on A100/H100 "only 25% of the runtime is sampled", with ±5% error.
- **SemiAnalysis, 100k H100 clusters** (pub. 2024-06-17): CPUs, NICs and PSUs "account for a further ~575W per GPU" beyond the 700 W GPU, i.e. ~1,275 W per GPU of IT power before networking.

### Rental prices

All accessed 2026-12-11.

- **AWS GPU price cut** ([What's New, 2025-06-05](https://aws.amazon.com/about-aws/whats-new/2025/06/pricing-usage-model-ec2-instances-nvidia-gpus)): P5 cut "up to 45%", P5en 26%, P4d 33%. On-demand prices changed from 2025-06-01, and Savings Plans bought after 2025-06-04.
- **AWS Capacity Blocks:**
  - "Reservation prices are updated regularly based on trends in supply and demand"; the next update is "scheduled ... in January, 2027".
  - ITPro (2026-01-06) reported a +15% rise, taking p5e from $34.61 to $39.80 per instance-hour. The p5e block now lists $54.92, ~38% above January (derived).
- **Neocloud pricing:**
  - CoreWeave offers "up to 60% discounts over our On-Demand prices for committed usage."
  - SemiAnalysis (2026-04-02) reports buyers "fighting to pay $14/hr/GPU" for AWS p6-b200 spot.
- **Silicon Data:**
  - A year ago, 12-month forwards implied $1.58 (H100) and $3.91 (B200) for Nov 2026. Actuals were $3.08 and $7.21: "The H100 and B200 rental indices are each up 57% over the past year, to $3.08 and $7.21 per GPU-hour" ([2026-12-01](https://www.silicondata.com/blog/gpu-rents-outrun-forward-curve-h100-b200)).
  - Its hyperscaler H100 index "sits at roughly a 3× premium to the H100 Neocloud tier."
- **Ornn:** the index is "settled once per trading day at 12:00 AM ET from transacted neocloud deals". Ornn says it underpins ICE H100 and B200 futures. CME and Silicon Data announced compute futures on 2026-05-12 (press).
- **Latent Space** (2024-10-10): a breakeven below ~$1.65/hr, assuming $50k all-in per H100 excluding power, a 5-year life and 100% utilization.
- **Brookings BPEA draft** (2026-09-04): "current market prices for high-end NVIDIA GPU capacity ... commonly range from roughly $6 to more than $10 per GPU-hour for on-demand or short-term rental".

### PUE, cooling, climate, water

All accessed 2026-12-11.

- **Uptime surveys:**
  - 2024 (Keynote 146, Jul 2024): "the industry average PUE of 1.56 ... reveals a continuing trend of inertia".
  - 2025 (Keynote 180, Jul 2025): "a weighted average of 1.54 ... marking the sixth consecutive year that this headline figure has virtually stood still". 15% of respondents report ≤1.3.
  - 2026 (Keynote 209, Jul 2026): "The 2026 industry average PUE is 1.52". New builds "routinely produce PUE of 1.3 or better where design optimization and climate take advantage of fresh air cooling or evaporative cooling". Update 518 (2026-08-06) gives the capacity-weighted 1.36.
  - 2023 data ([Uptime journal, 2024-02-07](https://journal.uptimeinstitute.com/large-data-centers-are-mostly-more-efficient-analysis-confirms/)): capacity-weighted 1.47 against 1.58 per site.
- **Hyperscaler fleets:**
  - Google counts "all sources of overhead energy" and reports a site only "once they reach stable operations".
  - Microsoft: "In FY25, our datacenters delivered a global average PUE of 1.17" ([2026 ESR](https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/msc/documents/presentations/CSR/2026-Microsoft-Environmental-Sustainability-Report-PDF.pdf)). No design PUE was found.
  - Meta's inputs are "internal meters, design estimates and utility bills where applicable."
- **Nebius:** says AI-cloud peer data "does not yet exist of sufficient quality". Finland-1 uses outside air plus closed-loop direct-to-chip liquid cooling, with dry coolers and no chillers.
- **Microsoft:**
  - Zero-water design ([2024-12-09](https://microsoft.com/en-us/microsoft-cloud/blog/2024/12/09/sustainable-by-design-next-generation-datacenters-consume-zero-water-for-cooling)): it avoids "&gt;125 million liters of water per year per datacenter", but "Replacement of evaporative systems with mechanical cooling will increase our power usage effectiveness (PUE)". Pilots run at Phoenix and Mt Pleasant in 2026, with sites online in late 2027.
  - Fairwater ([2025-09-18](https://blogs.microsoft.com/blog/2025/09/18/inside-the-worlds-most-powerful-ai-datacenter/)): "Over 90% of our datacenter capacity uses this system" (closed-loop liquid). It is served by "the second largest water-cooled chiller plant on the planet". No PUE is given.
- **Vendor and operator claims for liquid-cooled AI halls (no PUE published):**
  - NVIDIA ([2025-04-22](https://blogs.nvidia.com/blog/blackwell-platform-water-efficiency-liquid-cooling-data-centers-ai-factories/)): "25x more [energy efficiency] and 300x more water efficiency than traditional air-cooled architectures". This is a vendor claim with no PUE.
  - Vertiv RD020 ([PDF](https://www.vertiv.com/493cf5/globalassets/campaigns/ai-hub/vertiv-reference-design-020-ds-en-na-2024-gr-00109-web.pdf)): a 7 MW GB200 NVL72 design, 72% liquid and 28% air, with free-cooling chillers. No PUE.
  - CoreWeave ([2026-12-03](https://coreweave.com/blog/coreweave-ai-data-centers-responsible-by-design)): "not evaporated ... not discharged, and there are no cooling towers". No PUE.
- **SemiAnalysis, Datacenter Anatomy Part 2** ([2025-02-13](https://newsletter.semianalysis.com/p/datacenter-anatomy-part-2-cooling-systems), partly paywalled):
  - "server fan power is generally included within IT load", so a liquid-cooled hall can show a higher PUE while drawing less total power.
  - A water-cooled-chiller site can run a WUE "north of 2L/kWh".
- **IEA Energy and AI (2025):** cooling's share of consumption runs from ~7% in efficient hyperscale sites to over 30% in enterprise sites. Elsewhere it puts cooling at "between 10% and 30% of a data centre's load".
- **Rules** (from the [IEA Powering AI annex, 2026-10-14](https://www.iea.org/files/cd360a30-aaef-43cd-84e6-a125c3a0bc67/PoweringArtificialIntelligence.pdf)):
  - Germany (EnEfG §11): new sites from July 2026 must reach ≤1.2 within two years; existing sites ≤1.5 from July 2027 and ≤1.3 from July 2030; heat reuse 10%, 15% and 20% from 2026, 2027 and 2028. A draft amendment would relax existing sites to 1.6 and 1.4 and give new sites a four-year ramp.
  - China (2024 plan): new large sites ≤1.25, national hubs ≤1.2; WUE below 1.4 in water-rich areas and below 0.8 in water-deficient ones.
  - Japan: average ≤1.4 by FY2030; new sites from FY2029 designed at ≤1.28 and operated at ≤1.3.
  - Singapore: ≤1.25 at full IT load for new allocations. The [IMDA roadmap (2024)](https://www.imda.gov.sg/assets/c99c4fa7-8fe9-4082-9969-1e86f69375e4.pdf) targets all sites at ≤1.3 within 10 years.
  - EU: the Climate Neutral Data Centre Pact targets 1.3 in cool climates and 1.4 in warm ones by 2030, and WUE 0.4 by 2040.
  - Australia: NABERS labels have been mandatory since Jan 2025.
- **Climate:**
  - AWS regional PUEs run from 1.06-1.09 (Spain, Stockholm) to 1.30 (Singapore) and 1.40-1.43 (India). Singapore uses 19% more facility energy per IT kWh than Stockholm, and Hyderabad 31% more (derived).
  - Google's 2025 sites spread only from 1.04 to 1.14 (Fredericia 1.07, Hamina 1.10, Midlothian TX 1.10, Singapore 1.12 and 1.14). Google uses evaporative cooling, so climate shows up in water rather than PUE. From Google's reported 10,523 million gallons in 2025, consumption is ~1.0 L per IT kWh (derived).
  - The EU Commission found "climatic variations is not the main factor"; size and age matter more. Sites of 500-1,000 kW average 1.64.
  - IEA national PUE for 2023: California 1.21, France 1.36, Germany 1.42, Australia 1.44, Japan 1.53, China 1.56; global 1.43.
- **Water:**
  - The IEA estimates ~560 billion L/yr consumed today, rising to ~1,200 billion L in 2030. About two-thirds is indirect (energy supply) and a quarter direct cooling. A 100 MW US hyperscale site uses ~2 million L/day.
  - IEA Powering AI (Sept 2026) puts ~34% of AI data-centre capacity in high or extremely high water stress.
  - Trade-off: per the IEA, cooling towers "can lower PUE ... but raise on-site WUE". LBNL: "While air-cooled chillers use no water, they use more energy."
  - Power-plant water is ~4.52 L/kWh in the US (LBNL 2023). Adding 0.05 to PUE therefore adds ~0.23 L of power-plant water per IT kWh (derived), about a hyperscaler's on-site WUE.

### Published TCO breakdowns

All accessed 2026-12-11.

- **Epoch AI, Cottier, Rahman, Fattorini, Maslej, Besiroglu, Owen, "The rising costs of training frontier AI models"** (arXiv v1 2024-05-31, v2 2025-02-07; [html](https://arxiv.org/html/2405.21015v2)).
  - Section 3.4: "on average, 44% goes toward AI accelerator chips." "The rest of the server (including markup) makes up 29% of the cost, while cluster level interconnect makes up 17%." "Energy makes up the remainder of costs, averaging 9% but varying across models."
  - Abstract: energy is "2-6%" of total development cost.
  - Assumptions:
    - "We used a PUE of 1.1 for data centers owned by hyperscalers such as Alphabet and Microsoft", 1.25 otherwise.
    - GPU average power is "an all-things-considered estimate of 75%" of TDP (TPU 43%).
    - Hardware is depreciated "at a rate of r=0.14 orders of magnitude per year".
    - Electricity is the "average industrial electricity price in the model publication year".
  - Caveat: the Figure 5 caption says interconnect is a "constant 19%" of cluster capex, which conflicts with 17% in the text.
- **Epoch AI, Michael & Cottier, "Servers account for 60% of the total cost of ownership of a one-gigawatt AI data center"** (pub. 2026-05-14, CSV upd. 2026-05-19; [link](https://epoch.ai/data-insights/ai-datacenter-cost-breakdown)).
  - "Operating costs are small by comparison: even energy, the largest OpEx category, costs only $0.6 billion per year."
  - "The updated annual total cost of ownership is $8.5 million/MW, down from $10.8 million/MW."
  - Annualized capex: servers $5.02B, facility $1.39B, network $1.17B, land and utility works $0.03B.
  - Opex: energy $594M, taxes $143M, maintenance $120M, labor $40M, water $6M. Labor is 0.5% and maintenance 1.4% of TCO (derived).
  - "PUE is 1.14 based on estimates from Lawrence Berkeley Lab". "We assume 5 years for IT equipment and 14 years for the facility." "Shortening the IT lifespan to 3 years raises the total annual cost to $12B; extending it to 7 years lowers the cost to $7B."
  - Electricity check (derived): 1 GW × 0.71 × 1.14 × 8,760 h × $0.0834 = $591M.
  - It is "a stylized model, not an estimate for any specific facility."
- **SemiAnalysis, "GPU Cloud Economics Explained"** (pub. 2023-12-04; [link](https://newsletter.semianalysis.com/p/gpu-cloud-economics-explained-the)).
  - "the various hosting costs ($1,871 a month) are completely dwarfed by the capital costs ($7,025 a month)"
  - An operator with "13% interest rate debt" still reaches "an all-in cost per hour of $1.525".
  - "hosting costs are minor and server capital costs are the dominating factor in the TCO equation".
  - On useful lives: "We have even seen CoreWeave try to pitch 8 year lifecycles to people, but that math is utter nonsense."
- **SemiAnalysis, "100,000 H100 Clusters"** (pub. 2024-06-17; [link](https://newsletter.semianalysis.com/p/100000-h100-clusters-power-network)):
  - "These individual training clusters cost in excess of $4 billion of server capital expenditures alone".
  - "The critical IT power required for a 100k H100 cluster is ~150MW."
  - They "guzzle down 1.59 terawatt hours in a single year", "costing $123.9 million at a standard rate of $0.078/kWh."
- **SemiAnalysis InferenceX chip pages** (2026; [H100](https://inferencex.semianalysis.com/chips/h100), [H200](https://inferencex.semianalysis.com/chips/h200), [B200](https://inferencex.semianalysis.com/chips/b200), [B300](https://inferencex.semianalysis.com/chips/b300), [GB200](https://inferencex.semianalysis.com/chips/gb200-nvl72), [GB300](https://inferencex.semianalysis.com/chips/gb300-nvl72)).
  - Rates are "$/chip/hr rate tiers from the SemiAnalysis AI Cloud TCO Model", which is "all-in GPU cost of ownership built up from server capex, power, colocation and cost of capital".
  - The source line reads "SemiAnalysis Market July 2026 Pricing Surveys & AI Cloud TCO Model".
  - Each page also says: "This copy of InferenceX™ is not affiliated with or endorsed by SemiAnalysis. Its Data may be modified or out of date." Treat the values as indicative even though the host is semianalysis.com.
  - The MI300X ($0.95), MI325X ($1.10) and RTX 6000 Pro ($0.68) values come from a search snippet of a comparison page.
  - The model's product page lists components ("Based on all-in system power, not just the GPU TDP") but no values ([link](https://semianalysis.com/ai-cloud-tco-model/)).
- **Wing VC / Data Gravity** (2026-08): "Power is real money but not the story." "The NVL72 is capex-dominated." "even at $0.15/kWh, five years of electricity (~$1.1M) is under a fifth of deployed capex." "at colo rates, the five-year facility bill is 18–26% of total cost." Colocation is ~$196/kW-month (Encor Advisors, North American wholesale, H2 2025).
- **CloudRift** (2026-01-21), per-server-hour lines:
  - H100: depreciation $5.48, cost of capital $3.16, colocation $2.58, electricity $1.78, fixed ops $1.16, spares $1.10; total $15.26 = $1.91/GPU-hr.
  - H200: $16.44 = $2.06/GPU-hr.
  - B200: $21.40 = $2.68/GPU-hr.
  - RTX PRO 6000 SE: $7.43 = $0.93/GPU-hr.
  - Inputs: fixed ops $850/month; spares 4% of capex per year.
  - "If your actual utilization is lower, divide by your utilization rate."
- **IEA Key Questions on Energy and AI** (2026-04): "Electricity costs typically represent a small share of the total costs of a data centre, which are dominated by the capital costs of IT hardware." It continues that this gives "a strong incentive for data centre customers to maximise IT hardware utilisation".
- **IEA Energy and AI** (2025-04-10), Box 2.9: "overbuilding data centre capacity and rescheduling workloads would entail an additional cost of approximately USD 700/MWh of energy consumption shifted". "Microsoft, Amazon and Google offer spare capacity at discounts of up to 90%, in exchange for the flexibility of interruptibility without notice."
- **Van Nieuwerburgh, BPEA draft** (2026-09-04):
  - Required revenue is "about $5.5 per installed GPU-hour at full utilization". It is "$6.9 per billed GPU-hour" at 80% utilization and "$7.9" at 70%.
  - With a 3-year IT life, "the required price rises from about $5.5 to $8.8 per installed GPU-hour".
  - The draft gives no electricity share.
- **a16z, "Navigating the High Cost of AI Compute"** (pub. 2023-04-27; [link](https://a16z.com/navigating-the-high-cost-of-ai-compute/)): no breakdown into hardware, power, colocation or operations. It notes companies spending "more than 80% of their total capital raised on compute resources".
- **Uptime Institute:** no public TCO share was found. Update 392 (2025-07-23, [link](https://intelligence.uptimeinstitute.com/resource/ai-power-fluctuations-strain-both-budgets-and-hardware)) says AI power swings risk "shortening equipment lifespans and increasing the total cost of ownership (TCO)". A secondary website attributes "energy is 30-40% of data center operating expenses" to Uptime 2025. That is unverified, and it is an opex share, not a TCO share.
- **Lazard:** no data-centre or GPU TCO breakdown found.
- **Dell'Oro:** no networking or energy share found in public releases. Dell'Oro (July 2026) forecasts cumulative AI back-end switch spending approaching $1 trillion over 2026-2030; this is from a search snippet only.
- **Gaps from the exhausted search budget:** Epoch's "Inference economics of language models" (2025-06-17) gives no hourly cost or power share. An arXiv search for other academic inference-TCO papers could not be run.

## Unknowns and conflicts

- **Fleet-average inference power.** No primary per-GPU figure exists for H100, H200 or B200, nor per-GPU idle watts. The anchors are POLCA (A100 era), LBNL (an assumption of 70% busy-weighted and 18-20% idle), MLPerf saturated runs (63-73% of DGX B200 max) and Google's TPU fleet shares.
- **Liquid-cooled AI hall PUE.** None is published. PUE can also rise under direct-to-chip cooling while total power falls, because fan power leaves the IT load.
- **Rack and system power:**
  - B300 in GB300: NVIDIA says 1,400 W, Lenovo 1,100 W.
  - GB300 NVL72: 132-142 kW, depending on the basis.
  - DGX B300: 14, 14.5 or 15 kW.
- **Capex dispersion:**
  - GB300 NVL72 runs from $4.0M (BPEA assumption) to "just under $5.0M" (purchase orders) to $6-6.5M (media).
  - H200 used prices sit above new.
  - Prices in 2026 moved with HBM and DRAM costs and Hopper repricing.
  - NVIDIA publishes no list prices.
- **Rental indices disagree:**
  - H200 on the same day: $6.55 (Ornn) vs $3.69 (Silicon Data).
  - B200: $3.68 (SemiAnalysis, Apr 2026) vs $4.6-7.7 (Silicon Data).
  - Posted neocloud prices ($4.39-8.07 for H100) sit well above the indices (~$2.9-3.2).
  - Silicon Data revised its method on 2025-12-05.
- **Spot:**
  - AWS's spot price feed is stale. The Advisor's 79-82% p6-b200 savings conflict with the reported ~$14/GPU-hr spot price.
  - Azure's H200 and GB200 spot meters equal pay-as-you-go.
- **SemiAnalysis inputs:**
  - The TCO inputs (power price, colocation rate, cost of capital, life) are paywalled.
  - The InferenceX pages carry an "unofficial" notice.
- **Not found or not checked:**
  - Lazard, Dell'Oro and Uptime TCO shares.
  - Inference MFU in production.
  - Meta and other hyperscalers' inference fleet utilization.
  - SF Compute and Compute Exchange indices.
  - Oracle, Equinix and Digital Realty PUE.
- **Location-dependent non-energy costs.** Construction runs $6k-10k+/kW by place (IEA). Colocation runs $185-196/kW-month (US). These may matter as much as electricity for a cheap-energy siting decision, and no source quantified them for remote cheap-energy sites.
- **Depreciation, unverified or secondary:**
  - Not verified: The Economist's estimate (a 3-year life would cost ~$26B a year, ~8% of profit; economist.com would not load). Google's "7-8-year-old TPUs at 100% utilization". CoreWeave's H100 renewal at "~95% of the original price". Bernstein's and SemiAnalysis's economic-life views. The lives booked by IREN, Applied Digital, WhiteFiber and Crusoe.
  - Secondary only: Amazon's 2022 networking change and its dollar effect; Microsoft's FY2021 network change; Nebius actually applying the 5-year life; Lambda's 5 years; Burry's percentages.
  - Hyperscalers report servers as one pool, with no GPU-specific lives. Amazon does not say which "subset" went to 5 years.
  - Book life is not economic life. Lives rose as refresh cycles lengthened; Amazon is the only operator that shortened them, citing AI's pace.
- **Search budget.** The session's web-search budget (shared across agents) ran out during this work. Items above marked unverified or not found were not re-searched; WebFetch of known URLs still worked.

## Downloads

Every source above was downloaded and read in a local copy, kept with the research, outside the repository; none was executed.
