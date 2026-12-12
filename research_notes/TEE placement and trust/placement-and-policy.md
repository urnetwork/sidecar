# TEE inference: the economics of "cheapest energy" and a placement policy for sidecar

*Filed 2026-12-11 for DESIGN-SECOND-PASS.md entry 21 (CO-113), whose questions Q-TEE-1 to Q-TEE-16 merge placement-and-policy.md's Q-PLACE-1 to Q-PLACE-7 and policy.md's Q-TT-1 to Q-TT-9. Local copies of the sources were kept with the research, outside the repository; paper notes are in factury's research/papers.*

Research notes for a second-pass entry, 2026-12-11. The owner's words, verbatim: "using tee you can find the cheapest energy to run models any where in the world, it doesn't matter who or where it runs". This file covers the economics and the placement. Another researcher covers the trust half: what TEEs do and don't guarantee.

The economics files in this folder:

- `placement-and-policy.md`: this file. It holds the cost model, the latency, transfer, cache and weights analysis, the literature, the proposed policy and the owner's questions.
- `electricity-prices.md`: power prices by region and their hourly variation.
- `gpu-cost-inputs.md`: GPU server capex, power draw, depreciation, rental prices, PUE, and published TCO breakdowns.
- `tee-gpu-supply.md`: which GPUs support confidential computing, who sells attested GPU TEE capacity, where, at what price, and who reads prompts.

The trust half is README.md, policy.md and the five files they name, in this folder. Paper notes are in factury's research/papers, one per paper, with quotes checked against the PDFs.

Conventions: "derived" marks our own arithmetic. Every outside claim carries its link; quotes are verbatim and short. Accessed 2026-12-11 unless a date is given.

## 1. The claim, tested for money and placement

| Part of the claim | Holds? | Why |
|---|---|---|
| A TEE lets sidecar buy inference from sellers it doesn't trust, wherever they are | **Yes, within the label** | At A1 the seller's company is outside the boundary, at AP inside it; the miner, short of a physical attack, is outside either way (DESIGN-COMPUTE §4.3). More sellers can compete for sidecar's calls. The trust half qualifies "who" (policy.md). |
| So inference can follow the cheapest energy | **Only a little, and mostly not by sidecar** | Power is a small share of what inference costs (section 3). The seller, not sidecar, pays for the power, and its price already includes it. A steady load pays an average price through a hedged contract, and colocation is rented per kW, so hourly swings rarely reach a seller's prices (section 2.3). |
| It doesn't matter where it runs | **Not for people waiting** | A seller on another continent adds 85 to 264 ms to every model call, and an agent task makes 12 to 62 calls (section 5). Distance also costs the cache (section 7) and can break the law (section 10). |
| Cheap-power TEE capacity is there to buy | **Not yet** | No energy-first host (Crusoe, Nscale, IREN, Firmus, atNorth, QScale and others) publishes a confidential-GPU product. TEE GPU supply is small: Chutes, all TEE, had 364 GPUs serving on 2026-12-11. Most sellers don't say where their machines are (tee-gpu-supply.md). |
| The savings are large | **The large ones aren't from energy** | Cheap power instead of typical power cuts an owned GPU's cost by 3% to 5%, and instead of the dearest power by 10% to 16% (section 3). A run that keeps its cache pays 2.8 to 5.4 times less per call. Idle capacity sells at half price or less. The market prices freedom of location at about 10% (sections 7 and 9). |

The defensible version: **"Any verified seller can bid for your work, so you pay the lowest verified price. Work that can wait runs when capacity is cheapest."**

## 2. What power costs, by place

All from electricity-prices.md, which gives each figure's source, date and conversion.

### 2.1 The delivered price for a large load

"All-in delivered" means what a steady load of 10 MW and up pays per kWh at the meter: energy, network, capacity and taxes other than VAT, without colocation rent or the building's overhead.

| Place | USD/kWh | Period | Note |
|---|---|---|---|
| Iceland (Landsvirkjun, industrial average) | 0.031 + transmission | 2025 | transmission not found |
| Québec (Hydro-Québec Rate L, 50 MW) | 0.0385 | April 2025 | 5 MW and up needs ministerial approval; a proposed data-centre rate would about double it |
| Saudi Arabia (industrial) | 0.053 | 2025-26 | 0.061 from 2027 |
| Norway (band IG plus the data-centre tax) | about 0.062 | H1 2026 | new data-centre grid reservations stopped until August 2027 |
| Texas (EIA industrial) | 0.068 | 2026 Jan-Sep | ERCOT tracks about 474 GW of large-load requests |
| US industrial average (EIA) | 0.091 | 2026 Jan-Sep | 0.085 in 2025 |
| Virginia (EIA industrial) | 0.101 | 2026 Jan-Sep | the largest data-centre market |
| Japan (extra-high voltage) | 0.110 to 0.116 | May-Jul 2026 | |
| EU-27 (band IG) | 0.125 | H1 2026 | |
| Germany (band IG, with the data-centre electricity tax) | 0.140 to 0.165 | 2025-26 | |
| Malaysia (ultra-high-voltage class) | about 0.14 to 0.147 | 2025-26 | an analyst's estimate |
| Singapore (wholesale price alone) | 0.171 | 2026 Jan-Sep | 0.32 in September 2026 |
| Ireland (band IG) | 0.18 to 0.20 | 2025-26 | |
| California (EIA industrial) | 0.215 | 2026 Jan-Sep | |
| UK (extra-large users) | 0.282 to 0.294 | 2025 to Q2 2026 | |

**Anchors** (electricity-prices.md, Table 5): cheap $0.05 (range 0.035 to 0.065), typical $0.09 (0.08 to 0.125), expensive $0.20 (0.15 to 0.30). Cheap against expensive is about $0.15/kWh, or about $1,300 per kW of continuous load per year. A stress case of about $0.35 applies to gas-linked markets if late-2026 spot prices reach contracts: Germany's wholesale price averaged €237 per MWh in November and €303 over December 1 to 10.

### 2.2 Where the cheap power is, and who may use it

- **The cheapest places are rationed.** Québec needs ministerial approval for 5 MW and up, Norway has stopped new data-centre grid reservations until August 2027, Sweden has paused decisions on 50 MW and up until June 2027, and ERCOT tracks about 474 GW of large-load requests (electricity-prices.md, summary and Table 4b). "Limited power availability remains the prime inhibitor" (CBRE), and "Speed to power is the primary criteria driving site selection" (JLL) (electricity-prices.md, section 4). North American colocation vacancy is 1% to 1.4%.
- **Some of the cheapest places are closed to a US buyer.**
  - Iran is under a comprehensive embargo.
  - Russia and Belarus need broad licences.
  - Advanced GPUs need a licence for China, Macau and the US arms-embargoed countries. China's cheapest data-centre power, about RMB 0.4/kWh, is subsidized only for domestic chips.
  - A licence may also be needed for further countries, possibly including the Gulf states and Kazakhstan (unverified).

  (electricity-prices.md, Table 1e; the legal detail is law-and-location.md.)
- **The space costs as much as the power, and it varies too.** Wholesale colocation rent, without power, is $196 per kW-month in North America's primary markets (250 to 500 kW, H2 2025), $235 to $265 in Frankfurt, $280 in Tokyo, $403 on average in Singapore, $188 in Sydney, $130 to $190 in São Paulo and $69 to $86 in Mumbai (electricity-prices.md, Table 4a). $196 a kW-month is $2,350 a kW-year, more than a year of power at any anchor above.

### 2.3 Hourly prices, and who sees them

All from electricity-prices.md, section 2, which computed most figures from the markets' own interval data and checked them against official figures. Hourly figures for Spain and the Swedish and Finnish zones are left out: the only interval data at hand for them carried a licence for internal use.

- **Spot prices often swing within a day by more than their average.** The median day's highest-minus-lowest hourly price in 2025, in USD per kWh:

  | Market | Spread |
  |---|---|
  | South Australia | 0.136 |
  | Germany | 0.127 |
  | New South Wales | 0.121 |
  | Southern Norway (NO2) | 0.059 |
  | Japan, Tokyo area | 0.055 |
  | ERCOT hub | 0.050 |
  | Southern California (SP15) | 0.043 |

  Prices also go negative. Germany had 573 negative hours in 2025, and South Australia was negative in about 30% of its five-minute intervals.
- **A steady load doesn't see the swings.** It pays the time-weighted average, usually through a hedged contract or a PPA. ERCOT's market monitor: "Only a small share of the power produced in ERCOT is settled in the real-time market" (Potomac Economics, 2025 State of the Market Report, recorded in electricity-prices.md).
- **New large-load tariffs bind minimum bills.**
  - Dominion's GS-5, for loads of 25 MW and up: 14-year contracts with minimum bills of 85% of contracted demand for distribution and transmission.
  - AEP Ohio: at least 85% of contracted demand, for up to 12 years.
  - Georgia Power: contracts of up to 15 years for loads over 100 MW.

  (electricity-prices.md, Table 3b.) A load bound to such a contract pays most of its power bill whether it runs or not.
- **What dodging the dearest hours is worth, on energy alone** (2025, derived in electricity-prices.md):

  | Market | Skip the dearest 1% of hours | Skip the dearest 10% |
  |---|---|---|
  | Germany | 2.5% | 11% |
  | ERCOT hub | 6.4% | 21% |
  | South Australia | 24% | 43% |

  Energy is about 4% to 15% of an H100 or B200 server's cost (section 3). So skipping the dearest 10% of hours saves at most a few percent of cost, while it idles a tenth of the hardware.
- **So a busy GPU never curtails for price.** The electricity research's illustration: a 1 kW GPU slot whose work is worth $2 an hour breaks even only at $2,000 per MWh (an assumption, not a sourced figure). The ERCOT hub passed $1,000 per MWh for just 2.2 hours in 2025, and Germany's day-ahead price never passed €583 (electricity-prices.md, section 2).
- **What grids pay AI loads for flexibility: faster connection, for rare curtailment.**
  - Google holds 1 GW of demand response in long-term utility contracts. What it gets is faster grid connection; no payment is disclosed (Google, 2026-03-19, as recorded in electricity-prices.md, Table 3e).
  - Emerald AI held a 256-GPU cluster at "a 25% reduction in cluster power usage for three hours during peak grid events while maintaining AI quality of service (QoS) guarantees" (Colangelo et al., arXiv 2507.00909, p. 1; factury's research/papers/colangelo-emerald-grid-interactive-2025.md).
  - The studies it cites put the value at "roughly 25% for up to 200 hours a year, or far less than 1% of the time" (p. 4).
  - Texas now requires new loads of 75 MW and up to be curtailable in firm load shed (SB 6), and PJM curtails new large loads that bring no generation first (electricity-prices.md, Table 3e).
- **Gas-linked markets carry fuel risk.** Germany's day-ahead price averaged €303 per MWh in December 2026 to date, against €89 for 2025. ERCOT and Australia's market did not rise (electricity-prices.md, section 2).

**For sidecar:** none of this reaches a buyer of inference unless a seller prices by the hour, as DeepSeek does (section 9). Sidecar can't see sellers' power prices, and sellers mostly can't use hourly prices either.

## 3. How much of inference's cost is energy

### 3.1 What others estimate

Every published estimate puts electricity at a minority of a GPU's cost. All are from gpu-cost-inputs.md, Table 6, which gives each source and its assumptions; "derived" means that file's arithmetic.

| Source | Electricity's share | Of what | Power price |
|---|---|---|---|
| Epoch AI, 1 GW GB200 NVL72 campus (2026-05) | about 7% (derived) | annual total cost of ownership | 8.34 ¢/kWh, PUE 1.14 |
| Epoch AI, frontier training runs (Cottier et al., arXiv 2405.21015 v2, 2025, p. 7; factury's research/papers/cottier-rising-costs-frontier-training-2024.md) | "averaging 9%" | amortized hardware plus energy | each year's average industrial price |
| SemiAnalysis, a 100,000-H100 cluster (2024) | about 13% (derived) | server depreciation plus electricity | 7.8 ¢/kWh |
| CloudRift (2026-01) | 11% to 12% for H100, H200 and B200; 16% for RTX PRO 6000 (derived) | an 8-GPU server's hourly cost | 13.41 ¢/kWh, PUE 1.3 |
| Wing VC (2026-08) | five years of power "under a fifth" of deployed capex | a GB300 NVL72 rack | 15 ¢/kWh |
| IEA, Key Questions on Energy and AI (2026-04) | "Electricity costs typically represent a small share of the total costs of a data centre, which are dominated by the capital costs of IT hardware" | a data centre | — |

### 3.2 Our model

Cost per utilized GPU-hour of an owned 8-GPU server, in USD (derived; computed with a small script of ours from the inputs below):

| Server | Hardware | Facility | Energy at 5¢ / 9¢ / 20¢ | Energy's share at 5¢ / 9¢ / 20¢ | Total at 9¢ | Saving, 20¢ → 5¢ | Saving, 9¢ → 5¢ |
|---|---|---|---|---|---|---|---|
| HGX H100 | 1.52 | 0.48 | 0.09 / 0.15 / 0.34 | 4.1% / 7.1% / 14.6% | 2.16 | 10.9% | 3.2% |
| HGX B200 | 2.56 | 0.68 | 0.12 / 0.22 / 0.48 | 3.6% / 6.2% / 12.9% | 3.45 | 9.7% | 2.8% |
| 8 × RTX PRO 6000 | 0.64 | 0.41 | 0.07 / 0.13 / 0.29 | 6.4% / 11.0% / 21.6% | 1.18 | 16.2% | 4.9% |

The inputs:

- **Hardware.** H100 server $250,000, SemiAnalysis's hyperscaler all-in figure; B200 $420,000, the middle of $360,000 to $470,000; RTX PRO 6000 server $105,000, CloudRift. Each gets 15% more for the network, from SemiAnalysis's cluster split. All from gpu-cost-inputs.md.
- **Money.** Five years, within the 5 to 6 years operators book (gpu-cost-inputs.md, Table 3), at a 10% cost of capital (our assumption).
- **Power draw.** 70% of rated system power, LBNL's model (gpu-cost-inputs.md): 10.2 kW (DGX H100), 14.3 kW (DGX B200), 8.6 kW (8 × RTX PRO 6000). PUE 1.36, Uptime's 2026 capacity-weighted average.
- **Facility.** $196 per kW-month of rated power, CBRE's North American colocation rent (electricity-prices.md, Table 4a).
- **Utilization.** 71%, Epoch's assumption. In this model utilization changes every line in proportion, so the shares don't move with it.

At the extremes, UK prices (29¢) against Hydro-Québec's (3.9¢), the saving is 15% to 25% of owned cost (derived). Against today's rental prices it is smaller: the cost researcher finds that moving from 8.34¢ to 3¢ saves $0.06 to $0.14 per GPU-hour, 4% to 7.5% of owned cost and 1% to 3% of the H100 and B200 rental indices (gpu-cost-inputs.md, summary item 8). TEE GPUs rent at market rates (H100 $2.49 to $3.08 per GPU-hour against an index of $2.93 to $3.19; tee-gpu-supply.md and gpu-cost-inputs.md).

### 3.3 Per token

- **Measured energy.** On H100s, Llama 3.1 70B used 276.93 J of GPU energy per request of about 512 tokens in and 512 out (Chung et al., ML.ENERGY Benchmark, Table 4, p. 25; factury's research/papers/chung-ml-energy-benchmark-2025.md). Google counts the whole stack at 1.72 times the accelerators' energy (Elsworth et al., p. 7; factury's research/papers/elsworth-google-ai-serving-energy-2025.md). A million output tokens of such a model, with a million input tokens alongside, then take about 0.26 kWh (derived).
- **What that energy costs.** At 5¢, 9¢ and 20¢ per kWh it costs about $0.013, $0.023 and $0.052 (derived).
- **What such tokens sell for.**
  - TEE sellers sell mixture-of-experts models, which use less energy per token than a dense 70B model. DeepSeek V4.1 Flash goes for $0.30 in and $1.20 out per million on NEAR AI and Phala, GLM-5.3 for $1.40 to $1.80 in and $4.40 to $5.75 out, and Chutes' Qwen3.8-27B-TEE for $0.06 in and $1.25 out (tee-gpu-supply.md).
  - Take the dense 70B model's energy as an upper bound for these models, all of which use less per token. Then for a million tokens in and a million out, energy is at most about 2% of the price at 9¢ and 4% at 20¢ for the cheapest of them (Qwen3.8-27B-TEE, $1.31 the pair), and under 1% for GLM-5.3 (derived). This is a rough bound: no seller publishes its models' energy.
- **Rated power overstates it.** "the LLM's power consumption is much lower than what the GPUs can draw at maximum" (Chung et al., p. 8). This is why the per-token figures come out below the per-hour ones, which take 70% of rated power.
- **A whole prompt.** Google's median Gemini prompt took 0.24 Wh in May 2025: 2.4 thousandths of a cent at 10¢ per kWh (Elsworth et al., p. 1; derived).

### 3.4 What the cheapest power saves

- **Against typical power (9¢ to 5¢): about 3% to 5% of an owned GPU's cost.** Against expensive power (20¢ to 5¢): about 10% to 16%. At the extremes, UK against Québec: 15% to 25% (section 3.2).
- **The seller keeps it.** It lowers a seller's cost, and reaches sidecar only if competition passes it into prices.
- **The facility costs more than the energy.** Space with power and cooling costs $0.41 to $0.68 per GPU-hour in our model, against energy's $0.13 to $0.22 at 9¢, and its rent ranges sixfold between Mumbai and Singapore (section 2.2). A cheap-power site can lose its saving to rent, or to the network it needs.
- **Rented GPUs:** 1% to 3% of the price (section 3.2).

### 3.5 Why GPUs don't chase power the way miners do

- **The hardware costs many years of its own power.** An H100 server costs about $25,000 per kW of rated power ($250,000 / 10.2 kW, derived). The IEA puts accelerated servers at up to $30,000 per kW, and AI data centres at $40,000 to $50,000 per kW including IT (gpu-cost-inputs.md, Table 1b). A kW run all year costs $438 at 5¢ and $1,752 at 20¢ (electricity-prices.md, Table 5).
- **So owners keep the hardware busy.** The IEA says the cost structure gives "a strong incentive for data centre customers to maximise IT hardware utilisation" (Key Questions on Energy and AI, 2026-04).
- **Shifting load in time costs more than any power saving.** Shifting it "would entail an additional cost of approximately USD 700/MWh of energy consumption shifted" (IEA, Energy and AI, 2025-04-10, Box 2.9), against power at $35 to $300 per MWh (section 2.1).
- **Idle capacity is what sells at a discount.** "Microsoft, Amazon and Google offer spare capacity at discounts of up to 90%, in exchange for the flexibility of interruptibility without notice" (same box). Both IEA quotes are as recorded in gpu-cost-inputs.md.
- **Cheap power is a siting decision**, made once, when a data centre is built. It is not a routing decision made by the hour.


## 4. What a TEE costs

- **Throughput.** On single-GPU Hopper (H100 NVL with SEV-SNP, H200 NVL with TDX), vLLM in confidential-computing mode lost -0.36% to 3.22% (H100) and 0.63% to 7.55% (H200) of queries per second at full batch. The authors say "For the majority of typical LLM queries, the overhead remains below 7%" (Zhu et al., arXiv 2409.03992, p. 1 and Table 2, p. 4; https://arxiv.org/abs/2409.03992; factury's research/papers/zhu-hopper-confidential-computing-2024.md). The authors work for a TEE vendor, Phala, and the work was funded by io.net.
- **Time to first token.** It rose 18% to 26% for the 8B and 14B models (Table 3, p. 4), "indicating the bottleneck is likely introduced by the I/O instead of the computation happening inside the TEE" (p. 4).
- **Blackwell, by NVIDIA's own benchmarks.** DGX B200 lost 1.8% to 3.9% of throughput, and HGX B300 1.0% to 7.5% of throughput and up to 8.1% of time per output token (NVIDIA, July and September 2026; vendor benchmarks recorded in tee-gpu-supply.md). They still pass data through encrypted bounce buffers: TEE-I/O, which would avoid them, is in production nowhere we found (tee-gpu-supply.md).
- **In prices.** Azure charges the same for its confidential 1 × H100 NVL VM as for the plain one ($6.98 an hour in East US 2). Google adds about 11.8% to its 1 × RTX PRO 6000 shape, NVIDIA's $0.08 per GPU-hour confidential-computing licence included. Per token, TEE models cost 0% to about 50% more than the same model without one, for example DeepSeek V4.1 Flash at $0.30 in and $1.20 out per million on NEAR AI and Phala, the same as Chutes' non-TEE price (tee-gpu-supply.md).
- **So:** a TEE costs 0 to about 8% more GPU time per token, on Hopper and Blackwell alike, less on large models. That is the same order as what cheap power saves against typical power (section 3.4). Sellers so far mostly don't charge for it.

## 5. The latency budget

### 5.1 What distance costs per call

Azure's backbone, P50 round-trip time over the 30 days ending 2026-07-30 ("Azure network round-trip latency statistics", page updated 2026-08-20; https://learn.microsoft.com/en-us/azure/networking/azure-network-latency). Its method: "internal network probes that continuously monitor the performance of the Azure backbone network", reported at "the 50th percentile (P50)".

| Region pair | P50 RTT (ms) |
|---|---|
| West Europe – Germany West Central | 11 |
| West Europe – Norway East | 22 |
| West Europe – Sweden Central | 27 |
| East US – Canada Central | 18 |
| East US – South Central US (Texas) | 36 |
| East US – West US | 67 |
| East US – West Europe | 85 |
| East US – Norway East | 96 |
| East US – Sweden Central | 100 |
| West Europe – UAE North | 111 |
| East US – Brazil South | 118 |
| West Europe – Southeast Asia | 169 |
| East US – UAE North | 176 |
| East US – Australia East | 202 |
| East US – Southeast Asia | 224 |
| West Europe – Australia East | 264 |

Google Cloud's inter-region round trips, measured by SkyServe's authors, agree: 101.7 ms US–Europe, 124.1 ms US–Asia, 221.6 ms Europe–Asia, 256.3 ms Asia–South America (Mao et al., EuroSys '25, Figure 6b, p. 7; https://arxiv.org/abs/2411.01438; factury's research/papers/mao-skyserve-2025.md). These are backbone numbers between data centers; a person's path through their ISP, URnetwork's exit and the broker adds to them.

A model call pays at least one round trip before its first token. A call that opens a new TCP and TLS 1.3 connection pays about three: TCP's handshake, TLS 1.3's one-round-trip full handshake (RFC 8446, https://www.rfc-editor.org/rfc/rfc8446), then the request (derived). The design's direct path opens a new connection for every direct call, for privacy ("no connection reused across direct calls", DESIGN-COMPUTE §2.7), so it pays the larger number.

### 5.2 What it costs a person

- **People's limits.** "0.1 second is about the limit for having the user feel that the system is reacting instantaneously", "1.0 second is about the limit for the user's flow of thought to stay uninterrupted" and "10 seconds is about the limit for keeping the user's attention focused on the dialogue" (Jakob Nielsen, "Response Times: The 3 Important Limits", 1993, from *Usability Engineering*; https://www.nngroup.com/articles/response-times-3-important-limits/). One far round trip uses most of the first limit, and an agent task's sum of them can pass the second and third.
- A single chat reply: a seller on another continent adds 85 to 264 ms to the time to the first token, once per call (derived from the table). On a short reply that is enough to notice, by the 0.1 s limit above.
- An agent task: agents re-enter the model many times. "most configurations average between 12–62 turns" per task (Yuan et al., IISWC 2026, p. 4; https://arxiv.org/abs/2605.26297; factury's research/papers/yuan-agentic-workload-characteristics-2026.md). At 85 to 264 ms a turn, a far seller adds 1.0 to 16.4 s to a task with connection reuse, and about 3 to 49 s without (derived).
- SkyServe's authors argue that distance matters little for a single large request, which takes "several seconds, if not tens of seconds", but add: "With the rise of complex AI systems that use chained API calls, agents, ... we expect end-to-end latency to become more critical" (p. 6 and p. 7).
- In the owner's own measure, time-token goodput v3, useful time is valued at the reference model's speed, so added wall-clock time lowers goodput in proportion. A five-minute agent task that a far seller slows by 15 s loses about 5% of its time goodput (300 s / 315 s, derived), about what the cheapest power saves in price (section 3). Goodput multiplies the two, so for interactive work they cancel.

### 5.3 The classes of work

A stylized study of relocating inference by energy price sorts work by its latency budget: interactive chat and copilots at 100 to 300 ms; online question answering at 500 to 1,500 ms; background agents and async workflows at 5 to 60 s; offline batch at minutes to hours (Luo and Yang, arXiv 2604.27855, Table 4, p. 16; factury's research/papers/luo-relocatable-inference-demand-2026.md). In its simulation, "Class A remains 98.6% local and only 1.4% regional", while background agents put 68.7% and batch 79.1% where energy is cheapest (p. 22), and the joint policy "reduces electricity cost by roughly 8–10%" (p. 21). That is a saving on the electricity bill alone, from assumed numbers: "Values are scenario outputs, not forecasts" (p. 22).

Sidecar's work maps onto those classes:

| Sidecar work | Who waits | Class | Can it go far for a price? |
|---|---|---|---|
| A Harness turn with the person attached (apps, console, bot tab), a gateway call from a harness the person is using | the person | A | no |
| An agent's own calls with no person attached (agents launched by agents, enclave agents working alone) | nobody, but the result is awaited | C | yes, at run start |
| A scheduled program (§29.10) or a program run with a deadline | nobody until the deadline | D | yes, within the window |
| An enclave (§11) | the person, at SSH and attach | long-lived | its region is chosen once, at create |

## 6. Data transfer

- **Text is small.** "1 token is approximately 4 characters" in English (OpenAI help, "What are tokens and how to count them"; https://help.openai.com/en/articles/4936856-what-are-tokens-and-how-to-count-them). So 1 million tokens of text is about 4 MB (derived).
- **Transfer prices.** Azure: internet egress "Next 10 TB/Month": "$0.087 per GB"; "Between regions within North America" and within Europe "$0.02 per GB"; "From North America to other continents" "$0.05 per GB" (Azure bandwidth pricing; https://azure.microsoft.com/en-us/pricing/details/bandwidth/).
- **So:** a million input tokens cost about $0.0003 to send at internet egress prices (derived). Streamed output is larger, since each token usually travels as its own JSON event of a couple of hundred bytes, but a million output tokens is still only about 0.2 GB, under $0.02 (derived; the event size is our estimate from the common chunk format). Transfer is not a reason to place inference anywhere. It matters for enclaves that move repos and mail stores, and for staging model weights (section 8).

## 7. Cache locality

Agents resend their whole context on every call, and providers cache the shared prefix. Moving a run to another machine throws that cache away.

- **Agents' input is mostly repeated.** "with effective context caching, most input tokens are reused across turns, making execution decode-dominated while increasing dependence on long-lived KV-cache state" (Yuan et al., p. 1). "While the mean input-to-output ratio ranges from 53.9× to 559.8×, the mean append-to-output ratio is only 1.5×–7.3×" (p. 7). A production agent's builders report "the average input-to-output token ratio is around 100:1" and call "the KV-cache hit rate ... the single most important metric for a production-stage AI agent" (Yichao 'Peak' Ji, "Context Engineering for AI Agents: Lessons from Building Manus", 2025-07-18; https://manus.im/blog/Context-Engineering-for-AI-Agents-Lessons-from-Building-Manus).
- **Cached input is cheap where it is priced.** Anthropic: "Cache read tokens are 0.1 times the base input tokens price", and "By default, the cache has a 5-minute lifetime" (https://platform.claude.com/docs/en/build-with-claude/prompt-caching). The Manus post: "cached input tokens cost 0.30 USD/MTok, while uncached ones cost 3 USD/MTok", and it keeps hits by "using techniques like session IDs to route requests consistently across distributed workers".
- **Losing the cache is slow too.** When the cache thrashed in Yuan et al.'s Terminal-Bench run, the prefix-cache hit rate fell from 98.85% to 16.78%, generation throughput per request from 30.08 to 16.96 tokens a second, and prefill rose from 0.51 s to 2.24 s (Table II, p. 8).
- **The arithmetic.** A call with a 100,000-token context, 95% of it cached at 0.1 times the input price, costs the same as 14,500 uncached tokens. On a fresh machine it costs 100,000: 6.9 times as much (derived). A 5% saving from cheaper power can't pay for that unless the run stays on the new machine for many more calls.
- **TEE sellers price the cache too.** Chutes lists three prices per TEE model, input, output and cached input, the cached price a tenth of the input price: `Qwen/Qwen3.8-27B-TEE` at $0.039 / $1.25 / $0.0039 per million tokens, `moonshotai/Kimi-K3-TEE` at $1.85 / $9.50 / $0.185 (catalog fetched 2026-11-23 from https://llm.chutes.ai/v1/models, recorded in the sidecar repo's research_notes/Bittensor TEE inference and enclaves/chutes_sn64.md). On Chutes' encrypted path the caller names the instance (`X-Instance-Id`, same notes), so whether a call hits the cache depends on which instance the device picks.
- **What a lost cache costs there.** A call carrying 100,000 tokens of context, 95,000 of them cached, and 1,000 tokens out costs $0.0018 on the instance that holds the cache and $0.0052 on a fresh one for Qwen3.8-27B-TEE (2.8 times), and $0.036 against $0.19 for Kimi-K3-TEE (5.4 times) (derived from the 2026-11-23 prices above). On 2026-12-11 Chutes listed Qwen3.8-27B-TEE at $0.06 in and $1.25 out (tee-gpu-supply.md); with its cached price still a tenth of input, the ratio is 3.4 times (derived). Whether Chutes bills the cached price on its encrypted path is not documented that we found.
- **The design today.** DESIGN-COMPUTE §6.6, step 3, draws a new verified instance for every TEE call ("pick one at random, weighted by its load hint"), so a run's calls land on different machines and its cache hits depend on the provider sharing caches across them. The design already cares about cache hits on the direct path ("engy bills cached input", §6.6). Chutes lists a cached price (above); whether it applies on the encrypted path, and whether Partner P has one, is unknown.
- **The 5-minute lifetime** means a run that pauses to wait for a cheaper hour loses its cache. Waiting for a price belongs at a run's start, not in its middle.

### 7.1 Affinity also narrows what one broken machine sees

The design's random choice per call (§6.6, step 3) is meant to spread work, and the trust research keeps it so that "Random choice among verified instances ... limits how much any one broken machine sees" (policy.md, section 5). For an agent run the arithmetic goes the other way. Each call carries the run's whole context so far, so any instance that receives a late call sees nearly the whole run. With N verified instances and a run of K calls, a given instance receives at least one call of the run with probability 1 − (1 − 1/N)^K under a draw per call, against 1/N under one draw per run, and at most about 2/N under the two-draw rule of section 11.2 (derived):

| Instances N | Calls K | Draw per call | One draw per run | Two draws per run, at most |
|---|---|---|---|---|
| 3 | 12 | 99.2% | 33.3% | 66.7% |
| 10 | 12 | 71.8% | 10.0% | 20.0% |
| 10 | 30 | 95.8% | 10.0% | 20.0% |
| 10 | 62 | 99.9% | 10.0% | 20.0% |
| 50 | 30 | 45.5% | 2.0% | 4.0% |
| 50 | 62 | 71.4% | 2.0% | 4.0% |

So keeping a run on one instance saves money and time, and it also means one broken machine sees a tenth of the runs instead of nearly all of them, at N = 10. Spreading still helps across runs: each run's draw is fresh and random. The trust draft kept the draw per call; DESIGN-SECOND-PASS.md entry 21 settles it as this section does, one draw per run (D-TEE-8, Q-TEE-3).

## 8. Moving model weights

- **Sizes.** "The total size of DeepSeek-V3 models on HuggingFace is 685B", and "we only provide FP8 weights", so about 685 GB (https://huggingface.co/deepseek-ai/DeepSeek-V3). A 27B model in FP8 is about 27 GB (derived, one byte per parameter).
- **Time.** "acquiring an LLM checkpoint with a size of 130GB (e.g., LLaMA-2-70B) from S3 or blob storage takes a minimum of 26 seconds using a fast commodity network capable of 5GB/s" (Fu et al., OSDI '24, p. 137; factury's research/papers/fu-serverlessllm-2024.md). At 1 Gbit/s, 27 GB takes about 3.6 minutes and 685 GB about 1.5 hours; at 10 Gbit/s, 22 seconds and 9 minutes (derived). Loading into GPUs adds more: OPT-30B took 34 seconds into 4 GPUs (p. 137).
- **Money.** At Azure's $0.087/GB internet egress, one copy costs about $2.35 for 27 GB and $60 for 685 GB (derived). An 8-GPU machine left idle while it stages 685 GB for 1.5 hours wastes that many machine-hours too (gpu-cost-inputs.md gives the hourly rates).
- **So:** placement can't chase hourly price swings by moving a large model to a cold machine. It can only choose among machines already serving it. Weights move when a seller adds capacity, on the seller's schedule.
- **CO-49's chunks** (DESIGN-COMPUTE §6.5: each model file from the api in chunks checked one by one) serve devices' local models. The same signed, chunk-checked manifest could serve an enclave that runs its own model (a Lium GPU enclave), its measured image checking each chunk before loading it, so the weights it runs are bound to what the person's device verified. That is a possible later use, not a placement lever.

## 9. Scheduling by price, energy or carbon: the literature and practice

| Source | What was shifted | Saving | What it was a saving of |
|---|---|---|---|
| Qureshi et al., SIGCOMM 2009 (factury's research/papers/qureshi-cutting-electric-bill-2009.md) | CDN requests to the US hub with the cheapest hourly power | "at least 2%" with today's servers (p. 124); 5% at Google's elasticity (p. 131); over 30% only with fully proportional servers (p. 124) | the electricity bill |
| Radovanovic et al., Google, 2021 (factury's research/papers/radovanovic-carbon-aware-computing-2021.md) | flexible batch jobs, within 24 hours, to cleaner hours | "average cluster power drops by 1-2% during the highest carbon hours" (p. 12) | power at peak-carbon hours |
| Wiesner et al., Middleware '21 (factury's research/papers/wiesner-lets-wait-awhile-2021.md) | nightly jobs within ±8 h; ML jobs to the next workday | 4.1% to 33.7% by region for nightly jobs (p. 8); 2.5% to 8.5% for ML jobs (p. 9) | grid carbon |
| Luo and Yang, arXiv 2026 (factury's research/papers/luo-relocatable-inference-demand-2026.md) | inference requests across regions by latency class | 8% to 10% (p. 21) | the electricity bill, in a stylized simulation |
| Wu et al., NSDI '24 (factury's research/papers/wu-cant-be-late-2024.md) | deadline jobs onto spot capacity, on-demand as fallback | 27% to 84% (p. 185) | total compute cost |
| Mao et al., EuroSys '25 (factury's research/papers/mao-skyserve-2025.md) | model replicas onto spot GPUs across regions and clouds | 43% on average (p. 1) | total serving cost |
| AWS Bedrock global cross-Region inference | Claude requests to any commercial AWS region | "approximately 10% on both input and output token pricing compared to geographic cross-Region inference" (https://docs.aws.amazon.com/bedrock/latest/userguide/global-cross-region-inference.html) | the price |
| Claude on Google Cloud, global endpoint | requests to "any region with available capacity" | "Multi-region and regional endpoints cost 10 percent more than global endpoints" (https://platform.claude.com/docs/en/build-with-claude/claude-models-on-google-cloud/google-managed, reached from https://platform.claude.com/docs/en/build-with-claude/claude-on-vertex-ai) | the price |

Two patterns:

1. **Shifting by energy or carbon saves a few percent of the power bill.** Power is a small share of inference cost (section 3), so the saving on total cost is smaller still.
2. **Using idle capacity saves a multiple.** Spot capacity "can be 8%–50% that of on-demand instances" (SkyServe, p. 3), and spot is "typically 3–10× cheaper" (Wu et al., p. 185). Inference sellers price idle capacity the same way (gpu-cost-inputs.md, summary item 9 and its discount table): 50% off for batch work at OpenAI, Anthropic, Google, Bedrock and Azure; 30% to 40% off at OpenAI for 2-hour and 8-hour windows; and DeepSeek's 2026 V4 prices charge weekday peak hours at twice the off-peak rate. Its 2025 off-peak discount ended on 2025-09-05. The market prices freedom of location for frontier models at about 10%, a figure that covers capacity and utilization as well as power.

Google says why only some work moves: its flexible jobs "tolerate delays as long as their work gets completed within 24 hours", while user-facing services and customers' VMs "are not temporally flexible and therefore not affected by the new system" (Radovanovic et al., p. 1).

## 10. "It doesn't matter who or where": what still matters

TEEs do widen who sidecar can buy from: at A1, the machine's holder is outside the boundary short of a physical attack (DESIGN-COMPUTE §4.3). Five things still depend on who and where.

1. **Time.** Section 5. Interactive work stays near the person.
2. **The cache.** Section 7. A run stays where it started.
3. **The law.**
   - Sanctions and export controls decide where a US company may buy compute and where advanced GPUs may legally be (electricity-prices.md; law-and-location.md).
   - Data-protection law may decide where personal data may be processed. The EU data protection board's guidance on transfers says that where a processor in a third country "needs access to the data in the clear", "the EDPB is, considering the current state of the art, incapable of envisioning an effective technical measure to prevent that access from infringing on the data subject's fundamental rights", and that it "does not rule out that further technological development may offer measures that achieve the intended business purposes, without requiring access in the clear" (EDPB Recommendations 01/2020, version 2.0, adopted 2021-06-18, para. 94, pp. 34 to 35; https://www.edpb.europa.eu/system/files/2021-06/edpb_recommendations_202001vo.2.0_supplementarymeasurestransferstools_en.pdf). Whether a TEE is such a measure is untested; it is a question for counsel.
4. **Place can't be checked.** "existing CVM attestation mechanisms only certify what code is running, not where it is running" (Rezabek et al., arXiv 2510.12469, p. 1; factury's research/papers/rezabek-proof-of-cloud-2025.md). A seller's region is its own claim, unless a custody registry covers the machine (the design's A2).
5. **Physical custody.** The machine's holder can still attack its memory physically, which no attestation shows (DESIGN-COMPUTE §2.6). A cheap price says nothing about who holds the machine. That is the trust half (physical-attacks-and-custody.md and policy.md).

## 11. The proposed placement policy

### 11.1 Principles

1. **Compare prices, not energy.** Each seller's posted price already carries its power bill, its hardware and its margin. Sidecar compares those prices. It never looks up power prices or carbon, which it can't verify and which are a small share of cost (section 3).
2. **Any verified seller may compete.** This is where the owner's point holds: a TEE lets sidecar buy from a seller it doesn't trust, wherever its machines are. An offer competes only if the signed policy pins it and it meets the person's floor (A1, A2, AP or `none`). An offer never moves a run below the label the person picked. If the trust entry adopts its host classes (policy.md: H2 a named custodian, H3 an anonymous holder), an offer never moves a run to a lower class either, and the data rules there (no `private`-marked run, enclave or indexer on H3 by default) bind before any price does.
3. **Close for people, cheap for waiting work.** Interactive turns never trade time for price (section 5). Work that waits, scheduled programs above all, takes the cheapest offer that meets its deadline.
4. **A run stays where it started.** Moving a run throws away its cache (section 7). Placement is decided when a run starts; a run changes instance only if its instance fails or fails verification.
5. **The device chooses.** A broker that could steer calls to a machine it chose could aim them at a machine whose holder can attack it (DESIGN-COMPUTE §2.7). So the device makes every choice, at random within limits, and a price that changes its choice must come from the seller itself (11.3).
6. **Place is a claim.** A seller's region is shown as its claim. Only a machine a custody registry covers, the design's A2, counts as proof of where it is (section 10).

### 11.2 Which work goes where

| Work | Rule | Numbers |
|---|---|---|
| **Interactive turn**: a Harness run the person is attached to, the console, the bot tab, a gateway call from a harness in use | The model the person picked, on the provider its name names (CO-18). At the run's first call the device draws two verified instances at random and takes the one whose time to first token, measured from its own past calls, is lower. It keeps that instance for the whole run. | Prefer instances whose measured first-token time is within 100 ms of the fastest the device has seen. No instance is picked more than about 2/N of the time among N (factury's research/papers/mitzenmacher-power-of-two-choices-2001.md). The device redraws after a failure, a failed verification, or 10 minutes of the run's idle, when the cache has expired anyway (5-minute lifetime, section 7). |
| **Background run**: an agent working with no person attached, an enclave agent alone | As an interactive turn, unless the person turned on "Any verified seller" for that model (11.4). Then the device takes the cheapest equivalent offer for the run's expected tokens. | An equivalent offer is taken only if it is at least 10% cheaper on the run's expected token mix (11.3). 10% is the price the market puts on freedom of location (section 9). |
| **Scheduled program with a deadline** (§29.10) | Chosen at the run's start: the cheapest equivalent offer whose expected finish meets the deadline, a seller's batch tier included. During the run each step keeps its instance. Wu et al.'s rule guards the deadline: a run that falls behind a steady pace to its deadline moves its next step to the normal tier (factury's research/papers/wu-cant-be-late-2024.md). | It never misses the deadline for a saving. It waits only at its start or between steps that share no context, never mid-step. It offers a "cheapest by" choice only when some offer is at least 10% cheaper than running now. |
| **Enclave** (§11) | Its provider is picked at create, by price per hour for the shape among the providers that meet the floor. In the person's own cloud, the wizard lists regions with their hourly price and measured round trip. | The wizard's default is the cheapest region within 50 ms of the device creating it. Nothing moves until a planned move (§11.11). |

### 11.3 How prices are found and compared

- **Discovery.** The broker reads each provider's prices hourly and the catalog every 24 hours, as today (DESIGN-COMPUTE §9.6). Each remote entry gains four fields:
  - `weights`: the identity of the model's weights and quantization, as the policy pins it. Two entries are equivalent only if their `weights` match. The same model in FP8 and in FP4 are not equivalent.
  - `tier`: `interactive` or `batch`, each with its own three prices: input, output and cached input.
  - `region`: the seller's claim, shown as a claim.
  - `custody`: whether a registry covers the machine.
- **Equivalence is measured, not assumed.** At AP no seller's evidence covers the weights, so the record keeps a model's name at the level "reported" (DESIGN-COMPUTE §6.8). Sellers of the "same" open model differ: Moonshot's K2 Vendor Verifier found Chutes' tool calls on K2-thinking 68.10% similar to Moonshot's own, with 83.05% schema accuracy, where others reached 100% (results dated 2025-11-15, before Chutes' miner software began rejecting nodes without a TEE on 2026-07-31, per the miner README commit of that date recorded in the sidecar repo's research_notes/Bittensor TEE inference and enclaves/chutes_sn64.md; whether its TEE models differ is untested). It warns that buyers "prioritize lower latency and cost, but may inadvertently overlook more subtle yet critical differences in model accuracy" (https://github.com/MoonshotAI/K2-Vendor-Verifier). So two offers count as equivalent only if the harness bench (§18.1) scores them within a set margin on the same tasks, as well as matching `weights`. An offer that falls out of the margin leaves "Any verified seller" until it passes again.
- **A price that steers must be the seller's.** When an equivalent offer's price would change the device's choice, the device checks that price against the seller's own published list, fetched over its own TLS through the tunnel as it fetches evidence today (§6.6, step 1), or against a price the seller signs. So a breached broker can't steer calls by misreporting prices.
- **The comparison.** Each offer's price for a run is E = p_in × (1 − h) × I + p_cached × h × I + p_out × O. Here I and O are the run's expected input and output tokens, and h its expected share of cached input. The device takes them from the run's own history, or from its program's last run. For agents h is high: input runs 54 to 560 times output, but new input only 1.5 to 7.3 times (Yuan et al., p. 7).
- **The switching rule.** A run moves to another offer only if what it would save over its remaining calls exceeds the cache it would lose, C × (p_in − p_cached), where C is the context it has cached. With the prices in section 7 that almost never happens mid-run. So equivalent offers are chosen at run start.
- **The record.** Each call's record already names its model and provider (DESIGN-COMPUTE §6.8). It gains the tier, the price paid and the region claim, so a run's spend can be explained after the fact.

### 11.4 What the person sees and controls

The owner's rules apply: few controls, one meaning each, and nothing changes a run's model by itself (DESIGN-SECOND-PASS entry 12).

- **Interactive work: nothing new to set.** The picker shows each model's price as today. Each message's badge adds the seller's region claim beside its label.
- **"Any verified seller"**, per model in the picker, shown only where the policy pins several equivalent offers. It is off by default. When on, the row shows the lowest current price, the record names the seller each run used, and the label never drops below the person's pick. This is the person's own act, so a run's model still never changes by itself.
- **Schedules gain one choice: "On time" or "Cheapest by [time]".** It is shown only when an offer at least 10% cheaper exists for the program's models. The schedule's card shows "Saved $X this month".
- **Teams gain one setting, "Where models may run".** It is "Anywhere" by default, or a list of regions. A region list admits only machines a custody registry places there. Others are shown, with the reason, as "region claimed, not verified". This follows the trust research's position that place counts as evidence only from an infrastructure provider's root (factury's research/papers/rezabek-proof-of-cloud-2025.md, as amended by the trust researcher).
- **Spend** (CO-22) keeps its per-service totals and adds one line, "Saved by waiting".

### 11.5 What URnetwork asks sellers for

*Decided 2026-12-11 (CO-116, Q-TEE-5): these asks wait until after launch.*

These go with the existing asks: the questionnaire URnetwork sent Partner P (DESIGN-SECOND-PASS entry 10) and the Chutes questions.

1. **A batch tier**: requests answered within a stated window (1 to 24 hours) at a discount. Frontier providers sell exactly this at half price (gpu-cost-inputs.md). It fills a seller's idle TEE capacity, which is where the money is (section 9).
2. **Cached-input pricing on the encrypted path**, and a stable instance per run, so a run's cache survives.
3. **A region claim per instance**, and custody evidence where the seller can give it. Tinfoil, NEAR AI and Chutes publish no locations today (tee-gpu-supply.md).

### 11.6 What it saves, honestly

| Lever | Typical size | Who captures it | Source |
|---|---|---|---|
| Cheapest power instead of typical power (9¢ → 5¢) | 3% to 5% of an owned GPU's cost; 1% to 3% of rental prices | the seller, in its price; sidecar sees it only through prices | section 3 |
| Cheapest power instead of expensive power (20¢ → 5¢) | 10% to 16% of an owned GPU's cost | the seller, as above | section 3 |
| Freedom of location, as the market prices it | about 10% | sidecar, if equivalent offers compete | section 9 |
| A TEE's own overhead | 0% to 8% more GPU time | the seller, in its price | section 4 |
| Keeping a run's cache | 2.8× to 5.4× per call on a 100,000-token agent turn | sidecar, by run affinity | section 7 |
| Idle capacity: batch tiers, off-peak hours, spot | 50% off for batch at OpenAI, Anthropic, Google, Bedrock and Azure; 30% to 40% off for 2- to 8-hour windows at OpenAI; DeepSeek's peak hours at twice its off-peak price; spot 40% to 82% below on-demand | sidecar, if TEE sellers offer such tiers | section 9, gpu-cost-inputs.md |
| Distance on interactive work | adds 1 to 16 s to an agent task, about 5% of a five-minute task's time goodput | the person's time | section 5 |

### 11.7 Where it lands in the design (for the drafter)

- DESIGN-COMPUTE §6.3: the catalog's `weights`, `tier`, `region` and `custody` fields.
- §6.4: the router's equivalent offers, under the person's opt-in.
- §6.6, step 3: the instance choice, two random draws plus run affinity, replacing one draw per call weighted by the load hint. This needs the trust review's sign-off.
- §9.6: prices per tier; a request names its tier.
- §11.7, step 3: the broker picks the cheapest provider meeting the shape and the floor, unless the person named one.
- §16.4: `compute.placement` with `regions` and `custody_only`.
- §29.10: "Cheapest by", with Wu et al.'s deadline rule.
- DESIGN-UI: the picker's "Any verified seller", the schedule sheet's choice, the badge's region claim, and the spend line.
- Tests in INTEGRATION.md section 10's format: a broker that misreports a price is refused; a run keeps its instance across calls; a schedule never misses its deadline; a region list refuses a claimed-only machine.

## 12. Questions for the owner

Each has the recommended option first.

*Decided 2026-12-11, as entry 21's questions (CO-116): Q-PLACE-1 as recommended (Q-TEE-2); Q-PLACE-2 settled in entry 21, one draw per run, by peer review as recommended (Q-TEE-3); Q-PLACE-3 as recommended (Q-TEE-4); Q-PLACE-4 otherwise: the asks wait until after launch (Q-TEE-5); Q-PLACE-5 as recommended (Q-TEE-9); Q-PLACE-6 as recommended (Q-TEE-15); Q-PLACE-7 merged with the trust research's Q-TT-1 into Q-TEE-1, decided as "Verified sellers compete for your work, so you can pay the lowest verified price. Your device checks each machine before it sends anything, and shows who holds it."*

**Q-PLACE-1. Should a model sold by several verified sellers run on whichever is cheapest?**
- (a) **Yes, by the person's choice per model ("Any verified seller")**, with the same weights and at least the same label, and the seller named on every message. *Recommended.* It is the owner's "doesn't matter who": the TEE makes any verified seller safe at its label, sellers compete on price, and the 1.20 markup passes the saving on. It is opt-in because the owner's picker rule keeps a run's model from changing by itself (entry 12).
- (b) Yes, by default for every open-weight model. More saving, sooner, but a run's seller changes without the person's act.
- (c) No: one seller per model name, as today (CO-18).

**Q-PLACE-2. How should the device pick a seller's instance?**
- (a) **Two random draws, the faster wins, kept for the whole run.** *Recommended.* It keeps a run's cache, which is worth 2.8 to 5.4 times per call at Chutes' prices, and it cuts the first-token wait. It also exposes each run to fewer machines: at 10 instances and 30 calls, any one instance sees part of 96% of runs under a draw per call, but at most 20% under this rule (section 7.1). A fast machine can't pull in more than about 2/N of runs. Entry 21 settles it this way (Q-TEE-3), the trust draft's per-call draw included.
- (b) Keep today's random draw per call, weighted by the load hint.

**Q-PLACE-3. Should scheduled programs run when it's cheapest?**
- (a) **Yes, as a choice per schedule, "Cheapest by [time]", offered only when some offer is at least 10% cheaper.** *Recommended.* Batch work is where waiting pays (section 9), and a deadline keeps it predictable. Inference sellers already price by the hour: DeepSeek charges its weekday peak hours at twice its off-peak rate, and OpenAI takes 30% to 40% off for 2- to 8-hour windows (gpu-cost-inputs.md). Until a TEE seller does the same, the choice stays hidden.
- (b) Yes, for every schedule by default, finishing by the end of its catch-up window.
- (c) No: schedules run on time.

**Q-PLACE-4. Should URnetwork ask TEE sellers for a discounted batch tier?**
- (a) **Yes, now, with the existing asks to Chutes and Partner P.** *Recommended.* Idle capacity is worth far more than cheap power. Frontier providers sell it at half price, and spot capacity runs 40% to 82% below on-demand (gpu-cost-inputs.md); the IEA notes that "Microsoft, Amazon and Google offer spare capacity at discounts of up to 90%". Cheap power moves an owned GPU's cost 3% to 5% against typical power. Chutes reported a global GPU shortage in February 2026, so its idle hours may be few (tee-gpu-supply.md). Still, it costs nothing to ask, and it blocks nothing (CO-67).
- (b) Not now.

**Q-PLACE-5. Where may a Team's models run?**
- (a) **A Team setting, "Where models may run": Anywhere by default, or regions that only custody-registered machines can prove.** *Recommended.* Residency rules such as the EU's need proof of place, which attestation alone can't give (section 10).
- (b) Regions by the seller's claim. Simpler, but a claim is not proof.
- (c) No region setting.

**Q-PLACE-6. Should URnetwork run or recruit GPUs where power is cheapest?**
- (a) **Not now. Buy from verified sellers, compare their prices, and ask for batch tiers.** *Recommended.* Power is a small share of GPU cost. TEE GPUs are data-center parts, not home rigs: only Hopper, Blackwell and the RTX PRO 6000 Server Edition have a GPU TEE, on Intel TDX or AMD SEV-SNP hosts, and no energy-first host sells one yet (tee-gpu-supply.md). Machines URnetwork holds would let URnetwork read them by physical attack, the reason the self-hosted enclave decisions were shelved (design/reports/Self hosted secure enclaves.md).
- (b) Pilot a seller program for owners of TEE GPUs, paid like URnetwork's bandwidth providers.
- (c) Host URnetwork's own TEE GPUs at a cheap-power site.

**Q-PLACE-7. How should sidecar describe this to people?**
- (a) **"Any verified seller can bid for your work, so you pay the lowest verified price."** *Recommended.* It is true and checkable: the device verifies each seller and sees each price. It follows the owner's copy rule of saying what the product does, its price and its safety.
- (b) "Your AI runs wherever energy is cheapest." Sidecar can't verify where a machine is or what its power costs, and energy moves the price by a few percent.
- (c) Say nothing about placement.

## 13. What we don't know

- **Where the TEE sellers' machines are, and what power they pay.** Chutes' and Lium's miners are anonymous. Partner P has told us nothing yet. No seller publishes its power cost.
- **Whether TEE prices track cost at all.** Chutes' were subsidized "at a ratio of roughly 22-40:1" by token emissions, implying "an unsubsidized price of roughly $1.41 per million tokens" (Pine Analytics, "The Bear Case for Bittensor (TAO)", 2026-03-23, https://pineanalytics.substack.com/p/the-bear-case-for-bittensor-tao). The post says the revenue behind the ratio is self-reported. While prices are set by emissions rather than costs, a seller's cheap power barely shows in its price. When emissions fall, prices may jump.
- **Whether Chutes bills the cached price on its encrypted path,** and whether it can keep a run on one instance. Not documented that we found (section 7).
- **Whether any TEE seller will sell a batch tier.** We found none that does, and none has been asked.
- **What a TEE costs, measured independently.** The one independent study measured single Hopper GPUs; the Blackwell numbers are NVIDIA's own benchmarks (section 4).
- **The real path from a person to a seller.** Our latency numbers are data-center backbone round trips. Sidecar's TEE path runs device → broker → seller's gateway → miner, through URnetwork's network, and no one has measured it.
- **Sidecar's own turn counts.** We used published agent traces (12 to 62 turns); the harness bench (§18.1) can measure sidecar's.
- **The law.** Whether processing in a TEE abroad counts as a transfer of personal data is untested (section 10; law-and-location.md).
- **Whether two sellers' "same" model is the same.** At AP nothing proves the weights (DESIGN-COMPUTE §6.8), and sellers have differed (section 11.3).
- **How much TEE capacity exists.** No market-wide count exists. Chutes showed 364 GPUs serving on 2026-12-11 and cut its inventory by about two-thirds between December 2025 and May 2026. Cocoon had about 4 to 16 workers in February 2026 (tee-gpu-supply.md).
- **What remote cheap-power sites cost beyond power.** Construction, rent, network and staff at such sites; the cost research found no source (gpu-cost-inputs.md, unknowns).
