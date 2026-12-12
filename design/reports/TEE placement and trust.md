# A TEE lets any verified seller compete for your work, but who holds the machine, and where, still matter

The owner wrote, on 2026-12-11: "using tee you can find the cheapest energy to run models any where in the world, it doesn't matter who or where it runs" (CO-113). Read that day against the chip makers' own documents, 2024 to 2026's attack papers, NVIDIA's GPU documents, the law, power markets and GPU costs, half of it holds: **a TEE does let sidecar buy inference from a seller it doesn't trust, wherever its machines are, so more verified sellers can compete for a person's work. But it matters who holds a machine, since no chip maker protects a TEE from its holder; it matters where, since the law turns on place and payee and the check names no place; and the cheapest energy barely moves the price, since power is 1% to 3% of what GPUs rent for and only the seller sees it.** DESIGN-SECOND-PASS.md's entry 21 designs what follows, and the owner decided its questions on 2026-12-11 (CO-116): every TEE label names who holds the machine; enclaves and partners' weights may run on any attested TEE, the holder and the risk disclosed; a person or a Team can say where their work may run; sidecar never pays for work in places it may not; sellers of the same model compete on their own verified prices; and each run stays on one machine. All of it is built in the second pass.

Eleven notes hold the evidence, each quote checked against a downloaded copy of its source: the [index and verdict](../../research_notes/TEE%20placement%20and%20trust/README.md); the trust half, [a policy](../../research_notes/TEE%20placement%20and%20trust/policy.md), [what attestation proves](../../research_notes/TEE%20placement%20and%20trust/attestation-proves.md), [physical attacks and custody](../../research_notes/TEE%20placement%20and%20trust/physical-attacks-and-custody.md), [side channels, host control and rollback](../../research_notes/TEE%20placement%20and%20trust/side-channels-host-control-rollback.md), [NVIDIA's GPU confidential computing](../../research_notes/TEE%20placement%20and%20trust/gpu-cc.md) and [law and location](../../research_notes/TEE%20placement%20and%20trust/law-and-location.md); and the economics, [placement and policy](../../research_notes/TEE%20placement%20and%20trust/placement-and-policy.md), [electricity prices](../../research_notes/TEE%20placement%20and%20trust/electricity-prices.md), [GPU cost inputs](../../research_notes/TEE%20placement%20and%20trust/gpu-cost-inputs.md) and [who sells GPU TEE capacity](../../research_notes/TEE%20placement%20and%20trust/tee-gpu-supply.md).

## No chip maker protects a TEE from whoever holds the machine

Every vendor leaves the physical holder out. AMD: "on-line DRAM integrity attacks, such as attacking the DDR bus while the VM is actively running, are out of scope" (SEV-SNP white paper, 2020, p.6), and it declined to fix Battering RAM, TEE.fail and DDRop for that reason (AMD-SB-3024, 3040, 3048). Intel said TEE.fail "does not change Intel's previous out of scope statement for these types of physical attacks" (2025-10-28-001). NVIDIA: "Invasive package probing and fault injection are outside this GPU threat model" (2026-10-13). The attacks are cheap: DDRop's parts total "$159" and TEE.fail's cost "under $1000", and with brief access they read memory and, on Intel, extract the key that signs the very check sidecar's devices run, so a holder can then serve work from machines with no TEE at all. Intel's own advice is that "Relying parties should understand the physical protection properties of the platforms they are trusting." None of these attacks has a public report of use against a production deployment; secret use wouldn't be public either.

The research community's answer is evidence of custody: Intel's Platform Ownership Endorsements, AMD's per-cloud VLEK, a cloud's TPM bound to the TEE, and the Proof of Cloud Alliance's registry. Each turns "anyone" into a named party with something to lose. None stops that party from attacking its own machine.

## The check names a chip, never a place

"existing CVM attestation mechanisms only certify what code is running, not where it is running" (Proof of Cloud, arXiv 2510.12469, p.1). A seller's region is its own word. Only a custodian's evidence ties a machine to a place, and then the place is still the custodian's word, backed by its accountability.

## The host reads some things without touching the machine

A host that only runs the machine, with no parts in hand, can recover a prompt on Intel's TDX from the memory trace of its tokenization on the CPU, a GPU TEE notwithstanding (TDXRay, IEEE S&P 2026); learn a conversation's topic from its stream's record sizes, "often >98% AUPRC" on 28 models (Whisper Leak, 2025); single-step either vendor's guest; return an old disk; and withhold the work, which no TEE promises against. On AMD's Milan, a software-only chain forges reports "for any firmware version" (arXiv 2605.12990). Shaping the stream inside the TEE, in batches of 5 or more tokens or at a constant rate, works where random padding as deployed barely helped.

## The law turns on place and payee, whatever the encryption

The US Data Security Program judges a host's access "without regard for the application or effect of any security requirements" and covers hosts resident in six countries; buying services performed in Iran is a prohibited import under OFAC's strict liability; under the GDPR a controller should know every sub-processor's "name, address, contact person". No regulator has said whether processing inside a TEE abroad is a transfer. The notes hold fourteen questions for counsel; none is answered here. What the design can do is refuse hosts in the places sidecar may not pay for, require providers with anonymous hosts to commit to that in writing and screen their hosts, and let customers who must name a place require one.

## Energy is a small share of what inference costs

In our model of an owned 8-GPU H100 server (about $250,000 over five years, 70% of rated power, a PUE of 1.36, colocation at $196 a kW-month), energy is 4.1% of the cost per GPU-hour at 5¢ a kWh, 7.1% at 9¢ and 14.6% at 20¢. Moving from typical to cheap power saves 3% to 5% of owned cost, and 1% to 3% of today's rental prices. Published estimates agree: Epoch AI puts energy at "averaging 9%" of frontier training's hardware and energy, and the IEA calls electricity "a small share of the total costs". Hourly price swings are large, Germany's median daily spread was $0.127 a kWh in 2025, but a steady load pays an averaged, usually hedged price, and a busy GPU is worth far more than its power. Shifting work by energy or carbon saves a few percent of power. And sidecar can't see any of it: the seller pays the power bill, and no TEE seller publishes where its machines are.

## What does move the price

- **Keeping a run's cache.** Agents resend their whole context every call; at Chutes' prices a 100,000-token turn costs 2.8 to 5.4 times more on a machine that lost the cache, and prefill time quadruples.
- **Idle capacity.** The frontier providers sell batch work at half price, and spot GPUs list 40% to 82% below on-demand.
- **More verified sellers competing.** The market prices freedom of where work runs at about 10%: AWS's and Google's global endpoints for Claude cost that much less than regional ones.

## One machine per run, not a new one per call

The design drew a new verified instance for every call, and the trust research's first draft kept that "to spread the work". For an agent's run it does the opposite. Each call carries the run's whole context so far, so a machine that takes any late call sees nearly the whole run: at 10 instances and 30 calls, any one instance would see part of 96% of runs. Drawing two instances at random at a run's start and keeping the faster for the whole run caps that at 20%, two in N, however fast a malicious instance answers, and keeps the cache and its seconds. Spreading across runs, which each run's fresh draw keeps, is what bounds a broken machine.

## What sidecar can say

The sentence as written can't be used: its "who" is false by the chip makers' own threat models, its "where" by the law and by what the check can show, and its "cheapest energy" claims what sidecar can't see. Two researchers proposed replacements: "Runs where power is cheapest; your device checks the hardware first and shows who holds it and what they could see", whose first clause the device can't check; and "Any verified seller can bid for your work, so you pay the lowest verified price", which names an auction that doesn't happen and is true only where the person opts in. The owner chose the entry's recommendation (CO-116): **"Verified sellers compete for your work, so you can pay the lowest verified price. Your device checks each machine before it sends anything, and shows who holds it."** It keeps the pitch and claims only what the device checks.

## What entry 21 takes

- Every TEE label names the machine's holder, a custodian named by custody evidence or an anonymous holder, and a seller's region shows as its claim.
- Agents' enclaves, the mail indexer and partners' weights on any attested TEE, as the owner chose over the recommended named-holder default (CO-116): the create sheet lists offers by price, each naming its holder, and the disclosure says what that holder could read or copy, to the person who creates an enclave, to each member before their first grant to the indexer, and to the weights' owner.
- A residency a person or a Team can require, which only a custodian's evidence meets.
- No host in places under comprehensive sanctions or resident in the Data Security Program's countries of concern; written commitments from providers with anonymous hosts, asked after launch; counsel in parallel.
- Any verified seller, the person's choice per model: the cheapest seller of the same weights at each run's start, its price checked against the seller's own.
- One instance per run, the faster of two drawn.
- Cheapest by, for schedules, once a TEE seller sells a batch tier or prices by the hour.
- The asks to TEE sellers, batch tiers, cached-input prices, region claims, custody evidence, host-place commitments and shaped streams, after launch, as the owner chose (CO-116).
- All of it in the second pass, as the owner chose (CO-116); until then the TEE path launches with today's checks, the residual recorded.
- The trust research's fixes to the device's checks: Intel's early collateral, TD_RELAUNCH_ADVISED refused, PAGE_SWAP_DISABLE as a guest policy bit, SMT off for key-holding enclaves, Milan off anonymous holders, GPU evidence chained to the session, "relays fresh NVIDIA evidence" for "reuses", and a Go verifier of NVIDIA's evidence, which does exist.

## Open points

- Peer review decides the entry's three technical questions: one instance per run, the hardware and evidence floors, and shaping the stream.
- Counsel's fourteen questions, above all whether anonymous hosts can be processors of EU and UK data and what screening the sanctions rules expect of payments to them.
- What Partner P's and Chutes' machines are and where: no TEE seller publishes its hosts' places or power costs, and the asks wait until after launch.
- Hourly price statistics for Spain and the Swedish and Finnish zones were left out of the notes: the only interval data at hand carried a licence for internal use.
