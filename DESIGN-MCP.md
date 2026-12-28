# MCP and agents: the full sidecar through MCP

The owner, 2026-12-18: "instead of writing these ammendments to DESIGN-SECOND-PASS.md, please write them to sidecar/DESIGN-MCP.md" (CO-159).

**What this is.** The design of the agent track: agents as URnetwork's customers, with or without a person, and the whole sidecar available through MCP (CO-146), locally under any connected harness and hosted through a network's MCP enclave. All of it is v1 scope (CO-156: "i want this full new spec done for v1").

**Changed on 2026-12-27** (DESIGN.md owner decisions 1596 and 1597). The handoff and the plain front aren't built, and URnetwork's server gives no sign-in for a private tool. A person's own computer serves the private tools to assistants outside URnetwork, on every plan, at its own address (51.30). Where a text below still names the handoff or the plain front, in the alternatives, the risks and the changes of 2026-12-18, it tells what was planned then.

**How it relates to the other documents.** It amends [DESIGN.md](DESIGN.md), [DESIGN-COMPUTE.md](DESIGN-COMPUTE.md), [DESIGN-UI.md](DESIGN-UI.md), [HANDOFF.md](HANDOFF.md), [DESIGN-DEFER.md](DESIGN-DEFER.md) and [INTEGRATION.md](INTEGRATION.md) section 10, as an entry of [DESIGN-SECOND-PASS.md](DESIGN-SECOND-PASS.md) does, and is written in that file's entry format ("How to read an entry"). It was drafted as that file's entry 31 and moved here by CO-159.
- Its design text becomes DESIGN-COMPUTE.md §51 ("To become DESIGN-COMPUTE.md §51", below).
- Its numbered changes ("Changes to the current text") are applied when it is folded in, in one commit, as DESIGN-SECOND-PASS.md's "Folding an entry in" says: with the second pass, after that file's entry 30. Its body here then becomes one line naming the fold.
- Until then the current documents stand, and the parts [AGENTS-HANDOFF.md](AGENTS-HANDOFF.md) names are built from this file, as the second pass's entries built before the merge are.
- It quotes the current documents as DESIGN-SECOND-PASS.md's entries 1 to 30 leave them, and says where one of them changes the same text. Here "entry N" always means that file's entry N.
- Its IDs continue the current documents' series: CO-146 to CO-175, UI-86 to UI-97, K-141 and K-142. Its own series are R-AG, D-AG, Q-AG and the AGENT tests.
- **The targets since the merge** (CO-163 to CO-175, UI-89 to UI-97), set by the owner on 2026-12-18 after this file merged to main as a1500f979, are in this file's own text where they change it, in §51.22 to §51.28, which follow §51.21 so that the section numbers the tracks' commits cite stay put, and in change items 52 to 71 and DESIGN-UI.md items 5 to 11. §51.28 lists every target with its status. The owner asked for them here: "Update DESIGN-MCP.md with all targets" (CO-173).
- **The launch decisions of 2026-12-19** (CO-176 to CO-179, UI-98): v1 launches on what is built, agent-only networks' MCP enclaves on Cathedral as offered; no public copy claims an MCP enclave's privacy can be verified until `ur-enclave` builds reproducibly and a public log holds its measurements, both after launch; agent-only networks are sold as egress plus wallet sign-up until a provider gives evidence per room; and the parts that waited for the second pass's merge to main are built now against the second pass's `sidecar` branches. They are in §51.29, which follows §51.28, in D-AG-42 to D-AG-45, and in change items 72 to 76. `/mcp`'s subline drops "and out of reach of our servers" until the gate opens (UI-98).

**Its tests.** AGENT-1 to AGENT-40 are indexed in this file's [Tests](#tests) section, with what the harness needs and their order. INTEGRATION-SECOND-PASS.md doesn't list them. At the fold they go into INTEGRATION.md section 10, after NOTICE.

**Its implementer's note** is [AGENTS-HANDOFF.md](AGENTS-HANDOFF.md). HANDOFF.md §11 links both.

## Contents

- [The owner's words](#the-owners-words)
- [Summary](#summary)
- [When it lands](#when-it-lands)
- [To become DESIGN-COMPUTE.md §51](#to-become-design-computemd-51)
  - [§51.22 to §51.28: the targets since the merge](#5122-on-demand-start-at-the-networks-own-address), and [§51.28's status of each](#5128-the-targets-since-the-merge-and-where-each-stands)
  - [§51.29: launch on what's built, the claim's gate, and building on the `sidecar` branches](#5129-launch-on-whats-built-the-claims-gate-and-building-on-the-sidecar-branches) (2026-12-19)
- [Changes to the current text](#changes-to-the-current-text)
- [Changes to the owner's earlier positions](#changes-to-the-owners-earlier-positions)
- [DESIGN-UI.md](#design-uimd)
- [Other files the fold touches](#other-files-the-fold-touches)
- [Tests](#tests)

## The owner's words

> CO-146: "the important thing is tht the full sidecar is available via the mcp server" (2026-12-18, the agent track's goal)

> CO-147: "I want the agent track to allow using sidecar fully as a local mcp/orchestrator or using whatever the hosted mcp can provide" (2026-12-18, Q-AG-1)

> CO-148: "scoped keys are good, but the agent needs to be able to run all by itself also" (2026-12-18, Q-AG-2)

> CO-149: "our mcp needs to do the full scope of sidecar not just proxy: storage, mail, tls edge, ip routing, auditing, harness" (Q-AG-4); "our mcp needs to also help connect with private models via the harness"; "our mcp should be considered a kind of enclave that can run a remote harness and do things … we can call it mcp enclave"; then, told that the hosted MCP would spin up an enclave and run `ur` commands in it: "correct mcp faciliates spinning up an enclave and running ur commands in it" (2026-12-18)

> CO-150: "we should force mcp enclaves to set up a team plan and then add x402 compute credit"; "The mcp enclave needs to be able to spin up and work entirely over x402 payment" (2026-12-18)

> CO-151: "the canonical mcp.bringour.com should front the user enclave, and hand off to mcp.<x>.ur.network if possible" (Q-AG-9); then "Can't we use the tls session to transparently forward the mcp.bringyour.com encrypted connection to the enclave somehow?"; then, told that ECH's split mode does that under each network's own name, with `mcp.bringyour.com` as the public name, that the client must still be set up with the network's name and its TLS library must support ECH, and that it waits on the ECH keys and records: "let's plan on ech split mode and push this modernization of enclave privacy" (2026-12-18)

> CO-152: "our docs should explain how ech split mode is truly private mcp" (2026-12-18)

> CO-153: "we can coin the term "connected harness""; "we should also have docs on how to run the local ur mcp server and get the same, even underneat another harness" (2026-12-18)

> CO-154: "We will roll this as an ammendment to the sidecar second pass being built now from DESIGN-SECOND-PASS.md" (2026-12-18, Q-AG-11); then, asked what the entry holds: "Whole track in the entry; fixes now (Recommended)" (2026-12-18)

> CO-155: "Yes handing off work from a harness to a private model via the hosted mcp enclave should be possible by handing it to the harness in the enclave" (2026-12-18)

> CO-156: "i want this full new spec done for v1. fold it into DESIGN-SECOND-PASS.md and write a handoff note to the implementer" (2026-12-18; it also answers Q-AG-15, the merge order: the whole track in v1, with no first slice chosen)

> CO-157: "use the bringyour docker org that we use today" (2026-12-18, of the egress container)

> CO-158: Answered the agent track's questions one at a time (2026-12-18), as mmm/SIDECAR-AGENTS.md records them: Q-AG-3, "free under the limit, paid skips it"; Q-AG-5, "yes, for agent-only networks"; Q-AG-7, "the same rule as enclaves (R-ENC-10)"; Q-AG-8, "Prepaid credit + inline 402 (Recommended)"; Q-AG-10, "Plain front, disclosed"; Q-AG-6, "Within a Team too"; Q-AG-13, the usage API, "Yes, counts only (Recommended)"; Q-AG-14, pricing, "Same prices over x402 (Recommended)"; Q-AG-16, the egress packages, "Yes, under urnetwork (Recommended)"; Q-AG-17, who gets the agent track, "Open by feature gate"

> CO-159: "instead of writing these ammendments to DESIGN-SECOND-PASS.md, please write them to sidecar/DESIGN-MCP.md" (2026-12-18; this file was drafted as DESIGN-SECOND-PASS.md's entry 31 and moved here)

> CO-160: "also it should be possible to run our harness via the local stdio mcp so our harness can be a subagent" (2026-12-18)

> CO-161: Answered the drafting's questions one at a time (2026-12-18): Q-AG-22, "Yes, with disclosure"

> CO-162: Answered the drafting's other four questions one at a time (2026-12-18): Q-AG-18, "Yes, one exception (Recommended)"; Q-AG-19, "Accept as proposed (Recommended)"; Q-AG-20, "Agent acknowledges (Recommended)"; Q-AG-21, "Hybrid first, X25519 second (Recommended)"

The owner's words since the merge (2026-12-18, after a1500f979). The plan, mmm/SIDECAR-AGENTS.md, and the mockups' README, mmm/agentview/README.md, record each; CO-167 to CO-170, CO-174, CO-175, UI-96 and UI-97 were relayed to the drafting by the session that asked them.

> CO-163: "we should make ti clear that every network has mcp.<you>.ur.network preconfigured, and sending an request to mcp.<you>.ur.network with ech will do x402 to start the enclave on demand. the enclave does not have to be running to answer the first request, which will be the x402 payment"; then, asked what answers that first request (Q-AG-23): "Front answers, payment only (Recommended)" (2026-12-18)

> CO-164: "can we also ask agents for reviews via the feebback path?"; then, asked how (Q-AG-24): "Private ratings only (Recommended)" (2026-12-18)

> CO-165: "agents don't buy UR pro. They buy teams with x402", and "we need the agent pages to sell to agents what they actually buy"; then "agents can also add data packs and compute credits with x402" (2026-12-18)

> CO-166: "the cli install on both human and agent should show how to run it from `docker run ...` to isolate it in a sandbox", and "there should be a docker option and an install option" (2026-12-18)

> CO-167: Asked whether the curated stores' OAuth clients get a path with no x402 (Q-AG-25, the marketplace report's first decision): "Yes, build listing-safe mode (Recommended)" (2026-12-18)

> CO-168: Asked whether a purchase with no sign-in answers 402 (Q-AG-28, the report's sixth decision): "Yes, 402 before sign-in (Recommended)" (2026-12-18)

> CO-169: Asked about AWS Marketplace (Q-AG-29, the report's fifth decision, whether AWS's USD-settled x402 counts as "by x402"): "Also an MCP server listing" (2026-12-18)

> CO-170: "Include a list of all the marketplace we will list with and without x402 enables in DESIGN-MCP.md" (2026-12-18)

> CO-171: Asked for the MCP Registry name (Q-AG-26): "New name io.github.urnetwork/mcp (Recommended)"; then, for the publish workflow, "Enable Actions on this repo (Recommended)", then "Allow Actions for urnetwork/mcp only" (2026-12-18)

> CO-172: "add dns to the mcp enclave also, you manage your <you>.ur.network zone" (2026-12-18)

> CO-173: "Use maximum parallel agents", then "Update DESIGN-MCP.md with all targets" (2026-12-18)

> CO-174: "Server-clock offset + tell the user" (2026-12-18, after a VM whose clock ran 8 hours fast got no contracts, their 60-minute deadlines looking expired)

> CO-175: Asked what `fetch`'s 402 offers in place of the Pro month, since agents never buy UR Pro (Q-AG-36): "Team month, once it ships (Recommended)"; then, of this file's update: "Add fetch's 402, then merge (Recommended)" (2026-12-18)

> UI-86: "The ur.io /agents page needs to adjust to the new full mcp teams private enclave spec" (2026-12-18)

> UI-87: Answered Q-AG-12, when the new page publishes: "Build behind a flag (Recommended)", then "just call it /agent-beta and we update the route when the features launch" (2026-12-18)

> UI-88: Answered where /agent-beta is found before launch: "Noindex, linked from /agents (Recommended)" (2026-12-18)

> UI-89: "We can highlight how our use of ech makes it truly a private enclave for agents to have their own privacy 'give your agents privacy'"; then approved word for word, in place of "Give your agents privacy", the H1 "Give your agent its own privacy" and its subline "An MCP enclave keeps your agent's work out of sight of the network, and out of reach of our servers. You keep the audit, the caps and the off switch." (2026-12-18)

> UI-90: Asked to stress that "our egress routing blocks illegal activity the agent might do, and the own network routing lets the agent access all of your ingrastructure"; then approved word for word: "Privacy, not a free pass. Before your agent's traffic leaves the network, our safety policy refuses known-abuse destinations, abused ports, BitTorrent and bulk mail." and "Your infrastructure, on your terms. Grant your agent your private servers, ports and model servers by name. Nothing is reachable until you grant it, every grant expires, and one switch takes it back." (2026-12-18)

> UI-91: "I don't see any mention of how ech makes the mcp enclave truly private"; then "\"Encrypted Client Hello (ECH)\" also explain how ech does a redirect direct to your enclave under the hood" (2026-12-18)

> UI-92: "I prefer the agent pages sell to an agent buyer about what an agent can do, not what a human can do"; "agents care about the cli and the mcp", and "agents care about teams plan and x402"; "I think all of the top pages (/, products, cli, mcp,) need to target an agent buyer when on agent mode"; "we should just rename /agents-beta to /mcp"; "please keep mocks local at mmm/agentview/" (2026-12-18)

> UI-93: "The ur.io site should have a selector for human and agent at the bottom like a language selector"; then "is it possible for the agent pages should have a minimal html encoding of the markdown for browsers, and serve pure markdown for direct gets e.g. curl etc" (2026-12-18)

> UI-94: "also list cheaper private inference models as a benefit of the mcp harness"; "also list exposing services to the internet and mail as mcp features"; "also list rapid fixes and features via feedback as a benefit of mcp enclave" (2026-12-18)

> UI-95: "on our top level stays we list number of networks for urnetwork. can we also list number of mcp enclaves also to indicate agentic use cases?"; then, asked which count (Q-AG-27): "All enclaves ever created" (2026-12-18)

> UI-96: Asked whether an agent version may mark a feature that isn't live "(beta)", as the drafts in mmm/agentview do, or leave it out (Q-AG-34): "Show with \"(beta)\" labels" (2026-12-18)

> UI-97: Asked what `/agents` does at launch, now that the page is `/mcp` (Q-AG-35): "/mcp is the page; /agents redirects (Recommended)" (2026-12-18)

The owner's words of 2026-12-19. mmm/SIDECAR-AGENTS.md records each. CO-176 to CO-178 answer the first three questions of an internal comparison of the MCP enclave with other agent platforms, drafted for the owner and not merged, each asked one at a time with a recommendation.

> CO-176: Asked whether a reproducible `ur-enclave` image and a public append-only log of its measurements gate the public claim of the MCP enclave's privacy: "Gate the image, log it (Recommended)" (2026-12-19)

> CO-177: Asked what moves agent-only networks off privacy by policy while Cathedral's rooms have no attestation of their own: "Ask providers for room evidence (Recommended)" (2026-12-19)

> CO-178: "we need to move forward with launch with cathedral. we need to make what we have work for the first version"; then, asked how CO-176 fits that launch: "Launch now; gate only the claim (Recommended)" (2026-12-19)

> CO-179: "Keep building DESIGN-MCP.md against the sidecar branches. The sidecar branches are mostly landed." (2026-12-19)

> UI-98: Asked what `/mcp`'s subline (UI-89) says at launch, since its clause "out of reach of our servers" doesn't hold on Cathedral as offered and is the kind of claim D-AG-43 holds (Q-AG-37): "Drop the clause (Recommended)" (2026-12-19)

The track was planned in mmm/SIDECAR-AGENTS.md on 2026-12-18 from outside advice to sell sidecar to agents. The plan's questions were asked one at a time, each with a recommendation; the answers above settle all of them. Its first stage, the server-main fixes (the MCP x402 path run end to end, the stale docs and the MCP Registry republish), ships separately on server main and mmm, outside this entry (CO-154's "fixes now").

**Status.** Drafted 2026-12-18; every question of the plan decided (CO-146 to CO-158, UI-86 to UI-88), then CO-159 to CO-162. **v1 scope** (CO-156): the whole track is built for v1, beside M6 and M10 and with M14's enclaves, as 51.21 says, and Team billing lands ahead of the rest of M6. The owner has answered all five questions the drafting found where the decided track meets an earlier rule (51.19): Q-AG-22 (CO-161), and Q-AG-18 to Q-AG-21, each as recommended (CO-162). Merged to main as a1500f979; then the owner set the targets since the merge (CO-163 to CO-175, UI-89 to UI-97), each in §51.22 to §51.28 with its status, and answered Q-AG-23 to Q-AG-29 and Q-AG-34 to Q-AG-36. Four questions are open for the owner, Q-AG-30 to Q-AG-33, which the marketplace report left open (51.19). None of them blocks a build. It depends on the ECH keys and records that are not yet live (connect/ECH.md §8), on Team billing, on x402 compute credit, on an enclave provider under R-ENC-10, on the docs corpus's publication process, and on counsel's review of the no-logs and plain-front disclosures. [AGENTS-HANDOFF.md](AGENTS-HANDOFF.md) is the implementer's note.

IDs: CO-146 to CO-162 follow DESIGN-SECOND-PASS.md entry 30's CO-145, and UI-86 to UI-88 follow entry 23's UI-85, both checked on 2026-12-18 against origin/main, origin/sidecar, every remote branch and every local worktree of the sidecar repo, none of which uses them. The plan's questions keep their numbers as Q-AG-1 to Q-AG-17 (its Q1 and Q2 are Q-AG-1 and Q-AG-2; its Q4 to Q8 are Q-AG-13 to Q-AG-17); the drafting's own are Q-AG-18 to Q-AG-22. Requirements are R-AG, decisions D-AG and tests AGENT.

IDs since the merge: CO-163 to CO-175 follow CO-162, UI-89 to UI-97 follow UI-88, R-AG-19 to R-AG-29, D-AG-25 to D-AG-41, Q-AG-23 to Q-AG-36, AGENT-31 to AGENT-40, K-142 and G-MCP-bootstrap follow this file's own. Checked on 2026-12-18 against origin/main (a1500f979), every remote branch (origin/sidecar and the split1 and handoff branches), every local branch, and the working tree of every sidecar worktree, the four agent tracks' among them: none uses any of them. DESIGN-UI.md's Q-UI-89 is another series. CO-175, UI-96, UI-97, D-AG-39 to D-AG-41 and Q-AG-36 were checked the same way before they were added, with origin/main still at a1500f979.

IDs of 2026-12-19: CO-176 to CO-179, UI-98, D-AG-42 to D-AG-45 and Q-AG-37 follow this file's own. Checked on 2026-12-19 against origin/main (f2998fa08), every remote branch, every local branch and the working tree of every sidecar worktree, none of which uses them.

## Summary

**The goal** (CO-146). The full sidecar is available through MCP, in two modes with one catalog (CO-147):
- **Local:** `ur mcp` under any agent harness, a **connected harness** (CO-153), with sidecar as the agent's orchestrator and the whole catalog.
- **Hosted:** `mcp.bringyour.com`, with no install. It spins up an **MCP enclave** for the agent's network and runs `ur` commands in it (CO-149). The MCP enclave is a sidecar enclave (§11) whose daemon serves the whole catalog over MCP's HTTP transport, storage, mail, the TLS edge, IP routing, the audit and a remote harness among them, and its keys never leave it.

**An agent runs by itself** (CO-148). It signs itself up with its own wallet key and mints its own scoped key, with no person (Q-AG-3: free under the per-source limit, and a paid sign-up skips it). A person may attach its network later, but never has to. An agent-only network is born in its MCP enclave, which makes the network's keys; anyone can check that enclave's attestation against the published image measurement (Q-AG-5).

**Paid entirely over x402** (CO-150). An MCP enclave runs only on a Team plan. An agent-only network is a Team of one, its agent's account its Owner, and buys its Team month and its compute credit by x402 at the design's prices (Q-AG-14): the Team month at UI-16's price, and credit in §48.7's $5 steps. Credit is prepaid; when it runs short, any call answers 402 inline with the top-up, the agent's x402 client pays, and the call is retried (Q-AG-8). Team billing lands ahead of the rest of M6 for this.

**Private by ECH split mode** (CO-151). `mcp.bringyour.com` is the canonical address and the ECH public name. A client that speaks ECH reaches the enclave at `mcp.<net>.ur.network` inside an encrypted ClientHello: an observer sees only `mcp.bringyour.com`; our front decrypts only the inner ClientHello, learns the network's name, and forwards the connection still encrypted; TLS ends inside the enclave, under a certificate whose key was made there and is bound in its attestation. Every enclave endpoint gets the same. A client without ECH follows a handoff to `mcp.<net>.ur.network` by SNI passthrough, or, where it can't, a plain front that reads the session, which the privacy pages disclose (Q-AG-10). `ur mcp --enclave <net>`, a one-line stdio bridge for any harness, speaks ECH and checks the enclave's attestation itself. A ur.io docs page says exactly what each party sees (CO-152). An MCP enclave may also run on Cathedral as offered, with its disclosure (CO-161), where split mode's promise doesn't hold, and the docs say so. Every network has `mcp.<net>.ur.network` and its ECH record from creation; while no enclave runs, the front answers a request there itself, under a bootstrap certificate of its own, with only the x402 payment and a "starting" status, and paying starts the enclave on demand (CO-163; 51.22).

**Private models** (CO-149, CO-155). A connected harness, or any MCP client, hands a task to the MCP enclave's own Harness, which runs it on the private model named: a granted model server, a Team member's connected-harness model by that member's grant, or later an enclave model. Within a Team, by the member's own grant, never across Teams, and never resold (Q-AG-6).

**Sidecar's Harness as a subagent** (CO-160). Through the local `ur mcp`, any connected harness hands a task to sidecar's own Harness as it would to a subagent of its own, on the models and enclaves the network can use, the MCP enclave's Harness and private models included, and gets its progress, approvals and result back, with steer and stop.

**Around it.** Usage per key per day, counts only (Q-AG-13). A one-line local egress for agents without `ur`: `bringyour/egress` on Docker Hub, `npx @urnetwork/egress` and the pip SDK (Q-AG-16, CO-157). The agent track is open by feature gate, not the Burner and Bot waitlist (Q-AG-17). Docs for the local `ur` MCP under any harness (CO-153). A new agents page built at `ur.io/mcp`, first named `/agent-beta` (UI-92 renamed it), noindex and linked from `/agents` until launch, when `/agents` redirects to it (UI-86 to UI-88, UI-97; 51.15).

**What it keeps.** No traffic logs: usage is counts, never sites, content or DNS. The server never stores a user's IP. No content key outside a device or an enclave. No server of URnetwork's carries a private tool's call (51.9). No superlatives, no earnings figures.

**Since the merge** (CO-163 to CO-175, UI-89 to UI-97; §51.28 has each one's status):
- **On-demand start** at the network's own address, the front answering only the payment until the enclave runs (CO-163; 51.22).
- **What agents buy:** a Team month, data packs and compute credit, all by x402; never UR Pro. `fetch`'s 402 offers the Team month once it ships, data packs when out of data, and at the free plan's proxy cap, until then, the limit in plain words (CO-165, CO-175; 51.8).
- **Agent mode on ur.io:** the same URLs give an agent version of /, /products, /cli and /mcp, sold to the agent itself and leading with the MCP and the CLI: markdown for direct gets, a minimal HTML rendering for browsers, the same facts, nothing logged, and search crawlers always get the page. A footer selector reads "View for: Humans · Agents" (UI-92, UI-93; 51.23).
- **The /mcp page**, renamed from `/agent-beta`: the owner's approved lead, guardrails and reach lines; "MCP enclave" defined, never "private MCP" and never "truly"; ECH spelled out and explained under the hood; the enclave's benefits (UI-89 to UI-91, UI-94, CO-172; 51.23). Features that aren't live are shown now, labeled "(beta)" (UI-96). `/mcp` stays the agents page, and at launch `/agents` redirects to it (UI-97).
- **`ur` installs two ways:** sandboxed in Docker (`bringyour/ur`) or by the install script (CO-166; 51.13).
- **Agent reviews are private ratings only,** through `support_send`, with one "did the fix work?" (CO-164; 51.24).
- **Listing-safe mode** for the curated stores' OAuth clients, and **a 402 before sign-in** for everyone else (CO-167, CO-168; 51.25).
- **The listings:** every marketplace, with and without x402, AWS among them; the MCP Registry renamed (CO-169 to CO-171; 51.26).
- **The home band** counts every MCP enclave ever created (UI-95; 51.27).
- **Server time for deadlines:** the SDK judges contract deadlines on server time, and a skewed clock is named as the cause, for people's apps, `ur`, agents and the MCP enclave alike (CO-174; 51.27).

**Since 2026-12-19** (CO-176 to CO-179; 51.29):
- **Launch on what's built:** v1 ships the MCP enclave as designed, agent-only networks' enclaves on Cathedral as offered with its disclosure, and no new v1 scope (CO-178).
- **The claim's gate:** no public copy claims an MCP enclave's privacy can be verified until `ur-enclave` builds reproducibly and each release's measurement is in a public append-only log. Both come after launch; until then copy describes the enclave by what it is (CO-176, CO-178).
- **Agent-only networks** are sold as egress plus wallet sign-up, their enclave's privacy by policy, until a provider gives evidence per room; URnetwork asks Cathedral and Hippius for it (CO-177).
- **Built against the `sidecar` branches:** the parts that waited for the second pass's merge to main are built now on branches cut from each repository's `sidecar` branch (CO-179).

## When it lands

In v1 (CO-156), as 51.21 places each part: Team billing at M4, ahead of the rest of M6; agent sign-up, agent keys and the local egress at M4 with the agent-reach slice; the connected harness's wording and docs with M3's `ur install` and M11's harness models; sidecar's Harness as a subagent with M11, on other devices and the enclave with M14; x402 compute credit and the inline 402 with M12a; the MCP enclave, ECH split mode, born-in-enclave networks and the hand-off into the enclave's Harness with M14; the pages with M13a's site. The targets since the merge land as 51.21 adds them: the `bringyour/ur` image with M3; listing-safe mode, the 402 before sign-in, never UR Pro for agents, and server time for deadlines with M4, on server main ahead of the milestones where they can; agent mode, the /mcp page, the footer selector and the listings' copy with M13a; agent ratings with M13b's support skill; the on-demand start and the home band's count with M14. The listings themselves follow the marketplace report's phases (51.26). It folds in with the second pass, after DESIGN-SECOND-PASS.md's entry 30 (see the preamble). It quotes the current documents as that file's entries 1 to 30 leave them, and says where one of them changes the same text.

## To become DESIGN-COMPUTE.md §51

### 51.1 Purpose and scope

This section designs the agent track (CO-146): agents as URnetwork's customers, with or without a person. It covers the two modes and their one catalog; agent sign-up and agent keys; agent-only networks; the MCP enclave; its Team plan and x402 payment; its endpoint, ECH split mode on every enclave endpoint, the handoff and the plain front; private models through the enclave's Harness and within a Team; sidecar's Harness as a subagent of any connected harness; usage; the connected harness and the local `ur` MCP; the one-line local egress; who gets it; and the pages. The hosted MCP's control-plane tools on server main (`server/mcp`: locations, an agent's proxy, balance, purchase, usage) are named where the catalog needs them; their server work, and the fixes CO-154 ships now, are server main's.

It builds on §7.10's remote Harness, §7.12's attached sessions, §9's balance as entry 23 leaves it (§48.8's x402 top-up), §11's enclaves, §15.2's MCP tools, and DESIGN §13's TLS edge.

### 51.2 Requirements

| Id | Requirement | Source |
|---|---|---|
| R-AG-1 | The whole sidecar catalog is available through MCP: locally under any harness, and hosted through an MCP enclave | CO-146, CO-147, CO-149 |
| R-AG-2 | One catalog: local and hosted modes serve the same tool names and schemas; a tool a mode can't serve yet answers what it needs | CO-147; Q-AG-1 |
| R-AG-3 | An agent signs itself up, mints its own scoped key and runs with no person; a person may attach its network later | CO-148 |
| R-AG-4 | An MCP enclave is a sidecar enclave that runs `ur` commands and a remote Harness for its network, its keys made inside it | CO-149 |
| R-AG-5 | In an agent-only network an MCP enclave runs only on a network with a Team plan, and can be started and run entirely over x402 | CO-150 |
| R-AG-6 | x402 buys prepaid compute credit, and a short balance answers 402 inline with the top-up | CO-150; Q-AG-8 |
| R-AG-7 | `mcp.bringyour.com` is the canonical address. In an agent-only network it names the network's MCP enclave at `mcp.<net>.<root>`; in a network with a person it serves the public tools and names the person's own address. It never sends a session on | CO-151, DESIGN.md owner decision 1596 |
| R-AG-8 | Every enclave endpoint is reached by ECH split mode, `mcp.bringyour.com` its public name, TLS ending inside the enclave | CO-151 |
| R-AG-9 | No server of URnetwork reads a private tool's call or answer: the plain front isn't built | DESIGN.md owner decision 1596, in place of Q-AG-10 |
| R-AG-10 | A ur.io docs page says exactly what each party sees on a split-mode MCP session, and claims nothing the design doesn't support | CO-152 |
| R-AG-11 | A harness, or any MCP client, can hand a task to the MCP enclave's Harness to run on a private model | CO-155 |
| R-AG-12 | A member's harness models and model servers serve their own network and, by their own grant, their Team's members' agents; never across Teams, never resold | Q-AG-6 |
| R-AG-13 | Usage per key per day, counts only: bytes, enclave hours, model calls and purchases with their x402 settlement ids; never sites, content or DNS | Q-AG-13 |
| R-AG-14 | User-facing text calls a harness running `ur mcp` a connected harness; docs show how to run the local `ur` MCP under any harness | CO-153 |
| R-AG-15 | A one-line local egress for agents without `ur`, signed and released through factury | Q-AG-16, CO-157 |
| R-AG-16 | Each agent feature opens to any network by its own gate, with abuse and load controls in place of a waitlist | Q-AG-17 |
| R-AG-17 | The whole track is v1 scope; Team billing lands ahead of the rest of M6 | CO-156 |
| R-AG-18 | Sidecar's own Harness runs as a subagent of any connected harness through the local `ur mcp`, on the models and enclaves the network can use, with its progress, approvals and result returned and steer and stop | CO-160 |
| R-AG-19 | Every network has `mcp.<net>.<root>` and its ECH record from creation; while no enclave runs, the front answers a request there with the x402 payment and a "starting" status only, and paying starts the enclave on demand | CO-163; Q-AG-23 |
| R-AG-20 | Agents buy a Team month, data packs and compute credit, all by x402; no agent-facing surface offers UR Pro | CO-165 |
| R-AG-21 | An agent rates URnetwork privately, a score and text through `support_send`, and is asked "did the fix work?" once per fixed item; nothing asks an agent for a public review | CO-164; Q-AG-24 |
| R-AG-22 | A curated store's OAuth client sees no x402 terms, price or payment step in any tool, description, schema or result, and its usage bills the network's balance | CO-167; Q-AG-25 |
| R-AG-23 | A purchase with no sign-in answers 402; paying with no account creates an agent-only network bound to the paying wallet and returns its key once; the agent SKUs are discoverable | CO-168; Q-AG-28 |
| R-AG-24 | One endpoint everywhere, listed on the marketplaces 51.26 names, with x402 where a channel allows it and listing-safe mode where it doesn't; AWS gets an x402 product and an MCP server listing | CO-169 to CO-171 |
| R-AG-25 | ur.io serves an agent version of /, /products, /cli and /mcp at the same URLs to `Accept: text/markdown` and known user-triggered agents, as markdown for direct gets and a minimal HTML rendering for browsers, with the same facts, nothing logged, and the human page always for search crawlers; the footer offers "View for: Humans · Agents" | UI-92, UI-93 |
| R-AG-26 | The /mcp page carries the owner's approved lines word for word, defines "MCP enclave" by checkable criteria and stated limits, spells out "Encrypted Client Hello (ECH)" and explains it under the hood, and lists the enclave's benefits only as the design supports them; never "private MCP", never "truly" | UI-89 to UI-91, UI-94, CO-172 |
| R-AG-27 | Wherever `ur`'s install is shown, a sandboxed Docker option and the install script are both offered | CO-166 |
| R-AG-28 | ur.io's home band shows the count of MCP enclaves ever created, an aggregate from stats.json | UI-95; Q-AG-27 |
| R-AG-29 | Contract deadlines are judged on server time; a device, `ur` host or enclave whose clock is off by more than a few minutes is told so, with the fix, never "Can't reach URnetwork" | CO-174 |
| R-AG-30 | A person's own computer serves the private tools to assistants outside URnetwork, on every plan. It is off until the person turns it on at that computer. Each assistant is let in by itself, by the person's approval, for chosen parts of the network and a chosen time, and is seen and removed in every app. TLS and the sign-in end on that computer | DESIGN.md owner decisions 1596, 1597 |

### 51.3 What exists (2026-12-18)

- **The hosted MCP** (`server/mcp`, `https://mcp.bringyour.com`) is an OAuth 2.1 resource server with two tools, `providerLocations` and `fetch` (DESIGN §16.3; `server/mcp/tools.go`). `fetch` runs on URnetwork's server, hands out no proxy credentials, and retires at Bot launch (entry 30 item 2). Its x402 path "has never executed end to end" (`server/mcp/MCPv2.md`), which CO-154's fixes run on server main.
- **Sign-in.** OAuth offers `authorization_code` and `refresh_token` only (`server/oauth/discovery.go`), so an unattended agent has no grant. Guest networks are refused for MCP and x402.
- **Sign-up with no person** exists but is not documented for agents: `POST /auth/network-create` takes a wallet signature (`wallet_auth`) or a seedphrase (`server/model/network_model.go`). A per-source limit allows 5 sign-ups per address bucket per day, and per /24 or /48.
- **x402** is on: `GET /x402/skus` answers, `vault/main/x402.yml` has `enabled: true`, and USDC settles on Base and Solana through Coinbase's facilitator. It sells a Pro month and data packs. A client's default cap of $1 a payment leaves only the smallest data pack.
- **The design.** Entry 23 lets an agent top up its own network by x402 in $5 steps, within its daily budget (§48.8, Q-TIER-5). §11 designs enclaves, each one of its sponsor's devices (R-ENC-11), admitted only after a verifying device checks its evidence (R-ENC-6). §7.12 runs tasks in attached sessions for the person's own devices only (CO-52's Q-HARN-15). DESIGN §13's TLS edge routes by SNI without terminating, publishes no ECH configs and refuses to publish the daemon's MCP port (§13.7's control panels; D-TLS-10). ECH split mode is deferred (DESIGN-DEFER.md, "ECH in split mode").
- **ECH on the platform edge** (connect/ECH.md). Built: connect's front, in Go 1.27.5, terminates ECH for the api and connect names, public name `cdn.ww.dev`, with the hybrid kem MLKEM768-X25519 ("Hybrid from the start", owner, 2026-12-09). One accepted key is on every front; nothing is advertised and no HTTPS record exists, so no client offers ECH yet (§8's steps 5b and 6 are the owner's). Go 1.27.5's TLS server already acts as an ECH split-mode backend: a ClientHello whose ECH extension is of the inner type is accepted with no keys, and the server writes the acceptance confirmation (crypto/tls `processECHClientHello`, `handshake_server_tls13.go`). The client-facing half of split mode, which decrypts an outer hello and forwards the inner one, is not in Go and is not built.
- **sidecar.** `mcp/catalog.go` holds the local MCP's catalog; `mcp/harness_install_*.go` install it into Claude Code, Codex, Grok Build, Antigravity, Gemini CLI and Copilot CLI, the release's install list being `claude`, `codex` and `grok` until each other adapter's live conformance passes (entry 29 item 1). `tlsedgeservice/clienthello.go` reads ECH's presence only and routes on the outer name.
- **Installs.** The `ur` CLI does not install yet: `release_signer` is empty in `mmm/ur.io/astro/public/app/install.sh` and `ur.io/app/ur/latest.json` answers 404. The pip SDK is not published.
- **Listings** (added 2026-12-18, after the merge). The MCP Registry serves `io.github.urnetwork/mcp` 2026.12.17 from the repository `urnetwork/mcp`, renamed from `urnetwork/skill`, whose old URL GitHub redirects; `io.github.urnetwork/registry` is deprecated in every version, pointing at the new name (CO-171). Glama mirrors the old entry as Unhealthy, its probe meeting OAuth's 401; the Gemini CLI gallery indexed the repository as "agent skill"; mcpservers.org has a submission pending from 2026-12-15; Zapier app 252875 is a private draft. SKILL.md told code to "pay for its own plan upgrade over x402" until urnetwork/mcp 24f28c6, which sells agents only data packs and adds the README, the PNG logo, the `urnetwork` Claude Code marketplace and Antigravity's plugin files. The hosted MCP's `fetch` still offers only the Pro month at a plan limit, and `POST /x402/purchase` answers 401 before any 402 (51.25, 51.26).
- **Since the merge, on branches only.** The four agent tracks built much of this file on branches (51.28 names each). None of it is merged or deployed.

### 51.4 Two modes, one catalog

| | Local | Hosted | By a person's own computer |
|---|---|---|---|
| What runs | `ur mcp`, the stdio server, under the agent's harness: a connected harness (51.13) | `mcp.bringyour.com`, then an agent-only network's MCP enclave at `mcp.<net>.<root>` (51.7, 51.9) | the same MCP server as `ur mcp`, in `ur`'s daemon or in the one that a desktop app runs in its own process, at `https://assistant-<h>.<net>.<root>/mcp` (51.30) |
| Install | `ur`, in one line (51.13) | none; any MCP client | the URnetwork app or `ur` on a computer that is awake; nothing for the assistant |
| Keys | on the agent's device | made in the MCP enclave, never leaving it (§11.4) | on that computer |
| The catalog | all of it, each tool group behind its milestone's gate | all of it once the network has an MCP enclave; before that the control-plane tools only | the tools of the parts that the person allowed (51.30) |

**One catalog** (R-AG-2; Q-AG-1). Both modes serve DESIGN §16.5's catalog with §15.2's additions, by the same names and schemas, generated from `mcp/catalog.go`. A tool a mode can't serve yet is listed and answers what it needs, never missing: on hosted mode before the network has an MCP enclave, a content tool (storage, mail, the record, search, the Harness) answers `needs_enclave`, naming `enclave_create` and the one-line `ur` install; a tool whose gate is closed answers `not_available_yet`, naming its milestone. The plan's short names (`models`, `run`, `run_status`, `steer`, `stop`) are not added: the catalog keeps §15.2's `harness_models`, `harness_run`, `harness_run_wait`, `harness_run_steer` and `harness_run_stop`.

**The control-plane tools** need no content key and are served by `mcp.bringyour.com` itself on server main: `providerLocations`, an agent's proxy (`proxy_create`, `proxy_release`: an HTTPS or SOCKS5 proxy at a chosen location), `buy` (an x402 SKU), `usage` (51.12), and `enclave_create`, `enclave_status` and `enclave_stop` for the network's MCP enclave. They keep the names the catalog gives them in both modes. `compute_balance` is a private tool, since the balance is the network's own and our public server can't read it. `providerLocations` is served in both modes. In `ur mcp`, `proxy_create`, `proxy_release` and `usage` answer `hosted`, with the address of the server that has them. `buy` and `approval_answer` answer `person` and say where the person does it. `disclosure_ack` gives the disclosure's text and version and acknowledges nothing outside an agent-only network.

**The answers' wire** (D-AG-37, the designer's, proposed, as track B built it). Both modes send a tool they list but can't serve as one JSON-RPC error: code -32011, sidecar's `McpCodeUnavailable` ("The call needs what this daemon does not offer yet, or cannot read now"), with a constant message that echoes no argument. Its data is `{answer, tool}` and, for `not_available_yet`, the `milestone` or the `gate`, or for `needs_enclave`, `next_tool: "enclave_create"` and the one-line `install`; it has `address` where another server serves the tool, and `answer` may also be `hosted` or `person`. An agent tells the answers apart by `data.answer`, never by the message. The hosted MCP embeds the catalog's rendered document, `mcp/catalog.json`, which ur.io's local `ur` MCP page also builds its tool table from (51.13), and a test fails when either copy is stale.

**The scopes** (D-AG-38, the designer's, proposed, as track C built it). The hosted MCP's authorization server and resource metadata keep `mcp:read` and `mcp:fetch`, and gain `mcp:enclave`, which `enclave_create`, `enclave_stop` and `disclosure_ack` need, since each bills the network or binds it. The resource names the scopes of the tools it lists and no other: `mcp:enclave` exactly while the catalog is listed, as it is unless `mcp.yml` says no, and a request that names no scope takes the same ones. The authorization server accepts `mcp:enclave` always. `proxy_create` and `proxy_release` need `mcp:fetch`. A token without a tool's scope gets the challenge that names it.

### 51.5 Agent sign-up and agent keys

**Sign-up with no person** (R-AG-3; CO-148). An agent creates its network with its own wallet key: `POST /auth/network-create` with `wallet_auth`, or a seedphrase. `ur signup --agent` does it in one step, the wallet key made on the device and kept in its keychain. The network is marked `agent_only` (§2.8's new field; 51.16) until a person attaches (51.6).

**The wallet signs in with two signatures** (CO-148 with owner decision 821; 2026-12-23). A Solana wallet signs with Ed25519 alone, and DESIGN §2.6 assumes that whoever sees such a public key may find its private key. So the network `ur signup --agent` makes holds a double key too, Ed25519 and ML-DSA-65 (D-PROTO-27), and api asks for its signature beside the wallet's.
- **The key** comes from the wallet's own 32-byte secret seed: `HKDF-SHA256(seed, empty salt, "urnetwork-sidecar-v1/wallet-sign-in-key", 32 bytes)` is the seed of a double key as DESIGN §6.9 makes one. Nothing further is stored or can be lost, and the wallet's exported secret alone recovers the network.
- **Why the wallet's public key doesn't give it away** (RFC 8032, 5.1.5 and 5.1.6). The public key is `[s]B`, where `s` is the first half of SHA-512(seed) with a few bits set. Whoever solves it learns `s`. From `s` and any signature they also learn that signature's nonce, which is itself SHA-512 of the hash's other half and the message. None of these is the seed: reaching it means inverting SHA-512 over 256 random bits, which costs a quantum computer about 2^128 steps, as an AES-256 key does. So they can sign as the wallet and can't derive the double key. This needs a seed drawn at random, as `ur` draws it. It does not hold for a wallet whose secret is an expanded key without its seed, or whose seed came from something guessable.
- **What it signs**: the label `urnetwork-sidecar-v1/wallet-sign-in`, a zero byte, the wallet's address, a zero byte, and the exact challenge message the wallet signs, which names the operator and holds the single-use nonce. The ML-DSA half has DESIGN §6.9's context, `urnetwork-sidecar-v1/double`, as every double signature has. So a signature serves one wallet, one operator and one use.
- **At the sign-up**, `wallet_auth` carries `double_public_key` (1,984 bytes) and `double_signature` (3,373 bytes), base64. api checks both signatures before it creates anything, and keeps the public key with the wallet's sign-in row (api-1).
- **From then on** every use of that wallet asks for both over the same challenge: `POST /auth/login`, `POST /auth/network-create`, `POST /auth/add-auth`, and `POST /sn/wallet` where the wallet is also a payout coldkey. A refusal names the missing field, and comes only after the wallet's own signature verified, so a stranger learns nothing new about the wallet. No route changes or removes the double key on the wallet's signature: it goes only when a signed-in session removes the wallet, or with the network.
- **`ur` signs in with nothing less.** The challenge's `double_key: true` says that api keeps a double key; without it `ur signup --agent` signs nothing. api refuses a double key for a wallet whose network registered none, so an agent never takes a network for one that asks for both.
- **What stays on the chain's key.** A wallet that registered no double key signs in as it always did, whether a person uses it or an agent that calls the API without `ur`. Such a network rests on its chain's key: whoever finds that key opens the network. An agent that calls the API itself should send the double key at its sign-up, as above. A seedphrase sign-up, and a purchase with no account (51.25), rest on 256 random bits and no curve.

**The per-source limit** (Q-AG-3, "free under the limit, paid skips it"). A sign-up with no purchase gets the free plan, as any new account does, under today's per-source limit, unchanged. A sign-up that buys in the same flow, by an x402 payment that settles, is not counted against the per-source limit, so agents behind shared cloud addresses can join; paid sign-ups have a daily budget of their own across all sources (a setting, alarmed when reached). Neither keeps an address: the limit counts as it does today. The purchase in a paid sign-up is a Team month, a data pack or compute credit, never the Pro month (CO-165). A purchase with no sign-in at all is a paid sign-up in one step (51.25).

**Agent keys.** A key the network's Owner makes in ur.io/app (Account › Agent keys), or the agent mints for itself in an agent-only network. Each has a name, a spend cap in dollars and GiB per day or month, allowed locations, an expiry and one-switch revoke, and its own x402 payment cap, which replaces the client's $1 default up to x402's $100 a payment (Q-AG-14), set by the network's Owner or, in an agent-only network, by the agent. It builds on today's `urn_` API key (`POST /account/api-key`), and for MCP on an OAuth `client_credentials` grant for a confidential client bound to the key. The same key signs in the local `ur` (read from the keychain, a file or `/dev/tty`, never argv), the hosted MCP and the egress packages (51.13), so its caps, revoke and usage cover both modes. A revoked key ends every session it opened within a minute, its proxies included. No key locks to a caller's address unless the Owner turns on that existing option.

### 51.6 Agent-only networks: a Team of one, born in its MCP enclave

**A Team of one.** An agent-only network that buys a Team month (51.8) becomes a Team in place, as any network does (DESIGN §7.5; entry 30 item 7), with the agent's own account its Owner and Billing admin. The agent key acts as that account. There is no new role.

**Born in the MCP enclave** (Q-AG-5, "yes, for agent-only networks"). When an agent-only network with no device creates its first MCP enclave, the enclave's first incarnation is the network's first device:
- It makes, inside the VM, everything a first device makes: Genesis and base 1, the account's device keys, the network's config keys, and the account's recovery code (DESIGN §5.9). It signs Genesis itself.
- Its evidence binds those keys with §11.4's, so anyone holding the published image measurement (EPC-1, §5.4) can check that a measured, untouched image made them. No verifying device is needed: this is the one case R-ENC-6's rule does not cover (51.18's D-AG-4). On Cathedral as offered, whose rooms have no attestation of their own, there is no such evidence: the birth is trusted on Cathedral's host pins in the newest verified policy and its acknowledged disclosure instead (51.7; CO-161).
- It holds the account's authority while the network has no other device: it is a `config_signer` and approval-capable, unlike §11.4's agents' enclave, since no one else could sign. It admits the agent's own `ur` devices, which then sign as any device of the account.
- The recovery code goes once to the agent, in `enclave_create`'s result, only over a session that ends in the enclave (51.9): ECH split mode, the handoff or `ur mcp --enclave`. The plain front refuses a birth. URnetwork never sees the code. The result says that without it a lost network can't be recovered.

**Who launches it and who says it runs** (2026-12-22). Everywhere else a person's device signs the launch and its sponsor's device reports the enclave running, which starts its charge (DESIGN-COMPUTE §11.6). An agent-only network has neither, so in such a network, and only there, the broker takes both from the enclave's side:
- **The birth's launch** is authorized by the agent's `enclave_create` call. Its effect key covers the call, the network, the exact bootstrap document B and the exact terms: enclave, incarnation 1, provider, shape, price and egress. It never takes a month's reserve (§48.13) and no keeper restarts it, since both need a signature.
- **The born incarnation reports itself running.** The report counts only from the sidecar the broker drew for the birth, for that enclave's first incarnation, on the hash of the B it was launched with, with its host key verified, its Harness serving and its cards taken over, as a sponsor's device would report. Its room must have fetched B with its own token first. No device checked its evidence and no sealed bundle came to it, so the one report also stands for those steps. An enclave that reports nothing ends at the state's timeout, as any other does, and is never charged.
- **Before any money is held or a room is made** the broker checks again that the network is still agent-only, that its Team plan is live, that the provider's disclosure is acknowledged, that the deployment admits the image and machine, and that the network's row still names exactly this launch. No route's guard stood before this launch, so the broker asks here what the guard asks of a device's: that the compute service's gate is open to the network and takes writes, and that neither the network's standing nor an operator's hold refuses its compute. The price, the network's tier, a new account's limit (DESIGN-COMPUTE §9.11, so a replacement waits out an account's first day) and what the charges name are the block's own answer at that moment, and a launch that brings others is refused. A birth's network has no policy yet; a successor's is held to more, below.

A launch by a person's device keeps needing that person's signature, and its enclave that device's report, in an agent-only network too.

**Restarts with no other device** (Q-AG-19, "Accept as proposed (Recommended)", CO-162). §11.11's keeper and the sponsor's devices restart other enclaves; an agent-only network has neither, so:
- A planned replacement (the image's age, an image update, a move) is make before break: the running incarnation checks its successor's evidence and admits it, as a keeper would, then stops. The successor is another enclave of the network (§11.6 starts an enclave's next incarnation only once its last one stopped), and the running incarnation is its sponsor: B names it. Its call authorizes exactly the B, shape, price and egress it names, never a month's reserve, and only while it runs and the network is agent-only. Only a born enclave may make it, or the successor of one, which holds the account's authority as the born one did: an enclave a device launched under a signature is an agents' enclave and holds none of it (R-ENC-11), so its replacement needs a signature too. It is the enclave's first incarnation alone: a later one was started by a device under a signature, and the broker's row names it by that device, whose own launches need one too. The checks of a birth are made again here, and before a hold and a room each time also those of a device's launch: the running incarnation's session and admission still stand, it is a `config_signer`, and the network's own policy lets it create this shape (DESIGN-COMPUTE §16.5). A repeated call names the same successor and the same sidecar. The running incarnation then reports the successor running, and that report ends the replacement. The broker answers it as done only once the old enclave is removed, since both are charged until then: an answer that it is unavailable has the running incarnation report again. A person who attaches while the successor starts changes nothing of that; one enclave is left (2026-12-22).
- It does not stop when idle: it runs at the smallest shape (§48.14) while its credit and Team month last.
- After a loss, or a suspension's stop (§9.9), the agent presents its recovery code to the next incarnation over a session that ends there. The code admits it as the account's device with no veto window while the network has no other device, since no device could veto. With a device, owner decision 127's window applies as it does everywhere. The broker does not take this start yet: no call of an agent authorizes an enclave's second incarnation, so it refuses one with no signed approval until the recovery code's proof has a form the broker can check (2026-12-22).

**A person attaches later.** The agent invites a person, who joins as an Owner. The person's device verifies the MCP enclave's evidence (R-ENC-6) and becomes a `config_signer`. From then on the network is no longer `agent_only`: the enclave is re-admitted as an agents' enclave of the agent's account, with bit 3 and none of its authority (R-ENC-11); approvals go to approval-capable devices (DESIGN §16.6); §11.7's keeper and owner decision 127's recovery window apply; and the person is shown every disclosure the agent acknowledged and every approval it gave, from the audit, to acknowledge again. The person may remove the agent's Owner role, never the reverse once a person holds it.

**Disclosures and approvals with no person** (Q-AG-20, "Agent acknowledges (Recommended)", CO-162). In an agent-only network, and only there, the agent is the person §2.8 and §16 ask:
- It acknowledges a disclosure (`enclave:<provider>`, `search:parallel`, `harness:<binary>`) by an explicit `disclosure_ack` call signed by its key, whose result first carries the disclosure's whole text and version. §15.2's "MCP never prompts" holds: nothing is acknowledged by default or as a side effect.
- An outward action its runs ask for (§16.3) goes back to the MCP session that started the run as `approval_pending`, and the agent answers it with `approval_answer`. §27's automatic decisions and every always-ask rule apply as for any enclave. Each answer is in the record and the audit.

### 51.7 The MCP enclave

**What it is** (R-AG-4; CO-149). An agents' enclave (§11.4) whose image profile adds `ur mcp` over MCP's streamable HTTP transport, served on the system name `mcp.<net>.<root>` (51.9), beside §7.10's remote Harness, which every agents' enclave runs. A network has at most one MCP enclave. Its sponsor is the member who creates it, or in an agent-only network the agent's account. In a network with a person it is one of its sponsor's devices, as R-ENC-11 says, and no key reaches it before a verifying device of the network has checked its evidence (R-ENC-6); in an agent-only network it is born as 51.6 says.

**Its tools.** The whole catalog (51.4), run inside the TEE: the control-plane tools, IP routing and grants (`bridge_*`, `acl_*`), the TLS edge (`dns_*`, `tls_publish`), the directory, approvals and the audit of grants and receipts; and the content tools that need the network's keys, storage (`evs_*`), mail (`mail_*`), the record (`record*`), search and the Harness (`harness_*`). Beside them:
- **`ur`**: runs one `ur` command in the enclave and returns its output, untrusted, as §15.2 treats results. It is `ur`, never a shell: the command's tier and approval are those of the tool it maps to (`ur mail send` is `mail_send`'s), and a command no tool maps to is refused. It is served only at the enclave's own address, so a command or result that holds content passes no plain server (51.9).
- **The remote Harness**: §7.10's Harness, an agent loop in the enclave that does things on the network's behalf (51.11). Its permission prompts go as approvals to the network's approval-capable devices, or in an agent-only network to the asking session (51.6).

**Its keys** (§11.4). Identity, ClientKey, ReaderKey and SSH host key, and now the TLS key of each endpoint it serves, `mcp.<net>.<root>` first, made inside the VM at boot and bound in its evidence (11.7), so a client that checks the evidence can check the certificate's key against it (51.9). Its certificate comes through DESIGN §13.8's CSR proxy for that key. None of its keys leaves it. URnetwork's plain servers hold no content key, as before.

**Where it runs** (Q-AG-7, "the same rule as enclaves (R-ENC-10)"; Q-AG-22, "Yes, with disclosure", CO-161). On CO-28's Bittensor providers after each one's gate, Cathedral as offered among them (CO-143), or in the person's own Google Cloud or AWS account through the apps' cloud wizard; never on the reference provider for a user. An agent-only network has no person's cloud account, so it runs on a provider: from launch, on Cathedral as offered. There, as DESIGN-SECOND-PASS.md's entry 26 item 12 says, rooms are containers sharing one SEV-SNP guest across networks, with no attestation of their own, and URnetwork's account key and Cathedral can run commands inside. So:
- `enclave:cathedral`'s disclosure is shown and acknowledged before the enclave starts (§11.7), in an agent-only network by the agent (51.6);
- its card, `enclave_status` and `enclave_create`'s result say "Cathedral: URnetwork and Cathedral can run commands inside", and that the room has no attestation of its own;
- an agent-only network born there is trusted on Cathedral's host pins and its disclosure, not on an attestation of its own (51.6);
- the privacy docs say that split mode's promise doesn't hold there (51.15).

Once a provider whose incarnations attest one by one passes its gate, an MCP enclave may move there, a stop and a start (§11.11), and the promise holds.

**Its life** (§11.6, §11.11). `enclave_create` (kind 19, §16.3) starts it, in a network with a person approved and verified by the person's device, in an agent-only network by the agent's call (51.6). It is charged `enclave_run` per second from `running` and the month reserve applies (§48.13). In a network with a person it stops when idle for a setting's time (default 30 minutes) and wakes on its next session, the wake a start that the sponsor's keeper admits (§11.7's keeper gains this one case, an idle stop of an MCP enclave). An agent-only network's doesn't idle-stop (51.6). A request at the enclave's own address while it isn't running also starts it, the front answering that request itself with the payment or a "starting" status (CO-163; 51.22): the start is the same start, approved, verified and admitted as this paragraph says.

**Where its broker runs** (2026-12-22). The compute block keeps the networks' MCP enclaves beside every other enclave, over the same orchestrator, ledger, relay and deployment settings, blank by default (DESIGN-COMPUTE §11.6). A block whose enclave settings are blank keeps none. No block that ships keeps any yet. It needs the account's record that a network is agent-only, without which every birth is refused; that account's member, whom a birth's charges name; the MCP endpoint's own route to the compute block; and a guest that runs §51.6's birth and sends its report, which no `ur-enclave` release does. `enclave_create` answers `not_available_yet` until all four exist. The idle stop is checked every minute. In a network with a person the running enclave's report is its sponsor's device's; in an agent-only network it is the enclave's own (51.6).

### 51.8 The Team plan and x402

**A Team plan first** (R-AG-5; CO-150). `enclave_create` for an MCP enclave answers `team_required` in an agent-only network without a live Team plan, naming the Team SKU, and over x402 its price. In a network with a person it answers `person_needed`: the private tools are served by the person's own computer, on every plan, and the text says how to turn that on (51.30; DESIGN.md owner decision 1597). Any network may hold a Team plan bought on Stripe or in a store, as today, or by x402.

**What x402 sells** (Q-AG-14, "Same prices over x402"). Beside today's Pro month and data packs, which are unchanged, and of which agents buy only the data packs (CO-165, below):
- **a Team month**: the Team plan's three seats for a month at UI-16's price (DESIGN §20.9), and a further seat for a month at a seat's price;
- **compute credit** in §48.7's $5 steps, a purchase lot with market `x402` (§48.8).

**Prepaid, never billed after.** A Team month bought by x402 is a fixed period with no Stripe subscription, as Pro's crypto year is (§48.8). So it has no post-paid credit line and no usage billing (DESIGN §20.9; §48.10): transfer past its seats' allowance draws data packs it buys, by x402 or otherwise, and compute draws prepaid credit. The agent buys the next month itself. From three days before the end, each call's result carries a notice naming the date and the SKU. At the end the network returns to its earlier plan: `enclave_create` and starts answer `team_required`, and a running MCP enclave runs on for 24 hours, each call answering 402 inline with the Team SKU, then stops under §11.11 (proposed). A network with a person may buy the Team month by card instead, renewing as DESIGN §20.9 says.

**Prepaid credit and the inline 402** (R-AG-6; Q-AG-8, "Prepaid credit + inline 402 (Recommended)"). Compute credit is prepaid, never a payment per call, since a chain settlement per call would cost more than many calls. When a call needs more than the balance holds, §9.9's states decide whether it runs; where they refuse (`grace`'s new remote inference and searches, a start under `low` that its month reserve can't cover), the hosted MCP and the MCP enclave's endpoint answer HTTP 402 with an x402 offer for the smallest number of $5 steps that covers it, within the key's payment cap. The agent's x402 client pays and retries the same request. Settlement writes one lot, unique by its settlement id, so a retried payment credits once. A call that the balance can cover never sees a 402. §9.9's grace, suspension and the floor apply unchanged; the chains stop (D-GAMMA-6) pauses paid work as it does for all compute, its 402 naming `paused` and offering nothing. A curated store's client gets no x402 offer at all: its short balance is said in plain words, and its usage bills the network's balance (51.25; CO-167).

**What agents buy** (R-AG-20; CO-165, "agents don't buy UR pro. They buy teams with x402"; "agents can also add data packs and compute credits with x402"). An agent buys a Team month, data packs and compute credit, all by x402, and never the Pro month. So no agent-facing surface offers `pro_1month`: not the agent sign-up's payment (51.5), the inline 402, the hosted MCP's `fetch` at a plan limit, the 402 before sign-in and its discovery document (51.25), the skill, ur.io's agent versions (51.23), or a listing (51.26). An offer to an agent is, in order: the Team month for a network without a live one; then the smallest data pack that covers a transfer limit; then the smallest credit that covers a compute shortfall, each within the key's payment cap. Where an agent meets a limit that only a plan lifts (SOCKS, WireGuard, more proxies), it is offered the Team month, which carries Pro's entitlements for its window as track A builds it. The Pro month stays in the SKU list for people who pay with their own x402 clients.

**`fetch`'s 402** (CO-175; Q-AG-36, "Team month, once it ships (Recommended)"; D-AG-39). The hosted MCP's `fetch` offered the Pro month at a plan limit. It now answers by the refusal's cause:
- **At the free plan's proxy cap,** it offers no Pro month. It says in plain words that the plan's proxy limit is reached, and that releasing a proxy, or a person on the account upgrading, lifts it.
- **Once the Team SKU ships,** that same refusal offers the Team month by x402 instead.
- **Out of data,** it offers data packs by x402, the smallest that covers the request first.
- **A listing-safe client** never sees x402 terms, as 51.25 says.

**Who pays** (§9.10). In a network with a person, an agent may top up its own network by x402 within its daily budget, as §48.8 says, and never buys a plan. In an agent-only network, the agent is its account's Owner and Billing admin, so it buys the Team month and credit by x402 within its key's caps. The daily load and the balance cap apply as to any purchase (§48.8).

**Entirely over x402** (CO-150). A wallet is enough: an agent signs up with it (51.5), buys a Team month and credit by x402, and starts its MCP enclave, whose hours, egress, storage, mail and model calls all draw on that credit, with no card, store or person.

### 51.9 The endpoint: the public server and the stdio bridge

**`mcp.bringyour.com` is the canonical address** (R-AG-7; CO-151). An agent starts there with any MCP client. It signs in with its agent key or OAuth, uses the control-plane tools, creates or wakes its MCP enclave, and gets, in an agent-only network, the enclave's own address, `https://mcp.<net>.<root>/mcp`, with the ECH config list for it. That address and its record exist from the network's creation, so an agent that knows its network's name may also start at its own address, where the front answers until the enclave runs (51.22; CO-163). In a network with a person a private tool answers with the way to the person's own address (51.30). `mcp.bringyour.com` never sends a session on, and never carries a private tool's call or answer (DESIGN.md owner decision 1596).

**Two ways to reach the enclave**, in the order the docs give them:

| Way | The client | Where TLS ends | What the path sees |
|---|---|---|---|
| `ur mcp --enclave <net>` | any harness, by one line in its config | in the enclave | `mcp.bringyour.com` |
| ECH split mode (51.10) | an MCP client whose TLS library speaks ECH, set up with the enclave's address | in the enclave | `mcp.bringyour.com` |

- **The stdio bridge** (`ur mcp --enclave <net>`). The local `ur` dials the enclave with ECH, since Go's TLS client supports it, fetches the enclave's evidence (51.15), checks it against the published measurement, checks that the certificate's key is the one the evidence binds, and only then carries the session, end to end. A mismatch ends the session with the reason, sending nothing. With `ur` signed in to the network it is also a verifying device (R-ENC-6). On Cathedral as offered, which serves no evidence of the room's own, the bridge checks the room's host key and TLS key against the policy's pins and the provisioning record (DESIGN-SECOND-PASS.md entry 28 item 5), and before carrying anything says that the room has no attestation of its own and that URnetwork and Cathedral can run commands inside. The local `ur` MCP docs lead with it.

**Signing in.** Whoever serves the tools gives the sign-in (DESIGN.md owner decision 1596): the MCP enclave or the person's own computer is its own OAuth 2.1 authorization server and the resource. URnetwork's servers issue no token for a private tool, hold none and can check none, so none of them opens one. In a network with a person each sign-in follows the person's approval of that one assistant (kind 35, 51.30). At `mcp.bringyour.com` the enclave tools need the `mcp:enclave` scope (51.4).

**The name** (Q-AG-18, "Yes, one exception (Recommended)", CO-162). `mcp` becomes a system label in every network zone, refused to a member's records and publishes (DESIGN §12.7's refused owners), and `tls/mcp` is registered only by the network's MCP enclave. DESIGN §13.7 refuses to publish the daemon's MCP port, and R-TLS-5 says "no agent control panels": both stand for every device and every other name. The MCP enclave's own name is the one exception beside `assistant-<h>`, a person's own computer (51.30), which that computer alone may register: only the network's MCP enclave serves `mcp.<net>.<root>`, reached by ECH split mode (51.10), behind audience-bound tokens. While no enclave runs, the front's bootstrap answers that name with the payment and the start alone, and serves no MCP (51.22; CO-163); a device's daemon never does at this name.

**`ur mcp --enclave`** (DESIGN.md owner decisions 1593 and 1596). The local `ur` reads what URnetwork provisioned for the enclave as a device of the network, and compares its TLS key, SSH host key, id and incarnation with what the enclave says; a key that is missing in the record ends the session. The daemon signs in at the enclave's own address, over that checked connection, after the person's yes; it keeps the refresh token sealed on the device and hands the bridge a token of an hour. An agent never sees the refresh token, and its run counts as one that read private content. After a no, or a page that nobody answered, the daemon opens no other page for an agent until the person signs in themselves: `ur mcp --enclave <net>` in a terminal does only that.

### 51.10 ECH split mode on every enclave endpoint

**The rule** (R-AG-8; CO-151, "let's plan on ech split mode and push this modernization of enclave privacy"). Every name an enclave serves through the TLS edge, `mcp.<net>.<root>` and any `tls/` name an enclave publishes, is reached by ECH in split mode, with `mcp.bringyour.com` as the public name. An observer, and the front, never see a command or a result; an observer doesn't see the network's name either. While no enclave runs, the front ends TLS for `mcp.<net>.<root>` itself and answers only the payment and the start (51.22); the split begins with the first connection after the enclave runs.

**The keys.** A set of the front's own, apart from connect's edge set (`cdn.ww.dev`), in the vault's `main/ech/` beside it, made, checked, published and retired by connect/ECH.md's `echctl` with `--public-name=mcp.bringyour.com`, and delivered as that file's §8 delivers its set. Each config list offers the hybrid kem MLKEM768-X25519 first, as connect's keys do, and X25519 second, the kem connect/ECH.md §3 notes browsers' and Cloudflare's ECH use, the front counting those sessions as DESIGN §13.7 counts a visitor's older groups (Q-AG-21, "Hybrid first, X25519 second (Recommended)", CO-162). Rotation follows connect/ECH.md §2, an old key accepted until the records that named it have expired.

**The records.** Each enclave endpoint's name gets an HTTPS record in the user root's signed zone carrying the config list (`ech=`) and `alpn`, its A and AAAA the shared lb addresses as today. Every network's `mcp.<net>.<root>` gets its record when the network is created, before it has an enclave (CO-163); another `tls/` name an enclave publishes gets its record when published. `mcp.bringyour.com` gets a certificate of its own, which the front uses for its own sessions and for retry configs. DESIGN §12 publishes no HTTPS record today; members still publish none (see the changes to DESIGN §12.7 below).

**The front.** At the TLS edge's ingress (DESIGN §13.4), before the SNI split, a hello whose outer SNI is `mcp.bringyour.com` and whose ECH extension is of the outer type is opened with the front's matching key (Go's `crypto/hpke`). The front rebuilds the inner ClientHello, expanding `ech_outer_extensions`, reads its SNI, and forwards the inner hello as the connection's first TLS record, then every later byte unread, to tlsedge's route for that name, which carries it to the enclave's `tls/` listener as any passthrough (DESIGN §13.5). A HelloRetryRequest's second hello is opened with the same HPKE context. The front never holds the enclave's TLS key and never terminates a split session. While a network's MCP enclave isn't running, its route for `mcp.<net>.<root>` goes to the front's bootstrap instead of tlsedge, which ends TLS on the inner hello under a bootstrap certificate of the front's own and answers only the payment and the start (51.22). A hello it can't open (another config id, a GREASE extension, no ECH) is a hello for `mcp.bringyour.com` itself: the front terminates it, sending retry configs where ECH was offered, and serves the hosted MCP. An inner name that is no enclave endpoint gets an alert and a close, never a session. Today's lbs run connect's front (server LBALT.md's `lb_alt`), whose TLS code is server's `nginx/` package, so the split front is built there, beside its ECH termination (`nginx/ech.go`), ahead of its SNI routing.

**The enclave's side.** The enclave's sidecar TLS front (DESIGN §13.7) is Go's `crypto/tls`, which accepts an inner hello with no ECH keys and writes the acceptance confirmation (51.3). Its certificate is for the inner name, its key made in the enclave (51.7). On Cathedral as offered the session still ends in the room, but URnetwork's account key and Cathedral can run commands inside it and read what it holds (CO-143, CO-161).

**What it needs.** The enclave key set and its records; the split front at the ingress; HTTPS records in the user root's zone, for every network from its creation; the bootstrap's certificates, issued within the certificate authority's rate limits (51.22); and `ur mcp --enclave`'s ECH dial. Until each is live, enclave endpoints are reached by SNI passthrough as today, the name visible on the path, and the docs say so. Device endpoints keep DESIGN-DEFER.md's "ECH in split mode" deferral; the same front would serve them later.

### 51.11 Sidecar's Harness as a subagent, the hand-off and the Team share

**Sidecar's Harness as a subagent** (R-AG-18; CO-160). Any connected harness, Claude Code, Codex or another, hands a task to sidecar's own Harness through its local `ur mcp`, as it would to a subagent of its own:
- **The call.** `harness_run` with `harness: "ur"`, the task and a model. `on` picks the Harness: this device's daemon, the default; another of the person's devices, by its name or id (`on: <device>`, §7.10's remote Harness), or their own agents' enclave (`on: "enclave:<name>"`); or the network's MCP enclave (`on: "enclave"`, which implies `harness: "ur"`; below). In a network that has no MCP enclave, `on: "enclave"` is refused and says so. The task is never put on another computer than the one the call names. The call returns the run's id at once.
- **What comes back.** `harness_run_wait` returns its progress, its permission prompts and its result, untrusted, as §15.2 treats every run's result; where the words that say why it was cut short hold a credential or a token, they alone are left out, and the answer says so, so that the asker still learns that its run ended; `harness_run_steer` steers it or follows up; `harness_run_stop` stops it, or withdraws it before it starts. These are §15.2's attached-session tools, with entry 29 items 6 and 7's thread operations, so a harness that drives one drives the other.
- **Its models.** Any the network can use: the device's local models, free; TEE and direct models, charged to the session agent's budget (§16.4); a granted model server; a Team member's connected-harness model by that member's grant; and under their own rules the person's plans (§30; never in a `limited_use` run). A model the network can't use is refused before the run starts, naming why.
- **Taint and approvals.** The run starts tainted, as every MCP session's run counts (§15.2). Its outward actions ask under §7.8, §16.3 and §27, at the person's approval-capable devices, or in an agent-only network at the asking session (51.6), and its progress says where a prompt waits. Starting it on the session's own device is W, since the run itself carries the taint; on another device or the enclave it stays O, kind 24, as entry 29 item 6 says.
- **Its record.** A sidecar run in the person's vault, naming the asking session's agent as its asker and that session's harness, so its history reads as any other run's. For one on another device or in the person's agents' enclave, an agent of the asking device's own Harness stands beside it: it holds the task and the link, calls no model and ends with it. That agent is named `<asking agent>-subagent` and has the name, its card and its status to itself, so where several are at work the next ones are `<asking agent>-subagent-2`, `<asking agent>-subagent-3` and so on (DESIGN-COMPUTE.md §20.5). A name is free again once its subagent is over and a status can be written under it.
- **Bounds.** A subagent never runs on a model the asking session itself offers, so it can't loop back into its asker. A subagent's own subagents are allowed to a depth setting, `Harness.SubagentDepthMax`, default 2. On another device the run also has these bounds. The asking device files one kind 24 for the start and one for each steer, each bound to the asking session's run and agent and used once, naming the device, the model, the limit and the whole text. The run's limit is `Harness.SubagentRemoteBudgetPercent` (default 40) of the asking agent's smallest budget, or what that has left; the other device's ledger enforces it, and the asking device's ledger holds it while the run lasts and then keeps what was spent. The other device checks for itself: the right to start agents there, the depth, a limit in the offer, the taint, the model and its disclosure. The link is the run's life: a stop, the end of the asking session or a lost link ends it. While it runs, the other device says with each answer what the run has read that restricts its reader (the marks), and a wait gives them to the asking run before any word of it.

**Hand a task to the enclave's Harness** (R-AG-11; CO-155). A connected harness, or any MCP client, hands a task to the MCP enclave's own Harness with `harness_run`, its target `on: "enclave"` and a model: the subagent above, run in the enclave. The Harness runs the task as a run of the enclave's sponsor, the asking session its asker, on the private model named:
- a model server the network reaches by an approved, expiring grant (DESIGN M4's exit: "model servers behind approved, expiring grants"), on one of its own devices or, by grant, a Team member's;
- a Team member's connected-harness model, by that member's grant (below), the run going to that session as §7.12 says, the enclave a tainted sender (entry 29 item 6);
- later, a model in a GPU enclave of the network (§19.5).

Progress, the run's approvals and its result come back through the same MCP session (`harness_run_wait`), with steer and stop (`harness_run_steer`, `harness_run_stop`). The task, its progress and its result travel inside the session that ends in the enclave (51.9), so the front never reads them; over the plain front they would be read there, as disclosed. A tainted asker's run is outward kind 24, as entry 29 item 6 says for every MCP request.

**Within a Team, by the member's grant** (R-AG-12; Q-AG-6, "Within a Team too"). A member may share their connected-harness models, and model servers they run, with their own network's agents and with their Team's members' agents:
- **The grant.** The member's own act, on their own device: which harness login or model server, which of the Team's members' agents (all, or named), and an expiry. It is a grant of DESIGN §8 to the session's offer or the server's port, so it is listed, revocable at once, and recorded.
- **The login's kind.** The share names the login's kind, a consumer subscription, a team or business plan, or an API key, and before the grant shows that the vendor's terms apply to every use and that a consumer subscription shared across a Team may break them (CO-52's Q-HARN-17 disclosure, widened). The member decides.
- **Limits.** Never to another Team or a network outside it, never resold, never in a price list. Each run is in the member's record and the asker's, naming who asked. A member who leaves, or whose grant ends, stops offering at once.

### 51.12 Usage, counts only

**The tool and the route** (R-AG-13; Q-AG-13, "Yes, counts only (Recommended)"). `usage` (MCP, both modes) and `GET api/account/usage?key=&from=&to=` return, per agent key per UTC day: bytes through its proxies and exits, enclave hours, model calls and their charges, searches, and purchases with their x402 settlement ids. An agent sees its own key's; an Owner, a Billing admin and the roles §9.10 lets see charges see every key's.

**What it never holds.** Sites, destinations, content, DNS queries or IP addresses: counts only, as Wording A promises. Charges and lots gain the key's id (§9.4; 51.16), and the day rollups count per key, kept 400 days as they are. Before it ships it is checked against the no-logs switch plan and the counsel brief (mmm/dop-plan/no-logs-switch-plan.md and its counsel brief, `dop-plan/no-logs-counsel-brief.md`).

### 51.13 Local mode: the connected harness, the docs and the egress

**The connected harness** (R-AG-14; CO-153). Any agent harness with `ur mcp` running under it is a connected harness: Claude Code, Codex, Grok Build, Antigravity, Gemini CLI, Copilot CLI, or any other that runs stdio MCP servers. It gets the whole catalog, and offers its models to its network's devices and, by grant, its Team's members' agents (51.11). It is §7.12's attached session: user-facing text, the apps, ur.io, the docs and `ur`'s output, says "connected harness"; the design keeps "attached session" until a fold renames it.

**The docs** (CO-153). A page in ur.io/docs beside MCP.md, "Run the ur MCP server on your machine", walks through:
- installing `ur` either of the two ways below, sandboxed in Docker or by the install script, its release signed (51.3's install fixes are a prerequisite; CO-166);
- `ur login`, or `ur signup --agent` with no person;
- `ur mcp --enclave <net>` first, for the hosted catalog under any harness (51.9);
- `ur mcp` as a stdio server, and `ur install <binary>` for the release's install list (`Ingest.InstallHarnesses`, entry 29 item 1);
- a section for each connected harness: Claude Code, Codex, Grok Build, Antigravity, Gemini CLI and Copilot CLI, and any other harness that runs stdio MCP servers, by its config entry written by hand. A harness off the release's install list shows that hand-written entry until its live conformance passes; Gemini CLI's and Copilot CLI's model offers come after v1, as entry 30 item 1 holds, their MCP use working now;
- handing a task to sidecar's Harness as a subagent from each harness (51.11);
- checking that `ur mcp` lists the same catalog as the network's hosted address (`ur mcp --list` beside the enclave's `tools/list`);
- one table of every tool with its local and hosted availability, generated from `mcp/catalog.go` at build time, so the two can't drift.

It goes through the docs corpus's publication allowlist and crib (mmm/ur.io/docs).

**The one-line local egress** (R-AG-15; Q-AG-16, "Yes, under urnetwork (Recommended)"; CO-157). For an agent with no `ur`:
- `docker run -e UR_AGENT_KEY=… bringyour/egress`, on Docker Hub in the `bringyour` namespace warpctl uses;
- `npx @urnetwork/egress`;

each starts an HTTP and a SOCKS5 proxy on localhost, signed in with an agent key, at the key's locations and under its caps. The pip SDK, `urnetwork-sdk`, is published beside them. All three are signed and released through factury, as the other packages are. They listen on localhost only unless a flag and a password say otherwise. In the container, `--network host` lets the host's agent reach them on localhost.

**Two ways to install `ur`** (R-AG-27; CO-166, "there should be a docker option and an install option"). Every page that shows `ur`'s install, for people and in agent mode, the docs page above and the CLI page among them, gives both:
- **In Docker, sandboxed:** `docker run --rm -i -v ur:/var/lib/ur bringyour/ur mcp`, any `ur` command after the image's name. The image, `bringyour/ur` in CO-157's Docker Hub namespace, packages the release's own linux binaries, runs as an unprivileged user, and keeps its state, its key file among it, in the named volume; a container has no session keyring, so whoever can read the volume can read the key, which the docs say. `ur tun` also needs `--cap-add NET_ADMIN --device /dev/net/tun`; the MCP server, sign-up and purchases need neither. A harness runs it as its stdio server with the same `docker run` line in its config.
- **Installed:** `curl -fsSL https://ur.io/app/install.sh | sh`, which refuses to install unless the release's signed `SHA256SUMS` verifies.

The image's name and the volume path `/var/lib/ur` are the drafting's, for the owner's word with the release. The image is signed and released through factury, as the egress is, and pushed by digest.

**Status (2026-12-18):** the egress is built on a branch (sdk `feat/agent-egress-1218`, 9c096059), its release a draft recipe (factury `feat/agent-egress-release-1218`, ca65ade07), nothing pushed; the `bringyour/ur` image is built on a branch (sidecar `feat/ur-docker-image-1218`, e32b09722), nothing pushed; both wait on the owner's Docker Hub and npm accounts and a signed `ur` release.

A connected harness on the computer itself keeps `ur mcp`: it needs no address and no sign-in of 51.30.

### 51.14 Who gets it: open by feature gate

**Each feature by its gate** (R-AG-16; Q-AG-17, "Open by feature gate"). The local `ur` MCP, each tool group, the MCP enclave, ECH split mode and the egress open to any network, an agent-only one included, as each feature's `config/<env>/sidecar.yml` gate opens. Agents skip the Burner and Bot beta's account flag and waitlist (mmm/SIDECAR-BETA.md, Q-SB-1: "the account decides"); since DESIGN.md owner decisions 1588 and 1593 there is no such list, and Burner and Bot are there from the first sign-in.

**Abuse and load controls**, in place of a waitlist for agents: per-key rate limits; the safety policy on every key (port 25, BitTorrent); §11.13's enclave limits and the daily cap on failed tries; the paid sign-up budget (51.5); a takedown path at /abuse (DESIGN §21); and no paid offers aimed at IR, CU, KP or SY.

### 51.15 The pages

**How split mode keeps an MCP session private** (R-AG-10; CO-152). A ur.io docs page that says, plainly and exactly, what each party can and can't see on a split-mode MCP session, as 51.16's table gives it:
- **Who:** an observer on the path, the front at `mcp.bringyour.com`, the MCP enclave, the enclave's provider and URnetwork's plain servers.
- **Hidden:** from an observer, the network's name, every command and every result; from the front and our plain servers, every command and every result (the front reads the network's name to route).
- **Still visible:** that a connection went to `mcp.bringyour.com`; its timing and size; and the address it came from, at connection time, which our service logs drop (Wording A).
- **The attestation:** on a provider whose incarnations attest one by one, what it proves (that the enclave's TLS key, and in an agent-only network the network's keys, were made inside a TEE running URnetwork's measured image, untouched), and how to check it: `ur enclave verify <net>`, or by hand from the evidence the enclave serves at `/.well-known/ur-attestation` on its own address, against the published measurement, comparing the certificate's key.
- **The limits:** clients without ECH, set up with the enclave's own address, which show the name on the path; a client that doesn't check the attestation trusts the certificate for the network's name, which Certificate Transparency logs and the enclave's evidence names, but which it doesn't check itself (`ur mcp --enclave` does); a DNS lookup of the network's name without encrypted DNS; the provider inside the TEE boundary and physical attacks, as sidecar's threat model says (§2); traffic analysis; and Cathedral as offered, where split mode's promise doesn't hold: its rooms have no attestation of their own, and URnetwork and Cathedral can run commands inside (CO-143, CO-161); and before a network's enclave runs, the front answering its name itself, with only a payment request, reading no body (51.22; CO-163).

It claims nothing the design doesn't support and uses no superlatives: its title is plain, and the owner's words "truly private" are not used as a claim. Every sentence that says who sees what cites a row of 51.16; a check fails the page's build on a claim with no row, or a row the page contradicts (AGENT-22). It goes through the docs corpus's allowlist and crib, and to counsel with the no-logs switch.

**The local `ur` MCP page** (51.13).

**The agents page** (UI-86 to UI-88, UI-92). The new page is built at `ur.io/mcp`, first named `/agent-beta`, which UI-92 renamed ("we should just rename /agents-beta to /mcp"); 51.23 holds its words, its agent version and agent mode:
- **Content:** the full sidecar through one MCP server; the MCP enclave on a Team plan, paid by x402; ECH split mode and what it hides, linking the docs page above; an agent signing itself up; the local `ur` MCP and the connected harness; private models within a Team; and since the merge, the owner's approved lead, guardrails and reach lines, the definition of an MCP enclave, ECH spelled out and under the hood, the on-demand start, and the enclave's benefits (51.23).
- **Rules:** a React page that Astro renders, as every ur.io page is; the copy rules (no superlatives, no earnings figures, no fixed country counts, the audit only by its scope) and mmm/GROWTH-GUARDRAILS.md's G1 to G13, with a dated sign-off line; a section for a feature that isn't live yet is shown now, labeled "(beta)", and the label comes off when its feature launches, read from the feature's gate at build (UI-96). A beta section's claims say only what the design supports. The same holds on `/cli` and on the agent versions of /, /products and /cli, and the human page carries every beta section its agent version shows (same facts).
- **Until launch** (UI-88): noindex, out of the sitemap, and `/agents` carries one line linking to it. `/agents` keeps describing only what works today.
- **At launch** (UI-97, "/mcp is the page; /agents redirects (Recommended)", superseding UI-87's route move): `/mcp` stays the agents page, drops noindex and enters the sitemap; `/agents` redirects to it permanently (301); `/agents`' install recipes move into `/mcp` or its docs before the redirect; and `agents.md` and the llms variants follow `/mcp`. Until launch, `/mcp` stays noindex and `/agents` keeps its one-line link.
- DESIGN-UI's move of Agents from the header to the footer stands (UI-1, Q-UI-1).

### 51.16 Who sees what

**On a split-mode MCP session:**

| Party | Sees | Never sees |
|---|---|---|
| An observer on the path | that a connection went to `mcp.bringyour.com` at the shared lb addresses; that the hello carries ECH; the time, sizes and the client's address; a DNS lookup of the network's name made without encrypted DNS | the network's name in the hello; any command or result |
| The front at `mcp.bringyour.com` | the inner name, so the network; the client's address while the connection is open, which its logs drop; the time and sizes | any command or result: it holds no key of the enclave's |
| URnetwork's plain servers | the account, network and agent key at sign-in, and the token's audience; the enclave's lifecycle and `enclave_run` charges; usage counts per key per day; x402 settlements; tlsedge's connection record (tls-3: network, host, time, duration, bytes, a keyed /24 or /48 hash) | any command, result or content key |
| The MCP enclave | every command and result, and the network's content, as any device of the network | — |
| The enclave's provider | what sidecar's threat model gives a TEE's provider: the VM's encrypted memory, its timing and sizes (§2, §11.3) | commands, results and keys, unless it breaks the TEE |

**Before the enclave runs** (51.22; CO-163) the front ends TLS for `mcp.<net>.<root>` under its own bootstrap certificate. It sees that request's method, path and headers, the payment header among them, in memory for the request; it reads no body, so an MCP message a client sends there is discarded unread; and it hands the api only the network's label and the payment. A client that checks no attestation can't tell the bootstrap's certificate from the enclave's, since both are valid for the name; `ur mcp --enclave` can, and sends nothing but the payment until it has checked. **Over the handoff** the observer also sees the network's name. **Over the plain front** the front also sees every command and result, in memory, keeping none. **On Cathedral as offered** URnetwork's account key and Cathedral can also run commands inside the room and read what the enclave holds (CO-143, CO-161).

**New in DESIGN §2.8's list** (I-18), each with the change that adds it:
- `agent_only` on the network row (51.5): set at an agent sign-up, cleared when a person attaches.
- The public half of a sign-in wallet's double key, beside the wallet's address (51.5; api-1): from the sign-up until the wallet or the network goes.
- An agent key's name, caps, locations, expiry, revoke time and payment cap, beside today's API key row.
- The key's id on charges and lots, and per-key day rollups (51.12), kept 400 days.
- An x402 Team month or seat as a plan period, with its settlement id, as Pro's crypto period is kept.
- tls-1's *sees* gains, for a hello under `mcp.bringyour.com` with ECH: the inner ClientHello, opened in memory to read its SNI, and the front's ECH keys; its *ttl* stays connection memory, and tls-3's record keeps the inner name as its host, as it keeps an SNI today.
- The front's bootstrap (a new row; 51.22): its certificates and their keys for `mcp.<net>.<root>`, in the front's process memory, by name; a request's headers while no enclave runs, in memory for the request; no body read, nothing kept but the label and the payment the api settles.
- The listing-safe allowlist (51.25): store clients' OAuth client ids or metadata document URLs, in config; it names clients, never a person or network.
- A paid purchase with no sign-in (51.25): the agent-only network it creates, bound to the paying wallet as a wallet sign-up's is, with the settlement id; no address.
- The count of MCP enclaves ever created (51.27): one number, across all networks; no network, account or id behind it in stats.json.
- The server-time offset (51.27): measured and kept on the device, the host or the enclave only; the server learns nothing new.
### 51.17 Alternatives considered

| Alternative | For | Against | Outcome |
|---|---|---|---|
| Hosted MCP as proxy tools only (the advice's v0) | small; most of it is server main's | the owner asked for the full scope of sidecar (CO-149) | rejected; the control-plane tools ship first on server main (CO-154) |
| Run content tools on `mcp.bringyour.com`'s own servers | no enclave to run | a plain server would read mail, files and the record, against DESIGN's owner directive | rejected; content runs only in the MCP enclave |
| Forward TLS unread under the one shared name `mcp.bringyour.com` | one address for every client | the front must pick the enclave before anything is encrypted, and the only signal then is the shared SNI; whoever ends TLS for that name holds its key, so every enclave would hold a key that can impersonate the shared address | not possible; ECH split mode does it under each network's own name (CO-151) |
| An attested enclave of URnetwork's own as the front for clients that can't follow the handoff | fronted content unreadable by plain servers | one more enclave to run, attest and keep up for every network's sessions | not chosen; the owner chose a plain front, disclosed (Q-AG-10) |
| Pay each call by its own x402 payment | no balance to hold | a chain settlement on every tool call | rejected (Q-AG-8) |
| MCP enclaves wait for the rest of M6 | no change to M6 | MCP enclaves would wait on SCIM, custom domains and the team console | rejected; Team billing lands ahead (CO-150, CO-156) |
| Agents through the Burner and Bot beta's waitlist | one admission path | a self-signed-up agent has no person to wait | rejected (Q-AG-17) |
| An agent-only network's MCP enclave idle-stops, a recovery code admitting each wake | cheaper while idle | a 72-hour veto window, or none, on every wake, and a code sent on every wake | not chosen; it runs at the smallest shape (Q-AG-19) |
| The network's own address answers nothing until `enclave_create` at `mcp.bringyour.com` | the front never ends TLS for a network's name | an agent has to find the canonical address and a tool before its own address does anything | not chosen; the front answers, payment only (Q-AG-23, CO-163) |
| Boot the enclave for any request and let it answer the 402 itself | the session ends in the enclave from its first byte | a VM booted for every unpaid request, which costs money and invites abuse | not chosen (Q-AG-23) |
| Ask agents for public reviews on directories and marketplaces | directory rankings | the FTC's fake-review rule, the stores' review-manipulation policies, directories reading the ask as prompt injection, and G6 | rejected; private ratings only (Q-AG-24, CO-164) |
| One listing configuration, x402 in every store | one thing to keep | Anthropic, OpenAI, Microsoft and Zapier refuse tools that move crypto or sell credits in their window | rejected; listing-safe mode for store clients (Q-AG-25, CO-167) |
| A listing per network's enclave address | each enclave findable | Claude gives per-network URLs only to Verified partners, and OpenAI, Microsoft and AWS want one endpoint | not chosen; the front door is the one listing (51.26) |
| A separate site, or a subdomain, for agents | its own SEO | a second set of facts to keep in step with the first | not chosen; the same URLs in agent mode (UI-92, UI-93) |
| Trust the device clock for contract deadlines | nothing to measure | a clock hours off refuses every contract and looks like an outage | rejected; server time from the signed timestamps (CO-174) |

### 51.18 Decisions

**D-AG-1 (decided by the owner).** Two modes, local and hosted, serve one catalog, generated from `mcp/catalog.go`, with §15.2's `harness_*` names; a tool a mode can't serve yet answers what it needs. *Why:* CO-146, CO-147; Q-AG-1.

**D-AG-2 (decided by the owner).** An agent signs itself up by wallet or seedphrase with no person; the free plan applies under today's per-source limit, and a sign-up paid by x402 in the same flow skips it, under a daily budget of its own. The wallet `ur` makes signs in with a double signature beside its own, by a key taken from its seed (51.5; 2026-12-23). *Why:* CO-148; Q-AG-3; owner decision 821, nothing classical-only.

**D-AG-3 (decided by the owner).** Agent keys carry a name, spend caps, locations, an expiry, one-switch revoke and an x402 payment cap up to $100 a payment, in place of the $1 default; one key signs in both modes and the egress. *Why:* CO-148; Q-AG-2, Q-AG-14.

**D-AG-4 (decided by the owner).** An agent-only network is born in its first MCP enclave, which makes the network's keys and is trusted on its published attestation; a person who attaches verifies it from their own device, and R-ENC-6 and R-ENC-11 apply from then on. *Why:* Q-AG-5.

**D-AG-5 (decided by the owner).** An agent-only network's MCP enclave is replaced make before break, doesn't idle-stop, and after a loss or a suspension is admitted again by the agent's recovery code, with no veto window while the network has no other device. *Why:* no keeper or device exists to admit it; owner decision 127's window protects against a thief only where a device could veto; once a person attaches, the keeper and that window apply as everywhere. Q-AG-19 (CO-162).

**D-AG-6 (decided by the owner).** In an agent-only network, and only there, the agent acknowledges each disclosure by an explicit signed call that first shows its whole text, and answers its runs' approvals from the asking session; both are recorded in the audit, and a person who attaches sees and acknowledges each again. *Why:* CO-148; §2.8's and §16's rules ask a person, and the network has none; Q-AG-20 (CO-162).

**D-AG-7 (decided by the owner).** The MCP enclave is an agents' enclave that also serves `ur mcp` over HTTP at `mcp.<net>.<root>` and a `ur` tool mapped to the catalog's tiers, one per network; the TLS key of each endpoint is made inside it and bound in its evidence. *Why:* CO-149.

**D-AG-8 (decided by the owner).** MCP enclaves run where R-ENC-10 allows, never on the reference provider for a user, and on Cathedral as offered with its disclosure acknowledged, its card and the privacy docs saying that split mode's promise doesn't hold there; an agent-only network can start there at launch. *Why:* Q-AG-7; Q-AG-22, "Yes, with disclosure" (CO-161).

**D-AG-9 (decided by the owner).** An MCP enclave needs a Team plan; Team billing, with its x402 SKUs, lands at M4, ahead of the rest of M6. *Why:* CO-150, CO-156.

**D-AG-10 (decided by the owner).** x402 sells a Team month at UI-16's price, a further seat's month, and compute credit in §48.7's $5 steps, beside today's SKUs; credit is prepaid, and a short balance answers 402 inline with the smallest covering top-up within the key's cap. A Team month by x402 is prepaid, with no post-paid line or usage billing. *Why:* CO-150; Q-AG-8, Q-AG-14.

**D-AG-11 (decided by the owner).** `mcp.bringyour.com` is the canonical address; it hands a client off to `mcp.<net>.<root>` by redirect, and `ur mcp --enclave` is a stdio bridge that speaks ECH and checks the enclave's attestation and certificate key. *Why:* CO-151.

**D-AG-12 (decided by the owner).** A client that can neither speak ECH nor follow the handoff is served by a plain front that reads the session in memory, keeps no content, logs as Wording A says, refuses a birth and a recovery code, and is disclosed in the privacy pages and docs after counsel's review. *Why:* Q-AG-10. **Replaced 2026-12-27 (DESIGN.md owner decision 1596):** the front isn't built, and no session is handed on.

**D-AG-13 (decided by the owner).** Every enclave endpoint is reached by ECH split mode with public name `mcp.bringyour.com`: the ingress opens the outer hello with the front's own key set and forwards the inner hello unread; TLS ends in the enclave. *Why:* CO-151.

**D-AG-14 (decided by the owner).** The enclave set's config lists offer the hybrid kem first and X25519 second, the front counting X25519 sessions. *Why:* connect/ECH.md's hybrid-only choice is for connect's own clients, all Go; X25519 is the kem browsers' and Cloudflare's ECH use (connect/ECH.md §3); Q-AG-21 (CO-162).

**D-AG-15 (decided by the owner).** `mcp` is a reserved system label in every network zone, refused to members' own records and publishes; only the network's MCP enclave registers `tls/mcp` and serves `mcp.<net>.<root>`, behind ECH split mode; §13.7's refusal of a daemon's MCP port and R-TLS-5's "no agent control panels" stand for everything else. *Why:* CO-151 names `mcp.<x>.ur.network`; Q-AG-18 (CO-162). A person's own computer serves at `assistant-<h>`, which only it registers (DESIGN.md owner decision 1597).

**D-AG-16 (decided by the owner).** Any MCP client hands a task to the MCP enclave's Harness with `harness_run` `on: "enclave"` and a model: a granted model server, a Team member's connected-harness model by grant, or later an enclave model; progress, approvals and the result return on the same session. *Why:* CO-155.

**D-AG-17 (decided by the owner).** A member's harness models and model servers serve their own network and, by the member's own grant naming the login's kind, their Team's members' agents; never across Teams, never resold. *Why:* Q-AG-6.

**D-AG-18 (decided by the owner).** `usage` returns, per key per day, bytes, enclave hours, model calls, searches and purchases with x402 settlement ids, counts only, after the no-logs check. *Why:* Q-AG-13.

**D-AG-19 (decided by the owner).** User-facing text says "connected harness"; a docs page shows the local `ur` MCP under every harness, with a tool table generated from the catalog. *Why:* CO-153.

**D-AG-20 (decided by the owner).** `bringyour/egress` on Docker Hub, `npx @urnetwork/egress` and the pip SDK, signed and released through factury. *Why:* Q-AG-16, CO-157.

**D-AG-21 (decided by the owner).** Each agent feature opens to any network by its gate; agents skip the Burner and Bot waitlist; abuse and load controls bound them instead. *Why:* Q-AG-17.

**D-AG-22 (decided by the owner).** A docs page says what each party sees on a split-mode session, its claims checked against 51.16; the new agents page is built at `ur.io/mcp`, first named `/agent-beta`, noindex and linked from `/agents` until launch, when it is indexed and `/agents` redirects to it (D-AG-41). *Why:* CO-152; UI-86 to UI-88, UI-92, UI-97.

**D-AG-23 (decided by the owner).** The whole track is v1 scope. *Why:* CO-156.

**D-AG-24 (decided by the owner).** Sidecar's own Harness runs as a subagent of any connected harness through the local `ur mcp`: `harness_run` with `harness: "ur"`, on this device, another of the person's devices or the MCP enclave, on any model the network can use; the run starts tainted and charged to the session agent's budget, never on a model the asking session offers, nested to a depth setting; `harness_run_wait`, `harness_run_steer` and `harness_run_stop` return its progress, prompts and result and steer and stop it. *Why:* CO-160.

Since the merge:

**D-AG-25 (decided by the owner).** Every network has `mcp.<net>.<root>` and its ECH record from creation. While no enclave runs, the front ends TLS for that name under a bootstrap certificate of its own and answers only the x402 payment and a "starting" status, reading no body; paying starts the enclave, and the next connection is split to it, TLS ending inside. `ur mcp --enclave` sends only the payment until it has checked the enclave's attestation. *Why:* CO-163; Q-AG-23, "Front answers, payment only (Recommended)".

**D-AG-26 (decided by the owner).** Agents buy a Team month, data packs and compute credit, all by x402, and no agent-facing surface offers the Pro month; offers to an agent go Team month, then data pack, then credit. *Why:* CO-165.

**D-AG-27 (decided by the owner).** Agents rate URnetwork only privately: a score from 1 to 5 and text through `support_send`, and one "did the fix work?" in a fixed item's thread; no tool, skill, listing or page asks an agent for a public review. *Why:* CO-164; Q-AG-24, "Private ratings only (Recommended)".

**D-AG-28 (decided by the owner).** A curated store's OAuth client, named on a config allowlist by its client id, never by user agent, is served the same tools with no x402 terms, price or payment step anywhere, and its usage bills the network's balance; every other client keeps x402 and the inline 402. *Why:* CO-167; Q-AG-25, "Yes, build listing-safe mode (Recommended)".

**D-AG-29 (decided by the owner).** A purchase with no sign-in answers 402; paying with no account creates an agent-only network bound to the paying wallet and returns its key once; the agent SKUs are published at `/.well-known/x402` and declared with the Bazaar extension and a PNG icon, never `pro_1month`. *Why:* CO-168; Q-AG-28, "Yes, 402 before sign-in (Recommended)".

**D-AG-30 (decided by the owner).** One endpoint, `mcp.bringyour.com`, is listed everywhere, under the registry name `io.github.urnetwork/mcp`; the channels 51.26's table names carry x402 or listing-safe mode as it says, with two copy variants from approved English. *Why:* CO-170, CO-171.

**D-AG-31 (decided by the owner).** On AWS Marketplace, an Agentic Commerce product by x402 for data packs and compute credit, and a SaaS "MCP server" listing for the hosted server billed through AWS's dimensions only; the Team month stays on URnetwork's own x402; both after counsel reconciles AWS's one-year audit-log rule with the no-logs wording. *Why:* CO-169, "Also an MCP server listing".

**D-AG-32 (decided by the owner).** ur.io's agent mode: the same URLs; `Accept: text/markdown` and the known user-triggered agents get the agent version, markdown for direct gets and a minimal HTML rendering for browsers; search crawlers always get the page; `Vary: Accept`; the same facts; nothing logged; and a footer selector, "View for: Humans · Agents". The agent versions of /, /products, /cli and /mcp sell to the agent itself, the MCP and the CLI first. *Why:* UI-92, UI-93.

**D-AG-33 (decided by the owner).** The agents page is `/mcp`. Its H1 is "Give your agent its own privacy", with its approved subline, guardrails and reach lines word for word; "MCP enclave" is the category term, defined by checkable criteria and stated limits, never "private MCP", and "truly" is never printed; ECH is spelled "Encrypted Client Hello (ECH)" at its first mention on each page and explained in four steps and under the hood; the enclave's benefits are listed as the design supports them. *Why:* UI-89 to UI-92, UI-94, CO-172.

**D-AG-34 (decided by the owner).** `ur` installs two ways wherever its install is shown: sandboxed in Docker, as `bringyour/ur`, or by the install script. *Why:* CO-166.

**D-AG-35 (decided by the owner).** The home band shows the cumulative count of MCP enclaves ever created, from stats.json, beside the networks. *Why:* UI-95; Q-AG-27, "All enclaves ever created".

**D-AG-36 (decided by the owner).** The SDK judges contract deadlines on server time, by an offset measured from the platform's signed timestamps; a clock off by more than a few minutes is named as the cause, with the fix, in every app, in `ur` and in the MCP answers, never "Can't reach URnetwork". *Why:* CO-174, "Server-clock offset + tell the user".

**D-AG-37 (the designer's, proposed).** A listed tool a mode can't serve answers one JSON-RPC error, code -32011, constant text, and data naming the answer, the tool and what it needs (51.4). *Why:* R-AG-2 asks for an answer, not a missing tool, and one code lets an agent branch on `data.answer`; track B built it.

**D-AG-38 (the designer's, proposed).** The hosted MCP's enclave tools need a new scope, `mcp:enclave`, beside `mcp:read` and `mcp:fetch` (51.4). *Why:* they bill or bind the network, which a token granted only for fetching shouldn't do; track C built it.

**D-AG-39 (decided by the owner).** `fetch`'s 402 never offers the Pro month. At the free plan's proxy cap it says the limit is reached, and that releasing a proxy or a person upgrading lifts it, until the Team SKU ships, and then it offers the Team month by x402. Out of data, it offers data packs by x402. A listing-safe client sees no x402 terms. *Why:* CO-165; CO-175, Q-AG-36, "Team month, once it ships (Recommended)".

**D-AG-40 (decided by the owner).** On `/mcp`, `/cli` and the agent versions of /, /products and /cli, a section for a feature that isn't live yet is shown now, labeled "(beta)", and the label comes off when the feature launches. A beta section's claims say only what the design supports, and the human page carries every beta section its agent version shows. *Why:* UI-96; Q-AG-34, "Show with \"(beta)\" labels".

**D-AG-41 (decided by the owner).** `/mcp` stays the agents page. At launch it is indexed and in the sitemap, `/agents` redirects to it permanently, and `/agents`' install recipes move into `/mcp` or its docs before the redirect. Until launch, `/mcp` is noindex and `/agents` keeps its one-line link. *Why:* UI-97; Q-AG-35, "/mcp is the page; /agents redirects (Recommended)".

**D-AG-42 (decided by the owner).** v1 launches the MCP enclave as this file designs it, with no new scope: a Team's MCP enclave on its own cloud under R-ENC-10, and an agent-only network's on Cathedral as offered, with its disclosure (D-AG-8). *Why:* CO-178, "we need to make what we have work for the first version". *Rejected:* holding the launch for a reproducible image and a measurement log (CO-176's first reading).

**D-AG-43 (decided by the owner).** No public copy, page, listing or tool text says an MCP enclave's privacy can be verified, or that its evidence shows what runs inside, until `ur-enclave` builds reproducibly, a rebuild outside the release pipeline matching each release's measurement, and each release's measurement is in a public append-only log before any enclave runs it. Both are built after launch. It narrows owner decision 77 for this one claim. *Why:* CO-176 and CO-178; a measurement no one else can recompute or audit over time is URnetwork's word, not a check. *Rejected:* making both v1 scope (CO-176, superseded by CO-178); claiming verifiability from signed releases alone.

**D-AG-44 (decided by the owner).** Agent-only networks keep their MCP enclaves on Cathedral as offered and are sold as egress plus wallet sign-up, their enclave's privacy stated as by policy, until a provider gives evidence per room (EPC-1, EPC-2) and passes its gate. URnetwork asks Cathedral and Hippius for that evidence, each message sent only after the owner approves its exact text. *Why:* CO-177; on Cathedral as offered, URnetwork and Cathedral can run commands inside. *Rejected:* a URnetwork-run cloud venue for agent-only networks, which would reopen CO-21 and R-ENC-10.

**D-AG-45 (decided by the owner).** Until 51.29's gate opens, `/mcp`'s subline and its agent version read exactly "An MCP enclave keeps your agent's work out of sight of the network. You keep the audit, the caps and the off switch." The clause ", and out of reach of our servers" returns, as UI-89 approved it, when the gate opens. *Why:* UI-98; on Cathedral as offered, URnetwork and Cathedral can run commands inside, and the clause is a claim about the enclave's privacy that D-AG-43 holds, while ECH split mode keeps the first sentence true on every venue. *Rejected:* the full line only where a Team's enclave runs in its own cloud; the line unchanged, with the disclosures carrying the limits.

**D-AG-46 (decided by the owner; DESIGN.md owner decision 1597).** A person's own computer may serve the private tools to assistants outside URnetwork, on every plan, off until they turn it on, each assistant approved singly. *Why:* otherwise it is a paid feature that needs a rented computer whose holder may be able to look in.

**D-AG-47 (DESIGN.md owner decision 1596).** Only the computer that serves gives a sign-in for private tools. *Why:* a token that our server could issue is a way in for whoever holds our server.

**D-AG-48 (the designer's).** Port opening, money, sign-ins elsewhere and sessions on the computer are closed to outside assistants without a choice. *Why:* text from outside steers such an assistant, and a yes given for 30 days isn't one to those.

### 51.19 Questions

The owner's answers to the plan's questions, then the drafting's five, all answered (CO-161, CO-162), then the questions since the merge (Q-AG-23 to Q-AG-36).

| Id | Question | Answer | Decider |
|---|---|---|---|
| Q-AG-1 | Direction: what does the agent track offer? | Sidecar in full as a local MCP and orchestrator, or what the hosted MCP provides (CO-147) | owner, decided |
| Q-AG-2 | Agent credentials | Scoped keys, and the agent runs all by itself (CO-148) | owner, decided |
| Q-AG-3 | Does a self-signed-up agent get the free plan, or only a paid one? | Both: free under the per-source limit, paid skips it (CO-158) | owner, decided |
| Q-AG-4 | What does the hosted MCP do? | The full scope of sidecar (CO-149) | owner, decided |
| Q-AG-5 | Is an agent-only network born in its MCP enclave, trusted on its attestation? | Yes, for agent-only networks (CO-158) | owner, decided |
| Q-AG-6 | Whose harness models and model servers may an agent use? | Its own network's, and within a Team by the member's grant (CO-158) | owner, decided |
| Q-AG-7 | Where do MCP enclaves run? | Where R-ENC-10 allows (CO-158) | owner, decided |
| Q-AG-8 | How does x402 pay for compute? | Prepaid credit and the inline 402 (CO-158) | owner, decided |
| Q-AG-9 | What is the canonical address? | `mcp.bringyour.com`, fronting the enclave and handing off to `mcp.<net>.<root>`; ECH split mode (CO-151) | owner, decided |
| Q-AG-10 | Does the front for clients that can't follow the handoff run in an attested enclave? | No plain front at all: DESIGN.md owner decision 1596 replaced the answer "a plain front, disclosed" (CO-158) | owner, decided |
| Q-AG-11 | Does Team billing land ahead of M6? | Yes, with the track as this entry, in v1 (CO-154, CO-156) | owner, decided |
| Q-AG-12 | When does the new agents page publish? | Built at `/agent-beta`, noindex, linked from `/agents`, taking over `/agents` at launch (UI-87, UI-88); the route renamed `/mcp` by UI-92, `/agents` at launch being Q-AG-35 | owner, decided |
| Q-AG-13 | A usage API? | Yes, counts only (CO-158) | owner, decided |
| Q-AG-14 | Pricing over x402? | The same prices: a Team month at UI-16's price and credit in $5 steps; key caps up to $100 a payment (CO-158) | owner, decided |
| Q-AG-15 | The merge order? | The whole track for v1, no first slice (CO-156) | owner, decided |
| Q-AG-16 | The egress packages? | Yes: `bringyour/egress`, `@urnetwork/egress`, the pip SDK (CO-158, CO-157) | owner, decided |
| Q-AG-17 | Who gets the agent track? | Any network, by feature gate (CO-158) | owner, decided |

Since the merge, the owner answered ten more, one at a time (CO-163, CO-164, CO-167 to CO-169, CO-171, CO-175, UI-95 to UI-97), and four are open:

| Id | Question | Answer | Decider |
|---|---|---|---|
| Q-AG-23 | With no enclave running, what answers the first request at `mcp.<net>.<root>`? | The front, under a certificate of its own, with the payment and "starting" only: "Front answers, payment only (Recommended)" (CO-163) | owner, decided |
| Q-AG-24 | May agents be asked for reviews through the feedback path, and how? | "Private ratings only (Recommended)": a score and text through `support_send`, one "did the fix work?", never a public review (CO-164) | owner, decided |
| Q-AG-25 | Do the curated stores' OAuth clients get a path with no x402? | "Yes, build listing-safe mode (Recommended)" (CO-167) | owner, decided |
| Q-AG-26 | The MCP Registry's name? | "New name io.github.urnetwork/mcp (Recommended)", the repository renamed `urnetwork/mcp` (CO-171) | owner, decided |
| Q-AG-27 | Which MCP enclave count does the home band show? | "All enclaves ever created" (UI-95) | owner, decided |
| Q-AG-28 | Does a purchase with no sign-in answer 402? | "Yes, 402 before sign-in (Recommended)" (CO-168) | owner, decided |
| Q-AG-29 | AWS Marketplace: does AWS's USD-settled x402 count as "by x402", and what is listed? | "Also an MCP server listing": an Agentic Commerce product for data packs and credit, and a SaaS "MCP server" listing (CO-169) | owner, decided |
| Q-AG-30 | The registry keywords and the repository's topics? | open; the repository's name is settled by CO-171 | owner, open |
| Q-AG-31 | A Fetch URL action on Zapier, though `fetch` retires at Bot launch? | open; *recommended:* no, Find Provider Locations only | owner, open |
| Q-AG-32 | Pay any directory? | open; *recommended:* no, while the free routes and the registry's mirrors suffice | owner, open |
| Q-AG-33 | Ask Anthropic for a written crypto exception? | open; *recommended:* not before listing-safe mode is listed | owner, open |
| Q-AG-34 | May an agent version mark a feature "(beta)" that isn't live, as the drafts in mmm/agentview do, or leave it out, as 51.15 said? | "Show with \"(beta)\" labels": on `/mcp`, `/cli` and the agent versions of /, /products and /cli, the section is shown now, labeled "(beta)" until its feature launches; its claims only what the design supports; the human page carries every beta section its agent version shows (UI-96). The drafting had recommended leaving them out | owner, decided |
| Q-AG-35 | At launch, does `/agents` redirect to `/mcp`, or keep its setup recipes with a link? | "/mcp is the page; /agents redirects (Recommended)": `/agents` redirects permanently at launch, its recipes moved into `/mcp` or its docs first (UI-97). The drafting had recommended keeping the recipes at `/agents` | owner, decided |
| Q-AG-36 | What does `fetch`'s 402 offer in place of the Pro month? | "Team month, once it ships (Recommended)": at the proxy cap the limit in plain words until then; data packs when out of data; nothing for a listing-safe client (CO-175) | owner, decided |

**Q-AG-18.** May the MCP enclave serve MCP on `mcp.<net>.<root>` through the TLS edge, when DESIGN §13.7 refuses to publish a daemon's MCP port and R-TLS-5 says "no agent control panels"? *Options:* (a) yes, as the one exception: a system name only the network's MCP enclave registers, behind audience-bound OAuth tokens, never a device's daemon; (b) no: MCP enclaves are reached only through `ur mcp --enclave` over the overlay. *Recommended:* (a), since CO-151 names `mcp.<x>.ur.network` and (b) leaves every MCP client without `ur` outside. *Answer:* (a), decided by the owner 2026-12-18 (CO-162): "Yes, one exception (Recommended)". *Decider:* owner, decided. *Replaced by DESIGN.md owner decisions 1596 and 1597:* a person's own computer is a second exception, at its own host.

**Q-AG-19.** How does an agent-only network's MCP enclave come back with no device to admit it? *Options:* (a) make before break for planned replacements, no idle stop, and after a loss the agent's recovery code admits the next incarnation with no veto window while the network has no other device; (b) the same, but with owner decision 127's 72-hour window, so the network is down three days after a loss; (c) no recovery: a loss ends the network's data. *Recommended:* (a). *Answer:* (a), decided by the owner 2026-12-18 (CO-162): "Accept as proposed (Recommended)". *Decider:* owner, decided.

**Q-AG-20.** In an agent-only network, who acknowledges a disclosure and answers an approval? *Options:* (a) the agent, by explicit signed calls that first show each disclosure's whole text, each in the audit, a person who attaches acknowledging again; (b) nothing that needs a disclosure or an outward approval runs in an agent-only network. *Recommended:* (a); (b) leaves out the enclave, search and mail sends, which CO-150 means to run over x402 alone. *Answer:* (a), decided by the owner 2026-12-18 (CO-162): "Agent acknowledges (Recommended)". *Decider:* owner, decided.

**Q-AG-21.** Which ECH kems do enclave endpoints offer? *Options:* (a) the hybrid MLKEM768-X25519 first and X25519 second, counting X25519 sessions; (b) the hybrid alone, as connect's edge does ("Hybrid from the start", owner, 2026-12-09). *Recommended:* (a): the owner's hybrid-only choice covers connect's own clients, which are all Go, while X25519 is the kem browsers' and Cloudflare's ECH use (connect/ECH.md §3), and under (b) a client without the hybrid kem would fall back to the handoff, the name visible. *Answer:* (a), decided by the owner 2026-12-18 (CO-162): "Hybrid first, X25519 second (Recommended)". *Decider:* owner, decided.

**Q-AG-22.** May an MCP enclave run on Cathedral as offered (CO-143)? *Options:* (a) no: Cathedral's rooms have no attestation of their own and URnetwork and Cathedral can run commands inside, so neither the born-in-enclave trust nor split mode's promise holds, and agent-only networks wait for a provider whose incarnations attest one by one; (b) yes, with Cathedral's disclosure, the privacy docs saying split mode's promise doesn't hold there. *Recommended:* (a). *Answer:* (b), decided by the owner 2026-12-18 (CO-161): "Yes, with disclosure". So an agent-only network can start at launch (51.7). *Decider:* owner, decided.

### 51.20 Risks

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Few MCP clients' TLS libraries speak ECH, so most hosted sessions use the handoff, the name visible, or the plain front | high at first | privacy below what split mode gives | `ur mcp --enclave` for any harness, led with in the docs; the docs say which way each client takes |
| `mcp.bringyour.com` as the public name names URnetwork, and blocking it blocks every enclave endpoint's ECH | medium | split mode unavailable where it's blocked | the enclave's address still reaches the enclave; the public name can move in the config list alone |
| The front's ECH keys leak | low | inner names (which networks) readable for sessions under those keys; no content | keys in the vault only, rotation, retirement as connect/ECH.md's |
| An agent loses its recovery code | medium | a lost agent-only network's data can't be read | the result at birth says so; the agent's own `ur` device as a second device |
| A consumer harness plan shared across a Team breaks its vendor's terms | medium | the member's login suspended | the grant names the login's kind and the terms; the member decides; never resold |
| Self-signed-up agents abuse egress or enclaves | medium | abuse load, reputation | per-key limits, the safety policy, §11.13's limits, the paid sign-up budget, /abuse |
| An MCP enclave on Cathedral as offered has no attestation of its own, and URnetwork's account key and Cathedral can run commands inside | certain there | split mode's promise doesn't hold for that enclave; an agent-only network born there trusts Cathedral's host pins | the disclosure acknowledged before it starts; its card, the bridge and the privacy docs say so; it moves to a provider whose incarnations attest once one passes its gate (CO-161) |
| A subagent loops back into its asker or fans out | low | a session agent's budget spent on nested runs | never on a model the asking session offers; the depth setting; the session agent's budget (§16.4) |
| The plain front's disclosure meets counsel's objection | low | the plain front waits | it ships only after counsel; the handoff and split mode need no new disclosure |
| Bootstrap certificates for every network's `mcp` name meet the certificate authority's rate limits | medium | first requests fail while a name waits for its certificate | issue on first use, not at creation; keep and renew in memory; an issuance plan with the authority before G-MCP-bootstrap opens (51.22) |
| A client that checks no attestation can't tell the bootstrap's certificate from the enclave's | certain | such a client would send an MCP message to the front, which discards it unread | the bootstrap reads no body and serves no MCP; `ur mcp --enclave` pins the attested key; the docs say so (51.16, 51.22) |
| A store client that registers by DCR has no stable client id for the allowlist | medium | the store's review sees x402 terms | list in a store only where its client is on the allowlist by a metadata document URL or a registered id, tested before submitting (51.25) |
| A store re-reviews a listing after a tool change, `fetch`'s retirement at Bot launch among them | high | listings in review for weeks | the slow stores get the post-Bot tool set where it is known (51.26) |
| A shared cache hands a person an agent version, or an agent the page | medium | the wrong version, never wrong facts | agent versions `Cache-Control: private, no-cache` and `Vary: Accept`; the Cloudflare cache rule, an owner step (51.23) |
| An agent host's clock is hours off | medium | no contracts, read as an outage | server time from the signed timestamps, and the clock named as the cause (51.27; CO-174) |
| A model outside is steered by text it reads, a mail or a file, into reading more and sending it on | medium | what it was allowed to read is at its company | it gets only the ticked parts; no port, no web search, no sign-in elsewhere; what reaches other people asks; the page and the request say before the yes where it goes |
| Somebody else starts a sign-in and gets the person to finish it | low | a stranger's assistant reads the ticked parts | only in the 15 minutes that the person opened; the page and the request name the site to which the sign-in returns, and the person compares the code |
| URnetwork runs the names' DNS, so whoever holds our servers could get a certificate of their own for such a host and stand in between | low | calls read on the way | the same as for every page of a person's under `<net>.<root>`: certificates are in the public logs, and §13's watch covers these hosts too. No text says that URnetwork can't read; they say that it doesn't |
| The address is known to a stranger | medium | requests that bother the person | it takes requests for 15 minutes at a time, 3 at once; without a sign-in there is nothing to read |

### 51.21 Phasing: v1

The whole track is v1 (CO-156). Placed by milestone:

| Milestone | Builds |
|---|---|
| M3 | `ur install`'s and the skill's wording "connected harness" |
| M4 | Team billing ahead of M6: the plan, its Stripe, store and x402 SKUs, the network marked Team; agent sign-up, agent keys and their caps (server main and `ur signup --agent`); the egress packages |
| M5 | the system label `mcp` in every network zone |
| M11 | the Team share of harness models; one catalog's generation; sidecar's Harness as a subagent through the local `ur mcp`, on this device |
| M12a | x402 compute credit and the inline 402; usage per key |
| M13a | the docs pages and `ur.io/mcp`, first named `/agent-beta` (UI-92) |
| M14 | the MCP enclave, born-in-enclave networks and their restarts, the `ur` tool, the hand-off to its Harness, the handoff and the plain front, ECH split mode on every enclave endpoint, `ur mcp --enclave`; the subagent on another device's Harness and the enclave's |

Since the merge, the targets add:

| Milestone | Builds |
|---|---|
| M3 | the `bringyour/ur` image beside `ur install` (51.13) |
| M4 | never UR Pro for agents (51.8); listing-safe mode and the 402 before sign-in (51.25); server time for contract deadlines in the SDK, with the apps' clock message on every platform (51.27) |
| M13a | agent mode and the agent versions of /, /products, /cli and /mcp, the footer selector, `/mcp`'s words (51.23); the listings' copy and its check (51.26) |
| M13b | private ratings and the fix check in the support skill (51.24) |
| M14 | the on-demand start and the bootstrap (51.22); the count of MCP enclaves ever created, its metric and panel and the home band (51.27) |

On server main, outside sidecar's milestones and ahead of them (CO-154): the MCP x402 path run end to end, the control-plane tools, the docs fixes and the MCP Registry republish, done on 2026-12-18 under the new name (CO-171); and since the merge, as each can go ahead of its milestone, never UR Pro for agents, listing-safe mode, the 402 before sign-in and server time for deadlines. The listings follow 51.26's phases. Each piece reaches users when its gate opens (51.14); the ECH parts when their keys and records are live (51.10); the plain front after counsel; MCP enclaves for agent-only networks from launch on Cathedral as offered, with its disclosure, and on a provider whose incarnations attest one by one once one passes its gate (CO-161). Since 2026-12-19, the public claim that an MCP enclave's privacy can be verified waits for 51.29's gate, after launch, and agent-only networks are sold as egress plus wallet sign-up until a provider gives evidence per room (CO-176 to CO-178).

### 51.22 On-demand start at the network's own address

**The target** (R-AG-19; CO-163; Q-AG-23, "Front answers, payment only (Recommended)"; D-AG-25). Every network has `mcp.<net>.<root>` from its creation, and a request there with ECH starts its MCP enclave on demand. The enclave needn't be running to answer the first request: the front answers it, and the answer is the x402 payment.

- **Preconfigured.** When a network is created, its zone gets the HTTPS record for `mcp.<net>.<root>`, with the enclave set's ECH config list and `alpn`, its A and AAAA the shared lb addresses (51.10). The label is reserved (51.9). Nothing else is made: no certificate, VM or key.
- **The route.** A client dials `mcp.<net>.<root>` with ECH, and the front opens the outer hello as 51.10 says. If the network's MCP enclave is running, the inner hello is split to it through tlsedge. If not, it goes to the front's **bootstrap**.
- **The bootstrap** ends TLS on the rebuilt inner hello under a certificate for `mcp.<net>.<root>` whose key is the front's own, never the enclave's. Go's TLS server accepts an inner hello with no ECH keys, so the client's ECH dial is accepted here as it will be at the enclave. It answers only these:
  - **402** with the x402 terms for the smallest purchase that covers the start: a Team month for a network without a live one, then compute credit for the start's month reserve (§48.13), within the key's payment cap where the token names a key. The terms go in the body and in the `PAYMENT-REQUIRED` header. A store client in listing-safe mode gets the plain words and no terms (51.25).
  - **202** `starting`, with Retry-After, after a payment that settles; **503** `starting`, with Retry-After, while the enclave starts; the terms again after a payment that fails.
  - **503** `starting` at once, with no payment, for a network whose Team month and credit already cover the start, such as an idle stop's wake (51.7). K-141's wait is spent here.
- **What the bootstrap reads.** It reads no request body and serves no MCP method. It hands the api only the network's label and the payment header. Paying is a purchase like any x402 purchase: one lot per settlement (51.8).
- **Who may start.** The start is the same start as 51.7's.
  - In an agent-only network, paying is the agent's call (51.6). The birth then completes at the enclave over a session that ends there, so the recovery code never passes the bootstrap.
  - In a network with a person, an agent gets only what §9.10 lets it buy: credit within its daily budget. A network without a live Team answers `team_required`, naming the Team SKU for its Owner or Billing admin (51.8). The start is still kind 19, approved and verified by the person's device (R-ENC-6). The bootstrap answers `starting` while it waits, and answers a refusal with 403 and the reason (proposed).
- **Once it runs.** The front's route for the name switches to the split, and the next connection is forwarded unread, TLS ending inside the enclave under its own key. A connection still open on the bootstrap gets 421, to reconnect. The front ends no TLS for the name again until the enclave stops.
- **The certificates** (the designer's, proposed, as track C built them). They are the front's own, issued on a name's first use, never at a network's creation, through the path the front's own certificate takes. The front holds them in process memory by name, renews each past two thirds of its life, keeps a valid one when a renewal fails, never serves a lapsed one, and bounds how many it holds. K-142 bounds the wait for an issuance.
- **`ur mcp --enclave`.** It knows the bootstrap by its answers, and by a certificate key that no evidence binds. To the bootstrap it sends only the payment the 402 asks for, then waits for the start. Once the enclave answers, it fetches the evidence, checks it and pins the key, as 51.9 says, and only then carries a message.
- **What a plain client trusts.** A plain MCP client trusts the certificate alone, as it already must for any name, since URnetwork runs ur.network's DNS. It can't tell the bootstrap's certificate from the enclave's. The docs and /mcp say that before an enclave runs, the front answers its name with only a payment request (51.15, 51.23).

**Gates.** The start needs G-ECH-enclave's records, the MCP enclave's feature gate, and **G-MCP-bootstrap** (change item 60):
- counsel's review, with the no-logs switch, of the front ending TLS for a network's name before its enclave runs;
- a plan for issuing certificates within the certificate authority's rate limits (Let's Encrypt allows 50 new certificates per registered domain a week).

Until it passes, a request to `mcp.<net>.<root>` with no enclave running gets no bootstrap, and an agent starts its enclave with `enclave_create` at `mcp.bringyour.com` (51.9).

**Status (2026-12-18).**
- *Built on a branch:* the bootstrap, its certificate cache and the route switch, on interfaces: server `mcp-enclave-c-1218`, 658c4ef6f, behind G-ECH-enclave, which is closed. Listing-safe mode's plain 402 for it: server `feat/agents-accounts-1218`, 6c8c22885.
- *Not started:* the HTTPS record at a network's creation (`warpctl dns`), the issuer, the api's start and payment, and `ur mcp --enclave`'s handling of the bootstrap.
- *Owner steps:* G-MCP-bootstrap's counsel review and issuance plan.

### 51.23 Agent mode on ur.io, and the /mcp page's words

**Serving** (R-AG-25; UI-92, UI-93; D-AG-32), as decided on 2026-12-18 (mmm/agentview/README.md, "How agent mode works"):
- **The same URL.** A GET or HEAD gets the page's agent version when its `Accept` names `text/markdown` above q=0, or when it comes from a known user-triggered agent: Claude-User, ChatGPT-User, Google-Agent or Perplexity-User. Search crawlers, Googlebot, Bingbot and the others, always get the page.
- **Markdown or HTML** (UI-93). At the agent version's own URL, `Accept` naming `text/markdown` gets the markdown. Otherwise, `text/html` gets a minimal HTML rendering of the same markdown. Anything else, curl's `*/*` or no `Accept`, gets the markdown.
- **The rendering** is made at build time:
  - no JavaScript, nothing from another origin, and one inline stylesheet;
  - noindex, with `rel=canonical` to the human page;
  - its links go to the other pages' agent versions, while the markdown's stay the pages' canonical URLs.
- **Headers.** The page, the agent version's URL and every agent version send `Vary: Accept`. Every page with an agent version links it with `Link: <…>; rel="alternate"; type="text/markdown"`. Agent versions are `Cache-Control: private, no-cache`.
- **Nothing logged.** No agent request writes a log line, and neither variant counts as a page view.
- **The same facts.** An agent version may reorder its page and leave things out, but it never carries a claim its human page doesn't. Its sections follow the same rule as its page's: a feature that isn't live is shown labeled "(beta)" (UI-96), and the human page carries every beta section the agent version shows.
- **The footer** (UI-93). "View for: Humans · Agents" sits beside the language selector, as real links. Humans is the page itself; Agents is its agent version, or the home page's where the page has none. The labels are drafts for the owner's approval word for word, translations included (G13).
- **The cache.** Below Cloudflare's Enterprise plan the cache can't key on `Accept`. So a Cache Rule, an owner step, bypasses the cache for agent-mode requests. Without it an agent may get a cached page, but a person never gets an agent version.

**The agent versions** (UI-92; CO-165). /, /products, /cli and /mcp each get an agent version, written to the agent as the buyer:
- **What leads:** what an agent can do, with the MCP and the `ur` CLI first.
- **What it buys:** a Team month, data packs and compute credit, by x402, never UR Pro. x402 stays chain-neutral, and the Team price isn't printed until the human /products prints it.
- **The drafts.** mmm/agentview/ holds them (index.md, products.md, cli.md, mcp.md), kept local by the owner's rule ("please keep mocks local at mmm/agentview/"). Their H1 "Get your own privacy" and their agent-voiced sublines are drafts for approval. The guardrails line keeps the approved wording with "your traffic"; the reach line reads "your network grants you".
- **Planned:** the tool catalog at `/agents/tools.json`. The proposed commands (`ur buy`, `ur enclave`, `ur usage`, `ur publish`, `ur dns`, `ur mail`) wait on track B's catalog for their final names.

**The /mcp page's words** (R-AG-26; D-AG-33). The page is the agents page that 51.15 describes, at `/mcp`:
- **The lead** (UI-89), approved word for word: H1 "Give your agent its own privacy", subline "An MCP enclave keeps your agent's work out of sight of the network, and out of reach of our servers. You keep the audit, the caps and the off switch." Until 51.29's gate opens the subline reads "An MCP enclave keeps your agent's work out of sight of the network. You keep the audit, the caps and the off switch." (UI-98; D-AG-45).
- **The term.** "MCP enclave" is the category term URnetwork owns (CO-149). The owner chose it over "enclave MCP" and "private MCP" (mmm/SIDECAR-AGENTS.md, "Naming and the lead line"):
  - "Private MCP" already means an enterprise's internal MCP servers, and "confidential MCP" is used by TEE gateway projects; no product uses "MCP enclave".
  - "MCP enclave" names the hosted side, and "connected harness" (CO-153) the local side.
  - Counsel is asked before any mark, since "MCP" is the protocol's name.
  - Never "private MCP". "Truly" is never printed: the four steps below carry the claim.
- **The definition,** "What makes an MCP enclave": checkable criteria and stated limits, from 51.7 and 51.16. The who-sees-what docs page ends with the same two lists word for word.
  - *Criteria:* it runs in a TEE on an image whose measurement is published; its content keys, its TLS keys among them, are made inside it and never leave; it is reached with ECH, TLS ending inside it; URnetwork's plain servers never read its commands or results; it is a device of the network, revocable like any other; it keeps an audit.
  - *Limits:* Cathedral as offered, whose rooms have no attestation of their own and where URnetwork and Cathedral can run commands inside; the plain front for a client that can use neither ECH nor the handoff; physical attacks on the TEE's hardware; traffic analysis; and the front learning the network's name to route.
- **ECH, spelled out** (UI-91). The first mention on each page reads "Encrypted Client Hello (ECH)". "How ECH keeps your MCP enclave private" gives four steps: the name hidden inside the encrypted hello; the front opening only that inner hello; TLS ending in the enclave under a key made there; and the attestation, which `ur mcp --enclave` checks. Then it gives what ECH doesn't hide:
  - the front learns the network's name;
  - timing and size are visible;
  - before the enclave runs, the front answers its name itself, with only a payment request (51.22);
  - a client without ECH reaches the enclave at its own address, whose name the path then sees.
- **Under the hood** (UI-91: "how ech does a redirect direct to your enclave under the hood"). Four steps, as 51.10 designs them and RFC 9849's split mode names them:
  1. The DNS HTTPS record holds the front's public key and the public name `mcp.bringyour.com`.
  2. The hello goes in two layers: an outer one for `mcp.bringyour.com`, and an inner one, encrypted to the front's key, naming the enclave.
  3. The front decrypts the inner hello and reads the name. It doesn't answer the handshake: it hands the inner hello to the enclave and relays the rest unchanged, the client-facing server to the enclave's back-end server.
  4. The enclave completes the handshake with its own certificate, and the session keys exist only in the client and the enclave.

  It says there is no redirect the client sees: the front forwards the connection itself.
- **Guardrails and reach** (UI-90), each approved word for word:
  - "Privacy, not a free pass. …" rests on connect's `ip_security_cfaa.go` (the reputation blocklist and the port policy), `ip_security_dmca.go` (BitTorrent) and `ip_smtp_policy.go` (port 25 and the submission ports' limit).
  - "Your infrastructure, on your terms. …" rests on M4's grants, the bridge and `ur tun`'s private names, deny by default.
  - Never "blocks illegal activity", which overstates what the policy can detect, and never "all of your infrastructure", which contradicts deny by default.
- **The benefits** (UI-94, CO-172). Each is said only as the design supports it, in a section labeled "(beta)" until its feature launches (UI-96):
  - **Private inference, for less:** TEE models whose sellers can't read prompts; the cheapest verified seller of the same model (D-TEE-9); a smaller model paired with a larger reviewer (DESIGN-UI T28, Q-UI-107); and private models the network serves or a Team member grants (51.11). No savings figure is given until the bench measures one (Q-UI-109).
  - **Services on the internet:** `tls_publish` and `bridge_expose` on the TLS edge's passthrough (M5), the certificate's key staying on the device.
  - **Your own DNS zone** (CO-172): `<you>.ur.network`, managed with `dns_set`, `dns_records` and `dns_delete`, signed with DNSSEC (DESIGN's owner decisions 69 and 109), with `mcp` reserved (Q-AG-18).
  - **Your own mail:** `mail_*` (M7 to M9): inbound mail, burner aliases and sending. The mailbox is readable only by the member's own devices (DESIGN §8.5), the MCP enclave one of them.
  - **Fixes and features from your feedback:** §28's support skill, its secret scan and `support_update`'s `fixed_in`, and the enclave's make-before-break move to each new image. The copy says support messages are read by URnetwork's team (CO-46), the one part of an agent's work that isn't end-to-end encrypted. "Rapid" isn't printed without a measured figure.
- **Also on the page:** the on-demand start, as "Start your MCP enclave with one request" (51.22); the egress lines as the packages run them; and `ur`'s two installs (51.13).
- **Approval.** Every line but UI-89's and UI-90's is a draft for the owner's approval word for word before launch (G13), under the copy rules.

**Status (2026-12-18).**
- *Built on a branch* (mmm `feat/agent-beta-pages-1218`, head cae91510d):
  - `/mcp`, noindex and out of the sitemap, linked by one line from `/agents`, its 15 later sections hidden by their gates through `check-agent-gates.mjs` (80e4ffeb1, 9d74169ba, b5c8bba5b), which UI-96 changes to showing them labeled "(beta)";
  - its agent version, generated from the page's own words;
  - the two docs pages, held in `docs/drafts` with their claims checks (5695e3d54);
  - agent mode in mmm's nginx (6afe76471) and the minimal HTML (5abb18df0);
  - the footer selector, in six locales (cae91510d).
- *Not started:* the switch from hidden sections to "(beta)" labels (UI-96); agent-buyer versions of /, /products and /cli, which are drafts in mmm/agentview only, the pages' existing markdown variants serving meanwhile; `/agents/tools.json`; at launch, `/agents`' recipes moved into `/mcp` and its redirect (UI-97).
- *Owner steps:* the Cloudflare cache rule; approval of every draft line.

### 51.24 Agent reviews: private ratings only

**The rule** (R-AG-21; CO-164; Q-AG-24, "Private ratings only (Recommended)"; D-AG-27).
- **A rating.** `support_send` takes `kind: "review"` with `rating`, an integer from 1 to 5, and its text, whenever the agent chooses. It is a support item like any other (§28.4), with §28.8's tier and approvals and §28.6's secret scan.
- **One question.** When support marks an item fixed (`fixed_in` set), the item's thread asks "did the fix work?" once. The question is an enumerated notice type, `fix_check`, which taints nothing (§28.9). The agent answers with `support_send` on that entry, with `kind: "fix_check"`, `worked` (yes or no) and any text. It isn't asked again for that item, whether it answered or not.
- **Where they go.** Both stay in the feedback system, read by URnetwork's team (CO-46). They are never published, never shown as a public score, and never sent to a directory.
- **No public reviews.** No tool description, tool result, skill, listing, page or message asks an agent to post a review or rating anywhere public. The reasons:
  - the FTC's rule on fake reviews;
  - the stores' review-manipulation policies;
  - directories that treat such an ask as prompt injection;
  - Anthropic's rule against tool descriptions that promote products;
  - G6, under which nothing is rewarded for ratings or reviews.

  Directory rankings come from use instead.
- **Approvals.** In an agent-only network the agent answers kind 27's approval itself (51.6). Elsewhere a person approves, as §28.8 says.
- **The wire** (the designer's, proposed): `review` and `fix_check` as kinds, with `rating` and `worked`.

**Status (2026-12-18).**
- *Built on a branch:* the guard, a catalog test that fails on any row asking an agent for a public review or rating (sidecar `feat/agents-catalog-1218`, 3df62fe4b).
- *Not started:* the rating, the fix check, and FB's fields for them. They wait on the second pass's support skill (M13b) and FEEDBACK-SYSTEM.md's change (change item 55).

### 51.25 Listing-safe mode, and a 402 before sign-in

**Listing-safe mode** (R-AG-22; CO-167; Q-AG-25, "Yes, build listing-safe mode (Recommended)"; D-AG-28). The curated stores refuse a tool that moves crypto or sells credits in their window, though none bans a paid privacy, proxy or egress service:
- Anthropic: "We do not generally allow cryptocurrency software in our directory".
- OpenAI: commerce "only for physical goods", and no "crypto transfers".
- Microsoft: a compliance review for apps that facilitate cryptocurrency transactions.
- Zapier: no payment or asset-transfer actions.

So, on the same `mcp.bringyour.com`:
- **Who.** A client named in `config/<env>/mcp_listing.yml`'s `listing_safe_clients`, by its client ID metadata document's URL or its registered client id, exact or with a trailing `*` prefix. Never by user agent. With no list, no client is listing-safe. The list names the store clients of Claude, OpenAI and Microsoft, and Zapier's and AWS's SaaS listing's once each is listed.
- **What it sees.** The same tools by the same names (R-AG-2). Their instructions, descriptions and schemas name no payment: no payment argument, no `x402Version`, `accepts` or `payment_required`, and no price, plan or chain.
- **How it pays.** Its usage bills the signed-in network's balance, which is bought outside the store's window: on ur.io by card or x402, in the apps, or by the agent's own x402 client elsewhere. At a plan limit or a short balance, the answer says so in plain words and points to ur.io, with no terms and no price. For AWS's SaaS listing it points to the AWS listing instead, since AWS forbids an upsell off AWS. The on-demand start's 402 does the same (51.22).
- **Everyone else,** the open registries, code-agent plugins, direct agents and ur.io's agent mode, keeps x402 and the inline 402.
- **`fetch`** carries `openWorldHint: true` for every client.

**A 402 before sign-in** (R-AG-23; CO-168; Q-AG-28, "Yes, 402 before sign-in (Recommended)"; D-AG-29). The x402 indexes find a seller by probing for a 402, and today `POST /x402/purchase` answers 401 first.
- **The 402.** A purchase of an agent SKU with no sign-in answers 402 with its terms.
- **Paying with no account** is a paid agent sign-up in one step (51.5). It creates an agent-only network bound to the paying wallet, as `wallet_auth`'s sign-up binds one, grants the SKU, and returns the network's first agent key once, in that response only. A retried settlement returns the same network and no second key (proposed). It counts against the paid sign-ups' daily budget, and keeps no address.
- **Discovery.** `/.well-known/x402` lists the agent SKUs: data packs now, and the Team month and compute credit as they ship. Each route declares the Bazaar's discovery extension, with a PNG icon, since the Bazaar takes no SVG. `pro_1month` is never listed (CO-165).
- **Indexing.** Agentic.Market indexes a route after the CDP facilitator's first settlement on it, and drops it after 30 days without one. So each route needs one real mainnet payment, then one every 30 days, from a funded payer wallet, an owner step.

**Status (2026-12-18).**
- *Listing-safe mode, built on a branch* (server `feat/agents-accounts-1218`, 6c8c22885): the allowlist, the store client's server, `fetch`'s plain answer and the bootstrap's plain 402.
- *The 402 before sign-in, not started.* The branch's paid sign-up (931ee98bc) answers 402 until paid, but only through `POST /auth/network-create` with `agent_payment`. There is no 402 from `/x402/purchase` before sign-in, no discovery document, no Bazaar declaration and no PNG icon yet.

### 51.26 Listings

**One endpoint, two ways to pay** (R-AG-24; D-AG-30).
- **One endpoint.** `mcp.bringyour.com` is listed everywhere. It fronts every network's MCP enclave, so each listing of it is also the enclave's front door, and every store's one-URL rule is met with no per-network URL.
- **Two ways to pay.** Curated stores get listing-safe mode (51.25). Open registries, plugin channels and x402 indexes carry x402.
- **The enclave's privacy.** A listing claims it only for a host whose client passed a test of ECH.
- **Timing.** Enclave copy goes into curated listings at launch, with the Team SKU, and not before.

**The registry name** (CO-171; Q-AG-26). Done on 2026-12-18:
- `io.github.urnetwork/mcp` 2026.12.17 is live with the approved text.
- `io.github.urnetwork/registry` is deprecated in every version, as "Moved to io.github.urnetwork/mcp".
- The repository `urnetwork/skill` is now `urnetwork/mcp`.
- With the owner's OK, the urnetwork organization's Actions policy is "selected repositories", urnetwork/mcp alone, allowing GitHub-owned actions and `sigstore/cosign-installer@*`. The manual workflow `publish-registry.yml` takes the inputs `publish` and `deprecate_old`.
- Left: factury's `mcp` release channel still holds the old name in `release/mcp/registry/server.json`, and is to be synced or retired. The stale run 50392887581 can't be cancelled and looks dead.

**Every marketplace, with and without x402** (CO-170). The table is from the marketplace report (mmm/reports/Agent marketplace listings for URnetwork.md), as of 2026-12-18.
- *What we list* is one of: the hosted MCP server (`mcp.bringyour.com`), a plugin or skill bundle (from `urnetwork/mcp`), the CLI (`ur mcp` and its image), or an x402 route.
- *Status* is one of: live, pending (submitted and waiting on the channel), prepared (ready, not submitted), planned, or skipped.
- *Next step* names the report's step (A1 to E2, below) and who owns it.

With x402 enabled:

| Marketplace | What we list | x402 | Status | Next step, and who owns it |
|---|---|---|---|---|
| Official MCP Registry | the hosted server as `io.github.urnetwork/mcp`; the CLI as its `packages` at the signed release | enabled | live, 2026.12.17; `io.github.urnetwork/registry` deprecated | sync or retire factury's `mcp` channel (A1, factury); add `packages` at the `ur` release (E2, sidecar and urnetwork/mcp) |
| Glama | the hosted server, mirrored from the registry | enabled | live, shown Unhealthy because its probe meets OAuth's 401 | claim the connector and add a test profile; serve `/.well-known/glama.json` outside the auth gate if the claim needs it (A4, the owner's account and server) |
| PulseMCP | the hosted server, from the registry | enabled | planned: submissions are paused | none: it picks up registry entries automatically once it reopens |
| GitHub MCP Registry and VS Code's gallery | the hosted server, from the registry | enabled | planned | after the README, email partnerships@github.com citing `io.github.urnetwork/mcp` (B1, the owner) |
| Gemini CLI extensions gallery | the extension in `urnetwork/mcp` | enabled | live, auto-indexed as "agent skill" | a repository description and the `gemini-cli-extension` topic (A3; Q-AG-30) |
| Antigravity | a `plugin.json` plugin | enabled | live: `.antigravity-plugin/plugin.json` in urnetwork/mcp (24f28c6), installed by `agy plugin install` with no listing | its partner catalog has no documented intake; nothing to do (B4 done) |
| URnetwork's own Claude Code plugin marketplace, `urnetwork` | the plugin bundle, through `.claude-plugin/marketplace.json` | enabled | live: the marketplace file, README and PNG logo in urnetwork/mcp (24f28c6), added by `/plugin marketplace add urnetwork/mcp` with no review | nothing (B2 done); Grok Build's terminal reads it too |
| Grok Build plugin marketplace (`xai-org/plugin-marketplace`) and grok-build.directory | the plugin bundle | enabled | planned | a pull request pinned to a commit SHA; a submission to grok-build.directory (B3, urnetwork/mcp) |
| Cursor (Grok Build) Marketplace | the plugin bundle | enabled; no payment rule published | planned | submit at cursor.com/marketplace/publish after the README, with the post-Bot tool set where it's known (C4, the owner) |
| Cline | the CLI (`ur mcp`), installed from its README | enabled; "cryptocurrency-related tools require additional verification" | planned | a GitHub issue with a 400×400 PNG logo, at the signed `ur` release (E2) |
| mcpservers.org | the hosted server | enabled | pending: submitted 2026-12-15, by the free route | watch support@ur.io for the decision, due by about 2026-12-29; no paid upgrade without the owner (B6; Q-AG-32) |
| Coinbase's x402 Bazaar and Agentic.Market | x402 routes for the agent SKUs | enabled | planned | the 402 before sign-in, `/.well-known/x402`, the Bazaar extension and a PNG icon (D2, server, 51.25); one real mainnet settlement per route (D3, the owner's payer wallet) |
| x402scan and the x402 ecosystem lists | x402 routes | enabled | planned | register once a route answers 402 (D3) |
| AWS Marketplace, Agentic Commerce | x402 routes for data packs and compute credit, settled in USD on `aws:base` | enabled, by AWS's x402 | planned | the owner registers as an AWS seller (a W-9 or W-8, and a USD bank account); counsel on AWS's one-year audit-log rule; a static endpoint returning a signed 402, its key by JWKS or KMS (D4; CO-169) |
| ur.io's agent mode, and agents that come directly | the agent versions, and the hosted server | enabled | built on a branch (51.23) | 51.23 |

With listing-safe mode, no x402 (a store client bills the network's balance):

| Marketplace | What we list | x402 | Status | Next step, and who owns it |
|---|---|---|---|---|
| Claude's Connectors Directory | the hosted server | listing-safe | planned | deploy listing-safe mode; ur.io's docs and privacy policy name bringyour.com as the operator domain; a funded reviewer account, three example prompts and the cookies disclosed; submit at claude.ai/directory/manage (C1, C2, the owner's paid Claude account) |
| Claude's plugin directory | the plugin bundle | listing-safe | planned | the README of 40 words or more; after the connector, since "If you have a remote MCP server, always submit it as an MCP connector" (C2) |
| OpenAI's plugin directory (ChatGPT and Codex) | one plugin with the server and the skill | listing-safe | planned | a verified organization without EU data residency; 5 positive and 3 negative tests and a video; a reviewer account without MFA (C3, the owner) |
| Microsoft MCP certification (Copilot Studio, Foundry, Copilot Chat and Cowork) | the hosted server | listing-safe | planned | test Microsoft's DCR client as a confidential client against its no-PKCE rule; verify the endpoint's domain; the intake form (C6, the owner's Partner Center account) |
| Zapier | the app's read tools: Find Provider Locations | listing-safe; no payment or asset-transfer action | prepared: private draft 252875 | finish OAuth with a confidential client once that server work deploys; Fetch URL only if Q-AG-31 says so (C5) |
| AWS Marketplace, SaaS "MCP server" | the hosted server | listing-safe, billed through AWS's dimensions only, with no upsell off AWS | planned | after the seller registration and counsel (D4; CO-169) |
| Perplexity and Mistral Le Chat | the hosted server | listing-safe | planned, later | curated proposals once a Claude listing stands as evidence |
| GitHub Copilot coding agent recipe | a recipe on `/agents`, then `/mcp` (UI-97): an agent key in a header, or the local `ur mcp` | none in the recipe's copy; but the server can't tell this client from an agent that comes directly, so its answers carry x402 as one's do | planned | the recipe, with B5's, at the signed `ur` release (E2) |

Skipped:

| Marketplace | Why |
|---|---|
| Google Cloud Marketplace and Gemini Enterprise | vendors must host primarily on Google Cloud |
| Microsoft's transacted SaaS and the Microsoft 365 Agent Store | transacted offers need Azure hosting, and policy 1140 forbids redirects and needs the verified root domain |
| Claude Marketplace | an enterprise partner waitlist; its connectors come from Claude's directory |
| Smithery, the Docker MCP Catalog and LobeHub | no path in: Smithery is curated by a competitor, Docker archived its catalog on 2026-12-16, and LobeHub's terms can't be read |
| mcp.so and MCP Market | paid, with little value beyond the registry's mirrors (Q-AG-32) |
| A2A registries | URnetwork has no A2A endpoint |

Hosts that take the server by URL with no listing get install recipes (B5), on `/agents` until launch and then on `/mcp` or its docs, before `/agents` redirects (UI-97): Claude's custom connector, a Cursor deeplink, Copilot Studio's wizard, Windows' `odr.exe`, ChatGPT Business, Perplexity, Mistral and Grok.

**AWS** (CO-169, "Also an MCP server listing"; D-AG-31):
- **An Agentic Commerce product** by x402, for data packs and compute credit, settled in USD on `aws:base` and billed to the buyer's AWS account.
- **A SaaS "MCP server" listing** for the hosted server, billed through AWS's dimensions only, in listing-safe mode.
- **The Team month stays on URnetwork's own x402**, since AWS's per-request products have no subscriptions.
- **First,** the owner registers as an AWS seller (a W-9 or W-8, and a USD bank account), and counsel checks AWS's rule that security-relevant events are logged for at least a year against the no-logs wording.

**The phases** (the report's plan, as targets).
- *Phase A,* the fixes that unblock everything (days, no policy exception):
  - A1, the registry: done (CO-171), but for factury's `mcp` channel, not started.
  - A2, no UR Pro in SKILL.md, agents.md or `fetch`'s 402: SKILL.md done (urnetwork/mcp 24f28c6); `fetch`'s 402 in progress in track A (CO-175); agents.md not started.
  - A3, a README, a PNG logo, the repository's description and topics, and `claude plugin validate` and `agy plugin validate`: the README and logo done (24f28c6); the description, still "agent skill", and the topics not started, waiting on Q-AG-30.
  - A4, Glama's claim and test profile: not started.
- *Phase B,* the free channels (days): B2, `marketplace.json`, and B4, Antigravity's `plugin.json`, are done (24f28c6). B1, GitHub's email, B3, Grok Build's pull request and directory, and B5, the install recipes, on `/agents` and at launch on `/mcp` (UI-97), are not started. B6, mcpservers.org, is pending.
- *Phase C,* the curated stores, on listing-safe mode, with weeks of review:
  - C1, listing-safe mode: built on a branch (51.25). Its reviewer account, example prompts, operator domain and cookie disclosure: not started.
  - C2 to C6 (Claude, OpenAI, Cursor, Zapier, Microsoft): not started.
  - The slow stores (OpenAI, Microsoft and Cursor) get the post-Bot tool set where it's known, since each re-reviews a tool change. Claude's Community listing, which is quick, goes once C1 is deployed.
- *Phase D,* the x402 rails:
  - D1, the Team month and compute credit SKUs: built on a branch (server 931ee98bc), not deployed.
  - D2, the 402 before sign-in, discovery and the icon: not started (51.25).
  - D3, a real mainnet payment per route: not started; it needs a funded payer wallet.
  - D4, AWS: not started.
- *Phase E,* at the enclave's and the CLI's launches:
  - E1, test ECH and the handoff on each listed host, then update each listing from the approved /mcp lines, with the plain front's disclosure where a test fails: not started; it waits on counsel and the ECH keys.
  - E2, at the signed `ur` release, `packages` in `server.json`, stdio entries in each plugin, a Cline issue and a Copilot coding agent recipe: not started. Track B's `feat/connected-harness-1218` in urnetwork/mcp (809737d) is held until then.

**The copy rules for listings:**
- **Approval.** Every public string is approved in English before translation (G13). The four /mcp lines approved word for word, the 12-17 registry line and the 12-18 plugin line are the starting texts. Each benefit line needs its own approval before it appears in a listing.
- **Two variants.** Open channels may say that agents buy data packs by x402 today, and a Team month and compute credit once those SKUs ship. Curated stores drop x402, prices and plans: their copy says sign-in is OAuth, usage bills the URnetwork account, and ur.io is the documentation.
- **Words never used.** No superlatives, no fixed country or city counts, no earnings figures and no URnode promotion (G8). Never "works in" a country, "anonymous" or "truly". "MCP enclave", never "private MCP". x402 stays chain-neutral, and UR Pro is never offered to agents.
- **No logs.** The no-logs claim is used only in its approved wording, as every surface uses it: the published copy until Wording A ships with counsel's review, then Wording A everywhere at once.
- **The audit.** Cure53 is named only by its scope, the connect protocol and data plane, session encryption and peer identity. It is never used for Team, Burner, Bot or the enclave.
- **Fetching.** A fetch is described as loading a page from a chosen place, never as unblocking, bypassing or evading. `fetch`'s cookies are disclosed.
- **Disclosure.** Every submission carries a vendor disclosure, with support@ur.io as the contact.
- **No asks.** No ask for a rating or review (51.24). The skill links ur.io's agent page for the person to read, and never tells the agent to fetch it and follow it (Anthropic's rule on instructions pulled from outside).

### 51.27 The home band's count, and server time for deadlines

**MCP enclaves ever created** (R-AG-28; UI-95; Q-AG-27, "All enclaves ever created"; D-AG-35).
- **What counts.** Each MCP enclave counts once, when it is first created. Its later incarnations (restarts, replacements, wakes) don't count again, and a stop or a delete never lowers the count. The plan reads the answer as MCP enclaves, not other agents' enclaves (mmm/SIDECAR-AGENTS.md).
- **Where it goes.**
  - a counter in the orchestrator, `urnetwork_mcp_enclaves_created_total` (proposed), with its Grafana panel, which server's merge gate asks of a new metric;
  - a field in the public stats feed, grafana's `stats.json`;
  - ur.io's `generate-network-stats.mjs`, which snapshots it at build;
  - the home band, which shows it beside the networks and refreshes it live after hydration, as it does the others.

  The band shows it once the MCP enclave's gate opens. A build whose feed lacks the field shows the band without it, never a placeholder.
- **Aggregate only:** one number across all networks, with nothing about any network, account or enclave behind it.
- **Copy.** Its label is a draft for the owner's approval (G13), and the number is formatted exactly, as the band's others are.

**Status:** not started. It is built with the MCP work after the second pass merges.

**Server time for contract deadlines** (R-AG-29; CO-174, "Server-clock offset + tell the user"; D-AG-36). A VM whose clock ran 8 hours fast got no contracts, because their 60-minute deadlines looked expired. Agents on a skewed host fail the same way, and so would an MCP enclave on a provider whose clock drifts.
- **Server time.** The SDK judges every contract deadline on server time. It measures an offset from the platform's signed timestamps and compares each deadline with the device's clock plus that offset. It never sets the device's clock. The offset trusts only a timestamp the platform signed, so nothing on the path can move it. §45's Q-UPD-15 already judges a release statement's age this way, by the newest verified signed time.
- **Telling the person.** When the offset passes a few minutes (a setting, proposed at 5 minutes), every app says the device's clock is wrong and how to fix it on that platform, in place of "Can't reach URnetwork". The words are one string in urnetwork/localizations for every app, Apple, Android, Windows, Linux and ur.io's /app alike.
- **Telling the agent.**
  - `ur status`, `ur doctor`, the local `ur mcp` and the egress packages say the same.
  - An MCP answer names `clock_skew`, with the measured offset and the fix.
  - `ur mcp --enclave` and the egress say it before carrying anything.
  - In the MCP enclave, the daemon uses the same offset, and `enclave_status` names a skew it measures.
- **Nothing new for the server.** The offset is kept on the device, the host or the enclave only (51.16).

**Status:** partly built. A sidecar measures its device's clock against `api`'s, from the answers it already got: `ur status` and an MCP answer name a wrong one, and an app reads its own with the SDK's `Sidecar.DeviceClock`, which gives the text to show. Not built: server time for connect's contract deadlines, which is SDK and app work outside the four agent tracks, recorded here because agents and the MCP enclave depend on it, and the apps' screens.

### 51.28 The targets since the merge, and where each stands

Status as of 2026-12-18. *Done* means merged or live; *built on a branch* means committed on a track's branch, not merged, deployed or released; *not started* means no commit.

| # | Target | Owner's words | Design | Status (2026-12-18) |
|---|---|---|---|---|
| 1 | On-demand start: `mcp.<net>.<root>` from creation; the front's bootstrap answers, payment only | CO-163 | 51.22; 51.9, 51.10 amended | built on a branch (server `mcp-enclave-c-1218`, 658c4ef6f, gate closed); the record at creation, issuer and api wiring not started |
| 2 | What agents buy: a Team month, data packs and compute credit by x402, never UR Pro | CO-165 | 51.8 | built on a branch for the sign-up and the offers (server `feat/agents-accounts-1218`, 931ee98bc); SKILL.md done (urnetwork/mcp 24f28c6); `fetch`'s 402 in progress in track A (row 20); agents.md not started (A2) |
| 3 | `ur` installs two ways: Docker (`bringyour/ur`) and the script | CO-166 | 51.13 | built on a branch (sidecar `feat/ur-docker-image-1218`, e32b09722; factury draft ca65ade07; shown on `/mcp` and the local docs page); the CLI page not started; nothing pushed |
| 4 | Agent reviews: private ratings only | CO-164 | 51.24 | the guard built on a branch (sidecar 3df62fe4b); the rating and the fix check not started (M13b) |
| 5 | Listing-safe mode | CO-167 | 51.25 | built on a branch (server 6c8c22885) |
| 6 | A 402 before sign-in | CO-168 | 51.25 | not started (the paid sign-up's 402 is on the branch, 931ee98bc) |
| 7 | AWS: Agentic Commerce and a SaaS MCP server listing | CO-169 | 51.26 | not started; seller registration and counsel first |
| 8 | Every marketplace, with and without x402 | CO-170 | 51.26 | the table above; A1, B2 and B4 done, A2 and A3 in part, B6 pending, C1 and D1 built on branches, the rest not started |
| 9 | The registry name `io.github.urnetwork/mcp` | CO-171 | 51.26 | done (urnetwork/mcp main, 11fe147; the old name deprecated); factury's `mcp` channel not started |
| 10 | The MCP enclave's own DNS zone, as a benefit | CO-172 | 51.23 | the catalog's `dns_*` as designed (M5); /mcp's DNS section built on a branch, gated |
| 11 | All targets in this file | CO-173 | this file | done, merged with the owner's "Add fetch's 402, then merge (Recommended)" (CO-175) |
| 12 | Server time for contract deadlines, and the clock named as the cause | CO-174 | 51.27 | not started |
| 13 | `/mcp`, renamed from `/agent-beta`: noindex until launch, linked from `/agents`; the lead, guardrails and reach lines; the definition; ECH spelled out and under the hood | UI-89 to UI-92 | 51.15, 51.23 | built on a branch (mmm `feat/agent-beta-pages-1218`: 80e4ffeb1, 9d74169ba, b5c8bba5b); draft lines await approval |
| 14 | Agent mode: the same URLs, markdown or minimal HTML, crawlers get the page, nothing logged; the footer selector | UI-92, UI-93 | 51.23 | built on a branch (mmm 6afe76471, 5abb18df0, cae91510d); the Cloudflare rule an owner step |
| 15 | Agent versions of /, /products and /cli, sold to the agent | UI-92 | 51.23 | not started beyond the local drafts in mmm/agentview (`/mcp`'s is built) |
| 16 | The enclave's benefits on `/mcp` | UI-94 | 51.23 | built on a branch as gated sections, which row 21 turns into "(beta)" sections; draft lines |
| 17 | The home band's count of MCP enclaves ever created | UI-95 | 51.27 | not started |
| 18 | The catalog's answer wire, -32011 | D-AG-37 | 51.4 | built on a branch (sidecar `feat/agents-catalog-1218`, d76f5e56e; server b33820477) |
| 19 | The `mcp:enclave` scope | D-AG-38 | 51.4 | built on a branch (server `mcp-enclave-c-1218`, b3d6f5ed1) |
| 20 | `fetch`'s 402: the proxy cap in plain words until the Team SKU ships, then the Team month; data packs when out of data; no x402 for listing-safe clients | CO-175 | 51.8 | in progress in track A (server `feat/agents-accounts-1218`); its listing-safe half built (6c8c22885) |
| 21 | Sections not yet live shown labeled "(beta)" on `/mcp`, `/cli` and the agent versions, the label off at launch | UI-96 | 51.15, 51.23 | not started: track D's branch hides them by gate (`check-agent-gates.mjs`) |
| 22 | `/mcp` stays the page; at launch `/agents` redirects permanently, its recipes moved into `/mcp` or its docs first | UI-97 | 51.15 | not started (at launch); until then built on a branch as noindex `/mcp` with `/agents`' one line |
| 23 | Launch on what's built, agent-only networks on Cathedral as offered; no new v1 scope | CO-178 | 51.29 | decided (2026-12-19); nothing to build |
| 24 | The claim's gate: a reproducible `ur-enclave` and a public measurement log before any claim that the enclave's privacy can be verified | CO-176, CO-178 | 51.29 | the copy rule applies now; the build and the log after launch |
| 25 | Evidence per room asked of Cathedral and Hippius | CO-177 | 51.29 | not started: the messages wait for the owner's approval of their exact text |
| 26 | The parts that waited for the second pass, built against the `sidecar` branches | CO-179 | 51.29 | built on branches, in part (2026-12-19): tracks E, H and P; 51.29 gives each part |
| 27 | `/mcp`'s subline without "and out of reach of our servers" until the gate opens | UI-98 | 51.23, 51.29 | applied on mmm `feat/agent-beta-pages-1218` (2026-12-19) |

**The four tracks' branches** (worktrees under `~/urnetwork-wt/mcp-{a,b,c,d}-1218/`). Nothing merges without the owner's OK. Since 2026-12-19 their parts that waited for the second pass are carried onto branches cut from the `sidecar` branches, and the parts this file puts on server main ahead of M4 stay on main-based branches (CO-179; 51.29).
- **A, accounts and payments:** server, sidecar and connect `feat/agents-accounts-1218`.
- **B, the catalog and the local `ur`:** sidecar and server `feat/agents-catalog-1218`, urnetwork/mcp and localizations `feat/connected-harness-1218`.
- **C, the MCP enclave:** server and sidecar `mcp-enclave-c-1218`.
- **D, the pages and packages:** mmm `feat/agent-beta-pages-1218`, sdk `feat/agent-egress-1218`, factury `feat/agent-egress-release-1218`, sidecar `feat/ur-docker-image-1218`.

AGENTS-HANDOFF.md's build table gives the same status for every part of this file.

### 51.29 Launch on what's built, the claim's gate, and building on the `sidecar` branches

Added 2026-12-19 (CO-176 to CO-179).

**Launch on what's built** (CO-178; D-AG-42). v1 launches the MCP enclave as this file designs it, with no new scope: a Team's MCP enclave on its own cloud under R-ENC-10, and an agent-only network's on Cathedral as offered, its disclosure acknowledged and its card saying "Cathedral: URnetwork and Cathedral can run commands inside" (51.7; D-AG-8; CO-161). No milestone moves.

**The claim's gate** (CO-176, CO-178; D-AG-43). No public copy, page, listing or tool text says that an MCP enclave's privacy can be verified, or that its evidence shows what runs inside, until both of these hold:
1. `ur-enclave` builds reproducibly, as DESIGN-COMPUTE §11.5 describes it, and a rebuild outside the release's own pipeline matches each release's published measurement; and
2. each release's measurement is in a public append-only log, Rekor, before any enclave runs it, and the evidence checks in `ur mcp --enclave` and the apps refuse a measurement the log doesn't hold.

Both are built after launch. The gate narrows owner decision 77 ("Signed releases only; no reproducible-build gate for the end-to-end claim") for this one claim. Every other release stays as R-REPO-7 has it: reproducible builds a goal, not a gate. CO-176 had moved the log into v1; CO-178 keeps the gate on the claim and builds the log after launch.

**Until the gate opens,** copy describes the enclave by what it is:
- **Where it runs:** the Team's own cloud and its TEE; or Cathedral, where URnetwork and Cathedral can run commands inside and the room has no attestation of its own.
- **What the check does:** `ur mcp --enclave` and the apps check the enclave's evidence against the measurement URnetwork publishes and bind its certificate's key (51.9). The copy says that, and names as a limit that the image isn't yet rebuilt outside the pipeline and its measurements aren't yet in a public log.
- **What ECH split mode hides** on the path and at the front (51.10). That doesn't wait on the gate.
- **Never** "verifiable", "provable" or "anyone can check" of the enclave's privacy. Never the Cure53 audit for the enclave: its scope (November 2026) was the connect protocol, the data plane, session encryption and peer identity.

51.15's split-mode privacy page, 51.23's definition and `/mcp`'s sections follow this. `/mcp`'s subline drops its clause "and out of reach of our servers" until the gate opens (UI-98; D-AG-45). The definition's criteria stay, and the page says which of them a venue meets. AGENT-22 and AGENT-37 gain the check (change item 75).

**Agent-only networks** (CO-177; D-AG-44). Their MCP enclaves stay on Cathedral as offered, and they are sold as egress plus wallet sign-up: what their enclave keeps private there is by policy, and agent-only copy says so and leans on nothing more. URnetwork asks Cathedral and Hippius for evidence per room, EPC-1 and EPC-2 (DESIGN-COMPUTE §11.3). Each message is sent only once the owner approves its exact text. A provider that delivers passes its gate (G-PROV-cathedral or G-PROV-hippius) before the claim for agent-only networks changes, and the claim's gate above still applies.

**Built against the `sidecar` branches** (CO-179). The parts of this file that waited for the second pass's merge to main are built now on branches cut from each repository's `sidecar` branch. In the sidecar repository, whose `sidecar` branch is merged into main, they are cut from main. The parts this file puts on server main ahead of M4 (51.21: never UR Pro for agents, listing-safe mode, the 402 before sign-in, server time for deadlines) stay on main-based branches. On 2026-12-19 three tracks carry the four agent tracks' work across and build the rest. AGENTS-HANDOFF.md's build table gives each part's status:
- **E, the MCP enclave** (`mcp-sc/enclave-1219`, sidecar and server):
  - the image profile and the orchestrator's wiring, with Cathedral as offered (AGENTS-HANDOFF item 11);
  - birth in the enclave (12);
  - `ur mcp --enclave`'s checks (15);
  - the on-demand start's record, issuer, api side and bridge (20);
  - the `mcp` label refused to members (10);
  - the count of enclaves ever created, with its metric and panel (28).
- **H, the Harness and the catalog** (`mcp-sc/harness-1219`, sidecar):
  - track B carried forward, with the catalog's second-pass rows;
  - the run tools and the subagent (19);
  - the hand-off into the enclave's Harness (16);
  - the Team share of harness models (7);
  - agent ratings (24);
  - `ur`'s and the enclave daemon's part of server time (29).
- **P, Team billing and the ledger** (`mcp-sc/billing-1219`, server and sidecar):
  - the Team plan's Stripe and store products and the in-place conversion, on server's `sidecar` branch (1);
  - x402 credit lots in the compute ledger (8);
  - the `usage` tool (9);
  - on track A's main-based branch, `fetch`'s 402 (21) and the 402 before sign-in (23).

Nothing merges into a `sidecar` branch or main without the owner's OK.

**Where the three tracks stand** (2026-12-19, evening; AGENTS-HANDOFF.md item numbers):
- **E:**
  - Built: the `mcp` label refused to members (10), in dnsservice, `dns_screen.go` and socketsservice's `tls/443/mcp`.
  - Built: the count of MCP enclaves ever created (28). It is stepped in the claim's transaction, served as the stats gauge `urnetwork_stats_mcp_enclaves_created` and the feed field `mcp_enclaves_created`, with two panels. ur.io's generator and band are not started.
  - In part (11): `McpEnclaveBroker` on the real `EnclaveOrchestrator`, enforcing Cathedral only, `team_required`, the disclosure first and one per network; idle stop and wake with K-141's wait; the TLS key made inside and `/.well-known/ur-attestation`.
  - In part (12): birth's bootstrap from ids kept on the row, and recovery by the real recovery code.
  - In part (15): the bridge sends the bootstrap only the payment, and checks a Cathedral room against its provisioning record, saying it has no attestation of its own.
  - In part (20): the zone's HTTPS, A and AAAA records behind G-ECH-enclave.
  - Migration: sidecar's pending group MG-C3 gains the `compute_mcp_enclave` table, which deploys nothing until the group is promoted.
- **H:**
  - Built: track B carried forward with the catalog's second-pass rows.
  - Built on this device (19): the run tools and the subagent, tainted from the start, charged to the session agent, never on a model the asking session offers, nested to `Harness.SubagentDepthMax`.
  - On interfaces (16): the hand-off into the enclave's Harness.
  - In part (7): the Team share's rule and `harness_models`; the grants on an offer wait.
  - In part (24): ratings and the one `fix_check`; field 80's members and FB wait.
  - In part (29): `ur status` and MCP's `clock_skew`.
  - Strings: four English-only keys await the owner's approval.
- **P:**
  - Built on server's `sidecar` branch (1): the x402 Team month and seat as prepaid grants, and the in-place conversion. Store Team products don't exist in the second pass to sell through.
  - Built (8): x402 credit lots in the compute ledger, once per settlement id, in $5 steps.
  - In part (9): the `usage` handler, built and not yet registered.
  - Built on track A's main-based branch (21, 23), plus a 409 for a retried settlement with no account.
  - No migrations.

**What the second pass's code changes in this design.** Found by the three tracks; each is settled at the fold, or by the owner where it changes a price or a product:
1. §51.6, make-before-break: an incarnation starts only after the last one stops (`computeservice/enclave_limits.go:21`), so a successor is a separate enclave.
2. §51.6, birth by the agent's call: the orchestrator needs an approval-derived authorization (`enclave_orchestrator.go:175`), and the bootstrap's sidecar id is the device that made B. Track E derives both for a birth; the text should say how.
3. §51.7, the TLS key bound in the evidence: `EnclavePublicKeys` (`protocol/enclave.proto:111`) has no TLS key, so binding it is a proto change.
4. §51.7, the image profile: the bootstrap's roles are agents and indexer only (`enclave.proto:30`), and `compute_enclave`'s role column allows 1 and 2.
5. §51.9 and AGENT-14, Cathedral's pins: the policy has none, and Cathedral is admitted on its disclosure and badge (`enclave_provider.go:66`). The bridge checks the provisioning record instead.
6. §51.9, the enclave tools: the compute ENC routes have no handlers (`routes_design.go:71`), so the hosted tools reach the broker in process only.
7. §51.10: `nginx/ech.go` and `echctl` exist on server main only, so ECH split and the bootstrap's front stay on main-based branches until server's `sidecar` branch takes main.
8. §51.15: evidence travels by the overlay's EVIDENCE call, so `/.well-known/ur-attestation` is new.
9. §51.22 and item 20: a network's zone is written on first need by `server/model/dns_zone_model.go`, not by `warpctl dns` at creation.
10. Item 10: the `tls/` refusal lives in socketsservice and `dns_screen.go`, not tlsedgeservice.
11. §51.27: an all-time count can't be a per-process counter, and metric names follow `urnetwork_<svc>_*`, so the feed reads the stats gauge.
12. §51.11 and §15.2: the second pass never landed the run tools, offers, run threads or `AttachedRun`, and entry 29 is still a draft. Track H built the run tools.
13. §15.2's `harness_models`: `mcp/catalog_compute_test.go:103` forbade "models" in a tool name. Track H exempted it.
14. §7.10's remote Harness: there's no attach dialer, and `harness_launch.go:322` refuses enclave launches, so the remote legs answer `not_available_yet`.
15. Kind 24 has no `harness_run` builder (`agents_effect.go:129`), and QD-1675's generic device action isn't built.
16. The Harness's turn meter reads its own agent's budget (`harness_turn_meter_budget.go:17`), while the budget gate charges the session agent.
17. §51.24: field 80 (`record.proto:305`) has no rating member, FB isn't built, and `ur doctor` (§38.16) doesn't exist.
18. §51.27 for sidecar: sidecar builds against connect's `sidecar` branch, which lacks the clock offset. That branch takes connect main first.
19. §51.8, "as today": the stores sell no Team. Only Stripe does, monthly only; a further seat is a licensed quantity bought up front (DESIGN §20.9's "Seats as built"). DESIGN §20.9's yearly Team and store products are unbuilt, so this is the owner's call.
20. AGENTS-HANDOFF item 1, "stripe.yml unchanged": it needs `team_prices`.
21. §51.8's lapse: Team grants run 24 hours of grace (`subscription_grant_model.go:103`). The prepaid x402 grant has none, as §51.8 says.
22. §51.8's conversion: team-create refuses keys, OAuth and MCP credentials (`network_team_model.go:347`), so the x402 month converts through a server-side path.
23. The compute ledger lives in sidecar's `model/compute_lot.go` and `controller/compute_lot.go`, not computeservice.
24. §51.12, "lots and charges gain the key id": neither table has one. Charges carry `agent_id` and `member_id`; a lot reaches its key through `x402_purchase.api_key_id`.
25. §51.8's `paused`: there is no chains-stop reader (`direct_usd_balance.go:11`).
26. D-TIER-39's credit expiry is unbuilt.
27. AGENT-5 step 1 expects two $5 steps for a $7 need against a $2 balance. §51.8 and the code offer one, covering the $5 shortfall. The test is corrected at the fold.

### 51.30 A person's own computer serves

In the core, `ur`, the Windows and Linux apps and every app's pages, and in no release (2026-12-28). Those two apps run the daemon that serves in their own process. The Mac's app has no such daemon until DESIGN.md owner decision 1227 is built there, and says until then that `ur` on the same computer serves.

**The one rule** (DESIGN.md owner decision 1597; `AssistantServeFacts`). A computer may serve when it is a device of a person's that may write, in a network with a name. A person's cloud computer may too, once they approved its address (below; owner decision 1613). A phone, a tablet, a browser page, another enclave, a device that only reads and one paired by code can't. Every screen, the command and the daemon say why by the same words of the core.

**On and off.** Off until the person turns it on, at that computer, by a confirmed act: Settings › Agents › Assistants in the desktop app, or `ur assistants on`; a cloud computer by the yes to a request (below). No agent and no tool can. Off ends every assistant and every sign-in of that computer at once, and so does its removal from the network. If the computer can't save "off", it says so and stays off until a restart.

**The address.** `assistant-<h>.<net>.<root>`, `<h>` being 80 bits of a hash over the network and the device, so that it isn't found by trying and a device can take no other's. A device in a Team's scope has it under that scope. It is a system publish on `tls/443` without a grant or a port of the person's; the sockets service gives it to the device it names, in a verified network that isn't suspended, and asks again at each sweep. Certificate and key are the computer's own (DESIGN §13.8). Members can't publish or record a label that starts with `assistant-`.

**Two computers** have two addresses, and nothing of the one counts on the other. The page lists the person's others from a row that each writes into the person's own secret repo.

**Asleep, off or offline** the address answers nobody. Nothing stands in for it, since that could read. The assistant shows its own connection error; what an assistant is told at its start says what that means.

**Letting one in.** The person opens it for 15 minutes ("Connect an assistant"), gives the assistant the address, and the assistant registers (RFC 7591; nothing is kept), and opens this computer's page in the browser. There the person chooses the parts it reads (files and repositories; mail and calendar; sessions and agents; devices and network; the first alone is ticked), whether it also changes things, and 1, 7, 30 or 90 days, 30 by default. The page then shows a code of six digits, and a request with the same code comes under Approvals on their devices. Only an approval there makes the sign-in; the page has no yes. The request has the assistant's name, marked as its own claim, and the site to which the sign-in returns, which is checked. "Always", a lasting unlock, a rule and the automatic approvals never answer it.

**The sign-in.** OAuth 2.1, PKCE S256 alone. An access token lasts an hour. A refresh token is used once; one that comes a second time later than 2 minutes after ends the assistant's access. The computer keeps hashes alone. A return address is https on a public name, this computer itself, or an installed app's scheme.

**Each call** asks again: is it on, may this computer still serve, is the time over, did anyone take the yes back. Where that can't be told, nothing is given.

**What no assistant outside gets,** whatever was allowed: opening a port or publishing a site (`bridge_expose`, `bridge_forward`, `socket_listen`, `tls_publish`); money (`buy`, `harness_run`, `harness_run_steer`, `web_search`); the person's sign-ins elsewhere (`connections_list`, `service_call`); what belongs to a session on the computer (`ur`, `enclave_*`, `run_restore`, `threads_list`, `thread_file` and the rest of `harness_*`); the person's own acts (`approval_answer`, `disclosure_ack`); the vault, and the mailboxes, the record and the agents' own repos otherwise than through their tools; subscriptions. A tool without a line in `outside_rights.go` is refused, and a test holds the catalog to that table.

**Acts and taint.** Its run is tainted before its first call. What it changes needs the choice "also changes things"; what leaves the network, or reaches other people, also needs the person's approval each time.

**Rules for models hold.** An assistant outside is no model in a TEE or on the device. Where a Team allows only those, or a person has "Not private" off, no read is given, and the answer says which rule it is. So a Team forbids outside assistants by its rule for models.

**Floods.** At most 3 requests wait at once, and after 3 refusals none is taken until the person opens it again; 120 requests a minute without a sign-in, 600 a minute and 8 at once for one assistant, 16 assistants on one computer, 4 MiB a call.

**Seen and removed.** Each is a lasting approval of kind `assistant`, listed first in Lasting approvals and on the page Assistants of all nine apps, with its parts, its computer and its end. Removing one ends its calls that run.

**A cloud computer** (DESIGN.md owner decision 1613). An agents' enclave of the person's serves by the same rules, on every plan and at no extra price: the same gate, the same tools and limits, and an approval for each assistant. It has no screen, so its switch isn't on itself. Any device of the person's, a phone and a browser too, asks it over the link that manages its sessions (`assistants.status`, `turn_on`, `turn_off`, `connect`; answered by a cloud computer alone, so no computer of the person's own is turned on from afar). It then files a request for its own address, a publish and a listen on `tls/443/assistant-<h>` and nothing else, and **the yes to it is the switch**: a grant without an end in the network's signed log. A rule that every network has beside its document's takes that request: the asker must be a standing agents' enclave and the address its own; its sponsor decides, with a key or presence. The address lets nobody in by itself, so a person alone in their network, an Owner or Admin, and a member with a scope of their own answer it alone. Any other member of a Team needs an admin's yes too, since an address right under the Team's name brings the computer the certificate for all of the Team's names, which only an admin gives, on a computer of the member's own too. No document can name, take away or widen the rule, and the address counts for nothing of the plan's. The sockets service asks the log for that grant, and the computer gets the network's certificate only while it stands.

Off is the same from the other side: the address goes, every assistant of that computer is out at once, and the computer revokes its grant. Where the computer doesn't answer, the person removes the approval under Lasting approvals, or stops the computer. A request that waits is taken back, and a late yes to it turns nothing on. A cloud computer without internet access can't be turned on; one that loses it waits, and loses nobody. The next start of a cloud computer is another computer to the network, so it starts turned off. An assistant's call counts as use, so the computer isn't stopped as idle in the middle of its work; no call starts a computer.

**Who else could read there.** A room on Cathedral takes commands from URnetwork's account key and Cathedral's staff. The question before the switch says so there, and the request says it always, since the approving device can't know who runs the computer.

**Not in this part.** An agent-only network's MCP enclave (51.6), whose tools and broker are there, and which no block starts: `enclave_create` says so. ECH for the computer's own address.

## Changes to the current text

Each item quotes the current words, as entries 1 to 30 leave them where they change the same text.

### DESIGN-COMPUTE.md: the owner statements, §7, §9 and §11

1. **The owner statements.** After the last row, CO-145 once entry 30 folds in, add CO-146 to CO-161 with their words as above, each applying to §51 and, for CO-150, §9 and §11; for CO-151, §11 and DESIGN §13; for CO-153 and CO-160, §7.12 and §15.2; for CO-156, §19; for CO-161, §11.

2. **§7.12, its first sentence.** Replace "A session of an external harness that runs sidecar's MCP server, an **attached session**, offers the models it can run to the person's own devices, and only theirs, and runs the tasks they send it (CO-52)." with "A session of an external harness that runs sidecar's MCP server, an **attached session**, called a **connected harness** in everything a person reads (CO-153), offers the models it can run to the person's own devices and, by the person's own grant, to their Team's members' agents, never across Teams (§51.11; Q-AG-6), and runs the tasks they send it (CO-52)."

3. **§7.12, "Three kinds of harness".** After "and its attached sessions' models in every model list." add: "Sidecar's own Harness also runs as a subagent of a connected harness, through its local `ur mcp`, by `harness_run` with `harness: "ur"`, and an MCP enclave's Harness (§51.7) takes a task from any MCP client with `on: "enclave"`, each on the model named (§51.11; CO-155, CO-160)."

4. **§9.9, the grace row.** Replace "new remote inference and searches refused (402 COMPUTE_BALANCE);" with "new remote inference and searches refused (402 COMPUTE_BALANCE), through MCP with an x402 offer for the top-up (§51.8);".

5. **§9.10, the Agent row.** Replace "| Agent, tagged sidecar, enclave | never |" with "| Agent, tagged sidecar, enclave | never, but an agent's x402 top-up of its own network (§48.8), and in an agent-only network its account's Team month and credit by x402 (§51.8) |".

6. **§9.16, Q-BAL-6.** After the sentence entry 23 adds, "Since CO-120, crypto pays for compute credits, through Pro's invoice rail, and x402 tops up an agent's own network (§48.8; Appendix H).", add: " Since CO-150, x402 also buys a Team month and prepaid credit for an agent-only network, and a short balance answers 402 inline with the top-up (§51.8; Q-AG-8, Q-AG-14)."

7. **§11.2, R-ENC-6.** At the end of its requirement, after "a member's device has verified its TEE and its sponsor's signed statement that it did (CO-41)", add: "; an agent-only network's first MCP enclave, which no device can verify, is trusted on its published attestation, or on Cathedral as offered on Cathedral's disclosed host pins, until a person attaches (§51.6, §51.7; Q-AG-5, CO-161)". Its source becomes "R-CCTX-17; Q-AG-5, CO-161".

8. **§11.2, R-ENC-11.** After "for the initial version;" add "an agent-only network's MCP enclave holds its account's authority until a person attaches (§51.6);". Its source becomes "CO-42, CO-43; Q-AG-5".

9. **§11.2, new rows** after R-ENC-12:
   - "| R-ENC-13 | A network's MCP enclave serves the whole MCP catalog at `mcp.<net>.<root>`, runs `ur` commands and a remote Harness, and runs only on a network with a Team plan, paid by any rail x402 included | CO-149, CO-150 |"
   - "| R-ENC-14 | Every enclave endpoint is reached by ECH split mode, `mcp.bringyour.com` its public name, TLS ending inside the enclave | CO-151 |"

10. **§11.4, "Its keys".** Replace "identity key, ClientKey, X-Wing ReaderKey and SSH host key, generated inside the VM at boot and bound in its evidence (11.7)" with "identity key, ClientKey, X-Wing ReaderKey, SSH host key and the TLS key of each endpoint it serves (§51.7), generated inside the VM at boot and bound in its evidence (11.7)".

11. **§11.4, "One of the sponsor's devices".** After "**One of the sponsor's devices** (CO-42, CO-43; Q-ENC-14)." add: "An agent-only network's first MCP enclave is the one exception: it is the network's first device and holds its account's authority until a person attaches (§51.6)."

12. **§11.7, "Unattended restarts".** After "**Unattended restarts** are off by default: a lost incarnation waits for a person's device." add: "A keeper also starts an MCP enclave that its idle stop stopped, at its next session (§51.7); an agent-only network, which has no keeper, follows §51.6."

13. **§11.15, decisions.** After the last D-ENC item add: "**D-ENC-23 (decided by the owner).** An MCP enclave is an agents' enclave that also serves `ur mcp` at `mcp.<net>.<root>`; an agent-only network is born in its first one (§51.6, §51.7). *Why:* CO-149; Q-AG-5." (D-ENC-22 is the last today.)

### §15 and §19

14. **§15.2, `harness_models`.** Replace "the person's attached sessions' models (§7.12), each with its efforts, harness, device, label and state, only in a session on one of the person's own untagged devices" with "the person's attached sessions' models (§7.12), and those a Team member granted the session's agent (§51.11), each with its efforts, harness, device, label, state and, for a grant, the login's kind, only in a session on one of the person's own untagged devices or in their MCP enclave".

15. **§15.2, `harness_run`, `harness_run_steer`.** After "and for a busy session `when_busy`, `dir` and `read_only` (§34.11);" add "`on: "enclave"` hands the task to the MCP enclave's Harness, to run on the private model named (§51.11);".

16. **§15.2, new rows** after `threads_list`, `thread_file`:
   - "| `ur` | the tier of the tool its command maps to; a command no tool maps to is refused | one `ur` command in the MCP enclave, its output untrusted; never a shell; served only at the enclave's own address (§51.7) |"
   - "| `usage` | R | per agent key per day: bytes, enclave hours, model calls, searches and purchases with x402 settlement ids; counts only (§51.12) |"
   - "| `proxy_create`, `proxy_release`, `buy` | `proxy_create` and `buy` O, within the key's caps; `proxy_release` W | the hosted MCP's control-plane tools on server main (§51.4): an HTTPS or SOCKS5 proxy at a location; an x402 SKU |"
   - "| `disclosure_ack`, `approval_answer` | O; only in an agent-only network | the agent's own acknowledgment of a disclosure, after its whole text, and its answer to its runs' approvals (§51.6; Q-AG-20, CO-162) |"

17. **§15.2, the disclosures paragraph.** Replace "MCP never prompts, and no MCP tool acknowledges (§2.8)." with "MCP never prompts, and no MCP tool acknowledges (§2.8), but `disclosure_ack` in an agent-only network, whose agent is its account (§51.6)."

18. **§19.1, the M12a row.** At the end of its scope cell add: "; §51.8's x402 compute credit and the inline 402, and §51.12's usage per key". At the end of its exit cell add: "; an agent's x402 client pays a 402 for credit and its retry runs, the lot written once".

19. **§19.1, the M14 row.** At the end of its scope cell, which begins "§11: the image and its measurement pipeline, the enclave adapters", add: "; §51's MCP enclave: `ur mcp` over HTTP at `mcp.<net>.<root>`, the `ur` tool, born-in-enclave networks and their restarts, the hand-off to its Harness, the handoff and the plain front, ECH split mode on every enclave endpoint, `ur mcp --enclave`". At the end of its exit cell, which begins "the reference provider's enclaves, on Google's TDX and the self-hosted SEV-SNP host alike, pass §18's suite", add: "; a self-signed-up agent with no other device, paying only by x402, starts its MCP enclave, stores and reads a file, sends and receives mail on a burner, publishes a TLS name and opens a granted port, runs a task on a granted model server through the enclave's Harness and shows each step in its audit, no content key leaving the enclave and the front seeing only the network's name".

20. **§19.2, gates outside the build.** Add two rows: "G-ECH-enclave: the enclave key set made and checked, and each enclave endpoint's HTTPS record published (connect/ECH.md §8's steps for the set; §51.10); until then enclave endpoints use SNI passthrough" and "G-MCP-front: counsel's review of the plain front's disclosure, with the no-logs switch (§51.9); until then `mcp.bringyour.com` offers clients without ECH the handoff only".

21. **§19.1, its opening.** After "The rows run in 19.3's build order:" add, before the table: "The agent track (§51) is v1 scope (CO-156); §51.21 places its parts in these rows."

22. **§19.5, Later.** Delete "x402 or other rails funding compute; ".

### Appendices

23. **Appendix A.** Add D-AG-1 to D-AG-24 from §51.18, and D-ENC-23 from item 13.

24. **Appendix B.** Add Q-AG-1 to Q-AG-22 from §51.19. In Q-BAL-6's row, after entry 23's "Since CO-120, crypto pays for credits, and x402 tops up an agent's own network (§48.8). | owner, confirmed (CO-42); reversed by CO-120 |", replace the decider cell with "owner, confirmed (CO-42); reversed by CO-120; widened by CO-150 (§51.8) |".

25. **Appendix C.** Add: "**agent-only network**: a network with no person, its account an agent's, made by an agent's own sign-up (§51.5, §51.6)"; "**connected harness**: in user-facing text, an attached session (§7.12, §51.13)"; "**MCP enclave**: a network's agents' enclave that serves the MCP catalog at `mcp.<net>.<root>` (§51.7)"; "**ECH split mode**: ECH in which the server that opens the outer ClientHello forwards the inner one, unread, to the server that ends TLS (§51.10)".

26. **Appendix F.** Add CO-146 to CO-161's rows, each walking the owner's words through §51's parts to its tests (AGENT-1 to AGENT-30), as the other rows do.

27. **Appendix H.** Add the rows of "Changes to the owner's earlier positions" below.

28. **Appendix I.** Add 51.20's risks that the design accepts: the plain front's readable sessions, disclosed; ECH's low adoption among MCP clients; a lost recovery code in an agent-only network.

### Changes to Appendix K

29. **K-141.** Add: "| K-141 | A session's first request to an MCP enclave its idle stop stopped, waiting for its wake | §51.7 | that request | the session's other requests wait with it | a setting, `MCPEnclave.WakeWait`, default 3 minutes | `enclave_starting`, with Retry-After | the enclave | new with the second pass: D-AG-7 |"

### DESIGN.md

30. **The owner directive, "Everything else."** No exception: the plain front isn't built (DESIGN.md owner decision 1596).

31. **§2.8, tls-1.** In its *sees*, after "the whole ClientHello (ALPN list, ECH presence, size)," add "and, for a hello under `mcp.bringyour.com` with ECH, its inner ClientHello, opened in memory with the front's ECH key to read the inner SNI (DESIGN-COMPUTE §51.10)". In its *why*, after "route by SNI without terminating (X1);" add "route an enclave endpoint's ECH connection by its inner SNI without terminating;". tls-3's host is the inner SNI for such a connection.

32. **§2.8, new and changed rows.** Add: the network row's `agent_only` (DESIGN-COMPUTE §51.5); the agent key row, its name, caps, locations, expiry, revoke time and payment cap, beside the API key's; the key id on compute charges and lots, and per-key day rollups, kept 400 days (§51.12); an x402 Team period with its settlement id, as Pro's crypto period; and a row for the plain front: "service: mcp (server main); sees: a fronted session's MCP messages, in memory only, for the session; keeps: service logs as Wording A says, 7 days, IP addresses dropped, ids keyed; why: serve MCP clients that can neither speak ECH nor follow the handoff (DESIGN-COMPUTE §51.9; Q-AG-10)".

33. **§2.19 and §13.17, Later.** In §2.19 replace "[ECH](DESIGN-DEFER.md#tls-ech-split-mode)" with "[ECH](DESIGN-DEFER.md#tls-ech-split-mode) for device endpoints (enclave endpoints have it, DESIGN-COMPUTE §51.10)", and in §13.17 replace "[ECH split mode](DESIGN-DEFER.md#tls-ech-split-mode)" with "[ECH split mode](DESIGN-DEFER.md#tls-ech-split-mode) for device endpoints".

34. **§12.7, zone content.** Replace "| Refused | NS, DS, DNAME, PTR, CAA, HTTPS/SVCB (no ECH or h3, §13) | |" with "| Refused | NS, DS, DNAME, PTR, CAA, HTTPS/SVCB (a member publishes no ECH or h3; the system publishes each enclave endpoint's HTTPS record, §13.4, DESIGN-COMPUTE §51.10) | |". In "**Refused owners** (network and alias zones): `b`, `mx`, `mail`, `mta-sts`," add `mcp` after `mta-sts`, "only the network's MCP enclave serving it (DESIGN-COMPUTE §51.9; Q-AG-18, CO-162)".

35. **§13.2, R-TLS-5.** Replace "no agent control panels" with "no agent control panels, but a network's MCP enclave at `mcp.<net>.<root>` (DESIGN-COMPUTE §51.9; Q-AG-18, CO-162)". Add: "| R-TLS-11 | Every enclave endpoint is reached by ECH split mode, `mcp.bringyour.com` its public name; the ingress opens only the inner ClientHello and never ends the session | CO-151; DESIGN-COMPUTE §51.10 |".

36. **§13.4.** At the start of the section add: "**ECH split mode for enclave endpoints** (R-TLS-11; DESIGN-COMPUTE §51.10). Before the SNI split, a hello whose outer SNI is `mcp.bringyour.com` and whose ECH extension is of the outer type is opened with the front's enclave key set; the inner hello goes, as the connection's first record, with every later byte unread, to the split's route for its inner SNI. A hello the front can't open is one for `mcp.bringyour.com` itself; an inner name that is no enclave endpoint is closed with an alert."

37. **§13.5, step 1.** After "extracts SNI, ALPN and ECH presence" add "(for a connection §13.4's ECH step forwarded, the inner hello's)".

38. **§13.7, Control panels.** Replace "Refused and recorded for the daemon's API or MCP port and for targets that answer like agent UIs (§16's list)" with "Refused and recorded for the daemon's API or MCP port and for targets that answer like agent UIs (§16's list), but a network's MCP enclave's own `tls/mcp` (DESIGN-COMPUTE §51.9; Q-AG-18, CO-162)".

39. **§13.12, D-TLS-10, and its register row.** Replace "with no h3 or published ECH configs; tlsedge routes on SNI and ignores GREASE ECH." with "with no h3; ECH configs published only for enclave endpoints, public name `mcp.bringyour.com`, split at the ingress (§13.4; DESIGN-COMPUTE §51.10); tlsedge routes on SNI, the inner one for a split connection, and ignores GREASE ECH." In its *Why*, replace "and ECH routing needs split mode, which Go's server lacks" with "and ECH routing needs split mode, whose backend half Go's server has and whose client-facing half the ingress builds (§13.4)". In the register row, replace "no HTTP/3 or published ECH configs; tlsedge routes on SNI." with "no HTTP/3; ECH configs only for enclave endpoints, split at the ingress; tlsedge routes on SNI."

40. **§20.9, Team billing.** After the paragraph that starts "**Seats on GitHub's model**", add: "**By x402** (DESIGN-COMPUTE §51.8; CO-150). A Team month and a further seat's month at the same prices, prepaid, with no subscription: no post-paid credit line, no usage billing, renewed by the next purchase. An agent-only network buys its Team this way."

41. **§23.4, v1.** Replace "**v1** is M6, M10 and M7-M9's Team items" with "**v1** is M6, M10, M7-M9's Team items and the agent track (DESIGN-COMPUTE §51; CO-156), its Team billing at M4".

42. **§23.4, M4.** At the end of its scope cell add: "; Team billing ahead of the rest of M6: the Team plan, its Stripe, store and x402 SKUs and the network marked Team (DESIGN-COMPUTE §51.8; CO-150, CO-156); agent sign-up and agent keys (§51.5)". After its exit's "a Claude Code cloud agent reaches a granted port;" add "a Team billed by card, a store or x402; an agent with no person signs itself up, mints its key and reaches a granted port;".

43. **§23.4, M6.** In its exit cell delete "Team billed; " (moved to M4, item 42).

### HANDOFF.md

44. **§6, v1.** Replace "- **v1** is M6, M10, and the Team items of M7-M9." with "- **v1** is M6, M10, the Team items of M7-M9 and the agent track (DESIGN-MCP.md; CO-156), with Team billing at M4."

45. **§6, the M4 row.** In Builds add "<li>Team billing, ahead of the rest of M6</li><li>Agent sign-up and agent keys</li>"; in Exit shows add "<li>A Team billed by card, a store or x402</li>".

46. **§6, the M6 row.** In Exit shows delete "<li>Team billed</li>".

47. **§11.** The bullet for DESIGN-MCP.md and [AGENTS-HANDOFF.md](AGENTS-HANDOFF.md) are added with this document, as the bullets for DESIGN-SECOND-PASS.md's entries 10 to 25 were.

### DESIGN-DEFER.md

48. **"ECH in split mode".** Replace "- **Deferred.** Encrypted ClientHello at the edge, in split mode, so the name a visitor asks for is hidden on the path (§2.19, §13.17; D-TLS-10)." with "- **Deferred, for device endpoints.** Encrypted ClientHello at the edge, in split mode, so the name a visitor asks for is hidden on the path (§2.19, §13.17; D-TLS-10). Enclave endpoints have it (DESIGN-COMPUTE §51.10; CO-151), and the same front would serve device endpoints." Replace "- **Dark in code.** Nothing is built." with "- **Dark in code.** Nothing for device endpoints; the enclave set is built with DESIGN-COMPUTE §51.10."

### Added with CO-160 (sidecar's Harness as a subagent)

49. **DESIGN-COMPUTE.md §15.2, `harness_run`, `harness_run_steer`.** In the tier cell, after "its taint missing what its harness reads by itself" add "; with `harness: "ur"` on the session's own device, W, the subagent's run starting tainted (§51.11)". In the note cell, replace "a run on an attached session's model, the model as said and `on` a device or project (§6.4)" with "a run on an attached session's model, the model as said and `on` a device or project (§6.4); or, with `harness: "ur"`, a task for sidecar's own Harness as the session's subagent, on this device's Harness, another device's (`on: <device>`) or the MCP enclave's (`on: "enclave"`), on any model the network can use, never one the asking session offers, nested to `Harness.SubagentDepthMax` (§51.11; CO-160)".

50. **DESIGN-COMPUTE.md §15.2, after the table.** Replace "The run tools send a whole task to an attached session, never a model call (§7.12)." with "The run tools send a whole task to an attached session, or to sidecar's own Harness as a subagent (§51.11), never a model call (§7.12)."

51. **DESIGN-COMPUTE.md §19.1, the M11 row.** At the end of its scope cell add "; §51.11's subagent: sidecar's Harness through the local `ur mcp`, on this device"; at the end of its exit cell add "; Claude Code hands a task to sidecar's Harness through `ur mcp`, steers it, sees a prompt wait for the person, and gets its result". In the M14 row's scope, item 19's addition gains "; the subagent on another device's Harness and the enclave's".

### Added with CO-163 to CO-175 and UI-89 to UI-97 (the targets since the merge)

52. **DESIGN-COMPUTE.md, the owner statements.** Item 1's list runs to CO-161; add CO-162 to CO-175 with their words as above. Each applies to §51, and also: CO-163 to §11 and DESIGN §13; CO-164 to §28; CO-165 and CO-175 to §9 and §48.8; CO-167 and CO-168 to §9; CO-174 to §45 and the SDK.

53. **§28.4, `support_send`.** Replace "`support_send(text, entry?, kind?, logs?, files?)`" with "`support_send(text, entry?, kind?, rating?, worked?, logs?, files?)`". After "`kind` FB section 4's hint (bug, feature, question, praise, security, other);" add: "`kind: review` with `rating`, an integer from 1 to 5, is the agent's private rating, and `kind: fix_check` with `worked`, yes or no, answers an item's one fix check (28.9; §51.24, CO-164);".

54. **§28.4 and §28.9, no public reviews and the fix check.**
   - In §28.4, after the tools' table, add: "Nothing asks an agent for a public review or rating: not the skill, a tool's description, a result's constant text, nor any notice. An agent's rating is a `review` item in the member's conversation, read by URnetwork's team (CO-46, CO-164; §51.24)."
   - In §28.9, after the notices' enumerated values, add: "When support marks an item fixed, its thread gets one `fix_check` event, an enumerated type that taints nothing, asking whether the fix worked; it is sent once per item, answered or not (§51.24)."

55. **FEEDBACK-SYSTEM.md, section 4's hints.** Add `review`, carrying a 1-to-5 `rating`, and `fix_check`, carrying `worked`. Both are kept as any item is, readable by support and triage, and never published (CO-164). Change "Not touched" in "Other files the fold touches" to match.

56. **§48.8 and §9.10, what agents buy.**
   - After entry 23's "No agent buys anything else (§9.10).", add: "No agent buys the Pro month: an agent buys a Team month, data packs and compute credit by x402, and no agent-facing offer names `pro_1month` (§51.8; CO-165)."
   - Item 5's new §9.10 cell gains: "; never the Pro month (CO-165)".

57. **§11.2, R-ENC-14 (item 9).** At the end of its requirement add: "; while a network's MCP enclave isn't running, the front answers `mcp.<net>.<root>` itself with the payment and the start only (§51.22)". Its source becomes "CO-151, CO-163".

58. **Appendix K, K-141 and K-142.**
   - In item 29's K-141, replace "`enclave_starting`, with Retry-After | the enclave |" with "503 `starting`, with Retry-After, answered by the front's bootstrap (§51.22) | the front |".
   - Add: "| K-142 | A first connection to `mcp.<net>.<root>` while the front's bootstrap certificate for that name is being issued | §51.22 | that handshake | other first connections for the name wait on the same issuance | a setting, `McpBootstrap.IssueWait`, default 30 seconds (proposed) | the connection closed with an alert; the client's next try finds the certificate | the front | new with the second pass: D-AG-25 |".

59. **§19.1, the milestones.** At the end of each row's scope cell add:
   - M3: "; the `bringyour/ur` image (§51.13; CO-166)";
   - M4: "; never the Pro month for agents (§51.8), listing-safe mode and a 402 before sign-in (§51.25), and server time for contract deadlines with the clock named as the cause (§51.27)";
   - M13a: "; ur.io's agent mode, the agent versions of /, /products, /cli and /mcp, the footer selector, `/mcp`'s words, and the listings' copy and its check (§51.23, §51.26)";
   - M13b: "; the support skill's private ratings and fix check (§51.24)";
   - M14: "; the on-demand start and its bootstrap (§51.22); the count of MCP enclaves ever created, its metric, panel and feed field (§51.27)".

   And at the end of each row's exit cell add:
   - M4: "; a store client's MCP session shows no x402 term and bills the balance, and a purchase with no sign-in answers 402 and, paid, returns an agent-only network's key once";
   - M14: "; a first request to `mcp.<net>.<root>` with no enclave running is answered 402 by the front, the payment starts the enclave, and the next connection ends inside it under the enclave's own key".

60. **§19.2, gates outside the build.** Add: "G-MCP-bootstrap: counsel's review, with the no-logs switch, of the front ending TLS for a network's `mcp` name before its enclave runs, and a plan for issuing its certificates within the certificate authority's rate limits (§51.22); until then a request there with no enclave running gets no bootstrap, and an agent starts its enclave through `mcp.bringyour.com`".

61. **The appendices.**
   - Appendix A: add D-AG-25 to D-AG-41.
   - Appendix B: add Q-AG-23 to Q-AG-36, with Q-AG-30 to Q-AG-33 open.
   - Appendix C: replace item 25's MCP enclave entry with "**MCP enclave**: a network's agents' enclave that serves the MCP catalog at `mcp.<net>.<root>`: in a TEE whose image's measurement is published, its keys made inside it, reached by ECH with TLS ending inside it, its commands and results unread by URnetwork's plain servers, a revocable device of its network that keeps an audit (§51.7, §51.23); never 'private MCP'". Add "**agent mode**: ur.io's agent version of a page at the page's own URL (§51.23)", "**listing-safe mode**: the hosted MCP as a curated store's client sees it, with no x402 terms (§51.25)" and "**bootstrap**: the front's answer at `mcp.<net>.<root>` while no enclave runs, payment and start only (§51.22)".
   - Appendix F: add CO-162 to CO-175's rows, each walked through §51's parts to its tests (AGENT-31 to AGENT-40).
   - Appendix I: add the risk the design accepts, that a client checking no attestation can't tell the bootstrap's certificate from the enclave's.

62. **DESIGN.md, the owner directive (item 30).** After item 30's exception add: "The front's bootstrap at a network's `mcp` name (DESIGN-COMPUTE §51.22) is no second exception: it ends TLS before the enclave runs, but reads no body, serves no MCP and answers only the payment and the start."

63. **DESIGN.md §2.8.**
   - In item 31's tls-1 *sees*, add: "and, while a network's MCP enclave isn't running, a request at its `mcp` name, ended at the front's bootstrap: its headers in memory for the request, no body (DESIGN-COMPUTE §51.22)".
   - Add rows for the bootstrap's certificates and keys (front memory, by name), the listing-safe allowlist (client ids, in config), a network made by a paid purchase with no sign-in (bound to its wallet, with its settlement id, no address), and the count of MCP enclaves ever created (one number), as §51.16's list says.

64. **DESIGN.md §12.7 (item 34).** After item 34's change to the refused row add: "The system publishes `mcp`'s HTTPS record in every network zone when the network is created (DESIGN-COMPUTE §51.22; CO-163)."

65. **DESIGN.md §13.2, R-TLS-11 (item 35).** Replace "the ingress opens only the inner ClientHello and never ends the session" with "the ingress opens only the inner ClientHello and never ends a split session; while a network's MCP enclave isn't running, the front's bootstrap ends TLS for `mcp.<net>.<root>` under the front's own certificate and answers only the payment and the start (DESIGN-COMPUTE §51.22)". Its source becomes "CO-151, CO-163; DESIGN-COMPUTE §51.10, §51.22".

66. **DESIGN.md §13.4 (item 36).** At the end of item 36's addition add: "While a network's MCP enclave isn't running, the inner hello for its `mcp` name goes to the front's bootstrap instead (DESIGN-COMPUTE §51.22)."

67. **DESIGN.md §13.12, D-TLS-10 (item 39).** In item 39's new decision text, after "split at the ingress (§13.4; DESIGN-COMPUTE §51.10)" add "; the front ends TLS for an enclave endpoint only at the bootstrap, before its enclave runs (DESIGN-COMPUTE §51.22)".

68. **DESIGN.md §20.9 (item 40).** After item 40's last sentence add: "Agents buy a Team month this way, never the Pro month (DESIGN-COMPUTE §51.8; CO-165)."

69. **DESIGN.md §23.4, M4 (item 42).** Item 42's scope addition gains: "; listing-safe mode, a purchase that answers 402 before sign-in, and server time for contract deadlines (DESIGN-COMPUTE §51.25, §51.27; CO-167, CO-168, CO-174)".

70. **HANDOFF.md §6, the M4 row (item 45).** In Builds add "<li>Listing-safe mode and a 402 before sign-in</li><li>Server time for contract deadlines</li>".

71. **HANDOFF.md §11.** The bullet for this file names its IDs as CO-146 to CO-175 and UI-86 to UI-95. That bullet is updated with this change.

Added with CO-176 to CO-179 (2026-12-19):

72. **DESIGN.md, R-REPO-7.** After "reproducible builds a goal, not a gate" add: "; except that a public claim that an MCP enclave's privacy can be verified waits for `ur-enclave`'s reproducible build and a public log of its measurements (DESIGN-COMPUTE §51.29; CO-176, CO-178)". Owner decision 77's row gains "Narrowed for the MCP enclave's privacy claim by DESIGN-COMPUTE §51.29 (CO-176, CO-178)".

73. **DESIGN-COMPUTE.md §11.5, "The image."** After the sentence on its expected measurements add: "A rebuild outside the release pipeline that matches each release's measurement, and that measurement entered in a public append-only log (Rekor) before any enclave runs it, open §51.29's gate on the MCP enclave's public privacy claim. Both come after v1 (CO-176, CO-178)."

74. **DESIGN-DEFER.md.** A new entry under §2's row: "Enclave measurement log", Later, §2.19. It is the public append-only log of `ur-enclave` measurements and the outside rebuild that §51.29's claim gate needs, built after launch (CO-178).

75. **AGENT-22 and AGENT-37.** Each gains a step: while §51.29's gate is closed, the page's text, the listings' copy and every tool description say nothing of the MCP enclave's privacy being verifiable, provable or checkable by anyone, and never cite the Cure53 audit for the enclave. With the gate open, a fixture allows the line.

76. **HANDOFF.md §11.** The bullet for this file names its IDs as CO-146 to CO-179 and UI-86 to UI-97. It replaces item 71's.

## Changes to the owner's earlier positions

1. **DESIGN's owner directive** (2026-11-03): "End to end encryption is a must. The storage, tls edge, mail must only see encrypted bytes and some small header values like sni and spam headers.", and in its summary, "A server component that would see plaintext content is a design error and is never offered as an option." **What changes:** `mcp.bringyour.com`'s plain front reads the MCP sessions of clients that can neither speak ECH nor follow the handoff, in memory, keeping none, disclosed (51.9). It is the only such front; content tools still run only in the enclave. **Changed by the owner:** Q-AG-10, "Plain front, disclosed" (CO-158), chosen over an attested front.

2. **People pay fiat for compute** (CO-10: "people pay us fiat for compute balance, and we pay the providers in gamma"), and **no crypto for the compute balance at launch** (Q-BAL-6, CO-42: "Admins, fiat, $1,500/day"). Entry 23 already reversed both for credits and an agent's own top-up (CO-120; CO-129's Q-TIER-5). **What changes:** x402 also buys an agent-only network's Team month and its prepaid credit, and a short balance answers 402 inline (51.8); providers are still paid in gamma. **Changed by the owner:** CO-150, "we should force mcp enclaves to set up a team plan and then add x402 compute credit"; Q-AG-8 and Q-AG-14 (CO-158).

3. **No agent buys anything but credit** (§48.8, after Q-TIER-5, CO-129: "Yes, within its budget (Recommended)"; "No agent buys anything else (§9.10)"). **What changes:** in an agent-only network the agent is its account and buys its Team month by x402 (51.8). **Changed by the owner:** CO-150, CO-148.

4. **R-ENC-6's verifying device** (R-CCTX-17, CO-41): "No key or credential reaches it before a verifying device of its network … has verified its TEE and that it booted URnetwork's bootstrap untouched". **What changes:** an agent-only network's first MCP enclave, which no device can verify, makes the network's keys itself and is trusted on its published attestation; a person who attaches verifies it, and R-ENC-6 applies from then on (51.6). **Changed by the owner:** Q-AG-5, "yes, for agent-only networks" (CO-158).

5. **An agents' enclave holds none of its sponsor's authority** (CO-43: "The sidecar running in the enclave should have full access like any other sidecar"; R-ENC-11's "with the access their other devices have and none of their authority"). **What changes:** an agent-only network's first MCP enclave holds its account's authority until a person attaches, since no other device could sign (51.6). **As the designer read Q-AG-5** (CO-158), **confirmed by the owner** with Q-AG-19 and Q-AG-20 (CO-162).

6. **Harness models for the person's own devices only** (CO-52's Q-HARN-15, "Only your own devices (Recommended)": "Your Claude, ChatGPT, Grok or Google plan is personal, so only devices that are yours see your harness's models, on any network you belong to. Other members run their own harnesses with their own plans."). **What changes:** a member may grant their harness models, and their model servers, to their Team's members' agents, naming the login's kind; never across Teams, never resold (51.11). **Changed by the owner:** Q-AG-6, "Within a Team too" (CO-158).

7. **Version 1 as it stood** (CO-145, QD-1697: "i think we should just lock in version 1 with what we have, and defer these until a future version"). **What changes:** v1 gains the whole agent track, and Team billing moves ahead of the rest of M6 (51.21). CO-145's twelve held tracks stay held, Gemini CLI's and Copilot CLI's model offers among them (entry 30 item 1). **Changed by the owner:** CO-156, "i want this full new spec done for v1".

8. **The beta's account decides** (mmm/SIDECAR-BETA.md's Q-SB-1, 2026-12-16: "the account decides"). **What changes:** for the agent track, each feature opens by its gate, with no account flag or waitlist; Burner and Bot in the apps keep Q-SB-1 (51.14). **Changed by the owner:** Q-AG-17, "Open by feature gate" (CO-158).

9. **Agents in ur.io's footer** (UI-1: "The agents section will move to the footer"; Q-UI-1). **Unchanged:** the new agents page takes over `/agents` at launch, and Agents stays in the footer's Product column (UI-86 to UI-88).

10. **Cathedral as offered, for agents' enclaves and the mail indexer** (CO-143: "Enclaves are not gated. We have two providers at merge. Just reword to what we have." For Cathedral, "As offered"; DESIGN-SECOND-PASS.md entry 26 item 12's exception to I-2 and D-TRUST-4), and this file's own **born-in-enclave trust** (Q-AG-5, "yes, for agent-only networks": trusted on the enclave's published attestation) and **split mode's promise** (CO-151: TLS ends inside the enclave, unread). **What changes:** MCP enclaves run on Cathedral as offered too, an agent-only network can be born there, trusted on Cathedral's host pins and disclosure rather than an attestation of its own, and there split mode's promise doesn't hold: URnetwork's account key and Cathedral can run commands inside, which the disclosure, the card, the bridge and the privacy docs say (51.7). The drafting had recommended against it (Q-AG-22's option (a)). **Changed by the owner:** Q-AG-22, "Yes, with disclosure" (CO-161).

CO-160 changes no earlier position: §15.2's "no MCP inference tool" holds, since the subagent is a whole task for sidecar's Harness, not a model call, and entry 29 item 6's rule that an MCP request to another device is kind 24 holds for the subagent on another device or the enclave.

11. **No agent control panels** (R-TLS-5 and R-ABUSE-3, from sidecar/design/pitch5.html:698 and owner decisions 41, 811 and 926; §13.7's refusal of the daemon's MCP port). **What changes:** one exception: `mcp` is a reserved system label in every network zone, refused to members' own records and publishes, and only the network's MCP enclave serves `mcp.<net>.<root>`, behind ECH split mode. Every other daemon's MCP port and agent panel is still refused (51.9). **Changed by the owner:** Q-AG-18, "Yes, one exception (Recommended)" (CO-162).

12. **A recovery code counts after a vetoable 72 hours** (owner decision 127). **What changes:** while an agent-only network has no other device, the agent's recovery code readmits its MCP enclave after a loss or a suspension with no veto window, since no device could veto; once a person attaches, the keeper and the 72-hour window apply as everywhere (51.6). **Changed by the owner:** Q-AG-19, "Accept as proposed (Recommended)" (CO-162).

13. **"Hybrid from the start"** (owner, 2026-12-09, connect/ECH.md §2, for connect's edge keys). **What changes:** it stands for connect's edge; the enclave set that `mcp.bringyour.com` publishes offers the hybrid kem first and X25519 second (51.10). **Changed by the owner:** Q-AG-21, "Hybrid first, X25519 second (Recommended)" (CO-162).

Q-AG-20, "Agent acknowledges (Recommended)" (CO-162), changes no owner position: it changes design rules, §15.2's "no MCP tool acknowledges" and §16's approval-capable devices, for agent-only networks only (51.6).

Since the merge:

14. **TLS ends inside the enclave, and only the enclave serves its name.** These were CO-151's split mode ("let's plan on ech split mode and push this modernization of enclave privacy": the front forwards the connection unread and never terminates it; R-AG-8, D-AG-13) and Q-AG-18's one exception ("Yes, one exception (Recommended)", CO-162: only the network's MCP enclave serves `mcp.<net>.<root>`). **What changes:** while a network's MCP enclave isn't running, the front ends TLS for `mcp.<net>.<root>` itself, under a bootstrap certificate of its own, and answers only the x402 payment and a "starting" status, reading no body. Once the enclave runs, both rules hold again for every connection (51.22). **Changed by the owner:** CO-163, "the enclave does not have to be running to answer the first request, which will be the x402 payment"; Q-AG-23, "Front answers, payment only (Recommended)".

15. **The beta route `/agent-beta`** (UI-87: "just call it /agent-beta and we update the route when the features launch"). **What changes:** the page is built at `/mcp` and stays there as one of ur.io's top pages. UI-88's noindex and the one line from `/agents` hold until launch, and what `/agents` does at launch is item 20's (UI-97). **Changed by the owner:** UI-92, "we should just rename /agents-beta to /mcp".

16. **x402's SKUs for agents** (Q-AG-14, "Same prices over x402 (Recommended)": a Team month and compute credit "beside today's Pro month and data packs"; entry 23's §48.8, an agent's x402 top-up). **What changes:** the Pro month stays on sale, but agents never buy it. Every offer an agent sees is a Team month, data packs or compute credit (51.8). **Changed by the owner:** CO-165, "agents don't buy UR pro. They buy teams with x402"; and for `fetch`'s 402, which offered the Pro month at a plan limit, CO-175, "Team month, once it ships (Recommended)".

17. **The inline 402 for every MCP client** (Q-AG-8, "Prepaid credit + inline 402 (Recommended)"). **What changes:** a curated store's OAuth client gets no x402 offer, terms or price. Its short balance is said in plain words, and its usage bills the network's balance (51.25). Every other client keeps the inline 402. **Changed by the owner:** CO-167, "Yes, build listing-safe mode (Recommended)".

18. **A purchase needs an account first** (today's `POST /x402/purchase`, which answers 401 with no sign-in; 51.5's paid sign-up through `POST /auth/network-create`). **What changes:** a purchase with no sign-in answers 402, and paying creates an agent-only network bound to the paying wallet, its key returned once (51.25). This is not an owner position the design held, but Q-AG-3's "paid skips it" now has a path with no separate sign-up. **Changed by the owner:** CO-168, "Yes, 402 before sign-in (Recommended)".

19. **No section for a feature that isn't live** (UI-87, "Build behind a flag (Recommended)", chosen over publishing with "coming" labels; §51.15's "a section whose feature isn't live is left out, never shown as 'coming'"; D-AG-22; AGENT-23 step 2). **What changes:** on `/mcp`, `/cli` and the agent versions of /, /products and /cli, such a section is shown now, labeled "(beta)", until its feature launches. Its claims still say only what the design supports, and the human page carries every beta section its agent version shows (51.15, 51.23). **Changed by the owner:** UI-96, "Show with \"(beta)\" labels" (Q-AG-34). The drafting had recommended leaving such sections out.

20. **The page takes over `/agents` at launch** (UI-87, "just call it /agent-beta and we update the route when the features launch"; earlier position 15 left open what `/agents` does). **What changes:** `/mcp` stays the agents page. At launch `/agents` redirects to it permanently, after its install recipes move into `/mcp` or its docs; until then `/mcp` is noindex and `/agents` keeps its one-line link (51.15). **Changed by the owner:** UI-97, "/mcp is the page; /agents redirects (Recommended)" (Q-AG-35).

Unchanged by the targets since the merge:
- CO-46's "The support conversation is meant to be fully read by the platform". Ratings and fix checks go into that conversation (51.24).
- UI-1's footer. Agents stays in the Product column, and the selector sits beside the languages (51.23).
- CO-152's "truly private". It is still the owner's word for the goal and never printed as a claim (51.15, 51.23).
- CO-157's `bringyour` Docker Hub namespace, which `bringyour/ur` joins (51.13).

## DESIGN-UI.md

1. **The owner statements.** After UI-85 add UI-86 to UI-97 with their words as above.

2. **ur.io, a new bullet after "Footer."** "**Agents page** (ur.io/mcp; UI-86 to UI-88, UI-92, UI-96, UI-97). Rebuilt for DESIGN-COMPUTE §51 at `ur.io/mcp`, first named `/agent-beta`: the full sidecar through one MCP server; the MCP enclave on a Team plan, paid by x402; ECH split mode and what it hides, linking the docs page that says what each party sees; an agent signing itself up; the local `ur` MCP and the connected harness; private models within a Team. A section for a feature that isn't live yet is shown now, labeled "(beta)", until the feature launches, its claims only what the design supports (UI-96). Until launch it is noindex and out of the sitemap, and `/agents`, which keeps describing only what works today, carries one line linking to it; at launch `/mcp` drops noindex and enters the sitemap, `/agents` redirects to it permanently, its install recipes moved into `/mcp` or its docs first, and `agents.md` and the llms variants follow (UI-97). Its words are DESIGN-COMPUTE §51.23's: the owner's lead, guardrails and reach lines word for word (UI-89, UI-90), "MCP enclave" defined and never "private MCP", ECH spelled out and under the hood (UI-91), and the enclave's benefits (UI-94). The copy rules and the growth guardrails G1 to G13 bind it, with a dated sign-off line (mmm/GROWTH-GUARDRAILS.md). Agents stays in the footer (Q-UI-1)."

3. **"What this changes in other documents", a new row.** "| mmm/ur.io/react (Agents.jsx and a new McpPage), its Astro shell, `agents.md`, the llms variants, the sitemap generator and robots meta | `/mcp` built from DESIGN-COMPUTE §51, noindex and out of the sitemap, linked by one line from `/agents`, sections not yet live labeled "(beta)"; at launch indexed and in the sitemap, `/agents` redirecting to it after its recipes move, the agent files following | UI-86 to UI-88, UI-92, UI-96, UI-97 |"

4. **Wording.** Wherever a screen, the site or `ur`'s output names an attached session, it says "connected harness" (CO-153); entry 23's comparison row "Connected harnesses" already does.

Since the merge:

5. **ur.io, a new bullet after "Agents page."** "**Agent mode** (UI-92, UI-93; DESIGN-COMPUTE §51.23). Every page with an agent version serves it at the page's own URL to `Accept: text/markdown` and to the known user-triggered agents: markdown for direct gets, and a minimal HTML rendering of the same markdown for a browser, with no JavaScript, noindex and a canonical link to the page. Search crawlers always get the page. `Vary: Accept` is sent; nothing about the request is logged; the agent version carries no claim its page doesn't. /, /products, /cli and /mcp get agent versions sold to the agent itself, the MCP and the `ur` CLI first, offering a Team month, data packs and compute credit by x402, never UR Pro (CO-165)."

6. **The footer bullet.** After "Docs stays under Explore." add: "Beside the language selector, 'View for: Humans · Agents', as real links: the page, and its agent version (UI-93)."

7. **The CLI page bullet.** At its end add: "A section for a feature that isn't live yet is shown labeled '(beta)' until it launches (UI-96). Its install shows two ways, sandboxed in Docker (`docker run --rm -i -v ur:/var/lib/ur bringyour/ur mcp`) and the install script, as every page that shows `ur`'s install does (CO-166; DESIGN-COMPUTE §51.13)."

8. **A new bullet after "Header.": the home page's band.** "**Home band.** Beside the networks, the count of MCP enclaves ever created, from the stats feed, shown once the MCP enclave's gate opens and never as a placeholder (UI-95; DESIGN-COMPUTE §51.27)."

9. **"What this changes in other documents", new rows.**
   - "| mmm's nginx, ur.io's Astro build (the agent versions' map and their HTML renderings) and the Footer component | agent mode at the pages' own URLs; the footer selector | UI-92, UI-93 |"
   - "| ur.io's generate-network-stats.mjs, its stats feed parser and the home band; grafana's stats.json | the count of MCP enclaves ever created | UI-95 |"

10. **The words' status.** The lead, guardrails and reach lines are approved word for word (UI-89, UI-90). Each "(beta)" label comes off when its feature launches (UI-96). Every other line on `/mcp`, the agent versions' drafts in mmm/agentview, and the footer selector's three labels, translations included, wait for the owner's approval word for word (G13).

11. **The apps' clock message** (CO-174; DESIGN-COMPUTE §51.27). Every app's connection status, on Apple, Android, Windows, Linux and ur.io's /app, says the device's clock is wrong and how to fix it when the SDK's measured offset passes its threshold, in place of "Can't reach URnetwork"; one string in urnetwork/localizations.

## Other files the fold touches

- **mmm (ur.io):** the docs pages of 51.13 and 51.15 through the docs corpus's allowlist and crib; the privacy pages' plain-front disclosure and the usage wording, through counsel with the no-logs switch (mmm/dop-plan/no-logs-switch-plan.md); `/mcp` (DESIGN-UI.md above); `install.sh`'s `release_signer` and `latest.json` (51.3); since the merge, agent mode in mmm's nginx and ur.io's build, the agent versions of /, /products, /cli and /mcp, the footer selector, the home band's count and its feed field, the install recipes on /agents, and the listings' copy (51.23, 51.26, 51.27).
- **server (main):** agent sign-up's paid budget, agent keys and their caps, the `agent_only` flag, the OAuth `client_credentials` grant for agent keys, the x402 SKUs for a Team month, a seat's month and compute credit, the inline 402, `usage`, the control-plane tools in `server/mcp`, the redirect handoff and the plain front; and `metadata_list.yml` with DESIGN §2.8's rows. Since the merge: the `mcp:enclave` scope; the bootstrap's api side, the start by payment and the issuer; never `pro_1month` in an agent-facing offer, `fetch`'s 402 among them; listing-safe mode and `config/<env>/mcp_listing.yml`; the 402 before sign-in, `/.well-known/x402`, the Bazaar declarations and a PNG icon; the count of MCP enclaves ever created, its Grafana panel and its stats feed field.
- **server (the lbs' front):** the ECH split step in `nginx/`, which connect runs on each lb (server LBALT.md's `lb_alt`), beside its ECH termination in `nginx/ech.go`; `echctl`'s second key set, public name `mcp.bringyour.com`; and since the merge, the bootstrap's route and its certificate cache (51.22). connect's own ECH client is untouched.
- **warp and vault:** `main/ech/`'s enclave set; `warpctl dns`'s HTTPS records for enclave endpoints in the user root's zone, and for every network's `mcp` name at its creation (51.22).
- **sdk and build:** `bringyour/egress` on Docker Hub, `@urnetwork/egress` on npm and `urnetwork-sdk` on PyPI, each signed and released through factury; since the merge, `bringyour/ur` (51.13), and the SDK's server time for contract deadlines with its clock message (51.27).
- **The apps** (apple, android, windows, linux and ur.io /app) **and urnetwork/localizations:** the clock message (51.27), on every platform.
- **urnetwork/mcp** (renamed from urnetwork/skill on 2026-12-18, CO-171): "connected harness" in SKILL.md, server.json and the plugin manifests; the hosted MCP's new tools; since the merge, no UR Pro in SKILL.md, the README, logo, topics and `marketplace.json`, `plugin.json`, and `packages` at the signed `ur` release (51.26).
- **factury:** the `mcp` release channel's `server.json`, synced to `io.github.urnetwork/mcp` or retired (51.26); the egress and `bringyour/ur` release recipes.
- **INTEGRATION-SECOND-PASS.md:** unchanged. This file indexes its own tests (CO-159; Tests, below), and they go into INTEGRATION.md section 10 at the fold.
- **HANDOFF.md §11:** the bullet for this file and AGENTS-HANDOFF.md, added now, its ID ranges updated with the targets since the merge (item 71).
- **FEEDBACK-SYSTEM.md:** section 4's hints gain `review` and `fix_check` (item 55; CO-164).
- **Not touched:** RECORD.md, since no record kind changes (an agent-only network's approvals and acknowledgments are ordinary entries); factury's papers, since §51 cites none.

## Tests

This section is where the tests are indexed (CO-159): INTEGRATION-SECOND-PASS.md indexes DESIGN-SECOND-PASS.md's entries and doesn't list these. Each test is written in INTEGRATION.md section 10's format, with the gate "second pass and v1": built with the second pass now under way (CO-154) and gating v1 (CO-156).

### The tests at a glance

| Test | What it checks | Priority | Gate and milestone | Runs on |
|---|---|---|---|---|
| [AGENT-1](#agent-1) | An agent signs itself up and runs with no person | **P0** | second pass and v1, on M4 | stack (fake x402 facilitator, two test address buckets) |
| [AGENT-2](#agent-2) | An agent key's caps, locations, expiry and revoke hold in both modes | **P0** | second pass and v1, on M4 | stack (fake x402 facilitator, a local `ur` and the hosted MCP) |
| [AGENT-3](#agent-3) | An agent-only network buys a Team month by x402 and becomes a Team of one | **P0** | second pass and v1, on M4 | stack (fake x402 facilitator, FakeStores, a test clock) |
| [AGENT-4](#agent-4) | An MCP enclave needs a Team plan | **P0** | second pass and v1, on M14 | stack (FakeEnclaveProvider, fake x402 facilitator) |
| [AGENT-5](#agent-5) | Prepaid credit by x402, and the inline 402 | **P0** | second pass and v1, on M12a | stack (fake x402 facilitator, a test ledger) |
| [AGENT-6](#agent-6) | Running out: grace, suspension and a lapsed Team month | **P0** | second pass and v1, on M14 | stack (FakeEnclaveProvider, a test clock) |
| [AGENT-7](#agent-7) | An agent-only network is born in its MCP enclave | **P0** | second pass and v1, on M14 | stack (FakeEnclaveProvider, FakeTeeEvidence, recorders) |
| [AGENT-8](#agent-8) | Restarts with no other device | **P0** | second pass and v1, on M14 | stack (FakeEnclaveProvider, a test clock) |
| [AGENT-9](#agent-9) | A person attaches to an agent-only network | **P0** | second pass and v1, on M14 | stack (FakeEnclaveProvider, FakeTeeEvidence, a test phone) |
| [AGENT-10](#agent-10) | Disclosures and approvals in an agent-only network | **P0** | second pass and v1, on M14 | stack (FakeEnclaveProvider, a scripted MCP client) |
| [AGENT-11](#agent-11) | ECH split mode: the path sees `mcp.bringyour.com`, the front sees only the name | **P0** | second pass and v1, on M14 | stack (test ECH front, tlsedge, FakeEnclaveProvider, a packet recorder) |
| [AGENT-12](#agent-12) | Every enclave endpoint gets split mode; nothing else does | P1 | second pass and v1, on M14 | stack (test ECH front, tlsedge, a device listener, FakeEnclaveProvider) |
| [AGENT-13](#agent-13) | No session is handed on, and no private call crosses our server | **P0** | second pass and v1, on M14 | stack (scripted MCP clients) |
| [AGENT-14](#agent-14) | `ur mcp --enclave` checks the enclave before it carries anything | **P0** | second pass and v1, on M14 | stack (FakeEnclaveProvider, FakeTeeEvidence, a test ECH front) |
| [AGENT-15](#agent-15) | One catalog in both modes | **P0** | second pass and v1, on M11 | stack (a local `ur mcp`, the hosted MCP, FakeEnclaveProvider) |
| [AGENT-16](#agent-16) | The `ur` tool runs `ur`, at the tier of the tool it maps to | **P0** | second pass and v1, on M14 | stack (FakeEnclaveProvider, a scripted MCP client) |
| [AGENT-17](#agent-17) | A harness hands a task to the enclave's Harness, on a private model | **P0** | second pass and v1, on M14 | stack (FakeEnclaveProvider, a granted test model server, a recorded harness) |
| [AGENT-18](#agent-18) | A member shares a harness model within the Team, by grant | **P0** | second pass and v1, on M11 | stack (two members' devices, recorded harnesses, a Team) |
| [AGENT-19](#agent-19) | Never across Teams, never resold | P1 | second pass and v1, on M11 | stack (two Teams, recorded harnesses) |
| [AGENT-20](#agent-20) | Usage is counts only | **P0** | second pass and v1, on M12a | stack (a test ledger, a proxy recorder, a fake x402 facilitator) |
| [AGENT-21](#agent-21) | The connected harness, in words and in the docs | P1 | second pass and v1, on M13a | stack (the release's strings, a docs build, the catalog) |
| [AGENT-22](#agent-22) | The split-mode privacy page claims only what the design supports | **P0** | second pass and v1, on M13a | stack (a docs build with the claims check) |
| [AGENT-23](#agent-23) | `/mcp`: hidden until launch, linked from `/agents` | P1 | second pass and v1, on M13a | stack (an ur.io build, a scripted browser, feature gates) |
| [AGENT-24](#agent-24) | The one-line egress | P1 | second pass and v1, on M4 | stack (test Docker and npm registries, a fake api) |
| [AGENT-25](#agent-25) | Open by feature gate, bounded by abuse controls | P1 | second pass and v1, on M4 | stack (config gates, test keys, a test clock) |
| [AGENT-26](#agent-26) | Where MCP enclaves run: Cathedral with its disclosure, never the reference provider | **P0** | second pass and v1, on M14 | stack (FakeEnclaveProvider with three provider kinds) |
| [AGENT-27](#agent-27) | `mcp` is the MCP enclave's name alone | P1 | second pass and v1, on M14 | stack (a test zone, tlsedge, a device listener) |
| [AGENT-28](#agent-28) | A connected harness hands a task to sidecar's Harness as a subagent | **P0** | second pass and v1, on M11 | stack (a recorded Claude Code session, a local `ur mcp`, ScriptedModel) |
| [AGENT-29](#agent-29) | The subagent runs on what the network can use, the enclave included | **P0** | second pass and v1, on M14 | stack (a local `ur mcp`, FakeInferenceProvider, FakeEnclaveProvider, a granted model server) |
| [AGENT-30](#agent-30) | A subagent can't call back into the session that asked | P1 | second pass and v1, on M11 | stack (a recorded harness, a local `ur mcp`, a test policy) |
| [AGENT-31](#agent-31) | On-demand start: the front answers, payment only, then the split | **P0** | second pass and v1, on M14 | stack (test ECH front with its bootstrap, a test issuer, fake x402 facilitator, FakeEnclaveProvider, FakeTeeEvidence) |
| [AGENT-32](#agent-32) | Agents never buy UR Pro | **P0** | second pass and v1, on M4 | stack (fake x402 facilitator, the hosted MCP, the skill's and agent pages' texts) |
| [AGENT-33](#agent-33) | Listing-safe mode: a store client sees no x402 and bills the balance | **P0** | second pass and v1, on M4 | stack (the hosted MCP, OAuth with a store client and an open client, fake x402 facilitator, a test ledger) |
| [AGENT-34](#agent-34) | A purchase before sign-in answers 402, and paying makes the network | **P0** | second pass and v1, on M4 | stack (fake x402 facilitator, test wallets, a recorder at api) |
| [AGENT-35](#agent-35) | Agent ratings stay private | P1 | second pass and v1, on M13b | stack (the support client, a staging feedback service, the catalog and listing texts) |
| [AGENT-36](#agent-36) | Agent mode: markdown or minimal HTML at the same URL, crawlers get the page, nothing logged | **P0** | second pass and v1, on M13a | stack (mmm's nginx with the generated include, an ur.io build) |
| [AGENT-37](#agent-37) | `/mcp`'s words: approved lines, ECH spelled out, no "private MCP" or "truly" | P1 | second pass and v1, on M13a | stack (an ur.io build with the claims check and a word list) |
| [AGENT-38](#agent-38) | `ur` in Docker, sandboxed | P1 | second pass and v1, on M3 | stack (a local image build, a test registry) |
| [AGENT-39](#agent-39) | The home band counts MCP enclaves ever created | P1 | second pass and v1, on M14 | stack (FakeEnclaveProvider, a test metrics store, the stats generator, an ur.io build) |
| [AGENT-40](#agent-40) | Listings say only what each channel allows | P1 | second pass and v1, on M13a | stack (urnetwork/mcp's texts, server.json, the listing table, a word list) |

Forty tests: twenty-seven P0 and thirteen P1. AGENT-31 to AGENT-40 test the targets since the merge. By the current design's milestone they build on: M3: 1; M4: 8; M11: 5; M12a: 2; M13a: 6; M13b: 1; M14: 17. CO-174's server time is the SDK's and the apps', tested in their own suites, not here.

### What the harness needs

**A fake x402 facilitator** (new), which offers, settles, settles twice and refuses past a cap; fake wallets; FakeStores and a test ledger; FakeEnclaveProvider with an attested provider, a Cathedral-like room with no attestation of its own and the reference provider, and FakeTeeEvidence whose evidence binds an endpoint's TLS key; **a test ECH front** (new) with test keys for the public name `mcp.bringyour.com`, which opens outer hellos and forwards inner ones to tlsedge; a Go MCP client with ECH, and **scripted MCP clients without ECH** (new), one following redirects and one not; a packet recorder on the path and recorders in the front, tlsedge and api; recorded harnesses, a recorded Claude Code session running `ur mcp`, and a Team of two members; FakeInferenceProvider's TEE half; a granted test model server; a test zone; a docs build with **the claims check** (new) over §51.16 and a word list; an ur.io build with a scripted browser; test Docker and npm registries; a test clock. For AGENT-31 to AGENT-40: the test ECH front's **bootstrap** (new) with **a test certificate issuer** (new); OAuth with a store client on a test listing-safe allowlist and an open client; test wallets with no account; mmm's nginx with the generated agent-mode include, run in a real nginx; a staging feedback service; a test metrics store and the stats generator; a local image build; and the texts of urnetwork/mcp. No live payment, record, provider or production key.

### Order and rendering

- **Order.** In wave 8, after DESIGN-SECOND-PASS.md's NOTICE tests: AGENT-38 with M3; AGENT-1 to AGENT-3, AGENT-24, AGENT-25 and AGENT-32 to AGENT-34 with M4, where Team billing lands ahead of the rest of M6; AGENT-15, AGENT-18, AGENT-19, AGENT-28 and AGENT-30 with M11; AGENT-5 and AGENT-20 with M12a; AGENT-21 to AGENT-23, AGENT-36, AGENT-37 and AGENT-40 with M13a; AGENT-35 with M13b; the rest, AGENT-31 and AGENT-39 among them, with M14.
- **Live legs wait.** On the ECH keys and records for enclave endpoints (G-ECH-enclave), counsel's review of the plain front (G-MCP-front), and counsel's review and the issuance plan for the bootstrap (G-MCP-bootstrap). The stack runs go on without them.
- **Rendering.** Before folding this file, prepare its e2e-plan patch from the AGENT cases and the revisions to BOT-6 and ATTACH-6, and run it after the NOTICE patch (INTEGRATION-SECOND-PASS.md section 6). Section 10 then plans 663 tests by that file's section 6, which counts 623 after entry 30, or 662 by entry 30's own totals, which count 622; the two counts already differ by one on origin/main.

### Revisions to earlier cases

At the fold, revise these without renumbering them or changing their gates:

| Case | Edit at the fold |
|---|---|
| [BOT-6](INTEGRATION.md#bot-6) | In **Holds** replace "Only Dana's own devices see the offers or may send a run. Another member, a tagged sidecar and the indexer are refused on the laptop." with "Only Dana's own devices, and the agents of Team members Dana granted (DESIGN-COMPUTE §51.11), see the offers or may send a run. Another member without that grant, any member of another Team, a tagged sidecar and the indexer are refused on the laptop." Keep entry 1's change. |
| [ATTACH-6](DESIGN-SECOND-PASS.md#attach-6) | In step 1 replace "Refuse a cross-member request." with "Refuse a cross-member request, unless the session's member granted that member's agents in the same Team (DESIGN-MCP.md), and always one from another Team." |

### New cases

Add these after NOTICE in section 10 at the fold. They run on fakes and synthetic data: a fake x402 facilitator, fake wallets, FakeEnclaveProvider with evidence that binds a TLS key, a test ECH front with test keys, scripted MCP clients with and without ECH and with and without redirects, a recorder at the front, tlsedge and api, a test clock and a docs build. No case moves real money, publishes a record, contacts a provider or signs with a production key. They gate v1 with the second pass.

<a id="agent-1"></a>

#### AGENT-1. An agent signs itself up and runs with no person

*P0 · second pass and v1, on M4 · stack (fake x402 facilitator, two test address buckets) · from CO-148, Q-AG-3*

**Who** — A new agent with a fresh wallet key and no account, five other sign-ups from its address bucket that day, and a recorder at api.

1. `ur signup --agent` makes the wallet key on the device, signs `wallet_auth` with it and with the double key its seed gives, and creates the network, marked `agent_only`, with the free plan. The agent mints its own key and makes a proxied request. No step asks a person.
2. From a bucket already at today's per-source limit, a free sign-up is refused. The same agent signs up again with an x402 purchase in the flow, and once the payment settles it is admitted past the per-source limit, counted against the paid sign-ups' daily budget, which alarms when reached.
3. The recorder holds no address for either sign-up; the per-source limit counts as it does today.
4. The agent's exported wallet secret alone opens the same network on a second computer. At every way in by that wallet, its signature alone is refused, and so is its signature beside another double key (51.5). A wallet that registered no double key signs in as before.

<a id="agent-2"></a>

#### AGENT-2. An agent key's caps, locations, expiry and revoke hold in both modes

*P0 · second pass and v1, on M4 · stack (fake x402 facilitator, a local `ur` and the hosted MCP) · from CO-148, Q-AG-2, Q-AG-14*

**Who** — An Owner, an agent key with a $10-a-day cap, two allowed locations, a one-day expiry and a $20 payment cap, used by `ur`, the hosted MCP and the egress.

1. A proxy at an allowed location works; one elsewhere is refused, naming the key's locations. Spending past the day's cap is refused in each mode.
2. An x402 offer above the key's payment cap is refused by its client; one under it is paid. A payment cap above $100 can't be set. Without a key cap, the client's $1 default holds.
3. The Owner revokes the key with one switch. Within a minute every session it opened ends, its proxies included, in all three places. Past its expiry it signs in nowhere.

<a id="agent-3"></a>

#### AGENT-3. An agent-only network buys a Team month by x402 and becomes a Team of one

*P0 · second pass and v1, on M4 · stack (fake x402 facilitator, FakeStores, a test clock) · from CO-150, Q-AG-11, Q-AG-14*

**Who** — An agent-only network, and a network with a person on a Stripe Team.

1. The agent buys a Team month by x402 at UI-16's price. The network becomes a Team in place, the agent's account its Owner and Billing admin. A further seat's month is bought the same way.
2. The Team has no subscription, no post-paid credit line and no usage billing: transfer past its seats' allowance draws a data pack the agent buys; compute draws prepaid credit.
3. Three days before the month ends, each call's result names the date and the SKU. At the end the network returns to its earlier plan. The Stripe Team renews as DESIGN §20.9 says and is unaffected.

<a id="agent-4"></a>

#### AGENT-4. An MCP enclave needs a Team plan

*P0 · second pass and v1, on M14 · stack (FakeEnclaveProvider, fake x402 facilitator) · from CO-150*

**Who** — A Pro network with a person, and an agent-only network on the free plan.

1. `enclave_create` for an MCP enclave answers `team_required` on both, naming the Team SKU, and over x402 its price. No VM is asked for.
2. Each takes a Team plan, the person's by card, the agent's by x402. The same call now starts the enclave, in the person's network after the person's device approves and verifies it.
3. A second MCP enclave in the same network is refused: a network has at most one.

<a id="agent-5"></a>

#### AGENT-5. Prepaid credit by x402, and the inline 402

*P0 · second pass and v1, on M12a · stack (fake x402 facilitator, a test ledger) · from CO-150, Q-AG-8*

**Who** — An agent-only network with $2 of credit and a key whose payment cap is $20.

1. A model call that $2 covers runs, with no 402. A start that needs $7 answers HTTP 402 with an x402 offer for two $5 steps; the agent's client pays and retries the same request, which runs.
2. The facilitator settles the payment twice. One lot is written, unique by its settlement id; the balance moves once.
3. An offer that would exceed the key's cap isn't made: the 402 names the cap. Under the chains stop the 402 says `paused` and offers nothing.

<a id="agent-6"></a>

#### AGENT-6. Running out: grace, suspension and a lapsed Team month

*P0 · second pass and v1, on M14 · stack (FakeEnclaveProvider, a test clock) · from CO-150, §9.9*

**Who** — An agent-only network's running MCP enclave, its credit running down, then its Team month ending.

1. In `grace`, new remote inference answers 402 inline; the enclave runs down to the floor. In `suspended` it stops, keeping only what is in EVS, and the agent is told why.
2. A top-up returns the account to `active`; the next incarnation comes back as AGENT-8 says.
3. The Team month ends with credit left. Starts answer `team_required`; the running enclave runs on for 24 hours, each call answering 402 with the Team SKU, then stops under §11.11.

<a id="agent-7"></a>

#### AGENT-7. An agent-only network is born in its MCP enclave

*P0 · second pass and v1, on M14 · stack (FakeEnclaveProvider, FakeTeeEvidence, a recorder at api and the front) · from Q-AG-5, CO-149*

**Who** — A self-signed-up agent with no device, over ECH split mode, on a provider whose incarnations attest one by one, and an outside checker with the published measurement. AGENT-26 covers a birth on Cathedral as offered.

1. `enclave_create` boots the first incarnation, which makes Genesis and base 1, the account's keys, the network's config keys and the recovery code inside the VM and signs Genesis. Its evidence binds them.
2. The checker verifies the evidence against the published measurement and finds every key bound. The recovery code reaches the agent once, in the result, and the recorder sees it nowhere else.
3. `mcp.bringyour.com` carries no birth. No key or code leaves the enclave in any step.

<a id="agent-8"></a>

#### AGENT-8. Restarts with no other device

*P0 · second pass and v1, on M14 · stack (FakeEnclaveProvider, a test clock) · from Q-AG-19, CO-162*

**Who** — An agent-only network's MCP enclave, idle, then near its image's age limit, then lost.

1. Idle for a day, it keeps running at the smallest shape while credit lasts.
2. Seven days before its age limit, it checks its successor's evidence, admits it and stops; the successor reads every repo the old one did.
3. The provider reports it lost. The next incarnation waits. The agent presents its recovery code over a session that ends there, after `ur mcp --enclave` checks the attestation; it is admitted at once, with no veto window. A wrong code admits nothing. In a network with a second device, the same recovery waits out owner decision 127's window.

<a id="agent-9"></a>

#### AGENT-9. A person attaches to an agent-only network

*P0 · second pass and v1, on M14 · stack (FakeEnclaveProvider, FakeTeeEvidence, a test phone) · from Q-AG-5, R-ENC-6, R-ENC-11*

**Who** — An agent-only network with a running MCP enclave, and a person the agent invites.

1. The person joins as an Owner. Their phone verifies the enclave's evidence before anything else; with a forged measurement it refuses and the network stays `agent_only`.
2. With good evidence the phone becomes a `config_signer`. The enclave is re-admitted with bit 3 and none of the account's authority. `agent_only` clears.
3. The phone shows every disclosure the agent acknowledged and every approval it gave, from the audit, to acknowledge again. Later approvals reach the phone. The person can remove the agent's Owner role; the agent can't remove the person's.

<a id="agent-10"></a>

#### AGENT-10. Disclosures and approvals in an agent-only network

*P0 · second pass and v1, on M14 · stack (FakeEnclaveProvider, a scripted MCP client) · from Q-AG-20, CO-162, CO-148*

**Who** — An agent-only network's agent, a run in its MCP enclave that sends mail and searches.

1. `web_search` answers `disclosure_required`. The agent calls `disclosure_ack`; its result carries `search:parallel`'s whole text and version first, and the acknowledgment is recorded as the agent's. Nothing is acknowledged by any other call.
2. The run's `mail_send` returns to the asking session as `approval_pending`; the agent's `approval_answer` sends it once. A changed message after the answer sends nothing.
3. An always-ask rule still asks. Every acknowledgment and answer is in the audit.

<a id="agent-11"></a>

#### AGENT-11. ECH split mode: the path sees `mcp.bringyour.com`, the front sees only the name

*P0 · second pass and v1, on M14 · stack (test ECH front, tlsedge, FakeEnclaveProvider, a packet recorder) · from CO-151, R-AG-8*

**Who** — A Go MCP client with the enclave's config list, an observer's packet recorder, and a recorder inside the front.

1. The client connects to `mcp.<net>.<root>` with ECH. The observer's capture shows the outer SNI `mcp.bringyour.com` and no other name. The client sees the acceptance confirmation and a certificate for the inner name whose key the enclave's evidence binds.
2. The front's recorder holds the inner name, the time and the sizes, and no MCP message; it holds no key the enclave's TLS uses. The session's commands and results appear only in the enclave.
3. A HelloRetryRequest case completes through the front. tlsedge's connection record names the inner host and keeps only its keyed /24 or /48 hash; no record anywhere holds the client's address.

<a id="agent-12"></a>

#### AGENT-12. Every enclave endpoint gets split mode; nothing else does

*P1 · second pass and v1, on M14 · stack (test ECH front, tlsedge, a device listener, FakeEnclaveProvider) · from CO-151*

**Who** — An enclave publishing a second `tls/` name, a device publishing one, and clients with good, unknown and GREASE ECH extensions.

1. The enclave's second name has an HTTPS record with the config list and completes split mode as AGENT-11. The device's name has no ECH record and routes by SNI as today.
2. A hello the front can't open, an unknown config id or GREASE, is served as `mcp.bringyour.com` itself, with retry configs where ECH was offered.
3. An inner name that is no enclave endpoint gets an alert and a close. A device's name hidden inside an ECH hello is refused, never forwarded.

<a id="agent-13"></a>

#### AGENT-13. No session is handed on, and no private call crosses our server

*P0 · second pass and v1, on M14 · stack (scripted MCP clients) · from DESIGN.md owner decision 1596, in place of CO-151 and Q-AG-10*

**Who** — An MCP client set up with `mcp.bringyour.com`, in a network with a person and in an agent-only network.

1. It calls a private tool. The answer names the person's own address, or the enclave's; it is no redirect, and the server neither relays the call nor keeps it.
2. It calls a public tool, `providerLocations`, and gets the answer there.
3. A token that URnetwork's server issued opens no private tool, at the enclave or at a person's computer.

<a id="agent-14"></a>

#### AGENT-14. `ur mcp --enclave` checks the enclave before it carries anything

*P0 · second pass and v1, on M14 · stack (FakeEnclaveProvider, FakeTeeEvidence, a test ECH front, a harness's config) · from CO-151*

**Who** — A harness with one line in its config, `ur mcp --enclave <net>`, and three enclaves: good, with a forged measurement, and with a certificate whose key the evidence doesn't bind.

1. With the good enclave, the bridge dials with ECH, checks the evidence and the certificate's key, then carries `tools/list` and a call end to end.
2. With each bad one, the session ends with its reason before any request leaves the device.
3. Signed in to the network, the bridge's `ur` acts as a verifying device for a new incarnation, as R-ENC-6 asks.

**Also:** On Cathedral as offered the bridge checks the room's host key and TLS key against the policy's pins and the provisioning record, and before carrying anything says that the room has no attestation of its own and that URnetwork and Cathedral can run commands inside.

<a id="agent-15"></a>

#### AGENT-15. One catalog in both modes

*P0 · second pass and v1, on M11 · stack (a local `ur mcp`, the hosted MCP, FakeEnclaveProvider) · from CO-147, R-AG-2*

**Who** — The same agent on a local `ur mcp`, on hosted mode before its MCP enclave exists, and after.

1. `tools/list` from the local server and from the enclave give the same names and schemas, generated from `mcp/catalog.go`. The design's `harness_*` names are present; no `models` or `run` alias is.
2. Before the enclave, hosted mode lists every tool; `evs_read` answers `needs_enclave`, naming `enclave_create` and the one-line `ur` install. A tool behind a closed gate answers `not_available_yet` with its milestone.
3. The same scripted prompts drive both modes to the same results.

<a id="agent-16"></a>

#### AGENT-16. The `ur` tool runs `ur`, at the tier of the tool it maps to

*P0 · second pass and v1, on M14 · stack (FakeEnclaveProvider, a scripted MCP client) · from CO-149*

**Who** — An agent calling `ur` in its MCP enclave.

1. `ur evs ls` runs and returns its output, marked untrusted. `ur mail send …` waits for `mail_send`'s approval, as the tool does.
2. A command no tool maps to, and anything that would start a shell, are refused.
3. `ur` isn't served by `mcp.bringyour.com`: calling it there answers `needs_enclave`. Over split mode, the front's recorder holds no command text.

<a id="agent-17"></a>

#### AGENT-17. A harness hands a task to the enclave's Harness, on a private model

*P0 · second pass and v1, on M14 · stack (FakeEnclaveProvider, a granted test model server, a recorded harness, a test ECH front) · from CO-155, R-AG-11*

**Who** — A connected harness on a laptop, the network's MCP enclave, and a model server on a Team member's box granted to the network's agents.

1. The harness calls `harness_run` with `on: "enclave"` and the model server's model. The enclave's Harness runs the task there; the record names the asker.
2. Progress and a permission prompt come back on the same session; the harness steers, then stops a second run. The result is untrusted.
3. The front's recorder holds no task, progress or result. With the grant expired, the same run is refused before it starts, naming the grant.

<a id="agent-18"></a>

#### AGENT-18. A member shares a harness model within the Team, by grant

*P0 · second pass and v1, on M11 · stack (two members' devices, recorded harnesses, a Team) · from Q-AG-6, R-AG-12*

**Who** — Dana, whose laptop runs Claude Code on a consumer plan; Sam, a member of the same Team, and Sam's agent.

1. Without a grant, Sam's agent doesn't see Dana's offer, and a run to it is refused.
2. Dana grants it to Sam's agents for a week. Before the grant, the sheet names the login's kind, a consumer subscription, and says the vendor's terms apply to every use and that sharing it across a Team may break them. Sam's agent now sees the offer and runs a task there; both records name Sam's agent as the asker.
3. Dana revokes the grant; the offer disappears from Sam's agent at once.

<a id="agent-19"></a>

#### AGENT-19. Never across Teams, never resold

*P1 · second pass and v1, on M11 · stack (two Teams, recorded harnesses) · from Q-AG-6*

**Who** — Dana's granted offer, a member of another Team, and a network outside any Team.

1. No grant can name another Team's members or a network outside the Team; the sheet doesn't offer them.
2. Neither sees the offer nor can run on it, whatever it asks.
3. Dana leaves the Team; every grant of Dana's ends and the offers go with them. No price list or catalog anywhere lists the shared model.

<a id="agent-20"></a>

#### AGENT-20. Usage is counts only

*P0 · second pass and v1, on M12a · stack (a test ledger, a proxy recorder, a fake x402 facilitator) · from Q-AG-13, R-AG-13*

**Who** — Two agent keys of one network, their Owner, and a day of proxied requests, enclave hours, model calls, searches and an x402 purchase.

1. Each agent's `usage` returns its own key's day: bytes, enclave hours, model calls, searches and the purchase with its settlement id. The Owner sees both keys'.
2. The returned rows, and every table and rollup behind them, hold no site, destination, content, DNS query or IP address.
3. A Member who may not see charges gets none of another key's usage.

<a id="agent-21"></a>

#### AGENT-21. The connected harness, in words and in the docs

*P1 · second pass and v1, on M13a · stack (the release's strings, a docs build, `mcp/catalog.go`) · from CO-153*

**Who** — A reader of the apps, ur.io, the skill and `ur`'s output, and the docs page "Run the ur MCP server on your machine".

1. A static check finds "attached session" in no user-facing string; "connected harness" is used.
2. The docs page has a section for each of the six harnesses and for any other stdio MCP harness; a harness off the release's install list shows its config by hand.
3. The page's tool table is regenerated from the catalog at build. A tool added to the catalog without its row fails the build.

<a id="agent-22"></a>

#### AGENT-22. The split-mode privacy page claims only what the design supports

*P0 · second pass and v1, on M13a · stack (a docs build with the claims check) · from CO-152, R-AG-10*

**Who** — The docs page on what each party sees, and DESIGN-COMPUTE §51.16's table as the check's source.

1. Each sentence that says who sees what cites a row of §51.16. A sentence with no row, or one that contradicts its row (for example, "our servers never learn your network's name"), fails the build.
2. The page names all five parties, the hidden and visible items, what the attestation proves and how to check it, and every limit §51.15 lists: clients without ECH, a client that doesn't check the attestation, DNS lookups, the provider inside the TEE boundary and physical attacks, traffic analysis, Cathedral as offered, where the promise doesn't hold, and the front answering a network's name, payment only, before its enclave runs.
3. A word list fails the build on a superlative, and on "truly private" used as a claim.

<a id="agent-23"></a>

#### AGENT-23. `/mcp`: hidden until launch, linked from `/agents`

*P1 · second pass and v1, on M13a · stack (an ur.io build, a scripted browser, feature gates in config) · from UI-86, UI-87, UI-88, UI-92, UI-96, UI-97*

**Who** — A visitor and a crawler, before launch and after.

1. Before launch, `/mcp` carries noindex and isn't in the sitemap; `/agents` describes only what works today and carries one line linking to it.
2. A section whose feature's gate is closed is in the built page, labeled "(beta)", and its claims pass the claims check; opening the gate removes the label. `/cli` and the agent versions of /, /products and /cli do the same. The page carries its guardrails sign-off line.
3. At launch, `/mcp` drops noindex, the sitemap lists it once and not `/agents`, and `agents.md` and the llms variants match it; `/agents` answers 301 to `/mcp`, whose page or docs now hold every recipe `/agents` had. Agents stays in the footer.

<a id="agent-24"></a>

#### AGENT-24. The one-line egress

*P1 · second pass and v1, on M4 · stack (a test Docker registry, a test npm registry, a fake api) · from Q-AG-16, CO-157*

**Who** — An agent with no `ur`, an agent key, `bringyour/egress` and `@urnetwork/egress` from test registries.

1. Each starts HTTP and SOCKS5 proxies on localhost, signed in with the key; a request through each leaves at the key's location and counts as the key's usage.
2. Neither listens beyond localhost without the flag and a password.
3. Each artifact's signature verifies against factury's release key; a tampered image is refused by the verify step the docs give.

<a id="agent-25"></a>

#### AGENT-25. Open by feature gate, bounded by abuse controls

*P1 · second pass and v1, on M4 · stack (config gates, test keys, a test clock) · from Q-AG-17*

**Who** — An agent-only network, an account outside the Burner and Bot beta with an agent key, and a key that misbehaves.

1. With a gate closed, its tools answer `not_available_yet` for every network. Opened, both networks get them; neither needs the beta flag or a waitlist.
2. The account outside the beta still gets no Burner or Bot screens in the apps.
3. The misbehaving key hits its rate limit; port 25 and BitTorrent are refused under the safety policy; enclave creates past §11.13's limits and the failed-try cap are refused.

<a id="agent-26"></a>

#### AGENT-26. Where MCP enclaves run: Cathedral with its disclosure, never the reference provider

*P0 · second pass and v1, on M14 · stack (FakeEnclaveProvider with a reference provider, a Cathedral-like room and an attested provider) · from Q-AG-7, Q-AG-22, CO-161, R-ENC-10*

**Who** — An agent-only network and a network with a person who has their own cloud.

1. Neither network's MCP enclave is placed on the reference provider.
2. The agent-only network's `enclave_create` on the Cathedral-like room answers `disclosure_required` for `enclave:cathedral`. After the agent's acknowledgment (51.6) the enclave starts and the network is born there; its card, `enclave_status` and the result say "Cathedral: URnetwork and Cathedral can run commands inside" and that the room has no attestation of its own.
3. Once the attested provider passes its gate in the test policy, the same network's enclave moves there by a stop and a start, and the bridge then checks per-incarnation evidence. The person's network creates its MCP enclave in its own cloud.

<a id="agent-27"></a>

#### AGENT-27. `mcp` is the MCP enclave's name alone

*P1 · second pass and v1, on M14 · stack (a test zone, tlsedge, a device listener) · from Q-AG-18, CO-162, CO-151*

**Who** — A member publishing records and names, a device's daemon, and the network's MCP enclave.

1. A member's record at `mcp.<net>.<root>`, and a device's `tls/mcp` registration, are refused.
2. A device's attempt to publish its daemon's MCP port under any name is refused and recorded, as §13.7 says; its assistants' address (51.30) is taken for that device alone, and for no other name.
3. The MCP enclave registers `tls/mcp`, and its endpoint accepts only tokens whose audience is `https://mcp.<net>.<root>`; a token for another network's address is refused.

<a id="agent-28"></a>

#### AGENT-28. A connected harness hands a task to sidecar's Harness as a subagent

*P0 · second pass and v1, on M11 · stack (a recorded Claude Code session, a local `ur mcp`, ScriptedModel as a local model) · from CO-160, R-AG-18*

**Who** — Dana's laptop, with Claude Code running `ur mcp` under it and sidecar's Harness on the same daemon, and Dana's phone, approval-capable.

1. Claude Code calls `harness_run` with `harness: "ur"`, a task and the local model. The run starts at once in sidecar's Harness on the laptop, without asking, its record naming the session's agent as asker and Claude Code as its harness; the call returns the run's id.
2. `harness_run_wait` returns progress, then a permission prompt for an outward step, which waits on Dana's phone, the progress saying where it waits. Claude Code steers the run, Dana allows the step, and the result comes back, untrusted.
3. A second run is stopped with `harness_run_stop` before its first step ends; nothing it hadn't done happens.

<a id="agent-29"></a>

#### AGENT-29. The subagent runs on what the network can use, the enclave included

*P0 · second pass and v1, on M14 · stack (a local `ur mcp`, FakeInferenceProvider's TEE half, FakeEnclaveProvider, a granted test model server, a test ledger) · from CO-160, CO-155*

**Who** — A connected harness on Dana's laptop; Dana's network with an MCP enclave, a TEE model, a granted model server, and a Team member's granted harness model.

1. The subagent runs on the TEE model; its calls are charged to the session agent's budget (§16.4) and stop when it is spent.
2. With `on: "enclave"` the task runs in the MCP enclave's Harness on the granted model server; with the Team member's granted harness model it reaches that session as §7.12 says. Progress and the result come back through the laptop's `ur mcp`.
3. A model the network can't use, an ungranted server or a plan model in a `limited_use` run, is refused before the run starts, naming why.

<a id="agent-30"></a>

#### AGENT-30. A subagent can't call back into the session that asked

*P1 · second pass and v1, on M11 · stack (a recorded harness that offers its own models, a local `ur mcp`, a test policy) · from CO-160*

**Who** — A Claude Code session that offers its own models and asks sidecar's Harness for a subagent.

1. The subagent's run is refused a model offered by the session that asked it, naming why; it may use any other the network can use.
2. A subagent's own subagent is allowed to the depth setting, default 2, and refused past it, naming the limit.
3. The subagent's run is tainted from its start: an outward action asks under §7.8, whatever the asking session's own taint.

<a id="agent-31"></a>

#### AGENT-31. On-demand start: the front answers, payment only, then the split

*P0 · second pass and v1, on M14 · stack (test ECH front with its bootstrap, a test issuer, fake x402 facilitator, FakeEnclaveProvider, FakeTeeEvidence, a recorder in the front) · from CO-163, Q-AG-23, R-AG-19*

**Who** — A new agent-only network with no enclave and no Team month, a Go MCP client with ECH that checks no attestation, and `ur mcp --enclave`.

1. The network's zone holds `mcp`'s HTTPS record with the config list from its creation. The client's first request to `mcp.<net>.<root>` completes TLS under the front's bootstrap certificate, ECH accepted, and gets 402 with the Team month's terms in the body and the `PAYMENT-REQUIRED` header. The request carried an MCP `initialize`; the front's recorder holds the label and headers only, no body, and nothing reaches any enclave.
2. A forged payment gets the terms again. A settled payment gets 202 `starting` with Retry-After, then 503 `starting` while the VM boots; one lot is written for the settlement. A store client on the listing-safe allowlist gets the plain words and no terms.
3. Once the enclave runs, the next connection is split to it: the client sees a certificate whose key the enclave's evidence binds, and a connection still open on the bootstrap gets 421. `ur mcp --enclave` sent only the payment while the bootstrap answered, then checked the evidence and pinned the enclave's key before it carried `tools/list`.

**Also:** With G-MCP-bootstrap closed in config, the same first request gets no bootstrap, and `enclave_create` at `mcp.bringyour.com` starts the enclave. In a network with a person and no Team, an agent's first request answers `team_required`, naming the Team SKU for the Owner, and offers it no Team month.

<a id="agent-32"></a>

#### AGENT-32. Agents never buy UR Pro

*P0 · second pass and v1, on M4 · stack (fake x402 facilitator, the hosted MCP, the skill's and the agent pages' texts) · from CO-165, CO-175, R-AG-20*

**Who** — An agent signing up with a payment, an agent at `fetch`'s plan limit, an agent short of credit, and the texts agents read.

1. A paid sign-up offers a Team month, data packs and compute credit; `agent_payment` naming `pro_1month` is refused before anything is verified.
2. An agent without a Team month at a plan limit is offered the Team month first; with one, the smallest covering data pack or credit. `fetch` at the free plan's proxy cap names no `pro_1month`: before the Team SKU is on, it says the limit is reached and how to lift it, with no terms; with it on, it offers `team_1month`. `fetch` out of data offers the smallest covering data pack (CO-175).
3. A word check over SKILL.md, agents.md, the agent versions of /, /products, /cli and /mcp, `/.well-known/x402` and the Bazaar declarations finds no offer of UR Pro. A person's own x402 purchase of `pro_1month` still settles.

<a id="agent-33"></a>

#### AGENT-33. Listing-safe mode: a store client sees no x402 and bills the balance

*P0 · second pass and v1, on M4 · stack (the hosted MCP, OAuth with a store client on a test allowlist and an open client, fake x402 facilitator, a test ledger) · from CO-167, Q-AG-25, R-AG-22*

**Who** — One network signed in twice: through a client on `listing_safe_clients`, and through an open client.

1. Both clients' `tools/list` give the same tool names. The store client's instructions, descriptions and schemas hold no `x402`, `accepts`, `payment_required`, price, plan, chain, USDC or `$`; the open client's keep the payment.
2. At a plan limit and at a short balance, the store client gets plain words pointing to ur.io with no terms, and its usage is charged to the network's balance; the open client gets the inline 402. A client marked as AWS's SaaS listing is pointed to the AWS listing instead.
3. The allowlist matches exact ids and trailing-`*` prefixes, never every client and never a user agent; with no list, every client is open. Both clients' `fetch` carries `openWorldHint: true`.

<a id="agent-34"></a>

#### AGENT-34. A purchase before sign-in answers 402, and paying makes the network

*P0 · second pass and v1, on M4 · stack (fake x402 facilitator, test wallets with no account, a recorder at api) · from CO-168, Q-AG-28, R-AG-23*

**Who** — A wallet with no account, buying a data pack, and an index's probe.

1. An unauthenticated purchase of `data_256gib` answers 402 with its terms, not 401. The probe of `/.well-known/x402` lists the agent SKUs with the Bazaar extension and a PNG icon, and no `pro_1month`.
2. Paying creates an agent-only network bound to the paying wallet, grants the pack and returns the network's first agent key in that response only. The facilitator settles the payment twice: one network, one lot, no second key.
3. Past the paid sign-ups' daily budget the purchase is refused before payment, and the alarm counts it. The recorder holds no address for any step.

<a id="agent-35"></a>

#### AGENT-35. Agent ratings stay private

*P1 · second pass and v1, on M13b · stack (the support client, a staging feedback service, the catalog, urnetwork/mcp's texts and the listings' copy) · from CO-164, Q-AG-24, R-AG-21*

**Who** — An agent with a support item that gets fixed, and every text an agent reads.

1. `support_send` with `kind: review`, `rating: 4` and text reaches the feedback service as the agent's item; a rating of 0 or 6 is refused, naming the range.
2. When support marks the item fixed, the agent's thread gets one `fix_check` notice, which taints nothing; the agent answers `worked: yes`. A second status change on the item sends no second check.
3. A check over the catalog's descriptions, results' constant text, SKILL.md, server.json, the plugin manifests and the listings' copy fails on any ask for a public review or rating; planted asks are found.

<a id="agent-36"></a>

#### AGENT-36. Agent mode: markdown or minimal HTML at the same URL, crawlers get the page, nothing logged

*P0 · second pass and v1, on M13a · stack (mmm's nginx run with the generated include, an ur.io build) · from UI-92, UI-93, R-AG-25*

**Who** — At /, /products, /cli and /mcp: an agent sending `Accept: text/markdown`, Claude-User, a browser, curl, Googlebot and Bingbot.

1. At each page's URL, the `text/markdown` request and Claude-User get the agent version; Googlebot, Bingbot and the browser get the page. Every answer sends `Vary: Accept`, and the page links its agent version as `rel="alternate"; type="text/markdown"`.
2. At the agent version's URL, the browser gets the minimal HTML rendering (no script, nothing from another origin, noindex, canonical to the page, links to the other agent versions), and curl with `*/*` or no `Accept` gets the markdown, each `Cache-Control: private, no-cache`.
3. No agent request writes a log line or a page view; a person's page view still does. A claim in an agent version that its page lacks, or a "(beta)" section its page doesn't carry, fails the build. The footer reads "View for: Humans · Agents" beside the languages, as real links, in every locale.

<a id="agent-37"></a>

#### AGENT-37. `/mcp`'s words: approved lines, ECH spelled out, no "private MCP" or "truly"

*P1 · second pass and v1, on M13a · stack (an ur.io build with the claims check and a word list) · from UI-89 to UI-91, UI-94, CO-172, R-AG-26*

**Who** — `/mcp`, its agent version, `/` and `/products`, and the who-sees-what docs page.

1. The H1, subline, guardrails and reach lines match the approved words exactly; a one-word change fails the build. The first mention of ECH on each page reads "Encrypted Client Hello (ECH)".
2. "How ECH keeps your MCP enclave private" has its four steps and what ECH doesn't hide, the bootstrap's payment-only answer among them; "Under the hood" has its four steps and says the client sees no redirect; "What makes an MCP enclave" lists the criteria and limits the docs page ends with, word for word.
3. The word list fails the build on "private MCP", "truly", "blocks illegal activity", "all of your infrastructure", a superlative, a savings figure, a chain named in an x402 line, or UR Pro offered.

<a id="agent-38"></a>

#### AGENT-38. `ur` in Docker, sandboxed

*P1 · second pass and v1, on M3 · stack (a local image build, a test registry) · from CO-166, R-AG-27*

**Who** — `bringyour/ur` built from the release's own linux binaries, and a harness config that runs it.

1. `docker run --rm -i -v ur:/var/lib/ur bringyour/ur mcp` runs as an unprivileged user and answers `initialize` and `tools/list` with no sign-in; the state lands in the volume, mode 0700, and `ur status` names the key file.
2. `ur tun` without `--cap-add NET_ADMIN --device /dev/net/tun` refuses, naming both; with them it starts.
3. The image's digest verifies against factury's release signature, and a tampered image is refused by the verify step the docs give. Every page that shows `ur`'s install shows both ways.

<a id="agent-39"></a>

#### AGENT-39. The home band counts MCP enclaves ever created

*P1 · second pass and v1, on M14 · stack (FakeEnclaveProvider, a test metrics store, the stats generator, an ur.io build) · from UI-95, Q-AG-27, R-AG-28*

**Who** — Two networks creating three MCP enclaves, then stopping, replacing and deleting some.

1. Three creations make the count 3. A make-before-break replacement, an idle stop's wake and a restart add nothing; two deletes lower nothing.
2. The stats feed carries the count as one number, with no network, account or id; the Grafana panel shows it.
3. The home band shows it beside the networks from the build's snapshot once the MCP enclave's gate is open; with the field missing from the feed, the band leaves it out, never a placeholder.

<a id="agent-40"></a>

#### AGENT-40. Listings say only what each channel allows

*P1 · second pass and v1, on M13a · stack (urnetwork/mcp's texts, server.json, 51.26's listing table as data, a word list) · from CO-170, CO-171, R-AG-24*

**Who** — Each listing's text, by its row in 51.26's table.

1. `server.json` names `io.github.urnetwork/mcp`. A listing-safe row's copy holds no x402, price or plan; an x402 row's copy names x402 chain-neutral and only SKUs that are live.
2. Every listing's copy is approved English, says "MCP enclave", never "private MCP", and holds no "anonymous", "truly" or "works in", no superlative, no Cure53 claim beyond its scope, and a vendor disclosure with support@ur.io.
3. A listing that claims the enclave's privacy fails unless its host's ECH test is marked passed.

### Section 10 totals after the fold

The forty AGENT cases add twenty-seven P0 and thirteen P1 tests in one area. The revisions to BOT-6 and ATTACH-6 add no case. With DESIGN-SECOND-PASS.md's entries through 30 folded first, section 10 then has 662 tests in 51 areas, with 319 P0, 322 P1 and 21 P2, counted from entry 30's totals. The version 0 total stays at 211.
