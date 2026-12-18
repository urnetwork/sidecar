# Handoff to the implementation developer: agents as customers, for v1

*2026-12-18. For the developers who build sidecar's MCP and `ur` (M3, M11), Team billing, agent sign-up and agent keys on server (M4), the compute balance (M12a), ur.io's pages (M13a), the enclaves and the TLS edge (M14), and the egress packages. The design is [DESIGN-MCP.md](DESIGN-MCP.md), which amends the current documents as a second-pass entry does: the owner moved it there from DESIGN-SECOND-PASS.md (CO-159). It adds DESIGN-COMPUTE.md §51 and changes §7.12, §9, §11, §15.2, §19 and the registers, DESIGN.md's owner directive, §2.8, §12.7, §13, §20.9 and §23.4, HANDOFF.md §6, DESIGN-UI.md and DESIGN-DEFER.md. Its tests are AGENT-1 to AGENT-30, indexed in DESIGN-MCP.md itself.*

## What was decided

On 2026-12-18 the owner set the agent track and answered every question its plan asked (mmm/SIDECAR-AGENTS.md), one at a time. The words are in DESIGN-MCP.md (CO-146 to CO-162, UI-86 to UI-88). In short:

- **The goal** (CO-146): "the important thing is tht the full sidecar is available via the mcp server".
- **Two modes, one catalog** (CO-147): the whole sidecar locally, as `ur mcp` under any connected harness, or hosted through `mcp.bringyour.com` and the network's MCP enclave.
- **An agent runs by itself** (CO-148): it signs up with its own wallet, mints its own key, and needs no person (Q-AG-3: free under the per-source limit, a paid sign-up skips it). An agent-only network is born in its MCP enclave, trusted on its attestation (Q-AG-5).
- **The MCP enclave** (CO-149): an agents' enclave that serves the whole catalog over MCP's HTTP transport at `mcp.<net>.ur.network`, runs `ur` commands, and runs a remote Harness.
- **A Team plan, paid entirely by x402** (CO-150): an MCP enclave needs a Team plan; x402 sells a Team month at UI-16's price and compute credit in §48.7's $5 steps, beside today's Pro month and data packs (Q-AG-14). Credit is prepaid, and a short balance answers 402 inline (Q-AG-8). A key's payment cap replaces the $1 default, up to $100 a payment.
- **ECH split mode on every enclave endpoint** (CO-151): `mcp.bringyour.com` is the canonical address and the ECH public name; the front opens only the inner ClientHello and forwards the connection unread; TLS ends in the enclave. Clients without ECH get a redirect handoff, or a plain front that reads the session and is disclosed (Q-AG-10). `ur mcp --enclave <net>` is a stdio bridge that speaks ECH and checks the attestation.
- **A docs page on what each party sees** (CO-152).
- **"Connected harness"** in user-facing text, and docs for the local `ur` MCP under any harness (CO-153).
- **Hand-off to the enclave's Harness** (CO-155), on a private model, **within a Team by the member's grant** (Q-AG-6).
- **Usage, counts only** (Q-AG-13); **the egress** as `bringyour/egress` on Docker Hub, `npx @urnetwork/egress` and the pip SDK (Q-AG-16, CO-157); **open by feature gate**, not the Burner and Bot waitlist (Q-AG-17).
- **The agents page** built at `ur.io/agent-beta`, noindex and linked from `/agents`, taking over `/agents` at launch (UI-86 to UI-88).
- **Sidecar's Harness as a subagent** (CO-160): through the local `ur mcp`, any connected harness hands a task to sidecar's own Harness with `harness_run` and `harness: "ur"`, on the models and enclaves the network can use, and gets progress, approvals and the result back, with steer and stop.
- **Cathedral as offered** (CO-161, Q-AG-22: "Yes, with disclosure"): MCP enclaves may run there, so an agent-only network can start at launch; `enclave:cathedral`'s disclosure is shown and acknowledged, and the privacy docs say split mode's promise doesn't hold there.
- **All of it is v1** (CO-156), with Team billing at M4, ahead of the rest of M6. No first slice was chosen (Q-AG-15).
- **Its own file** (CO-159): "instead of writing these ammendments to DESIGN-SECOND-PASS.md, please write them to sidecar/DESIGN-MCP.md".
- **The drafting's four other questions, each as recommended** (CO-162):
  - Q-AG-18, "Yes, one exception (Recommended)": `mcp` is a reserved system label in every network zone, refused to members' own records and publishes; only the network's MCP enclave serves `mcp.<net>.ur.network`, behind ECH split mode; §13.7 and R-TLS-5 keep refusing every other daemon MCP port and agent panel.
  - Q-AG-19, "Accept as proposed (Recommended)": an agent-only network's MCP enclave is replaced make before break and doesn't idle-stop; after a loss or a suspension the agent's recovery code readmits it, with no 72-hour veto window while the network has no other device; once a person attaches, the keeper and the 72-hour window apply.
  - Q-AG-20, "Agent acknowledges (Recommended)": in agent-only networks only, the agent acknowledges each disclosure with a signed `disclosure_ack` after its whole text is returned, and answers its own runs' approvals with `approval_answer`; both are in the audit, and a person who attaches takes both back.
  - Q-AG-21, "Hybrid first, X25519 second (Recommended)": the ECH configs `mcp.bringyour.com` publishes offer the hybrid kem (X25519 with ML-KEM-768) first and plain X25519 second.

No question is open.

## Read first

1. DESIGN-MCP.md's preamble, Summary and "When it lands".
2. §51.4 to §51.8: the modes and the catalog, sign-up and keys, agent-only networks, the MCP enclave, the Team plan and x402.
3. §51.9 and §51.10: the endpoint, the handoff, the plain front, the stdio bridge and ECH split mode.
4. §51.11 to §51.16: sidecar's Harness as a subagent, the hand-off and the Team share, usage, local mode and the egress, who gets it, the pages, and who sees what.
5. §51.18 and §51.19: D-AG-1 to D-AG-24, Q-AG-1 to Q-AG-22.
6. Its change items 1 to 51, in DESIGN-COMPUTE.md, DESIGN.md, HANDOFF.md and DESIGN-DEFER.md, and its DESIGN-UI.md items.
7. Its Tests: AGENT-1 to AGENT-30, and BOT-6 and ATTACH-6 as they change at the fold. These are the end-to-end tests your code has to pass.
8. Background: connect/ECH.md (the platform edge's ECH, its keys, `echctl` and the owner's steps), server LBALT.md (the lbs' front), mmm/dop-plan/no-logs-switch-plan.md (Wording A).

## Build this

| # | What | In the design | In the code | Milestone |
|---|---|---|---|---|
| 1 | Team billing ahead of the rest of M6: the Team plan, its Stripe and store products as today, its x402 SKUs (a Team month, a further seat's month), and the network marked Team. A Team bought by x402 is prepaid: no subscription, no post-paid credit line, no usage billing; the lapse rule | §51.8; D-AG-9, D-AG-10; items 40 to 46 | server: the Team subscription (DESIGN §20.9), the x402 SKU list and `/x402/purchase`, `config/<env>/stripe.yml` unchanged | M4 |
| 2 | Agent sign-up: `wallet_auth` and seedphrase sign-up for agents, the `agent_only` flag, the paid sign-up's own daily budget past the per-source limit; `ur signup --agent` | §51.5; D-AG-2 | server: `POST /auth/network-create` (model/network_model.go); sidecar: the CLI | M4 |
| 3 | Agent keys: name, caps in dollars and GiB, locations, expiry, one-switch revoke, payment cap up to $100; OAuth `client_credentials` for a confidential client bound to the key; one key for `ur`, the hosted MCP and the egress; ur.io/app's Account › Agent keys | §51.5; D-AG-3 | server: `POST /account/api-key`, server/oauth; ur.io/app | M4 |
| 4 | The egress: `bringyour/egress` on Docker Hub, `@urnetwork/egress` on npm, `urnetwork-sdk` on PyPI; HTTP and SOCKS5 on localhost, signed in with an agent key; signed and released through factury | §51.13; D-AG-20 | sdk, build, factury's release | M4 |
| 5 | One catalog: the hosted and local catalogs generated from one source; `needs_enclave` and `not_available_yet` answers; the control-plane tools on `mcp.bringyour.com` by the catalog's names | §51.4; D-AG-1; items 14 to 17 | sidecar: mcp/catalog.go; server: server/mcp | M11; server main now |
| 6 | The connected harness: user-facing strings, `ur`'s output and the skill say "connected harness" | §51.13; D-AG-19; DESIGN-UI item 4 | the localizations, `ur`, urnetwork/skill | M3 |
| 7 | The Team share of harness models and model servers: the member's grant, naming the login's kind, with the vendor-terms notice; offers to granted Team members' agents; never across Teams; `harness_models` in the MCP enclave | §51.11; D-AG-17; items 2, 14 | sidecar: the attached-session offers (mcp/, §7.12's daemon side) and DESIGN §8's grants | M11 |
| 8 | x402 compute credit and the inline 402: lots of market `x402` in $5 steps, unique by settlement id; HTTP 402 with the smallest covering offer within the key's cap, on the hosted MCP and the enclave's endpoint; `paused` under the chains stop | §51.8; D-AG-10; items 4 to 6, 18 | server: the x402 controller; computeservice's ledger (§48.8's x402 market) | M12a |
| 9 | Usage: `usage` and `GET api/account/usage`, per key per day, counts only; the key id on charges and lots; per-key day rollups, 400 days | §51.12; D-AG-18; items 16, 32 | computeservice, server, metadata_list.yml | M12a |
| 10 | The system label `mcp` in every network zone, refused to members; `tls/mcp` for the MCP enclave alone | §51.9; D-AG-15; items 34, 35, 38 | dns and tlsedge (DESIGN §12.7, §13.7) | M5 |
| 11 | The MCP enclave: an agents' enclave image profile with `ur mcp` over streamable HTTP at `mcp.<net>.<root>`, OAuth tokens audience-bound to it, the `ur` tool at the catalog's tiers, the Harness, one per network; the TLS key made inside and bound in the evidence; `team_required`; idle stop and keeper wake for networks with a person; K-141's wake wait; on Cathedral as offered too, `enclave:cathedral`'s disclosure first and its card saying URnetwork and Cathedral can run commands inside | §51.7; D-AG-7, D-AG-8; items 7 to 13, 19, 29 | computeservice's orchestrator, the enclave image, the sidecar's TLS front (DESIGN §13.7) | M14 |
| 12 | Agent-only networks: birth in the MCP enclave (Genesis, keys and recovery code made inside), its authority until a person attaches, make-before-break replacement, no idle stop, recovery by code; a person attaching; `disclosure_ack` and `approval_answer` | §51.6; D-AG-4 to D-AG-6 | the enclave bootstrap, sidecar's enrollment and config authority (DESIGN §5, §7.9) | M14 |
| 13 | The endpoint: `mcp.bringyour.com`'s sign-in, `enclave_create`, `enclave_status` and `enclave_stop`; the 307 handoff with protected-resource metadata; the plain front behind G-MCP-front | §51.9; D-AG-11, D-AG-12 | server: server/mcp | M14; the plain front after counsel |
| 14 | ECH split mode: the enclave key set made by `echctl` with `--public-name=mcp.bringyour.com`; the split step in the lbs' front before the SNI routing (open the outer hello with crypto/hpke, rebuild the inner hello, forward it unread to tlsedge; HelloRetryRequest; retry configs; alert on an unknown inner name); HTTPS records for every enclave endpoint | §51.10; D-AG-13, D-AG-14; items 31, 33 to 39, 48 | server: `nginx/` (beside `nginx/ech.go`), `echctl`; warp: `warpctl dns`; vault `main/ech/` | M14, behind G-ECH-enclave |
| 15 | `ur mcp --enclave <net>`: ECH dial with Go's `EncryptedClientHelloConfigList`, the evidence fetched and checked against the published measurement, the certificate's key compared, then the session carried | §51.9; D-AG-11 | sidecar: mcp/, the CLI | M14 |
| 16 | The hand-off to the enclave's Harness: `harness_run` with `on: "enclave"` and a model, on a granted model server or a Team member's harness model; progress, approvals and the result on the same session | §51.11; D-AG-16; items 3, 15 | sidecar: the Harness (§7.10), mcp/ | M14 |
| 17 | The pages: the split-mode privacy page with its claims check against §51.16, the local `ur` MCP page with its generated tool table, and `ur.io/agent-beta` (noindex, out of the sitemap, linked from `/agents`, sections by gate), each through the docs corpus's allowlist and crib or the guardrails' sign-off | §51.15; D-AG-22; DESIGN-UI items 2 and 3 | mmm: ur.io/docs, ur.io/react, the Astro shells, the sitemap generator | M13a |
| 18 | Open by feature gate: each agent feature behind its `config/<env>/sidecar.yml` gate, with no beta flag; per-key rate limits and the abuse controls | §51.14; D-AG-21 | config, server, sidecar | with each feature |
| 19 | Sidecar's Harness as a subagent: `harness_run` with `harness: "ur"` from the local `ur mcp`, on this device (W, the run tainted), another device or the enclave (O, kind 24); any model the network can use, charged to the session agent's budget; never a model the asking session offers; `Harness.SubagentDepthMax`, default 2; the run's record naming the asking session | §51.11; D-AG-24; items 3, 49 to 51 | sidecar: mcp/ (the run tools), the Harness's run start, §7.10's remote Harness | M11; other devices and the enclave M14 |

**The order:**
1. On server main first, outside this entry (CO-154): run the MCP x402 path end to end, fix the stale docs, republish the MCP Registry entry.
2. Items 1 to 4 with M4. Item 1 before anything that sells an MCP enclave.
3. Item 6 with M3, item 10 with M5.
4. Items 5 and 7 with M11.
5. Items 8 and 9 with M12a, after entry 23's ledger. Item 19 on this device with M11.
6. Item 17 with M13a, each section shown as its feature goes live.
7. Items 11 to 16 with M14: 11 first, then 13 and 15, then 12 and 16 with item 19's remote legs, then 14 as G-ECH-enclave allows.
8. Item 18 with each feature.

Each milestone's exit adds its AGENT tests passing. M14's exit adds the end-to-end case in DESIGN-MCP.md's change item 19: a self-signed-up agent with no other device, paying only by x402, runs its MCP enclave through every surface, no content key leaving it.

## What follows the current documents until the fold

- DESIGN-COMPUTE.md, DESIGN.md and DESIGN-UI.md stay as they are until the second pass folds DESIGN-MCP.md in. Build these parts from DESIGN-MCP.md, as DESIGN-SECOND-PASS.md's entries 10, 17, 23 and 25 are built.
- Where they disagree, DESIGN-MCP.md governs these points alone:
  - DESIGN's owner directive, for the plain front only; §2.8's rows the entry adds;
  - §7.12's and §15.2's own-devices rule for harness models, widened within a Team; §15.2's `harness_run` for `harness: "ur"`;
  - §9.10's Agent row and §48.8's "No agent buys anything else", for an agent-only network;
  - R-ENC-6 and R-ENC-11, for an agent-only network's first MCP enclave; CO-143's Cathedral exception, for MCP enclaves;
  - §12.7's refused HTTPS records and owners, §13.2's R-TLS-5, §13.7's control panels and D-TLS-10, for enclave endpoints and the `mcp` label;
  - §23.4's and HANDOFF.md §6's placement of "Team billed".
- Everything else follows the current documents.

## What waits, and on whom

- **The ECH keys and records** (G-ECH-enclave): connect/ECH.md §8's owner steps, for the enclave set, and publishing HTTPS records. The platform edge's own set is still unpublished (steps 5b and 6). Until both are live, enclave endpoints use SNI passthrough, the name visible on the path, and the docs say so.
- **Team billing** (item 1), before any MCP enclave sells.
- **x402 compute credit** (item 8), on entry 23's ledger, and the MCP x402 path's end-to-end run on server main.
- **An enclave provider under R-ENC-10.** Networks with a person can use their own cloud. Agent-only networks start on Cathedral as offered, with its disclosure (CO-161), and move to a provider whose incarnations attest one by one once one passes its gate.
- **The docs corpus's process**: the allowlist and the crib (mmm/ur.io/docs) for both docs pages.
- **Counsel**: the plain front's disclosure (G-MCP-front) and the usage wording, with the no-logs switch (mmm/dop-plan/no-logs-switch-plan.md and its counsel brief).
- **The `ur` install**: a signed release (`release_signer` in install.sh, `latest.json` published) before the local docs page can say "one line".

## What's open

Nothing for the owner. Every question of the plan is answered, Q5's pricing included ("Same prices over x402"), and so are the drafting's five: Q-AG-22 ("Yes, with disclosure", CO-161) and Q-AG-18 to Q-AG-21, each as recommended (CO-162). DESIGN-MCP.md marks none "(proposed; Q-AG-…)". Its one rule still marked "(proposed)", the 24 hours a running MCP enclave keeps after an x402 Team month lapses (§51.8), is the designer's and needs no owner answer.

## The tests

AGENT-1 to AGENT-30 (twenty-two P0, eight P1) gate v1, on fakes: AGENT-1 to AGENT-3, AGENT-24 and AGENT-25 at M4; AGENT-15, AGENT-18, AGENT-19, AGENT-28 and AGENT-30 at M11; AGENT-5 and AGENT-20 at M12a; AGENT-21 to AGENT-23 at M13a; the rest at M14. [DESIGN-MCP.md's Tests section](DESIGN-MCP.md#tests) indexes them and lists what the harness needs (a fake x402 facilitator, a test ECH front, scripted MCP clients with and without ECH and redirects, a recorded Claude Code session running `ur mcp`, recorders at the front, tlsedge and api). No test moves real money, publishes a record, contacts a provider or signs with a production key. At the fold, BOT-6's holds and ATTACH-6's step 1 change for the Team share.

## Rules that are easy to miss

- **No traffic logs.** Never record the sites visited, what is sent or DNS queries. Usage is counts only: bytes, hours, calls, searches and purchases per key per day.
- **The server never stores a user's IP.** The front sees the client's address while the connection is open and logs none; tlsedge's record keeps its keyed /24 or /48 hash only. No agent key locks to a caller's address unless the Owner turns that existing option on.
- **The plain front keeps nothing.** It reads fronted sessions in memory, writes only Wording A's service logs, refuses a birth and a recovery code, and ships only after counsel. Content tools never run on `mcp.bringyour.com`.
- **The front reads the network's name, never the session.** In split mode it opens only the inner ClientHello. It holds no key of the enclave's, and it never terminates a split connection.
- **No content key outside a device or an enclave.** The MCP enclave's keys, its TLS keys included, are made inside it and bound in its evidence.
- **The recovery code goes once,** in `enclave_create`'s result, over a session that ends in the enclave. Nothing of URnetwork's stores it.
- **One catalog.** The same names and schemas in both modes; `harness_*`, not the plan's short names. A tool that can't run yet answers what it needs, never disappears.
- **Cathedral as offered: the disclosure first.** `enclave:cathedral` is acknowledged before an MCP enclave starts there; its card, `enclave_status`, the bridge and the privacy docs say URnetwork and Cathedral can run commands inside and that split mode's promise doesn't hold there.
- **A subagent never calls back into its asker.** It never runs on a model the asking session offers, and nests only to `Harness.SubagentDepthMax`. It starts tainted, so its outward actions ask.
- **`mcp` is reserved.** No member's record or publish may use the `mcp` label; only the network's MCP enclave serves `mcp.<net>.<root>`, and every other daemon's MCP port and agent panel is still refused (Q-AG-18).
- **No veto window, only while alone.** An agent-only network's recovery code readmits its MCP enclave at once; the moment a person attaches, the keeper and owner decision 127's 72 hours apply (Q-AG-19).
- **Within a Team, by grant.** A harness model or model server reaches another member's agents only by the owning member's grant, which names the login's kind and the vendor's terms. Never across Teams, never resold.
- **x402 is chain-neutral in copy.** Name no chain for x402; USDC payment copy elsewhere names Solana.
- **The copy rules.** No superlatives, no earnings figures, no fixed country counts, never "works in" a country, post-quantum only for the native apps, the Cure53 audit only by its scope. "Truly private" is the owner's word for the goal, not a claim on a page.
- **The 13 growth guardrails** (mmm/GROWTH-GUARDRAILS.md, G1 to G13) are signed off, with a dated line, before `/agent-beta` takes over `/agents` and before any launch of the track.
- **`/agent-beta` claims only what is live** when it builds, read from the gates; never "coming".
- **Agents stay in the footer** (UI-1, Q-UI-1).
