# Handoff to the implementation developer: agents as customers, for v1

*2026-12-18. For the developers who build sidecar's MCP and `ur` (M3, M11), Team billing, agent sign-up and agent keys on server (M4), the compute balance (M12a), ur.io's pages (M13a), the enclaves and the TLS edge (M14), and the egress packages. The design is [DESIGN-MCP.md](DESIGN-MCP.md), which amends the current documents as a second-pass entry does: the owner moved it there from DESIGN-SECOND-PASS.md (CO-159). It adds DESIGN-COMPUTE.md §51 and changes §7.12, §9, §11, §15.2, §19 and the registers, DESIGN.md's owner directive, §2.8, §12.7, §13, §20.9 and §23.4, HANDOFF.md §6, DESIGN-UI.md and DESIGN-DEFER.md. Its tests are AGENT-1 to AGENT-40, indexed in DESIGN-MCP.md itself. Updated 2026-12-18 with the targets the owner set after the merge (CO-163 to CO-175, UI-89 to UI-97; DESIGN-MCP.md §51.22 to §51.28, change items 52 to 71), and with the status of every part as the four agent tracks left it.*

## What was decided

On 2026-12-18 the owner set the agent track and answered every question its plan asked (mmm/SIDECAR-AGENTS.md), one at a time. The words are in DESIGN-MCP.md (CO-146 to CO-175, UI-86 to UI-97). In short:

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
- **The agents page** built at `ur.io/mcp`, first named `/agent-beta` (UI-92), noindex and linked from `/agents` until launch, when `/agents` redirects to it (UI-86 to UI-88, UI-97).
- **Sidecar's Harness as a subagent** (CO-160): through the local `ur mcp`, any connected harness hands a task to sidecar's own Harness with `harness_run` and `harness: "ur"`, on the models and enclaves the network can use, and gets progress, approvals and the result back, with steer and stop.
- **Cathedral as offered** (CO-161, Q-AG-22: "Yes, with disclosure"): MCP enclaves may run there, so an agent-only network can start at launch; `enclave:cathedral`'s disclosure is shown and acknowledged, and the privacy docs say split mode's promise doesn't hold there.
- **All of it is v1** (CO-156), with Team billing at M4, ahead of the rest of M6. No first slice was chosen (Q-AG-15).
- **Its own file** (CO-159): "instead of writing these ammendments to DESIGN-SECOND-PASS.md, please write them to sidecar/DESIGN-MCP.md".
- **The drafting's four other questions, each as recommended** (CO-162):
  - Q-AG-18, "Yes, one exception (Recommended)": `mcp` is a reserved system label in every network zone, refused to members' own records and publishes; only the network's MCP enclave serves `mcp.<net>.ur.network`, behind ECH split mode; §13.7 and R-TLS-5 keep refusing every other daemon MCP port and agent panel.
  - Q-AG-19, "Accept as proposed (Recommended)": an agent-only network's MCP enclave is replaced make before break and doesn't idle-stop; after a loss or a suspension the agent's recovery code readmits it, with no 72-hour veto window while the network has no other device; once a person attaches, the keeper and the 72-hour window apply.
  - Q-AG-20, "Agent acknowledges (Recommended)": in agent-only networks only, the agent acknowledges each disclosure with a signed `disclosure_ack` after its whole text is returned, and answers its own runs' approvals with `approval_answer`; both are in the audit, and a person who attaches takes both back.
  - Q-AG-21, "Hybrid first, X25519 second (Recommended)": the ECH configs `mcp.bringyour.com` publishes offer the hybrid kem (X25519 with ML-KEM-768) first and plain X25519 second.

**Since the merge** (2026-12-18, after a1500f979; DESIGN-MCP.md §51.22 to §51.28):
- **On-demand start** (CO-163; Q-AG-23, "Front answers, payment only (Recommended)"): every network has `mcp.<net>.ur.network` and its ECH record from creation. While no enclave runs, the front ends TLS for that name under a bootstrap certificate of its own and answers only the x402 payment and "starting", reading no body. Paying starts the enclave, and the next connection is split to it. This amends §51.9 and §51.10, where the front never ended TLS for the name, and DESIGN's R-TLS-11.
- **What agents buy** (CO-165, "agents don't buy UR pro. They buy teams with x402"; "agents can also add data packs and compute credits with x402"): a Team month, data packs and compute credit, all by x402. No agent-facing surface offers `pro_1month`.
- **`fetch`'s 402** (CO-175; Q-AG-36, "Team month, once it ships (Recommended)"):
  - at the free plan's proxy cap, no Pro month; it says the plan's proxy limit is reached, and that releasing a proxy, or a person on the account upgrading, lifts it;
  - once the Team SKU ships, the same refusal offers the Team month by x402;
  - out of data, it offers data packs by x402;
  - listing-safe clients never see x402 terms.

  The owner then approved this file's update: "Add fetch's 402, then merge (Recommended)".
- **Agent reviews** (CO-164; Q-AG-24, "Private ratings only (Recommended)"): a score from 1 to 5 and text through `support_send`, plus one "did the fix work?" in a fixed item's thread. Never a public review.
- **Listing-safe mode** (CO-167, "Yes, build listing-safe mode (Recommended)"): store OAuth clients (Claude, OpenAI, Microsoft) see no x402 terms in tools, and bill the balance.
- **A 402 before sign-in** (CO-168, "Yes, 402 before sign-in (Recommended)"): an unauthenticated purchase answers 402; paying with no account creates an agent-only network bound to the paying wallet and returns its key once; `/.well-known/x402`, the Bazaar extension and a PNG icon.
- **AWS** (CO-169, "Also an MCP server listing"): an Agentic Commerce product by x402 for data packs and compute credit, and a SaaS "MCP server" listing billed through AWS's dimensions only. The Team month stays on our own x402. The owner registers as a seller, and counsel checks AWS's one-year audit-log rule first.
- **Every marketplace, with and without x402** (CO-170), in §51.26's table, with the marketplace report's phases A to E and the copy rules for listings.
- **The registry name** (CO-171, "New name io.github.urnetwork/mcp (Recommended)"): done. The repository is `urnetwork/mcp`, and `io.github.urnetwork/registry` is deprecated.
- **`ur` in Docker** (CO-166): a sandboxed `bringyour/ur` option beside the install script, wherever the install is shown.
- **Server time for contract deadlines** (CO-174, "Server-clock offset + tell the user"): the SDK judges deadlines by an offset from the platform's signed timestamps. A clock off by more than a few minutes is named, with the fix, in every app, in `ur` and in MCP answers (`clock_skew`), never as "Can't reach URnetwork". Agents and the MCP enclave fail the same way on a skewed host.
- **ur.io** (UI-89 to UI-95):
  - `/mcp`, with the approved H1 "Give your agent its own privacy", its subline, and the guardrails and reach lines;
  - "MCP enclave" defined, never "private MCP", never "truly";
  - "Encrypted Client Hello (ECH)" spelled out and explained under the hood: split mode, with no redirect the client sees;
  - sections for features not live yet shown now, labeled "(beta)", on `/mcp`, `/cli` and the agent versions of /, /products and /cli; the label comes off at launch, claims stay within the design, and the human page carries every beta section its agent version shows (UI-96, Q-AG-34, "Show with \"(beta)\" labels");
  - `/mcp` stays the agents page: at launch `/agents` redirects to it permanently, its install recipes moved into `/mcp` or its docs first (UI-97, Q-AG-35, "/mcp is the page; /agents redirects (Recommended)");
  - the enclave's benefits: private inference for less, with no figures until the bench; services on the internet; the DNS zone (CO-172); mail; fixes from feedback, which URnetwork's team reads;
  - agent mode at the same URLs: markdown for curl, minimal HTML for browsers, crawlers always getting the page, nothing logged;
  - "View for: Humans · Agents" in the footer;
  - agent versions of /, /products, /cli and /mcp;
  - the home band's count of MCP enclaves ever created.
- **The designer's, proposed** (no owner answer needed): the catalog's -32011 answer wire and the `mcp:enclave` scope, as tracks B and C built them; the review and fix-check wire; the bootstrap's 202, 503 and 421 answers and its certificate cache.

Open for the owner, none blocking a build:
- Q-AG-30: the registry keywords.
- Q-AG-31: Zapier's Fetch URL action.
- Q-AG-32: paying any directory.
- Q-AG-33: Anthropic's crypto exception.

## Read first

1. DESIGN-MCP.md's preamble, Summary and "When it lands".
2. §51.4 to §51.8: the modes and the catalog, sign-up and keys, agent-only networks, the MCP enclave, the Team plan and x402.
3. §51.9 and §51.10: the endpoint, the handoff, the plain front, the stdio bridge and ECH split mode.
4. §51.11 to §51.16: sidecar's Harness as a subagent, the hand-off and the Team share, usage, local mode and the egress, who gets it, the pages, and who sees what.
5. §51.18 and §51.19: D-AG-1 to D-AG-41, Q-AG-1 to Q-AG-36.
6. §51.22 to §51.28, the targets since the merge: the on-demand start, agent mode and `/mcp`'s words, agent ratings, listing-safe mode and the 402 before sign-in, the listings, the home band and server time, and §51.28's status of each.
7. Its change items 1 to 71, in DESIGN-COMPUTE.md, DESIGN.md, HANDOFF.md, DESIGN-DEFER.md and FEEDBACK-SYSTEM.md, and its DESIGN-UI.md items 1 to 11.
8. Its Tests: AGENT-1 to AGENT-40, and BOT-6 and ATTACH-6 as they change at the fold. These are the end-to-end tests your code has to pass.
9. Background: connect/ECH.md (the platform edge's ECH, its keys, `echctl` and the owner's steps), server LBALT.md (the lbs' front), mmm/dop-plan/no-logs-switch-plan.md (Wording A), and the marketplace report (mmm/reports/Agent marketplace listings for URnetwork.md).

## Build this

| # | What | In the design | In the code | Milestone | Status, 2026-12-18 |
|---|---|---|---|---|---|
| 1 | Team billing ahead of the rest of M6: the Team plan, its Stripe and store products as today, its x402 SKUs (a Team month, a further seat's month), and the network marked Team. A Team bought by x402 is prepaid: no subscription, no post-paid credit line, no usage billing; the lapse rule | §51.8; D-AG-9, D-AG-10; items 40 to 46 | server: the Team subscription (DESIGN §20.9), the x402 SKU list and `/x402/purchase`, `config/<env>/stripe.yml` unchanged | M4 | built on a branch, in part: server `feat/agents-accounts-1218` (0c5ff8e06, 931ee98bc): the x402 Team month and seat SKUs, the prepaid period, the renewal notice and the lapse's 24 hours; the Stripe and store Team plan and the in-place Team conversion wait for server's sidecar branch |
| 2 | Agent sign-up: `wallet_auth` and seedphrase sign-up for agents, the `agent_only` flag, the paid sign-up's own daily budget past the per-source limit; `ur signup --agent` | §51.5; D-AG-2 | server: `POST /auth/network-create` (model/network_model.go); sidecar: the CLI | M4 | built on a branch: server 931ee98bc (`agent: true`, `agent_payment`, the paid budget and its panel); sidecar `feat/agents-accounts-1218` 2769245d9 (`ur signup --agent`); connect c0383968 (the API spec) |
| 3 | Agent keys: name, caps in dollars and GiB, locations, expiry, one-switch revoke, payment cap up to $100; OAuth `client_credentials` for a confidential client bound to the key; one key for `ur`, the hosted MCP and the egress; ur.io/app's Account › Agent keys | §51.5; D-AG-3 | server: `POST /account/api-key`, server/oauth; ur.io/app | M4 | built on a branch, server side: server 931ee98bc (caps, locations, expiry, revoke, payment cap, `client_credentials`); ur.io/app's Agent keys screen not started |
| 4 | The egress: `bringyour/egress` on Docker Hub, `@urnetwork/egress` on npm, `urnetwork-sdk` on PyPI; HTTP and SOCKS5 on localhost, signed in with an agent key; signed and released through factury | §51.13; D-AG-20 | sdk, build, factury's release | M4 | built on a branch: sdk `feat/agent-egress-1218` 9c096059; factury `feat/agent-egress-release-1218` ca65ade07, a draft recipe; not released (the owner's Docker Hub and npm accounts) |
| 5 | One catalog: the hosted and local catalogs generated from one source; `needs_enclave` and `not_available_yet` answers; the control-plane tools on `mcp.bringyour.com` by the catalog's names | §51.4; D-AG-1; items 14 to 17 | sidecar: mcp/catalog.go; server: server/mcp | M11; server main now | built on a branch: sidecar `feat/agents-catalog-1218` d76f5e56e (`mcp/catalog.json`, the -32011 answers, the placeholders); server `feat/agents-catalog-1218` b33820477 (behind `mcp.yml`'s `catalog` gate, with `proxy_create` and `proxy_release`) |
| 6 | The connected harness: user-facing strings, `ur`'s output and the skill say "connected harness" | §51.13; D-AG-19; DESIGN-UI item 4 | the localizations, `ur`, urnetwork/skill | M3 | built on a branch: sidecar 3df62fe4b; localizations and urnetwork/mcp `feat/connected-harness-1218` (b818314; 809737d, held until the gate is on and `ur` is signed) |
| 7 | The Team share of harness models and model servers: the member's grant, naming the login's kind, with the vendor-terms notice; offers to granted Team members' agents; never across Teams; `harness_models` in the MCP enclave | §51.11; D-AG-17; items 2, 14 | sidecar: the attached-session offers (mcp/, §7.12's daemon side) and DESIGN §8's grants | M11 | not started (waits on the second pass's run tools and DESIGN §8's grants) |
| 8 | x402 compute credit and the inline 402: lots of market `x402` in $5 steps, unique by settlement id; HTTP 402 with the smallest covering offer within the key's cap, on the hosted MCP and the enclave's endpoint; `paused` under the chains stop | §51.8; D-AG-10; items 4 to 6, 18 | server: the x402 controller; computeservice's ledger (§48.8's x402 market) | M12a | built on a branch, server side: server 931ee98bc (`compute_credit_<N>`, the smallest covering offer, the 402); the ledger's lot waits on the compute ledger (entry 23) |
| 9 | Usage: `usage` and `GET api/account/usage`, per key per day, counts only; the key id on charges and lots; per-key day rollups, 400 days | §51.12; D-AG-18; items 16, 32 | computeservice, server, metadata_list.yml | M12a | built on a branch, server side: server 931ee98bc (`GET /account/usage`, per-key day rows kept 400 days); the MCP `usage` handler not registered yet |
| 10 | The system label `mcp` in every network zone, refused to members; `tls/mcp` for the MCP enclave alone | §51.9; D-AG-15; items 34, 35, 38 | dns and tlsedge (DESIGN §12.7, §13.7) | M5 | in part: the enclave's audience check on a branch (sidecar `mcp-enclave-c-1218` a3e53c4ab); the zone's refusal of `mcp` in dns and tlsedge not started |
| 11 | The MCP enclave: an agents' enclave image profile with `ur mcp` over streamable HTTP at `mcp.<net>.<root>`, OAuth tokens audience-bound to it, the `ur` tool at the catalog's tiers, the Harness, one per network; the TLS key made inside and bound in the evidence; `team_required`; idle stop and keeper wake for networks with a person; K-141's wake wait; on Cathedral as offered too, `enclave:cathedral`'s disclosure first and its card saying URnetwork and Cathedral can run commands inside | §51.7; D-AG-7, D-AG-8; items 7 to 13, 19, 29 | computeservice's orchestrator, the enclave image, the sidecar's TLS front (DESIGN §13.7) | M14 | built on branches, on interfaces: server `mcp-enclave-c-1218` b3d6f5ed1 (the enclave tools, `team_required`, provider choice, the `mcp:enclave` scope); sidecar a3e53c4ab (`mcpenclave/`); the image profile, the orchestrator's wiring and K-141 not started |
| 12 | Agent-only networks: birth in the MCP enclave (Genesis, keys and recovery code made inside), its authority until a person attaches, make-before-break replacement, no idle stop, recovery by code; a person attaching; `disclosure_ack` and `approval_answer` | §51.6; D-AG-4 to D-AG-6 | the enclave bootstrap, sidecar's enrollment and config authority (DESIGN §5, §7.9) | M14 | built on a branch, on interfaces: sidecar a3e53c4ab; the enclave bootstrap's wiring not started |
| 13 | The endpoint: `mcp.bringyour.com`'s sign-in, `enclave_create`, `enclave_status` and `enclave_stop`; the 307 handoff with protected-resource metadata; the plain front behind G-MCP-front | §51.9; D-AG-11, D-AG-12 | server: server/mcp | M14; the plain front after counsel | built on a branch: server b3d6f5ed1 (the 307 handoff; the plain front behind G-MCP-front, closed) |
| 14 | ECH split mode: the enclave key set made by `echctl` with `--public-name=mcp.bringyour.com`; the split step in the lbs' front before the SNI routing (open the outer hello with crypto/hpke, rebuild the inner hello, forward it unread to tlsedge; HelloRetryRequest; retry configs; alert on an unknown inner name); HTTPS records for every enclave endpoint | §51.10; D-AG-13, D-AG-14; items 31, 33 to 39, 48 | server: `nginx/` (beside `nginx/ech.go`), `echctl`; warp: `warpctl dns`; vault `main/ech/` | M14, behind G-ECH-enclave | built on a branch: server `mcp-enclave-c-1218` 0f2bd8aa0 (`nginx/ech_split.go`, `echctl`'s enclave set, lbalt panels 40 and 41), behind G-ECH-enclave, closed; the keys and records are owner steps |
| 15 | `ur mcp --enclave <net>`: ECH dial with Go's `EncryptedClientHelloConfigList`, the evidence fetched and checked against the published measurement, the certificate's key compared, then the session carried | §51.9; D-AG-11 | sidecar: mcp/, the CLI | M14 | built on a branch, on interfaces: sidecar `feat/agents-catalog-1218` fd995f124; it answers `not_available_yet` until its parts are installed |
| 16 | The hand-off to the enclave's Harness: `harness_run` with `on: "enclave"` and a model, on a granted model server or a Team member's harness model; progress, approvals and the result on the same session | §51.11; D-AG-16; items 3, 15 | sidecar: the Harness (§7.10), mcp/ | M14 | built on a branch, on interfaces: sidecar a3e53c4ab (the hand-off to the enclave's Harness) |
| 17 | The pages: the split-mode privacy page with its claims check against §51.16, the local `ur` MCP page with its generated tool table, and `ur.io/mcp`, first named `/agent-beta` (noindex, out of the sitemap, linked from `/agents`, sections by gate), each through the docs corpus's allowlist and crib or the guardrails' sign-off | §51.15; D-AG-22; DESIGN-UI items 2 and 3 | mmm: ur.io/docs, ur.io/react, the Astro shells, the sitemap generator | M13a | built on a branch: mmm `feat/agent-beta-pages-1218` (80e4ffeb1, 9d74169ba, b5c8bba5b, 5695e3d54): `/mcp`, renamed from `/agent-beta`, and the two docs pages held in `docs/drafts` with their checks |
| 18 | Open by feature gate: each agent feature behind its `config/<env>/sidecar.yml` gate, with no beta flag; per-key rate limits and the abuse controls | §51.14; D-AG-21 | config, server, sidecar | with each feature | in part: server's `mcp.yml` `catalog` gate (b33820477) and each track's gates, all closed; the gate names in `config/<env>/sidecar.yml` not set (the owner's) |
| 19 | Sidecar's Harness as a subagent: `harness_run` with `harness: "ur"` from the local `ur mcp`, on this device (W, the run tainted), another device or the enclave (O, kind 24); any model the network can use, charged to the session agent's budget; never a model the asking session offers; `Harness.SubagentDepthMax`, default 2; the run's record naming the asking session | §51.11; D-AG-24; items 3, 49 to 51 | sidecar: mcp/ (the run tools), the Harness's run start, §7.10's remote Harness | M11; other devices and the enclave M14 | built on a branch: sidecar 9f52a38c9 (the admission); the run tools wait on the second pass |
| 20 | The on-demand start: the HTTPS record for every network's `mcp` name at its creation; the bootstrap at the front, its certificate cache and its route switch; the api's start by payment; the issuer; `ur mcp --enclave` sending only the payment to the bootstrap; K-142 | §51.22; D-AG-25; items 57 to 60, 64 to 67 | server: `nginx/` (the front), server/mcp, the api; warp: `warpctl dns`; sidecar: mcpbridge | M14, behind G-ECH-enclave and G-MCP-bootstrap | built on a branch: server `mcp-enclave-c-1218` 658c4ef6f (the bootstrap, the cache, the switch, on interfaces); the record at creation, the issuer, the api side and the bridge's handling not started |
| 21 | Never UR Pro for agents: the sign-up's payment, the order of offers, `/.well-known/x402`; SKILL.md and agents.md; and `fetch`'s 402 (CO-175): at the free plan's proxy cap the limit in plain words, then the Team month by x402 once its SKU ships; data packs by x402 when out of data; no x402 for a listing-safe client | §51.8; D-AG-26, D-AG-39; items 56, 68 | server; urnetwork/mcp; mmm | M4, on server main | built on a branch for the sign-up and the offers (931ee98bc); SKILL.md done (urnetwork/mcp 24f28c6); `fetch`'s 402 in progress in track A; agents.md not started |
| 22 | Listing-safe mode: the allowlist by client id, the store client's server with no payment anywhere, plain words at a limit, the bootstrap's plain 402 | §51.25; D-AG-28 | server: server/mcp, server/oauth, `config/<env>/mcp_listing.yml` | M4, on server main | built on a branch: server `feat/agents-accounts-1218` 6c8c22885 |
| 23 | A 402 before sign-in: an unauthenticated purchase answers 402; paying makes an agent-only network bound to the wallet, its key returned once; `/.well-known/x402`, the Bazaar extension, a PNG icon | §51.25; D-AG-29 | server: the x402 controller and a discovery route | M4, on server main | not started (the paid sign-up's 402 through `/auth/network-create` is on the branch, 931ee98bc) |
| 24 | Agent ratings: `support_send`'s `review` and `rating`, the one `fix_check`, FB's fields; no public review asked anywhere | §51.24; D-AG-27; items 53 to 55 | sidecar: the support skill (§28); FB | M13b | the guard built on a branch (sidecar 3df62fe4b); the rest not started |
| 25 | Agent mode: the agent version at the page's URL, markdown or minimal HTML, crawlers always the page, nothing logged; agent versions of /, /products, /cli and /mcp; the footer selector | §51.23; D-AG-32; DESIGN-UI items 5, 6, 9 | mmm: nginx, ur.io's Astro build, the Footer | M13a | built on a branch (mmm 6afe76471, 5abb18df0, cae91510d); agent-buyer versions of /, /products and /cli not started beyond mmm/agentview's drafts; the Cloudflare cache rule is the owner's |
| 26 | `/mcp`'s words: the approved lines, the definition, ECH spelled out and under the hood, the benefits; sections not yet live shown labeled "(beta)" on `/mcp`, `/cli` and the agent versions, the label off at launch (UI-96); at launch `/agents` redirecting permanently to `/mcp`, its recipes moved first (UI-97) | §51.15, §51.23; D-AG-33, D-AG-40, D-AG-41; DESIGN-UI items 2, 3, 7, 10 | mmm: ur.io/react's mcpPage data and McpPage | M13a | built on a branch (80e4ffeb1, 9d74169ba); every line but the four approved ones awaits the owner; the "(beta)" labels not started (the branch hides those sections by gate); the redirect waits for launch |
| 27 | `bringyour/ur`: the image, its release by factury, both installs shown | §51.13; D-AG-34; DESIGN-UI item 7 | sidecar `docker/ur`; factury; mmm | M3 | built on a branch: sidecar `feat/ur-docker-image-1218` e32b09722, factury's draft recipe; not pushed; the CLI page not started |
| 28 | The home band's count of MCP enclaves ever created: the orchestrator's counter, its Grafana panel, the stats feed's field, the generator and the band | §51.27; D-AG-35; DESIGN-UI item 8 | server; grafana; mmm | M14 | not started |
| 29 | Server time for contract deadlines: the SDK's offset from signed timestamps; the apps' clock message on every platform; `ur status`, `ur doctor` and MCP's `clock_skew`; the enclave's daemon | §51.27; D-AG-36; DESIGN-UI item 11 | sdk, connect, apple, android, windows, linux, ur.io /app, localizations; sidecar | M4, on sdk main | not started |
| 30 | The listings: §51.26's table and the report's phases A to E; AWS's two listings | §51.26; D-AG-30, D-AG-31 | urnetwork/mcp, factury, mmm, server; the owner's accounts | by phase | A1 done but for factury's `mcp` channel; A2 and A3 in part (SKILL.md, README and PNG logo in urnetwork/mcp 24f28c6); B2 and B4 done (24f28c6); B6 pending; C1 and D1 built on branches; the rest not started |
| 31 | The catalog's -32011 answer wire and the `mcp:enclave` scope | §51.4; D-AG-37, D-AG-38 | sidecar mcp/; server/mcp, server/oauth | with items 5 and 11 | built on branches (sidecar d76f5e56e, server b33820477; server b3d6f5ed1) |

**The order:**
1. On server main first, outside this entry (CO-154): run the MCP x402 path end to end, fix the stale docs, republish the MCP Registry entry (done 2026-12-18, as `io.github.urnetwork/mcp`). Then, on server main ahead of M4 where they can go: items 21 to 23 (never UR Pro for agents, listing-safe mode, the 402 before sign-in), and item 29 on sdk main.
2. Items 1 to 4 with M4. Item 1 before anything that sells an MCP enclave.
3. Item 6 with M3, item 10 with M5.
4. Items 5 and 7 with M11.
5. Items 8 and 9 with M12a, after entry 23's ledger. Item 19 on this device with M11.
6. Item 17 with M13a, each section shown as its feature goes live.
7. Items 11 to 16 with M14: 11 first, then 13 and 15, then 12 and 16 with item 19's remote legs, then 14 as G-ECH-enclave allows.
8. Item 18 with each feature.
9. Since the merge: item 27 with M3; items 21 to 23 and 29 with M4 where server main hasn't taken them; items 25 and 26 with M13a; item 24 with M13b's support skill; items 20 and 28 with M14, item 20 after 11 and 14 and behind G-MCP-bootstrap; item 31 with items 5 and 11; item 30 by the report's phases, C1 needing item 22 deployed and D2 needing item 23.

Each milestone's exit adds its AGENT tests passing. M14's exit adds the end-to-end case in DESIGN-MCP.md's change item 19: a self-signed-up agent with no other device, paying only by x402, runs its MCP enclave through every surface, no content key leaving it. Change item 59 adds two more exits: at M4, a store client's session shows no x402 and a purchase with no sign-in answers 402; at M14, a first request at a network's own address is answered 402 by the front and the next connection ends inside the enclave.

## What follows the current documents until the fold

- DESIGN-COMPUTE.md, DESIGN.md and DESIGN-UI.md stay as they are until the second pass folds DESIGN-MCP.md in. Build these parts from DESIGN-MCP.md, as DESIGN-SECOND-PASS.md's entries 10, 17, 23 and 25 are built.
- Where they disagree, DESIGN-MCP.md governs these points alone:
  - DESIGN's owner directive, for the plain front only; §2.8's rows the entry adds;
  - §7.12's and §15.2's own-devices rule for harness models, widened within a Team; §15.2's `harness_run` for `harness: "ur"`;
  - §9.10's Agent row and §48.8's "No agent buys anything else", for an agent-only network;
  - R-ENC-6 and R-ENC-11, for an agent-only network's first MCP enclave; CO-143's Cathedral exception, for MCP enclaves;
  - §12.7's refused HTTPS records and owners, §13.2's R-TLS-5, §13.7's control panels and D-TLS-10, for enclave endpoints and the `mcp` label;
  - §23.4's and HANDOFF.md §6's placement of "Team billed".
  - Since the merge:
    - R-TLS-11 and D-TLS-10, for the front's bootstrap at a network's `mcp` name before its enclave runs;
    - §48.8's and §9.10's agent purchases, never the Pro month;
    - §28.4's `support_send`, with `review`, `rating`, `fix_check` and `worked`;
    - FB section 4's hints;
    - §9.9's inline 402, which a store client in listing-safe mode never gets.
- Everything else follows the current documents.

## What waits, and on whom

- **The ECH keys and records** (G-ECH-enclave): connect/ECH.md §8's owner steps, for the enclave set, and publishing HTTPS records. The platform edge's own set is still unpublished (steps 5b and 6). Until both are live, enclave endpoints use SNI passthrough, the name visible on the path, and the docs say so.
- **Team billing** (item 1), before any MCP enclave sells.
- **x402 compute credit** (item 8), on entry 23's ledger, and the MCP x402 path's end-to-end run on server main.
- **An enclave provider under R-ENC-10.** Networks with a person can use their own cloud. Agent-only networks start on Cathedral as offered, with its disclosure (CO-161), and move to a provider whose incarnations attest one by one once one passes its gate.
- **The docs corpus's process**: the allowlist and the crib (mmm/ur.io/docs) for both docs pages.
- **Counsel**: the plain front's disclosure (G-MCP-front) and the usage wording, with the no-logs switch (mmm/dop-plan/no-logs-switch-plan.md and its counsel brief).
- **The `ur` install**: a signed release (`release_signer` in install.sh, `latest.json` published) before the local docs page can say "one line".
- **Since the merge, the owner's steps:**
  - G-MCP-bootstrap: counsel on the front ending TLS for a network's name before its enclave runs, and a plan for issuing its certificates within the certificate authority's rate limits (Let's Encrypt: 50 new certificates per registered domain a week);
  - a Cloudflare Cache Rule that bypasses the cache for agent-mode requests;
  - the Docker Hub and npm accounts for `bringyour/egress`, `bringyour/ur` and `@urnetwork/egress`;
  - the gate names in `config/<env>/sidecar.yml`;
  - an AWS seller registration (a W-9 or W-8, and a USD bank account), after counsel reconciles AWS's one-year audit-log rule with the no-logs wording;
  - a funded payer wallet for one real mainnet settlement per x402 route;
  - the paid accounts and verified organizations each store asks for;
  - approval, word for word, of every line on `/mcp` but the four approved, the agent versions' drafts, the footer selector's labels and the listings' copy (G13).
- **Nothing waits on the second pass's merge any more** (CO-179, 2026-12-19: "Keep building DESIGN-MCP.md against the sidecar branches. The sidecar branches are mostly landed."). The parts that waited on it are built on branches cut from each repository's `sidecar` branch (sidecar's own from main, which holds it): tracks E, H and P, named in DESIGN-MCP.md §51.29. The parts on server main ahead of M4 stay on main-based branches. Nothing merges into a `sidecar` branch or main without the owner's OK.

## What's open

Every question of the plan is answered, Q5's pricing included ("Same prices over x402"), and so are the drafting's five: Q-AG-22 ("Yes, with disclosure", CO-161) and Q-AG-18 to Q-AG-21, each as recommended (CO-162). Since the merge the owner answered Q-AG-23 to Q-AG-29 and Q-AG-34 to Q-AG-36.

Four are open for the owner. None blocks a build (§51.19):
- **Q-AG-30:** the registry keywords and topics.
- **Q-AG-31:** Zapier's Fetch URL action. *Recommended:* no.
- **Q-AG-32:** paying any directory. *Recommended:* no.
- **Q-AG-33:** asking Anthropic for a written crypto exception. *Recommended:* optional, after the connector's submission.

The rules marked "(proposed)" are the designer's and need no owner answer:
- the 24 hours a running MCP enclave keeps after an x402 Team month lapses (§51.8);
- the catalog's -32011 wire and the `mcp:enclave` scope (§51.4);
- the review and fix-check wire (§51.24);
- the bootstrap's 403 on a refused start, its certificates and K-142 (§51.22);
- a retried no-sign-in settlement's single key (§51.25);
- the count's metric name (§51.27);
- the clock threshold's 5 minutes (§51.27).

## The tests

AGENT-1 to AGENT-40 (twenty-seven P0, thirteen P1) gate v1, on fakes: AGENT-38 at M3; AGENT-1 to AGENT-3, AGENT-24, AGENT-25 and AGENT-32 to AGENT-34 at M4; AGENT-15, AGENT-18, AGENT-19, AGENT-28 and AGENT-30 at M11; AGENT-5 and AGENT-20 at M12a; AGENT-21 to AGENT-23, AGENT-36, AGENT-37 and AGENT-40 at M13a; AGENT-35 at M13b; the rest at M14. AGENT-31 to AGENT-40 test the targets since the merge; CO-174's server time is tested in the SDK's and the apps' own suites. [DESIGN-MCP.md's Tests section](DESIGN-MCP.md#tests) indexes them and lists what the harness needs (a fake x402 facilitator, a test ECH front, scripted MCP clients with and without ECH and redirects, a recorded Claude Code session running `ur mcp`, recorders at the front, tlsedge and api). No test moves real money, publishes a record, contacts a provider or signs with a production key. At the fold, BOT-6's holds and ATTACH-6's step 1 change for the Team share.

## Rules that are easy to miss

- **The claim's gate** (DESIGN-MCP.md §51.29; CO-176, CO-178). Until `ur-enclave` builds reproducibly and each release's measurement is in a public append-only log, both after launch, nothing user-facing says an MCP enclave's privacy can be verified, or cites the Cure53 audit for it. Copy describes the enclave by what it is: where it runs, and on Cathedral that URnetwork and Cathedral can run commands inside. Agent-only networks are sold as egress plus wallet sign-up (CO-177).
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
- **The 13 growth guardrails** (mmm/GROWTH-GUARDRAILS.md, G1 to G13) are signed off, with a dated line, before `/mcp` launches and before any launch of the track.
- **A feature that isn't live is labeled "(beta)"** on `/mcp`, `/cli` and the agent versions, read from its gate at build, and the label comes off when it launches (UI-96). A beta section claims only what the design supports, and every beta section an agent version shows is on its human page too.
- **`/agents` redirects to `/mcp` at launch,** permanently, after its install recipes move into `/mcp` or its docs (UI-97).
- **Agents stay in the footer** (UI-1, Q-UI-1).
- **Agents never buy UR Pro.** Every offer an agent sees is a Team month, data packs or compute credit, by x402. `fetch`'s 402 at the free plan's proxy cap names the limit in plain words until the Team SKU ships, then offers the Team month; out of data it offers data packs (CO-175).
- **Never ask an agent for a public review.** Ratings go through `support_send`, privately, and "did the fix work?" is asked once.
- **A store client sees no x402.** Listing-safe mode is chosen by the OAuth client's id on the allowlist, never by user agent, and every other client keeps the inline 402.
- **The bootstrap answers payment only.** Before a network's enclave runs, the front ends TLS for its `mcp` name but reads no body, serves no MCP and never carries a recovery code. `ur mcp --enclave` sends only the payment until it has checked the attestation.
- **Search crawlers always get the page.** Agent mode is for `Accept: text/markdown` and the user-triggered agents. Its versions carry no claim their page doesn't, and no agent request is logged.
- **"MCP enclave", never "private MCP".** "Truly" is never printed. The first mention of ECH on a page reads "Encrypted Client Hello (ECH)".
- **A skewed clock is named.** Deadlines are judged on server time, and a clock off by minutes is reported as the clock, never as "Can't reach URnetwork".
