# MCP and agents: the full sidecar through MCP

The owner, 2026-12-18: "instead of writing these ammendments to DESIGN-SECOND-PASS.md, please write them to sidecar/DESIGN-MCP.md" (CO-159).

**What this is.** The design of the agent track: agents as URnetwork's customers, with or without a person, and the whole sidecar available through MCP (CO-146), locally under any connected harness and hosted through a network's MCP enclave. All of it is v1 scope (CO-156: "i want this full new spec done for v1").

**How it relates to the other documents.** It amends [DESIGN.md](DESIGN.md), [DESIGN-COMPUTE.md](DESIGN-COMPUTE.md), [DESIGN-UI.md](DESIGN-UI.md), [HANDOFF.md](HANDOFF.md), [DESIGN-DEFER.md](DESIGN-DEFER.md) and [INTEGRATION.md](INTEGRATION.md) section 10, as an entry of [DESIGN-SECOND-PASS.md](DESIGN-SECOND-PASS.md) does, and is written in that file's entry format ("How to read an entry"). It was drafted as that file's entry 31 and moved here by CO-159.
- Its design text becomes DESIGN-COMPUTE.md §51 ("To become DESIGN-COMPUTE.md §51", below).
- Its numbered changes ("Changes to the current text") are applied when it is folded in, in one commit, as DESIGN-SECOND-PASS.md's "Folding an entry in" says: with the second pass, after that file's entry 30. Its body here then becomes one line naming the fold.
- Until then the current documents stand, and the parts [AGENTS-HANDOFF.md](AGENTS-HANDOFF.md) names are built from this file, as the second pass's entries built before the merge are.
- It quotes the current documents as DESIGN-SECOND-PASS.md's entries 1 to 30 leave them, and says where one of them changes the same text. Here "entry N" always means that file's entry N.
- Its IDs continue the current documents' series: CO-146 to CO-162, UI-86 to UI-88 and K-141. Its own series are R-AG, D-AG, Q-AG and the AGENT tests.

**Its tests.** AGENT-1 to AGENT-30 are indexed in this file's [Tests](#tests) section, with what the harness needs and their order. INTEGRATION-SECOND-PASS.md doesn't list them. At the fold they go into INTEGRATION.md section 10, after NOTICE.

**Its implementer's note** is [AGENTS-HANDOFF.md](AGENTS-HANDOFF.md). HANDOFF.md §11 links both.

## Contents

- [The owner's words](#the-owners-words)
- [Summary](#summary)
- [When it lands](#when-it-lands)
- [To become DESIGN-COMPUTE.md §51](#to-become-design-computemd-51)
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

> UI-86: "The ur.io /agents page needs to adjust to the new full mcp teams private enclave spec" (2026-12-18)

> UI-87: Answered Q-AG-12, when the new page publishes: "Build behind a flag (Recommended)", then "just call it /agent-beta and we update the route when the features launch" (2026-12-18)

> UI-88: Answered where /agent-beta is found before launch: "Noindex, linked from /agents (Recommended)" (2026-12-18)

The track was planned in mmm/SIDECAR-AGENTS.md on 2026-12-18 from outside advice to sell sidecar to agents. The plan's questions were asked one at a time, each with a recommendation; the answers above settle all of them. Its first stage, the server-main fixes (the MCP x402 path run end to end, the stale docs and the MCP Registry republish), ships separately on server main and mmm, outside this entry (CO-154's "fixes now").

**Status.** Drafted 2026-12-18; every question of the plan decided (CO-146 to CO-158, UI-86 to UI-88), then CO-159 to CO-162. **v1 scope** (CO-156): the whole track is built for v1, beside M6 and M10 and with M14's enclaves, as 51.21 says, and Team billing lands ahead of the rest of M6. The owner has answered all five questions the drafting found where the decided track meets an earlier rule (51.19): Q-AG-22 (CO-161), and Q-AG-18 to Q-AG-21, each as recommended (CO-162). No question is open. It depends on the ECH keys and records that are not yet live (connect/ECH.md §8), on Team billing, on x402 compute credit, on an enclave provider under R-ENC-10, on the docs corpus's publication process, and on counsel's review of the no-logs and plain-front disclosures. [AGENTS-HANDOFF.md](AGENTS-HANDOFF.md) is the implementer's note.

IDs: CO-146 to CO-162 follow DESIGN-SECOND-PASS.md entry 30's CO-145, and UI-86 to UI-88 follow entry 23's UI-85, both checked on 2026-12-18 against origin/main, origin/sidecar, every remote branch and every local worktree of the sidecar repo, none of which uses them. The plan's questions keep their numbers as Q-AG-1 to Q-AG-17 (its Q1 and Q2 are Q-AG-1 and Q-AG-2; its Q4 to Q8 are Q-AG-13 to Q-AG-17); the drafting's own are Q-AG-18 to Q-AG-22. Requirements are R-AG, decisions D-AG and tests AGENT.

## Summary

**The goal** (CO-146). The full sidecar is available through MCP, in two modes with one catalog (CO-147):
- **Local:** `ur mcp` under any agent harness, a **connected harness** (CO-153), with sidecar as the agent's orchestrator and the whole catalog.
- **Hosted:** `mcp.bringyour.com`, with no install. It spins up an **MCP enclave** for the agent's network and runs `ur` commands in it (CO-149). The MCP enclave is a sidecar enclave (§11) whose daemon serves the whole catalog over MCP's HTTP transport, storage, mail, the TLS edge, IP routing, the audit and a remote harness among them, and its keys never leave it.

**An agent runs by itself** (CO-148). It signs itself up with its own wallet key and mints its own scoped key, with no person (Q-AG-3: free under the per-source limit, and a paid sign-up skips it). A person may attach its network later, but never has to. An agent-only network is born in its MCP enclave, which makes the network's keys; anyone can check that enclave's attestation against the published image measurement (Q-AG-5).

**Paid entirely over x402** (CO-150). An MCP enclave runs only on a Team plan. An agent-only network is a Team of one, its agent's account its Owner, and buys its Team month and its compute credit by x402 at the design's prices (Q-AG-14): the Team month at UI-16's price, and credit in §48.7's $5 steps. Credit is prepaid; when it runs short, any call answers 402 inline with the top-up, the agent's x402 client pays, and the call is retried (Q-AG-8). Team billing lands ahead of the rest of M6 for this.

**Private by ECH split mode** (CO-151). `mcp.bringyour.com` is the canonical address and the ECH public name. A client that speaks ECH reaches the enclave at `mcp.<net>.ur.network` inside an encrypted ClientHello: an observer sees only `mcp.bringyour.com`; our front decrypts only the inner ClientHello, learns the network's name, and forwards the connection still encrypted; TLS ends inside the enclave, under a certificate whose key was made there and is bound in its attestation. Every enclave endpoint gets the same. A client without ECH follows a handoff to `mcp.<net>.ur.network` by SNI passthrough, or, where it can't, a plain front that reads the session, which the privacy pages disclose (Q-AG-10). `ur mcp --enclave <net>`, a one-line stdio bridge for any harness, speaks ECH and checks the enclave's attestation itself. A ur.io docs page says exactly what each party sees (CO-152). An MCP enclave may also run on Cathedral as offered, with its disclosure (CO-161), where split mode's promise doesn't hold, and the docs say so.

**Private models** (CO-149, CO-155). A connected harness, or any MCP client, hands a task to the MCP enclave's own Harness, which runs it on the private model named: a granted model server, a Team member's connected-harness model by that member's grant, or later an enclave model. Within a Team, by the member's own grant, never across Teams, and never resold (Q-AG-6).

**Sidecar's Harness as a subagent** (CO-160). Through the local `ur mcp`, any connected harness hands a task to sidecar's own Harness as it would to a subagent of its own, on the models and enclaves the network can use, the MCP enclave's Harness and private models included, and gets its progress, approvals and result back, with steer and stop.

**Around it.** Usage per key per day, counts only (Q-AG-13). A one-line local egress for agents without `ur`: `bringyour/egress` on Docker Hub, `npx @urnetwork/egress` and the pip SDK (Q-AG-16, CO-157). The agent track is open by feature gate, not the Burner and Bot waitlist (Q-AG-17). Docs for the local `ur` MCP under any harness (CO-153). A new agents page built at `ur.io/agent-beta`, noindex and linked from `/agents`, which it replaces when the features launch (UI-86 to UI-88).

**What it keeps.** No traffic logs: usage is counts, never sites, content or DNS. The server never stores a user's IP. No content key outside a device or an enclave. The plain front logs no content and goes to counsel with the no-logs switch. No superlatives, no earnings figures.

## When it lands

In v1 (CO-156), as 51.21 places each part: Team billing at M4, ahead of the rest of M6; agent sign-up, agent keys and the local egress at M4 with the agent-reach slice; the connected harness's wording and docs with M3's `ur install` and M11's harness models; sidecar's Harness as a subagent with M11, on other devices and the enclave with M14; x402 compute credit and the inline 402 with M12a; the MCP enclave, ECH split mode, born-in-enclave networks and the hand-off into the enclave's Harness with M14; the pages with M13a's site. It folds in with the second pass, after DESIGN-SECOND-PASS.md's entry 30 (see the preamble). It quotes the current documents as that file's entries 1 to 30 leave them, and says where one of them changes the same text.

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
| R-AG-5 | An MCP enclave runs only on a network with a Team plan, and can be started and run entirely over x402 | CO-150 |
| R-AG-6 | x402 buys prepaid compute credit, and a short balance answers 402 inline with the top-up | CO-150; Q-AG-8 |
| R-AG-7 | `mcp.bringyour.com` is the canonical address; it fronts the network's MCP enclave and hands off to `mcp.<net>.<root>` where the client can follow | CO-151 |
| R-AG-8 | Every enclave endpoint is reached by ECH split mode, `mcp.bringyour.com` its public name, TLS ending inside the enclave | CO-151 |
| R-AG-9 | A session the plain front serves is disclosed as readable there; the front keeps no content | Q-AG-10 |
| R-AG-10 | A ur.io docs page says exactly what each party sees on a split-mode MCP session, and claims nothing the design doesn't support | CO-152 |
| R-AG-11 | A harness, or any MCP client, can hand a task to the MCP enclave's Harness to run on a private model | CO-155 |
| R-AG-12 | A member's harness models and model servers serve their own network and, by their own grant, their Team's members' agents; never across Teams, never resold | Q-AG-6 |
| R-AG-13 | Usage per key per day, counts only: bytes, enclave hours, model calls and purchases with their x402 settlement ids; never sites, content or DNS | Q-AG-13 |
| R-AG-14 | User-facing text calls a harness running `ur mcp` a connected harness; docs show how to run the local `ur` MCP under any harness | CO-153 |
| R-AG-15 | A one-line local egress for agents without `ur`, signed and released through factury | Q-AG-16, CO-157 |
| R-AG-16 | Each agent feature opens to any network by its own gate, with abuse and load controls in place of a waitlist | Q-AG-17 |
| R-AG-17 | The whole track is v1 scope; Team billing lands ahead of the rest of M6 | CO-156 |
| R-AG-18 | Sidecar's own Harness runs as a subagent of any connected harness through the local `ur mcp`, on the models and enclaves the network can use, with its progress, approvals and result returned and steer and stop | CO-160 |

### 51.3 What exists (2026-12-18)

- **The hosted MCP** (`server/mcp`, `https://mcp.bringyour.com`) is an OAuth 2.1 resource server with two tools, `providerLocations` and `fetch` (DESIGN §16.3; `server/mcp/tools.go`). `fetch` runs on URnetwork's server, hands out no proxy credentials, and retires at Bot launch (entry 30 item 2). Its x402 path "has never executed end to end" (`server/mcp/MCPv2.md`), which CO-154's fixes run on server main.
- **Sign-in.** OAuth offers `authorization_code` and `refresh_token` only (`server/oauth/discovery.go`), so an unattended agent has no grant. Guest networks are refused for MCP and x402.
- **Sign-up with no person** exists but is not documented for agents: `POST /auth/network-create` takes a wallet signature (`wallet_auth`) or a seedphrase (`server/model/network_model.go`). A per-source limit allows 5 sign-ups per address bucket per day, and per /24 or /48.
- **x402** is on: `GET /x402/skus` answers, `vault/main/x402.yml` has `enabled: true`, and USDC settles on Base and Solana through Coinbase's facilitator. It sells a Pro month and data packs. A client's default cap of $1 a payment leaves only the smallest data pack.
- **The design.** Entry 23 lets an agent top up its own network by x402 in $5 steps, within its daily budget (§48.8, Q-TIER-5). §11 designs enclaves, each one of its sponsor's devices (R-ENC-11), admitted only after a verifying device checks its evidence (R-ENC-6). §7.12 runs tasks in attached sessions for the person's own devices only (CO-52's Q-HARN-15). DESIGN §13's TLS edge routes by SNI without terminating, publishes no ECH configs and refuses to publish the daemon's MCP port (§13.7's control panels; D-TLS-10). ECH split mode is deferred (DESIGN-DEFER.md, "ECH in split mode").
- **ECH on the platform edge** (connect/ECH.md). Built: connect's front, in Go 1.27.5, terminates ECH for the api and connect names, public name `cdn.ww.dev`, with the hybrid kem MLKEM768-X25519 ("Hybrid from the start", owner, 2026-12-09). One accepted key is on every front; nothing is advertised and no HTTPS record exists, so no client offers ECH yet (§8's steps 5b and 6 are the owner's). Go 1.27.5's TLS server already acts as an ECH split-mode backend: a ClientHello whose ECH extension is of the inner type is accepted with no keys, and the server writes the acceptance confirmation (crypto/tls `processECHClientHello`, `handshake_server_tls13.go`). The client-facing half of split mode, which decrypts an outer hello and forwards the inner one, is not in Go and is not built.
- **sidecar.** `mcp/catalog.go` holds the local MCP's catalog; `mcp/harness_install_*.go` install it into Claude Code, Codex, Grok Build, Antigravity, Gemini CLI and Copilot CLI, the release's install list being `claude`, `codex` and `grok` until each other adapter's live conformance passes (entry 29 item 1). `tlsedgeservice/clienthello.go` reads ECH's presence only and routes on the outer name.
- **Installs.** The `ur` CLI does not install yet: `release_signer` is empty in `mmm/ur.io/astro/public/app/install.sh` and `ur.io/app/ur/latest.json` answers 404. The pip SDK is not published.

### 51.4 Two modes, one catalog

| | Local | Hosted |
|---|---|---|
| What runs | `ur mcp`, the stdio server, under the agent's harness: a connected harness (51.13) | `mcp.bringyour.com`, then the network's MCP enclave at `mcp.<net>.<root>` (51.7, 51.9) |
| Install | `ur`, in one line (51.13) | none; any MCP client |
| Keys | on the agent's device | made in the MCP enclave, never leaving it (§11.4) |
| The catalog | all of it, each tool group behind its milestone's gate | all of it once the network has an MCP enclave; before that the control-plane tools only |

**One catalog** (R-AG-2; Q-AG-1). Both modes serve DESIGN §16.5's catalog with §15.2's additions, by the same names and schemas, generated from `mcp/catalog.go`. A tool a mode can't serve yet is listed and answers what it needs, never missing: on hosted mode before the network has an MCP enclave, a content tool (storage, mail, the record, search, the Harness) answers `needs_enclave`, naming `enclave_create` and the one-line `ur` install; a tool whose gate is closed answers `not_available_yet`, naming its milestone. The plan's short names (`models`, `run`, `run_status`, `steer`, `stop`) are not added: the catalog keeps §15.2's `harness_models`, `harness_run`, `harness_run_wait`, `harness_run_steer` and `harness_run_stop`.

**The control-plane tools** need no content key and are served by `mcp.bringyour.com` itself on server main: `providerLocations`, an agent's proxy (`proxy_create`, `proxy_release`: an HTTPS or SOCKS5 proxy at a chosen location), `compute_balance`, `buy` (an x402 SKU), `usage` (51.12), and `enclave_create`, `enclave_status` and `enclave_stop` for the network's MCP enclave. They keep the names the catalog gives them in both modes.

### 51.5 Agent sign-up and agent keys

**Sign-up with no person** (R-AG-3; CO-148). An agent creates its network with its own wallet key: `POST /auth/network-create` with `wallet_auth`, or a seedphrase. `ur signup --agent` does it in one step, the wallet key made on the device and kept in its keychain. The network is marked `agent_only` (§2.8's new field; 51.16) until a person attaches (51.6).

**The per-source limit** (Q-AG-3, "free under the limit, paid skips it"). A sign-up with no purchase gets the free plan, as any new account does, under today's per-source limit, unchanged. A sign-up that buys in the same flow, by an x402 payment that settles, is not counted against the per-source limit, so agents behind shared cloud addresses can join; paid sign-ups have a daily budget of their own across all sources (a setting, alarmed when reached). Neither keeps an address: the limit counts as it does today.

**Agent keys.** A key the network's Owner makes in ur.io/app (Account › Agent keys), or the agent mints for itself in an agent-only network. Each has a name, a spend cap in dollars and GiB per day or month, allowed locations, an expiry and one-switch revoke, and its own x402 payment cap, which replaces the client's $1 default up to x402's $100 a payment (Q-AG-14), set by the network's Owner or, in an agent-only network, by the agent. It builds on today's `urn_` API key (`POST /account/api-key`), and for MCP on an OAuth `client_credentials` grant for a confidential client bound to the key. The same key signs in the local `ur` (read from the keychain, a file or `/dev/tty`, never argv), the hosted MCP and the egress packages (51.13), so its caps, revoke and usage cover both modes. A revoked key ends every session it opened within a minute, its proxies included. No key locks to a caller's address unless the Owner turns on that existing option.

### 51.6 Agent-only networks: a Team of one, born in its MCP enclave

**A Team of one.** An agent-only network that buys a Team month (51.8) becomes a Team in place, as any network does (DESIGN §7.5; entry 30 item 7), with the agent's own account its Owner and Billing admin. The agent key acts as that account. There is no new role.

**Born in the MCP enclave** (Q-AG-5, "yes, for agent-only networks"). When an agent-only network with no device creates its first MCP enclave, the enclave's first incarnation is the network's first device:
- It makes, inside the VM, everything a first device makes: Genesis and base 1, the account's device keys, the network's config keys, and the account's recovery code (DESIGN §5.9). It signs Genesis itself.
- Its evidence binds those keys with §11.4's, so anyone holding the published image measurement (EPC-1, §5.4) can check that a measured, untouched image made them. No verifying device is needed: this is the one case R-ENC-6's rule does not cover (51.18's D-AG-4). On Cathedral as offered, whose rooms have no attestation of their own, there is no such evidence: the birth is trusted on Cathedral's host pins in the newest verified policy and its acknowledged disclosure instead (51.7; CO-161).
- It holds the account's authority while the network has no other device: it is a `config_signer` and approval-capable, unlike §11.4's agents' enclave, since no one else could sign. It admits the agent's own `ur` devices, which then sign as any device of the account.
- The recovery code goes once to the agent, in `enclave_create`'s result, only over a session that ends in the enclave (51.9): ECH split mode, the handoff or `ur mcp --enclave`. The plain front refuses a birth. URnetwork never sees the code. The result says that without it a lost network can't be recovered.

**Restarts with no other device** (Q-AG-19, "Accept as proposed (Recommended)", CO-162). §11.11's keeper and the sponsor's devices restart other enclaves; an agent-only network has neither, so:
- A planned replacement (the image's age, an image update, a move) is make before break: the running incarnation checks its successor's evidence and admits it, as a keeper would, then stops.
- It does not stop when idle: it runs at the smallest shape (§48.14) while its credit and Team month last.
- After a loss, or a suspension's stop (§9.9), the agent presents its recovery code to the next incarnation over a session that ends there. The code admits it as the account's device with no veto window while the network has no other device, since no device could veto. With a device, owner decision 127's window applies as it does everywhere.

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

**Its life** (§11.6, §11.11). `enclave_create` (kind 19, §16.3) starts it, in a network with a person approved and verified by the person's device, in an agent-only network by the agent's call (51.6). It is charged `enclave_run` per second from `running` and the month reserve applies (§48.13). In a network with a person it stops when idle for a setting's time (default 30 minutes) and wakes on its next session, the wake a start that the sponsor's keeper admits (§11.7's keeper gains this one case, an idle stop of an MCP enclave). An agent-only network's doesn't idle-stop (51.6).

### 51.8 The Team plan and x402

**A Team plan first** (R-AG-5; CO-150). `enclave_create` for an MCP enclave answers `team_required` on a network without a live Team plan, naming the Team SKU, and over x402 its price. Any network may hold a Team plan bought on Stripe or in a store, as today, or by x402.

**What x402 sells** (Q-AG-14, "Same prices over x402"). Beside today's Pro month and data packs, which are unchanged:
- **a Team month**: the Team plan's three seats for a month at UI-16's price (DESIGN §20.9), and a further seat for a month at a seat's price;
- **compute credit** in §48.7's $5 steps, a purchase lot with market `x402` (§48.8).

**Prepaid, never billed after.** A Team month bought by x402 is a fixed period with no Stripe subscription, as Pro's crypto year is (§48.8). So it has no post-paid credit line and no usage billing (DESIGN §20.9; §48.10): transfer past its seats' allowance draws data packs it buys, by x402 or otherwise, and compute draws prepaid credit. The agent buys the next month itself. From three days before the end, each call's result carries a notice naming the date and the SKU. At the end the network returns to its earlier plan: `enclave_create` and starts answer `team_required`, and a running MCP enclave runs on for 24 hours, each call answering 402 inline with the Team SKU, then stops under §11.11 (proposed). A network with a person may buy the Team month by card instead, renewing as DESIGN §20.9 says.

**Prepaid credit and the inline 402** (R-AG-6; Q-AG-8, "Prepaid credit + inline 402 (Recommended)"). Compute credit is prepaid, never a payment per call, since a chain settlement per call would cost more than many calls. When a call needs more than the balance holds, §9.9's states decide whether it runs; where they refuse (`grace`'s new remote inference and searches, a start under `low` that its month reserve can't cover), the hosted MCP and the MCP enclave's endpoint answer HTTP 402 with an x402 offer for the smallest number of $5 steps that covers it, within the key's payment cap. The agent's x402 client pays and retries the same request. Settlement writes one lot, unique by its settlement id, so a retried payment credits once. A call that the balance can cover never sees a 402. §9.9's grace, suspension and the floor apply unchanged; the chains stop (D-GAMMA-6) pauses paid work as it does for all compute, its 402 naming `paused` and offering nothing.

**Who pays** (§9.10). In a network with a person, an agent may top up its own network by x402 within its daily budget, as §48.8 says, and never buys a plan. In an agent-only network, the agent is its account's Owner and Billing admin, so it buys the Team month and credit by x402 within its key's caps. The daily load and the balance cap apply as to any purchase (§48.8).

**Entirely over x402** (CO-150). A wallet is enough: an agent signs up with it (51.5), buys a Team month and credit by x402, and starts its MCP enclave, whose hours, egress, storage, mail and model calls all draw on that credit, with no card, store or person.

### 51.9 The endpoint: the front, the handoff and the stdio bridge

**`mcp.bringyour.com` is the canonical address** (R-AG-7; CO-151). An agent starts there with any MCP client. It signs in with its agent key or OAuth, uses the control-plane tools, creates or wakes its MCP enclave, and gets the enclave's own address, `https://mcp.<net>.<root>/mcp`, with the ECH config list for it.

**Four ways to reach the enclave**, in the order the docs give them:

| Way | The client | Where TLS ends | What the path sees |
|---|---|---|---|
| `ur mcp --enclave <net>` | any harness, by one line in its config | in the enclave | `mcp.bringyour.com` |
| ECH split mode (51.10) | an MCP client whose TLS library speaks ECH, set up with the enclave's address | in the enclave | `mcp.bringyour.com` |
| The handoff | a client set up with `mcp.bringyour.com` that follows a redirect | in the enclave | `mcp.<net>.<root>` |
| The plain front | a client that does neither | at `mcp.bringyour.com`, a plain server | `mcp.bringyour.com` |

- **The stdio bridge** (`ur mcp --enclave <net>`). The local `ur` dials the enclave with ECH, since Go's TLS client supports it, fetches the enclave's evidence (51.15), checks it against the published measurement, checks that the certificate's key is the one the evidence binds, and only then carries the session, end to end. A mismatch ends the session with the reason, sending nothing. With `ur` signed in to the network it is also a verifying device (R-ENC-6). On Cathedral as offered, which serves no evidence of the room's own, the bridge checks the room's host key and TLS key against the policy's pins and the provisioning record (DESIGN-SECOND-PASS.md entry 28 item 5), and before carrying anything says that the room has no attestation of its own and that URnetwork and Cathedral can run commands inside. The local `ur` MCP docs lead with it.
- **The handoff.** For a network whose MCP enclave is running, `mcp.bringyour.com` answers a session's first request with HTTP 307 to the enclave's address, and its OAuth protected-resource metadata names that address. A client that follows reconnects there by SNI passthrough (DESIGN §13.5), TLS ending in the enclave, the network's name visible on the path.
- **The plain front** (R-AG-9; Q-AG-10, "Plain front, disclosed"). For a client that neither speaks ECH nor follows the handoff, `mcp.bringyour.com` ends TLS and relays each MCP message to the enclave over its own session to the enclave's address, so it reads every command and result in memory. The privacy pages and the MCP docs say so, and recommend a client that follows the handoff. The front keeps no content: it writes only the service logs Wording A describes, kept 7 days, IP addresses dropped and account and device ids replaced with keyed hashes (mmm/dop-plan/no-logs-switch-plan.md). It refuses a birth (51.6) and never carries a recovery code. This disclosure changes the privacy pages, so it goes to counsel with the no-logs switch before it ships. It is an exception to DESIGN's owner directive, which the owner chose (Q-AG-10).

**Signing in at the enclave.** The enclave's endpoint is an OAuth 2.1 resource server, as `server/mcp` is. Tokens come from URnetwork's authorization server at the agent's sign-in, bound by resource indicator (RFC 8707) to `https://mcp.<net>.<root>`, and the enclave checks each against URnetwork's published key, refusing any other audience; an unattended agent uses its key's `client_credentials` grant (51.5). `ur mcp --enclave` signs in the same way.

**The name** (Q-AG-18, "Yes, one exception (Recommended)", CO-162). `mcp` becomes a system label in every network zone, refused to a member's records and publishes (DESIGN §12.7's refused owners), and `tls/mcp` is registered only by the network's MCP enclave. DESIGN §13.7 refuses to publish the daemon's MCP port, and R-TLS-5 says "no agent control panels": both stand for every device and every other name. The MCP enclave's own name is the one exception: only the network's MCP enclave serves `mcp.<net>.<root>`, reached by ECH split mode (51.10), behind audience-bound tokens, never a device's daemon.

### 51.10 ECH split mode on every enclave endpoint

**The rule** (R-AG-8; CO-151, "let's plan on ech split mode and push this modernization of enclave privacy"). Every name an enclave serves through the TLS edge, `mcp.<net>.<root>` and any `tls/` name an enclave publishes, is reached by ECH in split mode, with `mcp.bringyour.com` as the public name. An observer, and the front, never see a command or a result; an observer doesn't see the network's name either.

**The keys.** A set of the front's own, apart from connect's edge set (`cdn.ww.dev`), in the vault's `main/ech/` beside it, made, checked, published and retired by connect/ECH.md's `echctl` with `--public-name=mcp.bringyour.com`, and delivered as that file's §8 delivers its set. Each config list offers the hybrid kem MLKEM768-X25519 first, as connect's keys do, and X25519 second, the kem connect/ECH.md §3 notes browsers' and Cloudflare's ECH use, the front counting those sessions as DESIGN §13.7 counts a visitor's older groups (Q-AG-21, "Hybrid first, X25519 second (Recommended)", CO-162). Rotation follows connect/ECH.md §2, an old key accepted until the records that named it have expired.

**The records.** Each enclave endpoint's name gets an HTTPS record in the user root's signed zone carrying the config list (`ech=`) and `alpn`, its A and AAAA the shared lb addresses as today. `mcp.bringyour.com` gets a certificate of its own, which the front uses for its own sessions and for retry configs. DESIGN §12 publishes no HTTPS record today; members still publish none (see the changes to DESIGN §12.7 below).

**The front.** At the TLS edge's ingress (DESIGN §13.4), before the SNI split, a hello whose outer SNI is `mcp.bringyour.com` and whose ECH extension is of the outer type is opened with the front's matching key (Go's `crypto/hpke`). The front rebuilds the inner ClientHello, expanding `ech_outer_extensions`, reads its SNI, and forwards the inner hello as the connection's first TLS record, then every later byte unread, to tlsedge's route for that name, which carries it to the enclave's `tls/` listener as any passthrough (DESIGN §13.5). A HelloRetryRequest's second hello is opened with the same HPKE context. The front never holds the enclave's TLS key and never terminates the session. A hello it can't open (another config id, a GREASE extension, no ECH) is a hello for `mcp.bringyour.com` itself: the front terminates it, sending retry configs where ECH was offered, and serves the hosted MCP. An inner name that is no enclave endpoint gets an alert and a close, never a session. Today's lbs run connect's front (server LBALT.md's `lb_alt`), whose TLS code is server's `nginx/` package, so the split front is built there, beside its ECH termination (`nginx/ech.go`), ahead of its SNI routing.

**The enclave's side.** The enclave's sidecar TLS front (DESIGN §13.7) is Go's `crypto/tls`, which accepts an inner hello with no ECH keys and writes the acceptance confirmation (51.3). Its certificate is for the inner name, its key made in the enclave (51.7). On Cathedral as offered the session still ends in the room, but URnetwork's account key and Cathedral can run commands inside it and read what it holds (CO-143, CO-161).

**What it needs.** The enclave key set and its records; the split front at the ingress; HTTPS records in the user root's zone; and `ur mcp --enclave`'s ECH dial. Until each is live, enclave endpoints are reached by SNI passthrough as today, the name visible on the path, and the docs say so. Device endpoints keep DESIGN-DEFER.md's "ECH in split mode" deferral; the same front would serve them later.

### 51.11 Sidecar's Harness as a subagent, the hand-off and the Team share

**Sidecar's Harness as a subagent** (R-AG-18; CO-160). Any connected harness, Claude Code, Codex or another, hands a task to sidecar's own Harness through its local `ur mcp`, as it would to a subagent of its own:
- **The call.** `harness_run` with `harness: "ur"`, the task and a model. `on` picks the Harness: this device's daemon, the default; another of the person's devices (`on: <device>`, §7.10's remote Harness); or the network's MCP enclave (`on: "enclave"`, which implies `harness: "ur"`; below). The call returns the run's id at once.
- **What comes back.** `harness_run_wait` returns its progress, its permission prompts and its result, untrusted, as §15.2 treats every run's result; `harness_run_steer` steers it or follows up; `harness_run_stop` stops it, or withdraws it before it starts. These are §15.2's attached-session tools, with entry 29 items 6 and 7's thread operations, so a harness that drives one drives the other.
- **Its models.** Any the network can use: the device's local models, free; TEE and direct models, charged to the session agent's budget (§16.4); a granted model server; a Team member's connected-harness model by that member's grant; and under their own rules the person's plans (§30; never in a `limited_use` run). A model the network can't use is refused before the run starts, naming why.
- **Taint and approvals.** The run starts tainted, as every MCP session's run counts (§15.2). Its outward actions ask under §7.8, §16.3 and §27, at the person's approval-capable devices, or in an agent-only network at the asking session (51.6), and its progress says where a prompt waits. Starting it on the session's own device is W, since the run itself carries the taint; on another device or the enclave it stays O, kind 24, as entry 29 item 6 says.
- **Its record.** A sidecar run in the person's vault, naming the asking session's agent as its asker and that session's harness, so its history reads as any other run's.
- **Bounds.** A subagent never runs on a model the asking session itself offers, so it can't loop back into its asker. A subagent's own subagents are allowed to a depth setting, `Harness.SubagentDepthMax`, default 2.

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
- installing `ur` in one line, its release signed (51.3's install fixes are a prerequisite);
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

each starts an HTTP and a SOCKS5 proxy on localhost, signed in with an agent key, at the key's locations and under its caps. The pip SDK, `urnetwork-sdk`, is published beside them. All three are signed and released through factury, as the other packages are. They listen on localhost only unless a flag and a password say otherwise.

### 51.14 Who gets it: open by feature gate

**Each feature by its gate** (R-AG-16; Q-AG-17, "Open by feature gate"). The local `ur` MCP, each tool group, the MCP enclave, ECH split mode and the egress open to any network, an agent-only one included, as each feature's `config/<env>/sidecar.yml` gate opens. Agents skip the Burner and Bot beta's account flag and waitlist (mmm/SIDECAR-BETA.md, Q-SB-1: "the account decides"), which still decides who gets Burner and Bot in the apps. So an account outside the beta can reach the mail tools through an agent key once their gate opens.

**Abuse and load controls**, in place of a waitlist for agents: per-key rate limits; the safety policy on every key (port 25, BitTorrent); §11.13's enclave limits and the daily cap on failed tries; the paid sign-up budget (51.5); a takedown path at /abuse (DESIGN §21); and no paid offers aimed at IR, CU, KP or SY.

### 51.15 The pages

**How split mode keeps an MCP session private** (R-AG-10; CO-152). A ur.io docs page that says, plainly and exactly, what each party can and can't see on a split-mode MCP session, as 51.16's table gives it:
- **Who:** an observer on the path, the front at `mcp.bringyour.com`, the MCP enclave, the enclave's provider and URnetwork's plain servers.
- **Hidden:** from an observer, the network's name, every command and every result; from the front and our plain servers, every command and every result (the front reads the network's name to route).
- **Still visible:** that a connection went to `mcp.bringyour.com`; its timing and size; and the address it came from, at connection time, which our service logs drop (Wording A).
- **The attestation:** on a provider whose incarnations attest one by one, what it proves (that the enclave's TLS key, and in an agent-only network the network's keys, were made inside a TEE running URnetwork's measured image, untouched), and how to check it: `ur enclave verify <net>`, or by hand from the evidence the enclave serves at `/.well-known/ur-attestation` on its own address, against the published measurement, comparing the certificate's key.
- **The limits:** clients without ECH, which use the handoff, showing the name on the path, or the disclosed plain front, which reads everything; a client that doesn't check the attestation trusts the certificate for the network's name, which Certificate Transparency logs and the enclave's evidence names, but which it doesn't check itself (`ur mcp --enclave` does); a DNS lookup of the network's name without encrypted DNS; the provider inside the TEE boundary and physical attacks, as sidecar's threat model says (§2); traffic analysis; and Cathedral as offered, where split mode's promise doesn't hold: its rooms have no attestation of their own, and URnetwork and Cathedral can run commands inside (CO-143, CO-161).

It claims nothing the design doesn't support and uses no superlatives: its title is plain, and the owner's words "truly private" are not used as a claim. Every sentence that says who sees what cites a row of 51.16; a check fails the page's build on a claim with no row, or a row the page contradicts (AGENT-22). It goes through the docs corpus's allowlist and crib, and to counsel with the no-logs switch.

**The local `ur` MCP page** (51.13).

**The agents page** (UI-86 to UI-88). The new page is built at `ur.io/agent-beta`:
- **Content:** the full sidecar through one MCP server; the MCP enclave on a Team plan, paid by x402; ECH split mode and what it hides, linking the docs page above; an agent signing itself up; the local `ur` MCP and the connected harness; private models within a Team.
- **Rules:** a React page that Astro renders, as every ur.io page is; the copy rules (no superlatives, no earnings figures, no fixed country counts, the audit only by its scope) and mmm/GROWTH-GUARDRAILS.md's G1 to G13, with a dated sign-off line; each section shows only what is live when the page builds, read from the features' gates, and a section whose feature isn't live is left out, never shown as "coming".
- **Until launch** (UI-88): noindex, out of the sitemap, and `/agents` carries one line linking to it. `/agents` keeps describing only what works today.
- **At launch** (UI-87): the new page takes over the `/agents` route, `/agent-beta` redirecting there, and `agents.md` and the llms variants follow it.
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

**Over the handoff** the observer also sees the network's name. **Over the plain front** the front also sees every command and result, in memory, keeping none. **On Cathedral as offered** URnetwork's account key and Cathedral can also run commands inside the room and read what the enclave holds (CO-143, CO-161).

**New in DESIGN §2.8's list** (I-18), each with the change that adds it:
- `agent_only` on the network row (51.5): set at an agent sign-up, cleared when a person attaches.
- An agent key's name, caps, locations, expiry, revoke time and payment cap, beside today's API key row.
- The key's id on charges and lots, and per-key day rollups (51.12), kept 400 days.
- An x402 Team month or seat as a plan period, with its settlement id, as Pro's crypto period is kept.
- tls-1's *sees* gains, for a hello under `mcp.bringyour.com` with ECH: the inner ClientHello, opened in memory to read its SNI, and the front's ECH keys; its *ttl* stays connection memory, and tls-3's record keeps the inner name as its host, as it keeps an SNI today.
- The plain front (a new row): a fronted session's MCP messages in memory only, for the session; service logs as Wording A describes; no content kept.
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

### 51.18 Decisions

**D-AG-1 (decided by the owner).** Two modes, local and hosted, serve one catalog, generated from `mcp/catalog.go`, with §15.2's `harness_*` names; a tool a mode can't serve yet answers what it needs. *Why:* CO-146, CO-147; Q-AG-1.

**D-AG-2 (decided by the owner).** An agent signs itself up by wallet or seedphrase with no person; the free plan applies under today's per-source limit, and a sign-up paid by x402 in the same flow skips it, under a daily budget of its own. *Why:* CO-148; Q-AG-3.

**D-AG-3 (decided by the owner).** Agent keys carry a name, spend caps, locations, an expiry, one-switch revoke and an x402 payment cap up to $100 a payment, in place of the $1 default; one key signs in both modes and the egress. *Why:* CO-148; Q-AG-2, Q-AG-14.

**D-AG-4 (decided by the owner).** An agent-only network is born in its first MCP enclave, which makes the network's keys and is trusted on its published attestation; a person who attaches verifies it from their own device, and R-ENC-6 and R-ENC-11 apply from then on. *Why:* Q-AG-5.

**D-AG-5 (decided by the owner).** An agent-only network's MCP enclave is replaced make before break, doesn't idle-stop, and after a loss or a suspension is admitted again by the agent's recovery code, with no veto window while the network has no other device. *Why:* no keeper or device exists to admit it; owner decision 127's window protects against a thief only where a device could veto; once a person attaches, the keeper and that window apply as everywhere. Q-AG-19 (CO-162).

**D-AG-6 (decided by the owner).** In an agent-only network, and only there, the agent acknowledges each disclosure by an explicit signed call that first shows its whole text, and answers its runs' approvals from the asking session; both are recorded in the audit, and a person who attaches sees and acknowledges each again. *Why:* CO-148; §2.8's and §16's rules ask a person, and the network has none; Q-AG-20 (CO-162).

**D-AG-7 (decided by the owner).** The MCP enclave is an agents' enclave that also serves `ur mcp` over HTTP at `mcp.<net>.<root>` and a `ur` tool mapped to the catalog's tiers, one per network; the TLS key of each endpoint is made inside it and bound in its evidence. *Why:* CO-149.

**D-AG-8 (decided by the owner).** MCP enclaves run where R-ENC-10 allows, never on the reference provider for a user, and on Cathedral as offered with its disclosure acknowledged, its card and the privacy docs saying that split mode's promise doesn't hold there; an agent-only network can start there at launch. *Why:* Q-AG-7; Q-AG-22, "Yes, with disclosure" (CO-161).

**D-AG-9 (decided by the owner).** An MCP enclave needs a Team plan; Team billing, with its x402 SKUs, lands at M4, ahead of the rest of M6. *Why:* CO-150, CO-156.

**D-AG-10 (decided by the owner).** x402 sells a Team month at UI-16's price, a further seat's month, and compute credit in §48.7's $5 steps, beside today's SKUs; credit is prepaid, and a short balance answers 402 inline with the smallest covering top-up within the key's cap. A Team month by x402 is prepaid, with no post-paid line or usage billing. *Why:* CO-150; Q-AG-8, Q-AG-14.

**D-AG-11 (decided by the owner).** `mcp.bringyour.com` is the canonical address; it hands a client off to `mcp.<net>.<root>` by redirect, and `ur mcp --enclave` is a stdio bridge that speaks ECH and checks the enclave's attestation and certificate key. *Why:* CO-151.

**D-AG-12 (decided by the owner).** A client that can neither speak ECH nor follow the handoff is served by a plain front that reads the session in memory, keeps no content, logs as Wording A says, refuses a birth and a recovery code, and is disclosed in the privacy pages and docs after counsel's review. *Why:* Q-AG-10.

**D-AG-13 (decided by the owner).** Every enclave endpoint is reached by ECH split mode with public name `mcp.bringyour.com`: the ingress opens the outer hello with the front's own key set and forwards the inner hello unread; TLS ends in the enclave. *Why:* CO-151.

**D-AG-14 (decided by the owner).** The enclave set's config lists offer the hybrid kem first and X25519 second, the front counting X25519 sessions. *Why:* connect/ECH.md's hybrid-only choice is for connect's own clients, all Go; X25519 is the kem browsers' and Cloudflare's ECH use (connect/ECH.md §3); Q-AG-21 (CO-162).

**D-AG-15 (decided by the owner).** `mcp` is a reserved system label in every network zone, refused to members' own records and publishes; only the network's MCP enclave registers `tls/mcp` and serves `mcp.<net>.<root>`, behind ECH split mode; §13.7's refusal of a daemon's MCP port and R-TLS-5's "no agent control panels" stand for everything else. *Why:* CO-151 names `mcp.<x>.ur.network`; Q-AG-18 (CO-162).

**D-AG-16 (decided by the owner).** Any MCP client hands a task to the MCP enclave's Harness with `harness_run` `on: "enclave"` and a model: a granted model server, a Team member's connected-harness model by grant, or later an enclave model; progress, approvals and the result return on the same session. *Why:* CO-155.

**D-AG-17 (decided by the owner).** A member's harness models and model servers serve their own network and, by the member's own grant naming the login's kind, their Team's members' agents; never across Teams, never resold. *Why:* Q-AG-6.

**D-AG-18 (decided by the owner).** `usage` returns, per key per day, bytes, enclave hours, model calls, searches and purchases with x402 settlement ids, counts only, after the no-logs check. *Why:* Q-AG-13.

**D-AG-19 (decided by the owner).** User-facing text says "connected harness"; a docs page shows the local `ur` MCP under every harness, with a tool table generated from the catalog. *Why:* CO-153.

**D-AG-20 (decided by the owner).** `bringyour/egress` on Docker Hub, `npx @urnetwork/egress` and the pip SDK, signed and released through factury. *Why:* Q-AG-16, CO-157.

**D-AG-21 (decided by the owner).** Each agent feature opens to any network by its gate; agents skip the Burner and Bot waitlist; abuse and load controls bound them instead. *Why:* Q-AG-17.

**D-AG-22 (decided by the owner).** A docs page says what each party sees on a split-mode session, its claims checked against 51.16; the new agents page is built at `ur.io/agent-beta`, noindex and linked from `/agents`, and takes over `/agents` at launch. *Why:* CO-152; UI-86 to UI-88.

**D-AG-23 (decided by the owner).** The whole track is v1 scope. *Why:* CO-156.

**D-AG-24 (decided by the owner).** Sidecar's own Harness runs as a subagent of any connected harness through the local `ur mcp`: `harness_run` with `harness: "ur"`, on this device, another of the person's devices or the MCP enclave, on any model the network can use; the run starts tainted and charged to the session agent's budget, never on a model the asking session offers, nested to a depth setting; `harness_run_wait`, `harness_run_steer` and `harness_run_stop` return its progress, prompts and result and steer and stop it. *Why:* CO-160.

### 51.19 Questions

The owner's answers to the plan's questions, then the drafting's five, all answered (CO-161, CO-162).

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
| Q-AG-10 | Does the front for clients that can't follow the handoff run in an attested enclave? | No: a plain front, disclosed (CO-158) | owner, decided |
| Q-AG-11 | Does Team billing land ahead of M6? | Yes, with the track as this entry, in v1 (CO-154, CO-156) | owner, decided |
| Q-AG-12 | When does the new agents page publish? | Built at `/agent-beta`, noindex, linked from `/agents`, taking over `/agents` at launch (UI-87, UI-88) | owner, decided |
| Q-AG-13 | A usage API? | Yes, counts only (CO-158) | owner, decided |
| Q-AG-14 | Pricing over x402? | The same prices: a Team month at UI-16's price and credit in $5 steps; key caps up to $100 a payment (CO-158) | owner, decided |
| Q-AG-15 | The merge order? | The whole track for v1, no first slice (CO-156) | owner, decided |
| Q-AG-16 | The egress packages? | Yes: `bringyour/egress`, `@urnetwork/egress`, the pip SDK (CO-158, CO-157) | owner, decided |
| Q-AG-17 | Who gets the agent track? | Any network, by feature gate (CO-158) | owner, decided |

**Q-AG-18.** May the MCP enclave serve MCP on `mcp.<net>.<root>` through the TLS edge, when DESIGN §13.7 refuses to publish a daemon's MCP port and R-TLS-5 says "no agent control panels"? *Options:* (a) yes, as the one exception: a system name only the network's MCP enclave registers, behind audience-bound OAuth tokens, never a device's daemon; (b) no: MCP enclaves are reached only through `ur mcp --enclave` over the overlay. *Recommended:* (a), since CO-151 names `mcp.<x>.ur.network` and (b) leaves every MCP client without `ur` outside. *Answer:* (a), decided by the owner 2026-12-18 (CO-162): "Yes, one exception (Recommended)". *Decider:* owner, decided.

**Q-AG-19.** How does an agent-only network's MCP enclave come back with no device to admit it? *Options:* (a) make before break for planned replacements, no idle stop, and after a loss the agent's recovery code admits the next incarnation with no veto window while the network has no other device; (b) the same, but with owner decision 127's 72-hour window, so the network is down three days after a loss; (c) no recovery: a loss ends the network's data. *Recommended:* (a). *Answer:* (a), decided by the owner 2026-12-18 (CO-162): "Accept as proposed (Recommended)". *Decider:* owner, decided.

**Q-AG-20.** In an agent-only network, who acknowledges a disclosure and answers an approval? *Options:* (a) the agent, by explicit signed calls that first show each disclosure's whole text, each in the audit, a person who attaches acknowledging again; (b) nothing that needs a disclosure or an outward approval runs in an agent-only network. *Recommended:* (a); (b) leaves out the enclave, search and mail sends, which CO-150 means to run over x402 alone. *Answer:* (a), decided by the owner 2026-12-18 (CO-162): "Agent acknowledges (Recommended)". *Decider:* owner, decided.

**Q-AG-21.** Which ECH kems do enclave endpoints offer? *Options:* (a) the hybrid MLKEM768-X25519 first and X25519 second, counting X25519 sessions; (b) the hybrid alone, as connect's edge does ("Hybrid from the start", owner, 2026-12-09). *Recommended:* (a): the owner's hybrid-only choice covers connect's own clients, which are all Go, while X25519 is the kem browsers' and Cloudflare's ECH use (connect/ECH.md §3), and under (b) a client without the hybrid kem would fall back to the handoff, the name visible. *Answer:* (a), decided by the owner 2026-12-18 (CO-162): "Hybrid first, X25519 second (Recommended)". *Decider:* owner, decided.

**Q-AG-22.** May an MCP enclave run on Cathedral as offered (CO-143)? *Options:* (a) no: Cathedral's rooms have no attestation of their own and URnetwork and Cathedral can run commands inside, so neither the born-in-enclave trust nor split mode's promise holds, and agent-only networks wait for a provider whose incarnations attest one by one; (b) yes, with Cathedral's disclosure, the privacy docs saying split mode's promise doesn't hold there. *Recommended:* (a). *Answer:* (b), decided by the owner 2026-12-18 (CO-161): "Yes, with disclosure". So an agent-only network can start at launch (51.7). *Decider:* owner, decided.

### 51.20 Risks

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Few MCP clients' TLS libraries speak ECH, so most hosted sessions use the handoff, the name visible, or the plain front | high at first | privacy below what split mode gives | `ur mcp --enclave` for any harness, led with in the docs; the docs say which way each client takes |
| `mcp.bringyour.com` as the public name names URnetwork, and blocking it blocks every enclave endpoint's ECH | medium | split mode unavailable where it's blocked | the handoff still reaches the enclave; the public name can move in the config list alone |
| The front's ECH keys leak | low | inner names (which networks) readable for sessions under those keys; no content | keys in the vault only, rotation, retirement as connect/ECH.md's |
| An agent loses its recovery code | medium | a lost agent-only network's data can't be read | the result at birth says so; the agent's own `ur` device as a second device |
| A consumer harness plan shared across a Team breaks its vendor's terms | medium | the member's login suspended | the grant names the login's kind and the terms; the member decides; never resold |
| Self-signed-up agents abuse egress or enclaves | medium | abuse load, reputation | per-key limits, the safety policy, §11.13's limits, the paid sign-up budget, /abuse |
| An MCP enclave on Cathedral as offered has no attestation of its own, and URnetwork's account key and Cathedral can run commands inside | certain there | split mode's promise doesn't hold for that enclave; an agent-only network born there trusts Cathedral's host pins | the disclosure acknowledged before it starts; its card, the bridge and the privacy docs say so; it moves to a provider whose incarnations attest once one passes its gate (CO-161) |
| A subagent loops back into its asker or fans out | low | a session agent's budget spent on nested runs | never on a model the asking session offers; the depth setting; the session agent's budget (§16.4) |
| The plain front's disclosure meets counsel's objection | low | the plain front waits | it ships only after counsel; the handoff and split mode need no new disclosure |

### 51.21 Phasing: v1

The whole track is v1 (CO-156). Placed by milestone:

| Milestone | Builds |
|---|---|
| M3 | `ur install`'s and the skill's wording "connected harness" |
| M4 | Team billing ahead of M6: the plan, its Stripe, store and x402 SKUs, the network marked Team; agent sign-up, agent keys and their caps (server main and `ur signup --agent`); the egress packages |
| M5 | the system label `mcp` in every network zone |
| M11 | the Team share of harness models; one catalog's generation; sidecar's Harness as a subagent through the local `ur mcp`, on this device |
| M12a | x402 compute credit and the inline 402; usage per key |
| M13a | the docs pages and `ur.io/agent-beta` |
| M14 | the MCP enclave, born-in-enclave networks and their restarts, the `ur` tool, the hand-off to its Harness, the handoff and the plain front, ECH split mode on every enclave endpoint, `ur mcp --enclave`; the subagent on another device's Harness and the enclave's |

On server main, outside sidecar's milestones and ahead of them (CO-154): the MCP x402 path run end to end, the control-plane tools, the docs fixes and the MCP Registry republish. Each piece reaches users when its gate opens (51.14); the ECH parts when their keys and records are live (51.10); the plain front after counsel; MCP enclaves for agent-only networks from launch on Cathedral as offered, with its disclosure, and on a provider whose incarnations attest one by one once one passes its gate (CO-161).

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

30. **The owner directive, "Everything else."** After "A server component that would see plaintext content is a design error and is never offered as an option." add: "One exception is the owner's: `mcp.bringyour.com`'s plain front for an MCP client that can neither speak ECH nor follow the handoff, which reads that session in memory, keeps none of it, and is disclosed (DESIGN-COMPUTE §51.9; Q-AG-10)."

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

## DESIGN-UI.md

1. **The owner statements.** After UI-85 add UI-86 to UI-88 with their words as above.

2. **ur.io, a new bullet after "Footer."** "**Agents page** (ur.io/agents; UI-86 to UI-88). Rebuilt for DESIGN-COMPUTE §51 at `ur.io/agent-beta`: the full sidecar through one MCP server; the MCP enclave on a Team plan, paid by x402; ECH split mode and what it hides, linking the docs page that says what each party sees; an agent signing itself up; the local `ur` MCP and the connected harness; private models within a Team. Each section only once its feature is live, read from its gate at build; never "coming". Until launch it is noindex and out of the sitemap, and `/agents`, which keeps describing only what works today, carries one line linking to it; at launch it takes over `/agents`, `/agent-beta` redirecting there, and `agents.md` and the llms variants follow. The copy rules and the growth guardrails G1 to G13 bind it, with a dated sign-off line (mmm/GROWTH-GUARDRAILS.md). Agents stays in the footer (Q-UI-1)."

3. **"What this changes in other documents", a new row.** "| mmm/ur.io/react (Agents.jsx and a new AgentBeta page), its Astro shell, `agents.md`, the llms variants, the sitemap generator and robots meta | `/agent-beta` built from DESIGN-COMPUTE §51, noindex and out of the sitemap, linked by one line from `/agents`; at launch it replaces `/agents`, `/agent-beta` redirecting, and the agent files follow | UI-86 to UI-88 |"

4. **Wording.** Wherever a screen, the site or `ur`'s output names an attached session, it says "connected harness" (CO-153); entry 23's comparison row "Connected harnesses" already does.

## Other files the fold touches

- **mmm (ur.io):** the docs pages of 51.13 and 51.15 through the docs corpus's allowlist and crib; the privacy pages' plain-front disclosure and the usage wording, through counsel with the no-logs switch (mmm/dop-plan/no-logs-switch-plan.md); `/agent-beta` (DESIGN-UI.md above); `install.sh`'s `release_signer` and `latest.json` (51.3).
- **server (main):** agent sign-up's paid budget, agent keys and their caps, the `agent_only` flag, the OAuth `client_credentials` grant for agent keys, the x402 SKUs for a Team month, a seat's month and compute credit, the inline 402, `usage`, the control-plane tools in `server/mcp`, the redirect handoff and the plain front; and `metadata_list.yml` with DESIGN §2.8's rows.
- **server (the lbs' front):** the ECH split step in `nginx/`, which connect runs on each lb (server LBALT.md's `lb_alt`), beside its ECH termination in `nginx/ech.go`; `echctl`'s second key set, public name `mcp.bringyour.com`. connect's own ECH client is untouched.
- **warp and vault:** `main/ech/`'s enclave set; `warpctl dns`'s HTTPS records for enclave endpoints in the user root's zone.
- **sdk and build:** `bringyour/egress` on Docker Hub, `@urnetwork/egress` on npm and `urnetwork-sdk` on PyPI, each signed and released through factury.
- **urnetwork/skill:** "connected harness" in SKILL.md, server.json and the plugin manifests; the hosted MCP's new tools.
- **INTEGRATION-SECOND-PASS.md:** unchanged. This file indexes its own tests (CO-159; Tests, below), and they go into INTEGRATION.md section 10 at the fold.
- **HANDOFF.md §11:** the bullet for this file and AGENTS-HANDOFF.md, added now.
- **Not touched:** RECORD.md, since no record kind changes (an agent-only network's approvals and acknowledgments are ordinary entries); FEEDBACK-SYSTEM.md; factury's papers, since §51 cites none.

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
| [AGENT-13](#agent-13) | The handoff, and the plain front's limits | **P0** | second pass and v1, on M14 | stack (test front, scripted MCP clients, a recorder at the front) |
| [AGENT-14](#agent-14) | `ur mcp --enclave` checks the enclave before it carries anything | **P0** | second pass and v1, on M14 | stack (FakeEnclaveProvider, FakeTeeEvidence, a test ECH front) |
| [AGENT-15](#agent-15) | One catalog in both modes | **P0** | second pass and v1, on M11 | stack (a local `ur mcp`, the hosted MCP, FakeEnclaveProvider) |
| [AGENT-16](#agent-16) | The `ur` tool runs `ur`, at the tier of the tool it maps to | **P0** | second pass and v1, on M14 | stack (FakeEnclaveProvider, a scripted MCP client) |
| [AGENT-17](#agent-17) | A harness hands a task to the enclave's Harness, on a private model | **P0** | second pass and v1, on M14 | stack (FakeEnclaveProvider, a granted test model server, a recorded harness) |
| [AGENT-18](#agent-18) | A member shares a harness model within the Team, by grant | **P0** | second pass and v1, on M11 | stack (two members' devices, recorded harnesses, a Team) |
| [AGENT-19](#agent-19) | Never across Teams, never resold | P1 | second pass and v1, on M11 | stack (two Teams, recorded harnesses) |
| [AGENT-20](#agent-20) | Usage is counts only | **P0** | second pass and v1, on M12a | stack (a test ledger, a proxy recorder, a fake x402 facilitator) |
| [AGENT-21](#agent-21) | The connected harness, in words and in the docs | P1 | second pass and v1, on M13a | stack (the release's strings, a docs build, the catalog) |
| [AGENT-22](#agent-22) | The split-mode privacy page claims only what the design supports | **P0** | second pass and v1, on M13a | stack (a docs build with the claims check) |
| [AGENT-23](#agent-23) | `/agent-beta`: hidden until launch, then `/agents` | P1 | second pass and v1, on M13a | stack (an ur.io build, a scripted browser, feature gates) |
| [AGENT-24](#agent-24) | The one-line egress | P1 | second pass and v1, on M4 | stack (test Docker and npm registries, a fake api) |
| [AGENT-25](#agent-25) | Open by feature gate, bounded by abuse controls | P1 | second pass and v1, on M4 | stack (config gates, test keys, a test clock) |
| [AGENT-26](#agent-26) | Where MCP enclaves run: Cathedral with its disclosure, never the reference provider | **P0** | second pass and v1, on M14 | stack (FakeEnclaveProvider with three provider kinds) |
| [AGENT-27](#agent-27) | `mcp` is the MCP enclave's name alone | P1 | second pass and v1, on M14 | stack (a test zone, tlsedge, a device listener) |
| [AGENT-28](#agent-28) | A connected harness hands a task to sidecar's Harness as a subagent | **P0** | second pass and v1, on M11 | stack (a recorded Claude Code session, a local `ur mcp`, ScriptedModel) |
| [AGENT-29](#agent-29) | The subagent runs on what the network can use, the enclave included | **P0** | second pass and v1, on M14 | stack (a local `ur mcp`, FakeInferenceProvider, FakeEnclaveProvider, a granted model server) |
| [AGENT-30](#agent-30) | A subagent can't call back into the session that asked | P1 | second pass and v1, on M11 | stack (a recorded harness, a local `ur mcp`, a test policy) |

Thirty tests: twenty-two P0 and eight P1. By the current design's milestone they build on: M4: 5; M11: 5; M12a: 2; M13a: 3; M14: 15.

### What the harness needs

**A fake x402 facilitator** (new), which offers, settles, settles twice and refuses past a cap; fake wallets; FakeStores and a test ledger; FakeEnclaveProvider with an attested provider, a Cathedral-like room with no attestation of its own and the reference provider, and FakeTeeEvidence whose evidence binds an endpoint's TLS key; **a test ECH front** (new) with test keys for the public name `mcp.bringyour.com`, which opens outer hellos and forwards inner ones to tlsedge; a Go MCP client with ECH, and **scripted MCP clients without ECH** (new), one following redirects and one not; a packet recorder on the path and recorders in the front, tlsedge and api; recorded harnesses, a recorded Claude Code session running `ur mcp`, and a Team of two members; FakeInferenceProvider's TEE half; a granted test model server; a test zone; a docs build with **the claims check** (new) over §51.16 and a word list; an ur.io build with a scripted browser; test Docker and npm registries; a test clock. No live payment, record, provider or production key.

### Order and rendering

- **Order.** In wave 8, after DESIGN-SECOND-PASS.md's NOTICE tests: AGENT-1 to AGENT-3, AGENT-24 and AGENT-25 with M4, where Team billing lands ahead of the rest of M6; AGENT-15, AGENT-18, AGENT-19, AGENT-28 and AGENT-30 with M11; AGENT-5 and AGENT-20 with M12a; AGENT-21 to AGENT-23 with M13a; the rest with M14.
- **Live legs wait.** On the ECH keys and records for enclave endpoints (G-ECH-enclave) and counsel's review of the plain front (G-MCP-front). The stack runs go on without them.
- **Rendering.** Before folding this file, prepare its e2e-plan patch from the AGENT cases and the revisions to BOT-6 and ATTACH-6, and run it after the NOTICE patch (INTEGRATION-SECOND-PASS.md section 6). Section 10 then plans 653 tests by that file's section 6, which counts 623 after entry 30, or 652 by entry 30's own totals, which count 622; the two counts already differ by one on origin/main.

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

1. `ur signup --agent` makes the wallet key on the device, signs `wallet_auth` and creates the network, marked `agent_only`, with the free plan. The agent mints its own key and makes a proxied request. No step asks a person.
2. From a bucket already at today's per-source limit, a free sign-up is refused. The same agent signs up again with an x402 purchase in the flow, and once the payment settles it is admitted past the per-source limit, counted against the paid sign-ups' daily budget, which alarms when reached.
3. The recorder holds no address for either sign-up; the per-source limit counts as it does today.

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
3. Over the plain front the same call is refused as a birth. No key or code leaves the enclave in any step.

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

#### AGENT-13. The handoff, and the plain front's limits

*P0 · second pass and v1, on M14 · stack (test front, scripted MCP clients, a recorder at the front) · from CO-151, Q-AG-10*

**Who** — Two MCP clients without ECH: one that follows redirects, one that doesn't.

1. The first, set up with `mcp.bringyour.com`, gets a 307 to the enclave's address and reconnects there by SNI passthrough; TLS ends in the enclave.
2. The second is served by the plain front, which relays its messages to the enclave. The front's recorder shows them in memory only; after the session nothing remains but service log lines as Wording A says, with no IP address and keyed ids.
3. Over the plain front, a birth and a recovery code are refused. Before G-MCP-front is passed in config, the second client gets the handoff's instructions and no plain front.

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
2. The page names all five parties, the hidden and visible items, what the attestation proves and how to check it, and every limit §51.15 lists: clients without ECH, a client that doesn't check the attestation, DNS lookups, the provider inside the TEE boundary and physical attacks, traffic analysis, and Cathedral as offered, where the promise doesn't hold.
3. A word list fails the build on a superlative, and on "truly private" used as a claim.

<a id="agent-23"></a>

#### AGENT-23. `/agent-beta`: hidden until launch, then `/agents`

*P1 · second pass and v1, on M13a · stack (an ur.io build, a scripted browser, feature gates in config) · from UI-86, UI-87, UI-88*

**Who** — A visitor and a crawler, before launch and after.

1. Before launch, `/agent-beta` carries noindex and isn't in the sitemap; `/agents` describes only what works today and carries one line linking to it.
2. A section whose feature's gate is closed is absent from the built page, never shown as coming. The page carries its guardrails sign-off line.
3. At launch, `/agents` serves the new page, `/agent-beta` redirects there, the sitemap lists `/agents` once, and `agents.md` and the llms variants match it. Agents stays in the footer.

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
2. A device's attempt to publish its daemon's MCP port under any name is refused and recorded, as §13.7 says.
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

### Section 10 totals after the fold

The thirty AGENT cases add twenty-two P0 and eight P1 tests in one area. The revisions to BOT-6 and ATTACH-6 add no case. With DESIGN-SECOND-PASS.md's entries through 30 folded first, section 10 then has 652 tests in 51 areas, with 314 P0, 317 P1 and 21 P2, counted from entry 30's totals. The version 0 total stays at 211.
