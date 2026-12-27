## 1. Context, goals, and requirements

### 1.1 Purpose and scope

This section defines the sidecar infrastructure, its consumers, goals, and non-goals, and holds the R-CTX catalog and PLAN.md's tier table. It designs no mechanism and owns no X item; trust is §2, pricing §20, milestones §23.

### 1.2 Requirements

From [R:product] §2.2 and PLAN.md, as the directive and the cited owner decisions amend them; source keys and placeholders follow the front matter.

| Id | Requirement | Source | Owner |
|---|---|---|---|
| R-CTX-1 | `github.com/urnetwork/sidecar`, public from 2026-11-04, imports only connect; server and sdk import it; new pieces live there | PLAN.md:5-7; owner decision 118 | §4 |
| R-CTX-2 | `sidecar.Sidecar` holds an authenticated JWT, connect client, api, and encryption key | PLAN.md:14 | §5 |
| R-CTX-3 | `ur` speaks stdio MCP by default (help on a terminal), as a userspace subprocess of any harness | PLAN.md:17-20; PM:17; owner decision 57 | §16 |
| R-CTX-4 | One daemon serves many harnesses; runs in cloud containers without TUN or root; dials only allow-listable endpoints | UI:10-19; MK2:537; EXT:172-174; owner decision 49 | §5; §18.9 |
| R-CTX-5 | `sdk/sidecar.go` exposes key controls and joins the device (ip addr, port forward); the extension runs it as a web worker | PLAN.md:28-31; owner decision 26 | §18 |
| R-CTX-6 | A sidecar subprotocol carries peer and service messages; services push in real time | PLAN.md:15-16,55,119 | §6 |
| R-CTX-7 | A sidecar is a network client, enrolled interactively or headless; the free tier runs "any number of agents" | RA:929-930; P5:844; owner decision 4 | §5 |
| R-CTX-8 | A client token cannot administer the network or mint a network login | derived (`server/api/route_authz.go:123`) | §7 |
| R-CTX-9 | Agent tokens last at most 1 h, bind to the sidecar's key, and never enter the agent's environment | FB:139 | §5 |
| R-CTX-10 | Many users per network: roles, invitations, device approval, auth keys, tags; SSO on Team | PLAN.md:5,363; TM:384-1124 | §7 |
| R-CTX-11 | Once written, deny-by-default policy over clients, groups, networks, and sockets, signed into the encrypted config repo that every admitted sidecar evaluates; servers enforce its signed id-only projection, except on Community, where they hold none of it and check only that both ends are the network's clients, each sidecar enforcing its store's policy alone; grants carry approver and expiry; one switch revokes an agent's reach | PLAN.md:74,119; P5:680,729; owner decisions 3, 5, 6, 72, 105, 816 | §7, §8 |
| R-CTX-12 | MLS-managed keys: one group per directory, member devices its leaves, agents on per-generation X-Wing wraps; a network's member devices past the first 1,000 read its config and team directory groups by wraps; key generations wrapped in GKM, whose deliveries on Community live in the network's own local stores; one accepted Commit per epoch; no server holds group secrets or plaintext keys; lazy rewrap by checkpoint | PLAN.md:44-53,155-161,221; owner decisions 59, 60, 64, 114, 144, 182, 816 | §10 |
| R-CTX-13 | One directory is one git repo served by the sidecar; git identity is the client id; paths, names, messages, and contents are encrypted; the server sees only §11.5's header values, and of a Community network's stores nothing, an indexer enclave's provider seeing only those values where the enclave holds the network store (R-CTX-40) | PLAN.md:53-59; directive; owner decisions 2, 24, 81, 816 | §11 |
| R-CTX-14 | Diffs plus a checkpoint every N commits for versioned files, versionless ones keeping only their head (R-CTX-34); head read without a clone; subpath subscriptions; per-agent branches, tip compare-and-swap on git-mode refs, plain-git export | PLAN.md:55,63; MK2:513-531; owner decisions 141, 158 | §11 |
| R-CTX-15 | Blobs, and all durable evs and gkm state, in a new MinIO file cluster: an HDD segment cluster, and NVMe metadata clusters added whole under a drive write budget, each repo and its gkm group placed on one at creation; only rebuildable soft state in Redis; all of it the compute plans' and Team's, a fallen network's hosted copies aside until its downgrade's or lapse's grace ends (§20.7), since Community's, and Pro's without a compute plan (CO-125), lives only in local stores, on its own devices or its paid indexer enclave's persistent volume (R-CTX-40) | PLAN.md:61; owner decisions 2, 94, 116, 136-140, 145, 816 | §19 |
| R-CTX-16 | Vault and change set: every session and changed file, any harness or tool path, under the developer's keys, secrets redacted; restores are previewed, confined to the run's changes, and recorded | PLAN.md:107-109; P5:617-622 | §16 |
| R-CTX-17 | Two key domains: session contents for their author unless shared, actions and approvals for admins, while in a team network a run's who, what and where reach teammates by default (R-CTX-38); without the author's signed consent, admins add to the author's repos only the visible audit member, whose reads the author sees | P5:579,640; owner decisions 63, 126, 170 | §8.5, §10 |
| R-CTX-18 | Record primitives: signed append-only entries, approval and reach receipts, run coverage, retention, erasure | P5:892-904,941; owner decision 25 | §16 |
| R-CTX-19 | Listen on an abstract `<net>:<name>`; a dial reaches one listener, chosen by load | PLAN.md:69; owner decision 65 | §9 |
| R-CTX-20 | `<root>` (PLAN.md's ur.network) is its own zone, for user content only; each network owns `<net>.<root>`; every plan supports custom domains (CO-130) | PLAN.md:25,80,364; owner decisions 13, 14 | §12 |
| R-CTX-21 | The lbs pass `*.<root>` names to tlsedge, which routes them unterminated, by SNI, to a listening sidecar, where TLS ends; certificates are automatic | PLAN.md:80-84; directive; owner decisions 34, 39 | §13 |
| R-CTX-22 | Public names are explicit, authenticated by default, short-lived; the certificate key stays in the sidecar | P5:698-699; owner decisions 41, 42 | §13 |
| R-CTX-23 | SMTP edge: daily caps; end-to-end TLS to the MX behind a ZK-verified preamble (routing path, Message-ID); abuse reports join back to the sending network for tiered, domain-scoped halts (§14.8) | PLAN.md:87-97; owner decisions 30, 35, 37, 99 | §14 |
| R-CTX-24 | A local SMTP server on a receiver, reliably on a mail indexer (R-CTX-33), terminates `mx.<net>.<root>` (PLAN.md:104's `mail.<me>.ur.network`), stores mail encrypted, and sends through the edge; with no receiver online, mail waits on sender retries; the edge holds nothing; on Community the receiver is the store indexer or, with none, the one device the network's mail settings choose, so a mailbox stays in one store, every device finding it by who listens on `smtp/25/mx` and a device paired with it reading its mail live through it | PLAN.md:104; directive; owner decisions 12, 32, 34, 150, 816 | §15 |
| R-CTX-25 | Ids and burners: unlimited aliases and groups; burner addresses `<name>@<blabel>.<net>.<root>` under the network's wildcard MX, linkable through `<net>`; password, one-time auth, URL, notes | UI:68-73; MM:918; owner decisions 29, 32 | §15 |
| R-CTX-26 | Outside mail is untrusted; first mail to a new recipient awaits an I-8 approval, never an email reply; group fan-out | P5:707,736; RA:1584; owner decisions 75, 80, 142 | §15, §16 |
| R-CTX-27 | Route a client's subnets to that client; rewrite destination ip:port when IP-providing for the same network; a stable private address per sidecar in the network's random /16, which admins may cycle, or choose in 100.64.0.0/10 or RFC 1918 | PLAN.md:115-117; P5:686; owner decisions 4, 28, 132 | §17 |
| R-CTX-28 | With a policy, agents reach only granted ranges and model servers, and leave only through customer-run exits; without one, sidecar sources keep today's same-network reach, LAN, loopback, link-local and overlay included, disclosed in product copy | P5:689,774-781; owner decisions 50, 105, 120 | §8, §17 |
| R-CTX-29 | Servers hold only ciphertext plus a published metadata list, and nothing of a Community network's stores | P5:745,932; directive; owner decision 816 | §2 |
| R-CTX-30 | Tier limits (§1.8) only through `config/all/pro.yml` and `model.Pro()`; traffic bytes count toward the transfer balance, capacities are quotas; Community's storage, local only, is no quota (R-CTX-40) | PLAN.md:346-364; owner decisions 10, 27, 816 | §20 |
| R-CTX-31 | `ur share add` makes a link that `ur share get` redeems at most `--count` times; file transfer counts toward the transfer balance | UI:35-38,97 | §9 (D-SOCK-16) |
| R-CTX-32 | Each service is added vertically, through sidecar to server | PLAN.md:36 | §23 |
| R-CTX-33 | A network designates indexers, its always-on point devices for background services: receiving mail, mirroring record-class repos, search-index roll-ups and verification, keeping the all search partition synced, answering phones' searches (R-CTX-37), embedding later, and other services that need an always-on device; none by default, several may serve, a Team's receivers are indexers chosen for mail, and a designation grants no access; on Community the store indexer, the one indexer whose designation an Owner marks `store`, holds the network store, the network's one local store, which every device reaches end to end (R-CTX-40) | owner decisions 12, 58, 150, 177, 816 | §3.6, §5.8, §7.9, §11.13 |
| R-CTX-34 | Versioning per object: a file version is versioned (every version kept, as diffs) or versionless (only the head kept, whole). A replaced versionless version's content is purged once its replacement is certain, after about a minute for readers in flight, and versions written while versioning was on stay unless a repo admin drops the path's history (R-CTX-39). Each network has a default rule, versioning off above 64 MiB on the platform default, which admins edit, applied when a path is created (owner decision 167). No versionless file in config or mailcfg repos or on git-mode refs; a repo admin may lock a repo versioned. Large files in git go through git-lfs on a versionless store, collected once no ref tip and no commit of the last 30 days (per repo) references them | owner decisions 158, 160-165, 167 | §11 |
| R-CTX-35 | An encrypted search index, always versionless, in every repo but config, mailcfg and secret ones (D-EVS-43), locked repos included (owner decision 168), on unless a repo admin turns it off, and always on in the team directory (owner decision 171). Each committer adds its document-level trigram delta to the current bucket, in its push or, for git-mode refs and record streams, a companion push at most once a minute per writer on 1 KiB XFS blocks, else once every 5 minutes (owner decision 172), binaries skipped. Devices download it whole and search locally (I-19): two buckets of a per-repo window (30 days by default, 7-365) at once, an all partition in the background or on "search more", the newest version winning; an indexer (R-CTX-33), else a writer, rolls each expired bucket into all. Desktops and indexers keep all synced and verify against local text; phones and pages fetch it on "search more" or on Wi-Fi while charging, each device able to override, and show possible matches; once an indexer is designated, a phone's "search more" asks it instead (R-CTX-37). An erasure removes a document's postings | owner decisions 151-157, 159, 160, 168, 171, 172 | §11, §15, §16, §18 |
| R-CTX-36 | `ur search`, `ur agents` and MCP search tools: scope (repo, network, all), filters (agent, time, kind, path prefix, field) and "search more"; agents found by task, hits grouped by agent; hits labeled confirmed, possible or near; the daemon's per-network index cache (§5.9); only repos the caller may read, owner-bound ones under the owner's consent; untrusted hits' text only on request, the run tainted first (I-9) | owner decisions 126, 166 | §16 |
| R-CTX-37 | Once its network designates an indexer that may answer (none by default), a phone's "search more" asks it end to end while it is online and gets verified hits: an owner-bound repo only on its owner's consented device, replies padded to 16 KiB steps and the pair's reported bytes a fixed floor a window, so up to five pages report as none, another member's device only after the app names that member; otherwise the phone downloads all and searches its own index, with possible matches | owner decisions 175-178, 188 | §4.6, §6.10, §11.14, §18.4 |
| R-CTX-38 | One team directory per team network announces runs, workers and repos, each with who, what and where: runs by default, members opting out per member and project; every general and record repo at creation, unless its owner marks it private, and an owner may revoke an announcement. Members and their agents request access to repos and workers through it, access to a worker being reach to the services it announces, approved by the worker's owner or a tagged worker's sponsor. Session contents stay in the vault; the directory is its own MLS group under the config group's leaves rule | owner decisions 170, 171, 179-182 | §16.11 |
| R-CTX-39 | In v1 a repo admin, or in an owner-bound repo only its owner, can drop a path's history on a file-mode ref outside config and mailcfg repos: a signed action pending 7 days, in which any of them can cancel, unless `now` skips the wait; it deletes only content that the dropped versions alone name, keeps every statement and the head, and under a preservation hold defers its deletions silently | owner decisions 126, 173, 183, 184 | §11.7, §11.13 |
| R-CTX-40 | Community, the free edition, keeps every EVS repo and object, control repos included, only in local stores, held by the network's own devices or, where the person pays for one, by its indexer enclave on a provider volume that outlives its incarnations, a phone's island also riding its encrypted iCloud or Google backup unless switched off, each unbounded unless its holder's settings cap it; with no store indexer each device sees only its own store, its island, two islands paired by a safety number the person confirms on both reaching each other's services, never each other's storage, and once an Owner designates a store indexer, which retires the pairings, that indexer holds the single local store for every device, which each reaches end to end and caches; when the network takes a compute plan or becomes a Team its local content moves to the hosted store, and whenever a device holds local content outside its network's current store, every app shows the migration bar, which opens the migration wizard, writes merely queued for an away holder showing only a quiet sync status; compute plans and Team keep the hosted store, and Pro without a compute plan is local as Community is (CO-125; DESIGN-COMPUTE.md 48.11) | owner decision 816 | §3.6, §5, §7.9, §9, §11.11-§11.13, §18, §20 |

### 1.3 What exists today

Nothing in this design is built. The sidecar repo holds documents and no code, in two commits on `main` (2b5b0ab, 2026-11-03; 708bb45, 2026-11-05, which moved the business documents under `design/` and added DESIGN.md, its reviews, README.md, the research sheets and the search-index report and notes), published as it is, history included, from 2026-11-04 (owner decisions 117, 118; §4.3, §4.11); `sdk/sidecar.go` does not exist. The server has one `admin_user_id` per network, no members, roles, or policy, and only the `free` and `pro` tiers (`server/db_migrations.go:351-358`; `server/model/pro.go:429`; §20.3). §6.3, §13.3, §14.3, and §19.3 describe connect and the edges today.

### 1.4 The sidecar infrastructure and its consumers

Consumers (PLAN.md:5-31; D-CTX-1):

| Consumer | Runtime | Needs |
|---|---|---|
| The sidecar product, named recURd until owner decision 818: `ur` CLI and stdio MCP beside a harness (PLAN.md:17-20) | Go binary | every service |
| The sidecar product: ur.io/app and the team console (TM:7; RA:710-718; owner decisions 15 and 820) | browser sidecar (Q-CTX-2) | team, policy and record reads |
| The sidecar product: phone tab (MM:416) | sdk | record reads, agent chat |
| Burner email: app tab, password manager (MM:463-668; UI:66-85) | sdk | mail, evs |
| Burner email: ur.io quick tools (UI:159-165) | browser sidecar | mail, evs |
| Apps: device ip addr, port forward (PLAN.md:31) | sdk | bridge |
| Apps: extension worker (PLAN.md:28) | `sidecar.wasm` Worker (§18.8) | per §18 |
| Compute: a person in an app (owner decisions 733, 751, 783) | sdk, the app process, never the VPN component (owner decision 197) | the Harness as UI components on a local or remote model, each labeled; enclaves; web search and fetch; mail summaries and calendar events; connected services; the network's listeners; the compute balance; the support conversation with URnetwork's support team, which their agents join (DESIGN-COMPUTE.md §1.2) |
| Compute: a person on ur.io (owner decisions 793, 794) | the page Worker (§18.8), from M13a a full member device | the apps' Harness: a local model in a desktop browser with WebGPU, remote models and harnesses, the tools over C4, approvals on the page and its runs in EVS, as in the apps (DESIGN-COMPUTE.md §7.5, §15.4) |
| Compute: a developer at a terminal (owner decisions 733, 736, 737, 783) | `ur` daemon | `ur harness`, `ur enclave`, `ur ssh`, `ur git`, `ur web-search`, `ur fetch`, `ur calendar`, `ur connect`, `ur listeners`, `ur compute`, `ur support`, and the gateway for the harnesses they already use |
| Compute: Codex, Claude Code and other harnesses (owner decisions 736, 750) | the daemon's gateway on loopback | every catalog model by its canonical name behind one provider entry, billed to the compute balance, each call recorded with its whole context; web search through MCP's `web_search` alone (owner decision 758) |
| Compute: an agent in an enclave (owner decisions 737, 775) | `ur` inside a TEE VM | a full Debian with tools, a sidecar identity, an overlay address, EVS, the bundled SSH server and a Harness others attach to; for the initial version one of its sponsor's devices, with their access |
| Compute: the sidecar product (owner decisions 744, 757) | the record (§16.8, RECORD.md) | Harness runs recorded natively with their whole context history, model receipts with attested evidence, agent names, status summaries and inboxes |

**The compute extension.** DESIGN-COMPUTE.md, the owner's design of 2026-11-23 for compute, extends this design as RECORD.md does, governing the points it owns, as its answers in DESIGN-COMPUTE-AMENDMENTS.md govern theirs, and this design carries its amendments (its Appendix D) and the owner's statements behind it as owner decisions 733-776, the CO-n of its front matter numbered 732 + n, CO-45 and CO-46 of 2026-11-24, its support skill, as 783 and 784, and CO-47 to CO-49 of 2026-11-25, local models on ur.io's pages and model downloads, as 793 to 795: inference, local or remote, through the embedded Harness and the catalog's canonical names (owner decisions 733, 734, 741, 743 and 750); the compute balance, paid in fiat, its providers paid in gamma, its spend shown by service (owner decisions 735, 742, 754, 761, 762, 764 and 767), and who starts its payments again after an emergency stop (owner decision 1565); the gateway for existing harnesses (owner decisions 736 and 758); secure enclaves, their networking, the bundled SSH and git, and the local Harness's bundled tools (owner decisions 737, 738, 739, 740, 753, 755 and 775); the sidecar skill's names, summaries and inboxes (owner decisions 744 and 747); web search on Brave Search and Parallel, paid per search, each with its own privacy tier, and web fetch (owner decisions 748, 749, 759, 760, 763, 1498 and 1557); mail summaries, calendar events and the network's indexer enclave (owner decisions 751, 752 and 756); context history in EVS (owner decision 757); connected services (owner decisions 768 and 769); listeners (owner decisions 770 and 771); automatic approvals (owner decision 772); the support skill, the app's support conversation with URnetwork's support team, which agents write into, are notified in and read, the one conversation URnetwork's support reads in full, as the owner chose (owner decisions 783 and 784); ur.io working fully like the apps, its page Worker a full member device with local models in the browser itself, and the person's own devices as remote harnesses (owner decisions 793 and 794); model files downloaded from the api in chunks checked against a pinned index (owner decision 795); the disclosures every search, model, enclave, listing and the support conversation carries (owner decisions 765 and 766); and the research, the document's form and the owner's answers to its questions (owner decisions 745, 746, 773, 774 and 776). DESIGN-COMPUTE.md §19 schedules it as M11-M16, after M10 (§23.4). Since 2026-12-23 a person may also connect their own provider API keys for the Harness, for tuning runs and for their agents (owner decision 1136; DESIGN-COMPUTE.md §8.12). This is not built yet.

**The apps' and ur.io's UI.** DESIGN-UI.md, the owner's UI design of 2026-11-25 to 2026-11-30 with its mockups, designs the apps' and ur.io's screens, which owner rule 6 keeps out of this design, and lists what it changes here; this design carries those changes, the owner's statements UI-1 to UI-22 as owner decisions 907 to 928, UI-n numbered 906 + n, UI-23 being owner decisions 811 to 813, the owner's answers of 2026-11-26 and 2026-11-27 they rest on as 929 to 933, and the build's answer converting a network in place as 934. It carries the apps' five tabs and ur.io/app's same sections (owner decisions 907, 911; §18.1); Burner's categories, a per-use address with its inbox, its notes, its earlier addresses and a card per site holding a login and a passkey, and groups (owner decisions 912, 916, 917, 919; §15.8, §15.9); the mail tools (owner decision 918; §15.9, §21.8); per-use addresses with no cap and no daily limit, the plans and their prices, Team's seats on GitHub's model at one price in every region (owner decisions 911, 921, 922, 929, 930; §1.8, §20.4, §20.9); Account's Team and Bridge, roles as RBAC each with an IPv4 range, and Create a team converting the network in place (owner decisions 909, 920, 934; §7.5, §8.5, §17.4, §20.5); an agent's card (owner decision 910; §17.4); Sign in with URnetwork on every TLS edge in the first release (owner decision 926; §13.7); recurd.dev redirecting to ur.io/bot (owner decision 931), which owner decision 820 moves to ur.io/app (§12.4); a full export of Burner's mail and logins and of the agents' record (owner decision 932; §15.8, §16.8); and the guided team setup (owner decision 933; §7.8). The rest is DESIGN-COMPUTE.md's, the design owner's to revise, among it the bot's sessions and session pill (owner decisions 914, 915), web search (owner decision 923), local models on a person's own data (owner decision 925) and Cathedral as a second enclave option (owner decision 927); the site's, ur.io's pages and phones (owner decisions 908, 913) and its services for teams (owner decision 924); or DESIGN-NAMES.md's draft, names as identity (owner decision 928), whose questions are open (§7.12).

### 1.5 Features and promises mapped to PLAN.md services

§3.8 and the R-CTX owners map the sidecar product's seven features (PM:11-17) onto PLAN.md's services, and §7.11 takes the admin audit trail (P5:640,898; TM:1021-1029).

### 1.6 Needs PLAN.md does not cover

| Need | Source | Taken by |
|---|---|---|
| Agent identity and directory | RA:918-971,1854 | §7, §12 |
| Agent chat from web and phone; a broadcast "global mic"; agent-to-agent mail | RA:736-744,1304; MM:739-745 | §15, §16 |
| QR and MDM join | TM:648-771 | §7.8 |
| Every receipt names its relay | EXT:176-180 | §16.8 `ReachReceipt.relays`: named where the endpoint proves it, mail's sends and receives; any other receipt says that no relay is known |
| Global harness config with per-agent overrides: two keys act, PII hashing from M3 and `claims` from M6, applied at each run's next SessionStart, while capture narrowing, `reach`, `models` and `identity` wait for a later design (owner decision 452) | RA:986-1009 | §16.7 |
| Versionless objects; an encrypted per-repo search index; search in `ur` and MCP | owner decisions 151-166 | §11, §15, §16, §18 (R-CTX-34 to R-CTX-36) |
| A team directory of runs, workers and repos, with requested access; a phone's search through an indexer; an admin drop-history action | owner decisions 170, 171, 173, 175-184 | §4.6, §7.9, §8, §10, §11.7, §11.12-§11.14, §16.11, §18 (R-CTX-37 to R-CTX-39) |
| Community's storage on its own devices or its paid indexer enclave: islands and their pairing, a store indexer's network store found by who listens on `evs/store`, offline caches and write queues, the migration bar and wizard, export | owner decision 816 | §3.6, §4.5, §5, §7.9, §9, §11.11-§11.13, §18, §20 (R-CTX-40) |

### 1.7 Goals, non-goals, and promises that bind the infrastructure

Goals: one substrate for both products and the apps; every PLAN.md service designed to implementable depth, PLAN.md positions visible unless superseded (§1.14); servers see only ciphertext and the metadata list (R-CTX-29); runs where consumers run; scales horizontally on warp.

Non-goals: a model host or eval product (PM:21,47; MK2:618-620), the Harness, DESIGN-COMPUTE.md's embedded agent harness, being in scope and hosted models brokered, in a TEE or not by the person's choice (owner decisions 733, 734, 737, 750); a token (P5:934; owner decisions 15, 108); app, console, or extension UI (PLAN.md:28), which DESIGN-UI.md designs (1.4), including OS password-manager registration (MM:465); a general exit for agent traffic; FB’s public board, update cards, new web form and status mail in G5, with the private support conversation, feedback service and human triage included in the first release (D-CTX-4; owner decision 783); record semantics and exports (RECORD.md; owner decision 25); the instruction-file writer (P5:629) and run cost.

Promises (D-CTX-3):

| Promise | Binds | Conflict |
|---|---|---|
| "Private from us"; sessions "stay with their author unless shared"; storage "hold[s] no key" (P5:579,745) | R-CTX-13, R-CTX-17, R-CTX-29, R-CTX-38 | none for session contents (directive; owner decision 126); in a team network a run's who, what and where reach teammates unless its member opts out (owner decision 170) |
| "The relay carries only ciphertext"; the "certificate key stays in the sidecar"; mail "encrypted on arrival" (P5:681,699,708) | sidecar traffic, R-CTX-21, R-CTX-22, R-CTX-24 | none (directive; D-PROTO-6) |
| Owner decision 72's policy wording, replacing TM:814 | R-CTX-11 | none (owner decisions 3, 5, 6) |
| "end-to-end encrypted" (P5:928) | R-CTX-29 | claimed now, without P5:930-931's audit and reproducible builds; the security page discloses the unaudited cryptography (owner decisions 77, 99, 119) |
| Agents "reach only granted ranges, and leave only through exits you run" (P5:689) | R-CTX-28 | holds once a network writes a policy; the allow-all before it is disclosed (owner decision 120); and the listeners rule, which the implicit document, once an Owner or Admin acknowledges `listeners:publish` for the network, and every new document carry, grants every client, agents included, each listed service of the network unless its person hides it or an admin narrows the rule, the copy saying so (owner decisions 770, 771; DESIGN-COMPUTE.md §26.7); on Community each sidecar and host enforces it alone, the server's gates checking only that both ends are the network's clients (owner decision 816) |

### 1.8 Tiers and limits as PLAN.md states them

PLAN.md:348-364, verbatim:

```text
Community
Pro
Team [$100/month+usage based overage]


[all of these count towards transfer balance]

Encrypted Storage   1GB, 20GB, 200GB
Send Emails/day       5   200 20000
DNS entries           5   200 2000
TLS edge              1   20  200
IP and port forward   [unlimited]
recurd                [all]


Team management including SSO [only team]
Custom domain   [only team]
```

Owner decision 27 kept these quotas and priced Team at $100 a month for 5 billable seats, then $20 per extra seat; the owner's plans of 2026-11-25 and 2026-11-26 replace its storage and Team's price (owner decisions 911, 922, 929, 930; §20.4): Community, Pro and Team, with 100 MB of storage on Community and 100 GB on Pro, each paid Team seat adding Pro's caps to the team's, pooled, Team's first three seats $10 a month or $80 a year together and each further seat the same, one price in every region, seats bought up front on GitHub's model (§20.9), and Enterprise named as custom services. The other quotas stand; overage, on transfer and storage only, uses existing rates (owner decision 122). Owner decision 816 replaces Community's 1GB of hosted storage with local stores on the network's own devices, or on its indexer enclave's persistent volume where the person pays for one, unbounded unless a holder caps them. CO-125 also makes Pro local. The later decisions in DESIGN-COMPUTE.md 48.11 replace the old storage allowances and overage with hourly charges against compute credits for hosted bytes on Compute plans and Team (§20.4, R-CTX-40). CO-130 extends custom domains to every plan. §20.3 gives the code's `free` and `pro` limits today, and §20.8 counts sidecars. pitch5 sells Solo, Team, and Assured (P5:844-846).

### 1.9 The owner's decision list

Owner decisions 1-150 settle every X item and every owner question raised before the v1 additions, the five raised in the 2026-11-04 peer review included (owner decisions 141-145: Q-EVS-8, Q-MCP-6, Q-OPS-9, Q-KEYS-15, Q-OPS-10); that review closed the Q- items left to it (Appendix B). Owner decisions 151-166 (2026-11-05) add versionless objects, the encrypted search index and search in `ur` and MCP, all in v1 (R-CTX-34 to R-CTX-36); owner decisions 167-184 (2026-11-05) answer the v1 questions (Q-PROTO-4, §6; Q-ACL-11, §8; Q-KEYS-16, §10; Q-EVS-19 to Q-EVS-23, §11; Q-MCP-7 to Q-MCP-9, §16; Q-SDK-6, §18; Q-ABUSE-7, §21; Q-PHASE-9 and Q-PHASE-10, §23.12) and add a phone's search through an indexer (R-CTX-37), the team directory (R-CTX-38) and the drop-history action (R-CTX-39). Owner decision 185 (2026-11-05) answers the SDK fixes' question, and owner decisions 186-191 (2026-11-05 and 2026-11-06) the final meta review's (Q-EVS-24, §11, whose answer owner decision 190 refines; Q-PROTO-4's answer, §6, which owner decisions 188 and 191 amend; the presence countersignature's reach, §7). Owner decision 197 (2026-11-09) puts only IP and port forwarding in every app's VPN component, always on and self-contained (§17, §18), and its design raised two owner questions: Q-SDK-7 (§18), which owner decisions 215 and 216 decide and owner decision 491 amends, and Q-BRIDGE-8 (§17), which owner decision 484 decides. The front matter lists each decision with its implementing sections.

### 1.10 Glossary seed

Terms are defined once, in Appendix C. The one most sections share is the **indexer**: a device its network designates as an always-on point device for background services, such as receiving mail and mirroring record-class repos; a network has none until an Owner, an Admin or a member designates one (R-CTX-33; §3.6; owner decisions 150, 177). On Community one indexer, the store indexer, which an Owner designates, also holds the network store, the network's single local store, running evs's own code on its disk: an always-on computer the person runs or, where a provider keeps a persistent volume for it, the network's paid indexer enclave; until one is designated each device holds its own island, whose storage only it and the sidecars it admits see, though two islands may pair to reach each other's services (R-CTX-40; owner decision 816).

### 1.11 Alternatives considered

| Option | Pros | Cons | Verdict |
|---|---|---|---|
| One substrate (PLAN.md:5-31) | One identity, storage, edge, abuse pipeline | Burners linkable per network (owner decision 32); one mail reputation, shared with api and connect ingress (owner decisions 29, 124) | Adopt |
| A stack per product | Isolates reputation | Duplicates everything; contradicts PLAN.md | Reject (owner decisions 15, 108) |
| A hosted sidecar for browser surfaces | One runtime for every page | Keys and plaintext on URnetwork servers | Ruled out (directive; owner decision 26) |
| Community's storage hosted, 1GB as PLAN.md:355 sells it (owner decisions 27, 122) | One store; a network's devices share at once; server gates for every tier | URnetwork holds and pays for free networks' data | Superseded: local stores (owner decision 816) |
| Community's control repos hosted and its content local | One policy and server gates for Community | Hosted state for a free network; two storage homes per network | Not taken (owner decision 816) |

### 1.12 Decisions proposed

**D-CTX-1 (proposed).** The sidecar infrastructure is the `sidecar` module and `ur` CLI, the new server services (§3.8) with team management and access control, and `sdk/sidecar.go`; consoles, app UI, harnesses, and model hosting are outside it. *Why:* PLAN.md:5-31; owner rule 6.

**D-CTX-2 (proposed).** R-CTX's Owner column, with Appendix F's trace of each PLAN.md line, is the traceability root; section tables gain no R-CTX column. *Why:* Appendix F's join makes a per-section column redundant.

**D-CTX-3 (proposed).** The §1.7 promises are requirements as the directive and the owner's decisions amend them, and product copy follows each amendment (owner decisions 119, 120, 170); owning sections record departures from PLAN.md. *Why:* owner rule 8.

**D-CTX-4 (QD-1644, QD-1646, QD-1692).** The support conversation and feedback service for `product: urnetwork` ship in the first version (DESIGN-COMPUTE §28, owner decision 783). M11 provides local logs and preview. M13a includes the client, skill, tools, apps, SDK, `ur support`, outbox and human triage. Apply R-CTX-9 to tokens. Sending requires G-SUP-service, including the signed host and disclosure. Keep queued messages without the host. G5 follows v1.

**D-CTX-5 (proposed).** Model access is a bridge forward plus a per-sidecar, per-model grant (§17, §8); model-name routing and per-request signing (P5:779) stay out of scope. *Why:* both need an HTTP proxy that PLAN.md lacks.

### 1.13 Open questions

**Q-CTX-1.** Must the server services be self-hostable (P5:576,903)? **Decided by owner 2026-11-03 (implied by owner decision 48):** at the later assured stage; engines reach URnetwork-only infrastructure only through operator-core's interfaces, whose instances an `Env` creates (D-REPO-3; owner decision 251), and v0 ships no bundle. *Residual:* none.

**Q-CTX-2.** Which runtime serves browser surfaces besides the extension? **Decided by owner 2026-11-03 (implied by owner decision 76):** the extension's `sidecar.wasm` (owner decision 26), in a page Worker admitted read-only and labeled as served code (§2.8 EX7; §18.8), ephemeral for the quick burner (Q-SDK-4). **Amended by owner 2026-11-25 (owner decision 794):** from M13a ur.io's page Worker is a full member device running the apps' Harness, no longer read-only. *Residual:* none.

**Q-CTX-3.** What is a sidecar team in URnetwork terms? **Decided by owner 2026-11-03 (implied by owner decision 59):** a new team network (owner decision 55) plus each member's personal network, one daemon hosting a `Sidecar` per network (owner decision 23; §7.5). **Amended by owner 2026-11-30 (owner decision 934):** team-create converts its caller's personal network into the team in place, so a team is its creator's network, converted, beside each other member's personal network (§7.5). *Residual:* none.

**Q-CTX-4.** Cross-cutting (§9, §11). Who designs `ur share` (R-CTX-31)? **Closed by peer review 2026-11-04:** (a), §9 (D-SOCK-16): a blinded `share/<token>` socket served while the sharing sidecar runs, a 256-bit secret in the link's fragment, a durable use count under §16's reserve-before-effect discipline (D-MCP-11), an expiry (24 h by default, at most 30 days; `ur share rm` ends one early), bytes on the transfer balance; (b) would change format 1, which freezes at M2. *Residual:* none.

### 1.14 Departures from PLAN.md

None in §1; Appendix F traces every departure.

### 1.15 Interfaces

- **Provides:** the R-CTX catalog, consumers, scope boundary (D-CTX-1), §1.7's amended promises, PLAN.md's tier table.
- **Consumes:** the directive (CONVENTIONS §0), the owner's decisions, and §2.18's disclosures.
- **Subprotocol messages, API routes, Tables, Services and config:** none.
- **Assumptions about other sections:** §2 publishes the metadata list; §9 designs R-CTX-31's `ur share` (D-SOCK-16); §1.6's owners confirm their rows; §5, §11, §15, §16 and §18 confirm R-CTX-34 to R-CTX-36; §4, §11 and §18 confirm R-CTX-37, §16 R-CTX-38, and §11 R-CTX-39; §3.6, §4.5, §5, §7.9, §9, §11, §18 and §20 confirm R-CTX-40 and R-CTX-33's store indexer (owner decision 816).

### 1.16 Risks

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Promises published before the design meets them cost trust | High | Critical | key authority from v0 (owner decision 3); the security page's disclosures (§2.18; owner decisions 119, 120) |
| Scope creep from 63 product needs ([R:product] §2.2) slips the schedule | High | High | R-CTX is the scope; additions need a Q- item |
| Community's data lives only on its own devices or its indexer enclave's volume, so losing the store indexer or an island's device, or a cloud VM holding it deleted, or a provider enclave stopped past its compute grace, with its store neither moved nor kept, loses what no export or cache holds, and a browser may clear its island (owner decision 816) | Medium | High | the storage screen says where the data lives, an enclave's provider named, and offers an encrypted export (`ur storage export`); a phone's island rides its OS backup, sealed, unless switched off; each device's cache; compute plans and Team keep hosted copies; scheduled backups are [Later](DESIGN-DEFER.md#evs-scheduled-local-backups) |

### 1.17 Phasing

No build work here. Owner decision 9 runs the sidecar product and mail with burner as two tracks after the shared M0-M2 (§23.5). Versionless objects, the search index and its CLI and MCP tools ship in v1 as storage format 2, whose numbers format 1 reserves at M2 (owner decision 163); format 2 is §23.4's milestone M10, on track A beside M6 (owner decision 169), with the drop-history action (owner decision 173) and a phone's search through an indexer (owner decision 175); the team directory (owner decision 171) ships at M6 on format 1's record streams, its cards and index with M10 (§16.11; D-PHASE-11). Community's local stores (R-CTX-40; owner decision 816) land where its answer 17 puts them: islands, caps, export and import and the migration engine between an island and the hosted store with M2's storage, the network store over `evs/store` with its cache and write queue at M5, when sockets land, with islands' pairing and sockets' list of listeners (its answers 19 and 23), the apps' bar, wizard, storage settings and sync status at M8, with owner decision 817's cloud setup wizard and enclave platform, and the deliveries rule with M7's and M9's mail (§23.4).
