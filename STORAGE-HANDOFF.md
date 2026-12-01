# Community local storage and cloud setup: implementation handoff

Written 2026-12-01 by the build's orchestrator, at the owner's request ("We need to update the design docs and create a handoff for the implementer"). It is for the developers and agents who build owner decisions 816 and 817. It says what changed, where the design says it, what to build at which milestone, and which rules bind the work.

Where this file and the design disagree, the design wins: DESIGN.md for the system, DESIGN-COMPUTE.md for enclaves and the cloud adapters, and DESIGN-UI.md for screens. HANDOFF.md's general rules (branches, gates, testing, changing the design) apply unchanged.

## Contents

1. The short version
2. What the owner decided
3. Where the design says it
4. The model on one page
5. What to build, by milestone
6. Rules that bind every change
7. Open items
8. External lead times
9. Changing the design

## 1. The short version

- **Community keeps nothing on URnetwork's servers.** Every EVS repo and object of a Community network lives in a local store on the network's own devices. That includes its control repos (config, mailcfg, secret), its authorization log and gkm's key deliveries. Pro and Team are unchanged: they use the hosted store.
- **Islands.** With no store indexer, each device holds its own store, its island, with its own Genesis, config, authorization log, keys and repos. It sees only that.
- **The network store.** Once an Owner designates a store indexer, that device runs the same evs code on a local disk backend as the network's one store. The store indexer is one of three things:
  - an always-on `ur daemon` the person runs;
  - a cloud indexer in the person's own GCP or AWS account;
  - an indexer enclave on a disk that outlives its incarnations.
  
  Every other device reaches the store over the `evs/store` socket. While the holder is away, a device works from its cache and queues its writes.
- **Migration.** A migration bar in every app opens a wizard whenever a device holds local content outside its network's current store:
  - after a store indexer is designated;
  - after an upgrade to Pro or Team;
  - during a downgrade's or a lapse's grace;
  - after a store move;
  - while restoring an export.
  
  The wizard asks about each clash: keep both, merge or skip.
- **Gates and api on Community.** Gates check only that both ends are the network's clients, and each sidecar enforces its store's signed policy. Api holds no Community log, projection or rows. It keeps only hints: the store row and the mail receiver row.
- **Downgrades and lapses.**
  - A chosen downgrade to Community is read-only for 30 days, warned at 7 and 1 days, then the hosted copies are deleted.
  - A Pro or Team lapse gets 90 days, warned at 30, 7 and 1, and mail keeps arriving.
  - Paying at any point restores everything.
- **The cloud wizard (817).** The apps set up indexers and confidential-VM enclaves in the person's own GCP or AWS account, billed by that cloud. Cloud credentials stay on the device. This brings the enclave platform for those two clouds into v0, at M8.
- **When:**

  | Milestone | What lands |
  |---|---|
  | M2 | Islands, the local backend, caps, export and import, migrations between islands and the hosted store |
  | M5 | The network store over `evs/store`, the cache and the write queue |
  | M7 and M9 | The delivery rules |
  | M8 | The apps' storage screens; the cloud wizard and the enclave platform |

## 2. What the owner decided

The full record, with each question's options, cost and the answers not taken, is in `design/source/owner/DECISIONS.md`, entries 816 and 817.

### 2.1 The owner's words

816: "We need to change the storage plan for the community free edition to only local storage. Local storage means evs files are stored locally, with unbounded or bounded size (configurable). This means that each device sees its own storage. If there is an indexer, the indexer becomes the single local storage for all devices. We need to update the design docs and create a handoff for the implementer. Does that make sense?" Then: "When the network upgrades to a pro or team, the local files should sync to the hosted files. There should be a banner in the app that has unmigrated local content that launches a migration wizard flow to complete the migration." And: "Anytime there are local files that are not synced to evs, the local migration bar should appear in the app that launches the wizard."

817: "Why don't we just add an enclave wizard to the app that also takes a gcp, aws, or cloudflare login, and sets up the indexer or enclave for you on one of those clouds. The customer would pay their account on each platform, it would not be billed through us. Does that make sense?"

### 2.2 Decision 816's answers

| # | Question | Owner's answer | What it means |
|---|---|---|---|
| 1 | Which repos are local? | Everything local | Control repos too; each island has its own policy and keys |
| 2 | The indexer's role | Indexer runs evs | The same evs code on a disk backend; devices use the same protocol and checks |
| 3 | The holder is offline | Work locally, sync later | A cache, a write queue, and today's version checks on reconnect |
| 4 | Sizes | Unbounded, cache bounded | Stores unbounded unless capped; caches 2 GiB on phones and browsers, unbounded on desktops |
| 5 | What shows the bar | Migrations only | Queued writes show a quiet sync status, never the bar |
| 6 | Clashes | Ask per clash in the wizard | Keep both, merge or skip; singletons offer merge or skip |
| 7 | A downgrade | Grace period, then wizard | Read-only for 30 days, warned at 7 and 1 days, then deletion |
| 8 | Deliveries | Sender retries until online | Mail and deposits go only to an online receiver; nothing waits on URnetwork's servers |
| 9 | Durability | Say it plainly + export | The storage screen says where the data lives and offers an encrypted export; no automatic backups |
| 10 | Gates | Devices enforce alone | Gates treat a Community network as one with no config repo |
| 11 | May an enclave hold the store? | Enclave may hold it | A paid indexer enclave may be the store indexer |
| 12 | On which disk? | Persistent volume only | Only on a volume that outlives incarnations; otherwise the option isn't offered |
| 13 | A Pro or Team lapse | Longer grace for lapses | 90 days, warned at 30, 7 and 1 days; paying restores everything |
| 14 | Mail during a lapse | Keep receiving mail | A lapse's grace still takes mail deposits; a downgrade's takes none |
| 15 | A phone's forwarding | Accept for Community | A policy narrowing reaches a sleeping phone at the app's next run; a revocation cuts off at once |
| 16 | Phones' islands in OS backups | Allow OS backups | Sealed objects in iCloud or Google backup, behind a switch that is on by default |
| 17 | When | Islands at M2, store at M5 | The network store waits for sockets at M5 |
| 18 | A Team whose payments all lapse | Teams follow answer 13 | It falls to Community with the 90-day grace. This replaces DESIGN-UI's Q-UI-47 drop to Pro's caps |

### 2.3 Decision 817's answers

| # | Question | Owner's answer | What it means |
|---|---|---|---|
| 1 | What the wizard sets up | Indexers and enclaves together | Plain VMs and confidential VMs, both with persistent disks |
| 2 | Which clouds | GCP and AWS only | No Cloudflare |
| 3 | Which enclaves | Both kinds | The indexer enclave and agents' enclaves, on every tier |
| 4 | The login | Device-only, scoped role | Sign-in on the device. The app keeps only a least-privilege credential, in the keychain, never on URnetwork's servers |
| 5 | When | With the apps at M8 | The enclave platform for these clouds moves into v0 |

## 3. Where the design says it

| Topic | Where | Ids |
|---|---|---|
| Requirements | DESIGN §1 | R-CTX-40, R-CTX-33 (amended) |
| Trust: what servers see, accepted losses, cloud custody | DESIGN §2, §2.8 | D-TRUST-11, D-TRUST-12, Q-TRUST-10, Q-TRUST-11 |
| Topologies: islands, the store indexer, cloud hosts; flow F14 | DESIGN §3.6, §3.7 | D-ARCH-5 |
| Code placement: the root families `storage_` and `cloud_`, and `cli/cloud_boot.go` | DESIGN §4 | D-REPO-10, D-REPO-11 |
| The daemon: the `storage` component, settings, event, `storage.*` methods, first boot on a cloud VM | DESIGN §5.4, §5.8, §5.9 | D-CORE-21 to D-CORE-26 |
| HeadCheck with the holder as sequencer; hints | DESIGN §6.4, §6.8 | D-PROTO-23 to D-PROTO-25 |
| Islands' Genesis, the holder's log, `IndexerSet.store`, admission bit 4, handoff, upgrade adoption, revocation at api | DESIGN §7.9, §7.10 | D-TEAM-34 to D-TEAM-40, Q-TEAM-12 |
| Community gates; the listeners-only session between islands | DESIGN §8.9, §8.10 | D-ACL-26 to D-ACL-28, Q-ACL-12 |
| The `evs/store` socket; egress-only cloud hosts | DESIGN §9 | D-SOCK-17 to D-SOCK-20 |
| Key deliveries in the store; recovery after an OS-backup restore | DESIGN §10.5, §10.8 | D-KEYS-28, D-KEYS-29, Q-KEYS-17 |
| **Local stores: the storage service, local backend, islands, network store, caps, migration engine, export and import, deletion, lost holders, OS backups** | **DESIGN §11.13.1** | R-EVS-27 to R-EVS-33, D-EVS-72 to D-EVS-82 |
| The cache and the write queue | DESIGN §11.11 | |
| Migration in the repo lifecycle; deposits | DESIGN §11.12 | |
| Community names and TLS without grants | DESIGN §12, §13 | D-DNS-13, D-TLS-16 |
| Mail: the one receiver, deposits at the holder, lapse mail, the outbox | DESIGN §14, §15 | D-SMTP-24, D-MAIL-17 to D-MAIL-21 |
| MCP on Community: offline and queued results, no storage or cloud tools | DESIGN §16 | D-MCP-36 to D-MCP-39 |
| Listeners on islands | DESIGN §17.11 | D-BRIDGE-28 |
| sdk: `Storage()`, `CloudSetup()`, phone and browser islands | DESIGN §18 | D-SDK-33 to D-SDK-39 |
| Operations: the grace pass, image publishing, hosted-only SLOs | DESIGN §19 | D-OPS-23 to D-OPS-25 |
| Tiers and tier changes, transfer, cloud billing | DESIGN §20 | D-QUOTA-13 to D-QUOTA-19 |
| Abuse on Community | DESIGN §21 | D-ABUSE-9 |
| Tests: fault schedules, invariants, conformance, privacy class CC5 | DESIGN §22 | R-TEST-13, R-TEST-14, D-TEST-19 to D-TEST-21, FS-127 to FS-147, FI-31 to FI-35 |
| Milestones | DESIGN §23.4, §23.6, §23.7 | D-PHASE-13, D-PHASE-14 |
| Enclave stores, the customer-cloud provider, its adapters and gates | DESIGN-COMPUTE.md §4.4, §9, §11, §19 | D-ENC-19 to D-ENC-22, D-BAL-16, D-CPHASE-10, EPC-10, G-CLOUD |
| Compute data on Community: runs, history, programs, skills, listeners | DESIGN-COMPUTE.md §7, §24, §26, §29 | D-CCTX-3, D-HARN-17, D-CACL-9, D-CTXH-13, D-LSTN-14, D-PROG-11, D-SKILL-13 |
| recURd's logs in local stores | RECORD.md | D-RECORD-16 |
| Screens: storage ST1-ST17, cloud wizard CL1-CL10, desktop menu D1-D3 | DESIGN-UI.md | UI-24 to UI-26, Q-UI-57 to Q-UI-79, D-UI-1 to D-UI-12 |
| End-to-end use cases | DESIGN-E2E-COVERAGE.md | L1-L13, CW1-CW6 |
| Deferred | DESIGN-DEFER.md | `evs-scheduled-local-backups`, `mail-community-receiver-gate`, `smtp-community-sealed-reports` |

## 4. The model on one page

```text
Pro, Team                   Community, no store indexer        Community with a store indexer
---------                   ---------------------------        ------------------------------
devices --HTTPS--> hosted   laptop: island (own Genesis,       laptop ---evs/store---+
evs (clusters, §11.13)      log, keys, repos)                  phone  ---evs/store---+--> store indexer: the
api writes the log;         phone:  island                     ur.io  ---C4, M13a----+    storage service on a
gates enforce it            NAS:    island                     each keeps a cache        local backend, holding
                            each sees only its own             and a write queue         the network store
```

- **Terms** (Appendix C defines them):
  - **local store:** a store on one of the network's devices;
  - **island:** a Community device's own local store while there is no store indexer;
  - **network store:** the single local store held by the store indexer;
  - **holder:** the device whose storage service holds a store;
  - **current store:** hosted, the network store, or the island;
  - **migration bar** and **migration wizard**: the banner and the flow it opens.
- **The holder's roles** (§11.13.1). The storage service is keyless (I-1). It does everything a hosted component does for a store:
  - evs's routes and deposits;
  - gkm's key-delivery routes;
  - api's verification and sequencing of the authorization log;
  - hints over `evs/store`, waking sleeping phones through `POST /sidecar/hint`.
- **What api keeps for a Community network.** Accounts, clients and enrollment; quotas; names; the store row (`network_store`, a hint for finding the store); and the mail receiver row (`mail_network.receiver_sidecar_id`). It keeps no log, no projection and no rows.

## 5. What to build, by milestone

Each package names its design anchor. The fault schedules and exit criteria in §22 and §23.4 are the acceptance tests.

### 5.1 M2: islands and the local backend

1. **The local backend and the storage service** (§11.13.1, §4's `storage_` family, D-REPO-10). It lays out §11.4's place names under `<state>/store/<network_id>/`, with a second store only during a migration. It keeps in process the soft state hosted evs keeps in Redis. It runs GC, drops and purges locally. The evs and gkm engines come in through `SidecarConnectSettings.StorageEngines`. The evs conformance suites run unchanged against both the hosted and the local backend.
2. **Islands** (§7.9, §11.13.1). Each island has a first-use Genesis and the device's own log sequencer, doing the same check against S(tip) and the same append api does. App and browser roles run the service for their own island only.
3. **Caps** (§11.13.1, §20.7). A held store is unbounded unless capped. At the cap, pushes that add payload are refused, while maintenance, erasure and config pushes pass, with no closure pacing at a local cap. The cache defaults (2 GiB on phones and browsers, unbounded on desktops) apply on Community only.
4. **Export and import** (§11.13.1). Export writes sealed objects plus a manifest, and the manifest's format freezes with format 1 at M2. Import is a migration source.
5. **The migration engine, between islands and the hosted store** (§11.13.1, §11.12):
   - **Moving.** Each object is verified at the destination before the source is freed. A move resumes after a kill at any step. The log goes first, whole.
   - **Clashes.** They are resolved per kind; §11.12 holds the merge rules, including D-UI-6's `vault`, `agents` and `mailcfg` cases.
   - **Keys.** RK_g goes to the destination's holders as a LATE delivery.
   - **Admissions.** A device is admitted to the destination first, and sidecars admitted only in the source are listed for re-admission.
   - **Upgrade.** Api verifies the migrated log from its Genesis and adopts it (`POST /network/config/adopt`).
   - **Downgrade and lapse.** The hosted store goes read-only through §20.7's list. Taskworker's `DowngradeGracePass` sends the warnings and does the deletion (§19, D-OPS-23). `grace_end_time` is written when the grace starts. It moves once, and only if the first warning goes out late.
   - **Paying inside a grace.** Paying or upgrading makes the hosted store current again and hands the log back to api through the adopt route (D-TEAM-36). A site loss during a grace keeps the grace and re-seeds the hosted copies.
6. **Gates' Community rule and revocation at api** (§8.9, §7.10). A Community network looks like a network with no config repo. A revoking device also removes the client at api (`POST /network/remove-client`).
7. **`ur storage`, §5.8's `storage.*` methods and `SidecarEvent` kind `storage`** (§5): `status`, `cap`, `cache`, `export`, `import` and `migrate`, the last with a destination for downgrades and removals.
8. **Memory.** Migration, export and import stream through Blobs under §11.15's 4 MiB working set (owner decisions 814 and 815). Each gets a child-probe working-set test.

### 5.2 M5: the network store

1. **The `evs/store` socket** (§9, D-SOCK-17 to D-SOCK-19). It uses a plain socket name, and each dial names its holder. Unadmitted clients of the network get only the pre-admission routes. It carries evs's HTTP routes end to end. Relayed bytes debit transfer, and a direct path debits nothing.
2. **Designating the store indexer** (§7.9). `IndexerSet.store` (`ur indexer add --store`) is reserved at M2 and honored from M5.
   - An Owner sets it from one of their devices, whose island seeds the network store.
   - Exactly one indexer holds the store. An enclave qualifies only with admission bit 4, `persistent_disk`. A cloud VM never bootstraps an island of its own; it is only ever designated.
   - Devices find the store only through api's `network_store` row, and every `evs/store` dial names its holder. The designating and moving devices write the row, api checks only that the writer is a client, and admission treats the row as a hint, comparing safety numbers on both devices before anything moves.
3. **The cache and the write queue** (§11.11). Devices read and write through the cache while the holder is away; they never evict queued writes, and a read of uncached content waits. A revocation goes first in the queue. The quiet sync status reads "N changes waiting for `<holder>`".
4. **Migrations into and out of the network store, and store moves** (§11.13.1). This includes the `EvsMoved` merge boundary (D-EVS-82) and recovering a lost holder from mirrors, caches, exports and phones' OS backups (D-EVS-81).
5. **HeadCheck with the holder as sequencer** (§6.4). Devices witness one another's pins, so a holder that shows them different logs is caught.
6. **The listeners-only session between islands** (D-ACL-28). Islands of one network may exchange `LISTENERS` and nothing else. A remote Harness attach between islands is refused. The desktop menu's live ask (DESIGN-UI D3) depends on this session.

### 5.3 M7 and M9: deliveries

- **The receiver** (§15.4, D-MAIL-17). A Community network's mail receiver is its mail repos' holder, kept in `mail_network.receiver_sidecar_id` and set through `PUT` and `DELETE /mail/receiver`. With no receiver online the edge answers with a temporary failure, the sender retries, and the edge holds nothing.
- **No cross-network deposits.** Mail between networks is internet mail through the edges (D-KEYS-17). Deposits come only from the network's own sidecars, queued while the holder is away (D-MAIL-18).
- **Grace mail** (D-MAIL-20, D-MAIL-21, D-QUOTA-17, D-QUOTA-19). A lapse's grace takes mail deposits up to the storage limit the lapsed tier had. A downgrade's grace takes none, so mail waits until the wizard moves the mail repos first.
- **The outbox** (§14, D-SMTP-24). The outbox, sent copies and the send watch live in the current store.

### 5.4 M8: the apps and the cloud wizard

1. **The storage screens** (DESIGN-UI ST1-ST17, §18's `Storage()`, D-SDK-33 to D-SDK-37):
   - the migration bar in every app;
   - the wizard and its variants;
   - storage settings, with OS backups on by default;
   - the status lines;
   - the store enclave's countdown.
2. **Phones and browsers** (§18.4, §18.8):
   - phones' islands live in the app container and are served only while the app is open;
   - browser islands live in the origin private file system and arrive with C4 at M13a;
   - on Android, Auto Backup carries at most 25 MB per app, so the cloud backup mostly helps iPhones;
   - an iPhone restored onto a new device needs the recovery binding, because iCloud's keychain copy restores only to the same device.
3. **The cloud wizard** (DESIGN-UI CL1-CL10, §18's `CloudSetup()`, D-SDK-38 and D-SDK-39; DESIGN-COMPUTE §11, D-ENC-20 to D-ENC-22):
   - **Adapters** for GCP and AWS in the `cloud_` family, over the standard library, with no cloud SDK (D-REPO-11).
   - **First boot** (`cli/cloud_boot.go`, D-CORE-26). The VM enrolls with a single-use invite that expires in 15 minutes and is read from GCE metadata or IMDSv2 user data. The wizard checks the identity on the VM's serial console before admitting it.
   - **Credentials.** Setup on Google asks for the broad `cloud-platform` scope, holding the token in memory only. The app then keeps only a narrow credential: X.509 workload identity federation on GCP, IAM Roles Anywhere on AWS. It can:
     - start, stop, resize and delete the stack's VMs and disks;
     - read those VMs' serial consoles;
     - manage the stack's list of trusted device identities.
     
     Each device has its own key and CA. Revoking a device removes its cloud identity in the same act.
   - **Machines.** GCP Intel TDX (A1), GCP AMD SEV-SNP (AP), and AWS SEV-SNP (AP), the last in Ohio and Ireland only. Each has a persistent data disk, which meets decision 816's answer 12.
   - **Networking.** Egress only, on the VM's own address, with no inbound rule (D-SOCK-20).
   - **Images** (§19, D-OPS-25). GCP public images and AWS public AMIs, built reproducibly; AWS's enclave image is on Ubuntu 24.04. Enclave measurements go in §4.10's two-person signed `SHA256SUMS`. Enclave updates happen only by a planned move, after a fresh sign-in or an AWS stack update, since the kept credential creates nothing.
   - **Exit** (§23.4). From the app, create a cloud indexer and a cloud enclave in each cloud's test account. Google sign-in runs in test-user mode until Google verifies the app.
4. **MCP** (§16). The evs tools answer `offline` from the cache and queue writes (`queue_id`). Agents get no storage, migration or cloud tool; those are the person's acts.

### 5.5 Later

These live in DESIGN-DEFER.md: scheduled local backups, a gate on Community's receiver row, and sealed report copies for Community. Bittensor providers' persistent volumes wait on those providers (DESIGN-COMPUTE's EPC-10 and the written asks before M11).

## 6. Rules that bind every change

- **I-1 and I-2.** The storage service is keyless, like evs. No URnetwork component sees plaintext. A cloud provider sees what hosted evs's servers would see, plus, on a plain VM, the daemon's memory, as on any VPS (§2).
- **No cloud credential ever reaches URnetwork's servers** (FI-35's custody invariant). Privacy class CC5 scans holders' stores, exports and backups.
- **One evs code path, two backends.** No Community-only fork of the protocol. Clients check everything as they do against the hosted store.
- **Pro and Team are unchanged.** Every Community rule is conditioned on the tier.
- **Memory** (owner decisions 814 and 815). Every new path streams through Blobs under §11.15's 4 MiB working set, with a child-probe test.
- **The person's acts.** Designating a store, migrating, exporting, every cloud act (create, start, stop, resize, delete, share) and the OS-backup switch are confirmed acts in the apps or the CLI, never an agent's tool.
- **Copy.** Say simply what the product does, its price and its safety. No competitor talk and no fear copy. The storage screen uses the owner's sentences.

## 7. Open items

**For the owner to confirm** (proposed, marked so in the design):
- paying inside a grace hands the log back to api through the adopt route (D-TEAM-36, §7.17, §11.13.1), a mechanism the consistency pass added so that "paying restores everything" holds;
- a site loss during a grace keeps the grace and re-seeds the hosted copies (D-OPS-23);
- the limit on lapse mail (D-QUOTA-19, D-MAIL-21);
- what counts as a chosen downgrade (D-QUOTA-18);
- the store row at api (D-EVS-73);
- the listeners-only session between islands (D-ACL-28);
- no mail on non-receiver devices without a store indexer (D-MAIL-19);
- the seven desktop-menu questions (Q-UI-73 to Q-UI-79), recommended and built as recommended.

**Effects the owner should know:**
- A Community person's devices share nothing until a store indexer exists.
- Without one, a phone that isn't the mail receiver can't make burners.
- After a chosen downgrade, inbound mail waits until the mail repos move.
- On Community, a policy narrowing reaches a sleeping phone's forwarding only at the app's next run.
- Before M13a, ur.io reaches no Community store.
- Server-side gates no longer protect Community networks.
- A thief holding an unlocked device could remove the person's other devices at api; they re-enroll, and nothing is lost.
- AWS enclaves run in two regions only.
- Google setup asks the broad scope.
- Enclave image updates need a sign-in.

**Design gaps to close before their milestone:**
- **Routing between islands.** §17 doesn't yet say how a device routes D-ACL-28's dials to a listed entry on another island, whose overlay addresses come from that island's own block. Close it before M5, which brings that session.
- **The S14 scenario.** It is registered in `sidecartest/scenario.go` under a newly minted owner task, `EVS1-M5-01`, for the network store. The task needs its ledger entry when M5's tasks are cut.

**To check at M8's entry, not yet confirmed in vendor documentation** (DESIGN-COMPUTE notes):
- NitroTPM together with SEV-SNP on AWS;
- the `ec2:Attribute/InstanceType` condition key;
- tag conditions on Roles Anywhere;
- permission conditions on Google's federation providers;
- which disk types Google's c4 TDX takes.

## 8. External lead times

- **Google's verification of the app's OAuth scopes** (§23.7). It gates only the GCP path's public release, not M8's smoke tests.
- **AWS SEV-SNP** availability beyond Ohio and Ireland, and Dedicated Hosts, which stay Later.
- **Written asks to Hippius, Cathedral and Lium** about volumes that outlive a VM (DESIGN-COMPUTE §11.3, §19.6).

## 9. Changing the design

As HANDOFF.md section 11 says: edit `design/source/`, rebuild with `design/source/build.sh`, and read `asm/v7/validate.json`. Add an owner decision through `design/source/README.md`'s checklist. DESIGN-UI.md, DESIGN-COMPUTE.md and RECORD.md are edited directly.
