## 19. Server services: deployment, data stores, operations

### 19.1 Purpose and scope

This section maps §9-§15, §18, §20 and §21's services to warp blocks, lb routes, addresses, stores and rollout classes. It owns X13 (the file clusters, decided: hardware, drive settings, telemetry, protection states, growth), the push sender, host clocks, the schema summary and dumps, `dnsedge` in connect-alt, the signers and the NS addresses, paging, gates and runbooks, and the published cloud images and CloudFormation template (owner decision 817); §10 owns gkm's sizes, §11 objects, placement and the write budget, §12-§14 DNS, the split and sending, §18.7 the wake trigger, §21 abuse review, §23 milestones. Community's stores are local, on its own devices, outside the clusters, their sizing, durability targets, SLOs and recoveries (owner decision 816; §11.13.1); only a downgrade's grace keeps a Community network's hosted copies here, until 19.4's grace pass deletes them.

### 19.2 Requirements

| id | requirement | source |
|---|---|---|
| R-OPS-1 | Horizontally scaled services in server | PLAN.md:5 |
| R-OPS-2 | "The file blobs are stored in minio in a new file cluster" | PLAN.md:61 |
| R-OPS-3 | Storage as §20.4 gives it, in place of PLAN.md's 1/20/200 GB: Community's, and Pro's without a compute plan, local only, on the network's own devices, so the clusters hold the compute plans' and Team's | PLAN.md:355; owner decisions 816, 911; CO-125 |
| R-OPS-4 | Servers see only ciphertext and small headers; client IPs are never logged | owner directive 2026-11-03; I-13 |
| R-OPS-5 | Migrations apply before code, compatible with the running release | connect/CODESTYLE.md:87-89 |
| R-OPS-6 | No PostgreSQL on packet paths; PgBouncer transaction pooling; Redis hash tags | connect/CODESTYLE.md:106 |
| R-OPS-7 | Services are built, pinned, rollout-classified and dark until enabled | build/all/deploy-rollout.zsh:24-39 |
| R-OPS-8 | Push without repeating the 2026-07-15 pubsub meltdown | PLAN.md:119; server/model/peer_model.go:31-36 |
| R-OPS-9 | One site, no off-site file-cluster copy; site loss recovers from devices; sidecar tables dumped daily off site, kept 14 days (ops-2) | owner decisions 89, 90, 94 |
| R-OPS-10 | Self-hosted DNS in connect-alt on every edge at the site, two edge addresses its NS; no dedicated addresses for user traffic, mail or DNS | owner decisions 34, 69, 71, 123, 124, 808 |
| R-OPS-11 | Business-hours abuse review in v0, with a pager for registrar, registry and law-enforcement emergencies from M5; infrastructure pages out of hours from M3; 24/7 review in v1 | owner decisions 95, 134, 143 |
| R-OPS-12 | The first metadata cluster: 8 × Samsung PM9A3 1.92 TB, 2 per host, EC:4 (~7.7 TB usable); every metadata drive within 0.8 DWPD and 50% of rated write IOPS but for P0 work past the refill, which pages (19.8); growth only by adding clusters | owner decisions 136-140, 145, 186 |

### 19.3 What exists today

- A service is `server/cli/<svc>` plus a block in `vault/<env>/services.yml`'s top `versions[]` (warp/README.md:86-97); `beta 1 + g1 99` are lb upstream weights (warp/warpctl/config.go:1661).
- lb: 4 hosts, 10 interfaces, plus transparent ones on fireside and crisp (vault/main/services.yml:338-464), each keying one zone (450/min, burst 150, 50 connections) per `$binary_remote_addr` outside `exclude_subnets` (:66-80; warp/warpctl/config.go:1541-1599). http servers own TCP 80 and 443 with 16 MiB bodies (warp/warpctl/config.go:1301); nginx has `realip` and `ssl_preread` (warp/lb/Dockerfile:53-58). Stream ports send PROXY v1 (warp/warpctl/config.go:2506-2512) and yield router rules (warp/warpctl/vyos.go:238-300); host-pinned services own only UDP ports (warp/services/services.go:704-716).
- Postgres: one primary, no replica; the main dump reads a base-backup copy on edge-6, incremental against the base it keeps, every Sunday and Thursday at 06:00 UTC, its timer held since 2026-11-04 until the redesigned dump lands, one-off runs aside (xops/main/ansible/inventory.yml:152-182; on 2026-11-03 the newest dump anywhere was planetoid's of 10-03, :172-174), and keeps 9 generations (~4 months; :186-193); planetoid pulls daily and keeps 2 latest, 1 weekly and 1 monthly generations (host_files/planetoid/backup/README.md:3-6). edge-5 also pulls physical base backups of the primary, `main-pgbase-<date>` generations on its MinIO drives, by hand while `pg_basebackup_timer_enabled` is false (xops/main/ansible/playbook-pg-basebackup.yml:1-25). Redis: 48 masters, no replicas (xops/main/ansible/REDIS.md:3); rdb bundles kept ~8 months (inventory.yml:194-202).
- MinIO: edge-5, shared, at its request ceiling in the 2026-11-01 PUT surges (now capped at 1,024), without PR #21653 (inventory.yml:282-360; playbook-minio-clusters.yml:36-37).
- Host clocks: xops configures no clock sync on the hosts; warpctl sets NTP only on the routers (warp/warpctl/vyos.go:1236-1239).
- monitor notifies only through Slack (server/monitor/alert_slack.go:269); nothing pages.

### 19.4 Service blocks

**Charge grant rotation (QD-1501, QD-1509).** In the key rotation procedure, `warpctl oauth keygen|promote <env> --set=chg` writes `oauth-jwks-chg.json`. List it in tlsedge’s `secret_files`. Load it at startup and every ten minutes by default. Deploy tlsedge between generation and promotion and retain the retired key for 30 days after its successor.

Blocks are `beta 1 + g1 99` on every lb host unless noted. Each lb host so runs a beta and a g1 process of tlsedge, and of mxedge's router, side by side, and every process of an edge service holds its own `urnetwork-edge` client slot, one of 4 that no other running process of that service on the host holds, so no two connect one client (§13.6; owner decision 577), and taskworker's idle client reap leaves these clients alone, so an unused slot stays deployable, and marks nothing while its process has no good read of sidecar.yml (§13.6; owner decisions 591, 622); running those blocks as g1 alone is the fallback should they ever need no canary.

| Service (§), blocks | Name, routes, ports | State; ready also needs | `secret_files` |
|---|---|---|---|
| api (existing) | `api.bringyour.com`: `/network/*`, `/sidecar/*`, `/acl/*`, `/approval/*`, `/tls/*`, `/smtp/*`, `/mail/*`, `/abuse/*`, the abuse role's `POST /abuse/action` refused by the lb from outside the operators' addresses (§21.10; owner decision 532); internal `/internal/gate/*` for the gate services (§8.9), which the lb refuses from outside; reaches gkm's drop-key route under a deposit token it issues itself, for §14.8's report intake | — | the oauth issuer's signing keys; the SHA-256 of each gate caller class's bearer; the abuse files `abuse-staff.yml` (each staff bearer's SHA-256), `abuse-flaggers.yml` (each trusted flagger's key hash) and `abuse-mailbox.yml` (the record MAC key and seal public key; §21.8, §21.10; owner decision 535); `monitor.yml`, monitor's own file, for the notice pager's webhook (§21.8; owner decision 612); the first metadata cluster (`proj/`, `projrows/`, `rev/`, `hold/`) |
| evs (§11) | `evs.bringyour.com`: `/evs/*`, segments on `streamable_paths`; W2 | §11.8's objects; each cluster's sentinel readable: `sentinel/_`, which xops writes at provisioning and evs's, gkm's and taskworker's hosts HEAD every 30 s with their block's own credentials, so the check is that these credentials reach this bucket, a missing or unreadable one reading not ready (§2.8's evs-30; owner decision 258), the HEAD, the admin info read and the engines' store probes going outside the per-host connection cap, so a block's own queue never reads as the store failing (§11.15's fan-out; owner decision 790); while its gate is enabled, sidecar.yml's `evs.blocks`, the env's evs block count, by which each process divides `evs_unpaid_read_rate` (§20.6), a block whose gate is enabled with no count refusing to start (19.11; owner decision 500) | JWKS, redis, every cluster, from v1 with DELETE on the segment bucket for §11.13's purge, receipt MAC keys (current and previous), and its gate bearer, `internal-gate-evs.yml`, which it reads its quota with (owner decision 662) |
| gkm (§10) | `gkm.bringyour.com`: `/gkm/*`; W2; reaches api's internal `POST /internal/gate/sidecar-identity-clients` for §6.8's hint addressing (§5.15; owner decision 686) | §10.6's objects | JWKS, redis, metadata clusters, and its gate bearer, `internal-gate-gkm.yml`, which it reads its quota with (owner decision 662) and resolves its hints' client ids with |
| sockets (§9) | `sockets.bringyour.com`: `/socket/*`; W2; reaches api's `/internal/gate/*` (§8.9) | Redis; ticket key; projection loaded | JWKS (the svc- set, `oauth-jwks-svc.json`, under which it verifies §9.8's service tokens and §7.8's `rev/` objects, as evs and gkm do; owner decision 588), redis, ticket keys (written by `sidecarctl sockets ticket-keygen`, §9.8), its gate bearer, and the first metadata cluster under `file-clusters-sockets.yml`, a user that reads `rev/` and nothing else; never auth.yml or `jwt.yml`, the verify-only by_jwt keyring and its `jwt-jwks.json` being gone with `sidecarctl jwt export-jwks` (owner decisions 497 and 578, reversed) |
| dns (§12): API; `dnsedge`, the edge role, in connect-alt's blocks on every edge (19.5; owner decision 808); each such host's signer, `dnssigner-<host>`, one host-pinned warp service of one image per host, one block each (19.11; owner decision 809) | `dns.bringyour.com`: §12.8's routes, journal feed, its internal routes under `/dns/internal/`; edges: every lb_alt interface's UDP 53, beside WhoDis, and TCP 53 (W9); signer: W12's socket | API: `dns_*`, `{dns}`; edge: nothing of connect's readiness, `dnsedge` answering no zone query before its first self-checked view; signer: its verified key | API: JWKS, pg, redis, DNSKEY windows, the SHA-256 of each internal caller class's bearer (`internal-verify.yml`); edge: the class's one bearer (`internal-dnsedge.yml`) in connect's blocks (owner decision 810); signer: the current ZSK, in a signer-only directory outside the vault tree (owner decision 902) |
| tlsedge (§13) | behind W1's split on 443; 8443, 8883 and 5671 unsplit (W7; owner decision 121) | `{tes_}`, `{vhk}tls:`; K platform clients of its own slot (§13.6); its first snapshot of the label and custom-host maps and the suspensions (§13.5); tlsedge.yml's `blocks`, the lb hosts running it, without which it refuses to start (§13.9) | redis; `pg-tlsedge.yml`, its restricted Postgres role: SELECT on `dns_label`, `network_dns_custom_host`, `network_tls_suspension` and §12.9's suspensions, INSERT on `tls_connection_record`, nothing else (owner decision 495); the `edge` class's gate bearer (§13.6) |
| mxedge (§15): the router | TCP 25 (W4) | §15's tables, `{mxr_}`, `{mxc_}`, `{vhk}mx:` | redis; `pg-mxedge.yml`, its restricted Postgres role, which reads what the router routes and probes by and inserts only its connection records, in batches off the connection path, the direct-MX prober's results going to api (§15.4; owner decisions 495, 639); the `edge` class's gate bearer (§13.6) and feed credentials |
| mxedge-platform (§15): the platform listener, the router's binary in its own role (§15.15) | TCP 25 on `rpt.bringyour.com`'s two lb interfaces (W4) | `{mxc_}`, `{vhk}mx:`; §14.8's intake (smtp-5), `SmtpReportIntake` from `smtpedgeservice` in process, writing `smtp_complaint` and `smtp_dmarc_daily` (MG5) through a pool of 2 (19.7); no `MxEdgeStore`, which its readiness waives (owner decision 495) | redis; pg, for the intake's tables; its own gate class's bearer, `internal-gate-mxedge-platform.yml`, never the `edge` class's, which only api's role-mail notice route takes (§8.9, §21.8), and feed credentials; the platform-mail key; from M9 smtpedge's X-UR-Ref keys, `smtpedge-x-ur-ref.yml`, in a fragment of its own applied with smtpedge.yml, under which its report intake attributes references, a listener without them attributing nothing and saying so at start (owner decision 650) |
| smtpedge (§14): g1 1 on 2 sending hosts; `exposed: false`, `cap_net_admin` | outbound 25 from its hosts' shared lb addresses by fwmark (warp/warpctl/config.go:2689; owner decision 124) | `smtp_*`, `{smq_}`; addresses bound | the `edge` class's gate bearer (§13.6), X-UR-Ref keys |
| taskworker (existing) | — | the jobs §7, §10-§14, §20 and §21 list, the downgrade grace pass among them (below); the push sender | adds every cluster (GC, hourly evacuation and packing with v1's versionless sweep, shreds, gkm's reconciler, and from v1 §11.13's drop dry runs and jobs, P2 under D-OPS-21, with the segment-bucket DELETE it already holds) and the write budget's and HDD capacity's loops, ACME, EAB, Web Risk, APNs and FCM keys, certs' bearer for dns's internal routes (`internal-certs.yml`), `abuse-mailbox.yml` for the abuse worker's record mail (§21.10), `monitor.yml` for the notice pager's webhook (§21.8; owner decision 612), and the breakers' `abuse-postmaster-tools.yml` and `abuse-snds.yml`, beside the feed mirror's second copy on its host (§21.5; owner decision 611) |

Gate services with no database, sockets, tlsedge and mxedge, and evs and gkm for quotas, read projections, rows, listen facts, the over-limit list and §20.14's quota routes from api's `/internal/gate/` surface, gkm and mxedge also §5.15's lookup of sidecars' current clients (owner decision 686): each caller class holds its own bearer, one vault file per class, connect's first, which api verifies as §8.9 says, and the lb refuses the prefix from outside (owner decision 340): evs's and gkm's are `internal-gate-evs.yml` and `internal-gate-gkm.yml`, which their blocks mount and xops' edges play restricts with the other scoped secrets, the owner drawing both at M2 (owner decision 662), and mxedge's platform listener holds `internal-gate-mxedge-platform.yml`, a class of its own (owner decision 650). dns's internal routes, under `/dns/internal/`, take the same scheme from their own callers (§12.8; owner decision 417): the dns edges' one bearer above, as lbmap's is one for every interface, the site's and the outside monitor's (`internal-monitor.yml`, `internal-monitor-outside.yml`), certs' in taskworker's `secret_files` and lbmap's (`internal-lbmap.yml`) in the lb's, each its own vault file holding current and previous values, verified by the dns API block from `internal-verify.yml`. A `sidecarctl` command draws a class's bearer (owner decision 638): 256 random bits as the current value of the caller's file, the old current kept as previous when the file exists, so a rotation is the same command, and the value's SHA-256 as the class's line in the verifier's file, api's for a gate class, both files 0600 and neither value printed, as `sidecarctl abuse mailbox-keygen` writes its files (§21.10); the owner runs it, the `edge` class's first (§13.6), and moves both files into vault.

New blocks serve `GET /status` on port 80, mount `{vault: no, config: yes, site: no}` and set `env_vars: {WARP_VAULT_HOME: /srv/warp/secrets}`, so `Vault.RequireSimpleResource` reads their `secret_files` unchanged, Ansible making each mounted file 65532:65532 mode 0400, as playbook-edges.yml makes grafana.yml. They run as user 65532, call `server.ScrubCommandLogs()` first and gate readiness on the column above (server/router/warp_handlers.go:214): `sidecarhost.Run` latches on `Engine.Ready()`, and a block with Postgres also runs the shared check and its groups' markers. Non-issuer blocks mount only their audience's public JWKS (§7.8), not today's signing keys (server/oauth/token.go:258-268). Each block learns the service URLs it calls from its environment: its binary reads `UR_API_URL` and `UR_SOCKETS_URL` as its flags' defaults, a flag given still winning, and its fragment's `env_vars` sets them to `https://<service>.${WARP_DOMAIN}`, connect's `UR_DNS_URL`, for `dnsedge`, to `https://dns.${WARP_DOMAIN}` (owner decision 902), which warpctl writes out with the env's primary domain when it renders the unit, since systemd would read `${...}` as its own, so no fragment holds a production name and each env's blocks call their own env's api through the lb, whose `internal_routes` keep the internal prefixes to the site (W8; owner decision 661). In the first release the health checks behind warpctl's DNS records stay HTTP on port 80; checks over HTTPS come after it (owner decision 1374). So an interface whose split is broken stays in those records until it is drained by hand (W7).

- **Own credentials.** Each block's `secret_files` hold its own: its file clusters' MinIO user and policy in `file-clusters-<service>.yml`; a push-only metrics user in `grafana-push-<service>.yml`, which `grafanaPushSettings` reads before vault's `grafana.yml`, so a compromised hostile-facing block's credential is revoked and rotated alone, no new block mounting `grafana.yml`; and a restricted Postgres role in `pg-<service>.yml`, which server's pool reads before `pg.yml` (owner decision 495), its db the role's own PgBouncer entry, `bringyour_<service>`, to which HBA rules hold it (19.7; owner decision 659).
- **Fragments.** Each block is written as a fragment in `warp/services/sidecar-blocks/`, checked by warp's loader on a synthetic base; `warpctl services apply-fragment` merges it into vault's top version, allocating ports by warp's rules and printing a diff, a step the owner runs, since no agent reads vault.
- **smtpedge's capability.** `cap_net_admin` extends warp's two capability allowlists (warp/services/load.go:167, warp/warpctl/run.go:159) to smtpedge alone, set on its binary in the image as a file capability, so it still runs as 65532 (owner decision 597). A small static Go helper built in server writes the binary's `security.capability` extended attribute in a build stage, running from a bind mount so it never ships, with no new runtime package and nothing fetched, the reviewed package list and D-OPS-1 unchanged; a test in server/cli/smtpedge reads the built attribute back as getcap would, and a release check refuses an smtpedge image whose binary lacks the capability, which would otherwise show only at the first dial, as EPERM at `SO_MARK`.
- **Writers that share a process** (owner decisions 785, 788, 796). api and taskworker each install their own `hold/` writer, api's on its first cluster beside `rev/`'s and on api's write budget, for a hold's renewal (§21.9), and each install's removal takes out only its own, so where both run in one process, as server/cli/all runs api, connect and taskworker together, neither's end clears the other's. There each delete runs under the MinIO user of the role that deletes, since api's user on the first cluster, as xops' policy-api.json.j2 renders api's row above, deletes nothing: taskworker's `hold/` writer is current whenever it is installed, whatever the order of installs, and api's only where no worker's is, so placement, a renewal, the restore and `AbuseHoldPass` all write through the worker's, each If-Match the object it read; `rev/`'s writes go through api's signing store and its sweep through the worker's sweep store wherever one is installed, else the issuer's (§7.8); and the authorization log's sequencer (§7.9) takes an issuer slot, api's, which every log route and the issuer's tick and activation handoffs read, and a worker slot, which retention, effects and the tick and activation tasks read, falling back to api's where the process holds none, since retention deletes `proj/` and `projrows/` objects. Each install's removal takes out only its own. Built by fix tracks all-process-store-slots (server 91df4a146, 59c67331e, 14cad6626) and all-process-worker-deletes (server 62e93daa8, 49291a9fd, f9a741f61), cli/all's test running api's parts as api's MinIO user and taskworker's writers as their own.
- **Jobs.** `ServiceHost.Tasks` is nil in evs and gkm processes, whose jobs run in taskworker and reschedule themselves; a job is enqueued only from a process with Postgres, and an engine that needs one from a request path raises it as a question.
- **Downgrade grace** (owner decision 816, §20.7, D-OPS-23). Taskworker's hourly `DowngradeGracePass` rechecks the hosted log, tier and funding in Postgres before each step. A compute tier in any state or a Team balance whose window has started puts the copies on credits, even after a fall. Clear any downgrade grace then. Only suspension under QD-1898 may start a deletion clock for these copies. Two cases remain for uncharged storage.
  - **Only after the move home** (owner decision 1188; the move home is built, owner decision 1593). Neither case below starts, warns or deletes before the person's own app has finished bringing the network's log home, and the days count from then where that is later (§20.7). The same holds for a network whose Team's or compute plan's credits ran out (owner decision 1203).
  - **Market fall.** When Pro falls to Community with a hosted log, the spent pass's 60-second detector writes a provisional end 90 days after `NetworkDowngradeTime` (§20.5). The hourly pass starts any missed window and reads the market reason within a day. Only a recorded customer cancellation shortens it to 30 days. Otherwise keep the lapse, including when no reason is available (QD-1549, D-QUOTA-18). Warn 7 and 1 days before a chosen downgrade's end and 30, 7 and 1 days before a lapse's. A payment ending the fall clears its grace.
  - **Pro plan change.** The first pass seeing local Pro with uncharged hosted bytes and a hosted log sets `grace_change_time` and a 90-day window. Use that start for warnings and deletion. Warn as for a lapse with kind `change`. Renewing Pro leaves this start intact. Migration of all bytes or a hosted plan clears the grace. A later market fall replaces it with a fresh window and warnings (QD-1933).
  - **Both.** Queue each warning once in the account message outbox (§7.8), keyed by network, the relevant start, lead and recipient. A late first warning moves the end to its send time plus its full lead, without moving the start. Require every warning and its lead before deletion. Recheck eligibility and use the network and that same start for the deletion id. Only then take 19.10's orphan-log path. Each repo, active or deleted, moves to shredding by If-Match with no signer, as a DELETE with now does, with the same id on every retry. Reads end. Each metadata cluster shreds one network at a time (§11.12, §11.13), stopping at phase 4 under a preservation hold (§21.9). A create's or a migration's outcome is waited for until 24 hours after the end, and then the next network's turn comes. The same is to hold for a shred that hasn't finished 24 hours after it began. The unfinished repo keeps its state, its network's log and an error in the server's log on every run. A repo that moved away with content left here takes no turn: its removal runs beside, and only its own network's log waits for it (the shred's limit and the moved repo are in the server's code, neither tested nor joined yet, 2026-12-24). After the last shred remove the network's proj/ and projrows/ objects, its sidecars' gkm/ objects on the first cluster (§10.6) and its `network_acl_head` row. Under sidecar.yml's `downgrade_grace` (19.11), observe only logs the warnings and deletions it would make, warn only sends warnings, and on enables both.
- **A deleted account's hosted storage** (owner decision 1167; §11.13.1; built in the server, not joined yet, 2026-12-24). The job `network.deleted_storage` is queued by a network's deletion in its own transaction, never by a timer. The deletion reads the log's head and the ids of every device the network ever had, since their rows go with it. The job is due 20 minutes later: service tokens live 15 minutes, and api drops their mirrors within 5 more. Nothing is queued for a network that never had hosted storage (no `network_acl_head` row and no `network_quota_state` row).
  - **Repos first.** Every repo the log names, the log held to that head, moves to shredding by §11.12's step for a gone network, and `evs.shred` is queued for each. The job reads the record of the deletion again before each repo, so a network that a restore took back ends it. It looks again every 15 minutes, and after the last shred takes the second stage, under the same once key.
  - **Then the log and the devices' objects.** Api's Redis keys for the log, `gkm/dkey/<network_id>/`, `projrows/` and `proj/` go, then rows a nightly count may have written since, and last the `gkm/` objects of the devices, 500 to a request. The nightly count writes no row for a network in `deleted_network`.
  - **When it stops.** A network whose row exists, or one that is missing without a `deleted_network` row (a restore's, §19.10), ends the job with nothing deleted. A log that is missing although the deletion recorded a head, or that holds no entry, is refused as unread and never taken for a network without a repo. The request then stays and is looked at daily. `sidecar.yml`'s `reseed` and `restore_hold` make the job wait 10 minutes. The switch of a plan's end, `downgrade_grace`, doesn't stop it.
  - **Under a preservation hold** the job reads no hold before a repo moves, so the keys go on the same day. The shred stops at its phase 4, and the log and the `gkm/` objects, which hold no secret key, wait for the hold's end (§21.9).
  - **For the operator.** `sidecarctl network deleted-storage <env> [--list]` counts the hosted storage of accounts deleted before the job existed and changes nothing. It leaves out accounts whose request is under way and those deleted in the last 3 days, and names what the job can't read or delete: a missing log, a repo that names no account, and the log of a standing account past its plan's grace. `--queue=<count>` queues the job for them, only while the count is still that number, and never for a network with no record of its deletion.
  - **A log that doesn't read, at a plan's end.** The grace pass leaves that network as it is and looks again after 1, 2, 4 and so on up to 24 hours. The wait lives in taskworker's memory, so a restart looks at each once at once.
- **Checking every hosted log (§7.9; written, not run yet, 2026-12-24).** `sidecarctl network check-logs <env>` replays every hosted log once, changes nothing, and prints which a reader would refuse. It exits 0 only when none is left. It is run before the first Team goes live, and again when a build judges a log by a new rule.

**Push sender (owner decision 88).** A continuous taskworker loop delivers §18.7's triggers; nothing subscribes per client (R-OPS-8):

```text
input    each {wakeq_<shard>} stream, read through one consumer group, so an entry has one sender, and held by
         due time; an entry left unacknowledged is XAUTOCLAIMed after 30 s idle, but not one whose sender waits
         for the vendor's retry, which its sender keeps (XCLAIM, each 10 s); entries older than 60 s, past
         §15.6's hold, are dropped and trimmed (clients resync, §6.8)
due      it MGETs {scp_<C>}ack, tok and tokrev: an ack at or past the entry's hint, or no token, drops the
         entry; otherwise it wakes, then XACKs (WK1-WK5, §18.7)
token    {scp_<C>}tok projects sidecar_push_token at the revision {scp_<C>}tokrev holds; api applies each
         change through §18.7's script, which refuses one older than tokrev or over 60 s past its TIME read;
         apps POST /sidecar/push-token at each launch; taskworker's 60 s pass reconciles each hash slot
         whose {tokgen_<n>} sentinel is absent or names another master's run_id, 90 s after it found it
         (§18.7's loss step), so one master lost or restarted from an old dump costs its slots that wait and
         ~2 s per million tokens, and re-applies the rows changed since 2 min before its last completed run
         began (§18.7's sweep); no Postgres read per hint
rate     per client, one wake per 10 s, plus one at the window's end if a hint arrived inside it; per APNs
         device 3 an hour (§18.7), per FCM device and topic 1 a minute; §6's hourly key for POST /sidecar/wake;
         counters under {wake_<C>}, each expiring within 1 h
errors   429 and 5xx: at most 3 retries with backoff, or after the vendor's Retry-After where that is longer, and
         none past the entry's 60 s; an entry waits for its retry in the heap and never at a worker, so no vendor's
         wait keeps another device's wake, and its window and cap are taken once; APNs 410 or FCM UNREGISTERED
         tombstones the row only while its revision equals the tokrev read with that token, then applies the
         tombstone (§18.7)
metrics  by platform, topic and result, never ids or tokens; sized for twice Y2's 6,000 hints/s
```

**Compute's blocks** (owner decisions 735, 742, 759, 760; DESIGN-COMPUTE.md §14.2, §21.5). A `compute` service block runs the broker and orchestrator, `computeservice` on server/cli/compute, with its taskworker jobs; and `searchsigner`, the search payer's rate-limited signer, runs internal, on hosts of its own, apart from the broker's, with no public route.

### 19.5 Load balancer, addresses, certificates

**Deploying tlsedge (QD-1509).** Use §19.4’s charge grant rotation. Deploy after generation and before promotion. Retain a retired key for 30 days after its successor.

| # | Change | For |
|---|---|---|
| W1 | §13.4's SNI split on every lb interface (owner decision 34), realip from PROXY so zones key per visitor; each interface runs the split drained first, out of DNS answers (warpctl's Route 53 records; the dns edges' via sidecar.yml's `drained`), so only probes and §13.4's bench reach it, then rejoins, 24 h apart after §13.4's gate, and only once current for the newest custom-host version (§13.4); `lbmap`, a loop beside each lb interface's nginx, loads §13.4's custom-host map as §13.4's Loading says, long-polling `GET /dns/internal/custom-host-map` (§12.8), and returns the hosts it adds or drops against the map it held, which the restore step lists (19.10); the dns edges' route probes confirm each reported version (§12.6), and an interface not current for every version over 20 min old is map-stale, left out of the dns edges' user-name answers (never all) and paged (19.8); rollback: the prior lb version | tlsedge; platform HTTPS |
| W2 | Per-address zones: `route_rate_limits` (warp/services/services.go:737) takes exact paths, for sockets' registration and Find (§9.5) and its listeners list, `POST /socket/listeners` (§9.6; owner decision 816's answer 23), 12,000/min, burst 3,000; a new whole-service form covers evs (3,000/min, burst 1,000) and gkm (1,200/min); edges are exempt at 2,000 Finds/s each (§13.9); store operations share per network (§11.13), with no tier caps (owner decision 66) | evs, gkm, sockets |
| W3 | No per-service body limit: ≤ 8 MiB segments fit (§11.6) | evs |
| W4 | TCP 25 `tcp_stream_port_services`: the router interfaces, every lb interface but `rpt.bringyour.com`'s two, to `mxedge`, the router; those two, on two hosts, to `mxedge-platform`, the platform listener (§15.4) | mxedge, mxedge-platform |
| W5 | Built but unused (owner decision 494): the lb keeps reading each platform certificate from its newest versioned path, which the daily lb deploy brings, and no vault entry or lb image reads `tls/current/<name>`, whose swap before `nginx -s reload` waits until D-OPS-12's 45-day lifetimes are due; drop `ssl_stapling` (warp/warpctl/config.go:1254) | platform names |
| W6 | At M0 the recipe, warp's README "Adding a service" and warpctl/service_blocks_test.go; then each service's own task lands its Makefile, Dockerfile, lock entry (server/cli/RUNTIME-PACKAGES.md:3-18), run.sh lines, source graph and rollout class at that service's milestone | all |
| W7 | 8443, 8883 and 5671 join `tcp_stream_port_services` to tlsedge on every lb interface (owner decision 121); router rules follow stream ports, 25 included, and TCP 53 joins UDP 53's on every lb_alt interface (W9), outbound 25 only from smtpedge's addresses, one rule a sending address by the fwmark smtpedge.yml's tuple gives it; Route 53's checks stay HTTP on port 80 (warp/warpctl/dns_route53.go:46-48) in the first release (owner decision 1374), which the split doesn't serve: an interface whose split is broken stays in the platform answers until it is drained by hand, on the page that §12.6's probe raises. Checks over HTTPS with SNI, which would drop it by themselves, come after the release | edges, dns, smtpedge |
| W8 | Hosts with sidecar routes log `"$request_method $uri $server_protocol"` in place of `$request`, so each line keeps its three fields inside the quotes and no query string, and other hosts keep `$request` (warp/warpctl/config.go:1270-1273; I-13); dns.bringyour.com answers 403 on `/dns/internal/` unless the source is on dns's allow list, the site's ranges and the off-site monitor host's address (§12.8; owner decision 417); the allow lists are services.yml's per-service `internal_routes` (`prefixes`, `allow_subnets`), on which the lb answers 403 under api's `/internal/gate/` and the dns API's `/dns/internal/` to any source outside the list, on the service's hosts, its aliases and the lb hosts' `/by/` routes, each lb interface's `rate_limit.exclude_subnets` covering the same site ranges, and an lb image older than the rule refusing nothing (owner decision 661) | api, evs, gkm, sockets, dns |
| W9 | TCP 53 joins `LbAltPublicPortTable` (warp/services/lbalt.go:92-98) and load's list of an lb_alt interface's ports (warp/services/load.go:695), the router opening it, and the front serves it to `dnsedge` alone; UDP 53 and 4053 stay the whodis socket's (:90-91), whose decoder hands `dnsedge` the zone's queries (§12.6), so nothing moves and nothing else binds 53 (owner decision 808) | `dnsedge` in connect-alt |
| W10 | `recurd.dev` (deprecated by owner decision 818) and `www.recurd.dev` join warpctl's `domains` and mmm's `expose_aliases` (vault/main/services.yml:3-10, :580-592); from RS1, mmm 301s them to https://ur.io/app under a W5 certificate, under owner decisions 15 and 820. The web app’s mmm server block returns 301 to `https://ur.io/app` for every path and method on the `ur.network` apex. Leave `www.ur.network` and `www.bringyour.com` unchanged. The build and UI paths move together (§4.10). `sidecar.ur.io`, §18.8's key origin, joins them the same way, served under a W5 certificate at the lb as an unproxied record, never through Cloudflare, which terminates https://ur.io (mmm/mmm/nginx/nginx.conf.j2:65-66): `warpctl dns` refuses it proxied, a new name starting unproxied today (warp/warpctl/dns_cloudflare.go:259-261); its values live in vault, an external edit (owner decision 211) | recurd.dev, sidecar.ur.io |
| W11 | warpctl dns, which derives only A and AAAA today (warp/warpctl/dns_route53.go:112-147), publishes `rpt.bringyour.com` (A and AAAA: W4's two interfaces; MX 10 itself) and `*._report._dmarc.rpt.bringyour.com` TXT "v=DMARC1" (§14.6) from M5, and from M9 the sending addresses' HELO names under bringyour.com (A, and from the second pass TXT "v=spf1 a -all"; owner decision 124), and from the second pass `_dck1.bringyour.com`, the public key of §15.9.1's Domain Connect template | report host, smtpedge, api |
| W12 | `mount: {run: yes}`: one host directory beside vault, config, site, docker and data (warp/warpctl/config.go:3105-3144), which the loader lets only the signer and connect mount, for the signer's socket (owner decision 809); beside it a signer-only secret home outside the vault tree holds the ZSK, which warp mounts for `dnssigner-*` alone (owner decision 902) | the signers, connect |
| W13 | The config updater copies a large file in small pieces, and hard links a file that didn't change between two versions of config, so an unchanged model file (DESIGN-COMPUTE.md §6.5; owner decision 1278) reaches each host only once (owner decision 1280; being built, 2026-12-24). The config that brings the model files is deployed on its own, before a release, and the updater deletes a `.tmp` file that an earlier run left behind (owner decision 1295; the deleting is to follow). From the first release after that, each release waits before its first wave until every host has its config (owner decision 1298). After 30 minutes it goes on waiting and warns with the names of the hosts that lack it (owner decision 1312). warp doesn't start a failed updater again by itself in the first release; the release notes say how to (owner decision 1320). The community hosts don't get the model files (owner decision 1299) | api |

**dns edges (D-OPS-15; owner decisions 69, 71, 123, 808).** `dnsedge`, §12.6's edge role, runs in connect-alt, connect's lb_alt front, which owns the public ports of every non-transparent lb interface (`services.connect.lb_alt`, server/LBALT.md:349; on edge-0, 1, 3 and 4 since 2026-11-20, :1481), in every connect block there, each fed and self-checked as §12.6 says, started only where `sidecar.yml`'s `dnsedge` switch is on, and keeping its local snapshot in connect's data volume, one directory a block under a lock (owner decision 902), which survives redeploys (warp/warpctl/run.go:2295-2307), so a restarted block answers from it at once. connect-alt takes each interface's UDP 53, which shares 4053's socket (warp/services/lbalt.go:90-91), and with W9 its TCP 53, by DNAT with no nginx, so §12.6's RRL sees resolvers; WhoDis's decoder hands `dnsedge` every well-formed query outside WhoDis's tlds (§12.6), so WhoDis keeps 53 on every interface and nothing moves to 4053. ns1, the primary, and ns2, the secondary, are two of those interfaces' addresses, on different hosts and on different gateways' Hurricane Electric (HE) blocks (vault/main/services.yml:82-104), each with its IPv4 and IPv6 address as glue (dns.yml); every other interface answers the zone too. Each such host runs a signer, `dnssigner`, a host-pinned warp service that alone mounts the current ZSK and signs for its host's connect blocks over W12's socket (owner decision 809). The NS addresses are probed from the off-site VPN host (xops/main/ansible/inventory.yml:385-394). **Capacity.** The role shares connect's process: WhoDis's decoder reads and parses each datagram of a zone query before the role's bounded workers take it, a query past them dropped, and a panic in the role ends its query alone, never connect's transports (owner decision 810); every connect block holds the zone in memory and on disk, probes the lb interfaces (§12.6) and long-polls the feed, whose snapshot a reload or a restore sends to each; the two NS take every resolver's queries, bounded by RRL before signing and by the host signer's `signatures_per_second`, so a random-name flood signs at the cap and RRL sheds the rest before it starves connect's transports; a flood at an NS address shares the interface with the lb's traffic, and HE's null route stops both (§12.15).

`compute.bringyour.com` routes to the `compute` block (owner decision 735; DESIGN-COMPUTE.md §14.2); `searchsigner` has no public route.

**Owner decision 821 at the lb (answers 3 and 4).** Platform certificates of the hosts a sidecar calls are ordered with RSA-2048 or P-384 keys from a chain that is RSA or P-384 to its root, and a check before each deploy refuses another; the lb's `large_client_header_buffers` is 16 KiB on those hosts, for the longer tokens (§7.8); and the lb adds `Sidecar-Tls-Group`, the group its own TLS negotiated, to their answers, which ur.io's page Worker reads (§18.8). Before the first sidecar that requires the new group, the owner builds the lb image on a base with OpenSSL 3.5 and deploys it to every lb host (QD-1779). Offer X25519MLKEM768 first. Keep older groups only for released apps and browsers that lack it. A sidecar still refuses every other negotiated group (§6.9, QD-1780).

### 19.6 The file cluster (X13)

**Decided by the owner** (Q-OPS-1, Q-OPS-10; owner decisions 2, 18, 20, 21, 94, 116, 136-140, 145): MinIO from the final upstream source, archived since 2026-04-25 (https://github.com/minio/minio), with PR #21653's conditional-write fix (§11.3), is the hosted store's system of record, the compute plans' and Team's, Community's and Pro's stores being local on their own devices (owner decision 816; CO-125; §11.13.1), and Redis holds only soft state (19.7); `ServiceHost.Blobs` (§4) lets SeaweedFS or Ceph RGW replace MinIO, and §22's suite gates every build. D-OPS-20's build of that source lives in `urnetwork/minio`, a public fork and sibling checkout with its own `sidecar` branch, which keeps MinIO's AGPL source in one public place; the owner creates the GitHub repo before any push (owner decision 195). One site, no off-site copy: a segment cluster and one metadata cluster on 4 LAN hosts apart from edge-5, each with its own endpoint, credentials and unversioned bucket, since MinIO places a bucket's writes in pools by free space (cmd/erasure-server-pool.go:392-411, :637-656); the metadata tier grows only by whole clusters (19.9).

```text
cluster   drives                                     parity  objects
metadata  2 x Samsung PM9A3 1.92 TB M.2 per host:    EC:4    a placed repo's §11.8 repo/ head/ log/ pb/ hp/ idx/ slot/
          one 8-drive set, 15.4 TB raw, ~7.7 TB              pmap/ pidx/ spidx/ and its group's §10.6 gkm/ objects,
          usable (owner decisions 136-139)                   pb/'s batches also carrying staged versionless segments
                                                             from v1 (§11.7), and v1's drops/<repo>/_ (§11.13's drop
                                                             table and running job); the first cluster alone
                                                             also holds §11.8's place/, §7's proj/, projrows/ and
                                                             rev/, §10.6's per-sidecar gkm/ and §21.9's hold/
segment   16 x 16 TB HDD per host (1,024 TB raw):    EC:8    seg/, kind-5 (versionless) segments from v1 included, each
          four 16-drive sets, 4 drives per host,             purged a minute after its version's replacement (§11.13);
          ~512 TB usable                                     §11.13's pack/, holding records and log pages older than
                                                             24 h, at least 256 KiB a pack or 7 d old (owner decision
                                                             136), not a MinIO warm tier's small PUT per push; from
                                                             v1, drop jobs' dropscan/<repo>/<id>/<f>, each deleted 30
                                                             d after its job or dry run ends (§11.13)
```

- **Parity** ("2 replicas" as 50%, owner decision 116): ~310 TB logical on HDD at 70% fill and 15% overhead. Writes need N/2+1 drives (cmd/erasure-metadata.go:557-558), surviving a host plus 3 HDDs or 1 NVMe drive, and an object reads while N/2 of its shards remain: any acknowledged one survives a drive; one whose write missed at most a host's share of drives (4 HDDs, 2 NVMe), as one written while a host was down, survives a host; only one whose every shard exists, written missing no drive or healed since, survives two:

```text
state      entered when                                     left when
protected  every drive online, no heal pending              -
degraded   a drive or host offline, or the set's            a full heal of the cluster's bucket (mc admin heal
           partial-write queue (MRF) holding entries        --recursive; cmd/admin-router.go:175-177) ends with
                                                            every drive online; or, if no drive or host was
                                                            offline, the queue empties with no drop or unclean
                                                            start since the last full heal
at_risk    degraded and a further drive or host fails,      the failure is repaired and a full heal ends
           or a host offline for more than 4 h (the RTO)
monitor derives each set's state every 30 s from MinIO's drive and heal status (admin API) and the in-house
build's export (D-OPS-20): per pool and set the partial-write queue's depth, its dropped entries and its unclean
starts, since a crash loses the queue and only a shutdown saves it, and each cluster's last full heal time, as
urnetwork_filecluster_mrf_depth{cluster,set}, urnetwork_filecluster_mrf_dropped_total{cluster,set} and
urnetwork_filecluster_unclean_starts_total{cluster,set}; until that export and 19.8's node-metrics scrape land,
the queue reads unknown, never empty (owner decision 496); a drop or an unclean start with every drive online
warns and starts one full heal; the state is the gauge urnetwork_filecluster_set_state{cluster,set,state}, with
no ids; a drive's rebuild alone (days per 16 TB) leaves its set degraded, not at_risk; MinIO's partial-write
queue holds 100,000 entries and drops new ones when full (cmd/mrf.go:39, :94-97), so only a full heal restores
everything a long outage missed
```

- **Cost per usable TB** (owner decision 122, reviewed yearly; §20): the hosts, HDDs, PM9A3s and cold spare, depreciated monthly, with the site's power and rack, over ~512 TB usable; each next metadata cluster, with any hosts it adds, joins it.
- **Load** (an engineering estimate, owner decision 116; §11.13's mix; drive work by inference):

```text
                                       year one                    year two
networks: Community, Pro, Team         20,000, 2,000, 100          100,000, 10,000, 1,000
stored, of the hosted quota bound      at most 20 of 60 TB         at most 140 of 400 TB (the bound does not fit)
pushes, hints a second                 200, 600                    2,000, 6,000
  the team directory (§16.11)          from M6, ~36 pushes a member-day (~1.5% of its members' own): a 5,000-member
                                       Team ~4.5 a second at its working mean, 6.7 at peak, 5.8 of them on its one
                                       cards ref and 0.9 on writers' own streams and ur/index (in M6's entry form
                                       6.1 on the streams and 0.17 on the cards ref), ~0.005 DWPD (0.6% of the 0.8
                                       budget; ~1.1% in M6's entry form); readers' requests and bytes by §16.11's
                                       cost table; §22.8's directory row (D-TEST-17)
NVMe GET, PUT, LIST, DELETE a second   ~2,400, ~670, ~25, ~240     ~21,000, ~5,000, ~250, ~740
NVMe writes, busiest drive             ~8.5 MiB/s: 0.40 DWPD,      ~69 MiB/s: 3.3 DWPD and ~21,000 IOPS (25%) were
                                       ~2,800 IOPS (3%)            it one set at ~5 records a batch; 3.7-4.0 DWPD
                                                                   at the ~1-1.6 records a batch of a set near
                                                                   capacity, five sets' worth (19.9)
  with v1's search index (§11.14)      ~8.9 MiB/s: 0.42 DWPD       ~72 MiB/s on one set: 3.4 DWPD at ~5 records a
  at owner decision 172's cadence      (0.35 on 1 KiB blocks),     batch, 3.9-4.2 near capacity (3.1-3.4 on 1 KiB
                                       ~2,900 IOPS (3.4%)          blocks); ~21,900 IOPS (26%)
NVMe reads, busiest drive              ~2,650 IOPS (0.3%)          ~23,500 (2.9%) on one set: GET/s + 10 x LIST/s
                                                                   uncached, so reads are not metered (§11.13)
HDD PUT, GET a second                  ~40, ~160                   ~400, ~1,600
  v1's search index PUT, DELETE        ~2-7 each                   ~20-70 each: ~650-2,250 drive operations (§11.14)
HDD drive operations a second          ~3,200                      ~32,000, against owner decision 20's ~8,000-12,800
  v1's versionless files               ~3 PUTs and ~3 DELETEs a second (~100 drive operations) per TiB a day
                                       of 4 MiB-chunk churn, the search index's in its row above; staged content
                                       replaced before evacuation never reaches the HDDs; evacuation's sweep
                                       re-checks each candidate, the page cache answering for an absent one
  v1's drop jobs (§11.13)              at most one per segment cluster, reading <= 32 MB/s and deleting <= 10
                                       objects a second: <= ~400-450 drive operations a second (reads ~64,
                                       deletes ~320), paused while the cluster's exceed 50% of its capacity
                                       (hdd, below; D-OPS-21); on NVMe ~0.3 MB a drive for a 10-minute job
tiers    the estimate was made with Community's 1 GB hosted; owner decision 816 keeps Community's stores on its own
         devices, so the hosted quota bound was Pro's and Team's (40 + 20 TB in year one, 200 + 200 in year two, in
         PLAN's GB as before) until CO-125 made Pro's stores local and took the quota from the compute plans and
         Team, whose credits bound them (20.4), and since the estimate never split stored bytes, pushes or
         drive work by tier, its stored row and every rate here keep Community's share and bound the hosted
         load from above, §22.8's runs and monitor's trends sizing each order (D-OPS-17, D-OPS-24); the push sender keeps its sizing (19.4),
         since Community's holders still wake phones through it (§11.13.1)
basis    a PUT writes an xl.meta to every drive of its set (cmd/erasure-object.go:1399-1404) and a GET asks every
         drive (:728-758): an HDD operation is 16 drive operations, owner decision 20's 500-800 small PUTs a second
         are ~8,000-12,800, so Y2 needs the page cache for most GETs (Q-OPS-2); about 25,600 of Y2's ~32,000 drive
         operations are GETs, which packing does not reduce, and its PUTs alone (400 x 16 = 6,400) fill §11.13's 50%
         admission line (4,000-6,400) before any GET, the index's ~650-2,250 or a purge, so by this model year two's
         HDD load needs the segment placement and added HDD drive operations before it arrives, PUTs alone reaching
         the low end's line at about 250 a second (19.9's hdd trigger; §22.8's hdd row measures it); a small NVMe
         create writes ~9 KiB on each drive and an overwrite ~14 KiB, since MinIO writes the old xl.meta again
         (§11.3), so drive writes bind before IOPS (owner decision 140)
```

**Metadata drives and write budget (owner decisions 136-140; D-OPS-19).**

```text
drives    8 x PM9A3 1.92 TB (MZ1L21T9HCLS) in the first cluster: PCIe 4.0 x4, ~800k random-read and ~85k
          random-write IOPS (4K), 1 DWPD, power-loss protection (owner decision 138); dedicated to MinIO with
          separate boot media; before use, a SMART check (percentage used, media errors, available spare, data
          units written) and nvme id-ns showing the 512 B LBA format in use, which every namespace keeps, since
          -b size=1024 needs sectors of at most 1 KiB; every set homogeneous, with 2-4 PM9A3 cold spares and no
          PM963 (owner decision 139)
staging   M2's staging cluster on the production hosts' PM9A3 set only (19.11); format 2 buys no staging
          drives: its write cost is computed from §22.8's M2 price table and T3's operation counts with the
          index on in every eligible repo, and confirmed on production in the first days,
          the write budget's measured-over-priced ratio within 10% (D-TEST-13;
          owner decisions 174, 1585); a miss costs the next metadata cluster sooner (19.9; owner decision 145) or
          a later format change
hosts     M.2 22110 slots or x4 adapters (Gen4 preferred) within each host's PCIe lanes, with airflow so drives
          never throttle; 2 x 25 GbE, since the HDD tier streams ~4 GB/s a host; RAM enough that the HDD sets'
          xl.meta working set stays in the page cache by year two (owner decision 136)
mkfs      XFS: -i maxpct=25 (~938M inodes a drive; owner decision 136); -b size=1024 or 4096 from §22.8's run;
          -m reflink=0,rmapbt=0 unless §22.8's run shows no gain; 512 B inodes and the default log (today's
          drives take mkfs defaults: xops/main/ansible/MINIO-MIGRATION.md:181)
mount     noatime, as today (playbook-minio-clusters.yml:104), since the scanner and LISTs read every
          directory; logbsize=256k; no online discard; fstrim daily
MinIO     unversioned metadata bucket with no lifecycle, replication or notifications; scanner speed=slow;
          MINIO_API_DELETE_CLEANUP_INTERVAL from §22.8's trash row, run with v1's versionless purges at year
          two's rate (30 s if it helps, else the 5 min default); MINIO_FS_OSYNC off; objects carry content-type
          application/octet-stream and no user metadata, but for an idx/ entry's state while its head lists
          sources (§11.7): the key entry-state, valued carried:<source epoch in decimal>, fresh or removed and
          read by HEAD, so a prefix check stays a HEAD, and a slot/ object's origin (§11.8's step 6): the key
          origin, at most 190 B, written by the object's If-None-Match create and kept by an ERASE's rewrite
          (owner decision 399); no other family carries any
deadline  the store request deadline §10.6 and §11.8 cite is 10 s on both clusters: the Blobs client cancels a
          request with no response 10 s after its last byte (a response body then streams), or earlier at the
          request's own deadline: evs's fold and taskworker's copy writes 15 s after issuing the head read they
          rely on (§11.7's stale row), taskworker's marker collection DELETEs 50 ms before until_ms by its
          clock (§11.7's collect row), and from v1 a drop job's DELETEs 50 ms before its lease's until_ms
          (§11.13); since MinIO keeps no server-side request deadline (requests_deadline is deprecated:
          internal/config/api/api.go:81-84), every request but a streamed segment or pack PUT also carries
          its deadline, its own or 10 s after it is issued, as x-ur-deadline-ms (Unix ms by the sender's clock),
          which the in-house build enforces (settle, below); a pack/ PUT, one per repo a run, is streamed
          (PutStream with the pack's SHA-256) and settled 40 s after its last byte by (2), and taskworker cancels
          one whose last byte has not gone 8 min after issue, the next run retrying the pack, so 5 s of cached
          repo/, 8 min and 40 s stay inside §11.12's 10 min phase 6; a push with one timed-out round stays well
          inside the lb's 30 s proxy_read_timeout (warp/warpctl/config.go:1320), and §11.12's shred waits, 20 s
          before keys and 10 min before the stragglers' pass, each outlast 5 s windows plus the deadline
settle    a PUT or DELETE must take effect before every later request on its key or never, and never once the
          store took it, or would begin a drive commit of it, past its deadline; the deployed build gives
          neither: a cancel ends the handler's waits (internal/ioutil/ioutil.go:121-137;
          internal/grid/muxclient.go:118-133) and stops a PUT on the handler's own drives before their commit
          rename (cmd/xl-storage.go:2891-2896), but not on other hosts' drives, whose storage RPCs carry no
          cancel (cmd/storage-rest-server.go:708; internal/grid/handlers.go:294), nor a DELETE on any drive
          (cmd/storage-rest-server.go:366; cmd/xl-storage-disk-id-check.go:638-639), and the handler releases the
          object's lock, which GET, PUT and DELETE take (cmd/erasure-server-pool.go:939, :1137;
          cmd/erasure-object.go:1264, :1555), while those run on, so a later request can read the key, or pass
          its precondition, before the cancelled write lands; holding the lock until every drive answered or met
          the 30 s drive timeout (internal/config/drive/drive.go:36-41) is not enough either, since a commit
          stalled after its last check lands after that release; the in-house build (D-OPS-20) therefore, for a
          set of N drives, whose writes need N/2 + 1 and reads N/2 (5 and 4 of 8, 9 and 8 of 16; Parity, above):
          (1) refuses a request whose x-ur-deadline-ms has passed when it holds the key's lock; (2) sends each
          drive commit (a data or metadata rename, a metadata rename being RenameData with inline data, a
          delete, a heal or a revert) the version the coordinator read from that drive under the lock, or its
          absence, with the drive's stamp for the key (how many commits its process had applied when it last
          applied one to the key, kept in memory for 2 min, with a value drawn at the process's start), and a
          deadline fixed before that read: the request's, or, for a streamed segment or pack PUT, a heal or a
          revert, 40 s after its last byte or its start; the drive host, holding its own lock on the key from
          that check through the commit rename, applies it only while the drive still holds that version
          and that stamp, so only if no commit was applied to the key there since the read, and its clock is
          before the deadline, else answers stale and changes nothing; a DELETE of a key the drive lacks counts
          as committed and moves the stamp; (3) releases the key's lock once N/2 + 1 drives have committed the
          write (success; a later commit of it only adds a copy), or, once no more of its commits can begin
          (every drive answered, or its deadline passed), reverting every committed drive to its previous
          xl.meta, or from its stash in .minio.sys/settle/<id>-<hash of the key>, ciphertext and xl.meta: of what a
          DELETE took, or, with .previous at its end, of the version an overwrite replaced, which the coordinator
          removes on every drive that committed once the write has taken effect; nothing wipes a stash, and the settle
          sweep takes what is left of one, which it keeps at least 2 min and while any lock server or local write holds
          the key or a revert on the drive may need it, its interval checked to stay inside
          §11.12's 10 min stragglers' pass (§2.8 evs-10; before it takes an overwrite's, it settles an overwrite
          nobody answers for any more, whose coordinator died or whose drive was away past the 5 min of reverts: under
          the key's lock, let go after 5 s, the overwrite stays where a read quorum of the drives holds it, and the
          version it replaced is put back where fewer than one can, the stash staying while a drive that does not
          answer could decide it, a pass of the sweep ending after 2 min), each version's xl.meta naming its write by
          x-minio-internal-settle-id, the key lock's random id, by (2)'s check, as the deployed build undoes a
          write short of quorum on every drive that took it (cmd/erasure-object.go:1059-1079), once the drives
          that may still hold it, committed and not yet reverted or still committing, number under N/2, so that
          write can never be read and the version before it loses only the drives the write stalled on or could
          not revert; a DELETE, which leaves a drive in the one state every DELETE leaves, releases its key only
          once no drive may still hold it, each commit of it having answered and each that landed been reverted,
          and is never reverted after its release (owner decision 501); until then the key is held: requests on
          it wait, then fail 503; (4) keeps a dead coordinator's write locks, none expiring on a missed refresh,
          until a settler on another host, past the request's deadline, reads each drive's version for the key,
          asks its host whether a commit of the request still runs and settles by (3), a host that does not
          answer counting as still committing; (5) serves a drive from a restarted process only once the old one
          has exited, by an exclusive flock on the drive; (6) heals no version that fewer than N/2 drives hold
          onto others, removing it as dangling; UpdateMetadata and WriteMetadata carry no version and are not
          settled: they run under the key's write lock with the clock rule and a 40 s deadline, and no sidecar
          service calls them; a DELETE carrying x-ur-if-unmodified-ms is refused 412, under the key's lock and
          with nothing sent to a drive, when the object it finds was stored a second or more after that time,
          and a missing key answers 204 as upstream's does; orphan GC, the nightly pass's container deletes, the
          sweep and a drop job send it, which is how GC deletes only the object it listed (§11.13; owner decisions
          203, 225); so one drive or host failing holds a key at most for a revert's round trip, and a key waits
          longer only while a PUT lacking N/2 + 1 drives could still reach N/2, or a DELETE lacking them has a
          commit unanswered, with a host among those drives unreachable, until that host answers or its drives are
          replaced (19.10, 19.17); §22.9's suite checks it (FS-114) per build, upgrade and cluster, reporting the
          lag from a cancel to a write's last drive answer, which no margin relies on, since a marker's collection
          DELETE (owner decision 148) and, from v1, the versionless purge's, the marker collection's kind-5 and
          slot DELETEs (§11.7, §11.13) are unconditional, and a drop job's names only its object's LastModified
          (§11.13; DESIGN-DETAILS.md section 10); a cluster's build has passed it only while every host's build in
          the cluster's admin info equals sidecar.yml's file_clusters.<cluster>.settle_passed_build (19.11), which
          the operator records once the suite passes, an absent entry, unreadable admin info or a mismatch reading
          not passed, so an upgrade reads not passed until recorded; on a cluster whose build has not passed it,
          taskworker opens no collection window, orphan GC deletes nothing and v1's purge and drop jobs delete
          nothing, keeping markers and candidates; a cluster in settle mode has at least 4 hosts: the build
          refuses to start a one-process cluster so, naming the rule, and no settle path dereferences a nil lock
          server (owner decision 504)
list      a LIST is answered only when it is whole: the build asks every online drive of each set it reads,
          whatever list_quorum says, and answers 503 when three or more of a set's drives are offline, or one is
          while another heals, since a key on N/2 + 1 drives can then fall under the half of the asked drives a
          listing needs (§11.3); evacuation's horizon and every deletion decided on a LIST of pidx/ (§11.13) rest
          on it, so in the at_risk state on a metadata set (Parity, above), and with one host down on a 16-drive
          segment set, evacuation, the nightly pass and uncached pidx/ lookups wait (owner decision 226); a key whose
          overwrite is in flight counts too: one an asked drive holds whose xl.meta read failed other than
          not-found is read again under the key's lock, or the LIST answers 503 rather than leave it out, so evs's
          listers, the fold's marker LIST among them, decide on no LIST that drops a key (owner decision 382)
read      a read answers 404 only when a read quorum of the object's drives positively report it absent; a drive
          offline, unreachable or not yet reconnected after a restart counts as unknown, never absent, so when the
          drives reached make a read quorum neither for the object nor for its absence the build answers 503
          (InsufficientReadQuorum): an acknowledged object that 3 drives hold, 1 lacks and 4 cannot reach reads
          503, as does a read through a host whose data path has not reconnected; evs acts on a 404 as definite
          (an absent head is a new ref, GC and evacuation take an absent object as gone, an outcome read after
          an unknown PUT sends the bytes again) and never consults drive states (owner decision 511)
clocks    chrony on every host running evs, gkm, taskworker, a Redis master or MinIO, by whose clocks
          §11.10's push sequence restarts and the settle row's deadlines hold (edge-6 and edge-5:
          xops/main/ansible/REDIS.md:3-6; none synced today, 19.3), serving NTP only to its services network,
          which each container reaches at warp's --add-host name (warp/warpctl/run.go:2102); every second each
          of those processes, and each Redis host's exporter, queries it, taking as its offset the measured
          offset plus the reply's root distance (RFC 5905 §4's maximum error), since chronyd serves its
          estimate of true time and slews the system clock toward it
          (https://chrony-project.org/doc/4.6/chronyc.html, tracking), unknown after 3 s without a reply or
          with an unsynchronised one (leap 3, stratum 16); while it is unknown or over 50 ms, §11.8's evs
          answers pushes 503, opens no batch and issues no v1 purge DELETE (§11.13), taskworker raises no
          evacuation fence
          and GC deletes nothing, and a MinIO host takes no request carrying a deadline and begins no
          drive commit, the work waiting, since §11.8 bounds every clock that writes fence_ms or a refusal
          record's until, and the settle row every clock that sets or checks a deadline; each exports it,
          monitor warning past 25 ms
counters  each storage host exports, every 5 s, each metadata drive's /sys/block/<dev>/stat sectors written and
          writes completed (fields 7, 5) and each HDD's reads and writes completed (fields 1, 5), and hourly
          its NVMe SMART log (data units written, percentage used, available spare, media errors) on the
          textfile path; xops's playbook-file-clusters.yml owns the hosts' Fluent Bit, as
          playbook-minio-clusters.yml owns edge-5's: the shared process remote-writes to Mimir for monitor, with
          19.8's MinIO node scrape and the SMART and clock textfiles, and a second process of its own unit, whose
          one node_exporter_metrics input (diskstats and filesystem) is scraped every 5 s, serves the counters on
          the host's storage-LAN address, port 2021, reachable only from taskworker hosts (owner decision 509);
          the budget and hdd loops GET http://<host>:2021/metrics every 5 s with a 2 s timeout, reading
          node_disk_written_bytes_total and node_disk_writes_completed_total per metadata drive and
          node_disk_reads_completed_total and node_disk_writes_completed_total per HDD, a missing reading
          publishing nothing; MinIO's per-drive writes_kb_per_sec cross-checks them
budget    per metadata cluster, a taskworker loop holding a Redis lease drains §11.13's write budget only by the
          busiest drive's measured bytes, P0's included, skipping a drive under heal; a write moves at least one
          512 B sector, so the refill also caps the other classes' sustained writes at ~33,000 a second, 39% of
          85k rated write IOPS (§11.13), and writes completed feed monitor and §22.8, not the bucket; every 5 s it
          publishes {nvb_<set>} (15 s ttl: calibration, the bucket B, floored at zero, §11.13's allowance T as
          A_U for unfunded P2 and A1 for P1, and the funded P2 allowance A2 from the wallet W), splitting each
          across processes by what each evs, gkm, api and taskworker process reports in it every 5 s (§11.13's
          reports row: priced bytes issued by class and in flight and the funded backlog by P2 rank, so k is
          measured bytes over all priced bytes issued in the last 10 min, P0's included, T and A2 subtract what
          is in flight, and A2 goes out rank by rank), P0's bytes by kind among them, setting a per-cluster
          at_limit flag in it from FileClusterAdminInfo at 80% summed raw use or 70% inodes (19.9's cohorts row),
          which evs reads with its allowance and keeps while the key is absent, and counts by those kinds P0's
          forgiven excess, its bytes past what B held; it keeps B, W and the counter readings they were taken at
          in a state key rewritten every 5 s with a 48 h ttl, so a loop that takes the lease resumes them
          exactly, and with none (Redis lost) starts W and B at zero, which is conservative; heals, MRF and
          scanner writes are in the counters
hdd       per segment cluster, a taskworker loop holding a Redis lease publishes every 5 s, in {nvb_<cluster>}
          (15 s ttl) and as 19.8's urnetwork_filecluster_hdd_drive_ops{cluster} and
          urnetwork_filecluster_hdd_capacity{cluster}, its drive operations a second (its HDDs' reads and writes
          completed over the last 5 s, heals and the scanner included) and its capacity, the plateau §22.8's M3 hdd
          run's capacity step reached on it by the same counters, which sidecar.yml's file_clusters.<cluster>.hdd_capacity_ops
          records (19.11); while that entry is absent, evs refuses no upload on HDD grounds and a drop job stays
          paused; §11.13's per-network HDD admission, a drop job's pause (D-OPS-21), §22.8's M10 hdd
          run (19.11) and Q-OPS-2's switch each act past 50% of that capacity, with no network or repo id;
          admission refusals count in 19.8's urnetwork_evs_hdd_admission_refused_total{cluster}; beside the
          drive counters it reads, the loop sums the evs processes' PUT reports into 19.8's
          urnetwork_filecluster_hdd_puts{cluster}: each process counts the segments the cluster stored for
          it (a PUT that returned 200; a 412 re-upload or a refusal counts nothing) and every 5 s writes
          {process: 16 random bytes as hex, start_ms, time_ms, puts: its count since its start} as the field
          puts:<process> of {nvb_<cluster>}, 15 s ttl, naming no host, network or repo; the loop deletes a
          report past its ttl (§2.8's evs-10; owner decision 257)
wear      at 0.40 DWPD a PM9A3's rated 5-year endurance lasts ~12 years; at the budget's 0.8 DWPD, ~6; P0 work
          past the refill writes past the budget while it lasts (owner decision 186): §11.21's stress,
          ~1.66 DWPD, spends ~1.66 days of the 1 DWPD rating a day; P0's excess past what the bucket holds is
          forgiven, not repaid (owner decision 190; §11.13), so a drive's lifetime writes pass the refill's only
          by the bucket's depth and every storm's forgiven excess, which 19.8 counts and shows against the
          rating: a 6-hour storm at that stress adds ~0.23 drive-writes, and the ~420 that five years at the
          refill (0.768 DWPD) leave under the 1 DWPD rating cover ~1,800 such storms; 19.8 projects the rating's
          end from SMART's percentage used, monitor's wear signal selecting each storage host's SMART series
          (urnetwork_filecluster_smart_*) by job="node", the label the shared process's one
          node_exporter_metrics input gives every series it ships (the counters row), a drive whose SMART log
          it cannot find reading as missing and alarming as unobservable, never as healthy (owner decision
          579)
heal      a 16 TB HDD in ~1.5-4 days; an NVMe drive by object count, hours to ~a day (owner decision 136);
          §22.8's M3 drill measures both; a drive absent at a DELETE returns still holding the object, which
          MinIO removes as dangling once more of its set's drives than its parity lack its xl.meta and every
          drive answers (cmd/erasure-healing.go:1029-1031, :1046-1049; cmd/erasure-object.go:914-917), and
          §22.9's suite checks per build that no heal resurrects a deleted object
```

**Durability (D-OPS-14; owner decisions 89, 90, 94, 116, 143).** A write returns only once N/2+1 drives of its set hold it, and nothing waits for a copy. A drive's failure therefore loses nothing acknowledged: RPO 0, inside owner decision 89's 5 min and 1 h targets, which cover drives and hosts only (owner decision 94). A host's keeps RPO 0 for objects whose write missed at most a host's share of drives, and a second host's only for objects whose every shard exists: written while their set was protected and missing no drive, or healed since (the parity rule above). Site loss is total for what no device or dump holds (19.10).

```text
failure                                  RPO                                       RTO
a drive, or one host                     0; for a host, only objects whose write   0; rebuilds run in the background
                                         missed at most a host's share of drives:
                                         any other can be unreadable until its
                                         drives return, and is lost if they are
                                         destroyed
a second host, or a host plus 4 HDDs     0 for objects whose every shard exists    reads continue; writes get 503
  or 2 NVMe drives of one set            (written while the set was protected      until 19.10's cold spare returns
                                         and missing no drive, or healed since);   a host: <= 4 h after the page
                                         any other can be unreadable until a       (19.8)
                                         host's drives return, and is lost if
                                         they are destroyed
past half a set, or the site             every object no device holds (owner       no target (owner decision 94):
                                         decisions 90, 94)                         new hardware, then 19.10
the Postgres primary                     sidecar rows, and the network, user and   no target: the platform's restore
                                         client rows they name, since the sidecar  (19.3), then 19.10's reconcile; new
                                         dump: <= 24 h plus its <= 20 min run      evs and gkm sessions stop within
                                         while each nightly run completes, a day   15 min until then (19.17)
                                         more per skipped or aborted run
                                         (D-OPS-18); other rows since the main
                                         dump (19.3)
the site, for Postgres rows              the same rows <= 26 h (planetoid's        with the re-seed
                                         copy), on the same condition; other rows
                                         since the main dump
```

No operator copy holds slots or wraps, so a committed erasure is immediate at the cluster (owner decision 90). Owner devices' sealed mirrors hold slots like any repo object, apply each erasure on its hint, and re-seed by 19.10. Repos no device mirrors, and deposits no depositor spools, die with the site (D-EVS-17, §16.8, §2.18). A Community network's stores are outside these targets: each lives on its holder's disk, which its devices' caches, its exports and, for a phone's island, the phone's OS backup alone back (§11.13.1's lost holder; owner decision 816), and only a downgrade's or lapse's grace keeps its hosted copies under them until 19.4's grace pass deletes them. Sidecar tables leave the main dumps for D-OPS-18's daily dump (D-TRUST-7), and the Redis bundles leave out 19.7's families (D-OPS-16).

**Sidecar dump (D-OPS-18).**

```text
what     the tables 19.7's groups create (columns they add to existing tables stay in the main dump), minus
         every table whose §2.8 ttl is <= 7 d, the list following that column (today tls_connection_record,
         mail_connection_record, dns_zone_journal, dns_custom_host_map, network_acl_ack, network_acl_share,
         network_scim_change, service_debit_journal, service_usage_batch, admin_token_use and
         network_tls_custom_challenge, kept at most a challenge's hour (owner decision 680), so an open share
         invite is lost at a Postgres restore and is issued again), which no dump holds, so their published ttls
         hold in backups too; the main dump's exclude list names every table the groups create; beside them, the
         network, network_user (with its network_user_auth_* login rows) and network_client rows those tables
         name, each named network's admin user included, so a network, member or sidecar newer than the main
         dump keeps its id and rows (19.10)
how      pg_dump -Fd -j4 of those tables, and COPY of the named rows in its exported snapshot (pg_dump
         --snapshot), from the primary as backup_dump (pg_read_all_data), every night, whatever the main dump
         does, since 19.10's postgres step reconciles the two; its snapshot pins the
         xmin horizon for minutes, not the 11-12 h a full dump of the primary would, which is why the main
         dump now reads a copy (xops/main/ansible/host_files/by-us-fmt-5-edge-6/db-archive/README.md); by
         inference ~10 min at year two (~130M network_service_usage rows at that README's ~278k rows/s per
         worker); it starts only while pgbackup-slot-guard's conditions are clear (disk, CPU, lag) and stops
         past 20 min; packed, gpg-encrypted and published like the main dump's generations, its sha256 and
         its exported snapshot's time beside it, as the main dump's backup-point.txt gives its copy's end
         (host_files/by-us-fmt-5-edge-6/db-archive/README.md:90-92, :122-124)
when     daily from MG0's Gn-out (M0), as MG0 creates the first table (network_client_owner; 19.11), starting
         at 02:30 UTC and ending by 02:50, at least 1 h before planetoid's daily pull, whose timer, 04:00 in
         planetoid's local time today (xops/main/ansible/MINIO-MIGRATION.md:553-554), is pinned to 04:00 UTC
         and takes pg-sidecar first, before the 1.2-1.4 TB main generations (inventory.yml:188) and the Redis
         bundles it pulls in that order today (host_files/planetoid/backup/remote-backup-archive.sh:1207-1237),
         so the site RPO and the 26 h check below hold whenever each run completes
where    edge-6's archive pool; planetoid pulls it into its own pg-sidecar stream
keep     the newest 14 generations at each place, and no weekly or monthly ones (D-TRUST-7)
copies   the primary's physical copies are backups too (D-TRUST-7): edge-6's pg-base, which the main dump
         reads, is refreshed by that dump's timer within 7 d or destroyed, the next run then making a full
         copy, and edge-5's main-pgbase-<date> by its timer or destruction within 7 d (19.3);
         tls_connection_record's and mail_connection_record's partitions are UNLOGGED, so pg_basebackup
         copies none of the 24 h edge records, which a primary crash loses, as a restore already does; every
         other table sits in a physical copy at most 7 d (ops-2; owner decision 210)
access   the key of the host that keeps the off-site copies may fetch this one encrypted dump and write its mark
         that a generation was checked, and nothing else; its old copies go on the schedule above. The owner puts
         it in place before mail or storage goes live (owner decision 1379)
check    planetoid verifies each generation's sha256; monitor warns when the newest verified off-site
         generation is older than 26 h; each Gn-out from M3 restores the newest one into a scratch instance
RPO      these rows <= 24 h plus the run (<= 20 min) at a primary's loss (edge-6 intact), <= 26 h at the
         site's, while each nightly run completes, whatever the main dump's age; a skipped or aborted run adds
         a day and warns (19.8)
```

### 19.7 PostgreSQL and Redis

**TLS sign-in (QD-1504, QD-1505, QD-1507, QD-1719).** For MG5’s §13 part include `network_tls_charge_grant` and `network_tls_sign_in`. Add `ur_client_id` and `charge_grant_seal` to `oauth_authorization_code`, and `grant_id`, `payer_network_id` and `bound_byte_count` to `tls_connection_record`. In the transaction that retires hourly records, add bound bytes per grant to `month_byte_count` with `month_start`, resetting for a new month. The listing adds only the unretired hours for that month. The Redis revocation key `{tcr_<grant_id>}` holds 1 until the grant expires.

Each migration group is named for the milestone whose code first reads it ungated, code built dark against it earlier staying gated off (D-OPS-6); evs and gkm keep no rows (owner decision 2), and api none naming a Community network's store holder or mail receiver, which devices find through sockets' listeners list (§9.6; owner decision 816's answer 23):

```text
group   tables, by owning section
MG0     §7's P0: network_client_owner; altered account_api_key and auth_code; the competition's
        competition_v2_source_graph_valid and competition_v2_source_authorized, replaced to pass a source
        graph of ten keys or of twelve with sidecar and operator-core (owner decisions 267, 503, 779), a
        cleanup migration later requiring twelve
MG1     §5: sidecar_identity, sidecar_identity_binding; §7: sidecar_let_in, sidecar_enclave_let_in, sidecar_presence_key, network_auth_key, network_admin_event,
        admin_token_use (ur-cli's admin tokens), network_client_owner.client_public_key (nullable, §7.7);
        §18: network_client_lease; §20: network_sidecar_limit
MG2     §8: network_acl_head, network_acl_ack, network_client.acl_subject_client_id; §12: dns_label alone,
        allocated on first need (§12.5's GET /sidecar/label);
        §20: network_quota_state, network_service_usage, service_debit_journal, service_usage_batch
MG3-4   none
MG5     §12: the rest of dns_*, network_dns_*; §13: network_tls_*, tls_connection_*; §14: smtp_complaint
        and smtp_dmarc_daily, for the platform listener's report intake (19.4); §16: approval_use (§12.8's DNS
        gate); §21's seven
MG6     §7's Team tables, network_team.scim_token_sha256 (nullable, §7.6) among them; §8: network_acl_share;
        §17: network_bridge_share;
        §20: transfer_balance.tier, transfer_balance's team_credit index (built concurrently; pending
        from M4's dark comparator, behind escrow_draw_order, 19.11), stripe_meter_report,
        team_subscription (owner decision 199)
MG7     §15: mail_network, mail_network_off, mail_host_key, mail_direct_mx, mail_connection_record
MG8     §7: network_client_owner.forward_only (owner decision 197); §18: sidecar_push_token
MG9     §14: the rest of smtp_*
```

**Migrations (D-OPS-6).** Versions continue after main's last, 926 on 2026-11-04 (server/db_migrations.go:235); the catalog keys identities by slice position and aliases the slice in an `init` (server/db_migration_catalog.go:27-42), so a registered group never changes:

```text
pending   a group is registered in the migrations slice only by its own milestone's Gn-out commit (owner
          decision 118); until then it lives in server/db_migrations_sidecar_pending.go under build tag
          sidecar_pending, appended in the slice's initializer, since an init-time append would escape the
          catalog's alias
builds    local, T3 and canary set the tag; release legs never do; the pending file's initializer panics unless
          server.Env() is local or canary or the binary is a test (testing.Testing()), as evaluation credential
          overrides refuse anything but WARP_ENV=local (server/env.go:1148-1155)
promote   a Gn-out moves only its own group from the pending file into the slice, in order; a canary's
          databases, were its hosts bought, would rebuild after each merge (19.11)
code      code reading a pending group's tables stays gated off (D-OPS-10) and unready without them (19.4)
```

- Groups add tables, nullable columns and new-table indexes; existing tables get `newOnlineSqlMigration` indexes (server/db_migrations.go:50-52). `acl_subject_client_id` turns NOT NULL through a validated `NOT VALID` check (precedent :5961-5969).
- The SQL and migrations of sidecar's own tables move from server into sidecar in the build's review phase: sidecar registers the migrations through its operator-core `Extension`, server/core runs them, and its stores reach Postgres only through the db a process's `Env` grants, which evs and gkm never get (§4.5; owner decision 251). Until then they live in server's files above.
- Only `smtp_send` (daily, PK (send_day, send_id)), `tls_connection_record` and `mail_connection_record` (hourly) are partitioned, the last two's partitions UNLOGGED, so no physical copy holds them (19.6's copies row; owner decision 210). Cleanups wait for every database job (connect/CODESTYLE.md:88). Pools per process (config/main/db.yml): dns and smtpedge 4, others 2, mxedge-platform's report intake among them; tlsedge and mxedge's router reach Postgres only through their restricted roles, from snapshot and batch goroutines and never a connection path (19.4, I-12; owner decision 495); locks stay transaction-scoped.
- PgBouncer gives each restricted role an entry of its own, `bringyour_tlsedge`, `bringyour_mxedge` and `bringyour_smtpedge`, each reaching the database as its role with `min_pool_size=0` and a userlist.txt line holding the secret PgBouncer logs in with, the platform's entry unchanged, since the one `bringyour` entry forces `user=bringyour` and would run an edge's queries as the platform's role. HBA rules hold each role to its entry: `auth_type = hba`, with a rules file beside pgbouncer.ini that holds no secret, admitting each role to its own entry with md5 and refusing it on every other, refusing every other user on the three edge entries, and keeping every other login as md5, the admin console's included; the playbook deploys and verifies them, and the roles' userlist.txt lines follow only once they are deployed, so until then no edge logs in. The Main primary's connection-slot budget, which playbook-dbs.yml asserts before it deploys PgBouncer, counts what every server PgBouncer can open, the sessions that bypass it, the margin and the edges' pools, `db_edge_connection_budget`: 2 a process for tlsedge and for mxedge's router, a beta and a g1 process of each on every lb host, and 4 for each of smtpedge's two processes, 8 for each lb host plus 8, which holds while every lb host runs one set of units; the play refuses to deploy until the owner makes room, from the platform's pool, the margin or max_connections (owner decision 659).

**Redis (D-OPS-7).** Tags: `{scp_}`, `{wake_}` (§6, 19.4), `{wakeq_}`, `{tokgen_}` (§18.7), `{dpop_}`, `{sso_}`, `{oauthdev_}` and `{oauthuser_}` (§7, the last three 10 min and taken once; owner decision 508; `{ssocode_}` and `{teamrepair_}` of 7.6 and `{invite_}` of 7.5, 10 min, and `{sso_gone_}`, 48 h), `{acl_}` (§8.9's `{acl_<networkId>}v`; §7.9's `{acl_<networkId>}e`, the verified projection cache, which only api writes (owner decision 136), and `{acl_<networkId>}q`, the append limits' 25 h counter), `{sg_}`, `{sn_}`, `{sc_}`, `{svc_}` (§9), `{evsq_}`, `{evsl_}`, `{evsh_}`, `{evsc_}`, v1's `{evsd_}`, `{nvb_}` (§11), `{evsn_}` (§20.7's nightly count; owner decision 198), `{dns}` (§12), `{tes_}`, `{tcb_}` (§13), `{smq_}`, `{smg_}`, `{smd_}` (§14), `{mxr_}`, `{mxc_}` (§15), `{vhk}` (§13.9, §15.4: the daily visitor-hash keys, 25 h), `{sq_}` (§20). Every key is rebuildable: it projects Postgres or a cluster (the head and projection caches for 10 min, certs' budget from `network_tls_cert`, tokens per slot by taskworker's sentinel pass, drop hints by the nightly LIST of `drops/` within a day), returns by re-registration (leases), restarts above its old values (the push sequence) or expires within 48 h (the write budget's allowance in 15 s, and its saved bucket, wallet and counter readings 48 h after the loop's last write, a lost one restarting the bucket and the wallet at zero, which is conservative); switches and halts reach Postgres first and reload within 60 s. The hint listener rides §6.8's keyEventSubscriber, which re-reads the master set; caps (config/main/redis.yml): sockets 64, evs 32, others 16.

### 19.8 Observability and SLOs

- **Metrics** (`urnetwork_<svc>_*`, server/grafana.go:1-21) keep 90 days, logs 7 (config/main/grafana.yml:31-38). Labels are route template, result, code, cluster and tier; logs are scrubbed (server/scrub.go:3-21) and carry opaque ids only (I-13, W8).
- **Broker tunnel (QD-1686).** Use the allowlist entry’s `kind` (`evidence` or `setup`) for opens, bytes and duration. Bytes also carry direction. Keep hosts, provider names, destination addresses and session contents out of metrics. The existing conditions on setup still apply.
- **Versionless (v1):** `urnetwork_evs_versionless_purged_bytes_total{by="commit"|"sweep"}`, `urnetwork_evs_versionless_staged_total{outcome="dropped"|"written"}`, `urnetwork_evs_versionless_purge_queue`, `urnetwork_evs_versionless_sweep_deletes_total{pass="evacuation"|"hold_end"|"turn_on",result="deleted"|"absent"}`, the results told apart by a HEAD before each sweep DELETE, since MinIO answers a DELETE 204 either way (cmd/object-handlers.go:2678-2691); the committing processes should delete nearly all, so the sweep's `deleted` share warns past 1% in a day (below); `urnetwork_evs_versionless_observed_total`, the ids the Purger and the sweep kept in observe mode (owner decision 507); `urnetwork_evs_versionless_purge_deletes_total` and `urnetwork_evs_versionless_replaced_total`, what the commits' purge deleted and what people replaced, which the page of 19.8 compares (owner decision 1586); and `urnetwork_evs_versionless_observe_total{result="clean"|"retained"}`, each observed candidate checked against every retained version while the purge observes, which `sidecarctl evs observe-report` reads (owner decision 513).
- **Drop history (v1):** `urnetwork_evs_drop_jobs{state}`, `urnetwork_evs_drop_scan_bytes_total{pass="preview"|"mark"|"verify"}`, `urnetwork_evs_drop_deletes_total{result="deleted"|"absent"|"packed"|"held"|"young"|"replaced"}`, `urnetwork_evs_drop_freed_bytes_total` and `urnetwork_evs_drop_late_marks_total`, the candidates verify found named in a version after mark's snapshot, marked and kept; a job ending refused {verify} or {mismatch} pages as a storage-integrity alert, as does drop_late_mark, such a late mark of an id whose bounds the horizon had passed, a broken fence (§11.13; DESIGN-DETAILS.md section 10). **HDD share:** `urnetwork_evs_hdd_admission_refused_total{cluster}`; `urnetwork_filecluster_hdd_drive_ops{cluster}` and `urnetwork_filecluster_hdd_capacity{cluster}`, in drive operations a second, from 19.6's hdd loop; and `urnetwork_filecluster_hdd_puts{cluster}`, segment PUTs a second, summed from the evs processes' own reports and not from MinIO's request metrics (19.6's hdd row; owner decision 257). None carries a network or repo label.
- **Write budget (§11.13):** per metadata cluster, with no network or repo label: `urnetwork_evs_budget_issued_bytes_total{cluster,class,kind}` (class p0, p1, p2_funded or p2_unfunded; kind, for P0 only, revocation, log, lifecycle, shred, erasure, remove or rotation); `urnetwork_evs_budget_p0_refill_ratio{cluster}`, P0's measured bytes over the last hour against that hour's refill, the P0 page's input (below); `urnetwork_evs_budget_bucket_bytes{cluster}`, B, never below zero, with `urnetwork_evs_budget_p0_forgiven_bytes_total{cluster,kind}`, P0's forgiven excess, its bytes past what B held, by P0's kinds, shown in drive-writes against the ~420 that five years at the refill leave under the drives' rating (19.6's wear row; owner decision 190); `urnetwork_evs_budget_liability_bytes{cluster,class}` and `urnetwork_evs_budget_drain_seconds{cluster,class}` at the last hour's rate, the wallet and the funded and unfunded backlogs among them; the busiest drive's `urnetwork_filecluster_drive_dwpd{cluster,window}` over 24 h, 7 d and 30 d and `urnetwork_filecluster_drive_rating_days{cluster}`, the days until SMART's percentage used reaches 100 at the 30-day rate; `urnetwork_evs_path_epoch_moves_left{cluster}`, `urnetwork_evs_path_epoch_sources{cluster,n}`, `urnetwork_evs_path_epoch_deferred{cluster}` and `urnetwork_evs_path_epoch_sources_full_total{cluster}` (§11.6); and each cluster's `urnetwork_filecluster_exhaustion_days{cluster,resource}` (raw, inodes, wear, copy, and `hdd_ops`, `hdd_puts` and `gen_objects` from their 30-day trends), with the first cluster's `urnetwork_filecluster_control_plane_bytes` (19.9's cohorts row) and `urnetwork_filecluster_gen_objects{cluster}`, a gauge EVSB-M2-12's nightly pass sets from its gen/ count, with no group or repo label, kept in monitor's 30-day trend beside the cluster's objects.
- **Protection states:** `urnetwork_filecluster_set_state{cluster,set,state}` and the in-house build's partial-write queue export, `urnetwork_filecluster_mrf_depth{cluster,set}`, `urnetwork_filecluster_mrf_dropped_total{cluster,set}` and `urnetwork_filecluster_unclean_starts_total{cluster,set}` (19.6's states; owner decision 496); each cluster's MinIO node metrics (`/minio/v2/metrics/node`) reach Mimir through a Fluent Bit scrape on the storage hosts, under `job file_cluster_minio` with a `cluster` label and a bearer token from vault.

**Alerts and on-call (owner decisions 95, 134, 143).** One rota reviews §21's machine actions in business hours; they act at once and hold until reviewed. From M3, a commercial pager service the owner picks, reached from outside the site, which owns rotas, acknowledgment and the 30-minute escalation, reaches the same rota out of hours for the page classes below (owner decision 498): monitor posts events with a dedup key through `pager.Sink`, a generic HTTPS event client, page bodies holding class, time and opaque ids only, never a network name, address or token, and §2.8's ext-13 lists the vendor; a fake sink models its policy at T3 for FS-50, and the out-of-hours drill proves the real one; from M5 it also carries §21.8's registrar, registry and law-enforcement notices, which api and taskworker page themselves through a retrying sink over monitor's webhook, each installing it at start from monitor's vault file, so a notice's page leaves the process that committed its case (owner decision 612). 24/7 review starts in v1.

```text
page class (any hour)                            from   acknowledge   then
a set at_risk (19.6), or a cluster refusing      M3     30 min        the cold spare within 1 h of the page
  writes                                                              (19.10); restored within 4 h
the Postgres primary down (the token exchange    M3     30 min        repair or restore (19.10)
  stops)
2% of a 30-day budget burned in 1 h              M3     30 min        roll back or switch off (D-OPS-10)
P0 past the refill: a metadata cluster's P0      M3     30 min        19.10's P0 row: capacity, placement, the
  bytes over the last hour above that hour's                          networks; P0 is never paced or refused
  refill (§11.13; owner decision 186)
both NS failing probes, or the canary            M5     30 min        §12.6's runbook
  signature failing
a shared mail name failing two checks an hour    M9     30 min        §15.9.1's shared names: the record
  apart past its TTL (_spf.<root>, _dmarc.<root>,                     written again by the rota; the
  the report authorization, a HELO name's A or                        breaker's fault found before its
  SPF, a PTR), or the mail records breaker                            repairs resume
  tripping
an interface's split probe failing (W1)          M5     30 min        that interface's prior lb version
an interface map-stale, or a custom host         M6     30 min        that interface's lbmap and reload logs;
  pending past 20 min (W1)                                            else drain it (W1), naming its hosts
registrar, registry, law-enforcement notices     M5     30 min        §21.8: removal orders and registrar or
                                                                      registry notices handled within 1 h by
                                                                      the rota; production orders go to
                                                                      counsel's out-of-hours contact
a drop job refused {verify} or {mismatch}, or    M10    30 min        19.10's drop rows: on {verify} or a late
  a late mark of a candidate whose bounds the                         mark, close format2.deletes (19.11)
  horizon had passed (drop_late_mark; storage
  integrity)
purge and sweep deleted in 24 h more than 1.1    M10    30 min        close format2.deletes (19.11), then 19.10's
  times what people replaced in 72 h, plus                            row
  1,000; or drops deleted with no drop job in
  7 days (owner decision 1586)
a file-cluster key held over 1 min by a write    M3     30 min        19.10's held-key row: the host back, or
  that cannot settle (19.6's settle row)                              its drives replaced
a drop job's list file failing its trailer or    M10    30 min        `sidecarctl evs drop-reindex <repo_id>
  layout (drop_index_corrupt)                                         <job_id>` rewrites the job's list files
                                                                      from its snap-0, kept for the repo's
                                                                      life (owner decisions 512, 570)
rota       two people on one pager service; the second is paged when the first has not acknowledged in 30 min;
           registrar, registry and law-enforcement notices page both at once; a page class carries its hours,
           any or business, and a business-hours page waits until the business calendar opens (model's
           AbuseCalendar, abuse.yml's review hours, or the pager service's schedule once one is chosen), then
           pages and resolves as usual, the pager's dedup and retry unchanged, one whose alert resolves first
           being dropped (owner decision 498)
business   a metadata drive's 7-day mean over 0.75 DWPD pages in business hours only, since the write budget
           holds 0.8 but for P0's excess, which pages at once (above; 19.10), as does a cluster whose projected
           exhaustion (19.9's cohorts row) falls within its move tool's lead time, or which reaches its cohort
           limit, and as does a drive projected, at its 30-day rate, to spend its rated endurance before five
           years of service, and a segment cluster whose projected hdd_ops or hdd_puts crossing (19.9's hdd row)
           falls within that lead time; one running NS failing SOA reads for 1 h pages in business hours too,
           since certificate orders wait on it (§12.6; owner decision 418)
warn       each service's, every cluster's and the push sender's failures; §14's downgrade, breaker and
           fail-open cases; a set degraded (19.6), and a partial-write drop or an unclean start with every
           drive online (owner decision 496); shedding and HDD admission refusals (§11.13), and HDD
           refusals past 0.1% of a day's uploads; P0 over an hour past its warn line, which D-TEST-11 sets at
           four times the hourly share its run measures, at most half the refill; the write budget's bucket
           empty, P0's excess forgiven, for 5 minutes, or a busiest drive's last 24 h past 0.8 DWPD; a
           path-epoch copy drain past 24 h, a source standing 48 h or EPOCH_SOURCES_FULL lasting 10 min
           (§11.6); D-OPS-17's space, inode and wear marks; a metadata drive's 7-day mean over 0.5 DWPD; the
           write budget's bucket under 25%; SMART media errors or available spare under 10%; a multi-pool
           metadata cluster; a sidecar dump run skipped or aborted, or the newest verified off-site generation
           older than 26 h; a process's or Redis host's clock offset past 25 ms or unknown (19.6); v1's
           versionless sweep's `deleted` share past 1% in a day; v1's purge on in the env's file for a day,
           the observed count having risen before, with no pass="turn_on" DELETE in that day, the sign that
           `sidecarctl evs purge-turn-on` was not run (owner decision 507); a cluster withholding its deletes for
           want of its recorded build (urnetwork_filecluster_deletes_withheld); gen/ projected past 10% of a
           cluster's objects within the next metadata cluster's lead time (19.9); v1's drop job executing an hour
           with no scan or delete progress while its cluster is under 50% of capacity and no candidate is young
           (19.10); 10% of a 30-day budget burned in 6 h; a connect block's `dnsedge` below the serial the
           root had 60 s earlier, or silent, or a host's signer down, for 10 min, since that edge could not
           take an NS (§12.6; owner decision 808); with `downgrade_grace` on, a network a day past its grace's end
           with a repo not yet shredding, a grace warning unsent a day past its mark, or a fall whose kind the
           market gave no reason for in a day, read as a lapse (19.4; owner decision 816); the mail records
           check's: one network's repair failing twice, or a day's canary failing at one mailbox provider
           (§15.9.1)
```

**SLOs (D-OPS-9),** over 30 days, at all hours (owner decision 143):

```text
evs               99.9% non-5xx; head -> hint p99 <= 2 s
gkm               99.9%; commit p99 <= 300 ms
sockets           99.95%; Find p99 <= 50 ms
tlsedge           99.9% of connections reach a listener; warm setup p95 <= +300 ms
mxedge, smtpedge  99.9% of splices, 99.5% of preambles
dns               write -> served at both NS p99 <= 60 s (R-DNS-7)
certs             renewed with 1/3 of their life left
wakes             p99 <= 2 s after their trigger
projections       per §8.9
file cluster      99.95%
```

They, the page classes and monitor cover the hosted services: a Community network's store is its holder's, on a device, cloud VM or enclave the person runs or rents, outside every SLO and page, and monitor holds nothing of it (owner decisions 816, 817; D-OPS-24), as nothing of any cloud indexer or enclave in a person's own cloud account, while sockets, wakes and the edges keep theirs for its devices as for any.

### 19.9 Capacity and cost drivers

The metadata set, inferred from 19.6's estimate, §10.6 and §11.13, each figure keeping Community's share as that estimate does, so bounding the hosted set from above (19.6's tiers row; owner decision 816):

```text
per drive, 24 h packing      year one                 year two                 basis
idx/ entries                 ~100M, ~520 GB           ~600M, ~3.1 TB           a live path each, plus a removed-entry
                                                                               marker per recent removal until the fold
                                                                               horizon passes it (owner decision 148;
                                                                               §11.13's object budget): 2.1 inodes, one
                                                                               block (owner decision 136's 150-850M
                                                                               inodes in year one)
pb/ batches                  ~18M, ~90 GB             ~110-180M, ~0.56-0.9 TB  25-26 h of pushes (§11.13), ~1 record a
                                                                               batch in year one and ~1-1.6 in year
                                                                               two: each evs process keeps one stream
                                                                               per cluster (§11.8), so at ~8 processes a
                                                                               stream carries ~25-60 pushes/s; from v1
                                                                               the search index's staged heads add
                                                                               ~12-20 GB a drive in year one and
                                                                               ~75-200 GB at year two (§11.14)
hp/ parcels                  ~0.6M, ~20 GB            ~6M, ~180 GB             small repos' history, at most 7 d after
                                                                               its commit plus an hour (§11.13), at 10
                                                                               records a parcel (§22.8 measures it)
slot/                        ~10M, ~50 GB             ~60M, ~310 GB            record-class and deposit pushes; from v1
                                                                               also one per versionless path in a
                                                                               slot-keyed repo, deleted with it
gkm/                         ~15M, ~70 GB             ~90M, ~450 GB            the counts are from before owner decision 1598
                                                                               took the epoch objects out, and §22.8's M2
                                                                               count replaces them; gen/: one object
                                                                               per rotation, kept for the repo's life
                                                                               (D-KEYS-20), unpacked until §10.16's gen
                                                                               packs (256 generations an object) start
                                                                               at the trigger below, from removals,
                                                                               reaps of agents no live Delegation covers
                                                                               and holder expiries (grants' expires,
                                                                               agents' and Delegations' not_after; one
                                                                               rotation covers every expiry due, §10.5),
                                                                               ~3.8 KB per GenRotate without deposits and
                                                                               ~5.0 KB with (§10.5's reap rule,
                                                                               D-KEYS-16); these counts hold only well
                                                                               under the ~5 and ~50 rotations/s upper
                                                                               bound, at which a year would add ~160M and
                                                                               ~1.6B objects, so §22.8's M2 count, 1 h
                                                                               requested grants included, enters the
                                                                               triggers' projection; a config or
                                                                               directory rotation adds a ~4.7 KB wrap
                                                                               per reader (owner decision 1598); directory
                                                                               rotations, which follow nearly every
                                                                               shrink of a Team's sidecars since the
                                                                               directory's writers push often, enter the
                                                                               triggers' projection beside config ones,
                                                                               each staging up to ~6,000 objects
                                                                               (~24 MB) at §20.4's 5,000 Team admissions,
                                                                               RecoveryWraps included (§10.15)
head/, log/, proj/, the rest ~2.5M, ~16 GB            ~15M, ~100 GB            place/, projrows/, rev/, hold/ included
search index (§11.14)        ~2M, ~11 GB              ~11M, ~57 GB             v1: idx/ entries of the index's files
                                                                               (~20 a root); their staged heads are in
                                                                               pb/'s row
one PM9A3 set, 4 KiB blocks  ~40% raw, ~32% inodes    ~244-261% raw,           1 KiB blocks: ~31% and ~200-210% raw; a
                                                      ~194-208% inodes         small object takes ~44 KiB raw, a block on
                                                                               each of 8 drives plus inodes, and year one
                                                                               fits at 20-75% raw (owner decisions 136,
                                                                               138)
drive writes                 0.40 DWPD (0.31 on 1     3.3 DWPD on one set at   §11.13's model until §22.8 measures it
                             KiB blocks)              ~5 records a batch,
                                                      3.7-4.0 (2.8-3.0) near
                                                      capacity, five sets'
                                                      worth
  with v1's search index     0.42 DWPD (0.35)         3.9-4.2 DWPD (3.1-3.4)   §11.13's costs at owner decision 172's
                                                                               cadence: one companion push a minute on
                                                                               1 KiB blocks (in parentheses), one every
                                                                               5 minutes on 4 KiB, about +2 KiB a push
                                                                               there instead of +6
path-epoch copies            each REMOVE generation brings a path epoch (§11.6), batched, whatever the removal, to at
                             most one per repo a day (owner decision 585), whose copy moves each live idx/
                             entry at 3 operations, a create and a delete writing ~12.5 KiB a drive on 4 KiB blocks: ~13
                             GB for a 1M-file ref, ~17 h at 50 a second; a cluster's copies share 250 operations a
                             second, 21.6M a day, so its copy load, the live entries of each rotating ref times that
                             ref's epochs a day times 3, is planned under half of that, never by counting rotations
                             alone; past it epochs wait while two sources stand (§11.6), and the cohorts row
                             counts it; §22.8's fixture of 1 h requested grants on large repos counts rotations, full
                             checkpoints, copy operations and live entries per rotating ref a day for the triggers'
                             projection
sets needed in year two      endurance 4.7-5 (3.6-3.8 on 1 KiB), space at 50% 4.9-5.2 (~4-4.2), inodes at 40% 4.9-5.2:
                             five, six to keep every set under the inode trigger; capacity binds first; a set near
                             capacity holds ~1-1.6 records a batch and sustains ~400-450 pushes/s (~530-600 on 1 KiB),
                             not owner decision 145's ~490-650, which assumed batches shared across the whole load
                             (§11.13); §22.8's records per batch per cluster size the order; with v1's search index at
                             owner decision 172's cadence (§11.14), endurance 4.9-5.3 (4.0-4.3 on 1 KiB), space
                             ~5.0-5.4 and inodes ~5.0-5.3: five to six sets on either block size, capacity still
                             binding first, a set near capacity sustaining ~385-430 pushes/s (~475-535); the sizing
                             bounds wear only at the admitted mix: P0 work past the refill writes past it on the
                             cluster it hits, whatever the set count (§11.13; owner decision 186)
triggers                     the next metadata cluster at 50% raw, 40% inodes or a 0.5 DWPD 7-day mean on the
                             busiest drive (owner decision 136), or when monitor's 30-day trend projects one within
                             that cluster's lead time: at 19.6's estimate, at about 1.25x year one, or about 1.2x
                             with v1's search index on 4 KiB blocks; §10.16's gen packs on a cluster at its gen
                             warn (19.8), when monitor's 30-day trend of urnetwork_filecluster_gen_objects projects
                             its gen/ past 10% of its objects within the next metadata cluster's lead time, which the
                             rotation upper bound would reach in weeks, §22.8's M2 count seeding the projection
costs                        NVMe drive writes and objects, HDD bytes, IPv4, the cold spare
```

`push` turns on in main only after §22.8's test at 2× Y2 hint rates.

**Growth (owner decision 145).**

```text
form      each next metadata cluster is its own MinIO deployment and bucket, with its own endpoint and
          credentials: one homogeneous 8-drive set at EC:4 in one pool (owner decisions 116, 139), its model
          chosen when its trigger fires; one sustains ~400-450 pushes/s (~530-600 on 1 KiB blocks) at the
          ~1-1.6 records a batch of a set near capacity, so year two needs five to six, sized from §22.8's
          records per batch per cluster
hosts     the second takes 2 drives per storage host in their free bays (owner decision 136); later ones go on
          new hosts at the site, 2 drives on each of 4, since five or six clusters on the storage hosts would
          need 10-12 M.2 drives and 40-48 PCIe lanes a host beside 2 x 25 GbE and the HDD HBA, all in one
          failure domain; a host takes another cluster's pair only with its slots or x4 adapters, lanes and
          airflow counted
place     sidecar.yml's place_new (19.11) names the cluster that takes new repos, the first when absent; ops
          sets it to a next cluster once that cluster passes §22's suite, and evs refuses creates (503) while it
          names a cluster evs cannot reach; §11.8's create writes place/<repo_id> on the first cluster with
          If-None-Match, which decides a creation race; evs and gkm resolve it once and cache it for the
          process's life, so a repo, its gkm group and all their objects keep one cluster and one commit
          point, which changes only with a later move tool
first     place/, proj/, projrows/, rev/, hold/ and per-sidecar gkm/ objects stay on the first cluster, so its
          share keeps growing with networks and sidecars after it stops taking repos, its proj/, projrows/ and
          per-sidecar gkm/ with hosted networks' alone, since a Community network's log and key deliveries live in
          its own store (owner decision 816), and every cluster's writes depend on it (rev/ checks, cold placement
          resolves; 19.10); their rev/, proj/, projrows/ and hold/ writes are §11.13's P0 and the rest queue per
          network, so its own cohort's load sheds its own heaviest networks first, and monitor tracks that share
          apart (cohorts, below)
cohorts   a cluster's repos (its cohort) keep growing after place_new moves on, and only a move tool (19.18)
          moves them; monitor tracks per cluster its raw space, inodes, busiest drive's 7-day DWPD and copy load
          (path-epoch copies, above), each with its 30-day slope, the first cluster's control-plane share apart,
          and projects each cluster's exhaustion, the first date its own growth reaches 80% raw, 70% inodes, a
          0.75 DWPD 7-day mean or its copy capacity; the move tool is built to land before the earliest such
          date, never by the estate's free space, the first cluster's repos its first move; until it exists, a
          cluster at 80% raw or 70% inodes, which evs reads from {nvb_<set>}'s at_limit flag (19.6's budget row),
          takes only what §20.7's storage limit accepts: evs refuses
          payload-adding pushes and segment uploads for its repos with 507 CLUSTER_FULL and Retry-After, while
          deletion, erasure, shreds, CONSUME, BASE, drops and config and mailcfg pushes pass, a DROP refused 507
          for its index rewrites' upload going again once without them, left to the backfill, which waits while
          the cluster is full (§11.14's drop and limit rows; owner decision 620), and the rota is
          paged (19.8); FS-119 drills a saturating cohort beside a mostly empty cluster
pools     never on a metadata cluster: §22's conformance suite, run per build and per new cluster, refuses one
          with more than one pool (FS-63), and monitor warns on one
hdd       the segment cluster takes no pools either: a re-upload could pass If-None-Match in another pool and
          get a fresh receipt for a segment GC is deleting (§11.13; cmd/erasure-server-pool.go:637-656), so
          Q-OPS-2's HDD sets wait for §11.22's segment placement that keeps the receipt check and moves upload
          load, not only new repos; year two needs no added HDD space (19.6) but, by 19.6's model, added HDD
          drive operations, since its PUTs alone fill the 50% admission line, so the placement and the added
          capacity are ordered when monitor's 30-day trend of hdd_ops projects 50% of measured capacity, or its
          30-day trend of hdd_puts projects §22.8's admitted throughput, within their lead time (§23.7), and
          land before it; neither a higher line nor refused uploads count as fit
tests     §22: two creates of one id racing at place/, a retried create, a second cluster that never receives
          a placed repo's objects, FS-63's refusal
```

### 19.10 Failure modes and runbooks

```text
failure                    automatic behavior                                  operator
tlsedge, or the split on   §12.6's probe takes the interface out of the user-  drain the interface by hand; prior lb
  an interface             name answers; Route 53 goes on answering with one   version; HE null-routes a flooded
                           whose split alone is broken (W7)                    address
sockets, its Redis, or     streams continue; new edge, mail and evs/store      restart; fail over
  mxedge                   setups fail (§9.8), as does the listeners list,
                           so a Community device finds no holder or
                           receiver anew, working from its cache (owner
                           decision 816's answer 23); senders retry for days
connect's Redis            device traffic stops within 5 s, since no message   fail over
                           passes without a contract it shows; streams outlast
                           about 35 s of it, and past 45 s of silence reset
                           PEER_TIMEOUT (§6.7), opens and calls failing until
                           it answers; where it comes back empty, open streams
                           go on within the same bound, and traffic without one
                           within connect's 60 s
gkm                        reads, deposits and gated writes continue; joins    restart
                           and removals wait (§10 KF7)
evs killed with v1         evacuation's sweep deletes them within ~26 h        none
  purges queued            (§11.13; 19.8's sweep metric)
evs or taskworker goes     every repo is format 2 (owner decision 1583): an    go back only to a build that writes
  back a build (§11.6)     instance at EvsSettings.InstanceFormat 1 writes     format 2; to stop deletions alone, close
                           nothing to any repo, refuses its pushes and         format2.deletes (19.11)
                           purges nothing (owner decision 412)
an NS edge, its signer,   resolvers retry the other NS; an edge keeps its      §12.6's runbook: a lost NS
  or a signing fault       previous key set, and without its signer answers     moves to another edge's
                           from cached signatures                               address, its glue changed at
                                                                                the registrar (owner decision 808)
Postgres primary           the token exchange stops, so evs and gkm refuse     repair, or restore the newest dumps, then
                           new sessions within 15 min, and sockets refuses     the reconcile steps below
                           sidecars' registrations and Finds as their
                           tokens lapse, 15 min too (owner decision 588);
                           the edges serve their open streams from memory
                           and Redis, but api renews no edge client's
                           sockets token meanwhile, so an edge's Finds and
                           ur/smtpedge registrations are refused once the
                           token it holds ends, within 15 min (owner
                           decision 589); an edge started meanwhile stays
                           not ready until Postgres returns (owner
                           decision 495); a Community device opens no new
                           evs/store stream to its holder, nor lists one,
                           working from its cache meanwhile (§11.11; owner
                           decision 816)
Postgres or PgBouncer      api answers a request whose connection it cut       none: a route whose effect may have
  restart                  (SQLSTATE 08000, 08003, 08006, 57P01-57P03) 503     committed before the cut relies on its
                           with Retry-After: 1, as a lock timeout, the cause   own idempotency (admin-token claims,
                           in the log; other failures keep the fixed 500       sidecar push ids)
                           (owner decision 505)
the push sender, APNs or   wakes stop; clients resync (§6.8)                   restart
  FCM
a host's clock or chronyd  while its offset is unknown or over 50 ms, evs      fix chrony's sources, or drain the host
                           there answers pushes 503, taskworker raises no
                           evacuation fence and GC deletes nothing, and
                           a storage host takes no request with a deadline
                           and begins no drive commit, its drives sitting out
                           writes (19.6, §11.8); a Redis host's offset only
                           warns
file cluster               19.6's tables; on saturation or an exhausted write  heal; on any return, a full heal (mc admin
                           budget, evs and gkm shed the heaviest network       heal --recursive), the set degraded until it
                           (§11.13); a partial-write drop or unclean start     ends, or, with no drive offline, until its
                           with every drive online starts one full heal        queue empties; a second host: within 1 h of
                                                                               the page (19.8), move its drives into the
                                                                               cold spare chassis or fit spare drives; past
                                                                               half a set, re-seed (below); a drive over
                                                                               0.75 DWPD (7-day mean) or a budget shedding
                                                                               for an hour: confirm the counters, check for
                                                                               a heal or a runaway job, then order the next
                                                                               metadata cluster (19.9), or, on a cluster
                                                                               place_new no longer names, act on 19.9's
                                                                               cohorts row: the move tool's date, then its
                                                                               cohort limit
a key held by a write      19.6's settle row: requests on the key wait, then   past 1 min (paged): bring the host back,
  that cannot settle       fail 503 (evs answers 503 unknown, gkm retries);    or replace its drives (the cold spare
                           the coordinator, or a settler on another host,      chassis or spare drives), after which
                           reverts what it can and releases once fewer than    the settler reads what they hold and
                           a read quorum of drives can hold a PUT, or none a   releases
                           DELETE
P0 past the refill         P0 runs at once, never paced or refused (owner      read 19.8's P0 bytes by kind; never pace or
  (19.8's page)            decision 186); while it takes the refill, pushes    refuse P0; order the next metadata cluster
                           are shed, and once it empties the bucket folds and  (19.9) and point place_new away from this
                           evacuation wait too; all restart as it ends,        one, and once the move tool exists move the
                           ramping up as the bucket refills, its excess        driving networks' repos (owner decision
                           forgiven (owner decision 190; §11.13)               145); contact those networks, found in the
                                                                               request logs (ops-1), referring one that
                                                                               does it deliberately to §21.8's review;
                                                                               record the drives' wear against their
                                                                               rating (19.6's wear row)
the first metadata         writes stop on every cluster, since each checks     as a file cluster; it pages as a cluster
  cluster                  rev/ there (§7.8), as do new repos, log appends     refusing writes (19.8)
                           and deliveries; reads go on for repos whose placement
                           and authorization state a process holds
a drop job refused         it deletes nothing, stays refused and pages as a    {verify}: a bug; close format2.deletes
  {verify} or {mismatch}   storage-integrity alert (19.8)                      (19.11) and keep the job's
                                                                               dropscan/ files and drops/<repo>/_;
                                                                               {mismatch}: compare its signed list
                                                                               with resolve's, then likewise if
                                                                               resolve erred
an ACME account a year     certs reports it due and not ready (its work's      generate its next key into vault as the
  old with no next key     rollover_due_cas) and rolls nothing over; given a   CA file's next_private_key; once rolled
                           next key, it rolls over at its next pass (§13.8)    over, promote it to private_key with a
                                                                               new key_create_time (owner decision 432)
a drop job stuck           another taskworker takes it once its lease lapsed   read its lease, phase and cursor in
                           30 s, resuming at its cursor (§11.13); a job waits  drops/<repo>/_; a wait for HDD load, a
                           while its cluster is past 50% of capacity, under a  hold, a deleted repo, an unsure clock,
                           hold, while repo/ shows deleted, on an unsure       the horizon or a young candidate is by
                           clock, until evacuation's horizon has passed its    design
                           drops' cite bound, and while a candidate's
                           LastModified + 24 h + 2 min is past that horizon
                           (owner decision 397)
a Community store's        its devices work from their caches and queue their  none: the store is on the person's device,
  holder offline (owner    writes; deliveries wait on their senders' retries   cloud VM or rented enclave, outside 19.8's
  decision 816)            (§11.11, §15.4)                                     SLOs and pages (owner decision 817)
the grace pass stalls      graces past their end keep their hosted copies      restart taskworker; the pass deletes nothing
  (19.4)                   read-only and their warnings wait; a deletion       before its grace's warnings have gone (19.4)
                           resumes where its shreds stand (§11.12)
```

**Postgres-loss and site-loss recovery (D-OPS-14, D-OPS-18),** ordering §7.9's, §10.8's, §11.13's, §12.6's and §21.10's mechanisms; steps run in order, each idempotent, and a recovery's identity is its incident id; §22.8 drills both (FS-41, FS-42). A site loss also runs hardware, authority and the steps from groups through close. Where no indexer of a network keeps a full mirror (§11.13), as by default, the steps that re-seed from a mirror have only what devices cached. A Community network keeps no store, log, projection or row naming its store's holder or its mail receiver at URnetwork (owner decision 816): both recoveries bring back its rows as any network's, its daemons re-registering as for a network api holds no projection for (§7.9), and its devices finding its holder and receiver again through §9.6's listeners list once their registrations return, and its stores were never at URnetwork, on its devices, cloud VMs or rented enclaves (§11.13.1), so the steps that verify, resume or re-seed a log and its repos (api, authority, groups, repos, drops) take only networks whose log api writes and fallen networks in their grace, whose hosted copies and log through api's tip they re-seed from devices' mirrors, caches and retained runs as any network's, so a site loss keeps each grace, its kind and its end, a lapse's mail and a payment inside it still restoring everything (§11.12; D-OPS-23; owner decision 816's answer 21, "Keep the grace, re-seed").

```text
postgres   ops            first set sidecar.yml's restore_hold (19.11), before the primary answers; restore the
                          newest main dump, then the newest sidecar dump, setting dns_root.restoring as they load,
                          before any block reads them (§12.6); the incident records both snapshot
                          times (19.6), and the network, network_user (login rows included) and network_client
                          rows follow the newer dump:
                          sidecar newer  its rows replace the main dump's copy of each id, a user's login rows
                                         as one set, and ids that dump lacks go in, so networks, members and
                                         sidecars newer than it keep their ids and rows, and a deactivation,
                                         password reset or removed login between the dumps holds; a network
                                         name or login another id holds in the main dump is listed, the
                                         network taking a random suffix and the login left out for a reset
                          main newer     it keeps every row it holds; sidecar rows whose network, member or
                                         client it lacks are dropped, as deleted since, and clients it holds
                                         created after the sidecar dump (their create_time,
                                         server/db_migrations.go:556), which lacks their owner rows, are
                                         deactivated to re-enroll (§7.4)
                          rows the sidecar dump does not name come back as the main dump holds them, a deletion
                          after the main dump's snapshot undone (19.3); a network newer than both is lost with its
                          rows
hardware   ops            qualify the replacement hardware and its empty buckets with §22's suite before ops reads
                          proj/. Keep restore_hold on and set reseed: true. This limits evs and gkm to re-seed
                          uploads and GroupForms for absent repos and enables api's log upload (§7.9) when the hold clears
ops        ops            taskworker's sidecar_restore_orphan_log job takes each proj/ log whose network
                          the restored rows lack: the log's repos stay active, unreachable since the network's
                          tokens are refused, and 7 d 10 min after the incident, the network's rows re-checked
                          still absent (else it cancels), each moves active -> shredding{incident} with
                          If-Match, which needs no signer, as a DELETE with now does, and §11.12 shreds it, the
                          log's proj/ and projrows/ deleted after the last shred, all listed in the incident
                          (owner decision 506)
abuse      abuse role     next, at any hour (19.8's rota), before any block reads the restored rows: §21.10's
                          step re-applies, in mail order, every unexpired action and every lift the abuse
                          mailbox holds from after the sidecar dump, each record opened with the mailboxes'
                          offline X-Wing seed, which this runbook keeps with every older seed until its last
                          record's ttl ends, sidecarctl abuse mailbox-keygen having written it, and its mac
                          checked under abuse-mailbox.yml's key (owner decisions 208, 535), refusing and
                          applying as §21.10's restore row says; so the dns step's snapshot withholds what
                          they suspend and the edges' first reloads keep every kill and halt; it re-places
                          holds placed after the dump from the legal-request mailbox, also outside Postgres,
                          and tells counsel; a hold whose objects the site took is void
dns        dns API        next, needing neither api nor the token exchange: §12.6's restore step, its
                          restore_serial above every serial the lost primary issued, each edge reloaded at it
                          and posting its diff, an NS that does not answer written stopped in dns_ns until
                          it reloads, its old snapshot kept only for that diff, /dns/internal/ready stale up
                          to restore_serial, and the RRsets and W1's custom hosts that changed listed in the
                          incident and each network's admin events, networks with open §21 cases flagged;
                          restoring then clears, so later dns writes commit above restore_serial
api        api            next, behind restore_hold, before api's public routes, the token exchange and
                          CreateContract reopen, its end clearing the hold:
                          verifies each network's proj/ entries past its restored network_acl_head as §7.9's
                          readers do, advancing the head (n, A_n, has_document), so a first policy document
                          filed after the dumps holds; lists each restored head whose log the store does not
                          hold (network-log-gone), an account or a hosted store deleted after the dump, which ops
                          deletes again; re-applies §7.10's api effects, idempotent (§7.9), for
                          every removal or revocation recorded after the older dump's snapshot, in proj/
                          (behind the head too), projrows/' revoked_at, the restored network_admin_event rows
                          or a restored client's deactivate_time (server/db_migrations.go:3481), their DKIM and
                          TLSA deletions committing as ordinary dns writes; re-creates rev/ objects for those
                          under 20 min old and for each Suspend as recent (§7.8); and raises every sidecar_push_token row's rev by 2^32 and
                          its update_time to now, so §18.7's sweep re-applies each row above any revision the
                          lost primary applied (FS-42). A removal since the dump ends the device's sign-in
                          again (7.10); one from before it signs nobody out. It ends only once sidecar.yml's
                          restored_since names the older dump's time (19.11), which has the devices of
                          Community networks send theirs again
labels     taskworker     re-reads CT for <root> names logged since the sidecar dump's time minus 7 d; a
                          label or alias missing from dns_label goes in as retiring, owner unknown; a device
                          that signs (name, network_id, nonce = the incident id) with the key of a logged
                          certificate naming it re-binds it (POST /dns/label-reclaim, or the console's POST
                          /network/dns/label-reclaim); names nobody re-binds tombstone after D-DNS-10's 90
                          days, so I-14 holds across the gap
authority  token exchange re-seed mode (§7.8): until a network's log resumes, it mints only repo:<id>:admin,
                          for evs's /reseed, gkm's GroupForm and the config repo's head, which the device that
                          resumes the log reads and may push before its base, to the sidecars the restored rows
                          list as that network's Owners and Admins; other requests get restore_required; the mode ends
                          per network at the resumed marker of {acl_<networkId>}r (§7.9's held row)
           member devices upload the log entries they keep verbatim (POST /network/config/reseed, §7.9); api
                          checks their links, signatures, signer rules and agreement with the restored
                          network_acl_head, never re-sequencing, and adopts an entry at tip+1 only once devices
                          of two members hold it (one member's where the run's base admits uploading devices of
                          one member only, read_only ones not counting), so no lone device fills a position
                          with a forged TICK; where none does, the log stops before it; at resume it checks
                          the newest adopted base's head by descent, from the uploads' config pushes (§7.9)
           api            re-creates rev/ objects from its tombstones, and from each revocation as uploads and
                          the resumed log bring it, whichever is newer (§7.8)
           admin device   re-seeds the config repo, placed afresh (§11.8), from its mirror, which members
                          accept only at their pinned C_v, then publishes a base at tip+1 over it; api first
                          checks the adopted run's base as a new device's start against that repo, discarding a
                          run that fails, then appends the base and re-derives its ticks; the base resumes the
                          log at unchanged positions and digests (no reader FORKs) and names each repo live,
                          deleted (restorable) or shredded; signers re-submit statements no adopted entry holds
rows       daemons        a refresh whose identity, binding or registration api lacks answers
                          restore_required; the daemon re-registers its identity and newest binding (api takes
                          them only once the projection, after a site loss the resumed log, admits that
                          identity key), then its mail host keys, its DKIM selectors, TLS endpoints, a
                          certificate whose row the dump lost re-ordered first with replaces (§13.8), and
                          push token; and at the MailHint{RECORDS} api sends each network whose listing in
                          §12.6's dns step names a _domainkey or _25._tcp owner, each sending and receiving
                          sidecar posts again the selectors and TLSA that DNS lacks (§15.9.1)
billing    taskworker     recomputes stripe_meter_report rows newer than the dump from network_service_usage
                          and re-sends them (§20.9's daily rows replace, never add); debits lost with the dump
                          go unbilled
--- site loss only ---
groups     repo admins'   place each repo they hold afresh (§11.8), evs's place route writing repo/ deleted{...}
           devices        at creation, while reseed is on, for one the repos step re-seeds as deleted (§11.12),
                          and re-form its group under a GroupForm linked through the ladder (D-KEYS-13); an
                          owner-bound repo's group only by its owner's consented device (§8.5; owner decision
                          126); for a repo its state shows deleted the step also sends activate, taking 409
                          REPO_DELETED as the answer it expects, and mends a 200, from a repo/ that stood keying
                          and is now active, by DELETE alone, with no new statement, which moves repo/ to
                          deleted{...} under the projected RepoDelete, waiting out STATEMENT_MISSING while evs's
                          projection trails (owner decision 602); a live repo's group it re-forms in two calls
                          around its activate: first the form and the ladder alone, which is all gkm
                          takes while repo/ reads keying or deleted (§10.6's checks row), then activate, which
                          finds the GroupForm and gen/1, then the re-form's resume from the keychain's record,
                          which rotates and adds now that repo/ is active, as a restored repo's second call
                          does (§10.8's after row); and for a repo its state shows restored, a RepoDelete with
                          a RepoRestore of it, it sends restore after the place and before the re-form, the
                          route alone, with no new statement, taking 409 REPO_KEYING as the answer it expects,
                          a 200 meaning repo/ stood deleted, placed so while evs's projection trailed the
                          device's state, and is now active under the projected RepoRestore, and waiting out
                          STATEMENT_MISSING within a bound its settings hold (owner decision 618); writers
                          deliver ReaderWraps and RecoveryWraps again, keeping recovery-code-only members (owner decisions
                          113, 114), for a deleted repo only once it is restored (§10.8), which the
                          re-former's own syncs make by themselves, at most once a ReformResumeInterval
                          (15 min) while gkm refuses the rotation's writes, however and on whichever
                          device the repo comes back, so no operator runs the step again; the step posts
                          the ladder LadderBatchCount (64) generations a call, its second call asks with
                          GkmReformArgs.Resume, which, as Reseed does, answers the group the device pins
                          where no re-form record stands, so neither drafts a second re-form, and its
                          report's EvsReseedPlaced.Restored says it found the repo restored (owner
                          decision 663)
repos      devices        first the ERASE pushes (§11.12) each device signed in the last 30 days, then the signed
                          pushes, parts, segments (a versionless path's only for versions the device holds, staged
                          ones as uploads) and pack contents past the current head, in version order, and last,
                          after every ref's history, the slot objects, never re-signing (D-MCP-10); evs takes
                          re-seeds only for repos the projection lists live or restorable, refusing one whose
                          access log ends in RepoDelete past 7 d or with now and re-seeding one whose log ends in
                          an unrestored RepoDelete without now, under 7 d old, as deleted{deletion_id, its entry's
                          time}: placed so, it takes its history, group and slots through /reseed, its segment
                          uploads and its GroupForm, which re-seed mode alone admits while deleted (§11.12's
                          re-seed exception; owner decision 565), so access stays
                          refused while restore and the timer resume; it serves and accepts slots as §11.13's
                          re-seed row says; where every copy ends
                          below a reader's pin, a repo admin's EvsReseed {repo, ref, version, C_v, incident}
                          (§11.6) lets the reader accept the shorter history, showing the loss; a search index
                          (v1) that no device's mirror holds is rebuilt from text once its repo is re-seeded, as
                          §11.14's site loss row says (owner decision 177)
drops      taskworker     runs each re-seeded repo's drops (v1) again from their signed state (not_before_ms,
                          cancels; §11.13), so listed content a stale mirror re-seeded is stored again only until
                          the re-run job deletes it. One that had a window waits until reseed is off, since the
                          cancel its owner made may still come back with a later version (§11.13's start row)
close      ops            turn reseed off at least 30 days after both hardware qualification and the held api
                          replay have ended. Admins learn which projected repos nothing
                          re-seeded, and which came back only below a surviving reader's pin, under an
                          EvsReseed, where a lost ERASE may let a stale mirror's slot keys return (§11.12's
                          residual), and which came back without the content of some versions that nothing in
                          their history explains (repo/'s lost refs, §11.13's re-seed row; owner decision 1612),
                          each in the network's admin events; an ERASE no surviving device saw leaves nothing to
                          name, and a drop's content that a stale mirror returned is its re-run job's to delete
```

### 19.11 Environments, gates, rollout

The Android app switch in §18.4 only selects screens and entry into setup. The existing server and preview-network checks and the independent forwarding gate remain in force (QD-1707, QD-1720).

**local:** all, in server/local (postgres:18, redis:8; README.md:36), plus MinIO, Pebble ACME, an SMTP sink and a test dns edge. **canary:** none to build for (owner decision 499): config/canary/ was deleted in 2023 and no build leg or host serves it, so only its cheap parts are built (the `sidecar_pending` tag leg, a `config/canary/` a host could use, canary kept in `sidecarPendingAllowed`); no canary deploy counts as evidence, T3 and M2's staging cluster proving stores and hosts, and the tier leaves the design unless the owner buys hosts for it. **main:** all, dark first, edges and mail for internal networks and design partners until launch (owner decision 91); T6 on test roots and LE staging (§12.4). **community:** none.

**Gates (D-OPS-10).** `config/<env>/sidecar.yml` is optional and inert when absent, like config/main/onboarding.yml:3-6:

```yaml
sidecar:
  evs: {enabled: false, writes: true, networks: [], percent: 0, blocks: <n>}  # blocks: the env's evs block
                             # count, set with services.yml's; each process paces a spent network's reads at
                             # evs_unpaid_read_rate / blocks; none, or below 1, and an enabled block will not start
                             # (19.4; owner decision 500)
  format2: {purge: on, drop: on}  # every repo is format 2 (§11.6; owner decision 1583), so the line holds two modes
                             # alone: on deletes for real, from the first day (owner decision 1585), and anything
                             # else is observe, which logs each candidate and deletes nothing; after a time in
                             # observe the turn-on pass deletes what was kept, waiting, retrying, until its
                             # taskworker reads on (owner decision 412); a cluster whose own MinIO build is not
                             # recorded under file_clusters deletes nothing (settle_passed_build; 19.6)
  gkm: {enabled: false, networks: [], percent: 0}   # sockets, tlsedge, mxedge, smtpedge alike
  dns: {enabled: false, writes: true}
  push: {enabled: false}     # §6 EnableSidecarPush
  wake: {enabled: false}     # 19.4's push sender
  bridge: {enabled: false}   # §17 EnableBridge
  escrow_draw_order: {enabled: false}  # §20.9 (D-QUOTA-9): every draw and return site (connect's CreateContract,
                             # the edges' leases, taskworker's closes); on only once M6's Gn-out registers
                             # MG6's index (19.7), never off while a team_credit balance is in window
  downgrade_grace: observe   # 19.4's grace pass (owner decision 816): observe logs each warning and deletion it would
                             # make and makes none; warn sends the warnings and deletes nothing; on does both, set by an
                             # operator once observe's log names only networks that truly downgraded
  plan_limits: {enabled: true}  # §20.5 (owner decision 1496): the plans' limits. The one switch that is on where no file names
                             # it: closed, a plan's counts refuse nobody, while abuse caps, the rates our servers take,
                             # mail's daily amounts and a spent balance go on refusing. Read again within a minute.
                             # That Free and Pro networks keep their own storage has no switch (§20.7, owner decision 1493)
  reseed: false              # 19.10, site loss only
  restore_hold: false        # 19.10's restore: while true, api answers every public route but its status route,
                             # the token exchange among them, 503 with Retry-After 60, and connect's CreateContract
                             # answers ContractError.Setup; open streams, sockets and edges run on, the dns and api
                             # steps run as jobs behind it, the runbook's first step sets it and the api step's end
                             # clears it; a reader that cannot read the file keeps its last answer
  restored_since: <time>     # 19.10's restore: the older dump's snapshot time, RFC 3339, absent where nothing was ever
                             # restored. Set beside restore_hold and left there until the next restore, since a device
                             # may be away for long: GET /sidecar/limits answers it, and on Community a device sends the
                             # removals that it signed since then again (7.10)
  place_new: meta-1          # 19.9: the metadata cluster that takes new repos; absent, the first
  drained: []                # W1: lb interfaces the dns edges and warpctl dns's <env>-lb sets leave out
  certs: {enabled: false}    # §13.15's two installs, api's and taskworker's: off, nothing of certs runs, so the
                             # first real CA order is the owner's act (owner decision 429)
  community_local: {enabled: false}  # whether a Community network's log and store are its own devices' (§11.13.1;
                             # owner decision 816), read by every process that judges a network by it, so api,
                             # taskworker, the compute block and the edges' blocks turn with one push: off, every
                             # log is api's; the operator turns it on once, when the devices' storage service is
                             # released, and never off again, which would give those networks' logs a second home;
                             # a process that has read no good file yet answers a Community network unavailable
  preview_networks: []       # §7.4 (D-PHASE-3): networks that enroll sidecars before stage 2
  sockets_control_qps: {rate: 50, burst: 500}  # §9.10 (D-SOCK-15), per process and calling client; edges: W2's 2,000 Finds/s
  urnetwork_edge: <network_id>                 # §6.10.1, §9.6: the urnetwork-edge platform network's id
  file_clusters: {<cluster id>: {settle_passed_build: <commit>, hdd_capacity_ops: <n>}}  # 19.6: the build that
                             # passed the settle suite, recorded by the operator after filecluster-suite passes,
                             # and the hdd run's measured capacity, published in {nvb_<cluster>}
```

A network is in when listed or when hash(network_id) mod 100 < `percent`, hash(network_id) being the first 8 bytes of SHA-256 over the id's 16 bytes, big-endian, in one function every gate shares. No key enforces §7.4's stage 1 or D-TEAM-14, which refuse in code from M1 whatever the file holds, so it carries no `p0_enforce` (owner decision 510). A disabled service stays ready and answers 503 with Retry-After; `writes: false` is the incident switch. Services reread the file every 60 s; sidecars learn their set from §6's `core` topic. A process whose first read fails, the file there but unreadable or unparsable with no earlier read to keep, marks that read until its first good one: taskworker's idle marking holds off (§13.6; owner decision 622), api's removal owes the `rev/` object of each removed client on an edge device, found by its device spec (§9.8; owner decision 641), and a connect resident settles an edge end's contract by the ordinary rules, an accepted gap (§6.10.1).

**Classes (D-OPS-11).** Staged with `--only-older` (build/all/deploy-rollout.zsh:33): evs, gkm, sockets, dns (on Q-OPS-5's conditions), tlsedge, mxedge, mxedge-platform; single pass (:24): smtpedge, and the `dnssigner` class's services one host at a time (owner decision 809), first the edges that hold no NS, which serve no resolver, then each NS edge once Q-OPS-5's stop rule holds (the canary signature clean, the NS serials equal), the deploy reading the `dnssigner-<host>` names from the vault's services.yml and the NS hosts from `DNS_NS_SIGNERS` (owner decision 902): server/cli/dnssigner builds one image, which build/all/run.sh imports under each host's name, as it imports manager's image as app (run.sh:3914), and warp's core does not change. `dnsedge` ships in connect's image and rides connect's staged rollout, and a release that changes it holds every step on that stop rule too, a panic in it ending its query alone and its self-check keeping the previous build (owner decisions 808, 810): while an env rolls it out, `DNSEDGE_ROLLOUT=1`, every connect wave holds on the rule, and the dnsedge image and its build and rollout classes are gone (owner decision 902). Classes land at once, and each service joins `staged_services` only in the milestone its block lands, since `warpctl deploy` panics on a service with no blocks; the staged list (:87) becomes `mmm lb taskworker api connect web app mcp dns gkm evs sockets tlsedge mxedge mxedge-platform`.

**Cloud images and the template (owner decision 817; D-OPS-25).** From M8 each release of `ur` (§4.10) publishes what the apps' cloud wizard boots and links, so nothing unreleased is ever public. A person makes them public once a release stands on GitHub, with build's `all/ur-cloud-publish.zsh`: it checks the release's two signatures with `ur` (owner decision 1149), then every image and the template in both clouds, and only then publishes them. The script has not run yet (2026-12-24). build's image pipeline makes each image reproducibly from the release's commit, two builders producing the same bytes: DESIGN-COMPUTE.md §11.5's `ur-enclave`, mkosi from pinned snapshots, and an indexer image from the same pipeline that boots `ur daemon`.

- **GCP:** public images in URnetwork's publishing project, an indexer family and an enclave family, each image named for its release and shared by granting `roles/compute.imageUser` to `allAuthenticatedUsers`, the widest grant an image takes. A shared image appears in no one's image list, so the wizard names each by the exact name its release's sums give (https://docs.cloud.google.com/compute/docs/images/managing-access-custom-images). The enclave image carries the guest OS features confidential VMs require: `SEV_SNP_CAPABLE`, `TDX_CAPABLE`, `UEFI_COMPATIBLE`, `GVNIC` and `VIRTIO_SCSI_MULTIQUEUE` (https://docs.cloud.google.com/confidential-computing/confidential-vm/docs/create-custom-confidential-vm-images).
- **AWS:** public AMIs, `launchPermission` group `all`, copied into each region the wizard offers, since an AMI is regional. Block public access for AMIs stays off in those regions, and the snapshots are unencrypted, as a public AMI's must be (https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/sharingamis-intro.html). The indexer AMI goes wherever the wizard offers indexers; the enclave AMI, booting in `uefi` mode, goes where shared-tenancy SEV-SNP runs, US East (Ohio) and Europe (Ireland) on m6a, c6a and r6a (https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/sev-snp.html). AWS deprecates a public AMI two years after its creation, past any release the apps still offer.
- **Measurements:** every image's digest and cloud id (its GCP name, its AWS id in each region) and the enclave image's expected measurements, for each cloud's firmware and each offered shape as DESIGN-COMPUTE.md §11 computes them, go in the release's signed `SHA256SUMS` (§4.10), the release log owner decision 817 names. The measurements also enter the signed policy devices check evidence against (DESIGN-COMPUTE.md §5.4), so a device admits a cloud enclave only on a measurement both hold (§7.9).
- **Template:** the CloudFormation template a quick-create link names lives in a public S3 bucket URnetwork owns, since a link's `templateURL` must be an Amazon S3 URL (https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cfn-console-create-stacks-quick-create-links.html). It is one object per release, never overwritten, with its SHA-256 in the same sums. The app fills its `param_` values as DESIGN-COMPUTE.md §11.7's step 3 sets them: B, the nonce, the invite and the device's CA certificate, which §11.3's credential mechanism needs, and the person approves the stack, its IAM role included, in their own console.
- **Google's verification:** the apps' OAuth client for the `cloud-platform` scope passes Google's sensitive-scope verification before the wizard's GCP path reaches the public. It needs the apps' domain verified in Search Console, a privacy policy on that domain saying how the apps use Google data, a demo video and the scope's justification; Google says it can take up to 10 days (https://developers.google.com/identity/protocols/oauth2/production-readiness/sensitive-scope-verification). Until then the client signs in only the test users it lists, which M8's smoke tests use, so only the GCP path's public release waits on it (§23.7).
- The owner creates the publishing project, the AWS account with its bucket, and the OAuth client, as for `urnetwork/minio` (owner decision 195). No customer's cloud credential reaches any of it (§2.6).

**Order** (§23 sets milestones; groups merge per 19.7):
1. M0: MG0 (D-PHASE-3's early merge), with D-OPS-18's daily dump and the main dump's exclude list from its Gn-out, restore-drilled before M3's pilot; W5, on warp's `sidecar` branch (owner decision 196), built but unused (owner decision 494); W6's recipe; the hardware order (19.6; owner decisions 116, 136-139); HE's port-25 and reverse-delegation request (§14).
2. M1-M4: MG1-MG4; chrony on the evs, gkm, taskworker, Redis and storage hosts before evs serves (19.6); evs and gkm dark at M2 on a staging cluster on the production hosts, so they and their PM9A3 set arrive before M2's exit (D-TEST-11), rebuilt empty and SMART-rechecked before M3 under D-PHASE-7's data rule; the grace pass at M2, with §11.12's migrations, in observe (19.4; owner decision 816); then production (M3) with the write budget, the protection states and the pager (owner decision 143); W2, W8, publishers; W10 at RS1.
3. M5: `dnsedge` in connect-alt, TCP 53 (W9) and the signers (W12), signed from the first deploy (owner decision 109), then the ur.network move (owner decision 13), the registrar taking two edge addresses as glue; sockets, which takes service tokens and so waits on no owner step: the revocation record's switch stays vault's, for api's own paths, and no JWKS export is run (owner decision 588); certs and tlsedge with W1, W7 and the LE override; the platform listener with W11; the pager's notice class (19.8).
4. M7: mxedge's router (W4); M8: the push sender, and the cloud images and template with each promoted release from M8's (above; owner decision 817); M9: smtpedge, once its PTR and HELO names resolve (W11).
5. M10: format 2 from the first write, purge and drop on (owner decisions 1583, 1585). Before the first person's storage `filecluster-suite` and the capacity run are recorded for each cluster, and `sidecarctl evs delete-status <env>` says that each may delete. Our own test networks delete for real first. **The way back** is the live switch `format2.deletes` (`warpctl switches close <env> format2.deletes --why=<why>`): purge, sweep and drops observe on every host within a minute, in the middle of a list too, with no release and no restart (owner decision 1586); what is deleted stays gone. After opening it, `sidecarctl evs purge-turn-on <env>` deletes what was kept meanwhile, and `sidecarctl evs observe-report <env>` prints what observe recorded, only reading (owner decision 513). D-TEST-13's production confirmation is a measurement of the first days. §22.8's M10 `hdd` run uses a bucket of its own on the production segment cluster in a low-load window, under 19.6's 50% drive-operation pause, its bucket emptied after.

**What starts on (owner decision 1593).** A finished thing starts turned on, for everybody. What is off has one of four ends: a choice of the person, a rule of a store, a thing a host sets for itself, or it waits for somebody outside, named. Two Go tests hold the list and fail on a setting that is off with no reason, and on a reason whose setting is on: `sidecartest/switches/switches_test.go` (core) and `server/releasegates/closed_switches_test.go`. `sidecarctl release gates` reads a host's files and says which gates are not as the release wants them.

**Live switches** reach every host in about 35 s, without a new release. Those of deletion and the legal parts say who pulled them and why.

**The downgrade's wait.** A settings file without `downgrade_grace` mails and deletes nothing; the release's config turns it on.

### 19.12 Alternatives considered

| Option | Pros | Cons | Verdict |
|---|---|---|---|
| MinIO pools for metadata growth | one endpoint; rebalance | a PUT checks its precondition only in the pool it picks (§11.3) | rejected (owner decision 145) |
| Redis as the metadata store of record | no NVMe wear | a failover loses acknowledged commits; no replicas | rejected (owner decision 136) |
| Every drive acknowledges each write | no degraded objects | one host's outage stops writes; MinIO has no such setting | rejected for 19.6's states |
| MinIO's warm tier for history past 24 h | no evacuation | a tiny HDD object per batch or log page | rejected for §11.13's packs |

### 19.13 Decisions proposed

**D-OPS-1 (proposed).** Host the engines and jobs per 19.4, the push sender in taskworker; only api's oauth issuer mounts signing keys. *Why:* hostile-facing processes hold only their own secrets.

**D-OPS-2 (proposed).** gkm is its own service, `server/cli/gkm`, from v0; its reconciler runs in taskworker. *Why:* api's daily deploys cannot stall key rotations.

**D-OPS-3 (proposed).** Build W1, W2 and W4-W11; keep the 16 MiB limit. *Why:* 19.5's consumers need them.

**D-OPS-4 (proposed).** The file clusters are LAN-only, unshared and without presigned URLs. *Why:* conditional writes order evs and gkm; direct access exposes client IPs.

**D-OPS-5 (withdrawn).** Superseded by owner decision 94: no off-site copy of the file clusters; D-OPS-18 covers Postgres-held sidecar rows.

**D-OPS-6 (proposed).** Migrations follow 19.7: a group is pending under `sidecar_pending` until its own Gn-out registers it. *Why:* the catalog refuses renumbered identities, and two tracks share one `sidecar` branch.

**D-OPS-7 (proposed).** Redis holds only rebuildable state (19.7); switches go to Postgres first. *Why:* masters have no replicas, and the clusters stay the only commit point (owner decision 136).

**D-OPS-8 (proposed).** Metrics and logs carry no identifying labels, names or query strings (19.8). Use only the tunnel labels in §19.8. *Why:* I-13, QD-1686.

**D-OPS-9 (proposed).** Adopt 19.8's SLOs and page classes, which page out of hours from M3 (owner decision 143) through a commercial pager service (owner decision 498); budget burn stops rollout steps, as does a burn state monitor cannot read, an operator overriding a stop by name. *Why:* each percent step needs a stop rule, and owner decisions 89 and 116's 4 h RTO a responder at any hour.

**D-OPS-10 (proposed).** Gates, the placement target, the restore hold and the owner's switches live in `config/<env>/sidecar.yml`. *Why:* §4.8 merges code dark, and a new cluster takes repos without a deploy.

**D-OPS-11 (proposed).** Classify and order releases per 19.11. *Why:* an unclassified service exits 64.

**D-OPS-12 (proposed).** A builder job renews platform certificates at two thirds of their lifetime, by ARI, with goacme/lego v4.35.2, the release `warpctl certs issue` runs, both commands moving together to lego v5, the target, with RFC 9773's `replaces`, once someone allowed to fetch it has read its CLI (owner decision 502); the daily lb deploy brings them, W5's swap built but unused (owner decision 494). *Why:* manual renewal (xops/certs/renew.md:3-20) fails at 45-day lifetimes, due 2028-02-16 (https://letsencrypt.org/2025/12/02/from-90-to-45/).

**D-OPS-13 (withdrawn).** Superseded by owner decision 34: no dedicated mail or tlsedge addresses.

**D-OPS-14 (proposed).** Durability is 19.6's, judged per object by the shards it holds: quorum writes, the protection states, which the in-house build's partial-write queue export lets leave `degraded` (owner decision 496), the cold spare and D-OPS-18's daily sidecar dump off site. Postgres and site loss take 19.10's restore. *Why:* owner decisions 89, 90 and 94 leave devices and dumps as the only copies, and 116 adds the spare.

**D-OPS-15 (proposed).** Addresses, `dnsedge` in connect-alt on every edge and two edge addresses as its NS follow 19.4 and 19.5. *Why:* owner decisions 34, 69, 71, 123, 124 and 808; RRL needs resolver addresses.

**D-OPS-16 (proposed).** The Redis bundles leave out 19.7's sidecar families: bringyour-backup.sh filters them from each node's rdb before sealing (xops/main/ansible/host_files/by-us-fmt-5-edge-6/backup/bringyour-backup.sh:8-13), loading each dump into a scratch redis-server of the pinned version, deleting the families, saving, then compressing, one node at a time and publishing nothing on any failure; its prefixes follow 19.7's tags, `{sso_}`, `{oauthdev_}` and `{oauthuser_}` among them (owner decision 508). *Why:* they rebuild or expire within 48 h; no backup may outlive a published ttl (D-TRUST-7).

**D-OPS-17 (proposed).** Size the metadata tier by drive writes, objects and bytes, which §22.8's runs measure per push, per object and in records per batch per cluster; owner decision 136's triggers (50% raw, 40% inodes, 0.5 DWPD), or monitor's projection of one within the lead time, order the next metadata cluster (owner decision 145), on new hosts after the second (19.9); each cluster that no longer takes repos is planned by its own cohort's projection (19.9's cohorts row), which dates the move tool. HDD sets join only through a segment placement that keeps §11.13's receipt check and moves upload load, never as a pool, ordered by 19.9's hdd trigger, monitor's trends of `hdd_ops` and `hdd_puts`, ahead of year two's HDD load, whose PUTs alone fill the 50% admission line by 19.6's model. *Why:* every drive takes every write, endurance binds before IOPS (owner decision 140), a pool checks preconditions only inside itself (19.9), and placed repos never move without the tool (owner decision 145), so free space elsewhere relieves no cohort; refused uploads are not throughput.

**D-OPS-18 (proposed).** The tables 19.7's groups create, with the network, user and client rows they name, have a daily, off-site dump from MG0's Gn-out, and the main dumps exclude those tables (19.6); the primary's physical working copies, edge-6's `pg-base` and edge-5's `main-pgbase-<date>`, are each refreshed or destroyed within 7 d, and the 24 h edge records' partitions are UNLOGGED (owner decision 210). *Why:* owner decisions 2 and 18 moved storage, not identity, naming, mail routing, abuse or billing, out of Postgres; owner decision 94 bars an off-site copy of the file clusters, not of these rows; and the named rows keep a network newer than the twice-weekly main dump attached to its rows, log and repos.

**D-OPS-19 (proposed).** The metadata set runs 19.6's XFS and MinIO settings, and each storage host exports its metadata drives' write counters and SMART wear, and its HDDs' operation counters, to monitor, §11.13's write budget and its HDD share (19.6). *Why:* the drives' endurance is the binding budget, and only drive counters measure it (owner decision 140); the HDD sets' operations bind before their space (Q-OPS-2).

**D-OPS-20 (proposed).** Both clusters run an in-house MinIO build, from the `urnetwork/minio` fork's `sidecar` branch (owner decision 195), with 19.6's deadline and settle rules: every request but a streamed segment or pack PUT carries its deadline, which the build checks where it takes the key's lock and at each drive commit; each drive commit applies only while no commit was applied to its key on its drive since the coordinator read it under the lock; a PUT releases its key only once it holds a write quorum or can never reach a read quorum, and a DELETE only once it holds a write quorum or no drive holds anything of it, each reverting every drive that took it, another host settling a dead coordinator's write; a DELETE may name the LastModified of the object it means, as GC's and a drop job's do (owner decisions 203, 225); a DELETE's stash stays in `.minio.sys/settle`, which nothing wipes, until its key is released; a LIST is answered only when it is whole (owner decision 226), and a read answers 404 only on a read quorum's absence, else 503 (owner decision 511); it exports each set's partial-write queue (owner decision 496); and it refuses to start a one-process cluster in settle mode (owner decision 504). The fork keeps its own modules past the advisories its shipped build reaches, the build `buildscripts/sidecar-release.sh` makes (the root package, `CGO_ENABLED=0 GOOS=linux`, `-tags kqueue`, amd64 and arm64), on go 1.27.5, a govulncheck rule over that leg accepting no advisory as check/'s does for sidecar's legs, and the grid masks each frame it writes as a client with a key from crypto/rand (owner decision 727). *Why:* in the deployed build a cancel reaches no drive on another host and the lock is released first, and even a lock held to the 30 s drive timeout releases a commit that stalled after its last check, so a cancelled or timed-out write can land after a later request on its key read it or passed its precondition, breaking §11.7's marker collection, v1's versionless purge and drop jobs (§11.13) and every conditional write's atomicity; absence is not a version, so a drive's contents alone cannot tell a commit from before a DELETE from one after it, nor one failed DELETE's leavings from another's; holding a key while such a write settles is the cost, paid only when a host fails during a write that has not reached its write quorum, and for a DELETE stalled on a frozen host until that host answers or its drives are replaced, which only background jobs' unconditional DELETEs pay (owner decision 501); a fork, not a patch series in warp, keeps MinIO's AGPL source in one public place.

**D-OPS-21 (proposed).** Drop jobs are P2 taskworker work, one per segment cluster at a time, each reading at most 32 MB/s and deleting at most 10 objects a second, paused while HDD drive operations exceed 50% of measured capacity (19.6). *Why:* owner decision 173's scan of every ref must not starve customers' reads or the HDD sets' heal and evacuation.

**D-OPS-22 (proposed).** Until the move tool exists, a metadata cluster at 80% raw or 70% inodes takes only what §20.7's storage limit accepts, refusing the rest 507 CLUSTER_FULL (19.9's cohorts row), and monitor projects each cluster's exhaustion from its own cohort's slopes, the first cluster's control plane apart, dating the move tool by the earliest. *Why:* a full cluster would refuse deletions and erasures too, and the estate's free space cannot take a placed cohort (owner decision 145).

**D-OPS-23 (proposed; its site-loss re-seed decided by owner decision 816, answer 21).** Taskworker's hourly `DowngradeGracePass` rechecks the hosted log, tier and funding in Postgres. For uncharged copies only, use §19.4's market fall or first Pro plan-change pass as the start (§20.7, QD-1549, QD-1680, QD-1933). Keep that start and the warnings through a site loss. Re-seed the copies and log from the person's devices through api's tip (19.10). Preserve each warning's lead before shredding, one network at a time in each metadata cluster. The `downgrade_grace` switch governs these two cases alone. Storage on credits follows the independent suspension path, which preserves the hosted log and config (QD-1898). *Why:* owner decision 816 deletes the hosted copies "with warnings ahead of it", so a misread tier or an unsent warning must never delete, and a month's lapses must not reach the drives as one burst of P0 work; the site-loss rule is the owner's answer 21, "Keep the grace, re-seed": the hosted copies come back from the person's devices "as for any network after a site loss, so paying or moving still restores everything", honoring answers 13 and 14.

**D-OPS-24 (proposed).** The clusters, their sizing, durability targets, SLOs, pages and recoveries cover hosted storage, including retained copies. Local storage remains with the holder, outside those commitments (19.1, 19.6, 19.8, 19.10). 19.6's year-one and year-two estimate, made with Community hosted, stays as made, an upper bound on the hosted load, its quota bound restated as Pro's and Team's 60 and 400 TB, which is no bound any more: since CO-125 Pro is local, and a compute plan or a Team has no storage quota but its credits (DESIGN-COMPUTE.md 48.11). *Why:* owner decision 816 moves Community's stores to its devices; the estimate never split its load by tier, so keeping its figures errs toward capacity, and §22.8's runs and monitor's trends, not the estimate, order each cluster (D-OPS-17).

**D-OPS-25 (proposed).** From M8 each promoted release, and only a promoted one, publishes the indexer and enclave images, built reproducibly, as GCP public images in URnetwork's publishing project and AWS public AMIs in each offered region, the enclave AMI where shared-tenancy SEV-SNP runs, and the CloudFormation template as a never-overwritten S3 object (19.11). Each image's digest, cloud ids and the enclave's measurements go in the release's signed `SHA256SUMS`, the measurements also in the signed policy. Google's sensitive-scope verification of the apps' OAuth client gates only the GCP path's public release, its test users serving M8's smoke tests meanwhile. *Why:* owner decision 817; a public image runs in customers' clouds with their data, so only a promoted, reproducible build with a signed digest may be one; a shared GCP image is found only by its exact name, and a quick-create link takes only an S3 template URL.

### 19.14 Open questions

**Q-OPS-1.** [X13] What is the "new file cluster" (PLAN.md:61), and where does ordering live? **Decided by owner 2026-11-03 (owner decisions 18, 20, 21, 94):** (a), 19.6's MinIO clusters at one site, ordered by the store (owner decision 2). **Decided by owner 2026-11-04 (owner decisions 116, 136-140, 145):** 19.6's parity, cold spare, drives, write budget and Redis soft state, and growth by whole clusters; the load inputs stay an engineering estimate. *Residual:* none.

**Q-OPS-2.** Cross-cutting (§10.6, §11.13). Should small objects pack? Y2's HDD mix needs ~32,000 drive operations a second against ~8,000-12,800 (19.6). **Closed by peer review 2026-11-04:** (b) in v0, with (a) a switch: format 1 freezes content-id segment ids, the reserved `spidx/` family and lookup order, and reserved locator kinds 3 and 4, never a physical address; after §22.8's `hdd` row (M3), (a) turns on for segments under 1 MiB and older than 7 days, never kind-5 segments, which stay deletable one by one, once HDD drive operations pass 50% of measured capacity; ~25,600 of Y2's ~32,000 drive operations a second are GETs, which packing does not reduce, so the page cache serves most and (c) HDD sets per D-OPS-17 the rest, which must land before year two's load, since its PUTs alone (~6,400) fill the 50% admission line (19.6, 19.9's hdd trigger); history leaves the batches hourly, so each day everything older than 24 h leaves them (owner decision 136), and a small repo's parcels within 7 d; gkm's `gen/` takes §10.16's gen packs, which keep every generation for the repo's life (D-KEYS-20), count as gen/ for shreds, their 10-minute repeat and re-seeds, and hold no slot, so erasure is unchanged; they start on a cluster at 19.9's gen trigger, projected from §22.8's M2 count. *Residual:* 19.9's hdd trigger, from §22.8's admitted hdd run, and the segment placement, whose design Q-OPS-11 leaves to engineering (owner decision 550).

**Q-OPS-3.** Where does Postgres-held sidecar metadata live without a replica? **Decided by owner 2026-11-03 (implied by owner decisions 2, 18):** moot for storage, which left Postgres. **Closed by peer review 2026-11-04:** D-OPS-18 and 19.10's reconcile: the sidecar rows, which are not storage, and the network, user and client rows they name take a daily off-site dump, so the dumped sidecar rows (a table whose ttl is at most 7 d is in no dump) come back to ≤ 24 h plus the run (≤ 20 min) at a primary's loss and ≤ 26 h at the site's while each nightly run completes, a day more per skipped or aborted run, whatever the main dump's age; the platform's other rows come back to the main dump's (19.3). *Residual:* none.

**Q-OPS-4.** Where are edges and mail tested? **Decided by owner 2026-11-03 (owner decision 91):** (b), dark in main for internal networks and design partners, no canary stage. *Residual:* none.

**Q-OPS-5.** Should `dns` deploy staged (`--only-older`, stopping at 25%) or in one pass like `dnsedge`? **Closed by peer review 2026-11-04:** (a), staged: N and N+1 read each other's journal rows and snapshots, N+1's unreadable writes gated until 100%; `dnsedge`, in connect-alt from owner decision 808, staged with connect under this stop rule at every step (owner decision 810) and serving only self-checked snapshots; rollout stops on a canary-signature failure or an NS serial divergence; FS-52 rolls N+1 back to N in T3. *Residual:* none.

**Q-OPS-6.** Must backups delay erasure? **Decided by owner 2026-11-03 (owner decision 90):** (c), no backups of key metadata (19.6). *Residual:* none.

**Q-OPS-7.** What RPO and RTO apply, at how many sites? **Decided by owner 2026-11-03 (owner decisions 89, 94):** (a), one site; the targets cover drive and host failures (19.6), and site loss recovers from devices (19.10). *Residual:* none.

**Q-OPS-8.** Cross-cutting (§4.8, §23.9). How do migration groups reach server's `main` when M3 pilots on production? **Decided by owner 2026-11-04 (owner decision 118):** each group's SQL merges to `main` with its milestone's code at Gn-out (19.7), so M3 pilots on production. *Residual:* none.

**Q-OPS-9.** Cross-cutting (§12.6, §21.8). Do page-class infrastructure alerts page out of hours from M3, so owner decisions 89 and 116's 4 h RTO and 19.8's SLOs hold at all hours? **Decided by owner 2026-11-04 (owner decision 143):** (a), a two-person rota on one pager service from M3, with 30-minute acknowledgment and escalation, for 19.8's page classes only; owner decision 134's notices join the same pager at M5. The RTO and the SLOs hold at all hours, as §22.8's host drill (FS-50) measures. *Residual:* none.

**Q-OPS-10.** Cross-cutting (§10.6, §11.8). How does the metadata tier grow past one set, when a multi-pool PUT checks If-Match and If-None-Match only in the pool it picks by free space (§11.3)? **Decided by owner 2026-11-04 (owner decision 145):** (b), only by adding metadata clusters, never pools: each new repo and its gkm group are placed at creation by a create-only `place/<repo_id>` on the first cluster, whose If-None-Match decides a race (§11.8), and all their objects stay there. The triggers stay (19.9). Year two needs five to six clusters: batches are per evs process and cluster (§11.8), so at ~8 processes a set near capacity holds ~1-1.6 records a batch and sustains ~400-450 pushes/s (~530-600 on 1 KiB blocks) at ~27-43 KiB of drive writes a push (Q-EVS-9); owner decision 145's record first carried ~490-650 a set and four to five sets, which assumed batches shared across the whole load; per-cluster placement rules that out (19.9), and the record was corrected on 2026-11-05 to this sizing. *Residual:* none; a move tool is later (19.18).

**Q-OPS-11.** Cross-cutting (§11.22, §23.7). When does the segment placement, which §19.9's hdd row needs before year two's HDD load, get a design and a home, and what is its lead time? **Decided by owner 2026-11-06 (owner decision 550):** (a), a tracked item now, as the next metadata cluster has: §23.7 gives it (due before the crossing 19.9's hdd trigger projects; start at M3's exit, when the hdd run first gives an admitted throughput) and a lead time of 26 weeks, monitor's `hdd_trigger_lead_days` = 182, §23.4's Later list and 19.18 name it, and the rota owns the page. Deciding at M3's exit on the measured rate, (b), and operators' judgment, (c), were not taken. *Residual:* the placement's design, which engineering writes within 8 weeks of M3's exit, keeping §11.13's receipt check and moving upload load (19.9).

### 19.15 Departures from PLAN.md

None: owner decisions 18, 94 and 145 keep MinIO, in new clusters (PLAN.md:61). PLAN.md:355's Community storage lives on its own devices, off the clusters, which §20.13 records (owner decision 816).

### 19.16 Interfaces

- **Provides:** 19.4-19.11's blocks, push sender, W items, addresses, clusters and their growth, the store request deadline, settle rule and read rule, host clocks and each process's offset, protection states, drive counters and SMART wear, the `{nvb_<set>}` allowances, accounts and wallet, the class liabilities, each cluster's cohort projection and limit, and each segment cluster's drive operations and capacity, the sidecar dump, recovery, gates (`format2`'s purge and drop modes and `downgrade_grace` included), pager, SLOs, runbooks; the downgrade grace pass (owner decision 816); the published cloud images, their measurements in the signed sums, the CloudFormation template and Google's verification of the apps' OAuth client (owner decision 817).
- **Consumes:** engines (§4, §9-§15); §7.8's `rev/` and re-seed mode; §7.9's log, verified cache and site-loss resumption; §8.9; §10.6, §10.8, §10.16's gen packs; §11.8's placement and clock rule, §11.13's mix, write budget, HDD share, v1's purge, sweep and drop jobs and the search index's costs; §11.14's search index; §16.11's directory; §12.6's restore step and `/dns/internal/reload-diff`; §13.4; §14.6; §15.4; §18.7; §20's jobs and draw order, and §20.7's tier changes and grace; §11.13.1's local stores and §11.12's migrations and shreds (owner decision 816); §21's tables, `hold/`, intake and abuse mailbox (§21.10); §22's tests; X15 (§23).
- **Subprotocol messages:** none. **API routes:** none new but §8.9's internal `/internal/gate/` routes and §20.14's quota routes on them, which take a caller class's bearer and no client token. **Tables:** none owned; 19.7 summarizes; the push sender reads `{scp_<C>}tok`, `{scp_<C>}tokrev`, `{scp_<C>}ack` and `{wakeq_<shard>}`, and taskworker reconciles tokens per hash slot by `{tokgen_<n>}` and re-applies changed rows each pass (19.4; §18.7's steps 5 and 6).
- **Services and config:** services.yml blocks, `dnsedge` in connect-alt with TCP 53 (W9) and each edge host's signer (W12; owner decision 809); `sidecar.yml` (gates, evs's `blocks`, `place_new`, `drained`, `preview_networks`, `sockets_control_qps`, `urnetwork_edge`, `restore_hold`, `file_clusters`, `downgrade_grace`); URnetwork's GCP publishing project and public images, its AWS account with public AMIs per offered region and the template's S3 bucket, and the apps' OAuth client (owner decision 817); `db.yml` and `redis.yml` caps; vault JWKS, ZSK, APNs, FCM and feed credentials, the gate caller classes' bearers and the sockets ticket key file, which `sidecarctl sockets ticket-keygen` writes once a year (§9.8; owner decision 590); receipt keys in evs's secret files; D-OPS-20's MinIO build from `urnetwork/minio`; xops's `file-clusters` with 19.6's XFS and MinIO settings, the storage hosts' Fluent Bit and their 5 s counter process, chrony on the evs, gkm, taskworker, Redis and storage hosts with the Redis hosts' offset exporter, the daily sidecar dump, the main dump's exclude list and planetoid's pg-sidecar stream (D-OPS-18), the bundle filter (D-OPS-16); the pager service and `pager.Sink`; each block's own credential files (`file-clusters-<service>.yml`, `grafana-push-<service>.yml`, `pg-<service>.yml`) and its fragment in `warp/services/sidecar-blocks/`.
- **Assumptions about other sections:** §7.8's re-seed mode mints only `repo:<id>:admin` for evs's `/reseed` and gkm's GroupForm, which §11.12 also admits for a repo re-seeded as deleted; §7.9 resumes the log from member devices' verbatim entries, each adopted once two members' devices hold it, FS-41 checks that readers see no FORK, that one member's forged TICK takes no position and that a Team whose other members hold only read_only devices resumes, and FS-42 restores both dumps in each order of their snapshot times, keeping the newer one's rows, and checks that revocations between or after the dumps hold once api's replay ends, their TLSA (M7) and DKIM selectors (M9) gone, that a network newer than both takes the deleted-network path, that actions and lifts mailed after the dump hold (§21.10), and that a dns write, an ACME challenge, an NS that missed the SOA read and a custom host after the restore behave as 19.10's dns step says, which runs §12.6's restore step; §10.6, §11.7, §11.8 and v1's purge and drop jobs (§11.13) rely on 19.6's request deadline, which the Blobs client sends as x-ur-deadline-ms, and its settle rule, which §22's suite checks (FS-114); §11.13's HDD admission and drop jobs read 19.6's published HDD drive operations and capacity, and the versionless sweep HEADs each candidate before its DELETE (19.8); while 19.6's clock offset is unknown or over 50 ms, §11.8's evs answers pushes 503, and taskworker raises no evacuation fence and GC deletes nothing; §11.10's restarted push sequence relies on 19.6's chrony on the Redis hosts; §20.9's draw sites read `escrow_draw_order`; §11.8 places new repos on `place_new`, and §11.22 lists a segment placement that keeps the receipt check before any added HDD set (19.9); §11.13's accounts debit P1 admissions from A1 at full price, moving their deferred P2 work into the wallet W, funded P2 spending only W and P1 and unfunded P2 only T, while P0 issues at once, its measured bytes draining the bucket down to its floor at zero, past which they are its forgiven excess (owner decision 190), and no other class issues while the bucket is empty; §11.10's leases and push sequence live in Redis; §18.7's trigger feeds `{wakeq_<shard>}`, and its sentinel pass re-projects the slots of a master lost or restarted; §21.8 feeds 19.8's pager; §22.8 measures §11.13's mix, §10.6's sizes, bytes per object and push, records per batch per cluster, and rotations and path-epoch copies, expiry-driven ones included, and its `hdd` row the segment cluster's capacity by 19.6's HDD counters; HE allows port 25. For owner decision 816: §7.9 keeps a network's `network_acl_head` row, log and projection while api holds its hosted log, none for a Community network outside a grace, and api admits a Community daemon's re-registration with no projection; §9.6's listeners list answers from live registrations alone, so after a sockets or Redis loss a Community network's devices find its store's holder and its mail receiver again once one interval of pages has rebuilt the set, api keeping no row of either (answer 23); §7.8's account message outbox sends §20.7's warnings; §11.12 shreds a grace's repos as any, a hold stopping them at phase 4, and after a site loss 19.10 re-seeds a grace's hosted copies as any network's, the grace keeping its kind and end; §22 tests the pass in observe, warn and on, each kind's warnings once, no deletion before them, paying or upgrading inside either grace, a hold, a tier cache that misreads, a market that gives no reason, and one network at a time on a cluster. For owner decision 817: §4.10's signed sums list each cloud image's digest and cloud ids and the enclave's measurements, which DESIGN-COMPUTE.md §11 computes and its §5.4 policy pins; §18's wizard names images and the template exactly as its release's sums give them; §22.8's M8 smoke tests run in URnetwork's own test project and account on each cloud, signing in to GCP as the OAuth client's test users.

### 19.17 Risks

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| The MinIO source stalls with an open CVE | Medium | Medium | LAN only, pinned source, conformance suite |
| Drive writes, objects or inodes outrun the metadata cluster before the next one lands, at about 1.25× year one (1.2× with v1's search index on 4 KiB blocks), or `gen/` objects, kept for their repo's life, grow near their bound (19.9) | Medium | High | §11.13's write budget sheds the heaviest network; 19.9's projected triggers, with §22.8's M2 count of rotations and path-epoch copies, expiry-driven ones included; §10.16's gen packs at 19.9's gen trigger; D-OPS-17; Q-OPS-2 |
| A P0 storm, legal safety work past the refill, runs at once (owner decision 186), with the wear, shed pushes and waiting evacuation §11.21's P0 row states | Low | High | §11.21's P0 row, each storm's forgiven excess counted against the rating (owner decision 190); 19.8's P0 page within an hour and 19.10's runbook: capacity, place_new, the networks driving it; FS-117 |
| Measured costs hold a set below ~400 pushes/s (~530 on 1 KiB blocks) at the ~1-1.6 records a batch of a set near capacity, so year two needs more than six clusters (19.9) | Medium | High | §22.8's records per batch per cluster order them within the lead time; 1 KiB blocks; §11's later per-cluster batcher |
| v1's search index adds to each push what §11.21's index row states, cutting a set near capacity to 19.9's indexed pushes | Medium | Medium | §11.21's index row |
| The first metadata cluster fails: writes stop on every cluster, since each checks `rev/` there, as do new repos, log appends and deliveries (19.10) | Low | High | EC:4 with the cold spare; it pages as a cluster refusing writes; processes keep reading repos they hold placement and state for |
| Placement moves only new repos, so a cluster's repos (its cohort), or the first cluster's control plane, can outgrow it before a move tool exists while new clusters stand mostly empty (owner decision 145) | Medium | High | triggers stop new repos with over a third of the budget and half the space left; shedding; 19.9's cohorts row projects each cluster's own exhaustion and builds the move tool before the earliest, and until then holds a cluster at 80% raw or 70% inodes to maintenance (507 CLUSTER_FULL); FS-119 drills it |
| A pool on a metadata cluster breaks conditional writes (§11.3) | Low | Critical | no pools (owner decision 145); §22's suite refuses one (FS-63); monitor warns |
| A cancelled or timed-out write lands after a later request on its key read it or passed its precondition, as the deployed MinIO allows (19.6's settle row), so a CAS loses its atomicity, or §11.7's collection or v1's purge (§11.13) deletes a live object | Low | Critical | D-OPS-20's build: deadlines checked where a request takes its key and at each drive commit, each commit applied only if no commit reached its key on that drive since its coordinator read it, and a key released only at a write quorum or once the write can never be read, a DELETE's once no drive holds it, a dead coordinator's write settled from another host; §22.9's suite and FS-114 per build, upgrade and new cluster, with commits held past 30 s and the coordinator killed; StoreSettle.tla; collection, purge and drops wait on a build that has not passed |
| A write that cannot settle holds its key: a PUT lacking a write quorum that could still reach a read quorum, or a DELETE lacking one with a commit unanswered (owner decision 501), with a host among its drives unreachable, keeps requests on the key waiting, then failing 503 (evs answers unknown), until the host answers or its drives are replaced (19.6's settle row) | Low | Medium | it needs a write mid-commit as a host fails after committing; reverts reach every reachable drive at once; ordinary drive and host failures hold no key; paged past 1 min (19.8); 19.10's held-key row |
| A second failure lands while a set is degraded, before its heal ends | Medium | High | `at_risk` pages; full heal on every return; M3's drill measures heal time |
| Y2's HDD load passes the 50% admission line: by 19.6's model its PUTs alone (~6,400 drive operations a second) fill it before any GET, and HDD sets cannot be pools (19.9) | High by the model | High | §22.8's hdd row runs the mix with admission on, reporting admitted throughput and refusals (M3); 19.9's hdd trigger lands the segment placement and the added capacity before that load; §11.13's HDD share past 50% of 19.6's published capacity; Q-OPS-2 (a) |
| Site loss destroys data no device holds | Low | Critical | mirrors (D-EVS-17; none is kept yet, 2026-12-23, §11.13), spools, D-OPS-18's dump, §22.8's drill |
| A published cloud image or template is altered, or a stale one booted (owner decision 817) | Low | Critical | only promoted, reproducible builds publish; the wizard names the exact image and template its release's signed sums give, never a family's newest or a list; devices admit a cloud enclave only on a measurement the signed policy pins (§7.9); a template object is never overwritten |
| Google withholds or delays the verification of the apps' OAuth client for the `cloud-platform` scope | Medium | Medium | only the GCP path's public release waits; M8's smoke tests sign in as test users; the AWS path does not depend on it (§23.7) |
| The grace pass deletes hosted copies after misreading tier or funding, or before all warnings went (owner decision 816) | Low | Critical | recheck tier and funding in Postgres before each step. Require every warning at its spacing, moving the end for a late first warning. `downgrade_grace` observe, then warn, then on (19.11); 19.8's warn; §22's tests |
| The Postgres primary is lost: the token exchange, and with it new evs and gkm sessions, stops until the platform's restore and 19.10's reconcile end, with no RTO target, and a few hours of that spend many months of the 99.9% SLOs' 43 min per 30 days (19.8) | Low | High | paged at any hour (19.8); FS-42 drills the reconcile per Gn-out from M3; sockets and the edges' Finds stop with their 15-minute tokens, open streams continuing, a Community device working from its cache until its holder can be found again (owner decision 816), and an edge restarted meanwhile waits for Postgres (19.10; owner decisions 495, 588, 589) |
| The out-of-hours rota misses a page | Low | High | two-person rota with escalation at 30 min; FS-50's drill per Gn-out from M3 |
| The split slows connect's H1 path or fails fleet-wide | Low | High | §13.4's bench, drained per-interface rollout, probes |
| A site or HE outage, or a flood, stops both NS, with what §12.15's row states (accepted, owner decisions 123, 143) | Medium | Critical | §12.15's row |
| An NS shares its edge interface and connect's process with the platform's traffic: a flood, HE's null route or a connect fault there stops both, and a lost NS edge leaves resolvers that cached its address on one NS for up to an hour, or a day where they hold only the registry's glue (accepted, owner decisions 808, 810) | Medium | High | §12.15's row; 19.5's capacity bounds |
| A sending address's listing also hits api and connect ingress (accepted, owner decision 124) | Medium | High | per-domain and per-network reputation (§14, §21); delisting |

### 19.18 Phasing

- **v0 (M0-M5, M7-M9):** 19.11's order, dark first; D-OPS-20's MinIO build on both clusters; one PM9A3 set of 8 drives and 2-4 spares, with 19.6's settings, counters, write budget and HDD capacity; the sidecar dump from MG0's Gn-out, with a restore drill and a re-seed drill before M3's pilot; infrastructure paging from M3 (owner decision 143); business-hours abuse review, plus M5's notice pager (owner decision 134); the downgrade grace pass at M2, observe first, beside §20.7's graces and §11.12's migrations (owner decision 816's answer 17); at M8, the cloud images, their measurements and the CloudFormation template with each promoted release, and Google's verification before the GCP path's public release (owner decision 817).
- **v1 (M6):** MG6, then `escrow_draw_order` on (§20.9); the team directory (§16.11), whose pushes enter 19.6's load and 19.9's projection; a lapsed Team's hosted storage, which its credits pay for (§20.7; CO-139); 24/7 review.
- **v1 at M10 (owner decisions 169, 1583, 1585):** format 2 from the first write, with 19.11's purge and drop modes on, their live switch and their metrics (19.8), the sweep (§11.13) and D-OPS-21's bounds; storage format 2's search index (§11.14), whose load enters 19.9's projection from D-TEST-13's computed cost, confirmed on production after the freeze (owner decision 174).
- **Later:** [Q-OPS-2 (a)](DESIGN-DEFER.md#ops-small-object-packing) at its triggers; §10.16's [gen packs](DESIGN-DEFER.md#keys-gen-packs) at 19.9's gen trigger; [the next metadata cluster](DESIGN-DEFER.md#ops-next-metadata-cluster) at 19.9's triggers, a tracked year-one item (D-OPS-17; owner decision 145), and later ones on new hosts; [a tool that moves placed repos between clusters](DESIGN-DEFER.md#evs-repo-move-tool), keeping one commit point, built by 19.9's cohorts row before the earliest projected cohort exhaustion; [a segment placement](DESIGN-DEFER.md#ops-segment-placement) before any HDD set, ordered by 19.9's hdd trigger, a tracked item whose lead time and page §23.7 gives and whose design is Q-OPS-11's residual (owner decision 550); [a second site or an off-site copy](DESIGN-DEFER.md#ops-second-site), from operating data (owner decisions 89, 94).
- **Deferred:** DESIGN-DEFER.md holds an entry for each Later item, linked above, and for [this section's v1 set](DESIGN-DEFER.md#ops-v1) (owner decision 587).
- **Blocking:** the hardware's lead time (ordered in M0; the hosts and their PM9A3 set before M2's exit, for staging, and production at M3); §22.8's M2 drive-write run, which gates format 1 (D-TEST-11); the production cluster's write budget with its class liabilities in monitor, §22.8's `hdd` capacity and admitted-mix run, FS-119's cohort drill, the rota and the sidecar dump's restore drill (M3); `dnsedge` in connect-alt, TCP 53 (W9), the signers (W12) and the pager's notice class (M5); HE's port 25 and reverse delegation (M9); Google's verification of the apps' OAuth client, before the cloud wizard's GCP path is released, never M8's tests (19.11; owner decision 817); the next metadata cluster's lead time, which sets 19.9's projection window.
