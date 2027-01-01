## 20. Tiers, quotas, metering, and billing

### 20.1 Purpose and scope

This section owns tiers, prices, limits with their enforcement points and counters, the stored-byte count (with §11.13), client counting (X10, with §5), the payer of sidecar traffic (X11), Team billing and the escrow draw order, upgrade and downgrade with a downgrade's storage grace, and pricing conflicts (X16). §6.10.1 owns contract modes; §9-§17 own mechanisms and abuse-cap defaults, which §21 tightens; §11.13.1 owns local stores, Community's only storage (owner decision 816), and §11.12 the migrations a tier change starts. A cloud indexer or cloud enclave the apps set up in a person's own GCP project or AWS account is billed by that cloud and never here (owner decision 817; DESIGN-COMPUTE.md §11).

### 20.2 Requirements

| id | requirement | source |
|---|---|---|
| R-QUOTA-1 | Community, Pro, and Team, PLAN.md's "$100/month+usage based overage" and storage replaced by 20.4's plans and prices, Community's storage "only local storage", on its own devices, with no hosted GiB | PLAN.md:348-358; owner decisions 27, 122, 816, 911, 922, 929, 930 |
| R-QUOTA-2 | Forwarding unlimited; the sidecar product on every tier; SSO on Team, custom domains on every plan (CO-130) | PLAN.md:359-364; owner decision 66 |
| R-QUOTA-3 | "all of these count towards transfer balance", file transfer included | PLAN.md:353; cli/UI.md:97; owner decision 10 |
| R-QUOTA-4 | One person runs "any number of agents", free; pitch5's "Agents are never metered" changes (20.13) | sidecar/design/pitch5.html:844, :849; owner decisions 4, 10, 27 |
| R-QUOTA-5 | Limits and prices only via pro.yml and `model.Pro()`; unusable values never lock clients out; enforcement ships dark; networks without a feature cost no query | config/all/pro.yml:1-6, :23-30, :46-57; server/model/subscription_model.go:1727-1731; owner decision 122 |
| R-QUOTA-6 | Team by card to ~25 seats, invoiced above; seats bought up front and kept until removed; read-only seats free | sidecar/design/improvements4.md:251; owner decision 929 |
| R-QUOTA-7 | evs keeps no Postgres or durable Redis state; usage batches give soft quotas, recounted nightly from stored object sizes; replaced versionless content counts only until purged | owner decisions 2, 136, 165 |
| R-QUOTA-8 | "When the network upgrades to a pro or team, the local files should sync to the hosted files"; on a downgrade, hosted content "stays readable for a grace period (e.g. 30 days)" while the wizard moves it, and "After the grace period, hosted copies are deleted, with warnings ahead of it"; but "A lapse gets 90 days read-only, with warnings at 30, 7 and 1 days, and paying at any point restores everything. A chosen downgrade keeps 30 days."; and "During a lapse's grace the hosted store still accepts mail deposits into the network's mail repos (mail only), so a lapsed card loses no mail; paying restores everything with the mail already there. A chosen downgrade's grace accepts none."; and "A lapsed Team also falls to Community: 90 days read-only, warned at 30, 7 and 1 days, mail still arriving, then deletion unless it pays or moves its data." The migration path remains. CO-138 and CO-139 supersede these grace periods for hosted bytes on credits. See 20.7. | owner decision 816 (answers 7, 13, 14, 18) |
| R-QUOTA-9 | A cloud indexer or enclave the apps set up in the customer's own cloud: "The customer would pay their account on each platform, it would not be billed through us" | owner decision 817 |

### 20.3 What exists today

| Fact | Citation |
|---|---|
| Two tiers via `Tier(pro bool)`; Pro iff an in-window `transfer_balance.pro=true`, cached 60 s and 5 s. Free: 2 concurrent top-level clients, 30 GiB/day; Pro: 1,000, 10 TiB/month, $5 ($0.50 regional); data packs $3/TiB | server/model/pro.go:429; server/model/pro_model.go:15-30, :54-55; config/all/pro.yml:86-107, :173-175, :211-224 |
| Concurrent-client enforcement is off until after the 2026-11-06/07 app release; on, it also refused a 101st active top-level client until owner decision 1530; the peer list turns off above 100 top-level clients active in 14 days; provide-intent clients are exempt from all three; children never count | config 5daa281; config/all/pro.yml:54-57; server/model/network_client_model.go:46-51, :757-779; server/model/network_client_limit_model.go:73-91; server/model/peer_model.go:413, :450-487 |
| Escrow and the Redis admission keyset draw a payer's balances by end time, start time and balance id, settlement's read by end time, none by `grant_kind` (NULL on older balances); only settlement debits, paying providers from each balance's revenue in that order; Network and FriendsAndFamily escrow nothing; Redis reservations over-admit on loss and lease 24 h | server/model/subscription_model.go:1782-1796, :3967-3987; server/model/subscription_redis_selection.go:377-394; server/db_migrations.go:9578; server/model/subscription_settlement_calculation.go:85-102; server/controller/connect_controller.go:1241-1250, :1296-1318; server/model/subscription_redis_admission.go:19-24, :38 |

Missing: Team, seats, sidecar limits, a service debit, metered billing.

### 20.4 The tier table (X16)

**Seat counts (QD-1786).** §20.9 defines the seats a Team paid for and the seats its members hold, which Team settings show as `paid` and `used`.

Decided (Q-QUOTA-1); canonical for tier numbers and prices. The owner's plans of 2026-11-25 and 2026-11-26 replace PLAN.md's storage and Team's price (owner decisions 911, 922, 929, 930): Community, Pro and Team, Enterprise named as custom services. For storage apply DESIGN-COMPUTE.md 48.11 (CO-125, CO-129, CO-138, CO-139). A Team's other seat quotas are Pro's times its paid seats, pooled across the team, the owner's "each seat gets basically a pro level bump to usage caps" read as the table's quotas and Pro's monthly data, an admin seeing the team's use against the total; every other key keeps its `team` value. A Team whose plan was made before seats were bought up front keeps the fixed values it had, 20,000 connections, 2,000 entries, 200 endpoints and Pro's data once, until that plan ends. Per-use addresses have no cap on any plan and no daily limit on making them (owner decision 911; §15.9). Quotas and the limits derived from them (`smtp_*`, `mail_*`, §13.9's endpoint caps, `store_weight`, `evs_drops_per_day`) grow with the tier; `sidecar_abuse:` caps do not (D-QUOTA-7).

| Item | PLAN.md | Other source | Community/Pro/Team |
|---|---|---|---|
| Team price | $100/mo + usage | $20–40/seat, inferred (P5:845, :879) | the first three seats $10 a month or $80 a year together, then $10 a month or $80 a year a seat, one price in every region and store (owner decisions 911, 922, 930); seats bought up front and kept until removed (20.9; owner decision 929); Auditor, Billing admin, agents take none; overage at existing rates (20.9) |
| `storage` | 1/20/200 GB | 1/100 GB (UI:87-89) | Community and Pro local, each island or network store on the person's devices with its holder's optional cap (owner decision 816). Pro includes 10 GB hosted, and a Team 10 GB for each paid seat, pooled, without credit (owner decision 1341, the owner's own). Every compute plan includes UR Pro and so the 10 GB (owner decision 1365). Compute plans and Team hosted; Pro local until the person moves it. Above what is included each logical GB-month costs 0.05 credits ($0.05), charged hourly against the network's compute balance (20.7). |
| `smtp_connections_per_day` | 5/200/20000 emails | replies only, 2000 (UI:76-78) | 5 / 200 / Pro's a paid seat, pooled, connections, hard (owner decisions 30, 911) |
| `dns_entries` | 5/200/2000 | "Unlimited subdomains" (UI:105) | 5 / 200 / Pro's a paid seat, pooled; edge names free |
| `tls_endpoints` | 1/20/200 | "Team layer" (P5:695) | 1 / 20 / Pro's a paid seat, pooled; Community: ≤7-day publishes, verified accounts (owner decision 41) |
| The sidecar product | all | ledger, SSO, exports Team (P5:845) | every tier; member features need Team |

```yaml
# config/all/pro.yml, proposed; model.Pro() reads it. Comments give Community / Pro / Team.
enforce_sidecar_limits: true            # 20.5: from the release's first day (owner decision 1496)
evs_unpaid_read_rate: 1mib              # per second: a spent network reads its own repos (20.6)
free:                                   # pro: and team: carry the same sidecar: keys; a local store applies
                                        # only those 20.7's local stores paragraph names (owner decision 816)
  sidecar:
    storage: 0                          # 0 / 10gb / Pro's a paid seat, pooled: hosted bytes included without
                                        # credit; every compute plan includes UR Pro, and so Pro's (owner
                                        # decisions 1341, 1365; the key `storage`). Above them the storage price in
                                        # DESIGN-COMPUTE.md 48.12 and the retention reserve in 20.7. A local cap
                                        # is set by its device
    config_admissions: 50               # 50 / 500 / 5,000 admissions in the config (§7.9), member devices
                                        # and agents alike, with no member-device cap; whichever device
                                        # admits a page Worker, an admin's included, revokes its member's
                                        # stale page Workers, and the member's own device those it sees,
                                        # freeing their admissions (§7.10, §18.8), and from 90% of the cap
                                        # admins' devices list members' older page Workers to revoke
                                        # (§7.10's cleanup row); ~2,000 members at ~2.5
                                        # each fill a Team's 5,000 (§16.11); every one reads the
                                        # config and the directory by wraps (D-KEYS-2, D-KEYS-23)
    config_statements_per_min: 60       # §7.9's authorization log appends, counted in {acl_<networkId>}q:
    config_statements_burst: 600        # 60 statements a minute in bursts to 600, every tier
    config_statements_per_day: 2000     # 2,000 / 2,000 / 20,000
    config_bases_per_min: 1             # 1 base a minute and 200 a day, every tier; 429 with retry_after_ms
    config_bases_per_day: 200           # beyond any of these, §7.9's exemptions aside
    store_weight: 1                     # 1 / 4 / 16: weight in §11.13's fair share of the metadata write
                                        # budget, priced in drive bytes (owner decision 140), for hosted bytes
    evs_drops_per_day: 20               # 20 / 100 / 1,000 drop-history actions a network a UTC day (§11.7),
                                        # 429 past it; cancels never count, so drops cannot block them
    acl_rules: 50                       # 50 / 500 / 5,000 rules in a policy head (§8.8)
    acl_groups: false                   # false / true / true
    acl_requests: true                  # every tier: publishes and forwards depend on requests
    acl_approvers_two: false            # false / false / true (owner decision 74)
    acl_network_shares: true            # every tier (§17.9; owner decision 1593)
    smtp_bytes_per_day: 5mib            # 5 MiB / 1 GiB / 20 GiB, observed (§14.7)
    smtp_recipients_per_message: 5      # 5 / 50 / 100 per message (one message per connection)
    smtp_recipients_per_day: 25         # 25 / 1,000 / 100,000: five per counted connection (§14.7)
    smtp_message_bytes: 5mib            # 5 / 25 / 35 MiB, per connection
    smtp_burst: 5                       # 5 / 50 / 2,000 ...
    smtp_burst_window: 10m              # ... per 10 min / 10 min / 1 h, the window smtp_burst counts in (§14.7)
    smtp_concurrent_connections: 1      # 1 / 4 / 32
    mail_inbound_message_bytes: 25mib   # 25 / 50 / 50 MiB (§15.7)
                                        # no burner keys: per-use addresses have no cap and no daily limit
                                        # (owner decision 911; §15.9), where the code still has
                                        # mail_burners_active 10 / 500 / none and mail_burner_creates_per_day
                                        # 3 / 50 / none
    tls_endpoint_concurrent: 256        # 256 / 2,048 / 8,192 (§13.9)
    tls_endpoint_new_per_s: 50          # 50 / 200 / 1,000
    tls_endpoint_mbit_per_s: 20         # 20 / 200 / 1,000
team:                                   # owner decisions 27, 122, 911, 922, 929, 930; pro:'s concurrent_clients,
                                        # data (10tib) and data_period (D-QUOTA-1), and sidecar: as above
  price_usd: {seats: 10, seats_year: 80, seat: 10, seat_year: 80}  # the first three seats together, then a seat;
                                        # one price in every region and store; Stripe holds only price ids (20.9).
                                        # base is seats' older name, read where a file has no seats
  store_products: {month: <id>, year: <id>}  # the first three seats in the App Store and Google Play; absent
                                        # until the owner makes them, and then no store sells a Team
  included_seats: 3                     # in the subscription, the store's or Stripe's; Auditor and Billing admin
                                        # never count (20.5)
  seat_quotas: [data, storage, smtp_connections_per_day, dns_entries, tls_endpoints]  # each Pro's times the paid
                                        # seats, pooled; every other key keeps its team value
  credit_line: 10tib                    # the team_credit balance that transfer overage draws, last (20.9)
  overage_usd:                          # a missing price withholds that overage (20.5)
    transfer_tib: 3                     # data_code's 1tib rate (:221-222)
sidecar_abuse:                          # every tier; owners set defaults, §21 tightens
  mail_group_members: 100               # §15.7
  mail_inbound_recipients: 100          # per message; receivers apply it (§15.7)
  mail_inbound_repos_per_message: 8     # distinct repos a message's recipients reach, a group repo once; past
                                        # it RCPT gets 452 4.5.3, sent again in a later transaction (§15.5)
  probation_dns_entries: 5              # user RRsets while on probation (§21.7, owner decision 97)
  evs_closure_bytes_per_day: 64mib      # each erasing sidecar's own CLOSURE bytes a UTC day, uploads and inline
                                        # records, counted at the storage limit or while spent (20.7)
  evs_closure_bytes_floor: 4mib         # fixed (owner decision 146): no override sets the allowance below it,
                                        # and a floor under 1,088 KiB, one full i/ re-key, counts as 1,088 KiB
  evs_closure_uploads_per_s: 4          # fixed: a network's ?closure=1 uploads at the limit or while spent, in
                                        # equal turns per asking eraser (20.7)
  evs_closure_uploads_per_min: 60       # fixed, read with a floor of 60: each eraser's own ?closure=1 uploads
  evs_erasure_pushes_per_min: 60        # fixed, floor 60: a network's ERASE, CUT and CLOSURE pushes, P0 within
                                        # it and P1 past it (§11.12; owner decision 524)
  evs_drop_previews_per_day: 20         # a repo's drop dry runs a UTC day, each a P2 queue entry (§11.13)
  evs_drop_upload_bytes_per_day: 1gib   # what a network's drops upload a UTC day at the storage limit or while
                                        # spent, the newest versions they keep; read with a floor of 8 MiB, one
                                        # segment, so a full network can always make some room (20.7)
  evs_subscribers_per_repo: 1000        # subscribed clients per repo, distinct holders of {evsl_<repo_id>} counted
                                        # in the lease script; the team directory's cap is the network's
                                        # config_admissions instead (§11.10)
  evs_repos_per_client: 500             # repos one client subscribes to (§11.10)
  evs_read_receipts_per_repo_day: 256   # a repo's read receipts a UTC day from readers that are not its writer,
  evs_read_receipt_bytes: 8kib          # each at most this; past either, 429 to the next 00:00 UTC (§11.12;
                                        # owner decision 519)
  dns_changes_per_hour: 60              # §12.7's abuse caps
  dns_challenges_per_name_hour: 10
  dns_dkim_selectors: 64                # device selectors under _domainkey, burners' excluded (§14.6)
  tls_visitor_concurrent: 64            # per visitor /64 or /32, per process (§13.9)
  tls_visitor_new_per_s: 20
  tls_visitor_aggregate_multiple: 4     # both visitor caps times this per /48 or /24
  smtp_community_connections_per_hour: 500  # §14.7's breaker: Community connections an hour, at least this and
  smtp_community_median_multiple: 3         # this multiple of the trailing 7-day hourly median
  smtp_destination_connections_per_hour: 200  # Community connections per destination domain (§14.7)
  smtp_destination_concurrency: 10      # per (sending address, destination /24), in edge memory; tuned on M9's
                                        # first runs (§14.7)
  directory_requests_pending: 20        # §16.11's access requests per requesting sidecar: pending, a day and
  directory_requests_per_day: 50        # a run; its daemon refuses past them, and the directory's readers
  directory_requests_per_run: 5         # ignore the excess and alarm
  directory_target_pending: 100         # pending per target; past it, older ones show first and new ones wait
  directory_card_bytes: 16kib           # a card's padded record: <= 16 items in 16,208 B (§16.11)
  smtp_hard_bounce_percent: 10          # §14.8: a network halts once its self-reported hard bounces pass this
  smtp_hard_bounce_floor: 10            # share of the trailing 24 h's recipients and at least this many were sent
  # each key is one row of server/model/pro_sidecar.go's table, which GET /sidecar/limits serves, and an
  # area adds a key with one row; forwarding and sockets have none (owner decision 66)
```

### 20.5 Entitlement model

**Seat counts (QD-1786).** §20.9 defines the seats a Team paid for and the seats its members hold, which Team settings show as `paid` and `used`.

```go
// server/model: pro.go, pro_model.go
type NetworkTier string // "free" (Community), "pro", "team"
func (self *ProConfig) TierFor(tier NetworkTier) *ProTier // Tier(pro bool) remains
func NetworkTierOf(ctx context.Context, networkId server.Id) NetworkTier // highest in-window tier, Pro's cache
func NetworkSidecarLimits(ctx context.Context, networkId server.Id) *ProSidecarLimits // tier, then overrides
```

**Source.** The Team grant writes an in-window balance with `pro=true` and a new nullable `tier='team'`, so `pro` readers stay correct. Its renewal is `subscription_renewal`'s `SubscriptionTypeTeam` ("team"), its grant kinds `team` and `team_credit` join `grantGrace`, and the credit line carries `pro=false` and no `tier`, so it never confers the tier. A network's downgrade clock, `NetworkDowngradeTime`, is when its entitlement ended: the end_time of the newest window, already ended, of a `transfer_balance` whose `tier` conferred the tier the network left (MG6), for a Team its last `team` grant's end with its one-day grace and for Pro its last `pro` grant's, so one rule serves both (owner decision 523).

**Overrides.** `network_sidecar_limit` rows raise a limit (ops) or tighten one (§21), snapshotted only for networks with rows, like Embed-plan rows (server/model/network_client_limit_model.go:13-25). A row never takes `evs_closure_bytes_per_day` below `evs_closure_bytes_floor`, and none overrides the floor or `evs_closure_uploads_per_s`: §21's `POST /abuse/action` refuses such a row, and `NetworkSidecarLimits` clamps to the floor (owner decision 146) and ignores a pacing row, which every eraser's turn needs (20.7).

**Switch and zero.** Refusals sit behind `enforce_sidecar_limits`, like `enforce_concurrent_clients` (config/all/pro.yml), and hold from the release's first day (owner decision 1496); an empty balance refuses as escrow does. A plan's count that can't be read stops nobody: the act goes on, and only a cap that guards against abuse, a network's first 7 days and a restriction among them, refuses while it is unread. A device's own check of its burners (§15.9) uses the limits it read last where api doesn't answer, and those hold; where it never read any, it stops nobody. sidecar.yml's live switch `plan_limits` (§19.11) lifts the plans' counts within a minute, without the abuse caps, the rates our servers take, mail's daily amounts and a spent balance. Until the release they were off: `QuotaLimits` carries `enforced`, which api sets from the switch while the body keeps reporting the plan's tier and limits, so `ur status` and an app show them before enforcement starts; a daemon or reader that applies limits locally (§16.11's `directory_*` keys, §7.10's cleanup row, any other local pre-check) refuses only while `enforced` is true, an absent field reading false, and applies the closure floor and pacing whatever it says, since they hold while a network is spent, which is never dark (owner decision 520). A mail receiver's three keys, `mail_inbound_message_bytes`, `mail_inbound_recipients` and `mail_inbound_repos_per_message`, also hold whatever it says, since they size a session's resources rather than refuse a creation and mxedge holds the same message cap whatever the switch: the receiver advertises SIZE at the first, answers `452 4.5.3` past the other two and refuses the EHLO with `451 4.3.0` when one reads 0 or -1, never advertising an unbounded SIZE, while the switch is off too (§15.5; owner decision 580). While the switch is off, a rate whose limit only pro.yml sets, with no floor (`evs_drops_per_day`, `evs_drop_previews_per_day`, `evs_read_receipts_per_repo_day`), neither counts nor refuses and makes no Redis call (owner decision 522). Enforced, zero means "not included": it refuses creation, never activation, reads, deletes, erasure, export or maintenance pushes (20.7; :23-30); a missing price withholds its overage (:17-21). server/model/pro_absent_test.go pins both states. A store's placement and the compute balance's reserve check apply whatever the switch says. Scope hosted access to an actual hosted store, including copies retained on credits (20.7).

**Seats** (owner decision 929) are bought, not counted: a team holds the seats its subscriptions pay for, the store's three and Stripe's further seats summed (owner decision 911), and every member takes one but those whose every role is Auditor or Billing admin; agents and tagged clients take none. A join while every paid seat is taken waits for one more (20.9). Only a Team whose plan was made before that is still billed for its `network_member` rows active within 30 days, a member active while any client under its `member_id` has an `auth_time` within 30 days (owner decision 515, superseded).

**Becoming Team.** `POST /network/team-create`, which converts the caller's personal network in place (§7.5; owner decisions 911, 920, 934), then `POST /network/team-checkout` or a store's three-seat subscription (20.9), a Pro subscription's unused time credited to the Team plan. On Stripe the first paid invoice of bought seats credits it to the customer's balance, for a Pro that Stripe bills and for one another market bills, and ends that Pro in the same step; only the person can end Apple's, which the page says before the purchase. In both stores the Team's products are in a subscription group of their own, "URnetwork Team" (owner decision 1205), so buying one never ends a compute plan or UR Pro and nothing is credited there: a person with UR Pro pays for both until they end it, which the page says before the purchase. The first `invoice.paid` writes the `team` renewal and the first period's grant and credit line and calls `UpdateProNetwork`, and each later period's `team` grant and `team_credit` line are `RefreshTeamTransferBalances`'s, at the period's anchor (20.9; owner decision 514). Invoiced teams use market `manual`; lapse follows Pro. Making a Team stays an act on the web page, since it is done once and can't be undone. `ur` prints the link and goes on by itself once the Team exists; everything else of a Team can be done from `ur` (owner decision 1240). Whoever bought something from the servers that ran before this release keeps what it gave them, above all a month of an agents' Team (owner decision 1378).

**A Team for somebody whose storage is on their own devices (owner decision 1322, the owner's own).** A Team's storage and its signed log are on our servers. Who set up Burner or Bot on Community or Pro has both on their own devices, so the upgrade moves them first (§11.12, §7.9's upgrade row). A compute plan can be bought without it, since its storage may stay on the devices. One runner takes a storage every way, up, home and to another device, with one record, one page and one set of words (owner decision 1593). A paid plan records no move by itself: the page offers it.

**How the move goes** (owner decision 1329). Any Owner's device that holds the whole log may start it. The network's settings and log move before the payment, which costs nothing, and the files after it. Each repo is freed at its source once it is active on our servers. A network that moved and pays nothing keeps its settings and its log there and adds no file and no mail, from the first byte on (2026-12-27, the owner: "we never want to store files on our servers for free users"): evs refuses them as at a storage limit, a sender's server is answered 451 and tries again, and reading, the takeout and deleting go on. A Pro network may move without buying a Team, and until the person does, its storage stays on its own devices, free. When a plan ends and no credit pays, what the network stores with us is deleted after 90 days, or after 30 where the person ended the plan (owner decision 1504, 2026-12-26; DESIGN-COMPUTE.md §48.11). Above 256 MiB new files are refused until there is credit (owner decisions 1203, 1365). It brings in the storages of all of the person's own devices, not of one alone: where a phone and a laptop each kept their own, both come in, and their two logs become one (owner decision 1339, the owner's own; §7.9). Where it fails after the payment, the page names Support, which decides each case, and no text promises a refund (owner decision 1342, the owner's own). The page sends nothing to our servers before the person's tap: the device checks its log itself, and our server after the tap (owner decision 1348). Every other device shows the move under the network's own name for the device that does it, and under the account's only where the network has none, since the account knows no name of a computer that an auth key let in. One that our servers refuse while they still take the log asks them again.

**A second device's storage** (owner decisions 1339, 1347). It comes in once the first device's storage is with us whole.

- **The person's yes.** The move is confirmed on that device itself, with its own check that the person is there, before anything of it is entered (owner decision 1357). A pairing stays for reach alone (§7.9, D-TEAM-42).
- **Trust.** The device takes the Team's log only where a device it is paired with made that log, or signed the designation that names it, and never on our server's word. Otherwise the person compares the number, as for any join.
- **Copy, then one change-over.** It copies its repos, under their own ids and keys, while it goes on using its own store. Then it closes that store to writes, copies the last round, compares, and follows the Team's log. That takes about a minute, in which what is written waits. It starts only when no session runs there. From then on there is no way back to the old store, so no repo ever takes writes in two places.
- **Bring together.** Sessions, agents, mail and the address list, which both sides have once, are joined entry by entry, each once. A piece at home is freed only after it compared equal.
- **Mail in between** goes on to the device that receives it today, until that device's own mailbox is active with us. That device moves first, and nothing waits in a list of ours (owner decision 1363, which replaces owner decision 1354).
- **What counts.** The Team's settings. The second device's own rules, tags and groups give rights, so they don't come over and stay readable in a file. Two of the same name both stay, the second as "notes (Laptop)".
- **Nobody comes in by it.** Agents and tagged servers that only the second device had let in are listed and connected again. So is one that may only deposit into a folder of that storage: the page names it before the person agrees, and its records come over by themselves only after the first release (owner decision 1394). A device that was removed there and still stands in the Team stops the merge until the person decides.
- **Deleted things** stay deleted, and a repo deleted there in the last 7 days can't be restored after the change-over. The page says so.

### 20.6 X11: what counts toward the transfer balance

Decided (Q-QUOTA-2, Q-QUOTA-5, Q-QUOTA-6).

| Traffic | Mode | Payer |
|---|---|---|
| Sidecar↔sidecar, bridge, forwards and remote search (§11.14), one network, a device's traffic to its store's holder over `evs/store` included (§9, §11.13.1), and paired devices' traffic to each other's islands, mail read live from the receiver among it (§7.9; owner decision 816's answers 19 and 25) | Network | the network: reserved at CreateContract, debited from close reports, while relayed, a requester-indexer pair as any peer's (owner decision 609) and a device-holder or paired pair likewise, a direct path debiting nothing (owner decision 816) |
| tlsedge→listener, mxedge→receiver | Service (C9) | listening network, by lease |
| tlsedge→listener, a connection a visitor's charge grant binds (§13.7; owner decisions 812, 813) | Service (C9) | the visitor's network, by lease, both directions, from the bind on, with no cap; the listening network before the bind, and after it under `ask` when the visitor's lease is refused |
| sidecar→smtpedge | Service (C9) | sending network, by lease |
| evs transfer (HTTPS) for hosted storage, including migrations in either direction | — | the caller's network by usage batches, a Team from its shared transfer balance. Count every request and response at evs after TLS, headers and ciphertext bodies as they cross, retries included. Exclude the hourly storage report. Local traffic stays on the first row. The storage charge counts only bytes at rest. |
| A cloud indexer's or cloud enclave's VM, disks and the cloud's own egress, in the person's own GCP project or AWS account (owner decision 817) | — | that cloud account, at the cloud's list prices, which the wizard estimates before it creates anything: never the transfer or compute balance, a reserve or Gamma, and URnetwork takes no margin; the VM's traffic through URnetwork's relays is its network's as any device's (first row) |
| Cross-network share | FriendsAndFamily | dialer's network, escrowed as Public |

**Leases**, one per edge process and active (network, meter), draw on escrow's per-balance Redis reservations, so both see one balance; they name no host or peer (§13.9 keeps per-host bytes 24 h). `Quota.Lease` handles are ref-counted over that one lease, and the last `Close` settles.

```text
edge (tlsedge, mxedge, smtpedge)   Redis: per-balance reservations      taskworker
 Lease(network, meter) --------> reserve a draw (below) in 20.9's draw order
 Spend(n): atomic add, no I/O
 renew ------------------------> reserve the next draw
 every 60 s: carve, then a UsageBatch ------------------------------> service_debit_journal
 Close or expiry: release -----> return the unused rest, in reverse     FlushServiceDebits debits, no
                                 draw order                             payout, and releases each token
draw     64 MiB (16 MiB on Community), or, when that is more, 4 s of the lease's own measured rate rounded up to a
         multiple of it, at most 16 times it (1 GiB; 256 MiB on Community), renewed with a quarter of the draw or
         2 s of traffic left, whichever is more: a slow lease draws as before and a fast one renews about once
         per 4 s with 2 s to do it, holding up to 4 s of its traffic unspent, which a Redis loss can over-admit
         (owner decision 518)
tokens   a lease's are lease/<lease_id>/<n>, each a reservation, living 15 min and extended every 5 min while the
         lease lives, the host spending none of a token's bytes 30 s before it could lapse; a carved debit's is
         svc/<usage_id>, living 24 h until its flush releases it (owner decision 517)
grant    a reservation is granted against the lower of the caller's reading of the balance and the balance's
         floor in Redis, {escrow_<balance_id>}approx_floor, the lowest credit shown in the last 2 min, which each
         flush lowers to the balance its debit left in the script that releases the debit's token; a host uses a
         reading for at most 30 s
carve    at each 60 s window one branch of the reservation script moves the window's used bytes, per balance in
         draw order, out of the lease's tokens into svc/<usage_id>, the journal row's usage id, a no-op if that
         token exists, so a carve runs once; the host sends (usage_id, balance_id, bytes) with the batch on the
         internal wire, so UsageEvent stays as engines see it, and posts a batch only once its carves answered;
         bytes whose reservation was gone are dropped from the event, counted in
         urnetwork_quota_lease_unbilled_bytes_total and alerted, and ApplyUsageBatch refuses a lease meter's event
         its carves do not cover (owner decision 517); no new table, column or Redis family
flush    FlushServiceDebits debits the journal with no payout and releases what each row reserved: evs rows
         nothing, relay rows their contract id, which is their usage id, and tls, mx and smtp rows svc/<usage_id>,
         releasing a token that is gone being a no-op; it takes no claim share in taskworker's claim admission,
         its chains registered in the production workload profile only and running on the ordinary queue and
         their function's lane, since the four existing shares at period 8 already spend the half of ordinary
         claim turns the scheduler allows; once service debits carry production volume (M5's tls leases at the
         earliest), the shares are rebalanced from a measurement, FlushTransferDebits, AdvancePayment and
         FlushServiceDebits at period 12 each and the totals lane and its drain at 8 (owner decisions 521, 522)
```

**Usage batches** (§11.13, edges' leases): every 60 s each producer sends one `UsageBatch` (20.7) of at most 1,000 events, a larger window splitting into several batches each under its own id, applied once by `batch_id` and flushed on SIGTERM, for 10 s at most (mxedge 5 s): what api has not answered for as the process ends is lost, and its log says how much; its stored-byte deltas move 20.7's nightly count; evs re-reads `OverLimit` every 5 s, so writes overshoot by about a minute, an answer past 200,000 networks (a setting) being cut and counted, the rest reading as not over (owner decisions 522, 524).

```text
adds     an upload adds its segment's size, a committed push its record's length; evacuation moves records into
         parcels and packs, changing the count only by the log pages packed with them
purge    from format 2, a replaced versionless version's content leaves once deleted or kept only by a hold: the
         committing evs process reports kind-5 segments at seg/ (a staged version's only once its batch was
         evacuated), taskworker staged records as their batch is deleted; the sweep reports nothing, and the
         nightly count catches what only it freed
drop     from format 2, taskworker's drop job subtracts each seg/ object it deletes or moves to held at its stored
         size, within 60 s and once: its batch ids derive from (scan id, cursor range), not from its instance and
         window, and a held object's DELETE after its hold reports nothing; slots, outside the count, report
         nothing, and inline records and packed segments count until a later compaction, unscheduled (20.7, §11.13;
         owner decision 247)
apply    api inserts service_usage_batch(batch_id) with the batch's service_debit_journal rows and
         network_quota_state deltas in one transaction, the linearization point; a batch_id already present is
         a no-op answering 200; a batch naming meter relay is refused whole, relayed bytes settling by contract;
         a debit draws, in draw order, in-window balances (start_time <= now < end_time by the batch's caller's
         clock, depleted ones included), each up to its room, its balance_byte_count less the unapplied rows of
         both journals, Redis reservations not subtracted, and the rest overdraws the last in-window balance,
         or, with none in window, goes unbilled, counted in urnetwork_quota_unbilled_bytes_total; a carve names a
         network and meter the batch's events name, never passes its event's transfer bytes, leaves the rest to
         draw at apply, and is the carve already journaled under its (balance, usage id) (owner decision 522)
retry    a producer retries an unanswered batch for at most 10 min, then drops it, counted and alerting
         (under-billing only); batch rows live 24 h, past that horizon: one row per producer a minute, not one
         per network
loss     bytes are lost only by an unclean exit (its open window, <= 60 s of that process's metered bytes), by
         any batch dropped after 10 min unanswered, as in a Postgres outage over 10 min (§19.10), and by bytes a
         lease spent under a reservation that lapsed, at most one window's a host while Redis is lost to it; no
         byte counts twice; a lease's reserve behind lost bytes returns within 15 min, a carved window's within
         24 h (owner decision 517); 20.7's count corrects stored bytes
```

**Relayed bytes (owner decision 10).**

```text
when     CreateContract for a Network-mode contract between two marked sidecar clients of one network. A pair that
         rides a P2P stream (server/model/contract_stream_binding.go) reserves nothing and pays what our relay
         carried; P2P bytes never count
mark     the contract's one INSERT sets payer_network_id, for one bound to a stream too: a payer, no transfer_escrow row and positive bytes
         name a relayed contract, since zero-escrow contracts set no payer; at close the payer's balances and
         each one's token are read before the close transaction, and the reservation's fence recovery and
         free-settlement check take that shape (§2.8 connect-1)
reserve  before the contract transaction, from the network's balances in 20.9's draw order, through the
         per-balance Redis reservations escrow and edge leases use (server/model/subscription_redis_admission.go);
         grant = min(requested, MaxContractTransferByteCount, max(MinContractTransferByteCount,
         available / 8)), signed into the contract, which clients size from (server/controller/
         connect_controller.go:43-58, :1291-1294); the reservation succeeding is the linearization point, and
         its pending marker the retry identity
refuse   no available balance: the network is spent (below), and CreateContract answers InsufficientBalance
         (connect/protocol/transfer.proto:539). A contract on a stream is made all the same, and what the relay
         carries for it gets a trickle, 16 KiB a second for the pair and direction, until a balance has room
settle   the settled count (the mean of both parties' close reports) debits once, keyed by contract_id in
         service_debit_journal; the rest returns. A contract bound to a stream debits the least of its settled
         count, what the relay carried since the contract was made, and what the relay carried and nobody has
         counted yet; it is journaled after the commit
bound    overshoot past the balance is only what Redis loss over-admits, as for leases (20.15); grants shrink as
         the balance nears zero, so 380 pairs at Community's 20 sidecars cannot overdraw 30 GiB
cost     one Redis script per relayed contract (one per 1-256 MiB moved); no Postgres round trip added on a warm
         cache, credit read from a per-process draw-order cache of 5 s, and one read on a cold one
```

**Empty balance.** A failed lease or relayed reservation, or an evs debit that finds no balance, marks the network *spent*: new streams get `quota` (§9.6), open ones reset as leases run out (§6.7), mxedge answers temporary failures (§15.6), evs refuses payload-adding uploads and pushes (20.7), and CreateContract refuses relayed sidecar contracts, so remote searches over them fail and phones search what they hold (§11.14), and a Community device reaches its store's holder, or a paired device, only on a direct path, Find answering its `evs/store` dial a ticket marked `direct_only`, whose dialer refuses a relayed path (§9.6; QD-1573), working from its cache and queuing its writes meanwhile (§11.11; owner decision 816); a taskworker pass every 60 s (a setting), registered in the production workload profile only, clears the mark once an active in-window balance has room past its pending debits, Redis reservations aside, so a new grant reopens the network within about a minute, and a lease refused while Postgres shows room marks it again; the refusal carries `limit_key` `data`, `upgrade` true and limit and used 0, whatever the cause (owner decision 522); the network reads its own repos at `evs_unpaid_read_rate`, a per-process token bucket per network at that rate divided by evs's blocks, so the network as a whole stays at the published rate, as §13.9's caps divide by blocks, a phone's fallback download of all included, others' not at all.

### 20.7 Enforcement points, counters, downgrade

**Program shares (CA-113, QD-1515).** §13.9’s system publish is available on every plan, uses no `tls_endpoints` unit and survives downgrade.

**Counters.** Capacity other than storage is exact, recounted nightly: rows (entries, custom domains, clients, members) count in their transaction under a transaction-scoped per-network lock (PgBouncer-safe), and grants, admissions and ACL heads as api verifies them (§7.9). Count all logical hosted bytes, including retained copies on credits (D-QUOTA-13). Each local holder counts its own bytes against its own cap (local stores, below). Rates use one all-or-none Lua script per `{sq_<network_id>}` and `debit_id` (48 h keys), failing open for one window if Redis is lost: a call Redis does not answer, or whose answer cannot be read, passes and counts `urnetwork_quota_rate_fail_open_total`, and a caller whose own context ended gets that error. A debit id that passed answers pass again and counts nothing, and one that was refused recorded nothing and is judged afresh, so a caller asking again after a refusal's `retry_after_ms` keeps its debit id (owner decision 516); a key names no day, the Quota windowing each count by its own clock, and a class-only key, as §11.12's erasure push rate, is counted in a call of its own, since under all-or-none its refusal would stop the call's other keys (owner decision 524). `ReconcileSidecarCounters`, nightly, recomputes `storage_over`, the connected set and spent marks, and reports row-counted capacities over their limits as a metric, refusing nothing. Producers cache limits 5 s.

| Limit | Checked at | At the limit | On downgrade |
|---|---|---|---|
| `storage` | hourly hosted count and reserve, evs's over-limit list | refuse uploads and pushes adding payload with `insufficient_quota` if the reserve cannot be funded. Reads, downloads, deletes, erasure, maintenance and export continue. | hosted bytes retained on credits stay charged and reserved. At suspension apply the warnings and deletion below. |
| a local store's cap, `ur storage cap` (§11.13.1) | the holder's storage service, over its own count of its store's bytes; never api's list or count | as `storage`'s: payload-adding uploads and pushes refused, the rest passing; the apps say `Storage full on <device>` | none: a cap is its device's setting, not a tier's |
| `tls_endpoints`: publish grants per (host, port) | grant activation; `ValidateListen` (§13.9) | refused | grants expire; standing names over quota suspended after 14 days by `model.SetTlsSuspension` with reason `quota:downgrade` and no `abuse_case`, lifted on renewal: no §21 action, so not mailed, not counted toward `restricted` or escalation, and re-derived by a restore |
| `dns_entries`: user RRsets | record CAS (§12.8) | refused | newest over quota withheld after 14 days |
| custom domains, mail From included (§14.6) | `custom-host-add` (§12.8) | every plan within its DNS and TLS quotas | withhold only over-quota hosts after 14 days. Keep mail hosts' MX, TLSA and routing. |
| `config_admissions`, `acl_*` | the writer's validation, api's verifier (§7.9, §8.8), on Community the holder's, which reads them through `QuotaLimits` (local stores, below; owner decision 816); from 90% of `config_admissions`, admins' devices' cleanup list (§7.10's `cleanup` row) | delta or head refused | existing ones stay; new ones must fit |
| `smtp_*` | smtpedge `{smq_}` script (§14.7) | QUOTA; mail stays queued | next preamble |
| `concurrent_clients`: connected devices (20.8) | connect, a hard cap: at the resident's nomination one script counts the network's connected devices without this one and adds it with an expiry, which its registration takes over; a nomination that fails after it takes the entry back. At connect the device that holds the network's own storage gets in at the limit too (owner decision 1560), once the sockets registry lists it as the one that serves `evs/store`, marked network: at most one device past the limit, and it counts as one (20.8). Sign-in and enrollment read the count and refuse early, reserving nothing. A computer in the cloud is refused before it is asked for (`NetworkDeviceRoom`) | refused with how many are connected and what helps; 4001 at connect, after which the device waits at least 15 minutes, says so and tries again by itself. 4 on Community, 2,000 on every other plan (owner decision 1676) | connected devices stay |
| connected sidecar clients | the same nomination counts them under `{sq_<network_id>}`, for URnetwork's own numbers | nobody (owner decision 1515, changing 786); a count that fails connects the device all the same | — |
| members, SSO (§7.5, §7.6) | §7.5's Team routes, by `NetworkTierOf` | Team only | frozen: sign-in, data kept; invites, roles, IdP, SCIM's new people and groups refused; what ends an access is not (§7.5): removing a member, by an Owner or by SCIM's `active=false`, an IdP, a domain, SCIM's bearer, an OAuth client, an auth key or an audit webhook, and stopping the rule that requires the IdP |

**Downgrade clock.** A downgrade's 14 days count from `NetworkDowngradeTime` (20.5): a Team whose cycle invoice never pays keeps `team` for the period `RefreshTeamTransferBalances` granted at its anchor plus the grace, and its 14 days of withholding, and with them DNS's (§12), count from the moment `NetworkTierOf` drops, so day 13 changes nothing for a Team as for Pro (owner decision 523). Only a fall to Community with a hosted log and no credit funding starts storage grace at that time. Uncharged Pro migration and the suspension of storage on credits have separate start times (below).

**Networks that are already hosted (owner decision 1188).** A free or Pro network whose log and files URnetwork's server already holds stays there until the person brings it home, moves it elsewhere or, after a plan's end, until the day in owner decision 1504. The move home is built (owner decision 1593; §11.13.1's moves row, §7.9's downgrade and released rows). The rule that free and Pro networks keep their storage themselves applies to new networks first.

**How the server does it.**

- **The rule reaches new networks only.** The server writes down once that it holds a network's log: before the log's first base or with its first head. Such a network keeps every hosted function and its plan's own storage limit until its person has moved the log home: Pro's limit on Pro, and no limit on Community, as today. A new network whose plan keeps its own storage is refused at its first base (409 `local_store`), and so is one whose plan can't be read.
- **Devices are told.** `QuotaLimits` carries `storage_rule`: `stays` for a log the server still holds, `local_store` for a network that keeps its own, and nothing where the plan itself hosts the storage.
- **No grace before the move.** The server notes when the person's own app finished bringing a network's log home. Neither the plan nor the server's clock ever sets that. The plan-change grace in the transition row below, which ends in deletion, starts, stands and comes due only for a network that was moved so. Its 90 days, or 30 after a chosen downgrade, count from the later of the fall and that moment. Until then no warning goes out and the fall doesn't make the hosted store read-only. A grace written earlier is cleared.
- **If the person pays again** and the log is handed back to URnetwork's server, the move is forgotten. After a later fall the log stays there until it is moved again.
- **A way back that has to wait (owner decisions 1279 and 1284).** While the removal of a repo's old copy on the server is still running, the repo can't come back to its place there. The return waits with the ordinary answer that the store is busy. It doesn't wait for a preservation hold (§21.9): what the hold keeps moves aside (§11.12), and no answer tells of it (owner decision 184).
- **No switch (owner decision 1493, 2026-12-26).** URnetwork never stores files for free networks, so the rule holds from the server's first start and nothing turns it off. An `own_storage` line in an old sidecar.yml is ignored, and the log says so.
- **The end of a move home** is told by the network's own device, whose hand-back of the log api keeps with its tip (§7.9's released row).
- **A network that had a Team or a compute plan (owner decision 1203)** has its hosted storage read-only once its credits ran out (DESIGN-COMPUTE.md §48.11), and its app offers the move home. Only the reserve's 30 days are ever charged, also while the storage waits for its deletion, so no debt builds up that the next top-up would pay first (owner decision 1261). Each network has 30 days from its suspension, warned at 14, 7 and 1 days. **After a plan's end** the days are 90, or 30 where the person ended the plan, counted from when neither a plan nor credit pays (owner decision 1504, 2026-12-26). The server keeps that day in `network_plan_end`. The Owners and Billing admins are told by mail on the day the plan ends and 30, 14, 7 and 1 days before the deletion, or 14, 7 and 1 of the 30. A mail that couldn't be sent, a move under way or a payment on its way moves the day out, never in. Then the repos of files, sessions, mail, saved logins and keys go. The log and the repos with the network's settings stay, so its devices go on working. All of it hangs on `downgrade_grace` (§19.11).

**Tier changes and the store (owner decision 816, amended by CO-125, CO-129, CO-138 and CO-139).** The migration wizard moves between local islands, the store indexer's network store and hosted storage (§11.12). A Community or Pro network uses local stores. At the change a Pro network moves its existing hosted content locally or takes a compute plan to stay hosted. A compute plan or Team uses a hosted store.

```text
upgrade    the first migration seeds the hosted network. Api verifies and adopts the authorization log
           from Genesis before becoming its writer (§7.9). Gates then enforce it (§8.9). Keep unmoved
           repos in use at their source and on the migration bar. Verify the destination before freeing
           the source. The wizard checks the reserve as for any upload.
downgrade  offer the wizard to move onto local stores. A destination holder continues the log from
           api's authenticated tip. On return api verifies the continuation through the adopt route.
           Hosted copies kept on credits stay charged and reserved, whether the plan lapsed or the
           person cancelled. Neither the old 90-day lapse nor the 30-day chosen downgrade clock runs.
           This includes a fall from Team to Pro or Community. A tier change alone deletes no bytes.
transition QD-1933. Only for uncharged hosted content at the Pro change, the first pass that sees
           local Pro with hosted bytes and a hosted log starts a 90-day plan-change grace. Use that
           start in the deletion job id. Warn 30, 7 and 1 days ahead. A late first warning moves the
           end to keep its lead.
           A compute plan restores hosting and clears the grace. Completing migration ends it early.
           Keep the original grace_change_time through Pro renewal and any late warning. A later fall
           to Community starts its own window. Previously charged copies never enter this path.
market     only on a fall to Community with a hosted log and no credit funding, start the grace at
           NetworkDowngradeTime. The 60-second spent pass sets a provisional 90 days. The hourly pass
           sets the kind once within a day from the market's answer (QD-1549). Only a recorded
           customer cancellation makes the grace 30 days. Every other reason, including unknown, keeps the 90
           days (D-QUOTA-18, QD-1680). Warn 7 and 1 days before a chosen downgrade's end, or 30, 7 and
           1 before a lapse's. Keep the first warning's full lead even if it goes out late (§19.4).
           Hosted copies are read-only except for erasure, maintenance and the lapse's bounded mail
           deposits (D-MAIL-20 and D-MAIL-21). The wizard moves mail first. Recheck before deletion.
charge     each hour evs reports the network's logical hosted count, live and retained, including the
           index. Charge kind 7 storage draws GB × 0.05 credits ÷ 730 from the storage reserve. Exclude
           bytes held solely for preservation or awaiting internal cleanup after deletion for billing.
reserve    target GB × 0.05 × 720 ÷ 730 credits. One compute_reserve row per network, kind 2 storage,
           covers 30 days. Fund increases from the grant, purchased credits, then a pay-as-you-go block
           under DESIGN-COMPUTE.md 9.9 and 48.11. Return decreases as credits. Only storage draws this
           reserve, which stays outside available credit, survives expiry and goes last on chargeback
           with the indexer's month. A Team shares one reserve. Local stores require none.
estimate   before an upload, push or copy that adds over one credit to the target, show the estimate
           once. Refuse immediately if the balance cannot fund it.
short      keep what is reserved. Put the network on evs's over-limit list as above. A funded target
           removes it at the next sample. A shortfall alone causes no deletion.
suspend    at compute suspension make hosted storage read-only. Keep reads, downloads, exports, erasure,
           maintenance and the wizard available. Offer Owners and Billing admins a top-up or migration.
           Warn them by mail and on their devices 14, 7 and 1 days before deletion, and name the day in
           `ur compute status` and `ur storage status` all along. The reserve pays for these 30 days.
           Keep the suspension time and warnings through a site loss.
delete     QD-1898. Use the network and compute_account state_time as the deletion id inputs. Under
           the same suspension, at least 30 days later and after the warning leads, recheck
           compute_account before destruction.
           Cancel on top-up or changed suspension. Remove only content repos, all those in the log except
           config. Keep config and its key material, the signed hosted log and head, and the tier. Set the
           hosted count to the logical bytes left. Keep preservation and irreversible-shred rules intact.
           The downgrade grace switch never controls this job. An unverified deadline deletes nothing.
```

**Local stores (owner decision 816; D-QUOTA-16).** A local store's cap is its holder's (§11.13.1): the holder's storage service counts its own store's bytes and, at the cap, refuses what the limit row refuses at the storage limit, payload-adding uploads and pushes, while maintenance, deletes, erasures with their CLOSURE pushes and uploads, and config and mailcfg pushes pass; api's over-limit list, count and usage batches never name a local store. Of 20.4's keys that evs and api's verifier check, the service applies through `QuotaLimits`, read and followed as every local pre-check is (refusing only while `enforced`; owner decision 520), all but those that ration the clusters' shared drives among networks, which bind the hosted store alone: `storage`, `store_weight`, `evs_drops_per_day`, `evs_drop_previews_per_day`, and the closure allowance, floor and pacing and the erasure-push classes (`evs_closure_*`, `evs_erasure_pushes_per_min`); so at its cap a local store takes an erasure's closures with no allowance or turn, its own disk their bound. A drop's own uploads there count on a day of the holder's own, 256 MiB, a quarter of its disk's reserve, whatever api set or answered. A store indexer that is an enclave or a cloud VM holds a local store all the same, counted against no tier: an enclave on a provider's persistent volume costs only its enclave's charges from the compute balance (DESIGN-COMPUTE.md §9; owner decision 816's answers 11 and 12), and a cloud indexer or enclave in the person's own cloud account costs that account alone (20.6; owner decision 817).

**Stored bytes and maintenance at the limit (D-QUOTA-3).**

```text
stored   a hosted repo's bytes are those §11.13's bytes row counts, with no payload reads: ciphertext as stored,
         padding and history included, the search index's files too (§11.14), billed in decimal GB (20.4); a deleted repo counts
         until shredded (§11.12), group mail once (§15.7), and a replaced versionless version's content only until
         the purge deletes it, a minute after its replacement, or while its batch lives when staged (at most 26 h;
         §11.13), the purge moving the count by usage batches, the nightly pass for what only its sweep frees (20.6;
         owner decision 165); a drop's listed content counts through its window until its job deletes it, the
         objects only a hold keeps leaving the count as above, so a held drop reads and bills as finished (owner
         decision 184), and its inline records and packed segments count until a later compaction, unscheduled
         (§11.13; owner decision 247); the team directory counts like any repo, and its reads debit transfer (20.6),
         with no exemption (owner decision 10); a local store's bytes are its holder's, counted against its own cap
         (local stores, above; owner decision 816)
count    taskworker's nightly pass over each repo's prefixes on its metadata cluster (the one its place/ names,
         owner decision 145) and on the segment cluster is the one segment GC makes (§11.13), so one LIST of each
         prefix serves both; a version counts from head windows and log pages while its batch exists, then from
         the parcel or pack that holds it, or, staged versionless content, from the segment evacuation writes for
         it, if any, so a record mid-evacuation counts twice only until its minute's batches are deleted, and the
         next pass corrects it; the pass runs as shard jobs, each replacing its per-network sums for the night in
         Redis {evsn_<night>} (48 h), and a closing job, once every shard of every metadata cluster has reported,
         writes each network's sum, zero for a network with a count and no sums, while a night that some shard
         never finished, or whose sums Redis lost, leaves the old count (owner decision 198); the pass writes an
         absolute count, deltas landing during it are not replayed, and the next pass corrects them; usage
         batches move the count between passes (20.6); §11.13 gives its cost
limit    a local holder applies its own cap. For hosted storage use the reserve and suspension checks
         above. When a hosted network cannot fund the reserve, is suspended or is spent, evs refuses new payload,
         segment uploads and pushes naming a new segment or inline record alike; it accepts maintenance pushes, which
         add no payload (CONSUME, BASE, ERASE, PATH_EPOCH and its maps, DELETE, deletion and restore, EvsReseed), a
         CUT, whose one staged record only replaces its ref's erasure set (§11.12), and re-seed uploads; an erasure's
         CLOSURE push, bound to its ERASE and re-keying existing derived-field chains under §11.12's rekey rule, each
         new chain within Padmé of the one it replaces, with its payload and its ?closure=1 segment uploads, within
         the closure bounds below; and config and mailcfg pushes within §7.9's limits; so a full network can still
         erase and change policy; the search index's heads stop with the content pushes they ride, and its merges,
         roll-ups and builds add payload and wait until the network is under the limit and not spent, search
         answering from its partitions as they stand; removing its files is a deletion, accepted, and the settings
         version that turns it off, a new record, lands once under the limit and not spent (§11.14); accepted bytes
         count and debit as usual; in v0 an erasure frees no stored bytes; from format 2 (v1), deleting versionless
         files adds no payload, so it is accepted at the limit and frees their bytes a minute later, staged ones with
         their batch, and a DROP push (its written checkpoints inline within §11.12's rekey bound, chunk sets
         re-cited, or boundaries removed) is accepted as maintenance, its index rewrites waiting as merges do, one
         whose written checkpoint needs an upload within the drops row below, and a cancel, adding no payload, is
         accepted (§11.13); other ciphertext stays until a later compaction, unscheduled (§11.12; owner
         decision 247)
closure  at the limit and while spent, §11.12's rekey row takes an eraser's ?closure=1 uploads, each at most
         1,088 KiB, one padded §15.7 i/ segment or §11.14 index file (else QuotaRefusal), only within its own
         evs_closure_uploads_per_min (60, fixed, read with a floor of 60), which {sq_} counts per eraser (the
         erasing sidecar, its token's ur_sidecar_id, §11.8), and within its turn of the network's pacing, R being
         evs_closure_uploads_per_s (4): each asking eraser holds a seat, a cell 1/R s wide at the tail of the
         network's seats, good from its instant to the end of its second; a seat is handed out only in a second
         with a free cell, so the network takes at most R uploads a second whatever asks arrive and in whatever
         order; with k erasers asking, each takes one every k/R s; an eraser that misses its seat's second is
         seated again, at once while the second has a free cell and else one round later (owner decision 516);
         past either it answers that upload 429 with retry_after_ms, the pacing's refusal naming
         evs_closure_uploads_per_s with its limit, the uploads the network took in that second and the wait to its
         seat or the next second; {sq_} counts the network's ERASE, CUT and CLOSURE pushes against
         evs_erasure_pushes_per_min (60, fixed, floor 60) only to class them: P0 within it, and past it a push
         queues as P1 and commits (§11.12's push row, §11.13; owner decision 524)
allow    each erasing sidecar has its own evs_closure_bytes_per_day a UTC day (20.4), never below
         evs_closure_bytes_floor whatever a row (20.5), §21 or an unusable value sets; {sq_} counts against it
         that sidecar's closure bytes, each of its ?closure=1 uploads and its CLOSURE pushes' inline records, and
         past it answers that upload or push 429 with retry_after_ms to the next 00:00 UTC, since a CLOSURE whose
         ERASE never follows keeps the replaced version readable; no other sidecar spends it, and no drop does:
         a DROP push writes no CLOSURE and takes no ?closure=1 upload (owner decision 146)
drops    a person whose storage is full makes room by deleting old versions, which must not need room first: at the
         limit, in a downgrade's grace and while spent a repo admin's ?drop=1 upload, a newest version that a drop
         writes again, counts on the network's evs_drop_upload_bytes_per_day a UTC day (20.4) and passes, and past it
         answers 429 with retry_after_ms to the next 00:00 UTC; no eraser's allowance is spent by it, and below the
         limit nothing is counted; at step 5c only a DROP push may name a new segment there, so an ordinary push that
         names a ?drop=1 upload is refused as any is, and §11.13's sweep takes an upload no push names; the allowance
         is no room to store more in: there a DROP's new segments, by their receipts' bytes, may be no larger in all
         than the chains that the heads naming them replace, with an eighth for Padmé and 1 KiB a segment and a head
         beside, or it is refused as payload is; a metadata cluster at §19.9's cohort limit has no such allowance and
         refuses a DROP that uploads 507 CLUSTER_FULL
wait     an allowance covers ⌊allowance / 1,088 KiB⌋ full i/ segment or index file re-keys a UTC day, 60 by
         default and 3 at the floor; an eraser sizes each CLOSURE, with its ERASE, to what remains of its
         allowance (QuotaLimits gives the allowance, and only its own closures spend it), splitting a larger
         erasure into such pairs, since a push adopts an upload only within 24 h (§11.13); the pacing seats each
         asking eraser once every k/R s (~21 min with all 5,000 of a Team's admissions asking, still 69 turns a
         day, above the default allowance's 60 re-keys); so at the floor a backlog re-keying n full segments,
         refused for bytes, commits its last pair within three turns of the ⌈n/3⌉-th 00:00 UTC after the refusal,
         under ⌈n/3⌉ days and three turns however many erasers wait, since none spends another's allowance or
         turns (closure row; §11.12's rekey row), and at once when the network is below the limit and not spent;
         in general an erasure waits as §11.13's wait row bounds it from its rekey objects, its CUT being
         maintenance, and the eraser's device shows the estimate (§5.4's erasure event)
note     §16.8's erasure entry, a new record, waits until the network is below the limit and not spent, the
         committed ERASE standing as the record until then
```

**Refusals** carry `QuotaRefusal`; usage arrives in `UsageBatch`es:

```go
// sidecar/api_quota.go, every leg, no connect type (§4.4, §5.4): QuotaRefusal and QuotaLimits, which
// SidecarApi also decodes in the page Worker; QuotaLimits (Quota.Limits's result, GET /sidecar/limits's body)
// carries the network's effective limits after network_sidecar_limit rows (NetworkSidecarLimits, 20.5), the
// sidecar_abuse: directory_* keys among them, which §16.11's requesting daemons and directory readers apply
// (D-QUOTA-11), so §21.7's tightening reaches them.
// A refusal maps to 402 when a purchase lifts the limit, with x402 terms on api-hosted routes and upgrade:
// true and no terms at evs, which cannot quote them (§11.20), 429 with Retry-After when a
// window resets (server/controller/x402_controller.go:849; server/router/handler_utils.go:604-609),
// else Error{RESOURCE_EXHAUSTED} (§6.5), which over HTTP is 429 with the QuotaRefusal body and no
// Retry-After, or stream quota. QuotaLimits also carries `enforced`, enforce_sidecar_limits's state,
// which local pre-checks follow (20.5, owner decision 520), and among its limits log_local, 1 for a paid
// network whose log is its own devices' (D-TEAM-38) and absent otherwise, which a gate without Postgres reads
// beside api's local_store marker, and the hosted stored_byte_count already
// visible to api-13, so the migration wizard can show the room left (§11.13.1, QD-1581). During a grace
// on uncharged copies, grace_kind and grace_end_time give the Owners' devices the kind and days left. In a lapse
// that a failed payment began (D-QUOTA-18's payment_failed or billing_retry_exhausted), the body also carries
// grace_reason: payment_failed beside these fields, so DESIGN-UI's ST14 can name the payment. It is the network's
// billing, so api gives it only where the caller's person may read GET /subscription/details: an untagged,
// lasting device bound to an active sidecar, of the network's Owner or a Billing admin. Every other caller,
// reason and kind reads no field, an unread role included; agents never see it, since the MCP server leaves it out.
// Hosted reserves and suspension apply independently (20.7). Only suspension starts a deletion clock
// for storage on credits.
// devices_connected, beside concurrent_clients among the limits, says how many devices are connected, and
// first_days_end_time when a new network's lower limits end; either is left out where it did not read.
type QuotaRefusal struct {
	LimitKey     string `json:"limit_key"`
	Limit        int64  `json:"limit"`
	Used         int64  `json:"used"`
	RetryAfterMs uint32 `json:"retry_after_ms"`
	Upgrade      bool   `json:"upgrade"` // a purchase or a higher tier lifts it
	CaseId       string `json:"case_id,omitempty"` // screen_review alone: the review case, a uuid, the refusal
	                                                 // opened or joined (§21.6; owner decision 581)
	UntilMs      int64  `json:"until_ms,omitempty"` // when it ends by itself, the end of a network's first 7 days,
	                                                  // whose lower limits no plan lifts (owner decision 1509)
}

// sidecar/host_quota.go, //go:build !sidecar_http like every host_ file, since no hosted server engine runs in
// the page Worker (§4.4): ServiceHost.Quota (§4.5), implemented by server.
type UsageBatch struct {
	BatchId     connect.Id    // first 16 B of SHA-256(producerInstanceId || windowSeq): the retry identity;
	                          // producerInstanceId is 16 random bytes drawn at process start; a drop job's
	                          // batch: of SHA-256(scanId || cursor range) instead, each cursor after its length
	                          // as 4 bytes big-endian (20.6)
	Producer    string        // "evs", "tlsedge", "mxedge", "smtpedge"; "taskworker" for evacuation's staged
	                          // frees and the drop job's deletes and holds
	WindowStart time.Time     // 60 s windows
	Events      []*UsageEvent // per network and meter: transfer bytes, or a repo's stored-byte delta; at most 1,000
}
type Quota interface {
	Limits(ctx context.Context, networkId connect.Id) (*QuotaLimits, error)
	CountRate(ctx context.Context, networkId connect.Id, keyAmounts map[string]int64, debitId connect.Id) (*QuotaRefusal, error)
	Lease(ctx context.Context, networkId connect.Id, meter string) (QuotaLease, *QuotaRefusal, error)
	ReportUsage(ctx context.Context, batch *UsageBatch) error // every 60 s per producer; idempotent per BatchId (20.6)
	OverLimit(ctx context.Context) (*QuotaOverLimit, error)   // evs, every 5 s: networks over their storage limit, or spent,
	                                                          // including a short reserve or suspension (20.7)
}
type QuotaLease interface {
	Spend(byteCount int64) bool // atomic, no I/O
	Close()                     // settle, release
}
```

**Sentences.** A person who meets a limit reads which one, its number and what lifts it, in the same words at every door: the CLI's error, the apps, DNS, evs, api's routes and a held message. `sidecar.LimitSentence(*QuotaRefusal)` (sidecar/limit_sentence.go) is the one table, by limit_key; a server test holds it to 20.4's keys. A sentence names the limit and numbers, never a network, a name or a path. An app that has the person's language words the refusal's `limit_key` and `limit` itself.

```text
a plan's count     Your network has reached its plan's limit of 5 DNS records.
a plan's rate      Your network has reached its plan's limit of 5 sends a day.
not in the plan    Your network's plan doesn't include groups in access rules.
sidecar_abuse:     Your network has reached the limit of 60 DNS changes an hour.    never "its plan's": every plan has it
team_seats         Your team is using all of its 3 paid seats. An Owner or a Billing admin can add a seat at ur.io.
upgrade: true      + A higher plan lifts this.                                      never on a sidecar_abuse: key
retry_after_ms     + Try again in 2 minutes.                                        rounded up
unknown key        Your network has reached a limit (<key>).
```

**Context history at the storage limit** (owner decision 757; DESIGN-COMPUTE.md §24.10). DESIGN-COMPUTE.md's context history stops leaving the device at 90% of the network's storage and at each member's share, the `compute` block's `history.member_share`, by default all of it for one member and 2/n for n, its nodes' bodies waiting in the device's spool while their headers still leave and its blobs kept by hash and size, so mail and repos keep writing. On Community the network's storage is its holder's cap where one is set, and DESIGN-COMPUTE.md §24.10 states what an uncapped store keeps of these rules (owner decision 816).

**The compute balance** (owner decisions 735, 741, 742, 754, 761, 762, 767, 773, 774; DESIGN-COMPUTE.md §9, §11.13). Beside the transfer balance, and never converting with it, a network holds a prepaid USD compute balance that pays for remote inference, enclaves, but for a cloud enclave in the person's own cloud account, which that cloud bills (owner decision 817), and web searches, each with its own charge, bought with fiat credits and auto-renew, its spend shown per service in all and over the last 30 days; local inference is free and touches it not at all; enclaves take DESIGN-COMPUTE.md §11.13's limits.

### 20.8 Counting sidecar clients (X10)

A top-level no-egress mint requires `strict_exp`. The lifetime declaration affects only the existing session exemption, never whether the client counts as a device (§7.4, §20.8, QD-1699; owner decision 1515).

**Client accounting (QD-1620, QD-1622).** §7.4 counts auth-key clients with API-key clients. A lifetime without egress exempts a top-level client only from the session cap. Client removal frees its sessions.

Owner decision 4: one client per sidecar, a child of the device client in its network, else top-level; one sidecar per device and network (owner decision 23), plus one per agent with its own reach (§5.5). Designs assume enforcement is on.

**A device counts once (owner decision 1515, 2026-12-26, changing 4 and 786).** Only a connected device costs URnetwork anything, so one limit holds, `concurrent_clients`, and sessions and their agents are never counted. A device is one top-level client; everything that runs on it with that client or as its child counts nothing more. The app and a separately signed-in `ur` on one computer are two, unless `ur` was paired with the app and is its child. So where a signed-in app of ours is on the computer, `ur login` offers to use it, as one device; `--separate`, or a yes, makes `ur` a device of its own (owner decision 1545, 2026-12-27). On every Mac, and with the Flatpak on Linux, the app and `ur` are always two devices (owner decision 1231). A device past the limit is refused at sign-in and at its connection, and is told which limit it is, how many are connected and what helps; one that is connected already is never thrown out. A computer in the cloud is refused before it costs anything. A device that closes its connection, as when URnetwork is quit or the device is turned off, gives its place back after 15 seconds, unless it connects again in them. One that went without closing it, or whose connection came in at another of our hosts than the one that keeps its state, counts for up to 5 minutes more. An app whose VPN is off has the sidecar's own connection alone, and isn't counted (owner decision 1652).

| Client | `concurrent_clients` | an Embed plan's create cap, peer valve | counted as a sidecar, refusing nobody |
|---|---|---|---|
| App device client | counts | counts | — |
| Sidecar child of a device client | — (its device counts once) | — | counts |
| A sidecar's forwarding client and its window clients (§18.6; owner decision 197) | exempt | exempt | — (its sidecar counts once) |
| A sidecar's egress windows, minted for its compute tools (owner decision 797) | exempt | exempt | — (its sidecar counts once) |
| Standalone, declared no-egress: a computer with `ur` alone, a computer in the cloud, a browser on ur.io, and a container, virtual machine or OS user enrolled with a key of its own | counts | exempt | counts |
| Standalone, with `ur proxy` or public exits | counts | counts | counts |

**Declaration** (§5.6, §7.7). A sidecar declares no-egress unless `ur proxy` or a public exit is set; the client JWT carries it, so connect needs no query, and window clients inherit it, but for its egress windows. `CreateContract` refuses such clients Public contracts (§8.10).

**Egress windows** (owner decision 797). The window clients `SidecarEgress` mints for a sidecar's compute tools, web fetch's `auto` egress, web search, calendars, connected services and the direct inference path (DESIGN-COMPUTE.md §22.4, §22.7), carry no no-egress claim: api's window mint marks an egress window apart from a bridge window and the JWT carries the mark, so connect needs no query, and such a window may take Public contracts, paid from the network's transfer balance as any Public contract is. It is a child of the sidecar's client, counted with it once as the table's row has it, a public-exit user the free tier's concurrent cap does not count, while the sidecar's own client keeps its declaration and its exemptions from the create cap and the peer list; each window's own claim says what it is, so the refusal stays exact for everything else. Built by the compute plan's track fetch-m13-01 in api's window mint, the JWT and connect's contract gate (server 36aaad9a1, `POST /network/auth-client`'s `egress_window`; sidecar 4606df10, `SidecarEgress` minting its windows so), every other window still inheriting its sidecar's declaration.

**Peer list.** Declared clients get a new peer category, unlisted and without peer subscriptions like isolated clients (server/model/peer_model.go:59-76), which the peer valve's and an Embed plan's create cap's `NOT EXISTS` clauses (20.3) also skip.

**The storage's device gets in at the limit (owner decision 1560, 2026-12-27).** While the computer that holds a network's own storage restarts, another device may take its place, and then nobody reaches the network's log or files. So a client that the count refuses is asked for once more where the sockets registry lists it as serving `evs/store`, marked network. The gate then adds it while the count without it is no more than the limit, and above that, as after a smaller plan, while no other client let in this way is connected. It counts as one, so nobody else gets in until the count is under the limit again. The device registers over HTTPS while its connection is refused, and tries again as soon as the registration stands, then every minute. That it holds the storage is the device's own word, since api can't read a log that stays on the network's devices: a cheat wins one connected device more than the limit, never two, and no data.

**No limit of signed-in devices (owner decisions 1530 and 1539, 2026-12-27).** A network signs in as many devices as it likes, on every plan: the 100 that every plan had is gone, and only `concurrent_clients` counts. A network with more than 100 top-level clients active in 14 days still has no live peer list, but its connected devices count and are held to its plan like any network's: they register unlisted, one entry each, and the gate counts by the size of the sets, never by reading them through. Before, such a network's devices were neither counted nor refused. **A network on an Embed plan stays as it was:** its `network_top_level_client_limit` row caps how many top-level clients it has, and is its limit of connected ones too while its peer list is on; past 100 active devices its connected ones, hosted proxies included, are neither counted nor refused.

Above 100 recently active devices the live list of peers stays off, and Connect says so with a way to Manage devices. Manage devices itself, `ur devices list` and the desktop's menu work at any size: `GET /network/clients?order=recent` lists the connected devices first, then the last signed in, 100 at a time by a cursor, with `search` (a name, a description, the system and model, or a whole client id), `show=connected`, and on the first page the counts. A request looks at 10,000 devices of each part at most: a page may come back short or empty and still go on, and above 10,000 the counts say "at least". Who may read the list is unchanged.

### 20.9 Team billing and abuse limits

**Seats in settings (QD-1786).** `GET /network/team-settings` reports `paid` as the store's and Stripe's seats together and `used` as the members who hold one. For a Team whose plan was made before seats were bought up front (owner decision 929), `paid` is that plan's included seats and `used` its members active in the last 30 days.

**Seats on GitHub's model (owner decisions 911, 922, 929, 930).** A Team's subscription covers its first three seats for $10 a month or $80 a year, one price in every region and store: on Stripe through ur.io, or the three-seat subscription the App Store and Google Play sell, on its store's market as Pro's is. An app shows the price its store gives and sells nothing until the store has the product (owner decision 1123). Each further seat costs $10 a month or $80 a year and is bought on ur.io through Stripe, whatever bills the first three, and a team's seats are the sum. When someone joins, through an invitation or the identity provider (§7.5, §7.6), and every paid seat is taken, the join waits, and the inviting admin, or for a sign-in through the identity provider the team's Owners and Billing admins, is sent to ur.io to add one more seat, which a member whose role holds billing (§7.5's table) approves and Stripe charges at once, prorated to the period's end; a seat stays paid until such a member removes it, which lowers the bill from the next renewal with no refund. If the store's subscription lapses, the Stripe seats keep the team; if every subscription lapses, the network keeps its members and data and takes Community's caps (DESIGN-UI.md Q-UI-47, Q-UI-64), 20.7's downgrade freezing growth beyond them, nothing deleted: what it stores stays readable and is paid from its credits (DESIGN-COMPUTE.md 48.11, CO-139), once those run out it is read-only and kept as long as the network can't move its storage home (owner decision 1203), and paying at any point restores everything. Its Owners and Billing admins are told at the failed payment and on the day the plan ends. A team the stores alone bill has no Stripe subscription, so no overage: its transfer stops at its pooled cap, as Pro's does at its own. So does a Team's that Stripe bills by the year, since its overage is a monthly meter; the page says so at the yearly price. This replaces billing by the members active in the last 30 days (owner decision 515) and the `team_seats` meter. Our checkout adds no tax to a Team's price, as with UR Pro: a Team pays exactly the price shown (owner decision 1289). The checkout for compute does add it (owner decision 1242).

**One page to pay for a Team's first plan (owner decision 1601).** A network has at most one page to pay open for a Team's first plan, beside at most one for a first compute plan. Whoever asks next, on whichever device, for the same term and seats gets the open page again, since the Team pays; for anything else the open page is closed at Stripe first. After a page was paid and before its payment is recorded nothing is sold (`already_subscribed`). Where two are paid all the same, the second Team subscription is cancelled at once and credits nothing, and support decides on the money. The rules stand in DESIGN-COMPUTE.md §48.6.

**A role takes a seat as a join does (the owner, 26 December 2026).** While no seat that renews is free, an Auditor or a Billing admin is given no role that takes one: the change is refused by the same count, with the same `team_seats` refusal in the same words, so the Team adds a seat first. The refusal comes before anything is signed: the device that plans, signs or cosigns a change of roles asks api for the seats, and once more after the person's presence check, and the admin who is asked to approve one reads it there. api holds it at the log's tip, for the statement, its proposal and each cosign, and at the tick that ends a recovery's window. A change that was proposed while a seat was free and would land when none is left therefore changes nothing; it stays open as long as any proposal does and lands with a seat bought or freed by then. A role lowered, and one changed for another that takes a seat too, is never refused for one.

**What the config repo holds is mirrored, seat or none,** since the signed log decides roles (§7.9). A Team past its seats, by one that ended, keeps everyone, shows more held than paid, and takes no join and no such role until it buys or frees seats.

**Refunds (owner decision 1603).** A full refund or a bank's chargeback of a Team's card payment ends at once what that payment paid for, as with Apple and Google. A partial refund and a bank's inquiry change nothing, and a refund of a period that is over ends nothing. The payment of a period, the first or a renewal, ends its seats, their data and its credit line; seats bought inside the period by a payment of their own stay, and with none the plan ends. The payment of seats bought inside a period ends those seats and their share of the month's data. The compute credit the invoice billed is reversed with it, and a chargeback suspends compute until a person has looked, as for any compute purchase. Nobody loses their seat: with fewer seats than people nobody else joins. When the whole payment of a subscription's own period goes back, our server cancels that subscription at Stripe at once, a Pro plan's too (owner decision 1627), so nothing more is charged. A second Pro subscription's refund cancels that one alone, and seats that Stripe sold beside a store's plan are a subscription of their own. Seats bought by a payment of their own stay to the end of the period they were paid for. A refund of seats added to a card plan cancels nothing, since the plan was paid for and goes on. Until such a seat is removed it can't be bought again, since Stripe still bills it; once it is removed there it can. A chargeback that is won gives back the paid time and no renewal: whoever wants the plan again buys it again. The seats come back until the paid period's end, with what they had left of the month's data, or a whole month's where another month of a year runs, and the credit line while the subscription lives; compute credit comes back only after a person's review. An invoice whose payment went back before it was credited is credited nothing. Each refund and each dispute counts once, whichever of Stripe's events or the daily reconciliation finds it. What is stored is kept for the 90 days of a plan that lapsed (owner decision 1504), also when the subscription is cancelled with the refund (`payment_reversed`). A seat bought inside a period is booked as revenue once, as `team_seat`, and a refund leaves the booked amount.

**Pro days under a Team (owner decision 1635).** The days of Pro that were paid for and that a Team's period covers aren't used up: they are added once, after everything the network has paid for and after the Team's end. A further Team month puts them after that month as well. The refund of another payment takes none of them; the refund of the Pro payment takes those it gave.

**Seat rows.** `team_seat` holds one row for each subscription, whatever market bills it, with its seats, its seats from the next period and the period paid for; a Team's paid seats are the sum of the rows in their window. `refunded_seat_count` holds the seats of the running period whose payment went back and which Stripe still bills, so that reading Stripe again doesn't bring them back for nothing; the next period starts it at 0. A Team with a live `team_subscription` and no `team_seat` row for it was made before seats were sold: it keeps its price, its caps and its open joins. `team_seat_grant` makes each month's data once, a yearly plan's month by month and a seat bought inside a period with that period's remaining share. `POST /network/team-seats` takes the seats the person saw, the amount and the proration time of `POST /network/team-seats-quote`, so nobody pays a price they weren't shown; a raise is charged at once or not made, and a lowered count holds from the next renewal. `team_seat_change` holds one open change for each network, and what Stripe holds decides a change that was cut off. A free seat goes to who has waited longest, with no approval, since nothing is charged. A changed role that takes a seat needs a free one too (above), and a Team past its seats locks nobody out: the next join waits instead. A removed seat takes no join while it lasts, since nobody pays for it once the period ends: who joins waits, and is let in as soon as the seat is kept, which costs nothing until then. A plan that ends with its period keeps its next seats' number as Stripe has it, since it can still be renewed there: a seat removed before the cancellation takes nobody, and the seats can't go below the people who hold one. Each change that Stripe made is one event in the network's admin log, as the act of the person who asked for it. Who waits is a member with no access: `POST /network/member-invite-accept` answers `waiting_for_seat` and gives `ur login --invite` no auth key until the person has a seat.

**Post-paid (owner decisions 92, 122).** One Stripe subscription per Team network prices the base, seats (graduated above `included_seats`; meter `team_seats`, formula `last`) and transfer overage at 20.4's `team:` prices, for a Team whose plan was made before seats were sold. A Team made since has the first three seats' price once and the further seats' by quantity, both licensed and bought up front (owner decision 929), and by the month the overage, post-paid. Stripe holds only price ids, in `config/<env>/stripe.yml` as for Pro (server/controller/subscription_stripe_controller.go:64-65), and checkout refuses one whose amount differs. Transfer overage draws a 10 TiB credit line (`grant_kind` `team_credit`) that every draw uses last (D-QUOTA-9), metered as its daily GiB (pre-aggregated daily, `sum`; Meters below) at the data-pack rate, $3 per TiB (config/all/pro.yml:221-222). Settlement pays providers from balance revenue, so the line carries `net_revenue_nano_cents` at that rate, a per-period risk for URnetwork. When a Team pays for compute by usage, meter its pay-as-you-go blocks on that subscription and invoice them with its seats (DESIGN-COMPUTE.md 48.10). Storage only draws credits. A compute plan's period grants Pro and participates as another market in Pro's cycle chain (DESIGN-COMPUTE.md 48.6). `RefreshTeamTransferBalances` writes each period's `team` grant and `team_credit` line at its 00:00:00 UTC anchor for every Team whose subscription is live with no unresolved payment failure, since a cycle's `invoice.paid` arrives at least 72 h into its period: `invoice.paid` writes only the first period, and on a cycle invoice records the renewal's revenue, clears dunning and restores a line a failure ended; `invoice.payment_failed` stops the next grant and ends the current line, so overage refuses at once while included bytes run out, an exhausted line refusing likewise as an empty balance. Exposure per unpaid Team is one period: its base, its seats and up to 10 TiB of line paid out at $3 per TiB (owner decision 514). `team_subscription` (MG6) records each Team's Stripe subscription and customer ids, billing anchor and start: the first `invoice.paid` writes it, `customer.subscription.deleted` ends it, and the hourly reconciler can repair it from Stripe. `RefreshTeamTransferBalances` grants a period only to a Team whose row is live, with no unresolved payment failure, at the row's anchor, and the meter reports, which only such Teams get, take their customer and start from it (owner decision 199).

**Billing mail** (owner decisions 720, 723). A Team's failed-payment mail, which `invoice.payment_failed` owes, its missing-wallet payout notice, which a payout withheld for want of a wallet owes, its epoch earnings email and the USDC payout-sent notice that `bringyourctl payouts usdc-sent-notice` sends go to its Owners and Billing admins, as its payout and subnet wallet notices do, in §7.8's order and bound, never to its owner of record, which has no sign-in (D-TEAM-2): one message per address, a failed-payment or missing-wallet message keyed by its invoice and notice, or its payment, and its address, so resolving an invoice withdraws each, one owed to a member who has since left included, and a payout-sent notice journaled by its payment and address, so a rerun sends none again. Each names the network and says Team where it is one, the name and the team flag read at delivery as §7.8's notices read the name: a Team's failed-payment mail speaks of the Team's subscription, never UR Pro, and tells the reader to switch to the Team at ur.io before updating the payment method, since the billing portal opens for the network the reader is signed in to, and its missing-wallet notice says the Team's payout is withheld and to connect the wallet signed in to the Team. A personal network's go to its owner as before, their copy unchanged, and a Team with no such member that has an address gets none.

**Draw order (D-QUOTA-9).** One comparator orders every draw of a payer's transfer balances and, reversed, every return:

```go
// server/model: the only order of a payer's transfer balances, for escrow, Redis reservations, leases and settlement
func escrowDrawLess(a *escrowTransferBalance, b *escrowTransferBalance) bool // lexicographic on (isCredit, endTime,
                                                                              // startTime, balanceId), false first
```

```text
flag     isCredit is grant_kind IS NOT DISTINCT FROM 'team_credit', which every loader selects into
         escrowTransferBalance (server/model/prober_grant_selection_model.go:24-31); grant_kind is NULL on older
         balances (server/db_migrations.go:9578), and `grant_kind = 'team_credit'` would sort those NULLs after
         the line in an ascending ORDER BY
sites    contract escrow's sort (server/model/subscription_model.go:1782-1796); the Redis admission keyset
         (server/model/subscription_redis_selection.go:377-394) and the zero-byte anchor's read
         (prober_grant_selection_model.go:199-200), each ordered and keyed by the flag first, on a concurrent
         index (network_id, flag, end_time, start_time, balance_id) WHERE active beside today's
         (server/db_migrations.go:9339-9350), so a page stays one index scan; settlement's escrow read
         (subscription_model.go:3967-3987), ordered by all four keys; edge leases and relayed reservations
         (20.6); the deadline close's escrow rows (deadlineEscrowRowsSql,
         server/model/subscription_contract_scheduled_close.go:49-59), the grant exhaustion proof
         (proveRedisGrantExhaustion, subscription_redis_exhaustion.go:179-185) and the zero-escrow contract's
         priority (zeroEscrowContractPriorityInTx, subscription_zero_escrow.go:514), all following escrowDrawLess
         behind escrow_draw_order; before M4, the debit path's LoadDrawOrderBalances orders by the same four keys
         with no gate, identical to escrow's order until a team_credit balance exists (owner decision 522);
         returns in reverse; the spread over large free grants (subscription_redis_selection.go:51-54) never takes
         the line, which carries revenue
E-a      a team_credit balance is drawn only when every other in-window balance of the payer has nothing available
E-b      a settlement keeps bytes in draw order and returns the rest in reverse, so the line pays only for bytes
         beyond the included balances
E-c      each byte the line pays appears once in that day's transfer-overage row (Meters, below)
E-d      a reservation on the line ends as a debit, or returns within its lease: 15 min for a lease's own tokens,
         24 h for carved ones and contracts (server/model/subscription_redis_admission.go:38; owner decision 517), so
         nothing holds the line without a debit
E-e      providers are paid at settlement from the line's net_revenue_nano_cents, the overage rate
```

**Gate (owner decision 92).** Escrow admission runs before every transfer pair (server/model/subscription_model.go:1727-1731). By M6's entry, which freezes the order (D-QUOTA-9; §23.6, §23.8), FS-46 (E-a to E-e) and §22.8's escrow benchmark pass: admission and settlement in this draw order at 2× their Y1 rates on production settings, with p99 admission latency and settlement throughput within 5% of main's baseline and no added Postgres round trip per admission. The benchmark reruns at M6's exit (§22.10). Every site switches to the comparator on sidecar.yml's `escrow_draw_order` gate (§19.11, D-OPS-10), off in main until M6's Gn-out registers MG6's index (§19.7); Team checkout, whose `invoice.paid` writes the first `team_credit` balance (20.5), opens only once every site has reread the gate on (60 s), and the gate never turns off while such a balance is in window, or E-a fails.

**Meters** (taskworker, daily):

```text
seats      the seat model (above) makes seats a licensed quantity, so team_seats goes to Stripe's meter only for a Team
           made before it, and stays a usage row that GET /network/usage shows (owner decision 929)
names      network_service_usage keeps mx, smtp, evs, relay, tls, team_seats and team_transfer_overage.
           Keep compute blocks on the usage subscription under DESIGN-COMPUTE.md 48.10. team_credit_window and
           team_credit_running are the overage's helper rows, which GET /network/usage hides
meters     transfer overage (GiB, sum), with event ingestion
           pre-aggregated daily (event_time_window day; stripe-go v82.5.1 billing_meter.go:24-35): Stripe keeps a
           day's most recently received event per customer, so a re-send replaces and never adds;
           all configured once before M6, since a meter cannot change after creation except its display name
anchor     a Team Checkout session expires in 1 h (expires_at) and sets subscription_data.billing_cycle_anchor
           to the first 00:00:00 UTC after that (the pinned SDK's Checkout takes a timestamp, not
           billing_cycle_anchor_config: checkout_session.go:2486-2490), so periods start at 00:00:00 UTC and
           no UTC day spans two periods
grace      an invoice rule ("has a metered price" and "from a subscription cycle") delays finalization by 72 h,
           Stripe's maximum, for every Team invoice; prices change only at a period boundary, since a mid-period
           change drops grace-period usage
row        stripe_meter_report(network_id, meter, usage_day, version, identifier, value, state, attempts,
           next_time), primary key (network_id, meter, usage_day, version); value is the day's canonical quantity,
           fixed by RollupServiceUsage after the UTC day closes; identifier = SHA-256(network_id || meter ||
           usage_day || version)
overage    RollupServiceUsage derives the transfer overage from the line, so every debit path feeds it and no
           settlement code changes: at each UTC day's close it takes the network's team_credit balances ending
           within 7 d of that day, used = start_balance_byte_count - balance_byte_count; the day's bytes are the
           sum of used now over yesterday's set and today's, less yesterday's stored total, and today's total over
           today's set is stored as team_credit_window; C, the running sum of days' bytes, stored as
           team_credit_running, gives team_transfer_overage = round(C(d) / 2^30) - round(C(d-1) / 2^30), whole
           GiB, so rounding never accumulates; a debit counts on the day the pass first sees it
states     queued -> sending -> sent | uncertain | failed | missed
send       timestamp: the later of 12:00:00 UTC of usage_day and 1 s after the subscription's start, so the
           first, partial day's event lies inside the first period; at most one send in flight per (customer,
           meter), Stripe's limit; the linearization point is Stripe's receipt of the day's newest version
outcomes   200, or a refusal naming a duplicate identifier: sent; any other 4xx: failed, alert; a timeout, 429 or
           5xx: uncertain, re-sent with the same identifier and value with backoff while the day is inside its
           invoice's grace and Stripe's 35-day timestamp window (stripe-go v82.5.1 billing_meterevent.go:16-20)
correct    a changed value is a new version, sent only once every earlier version's outcome is known
missed     a row unsent 6 h before its invoice finalizes alerts billing; one still unsent at finalization is
           missed: unbilled, counted, never added to a later invoice
audit      a daily job compares sent rows with meter event summaries; no re-send depends on a summary
billed     per (network, meter, period), the billed quantity is the sum of its rows' newest values, so no
           outcome order bills a day twice (FS-43)
cost       one daily event per Team and daily meter. Hourly windows would send 24 times as many.
```

**Abuse limits:** 20.4's `sidecar_abuse:` caps and §14.7's send gate (D-QUOTA-7).

### 20.10 Alternatives considered

| Option | Pros | Cons | Verdict |
|---|---|---|---|
| Debit after use, with overdraft | no reservation | negative balances; late refusal | edges and relayed bytes: rejected (owner decision 10's leases and close reports); evs: chosen (owner decision 2) |
| Checkpointed debits on open relayed contracts | debits while open | a write per checkpoint; overshoot still grows with open pairs | rejected: reserve at CreateContract (20.6) |
| Re-send meter events after reading Stripe's summaries | no versioned rows | summaries lag, so a retry past the 24 h dedup window can bill twice | rejected: pre-aggregated daily meters (20.9) |
| Draw the credit line in its own query after escrow | today's order kept | one more Postgres round trip on each admission that reaches the line | rejected: one comparator and index (D-QUOTA-9) |
| A network-wide daily closure byte cap | bounds a network's closure bytes | one eraser's closures spend the others' allowance (owner decision 146) | rejected: per-eraser allowances, with 20.7's equal-turn pacing for rates |
| `network_plan` table | explicit | a second entitlement source (server/model/pro_model.go:15-16) | rejected |
| Keep hosted data free for 90 days on lapse or 30 after cancellation | time to move | unfunded storage | superseded on credits by a paid reserve and a suspension clock (CO-139); taken after all for what is with us when a plan ends (owner decision 1504) |

### 20.11 Decisions proposed

**D-QUOTA-1 (proposed).** Tiers `free` (Community), `pro` and `team` resolve only in pro_model.go from in-window balances (`team` implies `pro`), with per-tier `sidecar:` blocks. *Why:* one entitlement source, Pro's cache and grace.

**D-QUOTA-2 (proposed).** Limits and prices come only from pro.yml, with `network_sidecar_limit` overrides; limits ship dark, local pre-checks too by `QuotaLimits.enforced` (owner decision 520), unusable values refuse only creation, and a missing price withholds its overage (20.5). *Why:* R-QUOTA-5; owner decision 122.

**D-QUOTA-3 (proposed).** Capacity other than storage counts exactly; storage counts nightly from stored object sizes and batch-resident record lengths, moved between passes by usage batches, and at the limit only payload-adding uploads and pushes stop, except re-seeding, an erasure's CLOSURE push and its uploads within the erasing sidecar's own rate, daily allowance (never below its fixed floor; owner decision 146) and equal turn of the network's closure pacing, an upload-free DROP push (D-QUOTA-12), an erasure's CUT (§11.12), and config and mailcfg pushes within §7.9's limits; rates use one atomic Lua script per network (20.7); count hosted copies including those retained on credits, while each holder counts only its local store (D-QUOTA-13). *Why:* exact counts survive Redis loss; stateless evs has no counter to lock (owner decision 2); maintenance and erasure must work in a full network, no eraser can spend another's allowance or turns, and paced closures stay within the HDD sets' rates (20.15).

**D-QUOTA-4 (proposed).** Service contracts escrow nothing; edges bill by lease, relayed sidecar contracts by a reservation at CreateContract settled from close reports, evs by usage batches, all into `service_debit_journal` without payout (20.6). *Why:* one balance view, refusal before overdraft, no per-frame I/O.

**D-QUOTA-5 (proposed).** Refusals are 20.7's `QuotaRefusal`; agents pay only under I-8. *Why:* existing conventions; spending is outward.

**D-QUOTA-6 (amended by CO-130 and CO-139).** Downgrade preserves inbound mail and withholds web hosts only beyond the new quotas after the warning window. Hosted bytes kept on credits stay charged and reserved. Only suspension starts the storage deletion clock (20.7).

**D-QUOTA-7 (proposed).** Abuse limits (`sidecar_abuse:`) are separate from quotas, never sold, equal on every tier and tightened per network by §21; limits derived from a quota grow with it. *Why:* reputation and platform risk do not scale with payment.

**D-QUOTA-8 (proposed).** Taskworker rolls producers' usage into daily `network_service_usage` rows for `GET /network/usage`, invoices and meters; each day's row is sent to a pre-aggregated daily Stripe meter, so a re-send replaces it; and `RefreshTeamTransferBalances` writes each Team period's grant and credit line at its anchor, `invoice.paid` writing only the first (owner decision 514). *Why:* one record for display, billing and reconciliation, and a lost response must never bill twice.

**D-QUOTA-9 (proposed).** One comparator, `escrowDrawLess`, orders every draw and return of transfer balances, with `team_credit` last (20.9). *Why:* owner decision 92 draws the line last; any site with its own order would bill overage while a data pack remains.

**D-QUOTA-10 (proposed).** The search index counts as storage like any evs bytes (§11.14), including replaced heads while their batch lives (owner decision 165), and is shown apart in `ur status`. Deleting its files is accepted at the limit; the settings version that turns it off, its merges, roll-ups and builds wait until the network is under the limit and not spent. *Why:* the bytes are real, and storage is a tier quota counting every stored evs byte (owner decision 10; 20.7's `stored` row); search keeps answering from the partitions as they stand.

**D-QUOTA-11 (proposed).** `sidecar_abuse:` limits directory requests per sidecar (20 pending, 50 a day, 5 a run) and per target (100 pending), applied by the requesting daemon and the directory's readers, since no server sees a request's content (§16.11). Every directory byte counts toward storage, and every download debits transfer (owner decision 10). *Why:* requests reach persons, and spam costs attention, not bytes.

**D-QUOTA-12 (proposed).** A drop frees bytes as its job deletes them or moves them to held, counted once by usage batch; at the limit it is a maintenance push, and what it uploads, the newest versions it keeps, passes within a daily allowance of the network's own; its cancel always is one, and never counts against `evs_drops_per_day`. *Why:* owner decisions 10, 173 and 184; freeing space must not need space, and any repo admin may cancel through the window (owner decision 183).

**D-QUOTA-13 (amended by CO-125, CO-139).** Community and Pro use islands or their own network store, with a local cap set by the holder. Api measures no local bytes. Hosted copies retained on credits remain in the hosted count and reserve.

**D-QUOTA-14 (amended by CO-139, QD-1898).** Move by verified migration (20.7). A top-up stops deletion. After 30 days of suspension and the required warnings delete only content repos. Retain config and the hosted log, keep the tier and count remaining bytes.

**D-QUOTA-15 (proposed).** A device's traffic to its store's holder over `evs/store`, and a paired device's to another island, mail read live from the receiver included (owner decision 816's answers 19 and 25), is its network's sidecar↔sidecar traffic: relayed, it is reserved at CreateContract and debited from close reports; on a direct path it debits nothing; a local store sends no usage batch, and its reads debit no hosted download (20.6). *Why:* owner decision 10's relayed bytes, and owner decision 816 keeps the store off URnetwork's servers, so only relays carry its bytes.

**D-QUOTA-16 (proposed).** A local store's holder refuses at its cap what 20.7's limit row refuses at the storage limit, passing maintenance, deletes, erasures with their closures and config pushes, and applies, through `QuotaLimits` as local pre-checks do, every key evs and api's verifier check but those that ration the clusters' shared drives among networks: `storage`, `store_weight`, the drop rates, and the closure allowance, floor, pacing and erasure-push classes (20.7). *Why:* owner decision 816's cap; the evs code is one path, so the holder keeps every rule a store's devices see, while the allowance, pacing and weights exist to share the clusters (owner decision 146; 20.15), which a holder's disk does not.

**D-QUOTA-17 (owner decision 816, answer 14, amended by CO-139).** A lapse on its own does not start a free mail grace for storage on credits. Use the hosted balance while funded. At suspension the store refuses new payload, mail deposits included.

**D-QUOTA-18 (adopted by the owner 2026-12-02, QD-1680).** A fall to Community is a chosen downgrade only when the market records the customer's own cancellation, Stripe's `cancel_at_period_end` or `cancellation_details.reason` `cancellation_requested`, the App Store's `expirationIntent` 1, Google Play's `userInitiatedCancellation`, and a lapse otherwise, a reason the market cannot give included. Market cancellation reasons remain historical facts. A suspension's timestamp alone starts 20.7's deletion clock for storage on credits.

**D-QUOTA-19 (owner decision 816, answer 22, amended by CO-139).** No former plan limit supplies a mail allowance on credits. Keep the regular mail caps, over-limit checks and suspension state.

### 20.12 Open questions

**Q-QUOTA-1.** [X16] Which tier numbers, and what shape of Team price? **Decided by owner 2026-11-03 (owner decision 27):** (b), PLAN's quotas and 20.4's Team price, overage only on transfer and storage, and replies-only (UI:76-78) dropped as unenforceable on ciphertext. **Decided by owner 2026-11-04 (owner decision 122):** (a), existing rates: transfer at the data-pack rate ($3 per TiB), storage per GiB-month from §19.6's cost per usable TB of the decided hardware (owner decisions 136-139), reviewed yearly (20.9); so storage counts in GiB (20.13). **Amended by owner 2026-11-25 (owner decision 911):** the plans are Community, Pro and Team: storage 100 MB on Community and 100 GB on Pro, each paid Team seat adding about Pro's caps, pooled, per-use addresses with no cap or daily limit, and Enterprise named as custom services (20.4). **Amended by owner 2026-11-26 (owner decisions 922, 929, 930):** Team's first three seats cost $10 a month or $80 a year together and each further seat the same, one price in every region, bought up front and kept until removed (20.9). **Amended by CO-125, CO-129, CO-138 and CO-139.** Community and Pro use local stores. Hosted storage on Compute plans and Team costs 0.05 credits per logical GB-month, charged hourly, with no storage overage meter. CO-129's further answer, no included GB and no free keep on credits, no longer holds (20.4, 20.7, 20.9). **Amended by owner 2026-12-25 (owner decision 1341):** Pro includes 10 GB of storage with us without credit, and a Team 10 GB for each paid seat, as one pool; every compute plan includes UR Pro and so its 10 GB (owner decisions 1365 and 1386). Only what a network holds above them is charged. **Amended by owner 2026-12-26 (owner decision 1504):** once neither a plan nor credit pays, what is stored with us is deleted 90 days after the plan's end, or 30 after a downgrade that the person chose. *Residual:* none.

**Q-QUOTA-2.** [X11] What does "all of these count towards transfer balance" (PLAN.md:353) mean mechanically? **Decided by owner 2026-11-03 (owner decision 10):** (a), traffic bytes count; storage, sends, entries and endpoints are quotas (20.6). *Residual:* none.

**Q-QUOTA-3.** How is Team overage billed, and when are providers paid? **Decided by owner 2026-11-03 (owner decision 92):** (a), post-paid Stripe meters invoiced monthly, with a credit line drawn last so settlement pays providers at once (20.9). *Residual:* **Closed by peer review 2026-11-04:** 20.9's draw order (D-QUOTA-9) puts the credit line last on every draw and reverses it on every return, under invariants E-a to E-e (FS-46); with the benchmark (p99 within 5% at 2× year one, no added Postgres round trip), it gates M6's entry (§22.8).

**Q-QUOTA-4.** [X10] Cross-cutting (Q-CORE-2). How do sidecar clients count? **Decided by owner 2026-11-03 (owner decision 4):** (b), 20.8's rule. *Residual:* none.

**Q-QUOTA-5.** Cross-cutting (Q-PROTO-3, D-ACL-10). Who pays for cross-network share traffic? **Decided by owner 2026-11-03 (owner decision 11):** (a), the dialing network, by Public's source-pays escrow, outside the egress index (20.6). *Residual:* none.

**Q-QUOTA-6.** Cross-cutting (§6, §17). Do relayed same-network sidecar bytes count (D-PROTO-10)? **Decided by owner 2026-11-03 (owner decision 10):** (a), reserved at CreateContract and debited by close report from M2 (20.6, §23.4). *Residual:* none.

### 20.13 Departures from PLAN.md

- **PLAN.md:350, :356-358.** Team gains seats; transfer has overage, hosted storage draws compute credits; sends, entries and endpoints are hard caps (Q-QUOTA-1).
- **PLAN.md:353, :359.** Capacity is not converted to bytes, and after C3 direct P2P bytes between same-network sidecars do not count (Q-QUOTA-2, Q-QUOTA-6).
- **PLAN.md:350, :355.** Team's first three seats together and each further seat cost $10 a month or $80 a year. Storage follows 20.7, amending owner decisions 911 and 922 on this point.
- **PLAN.md:355.** Hosted storage uses GB-months at 0.05 credits. A local cap remains a device setting.
- **PLAN.md:355.** Local stores are unbounded unless their holder sets a cap (owner decision 816, 20.4).
- **Not PLAN.md.** sidecar/design/pitch5.html:849's "Agents are never metered" changes: agents' bytes are debited (Q-QUOTA-2).

### 20.14 Interfaces

- **Provides:** `NetworkTierOf`, `ProConfig.TierFor`, `NetworkSidecarLimits`; `ServiceHost.Quota`, `UsageBatch`, and every leg's `QuotaRefusal` and `QuotaLimits`, `grace_end_time` among them; 20.4's limits and prices; the stored-byte count; usage rollups; 20.8's counting; `escrowDrawLess`; Team checkout and meters; 20.7's tier changes, a lapse's and a chosen downgrade's graces with their kinds, warnings, mail rule and deletion, and which keys a local store applies (owner decision 816); that a cloud indexer or enclave is the customer's cloud's to bill (owner decision 817).
- **Consumes:** §4 `ServiceHost`, C9; §5.6, §7.7 the declaration; §6 modes, stream codes, Hello's requester bit; §7 Team tables, deltas, admissions, and §7.9's adoption of a migrated log at an upgrade and its holder's continuation at a downgrade; §8 grant activation, contract gate, `acl_*` checks; §9 `ValidateListen` and `evs/store`; §11.13 usage batches (the purge's, evacuation's and drop job's frees included), the nightly pass and fair share; §11.13.1's local stores and caps; §11.12's migrations and shreds; §11.14's index files; §12 entry counts; §13-§15 leases; §16 approvals; §18's `storage` event; §19.4's grace pass; §19.6's cost per usable TB; §21 overrides; server/model/subscription_redis_admission.go's reservations.
- **Subprotocol messages:** none new; reuses `Error{RESOURCE_EXHAUSTED}` (§6.5), the stream codes and topic `team` (§6.8), whose version is the authorization log position, so a limit change raises none and reaches clients at the hourly resync.
- **API routes:** `GET /network/usage` (Network, read roles: `QuotaLimits`, `stored_byte_count` and `storage_over`, the hosted store's alone, a local store's bytes showing in `ur storage status` (§11.13.1), `spent`, and day rows `{usage_day, meter, quantity}` for up to 13 months, paged, the overage's helper meters hidden); `GET /sidecar/limits` (Client; `QuotaLimits`, with `enforced`, for local pre-checks, which refuse only while it is true; owner decision 520; and `grace_kind` and `grace_end_time` in a grace, owner decision 816; and to an Owner's or Admin's device that asks with `team_seats`, the paid seats that renew and those held, 20.9); `GET /network/team-billing`, `POST /network/team-checkout`, `POST /network/team-seats-quote` and `POST /network/team-seats` (Network, Owner or Billing admin; 20.9; owner decision 929), which `ur admin team` reaches with a one-command admin token of the `all` scope, spent before Stripe is asked, so a repeat answers the first answer and charges nothing. The seats' three routes refuse an API key and a connected app's token, whatever their scopes: a seat is charged at once, so only a person buys it. `POST /network/team-create` takes no such token: it can't be undone, so it stays the Owner's own act on ur.io or in an app, and `ur` prints the link. Internal, on §8.9's `/internal/gate/` surface under each service's own credential, all off the inline path and cached (I-12): read a network's limits; read the over-limit list, spent networks and those in a downgrade's grace apart; post a usage batch; read a payer's draw-ordered balances with credit; mark a network spent. `CountRate` and reservations go straight to Redis through `ServiceHost.Redis`. `quotahost.NewApiQuota` serves evs, gkm, sockets, tlsedge and mxedge, and api, connect and taskworker keep `NewLocalQuota`; in a Postgres outage batches retry and drop as 20.6 states, and the lists go stale.
- **Who reads a Community network's charges and spending (owner decision 1584):** a device whose approval our servers can't see reads them where the owner's own sign-in brought it, since whoever has that sign-in reads them on ur.io. Removing the device, or ending its sign-in, ends the reading at once.
- **Tables** (api; additive; §2.8 api-13):

```text
table or key                                                             kept
transfer_balance.tier varchar(16) NULL                                   with its balance
transfer_balance index (network_id, (grant_kind IS NOT DISTINCT FROM     with the table; built concurrently
  'team_credit'), end_time, start_time, balance_id) WHERE active
network_sidecar_limit(network_id, limit_key, limit_value, reason)        until lifted
network_quota_state(network_id, stored_byte_count, storage_over,         until its network is deleted
  spent_time, grace_kind varchar(8) NULL, grace_end_time NULL,           grace fields only until the
  grace_change_time NULL, grace_warned_lead_days NULL,                   applicable grace ends
  grace_warned_time NULL, grace_reason varchar(16) NULL)
  grace_reason is payment_failed in a lapse whose market said so,
  written with the kind and NULL for every other reason (20.7).
  Market falls use NetworkDowngradeTime. The 60-second spent pass
  starts a provisional 90 days and the hourly pass shortens this
  to 30 only for a chosen downgrade (QD-1549, D-QUOTA-18).
  Pro's plan change uses grace_change_time throughout (QD-1933).
  In both cases only a late first warning extends the end to give
  its full lead. Neither grace controls storage on credits.
network_plan_end(network_id, plan_end_time NULL, chosen NULL,            until a plan runs again, the
  unpaid_time NULL)                                                      network stores nothing with us,
  The day the last plan ended, whether the person ended it, and since    or it is deleted
  when neither a plan nor credit pays (owner decision 1504). In a
  group of its own. network_plan_end_deletion and network_plan_end_notice
  hold the day of the deletion and the mails that told it.
network_service_usage(network_id, usage_day, meter, quantity)            13 months
service_debit_journal(usage_id, balance_id, meter, debit_byte_count,     deleted once applied, with
  batch_id, applied); usage_id: a relayed row's contract_id, a batch     transfer_debit_journal's delete guard
  row's the first 16 B of SHA-256(batch_id || network_id || meter ||     (server/db_transfer_debit_journal.go:3-6);
  balance_id)                                                            its batch's id lives 24 h
service_usage_batch(batch_id PK, producer, window_start, applied_time)   24 h
stripe_meter_report(network_id, meter, usage_day, version, identifier,   13 months
  value, state, attempts, next_time)
team_subscription(network_id, subscription_id, customer_id,              until its network is deleted
  anchor_time, start_time, end_time NULL)
Redis {sq_<network_id>}: rates, and each erasing sidecar's closure       48 h
  uploads a minute and closure bytes a UTC day; the closure pacing's
  seats: each asking eraser's seat, the tail, the second's count and
  the network's clock (20.7); connected_sidecar, every admitted marked
  client by its expiry ms, which the connect gate's one script counts
  and adds (20.7); verified, network_verified as 0 or 1                  60 s
  (§21.7)
```

- **Services and config:** the 20.4 keys in pro.yml; sidecar.yml's `escrow_draw_order` gate (§19.11, 20.9); Team price ids in `config/<env>/stripe.yml`, a further seat's a licensed monthly price; the overage meter, created once before M6; a Stripe invoice-finalization rule (72 h, metered subscription-cycle invoices); `POST /network/team-checkout`'s 1 h session with `subscription_data.billing_cycle_anchor` at 00:00:00 UTC (20.9); taskworker jobs `RefreshTeamTransferBalances`, `RollupServiceUsage`, `ReportStripeMeters`, `ReconcileSidecarCounters`, `FlushServiceDebits` and the 60 s spent pass, the last two in the production workload profile only, and §19.4's hourly `DowngradeGracePass` behind sidecar.yml's `downgrade_grace` (§19.11).
- **Assumptions about other sections:** §14 and §15 bill by lease. §7.5's Team routes check `NetworkTierOf`; §7 carries the declaration in the client JWT and bounds admissions by `config_admissions`, with no member-device cap (§7.9; owner decision 144). §11.13 derives pack and parcel ids from their bytes, and its nightly pass lists each repo's prefixes for 20.7's count and deletes a pack or parcel whose every record a newer container's entries name; held-only objects and such containers never count, as FI-13(c) and FS-60 check; its fair share weighs networks by `store_weight`. §18.10's excluded list names the `host_` files, as §4.4 does. §2.8's api-13 and §19.7's migration groups carry these tables (`service_usage_batch` in MG2; the `team_credit` index, built concurrently, in MG6, pending under `sidecar_pending` from M4's dark build until M6's Gn-out registers it, the comparator's `escrow_draw_order` gate off in main until then; §19.7, §23.4, D-PHASE-7). FS-46 and 20.9's benchmark gate M6's entry in §22.8, §22.10, §23.6 and §23.8; FI-13(a) and FS-44 cover 20.6's 10-min drop; FS-47 covers 20.7's closure bounds (an ERASE or CLOSURE push past the network's rate committing as P1; 429 for an eraser's closure uploads past its own rate or turn and for its bytes past its own allowance, another eraser's passing; k erasers asking each served every k/4 s, none starved, the network at most 4 a second; no row below the floor or changing the pacing) and the waiting `erasure` entry; §11.12, §11.13 and §11.20 cite 20.7's allowance, pacing and 429, and §11.13 and §15.7 its wait at the floor, stated from an erasure's closure bytes, not per message (FS-112). §11.13's purge and evacuation report the versionless content they free, as 20.6 says and FS-71 tests, and its drop job the seg/ objects it deletes or holds, once, as FS-90 and FS-92 test; §11.8 answers a drop past `evs_drops_per_day` 429, never a cancel; §16.11's daemons and readers apply 20.4's `directory_*` keys, read through `QuotaLimits`; §11.14's files count as any file (D-QUOTA-10). For owner decision 816: §7.9 adopts a migrated log at an upgrade's first migration, appends nothing at api from a downgrade, its destination's holder continuing from api's tip, takes that log back through the adopt route at a payment or upgrade inside a grace (D-TEAM-36; answer 20), and keeps no projection for a Community network, so §7.8's exchange scopes no hosted repo for one outside a grace; §11.13.1's storage service refuses at its cap as 20.7's limit row does and applies the keys D-QUOTA-16 names, through `QuotaLimits`, and the holder's verifier `config_admissions`, `acl_*` and §7.9's append limits; §11.12's wizard shows a hosted destination's room and skips a repo that does not fit, and a migration back up inside a grace meets the hosted copies it left; §18 raises its `storage` event from `grace_kind` and `grace_end_time` at 30, 7 and 1 days for a lapse and 7 and 1 for a chosen downgrade; §19.4's grace pass reads each fall's kind from the market through the calls subscription details already makes (server/controller/subscription_details_controller.go), warns and deletes as 20.7 says; evs takes a lapsed network's mail deposits within the over-limit list's room, and §15 delivers into the hosted mail repos while a lapse lasts (D-MAIL-20); DESIGN-COMPUTE.md §24.10 restates context history's caps for local stores; §22 tests both graces (each kind's test from each market's reason, an unknown read as a lapse, read-only with the switch off, each warning once, a lapse's mail taken within its room and a chosen downgrade's refused, the deletion, a hold, paying or upgrading inside either, the log taken back, and a site loss inside either), a cap's refusals and passes, a migration past the hosted limit, and a holder's and paired devices' relayed and direct traffic. For owner decision 817, DESIGN-COMPUTE.md §11 and §18 keep a cloud indexer's and enclave's costs in the customer's cloud account, with no charge to the compute or transfer balance.

### 20.15 Risks

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Ranking `team_credit` last slows escrow on the hot path | Medium | High | 20.9's gate; one index keeps each keyset page one scan |
| Redis loss over-admits leases, relayed reservations and rates, or reservations confuse the contract reconciler | Medium | Medium | lease size; grants that shrink near zero; own namespace; nightly reconcile; FS-45 |
| Soft evs limits overshoot by about a minute | Medium | Low | 5 s over-limit reads; 20.7's nightly count; batch-resident bytes from head windows until each hourly evacuation deletes their batch |
| Closure bytes land on both clusters: each `?closure=1` upload is one HDD PUT, up to two writes on each of its set's 16 drives (136 KiB shards, cmd/erasure-coding.go:121-131, past §11.3's 128 KiB inline bound), and CLOSURE pushes' inline records and staged index files ride their NVMe batch until evacuation moves or drops them; unpaced, an eraser could spend its day's 64 MiB in a minute, 5,000 uploads a second for a Team's 5,000 erasers, 12-20× the HDD sets' ~8,000-12,800 drive operations a second (§19.6), though that day's ~312.5 GiB averages ~3.5 a second, ~1%; on NVMe, CLOSURE pushes within the network's 60 a minute are P0, at most ~0.3 MiB a second a drive a network (under 2% of a set's 0.8 DWPD), which §11.13's budget does not bound across networks (owner decision 186), and P1 past it, inside §11.13's budget | Low | Medium | 20.7's pacing: at most 4 uploads a second a network (~1-1.6% of the HDD sets) in equal turns, so no eraser starves another and each of 5,000 asking still gets 69 turns a day; at the floor, n full re-keys wait under ⌈n/3⌉ days and three turns, their entries openable meanwhile, and none waits below the limit (owner decision 146) |
| A hosted network's closure bytes scale with its erasers, not its live admissions: §7.9 exempts revocations, so a day's erasers reach its admissions plus that day's admission statements, and in v0 every closure byte stays stored past the limit: ~31 GiB a day for a Pro network's 500 erasers (~156 GiB with churn to 2,500), ~312.5 GiB for a Team's 5,000 (with churn, pacing caps its uploads at ~358 GiB); a Community network's land on its own holder's disk, which no allowance paces (D-QUOTA-16; owner decision 816) | Low | Medium | each erasure re-keys only its entry's chains, so growth ends with the network's entries; §21.7 tightens the allowance to its 4 MiB floor (~2 GiB a day for 500 erasers) and the network's admission statements; v1's compaction frees erased ciphertext, and format 2's index rewrites free their replaced versions a minute later, staged ones with their batch |
| The search index, on by default, uses storage: ~15-30% of the text it indexes (~5-15% of a mailbox's stored bytes, ~20-40% of a record repo's), plus replaced heads for up to 26 h | Certain | Low | `ur status` shows its share; repo admins turn it off; deleting its files is accepted at the limit (D-QUOTA-10) |
| A declared sidecar gets VPN egress | Low | High | CreateContract refusal; §22 test |
| A team whose every subscription lapsed runs out of credits for what it stores | Medium | Medium | its Owners and Billing admins told at the failed payment and on the day the plan ends; what it stores becomes read-only, and is deleted after 90 days, or after 30 where the Team ended the plan, with several mails before (owner decision 1504); paying restores everything (20.7); Team's routes refuse outside the tier (§7.5) |
| A join waits on a seat no admin approves | Medium | Low | the invite names who approves; the waiting join shows in the Team's seats, to the admin who invited it as their own (owner decision 929) |
| An uncharged market grace ends with hosted content its network meant to keep, which the grace pass deletes (owner decision 816) | Medium | High | read-only for 90 days after a lapse and 30 after a chosen downgrade, with the bar's countdown on the Owners' devices; warnings at 30, 7 and 1 days for a lapse and 7 and 1 for a chosen downgrade, by mail and on devices, a Team's Billing admins mailed too; paying or upgrading at any point deletes nothing; a preservation hold stops the shreds (§21.9); ~2.5 TiB of reads in 30 days and ~7.4 TiB in 90 even while spent (20.7); `ur storage export` (§11.12) |
| Uncharged copies grow during a market lapse as bounded mail deposits continue | Certain | Low | read-only from the fall but for a lapse's mail, bounded by the room it had while paying (D-QUOTA-19); deleted at the grace's end; a renewal bills again |
| An uncharged market lapse is read as a chosen downgrade and gets 30 days | Low | High | only a cancellation the market records as the customer's reads as chosen, an unknown as a lapse, read once and kept (D-QUOTA-18); the warnings name the date |
| An upgrade's local stores pass the hosted limit, so a migration cannot move them whole | Medium | Low | the wizard's inventory shows the room; a repo that does not fit stays in its source, on the bar; Team's overage to 2 TiB (20.7) |
| Storage priced at §19.6's cost per usable TB recovers ~60% of cost: at 70% fill and 15% overhead, ~310 of the HDDs' 512 TB holds data (owner decision 116), and each next metadata cluster (owner decision 145) adds cost without HDD space | Medium | Low | yearly review from §19.6's current hardware (owner decision 122); Team-only, ≤2 TiB a network |

### 20.16 Phasing

- **v0 (personal networks):** free and pro tiers, `sidecar:` blocks, overrides, counters, refusals and 20.8 (M1); the debit path, leases, usage batches, relayed reservations and the nightly stored count with maintenance at the limit, the per-eraser closure allowance and the network's closure pacing (M2; FS-44, FS-45, FS-47); C9 lease spending by tlsedge (M5), mxedge (M7) and smtpedge with the `smtp_*` quotas (M9, owner decision 35); usage rollups (§23.4); at M2, with §11.12's migrations, Community's hosted zero, 20.7's tier changes, a lapse's and a chosen downgrade's graces with §19.4's pass, their kinds and warnings, and a lapse's mail rule, and the local stores rule (owner decision 816's answer 17); holder traffic over `evs/store` and paired devices' traffic as relayed sidecar bytes at M5, with the network store and pairing; the grace's countdown on the apps' bar at M8, beside the cloud wizard, whose resources the customer's cloud bills (owner decision 817).
- **v1 (Team at M6, format 2 at M10):** D-QUOTA-9's comparator, index and 20.9's benchmark harness, built dark in M4 (§23.4), its index pending in MG6 until M6's Gn-out (§19.7; 20.9's gate), so M6's entry runs that benchmark and FS-46 on built code; then the `team` tier and its prices, seats, checkout, meters, credit line, downgrade jobs, a lapsed Team's storage grace (20.7) and share escrow, the seat model built, the conversion in place too, and Team's three seats for $10 waiting for the owner's Stripe prices, the store's subscription and the pooled per-seat quotas decided ahead of their code (owner decisions 911, 922, 929, 930, 934); 5,000 `config_admissions` with no member-device cap (owner decision 144); the team directory's request limits and accounting at M6 (D-QUOTA-11), its card cap with cards at M10 (D-PHASE-11); at M10 (owner decision 169), with storage format 2, the search index counting as storage (§11.14), versionless content's counting and freeing (20.6, §11.13), the drop's rates, `limit` rule and freed-byte reports (D-QUOTA-12), freeing nothing until §19.11's `drop` gate turns on (D-PHASE-12), and remote search's relayed bytes, accounted like any peer's (owner decision 609), which add no counter or tier key (20.6).
- **Later:** [auto-recharge](DESIGN-DEFER.md#quota-auto-recharge) of Community and Pro data packs (Team is post-paid), [invoicing above 25 seats](DESIGN-DEFER.md#quota-invoicing-above-25-seats), [the assurance stage](DESIGN-DEFER.md#phase-rs3-assurance-stage) (§23.4).
- **Deferred:** DESIGN-DEFER.md holds an entry for each Later item, linked above, for [this section's v1 set](DESIGN-DEFER.md#quota-v1), and for [the retuning of taskworker's financial claim shares](DESIGN-DEFER.md#quota-financial-claim-shares) that 20.6's flush row leaves until service debits carry production volume (owner decisions 521, 587).
