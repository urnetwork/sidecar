### mail-destination-routing: Destination routing on a routed IPv6 block
Stage: Later, if a routed IPv6 block is obtained
- **Deferred:** Routing inbound mail by destination address, which would restore a fallback for senders that send no SNI (owner decision 34; §15.17).
- **Why:** The owner's constraint (owner decision 34): "There are no dedicated ipv4 or ipv6 options currently."
- **Launch instead:** Inbound routing is SNI and DANE only, on the shared lb addresses. M7's census measures which senders send no SNI, and the owner accepts that loss before the burner launch (D-MAIL-9).
- **Lost:** Mail from senders that send no SNI is not delivered; the census sizes it.
- **Dark in code:** Nothing is built.
- **Held:** Nothing: no task or track waits on it.
- **To bring back:** A routed IPv6 block from the transit provider, then per-network addresses in §12's records and a route in mxedge.

### mail-team-burners: Team burners
Stage: Later
- **Deferred:** Burner addresses for Team networks, named in §15.17's Later row. It has no D- item, task or FS row.
- **Why:** DESIGN.md gives no reason beyond the Later row. BS1, the burner launch, is on personal networks.
- **Launch instead:** Burners on personal networks from M8, replies from M9. Team networks get admin, id, group and agent addresses, and scopes. A personal network converted into a team in place keeps its burners as its first Owner's, receiving and replying as before (owner decision 854).
- **Lost:** A team member has no burner under the team's network.
- **Dark in code:** Nothing is built.
- **Held:** Nothing: no task or track waits on it.
- **To bring back:** A design for who owns a team burner, where its vault entry lives, and how §21's limits count it.

### mail-edge-reputation: Edge reputation from receiver verdicts
Stage: Later
- **Deferred:** Scoring senders at the edge from receivers' verdicts, named in §15.17's Later row. It has no D- item, task or FS row.
- **Why:** DESIGN.md gives no reason beyond the Later row.
- **Launch instead:** mxedge's banner rejects only a commercial feed's botnet and exploit listings and passes other listings on to the receiver (§15.4); the receiver's device verifies SPF, DKIM, DMARC and ARC and scores each message itself (§15.5).
- **Lost:** What one receiver learns about a sender does not protect another.
- **Dark in code:** Nothing is built.
- **Held:** Nothing: no task or track waits on it.
- **To bring back:** A design for what a receiver reports, since a verdict is new server-visible metadata and needs a §2.8 row first.

### mail-named-credentials: Several named mail credentials per network
Stage: Later
- **Deferred:** Several named verifiers per network for IMAP and submission, each made and revoked on its own as app passwords are, with `ur mail credential ls` and `rm` (owner decision 442's option 4; QD-859; §15.10).
- **Why:** Owner decision 442 takes option 1 now and option 4 later.
- **Launch instead:** One credential per network. `ur mail credential` shows its secret once, and the daemon keeps only a verifier.
- **Lost:** A person with two mail clients saves the secret when it is shown, or makes a new one and enters it in each client. One client's credential cannot be revoked alone.
- **Dark in code:** Nothing is built.
- **Held:** Nothing: no task or track waits on it.
- **To bring back:** A list of named verifiers in the network's keychain, the two commands, and LOGIN's constant-time compare over every verifier.

### mail-v1: §15's v1 set
Stage: v1 (M7, M8, M10)
- **Deferred:** §15.17's v1 rows. Team (owner decisions 33, 58, 98, 150): network-scope mail indexers, direct MX and strict mode from M7, scopes from M8. M10 (owner decision 169): mail search (D-MAIL-16), IMAP SEARCH on the engine, and phones' remote search over mail.
- **Why:** Team ships at M6 and search at M10.
- **Launch instead:** v0: the platform listener at M5, network mail at M7, burners and IMAP at M8, sending at M9.
- **Lost:** Until those milestones: a team's shared receivers and strict mode, and search over mail.
- **Dark in code:** Built in the same run on the `sidecar` branches.
- **Held:** Nothing.
- **To bring back:** Nothing to bring back: each ships when its milestone's gate passes (§23.6).

### mail-community-receiver-gate: A gate on a Community network's `smtp/25/mx` listeners
Stage: Later
- **Deferred:** On a Community network, sockets' `ValidateListen` and §12's `/dns/key-record` would accept a client's `smtp/25/mx` registration and mail-host key only while no other client of the network listens there (D-MAIL-17; §15.4, §15.17).
- **Why:** Owner decision 816 has gates check only that both ends are a Community network's clients, and its answer 23 keeps no receiver row at api. A gate on the live listener set goes beyond that rule, so it waits for the owner.
- **Launch instead:** Devices hold themselves to the one-receiver rule and its race order, the serving receiver first and then the lower `sidecar_id` (§9.6, D-SOCK-22). §12 notifies owners of every mail-host key, and devices raise `mail_receiver_alarm` while the listeners list shows two devices of the network on `smtp/25/mx`.
- **Lost:** A modified client of a Community network can register on `smtp/25/mx`, take inbound mail in transit and keep an honest receiver from starting, until the alarms it raises lead to its revocation.
- **Dark in code:** Nothing is built.
- **Held:** Nothing: no task or track waits on it.
- **To bring back:** The owner's word, then a check of the network's live `smtp/25/mx` listeners in sockets' `smtp/` listen check and in `/dns/key-record`, and an FS case.

### mail-paired-wakes: Wakes for a paired device's mail
Stage: Later
- **Deferred:** A Community network's mail receiver asking api's push sender to wake a closed app that is paired with it when new mail lands, by a content-free wake keyed to the pairing (D-MAIL-22; §15.4, §15.16, §18.16).
- **Why:** Remote mail answers a paired device's calls while its app is open. A wake keyed to a pairing needs a design of its own: which devices a receiver may wake, under what topic and at what rate. It waits for demand (owner decision 816's answer 25).
- **Launch instead:** A paired app polls the receiver every 30 s while its mail view is open, and shows what its sealed cache holds while the receiver is away. A store indexer, whose mail every device reads with wakes, serves mail to a closed phone.
- **Lost:** A closed paired app hears of none of the receiver's new mail until it is opened.
- **Dark in code:** Nothing is built.
- **Held:** Nothing: no task or track waits on it.
- **To bring back:** A receiver's hint request naming a paired device, under a topic that carries no mail metadata, through `POST /sidecar/hint` and §18.7's push sender with its rate; the paired app's resync on that wake; and an FS case.
