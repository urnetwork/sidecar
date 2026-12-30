"""Registers after the final meta review (2026-11-06): layered over data_registers9.py. Entries from v10reg.json
(the reconciler's orders/ASM.md, section 2, with four summaries shortened to 20 words); question status from
v10/qstatus_final.json."""
import runpy, pathlib, json
_here = pathlib.Path(__file__).parent
_R9 = runpy.run_path(str(_here / 'data_registers9.py'))
globals().update({k: v for k, v in _R9.items() if not k.startswith('_')})
D = dict(_R9['D']); Q = dict(_R9['Q'])
_r = json.loads((_here / 'v10reg.json').read_text())
D.update(_r['D'])
Q.update({k: tuple(v) for k, v in _r['Q'].items()})
QSTATUS = {k: tuple(v) for k, v in json.loads((_here / 'v10' / 'qstatus_final.json').read_text()).items()}
# QD-425 (2026-11-16): a share is served while the sharing sidecar runs (§9.9), and D-SOCK-16's row names its expiry.
assert Q['Q-CTX-4'][1].count("while `ur share` runs") == 1 and 'expiry' not in D['D-SOCK-16'], 'share rows moved'
Q['Q-CTX-4'] = (Q['Q-CTX-4'][0], Q['Q-CTX-4'][1].replace("while `ur share` runs", "while the sharing sidecar runs"))
D['D-SOCK-16'] = ("`ur share`, a live sharer: blinded `share/<token>` socket, fragment secret, durable use count, expiry "
                  "(24 h default, 30 days most).")
# §10's fold (2026-11-16): a drop key's 90-day life and renewal (owner decision 357), trees streamed from disk (366),
# and gen/ as where a generation is created, a gen pack holding it later (QD-280).
assert D['D-KEYS-8'].startswith('Drop keys in each signed GenRotate') and 'alone holds a generation' in D['D-KEYS-15'], 'KEYS rows moved'
D['D-KEYS-8'] = "Drop keys in signed GenRotates, 90-day and renewed, give write-only deposits to covering generations; one repo per key domain."
D['D-KEYS-14'] = ("Groups scale by 10.6's sizes: self-update interval, KF5 resync, GroupInfo on demand above 16 leaves, daily acks, "
                  "streamed on-disk trees.")
D['D-KEYS-15'] = "`gkm/<group_id>/gen/<g>`, created If-None-Match by the rotator, alone creates a generation; MLS commits never raise it."
# §14's fold (2026-11-16): pins per recipient domain and MX host (owner decision 438), parts of one record (433), and the
# key schedule proven once under a hiding commitment (433).
assert D['D-SMTP-2'].endswith('pinned hosts are never downgraded.') and '2-minute parts' in D['D-SMTP-20'], 'SMTP rows moved'
D['D-SMTP-2'] = ("STARTTLS is mandatory; an unauthenticated MX needs the user's per-domain consent; no domain goes below its "
                 "pin on a host.")
D['D-SMTP-20'] = ("DATA mode proves every message octet in one-record parts within 2 h, up to `smtp_data_proof_bytes`; larger "
                  "mail gets a DSN.")
# Phones and ur.io's page prove their own mail (owner decisions 1197, 1214).
assert D['D-SMTP-18'].startswith('Phones do not prove'), 'SMTP rows moved'
D['D-SMTP-18'] = "The device a mail is written on sends it, a phone too; a prover host sends what that device can't."
D['D-SMTP-22'] = "14.5's relation proves the MX's replies and Z1 once, under a hiding key commitment; BDAT bodies stream unopened."
# §15's fold (2026-11-16): the in-tree fork's two changes and ARC in-house (owner decision 446), and the scripted
# census's rank-weighted bar (439).
assert D['D-MAIL-3'].startswith('Receivers run emersion/go-smtp') and D['D-MAIL-9'].startswith('Owner accepts the M7 census'), 'MAIL rows moved'
D['D-MAIL-3'] = "Receivers run emersion/go-smtp, forked in-tree with 15.5's two upstreamable changes, and verify with mox over DoH, ARC in-house."
D['D-MAIL-9'] = "Owner accepts the scripted M7 census's loss before burners launch; proposed bar: under 5% of rank-weighted sign-up senders lack SNI."
# §16's fold (2026-11-16): a harness process's runs share taint (owner decision 448), and MCP's evs tools never touch
# the config repo or a mailbox's vault family (QD-205, owner decision 440).
assert D['D-MCP-16'].startswith('Run taint is a monotone') and D['D-MCP-17'].startswith("MCP's evs tools never write"), 'MCP rows moved'
D['D-MCP-16'] = "Run taint: a monotone, fsynced bit written before untrusted data leaves, shared by a harness process's runs; missing reads tainted."
D['D-MCP-17'] = "MCP's evs tools never touch config, secret or directory repos, nor write `mailcfg`; MCP signs no authority statement."
# §17's fold (2026-11-16): the config head's bridge ledger and unformed generations' void (owner decisions 473, 478),
# the start gate (474), and Q-BRIDGE-8 decided as recommended (484).
assert D['D-BRIDGE-6'].startswith('Bridge rules are signed config-repo statements') and D['D-BRIDGE-18'].startswith(
    'Only a verified state opens') and Q['Q-BRIDGE-8'][1].startswith('(a) on demand'), 'BRIDGE rows moved'
D['D-BRIDGE-6'] = ("Signed config-repo bridge statements; gates see only reach rules and BridgeRows; the head's ledger "
                   "freezes each body's verdict.")
D['D-BRIDGE-18'] = ("Only a verified state opens private destinations; states persist, never lowered by unsigned input; "
                    "starts replay judged denials first.")
Q['Q-BRIDGE-8'] = (Q['Q-BRIDGE-8'][0], "(a), owner decision 484: on demand, as §17.4 says; setup files no address.")
# §18's fold (2026-11-16): the page Worker's loader starts sidecar.wasm with gcstoptheworld=1 (owner decision 492),
# and the forwarding leg's budget rises to 7.5 MiB with the replaying config head reader on it (491).
assert D['D-SDK-19'].startswith('The page Worker builds the root') and Q['Q-SDK-7'][1].startswith('(a): +6 MiB'), 'SDK rows moved'
D['D-SDK-19'] = ("The page Worker builds the root `-tags sidecar_http`, linking no connect, its `Id` a twin; its loader "
                 "sets gcstoptheworld=1.")
Q['Q-SDK-7'] = (Q['Q-SDK-7'][0], "(a), amended by owner decision 491: +7.5 MiB stripped, 54 MiB ceiling, 10 MiB compiles.")
# §19's fold (2026-11-16): lego v4.35.2 runs and W5's swap waits (owner decisions 494, 502), the report intake in
# mxedge-platform (QD-151), the restore hold in sidecar.yml (QD-076), the pager service (498), the rdb filter's scratch
# server (QD-357), the read rule (511), and the limit read as rated write IOPS (QD-414).
assert D['D-OPS-12'].startswith('A builder job renews') and D['D-SMTP-11'].startswith('The engine is smtpedgeservice'), 'OPS rows moved'
D['D-OPS-9'] = "Adopt 19.8's SLOs and page classes, paging out of hours from M3 through a commercial pager; budget burn stops rollouts."
D['D-OPS-10'] = "Gates, the placement target, the restore hold and the owner's switches live in `config/<env>/sidecar.yml`."
D['D-OPS-12'] = "Platform certificates renew at two thirds of lifetime by ARI on lego v4.35.2, v5 the target; W5's swap waits."
D['D-OPS-16'] = "Redis backup bundles leave out sidecar key families, filtered from each node's rdb in a scratch server before sealing."
D['D-OPS-20'] = ("Both clusters run an in-house `urnetwork/minio` build: commits only before deadlines, keys released once settled, "
                 "503 without a read quorum.")
D['D-SMTP-11'] = ("The engine is smtpedgeservice in server/cli/smtpedge, its report intake in mxedge-platform from M5; provers are "
                  "smtpproof.")
D['D-EVS-33'] = "One write budget per metadata cluster (0.8 DWPD, 50% write IOPS) but P0; P1 prepays P2's wallet; heaviest refused first."
# §20's fold (2026-11-16): Team periods granted at their anchor (owner decision 514) and local pre-checks dark by
# QuotaLimits.enforced (520).
assert D['D-QUOTA-8'].startswith('Taskworker rolls usage') and D['D-QUOTA-2'].startswith('Limits and prices'), 'QUOTA rows moved'
D['D-QUOTA-2'] = "Limits and prices come only from pro.yml with overrides; limits and local pre-checks ship dark; a missing price withholds overage."
D['D-QUOTA-8'] = "Taskworker rolls usage into daily rows for pre-aggregated daily Stripe meters, and grants each Team period at its anchor."
# §22's and §23's fold (2026-11-16): Q-OPS-11, the segment placement's home and lead time (owner decision 550).
assert 'Q-OPS-11' not in Q, 'Q-OPS-11 exists'
Q['Q-OPS-11'] = ("When does the segment placement get a design and a home, and what is its lead time?",
                 "(a) a tracked item, 26-week lead; its design due 8 weeks after M3's exit.")
# The fold of DESIGN-DETAILS.md sections 1, 11 and 15 (2026-11-17): full index entries only (owner decision 584), and
# merges that read no head beside the roll-up's promotion (385).
assert D['D-EVS-46'].startswith('Each writer appends to a staged head') and D['D-EVS-47'].startswith(
    'Merges and roll-ups are functions of base files'), 'EVS index rows moved'
D['D-EVS-46'] = "Writers append full entries to a staged head ≤16,208 B, sealing into ≤8 reused slots that merges absorb into shards."
D['D-EVS-47'] = "Merges, reading no head, and roll-ups are functions of base files; a lock-fenced roll-up moves its bucket into all."
# The fold of DESIGN-DETAILS.md sections 2 and 14 (2026-11-17): segment GC waits for evacuation's horizon and raises no
# fence (owner decision 203), and evacuation deletes only a dead record's own slots, by their origin (399).
assert D['D-EVS-25'].endswith('die only after ref fences.') and D['D-EVS-34'].endswith('GC fences idle refs first.'), 'EVS GC rows moved'
D['D-EVS-25'] = "Orphans are found without the log: evacuation settles batch records, deleting dead records' own slots; GC waits for its horizon."
D['D-EVS-34'] = "Segment uploads write nothing to the metadata cluster: a MAC'd receipt rides the push; GC waits for evacuation's horizon."
# The fold of DESIGN-DETAILS.md section 10 (2026-11-17): the drop job marks past evacuation's horizon and deletes only
# objects the horizon has passed, by a DELETE naming each (owner decision 397).
assert D['D-EVS-64'].endswith('deletes objects over 25 h old.'), 'EVS drop row moved'
D['D-EVS-64'] = "Commit fences listed versions; past evacuation's horizon the job marks, verifies separately and deletes objects the horizon has passed."
# The fold of DESIGN-DETAILS.md sections 8 and 9 (2026-11-17): every path-epoch due batched (owner decision 585).
assert D['D-EVS-12'].startswith("11.6-11.7's token tree, re-keyed at once on removal"), 'EVS path epoch row moved'
D['D-EVS-12'] = "11.6-11.7's token tree, re-keyed by a signed map within 24 h of every removal or, deferred, once a source drops."
# Section 8's fold: the journal's outcomes read from the ref's history, and its two new items.
assert D['D-EVS-28'].endswith('a durable push-id journal.') and 'D-EVS-68' not in D and 'D-EVS-69' not in D, 'EVS git rows moved'
D['D-EVS-28'] = ("Publishes through git's proc-receive hook: per-ref statuses, no atomic pushes, an intent journal "
                 "whose outcomes the ref's history gives.")
D['D-EVS-68'] = "A git-mode push carries what readers lack: commits and odd trees as bytes, history blobs, and " \
                "named source versions."
D['D-EVS-69'] = ("Local git refs move only by applying evs's versions in order; divergent local commits go to a "
                 "published conflict branch.")
# The fold of DESIGN-DETAILS.md sections 5 and 6 (2026-11-17): rows keep every confirmation, so rows-only gates build
# a cascade's closure as readers do (section 5), and a group's one repo through its owner marker (owner decision 201),
# section 6.8's D-KEYS-28, numbered D-KEYS-27 here since 6.8's D-KEYS-27, the roster rule of MLS commits, waits with
# QD-1040's MLS deferral.
assert D['D-TEAM-26'].startswith('A compromise `SidecarRevoke` parks') and 'D-KEYS-27' not in D, 'TEAM and KEYS rows moved'
D['D-TEAM-26'] = "A compromise `SidecarRevoke` parks what the device signed from `since_n` on until reconfirmed; rows keep every confirmation."
D['D-KEYS-27'] = "A group belongs to one repo: its owner marker, created first, is the only binding gkm resolves it by."
# The fold of DESIGN-DETAILS.md section 4 (2026-11-17): the posture applies denials at once and opens only on a
# compiled state (owner decisions 216, 487), and the leg is a computed closure whose size make size holds.
assert D['D-SDK-13'].startswith('The forwarding role compiles its own rules') and D['D-SDK-20'].startswith(
    'Forwarding is `sidecar/device` plus'), 'SDK forwarding rows moved'
D['D-SDK-13'] = "The forwarding role compiles its rules, applies denials at once, opens only on compiled states, and signs its delegations."
D['D-SDK-20'] = "Forwarding is `sidecar/device` plus the root's computed forwarding closure; `make check` holds its list, `make size` its stripped size."
# The fold of DESIGN-DETAILS.md section 12 (2026-11-17): the engine's one order, commit, publish, close.
assert D['D-BRIDGE-21'].startswith('A revocation swaps policy before'), 'BRIDGE engine row moved'
D['D-BRIDGE-21'] = "Engine order: commit, publish, close; flows register rule and policy generation before dialing and recheck before the first byte."
# The design-defer-doc fold (2026-11-18): Q-EVS-3's prefix rules are Later (owner decision 586).
assert Q['Q-EVS-3'][1] == "Separate repos in v0; sidecar-enforced prefix rules in v1.", 'Q-EVS-3 row moved'
Q['Q-EVS-3'] = (Q['Q-EVS-3'][0], "Sidecar-enforced prefix rules in a repo (owner decision 1593); separate repos stay the server's boundary.")
# The dr4-late-sweep fold (2026-11-18): sockets' routes take service tokens (owner decision 588).
assert D['D-SOCK-10'].startswith('Host the engine as server/cli/sockets with Client-class routes'), 'D-SOCK-10 row moved'
D['D-SOCK-10'] = "Host the engine as server/cli/sockets, its routes under service tokens of audience sockets, keeping registration load off api."
# The dr4-late-sweep fold (2026-11-18): presence keys with no attestation (owner decision 608).
assert D['D-MCP-19'] == "Presence evidence follows 16.6's profiles: WebAuthn with UP and UV per use; Secure Enclave keys labeled asserted.", 'D-MCP-19 row moved'
D['D-MCP-19'] = "Presence evidence follows 16.6's profiles: WebAuthn with UP and UV per use, and Secure Enclave keys; one label, presence."
# The dr4-late-sweep fold (2026-11-18): MLS Later, every group key by wraps in v0 (owner decision 610).
for _k, _start, _new in [
        ('D-KEYS-1', 'MLS distributes key-encryption keys', "v0 distributes every group key by KeyDelivery wraps; in-house MLS is Later, its code dark (owner decisions 43, 610)."),
        ('D-KEYS-2', 'One MLS group per repo', "Every reader holds per-generation wraps in v0; MLS, Later, gives member devices leaves up to 1,000 (owner decision 610)."),
        ('D-KEYS-3', 'Member commits are PrivateMessage', "With MLS, Later: PrivateMessage member commits add only generation and auth pin in clear; v0 has no commits."),
        ('D-KEYS-12', 'MLS is 10.4', "With MLS, Later: 10.4's subset on ciphersuite 0x0010, migrating through GroupForm if IANA assigns another value."),
        ('D-KEYS-14', "Groups scale by 10.6", "With MLS, Later: 10.6's sizes, KF5 resync, GroupInfo above 16 leaves, daily acks, streamed trees; v0 delivers per holder."),
        ('D-KEYS-18', 'At most 16 leaves', "With MLS, Later: at most 16 leaves the epoch carries sealed GroupInfo; KF1 writes owner marker and wraps first."),
        ('D-KEYS-23', "The team directory's group", "The directory's readers hold wraps in v0; with MLS, Later, its group follows the config group's leaves rule."),
]:
    assert D[_k].startswith(_start), (_k, 'row moved')
    D[_k] = _new
assert Q['Q-KEYS-9'][1].startswith('MLS in v0'), 'Q-KEYS-9 row moved'
Q['Q-KEYS-9'] = (Q['Q-KEYS-9'][0], "Wraps alone in v0, MLS Later (owner decision 610, amending owner decision 1).")
# The dr4-late-sweep fold (2026-11-18): C19's windows withdrawn (owner decision 609).
assert D['D-PROTO-22'].startswith("A marked pair's reports are withheld"), 'D-PROTO-22 row moved'
D['D-PROTO-22'] = "Superseded by owner decision 609: the remote-search pair's contracts are accounted like any peer's."
WITHDRAWN_D = dict(WITHDRAWN_D)
WITHDRAWN_D['D-PROTO-22'] = 'owner decision 609'
assert D['D-SDK-27'].startswith('At foreground, apps Hello'), 'D-SDK-27 row moved'
D['D-SDK-27'] = "Apps Hello an own indexer when a search needs it, keeping no warm pair; failover waits 3 s."
assert Q['Q-PROTO-4'][1].startswith('(b), owner decisions 176, 188, 191'), 'Q-PROTO-4 row moved'
Q['Q-PROTO-4'] = (Q['Q-PROTO-4'][0], "(b), then owner decision 609: the pair is accounted like any peer's, with no windows.")
# The dr4-late-sweep fold (2026-11-18): sidecar's server-hosted packages (owner decisions 593, 594).
assert D['D-REPO-3'].startswith("Engines live in sidecar over operator-core's Env"), 'D-REPO-3 row moved'
D['D-REPO-3'] = "Engines live in sidecar over operator-core's Env; sidecar owns its SQL and server-hosted packages (owner decisions 19, 251, 594)."

# Owner decision 141's file-mode amendment, approved 2026-11-20.
D['D-EVS-22'] = ("Git-mode refs require their tip. File-mode refs admit disjoint writes and optionally require "
                 "the signed base version and chain.")
Q['Q-EVS-8'] = (Q['Q-EVS-8'][0], "Git requires its tip; file mode admits disjoint writes unless the writer "
                "signs EXACT_HEAD.")

# Owner decision 778 (2026-11-24): service discovery across hosts, §17.7.1 and §12.9.1, its three questions decided as
# recommended under the owner's standing acceptance.
for _k in ('D-BRIDGE-22', 'D-BRIDGE-23', 'D-BRIDGE-24', 'D-BRIDGE-25', 'D-BRIDGE-26', 'D-BRIDGE-27', 'D-DNS-12'):
    assert _k not in D, (_k, 'row exists')
for _k in ('Q-BRIDGE-9', 'Q-BRIDGE-10', 'Q-BRIDGE-11'):
    assert _k not in Q, (_k, 'row exists')
D['D-BRIDGE-22'] = "Discovery crosses hosts as DNS-SD records each host answers to watches by its hook; no mDNS crosses a link."
D['D-BRIDGE-23'] = "A host publishes its own services and only shared LAN devices, at addresses it serves, never link-local or IPv6."
D['D-BRIDGE-24'] = "Sharing a LAN device files its /32 route under an exposed /32, approved; a move out withdraws it."
D['D-BRIDGE-25'] = ("The advertising proxy registers instances on the viewer's machine alone, never a LAN; nothing a watch "
                    "brought is republished.")
D['D-BRIDGE-26'] = "`ur tun` translates an IPv6 address per proxied instance to its IPv4 one at the sender (RFC 7915)."
D['D-BRIDGE-27'] = ("Listed entries of a known type become own DNS-SD instances per viewer; one hide set; LISTENERS "
                    "stays apart.")
D['D-DNS-12'] = ("Devices answer the zone's DNS-SD names from their discovery view, 10 s TTLs, forwarding none; no automatic "
                 "browse domain.")
Q['Q-BRIDGE-9'] = ("Is discovery on by default for a host's own services, its LAN's devices and the advertising proxy, each "
                   "separately?", "(a), owner decision 778: own services on, LAN devices once shared, proxy on.")
Q['Q-BRIDGE-10'] = ("Which service types does a host gather and publish?",
                    "(b), owner decision 778: a curated list, Apple's types included; documents widen or trim it.")
Q['Q-BRIDGE-11'] = ("How does the advertising proxy name a remote instance whose name and type are already in view on the "
                    "machine?", "(a), owner decision 778: its own name unless taken, then a suffix naming its host.")

# Owner decision 783 (2026-11-24): the support skill narrows D-CTX-4 to FB's own service and triage workspace.
assert D['D-CTX-4'].startswith('The feedback service is out of scope'), 'D-CTX-4 moved'
D['D-CTX-4'] = ("The feedback service stays FB's, out of scope; the sidecar's agent surface onto it, the support skill, is "
                "in scope.")

# Owner decision 794 (2026-11-25, CO-48): ur.io's page Worker a full member device from M13a, on its own sidecar_page
# leg, with C4 brought forward for it; EX7 widens from reading to acting.
assert D['D-SDK-6'].startswith('Browser sidecars phase per 18.8') and D['D-SDK-19'].startswith('The page Worker builds'), 'SDK rows moved'
D['D-SDK-6'] = ("Browser sidecars phase per 18.8: member devices, the page Worker read-only until M13a, the quick burner a "
                "wrapped reader.")
D['D-SDK-19'] = ("The page Worker builds `-tags sidecar_http`, no connect, its `Id` a twin; ur.io's builds `sidecar_page` "
                 "from M13a, with package sdk's view controllers.")
assert Q['Q-CTX-2'][1].startswith("The extension's sidecar.wasm") and Q['Q-REPO-2'][1].startswith("(b) §4.6's"), 'Q rows moved'
Q['Q-CTX-2'] = (Q['Q-CTX-2'][0], "The extension's sidecar.wasm in a page Worker, read-only until M13a, labeled as served code.")
Q['Q-REPO-2'] = (Q['Q-REPO-2'][0], "(b) §4.6's dispositions, amended by owner decisions 85, 86 and 794 (C4 at M13a).")
Q['Q-TRUST-4'] = (Q['Q-TRUST-4'][0], "Yes, clearly labeled (EX7); from M13a ur.io's page Worker also acts, labeled so.")

# Owner decision 808 (2026-11-27): dnsedge in connect-alt on every edge, two of the edges' addresses the zone's NS; its
# design raised Q-DNS-8, which owner decision 809 decides (2026-11-28); folded on main as
# 793 and 794 and renumbered on merging after the track's 793-807.
assert D['D-DNS-3'].startswith("Only 12.6's self-hosted dns edge serves"), 'D-DNS-3 row moved'
D['D-DNS-3'] = "dnsedge in connect-alt on every edge serves `<root>`; two edge addresses are its NS (owner decisions 69, 71, 123, 808)."
assert D['D-OPS-15'].startswith('Addresses and dns edges follow'), 'D-OPS-15 row moved'
D['D-OPS-15'] = "Addresses and dnsedge in connect-alt on every edge follow 19.4 and 19.5 (owner decisions 34, 69, 71, 123, 124, 808)."
assert Q['Q-DNS-4'][1].startswith('None: a self-hosted dns edge'), 'Q-DNS-4 row moved'
Q['Q-DNS-4'] = (Q['Q-DNS-4'][0], "None: dnsedge in connect-alt on every edge, signed online; two edge addresses its NS.")
assert 'Q-DNS-8' not in Q, 'Q-DNS-8 row exists'
Q['Q-DNS-8'] = ("Where does the online signing ZSK live, now that dnsedge runs inside connect-alt, which parses untrusted "
                "transport traffic?", "(a), owner decision 809: a signer per edge host holds it, outside connect's process.")

# Owner decisions 811-813 (2026-11-30): sign-in at the TLS edge and visitors paying for their data (§13.7).
for _k in ('D-TLS-14', 'D-TLS-15'):
    assert _k not in D, (_k, 'row exists')
D['D-TLS-14'] = "One switch: the front signs visitors in, applies route modes and passes a bearer JWT (owner decision 811)."
D['D-TLS-15'] = "An address-bound accept-charge grant moves a connection's bytes to the visitor, uncapped (owner decisions 812, 813)."

# Owner decision 814 (2026-11-30): memory around evs's encryption (§11.6, §11.8, §11.13, §11.15).
assert 'D-EVS-70' not in D, ('D-EVS-70', 'row exists')
D['D-EVS-70'] = "Sealing, segment uploads and history export stream from spills; tests hold every path under 4 MiB (owner decision 814)."

# Owner decision 815 (2026-11-30): the second round of memory around encryption and decryption; Blobs replace the
# spills D-EVS-70 named (§11.15).
assert D['D-EVS-70'].startswith('Sealing, segment uploads and history export stream from spills'), 'D-EVS-70 row moved'
D['D-EVS-70'] = "Sealing, segment uploads and history export stream from Blobs; tests hold every path under 4 MiB (owner decisions 814, 815)."
assert 'D-EVS-71' not in D, ('D-EVS-71', 'row exists')
D['D-EVS-71'] = "Blobs share an operation's budget, past it in unsynced scratch chunks; parts checked singly; oversize files refused (owner decision 815)."

# Owner decision 816 (2026-12-01): Community keeps every EVS repo and object, control repos included, in local stores:
# each device's island while there is no store indexer, then the store indexer's network store; a migration bar and
# wizard move content between stores; a lapse's 90-day and a chosen downgrade's 30-day grace; deliveries only to an
# online receiver; gates checking only that both ends are the network's clients. Its new items, in section order.
for _k in ('D-TRUST-11', 'D-ARCH-5', 'D-REPO-10', 'D-CORE-21', 'D-CORE-22', 'D-CORE-23', 'D-CORE-24', 'D-CORE-25',
           'D-PROTO-23', 'D-PROTO-24', 'D-PROTO-25', 'D-TEAM-34', 'D-TEAM-35', 'D-TEAM-36', 'D-TEAM-37', 'D-TEAM-38',
           'D-TEAM-39', 'D-ACL-26', 'D-ACL-27', 'D-ACL-28', 'D-SOCK-17', 'D-SOCK-18', 'D-SOCK-19', 'D-KEYS-28',
           'D-KEYS-29', 'D-EVS-72', 'D-EVS-73', 'D-EVS-74', 'D-EVS-75', 'D-EVS-76', 'D-EVS-77', 'D-EVS-78', 'D-EVS-79',
           'D-EVS-80', 'D-EVS-81', 'D-EVS-82', 'D-DNS-13', 'D-TLS-16', 'D-SMTP-24', 'D-MAIL-17', 'D-MAIL-18',
           'D-MAIL-19', 'D-MAIL-20', 'D-MAIL-21', 'D-MCP-36', 'D-MCP-37', 'D-MCP-38', 'D-BRIDGE-28', 'D-SDK-33',
           'D-SDK-34', 'D-SDK-35', 'D-SDK-36', 'D-SDK-37', 'D-OPS-23', 'D-OPS-24', 'D-QUOTA-13', 'D-QUOTA-14',
           'D-QUOTA-15', 'D-QUOTA-16', 'D-QUOTA-17', 'D-QUOTA-18', 'D-QUOTA-19', 'D-ABUSE-9', 'D-TEST-19', 'D-TEST-20',
           'D-PHASE-13'):
    assert _k not in D, (_k, 'row exists')
for _k in ('Q-TRUST-10', 'Q-TEAM-12', 'Q-ACL-12', 'Q-KEYS-17'):
    assert _k not in Q, (_k, 'row exists')
D['D-TRUST-11'] = ("A Community holder is D-TRUST-1's untrusted server; outside a grace URnetwork holds no Community storage "
                   "or policy, checking clients only.")
D['D-ARCH-5'] = ("On Community bulk storage rides the peer data plane's end-to-end `evs/store` streams to the holder; "
                 "D-ARCH-2's six planes stand.")
D['D-REPO-10'] = ("Community's storage service is the root's `storage_` files, running injected evs and gkm engines; never "
                  "on `ios_extension` or `sidecar_http` legs.")
D['D-CORE-21'] = ("On Community the Sidecar's `storage` component serves one held store, a second only mid-migration; open "
                  "`evs/store` streams count as activity.")
D['D-CORE-22'] = ("`storage.*` methods back `ur storage` and `Storage()`: reads plain; the store cap, import and migration "
                  "steps confirmed, never via MCP.")
D['D-CORE-23'] = ("`uninstall-daemon` on a store indexer refuses until the store moves; `--purge` deletes a held store only "
                  "once confirmed, export offered.")
D['D-CORE-24'] = ("Defaults: stores unbounded; caches 2 GiB on apps and js legs, unbounded on daemons; phones' islands in OS "
                  "backups, sealed.")
D['D-CORE-25'] = "An island's first device offers to bind the member's existing recovery code, minting one only where none exists."
D['D-PROTO-23'] = ("On Community HeadCheck fetches entries from the store's holder, not api; devices witness each other's "
                   "pins, catching a forking holder.")
D['D-PROTO-24'] = ("A Community holder hints subscribers on open `evs/store` streams; api's `POST /sidecar/hint`, carrying no "
                   "hint bytes, reaches the rest.")
D['D-PROTO-25'] = ("On Community Hello pins are the current store's admissions; only a holder's pre-admission routes and "
                   "islands' listeners ask cross stores.")
D['D-TEAM-34'] = "Each Community store's holder runs its log in every role 7.9 gives api; api keeps only a store row."
D['D-TEAM-35'] = ("`IndexerSet.store`, Owner-signed, names Community's store indexer: an always-on daemon or cloud indexer, "
                  "or the indexer enclave with bit 4.")
D['D-TEAM-36'] = "Logs move between holders whole and first; api adopts one at an upgrade or grace renewal; merges move none."
D['D-TEAM-37'] = ("Devices find the current store by api's store row, a hint, and join only by admission after a "
                  "safety-number check.")
D['D-TEAM-38'] = ("On Community api reads no log; a revoking device removes the revoked client at api with its signed "
                  "`SidecarRevoke`.")
D['D-TEAM-39'] = ("A store restored from an export, or a holder behind a device's pin, appends nothing until adopting "
                  "devices' retained entries.")
D['D-ACL-26'] = ("Server points treat a Community network as having no config repo: clients only, non-policy checks "
                 "standing; sidecars enforce its policy.")
D['D-ACL-27'] = ("On Community admission is the current store's alone; another island's sidecars are unadmitted everywhere, "
                 "D-ACL-28's listeners rules aside.")
D['D-ACL-28'] = ("Two islands of one network hold a restricted session: the listeners live ask and dials to listed entries, "
                 "nothing else.")
D['D-SOCK-17'] = ("Holders serve `evs/store`, a plaintext name marked network or island; dials name the holder, which admits "
                  "by its own log.")
D['D-SOCK-18'] = ("From M13a ur.io's page Worker dials `evs/store` over C4 to reach its Community network store, and "
                  "`ur/smtpedge` for the mail it sends; other browser dials stay Later. It receives mail while its page is "
                  "open and no other device of a hosted network does (owner decisions 1150 and 1440).")
D['D-SOCK-19'] = ("On Community `ValidateListen` counts live `tls/` registrations per (host, port) against `tls_endpoints`; "
                  "edge Finds pass any live registration.")
D['D-KEYS-28'] = ("Community gkm objects live in local stores, holders serving gkm's routes by socket identity; islands key "
                  "their own groups.")
D['D-KEYS-29'] = ("Whole-store moves copy gkm objects byte for byte; merges keep repo ids and keys, re-forming groups and "
                  "rotating before writes.")
D['D-EVS-72'] = ("A Community store's storage service runs evs's own code over local files: keyless, soft state in memory, "
                 "no write budget.")
D['D-EVS-73'] = ("Each device holds its island until a designated store indexer, a daemon or a persistent-volume enclave, "
                 "holds the network store.")
D['D-EVS-74'] = ("A holder plays every hosted role for its store, judging callers by their stream's identity; local stores "
                 "use no tokens.")
D['D-EVS-75'] = ("Stores unbounded unless capped; at the cap or the disk's 1 GiB reserve payload is refused, maintenance and "
                 "erasures passing.")
D['D-EVS-76'] = ("Non-holders cache in the sealed mirror, 2 GiB on phones; away from the holder they read it, queuing every "
                 "push.")
D['D-EVS-77'] = ("Only the migration engine moves repos between stores, whole or by merge, verifying every object before "
                 "freeing its source.")
D['D-EVS-78'] = ("Clashes are asked singly: singletons merge or skip, others keep both or skip, same-id repos fast-forward; "
                 "merges follow each kind.")
D['D-EVS-79'] = ("`ur storage export` writes objects as they are with a signed manifest; import checks everything first, "
                 "restoring through the wizard.")
D['D-EVS-80'] = ("Upgrades open with a whole move api adopts; downgrades keep hosted copies read-only 30 or 90 days, lapses "
                 "taking mail.")
D['D-EVS-81'] = ("A lost holder is a site loss: restored from an export or phone backup, then devices' entries, mirrors and "
                 "caches.")
D['D-EVS-82'] = ("Merged repos keep their signed history; each ref's EvsMoved marks a boundary at or below which readers "
                 "judge no pin.")
D['D-DNS-13'] = ("On Community `*` and `@` follow `network_verified`; dns routes take any sidecar client, certs any verified "
                 "network's, no grant check.")
D['D-TLS-16'] = ("On Community endpoints are live `tls/` registrations, counted at `ValidateListen`; grants give way to "
                 "client checks; non-policy checks stand.")
D['D-SMTP-24'] = ("Community's outbox and sent copies live in the current store; desktops send while the holder is away, "
                  "their writes queued.")
D['D-MAIL-17'] = ("A Community network has one receiver, its mail repos' holder, kept as api's receiver row; moving it is a "
                  "migration.")
D['D-MAIL-18'] = ("Community deposits land only at the holder: receivers commit locally before 250; same-network senders "
                  "deposit over `evs/store`, queuing meanwhile.")
D['D-MAIL-19'] = ("Without a store indexer only the receiver's island holds mail; other devices read none and create no "
                  "address or burner.")
D['D-MAIL-20'] = ("A lapse's 90-day grace still takes mail deposits into hosted mail repos; a chosen downgrade's 30-day grace "
                  "takes none.")
D['D-MAIL-21'] = ("In either grace prior receivers serve and mail moves first; a lapse's deposits stay within the former "
                  "limit, ingest waiting.")
D['D-MCP-36'] = ("On Community evs tools use the current local store; offline they read the cache, results marked "
                 "`offline`, and queue writes.")
D['D-MCP-37'] = ("MCP has no storage tool: caps, export, import, migrations and designation are a person's acts; agents "
                 "read `evs_repos`' `store`.")
D['D-MCP-38'] = ("On Community approvals verify against the requester's current store alone; no gate checks them; on "
                 "islands the daemon decides.")
D['D-BRIDGE-28'] = ("On Community bridge statements live in the current store, filed through its holder; islands bridge "
                    "alone; gates check membership only.")
D['D-SDK-33'] = ("Apps use `Sidecar.Storage()` and `storage` events for the bar, wizard and storage screen; store caps, "
                 "imports and migrations are confirmed.")
D['D-SDK-34'] = ("Phone apps keep islands in their container, served while open; OS backups take them sealed, keyless, "
                 "unless switched off.")
D['D-SDK-35'] = ("On Community a VPN component follows its store through its sidecar role's hand-off; narrowings wait for "
                 "the role's next run.")
D['D-SDK-36'] = ("A browser's Community island lives in the origin private file system beside its keys; the browser may "
                 "clear it.")
D['D-SDK-37'] = ("On Community `SidecarEvs` reads the cache while the holder is away, answering `EVS_HOLDER_OFFLINE`; "
                 "writes queue; log statements need the holder.")
D['D-OPS-23'] = ("Taskworker's hourly `DowngradeGracePass` reads the fall's kind once, warns once per mark, then shreds one "
                 "network per cluster, gated.")
D['D-OPS-24'] = ("Clusters, SLOs, pages and recoveries cover the hosted store only; 19.6's estimate stays an upper bound; "
                 "quota bound 60/400 TB.")
D['D-QUOTA-13'] = ("Community's hosted `storage` is 0, local stores counted against holders' caps; api counts none outside "
                   "a downgrade's grace.")
D['D-QUOTA-14'] = ("Upgrade makes hosted current within its limit; a fall: read-only 90 days (lapse) or 30 (chosen), warned, "
                   "then deleted.")
D['D-QUOTA-15'] = "Device-to-holder `evs/store` traffic debits transfer only when relayed; local stores send no usage batch."
D['D-QUOTA-16'] = ("A holder refuses at its cap what 20.7's limit row refuses, applying every key but those rationing "
                   "shared drives.")
D['D-QUOTA-17'] = ("A lapse's grace still takes mail deposits into hosted mail repos; a chosen downgrade's takes none; paying "
                   "restores everything.")
D['D-QUOTA-18'] = ("A fall is chosen only on the customer's market-recorded cancellation; anything else, unknown included, is "
                   "a lapse, kept once.")
D['D-QUOTA-19'] = ("A lapse's mail deposits pass only while the hosted count stays under the storage limit it had while "
                   "paying.")
D['D-ABUSE-9'] = ("Community abuse handling and legal process reach only what URnetwork holds, never a store; suspensions "
                  "leave stores with holders.")
D['D-TEST-19'] = ("Local stores pass the hosted suites unchanged on evs's local backend, plus FS-127 to FS-142 against FI-31 "
                  "to FI-34.")
D['D-TEST-20'] = ("Tested as stated: same-id repos fast-forward or clash (merge or skip); paying in a grace makes hosted "
                  "current, cancelling deletion.")
D['D-PHASE-13'] = "Islands and graces land at M2, the network store over `evs/store` at M5, the apps' bar and wizard at M8."
Q['Q-TRUST-10'] = ("May URnetwork hold or enforce any of a Community network's storage or policy?",
                   "No, owner decision 816: all repos local; gates check only that both ends are clients.")
Q['Q-TEAM-12'] = ("Who holds and writes a Community network's config repo and authorization log?",
                  "Its devices (owner decision 816): each island its own; once designated, the store indexer.")
Q['Q-ACL-12'] = ("How do server gates treat a Community network, whose policy lives only on its devices?",
                 "\"Devices enforce alone\", owner decision 816, local-store Pro too: gates check only clients.")
Q['Q-KEYS-17'] = ("Where do a Community network's group keys and their deliveries live?",
                  "Owner decision 816: in its local stores, served by each holder; islands key their own.")

# Owner decision 816's changes to existing items: one log and one gkm path per local store, gates evaluating nothing of
# Community, F14 among the flows, Community's mail receiver, the mirror as a cache, the hosted count, a downgrade's
# deletion after its grace, and §22's ranges (FS-147 and FI-35 with owner decision 817's cases).
for _k, _start in [('D-ARCH-3', 'Flows F1-F10 implement'), ('D-TEAM-17', 'One authorization log per network;'),
                   ('D-ACL-8', 'One Suspend statement per subject'), ('D-ACL-16', 'Server gates evaluate the newest'),
                   ('D-SOCK-14', 'Registrations and Finds are gated'), ('D-KEYS-5', 'GKM keeps no state of its own;'),
                   ('D-DNS-8', 'certs is the only DNS-01 writer'), ('D-MAIL-15', '`IndexerSet`-designated mail indexers'),
                   ('D-MCP-10', 'Every record repo keeps a reader-daemon mirror'),
                   ('D-BRIDGE-6', 'Signed config-repo bridge statements;'), ('D-BRIDGE-13', "17.9's egress spec sets"),
                   ('D-QUOTA-3', 'Capacity except storage counts exactly; storage nightly'),
                   ('D-QUOTA-6', 'Downgrade deletes nothing'), ('D-TEST-10', 'Every state machine of §7-§21')]:
    assert D[_k].startswith(_start), (_k, 'row moved')
D['D-ARCH-3'] = ("Flows F1-F14 implement the directive and the owner decisions each names, are redrawn when one changes, and "
                 "are §22.7's scenarios.")
D['D-TEAM-17'] = ("One authorization log per network, per local store on Community; HeadCheck compares (n, A_n); unwitnessed "
                  "writers stop at `witness_bound_hours`.")
D['D-ACL-8'] = ("One `Suspend` per subject acts at once at gates and clients (on Community clients and holder) and closes "
                "its contracts.")
D['D-ACL-16'] = ("Gates evaluate the newest verified base plus later entries, cached per (network, n), refreshed by INCR and "
                 "polling, never Community's.")
D['D-SOCK-14'] = ("Registrations and Finds gate on the id-only projection, Community's on membership alone; listener and "
                  "dialer re-derive grants from config.")
D['D-KEYS-5'] = ("Stateless GKM orders, claims, delivers and retains by conditional writes on its repo's cluster, or on "
                 "Community its local store.")
D['D-DNS-8'] = ("certs alone writes DNS-01 after a grant check, on Community a verified network's client check; rate-limited, "
                "expiring after 1 h.")
D['D-MAIL-15'] = ("Designated mail indexers receive reliably, else any online receiver; `team_mail: indexers` bars others; "
                  "Community's receiver: store indexer or one device.")
D['D-MCP-10'] = ("Record repos keep an indexer's mirror (on Community a cache); depositors spool until consumed; re-seeds and "
                 "exports restore entries verbatim.")
D['D-BRIDGE-6'] = ("Signed config-repo bridge statements; gates see only reach rules and BridgeRows, nothing on Community; the "
                   "head's ledger freezes verdicts.")
D['D-BRIDGE-13'] = ("17.9's egress spec sets each subject's default route, enforced at §8.10's gate, on Community only by "
                    "devices and hosts' hooks.")
D['D-QUOTA-3'] = ("Capacity except storage counts exactly; hosted storage nightly, moved by usage batches; Community counts "
                  "nothing outside a grace.")
D['D-QUOTA-6'] = ("Downgrade breaks no inbound address; to Community, unmoved hosted copies are deleted after 90 days (lapse) "
                  "or 30 (chosen).")
D['D-TEST-10'] = ("Every state machine of §7-§21 is tested by deterministic fault schedules against FI-1 to FI-35, beside "
                  "TLA+ and Porcupine checks.")
assert Q['Q-MAIL-2'][1].startswith('Always-on receivers; the iOS and Android apps') and Q['Q-SDK-2'][1].startswith(
    '(a), amended by owner decision 197: VPN components'), 'MAIL and SDK Q rows moved'
Q['Q-MAIL-2'] = (Q['Q-MAIL-2'][0], "Always-on receivers, apps only while open; on Community one receiver, its mail repos' holder.")
Q['Q-SDK-2'] = (Q['Q-SDK-2'][0], "(a), amended by owner decision 197: forwarding-only VPN components, on Community following "
                "their sidecar role.")

# Owner decision 817 (2026-12-01): the apps' cloud setup wizard creates indexers and enclaves in the person's own GCP
# project or AWS account, billed by that cloud, keeping only a least-privilege credential on the device; the enclave
# platform for those clouds lands at M8.
for _k in ('D-TRUST-12', 'D-REPO-11', 'D-CORE-26', 'D-TEAM-40', 'D-SOCK-20', 'D-MCP-39', 'D-SDK-38', 'D-SDK-39',
           'D-OPS-25', 'D-TEST-21', 'D-PHASE-14'):
    assert _k not in D, (_k, 'row exists')
assert 'Q-TRUST-11' not in Q, ('Q-TRUST-11', 'row exists')
D['D-TRUST-12'] = ("Cloud indexers' clouds are in TB1, verified cloud enclaves' in TB4; store disks hold ciphertext; no "
                   "credential reaches URnetwork.")
D['D-REPO-11'] = ("The cloud wizard is the root's `cloud_` family over std `net/http` and crypto, no cloud SDK; sdk's "
                  "`CloudSetup()` wraps it.")
D['D-CORE-26'] = ("A cloud VM enrolls by its metadata's single-use invite; the wizard proposes admitting only the sidecar its "
                  "serial console names.")
D['D-TEAM-40'] = ("Cloud VMs enroll by a 15-minute single-use key; enclaves admitted on verified evidence with bit 4, indexers "
                  "on serial-console match.")
D['D-SOCK-20'] = ("Cloud indexers and enclaves open no inbound port: egress only, with a public IPv4 address and no NAT; "
                  "IPv6-only waits.")
D['D-MCP-39'] = ("MCP has no cloud tool; enclave lifecycle tools refuse a customer-cloud enclave; no tool reads the kept "
                 "credential or console.")
D['D-SDK-38'] = ("The cloud wizard runs on `Sidecar.CloudSetup()`; `Create` goes from priced plan to designation; `Delete` "
                 "refuses an unmoved store holder.")
D['D-SDK-39'] = ("Cloud sign-in runs through the app's `SidecarConnectHost`; the device keeps only a scoped credential in its "
                 "key store, never server-side.")
D['D-OPS-25'] = ("From M8 promoted releases publish reproducible GCP and AWS indexer and enclave images and the template, "
                 "measurements in signed sums.")
D['D-TEST-21'] = "GCP and AWS fakes test the cloud wizard in T1 and T2, real accounts at M8's exit and every release."
D['D-PHASE-14'] = ("Owner decision 817's wizard and enclave platform land at M8, tested in real accounts; only GCP's public "
                   "release awaits Google.")
Q['Q-TRUST-11'] = ("May the apps set up indexers and enclaves in the person's own cloud, and what does that cloud see?",
                   "Yes, owner decision 817: on GCP and AWS; a plain VM's cloud sees its memory.")

# Owner decision 816's last round (answers 19-26, 2026-12-01) and owner decision 815's follow-ups 13-17: islands pair
# for reach alone (answer 19); sockets' listeners list replaces api's store and receiver rows (23); D-ACL-28's session
# stays open to any device of the network (24); a paired device reads the receiver's mail live (25); a payment in a
# grace hands the log back (20), a site loss keeps the grace (21) and a lapse's mail stops at its paid limit (22); and
# the record seam's last whole holds stream, entry version 3 signing the body's hash (815's 13, 14, 16 and 17). Its
# new items, in section order, then the items it changed.
for _k in ('D-TRUST-13', 'D-CORE-27', 'D-PROTO-26', 'D-TEAM-41', 'D-TEAM-42', 'D-ACL-29', 'D-SOCK-21', 'D-SOCK-22',
           'D-MAIL-22', 'D-MCP-40', 'D-MCP-41', 'D-BRIDGE-29', 'D-BRIDGE-30', 'D-SDK-40', 'D-SDK-41', 'D-PHASE-15'):
    assert _k not in D, (_k, 'row exists')
for _k in ('Q-TEAM-13', 'Q-TEAM-14', 'Q-ACL-13', 'Q-SOCK-5'):
    assert _k not in Q, (_k, 'row exists')
D['D-TRUST-13'] = ("No server decides a pairing: the person compares one pairing number on both devices; paired devices "
                   "get reach alone.")
D['D-CORE-27'] = ("`storage.pairings`, `storage.pair` and `storage.unpair` back `ur pair add`, `rm` and `ls`, never MCP; "
                  "one unpairing ends both directions.")
D['D-PROTO-26'] = ("HeadCheck's auth rows, vetoes and pins stay within one Community store; paired devices compare only "
                   "shared repos' heads.")
D['D-TEAM-41'] = ("Island devices pair directly by one compared pairing number; each island admits the other; reach under "
                  "its policy; designation retires.")
D['D-TEAM-42'] = ("Pairing route on `evs/store`; bit-5 admissions for reach alone, keyless; reach answers give address, "
                  "routes, token paths; `unpaired` keeps clients.")
D['D-ACL-29'] = ("Paired devices act as the member's device for reach rules and Harness attach only: no repos, keys or "
                 "config.")
D['D-SOCK-21'] = ("Sockets lists a name's live listeners, with marks, to its network's clients; holders and receivers found "
                  "there, no api row.")
D['D-SOCK-22'] = ("`POST /socket/listeners` pages live leases with `store_genesis` under the claim; receiver race: serving "
                  "never yields, else lower `sidecar_id` keeps.")
D['D-MAIL-22'] = ("Remote mail is the receiver's own mail service on `evs/store` http streams, not IMAP; approvals stay "
                  "where acts start.")
D['D-MCP-40'] = ("Single-entry batches parse by framing, lone entries journal to `ingested/`, writer bodies are Blobs, and "
                 "version 3 signs bodies' hashes.")
D['D-MCP-41'] = ("MCP mail on a paired device runs through remote mail, offline answering `EVS_HOLDER_OFFLINE`, never "
                 "queued; unpaired answers `MAIL_ON_RECEIVER`.")
D['D-BRIDGE-29'] = ("Community addresses derive from ids within the network's block; paired devices route each other; "
                    "D-ACL-28's dials are routed.")
D['D-BRIDGE-30'] = ("SHA-256 derives the block and addresses; claims checked; meets settled by the greater id moving; no "
                    "block cycling; downgrades re-derive.")
D['D-SDK-40'] = ("`Storage().Pairings()`: candidates, start, confirm, unpair, list; apps pair while open, browsers never; "
                 "hosted and network stores refuse.")
D['D-SDK-41'] = ("`SidecarMail` on Community: remote mail when paired, `MAIL_ON_RECEIVER` when not; `GetMailPlace` says "
                 "which; acts never queue offline.")
D['D-PHASE-15'] = ("Pairing bits reserved at M2; listeners list and pairing at M5; remote mail M7; app pairing M8; paired "
                   "sends M9.")
Q['Q-TEAM-13'] = ("How do a Community person's devices reach one another with no store indexer?",
                  "Owner decision 816, answer 19: islands pair for reach alone, at derived addresses.")
Q['Q-TEAM-14'] = ("What happens to the log when a network pays inside a grace after its store moved down?",
                  "Owner decision 816, answer 20: api re-adopts it through the adopt route; gates enforce again.")
Q['Q-ACL-13'] = ("May a device read the listener list of a Community island it is not paired with?",
                 "\"Any device of the network\", owner decision 816's answer 24: yes, by D-ACL-28's session.")
Q['Q-SOCK-5'] = ("How does a Community device find its store's holder and mail receiver, which no server row names?",
                 "Owner decision 816, answer 23: sockets lists live listeners; api keeps no rows.")

# The last round's changes to existing items: no store or receiver row at api, pairing beside each island's own
# admissions, the receiver as the `smtp/25/mx` listener, the graces' three answers (20-22), DATA mode's held body (815),
# and §22's range (FS-149).
for _k, _start in [('D-TRUST-11', 'A Community holder is D-TRUST-1'), ('D-REPO-10', "Community's storage service is"),
                   ('D-PROTO-25', 'On Community Hello pins are'), ('D-TEAM-34', "Each Community store's holder runs"),
                   ('D-TEAM-36', 'Logs move between holders whole'), ('D-TEAM-37', 'Devices find the current store by'),
                   ('D-TEAM-38', 'On Community api reads no log;'), ('D-ACL-27', 'On Community admission is'),
                   ('D-ACL-28', 'Two islands of one network hold'), ('D-SOCK-17', 'Holders serve `evs/store`'),
                   ('D-KEYS-28', 'Community gkm objects live'), ('D-EVS-73', 'Each device holds its island'),
                   ('D-EVS-74', 'A holder plays every hosted role'), ('D-EVS-80', 'Upgrades open with a whole move'),
                   ('D-SMTP-20', 'DATA mode proves every message octet'), ('D-MAIL-17', 'A Community network has one'),
                   ('D-MAIL-19', 'Without a store indexer only'), ('D-MAIL-21', 'In either grace prior receivers'),
                   ('D-MCP-37', 'MCP has no storage tool'), ('D-MCP-38', 'On Community approvals verify'),
                   ('D-BRIDGE-16', '`ur bridge block` refuses'), ('D-BRIDGE-28', 'On Community bridge statements'),
                   ('D-OPS-23', "Taskworker's hourly `DowngradeGracePass`"), ('D-QUOTA-15', 'Device-to-holder'),
                   ('D-QUOTA-19', "A lapse's mail deposits pass"), ('D-TEST-10', 'Every state machine of §7-§21'),
                   ('D-PHASE-13', 'Islands and graces land at M2')]:
    assert D[_k].startswith(_start), (_k, 'row moved')
D['D-TRUST-11'] = ("A Community holder is D-TRUST-1's untrusted server; URnetwork keeps no store or receiver row, decides "
                   "no pairing, checks clients only.")
D['D-REPO-10'] = ("Community's storage service and pairing are the root's `storage_` files, running injected engines; "
                  "never on `ios_extension` or `sidecar_http`.")
D['D-PROTO-25'] = ("Community Hello pins are the current store's admissions, paired devices' by bit 5; only two "
                   "restricted sessions cross stores otherwise.")
D['D-TEAM-34'] = ("Each Community store's holder runs its log in every role 7.9 gives api, which keeps no log or store "
                  "row.")
D['D-TEAM-36'] = ("Logs move between holders whole and first; api adopts one at upgrades and, by the adopt route, at "
                  "grace renewals.")
D['D-TEAM-37'] = ("Devices find the store by the list's `network` entry, check its Genesis hash, and join by safety "
                  "number or pairing.")
D['D-TEAM-38'] = ("On Community and local-store Pro api reads no log; revoking devices remove revoked clients at api, "
                  "an `unpaired` one refused.")
D['D-ACL-27'] = ("On Community admission is the current store's alone; other islands' sidecars are unadmitted, but for "
                 "D-ACL-28 and pairing's reach admission.")
D['D-ACL-28'] = ("Any device of the network holds a restricted session with an unpaired island: listeners live ask and "
                 "listed dials only.")
D['D-SOCK-17'] = ("Holders serve `evs/store`, marked network or island, Genesis hash claimed; unadmitted dials use the "
                  "list; paired callers get pairing forms.")
D['D-KEYS-28'] = ("Community gkm objects live in local stores, holders serving gkm's routes; islands key their own groups, "
                  "delivering paired devices none.")
D['D-EVS-73'] = ("Devices hold islands, pairable for reach, until a store indexer holds the network store, which the "
                 "listeners list finds.")
D['D-EVS-74'] = ("Holders play every hosted role by stream identity, with no tokens; paired devices get only unpair, "
                 "reach and remote mail.")
D['D-EVS-80'] = ("Upgrades are whole moves api adopts; graces keep hosted copies read-only, paying hands the log back, "
                 "site loss re-seeds.")
D['D-SMTP-20'] = ("DATA mode proves every octet in one-record parts, holding the body up to `smtp_data_proof_bytes`; BDAT "
                  "never holds; larger gets DSNs.")
D['D-MAIL-17'] = ("Community's receiver is the `smtp/25/mx` listener; races go serving first, then lower `sidecar_id`; "
                  "readers alarm on two; moves by migration.")
D['D-MAIL-19'] = ("Only the receiver's island holds mail; paired devices use it live, unpaired ones offering pairing or a "
                  "store indexer.")
D['D-MAIL-21'] = ("In either grace prior receivers serve and mail moves first; a lapse's deposits stay within the paid "
                  "limit, ingest waiting.")
D['D-MCP-37'] = ("MCP has no storage tool: caps, export, import, migrations, pairing and designation are a person's acts; "
                 "agents read `evs_repos`' `store`.")
D['D-MCP-38'] = ("On Community approvals verify against the requester's current store; no gate checks them; no approval "
                 "crosses a pairing.")
D['D-BRIDGE-16'] = ("`ur bridge block` refuses blocks outside 100.64/10 and RFC 1918, and any on Community; readers alarm; "
                    "renumbering keeps host bits.")
D['D-BRIDGE-28'] = ("On Community bridge statements live in current stores; islands reach their own sidecars and paired "
                    "devices; gates check membership only.")
D['D-OPS-23'] = ("Hourly grace pass reads tier and kind once, warns once per mark, shreds one network per cluster; site "
                 "loss re-seeds.")
D['D-QUOTA-15'] = ("Holder and paired-device traffic is sidecar↔sidecar: relayed bytes debit transfer, direct ones "
                   "nothing; local stores send no batches.")
D['D-QUOTA-19'] = ("A lapse's mail deposits pass only under the storage limit it had while paying; past it, senders "
                   "retry.")
D['D-TEST-10'] = ("Deterministic fault schedules FS-1 to FS-150 test every state machine of §7-§21 against FI-1 to FI-35, "
                  "beside TLA+ and Porcupine.")
D['D-PHASE-13'] = ("Islands and graces land at M2, network store and listeners list at M5, the apps' bar and wizard at "
                   "M8.")
assert Q['Q-MAIL-2'][1].startswith('Always-on receivers, apps only while open; on Community one receiver'), 'Q-MAIL-2 row moved'
Q['Q-MAIL-2'] = (Q['Q-MAIL-2'][0], "Always-on receivers, apps only while open; on Community the `smtp/25/mx` listener, "
                 "paired devices reading live.")

# Owner decision 818's third statement (2026-12-01): the product named recURd is named sidecar, in the summaries of the
# items whose section text the rename changed; Q-DNS-3's recurd.dev is deprecated, its redirect standing.
for _k, _a, _b in [
        ('D-PHASE-1', 'each recURd stage releases once whole.', 'each sidecar stage releases once whole.'),
        ('D-PHASE-8', 'no recURd stage waits for it.', 'no sidecar stage waits for it.'),
]:
    assert D[_k].count(_a) == 1, _k
    D[_k] = D[_k].replace(_a, _b)
for _k, _row in [
        ('Q-CTX-3', ('What is a sidecar team in URnetwork terms?', Q['Q-CTX-3'][1])),
        ('Q-TRUST-6', ('Should the sidecar product get its own issuer and keys (X17)?',
                       'Not initially; the sidecar product uses the main services.')),
        ('Q-DNS-3', ('[X17] Which roots and keys does the sidecar product use?',
                     'ur.io/recurd on the main bringyour.com services; recurd.dev, deprecated, redirects; no dedicated '
                     'keys.')),
        ('Q-PHASE-2', ("Does the sidecar product's second stage wait for email approvals?", Q['Q-PHASE-2'][1])),
]:
    assert 'recURd' in Q[_k][0], _k
    Q[_k] = _row

# Owner decision 820 (2026-12-01): recurd.dev redirects to https://ur.io/app, which Q-DNS-3's amended answer names.
_a = 'recurd.dev, deprecated, redirects; no dedicated keys.'
assert Q['Q-DNS-3'][1].count(_a) == 1, 'Q-DNS-3 row moved'
Q['Q-DNS-3'] = (Q['Q-DNS-3'][0], Q['Q-DNS-3'][1].replace(_a, 'recurd.dev, deprecated, redirects to ur.io/app; no dedicated keys.'))

# Owner decision 819 (2026-12-01): `ur install` installs integration skills for every capability (§16.7) and grows to
# agy, gemini and copilot; `evs_repos` names each repo's `ur://` URL and ref mode; skills directories join the
# agent-config O rule; the server's instructions point at the skills (§16.4); `ur uninstall` is new.
assert 'D-MCP-42' not in D, ('D-MCP-42', 'row exists')
D['D-MCP-42'] = ("`ur install` installs sealed core and area skills; `evs_repos` names URLs and ref modes; instructions "
                 "point at skills.")

# Owner decision 820's second and third statements (2026-12-01): the page is ur.io/app, where recurd.dev redirects.
_a = 'ur.io/recurd on the main bringyour.com services; recurd.dev, deprecated, redirects to ur.io/app; no dedicated keys.'
assert Q['Q-DNS-3'][1] == _a, Q['Q-DNS-3'][1]
Q['Q-DNS-3'] = (Q['Q-DNS-3'][0], 'ur.io/app on the main bringyour.com services; recurd.dev, deprecated, redirects there; '
                'no dedicated keys.')

# Owner decision 821 (2026-12-03): double signatures, and what else rests on a 256-bit elliptic curve.
for _k in ('D-TRUST-14', 'D-REPO-12', 'D-CORE-28', 'D-PROTO-27', 'D-PROTO-28', 'D-PROTO-29', 'D-TEAM-43', 'D-TEAM-44',
           'D-SOCK-23', 'D-TLS-17', 'D-MCP-43'):
    assert _k not in D, (_k, 'row exists')
D['D-TRUST-14'] = "Nothing rests on a 256-bit curve alone but what §2.6's Algorithms lists, each with its risk."
D['D-REPO-12'] = "Releases carry RSA-4096 and ML-DSA-65 signatures; `install.sh` checks the first, `ur` both."
D['D-CORE-28'] = "Every signing key but agent subkeys is one 32-byte seed deriving an Ed25519 and an ML-DSA-65 half."
D['D-PROTO-27'] = "Every `Signed` is a double signature, Ed25519 and ML-DSA-65; layouts hold the key's hash."
D['D-PROTO-28'] = "A `Hello` carries the identity key's signature over the session's exporter, for that epoch."
D['D-PROTO-29'] = "Between URnetwork's own ends, X25519MLKEM768 alone, and services' certificate chains RSA or P-384."
D['D-TEAM-43'] = "api's tokens and `rev/` objects carry RSA-3072 and ML-DSA-65, both of which must verify."
D['D-TEAM-44'] = "Rows, pins and links hold a signing key's hash; the whole key is kept once, fetched by hash."
D['D-SOCK-23'] = "A ticket is admitted on an HMAC under the listener's lease key; its signature is evidence."
D['D-TLS-17'] = "Device certificates, the mail host's and ACME account keys are ECDSA P-384."
D['D-MCP-43'] = "A `presence` decision is an identity key's double signature with the presence key's countersignature beside it."
for _k, _a, _b in [
        ('D-SOCK-4', 'Ed25519 tickets', 'tickets'),
        ('D-TLS-6', 'own P-256 key', 'own P-384 key')]:
    assert D[_k].count(_a) == 1, (_k, D[_k])
    D[_k] = D[_k].replace(_a, _b)

# Owner decision 822 (2026-12-04): the release keys are RSA-4096 and ML-DSA-87.
_a = "Releases carry RSA-4096 and ML-DSA-65 signatures;"
assert D['D-REPO-12'].count(_a) == 1, D['D-REPO-12']
D['D-REPO-12'] = D['D-REPO-12'].replace(_a, "Releases carry RSA-4096 and ML-DSA-87 signatures;")

# Owner decisions 907-934 (2026-11-25 to 2026-11-30): DESIGN-UI.md's rows for this design, folded by the nineteenth
# fold: roles as RBAC (D-TEAM-3), the conversion in place (D-TEAM-2, Q-TEAM-2) and Team's plans and price (Q-QUOTA-1).
# Q-DNS-3's recurd.dev is owner decision 820's, above, which supersedes 931's ur.io/bot.
assert D['D-TEAM-2'].startswith('admin_user_id stays immutable'), 'D-TEAM-2 row moved'
D['D-TEAM-2'] = "admin_user_id moves once, at a team's creation or a conversion, to a synthetic owner-of-record, then stays."
assert D['D-TEAM-3'].startswith('Seven roles'), 'D-TEAM-3 row moved'
D['D-TEAM-3'] = ("Seven built-in roles beside a team's own, compiled into the policy, several a person; unmapped "
                 "routes owner-only.")
assert Q['Q-TEAM-2'][1].startswith('(a) no'), 'Q-TEAM-2 row moved'
Q['Q-TEAM-2'] = (Q['Q-TEAM-2'][0], "(a) no, amended by owner decision 934: yes, a personal network converts in place.")
assert Q['Q-QUOTA-1'][1].startswith("PLAN's quotas"), 'Q-QUOTA-1 row moved'
Q['Q-QUOTA-1'] = (Q['Q-QUOTA-1'][0], "Community and Pro local; 10 GB hosted with Pro or a Team seat, then credits.")
# The fold's third piece: Q-CTX-3's team was a new network (owner decision 55), which owner decision 934 supersedes.
assert Q['Q-CTX-3'][1].startswith('A new team network'), 'Q-CTX-3 row moved'
Q['Q-CTX-3'] = (Q['Q-CTX-3'][0], "Its creator's personal network converted in place (owner decision 934), beside members' "
                "personal networks.")

# The amended summaries in the folded registers. Status annotations still come from the sections.
D.update({'D-CTX-4': 'Ship urnetwork conversation and service in v1. Require G-SUP-service for delivery. Launch with human '
            'triage. G5 follows v1.',
 'D-TRUST-9': 'Mail and published sidecars check two public resolvers every six hours for unexpected zone records '
              'and keys.',
 'D-PROTO-28': "A `Hello` proves its session's exporter and epoch. Streams keep the opening slot and await a "
               'fresh proof after rekey.',
 'D-PROTO-29': 'Between URnetwork ends require X25519MLKEM768 after Chrome’s greeting and RSA or P-384 service '
               'certificate chains.',
 'D-TEAM-2': 'At Team creation or conversion, admin_user_id moves once to a synthetic owner. Account authority '
             'stays personal. Only Owners delete Teams.',
 'D-TEAM-40': 'Single-use VM key expires within 15 minutes. Verify evidence for persistent disk and '
              'serial-console identity for indexer admission.',
 'D-TEAM-42': 'Keyless bit-5 pairing grants reach alone. Removal to one device leaves islands unpaired until '
              'fresh confirmation.',
 'D-KEYS-10': "M2 freezes the delivery wire on §22.10's evidence; MLS's wire and 0x0010 freeze on its interop "
              'artifact when it returns.',
 'D-DNS-9': 'Custom domains: a verified TXT, a one-time `_acme-challenge` CNAME, a CAA accounturi pin; CNAME '
            'hosts are weak mode.',
 'D-DNS-11': 'A child owner requires an atomic copy of wildcard MX, TXT, A and AAAA at its `<blabel>`.',
 'D-TLS-11': "A custom domain's customer ACME account serves its ordering desktops; the CAA pin excludes "
             'URnetwork only in strong mode.',
 'D-SMTP-15': 'In v1, all plans send from verified custom domains.',
 'D-MAIL-22': "Remote mail is the receiver's own mail service on `evs/store` http streams, not IMAP; approvals "
              'stay where acts start.',
 'D-MCP-9': 'Require signed harness_ok evidence. Require named taint coverage. Refuse relay answers, unverified '
            'hooks and unauthorized actions.',
 'D-MCP-25': 'Session cursors pin versions through unchanged sync. Erasure or lost access ends paging. Bound '
             'waiting by `wait_ms` and report gaps.',
 'D-MCP-42': 'Install plain skills on conformant harnesses. Seal configuration separately. Instructions reference '
             'skills. `evs_repos` names URLs and ref modes.',
 'D-BRIDGE-21': 'Publish narrower rules and generation after commit. Close removed flows. Register before dial '
                'and recheck before first byte.',
 'D-BRIDGE-30': 'SHA-256 derives the block and addresses; claims checked; meets settled by the greater id moving; '
                'no block cycling; downgrades re-derive.',
 'D-SDK-31': 'CheckSend and GetSendResult report domain DATA caps and outcomes. Approval binds one exact send. '
             'Receiving coverage applies only inbound.',
 'D-OPS-8': 'Metrics and logs exclude identifying labels, names and queries. Tunnel duration and opens use kind, '
            'bytes also direction.',
 'D-OPS-23': 'Hourly grace pass rechecks uncharged storage, warns once per mark and shreds one network per '
             'cluster. Site loss re-seeds.',
 'D-QUOTA-6': 'Preserve inbound mail on downgrade. Charge and reserve retained hosted bytes on credits. Only '
              'suspension starts their deletion clock.',
 'D-QUOTA-13': 'Community and Pro store locally. Holders count local bytes. Keep counting and reserving hosted '
               'copies on credits.',
 'D-QUOTA-14': 'After 30 days of suspension and required warnings, delete content only. Retain config, hosted log '
               'and tier. Top-up cancels deletion.',
 'D-QUOTA-17': 'Uncharged hosted mail takes deposits during lapse grace only. Credit storage accepts deposits '
               'while funded and refuses at suspension.',
 'D-QUOTA-18': 'Only recorded customer cancellation counts as chosen. Unknown means lapse. For storage on credits '
               'only suspension starts deletion.',
 'D-QUOTA-19': 'Prior limits bound lapse grace deposits on uncharged storage only. On credits enforce mail caps, '
               'usage limits and suspension.',
 'D-TEST-10': 'Deterministic fault schedules FS-1 to FS-151 test every state machine of §7-§21 against FI-1 to '
              'FI-35, beside TLA+ and Porcupine.',
 'D-MAILDNS-1': 'Check and fix mail security records for burners, other network addresses and custom domains on '
                'every plan.',
 'D-EVS-72': "A local store's service runs EVS over local files, keyless with in-memory soft state and no write "
             'budget.',
 'D-EVS-80': 'Api adopts the log on migration. Uncharged copies follow grace rules. On credits only suspension '
             'starts deletion.',
 'D-MAIL-20': 'Only uncharged market lapse grace admits mail deposits for 90 days. Chosen downgrade grace admits '
              'none for 30 days.',
 'D-MAIL-21': 'Prior receivers serve through uncharged market grace. Move mail first. Lapse deposits respect the '
              'former cap. Ingest waits.',
 'D-QUOTA-3': 'Count hosted bytes nightly and adjust by usage batches. Holders track local caps separately.'})
Q['Q-MCP-2'] = ('Should bare `ur` speak MCP on a terminal?', 'No: it prints help, with a terminal and without one. `ur mcp` speaks MCP, and `ur harness` opens the console (CO-257).')

# Who goes on with a store's move whose device is lost (owner decisions 1292, 1593 and 1620).
assert 'D-EVS-83' not in D
D['D-EVS-83'] = ("Where a device is lost in a storage's move, the side that has everything goes on by an Owner's yes.")

# A refused device learns its own removal (DEC-2, 2026-12-23).
assert 'D-CORE-29' not in D
D['D-CORE-29'] = ("The refusal of a removed device's credential carries the one signed entry that removed it, which "
                  "the device verifies itself.")

# One limit, of connected devices (the owner, 2026-12-27).
for _q in ('Q-CORE-2', 'Q-QUOTA-4'):
    Q[_q] = (Q[_q][0], Q[_q][1] + ' *Changed by owner decision 1515: each is a device and counts like any other.*')

# Key deliveries alone, MLS out of the design (owner decision 1598, 2026-12-27).
for _i in ('D-KEYS-3', 'D-KEYS-4', 'D-KEYS-12', 'D-KEYS-14', 'D-KEYS-18', 'D-KEYS-21'):
    WITHDRAWN_D[_i] = 'owner decision 1598'
    D[_i] = 'It described MLS (owner decision 1598).'
D['D-KEYS-18'] = "It described MLS (owner decision 1598); D-KEYS-27 holds a creation's order of writes."
D.update({
    'D-REPO-2': "Root: client code; engines in `<svc>service`; forwarding's packet side in `device/`; test peers in `mlsinterop/`; "
                'nested cli/, smtpproof/.',
    'D-PROTO-17': 'HeadCheck compares auth pins, generations, ref heads and vetoes, reconciles, and counts only same-pin peers '
                  'as witnesses.',
    'D-TEAM-18': "Every admitted sidecar reads config and directory by wraps, uncapped; an admission's signer delivers, a "
                 "revocation's rotates.",
    'D-TEAM-24': '`SidecarAdmit.capabilities.read_only` limits a device to reading, sign-out, its own ReaderKeys, receipts and '
                 'HeadCheck; never one of k.',
    'D-ACL-17': 'Every reader of a repo, member device or agent, reads through per-generation wraps, without rank or cap.',
    'D-KEYS-1': 'Every group key goes by KeyDelivery wraps alone, under §10.5\'s hierarchy (owner decisions 610, 1598).',
    'D-KEYS-2': 'Every reader of a repo holds per-generation wraps, with no rank, seat or cap (owner decision 1598).',
    'D-KEYS-10': "M2 fixes the delivery wire at entry and freezes it on §22.10's evidence; the security page discloses "
                 'unaudited cryptography.',
    'D-KEYS-15': '`gkm/<group_id>/gen/<g>`, created If-None-Match by the rotator, alone creates a generation; none in a closed '
                 'group.',
    'D-KEYS-16': "KeyHolders: member devices, uncovered agents, live Delegations, recovery keys; a Delegation's key drops at "
                 'revocation, not_after, Suspend or non-reap revocation.',
    'D-KEYS-19': "`gkm:<group_id>` is versioned by generation; work hints go on the acting sidecars' per-client `gkm` topic.",
    'D-KEYS-23': "The directory's readers hold per-generation wraps; an admission's signer delivers to its subject at once.",
    'D-KEYS-26': "gkm routes take 10.6's scopes; a sidecar registers its own ReaderKey under r, rw or admin and delivers under r.",
    'D-EVS-21': '11.13 budgets metadata writes in drive bytes and IOs; leases and push sequence live in Redis; per-network fair '
                'share.',
    'D-PHASE-4': "23.7's M0 items, and X-Wing's known answers, start in M0.",
})
# Direct connections are on (owner decisions 296, 1593).
D['D-PROTO-10'] = "Two sidecars of one network may connect directly unless its direct_links is off; every other pair stays relayed."
D['D-BRIDGE-5'] = "Links run Required to a fixed target with one window client, count-capped in the iOS tunnel alone, direct where allowed."
_ONE = ' Closed by owner decision 1598: deliveries alone.'
Q.update({
    'Q-CORE-5': ('Is the recovery code also a member of each group?', Q['Q-CORE-5'][1]),
    'Q-ACL-9': ('May tagged, ephemeral, CI and cloud sidecars read and write through per-generation X-Wing wraps?', Q['Q-ACL-9'][1]),
    'Q-KEYS-1': ('[X12] Build MLS or fork it?', Q['Q-KEYS-1'][1] + _ONE),
    'Q-KEYS-2': ('[X12] Which ciphersuite?', Q['Q-KEYS-2'][1]),
    'Q-KEYS-3': ('[X12] At what granularity are groups formed?', Q['Q-KEYS-3'][1] + _ONE),
    'Q-KEYS-5': ('What admission evidence must a credential carry?', Q['Q-KEYS-5'][1]),
    'Q-KEYS-9': (Q['Q-KEYS-9'][0], 'No: every group key goes by deliveries (owner decision 1598, after 610 and 1).'),
    'Q-KEYS-11': (Q['Q-KEYS-11'][0], '(a) 30 days, then until every device had read them; since owner decision 1598 there are none.'),
    'Q-KEYS-14': (Q['Q-KEYS-14'][0], '(a) also the device that signed the change.' + _ONE),
    'Q-KEYS-15': (Q['Q-KEYS-15'][0], '(b) no cap on member devices.' + _ONE),
    'Q-KEYS-16': (Q['Q-KEYS-16'][0], '(a), owner decision 182: a group of its own.' + _ONE),
})

# Owner decisions 1718 to 1722 (2026-12-29): `ur tun`'s root helper, §17.11.1, and its four questions.
for _k in ('D-BRIDGE-31', 'D-BRIDGE-32', 'D-BRIDGE-33', 'D-BRIDGE-34'):
    assert _k not in D, (_k, 'row exists')
for _k in ('Q-BRIDGE-12', 'Q-BRIDGE-13', 'Q-BRIDGE-14', 'Q-BRIDGE-15'):
    assert _k not in Q, (_k, 'row exists')
D['D-BRIDGE-31'] = ("A root helper opens `ur tun`'s device and sets addresses, routes and names by two requests, each "
                    "held to its bounds.")
D['D-BRIDGE-32'] = "The helper hears one account; the one yes at its installation covers default traffic, and says so."
D['D-BRIDGE-33'] = ("One run is one tunnel, the connection its lease: either end's death takes all off; protocol 1 stays; "
                    "no self-update.")
D['D-BRIDGE-34'] = ("The helper is installed on a yes on /dev/tty and the system's own question, never by an agent; "
                    "packages carry it off.")
Q['Q-BRIDGE-12'] = ("Does default traffic through the helper need a yes of its own?",
                    "(b), owner decision 1719: one yes covers all, and the question says so.")
Q['Q-BRIDGE-13'] = ("How does a repaired helper get in where ur's own update has no root step?",
                    "(a), owner decision 1721: the password once more, only when the helper itself must change.")
Q['Q-BRIDGE-14'] = ("Does the Windows helper bring `wintun.dll`?",
                    "(a), owner decision 1722: yes, the pinned one, once counsel has read its license.")
Q['Q-BRIDGE-15'] = ("Does a release wait for the helper's review?",
                    "(b), owner decision 1720: the first release waits, on all three systems, and we review in house.")
