# Tenth assembly (2026-11-06): data_appx9.py with Appendix G reading the v8 header.
# Appendix D, E, F, G and H data for DESIGN.md, seventh assembly (2026-11-05). Starts from data_appx6.py (loaded
# with runpy) and re-derives each appendix from the sections as edited by the peer-review fix round and the
# re-verification fix round, after owner decision 140's record was corrected and Q-EVS-9 closed (§11.17).
# Sources: the Interfaces subsections (with §12.8's route table), §2.8, §4.6's connect-change table and §19.7's
# migration groups; where a row needs more, the subsection that owns the value (§6.11, §7.9, §11.12, §16.8,
# §17.8, §19.6, §19.11). Each row follows its section's current text, which governs.
#
# Unchanged since the sixth assembly, and checked against the current text: §6.11's MessageType catalog and
# SignedType registry, every proto message set (83 messages; only two comments changed), the object families of
# §11.8 and §10.6, §19.7's Redis tags, every "Departures from PLAN.md" subsection, §2.8's census (v5, 90 rows,
# 5 withdrawn) and the nine research sheets with their 54 citations.
#
# What changed:
#   D  0x18 and 0x19 name their SignedType ranges, and carried rows name the ranges §6.11's registry assigns
#      them; GroupForm is the one gkm write a repo re-seeded as deleted takes; EvsPush's random per-statement
#      slot ids; ERASE's 409 NOTHING_TO_ERASE and P1 queue; SidecarAdmit's not_after for agents only; the
#      authorization log's fold; GrantRevoke, Suspend and Unsuspend declared in protocol/bridge/auth.proto;
#      EvsPathMap's key gains its `<map>` segment (§11.8); rows the earlier assemblies lacked: §17.8's bridge
#      statements (rule ids derived from effect_key), §9.9's `ur share` header (§9.15 lists it), and
#      RecordHeader and RetentionPolicy beside the other record primitives.
#   E  routes: the ephemeral mint's close capability (auth-client, enroll, /sidecar/close), the poll's lease
#      write, §7.9's append limits on the log routes, reseed by member devices other than read_only ones and
#      two-member adoption, GroupForm and evs re-seed of a deleted repo, DELETE as admin, evs's refusal classes,
#      ERASE through slots/delete, subscriptions as Redis leases, registration pages, the MTA-STS publish's
#      stand-in grant, §12.8's stored-result rule, `mail_send`, `QuotaLimits`. Tables and keys:
#      network_acl_head's restore replay, network_client_lease in MG1 with seen_time and close_sha256,
#      approval_use as §12.8's DNS gate, the dump's schedule and exclusions, `{acl_}q`, `{acl_}e`'s 10 min ttl,
#      `{scp_}hb` as the lease-write gate, `{tcb_}` as a sorted set, `{gka_}`'s 31 d, `{nvb_}`'s allowances and
#      reports. Services: api, sockets, connect residents, monitor, config (sidecar.yml's keys), file cluster,
#      xops. Connect changes: C5 gains EgressDecision.IdleTimeout; CONNECT is read from §4.6 at load time,
#      verbatim, and INTRO['E_CONNECT'] links owner decisions 85 and 86 as well as 22.
#   F  the Departures subsections are unchanged, and no row cites Q-EVS-9 or an item whose status changed;
#      PLAN.md:55 gains owner decision 136's Redis leases (§11.10), and PLAN.md:5, :25 and :104 put their
#      placeholders in code spans.
#   G  APPX_G, computed from §2.8 at load time (and by appendix_g(text) for any other copy).
#   H  RESEARCH unchanged; RESEARCH_CITES, computed at load time, gives the sections citing each sheet.
# INTRO holds each appendix's lead paragraph, updated to these sources.
import runpy, pathlib, re, collections

_HERE = pathlib.Path(__file__).resolve().parent
_P = runpy.run_path(str(_HERE / 'data_appx6.py'))
_SECTIONS = _HERE.parent / 'sections'


def _replace(rows, key, new):
    out, hit = [], False
    for r in rows:
        if r[0] == key:
            hit = True
            if new is not None:
                out.append(new)
        else:
            out.append(r)
    if not hit:
        raise KeyError(key)
    return out


def _insert_after(rows, key, new):
    i = [r[0] for r in rows].index(key)
    return rows[:i + 1] + [new] + rows[i + 1:]


def _insert_before(rows, key, new):
    i = [r[0] for r in rows].index(key)
    return rows[:i] + [new] + rows[i:]


def _section(num):
    hits = sorted(_SECTIONS.glob(f'{num:02d}-*.md'))
    assert len(hits) == 1, (num, hits)
    return hits[0].read_text()


# ------------------------------------------------------------------ lead paragraphs
INTRO = {
    'D': ("Messages on the sidecar subprotocol (connect subprotocol id 21842), from §6.11's `MessageType` catalog and "
          "the sections' Interfaces subsections. `Envelope.type` is service << 8 \\| message; §6 assigns numbers and "
          "owners define the messages. ControlId messages ride `PushHint` on a topic (§6.8) and are hints: clients "
          "resync over HTTPS on any gap. Services 0x11 (§8) and 0x18 (§16) define no messages, nor 0x19 (§17) of this "
          "design's own; DESIGN-COMPUTE.md adds EVIDENCE and EVIDENCE_RESULT (0x1406, 0x1407) and LISTENERS and "
          "LISTENERS_RESULT (0x1901, 0x1902) (owner decisions 752, 770), which §6.11's fence holds and this table "
          "lists. Each "
          "statement carried in `Signed` has a `SignedType` in §6.11's registry, service << 8 \\| n, which the "
          "signature covers. The keyless device role parses only `protocol/bridge`'s `signed.proto`, `auth.proto` "
          "and `bridge.proto` (§4.4)."),
    'E': ("Compiled from the sections' Interfaces subsections and the tables they point to (§12.8's routes), with "
          "§2.8, §4.6, §19.4, §19.5, §19.6 and §19.7. Routes are documented in sidecar/api/sidecar.yml and classified in "
          "server/api/route_authz.go (§7); migrations continue from 926, each group pending under `sidecar_pending` "
          "until its own milestone's Gn-out registers it (§19.7). evs and gkm keep no Postgres rows: their durable "
          "state is objects in the file cluster (owner decision 2), placed per repo on one metadata cluster (owner "
          "decision 145), and Redis holds only their soft state (owner decision 136)."),
    'E_CONNECT': ("§4.6's rows for connect's `sidecar` branch, verbatim (X9). Dispositions follow owner decisions 22, "
                  "85 and 86 (C14 into M4, C18 in M6), 609, which withdraws C19, 691 and 692 (C21 and C22), 730 "
                  "(C23), 794, which brings C4 forward to M13a, and 821 (C24 and C25), under D-REPO-5, C26 and C27 following none of their own: each change is generic, additive, off by default and wire-compatible, tested in "
                  "connect and merged to connect `main` first, but C21 and C23, which correct connect's own session "
                  "recovery and restart path, and C27 are on by default, and C21 to C23 and C27 reach `main` by the owner's upstreaming."),
    'F': ("Every statement in sidecar/design/PLAN.md (381 lines), traced to the sections that carry it. Status values: kept, "
          "refined, amended, superseded by the owner directive, departed (with the Q- item and owner decision that "
          "settled it), and n/a. Built from the PLAN review's table and updated to the edited sections' \"Departures "
          "from PLAN.md\" subsections, which give the arguments; \"owner N\" in the status column cites owner "
          "decision N."),
    # INTRO['H'] takes .format(research_rel=...), the research directory relative to DESIGN.md.
    'H': ("The research fact sheets of 2026-11-03 that the sections cite as `[R:key]`, copied to "
          "[{research_rel}/]({research_rel}/). Each cites code as repo/path:LINE and external sources by URL with "
          "dates."),
}

# ------------------------------------------------------------------ Appendix D: numbered messages (§6.11)
MESSAGES = list(_P['MESSAGES'])
MESSAGES = _replace(MESSAGES, '(service 0x18)',
    ('(service 0x18)', '—', '—',
     "§16 defines no messages in v0; records use §11's hints, and its statements are `SignedType` 0x1801-0x1804", '§16.14'))
MESSAGES = _replace(MESSAGES, '(service 0x19)',
    ('(service 0x19)', '—', '—',
     "§17 defines none: bridge rules ride the config repo (owner decision 5), its statements and `WindowDelegation` "
     "being `SignedType` 0x1901-0x1908; `BridgeSlice` is withdrawn", '§17.16'))
# The pairs §6.11's fence holds that the table above left out: remote search and the disclosed SHTS, and
# DESIGN-COMPUTE.md's two, which §6.11's fence took with their code (types.proto).
MESSAGES = _insert_after(MESSAGES, '`EvsHeadCheck`, `EvsHeadCheckResult`',
    ('`SearchRequest`, `SearchReply`', '0x1404, 0x1405', 'app host ↔ indexer (RPC)',
     "Remote search at a designated search indexer, on the pair's Network contract: data where reach allows, "
     "otherwise the control class (D-PROTO-21; owner decisions 175, 178)", '§11.14'))
MESSAGES = _insert_after(MESSAGES, '`SearchRequest`, `SearchReply`',
    ('`EVIDENCE`, `EVIDENCE_RESULT`', '0x1406, 0x1407', "member device ↔ the network's indexer enclave (RPC)",
     "A member's device asking the indexer enclave for its evidence (DESIGN-COMPUTE.md §11.6, §11.10; owner "
     "decision 752)", '§6.11'))
MESSAGES = _insert_after(MESSAGES, '`SmtpProof`, `SmtpProofResult`',
    ('`SmtpHandshake`, `SmtpHandshakeResult`', '0x1607, 0x1608', 'sidecar ↔ smtpedge (RPC), M9',
     "TLS 1.3's disclosed SHTS, sent as soon as the handshake ends; the edge answers OK, or INVALID and ends the "
     "connection; TLS 1.2 sends none", '§14.5'))
MESSAGES = _insert_after(MESSAGES, '(service 0x19)',
    ('`LISTENERS`, `LISTENERS_RESULT`', '0x1901, 0x1902', 'peer ↔ peer (RPC), on the control class too',
     "A host's listeners, asked live (DESIGN-COMPUTE.md §26.8; owner decision 770)", '§6.11'))
# Service discovery's watch, which §6.11's fence took with types.proto's declaration (owner decision 778).
MESSAGES = _insert_after(MESSAGES, '`DnsZoneChanged`',
    ('`DnsSdWatch`, `DnsSdWatchResult`', '0x1B02, 0x1B03', 'peer ↔ peer (RPC), on data-class contracts only',
     "A viewer's watch of a host for the DNS-SD instances the host would let it reach (§17.7.1; owner decision 778)",
     '§12.9.1'))
# DESIGN-COMPUTE.md's support hint, the first value at §16's service byte, which §6.11's fence took with types.proto's
# declaration (support-push-topic; the fifteenth fold).
MESSAGES = _insert_after(MESSAGES, '(service 0x18)',
    ('`SupportHint`', '0x1801', 'ControlId → client (topic `support`)',
     "A member's support conversation gained an event: `{product, entry, seq}`, never its content "
     "(DESIGN-COMPUTE.md §28.9; owner decision 783)", '§6.8'))

# ------------------------------------------------------------------ Appendix D: carried messages
# The carried-in cell names a SignedType range only where §6.11's registry comment names the statement itself:
# 0x10xx §9 tickets, 0x11xx §8 acl statements, 0x12xx §7 config records and log statements, 0x13xx §10's GenRotate,
# ReaderKey, ReaderWrap and DelegationWrap, 0x14xx §11's EvsPush and EvsReseed, 0x18xx §16, 0x19xx §17.
CARRIED = list(_P['CARRIED'])
CARRIED = _replace(CARRIED, '`SignedSocketTicket`',
    ('`SignedSocketTicket`', '`StreamOpen.ticket` (`SignedType` 0x10xx)',
     'Single-use 30 s Ed25519 grant naming dialer, listener, name or token path, the authorization-log position that '
     'allowed it, grant and its expiry', '§9.6'))
CARRIED = _insert_after(CARRIED, '`SignedSocketTicket`',
    ('`ur share` header', '`share/<token>` streams: fixed-width fields, not protobuf',
     "The getter's version, 256-bit secret, get id and resume offset; the sharer's status (ok, spent or changed), "
     "size and SHA-256, then the bytes; served uses never exceed the share's count (D-SOCK-16)", '§9.9'))
CARRIED = _replace(CARRIED, '`GenRotate`, `LeafWrap`',
    ('`GenRotate`, `LeafWrap`', '`gkm/<group_id>/gen/<g>`, created If-None-Match by the rotator; `GET '
                                '/gkm/groups/<id>/gen`, `/drop-key`; `SignedType` 0x13xx',
     'The signed statement creating generation g, the only place a generation exists: its commitment, cause, auth pin, '
     'key-holder digest, GenLink, an optional wrap for every leaf, and the drop key for deposit kinds', '§10.5'))
CARRIED = _replace(CARRIED, '`ReaderKey`, `ReaderWrap`, `DelegationWrap`',
    ('`ReaderKey`, `ReaderWrap`, `DelegationWrap`', 'gkm over HTTPS (`/gkm/reader-key`; '
                                                    '`gkm/<group_id>/wrap/<g>/<c8>/<recipient>/<k8>`); `SignedType` 0x13xx',
     "A reader's signed X-Wing key, valid 7 days; a KeyDelivery of RK_g to it, or to a live Delegation's reader "
     "key, naming the key it seals to, so sidecars without a leaf read at once (owner decisions 114, 144)", '§10.5'))
CARRIED = _replace(CARRIED, '`RecoveryBind`, `RecoveryRebind`, recovery wraps',
    ('`RecoveryBind`, `RecoveryRebind`, recovery wraps', 'the config repo (§7.9; `SignedType` 0x12xx); '
                                                         '`/gkm/recovery/<member_id>/wraps`',
     "A member's signed recovery-key binding and its successor, and the wraps of repo-key generations to that key",
     '§7.9, §10.8'))
CARRIED = _replace(CARRIED, '`AuthorityProposal`, `AuthorityCosign`, `RecoveryVeto`',
    ('`AuthorityProposal`, `AuthorityCosign`, `RecoveryVeto`', 'authorization-log statements (`SignedType` 0x12xx)',
     "k-of-n and recovery-signed statements as a first signer's proposal plus each further signer's cosign, and an "
     "admin device's veto in a recovery window (owner decisions 110, 127)", '§7.9'))
CARRIED = _replace(CARRIED, '`EvsPathMap`',
    ('`EvsPathMap`', '`pmap/<repo>/<ref>/<p>/<map>/<part>/_`, `<map>` its `path_map_sha256`',
     "Signed old-to-new token-path moves for a path epoch, with names re-sealed, bound to the source head it maps; "
     "the committed map stays with the ref's history", '§11.6, §11.8'))
CARRIED = _replace(CARRIED, '`GroupForm`',
    ('`GroupForm`', '`POST /gkm/repos/<id>/forms`',
     "Creates or re-forms a repo's MLS group, chaining groups; the only gkm write a repo re-seeded as deleted takes "
     "(§19.10)", '§10.6'))
CARRIED = _replace(CARRIED, '`EvsPush`, `EvsPushPart`, `EvsUploadReceipt`, `EvsSealLease`',
    ('`EvsPush`, `EvsPushPart`, `EvsUploadReceipt`, `EvsSealLease`',
     '`PUT .../segments/<sid>?push=`; `POST /evs/v1/repos/<id>/push`, `/push/<push_id>/<k>`, `/push/<push_id>/lease`; '
     '`SignedType` 0x14xx',
     "A push's signed statement (at most 1 KiB, in its log page), its payload in a batch record; a push over 1 MiB or "
     "1,024 entry writes travels in up to 1,024 hashed parts (D-EVS-20); the ids of the slots it introduces are random "
     "per statement, kept only by a retry of that statement; evs's MAC'd segment receipts, so uploads write nothing to "
     "the metadata cluster (D-EVS-34); a git-mode seal lease of at most 2 min", '§11.6, §11.8'))
CARRIED = _replace(CARRIED, '`EvsReseed`; ERASE pushes',
    ('`EvsReseed`; ERASE pushes', "a repo's log; the repo's `erasure` ref; `SignedType` 0x14xx",
     "A repo admin's signed statement letting readers accept a re-seeded head below their pin; a committed push "
     "destroying every key of the slots it names, in every representation, refused when the slots hold none of "
     "those keys (409 NOTHING_TO_ERASE) and queued as P1 past 60 a minute per network", '§11.6, §11.12'))
_GENESIS = ('`Genesis`, `AdminSet`, `MemberAdmit`, `MemberRevoke`, `SidecarAdmit`, `SidecarRevoke`, `SponsorSet`, '
            '`KeyRegister`, `KeyRevoke`, `Delegation`, `DelegationRevoke`, `ServiceSettings`')
CARRIED = _replace(CARRIED, _GENESIS,
    (_GENESIS, 'the config repo (`protocol/config.proto`, `SignedType` 0x12xx; what a device verifies in '
               '`protocol/bridge/auth.proto`)',
     "The customer key authority's signed records; `SidecarAdmit` carries `capabilities.read_only` (D-TEAM-24) and a "
     "not_after for agents only, never for a member device, `SidecarRevoke` a compromise cascade from `since_ms` "
     "(D-TEAM-26), a Delegation a reader key, and ServiceSettings `team_mail`, `stale_leaf_days`, `self_admit`, "
     "`witness_bound_hours` and `scim_signer`", '§7.9'))
_AUTHLOG = '`AuthEntry`, `AuthPin`, `ProjectionHeader`, `ProjectionRows`, `StatementHeader`, `ApiTick`'
CARRIED = _replace(CARRIED, _AUTHLOG,
    (_AUTHLOG, '`proj/<network_id>/<n>/_`, `projrows/<network_id>/<rows_sha256>/_`; `GET /network/config/projection?after=`, `POST /network/config/projection\\|delta`',
     "The authorization log: one hash-chained entry per position n (a signed base with its rows, a statement, or "
     "api's tick), (n, A_n) the pin; every statement begins with a StatementHeader (network, the signer's pin, nonce, "
     "expiry); a base folds the statements and ticks through its folded_through, which a config writer advances once "
     "the unfolded tail spans 1,024 entries or 24 h", '§7.9'))
_GRANTS = ('`GrantActivate`, `GrantRevoke`, `Suspend`, `Unsuspend`, `EvsShare`, `OwnerConfirm`, `RepoCreate`, '
           '`RepoAdmin`, `RepoGrant`, `RepoRevoke`, `RepoDelete`, `RepoRestore`, `AuditOptIn`, `AuditOptOut`')
CARRIED = _replace(CARRIED, _GRANTS,
    (_GRANTS, "authorization-log statements (`acl.proto`, `SignedType` 0x11xx; `GrantRevoke`, `Suspend` and `Unsuspend` in "
              "`protocol/bridge/auth.proto`, which the device role applies); the audit records in heads",
     "Approved runtime grants (each with its StatementHeader; `GrantActivate` once per `grant_id`) and their "
     "revocation, the one-switch suspension, an owner's shares and confirmations of admin-admitted devices (owner "
     "decision 126), repo creation, admins, grants, deletion and restore, and the audit reader", '§8.8'))
_BRIDGE = ('`BridgeBlock`, `BridgeAddress`, `BridgeRoute`, `BridgeMap`, `BridgeEgress`, `BridgeAlias`, '
           '`BridgeWithdraw`')
CARRIED = _insert_before(CARRIED, '`BridgeState`, `Pending`, `BridgeIdentity`, `BridgeShareKey`',
    (_BRIDGE, "admin-signed config heads (the block, standing rules) and authorization-log statements "
              "(`protocol/bridge/bridge.proto`; `SignedType` 0x1901-0x1907)",
     "The overlay block, addresses, approved routes and port maps, egress modes, share aliases and withdrawals, ids "
     "visible and bodies sealed; a decision's rule id is derived by SHA-256 from its use's `effect_key`, so a retry "
     "files one id and a decision activates at most its `uses` rules (§7.9)", '§17.8'))
CARRIED = _replace(CARRIED, '`WindowDelegation`',
    ('`WindowDelegation`', "C13's seal on a bridge link's contracts (`SignedType` 0x1908)",
     "The subject's signed delegation of one window client to one target, which the host verifies against the "
     "subject's pinned identity key or a share's ShareKey before admitting IP flows", '§17.9'))
_RECORDS = ('`RecordHeader`, `RecordEntry`, `RetentionPolicy`, `ApprovalRequest`, `ApprovalDecision`, '
            '`ApprovalCancel`, `ReachReceipt`, `Coverage`')
CARRIED = _replace(CARRIED, '`RecordEntry`, `ApprovalRequest`, `ApprovalDecision`, `ApprovalCancel`, `ReachReceipt`, `Coverage`',
    (_RECORDS, 'sealed evs records (`record.proto`; `SignedType` 0x1801-0x1804); `POST /approval/cancel`',
     "recURd's record primitives; a decision binds its spender and pin, and each use is reserved before its effect "
     "(D-MCP-11, D-MCP-12); an entry's key slot lies outside its signed header, so re-slotting re-signs nothing",
     '§16.8'))

# ------------------------------------------------------------------ Appendix E: routes
ROUTES = list(_P['ROUTES'])
ROUTES = _replace(ROUTES, '`POST /network/auth-client`',
    ('`POST /network/auth-client`', 'OwnClient (existing)',
     "Mint a client token, the pairing child included; a `strict_exp` bearer adds a DPoP proof (§7.4); an ephemeral "
     "mint also returns its close capability once (§7.8)", '§5.15'))
ROUTES = _replace(ROUTES, '`GET /sidecar/sync/poll?cursor=`',
    ('`GET /sidecar/sync/poll?cursor=`', 'Client',
     "Long-poll fallback for push, ≤25 s; 200 `PollResponse`; an ephemeral client's polls also refresh its lease "
     "row, writing it at most once per 300 s while Redis answers (§18.8)", '§6.16'))
ROUTES = _replace(ROUTES, '`POST /sidecar/close`',
    ('`POST /sidecar/close`', "Public: the 128-bit close capability minted with the ephemeral client (§7.7), in a "
                              "text/plain body",
     "An ephemeral page's best-effort unload beacon from the key-origin document, reaping that client at once when "
     "the capability matches its lease row's `close_sha256` (D-SDK-17)", '§6.16, §18.8'))
ROUTES = _replace(ROUTES, '`POST /network/enroll`',
    ('`POST /network/enroll`', 'Public',
     'Enroll with an auth key; an ephemeral mint also returns its close capability once (§7.8)', '§7.17'))
ROUTES = _replace(ROUTES, '`GET /network/config/projection?after=`; `POST /network/config/projection`, `/delta`',
    ('`GET /network/config/projection?after=`; `POST /network/config/projection`, `/delta`', 'Client',
     "Read authorization-log entries; publish a base or a statement, which api sequences into the log within §7.9's "
     "per-network append limits, answering 429 beyond them (revocations, `Suspend`, `BridgeWithdraw` and "
     "`RecoveryVeto` exempt)", '§7.9, §7.17'))
ROUTES = _replace(ROUTES, '`POST /network/config/reseed`',
    ('`POST /network/config/reseed`', 'Client (member devices other than read_only ones; reseed mode only)',
     "Resume the authorization log after a site loss from member devices' verbatim runs and pins: api checks links, "
     "signatures and signer rules against the restored `network_acl_head` and adopts each entry once devices of two "
     "members hold it, never re-sequencing", '§7.9, §7.17'))
ROUTES = _replace(ROUTES, '`POST /gkm/groups`; `GET /gkm/groups/<id>`; `POST /gkm/repos/<id>/forms`',
    ('`POST /gkm/groups`; `GET /gkm/groups/<id>`; `POST /gkm/repos/<id>/forms`', 'Client (gkm token)',
     'Create groups; GroupForm create and re-form, the only gkm write a repo re-seeded as deleted takes (§11.12)',
     '§10.14'))
ROUTES = _replace(ROUTES, '`POST /gkm/key-packages`, `/gkm/key-packages/claim`, `/gkm/reader-key`',
    ('`POST /gkm/key-packages`, `/gkm/key-packages/claim`, `/gkm/reader-key`; `GET /gkm/reader-key/<sidecar_id>`',
     "Client (gkm token: uploads under any of the sidecar's own, claims under rw; §10.6's scopes)",
     "Upload and claim member devices' KeyPackages; register a ReaderKey, valid 7 days, at most once per 24 h after "
     "the first, and read any sidecar's, a public record (owner decision 114)", '§10.14'))
ROUTES = _replace(ROUTES, '`POST /gkm/groups/<id>/wraps/<g>/<c8>`; `/welcome/<n>`, `/group-info`, `/ack`',
    ('`POST /gkm/groups/<id>/wraps/<g>/<c8>`; `/welcome/<n>`, `/group-info`, `/ack`', 'Client (gkm token)',
     'Staged or late ReaderWraps and DelegationWraps (201, 412 with the winner, 403, 409 for a stale kind, '
     'generation or key, 429); Welcomes, sealed GroupInfo, acks (Redis soft state)', '§10.14'))
ROUTES = _replace(ROUTES, '`GET /gkm/groups/<id>/gen?since=`, `/wraps/<g>`, `/drop-key?since=<g>`, '
                          '`/group-info?want=<epoch>`; `GET /gkm/welcomes`',
    ('`GET /gkm/groups/<id>/gen?since=`, `/wraps/<g>?recipient=&want=<k8>&since=`, `/drop-key?since=<g>`, '
     '`/group-info?want=<epoch>`; `GET /gkm/welcomes`', 'Client (gkm token; drop-key also `deposit`)',
     "Generations; the caller's deliveries of g, the object at want first and its prefix on a miss, which hints "
     "wrap-pending (§10.6's late wraps); the newest GenRotate for depositors (up to 64 after since), sealed "
     'GroupInfo on demand (an older one also hints wrap-pending, KF5), pending Welcomes', '§10.14'))
ROUTES = _insert_after(ROUTES, '`GET /gkm/groups/<id>/gen?since=`, `/wraps/<g>?recipient=&want=<k8>&since=`, '
                               '`/drop-key?since=<g>`, `/group-info?want=<epoch>`; `GET /gkm/welcomes`',
    ('`GET /gkm/repos/<id>/holder?without=`', "Client (gkm token), an Owner's own device",
     "Whether another device has the repo's keys, before a lost device's copy of it is given up; nothing of a key",
     '§10.14'))
ROUTES = _replace(ROUTES, '`PUT\\|GET\\|DELETE /evs/v1/repos/<id>[?now=1]`; `POST /evs/v1/repos/<id>/restore`, `/reseed`',
    ('`PUT\\|GET\\|DELETE /evs/v1/repos/<id>[?now=1]`; `POST /evs/v1/repos/<id>/restore`, `/reseed`',
     'Client (evs token; DELETE, restore and reseed `admin`)',
     "Create, read, soft-delete (or shred at once) a repo, DELETE and restore only after their projected RepoDelete "
     "or RepoRestore (else 409 STATEMENT_MISSING); restore within 7 days (409 SHREDDING past it); re-seed after a site "
     "loss, a repo soft-deleted under 7 days coming back deleted (§19.10)", '§11.12, §11.19'))
_PUSH = ('`PUT /evs/v1/repos/<id>/segments/<sid>?push=<push_id>`; `POST /evs/v1/repos/<id>/push`, '
         '`/push/<push_id>/<k>`, `/push/<push_id>/lease`, `/path-epoch`')
ROUTES = _replace(ROUTES, _PUSH,
    (_PUSH, "Client (evs token, `rw`; deposits to the caller's deposit ref)",
     "Upload a segment for an `EvsUploadReceipt`; commit a push with its statement, payload and receipts, in parts "
     "when over 1 MiB (D-EVS-20); a git-mode seal lease; rotate the path key; every refusal carries the push id: "
     "409 and 412 refuse, 429 waits refuse nothing, 503 leaves the outcome unknown", '§11.19'))
ROUTES = _replace(ROUTES, '`POST /evs/v1/repos/<id>/slots/delete`',
    ('`POST /evs/v1/repos/<id>/slots/delete`', 'Client (evs token, `admin`)',
     "Erase key slots: an ERASE push on the repo's `erasure` ref, refused when the slots hold none of the keys it "
     "names (409 NOTHING_TO_ERASE)", '§11.12, §11.19'))
ROUTES = _replace(ROUTES, '`POST\\|GET\\|DELETE /evs/v1/subscriptions`',
    ('`POST\\|GET\\|DELETE /evs/v1/subscriptions`', 'Client (evs token, `r`)',
     'Token-prefix subscription leases, kept as Redis soft state (owner decision 136)', '§11.10, §11.19'))
ROUTES = _replace(ROUTES, '`POST /socket/registrations`',
    ('`POST /socket/registrations`', 'Client (sidecar-classified, on the `strict_exp` allowlist)',
     "Replace the full registration set, in pages of at most 1,024 entries over key ranges under one `set_version`, "
     "each taking a per-client bucket token; returns statuses, server time, keys", '§9.15'))
ROUTES = _replace(ROUTES, '`POST /mail/enable`; `GET /mail/status`',
    ('`POST /mail/enable`; `GET /mail/status`', 'Client',
     "Turn on §12's mail records, the wildcard MX included, and the MTA-STS system publish, for which each receiver's "
     "`smtp/25/mx` listen grant stands in for `tls/` grants (§9.10); status", '§15.15'))
ROUTES = _insert_after(ROUTES, '`POST /mail/enable`; `GET /mail/status`',
    ('`POST /mail/enable-again`', "Network, Admin role, a person's own act",
     "Take back an Owner's or Admin's turning mail off (owner decision 1257)", '§15.15'))
ROUTES = _insert_after(ROUTES, '`POST /mail/enable`; `GET /mail/status`',
    ('`POST /mail/disable`', "Network, Admin role, a person's own act",
     "Turn mail off for the whole network; its addresses, stored mail and devices' published keys stay "
     "(owner decision 1166)", '§15.15'))
ROUTES = _replace(ROUTES, '`POST /dns/records`',
    ('`POST /dns/records`', "Service token (aud `dns`); §8.10's gate for §8 `admin` on `dns:<host>` (I-8)",
     "The same for sidecars and §16's tools; under a decision, a retry under its `Idempotency-Key: <effect_key>` gets "
     "the stored result while its `approval_use` row lasts, else §16.6's spend check consumes a use in the write's "
     "transaction (D-MCP-11, D-MCP-12); on Community no use is kept, and one marked `approval.again` writes nothing "
     "and gets 409 `use_not_kept`", '§12.8'))
ROUTES = _replace(ROUTES, '`POST /smtp/dkim-keys`',
    ('`POST /smtp/dkim-keys`', 'Client with `mail_send`', "Publish DKIM selectors: the network's and replying burners'",
     '§14.14'))
ROUTES = _replace(ROUTES, '`GET /network/members`; `POST /network/member-invite`, `/member-remove`, `/member-leave`',
    ('`GET /network/members`; `POST /network/member-invite`, `/member-remove`, `/member-suspend`, `/member-restore`, '
     '`/member-leave`', 'Network, role-gated',
     "Members and invitations; `/member-remove`, `/member-suspend` and `/member-restore`, as `/remove-client` and "
     "`/remove-clients` for another person's client, take a signed `statement` (owner decision 1590)", '§7.10'))
ROUTES = _insert_after(ROUTES, '`GET /sidecar/limits`',
    ('`GET /sidecar/directory-groups`', "Client (a standing device of an Owner or Admin, or the `scim_signer`'s)",
     "The people of each group at the Team's sign-in provider, with the time of each change", '§7.6'))
ROUTES = _insert_after(ROUTES, '`GET\\|PUT\\|DELETE /network/bridge/share/<share_id>`',
    ('`PUT /network/bridge/share/<share_id>/statement`', "Client (an Owner's or Admin's device of either network)",
     "What this network signed of its side: its devices with a part in the share, each with its end", '§8.11'))
ROUTES = _replace(ROUTES, '`GET /sidecar/limits`',
    ('`GET /sidecar/limits`', 'Client', '`QuotaLimits` for local pre-checks', '§20.14'))

# ------------------------------------------------------------------ Appendix E: tables, Redis keys, object families
TABLES = list(_P['TABLES'])
TABLES = _replace(TABLES, '`network_acl_head`, `network_acl_ack` (7 d); `network_client.acl_subject_client_id`',
    ('`network_acl_head`, `network_acl_ack` (7 d); `network_client.acl_subject_client_id`', 'api',
     "Newest verified authorization-log position n and A_n with `has_document`, deleted with the network and, after a "
     "Postgres restore, advanced from verified `proj/` entries before the exchange and `CreateContract` reopen (§19.10); "
     "propagation acks; policy subject per client", 'MG2', '§8.17'))
TABLES = _replace(TABLES, '`mail_network`, `mail_host_key`, `mail_direct_mx`, `mail_connection_record` (hourly partitions, 24 h)',
    ('`mail_network`, `mail_host_key`, `mail_direct_mx`, `mail_connection_record` (hourly partitions, 24 h)', 'mxedge',
     "Mail-enabled networks; receiver host keys (`mx` or `mx.<scope>`); Team direct-MX receivers; router sessions in "
     "10 s batches, without sender address or burner label, dropped once any §21.9 hold has copied its network's rows",
     'MG7', '§15.15'))
TABLES = _replace(TABLES, '`network_client_lease`',
    ('`network_client_lease`', 'api',
     "One row per ephemeral client, inserted at its mint: `seen_time`, its newest poll, written at most once per 300 s "
     "while Redis answers, and its close capability's SHA-256; read by the reaper, deleted with its client", 'MG1', '§6.16, §18.15'))
TABLES = _replace(TABLES, '`approval_use`',
    ('`approval_use`', 'api',
     "One reserved use of a server-gated decision with its stored result, in the gated write's own transaction (§12.8's "
     "DNS gate), so a retry under its `effect_key` gets that result; kept 1 d after not_after", 'MG5', '§12.8, §16.14'))
TABLES = _replace(TABLES, 'The sidecar dump',
    ('The sidecar dump', 'xops (planetoid pulls its `pg-sidecar` stream)',
     "A daily dump, 02:30-02:50 UTC, of the tables §19.7's groups create but those whose §2.8 ttl is at most 7 d, "
     "which no dump holds; planetoid pulls it first, at 04:00 UTC; the newest 14 generations at each place; the main "
     "dumps exclude the groups' tables (D-OPS-18)", '—', '§19.6'))
_SCP = ('Redis `{scp_<clientId>}` (ver, hint, n, live, tok, ack, hb), `{scp_0}tokgen`, `{wake_<sidecarId>}`, '
        '`{wake_<clientId>}` (counters), `{wakeq_<shard>}`')
TABLES = _replace(TABLES, _SCP,
    (_SCP, 'owning services (evs included), connect residents, api, taskworker, the push sender',
     "Push topic versions and hints (1 h); live markers, the token projection and acks; poll markers, which gate the "
     "lease row's `seen_time` write (300 s); the re-projection sentinel; wake limits, rate counters (1 h) and the wake "
     "queue", '—', '§6.16, §18.15, §19.4'))
TABLES = _replace(TABLES, 'Redis `{acl_<networkId>}v`, `{acl_<networkId>}e`',
    ('Redis `{acl_<networkId>}v`, `{acl_<networkId>}e`, `{acl_<networkId>}q`', 'api (the only writer of `e` and `q`)',
     "Signals a new log entry to gate caches (48 h after its last change); the verified projection cache that gates "
     "read through (10 min after the network's last append; owner decision 136); §7.9's append-limit counts (25 h)",
     '—', '§7.9, §8.17'))
_TES = 'Redis `{tes_<network_id>}`, `{tes_<network_id>}n`, `{tcb_<ca>_<registered_domain>}`'
TABLES = _replace(TABLES, _TES,
    (_TES, 'tlsedge; certs',
     "Kill switch and its trigger; certs' new-set order budget per CA and registered domain, a sorted set of the last "
     "7 days' orders checked and added to in one script, rebuilt from `network_tls_cert` on loss", '—', '§13.15'))
TABLES = _replace(TABLES, 'Redis `{gka_<group_id>}`',
    ('Redis `{gka_<group_id>}`', 'gkm',
     "Acks: each leaf's newest applied epoch, at most daily (31 d after its last write, and deleted with its group at a "
     "shred); soft state, after whose loss gkm deletes no epoch for 30 d (owner decision 136)", '—', '§10.14'))
_EVSR = 'Redis `{evsq_<repo_id>}`, `{evsl_<repo_id>}`, `{evsh_<repo_id>}`, `{nvb_<set>}`'
TABLES = _replace(TABLES, _EVSR,
    (_EVSR, 'evs; taskworker publishes `{nvb_}`, and every evs, gkm and taskworker process reports into it',
     "The push sequence; subscription leases per path epoch; the verified head cache (10 min); each metadata set's "
     "write-budget calibration, bucket level and P1 and P2 allowances (A1, A2), with the processes' 5 s reports (15 s), "
     "all soft state (owner decision 136)",
     '—', '§11.19, §19.6'))
_PROJ = 'Objects `proj/<network_id>/<n>/_`, `projrows/<network_id>/<rows_sha256>/_`, `rev/`, `hold/`'
TABLES = _replace(TABLES, _PROJ,
    (_PROJ, 'api writes; evs, gkm and gates read (first metadata cluster)',
     "The authorization log, kept from §7.9's retention point, and its bases' rows; signed revocation objects; "
     "preservation holds", '—', '§7.9, §11.8, §21.9'))
_GKMO = ('Objects `gkm/repo/...`, `gkm/<group_id>/epoch/<n>`, `gkm/<group_id>/gen/<g>`, `group-info`, Welcomes, '
         '`gkm/<group_id>/wrap/<g>/<c8>/<recipient>`, `gkm/recovery/...`, `gkm/kp/...`, `gkm/rk/...`')
TABLES = _replace(TABLES, _GKMO,
    ('Objects `gkm/repo/...`, `gkm/<group_id>/epoch/<n>`, `gkm/<group_id>/gen/<g>`, `group-info`, Welcomes, '
     '`gkm/<group_id>/wrap/<g>/<c8>/<recipient>/<k8>`, `gkm/recovery/...`, `gkm/kp/...`, `gkm/rk/...`',
     "gkm (the repo's metadata cluster; per-sidecar objects on the first)",
     "GroupForm chains, epoch objects (one accepted commit each), generations (GenRotate, kept for the repo's "
     "life), joins, staged and late key deliveries, recovery wraps, KeyPackages and claims, ReaderKeys; no Postgres "
     "rows", '—', '§10.6'))

# ------------------------------------------------------------------ Appendix E: services and config
SERVICES = list(_P['SERVICES'])
SERVICES = _replace(SERVICES, 'api (existing)',
    ('api (existing)', '`api.bringyour.com`: `/network/*`, `/sidecar/*`, `/acl/*`, `/approval/*`, `/tls/*`, `/smtp/*`, `/mail/*`, `/abuse/*`',
     "New routes; the authorization-log sequencer and verifier within §7.9's append limits, the only writer of "
     "`{acl_}e` and `{acl_}q`, gate caches; after a Postgres restore, the replay of verified `proj/` entries before the "
     "exchange reopens; certs' routes; only the OAuth issuer mounts signing keys", '§7.17, §19.4, §19.10'))
SERVICES = _replace(SERVICES, 'sockets',
    ('sockets', '`server/cli/sockets`, `sockets.bringyour.com`; vault ticket keys; `sockets_control_qps` in `config/<env>/sidecar.yml`',
     'Abstract socket registry, scheduler and Find, behind a per-client token bucket (D-SOCK-15)', '§9.15'))
SERVICES = _replace(SERVICES, 'connect residents (existing)',
    ('connect residents (existing)', "server/connect, behind `EnableSidecarPush` and `sidecar.yml`'s `push` gate",
     'Publish push hints from ControlId', '§6.16'))
SERVICES = _replace(SERVICES, 'monitor (existing)',
    ('monitor (existing)', '—',
     "The dns canary; 443 probes; file-cluster set states, the next cluster's 30-day projection and a multi-pool "
     "warning; the off-site dump's 26 h check", '§12.14, §13.15, §19.6, §19.9'))
SERVICES = _replace(SERVICES, 'config',
    ('config', '`config/<env>/sidecar.yml` (gates, `reseed`, `place_new`, `drained`, `preview_networks`, '
               '`sockets_control_qps`, `urnetwork_edge`), `config/all/pro.yml`, `config/<env>/stripe.yml`, '
               '`config/<env>/dns.yml`, `config/<env>/abuse.yml`, `db.yml` and `redis.yml` caps',
     "Dark gates, re-seed mode, the placement target, the lb interfaces dns edges leave out, control-plane bounds and "
     "the `urnetwork-edge` network's id; tiers, limits, prices and `sidecar_abuse:`; Team price ids; zones; abuse "
     "feeds and reviewer and pager routing", '§19.11, §20.14, §21.16'))
SERVICES = _replace(SERVICES, 'file cluster',
    ('file cluster', "D-OPS-20's in-house build in the `urnetwork/minio` fork (owner decision 195): MinIO from the final "
                     "upstream source, with PR #21653's conditional-write fix, on 4 LAN hosts: a 1,024 TB raw HDD "
                     "segment cluster at EC:8 and metadata clusters of 8 × PM9A3 1.92 TB at EC:4, added whole",
     "The system of record for evs and gkm, whose Blobs client cancels a request unanswered 10 s after its last byte; "
     "the metadata tier grows only by whole clusters, never pools (owner decisions 94, 116, 136-140, 145)", '§19.6, §19.9'))
SERVICES = _replace(SERVICES, 'xops',
    ('xops', "`file-clusters` with §19.6's XFS and MinIO settings, the storage hosts' diskstats exporter, the sidecar "
             "dump, the main dump's exclude list and planetoid's `pg-sidecar` stream",
     'File cluster hosts and drive counters; the daily off-site sidecar table dump, kept 14 generations, which the main '
     'dumps exclude (D-OPS-18)', '§19.6, §19.16'))


# ------------------------------------------------------------------ Appendix E: connect changes (§4.6, verbatim)
def connect_rows(t4):
    """§4.6's C1-C20 rows as (id, change, disposition), cells verbatim, from 04-REPO.md's text."""
    rows, on = [], False
    for l in t4.split('\n'):
        if l.startswith('### 4.6 '):
            on = True
            continue
        if on and l.startswith('### '):
            break
        m = re.match(r'^\|\s*(C\d+[ab]?)\s*\|(.*)\|\s*$', l)
        if on and m:
            cells = [c.strip() for c in re.split(r'(?<!\\)\|', m.group(2))]
            assert len(cells) == 2, (m.group(1), cells)
            rows.append((m.group(1), cells[0], cells[1]))
    return rows


_T4 = _section(4)
CONNECT = connect_rows(_T4)
assert [r[0] for r in CONNECT] == ['C1', 'C2', 'C3', 'C4', 'C5', 'C6a', 'C6b', 'C7', 'C8', 'C9', 'C10', 'C11', 'C12',
                                   'C13', 'C14', 'C15', 'C16', 'C17', 'C18', 'C19', 'C20', 'C21', 'C22', 'C23',
                                   'C24', 'C25', 'C26', 'C27'], \
    [r[0] for r in CONNECT]
assert ('Dispositions follow owner decisions 22, 85 (C14 into M4), 86 (C18), 609 (C19 withdrawn, reversing owner '
        'decision 176), 691 and 692 (C21 and C22), 730 (C23), 794 (C4 into M13a) and 821 (C24 and C25), under D-REPO-5') in _T4, \
    "§4.6's lead changed: update INTRO['E_CONNECT']"

# ------------------------------------------------------------------ Appendix F
PLAN_TRACE = list(_P['PLAN_TRACE'])


def _trace(lines_key, stmt_prefix, new):
    hits = [k for k, r in enumerate(PLAN_TRACE) if r[0] == lines_key and r[1].startswith(stmt_prefix)]
    if len(hits) != 1:
        raise KeyError((lines_key, stmt_prefix, hits))
    PLAN_TRACE[hits[0]] = new


# PLAN.md:55's leases are Redis soft state since owner decision 136 (§11.10), which the earlier row omitted.
_trace('55', '"subscribe/unsubscribe for changes',
       ('55', '"subscribe/unsubscribe for changes to a dir and subpath ... notified ... via a subprotocol message"',
        '§11.10 (D-EVS-14); §6.8', 'kept (Q-EVS-1, owner 2, 136)',
        'Server-side token-prefix leases, kept as Redis soft state (owner decision 136); `EvsHeadChanged` hints carry '
        'only server-held fields'))
# Placeholders in code spans (APPLY.md §4), so no renderer drops them.
_trace('5', '"the server repo',
       ('5', '"the server repo, where horizontally scaled services ... integrated into the overall architecture"',
        '§4.5 (D-REPO-3); §19.4 (D-OPS-1)', 'refined (Q-REPO-1, owner 19)',
        "Engines live in sidecar's `<svc>service` packages; server implements their stores and hosts them as "
        "`server/cli/<svc>`"))
_trace('25', '"A network has a dns zone',
       ('25', '"A network has a dns zone `<me>.ur.network`"', '§12.5 (D-DNS-2); §12.4 (D-DNS-1); §12.13',
        'departed (Q-DNS-2, owner 14; Q-DNS-1, owner 13)', 'An opaque immutable label; network_name only as an opt-in alias'))
_trace('104', '"SMTP server runs locally',
       ('104', '"SMTP server runs locally and terminates a public `mail.<me>.ur.network`"',
        '§15.4, §15.5 (D-MAIL-1 to D-MAIL-4); §12.13, §15.14', 'departed (Q-MAIL-3, owner 32)',
        'The mail host is `mx.<net>.<root>`; the receiver is still the local server, reached through mxedge'))


# ------------------------------------------------------------------ Appendix G (a pointer to §2.8, with a census)
def appendix_g(t2):
    """Census of §2.8's metadata_list.yml: version, date, scope, rows, withdrawn rows, id spans and the lead text."""
    i = t2.index('**The list**'); j = t2.index('```yaml', i); k = t2.index('\n```', j + 7)
    yaml = t2[j + 7:k]
    ver = re.search(r'metadata_list\.yml (v\d+), updated (\d{4}-\d\d-\d\d) for ([^(]*?) \(', yaml)
    if not ver:
        # v8 onward: "metadata_list.yml v8; v7 was updated ..." and later "# v8, updated <date> for <scope> (".
        _v = re.search(r'metadata_list\.yml (v\d+);', yaml)
        ver = _v and re.search(r'^# (' + _v.group(1) + r'), updated (\d{4}-\d\d-\d\d) for ([^(]*?) \(', yaml, re.M)
    assert ver, 'metadata_list.yml header not found'
    rows, cur = collections.OrderedDict(), None
    for l in yaml.split('\n'):
        m = re.match(r'^([a-z]+-\d+):\s*$', l)
        if m:
            cur = m.group(1)
            assert cur not in rows, ('duplicate row', cur)
            rows[cur] = False
            continue
        if cur and re.match(r'^\s+withdrawn:', l):
            rows[cur] = True
    fam = collections.OrderedDict()
    for r in rows:
        fam.setdefault(r.split('-')[0], []).append(int(r.split('-')[1]))

    span = runpy.run_path(str(_HERE / 'common.py'))['metadata_span']
    spans = [span(p, ns, yaml, _HERE.parent) for p, ns in fam.items()]
    wd = [r for r, w in rows.items() if w]
    census = (f"The list has {len(rows)} rows, {len(wd)} of them withdrawn: " + ', '.join(spans[:-1])
              + f" and {spans[-1]}; " + ', '.join(wd[:-1]) + f" and {wd[-1]} are withdrawn and keep their ids, so "
              "citations resolve.")
    text = (f"§2.8 holds `metadata_list.yml` ({ver.group(1)}, updated {ver.group(2)} for {ver.group(3)}), the list the "
            "product promises: URnetwork's servers never receive plaintext content or keys, in any mode, and see only "
            "the values it names (D-TRUST-4), with two bounded exceptions, the platform report listener and the support "
            "conversation (§2.8). This "
            "appendix no longer copies it, so the two cannot drift. " + census)
    return {'version': ver.group(1), 'date': ver.group(2), 'scope': ver.group(3), 'rows': len(rows),
            'withdrawn': wd, 'families': {p: len(ns) for p, ns in fam.items()}, 'spans': spans, 'census': census,
            'text': text}


APPX_G = appendix_g(_section(2))

# ------------------------------------------------------------------ Appendix H
RESEARCH = list(_P['RESEARCH'])
_cites = collections.defaultdict(set)
for _f in sorted(_SECTIONS.glob('*.md')):
    for _m in re.finditer(r'\[R:([a-z0-9-]+)\]', _f.read_text()):
        _cites[_m.group(1)].add(int(_f.name[:2]))
RESEARCH_CITES = {k: sorted(_cites[k]) for k, _ in RESEARCH}
assert set(_cites) == set(k for k, _ in RESEARCH), ('cited sheets differ from RESEARCH', sorted(_cites))

# ------------------------------------------------------------------ owner decision 197 (2026-11-09)
# Every app's VPN component runs only forwarding, self-contained with its own key (§17.8-§17.10, §18.4, §18.6): the
# rows that named the keyless device role, a channel from the sidecar role, or Android's background receiver follow
# the sections.
INTRO['D'] = INTRO['D'].replace(
    "The keyless device role parses only `protocol/bridge`'s `signed.proto`, `auth.proto` and `bridge.proto` (§4.4).",
    "`sidecar/device` parses only `protocol/bridge`'s `signed.proto`, `auth.proto` and `bridge.proto` (§4.4).")
assert '`sidecar/device` parses only' in INTRO['D'], 'Appendix D lead moved'
CARRIED = _replace(CARRIED, _GRANTS,
    (_GRANTS, "authorization-log statements (`acl.proto`, `SignedType` 0x11xx; `GrantRevoke`, `Suspend` and `Unsuspend` in "
              "`protocol/bridge/auth.proto`, which `sidecar/device`'s posture applies); the audit records in heads",
     "Approved runtime grants (each with its StatementHeader; `GrantActivate` once per `grant_id`) and their "
     "revocation, the one-switch suspension, an owner's shares and confirmations of admin-admitted devices (owner "
     "decision 126), repo creation, admins, grants, deletion and restore, and the audit reader", '§8.8'))
CARRIED = _replace(CARRIED, '`BridgeState`, `Pending`, `BridgeIdentity`, `BridgeShareKey`',
    ('`BridgeState`, `Pending`, `BridgeIdentity`, `BridgeShareKey`',
     "the compiler to `device.Bridge`, in process (`protocol/bridge/bridge.proto`)",
     "The compiler's bridge rules, names, anchor, the identities and share keys its host admits, and its daemon "
     "listeners, for `device.Bridge`, compiled by a daemon's sidecar role or an app's forwarding role (owner decision "
     "197); `Pending`, from enrollment or forwarding's setup, moves a device from legacy to pending", '§17.8, §18.6'))
CARRIED = _replace(CARRIED, '`WindowDelegation`',
    ('`WindowDelegation`', "C13's seal on a bridge link's contracts (`SignedType` 0x1908)",
     "The subject's signed delegation of one window client to one target, which the host verifies against the "
     "subject's pinned identity key, its live forwarding Delegation's key (owner decision 197) or a share's ShareKey "
     "before admitting IP flows", '§17.9'))
SERVICES = [r if r[0] != 'sdk' else
            (r[0], r[1], r[2].replace("the device role in `sidecar/device`",
                                      "forwarding in every app's VPN component, over `sidecar/device` (owner decision 197)"), r[3])
            for r in SERVICES]
assert any('forwarding in every app' in r[2] for r in SERVICES if r[0] == 'sdk'), 'sdk services row moved'
_trace('13', '"all service code goes in the root',
       ('13', '"all service code goes in the root of the module named sidecar"',
        '§4.4, §4.15; §14.13 (D-SMTP-11); §18.14 (D-SDK-20)', 'departed (Q-REPO-5, owner 104; Q-SDK-5)',
        'Server-only engines live in `sidecar/<svc>service` child packages, the X7 prover in the nested module '
        '`smtpproof`, and forwarding\'s packet side in the leaf package `sidecar/device` (Q-SDK-5, closed by peer review), '
        'linked in apps\' VPN components with only the root\'s forwarding files (owner decision 197)'))
_trace('28', '"the sidecar will be used directly by the apps',
       ('28', '"the sidecar will be used directly by the apps"', '§18.4 (D-SDK-1); §18.14',
        'departed (Q-SDK-2, owner 87, 197)',
        'Desktop apps use `ur daemon`; iOS runs the sidecar in the app; every app\'s VPN component runs only '
        'forwarding, with its own key'))
ROUTES = _replace(ROUTES, '`POST /network/auth-client`',
    ('`POST /network/auth-client`', 'OwnClient (existing)',
     'Mint a client token, the pairing child and a sidecar\'s `forward_only` forwarding client included (§18.6; owner '
     'decision 197); a `strict_exp` bearer adds a DPoP proof (§7.4); an ephemeral mint also returns its close '
     'capability once (§7.8)', '§5.15'))
TABLES = _insert_after(TABLES, '`sidecar_push_token`',
    ('`network_client_owner.forward_only`', 'api',
     "A sidecar's forwarding client's mark, which narrows its routes and its exchange to the config's read "
     "(§7.4; owner decision 197)", 'MG8', '§7.17'))

# 2026-11-17 (dr4-fences): §12.8 puts every internal dns route under /dns/internal/ (owner decision 417), which §12,
# §13, §19 and §22.8's FS-42 write; these two rows had kept the earlier paths.
ROUTES = _replace(ROUTES, '`POST /dns/acme-challenge`; `GET /dns/ready?serial=`',
    ('`POST /dns/internal/acme-challenge`, `/dns/internal/caa-canary`; `GET /dns/internal/ready?serial=`',
     'Internal (certs)', 'Set or clear DNS-01 challenges and canary CAA records; wait for propagation', '§12.8'))
ROUTES = _replace(ROUTES, '`GET /dns/journal`, `/dns/snapshot`',
    ('`GET /dns/internal/journal`, `/dns/internal/snapshot`', 'Internal (dns edges)', 'The zone feed', '§12.8'))

# Owner decision 808 (2026-11-27): `dnsedge`, the edge role, runs in connect-alt on every edge beside WhoDis on UDP 53,
# two edge addresses the NS (§12.6, §19.4, §19.5); a signer per edge host holds the ZSK (owner decision 809).
SERVICES = _replace(SERVICES, 'dns, dnsedge',
    ('dns, dnsedge', 'API on `dns.bringyour.com` (port 80); `dnsedge` in connect-alt on every edge, on each lb_alt '
                     "interface's UDP 53 beside WhoDis and TCP 53 (W9); a signer per edge host (W12; owner "
                     'decision 809); engine `sidecar/dnsservice`',
     'Record API and journal; authoritative, online-signed `<root>`; ZSKs in vault, KSK in two offline HSMs',
     '§12.14, §19.5'))

# Owner decisions 811-813 (2026-11-30): the front's charge bind to tlsedge, the visitor's grants in api, and their rows.
MESSAGES = _insert_after(MESSAGES, '`TlsHint`',
    ('`TlsChargeBind`, `TlsChargeBindResult`', '0x1503, 0x1504', 'listener → tlsedge (RPC)',
     "A visitor's accept-charge grant bound to one edge connection, whose bytes both ways then draw the visitor's "
     "network's lease; the edge answers bound or why not (§13.7; owner decisions 812, 813)", '§13.7'))
ROUTES = _insert_after(ROUTES, '`POST /oauth/device_authorization`; three new `/oauth/token` grants; `/oauth/authorize` for published origins',
    ('`GET /oauth/charge-grants`; `POST /oauth/charge-grant-revoke`', "Network (the visitor's own)",
     "A visitor's accept-charge grants with each name's bytes this month, and revoking one (owner decisions 812, 813)",
     '§7.8'))
TABLES = _insert_after(TABLES, '`network_tls_cert`, `network_tls_suspension`, `tls_connection_record` (hourly partitions, 24 h), `tls_connection_day` (13 months)',
    ('`network_tls_charge_grant`', 'api, tlsedge',
     "Visitors' accept-charge grants, each bound to one published name and the visitor's address prefix (tls-5; "
     "owner decision 812)", 'MG6', '§13.15'))

# Owner decision 816 (2026-12-01): Community's local stores. Appendix D takes the two statements §6.11 registers for
# §11 (SIGNED_EVS_MOVED 0x1405, SIGNED_EVS_STORE_MANIFEST 0x1406) and §7.9's IndexerSet with its store field;
# Appendix E the routes, the table and the columns the Interfaces subsections add (§6.16, §7.17, §11.20, §15.15,
# §20.14), and taskworker's grace pass (§19.4).
INTRO['E'] = INTRO['E'].replace(
    "placed per repo on one metadata cluster (owner decision 145), and Redis holds only their soft state (owner "
    "decision 136).",
    "placed per repo on one metadata cluster (owner decision 145), and Redis holds only their soft state (owner "
    "decision 136); a Community network's are objects in its local stores, off URnetwork's servers (owner decision "
    "816).")
assert INTRO['E'].endswith("off URnetwork's servers (owner decision 816)."), 'Appendix E lead moved'
CARRIED = _insert_after(CARRIED, _GENESIS,
    ('`IndexerSet`, `IndexerRow`', "authorization-log statements (`protocol/config.proto`, `SignedType` 0x12xx); "
                                   "`IndexerRow` inside `ProjectionRows`",
     "An indexer's designation at network or member scope, its services sealed, and the row a fold keeps of each that "
     "holds; `store` (`IndexerSet` field 6, `IndexerRow` field 7, in the clear), signed by an Owner's device at network "
     "scope, names a Community network's store indexer (D-TEAM-35; owner decision 816)", '§7.9'))
CARRIED = _insert_after(CARRIED, '`EvsReseed`; ERASE pushes',
    ('`EvsMoved`', "`POST /evs/v1/repos/<id>/migrate`; kept at `reseed/<repo>/<ref>` and served with the head as an "
                   "`EvsReseed` is (`SignedType` 0x1405, purpose `evs-moved`)",
     "A merged repo's boundary per ref, signed by the migration's driver as a repo admin in the destination: the moved "
     "head (v, C_v), the migration id and the source store's Genesis SHA-256; readers check the history at or below it "
     "judging no pin (D-EVS-82; owner decision 816)", '§11.6, §11.13.1'))
CARRIED = _insert_after(CARRIED, '`EvsMoved`',
    ('`EvsStoreManifest`', "a store export's manifest, beside its objects under "
                           "`<dir>/ur-store-<network_id>-<export_id>/` (`SignedType` 0x1406, purpose `store-export`)",
     "The exporting device's signed list: format 1, the network id, the Genesis's SHA-256, the export id and time, the "
     "log's tip (n, A_n), per repo its id, kind and each ref's (version, C_v), per object its key, size and SHA-256; "
     "`ur storage import` checks it whole before any write (D-EVS-79; owner decision 816)", '§11.13.1'))
ROUTES = _replace(ROUTES, '`POST /network/remove-client`',
    ('`POST /network/remove-client`', "OwnClient (existing); on Community also an untagged, non-ephemeral sidecar "
                                      "client of the network, with a Signed `SidecarRevoke` (§7.4's allowlist)",
     "Remove a client; on Community the revoking device's removal at api of the revoked sidecar's client, the "
     "statement verified under the caller's identity key and checked against api's member rows, kept only as the "
     "admin event (D-TEAM-38; owner decision 816)", '§5.15, §7.10'))
ROUTES = _insert_after(ROUTES, '`POST /network/config/reseed`',
    ('`POST /network/config/adopt`', 'Client (a hosted network with no entry 0 at api)',
     "An upgrade's first migration uploads its Community store's log, {genesis, entries from the retention point, "
     "their bases' rows, config_pushes from version 1}: api checks it as a new device would, as a site-loss upload "
     "and by descent from C_0, writes entry 0 and the entries at their positions and becomes the log's writer, "
     "refusing a second adoption (§7.9's upgrade row; owner decision 816)", '§7.9, §7.17'))
ROUTES = _insert_after(ROUTES, '`POST /network/config/adopt`',
    ('`PUT\\|DELETE\\|GET /network/store`', "Client (a Community network's: the designating and moving devices write "
                                            "it, any client reads it)",
     "A Community network's store row {holder sidecar_id, the store Genesis's SHA-256}, a routing hint naming its "
     "network store's holder, which a device acts on only once its admission there and the store's signed "
     "designation verify (D-TEAM-37; owner decision 816)", '§7.9, §7.17, §11.13.1'))
ROUTES = _insert_after(ROUTES, '`POST /sidecar/wake`',
    ('`POST /sidecar/hint`', "Client (a sidecar client of a Community network; §7.4's allowlist)",
     "A Community store's holder asks api to hint 1 to 64 targets `{sidecar_id, topic evs:<repo_id>, version, kind}`, "
     "with no hint bytes, as an owning service would, so a target whose app sleeps is woken; 600 items a minute per "
     "network, then 429 (D-PROTO-24; owner decision 816)", '§6.8, §6.16'))
ROUTES = _insert_after(ROUTES, '`POST`, `DELETE /mail/direct-mx`',
    ('`PUT`, `DELETE /mail/receiver`', "Client (the network's client; PUT on Community only)",
     "The mail repos' holder names itself a Community network's one receiver at the end of the migration that brought "
     "them, the PUT retiring every other sidecar's `mail_host_key` rows in its transaction; DELETE once an upgrade's "
     "migration has hosted them (D-MAIL-17; owner decision 816)", '§15.4, §15.15'))
_MIGRATE = ('`PUT /evs/v1/repos/<id>?migration=<migration_id>`; `POST /evs/v1/repos/<id>/migrate`, `/move`; '
            '`GET /evs/v1/repos/<id>/objects?after=<key>`')
ROUTES = _insert_after(ROUTES, '`POST /evs/v1/repos/<id>/slots/delete`',
    (_MIGRATE, "Client (evs token, `admin`; on a local store its holder judges the `evs/store` peer)",
     "A store migration: place a repo `arriving` in the destination, take its pushes, parts, seals, slots and "
     "`EvsMoved` one a call, list a source repo's objects with their sizes and SHA-256, and cut it over to `moving`, "
     "`moved` or back to active; a moving repo's pushes answer 409 MOVING and every route of a moved one 409 MOVED "
     "(owner decision 816)", '§11.12, §11.20'))
ROUTES = _insert_after(ROUTES, _MIGRATE,
    ('`GET /evs/v1/store/objects?after=<key>`, `/evs/v1/store/object/<key>`, `/evs/v1/store/status`',
     "A local store's holder, over `evs/store`: objects for an Owner's consented device, status for any sidecar the "
     "store admits",
     "A page of up to 1,000 of the store's object keys with their sizes and SHA-256, and one object's bytes as stored, "
     "by which a device whose store another holds exports it; the store's bytes and cap, its disk's size and free "
     "bytes, the reserve and each running migration (D-EVS-79; owner decision 816)", '§11.12, §11.13.1, §11.20'))
TABLES = _insert_after(TABLES, '`network_acl_head`, `network_acl_ack` (7 d); `network_client.acl_subject_client_id`',
    ('`network_store`', 'api',
     "A Community network's store row {holder sidecar_id, the store Genesis's SHA-256}, a routing hint the "
     "designating and moving devices write and any client of the network reads, never policy (§7.9's Local stores; "
     "owner decision 816)", 'MG5', '§7.9, §7.17'))
_MAILT = '`mail_network`, `mail_host_key`, `mail_direct_mx`, `mail_connection_record` (hourly partitions, 24 h)'
TABLES = _replace(TABLES, _MAILT,
    (_MAILT, 'mxedge',
     "Mail-enabled networks, `mail_network.receiver_sidecar_id` naming a Community network's one receiver, its mail "
     "repos' holder (D-MAIL-17; owner decision 816); receiver host keys (`mx` or `mx.<scope>`); Team direct-MX "
     "receivers; router sessions in 10 s batches, without sender address or burner label, dropped once any §21.9 hold "
     "has copied its network's rows", 'MG7', '§15.15'))
_QUOTAT = ('`network_quota_state`, `network_service_usage` (13 months), `service_debit_journal`, '
           '`service_usage_batch` (24 h)')
TABLES = _replace(TABLES, _QUOTAT,
    (_QUOTAT, 'api',
     "Stored bytes, `storage_over` and spent time per network, and a fall to Community's `grace_kind` (lapse or "
     "chosen) and `grace_end_time`, which §19.4's grace pass writes and which last until the grace ends (D-QUOTA-18; "
     "owner decision 816); daily usage per network and meter; debits until applied; usage batches by id", 'MG2',
     '§20.14'))
TABLES = _insert_after(TABLES, _QUOTAT,
    ('`network_plan_end`', 'api',
     "The day a network's plan ended, whether the person ended it, and since when neither a plan nor credit pays for "
     "what it stores with us (owner decision 1504)", 'its own', '§20.14'))
_TW = [r for r in SERVICES if r[0] == 'taskworker (existing)']
assert len(_TW) == 1 and _TW[0][2].count('usage rollups and Stripe meters; ') == 1, 'taskworker row moved'
SERVICES = _replace(SERVICES, 'taskworker (existing)',
    (_TW[0][0], _TW[0][1],
     _TW[0][2].replace('usage rollups and Stripe meters; ',
                       "usage rollups and Stripe meters; the hourly `DowngradeGracePass`, which warns a network fallen "
                       "to Community and at its grace's end shreds its hosted copies, one network per metadata "
                       "cluster at a time, behind sidecar.yml's `downgrade_grace` (D-OPS-23; owner decision 816); "),
     _TW[0][3]))

# Section citations carried from before owner decision 816: these rows cite §11.19 and §16.14, which are now
# "Departures from PLAN.md" and "Open questions", for the Interfaces subsections they name, §11.20 and §16.16.
_n = 0
for _name in ('MESSAGES', 'CARRIED', 'ROUTES', 'TABLES', 'SERVICES'):
    _rows = []
    for _r in globals()[_name]:
        _s, _k = re.subn(r'§11\.19(?![\d.])', '§11.20', _r[-1])
        _s, _k2 = re.subn(r'§16\.14(?![\d.])', '§16.16', _s)
        _n += _k + _k2
        _rows.append(tuple(_r[:-1]) + (_s,))
    globals()[_name] = _rows
assert _n == 11, ('cited Interfaces subsections moved', _n)

# Owner decision 816's last round (answers 19-26, 2026-12-01). api keeps no store or receiver row (answer 23), so
# Appendix E drops the `network_store` table, its `/network/store` routes, `/mail/receiver` and `mail_network`'s receiver
# column, and takes sockets' listeners list with the registration's `store_genesis` (§9.5, §9.6), the islands' pairing
# route (answer 19; §7.9, §9.9) and the receiver's remote mail (answer 25; §15.4's D-MAIL-22); `remove-client` refuses an
# unpairing and the adopt route takes a grace's renewal (answer 20); Appendix D's authority records take `SidecarAdmit`'s
# `paired` capability and `SidecarRevoke`'s `unpaired` reason, reserved at M2 and filed from M5 (D-TEAM-42).
ROUTES = _replace(ROUTES, '`PUT\\|DELETE\\|GET /network/store`', None)
ROUTES = _replace(ROUTES, '`PUT`, `DELETE /mail/receiver`', None)
TABLES = _replace(TABLES, '`network_store`', None)
_MT = [r for r in TABLES if r[0] == _MAILT]
_RCV = ("Mail-enabled networks, `mail_network.receiver_sidecar_id` naming a Community network's one receiver, its mail "
        "repos' holder (D-MAIL-17; owner decision 816); ")
assert len(_MT) == 1 and _MT[0][2].count(_RCV) == 1, 'mail table row moved'
TABLES = _replace(TABLES, _MAILT,
    (_MT[0][0], _MT[0][1],
     _MT[0][2].replace(_RCV, "Mail-enabled networks, with no receiver column: a Community network's one receiver is the "
                             "sidecar listening on `smtp/25/mx`, which sockets' listeners list shows (D-MAIL-17; owner "
                             "decision 816's answer 23); "),
     _MT[0][3], _MT[0][4]))
_RC = [r for r in ROUTES if r[0] == '`POST /network/remove-client`']
assert len(_RC) == 1 and _RC[0][2].endswith('kept only as the admin event (D-TEAM-38; owner decision 816)'), 'remove-client row moved'
ROUTES = _replace(ROUTES, '`POST /network/remove-client`',
    (_RC[0][0], _RC[0][1],
     _RC[0][2].replace('kept only as the admin event (D-TEAM-38; owner decision 816)',
                       "kept only as the admin event, and refused for an unpairing's statement (reason `unpaired`), "
                       "whose device stays a client, and to a caller that came by an auth key, itself apart "
                       "(`caller_auth_key`); a person's removal of a device also ends that device's sign-in, but where "
                       "one of the `admitted` devices beside the statement lives on it (D-TEAM-38, D-TEAM-42; owner "
                       "decision 816; decision 1592)"),
     _RC[0][3]))
_AD = [r for r in ROUTES if r[0] == '`POST /network/config/adopt`']
assert len(_AD) == 1 and _AD[0][2].count('refusing a second adoption (§7.9') == 1, 'adopt row moved'
ROUTES = _replace(ROUTES, '`POST /network/config/adopt`',
    (_AD[0][0], 'Client (a hosted network with no entry 0 at api, or one inside a downgrade\'s or lapse\'s grace)',
     _AD[0][2].replace('refusing a second adoption (§7.9',
                       "refusing a second but for a renewal inside a grace, which returns its log's entries past api's "
                       "tip at their positions, gates enforcing again (D-TEAM-36; owner decision 816's answer 20; §7.9"),
     _AD[0][3]))
_RG = [r for r in ROUTES if r[0] == '`POST /socket/registrations`']
assert len(_RG) == 1 and _RG[0][2].endswith('returns statuses, server time, keys'), 'registrations row moved'
ROUTES = _replace(ROUTES, '`POST /socket/registrations`',
    (_RG[0][0], _RG[0][1],
     _RG[0][2] + "; an `evs/store` registration carries `store_genesis`, its store Genesis's SHA-256, beside its mark in "
                 "`app_mode`, both under its signed claim (D-SOCK-22; owner decision 816's answer 23)",
     '§9.5, §9.15'))
ROUTES = _insert_after(ROUTES, '`GET /socket/list`',
    ('`POST /socket/listeners`', "Client (the caller's own network alone; one bucket token a page)",
     "The listeners list: every live lease on one name, by name or `name_token` as the caller would dial it, with each "
     "listener's client and sidecar ids, listen id, protocol, version, ALPN, `app_mode`, `store_genesis`, `serving`, "
     "`draining` and Signed claim, at most 1,024 a page; a `<net>:` prefix and `ur/` names refused, no projection read; "
     "how a Community device finds its store's holder, the islands to pair with and its mail receiver (D-SOCK-21, "
     "D-SOCK-22; owner decision 816's answer 23)", '§9.6, §9.15'))
ROUTES = _insert_after(ROUTES, '`GET /evs/v1/store/objects?after=<key>`, `/evs/v1/store/object/<key>`, `/evs/v1/store/status`',
    ('`POST /evs/v1/store/pair` {`offer` \\| `confirm` \\| `cancel` \\| `unpair` \\| `reach`}',
     "An island's holder, over `evs/store`: `offer`, `confirm` and `cancel` from another member device while the "
     "island's person has pairing open, never a client api lists as tagged; `unpair` and `reach` from a device paired "
     "with it",
     "Island pairing for reach alone: both devices show §5.6's pairing number and each files a `SidecarAdmit` of the "
     "other with capability bit 5 once both confirm, a mismatch cancelling both; `unpair` hands over its "
     "`SidecarRevoke` with reason `unpaired`, so one unpairing ends both directions; `reach` answers the device's "
     "derived address and i, the subnet routes it serves the asker and the token paths of the blinded names its policy "
     "lets the asker dial (D-TEAM-42; owner decision 816's answer 19)", '§7.9, §7.17, §9.9'))
ROUTES = _insert_after(ROUTES, '`POST`, `DELETE /mail/direct-mx`',
    ('`POST /mail/v1/remote/<call>`',
     "A Community network's mail receiver, over its `evs/store` http streams: a device paired with it",
     "Remote mail: one route per mail call, lists, reads, searches, flags, sends with their checks and results, and "
     "aliases' and burners' creation, burn or pause, each judged under the receiver's island policy for the paired "
     "device and written into its island, a paired desktop proving its own sends and the receiver filing their copies, "
     "bodies streamed through Blobs (D-MAIL-22; owner decision 816's answers 19 and 25)", '§9.9, §15.4, §15.15'))
_GN = [r for r in CARRIED if r[0] == _GENESIS]
_CAPS = ("`SidecarAdmit` carries `capabilities.read_only` (D-TEAM-24) and a not_after for agents only, never for a member "
         "device, `SidecarRevoke` a compromise cascade from `since_ms` (D-TEAM-26),")
assert len(_GN) == 1 and _GN[0][2].count(_CAPS) == 1, 'authority records row moved'
CARRIED = _replace(CARRIED, _GENESIS,
    (_GN[0][0], _GN[0][1],
     _GN[0][2].replace(_CAPS,
                       "`SidecarAdmit` carries `capabilities.read_only` (D-TEAM-24) and, on a Community island, "
                       "`SIDECAR_CAPABILITY_PAIRED` = 32 (bit 5), a paired device's admission for reach alone, and a "
                       "not_after for agents only, never for a member device, `SidecarRevoke` a compromise cascade from "
                       "`since_ms` (D-TEAM-26) or, as `SIDECAR_REVOKE_REASON_UNPAIRED` = 5, an unpairing that rotates "
                       "nothing and removes nothing at api, both reserved at M2 and filed from M5 (D-TEAM-42; owner "
                       "decision 816's answer 19),"),
     _GN[0][3]))

# Owner decision 818's third statement (2026-12-01): the product named recURd is named sidecar. PLAN.md's own words,
# "recurd [all]", stay as its line 360 has them; the recurd.dev redirect stands, the domain deprecated.
_i = [k for k, r in enumerate(CARRIED) if r[2].startswith("recURd's record primitives; ")]
assert len(_i) == 1, 'record primitives row moved'
CARRIED[_i[0]] = (CARRIED[_i[0]][0], CARRIED[_i[0]][1],
                  "the sidecar product's" + CARRIED[_i[0]][2][len("recURd's"):], CARRIED[_i[0]][3])
_i = [k for k, r in enumerate(SERVICES) if r[0] == 'warp']
assert len(_i) == 1 and SERVICES[_i[0]][2].count('the recurd.dev redirect,') == 1, 'warp row moved'
SERVICES[_i[0]] = (SERVICES[_i[0]][0], SERVICES[_i[0]][1],
                   SERVICES[_i[0]][2].replace('the recurd.dev redirect,',
                                              'the recurd.dev redirect, the domain deprecated by owner decision 818,'),
                   SERVICES[_i[0]][3])
_i = [k for k, r in enumerate(RESEARCH) if r[0] == 'product']
assert len(_i) == 1 and RESEARCH[_i[0]][1].startswith('What recURd and burner email require'), 'research row moved'
RESEARCH[_i[0]] = (RESEARCH[_i[0]][0], 'What the sidecar product and burner email require'
                   + RESEARCH[_i[0]][1][len('What recURd and burner email require'):], *RESEARCH[_i[0]][2:])

# Owner decision 820 (2026-12-01): the recurd.dev redirect goes to https://ur.io/app.
_i = [k for k, r in enumerate(SERVICES) if r[0] == 'warp']
_a = 'the recurd.dev redirect, the domain deprecated by owner decision 818,'
assert len(_i) == 1 and SERVICES[_i[0]][2].count(_a) == 1, 'warp row moved'
SERVICES[_i[0]] = (SERVICES[_i[0]][0], SERVICES[_i[0]][1],
                   SERVICES[_i[0]][2].replace(_a, 'the recurd.dev redirect to https://ur.io/app, the domain deprecated '
                                                  '(owner decisions 818 and 820),'),
                   SERVICES[_i[0]][3])

# Owner decision 821 (2026-12-03): signing keys are fetched by hash (D-TEAM-44).
_k = [i for i, r in enumerate(ROUTES) if r[0].startswith("`GET /sidecar/identity/<sidecar_id>`")]
assert len(_k) == 1, _k
ROUTES.insert(_k[0] + 1, ("`GET /sidecar/signing-key/<hex hash>`", ROUTES[_k[0]][1],
                          "A signing key's bytes by its hash, which the caller checks", "§5.15"))

# Owner decisions 911, 922, 929, 930 and 934 (2026-11-25 to 2026-11-30), the nineteenth fold's third piece: the owner's
# plans replace PLAN.md's Team price and storage, a Team's sends, entries and endpoints become Pro's a paid seat, pooled
# (§20.4, §20.9), and team-create converts the caller's personal network in place (§7.5).
ROUTES = _replace(ROUTES, '`POST /network/team-create`',
    ('`POST /network/team-create`', 'Network, role-gated',
     "Convert the caller's personal network into a team in place (owner decision 934)", '§7.17'))
_trace('346-350', '"Community / Pro / Team',
       ('346-350', '"Community / Pro / Team [$100/month+usage based overage]"', '§20.4, §20.5 (D-QUOTA-1); §20.9; §20.13',
        'departed (Q-QUOTA-1, owner 27, 122, 911, 922, 929, 930)',
        "Team's first three seats cost $10 a month or $80 a year together and each further seat the same, one price in "
        "every region, seats bought up front and kept until removed (owner decisions 922, 929, 930); overage only on "
        "transfer and storage, at existing rates (owner decision 122); sends, entries and endpoints are hard caps"))
_trace('355', '"Encrypted Storage 1GB, 20GB, 200GB"',
       ('355', '"Encrypted Storage 1GB, 20GB, 200GB"', '§20.4; §11.13 (D-EVS-16); §20.13',
        'departed (Q-QUOTA-1, owner 122, 816, 911, 1341; CO-125)',
        "Local on Community and on Pro until the person moves it, on the network's own devices (owner decisions 816, "
        "1365); hosted on compute plans, Team and Pro, with no quota: 10 GB, or 10 GB a paid seat of a Team, without "
        "credit (owner decision 1341), and what is above charged by the hour on compute credits"))
_trace('356', '"Send Emails/day 5 200 20000"',
       ('356', '"Send Emails/day 5 200 20000"', '§14.7; §20.4', 'refined (Q-SMTP-2, owner 30); amended for Team (owner 911)',
        "Outbound connections per day; a hard cap (owner decision 27); Team's is Pro's a paid seat, pooled (owner "
        "decision 911)"))
_trace('357', '"DNS entries 5 200 2000"',
       ('357', '"DNS entries 5 200 2000"', '§12.7 (D-DNS-6); §20.4', 'amended for Team (Q-QUOTA-1, owner 911)',
        "One user RRset per entry; system, challenge and edge records are free; a hard cap; Team's is Pro's a paid "
        "seat, pooled (owner decision 911)"))
_trace('358', '"TLS edge 1 20 200"',
       ('358', '"TLS edge 1 20 200"', '§13.9 (D-TLS-9); §20.4', 'amended for Team (Q-QUOTA-1, owner 911)',
        "An endpoint is a (host, port) pair with an active grant; Community publishes need a verified account (owner "
        "decision 41); Team's is Pro's a paid seat, pooled (owner decision 911)"))

# Additional messages, API routes, service roles and PLAN traces from the folded sections.
MESSAGES = _insert_after(MESSAGES, '`EVIDENCE`, `EVIDENCE_RESULT`',
    ('`ENCLAVE_SETTINGS`, `ENCLAVE_SETTINGS_RESULT`',
 '0x1408, 0x1409',
 'the device that made B → an admitted cloud incarnation (RPC)',
 "In the person's own cloud, the incarnation's settings sealed to P, taken once over the overlay (DESIGN-COMPUTE.md "
 '§11.7; QD-1543)',
 '§6.11'))
ROUTES = _insert_after(ROUTES, '`GET /auth/refresh`',
    ('`POST /sidecar/cloud-invite`',
 'Client (current ordinary sidecar, own membership, strict_exp and fresh ClientKey DPoP)',
 'Mint one untagged enrollment key for 300 to 900 seconds without preapproval',
 '§7.8'))
ROUTES = _insert_after(ROUTES, '`POST /sidecar/cloud-invite`',
    ('`POST /sidecar/enclave-invite`',
 "Client (an Owner's or Admin's current ordinary sidecar, strict_exp and fresh ClientKey DPoP)",
 "Mint the one tagged enrollment key of an incarnation of the network's indexer enclave that the caller started",
 'DESIGN-COMPUTE.md §11.10'))
ROUTES = _replace(ROUTES, '`GET /sidecar/signing-key/<hex hash>`',
    ('`GET /sidecar/signing-key/<hex hash>`',
 'Client (own network only, QD-1735)',
 "A signing key's bytes by its hash, which the caller checks",
 '§5.15'))
ROUTES = _replace(ROUTES, '`POST /sidecar/hint`',
    ('`POST /sidecar/hint`',
 "Client (any sidecar client, bounded by 600 items a minute per network; §7.4's allowlist; QD-1571)",
 "A Community store's holder asks api to hint 1 to 64 targets `{sidecar_id, topic evs:<repo_id>, version, kind}`, "
 'with no hint bytes, as an owning service would, so a target whose app sleeps is woken; 600 items a minute per '
 'network, then 429 (D-PROTO-24; owner decision 816)',
 '§6.8, §6.16'))
ROUTES = _insert_after(ROUTES, '`POST /oauth/device_authorization`; three new `/oauth/token` grants; `/oauth/authorize` for published origins',
    ('`POST /oauth/endpoint-charges-end`',
 'Network (the endpoint’s own)',
 'Revoke all active visitor charge grants of this host and port and wait for their marks. Keep remembered consent '
 '(QD-1868).',
 '§13.7'))
ROUTES = _insert_after(ROUTES, '`POST /gkm/groups`; `GET /gkm/groups/<id>`; `POST /gkm/repos/<id>/forms`',
    ('`POST /gkm/repos/<id>/migrate?key=<key>`',
 "Client (gkm token, `admin`; on a local store its holder's service)",
 "A whole move's gkm object byte for byte, one object a call, its body the object's bytes as stored, create-once "
 "while the repo is arriving; the per-sidecar kp, rk and welcome objects are re-published by each device's upkeep "
 '(QD-1547)',
 '§11.13.1'))
ROUTES = _replace(ROUTES, '`GET /network/dns`',
    ('`GET /network/dns`',
 'Network, read roles',
 "Label, alias, records, quota; each mail domain's records and their check's state",
 '§12.8, §15.9.1'))
ROUTES = _replace(ROUTES, '`POST /network/dns/alias-claim`, `/alias-release`, `/custom-host-add`, `/custom-host-remove`',
    ('`POST /network/dns/alias-claim`, `/alias-release`, `/custom-host-add`, `/custom-host-remove`',
 'Network, DNS permission on every plan',
 'Alias and custom hosts',
 '§12.8'))
ROUTES = _insert_after(ROUTES, '`POST /network/dns/label-reclaim`',
    ('`POST /network/dns/connect`',
 'Network, DNS permission on every plan',
 "The signed Domain Connect apply URL for a verified domain's mail delegation",
 '§12.8, §15.9.1'))
ROUTES = _insert_after(ROUTES, '`POST /network/dns/connect`',
    ('`POST /network/dns/dmarc-manage`',
 'Network, DNS permission on every plan',
 'Manage for me on or off: the managed DMARC record, and the CNAME or plain record to host',
 '§12.8, §15.9.1'))
ROUTES = _insert_after(ROUTES, '`POST /mail/enable`; `GET /mail/status`',
    ('`GET /mail/records`; `POST /mail/records/check`, `/mail/records/repair`',
 'Client (repair: those who may fix, §15.9.1)',
 "The mail records check's state, a check now, and URnetwork's repair of its own records",
 '§15.15, §15.9.1'))
ROUTES = _insert_after(ROUTES, '`POST`, `DELETE /mail/direct-mx`',
    ('`POST /mail/v1/remote/store_candidate`',
 'Authenticated paired Community Owner to the listed receiver over `evs/store`',
 'Read-only daemon eligibility check for B8, returning just nonce, receiver id and free bytes (QD-2039)',
 '§15.4'))
SERVICES = _replace(SERVICES, 'taskworker (existing)',
    ('taskworker (existing)',
 'jobs; the push sender loop over `{wakeq_<shard>}`; the write-budget governor per metadata cluster',
 'certs; gkm reconciler; domain recheck, the mail records check with its repairs and breaker (§15.9.1), invite and '
 'SCIM expiry, ephemeral reaper, webhooks, `rev/` deletion, audit TTL; evs GC, evacuation, packing, path-epoch '
 'copies, shredding and reconciliation; the `{nvb_<set>}` allowance; usage rollups and Stripe meters; the hourly '
 "`DowngradeGracePass`, which warns a network fallen to Community and at its grace's end shreds its hosted copies, "
 "one network per metadata cluster at a time, behind sidecar.yml's `downgrade_grace` (D-OPS-23; owner decision "
 '816); abuse worker; APNs and FCM sender',
 '§7.17, §10.14, §11.20, §18.7, §19.4, §19.6, §20.14, §21.16'))
SERVICES = _replace(SERVICES, 'monitor (existing)',
    ('monitor (existing)',
 '—',
 'The dns canary; the shared mail names every hour and a validating resolver for the mail records check (§15.9.1); '
 "443 probes; file-cluster set states, the next cluster's 30-day projection and a multi-pool warning; the off-site "
 "dump's 26 h check",
 '§12.14, §13.15, §19.6, §19.9'))
assert PLAN_TRACE[11][0] == '19-20'
PLAN_TRACE[11] = ('19-20',
 '"cli/main.go # cli that speaks stdio mcp by default"',
 '§16.13; §5.8 (D-CORE-9)',
 'departed (Q-MCP-2, owner 57)',
 'MCP when stdin is not a terminal. Console on a terminal (CO-61 to CO-63).')
assert PLAN_TRACE[82][0] == '364'
PLAN_TRACE[82] = ('364',
 '"Custom domain [only team]"',
 '§12.8 (D-DNS-9), §13.8, §14.6 (D-SMTP-15)',
 'changed',
 'Custom-domain DNS, TLS and mail on every plan (CO-130)')

# The routes built with the end-to-end tests (2026-12-22 and 2026-12-23).
ROUTES = _insert_after(ROUTES, '`POST /network/config/adopt`',
    ("`POST /network/config/release`",
     "Client (an untagged, lasting device of an Owner's, of a Community network, or a Pro one with no compute plan, "
     "whose hosted log still stands)",
     "Stops the hosted log at `{n, chain}`, its tip, for the store of that device that takes it over: api records the"
     " hand-back's pin and appends nothing until `POST /network/config/adopt` brings the log back, whatever the "
     "network pays meanwhile. It answers once every append judged before the stop has landed or never will, 6 s after"
     " the stop at most; a log an entry landed in meanwhile stays stopped there and answers 409 `config_tip_moved` "
     "with that tip. 409 `config_adopted` while the plan keeps the log at api, 403 for another pin or another caller;"
     " the same call again answers the same tip (D-EVS-80; owner decision 816). A network store's holder answers the "
     "same call on `evs/store`, to the one device its log names the store indexer, 409 `config_tip_moved` for a log "
     "past the pin (D-EVS-77)",
     "§7.9, §11.13.1"))
ROUTES = _insert_after(ROUTES, '`POST /gkm/groups`; `GET /gkm/groups/<id>`; `POST /gkm/repos/<id>/forms`',
    ("`GET /gkm/repos/<id>/migrate?migration=<id>`",
     "Client (gkm token, `admin`)",
     "The source's side of that copy where the mover does not hold the source, the hosted store of a downgrade: a "
     "moving repo's state, pages of its own prefixes and one object's bytes as stored, served only under the "
     "migration that stopped the repo; never kp, rk or welcome objects",
     "§11.13.1"))
_MK = [r for r in ROUTES if r[0] == '`POST /gkm/repos/<id>/migrate?key=<key>`']
assert len(_MK) == 1 and _MK[0][2].endswith('(QD-1547)'), 'gkm migrate row moved'
ROUTES = _replace(ROUTES, '`POST /gkm/repos/<id>/migrate?key=<key>`',
    (_MK[0][0], _MK[0][1],
     _MK[0][2] +
     ". Until the repo is active, `GET .../gen` and `GET .../drop-key` answer 503: the forms arrive before the "
     "generations, and a device that read a part of the ladder would take it for a fork",
     _MK[0][3]))
ROUTES = _insert_after(ROUTES, '`POST /abuse/report`',
    ("`POST /abuse/mail-report`",
     "Client (sidecar-classified, on the `strict_exp` allowlist), rate-limited",
     "The headers of mail its person reported as spam; the reporter is kept nowhere",
     "§21.16"))


# Key deliveries alone (owner decision 1598): what gkm carries, stores and serves, after §10.5, §10.6 and §10.14.
_HC = MESSAGES[[r[0] for r in MESSAGES].index('`HeadCheck`, `HeadCheckResult`')]
assert _HC[3].count(', and shared MLS epochs with member devices') == 1, 'HeadCheck row moved'
MESSAGES = _replace(MESSAGES, _HC[0], _HC[:3] + (_HC[3].replace(', and shared MLS epochs with member devices', ''),) + _HC[4:])
MESSAGES = _replace(MESSAGES, '`GkmHint`',
    ('`GkmHint`', '0x1301', 'ControlId → client (topics `gkm:<group_id>`, `gkm`)',
     'A new generation on `gkm:<group_id>`, versioned by generation; a pending change or a missing delivery on the per-client '
     '`gkm` topic', '§10.14'))
CARRIED = _replace(CARRIED, '`GroupHead`, `GenHead`, `RefHead`',
    ('`GenHead`, `RefHead`', 'inside `HeadCheck`',
     "A repo's generation {g, C_g} and a ref's version and chain, compared at most 16 of each a message", '§6.5, §11.8'))
CARRIED = _replace(CARRIED, '`UrMlsCredential` (0xF552)', None)
CARRIED = _replace(CARRIED, '`GroupForm`',
    ('`GroupForm`', '`POST /gkm/groups`, `/gkm/repos/<id>/forms`',
     "Creates or re-forms a repo's group, naming the one before; the only gkm write a repo re-seeded as deleted takes (§19.10)",
     '§10.6'))
CARRIED = _replace(CARRIED, '`GenRotate`, `LeafWrap`',
    ('`GenRotate`', '`gkm/<group_id>/gen/<g>`, created If-None-Match by the rotator; `GET /gkm/groups/<id>/gen`, `/drop-key`; '
     '`SignedType` 0x13xx',
     'The signed statement creating generation g, the only place a generation exists: its commitment, cause, auth pin, key-holder '
     'digest, GenLink and the drop key for deposit kinds', '§10.5'))
_RW = CARRIED[[r[0] for r in CARRIED].index('`ReaderKey`, `ReaderWrap`, `DelegationWrap`')]
assert _RW[2].count('so sidecars without a leaf read at once (owner decisions 114, 144)') == 1, 'ReaderWrap row moved'
CARRIED = _replace(CARRIED, _RW[0], _RW[:2] + (_RW[2].replace(
    'so sidecars without a leaf read at once (owner decisions 114, 144)',
    'so every reader reads with no other device online (owner decisions 114, 1598)'),) + _RW[3:])
_RK = "`POST /gkm/key-packages`, `/gkm/key-packages/claim`, `/gkm/reader-key`; `GET /gkm/reader-key/<sidecar_id>`"
ROUTES = _replace(ROUTES, _RK,
    ('`POST /gkm/reader-key`, `/gkm/reader-keys`; `GET /gkm/reader-key/<sidecar_id>`',
     "Client (gkm token: a sidecar's own key under any of its scopes; §10.6's scopes)",
     "Register a ReaderKey, valid 7 days, at most once per 24 h after the first; read any sidecar's, a public record, up to 256 a "
     'call (owner decision 114)', '§10.14'))
_MG = ROUTES[[r[0] for r in ROUTES].index('`GET /gkm/repos/<id>/migrate?migration=<id>`')]
assert _MG[2].endswith('never kp, rk or welcome objects'), 'gkm migrate read row moved'
ROUTES = _replace(ROUTES, _MG[0], _MG[:2] + (_MG[2].replace('never kp, rk or welcome objects', 'never an rk object'),) + _MG[3:])
_MP = ROUTES[[r[0] for r in ROUTES].index('`POST /gkm/repos/<id>/migrate?key=<key>`')]
assert _MP[2].count('the per-sidecar kp, rk and welcome objects are re-published') == 1, 'gkm migrate row moved'
ROUTES = _replace(ROUTES, _MP[0], _MP[:2] + (_MP[2].replace(
    'the per-sidecar kp, rk and welcome objects are re-published', 'the per-sidecar rk objects are re-published'),) + _MP[3:])
ROUTES = _replace(ROUTES, '`GET /gkm/groups/<id>/epochs?after=`; `POST /gkm/groups/<id>/epochs/<n>`', None)
ROUTES = _replace(ROUTES, '`POST /gkm/groups/<id>/wraps/<g>/<c8>`; `/welcome/<n>`, `/group-info`, `/ack`',
    ('`POST /gkm/groups/<id>/wraps/<g>/<c8>`; `/recovery-wraps/<g>/<c8>`', 'Client (gkm token)',
     'A batch of 1 to 256 staged or late ReaderWraps and DelegationWraps, each item answered 201, 412 with the winner, 403, 409 for '
     "a stale kind, generation or key, or 429; a rotator's RecoveryWraps, answered the same way", '§10.14'))
ROUTES = _replace(ROUTES, '`GET /gkm/groups/<id>/gen?since=`, `/wraps/<g>?recipient=&want=<k8>&since=`, `/drop-key?since=<g>`, '
                          '`/group-info?want=<epoch>`; `GET /gkm/welcomes`',
    ('`GET /gkm/groups/<id>/gen?since=`, `/wraps/<g>?recipient=&want=<k8>&since=`; `GET /gkm/repos/<id>/drop-key?since=<g>`',
     'Client (gkm token; drop-key also `deposit`)',
     "Generations; the caller's deliveries of g, the object at want first and its prefix on a miss, which hints wrap-pending "
     "(§10.6's late wraps); the newest GenRotate for depositors (up to 64 after since)", '§10.14'))
TABLES = _replace(TABLES, 'Redis `{gka_<group_id>}`', None)
_GO = [r for r in TABLES if r[0].startswith('Objects `gkm/repo/...`')]
assert len(_GO) == 1, 'gkm objects row moved'
TABLES = _replace(TABLES, _GO[0][0],
    ('Objects `gkm/repo/...`, `gkm/<group_id>/owner`, `gkm/<group_id>/gen/<g>`, `gkm/<group_id>/wrap/<g>/<c8>/<recipient>/<k8>`, '
     '`gkm/recovery/...`, `gkm/rk/...`, `gkm/dkey/...`', _GO[0][1],
     "GroupForm chains, owner markers, generations (GenRotate, kept for the repo's life), staged and late key deliveries, recovery "
     "wraps, ReaderKeys and forwarding Delegations' keys; no Postgres rows", _GO[0][3], _GO[0][4]))
_SV = SERVICES[[r[0] for r in SERVICES].index('gkm')]
SERVICES = _replace(SERVICES, 'gkm', _SV[:2] + (
    "The store of wrapped keys over each repo's metadata cluster, which orders who makes the next generation",) + _SV[3:])
_trace('41-44', '"Encrypted Versioned Storage',
       ('41-44', '"Encrypted Versioned Storage (evs) ... MLS for collaborative file security"', '§10 (D-KEYS-1); §11',
        'departed (Q-KEYS-9, owner 1598)', 'Every group key goes by signed per-generation deliveries; there is no MLS (§10.4)'))
_trace('141', '"MLS ... continuous group key agreement',
       ('141', '"MLS ... continuous group key agreement ... O(log N) ... map cleanly to shared drives"', '§10.1; §10.4; §10.12',
        'departed (owner 1598)', 'A rotation writes one delivery a holder, about 1.37 KB each'))
_trace('147', '"ACLs as MLS Groups',
       ('147', '"ACLs as MLS Groups ... Read/write participants are leaves"',
        '§10.4 (D-KEYS-2, D-KEYS-11); §8.12 (D-ACL-17); §7.9 (D-TEAM-18); §7.16, §8.16, §10.13',
        'departed (Q-ACL-9, owner 114, 1598)', 'Every reader, member device or agent, reads and writes through per-generation wraps'))
_trace('148', '"Files are encrypted with random FEKs',
       ('148', '"Files are encrypted with random FEKs wrapped by the current epoch key"', '§10.5; §11.6; §10.13',
        'refined (Q-KEYS-4)', "Per-object keys are wrapped under RK_g, which a holder's delivery carries"))
_trace('170-174', '"replay the commit history',
       ('170-174', '"replay the commit history ... External PSKs / Tree Snapshots ... External Commits"',
        '§10.7 (KF5); §10.6; §10.4; §10.13', 'departed (owner 1598)',
        'Nothing is replayed: a device that was away fetches its newest delivery, and the ladder opens what is older'))
