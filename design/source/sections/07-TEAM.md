## 7. Networks, teams, members, enrollment, and SSO

### 7.1 Purpose and scope

This section owns the server's identity model (networks, members, roles, invitations, Team SSO, SCIM), enrollment, credentials, sponsors and names, scoped tokens, revocation objects and edge login, the admin audit log, the P0 fix against client tokens administering their network, and the config repo with its authorization log and read cache, X3's membership half (owner decisions 3, 5-8, 110, 112-114, 126-129, 136, 144, 149, and the build's answers, 302-331). §8 owns policy, gate rows and owner consent, §10 the repos' keys and the write gate, §6 HeadCheck, §11 the `config` kind, §5 local keys, §20 counting. On Community the config repo and its authorization log live in the network's local stores, each store's holder playing api's verifier and sequencer for its own log, so URnetwork holds none of a Community network's policy or membership graph (7.9's Local stores; owner decision 816); compute plans and Team are as written, and Team stays hosted.

### 7.2 Requirements

| id | requirement | source |
|---|---|---|
| R-TEAM-1 | No client token administers its network; sidecar-held tokens expire and renew only by ClientKey proof | server/AUTHZ1.md:3-6; D-TRUST-3; owner decision 131; Q-CORE-4 |
| R-TEAM-2 | Many users per network, no member-device cap; seven roles; free read-only seats | PLAN.md:5,363; TM:1118-1124; sidecar/design/improvements4.md:251; owner decision 144 |
| R-TEAM-3 | Invitations; one person in several networks | TM:288-292,375 |
| R-TEAM-4 | Per-network OIDC SSO, verified domains for member admission and SCIM on Team. Domain verification for DNS and mail is on every plan (§12.8) | PLAN.md:363; TM:384-629 |
| R-TEAM-5 | User and device approval; pre-approved keys skip it | TM:477-544,775-799 |
| R-TEAM-6 | Reusable, ephemeral, pre-approved and tagged auth keys; OAuth clients; QR and MDM join | TM:648-771; RA:930 |
| R-TEAM-7 | Tags and groups as policy principals | TM:835-880 |
| R-TEAM-8 | Agent tokens ≤1 h, held by the sidecar; a sponsor the IdP can kill | FB:139; MK2:425-443 |
| R-TEAM-9 | A breached server adds no reader; admins alone add none to owner-bound repos but the audit reader | P5:745; TM:939-1012; owner decisions 3, 126 |
| R-TEAM-10 | Admin audit log, export, SIEM | TM:1021-1029 |
| R-TEAM-11 | Removal revokes a member or device everywhere, its repos' keys included | P5:729 |
| R-TEAM-12 | New credential paths, those that can admit devices or sign people in, send the security notice | server/model/security_notice_api_key.go:3-7; owner decision 308 |
| R-TEAM-13 | Released names cannot be taken over | [R:server-identity] §5 |
| R-TEAM-14 | Published names are authenticated by default | P5:698; §13.7 |
| R-TEAM-15 | On Community every config repo and authorization log stays on the network's own devices, each island's its own and the network store's at its store indexer, sequenced by its holder, sealed copies aside in a phone's OS backup where it is on; api holds none, nor any row of a Community network's stores, devices finding a holder by §9's listeners list, and Team stays hosted | owner decision 816, answer 23 |
| R-TEAM-16 | With no store indexer, two Community devices holding islands pair directly: the person confirms one pairing number, made from both identity keys, on both devices; each island then admits the other device in its own config, under its own authority, for reach alone, no server deciding; unpairing is a revocation in either island; a store indexer's network store retires the pairings | owner decision 816, answer 19 |

### 7.3 What exists today

| Fact | Citation | Limit |
|---|---|---|
| One `admin_user_id` per network, assumed fixed by 133 reads in 51 files; no member, role, group or tag table | server/db_migrations.go:351-360; server/session/by_jwt.go:659-700 | every client's user is the admin |
| 30-day ByJwt; with `reject_expired` off an expired token passes, a root- or session-claim one until `exp` + 60 d (`AcceptUntil`); window clients never refresh | server/session/by_jwt.go:496-502; session_state.go:15,30-48; AUTH.md:224-229; connect/ip_remote_multi_client_api.go:1023-1046 | no expiring sidecar token |
| `GET /auth/refresh` (Client) takes no proof; `POST /network/auth-client` (OwnClient) mints client tokens; payment routes take them | server/api/route_authz.go:115, :132, :192-232 | a copied token renews, mints and spends |
| OAuth: code and refresh grants, `mcp:*` scopes, ID tokens, ES256 keys apart from jwt.yml; `oauth_client` has no network | server/oauth/handlers.go:120-148; keys.go:3-13; token.go:190-223 | no client-credentials, exchange or device grant |
| 28 AppAdmin routes take client tokens except on Embed networks; code-create yields a network login, which outlives a removed API key | server/api/route_authz.go:122-131,365-394; server/session/AUTH.md:157-169, :202 | the P0 gap |
| `audit_network_event` logs only network create and delete | server/db_migrations.go:286-294 | no admin log |

### 7.4 P0: a client token never administers

Android’s `SidecarAppGate` grants no token, administrator, preview or forwarding authority (§18.4). Only `EnableBridge` controls forwarding.

**Client sessions (QD-1620, QD-1622).** Register an `auth_key_client` as a client session in the same class as `api_key_client`. Removing the client frees its sessions. Refuse a top-level no-egress mint without `strict_exp`. For the session cap, exempt only an eligible top-level `strict_exp` client declaring no egress for its entire life (QD-1699). It takes a device's place in `concurrent_clients` (§20.8; owner decision 1515). This rule does not enable enforcement.

**Stage 1** of owner decision 45's fix, before any sidecar ships: `refuseClientAdmin` (server/api/route_authz.go:365) also refuses child and admin-refused clients on the 28 AppAdmin and 10 OwnClientPayout routes, and a fail-closed allowlist confines `strict_exp` bearers:

```go
func refuseClientAdmin(ctx context.Context, byJwt *session.ByJwt) bool {
	return networkRefusesClientAdmin(ctx, byJwt.NetworkId) ||
		clientRefusesAdmin(ctx, byJwt.NetworkId, *byJwt.ClientId)
}
```

```text
allowlist  a strict_exp bearer reaches only:
             GET /auth/refresh and POST /network/auth-client, each with the proof below; children inherit
               both marks
             POST /network/remove-client, for its own client or children, and on Community for another
               sidecar client of its network by a signed revocation (7.10; owner decision 816), but not
               where the bearer's client came by an auth key (owner decision 1592)
             GET /key/<id>; POST /connect/control (connect/api.go:508)
             routes route_authz.go classifies sidecar: those §5-§21 add (/sidecar/*, GET /sidecar/label
               among them (§12.5; owner decision 421), /network/config/*, /network/enroll,
               /network/bridge/share/*, /acl/*, POST /approval/cancel, /tls/*, /mail/*, /smtp/*, /socket/*,
               /dns/*, GET /abuse/status, POST /abuse/mail-report) and POST /oauth/token's exchange; each route's own class still
               applies, so /smtp/appeal and /mail/direct-mx stay refused, and GET /sidecar/scim-changes
               answers only the client of the sidecar scim_signer names (7.6; owner decision 321), and GET
               /sidecar/directory-groups that one and a standing device of an Owner or Admin (7.6)
             POST /sidecar/cloud-invite requires 7.8's additional checks and a fresh ClientKey DPoP proof.
               It cannot mint a tagged or pre-approved key or grant admission (QD-2030).
             POST /sidecar/enclave-invite requires the same proof, an Owner or Admin, and the network's
               indexer enclave that the caller started (COMPUTE 11.10).
             GET /hello, as every caller does: it reads no credential, and connect's client strategy asks it
               with the token of the request it goes beside
           every other route answers 403 "A sidecar token cannot call this route." (403, so the sdk does not
           sign out): no payment, purchase, redemption, rename, account, stats, provider or extender route;
           TestSidecarTokenRoutes runs §22.7's S1-S10 and an approval cancel with the allowlist on, so a
           missing route fails a test
preview    (D-TRUST-3) until stage 2 is live in an environment, which runs an api built with the tag
           sidecar_stage2 (Stage 2, below; owner decision 328), POST /network/enroll and /network/auth-client
           refuse strict_exp: true outside config/<env>/sidecar.yml's preview_networks, each with the
           structured code not_preview in the form the route refuses in: enroll answers 403 {"error": "<text>",
           "code": "not_preview"}, and auth-client's 200 error object carries "code": "not_preview" beside its
           message; the sidecar reads only the code, mapping not_preview and no_genesis (7.8) to their own
           refusals and anything else to a refusal with its status and code, ur prints "this network is not
           in the preview yet", and nothing is persisted on a refusal (owner decision 326)
auth code  auth_code gains api_key_id; /auth/code-login refuses a code whose key is removed; the network token
           it mints carries the key's id, and removing the key revokes it (server/session/AUTH.md:202's gap)
```

- **Check.** `model.ClientRefusesAdmin` is true for a child (`source_client_id IS NOT NULL`), an `admin_refused` owner row, or a lookup error; no owner row means a legacy client. Both facts are immutable and cached. No shipped client sends a child token here (server/AUTHZ1.md §4), so 14 days log-only (`urnetwork_auth_child_admin_calls_total`) precede enforcement. Enforcement is code from M1, not a switch: route_authz.go's route gates, session's strict_exp expiry and the transport lease's end refuse whatever `config/<env>/sidecar.yml` holds, which has no `p0_enforce` key, M0's pinned binary having read an absent key as log-only (owner decision 510).
- **Mark.** `POST /network/enroll` and `/network/auth-client` take `admin_refused: true` and `strict_exp: true`, which `sidecar` and `sdk/sidecar.go` always send, and a marked client's children inherit both (§5). The by_jwt carries an `admin_refused` claim, set from the owner row at mint as `strict_exp` and `declares_no_egress` are, additive and read by no other client, so any holder of a token reads its marks, and §5.4's `Pair` requires it with `strict_exp` before it sends anything (owner decision 291); until the claim lands, `Pair` checks `strict_exp` alone, which confines the token to the allowlist above, holding no admin route, and the app checks its own mint's `admin_refused` before handing the token over. App device clients minted `admin_refused` (§18.7), and so their window clients, carry no `strict_exp`. A sidecar's forwarding client (§18.6; owner decision 197) also carries `forward_only`, which its children inherit and which narrows the allowlist above to refresh, `POST /network/auth-client` for its own children, the exchange for the config's `r` scope alone (7.8), `GET /network/config/projection`, `GET /sidecar/identity/<sidecar_id>`, §6.8's long-poll for `team` hints, `GET /key/<id>` and `POST /connect/control`. Every forwarding setup generates a new key set, files its Delegation and then mints a new forwarding client, and api answers one at the exchange only while it is the newest active forwarding child of its sidecar's current bound client (7.8; owner decision 331).
- **Expiry (D-TEAM-14, owner decisions 103, 131).** `strict_exp` tokens carry a 7-day `exp` and the root claim (server/session/AUTH.md:229), enforced by session's one verifier, used by every API route, the exchange and connect's transport auth, whatever `reject_expired` or `AcceptUntil` say; past `exp`, a sidecar re-enrolls under its `sidecar_id`. Window clients, which never refresh, keep today's lifetime until fleet-wide expiry follows app adoption (server/session/AUTH.md:234-238).
- **Proof (Q-CORE-4).** A `strict_exp` bearer proves its ClientKey to renew, exchange or mint:

  ```text
  where     GET /auth/refresh, POST /oauth/token's exchange, POST /network/auth-client
  proof     DPoP (RFC 9449): header {typ dpop+jwt, alg EdDSA, jwk};
            claims {jti, htm, htu, iat, ath = SHA-256(token)}
  key       the client's newest sidecar_identity_binding key (§2.8 api-5), else the client_public_key its
            mint named, enroll's or, for a forwarding client, auth-client's (§18.6), which
            network_client_owner.client_public_key holds (7.7); with neither, refused; POST /sidecar/bind
            refuses a binding whose client_public_key differs from a non-NULL column, and a client_id
            binds once, a repeat succeeding only for equal bytes (§5.15)
  replay    SET {dpop_<client_id>}<jti> 1 NX EX 120; iat within ±60 s
  clock     a sidecar signs iat by the api's clock: it keeps its offset from the Date header (or a server_time
            field) of its api answers, as §9.6's registrar reads the sockets service's, and signs iat at its own
            time plus that offset; a refusal for iat refreshes the offset once and retries, and so does one of
            a proof that grew old on its way, as in a laptop that slept before api had it; the ±60 s window
            and the replay ttl stay as they are, at api and in sidecartest's fake api, so a strict_exp sidecar
            10 min fast or slow still renews, exchanges and mints (§22.8's skew row; owner decision 316); a
            page Worker, calling api cross-origin, reads Date because the lb's Access-Control-Expose-Headers
            names it (§18.15; owner decision 488)
  sdk       Api.SetDpopSigner(func(method, url, ath string) (string, error)), installed by sdk/sidecar.go from
            the core's ClientKey before D-CORE-8's core refresher is switched off on any host; a strict_exp
            refresh without a signer is not sent (unenrolled, not proofless)
  residual  until transport auth takes the proof (later), a copied token authenticates a connect transport as
            its client until exp, at most 7 days: it receives the client's hints and can displace its resident,
            while peers refuse it at Hello for lack of the identity key
  ```
- **Stage 2**, before the first desktop sidecar and after the app and extension releases (§18.7, D-SDK-11) that stop persisting a readable network credential, `.auth_state`'s and the extension's `by_jwt` in `chrome.storage.local` (extension/src/background/index.ts:134, :201-206), which the moved routes still take: `/auth/code-create`, `/auth/add-auth`, `/auth/remove-auth`, `/auth/regenerate-seedphrase`, `/auth/generate-seedphrase` and `/auth/network-delete` become `routeAccessNetwork` (server/api/route_authz.go:122-131; sdk/api_network_credential.go:57), refusing app device tokens that same-user agents can read (owner decision 47). `ur` refuses to enroll beside either store while it holds a readable network `by_jwt`, whatever the stage, by a check of the host's state that takes no signal from api (§5.6, D-TRUST-3; owner decision 283). The build tag `sidecar_stage2` switches stage 2, never `sidecar.yml` (owner decision 328): route_authz.go's table holds the six routes as `routeAccessNetwork`, their end state, which sdk's copy matches; `routeAccessFor` keeps them AppAdmin while `model.SidecarStage2Live()`, a constant the tag chooses, is false, and `model.SidecarPreviewAllowed` stops refusing outside `preview_networks` once it is true. Without the tag stage 2 is off, so every binary built before M3-out keeps stage 1's routes and the preview gate; a config push turns stage 2 neither on early nor off late, turning it on is a deploy of an api built with the tag (§23.7), and §19.11 has no key for it. The releases go out in this order: the api without the tag, then the desktop apps, `ur` and the browser extension, then the api with it (owner decision 1300).
- **Stage 3, the hard gate** (server/session/AUTH.md:164-169): all 28 AppAdmin routes refuse client credentials once under 1% of active app clients send them there for 14 days, or `upgrade_required` enforces SDK `bc72b109`.

### 7.5 Networks, members, roles, invitations

**Invitations (QD-1766).** Only a Team may invite. A personal network offers just the owner for a group. Say “Create a team to add people”.

**Networks (owner decisions 23, 55, 59).** A team is one network whose members' sidecars are its clients, beside members' personal networks. `POST /network/team-create` (Q-TEAM-2) converts the caller's personal network into a team in place (owner decisions 911, 920, 934): it adds `network_team` (§20), kept for the network's life, moves `admin_user_id` to a synthetic owner-of-record, immutable from then on (D-TEAM-2), and makes the caller the first Owner and the first seat (§20.5), so every human is removable. The network keeps its clients, config repo, mail addresses and storage: its existing tokens, which name no member, are re-minted as the Owner's membership (7.8), the config repo's authority gains the membership rows a team's records carry (7.9), the server's reads of `admin_user_id` are classified again for a converted network, and a Pro subscription's unused time is credited to the Team plan (§20.5's Becoming Team). The server’s `CreateNetworkTeam` and the SDK’s `CreateTeam` use this in-place conversion (QD-1716, QD-1722). That Owner's bootstrapping device (7.9), after the config repo's first base, files the team directory's `RepoCreate{repo_id, kind directory}` (§8.8), which it administers as every config writer does; an admin device that finds a team whose access logs hold no `directory` RepoCreate files it, under §8.8's directory row (§16.11; owner decision 171; D-TEAM-28). A `RepoDelete` of it stands: only a person's /dev/tty-confirmed `ur admin directory new`, on a consented config writer's device, files the next, which is also the way on from a directory whose first key died with the device that made it (§10.7's KF1). Right after the directory's, the same device files the team record's `RepoCreate{repo_id, kind team_record}`, and an admin device that finds a team whose access logs hold no `team_record` RepoCreate files it, under §8.8's team_record row. A `RepoDelete` of it stands: only a person's /dev/tty-confirmed admin command, `ur admin record new` on an Owner's or Admin's device, files a new one, so a Team may decline the ledger and route as personal networks do (RECORD.md section 4.2; owner decision 303). Team routes (members, invitations, IdPs, domains, SCIM, OAuth clients, admin events and audit webhooks; 7.17) check `NetworkTierOf` (§20.5) and refuse a network outside the `team` tier with §20's `QuotaRefusal` (`upgrade`).

**Members.** `network_member.member_id`, new per join, rides in tokens and `rev/` objects, so a re-invite never revives an old token; nor an old key, since auth keys and API keys name their creator by user alone and a removal ends those the member made (7.10; owner decision 717). The same transaction ends every invitation the person could still accept, one sent twice or opened as a member already among them, so that they come in again only by one made after the removal. A removed member's `rev/` object voids its service tokens at sockets as at evs and gkm, and the network's revocation record keeps no membership: owner decision 588 reverses owner decision 561, whose `m:` and `u:` fields served sockets' check of Client-class tokens alone (§9.8's service tokens). Owners and Admins read a team's members from `GET /network/members` in member_id order, a page at a time: an account session pages by its `after` query cursor, and a one-command admin token (7.8), which a policy writer's directory read uses (§8.8's Saving), by an `after` member ID in the command's signed body, each further page a consented command of its own (owner decision 677). A Team route that gives access needs the Team tier; one that ends an access, or reads what the team holds, needs only a team. A team whose plan lapsed keeps its members and their sign-ins (§20.7), so on every tier its Owners and Admins see its members, settings, log, webhooks, OAuth clients and SCIM queue, remove a member, turn SCIM off, revoke an OAuth client and end a webhook, which goes on receiving the log until then. A team's untagged clients, ephemeral ones included, are minted on their creator's live membership and end with it; its tagged clients are minted on the network's own identity, the owner of record `admin_user_id`, with no member_id, which api's state check, refresh and revocation record take only as a `strict_exp` client credential of an active tagged client of that team or of its window and forwarding clients, keyed by that client, every other token naming the owner of record staying refused (D-TEAM-2), so a tagged agent's api credential outlives its sponsor's membership as its admission does (owner decisions 83, 700).

**Account authority (QD-1716).** Each person, including the first Owner, controls their own account. `RolePermissionAccount` applies only to the calling user. The synthetic owner of record has no sign-in.

**Roles** (owner decisions 909, 911). The seven built-in roles below, and a team's own roles beside them (RBAC): a person or device may hold several. A built-in role's management rights are signed in the config repo (`AdminSet`, under k of n, for the table's first four, which sign config records; else `MemberAdmit`) and mirrored by the server. A team's own role carries network access, which the apps and `ur admin` compile into the signed policy as a `group:` for its people, a `tag:` for its devices and rules between them, so enforcement stays §8's (§8.5's roles), and any of the built-in roles' management rights an admin gives it, signed as that built-in role's are; a person's roles reach their untagged devices, and a tagged device's roles are its tags'. An identity provider's group maps to a team's own role through SCIM's group changes (7.6), never to a management right. Each role, built in or a team's own, holds one IPv4 range of the bridge's block, from which a device whose first role it is takes its address (§17.4), and a device may reach the union of its roles' rules. In a personal network there are no roles. The role with its range has one place, the access policy's `roles` (§8.5), from which the policy compiles and the address claim reads (§17.4). A team's own roles, the management rights an admin gives them, and the editing of the access rules are in every app (owner decisions 1286, 1290). Nobody may use such a role to get more rights than they have. How those rights stand in the signed records is below. `routePermissionByRoute` maps the 75 Network and AppAdmin routes to permissions, unmapped ones owner-only; API keys and OAuth tokens get scopes ∩ their creator's. `MemberRole` numbers the table's rows from 1 in the order written, 0 being unspecified (7.9's record bytes).

| Role | May |
|---|---|
| Owner | all, including deletion, the IdP and the admin set |
| Admin | members, roles, admissions; policy, tags, groups, DNS, edge, versioning rules; keys, OAuth clients; read |
| Network admin | policy, tags, groups, DNS, edge, versioning rules; keys for owned tags; read |
| IT admin | admissions; untagged keys; read |
| Billing admin | billing, payouts; read |
| Auditor | read (settings, clients, audit) |
| Member | own devices |

**What the policy right covers** (owner decision 1128). Whoever may change the policy also confirms a public name's routes and invites and adds a rule for a blocked endpoint, so an IT admin does neither (7.9, §13.7). This is built in the core, as the device's own check (§8.8).

**Who saves the network's settings.** Only an Owner or Admin saves the network's settings and the directory's settings and scopes. A Network admin may save the versioning rules as well. The device asks this before it signs (7.9, Writes).

**Changing the admins** (owner decision 1127). A person's role is changed from the Team's page, and a change that waits is signed there. Our apps and `ur` keep one proposed `AdminSet` open at a time (7.9's proposal row). It ends after 3 days, by its `not_after`, and a newer one replaces it. Our core signs only the newest one. It never writes or proposes a threshold above n - 1, so the loss of one admin never locks a Team out. With two admins one signature is enough (7.9), so a thief with one admin's device can act first; a third admin or a recovery key is the remedy. The log has no statement that withdraws one that waits, so another build can still sign the older proposal until it ends.

**Making or removing an Owner** (owner decision 1315, the owner's own). As long as the Team has an Owner, one of the signatures that such a change needs is an Owner's: by a device which that Owner agreed to, or by their recovery key. A new device that Admins let in for an Owner doesn't sign as that Owner until one of the Owner's own devices or their recovery key has confirmed it (owner decision 1338). A proposal that has its signatures and no Owner's stays open for one. So a Team whose only Owner is gone, and left no recovery key, can never name a new one. The apps advise a second Owner. The rule holds too where a network keeps its log at home: the device that keeps the log asks for the Owner's signature as api does (owner decision 1371).

**A Team's own role in the signed records** (owner decisions 1286, 1290 and 1314). It has two halves with the same role ID.

- **Its name, group, tag and addresses** are an entry in the policy's `roles` (§8.5). Who may save the policy writes it, with one signature.
- **Its management rights, and the people who hold them,** are a statement in the log, `RoleRights` (0x1216). Being in the role's group gives access and never a right. A provider's group never gives one either. It can take one: see “Roles that follow a group” below.

```text
RoleRights{role_id (16 B), rights, member_ids (ascending, none twice),   as many signatures as a change of the admins
  replaces_at (the row's present position, 0 for none)}                  needs, under the rules below
```

| Right | Bit | What its holder may do | A built-in role that has it |
|---|---|---|---|
| `read` | 1 | See the Team's devices, use and audit list, but not its settings | Owner, Admin |
| `policy` | 2 | Change rules, groups, tags, own roles, DNS and versioning rules; make keys for tags they own | Owner, Admin |
| `devices` | 4 | Let people's devices in, and remove any device | Owner, Admin |
| `people` | 8 | Invite somebody as a Member and let them join; remove a person who holds no management right | Owner, Admin |
| `keys` | 16 | Make, list and end the Team's auth keys, API keys and OAuth clients | Owner, Admin |
| `billing` | 32 | See and change the plan, seats and payment, and where the Team's earnings are paid out | Owner |

Every other right needs `read` beside it. The rest can't be given to an own role: deleting the Team, its sign-in provider and domain, anybody's role, the rights of own roles, the Team's settings, turning features on, and a vote in k of n. Every reader checks:

1. **Only this statement** gives or takes a right through an own role. It sets the role's rights and holders as a whole.
2. **For each right that anybody gains or loses,** one of the signers holds it through a built-in role (owner decision 1314). What a signer holds through an own role doesn't count.
3. **Nobody signs for themselves.** Whom the statement adds or removes, or whose rights in it change, doesn't count as a signer.
4. **The last signature judges all of them.** `replaces_at` has to name the row as it is then, so an old proposal can't give back what was taken since.
5. **A holder is protected as an admin is** when another device joins under their name and when they recover, and with `policy`, `devices` or `people` also when somebody removes them or changes their role.
6. **Only a person's own device** signs it or uses a right: no tagged, short-lived or read-only device, no enclave, agent or recovery key. A right never reaches the devices of the role's tag.
7. **A removed person leaves every row.** If one of a row's signers proves to have been in a thief's hands, the row is emptied, and the page asks for it to be given again.

**Roles that follow a group** (owner decision 1593). An own role, Admin, Billing admin and Auditor can follow one group at the Team's sign-in provider. Owner and Member never can. The policy's `roles` names the group (`directory`, §8.5), for people to read; the log says by a statement that the role follows it.

```text
RoleFollow{role_id or built_in, group_sha256 (empty for none), replaces_at}   as many signatures as a change of the
                                                                              admins needs
RoleLeave{member_id, role_id or built_in, follow_at}                          one signature
```

1. **People come in by a person's hand.** Who is in the group and lacks the role is listed. An Owner or Admin confirms each by name, and signs what giving the role by hand takes: the policy for its access, `RoleRights` for its rights, `AdminSet` or `MemberAdmit` for a built-in one.
2. **They go by themselves.** Who left the group loses the role by a `RoleLeave`, signed with nobody's press by a standing device of any Owner or Admin but the person's own, or by the indexer that `scim_signer` names. The policy's part goes by a save of an Owner's or Admin's device, never by the indexer. ur.io does both too while an Owner or Admin has it open, and asks for no passkey, since they only take, on a follow that people signed (owner decision 1660). Every other change of a Team there asks for it (owner decision 1316).
3. **A person signs in its place** where the policy's own tests refuse the save, where the save would do more than take that person out, and where an Admin's going would change how many signatures the network asks. They are listed under "Left the group" with the reason.
4. **Billing takes an Owner's signature,** for the follow as for the right.
5. **Never somebody whom the provider never named in the group,** and nobody when the group is gone at the provider or the provider is disconnected. Both are said, and nothing is taken.
6. **A person has one built-in role.** With several of these groups they get the first of Admin, Billing admin, Auditor. Who has an earlier one by a person's hand, as an Admin in the group of the Auditors, is given none that comes after it until a person changes theirs.
7. **A stolen device:** a `RoleFollow` that it helped sign ends with it. What a `RoleLeave` took stays taken until people give it again.
8. **Who loses it at once is said before the yes.** Whoever the provider took out of the group earlier loses the role as soon as it follows. The follow names them to both signers, apart from those who were never in the group and keep the role, and a new one among them makes the plan another. A role given by hand says which group it follows. A provider that names no groups at a sign-in takes the role from who signs in: the page says so where the group is known from sign-ins alone.
9. **Keys go first.** Admin, Billing admin and Auditor read an inbox whose keys may be on the leaver's devices alone. A device that lacks them leaves the role to one that has them, for 24 hours from when the provider said it, and takes it then all the same. By hand, the person is asked whether the keys may be lost, as at a removal (7.10).
10. **An automatic save turns no address moves on.** That a device's address follows its role is the Team's own choice, once and for good. The devices' save that takes a leaver out is refused where it would need it, and a person makes it.

So a breached server, or one Owner's or Admin's stolen device, can take these roles from people. It can give nobody anything, and it never reaches an Owner. It stands on the `team_roles` feature. Owners and Admins may do all of it. Connecting the provider stays an Owner's.

**The statements and rows of a Team's own roles:**

```proto
// sidecar/protocol/bridge/auth.proto
message RoleRights {                 // 0x1216
  StatementHeader header = 1; bytes role_id = 2; uint32 rights = 3; repeated bytes member_ids = 4;
  uint64 replaces_at = 5;
}
message RoleFollow {                 // 0x1217; role_id for an own role, else built_in
  StatementHeader header = 1; bytes role_id = 2; MemberRole built_in = 3; bytes group_sha256 = 4;
  uint64 replaces_at = 5;
}
message RoleLeave {                  // 0x1218
  StatementHeader header = 1; bytes member_id = 2; bytes role_id = 3; MemberRole built_in = 4;
  uint64 follow_at = 5;              // the position of the RoleFollow that it goes by
}
message RoleRightsRow {
  bytes role_id = 1; uint32 rights = 2; repeated bytes member_ids = 3; uint64 at = 4;
  repeated bytes signers = 5;
  uint64 left_at = 6;                // the newest RoleLeave of this role
}
message RoleFollowRow {
  bytes role_id = 1; MemberRole built_in = 2; bytes group_sha256 = 3; uint64 at = 4;
  repeated bytes signers = 5;
}
```

**A recovery code that somebody asks for** (owner decisions 1406 and 1411). An IT admin, a Network admin, and somebody who holds a right by an own role and is no Owner or Admin can't make or replace their recovery code alone. They are protected as an admin is, the last of them by rule 5, and their own signature doesn't count. They ask for it: their own device makes the code and proposes it, and it counts once as many Owners and Admins have signed as a change of an admin's code needs. That is the only thing they may propose. A Billing admin, an Auditor and a Member aren't protected, so they make theirs alone.

- **Until then the old code keeps working,** and the new one lets nobody in. The page and `ur status` say so, so that nobody throws the old words away.
- **Who signs sees** whose code it is, whether it's their first or replaces one, and that it lets in that person's next device. Nobody sees the code itself.
- **One waits for each person.** A newer one takes the place of the older, so somebody who lost the words that wait just makes new ones.
- **It ends** when the person's role or rights change, when they or the device that asked are removed or suspended, or when another code of theirs takes effect. They can ask again.

A person's rights are those of their built-in role together with those of every own role whose row names them. No reader, server or page derives a right from the policy, a group, a tag or the provider's directory, and a right that isn't in the table is refused. A Team has at most 64 roles with rights and 1,024 people in one. The same feature (`team_roles`, 7.9) brings two rules for the built-in roles: giving or taking the role Billing admin needs an Owner's signature, and a new base may change only what its signer may change.

**The last Owner** (owner decision 329). An account deletion is refused while its user is the last Owner of any team: the route answers which team and what to do first, make another member Owner or delete the team; nothing is deleted on the refusal, and the user deletes freely once the team is handed on or gone, so every team stays administrable at the server (inviting, roles, buying, cancelling, deleting) through a person holding the Owner role. While a team requires its IdP (7.6), the one Owner who has signed in through it counts as the last, for a deletion and for `member-remove` alike, since whether another Owner can sign in there is not known; the refusal says so and names the team, and the account deletion's carries `last_team_idp_owner`, not `last_team_owner`, so that an app shows its reason alone, without the line on making another member an Owner; it passes once another Owner has signed in through the IdP or the rule is stopped. Where a deletion proceeds, it deletes the user's `network_member` and `network_idp_identity` rows in its transaction. An Owner lost any other way (a restore that dropped the member row, a user removed outside this route) comes back through the team's own authority: a signed `AdminSet` naming another member Owner reaches the server's role mirror, which writes that member's role; the server never originates a role.

**Changing a role.** An app's Team screen and `ur admin members role <member> <role>` show the change from the verified log and sign it on the person's own device once they confirm; api has no route for it and mirrors the role from the entry. Between Member, Auditor and Billing admin it is a `MemberAdmit`, signed by one other Owner's or Admin's device, or by k of them for a person who holds a right that changes the network. To, from or among the table's first four it is an `AdminSet`, which names every admin again with this one changed and takes k of the Owners' and Admins' signatures (7.9). An admin becomes a Member before they take Billing admin or Auditor. Making or removing an Owner, and giving or taking Billing admin, takes an Owner's signature as well (owner decision 1315): anybody else's change waits for it, however few signatures the network asks. The changed person's own signature never counts, and the last Owner keeps the role. A change that lacks a signature waits as a proposal for 3 days at most (`RoleChangeTimeout`), and a later one replaces it, since each `AdminSet` carries the whole set. `ur admin changes` and the apps show what waits, and whoever signs one signs the digest of what they read: a change that would do something else at the newest state than the person was shown is read again, never signed. A set asks as many signatures as the one before, but never as many as there are Owners and Admins. A change that gives somebody more is about the person whose address was shown. A role that takes a paid seat, given to a member whose own takes none, needs a free one, for the change and for its cosign (20.9). Every signature runs the presence check of 7.9's presence row. A role that ends an Owner's or Admin's reading of the admin inbox, or a person's reading of the Team's record, is held for their keys as a removal is (below), and one by which alone the member's devices administer a merged repo for what they stand for there (11.13.1's vouch row); `--lose-inboxes` or the app's second yes goes on all the same. The record's keys matter most as a Team is handed on: the device that made it reads it no more once its person's role ended (8.8), and a new Owner's reads it only once that device has handed it the key.

**The keys a removal takes along.** gkm serves a device its own deliveries alone, and only a device that holds a repo's key hands it to another (10.6), so once the last device with a group inbox's or the admin inbox's key is gone, nobody reads that inbox's mail again, and once the last one with the Team record's key is, nobody reads the record (16.8): what follows says inbox for both. The log says who may read an inbox, never who holds its key, so before a member's removal is signed the remover's own device looks for the key of each inbox it goes on reading. A key not here yet is waited for a short time, no longer where the key server does not answer, and then the removal is held, before the server is asked to deny anything, with words that name the inbox and what would be lost; it is held too for an inbox no remaining device reads, and while the device can't look, its log not verified yet or its daemon not answering, since after the denial nobody can. A member the log does not hold, as an invited one no admin device admitted yet, has no device in it and takes no keys along: the denial is the whole removal, and no `MemberRevoke` is owed. The device says so of nobody before it has read the log to its end, since one that was away may lack their admission, and holds the removal while it can't. The person waits, opens the other device, or removes the member all the same (`--lose-inboxes`; `lose_inboxes` in an app), having read that. An inbox only other people's devices go on reading is named and holds nothing, since this device cannot tell. The revocation of a person's own lost or stolen device is never held: its plan names the inboxes, and confirming the plan confirms them, the plan an alarm's revoke answer signs as well as the one from the list of devices, and another Owner's or Admin's device that is asked to sign the revocation shows them as it sees them. Another admin who is asked to sign a member's removal or a change of roles is shown the inboxes, and the repos that would lose what was moved into them, as their own device sees them, a line each in `ur approve` and `inboxes` on the app's proposal, and is never held: the one who proposed it read them and went on, and what is signed stays the same. Their device looks for the keys for 5 s in all, and an inbox whose key it has not found by then reads as on its way, so a key server out of reach keeps no change from them.

**Removal and deletion (QD-1722).** On 8 December the owner chose “Give a person left with no network a new, empty personal network, and make deletion work by role.”

| Choice or event | What happens |
|---|---|
| Remove a member who owns no other network and belongs to no other Team | In that removal transaction give the person a new, empty personal network. Every later sign-in can land there. Do this also after SCIM or config removal. Keep the old Team’s data and authority out of the new network. |
| Remove a member who still has a network | Keep that network. Create no extra one. |
| Delete my account | A member can do this from a Team credential. No server holds a connection’s credentials, so on a device that can approve the app first lists the member’s connections and plan logins on the network it is signed in to, ends them by the member’s own Leave (DESIGN-COMPUTE §25.7) and names one its provider did not end. The person then tries again or goes on without it. Remove their memberships, sign-ins and user row. Keep the Team. Refuse before changing anything if the member is the last Owner of any Team. The app asks for that refusal (`refusal` in `GET /account/removal-teams`) before it ends the first connection, and a refusal, or no answer, ends none and sends no deletion. Identify the Team and explain the handover or Team deletion choices. |
| Delete the Team | Require the Owner role. The personal-network deletion check remains the personal network’s `admin_user_id`. Apply the retention rules in §§2.8 and 12.5. On ur.io a browser that is no device of the Team may ask for it too, with the Team's name typed and a fresh sign-in (owner decisions 1356, 1364). |

**Leaving a Team** (owner decision 1431). `POST /network/member-leave` ends the caller's own membership, whatever their role, and nobody else's. It is a removal in every way but who asks: the same denial in one transaction, the same `MemberRevoke` owed to an admin's device (an Owner's needs another Owner), and the Team keeps its data, its tagged agents and its cloud computers. The Team's log records `member.leave` by the person. They can't sign that `MemberRevoke` themselves, since a target's own signature counts for no `MemberRevoke` (7.9). So the confirmation says that the access ends now and that the Team's keys change once an admin confirms.

- *Who asks.* The person's own signed-in network credential, no older than an admin route takes. `ur team leave` asks by one consented command (7.8), whose admin token has the scope `member_leave`: it reaches that route alone, names that Team and that person, is spent once and lives 5 minutes. Every role may consent to it, for their own membership only. A client token, an API key, an OAuth client, MCP and a harness are refused.
- *What it names.* `network_id`, the Team's exact name and the person's `member_id`. Whatever isn't so any more is refused with `changed`, so an old request ends no later membership of the same person.
- *The last Owner* stays (`last_owner`), counted under the same lock as at a removal, so of two Owners who leave at once one stays.
- *The last signature.* A change of the admins needs k signatures (7.9), and somebody who is gone gives none, though the log counts them until their `MemberRevoke` lands. An Owner or Admin whose leaving would take the last signature that such a change needs is refused: `admins_unsigned` while the others have an earlier end to confirm, and `too_few_admins` otherwise. A Team whose log its own devices keep is asked for its last Owner alone, since api doesn't know its k.
- *Offline* nothing is sent or kept for later. After a lost answer the app looks whether the person is still in the Team, and never sends it again by itself.

**Deletion requests (QD-2014).** An empty `POST /auth/network-delete` always means Delete my account, including from a Team sign-in. Remove the caller’s personal network if present, subject to its store checks. Before any store step and again at commit, reject a last Owner across any Team and name the Team that needs another Owner or its own deletion. Preserve every Team on this path. Only an explicit `TeamDelete` or `teamDelete` confirmation calls `POST /network/team-delete`. At preflight and at commit match `network_id`, `network_name` and `member_id` to the active Team, its exact name and the caller’s live Owner membership. Preserve protected credentials and the billing scope of the selected action. Neither path can fall through to the other. Give each person left without a network exactly one empty personal network in the removal transaction.

**Subscription warning and payout keys (QD-2022, QD-2063, QD-2065).** Scope the warning sheet to the current sign-in. From a Team show a general subscription caution. Open personal billing links only from the personal network. The sheet marks its subscription details and portal requests with `account_deletion=true`. After authentication reject that scope on Team credentials, including credentials issued before a conversion. Discard replies after the identity changes.

Only a committed self-account deletion that removed a personal network may return its UUID as `deleted_network_id`. A successful empty response still permits sign-out. It identifies no personal key. For a separately confirmed Team deletion use the exact Team and Owner membership checked at commit. Before any cleanup confirm the backup and match the original sign-in, network, user and specific sealed key again. A missing, changed or ambiguous proof leaves the key intact. Keep keys, notes and reminders private to the original user and network on this device. Leave unlabelled legacy material inaccessible until trustworthy evidence identifies its original owner. A current Team role or device unlock confers no ownership. Sign-out ends the in-memory flow and preserves the key.

**Invitations.** `POST /network/member-invite {email, role, expire_days ≤30}` stores a hashed token for a sign-in with that email; the link's fragment, never sent to the server, carries the genesis hash and authorization pin (7.9), the inviter's device key and a one-time secret MACing the join request an admin device admits; api and that device refuse an ephemeral client's join, so the invite stays unspent and the member's first device from it is never ephemeral (§8.5's invited clause). A token names one network (server/IDP.md §2); `POST /auth/network-switch` honors the target's sign-in rule.

**An invite is read before it is taken.** `POST /network/member-invite-read` is public, and its credential is the invite's secret. It answers the Team's name, the role, the inviter's address, until when, whether the name came from another network lately, and whether this person has joined with it already. A wrong invite and an unknown one get the same answer. Each caller's address and each invite has 60 reads in 10 minutes. The apps and `ur login --invite` show it and ask, before the person's sign-in is used.

**An invite ends with the right it was made by.** Accepting one asks whether its maker may invite people at that moment: the signed log first, then the membership, locked against a removal. A role that may invite nobody ends the invites its person made, and a role given back revives none. Joining by one invite ends the Team's other open invites to that person. While the maker has to sign in through the Team's provider again, the invite waits, and the invited person is told so. A log that can't be read lets nobody in and spends no invite. Somebody who joined before the maker's removal stays a member.

**Open invites are listed and taken back (owner decision 1452).** `GET /network/member-invites` answers the invites nobody accepted yet, to whom, as what, by whom and until when, never a link again, and `POST /network/member-invite-revoke {invite_id}` ends one at once, also where its link was opened. Both take whoever may invite somebody as the invite's role, and an admin token of `ur admin members invites` and `uninvite`. An acceptance holds the invite's row until it is whole, so an invite is accepted or taken back and never both. An admin event names the invite without the address.

**A waiting device is refused (D-UI-69).** `POST /sidecar/waiting-refuse {sidecar_id}`, with the credential of an admitted device that may sign for its person, ends the clients of a device that waits. The refusing device checks first that its verified log names the other nowhere, and the server asks the log itself: a device it names, or one whose clients would go too, is `settled` and stays. Nothing is signed, and the device's identity stands, so the same person can ask again. A person refuses their own devices, an Owner, Admin or IT admin any, and a member the devices that ask by their invite. Where the network keeps its log itself the server can't ask, so an inviter refuses none there.

```text
invite    ur-invite-<invite_id>-<secret>[#<base64url(fragment)>]                    (owner decision 324)
  bearer    <invite_id> and <secret>, each lowercase RFC 4648 base32 with no padding, as an auth key's are
            (7.8); <secret> is 32 random bytes, of which network_invite.token_sha256 keeps only the SHA-256
            (api-3's column)
  fragment  never sent to a server and no proto message, a fixed 153-byte layout:
            u8 version (1) || genesis_sha256 (32) || u64be authorization pin version || pin chain (32) ||
            inviter sidecar_id (16) || inviter identity key's hash (32; §6.9) || join secret (32)
            a later form takes another version byte, so links already sent keep working
  join MAC  HMAC-SHA256(join secret, "urnetwork-sidecar-v1/invite-join" || 0x00 || network_id || invite_id ||
            sidecar_id || identity key's hash || member_id), over the joining device's request; a join that is
            ephemeral or read_only is refused; the admitting device sets SIDECAR_CAPABILITY_INVITED on the
            admission only after this MAC verifies (7.9's record bytes; §8.5)
  redact    redaction treats the whole string as an auth key's bundle (7.8): the redactor and the scrub have a rule for
            it, always applied, and ur's own log and errors cover it
  keep      the inviting device makes the fragment for the bearer api answered (Inviter().Link) and seals the join
            secret, with the address and role its person typed, under member-invite/<invite_id> in its keychain
            (KeepMemberInvite). The link is shown once, for the person to send, and isn't kept; api never sees the
            fragment. An app makes the link itself, so no daemon answers a secret. ur admin members invite prints it
            once. Where a device makes none, the invite stands at api and its bearer is given alone, and ur says why
  accept    ur login --invite, or ur setup --invite, takes the whole link and refuses one with no fragment. The accept is
            one command of the person's own sign-in (7.8), POST /network/member-invite-accept, which names the invite and
            the bearer's SHA-256, as the consent page shows them; the bearer goes in the X-UR-Invite-Bearer header, which
            nothing logs. The answer's auth key enrolls the device. A join that waits for a seat (20.9) enrolls nothing,
            and the same command goes on once there is one
  app       an app accepts a link with the person's own sign-in, posting the bearer alone, and keeps the whole link in
            its device's secret store under one item, urnetwork-sidecar-v1/team-joins, one link a person and Team, at
            most 16 and none longer than 30 days, so that it may stop between the join and the enrollment of the Team's
            own sidecar. It erases the link once the device has asked. The answer says whether the link was kept; where
            it was not, the person opens it again, which api answers the same
  ask       the device takes its anchor from the fragment (5.6), so another genesis is refused, and once it is enrolled
            asks to be let in (AskToJoin): POST /network/member-invite-join {invite_id, sidecar_id, mac}, with its own
            client credential. api takes it only from a lasting, untagged device of a live member, for the sidecar its
            client is bound to, keeps one row for a device (network_invite_join), and can't check the MAC. The join
            secret is erased on the asking device at once, and a failed post goes again while the device waits
  check     GET /network/member-invite-joins lists the joins as unverified: to a person's own sign-in that may invite, and
            to a device's own credential those of its member's invites alone. api's core answer also names the device to
            the Team's Owners and Admins and to whoever made the invite (5.15), which sends the inviting device to read
            the list. Only that device holds
            the join secret, so it alone verifies the MAC, against the key the new device's own binding signed. One that
            doesn't verify is a device without a proof, which nobody approves (8.5)
  admit     the inviting device asks its person, with the new device's safety number, whatever self_admit says. The
            device and its member are read from api again, and the MAC is verified again, before anything is signed, so a
            person removed since is not admitted. One yes, under one presence check, signs the MemberAdmit where the log
            does not hold the member and the SidecarAdmit with SIDECAR_CAPABILITY_INVITED; both are kept before either is
            posted, so a crash between them loses neither. From the yes on the invite names that one device. The secret
            goes once the log shows the device admitted, and at a refusal, a removal and the invite's end. The
            MemberAdmit carries billing_admin, auditor or member as invited, and member for an AdminSet role, which is a
            change of its own (7.9)
  again     an accepted invite is spent at api, which gives the person who accepted it the same answer again while they
            are a member, changing nothing: a sign-in that broke off after it is run again with the same link. A new
            invite's page goes on for one who is a member already
```

### 7.6 SSO, domains, JIT, SCIM

- **OIDC only** (Q-TEAM-4): `network_idp` rows; code flow with PKCE S256, `state` and `nonce`; a client secret or a key of the Team's (`private_key_jwt`; its sign-in key, below). Identity is `(idp_id, sub)`, never email (OIDC Core §5.7); just-in-time (JIT) provisioning links an existing user only after that user completes a login with its existing credential in the same flow, never by email alone (D-TEAM-23), and a team IdP authenticates only its network. api keeps a sign-in's flow state between its start and `GET /auth/sso/callback` (state, nonce, PKCE code_verifier, IdP, network, redirect and the signed-in user that began it, for D-TEAM-23's link) as JSON under the Redis key `{sso_<state>}`, set with a ttl that is a settings field, 10 minutes by default, and taken with GETDEL, so a replayed `state` finds nothing; it is soft state, with no table and no cookie, and a lost Redis only restarts sign-ins in flight (§19.7; api-3; owner decision 310).
- **How an app signs in through it.** The app makes `state` and a PKCE verifier and asks `POST /auth/sso-discover` with the address's domain. The system browser goes to the provider and back to `GET /auth/sso/callback`, which signs nobody in: it returns a one-time code to the app that began, at `<scheme>://oauth/sso` or `https://ur.io/auth/sso/callback`. The app redeems it at `POST /auth/sso-sign-in` with the verifier. Until then, for at most 10 minutes, api keeps the identity that the provider verified in Redis under `{ssocode_<hash>}`, by the SHA-256 of the code, and gives it once. Only there is an identity linked: to the person signed in in that app, once they have signed in their own way, and only for an address in one of the team's verified domains. A new member then waits for an admin, and accepts the invite that the admin sends to the address the provider verified. The credential is the person's in that team alone.
- **What an Owner changes** (owner decision 1442): the provider's secret, its removal, and whether the team takes its sign-ins alone, which starts only once that Owner has signed in through it themselves. Of several providers the team's page names the one in use, the first that was added. While another provider is left, the deadlines still ahead stand and a sign-in there moves them; the removal of the last one lifts them, and ends the requirement too. Those that have passed stay, the answer names whom they keep out, and an Owner or Admin lets the ones they choose in again (`POST /network/member-readmit`); nobody comes back by the removal itself.
- **A provider's secret from the terminal.** `ur admin idp add` asks for a provider's client secret on the terminal, without showing it, and never takes it as an argument. The command the person agrees to (7.8) carries `client_secret_commitment`: the secret's HMAC-SHA-256 under a random salt of 32 bytes that stays with `ur`. After the consent `ur` sends the salt and the secret in the `X-UR-Command-Secret` header, beside the same body. api takes the secret only where it matches the commitment, once, and only while the token lives. So the secret stands in no address, on no page and in no log, and a guess of it can't be tried against the commitment. `ur admin idp secret` sends a new one the same way. `ur admin idp remove` and `ur admin idp require on|off` are one such command each, an Owner's alone, and `ur admin idp` reads the providers as an Owner or an Admin may. `ur` asks on the terminal before each change, and refuses where an agent's program runs it. `ur admin idp readmit` lets one person whom a removal left outside back in to the Team it names, by the Owner's or Admin's own sign-in on the terminal. `ur admin idp repair` is the repair of an Owner whom the provider keeps out, described next: they sign in their own way on the terminal, and its word stays in `ur`'s memory.
- **An Owner whom the provider keeps out** signs in their own way and gets a repair and no session: for ten minutes, by `POST /auth/team-repair`, they read the provider's page and renew its secret, and, while no other Owner can sign in, remove it or end the requirement (owner decision 1453), each once. Either of the two also lifts that Owner's own ended access, and nobody else's, so that they sign in their own way again. It is refused to everybody else, to an Owner about whom a proposal is open among them, and the Owners and Admins are told of each.
- **Domains.** TXT `_urnetwork-challenge.<domain>` (TM:601), whose challenge value api keeps with the domain's verification and daily check times (api-3; owner decision 260), rechecked daily, dropped after 7 failed days, one network per domain, its mail records checked beside it by §15.9.1's check, which never drops a domain; at the first verification api mints the domain's `acme_token`, 16 random bytes in lowercase base32 with no padding, fixed for the row's life, the target `<acme_token>.acme.<root>` of the customer's one-time `_acme-challenge` CNAME (§12.8 step 3); `POST /auth/sso-discover` routes verified domains to their IdP, the team's oldest still there, and SSO-required teams refuse other sign-ins.
- **Requiring the IdP** (`POST /network/sso-required`, an Owner's). The rule stands only while it leaves a way in. Setting it needs an IdP, a verified domain, since a sign-in reaches the IdP through one alone, a sign-in of the caller through that IdP within a `ReauthWindow`, 7 days, and an identity there of the person whose network became the team (owner decision 934), who has no other account to link from. While it stands, the team's last verified domain is not removed. Owners and Admins get the network authority notice as soon as no domain is left whose record its newest check found, because the last such one failed its daily check or was removed or the rule was set on failing ones, and when the last verified domain is dropped the rule ends in the same transaction, with the system's admin event and the notice. Stopping the rule needs no Team tier, so a lapsed team is not held in it. Stopping the rule clears nobody's `reauth_deadline`, which only an IdP sign-in moves: an Owner whose own then ends gets the repair above. Once no verified domain is left, it is cleared for the Owners not yet past theirs, or for every Owner where all are; other members sign in through the IdP again once a domain is verified.
- **Taking an IdP away** (`POST /network/idp-remove {idp_id?, plan?}`, an Owner's; `ur admin idp remove`, and `ur admin idp` lists them; the apps' `RemoveIdp`). With `plan` it answers what the removal would do and changes nothing. The team's domains lead to its oldest IdP, so a newer one is reached only once the older ones are removed: from the removal on they lead to the next, or to none. It is no way round the rule above. While the rule stands, the IdP the domains lead to is removed only if the next one has let in the caller and the person whose network became the team, which nobody can show before the domains lead there: so a team that changes its provider stops the rule, removes the old IdP, signs in through the new one and requires that. The last IdP takes the rule with it, which is an event and a notice too. An IdP no domain leads to is removed freely and changes nothing else. With an IdP go its identities, so the same issuer added again knows nobody; a sign-in under way there, which ends refused; and the team's SCIM bearer, where the domains led to that IdP, since its directory holds it. Whom SCIM denied stays denied, and its queued changes stay queued. Sessions stay, but one that an IdP signed in counts as the team's IdP's only while the team has an IdP with an identity of its person: it neither signs in to the team's sites nor makes a new sign-in where the team requires its next IdP. With another IdP left, each `reauth_deadline` stands and a sign-in there moves it; only the person whose network became the team, who has no account to link from once out, has a deadline still ahead cleared where that IdP does not know them. With none left nothing could move a deadline, so those still ahead are cleared and the members stay as members without an IdP do. Without SCIM the IdP may have ended one of them within the window, and nothing api holds can tell: an Owner removes whoever it had. A deadline that has passed stays in either case, an Owner's too, and that person stays out until an Owner or Admin lets them in again (`POST /network/member-readmit`); the one exception is the Owner whose repair removes the IdP. Invitations and pending members stay: an invitation is an Owner's or Admin's word on an address, never the IdP's. So the plan and the answer name each person whom the removal bears on, with the deadline it met: first those whose access stays open, the longest away from the IdP before the others, then those who have to sign in through the next one, then those who stay out. They count them all and name the first 100, a settings field. It needs no Team tier, as stopping the rule needs none, writes `idp.remove`, with `scim_token.remove` where it applies and a `member.reauth_clear` for each person freed, and owes Owners and Admins the authority notice, which names nobody but tells them to remove whoever the IdP had ended and that the log names whose access stays open. An Owner whose answer was lost, and one who asks after another Owner removed it, is told that the team has no such IdP and that the log says who removed it and whose access stays open.
- **An IdP that is gone for good.** A provider that closed, or lost its keys, leaves the domain verifying, so nothing above ends the rule, and since only a sign-in there moves a `reauth_deadline`, every Owner bound by one is out within 7 days, in a team that requires the IdP or not. The operator lets the team out with `sidecarctl team idp-gone <env> <network_id> <domain> [--verify] [--owner=<member_id>] [--dry-run]` (owner decision 274), in two runs with the team's DNS change between them. The first prints a fresh value, 256 random bits made by the server, which the team publishes as a second TXT record at `_urnetwork-challenge.<domain>`, beside the domain's standing one; run again, it prints the value that stands. `--verify` looks the record up and has no way round it: the standing challenge, an earlier value, another domain or another team's domain lets no team out. Found, one transaction ends the rule and clears the Owners' `reauth_deadline`, by the rule above for a team with no verified domain left; an Owner past theirs, whom the IdP may have ended, stays out while another Owner stands, unless the operator names that member with `--owner`. It writes the system's admin event for the rule (`sso_required.remove`) and one for each Owner (`member.reauth_clear`), and owes Owners and Admins the authority notice. Nobody gains a role by it. The value waits in Redis under `{sso_gone_<network_id>_<domain>}` for 48 h, a settings field, and a run that ends the rule uses it up. A team with nothing to change is told so, asked for no record and written nothing, so a second run is safe, and `--dry-run` says in either run what it would do and changes nothing. An Owner let in again then takes the gone IdP away (above), which is what lets the team's domains lead to a new one.
- **JIT and SCIM** (Team v1, Q-TEAM-3). A first IdP login creates a `pending` member, since unsigned IdP data adds no reader; the admin device that admits it issues an invite to the IdP-verified email, from which the member's first device enrolls (§8.5). Without SCIM, `network_member.reauth_deadline` (7 d) bounds access after IdP disablement. SCIM 2.0 (RFC 7643/7644) at `/scim/v2/<network_id>/` takes a hashed bearer (below): `active=false` denies at once and queues a `MemberRevoke` (7.10). A person provisioned before they joined has an id at the IdP already, the one `POST /Users` answered, and the IdP names them by no other (RFC 7643 §3.1): their join, by an invitation or a first IdP login, takes it as its `member_id`, once, also past the queue's 7 days while an unexpired invitation to that address keeps it, one made after them taking it from an older one. `active=false` or a DELETE before the join ends the queued provisioning and every invitation the person could still accept, those that keep its id, a pending person's and one sent twice among them, so the person does not come in by one that was on its way, and denies a member who came in under one of those addresses with another id; the invitations answer for the id once the queue holds it no longer. An invitation made after that stands: it is an Owner's or Admin's word. A `DELETE` ends a person as `active=false` does, and is the last the IdP reads of them: from its answer on every request for their id is answered 404 and no list holds them (RFC 7644 §3.6), so an IdP that lost the answer and asks again learns that it is done, while the queued `MemberRevoke` waits as before. Until an admin device signs the revoke, members still encrypt to that member's devices, which the console lists, unless `ServiceSettings.scim_signer` names an admin's indexer (§3.6; owner decision 150), which signs such removals of members outside the AdminSet at once (D-TEAM-25). The server keeps each group's people as SCIM and the sign-ins last told of them, with the time of each change, and answers them at `GET /sidecar/directory-groups` to a standing device of an Owner or Admin and to the `scim_signer`, to nobody else. Without SCIM, a sign-in's `groups` claim says it for that person alone. What the devices do with it is 7.5's “Roles that follow a group” (owner decisions 911, 1593). A `members` value of null is no members (RFC 7643 §2.5), so a group replaced with one is emptied.
- **SCIM's bearer and queue** (owner decision 321). The Owner-only Team route `POST /network/scim-token {remove?}` answers `ur-scim-<secret>` once, 32 random bytes in base32 as an invite's are written, and stores only its SHA-256 in the nullable column `network_team.scim_token_sha256` (MG6; api-2); a new bearer replaces the old at once, and `remove` clears the column, which turns SCIM off. api checks a presented bearer's SHA-256 against the column and answers 401 where the column is empty or differs, and SCIM's credential stays apart from CI's `client_credentials` grant. A team whose plan lapsed provisions nobody and changes no group by it, and its `active=false` still ends a member (7.5). The queue holds at most 20,000 provisionings and group changes, or 32 MiB of them, settings fields; past that the IdP is answered 429 with `Retry-After`, and a removal is queued all the same. `GET /network/scim-changes` stays the console's and `ur admin`'s; the indexer `scim_signer` names reads the queue through the sidecar-classified `GET /sidecar/scim-changes` (7.4's allowlist), which api serves only to the client whose sidecar the newest projection's `ProjectionSettings.scim_signer` names, answering the queued `member_revoke` changes of members outside the AdminSet by the same rows and 403 to any other client; the daemon there signs those removals at once. That indexer acts on api's unsigned word, so a breached server can have it remove members outside the AdminSet, a denial only, since no reader is added (I-4), on a designation that is the owner's choice (owner decision 150; §2.10).
- **A newcomer's first device** (owner decision 1126). Decided 2026-12-23, in the core, the server and `ur` since (7.5's invite block). A member's first device is admitted only with its invite's verified proof, the join MAC of 7.5, checked in the one function that signs the admission. A fresh invite shown to somebody who is in the Team already signs no further device of theirs in: that one waits for a device of theirs, or an Owner's or Admin's where `self_admit` is off, like any new device (owner decision 1630).
  - *Who can.* The join secret is sealed on the device that wrote the invite, and erased there on use, refusal and removal and at the invite's end. So only that device can approve the first device. If it is lost, the person is invited again. Someone who comes through the IdP gets the invite above from the admin who admits them, and the same rule holds.
  - *How.* The server carries the join to whoever may make an invite and calls it unverified. One approval signs twice, the person's `MemberAdmit` and the device's `SidecarAdmit`, under one presence check; after a crash between the two it goes on with the second.
  - *No way back in.* A person with no consented device and no recovery key left can't have a new device confirmed (§8.5). They are removed and invited again, as a new member (7.5), and their old vault and mailbox can't be opened any more. The app says so only where the verified state shows it.

**The Team's sign-in key (owner decision 1593).** A provider authenticates our server by a client secret, sealed under a vault key, or by a key of the Team's (`private_key_jwt`: RFC 7523, OpenID Connect Core 1.0 §9). The Team has one RS256 key of 2,048 bits for all its providers and shares it with no other Team, so that an assertion which one Team's provider receives is worth nothing at another's. The private half is sealed as a client secret is and leaves the server's model only as a signature. The public half is at `GET /auth/sso/keys/<network_id>` as a JSON Web Key Set, without a sign-in, and as text (PEM) on the page, for a provider that takes the key itself. An assertion names the client as `iss` and `sub`, the token endpoint as `aud`, is good for 5 minutes and carries a `jti` of 32 random bytes. A provider set up for a key is never asked with a secret, nor the other way round: there is no fallback. The first key is in use at once. A later one is changed in two steps: `POST /network/idp-key` publishes the new key beside the one in use, and `POST /network/idp-key-use` signs with it from then on. The key before stays readable for a day, then its row is deleted. Both routes take what a new client secret takes: an Owner, a recent sign-in or a command that the person agreed to, a line in the audit list (`idp.key_make`, `idp.key_use`) and a notice to the Owners and Admins. The keys belong to the Team: they stay when a provider is removed, and are deleted with the network.

### 7.7 Clients: owners, names, tags, groups, approval

A top-level no-egress mint requires `strict_exp`. The lifetime declaration affects only the existing session exemption, never whether the client counts as a device (§7.4, §20.8, QD-1699; owner decision 1515).

**Client accounting (QD-1620, QD-1622).** §7.4 counts auth-key clients with API-key clients. A lifetime without egress exempts a top-level client only from the session cap. Client removal frees its sessions.

**Inventory tags (QD-1754).** §8.8’s direct-admission set applies only to direct `SidecarAdmit` without a policy document. It creates no tag owner.

- **Owner.** `network_client_owner`, set at mint: `owner_user_id`, `member_id`, `sponsor_user_id`, `auth_key_id`, `tagged`, `ephemeral`, `admin_refused`, `strict_exp`, `acl_enforcing` (Q-ACL-5), `declares_no_egress` (§20.8), and `client_public_key` (nullable bytea, 32 B; MG1), which `POST /network/enroll` writes once and which is 7.4's proof key until the client binds, deleted with its client; `model.SetClientPublicKey` stays out of this. The ACL subject is no column of this row: it is the nullable `network_client.acl_subject_client_id`, added in MG2 (§19.7), never in MG0; M1's enrollment writes none, NULL reading as the client itself for a top-level client and else as its source client's subject (D-ACL-3), and from MG2 the mint writes it once at creation (7.8's Enrollment bullet). A tagged client's sponsor is its admitting member until an admin's `SponsorSet` (7.9, owner decision 83), which `sponsor_user_id` mirrors, but readers refuse a `SponsorSet` naming an enclave incarnation that carries bit 3, whose sponsor never moves (owner decision 775); in a team its credential names the network's owner of record with no `member_id`, never its sponsor's membership, which a removal deletes (7.5; owner decision 700).
- **Names** are DNS labels keyed on the `sidecar_id`, duplicates taking `-2`, `-3` in admission order (RA:948-971); private names derive from them (owner decision 85, §12.9). Signers and verifiers refuse reserved names and owners (§12.5, §12.7), word-number labels (§15.9) and scope labels (§13.8) as client names, and client names as publishes or scope labels. An Owner's or Admin's device names any device the network holds, or takes its name back, once the person confirms (`ur devices name`, the sdk's `NameDevice`; never MCP); a device takes no name at admission.
- **Tags** (`tag:[a-z0-9-]{1,50}`), set at admission within §8's `tagOwners` so a change re-admits, and `tag:enclave-<id>`, `<id>` an enclave's id, claimed by the first admission under it, for its admitting member, the enclave's sponsor, or for the network's indexer enclave its Owners and Admins, with no owners in `tagOwners` (§8.4), readers refusing an admission under a claimed tag by anyone else, so a grant to it reaches only incarnations its owner admitted (owner decision 775; DESIGN-COMPUTE.md §11.4), and **groups** of members (`group:<name>`, or SCIM's `group:<name>@<domain>`) live in the config repo (owner decision 46). **Approval** is admission: an unadmitted client holds no grants (§8). A person cannot refuse a waiting client yet, only leave it unapproved, and the apps' request says so (owner decision 1124).
- **Ephemeral** clients: at the mint api inserts `network_client_lease{client_id, seen_time = now, close_sha256}` and returns the close capability once (7.8); one with no open connection is reaped once its newest disconnect and its lease's `seen_time` are both over 35 min old, so 30-36 min after its last poll and 35-36 min after its last disconnect, or at once on `POST /sidecar/close` with that capability (§18.8; Tailscale: 30-60 min, https://tailscale.com/kb/1111/ephemeral-nodes); their evs access is §8.6's ceiling, which keeps every sidecar's config read (owner decision 6).

### 7.8 Credentials and scoped tokens

**TLS consent and renewal (QD-1501 through QD-1505, QD-1507, QD-1509, QD-1712, QD-1724).** §13.7 defines the origin-bound invite hash, identity claims and visitor token. The consent response includes `edge_audience`, `visitor_pays` when enabled, `endpoint_name` (the host) and `endpoint_network_name`. A consent taking `accept_charge` returns `charge_grant` beside `id_token` at redemption. API stamps `visitor_pays` from the publish grant at consent and renewal. The `TlsChargeGrant` is a JWS under the `chg-` pair that §7.8 gives it under owner decision 821’s answer 3, an RSA-3072 and an ML-DSA-65 key with `alg` `PS256+ML-DSA-65`, not the plan’s earlier ES256 key set. It carries a `chg-` key id and the claims `iss`, `jti` (grant UUID), `sub` (user), `network_id`, optional `ur_client_id`, `endpoint_network_id`, `host` (SNI), `port`, `prefix`, `visitor_pays`, `iat` and `exp`. Its lifetime is at most 30 days. One IPv4 /32 or IPv6 /64 binds it. Keep the app builders’ warning and operational guidance from QD-1724.

> Keep one prefix for the first release. Say in the app builders' docs that a `required` site can turn away visitors on VPNs or on networks with both IPv4 and IPv6, so `ask` is the safer choice, and watch tlsedge's OUTSIDE_PREFIX count.

Ask at first sign-in and again for added consent. `GET /oauth/charge-grants` lists every remembered origin, including those without a grant. `POST /oauth/charge-grant-revoke` by id revokes the grant and clears the sign-in’s `accept_charge` so another charge needs consent. By origin it revokes the grant and forgets the sign-in.

**Ending an application's access (owner decision 1131).** `GET /oauth/applications` lists the applications the caller approved for the network it is signed in to. A team's Owners and Admins see every member's, each with who approved it. `POST /oauth/application-revoke {client_id, user_id?}` ends one application of one approver: people end their own, and an Owner or Admin anyone's in the team, recorded as the admin event `application.end`.
- *What ends.* In one transaction api deletes the remembered approval and the codes not exchanged, and revokes every refresh token. Then it sets a mark in Redis that holds the second of the end. A token issued in that second or before is refused, and one issued after a new approval is taken. The answer comes only when both are done. If Redis did not take the mark, api answers 503, and the same call again finishes the end.
- *The mark* lives 75 minutes, longer than an access token (1 hour) and the allowed clock skew. A mark that can't be read refuses the token for now (503), as tlsedge does for a charge bind. A mark that Redis lost is not set again, so tokens issued before the end may then work until they expire, at most an hour.
- *What the end does not reach* stands in the answer's `remains`: another resource whose tokens are still alive, each with the time, and an MCP enclave the application could start, which keeps running and is billed until it is stopped.
- *A second line.* An approval, a code's exchange and a renewal each check in their own transaction that the approver may still approve for this network. So a lost role or a deleted network stops the application at its next renewal.

**A team that doesn't pay at other people's sites (owner decision 1145).** The setting is on at first. `GET /network/team-charges` answers every member `{allowed, can_change}`. `POST /network/team-charges {allowed}` sets it, by the role in the membership row, held for the change (permission `team_charges`: Owner, Admin, Billing admin). It refuses 403 `team_charges_role`, 403 `team_charges_no_team` in a personal network, which has no such setting, and 400 `team_charges_value` where `allowed` is absent. It asks for no plan, so a team whose plan has lapsed can still turn it off. A change writes the admin event `team_charges.on` or `team_charges.off`. §13.7 says what turning it off ends.

**The answer to a device whose account was deleted (owner decisions 1170, 1172, 1181).** It is 401 with the code `network_deleted` in place of the plain 401. It goes only to a request that is refused already, whose bearer the server itself signed as a sign-in token for that very network, whole, with an `exp` passed by 180 days at most, and only where the network's row is gone and `deleted_network` names it. Everybody else gets the plain 401: a forged token, another audience, an API key, an OAuth client's or admin token, and the token of a network that is suspended or that removed the client. The answer waits 2 s at most for the database, and then the plain 401 goes out. It can't tell a session or a membership that ended before the deletion from one that ended with it. A device erases nothing because of it: it shows it (§5.6).

**Client accounting (QD-1620, QD-1622).** §7.4 counts auth-key clients with API-key clients. A lifetime without egress exempts a top-level client only from the session cap. Client removal frees its sessions.

**Key names (QD-1763; owner decision 1330).** An auth key may have a name, which is kept sealed beside the key on our server. A device seals it under a key derived from the config repo's own, bound to the network, the key's ID and the generation, and pads it, so only the network's devices can read it. The server can hide a name or hand out an older one, but it can't read one, write one or move one to another key.

- `POST /network/auth-key-name` with `auth_key_id` and `sealed_name`, at most 560 bytes, for the key's creator and for whoever may revoke the key. `GET /network/auth-keys` gives it back with the key.
- The key is made first, since its ID is part of what is sealed. If the name can't be kept, the key works without one and the page says so.
- Nothing is decided by a name. A page that ends a key also shows who made it and when.

| Credential | Lifetime | Acts as |
|---|---|---|
| Auth key `ur-authkey-<id>-<secret>`, plus, when pre-approved, a client-only `#<bundle>` (TM:695), the bearer hashed; also QR and MDM (TM:755-771) | 5 min to 90 d; max uses | creator, or its tags; a tagged or pre-approved key enrolls only while its creator's current role holds the keys permission (owner decision 701) |
| OAuth client `ur-oauth-<id>` + `ur_sk_<secret>` (TM:737), for CI | until revoked | its scopes |
| API key `urn_…`, gaining scopes, expiry and creator | ≤365 d (legacy: none) | creator ∩ scopes |
| Admin token (aud = API), for `ur admin` and the console | 1 h; DPoP-bound; one command, bound by its `cmd` digest and used once (below); the digest leaves out the `statement` that ending a member's access needs, which `ur` has its daemon sign afterwards for a person at the terminal, never for an agent (7.10) | member ∩ scopes |
| Service token (aud = evs, gkm, dns, certs or mail) | 15 min (owner decision 2) | the client |
| Internal bearer, one per platform caller class (the dns edges, monitors, certs and lbmap on dns's `/dns/internal/`; the gate services on api's `/internal/gate/`), its SHA-256 alone on the API it calls | until rotated; current and previous | its class's internal routes alone (§8.9, §12.8; owner decisions 340, 417); the `edge` class's current value also seeds its block's edge clients' connect identities, which api, holding only its hash, cannot derive (§13.6; owner decision 689) |

```text
POST /network/enroll {auth_key, client_public_key, device_spec, declares_no_egress,
                      admission?}                                Public; limited per key and IP: Redis
                                                                 attempt histories for 10 min by default, one
                                                                 by the auth key's id and one by the caller
                                                                 address's peppered hash, never the address
                                                                 (api-11; owner decision 261)
  -> {by_client_jwt, client_id, approval_state, admin_refused,   no_genesis: tagged or ephemeral, before base 1;
                                                                 not_preview: 7.4's preview refusal; each a
                                                                 403 {"error", "code"} (owner decision 326)
      close?}                                                    close (/network/auth-client's too): an
                                                                 ephemeral mint's capability, 128 random bits
                                                                 returned once, api keeping its SHA-256 (7.7)
ur-authkey-<id>-<secret>[#<base64url(AuthKeyBundle)>]            QR and MDM carry the same string
  <id>-<secret>  the bearer: the only auth_key enroll sends, with or without the ur-authkey- prefix; <id> is
                 the key's 16-byte id and <secret> 32 bytes from crypto/rand, each lowercase RFC 4648 base32
                 without padding (26 and 52 characters), so neither holds a "-" and the string splits once; a
                 non-canonical encoding is refused, and api stores only SHA-256 of the 32 secret bytes
                 (owner decision 323)
  tags           in POST /network/auth-keys each of tags is a tag id as 32 lowercase hex characters; anything
                 else, an autogroup's form (fifteen zero bytes, then the value) or a repeat is refused, so a
                 tag name is never stored (owner decision 323)
  #<bundle>      client-only, like an invite's fragment (7.5): never sent, logged or passed to MCP; a request
                 body holding its prefix is refused before sending; redaction covers both parts
  AuthKeyBundle{version 1, genesis_sha256, head AuthPin (7.9), delegation_id (32 B: §10.5's, the SHA-256 of
                the Delegation's signed bytes, which rows, §6.9's signer table and the daemon's SidecarAdmit
                name; owner decision 313), delegation_signing_seed (32 B), delegation_reader_seed (32 B),
                tag_ids, holder_sidecar_id (on Community the holder of the store the genesis names, whose
                evs/store the agent's dial names, §9.4, §9.6's listeners list naming a network store's holder
                once it moves; empty on a hosted store; owner decision 816)}, ~220 B,
                its fields numbered in the order written; the daemon signs its own
                SidecarAdmit with the Delegation's key (a scoped statement: exactly its tag_ids and, unless
                ephemeral, a not_after no earlier than the Delegation's; 7.9), keeps only the reader seed
                (§5.6), erases the rest; every other copy of the string keeps both seeds, so it admits until
                the Delegation ends and reads until its key drops (7.9's delegation row, §10.5); the reader
                seed is X-Wing's own 32-byte seed, crypto/hpke's MLKEM768X25519().NewPrivateKey(seed) being
                the key whose public bytes are the Delegation's reader_xwing_public_key
POST /oauth/token  grant_type=urn:ietf:params:oauth:grant-type:token-exchange
     subject_token=<by_client_jwt>  subject_token_type=urn:ur:params:oauth:token-type:client-jwt
     resource=<service URI>  scope=<within the service's>  DPoP: <proof by the ClientKey>
  -> access token {aud, scope, network_id, proj_v (log position n, 7.9), ur_client_id,
                   ur_subject_client_id, ur_sidecar_id, member_id, act?}, beside the registered claims iss,
                   iat, exp and jti; network_id, the claim name the ID token uses, is the subject client's
                   network, set by the exchange, and a service refuses a token without it
     at most 64 repo: scopes, keeping the bearer, about 5 KB of it the two signatures (Keys, below), under the lb's header line, 16 KiB on
     the sidecar hosts (owner decision 821's answer 3)
     (warp/warpctl/config.go:1299); 300 repos cost 5 exchanges per audience per 15 min
```

- **Cloud enrollment (QD-1539, QD-2030).** `POST /sidecar/cloud-invite` accepts only `duration_seconds` from 300 to 900 and, for an enclave that is to hold the network's storage in the person's own cloud account, `enclave_id` (owner decision 1628, below). Return one untagged, single-use `auth_key` only to the calling sidecar, with no preapproval or admission. Use the existing key, notice, event and enrollment paths. Require the caller’s `strict_exp` client bearer, a fresh DPoP proof by the current ClientKey (§7.4), active owner, current binding and a live role permitting management of the caller’s own devices. Take network, user, member, device and client only from that session. Refuse child, forwarding-only, tagged, ephemeral and guest credentials, stale or replayed proofs and any extra request field, including identity, tag, use count or preapproval. The general auth-key routes keep their existing admin gates, including for a tagged indexer enclave. With `enclave_id` the key carries the two tags of that enclave. Only an Owner's or Admin's own live device gets one, and none for an enclave that was rented through us; every refusal reads the same, so it tells nothing of which enclaves there are.
- **Enrollment** creates a top-level client with owner or `tagged`, sponsor, the mark and, from MG2, `network_client.acl_subject_client_id` (7.7; counted by §20.8), replacing RA:930's unscoped, unexpiring `urn_` key (server/apikey/apikey.go:20-53); pre-approved keys carry the genesis hash, head and a Delegation's signing and reader seeds only in a client-only `#<bundle>` that the client splits off before any request (D-TEAM-22); the enrollment request has no field for it, and `POST /network/enroll` refuses an `auth_key` containing `#`. In a team the mint names the key creator's live membership for an untagged client and the owner of record for a tagged one (7.5), the key's creator compared with the sponsor (owner decision 700); and a tagged or pre-approved key enrolls only while its creator's current role, as `network_member` mirrors it, holds the keys permission, which the enrollment checks from the sign-in before any admission and again under the membership's lock in the mint's transaction, answering 401 `auth_key_invalid` otherwise, a key's tags and pre-approval read from the row it spends, while untagged keys, which every role makes, stand, so a key reaches what its creator's role allows, as an API key does (owner decision 701). An agents' enclave's client enrolls by its sponsor's single-use untagged key, so it is minted on the sponsor's live membership and ends with it, its tags and bit 3 its admission's alone, and the network's indexer enclave's by an Owner's or Admin's single-use tagged key, on the owner of record (owner decision 775; DESIGN-COMPUTE.md §11.7). On Community api, which holds no log, answers no `no_genesis`: a tagged or ephemeral sidecar enrolls, and a store admits it only by the admission its own bundle or admitter signs there, its bundle's genesis naming the store (7.9's Local stores; owner decision 816). The apps' cloud wizard (owner decision 817) enrolls each VM it makes with a single-use auth key that expires within 15 minutes of minting, is never pre-approved and carries a client-only bundle naming the store the VM joins, its genesis, head and holder (§5.8's first boot): untagged and its creator's for a cloud indexer or an agents' enclave, an Owner's or Admin's tagged key for the indexer enclave, as the enclave clauses above say; it passes the key in the VM's startup metadata or user data, which the person's own cloud account keeps, the daemon enrolls with it at first boot, and a member device then admits the VM (7.9's Cloud enclaves and cloud indexers).
- **Pre-approved keys** (D-TEAM-22, D-TEAM-31) are made by a member device of somebody who may change the access policy, by a role of the network's or of the Team's own, and who owns each of the key's tags, one tag at least. The device is one that its person agreed to, as for an admission that it signs itself (DESIGN-COMPUTE.md §16.6): the log counts the signature of any device of theirs, so the device asks this of itself. An app that follows `ur daemon` and `ur` make them too, and the daemon's socket never carries the bundle (below). `POST /network/auth-keys` refuses `pre_approved` from an admin token (QD-2030). The device asks first whether its log would take the Delegation; api mints the key; the device signs the Delegation with exactly the key's tags, its uses as `max_admits` and a `not_after` no later than its expiry, reads it back from the verified log, writes its DelegationWraps, best effort, and only then joins the `#<bundle>`, whose head therefore holds the Delegation. A failure after the mint revokes the key and erases both seeds, so a Delegation that landed admits nothing. On Community the key is made where the network has a store indexer, whose `sidecar_id` the bundle names; on an island, whose store no other device joins, the app refuses it before the mint. On the device, the anchor (Genesis hash and head) is checked before anything is signed, on the log the new client reads before its admission, then the Delegation's standing and that its tags are the bundle's; the admission's tags and `not_after` are the Delegation's exactly, an ephemeral device's `not_after` too, and its `ephemeral` mark is the key's, which api tells the device by the close capability it returns. The signed admission is kept with the enrollment before `sidecar.json` commits it and is posted only after, so a crash leaves either nothing or the same bytes to post again, and the signing seed is erased whatever the outcome. While api does not answer, the running device posts those bytes again, at waits that double up to a minute, until the log takes or refuses them or their `not_after` passes; a 409 refuses nothing. A read of the log api did not answer is asked again within its bound, since the key's use is spent; an enrollment that fails before its commit removes the client it minted, also when its caller is gone; and what a killed one left in the keychain, its anchor, its Delegation's reader seed and its signed admission, goes before the next enrollment writes its own. A device that enrolls again keeps its admission and signs nothing by the bundle, whose anchor it records only where it holds none. api takes that one statement from the unadmitted client at `POST /network/config/delta` only while the key's row stands, its creator still holds the key as at enrollment, and the statement names the client's own bound sidecar and identity key with exactly the key's tags and mark; whether the Delegation may admit is the log's rule alone. A refusal then leaves the device enrolled and unadmitted, hosted by its daemon as any other, for a person to admit. On Community the signing seed waits in memory alone, 10 minutes at most, for the join to find the store (7.9's Local stores), and is then erased. The app ends a key's Delegation with the key, by a DelegationRevoke the device signs, and lists every Delegation that still admits, since revoking a key's bearer alone leaves a copy of its bundle admitting.

**Who shows the key makes its seeds.** An app that follows `ur daemon`, and `ur` itself, makes the two seeds, has the daemon sign their public halves (`admin.auth_keys.pre_approve.check`, `.begin`, `.finish`) after the person's yes and their unlock (the next paragraph), and joins the bundle. No secret of the key crosses the socket in either direction. In a browser the key origin's frame does it: its passkey signs the statement, by a sheet that says the role, the count, the end and the name, before the server is asked. Then ur.io's page sends the request with its sign-in and sees the server's half alone, and the whole key is shown in the frame once. Where no key comes of it, the statement is taken back.

**The person unlocks for it (owner decisions 1611, 1621).** Whoever has such a key brings devices in, so its Delegation is among the statements that take the signer's live presence key's countersignature, and api, evs, gkm and every member device refuse it without one. A device without an approval key is treated as for every other such act: a computer asks its own unlock first, once for the key, and signs on the person's confirmation where it has nothing to ask with and never asked before (D-CORE-13). A forwarding Delegation and a Go app's take none: they let in no device of anybody else.

**A key's name keeps its statement.** `ConfigAuthKeyName` has the `delegation_id`. So the list says which key still lets devices in, ending a key ends its statement first, and a device shows by which key it came once that key is gone. A statement whose key the server no longer has stands in the list until somebody ends it. A Go app's Delegation is none of these.

**A key that lets devices in** without a question asks for the computer's or phone's own unlock before it is made (owner decision 1611).

**What let a device in** is read from the log: the network's first device, another device of the same person, a person, or a key by its name, its maker and its role; nothing where the log can't tell. A device whose key the log refused, used up or ended, waits as any other and says so.
- **OAuth clients** use `client_credentials` on `network_oauth_client` with scopes `devices:core`, `auth_keys`, `policy:read`, `logs:read`, `all` (TM:737-748), intersected with those of the member that created the client, which its row keeps as `creator_member_id` for the client's whole life, so a re-joined creator's clients do not regain reach (7.5; api-11; owner decision 260); CI pairs `auth_keys`' ≤1 h keys with its Delegation: the client mints the bearer alone, may ask `pre_approved` for it, and signs nothing, so its runner admits itself only by the bundle of a key a person made in the app, with exactly that bundle's tags and the minted key's own mark. An auth key's Delegation's `not_after` is required, at most 90 days; CI and cloud Delegations default to 30 and are replaced, not extended. A forwarding Delegation has none (7.9's forwarding row).
- **Guided setup** (owner decisions 924, 933). Decided ahead of its code: software in `ur admin` and the apps' Team screen that plans a team's network from its admin's answers and runs each step on the team's own devices as that admin's own consented command, the invitations, identity provider and SCIM, domain, roles and rules, auth keys and OAuth clients, bridge, names and mail, each under a one-command admin token (below), so it adds no authority; it ends with a pass-or-fail check of every machine, name and mailbox and a handover, a runbook and a page listing what URnetwork's servers see (Appendix G). URnetwork's people use it on every service contract, never as the team's members, each contract adding a step; once it is reliable every Team admin gets it in the app and the CLI, and agents follow it from ur.io's agents.md, each step still the admin's own consent.
- **`ur-cli`** is the public client of `ur login` and `ur admin` (loopback PKCE, RFC 8252, or the RFC 8628 device grant) with code-matched consent, fresh `auth_time` and one-command DPoP tokens (§5.7); v0 ships only single-use auth keys of ≤5 min (§5.6):

  ```text
  admin token  {aud api, member_id, scope, cnf.jkt (the DPoP key's thumbprint), jti, exp <= 1 h,
                cmd = base64url(SHA-256(method || 0x00 || path || 0x00 || JCS(body)))}       JCS: RFC 8785
  consent      the authorization request carries the command (RFC 9396 authorization_details), shown on the
               consent page; the token binds its digest
  network      the issuer takes none from ur, so a command with a half in the daemon refuses, unused, a token of
               another network than the daemon's
  api          checks DPoP's htm and htu, recomputes cmd from the request and refuses a mismatch; in the
               command's own transaction inserts admin_token_use(jti PRIMARY KEY, member_id, cmd, result,
               time); a replay of the jti returns the stored result; rows go 1 h after exp (§2.8 api-11)
  cursor       cmd's path is the request's without its query, so a paged read names its cursor in the body:
               a later page of GET /network/members is a command of its own, the after member ID in its
               JSON body inside cmd, each page consented and spent once, while an account session keeps
               the query cursor; the read sends none of a policy's emails (§8.8; owner decision 677)
  page         the consent page is ur.io's, mmm/ur.io/react/src/components/OauthConsent.jsx on mmm's sidecar
               branch, showing the matching code and the one command from authorization_details: it is the
               issuer's authorization_endpoint and a security control, not product UI, so it is in scope
               under owner rule 6 (owner decision 306). The same component is ur.io/authorize/device, the
               verification address a terminal prints: the person types the user code, which the page never
               takes from its address, sees the same card, and both answers go with that card's receipt; a
               wrong, an answered and an old code read the same
  device       an RFC 8628 device authorization waits in Redis between POST /oauth/device_authorization and
               the token poll: {oauthdev_<device_code_sha256>} holds its JSON (the ur-cli request with scope,
               resource, the DPoP key's thumbprint, the command's authorization_details and digest; the user
               code; the poll interval and last poll; once approved, the approving user, network and sign-in
               time) with a ttl of its life, 10 min, and {oauthuser_<user_code>} points at it with the same
               ttl; the token poll redeems it by GETDEL, so it is taken once; soft state, a lost Redis only
               restarting sign-ins in flight; api installs the store, so the device endpoint serves and the
               issuer's metadata names it (§2.8 api-11; owner decision 322)
  ```
- **ur.io's key origin** (§18.8) has no public client of its own: a ur.io page hands it a one-time `/auth/code-create` code by postMessage, which it redeems at `/auth/code-login` for a network token, mints the page Worker's `admin_refused`, `strict_exp` client with `POST /network/auth-client` and drops the token, and it re-mints the same way after a lapse (owner decision 219).
- **Token exchange** (RFC 8693) checks the ClientKey's DPoP proof (RFC 9449; 7.4's proof rule, jti single-use), refuses expired subject tokens and inactive, reaped or unadmitted clients (an unadmitted client of member M may get only `recovery:<member_id>` at gkm, for M's own recovery wraps, 7.9), and never issues the API audience. sockets is an audience beside evs, gkm and dns: an admitted sidecar's client is granted it with no scope, its token naming the sidecar in `ur_sidecar_id`, the member and the subject client, which is all `/socket/*` reads (§9.8; owner decision 588). api issues itself two more kinds: a 15-minute token of audience sockets for each `urnetwork-edge` platform client, naming `network_id` and `ur_client_id` with no sidecar, member or scope, which its internal edge-client route answers (§9.8, §13.6; owner decision 589); and a 15-minute `repo:<id>:deposit` token, aud gkm, with which §14.8's report intake reads a network mail repo's drop key, a scope reaching only that public-key read and refused by evs. evs and gkm capabilities (`scope=repo:<id>:r|rw|admin|deposit`, owner decision 2) come from §8's rows in the newest projection: a read-only sidecar gets only `r` scopes and §16.8's receipt deposit, whatever else it is, that deposit only in an owner-bound repo it reads, never in a general one (§8.12; owner decision 704); a `forward_only` client (7.4), which acts as its sidecar, gets only `repo:<config_repo_id>:r` at evs and gkm, while that sidecar's forwarding Delegation is live (7.9) and the client is the newest active forwarding child of that sidecar's current bound client, whatever its sidecar reads (owner decision 197): since every forwarding setup files its Delegation and then mints a new forwarding client, a Delegation superseded by one naming other keys ends the old client's exchange at the new one's mint, however long the old component keeps refreshing, while a repeat setup for the same key reissues the client; two windows are accepted, the old client exchanging between the new Delegation and the new mint, and the component's follow refused between that mint and its taking the hand-off (§18.6); binding the client to its delegation_id can replace this later without changing what the sidecar sends (owner decision 331); a repo's writers also get `repo:<id>:deposit` wherever the repo takes deposits, since write implies deposit there (§8.4's readings; owner decision 688), and readers of an owner-bound repo who are not its writers get it for receipts (§16.8); member devices other than read-only ones get gkm `rw` on the config group (7.9's `commit`); in a team network every admitted sidecar that is not read_only gets `repo:<directory>:rw` (read_only ones `r`), and only the directory's admins, its creator and the config writers, each consented (§8.5) and not read_only, get its `admin`, which alone carries its ERASE, CUT and CLOSURE pushes, their `?closure=1` uploads and `POST .../slots/delete`, as in every repo (§11.12's directory row, §16.11). **Re-seed mode** (§19.10): while `sidecar.yml`'s `reseed` is true and the network's log has not resumed (7.9's site loss), which api reads per network from the resumed marker of `{acl_<networkId>}r`, `reseed` staying the switch that allows the mode at all (owner decision 312), the exchange mints only `repo:<id>:admin`, honored only by evs's `POST /evs/v1/repos/<id>/reseed` and gkm's GroupForm with its ladder route (§10.8), to the sidecars the restored rows list under the network's Owners and Admins, and answers other requests `restore_required`. **Community** (owner decision 816; D-TEAM-38): api holds no Community projection, so for a Community network the exchange refuses expired subject tokens and inactive or reaped clients but checks no admission, issues its sockets, dns, certs and mail audiences to any active sidecar client of the network with `proj_v` 0, the gates behind them checking only that both ends are the network's clients (§8.10), and issues no evs or gkm audience, its local stores authorizing each caller by its socket identity instead (7.9's Local stores); support's token alone carries scopes there, since the support conversation lies with URnetwork on every plan: api grants `feedback:` scopes and no other by its own record of the client, a member's device's in its member's thread and a tagged one's in its sponsor's, and a device asks its own log first and asks for nothing where that log makes it read-only, paired, parked or not admitted (DESIGN-COMPUTE §28.10); in a downgrade's grace alone, a lapse's included, it issues evs and gkm scopes for the hosted copies from api's last state, the tip at which it stopped writing, §20.7's over-limit list refusing their payload-adding pushes but a lapse's mail deposits (owner decision 816's answer 14). Tokens stay in the daemon (I-7).
- **Keys (owner decision 821's answer 3; D-TEAM-43).** Admin and service tokens, charge grants, the edge-login tokens a sidecar's own front reads, and `rev/` objects use disjoint key sets (`kid` prefixes `adm-`, `svc-`, `id-`, and `chg-` for owner decision 812's grants), private to api's issuer, `auth.bringyour.com` (owner decisions 16, 108; server/oauth/keys.go:3-13). Each `kid` names a pair, an RSA-3072 and an ML-DSA-65 key, and a token is a compact JWS whose protected `alg` is `PS256+ML-DSA-65` and whose signature is the RSA-PSS signature (384 B) followed by the ML-DSA-65 one (3,309 B), both over the JWS signing input; a verifier takes that `alg` alone and needs both. A token grows by about 4.8 KB; HTTP/2 and HTTP/3 send a repeated one by its table entry where the lb's table holds it (§19). The network and client tokens (`by_jwt`, `by_client_jwt`; server/session/by_jwt.go) take the same pair for every client minted `admin_refused`, as a sidecar's are; other apps' tokens keep jwt.yml's key until a release of theirs carries the longer form. An ID token for a relying party outside URnetwork is RS256 by its `kid`'s RSA key alone, which is what a standard library checks. DPoP's proof stays the ClientKey's Ed25519 signature (7.4): it stops only someone who holds a token already, which a 15-minute life and TLS on X25519MLKEM768 alone (§6.9) bound.
- **Notices.** A sign-in change notifies the person’s own sign-in addresses. A password reset retires that person’s credentials and sessions in every network. Somebody who signs up over one internet connection and enters the code over another keeps the password they chose: the app sends it with the code, and it proves that the same person signed up. Without the right password the one chosen at the sign-up ends, or the account goes to whoever has the code (owner decision 1650). Keep these account notices separate from Team notices (QD-1716, QD-1722). New credentials, IdPs, domains, Delegations and admin-set changes notify Owners and Admins, a notice being owed by a path that can admit devices or sign people in: a forwarding Delegation, which admits nothing and whose device's own admission already carried its notice, owes none (owner decision 308). A personal network's notices go to its owner's sign-in addresses; a team's go to its members by role, never to its owner of record, which has no sign-in (7.5): its auth key, API key and authority notices, those of the keys a removal ends included (7.10), to each standing, not pending Owner and Admin, and its payout and subnet wallet notices and the billing and earnings mail §20.9 lists (owner decision 723), §20.7's storage grace warnings among them, 30, 7 and 1 days before a lapse's end, a lapsed Team's included, and 7 and 1 before a chosen downgrade's (owner decision 816's answers 13 and 18), to each standing, not pending member whose role holds billing, its Owners and Billing admins, since Admins hold none, each at its member user's sign-in addresses. A team's list takes every Owner first, at all its addresses, then each other member it tells, person by person in `member_id` order, until it reaches `SecurityNoticeSettings.TeamRecipientMemberMaxCount` people (50), so a cut falls on whole people and never on an Owner before another member, and an address two members share is owed a notice once; one account's addresses, a personal network's, are bounded by `RecipientMaxCount` (8). When somebody uses an Owner's recovery code in a Team whose log lies with us, that Owner alone is told, once per recovery, when the new device gets in and how to stop it, and whether it still takes another person's signature; at most 5 such mails a day go to one address at once, and the next waits until the day has passed, well before the 72 h end (owner decision 1377). A team with no such member that has an address is told nothing, as before. Every notice that can reach a team names the network it is about, §21.8's abuse action notice among them, read at delivery from the outbox row's network, so a renamed network's waiting notice shows its current name, and the API key notice says network where it said account (owner decisions 720, 725). The account message outbox, which sends a notice once its change commits, records each send's outcome on a context it makes after the send, with the whole record timeout, so a slow send that succeeded is recorded once and never sent again (owner decision 721). Auth codes carry their `api_key_id`, so removing the key ends the code and its network token, closing server/session/AUTH.md:202's gap (7.4). Tokens are never stored (§2.8 api-11). On Community api sees no log, so it owes no notice for a Delegation, an AdminSet change or any other statement, which the network's own devices show (§5.4's alarms), and sends those its own rows give it, credentials, keys and sign-ins among them (owner decision 816).

**Revocation objects** (owner decision 2):

```text
rev/<network_id>/<kind>/<subject_id>/_     kind: client | sidecar | member
  where  the first metadata cluster, beside place/ (owner decision 145), whatever cluster a repo is on
  write  api, on removal, deactivation, suspension or token revocation: If-None-Match to create,
         If-Match to raise not_before
  body   a JWS under api's svc- key set, which evs and gkm already hold: {subject, not_before, reason, time}
  check  evs and gkm GET the token's three subjects on each write and on streams over 60 s, cached
         <= 5 s; sockets GETs them on each call, cached alike (owner decision 588); a token issued
         before not_before is void; a Community local store takes no token and reads none, judging each
         caller by its socket identity against its own config (7.9's Local stores; owner decision 816)
  life   taskworker deletes it 20 min after its last write, since service tokens live 15 min; after
         a site loss api re-creates live ones from its tombstones (§19.10)
```

**Edge login** serves §13.7's `members` audience (Q-TLS-7), making the issuer an authority (§2.8 EX8).

```text
visitor  GET https://<host>.<net>.<root>/        TLS ends in the sidecar's front (§13.7)
front    no session: sets __Host-ur-pre {state, nonce, PKCE verifier}; 302 to
         <issuer>/oauth/authorize?client_id=https://<host>.<net>.<root>&scope=openid
           &redirect_uri=https://<host>.<net>.<root>/.well-known/ur/callback&nonce&state
issuer   accepts the origin only while the projection holds an active members publish grant
         for <host> in network N (§8); signs the visitor in (team IdP if required); refuses
         anyone but an active member of N; for a Community network, of which it holds no projection,
         it checks only that <host> is one of N's names, here and in the accounts row, and takes the
         endpoint's visitor_pays from the front's own request (§8.10, §13.7; owner decision 816)
front    redeems the code: ID token {iss, aud = origin, network_id = N, nonce, exp = 60 s,
         sub = member_id (the owner's user_id in a personal network)}, id- key set
front    checks signature (issuer JWKS), aud, nonce = cookie, exp, and the member in its
         config; sets __Host-ur-session (HttpOnly, Secure, SameSite=Lax, 12 h)
front    counts that session only on same-origin requests and top-level GET or HEAD navigations
         (§13.7's Other origins row), since SameSite cannot separate networks while all of
         <root> is one site (§12.4); other requests arrive anonymous
ports    the origin carries its port when it is not 443 (owner decision 311): the issuer accepts client_id
         https://<host>.<net>.<root>:<port> for the four tlsedge ports, 443 written bare, with redirect_uri
         on that same origin and the ID token's aud that origin, and checks the members publish grant for
         (host, port); each endpoint stays its own origin and audience, so a 443 session never counts on
         8443 or the reverse, and the front signs members in on every tlsedge port
accounts for an `accounts` endpoint the issuer accepts any URnetwork account, and for `invited` the
         accounts the front's invite list names, which it sends hashed in the request (owner decision 811;
         UI-20); the ID token's network_id is then the visitor's own network, sub the visitor's user_id,
         with network_name and ur_client_id, the client that signed in; the issuer checks the publish grant
         for (host, port) as for members
charge   where the grant's visitor_pays is ask or required, consent adds accept_charge, a checkbox under
         ask and a condition of entry under required (owner decisions 812, 813); in a team every role
         may consent, and an Owner, Admin or Billing admin can turn that off for the team, which also
         ends the grants already given (owner decision 1145; above);
         consenting, the token
         response carries a TlsChargeGrant, a JWS under the chg- key set: {grant_id, the visitor's user,
         network and client, the endpoint's network, host and port, the visitor's /64 or /32 at consent,
         iat, exp 30 d}, renewed at each sign-in and stored as tls-5's row; GET /oauth/charge-grants lists a
         visitor's grants with each name's bytes this month and POST /oauth/charge-grant-revoke revokes one
         (Network, the visitor's own), setting {tcr_<grant_id>} until its expiry for tlsedge (§13.7)
```

**A Go app's sidecar (DESIGN-COMPUTE.md §58.5, §58.6).** Each run of a Go app that uses the network has a client of its own: an ephemeral child of the device that hosts it, admitted by the file's own Delegation (7.9). Its host closes it at once when the run ends. If the host itself was killed, it ends as any ephemeral client does. The apps show it as a line under its device, never as a device of its own, and it doesn't count toward a plan's devices. For EVS it gets the key of the repo that holds its folder, and never the key of the vault, of mail or of another repo (owner decision 1306).

### 7.9 The config repo: customer-held key authority (X3)

**TLS configuration (QD-1508, QD-1711).** §13.7 compiles the local `tls` block from `policy.hujson` or a standalone `tls.hujson` at the config head. Keep routes and invites out of the projection. Only a device that may change the access policy, an Owner's, an Admin's or a Network admin's config writer (7.5), can confirm route and invite edits, and only it can add a rule for a blocked endpoint. An IT admin's device writes config heads for the log's folds, reads the policy, routes and invites and runs the policy's tests, but saves no change of them: a publish there goes on without the edit and says `not_config_writer`.

**Inventory tags (QD-1754).** §8.8’s direct-admission set applies only to direct `SidecarAdmit` without a policy document. It creates no tag owner.

**Loss of one keychain (QD-1764).** Recover that network as §5.9 specifies. Keep its sealed files apart through enrollment, and keep all other networks open.

From v0, admin keys sign membership and policy, and clients refuse any peer or rule not derivable from signed inputs, so a breached server can only deny or delay, within §2.8's exposure bound, though its gates see the reach graph (owner decisions 3, 5-8, 72, 110). On Community (owner decision 816) every role this subsection gives api over the log, its verifier and sequencer with their checks, limits, ticks, retention and clock, is played instead by the holder of the local store the log lives in, a device of the network running evs's keyless storage service, and no URnetwork server holds a Community network's log, projection or rows, nor its gates any view of them (Local stores, below; §8.10); compute plans and Team are as written.

**Repo.** One evs repo of kind `config` (§11.12) per network, on Community one per local store (Local stores), holds the records below, tags, groups, device names, policy (§8), bridge rules (§17), §17.9's `BridgeShareSigner` files (each accepted share's ShareSigner seed and ShareCert, which a config-writing ShareKey holder replaces per config generation), §17.9's `BridgeShareGrant` files (`bridge/share-grant/<share_id hex>`: each share this network activated, its pinned ShareKey, target table hash and table key) and the socket-name key (owner decision 67). Config writers, the AdminSet members' member devices that are not read_only, write its heads; every admitted sidecar, ephemeral ones included (§8.6's ceiling), reads all of it (owner decision 6) but owner-bound repos' versioning rules (below), so CI and cloud agents' sidecars hold the policy, the emails it names, the AdminSet, `K_sock`, each accepted share's ShareSigner seed and each activated share's table key, though no MCP evs tool or `ur://evs` resource touches the config repo, which `evs_repos` alone names, or a `secret` repo (§16.6); the server holds ciphertext and the authorization log, on Community the store's holder instead, which URnetwork does not run (Local stores; owner decision 816).

```text
record (sidecar/protocol/config.proto; Genesis, MemberRevoke and       signer
  SidecarRevoke in bridge/auth.proto, below; §6 Signed, purpose authority)
Genesis{network_id, config_repo_id, owner member_id (user_id in a
        personal network), owner sidecar_id and key, time}            owner's first device (TOFU)
AdminSet{owners, admins, network_admins, it_admins: [member_id],       authority
         threshold k}
MemberAdmit{member_id, role: billing_admin | auditor | member}         an Owner or Admin; authority if the
  | MemberRevoke{member_id}                                              member is in the AdminSet
RoleRights{role_id, rights, member_ids, replaces_at}                   authority, one signer holding each right
                                                                       through a built-in role (7.5; owner
                                                                       decision 1290)
RoleFollow{role_id or built_in, group_sha256, replaces_at}             authority, an Owner among the signers where
                                                                       the role has billing (7.5)
RoleLeave{member_id, role_id or built_in, follow_at}                   a device of an Owner or Admin but the
                                                                       person's own, or scim_signer's indexer (7.5)
SidecarAdmit{network_id, sidecar_id, identity_public_key, identity_alg, an Owner, Admin or IT admin, or scoped;
             member_id | tag_ids, ephemeral, not_after (agents only),    authority for an AdminSet member's
             capabilities (bit 1 read_only, bit 2 invited)}              device; owner-bound reads need §8.5's
  | SidecarRevoke{sidecar_id, reason: lost | reaped | removed |          consent (owner decision 126)
                  compromise | unpaired, since_n}
AdmissionConfirm{sidecar_id}                                           any signer allowed to admit it
SponsorSet{sidecar_id, sponsor_member_id}                              an admin (owner decision 83)
IndexerSet{sidecar_id, scope: network | member, retire, services:      network: an Owner or Admin; member: a
           [mail, mirror, search; embed later], sealed, store}         consented device (§8.5) of the subject's
                                                                       member; retire: also the subject itself;
                                                                       store: an Owner's device, at network
                                                                       scope (Indexers; owner decision 816)
RecoveryBind{member_id, xwing_public_key, signing_public_key,          the member's consented device (§8.5);
             prev_sha256 (the replaced binding's key hash),            authority for an AdminSet member and
             genesis_sig (Recovery's anchor)}; RecoveryRebind{...,     for a holder of an own role's right;
             reason: routine | lost | compromise} succeeds it          who of them is no Owner or Admin asks
                                                                       for it (asking, below); in the log
                                                                       only member_id, reason,
                                                                       prev_sha256 and the signing key's hash
                                                                       show, the rest sealed as rule bodies
                                                                       are (§17.8)
KeyRegister{member_id, key_id, alg (webauthn-es256 | webauthn-rs256    the member's consented, approval-capable
            | ecdsa-p256-sha256 | an ssh key's), public_key,            device after a device or presence
            attestation, purpose (presence | sshsig), not_after}        decision, never harness (a first
  | KeyRevoke{key_id}                                                    presence key: after a /dev/tty-
                                                                         confirmed command or in ur login),
                                                                         carrying the new key's own presence
                                                                         signature (§16.6), a browser's made in
                                                                         the key origin alone (Browsers, below);
                                                                         a presence key's
                                                                         KeyRegister or KeyRevoke from a device
                                                                         that registered a live one carries its
                                                                         countersignature (presence, below)
Delegation{pubkey, reader_xwing_public_key (§10.5), tag_ids,           owner, admin, or tag-owning network
           max_admits, not_after (required, <= 90 d; 7.8),               admin; a forwarding one only by the
           forward (forwarding below: forward_sidecar_id,                sidecar it names, whose
           host_client_id, host_client_public_key)}                      DelegationRevoke may also come from a
  | DelegationRevoke{delegation_id, since_n: 0, or for a leaked          device allowed to revoke that sidecar
                     bundle the position from which it parks}            (§5.6) or an admin; the signer needn't
                                                                         hold the key's seeds: it signs their
                                                                         public halves (7.8)
ServiceSettings{team_mail: indexers | member scopes (indexers;         owner or admin; directory from v1
                owner decisions 58, 150, 304; §15.5, §15.6);           (M6); self_admit and scim_signer also
                stale_leaf_days: 90 (7.10's stale row);              compile into ProjectionRows.settings,
                self_admit: on (owner                                  which api and every gate judge by
                decision 112; device-signed self-admission only);      (§2.8 api-7; owner decision 205), and
                witness_bound_hours: 72, 24 to 168 (D-TRUST-10,        team_scopes, alone, into its
                owner decision 129); scim_signer: none | the           team_scopes rows (§8.8)
                sidecar_id of an admin's indexer (7.6); directory:
                {runs: auto | prompt | off (auto), workers: on |
                off (on)}, a Team's defaults for run and worker
                announcements (§16.11; owner decisions 170, 171),
                reserved in config.proto at M2; mail_strict: off
                (§15.4); record_cost: on (owner decision 302);
                direct_links: on (owner decision 1593);
                record_required: off (§16.7; owner decision 305);
                team_scopes: [TeamScopeRow], each label's first
                binding to its member or tag, immutable (owner
                decision 678): settings fields, below}
VersioningRules{rules: [{kinds, repo_ids, path_glob,                   an Owner, Admin or Network admin
                         size_above_bytes, versioning: on | off}]}
  ordered, first match wins, an empty selector matching all and
  unmatched paths staying versioned; absent, the platform rule
  [{size_above_bytes: 64 MiB, off}]; v1, its type reserved at M2:
  format-1 readers apply nothing from it but still apply the head
  holding it (owner decision 164; §11.7); a head carries it and
  ServiceSettings forward byte for byte, and a reader keeps one it
  took unjudged, so each stands under its first signer until a
  signer its row allows files another (Writes; owner decision 699)
AuthorityProposal{statement_type, statement}                           the first counted signer, or the
                                                                         recovery key, or who asks for their
                                                                         own recovery code (asking, below)
AuthorityCosign{proposal_id}                                           each further counted signer; a recovery
                                                                         key's restarts the window (Recovery)
RecoveryVeto{proposal_id}                                              an AdminSet member's admitted device,
                                                                         the subject's others included; of an
                                                                         Owner's recovery only another Owner's
                                                                         or the person's own (Recovery); never
                                                                         the proposed device or a read_only
                                                                         one; countersigned as presence asks
ProjectionHeader (below)                                               a config writer at S(n-1)
statements enter the authorization log as entries (below); api's ticks carry reaps and recovery activations

authority  k distinct counted signers among the newest AdminSet's n Owners and Admins (default k = 2 if n >= 3,
           else 1), an AdminSet member's existing device counting as one for its own new device
           (owner decision 112) and for revoking another of its own devices (§5.6; 7.10's stale row); each
           signs from an admitted device or with its recovery key, which counts as one of the k under the
           recovery window: a statement with a recovery-key signature, in its proposal or a cosign, is pending,
           delivering no key to the proposed device, until an api tick 72 h after the entry of its newest such
           signature, with k signatures and no valid veto (owner decision 127), so at k = 1, as in personal
           networks, a recovery key acts alone after the window; a removal's target never counts, the revoked
           device itself or a MemberRevoke's member (counted); each signer's presence key countersigns as the
           presence row asks (owner decisions 185, 187)
scoped     the member's consented device (§8.5), for its own untagged devices, at once, admitting them only
           while self_admit is on (owner decision 112) and revoking them always (7.10); its recovery key admits
           them at once, or with self_admit off on one admin's cosign (owner decisions 62, 126); a tag owner's
           device, for its tags; a Delegation, which admits up to max_admits (counted in log order, rows keeping
           the count for its life) and never re-delegates, each admission carrying exactly its tag_ids and,
           unless ephemeral, a not_after no earlier than its own, until it ends (delegation, below)
commit     in the config repo and the team directory the signer of an admission or revocation, or after api's
           reap of an uncovered ephemeral agent the device that signed its admission (7.10), makes what it
           requires even if it is no config writer: a new reader's first delivery, or a rotation (owner
           decisions 113, 128); so no change of readers waits for an admin, and in the config group the
           exchange gives member devices other than read_only ones gkm rw, while evs rw stays with config
           writers
readers    every admitted sidecar reads the config repo, and in a team network the directory, by per-generation
           wraps (§10.5; owner decisions 114, 182, 1598), with no rank and no cap on member devices (owner
           decision 144); Delegation-admitted agents read at once by the Delegation's reader key (§10.5;
           7.18), which also covers them in their Delegation's repos, so they hold no wraps of their own
           there; §20.4's 5,000 Team admissions count member devices and agents alike
```

**Paths.** The config head is the files of the repo's file-mode `main` ref at one config_version:

```text
genesis                            the Signed Genesis, verbatim, which the first head writes
fold/<d>/<i>                       the i-th ConfigFold, i from 1 and d = i / 1024, each zero-padded to 8
                                   digits: one file per head that advances folded_through
service_settings, versioning_rules, bridge/block
                                   each one Signed record, verbatim
bridge/share/<share_id hex>        a BridgeShareSigner; bridge/share-grant/<share_id hex> a BridgeShareGrant
bridge/ledger/manifest, addresses, egress, aliases, rules/<xx>
                                   the bridge ledger (§17.8; owner decision 473): the folded bridge
                                   statements' rows by kind, rules in shards by rule id, and a manifest of
                                   the others' hashes; ciphertext at evs, as every file here is
socket/key                         K_sock's file, one SocketKeyFile record (§8.8, §9.4)
policy.hujson                      the policy's source bytes (§8.8)
tags, groups, rules, names, labels, resolve
                                   one deterministically encoded protobuf each: §8.8's ConfigAtomTable (tags
                                   and groups), ConfigRuleTable, ConfigLabelTable and ConfigResolution, and
                                   names' ConfigNameTable
ConfigFold{after, folded_through, records: [ConfigRecord{id, n, time_ms, kind, body}]}
  id is the statement id (ids, below) for a STATEMENT and empty for a TICK; n and time_ms are the carrying
  entry's; kind is AuthEntry.kind, 1, 2 or 3; body is AuthEntry.body verbatim; records run in n order, the
  BASE entries in (after, folded_through] among them as kind 1 with the Signed ProjectionHeader as body
  (owner decision 262); apply's BASE check reads the fold files whose ranges lie in (the previous
  folded_through, folded_through]; every reader of the fold history, the anchor check, the ACL prefix lookup,
  identity recovery and ACL versioning among them, walks its fold records one at a time from disk and never
  decodes the whole history at once, so its memory does not grow with the history (owner decision 815)
resolve  ConfigResolution{members: [{email, member_id}], networks: [{text, network_id}], clients:
         [{client_id, sidecar_id}]}, sealed: one row per selector the policy names and no others, so it adds
         no email beyond the emails the policy names; compile reads only it and refuses a selector with no
         row, so compile stays a pure function of the head (§8.8's Saving)
```

**A Go app's Delegation (DESIGN-COMPUTE.md §58.6).** Approving a Go app's file signs a Delegation with a tag of its own, and the file's grants and shares name that tag. It lasts 90 days at most, and the person's device renews it while the Go app is in use. In a Team, a member who is neither Owner nor Admin may sign one for their own Go app, for a tag that can be given only what that member could share themselves. An admin can switch that off for the team.

**Record bytes.** The records above take field numbers in the order written, a statement's `StatementHeader` being field 1, and each named list numbers its values from 1 in the order written, 0 being unspecified: `MemberRole` (7.5), `RepoKind` (§11.12), `AclAction` and `AclAutogroup` (§8.4), and each `a | b` choice; `SIDECAR_CAPABILITY_READ_ONLY` is 2 and `SIDECAR_CAPABILITY_INVITED` is 4. `not_after`, `expires` and `drain_until` are int64 milliseconds since the epoch under the design's names, and `AuthorityProposal.statement` is the proposed type's whole body as signed, only the proposal's own header being judged for replay and expiry. Genesis, ProjectionHeader, ServiceSettings, VersioningRules and BridgeBlock carry no header; every other record, MemberAdmit and Delegation included, carries one and enters the log (Writes). The admitting device sets the `invited` capability bit only after the invite's join MAC verifies (7.5), a JIT member's first device included, from the invite that device issued (7.6); rows carry it in `SidecarRow.capabilities`, and §8.5's invited clause reads it. A presence key's `KeyRegister` carries the new key's own proof in two fields written last and set only for purpose presence, `key_signature = 9` and `key_webauthn = 10` (a `WebAuthnEvidence`): the new key signs the received body bytes before field 9, as `UrMlsCredential` signs its fields 1-7 with its signature last (§10.4), so a verifier slices at field 9's first byte, never re-marshals or empties a field, and refuses a body where anything follows fields 9 and 10; the signed bytes are §6.9's with purpose `key-proof` and type `SIGNED_KEY_REGISTER`, `webauthn-es256` taking their hash as its challenge with UP and UV set and its evidence in `key_webauthn`, and `ecdsa-p256-sha256` putting a DER signature in `key_signature`; the identity key's `Signed` covers the whole body, and any countersignature stays in `Signed.webauthn`. The log's rule for a `KeyRegister` never reads `attestation`, which clients leave empty, requesting attestation none: it checks that proof, which needs no roots, so api, evs, gkm and every member device give one verdict on one statement (D-TEAM-32), and every presence key shows one label, presence (§16.6; owner decision 608, which reverses owner decision 327's device-side refusal and local labels).

**Declarations.** The table's records, with the named lists they use, as config.proto and auth.proto declare them; a statement's sealed field opens to the message its comment names (Sealed bodies):

```proto
// sidecar/protocol/config.proto: the table's config records, each statement's StatementHeader at field 1 and its
// other fields in the order the table writes them
message AdminSet {                     // authority
  StatementHeader header = 1;
  repeated bytes owners = 2;           // member_ids
  repeated bytes admins = 3;
  repeated bytes network_admins = 4;
  repeated bytes it_admins = 5;
  uint32 threshold = 6;                // k
}
message MemberAdmit {
  StatementHeader header = 1;
  bytes member_id = 2;
  MemberRole role = 3;                 // billing_admin, auditor or member
}
message SidecarAdmit {
  StatementHeader header = 1;
  bytes network_id = 2;
  bytes sidecar_id = 3;
  bytes identity_public_key = 4;       // 1,984 B, the whole key (§6.9)
  string identity_alg = 5;             // "mldsa65-ed25519", the one value
  bytes member_id = 6;                 // or tag_ids, opaque ids of 16 B
  repeated bytes tag_ids = 7;
  bool ephemeral = 8;
  int64 not_after = 9;                 // agents only
  uint32 capabilities = 10;            // SidecarCapability bits
}
message AdmissionConfirm { StatementHeader header = 1; bytes sidecar_id = 2; }
message SponsorSet { StatementHeader header = 1; bytes sidecar_id = 2; bytes sponsor_member_id = 3; }
message IndexerSet {
  StatementHeader header = 1;
  bytes sidecar_id = 2;
  IndexerScope scope = 3;
  bool retire = 4;
  bytes sealed_services = 5;           // IndexerServices
  bool store = 6;                      // a Community network's store indexer, in the clear (Indexers; owner
                                       //   decision 816); ignored on a hosted store
  bytes enclave_id = 7;                // under the enclaves feature, an enclave's 16-byte id in place of
                                       //   sidecar_id, which is then empty: network scope only, by an Owner's or
                                       //   Admin's device, readers resolving it to the enclave's running
                                       //   incarnation (DESIGN-COMPUTE.md §11.10; QD-1551, past store's 6)
  HostedMerge merge = 8;               // under HOSTED alone: the subject's word that its own store is given over; a
                                       //   retirement of a designation that has one names its migration_id alone
  bytes sealed_mail_services = 9;      // beside enclave_id, under the enclave_mail feature: its services, sealed as
                                       //   sealed_services and in their place, and with that the signer's yes that the
                                       //   enclave receives the network's mail (DESIGN-COMPUTE.md §11.10; owner
                                       //   decision 1543). In every other form it counts for nothing
}
message HostedMerge {                  // a device's own store given over to the hosted store, whose log this is
  bytes source_genesis_sha256 = 1;     // SHA-256 of that store's Signed Genesis
  bytes migration_id = 2;              // 16 random bytes
  repeated HostedMergeWriter writers = 3;   // ascending by sidecar_id, at most 256
  repeated HostedMergeRepo repos = 4;  // ascending by repo_id, at most 2,048: what the move brings, and nothing else is
}
message HostedMergeRepo {              // a repo as its hidden copy was compared and filed before this entry
  bytes repo_id = 1;
  bytes refs_sha256 = 2;               // the RFC 9162 root over its refs' moved heads by ref_id (§11.6's
                                       //   EvsMoved.refs_proof)
  bytes group_form_sha256 = 3;         // SHA-256 of the Signed GroupForm that carries its keys
}
message HostedMergeWriter {            // a sidecar that wrote sessions there and that this log never admitted
  bytes sidecar_id = 1;
  bytes identity_key_sha256 = 2;       // its identity key's hash (§6.9), as that store's log held it
}
message IndexerServices { repeated IndexerService services = 1; }
enum IndexerScope { INDEXER_SCOPE_UNSPECIFIED = 0; INDEXER_SCOPE_NETWORK = 1; INDEXER_SCOPE_MEMBER = 2;
                    INDEXER_SCOPE_HOSTED = 3; }  // HOSTED: no indexer; where the storage comes from while it moves up
enum IndexerService {                  // a reader ignores a value it does not know; embed comes later
  INDEXER_SERVICE_UNSPECIFIED = 0; INDEXER_SERVICE_MAIL = 1; INDEXER_SERVICE_MIRROR = 2;
  INDEXER_SERVICE_SEARCH = 3;
}
message RecoveryBind {
  StatementHeader header = 1;
  bytes member_id = 2;
  bytes prev_sha256 = 3;               // the replaced binding's key hash
  bytes signing_key_sha256 = 4;         // the key's hash (§6.9)
  bytes sealed_body = 5;               // RecoveryBindBody
}
message RecoveryBindBody {
  bytes xwing_public_key = 1;
  bytes signing_public_key = 2;         // 1,984 B
  bytes genesis_sig = 3;               // Recovery's anchor
}
message RecoveryRebind {
  StatementHeader header = 1;
  bytes member_id = 2;
  bytes prev_sha256 = 3;
  bytes signing_key_sha256 = 4;         // the key's hash (§6.9)
  bytes sealed_body = 5;               // RecoveryBindBody
  RecoveryRebindReason reason = 6;
}
message KeyRegister {
  StatementHeader header = 1;
  bytes member_id = 2;
  bytes key_id = 3;
  KeyAlg alg = 4;
  bytes public_key = 5;
  bytes attestation = 6;               // empty: clients request attestation none (owner decision 608)
  KeyPurpose purpose = 7;
  int64 not_after = 8;
  bytes key_signature = 9;             // 9 and 10: a presence key's own proof, written last (Record bytes)
  WebAuthnEvidence key_webauthn = 10;
}
message KeyRevoke { StatementHeader header = 1; bytes key_id = 2; }
message Delegation {
  StatementHeader header = 1;
  bytes pubkey = 2;
  bytes reader_xwing_public_key = 3;   // §10.5
  repeated bytes tag_ids = 4;
  uint32 max_admits = 5;
  int64 not_after = 6;                 // required, <= 90 d (7.8)
  ForwardScope forward = 7;            // set: a forwarding Delegation, with no tag_ids, max_admits 0 and
                                       //   not_after 0 (forwarding, below; owner decision 197)
}
message DelegationRevoke {
  StatementHeader header = 1;
  bytes delegation_id = 2;
  uint64 since_n = 3;                  // 0, or for a leaked bundle the position from which it parks
}
message ServiceSettings {              // a head's record, with no header
  TeamMailMode team_mail = 1;
  uint32 stale_leaf_days = 2;          // 90
  SelfAdmitMode self_admit = 3;
  uint32 witness_bound_hours = 4;      // 72, 24 to 168
  bytes scim_signer = 5;               // none, or the sidecar_id of an admin's indexer (7.6)
  ServiceDirectorySettings directory = 6;   // from v1 (M6), reserved at M2
  bool mail_strict = 7;                // false: §15.4's mail.strict
  RecordCostMode record_cost = 8;      // on (owner decision 302)
  bool record_required = 9;            // false; read from M6, never set through MCP (owner decision 305)
  repeated TeamScopeRow team_scopes = 10;  // each Team scope's first binding, in label order (owner
                                       //   decision 678; Settings fields, below)
  uint32 auth_features = 11;           // the network's authorization features (Authorization features,
                                       //   below; owner decision 775): agent_repos 1, compute_policy 2,
                                       //   listeners 4, enclaves 8, implicit_tag_owners 16, address_moves 32,
                                       //   team_roles 64, agent_requests 128, enclave_mail 256, publish_until_ended 512,
                                       //   mail_rules 1024. Bits only accumulate.
  bytes implicit_tag_inventory_sha256 = 12;  // reviewed tags file commitment, 32 bytes or empty (QD-1801)
  reserved 13;                         // the first draft's rows of a Team's own roles; a role's one place is the access
                                       //   policy's `roles` (§8.5) with RoleRights (§7.5)
  GoAppsMode go_apps = 14;             // on (DESIGN-COMPUTE.md §58.6; CO-201)
  DirectLinksMode direct_links = 15;   // on: two devices of the network reach each other directly (D-PROTO-10)
  NetworkTimeZone time_zone = 16;      // the zone of every time that a person or a model reads (CO-265); none until a
                                       //   device sets it. It compiles into no row, so no server learns it
}
message NetworkTimeZone {
  string name = 1;                     // an IANA name, such as America/Chicago
  int64 set_at_ms = 2;                 // since when, by the clock of the device that set it
}
message ServiceDirectorySettings { DirectoryRunsMode runs = 1; DirectoryWorkersMode workers = 2; }
enum TeamMailMode {                    // zero reads as indexers (Settings fields; owner decision 304)
  TEAM_MAIL_MODE_UNSPECIFIED = 0; TEAM_MAIL_MODE_INDEXERS = 1; TEAM_MAIL_MODE_MEMBER_SCOPES = 2;
}
enum SelfAdmitMode {                   // zero reads as on
  SELF_ADMIT_MODE_UNSPECIFIED = 0; SELF_ADMIT_MODE_ON = 1; SELF_ADMIT_MODE_OFF = 2;
}
enum RecordCostMode {                  // zero reads as on, as SelfAdmitMode's does
  RECORD_COST_MODE_UNSPECIFIED = 0; RECORD_COST_MODE_ON = 1; RECORD_COST_MODE_OFF = 2;
}
enum GoAppsMode {                      // whether the members' Go apps join the network; zero reads as on
  GO_APPS_MODE_UNSPECIFIED = 0; GO_APPS_MODE_ON = 1; GO_APPS_MODE_OFF = 2;
}
enum DirectLinksMode {                 // zero reads as on
  DIRECT_LINKS_MODE_UNSPECIFIED = 0; DIRECT_LINKS_MODE_ON = 1; DIRECT_LINKS_MODE_OFF = 2;
}
enum DirectoryRunsMode {               // zero reads as auto
  DIRECTORY_RUNS_MODE_UNSPECIFIED = 0; DIRECTORY_RUNS_MODE_AUTO = 1; DIRECTORY_RUNS_MODE_PROMPT = 2;
  DIRECTORY_RUNS_MODE_OFF = 3;
}
enum DirectoryWorkersMode {            // zero reads as on
  DIRECTORY_WORKERS_MODE_UNSPECIFIED = 0; DIRECTORY_WORKERS_MODE_ON = 1; DIRECTORY_WORKERS_MODE_OFF = 2;
}
message VersioningRules { repeated VersioningRule rules = 1; }   // a head's record, with no header
message VersioningRule {               // an empty selector matches all
  repeated uint32 kinds = 1;           // RepoKind
  repeated bytes repo_ids = 2;
  string path_glob = 3;
  uint64 size_above_bytes = 4;
  VersioningMode versioning = 5;
}
enum VersioningMode { VERSIONING_MODE_UNSPECIFIED = 0; VERSIONING_MODE_ON = 1; VERSIONING_MODE_OFF = 2; }
message AuthorityProposal {            // proposal_id = SHA-256 of the Signed AuthorityProposal
  StatementHeader header = 1;
  uint32 statement_type = 2;           // the proposed statement's SignedType
  bytes statement = 3;                 // its whole body as signed
}
message AuthorityCosign { StatementHeader header = 1; bytes proposal_id = 2; }
message RecoveryVeto { StatementHeader header = 1; bytes proposal_id = 2; }
// sidecar/protocol/bridge/auth.proto: the records sidecar/device's posture also applies (§17.8, §18.6), and the
// names the records share
message Genesis {                      // no header: no position exists yet
  bytes network_id = 1;
  bytes config_repo_id = 2;
  bytes owner_member_id = 3;           // user_id in a personal network
  bytes owner_sidecar_id = 4;
  bytes owner_identity_public_key = 5;
  int64 time_ms = 6;
  uint32 owner_capabilities = 7;       // the first device's SidecarCapability bits: 0, or browser alone
}
message MemberRevoke { StatementHeader header = 1; bytes member_id = 2; }
message SidecarRevoke {
  StatementHeader header = 1;
  bytes sidecar_id = 2;
  SidecarRevokeReason reason = 3;
  uint64 since_n = 4;                  // a compromise's position, from which the cascade parks
}
message ForwardScope {                 // Delegation.forward, declared here because sidecar/device reads it
  bytes forward_sidecar_id = 1;        // the forwarding sidecar, which must be the signer
  bytes host_client_id = 2;            // the device client, in its own network; empty in any other
  bytes host_client_public_key = 3;    // that client's ClientKey public key (C15), set with host_client_id
}
enum MemberRole {                      // 7.5's roles
  MEMBER_ROLE_UNSPECIFIED = 0; MEMBER_ROLE_OWNER = 1; MEMBER_ROLE_ADMIN = 2; MEMBER_ROLE_NETWORK_ADMIN = 3;
  MEMBER_ROLE_IT_ADMIN = 4; MEMBER_ROLE_BILLING_ADMIN = 5; MEMBER_ROLE_AUDITOR = 6; MEMBER_ROLE_MEMBER = 7;
}
enum SidecarCapability {               // bits of SidecarAdmit's and SidecarRow's capabilities
  SIDECAR_CAPABILITY_NONE = 0;
  SIDECAR_CAPABILITY_READ_ONLY = 2;    // bit 1: page Workers (D-TEAM-24)
  SIDECAR_CAPABILITY_INVITED = 4;      // bit 2: the invite's join MAC verified (7.5)
  SIDECAR_CAPABILITY_ENCLAVE = 8;      // bit 3: an agents' enclave's incarnation, its sponsor's device under
                                       //   the enclaves feature (Enclave admissions, below; owner decision 775)
  SIDECAR_CAPABILITY_PERSISTENT_DISK = 16;  // bit 4: an enclave incarnation whose data disk outlives it, a cloud
                                       //   enclave's or a qualifying provider's (Enclave admissions, Indexers;
                                       //   owner decisions 816, 817)
  SIDECAR_CAPABILITY_PAIRED = 32;      // bit 5: a Community island's admission of a member device it is paired
                                       //   with, for reach alone, never storage, keys or the config (Local
                                       //   stores' pair row; owner decision 816's answer 19); reserved at M2
                                       //   with these records, filed from M5
  SIDECAR_CAPABILITY_BROWSER = 64;     // bit 6: a member's device that runs in a browser; it only takes away
                                       //   (Browsers, below; owner decision 1436)
}
enum KeyAlg {
  KEY_ALG_UNSPECIFIED = 0; KEY_ALG_WEBAUTHN_ES256 = 1; KEY_ALG_ECDSA_P256_SHA256 = 2; KEY_ALG_SSH_ED25519 = 3;
  KEY_ALG_SSH_RSA = 4; KEY_ALG_SSH_MLDSA44_ED25519 = 5;   // RSA of 3,072 bits or more; OpenSSH's composite
                                       //   (owner decision 821): sshsig evidence alone
  KEY_ALG_WEBAUTHN_RS256 = 6;          // webauthn-rs256 (§16.6): a presence key, public_key its RSA modulus
}
enum KeyPurpose { KEY_PURPOSE_UNSPECIFIED = 0; KEY_PURPOSE_PRESENCE = 1; KEY_PURPOSE_SSHSIG = 2;
  KEY_PURPOSE_SSH = 3;                 // own SSH key under enclaves (DESIGN-COMPUTE §§11.7, 12.5, QD-1243)
}
enum RecoveryRebindReason {
  RECOVERY_REBIND_REASON_UNSPECIFIED = 0; RECOVERY_REBIND_REASON_ROUTINE = 1; RECOVERY_REBIND_REASON_LOST = 2;
  RECOVERY_REBIND_REASON_COMPROMISE = 3;
}
enum SidecarRevokeReason {
  SIDECAR_REVOKE_REASON_UNSPECIFIED = 0; SIDECAR_REVOKE_REASON_LOST = 1; SIDECAR_REVOKE_REASON_REAPED = 2;
  SIDECAR_REVOKE_REASON_REMOVED = 3; SIDECAR_REVOKE_REASON_COMPROMISE = 4;
  SIDECAR_REVOKE_REASON_UNPAIRED = 5;  // a Community island's unpairing of a bit-5 admission (Local stores'
                                       //   unpair row; owner decision 816's answer 19): read as removed, but
                                       //   its device stays a client of the network at api, and a later bit-5
                                       //   admission lifts it, which rows-only readers tell by SidecarRow's
                                       //   revoke_reason (QD-1561); ranked below lost and removed and above
                                       //   reaped; reserved at M2 with these records, filed from M5
}
```

**Sealed bodies.** Each statement shows only what §2.8's api-7 lists, the rest in a sealed field that stays `bytes`: a `sealed_body` (IndexerSet's `sealed_services`, RepoVersioning's `sealed_rules`) opens to a `*Body` message, for IndexerSet, RecoveryBind, RecoveryRebind, RepoVersioning and every §17.8 delta but BridgeWithdraw, and BridgeAlias shows only its header. An `ApprovalDelivery` (§8.8) seals its decision or cancel not to a config generation but HPKE-XWing to its requester's current ReaderKey, so only the requester opens it (§16.8; owner decision 447).

```text
sealed  u64be(g) || nonce (24 random B) || XChaCha20-Poly1305(K, nonce, pt, aad)
  K     HKDF-SHA256(RK_g, salt repo_id, info "UR evs 1.0 statement" || u64be(g)), 32 B (§10.5's purpose
        statement); repo_id is the config repo's, or for an owner-bound repo's RepoVersioning rules that
        repo's own
  aad   "urnetwork-sidecar-v1/sealed-body" || 0x00 || u32be(SignedType) || header.network_id ||
        header.nonce || u64be(g)
  pt    the *Body message, deterministically encoded, then 0x80, then zeros to a multiple of 256 B
  open  a reader that holds RK_g opens it; one that lacks g keeps the entry pending and applies its id-level
        effect, opening it once RK_g arrives; if the AEAD or the padding fails, the id-level effect stands,
        the sealed effect is void and the reader alarms; api and sidecar/device's posture never open one
        (SealConfigBody and OpenConfigBody, sidecar/config_seal.go)
```

**Settings fields** (owner decisions 302, 304, 305). `ServiceSettings` numbers its fields in the order written, `team_mail` 1 to `directory` 6, then `mail_strict = 7`, `record_cost = 8` and `record_required = 9`, each network-wide, signed by an Owner or Admin and reserved before M2's freeze as `directory` was (D-PHASE-9), so older readers ignore them; `record_cost` is a `RecordCostMode`, whose zero reads as on, as `SelfAdmitMode`'s does, and the other two are bools. An Owner or Admin sets them with `ur admin settings [--mail-strict=<on|off>] [--record-cost=<on|off>] [--record-required=<on|off>] [--network=<network>]`, the shape `ur admin directory` has (§16.11): with no option it prints the three as this device honors them, and any option files them together, in one Signed `ServiceSettings`, after one yes on `/dev/tty`, keeping the head's other fields; the daemon refuses, before anything is signed, a device that is not an Owner's or Admin's, any origin but the person's confirmation (MCP, a hook, an unconfirmed control call) and a caller with a harness process among its ancestors, since every reader holds the head's `ServiceSettings` to an Owner's or Admin's standing device (owner decision 657). A zero `team_mail` (`TEAM_MAIL_MODE_UNSPECIFIED`) reads as `indexers`: a `tag:mail` device still needs an `IndexerSet` for mail before it registers (D-MAIL-15), and member scopes stays an explicit choice, which turns `{mxr_}`'s scope routes on (owner decision 304). `mail_strict`, false by default, is the field §15.4's `mail.strict` and `MailAuthEvidence.strict_chain`'s comment name; a reader that does not know it never claims `strict_custom_mx`. Per-run cost totals (tokens by model and reported amounts, never a model_call) go to the team record by default: `ur record cost` groups by project, client, model or month, a client taking `--map`'s project-to-client lines (RECORD.md 13.1), never ranks people and folds groups under 5 members into `other`; a Team turns that off with `record_cost`, and every member's `ur status` names the setting (RECORD.md sections 6.3 and 13.1; owner decision 302). `record_required`, false by default, read from M6 and never set through MCP, makes each member's `ur install` write fail-closed hooks (§16.7; owner decision 305). An Owner or Admin declares each Team scope in the same record (owner decision 678): `team_scopes = 10`, a repeated `TeamScopeRow`, holds each label's first binding to its member or its tag atom, in label order with no label twice, in the head's `service_settings` file with the record's other fields, so the Paths list takes no line for it. `ur admin scopes add <label> (--member=<member> | --tag=<tag>)` files one, keeping the head's other fields, after it shows the binding and that it never changes, under the refusals `ur admin settings` has, and `ur admin scopes` lists the verified base's scopes; a first binding names a member the log holds or a tag atom the head's tags table holds. A label's first binding is immutable, across its retirement too: the writer refuses a label already bound, and compile refuses a head that binds a held label to another member or tag or drops a held binding, so [reassigning one](DESIGN-DEFER.md#acl-team-scope-reassignment) waits for a consent rule and [retiring one](DESIGN-DEFER.md#acl-team-scope-retirement) for a format; readers take a scope only from the verified projection, whose `team_scopes` rows compile writes from the head's list alone (§8.8's Team scopes). **Direct links** (owner decisions 296, 1593). `direct_links` is a `DirectLinksMode`, whose zero reads as on. An Owner or Admin turns it off or on for the whole network by `ur admin settings --direct-links=<on|off>` or the row Direct connections at the foot of Bridge's list of devices (DESIGN-UI.md BR1). It asks no browser key on ur.io, since on is the default and off only takes away. The optional `time_zone = 16` records the network's IANA zone and the instant an Owner or Admin set it (CO-265). It contributes no projection row. A missing zone leaves the device clock in use and the answer says so. Times kept or signed, quota days and accounting stay in UTC.

**Authority statements** (owner decision 110) need `authority`: one signature (7.5) admits or revokes only members outside the AdminSet and their devices, and no lone signer mints or removes a config-signing key, though n ≤ 2 forces k = 1 (7.18).

**Indexers** (owner decisions 150, 175, 177, 178; D-TEAM-27). A network starts with no `IndexerSet`; an indexer exists only once an Owner or Admin designates one at network scope, or a member's consented device at member scope, and every service keeps its fallback until then, a phone's "search more" downloading all and searching its own index (§3.6; owner decision 177). An `IndexerSet` designates one of §3.6's indexers, its subject a sidecar that is neither ephemeral nor read_only and, at member scope, a consented device of the signer's member; readers ignore a designation of any other subject. The newest one per (sidecar_id, scope) holds, a device designated at both scopes running their union; `retire` ends it, as does the subject's revocation, and a parked subject serves nothing until lifted. Under the `enclaves` feature an `IndexerSet` may name an enclave by its enclave id, at most one enclave at network scope, readers refusing a second while the first stands unretired (owner decisions 751, 752; DESIGN-COMPUTE.md §11.10): an incarnation's revocation, at its stop or for compromise, does not end the designation, which follows the enclave until `retire` or its removal, readers taking the one unrevoked incarnation carrying `tag:enclave-<id>` that its sponsor's or an admin's device admitted, the newest if there are two once it receives (its mail-host key live and its listener serving under the tag's listen grant, §15.5), the older one's deposits until its revocation still the indexer's, so a planned restart makes before it breaks; in a Team it takes effect for reception 24 hours after it is signed, readers keeping the receivers before it until then. What `mirror` does is in §11.13. Scope `network` covers network services within the subject's access: a personal network's mail or, under `team_mail: indexers`, a Team's on a `tag:mail` device (§8.5, §15.5); mirrors of the team record, the team directory, `record` ledgers and the config on an admin's device, or of the team record on an auditor's; search upkeep of the indexes it reads outside members' own repos (§11.14), the team directory's roll-ups included; removal of revoked sidecars' directory cards and notices (§16.11). Scope `member` covers its member's own repos (owner decision 126) and, in a Team member scope (owner decision 58), that scope's mail; a Team's network mail indexers only deposit, so members' own indexers keep their mailboxes' mirrors and indexes, but for the network's indexer enclave, which answers "search more" over, and mirrors and indexes, the mailboxes members granted it (owner decision 752). A personal network's designations are network scope and also cover its owner's repos. For remote search (§11.14), `search` also answers app hosts' "search more": at network scope, any member's app hosts over the team repos the subject reads; at member scope, its own member's over any repo it reads and an `EvsShare` reader's over the repo shared. So an owner-bound repo is answered only by a consented device of its owner (owner decision 126), designated at member scope, or at network scope in a network of one member, which is what a personal network is for this rule (owner decision 391; DESIGN-DETAILS.md section 7, 7.2.2), and a tagged subject, never consented, answers only team repos, the asking app naming its sponsor, but for the network's indexer enclave over a mailbox its member's device seated it to read (§11.14's eligible row; owner decision 752). No app host answers (`ur indexer add` refuses `search` there and app builds never serve it), nor a browser Worker, which is read_only or ephemeral; the subject retires the designation to stop answering. A designation grants no key, grant or read, and readers ignore a service value they do not know. A designation's row carries its `IndexerSet` header's 16-byte nonce, copied at the fold, so every reader, a new device that starts at a base and a gate included, opens its `sealed_services` under the one seal format every sealed field uses, the context being the statement's type, the network id the state already holds and that nonce; the mail component reads a designation's services so (§15.6), and api, which already sees the nonce in the entry, learns nothing new (§2.8's api-7; owner decision 634). It enters the log at once, api seeing its signer, subject, scope and `retire`, while `services` is sealed to the config's current generation as §17.8 seals rule bodies; each designation that holds is also a row of `ProjectionRows.indexers` (sidecar_id, scope, signer, position and the sealed services, ordered by sidecar_id then scope), so it survives every fold and a new device, a rows-only gate and a long-running reader read the same designations (owner decision 330). `ur indexer add|rm [--services mail,mirror,search]` signs only for a /dev/tty-confirmed command or in an app's UI, never through MCP (§5.8), since an indexer's mirror and index downloads spend the transfer balance (owner decision 10), and at network scope `--services search` warns when the host has harness hooks installed, since its same-user agents could read members' queries (§2.4's TB1); `ur indexer ls` lists the network's indexers.

**The store indexer** (owner decision 816; D-TEAM-35). On Community an `IndexerSet` whose `store` is set names the network's store indexer, which holds its one local store, the network store, running evs's storage service on its own disk for every device the store admits (§11.13.1; Local stores, below); on compute plans and Team, whose store is the hosted one, readers ignore `store` and the designation's services stand. Only an Owner's device signs one, at network scope, under the same confirmations as any designation. Its subject is an always-on `ur daemon` the person runs, a desktop, NAS or VPS, a cloud indexer the apps' cloud wizard made in the person's own GCP project or AWS account among them (owner decision 817), or the network's indexer enclave on a provider whose data disk outlives its incarnations (owner decision 816's answers 11 and 12): readers refuse it for a subject that is ephemeral, read_only or an agents' enclave (bit 3), and for the indexer enclave unless the incarnation it follows carries capability bit 4, `persistent_disk`, which the admitting device sets only where the enclave's provider gives it a volume that outlives its incarnations: always on a cloud enclave (Cloud enclaves and cloud indexers, below), and on a Bittensor provider's once one qualifies, which none does today (DESIGN-COMPUTE.md §4.4, §11.9, §11.15); app and browser builds refuse to serve it, so a designation of an app or browser never comes up until the person moves it. On an indexer enclave only the store directory lives on its persistent data disk, outside the incarnation's in-memory dm-crypt key, its objects being sealed and authenticated already; a restart reattaches the disk to the next incarnation, which continues the store and its log once its admission lands there, filed by its admitting device as a pre-admission statement (Local stores' routes row) or, in the person's own cloud, brought by an Owner's device with the yes that opens the disk (owner decision 1620; DESIGN-COMPUTE.md §11.7), devices taking as holder only the one unrevoked incarnation carrying `tag:enclave-<id>`; a planned move, an image update's included, copies or reattaches the disk to the new incarnation make before break, as a handoff; while the enclave is stopped, by the person or by its cloud account, devices work from their caches and queues and the storage screen says why; and a host that rolls the disk back is caught by devices' pins (Local stores' restore row). The store indexer is also the network's mail receiver, as its mail repos' holder (§15.4). Of several standing, the earliest holds: one network store at a time, its indexer also running whatever services its designation names. Two devices that each name one at the same time leave two standing, and a holder suspended while another is named leaves its own: whoever names one next ends every other designation in the same act, the newest first and the store indexer's last, so that no older word holds the store later, and until then the store indexer's designation is not signed anew for its services, which would make it the later of the two. `ur indexer add --store` designates its own host from that host's island, and an app on an Owner's device designates another daemon that its own island admits, one it sponsors or a member device it is paired with (Local stores' pair row), its island then seeding the network store; either way the designating device's island migrates whole to the store indexer as the network store's first migration (§11.12), and every other device's island then shows the migration bar, finding the store by §9.6's listeners list, where its holder's `evs/store` entry is marked `network` with the store Genesis's hash (Local stores' discover row; owner decision 816's answer 23), and joining it by the migration's admission step, which retires its pairings (Local stores' retire row). Moving the store to another indexer, or removing it to one chosen device, whose island it becomes, is a migration too, run by `ur storage migrate` or the wizard (§11.12), which signs at its start the new subject's designation with `store` and the old one's without, the old holder serving and sequencing until the handoff (Local stores); a `retire` or a revocation of the subject ends the designation but not the holding, its store staying where it is, served and sequenced by that holder as the move's source alone, every object it returns verified as any read is, until the wizard moves it, or an export restores it if the holder never answers (§11.13.1). Like every designation, `store` grants no key, grant or read: the store indexer holds the store's ciphertext, and its device reads only what its own admission and grants open (§8.6).

**Enclave admissions** (owner decisions 737, 775; DESIGN-COMPUTE.md §11.4, §16.6). Under the `enclaves` feature an agents' enclave incarnation's `SidecarAdmit` carries capability bit 3, `enclave`, for the initial version: it names its sponsor's `member_id` beside its tags `tag:enclave` and `tag:enclave-<id>`, signed by an untagged consented device of the sponsor that verified its evidence, with an Owner's or Admin's cosign where `self_admit` is off, never the AdminSet's k of n, whatever the sponsor's role, since it carries none of their authority, so `consented(d, M)` holds by its `scoped` clause (§8.5). Readers take it as M's device for every kind default, `evs:` rule, `RepoGrant` and `EvsShare`, to read, write and deposit, administering only a general repo it created itself, its keys by per-generation ReaderWraps, and by its tags for `dial`, `route`, `ssh` and `listener:` rules. Its admission carries a not_after as a tagged one does and never `read_only`, so owner decision 704 does not bind it; by bit 3 it signs no `SidecarAdmit`, `AdmissionConfirm`, `OwnerConfirm`, `Suspend`, `Delegation`, `EvsShare`, `RecoveryBind`, `IndexerSet`, owner-bound `RepoAdmin` add or DROP, no `SidecarRevoke` but its own and no `KeyRegister` or `KeyRevoke` but for its own SSH keys, writes no config head and counts toward no k of n, its signature giving consent to no other device; it is not approval-capable, signing only its own runs' channel-4 decisions (§16.6). Each right is a predicate of its own, read from the row: `ApprovalCapable`, the consent signers, `CanApplyTag`, the admission signers, config heads and every k of n test check `config_signer`, never `consented` or the member-device test alone, each as it reads consent today: `ApprovalCapable` and the consent clauses' signers read the whole of it, `consented(d, M)` among it, while the admission signers, the k of n, config heads and `CanApplyTag` read its row half, the check's own standing test with no bit 3, beside `read_only`, so no existing network's signers change at a release (DESIGN-COMPUTE.md §16.6, as CACL-M13-01 built it); and gkm's form-signer and evs's drop-signer checks read the signer's bit 3 beside the consented list, which lists it (owner decision 702). None of it holds before the network turns `enclaves` on, readers refusing bit 3 until then; readers ignore and alarm on its version of the member's harness config or `enclaves/` settings; and its stop, loss or compromise revocation is a removal, rotating every group it held (§10.5). `SidecarCapability`'s fence above writes bit 3 as `SIDECAR_CAPABILITY_ENCLAVE` = 8, as auth.proto declares it.

**Browsers** (owner decision 1436). A member's device that runs in a browser, ur.io's page Worker as a full member device (owner decision 794), carries capability bit 6, `browser`, in its row.
- **It only takes away.** No rule allows anything because of the bit, and a device without it stands as one did before the bit. What reads it asks for more from a browser: Automatic approvals that a browser turned on count only with the person's passkey over exactly that change (DESIGN-COMPUTE.md §27.10). A page that acts as its member's device is one with no bit or with this one alone; every other bit still ends it.
- **Who says it.** The device itself: ur.io enrolls it through its own path, and its identity binding (§5.5) carries `browser = 8`, signed by both of its keys. Whoever admits it reads the binding and sets the bit: the person's other device, an admin, the device that takes an invite's join. The person's confirmation of a browser as a full device (`member_page`) sets it whatever the binding says. A browser that admits itself says it of itself: with a recovery code in its `SidecarAdmit`, and as a network's first device in the Genesis (`owner_capabilities`).
- **It stays.** A row's bits change only where a paired row becomes a full one, and that admission is refused if it drops the bit; a later generation of the binding keeps it, a base and an export carry the row as it is, and another `sidecar_id` is another admission by the rules above. Only a member device's admission carries it: one with tags, an ephemeral one, bit 3's and bit 5's are refused with it. A read-only page (bit 1) and a burner (ephemeral) are browsers by what they are, and go without.
- **Its passkey counts from the key origin alone** (owner decision 1441). A script on ur.io's page can answer the Worker with a key that it made up, or have a person touch their passkey under words of its own. So a `KeyRegister` that a device with the bit signs is taken only if the new key's own proof was asked for by https://sidecar.ur.io's document, in ur.io's page or in a window of its own (§16.6's key origin), and a countersignature by such a device, on a covered statement or on an approval's decision, only if it was asked for there. Any other is refused as an unproven key or a missing countersignature is, by one rule in the core, so api, evs, gkm, an export's reader and every member device say the same. A platform key, which doesn't say where it was asked for, is no browser's. A device without the bit stands as before: its key proves itself at §16.6's origins, never at the key origin. In a browser a key that lets devices in is made only by the person's passkey there, over its role, count, days and name (7.8).
- **Networks made before the bit.** No released program made one. In a test network a browser let in before the bit has none, so the log treats it as an app: the passkey it registered stays, and what it signed stays valid. In a browser of this version that passkey still signs, since the page Worker takes an answer from the key origin alone and the log takes that from any device; a new one it can't register, as an unmarked device's proof from the key origin is refused. Removed and let in again, it has the bit.

**Cloud enclaves and cloud indexers** (owner decision 817; D-TEAM-40). The apps' cloud wizard makes, in the person's own GCP project or AWS account and billed there, a cloud indexer, a plain VM with a persistent disk running `ur daemon`, or a cloud enclave, a confidential VM (AMD SEV-SNP, or Intel TDX where GCP offers it) booting URnetwork's published enclave image with a persistent data disk, either the network's indexer enclave or a member's agents' enclave (DESIGN-COMPUTE.md §11). Each enrolls at its first boot with the wizard's enrollment key (7.8) and is admitted only by a member device as any new device is: a cloud enclave only after that device has verified its evidence, the SEV-SNP or TDX report and its binding to the image measurement URnetwork publishes in each release's signed `SHA256SUMS` and the signed policy (§19.11), as every enclave's admission requires, the device then setting capability bit 4, `persistent_disk`, on the admission, an indexer enclave's or an agents' enclave's beside bit 3, and readers refusing bit 4 on any admission that is neither bit 3's nor under `tag:enclave-<id>`; a cloud indexer, whose identity key no evidence binds, only after the wizard's device has matched the enrolled sidecar's identity key against the one the VM itself reports in its serial output, read through the person's own cloud credential, the safety number's check (§5.6) made by the device with no person comparing digits, since the VM has no screen. The wizard then designates a cloud indexer or the indexer enclave (Indexers), with `store` on Community where the person makes it the store indexer; an agents' enclave takes no designation. No cloud credential reaches URnetwork's servers (§2.6).

**Enclave readers (QD-1890, QD-2124, owner decision 817).** Register `enclaves` with `acl_compute_implicit_enclaves.hujson`. Only a network with both `enclaves` and `compute_policy` active and no explicit document gains the implicit `compute:enclave` create rule for `autogroup:member`. Require the current untagged device of the personal network’s owner or a Team member, live permission, the signed shape restrictions and matching local rule, the applicable floor (QD-2123), disclosure and outward approval. Check spend, SSH, tag claims and administration separately. The rule grants none of them (DESIGN-COMPUTE §§16.5–16.6). Before shipping cloud enclaves at M8, verify that api, gates and evs enforce bit-3 admissions, claimed tags, `IndexerSet.enclave_id` and SSH-purpose `KeyRegister`. Verify that mxedge routes by SNI and reads no authorization log. Existing networks need a base that turns the feature on. FS-145 with test hooks alone cannot establish product admission.

**Authorization features** (owner decisions 744, 750, 770, 775; DESIGN-COMPUTE.md §16.6). `ServiceSettings.auth_features` (field 11) and `ProjectionSettings.auth_features` (field 3), reserved with the hold before the first release a user runs, name the authorization features a network has turned on, `compute_policy`, `enclaves`, `agent_repos`, `listeners`, `implicit_tag_owners`, `address_moves` and those with a paragraph of their own below, which `ServiceSettings`' and `ProjectionSettings`' fences carry as bits, as config.proto and auth.proto declare them: `agent_repos` 1, `compute_policy` 2, `listeners` 4, `enclaves` 8, `implicit_tag_owners` 16, `address_moves` 32, `team_roles` 64, `agent_requests` 128, `enclave_mail` 256, `publish_until_ended` 512 and `mail_rules` 1024. The first head sets `agent_repos`, `compute_policy`, `listeners` and `enclaves` without an admin prompt (QD-1672). Keep personal approvals and disclosures. For a later format requiring activation an Owner or Admin confirms the change, effective at the first base whose head sets it; for `address_moves` the change is that of a team's own role, whose save turns it on once every device can read a move (§17.4). The API refuses a base any serving gate cannot read; bits only accumulate; the implicit document's rules a feature adds compile in only once it is on, and before it every reader refuses the feature's entries alike. Where a reader otherwise refuses an entry it cannot read and moves past it, a reader without a feature the head sets holds at that base, publishing, sealing, committing, wrapping, admitting and approving nothing, and raises `upgrade_required`, a `SidecarEvent` kind beside `head_alarm`, resuming there once updated; the hold is kept in authlog/ beside the log it ends, so a held device that restarts, or whose locked keychain is opened, seals nothing before it has read that base again, though it asks for no update once its version has each feature that the kept hold names. A device that was off when the feature was turned on has no such hold yet, its first follows can fail while its link comes up, and one can stop below the base, where an earlier base's head waits for a key; so after a start new content is sealed, and a person's yes to an approval signed, only once one follow has read the log to its end, a write that waits longer than ConfigClientSettings.StartReadTimeout (20 s) failing as a wait for a covering generation does and being tried again; where the holder of its store is away, the write is told so at once and goes to the write queue (§11.11), which counts neither against a change, nor the stop of a device so held, whose queued changes are delivered once it is updated, however long that takes; one that judged past it re-derives from a verified base. Later formats retain their own activation rules. §6.8’s `core` state names the features each gate and sidecar implements.

**`mail_rules`, bit 1024 (owner decisions 1241 and 1593).** The default policies' mail rules (owner decisions 1151, 1152, 1224) are a feature of their own, with an implicit fragment of its own. The implicit document stays, byte for byte, what every earlier build compiled, since a device stops at a base whose rows it compiles otherwise. Every network has it from its first config. With it on, each member has the addresses that lead to their own mailbox, a device's permission to receive lasts until it is taken back, and an Owner's and Admin's devices have the groups' addresses. Every server runs this release before an app that makes networks goes out. The implicit document's file, `acl_implicit.hujson`, never changes again: a new default rule comes as a feature's fragment. `ur mail status` says where the rules are off, and every app's mail page has a button for those who may turn them on. A Team with a document of its own adds the rules to it itself.

**`team_roles`, bit 64 (owner decisions 1286, 1290 and 1315).** It turns on a Team's own roles: the policy's `roles` (§8.5), `RoleRights`, how an IT admin, a Network admin and somebody with a right by an own role ask for their recovery code (owner decisions 1406, 1411), and an Owner's signature where 7.5 asks for one. A Team has it from its first base, and a personal network that becomes a Team from its first own role. It can't be turned off again. A device without the feature holds at that base, as for every feature, so none reads the rights as more or fewer than they are.

**`agent_requests`, bit 128 (in a new Team's first base; 2026-12-26).** A grant of one agent on another member's device: version 10 of `access_request` (§16.8), whose agent, level and spending limit the rule keeps for the device that has the agent. Before the bit, every reader refuses such a grant at its position, as a reader that doesn't know the version does. A rule with these fields is never one for every agent there. The device that has the agent counts the limit (§9.7): from the guest's text until the agent stops, each priced call is held at its worst case against the limit in the device's budget ledger, beside the run's own budget, and refused where it has no room. What comes back to the agent for the guest counts too: a job's or a parked call's result, and a run taken up again after a restart. A guest's work has a fixed list of tools: no shell, no web page, no mail, calendar or connected service, no other agent and no helper, no test of the repository in an enclave, and no write where others can read it; a model of a plan is refused. When the grant ends or is taken back, nothing new starts for the guest. What the guest gets is the agent's answer to their newest task, once the agent's person has read it and sent it. The person's next prompt is their own and counts for nobody else. For a guest no agent is launched on another device. A local model's call costs nothing, so the limit doesn't bind it. A new Team's first base names it, with a rule that lets each member ask for a session on another member's device: that person alone answers, on a device of theirs or by their presence, and no access outlives 30 days. A Team that stands already gets neither by itself: an Owner or Admin turns the feature on and adds the rule. A person shows one session to the team before anybody can ask for it, and a session that nobody showed is named to nobody. A device that can't name the session of a request can only refuse it.

**`publish_until_ended`, bit 512.** The default policy's rule for a public name that stays until it is ended (§13.9). The implicit document gives a public name a week and never changes, so the longer time is a feature with a fragment of its own, `acl_implicit_publish.hujson`: a device may ask to publish `dns:*` and listen on `sock:tls/*` with `maxExpiry` `none`. The people who approve it, and how, are those of the implicit document's first request, which stands beside it. A grant ends when it was asked to: one asked for an hour ends after an hour. The rule is every network's, and the plan bounds it: 7 days on Community, and 24 hours in a network's first 7 days on every plan. A device holds an ask to that before it asks anybody, and the sockets service holds each registration to it. A new network's first head turns the feature on. In a network made before, a public name lasts a week at most until an Owner or Admin turns it on, once, with `ur admin settings --feature publish_until_ended`. No app has a button for it yet. Every server runs this release before an app that makes networks goes out. A Team's document names its own times.

**`enclave_mail`, bit 256 (owner decision 1543).** An `IndexerSet` naming an enclave with its services in `sealed_mail_services`: the designation is itself the grant by which that one enclave receives the network's mail, reads its `mailcfg` and deposits into its vaults and mailboxes (DESIGN-COMPUTE.md §11.10). Before the bit every reader refuses it, a reader that doesn't know the field as a designation of no service; a designation without the field gives no right to mail. A network's first head turns the bit on.

**A first set-up that an update interrupts.** The draft of a network's first records keeps the settings that its first push sealed, and every later push of that draft seals the same ones. So a set-up that is finished after an update comes out without the features that are newer than its draft, `mail_rules` among them. Its Owner turns them on as in an older network.

**Enclave admission (QD-1533, QD-1243).** Under `enclaves` a named member's `config_signer` device may propose an agents' enclave's bit-3 SidecarAdmit with proposal kind 5. Require one cosign from an Owner's, Admin's or IT admin's device, never the incarnation. The enclave rule still checks both signatures. A sidecar registers its own SSH key under key purpose 3. This purpose is distinct from its member's SSHSIG key (2).

**Implicit tags (QD-1754, QD-1801).** An Owner or Admin activates `implicit_tag_owners` only against the exact preview digest and signs the reviewed inventory commitment into settings. With the feature on and no policy document, require a matching, canonical `ConfigAtomTable` in strict name order and no unknown field. Reject id collisions with groups, fixed or derived selectors, the network wildcard and enclave claims. Leave the mail indexer's tag, `enclave` and `enclave-*` to their own authorizers. Project eligible ordinary ids in byte order only for direct SidecarAdmit. A missing or changed inventory confers nothing. Keep tag atoms' owner lists empty. Tag application, confirmation, revocation and Delegation gain no authority from this list.

**Stopping a direct provider (QD-1974, DESIGN-COMPUTE.md 44.6 and 44.7).** An Owner, Admin or Network admin who chooses Stop using signs the policy with that provider in `compute.direct_stopped`. Carry sorted provider slugs in the signed projection, `AclComputeRows.direct_stopped`, repeated string field 9. Bind the answer to the displayed question revision and answering device. Replay a matching answer and refuse a stale conflict. Both broker and device router refuse direct calls to that provider with `provider_stopped` until Use again removes it. Its TEE route stays open. A second overrun within 30 days while the question remains unanswered pauses direct calls until an answer. It never signs a stop.

**The document's compute and listeners blocks** (owner decisions 750, 765, 770, 773, 783; DESIGN-COMPUTE.md §16.4, §26.6, §28.6). Under `compute_policy` the ACL document takes a `compute` block, its model and provider floors, enclave shapes, budgets and search caps, and its `disclosures`: per disclosure id an Owner's or Admin's signed `disclosure-ack` statement (§6.9), which the network's tagged and cloud sidecars take in place of a person's acknowledgment, outside the projection; a network with no document keeps the block alone, in a config record that sets no reach, so `has_document` stays false. The block's `support`, `{"egress": "on", "agents": true, "logs": true}`, sets FB's `feedback.egress` for the network, `on`, `persons` (people's own messages and enumerated reports, no agent's), `auto_only` or `off`, and whether the network's agents may write to URnetwork's support and attach the support log; it only narrows. Under `listeners` its `listeners` block holds `publish`, the subjects whose devices publish, every subject by default, narrowing only. It governs the listeners list and who publishes it; the `discovery` block (§8.5) governs DNS-SD, the types hosts gather and publish beyond or short of §17.7.1's default list, which listed entries' Bonjour names take too (owner decision 778).

**Versioning rules** (owner decision 164). A network's VersioningRules set the versioning an honest writer gives each path it creates, existing paths keeping theirs (§11.7; owner decision 167); without the record the platform rule holds, versionless above 64 MiB of plaintext; Owners, Admins and Network admins write the record with `ur admin versioning`. The rules cover file-mode refs of every repo kind but config and mailcfg, never git-mode or creates-only refs, the search index's files or git-lfs's store. A repo's own rules in its RepoVersioning (§8.8) replace them for that repo; an owner-bound repo's rules are sealed to that repo's own generation, so only its readers open them, not every admitted sidecar, while the network's record and other repos' rules are sealed to the config's generation (§8.8; owner decision 126); either way the server never sees a glob. A locked repo takes no versioning off; in an owner-bound repo the owner's devices apply the rules like any writer, and the owner may lock it.

**Statements** are typed `Signed` records (§6.9's `type`, §6.11's `SignedType`) whose bodies begin with a `StatementHeader`:

```proto
// sidecar/protocol/bridge/auth.proto (§4.4), with the log's messages below
message StatementHeader {    // begins every statement that enters the authorization log
  bytes   network_id = 1;
  AuthPin at = 2;            // the signer's state when signing: on the verifier's chain, within 4,096
                             //   positions of the entry that carries it and not before the retention
                             //   point of the state that entry lands on (replay)
  bytes   nonce = 3;         // 16 random bytes
  int64   not_after_ms = 4;  // at most 7 days after signing
}
```

```text
replay      (D-TEAM-20) api and readers refuse a statement whose at is off their chain, over 4,096 positions
            old or before the retention point of the state it lands on (retention; every reader, a new device
            included, holds A_k from it, so equal pins give equal verdicts), that has expired, or whose id is
            among the statements that took effect in the last 4,096 entries (ids); type rules close the rest:
            a sidecar_id is admitted once and
            tombstoned until its admission's not_after, which tagged and ephemeral admissions require; a member
            device's admission carrying one is refused, so leaves' rank depends on the log alone; GrantActivate
            is once per grant_id (§8.8); a decision activates at most its uses BridgeRoute or BridgeMap rules,
            counted by the rule id §17.8 derives from each use's effect_key (a retry adds none), and none whose
            id a BridgeWithdraw named; Suspend carries a random suspend_id that only Unsuspend{subject,
            suspend_id} lifts; revocations are idempotent
ids         a statement's id is bridge.SignedBytesSha256(purpose, type, body), the SHA-256 of §6.9's signed
            bytes, never of the Signed around them, so a copy under another wrapper (another signature
            encoding or countersignature) is the same statement, and a retry under one returns its entry; the
            proposal_id, the delegation_id and a SidecarAdmit's admission_sha256 (SidecarRow's and
            UrMlsCredential's, §10.4) are that hash, an admission's taken over the SidecarAdmit body from
            Signed.body or from AuthorityProposal.statement, one rule for both paths, the first device's
            naming genesis_sha256; rows' ring keeps the first 16 bytes of the id of each statement that took
            effect, so a copy a reader refused burns no id; A_0 and genesis_sha256, C_v (§11.8) and §16's
            hashes stay hashes of their own bytes: they are pinned or chained, never checked for a repeat, so
            another wrapper there fails closed
several     k-of-n and recovery-signed statements (owner decisions 110, 127, 149; D-TEAM-21): AdminSet and
            authority-key changes, an AdminSet member's admission or revocation, AuditOptIn, recovery admissions
proposal    an AuthorityProposal by the first counted signer, proposal_id its statement id (ids), then an
            AuthorityCosign from each further one, each under its own header; rows carry every proposal still
            open at a base as a ProposalRow (its id, statement type and statement, each signer with its
            position, its not_after_ms, a recovery-signed one's window entry and time, and its kind), compiled
            from the head's fold records like every other row, so a proposal folded under a base stays open, a
            cosign, veto, void or activation after the fold finding it at every verifier alike, and closes in
            place at its k-th counted cosign, its window's ApiTick, a veto, a void or its not_after, a closed
            or expired row leaving the rows at the next fold (DESIGN-DETAILS.md section 5), and api, the gates,
            a new device and a long-running reader hold the same S(n) after a fold (owner decision 314)
counted     distinct member_ids among the AdminSet's Owners and Admins at the completing entry's state; a
            member's devices and its recovery key count once; neither the target device nor an AdminSet change's
            or MemberRevoke's target member counts, but an AdminSet member's existing device counts as one for
            its own new device (owner decision 112) and for revoking another of its own devices (§5.6; 7.10's
            stale row); each signer's presence key countersigns as the presence row asks; read_only devices
            never count
asking      an IT admin, a Network admin and a member with a right by an own role (RoleRights) who is no Owner
            or Admin count toward no k, and their consented device proposes one thing, their own RecoveryBind
            or RecoveryRebind, which holds every other rule of a binding (owner decisions 1406, 1411). Its kind
            is authority; its own signature counts as none of the k, so it never completes at its entry, not at
            k = 1 either. Until it completes, the binding in effect stays and the proposed one signs, admits and
            opens nothing. One is open for each member: a newer one closes the older. An entry closes it that
            changes the member's built-in role or their rights by own roles, removes or suspends them, revokes,
            parks or suspends the device that proposed it, or puts another binding of theirs into effect or voids
            theirs. Each reader judges that by the state before and after the entry, never by the time, so a
            fold, a tail applied again, StateAt and a replay of the records agree. It stands from team_roles
            on, for the two built-in roles as for a RoleRights row, and has no feature bit of its own: the base
            that turns team_roles on folds through its tip, so no entry is judged both ways
completion  the entry holding the k-th valid counted signature or, for a statement Recovery's window holds
            pending, the window's activation; the statement takes effect at that position, its causal identity
k = 1       a single signed statement with no recovery-key signature needs no proposal
self_admit  off: a scoped recovery admission is a proposal by the recovery key that completes on one cosign by
            an admission signer (an Owner, Admin or IT admin device); a proposal's kind is fixed at its entry,
            from its signer's kind and whether the member is in the AdminSet, a recovery key outside it
            proposing only while self_admit is off: ProposalKind is authority (1) or recovery_scoped (2), 3 and
            4 staying reserved for the restored kinds removed with restored bindings before the format froze
            (owner decision 592, which reverses owner decision 556 and the restored kind of owner decision 314),
            and a row or cosign of any other kind is refused; neither kind reads self_admit once fixed, so an
            activation reads nothing but the row and a base whose own head changes self_admit changes no kind in
            its tail
cascade     (D-TEAM-26) SidecarRevoke{reason: compromise, since_n} parks a closure P. since_n is a log position
            with no default: the signing device proposes the first entry timed at or after the loss time its
            person gives, which the person may move earlier, lists for its person and admins what P parks and
            voids, what stands (below) and each device that sealed keychain.wrap to a binding it voids (its
            member's devices live while that binding was current; Recovery's after), and signs on confirmation
            (§5.6); after a compromise rebind, §5.9's procedure clamps the proposal so the rebind stands and
            revokes the rebind's signer last (owner decision 212); a record counts from the entry that carried
            it (a statement's own, or the base whose config head first holds it), never from its signer's at; in
            position order from since_n, P holds the revoked sidecar, each sidecar whose admission a sidecar
            then in P signed or whose park such a sidecar's AdmissionConfirm lifted, each whose consent (§8.5)
            rests only on such a sidecar's OwnerConfirm, a confirmation of a device then unparked and consented
            on other signatures adding none, each sidecar a recovery key admitted, alone or in a proposal, under
            a binding such a sidecar signed, each admitted under a Delegation such a sidecar signed, which is
            void, and, where a Delegation admitted the revoked sidecar, each sidecar that Delegation admitted
            from since_n on, the Delegation ending at the revocation's position (delegation); api and readers
            refuse the revocation if P would hold one of its signers; every RecoveryBind or RecoveryRebind,
            KeyRegister and EvsShare a sidecar then in P signed is void until a signer outside P signs it again;
            a void of M's binding in effect leaves M no binding, nothing earlier restored, until a device of M's
            outside P binds a fresh code by a RecoveryBind (owner decision 592): M's codes take no wrap (§10.5)
            and no keychain seal, M's devices re-sealing keychain.wrap with no HPKE copy (§5.9), M's new device
            comes in only by an admin's admission, parked for owner-bound repos (owner decision 126), and M's
            devices alarm; grants, approvals, suspensions and unsuspensions, access-log statements, SponsorSets,
            IndexerSets, MemberAdmits and config heads signed in P stand until revoked
lift        a parked sidecar reads, writes and witnesses nothing and is a shrink like a revocation until a
            signer outside P confirms it: an AdmissionConfirm{sidecar_id} by one allowed to admit it lifts a
            park through its admission or Delegation, and its member's OwnerConfirm one through its
            OwnerConfirm; a consent (§8.5) resting on what P signed returns only with the member's own
            AdmissionConfirm or OwnerConfirm from a consented device outside P, so an admin's AdmissionConfirm
            restores all but owner-bound reads; restored, it leaves P at that position, what it signed in P
            staying parked or void until re-signed outside P; rows keep each such record's signer and position,
            and every AdmissionConfirm and OwnerConfirm that took effect with its signer, position and whether
            it lifted a park (SidecarRow.confirmations; DESIGN-DETAILS.md section 5), so api, evs and gkm build
            P from rows alone as readers do; what a stolen device admitted, at any depth, or bound stops with
            it, and a legitimate device costs a confirmation
spans       (owner decision 330) a SidecarRow keeps one span per compromise cascade that held the sidecar in
            P: from is since_n for the revoked sidecar and, for any other, the entry that pulled it into P;
            until is the revocation's entry; what the sidecar signed at a position at with from <= at < until
            is void, at every reader, rows-only gates and new devices included, after any fold and any lift of
            a park; what a recovery key or a Delegation signed follows from the row that names its signer and
            position, so binding, key and share rows carry no void marker, and a sidecar no cascade reached
            carries no span
delegation  (D-TEAM-30) a Delegation ends at the first of its DelegationRevoke, its void (cascade) and a
            compromise revocation of a sidecar it admitted: from that position api and readers refuse a
            SidecarAdmit or AdmissionConfirm its key signs, as past its not_after or max_admits, and its key is
            dropped (§10.5); a DelegationRevoke with since_n > 0, for a leaked bundle, and that compromise
            revocation park each sidecar it admitted from since_n on, as the cascade parks, an AdmissionConfirm
            lifting each (lift), the rest reading on as uncovered agents, and each is a compromise retirement
            (shrink); a Suspend of one of its agents, or a revocation for lost or removed, drops only its key,
            so a copy of its auth key admits on, each later agent uncovered, until it ends (7.10's agents row)
forwarding  (D-TEAM-33; owner decision 197) a Delegation with forward set is its sidecar S's forwarding
            Delegation, which S signs for the keys its app's VPN component generated (§18.6): S admitted and
            not read_only, no tag_ids, max_admits 0 and no not_after, and a host_client_id, where set, the
            source client of S's current client, which api checks; it admits nothing, api and readers refusing
            a SidecarAdmit or AdmissionConfirm its key signs; its key signs only S's WindowDelegations (§17.9);
            its reach is the config alone (§10.5); its row carries its reader key's SHA-256, never the key
            (owner decision 202); a newer one of S supersedes it at its position, recorded as the older one's
            superseded_at, which is no end for §10.5: the holder's identity stays and no key drops; it ends at
            its DelegationRevoke (since_n 0 only), S's revocation for any reason, a newer one or its void
            (cascade), and its key drops while S is parked or suspended; hosts admit S's flows under its key
            only while it is live (§17.9's verify); a superseded or ended one's row leaves ProjectionRows at
            the first base whose retention point passes the later of its superseded_at and ended_at by 4,096
            positions, one rule of the base compile over rows and positions alone, so every reader drops it
            alike: past that point the replay row already refuses its Signed bytes and nothing admits under a
            non-live forwarding key, a DelegationRevoke naming a dropped id is refused as unknown, and holder
            sets read only live rows (owner decision 309)
read_only   (D-TEAM-24) page Workers are admitted read_only (§18.8) until M13a, when ur.io's page Worker
            becomes a full member device, admitted without it (owner decision 794); every verifier (api's,
            members' devices, gkm, evs) accepts from such a device only its own SidecarRevoke (sign-out), its own key upkeep
            under its r scopes at gkm (§10.6's scopes: its ReaderKeys, signed reader-key),
            leaving, `read` record entries and receipt deposits (§16.8) and, from §4.6's C4, HeadCheck
            replies (until then a page Worker runs no HeadCheck: it neither witnesses nor is witnessed, raises
            no unwitnessed alarm, seals nothing and shows no witnessed_at, keeping its digests and newest 64
            KiB as retain says but uploading nothing, since the site-loss upload refuses read_only devices),
            and refuses
            its ApprovalDecisions, admissions of any kind, OwnerConfirm, EvsShare, KeyRegister and KeyRevoke,
            IndexerSet, RecoveryBind and RecoveryRebind, every authority, acl and bridge statement, its
            ReaderWraps, DelegationWraps, GenRotates, evs heads, socket registrations,
            and DNS, TLS and mail writes; it is never a writer, approver, counted signer, consent signer,
            indexer or key deliverer; the exchange gives it only r
            scopes and the receipt deposit; §16.6's harness_ok counts only approval-capable devices
            (consented, not read_only)
presence    (owner decisions 185, 187; D-TEAM-32) a statement listed in covers, signed by a sidecar
            that registered a live presence key (a KeyRegister{purpose: presence} it signed, not revoked, not
            void and with its not_after after the carrying entry's time), carries that key's countersignature
            in §6.9's Signed.webauthn, and api, evs, gkm and every member device refuse it without one that
            verifies; a sidecar with none signs on its person's confirmation (D-CORE-13), and a recovery
            key's statements need none
  covers    a SidecarRevoke{reason: compromise} and a KeyRevoke of a presence key (owner decision 185); a
            KeyRegister{purpose: presence}, lest a thief register a key of its own to countersign with;
            every other SidecarRevoke of another sidecar, §7.10's stale and cleanup ones included, every
            Suspend of another sidecar and every RecoveryVeto (owner decision 187); every DelegationRevoke
            with since_n > 0, which parks other sidecars as a compromise revocation does
            (owner decision 192); every SidecarAdmit, AdmissionConfirm and OwnerConfirm of an untagged
            sidecar, AdminSet change, MemberRevoke, RecoveryBind and RecoveryRebind, lest a thief mint a
            signer with no key, take over the member's recovery code or remove a member
            (owner decision 189); every Delegation of an auth key, whose holder brings devices in with no
            question, and neither a forwarding one nor a Go app's (owner decisions 1611, 1621); an
            AuthorityProposal carrying one of these, and each AuthorityCosign
            of such a proposal, by its own signer's key
  act       one presence check covers the m statements a device signs together, in order (1 <= m <=
            65,535): with d_i the SHA-256 of statement i's §6.9 signed bytes, root = RFC 9162's
            MTH(d_0..d_{m-1}), and the key signs, by its §16.6 profile with UV, the countersigned bytes
            "urnetwork-sidecar-v1/presence-act" || 0x00 || signer_id || u32be(m) || root, "presence-act"
            being no §6.11 purpose; each statement carries key_id, signature (with authenticator_data and
            client_data_json for a WebAuthn key), m, its index and its inclusion path, so it verifies
            alone, whichever of the act's statements land and in whatever order
  verify    from its own leaf through its path to the root (RFC 9162 §2.1.3.2), then §16.6's countersign
            check over those bytes, UV set and signCount not compared, the statement's nonce and the replay
            row refusing a reuse; key_id names a key its signer registered, live at the verifying state; where
            the signer's row has bit 6, browser, the key origin alone asked for it (Browsers, below); a
            countersignature this row does not require is ignored; sidecar/device's posture, which parses no
            KeyRegister, applies a covered SidecarRevoke, MemberRevoke or Suspend on its identity signature
            between compiles, as a denial that its next compiled state, which checks the countersignature,
            confirms or reverses (§17's forwarding roles; owner decision 197)
```

**Owner consent** (owner decisions 63, 126). In a member M's owner-bound repos admins revoke but add only the visible audit reader; any other reader, a device admitted under M included, must be consented under §8.5's rule. Members park other devices there; M's devices alarm on every admission under M they did not sign, and each of M's devices on every RecoveryRebind of M it did not itself sign, one another device of M signed included (§5.4's `recovery_rebind`).

**An app as the first device** (owner decision 1148). The product has to be fully usable from any one app: Android, iOS, ur.io in the browser, Windows, Linux or `ur`. So each of them can start the network, not only `ur login` (taken under CO-188).

- **When.** Opening Burner, Bot or Storage offers to set them up. A sign-in alone never starts a network. In a Team only an Owner's device can start it.
- **How.** On that act, with the person's presence, the device binds, as its next generation, a top-level client that the account's own sign-in minted. It signs Genesis and base 1 as `ur login`'s device does, and then goes back to being a child of the app's device client. Its `sidecar_id` and identity key stay the same throughout. No server rule changes: api takes base 1 only from a top-level client, as today.
- **Two devices at once.** The store takes one Genesis. The other device anchors on it and waits for an admission.
- **The recovery code.** Its 12 words are shown before the record is signed. A person can put the code off, and a warning stays until one is on.
- **In a browser.** ur.io's page can be the first device too, by the same steps, and sends nobody to an app for it.
- **On Community** the first device also holds the network's storage: a phone in its app's container (§18.4), a browser in its own storage, which the browser may clear (§18.8).

**Anchor.** Invites and pre-approved keys carry `sha256(Genesis)` and the current authorization pin; sidecars refuse any other genesis or a lower pin. A `ur login` device trusts the first genesis it sees, but its admission compares a safety number covering the hash (§5.6), and a code-only recovered device, which has no admitter, accepts only a genesis its recovery key signed, checked in the config its RecoveryWrap opens (Recovery's `anchor`; owner decision 592), so only a network's first device rests on trust (§2.8 EX5). **Bootstrap** starts the authority once:

```text
who       the network's first untagged sidecar of its owner (admin_user_id's user, or a team's first Owner)
device    signs Genesis, the first config head, which holds the Signed Genesis at genesis (paths), and base
          1, whose prev_chain is A_0 = SHA-256(Signed Genesis); sha256(Genesis), AuthKeyBundle's and Pending's
          genesis_sha256 and an invite's hash all mean that A_0; the first head's EvsPush is signed before
          base 1, so it carries auth {0, A_0}, since A_1 hashes that head's C_1 and a pin of A_1 would be
          circular, and evs takes that pin only on a config repo's first push (§11.8); the device draws the
          config group's id and RK_1 before base 1, keeping them as KF1's draft, and seals that push under
          them with the generation pin {group_id, 1, C_1}, signing GenRotate_1 at S(1) over that RK_1 once
          base 1 stands, since C_g holds no pin (§10.7's KF1; owner decision 373)
api       accepts base 1 only with that Genesis, sent as the request's genesis and required only at version
          1: it checks SHA-256(genesis) = prev_chain and that Genesis names such a sidecar, then PUTs
          projrows, entry 1 (If-None-Match, the race's commit point, so one genesis wins) and entry 0, and a
          retry of base 1 repeats a missing step
entry 0   proj/<network_id>/00000000000000000000/_ holds the Signed Genesis bytes verbatim, no AuthEntry,
          written If-None-Match and kept for the network's life: retention never deletes n = 0; GET
          /network/config/projection?after=0 returns genesis beside the entries, to unadmitted clients too,
          and answers 503 while entry 1 exists without entry 0 (§2.8 api-7)
page tip  each page names its newest entry's (n, A_n) as its tip, and one with nothing after the position asked
          names the entry at that position, none where the log ends before it: a reader that must hold the whole
          log, as a merge into the store does (§11.13.1), tells the two apart
exchange  issues repo:<config_repo_id>:admin from base 1 to that sidecar, then the only config writer, which
          creates the repo (§11.12), forms the group from its draft, the repo activating once generation 1's
          deliveries stand (§10.7's KF1), and then pushes the head; a race's loser is admitted
          like any device; this is the first case of §8.5's rule that every config writer holds admin on the
          config repo at evs and gkm, so that once that sidecar is gone a config writer re-forms the group
          (§10.8), posts its ladder, and activates or re-places the repo after a restore (owner decision 352)
enroll    before base 1, a tagged or ephemeral enrollment answers no_genesis
local     (owner decision 816) on Community each untagged member device that finds no network store to join
          (Local stores' join row) bootstraps its own island so at its first use, as its owner's first device
          there: its own storage service plays the api row, writing entry 0 and base 1 into its store, and the
          exchange row's admin is that device's own, with no token; api, which holds no Community log, answers
          no no_genesis, and a tagged or ephemeral sidecar, or a VM the apps' cloud wizard enrolled (7.8;
          owner decision 817), waits for the admission its bundle or admitter signs in the store its bundle's
          genesis names, bootstrapping no island
```

**Writes.** Readers replay config heads from genesis, refusing a record whose signer lacks the role at its parent head, while api, which never reads or opens the config repo, checks only that each base's head descends from the last (the log's `descent` row). A device therefore holds what it is about to sign to a reader's whole check first and publishes no base that readers would refuse; where a pushed head's folds or bridge ledger aren't the log's, its next head takes the newest base's in their place and keeps the rest. Tag and group names leave sealed tables only as opaque ids, with no key: an atom's id is 16 bytes of crypto/rand, drawn by the writer the first time a head names the tag or group, redrawn if its first 15 bytes are all zero (acl.proto keeps that form for autogroups) and kept beside its name in the config's sealed `tags` or `groups` file for as long as the name lives; compile reads it there and refuses a name with no row, signed tag_ids stay valid because an id never changes, and a tag deleted and made again gets a new id, so old admissions do not regain it. Every record that opens with a `StatementHeader` enters the log at once, through `POST /network/config/delta`: scoped statements, `MemberAdmit`, `Delegation`, an admin's `SidecarAdmit`, `AdminSet` (inside an `AuthorityProposal` at k > 1, alone at k = 1), revocations, proposals, cosigns, vetoes, confirmations, `SponsorSet`, `IndexerSet`, `KeyRegister`, `RecoveryBind`, `RecoveryRebind` and §8.8's statements, a proposal taking effect at its completion, and api and readers verify them against the state at their position until a writer folds them in (owner decisions 8, 74). `ServiceSettings`, `VersioningRules` and `BridgeBlock` carry no header: they ride heads only and take effect at the base naming the head, as the config's files do (policy, tags, groups, names, labels, `K_sock`, the `BridgeShareSigner`s), which is what the cascade's "the base whose config head first holds it" covers. Each is judged once, at the base whose head first holds it: a head carries the three forward unchanged, and a reader that holds a byte-identical record from its previous base's head keeps it without judging its signer again, judging at S(n-1) only a record that head did not hold, so a revocation, removal, park or demotion of a record's signer forks no reader at the next base, whoever publishes it, and warm and cold readers agree, a cold reader taking its anchor's records unjudged; a reader's state, the head check's facts and the client's verified heads keep each record's signed bytes' SHA-256 beside it, and a record removed and later put back is judged as new, so none returns under a signer who no longer stands. A carried `ServiceSettings` or `VersioningRules` record stands under its first signer until an Owner or Admin, or for `VersioningRules` a Network admin, files another, and admins see such records listed; no writer re-signs them, which would put an admin's signature on choices a revoked device made (owner decision 699). A writer starts each save from the records in force: a `ServiceSettings` or `VersioningRules` record that readers would refuse for its signer goes back to the newest base's, or to none, and the writer pushes no head whose edit files such a record. The person who saves reads which record was left out, which device signed it and whose it is, and the change audit (`ur acl log`) keeps that under the head that left it out, on the device whose writer did. After api's 409 the writer judges the head it pushed again: a record it signed itself, whose signer has lost the role meanwhile, ends the save; another device's is left out. A carried `BridgeBlock` whose signer no longer stands is also re-signed by any Owner's or Admin's config writer's next head, keeping its prefix, previous prefix and drain, so a reader that holds none, which cannot know a record's parent head, takes it from that head on (§17.4; owner decision 698).

**Native ACL confirmation.** `ur acl push <policy>` reads the config repo's file-mode `main` ref through an authenticated fresh single-ref read (§11.9). The config writer verifies the head, resolves policy names from the verified directory, checks the scope and limits, runs the policy tests (§8.8) and shows the result. After the user confirms at the local terminal, the writer replans against the same ref, version and chain. It signs the push with EXACT_HEAD (§11.8) only if the fresh read advertises support and the confirmed plan still holds. The stock daemon sets EXACT_HEAD for its fold's head (the fold row) and otherwise only for a head a person's confirmed command saves, or that command's own flow saves: the ACL save the user confirmed, whose push may include the fold needed for that save; `ur bridge block` (§17.4); the head a revocation's flow saves to re-sign the network's bridge block once its signer no longer stands (owner decision 698); and the heads `ur admin settings`, `ur admin versioning`, `ur admin directory` and `ur admin scopes` save, each a person's command confirmed on `/dev/tty`, refused for any other origin before anything is read, its head edit keeping the head's other fields (owner decision 800). ur daemon, which runs no general config writer, saves all four kinds through its writer for confirmed saves, which signs every push with EXACT_HEAD and, for the block, saves nothing where no re-signing is needed and publishes no fold of its own (owner decision 719); unasked, that writer does what the fold and state rows ask of any config writer, on an Owner's or Admin's device that runs the daemon or an app, since a network of these has no other writer and its log would never be folded; a head that moved since an admin command read it refuses that save, and the person runs the command again. The writer publishes the authorization base only after its push commits. A changed head requires a new preview and confirmation, including when the intervening write touched a disjoint path. A host that omits the capability can serve the preview. Signing and submission require a positive capability from the responding host. A device running an older reader of either EVS format needs an upgrade to replay history past the network's first opted-in config write, which a first `ur bridge block`, a first admin command's save on the stock daemon or a revocation of the block's signer can be as well as an ACL save (owner decision 141, amended 2026-11-20; owner decisions 719, 800).

**Authorization log** (D-TEAM-19). One linear, hash-chained log per network, on Community one per local store (Local stores; owner decision 816), orders bases and statements. Its position n, advancing on every entry, is the projection version everywhere, A_n its chain digest, and (n, A_n), the `AuthPin`, names a state for readers, gates, gkm, GenRotates, evs heads, tokens (`proj_v` = n), BridgeState and approvals.

```text
proj/<network_id>/<n>/_            entry n, n zero-padded to 20 digits; If-None-Match; immutable
projrows/<network_id>/<sha256>/_   a base's rows, content-addressed; If-None-Match (an equal object answers 200)
  where   the first metadata cluster, beside place/ (owner decision 145); api writes and then raises
          {acl_<networkId>}v (§8.9); api, evs and gkm read the cluster or the cache below; other gate
          services fetch from api
  local   on Community, the store's own proj/ and projrows/ under its holder's <state>/store/<network_id>/
          (§11.13.1), which its storage service alone writes and serves; no {acl_} key or gate cache exists
          for a Community network (Local stores; owner decision 816)
{acl_<networkId>}e                 the verified read cache (owner decision 136), in {acl_}v's hash tag
  holds   a hash: the newest base's position b, the tip m, the AuthEntry bytes by n of entries b..m (at most
          the newest 1,024), and the {acl_}v value it matches, rows staying on the cluster; 10 min TTL
  write   only api, never evs or gkm, in the one script that INCRs {acl_}v after each append: it adds the
          entry, raises m only upward, drops entries below a new base or past 1,024 and records the new
          {acl_}v
  read    api, evs and gkm use it only when it records {acl_}v's current value and holds every position
          they need (a hint's n, a token's proj_v, a request's pin), verifying each entry's chain from their
          own pin and its signatures as from proj/, and otherwise GET proj/; it decides nothing, so a stale
          or lost copy costs cluster reads only, and every reader refuses a lower n wherever it reads
A_n = SHA-256("urnetwork-sidecar-v1/auth-log" || u64be(n) || A_{n-1} || u32be(kind) || i64be(time_ms)
              || SHA-256(body))
```

```proto
// sidecar/protocol/bridge/auth.proto (§4.4; std and protobuf only), with StatementHeader, Genesis,
// MemberRevoke, SidecarRevoke and §8.8's Suspend, Unsuspend and GrantRevoke: what sidecar/device's posture
// verifies and applies (§17.8, §18.6); config.proto and acl.proto import it and never redeclare these
message AuthEntry {                  // the body of proj/<network_id>/<n>/_
  bytes  network_id = 1;
  uint64 n = 2;                      // the bootstrap base is 1; every entry adds one
  bytes  prev_chain = 3;             // A_{n-1}; A_0 = SHA-256(Signed Genesis)
  uint32 kind = 4;                   // 1 BASE, 2 STATEMENT, 3 TICK
  int64  time_ms = 5;                // the sequencer's clock when it sequenced the entry, api's or on
                                     // Community the store's holder's (server-asserted; owner decision 816)
  bytes  body = 6;                   // BASE: Signed ProjectionHeader; STATEMENT: one Signed statement;
                                     // TICK: ApiTick, unsigned
}
message AuthPin { uint64 version = 1; bytes chain = 2; }     // (n, A_n), 40 B
message ProjectionHeader {           // §6 Signed, purpose authority, by a config writer at S(n-1)
  bytes  network_id = 1;
  uint64 version = 2;                // this entry's n
  bytes  prev_chain = 3;             // A_{n-1}
  uint64 folded_through = 4;         // m <= n-1: the rows compile the config head, which holds every
                                     // statement and tick up to m; the statements and ticks among
                                     // m+1..n-1 re-apply on top, a BASE there skipped
  uint64 config_version = 5; bytes config_head_sha256 = 6;
  bytes  rows_sha256 = 7; uint32 rows_byte_count = 8;   // ProjectionRows, <= 4 MiB (§8.8)
  uint32 threshold = 9;
  bytes  tail_verdicts = 10;         // (owner decision 325) 2 bits per entry among
                                     // folded_through+1..version-1, in position order: entry
                                     // folded_through+1+j is bits 2j and 2j+1 of byte j/4, bit 0 the byte's
                                     // least significant; 0 refused or a BASE, 1 took effect, 2 took effect
                                     // and completed a proposal (an AuthorityProposal at k = 1 or the k-th
                                     // AuthorityCosign only), 3 never; exactly
                                     // ceil(2*(version-1-folded_through)/8) bytes, padding bits 0; empty
                                     // when nothing is unfolded
  repeated bytes shrunk_repo_ids = 11;  // (owner decision 315) the repos whose key holders this base's own
                                     // config head change shrinks (shrink, below), which the writer computes
                                     // from S(version-1) and S(version): 16-byte repo_ids of the rows, in
                                     // ascending byte order, none twice; empty for none
  uint32 auth_features = 12;         // the features on, from the base that turns team_roles on (§8), else 0
  ConfigShareRenewal share_renewal = 13;  // set by a base that renews one share's signer with nobody at the
                                     // device and changes nothing else (§17.9): {share_id = 1,
                                     // replaced_file_sha256 = 2}
}
message ProjectionRows {             // projrows/<network_id>/<rows_sha256>/_: a rows-only verifier's whole
                                     // state at folded_through; for the cascade a *_signer names a
                                     // sidecar_id, a recovery key's hash or a delegation_id, and a *_at is
                                     // the position n of the entry carrying the record
  repeated MemberRow members = 1;    // member_id, role, recovery_key_sha256 (the binding in effect, the
                                     // newest below, empty for none, as once a cascade voids it), bindings
                                     // newest first {key_sha256, signer, at, reason}, kept for the
                                     // membership's life
  repeated SidecarRow sidecars = 2;  // sidecar_id, admission_sha256 (ids; the genesis owner's row, which
                                     // base 1's compile writes, names SHA-256(Signed Genesis), as §10.4's
                                     // credential does; owner decision 320), admission_signers (each
                                     // counted one), admitted_at, confirm_signer and confirmed_at (its
                                     // newest AdmissionConfirm), owner_confirm_signer, owner_confirmed_at,
                                     // revoked_at, parked_at, sponsor, capabilities, delegation_id,
                                     // live_since (leaves), not_after (tombstones until then); 16-20 its
                                     // admission's identity_key_sha256, identity_alg, member_id, tag_ids
                                     // and ephemeral, about 80 B a sidecar; 21 confirmations, every
                                     // AdmissionConfirm and OwnerConfirm that took effect; 22 cascades
                                     // (spans; owner decision 330); 23 admitted_time_ms, the time_ms of the
                                     // entry its admission took effect at (the admitting entry's, the
                                     // completing cosign's or the tick's), set at apply and carried through
                                     // bases as admitted_at is, 0 for the Genesis's device (owner decision
                                     // 307)
  repeated DelegationRow delegations = 3;   // delegation_id, signer, at, tag atoms, not_after,
                                            // key_dropped_at (§10.5), ended_at and the admissions
                                            // it has made (7.9's delegation and scoped rows); 9-11 its
                                            // pubkey, reader_xwing_public_key and max_admits; 12-16 a
                                            // forwarding one's sidecar, host client id and key,
                                            // superseded_at and reader key digest (forwarding)
  repeated KeyRow registered_keys = 4;      // each KeyRegister's key_id, member_id, alg, public_key,
                                            // purpose, signer, at and not_after, with its KeyRevoke's
                                            // position: what the presence row reads
  bytes  acl = 5;                    // §8.8's AclRows (acl.proto), deterministically encoded, so this file
                                     // imports nothing, each EvsShare with its signer and at; with
                                     // AclRepo.holders_shrunk_at and its time (shrink, below);
                                     // sidecar/device's posture reads only its has_document (field 1)
  repeated TeamScopeRow team_scopes = 6;    // Team scopes in label order. A format-1 reader skips field 6.
  repeated ProposalRow proposals = 7;       // every AuthorityProposal open at folded_through, by proposal_id
                                            // (7.9's proposal row; owner decision 314)
  ProjectionSettings settings = 8;          // the ServiceSettings values a verifier judges by, self_admit
                                            // and scim_signer (owner decision 205)
  repeated RingRow ring = 9;                // the statements that took effect among the 4,096 entries
                                            // through folded_through, in position order, each the first
                                            // 16 B of its id with its position (replay, ids)
  repeated IndexerRow indexers = 10;        // each IndexerSet designation that holds, by (sidecar_id,
                                            // scope) (Indexers; owner decision 330)
  repeated RoleRightsRow role_rights = 12;  // each own role's rights and holders (7.5; owner decision 1286)
  repeated HostedMergeRow hosted_merges = 13;   // each store given over to the hosted store, by its Genesis
                                            // (IndexerSet.merge), kept for the network's life
  repeated RoleFollowRow role_follows = 14; // each role that follows a provider's group (7.5)
}
message ApiTick {                    // kind TICK: api's own facts, each checked by content
  repeated bytes reaped_sidecar_ids = 1;     // ephemeral admissions only (7.10); coalesced per minute
  repeated bytes activated_proposal_ids = 2; // recovery windows that ended (Recovery)
}
// The rows ProjectionRows holds, each field as its comment above describes it
message MemberRow {                  // for the membership's life
  bytes member_id = 1;
  MemberRole role = 2;
  bytes recovery_key_sha256 = 3;     // the binding in effect, the newest below; empty for none, as once a
                                     //   cascade voids it (owner decision 592)
  repeated RecoveryBindingRow bindings = 4;  // newest first
}
message RecoveryBindingRow {
  bytes key_sha256 = 1;
  bytes signer = 2;
  uint64 at = 3;
  RecoveryRebindReason reason = 4;   // unspecified for a RecoveryBind, which carries none
}
message SidecarRow {
  bytes sidecar_id = 1;
  bytes admission_sha256 = 2;
  repeated bytes admission_signers = 3;      // each counted one
  uint64 admitted_at = 4;
  bytes confirm_signer = 5;          // its newest AdmissionConfirm's
  uint64 confirmed_at = 6;
  bytes owner_confirm_signer = 7;    // its newest OwnerConfirm's
  uint64 owner_confirmed_at = 8;
  uint64 revoked_at = 9;
  uint64 parked_at = 10;
  bytes sponsor = 11;
  uint32 capabilities = 12;          // SidecarCapability bits
  bytes delegation_id = 13;
  uint64 live_since = 14;            // since which position it is live
  int64 not_after = 15;              // a revoked row stays a tombstone until then
  bytes identity_key_sha256 = 16;    // the key's hash: its admission's, or the Genesis's for the owner's first device
  string identity_alg = 17;
  bytes member_id = 18;              // an untagged admission's member; else tag_ids
  repeated bytes tag_ids = 19;
  bool ephemeral = 20;
  repeated ConfirmationRow confirmations = 21;   // in position order, for the sidecar's life
  repeated CascadeSpanRow cascades = 22;         // in position order (owner decision 330)
  int64 admitted_time_ms = 23;       // owner decision 307
  SidecarRevokeReason revoke_reason = 24;       // the strongest reason for a revocation (QD-1561)
                                                 //   Missing on an older revoked row, which cannot be lifted.
}
message ConfirmationRow {
  uint32 kind = 1;                   // 1 AdmissionConfirm, 2 OwnerConfirm, 3 an admission, by its signer, 4 the
                                     //   entry by which the store left the device (§11.13.1's store_removed)
  bytes signer = 2;
  uint64 at = 3;
  bool lifted_park = 4;              // the device was parked when it landed
}
message CascadeSpanRow {             // what the sidecar signed in [from, until) stays void until signed again
  uint64 from = 1;                   // since_n for the revoked sidecar, else the entry that pulled it into P
  uint64 until = 2;                  // the revocation's entry
}
message DelegationRow {
  bytes delegation_id = 1;
  bytes signer = 2;
  uint64 at = 3;
  repeated bytes tag_atoms = 4;
  int64 not_after = 5;
  uint64 key_dropped_at = 6;         // §10.5
  uint64 ended_at = 7;
  uint32 admissions = 8;             // counted in log order for its life
  bytes pubkey_sha256 = 9;          // §6.9's key hash. Find the whole key by delegation_id in Delegation (QD-1729)
  bytes reader_xwing_public_key = 10;  // empty on a forwarding Delegation's row, its digest in 16
  uint32 max_admits = 11;
  bytes forward_sidecar_id = 12;     // 12 to 16: a forwarding Delegation's alone (forwarding; owner decision 202)
  bytes host_client_id = 13;
  bytes host_client_public_key = 14;
  uint64 superseded_at = 15;         // the position of its signer's newer forwarding Delegation; 0 none
  bytes reader_key_sha256 = 16;      // SHA-256 of its reader key, which gkm holds (§10.6)
}
message KeyRow {                     // a KeyRegister, with its KeyRevoke's position
  bytes key_id = 1;
  bytes member_id = 2;
  KeyAlg alg = 3;
  bytes public_key = 4;
  KeyPurpose purpose = 5;
  bytes signer = 6;
  uint64 at = 7;
  int64 not_after = 8;
  uint64 revoked_at = 9;
}
message TeamScopeRow {               // §2.8 api-7, QD-059. Exactly one owner field is present.
  string label = 1;                  // the public Team scope label
  bytes member_id = 2;
  bytes tag_atom = 3;                // the opaque tag atom
}
message ProposalRow {                // an AuthorityProposal open at folded_through (proposal)
  bytes proposal_id = 1;
  uint32 statement_type = 2;
  bytes statement = 3;               // AuthorityProposal.statement, verbatim
  uint64 proposed_at = 4;
  int64 not_after_ms = 5;            // the proposal's own header's
  repeated ProposalSigner signers = 6;   // the proposer, then each counted cosign, in log order
  uint64 window_entry = 7;           // the entry of the newest recovery-key signature; 0 with none
  int64 window_time_ms = 8;          // that entry's time_ms
  uint32 kind = 9;                   // ProposalKind, fixed at the proposal's entry
}
message ProposalSigner { bytes signer = 1; uint64 at = 2; }
enum ProposalKind {                  // the self_admit row's two kinds
  PROPOSAL_KIND_UNSPECIFIED = 0; PROPOSAL_KIND_AUTHORITY = 1; PROPOSAL_KIND_RECOVERY_SCOPED = 2;
  reserved 3, 4;                     // the restored kinds, removed before the format froze (owner decision 592)
  PROPOSAL_KIND_ENCLAVE = 5;           // under enclaves, one cosign for a bit-3 SidecarAdmit (QD-1533)
}
message ProjectionSettings {         // owner decision 205
  uint32 self_admit = 1;             // SelfAdmitMode's value
  bytes scim_signer = 2;             // empty for none
  uint32 auth_features = 3;          // ServiceSettings.auth_features, which every reader holds at its base
                                     //   (owner decision 775)
  uint32 go_apps = 4;                // GoAppsMode's value
  uint32 direct_links = 5;           // DirectLinksMode's value
}
message RingRow { bytes statement_id = 1; uint64 n = 2; }   // a statement id's first 16 B, and its entry
message HostedMergeRow {             // a store given over to the hosted store (IndexerSet.merge), for the network's life
  bytes source_genesis_sha256 = 1;
  bytes sidecar_id = 2;              // the device, which signed it
  bytes migration_id = 3;
  uint64 at = 4;
  repeated HostedMergeWriterRow writers = 5;   // verbatim
  uint64 ended_at = 6;               // the retirement's entry; 0 while the designation stands
  bytes ended_by = 7;                // who signed it: the device itself, or an Owner's device that went on without it
  repeated HostedMergeRepoRow repos = 8;   // verbatim
}
message HostedMergeRepoRow { bytes repo_id = 1; bytes refs_sha256 = 2; bytes group_form_sha256 = 3; }
message HostedMergeWriterRow { bytes sidecar_id = 1; bytes identity_key_sha256 = 2; }
message IndexerRow {                 // a designation that holds (Indexers)
  bytes sidecar_id = 1;
  uint32 scope = 2;                  // IndexerScope's value
  bytes signer = 3;
  uint64 at = 4;
  bytes sealed_services = 5;         // IndexerSet.sealed_services, verbatim
  bytes nonce = 6;                   // the IndexerSet header's 16-byte nonce, copied at the fold (owner
                                     // decision 634)
  bool store = 7;                    // IndexerSet.store, so a rows-only reader knows the store indexer
                                     // (Indexers; owner decision 816)
  bytes enclave_id = 8;              // IndexerSet.enclave_id: a designation naming an enclave, sidecar_id empty
  int64 time_ms = 9;                 // the time_ms of the entry it took effect at, from which a Team's
                                     // reception counts; both empty or 0 on every other row
                                     // (DESIGN-COMPUTE.md §11.10; QD-1551)
  bool mail = 10;                    // the services came as sealed_mail_services (owner decision 1543)
}
```

```text
state      S(n) = the newest base b <= n, whose rows compile its config head, plus the STATEMENT and TICK
           entries among folded_through+1..b-1, re-applied in order by the verdicts b's tail_verdicts
           carries (a BASE there is skipped, its rows superseded by b's), and every entry b+1..n, in order: a
           verdict is judged once, at the entry's position, by the verifiers present there, and every later
           verifier takes it from the next base (owner decision 325); a config head takes effect only at the base
           that names it: readers show a newer one with no base as pending and alarm after 10 min, and any
           config writer may publish its base
statement  POST /network/config/delta {Signed}: api verifies it against S(tip) (header, type rules, the
           signer's authority; else 403 with the tip, and the signer re-evaluates), PUTs tip+1, and on 412
           re-verifies against the new tip and tries the next position; replies {n, A_n}; a retry of the same
           statement found among the last 4,096 entries returns that entry's {n, A_n}: the statement id
           (ids) is the retry identity
base       POST /network/config/projection {Signed ProjectionHeader, rows, config_pushes, genesis (version 1
           only; Bootstrap)}: accepted only if version = tip+1, prev_chain = A_tip, SHA-256(rows) =
           rows_sha256, config_version and folded_through are each at least the newest base's, folded_through
           is that base's own or at least that base's position, so no fold splits a tail, version - 1 -
           folded_through is at most 4,096 (the tail cap), its config head is that base's or a descendant
           (descent), its tail_verdicts covers exactly folded_through+1..version-1 and agrees with api's own
           verdict at each position, a 2 only on an AuthorityProposal or AuthorityCosign, else 403 with
           the reason
           (DESIGN-DETAILS.md section 5); api PUTs projrows, then the entry; if the tip moved, 409 {tip, A_tip}
           and the writer re-signs, re-compiling only when an intervening base moved the config head or the
           fold; folded_through may stay at its old m while m >= tip - 1,024, so the writer never re-compiles
           under a stream of statements
descent    api judges a base's head by descent only, from Signed EvsPush statements the writer supplies:
           records, signer roles and compile stay with readers; config_head_sha256 is C_v of the config repo's
           main ref at config_version (§11.8); config_pushes holds the Signed EvsPush of each version in (the
           previous base's config_version, config_version], oldest first, at most 4,096, and is empty when
           the version is unchanged, when config_head_sha256 must equal the previous base's; api walks forward
           from the previous base's config_head_sha256, for base 1 from C_0 = SHA-256("UR evs 1.0 ref" ||
           repo_id || ref_id) with Genesis's config_repo_id: each push names that repo, its base_version and
           base_chain equal the running (v, C), and C_v = SHA-256(C_{v-1} || push_id_v || SHA-256(Signed
           EvsPush_v)); a mismatch answers 403; the pushes are not stored, so the log's bytes do not change
tick       api appends ApiTick entries at most once a minute per network; it schedules each recovery
           activation by a run-once task per proposal and no periodic sweep: after each statement append, for
           each proposal whose window moved at that entry, RunOnce("config_log_activation", proposal_id) at
           its window time + 72 h, which checks the ProposalRow at the tip (still open, its kind, its counted
           signatures, its window time) and appends an ApiTick naming the activation, which every reader
           judges from the row (owner decision 314); on Community the store's holder appends them, each
           activation by its own run-once timer and each reap of an ephemeral admission whose client api's
           identity lookup (§5.15) shows gone, which it asks at most once a minute per such admission (Local
           stores; owner decision 816)
fold       once the oldest statement or tick past the newest base's folded_through is 1,024 positions behind
           the tip or 24 h old, a config writer saves a config head holding the statements, ticks and bases
           through the tip and publishes its base, at its next start if it was offline, after a random 0-10 min
           delay that another base cancels; so while any config writer runs, the unfolded tail stays within
           about 1,024 entries or a day, bounding re-application, {acl_}e's window and devices' kept tails
           (about two such spans); a base leaves at most 4,096 entries unfolded (base), so a writer behind
           that, after an outage, folds through the tip before it publishes, and a writer never folds part of
           the previous base's tail: it folds through the tip, or keeps the fold where it was for a policy-only
           base (DESIGN-DETAILS.md section 5); a writer that publishes a base while a bridge statement is
           unfolded folds through its tip (owner decision 473); a bridge body sealed to a generation that does
           not form stops a fold until it is UnformedVoidWait old, and a fold stops only at or above the
           previous base, so it waits for every such body under that base (§17.8; owner decision 478)
limits     per network, api takes at most 60 statements a minute in bursts to 600 and 2,000 a day (20,000 on
           Team), and one base a minute and 200 a day (pro.yml, §20.4), counted in Redis {acl_<networkId>}q
           (TTL 25 h), answering 429 {retry_after_ms} beyond them, a device whose base is refused so waiting that
           long and trying again by itself; revocations of every kind, Suspend,
           BridgeWithdraw and RecoveryVeto are exempt, but one whose subject is already so, with no stronger
           reason (compromise over lost or removed, any of the three over unpaired, unpaired over reaped
           (QD-1561), a since_n over none, or an earlier since_n), answers with that entry's
           {n, A_n}; ticks and reseed uploads do not count; so each network's share of §11.13's P0 proj/ and
           projrows/ writes stays bounded, revocations' by the subjects its admissions create, though no
           cluster's sum is (owner decision 186), api reporting their bytes to the governor (§11.13); a
           Community store's holder takes the same limits for its log, reading them from GET
           /sidecar/limits as every local pre-check does (§20.7's QuotaLimits) and counting them in its
           memory, its own disk bearing the writes (Local stores; owner decision 816)
uncertain  on a timeout or lost response, GET the position tried: the same body is success, another a loss
           (retry at the next position), 404 repeats the PUT
apply(e)   every admitted sidecar: e.n = my.n + 1 and e.prev_chain = my.A, else FORK: alarm, stop sealing
           (§6.4), keep the evidence; a fork stops the log, and a start's fork too, a new device's walk from
           1, a joining device's full pass or a far-behind restart at the newest base: the client holds it
           beside its logs, publishing nothing, its waits return it, its follows stop at it and head_alarm is
           raised once, never a silent restart; a refused run, a page below the pin or a withheld head still
           starts again at the next follow, and the fork is held in memory, so a process restart walks again
           (owner decision 697)
  BASE       the signer is a config writer at S(my.n); config_version and folded_through are each at least the
             previous base's, folded_through is the previous base's own or at least its position, and n - 1 -
             folded_through is at most 4,096 (base), its config head being that base's or a descendant, so no
             base rolls back policy; the config head chains to genesis through config writers and holds, as
             records, exactly the log's statements and ticks in (the previous base's folded_through,
             folded_through], each by id with the position of the entry that carried it (a tick by its
             position), and the BASE entries there, each with its Signed ProjectionHeader as its body, which
             compile ignores and this check compares like any record, so the chain A_1..A_folded_through is a
             function of the genesis and the head (owner decision 262);
             the rows' part that the log gives, and the number of signatures, are the log's own (What a base
             must hold, below);
             SHA-256(compile(config head)) = rows_sha256; then the STATEMENT and TICK entries among
             folded_through+1..n-1 re-apply in order by the verdicts the base carries (verdicts), a BASE among
             them skipped, its rows superseded by this base's, a 2 applying the proposed statement with its
             row's signers, each keeping the verdict it got at its own position, so a later authority change
             never undoes an earlier revocation, while effects that depend on rows, such as a GrantActivate
             whose rule the new config head deleted, follow the new rows, the same for every reader; a
             re-applied effect reads only the statement's body and the rows being rebuilt, never what the
             check found at the entry's own position, so the row signer, lifted_park, live_since,
             key_dropped_at and holders_shrunk_at are recomputed on the rebuilt state, which every verifier
             holds alike (DESIGN-DETAILS.md section 5); sidecar/device's posture checks only the signature,
             prev_chain, rows_sha256 and the two versions
    verdicts (owner decision 325) the base's tail_verdicts carry those verdicts: a reader that judged the tail
             compares the bits with its own, a BASE among them 0, and forks on a difference, as on a 2 at an
             entry that is no AuthorityProposal or AuthorityCosign, a 3 or a bitmap of the wrong length, each
             of which api answers with 403 (DESIGN-DETAILS.md section 5); a new device and a rows-only verifier
             re-apply the tail by the bits and never re-judge it, so a tail statement whose rule reads what the
             base's head changed, or whose at lies below what the new device holds, gets the verdict the
             long-running readers gave it
    ledger   (owner decision 473) a reader that opened the bridge statements folded since the previous base
             checks that the head's bridge ledger (§17.8) equals the fold of the previous head's ledger and
             those statements by the verdicts it judged them, and forks on a difference; a device that starts
             at this base takes the ledger as it takes the rows
    renewal  a base with share_renewal keeps folded_through and rows_sha256 of the base before and shrinks
             nothing, or every verifier refuses it, api and the gates included; a reader that opens the head
             holds it to the renewal's rules (§17.9) and forks on any other difference
    shrunk   (owner decision 315) a verifier present at n-1 recomputes shrunk_repo_ids and forks on a
             difference, and one that starts at this base takes it, so every verifier sets
             AclRepo.holders_shrunk_at = n for exactly those repos (shrink)
    anchor   (owner decision 318) a reader that starts at a base b judges the head b names by descent, as api
             does: the chain must run from C_0 to C_v, and each push's signature must verify under an identity
             key b's rows with its tail re-applied admit (owner decision 695); the writer role at each push's
             own pin, for which the reader holds no state, is left unjudged, and a push whose signer b's rows
             no longer admit is unjudgeable and withholds the head; every push after the anchor is judged in
             full at its own pin, and the anchor's cost stays bounded by the head, not the log; accepted: a
             config writer removed before b, whose identity b still admits, could have a past push taken as a
             writer's, inside a head that b's signer, a config writer at b, signed for, and bound by the
             compile check from the next base on; a device following in order whose head pins before its
             window withholds and re-anchors so; b's rows themselves are to be checked too, by a replay of
             the head's records (A base with no log before it, below; owner decision 1174)
    no key   (owner decision 319) while a device holds no generation of the config repo, its follower applies
             bases as sidecar/device's posture does and hands its key client those states, which serve only
             to take its delivery of the config repo's key (KF2) and to open the config repo's generation
             keys; nothing else acts on them, no seal, commit, rotation or admission, until the
             follower stands; once it holds the key it re-reads every base it applied rows-only, from its
             anchor, judging each head in full, and stands only when that pass agrees, a head that fails
             withholding as ever; the network's first device and a device restarting with its keys keep the
             full check from the start, but where a device lost its kept log and a head is sealed under a
             generation newer than any it holds, it takes that generation as a device with none does, and
             then stands on the same full pass alone; and a device that stands, whose ReaderKey gkm did not
             serve while the config key changed (off for longer than a ReaderKey lives, or after a site loss),
             reads the bases past its own rows-only for that key's late delivery, signed at a state past its
             own, and goes on from where it stands once it holds the key
    follower (owner decision 317) ur daemon runs one config follower per network it hosts, the device's one
             judge of this log: its projection reader over that Sidecar's api, on Community over its current
             store's holder, and while a migration moves its old store, over that one's too until it ends
             (Local stores; owner decision 816), the config repo's head reader
             through evs (the file-mode read of main at a ref version, every path of the head, checked
             against C_v on the ref's chain through config writers' pushes, §11.8), which keeps a head's files
             on disk and reads one only when asked for, a head and its cache holding names, sizes and hashes
             alone, with no limit per file (owner decision 815), its authlog/ store and
             gkm's keys; components, the bridge among them, read through it and build no follower of their
             own, and until the head reader and the network's evs and gkm clients are composed the follower
             withholds every base; it reads the log at its start, at each team hint or resync (§6.8, whose
             pages stand in for hints where a browser's socket is refused) and hourly, a failed read tried
             again after a wait that doubles
  STATEMENT  its header, its type's signer rule and 7.9's presence row at S(my.n); apply
  TICK       every reaped id is an ephemeral admission (7.7); every activated proposal meets the window
  my.(n, A) := (e.n, A_n)
keys       rows and pins hold a signing key's hash (§6.9), and the whole key, 1,984 B, is kept once: in the admission
           that named it, and by hash at keys/<hex hash> in the config repo, which the admitting device writes with
           the statement; a reader that meets a signer it has no key for reads that file, or asks api's
           GET /sidecar/signing-key/<hex hash>, which answers the bytes of an admitted key, and refuses bytes whose
           hash differs; readers keep the keys they have used (owner decision 821; D-TEAM-44). On a Community network
           the holder of the log answers that route from its own log (routes, 11.13.1's caller rows). Where the
           source of an admitted signer's key does not answer, the entry gets no verdict: the reader stops before it
           and reads it again, since the readers that hold the key judge it. authlog/ keeps the keys its entries
           were signed with, so a restart judges those with no look-up, its store away or not
retain     A_k for every k from api's retention point (below) on, and each base's (n, A_n) for 30 days, 40 B
           each; the previous and current bases' rows; the ring, the first 16 B of the id of each statement
           that took effect among the last 4,096 entries (64 KiB at most; ids); every sidecar, phones, page
           Workers and agents included, its newest entries' verbatim
           bytes up to a HeadCheckProof's 1 MiB (bases as headers, §6.5) and, while it sends proven, the
           proof it verified, so any holder or relayer answers §6.4's HeadCheckProofRequest; member devices on
           §18.4's desktop and CLI hosts (ur daemon) also every entry's verbatim bytes from that point, for a
           site loss or, on Community, a store's restore (Local stores), about two fold spans (fold); a
           reader that cannot fetch an entry it has proof of treats itself as withheld; a reader whose pin
           falls below the retention point restarts at the newest base
           and links its last pin to the retained run, through the head's records where no pin it holds
           reaches the run (DESIGN-DETAILS.md section 5), and what follows its log on the device, the
           rules and the alarms among it, takes the state it starts again at then, not at the next entry
check      readers pin (n, A_n) for §6's HeadCheck, which any admitted reader, agents included, may witness;
           unwitnessed, writers in shared groups alarm at 24 h and stop at witness_bound_hours, though
           rotations and revocations, a RecoveryRebind with reason compromise among them, never stop
           (I-16; D-TRUST-10, owner decision 129)
users      the exchange, §8's gates, §10's reader sets, api-10's approvals (§16.6); on Community the store's
           holder and the network's devices alone, no gate reading it (§8.10; owner decision 816)
retention  api keeps entries from the retention point, min(the previous base, the newest base's folded_through
           + 1), on for the network's life, deleting older entries, never entry 0, and rows no retained base
           names, 30 days after the newer base (owner decisions 1174, 1593; A base with
           no log before it, below); a new device starts at the newest base b, verifying its
           signature, b's signer a config writer at S(b-1) as the device rebuilds it, b's rows with the tail
           folded_through+1..b-1 re-applied by b's verdicts at entry b-1's time, a dry run as api's check is,
           or the genesis state when no base precedes b, so only the genesis owner's device signs a first
           base, and its identity key there verifying b's signature, S(b) itself built as before, so a
           reader starting at b takes exactly the bases a long-running reader takes (owner decision 695), and its
           config head's chain to genesis, not the pruned entries, whose chain it recomputes from the head's
           records, bases included (owner decision 262), chains A_k back from b's prev_chain through
           the kept entries to the retention point, so it judges every later at as long-running readers do,
           takes the verdict of each entry among folded_through+1..b-1 from b's tail_verdicts and re-applies
           them as S(b) says, judging nothing before b+1 (owner decision 325); it holds the replay ring from
           b's rows and the tail's applied ids, and a full reader requires the chain it recomputes from the
           genesis through the head's records, bases included, to reach entry r's prev_chain, r the retention
           point (DESIGN-DETAILS.md section 5)
site loss  (§19.10) the log comes back from devices, never re-sequenced, while sidecar.yml's reseed is true
  upload     POST /network/config/reseed {genesis, entries, rows of their bases, pins, config_pushes} from
             member devices other than read_only ones, whose code the server serves: the Signed Genesis, the
             verbatim run a device keeps (retain), or a phone's (k, A_k) pins; api checks the prev_chain
             links, every base's and statement's signature, each signer rule from the run's first base on, and
             agreement with the restored network_acl_head's (n, A_n) (§8.17); no network that row names takes
             a new base 1, and entry 0's bytes come back from devices under adopt's two-member rule
  held       (owner decisions 136, 312) api keeps the uploads in the Redis soft-state family
             {acl_<networkId>}r: one hash field per uploading sidecar holding its newest upload, the key's ttl
             a settings field, 24 h by default, and a resumed marker field set when the network's resume base
             lands; devices send their uploads again until their network resumes, so uploads that reach
             different api instances adopt, and re-seed mode (7.8) ends per network at the marker
  adopt      api adopts entries in position order from the oldest that devices of two members hold, each on
             its predecessor's digest once devices of two members hold its own, by bytes or pin (one member's
             where the run's base admits uploading devices, member devices that are not read_only, of one
             member only), so no lone compromised device fills a position with a forged TICK, a reordered
             statement or one it signs; where no bytes reach two members, the log stops before that position;
             a later adopted base's tail_verdicts must equal api's own verdicts on the adopted run, else the
             run stops before that base (DESIGN-DETAILS.md section 5)
  resume     an admin's device re-seeds the config repo and publishes a base at tip+1 over it; api first
             checks the newest adopted base by descent: the reseed's config_pushes run from version 1 to the
             re-seeded head, and api discards the adopted run unless that base's (config_version,
             config_head_sha256) lies on the walk from C_0 (descent); then api appends and re-derives its
             ticks, and signers re-submit statements no adopted entry holds, re-signed if expired
  after      positions and digests resume unchanged, so readers apply them without a FORK; an entry's time
             is api's own unless two members' devices forged it, and a forged activation raises
             recovery_unseen (Recovery's time row); a device whose tail passes the stop sees a FORK and keeps
             the evidence (I-16)
  local      (owner decision 816) no URnetwork site holds a Community log; a store restored from an export
             (§11.13.1) takes the export's entries and, before it appends, adopts devices' retained entries
             past the export's tip by the upload and adopt rows above, its new holder playing api and reseed
             mode needing no sidecar.yml switch, so a newer device's tail continues the log (Local stores)
```

```text
shrink    entry n shrinks repo R if KeyHolders(R, n-1, t_n) is not a subset of KeyHolders(R, n, t_n) (§10.5),
          t_n its time_ms, or if it retires a holder of R's key for compromise (a SidecarRevoke or
          RecoveryRebind with reason compromise, or a DelegationRevoke with since_n > 0, signed for a
          leaked bundle), though the holder's identity may stay; identity
          (R, n, A_n); rows carry AclRepo.holders_shrunk_at, the newest such n, and its time,
          holders_shrunk_time_ms, which writers compile into bases and readers, api, evs and gkm advance per
          entry; a base is such an entry for the repos its shrunk_repo_ids lists, those whose holders its own
          config head change shrinks, so a new device or cold gate that starts there learns them (apply's
          shrunk row); entry n also shrinks R when it drops a holder of KeyHolders(R, n-1, t_s) from
          KeyHolders(R, n, t_s), t_s being R's holders_shrunk_time_ms: the time_ms of the entry at R's
          holders_shrunk_at, or of R's RepoCreate's entry while that is 0, which ACL's fold sets at the
          RepoCreate and each shrink sets with holders_shrunk_at, the config repo's own row, which no entry
          makes, reading the Genesis's time_ms until its first shrink writes both; so every verifier, a new
          device, a cold gate and api after a reload included, computes this comparison exactly at t_s from
          the rows, with no entry the log has dropped (owner decision 557); every generation the gate still
          passes was formed at or after t_s, and a holder only leaves as t grows, so a removal of a holder
          whose access had already ended by time (a RepoRevoke or GrantRevoke of a lapsed grant, a
          SidecarRevoke of an agent past its not_after, or a base that drops it) raises holders_shrunk_at, the
          gate keeps refusing the generation the expiry closed and the rotation is asked; an expiry moved
          earlier with both ends after R's last shrink stays open, for the review phase (owner decision 315)
expiry    an authorization expiry: a holder whose RepoGrant or requested grant expires, or whose SidecarAdmit
          (an uncovered agent's) or Delegation not_after passes, at T_e, leaves at T_e with no entry; identity
          (R, T_e); a covered agent's own not_after drops no holder where it is covered: an ephemeral one
          ends as its reap would, and the scoped rule refuses a non-ephemeral one's before its Delegation's;
          like a shrink, it makes the covering generation cause REMOVE (§10.9) and is due a path epoch within
          24 h (§11.6); a ReaderKey's lapse is none: it stops deliveries to that key until the sidecar
          publishes a new one, not authorization, so it closes no gate (§10.5)
coverage  generation g of R, whose GenRotate carries auth pin (n_g, A_g) and time t_g, covers a shrink at n_r
          iff n_g >= n_r and A_g lies on the verifier's chain, and an expiry at T_e iff t_g >= T_e; §10.6's
          write gate requires a write's generation to cover both, and §11.8 enforces it at each ref's head CAS
tokens    evs and gkm honor a capability for R only while its subject holds that right on R in their newest
          verified state, besides rev/ objects: r while it reads R, rw and admin while it writes R, and
          deposit while §8 gives it deposit on R, its write where R takes deposits included (§8.4's readings;
          owner decision 688), or it reads an owner-bound R it does not write (§16.8's receipts), by a cached
          per-repo bitset of those three rights; the deposit bit is computed as the exchange computes its
          deposit scope, and gkm's drop-key route takes the same check, though the key it serves is public; so
          a subject that a group edit, a Suspend or a revoked or expired deposit grant drops loses scope within
          §8.9's 5 s, not the token's 15 min
```

**What a base must hold.** A base's rows say what the log gives at its fold: members and roles, devices, delegations, registered keys, open proposals, designations, the ring and tag claims. The number of signatures that counts after it is the log's too: 0 and 1 are the same with at most two Owners and Admins, 0 and 2 from three on. A base that revokes a device by its rows alone is refused as well, so the config repo's holders shrink only by the log's own entries.
- *api* compares them with its own log, refuses a base that says something else, and names the device that signed it.
- *A device that follows the log* compares them too, whether it opens the head or not. It stops there as at a FORK, and its `head_alarm` carries the `sidecar_id` of the signer.
- *The stop outlives a restart.* The refused base is never stored. `authlog/` keeps its position, chain, signer and reason, and as long as it does, the rows of the base before, on a phone too. A start that could only begin past the refused base stops there. The refusal ends once the log holds another entry at that position, or a release that judges the base otherwise takes it.
- *While it is stopped* the device publishes no base and no config, admits and approves nobody, signs nothing else that gives a right, and sends no late key. Revocations and rotations go on, and so do a recovery's veto, the withdrawal of a public name, a rebind for a compromise, and proposals and cosigns of any of these (owner decision 129). So whoever signed the base can't keep an Owner from removing them.
- *A device that joins a network store* compares every base with the log it replays from entry 1. Where the log's old entries are gone, it takes the newest base of the first page as it finds it, if the Genesis owner's device or a device whose key it knows signed it, and compares every later one. Where nothing is newer than the position asked for, api and a store answer a page without entries and without a tip. A joining device takes that for the log's end, so a second look at a log that stood still says what became of its request.
- *A log that already holds such a base* stays stopped, for api as well: nothing takes the base out. So api gets the check first, then the apps.

**A base with no log before it (owner decisions 1174 and 1593).** A new device starts at a base, and so does one that was away for longer than entries are kept. Neither has the log to compare the base with. If it checked only that the chain from the genesis runs through the config head's records to that base, and took the rows as they are, it could take a base that a device following the log refuses: one config writer's device, together with whoever serves the log, can show it other members, roles and devices. So every program of this release reads a log through `SidecarConfigFollower` and `NewConfigClient`, and a first base that isn't the log's own is refused. Two readers take a base as found: the iOS extension's forwarder, whose app checks at its next start, and rows-only lists, which decide nothing. `sidecarrestore` names a cut log as not checked.

The records hold every entry whole, from entry 1 on. So a full reader that starts at a base b which it hasn't checked before will replay the records of b's config head from the genesis, and after them the entries it holds up to b-1, by the statement rows' own rules above. It refuses b, as a fork that names b's signer, unless:
1. the signer of every base on the way, and b's own, was a config writer at the position before that base;
2. b's rows hold what the replay gives at b's fold: members and roles, devices, delegations, registered keys, proposals, designations, the ring, tag claims, suspensions, repos with their access logs and an audit's opt-in;
3. the number of signatures that counts after b is the replay's;
4. b's `tail_verdicts` are the replay's verdicts; and
5. the ServiceSettings and VersioningRules in b's config head are signed by a device that could sign them at some base up to b, as a device that follows the log asks at the base whose head first holds them.

*Checked before* goes by the base, never by the config head it names: b lies at or before the newest pin of a log that this device published as a full reader. A rows-only pass checks nothing in this sense. So a phone that starts again at a base it has checked replays nothing.

The records leave one thing out: each earlier base's settings and policy. Some verdicts depend on them:

| The log alone gives it, so it is checked exactly | A setting or the policy of that time decided too |
|---|---|
| Members and roles, given or changed; suspensions and an owner's confirmations; an audit's opt-in and its end | A person outside the AdminSet admitting their own next device, also with their recovery key (`self_admit`) |
| The AdminSet, k of n, proposals and cosigns | A removal by the directory's device (`scim_signer`) |
| The devices of Owners and Admins, and any device that an Owner's, Admin's or IT admin's device admits | Admissions, revocations and Delegations by a tag's owner, and the direct-admission list |
| Every revocation by one of them, by the device's own member or for a compromise | Enclaves, their keys and their egress (the feature bits) |
| Recovery bindings, their windows and vetoes | A repo that an agent creates, which needs a rule of the policy |
| Shares and access logs of repos | When a repo last lost a holder (`holders_shrunk_at`), a grant's activation and the bridge ledger, which the replay doesn't judge |

For the right column b's rows decide whether the statement took effect, and for b's tail its `tail_verdicts` do. Every other part of the statement's rule must hold.
- **The limit, accepted.** A false base can make such a statement count or not count. It can't make a member, a role, an Owner's or Admin's device or a config writer that the log didn't give.
- **Who sees it.** The device that found such statements lists them in `ur doctor`, and in the Team's audit list for whoever may open that list: which statement, which base, and who signed the base. It lists those that b says did not take effect, and those that did although b's own settings and policy would refuse them, except a repo that an agent created. No alarm is raised and no start is refused for them.
- **When it refuses**, the device doesn't start there and keeps no state from the base. It says that this network's log doesn't hold what its first base claims, and names the device that signed it.
- **An older signed record** can come back: the log doesn't say which settings a head held, so a false base can carry a ServiceSettings that an admin signed once and another replaced since. It can't carry one that no admin signed.
- **Who pushed is another question.** The rule judges who signed the bases, not who pushed to the config repo. What the `anchor` row accepts stays accepted.
- **Where it can't run.** The iOS VPN extension's own forwarder reads the head, but its memory doesn't allow a second state. Alone, with the app closed for longer than entries are kept, it takes the base as it finds it. The app checks the base at its next start; when it refuses it, the extension drops its state and its stored log.
- **After a site loss** api adopts what devices still hold, so its log can start at a base too. The same check covers that.
- **Old entries stay until then.** api's retention pass is off by default until every released app, `ur` and the local service have this check. No program runs the pass at a store's holder yet, and it waits for the same check.

**Local stores** (owner decision 816; D-TEAM-34 to D-TEAM-39, D-TEAM-41, D-TEAM-42). On Community every config repo and authorization log lives in a local store (§11.13.1), and that store's holder, the device whose storage service holds it, plays every role this subsection gives api, with api's checks, bodies, codes, limits, ticks, retention and replay rules, its own clock giving entries' times; the storage service is evs's own code on a local backend, keyless as evs is (I-1), so the holder's device reads only what its own admission opens. Positions and digests are never re-sequenced: a log moves between holders only whole, at a handoff, and readers judge every entry as they judge api's; compute plans and Team keep api as written, and Team stays hosted. With no store indexer the person's devices reach one another by pairing them, two at a time, each island admitting the other device by its own signature for reach alone, never its storage, once the person has compared their pairing number on both (pair; owner decision 816's answer 19).

```text
island     with no store indexer, each untagged member device holds its island: its own Genesis, config repo,
           log, keys and repos (Bootstrap's local row), its storage service verifying and sequencing that log;
           it serves its own device and the tagged and ephemeral sidecars its config admits, which reach it
           over the device's evs/store socket while that device runs (§9), and gives another member device only
           the pairing route and, to one it is paired with, that route's paired forms and a receiver's remote
           mail (routes, pair), so each device sees only its own island's storage
network    the network store's holder is its store indexer (Indexers), which serves every sidecar the store's
           config admits; the designating device's island becomes it in place, held there until the indexer takes it over by
           a handoff (§11.13.1), keeping its Genesis, its
           pairings retiring there (retire)
discover   api keeps no row of a Community network's stores (owner decision 816's answer 23): a device finds a
           holder in §9.6's listeners list, which names every client of the network listening on evs/store,
           each with its mark, network or island, and the SHA-256 of its store's Signed Genesis, both under the
           listener's signed claim; the list is live, so a holder that is offline is not in it, and only the
           network's own clients read it; it is routing metadata, never policy or the membership graph, and a
           device acts on an entry only once its admission there and the store's signed designation verify
           (join), or once the person has compared the pairing number with that entry's device (pair)
routes     a holder answers 7.9's log routes, GET and POST /network/config/projection, POST
           /network/config/delta and GET /sidecar/signing-key/<hex hash>, on its evs/store socket beside evs's and gkm's (§10.5, §11.13.1), with api's
           bodies and codes; its caller is the socket's peer sidecar, judged against the store's config, not a
           token: an admitted one reaches every route its rights allow, and any other client of the network,
           whose dial names this holder (§9.4's plain evs/store), only the log's routes and its own member's
           recovery wraps, as api and gkm answer an unadmitted client (Recovery's before row; §6.4's identity
           check), save that an island's holder gives another member device only the pairing route, POST
           /evs/v1/store/pair, its offer, confirm and cancel forms only while its person has pairing open on
           it, and a device it is paired with only that route's unpair and reach forms and, where the island's
           device is the network's mail receiver, its remote mail routes (§15.4's D-MAIL-22), never evs's,
           gkm's or the log's (pair; §8's D-ACL-27 to D-ACL-29)
join       a device the network's current store does not admit (an island's device once a network store exists,
           a new device, a recovering one) learns of that store, its holder and its Genesis's SHA-256 from the
           listeners list's entry marked network (discover), and joins it by an ordinary admission there before
           anything of its own moves, never on its island's or the list's word: it dials that holder's
           evs/store for the pre-admission routes (routes, above), reads the store's Signed Genesis and log and
           holds the Genesis to the entry's hash; the migration wizard, before it shows what moves, has the
           person compare, on it and on a device of the destination store (the person's consented one, or a tag
           owner's for a tagged sidecar), the safety number over that Genesis and the joining device's identity
           key (§5.6's safety row), the comparison also choosing where the list shows more than one network
           entry; the store's device then signs the admission and delivers the joiner's first config key
           (§10.5's late delivery), and only then does the island move; a device paired with the designating
           device joins with no second comparison, the pairing having already verified its identity key against
           the designating device's, which signs the store's Genesis and its admissions, and that device admits
           it fully in place of its bit-5 admission, as a tag change re-admits (retire), while every other
           device, one paired only with another island's device included, compares as above; a code-only
           recovering device reads the store and its recovery wraps the same way and admits itself by its
           recovery key (Recovery); an agent's bundle names its store's holder (7.8), and the network entry
           whose log chains to the bundle's Genesis and holds its head is the one its key names: the agent
           admits itself there with its bundle and joins with no comparison, the anchor standing in for the
           safety number, while an invite's anchor and any other entry change nothing; a device that finds a
           network store at its first use joins it so, and one that finds none bootstraps an island
pair       with no store indexer two untagged member devices whose islands differ pair directly, each island
           admitting the other device for reach alone (owner decision 816's answer 19; D-TEAM-41, D-TEAM-42),
           browser devices, the page Worker and the extension, pairing with none (§18's D-SDK-40; Later:
           DESIGN-DEFER.md's sdk-browser-island-pairing entry): the person opens pairing on both, ur pair add
           on a daemon's /dev/tty or the apps' pairing screen, never through MCP (§5.8's storage.pair); one
           device lists evs/store's entries marked island (discover), the person picks the other by its client
           name, and it dials that device's evs/store for the pairing route, POST /evs/v1/store/pair {offer |
           confirm | cancel}, which the other answers with its own state, offered, confirming, confirmed or
           cancelled, while its pairing is open, refusing a client api lists as tagged, which api's word can
           only narrow; both show one pairing number made from the network's id and the two identity key hashes as
           the stream's Hello verified them (§5.6's pairing row; §5.5's binding), and the person compares it on
           both; each device, on a match its person confirms there, on a computer with its own unlock (§5.6;
           owner decision 1489), signs in its own island a SidecarAdmit of
           the other device under the member with capability bit 5, paired, by its own authority (an Owner's
           device, k = 1) and on no server's word, the comparison being the only trust step, and files it once
           the other's request or answer says confirmed too, a mismatch on either cancelling both and an answer
           never confirmed admitting nothing; a device whose own admission never landed, or that lost the answer
           or stopped once it had told the other that its person confirmed, takes back what the other may have
           recorded alone, by the route's unfiled form, again until the other takes it, and stays listed
           meanwhile for the unpair form of one that ended its side first, while the other, with a later
           pairing of the two under way, takes no such form and asks for it again until that one is confirmed,
           cancelled or past its window, so that the end of one attempt never ends the next; a bit-5 admission
           is for reach alone:
           readers take its device as
           the member's device for reach rules alone, dial, route, ssh and listener: rules and a remote
           Harness's attach (§8's D-ACL-29), and for nothing else, no kind default, grant, share, deposit, key,
           config read, signature or count toward k of n, so the island delivers it no key and it reads none of
           the island's storage or config, each device seeing only its own storage; each device takes from the
           other only what reach needs, by the pairing route's reach form: its derived address with its
           derivation's i, the subnet routes it serves the asker, and, for each blinded name it listens on that
           its island's policy lets the asker dial, that name with its token path (§9.9), never K_sock, the
           config or the policy, listed services' entries and badges coming by the live LISTENERS ask, the
           device's own evaluation (DESIGN-COMPUTE.md §26.8); the answer also carries the address, i and routes,
           never a socket or a token path, as a PairedReach the answering device signed for the asker (below),
           which the asker's VPN component checks, since the stream that proved the answer ends in the app; and
           the confirm and reach forms and their answers carry each device's PairedSshKey for the other, the key
           a Harness attach between the two is held to (below); the paired device then reaches that device's
           listed services and maps at its address (§17.4, §17.8), those routes through it, those sockets and
           its Harness, under that island's policy, which that device's hooks and admission enforce, and where
           that device is the network's mail receiver its remote mail service, a service call, the paired
           device reading no repo itself (§15.4's D-MAIL-22; answer 25); the paired device's own island's other
           sidecars stay unadmitted there, but for §8's D-ACL-28, and so do the other island's other sidecars
           for it; pairing is pairwise, a third device pairing with each device it should reach
unpair     either device ends a pairing by a SidecarRevoke{reason: unpaired} of the other in its own island,
           signed as any revocation of a member device is, which revokes that bit-5 admission alone: readers
           take it as removed, though it rotates nothing, the device having held no key there (§10.8), the
           unpairing device removes nothing at api, which refuses remove-client with an unpaired statement, and
           the other stays a client of the network with its own island; the unpairing device then hands the
           other that Signed revocation over the other's evs/store, where its own bit-5 admission still stands,
           by the pairing route's unpair form, retrying until it lands, and the other, verifying it under the
           first device's identity key, refuses the first device locally at once, which needs no signature,
           and files its own unpaired revocation of the first device in its own island at its person's
           answer to the notice (QD-1577), so one confirmation ends both directions; a later pairing's bit-5
           admission of the same device lifts an unpaired revocation, and one for any other reason never,
           rows-only readers telling the reason by SidecarRow's revoke_reason (QD-1561). Only the same key
           may start a fresh two-party comparison after the unpairing is complete. A missing or stronger
           reason keeps the device revoked (QD-2028). Revoking a
           paired device itself, lost or compromised, is a separate act, a lost, removed or compromise
           revocation that removes its client at api with the statement as 7.10 says
retire     a bit-5 admission grants reach only while its store is an island, a Community store with no standing
           IndexerSet.store, so a store indexer's designation retires the pairings: in the designating device's
           island, which becomes the network store, its bit-5 admissions grant nothing from the designation on,
           and every device, a paired one included, joins the network store through the migration's admission
           step (join), its full admission there replacing its standing bit-5 one under the same identity key.
           At the signed admission pin and when the log judges the admission, direct or proposed, the
           same pairing and identity must stand and the effective network store must have the same
           holder, designation position and nonce. An absent or off-chain pin, a pin before the current
           base or either state unproved refuses the replacement. A new designation even of the same
           holder takes a fresh admission. Historical replay keeps the original verdict (QD-2048).
           Only at the designated network store may a verified untagged client proving that same key read
           the config projection for the join and file its own signed full admission. The route checks
           the current designation, identity and admission again. This grants no other log access, recovery,
           EVS, GKM, reach, remote mail, pairing or hosted access (QD-2028). Each other island's pairings end with
           its migration, the island going with them, and its merge lists none of the member devices it was
           paired with for re-admission, since each joins itself (merge); no device pairs while its network has
           a network store, and an upgrade's hosted store takes no bit-5 admission as granting anything
handoff    a migration that moves a whole store (§11.12: a designation's seeding, a store's move or removal,
           an upgrade's first migration, a downgrade, a renewal's return within its grace) hands its log over
           first and unbroken: the source's holder keeps sequencing until the destination holds every entry
           from the retention point, then stops at its tip, answering each later append 409 local_store_moved
           with the destination's sidecar_id, and the destination, api by adoption for the hosted store
           (upgrade, below), verifies the log and sequences from tip+1; between devices the destination reads and
           checks the whole log itself and writes it as arriving, which serves reads and answers an append 503
           unavailable, then asks the source's holder to stop at exactly that tip, POST /network/config/handoff
           {tip}: 409 config_tip_moved where the log has gone on, the destination reading on and asking again,
           and 409 handoff_not_started unless the person started a whole move to that very device, the same ask
           again getting the same answer; the source, still serving the objects
           until each repo's move completes, judges the pushes it takes against the log's new holder (where
           either side is lost before the end, §11.13.1's lost side goes on, D-EVS-83), and the
           destination judges each copied statement's pin against that log; then the config and each repo move
           (§11.13.1); a device follows that answer only to the holder that the store's designation, or for
           the hosted store its tier, names; after a removal to one device, the other devices bootstrap
           islands, their queued file changes their first content. They end unpaired: the device that keeps
           the store signs a SidecarRevoke of reason unpaired for each as the store indexer, before it
           retires its designation, which revokes a full member device only there and with an ordinary
           revocation's authority. The row keeps its first admission and, by kinds 3 and 4, when the device
           was in the store, so what it signed then stands and its member's consent ends with the leave;
           coming back needs a fresh one. Neither the removal wizard
           nor a new island's Genesis installs a bit-5 admission. To restore reach, pair again using
           the ordinary comparison on both devices (pair, D-TEAM-42, QD-1682).
merge      a migration into a store with a log of its own (an island into the network store or the hosted
           store) moves no log: the source's config clashes as a singleton, merged by a config writer's review
           and signing into the destination's config (§11.12's wizard); its device joins first (join), files
           RepoCreates there for its repos before any copies, which keep their ids and keys (§10.5), files
           again the grants the source's access log held for subjects the destination admits, and lists each
           sidecar its config admitted that the destination's does not, for re-admission there by a signer the
           destination's rules allow, a Delegation's agents under a Delegation it holds, but no member device
           it was paired with, which joins by itself (retire); until re-admitted,
           such a sidecar reads nothing there; each merged ref's history keeps its pins in the source's log,
           taken below its EvsMoved boundary with no pin judged (§11.13.1's boundary row)
upgrade    the first migration into the hosted store (§20.7) uploads the source's log once its holder has
           stopped: POST /network/config/adopt {genesis, entries from the retention point, the rows of their
           bases, config_pushes from version 1, or, where the log no longer has base 1, those after its first
           retained base, the device having walked the whole config repo from C_0 itself first}; a plan that
           keeps the storage with us offers the move and starts none: the person starts it. A log that was with
           us before comes back by its hand-back (downgrade, below): api holds its start, stopped at the tip
           where it was released, and takes what followed, or that tip alone, and only while the plan keeps
           the storage with us, so before that the log goes on at the device, the move waits for the plan and
           the person can call it off; api checks
           that the Genesis names an untagged sidecar of the network's owner, as base 1's check does; the run
           as a new device starting at its newest base checks it (retention); every entry's chain and
           signatures and each signer rule from the run's first base on, as site loss's upload is checked; and
           each base's head in turn by descent, from C_0 where the pushes start at version 1 and else from the
           first retained base's head, which is taken on its signer's word as its rows are (descent; owner
           decision 1287); it then
           writes entry 0, the entries at their positions, projrows and network_acl_head and becomes the log's
           writer, gates enforcing it from then on; it refuses an adoption once entry 0 exists, but a
           renewal's return of its own log past its tip (downgrade, below), so later stores merge, and until
           the adoption it takes no base 1 for a network one of whose sidecars enrolled while it was
           Community, its Genesis coming with the migration
downgrade  from NetworkDowngradeTime api appends no more, answering 409 local_store, while it serves the log
           through the grace; the destination's holder, the store indexer or with none the device the wizard
           names, whose island it becomes, the network's other devices then holding islands paired with that
           device as after a removal (handoff), fetches through api's tip, verifies it and sequences from
           there; until one exists the log takes no entry and statements wait with their signers; evs and gkm
           judge the hosted copies by api's tip (7.8's exchange), every other gate taking the network as
           Community's, GetNetworkAclHeads leaving out a network whose grace kind is set, up to the
           detector's lag, failing closed, with api's positive local_store marker on the internal route
           beside it (QD-1546), and at the grace's end taskworker deletes
           proj/, projrows/, network_acl_head and the {acl_} keys with them (§20.7); paying or upgrading
           within either grace (§20.7's renew row) hands the log back by a handoff (owner decision 816's
           answer 20), gates enforcing it again and content moved down coming back up through the wizard: the
           destination's holder stops at its tip, answering local_store_moved, and api, which kept the log
           through its own tip, takes the entries past it by the adopt route, checked as site loss's upload
           is, writes them at their positions and appends again, or with no destination yet appends again
           from its own tip, so no reader forks (§11.13.1's restore row); api reopens only on an adopt
           call: the holder's continuation through VerifyContinuation, or an Owner device's empty
           continuation pinned at api's tip, which its own verified pin attests, the caller an untagged,
           not read_only device client whose sidecar the run admits standing at its tip, site loss's
           uploader rule (QD-1569). Before it sequences, the destination's holder, an Owner's device, has api
           stop at its tip by POST /network/config/release, which records the hand-back's pin there and then:
           hosted copies kept on credits have no grace whose payment would record it, so api would go on from
           its own tip beside the holder. An append api judged before the stop was recorded may still be on its
           way: each create is judged against the stop again right before it is sent and carries a deadline the
           store holds, and api answers the stop only once every such deadline has passed. A log an entry landed
           in meanwhile stays stopped at that entry and answers 409 config_tip_moved with it, so the holder
           reads it and asks again, and nothing api answered for is left behind. A hand-back begun and never
           finished ends with the next stop. While the plan keeps the log hosted, a Team's or a compute plan's,
           api refuses the release. A Pro network with no compute plan moves the same way while its Pro is
           paid (QD-1933): api goes on with its log up to that stop, and from it reads as Community's in a
           grace, the POSTs 409 local_store and its own copy still served while api keeps it. The person's yes
           names the new holder in the log, and that is all the permission the move needs: the device named
           takes the storage by itself. The same yes covers the review of private folders, since the page says
           before it that everything comes, private folders too
released   api keeps the head of a log that went home for as long as its copy stays, and answers `released` with
           the tip, not `adopted`. A store that holds that tip is the one that writes; a store that ends before
           it is from an old backup and takes nothing
restore    a store restored from an export (§11.13.1), or a holder whose tip lies below a device's pin, as
           after a host rolled an indexer enclave's disk back, appends nothing until it has adopted devices'
           retained entries past its tip by site loss's local row; a device refuses its lower head meanwhile,
           with an alarm (§6.4's rollback), and re-delivers what its write queue holds (§11.11); a device that
           kept its log takes nothing of a lower one, so a read past the end of a log answers no entry and the
           log's own newest one as its tip, which tells the two apart
removal    a signed revocation binds the holder and every device, never api, which sees no log, and the
           revoking device also removes the revoked client at api (7.10)
```

**Keys at a merge (owner decision 1259; the first release has the merge, owner decision 1339).** When one storage's log is merged into another, a repository's keys move only on the word of a device that the old log too allowed to form that repository's group, or of the device itself where it runs the move. Without that a device refuses the statement that brings keys over from another log, unless it made the statement itself (owner decision 1263). The new log names a repository before its keys come, and where the move has to wait, for room there, say, that may last. Until the keys are there the moving device doesn't use the repository in the new storage, and raises no alarm about its own move. It alarms where keys are of another log and no move of its own explains it.

**When the old holder is lost halfway through a move (owner decision 1292).** Where the storage was moving to our servers, the network goes on without the lost device, as the next paragraph says. Where it was moving between two devices, §11.13.1's lost side has what goes on.

**Going on without a lost device whose storage was moving to URnetwork.** Another Owner's device does it, after its person's yes. It asks our servers whose move it is and whether that device was away long enough. It opens the folders that lie there whole and closed. It names those that aren't there whole, or whose keys only the lost device has, and asks for a second yes that gives them up. Then it signs the record, deletes those folders so that they can be undone for 7 days, ends the lost device's designation, and removes the device last. A folder is given up as one that only the lost device can read where that is known. gkm says whether another device of the network was given the folder's keys or made them. Where gkm doesn't say it, the page names the network's other devices that may read the folder, and says to turn them on first. The second yes stays away until our servers heard each of them for three minutes after the keys were first missed, or it is removed from the network. A device can also be lost before its person said yes on it. Our servers then offer to go on without it as well, once it wasn't heard for a day or was removed. Where the network removes or suspends the device in the middle of its move, the device doesn't report the move as done while it still has a folder in use that the network's storage doesn't have: that report would end the offer. Removing it ends its turn by itself where nothing it stored is known to the network, so the devices after it don't wait. The unlock that the second yes asks for says which device leaves and how many folders go to the trash.
**What paired devices state for one another (pair, above; D-ACL-29, D-SDK-35; CO-48).** The pairing stream proves the device that answers, and only to the process that holds the stream. Two readers stand past it: the asker's VPN component, which trusts its sidecar role with nothing it does not verify, and an SSH handshake, where each island's config holds the keys of its own devices alone. So each of two paired devices signs two statements for the other, each a §6 `Signed` under its identity key with both halves of §6.9's double signature, carrying that key, which the reader holds to the hash its own bit-5 row names:

```proto
// sidecar/protocol/bridge/bridge.proto: what one of two paired devices states of itself for the other
message PairedReach {                 // Signed, purpose paired-reach (0x1003)
  bytes network_id = 1; bytes pairing_sha256 = 2; bytes sidecar_id = 3; bytes peer_sidecar_id = 4;
  string address = 5; uint32 derivation = 6; repeated string routes = 7; int64 issued_ms = 8;
  bytes forward_delegation_id = 9; bytes forward_key_sha256 = 10;
}
message PairedSshKey {                // Signed, purpose paired-ssh-key (0x1004)
  bytes network_id = 1; bytes pairing_sha256 = 2; bytes sidecar_id = 3; bytes peer_sidecar_id = 4;
  bytes ssh_public_key = 5; int64 issued_ms = 6;
}
```

```text
binding      pairing_sha256 is the digest the pairing number's digits are of (§5.6's pairing row), so a statement
             holds for the two keys whose number the persons compared, in that network, and names the one device
             that made it and the one it is for. A reader refuses one with another signer, key, peer, network or
             pairing, and one that fails either half of its signature
reach        the reach form's answer states its address, i and routes so, and no socket or token path, which never
             leave the asking app. The asker's sidecar role hands its VPN component every paired device at once,
             each with the last answer it signed (§18.6's community row). The component checks each when it takes
             it and again at each compile, against the row then in force, so an unpairing, a revocation or a
             suspension ends the route whatever it holds. Of two answers the later issued stands, one issued more
             than 10 minutes ahead of the component's clock is passed over, and a device that did not answer keeps
             its last, as the component keeps its last verified state between the role's runs. An answer that does
             not check refuses the page that brings it and changes nothing
forwarding   a device whose VPN component bridges for it (§18.6) also states the forwarding Delegation in force in its
             own island and that key's hash, since that Delegation is in no other island's log and the peer's host
             takes a window client only under a key it can check (§17.9's verify). The peer's daemon alone reads it,
             asks again every 30 seconds and holds it no longer than the answer that states it, so a Delegation
             revoked or superseded there ends at the next answer, or at the first ask that fails; its VPN component,
             where no paired device's link ends, reads none. A key or id that any Delegation in the reader's own log
             names, live or ended, is never taken, and one that two paired devices state is neither's. The key signs
             what §7.9's forwarding row lets it, that device's WindowDelegations, and gives no reach the island's
             policy does not give the device
ssh key      the Ed25519 key the device registered in its own island (DESIGN-COMPUTE.md §12.5), or none where its
             person registered none: a statement never makes or registers a key. Each side's travels in the confirm
             form and its answer, the answering side's once its person confirmed too, and in each reach form and
             its answer, so a key replaced or revoked is learned at the next. What arrives is kept only once the
             pairing is filed, for at most 24 hours after the device last stated it (Storage.Pairing's
             PairedSshKeyMaxAge), and is dropped by an unpairing on either side. Of two statements the later issued
             stands, and one issued more than 10 minutes ahead of the reader's clock (PairedIssuedSkew) is passed
             over. One the reader cannot write stands while it runs, and the one kept before it goes, so a revoked
             key comes back at no restart. One that does not check is
             dropped, and the pairing goes on without it
what it opens  neither statement opens anything by itself. The compile, the island's policy, both devices' standing
             and the attach's own rule decide as they do for a member's device (D-ACL-29). A key any row of the
             reader's own registry holds, live or ended, is never taken from a statement, and one that two paired
             devices state is neither's
```

**Recovery** (owner decisions 3, 62, 112, 126-128, 592; D-TEAM-21). A member M's recovery key (`RecoveryBind`) admits M's new untagged device:

```text
member                    admission by the recovery key               takes effect
outside the AdminSet,     SidecarAdmit signed by its signing key      at its position; M's devices alarm (§5.4)
  self_admit on             (scoped)
outside the AdminSet,     the same as an AuthorityProposal, plus one  at the cosign; the recovery signature is
  self_admit off            cosign by an Owner, Admin or IT admin       M's consent (§8.5)
any member whose binding  refused: the void leaves M no binding and   never by the code: a device of M's
  the cascade voids         restores no earlier one                     outside P binds a fresh one
                                                                        (RecoveryBind); meanwhile only an admin
                                                                        admits, parked for owner-bound repos
                                                                        (owner decision 592)
in the AdminSet           an AuthorityProposal plus k-1 cosigns       at an ApiTick activation 72 h after the
                                                                        entry of its newest recovery-key
                                                                        signature, with no valid veto
personal network (k = 1)  the proposal alone                          at activation, after 72 h
an Owner, at any k        the proposal alone, for one new device of   at activation, after 72 h, with no valid
                            that same Owner (owner decision 1355,       veto
                            the owner's own)
before      after ur login (§5.6) the device holds an unadmitted client of M; it may only read the log (GET
admission   /network/config/projection?after=), submit a recovery-signed statement, or its own admission by the
            Delegation of the pre-approved key that enrolled it (7.8's Pre-approved keys), (POST
            /network/config/delta) and fetch M's recovery wraps under recovery:<member_id> (aud gkm, only
            GET /gkm/recovery/<member_id>/wraps, M from the token), which it keeps, the newest per group,
            and opens once admitted, when gen/<g> reaches it: the config group's first, then the anchor,
            then the rest (§10.8; owner decision 367); on Community the network store's holder answers these
            three as api and gkm do (Local stores), and a network with no store indexer leaves nothing to
            recover from but an export or a phone's island restored from its iCloud or Google backup, which
            the member's recovery binding opens (§10.5's recovery row; owner decision 816's answer 16), every
            other island having died with its device (owner decision 816); the
            window and veto bound the admission, not what a code holder reads (§10.8, §2.10); the statement
            carries the recovery signing key in Signed.public_key, its hash in key_id with signer_id the member_id (§6.9's
            signers), whose hash api and readers match to MemberRow.recovery_key_sha256, compiled from
            RecoveryBind
pending     an authority statement with a recovery-key signature, in its proposal or a cosign, is pending and
            admits nothing: members refuse a wrap to its device, and it shows as
            recovery_window on admins' devices, which offer its veto (§5.6, §18.5); its window starts at p (time
            T_p), the entry of its newest recovery-key signature, so each recovery cosign restarts it; o is the
            proposal's entry
activation  the first ApiTick naming it with time_ms >= T_p + 72 h, once it holds k counted signatures, makes it
            effective at the tick's position a, unless a valid veto exists; admins thus always get 72 h to veto
            the last recovery signature, and a proposal whose p lands under 72 h before its not_after_ms expires
            unactivated
an Owner's  a RecoveryVeto of an Owner's recovery counts only from another Owner's device or from a device of the
            person whose recovery key it is; Admins' devices show the window without the act (owner decision
            1343, the owner's own). A SidecarRevoke for compromise of an Owner's device
            neither voids that Owner's recovery binding nor closes their waiting recovery, unless an Owner signed
            it (owner decision 1350)
valid veto  a RecoveryVeto whose entry lies between o and a, or one a device holds (signed, or verified in
            HeadCheck) whose at.version is >= o and < a, either carrying the countersignature the presence
            row asks of its signer (owner decision 187)
voiding     between o and a, a RecoveryRebind of the subject or of any member whose recovery key signed the
            proposal or a cosign, an AdminSet change or the subject's removal; or the proposal's not_after_ms
            (7 days)
precedence  a device that held a valid veto before it applied a refuses the activation whatever the log says:
            it alarms, treats the log as forked at a and gossips the veto in HeadCheck; a veto's at is its
            signer's claim, so a device that first verifies one after applying a only alarms and offers to
            revoke the recovered device, and a veto signed late, or backdated by a compromised admin device,
            forks only devices still before a, a denial like §6.4's FORK; a device so forked applies a and the
            log after it once that log reverses a: it revokes the device a admitted for compromise from a
            since_n at or before a (the cascade parking what that device signed), or restores what a changed
            by authority with no recovery-key signature; until then it stalls its shared-group sealing
own veto    a device holds a veto it signs before it posts it, so one api keeps to itself counts all the same,
            and keeps each veto it holds in its sealed authlog/ until its log closes the proposal, whichever
            way, or a base drops it: a restart changes nothing, and nobody else can make it let go. Its own it
            keeps in its keychain too, so a file lost, unread or put back from an older disk loses none, and a
            store that comes back is read before it is written; with file and keychain both put back, a peer's
            HeadCheck brings the veto again. Peers' vetoes are bounded at 64 for each signer, so one stolen
            device's crowd out nobody's. A device whose log starts at a base that folded a, a's effect
            standing in its rows, refuses that base
too late    a veto a device signs 72 h - 10 min or more both after it applied p and after T_p, by its own
            clock, came too late: it is posted, and closes the window where it lands before a, but refuses
            nothing at its signer, which applies a, raises recovery_unseen and offers the revocation. The
            device had the whole window, so an honest recovery nobody vetoed in time stops no one. A veto
            signed earlier, or by a device that applied p late, refuses a however late its post lands. Both
            ends of the first span are the device's own clock: one put forward by most of the window between
            them, under a server that also dates p that far back, takes a veto in time for late, and is left
            with the alarm and the revocation
nothing to  an activation that changes nothing a later statement could put back (an AdminSet as it stands, a
reverse     device, member or key only ended) is applied with recovery_unseen though a veto was held, since
            refusing it would stop the device for good; a tick the log's readers refuse activates nothing and
            is no fork. The end of the veto's own signer is refused all the same
going on    a device that refuses a stands before it and reads the log past it rows-only, for three things: its
            person's recovery_unseen, which says that the device refuses the recovery and offers to revoke the
            recovered device from a, signed at the position it stands at; ur status's line; and the reversal.
            A peer's tip it read there is served, never withheld (§6.4).
            At the reversal's entry r it applies a through r, held to the A_r it saw, and nothing (no commit,
            wrap, sealed write or push) acts on a state between, nor does admission_alarm ask about the device
            just revoked; its FORK toward itself ends there (§6.4). Of several refused recoveries each is told,
            and it stands until every one is reversed
time        entry times are the sequencer's, api's or on Community the store's holder's: a device applying
            the activation under 72 h - 10 min after it applied p
            raises recovery_unseen, and every admin device offers to revoke the recovered device; a server
            that hides p from every admin device for the whole window defeats the veto, detected on first sight
restart     the recovering device keeps its identity key, sidecar_id and proposal id in its keychain (§5.9)
            and resumes polling the log
anchor      once admitted, before any wrap, sealed write or further statement, it opens the config head
            its newest verified base names, down the ladder from an RK_g matching gen/<g>'s C_g (§10.5), and
            requires the head's records to chain to a genesis whose SHA-256 its own binding's genesis_sig there
            signs under the signing key its code derives, else it raises head_alarm (fork, with that base's
            AuthPin) and acts no further; that RK_g is its config-group RecoveryWrap's; genesis_sig, that key's
            signature over ("urnetwork-sidecar-v1/recovery-genesis" || network_id || SHA-256(Signed Genesis)),
            is the one input only the code produces, and only this check reads it, so api, which sees it sealed,
            and readers judge bindings alike; M's recovery public keys, which every config reader and rotator
            holds (§10.8), and the device's ReaderKey, which gkm serves, let a server fake either wrap but no
            head chaining to the genesis M signed, while a C_g match alone proves nothing, gkm seeing every C_g
            and a forged log free to admit any real rotator
after       it revokes M's lost devices and rotates as §10.8 says, reading the config by its RecoveryWrap; it
            then offers ur keychain recovery-rotate
            (§5.9); RecoveryRebind's compromise shrinks every repo M reads, so the next rotation is cause REMOVE
            and starts a path epoch, due as §11.6's due row has every due (owner decision 585), while routine
            and lost request a rotation; old wraps are deleted in every case; no rebind or void reaches a
            keychain backup sealed before it, which the retired or voided code still opens, so after a
            compromise rebind or a void M revokes for compromise, and enrolls anew, each device whose backups
            may hold such a sealing, by §5.9's backup procedure (owner decision 212)
no code     lacking the member's consent, an admin re-add restores team repos only; short of k signers, the
            AdminSet freezes and the team starts a new network
```

### 7.10 Removal, and consistency with the group keys (§10)

```text
trigger  a person's own member-leave (7.5; owner decision 1431) | admin: member-remove, remove-client, a page Worker's stale predecessors at its admission
         (stale) | member: own device (§5.6), a re-enrolled page Worker's stale predecessors included |
         SCIM active=false | ephemeral reap
api      tokens, keys, auth codes, listeners, publishes and certificates end, and DKIM selectors and a
         receiver's TLSA record are deleted in the same write (I-15, owner decision 36; §15.5); a
         member's removal, a denial or the log's MemberRevoke, ends in that write every auth key and API
         key its user made in the network, which name their creator by user alone, the API keys with
         their auth codes, so a re-join revives none, owing one auth key notice and one API key notice
         listing them (7.8's notices) and an auth_key.revoke or api_key.delete admin event for each,
         before the removal's own; member-remove answers how many auth keys it ended and, for a
         pre-approved one, that a copy of its bundle still admits until its Delegation ends (D-TEAM-31);
         a key's creation reads its creator's membership under a share lock, so one racing the removal
         is refused or ended by it (owner decision 717); every application the member approved for the
         network ends in that write (owner decision 1131; 7.8), its mark owed by a task that retries until
         Redis has it, and so does every charge the member let the network pay for at a published site
         (§13.7): its grants with this network as payer are revoked, its sign-ins there ask again and its
         codes answer nothing, while what the person pays with its own network or for another team stands;
         these two hold for member-remove, member-leave, SCIM active=false and DELETE, a deleted account, the log's
         MemberRevoke and a deleted team;
         a member's removal also ends the invites the person made, the one they accepted, and the open ones
         to their addresses: the one they joined with and every verified one they sign in with (7.5);
         clients deactivated, each one's push-token row
         tombstoned in that write (§18.7); rev/ objects (7.8); tombstones; admin event; connect closes
         in <= 90 s (a denial: unsigned); each effect is idempotent, so after a restore §19.10
         re-applies them, before the token exchange reopens, for every removal recorded after the main
         dump's snapshot
act      a sign-in alone ends nobody's access (owner decision 1590). POST /network/member-remove, member-suspend and
         member-restore, and remove-client and remove-clients for another person's or a tagged client, each take
         `statement`: a Signed MemberAct (below) by an admitted device of the caller's, whose presence key or passkey
         confirmed the act where the log has one, a browser's always. The log must let that member do it. The
         statement is for api alone and never enters the log. It works once: the same bytes again answer what the
         first call answered and do nothing, a refusal after the claim too. Codes: statement_needed,
         statement_invalid, _other, _late, _device, _presence, _right, _used, and log_unread. A limited sign-in is
         refused, 403 sign_in_again
         which log judges it: the Team's, where api holds it. Where a store of the network's own holds it, api judges
         by what the network's devices told it (let-in, below): the signer is a device that the network let in, bound
         to an active, untagged client of the caller's, and one of its live presence keys countersigned, where it has
         one, a browser's always. A Team without a log is refused with statement_device
         who sends none: Pro networks; a person for their own devices, those that their session or their API key
         opened, and a client token for itself and its children, in a Team too; SCIM and an IdP whose sign-in ended,
         by their own credential; member-leave, by the person's own sign-in; a bill's end and the ephemeral reap,
         which are tasks of ours. MCP's proxy_release ends only the caller's own proxy. Community's signed
         remove-client is a statement of the log and carries none (Community, below); whose device may sign it is
         judged by let-in, with the codes not_let_in and presence, where a Team's device removes somebody else's
         device or access. A person's own devices and a network of one person need none of it
let-in   where the log is at home (owner decision 1610). POST /sidecar/let-in, from a device's client, never an API key,
         an agent's key, a tagged or ephemeral client or a limited sign-in, takes one thing a call
         signed: a SidecarAdmit that the caller signed, an AuthorityProposal of one, or an AuthorityCosign with its
         proposal. The device it names counts from then on, if the caller counts and is the same person's, or an
         Owner's or Admin's, or an IT admin's for a device of neither. The device that signed it sends it, not the new
         one, and only once its own verified log shows that the new one stands in it by that statement, since api
         can't know whether the Team's threshold was reached. For the person's program pages (DESIGN-COMPUTE 29.11,
         QD-1984) api keeps beside that whether the device was let in by its own person's word, as the log's consent
         is (8.5): it began the network, one of the same person's that was let in so signed for it, or it is an
         invited member's first; a park ends that until one of theirs confirms the device. And it takes the
         SidecarAdmit of the caller's own person's agents' enclave, until its not_after, for these pages alone. Or the
         caller's own KeyRegister or KeyRevoke of a
         presence key, whose public half api keeps
         stands: the caller stands in the log, with began where the Genesis is its admission. The first Owner's device
         to say began counts at once, and nobody after it. For one that came by an auth key api's own rows have to show
         that it began the network: no other device signed up before it, one that is gone included, and its key was for
         one use within 5 minutes, as ur login makes it. The key's row goes within the hour after its end, and without
         it the device isn't taken. Any other counts once it signed up 7 days ago and its
         person has had no other counting device, standing or ended, for 7 days, a device that came by an auth key not
         counted (owner decision 1634): the way back for a person who lost
         all of theirs or came back by recovery words. One that came by an auth key never counts by waiting
         Statements of a device with a live presence key, and all of a browser's, need its countersignature, as in
         the log. When a log that api held moves home, its standing devices and their live keys are taken over in the
         transaction that stops it. Refusals: 400 let_in_invalid; 403 caller_refused, not_let_in, presence,
         forbidden; 404 no_subject; 409 not_local, wait
         the device's side: it reads what it has to say from its own log at every start and at each new entry, sends
         each until api answered once, a refused one again after 15 s, doubling to an hour, all of it again when GET
         /sidecar/limits says that api's rows are a backup's, and what is still missing right before a statement that
         api judges by it
         order: the device plans, asks for the key once, reads the log again, asks api, and only then files the
         MemberRevoke, so nothing is in the log for a removal that api refused
         lost keys: a removal or a role change that would leave a shared inbox, the admins' inbox, the Team's record
         or a moved project without anybody who holds its keys is refused in the core, whoever calls, unless the
         caller passes the person's separate yes (lose_inboxes, --lose-inboxes). In a browser the key origin's sheet
         must also have named each of them, or the core doesn't sign
refused  a removal's effects end the subject's clients at the entry that removes it, so its device may be refused
         before it read that entry. api's 401 to GET /network/config/projection then carries the entry's bytes,
         {"error", "code": "sidecar_revoked", "revocation": <AuthEntry>}, where the credential is one api signed,
         unexpired, of a client bound to a sidecar the network's own log holds revoked by a signed statement, from
         the moment the entry lands, whether or not its effects ran. It
         carries nothing else of the log, no earlier or later entry, no rows and no tip, and opens nothing: the
         credential stays refused on every route. The plain 401 answers for a reap, which an ApiTick carries and no
         member signs, for an entry past the retention point, for a client no sidecar binds, and on Community, whose
         log api does not hold (D-CORE-29)
role     a signed AdminSet or role change that leaves a key's creator a role without the keys permission
         (7.5's table) ends that creator's tagged and pre-approved keys' reach at the next enrollment, which
         re-checks the creator's current role and refuses auth_key_invalid; its untagged keys, which every
         role makes, stand, and a removal ends them all as the api row says (7.8; owner decision 701);
         one that takes the right to approve applications ends the member's applications in the same
         transaction, as a removal does (owner decision 1131);
         one that may invite nobody ends the invites the member made (7.5; the same);
         one ends no charge the member agreed to, since every role, Auditor included, may let the team pay
         at a site (owner decision 1145)
signer   an admin device, or the member's for its own devices, signs MemberRevoke or SidecarRevoke{reason}
         (authority statements for AdminSet members, 7.9), which every member sees, at log position n',
         each with its countersignature where 7.9's presence row asks;
         SCIM waits for an admin device or scim_signer (7.6); api's tick carries a reap, which the
         ephemeral admission authorizes; a member revokes another of its own devices as §5.6 says, and
         its stale page Workers as the next row does
stale    (D-TEAM-29; owner decisions 1593, 1598) a browser of a member's, a read_only page Worker or the full member device of owner decision 794,
         is stale when it signed no ReaderKey for stale_leaf_days (90): one that is open signs a new one every 6 days, and gkm keeps the last one
         (10.6). The device that admits a further browser of that member signs, in that confirmed act, SidecarRevoke{reason: removed} for each stale one,
         asks gkm again before each post or retry, and drops a revocation whose browser signed a key again. No answer from gkm, no
         key, or a key that is not the browser's own revokes nobody. Never one of them: the browser that signs the act, which is
         open whatever gkm holds of it. A network's stale_leaf_days under 14 counts as 14. The person reads before the yes which
         browsers go, by name and last use, and the act revokes exactly these: if they are others by then, or can't be read, nothing
         is signed and the list is shown again; a yes that names no list revokes nobody. On Community each one's removal goes to
         api until api has answered it, also once the log holds the revocation. The lists of devices show a stale one as inactive,
         with when it was last open, to whoever wants to remove it sooner
cleanup  (D-TEAM-29) from 90% of the network's config_admissions, which an admin's device reads from GET
         /sidecar/limits, where it also sees §21.7's rows (§20.4), while the body's enforced is true (§20.5;
         owner decision 520), until the count falls below it, every admin device raises admissions_near_cap
         (§5.4) and lists, per member, its admitted page Workers but its newest, oldest first, each with its
         admission time, rows' admitted_time_ms beside its position (owner decision 307), and when it was last
         open, as the stale row reads it; an
         admin's revoke signs SidecarRevoke{reason: removed} for those listed (signer row; an AdminSet member's
         at k > 1 as proposals; 7.9's presence row), so Workers no member device answers for are freed before
         api refuses an admission at the cap (§20.7); one still in use signs out and is enrolled again
agents   (D-TEAM-31) an admin's or tag owner's device revokes a tagged sidecar, and an admin's or its
         sponsor's suspends or unsuspends it (§8.8's signers), by ur admin agents revoke|suspend|unsuspend
         <name|sidecar_id> [--compromise [--since <time|position>]], confirmed on /dev/tty and never
         through MCP, each revocation or Suspend carrying the presence countersignature owner decisions
         185 and 187 require; for one a Delegation admitted, the plan names three things apart: the
         agent; the Delegation's shared reader key, which any revocation or Suspend of the agent retires,
         with the agents that then read by their own ReaderWraps and the repos that rotate; and the
         Delegation's admission authority, which every copy of its auth key keeps until the Delegation
         ends (7.9's delegation row), with its not_after and the admissions left; --compromise ends it,
         listing the agents it parks from since_n, and any other act offers ur admin delegations revoke
         <delegation_id> [--leaked --since <time|position>], which signs DelegationRevoke; ur admin
         delegations lists each Delegation's key and admission state, as the console shows them; revoking
         an auth key at api (POST /network/auth-key-revoke, or the console, which signs nothing) stops its
         bearer only, and for a pre-approved key both say that a copy of its bundle still admits and offer
         that DelegationRevoke
gate     from n', a push or deposit to a repo whose key holders n' shrank needs a generation covering it
         (7.9's coverage; §10.6, §11.8); receivers answer 451
commit   the revoking device first, else any writer at its next write, rotates each repo a removed sidecar
         read, whose new generation is not wrapped to it (owner decisions 64, 113, 114); a covered agent's
         reap needs none (§10.5); in the config repo and the team directory the revoking device, or after
         a reap the device that signed the reaped agent's admission, rotates even if it is no config writer
         (7.9's commit, owner decision 128); no client seals to a generation a non-reader holds (§8.12), the
         primary control
cards    from n' (for a reap, its tick's position), every reader masks in the team directory the cards,
         notices and pending requests of each sidecar the removal revokes, a member's devices but not its
         tagged agents (owner decision 83); the directory's network-scope indexer, else any member device
         but a read_only one after 24 h, removes the revoked sidecars' cards and notices in one push that
         lists each (§16.11)
confirm  the revoking device shows the revocation unwitnessed as §6.4's revoker row says
```

**The act's statement** (owner decision 1590):

```proto
// sidecar/protocol/config.proto
message MemberAct {                    // 0x1219, purpose member-act; for api alone, never in the log
  bytes network_id = 1;
  bytes sidecar_id = 2;                // the signer's
  MemberActKind kind = 3;
  bytes member_id = 4;                 // whom; empty for REMOVE_CLIENTS
  bytes clients_sha256 = 5;            // REMOVE_CLIENTS alone: over the clients' 16-byte ids, sorted, none twice
  uint32 client_count = 6;             // and how many they are
  bytes nonce = 7;                     // 16 B: api takes a statement once
  int64 not_after_ms = 8;              // at most 10 minutes ahead
}
enum MemberActKind {
  MEMBER_ACT_KIND_UNSPECIFIED = 0; MEMBER_ACT_KIND_REMOVE = 1; MEMBER_ACT_KIND_SUSPEND = 2;
  MEMBER_ACT_KIND_RESTORE = 3; MEMBER_ACT_KIND_REMOVE_CLIENTS = 4;
}
```

- **No writer online:** the gate refuses writes until any writer claims a covering generation (§10.5); removed devices keep only what they could decrypt (lazy revocation, PLAN.md:47-50). No server transaction changes readers (owner decisions 5, 59).
- **Sponsors** (owner decision 83): but for their enclave incarnations, which carry bit 3 and are revoked with their devices, each a removal rotating every group it held (owner decision 775), a removed member's tagged agents keep their tags' grants, their directory cards and their api credentials, minted on the team's owner of record (7.5; owner decision 700); until an admin's `SponsorSet`, `autogroup:sponsor`, and so `autogroup:dst-owner` for them (owner decision 180), resolves to `autogroup:admin`, which their cards show as who, and their approval requests go to the team record (§8.4, §16.8, §16.11).
- **Community** (owner decision 816; D-TEAM-38). api sees no Community log, so a signed `SidecarRevoke` binds the store's holder and every device, which refuse the revoked sidecar from its entry on (§8.6's hardDeny) and rotate as above, and the revoking device also removes the revoked sidecar's client at api, in the same act: it sends `POST /network/remove-client {signed}` with the Signed `SidecarRevoke`, a `MemberRevoke`, or a `SidecarRevoke` inside an `AuthorityProposal` (QD-1568), which api takes on a Community network from an untagged, non-ephemeral sidecar client of the network, top-level or, as an app's is, the child of its device's client, but never one that another sidecar's client minted, nor one that comes from a client the network handed out (an Embed network's, an agent key's, an adopted device's), when the statement verifies under the caller's own identity key (§5.15's binding) and names the network and one of its sidecars, the subject being of the caller's member or, in a network with members, the caller's member holding Owner, Admin or IT admin in api's member rows; api then applies it as a sidecar-kind removal, so the identity turns revoked (QD-1568), running this block's api row for the subject's current client, the tokens, keys, listeners, publishes and certificates ending and connect closing it within 90 s, and keeps nothing of the statement but the admin event (§2.8 api-4, api-8). A person's removal of another device, as lost or as compromise, also ends the subject's sign-in for good (owner decision 1592): on Community no approval holds back the next sidecar that an app's own client could mint, so that client is deactivated with it and the session of its sign-in is ended, as a sign-out of that one session ends it, and the device is used again only after a new sign-in. Every app says so before the removal, where it comes true: the log holds no sign-in and api no log, so the asking device names the devices that its verified log admits, and `POST /sidecar/removal-preview` answers by the removal's own rule, for a lost device and for one that somebody else used; with no answer in time the sentence says that it depends on whether Sidecar was set up there again. The binding (§5.15) keeps the app's client and the session, so a device whose Sidecar rested past its client's reap is signed out too. A sign-in stays where another device lives on it that the signer's verified log admits with the removal in it, as after a person started over on the same app: the request names those devices beside the statement, api believes no row of its own there, since whoever holds the removed device can bind a second one, and with none named, and always after compromise, the sign-in ends. A sidecar that removes itself leaves its app signed in, reason `removed` ends none, which also tidies away a browser's old Workers, what the signer itself lives on stays, and of an ephemeral or tagged subject its own client alone ends. A signer whose client came by an auth key removes itself alone, since api can't see whether anybody let it in; the revoking device then says that the other one is still signed in. Where api holds the log (Pro and Team) the entry's effects follow the same rule, by the log's own admissions, for a removal appended there and once: an entry that a restart or a base reads again, or that came with a log from another store, signs nobody out. After a restore of api's database the removals since the backup are new ones to its rows and end their sign-ins again: where api holds the log its own step applies them (§19.10), and on Community `GET /sidecar/limits`, which every device asks as it starts and each quarter of an hour, answers the backup's time while `restored_since` stands (§19.11), and the device sends the removals again that it signed itself and that its verified log dates from then on, a day earlier since a person's own device dates it; api judges each as a new one and carries it out once, one whose record came back with the restore ends its sign-in again, since the sessions' ends may be in the older of the two dumps, and one that api refuses goes again after an hour. One whose signer is gone is made once more by somebody else. A `MemberRevoke` is applied so to each of the member's sidecars, and removing the network's mail receiver also ends its `smtp/25/mx` lease with its client and retires its mail-host keys (I-15; §15.4), api keeping no receiver row to clear, so §9.6's listeners list shows no receiver until the mail repos' next holder listens (owner decision 816's answer 23). An unpairing is the one Community revocation that removes nothing at api: its `SidecarRevoke{reason: unpaired}` revokes the paired device's bit-5 admission in the unpairing island, a removal there in every other respect, though it rotates nothing, a bit-5 admission holding no key, while the device stays a client of the network with its own island, and api refuses `remove-client` carrying an `unpaired` statement (7.9's unpair row; owner decision 816's answer 19); revoking the device itself, which removes its client at api, is a separate act. On every tier, in the same act, each of the member's devices that keeps a cloud credential from the apps' cloud wizard removes the revoked device's identity from that resource's list, so its cloud access ends with its admission (§18.5's revocation; owner decision 817). Until that removal lands, which the revoking device retries until api answers, gates pass the revoked client and devices refuse it (§8.10), the server-side defense in depth the owner gave up for Community (§2.10). A revocation signed while its store's holder is offline waits in its signer's queue, ahead of every other write when the holder returns (§11.13.1), and the revoked device reaches that store no sooner; its removal at api goes at once.

### 7.11 Audit log and SIEM

- **Server log.** `network_admin_event` records every admin action the server executes (per-network `seq`, actor, action, target, result, request id, hash chain; no client IP) for 400 days; Auditors and above read `GET /network/admin-events`, and HMAC-SHA256-signed SIEM webhooks retry for 24 h. A network whose every event has aged out begins its log at seq 1 again, and its webhooks with it. The chain is `chain_sha256 = SHA-256(prev_sha256 || canonical)`: `prev_sha256` is the previous event's chain value, or 32 zero bytes before seq 1, and `canonical` is a u16-length-prefixed domain string "urnetwork network_admin_event v1", then network_id (16 bytes), seq (i64 big-endian), event time (i64 big-endian Unix microseconds), actor kind, actor id, action, target kind, target id, result and request id, strings u16-length-prefixed and ids as 0x00 when absent or 0x01 and 16 bytes. Each row stores its own `prev_sha256`, so a retained run verifies from its oldest row after the 400-day sweep; when every event of a network has aged out, its next event starts again at seq 1 from the zero value, which a reader sees because seq 1 follows a later time, and an event's time never falls below the previous event's (owner decision 323).
- **Server-visible fields** and TTLs: §2.8's api-1, api-3 to api-8, api-11; member, IdP, IdP-identity and webhook rows stay until removed.

### 7.12 Network names for teams

All three rename routes (server/controller/account_controller.go:13,160-256) call one `model.RenameNetwork`: §12's label rules and reserved list, network create's check for names that could pass for another network's or URnetwork's own (one edit apart, or drawn alike), 2 per day, the Admin permission, an admin event, a `network_name_reclaim` tombstone, and refusal of any name in `dns_label`, label or alias, live or tombstoned (§12.5). The tombstone holds a released name for 24 h, or for 90 days where the network had it for 30 (Q-TEAM-9), and that network may take it back meanwhile. Create and claim read tombstones; deletion writes one. Policy names networks by id, so a reclaimed name captures no grant.

**A name can be claimed (owner decision 928; [DESIGN-NAMES.md](DESIGN-NAMES.md)).** A person who proves an X account gets the network name that matches its handle: at once where it is free, after 7 days' notice where another network has it. A trademark's or a public likeness's owner claims one with evidence, and anybody can report a name; a person decides these, with an agent that prepares the case. Only the name moves: the label, devices, files, plan and mail stay. X and Microsoft are platform sign-ins beside Apple and Google.

### 7.13 Alternatives considered

| Option | Pros | Cons | Verdict |
|---|---|---|---|
| Cap member devices at 1,000, or grow the config tree | no member wraps | the cap refuses Teams past ~330 members; 5,000 leaves make a 7.9-14 MB tree | rejected (owner decision 144) |
| A recovery key alone signs authority statements | a lone Owner recovers | bypasses k of n | rejected (owner decision 127) |
| Recovery keys sign only AuthorityProposals | one recovery signature per statement | admins who all lost their devices cannot reach k | rejected: a recovery cosign restarts the window (7.9) |
| A void restores the member's newest earlier binding, whose scoped admissions activate through the 72 h window (owner decision 149) | a member whose code a thief re-bound from a device with no live presence key still self-admits with the old code | two proposal kinds every base carries, restored branches in the verifier and its tests | removed before the format froze (owner decision 592): a void leaves no binding, and a fresh code or an admin's admission follows |
| End a Delegation's admissions at every drop of its key | a copied bundle stops at any agent's revocation or Suspend | one CI agent's removal or Suspend stops the pipeline's enrollments until an admin re-issues its secret | rejected: its `DelegationRevoke` or a compromise revocation of one of its agents ends it (7.9's delegation row) |
| Community's control repos hosted, its content local (the option recommended to the owner) | one policy and log per network at api, server gates for every tier | URnetwork holds Community's policy and membership graph | not taken (owner decision 816): every repo local (7.9's Local stores) |
| Gates enforcing a Community network's log through api once a store indexer holds it | server defense in depth wherever a network store exists | URnetwork holds that network's policy graph; two code paths for the log | not taken (owner decision 816) |
| Re-sequencing a moved store's log at its destination | no handoff to coordinate | every reader forks, as a re-sequenced site loss would | rejected: a handoff moves the log whole, positions unchanged (D-TEAM-36) |
| api's store row and receiver row, written by devices and read as hints (the first fold's draft) | a holder known while it is offline | two server tables of a Community network's storage and mail, kept in step with what actually listens | not taken (owner decision 816's answer 23): §9.6's live listeners list (D-TEAM-37) |
| Reach between a Community person's devices only through a store indexer | one store; no pairing to undo | a person with no always-on computer has devices that share nothing | not taken (owner decision 816's answer 19): pairing (D-TEAM-41) |
| Pairing islands on api's client list, with no comparison | no digits to read | a server-minted client would reach an island's device as the member's | rejected: the pairing number on both devices (D-TEAM-41, D-TEAM-42) |
| A pairing admitting the other device as a full member device of the island, its storage and keys included | a paired device reads the other island's content, mail among it, from its own engine | each device would no longer see only its own storage, and the island's keys would leave it | not taken: pairing is for reach alone, bit 5, mail coming through the receiver's remote mail service (D-TEAM-42; §15.4's D-MAIL-22) |

### 7.14 Decisions proposed

**D-TEAM-1 (proposed).** P0 stage 1 refuses child and admin-refused tokens on all 38 routes before any sidecar, after 14 days log-only, confines `strict_exp` bearers to 7.4's route allowlist and closes AUTH.md:202. *Why:* owner decision 45.

**D-TEAM-2 (proposed).** `admin_user_id` moves once, when a team is created or a personal network converts into one, to a synthetic owner-of-record, and stays immutable under it from then on (owner decision 934); a team's tagged clients are minted on it, and api takes a credential naming it only as a client credential of an active tagged client of that team or of that client's window and forwarding clients, refusing every other token that names it (owner decision 700). The account permission remains personal. Team deletion requires Owner. A personal network still checks `admin_user_id` (§7.5, QD-1722). *Why:* the refusal cache stays sound, the exception keyed by client; tagged agents are the network's (owner decision 83).

**D-TEAM-3 (proposed).** Seven built-in roles, signed in the config repo, beside a team's own roles, compiled into the signed policy's groups, tags and rules, several a person or device (owner decisions 909, 911); unmapped routes are owner-only. *Why:* fails closed, and enforcement stays §8's.

**D-TEAM-4 (proposed).** OIDC only, keyed `(idp_id, sub)` (7.6). *Why:* blocks IdP-asserted and pre-registration takeover.

**D-TEAM-5 (proposed).** Auth keys replace `urn_` keys for `ur connect --token`; a pre-approved key's Delegation secrets ride a client-only bundle (D-TEAM-22). *Why:* scoped, expiring, revocable.

**D-TEAM-6 (proposed).** OAuth clients mint ≤1 h auth keys; CI's Delegation admits their sidecars. *Why:* the server cannot admit.

**D-TEAM-7 (proposed).** `ur-cli` tokens last 1 h, need code-matched consent and bind by DPoP to one command, whose method, path and body their `cmd` claim covers; api spends the jti in the command's transaction. *Why:* agents can drive the browser.

**D-TEAM-8 (proposed).** The exchange trades a client JWT and ClientKey proof for a 15-min, one-audience token scoped from the projection and voided by `rev/`. *Why:* owner decision 2.

**D-TEAM-9 (proposed).** Tags, groups, device names and sponsors live in the config repo. *Why:* owner decisions 46, 83.

**D-TEAM-10 (proposed).** Removal denies at the server at once, and evs refuses writes until a generation covering it is claimed (7.10). *Why:* nothing removed reads new data.

**D-TEAM-11 (proposed).** Server audit `network_admin_event`: hash-chained, no IPs, 400 days, webhook. *Why:* the server executes admin actions.

**D-TEAM-12 (proposed).** 7.9's records freeze in v0 as §6 `Signed` statements; authority statements (the four config-signing roles and their devices) need `authority`: k of n, a recovery key counting as one under the recovery window and its veto (7.9). *Why:* owner decisions 3, 5, 110, 127.

**D-TEAM-13 (proposed).** One rename function; create reads tombstones; deletion writes one. *Why:* closes three takeover paths.

**D-TEAM-14 (proposed).** Sidecar-held child and admin-refused tokens expire after 7 days under `strict_exp`, which one verifier enforces everywhere, and renew only with the ClientKey proof. *Why:* owner decisions 103, 131, with no app release.

**D-TEAM-15 (proposed).** Edge login issues members a 60 s, nonce-bound, one-origin ID token; its session counts only on same-origin requests or navigations (§13.7); an origin carries its port when it is not 443, so each tlsedge port is its own origin and audience (owner decision 311). *Why:* no open redirect, replay or cross-network forgery.

**D-TEAM-16 (proposed).** A member's consented devices admit its untagged devices unless `self_admit` is off, and revoke them whatever `self_admit` says; its recovery key admits them too, with one admin's cosign while `self_admit` is off; admins alone add no other reader to owner-bound repos (§8.5); tag owners and Delegations admit within scope. *Why:* owner decisions 5, 63, 112, 126.

**D-TEAM-17 (proposed).** One authorization log per network, on Community one per local store, which its holder sequences (D-TEAM-34); positions rise, entries chain by hash and never fall, and HeadCheck compares (n, A_n), unwitnessed writers in shared groups stopping at `witness_bound_hours` and those in own groups only alarming. *Why:* the server can only withhold, visibly once a HeadCheck crosses the split (owner decision 129; §2.8).

**D-TEAM-18 (proposed).** Every admitted sidecar reads the config repo and the team directory by wraps, with no rank and no cap on member devices; an admission's signer delivers there and a revocation's rotates (7.9). *Why:* owner decisions 114, 128, 144, 182, 1598.

**D-TEAM-19 (proposed).** One linear, hash-chained authorization log per network orders bases and statements; its position n is the projection version and (n, A_n) the pin every consumer names; api's If-None-Match PUT of `proj/<network_id>/<n>/_` linearizes it, on Community its store's holder's (D-TEAM-34), within per-network append limits; no base lowers its config head or fold point, and a config writer folds it every 1,024 entries or 24 h; after a site loss, member devices' verbatim entries resume it unchanged, each adopted once devices of two members hold it; a base carries the verdict of every entry in its tail and the repos its own head change shrinks, and its rows every open proposal, each holding designation and each cascade's spans, so a new device and a gate reach a long-running reader's S(n) without judging a tail (7.9; owner decisions 314, 315, 325, 330). *Why:* bases plus delta sequence numbers commit neither content nor order, so readers could agree on different states; a re-sequenced log would fork every reader, and one device's upload could pre-empt a position.

**D-TEAM-20 (proposed).** Every log statement carries a StatementHeader (network, the signer's AuthPin, nonce, not_after ≤ 7 d), refused when off-chain, more than 4,096 positions old or before the retention point, expired or repeated, a statement's id being the hash of its signed bytes (purpose, type and body), never of its wrapper; type rules close the rest (7.9). *Why:* typed signed statements still need replay rules, which every reader present must judge alike and every later one takes from the next base, and an id over the wrapper would let a server replay a statement under a new one.

**D-TEAM-21 (proposed).** k-of-n and recovery-signed statements are an AuthorityProposal plus AuthorityCosigns, counted per distinct member; an authority statement with a recovery-key signature, in its proposal or a cosign, stays pending, delivering no key to the proposed device, until an api tick 72 h after its newest such signature's entry with no valid RecoveryVeto, and a veto kept off the log forks only devices that held it before the activation; open proposals ride ProjectionRows across folds, so a cosign, veto or activation after a base finds them at every verifier alike (7.9; owner decision 314). *Why:* owner decisions 110 and 127 need a wire form, a clock and an activation path, a late recovery cosign must not skip the window, and a veto's `at` is its signer's claim.

**D-TEAM-22 (proposed).** A pre-approved auth key carries its Delegation's seeds only in a client-only `#<bundle>` split off before any request; enrollment has no field for it and api refuses an `auth_key` containing `#` (7.8). *Why:* the server must never receive admission authority or read keys.

**D-TEAM-23 (proposed).** JIT links an IdP identity to an existing user only after that user logs in with its existing credential in the same flow (7.6). *Why:* a verified-domain email alone would hand a pre-registered account to the IdP.

**D-TEAM-24 (proposed).** `SidecarAdmit.capabilities.read_only` limits a device to reading, its own sign-out, its own key upkeep (its ReaderKeys, under the r scopes §10.6 maps), receipts and HeadCheck; it is never one of k, and never delivers a key. From M13a ur.io's page Worker is admitted without it, a full member device (owner decision 794). *Why:* a read-only browser must not carry its member's signing authority (owner decision 76's served code), which the owner chose to give ur.io's page Worker at M13a, accepting EX7's widened label (§2.8).

**D-TEAM-25 (proposed).** SCIM removals deny at once and are cryptographic only once an admin device, or the admin's indexer that `ServiceSettings.scim_signer` names (owner decision 150), signs the MemberRevoke (7.6). *Why:* a server queue is not a removal.

**D-TEAM-26 (proposed).** `SidecarRevoke{reason: compromise, since_n}`, `since_n` a required position, parks the closure P of what the device signed in entries from `since_n` on, and is refused if P holds one of its signers: each sidecar whose admission it or a sidecar in P signed, whose park such a sidecar's AdmissionConfirm lifted, or whose consent rests only on such a sidecar's OwnerConfirm, a confirmation of a device already unparked and consented adding none, each sidecar a recovery key admitted under a binding one of them signed, and each admitted under a Delegation one of them signed, which is void, while the Delegation that admitted the revoked sidecar, if one did, ends at the revocation, each sidecar it admitted from `since_n` joining P (D-TEAM-30); their RecoveryBinds and Rebinds, KeyRegisters and EvsShares there are void, and a binding a void restores is no current binding: it takes no wrap or keychain seal, its member's devices re-sealing, and admits only through the vetoable 72 h window, a scoped admission as an AuthorityProposal with no counted cosign (owner decision 149); each device that sealed keychain.wrap to a voided binding is listed, and revoked for compromise and enrolled anew if its backups may hold that sealing; only a signer outside P lifts a park or re-signs a voided record, and a consent resting on P's signatures returns only through the member's consented device outside P; grants, approvals and config heads signed in P stand until revoked, listed for admins (7.9), and a record a head carries forward unchanged stands under its first signer whatever befalls that signer, readers keeping a byte-identical record unjudged (owner decisions 698, 699); after a compromise rebind at r, a revocation's proposed since_n is clamped to r + 1 for the rebind's signer, which goes last, revoked by the replacement it enrolls, and for any device whose closure would reach it (owner decision 212); signed by a sidecar that registered a live presence key, it carries that key's countersignature (D-TEAM-32; owner decision 185); rows keep every confirmation with its signer, position and whether it lifted a park, so api and the gates build P from rows alone, as readers do (7.9). *Why:* a stolen device's admissions, and what those admit, bind or register, must not survive it; an entry position, unlike a signer's `at`, cannot be backdated; a revocation must neither freeze its own signer nor hand back a retired code, nor may a stolen device's redundant confirmations pull the devices that would revoke it into P; and a voided code must open no keychain.

**D-TEAM-27 (proposed).** A network designates its indexers (§3.6) by `IndexerSet` statements in the config repo (7.9): an Owner or Admin at network scope, a member's consented device at member scope for that member's own devices, and the subject itself to retire either; a designation names services, grants no key, grant or read, and decides only who runs a service first, or on Community where its network store lives (D-TEAM-35), so each service keeps a fallback when none is designated. A network starts with none (owner decision 177). For search, a designation also bounds which devices a phone asks, so a query reaches only designated devices (owner decisions 175, 178). *Why:* owner decisions 150 and 177; owner decision 126 leaves members' own repos to their own devices, and a duty must never widen reach.

**D-TEAM-28 (proposed).** `team-create`'s first Owner device files the directory's `RepoCreate` after the config's first base, and the team record's right after it, which a Team may delete and so decline (7.5; owner decision 303). One directory is live in a network; once a person deleted it, only a person's `ur admin directory new` files the next. `ServiceSettings.directory`, signed by an Owner or Admin, holds the team's defaults: for runs (auto unless set) and for workers (on). *Why:* owner decisions 170 and 171; one record holds a network's defaults (7.9).

**D-TEAM-29 (proposed).** Whichever device admits a member's page Worker, an admin's where `self_admit` is off included, signs in that act, under its one presence check where 7.9's presence row asks (owner decision 187), `SidecarRevoke{reason: removed}` for each of the member's browsers that signed no ReaderKey for `stale_leaf_days` (90; owner decisions 1593, 1598), asking gkm again before each post or retry; the person reads before the yes which browsers go, by name and last use, and the act revokes exactly these (7.10's `stale` row); from 90% of the network's `config_admissions`, which an admin's device reads from `GET /sidecar/limits`, every admin device lists each member's page Workers but its newest for an admin to revoke (7.10's `cleanup` row). *Why:* with `self_admit` off no member device admits, so a weekly re-enroller's evicted Workers would pile up toward Team's 5,000 `config_admissions` (§20.4); an open browser signs a new key every 6 days, so one silent for 90 is closed; and a member with no device that answers, such as one with only page Workers, would reach the cap unseen, while an admin may revoke a member's device (owner decision 126), so admins see the pile and free it first.

**D-TEAM-30 (proposed).** A Delegation other than a forwarding one (D-TEAM-33) admits only sidecars carrying exactly its tag_ids and, unless ephemeral, a `not_after` no earlier than its own, up to `max_admits`, which rows count for its life; it ends at its `DelegationRevoke`, its void or a compromise revocation of a sidecar it admitted, after which api and every reader refuse an admission its key signs; a `DelegationRevoke` with `since_n`, and that compromise revocation, park the sidecars it admitted from `since_n` on as the cascade parks, the rest reading on as uncovered agents; a `Suspend`, or a lost or removed revocation, of one of its agents drops only its key (7.9's delegation row, §10.5). *Why:* a covered agent must read exactly what its Delegation's key opens; every copy of a reusable auth key holds the signing seed, which an honest daemon's erasure cannot reach and a colluding operator's fresh client cannot stop, so a leak needs a customer-signed end with a positional park; ending admissions at every key drop would stop a CI pipeline's enrollments at one agent's removal.

**D-TEAM-31 (proposed).** A tagged sidecar's revocation or `Suspend` shows a plan that names the agent, its Delegation's shared reader key and that Delegation's admission authority apart, with the agents and repos each reaches; `--compromise` ends the Delegation, any other act offers `ur admin delegations revoke`, and revoking an auth key at api alone says that a copy of its bundle still admits (7.10's agents row). *Why:* the three are separate capabilities, a person stopping a leaked key must see which one each act ends, and only the customer-signed end stops a copied bundle.

**D-TEAM-32 (proposed).** A `SidecarRevoke{reason: compromise}`, a presence key's `KeyRegister` or `KeyRevoke`, any other `SidecarRevoke` or `Suspend` of another sidecar, a `DelegationRevoke` with `since_n` > 0 and a `RecoveryVeto`, a `SidecarAdmit`, `AdmissionConfirm` or `OwnerConfirm` of an untagged sidecar, an AdminSet change, a `MemberRevoke`, a `RecoveryBind` or `RecoveryRebind`, every Delegation of an auth key, whose holder brings devices in with no question, and neither a forwarding one nor a Go app's (owner decisions 1611, 1621), and an `AuthorityProposal` carrying one or an `AuthorityCosign` of it, signed by a sidecar that registered a live presence key, carry that key's countersignature in §6.9's `Signed.webauthn`, which api, evs, gkm and every member device verify, each statement alone by its inclusion path to the act's Merkle root, UV required; a sidecar with none signs on its person's confirmation (D-CORE-13) (7.9's presence row). *Why:* owner decisions 185 and 187: a presence check that only the signing device ran was skipped by modified software on a stolen unlocked device, which could then lock the member out; one prompt must still cover an act of several statements that land separately; without the `KeyRegister` rule a thief would register a key of its own to countersign with; without the `DelegationRevoke` rule a compromised device would park other devices with no presence check (owner decision 192); and without the admission, confirmation and binding rules a thief would admit a device with no key, or rebind the member's recovery code, and act from there (owner decision 189); and without the Delegation's rule a thief would make a key that lets in any number of devices.

**D-TEAM-33 (proposed).** A sidecar authorizes its app's forwarding by a forwarding Delegation that it alone signs, naming the keys its VPN component generated: it admits nothing, its key signs only that sidecar's `WindowDelegation`s, its reader key reads the config alone, a newer one supersedes it, and it has no `not_after`, ending only at its `DelegationRevoke`, its sidecar's revocation or its void (7.9's forwarding row; §18.6); api answers a forwarding client at the exchange only while it is the newest active forwarding child of its sidecar's current bound client, so a superseded Delegation's client stops at the next one's mint (7.8; owner decision 331). *Why:* owner decision 197's self-contained forwarding, on the Delegation's existing signer path, rows, reader wraps, revocation and cascade, without a second sidecar per device or an expiry that would wait on the app.

**D-TEAM-34 (proposed).** On Community each local store's authorization log is its holder's: an island's from its device's own first-use Genesis, sequenced by that device's storage service, and the network store's by its store indexer's; a holder plays every role 7.9 gives api, checks, bodies, codes, limits, ticks (its own recovery activations, and reaps of ephemeral admissions api's identity lookup shows gone), retention and clock, answering 7.9's log routes on its `evs/store` socket to its peers by their socket identity, and api holds no Community log, entry, rows, `network_acl_head`, `{acl_}` key or row of its stores, §9.6's listeners list naming each holder (7.9's Local stores; owner decision 816's answer 23). *Why:* owner decision 816's "Everything local" puts the control repos on the devices, and its "Indexer runs evs" keeps one code path, so the holder runs api's log code as it runs evs's. The holder's own clock makes these ticks, which owner decision 1158 needs.

**D-TEAM-35 (proposed).** `IndexerSet.store` (field 6, in the clear; `IndexerRow.store`, field 7) names a Community network's store indexer: signed by an Owner's device at network scope; its subject an always-on `ur daemon`, a cloud indexer included, or the network's indexer enclave only where the incarnation it follows carries capability bit 4, `persistent_disk`, which an admission sets only on a qualifying volume, a cloud enclave's always and a provider enclave's once its provider qualifies (DESIGN-COMPUTE.md §11.15); refused by readers for an ephemeral, read_only or agents' enclave subject and for an indexer enclave without bit 4; never held for good by an app or browser build; the earliest standing one holding; ignored on a hosted store; designated by `ur indexer add --store` on its host or from an app on an Owner's device for a daemon that device's island admits or is paired with, an Owner's own, which island is the network store in place, that device holding it until the one named takes it over, an app or browser build among them for its own island alone; moved or removed only by a migration, whose wizard signs the new and old designations at its start, a retired or revoked store indexer holding its store as the move's source until it moves; on an indexer enclave, the store directory alone on its persistent data disk, reattached at a restart and copied or reattached at a planned move (7.9's Indexers). *Why:* owner decision 816 names the store indexer as an always-on indexer the person runs, one store at a time, and its answers 11 and 12 let the indexer enclave hold it only on a volume that outlives incarnations, which owner decision 817's cloud enclaves have and no other provider offers yet; a capability bit its verifying admitter sets is a fact every reader can check, and a signed designation lets every device agree where the store is without asking a server.

**D-TEAM-36 (proposed; its hand-back through the adopt route decided by owner decision 816, answer 20).** A log moves between holders only whole, at a handoff, and first: a migration that moves a whole store (a designation's seeding, a store's move or removal, an upgrade's first migration, a downgrade) has its source stop at its tip once the destination holds every entry from the retention point, answering later appends `local_store_moved`, and its destination verify the log and sequence from tip+1, before the config and repos move, the source judging the pushes it still takes against the new holder's log; an upgrade's first migration hands the log to api by `POST /network/config/adopt`, which api checks as a new device and as a site-loss upload and by descent, from C_0 or from the first retained base (owner decision 1287), refusing a second but for a renewal within a downgrade's or lapse's grace, which returns its own log's entries past api's tip at their positions, gates enforcing it again and content moved down coming back up through the wizard (answer 20), and until which it takes no base 1 for a network whose sidecars enrolled while it was Community; at a downgrade api stops (`local_store`) and the destination's holder continues from api's tip, the log taking no entry until a destination exists; a migration into a store with its own log moves no log, its config merging by a config writer's review and signing and its admitted sidecars listed for re-admission (7.9's Local stores). *Why:* owner decision 816's upgrade and downgrade rows ("api verifies the migrated log from its Genesis", "continues it from api's tip"), and its answer 20, "Hand the log back (Recommended)": "Paying in a grace makes the hosted store current again: api verifies and re-adopts the log from the local holder through the adopt route, and gates enforce again. Content moved down comes back up through the migration wizard."; positions and digests that never change fork no reader, as site loss already requires (D-TEAM-19), and two logs cannot be spliced; the destination judges each copied statement's pin against the log, which it must therefore hold first, and the hosted store can only after the adoption. *Amended (owner decision 1287):* a log that no longer has its first base may be handed to api from the oldest base it still has, and devices still check all of it, signatures included. *Why:* api checks no config push's signer, so the older pushes would add nothing to that base's signature, and past about 3,500 versions they no longer fit in one request.

**D-TEAM-37 (proposed; its discovery by the sockets service's list decided by owner decision 816, answer 23).** A device that its network's current store does not admit (an island's device once a network store exists, a new device, a recovering one) learns of that store from §9.6's listeners list, whose `evs/store` entry marked `network` names its holder and its Genesis's SHA-256, live and to the network's own clients alone, routing metadata and never policy, api keeping no row of it, and joins that store only by an ordinary admission there, before anything of its own moves: it dials the holder's plain `evs/store` (§9.4) for the pre-admission routes, holds the store's Signed Genesis to the entry's hash, and the migration wizard's first step has the person compare §5.6's safety number over that Genesis on it and on a device of the store, which then signs the admission and delivers its first config key, a device paired with the designating device joining with no second comparison, its pairing having verified its identity key, its full admission replacing its bit-5 one (D-TEAM-42); an agent's auth key bundle names its store's holder; a code-only recovering device takes the offer from any device of the store and admits itself by its recovery key; before admission a holder answers a client holding the store's anchor only the log's routes and its own member's recovery wraps, as api and gkm answer an unadmitted client; an island's holder serves its own device and the tagged and ephemeral sidecars its config admits, giving another member device only the pairing route and a paired one only that route's paired forms and a receiver's remote mail (7.9's Local stores; §6.4). *Why:* owner decision 816's "each device sees its own storage" until an indexer exists, and its answer 23, "Sockets lists listeners (Recommended)": "Devices find the store's holder by listing `evs/store` (marked `network`) and the receiver by listing `smtp/25/mx`. api keeps no store row and no receiver row; admission still compares safety numbers."; a store's existence learned from anything unsigned must not move a device's content or keys, and a safety number is the design's one check for a device's first sight of a genesis (EX5).

**D-TEAM-38 (proposed).** On Community api reads no log, and Community's rules, the exchange's, the gates' and enrollment's below, apply as well, while api holds no entry 0 or once api stopped its log for the network's own store (§7.9's downgrade row), to a Pro network whose store is its own devices', having neither a compute plan nor a Team, its first device enrolled on Pro included (the owner, 2026-12-22: "Same rules as Community"), and to an upgraded network with sidecars enrolled while its store was its own devices' (`model.NetworkLogLocal`; QD-1578); api decides both from its own rows of the plan, the renewals and the enrollments, never from a device's word, and a compute plan's or a Team's network enrolled there keeps every check: its exchange checks no admission, issues sockets, dns, certs and mail tokens to any active sidecar client of the network with `proj_v` 0, support's token with its scopes by api's record of the client, and no evs or gkm audience outside a downgrade's grace (7.8); enrollment answers no `no_genesis`; edge login checks only that the host is one of the network's names; it owes no notice for a statement; and the revoking device of a signed revocation, but an unpairing's (`unpaired`, which leaves its device a client of the network, api refusing it here), also removes the revoked client at api, by `POST /network/remove-client {signed}` carrying the Signed `SidecarRevoke`, a `MemberRevoke`, or a `SidecarRevoke` inside an `AuthorityProposal`, which api takes from an untagged, non-ephemeral sidecar client of the network when the statement verifies under the caller's binding key, its identity key, and names one of the network's sidecars of the caller's member, or any where the caller's member holds Owner, Admin or IT admin in api's member rows, applying it as a sidecar-kind removal, so the identity turns revoked (QD-1568), and keeping nothing but the admin event; until it lands, gates pass the revoked client and devices refuse it (7.10). *Why:* owner decision 816's "URnetwork holds none of a Community network's policy or membership graph"; api's own rows, clients, keys and sign-ins, stay its to act on, and a signed statement checked against api's own identity rows lets the revoking device end a removed client's server-side reach at once with no log at api.

**D-TEAM-39 (proposed).** A Community store restored from an export, and a holder whose tip lies below a device's pin, as after a host rolled an indexer enclave's disk back, append nothing until they have adopted the entries devices retained past their tip by 7.9's site-loss upload and adopt rows, the holder playing api, one member's devices sufficing in a personal network, and needing no `reseed` switch; devices refuse the lower head meanwhile and re-deliver their write queues (7.9's site loss and Local stores). *Why:* an export, or a rolled-back disk, is older than the devices' pins, so a holder appending at its tip would fork every newer device, which site loss's adoption already prevents (owner decision 816's answer 12: pins catch a rollback).

**D-TEAM-40 (proposed).** The apps' cloud wizard enrolls each VM it makes in the person's own GCP project or AWS account with a single-use auth key that expires within 15 minutes of minting, never pre-approved, passed in the VM's startup metadata or user data (7.8); a member device admits the VM as any new device: a cloud enclave only after verifying its SEV-SNP or TDX evidence against the image measurement URnetwork publishes, setting capability bit 4, `persistent_disk`, which readers refuse on any admission that is not an enclave's; a cloud indexer only after the wizard's device matches the enrolled sidecar's identity key with the one the VM reports in its serial output through the person's cloud credential; then the wizard designates a cloud indexer or the indexer enclave, with `store` on Community where the person chooses it as store indexer, an agents' enclave taking none (7.9's Cloud enclaves and cloud indexers). *Why:* owner decision 817's enrollment rules ("single-use", "expires in minutes", "a member device approves", evidence first for an enclave); a headless VM shows no safety number, and the person's own cloud account is a channel that bypasses URnetwork, so the device makes the comparison; 15 minutes covers a confidential VM's slower first boot.

**D-TEAM-41 (decided; owner decision 816, answer 19).** With no store indexer, two Community devices holding islands pair directly: both show one pairing number, made from both identity keys, and the person confirms it on both devices; each island then admits the other device in its own config, under its own authority, no server being trusted for it, the comparison the only trust step; paired devices reach each other's services under each island's policy, which the design reads as reach alone, their listed services, bridge entries and a remote Harness's attach, never their storage (D-TEAM-42, §8's D-ACL-29), at overlay addresses derived from each device's id within the network's block, so islands never collide (§17's D-BRIDGE-29); unpairing is a revocation in either island's config, of that admission alone, the device staying a client of the network (D-TEAM-42); designating a store indexer retires the pairings, the network store's config admitting every device that joins through the migration's admission step; pairing rides sockets, so it lands at M5 (7.9's pair, unpair and retire rows). *Why:* the owner's answer 19, "Pair islands (Recommended)": "Two devices pair directly, comparing a safety number on both, and each island admits the other device in its own config. Paired devices reach each other's services under each island's policy, with addresses derived from each device's id so islands never collide. No server is trusted, and a later store indexer replaces the pairings."; reach only through a store indexer, and trusting api's client list for reach, were not taken.

**D-TEAM-42 (removal clause declined by the owner 2026-12-02, QD-1682).** “End unpaired, re-pair.” Pairing's mechanics, for reach alone, since owner decision 816 has each device see only its own storage: an island's holder answers another member device's pairing route, `POST /evs/v1/store/pair {offer | confirm | cancel}`, a pre-admission route on its `evs/store`, only while its person has pairing open, refusing a client api lists as tagged, by `GET /sidecar/identity?client_id=`'s `tagged`, read at the route and failing closed while api is unreachable (QD-1560), and gives a device it is paired with that route's `unpair` and `reach` forms and, where its device is the network's mail receiver, its remote mail routes (§15.4's D-MAIL-22), never evs's, gkm's or the log's; both devices show §5.6's pairing number, over the network's id and the two identity keys in byte order, and each signs on a match its person confirms, filing once the other confirmed too, a mismatch cancelling both (§5.8's `storage.pair`, `ur pair add`, never MCP); the admission is a `SidecarAdmit` under the member with capability bit 5, `paired` (`SIDECAR_CAPABILITY_PAIRED` = 32), which readers take as the member's device for reach rules and a remote Harness's attach alone, never for a kind default, grant, share, deposit, key, config read, signature or count toward k of n, so the island delivers it no key and it reads none of the island's storage or config; each device answers the other, by the route's `reach` form, only what reach needs, its derived address with its i, the subnet routes it serves the other and the token path of each blinded name it listens on that its policy lets the other dial, never `K_sock`, the config or the policy, listed entries' badges coming by the live `LISTENERS` ask, so a paired device reaches only the device it paired with, never that island's other sidecars but by §8's D-ACL-28; browser devices, the page Worker and the extension, pair with none ([Later](DESIGN-DEFER.md#sdk-browser-island-pairing); §18's D-SDK-40); a bit-5 admission grants reach only while its store is an island, so a store indexer's designation retires it in the seeding island and a device's full join there replaces it, with the same identity key alone (DESIGN-DETAILS.md 5.2.3's same-id replacement; QD-1570); an unpairing is a `SidecarRevoke` with reason `unpaired` (`SidecarRevokeReason` 5), kept in `SidecarRow.revoke_reason` (24) and ranked below `lost` and `removed` and above `reaped` (QD-1561), which readers take as `removed`, which rotates nothing, the device holding no key, and which removes nothing at api, the device staying a client of the network, api refusing `remove-client` with it; the unpairing device hands that revocation to the other by the route's `unpair` form, and the other refuses it locally at once, with no signature, and revokes in turn at its person's answer to the notice (QD-1577), so one unpairing ends both directions, and a later pairing's bit-5 admission lifts an `unpaired` revocation alone; after removal of a store indexer down to one device, including at downgrade, each other device starts an unpaired island. Reach between those islands requires the ordinary pairing route and a new comparison. bit 5 and reason 5 are reserved at M2 with 7.9's records and filed from M5 (7.9's pair, unpair, retire and handoff rows). *Why:* the owner's answer 19 gives paired devices each other's services, and owner decision 816's words, "each device sees its own storage", keep storage, keys and the config with their own island, a token path per dialable name being the least that reaches a blinded socket, so the admission must say it is for reach alone, which readers can check only from a mark it carries; one number both devices show binds both keys only if each person sees it; an answer never confirmed must admit nothing; api's tagged flag can only refuse; an unpairing ends an admission in one island, not the device's place in the network, so it must not reach api, and only a mark on the statement tells the other device and api which it was; a comparison at the old store's join authorized that join alone. Restoring reach on independent islands takes fresh confirmation.

**D-TEAM-43 (proposed).** api's tokens and `rev/` objects carry RSA-3072 (PS256) and ML-DSA-65, both of which must verify; an ID token for an outside relying party is RS256 alone. *Why:* owner decision 821's answer 3, "Both in version 0"; whoever could find a P-256 issuer key could pose as any device to the services.

**D-TEAM-44 (proposed).** Rows, pins and links hold a signing key's 32-byte hash; the whole key is kept once, in its admission and at `keys/<hash>` in the config, and fetched by hash. *Why:* owner decision 821; a 1,984-byte key in every row would make a 5,000-device network's state 10 MB, past an iOS extension's memory.

### 7.15 Open questions

**Q-TEAM-1.** How far does the P0 go? **Decided by owner 2026-11-03 (owner decision 45):** three stages, the last a hard gate (7.4). *Residual:* none.

**Q-TEAM-2.** Convert personal networks? **Decided by owner 2026-11-03 (owner decision 55):** (a) no; new team networks only. **Amended by owner 2026-11-30 (owner decision 934):** yes, in place, as owner decisions 911 and 920 have it: team-create converts the caller's personal network, its clients, config repo, mail addresses and storage staying, and a Pro subscription's unused time is credited to Team (7.5, §20.5). *Residual:* a team's last Owner cannot delete their account until another member is Owner or the team is deleted (7.5; owner decision 329).

**Q-TEAM-3.** Is SCIM in Team v1? **Decided by owner 2026-11-03 (owner decision 56):** (a) yes. *Residual:* none.

**Q-TEAM-4.** OIDC or SAML? **Decided by owner 2026-11-03 (owner decision 46):** (a) OIDC; SAML-only customers broker through an OIDC IdP. *Residual:* none.

**Q-TEAM-5.** Is the key authority opt-in? **Decided by owner 2026-11-03 (owner decisions 3, 45):** no; enforced from v0, member-signed admission subsumed. *Residual:* none.

**Q-TEAM-6.** How many signatures admit? **Decided by owner 2026-11-03 (owner decision 110):** (a) one; AdminSet and authority-key changes need k of n. *Residual:* none.

**Q-TEAM-7.** Cross-cutting (§2). Does the server hold the member directory? **Decided by owner 2026-11-03 (owner decision 46):** only users, emails and roles (§2.8 api-3). *Residual:* none.

**Q-TEAM-8.** Do a departing member's tagged agents leave? **Decided by owner 2026-11-03 (owner decision 83):** (b) no; they keep their tags' grants under `SponsorSet` (7.10). **Amended by owner 2026-11-23 (owner decision 775):** an enclave incarnation carrying bit 3 is the exception: its sponsor never moves, readers refusing a `SponsorSet` naming it, and a member's leaving or removal revokes their enclave incarnations with their devices. *Residual:* none.

**Q-TEAM-9.** How long is a released name held? **Decided by owner 2026-11-03 (implied by owner decision 83):** (a) 24 h, and 90 days for a name that the network had for 30 (DESIGN-NAMES.md). *Residual:* none.

**Q-TEAM-10.** Cross-cutting (§5.6, §10.4). May a member's own device alone admit that member's new device? **Decided by owner 2026-11-04 (owner decision 112):** (a) yes, as a scoped statement unless `self_admit` is off; an AdminSet member's new device still needs k of n, its existing device counting as one. It subsumes §10's DeviceAdmit; the signer commits the config group's Add or, if wrapped, a first wrap (owner decisions 128, 144). *Residual:* none.

**Q-TEAM-11.** Cross-cutting (§5.9, §10.8). May a recovery key sign an authority statement? **Decided by owner 2026-11-04 (owner decision 127):** (b) as one signature toward k, after a 72 h window any admin device may veto. Teams with k > 1 still need other signers (owner decision 110); a personal network (k = 1) recovers alone after the window. *Residual:* §2.10's row for an operator colluding with a recovery-code thief: the window bounds admission, not reads, so the code reads at once what §10.8 says it reads, and keychain backups sealed to a code before its rebind or void stay open to it (§5.9). **Changed by the owner 2026-12-25 for Owners (owner decision 1355):** after the window an Owner's recovery key alone lets in one new device of that Owner, at any k. Every other statement still takes its k signatures. That device, and an Owner as a person, are suspended or removed only with an Owner's signature beside the usual ones (owner decision 1368). A device that came in with the same code can't stop a recovery: its veto, or an admin's compromise report on the device where the code was made less than 14 days before, only makes the recovery need its usual k signatures (owner decision 1376; narrows owner decisions 1343, 1350 and 1355). From 28 days after the code was made it brings the Owner in alone again, whatever is reported later (owner decision 1381). Its age is judged once, when a recovery's 72 h begin: one that needs signatures needs them to its end, and the person can begin another (owner decision 1392). Each recovery of an Owner that is started sends one mail to the address that person signs in with, which says when the new device gets in and how to stop it (owner decision 1377), or, where the code alone isn't enough, that an admin or another Owner has to sign too (owner decision 1389). That a device let in by a code needs a second person for its first 14 days isn't in the first release (owner decision 1382). The first release waits for these rules (owner decision 1375).

**Q-TEAM-12.** Cross-cutting (§8, §10, §11.13.1, §20). Who holds and writes a Community network's config repo and authorization log? **Decided by owner 2026-12-01 (owner decision 816):** its own devices, control repos included ("Everything local"): with no store indexer each device's island holds its own, and once one is designated its store indexer runs the same evs service and sequences the network store's log ("Indexer runs evs"); keeping the control repos hosted with content local, the option recommended, and gates enforcing a single store's log through api were not taken (7.9's Local stores; D-TEAM-34 to D-TEAM-39). *Residual:* none.

**Q-TEAM-13.** Cross-cutting (§2, §8, §9, §17). How do a Community person's devices reach one another with no store indexer, when each island's bridge state is its own? **Decided by owner 2026-12-01 (owner decision 816, answer 19):** "Pair islands (Recommended)": two devices pair directly, comparing a safety number on both, each island admitting the other device in its own config; paired devices reach each other's services under each island's policy, at addresses derived from each device's id so islands never collide; no server is trusted, and a later store indexer replaces the pairings (7.9's pair, unpair and retire rows; D-TEAM-41, D-TEAM-42, §8's D-ACL-29, §17's D-BRIDGE-29). The design reads it as reach alone, each device seeing only its own storage, mail on a paired device coming through the receiver's remote mail service (answer 25; §15.4's D-MAIL-22). Reach only through a store indexer, and trusting api's client list for reach, were not taken. *Residual:* §2.10's pairing rows.

**Q-TEAM-14.** Cross-cutting (§19, §20). What happens to a network's log when it pays inside a downgrade's or lapse's grace after its store moved down? **Decided by owner 2026-12-01 (owner decision 816, answer 20):** "Hand the log back (Recommended)": the hosted store becomes current again, api verifying and re-adopting the log from the local holder through the adopt route and gates enforcing again, content moved down coming back up through the migration wizard (7.9's downgrade row; D-TEAM-36). Returning to hosted only before anything moved was not taken. *Residual:* none.

### 7.16 Departures from PLAN.md

- **PLAN.md:119**, met in part (§8.16): stored rules are signed and encrypted, and every device reads the whole config (owner decisions 5, 6, 72).
- **PLAN.md:147** ("participants are leaves"): there are no leaves; every reader holds a delivery of each generation (owner decisions 114, 610, 1598).

### 7.17 Interfaces

- **Provides:** `ClientRefusesAdmin`, the `strict_exp` allowlist, the `forward_only` mark and its narrower allowlist (owner decision 197), preview gate, expiry and proof, roles; forwarding Delegations (§17.9, §18.6); 7.9's records (VersioningRules for §11.7 included), log, `AuthPin`, causal identities, presence countersignature rule (owner decisions 185, 187), verifier, read cache and site-loss resumption (§2, §6, §8-§11, §13, §16-§19); 7.9's Local stores for Community (owner decision 816): the holder's log roles and routes, islands, discovery by §9.6's listeners list, joins, island pairing for reach alone with its route, bit-5 admission (`SidecarCapability`'s `paired`), unpairing (`SidecarRevokeReason`'s `unpaired`) and retirement (answer 19), `AuthKeyBundle.holder_sidecar_id`, handoffs, merges, `POST /network/config/adopt` and restores, and `IndexerSet.store` with `ur indexer add --store` (§3.6, §5.6, §5.8, §11.12, §11.13.1, §20.7); capability bit 4, `persistent_disk`, and the cloud wizard's enrollment key and admissions (owner decision 817); `rev/` objects; 7.7's attributes; removal events; token exchange; enrollment, auth-key bundles and `ur-cli` (§5); edge login (§13); audit events; `IndexerSet` and `ur indexer add|rm|ls` (§3.6, §5.8, §11.13, §11.14, §15.5, §15.6, §16.8, §18.5; owner decision 150), with the Indexers paragraph's remote-search scope rule (§11.14, §18.4; owner decisions 175, 177, 178); the team directory's creation and `ServiceSettings.directory` (§16.11; D-TEAM-28).
- **Consumes:** §8 (policy, gate rows, `GrantActivate`, `Suspend`, consent, `OwnerConfirm`, `tagOwners`, `autogroup:sponsor`, `autogroup:dst-owner`, the ephemeral ceiling); §6 (push, `HeadCheck`, `Signed.type`); §10 (config and directory groups, key holders, wraps, the write gate); §11 (kind `config`, the head CAS); §5 (`sidecar_id`, binding, recovery key); §13.7 (cookies); §16 (presence and SSH keys, receipts, §16.11's directory); §18.8 (page Workers, the poll lease); §19.10 (re-seed mode); §20 (Team, `NetworkTierOf`, seats, `config_admissions`).
- **Subprotocol messages:** service 0x12, topic `team` (§6.11): `MembershipChanged`, `ApprovalRequested`, `AuthorityHeadChanged` (config head or log entry); 7.9's records are §6.11's 0x12xx `SignedType`s.
- **API routes:** all in connect/api/bringyour.yml (new 403 `RolePermissionRefused`), route_authz.go and sdk/api_network_credential.go:57.

  ```text
  Network, role-gated  POST /network/team-create; GET /network/members; POST /network/member-invite|member-remove|
                       member-leave;
                       POST /auth/network-switch; POST /network/idp|idp-remove; POST /network/domain-add|
                       domain-verify|domain-remove; GET|POST /network/auth-keys|oauth-clients; POST /network/auth-key-revoke|
                       oauth-client-revoke|audit-webhook; GET /network/admin-events|scim-changes;
                       POST /network/scim-token (Owner only; 7.6); POST /network/member-invite-accept
                       (the invitee's own sign-in, which every role may send, the invitee not yet a member;
                       7.5);
                       GET /oauth/applications; POST /oauth/application-revoke (the approver's own, and every
                       member's for Owners and Admins; owner decision 1131); GET|POST /network/team-charges
                       (read by every member; owner decision 1145; both pairs 7.8);
                       GET /network/clients gains acl_enforcing (owner decision 106); POST /account/api-key
                       gains scopes and expiry
  Public               POST /network/enroll; POST /auth/sso-discover; POST /network/member-invite-read (7.5);
                       GET /auth/sso/callback; /scim/v2/<network_id>/...; POST /oauth/device_authorization;
                       three new /oauth/token grants; published origins at /oauth/authorize
  Client               GET /network/config/projection?after= (genesis beside the entries at after=0); POST
                       /network/config/projection (with config_pushes and, at version 1, genesis)|delta;
                       POST /network/config/reseed (member devices but read_only ones, reseed only; 7.9);
                       POST /network/config/adopt (a Team's or a compute plan's network with no entry 0 at api, an
                       upgrade's first migration, with config_pushes from version 1 or from the first retained
                       base, or a renewal's entries past api's tip; 7.9's upgrade row; owner decisions 816 and
                       1287); POST /network/config/release (an Owner's device of a Community network or a Pro one
                       with no compute plan, api's log stopped at its tip for the store that takes it; 7.9's
                       downgrade and released rows);
                       on Community and local-store Pro api answers the log's POSTs 409 local_store and keeps no
                       route or row of its stores, each local store's holder answering the log's routes on its
                       evs/store socket with these bodies, and an island's holder POST
                       /evs/v1/store/pair to another member device while its pairing is open (7.9's Local
                       stores; owner decision 816's answers 19 and 23);
                       POST /sidecar/cloud-invite (own membership, current binding and DPoP, 7.8);
                       POST /sidecar/enclave-invite (an Owner's or Admin's, the same proof; COMPUTE 11.10);
                       GET /sidecar/scim-changes (the scim_signer's client only; 7.6);
                       GET /auth/refresh and POST /network/auth-client gain DPoP for strict_exp bearers (7.4)
  ```
- **Tables:** owner `api`; migrations 926+, before code; new columns on large tables nullable; none for Community, whose stores' holders api keeps no row of, §9.6's listeners list naming them (7.9's Local stores; owner decision 816's answer 23).

  ```text
  new      network_client_owner, network_team, network_member, network_invite, network_idp,
           network_idp_identity, network_domain, network_auth_key, network_oauth_client,
           network_scim_change, network_admin_event, network_audit_webhook, admin_token_use
  altered  account_api_key, auth_code (api_key_id, limited, team_sso); network_team.scim_token_sha256 (nullable, MG6; 7.6)
  ```
- **Services and config:** each Community local store's holder, through §11.13.1's storage service, as its own log's sequencer and verifier (7.9's Local stores; owner decision 816); `api` (log sequencer and verifier for hosted networks, gate cache, `rev/` writer, the only writer of `{acl_<networkId>}e` and of the append limiter's `{acl_<networkId>}q`, Redis `{dpop_<client_id>}` jtis for 120 s, IdP sign-in flows under `{sso_<state>}` (7.6), device authorizations under `{oauthdev_<device_code_sha256>}` and `{oauthuser_<user_code>}` (7.8) and, during a site-loss restore, re-seed uploads under `{acl_<networkId>}r` (7.9)); `server/oauth` (grants, key sets, edge login); `taskworker` (rechecks, expiries, the reaper, `rev/` deletion, webhooks, and the run-once `config_log_activation` target, 7.9's tick row); `pro.yml` via `Pro()`; `config/<env>/sidecar.yml`'s `preview_networks` (7.4) and `reseed` (7.8, 7.9); vault (IdP secrets, OAuth keys); sidecar repo (`protocol/config.proto`; `protocol/bridge/auth.proto` for the log and what `sidecar/device`'s posture verifies; verifier; `git-credential-ur`).
- **Assumptions about other sections:** §10 follows 7.9's readers, `commit` (a reap's admission signer included) and coverage, in the team directory's group as in the config group (D-KEYS-23), makes a generation covering an authorization expiry cause REMOVE, lets no read_only device claim `gen/`, or sign a wrap while taking its own ReaderKeys under r (§10.6's scopes), parks owner-bound deliveries lacking §8.5's consent, reads recovery bindings from the config and wraps to the binding in effect alone, none once a void leaves a member without one (owner decision 592); §11.6 dates path epochs for those expiries; §4.4 and §6.11 place `auth.proto`'s messages (`ApiTick`, `ProjectionRows` with its rows, and `Suspend`, `Unsuspend` and `GrantRevoke`, which §8.8 declares there) in `protocol/bridge`, beside §6.9's `Signed`, whose `webauthn` field carries 7.9's presence countersignature, which §16.6's countersign row checks, §5.6 and §18.5 produce, and §17's forwarding role checks at its next compile (owner decisions 185, 187, 197); §17.8 derives a decision-carrying rule's id from its effect_key; §5.4 and §18.5 alarm on admissions under a member its own keys did not sign, on each RecoveryRebind of it the device did not itself sign (`recovery_rebind`, offering to revoke the signer for compromise) and on a veto first verified after its activation, and §18.5's deny signs `RecoveryVeto`; §5.6, §5.9, §10.8 and §2.8 EX5 cite 7.9's recovery `anchor` on the config RecoveryWrap and §5.4's `head_alarm` (fork) on failure, §5.6 the cascade's `since_n`, §5.6's `recovery_window` and §18.5's veto cover recovery-signed authority statements, and §5.9 re-seals `keychain.wrap` whenever the cascade changes the member's current binding, with no HPKE copy while none is current, and applies 7.9's backup rule to each device that sealed to a voided binding; §18.7, §18.15 and D-SDK-11 schedule the extension release that stops persisting `by_jwt` before stage 2, which §23.7 and D-PHASE-3 list inside M3's gate; §18.8 reaps by 7.7's 35 min threshold and lease row, and §6.18 and §18.17 phase the close capability and `POST /sidecar/close` with that row (MG1, M1); §18.4 states 7.9's device retention; D-TRUST-10 and §2.8 take `witness_bound_hours`, and §2.8's rows add `strict_exp`, the log and `{dpop_}`, api-4 each ephemeral client's lease (`seen_time`, at most once per 300 s) and its close capability's SHA-256, and api-7 `live_since`, `parked_at`, the signers and positions the cascade reads (AdmissionConfirms' included), recovery bindings as ids with the rest sealed, `{acl_}q` and 7.9's retention point as its ttl, while §8.8's AclRows keep each EvsShare's signer and position; §11.13 prices `proj/` and `rev/` writes as never-shed P0 within 7.9's append limits, which §20.4 carries in pro.yml; §11 and §19 keep `proj/`, `projrows/` and `rev/` on the first metadata cluster (owner decision 145); §8.9, §2.8 api-7 and §19.7 cite 7.9's `{acl_}e`; §19.10 resumes the log as 7.9's site loss says, I-16 names that beside EvsReseed; §22 tests 7.9's rows: FS-14 its bases, retention and append bounds, FS-16 the recovery window, FS-17 a phone holder, FS-19 an ephemeral client's refused join from a member invite, FS-41 the site loss's resumption, FS-62 a lost `{acl_}e`, §22.7's admission suite its counted, scoped, consent, recovery and cascade rows, and its approval suite a cancel under §7.4's allowlist (owner decision 551); §20.4 allows Team 5,000 `config_admissions`, with no member-device cap; §2.8's api-7 shows each `IndexerSet`'s signer, subject, scope and `retire`, its services sealed, and §15.5 keeps an undesignated `tag:mail` device off the mail listener under `team_mail: indexers`; §8.8 and §11.12 refuse a second `directory` RepoCreate in a network, api also one outside the `team` tier (7.5), and §16.11 takes `ServiceSettings.directory` as the team's defaults and 7.10's `cards` row; §11.14 and §18.4 apply the Indexers paragraph's remote-search scope, and §8.8 and §11.7 seal an owner-bound repo's RepoVersioning rules to its own generation, which every reader of that repo holds; §10.5 takes a Delegation's reach from 7.9's scoped tag rule, drops its key at a Suspend of one of its agents and at its end (the delegation row), and counts an ephemeral covered agent's own not_after as no drop; §2.6, §2.10 and §2.18 disclose the split between the shared key and the admission authority; §22.7's suites, FS-18 and FS-102 test 7.9's delegation row and 7.10's agents row. For Community (owner decision 816): §11.13.1's storage service keeps `proj/` and `projrows/` in the local store, answers 7.9's log routes on its `evs/store` socket by socket identity, the narrow pre-admission set to an unadmitted client of the network, applies 7.9's limits in memory, appends ticks as 7.9's tick row says and on an island serves only its own device, its admitted tagged and ephemeral sidecars and the member devices paired with it, giving another member device only `POST /evs/v1/store/pair` while its pairing is open; §11.12's migration engine runs 7.9's handoffs (stopping the source at its tip, `local_store_moved`, the destination's verification from the retention point), merges (the config's review and signing, RepoCreates, the re-admission list) and the upgrade's adoption upload, and its wizard signs the store designations a move or removal needs; §9 lets a client of the network that its store does not yet admit find and reach that store's `evs/store` listener, and lets an island's agents reach their own island's; §5.6, §18.5 and the apps have the revoking device remove the revoked client at api, `POST /network/remove-client` with the Signed `SidecarRevoke`, in the same act as a Community revocation (7.10), and run joins with the safety number; §20.7 starts the adoption at an upgrade and stops api's appends at `NetworkDowngradeTime`, deleting the log's objects with the hosted copies at the grace's end; §3.6 lists the store indexer's role; §2.8's api-7 shows `IndexerSet.store` and holds nothing of a Community log outside a downgrade's grace; §22 tests the handoff, merge, adoption, join, restore and an island's refusal of another member device, and pairing (answer 19): the pairing number shown alike on both devices, nothing admitted before both confirm, a tagged client refused, a bit-5 device given reach and the remote mail routes but no evs, gkm or log route, no key and no config read, its own island's agents refused, unpairing ending both directions while each device stays a client of the network at api, api refusing `remove-client` with an `unpaired` statement, a later pairing lifting an `unpaired` revocation, a removal's devices left paired with the device that took the store, and a designation retiring bit-5 admissions, each device then joining by the safety number. Further: §9.4's plain `evs/store`, whose dial names its holder, lets a client of the network the store does not admit reach that holder for the pre-admission routes alone; §9.6's listeners list names each holder with its mark and store Genesis hash, api keeping no store row, and §11.13.1 and §19.7 keep none (owner decision 816's answer 23); §5.6, §18.5 and the apps show the safety number on both devices at a join and §5.6's pairing number on both at a pairing (its pairing row), §5.8 carrying `storage.pairings`, `storage.pair` and `storage.unpair` and `ur pair add|rm|ls`, and have the revoking device send `remove-client` with its statement, never for an `unpaired` one; §11.13.1 lists the pairing route among an island holder's pre-admission routes, gives a bit-5 device its `unpair` and `reach` forms and a receiver's remote mail routes alone, and registers an island's `evs/store` while it is paired or its pairing is open; §15.4 makes the store indexer, as its mail repos' holder, the network's receiver, an indexer enclave holding the store included, and serves a device paired with the receiver its mail through the receiver's remote mail service, a service call, the paired device reading no repo itself (answer 25; D-MAIL-22); DESIGN-COMPUTE.md §7.10 lets a paired device attach to the paired device's Harness under that island's policy, and §26.8 answers a paired device's live ask as an asker in another store, its badges by the island's policy; DESIGN-COMPUTE.md lets the indexer enclave hold the store only on bit 4 and keeps only the store directory on its persistent disk. For owner decision 817: DESIGN-COMPUTE.md §11 defines cloud enclaves, their evidence and the published measurements, which §19 publishes in each release's signed `SHA256SUMS` with the images; §18's cloud setup reads a cloud indexer's serial output for 7.9's key check, which the kept credential's scope must allow; §22 tests bit 4's refusals, the wizard key's single use and expiry, and an admission refused for evidence off the published measurement.

### 7.18 Risks

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| A missed `admin_user_id` read lets a member act as owner | Medium | High | classify the 133 reads; fail closed |
| A reusable auth key leaks: its reader seed reads later generations, past reaps, until its Delegation's key drops, and its signing seed admits fresh agents, which read by their own wraps, until the Delegation ends | Medium | High | expiry, uses, `max_admits`, which rows count for the Delegation's life; `not_after` ≤ 90 d; §10.5's CI bound and key drops; `DelegationRevoke`, whose `since_n` parks a leak's admissions, or a compromise revocation of one of its agents ends the Delegation; the revoke plan names the agent, the key and the admission authority apart (7.10) |
| A `Suspend`, or a lost or removed revocation, of one CI agent drops its Delegation's shared key, so the Delegation's later agents read only once a holder wraps to them | Medium | Low | the plan lists the agents and repos the drop reaches; the console replaces the Delegation as at a CI secret rotation (§10.5) |
| An agent drives `ur-cli` through the user's browser | Medium | High | consent code, `auth_time`, DPoP |
| A converted network's personal mail and burners sit in a team network whose later members' receivers see inbound mail in transit (owner decision 54) | Medium | Medium | the conversion keeps them the first Owner's, and Create a team says so; a team's designated receivers are its admins' choice (§15.5) |
| Strict expiry strands an offline sidecar | Medium | Medium | early refresh; re-enrollment keeps the `sidecar_id` |
| A team loses its admin keys | Medium | High | k of n; recovery keys (owner decision 127) |
| n ≤ 2 forces k = 1: either admin alone can remove the other or change the AdminSet | Medium | High | the console recommends n ≥ 3; AdminSet notices (7.8) |
| An admin's leaked recovery code signs authority statements, alone at k = 1 | Low | Critical | the 72 h window from the newest recovery signature, a late cosign included, on every member device; any admin device vetoes; a `RecoveryRebind` of the code's member voids every pending proposal the code signed or cosigned; a server hiding that signature from every admin device defeats the veto, detected on first sight |
| A stolen recovery code admits a device under a non-admin member at once | Low | High | the member's devices alarm (owner decision 126); `RecoveryRebind` |
| A compromised AdminSet device gossips a veto backdated before a recovery activation | Low | Medium | devices that applied the activation only alarm; those still before it fork until the log reverses it, by a compromise revocation of the recovered device, whose member then recovers again; admins revoke the vetoing device (7.9) |
| The only Owner has lost every device, and a thief has their recovery code: nobody can stop the thief's recovery (owner decisions 1343, 1355) | Low | High | accepted by the owner; Admins are told, so they can reach the Owner; a second Owner can stop it |
| An admin admits a device as a new member's first, consented under §8.5 or JIT | Low | High | the member's real device, parked, alarms; admins re-invite the member |
| SCIM deprovisioning waits for an admin's signature | Medium | Medium | server denial at once; the console's unsigned-removal list; `scim_signer` on an admin's indexer |
| No admin device online to sign a member's revocation, or no admitting device online after a reap | Medium | Medium | server denial; own-device revocations commit at once (owner decision 128); the gate refuses writes (412) |
| A designated indexer stays offline, so its services wait on their fallbacks, and a Team's mail on sender retries | Medium | Medium | per-service fallbacks (§3.6); two mail indexers (§15.6); `ur status` lists each indexer's services and newest sign of life |
| An admin designates its own device as a network-scope search indexer to collect members' queries | Low | High | no designation by default (owner decision 177); own indexers first, and other members' owner-bound repos never reach it (owner decision 126); the app names the answering member before the first query and again when it changes; a per-device `own` or `off` mode (§18.4); designations are signed and listed in every config and `ur indexer ls`; one other member's device at a time (§11.14) |
| After a site loss, one compromised member device pre-empts log positions with a forged TICK (any time_ms), a reordered statement or one it signs, forking every longer tail, or a device's longer tail goes unuploaded | Low | High | uploads only from member devices in reseed mode, matched to the restored `network_acl_head`; api adopts an entry only once devices of two members hold its digest, and checks the newest adopted base against the re-seeded config repo; a forged activation raises `recovery_unseen`; a device whose tail passes the stop sees a FORK and keeps the evidence (7.9) |
| A compromised device spends its network's daily append limit, delaying admissions and approvals | Low | Medium | revocations, Suspend and vetoes are exempt, so admins revoke it at once; 429s carry `retry_after_ms`, and the day's budget refills within 24 h (7.9) |
| A thief holding a member's unlocked device that registered no presence key, or who knows its passcode or its security key's PIN, signs what 7.9's presence row covers on a confirmation alone | Low | High | `ur login` and the apps offer a platform presence key (owner decision 142), after which every such statement needs its countersignature (owner decisions 185, 187, 189); every member device sees each revocation and offers to revoke its signer; disclosed (§2.10) |
| A device's only presence key, a security key or an iPhone's key, is lost, so the device signs nothing 7.9's presence row covers until that key is revoked or its `not_after` passes (§16.17's row) | Low | Medium | §16.17's row (owner decision 189) |
| A Community store's holder is offline: a revocation waits in its signer's queue, any other statement is answered `EVS_HOLDER_OFFLINE` and the person asks again once the holder is back, and devices work from their caches and queue their writes of files until then (owner decision 816) | Medium | Medium | the revoked device reaches an offline store no sooner; queued revocations go first when it returns, exempt from limits (7.10); the sync status names the holder (§11.13.1) |
| A Community holder shows two devices different logs, or withholds entries | Low | High | devices of one store compare pins in HeadCheck, a fork showing as FORK and withholding by proof (§6.4); a device whose only peer is the holder has no witness against it, its own agents aside |
| A Community store is lost with no export: its log past what devices retained and every repo no cache holds | Medium | High | the storage screen says so and offers `ur storage export` (§11.13.1); daemon devices retain every entry from the retention point, which a restore adopts (D-TEAM-39) |
| A downgrade with no store indexer leaves the log with no sequencer until the wizard names a destination | Medium | Medium | the bar on Owners' devices; statements wait; the hosted copies stay readable for the grace (§20.7) |
| A Community client its store revoked passes every server gate until the revoking device's removal of it at api lands | Low | High | the removal goes with the revocation and is retried until api answers (7.10); every device and the holder refuse it meanwhile (§8.6); disclosed (§2.8, §2.10) |
| On Community a thief holding an unlocked device of the person's removes the person's other devices' clients at api, which asks no presence key for a person's own devices, the log being the store's; for somebody else's, in a Team whose log is at home, it does (owner decision 1610) | Low | Medium | a denial only: api refuses a removed device under its `sidecar_id` (`sidecar_revoked`), so each signs in again as a new device and is let in anew, by a device that stands or by the recovery code; in the store the old ones stay admitted, whose holder refuses an uncountersigned revocation where 7.9's presence row asks one; the person revokes the stolen device |
| A Community store held by an indexer enclave is rolled back by its host, or the enclave's cloud account stops it (owner decisions 816, 817) | Low | Medium | devices' pins refuse the lower head and the holder adopts their retained entries before appending (D-TEAM-39); caches and queues carry a stop; the storage screen names the cloud and says why |
| A client of the network registers `evs/store` marked `network` with a forged Genesis hash, so the listeners list shows a joining island device a forged store | Low | High | the joining device holds the Genesis it reads to the entry's hash, and the person compares the safety number over it on the joining device and on a device of the real store before any admission (§5.6), which also chooses between two `network` entries; nothing moves before that admission verifies |
| A person pairs an island with a device that is not theirs, or a client poses as their other device to pair (owner decision 816's answer 19) | Low | Medium | the pairing is for reach alone, never storage or keys; the pairing number over both identity keys on both devices, each filing its admission only once both confirmed; the route answers only while pairing is open on the island's device, naming the asking device; api refuses a client it lists as tagged; unpairing or a compromise revocation ends it (7.9's pair and unpair rows) |
| A paired device, lost or compromised, reaches the device it paired with as the member's device: its listed services, maps, routes and Harness | Low | High | unpairing, or a compromise revocation in that island with the client's removal at api (7.10); the island's policy narrows what the member's devices reach; the pairing gives it no storage, key or config of that island |
| A browser whose storage the system clears often is enrolled again each time, one admission each toward `config_admissions` until it is 90 days without a ReaderKey (7.10's `stale` row; §20.4) | Low | Medium | the member's next admission revokes the closed ones, which the person reads first (D-TEAM-29); from 90% of the cap every admin device lists each member's page Workers but its newest for an admin to revoke (7.10's `cleanup` row), so none waits for the cap's refusal; FS-97 |

### 7.19 Phasing

- **P0, before any sidecar:** stage 1 (D-TEAM-1, with 7.4's allowlist and auth-code fix), D-TEAM-14 and its proof.
- **v0, personal networks (§23 M1-M2):** auth keys and their bundles, enrollment, token exchange, `rev/` objects, key sets, `ur-cli`'s auth-key scope, ephemeral reaping with its lease and close capability (MG1), API-key scopes, rename unification; the enforced config repo (M2; owner decisions 3, 5): the authorization log with its read cache, append limits, fold cadence and site-loss resumption, k-of-n verifier and proposals, the presence countersignature rule (owner decisions 185, 187), recovery window, consent rule, read-only admissions, compromise cascade, Delegation ends and their parks (7.9's delegation row) with the CLI's agent and Delegation revoke plans (7.10's agents row), deliveries and recovery path, and `IndexerSet` (owner decision 150), tested though personal networks have n = 1; config.proto reserves `ServiceSettings.directory` (D-TEAM-28).
- **M2, Community's islands (owner decision 816's answer 17):** 7.9's Local stores with §11.13.1's storage service and §11.12's migration engine between an island and the hosted store: islands and their bootstrap, the holder's log roles, limits and ticks, merges, `POST /network/config/adopt`, the downgrade's continuation and restores; `IndexerSet.store`, `IndexerRow.store`, `AuthKeyBundle.holder_sidecar_id`, `SidecarCapability`'s `paired` (32, bit 5) and `SidecarRevokeReason`'s `unpaired` (5), reserved in config.proto and auth.proto with 7.9's records and honored from M5 (D-TEAM-42); the exchange's, enrollment's and notices' Community rules (7.8) and 7.10's Community removal with `remove-client`'s signed revocation.
- **M5, Community's network store (owner decision 816's answer 17):** with §9's `evs/store` and its listeners list (answer 23), the store designation, the holder's log and pre-admission routes on the socket, joins and handoffs between holders, and island pairing for reach alone, which rides sockets (answer 19): the pairing route and pairing number, bit-5 admissions and their reach answers, unpairing and retirement, with `ur pair` (D-TEAM-41, D-TEAM-42), a browser device's pairing [Later](DESIGN-DEFER.md#sdk-browser-island-pairing); the apps' join, pairing and re-admission prompts with M8's wizard (§18).
- **M8, cloud setup (owner decision 817):** the wizard's single-use enrollment key, cloud indexers' key check, cloud enclaves' admission after verified evidence and capability bit 4, reserved in auth.proto at M2 with 7.9's records, and the indexer enclave as store indexer, with the apps and the enclave platform DESIGN-COMPUTE.md brings into v0.
- **With §13's v0:** edge login.
- **v0, app hosts (§23 M8; owner decision 197):** the forwarding Delegation and the `forward_only` mark with its exchange rule, the Delegation's `forward` fields reserved in config.proto at M2 with 7.9's records.
- **v1, Team (M6):** members, roles, a team's own roles beside the built-in ones, each with its range (owner decisions 909, 911), and the conversion of a personal network in place, decided ahead of its code (owner decision 934), the guided setup once reliable (owner decision 933), invitations, switching, OIDC, domains, JIT, SCIM and `scim_signer`, OAuth clients, full `ur-cli` admin, audit log and multi-admin teams; the team directory, created with the team, its group, and `ServiceSettings.directory` (owner decisions 170, 171, 182).
- **v1, every network (§23's M10, with storage format 2; owner decision 169):** `VersioningRules` (§11.7), its type reserved at M2 with 7.9's records, and `IndexerSet`'s `search` service, which includes answering remote searches (§11.14; owner decisions 157, 163, 164, 175, 178).
- **On app migration:** [stage 3](DESIGN-DEFER.md#team-stage-3-hard-gate) (7.4).
- **Deferred:** DESIGN-DEFER.md holds an entry for stage 3 and for [this section's v1 set](DESIGN-DEFER.md#team-v1) (owner decision 587).
- **Blocking:** the `admin_user_id` audit blocks members; stage 1 and D-TEAM-14 block the first sidecar, stage 2 the first desktop sidecar; token exchange and `rev/` block evs (§11); the config repo needs §10 and §11 and blocks §8's gates, and its records and log freeze at M2 (§23.8).
