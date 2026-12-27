### acl-client-attested-postures: Client-attested postures
Stage: Later
- **Deferred:** Access rules that depend on a posture the client attests, named in §8.19's Later row after the Team mock (sidecar/design/mocks' team-management.html:847-850). It has no requirement, D- item, task or FS row.
- **Why:** DESIGN.md gives no reason beyond the Later row.
- **Launch instead:** Rules name subjects an admission fixes: sidecars, members, tags, groups and the autogroups (§8.5). No rule reads a device's state.
- **Lost:** A team cannot write a rule such as "only from a managed, patched device".
- **Dark in code:** Nothing is built. `sidecar/device`'s posture is a different thing, the forwarding role's checks between compiles (§17.8).
- **Held:** Nothing: no task or track waits on it.
- **To bring back:** A design: what a client attests, who verifies it, how a rule names it, and what §2.8's list then publishes.

### acl-team-scope-reassignment: Reassigning a Team scope's label
Stage: Later, until a consented-member transition rule is decided
- **Deferred:** Reassigning a Team scope's label (owner decisions 40, 58; Q-TLS-3) to another member or tag, and the consented-member transition rule that must come first (owner decision 678; QD-1163). An Owner or Admin declares each scope's first binding, its label and either its member or its tag, in the config head's signed `ServiceSettings`, its `team_scopes` field, and that binding is immutable, across the label's retirement too, which has no format yet ([Retiring a Team scope](#acl-team-scope-retirement)).
- **Why:** A label's member or tag decides which devices hold its certificates and receive its mail (§13.8, §15.5), so moving a member's label could hand both to devices the member never consented to. The owner kept reassignment unavailable until a rule for that member's consent is decided.
- **Launch instead:** Every label keeps its first member or tag. A Team that wants a scope under another member or tag declares a new label, and DNS, ACL and certificate readers take scopes only from the verified projection (§8.8).
- **Lost:** Moving a scope label, with its hosts' names and mail addresses, from one member or tag to another, as when a member leaves and a colleague takes over the scope.
- **Dark in code:** Nothing: no command reassigns a label. `ServiceSettings.team_scopes = 10` carries each label's first binding; `ur admin scopes add` files one through `SaveTeamScope` (sidecar/config_team_scope_admin.go), which refuses a label already bound, to another member or tag or to its own (`ErrTeamScopeBound`), and `ur admin scopes [list]` lists the verified base's scopes (sidecar/cli/admin_scopes_cmd.go). Compile refuses a head that binds a held label to another member or tag (`ErrConfigTeamScopeRebound`, sidecar/config_compile.go), so both the writer and every reader refuse a reassignment.
- **Held:** Nothing: no task or track waits on it.
- **To bring back:** A decision on the consented-member transition: who signs a reassignment, how the member a label names consents to it (from a consented device, as owner decision 126's owner-bound rule asks), what becomes of the scope's issued certificates, mail hosts and mail in flight at the change, and its tests; then the writer and compile admit a reassignment that carries that consent.

### acl-team-scope-retirement: Retiring a Team scope
Stage: Later, until a retirement format is designed
- **Deferred:** Retiring a Team scope (owner decisions 40, 58), which owner decision 678 provides for, each label's first binding staying immutable across its retirement too (QD-1163), but which has no format: `ServiceSettings.team_scopes` carries each label's first binding and nothing that marks one retired, and no head may drop a binding.
- **Why:** A head whose `ServiceSettings` dropped a binding its base's rows hold would leave the label free to be bound again, which owner decision 678 forbids, and no record says that a retired label stays bound, so compile refuses every such head. Retirement was not designed with the declaration.
- **Launch instead:** Every declared scope stays bound, and in the verified projection's `team_scopes` rows, for the network's life: its label keeps its first member or tag, also after that member or tag leaves, and is never declared again (§8.8).
- **Lost:** Taking a scope out of a Team's projection, as when its member leaves, its tag is deleted or the Team stops using the label: the label and its binding stay in every base's rows.
- **Dark in code:** Nothing: no command or record retires a scope. `ur admin scopes` lists and adds bindings only (`SaveTeamScope`, sidecar/config_team_scope_admin.go), and compile refuses a head that drops a binding its base's rows hold (`ErrConfigTeamScopeRebound`, sidecar/config_compile.go).
- **Held:** Nothing: no task or track waits on it.
- **To bring back:** A design for retirement: the record that marks a label retired while keeping its first binding (a field of `TeamScopeRow` or of `ServiceSettings`, with its fence and any words §2.8 then needs), who signs it, what DNS, certs and mail do with a retired scope's hosts, certificates and mail (§12.5, §13.8, §15.5), and its tests; then compile admits a head that marks a held binding retired, and still refuses one that drops or rebinds it.

### acl-v1: §8's v1 set
Stage: v1 (M6, M10)
- **Deferred:** §8.19's v1 rows. At M6: team networks (owner decision 55) with two-approver rules, scope hosts, the audit reader (owner decision 63) and config wraps past the first 1,000 member devices (owner decision 144); the team directory and its default rule (owner decisions 171, 180, 182); cross-network shares (Q-PROTO-3, Q-QUOTA-5, C18); peer-list filtering. At M10 (owner decision 169): `RepoVersioning` enforced with storage format 2 (owner decisions 163, 173, 183), and the `control` class's remote search (owner decisions 175, 178).
- **Why:** Team ships at M6 and format 2 at M10.
- **Launch instead:** v0 evaluates policy on personal networks from M2: `AclRows`, grant chains, access logs and every §8.8 statement are checked and folded from M2, the `directory` kind's default and `RepoVersioning`'s lock among them, so a device on M2 code computes what M6 code does (D-PHASE-9).
- **Lost:** Until M6: team policy and shares. Until M10: the versioning lock's enforcement and remote search's class.
- **Dark in code:** Built in the same run on the `sidecar` branches; M2 folds what M6 and M10 enforce.
- **Held:** Nothing.
- **To bring back:** Nothing to bring back: each ships when its milestone's gate passes (§23.6).
