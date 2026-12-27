// §10.14's routes and §10.6's scopes block, as one table, so a route cannot exist without a scope: the guard
// (service.go) holds every request to its route's row before any handler runs, and a handler that names its repo in
// its body cannot answer a success before it has authorized that repo (GkmRequest.authorized).
//
// Each pattern is one string literal, method and path, as net/http's mux takes it and as connect's
// api/check-routes.sh reads this file against api/sidecar.yml's /gkm/ operations (connect-m1-c11-route-scope). A route
// whose handler has not landed has a nil Serve and answers 501 once the guard passes it.
//
// Beyond its row, a group a re-form closed takes nothing on the claim, wraps, recovery-wraps and epochs routes, and
// serves nothing past the closing form's generation on gen and drop-key (QD-1186; reform_fence.go): the guard's own
// check that the repo's newest form names the group reads the forms, cached and before the write, so the handlers
// hold those writes to the group's closing marker, which the forms route writes before the form.
//
// The rows, with the decided readings folded in (QD-177: own and read need r, rw or admin on some repo, and a
// deposit-only token reaches drop-key alone; QD-066: the batched wraps, recovery-wraps and reader-keys routes;
// QD-156: the repo-keyed drop-key and the forms read; QD-074: the ladder):
//
//	own       POST reader-key, key-packages: the token's own sidecar's record, admitted and not revoked, parked or
//	          suspended; KeyPackages only from member devices (the handler); PUT delegation-keys/<delegation_id>: a
//	          forwarding Delegation's reader key, by the sidecar its row names (the handler, DESIGN-DETAILS 4.2.2)
//	public    GET reader-key/<sidecar_id>, POST reader-keys: a public record, under an admitted sidecar's token
//	read      GET a group, its epochs, gen/, wraps (the caller's own), group-info, Welcomes, and POST ack: r, rw or
//	          admin; GET repos/<id>/holder: the same, from an Owner's own device alone (holder.go); GET delegation-keys/<delegation_id> and POST delegation-keys: r, rw or admin on the network's
//	          config repo, which the handler authorizes from the Delegations' rows
//	leaf      POST epochs/<n>: r, rw or admin, from a member device; members refuse what gkm cannot see (§10.9)
//	info      POST group-info: r, rw or admin, from a member device that is not read_only
//	deliver   POST wraps/<g>/<c8>: r, rw or admin, from a sidecar that is not read_only, under the wrap checks
//	stage     POST recovery-wraps/<g>/<c8>: a rotator's RecoveryWraps, r, rw or admin, not read_only
//	write     POST gen/<g>, key-packages/claim, welcome/<n>: rw, which §7.8 gives member devices in the config group
//	          and every sidecar but read_only ones in the directory, so HonorScope's gkm audience decides; HEAD
//	          welcome/<n> too, a read under the same right (QD-747)
//	admin     POST /gkm/groups, POST repos/<id>/forms, POST ladder: admin; POST repos/<id>/migrate, admin while the
//	          repo is arriving under a migration (migrate.go), and GET repos/<id>/migrate, admin while it is moving under
//	          the migration named (migrate_source.go)
//	deposit   GET repos/<id>/drop-key: deposit, r, rw or admin; and api's own deposit token, which names no sidecar
//	          or member and which §14.8's report intake reads under, on a repo that takes deposits (QD-1229)
//	recovery  GET recovery/<member_id>/wraps: a device of that member, or its unadmitted client under
//	          recovery:<member_id>; POST (a rebind's re-wrap) and DELETE: that member's own device, not read_only

package gkmservice

import (
	"github.com/urnetwork/sidecar"
)

// A row of §10.6's scopes block.
type gkmScope int

const (
	gkmScopeOwn gkmScope = iota + 1
	gkmScopePublic
	gkmScopeRead
	gkmScopeLeaf
	gkmScopeInfo
	gkmScopeDeliver
	gkmScopeStage
	gkmScopeWrite
	gkmScopeAdmin
	gkmScopeDeposit
	gkmScopeRecoveryRead
	gkmScopeRecoveryOwn
)

// The rights a scope row's routes take on their repo, any one of them; the strongest the token holds is honored
// together with each weaker right of its role the row takes, only whole (QD-975). Zero for a row on no one repo.
func (self gkmScope) rights() sidecar.AclEvsRights {
	switch self {
	case gkmScopeRead, gkmScopeLeaf, gkmScopeInfo, gkmScopeDeliver, gkmScopeStage, gkmScopeRecoveryOwn:
		return gkmRepoAccessRights
	case gkmScopeWrite:
		return sidecar.AclEvsWrite | sidecar.AclEvsAdmin
	case gkmScopeAdmin:
		return sidecar.AclEvsAdmin
	case gkmScopeDeposit:
		return sidecar.AclEvsDeposit | gkmRepoAccessRights
	}
	return 0
}

// How a route names the repo its scope is checked on.
type gkmTarget int

const (
	// A per-sidecar route: no repo, only the token's reach and the sidecar's standing.
	gkmTargetNone gkmTarget = iota
	// {repo_id} in the path.
	gkmTargetPathRepo
	// {group_id} in the path, whose repo the token's scopes and the repo's GroupForms give.
	gkmTargetPathGroup
	// The body names it: the handler calls AuthorizeRepo or AuthorizeGroup before it answers a success. A recovery
	// row's {member_id} is checked by the guard first.
	gkmTargetBody
	// {member_id} in the path and no repo: a recovery read, or a delete of a retired binding's wraps.
	gkmTargetPathMember
)

// Which repo/ states a write takes (§10.6's checks row), reread before the write, cached at most 5 s.
type gkmRepoState int

const (
	// No repo/ check: a read or a write without a single repository.
	gkmRepoStateAny gkmRepoState = iota
	// active only.
	gkmRepoStateActive
	// active, or keying for the group's creation or re-forming: the GroupForm, epoch 0, the ladder and the first
	// wraps (KF1, §10.8).
	gkmRepoStateKeying
	// as keying, or deleted while §19.10's re-seed mode is on, which admits only a re-seed's GroupForm and ladder.
	gkmRepoStateReseed
	// as reseed, or arriving under a migration (§11.12's Migration; owner decision 816): the destination's copy of a
	// repo's GroupForms and ladder, which its group's history needs before the activate row turns it active.
	gkmRepoStateMigration
	// active, or arriving under a migration: a member's recovery wraps of the repo's group, which a migration carries
	// with the group (§11.12's Migration), the route taking active alone before it.
	gkmRepoStateActiveOrArriving
	// Active only, read without the cache before a group ack can recreate soft state on a moved source.
	gkmRepoStateActiveFresh
	// arriving alone: the migration's own route (migrate.go).
	gkmRepoStateArriving
)

// One route of §10.14.
type GkmRoute struct {
	// This route belongs to the deferred MLS protocol.
	DraftMls bool

	// net/http's pattern, method and path, which is also the route's template for metrics and the service log: it
	// holds no id (I-13).
	Pattern string
	Scope   gkmScope
	Target  gkmTarget
	// The route writes: §19.11's `writes: false` closes it, and rev/ is read before it runs (§7.8).
	Write bool
	// The repo/ states a write to the repo takes.
	RepoState gkmRepoState
	// Answers the request; nil until the route's task lands, which answers 501 after the guard.
	Serve func(engine *GkmEngine, request *GkmRequest)
}

// Every route gkm serves, each under its §10.6 row. A later task fills its routes' Serve here.
var gkmRoutes = []*GkmRoute{
	// KEYS-M2-13: per-sidecar objects on the first cluster
	{DraftMls: true, Pattern: "POST /gkm/key-packages", Scope: gkmScopeOwn, Target: gkmTargetNone, Write: true, Serve: (*GkmEngine).serveKeyPackagesUpload},
	{DraftMls: true, Pattern: "POST /gkm/key-packages/claim", Scope: gkmScopeWrite, Target: gkmTargetBody, Write: true, RepoState: gkmRepoStateActive, Serve: (*GkmEngine).serveKeyPackageClaim},
	{Pattern: "POST /gkm/reader-key", Scope: gkmScopeOwn, Target: gkmTargetNone, Write: true, Serve: (*GkmEngine).serveReaderKeyUpload},
	{Pattern: "GET /gkm/reader-key/{sidecar_id}", Scope: gkmScopePublic, Target: gkmTargetNone, Serve: (*GkmEngine).serveReaderKeyRead},
	{Pattern: "POST /gkm/reader-keys", Scope: gkmScopePublic, Target: gkmTargetNone, Serve: (*GkmEngine).serveReaderKeysRead},
	{DraftMls: true, Pattern: "GET /gkm/welcomes", Scope: gkmScopeRead, Target: gkmTargetNone, Serve: (*GkmEngine).serveWelcomes},

	// KEYS-M2-14: groups, epochs, Welcomes, GroupInfo and acks
	{Pattern: "POST /gkm/groups", Scope: gkmScopeAdmin, Target: gkmTargetBody, Write: true, RepoState: gkmRepoStateKeying, Serve: (*GkmEngine).serveGroupCreate},
	{Pattern: "GET /gkm/groups/{group_id}", Scope: gkmScopeRead, Target: gkmTargetPathGroup, Serve: (*GkmEngine).serveGroupRead},
	{Pattern: "GET /gkm/repos/{repo_id}/forms", Scope: gkmScopeRead, Target: gkmTargetPathRepo, Serve: (*GkmEngine).serveFormsRead},
	{Pattern: "GET /gkm/repos/{repo_id}/forms/latest", Scope: gkmScopeRead, Target: gkmTargetPathRepo, Serve: (*GkmEngine).serveLatestMigrationForm},
	{Pattern: "POST /gkm/repos/{repo_id}/forms", Scope: gkmScopeAdmin, Target: gkmTargetPathRepo, Write: true, RepoState: gkmRepoStateMigration, Serve: (*GkmEngine).serveReform},
	{DraftMls: true, Pattern: "GET /gkm/groups/{group_id}/epochs", Scope: gkmScopeRead, Target: gkmTargetPathGroup, Serve: (*GkmEngine).serveEpochsRead},
	{DraftMls: true, Pattern: "POST /gkm/groups/{group_id}/epochs/{n}", Scope: gkmScopeLeaf, Target: gkmTargetPathGroup, Write: true, RepoState: gkmRepoStateActive, Serve: (*GkmEngine).serveEpochCommit},
	{DraftMls: true, Pattern: "POST /gkm/groups/{group_id}/welcome/{n}", Scope: gkmScopeWrite, Target: gkmTargetPathGroup, Write: true, RepoState: gkmRepoStateActive, Serve: (*GkmEngine).serveWelcomeWrite},
	// QD-747: whether epoch n's Welcome stands, for the WelcomeTimeout re-add
	{DraftMls: true, Pattern: "HEAD /gkm/groups/{group_id}/welcome/{n}", Scope: gkmScopeWrite, Target: gkmTargetPathGroup, Serve: (*GkmEngine).serveWelcomeStands},
	{DraftMls: true, Pattern: "GET /gkm/groups/{group_id}/group-info", Scope: gkmScopeRead, Target: gkmTargetPathGroup, Serve: (*GkmEngine).serveGroupInfoRead},
	{DraftMls: true, Pattern: "POST /gkm/groups/{group_id}/group-info", Scope: gkmScopeInfo, Target: gkmTargetPathGroup, Write: true, RepoState: gkmRepoStateActive, Serve: (*GkmEngine).serveGroupInfoWrite},
	{DraftMls: true, Pattern: "POST /gkm/groups/{group_id}/ack", Scope: gkmScopeRead, Target: gkmTargetPathGroup, Write: true, RepoState: gkmRepoStateActiveFresh, Serve: (*GkmEngine).serveAck},

	// KEYS-M2-15: generations, wraps, drop keys and recovery wraps; KEYS-M2-25: the ladder
	{Pattern: "GET /gkm/groups/{group_id}/gen", Scope: gkmScopeRead, Target: gkmTargetPathGroup, Serve: (*GkmEngine).serveGenerationsRead},
	{Pattern: "POST /gkm/groups/{group_id}/gen/{g}", Scope: gkmScopeWrite, Target: gkmTargetPathGroup, Write: true, RepoState: gkmRepoStateActive, Serve: (*GkmEngine).serveGenerationClaim},
	{Pattern: "GET /gkm/groups/{group_id}/wraps/{g}", Scope: gkmScopeRead, Target: gkmTargetPathGroup, Serve: (*GkmEngine).serveWrapsRead},
	{Pattern: "POST /gkm/groups/{group_id}/wraps/{g}/{c8}", Scope: gkmScopeDeliver, Target: gkmTargetPathGroup, Write: true, RepoState: gkmRepoStateKeying, Serve: (*GkmEngine).serveWrapBatch},
	{Pattern: "POST /gkm/groups/{group_id}/recovery-wraps/{g}/{c8}", Scope: gkmScopeStage, Target: gkmTargetPathGroup, Write: true, RepoState: gkmRepoStateKeying, Serve: (*GkmEngine).serveRecoveryWrapBatch},
	{Pattern: "POST /gkm/groups/{group_id}/ladder", Scope: gkmScopeAdmin, Target: gkmTargetPathGroup, Write: true, RepoState: gkmRepoStateMigration, Serve: (*GkmEngine).serveLadder},
	{Pattern: "GET /gkm/repos/{repo_id}/holder", Scope: gkmScopeRead, Target: gkmTargetPathRepo, Serve: (*GkmEngine).serveHolderRead},
	{Pattern: "GET /gkm/repos/{repo_id}/drop-key", Scope: gkmScopeDeposit, Target: gkmTargetPathRepo, Serve: (*GkmEngine).serveDropKey},
	{Pattern: "GET /gkm/recovery/{member_id}/wraps", Scope: gkmScopeRecoveryRead, Target: gkmTargetPathMember, Serve: (*GkmEngine).serveRecoveryWrapsRead},
	{Pattern: "POST /gkm/recovery/{member_id}/wraps", Scope: gkmScopeRecoveryOwn, Target: gkmTargetBody, Write: true, RepoState: gkmRepoStateActiveOrArriving, Serve: (*GkmEngine).serveRecoveryWrapWrite},
	{Pattern: "DELETE /gkm/recovery/{member_id}/wraps", Scope: gkmScopeRecoveryOwn, Target: gkmTargetPathMember, Write: true, Serve: (*GkmEngine).serveRecoveryWrapsDelete},

	// storage-migrate-routes: a migration's read of a moving repo's gkm objects at the source, and its copy of one at
	// the destination, create-once, while it is arriving
	{Pattern: "GET /gkm/repos/{repo_id}/migrate", Scope: gkmScopeAdmin, Target: gkmTargetPathRepo, Serve: (*GkmEngine).serveMigrateSource},
	{Pattern: "POST /gkm/repos/{repo_id}/migrate", Scope: gkmScopeAdmin, Target: gkmTargetPathRepo, Write: true, RepoState: gkmRepoStateArriving, Serve: (*GkmEngine).serveMigrate},

	// KEYS-M8-01: a forwarding Delegation's reader key, on the first cluster (DESIGN-DETAILS 4.2.2)
	{Pattern: "PUT /gkm/delegation-keys/{delegation_id}", Scope: gkmScopeOwn, Target: gkmTargetNone, Write: true, Serve: (*GkmEngine).serveDelegationKeyUpload},
	{Pattern: "GET /gkm/delegation-keys/{delegation_id}", Scope: gkmScopeRead, Target: gkmTargetBody, Serve: (*GkmEngine).serveDelegationKeyRead},
	// KEYS-M8-02: up to 256 of them at once, under the GET's scope (QD-637)
	{Pattern: "POST /gkm/delegation-keys", Scope: gkmScopeRead, Target: gkmTargetBody, Serve: (*GkmEngine).serveDelegationKeysRead},
}

// The path values the patterns name.
const (
	gkmPathValueSidecarId  = "sidecar_id"
	gkmPathValueRepoId     = "repo_id"
	gkmPathValueGroupId    = "group_id"
	gkmPathValueMemberId   = "member_id"
	gkmPathValueEpoch      = "n"
	gkmPathValueGeneration = "g"
	// c8: hex of the generation's commitment's first 8 bytes.
	gkmPathValueCommitmentPrefix = "c8"
	// A Delegation's id, 64 lowercase hex characters.
	gkmPathValueDelegationId = "delegation_id"
)
