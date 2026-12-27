// §8.8's statements, 0x11xx: one rule per type, which api's verifier and every reader run alike through TEAM's
// ConfigLog (configAclRules, wired here from init), so both reach one verdict for one entry. CheckStatement gives the
// verdict at S(n-1), the state the entry lands on, with what it found there; ApplyStatement folds a statement that
// took effect into the next state's AclRows and names its effect on §7's rows (owner_confirm_signer and
// owner_confirmed_at, live_since, key_dropped_at), which TEAM's rows take; ReapplyStatement folds it again over a new
// base, judging nothing (DESIGN-DETAILS 5.2.3; QD-954). It took effect at its own position, so a later authority change
// never undoes an earlier revocation; of what the check found there it takes only what the statement's body and signers
// give, the signer and an OwnerConfirm's target (aclBodyVerdict), and derives every other fold input on the rows it
// folds into by the functions the check derives it with, so a new device, a gate that started at the base and a
// long-running reader fold it alike, a head change that would make the check refuse it there changes its fold only
// through the rows it changed, and an effect the new rows no longer allow drops.
//
// Signers (§8.8's signer column, §7.9's read_only and authority rows):
//
//	GrantActivate   any admitted sidecar; authority only from its decisions (acl_grant.go)
//	GrantRevoke     the grant's subject, an approver its requests rule names at the revoke, or an admin; an id no
//	                active grant carries, an admin alone
//	Suspend         owner or sponsor (class 1) < admin (2) < k of n (3), and for an AdminSet member's device no admin
//	                class; a suspend_id already in force refused
//	Unsuspend       the class that suspended it or a higher one, never the subject; a stale id a no-op
//	EvsShare        a consented device of the owner-bound repo's owner, consented before the share's position
//	OwnerConfirm    a consented device of the confirmed sidecar's member
//	the access log  acl_statement_repo.go, RepoPrefixRules among them (DESIGN-DETAILS 16.2.2)
//	ApprovalDelivery
//	                an approval-capable device, to another sidecar the rows admit; it folds nothing
//	                (acl_statement_delivery.go)
//
// RepoPrefixRules is dark at launch (QD-1032): the client-checked prefix write rules moved to Later, and the log's
// wiring below refuses each at its position, before ACL's rule is asked and again before any fold, by config_apply.go's
// rule for a type whose rule this release does not carry (ErrConfigRuleMissing), unless the log's
// ConfigLogSettings.AclPrefix runs the rules. No other rule fits: the type is one this release parses, since its number
// stays reserved, and a refused statement keeps its position, so api and every reader refuse it alike and the log goes
// on (FS-102), where a fork would stop it. CheckStatement's rule for it stays on the branch for Later, and its tests
// call it directly.
//
// Every signer is a sidecar the state admits, standing at the entry's time (not revoked, expired, parked or
// suspended, an untagged one's member still a member) and not read_only (D-TEAM-24). A k-of-n statement, a completed
// AuthorityProposal, comes with its signers counted by TEAM's authority rows, and only Suspend, Unsuspend, AuditOptIn
// and AuditOptOut take one; the last two take nothing else (acl_audit.go).
//
// Pure functions of the state and the statement: no clock, no I/O. On every leg, the sidecar_http page Worker's
// included: root Id, no connect type. Nothing here creates, derives or unwraps a key, so nothing calls testHookSecret.

package sidecar

import (
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A Suspend's signer class, as AclSuspension.signer_class keeps it (plan-ACL-folded-grant-state #1): an Unsuspend
// lifts it only from the same class or a higher one.
const (
	// the subject's owner, or a tagged subject's sponsor
	AclSuspendClassOwner uint32 = 1
	// an admin, which an AdminSet member's device has none of
	AclSuspendClassAdmin uint32 = 2
	// k of n (§7.9's authority)
	AclSuspendClassAuthority uint32 = 3
)

// One §8.8 statement as its rule judges it.
type AclStatement struct {
	// The 0x11xx type.
	Type bridge.SignedType
	// The body as its type: *protocol.GrantActivate, *bridge.GrantRevoke, *bridge.Suspend, *protocol.RepoGrant and
	// so on, as ParseConfigStatement gives it.
	Body proto.Message
	// Who signed: one sidecar, or for a k-of-n statement the proposal's and its cosigns' signers, the proposer first.
	Signers []ConfigSigner
	// Whether it took effect by k of n: a completed AuthorityProposal, whose signers TEAM's authority rows counted.
	Authority bool
	// The carrying entry's position and time, ms since the epoch.
	N      uint64
	TimeMs int64
}

// What CheckStatement found at a statement's own position, which ApplyStatement folds. Over a new base
// ReapplyStatement reads only its Signer and an OwnerConfirm's TargetId, which the body and signers give, and derives
// the rest on the rows it folds into, so neither judges the signer again.
type AclStatementVerdict struct {
	// The sidecar the rows keep as the one that signed it: the signer, or a k-of-n statement's proposer.
	Signer Id
	// A Suspend's or Unsuspend's class, AclSuspendClass*.
	Class uint32
	// Whether the signer wrote config heads at the statement's position, so its RepoRevoke stands, its RepoGrant
	// lifts a standing one (§8.8), and its mailcfg RepoCreate while no network mailcfg stands is the network's, naming
	// no owner (QD-1093, QD-1108).
	ConfigWriter bool
	// RepoCreate of an owner-bound kind, or of a mailcfg that is a Team scope's own (a member device's that writes no
	// config heads, or a config writer's while the network's stands): the owner, the signer's member, and the owner's
	// devices consented there, AclRepo.consented_sidecar_ids. OwnerConfirm: the confirmed sidecar's member.
	MemberId            Id
	ConsentedSidecarIds []Id
	// RepoCreate of an agent repo by an agents' enclave: its admins, the sponsor's devices (bindEnclaveAgentRepo). Nil
	// for every other RepoCreate, whose signer is its one admin.
	AdminSidecarIds []Id
	// OwnerConfirm: the sidecar it confirms.
	TargetId Id
	// Unsuspend: whether it lifts a Suspend in force; a stale id lifts nothing.
	Lifts bool
	// GrantRevoke: the retain_until_ms its AclSpentGrant row keeps (plan-ACL-folded-grant-state #3).
	RetainUntilMs int64
	// GrantActivate: what it folds to (acl_grant.go).
	grant *aclGrantFold
	// Whether it holds only what the statement's body and signers give (aclBodyVerdict), as a base's re-application
	// passes it: only ReapplyStatement folds it, deriving the rest, and aclFoldStatement refuses it.
	bodyOnly bool
}

// What a statement that took effect does to §7's rows, which the AclRows do not hold: TEAM's rows take it.
type AclStatementEffect struct {
	// An OwnerConfirm's: the sidecar whose row's owner_confirm_signer becomes Signer and owner_confirmed_at the
	// statement's position. Nil for every other statement.
	OwnerConfirmed *AclOwnerConfirmed
	// Subjects an Unsuspend lifted a Suspend of: a member device that stands again, with no Suspend left in force,
	// becomes live at this position (§7.9's leaves row's live_since).
	UnsuspendedSubjectIds []Id
	// Subjects a Suspend names: an agent of a live Delegation drops that Delegation's shared reader key at this
	// position (§8.6's one switch, §10.5).
	SuspendedSubjectIds []Id
}

// One OwnerConfirm's effect on its sidecar's row.
type AclOwnerConfirmed struct {
	SidecarId Id
	Signer    Id
}

// The verdict at this state, S(n-1), for a statement carried at position statement.N: nil and what the check found
// when it takes effect, else why not, wrapping ErrConfigRefused's classes. spendCheck runs §16.6's spend check on a
// GrantActivate's decisions; nil refuses every decision (AclSpendCheckUnbuilt).
func (self *AclState) CheckStatement(statement *AclStatement, spendCheck AclSpendCheck) (*AclStatementVerdict, error) {
	if statement == nil || statement.Body == nil || len(statement.Signers) == 0 {
		return nil, fmt.Errorf("%w: no statement", ErrConfigRule)
	}
	if statement.Authority && statement.Type != bridge.SignedType_SIGNED_SUSPEND && statement.Type != bridge.SignedType_SIGNED_UNSUSPEND &&
		statement.Type != bridge.SignedType_SIGNED_AUDIT_OPT_IN && statement.Type != bridge.SignedType_SIGNED_AUDIT_OPT_OUT {
		return nil, fmt.Errorf("%w: %s takes no k-of-n signers", ErrConfigRule, statement.Type)
	}
	switch body := statement.Body.(type) {
	case *protocol.GrantActivate:
		if statement.Type == bridge.SignedType_SIGNED_GRANT_ACTIVATE {
			return self.CheckGrantActivate(statement, spendCheck)
		}
	case *bridge.GrantRevoke:
		if statement.Type == bridge.SignedType_SIGNED_GRANT_REVOKE {
			return self.checkGrantRevoke(statement, body)
		}
	case *bridge.Suspend:
		if statement.Type == bridge.SignedType_SIGNED_SUSPEND {
			return self.checkSuspend(statement, body)
		}
	case *bridge.Unsuspend:
		if statement.Type == bridge.SignedType_SIGNED_UNSUSPEND {
			return self.checkUnsuspend(statement, body)
		}
	case *protocol.EvsShare:
		if statement.Type == bridge.SignedType_SIGNED_EVS_SHARE {
			return self.checkEvsShare(statement, body)
		}
	case *protocol.OwnerConfirm:
		if statement.Type == bridge.SignedType_SIGNED_OWNER_CONFIRM {
			return self.checkOwnerConfirm(statement, body)
		}
	case *protocol.RepoCreate:
		if statement.Type == bridge.SignedType_SIGNED_REPO_CREATE {
			return self.checkRepoCreate(statement, body)
		}
	case *protocol.RepoAdmin:
		if statement.Type == bridge.SignedType_SIGNED_REPO_ADMIN {
			return self.checkRepoAdmin(statement, body)
		}
	case *protocol.RepoGrant:
		if statement.Type == bridge.SignedType_SIGNED_REPO_GRANT {
			return self.checkRepoGrant(statement, body)
		}
	case *protocol.RepoRevoke:
		if statement.Type == bridge.SignedType_SIGNED_REPO_REVOKE {
			return self.checkRepoRevoke(statement, body)
		}
	case *protocol.RepoDelete:
		if statement.Type == bridge.SignedType_SIGNED_REPO_DELETE {
			return self.checkRepoDelete(statement, body)
		}
	case *protocol.RepoRestore:
		if statement.Type == bridge.SignedType_SIGNED_REPO_RESTORE {
			return self.checkRepoRestore(statement, body)
		}
	case *protocol.RepoVersioning:
		if statement.Type == bridge.SignedType_SIGNED_REPO_VERSIONING {
			return self.checkRepoVersioning(statement, body)
		}
	case *protocol.RepoPrefixRules:
		if statement.Type == bridge.SignedType_SIGNED_REPO_PREFIX_RULES {
			return self.checkRepoPrefixRules(statement, body)
		}
	case *protocol.ApprovalDelivery:
		if statement.Type == bridge.SignedType_SIGNED_APPROVAL_DELIVERY {
			return self.checkApprovalDelivery(statement, body)
		}
	case *protocol.AuditOptIn:
		if statement.Type == bridge.SignedType_SIGNED_AUDIT_OPT_IN {
			return self.checkAuditOptIn(statement, body)
		}
	case *protocol.AuditOptOut:
		if statement.Type == bridge.SignedType_SIGNED_AUDIT_OPT_OUT {
			return self.checkAuditOptOut(statement)
		}
	}
	return nil, fmt.Errorf("%w: %s with a body of another type", ErrConfigRule, statement.Type)
}

// The AclRows a statement that took effect leaves on this state's rows, and its effect on §7's rows. verdict is what
// CheckStatement found at the statement's own position. The state's rows are not changed.
func (self *AclState) ApplyStatement(statement *AclStatement, verdict *AclStatementVerdict) (*protocol.AclRows, AclStatementEffect, error) {
	return aclFoldStatement(self.rows, statement, verdict, false)
}

// ApplyStatement over a new base (§7.9's base row; DESIGN-DETAILS 5.2.3): this state's rows are the base's with the
// tail before the statement re-applied, and the statement took effect at its own position, which nothing here judges
// again, so a revocation stays one whatever authority changed since. Of verdict it reads only what the statement's
// body and signers give, its Signer and an OwnerConfirm's TargetId (aclBodyVerdict); every other fold input it derives
// on this state from the body, by the functions CheckStatement derives it with (reapplyVerdict), so where nothing
// changed it folds exactly as ApplyStatement did. An effect the rows no longer allow, such as a grant on a repo they do
// not hold, is an error, and the statement's effect ends at this base.
func (self *AclState) ReapplyStatement(statement *AclStatement, verdict *AclStatementVerdict) (*protocol.AclRows, AclStatementEffect, error) {
	if statement == nil || verdict == nil {
		return nil, AclStatementEffect{}, fmt.Errorf("%w: a statement re-applied without its verdict", ErrConfigRule)
	}
	derived, err := self.reapplyVerdict(statement, verdict)
	if err != nil {
		return nil, AclStatementEffect{}, err
	}
	return aclFoldStatement(self.rows, statement, derived, true)
}

// What a statement's body and signers give of its verdict, with nothing a check finds: the sidecar the rows keep as
// its signer, its first signer's sidecar_id as CheckStatement keeps it (the one signer's, or a k-of-n statement's
// proposer's, the zero id where that signer is no sidecar), and an OwnerConfirm's target. A base's re-application
// passes it to ReapplyStatement, which derives the rest; aclFoldStatement refuses it.
func aclBodyVerdict(statement *AclStatement) *AclStatementVerdict {
	verdict := &AclStatementVerdict{bodyOnly: true}
	if 0 < len(statement.Signers) && statement.Signers[0].Kind == ConfigSignerSidecar {
		verdict.Signer = statement.Signers[0].SidecarId
	}
	if confirm, ok := statement.Body.(*protocol.OwnerConfirm); ok {
		if sidecarId, err := IdFromBytes(confirm.GetSidecarId()); err == nil {
			verdict.TargetId = sidecarId
		}
	}
	return verdict
}

// The fold inputs of a statement that took effect at its own position, derived on this state, the rows rebuilt through
// the entry before, with nothing judged: from verdict its Signer and an OwnerConfirm's TargetId, and from the body and
// these rows what CheckStatement derives at the position, by the functions it derives them with:
//
//	GrantActivate   its fold, built from the body as the check builds it, its expiry from the requests rule its
//	                action names in these rows (aclReapplyGrantFold)
//	GrantRevoke     retain_until_ms: the spent row's these rows hold (spentGrant), else 0, the network's life
//	Suspend         the class: k of n for a completed proposal, else the signer's over the subject (suspendClass)
//	Unsuspend       the class, as a Suspend's, and whether it lifts: a Suspend of its id these rows hold
//	RepoGrant       whether the signer writes config heads here
//	RepoRevoke      the same
//	RepoCreate      of an owner-bound kind: the owner, the signer's member, and that member's devices consented here;
//	                of a mailcfg: whether the signer writes config heads here, and where it does not, or where a
//	                network mailcfg stands in these rows (QD-1108), the same
//	OwnerConfirm    the confirmed sidecar's member
//
// A Suspend whose signer holds no class over its subject here still folds, at class 0: the statement took effect, so
// it never ends at a base for want of its signer's standing, and class 0 is lifted by just what lifts class 1, since
// every Unsuspend that takes effect has a class. An error is an input these rows cannot give: an owner-bound RepoCreate
// whose signer, or an OwnerConfirm whose target, they hold no member device of, or a body that does not parse.
func (self *AclState) reapplyVerdict(statement *AclStatement, verdict *AclStatementVerdict) (*AclStatementVerdict, error) {
	derived := &AclStatementVerdict{Signer: verdict.Signer}
	signer := self.sidecarState(verdict.Signer)
	switch body := statement.Body.(type) {
	case *protocol.GrantActivate:
		grant, err := aclReapplyGrantFold(self.rows, statement, body)
		if err != nil {
			return nil, err
		}
		derived.grant = grant
	case *bridge.GrantRevoke:
		if spent := self.spentGrant(body.GetGrantId()); spent != nil {
			derived.RetainUntilMs = spent.GetRetainUntilMs()
		}
	case *bridge.Suspend:
		subjectId, err := aclSuspendIds(body.GetSubject(), body.GetSuspendId())
		if err != nil {
			return nil, err
		}
		derived.Class = self.reapplySuspendClass(statement, signer, subjectId)
	case *bridge.Unsuspend:
		subjectId, err := aclSuspendIds(body.GetSubject(), body.GetSuspendId())
		if err != nil {
			return nil, err
		}
		derived.Class = self.reapplySuspendClass(statement, signer, subjectId)
		derived.Lifts = aclRowsSuspension(self.rows, body.GetSubject(), body.GetSuspendId()) != nil
	case *protocol.RepoGrant, *protocol.RepoRevoke:
		derived.ConfigWriter = signer != nil && signer.configWriter
	case *protocol.RepoCreate:
		ownerBound := aclRepoKindOwnerBound(body.GetKind())
		if body.GetKind() == protocol.RepoKind_REPO_KIND_MAILCFG {
			// the network's where its signer writes config heads here and no network mailcfg stands in these rows,
			// else a Team scope's own, its signer's member's (QD-1093, QD-1108), as the check and the fold read it; a
			// signer these rows do not hold is neither, and the creation ends at this base
			derived.ConfigWriter = signer != nil && signer.configWriter
			ownerBound = !derived.ConfigWriter || aclNetworkMailcfgStands(self.rows.GetRepos())
		}
		if ownerBound && signer != nil && body.GetKind() == protocol.RepoKind_REPO_KIND_AGENT && configRowEnclave(signer.facts.Row) {
			if !self.bindEnclaveAgentRepo(derived, signer) {
				return nil, fmt.Errorf("%w: an enclave's agent repo whose sponsor these rows hold no device of", ErrConfigRule)
			}
		} else if ownerBound {
			if signer == nil || signer.tagged || signer.memberId == (Id{}) {
				return nil, fmt.Errorf("%w: an owner-bound RepoCreate whose signer these rows hold no member device of", ErrConfigRule)
			}
			derived.MemberId = signer.memberId
			derived.ConsentedSidecarIds = self.consentedSidecarIds(signer.memberId)
		}
	case *protocol.OwnerConfirm:
		derived.TargetId = verdict.TargetId
		target := self.sidecarState(verdict.TargetId)
		if target == nil || target.tagged || target.memberId == (Id{}) {
			return nil, fmt.Errorf("%w: an OwnerConfirm of a sidecar these rows hold no member device of", ErrConfigRule)
		}
		derived.MemberId = target.memberId
	}
	return derived, nil
}

// The class a Suspend or Unsuspend that took effect acts in on this state: k of n for a completed proposal, whose
// signers TEAM counted (suspendSigner's), else the class its signer holds over the subject here (suspendClass), 0 for
// a signer this state does not hold or one holding none.
func (self *AclState) reapplySuspendClass(statement *AclStatement, signer *aclSidecarState, subjectId Id) uint32 {
	if statement.Authority {
		return AclSuspendClassAuthority
	}
	if signer == nil {
		return 0
	}
	return self.suspendClass(signer, subjectId)
}

// One statement's fold into rows, which are not changed, on what its check found, or for reapply what ReapplyStatement
// derived: ApplyStatement's and ReapplyStatement's, and TEAM's apply path's, which folds on the rows of the state being
// built without indexing them. A verdict of the body alone is refused: only ReapplyStatement folds one.
func aclFoldStatement(rows *protocol.AclRows, statement *AclStatement, verdict *AclStatementVerdict, reapply bool) (*protocol.AclRows, AclStatementEffect, error) {
	effect := AclStatementEffect{}
	if rows == nil {
		rows = &protocol.AclRows{}
	}
	if statement == nil || verdict == nil {
		return nil, effect, fmt.Errorf("%w: a statement folded without its verdict", ErrConfigRule)
	}
	if verdict.bodyOnly {
		return nil, effect, fmt.Errorf("%w: %s folded on its body's verdict, without its check", ErrConfigRule, statement.Type)
	}
	switch body := statement.Body.(type) {
	case *protocol.GrantActivate:
		next, err := aclFoldGrantActivate(rows, verdict)
		return next, effect, err
	case *bridge.GrantRevoke:
		return aclFoldGrantRevoke(rows, body, verdict), effect, nil
	case *bridge.Suspend:
		subjectId, err := aclSuspendIds(body.GetSubject(), body.GetSuspendId())
		if err != nil {
			return nil, effect, err
		}
		next := aclFoldSuspend(rows, statement, body, verdict)
		effect.SuspendedSubjectIds = []Id{subjectId}
		return next, effect, nil
	case *bridge.Unsuspend:
		subjectId, err := aclSuspendIds(body.GetSubject(), body.GetSuspendId())
		if err != nil {
			return nil, effect, err
		}
		next, lifted := aclFoldUnsuspend(rows, body)
		if lifted {
			effect.UnsuspendedSubjectIds = []Id{subjectId}
		}
		return next, effect, nil
	case *protocol.AuditOptIn:
		next, err := aclFoldAuditOptIn(rows, body)
		return next, effect, err
	case *protocol.AuditOptOut:
		return aclFoldAuditOptOut(rows), effect, nil
	case *protocol.ApprovalDelivery:
		return rows, effect, nil
	case *protocol.OwnerConfirm:
		effect.OwnerConfirmed = &AclOwnerConfirmed{SidecarId: verdict.TargetId, Signer: verdict.Signer}
	case *protocol.EvsShare, *protocol.RepoCreate, *protocol.RepoAdmin, *protocol.RepoGrant, *protocol.RepoRevoke,
		*protocol.RepoDelete, *protocol.RepoRestore, *protocol.RepoVersioning, *protocol.RepoPrefixRules:
	default:
		return nil, effect, fmt.Errorf("%w: %s folds nothing", ErrConfigRule, statement.Type)
	}
	repos, err := FoldAclRepos(rows.GetRepos(), []AclAccessLogEntry{{Statement: statement, Verdict: verdict}})
	if err != nil {
		if reapply {
			return nil, effect, fmt.Errorf("%w: %w", ErrConfigRule, err)
		}
		return nil, effect, err
	}
	next := aclRowsCopy(rows)
	next.Repos = repos
	return next, effect, nil
}

// A new AclRows sharing every list of rows, unknown fields included, so a fold replaces only what it changes and the
// rows an earlier state holds never change.
func aclRowsCopy(rows *protocol.AclRows) *protocol.AclRows {
	next := &protocol.AclRows{
		HasDocument: rows.GetHasDocument(),
		Atoms:       rows.GetAtoms(),
		Rules:       rows.GetRules(),
		Requests:    rows.GetRequests(),
		Repos:       rows.GetRepos(),
		Bridge:      rows.GetBridge(),
		Audit:       rows.GetAudit(),
		Suspensions: rows.GetSuspensions(),
		SpentGrants: rows.GetSpentGrants(),
		// the base's compile, which no statement changes (QD-727)
		EvidenceDefault: rows.GetEvidenceDefault(),
		ComputeRows:     rows.GetComputeRows(),
		// the base's direct-admission list, which no statement changes (QD-1754)
		ImplicitAdmissionTagIds: rows.GetImplicitAdmissionTagIds(),
	}
	if unknown := rows.ProtoReflect().GetUnknown(); len(unknown) != 0 {
		next.ProtoReflect().SetUnknown(unknown)
	}
	return next
}

// The one signer of a statement that takes no k-of-n signers: a sidecar this state admits, standing at the entry's
// time and not read_only.
func (self *AclState) statementSigner(statement *AclStatement) (*aclSidecarState, error) {
	if len(statement.Signers) != 1 {
		return nil, fmt.Errorf("%w: %s takes one signer", ErrConfigRule, statement.Type)
	}
	signer := statement.Signers[0]
	if signer.Kind != ConfigSignerSidecar {
		return nil, fmt.Errorf("%w: %s takes a sidecar's signature", ErrConfigSigner, statement.Type)
	}
	sidecar := self.sidecarState(signer.SidecarId)
	if sidecar == nil {
		return nil, fmt.Errorf("%w: a sidecar this state does not admit", ErrConfigSigner)
	}
	if sidecar.readOnly {
		return nil, fmt.Errorf("%w: %s from a read_only device", ErrConfigReadOnly, statement.Type)
	}
	if reason := self.logDeny(sidecar, statement.TimeMs); reason != 0 {
		return nil, fmt.Errorf("%w: the signer is %s", ErrConfigAuthority, reason)
	}
	return sidecar, nil
}

// Whether the sidecar acts as an admin: a member device, not read_only, of an Owner or Admin, autogroup:admin's two
// roles (acl-m2-02-state-readings #1).
func aclSignerAdmin(sidecar *aclSidecarState) bool {
	return sidecar.class == AclSubjectClassMemberDevice && !sidecar.readOnly &&
		sidecar.autogroups&aclAutogroupBit(protocol.AclAutogroup_ACL_AUTOGROUP_ADMIN) != 0
}

// A view that says whose removal takes an AdminSet member's signatures (ConfigState.memberManages). Apart from
// AclAuthView, which views outside this package implement too: under one without it the AdminSet alone does.
type aclManagesView interface {
	memberManages(memberId Id) bool
}

// Whether a sidecar is a member device of an AdminSet member, an Owner's, Admin's, network admin's or IT admin's (§7.5),
// or of one whom an own role gives a right that changes the network, which only its owner or k of n suspends (§8.8).
func (self *AclState) adminSetDevice(sidecar *aclSidecarState) bool {
	if sidecar == nil || sidecar.class != AclSubjectClassMemberDevice {
		return false
	}
	if view, ok := self.view.(aclManagesView); ok {
		return view.memberManages(sidecar.memberId)
	}
	member := self.view.Member(sidecar.memberId)
	return member != nil && configRoleInAdminSet(member.GetRole())
}

// Whether the signer counts as a consented device of the member at position: consented for it before the position,
// not read_only, standing now, and what it signs there outside every cascade (§8.5).
func (self *AclState) consentedSignerAt(signer *aclSidecarState, memberId Id, position uint64) bool {
	return self.sidecarConsented(signer) && !self.logSuspended(signer) &&
		self.consentSignerCounts(signer.id.Bytes(), memberId, position)
}

// The view this state was built over, which a spend check reads.
func (self *AclState) View() AclAuthView {
	return self.view
}

// TEAM's configAclRules, implemented by ACL's rules (C-05): each 0x11xx entry checked at S(n-1), its check's verdict
// kept on the statement, which its apply folds; a base's re-application passes the body's verdict instead
// (config_base.go's configAclBodyVerdict), and ReapplyStatement derives the rest on the state being rebuilt. The fold
// is written to the state being built and its effect to TEAM's rows there.
type configAclStatementRules struct{}

// Replaces TEAM's unwired rules, which refuse every acl statement.
func init() {
	configAcl = configAclStatementRules{}
}

// The statement as ACL's rules take it. A proposal's statement, which a completing AuthorityProposal or
// AuthorityCosign carries, has no Signed of its own and took effect by k of n.
func configAclStatement(statement *configStatement) *AclStatement {
	return &AclStatement{
		Type:      statement.signedType,
		Body:      statement.body,
		Signers:   statement.signers,
		Authority: statement.signed == nil,
		N:         statement.n,
		TimeMs:    statement.timeMs,
	}
}

// The log's verdict on a RepoPrefixRules while its prefix rules are dark (QD-1032; the file header): refused at its
// position as a type whose rule this release does not carry, the closed direction, so no repo's rows gain a set. Nil
// for every other type, and for a RepoPrefixRules where state's log runs the rules.
func configAclPrefixRulesDark(state *ConfigState, statement *configStatement) error {
	if statement.signedType != bridge.SignedType_SIGNED_REPO_PREFIX_RULES || state.aclPrefixSettings().Enabled {
		return nil
	}
	return fmt.Errorf("%w: %s is deferred to Later (QD-1032), and this release takes no prefix rule set", ErrConfigRuleMissing, statement.signedType)
}

// CheckStatement at state, keeping the verdict on the statement. A RepoPrefixRules is refused first while the log's
// prefix rules are dark, a RepoCreate of the agent_repos feature's kinds or marker before that feature's base, and one
// of the listeners repo before the listeners feature's.
func (self configAclStatementRules) check(state *ConfigState, statement *configStatement) error {
	if err := configAclPrefixRulesDark(state, statement); err != nil {
		return err
	}
	if err := configAclAgentReposFeature(state, statement); err != nil {
		return err
	}
	if err := configAclListenersFeature(state, statement); err != nil {
		return err
	}
	acl, err := state.aclOfStatement(statement)
	if err != nil {
		return fmt.Errorf("%w: the state's acl rows do not build", ErrConfigRule)
	}
	verdict, err := acl.CheckStatement(configAclStatement(statement), state.aclSpendCheck())
	if err != nil {
		return err
	}
	statement.aclVerdict = verdict
	return nil
}

// The fold and its effect on the state being built.
func (self configAclStatementRules) apply(next *configStateBuilder, statement *configStatement) error {
	return self.fold(next, statement, false)
}

// The fold and its effect over a new base: ReapplyStatement's, on the body's verdict.
func (self configAclStatementRules) reapply(next *configStateBuilder, statement *configStatement) error {
	return self.fold(next, statement, true)
}

// Writes a statement's fold to next's AclRows and its effect to next's rows: ApplyStatement's fold on the verdict its
// check found, or, over a new base, ReapplyStatement's on the state being rebuilt, which derives there what the body's
// verdict lacks. A statement a base's re-application reaches through a proposal, a cosign or a tick that completes or
// activates it applies rather than re-applies, so its verdict, the body's, says which. A RepoPrefixRules folds nothing
// while the log's prefix rules are dark, whatever verdict a base's tail_verdicts gave it: the error drops its effect
// there and keeps the verdict, so a new device starting at such a base gains no set either.
func (self configAclStatementRules) fold(next *configStateBuilder, statement *configStatement, reapply bool) error {
	if err := configAclPrefixRulesDark(next.state, statement); err != nil {
		return err
	}
	verdict := statement.aclVerdict
	if verdict == nil {
		return fmt.Errorf("%w: %s applied without its check", ErrConfigRule, statement.signedType)
	}
	var rows *protocol.AclRows
	var effect AclStatementEffect
	var err error
	if reapply || verdict.bodyOnly {
		// the acl part of the rows being rebuilt, through the entry before this one's effect; a snapshot leaves the
		// state being built as it is
		acl, aclErr := next.snapshot().Acl()
		if aclErr != nil {
			return fmt.Errorf("%w: the rebuilt acl rows do not build", ErrConfigRule)
		}
		rows, effect, err = acl.ReapplyStatement(configAclStatement(statement), verdict)
	} else {
		rows, effect, err = aclFoldStatement(next.state.aclRows, configAclStatement(statement), verdict, false)
	}
	if err != nil {
		return err
	}
	next.setAclRows(rows)
	next.state.rememberGrantAction(statement.body)
	configApplyAclEffect(next, statement.n, effect)
	return nil
}

// What a k-of-n proposal of an acl statement acts on, which never counts toward its own authority: a Suspend's or
// Unsuspend's subject, and nothing for an AuditOptIn or AuditOptOut, which act on no subject. False for every other acl
// type, which no proposal carries.
func (self configAclStatementRules) targets(state *ConfigState, statement *configStatement) (ConfigTargets, bool) {
	var subject []byte
	switch body := statement.body.(type) {
	case *bridge.Suspend:
		subject = body.GetSubject()
	case *bridge.Unsuspend:
		subject = body.GetSubject()
	case *protocol.AuditOptIn, *protocol.AuditOptOut:
		return ConfigTargets{}, true
	default:
		return ConfigTargets{}, false
	}
	targets := ConfigTargets{}
	if subjectId, err := IdFromBytes(subject); err == nil {
		targets.SidecarId, targets.HasSidecar = subjectId, true
	}
	return targets, true
}

// An acl statement's effect on TEAM's rows at position n: an OwnerConfirm's signer and position on its sidecar's
// row, in its confirmation history, lifting a park (TEAM's configConfirmSidecar); live_since for a member device an
// Unsuspend left standing with no Suspend in force (§7.9's leaves row); key_dropped_at for the live Delegation that
// admitted a suspended agent (§10.5); a suspended subject's own forwarding Delegation's key, dropped and returned; and that a
// suspended Owner's recovery goes in by their code alone.
func configApplyAclEffect(next *configStateBuilder, n uint64, effect AclStatementEffect) {
	if confirmed := effect.OwnerConfirmed; confirmed != nil {
		configConfirmSidecar(next, n, configConfirmOwner, confirmed.Signer.Bytes(), confirmed.SidecarId)
	}
	for _, subjectId := range effect.UnsuspendedSubjectIds {
		row := next.sidecar(subjectId)
		if row == nil || !configRowMemberDevice(row) || row.GetRevokedAt() != 0 || row.GetParkedAt() != 0 {
			continue
		}
		if memberId, _ := configRowMember(row); next.member(memberId) == nil {
			continue
		}
		if aclRowsSuspends(next.state.aclRows, subjectId) {
			continue
		}
		next.sidecarForWrite(subjectId).LiveSince = n
	}
	// a subject's own forwarding Delegation: its key drops at a Suspend and returns once no Suspend and no park holds
	// the subject (TEAM's config_forwarding.go; D-TEAM-33)
	for _, subjectId := range effect.UnsuspendedSubjectIds {
		configReturnForwardingKey(next, subjectId)
	}
	for _, subjectId := range effect.SuspendedSubjectIds {
		configDropForwardingKey(next, subjectId, n)
		// an Owner as a person, whose code signs nothing meanwhile (config_recovery_owner.go)
		configEndAlone(next, subjectId)
	}
	for _, subjectId := range effect.SuspendedSubjectIds {
		row := next.sidecar(subjectId)
		if row == nil || len(row.GetDelegationId()) == 0 {
			continue
		}
		delegation := next.state.delegations[string(row.GetDelegationId())]
		if delegation == nil || delegation.GetKeyDroppedAt() != 0 || delegation.GetEndedAt() != 0 {
			continue
		}
		next.delegationForWrite(row.GetDelegationId()).KeyDroppedAt = n
	}
}

// The spend check this state's log runs on GrantActivate's decisions: its settings', else none, which refuses.
func (self *ConfigState) aclSpendCheck() AclSpendCheck {
	if self.history == nil || self.history.settings == nil || self.history.settings.AclSpendCheck == nil {
		return AclSpendCheckUnbuilt{}
	}
	return self.history.settings.AclSpendCheck
}

// The prefix rules' settings this state's log runs: its settings', else the defaults, whose rules are off (QD-1032).
func (self *ConfigState) aclPrefixSettings() *AclPrefixSettings {
	if self.history == nil || self.history.settings == nil || self.history.settings.AclPrefix == nil {
		return DefaultAclPrefixSettings()
	}
	return self.history.settings.AclPrefix
}

// The time entry k was sequenced at, from the states this state's log keeps, false when k is above this state or
// outside what the log retains. RepoRestore's 7 days do not read it: they run from the deletion row's own time
// (QD-743), which every reader holds on every day of the window.
func (self *ConfigState) aclTimeAt(k uint64) (int64, bool) {
	if k == self.n {
		return self.timeMs, true
	}
	chain, ok := self.chainAt(k)
	if !ok {
		return 0, false
	}
	state, err := self.StateAt(&bridge.AuthPin{Version: k, Chain: chain[:]})
	if err != nil {
		return 0, false
	}
	return state.TimeMs(), true
}
