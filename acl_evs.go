// §8.12's evs readers over one AclState: the rights a sidecar holds on a repo, which the token exchange maps
// to repo:<id>:deposit|r|rw|admin scopes (§7.8) and evs and gkm honor only while the subject still holds
// them (D-ACL-21), and the reader and writer sets that §10.5's key holders and §11.8's gate read.
//
// Kind defaults are the binary's, §8.5's table, and come ahead of every document; no document narrows one
// (plan-ACL-small-readings #2). A rule's * and evs:* (the wildcard repo target) reach only general and
// record repos. A rule naming a repo outright adds readers only to team_record and the network's mailcfg,
// besides general and record; one naming a vault or mailbox adds only deposit, the form the compile gives a
// kind default's tag:mail mail indexers, whose atom only the config head knows (acl-m2-02-state-readings #3);
// and rules add nothing to config, directory or secret repos (D-ACL-13, D-ACL-24), nor to a Team scope's own
// mailcfg.
//
// A mailcfg whose row names an owner, a Team scope's own (QD-1093), follows the owner-bound rules as a mailbox does
// (QD-1107; aclRepoState.ownerBound): its owner's consented devices read and write it, the admins among them
// administer it, and no RepoGrant, rule or tag:mail kind default adds to it, so a member's scope directory is out of
// an admin's reach as its mail key is (owner decision 126, §15.7's "only"). It takes no EvsShare either, which
// checkEvsShare keeps to the owner-bound kinds. The network's mailcfg, whose row names none, keeps every right a
// mailcfg has.
//
// The agent_repos feature's kinds (DESIGN-COMPUTE §20.4, §16.5, D-SKILL-1; SKILL-M11-01) follow the owner-bound rules
// as vault and mailbox do, bound to their creator's member: its consented devices read and write, the admins among them
// administer, and an EvsShare's subject, one of the member's own agents, reads and writes too, where a vault's or
// mailbox's only reads. An agents repo takes no deposit but readers' receipts, and no rule adds to it. An agent repo
// takes deposits by rule alone (QD-1433): one naming every agent repo, evs:kind:agent, which a reader matches against
// the rows' repos at once, so a repo created between bases takes it from its creation, or one naming the repo outright,
// each adding deposit and nothing else. agent_repos' implicit fragment gives every admitted sidecar of a network with no
// document that rule, and Team's starting document gives it to autogroup:member, where a Team's policy narrows it per
// agent or names another tagged subject (Q-HARN-9); §8.6's ceiling holds an ephemeral sidecar out of both, as it holds
// one out of every rule that does not name it. The Team inbox, a general repo whose RepoCreate marks it team, is read
// and written by every admitted sidecar of the network within §8.6's ceiling.
//
// The listeners feature's kind (DESIGN-COMPUTE §26.6, D-LSTN-3; LSTN-M13-05) is the directory's shape, fixed by its kind
// alone as D-ACL-24 fixes the directory's: every admitted sidecar of the network reads it, ephemeral ones included, every
// one that is not read_only writes it, and its admins are the config writers, each while consented and not read_only, a
// RepoAdmin row adding none. No rule, RepoGrant, EvsShare or audit block widens or narrows it, so its rights are the kind
// default's whatever the document says. Readers hold each writer to its own versionless s/<sidecar_id> (evs sees no
// path, R-LSTN-7), and the admins' one act beyond it, deleting a removed sidecar's file, is theirs too (LSTN-M13-11).
//
// The config repo's row is the state's own where the rows hold none (acl_state.go, QD-719), so its kind default
// answers in every state. Its admins are the config writers, each a member device of an AdminSet member that is not
// read_only, at evs and gkm alike (QD-894): the exchange gives each the config's admin scope, and evs and gkm honor it
// from here, to create the repo, push its head and form its group, and later to re-form the group (§10.8), post its
// ladder and activate the repo. §7.9's bootstrap sidecar, the Genesis's owner_sidecar_id, is the first of them, from
// base 1, and holds it only while it is one. The config has no access log, so no RepoAdmin adds to them, and its
// admins drop nothing in it (D-ACL-25, acl_versioning.go).
//
// §8.6's ceiling holds an ephemeral sidecar to the config's read, the directory's read and own-path writes,
// kind-default deposits, and the rules, RepoGrants and EvsShares that name it: its sidecar atom, a tag it
// carries, or autogroup:ephemeral. A parked sidecar gets nothing, and no ephemeral one writes a config head.
// Deposit implies no read, subscription, key or place in RepoReaders. admin implies write, and write read,
// within the ceiling (plan-ACL-small-readings #3), and write deposit in a repo that takes deposits, a kind whose
// GenRotates carry a drop key or a general repo its RepoCreate marks an inbox (gkmRepoTakesDeposits; QD-1173): a
// mailbox's consented devices, its receivers among them, and a group inbox's writers deposit the mail they take
// without a send grant, the deposit giving a writer nothing its write did not. A reader of an owner-bound repo that
// does not write gets §16.8's receipt deposit there, the repos of an owner-bound kind being the only ones a receipt
// goes to (evs_receipt_gate.go). That is the one deposit a read_only sidecar holds (§7.8, §8.12, D-TEAM-24;
// QD-1183): it gets r, with the receipt deposit in an owner-bound repo it reads, and r alone in every other repo it
// reads, whatever else gives it more, so it deposits into no group, team record, config or directory, the exchange
// mints it no deposit scope there, evs honors none, and its same-network send to a group answers
// MailSendNoDepositRight. A mailbox also takes the deposit of every subject of the network the projection marks
// mail_send, a send grant on mail: in force, for §15.8's same-network mail (D-MAIL-8, owner decision 333).
//
// A repo whose rows' newest RepoDelete stands unrestored gives admin alone, and only to its standing admins: the
// sidecars §8.8's access log counts as the repo's admins now, which are the ones it lets sign the RepoDelete, a
// RepoDelete{now} after it and the RepoRestore. Such an admin holds no read, write or deposit there, and no rule or
// kind default gives anyone a right on the repo, so the exchange mints only admin for it and a gate honors only
// admin, which §11.12's DELETE and restore take (QD-880). Everyone else gets nothing, as AclReasonRepoDeleted. A
// RepoRestore's restored_at lifts the deletion and the table above answers again.
//
// On every leg, the sidecar_http page Worker's included: root Id, no connect type.

package sidecar

import (
	"bytes"
	"math/bits"
	"slices"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The rights a sidecar holds on one repo, as bits.
type AclEvsRights uint32

const (
	// deposit only: no read, subscription, key or place among the readers
	AclEvsDeposit AclEvsRights = 1 << iota
	// r
	AclEvsRead
	// rw
	AclEvsWrite
	// admin: lifecycle, drops, and in the directory ERASE, CUT and CLOSURE (§8.10)
	AclEvsAdmin
)

// Whether every right of rights is held.
func (self AclEvsRights) Has(rights AclEvsRights) bool {
	return self&rights == rights
}

// Which service a token is for. Only the config tells evs and gkm apart: member devices but read_only ones get
// gkm rw on its group, while evs rw stays with config writers (§7.9's commit row, §10.6). The feedback service's
// audience takes no repo scope: its scopes are AclFeedbackScopes' (acl_exchange.go; DESIGN-COMPUTE §28.10, §28.11).
type AclTokenAudience int

const (
	AclTokenAudienceEvs AclTokenAudience = iota + 1
	AclTokenAudienceGkm
	// URnetwork's feedback service, the support conversation's (SUP-M13-08): no repo scope, at no gate of evs or gkm.
	AclTokenAudienceFeedback
)

// One EvsAccess answer: the rights, and what gave the strongest of them or why there are none.
type AclEvsAccess struct {
	Rights AclEvsRights
	// The deposit among Rights is §16.8's receipt deposit alone, which a reader of an owner-bound repo has by reading it.
	// Not so for a mail receiver there, which a rule on the repo or tag:mail's kind default gives a deposit too.
	ReceiptsOnly bool
	// The admin among Rights, and the write it brings, come from its member's role alone, in the Team record (§8.8's
	// team_record row): no RepoAdmin, RepoGrant or rule gives the sidecar a write there. Its record goes on depositing
	// its entries while a device that administers it by a row stands (recordKeepsStream).
	ByRole bool
	AclDecision
}

// Whether kind is one this build's readers take: §11.12's nine, general to secret, the agent_repos feature's agents
// and agent (DESIGN-COMPUTE §20.4, §16.6; SKILL-M11-01), and the listeners feature's listeners (§26.6; LSTN-M13-05),
// which this build implements (their registrations), so evs places them and gkm forms their groups. Every RepoCreate of
// one is refused before its feature's base alike in this build and in one that predates the values
// (configAclAgentReposFeature, configAclListenersFeature), so no repo of those kinds stands at a position where an older
// reader would judge it. A versioning rule naming a kind reads only §11.12's nine (aclRepoKindVersioningNamed).
func aclRepoKindKnown(kind protocol.RepoKind) bool {
	return aclRepoKindVersioningNamed(kind) || aclRepoKindAgentRepos(kind) || aclRepoKindListeners(kind)
}

// Whether kind is the listeners feature's (DESIGN-COMPUTE §26.6): one a network, read by every admitted sidecar.
func aclRepoKindListeners(kind protocol.RepoKind) bool {
	return kind == protocol.RepoKind_REPO_KIND_LISTENERS
}

// The singleton is never deleted, and a second id cannot become the listeners repository.
func aclListenersRepoStands(repos []*protocol.AclRepo) bool {
	return slices.ContainsFunc(repos, func(repo *protocol.AclRepo) bool {
		return repo.GetKind() == protocol.RepoKind_REPO_KIND_LISTENERS
	})
}

// This row's only mutable fields are the reader-set shrink position and time. The enclosing index also checks
// the id and singleton.
func aclListenersRepoRowFits(repo *protocol.AclRepo) bool {
	return len(repo.GetOwnerMemberId()) == 0 && len(repo.GetConsentedSidecarIds()) == 0 &&
		listenersRepoCreatorRowFits(repo.GetAdmins()) && len(repo.GetGrants()) == 0 && len(repo.GetShares()) == 0 &&
		len(repo.GetRevokes()) == 0 && repo.GetDeletion() == nil &&
		repo.GetLock() == protocol.RepoVersioningLock_REPO_VERSIONING_LOCK_UNSPECIFIED &&
		len(repo.GetPrefixRules()) == 0 && len(repo.GetLabelMac()) == 0 &&
		repo.GetInbox() == protocol.RepoInbox_REPO_INBOX_NONE
}

// A creation row may identify its filer for resumption. It grants no administration rights.
func listenersRepoCreatorRowFits(admins []*protocol.AclRepoAdminRow) bool {
	if len(admins) == 0 {
		return true
	}
	if len(admins) != 1 {
		return false
	}
	admin := admins[0]
	creator, err := IdFromBytes(admin.GetSidecarId())
	return err == nil && creator != (Id{}) && bytes.Equal(admin.GetSigner(), creator.Bytes()) &&
		admin.GetAt() != 0 && AclRepoAdminStands(admin)
}

// Whether a config head's versioning rule may name kind: §11.12's nine. The feature kinds are no kind there, as they
// were none to a reader that predates their values, so no head names one that such a reader would refuse.
func aclRepoKindVersioningNamed(kind protocol.RepoKind) bool {
	return protocol.RepoKind_REPO_KIND_GENERAL <= kind && kind <= protocol.RepoKind_REPO_KIND_SECRET
}

// Whether kind is one of the agent_repos feature's two (DESIGN-COMPUTE §20.4): agents, one a member per network, and
// agent, one an agent.
func aclRepoKindAgentRepos(kind protocol.RepoKind) bool {
	return kind == protocol.RepoKind_REPO_KIND_AGENTS || kind == protocol.RepoKind_REPO_KIND_AGENT
}

// The owner-bound kinds beside the vault that an agents' enclave reads and writes as one of its sponsor's devices
// (DESIGN-COMPUTE §11.4): the agent repos, the secret repos of their connections and calendar links, and the mailbox.
// What a run there may do with mail it reads is its Harness's to hold (§7.8's private mark), never this rule's.
func aclRepoKindEnclaveShared(kind protocol.RepoKind) bool {
	return aclRepoKindAgentRepos(kind) || kind == protocol.RepoKind_REPO_KIND_SECRET || kind == protocol.RepoKind_REPO_KIND_MAILBOX
}

// What an agents' enclave holds in a repo of its network's, by the kind defaults of every admitted sidecar: it reads and
// writes the directory (D-ACL-24), the listeners repo (DESIGN-COMPUTE §26.6) and the Team inbox (DESIGN-COMPUTE §20.4),
// and deposits in the Team record as a tagged subject (§8.5). It administers none, and any other repo gives it nothing here.
// Its admission is never read_only or ephemeral (DESIGN-COMPUTE §11.4), the two that narrow these defaults.
func aclEnclaveNetworkRights(repo *aclRepoState) AclEvsRights {
	switch {
	case repo.kind == protocol.RepoKind_REPO_KIND_DIRECTORY, aclRepoKindListeners(repo.kind), AclRepoIsTeamInbox(repo.row):
		return AclEvsRead | AclEvsWrite
	case repo.kind == protocol.RepoKind_REPO_KIND_TEAM_RECORD:
		return AclEvsDeposit
	}
	return 0
}

// The owner-bound kinds, whose readers only the owner's consent adds (§8.5, owner decision 126): vault, mailbox and
// secret, and the agent_repos feature's agents and agent (DESIGN-COMPUTE §20.4, D-SKILL-1), so no admin reads a
// member's agents by granting itself.
func aclRepoKindOwnerBound(kind protocol.RepoKind) bool {
	switch kind {
	case protocol.RepoKind_REPO_KIND_VAULT, protocol.RepoKind_REPO_KIND_MAILBOX, protocol.RepoKind_REPO_KIND_SECRET,
		protocol.RepoKind_REPO_KIND_AGENTS, protocol.RepoKind_REPO_KIND_AGENT:
		return true
	}
	return false
}

// Whether a repo of kind may stand with an owner member or without one: an owner-bound kind always names one; a
// mailcfg names one where it is a Team scope's own, its creator's member (§8.5's mailcfg row; QD-1093), and none where
// it is the network's; every other kind names none. What CreateRepo asks for, evs places and the fold writes agree on
// this one rule.
func AclRepoKindOwnerFits(kind protocol.RepoKind, owned bool) bool {
	switch {
	case aclRepoKindOwnerBound(kind):
		return owned
	case kind == protocol.RepoKind_REPO_KIND_MAILCFG:
		return true
	}
	return !owned
}

// Whether a repo row binds its owner member's consent: an owner-bound kind's, or a mailcfg's that names an owner, a
// Team scope's own, whose consented_sidecar_ids the fold keeps as it keeps a mailbox's (QD-1093).
func aclRepoRowOwnerBound(repo *protocol.AclRepo) bool {
	return aclRepoKindOwnerBound(repo.GetKind()) || aclRepoRowScopeMailcfg(repo)
}

// Whether a repo row is a Team scope's own mailcfg: a mailcfg whose row names an owner, its scope's member (QD-1093),
// which follows the owner-bound rules though its kind is not one of theirs (QD-1107).
func aclRepoRowScopeMailcfg(repo *protocol.AclRepo) bool {
	return repo.GetKind() == protocol.RepoKind_REPO_KIND_MAILCFG && len(repo.GetOwnerMemberId()) != 0
}

// Whether the repo follows the owner-bound rules (§8.5, owner decision 126): an owner-bound kind's, or a Team scope's
// own mailcfg, whose row names its member, which follows them as a mailbox does (QD-1107). The statement rules, the
// rights and the deleted repo's admins read this one predicate, as aclRepoRowOwnerBound is its row's.
func (self *aclRepoState) ownerBound() bool {
	if aclRepoKindOwnerBound(self.kind) {
		return true
	}
	return self.kind == protocol.RepoKind_REPO_KIND_MAILCFG && self.ownerId != (Id{})
}

// Whether the repo's access log adds RepoGrants and admins by their rows alone: a kind that takes grants, unless the
// repo follows the owner-bound rules, a Team scope's own mailcfg (QD-1107), whose admins count only while consented
// devices of its owner.
func (self *aclRepoState) takesGrants() bool {
	return aclRepoKindTakesGrants(self.kind) && !self.ownerBound()
}

// The kinds * and evs:* reach.
func aclRepoKindGeneral(kind protocol.RepoKind) bool {
	return kind == protocol.RepoKind_REPO_KIND_GENERAL || kind == protocol.RepoKind_REPO_KIND_RECORD
}

// The kinds whose access log adds admins and RepoGrants: every kind but the config, the directory, whose
// RepoAdmin adds and RepoGrants every reader refuses (§8.8), and the owner-bound ones, which take EvsShares. Of the
// mailcfgs only the network's does: a Team scope's own takes none (aclRepoState.takesGrants; QD-1107).
func aclRepoKindTakesGrants(kind protocol.RepoKind) bool {
	switch kind {
	case protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoKind_REPO_KIND_RECORD,
		protocol.RepoKind_REPO_KIND_TEAM_RECORD, protocol.RepoKind_REPO_KIND_MAILCFG:
		return true
	}
	return false
}

// Rights as they accumulate across sources, keeping the decision of the strongest.
type aclEvsAccumulator struct {
	rights   AclEvsRights
	decision AclDecision
	// A rule on the repo or tag:mail's kind default gives a deposit there, as they do to a mail receiver.
	receives bool
}

// The rank of a right set: the strongest right it holds.
func aclEvsRank(rights AclEvsRights) int {
	return bits.Len32(uint32(rights))
}

// Adds rights from one source.
func (self *aclEvsAccumulator) add(rights AclEvsRights, decision AclDecision) {
	if rights == 0 {
		return
	}
	if aclEvsRank(self.rights) < aclEvsRank(rights) {
		self.decision = decision
		self.decision.Allowed = true
	}
	self.rights |= rights
}

// A rule's evs actions as rights.
func aclRuleEvsRights(rule *aclRule) AclEvsRights {
	rights := AclEvsRights(0)
	if rule.allows(protocol.AclAction_ACL_ACTION_DEPOSIT) {
		rights |= AclEvsDeposit
	}
	if rule.allows(protocol.AclAction_ACL_ACTION_READ) {
		rights |= AclEvsRead
	}
	if rule.allows(protocol.AclAction_ACL_ACTION_WRITE) {
		rights |= AclEvsWrite
	}
	if rule.allows(protocol.AclAction_ACL_ACTION_ADMIN) {
		rights |= AclEvsAdmin
	}
	return rights
}

// A RepoGrant role as rights.
func aclGrantRoleRights(role protocol.RepoGrantRole) AclEvsRights {
	switch role {
	case protocol.RepoGrantRole_REPO_GRANT_ROLE_DEPOSIT:
		return AclEvsDeposit
	case protocol.RepoGrantRole_REPO_GRANT_ROLE_READER:
		return AclEvsRead
	case protocol.RepoGrantRole_REPO_GRANT_ROLE_WRITER:
		return AclEvsWrite
	}
	return 0
}

// The rights a sidecar holds on a repo at now, for a token of the audience. Only a sidecar holds evs
// scopes; any other subject gets none.
func (self *AclState) EvsAccess(subject AclSubject, repoId Id, audience AclTokenAudience, now time.Time) AclEvsAccess {
	nowMs := now.UnixMilli()
	if subject.Kind == AclSubjectSidecar {
		sidecar := self.sidecarState(subject.Id)
		if sidecar == nil {
			return AclEvsAccess{AclDecision: aclDeny(AclReasonUnadmitted)}
		}
		// The scoped path skips resolve, so apply the caller's hard deny before either vault grant.
		if subject.Deny != 0 {
			return AclEvsAccess{AclDecision: aclDeny(subject.Deny)}
		}
		return self.sidecarEvsAccess(sidecar, repoId, audience, nowMs)
	}
	resolved := self.resolve(&subject, nowMs)
	if resolved.deny != 0 {
		return AclEvsAccess{AclDecision: aclDeny(resolved.deny)}
	}
	return AclEvsAccess{AclDecision: aclDeny(AclReasonNoGrant)}
}

// The exchange, readers, writers and wrap deliveries all use this check at their own evaluation time.
func (self *AclState) sidecarEvsAccess(sidecar *aclSidecarState, repoId Id, audience AclTokenAudience, nowMs int64) AclEvsAccess {
	if (audience == AclTokenAudienceEvs || audience == AclTokenAudienceGkm) && sidecar.holdsSponsorVault(nowMs) {
		if sidecar.agentsVaultId == repoId {
			// Only the verified sponsor vault. Its writer gets the usual deposit (QD-1173) and no admin scope.
			return AclEvsAccess{
				AclDecision: AclDecision{Allowed: true, Reason: AclReasonKindDefault},
				Rights:      AclEvsRead | AclEvsWrite | AclEvsDeposit,
			}
		}
		if repo := self.repos[repoId]; repo != nil && !repo.deleted {
			switch {
			case repo.kind == protocol.RepoKind_REPO_KIND_CONFIG:
				// Every admitted sidecar reads the config (owner decision 6), and the incarnation's daemon stands on it
				// before it opens the vault. Its row takes no subject class, so the kind default below never reaches it.
				// It reads alone at gkm too, where it commits nothing.
				return AclEvsAccess{
					AclDecision: AclDecision{Allowed: true, Reason: AclReasonKindDefault},
					Rights:      AclEvsRead,
				}
			case aclEnclaveNetworkRights(repo) != 0:
				// The network's own repos, whose kind defaults name every admitted sidecar and which, like the config's, its row
				// never reaches below.
				return AclEvsAccess{
					AclDecision: AclDecision{Allowed: true, Reason: AclReasonKindDefault},
					Rights:      aclEnclaveNetworkRights(repo),
				}
			case aclRepoKindEnclaveShared(repo.kind) && repo.ownerId == sidecar.memberId && self.sidecarEvsConsented(sidecar, repo):
				// Its Harness's agents keep their cards, status and messages in its sponsor's agents and agent repos, and its
				// tools read its sponsor's connections and calendar links in their secret repos, each token sealed again
				// inside to the devices that use it, and their mail. It reads and writes them as one of their devices with no share
				// (DESIGN-COMPUTE §11.4, §20.4, §25.6, CO-43, IC-20). Its admission's signer consents to each repo as to the
				// vault. It administers none.
				return AclEvsAccess{
					AclDecision: AclDecision{Allowed: true, Reason: AclReasonKindDefault},
					Rights:      AclEvsRead | AclEvsWrite | AclEvsDeposit,
				}
			case aclRepoKindGeneral(repo.kind) && self.sidecarEvsConsented(sidecar, nil):
				// It reads and writes a repo granted to its sponsor as the sponsor's devices do (DESIGN-COMPUTE §11.4, §16.6's
				// evs_member, CO-43). A repo granted to somebody else stays closed below.
				if access := sponsorGrantAccess(sidecar, repo, nowMs); access.Allowed {
					return access
				}
			}
		}
	}
	if reason := sidecar.hardDeny(nowMs); reason != 0 {
		if reason == AclReasonUnadmitted && self.agentsEnclaveAdmission(sidecar) {
			// its row names a member beside its tags, which is no ordinary admission's shape: what stopped the
			// incarnation is the reason, its sponsor's Suspend among them
			if stopped := sidecar.standingDeny(nowMs); stopped != 0 {
				reason = stopped
			}
		}
		return AclEvsAccess{AclDecision: aclDeny(reason)}
	}
	repo := self.repos[repoId]
	if repo == nil {
		return AclEvsAccess{AclDecision: aclDeny(AclReasonNoRepo)}
	}
	if sidecar.class == AclSubjectClassPaired {
		// D-ACL-29: a paired device reads, writes and deposits none of the island's repos, its config included: no kind
		// default, grant, share or rule gives it an evs right
		return AclEvsAccess{AclDecision: aclDeny(AclReasonNoGrant)}
	}
	if sidecar.goApp {
		return self.goAppEvsAccess(sidecar, repoId, repo, audience, nowMs)
	}
	if repo.deleted {
		return self.deletedRepoAccess(sidecar, repo)
	}
	accumulator := aclEvsAccumulator{}
	kindDefault := AclDecision{Reason: AclReasonKindDefault}
	memberDevice := sidecar.class == AclSubjectClassMemberDevice
	consented := self.sidecarConsented(sidecar)

	switch repo.kind {
	case protocol.RepoKind_REPO_KIND_CONFIG:
		// every admitted sidecar reads it, ephemeral ones too (owner decision 6); config writers write its
		// heads at evs, and member devices but read_only ones commit its group at gkm
		accumulator.add(AclEvsRead, kindDefault)
		switch audience {
		case AclTokenAudienceEvs:
			if sidecar.configWriter && memberDevice && !sidecar.readOnly {
				accumulator.add(AclEvsWrite, kindDefault)
			}
		case AclTokenAudienceGkm:
			if memberDevice && !sidecar.readOnly {
				accumulator.add(AclEvsWrite, kindDefault)
			}
		}
		// every config writer administers it, at both audiences (QD-894): the exchange gives each
		// repo:<config_repo_id>:admin, and a gate honors a scope only for a subject that holds it here (D-ACL-21).
		// §7.9's bootstrap sidecar is the first of them, and no access log adds another
		if sidecar.configWriter && memberDevice && !sidecar.readOnly {
			accumulator.add(AclEvsAdmin, kindDefault)
		}
	case protocol.RepoKind_REPO_KIND_DIRECTORY:
		// every admitted sidecar of the team reads it and every one not read_only writes its own paths;
		// admin is every config writer's while consented and not read_only, its creator's while it is one
		// (D-ACL-24, §8.8)
		accumulator.add(AclEvsRead, kindDefault)
		if !sidecar.readOnly {
			accumulator.add(AclEvsWrite, kindDefault)
		}
		if sidecar.configWriter && consented && !sidecar.readOnly {
			accumulator.add(AclEvsAdmin, AclDecision{Reason: AclReasonRepoAdmin})
		}
	case protocol.RepoKind_REPO_KIND_LISTENERS:
		// the kind default alone, which nothing a document or the access log holds changes (the file's header)
		return listenersRepoAccess(sidecar, memberDevice && consented)
	case protocol.RepoKind_REPO_KIND_VAULT, protocol.RepoKind_REPO_KIND_MAILBOX, protocol.RepoKind_REPO_KIND_SECRET:
		self.addOwnerBoundRights(&accumulator, sidecar, repoId, repo, consented, nowMs)
	case protocol.RepoKind_REPO_KIND_AGENTS, protocol.RepoKind_REPO_KIND_AGENT:
		// DESIGN-COMPUTE §20.4's owner-bound kinds: the member's consented devices read and write, and its EvsShares'
		// subjects, the member's other agents, read and write too; an agent repo's deposits are its rules' (below)
		self.addOwnerBoundRights(&accumulator, sidecar, repoId, repo, consented, nowMs)
	case protocol.RepoKind_REPO_KIND_TEAM_RECORD:
		// autogroup:admin and :auditor read; autogroup:member and tagged subjects deposit (§8.5). The read
		// is no row §8.6's ceiling counts, so an ephemeral sidecar only deposits. Its admins are its access log's, and
		// each Owner's or Admin's device by its role, added last, below.
		readers := aclAutogroupBit(protocol.AclAutogroup_ACL_AUTOGROUP_ADMIN) | aclAutogroupBit(protocol.AclAutogroup_ACL_AUTOGROUP_AUDITOR)
		if sidecar.autogroups&readers != 0 && !sidecar.ephemeral {
			accumulator.add(AclEvsRead, kindDefault)
		}
		accumulator.add(AclEvsDeposit, kindDefault)
	case protocol.RepoKind_REPO_KIND_MAILCFG:
		if repo.ownerBound() {
			// a Team scope's own, owner-bound to its member as a mailbox is (QD-1093, QD-1107): read only by that
			// member's consented devices (§15.7), the admins among them administering it; no RepoGrant, rule or
			// tag:mail default adds to it below
			self.addOwnerBoundRights(&accumulator, sidecar, repoId, repo, consented, nowMs)
		} else if memberDevice {
			// the network's: members write the records they sign, so member devices are its writers (§15.8);
			// tag:mail's read comes as a rule
			accumulator.add(AclEvsWrite, kindDefault)
		}
	case protocol.RepoKind_REPO_KIND_GENERAL:
		if AclRepoIsTeamInbox(repo.row) {
			// DESIGN-COMPUTE §20.4's Team inbox: read and written by every admitted sidecar of the network, within §8.6's
			// ceiling, so an ephemeral sidecar takes neither; a read_only one reads alone, below
			if !sidecar.ephemeral {
				accumulator.add(AclEvsRead|AclEvsWrite, kindDefault)
			}
		}
	case protocol.RepoKind_REPO_KIND_RECORD:
	default:
		// a kind this code does not know grants nothing
		return AclEvsAccess{AclDecision: aclDeny(AclReasonNoGrant)}
	}

	self.addRuleRights(&accumulator, sidecar, repoId, repo, nowMs)
	self.addMailIndexerRights(&accumulator, sidecar, repo, nowMs)
	if repo.takesGrants() {
		self.addAccessLogRights(&accumulator, sidecar, repo, nowMs)
	}
	self.addAuditRights(&accumulator, sidecar, repoId, repo, nowMs)
	byRole := false
	if repo.kind == protocol.RepoKind_REPO_KIND_TEAM_RECORD && self.teamRecordRoleAdmin(sidecar) {
		// last, so what a row or a rule already gives is told from what the role alone does
		byRole = accumulator.rights&(AclEvsWrite|AclEvsAdmin) == 0
		accumulator.add(AclEvsAdmin, AclDecision{Reason: AclReasonRepoAdmin})
	}

	rights := accumulator.rights
	if rights.Has(AclEvsAdmin) {
		rights |= AclEvsWrite
	}
	if rights.Has(AclEvsWrite) {
		rights |= AclEvsRead
		if gkmRepoTakesDeposits(repo.row) {
			// a writer deposits wherever the repo takes deposits, its drop key being one it already writes under
			// (QD-1173)
			rights |= AclEvsDeposit
		}
	}
	// the kinds §16.8's receipts go to; a Team scope's own mailcfg, owner-bound by its row, takes no deposit (QD-1107)
	receiptKind := aclRepoKindOwnerBound(repo.kind)
	receiptsOnly := false
	if receiptKind && rights.Has(AclEvsRead) && !rights.Has(AclEvsWrite) {
		receiptsOnly = !accumulator.receives
		rights |= AclEvsDeposit
	}
	if sidecar.readOnly {
		switch {
		case !rights.Has(AclEvsRead):
			rights = 0
		case receiptKind:
			// r with the receipt deposit, in a repo it reads and never writes
			rights, receiptsOnly = AclEvsRead|AclEvsDeposit, true
		default:
			// r alone: no receipt goes here, and no other deposit is its (QD-1183)
			rights = AclEvsRead
		}
	}
	if rights == 0 {
		return AclEvsAccess{AclDecision: aclDeny(AclReasonNoGrant)}
	}
	accumulator.decision.Allowed = true
	return AclEvsAccess{Rights: rights, ReceiptsOnly: receiptsOnly, ByRole: byRole, AclDecision: accumulator.decision}
}

// Whether the sidecar administers the network's Team record by its member's role, with no row of the record's access log
// naming it (§8.8's team_record row; owner decision 303): an Owner's or Admin's device that writes config heads, each
// while consented and not read_only, so a Team administers its record after the device that made it is gone. A Network or
// IT admin's device writes config heads too and is none by that: §8.5 gives neither role a read of the record, which
// admin would bring.
func (self *AclState) teamRecordRoleAdmin(sidecar *aclSidecarState) bool {
	return sidecar.configWriter && aclSignerAdmin(sidecar) && self.sidecarConsented(sidecar)
}

// teamRecordRoleAdmin for a sidecar by its id, false for one the state does not admit: evsRepoAdmin's question of a
// statement's signer.
func (self *AclState) TeamRecordRoleAdmin(sidecarId Id) bool {
	sidecar := self.sidecarState(sidecarId)
	return sidecar != nil && self.teamRecordRoleAdmin(sidecar)
}

// Whether a sidecar that stands at now administers the repo and writes it by more than its member's role: the Team
// record's creator, one a RepoAdmin names, or one a rule or a RepoGrant gives as much. One that only writes is none: an
// indexer takes deposits in and expires nothing, so a record left to it would keep every entry for good. The admins the
// access log names are asked first, since the creator's device answers for nearly every Team.
func (self *AclState) repoAdministeredByRow(repoId Id, now time.Time) bool {
	repo := self.repos[repoId]
	if repo == nil {
		return false
	}
	nowMs := now.UnixMilli()
	administers := func(sidecar *aclSidecarState) bool {
		access := self.sidecarEvsAccess(sidecar, repoId, AclTokenAudienceEvs, nowMs)
		return access.Rights.Has(AclEvsAdmin) && !access.ByRole
	}
	for adminId := range repo.admins {
		if sidecar := self.sidecarState(adminId); sidecar != nil && administers(sidecar) {
			return true
		}
	}
	for i := range self.sidecars {
		if administers(&self.sidecars[i]) {
			return true
		}
	}
	return false
}

// EvsAccess on the network's listeners repo (DESIGN-COMPUTE §26.6), the caller having found the sidecar admitted and not
// hard denied and the repo standing: every admitted sidecar reads, ephemeral ones included; every one not read_only
// writes; a config writer, a consented member device that is not read_only (consentedMemberDevice), administers. No
// rule, RepoGrant, EvsShare or audit block adds to it, and it takes no deposit, its group carrying no drop key.
func listenersRepoAccess(sidecar *aclSidecarState, consentedMemberDevice bool) AclEvsAccess {
	decision := AclDecision{Allowed: true, Reason: AclReasonKindDefault}
	rights := AclEvsRead
	if !sidecar.readOnly {
		rights |= AclEvsWrite
		if sidecar.configWriter && consentedMemberDevice {
			rights |= AclEvsAdmin
			decision.Reason = AclReasonRepoAdmin
		}
	}
	return AclEvsAccess{Rights: rights, AclDecision: decision}
}

// EvsAccess on a repo whose newest RepoDelete stands unrestored (QD-880): AclEvsAdmin alone for a standing admin,
// with no read, write or deposit beside it, and AclReasonRepoDeleted for everyone else. A caller that takes admin
// to imply write or read must not: on a deleted repo it implies neither.
func (self *AclState) deletedRepoAccess(sidecar *aclSidecarState, repo *aclRepoState) AclEvsAccess {
	if !self.standingRepoAdmin(sidecar, repo) {
		return AclEvsAccess{AclDecision: aclDeny(AclReasonRepoDeleted)}
	}
	return AclEvsAccess{
		Rights:      AclEvsAdmin,
		AclDecision: AclDecision{Allowed: true, Reason: AclReasonRepoAdmin, At: aclStandingAdminAt(repo, sidecar.id)},
	}
}

// Whether §8.8's access log counts the sidecar as one of the repo's admins now, read_only never: in its standing
// admins; in the directory (D-ACL-24) and in the listeners repo (DESIGN-COMPUTE §26.6) the config writers alone, each
// while consented, the RepoCreate's admin row counting only while its signer is one; in the Team record the standing
// admins and each Owner's or Admin's device by its role (teamRecordRoleAdmin); in an owner-bound repo, a Team scope's
// own mailcfg among them (QD-1107), only an admin that is a consented device of its owner. This is the admin right the
// live table gives from the access log alone, with no rule and no kind default in it, so the config, whose admins are
// its config writers by kind default (QD-894), has none here, and neither has a kind this code does not know.
func (self *AclState) standingRepoAdmin(sidecar *aclSidecarState, repo *aclRepoState) bool {
	if sidecar.readOnly {
		return false
	}
	switch {
	case repo.kind == protocol.RepoKind_REPO_KIND_DIRECTORY:
		// its access log takes no RepoAdmin add, so its one row is its creator's, whose person may be an admin no more
		return sidecar.configWriter && self.sidecarConsented(sidecar)
	case repo.kind == protocol.RepoKind_REPO_KIND_TEAM_RECORD:
		return repo.administeredBy(sidecar) || self.teamRecordRoleAdmin(sidecar)
	case aclRepoKindListeners(repo.kind):
		// its admins are the config writers by its kind (DESIGN-COMPUTE §26.6); no RepoAdmin row adds one
		return sidecar.configWriter && sidecar.class == AclSubjectClassMemberDevice && self.sidecarConsented(sidecar)
	case repo.ownerBound():
		return repo.admins[sidecar.id] && sidecar.memberId == repo.ownerId && repo.consents[sidecar.id] && self.sidecarConsented(sidecar)
	case aclRepoKindTakesGrants(repo.kind):
		return repo.administeredBy(sidecar)
	}
	return false
}

// Whether the sidecar's standing RepoAdmin row in the repo counts. It does in every repo but two. The network's admin
// inbox's mail is its Owners' and Admins' alone (§8.5, §15.8, Q-UI-5): there it counts only while the sidecar is an
// untagged device of one, so a member's change of role ends the way in of the device that made the inbox at that
// position, as it ends autogroup:admin's reader grant, and waits for no RepoAdmin{remove}. In a Team's own two repos, its
// record and its directory, a row the sidecar filed for itself (aclTeamOwnRow) counts only while it could file it again
// and is consented (§8.8's directory and team_record rows): a device that made the record, or that said it erases there,
// would else read, erase and delete what approves every member's runs for good after its person's role ended.
func (self *aclRepoState) administeredBy(sidecar *aclSidecarState) bool {
	switch {
	case !self.admins[sidecar.id]:
		return false
	case self.row.GetInbox() == protocol.RepoInbox_REPO_INBOX_ADMIN:
		return sidecar.autogroups&aclAutogroupBit(protocol.AclAutogroup_ACL_AUTOGROUP_ADMIN) != 0
	case aclTeamOwnRow(self.row, sidecar.id):
		return sidecar.configWriter && sidecar.consented()
	}
	return true
}

// Whether the sidecar's standing admin row in the Team's record or directory is one it filed for itself, as the repo's
// RepoCreate or a RepoAdmin of its own, which the log takes of a config writer's device alone. A row that another device
// filed names it by that person's word, and stands until a RepoAdmin{remove}, as in every other repo; the directory holds
// none.
func aclTeamOwnRow(repo *protocol.AclRepo, sidecarId Id) bool {
	return EvsRepoKindTeams(repo.GetKind()) && slices.ContainsFunc(repo.GetAdmins(), func(admin *protocol.AclRepoAdminRow) bool {
		return AclRepoAdminStands(admin) && bytes.Equal(admin.GetSidecarId(), sidecarId.Bytes()) && bytes.Equal(admin.GetSigner(), sidecarId.Bytes())
	})
}

// Whether evs:* names the repo: every general and record repo but the network's admin inbox, which its Owners and Admins
// read alone unless a rule or a grant names it outright (§8.5, §15.8). A rule's rights, what a requests rule over every
// repo lets an approver give, and what a Delegation's tags reach all ask it, so none of them opens that inbox by naming
// every repo.
func (self *aclRepoState) wildcardReaches() bool {
	return aclRepoKindGeneral(self.kind) && self.row.GetInbox() != protocol.RepoInbox_REPO_INBOX_ADMIN
}

// The position of the sidecar's standing RepoAdmin row in the repo's access log, zero when it holds none, as a
// config writer administering the directory does not.
func aclStandingAdminAt(repo *aclRepoState, sidecarId Id) uint64 {
	var at uint64
	for _, admin := range repo.row.GetAdmins() {
		if Id(admin.GetSidecarId()) == sidecarId && AclRepoAdminStands(admin) {
			at = admin.GetAt()
		}
	}
	return at
}

// An owner-bound repo's rights: its owner's consented devices read and write, and those of them in its
// admins administer; its EvsShares' subjects read; in a vault or mailbox the owner's other untagged
// subjects and the tagged subjects it sponsors deposit, and in a mailbox so does every subject of the network the
// projection marks mail_send, for §15.8's same-network mail (§8.5; D-MAIL-8, owner decision 333). The consented
// devices' own deposit is their write's (QD-1173). A Team scope's own mailcfg takes the first part alone (QD-1107):
// no EvsShare stands on it, and nobody deposits there.
func (self *AclState) addOwnerBoundRights(accumulator *aclEvsAccumulator, sidecar *aclSidecarState, repoId Id, repo *aclRepoState, consented bool, nowMs int64) {
	kindDefault := AclDecision{Reason: AclReasonKindDefault}
	ownerDevice := consented && sidecar.memberId == repo.ownerId && repo.consents[sidecar.id]
	if ownerDevice {
		accumulator.add(AclEvsRead|AclEvsWrite, kindDefault)
		if repo.admins[sidecar.id] && !sidecar.readOnly {
			accumulator.add(AclEvsAdmin, AclDecision{Reason: AclReasonRepoAdmin})
		}
	}
	shared := AclEvsRead
	if aclRepoKindAgentRepos(repo.kind) {
		// an agents or agent repo's EvsShare names one of the member's own agents, a tagged sidecar the member sponsors
		// among them, which reads and writes it as the member's devices do (DESIGN-COMPUTE §20.4's table)
		shared |= AclEvsWrite
	}
	for i := range repo.shares {
		share := &repo.shares[i]
		if self.shareReaches(sidecar, repo, share, nowMs) {
			accumulator.add(shared, AclDecision{Reason: AclReasonEvsShare, At: share.row.GetAt()})
		}
	}
	if repo.kind == protocol.RepoKind_REPO_KIND_VAULT || repo.kind == protocol.RepoKind_REPO_KIND_MAILBOX {
		otherOwnerSubject := !sidecar.tagged && sidecar.memberId == repo.ownerId && !ownerDevice
		sponsored := sidecar.tagged && sidecar.hasOwner && sidecar.owner == repo.ownerId
		if otherOwnerSubject || sponsored {
			accumulator.add(AclEvsDeposit, kindDefault)
		}
	}
	if repo.kind == protocol.RepoKind_REPO_KIND_MAILBOX && self.sidecarMarkedMailSend(sidecar, nowMs) {
		accumulator.add(AclEvsDeposit, kindDefault)
	}
}

// Whether an owner-bound repo's EvsShare gives the sidecar its read at nowMs: one whose signer counts, unexpired, whose
// subject names the sidecar, and which no config writer's standing RepoRevoke voids. A revoke voids a share as it voids
// a RepoGrant, one that names the revoked sidecar by a tag, a group or its member too, until the owner shares with the
// revoked subject again (§8.8; owner decision 332).
func (self *AclState) shareReaches(sidecar *aclSidecarState, repo *aclRepoState, share *aclRepoShare, nowMs int64) bool {
	if !share.valid || (share.expiresMs != 0 && share.expiresMs <= nowMs) || repo.revoked[sidecar.id] || repo.revoked[share.subject] {
		return false
	}
	return self.namesSidecar(sidecar, share.subject, sidecar.ephemeral)
}

// Whether the projection marks the sidecar mail_send at nowMs: a send grant with mail_send in force whose source holds
// it, MaySend's answer for it (D-ACL-12), which owner decision 333's mailbox deposit reads. The caller has resolved the
// sidecar and found it not hard denied.
func (self *AclState) sidecarMarkedMailSend(sidecar *aclSidecarState, nowMs int64) bool {
	resolved := aclResolved{sidecar: sidecar, owner: sidecar.owner, hasOwner: sidecar.hasOwner}
	return self.findResourceRule(&resolved, nowMs, protocol.AclAction_ACL_ACTION_SEND, func(rule *aclRule) bool {
		return rule.mailSend
	}) != nil
}

// The rights the rows' rules give the sidecar on the repo, by kind as the file's header says, within the
// ceiling: none on a Team scope's own mailcfg or an agents repo, whatever names it, the tag:mail kind rule of an older
// compile included (QD-1107). An agent repo takes the rules naming every repo of its kind with those naming it, each
// adding a deposit alone (QD-1433).
func (self *AclState) addRuleRights(accumulator *aclEvsAccumulator, sidecar *aclSidecarState, repoId Id, repo *aclRepoState, nowMs int64) {
	explicit := self.repoRules[repoId]
	wildcard := repo.wildcardReaches()
	// only an agent repo takes the rules over its kind
	var byKind aclBits
	allowed := AclEvsRights(0)
	switch {
	case aclRepoKindGeneral(repo.kind), repo.kind == protocol.RepoKind_REPO_KIND_TEAM_RECORD,
		repo.kind == protocol.RepoKind_REPO_KIND_MAILCFG && !repo.ownerBound():
		allowed = AclEvsDeposit | AclEvsRead | AclEvsWrite | AclEvsAdmin
	case repo.kind == protocol.RepoKind_REPO_KIND_VAULT, repo.kind == protocol.RepoKind_REPO_KIND_MAILBOX:
		allowed = AclEvsDeposit
	case repo.kind == protocol.RepoKind_REPO_KIND_AGENT:
		// a rule naming every agent repo or this one outright adds a deposit alone (DESIGN-COMPUTE §16.5, QD-1433)
		allowed = AclEvsDeposit
		byKind = self.kindRepoRules[repo.kind]
	}
	if allowed == 0 || (explicit == nil && byKind == nil && !wildcard) {
		return
	}
	ceiling := sidecar.ceilingRules
	for w := 0; w < self.ruleWordCount; w += 1 {
		var word uint64
		if explicit != nil {
			word = explicit[w]
		}
		if byKind != nil {
			word |= byKind[w]
		}
		if wildcard {
			word |= self.wildcardRepoRules[w]
		}
		word &= sidecar.srcRules[w]
		if ceiling != nil {
			word &= ceiling[w]
		}
		for word != 0 {
			bit := bits.TrailingZeros64(word)
			word &= word - 1
			rule := &self.rules[w*64+bit]
			if rule.activeAt(nowMs) {
				rights := aclRuleEvsRights(rule) & allowed
				accumulator.add(rights, aclAllowRule(rule))
				accumulator.receives = accumulator.receives || rights.Has(AclEvsDeposit)
			}
		}
	}
}

// §8.5's tag:mail kind default on a repo of its kinds: the read of the network's mailcfg and the deposit into every
// vault and mailbox (owner decision 150), from the repo's creation on, where the base's two rules name only the repos
// that stood at its fold. The rules say who the mail indexers are, tag:mail's atom being the config head's alone; a
// Team scope's own mailcfg stays its member's (QD-1107). After addRuleRights, so a repo a rule names keeps that rule
// as its decision.
func (self *AclState) addMailIndexerRights(accumulator *aclEvsAccumulator, sidecar *aclSidecarState, repo *aclRepoState, nowMs int64) {
	if !self.mailIndexer(sidecar, nowMs) || aclRepoRowScopeMailcfg(repo.row) {
		return
	}
	if kindDefault, known := aclKindDefault(repo.kind); known {
		accumulator.add(kindDefault.MailIndexers, AclDecision{Reason: AclReasonKindDefault})
		accumulator.receives = accumulator.receives || kindDefault.MailIndexers.Has(AclEvsDeposit)
	}
}

// Whether the sidecar is one of the network's tag:mail mail indexers: a source of a kind rule in force, within §8.6's
// ceiling.
func (self *AclState) mailIndexer(sidecar *aclSidecarState, nowMs int64) bool {
	for w, word := range self.mailIndexerRules {
		word &= sidecar.srcRules[w]
		if sidecar.ceilingRules != nil {
			word &= sidecar.ceilingRules[w]
		}
		for word != 0 {
			bit := bits.TrailingZeros64(word)
			word &= word - 1
			if self.rules[w*64+bit].activeAt(nowMs) {
				return true
			}
		}
	}
	return false
}

// Whether a repo of the tag:mail kind default's stands and no rule of the rows names the mail indexers, so whom the
// default reaches is unknown here (configMailIndexersWait).
func (self *AclState) mailIndexersUnnamed() bool {
	if slices.ContainsFunc(self.mailIndexerRules, func(word uint64) bool { return word != 0 }) {
		return false
	}
	for _, repo := range self.repos {
		if repo.deleted || aclRepoRowScopeMailcfg(repo.row) {
			continue
		}
		if kindDefault, known := aclKindDefault(repo.kind); known && kindDefault.MailIndexers != 0 {
			return true
		}
	}
	return false
}

// Whether an atom names the sidecar as §8.6's ceiling counts naming: autogroup:ephemeral, or an atom whose
// sidecar_ids list it, which is its sidecar:<id> atom or a tag atom, or a tag its admission carries.
func (self *AclState) namesSidecarDirectly(sidecar *aclSidecarState, atomIndex int32) bool {
	if atomIndex <= int32(aclAutogroupMax) {
		return atomIndex == int32(protocol.AclAutogroup_ACL_AUTOGROUP_EPHEMERAL)
	}
	for _, tagId := range sidecar.facts.TagIds {
		if index, found := self.atomIndexes[tagId]; found && index == atomIndex {
			return true
		}
	}
	atomRow := self.atomRow(atomIndex)
	if atomRow == nil {
		return false
	}
	for _, listed := range atomRow.GetSidecarIds() {
		if Id(listed) == sidecar.id {
			return true
		}
	}
	return false
}

// The rows' AclAtom at an index, or nil for an autogroup or an atom only a rule or admission names.
func (self *AclState) atomRow(atomIndex int32) *protocol.AclAtom {
	rowIndex := int(atomIndex) - int(aclAutogroupMax) - 1
	if rowIndex < 0 || len(self.rows.GetAtoms()) <= rowIndex {
		return nil
	}
	return self.rows.GetAtoms()[rowIndex]
}

// Whether a RepoGrant's or EvsShare's subject names the sidecar: its sidecar_id, its member for an
// untagged one, or an atom it holds. Within the ceiling only its sidecar_id, a tag it carries or
// autogroup:ephemeral counts (acl-m2-02-state-readings #4).
func (self *AclState) namesSidecar(sidecar *aclSidecarState, subject Id, withinCeiling bool) bool {
	if subject == sidecar.id {
		return true
	}
	if !withinCeiling && !sidecar.tagged && subject == sidecar.memberId {
		return true
	}
	atomIndex, found := self.atomIndexes[subject]
	if !found {
		return false
	}
	if _, holds := slices.BinarySearch(sidecar.atoms, atomIndex); !holds {
		return false
	}
	return !withinCeiling || self.namesSidecarDirectly(sidecar, atomIndex)
}

// The rights the repo's folded access log gives: its admins, and its RepoGrants in force that no config
// writer's standing RepoRevoke overrides (§8.8).
func (self *AclState) addAccessLogRights(accumulator *aclEvsAccumulator, sidecar *aclSidecarState, repo *aclRepoState, nowMs int64) {
	if repo.administeredBy(sidecar) {
		accumulator.add(AclEvsAdmin, AclDecision{Reason: AclReasonRepoAdmin, At: aclStandingAdminAt(repo, sidecar.id)})
	}
	if repo.revoked[sidecar.id] {
		return
	}
	for i := range repo.grants {
		grant := &repo.grants[i]
		if (grant.expiresMs != 0 && grant.expiresMs <= nowMs) || repo.revoked[grant.subject] {
			continue
		}
		if self.namesSidecar(sidecar, grant.subject, sidecar.ephemeral) {
			accumulator.add(aclGrantRoleRights(grant.row.GetRole()), AclDecision{Reason: AclReasonRepoGrant, At: grant.row.GetAt()})
		}
	}
}

// What a repo's standing RepoGrants to an agents' enclave's sponsor give the enclave: their read and write, never
// administration, and nothing where the repo revoked either of them.
func sponsorGrantAccess(sidecar *aclSidecarState, repo *aclRepoState, nowMs int64) AclEvsAccess {
	accumulator := aclEvsAccumulator{}
	if !repo.revoked[sidecar.id] && !repo.revoked[sidecar.memberId] {
		for i := range repo.grants {
			grant := &repo.grants[i]
			if grant.subject == sidecar.memberId && (grant.expiresMs == 0 || nowMs < grant.expiresMs) {
				accumulator.add(aclGrantRoleRights(grant.row.GetRole())&^AclEvsAdmin, AclDecision{Reason: AclReasonRepoGrant, At: grant.row.GetAt()})
			}
		}
	}
	if accumulator.rights == 0 {
		return AclEvsAccess{AclDecision: aclDeny(AclReasonNoGrant)}
	}
	if accumulator.rights.Has(AclEvsWrite) {
		accumulator.rights |= AclEvsRead
		if gkmRepoTakesDeposits(repo.row) {
			accumulator.rights |= AclEvsDeposit
		}
	}
	return AclEvsAccess{Rights: accumulator.rights, AclDecision: accumulator.decision}
}

// The audit block's read and receipt deposit, while its AuditOptIn stands at nowMs, for a sidecar holding a
// reader atom, on the kinds and repos the block names (owner decision 63). Rows hold a block only with a verified
// opt-in's record (acl_audit.go), and past its not_after the reader drops as an expiry (§7.9).
func (self *AclState) addAuditRights(accumulator *aclEvsAccumulator, sidecar *aclSidecarState, repoId Id, repo *aclRepoState, nowMs int64) {
	audit := self.rows.GetAudit()
	if repo.kind == protocol.RepoKind_REPO_KIND_LISTENERS || audit == nil || !self.auditStands(nowMs) {
		return
	}
	named := slices.Contains(audit.GetRepoKinds(), uint32(repo.kind)) ||
		slices.ContainsFunc(audit.GetRepoIds(), func(idBytes []byte) bool { return bytes.Equal(idBytes, repoId.Bytes()) })
	if !named {
		return
	}
	for _, readerBytes := range audit.GetReaderAtoms() {
		reader, err := IdFromBytes(readerBytes)
		if err != nil {
			continue
		}
		atomIndex, found := self.atomIndexes[reader]
		if !found {
			continue
		}
		if _, holds := slices.BinarySearch(sidecar.atoms, atomIndex); !holds {
			continue
		}
		if sidecar.ephemeral && !self.namesSidecarDirectly(sidecar, atomIndex) {
			continue
		}
		accumulator.add(AclEvsRead|AclEvsDeposit, AclDecision{Reason: AclReasonAudit})
		return
	}
}

// The sidecars that hold a right on the repo at now, at evs, sorted.
func (self *AclState) repoHolders(repoId Id, right AclEvsRights, now time.Time) []Id {
	nowMs := now.UnixMilli()
	holders := []Id{}
	for i := range self.sidecars {
		sidecar := self.sidecars[i].asKeyHolder()
		if self.sidecarEvsAccess(sidecar, repoId, AclTokenAudienceEvs, nowMs).Rights.Has(right) {
			holders = append(holders, sidecar.id)
		}
	}
	return holders
}

// RepoReaders(repo) (§8.12): the sidecars §8.6 gives read on evs:<repo> at now, sorted. Depositors are
// not among them.
func (self *AclState) RepoReaders(repoId Id, now time.Time) []Id {
	return self.repoHolders(repoId, AclEvsRead, now)
}

// The sidecars whose heads readers accept on the repo at now (owner decision 7), sorted.
func (self *AclState) RepoWriters(repoId Id, now time.Time) []Id {
	return self.repoHolders(repoId, AclEvsWrite, now)
}

// The repos a read, write or admin grant naming one of the atoms reads at now, sorted: rules whose src
// names an atom, the tag:mail kind default's among them on a mailcfg created since the base too, and RepoGrants of
// reader or writer whose subject is one. This is the part of §10.5's
// reach(d) the rows decide for a Delegation's tags; the config and a team's directory are §10.5's own. A Team
// scope's own mailcfg, which neither adds to (QD-1107), is never among them.
func (self *AclState) ReposGrantedToAtoms(atoms []Id, now time.Time) []Id {
	nowMs := now.UnixMilli()
	atomIndexes := []int32{}
	for _, atom := range atoms {
		if index, found := self.atomIndexes[atom]; found {
			atomIndexes = append(atomIndexes, index)
		}
	}
	readable := func(repoId Id) bool {
		repo := self.repos[repoId]
		return repo != nil && !repo.deleted && repo.takesGrants()
	}
	granted := map[Id]bool{}
	readActions := uint32(1)<<uint32(protocol.AclAction_ACL_ACTION_READ) | uint32(1)<<uint32(protocol.AclAction_ACL_ACTION_WRITE) |
		uint32(1)<<uint32(protocol.AclAction_ACL_ACTION_ADMIN)
	for i := range self.rules {
		rule := &self.rules[i]
		mailIndexers := self.mailIndexerRules.has(rule.index)
		if (rule.actions&readActions == 0 && !mailIndexers) || !rule.activeAt(nowMs) {
			continue
		}
		if !slices.ContainsFunc(atomIndexes, rule.hasSrcAtom) {
			continue
		}
		if mailIndexers {
			for repoId, repo := range self.repos {
				if repo.kind == protocol.RepoKind_REPO_KIND_MAILCFG && readable(repoId) {
					granted[repoId] = true
				}
			}
			continue
		}
		for _, repoId := range rule.repoTargets {
			if readable(repoId) {
				granted[repoId] = true
			}
		}
		if rule.repoWildcard {
			for repoId, repo := range self.repos {
				if !repo.deleted && repo.wildcardReaches() {
					granted[repoId] = true
				}
			}
		}
	}
	for repoId, repo := range self.repos {
		if !readable(repoId) {
			continue
		}
		for i := range repo.grants {
			grant := &repo.grants[i]
			if aclGrantRoleRights(grant.row.GetRole()) < AclEvsRead || repo.revoked[grant.subject] ||
				(grant.expiresMs != 0 && grant.expiresMs <= nowMs) {
				continue
			}
			if slices.Contains(atoms, grant.subject) {
				granted[repoId] = true
			}
		}
	}
	repoIds := make([]Id, 0, len(granted))
	for repoId := range granted {
		repoIds = append(repoIds, repoId)
	}
	slices.SortFunc(repoIds, Id.Cmp)
	return repoIds
}
