// §8.8's access log of one repo_id (owner decision 8): RepoCreate, RepoAdmin, RepoGrant, RepoRevoke, RepoDelete,
// RepoRestore, RepoVersioning and RepoPrefixRules, each checked at its position here and folded by acl_access_log.go.
//
//	RepoCreate      general or record: a member device that is not read_only, or a tagged or ephemeral sidecar
//	                under a rule giving it admin on evs:* or that repo, within §8.6's ceiling; team_record: a
//	                config writer, one live a network (owner decision 303), and at api alone the team tier; mailcfg: a config writer while no network mailcfg stands, whose mailcfg is the
//	                network's and names no owner, else a consented device of the signer's member, whose mailcfg is
//	                that member's Team scope's own, owner-bound to it: a device that writes no config heads always
//	                (QD-1093), a config writer once the network's stands (QD-1108; aclNetworkMailcfgStands); vault,
//	                mailbox and secret, and the agent_repos feature's agents and agent (DESIGN-COMPUTE §20.4): a
//	                consented device of the owner, its member, and for an agent repo an agents' enclave too, while
//	                it reads its sponsor's vault, the repo its sponsor's and administered by the sponsor's devices
//	                alone, one standing for each label of an incarnation's (DESIGN-COMPUTE §16.6); directory: a
//	                config writer, once per network, and at
//	                api alone the team tier (AclStatementNeedsTeamTier); listeners, the listeners feature's
//	                (DESIGN-COMPUTE §26.6): a config writer, once per network, deleted or not, in a personal network
//	                as in a Team, only past the base that turns the feature on (configAclListenersFeature), which
//	                lies past the config's first base; config: none, since §7.9's bootstrap creates
//	                it (plan-ACL-small-readings #4). The inbox marker: group or admin on a general repo, admin a config
//	                writer's once a network; team, the Team inbox (DESIGN-COMPUTE §20.4), a config writer's general
//	                repo, one standing a network. label_mac, an agent repo's keyed label (QD-1434), on the agent kind
//	                exactly AgentRepoLabelMacByteCount bytes and on every other none, read by its length alone. A kind,
//	                marker or label of the agent_repos feature only past the base that turns it on
//	                (configAclAgentReposFeature)
//	RepoAdmin       a repo admin or a config writer; in an owner-bound repo an add only by a consented device of its
//	                owner, of a consented device of its owner (§15.7); never an add in the directory or the listeners
//	                repo, whose admins their kinds fix
//	RepoGrant       a repo admin or a config writer, in general, record, team_record and the network's mailcfg
//	                only: never owner-bound (EvsShare there), the directory, the listeners repo or the config
//	RepoRevoke      a repo admin or a config writer, never in the directory, the listeners repo or the config; in an
//	                owner-bound repo
//	                never of its owner or one of its owner's consented devices (plan-ACL-owner-bound-standing-revoke)
//	RepoDelete      a repo admin; a RepoDelete{now} may follow one without now, nothing a RepoDelete{now}
//	RepoRestore     a repo admin, of the newest RepoDelete without now, within 7 days of its entry
//	RepoVersioning  a repo admin or a config writer, in an owner-bound repo a consented device of its owner; never
//	                the directory, the listeners repo, whose one file a writer keeps versionless, or the config;
//	                format 1 folds the lock and skips its rules (D-PHASE-9)
//	RepoPrefixRules a repo admin or a config writer, by RepoVersioning's test, only in a general repo that is not
//	                deleted; sealed_rules 48 B and a positive multiple of 256 B, at most SealedMaxByteCount, read by
//	                its length alone; fewer than SetMaxCount sets in the repo's rows (DESIGN-DETAILS 16.2.2). Code
//	                from M2 checks it and folds its row (D-PHASE-9; QD-212). Deferred to Later (QD-1032): the log
//	                refuses it at its position before this rule is asked while its prefix rules are dark, the launch
//	                default (acl_statement.go), and the rule stays here for their return
//
// A repo admin counts while it stands, and in an owner-bound repo while it is a consented device of the owner, in
// the directory while it is consented, either way not read_only. In the listeners repo the config writers alone are
// its admins, each while consented, its RepoCreate's admin row counting only while its signer is one. The config takes no access-log statement: no rows
// give it an admin and policy never widens its writers (D-ACL-13; acl-m2-02-state-readings #10). Statements on a
// deleted repo are refused but for RepoRevoke, RepoAdmin's remove, RepoDelete{now} and RepoRestore.
//
// "Owner-bound" here is the repo's own standing (aclRepoState.ownerBound): the vault, mailbox, secret, agents and agent
// kinds, and a mailcfg whose row names an owner, a Team scope's own, which follows their rules as a mailbox does (QD-1107). So on
// a scope's mailcfg no RepoGrant takes effect, a RepoAdmin add and a RepoDelete take effect only from a consented
// device of its owner, and a RepoRevoke never removes its owner, while the network's mailcfg keeps a mailcfg's rules.
//
// RepoRestore's window runs from its RepoDelete's entry time, which the deletion row carries (QD-743), so every reader
// judges it from rows alone on any day of the window, whether or not its log still keeps that entry. A row with no
// time, which no fold writes, is refused as a restore that cannot be dated.
//
// On every leg, the sidecar_http page Worker's included: root Id, no connect type.

package sidecar

import (
	_ "embed"
	"fmt"
	"math/bits"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// §8.8's access-log limits, which every reader and api hold alike (QD-702): the protocol's values, so changing one is a
// protocol change no deployment makes on one side alone. The statement rules read DefaultAclAccessLogSettings();
// threading each side's own instance through them is the review phase's settings sweep (QD-706).
type AclAccessLogSettings struct {
	// How long after its RepoDelete's entry a RepoRestore is taken: 7 days (§8.8, owner decision 82). §11.12's shred
	// starts no earlier than this past the entry, so a restore every reader takes always finds the repo unshredded.
	// Positive.
	RepoRestoreWindow time.Duration
}

// §8.8's values. A fresh value each call.
func DefaultAclAccessLogSettings() *AclAccessLogSettings {
	return &AclAccessLogSettings{
		RepoRestoreWindow: 7 * 24 * time.Hour,
	}
}

// Whether a RepoRestore sequenced at restoreTimeMs lies within the window of a RepoDelete whose entry was sequenced at
// deletedTimeMs, both ms since the epoch: at most RepoRestoreWindow after it, the window's last ms included.
func (self *AclAccessLogSettings) RepoRestoreWithinWindow(deletedTimeMs int64, restoreTimeMs int64) bool {
	return restoreTimeMs-deletedTimeMs <= self.RepoRestoreWindow.Milliseconds()
}

// A time from ms since the epoch.
func aclTime(timeMs int64) time.Time {
	return time.UnixMilli(timeMs)
}

// agent_repos' implicit fragment: every admitted sidecar of a network with no document deposits into every agent repo
// (DESIGN-COMPUTE §16.5; QD-1433).
//
//go:embed acl_implicit_agent_repos.hujson
var aclImplicitAgentReposFragment []byte

// This build implements the agent_repos feature (DESIGN-COMPUTE §16.6, §20.4; SKILL-M11-01): every reader of the log
// here takes its kinds and marker past the base that turns it on (configAclAgentReposFeature), evs places the kinds
// (EvsRepoKindKnown), gkm forms and rotates their groups, the agent repo's carrying a drop key (GkmRepoKindTakesDeposits),
// and the receipt rule holds them as owner-bound (evsservice's closure.go). Its implicit fragment gives an agent repo's
// deposits as a rule over the kind, evs:kind:agent, which compiles after the frozen implicit document only once a base
// turns the feature on, so every release compiles the same rows before that base and acl_implicit.hujson's golden does
// not move; Team's starting document holds its member rule (AclTeamStartDocumentFor), where a Team narrows it.
func init() {
	registerAuthFeature(AuthFeatureAgentRepos, aclImplicitAgentReposFragment)
}

// §16.6's before rule for the agent_repos feature: a RepoCreate of an agents or agent repo, or one marking the Team
// inbox, refused at a position at or before the base that turns the feature on, alike by this reader and by one whose
// release predates the values, which refuses it as a kind or marker it does not know. Nil for every other statement.
// TEAM's configAclRules calls it before the statement's own rule, on the state the entry lands on.
func configAclAgentReposFeature(state *ConfigState, statement *configStatement) error {
	create, ok := statement.body.(*protocol.RepoCreate)
	if !ok || statement.signedType != bridge.SignedType_SIGNED_REPO_CREATE || !aclRepoCreateUsesAgentRepos(create) {
		return nil
	}
	return state.RequireAuthFeature(AuthFeatureAgentRepos, statement.n)
}

// §16.6's before rule for the listeners feature (DESIGN-COMPUTE §26.6): a RepoCreate of the listeners repo refused at a
// position at or before the base that turns the feature on, alike by this reader and by one whose release predates the
// value, which refuses it as a kind it does not know. Nil for every other statement. TEAM's configAclRules calls it
// before the statement's own rule, on the state the entry lands on, as configAclAgentReposFeature.
func configAclListenersFeature(state *ConfigState, statement *configStatement) error {
	create, ok := statement.body.(*protocol.RepoCreate)
	if !ok || statement.signedType != bridge.SignedType_SIGNED_REPO_CREATE || !aclRepoKindListeners(create.GetKind()) {
		return nil
	}
	return state.RequireAuthFeature(AuthFeatureListeners, statement.n)
}

// The repo a statement names, refusing an id of the wrong size, the wildcard's zero form, a repo the rows do not
// hold, and the config, which takes no access-log statement.
func (self *AclState) statementRepo(repoIdBytes []byte) (*aclRepoState, error) {
	repoId, err := IdFromBytes(repoIdBytes)
	if err != nil || repoId == (Id{}) {
		return nil, fmt.Errorf("%w: a repo_id of %d bytes", ErrConfigRule, len(repoIdBytes))
	}
	repo := self.repos[repoId]
	if repo == nil {
		return nil, fmt.Errorf("%w: a repo the rows do not hold", ErrConfigRule)
	}
	switch repo.kind {
	case protocol.RepoKind_REPO_KIND_CONFIG:
		return nil, fmt.Errorf("%w: the config takes no access-log statement", ErrConfigRule)
	case protocol.RepoKind_REPO_KIND_LISTENERS:
		return nil, fmt.Errorf("%w: the listeners repo takes no access-log statement after creation", ErrConfigRule)
	}
	return repo, nil
}

// Whether the signer counts as the repo's admin at position: in its admins and standing; in the directory every config
// writer, consented, and nobody else; in the Team record an Owner's or Admin's device too, consented
// (teamRecordRoleAdmin); in an owner-bound repo, a Team scope's own mailcfg included (QD-1107), a
// consented device of the owner (§8.8); in the network's admin inbox a device of an Owner or Admin (administeredBy).
func (self *AclState) repoAdminSigner(repo *aclRepoState, signer *aclSidecarState, position uint64) bool {
	switch {
	case repo.kind == protocol.RepoKind_REPO_KIND_DIRECTORY:
		return signer.configWriter && self.consentedSignerAt(signer, signer.memberId, position)
	case repo.kind == protocol.RepoKind_REPO_KIND_TEAM_RECORD:
		return repo.administeredBy(signer) && !signer.readOnly ||
			self.teamRecordRoleAdmin(signer) && self.consentedSignerAt(signer, signer.memberId, position)
	case aclRepoKindListeners(repo.kind):
		// the config writers by its kind (DESIGN-COMPUTE §26.6), never a RepoAdmin row alone
		return signer.configWriter && self.consentedSignerAt(signer, signer.memberId, position)
	case repo.ownerBound():
		return repo.admins[signer.id] && self.consentedSignerAt(signer, repo.ownerId, position)
	case repo.kind == protocol.RepoKind_REPO_KIND_CONFIG:
		return false
	}
	return repo.administeredBy(signer) && !signer.readOnly
}

// Whether a rule in force gives the sidecar admin on the repo or on evs:*, within §8.6's ceiling: what lets a tagged
// or ephemeral sidecar create a general or record repo (plan-ACL-small-readings #4).
func (self *AclState) ruleGrantsRepoAdmin(sidecar *aclSidecarState, repoId Id, nowMs int64) bool {
	if state, ok := self.view.(*ConfigState); ok {
		if unrecorded := state.asksUnrecorded(); unrecorded != nil {
			// no record holds the policy: whether the repo came to be, the base being checked says
			return unrecorded.lets(func(base *ConfigState) bool { return true })
		}
	}
	explicit := self.repoRules[repoId]
	for w := 0; w < self.ruleWordCount; w += 1 {
		word := self.wildcardRepoRules[w]
		if explicit != nil {
			word |= explicit[w]
		}
		word &= sidecar.srcRules[w]
		if sidecar.ceilingRules != nil {
			word &= sidecar.ceilingRules[w]
		}
		for word != 0 {
			bit := bits.TrailingZeros64(word)
			word &= word - 1
			rule := &self.rules[w*64+bit]
			if rule.activeAt(nowMs) && rule.allows(protocol.AclAction_ACL_ACTION_ADMIN) {
				return true
			}
		}
	}
	return false
}

// The sidecars consented for a member now, in id order: an owner-bound repo's consented_sidecar_ids at its creation.
func (self *AclState) consentedSidecarIds(memberId Id) []Id {
	sidecarIds := []Id{}
	for i := range self.sidecars {
		sidecar := &self.sidecars[i]
		if sidecar.memberId == memberId && self.sidecarConsented(sidecar) {
			sidecarIds = append(sidecarIds, sidecar.id)
		}
	}
	return sidecarIds
}

// Whether api alone must refuse a statement outside the team tier (§8.8; §20.5's NetworkTierOf): a RepoCreate of the
// directory or of the team record, a team network's own, which readers, who know no tier, do not judge. signed is the Signed as received;
// anything else, a malformed one included, is false, and the log's own check judges it.
func AclStatementNeedsTeamTier(signed []byte) bool {
	message := &bridge.Signed{}
	if err := proto.Unmarshal(signed, message); err != nil || bridge.SignedType(message.GetType()) != bridge.SignedType_SIGNED_REPO_CREATE {
		return false
	}
	body, err := ParseConfigStatement(bridge.SignedPurposeAcl, bridge.SignedType_SIGNED_REPO_CREATE, message.GetBody())
	if err != nil {
		return false
	}
	kind := body.(*protocol.RepoCreate).GetKind()
	return kind == protocol.RepoKind_REPO_KIND_DIRECTORY || kind == protocol.RepoKind_REPO_KIND_TEAM_RECORD
}

// Whether a repo of kind, one of a Team's own two (EvsRepoKindTeams), other than repoId is live: neither deleted nor
// shredded.
func (self *AclState) teamRepoStands(kind protocol.RepoKind, repoId Id) bool {
	for id, repo := range self.repos {
		if repo.kind == kind && !repo.deleted && id != repoId {
			return true
		}
	}
	return false
}

// Whether a signed inbox role is defined for a repo's kind: group and admin, the mail inboxes, and team, the agent_repos
// feature's Team inbox (DESIGN-COMPUTE §20.4), each on a general repo alone.
func aclRepoInboxFits(kind protocol.RepoKind, inbox protocol.RepoInbox) bool {
	switch inbox {
	case protocol.RepoInbox_REPO_INBOX_NONE:
		return true
	case protocol.RepoInbox_REPO_INBOX_GROUP, protocol.RepoInbox_REPO_INBOX_ADMIN, protocol.RepoInbox_REPO_INBOX_TEAM:
		return kind == protocol.RepoKind_REPO_KIND_GENERAL
	default:
		return false
	}
}

// Whether the verified creation marks this general repo as a mail inbox, a group's or the network's admin address: never
// the Team inbox, which holds agents' messages and takes no mail, drop key or deposit (AclRepoIsTeamInbox).
func AclRepoIsInbox(repo *protocol.AclRepo) bool {
	if repo == nil || !aclRepoInboxFits(repo.GetKind(), repo.GetInbox()) {
		return false
	}
	switch repo.GetInbox() {
	case protocol.RepoInbox_REPO_INBOX_GROUP, protocol.RepoInbox_REPO_INBOX_ADMIN:
		return true
	}
	return false
}

// Whether the verified creation marks this general repo as the network's Team inbox (DESIGN-COMPUTE §20.4, D-SKILL-5):
// read and written by every admitted sidecar, holding only messages to every agent of the network.
func AclRepoIsTeamInbox(repo *protocol.AclRepo) bool {
	return repo != nil && repo.GetInbox() == protocol.RepoInbox_REPO_INBOX_TEAM && aclRepoInboxFits(repo.GetKind(), repo.GetInbox())
}

// Whether a RepoCreate uses the agent_repos feature (DESIGN-COMPUTE §16.6's table): a kind agents or agent, the team
// inbox marker or an agent repo's label (QD-1434), which every reader refuses at a position before the base that turns
// the feature on.
func aclRepoCreateUsesAgentRepos(create *protocol.RepoCreate) bool {
	return aclRepoKindAgentRepos(create.GetKind()) || create.GetInbox() == protocol.RepoInbox_REPO_INBOX_TEAM ||
		len(create.GetLabelMac()) != 0
}

// An agent repo's keyed label's size (QD-1434): the first 16 bytes of HMAC-SHA256 of agent/<name> under K_label
// (agents_label.go), a format constant every reader and api hold alike.
const AgentRepoLabelMacByteCount = 16

// Whether a RepoCreate's or a row's label_mac fits its kind: exactly AgentRepoLabelMacByteCount bytes on an agent repo,
// which every one carries, and none on any other kind. api reads its length alone; only the network's sidecars, which
// derive K_label, read what it binds.
func aclRepoLabelMacFits(kind protocol.RepoKind, labelMac []byte) bool {
	if kind == protocol.RepoKind_REPO_KIND_AGENT {
		return len(labelMac) == AgentRepoLabelMacByteCount
	}
	return len(labelMac) == 0
}

// RepoCreate: who may create this kind and inbox role, becoming its admin.
func (self *AclState) checkRepoCreate(statement *AclStatement, create *protocol.RepoCreate) (*AclStatementVerdict, error) {
	signer, err := self.repoCreateSigner(statement, create.GetKind())
	if err != nil {
		return nil, err
	}
	repoId, err := IdFromBytes(create.GetRepoId())
	if err != nil || repoId == (Id{}) {
		return nil, fmt.Errorf("%w: a repo_id of %d bytes", ErrConfigRule, len(create.GetRepoId()))
	}
	if self.repos[repoId] != nil {
		return nil, fmt.Errorf("%w: a second RepoCreate of one repo", ErrConfigRule)
	}
	verdict := &AclStatementVerdict{Signer: signer.id}
	if !aclRepoInboxFits(create.GetKind(), create.GetInbox()) {
		return nil, fmt.Errorf("%w: invalid inbox role for the repo kind", ErrConfigRule)
	}
	if !aclRepoLabelMacFits(create.GetKind(), create.GetLabelMac()) {
		return nil, fmt.Errorf("%w: a label_mac of %d bytes on a %s repo", ErrConfigRule, len(create.GetLabelMac()), create.GetKind())
	}
	if create.GetInbox() == protocol.RepoInbox_REPO_INBOX_ADMIN {
		if !signer.configWriter {
			return nil, fmt.Errorf("%w: only a config writer creates the admin inbox", ErrConfigAuthority)
		}
		for _, repo := range self.repos {
			if repo.row.GetInbox() == protocol.RepoInbox_REPO_INBOX_ADMIN {
				return nil, fmt.Errorf("%w: a second admin inbox in one network", ErrConfigRule)
			}
		}
	}
	if create.GetInbox() == protocol.RepoInbox_REPO_INBOX_TEAM {
		// the Team inbox (DESIGN-COMPUTE §20.4): a config writer's general repo, one standing a network, a second
		// refused rather than folded as anything else
		if !signer.configWriter {
			return nil, fmt.Errorf("%w: only a config writer creates the Team inbox", ErrConfigAuthority)
		}
		if aclTeamInboxStands(self.rows.GetRepos()) {
			return nil, fmt.Errorf("%w: a second Team inbox while one stands", ErrConfigRule)
		}
	}
	switch kind := create.GetKind(); kind {
	case protocol.RepoKind_REPO_KIND_GENERAL, protocol.RepoKind_REPO_KIND_RECORD:
		if signer.class != AclSubjectClassMemberDevice && !self.ruleGrantsRepoAdmin(signer, repoId, statement.TimeMs) {
			return nil, fmt.Errorf("%w: a tagged or ephemeral sidecar creates a repo only under an admin rule", ErrConfigAuthority)
		}
	case protocol.RepoKind_REPO_KIND_TEAM_RECORD:
		if !signer.configWriter {
			return nil, fmt.Errorf("%w: only a config writer creates a %s repo", ErrConfigAuthority, kind)
		}
		// one live in a network (owner decision 303); a deleted one leaves room for the next
		if self.teamRepoStands(kind, repoId) {
			return nil, fmt.Errorf("%w: a second live team record in one network", ErrConfigRule)
		}
	case protocol.RepoKind_REPO_KIND_MAILCFG:
		// a config writer's while no network mailcfg stands is the network's and names no owner; any other, a member
		// device's that writes no config heads (QD-1093) or a config writer's once the network's stands (QD-1108), is
		// its signer's member's Team scope's own, owner-bound to that member as a mailbox is, so only a consented
		// device of that member creates it. The fold reads the same rows the same way (FoldAclRepos)
		verdict.ConfigWriter = signer.configWriter
		if !signer.configWriter || aclNetworkMailcfgStands(self.rows.GetRepos()) {
			if signer.class != AclSubjectClassMemberDevice || !self.consentedSignerAt(signer, signer.memberId, statement.N) {
				return nil, fmt.Errorf("%w: only a config writer while no network mailcfg stands, or a consented device of its scope's member, creates a %s repo", ErrConfigAuthority, kind)
			}
			verdict.MemberId = signer.memberId
			verdict.ConsentedSidecarIds = self.consentedSidecarIds(signer.memberId)
		}
	case protocol.RepoKind_REPO_KIND_VAULT, protocol.RepoKind_REPO_KIND_MAILBOX, protocol.RepoKind_REPO_KIND_SECRET,
		protocol.RepoKind_REPO_KIND_AGENTS, protocol.RepoKind_REPO_KIND_AGENT:
		// an agents or agent repo is its creator's member's, as a mailbox is (DESIGN-COMPUTE §20.4): the member's first
		// agents repo in log order is its agents repo (AclState.AgentsRepo). An agents' enclave creates its own agents'
		// repos too, bound to its sponsor, whose devices administer them (§16.6's evs_member; D-CACL-7)
		if kind == protocol.RepoKind_REPO_KIND_AGENT && configRowEnclave(signer.facts.Row) {
			if !self.bindEnclaveAgentRepo(verdict, signer) {
				return nil, fmt.Errorf("%w: no device of the enclave's sponsor administers the repo", ErrConfigAuthority)
			}
			// one standing repo for each agent it runs: two sends at once, or a daemon restarted before it read its own
			// entry back, file a second RepoCreate, which would leave the sponsor a repo no card names
			if standingId, found := self.EnclaveAgentRepo(signer.id, create.GetLabelMac()); found {
				return nil, fmt.Errorf("%w: the enclave's agent has its repo %s", ErrConfigRule, standingId)
			}
			return verdict, nil
		}
		if signer.class != AclSubjectClassMemberDevice || !self.consentedSignerAt(signer, signer.memberId, statement.N) {
			return nil, fmt.Errorf("%w: only a consented device of its owner creates a %s repo", ErrConfigAuthority, kind)
		}
		verdict.MemberId = signer.memberId
		verdict.ConsentedSidecarIds = self.consentedSidecarIds(signer.memberId)
	case protocol.RepoKind_REPO_KIND_DIRECTORY:
		if !signer.configWriter {
			return nil, fmt.Errorf("%w: only a config writer creates the directory", ErrConfigAuthority)
		}
		// one live in a network (§8.8); a deleted one leaves room for the next, so a directory whose first key died with
		// the device that made it does not leave the Team without one for good
		if self.teamRepoStands(kind, repoId) {
			return nil, fmt.Errorf("%w: a second live directory in one network", ErrConfigRule)
		}
	case protocol.RepoKind_REPO_KIND_LISTENERS:
		if !signer.configWriter || signer.class != AclSubjectClassMemberDevice {
			return nil, fmt.Errorf("%w: only a config writer creates the listeners repo", ErrConfigAuthority)
		}
		if aclListenersRepoStands(self.rows.GetRepos()) {
			return nil, fmt.Errorf("%w: a second listeners repo in one network", ErrConfigRule)
		}
	case protocol.RepoKind_REPO_KIND_CONFIG:
		return nil, fmt.Errorf("%w: the config repo comes from the network's bootstrap, never a RepoCreate", ErrConfigRule)
	default:
		return nil, fmt.Errorf("%w: a RepoCreate of kind %d", ErrConfigRule, kind)
	}
	return verdict, nil
}

// A RepoCreate's signer: statementSigner's, and for an agent repo an agents' enclave too (DESIGN-COMPUTE §16.6, §20.5;
// D-CACL-7), the one access-log statement its row signs. It signs one while it reads and writes its sponsor's repos
// itself: inside its signed interval, standing, and admitted by a device of its sponsor whose consent still counts.
func (self *AclState) repoCreateSigner(statement *AclStatement, kind protocol.RepoKind) (*aclSidecarState, error) {
	if kind != protocol.RepoKind_REPO_KIND_AGENT || len(statement.Signers) != 1 || statement.Signers[0].Kind != ConfigSignerSidecar {
		return self.statementSigner(statement)
	}
	sidecar := self.sidecarState(statement.Signers[0].SidecarId)
	if sidecar == nil || !configRowEnclave(sidecar.facts.Row) {
		return self.statementSigner(statement)
	}
	if !sidecar.holdsSponsorVault(statement.TimeMs) {
		return nil, fmt.Errorf("%w: an enclave creates an agent repo only while its sponsor's admission stands", ErrConfigAuthority)
	}
	return sidecar, nil
}

// Binds an enclave's agent repo to its sponsor: the owner, the owner's consented devices, and as admins those of them
// whose admission is config_signer's (§16.6). A suspended one is among them, its acts waiting for its Unsuspend as
// every admin's do. False where there is none. The check and its re-application over a base both ask it.
func (self *AclState) bindEnclaveAgentRepo(verdict *AclStatementVerdict, enclave *aclSidecarState) bool {
	verdict.MemberId = enclave.memberId
	verdict.ConsentedSidecarIds = self.consentedSidecarIds(enclave.memberId)
	verdict.AdminSidecarIds = []Id{}
	for _, sidecarId := range verdict.ConsentedSidecarIds {
		if aclConfigSignerAdmission(self.sidecarState(sidecarId)) {
			verdict.AdminSidecarIds = append(verdict.AdminSidecarIds, sidecarId)
		}
	}
	return enclave.memberId != (Id{}) && 0 < len(verdict.AdminSidecarIds)
}

// RepoAdmin{repo_id, sidecar_id, add | remove}.
func (self *AclState) checkRepoAdmin(statement *AclStatement, admin *protocol.RepoAdmin) (*AclStatementVerdict, error) {
	signer, err := self.statementSigner(statement)
	if err != nil {
		return nil, err
	}
	repo, err := self.statementRepo(admin.GetRepoId())
	if err != nil {
		return nil, err
	}
	sidecarId, err := IdFromBytes(admin.GetSidecarId())
	if err != nil {
		return nil, fmt.Errorf("%w: a sidecar_id of %d bytes", ErrConfigRule, len(admin.GetSidecarId()))
	}
	switch admin.GetChange() {
	case protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD:
		if repo.kind == protocol.RepoKind_REPO_KIND_DIRECTORY {
			return nil, fmt.Errorf("%w: the directory takes no RepoAdmin add", ErrConfigRule)
		}
		if aclRepoKindListeners(repo.kind) {
			return nil, fmt.Errorf("%w: the listeners repo takes no RepoAdmin add", ErrConfigRule)
		}
		if repo.deleted {
			return nil, fmt.Errorf("%w: a RepoAdmin add on a deleted repo", ErrConfigRule)
		}
		added := self.sidecarState(sidecarId)
		if added == nil || self.logDeny(added, statement.TimeMs) != 0 {
			return nil, fmt.Errorf("%w: a RepoAdmin add of a sidecar that does not stand", ErrConfigRule)
		}
		if repo.ownerBound() {
			if !self.consentedSignerAt(signer, repo.ownerId, statement.N) {
				return nil, fmt.Errorf("%w: only a consented device of its owner adds an admin to an owner-bound repo", ErrConfigAuthority)
			}
			if added.memberId != repo.ownerId || !self.sidecarConsented(added) || added.readOnly {
				return nil, fmt.Errorf("%w: an owner-bound repo's admin is a consented device of its owner", ErrConfigRule)
			}
			return &AclStatementVerdict{Signer: signer.id}, nil
		}
	case protocol.RepoAdminChange_REPO_ADMIN_CHANGE_REMOVE:
	default:
		return nil, fmt.Errorf("%w: a RepoAdmin change %d", ErrConfigRule, admin.GetChange())
	}
	if !self.repoAdminSigner(repo, signer, statement.N) && !signer.configWriter {
		return nil, fmt.Errorf("%w: neither a repo admin nor a config writer", ErrConfigAuthority)
	}
	return &AclStatementVerdict{Signer: signer.id, ConfigWriter: signer.configWriter}, nil
}

// RepoGrant{repo_id, subject, role, expires}.
func (self *AclState) checkRepoGrant(statement *AclStatement, grant *protocol.RepoGrant) (*AclStatementVerdict, error) {
	signer, err := self.statementSigner(statement)
	if err != nil {
		return nil, err
	}
	repo, err := self.statementRepo(grant.GetRepoId())
	if err != nil {
		return nil, err
	}
	if !aclRepoKindTakesGrants(repo.kind) {
		return nil, fmt.Errorf("%w: a %s repo takes no RepoGrant", ErrConfigRule, repo.kind)
	}
	if !repo.takesGrants() {
		// a Team scope's own mailcfg, owner-bound as a mailbox is (QD-1107)
		return nil, fmt.Errorf("%w: an owner-bound %s repo takes no RepoGrant", ErrConfigRule, repo.kind)
	}
	if repo.deleted {
		return nil, fmt.Errorf("%w: a RepoGrant on a deleted repo", ErrConfigRule)
	}
	if _, err := aclStatementSubject(grant.GetSubject()); err != nil {
		return nil, err
	}
	switch grant.GetRole() {
	case protocol.RepoGrantRole_REPO_GRANT_ROLE_DEPOSIT, protocol.RepoGrantRole_REPO_GRANT_ROLE_READER, protocol.RepoGrantRole_REPO_GRANT_ROLE_WRITER:
	default:
		return nil, fmt.Errorf("%w: a RepoGrant role %d", ErrConfigRule, grant.GetRole())
	}
	if expires := grant.GetExpires(); expires != 0 && expires <= statement.TimeMs {
		return nil, fmt.Errorf("%w: a RepoGrant expired when it landed", ErrConfigRule)
	}
	if !self.repoAdminSigner(repo, signer, statement.N) && !signer.configWriter {
		return nil, fmt.Errorf("%w: neither a repo admin nor a config writer", ErrConfigAuthority)
	}
	return &AclStatementVerdict{Signer: signer.id, ConfigWriter: signer.configWriter}, nil
}

// RepoRevoke{repo_id, subject}.
func (self *AclState) checkRepoRevoke(statement *AclStatement, revoke *protocol.RepoRevoke) (*AclStatementVerdict, error) {
	signer, err := self.statementSigner(statement)
	if err != nil {
		return nil, err
	}
	repo, err := self.statementRepo(revoke.GetRepoId())
	if err != nil {
		return nil, err
	}
	if repo.kind == protocol.RepoKind_REPO_KIND_DIRECTORY {
		return nil, fmt.Errorf("%w: the directory takes no RepoRevoke", ErrConfigRule)
	}
	if aclRepoKindListeners(repo.kind) {
		return nil, fmt.Errorf("%w: the listeners repo takes no RepoRevoke", ErrConfigRule)
	}
	subjectId, err := aclStatementSubject(revoke.GetSubject())
	if err != nil {
		return nil, err
	}
	if repo.ownerBound() {
		// SidecarRevoke and Suspend remove an owner's device; a RepoRevoke never locks the owner out
		// (plan-ACL-owner-bound-standing-revoke)
		if subjectId == repo.ownerId {
			return nil, fmt.Errorf("%w: a RepoRevoke of an owner-bound repo's owner", ErrConfigRule)
		}
		// nor their agents' enclave, which reads the repo as one of their devices with no share a revoke could end
		// (DESIGN-COMPUTE §11.4): folded, such a revoke would say it ended what goes on
		if subject := self.sidecarState(subjectId); subject != nil && subject.memberId == repo.ownerId && self.sidecarEvsConsented(subject, repo) {
			return nil, fmt.Errorf("%w: a RepoRevoke of a consented device of an owner-bound repo's owner", ErrConfigRule)
		}
	}
	if !self.repoAdminSigner(repo, signer, statement.N) && !signer.configWriter {
		return nil, fmt.Errorf("%w: neither a repo admin nor a config writer", ErrConfigAuthority)
	}
	return &AclStatementVerdict{Signer: signer.id, ConfigWriter: signer.configWriter}, nil
}

// RepoDelete{repo_id, deletion_id, now}: a repo admin, before §11.12's DELETE.
func (self *AclState) checkRepoDelete(statement *AclStatement, deletion *protocol.RepoDelete) (*AclStatementVerdict, error) {
	signer, err := self.statementSigner(statement)
	if err != nil {
		return nil, err
	}
	repo, err := self.statementRepo(deletion.GetRepoId())
	if err != nil {
		return nil, err
	}
	if deletionId, err := IdFromBytes(deletion.GetDeletionId()); err != nil || deletionId == (Id{}) {
		return nil, fmt.Errorf("%w: a deletion_id of %d bytes", ErrConfigRule, len(deletion.GetDeletionId()))
	}
	if newest := repo.row.GetDeletion(); newest != nil && newest.GetDeletedAt() != 0 && newest.GetRestoredAt() == 0 {
		if newest.GetNow() || !deletion.GetNow() {
			return nil, fmt.Errorf("%w: a RepoDelete of a deleted repo", ErrConfigRule)
		}
	}
	if !self.repoAdminSigner(repo, signer, statement.N) {
		return nil, fmt.Errorf("%w: only a repo admin deletes a repo", ErrConfigAuthority)
	}
	return &AclStatementVerdict{Signer: signer.id}, nil
}

// RepoRestore{repo_id, deletion_id}: a repo admin, of the newest RepoDelete without now, within 7 days of its entry.
func (self *AclState) checkRepoRestore(statement *AclStatement, restore *protocol.RepoRestore) (*AclStatementVerdict, error) {
	signer, err := self.statementSigner(statement)
	if err != nil {
		return nil, err
	}
	repo, err := self.statementRepo(restore.GetRepoId())
	if err != nil {
		return nil, err
	}
	deletion := repo.row.GetDeletion()
	switch {
	case deletion == nil || deletion.GetDeletedAt() == 0:
		return nil, fmt.Errorf("%w: a RepoRestore of a repo with no RepoDelete", ErrConfigRule)
	case string(deletion.GetDeletionId()) != string(restore.GetDeletionId()):
		return nil, fmt.Errorf("%w: a RepoRestore of another deletion_id", ErrConfigRule)
	case deletion.GetNow():
		return nil, fmt.Errorf("%w: a RepoDelete with now is never restored", ErrConfigRule)
	case deletion.GetRestoredAt() != 0:
		return nil, fmt.Errorf("%w: a deletion already restored", ErrConfigRule)
	}
	// the row's own time, never the log's copy of the entry, so the verdict is the same at every reader on every day
	deletedTimeMs := deletion.GetDeletedTimeMs()
	if deletedTimeMs == 0 {
		return nil, fmt.Errorf("%w: a deletion row with no entry time", ErrConfigRuleMissing)
	}
	if !DefaultAclAccessLogSettings().RepoRestoreWithinWindow(deletedTimeMs, statement.TimeMs) {
		return nil, fmt.Errorf("%w: a RepoRestore more than 7 days after its RepoDelete", ErrConfigRule)
	}
	if !self.repoAdminSigner(repo, signer, statement.N) {
		return nil, fmt.Errorf("%w: only a repo admin restores a repo", ErrConfigAuthority)
	}
	if EvsRepoKindTeams(repo.kind) && self.teamRepoStands(repo.kind, Id(restore.GetRepoId())) {
		return nil, fmt.Errorf("%w: a RepoRestore of a %s repo while another is live", ErrConfigRule, repo.kind)
	}
	if AclRepoIsTeamInbox(repo.row) && aclTeamInboxStands(self.rows.GetRepos()) {
		// one made since the deletion stands: two would leave rows no reader builds, and no later statement or base would
		// land in this network again
		return nil, fmt.Errorf("%w: a RepoRestore of a Team inbox while another stands", ErrConfigRule)
	}
	return &AclStatementVerdict{Signer: signer.id}, nil
}

// RepoVersioning{repo_id, lock, rules}: format 1 verifies the signer, folds the lock and skips the sealed rules,
// enforcing nothing (D-PHASE-9; FS-95).
func (self *AclState) checkRepoVersioning(statement *AclStatement, versioning *protocol.RepoVersioning) (*AclStatementVerdict, error) {
	signer, err := self.statementSigner(statement)
	if err != nil {
		return nil, err
	}
	repo, err := self.statementRepo(versioning.GetRepoId())
	if err != nil {
		return nil, err
	}
	if repo.kind == protocol.RepoKind_REPO_KIND_DIRECTORY {
		return nil, fmt.Errorf("%w: the directory takes no RepoVersioning", ErrConfigRule)
	}
	if aclRepoKindListeners(repo.kind) {
		return nil, fmt.Errorf("%w: the listeners repo takes no RepoVersioning", ErrConfigRule)
	}
	if repo.deleted {
		return nil, fmt.Errorf("%w: a RepoVersioning on a deleted repo", ErrConfigRule)
	}
	switch versioning.GetLock() {
	case protocol.RepoVersioningLock_REPO_VERSIONING_LOCK_LOCKED, protocol.RepoVersioningLock_REPO_VERSIONING_LOCK_UNLOCKED:
	default:
		return nil, fmt.Errorf("%w: a lock of %d", ErrConfigRule, versioning.GetLock())
	}
	if repo.ownerBound() {
		if !self.consentedSignerAt(signer, repo.ownerId, statement.N) {
			return nil, fmt.Errorf("%w: only a consented device of its owner sets an owner-bound repo's versioning", ErrConfigAuthority)
		}
	} else if !self.repoAdminSigner(repo, signer, statement.N) && !signer.configWriter {
		return nil, fmt.Errorf("%w: neither a repo admin nor a config writer", ErrConfigAuthority)
	}
	return &AclStatementVerdict{Signer: signer.id}, nil
}

// RepoPrefixRules{repo_id, sealed_rules}: DESIGN-DETAILS 16.2.2's id-level rule, which api, the gates and every device
// judge alike with no key. The body is never opened: its length is read, and what it holds is the reader's from M6
// (ACL-M6-04), a set no reader can open leaving the one below it in force.
func (self *AclState) checkRepoPrefixRules(statement *AclStatement, prefixRules *protocol.RepoPrefixRules) (*AclStatementVerdict, error) {
	signer, err := self.statementSigner(statement)
	if err != nil {
		return nil, err
	}
	repo, err := self.statementRepo(prefixRules.GetRepoId())
	if err != nil {
		return nil, err
	}
	// every other kind is written by fixed sets or only by its owner's devices (16.9, small reading 1; QD-795)
	if repo.kind != protocol.RepoKind_REPO_KIND_GENERAL {
		return nil, fmt.Errorf("%w: a %s repo takes no RepoPrefixRules", ErrConfigRule, repo.kind)
	}
	if repo.deleted {
		return nil, fmt.Errorf("%w: a RepoPrefixRules on a deleted repo", ErrConfigRule)
	}
	settings := DefaultAclPrefixSettings()
	if byteCount := len(prefixRules.GetSealedRules()); !settings.SealedByteCountFits(byteCount) {
		return nil, fmt.Errorf("%w: sealed rules of %d bytes, not 48 B and a positive multiple of 256 B within %d", ErrConfigRule, byteCount, settings.SealedMaxByteCount)
	}
	if setCount := len(repo.row.GetPrefixRules()); !settings.SetFits(setCount) {
		return nil, fmt.Errorf("%w: the repo holds %d rule sets, SetMaxCount's limit of %d", ErrConfigRule, setCount, settings.SetMaxCount)
	}
	// checkRepoVersioning's test for a repo that is not owner-bound: an admin standing at S(n-1), or a config writer
	if !self.repoAdminSigner(repo, signer, statement.N) && !signer.configWriter {
		return nil, fmt.Errorf("%w: neither a repo admin nor a config writer", ErrConfigAuthority)
	}
	return &AclStatementVerdict{Signer: signer.id}, nil
}
