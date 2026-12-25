//go:build !ios_extension && !sidecar_http

// How a reader holds a card path to its writer (DESIGN-COMPUTE §20.4's "every reader holds each path to its owner",
// §20.5, D-SKILL-10; SKILL-M11-02): EVS does not stop one writer of a repo rewriting another's path, so every device
// that reads a member's agents repo judges each version of cards/<name>.json itself, oldest first, and takes only:
//
//	first     the path's first version whose card its own writer pushed: the card's sidecar, which the config gives
//	          the repo's member (an untagged device of the member, or a tagged sidecar the member sponsors); for the
//	          person's me card, an untagged consented device of the member the card names, the repo's owner
//	same      a later version keeping the card's name, agent, sidecar and member, pushed by its writer as above
//	retire    a later version setting retired and changing nothing else, pushed by any untagged consented device of
//	          the member, an idle card's retirement (§20.5)
//	reuse     a version naming another agent, pushed by that card's own writer, once the card it replaces was retired
//	          at least SkillSettings.NameReuseAfter before the push (§20.5's reuse, as an overlay address's tombstone)
//
// Every other version is passed over, the version before it standing, and alarmed once a push as record_alarm
// path_rule: another sidecar's version, a tagged sidecar's version of a card not its own, a card that does not parse
// or names another name, a removal (a card is retired, never removed) and a version the repo's prefix rules do not let
// this device follow. A path whose walk does not reach its first version, or passes SkillSettings.CardHistoryMaxCount
// versions, is withheld (ErrAgentCardWithheld), never judged from part of it.
//
// What a device of the member wrote of its own cards, or retired, before the member removed or lost it is passed over
// too, since its agents ended with it, but raises no alarm: it broke no rule, and removing a computer would else alarm
// once for every version its agents' cards ever had. A compromised device's versions alarm.
//
// The taken version's push provenance rides with the card (AgentCardRead.Provenance): what §20.6's stubs judge its
// text's trust by (SKILL-M11-03). An enclave's agents' cards are held to any incarnation of that enclave, the one that
// wrote a version revoked since or not, and a new incarnation's takeover of a card is taken as its agent's own
// (agents_enclave.go, SKILL-M14-01); before the enclaves feature no sidecar is an incarnation, so none reads so.
//
// On the compute legs. Package-level functions are safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"
)

// A card path a reader cannot judge: its walk did not reach the path's first version, or ran past its bound.
var ErrAgentCardWithheld = errors.New("agent card withheld: its versions could not all be judged")

// The judgments at a state that hold an agents repo's paths to their writers.
type AgentsAuthority interface {
	// The member the config gives a sidecar: an untagged device's admission's member, a tagged sidecar's live
	// sponsor; false for none.
	MemberOf(sidecarId Id) (Id, bool)
	// Whether the sidecar is an untagged device the config consents for memberId (§8.5's consented(d, M)): who writes
	// the person's me card and retires an idle one.
	UntaggedConsented(sidecarId Id, memberId Id) bool
	// Whether the sidecar was such a device when it signed at authPosition and was removed or lost since, false for a
	// compromised one (AclState.ConsentedForBeforeRemoval).
	FormerDevice(sidecarId Id, memberId Id, authPosition uint64) bool
	// The member's agents repo: its first standing one in log order (AclState.AgentsRepo).
	AgentsRepo(memberId Id) (Id, bool)
	// Whether repoId is a standing agent repo the log binds to memberId (AclState.MemberAgentRepo).
	MemberAgentRepo(memberId Id, repoId Id) bool
	// Whether it is one whose RepoCreate filed labelMac, an agent name's keyed label (AclState.MemberAgentRepoLabeled).
	MemberAgentRepoLabeled(memberId Id, repoId Id, labelMac []byte) bool
	// The standing agent repo enclaveId itself created under labelMac, an agent name's keyed label
	// (AclState.EnclaveAgentRepo): what a creation cut short, its repo still keying, goes on with. False for none.
	EnclaveAgentRepo(enclaveId Id, labelMac []byte) (Id, bool)
	// Whether the network's agent_repos feature is on (ConfigState.AuthFeatureOn).
	AgentReposOn() bool
	// Whether depositorId may deposit into repoId at now: a deposit or write right the policy gives it there, write
	// implying deposit (DESIGN-COMPUTE §16.2's agent row: the implicit document's rule in a personal network, a Team's
	// rules, a tagged subject only where a rule names it, QD-1323, QD-1433). What an ingest judges each depositor by
	// (agents_deposit.go).
	DepositAllowed(repoId Id, depositorId Id, now time.Time) bool
	// The network's Team inbox (AclState.TeamInbox), false for none, which a personal network never has.
	TeamInbox() (Id, bool)
	// The enclave whose incarnation sidecarId is (agents_enclave.go): an agents' enclave's, capability bit 3, sponsored
	// by a member, its tags its identity across incarnations, revoked or not; false for any other sidecar and before
	// the network's enclaves feature, so nothing reads as an enclave's until its admission does.
	EnclaveOf(sidecarId Id) (*AgentsEnclave, bool)
}

// The judgments at one ConfigState.
type agentsStateAuthority struct {
	state *ConfigState
	acl   *AclState
}

// Judgments that say which state they are at, by a value that is equal for the same state alone.
type agentsStatedAuthority interface {
	judgedState() any
}

var _ agentsStatedAuthority = (*agentsStateAuthority)(nil)

// The state itself, which never changes once made.
func (self *agentsStateAuthority) judgedState() any {
	return self.state
}

// The judgments at state, or an error when its acl rows do not build.
func NewAgentsAuthority(state *ConfigState) (AgentsAuthority, error) {
	if state == nil {
		return nil, ErrAgentsUnavailable
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, err
	}
	return &agentsStateAuthority{state: state, acl: acl}, nil
}

// The admission's member, or a tagged sidecar's live sponsor; a revoked sidecar names none.
func (self *agentsStateAuthority) MemberOf(sidecarId Id) (Id, bool) {
	sidecar := self.state.Sidecar(sidecarId)
	if sidecar == nil || sidecar.Row.GetRevokedAt() != 0 {
		return Id{}, false
	}
	if len(sidecar.TagIds) != 0 {
		return self.state.Sponsor(sidecarId)
	}
	return sidecar.MemberId, sidecar.MemberId != (Id{})
}

// §8.5's consented(d, M) at the state: an untagged, standing device of memberId.
func (self *agentsStateAuthority) UntaggedConsented(sidecarId Id, memberId Id) bool {
	return self.acl.ConsentedFor(sidecarId, memberId)
}

// See AgentsAuthority.
func (self *agentsStateAuthority) FormerDevice(sidecarId Id, memberId Id, authPosition uint64) bool {
	return self.acl.ConsentedForBeforeRemoval(sidecarId, memberId, authPosition)
}

// The member's first standing agents repo in log order.
func (self *agentsStateAuthority) AgentsRepo(memberId Id) (Id, bool) {
	return self.acl.AgentsRepo(memberId)
}

// Whether the log binds the standing agent repo to memberId.
func (self *agentsStateAuthority) MemberAgentRepo(memberId Id, repoId Id) bool {
	return self.acl.MemberAgentRepo(memberId, repoId)
}

// Whether the log binds the standing agent repo to memberId under labelMac.
func (self *agentsStateAuthority) MemberAgentRepoLabeled(memberId Id, repoId Id, labelMac []byte) bool {
	return self.acl.MemberAgentRepoLabeled(memberId, repoId, labelMac)
}

// See AgentsAuthority.
func (self *agentsStateAuthority) EnclaveAgentRepo(enclaveId Id, labelMac []byte) (Id, bool) {
	return self.acl.EnclaveAgentRepo(enclaveId, labelMac)
}

// Whether the state's newest base turns agent_repos on.
func (self *agentsStateAuthority) AgentReposOn() bool {
	return self.state.AuthFeatureOn(AuthFeatureAgentRepos)
}

// The policy's deposit or write right for the depositor on the repo at now.
func (self *agentsStateAuthority) DepositAllowed(repoId Id, depositorId Id, now time.Time) bool {
	rights := self.acl.EvsAccess(AclSidecarSubject(depositorId), repoId, AclTokenAudienceEvs, now).Rights
	return rights.Has(AclEvsDeposit) || rights.Has(AclEvsWrite)
}

// The standing general repo marked team.
func (self *agentsStateAuthority) TeamInbox() (Id, bool) {
	return self.acl.TeamInbox()
}

// The enclave sidecarId's admission names, from its row (agents_enclave.go's agentsEnclaveOfRow).
func (self *agentsStateAuthority) EnclaveOf(sidecarId Id) (*AgentsEnclave, bool) {
	if !self.state.AuthFeatureOn(AuthFeatureEnclaves) {
		return nil, false
	}
	return agentsEnclaveOfSidecar(self.state.Sidecar(sidecarId))
}

// What an agents repo's reader calls: EvsRepo's, which the tests fake.
type AgentsRepoAccess interface {
	// A path's versions, newest first.
	History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error)
	// One version's bytes, and its provenance where the args ask for it.
	ReadHead(ctx context.Context, args *EvsReadArgs, out io.Writer) (*EvsFileInfo, error)
	// Writes held to the versions their caller read (EvsPathWrite.IfVersion).
	WritePaths(ctx context.Context, args *EvsWritePathsArgs) (*EvsWritePathsResult, error)
	// A directory's children.
	List(ctx context.Context, args *EvsReadArgs) (*EvsListing, error)
}

var _ AgentsRepoAccess = (*EvsRepo)(nil)
var _ AgentsRepoAccess = (*HarnessAgentRepo)(nil)

// One card path as a reader judged it.
type AgentCardRead struct {
	Name AgentName
	// The card taken, nil where no version is one the path's rules take.
	Card *AgentCard
	// The path version taken, its push's signer and time, and its push's provenance (nil where evs gave none).
	Version         uint64
	WriterSidecarId Id
	Time            time.Time
	Provenance      *EvsPushProvenance
	// The path's newest version, a write's base: 0 where evs shows nothing.
	Newest uint64
	// The versions passed over, oldest first, each alarmed once a push but a removed device's own.
	PassedOver []uint64
}

// What one card version's read writes into: its bytes, refusing any past maxByteCount.
type agentCardBuffer struct {
	maxByteCount int
	data         []byte
}

// A card past its bound.
var errAgentCardOversize = errors.New("past the card's bound")

// Appends data, refusing what would pass the bound.
func (self *agentCardBuffer) Write(data []byte) (int, error) {
	if self.maxByteCount < len(self.data)+len(data) {
		return 0, errAgentCardOversize
	}
	self.data = append(self.data, data...)
	return len(data), nil
}

// Whether signer is card's own writer in memberId's agents repo: for a me card, an untagged consented device of the
// member it names, the repo's owner; for any other, its sidecar, which the config gives the repo's member.
func agentCardWriter(authority AgentsAuthority, memberId Id, card *AgentCard, signer Id) bool {
	if card.Person() {
		return card.MemberId == memberId && authority.UntaggedConsented(signer, memberId)
	}
	if agentsEnclaveWriterCheck(authority, memberId, card, signer) {
		// an incarnation of the member's own enclave card's sidecar is one of (agents_enclave.go)
		return true
	}
	if signer != card.SidecarId {
		return false
	}
	signerMember, found := authority.MemberOf(signer)
	return found && signerMember == memberId
}

// Whether version, which the rules do not take, is what a device of memberId since removed or lost wrote while it was
// one: its own card, the person's me card, or the retirement of current.
func agentCardFormerWriter(authority AgentsAuthority, memberId Id, current *AgentCard, card *AgentCard, version *EvsHistoryVersion) bool {
	own := card.SidecarId == version.SignerSidecarId
	if card.Person() {
		own = card.MemberId == memberId
	}
	if !own && (current == nil || !agentCardRetiredOnly(current, card)) {
		return false
	}
	return authority.FormerDevice(version.SignerSidecarId, memberId, version.AuthPosition)
}

// The card at name in memberId's agents repo as its rules take it (see the file header), each version passed over
// alarmed through alarm (nil for none) but a removed device's own. ErrAgentCardWithheld where the walk cannot judge the path whole; a path evs
// shows nothing of reads as no card.
func agentsReaderCheck(ctx context.Context, repo AgentsRepoAccess, authority AgentsAuthority, memberId Id, name AgentName,
	settings *SkillSettings, alarm func(version *EvsHistoryVersion)) (*AgentCardRead, error) {
	read := &AgentCardRead{Name: name}
	path := AgentCardPath(name)
	history, err := repo.History(ctx, &EvsReadArgs{Path: path})
	if errors.Is(err, ErrEvsPathAbsent) {
		return read, nil
	}
	if err != nil {
		return nil, err
	}
	if 0 < len(history.Versions) {
		read.Newest = history.Versions[0].Version
	}
	if !history.Whole || settings.CardHistoryMaxCount < len(history.Versions) {
		return nil, fmt.Errorf("%w: %s", ErrAgentCardWithheld, path)
	}
	versions := slices.Clone(history.Versions)
	slices.Reverse(versions)
	passOver := func(version *EvsHistoryVersion) {
		read.PassedOver = append(read.PassedOver, version.Version)
		if alarm != nil {
			alarm(version)
		}
	}
	for _, version := range versions {
		if version.Ignored || version.Removed {
			passOver(version)
			continue
		}
		buffer := &agentCardBuffer{maxByteCount: settings.CardMaxByteCount}
		info, err := repo.ReadHead(ctx, &EvsReadArgs{Path: path, Version: version.Version, Provenance: true}, buffer)
		if errors.Is(err, errAgentCardOversize) {
			passOver(version)
			continue
		}
		if err != nil {
			return nil, err
		}
		card, err := ParseAgentCard(buffer.data, settings)
		if err != nil || card.Name != name {
			passOver(version)
			continue
		}
		signer := version.SignerSidecarId
		taken := false
		switch current := read.Card; {
		case current == nil:
			taken = agentCardWriter(authority, memberId, card, signer)
		case agentCardSameAgent(current, card):
			taken = agentCardWriter(authority, memberId, current, signer) ||
				(agentCardRetiredOnly(current, card) && authority.UntaggedConsented(signer, memberId))
		case agentsEnclaveTakeover(authority, memberId, current, card, signer):
			// a new incarnation of the enclave takes over its agent's card (§11.7's step 8)
			taken = true
		case current.IsRetired():
			// another agent takes the name once the card it replaces has been retired NameReuseAfter
			taken = !version.Time.Before(current.Retired.Add(settings.NameReuseAfter)) && agentCardWriter(authority, memberId, card, signer)
		}
		if !taken {
			if agentCardFormerWriter(authority, memberId, read.Card, card, version) {
				read.PassedOver = append(read.PassedOver, version.Version)
			} else {
				passOver(version)
			}
			continue
		}
		read.Card, read.Version, read.WriterSidecarId, read.Time = card, version.Version, signer, version.Time
		read.Provenance = nil
		if info != nil {
			read.Provenance = info.Provenance
		}
	}
	return read, nil
}
