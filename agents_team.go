//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	ErrAgentsTeamNetwork     = errors.New("agents: Team scope requires a verified Team network")
	ErrAgentsTeamInboxAbsent = errors.New("agents: an Owner or Admin device must set up the Team inbox first")
	ErrAgentsTeamSearch      = errors.New("agents: this caller cannot search the Team directory")
)

// The extra verified facts needed before a device files or resumes a Team inbox.
type agentsTeamAuthority interface {
	hasTeamDirectory() bool
	teamInboxConfigWriter(sidecarId Id) bool
	teamInboxCreatedBy(repoId Id, sidecarId Id) bool
}

// Whether a verified directory row proves the network's Team tier. The row survives deletion.
func (self *agentsStateAuthority) hasTeamDirectory() bool {
	return self.state.teamDirectoryRepo() != nil
}

// Whether this sidecar has config-writing authority to provision the Team inbox.
func (self *agentsStateAuthority) teamInboxConfigWriter(sidecarId Id) bool {
	return self.state.IsConfigWriter(sidecarId)
}

// Whether the verified Team inbox still records this sidecar as its creator, so it may resume activation.
func (self *agentsStateAuthority) teamInboxCreatedBy(repoId Id, sidecarId Id) bool {
	repo := self.acl.Repo(repoId)
	return AclRepoIsTeamInbox(repo) && teamDirectoryCreatedBy(repo, sidecarId)
}

// The watcher leases a new inbox after the verified log learns of it, including when catch-up imports a newer base.
func (self *Sidecar) watchAgentsTeamInbox(notify func()) func() {
	authority, ok := self.authority().(*ConfigAuthority)
	if !ok {
		return nil
	}
	return authority.AddEntryCallback(func(entry *SidecarAuthorityEntry) {
		if agentsTeamInboxConfigChanged(entry) {
			notify()
		}
	})
}

// Whether an applied authority entry can change the inbox the watcher follows.
func agentsTeamInboxConfigChanged(entry *SidecarAuthorityEntry) bool {
	if entry == nil || !entry.Applied {
		return false
	}
	if entry.Kind == bridge.AuthEntryKindBase {
		return true
	}
	if entry.Signed == nil || bridge.SignedType(entry.Signed.GetType()) != bridge.SignedType_SIGNED_REPO_CREATE {
		return false
	}
	statement, err := ParseConfigStatement(bridge.SignedPurposeAcl, bridge.SignedType_SIGNED_REPO_CREATE, entry.Signed.GetBody())
	create, ok := statement.(*protocol.RepoCreate)
	return err == nil && ok && create.GetKind() == protocol.RepoKind_REPO_KIND_GENERAL && create.GetInbox() == protocol.RepoInbox_REPO_INBOX_TEAM
}

// The inbox's calling device and its authority. Before a directory exists, the existing tier answer supplies the
// same distinction used by Team directory provisioning. A one-member Team and a personal network can look alike.
func (self *AgentsClient) teamInboxPlace(ctx context.Context) (*agentsPlace, agentsTeamAuthority, error) {
	place, err := self.place()
	if err != nil {
		return nil, nil, err
	}
	team, ok := place.authority.(agentsTeamAuthority)
	if !ok {
		return nil, nil, ErrAgentsTeamNetwork
	}
	if !team.hasTeamDirectory() {
		if self.args.teamTier == nil {
			return nil, nil, ErrAgentsTeamNetwork
		}
		isTeam, err := self.args.teamTier(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %w", ErrAgentsTeamNetwork, err)
		}
		if !isTeam {
			return nil, nil, ErrAgentsTeamNetwork
		}
	}
	return place, team, nil
}

// Finds the standing Team inbox, or lets a config writer place, key, and activate it. The log elects the winner
// across devices. This client's token serializes provision retries, and the standing row survives an interrupted
// create so the same device can resume the EVS lifecycle after a restart.
func (self *AgentsClient) EnsureTeamInbox(ctx context.Context) (Id, error) {
	select {
	case self.teamInboxToken <- struct{}{}:
	case <-ctx.Done():
		return Id{}, ctx.Err()
	}
	defer func() { <-self.teamInboxToken }()
	if err := ctx.Err(); err != nil {
		return Id{}, err
	}

	place, team, err := self.teamInboxPlace(ctx)
	if err != nil {
		return Id{}, err
	}
	writer := team.teamInboxConfigWriter(place.sidecarId)
	standing := place.teamInboxId
	if standing != (Id{}) && (standing == self.teamInboxReady || !writer || !team.teamInboxCreatedBy(standing, place.sidecarId)) {
		return standing, nil
	}
	if !writer {
		return Id{}, ErrAgentsTeamInboxAbsent
	}
	if self.args.CreateRepo == nil {
		return Id{}, ErrAgentsUnavailable
	}
	args := &EvsCreateRepoArgs{
		Kind: protocol.RepoKind_REPO_KIND_GENERAL, Inbox: protocol.RepoInbox_REPO_INBOX_TEAM, DisplayName: agentsTeamInboxLabel,
	}
	if standing != (Id{}) {
		args.ResumeRepoId = &standing
	}
	testHookBarrier("agents_team.ensure.before", "")
	created, createErr := self.args.CreateRepo(ctx, args)
	testHookBarrier("agents_team.ensure.after", "")
	if err := ctx.Err(); err != nil {
		return Id{}, err
	}
	if createErr != nil && self.args.teamCatchUp != nil {
		createErr = errors.Join(createErr, self.args.teamCatchUp(ctx))
		if err := ctx.Err(); err != nil {
			return Id{}, err
		}
	}
	after, stateErr := self.place()
	if stateErr != nil {
		self.teamLog(SupportLogCodeAgentsTeamInboxProvisionFailed)
		return Id{}, errors.Join(createErr, stateErr)
	}
	if standing == (Id{}) && after.teamInboxId != (Id{}) {
		// A concurrent writer can win while this device tries to file. Adopt its verified row without writing again.
		if next, ok := after.authority.(agentsTeamAuthority); ok && !next.teamInboxCreatedBy(after.teamInboxId, place.sidecarId) {
			return after.teamInboxId, nil
		}
	}
	if createErr != nil {
		self.teamLog(SupportLogCodeAgentsTeamInboxProvisionFailed)
		return Id{}, createErr
	}
	if created == (Id{}) || created != after.teamInboxId {
		self.teamLog(SupportLogCodeAgentsTeamInboxProvisionFailed)
		return Id{}, ErrAgentsTeamInboxAbsent
	}
	self.teamInboxReady = created
	self.teamLog(SupportLogCodeAgentsTeamInboxReady)
	return created, nil
}

// Only a new broadcast accepts a scope. The empty scope is also the old wire form.
func agentsCheckBroadcastScope(scope string, opening bool) error {
	if scope == "" || (opening && (scope == AgentFindScopeMine || scope == AgentFindScopeTeam)) {
		return nil
	}
	return ErrAgentBroadcastScope
}

// Kind 24's preview needs a standing destination to bind. The trusted broadcast path can provision it first.
func (self *AgentsClient) teamBroadcastInbox(ctx context.Context, tainted bool) (Id, error) {
	if !tainted {
		return self.EnsureTeamInbox(ctx)
	}
	place, _, err := self.teamInboxPlace(ctx)
	if err != nil {
		return Id{}, err
	}
	if place.teamInboxId == (Id{}) {
		return Id{}, ErrAgentsTeamInboxAbsent
	}
	return place.teamInboxId, nil
}

// A new Team thread's directory is bound to its inbox repo and first message. The existing message id already
// binds a Harness retry to its call or kind 24 retry to its effect key.
func agentsTeamOpeningThread(repoId Id, messageId AgentMessageId) AgentThreadId {
	const domain = "urnetwork-sidecar-v1/agents-team-thread"
	return AgentThreadId(agentMessageDerived(domain, repoId[:], messageId[:]))
}

// When a Team opening is composed again from the same call or effect, retain the first write's timestamp only after
// its exact remaining message fields and verified agent provenance agree with this send.
func (self *AgentsClient) sameTeamOpening(repoId Id, first *agentMessageFirst, message *AgentMessage, agentId *Id, tainted bool) bool {
	if message.Kind != AgentMessageKindMessage || message.Seq != 1 || !message.ToAll() || message.Thread != agentsTeamOpeningThread(repoId, message.Id) || agentId == nil {
		return false
	}
	provenance := first.provenance
	if provenance == nil || provenance.Refused || provenance.Imported || provenance.State != EvsProvenanceVerified ||
		provenance.AgentId == nil || *provenance.AgentId != *agentId || provenance.Tainted != tainted {
		return false
	}
	authority, err := self.args.Authority()
	if err != nil {
		return false
	}
	if teamInboxId, present := authority.TeamInbox(); !present || repoId != teamInboxId {
		return false
	}
	standing, err := ParseAgentMessage(first.data, self.settings)
	if err != nil {
		return false
	}
	candidate := *message
	candidate.Created = standing.Created
	expected, err := EncodeAgentMessage(&candidate, self.settings)
	if err != nil || !bytes.Equal(expected, first.data) {
		return false
	}
	message.Created = candidate.Created
	return true
}

// Emits a typed support event without repository ids or message or search content.
func (self *AgentsClient) teamLog(code SupportLogCode) {
	if self.args.teamLog != nil {
		self.args.teamLog.Event(code)
	}
}

// Alarms on an extra Team inbox entry from its verified path history without opening its content.
func (self *AgentsClient) alarmTeamInboxEntry(ctx context.Context, repoId Id, repo AgentsRepoAccess, path string) {
	history, err := repo.History(ctx, &EvsReadArgs{Path: path})
	if err == nil && history != nil && len(history.Versions) != 0 {
		if self.alarmReason(repoId, history.Versions[0], SidecarRecordAlarmPathRule) {
			self.teamLog(SupportLogCodeAgentsTeamInboxPathIgnored)
		}
	}
}

// The whole Team inbox uses the message layout. Readers pass over old files outside it and alarm on their pushes.
func (self *AgentsClient) auditTeamInboxRoot(ctx context.Context, repoId Id, repo AgentsRepoAccess) (bool, error) {
	listing, err := repo.List(ctx, &EvsReadArgs{})
	if errors.Is(err, ErrEvsPathAbsent) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	inbox := false
	alarms := 0
	for _, entry := range listing.Entries {
		name := string(entry.Name)
		if name == agentInboxDirectory && entry.Kind == protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY {
			inbox = true
		} else if alarms < self.settings.ThreadListMaxCount {
			self.alarmTeamInboxEntry(ctx, repoId, repo, name)
			alarms++
		}
	}
	return inbox, nil
}

// The search guards of the calling surface, including its mounted repo policy and its path and secret checks.
type AgentsTeamSearchAccess struct {
	AllowRepo func(repoId Id, now time.Time) bool
	Env       *SearchToolEnv
}

// Reads only live run announcements of other members, through the existing search_agents engine and trust rules.
func (self *Sidecar) agentsSearchTeam(ctx context.Context, memberId Id, args *SearchAgentsToolArgs,
	access *AgentsTeamSearchAccess) (*SearchAgentsToolResult, error) {
	if access == nil || access.AllowRepo == nil || access.Env == nil || access.Env.Admit == nil || access.Env.Secret == nil || access.Env.Fence == nil {
		return nil, ErrAgentsTeamSearch
	}
	directory, err := self.DirectoryClient()
	if err != nil {
		return nil, ErrAgentsTeamSearch
	}
	repoId, ok := directory.DirectoryId()
	if !ok || !access.AllowRepo(repoId, self.clock.Now()) {
		return nil, ErrAgentsTeamSearch
	}
	tools, err := self.SearchTools()
	if err != nil {
		return nil, err
	}
	tools = tools.WithRepoAccess(access.AllowRepo)
	env := *access.Env
	admit := env.Admit
	env.Admit = func(id Id, path string) bool {
		return id == repoId && strings.HasPrefix(path, directoryIndexAnnouncementPrefix) && admit(id, path)
	}
	// Keep other directory document kinds and this member's announcements out before either grouping or tainting.
	var foldErr error
	tools.agentsFold = func(hits []SearchHit) []SearchHit {
		items, err := directory.List(&DirectoryFilter{Kind: DirectoryAnnouncementKindRun, ActiveOnly: true})
		if err != nil {
			foldErr = err
			return nil
		}
		return agentsTeamSearchHits(repoId, memberId, tools.reader(), self.clock.Now(), items, hits)
	}
	request := *args
	request.Repos = []string{repoId.String()}
	found, err := tools.Agents(ctx, &env, &request)
	if err != nil || foldErr != nil {
		return nil, errors.Join(err, foldErr)
	}
	if !access.AllowRepo(repoId, self.clock.Now()) {
		return nil, ErrAgentsTeamSearch
	}
	return found, nil
}

// Keeps only other members' live, verified run announcements. A project repo id in a hit is never an inbox address.
func agentsTeamSearchHits(repoId Id, memberId Id, reader *SearchTrustReader, now time.Time, items []*DirectoryItem, hits []SearchHit) []SearchHit {
	writers := map[string]Id{}
	for _, item := range items {
		if item.Key.Kind == DirectoryAnnouncementKindRun {
			path := directoryIndexAnnouncementName(item.Key.Kind, item.Key.WriterSidecarId, item.Key.AnnouncementId)
			writers[string(path)] = item.SignerSidecarId
		}
	}
	folded := directorySearchAgentsFold(repoId, items, hits)
	return slices.DeleteFunc(folded, func(hit SearchHit) bool {
		member, found := reader.memberOf(hit.Signer)
		return hit.Repo != repoId || writers[hit.Path] != hit.Signer || !found || member == memberId ||
			indexDocKind(hit.DocKind) != indexDocDerived ||
			searchHitField(&hit, searchFieldKind) != directoryIndexKindRun ||
			searchHitField(&hit, searchFieldState) != directoryIndexStateActive || !now.Before(hit.Expires)
	})
}
