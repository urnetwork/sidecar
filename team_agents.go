//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

package sidecar

// The team's sessions: what this person sees of them and does with them (team_agents_types.go has the values and the rules).
// A session is shown by its person alone, on the device it is on (directory_run_shown.go). Somebody else asks for it with
// a request for one agent (acl_agent_request.go), which its person answers among their approvals. The access is for the
// device that asked, and what it may do is asked at each use (ssh_device_requested.go, harness_guest_tools.go).

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/text/unicode/norm"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	// The most requests for sessions that one device has open at once.
	teamAgentOpenRequestMaxCount = 20
	// How long after its end an approval whose use nobody can tell the outcome of may still turn out to have given access.
	teamAgentUnsureKept = 10 * time.Minute
	// The longest task, which its device keeps whole.
	teamAgentTaskByteCount = 64 * 1024
)

// The policy as the team's sessions read it. ErrTeamAgentsNone where nothing of this is on here.
type teamAgentsState struct {
	config *ConfigState
	acl    *AclState
	own    Id
	member Id
	now    time.Time
	names  *teamProjectNames
}

// What this person sees the team's sessions by: the verified state and who they are, refused where the network has no team.
func (self *Sidecar) teamAgentsState(ctx context.Context) (*teamAgentsState, error) {
	if !self.offersTeamProjects() {
		return nil, ErrTeamAgentsNone
	}
	config, err := self.verifiedConfigState()
	if err != nil {
		return nil, err
	}
	identity := self.Identity()
	if config == nil || identity == nil {
		return nil, ErrTeamAgentsNone
	}
	acl, err := config.Acl()
	if err != nil {
		return nil, err
	}
	return &teamAgentsState{config: config, acl: acl, own: identity.SidecarId, member: config.memberIdOf(identity.SidecarId),
		now: clockOrReal(self.clock).Now(), names: self.teamProjectNames(ctx)}, nil
}

// Refuses a call of an agent or a program, and an act that no person confirmed.
func teamAgentPerson(ctx context.Context, confirmed bool) error {
	if !confirmed || directoryPersonCall(ctx) != nil {
		return ErrTeamAgentPerson
	}
	return nil
}

// Whether a rule lets anybody ask for a session at all.
func (self *teamAgentsState) asks() bool {
	return self.config.AuthFeatureOn(AuthFeatureAgentRequests) && slices.ContainsFunc(self.acl.rows.GetRequests(), func(rule *protocol.AclRequestRule) bool {
		return slices.Equal(rule.GetActions(), []uint32{uint32(protocol.AclAction_ACL_ACTION_SSH)})
	})
}

// Whether this device may ask for these terms of a session on device until then.
func (self *teamAgentsState) mayAsk(device Id, terms *aclAgentTerms, untilMillis int64) error {
	if !self.asks() {
		return ErrTeamAgentRules
	}
	_, err := MatchAclRequest(self.acl, &AclGrantAsk{Subject: self.own, Dst: []*protocol.AclTarget{{SidecarId: device.Bytes()}},
		Allow: []protocol.AclAction{protocol.AclAction_ACL_ACTION_SSH}, ExpiresMs: untilMillis, agent: terms}, self.now)
	return err
}

// What this device was given of ref, nil for nothing.
func (self *teamAgentsState) given(ref TeamAgentRef) *aclAgentGrant {
	return self.acl.requestedAgentGrant(AclSidecarSubject(self.own), AclSidecarSubject(ref.DeviceId), ref.AgentId, self.now, nil)
}

// One access to a session: whose device has it, and where the session is.
type teamAgentAccessGrant struct {
	source Id
	device Id
	*aclAgentGrant
}

// Every access to a session that stands and that named takes, the one that gives the most for each device and session.
func (self *teamAgentsState) accesses(named func(source, device Id) bool) []*teamAgentAccessGrant {
	pairs := [][2]Id{}
	for i := range self.acl.rules {
		row := self.acl.rules[i].row
		if len(row.GetAgentId()) == 0 || len(row.GetTargets()) != 1 {
			continue
		}
		source, ok := self.acl.grantSubject(&self.acl.rules[i])
		device, err := IdFromBytes(row.GetTargets()[0].GetSidecarId())
		if ok && err == nil && named(source, device) && !slices.Contains(pairs, [2]Id{source, device}) {
			pairs = append(pairs, [2]Id{source, device})
		}
	}
	accesses := []*teamAgentAccessGrant{}
	for _, pair := range pairs {
		var last Id
		for _, grant := range self.acl.requestedAgentGrants(AclSidecarSubject(pair[0]), AclSidecarSubject(pair[1]), self.now) {
			if grant.agentId != last {
				accesses = append(accesses, &teamAgentAccessGrant{source: pair[0], device: pair[1], aclAgentGrant: grant})
			}
			last = grant.agentId
		}
	}
	slices.SortFunc(accesses, func(a, b *teamAgentAccessGrant) int {
		return cmp.Or(a.device.Cmp(b.device), a.agentId.Cmp(b.agentId), a.source.Cmp(b.source))
	})
	return accesses
}

// The sessions that somebody shows, by where they are.
func (self *Sidecar) shownTeamAgents() map[TeamAgentRef]*DirectoryItem {
	shown := map[TeamAgentRef]*DirectoryItem{}
	client := self.Directory()
	if client == nil {
		return shown
	}
	items, err := client.List(&DirectoryFilter{Kind: DirectoryAnnouncementKindRun, ActiveOnly: true})
	if err != nil {
		return shown
	}
	for _, item := range items {
		who := item.Announcement.GetWho()
		agentId, err := IdFromBytes(who.GetAgentId())
		// what a harness announces of a run by itself names no agent, and one that its person shows names no model
		if err != nil || agentId == (Id{}) || who.GetHarness() == "" || who.GetModel() != "" || !item.MemberDevice {
			continue
		}
		// whose it is comes from who signed it, never from what it says of itself
		ref := TeamAgentRef{DeviceId: item.SignerSidecarId, AgentId: agentId}
		if held := shown[ref]; held == nil || held.Announcement.GetRenewedMillis() < item.Announcement.GetRenewedMillis() {
			shown[ref] = item
		}
	}
	return shown
}

// The sessions that the team's people show, this person's own among them, by whose they are. ErrTeamAgentsNone where the
// network has none of this.
func (self *Sidecar) TeamAgents(ctx context.Context) (*TeamAgents, error) {
	if directoryPersonCall(ctx) != nil {
		return nil, ErrTeamAgentPerson
	}
	state, err := self.teamAgentsState(ctx)
	if err != nil {
		return nil, err
	}
	agents := map[TeamAgentRef]*TeamAgent{}
	row := func(ref TeamAgentRef) *TeamAgent {
		if agents[ref] == nil {
			memberId := state.config.memberIdOf(ref.DeviceId)
			agents[ref] = &TeamAgent{TeamAgentRef: ref, DeviceName: state.names.devices[ref.DeviceId], MemberId: memberId,
				MemberName: state.names.members[memberId], Own: memberId == state.member && memberId != (Id{})}
		}
		return agents[ref]
	}
	until := state.now.Add(time.Hour).UnixMilli()
	for ref, item := range self.shownTeamAgents() {
		agent := row(ref)
		agent.Name, agent.HarnessName = item.Announcement.GetWhat().GetTitle(), item.Announcement.GetWho().GetHarness()
		agent.Open = !agent.Own && state.mayAsk(ref.DeviceId, &aclAgentTerms{agentId: ref.AgentId, level: protocol.AclAgentLevel_ACL_AGENT_LEVEL_LOOK}, until) == nil
	}
	for _, access := range state.accesses(func(source, device Id) bool { return source == state.own }) {
		agent := row(TeamAgentRef{DeviceId: access.device, AgentId: access.agentId})
		agent.Given, agent.Work = teamAgentGivenOf(access.aclAgentGrant), TeamAgentAway
	}
	if err := self.addGivenTeamAgents(ctx, state, row, agents); err != nil {
		return nil, err
	}
	if keeper, err := self.teamAgents(); err == nil {
		for ref, request := range keeper.requests(state) {
			if agent := agents[ref]; agent != nil {
				agent.Request = request
			}
		}
		keeper.readWork(ctx, agents)
		self.dropEndedTeamAgents(ctx, agents)
	}
	list := &TeamAgents{Agents: []*TeamAgent{}, Closed: !state.asks(), CanChangeRules: state.config.IsConfigWriter(state.own)}
	for _, agent := range agents {
		agent.Copied = teamAgentCopied(agent.HarnessName)
		list.Agents = append(list.Agents, agent)
	}
	slices.SortFunc(list.Agents, func(a, b *TeamAgent) int {
		return cmp.Or(strings.Compare(a.MemberName, b.MemberName), a.MemberId.Cmp(b.MemberId), strings.Compare(a.DeviceName, b.DeviceName),
			a.DeviceId.Cmp(b.DeviceId), strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), a.AgentId.Cmp(b.AgentId))
	})
	return list, nil
}

// Adds this device's sessions that somebody was given and that aren't shown any more: whoever gave one finds it here to
// end that. One without a name left is in the answers alone.
func (self *Sidecar) addGivenTeamAgents(ctx context.Context, state *teamAgentsState, row func(ref TeamAgentRef) *TeamAgent, agents map[TeamAgentRef]*TeamAgent) error {
	missing := map[Id]bool{}
	for _, access := range state.accesses(func(source, device Id) bool { return device == state.own }) {
		if agents[TeamAgentRef{DeviceId: state.own, AgentId: access.agentId}] == nil {
			missing[access.agentId] = true
		}
	}
	if len(missing) == 0 {
		return nil
	}
	client, err := self.AgentsClient()
	if err != nil {
		return err
	}
	read, err := client.ReadAgents(ctx, &AgentsReadArgs{})
	if err != nil {
		return err
	}
	for _, each := range read.Agents {
		if card := each.Card.Card; card != nil && card.SidecarId == state.own && missing[card.AgentId] {
			agent := row(TeamAgentRef{DeviceId: state.own, AgentId: card.AgentId})
			agent.Name, agent.HarnessName = self.teamAgentShownAs(card.AgentId, string(card.Name))
		}
	}
	return nil
}

// Asks each device whose session this person was given whether it works. One that doesn't answer in time stays away.
func (self *teamAgents) readWork(ctx context.Context, agents map[TeamAgentRef]*TeamAgent) {
	ctx, cancel := context.WithTimeout(ctx, teamAgentAskTimeout)
	defer cancel()
	devices := map[Id][]*TeamAgent{}
	for ref, agent := range agents {
		if agent.Given != nil {
			devices[ref.DeviceId] = append(devices[ref.DeviceId], agent)
		}
	}
	var group sync.WaitGroup
	defer group.Wait()
	for device, given := range devices {
		group.Go(func() {
			err := self.reading(ctx, device, func(ctx context.Context, session *HarnessRemoteSession) error {
				rows, err := session.ManagedAgents(ctx)
				for _, row := range rows {
					for _, agent := range given {
						if agent.AgentId == row.Id {
							agent.Work = teamAgentWorkOf(row.Status)
						}
					}
				}
				return err
			})
			if err != nil && ctx.Err() == nil {
				self.sidecar.log.Infof("[team]a teammate's device didn't say what its sessions do: %v", err)
			}
		})
	}
}

// Takes off each row what this person was given and that ended while its device was asked: the session isn't away then.
func (self *Sidecar) dropEndedTeamAgents(ctx context.Context, agents map[TeamAgentRef]*TeamAgent) {
	var state *teamAgentsState
	for ref, agent := range agents {
		if agent.Given == nil || agent.Work != TeamAgentAway {
			continue
		}
		if state == nil {
			var err error
			if state, err = self.teamAgentsState(ctx); err != nil {
				return
			}
		}
		if state.given(ref) == nil {
			agent.Given, agent.Work = nil, ""
		}
	}
}

// withLink for a read, which may be asked again on a new link where the one that stood had ended.
func (self *teamAgents) reading(ctx context.Context, device Id, call func(ctx context.Context, session *HarnessRemoteSession) error) error {
	err := self.withLink(ctx, device, call)
	if err != nil && ctx.Err() == nil {
		err = self.withLink(ctx, device, call)
	}
	return err
}

// What an agent's state means to the team: working, away or waiting.
func teamAgentWorkOf(status AgentState) string {
	switch status {
	case AgentStateWorking:
		return TeamAgentWorks
	case AgentStateOffline:
		return TeamAgentAway
	}
	return TeamAgentWaits
}

// This person's own session of a name, on this device or another of theirs. ErrTeamAgentGone for any other.
func (self *Sidecar) TeamAgentPage(ctx context.Context, name string) (*TeamAgentPage, error) {
	if directoryPersonCall(ctx) != nil {
		return nil, ErrTeamAgentPerson
	}
	state, err := self.teamAgentsState(ctx)
	if err != nil {
		return nil, err
	}
	page := &TeamAgentPage{Name: name}
	if agent := self.namedHarnessAgent(name); agent != nil {
		// a browser opens links to others and takes none, so its sessions can't be used from elsewhere
		page.AgentId, page.HarnessName, page.Here, page.Offered = agent.id, HarnessRunHarnessName, true, runtime.GOOS != "js"
		err = self.fillTeamAgentPage(ctx, state, page, []Id{agent.id})
	} else {
		err = self.teamAgentElsewhere(ctx, state, page)
	}
	if err != nil {
		return nil, err
	}
	return page, nil
}

// Fills whether the page's session, which is on this device, is shown, who was given it and which of its answers wait.
// worksIn are the agents whom that was given to: the session's own, or its copies'. What was given to one that isn't open
// stands too, and an answer goes on waiting.
func (self *Sidecar) fillTeamAgentPage(ctx context.Context, state *teamAgentsState, page *TeamAgentPage, worksIn []Id) error {
	if client := self.Directory(); client != nil && client.Runs() != nil {
		runs, err := client.Runs().ShownRuns()
		if err != nil {
			return err
		}
		page.Shown = slices.ContainsFunc(runs, func(run *DirectoryShownRun) bool { return slices.Contains(worksIn, run.AgentId) })
	}
	for _, access := range state.accesses(func(source, device Id) bool { return device == state.own }) {
		if !slices.Contains(worksIn, access.agentId) {
			continue
		}
		agent := self.sharedHarnessAgent(access.agentId)
		memberId := state.config.memberIdOf(access.source)
		guest := harnessGuestWork(access.aclAgentGrant, access.source).guests[0]
		page.Access = append(page.Access, &TeamAgentAccess{TeamAgentGiven: *teamAgentGivenOf(access.aclAgentGrant), MemberId: memberId,
			MemberName: state.names.members[memberId], DeviceName: state.names.devices[access.source],
			SpentNanoUsd: self.guestSpent(guest), Works: agent != nil && agent.worksFor(guest.Grant)})
	}
	answers, err := self.TeamAgentAnswers(ctx)
	if err != nil {
		return err
	}
	// an answer of an earlier session of this name has no other page
	page.Answers = slices.DeleteFunc(answers, func(answer *TeamAgentWaitingAnswer) bool {
		return !slices.Contains(worksIn, answer.AgentId) && answer.AgentName != page.Name
	})
	return nil
}

// This Sidecar's own open session of a name, nil for none and for a helper.
func (self *Sidecar) namedHarnessAgent(name string) *harnessAgent {
	harness := self.builtHarness()
	if harness == nil || name == "" {
		return nil
	}
	for _, entry := range harness.Agents() {
		if agent, ok := entry.(*harnessAgent); ok && agent.harness == harness && agent.parent == nil {
			if row, open := agent.manageListRow(); open && row.Name == name {
				return agent
			}
		}
	}
	return nil
}

// Fills the page of a session that isn't open in this device's Harness, from the card of its name. A retired one is no
// page once nobody may use it. An answer that waits here has one too, whatever became of its session's card: another
// device's session may have the name by now, and the answer can be sent only here.
func (self *Sidecar) teamAgentElsewhere(ctx context.Context, state *teamAgentsState, page *TeamAgentPage) error {
	client, err := self.AgentsClient()
	if err != nil {
		return err
	}
	read, err := client.ReadAgents(ctx, &AgentsReadArgs{})
	if err != nil {
		return err
	}
	answers, err := self.TeamAgentAnswers(ctx)
	if err != nil {
		return err
	}
	var card *AgentCard
	for _, row := range read.Agents {
		if each := row.Card.Card; each != nil && !each.Person() && string(each.Name) == page.Name {
			card = each
		}
	}
	at := slices.IndexFunc(answers, func(answer *TeamAgentWaitingAnswer) bool { return answer.AgentName == page.Name })
	copies := self.sharedSessionCopies(func(copied *sharedSessionCopy) bool {
		return copied.Name == page.Name && self.sharedCopyStands(state, copied.Agent)
	})
	switch {
	case card != nil && card.SidecarId == state.own:
		page.AgentId, page.HarnessName = card.AgentId, teamAgentHarnessOf(card)
	case len(copies) != 0:
		// the session's own card is gone, and its copy goes on
		card, page.AgentId, page.HarnessName = nil, copies[0].Of, copies[0].Harness
	case 0 <= at:
		card, page.AgentId, page.HarnessName = nil, answers[at].AgentId, HarnessRunHarnessName
	case card == nil || card.IsRetired():
		return ErrTeamAgentGone
	default:
		page.AgentId, page.HarnessName, page.DeviceName = card.AgentId, teamAgentHarnessOf(card), state.names.devices[card.SidecarId]
		page.Shown = self.shownTeamAgents()[TeamAgentRef{DeviceId: card.SidecarId, AgentId: card.AgentId}] != nil
		return nil
	}
	page.Here, page.Offered, page.NotShown = true, runtime.GOOS != "js", TeamAgentNotShownClosed
	worksIn := []Id{page.AgentId}
	if page.Copied = teamAgentCopied(page.HarnessName); page.Copied {
		worksIn = self.fillTeamAgentCopy(page, card)
	}
	if err := self.fillTeamAgentPage(ctx, state, page, worksIn); err != nil {
		return err
	}
	if card != nil && card.IsRetired() && !page.Shown && len(page.Access) == 0 && len(page.Answers) == 0 {
		return ErrTeamAgentGone
	}
	return nil
}

// Whether this device's session of an earlier copy is open, or somebody has access to it.
func (self *Sidecar) sharedCopyStands(state *teamAgentsState, agentId Id) bool {
	return self.sharedHarnessAgent(agentId) != nil ||
		slices.ContainsFunc(state.accesses(func(source, device Id) bool { return device == state.own }), func(access *teamAgentAccessGrant) bool {
			return access.agentId == agentId
		})
}

// Fills what the page of a session in another maker's harness says of its newest copy, and answers every copy's agent. card
// is nil where the session's own is gone.
func (self *Sidecar) fillTeamAgentCopy(page *TeamAgentPage, card *AgentCard) []Id {
	agentIds := []Id{}
	for _, copied := range self.sharedSessionCopies(func(copied *sharedSessionCopy) bool { return copied.Of == page.AgentId }) {
		if page.Copy == nil {
			page.Copy = &TeamAgentCopyMade{AgentId: copied.Agent, AtMillis: copied.AtMillis, FileCount: copied.FileCount, LeftOutCount: copied.LeftOutCount}
		}
		agentIds = append(agentIds, copied.Agent)
	}
	if card != nil && !card.IsRetired() {
		folder, known := self.sharedSessionFrom(page.AgentId)
		if page.Folder = folder; known {
			page.NotShown = ""
		}
	}
	return agentIds
}

// Whether what others ask of a session is worked on in a copy of it: one in another maker's harness.
func teamAgentCopied(harness string) bool {
	return harness != "" && !IsNativeHarnessRunName(harness)
}

// The name and the harness that the team reads of one of this Harness's sessions: a copy's are those of what it copies.
func (self *Sidecar) teamAgentShownAs(agentId Id, name string) (string, string) {
	for _, copied := range self.sharedSessionCopies(func(copied *sharedSessionCopy) bool { return copied.Agent == agentId }) {
		return copied.Name, copied.Harness
	}
	return name, HarnessRunHarnessName
}

// The harness a card names, this Sidecar's own without its version (agentsHarnessName).
func teamAgentHarnessOf(card *AgentCard) string {
	name, _, _ := strings.Cut(card.Harness, " ")
	switch {
	case IsNativeHarnessRunName(name):
		return HarnessRunHarnessName
	case name == "":
		// our own always says its name
		return SharedSessionHarnessOther
	}
	return card.Harness
}

// What the work for a guest cost so far, with what a call that runs now may cost at most.
func (self *Sidecar) guestSpent(guest harnessGuest) uint64 {
	ledger, err := self.BudgetLedger()
	if err != nil || guest.LimitNanoUsd == 0 {
		return 0
	}
	return guest.LimitNanoUsd - min(ledger.Room(guest.budget()), guest.LimitNanoUsd)
}

// The answers of every session on this device that wait for this person's word, the oldest first.
func (self *Sidecar) TeamAgentAnswers(ctx context.Context) ([]*TeamAgentWaitingAnswer, error) {
	if directoryPersonCall(ctx) != nil {
		return nil, ErrTeamAgentPerson
	}
	state, err := self.teamAgentsState(ctx)
	if err != nil {
		return nil, err
	}
	kept, err := self.guestAnswers()
	if err != nil {
		return nil, err
	}
	tasks, err := kept.waiting()
	if err != nil {
		return nil, err
	}
	answers := []*TeamAgentWaitingAnswer{}
	for _, task := range tasks {
		session, _ := self.teamAgentShownAs(task.Guest.Agent, task.Session)
		answer := &TeamAgentWaitingAnswer{AnswerId: task.Id, AgentId: task.Guest.Agent, AgentName: session,
			MemberName: state.names.members[state.config.memberIdOf(task.Guest.Device)], DeviceName: state.names.devices[task.Guest.Device],
			Task: task.Task, Text: task.Text, Digest: task.digest(), UntilMillis: task.Guest.EndsMs}
		if harnessGuestAnswerByteCount < len(task.Text) {
			answer.Blocked = TeamAgentBlockedLong
		}
		answers = append(answers, answer)
	}
	return answers, nil
}

// Sends an answer, or keeps it.
func (self *Sidecar) DecideTeamAgentAnswer(ctx context.Context, args *TeamAgentAnswerArgs) error {
	if args == nil {
		return ErrTeamAgentGone
	}
	if err := teamAgentPerson(ctx, args.Confirmed); err != nil {
		return err
	}
	if self.asksInBrowser() {
		// no session of a browser is used from elsewhere, so none has an answer to send
		return ErrTeamAgentElsewhere
	}
	kept, err := self.guestAnswers()
	if err != nil {
		return err
	}
	err = kept.decide(args.AnswerId, args.Send, args.Digest)
	switch {
	case errors.Is(err, errHarnessGuestAnswerGone):
		return ErrTeamAgentGone
	case errors.Is(err, errHarnessGuestAnswerBlocked):
		return ErrTeamAgentAnswerBlocked
	}
	return err
}

// Shows a session to the team or hides it.
func (self *Sidecar) ShowTeamAgent(ctx context.Context, args *TeamAgentShowArgs) error {
	if args == nil {
		return ErrTeamAgentGone
	}
	if err := teamAgentPerson(ctx, args.Confirmed); err != nil {
		return err
	}
	if _, err := self.teamAgentsState(ctx); err != nil {
		return err
	}
	if !args.Shown {
		client := self.Directory()
		if client == nil || client.Runs() == nil {
			return nil
		}
		errs := []error{client.Runs().Hide(args.AgentId)}
		for _, copied := range self.sharedSessionCopies(func(copied *sharedSessionCopy) bool { return copied.Of == args.AgentId }) {
			errs = append(errs, client.Runs().Hide(copied.Agent))
		}
		return errors.Join(errs...)
	}
	// a copy is shown as the session that it is of, which may take a new one
	isCopy := len(self.sharedSessionCopies(func(copied *sharedSessionCopy) bool { return copied.Agent == args.AgentId })) != 0
	start := self.teamAgentRunStart(args.AgentId)
	_, known := self.sharedSessionFrom(args.AgentId)
	if start == nil && !known && !isCopy || runtime.GOOS == "js" {
		return ErrTeamAgentElsewhere
	}
	if self.Directory() == nil {
		// the team's first directory, where this device may file it
		if err := self.readyPrivateRepo(ctx, self.EvsClient(), &EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_GENERAL, Private: true}); err != nil {
			return err
		}
	}
	client := self.Directory()
	if client == nil || client.Runs() == nil {
		return ErrTeamAgentsNone
	}
	if start == nil || isCopy {
		copied, err := self.copySharedSession(ctx, args.AgentId)
		if err != nil {
			return err
		}
		if start = self.teamAgentRunStart(copied); start == nil {
			return ErrTeamAgentElsewhere
		}
	}
	if err := client.Runs().Show(start); err != nil {
		return err
	}
	self.tellTeamAgents()
	return nil
}

// Asks a teammate for one of their sessions, and answers the request's id. A request of this device's for the same session
// that still waits is taken back for it. How long the request can be answered is the approvals' own.
func (self *Sidecar) AskTeamAgent(ctx context.Context, args *TeamAgentAskArgs) (Id, error) {
	if args == nil {
		return Id{}, ErrTeamAgentGone
	}
	return self.askTeamAgent(ctx, args, self.shownTeamAgents())
}

// AskTeamAgent, where shown are the sessions that somebody shows.
func (self *Sidecar) askTeamAgent(ctx context.Context, args *TeamAgentAskArgs, shown map[TeamAgentRef]*DirectoryItem) (Id, error) {
	if err := teamAgentPerson(ctx, args.Confirmed); err != nil {
		return Id{}, err
	}
	state, err := self.teamAgentsState(ctx)
	if err != nil {
		return Id{}, err
	}
	level := map[TeamAgentLevel]protocol.AclAgentLevel{TeamAgentLevelLook: protocol.AclAgentLevel_ACL_AGENT_LEVEL_LOOK,
		TeamAgentLevelPrompt: protocol.AclAgentLevel_ACL_AGENT_LEVEL_PROMPT}[args.Level]
	terms := aclAgentTermsOf(args.Ref.AgentId.Bytes(), level, args.LimitNanoUsd)
	if terms == nil {
		return Id{}, fmt.Errorf("%w: a level of this build, and a limit where tasks may be given", ErrSidecarActionInvalid)
	}
	if shown[args.Ref] == nil || state.config.memberIdOf(args.Ref.DeviceId) == state.member {
		return Id{}, ErrTeamAgentGone
	}
	if state.mayAsk(args.Ref.DeviceId, terms, state.now.Add(time.Minute).UnixMilli()) != nil {
		return Id{}, ErrTeamAgentRules
	}
	keeper, err := self.teamAgents()
	if err != nil {
		return Id{}, err
	}
	requests := keeper.requests(state)
	open := 0
	for ref, request := range requests {
		if ref != args.Ref && request.State == DirectoryRequestPending {
			open += 1
		}
	}
	if teamAgentOpenRequestMaxCount <= open {
		return Id{}, ErrTeamAgentRequestLimit
	}
	stored, err := self.agentRequestAction(ctx, args.Ref, terms, args.UntilMillis, state)
	if err != nil {
		return Id{}, err
	}
	if before := requests[args.Ref]; before != nil && before.State == DirectoryRequestPending {
		if err := self.CancelTeamAgentRequest(ctx, before.RequestId, true); err != nil && !errors.Is(err, ErrTeamAgentGone) {
			return Id{}, err
		}
	}
	reason := directoryCutText(norm.NFC.String(strings.Join(strings.Fields(harnessShownText(args.Reason)), " ")), DirectoryReasonByteCount)
	_, err = self.authorizeAgentRequest(ctx, stored, reason)
	pending := &ApprovalPendingError{}
	if errors.As(err, &pending) {
		self.tellTeamAgents()
		return pending.ApprovalId, nil
	}
	if err != nil {
		return Id{}, err
	}
	return Id{}, ErrTeamAgentGone
}

// The action that asks for one session, as the grant's filer builds it.
func (self *Sidecar) agentRequestAction(ctx context.Context, ref TeamAgentRef, terms *aclAgentTerms, untilMillis int64, state *teamAgentsState) (*StoredCanonicalAction, error) {
	filer, err := self.agentGrantFiler()
	if err != nil {
		return nil, err
	}
	base := &protocol.CanonicalAction{Kind: uint32(SidecarActionAccessRequest), Version: canonicalActionVersionAgentRequest,
		AgentId: terms.agentId.Bytes(), AgentLevel: uint32(terms.level), SpendLimitNanoUsd: terms.spendLimitNanoUsd}
	return filer.Action(ctx, base, &AclGrantRequest{Subject: state.own, GrantDst: []string{"sidecar:" + hex.EncodeToString(ref.DeviceId[:])},
		GrantAllow: []string{"ssh"}, ExpiresMs: untilMillis}, state.now)
}

// What files the grants for a teammate's access, which needs the network's policy to be followed here.
func (self *Sidecar) agentGrantFiler() (*AclGrantFiler, error) {
	follower := self.ConfigFollower()
	if follower == nil {
		return nil, ErrTeamAgentsNone
	}
	engine, client := follower.StandingPolicy()
	if engine == nil || client == nil {
		return nil, ErrTeamAgentsNone
	}
	return NewAclGrantFiler(self, engine), nil
}

// Presents a request for a session to the gate: it is filed the first time, and once it is approved its grant is. The
// outcome says how that went, nil where nothing was filed.
func (self *Sidecar) authorizeAgentRequest(ctx context.Context, stored *StoredCanonicalAction, reason string) (*SidecarOutcome, error) {
	filer, err := self.agentGrantFiler()
	if err != nil {
		return nil, err
	}
	action, err := NewSidecarAction(stored, SidecarRiskHigh, SidecarRiskNormal, nil, nil)
	if err != nil {
		return nil, err
	}
	action.Summary, action.Effect = reason, filer.Effect(stored)
	err = self.Authorize(ctx, action, nil)
	return action.Outcome, err
}

// This device's newest request for each session, but those that were taken back and those whose access is over.
func (self *teamAgents) requests(state *teamAgentsState) map[TeamAgentRef]*TeamAgentRequest {
	requests := map[TeamAgentRef]*TeamAgentRequest{}
	inbox, filed, err := self.filed()
	filer, filerErr := self.sidecar.agentGrantFiler()
	if err != nil || filerErr != nil {
		return requests
	}
	for _, stored := range filed {
		action := stored.Action.Action
		terms := aclAgentRequestTerms(action)
		device, ok := teamAgentRequestDevice(action)
		status, err := inbox.Status(stored.ApprovalId())
		if err != nil || !ok {
			continue
		}
		ref := TeamAgentRef{DeviceId: device, AgentId: terms.agentId}
		request := &TeamAgentRequest{RequestId: stored.ApprovalId(), Level: teamAgentLevelOf(terms.level), LimitNanoUsd: terms.spendLimitNanoUsd,
			AtMillis: idMillis(stored.ApprovalId()), NotAfterMillis: stored.Request.GetNotAfterMillis(), AccessUntilMillis: action.GetExpiresMillis(), Mine: true}
		grantId := AclGrantId(stored.ApprovalId(), stored.Action.PayloadSha256())
		switch status.State {
		case ApprovalStatusPending:
			request.State = DirectoryRequestPending
		case ApprovalStatusDenied:
			request.State = DirectoryRequestDenied
		case ApprovalStatusExpired:
			request.State = DirectoryRequestExpired
		case ApprovalStatusApproved, ApprovalStatusUncertain, ApprovalStatusSpent:
			request.State = DirectoryRequestApproved
			given := state.given(ref)
			request.Landing = !filer.held(grantId[:])
			if request.Landing && !teamAgentGrantLands(inbox, status, action.GetExpiresMillis(), state.now) ||
				!request.Landing && (given == nil || !bytes.Equal(given.grantId, grantId[:])) {
				// its access never comes, is over, or another one stands in its place
				request = nil
			}
		default:
			request = nil
		}
		if request == nil {
			delete(requests, ref)
		} else {
			requests[ref] = request
		}
	}
	return requests
}

// Whether the grant of an approved request may still come: not once filing it failed for good, the access would be over,
// or its approval has ended with nobody knowing what became of it.
func teamAgentGrantLands(inbox *ApprovalInbox, status *ApprovalStatus, endMillis int64, now time.Time) bool {
	switch {
	case endMillis != 0 && endMillis <= now.UnixMilli():
		return false
	case status.State == ApprovalStatusUncertain:
		return now.Before(status.NotAfter.Add(teamAgentUnsureKept))
	case status.State == ApprovalStatusSpent:
		done, err := inbox.usedDone(status.ApprovalId)
		return done || err != nil
	}
	return true
}

// The device that a request for one session names.
func teamAgentRequestDevice(action *protocol.CanonicalAction) (Id, bool) {
	if len(action.GetGrantDst()) != 1 {
		return Id{}, false
	}
	text, ok := strings.CutPrefix(action.GetGrantDst()[0], "sidecar:")
	raw, err := hex.DecodeString(text)
	if !ok || err != nil {
		return Id{}, false
	}
	device, err := IdFromBytes(raw)
	return device, err == nil && device != (Id{})
}

// Takes a waiting request that this device filed back.
func (self *Sidecar) CancelTeamAgentRequest(ctx context.Context, requestId Id, confirmed bool) error {
	if err := teamAgentPerson(ctx, confirmed); err != nil {
		return err
	}
	keeper, err := self.teamAgents()
	if err != nil {
		return err
	}
	inbox, filed, err := keeper.filed()
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(filed, func(request *StoredApprovalRequest) bool { return request.ApprovalId() == requestId }) {
		return ErrTeamAgentGone
	}
	if status, err := inbox.Status(requestId); err != nil || status.State != ApprovalStatusPending {
		return errors.Join(ErrTeamAgentGone, err)
	}
	return inbox.Withdraw(Id{}, Id{}, requestId, true)
}

// Ends an access, whoever of the two it is: at the session's device what runs for the teammate stops with it, and an
// answer that waits is never sent.
func (self *Sidecar) EndTeamAgentAccess(ctx context.Context, args *TeamAgentEndArgs) error {
	if args == nil {
		return ErrTeamAgentGone
	}
	if err := teamAgentPerson(ctx, args.Confirmed); err != nil {
		return err
	}
	state, err := self.teamAgentsState(ctx)
	if err != nil {
		return err
	}
	grantId, err := hex.DecodeString(args.GrantKey)
	if err != nil || !slices.ContainsFunc(state.accesses(func(source, device Id) bool { return source == state.own || device == state.own }),
		func(access *teamAgentAccessGrant) bool { return bytes.Equal(access.grantId, grantId) }) {
		return ErrTeamAgentGone
	}
	act, err := self.newAct(SidecarActConfirmed)
	if err != nil {
		return err
	}
	if err := act.Add(bridge.SignedType_SIGNED_GRANT_REVOKE, &bridge.GrantRevoke{GrantId: grantId}); err != nil {
		return err
	}
	if self.asksInBrowser() {
		// a page's word is no proof that the person ended it: they confirm the sheet that says whose access ends
		act.keyed = true
		if self.signedActFacts(act.statements) == nil {
			return fmt.Errorf("%w: what would end can't be said", ErrSidecarActPresence)
		}
	}
	if _, err := act.Run(ctx, args.Check); err != nil {
		return fmt.Errorf("access to the session was not ended: %w", err)
	}
	self.tellTeamAgents()
	return nil
}
