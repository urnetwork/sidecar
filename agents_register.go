//go:build !ios_extension && !sidecar_http

// Registration (DESIGN-COMPUTE §20.5's steps 1 to 3, R-SKILL-2, R-SKILL-4; SKILL-M11-02): an agent's name, its card
// and its agent repo, at a session's start, through AgentsClient.Register:
//
//	agents    the member's agents repo, which the member's first device that runs the skill creates: an untagged
//	          consented device of the member, since the kind is owner-bound to its creator's member; any other sidecar
//	          answers ErrAgentsRepoAbsent until one has (§20.4), once it has read the newest configuration for it. A
//	          device that starts an agent in an enclave of the member's makes it first (OpenRepo)
//	          a repo that is still being made holds the registration: this device's until it stands, another's for
//	          AgentsRepoWait as many as AgentsRepoWaitCount times
//	1 name    the launch's (ur harness --agent, an app, the parent's agent_launch), else the harness config's default,
//	          else derived from the task's first words (DeriveAgentName); the person's me is never an agent's, so a
//	          registration asking for it takes me-2 (agents_me.go registers the person's)
//	2 card    cards/<name>.json by a create-only write (EvsPathWrite.IfVersion 0); a card that stands for another agent
//	          is taken, so it tries <name>-2, -3 up to SkillSettings.NameSuffixMax and the agent learns the name it
//	          got. The agent_id compared is this sidecar's for the candidate name, its label (Sidecar.ResolveAgentId),
//	          so two devices' agents racing one name each learn the name they got; a card that stands for this agent
//	          is its own, re-registered (un-retired where it had retired); one retired NameReuseAfter ago is taken
//	          over (§20.5's reuse)
//	3 repo    agent/<name>, kind agent, its RepoCreate filing the name's keyed label under the network's K_label
//	          (QD-1434), created when this agent_id's card names none, and the card rewritten to name it: one repo per
//	          durable agent_id, never per session (§20.14). A child agent_launch started in its
//	          parent's Harness gets none until its first agent_send (SKILL-M11-04), its card naming its parent, so
//	          its messages meanwhile land in its nearest ancestor's repo (AgentsClient.AgentRepo). An agents' enclave
//	          creates its agents' repos too, its sponsor's, whose group a device of the sponsor forms (§16.6): the
//	          registration that files one waits for that, EnclaveRepoWait as many as EnclaveRepoWaitCount times, and
//	          with no device awake the agent works without its repo, which a later registration, agent_register or
//	          send goes on with.
//	          Any other tagged sidecar, which no RepoCreate of the kind takes, is left without one
//
// §20.5's step 4, the leases on agents:inbox/ and agent/<name>:inbox/, is SKILL-M11-05's (delivery).
//
// On the compute legs. Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
)

// What a registration asks.
type AgentRegisterArgs struct {
	// The launch's name, "" for none.
	Name string
	// The harness config's default name, "" for none.
	DefaultName string
	// The task, whose first words name an agent neither of the above names.
	Task string
	// The card's own fields: the harness and its version, the model's canonical name, and the writer's word for where
	// it runs.
	Harness string
	Model   string
	Host    string
	// The agent that launched this one, "" for none.
	Parent string
	// agent_launch started it in its parent's Harness: it gets no repo of its own until its first agent_send.
	ChildOfHarness bool
	// The session's program (DESIGN-COMPUTE §29.5), which the card names; zero for none, as an external harness's
	// agent through the gateway or MCP has.
	Program Id
	// A schedule of Program's started the session. Its agent then has a card, a repo and budgets of its own: a name that
	// stands for another program's agent is taken, though this sidecar gave it.
	Scheduled bool
	// Takes a name for the agent before its card is read, false for one it can't have though this sidecar gave it: an agent
	// that was given no name, or stands for a subagent on another device, shares no card or status with an open one
	// (harness_agent_name.go). Nil takes any.
	TakeName func(name AgentName) bool
	// The agent that began under Name before it was registered (registerHere), zero for any other. Refused once this device ended it.
	lateAgentId Id
	// Files the RepoCreates of the member's agents repo and the agent's own (EvsCreateRepoArgs.FileStatement): what a
	// person's confirmed command brings. Nil leaves them to the evs client, a daemon's filing these two alone unasked.
	FileStatement EvsFileStatementFunction
}

// What a registration got.
type AgentRegistration struct {
	// The name the agent got, which may carry a suffix.
	Name    AgentName
	AgentId Id
	// The card as written or as it stood, and the card path's newest version then, the next write's base.
	Card        *AgentCard
	CardVersion uint64
	// The member's agents repo, and where messages to the agent land: its own repo, or its nearest ancestor's.
	AgentsRepoId Id
	InboxRepoId  Id
	// Whether this registration created the card, rather than finding this agent's own.
	Created bool
}

// The name that Register would try first and the agent that this device keeps for it, by what the device holds itself: asks nobody, and
// writes nothing. Whether another device's agent has the name is Register's to find out.
func (self *AgentsClient) registerHere(args *AgentRegisterArgs) (AgentName, Id, error) {
	if args == nil || self.args.AgentId == nil {
		return "", Id{}, fmt.Errorf("%w: a registration's args", errInvalidSettings)
	}
	if _, err := self.place(); err != nil {
		return "", Id{}, err
	}
	name, err := self.registerBaseName(args)
	if err != nil {
		return "", Id{}, err
	}
	base := name
	for suffix := 1; name == AgentNameMe || args.TakeName != nil && !args.TakeName(name); {
		if suffix += 1; max(self.settings.NameSuffixMax, 2) < suffix {
			return "", Id{}, fmt.Errorf("%w: %s and its suffixes to %d", ErrAgentNameTaken, base, self.settings.NameSuffixMax)
		}
		name = AgentNameWithSuffix(base, suffix, self.settings)
	}
	agentId, err := self.args.AgentId(string(name))
	return name, agentId, err
}

// The first name registration tries: the launch's, else the harness config's, else the task's (step 1). A name given
// that is out of the grammar is refused, never rewritten.
func (self *AgentsClient) registerBaseName(args *AgentRegisterArgs) (AgentName, error) {
	for _, given := range []string{args.Name, args.DefaultName} {
		if given == "" {
			continue
		}
		return ParseAgentName(given, self.settings)
	}
	return DeriveAgentName(args.Task, self.settings), nil
}

// The member's agents repo, created where none stands by this sidecar when it is an untagged consented device of the
// member (§20.4), the state's first one in log order taken where another device's creation landed first. The state names
// a repo from its RepoCreate, before its group forms and while no one can read it, so a call beside this device's own
// creation waits for that to end.
func (self *AgentsClient) ensureAgentsRepo(ctx context.Context, place *agentsPlace, statements EvsFileStatementFunction) error {
	if err := self.agentsRepoLock.LockWithin(ctx); err != nil {
		return err
	}
	defer self.agentsRepoLock.Unlock()
	if place.agentsRepo != nil {
		return nil
	}
	if made, err := self.place(); err == nil && made.agentsRepo != nil {
		// the creation this call waited for
		*place = *made
		return nil
	}
	if self.args.CreateRepo == nil || !place.authority.UntaggedConsented(place.sidecarId, place.memberId) {
		return ErrAgentsRepoAbsent
	}
	memberId := place.memberId
	createdId, err := self.args.CreateRepo(ctx, &EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_AGENTS, OwnerMemberId: &memberId, FileStatement: statements})
	if err != nil {
		return fmt.Errorf("agents: the member's agents repo: %w", err)
	}
	place.agentsRepoId = createdId
	if authority, err := self.args.Authority(); err == nil {
		if first, found := authority.AgentsRepo(memberId); found {
			place.authority, place.agentsRepoId = authority, first
		}
	}
	place.agentsRepo = self.args.Repo(place.agentsRepoId)
	if place.agentsRepo == nil {
		return ErrAgentsUnavailable
	}
	return nil
}

// Makes the member's agents repo where none stands yet: what a device does before it starts an agent in an enclave of the
// member's, which reads and writes the repo and can't make it (§20.4).
func (self *AgentsClient) OpenRepo(ctx context.Context) error {
	place, err := self.place()
	if err != nil {
		return err
	}
	return self.ensureAgentsRepo(ctx, place, nil)
}

// §20.5's steps 1 to 3: see the file header. Writes nothing while the feature is off (ErrAgentReposOff).
func (self *AgentsClient) Register(ctx context.Context, args *AgentRegisterArgs) (*AgentRegistration, error) {
	if args == nil || self.args.AgentId == nil {
		return nil, fmt.Errorf("%w: a registration's args", errInvalidSettings)
	}
	place, err := self.place()
	if err != nil {
		return nil, err
	}
	base, err := self.registerBaseName(args)
	if err != nil {
		return nil, err
	}
	if args.lateAgentId != (Id{}) {
		// the device keeps an agent's id for its name until the agent is ended here
		if agentId, err := self.args.AgentId(string(base)); err != nil {
			return nil, err
		} else if agentId != args.lateAgentId {
			return nil, errAgentCardEnded
		}
	}
	var parent AgentName
	if args.Parent != "" {
		if parent, err = ParseAgentName(args.Parent, self.settings); err != nil {
			return nil, err
		}
	}
	err = self.ensureAgentsRepo(ctx, place, args.FileStatement)
	var readErr error
	for range max(self.settings.CardWriteAttemptCount, 1) {
		if !errors.Is(err, ErrAgentsRepoAbsent) || self.args.teamCatchUp == nil || ctx.Err() != nil {
			break
		}
		// a device of the member may have made it a moment ago, to start this very agent. Only a configuration that was
		// read to its end says there is none, so a read that failed is made again
		readErr = self.args.teamCatchUp(ctx)
		if place, err = self.place(); err == nil {
			err = self.ensureAgentsRepo(ctx, place, args.FileStatement)
		}
		if readErr == nil {
			break
		}
	}
	if err != nil {
		// where the read got no answer, that is why
		return nil, errors.Join(err, readErr)
	}
	registration, err := self.claimNameSettled(ctx, place, base, args.Scheduled, args.TakeName, func(name AgentName, agentId Id) *AgentCard {
		return &AgentCard{
			Name: name, AgentId: agentId, SidecarId: place.sidecarId, Host: args.Host, Harness: args.Harness,
			Model: args.Model, Started: self.clock.Now(), Parent: parent, Program: args.Program,
		}
	})
	if err != nil {
		return nil, err
	}
	if registration.Card.AgentRepo == (Id{}) && !args.ChildOfHarness {
		if err := self.ensureAgentRepo(ctx, place, registration, args.FileStatement); err != nil {
			return nil, err
		}
	}
	registration.AgentsRepoId = place.agentsRepoId
	registration.InboxRepoId = registration.Card.AgentRepo
	if registration.InboxRepoId == (Id{}) {
		// a child with no repo yet: its nearest ancestor's, where one stands; none leaves it zero. Its own card, which
		// this registration wrote or read, names none
		if place, err := self.placeWithRepo(); err == nil {
			if repoId, err := self.parentRepo(ctx, place, registration.Card.Parent); err == nil {
				registration.InboxRepoId = repoId
			}
		}
	}
	return registration, nil
}

// AgentRepo of a child's parent, whose card is kept from one registration to the next: a run that starts hundreds of
// helpers registers them one after another, all of one parent, and read its card anew for each. A registration beside
// another reads the card for itself.
func (self *AgentsClient) parentRepo(ctx context.Context, place *agentsPlace, parent AgentName) (Id, error) {
	readCard := self.cardReader(ctx, place)
	select {
	case self.parentCardsToken <- struct{}{}:
		defer func() { <-self.parentCardsToken }()
		readCard = self.parentCards.cardReader(ctx, place)
	default:
	}
	return self.agentRepoRead(place, parent, readCard)
}

// claimName, read again while another device of the member still forms the group of the agents repo it just made
// (connectionRepoUnsettled), AgentsRepoWaitCount times AgentsRepoWait: a program due as the member's first agent starts
// would else end before its first model call.
func (self *AgentsClient) claimNameSettled(ctx context.Context, place *agentsPlace, base AgentName, scheduled bool,
	takeName func(name AgentName) bool, newCard func(name AgentName, agentId Id) *AgentCard) (*AgentRegistration, error) {
	for waitCount := 0; ; waitCount += 1 {
		registration, err := self.claimName(ctx, place, base, scheduled, takeName, newCard)
		if err == nil || !connectionRepoUnsettled(err) || self.settings.AgentsRepoWaitCount <= waitCount {
			return registration, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-self.clock.After(self.settings.AgentsRepoWait):
		}
	}
}

// Step 2: the first of base, base-2, ... up to NameSuffixMax that is free or this agent's own, its card written by
// newCard for a name and the agent_id this sidecar keeps for it. The person's me is skipped. scheduled and takeName are
// AgentRegisterArgs.Scheduled and TakeName.
func (self *AgentsClient) claimName(ctx context.Context, place *agentsPlace, base AgentName, scheduled bool,
	takeName func(name AgentName) bool, newCard func(name AgentName, agentId Id) *AgentCard) (*AgentRegistration, error) {
	for suffix := 1; suffix <= max(self.settings.NameSuffixMax, 1); suffix += 1 {
		name := base
		if 1 < suffix {
			name = AgentNameWithSuffix(base, suffix, self.settings)
		}
		if name == AgentNameMe || takeName != nil && !takeName(name) {
			continue
		}
		registration, taken, err := self.claimOne(ctx, place, name, scheduled, newCard)
		if err != nil {
			return nil, err
		}
		if !taken {
			return registration, nil
		}
	}
	return nil, fmt.Errorf("%w: %s and its suffixes to %d", ErrAgentNameTaken, base, self.settings.NameSuffixMax)
}

// One candidate name: the registration where it is free or this agent's own, else taken. A write another landed
// before reads the path again, up to CardWriteAttemptCount tries in all, then takes the name as taken.
func (self *AgentsClient) claimOne(ctx context.Context, place *agentsPlace, name AgentName, scheduled bool,
	newCard func(name AgentName, agentId Id) *AgentCard) (*AgentRegistration, bool, error) {
	agentId, err := self.args.AgentId(string(name))
	if err != nil {
		return nil, false, err
	}
	for range max(self.settings.CardWriteAttemptCount, 1) {
		read, err := self.readCard(ctx, place, name)
		if err != nil {
			return nil, false, err
		}
		now := self.clock.Now()
		card := newCard(name, agentId)
		created := true
		switch standing := read.Card; {
		case standing == nil:
		case scheduled && standing.AgentId == agentId && standing.Program != card.Program && !standing.IsRetired():
			// two programs whose definitions name an agent alike would take turns on one card
			return nil, true, nil
		case standing.AgentId == agentId && standing.SidecarId == place.sidecarId:
			// The repo and start belong to the durable agent. A new registration
			// must not inherit a previous session's program from the same label.
			created = false
			card.AgentRepo, card.Started = standing.AgentRepo, standing.Started
			if !standing.IsRetired() && standing.Harness == card.Harness && standing.Model == card.Model && standing.Host == card.Host &&
				standing.Parent == card.Parent && standing.Program == card.Program {
				return &AgentRegistration{Name: name, AgentId: agentId, Card: standing, CardVersion: read.Newest}, false, nil
			}
		case self.reusable(standing, now):
			// a retired card past its reuse: another agent takes the name
		default:
			return nil, true, nil
		}
		version, err := self.writeCard(ctx, place, card, read.Newest)
		if agentsWriteConflict(err) {
			continue
		}
		if err != nil {
			return nil, false, err
		}
		return &AgentRegistration{Name: name, AgentId: agentId, Card: card, CardVersion: version, Created: created}, false, nil
	}
	return nil, true, nil
}

// Goes on with the repo of name, an agent of this enclave that no parent started and whose registration found no device of
// its sponsor awake (§16.6): asked once, since that registration waited. Nothing for any other agent, whose own step
// makes its repo.
func (self *AgentsClient) resumeEnclaveRepo(ctx context.Context, name AgentName) error {
	place, err := self.placeWithRepo()
	if err != nil {
		return err
	}
	if !agentsOwnEnclave(place.authority, place.memberId, place.sidecarId) {
		return nil
	}
	read, err := self.ownCard(ctx, place, name)
	if err != nil {
		return err
	}
	card := read.Card
	if card.AgentRepo != (Id{}) || card.Parent != "" {
		return nil
	}
	return self.ensureAgentRepo(ctx, place, &AgentRegistration{Name: card.Name, AgentId: card.AgentId, Card: card, CardVersion: read.Newest}, nil)
}

// Step 3: the agent's own repo, created and named on its card, where this sidecar may create one: an untagged consented
// device of the member, or an incarnation of the member's own agents' enclave, which makes its agents' repos as the
// member's device it is (§11.4, §16.6, CO-43; agents_enclave.go), its agent left with none while the network's log
// refuses the create or no device has formed the repo's group. Any other tagged sidecar's agent is left with none.
func (self *AgentsClient) ensureAgentRepo(ctx context.Context, place *agentsPlace, registration *AgentRegistration,
	statements EvsFileStatementFunction) error {
	enclave := !place.authority.UntaggedConsented(place.sidecarId, place.memberId)
	if self.args.CreateRepo == nil || enclave && !agentsOwnEnclave(place.authority, place.memberId, place.sidecarId) {
		return nil
	}
	labelMac, err := self.agentRepoLabelMac(ctx, registration.Name)
	if err != nil {
		return fmt.Errorf("agents: %s's agent repo label: %w", registration.Name, err)
	}
	memberId := place.memberId
	create := &EvsCreateRepoArgs{Kind: protocol.RepoKind_REPO_KIND_AGENT, OwnerMemberId: &memberId, LabelMac: labelMac, FileStatement: statements}
	if enclave {
		waitCount := self.settings.EnclaveRepoWaitCount
		if filedRepoId, found := place.authority.EnclaveAgentRepo(place.sidecarId, labelMac); found {
			// the repo an earlier registration made and left keying, whose wait is over: asked once, never filed again
			create.ResumeRepoId, waitCount = &filedRepoId, 0
		}
		create.FormWait, create.FormWaitCount = self.settings.EnclaveRepoWait, &waitCount
	}
	repoId, err := self.args.CreateRepo(ctx, create)
	if enclave && (configStatementRefused(err) || errors.Is(err, ErrEvsRepoKeying) || errors.Is(err, ErrEvsNoStatementPoster) || IsEvsRepoPlaced(err)) {
		// the network's log refuses the create (AclState.checkRepoCreate), or this daemon does not file it
		// (Sidecar.fileEnclaveAgentRepo), no device of the sponsor is awake to form the group, or another creator holds
		// the id: the agent works without a repo and asks again at its next registration or send
		return nil
	}
	if err != nil {
		return fmt.Errorf("agents: %s's agent repo: %w", registration.Name, err)
	}
	for range max(self.settings.CardWriteAttemptCount, 1) {
		card := *registration.Card
		card.AgentRepo = repoId
		version, err := self.writeCard(ctx, place, &card, registration.CardVersion)
		if agentsWriteConflict(err) {
			read, readErr := self.readCard(ctx, place, registration.Name)
			if readErr != nil {
				return readErr
			}
			if read.Card == nil || !agentCardSameAgent(read.Card, registration.Card) || read.Card.Program != registration.Card.Program {
				return fmt.Errorf("%w: %s moved while its repo was made", ErrAgentsNotWriter, registration.Name)
			}
			registration.Card, registration.CardVersion = read.Card, read.Newest
			continue
		}
		if err != nil {
			return err
		}
		registration.Card, registration.CardVersion = &card, version
		return nil
	}
	return fmt.Errorf("%w: %s kept moving", ErrAgentsNotWriter, registration.Name)
}
