//go:build !ios_extension && !sidecar_http

// AgentsClient (DESIGN-COMPUTE §20.4, §20.5; SKILL-M11-02): one hosted network's agents, on its member's agents repo,
// one a member, and each agent's own agent repo. It reads cards held to their writers (agents_reader.go), registers
// agents and the person's me (agents_register.go, agents_me.go) and retires cards, and is what the Harness's agent_*
// tools, ur agents and the sdk's Agents() build on (SKILL-M11-07, SKILL-M11-08): every surface asks it, never the repo.
//
//	feature   nothing reads or writes while the network's agent_repos feature is off: registration answers
//	          ErrAgentReposOff, wrapping the prompt's AuthFeatureRequiredError, which names who can turn it on (the bot
//	          tab's first run, ur admin settings --feature agent_repos), and writes nothing
//	host      a card's host is the writer's word: a view shows the client name the config gives the card's sidecar_id
//	          (AgentCardView.Host), or for a me card none
//	component one per hosted network, built through registerComputeComponent from this file, so sidecar.go is not
//	          edited: Sidecar.AgentsClient answers it, on the Sidecar's evs client, verified state and keychain
//
// On the compute legs. Safe for concurrent use: each call reads the state and the repo anew.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The component's name, and its directory and seal class in the device's sealed store.
const (
	agentsComponentName = "agents"
	agentsStoreName     = "agents"
)

var (
	// The network's agent_repos feature is off: nothing was read or written. Wraps the prompt's
	// *AuthFeatureRequiredError, which names the Owners and Admins who can turn it on.
	ErrAgentReposOff = errors.New("agents: the network's agent_repos feature is off")
	// No verified state, no identity or no evs client yet: nothing was read or written.
	ErrAgentsUnavailable = errors.New("agents: no verified state, identity or evs client")
	// The member has no agents repo, and this sidecar may not create it: only an untagged consented device of the
	// member does (§20.4).
	ErrAgentsRepoAbsent = errors.New("agents: the member has no agents repo yet")
	// Every name registration tried was another agent's: the launch's, the harness config's or the derived one, and
	// each suffix up to SkillSettings.NameSuffixMax.
	ErrAgentNameTaken = errors.New("agents: every name tried is another agent's")
	// No standing card at the name.
	ErrAgentCardAbsent = errors.New("agents: no card at that name")
	// The act is not this sidecar's to make: another sidecar's card, or a me card on a device that is no untagged
	// consented device of its member.
	ErrAgentsNotWriter = errors.New("agents: this sidecar does not write that card")
)

// What a client runs on, each seam a function so a test supplies its own.
type AgentsClientArgs struct {
	// This sidecar's id; an error, before it has one, reads and writes nothing.
	Self func() (Id, error)
	// The judgments at the newest verified state; an error reads and writes nothing.
	Authority func() (AgentsAuthority, error)
	// The repo's calls by its id: EvsClient.Repo's. Nil, or nil for a repo, reads and writes nothing.
	Repo func(repoId Id) AgentsRepoAccess
	// The repo as a model on this device may read it (DESIGN-COMPUTE §7.8, Q-HARN-10): in an enclave that reaches out,
	// without the versions held for the sponsor's release (Sidecar.HeldAgentRepo). Nil, or nil for a repo, where nothing
	// is ever held.
	ModelRepo func(repoId Id) AgentsRepoAccess
	// Creates an agents or agent repo bound to its creator's member: EvsClient.CreateRepo's, answering its id.
	CreateRepo func(ctx context.Context, args *EvsCreateRepoArgs) (Id, error)
	// The network's agent repo label key (EvsClient.AgentRepoLabelKey, QD-1434): what an agent repo's RepoCreate files
	// its name's keyed label under and a reader checks one by. Nil creates no agent repo and verifies no label.
	LabelKey func(ctx context.Context) (*AgentRepoLabelKey, error)
	// The agent_id this sidecar keeps for a label (Sidecar.ResolveAgentId): an agent's name is its label (§20.5).
	AgentId func(label string) (Id, error)
	// Whether AgentRevoke tombstoned an agent's subkey on this sidecar (Sidecar.AgentRevoked): its card retires.
	AgentRevoked func(agentId Id) (bool, error)
	// This device's clock against api's (Sidecar.DeviceClockSkew), beside the measure a daemon installs for its process,
	// which an app has none of: no card retires for idleness while either is wrong. Nil measures nothing.
	ClockSkew func() DeviceClockSkew
	// The client name the config gives a sidecar, "" for none (§7.7): a view's host.
	HostName func(sidecarId Id) string
	// Nil where the network's agent_repos feature is on; else the prompt's *AuthFeatureRequiredError
	// (Sidecar.CheckAuthFeature). Nil reads every network's as on, which only a test does.
	FeatureCheck func() error
	// record_alarm's one sink (RecordAlarm): a card version passed over. Nil drops it.
	Alarm func(alarm *RecordAlarm)
	// Nil is the system clock.
	Clock Clock
	// Nil is DefaultSkillSettings.
	Settings *SkillSettings
	// The model names' grammar a stub holds a card's model to (§6.3, agents_stub.go). Nil is DefaultInferSettings.
	InferSettings *InferSettings
	// The device's sealed store, read at each use, which holds the outbox of messages composed and not yet landed
	// (agents_outbox.go). Nil, or an error, sends no message.
	Store func() (SidecarStore, error)
	// Runs item once this device may work and its client is there, in a context that also ends as the app is paused, and
	// answers false once ctx has ended: the client's own rounds, which nobody waits for (Sidecar.agentsWork). Nil runs it
	// at once.
	work func(ctx context.Context, item func(ctx context.Context)) bool
	// The store this device's clients use now (Sidecar.RefreshCurrentStore): on a Community island the skill's answers
	// name it (agents_list.go's AgentsIsland, D-SKILL-13). Nil answers as a hosted store does.
	CurrentStore func() StorageStoreRef
	// Team provisioning uses the existing tier and follower and reports field-free support events.
	teamTier    func(ctx context.Context) (bool, error)
	teamCatchUp func(ctx context.Context) error
	teamChanges func(notify func()) (unsubscribe func())
	teamLog     SupportLogWriter
}

// One network's agents: see the file header.
type AgentsClient struct {
	args     *AgentsClientArgs
	settings *SkillSettings
	clock    Clock

	// how far the versions of its repos' paths were read (agents_walk.go)
	walks *agentsWalks

	stateLock      sync.Mutex
	alarmedPushIds map[Id]bool
	// What this device last failed to read beside what it could (unreadTooLong).
	unread map[agentsUnreadKey]*agentsUnread
	// One ephemeral, session-bound proof slot per active receiving management connection.
	managementDeposits map[*agentsManagementDeposit]bool
	// held across a taken record's read and rewrite in the sealed store (agents_deliver.go), never with stateLock
	takenLock sync.Mutex
	// The inbox messages handed to open runs and not taken yet (agents_inbox_receipt.go). Protected by takenLock.
	inboxReceipts map[agentInboxReceiptKey]*agentInboxReceipt
	// The person's callbacks in flight and the accepted messages whose seen records need a retry. Protected by takenLock.
	personMessageClaims map[agentsPersonMessageKey]*agentsPersonMessageClaim
	// held while this device makes the member's agents repo, so that a registration beside the first waits for its group
	agentsRepoLock gkmFlowLock
	// Serializes Team inbox provision and resume on this device, and protects teamInboxReady.
	teamInboxToken chan struct{}
	teamInboxReady Id
	// Held by the registration that reads a child's parent through parentCards (parentRepo).
	parentCardsToken chan struct{}
	parentCards      *agentCardsKept
	// The messages a call is landing now, which the outbox's flush leaves to it (agents_outbox.go). Protected by stateLock.
	outboxLanding map[AgentMessageId]int
	// The outbox's entries whose messages landed and the device's store would not drop, which the flush drops and never
	// writes again. Protected by stateLock.
	outboxUndropped map[string]bool
	// Has runOutbox flush: a message was left in the outbox, or the device can reach its repos now.
	outboxWake chan struct{}
	// Has runOutbox end its wait: another message landed, so the device reaches its stores again.
	outboxAnswered chan struct{}
	// Has runRetire make a pass (agents_retire.go).
	retireWake chan struct{}
	// The last pass failed or found no agents, so a change of the network has it made again.
	retireOwed atomic.Bool
	// Held by the status write that reads its agent's card through statusCards (statusCard).
	statusCardsToken chan struct{}
	statusCards      *agentCardsKept
}

// A client over args: Self, Authority and Repo are required.
func NewAgentsClient(args *AgentsClientArgs) (*AgentsClient, error) {
	if args == nil || args.Self == nil || args.Authority == nil || args.Repo == nil {
		return nil, fmt.Errorf("%w: agents client args", errInvalidSettings)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultSkillSettings()
	}
	clock := settings.clock
	if clock == nil {
		clock = args.Clock
	}
	if clock == nil {
		clock = RealClock{}
	}
	client := &AgentsClient{args: args, settings: settings, clock: clock, walks: newAgentsWalks(), alarmedPushIds: map[Id]bool{},
		unread: map[agentsUnreadKey]*agentsUnread{}, teamInboxToken: make(chan struct{}, 1), parentCardsToken: make(chan struct{}, 1),
		outboxLanding: map[AgentMessageId]int{}, outboxUndropped: map[string]bool{}, outboxWake: make(chan struct{}, 1),
		outboxAnswered: make(chan struct{}, 1), retireWake: make(chan struct{}, 1)}
	client.parentCards = newAgentCardsKept(client)
	client.statusCards, client.statusCardsToken = newAgentCardsKept(client), make(chan struct{}, 1)
	client.statusCards.lasting = true
	return client, nil
}

// Registers the client on every Sidecar of a compute leg. Its upkeep (agents_upkeep.go) lands what its outbox still holds
// and retires what ended, once the network's authority is installed, the first time after a start that the store opens
// and the repos are reached. An agent's registration that ends has its card retire at once.
func init() {
	registerComputeComponent(agentsComponentName, newSidecarAgents, nil)
	registerSidecarEntryListener(func(sidecar *Sidecar, entry *SidecarAuthorityEntry) {
		if entry != nil {
			return
		}
		if client, err := sidecar.AgentsClient(); err == nil {
			client.wakeOutbox()
			client.wakeRetire()
		}
	})
	registerSidecarAgentRevokeListener(func(sidecar *Sidecar) {
		if client, err := sidecar.AgentsClient(); err == nil {
			client.wakeRetire()
		}
	})
}

// The client on sidecar: its evs client, verified state, keychain's agent registrations and config names, each read
// at use, since a Sidecar enrolls after it starts.
func newSidecarAgents(sidecar *Sidecar) (*AgentsClient, error) {
	return NewAgentsClient(&AgentsClientArgs{
		Self: func() (Id, error) {
			identity := sidecar.Identity()
			if identity == nil {
				return Id{}, ErrSidecarNoIdentity
			}
			return identity.SidecarId, nil
		},
		Authority: func() (AgentsAuthority, error) {
			state, err := sidecar.configState()
			if err != nil {
				return nil, err
			}
			return NewAgentsAuthority(state)
		},
		Repo: func(repoId Id) AgentsRepoAccess {
			client := sidecar.EvsClient()
			if client == nil {
				return nil
			}
			return client.Repo(repoId)
		},
		ModelRepo: func(repoId Id) AgentsRepoAccess {
			client := sidecar.EvsClient()
			if client == nil {
				return nil
			}
			if held := sidecar.HeldAgentRepo(client.Repo(repoId)); held != nil {
				return held
			}
			return nil
		},
		CreateRepo: func(ctx context.Context, args *EvsCreateRepoArgs) (Id, error) {
			client := sidecar.EvsClient()
			if client == nil {
				return Id{}, ErrAgentsUnavailable
			}
			if args.FileStatement == nil && sidecar.standsAsAgentsEnclave() {
				// an enclave files its own agents' RepoCreate and nothing else unasked (enclave_agent_repo.go)
				enclaveArgs := *args
				enclaveArgs.FileStatement = sidecar.fileEnclaveAgentRepo
				args = &enclaveArgs
			}
			repo, err := client.CreateRepo(ctx, args)
			if repo == nil {
				return Id{}, err
			}
			return repo.RepoId(), err
		},
		LabelKey: func(ctx context.Context) (*AgentRepoLabelKey, error) {
			client := sidecar.EvsClient()
			if client == nil {
				return nil, ErrAgentsUnavailable
			}
			return client.AgentRepoLabelKey(ctx)
		},
		AgentId:      sidecar.ResolveAgentId,
		AgentRevoked: sidecar.AgentRevoked,
		ClockSkew:    sidecar.DeviceClockSkew,
		HostName:     agentsHostNames(sidecar),
		FeatureCheck: func() error {
			return sidecar.CheckAuthFeature(AuthFeatureAgentRepos)
		},
		Alarm: func(alarm *RecordAlarm) {
			logId := alarm.LogId
			sidecar.emitEvent(SidecarEvent{Kind: SidecarEventRecordAlarm, RepoId: &logId, SidecarId: alarm.SidecarId, RecordAlarm: alarm.Reason})
		},
		Clock:         sidecar.settings.Clock,
		Settings:      sidecar.settings.Skill,
		InferSettings: sidecar.settings.Infer,
		Store: func() (SidecarStore, error) {
			return sidecar.LocalStore().Directory(agentsStoreName, agentsStoreName)
		},
		work:         sidecar.agentsWork,
		CurrentStore: sidecar.RefreshCurrentStore,
		teamTier:     sidecar.teamTier,
		teamCatchUp: func(ctx context.Context) error {
			authority, ok := sidecar.authority().(*ConfigAuthority)
			if !ok {
				return ErrAgentsUnavailable
			}
			return authority.CatchUp(ctx)
		},
		teamChanges: sidecar.watchAgentsTeamInbox,
		teamLog:     sidecar.settings.SupportLog,
	})
}

// This Sidecar's agents, or why it has none.
func (self *Sidecar) AgentsClient() (*AgentsClient, error) {
	return sidecarComputeComponent[AgentsClient](self, agentsComponentName)
}

// Whether AgentRevoke tombstoned agentId's subkey here: false for an agent with no record yet.
func (self *Sidecar) AgentRevoked(agentId Id) (bool, error) {
	if agentId == (Id{}) {
		return false, ErrAgentSubkeyArgs
	}
	self.agentSubkeyLock.Lock()
	defer self.agentSubkeyLock.Unlock()
	secrets, _, err := self.agentSubkeySecrets()
	if err != nil {
		return false, err
	}
	return sidecarAgentRevoked(secrets, agentId)
}

// What one call reads at: this sidecar, the judgments, its member, the member's agents repo and the network's Team
// inbox, zero where none stands.
type agentsPlace struct {
	sidecarId    Id
	authority    AgentsAuthority
	memberId     Id
	agentsRepoId Id
	agentsRepo   AgentsRepoAccess
	teamInboxId  Id
}

// The place a call reads at: ErrAgentReposOff while the feature is off, ErrAgentsUnavailable before a state, an
// identity or an evs client, ErrAgentsRepoAbsent where the member has no agents repo.
func (self *AgentsClient) place() (*agentsPlace, error) {
	if self.args.FeatureCheck != nil {
		if err := self.args.FeatureCheck(); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrAgentReposOff, err)
		}
	}
	sidecarId, err := self.args.Self()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAgentsUnavailable, err)
	}
	authority, err := self.args.Authority()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAgentsUnavailable, err)
	}
	if !authority.AgentReposOn() {
		return nil, fmt.Errorf("%w: %s is not on at this device's verified state", ErrAgentReposOff, AuthFeatureAgentRepos)
	}
	memberId, found := authority.MemberOf(sidecarId)
	if !found {
		return nil, fmt.Errorf("%w: the config gives this sidecar no member", ErrAgentsUnavailable)
	}
	place := &agentsPlace{sidecarId: sidecarId, authority: authority, memberId: memberId}
	if agentsRepoId, found := authority.AgentsRepo(memberId); found {
		place.agentsRepoId = agentsRepoId
		place.agentsRepo = self.args.Repo(agentsRepoId)
	}
	if teamInboxId, found := authority.TeamInbox(); found {
		place.teamInboxId = teamInboxId
	}
	return place, nil
}

// Moves place to the judgments that stand now, for what was just read: its read waited, where it had to, until this
// device's log reached the state its writer signed at (EvsVerifier.VerifyStatement), so a device, an agent or a repo
// newer than place is known by now, and at place's own state would be none of the network's. Answers whether the state
// is another than place's was.
func (self *AgentsClient) followState(place *agentsPlace) (bool, error) {
	authority, err := self.args.Authority()
	if err != nil {
		return false, fmt.Errorf("%w: %w", ErrAgentsUnavailable, err)
	}
	before, known := place.authority.(agentsStatedAuthority)
	now, stated := authority.(agentsStatedAuthority)
	place.authority = authority
	return known && stated && before.judgedState() != now.judgedState(), nil
}

// The keyed label an agent repo named name files (QD-1434), under the network's K_label: an error where this sidecar
// derives none, so no agent repo is created unlabeled.
func (self *AgentsClient) agentRepoLabelMac(ctx context.Context, name AgentName) ([]byte, error) {
	if self.args.LabelKey == nil {
		return nil, fmt.Errorf("%w: no agent repo label key", ErrAgentsUnavailable)
	}
	key, err := self.args.LabelKey(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAgentsUnavailable, err)
	}
	return key.Mac(name), nil
}

// Whether repoId is memberId's agent repo labeled agent/<name> (DESIGN-COMPUTE §20.7's check of to.repo and from.repo;
// QD-1434): a standing agent repo the log binds to memberId whose RepoCreate filed name's keyed label, recomputed under
// this sidecar's K_label. What SKILL-M13-01's reader asks before it takes another member's agent's name; within a member
// a card binds its name to its repo (§20.5). ErrAgentReposOff while the feature is off, ErrAgentsUnavailable where this
// sidecar derives no K_label, and false, nil for a repo that is not one. K_label derives from the config repo's K_ref,
// so a label verifies for the network's life (QD-1435).
func (self *AgentsClient) AgentRepoLabeled(ctx context.Context, memberId Id, name AgentName, repoId Id) (bool, error) {
	place, err := self.place()
	if err != nil {
		return false, err
	}
	if _, err := ParseAgentName(string(name), self.settings); err != nil {
		return false, err
	}
	labelMac, err := self.agentRepoLabelMac(ctx, name)
	if err != nil {
		return false, err
	}
	return place.authority.MemberAgentRepoLabeled(memberId, repoId, labelMac), nil
}

// The place, its agents repo required.
func (self *AgentsClient) placeWithRepo() (*agentsPlace, error) {
	place, err := self.place()
	if err != nil {
		return nil, err
	}
	if place.agentsRepo == nil {
		return nil, ErrAgentsRepoAbsent
	}
	return place, nil
}

// Raises record_alarm path_rule for a card version passed over, once a push.
func (self *AgentsClient) alarm(repoId Id, version *EvsHistoryVersion) {
	first := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.alarmedPushIds[version.PushId] {
			return false
		}
		self.alarmedPushIds[version.PushId] = true
		return true
	}()
	if !first || self.args.Alarm == nil {
		return
	}
	signerId := version.SignerSidecarId
	self.args.Alarm(&RecordAlarm{Reason: SidecarRecordAlarmPathRule, LogId: repoId, SidecarId: &signerId})
}

// A card as a reader takes it, at place, read on until it is judged (readWholeCard). Agents that start at once write
// their cards beside each other, and a read they overtook would end the start of the one that made it, so it is made
// again (evsReadAgain).
func (self *AgentsClient) readCard(ctx context.Context, place *agentsPlace, name AgentName) (*AgentCardRead, error) {
	return evsReadAgain(ctx, self.settings.CardReadAttemptCount, func() (*AgentCardRead, error) {
		return self.readCardFrom(ctx, place, evsLooked(ctx, place.agentsRepo), name)
	})
}

// readCard for a caller that reads many: one read of each, ErrAgentCardUnfinished where a card needs another.
func (self *AgentsClient) readListedCard(ctx context.Context, place *agentsPlace, name AgentName) (*AgentCardRead, error) {
	return self.readCardBy(ctx, place, evsLooked(ctx, place.agentsRepo), name, self.walks.readCard)
}

// readCard, of place's agents repo as repo reads it.
func (self *AgentsClient) readCardFrom(ctx context.Context, place *agentsPlace, repo AgentsRepoAccess, name AgentName) (*AgentCardRead, error) {
	return self.readCardBy(ctx, place, repo, name, self.walks.readWholeCard)
}

// The card at name as read judges it, and an alarm for each version it passed over, but those a removed device wrote of
// its own cards.
func (self *AgentsClient) readCardBy(ctx context.Context, place *agentsPlace, repo AgentsRepoAccess, name AgentName,
	read func(ctx context.Context, repo AgentsRepoAccess, repoId Id, judge *agentCardJudge, name AgentName) (*AgentCardRead, error)) (*AgentCardRead, error) {
	earlier := []*EvsHistoryVersion{}
	for {
		passedOver := []*EvsHistoryVersion{}
		judge := &agentCardJudge{authority: place.authority, memberId: place.memberId, settings: self.settings, alarm: func(version *EvsHistoryVersion) {
			passedOver = append(passedOver, version)
		}}
		card, err := read(ctx, repo, place.agentsRepoId, judge, name)
		for _, version := range earlier {
			// a walk tells of a version once, so one that the state before passed over is asked for again
			isPassedOver := card != nil && slices.Contains(card.PassedOver, version.Version) ||
				card == nil && !newAgentsSigner(place.authority, place.memberId, version.SignerSidecarId).hasSay()
			if isPassedOver && !slices.ContainsFunc(passedOver, func(other *EvsHistoryVersion) bool { return other.Version == version.Version }) {
				passedOver = append(passedOver, version)
			}
		}
		if 0 < len(passedOver) {
			// a device newer than place wrote as another's sidecar would: judged again where the log has moved since,
			// read whole or not, since an alarm names the device
			if moved, stateErr := self.followState(place); stateErr == nil && moved {
				earlier = passedOver
				continue
			}
		}
		for _, version := range passedOver {
			if !self.isFormerDevices(ctx, place, repo, card, name, version) {
				self.alarm(place.agentsRepoId, version)
			}
		}
		if err == nil || errors.Is(err, ErrAgentCardWithheld) {
			self.wasRead(agentsUnreadKey{repoId: place.agentsRepoId, name: name, what: agentsUnreadListedCard},
				agentsUnreadKey{repoId: place.agentsRepoId, name: name, what: agentsUnreadSenderCard})
		}
		return card, err
	}
}

// Whether version, which was passed over, is what a device since removed or lost wrote of name's card while it was the
// member's (agentCardFormerWriter). Its bytes are read for such a device alone; one that doesn't read is not.
func (self *AgentsClient) isFormerDevices(ctx context.Context, place *agentsPlace, repo AgentsRepoAccess, read *AgentCardRead, name AgentName,
	version *EvsHistoryVersion) bool {
	if version.Ignored || version.Removed || !place.authority.FormerDevice(version.SignerSidecarId, place.memberId, version.AuthPosition) {
		return false
	}
	buffer := &agentCardBuffer{maxByteCount: self.settings.CardMaxByteCount}
	if _, err := repo.ReadHead(ctx, &EvsReadArgs{Path: AgentCardPath(name), Version: version.Version}, buffer); err != nil {
		return false
	}
	card, err := ParseAgentCard(buffer.data, self.settings)
	if err != nil || card.Name != name {
		return false
	}
	current := (*AgentCard)(nil)
	if read != nil {
		current = read.Card
	}
	return agentCardFormerWriter(place.authority, place.memberId, current, card, version)
}

// How this client judges place's cards for a summary, each version passed over alarmed.
func (self *AgentsClient) cardJudge(place *agentsPlace) *agentCardJudge {
	return &agentCardJudge{authority: place.authority, memberId: place.memberId, settings: self.settings, alarm: func(version *EvsHistoryVersion) {
		self.alarm(place.agentsRepoId, version)
	}}
}

// What a store or gkm did not give while the reader had the rest of what it judges a message by. Each is counted for
// itself, since a store that comes back during a pass answers for a message after it failed the cards.
type agentsUnreadWhat int

const (
	// a card that a list of the cards names, others of which were read
	agentsUnreadListedCard agentsUnreadWhat = iota
	// the card of a message's sender
	agentsUnreadSenderCard
	// the key that confirms the repo of another member's sender
	agentsUnreadLabelKey
)

// One thing of the agents repo that this device failed to read: name's, or the repo's own where name is empty.
type agentsUnreadKey struct {
	repoId Id
	name   AgentName
	what   agentsUnreadWhat
}

// The first and the last of some reads that failed one after another.
type agentsUnread struct {
	first time.Time
	last  time.Time
	// a reader went on without what it did not get
	without bool
}

// Whether the read of key that just failed is to be waited for no more, since its reads have failed for
// SkillSettings.CardUnreadTimeout: the reader then goes on without, as beside a withheld card. So who fails one read for
// good hides no message, and holds up none of another sender's. A read its caller gave up says nothing of the store.
func (self *AgentsClient) unreadTooLong(ctx context.Context, key agentsUnreadKey) bool {
	if ctx.Err() != nil {
		return false
	}
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	unread := self.unread[key]
	if unread == nil || self.settings.CardUnreadTimeout+self.settings.WatchRetryWait < now.Sub(unread.last) {
		// nobody asked for it in between, so nothing says that it failed all the while
		unread = &agentsUnread{first: now}
		self.unread[key] = unread
	}
	unread.last = now
	unread.without = self.settings.CardUnreadTimeout <= now.Sub(unread.first)
	return unread.without
}

// What readers went on without at or after since, which no change of a repo announces once its store gives it again: a
// watch whose pass went on so reads again after WatchRetryWait, though nothing failed.
func (self *AgentsClient) goneWithout(since time.Time) []agentsUnreadKey {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	keys := []agentsUnreadKey{}
	for key, unread := range self.unread {
		if unread.without && !unread.last.Before(since) {
			keys = append(keys, key)
		}
	}
	return keys
}

// Whether readers still go on without key.
func (self *AgentsClient) isWithout(key agentsUnreadKey) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	unread := self.unread[key]
	return unread != nil && unread.without
}

// Ends the wait for keys, which were read.
func (self *AgentsClient) wasRead(keys ...agentsUnreadKey) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, key := range keys {
		delete(self.unread, key)
	}
}

// readCard at place for one pass: each name is read once, and the pass answers it again from that read.
func (self *AgentsClient) cardReader(ctx context.Context, place *agentsPlace) func(name AgentName) (*AgentCardRead, error) {
	return agentCardsOnce(func(name AgentName) (*AgentCardRead, error) {
		if place.agentsRepo == nil {
			return nil, ErrAgentsRepoAbsent
		}
		return self.readCard(ctx, place, name)
	})
}

// read, asked once for each name and answered again from that.
func agentCardsOnce(read func(name AgentName) (*AgentCardRead, error)) func(name AgentName) (*AgentCardRead, error) {
	type answer struct {
		read *AgentCardRead
		err  error
	}
	answers := map[AgentName]*answer{}
	return func(name AgentName) (*AgentCardRead, error) {
		held := answers[name]
		if held == nil {
			held = &answer{}
			held.read, held.err = read(name)
			answers[name] = held
		}
		return held.read, held.err
	}
}

// One card as a person's views and the agent_* tools show it.
type AgentCardView struct {
	*AgentCardRead
	// The client name the config gives the card's sidecar, "" for a me card and for a sidecar the config names none:
	// never the card's own host text (§20.6).
	Host string
}

// The view of a read.
func (self *AgentsClient) view(read *AgentCardRead) *AgentCardView {
	view := &AgentCardView{AgentCardRead: read}
	if read.Card != nil && !read.Card.Person() && self.args.HostName != nil {
		view.Host = self.args.HostName(read.Card.SidecarId)
	}
	return view
}

// The card at name in this member's agents repo, held to its writer: ErrAgentCardAbsent where none stands.
func (self *AgentsClient) Card(ctx context.Context, name AgentName) (*AgentCardView, error) {
	place, err := self.placeWithRepo()
	if err != nil {
		return nil, err
	}
	read, err := self.readCard(ctx, place, name)
	if err != nil {
		return nil, err
	}
	if read.Card == nil {
		return nil, fmt.Errorf("%w: %s", ErrAgentCardAbsent, name)
	}
	return self.view(read), nil
}

// Every card in this member's agents repo, by name, held to its writers: retired ones only where includeRetired, a path
// withheld left out, and one its store will not give (unreadTooLong), at most SkillSettings.CardListMaxCount names read.
// It is a list to show: a caller that acts on a card's absence asks cardsLeaving or everyCardRead, which read past that
// count and say which were left out.
func (self *AgentsClient) Cards(ctx context.Context, includeRetired bool) ([]*AgentCardView, error) {
	place, err := self.placeWithRepo()
	if err != nil {
		return nil, err
	}
	return self.cardsAt(ctx, place, includeRetired)
}

// Every card of the repo as Cards reads it, past what a list shows, and the cards it left out: what a caller does here
// rests on there being no other agent.
func (self *AgentsClient) cardsLeaving(ctx context.Context, includeRetired bool) ([]*AgentCardView, agentsCardsLeft, error) {
	place, err := self.placeWithRepo()
	if err != nil {
		return nil, nil, err
	}
	return self.everyCardRead(ctx, place, includeRetired, self.cardReader(ctx, place))
}

// cardsLeaving at place, each card as the pass's cardReader answers it.
func (self *AgentsClient) everyCardRead(ctx context.Context, place *agentsPlace, includeRetired bool,
	readCard func(name AgentName) (*AgentCardRead, error)) ([]*AgentCardView, agentsCardsLeft, error) {
	names, err := self.allCardNames(ctx, place)
	if err != nil {
		return nil, nil, err
	}
	slices.Sort(names)
	return self.cardsNamed(ctx, place, names, includeRetired, readCard)
}

// The cards a list went on without, by name: ErrAgentCardWithheld, or what their store failed with.
type agentsCardsLeft map[AgentName]error

// The first by name of those the store did not give, nil where it gave each or withheld it.
func (self agentsCardsLeft) unread() error {
	for _, name := range slices.Sorted(maps.Keys(self)) {
		if err := self[name]; !errors.Is(err, ErrAgentCardWithheld) {
			return fmt.Errorf("the card of %s: %w", name, err)
		}
	}
	return nil
}

// The verified cards in the member's repo selected by place.
func (self *AgentsClient) cardsAt(ctx context.Context, place *agentsPlace, includeRetired bool) ([]*AgentCardView, error) {
	names, err := self.cardNames(ctx, place)
	if err != nil {
		return nil, err
	}
	views, _, err := self.cardsNamed(ctx, place, names, includeRetired, self.cardReader(ctx, place))
	return views, err
}

// The cards at names, in their order, each as the pass's cardReader answers it, and those it left out.
func (self *AgentsClient) cardsNamed(ctx context.Context, place *agentsPlace, names []AgentName, includeRetired bool,
	readCard func(name AgentName) (*AgentCardRead, error)) ([]*AgentCardView, agentsCardsLeft, error) {
	views, left, answered, err := self.cardsGiven(ctx, names, includeRetired, readCard)
	if err != nil {
		return nil, nil, err
	}
	var firstErr error
	for _, name := range names {
		err := left[name]
		if err == nil || errors.Is(err, ErrAgentCardWithheld) {
			continue
		}
		if answered && self.unreadTooLong(ctx, agentsUnreadKey{repoId: place.agentsRepoId, name: name, what: agentsUnreadListedCard}) {
			// the store answers, but not for this card
			continue
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	if firstErr != nil {
		return nil, nil, firstErr
	}
	return views, left, nil
}

// The cards at names that their store gives now, in their order, those it does not by name, and whether it answered for
// any. An error is ctx's end alone.
func (self *AgentsClient) cardsGiven(ctx context.Context, names []AgentName, includeRetired bool,
	readCard func(name AgentName) (*AgentCardRead, error)) ([]*AgentCardView, agentsCardsLeft, bool, error) {
	views := []*AgentCardView{}
	left := agentsCardsLeft{}
	answered := false
	for _, name := range names {
		read, err := readCard(name)
		if err != nil {
			if errors.Is(err, ErrAgentCardWithheld) {
				answered = true
			} else if ctx.Err() != nil {
				return nil, nil, false, err
			}
			left[name] = err
			continue
		}
		answered = true
		if read.Card == nil || (read.Card.IsRetired() && !includeRetired) {
			continue
		}
		views = append(views, self.view(read))
	}
	return views, left, answered, nil
}

// The names cards/ holds, sorted: each file <name>.json whose name is one, at most CardListMaxCount.
func (self *AgentsClient) cardNames(ctx context.Context, place *agentsPlace) ([]AgentName, error) {
	names, err := self.allCardNames(ctx, place)
	if err != nil {
		return nil, err
	}
	names = names[:min(len(names), max(self.settings.CardListMaxCount, 1))]
	slices.Sort(names)
	return names, nil
}

// Every name cards/ holds, in the listing's order.
func (self *AgentsClient) allCardNames(ctx context.Context, place *agentsPlace) ([]AgentName, error) {
	listing, err := evsLooked(ctx, place.agentsRepo).List(ctx, &EvsReadArgs{Path: agentCardDirectory})
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	names := []AgentName{}
	for _, entry := range listing.Entries {
		fileName, isCard := strings.CutSuffix(string(entry.Name), agentCardFileSuffix)
		if !isCard {
			continue
		}
		name, err := ParseAgentName(fileName, self.settings)
		if err != nil {
			continue
		}
		names = append(names, name)
	}
	return names, nil
}

// Where a message to name lands (§20.5's step 3, §20.7's open row): the agent's own repo, or for a child with none yet
// its nearest ancestor's that has one, walking the cards' parents at most AncestorWalkMaxCount steps. ErrAgentCardAbsent where
// no card on the way stands or none of them has a repo the log binds to the member.
func (self *AgentsClient) AgentRepo(ctx context.Context, name AgentName) (Id, error) {
	place, err := self.placeWithRepo()
	if err != nil {
		return Id{}, err
	}
	return self.agentRepoRead(place, name, self.cardReader(ctx, place))
}

// AgentRepo at place, each card as the pass's cardReader answers it.
func (self *AgentsClient) agentRepoRead(place *agentsPlace, name AgentName, readCard func(name AgentName) (*AgentCardRead, error)) (Id, error) {
	visited := map[AgentName]bool{}
	for next := name; next != "" && !visited[next] && len(visited) <= self.settings.AncestorWalkMaxCount; {
		visited[next] = true
		read, err := readCard(next)
		if err != nil {
			return Id{}, err
		}
		if read.Card == nil {
			break
		}
		if repoId := read.Card.AgentRepo; repoId != (Id{}) && place.authority.MemberAgentRepo(place.memberId, repoId) {
			return repoId, nil
		}
		next = read.Card.Parent
	}
	return Id{}, fmt.Errorf("%w: %s has no agent repo, nor any ancestor", ErrAgentCardAbsent, name)
}

// Where the person's message to name lands, cardRepo the repo its standing card names: AgentRepo's, or the member's agents
// repo, addressed to the agent, where neither the card nor an ancestor's names one, as an enclave's agent's until a device
// of its sponsor has formed its repo's group (§16.6). The shared inbox holds messages to one agent as well (§20.7's to row), and
// every agent's watch reads it. An agent's own message is not sent there: only a broadcast's check lets a tainted run
// write where every agent reads (§7.8).
func (self *AgentsClient) personMessageRepo(ctx context.Context, place *agentsPlace, name AgentName, cardRepo Id) (Id, error) {
	repoId, err := self.AgentRepo(ctx, name)
	if errors.Is(err, ErrAgentCardAbsent) && cardRepo == (Id{}) && place.agentsRepoId != (Id{}) {
		return place.agentsRepoId, nil
	}
	return repoId, err
}

// Writes card at name over the version base, the read's newest (0 creates), as this sidecar: ErrEvsPathMoved or an
// *EvsPathConflictError where another write landed first.
func (self *AgentsClient) writeCard(ctx context.Context, place *agentsPlace, card *AgentCard, base uint64) (uint64, error) {
	data, err := EncodeAgentCard(card, self.settings)
	if err != nil {
		return 0, err
	}
	var result *EvsWritePathsResult
	for range max(self.settings.CardWriteAttemptCount, 1) {
		result, err = place.agentsRepo.WritePaths(ctx, &EvsWritePathsArgs{Writes: []*EvsPathWrite{{
			Path:      AgentCardPath(card.Name),
			Content:   bytes.NewReader(data),
			IfVersion: &base,
		}}})
		// The repo's other writers can move its index under every plan one write makes, as while many agents start at
		// once. Nothing was sent then, and nothing says that the card moved.
		if !errors.Is(err, errEvsIndexMoved) {
			break
		}
	}
	if err != nil {
		return 0, err
	}
	if result == nil || len(result.PathVersions) == 0 {
		return 0, fmt.Errorf("%w: a card's write answered no version", ErrAgentsUnavailable)
	}
	return result.PathVersions[0], nil
}

// Whether err is a write another landed before: the caller reads again.
func agentsWriteConflict(err error) bool {
	var conflict *EvsPathConflictError
	return errors.Is(err, ErrEvsPathMoved) || errors.As(err, &conflict)
}

// Whether evs refused a write of path over something beside it alone, such as a directory another writer began at the
// same moment (evs_write.go): that says nothing of path, and where nothing stands there the write may be made again.
func agentsWriteConflictBeside(err error, path string) bool {
	var conflict *EvsPathConflictError
	return errors.As(err, &conflict) && !slices.Contains(conflict.Paths, path)
}

// Retires the card at name (§20.5): its own writer's act, or for a card idle past SkillSettings.RetireAfterIdle any
// untagged consented device of the member's, setting retired and nothing else. ErrAgentsNotWriter for any other; a card
// already retired answers as it stands.
func (self *AgentsClient) Retire(ctx context.Context, name AgentName) (*AgentCardView, error) {
	place, err := self.placeWithRepo()
	if err != nil {
		return nil, err
	}
	return self.retireAt(ctx, place, name, func(read *AgentCardRead) error {
		if agentCardWriter(place.authority, place.memberId, read.Card, place.sidecarId) {
			return nil
		}
		idle, err := self.idle(ctx, place, read)
		if err != nil {
			return err
		}
		if !idle || !place.authority.UntaggedConsented(place.sidecarId, place.memberId) {
			return fmt.Errorf("%w: %s", ErrAgentsNotWriter, name)
		}
		return nil
	})
}

// Retires the card at name in place, setting retired and nothing else, where may passes the card as it reads now, asked
// again after each write another landed before.
func (self *AgentsClient) retireAt(ctx context.Context, place *agentsPlace, name AgentName, may func(read *AgentCardRead) error) (*AgentCardView, error) {
	for range max(self.settings.CardWriteAttemptCount, 1) {
		read, err := self.readCard(ctx, place, name)
		if err != nil {
			return nil, err
		}
		if read.Card == nil {
			return nil, fmt.Errorf("%w: %s", ErrAgentCardAbsent, name)
		}
		if read.Card.IsRetired() {
			return self.view(read), nil
		}
		if err := may(read); err != nil {
			return nil, err
		}
		retired := *read.Card
		retired.Retired = self.clock.Now()
		version, err := self.writeCard(ctx, place, &retired, read.Newest)
		if agentsWriteConflict(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		written := *read
		written.Card, written.Version, written.WriterSidecarId, written.Newest = &retired, version, place.sidecarId, version
		return self.view(&written), nil
	}
	return nil, fmt.Errorf("%w: %s kept moving", ErrAgentsNotWriter, name)
}

// The status path SKILL-M11-03's Harness writes for name (§20.4's layout), whose newest version says when the agent was
// last heard from.
func agentStatusPath(name AgentName) string {
	return "status/" + string(name) + agentCardFileSuffix
}

// Whether read's agent has written no status for SkillSettings.RetireAfterIdle: its status file's newest version, else
// its card's, older than that.
func (self *AgentsClient) idle(ctx context.Context, place *agentsPlace, read *AgentCardRead) (bool, error) {
	last := read.Time
	if self.clock.Now().Sub(last) < self.settings.RetireAfterIdle {
		// the card itself is newer than that, whatever its status
		return false, nil
	}
	history, err := place.agentsRepo.History(ctx, &EvsReadArgs{Path: agentStatusPath(read.Name), NewestLife: true})
	switch {
	case errors.Is(err, ErrEvsPathAbsent):
	case err != nil:
		return false, err
	case 0 < len(history.Versions) && history.Versions[0].Time.After(last):
		last = history.Versions[0].Time
	}
	return self.settings.RetireAfterIdle <= self.clock.Now().Sub(last), nil
}

// Every card that stands, past what a list shows, and those its store does not give now. A retirement judges each card
// alone, so it waits for none of the latter, as a list does until CardUnreadTimeout: its passes are RetireRetryWait apart,
// between which that wait begins anew, and one unread card would keep every ended agent's.
func (self *AgentsClient) cardsToRetire(ctx context.Context) ([]*AgentCardView, agentsCardsLeft, error) {
	place, err := self.placeWithRepo()
	if err != nil {
		return nil, nil, err
	}
	names, err := self.allCardNames(ctx, place)
	if err != nil {
		return nil, nil, err
	}
	slices.Sort(names)
	views, left, _, err := self.cardsGiven(ctx, names, false, self.cardReader(ctx, place))
	return views, left, err
}

// Retires every card this sidecar's agents hold whose subkey AgentRevoke tombstoned here (§20.5: read from the agent's
// record), however many cards a list shows, answering the names retired. One card's failure, its read's among them, holds
// none of the others: the error is the first.
func (self *AgentsClient) RetireRevoked(ctx context.Context) ([]AgentName, error) {
	if self.args.AgentRevoked == nil {
		return nil, nil
	}
	views, left, err := self.cardsToRetire(ctx)
	if err != nil {
		return nil, err
	}
	sidecarId, err := self.args.Self()
	if err != nil {
		return nil, err
	}
	retired := []AgentName{}
	var firstErr error
	for _, view := range views {
		card := view.Card
		if card.Person() || card.SidecarId != sidecarId {
			continue
		}
		if ctx.Err() != nil {
			return retired, ctx.Err()
		}
		revoked, err := self.args.AgentRevoked(card.AgentId)
		if err == nil && revoked {
			if _, err = self.Retire(ctx, card.Name); err == nil {
				retired = append(retired, card.Name)
			}
		}
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if firstErr == nil {
		// a card not given may be a revoked agent's
		firstErr = left.unread()
	}
	return retired, firstErr
}

// Retires every card idle past SkillSettings.RetireAfterIdle, from any untagged consented device of the member
// (§20.5), however many cards a list shows, answering the names retired; the person's me card is the member's and never
// idles out. One card's failure, its read's among them, holds none of the others: the error is the first.
func (self *AgentsClient) RetireIdle(ctx context.Context) ([]AgentName, error) {
	place, err := self.placeWithRepo()
	if err != nil {
		return nil, err
	}
	if !place.authority.UntaggedConsented(place.sidecarId, place.memberId) {
		return nil, ErrAgentsNotWriter
	}
	views, left, err := self.cardsToRetire(ctx)
	if err != nil {
		return nil, err
	}
	retired := []AgentName{}
	var firstErr error
	for _, view := range views {
		if ctx.Err() != nil {
			return retired, ctx.Err()
		}
		if view.Card.Person() {
			continue
		}
		idle, err := self.idle(ctx, place, view.AgentCardRead)
		if err == nil && idle {
			if _, err = self.retireAt(ctx, place, view.Card.Name, self.stillIdle(ctx, place)); err == nil {
				retired = append(retired, view.Card.Name)
			}
		}
		if err != nil && !errors.Is(err, errAgentCardLive) && firstErr == nil {
			firstErr = err
		}
	}
	if firstErr == nil {
		// a card not given may be an idle agent's
		firstErr = left.unread()
	}
	return retired, firstErr
}

// The card was written, or its agent heard from, since it was found idle.
var errAgentCardLive = errors.New("agents: the card's agent runs again")

// What lets a retirement for idleness through: the card as it reads now is idle still, also on the device that writes it,
// whose agent may have started again meanwhile.
func (self *AgentsClient) stillIdle(ctx context.Context, place *agentsPlace) func(read *AgentCardRead) error {
	return func(read *AgentCardRead) error {
		idle, err := self.idle(ctx, place, read)
		if err != nil {
			return err
		}
		if !idle || self.clockWrong() {
			// a clock measured wrong since the pass began, as by the pass's own reads, says of no agent that it is idle
			return errAgentCardLive
		}
		return nil
	}
}

// Has the card at name stand again where it retired while its agent worked on: a device that was away for
// SkillSettings.RetireAfterIdle comes back with its sessions open, and a harness that starts a session after so long
// registered its agent before. What Register does for an agent that starts again (§20.5), for one that does not.
// ErrAgentCardAbsent where no card of this sidecar's own agent is there, or AgentRevoke ended its registration. agentId
// is the agent's where the caller knows it, else zero.
func (self *AgentsClient) standAgain(ctx context.Context, name AgentName, agentId Id) error {
	place, err := self.placeWithRepo()
	if err != nil {
		return err
	}
	var moved error
	for range max(self.settings.CardWriteAttemptCount, 1) {
		read, err := self.readCard(ctx, place, name)
		if err != nil {
			return err
		}
		if read.Card == nil || read.Card.Person() || read.Card.SidecarId != place.sidecarId ||
			(agentId != (Id{}) && read.Card.AgentId != agentId) {
			return fmt.Errorf("%w: %s", ErrAgentCardAbsent, name)
		}
		if !read.Card.IsRetired() {
			return nil
		}
		if self.args.AgentRevoked != nil {
			revoked, err := self.args.AgentRevoked(read.Card.AgentId)
			if err != nil {
				return err
			}
			if revoked {
				return fmt.Errorf("%w: %s's registration ended", ErrAgentCardAbsent, name)
			}
		}
		standing := *read.Card
		standing.Retired = time.Time{}
		if _, moved = self.writeCard(ctx, place, &standing, read.Newest); !agentsWriteConflict(moved) {
			return moved
		}
	}
	return moved
}

// Whether a name may be taken by an agent whose card is not the one standing there: the card is retired, and has been
// NameReuseAfter (§20.5).
func (self *AgentsClient) reusable(card *AgentCard, now time.Time) bool {
	return card.IsRetired() && !now.Before(card.Retired.Add(self.settings.NameReuseAfter))
}
