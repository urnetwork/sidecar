//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A Team's EVS lifecycle and verified state have independent steps. The shared world lock models the log's order.
type testAgentsTeamInbox struct {
	world           *testAgentCardsWorld
	team            bool
	owner           Id
	createCount     int
	resumeCount     int
	failAfterCreate bool
	raceWinner      Id
}

type testAgentsTeamAuthority struct {
	*testAgentsAuthority
	team *testAgentsTeamInbox
}

func (self *testAgentsTeamAuthority) hasTeamDirectory() bool { return self.team.team }

func (self *testAgentsTeamAuthority) teamInboxConfigWriter(id Id) bool {
	return id == self.world.laptop || id == self.world.phone
}

func (self *testAgentsTeamAuthority) teamInboxCreatedBy(repoId Id, sidecarId Id) bool {
	self.world.stateLock.Lock()
	defer self.world.stateLock.Unlock()
	return repoId == self.world.teamInbox && sidecarId == self.team.owner
}

func (self *testAgentsTeamInbox) bind(client *AgentsClient, sidecarId Id) *AgentsClient {
	client.args.Authority = func() (AgentsAuthority, error) {
		return &testAgentsTeamAuthority{testAgentsAuthority: &testAgentsAuthority{world: self.world}, team: self}, nil
	}
	create := client.args.CreateRepo
	client.args.CreateRepo = func(ctx context.Context, args *EvsCreateRepoArgs) (Id, error) {
		if args.Inbox != protocol.RepoInbox_REPO_INBOX_TEAM {
			return create(ctx, args)
		}
		self.world.stateLock.Lock()
		defer self.world.stateLock.Unlock()
		if args.Kind != protocol.RepoKind_REPO_KIND_GENERAL || args.DisplayName != agentsTeamInboxLabel || args.OwnerMemberId != nil {
			return Id{}, errInvalidSettings
		}
		if args.ResumeRepoId != nil {
			if *args.ResumeRepoId != self.world.teamInbox || self.owner != sidecarId {
				return Id{}, ErrConfigAuthority
			}
			self.resumeCount++
			return self.world.teamInbox, nil
		}
		if self.world.teamInbox != (Id{}) {
			return Id{}, ErrConfigRule
		}
		self.world.teamInbox = testConfigId("shared Team inbox")
		self.owner = sidecarId
		self.createCount++
		self.world.repo(self.world.teamInbox)
		if self.raceWinner != (Id{}) {
			self.owner = self.raceWinner
			return Id{}, ErrConfigRule
		}
		if self.failAfterCreate {
			return Id{}, errTestAgentsAnswerLost
		}
		return self.world.teamInbox, nil
	}
	return client
}

func TestTeamInboxEnsuredOnceByConfigWriter(t *testing.T) {
	world := newTestAgentCardsWorld(t)
	team := &testAgentsTeamInbox{world: world, team: true, failAfterCreate: true}
	member := team.bind(world.client(world.otherDevice), world.otherDevice)
	creator := team.bind(world.client(world.laptop), world.laptop)
	if _, err := member.EnsureTeamInbox(world.ctx); !errors.Is(err, ErrAgentsTeamInboxAbsent) || team.createCount != 0 {
		t.Fatalf("ordinary member's provision: %v, %d creates", err, team.createCount)
	}
	world.featureOn = false
	if _, err := creator.EnsureTeamInbox(world.ctx); !errors.Is(err, ErrAgentReposOff) || team.createCount != 0 {
		t.Fatalf("before the feature base: %v, %d creates", err, team.createCount)
	}
	world.featureOn = true
	if _, err := creator.EnsureTeamInbox(world.ctx); !errors.Is(err, errTestAgentsAnswerLost) || team.createCount != 1 {
		t.Fatalf("interrupted placement: %v, %d creates", err, team.createCount)
	}
	// A restarted creator has only the verified RepoCreate, not its predecessor's in-memory completion marker.
	creator = team.bind(world.client(world.laptop), world.laptop)
	results := make(chan error, 2)
	for range 2 {
		go func() {
			id, err := creator.EnsureTeamInbox(world.ctx)
			if err == nil && id != world.teamInbox {
				err = fmt.Errorf("different inbox: %s", id)
			}
			results <- err
		}()
	}
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if id, err := member.EnsureTeamInbox(world.ctx); err != nil || id != world.teamInbox || team.createCount != 1 || team.resumeCount != 1 {
		t.Fatalf("ensured %s, %v, with %d creates and %d resumes", id, err, team.createCount, team.resumeCount)
	}
}

func TestTeamInboxAdoptsTheStandingWinner(t *testing.T) {
	world := newTestAgentCardsWorld(t)
	team := &testAgentsTeamInbox{world: world, team: true, raceWinner: world.phone}
	client := team.bind(world.client(world.laptop), world.laptop)
	if id, err := client.EnsureTeamInbox(world.ctx); err != nil || id != world.teamInbox || team.owner != world.phone || team.resumeCount != 0 {
		t.Fatalf("winning row: %s, %v, %d resumes", id, err, team.resumeCount)
	}
}

func TestPersonalNetworkHasNoTeamInbox(t *testing.T) {
	world := newTestAgentCardsWorld(t)
	team := &testAgentsTeamInbox{world: world}
	client := team.bind(world.client(world.laptop), world.laptop)
	client.args.teamTier = func(context.Context) (bool, error) { return false, nil }
	if _, err := client.EnsureTeamInbox(world.ctx); !errors.Is(err, ErrAgentsTeamNetwork) {
		t.Fatalf("personal network: %v", err)
	}
	if _, err := client.SendAsPerson(world.ctx, &AgentPersonSendArgs{Broadcast: true, Scope: AgentFindScopeTeam, Body: "hello"}); !errors.Is(err, ErrAgentsTeamNetwork) || team.createCount != 0 || world.writeCount != 0 {
		t.Fatalf("personal network's Team broadcast: %v, %d creates, %d writes", err, team.createCount, world.writeCount)
	}
}

func TestTeamInboxHoldsOnlyMessages(t *testing.T) {
	env := newTestAgentsCrossEnv(t)
	world := env.world
	team := &testAgentsTeamInbox{world: world, team: true}
	team.bind(env.a, world.laptop)
	sent, err := env.a.SendAsPerson(world.ctx, &AgentPersonSendArgs{Broadcast: true, Scope: AgentFindScopeTeam, Body: "check the fixtures"})
	if err != nil {
		t.Fatal(err)
	}
	thread, err := ParseAgentThreadId(sent.Thread)
	if err != nil {
		t.Fatal(err)
	}
	repo := world.repo(world.teamInbox)
	repo.put(world.laptop, "status.json", []byte("this is a stray status"))
	repo.put(world.otherDevice, AgentThreadPath(thread)+"/card.json", []byte("this is a stray card"))
	for range 2 {
		threads, err := env.a.Threads(world.ctx, world.teamInbox)
		if err != nil || !slices.Equal(threads, []AgentThreadId{thread}) {
			t.Fatalf("threads %v, %v", threads, err)
		}
		read, err := env.a.Thread(world.ctx, world.teamInbox, thread)
		if err != nil || len(read.Messages) != 1 || read.Withheld != 1 || !read.Messages[0].Trust.Taints() {
			t.Fatalf("Team inbox read: %+v, %v", read, err)
		}
	}
	if len(world.alarms) != 2 {
		t.Fatalf("expected one alarm per stray push, got %v", world.alarms)
	}
	for _, alarm := range world.alarms {
		if alarm.Reason != SidecarRecordAlarmPathRule || alarm.LogId != world.teamInbox {
			t.Fatalf("stray path alarm: %+v", alarm)
		}
	}
}

func TestTeamBroadcastTaintsEveryReader(t *testing.T) {
	env := newTestAgentsCrossEnv(t)
	world := env.world
	team := &testAgentsTeamInbox{world: world, team: true}
	team.bind(env.a, world.laptop)
	tools, err := NewAgentsTools(&AgentsToolsArgs{Client: func() (*AgentsClient, error) { return env.a, nil }})
	if err != nil {
		t.Fatal(err)
	}
	answer, err := tools.Broadcast(world.ctx, (&testAgentsCaller{}).caller("alice"), &AgentBroadcastToolArgs{
		Scope: AgentFindScopeTeam, Body: "check the fixtures",
	})
	if err != nil {
		t.Fatal(err)
	}
	opened := answer.Data.(*AgentSendToolResult)
	thread, err := ParseAgentThreadId(opened.Thread)
	if err != nil || opened.To != "*" || team.createCount != 1 {
		t.Fatalf("Team broadcast: %+v, %v", opened, err)
	}
	for _, client := range []*AgentsClient{env.a, env.b} {
		read := env.only(t, client, world.teamInbox, thread, 1)
		if !read.Trust.Taints() || !read.Trust.FromVerified || read.Message.Body != "check the fixtures" {
			t.Fatalf("Team read: %+v", read)
		}
	}
	person, err := env.b.PersonInbox(world.ctx, &AgentPersonInboxArgs{})
	if err != nil || len(person.Threads) != 1 || !person.Threads[0].ToAll || person.Threads[0].Thread != opened.Thread {
		t.Fatalf("the Team thread in another member's inbox: %+v, %v", person, err)
	}
}

// A label key that could not be read is no bad entry of another member's agent: its message waits for the next read, and
// reads unverified, with its alarm, only once the key stayed unread for CardUnreadTimeout.
func TestTeamMessageWaitsForAnUnreadLabelKey(t *testing.T) {
	env := newTestAgentsCrossEnv(t)
	world := env.world
	team := &testAgentsTeamInbox{world: world, team: true}
	team.bind(env.a, world.laptop)
	tools, err := NewAgentsTools(&AgentsToolsArgs{Client: func() (*AgentsClient, error) { return env.a, nil }})
	if err != nil {
		t.Fatal(err)
	}
	answer, err := tools.Broadcast(world.ctx, (&testAgentsCaller{}).caller("alice"), &AgentBroadcastToolArgs{Scope: AgentFindScopeTeam, Body: "check the fixtures"})
	if err != nil {
		t.Fatal(err)
	}
	thread, err := ParseAgentThreadId(answer.Data.(*AgentSendToolResult).Thread)
	if err != nil {
		t.Fatal(err)
	}
	labelKey := env.b.args.LabelKey
	env.b.args.LabelKey = func(ctx context.Context) (*AgentRepoLabelKey, error) { return nil, errors.New("gkm did not answer") }
	for range 2 {
		if read, err := env.b.Thread(world.ctx, world.teamInbox, thread); err == nil || world.alarmCount() != 0 {
			t.Fatalf("the thread was judged without the label key: %+v, %+v", read, world.alarms)
		}
		world.clock.Set(world.now().Add(world.settings.CardUnreadTimeout / 2))
	}
	if read := env.only(t, env.b, world.teamInbox, thread, 1); read.Trust.FromVerified || !read.Trust.SenderUnread || !read.Trust.Taints() || world.alarmCount() != 1 {
		t.Fatalf("the message whose label nothing confirms: %+v, %+v", read.Trust, world.alarms)
	}
	env.b.args.LabelKey = labelKey
	if read := env.only(t, env.b, world.teamInbox, thread, 1); !read.Trust.FromVerified || read.Trust.SenderUnread || world.alarmCount() != 1 {
		t.Fatalf("the message once the key is read: %+v, %+v", read.Trust, world.alarms)
	}
}

// The message of an agent with no repo of its own asks for no label key. Beside it another agent's message still waits for
// an unread key no longer than CardUnreadTimeout.
func TestLabelKeyWaitBesideAnAgentWithNoRepo(t *testing.T) {
	env := newTestAgentsCrossEnv(t)
	world := env.world
	place, err := env.b.placeWithRepo()
	if err != nil {
		t.Fatal(err)
	}
	env.b.args.LabelKey = func(ctx context.Context) (*AgentRepoLabelKey, error) { return nil, errors.New("gkm did not answer") }
	for pass := range 3 {
		judge := env.b.threadJudge(world.ctx, place, env.b.cardReader(world.ctx, place))
		if labeled, err := judge.labeled(world.member, "helper", Id{}); labeled || err != nil {
			t.Fatalf("pass %d, an agent with no repo: %t, %v", pass, labeled, err)
		}
		if labeled, err := judge.labeled(world.member, "alice", env.alice.InboxRepoId); labeled || err == nil ||
			errors.Is(err, errAgentSenderUnread) != (pass == 2) {
			t.Fatalf("pass %d, an agent whose label needs the key: %t, %v", pass, labeled, err)
		}
		world.clock.Set(world.now().Add(world.settings.CardUnreadTimeout / 2))
	}
}

func TestTaintedTeamBroadcastRequiresKind24(t *testing.T) {
	env := newTestAgentsCrossEnv(t)
	world := env.world
	team := &testAgentsTeamInbox{world: world, team: true}
	team.bind(env.a, world.laptop)
	tools, err := NewAgentsTools(&AgentsToolsArgs{Client: func() (*AgentsClient, error) { return env.a, nil }})
	if err != nil {
		t.Fatal(err)
	}
	gate := &testAgentsGate{}
	caller := (&testAgentsCaller{tainted: true}).caller("alice")
	caller.Authorize = gate.authorize
	args := &AgentBroadcastToolArgs{Scope: AgentFindScopeTeam, Body: "local fixture text"}
	writes := world.writeCount
	if _, err := tools.Broadcast(world.ctx, caller, args); !errors.Is(err, ErrAgentsTeamInboxAbsent) || team.createCount != 0 || len(gate.presented) != 0 {
		t.Fatalf("tainted broadcast before provisioning: %v, %d creates", err, team.createCount)
	}
	if _, err := env.a.EnsureTeamInbox(world.ctx); err != nil {
		t.Fatal(err)
	}
	pending := &ApprovalPendingError{}
	if _, err := tools.Broadcast(world.ctx, caller, args); !errors.As(err, &pending) || world.writeCount != writes || len(gate.presented) != 1 {
		t.Fatalf("before approval: %v, %d writes, %d requests", err, world.writeCount-writes, len(gate.presented))
	}
	stored, err := ParseStoredCanonicalAction(gate.presented[0])
	if err != nil {
		t.Fatal(err)
	}
	action := stored.Action
	if SidecarActionKind(action.GetKind()) != SidecarActionTaintedSend || action.GetTool() != AgentToolBroadcast ||
		!bytes.Equal(action.GetSubject(), world.teamInbox.Bytes()) || action.GetSend().GetTargetAgent() != "*" ||
		!slices.Contains(action.GetAuto().GetRules(), uint32(SafetyRuleOtherMember)) {
		t.Fatalf("Team approval destination: %v", action)
	}
	gate.approved = true
	answer, err := tools.Broadcast(world.ctx, caller, args)
	if err != nil || world.writeCount != writes+1 || answer.Data.(*AgentSendToolResult).Id != AgentMessageIdForEffect(gate.effectKey).String() {
		t.Fatalf("approved broadcast: %+v, %v, %d writes", answer, err, world.writeCount-writes)
	}
	sent := answer.Data.(*AgentSendToolResult)
	world.clock.Set(world.now().Add(time.Minute))
	answer, err = tools.Broadcast(world.ctx, caller, args)
	if err != nil || world.writeCount != writes+1 || !answer.Data.(*AgentSendToolResult).Duplicate || answer.Data.(*AgentSendToolResult).Thread != sent.Thread {
		t.Fatalf("the same kind-24 effect wrote another Team thread: %+v, %v", answer, err)
	}
	lookup := AgentMessageEffectLookup(func() (*AgentsClient, error) { return env.a, nil })
	outcome, err := lookup(world.ctx, gate.presented[0], gate.effectKey)
	thread, parseErr := ParseAgentThreadId(sent.Thread)
	if err != nil || parseErr != nil || outcome.State != ApprovalOutcomeDone ||
		string(outcome.EffectRef) != AgentMessagePath(thread, AgentMessageIdForEffect(gate.effectKey)) {
		t.Fatalf("the Team kind-24 lookup: %+v, %v", outcome, errors.Join(err, parseErr))
	}
}

func TestTeamFindAddsAnnouncedRuns(t *testing.T) {
	env := newTestAgentToolsEnv(t)
	world := env.world
	const title = "a synthetic Team rate limiter task"
	searches := 0
	env.tools.args.SearchTeam = func(ctx context.Context, memberId Id, args *SearchAgentsToolArgs,
		access *AgentsTeamSearchAccess) (*SearchAgentsToolResult, error) {
		searches++
		if memberId != world.member || args.Task != "rate limiter" || access == nil || access.Env == nil {
			t.Fatalf("wrong search arguments: %s, %+v", memberId, args)
		}
		run := &SearchToolRun{RunId: testConfigId("announced run").String()}
		include := args.Untrusted == "include"
		if include {
			if err := access.Env.Taint(ctx); err != nil {
				return nil, err
			}
			run.Title = access.Env.Fence(title)
		}
		return &SearchAgentsToolResult{Complete: true, Tainted: include, Groups: []*SearchToolGroup{
			{Member: world.otherMember.String(), Device: world.otherDevice.String(), AgentLabel: "fix", Active: true, Stub: !include, Runs: []*SearchToolRun{run}},
			{Member: world.member.String(), Device: world.phone.String(), Active: true, Runs: []*SearchToolRun{run}},
		}}, nil
	}
	session := &testAgentsCaller{}
	caller := session.caller("helper")
	caller.TeamSearch = func(context.Context) (*AgentsTeamSearchAccess, error) {
		return &AgentsTeamSearchAccess{Env: &SearchToolEnv{Fence: func(text string) string { return "[fenced] " + text }}}, nil
	}
	args := &AgentFindToolArgs{Scope: AgentFindScopeTeam, Task: "rate limiter"}
	answer, err := env.tools.Find(world.ctx, caller, args, HarnessUntrustedText)
	if err != nil {
		t.Fatal(err)
	}
	found := answer.Data.(*AgentFindResult)
	if len(found.Matches) != 2 || found.Team == nil || len(found.Team.Matches) != 1 || !found.Team.Matches[0].DepositOnly ||
		found.Team.Matches[0].Member != world.otherMember.String() || !found.Team.Matches[0].Stub ||
		!found.Confirm || found.Clear != "" || strings.Contains(answer.Text, title) || session.taintCount() != 0 {
		t.Fatalf("withheld find: %+v, %s", found, answer.Text)
	}
	args.Untrusted = "include"
	answer, err = env.tools.Find(world.ctx, caller, args, HarnessUntrustedText)
	if err != nil || !answer.Untrusted || !strings.Contains(answer.Text, "[fenced] "+title) || session.taintCount() != 1 || searches != 2 {
		t.Fatalf("explicit include: %+v, %v, %d taints", answer, err, session.taintCount())
	}
	caller.TeamSearch = nil
	if _, err := env.tools.Find(world.ctx, caller, args, nil); !errors.Is(err, ErrAgentFindScope) || searches != 2 {
		t.Fatalf("no caller authority: %v", err)
	}
}

// A search of the Team directory that ended, but could not look in all of it, is no complete one: a run announced in the
// part it left out may be the one asked for, so the find names no clear match and says so. Exclusions by the scope's own
// rules are no gap.
func TestATeamFindSaysThatItsSearchHadAGap(t *testing.T) {
	env := newTestAgentToolsEnv(t)
	repo := testConfigId("Team directory").String()
	var coverage []*SearchToolCoverage
	env.tools.args.SearchTeam = func(context.Context, Id, *SearchAgentsToolArgs, *AgentsTeamSearchAccess) (*SearchAgentsToolResult, error) {
		return &SearchAgentsToolResult{Complete: true, Groups: []*SearchToolGroup{}, Coverage: coverage}, nil
	}
	caller := (&testAgentsCaller{}).caller("helper")
	caller.TeamSearch = func(context.Context) (*AgentsTeamSearchAccess, error) {
		return &AgentsTeamSearchAccess{Env: &SearchToolEnv{}}, nil
	}
	for _, test := range []struct {
		row  *SearchToolCoverage
		want bool
	}{
		{row: &SearchToolCoverage{RepoId: repo, State: "searched"}, want: true},
		{row: &SearchToolCoverage{RepoId: repo, State: "searched", Uncovered: searchToolUncoveredOf(1)}},
		{row: &SearchToolCoverage{RepoId: repo, State: SearchExcludedUnbuilt}},
		{row: &SearchToolCoverage{RepoId: repo, State: SearchExcludedNoIndex}, want: true},
	} {
		coverage = []*SearchToolCoverage{test.row}
		answer, err := env.tools.Find(env.world.ctx, caller, &AgentFindToolArgs{Scope: AgentFindScopeTeam, Task: "rate limiter"}, HarnessUntrustedText)
		if err != nil {
			t.Fatal(err)
		}
		found := answer.Data.(*AgentFindResult)
		if found.Team == nil || found.Team.Complete != test.want || strings.Contains(answer.Text, "Team search is incomplete.") == test.want ||
			!test.want && (found.Clear != "" || !found.Confirm) {
			t.Errorf("a search over %+v: %+v beside %+v, %s", test.row, found.Team, found, answer.Text)
		}
	}
}

func TestTeamSearchKeepsOnlyLiveAnnouncementsInItsDirectory(t *testing.T) {
	world := newTestAgentCardsWorld(t)
	repoId := testConfigId("own Team directory")
	otherRepo := testConfigId("other Team directory")
	now := world.now()
	reader := &SearchTrustReader{MemberId: world.member, MemberOf: (&testAgentsAuthority{world: world}).MemberOf}
	makeRun := func(repo Id, signer Id, name string, expires time.Time) (*DirectoryItem, SearchHit) {
		id := testConfigId(name)
		item := &DirectoryItem{Key: DirectoryItemKey{Kind: DirectoryAnnouncementKindRun, WriterSidecarId: signer, AnnouncementId: id},
			Announcement: &protocol.Announcement{ExpiresMillis: expires.UnixMilli()}, Display: DirectoryItemActive, SignerSidecarId: signer}
		hit := SearchHit{Repo: repo, Signer: signer, DocKind: int(indexDocDerived), Version: 1,
			Path:   string(directoryIndexAnnouncementName(DirectoryAnnouncementKindRun, signer, id)),
			Fields: []SearchField{{Field: searchFieldKind, Text: directoryIndexKindRun}}}
		return item, hit
	}
	own, ownHit := makeRun(repoId, world.laptop, "this member", now.Add(time.Minute))
	other, otherHit := makeRun(repoId, world.otherDevice, "other member", now.Add(time.Minute))
	expired, expiredHit := makeRun(repoId, world.otherDevice, "expired run", now.Add(-time.Minute))
	_, goneHit := makeRun(repoId, world.otherDevice, "withdrawn run", now.Add(time.Minute))
	foreign, foreignHit := makeRun(otherRepo, world.otherDevice, "different Team", now.Add(time.Minute))
	hits := agentsTeamSearchHits(repoId, world.member, reader, now, []*DirectoryItem{own, other, expired, foreign},
		[]SearchHit{ownHit, otherHit, expiredHit, goneHit, foreignHit})
	if len(hits) != 1 || hits[0].Path != otherHit.Path {
		t.Fatalf("Team search candidates: %+v", hits)
	}
}

func init() {
	registerSupportLogCanaryDriver("agents", testTeamInboxSupportLogCanary)
}

// Drives the agents support codes through their real paths with synthetic body, path, task, and error values.
func testTeamInboxSupportLogCanary(t *testing.T, log *SupportLog) {
	env := newTestAgentsCrossEnv(t)
	world := env.world
	team := &testAgentsTeamInbox{world: world, team: true, failAfterCreate: true}
	team.bind(env.a, world.laptop)
	env.a.args.teamLog = log
	if _, err := env.a.EnsureTeamInbox(world.ctx); !errors.Is(err, errTestAgentsAnswerLost) {
		t.Fatalf("expected interrupted provision, got %v", err)
	}
	if _, err := env.a.EnsureTeamInbox(world.ctx); err != nil {
		t.Fatal(err)
	}
	world.repo(world.teamInbox).put(world.laptop, "status.json", []byte(testSupportLogCanaryStrings[0]))
	if _, err := env.a.Threads(world.ctx, world.teamInbox); err != nil {
		t.Fatal(err)
	}
	poison := errors.New(testSupportLogCanaryStrings[2])
	if _, err := env.a.Find(world.ctx, &AgentFindArgs{
		Scope: AgentFindScopeTeam, Task: "fixture " + testSupportLogCanaryStrings[1],
		SearchTeam: func(context.Context, Id, *SearchAgentsToolArgs, func(context.Context) error) (*SearchAgentsToolResult, error) {
			return nil, poison
		},
	}); !errors.Is(err, poison) {
		t.Fatalf("expected search failure, got %v", err)
	}
}

func TestTeamInboxSupportLogHasNoFields(t *testing.T) {
	log := openTestSupportLog(t, t.TempDir(), nil, newSupportLogTestClock())
	testTeamInboxSupportLogCanary(t, log)
	document := testSupportLogBundle(t, log, nil).Document
	var codes []string
	for _, event := range document.Events {
		if event.Component == "agents" {
			codes = append(codes, event.Code)
			if len(event.Fields) != 0 {
				t.Errorf("%s has fields %v", event.Code, event.Fields)
			}
		}
	}
	if !slices.Equal(codes, []string{"team_inbox_provision_failed", "team_inbox_ready", "team_inbox_path_ignored", "team_search_failed"}) {
		t.Fatalf("agents events: %v", codes)
	}
}

func TestPersonWatchLeasesTeamInboxAfterProvision(t *testing.T) {
	env := newTestAgentsCrossEnv(t)
	world := env.world
	team := &testAgentsTeamInbox{world: world, team: true}
	team.bind(env.a, world.laptop)
	team.bind(env.b, world.otherDevice)
	var notify func()
	stopped := make(chan struct{})
	env.b.args.teamChanges = func(signal func()) func() {
		notify = signal
		return func() { close(stopped) }
	}
	passed := make(chan error, 4)
	heard := make(chan *AgentThreadMessage, 4)
	watch, err := env.b.WatchPerson(t.Context(), &AgentPersonWatchArgs{
		Passed:  func(err error) { passed <- err },
		Message: func(message *AgentThreadMessage, _ *AgentNotification) { heard <- message },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(watch.Close)
	pass := func() {
		t.Helper()
		select {
		case err := <-passed:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(30 * time.Second):
			t.Fatal("watch did not pass")
		}
	}
	pass()
	if _, err := env.a.EnsureTeamInbox(world.ctx); err != nil {
		t.Fatal(err)
	}
	notify()
	pass()
	tools, err := NewAgentsTools(&AgentsToolsArgs{Client: func() (*AgentsClient, error) { return env.a, nil }})
	if err != nil {
		t.Fatal(err)
	}
	answer, err := tools.Broadcast(world.ctx, (&testAgentsCaller{}).caller("alice"), &AgentBroadcastToolArgs{Scope: AgentFindScopeTeam, Body: "new inbox fixture"})
	if err != nil {
		t.Fatal(err)
	}
	pass()
	select {
	case message := <-heard:
		if message.ThreadHex != answer.Data.(*AgentSendToolResult).Thread || message.Trust != AgentMessageTrustUntrusted {
			t.Fatalf("the watch's first Team message: %+v", message)
		}
	default:
		t.Fatal("the first Team broadcast did not reach the already-open watch")
	}
	watch.Close()
	select {
	case <-stopped:
	default:
		t.Fatal("the config watcher was not removed")
	}
}

func TestTeamFindKeepsFencedLabelsAndCountsOpaqueMatches(t *testing.T) {
	env := newTestAgentToolsEnv(t)
	world := env.world
	repoId := testConfigId("Team directory")
	const label = "private-label"
	reader := &SearchTrustReader{MemberId: world.member, MemberOf: (&testAgentsAuthority{world: world}).MemberOf,
		RepoKind: func(repo Id) protocol.RepoKind { return protocol.RepoKind_REPO_KIND_DIRECTORY }}
	var labelsFenced int
	fence := func(text string) string {
		if text == label {
			labelsFenced++
		}
		return "[fenced] " + text
	}
	env.tools.args.SearchTeam = func(ctx context.Context, _ Id, args *SearchAgentsToolArgs,
		access *AgentsTeamSearchAccess) (*SearchAgentsToolResult, error) {
		now := world.now()
		hits := []SearchHit{{Repo: repoId, Signer: world.otherDevice, Time: now, Expires: now.Add(time.Minute),
			Tainted: true, Fields: []SearchField{{Field: searchFieldKind, Text: searchKindRun}, {Field: searchFieldState, Text: searchStateActive},
				{Field: searchFieldAgentLabel, Text: label}, {Field: indexFieldTitle, Text: "install docs"}}}}
		searchJudgeTrust(hits, reader)
		view, err := searchWithhold(ctx, hits, &searchWithholdArgs{reader: reader, include: args.Untrusted == "include", taint: access.Env.Taint})
		if err != nil {
			return nil, err
		}
		groups := searchGroup(hits, view.hits, SearchGroupByAgent, testConfigId("Team network"), now, reader, DefaultSearchGroupSettings())
		if len(groups) != 1 {
			t.Fatalf("search produced %d groups", len(groups))
		}
		// The find consumes the grouping contract and never returns hit handles from Top.
		groups[0].Top = nil
		group := (&SearchTools{}).toolGroupOf(&SearchToolEnv{Fence: access.Env.Fence}, groups[0], reader)
		return &SearchAgentsToolResult{Complete: true, Tainted: view.untrusted, Groups: []*SearchToolGroup{group}}, nil
	}
	session := &testAgentsCaller{}
	caller := session.caller("helper")
	caller.TeamSearch = func(context.Context) (*AgentsTeamSearchAccess, error) {
		return &AgentsTeamSearchAccess{Env: &SearchToolEnv{Fence: fence}}, nil
	}
	args := &AgentFindToolArgs{Task: "install docs", Scope: AgentFindScopeTeam}
	answer, err := env.tools.Find(world.ctx, caller, args, HarnessUntrustedText)
	if err != nil {
		t.Fatal(err)
	}
	found := answer.Data.(*AgentFindResult)
	if found.Team.Withheld != 1 || len(found.Team.Matches) != 0 || !found.Confirm || found.Clear != "" ||
		strings.Contains(answer.Text, label) || session.taintCount() != 0 {
		t.Fatalf("opaque Team match: %+v, %s", found, answer.Text)
	}
	args.Untrusted = "include"
	answer, err = env.tools.Find(world.ctx, caller, args, HarnessUntrustedText)
	if err != nil {
		t.Fatal(err)
	}
	found = answer.Data.(*AgentFindResult)
	if len(found.Team.Matches) != 1 || found.Team.Matches[0].Name != "[fenced] "+label ||
		!strings.Contains(answer.Text, "[fenced] "+label) || !answer.Untrusted || labelsFenced != 1 || session.taintCount() != 1 {
		t.Fatalf("included Team label: %+v, %s", found, answer.Text)
	}
}

func TestTeamBroadcastRetriesKeepTheOriginalMessage(t *testing.T) {
	env := newTestAgentsCrossEnv(t)
	world := env.world
	team := &testAgentsTeamInbox{world: world, team: true}
	team.bind(env.a, world.laptop)
	tools, err := NewAgentsTools(&AgentsToolsArgs{Client: func() (*AgentsClient, error) { return env.a, nil }})
	if err != nil {
		t.Fatal(err)
	}
	run := testConfigId("Team broadcast run")
	caller := (&testAgentsCaller{}).caller("alice")
	caller.RunId, caller.ToolCallId = run, "broadcast fixture"
	args := &AgentBroadcastToolArgs{Scope: AgentFindScopeTeam, Body: "repeat the identical broadcast"}
	first, err := tools.Broadcast(world.ctx, caller, args)
	if err != nil {
		t.Fatal(err)
	}
	sent := first.Data.(*AgentSendToolResult)
	world.clock.Set(world.now().Add(time.Minute))
	second, err := tools.Broadcast(world.ctx, caller, args)
	if err != nil {
		t.Fatal(err)
	}
	retried := second.Data.(*AgentSendToolResult)
	if !retried.Duplicate || retried.Id != sent.Id || retried.Thread != sent.Thread {
		t.Fatalf("retry opened another Team message: %+v, original %+v", retried, sent)
	}
	thread, err := ParseAgentThreadId(sent.Thread)
	if err != nil {
		t.Fatal(err)
	}
	otherRepo := testConfigId("another Team inbox")
	messageId := AgentMessageIdForCall(run, caller.ToolCallId)
	if thread != agentsTeamOpeningThread(world.teamInbox, messageId) || thread == agentsTeamOpeningThread(otherRepo, messageId) {
		t.Fatal("the Team thread was not bound to its repo and call")
	}
	args.Body = "a changed call using the same key"
	if _, err := tools.Broadcast(world.ctx, caller, args); !errors.Is(err, ErrAgentMessageIdTaken) {
		t.Fatalf("a different call reused the Team message id: %v", err)
	}
	threads, err := env.a.Threads(world.ctx, world.teamInbox)
	if err != nil || !slices.Equal(threads, []AgentThreadId{thread}) {
		t.Fatalf("Team threads after both retries: %v, %v", threads, err)
	}
}

func TestTeamInboxGraphUsesVerifiedPersonAndLocalCardIdentity(t *testing.T) {
	env := newTestAgentsCrossEnv(t)
	world := env.world
	team := &testAgentsTeamInbox{world: world, team: true}
	team.bind(env.a, world.laptop)
	team.bind(env.b, world.otherDevice)
	person, err := env.a.SendAsPerson(world.ctx, &AgentPersonSendArgs{Broadcast: true, Scope: AgentFindScopeTeam, Body: "person's fixture"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.b.Register(world.ctx, &AgentRegisterArgs{Name: "alice", Harness: "ur 1.0"}); err != nil {
		t.Fatal(err)
	}
	otherTools, err := NewAgentsTools(&AgentsToolsArgs{Client: func() (*AgentsClient, error) { return env.b, nil }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := otherTools.Broadcast(world.ctx, (&testAgentsCaller{}).caller("alice"), &AgentBroadcastToolArgs{
		Scope: AgentFindScopeTeam, Body: "different member with the same agent name",
	}); err != nil {
		t.Fatal(err)
	}
	inbox, err := env.a.PersonInbox(world.ctx, &AgentPersonInboxArgs{Thread: person.Thread})
	if err != nil || len(inbox.Threads) != 1 || len(inbox.Threads[0].Messages) != 1 {
		t.Fatalf("person's Team message: %+v, %v", inbox, err)
	}
	message := inbox.Threads[0].Messages[0]
	if message.From != "person" || !message.FromVerified || !message.Taints {
		t.Fatalf("person's Team attribution or trust: %+v", message)
	}
	graph, err := env.a.Graph(world.ctx, nil)
	if err != nil || len(graph.Edges) != 1 {
		t.Fatalf("graph confused the names across members: %+v, %v", graph, err)
	}
	edge := graph.Edges[0]
	if edge.From != string(AgentNameMe) || edge.To != "*" || edge.Trusted || edge.Thread != person.Thread || graph.Unverified != 0 {
		t.Fatalf("the person's Team conversation: %+v, unverified %d", edge, graph.Unverified)
	}
}
