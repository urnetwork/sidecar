//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Native controls for two enrolled synthetic runs. Service and EVS requests
// stay inside the fixture. No live endpoint or external authority is installed.
package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A signed member, a consented requester and a second device on one verified vault.
// The record store and transport remain isolated in memory.
type ProgramFinishWorldForTest struct {
	net       *testConfigNet
	requester testConfigDevice
	phone     testConfigDevice
	clock     Clock
	follower  *SidecarConfigFollower
}

// Match the signer and vault of the existing signed enrollment fixture to the config.
func NewProgramFinishWorldForTest(t *testing.T, owner, vault, writer, phone Id, writerKey, phoneKey ed25519.PrivateKey, clock Clock) *ProgramFinishWorldForTest {
	t.Helper()
	net := newTestConfigNetAt(t, "signed-schedule", testConfigLogSettings(), clock.Now().Add(-time.Hour).UnixMilli())
	first := testConfigDevice{memberId: owner, sidecarId: writer, key: writerKey}
	other := testConfigDevice{memberId: owner, sidecarId: phone, key: phoneKey}
	net.admitMember(net.owner, owner, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	net.admitDevice(net.owner, first, uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_INVITED))
	net.admitDevice(first, other, 0)
	net.mustPost(first, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: vault.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
	})
	world := &ProgramFinishWorldForTest{net: net, requester: first, phone: other, clock: clock}
	auth := world.Auth()
	if !auth.Consented(vault, writer) || !auth.Consented(vault, phone) || !auth.Reads(vault, writer) || !auth.Reads(vault, phone) {
		t.Fatal("signed approval holder or phone not admitted to its own verified vault")
	}
	return world
}

// Use the same config time, pin and signing keys for requests, grants and execution.
func (self *ProgramFinishWorldForTest) Auth() RecordAuthView {
	return newConfigRecordAuth(self.net.log.State(), self.clock.Now())
}

// The network id belongs to the signed genesis.
func (self *ProgramFinishWorldForTest) Network() Id { return self.net.networkId }

// Install the same verified config on the enrolled holder without a live connection.
func (self *ProgramFinishWorldForTest) Bind(t *testing.T, core *Sidecar) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	client := &ConfigClient{args: &ConfigClientArgs{NetworkId: self.net.networkId}, ctx: ctx, cancel: cancel, clock: self.clock, log: NewNoopLogger(), callbacks: NewCallbackList[SidecarAuthorityEntryFunction]()}
	client.configLog.Store(self.net.log)
	acl, err := client.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	engine := NewAclEngine(self.requester.sidecarId, nil, nil, nil)
	if err := engine.Install(acl, nil); err != nil {
		t.Fatal(err)
	}
	self.follower = &SidecarConfigFollower{sidecar: core, ctx: ctx, cancel: cancel, client: client, state: NewMonitorValue(SidecarConfigFollowerStanding),
		aclEngine: engine, log: NewNoopLogger(), removeAuthority: core.InstallAuthority(client.Authority())}
	t.Cleanup(self.follower.Close)
	core.configFollower.Store(self.follower)
}

// A verified grant stands beside a cancel that no device of its member signed, which the phone's record answers holds, and
// must still become unusable when a later fork is detected.
func (self *ProgramFinishWorldForTest) Check(t *testing.T, ctx context.Context, core *Sidecar, answers *SidecarRecord, id Id, action []byte) {
	t.Helper()
	verifies := func(what string) {
		t.Helper()
		grant, err := core.programScheduleApproval(ctx, id)
		if err != nil || grant == nil || grant.member != self.requester.memberId || !bytes.Equal(action, grant.action) {
			t.Fatalf("%s: signed standing action did not verify: %v", what, err)
		}
	}
	verifies("the grant alone")
	record, err := core.Record()
	if err != nil {
		t.Fatal(err)
	}
	vault, ok := recordProgramVault(self.Auth(), self.requester.sidecarId)
	if !ok {
		t.Fatal("the requester holds no vault")
	}
	_, request, ok := record.Approvals().requestEntry(vault, id)
	if !ok {
		t.Fatal("the vault holds no request of the grant")
	}
	body := testRecordStored(t, &protocol.ApprovalCancel{ApprovalId: id.Bytes()})
	if _, err := answers.Approvals().appendOne(&RecordDraft{
		Kind: RecordKindApprovalCancel, Source: RecordSourceApprover, NoSession: true, ActionId: bytes.Clone(request.GetActionId()),
		StoredBody: testRecordStored(t, &bridge.Signed{
			Body: body, SignerId: self.phone.sidecarId.Bytes(), Type: uint32(bridge.SignedType_SIGNED_APPROVAL_CANCEL),
			Signature: testRecordSigningKey(self.net.owner.key).Sign(ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_CANCEL, body),
		}),
	}); err != nil {
		t.Fatal(err)
	}
	if err := answers.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	verifies("beside a colleague's cancel")
	if cancels, _ := record.Reader().EntriesOfKinds(vault, 0, RecordKindApprovalCancel); len(cancels) != 1 {
		t.Fatalf("the check read %d cancels", len(cancels))
	}
	client := self.follower.Client()
	client.startFork.Store(&ConfigForkError{N: self.net.n})
	defer client.startFork.Store(nil)
	if _, err := core.programScheduleApproval(ctx, id); !errors.Is(err, ErrApprovalNoState) {
		t.Fatal("a forked config admitted the action", err)
	}
}

// A real scheduler activation must verify both signed claims and their root journals.
// The fixture does not invoke a model or contact any external provider. beside runs a read while another device's
// entries land in the vault at some of its listings, and answers how many it made.
func (self *ProgramFinishWorldForTest) Exercise(t *testing.T, core *Sidecar, journal *SessionJournal, store *ThreadStore, schedule, vault Id, fixture *GitEvsArgs, sessions *EvsClient,
	advance func(time.Time), beside func(first, last int, read func()) int) {
	t.Helper()
	ctx := t.Context()
	record, err := core.Record()
	if err != nil {
		t.Fatal(err)
	}
	standing, err := core.ProgramStanding()
	if err != nil {
		t.Fatal(err)
	}
	// The record writer and the active Harness must see the same enrolled
	// run store. A missing run in either view is tainted.
	runs, err := core.Runs()
	if err != nil {
		t.Fatal("enrolled run store", err)
	}
	place := threadArchivePlace{Member: self.requester.memberId, Holder: self.requester.sidecarId, Vault: vault}
	if core.leg != nil || fixture == nil || fixture.Evs == nil || fixture.Evs.args.Identity() == nil ||
		fixture.Evs.args.Identity().ClientId != core.Identity().ClientId || fixture.Evs.args.Identity().SidecarId != place.Holder {
		t.Fatal("unavailable isolated repository")
	}
	if sessions == nil || sessions == fixture.Evs || sessions.args.Identity() == nil ||
		sessions.args.Identity().ClientId != core.Identity().ClientId || sessions.args.Identity().SidecarId != place.Holder {
		t.Fatal("wrong session client")
	}
	core.leg = &sidecarConnectLeg{sidecar: core, components: []SidecarComponent{&EvsComponent{client: sessions}}}
	defer func() { core.leg = nil }()
	local := newHarnessSidecarThreads(core, DefaultThreadSettings(), self.clock)
	local.store = store
	if owner, _, err := local.archivePlace(); err != nil || owner != place {
		t.Fatal("no verified holder for live run", err)
	}
	active := 0
	scheduler := &ProgramScheduler{Standing: standing, Clock: self.clock, RunnerId: place.Holder,
		runner: core, Decision: core.programScheduleDecision,
		Eligible: func(ctx context.Context, id Id) error {
			if id != place.Holder || !self.Auth().Consented(place.Vault, id) {
				return ErrProgramScheduleRefused
			}
			return ctx.Err()
		}}
	scheduler.Run = func(ctx context.Context, start *ProgramScheduledStart) error {
		active++
		origin, ok := ctx.Value(approvalScheduleContextKey{}).(*programScheduledRun)
		if !ok || origin.runner != core || origin.root != start.RunId || origin.schedule != schedule || len(origin.threads.grants) != 1 {
			t.Fatal("run lacks exact signed branch")
		}
		if err := origin.begin(start, DefaultProgramSettings()); err != nil {
			t.Fatal("claim", err)
		}
		agentId := NewId()
		run, err := NewHarnessRun(ctx, &HarnessRunArgs{RunId: start.RunId, AgentId: agentId, Runs: runs})
		if err != nil {
			t.Fatal("new run", err)
		}
		nodes := newHarnessSessionJournal(func() (harnessSessionStore, error) { return journal, nil })
		harness := &Harness{log: NewNoopLogger(), clock: self.clock, settings: DefaultHarnessSettings(), journal: nodes, threads: &harnessThreads{store: local}}
		agent := &harnessAgent{spec: &HarnessAgentSpec{Program: &origin.program}, harness: harness, id: agentId, run: run, model: start.Approval.Agents[0].Model}
		harness.sessionClaims = &harnessSessionClaims{open: core.sessionClaimVault, clock: self.clock, settings: harness.settings}
		take := func() *harnessSessionLease {
			lease, err := harness.sessionClaims.acquire(ctx, run.Id())
			if err != nil || lease == nil {
				t.Fatal("session claim", err)
			}
			return lease
		}
		agent.lease = take()
		defer func() { agent.lease.release() }()
		agent.lifeCtx, agent.lifeCancel = agent.lease.lifetime()
		defer func() { agent.lifeCancel() }()
		if err := origin.register(agent); err != nil {
			t.Fatal("register", err)
		}
		if err := origin.enter(); err != nil {
			t.Fatal("enter", err)
		}
		defer origin.leave(nil)
		root := NewHarnessPiCustomMessageEntry(NewHarnessPiEntryId(), "", self.clock.Now(), "local-program-test", "approved runner", false)
		if err := agent.journalWith(ctx, root, nil, false, ""); err != nil {
			t.Fatal("root through native adapter", err)
		}
		if err := agent.landProgramRoot(ctx, place); err != nil {
			t.Fatal("root acceptance", err)
		}
		if active == 1 {
			// Unknown storage selection initially holds this device's body. Its signed
			// header alone never proves the schedule. Reconcile an isolated local
			// storage budget before attempting the scheduled check again.
			wait, err := record.HeldBodies(place.Vault)
			if err != nil || len(wait) != 1 {
				t.Fatal("missing withheld history control", len(wait), err)
			}
			if _, err := core.programStandingReviewOf(ctx, run, HarnessToolGit, nil); !errors.Is(err, ErrProgramStandingHistoryUnproved) || errors.Is(err, errProgramScheduleMoved) {
				t.Fatal("unreadable body did not fail closed", err)
			}
			caps, err := NewSessionCaps(&SessionCapsArgs{Record: record, Journal: journal, Clock: self.clock, Sources: &SessionCapSources{
				StorageLimit: func(ctx context.Context) (int64, error) { return 1 << 30, ctx.Err() },
				MemberCount:  func() (int, error) { return 1, nil },
			}})
			if err != nil {
				t.Fatal("storage budget", err)
			}
			if status, err := caps.Check(ctx); err != nil || status == nil || status.Capped() || caps.Capped() {
				t.Fatal("no session room", err)
			}
			// A held body rides the next real push. A flush without a later
			// entry intentionally leaves that body in the queue.
			child := NewHarnessPiCustomMessageEntry(NewHarnessPiEntryId(), root.Id(), self.clock.Now(), "local-program-test", "history has room", false)
			if err := agent.journalWith(ctx, child, nil, false, ""); err != nil {
				t.Fatal("second journal node", err)
			}
			if err := record.Flush(ctx); err != nil {
				t.Fatal("granted history delivery", err)
			}
			if held, err := record.HeldBodies(place.Vault); err != nil || len(held) != 0 {
				t.Fatal("held after session quota", len(held), err)
			}
		}
		if _, err := core.programStandingReviewOf(ctx, run, HarnessToolGit, nil); err != nil {
			t.Fatal("active signed run", active, err)
		}
		if active == 1 {
			checkReviewBesideEntries(t, "a tool's", beside, func() error {
				_, err := core.programStandingReviewOf(ctx, run, HarnessToolGit, nil)
				return err
			})
		}
		// The network and Git transport here are isolated. The native member
		// resolver still checks its owner, scope, access and exact remote on each use.
		name := origin.threads.grants[0].Repository
		remote, err := ParseGitRemoteUrl(name)
		if err != nil {
			t.Fatal(err)
		}
		net := newHarnessTestNetwork()
		net.identity = core.Identity()
		net.repoKinds[remote.RepoId] = protocol.RepoKind_REPO_KIND_GENERAL
		net.remotes = func(kinds map[Id]protocol.RepoKind) map[Id]EvsRepoRemote {
			if kinds[remote.RepoId] != protocol.RepoKind_REPO_KIND_GENERAL {
				return nil
			}
			return map[Id]EvsRepoRemote{remote.RepoId: {Url: name}}
		}
		harness.network = net
		git := NewGitTool(harness, nil)
		git.evsOf = func(ctx context.Context, call *HarnessCall, target *GitRemoteUrl) (*EvsClient, error) {
			if target == nil || *target != *remote || core.Identity().SidecarId != place.Holder || !self.Auth().Reads(vault, place.Holder) {
				return nil, ErrSidecarApprovalAuthority
			}
			return fixture.Evs, ctx.Err()
		}
		harness.tools = newHarnessToolRegistry(harness, map[string]*HarnessToolSpec{
			HarnessToolGit: {Name: HarnessToolGit, Profiles: []HarnessProfile{HarnessProfileLocal},
				New: func(h *Harness) (HarnessTool, error) { return git, nil }},
		})
		harness.threads.harness = harness
		harness.threads.installWorkHost()
		if active == 1 {
			self.stage(t, ctx, core, agent, git, record, name)
			agent.fileProgramBranches(ctx)
			if err := record.Flush(ctx); err != nil {
				t.Fatal("branch flush", err)
			}
			return nil
		}
		versions, err := store.List(ctx)
		if err != nil || len(versions) != 1 {
			t.Fatal("expected one prior branch", len(versions), err)
		}
		proof := &programBranchProof{agent: agent, running: run, store: store, owner: place, version: versions[0], grant: origin.threads.grants[0]}
		if !proof.observed() {
			v := proof.version
			row := v.Thread
			t.Log("signed row", v.Forked, v.Flagged, v.Pending, v.Replaces == nil, v.WriterSidecarId == place.Holder, row.Unverified, row.Where.Oid != nil, row.Where.Count, row.Source.Kind, row.Found, row.State, row.WaitsOn)
			t.Log("scope", proof.grant.valid(DefaultProgramActionSettings()), proof.grant.Repository == row.Where.Repository, proof.grant.Branch == row.Where.Branch, run.Tainted())
			t.Fatal("the first run did not file a verified branch")
		}
		if groups := harness.reviewPrograms(ctx, versions); len(groups) != 1 || groups[*proof.version.Thread.Source.RunId] != origin.program {
			t.Fatal("review lost the signed program attribution")
		}
		if err := proof.current(ctx); err != nil {
			t.Fatal("previous run not verified", err)
		}
		checkReviewBesideEntries(t, "an earlier branch's", beside, func() error { return proof.current(ctx) })
		stale := agent.lease
		agent.lease = nil
		if proof.current(ctx) == nil {
			t.Fatal("scheduled grant substituted for current session")
		}
		agent.lease = stale
		// The authenticated head changes while the old lease still appears live locally.
		released := stale.claim
		released.Released = true
		stale.stateLock.Lock()
		version := stale.version
		stale.stateLock.Unlock()
		if _, err := stale.vault.write(ctx, released, version, harness.settings); err != nil {
			t.Fatal("retire session head", err)
		}
		if !stale.live() || proof.current(ctx) == nil || stale.live() {
			t.Fatal("accepted a stale session claim")
		}
		agent.lifeCancel()
		stale.release()
		agent.lease = take()
		agent.lifeCtx, agent.lifeCancel = agent.lease.lifetime()
		if agent.lease.claim.LeaseId == stale.claim.LeaseId || proof.current(ctx) != nil {
			t.Fatal("new current session was not verified")
		}
		self.checkTemplateRefusal(t, ctx, standing, proof)
		if err := proof.current(t.Context()); err == nil {
			t.Fatal("lost the active run and still accepted the claim")
		}
		other := *proof
		other.grant.Target = "other"
		if err := other.current(ctx); err == nil {
			t.Fatal("accepted a changed target")
		}
		config := self.follower.Client()
		config.startFork.Store(&ConfigForkError{N: self.net.n})
		refused := proof.current(ctx)
		config.startFork.Store(nil)
		if refused == nil {
			t.Fatal("a stale authorization was sufficient")
		}
		net.refused[protocol.AclAction_ACL_ACTION_WRITE] = map[Id]bool{remote.RepoId: true}
		if _, _, err := harness.threads.memberAccess(ctx, proof.version); err == nil {
			t.Fatal("revoked repository accepted")
		}
		delete(net.refused, protocol.AclAction_ACL_ACTION_WRITE)
		if _, _, err := harness.threads.memberAccess(ctx, proof.version); err != nil {
			t.Fatal("member access", err)
		}
		member := harness.threads.work.member
		called := 0
		var runner *threadMemberFinish
		harness.threads.work.member = func() ThreadFinishRunner {
			called++
			runner = member().(*threadMemberFinish)
			return runner
		}
		resolution := &InferCatalogResolution{Entry: &InferCatalogEntry{ContextWindow: 131072}}
		// An entry lands at every listing up to and past the view the earlier run's root is looked up in.
		viewed := beside(0, 0, func() {
			if _, err := agent.programThreadView(ctx, place); err != nil {
				t.Fatal("the run's own view", err)
			}
		})
		listed := beside(0, 0, func() {
			if _, err := store.List(ctx); err != nil {
				t.Fatal("the threads", err)
			}
		})
		beside(1, 2*viewed+listed+1, func() {
			if err := agent.openProgramThreads(ctx, resolution); err != nil {
				t.Fatal("scheduled opening", err)
			}
		})
		if called != 1 || runner.program == nil || runner.program.claimed == (Id{}) {
			t.Fatal("no verified scheduled claim", called)
		}
		if !run.Tainted() || len(agent.contextNodes) != 1 {
			observed, issue := store.Get(ctx, proof.version.Thread.Id)
			if issue == nil && observed != nil {
				t.Log("observed state, pending, flagged, checked", observed.Thread.State, observed.Pending, observed.Flagged, runner.checked)
			}
			t.Fatal("earlier work never reached its untrusted journal", run.Tainted(), len(agent.contextNodes), issue)
		}
		agent.finishPreviousProgramBranches(ctx)
		if called != 1 {
			t.Fatal("repeated scheduled action")
		}
		if err := record.Flush(ctx); err != nil {
			t.Fatal("completed thread", err)
		}
		if err := proof.current(ctx); err == nil {
			t.Fatal("published an already completed thread")
		}
		return nil
	}
	for day := 1; day <= 2; day++ {
		advance(time.Date(2026, time.December, day, 7, 0, 0, 0, time.UTC))
		result, err := scheduler.RunDue(ctx, schedule)
		if err != nil || result == nil || result.Outcome != ProgramScheduleCompleted || active != day {
			t.Fatal("signed occurrence", day, result, active, err)
		}
	}
	rows, err := store.List(ctx)
	if err != nil || len(rows) != 1 || rows[0].Thread.State != ThreadStateFinished || rows[0].Thread.Close == nil || rows[0].Thread.Close.Evidence != ThreadEvidenceReachable {
		t.Fatal("scheduled branch remained unverified", err)
	}
}

// Every run of the network writes to the one vault, so an entry can land beside any read of a review. Whichever it is,
// the review reads again and answers as it did without the entry.
func checkReviewBesideEntries(t *testing.T, whose string, beside func(first, last int, read func()) int, review func() error) {
	t.Helper()
	var err error
	listings := beside(0, 0, func() { err = review() })
	if err != nil || listings < 2 {
		t.Fatalf("%s review alone read the vault %d times: %v", whose, listings, err)
	}
	for at := 1; at <= listings; at++ {
		if again := beside(at, at, func() { err = review() }); err != nil || again < listings {
			t.Fatalf("%s review with an entry landing at read %d of %d read the vault %d times: %v", whose, at, listings, again, err)
		}
	}
}

// Send real commands through the Harness and bundled Git parser. Only this local
// synthetic remote is available. A tool message cannot supply observation evidence.
func (self *ProgramFinishWorldForTest) stage(t *testing.T, ctx context.Context, core *Sidecar, agent *harnessAgent, tool *GitTool, record *SidecarRecord, remote string) {
	t.Helper()
	run := agent.run
	agent.workspace = newHarnessTestWorkspace(t, 64*1024*1024)
	invoke := func(args ...string) {
		t.Helper()
		call := NewHarnessCall(&HarnessCallArgs{Run: run, AgentName: "fixture", Profile: HarnessProfileLocal, ToolCallId: NewHarnessPiEntryId(), ToolName: HarnessToolGit, Workspace: agent.workspace})
		if _, err := core.programStandingReview(ctx, call); err != nil {
			t.Fatal("active tool scope", args[0], err)
		}
		raw, err := json.Marshal(map[string][]string{"args": args})
		if err != nil {
			t.Fatal(err)
		}
		result, err := harnessRunToolCall(ctx, call, harnessToolSpecs[HarnessToolGit], tool, raw, nil)
		if err != nil {
			t.Fatal("signed tool", args[0], err)
		}
		details := &GitToolDetails{}
		if err := json.Unmarshal(result.result.Details, details); err != nil || details.ExitCode != 0 {
			t.Fatal("local Git operation", args[0], details.ExitCode, err)
		}
		if run.Tainted() || core.RunTainted(run.Id()) || record.writer.runs.RunTainted(run.Id()) {
			t.Fatal("the verified run and writer disagree on the active run", args[0])
		}
	}
	invoke("clone", remote, "report", "--branch", "main")
	invoke("switch", "-c", "nightly")
	if _, err := agent.workspace.WriteFile("report/README.md", []byte("verified nightly report\n")); err != nil {
		t.Fatal(err)
	}
	invoke("add", "-A")
	invoke("commit", "-m", "save nightly report")
	invoke("push", "-u", "origin", "nightly")
}

// The checked original can authorize its signed branch. Substituting even one
// template signal or removing the active grant cannot turn that into a merge.
// No mutation in this control reaches the signed log or the actual grant.
func (self *ProgramFinishWorldForTest) checkTemplateRefusal(t *testing.T, ctx context.Context, standing *ProgramStanding, proof *programBranchProof) {
	t.Helper()
	origin := proof.running.schedule
	record, store, err := standing.open()
	if err != nil {
		t.Fatal(err)
	}
	store.scheduleReader = proof.owner.Holder
	view, err := readProgramScheduleView(ctx, record, store)
	if err != nil {
		t.Fatal("checked proof source", err)
	}
	head := view.history.heads[origin.schedule]
	grant, err := origin.runner.programScheduleApproval(ctx, origin.approval)
	if err != nil || grant == nil {
		t.Fatal("missing active grant", err)
	}
	checked, err := standing.Check(ctx, origin.approval, grant.action, head.body)
	if err != nil {
		t.Fatal("the standing approval", err)
	}
	if err := proof.admitted(ctx, view, head, checked, grant.member, proof.owner.Holder); err != nil {
		t.Fatal("signed branch was not eligible before scope controls", err)
	}
	for _, test := range []string{"kind", "definition", "approval", "narrowing", "version", "owner"} {
		candidate := *checked
		version := *checked.Version
		definition := *version.Program
		scope := *checked.Scope
		member := grant.member
		candidate.Version, candidate.Scope = &version, &scope
		version.Program = &definition
		switch test {
		case "kind":
			definition.Kind = ProgramKindTemplate
		case "definition":
			definition.Template = &ProgramTemplate{}
		case "approval":
			scope.Template = &ProgramTemplateApproval{}
		case "narrowing":
			scope.Scope.FinishThreads = nil
		case "version":
			version.EntryId = NewId()
		case "owner":
			member = NewId()
		}
		if err := proof.admitted(ctx, view, head, &candidate, member, proof.owner.Holder); !errors.Is(err, ErrProgramScheduleRefused) {
			t.Fatal("accepted altered eligibility", test, err)
		}
	}
}
