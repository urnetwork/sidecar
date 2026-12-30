//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

// A teammate's session from a computer that runs ur daemon, which has no member replica and asks for no unlock (owner
// decision 1734): over the daemon's own team methods and a real SSH connection to the teammate's device, what is allowed,
// and each thing that stays refused. Synthetic values only.

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/urnetwork/sidecar/protocol"
)

// The daemon's core for one member, and the device of another, whose session they may be allowed.
type testDaemonTeamLink struct {
	core    *Sidecar
	keeper  *teamAgents
	devices *testSshDevices
	// what that device keeps of its answers to guests
	answers *harnessGuestAnswers
	record  *testLinkRecord
	methods map[string]*DaemonMethod
	clock   *harnessTestClock
	ref     TeamAgentRef
	// another session on that device
	other TeamAgentRef
	// one more device of this member's
	own Id
	// the network's rows before anything was allowed
	before *ConfigState
	dials  atomic.Int32
	// what happens to a dial, nil for a connection
	dialing func() error
}

// bySession is whether the network lets people ask for one session.
func newTestDaemonTeamLink(t *testing.T, bySession bool) *testDaemonTeamLink {
	t.Helper()
	testAgentRequestsImplemented(t)
	devices := newTestSshDevices(t)
	network, owner := devices.net, devices.net.owner
	if bySession {
		testAgentRequestsOn(t, network)
	}
	testSshOtherMember(t, devices)
	_, source, _, registration := testHarnessManagementHost(t, devices, true)
	world := &testDaemonTeamLink{devices: devices, record: &testLinkRecord{}, methods: map[string]*DaemonMethod{},
		ref:   TeamAgentRef{DeviceId: devices.desktop.sidecarId, AgentId: registration.AgentId},
		other: TeamAgentRef{DeviceId: devices.desktop.sidecarId, AgentId: Id{3}}}
	devices.server.target.agents[world.other.AgentId] = testHarnessManageAgent(devices.server.target, world.other.AgentId, Id{12}, "private", "fixture/example")
	answers, err := devices.server.local.core.guestAnswers()
	if err != nil {
		t.Fatal(err)
	}
	world.answers = answers
	// before the clock is read, so that it is a device of theirs at that time
	own := network.device("this member's other computer", network.ownerMemberId)
	network.admitDevice(owner, own, 0)
	world.own = own.sidecarId

	binding := testBindingFields()
	binding.NetworkId, binding.SidecarId, binding.IssuedAt = network.networkId, owner.sidecarId, time.UnixMilli(network.timeMs)
	_, clientSeed := testBindingSeeds()
	instance, _ := newTestSshEnrollment(t, binding, &sidecarIdentityKeys{identitySeed: owner.key.Seed(), clientKeySeed: clientSeed}, binding.Generation)
	core := newTestSshEnrolledSidecar(t, instance, network.networkId)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	core.ctx, world.core = ctx, core
	settings := *core.settings
	directory := *settings.Directory
	directory.AccessRequests = true
	settings.Directory = &directory
	core.settings = &settings
	core.storage.limits.limits = &QuotaLimits{Tier: quotaTierTeam}
	_, at := devices.local.registry.current()
	world.clock = newHarnessTestClock()
	world.clock.now = time.UnixMilli(at)
	core.clock, answers.clock = world.clock, world.clock
	client := newTestSshConfigClient(t, network)
	core.configFollower.Store(&SidecarConfigFollower{sidecar: core, state: NewMonitorValue(SidecarConfigFollowerStanding), client: client,
		ctx: ctx, cancel: cancel, clock: world.clock, log: core.log})
	t.Cleanup(core.InstallAuthority(client.Authority()))

	store := storeOf(t, instance, network.networkId, teamAgentsName)
	world.keeper = &teamAgents{sidecar: core, wake: make(chan struct{}, 1), links: map[Id]*teamAgentLink{}, tries: map[Id]*teamAgentTry{},
		store: func() (SidecarStore, error) { return store, nil }}
	world.keeper.ctx, world.keeper.cancel = context.WithCancel(ctx)
	registrations := []*sidecarComputeRegistration{
		newSidecarComputeRegistration(teamAgentsName, func(*Sidecar) (*teamAgents, error) { return world.keeper, nil }, nil),
		newSidecarComputeRegistration(agentsComponentName, func(*Sidecar) (*AgentsClient, error) { return source, nil }, nil),
	}
	for _, registration := range sidecarComputeRegistrations {
		if registration.name == sshKeysComponentName || registration.name == remoteHarnessComponentName {
			registrations = append(registrations, registration)
		}
	}
	core.compute.Store(newSidecarComputeComponents(core, registrations))
	t.Cleanup(world.keeper.end)
	keys, err := core.SshDeviceKeys()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := keys.Signer()
	if err != nil {
		t.Fatal(err)
	}
	testFileSshKey(network, owner, testConfigId("the daemon's own key"), signer.PublicKey().(ssh.CryptoPublicKey).CryptoPublicKey().(ed25519.PublicKey))
	world.before = network.log.State()

	detach, err := core.InstallSshDeviceHarnesses(RemoteHarnessHost{Observe: func(context.Context, RemoteHarnessTarget) (*RemoteHarnessObservation, error) {
		return &RemoteHarnessObservation{Allowed: true, Answered: true}, nil
	}}, func(ctx context.Context, networkId Id, deviceId Id) (net.Conn, error) {
		world.dials.Add(1)
		if world.dialing != nil {
			if err := world.dialing(); err != nil {
				return nil, err
			}
		}
		if networkId != network.networkId || deviceId != world.ref.DeviceId {
			return nil, ErrHarnessRpcRefused
		}
		_, conn, _ := devices.connect(t)
		return conn, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(detach)
	for _, method := range daemonTeamAgentsMethods(func() []DaemonNetwork {
		return []DaemonNetwork{{NetworkId: network.networkId, Sidecar: core}}
	}, world.record.writer) {
		world.methods[method.Name] = method
	}
	if scope, err := core.captureDaemonMemberTeamScope(t.Context(), network.ownerMemberId); err != nil || !scope.Current() {
		t.Fatalf("the daemon's own form gave no scope: %v", err)
	}
	if _, err := core.CaptureMemberTeamScope(t.Context(), network.ownerMemberId); !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Fatalf("a scope with no member replica: %v", err)
	}
	return world
}

// The other device's person allows the one session for an hour, and target names its device or, for a row that no approval
// can give, another.
func (self *testDaemonTeamLink) allow(t *testing.T, level protocol.AclAgentLevel, target Id) {
	t.Helper()
	at, network := self.clock.Now(), self.devices.net
	rows, request := testHarnessRequestRows(t, network, self.ref.DeviceId)
	folded, err := testAgentGrantFolded(t, network, rows, testAgentGrant(t, network, request, self.ref.DeviceId, self.ref.AgentId, level, at.Add(time.Hour).UnixMilli()), at)
	if err != nil {
		t.Fatal(err)
	}
	if target != self.ref.DeviceId {
		named := []*protocol.AclTarget{{SidecarId: target.Bytes()}}
		folded.Requests[len(folded.Requests)-1].Targets = named
		folded.Rules[len(folded.Rules)-1].Targets = named
	}
	self.store(folded)
}

func (self *testDaemonTeamLink) store(rows *protocol.AclRows) {
	state := configCopyState(self.before)
	state.aclRows = rows
	self.devices.net.log.state.Store(state)
}

// The person's call of one of the daemon's methods, its answer read into reply.
func (self *testDaemonTeamLink) call(t *testing.T, name string, params any, reply any) error {
	t.Helper()
	encoded, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := self.methods[name].Handler(t.Context(), &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: int64(os.Getpid())},
		NetworkId: self.devices.net.networkId, Sidecar: self.core, Params: encoded, Confirmed: true})
	if err != nil || reply == nil {
		return err
	}
	if encoded, err = json.Marshal(answer); err != nil {
		t.Fatal(err)
	}
	return json.Unmarshal(encoded, reply)
}

func (self *testDaemonTeamLink) use(t *testing.T, ref TeamAgentRef) *TeamAgentUse {
	t.Helper()
	use := &TeamAgentUse{}
	if err := self.call(t, DaemonMethodTeamAgentUse, &DaemonTeamAgentParams{Ref: &ref}, use); err != nil {
		t.Fatal(err)
	}
	return use
}

// ctx with the way that the daemon's methods hand down.
func (self *testDaemonTeamLink) way(ctx context.Context) context.Context {
	return withTeamAgentWay(ctx, &teamAgentWay{
		capture: self.core.captureDaemonMemberTeamScope,
		whileOpen: func(ctx context.Context) (context.Context, context.CancelFunc) {
			return harnessWhileOpen(ctx, self.core)
		},
		record: func(session *HarnessRemoteSession) error {
			return recordHarnessLink(self.core, func() (RecordWriter, error) { return self.record, nil }, session)
		},
	})
}

// Agent's work, which runs nothing here, ends as a run does once a stop reaches it: whoever asked hears of the stop only
// then. The caller holds the agent's lock.
func testHarnessEndsWhenStoppedWithLock(agent *harnessAgent) {
	idle := make(chan struct{})
	agent.idle = idle
	agent.cancelRun = sync.OnceFunc(func() {
		// the stop holds the agent's lock
		go func() {
			agent.stateLock.Lock()
			defer agent.stateLock.Unlock()
			agent.running, agent.stopping, agent.guests = false, false, nil
			close(idle)
		}()
	})
}

// Waits for the record to say that count links ended.
func (self *testDaemonTeamLink) awaitEnded(t *testing.T, count int) {
	t.Helper()
	deadline := time.After(testScaled(time.Minute))
	for {
		changed := self.record.next()
		opened, closed := self.record.counts()
		if closed == count {
			return
		}
		select {
		case <-changed:
		case <-deadline:
			t.Fatalf("%d links opened and %d ended, want %d ended", opened, closed, count)
		}
	}
}

// The way in: the person sees whether the session works, in the list and by itself, gives it a task and stops that, over one
// link that is written into this computer's record. The device's other session stays closed to them.
func TestDaemonTeamAgentOfATeammate(t *testing.T) {
	world := newTestDaemonTeamLink(t, true)
	world.allow(t, testAgentLevels[1], world.ref.DeviceId)
	if use := world.use(t, world.ref); use.Work == TeamAgentAway || use.Work == TeamAgentOver || !use.CanSend || use.CanStop {
		t.Fatalf("the session is told as %+v after %d dials", use, world.dials.Load())
	}
	list := &TeamAgents{}
	if err := world.call(t, DaemonMethodTeamAgents, &DaemonTeamAgentParams{}, list); err != nil {
		t.Fatal(err)
	}
	if len(list.Agents) != 1 || list.Agents[0].TeamAgentRef != world.ref || list.Agents[0].Given == nil || list.Agents[0].Work != TeamAgentWaits {
		t.Fatalf("the list holds %+v", list.Agents)
	}

	// while it works for its own person it takes no task, and there is nothing of the guest's to stop
	testHarnessAtWork(world.devices.agent)
	world.devices.agent.workActivity.setRunning(world.devices.agent.id, true)
	operation := world.devices.agent.workActivity.begin(world.devices.agent.id, world.devices.agent.harness.clock, "fixture model", false, nil)
	defer operation.finish()
	if use := world.use(t, world.ref); use.Work != TeamAgentWorks || use.CanSend || use.CanStop {
		t.Errorf("at work for its person it is told as %s, can send %v, can stop %v", use.Work, use.CanSend, use.CanStop)
	}
	task := &DaemonTeamAgentTaskParams{Ref: world.ref, TaskId: NewId(), Text: "check this"}
	if err := world.call(t, DaemonMethodTeamAgentTask, task, nil); !errors.Is(err, ErrTeamAgentBusy) {
		t.Errorf("a task while it works: %v", err)
	}
	if err := world.call(t, DaemonMethodTeamAgentStop, &DaemonTeamAgentParams{Ref: &world.ref}, nil); err != nil || world.devices.agent.stopped {
		t.Errorf("a stop with nothing to stop: %v, stopped %v", err, world.devices.agent.stopped)
	}

	// what the guest does there is theirs to stop
	acl, err := world.devices.net.log.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	grant := acl.requestedAgentGrant(AclSidecarSubject(world.devices.net.owner.sidecarId), AclSidecarSubject(world.ref.DeviceId), world.ref.AgentId, world.clock.Now(), nil)
	work := harnessGuestWork(grant, world.devices.net.owner.sidecarId)
	if _, err := world.answers.begin(work.guests[0], "fix", NewId(), "check this", false); err != nil {
		t.Fatal(err)
	}
	func() {
		world.devices.agent.stateLock.Lock()
		defer world.devices.agent.stateLock.Unlock()
		world.devices.agent.guests = work.guests
		testHarnessEndsWhenStoppedWithLock(world.devices.agent)
	}()
	if use := world.use(t, world.ref); use.CanSend || !use.CanStop || use.Answer == nil || use.Answer.State != TeamAgentAnswerWorking {
		t.Errorf("at work for the guest it is told as %+v", use)
	}
	if err := world.call(t, DaemonMethodTeamAgentStop, &DaemonTeamAgentParams{Ref: &world.ref}, nil); err != nil || !world.devices.agent.stopped {
		t.Errorf("a stop: %v, stopped %v", err, world.devices.agent.stopped)
	}

	// a limit that is spent is what the person reads
	if err := world.answers.ended(work.guests[0], "", TeamAgentHeldLimit); err != nil {
		t.Fatal(err)
	}
	if use := world.use(t, world.ref); use.Held != TeamAgentHeldLimit || use.Work == TeamAgentAway {
		t.Errorf("with its limit spent it is told as %+v", use)
	}

	// the other session of that device: not by the methods, and not on the link that stands
	if use := world.use(t, world.other); use.Work != TeamAgentOver || use.CanSend || use.CanStop {
		t.Errorf("another session there is told as %+v", use)
	}
	if err := world.call(t, DaemonMethodTeamAgentTask, &DaemonTeamAgentTaskParams{Ref: world.other, TaskId: NewId(), Text: "check this"}, nil); !errors.Is(err, ErrTeamAgentGone) {
		t.Errorf("a task for another session there: %v", err)
	}
	if err := world.call(t, DaemonMethodTeamAgentStop, &DaemonTeamAgentParams{Ref: &world.other}, nil); !errors.Is(err, ErrTeamAgentGone) {
		t.Errorf("a stop of another session there: %v", err)
	}
	if opened, closed := world.record.counts(); opened != 1 || closed != 0 || world.dials.Load() != 1 {
		t.Errorf("%d links recorded, %d of them ended, %d dials", opened, closed, world.dials.Load())
	}
	if receipt := world.record.receipts[0]; !slices.Equal(receipt.GetOwner(), world.ref.DeviceId.Bytes()) || receipt.GetSshUser() != "agent" {
		t.Errorf("the link is recorded as %+v", receipt)
	}
	if _, err := world.keeper.askState(world.way(t.Context()), world.other); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Errorf("another session there, asked on the link: %v", err)
	}
}

// Nobody but the daemon's checked person takes that way, also while their link stands, and it leads to nothing but a
// session of another member's that its person allowed.
func TestDaemonTeamAgentWayIsNarrow(t *testing.T) {
	ask := func(world *testDaemonTeamLink, ctx context.Context) error {
		_, err := world.keeper.askState(ctx, world.ref)
		return err
	}
	world := newTestDaemonTeamLink(t, true)
	world.allow(t, testAgentLevels[1], world.ref.DeviceId)
	tool := harnessCallContext(world.way(t.Context()), &HarnessCall{})
	for _, linked := range []bool{false, true} {
		if linked {
			if err := ask(world, world.way(t.Context())); err != nil {
				t.Fatal(err)
			}
		}
		dials := world.dials.Load()
		for name, ctx := range map[string]context.Context{
			"an agent's tool": tool, "a caller that no method checked": t.Context(),
			"a program's export or share": withDaemonMemberTeamScope(t.Context()),
		} {
			if err := ask(world, ctx); err == nil {
				t.Errorf("%s reached the session, a link standing: %v", name, linked)
			}
		}
		if _, err := world.core.TeamAgentUse(tool, world.ref); !errors.Is(err, ErrTeamAgentPerson) {
			t.Errorf("an agent's tool asked for the session: %v", err)
		}
		if _, err := world.core.ManageRemoteHarness(t.Context(), "device:"+world.ref.DeviceId.String()); err == nil {
			t.Error("the device's management opened")
		}
		if world.dials.Load() != dials {
			t.Errorf("%d dials by those who are refused", world.dials.Load()-dials)
		}
	}
	world.awaitEnded(t, 1)

	dials := world.dials.Load()
	if err := world.keeper.withLink(world.way(t.Context()), world.own, func(context.Context, *HarnessRemoteSession) error { return nil }); !errors.Is(err, ErrRemoteHarnessUnavailable) {
		t.Errorf("one of the person's own devices: %v", err)
	}
	world.allow(t, testAgentLevels[1], world.own)
	acl, err := world.devices.net.log.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	// a row that allowed one of another member's gives nothing at a device of the person's own
	from, own, at := AclSidecarSubject(world.devices.net.owner.sidecarId), AclSidecarSubject(world.own), world.clock.Now()
	if member := acl.harnessDeviceMember(own, at.UnixMilli()); member == (Id{}) || member != acl.harnessDeviceMember(from, at.UnixMilli()) {
		t.Fatalf("the device isn't the person's own: %s", member)
	}
	if grant := acl.requestedManagement(from, own, at, nil); grant != nil {
		t.Errorf("a row gives one of the person's own devices: %q", grant)
	}
	if session, requested, err := world.core.requestedDeviceManagementBy(t.Context(), teamAgentWayOf(world.way(t.Context())), "device:"+world.own.String()); session != nil || requested || err != nil {
		t.Errorf("one of the person's own devices, under such a row: opened %v, asked for %v, %v", session != nil, requested, err)
	}
	if world.dials.Load() != dials {
		t.Errorf("%d dials to the person's own device", world.dials.Load()-dials)
	}
}

// A grant of every session there is no grant of one: the daemon's way refuses it before it dials. Such a grant can only be
// from before the network lets people ask for one session.
func TestDaemonTeamAgentWayTakesNoGrantOfAll(t *testing.T) {
	world := newTestDaemonTeamLink(t, false)
	state, _ := testHarnessActivated(t, world.devices.net, world.ref.DeviceId, world.clock.Now())
	world.devices.net.log.state.Store(state)
	if _, requested, err := world.core.requestedDeviceManagementBy(t.Context(), teamAgentWayOf(world.way(t.Context())), "device:"+world.ref.DeviceId.String()); !requested ||
		!errors.Is(err, ErrHarnessRpcRefused) || world.dials.Load() != 0 {
		t.Errorf("under a grant of every session there: %v, %d dials", err, world.dials.Load())
	}
}

// Once the access has ended or was taken back, the link is of no use any more and the person reads that it is over, not that
// the device can't be reached, also where that happens while the device is asked. A device that doesn't answer is away.
func TestDaemonTeamAgentReadsTheEnd(t *testing.T) {
	for name, over := range map[string]func(world *testDaemonTeamLink){
		"ended":      func(world *testDaemonTeamLink) { world.clock.Advance(2 * time.Hour) },
		"taken back": func(world *testDaemonTeamLink) { world.devices.net.log.state.Store(world.before) },
	} {
		world := newTestDaemonTeamLink(t, true)
		world.allow(t, testAgentLevels[1], world.ref.DeviceId)
		if use := world.use(t, world.ref); use.Work != TeamAgentWaits {
			t.Fatalf("%s: before that it is told as %+v", name, use)
		}
		over(world)
		dials := world.dials.Load()
		requireOver := func(when string) {
			t.Helper()
			if use := world.use(t, world.ref); use.Work != TeamAgentOver || use.CanSend || use.CanStop {
				t.Errorf("%s, %s: it is told as %+v", name, when, use)
			}
			if err := world.call(t, DaemonMethodTeamAgentTask, &DaemonTeamAgentTaskParams{Ref: world.ref, TaskId: NewId(), Text: "check this"}, nil); !errors.Is(err, ErrTeamAgentGone) {
				t.Errorf("%s, %s: a task: %v", name, when, err)
			}
			if err := world.call(t, DaemonMethodTeamAgentStop, &DaemonTeamAgentParams{Ref: &world.ref}, nil); !errors.Is(err, ErrTeamAgentGone) {
				t.Errorf("%s, %s: a stop: %v", name, when, err)
			}
		}
		requireOver("afterwards")
		if name == "taken back" {
			// the time of the network's log is what a link is checked by, and only its rows moved here
			if _, err := world.keeper.askState(world.way(t.Context()), world.ref); err == nil || world.dials.Load() != dials {
				t.Errorf("%s: the link that stood still answers: %v, %d dials more", name, err, world.dials.Load()-dials)
			}
			world.awaitEnded(t, 1)
		}
	}

	for _, taken := range []bool{false, true} {
		world := newTestDaemonTeamLink(t, true)
		allowed := func() { world.allow(t, testAgentLevels[1], world.ref.DeviceId) }
		world.dialing = func() error {
			if taken {
				world.devices.net.log.state.Store(world.before)
			}
			return errors.New("the device doesn't answer")
		}
		work, refusal := TeamAgentAway, func(err error) bool { return err != nil && !errors.Is(err, ErrTeamAgentGone) }
		if taken {
			work, refusal = TeamAgentOver, func(err error) bool { return errors.Is(err, ErrTeamAgentGone) }
		}
		allowed()
		if use := world.use(t, world.ref); use.Work != work {
			t.Errorf("asked while the device is away, taken back meanwhile %v: %+v", taken, use)
		}
		allowed()
		if err := world.call(t, DaemonMethodTeamAgentTask, &DaemonTeamAgentTaskParams{Ref: world.ref, TaskId: NewId(), Text: "check this"}, nil); !refusal(err) {
			t.Errorf("a task while the device is away, taken back meanwhile %v: %v", taken, err)
		}
		allowed()
		if err := world.call(t, DaemonMethodTeamAgentStop, &DaemonTeamAgentParams{Ref: &world.ref}, nil); !refusal(err) {
			t.Errorf("a stop while the device is away, taken back meanwhile %v: %v", taken, err)
		}
		allowed()
		list := &TeamAgents{}
		if err := world.call(t, DaemonMethodTeamAgents, &DaemonTeamAgentParams{}, list); err != nil || len(list.Agents) != 1 {
			t.Fatalf("the list: %+v, %v", list.Agents, err)
		}
		if row := list.Agents[0]; (row.Given == nil) != taken || !taken && row.Work != TeamAgentAway || taken && row.Work != "" {
			t.Errorf("the list while the device is away, taken back meanwhile %v: %+v", taken, row)
		}
		if opened, _ := world.record.counts(); opened != 0 {
			t.Errorf("%d links recorded with no answer", opened)
		}
	}
}

// A link that this computer's record doesn't take is refused, and one that stands ends once the computer's keys are locked.
func TestDaemonTeamAgentLinkIsRecordedAndEndsWithALock(t *testing.T) {
	world := newTestDaemonTeamLink(t, true)
	world.allow(t, testAgentLevels[1], world.ref.DeviceId)
	world.record.refuse = true
	if use := world.use(t, world.ref); use.Work != TeamAgentAway || use.CanSend {
		t.Errorf("a link that nothing records: %+v", use)
	}
	world.record.refuse = false
	if use := world.use(t, world.ref); use.Work != TeamAgentWaits {
		t.Fatalf("once it is recorded: %+v", use)
	}
	dials := world.dials.Load()
	world.core.instance.Lock()
	world.awaitEnded(t, 1)
	if _, err := world.keeper.askState(world.way(t.Context()), world.ref); err == nil || world.dials.Load() != dials {
		t.Errorf("with the keys locked: %v, %d dials more", err, world.dials.Load()-dials)
	}
}
