//go:build !ios_extension && !sidecar_http && !js

// The retirement of ended agents' cards that a Sidecar runs by itself (agents_retire.go, DESIGN-COMPUTE §20.5): what is
// retired and what is not, a card that fails beside others or that a list has no room for, an agent that runs again
// meanwhile, a wrong clock, and a registration that ends.

package sidecar

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"
)

// A cards world whose timers the test fires, each check due RetireAfterIdle after the last.
func newTestAgentRetireWorld(t *testing.T) *testAgentCardsWorld {
	world := newTestAgentCardsWorld(t)
	timers := newHarnessTestClock()
	timers.now = world.clock.Now()
	world.timers = timers
	world.settings.RetireCheckInterval = world.settings.RetireAfterIdle
	return world
}

// Runs client's retirement until the test ends; each write of a card is told on the channel.
func (self *testAgentCardsWorld) runRetire(client *AgentsClient) <-chan struct{} {
	self.t.Helper()
	written := make(chan struct{}, 16)
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		repoId := self.agentsRepos[self.member]
		self.watchers[repoId] = append(self.watchers[repoId], &testAgentsWatcher{prefixes: []string{"cards"}, changes: func(change *EvsRepoChange) { written <- struct{}{} }})
	}()
	ctx, cancel := context.WithCancel(self.t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		client.runRetire(ctx)
	}()
	self.t.Cleanup(func() {
		cancel()
		<-done
	})
	return written
}

// Waits for the retirement's next check to be due at a time, the last one over.
func (self *testAgentCardsWorld) awaitRetireDue() {
	self.t.Helper()
	ctx, cancel := context.WithTimeout(self.t.Context(), sidecarTestTimeout)
	defer cancel()
	if err := self.timers.AwaitTimers(ctx, 1); err != nil {
		self.t.Fatal(err)
	}
}

// Waits for count writes of cards.
func (self *testAgentCardsWorld) awaitCardWrites(written <-chan struct{}, count int) {
	self.t.Helper()
	for i := 0; i < count; i += 1 {
		select {
		case <-written:
		case <-time.After(sidecarTestTimeout):
			self.t.Fatalf("%d of %d cards were written", i, count)
		}
	}
}

// Registers an agent of client's under each name.
func (self *testAgentCardsWorld) registerAll(client *AgentsClient, names ...string) {
	self.t.Helper()
	for _, name := range names {
		if _, err := client.Register(self.ctx, &AgentRegisterArgs{Name: name, Harness: "ur 1.0"}); err != nil {
			self.t.Fatal(err)
		}
	}
}

// The names of the cards that stand and are not retired.
func (self *testAgentCardsWorld) standingNames(client *AgentsClient) []string {
	self.t.Helper()
	views, err := client.Cards(self.ctx, false)
	if err != nil {
		self.t.Fatal(err)
	}
	names := []string{}
	for _, view := range views {
		names = append(names, string(view.Card.Name))
	}
	slices.Sort(names)
	return names
}

// Nobody asks for it: any untagged device of the member retires what wrote no status for 30 days and leaves what did,
// though one card's write fails, which goes again after RetireRetryWait.
func TestIdleAgentsRetireByThemselves(t *testing.T) {
	world := newTestAgentRetireWorld(t)
	laptop, phone := world.client(world.laptop), world.client(world.phone)
	world.registerAll(laptop, "at-work", "gone", "long-gone")
	written := world.runRetire(phone)
	world.awaitRetireDue()
	if names := world.standingNames(laptop); len(names) != 3 {
		t.Fatalf("the first check left %q", names)
	}
	world.timers.Sleep(2 * time.Hour)
	if err := laptop.WriteStatus(world.ctx, &AgentStatusWrite{Name: "at-work", Status: &AgentStatus{State: AgentStateIdle, Updated: world.now()}}); err != nil {
		t.Fatal(err)
	}
	func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.nextWriteErrs = []error{errTestAgentsAway}
	}()
	world.timers.Advance(world.settings.RetireAfterIdle - 2*time.Hour)
	world.awaitCardWrites(written, 1)
	world.awaitRetireDue()
	if names := world.standingNames(laptop); len(names) != 2 || !slices.Contains(names, "at-work") {
		t.Fatalf("a check whose first write failed left %q", names)
	}
	world.timers.Advance(world.settings.RetireRetryWait)
	world.awaitCardWrites(written, 1)
	if names := world.standingNames(laptop); !slices.Equal(names, []string{"at-work"}) {
		t.Fatalf("the check after it left %q", names)
	}
}

// AgentRevoke's cards go with the agent's own device, once its repos are reached; one that can't be judged holds none of
// the others.
func TestRevokedAgentsRetireByThemselves(t *testing.T) {
	world := newTestAgentRetireWorld(t)
	laptop := world.client(world.laptop)
	world.registerAll(laptop, "a-revoked", "b-revoked", "standing")
	revokedOf := laptop.args.AgentRevoked
	laptop.args.AgentRevoked = func(agentId Id) (bool, error) {
		if agentId == world.agentIds[world.laptop]["standing"] {
			return false, errTestAgentsAway
		}
		return revokedOf(agentId)
	}
	written := world.runRetire(laptop)
	world.awaitRetireDue()
	func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		for _, name := range []string{"a-revoked", "b-revoked"} {
			world.revoked[world.agentIds[world.laptop][name]] = true
		}
	}()
	laptop.wakeRetire()
	world.awaitCardWrites(written, 2)
	if names := world.standingNames(laptop); !slices.Equal(names, []string{"standing"}) {
		t.Fatalf("the revoked agents' device left %q", names)
	}
}

// Every ended agent's card is retired, past what a list shows: the revoked ones by their own device, the idle ones by
// another device of the member.
func TestEndedAgentsRetirePastAListsLength(t *testing.T) {
	world := newTestAgentCardsWorld(t)
	laptop, phone := world.client(world.laptop), world.client(world.phone)
	world.registerAll(laptop, "a-revoked", "b-revoked", "c-idle", "d-idle")
	for _, name := range []string{"a-revoked", "b-revoked"} {
		world.revoked[world.agentIds[world.laptop][name]] = true
	}
	world.settings.CardListMaxCount = 1
	if retired, err := laptop.RetireRevoked(world.ctx); err != nil || !slices.Equal(retired, []AgentName{"a-revoked", "b-revoked"}) {
		t.Errorf("the revoked agents retired: %q, %v", retired, err)
	}
	world.clock.Set(world.now().Add(world.settings.RetireAfterIdle))
	if retired, err := phone.RetireIdle(world.ctx); err != nil || !slices.Equal(retired, []AgentName{"c-idle", "d-idle"}) {
		t.Errorf("the idle agents retired: %q, %v", retired, err)
	}
}

// A card its store does not give may be an ended agent's: the others retire at that check, and it ends in an error, which
// has it go again after RetireRetryWait and not a day later.
func TestRetirementBesideACardNotRead(t *testing.T) {
	for _, check := range []struct {
		what   string
		retire func(client *AgentsClient, ctx context.Context) ([]AgentName, error)
	}{{what: "revoked", retire: (*AgentsClient).RetireRevoked}, {what: "idle", retire: (*AgentsClient).RetireIdle}} {
		world := newTestAgentCardsWorld(t)
		laptop := world.client(world.laptop)
		world.registerAll(laptop, "a-away", "b-gone")
		for _, agentId := range world.agentIds[world.laptop] {
			world.revoked[agentId] = check.what == "revoked"
		}
		world.clock.Set(world.now().Add(world.settings.RetireAfterIdle))
		away := refuseTestAgentCard(laptop, "a-away")
		if retired, err := check.retire(laptop, world.ctx); err == nil || !slices.Equal(retired, []AgentName{"b-gone"}) {
			t.Errorf("the %s agents beside a card not given: %q, %v", check.what, retired, err)
		}
		away.Store(false)
		if retired, err := check.retire(laptop, world.ctx); err != nil || !slices.Equal(retired, []AgentName{"a-away"}) {
			t.Errorf("the %s agents once it is given: %q, %v", check.what, retired, err)
		}
	}
}

// An agent that starts again as its own device finds its card idle keeps it: its messages would be refused otherwise.
func TestRetirementLeavesAnAgentThatRunsAgain(t *testing.T) {
	world := newTestAgentRetireWorld(t)
	laptop := world.client(world.laptop)
	world.registerAll(laptop, "back")
	world.timers.Sleep(world.settings.RetireAfterIdle)
	world.beforeWrite = func() {
		if _, err := laptop.Register(world.ctx, &AgentRegisterArgs{Name: "back", Harness: "ur 1.1"}); err != nil {
			t.Error(err)
		}
	}
	retired, err := laptop.RetireIdle(world.ctx)
	if err != nil || len(retired) != 0 {
		t.Fatalf("retired %q: %v", retired, err)
	}
	if view, err := laptop.Card(world.ctx, "back"); err != nil || view.Card.IsRetired() || view.Card.Harness != "ur 1.1" {
		t.Fatalf("the card of an agent that runs again: %+v, %v", view, err)
	}
}

// A device whose clock is measured wrong retires no one for idleness: a month fast, it would retire agents at work.
func TestWrongClockRetiresNoIdleAgent(t *testing.T) {
	world := newTestAgentRetireWorld(t)
	laptop := world.client(world.laptop)
	world.registerAll(laptop, "at-work", "revoked")
	world.revoked[world.agentIds[world.laptop]["revoked"]] = true
	world.timers.Sleep(world.settings.RetireAfterIdle)
	defer SetDeviceClockSkewSource(nil)
	SetDeviceClockSkewSource(testDeviceClockSource{Known: true, Wrong: true, DeviceAheadMillis: world.settings.RetireAfterIdle.Milliseconds()})
	if err := laptop.retireEnded(world.ctx); err != nil {
		t.Fatal(err)
	}
	if names := world.standingNames(laptop); !slices.Equal(names, []string{"at-work"}) {
		t.Fatalf("a device a month fast left %q", names)
	}
	SetDeviceClockSkewSource(nil)
	if err := laptop.retireEnded(world.ctx); err != nil {
		t.Fatal(err)
	}
	if names := world.standingNames(laptop); len(names) != 0 {
		t.Fatalf("a device whose clock is right left %q", names)
	}
}

// A repo that tells a test of each status it is asked for, first.
type testAgentsStatusHeardRepo struct {
	AgentsRepoAccess
	heard func()
}

// Tells of a status before it answers.
func (self *testAgentsStatusHeardRepo) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	if strings.HasPrefix(args.Path, agentStatusDirectory+"/") {
		self.heard()
	}
	return self.AgentsRepoAccess.History(ctx, args)
}

// A daemon that just started has measured no clock yet, and its first reads do: found wrong by then, it retires no one
// for idleness.
func TestClockFoundWrongInAPassRetiresNoIdleAgent(t *testing.T) {
	world := newTestAgentRetireWorld(t)
	laptop := world.client(world.laptop)
	world.registerAll(laptop, "at-work")
	defer SetDeviceClockSkewSource(nil)
	access := laptop.args.Repo
	laptop.args.Repo = func(repoId Id) AgentsRepoAccess {
		return &testAgentsStatusHeardRepo{AgentsRepoAccess: access(repoId), heard: func() {
			SetDeviceClockSkewSource(testDeviceClockSource{Known: true, Wrong: true, DeviceAheadMillis: world.settings.RetireAfterIdle.Milliseconds()})
		}}
	}
	world.timers.Sleep(world.settings.RetireAfterIdle)
	if err := laptop.retireEnded(world.ctx); err != nil {
		t.Fatal(err)
	}
	if names := world.standingNames(laptop); !slices.Equal(names, []string{"at-work"}) {
		t.Fatalf("a device a month fast, found so in its first pass, left %q", names)
	}
}

// AgentRevoke has the agent's card retire now, not at the next day's check: the person who ended the registration is told
// that it does, and until then every device shows the agent and sends it messages.
func TestAgentRevokeHasTheCardRetire(t *testing.T) {
	core, _, _ := newAgentTestSidecar(t)
	core.compute.Store(newSidecarComputeComponents(core, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(agentsComponentName, newSidecarAgents, nil)}))
	client, err := core.AgentsClient()
	if err != nil {
		t.Fatal(err)
	}
	agentId, err := core.ResolveAgentId("fix")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-client.retireWake:
		t.Fatal("a registration that stands has its card retire")
	default:
	}
	if err := core.AgentRevoke(agentId); err != nil {
		t.Fatal(err)
	}
	select {
	case <-client.retireWake:
	default:
		t.Fatal("the ended registration's card waits for the next check")
	}
}

// An app has no daemon to measure its device's clock: its Sidecar's own api calls do, and one they find wrong retires no
// one for idleness either.
func TestWrongClockAnAppMeasuresRetiresNoIdleAgent(t *testing.T) {
	world := newTestAgentRetireWorld(t)
	laptop := world.client(world.laptop)
	world.registerAll(laptop, "at-work")
	world.timers.Sleep(world.settings.RetireAfterIdle)
	skew := DeviceClockSkew{Known: true, Wrong: true, DeviceAheadMillis: world.settings.RetireAfterIdle.Milliseconds()}
	laptop.args.ClockSkew = func() DeviceClockSkew { return skew }
	if err := laptop.retireEnded(world.ctx); err != nil {
		t.Fatal(err)
	}
	if names := world.standingNames(laptop); !slices.Equal(names, []string{"at-work"}) {
		t.Fatalf("an app a month fast left %q", names)
	}
	skew = DeviceClockSkew{Known: true}
	if err := laptop.retireEnded(world.ctx); err != nil {
		t.Fatal(err)
	}
	if names := world.standingNames(laptop); len(names) != 0 {
		t.Fatalf("an app whose clock is right left %q", names)
	}
	// the client of every Sidecar has its Sidecar's measure
	core, clocks := testComputeSidecar(), newTestApiClockWorld(t, world.settings.RetireAfterIdle)
	core.sidecarApi = clocks.api
	client, err := newSidecarAgents(core)
	if err != nil {
		t.Fatal(err)
	}
	if client.clockWrong() {
		t.Fatal("a clock that nothing measured is wrong")
	}
	if err := clocks.api.RemoveClient(world.ctx, NewId()); err != nil {
		t.Fatal(err)
	}
	if !client.clockWrong() {
		t.Fatal("a Sidecar's agents are not told that api finds its clock wrong")
	}
}

// A device with its identity whose agents and their upkeep run until ctx ends.
func newTestAgentsUpkept(t *testing.T, ctx context.Context) (*Sidecar, *AgentsClient) {
	t.Helper()
	core, _, _ := newIdentityTestSidecar(t)
	core.ctx = ctx
	// the components stand before the identity comes, as at a start
	identity := core.identity
	core.identity = nil
	core.compute.Store(newSidecarComputeComponents(core, slices.DeleteFunc(slices.Clone(sidecarComputeRegistrations),
		func(registration *sidecarComputeRegistration) bool {
			return registration.name != agentsComponentName && registration.name != agentsUpkeepComponentName
		})))
	func() {
		core.stateLock.Lock()
		defer core.stateLock.Unlock()
		core.identity = identity
	}()
	core.passes.Set(sidecarPass{wakeCount: 1})
	client, err := core.AgentsClient()
	if err != nil {
		t.Fatal(err)
	}
	return core, client
}

// A Sidecar runs its agents' retirement for its lifetime, and has it check once its network's authority is installed.
func TestSidecarRetiresItsEndedAgents(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), sidecarTestTimeout)
	defer cancel()
	_, running := newTestAgentsUpkept(t, ctx)
	for range 3 {
		// the second wake has room only once the loop took the first
		select {
		case running.retireWake <- struct{}{}:
		case <-ctx.Done():
			t.Fatal("nothing takes the retirement's wakes")
		}
	}
	ended, end := context.WithCancel(context.Background())
	end()
	core, client := newTestAgentsUpkept(t, ended)
	defer core.InstallAuthority(newTestActAuthority())()
	select {
	case <-client.retireWake:
	default:
		t.Fatal("an authority's installation woke no retirement")
	}
}
