//go:build !ios_extension && !sidecar_http && !js

// How long an import has been idle, what of it stops, wakes, comes back or is set up again, and what the person is told
// of each (§43.7).
package sidecar

import (
	"cmp"
	"context"
	"errors"
	"net"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
	"weak"

	"github.com/urnetwork/sidecar/protocol"
)

// An import is idle from the first look that finds neither a turn nor its person, never earlier, and its age is no part
// of the revision a review stands on.
func TestProgramImportRoomsIdle(t *testing.T) {
	world := newImportRoomsTestWorld(t)
	snapshot, seal := world.get()
	start := world.clock.Now()
	look := func(want time.Duration, idle bool) *programImportObservation {
		t.Helper()
		observed, err := world.rooms.importObservation(world.ctx, world.target, "2027-01")
		if err != nil || observed.snapshot != snapshot || observed.seal != seal || !observed.restored || observed.waking || observed.fresh {
			t.Fatal(observed, err)
		}
		if (observed.idle != nil) != idle || idle && *observed.idle != want {
			t.Fatalf("idle %v, want %v (%t)", observed.idle, want, idle)
		}
		return observed
	}
	reference := &ProgramImportReference{Fields: &protocol.ImportFields{IdleStop: 30}}
	first := look(0, true)
	world.clock.set(start.Add(29 * time.Minute))
	if late := look(29*time.Minute, true); late.revision != first.revision || late.idleFor(reference) {
		t.Fatal("an import before its idle stop", late.revision, first.revision)
	}
	world.clock.set(start.Add(30 * time.Minute))
	if due := look(30*time.Minute, true); !due.idleFor(reference) {
		t.Fatal("no idle stop at its 30 minutes")
	}
	for name, busy := range map[string]func(bool){
		"a turn": func(on bool) {
			world.driver.agent.Status = AgentStateIdle
			if on {
				world.driver.agent.Status = AgentStateWorking
			}
		},
		"its person": func(on bool) { world.driver.attached = on },
	} {
		busy(true)
		if observed := look(0, false); observed.idleFor(reference) {
			t.Fatal("stopped under", name)
		}
		busy(false)
		look(0, true)
		world.clock.set(world.clock.Now().Add(7 * time.Minute))
		look(7*time.Minute, true)
	}
	if (&programImportObservation{}).idleFor(reference) || (&programImportObservation{idle: new(time.Duration)}).idleFor(&ProgramImportReference{Fields: &protocol.ImportFields{}}) {
		t.Fatal("idle with nothing said")
	}
}

// An import whose link ended with this device's last process is stopped at its idle stop and at its budget all the same,
// though neither its month nor its files would give it a new link any more. One that goes on gets that link, also where
// its month could not be read.
func TestProgramImportKeeperStopsBeforeItLinks(t *testing.T) {
	reference := &ProgramImportReference{Fields: &protocol.ImportFields{IdleStop: 30}}
	refused, unread, unstopped := errors.New("no link"), errors.New("the month could not be read"), errors.New("the stop failed")
	for name, test := range map[string]struct {
		idle  time.Duration
		bound bool
		spent bool
		month error
		link  error
		did   []string
		errs  []error
	}{
		"idle":                     {idle: 30 * time.Minute, link: refused, did: []string{"stop idle"}},
		"spent":                    {spent: true, link: refused, did: []string{"stop spent"}},
		"spent and its stop fails": {spent: true, month: unstopped, link: refused, did: []string{"stop spent"}, errs: []error{unstopped}},
		"goes on":                  {idle: 29 * time.Minute, did: []string{"stop spent", "link"}},
		"goes on without a link":   {link: refused, did: []string{"stop spent", "link"}, errs: []error{refused}},
		"month not read":           {month: unread, link: refused, did: []string{"stop spent", "link"}, errs: []error{unread, refused}},
		"linked":                   {bound: true, did: []string{"stop spent"}},
	} {
		did := []string{}
		does := func(what string, err error) error {
			did = append(did, what)
			return err
		}
		observed := &programImportObservation{bound: test.bound, idle: &test.idle}
		err := observed.keep(reference, func() error { return does("stop idle", nil) },
			func() (bool, error) { return test.spent, does("stop spent", test.month) }, func() error { return does("link", test.link) })
		if !slices.Equal(did, test.did) || (err == nil) != (len(test.errs) == 0) {
			t.Errorf("%s: a pass did %v and answered %v, want %v", name, did, err, test.did)
		}
		for _, want := range test.errs {
			if !errors.Is(err, want) {
				t.Errorf("%s: a pass answered %v without %q", name, err, want)
			}
		}
	}
}

// A turn too short for any look still starts the idle time anew.
func TestProgramImportRoomsIdleAfterShortTurn(t *testing.T) {
	world := newImportRoomsTestWorld(t)
	world.get()
	host := &programImportRoomHost{}
	world.room.stateLock.Lock()
	world.room.host, world.room.idleTime = host, world.clock.Now()
	world.room.stateLock.Unlock()
	world.clock.set(world.clock.Now().Add(20 * time.Minute))
	// what checkPayment leaves of an owner's yes
	world.room.stateLock.Lock()
	world.room.busy = true
	world.room.host = nil
	world.room.stateLock.Unlock()
	observed, err := world.room.observe(world.ctx)
	if err != nil || observed.IdleMillis == nil || *observed.IdleMillis != 0 {
		t.Fatal(observed, err)
	}
}

// An enclave that something else started holds no import yet: its page says it wakes, and the device may restore it. One
// whose harness ended says so.
func TestProgramImportRoomsWaking(t *testing.T) {
	world := newImportRoomsTestWorld(t)
	snapshot, _ := world.get()
	world.room.Close()
	world.start(2)
	observed, err := world.rooms.importObservation(world.ctx, world.target, "2027-01")
	if err != nil || !observed.fresh || !observed.waking || observed.restored || observed.idle != nil || observed.failure != "" {
		t.Fatal(observed, err)
	}
	receipt := &ProgramImportProgress{Reference: &ProgramImportReference{Name: "sketch", Fields: &protocol.ImportFields{Model: "engy-kimi-3-high"}}}
	page := func(observed *programImportObservation, enclave protocol.EnclaveState) *programImportState {
		t.Helper()
		facts := &programImportFacts{target: world.target, view: &protocol.EnclaveView{State: enclave, PricePerHour: 1}, card: &EnclaveKeeperCard{CanStop: true, CanStart: true}, observation: observed}
		state, err := facts.state(receipt)
		if err != nil {
			t.Fatal(enclave, err)
		}
		return state
	}
	if state := page(observed, protocol.EnclaveState_ENCLAVE_STATE_RUNNING); state.binding.Phase != "waking" || state.canStop || state.session != (Id{}) {
		t.Fatalf("%+v", state)
	}
	if state := page(observed, protocol.EnclaveState_ENCLAVE_STATE_JOINING); state.binding.Phase != "waking" {
		t.Fatalf("%+v", state)
	}
	if state := page(observed, protocol.EnclaveState_ENCLAVE_STATE_STOPPED); state.binding.Phase != "stopped" || !state.canWake {
		t.Fatalf("%+v", state)
	}
	if got, err := world.rooms.importRestore(world.ctx, world.target, snapshot); err != nil || got != snapshot {
		t.Fatal(got, err)
	}
	if observed, err = world.rooms.importObservation(world.ctx, world.target, "2027-01"); err != nil || observed.waking || !observed.restored {
		t.Fatal(observed, err)
	}
	if state := page(observed, protocol.EnclaveState_ENCLAVE_STATE_RUNNING); state.binding.Phase != "ready" || !state.unlinked {
		t.Fatalf("%+v", state)
	}
	close(world.driver.done)
	if observed, err = world.rooms.importObservation(world.ctx, world.target, "2027-01"); err != nil || observed.failure != "run" {
		t.Fatal(observed, err)
	}
	if state := page(observed, protocol.EnclaveState_ENCLAVE_STATE_RUNNING); state.binding.Phase != "failed" || state.failure != "run" || !state.canStop || state.canRetry || !state.harnessEnded() {
		t.Fatalf("%+v", state)
	}
}

// A restore whose device went away leaves an enclave with no harness. Its page says that the start was cut off, never that
// the harness ended by itself; the device stops it, and the page then offers Retry with the same reason.
func TestProgramImportRoomsRestoreCutOff(t *testing.T) {
	world := newImportRoomsTestWorld(t)
	world.get()
	world.room.Close()
	world.start(2)
	// as the room leaves itself when its restore's call ends before its files are back
	world.room.failed()
	observed, err := world.rooms.importObservation(world.ctx, world.target, "2027-01")
	if err != nil || observed.failure != "cut" || observed.restored || observed.waking {
		t.Fatal(observed, err)
	}
	receipt := &ProgramImportProgress{Reference: &ProgramImportReference{Name: "sketch", Fields: &protocol.ImportFields{Model: "engy-kimi-3-high"}}}
	registry := &programImportLiveRegistry{programIdControls: map[Id]*programImportControl{}, programIdRefusedStarts: map[Id]*programImportRefusedStart{}}
	page := func(enclave protocol.EnclaveState) *programImportState {
		t.Helper()
		facts := &programImportFacts{target: world.target, view: &protocol.EnclaveView{State: enclave, PricePerHour: 1}, card: &EnclaveKeeperCard{CanStop: true, CanStart: true}, observation: observed}
		state, err := facts.state(receipt)
		if err != nil {
			t.Fatal(enclave, err)
		}
		if err := registry.attach(state); err != nil {
			t.Fatal(enclave, err)
		}
		return state
	}
	running := page(protocol.EnclaveState_ENCLAVE_STATE_RUNNING)
	if running.binding.Phase != "failed" || running.failure != "cut" || !running.harnessEnded() || running.canRetry {
		t.Fatalf("%+v", running)
	}
	registry.refuseStart(running.binding, running.binding.Incarnation, observed.failure)
	if stopped := page(protocol.EnclaveState_ENCLAVE_STATE_STOPPED); stopped.binding.Phase != "failed" || stopped.failure != "cut" || !stopped.canRetry {
		t.Fatalf("%+v", stopped)
	}
	if step, sentence := importFailure("cut"); step != "start" || !strings.Contains(sentence, "cut off") {
		t.Fatalf("%q %q", step, sentence)
	}
}

// An import whose enclave answered before and no longer does, or that the broker does not hear from, is shown with its
// stop alone. It runs and is charged meanwhile, so its page and every other import's stay.
func TestProgramImportRoomsSilent(t *testing.T) {
	world := newImportRoomsTestWorld(t)
	snapshot, _ := world.get()
	receipt := &ProgramImportProgress{Reference: &ProgramImportReference{Name: "sketch", Fields: &protocol.ImportFields{Model: "engy-kimi-3-high"}}}
	page := func(observed *programImportObservation, unreachable bool) *programImportState {
		t.Helper()
		facts := &programImportFacts{target: world.target, view: &protocol.EnclaveView{State: protocol.EnclaveState_ENCLAVE_STATE_RUNNING, PricePerHour: 1, Unreachable: unreachable},
			card: &EnclaveKeeperCard{CanStop: true, Running: true, Unreachable: unreachable}, observation: observed}
		state, err := facts.state(receipt)
		if err != nil {
			t.Fatal(err)
		}
		return state
	}
	requireSilent := func(observed *programImportObservation, err error, unreachable bool) {
		t.Helper()
		if err != nil || !observed.silent || observed.snapshot != snapshot || observed.holds == nil || observed.idle != nil || observed.revision == (Id{}) {
			t.Fatalf("%+v %v", observed, err)
		}
		if state := page(observed, unreachable); state.binding.Phase != "failed" || state.failure != "silent" || !state.canStop || state.canRetry || state.session != (Id{}) || state.harnessEnded() {
			t.Fatalf("%+v", state)
		}
	}
	answering, err := world.rooms.importObservation(world.ctx, world.target, "2027-01")
	if err != nil || answering.silent {
		t.Fatal(answering, err)
	}
	// the room still answers this device while the broker has not heard from it for minutes
	if state := page(answering, true); state.failure != "silent" {
		t.Fatalf("%+v", state)
	}
	world.rooms.payments[world.target.EnclaveId] = &programImportRoomsPayments{binding: programImportBinding{Incarnation: world.target.Incarnation}}
	world.room.Close()
	observed, err := world.rooms.importObservation(world.ctx, world.target, "2027-01")
	requireSilent(observed, err, false)
	ended, cancel := context.WithCancel(world.ctx)
	cancel()
	if observed, err := world.rooms.importObservation(ended, world.target, "2027-01"); err == nil {
		t.Fatalf("a read given up says the enclave is silent: %+v", observed)
	}
	world.rooms.args.open = func(ctx context.Context, target EnclaveLifecycleTarget) (net.Conn, error) {
		t.Fatal("a device waits for an enclave the broker does not hear from")
		return nil, nil
	}
	world.rooms.args.card = func(ctx context.Context, enclaveId Id) (*EnclaveKeeperCard, error) {
		return &EnclaveKeeperCard{Target: world.target, Running: true, Unreachable: true}, nil
	}
	observed, err = world.rooms.importObservation(world.ctx, world.target, "2027-01")
	requireSilent(observed, err, true)
}

// A silent import's page says that it still runs and is charged, and offers its stop even past its budget.
func TestProgramPackSilentStop(t *testing.T) {
	settings, live := testImportLive(t, nil)
	live.active.binding.Phase, live.active.failure, live.active.session = "failed", "silent", Id{}
	list, err := settings.InstalledPacks(t.Context(), "")
	if err != nil || len(list) != 1 || list[0].Phase != "failed" || list[0].Live.Talk || list[0].Live.SetupStep != "run" ||
		list[0].Live.Log != "The import's enclave can't be reached. It still runs and is charged until you stop it." ||
		len(list[0].Live.Actions) != 1 || list[0].Live.Actions[0].Action != "stop" {
		t.Fatalf("%+v %v", list, err)
	}
	result, err := settings.ControlPack(t.Context(), testImportAction(t, settings, "stop"), true)
	if err != nil || result.Phase != "stopped" {
		t.Fatalf("%+v %v", result, err)
	}
}

// The personal service of a stopped or failed import, with its wake.
type importWakeFixture struct {
	*importLiveFixture
	refusal error
	idle    string
	wakes   int
}

// Counts the wake, which is refused or consumes the binding.
func (self *importWakeFixture) wakeImport(ctx context.Context, b programImportBinding) (string, error) {
	self.wakes++
	if self.refusal != nil {
		return self.idle, self.refusal
	}
	return "", self.consume(b, "waking")
}

// Start on a stopped import's page wakes it, once for each review, and never where its machine may not start.
func TestProgramPackWake(t *testing.T) {
	settings, live := testImportLive(t, nil)
	host := &importWakeFixture{importLiveFixture: live}
	settings.ImportHost = host
	live.active.binding.Phase, live.active.canStop = "stopped", false
	if list, err := settings.InstalledPacks(t.Context(), ""); err != nil || len(list[0].Live.Actions) != 0 {
		t.Fatal("a Start its machine cannot take", err)
	}
	live.active.canWake = true
	request := testImportAction(t, settings, "wake")
	if !request.Waits() {
		t.Error("a Start is held to the bound of an ordinary call")
	}
	result, err := settings.ControlPack(t.Context(), request, true)
	if err != nil || result.Phase != "waking" || result.Live.Talk || host.wakes != 1 {
		t.Fatal(result, err)
	}
	if _, err := settings.ControlPack(t.Context(), request, true); !errors.Is(err, ErrProgramImportChanged) || host.wakes != 1 {
		t.Fatal("one review started it twice", err)
	}
}

// The import offered to be stopped for another's Start is the one idle the longest of those that may be stopped, also where
// it moves under the first look at it, as one does whose turn ends or whose device answers it just then. One that never
// stands still, or that changed for good, is passed over for the next.
func TestProgramImportOffersTheOneIdleTheLongest(t *testing.T) {
	type row struct {
		name     string
		idle     time.Duration
		phase    string
		isTurn   bool
		isKept   bool
		isAway   bool
		refusals []error
		looks    int
	}
	moved := importMoved("what its enclave answers", nil)
	for name, test := range map[string]struct {
		rows []*row
		want string
	}{
		"still":         {rows: []*row{{name: "short", idle: time.Minute, looks: 1}, {name: "long", idle: time.Hour, looks: 1}}, want: "long"},
		"moved once":    {rows: []*row{{name: "long", idle: time.Hour, refusals: []error{moved}, looks: 2}, {name: "short", idle: time.Minute, looks: 1}}, want: "long"},
		"the only one":  {rows: []*row{{name: "long", idle: time.Hour, refusals: []error{moved, moved}, looks: 3}}, want: "long"},
		"always moves":  {rows: []*row{{name: "long", idle: time.Hour, refusals: slices.Repeat([]error{moved}, 9), looks: 3}, {name: "short", looks: 1}}, want: "short"},
		"changed":       {rows: []*row{{name: "long", idle: time.Hour, refusals: []error{ErrProgramImportChanged}, looks: 1}, {name: "short", looks: 1}}, want: "short"},
		"not to stop":   {rows: []*row{{name: "kept", idle: time.Hour, isKept: true, looks: 1}, {name: "short", looks: 1}}, want: "short"},
		"none is idle":  {rows: []*row{{name: "turn", isTurn: true, looks: 1}, {name: "off", phase: "stopped", idle: time.Hour, looks: 1}, {name: "away", isAway: true, idle: time.Hour}}},
		"none that run": {},
	} {
		owner := &programImportOwner{member: &Sidecar{clock: fixedClock{at: time.Date(2026, 12, 23, 1, 0, 0, 0, time.UTC)}},
			settings: &ProgramSettings{ImportReadTryMaxCount: 3, ImportReadRetryWindow: time.Second}}
		items, rows, looks := []*ProgramImportProgress{}, map[*ProgramImportProgress]*row{}, map[*row]int{}
		for _, one := range test.rows {
			item := &ProgramImportProgress{Reference: &ProgramImportReference{Name: one.name, Enclave: NewId().String()}, installedEntryId: NewId()}
			if one.isAway {
				item.installedEntryId = Id{}
			}
			items, rows[item] = append(items, item), one
		}
		got := owner.oldestIdleOf(t.Context(), items, func(ctx context.Context, receipt *ProgramImportProgress) (*programImportState, *programImportFacts, error) {
			one := rows[receipt]
			looks[one]++
			if looks[one] <= len(one.refusals) {
				return nil, nil, one.refusals[looks[one]-1]
			}
			state := &programImportState{binding: programImportBinding{Phase: cmp.Or(one.phase, "ready")}, canStop: !one.isKept}
			observed := &programImportObservation{idle: &one.idle}
			if one.isTurn {
				observed.idle = nil
			}
			return state, &programImportFacts{observation: observed}, nil
		})
		if got != test.want {
			t.Errorf("%s: %q is offered, want %q", name, got, test.want)
		}
		for _, one := range test.rows {
			if looks[one] != one.looks {
				t.Errorf("%s: %s was looked at %d times, want %d", name, one.name, looks[one], one.looks)
			}
		}
	}
}

// A Start past the plan's enclaves says so. The offer of the idle import to stop needs one that can be stopped.
func TestProgramPackWakePastLimit(t *testing.T) {
	settings, live := testImportLive(t, nil)
	limit := &EnclaveLimitError{Reason: EnclaveLimitReasonEnclaves}
	host := &importWakeFixture{importLiveFixture: live, refusal: limit}
	settings.ImportHost = host
	live.active.binding.Phase, live.active.canStop, live.active.canWake = "stopped", false, true
	name := live.saved[0].Reference.Name
	for _, idle := range []string{"", name, "missing"} {
		host.idle = idle
		if _, err := settings.ControlPack(t.Context(), testImportAction(t, settings, "wake"), true); !errors.Is(err, error(limit)) {
			t.Fatalf("with %q idle: %v", idle, err)
		}
	}
	offer, err := settings.stopFirst(t.Context(), name, name, limit)
	if err != error(limit) || offer != nil {
		t.Fatal("offered to stop an import that does not run", offer, err)
	}
	live.active.binding.Phase, live.active.canStop = "ready", true
	stop := testImportAction(t, settings, "stop")
	if offer, err = settings.stopFirst(t.Context(), name, name, limit); err != nil || offer.Live.StopFirst == nil ||
		*offer.Live.StopFirst != (ProgramImportStopFirst{Input: name, Review: stop.Review}) || offer.Live.Log != limit.Error() {
		t.Fatal(offer, err)
	}
	// an import that moved under one look is looked at again, and the offer stands
	live.moving, settings.ImportReadRetryWait = 1, 0
	if offer, err = settings.stopFirst(t.Context(), name, name, limit); err != nil || offer.Live.StopFirst == nil || live.moving != 0 {
		t.Fatal("no offer after an import moved under its read", offer, err)
	}
}

// Set up again is offered where the snapshot or its files are what failed, never for a start that only failed.
func TestProgramPackSetupAgainOffer(t *testing.T) {
	settings, live := testImportLive(t, nil)
	live.active.binding.Phase, live.active.canStop, live.active.canRetry, live.active.canWake = "failed", false, true, true
	for failure, want := range map[string][]string{"snapshot": {"retry", "setup"}, "install": {"retry", "setup"}, "start": {"retry"}, "run": {"retry"}} {
		live.active.failure = failure
		list, err := settings.InstalledPacks(t.Context(), "")
		if err != nil {
			t.Fatal(err)
		}
		actions := []string{}
		for _, action := range list[0].Live.Actions {
			actions = append(actions, action.Action)
		}
		if !slices.Equal(actions, want) || list[0].Live.Log == "" {
			t.Errorf("after %s the page offers %v", failure, actions)
		}
	}
	// the fixture's host cannot replace an import
	live.active.failure = "snapshot"
	if _, err := settings.ControlPack(t.Context(), testImportAction(t, settings, "setup"), true); !errors.Is(err, ErrProgramImportUnavailable) {
		t.Fatal(err)
	}
}

// A device that never held an import reads nothing and starts nothing.
func TestProgramImportKeeperWithoutImports(t *testing.T) {
	member := newImportTestMember(t)
	keeper := &programImportKeeper{device: member}
	if keeper.any() {
		t.Fatal("a new device holds an import")
	}
	if waking, err := keeper.pass(t.Context()); waking || err != nil {
		t.Fatal(waking, err)
	}
	store, err := member.LocalStore().Directory(programImportRoomsDirectory, programImportRoomsDirectory)
	if err != nil {
		t.Fatal(err)
	}
	file, err := store.Create(NewId().String())
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := file.Commit(); err != nil {
		t.Fatal(err)
	}
	if !keeper.any() {
		t.Fatal("the device's own record was not seen")
	}
	// it is no device that can host one now, so there is nothing to look after
	if waking, err := keeper.pass(t.Context()); waking || err != nil {
		t.Fatal(waking, err)
	}
	if name := keeper.stoppedImport(t.Context(), &AgentsEnclave{TagIds: []Id{EnclaveIdTagAtom(NewId())}}); name != "" {
		t.Fatal("a stopped import", name)
	}
}

// An import's enclave is known by its own tag among those a card's sidecar carries, whichever incarnation wrote the card.
func TestProgramImportRunsIn(t *testing.T) {
	enclaveId := NewId()
	reference := &ProgramImportReference{Enclave: enclaveId.String()}
	if !reference.runsIn(&AgentsEnclave{TagIds: []Id{EnclaveTagAtom(), EnclaveIdTagAtom(enclaveId)}}) {
		t.Fatal("the import's own enclave")
	}
	if reference.runsIn(&AgentsEnclave{TagIds: []Id{EnclaveTagAtom(), EnclaveIdTagAtom(NewId())}}) || reference.runsIn(&AgentsEnclave{TagIds: []Id{enclaveId}}) ||
		(&ProgramImportReference{}).runsIn(&AgentsEnclave{TagIds: []Id{EnclaveIdTagAtom(Id{})}}) {
		t.Fatal("another enclave is the import's")
	}
}

// A run's message to a stopped import asks for its start and is sent once that was made. It never starts one that a
// tainted run writes to, and with the start refused nothing is sent.
func TestAgentSendStartsAStoppedImport(t *testing.T) {
	env := newTestAgentsEnclaveEnv(t)
	world := env.world
	client := func() (*AgentsClient, error) { return env.laptop, nil }
	// a stopped enclave has no incarnation whose reach the settings give, so only its agent's card names it
	tools, err := NewAgentsTools(&AgentsToolsArgs{Client: client, EnclaveReach: func(ctx context.Context, enclave *AgentsEnclave) (*AgentsEnclaveReach, error) {
		return nil, ErrEnclaveSettingsUnavailable
	}})
	if err != nil {
		t.Fatal(err)
	}
	gate := &testAgentsRunGate{gate: &testAgentsGate{approved: true}}
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	stopped, asked, looks := "builder", []string{}, 0
	wakes := &harnessImportWakes{
		any: func() bool { return true },
		stopped: func(ctx context.Context, enclave *AgentsEnclave) string {
			if !enclave.Same(env.enclave) {
				t.Fatal("asked of another enclave", enclave)
			}
			return stopped
		},
		start: func(ctx context.Context, call *HarnessCall, name string) (*HarnessAuthorizeRequest, error) {
			asked = append(asked, name)
			return &HarnessAuthorizeRequest{Kind: SidecarActionEnclaveCreate}, nil
		},
		look: func() { looks++ },
	}
	index := slices.IndexFunc(AgentToolSpecs(), func(spec *AgentToolSpec) bool { return spec.Name == AgentToolSend })
	tool := &harnessAgentsTool{spec: AgentToolSpecs()[index], tools: tools, wakes: wakes,
		skill: NewAgentsHarnessSkill(&AgentsHarnessSkillArgs{Client: client, Tools: tools, Harness: "ur test"})}
	args := []byte(`{"to":"builder","body":"run the tests"}`)
	newCall := func(run *HarnessRun) *HarnessCall {
		return NewHarnessCall(&HarnessCallArgs{Run: run, AgentName: "orchestrator", Profile: HarnessProfileLocal, ToolCallId: "call_1", ToolName: AgentToolSend})
	}
	send := func(outcome *SidecarOutcome) (*HarnessToolResult, error) {
		t.Helper()
		call := newCall(newHarnessTestRun(t, runs, &HarnessRunArgs{Gate: gate}))
		if tier := tool.RunTier(call, args); tier != HarnessToolTierOutward {
			t.Fatalf("a message to a stopped import runs at %s", tier)
		}
		request, err := tool.Outward(world.ctx, call, args)
		if err != nil || request.Kind != SidecarActionEnclaveCreate {
			t.Fatal(request, err)
		}
		call.outcome = outcome
		return tool.Execute(harnessCallContext(world.ctx, call), "call_1", args, nil)
	}
	writes := world.writeCount
	refusal := &EnclaveLimitError{Reason: EnclaveLimitReasonEnclaves}
	if _, err := send(&SidecarOutcome{State: ApprovalOutcomeNotDone, Err: refusal}); !errors.Is(err, error(refusal)) || world.writeCount != writes || looks != 0 {
		t.Fatalf("a refused start: %v, %d writes", err, world.writeCount-writes)
	}
	if _, err := send(nil); !errors.Is(err, ErrHarnessToolUngated) || world.writeCount != writes {
		t.Fatalf("a start nobody approved: %v, %d writes", err, world.writeCount-writes)
	}
	result, err := send(&SidecarOutcome{State: ApprovalOutcomeDone})
	if err != nil || !strings.Contains(result.Text, "starting") || world.writeCount == writes || looks != 1 || !slices.Equal(asked, []string{"builder", "builder", "builder"}) {
		t.Fatalf("an approved start: %+v, %v, %d looks, %q", result, err, looks, asked)
	}
	// a tainted run's message asks for itself alone, and a running import's for nothing
	tainted := newCall(newHarnessTestRun(t, runs, &HarnessRunArgs{Gate: gate, TaintReasons: []RunTaintReason{"mail_read"}}))
	if request, err := tool.Outward(world.ctx, tainted, args); err != nil || request.Kind != SidecarActionTaintedSend || len(asked) != 3 {
		t.Fatal(request, err, asked)
	}
	stopped = ""
	if tier := tool.RunTier(newCall(newHarnessTestRun(t, runs, &HarnessRunArgs{Gate: gate})), args); tier != HarnessToolTierWrite {
		t.Fatalf("a message to a running import runs at %s", tier)
	}
	// a start or a send nobody said yes to never executes, and its call goes with its run
	stopped = "builder"
	unanswered := func(reasons ...RunTaintReason) weak.Pointer[HarnessCall] {
		t.Helper()
		call := newCall(newHarnessTestRun(t, runs, &HarnessRunArgs{Gate: gate, TaintReasons: reasons}))
		if _, err := tool.Outward(world.ctx, call, args); err != nil {
			t.Fatal(err)
		}
		return weak.Make(call)
	}
	started, sent := unanswered(), unanswered("mail_read")
	runtime.GC()
	runtime.GC()
	if started.Value() != nil || sent.Value() != nil {
		t.Errorf("a call that never ran is kept: the start's %t, the send's %t", started.Value() != nil, sent.Value() != nil)
	}
	runtime.KeepAlive(tool)
}

// The keeper's bounds are its device's settings.
func TestProgramImportKeeperSettings(t *testing.T) {
	member := newImportTestMember(t)
	member.ctx = t.Context()
	for _, want := range []*ProgramImportKeeperSettings{nil, {CheckInterval: 3 * time.Second, WakingInterval: time.Second, CheckTimeout: time.Hour}} {
		settings := *member.settings
		settings.Program = &ProgramSettings{ImportKeeper: want}
		member.settings = &settings
		keeper, err := newProgramImportKeeper(member)
		if err != nil {
			t.Fatal(err)
		}
		keeper.close()
		if want == nil {
			want = DefaultProgramSettings().ImportKeeper
		}
		if keeper.settings != *want {
			t.Fatalf("%+v, not %+v", keeper.settings, *want)
		}
	}
}
