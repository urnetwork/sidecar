//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Device keeper decisions read signed settings and a fresh placement. A provider
// loss and a planned handoff have distinct conditions and effects.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The sponsor's actual store on an in-memory history. Only provider facts
// and the new-incarnation call are fakes.
type testKeeperWorld struct {
	keeper    *EnclaveKeeper
	clock     *mailReceiverTestClock
	facts     *EnclaveKeeperObservation
	enclaveId Id
	effects   []string
}

// One admitted incarnation, observed on its keeper's device.
func newTestKeeperWorld(t *testing.T, indexer bool, provider string) *testKeeperWorld {
	t.Helper()
	ctx := t.Context()
	owner := newTestEnclaveStoreWorld()
	owner.vault.writer = owner.phone
	store := owner.storeOf(t, owner.phone)
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepRunning)
	file.Provider, file.Keeper = provider, &owner.phone
	if provider == EnclaveProviderCathedral {
		file.Label = ""
	}
	_, args := testEnclaveBootstrap(t)
	if indexer {
		args.Role = protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER
		file.Role, file.Harness = "indexer", nil
	}
	if EnclaveCloudKnown(provider) {
		args.Cloud, args.BrokerUrl = provider, ""
	}
	bootstrap, err := NewEnclaveBootstrap(args, owner.settings.Formats)
	if err != nil {
		t.Fatal(err)
	}
	hash := EnclaveBootstrapSha256(bootstrap)
	clock := newMailReceiverTestClock()
	current := file.Incarnations[0]
	guestId := testConfigId("admitted guest")
	current.Bootstrap, current.SidecarId, current.StepMs = bootstrap, &guestId, clock.Now().UnixMilli()
	first, err := store.Read(ctx, file.EnclaveId)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Write(ctx, first, file); err != nil {
		t.Fatal(err)
	}
	world := &testKeeperWorld{
		clock: clock, enclaveId: file.EnclaveId,
		facts: &EnclaveKeeperObservation{
			View: &protocol.EnclaveView{
				EnclaveId: file.EnclaveId.Bytes(), Incarnation: current.Incarnation,
				State: protocol.EnclaveState_ENCLAVE_STATE_RUNNING, Role: args.Role,
				Provider: provider, Shape: file.Shape, Label: file.Label, BootstrapSha256: hash[:],
			},
			PinnedHost: true, Administrator: true, LastSeen: clock.Now(),
		},
	}
	world.keeper = &EnclaveKeeper{
		Store: store, Clock: clock,
		Observe: func(ctx context.Context, target EnclaveLifecycleTarget) (*EnclaveKeeperObservation, error) {
			if target.EnclaveId != file.EnclaveId || target.SidecarId != guestId || target.Incarnation != current.Incarnation {
				t.Fatal("lookup addressed the wrong incarnation")
			}
			return world.facts, nil
		},
		RevokeLost: func(ctx context.Context, target EnclaveLifecycleTarget) error {
			world.effects = append(world.effects, "revoke")
			world.facts.Revoked = true
			return nil
		},
		StartNext: func(ctx context.Context, target EnclaveLifecycleTarget, makeBeforeBreak bool) error {
			if makeBeforeBreak {
				world.effects = append(world.effects, "handoff")
			} else {
				world.effects = append(world.effects, "start")
			}
			return nil
		},
	}
	return world
}

// No amount of silence or catalog withdrawal closes the billing window.
func TestEnclaveProviderLeavesCatalogKeepsRunning(t *testing.T) {
	world := newTestKeeperWorld(t, false, EnclaveProviderCathedral)
	world.facts.CatalogOut = true
	world.clock.Advance(5*time.Minute - time.Millisecond)
	card, err := world.keeper.Housekeep(t.Context(), world.enclaveId)
	if err != nil || !card.Running || !card.CatalogOut || card.Unreachable {
		t.Fatalf("before unreachable: %+v, %v", card, err)
	}
	world.clock.Advance(time.Millisecond)
	card, err = world.keeper.Housekeep(t.Context(), world.enclaveId)
	if err != nil || !card.Running || !card.Unreachable || len(world.effects) != 0 {
		t.Fatalf("unreachable: %+v, %v, %v", card, world.effects, err)
	}
}

// A top-up cannot undo the person's stop or either form of a run's stop.
func TestEnclaveSuspensionRestartsOnlyBalanceStops(t *testing.T) {
	world := newTestKeeperWorld(t, false, EnclaveProviderCathedral)
	world.facts.View.State = protocol.EnclaveState_ENCLAVE_STATE_STOPPED
	world.facts.Revoked = true
	world.facts.BalanceReady = true
	for _, record := range []EnclaveStopRecord{
		{Cause: EnclaveStopPerson},
		{Cause: EnclaveStopRun, RunId: NewId(), RunName: "build"},
		{Cause: EnclaveStopRun, RunId: NewId(), RunName: "review", Tainted: true},
	} {
		world.facts.Stop = record
		card, err := world.keeper.Housekeep(t.Context(), world.enclaveId)
		if err != nil || card.Stop != record || len(world.effects) != 0 {
			t.Fatalf("stop %+v: %+v, %v", record, card, err)
		}
	}
	world.facts.Stop = EnclaveStopRecord{Cause: EnclaveStopBalance}
	world.facts.BalanceReady = false
	if _, err := world.keeper.Housekeep(t.Context(), world.enclaveId); err != nil || len(world.effects) != 0 {
		t.Fatal("restarted before funding", err)
	}
	world.facts.BalanceReady = true
	if _, err := world.keeper.Housekeep(t.Context(), world.enclaveId); err != nil || !slices.Equal(world.effects, []string{"start"}) {
		t.Fatal("missing restart", world.effects, err)
	}
}

// A confirmed loss is revoked before a successor. Silence and a view of
// a different incarnation are not proof of loss.
func TestEnclaveLostRevokedByHousekeeping(t *testing.T) {
	world := newTestKeeperWorld(t, false, EnclaveProviderCathedral)
	world.facts.View.State = protocol.EnclaveState_ENCLAVE_STATE_FAILED
	if _, err := world.keeper.Housekeep(t.Context(), world.enclaveId); err != nil || len(world.effects) != 0 {
		t.Fatal("acted on an unconfirmed failure", err)
	}
	world.facts.ProviderLost = true
	world.facts.View.Incarnation++
	if _, err := world.keeper.Housekeep(t.Context(), world.enclaveId); !errors.Is(err, ErrEnclaveSettingsConflict) || len(world.effects) != 0 {
		t.Fatal("acted on another incarnation", err)
	}
	world.facts.View.Incarnation--
	card, err := world.keeper.Housekeep(t.Context(), world.enclaveId)
	if err != nil || card.Stop.Cause != EnclaveStopLoss || !slices.Equal(world.effects, []string{"revoke", "start"}) {
		t.Fatal("loss", card, world.effects, err)
	}
}

// The person's list names what a lost enclave leaves waiting. One that runs, or whose card another incarnation's is,
// names nothing (DESIGN-COMPUTE §34.5).
func TestEnclaveLostSummaryNamesItsWaits(t *testing.T) {
	world := newTestKeeperWorld(t, false, EnclaveProviderCathedral)
	world.facts.View.State, world.facts.ProviderLost, world.facts.Revoked = protocol.EnclaveState_ENCLAVE_STATE_FAILED, true, true
	world.facts.PinnedHost = false
	for _, test := range []struct {
		state string
		later uint64
		waits []string
	}{
		{state: "failed", waits: []string{"a person's device to start the enclave again", "the enclave's next incarnation"}},
		{state: "failed", later: 1},
		{state: "running"},
	} {
		summary := &EnclaveSummary{EnclaveId: world.enclaveId, Incarnation: world.facts.View.Incarnation + test.later, State: test.state}
		summary.holdLost(t.Context(), world.keeper)
		if !slices.Equal(summary.Waits, test.waits) {
			t.Fatalf("%s, %d later: the summary's waits are %q", test.state, test.later, summary.Waits)
		}
	}
}

// Only a loss that nobody restarts gives the month back. A kept enclave's
// next incarnation draws it, and an own cloud's enclave never had one.
func TestEnclaveLossReturnsAnUnkeptMonth(t *testing.T) {
	for _, test := range []struct {
		indexer, kept bool
		provider      string
		effects       []string
	}{
		{provider: EnclaveProviderCathedral, effects: []string{"revoke", "release", "release"}},
		{provider: EnclaveProviderCathedral, kept: true, effects: []string{"revoke", "start", "start"}},
		{provider: EnclaveProviderCathedral, indexer: true, effects: []string{"revoke"}},
		{provider: EnclaveProviderAws, effects: []string{"revoke"}},
	} {
		world := newTestKeeperWorld(t, test.indexer, test.provider)
		if !test.kept {
			read, err := world.keeper.Store.Read(t.Context(), world.enclaveId)
			if err != nil {
				t.Fatal(err)
			}
			read.File.Keeper = nil
			if _, err := world.keeper.Store.Write(t.Context(), read, read.File); err != nil {
				t.Fatal(err)
			}
		}
		// The first release is refused, so the next pass asks again.
		failure := errors.New("the synthetic API is away")
		world.keeper.releaseMonth = func(ctx context.Context, target EnclaveLifecycleTarget) error {
			world.effects = append(world.effects, "release")
			answer := failure
			failure = nil
			return answer
		}
		if _, err := world.keeper.Housekeep(t.Context(), world.enclaveId); err != nil || len(world.effects) != 0 {
			t.Fatalf("%+v: a running enclave: %v, %v", test, world.effects, err)
		}
		world.facts.View.State = protocol.EnclaveState_ENCLAVE_STATE_FAILED
		world.facts.ProviderLost, world.facts.OwnAccount = true, EnclaveCloudKnown(test.provider)
		_, first := world.keeper.Housekeep(t.Context(), world.enclaveId)
		_, second := world.keeper.Housekeep(t.Context(), world.enclaveId)
		if released := slices.Contains(test.effects, "release"); (first != nil) != released || second != nil || !slices.Equal(world.effects, test.effects) {
			t.Fatalf("%+v: %v, then %v, %v", test, world.effects, first, second)
		}
	}
}

// A launch host that hands its device's lifecycle to the installation, and is asked nothing else.
type testEnclaveLifecycleHost struct {
	EnclaveLaunchHost
	lifecycle *EnclaveLifecycle
}

// The lifecycle the installation takes.
func (self *testEnclaveLifecycleHost) DeviceLifecycle() *EnclaveLifecycle { return self.lifecycle }

// The device that installs its launch host gives its keeper the way to return a month: the loss of an enclave nobody
// keeps sets its reserve off at the API, once.
func TestEnclaveLaunchHostReturnsAnUnkeptMonth(t *testing.T) {
	world := newTestKeeperWorld(t, false, EnclaveProviderCathedral)
	store := world.keeper.Store
	read, err := store.Read(t.Context(), world.enclaveId)
	if err != nil {
		t.Fatal(err)
	}
	read.File.Keeper = nil
	if _, err := store.Write(t.Context(), read, read.File); err != nil {
		t.Fatal(err)
	}
	asked := []string{}
	compute := newTestComputeClient(t, newTestComputeHost(t, testComputeApi(map[string]func(request *http.Request, body []byte) (int, string){
		"POST /compute/reserve": func(request *http.Request, body []byte) (int, string) {
			asked = append(asked, string(body))
			return http.StatusOK, `{"reserve":null,"returned_nano_usd":2000000000}`
		},
	})), nil)
	device := newSidecarBase(nil, cheapKeychainSettings())
	device.compute.Store(&sidecarComputeComponents{entries: []*sidecarComputeEntry{
		testAreasEntry(sidecarModelsComponentName, &sidecarModels{enclaves: store}),
		testAreasEntry(enclaveClientComponentName, &EnclaveClient{}),
		testAreasEntry(computeDisclosureComponentName, &computeDisclosureComponent{check: &ComputeDisclosureCheck{}}),
		testAreasEntry(computeClientComponentName, compute),
	}})
	uninstall, err := device.InstallEnclaveLaunchHost(&testEnclaveLifecycleHost{
		EnclaveLaunchHost: &testEnclaveLaunch{}, lifecycle: &EnclaveLifecycle{Sidecar: device, Store: store, Keeper: world.keeper},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer uninstall()
	world.facts.View.State = protocol.EnclaveState_ENCLAVE_STATE_FAILED
	world.facts.ProviderLost = true
	for range 3 {
		if _, err := world.keeper.Housekeep(t.Context(), world.enclaveId); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{fmt.Sprintf(`{"enclave_id":%q,"on":false}`, world.enclaveId)}
	if runtime.GOOS == "js" {
		// a page asks for no month: it leaves that to the member's native devices (enclave_keeper_month_js.go)
		want = []string{}
	}
	if !slices.Equal(asked, want) {
		t.Fatalf("the passes over the lost enclave asked %q of its month, want %q", asked, want)
	}
}

// The dedicated host must still match the policy. In the person's cloud
// the device checks its own account instead.
func TestEnclaveKeeperRestartsOnThePinnedHost(t *testing.T) {
	for _, provider := range []string{EnclaveProviderCathedral, EnclaveProviderGcp, EnclaveProviderAws} {
		world := newTestKeeperWorld(t, false, provider)
		world.facts.View.State = protocol.EnclaveState_ENCLAVE_STATE_FAILED
		world.facts.ProviderLost, world.facts.Revoked, world.facts.PinnedHost = true, true, false
		card, err := world.keeper.Housekeep(t.Context(), world.enclaveId)
		if err != nil || !card.AskPerson || len(world.effects) != 0 {
			t.Fatal(provider, card, world.effects, err)
		}
		world.facts.PinnedHost = provider == EnclaveProviderCathedral
		world.facts.OwnAccount = EnclaveCloudKnown(provider)
		if _, err := world.keeper.Housekeep(t.Context(), world.enclaveId); err != nil || !slices.Equal(world.effects, []string{"start"}) {
			t.Fatal(provider, world.effects, err)
		}
	}
}

// The indexer's replacement is planned from seven days before expiry,
// overlapping the predecessor. A non-admin may not apply the handoff.
func TestEnclaveReplacedBeforeExpiry(t *testing.T) {
	world := newTestKeeperWorld(t, true, EnclaveProviderCathedral)
	world.facts.View.PricePerHour = 11000
	world.keeper.AuthorizeReplacement = func(ctx context.Context, plan EnclaveProfileReplacement) error {
		if plan.Target.EnclaveId != world.enclaveId || !plan.MakeBeforeBreak || plan.HourNanoUsd != 11000 ||
			plan.Role != "indexer" || plan.Provider != EnclaveProviderCathedral || plan.Keeper == (Id{}) ||
			plan.ExpiresMs != world.facts.Expires.UnixMilli() {
			t.Fatal("unbound replacement")
		}
		return nil
	}
	world.facts.Expires = world.clock.Now().Add(7*24*time.Hour + time.Millisecond)
	card, err := world.keeper.Housekeep(t.Context(), world.enclaveId)
	if err != nil || card.Expiring || len(world.effects) != 0 {
		t.Fatal("early replacement", card, err)
	}
	world.clock.Advance(time.Millisecond)
	world.facts.Administrator = false
	card, err = world.keeper.Housekeep(t.Context(), world.enclaveId)
	if err != nil || !card.Expiring || !card.AskPerson || len(world.effects) != 0 {
		t.Fatal("non-admin", card, world.effects, err)
	}
	world.facts.Administrator = true
	card, err = world.keeper.Housekeep(t.Context(), world.enclaveId)
	if err != nil || !card.Replace || card.Expired || !slices.Equal(world.effects, []string{"handoff"}) {
		t.Fatal("expiry", card, world.effects, err)
	}
}

// A stop keeps the cause on the device and preserves the original
// configuration. Only a new incarnation can satisfy a person's start.
func TestEnclaveLifecycleStopAndStart(t *testing.T) {
	world := newTestKeeperWorld(t, false, EnclaveProviderCathedral)
	ctx := t.Context()
	card, err := world.keeper.Card(ctx, world.enclaveId)
	if err != nil {
		t.Fatal(err)
	}
	reason := EnclaveStopRecord{Cause: EnclaveStopRun, RunId: NewId(), RunName: "review", Tainted: true}
	var recorded EnclaveStopRecord
	stopped := false
	lifecycle := &EnclaveLifecycle{
		Store: world.keeper.Store, Keeper: world.keeper,
		RecordStop: func(ctx context.Context, target EnclaveLifecycleTarget, stop EnclaveStopRecord) error {
			recorded = stop
			return nil
		},
		RequestStop: func(ctx context.Context, target EnclaveLifecycleTarget) error {
			if target != card.Target || recorded != reason {
				t.Fatal("stopped the wrong incarnation or failed to keep the cause")
			}
			stopped = true
			return nil
		},
	}
	if err := lifecycle.Stop(ctx, card.Target, SidecarActUnconfirmed, reason); err == nil || stopped || recorded.Cause != "" {
		t.Fatal("the run stopped without confirmation")
	}
	other := card.Target
	other.Incarnation++
	if err := lifecycle.Stop(ctx, other, SidecarActConfirmed, reason); !errors.Is(err, ErrEnclaveSettingsConflict) || stopped {
		t.Fatal("stale target", err)
	}
	if err := lifecycle.Stop(ctx, card.Target, SidecarActConfirmed, reason); err != nil || !stopped {
		t.Fatal("confirmed stop", err)
	}
	world.facts.Stop = recorded
	world.facts.View.State = protocol.EnclaveState_ENCLAVE_STATE_STOPPED
	next := card.Target
	lifecycle.RequestStart = func(ctx context.Context, target EnclaveLifecycleTarget) (EnclaveLifecycleTarget, error) {
		return next, nil
	}
	if _, err := lifecycle.Start(ctx, card.Target, SidecarActConfirmed); !errors.Is(err, ErrSidecarGateDenied) {
		t.Fatal("start before revocation", err)
	}
	world.facts.Revoked = true
	if _, err := lifecycle.Start(ctx, card.Target, SidecarActConfirmed); !errors.Is(err, ErrEnclaveSettingsConflict) {
		t.Fatal("an old identity was reused", err)
	}
	next.Incarnation++
	next.SidecarId = NewId()
	got, err := lifecycle.Start(ctx, card.Target, SidecarActConfirmed)
	if err != nil || got != next {
		t.Fatal("fresh incarnation", got, err)
	}
	read, err := lifecycle.Store.Read(ctx, world.enclaveId)
	if err != nil || read.File == nil || read.Version != 1 {
		t.Fatal("stop removed settings", err)
	}
}

// The device that started an enclave stopped before it saved that the room runs. The room costs money, so the person can
// stop it and remove it. Nothing starts it again by itself.
func TestEnclaveRoomStopsThoughItsStartWasCutOff(t *testing.T) {
	world := newTestKeeperWorld(t, false, EnclaveProviderCathedral)
	ctx := t.Context()
	read, err := world.keeper.Store.Read(ctx, world.enclaveId)
	if err != nil {
		t.Fatal(err)
	}
	read.File.Incarnations[0].Step = EnclaveStepAdmitted
	if _, err := world.keeper.Store.Write(ctx, read, read.File); err != nil {
		t.Fatal(err)
	}
	causes := []uint32{}
	recorder := &EnclaveRecorder{Store: world.keeper.Store, Append: func(draft *RecordDraft) ([]*RecordEntryRef, error) {
		causes = append(causes, draft.Body.(*protocol.EnclaveEntryBody).GetCause())
		return nil, draft.check()
	}}
	lifecycle := &EnclaveLifecycle{
		Store: world.keeper.Store, Keeper: world.keeper, RecordStop: recorder.Stop,
		RequestStop: func(ctx context.Context, target EnclaveLifecycleTarget) error {
			world.facts.View.State = protocol.EnclaveState_ENCLAVE_STATE_STOPPED
			return nil
		},
	}
	review, err := lifecycle.ReviewChange(ctx, world.enclaveId, false)
	if err != nil {
		t.Fatalf("a running room can't be stopped: %v", err)
	}
	if err := lifecycle.ConfirmChange(ctx, *review, SidecarActConfirmed); err != nil ||
		world.facts.View.State != protocol.EnclaveState_ENCLAVE_STATE_STOPPED || !slices.Equal(causes, []uint32{enclaveRecordPerson}) {
		t.Fatalf("the stop did not reach the room: %v, %v", err, causes)
	}
	world.facts.Stop, world.facts.BalanceReady, world.facts.Revoked = EnclaveStopRecord{Cause: EnclaveStopBalance}, true, true
	card, err := world.keeper.Card(ctx, world.enclaveId)
	if err != nil || !card.CanRemove || card.CanStart || card.Restart {
		t.Fatalf("want a card to remove and no start, got %+v, %v", card, err)
	}
}

// A room that runs though its start was cut off is one like any other once a pass has seen the broker's word: not while
// the starting device may still save it, whether that counts from its admission or from when the room ran, not for a room
// that doesn't run, and only once.
func TestEnclaveCutOffStartIsFinished(t *testing.T) {
	world := newTestKeeperWorld(t, false, EnclaveProviderCathedral)
	ctx := t.Context()
	settings := world.keeper.Store.settings
	step := func() int {
		t.Helper()
		read, err := world.keeper.Store.Read(ctx, world.enclaveId)
		if err != nil {
			t.Fatal(err)
		}
		return read.File.Incarnations[0].Step
	}
	read, err := world.keeper.Store.Read(ctx, world.enclaveId)
	if err != nil {
		t.Fatal(err)
	}
	read.File.Incarnations[0].Step = EnclaveStepAdmitted
	if _, err := world.keeper.Store.Write(ctx, read, read.File); err != nil {
		t.Fatal(err)
	}
	housekeep := func(want int) {
		t.Helper()
		if _, err := world.keeper.Housekeep(ctx, world.enclaveId); err != nil {
			t.Fatal(err)
		}
		if step() != want {
			t.Fatalf("the saved step is %d, want %d", step(), want)
		}
	}
	later := func(by time.Duration) {
		world.clock.Advance(by)
		world.facts.LastSeen = world.clock.Now()
	}
	// too soon after the admission
	housekeep(EnclaveStepAdmitted)
	later(settings.UnreachableAfter)
	// it doesn't run
	world.facts.View.State = protocol.EnclaveState_ENCLAVE_STATE_JOINING
	housekeep(EnclaveStepAdmitted)
	// too soon after it began to run
	world.facts.View.State, world.facts.View.StateMs = protocol.EnclaveState_ENCLAVE_STATE_RUNNING, world.clock.Now().UnixMilli()
	later(settings.UnreachableAfter - time.Millisecond)
	housekeep(EnclaveStepAdmitted)
	later(time.Millisecond)
	housekeep(EnclaveStepRunning)
	if finished, err := world.keeper.finishStart(ctx, world.enclaveId); err != nil || finished {
		t.Fatalf("finished twice: %v, %v", finished, err)
	}
	if len(world.effects) != 0 {
		t.Fatalf("saving it did %v", world.effects)
	}
}

// Only a pass of the hosted generation saves it for a daemon: one that lost its host writes nothing.
func TestEnclaveCutOffStartWaitsForItsHost(t *testing.T) {
	world := newTestKeeperWorld(t, false, EnclaveProviderCathedral)
	read, err := world.keeper.Store.Read(t.Context(), world.enclaveId)
	if err != nil {
		t.Fatal(err)
	}
	read.File.Incarnations[0].Step = EnclaveStepAdmitted
	if _, err := world.keeper.Store.Write(t.Context(), read, read.File); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(world.keeper.Store.settings.UnreachableAfter)
	world.facts.LastSeen = world.clock.Now()
	gone := context.WithValue(t.Context(), enclaveHousekeepKey{}, &enclaveHousekeepProof{
		live: func() bool { return false }, claim: func(EnclaveLifecycleTarget, bool) bool { return true },
	})
	if finished, err := world.keeper.finishStart(gone, world.enclaveId); finished || !errors.Is(err, ErrSidecarGateDenied) {
		t.Fatalf("a pass without its host saved it: %v, %v", finished, err)
	}
	if read, err = world.keeper.Store.Read(t.Context(), world.enclaveId); err != nil || read.File.Incarnations[0].Step != EnclaveStepAdmitted {
		t.Fatalf("the saved step moved: %v", err)
	}
}

// The agents' stop path cannot take down a network indexer.
func TestEnclaveLifecycleNoRunMayStopTheIndexer(t *testing.T) {
	world := newTestKeeperWorld(t, true, EnclaveProviderCathedral)
	card, err := world.keeper.Card(t.Context(), world.enclaveId)
	if err != nil {
		t.Fatal(err)
	}
	lifecycle := &EnclaveLifecycle{
		Store: world.keeper.Store, Keeper: world.keeper,
		RecordStop: func(context.Context, EnclaveLifecycleTarget, EnclaveStopRecord) error {
			t.Fatal("an indexer stop was recorded for a run")
			return nil
		},
		RequestStop: func(context.Context, EnclaveLifecycleTarget) error {
			t.Fatal("an indexer was stopped by a run")
			return nil
		},
	}
	reason := EnclaveStopRecord{Cause: EnclaveStopRun, RunId: NewId(), RunName: "build"}
	if err := lifecycle.Stop(t.Context(), card.Target, SidecarActConfirmed, reason); !errors.Is(err, ErrSidecarActionInvalid) {
		t.Fatal("run stop", err)
	}
}

// Another device of the person's changes the settings of world's enclave.
func (self *testKeeperWorld) changeFile(t *testing.T, change func(file *EnclaveSettingsFile)) {
	t.Helper()
	read, err := self.keeper.Store.Read(t.Context(), self.enclaveId)
	if err != nil {
		t.Fatal(err)
	}
	change(read.File)
	if _, err := self.keeper.Store.Write(t.Context(), read, read.File); err != nil {
		t.Fatal(err)
	}
}

// Saves a start by mode after the enclave's newest, as one that failed before anything of it was let in leaves it.
func (self *testKeeperWorld) startFailed(t *testing.T, mode uint32) {
	t.Helper()
	settings := self.keeper.Store.settings
	self.changeFile(t, func(file *EnclaveSettingsFile) {
		last := file.Incarnations[len(file.Incarnations)-1]
		tries, err := enclaveNextTry(last, last.Incarnation+1, settings)
		if err != nil {
			t.Fatal(err)
		}
		_, args := testEnclaveBootstrap(t)
		args.Incarnation, args.Role = last.Incarnation+1, self.facts.View.Role
		bootstrap, err := NewEnclaveBootstrap(args, settings.Formats)
		if err != nil {
			t.Fatal(err)
		}
		key, err := EnclaveStartEffectKey(mode, bootstrap)
		if err != nil {
			t.Fatal(err)
		}
		file.Incarnations = append(file.Incarnations, &EnclaveProvisionState{Incarnation: args.Incarnation, Step: EnclaveStepCreate,
			Tries: tries, EffectKey: enclaveWireKey(key[:]), Bootstrap: bootstrap, StepMs: self.clock.Now().UnixMilli()})
	})
}

// §11.10: a keeper's start that fails is made again and counts to its two in a week. Past those, and past the tries that
// one yes gives, a person is asked. Until then the enclave reads as lost, which it is.
func TestEnclaveKeeperStartsAgainAfterItsFailedStart(t *testing.T) {
	world := newTestKeeperWorld(t, true, EnclaveProviderCathedral)
	world.facts.View.State, world.facts.Revoked = protocol.EnclaveState_ENCLAVE_STATE_STOPPED, true
	week, starts := 7*24*time.Hour+time.Minute, 0
	housekeep := func(when string, started bool, asks bool) {
		t.Helper()
		if started {
			starts++
		}
		card, err := world.keeper.Housekeep(t.Context(), world.enclaveId)
		if err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		waits := len(card.Waits) == 1 && card.Waits[0].Row == "K-45"
		if len(world.effects) != starts || card.AskPerson != asks || waits != asks || !card.CanStart {
			t.Fatalf("%s: %v, %+v", when, world.effects, card)
		}
		if want := starts != 0; (card.Stop.Cause == EnclaveStopLoss) != want {
			t.Fatalf("%s: it reads as ended by %q", when, card.Stop.Cause)
		}
	}
	housekeep("a stop whose cause isn't known, with no start after it", false, false)
	world.startFailed(t, EnclaveStartKeeper)
	housekeep("its first start failed", true, false)
	world.startFailed(t, EnclaveStartKeeper)
	housekeep("its second start failed", false, true)
	world.clock.Advance(week)
	housekeep("a week later", true, false)
	world.startFailed(t, EnclaveStartKeeper)
	world.clock.Advance(week)
	housekeep("its last try failed", false, true)
}

// What a keeper's failed start was made for has to stand still, and a start that a person made since is theirs to make
// again.
func TestEnclaveKeeperStartsAgainOnlyOnItsCause(t *testing.T) {
	for _, test := range []struct {
		name   string
		cause  EnclaveStopCause
		ready  bool
		person bool
		starts bool
	}{
		{name: "a loss", starts: true},
		{name: "a recorded loss", cause: EnclaveStopLoss, starts: true},
		{name: "a balance that is funded", cause: EnclaveStopBalance, ready: true, starts: true},
		{name: "a balance that is not", cause: EnclaveStopBalance},
		{name: "a hold", cause: EnclaveStopHold, ready: true},
		{name: "a person's stop", cause: EnclaveStopPerson, ready: true},
		{name: "a run's stop", cause: EnclaveStopRun, ready: true},
		{name: "a loss, started by a person since", person: true},
		{name: "a balance, started by a person since", cause: EnclaveStopBalance, ready: true, person: true},
	} {
		world := newTestKeeperWorld(t, false, EnclaveProviderCathedral)
		world.facts.View.State, world.facts.Revoked = protocol.EnclaveState_ENCLAVE_STATE_STOPPED, true
		world.facts.Stop, world.facts.BalanceReady = EnclaveStopRecord{Cause: test.cause}, test.ready
		world.startFailed(t, EnclaveStartKeeper)
		if test.person {
			world.startFailed(t, EnclaveStartPerson)
		}
		card, err := world.keeper.Housekeep(t.Context(), world.enclaveId)
		if err != nil || (len(world.effects) == 1) != test.starts || card.Restart != test.starts {
			t.Errorf("%s: %v, %+v, %v", test.name, world.effects, card, err)
		}
	}
}
