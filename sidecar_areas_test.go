//go:build !ios_extension && !sidecar_http && !js

// The apps' areas (sidecar_areas.go): each area against a fake compute registry, agreeing with what its surface's
// accessor answers; the lifecycle's hold; support's state view and its gate; burner's listing on the connect leg; and a
// closed Sidecar.

package sidecar

import (
	"errors"
	"slices"
	"testing"
)

// A registry entry that constructed component under name.
func testAreasEntry(name string, component any) *sidecarComputeEntry {
	return &sidecarComputeEntry{registration: &sidecarComputeRegistration{name: name}, component: component}
}

// Gives sidecar components beside those it constructed.
func testAddComputeEntries(sidecar *Sidecar, entries ...*sidecarComputeEntry) {
	standing := sidecar.compute.Load().(*sidecarComputeComponents)
	sidecar.compute.Store(&sidecarComputeComponents{entries: append(slices.Clone(standing.entries), entries...)})
}

// A registry entry whose constructor failed under name.
func testAreasFailedEntry(name string) *sidecarComputeEntry {
	return &sidecarComputeEntry{registration: &sidecarComputeRegistration{name: name}, err: errors.New("did not construct")}
}

// A bare core holding entries as its compute components, online.
func newTestAreasCore(entries ...*sidecarComputeEntry) *Sidecar {
	core := &Sidecar{log: NewNoopLogger()}
	core.compute.Store(&sidecarComputeComponents{entries: entries})
	core.lifecycle = sidecarLifecycle{state: SidecarStateOnline}
	return core
}

// The area named area in view, failing the test where it is absent.
func testAreaOf(t *testing.T, view *SidecarAreasView, area string) *SidecarAreaView {
	t.Helper()
	for _, candidate := range view.Areas {
		if candidate.Area == area {
			return candidate
		}
	}
	t.Fatalf("no %s area in %+v", area, view)
	return nil
}

// Fails unless area holds state, reason and gates.
func requireTestArea(t *testing.T, view *SidecarAreasView, area string, state string, reason string, gates ...string) {
	t.Helper()
	got := testAreaOf(t, view, area)
	if got.State != state || got.Reason != reason || len(got.Gates) != len(gates) {
		t.Fatalf("%s: got %+v, want %s %q %v", area, got, state, reason, gates)
	}
	for i, gate := range gates {
		if got.Gates[i] != gate {
			t.Fatalf("%s's gates: got %v, want %v", area, got.Gates, gates)
		}
	}
}

// Every area in AN-25's order, the version 1 and the gates never null.
func TestSidecarAreasListEveryAreaInOrder(t *testing.T) {
	view := newTestAreasCore().Areas()
	want := []string{
		SidecarAreaBurner, SidecarAreaBot, SidecarAreaSupport, SidecarAreaCompute, SidecarAreaTeam, SidecarAreaBridge,
		SidecarAreaConnectedApps, SidecarAreaStorage,
	}
	if view.Version != 1 || len(view.Areas) != len(want) {
		t.Fatalf("the view: %+v", view)
	}
	for i, area := range want {
		if view.Areas[i].Area != area || view.Areas[i].Gates == nil {
			t.Fatalf("area %d: %+v, want %s with gates", i, view.Areas[i], area)
		}
	}
	// no registration names the compute areas' components, no host added mail, and no surface reads storage
	requireTestArea(t, view, SidecarAreaBurner, SidecarAreaOff, SidecarAreaReasonNotAttached)
	requireTestArea(t, view, SidecarAreaBot, SidecarAreaNotBuilt, SidecarAreaReasonNotRegistered)
	requireTestArea(t, view, SidecarAreaSupport, SidecarAreaNotBuilt, SidecarAreaReasonNotRegistered)
	requireTestArea(t, view, SidecarAreaCompute, SidecarAreaNotBuilt, SidecarAreaReasonNotRegistered)
	requireTestArea(t, view, SidecarAreaTeam, SidecarAreaOpen, "")
	requireTestArea(t, view, SidecarAreaBridge, SidecarAreaNotBuilt, SidecarAreaReasonNotRegistered)
	requireTestArea(t, view, SidecarAreaConnectedApps, SidecarAreaOpen, "")
	requireTestArea(t, view, SidecarAreaStorage, SidecarAreaNotBuilt, SidecarAreaReasonNoAccessor)
}

// An area the core answers open is one whose accessor answers its component; one it answers off or not built is one
// whose accessor refuses with ErrComputeComponentUnavailable.
func TestSidecarAreasAgreeWithTheComputeAccessors(t *testing.T) {
	open := newTestAreasCore(
		testAreasEntry(harnessComponentName, &sidecarHarness{}),
		testAreasEntry(agentsComponentName, &AgentsClient{}),
		testAreasEntry(computeClientComponentName, &ComputeClient{}),
		testAreasEntry(listenersComponentName, &ListenersComponent{}),
	)
	view := open.Areas()
	requireTestArea(t, view, SidecarAreaBot, SidecarAreaOpen, "")
	requireTestArea(t, view, SidecarAreaCompute, SidecarAreaOpen, "")
	requireTestArea(t, view, SidecarAreaBridge, SidecarAreaOpen, "")
	if _, err := open.AgentsClient(); err != nil {
		t.Fatalf("an open bot's agents refused: %v", err)
	}
	if _, err := open.ComputeClient(); err != nil {
		t.Fatalf("an open compute refused: %v", err)
	}
	if _, err := open.Listeners(); err != nil {
		t.Fatalf("an open bridge's listeners refused: %v", err)
	}

	failed := newTestAreasCore(
		testAreasEntry(harnessComponentName, &sidecarHarness{}),
		testAreasFailedEntry(agentsComponentName),
		testAreasFailedEntry(computeClientComponentName),
		testAreasFailedEntry(listenersComponentName),
	)
	view = failed.Areas()
	requireTestArea(t, view, SidecarAreaBot, SidecarAreaOff, SidecarAreaReasonComponentUnavailable)
	requireTestArea(t, view, SidecarAreaCompute, SidecarAreaOff, SidecarAreaReasonComponentUnavailable)
	requireTestArea(t, view, SidecarAreaBridge, SidecarAreaOff, SidecarAreaReasonComponentUnavailable)
	if _, err := failed.AgentsClient(); !errors.Is(err, ErrComputeComponentUnavailable) {
		t.Fatalf("an off bot's agents: %v", err)
	}
	if _, err := failed.ComputeClient(); !errors.Is(err, ErrComputeComponentUnavailable) {
		t.Fatalf("an off compute: %v", err)
	}
	if _, err := failed.Listeners(); !errors.Is(err, ErrComputeComponentUnavailable) {
		t.Fatalf("an off bridge's listeners: %v", err)
	}

	// the bot needs both of its components: the harness alone leaves it not built
	harnessOnly := newTestAreasCore(testAreasEntry(harnessComponentName, &sidecarHarness{}))
	requireTestArea(t, harnessOnly.Areas(), SidecarAreaBot, SidecarAreaNotBuilt, SidecarAreaReasonNotRegistered)
	if _, err := harnessOnly.AgentsClient(); !errors.Is(err, ErrComputeComponentUnavailable) {
		t.Fatalf("a bot with no agents registered: %v", err)
	}

	// closed components close every compute area, as the accessors refuse closed
	closed := newTestAreasCore(testAreasEntry(computeClientComponentName, &ComputeClient{}))
	closed.compute.Load().(*sidecarComputeComponents).closed = true
	requireTestArea(t, closed.Areas(), SidecarAreaCompute, SidecarAreaOff, SidecarAreaReasonClosed)
	if _, err := closed.ComputeClient(); !errors.Is(err, ErrSidecarClosed) {
		t.Fatalf("a closed compute: %v", err)
	}

	// a core that has not started its components holds them off
	unstarted := &Sidecar{log: NewNoopLogger()}
	requireTestArea(t, unstarted.Areas(), SidecarAreaCompute, SidecarAreaOff, SidecarAreaReasonComponentUnavailable)
	if _, err := unstarted.ComputeClient(); !errors.Is(err, ErrComputeComponentUnavailable) {
		t.Fatalf("an unstarted compute: %v", err)
	}
}

// Locked, unenrolled and revoked hold every built area off with the state as the reason, keeping a gate that holds it;
// offline holds none; not_built stays.
func TestSidecarAreasFollowTheLifecycle(t *testing.T) {
	world := newTestSupportWorld(t)
	world.client.settings.ServiceEnabled = false
	core := newTestAreasCore(
		testAreasEntry(computeClientComponentName, &ComputeClient{}),
		testAreasEntry(supportComponentName, world.client),
	)
	for _, state := range []SidecarState{SidecarStateLocked, SidecarStateUnenrolled, SidecarStateRevoked} {
		core.lifecycle = sidecarLifecycle{state: state}
		view := core.Areas()
		requireTestArea(t, view, SidecarAreaCompute, SidecarAreaOff, string(state))
		requireTestArea(t, view, SidecarAreaTeam, SidecarAreaOff, string(state))
		requireTestArea(t, view, SidecarAreaConnectedApps, SidecarAreaOff, string(state))
		requireTestArea(t, view, SidecarAreaBurner, SidecarAreaOff, string(state))
		requireTestArea(t, view, SidecarAreaSupport, SidecarAreaOff, string(state), SidecarAreaGateSupportService)
		requireTestArea(t, view, SidecarAreaBot, SidecarAreaNotBuilt, SidecarAreaReasonNotRegistered)
		requireTestArea(t, view, SidecarAreaStorage, SidecarAreaNotBuilt, SidecarAreaReasonNoAccessor)
	}
	core.lifecycle = sidecarLifecycle{state: SidecarStateOffline}
	view := core.Areas()
	requireTestArea(t, view, SidecarAreaCompute, SidecarAreaOpen, "")
	requireTestArea(t, view, SidecarAreaTeam, SidecarAreaOpen, "")
}

// Support's area is open only while its state is, with the state's own reason otherwise and G-SUP-service while the
// release's switch is off; and it closes with its client.
func TestSidecarAreasSupportFollowsItsState(t *testing.T) {
	world := newTestSupportWorld(t)
	core := newTestAreasCore(testAreasEntry(supportComponentName, world.client))
	requireTestArea(t, core.Areas(), SidecarAreaSupport, SidecarAreaOpen, "")
	if state, err := world.client.State(); err != nil || !state.Open {
		t.Fatalf("an open support area's state: %+v, %v", state, err)
	}

	world.client.settings.ServiceEnabled = false
	requireTestArea(t, core.Areas(), SidecarAreaSupport, SidecarAreaOff, string(SupportStateReleaseOff), SidecarAreaGateSupportService)

	world.client.settings.ServiceEnabled = true
	world.sources.network = &SupportNetworkSettings{Egress: SupportEgressOn, Paused: true}
	world.client.SetSources(world.sources.all())
	requireTestArea(t, core.Areas(), SidecarAreaSupport, SidecarAreaOff, string(SupportStatePaused))

	// a policy that cannot be read yet leaves the state pending
	sources := world.sources.all()
	sources.Network = testSupportStateNetwork(func() (*SupportNetworkSettings, error) {
		return nil, ErrComputePolicyUnread
	})
	world.client.SetSources(sources)
	requireTestArea(t, core.Areas(), SidecarAreaSupport, SidecarAreaOff, SidecarAreaReasonStatePending)

	world.client.Close()
	requireTestArea(t, core.Areas(), SidecarAreaSupport, SidecarAreaOff, SidecarAreaReasonClosed)
}

// Burner opens once a host lists the mail component on the connect leg, and closes when it is taken off.
func TestSidecarAreasBurnerFollowsTheMailComponent(t *testing.T) {
	core := newTestAreasCore()
	leg := &sidecarConnectLeg{sidecar: core}
	core.leg = leg
	requireTestArea(t, core.Areas(), SidecarAreaBurner, SidecarAreaOff, SidecarAreaReasonNotAttached)

	mail, err := NewMailClient(&MailClientArgs{NetworkId: NewId(), SidecarId: NewId(), Store: newTestMemoryStore()})
	if err != nil {
		t.Fatal(err)
	}
	if err := leg.addComponent(mail); err != nil {
		t.Fatal(err)
	}
	requireTestArea(t, core.Areas(), SidecarAreaBurner, SidecarAreaOpen, "")

	if !leg.removeComponentIf(mailComponentName, mail) {
		t.Fatal("the mail component was not listed")
	}
	requireTestArea(t, core.Areas(), SidecarAreaBurner, SidecarAreaOff, SidecarAreaReasonNotAttached)
}

// A closed Sidecar holds every built area off, closed.
func TestSidecarAreasClosedSidecarHoldsEveryAreaOff(t *testing.T) {
	core := newTestAreasCore(testAreasEntry(computeClientComponentName, &ComputeClient{}))
	core.Close()
	view := core.Areas()
	for _, area := range view.Areas {
		if area.Area == SidecarAreaStorage || area.State == SidecarAreaNotBuilt {
			continue
		}
		if area.State != SidecarAreaOff || area.Reason != SidecarAreaReasonClosed {
			t.Fatalf("a closed Sidecar's %s: %+v", area.Area, area)
		}
	}
}
