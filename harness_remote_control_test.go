//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A real pair of native SSH endpoints backed by the same synthetic
// signed roster. No operating system socket or external provider.
func testHarnessRemoteControl(t *testing.T) (*Sidecar, *testSshDevices, string, *atomic.Int32, func()) {
	t.Helper()
	core, devices, name, count, detach, _ := testHarnessRemoteControlNet(t)
	return core, devices, name, count, detach
}

// testHarnessRemoteControl with the network that the calling device reads its own config of.
func testHarnessRemoteControlNet(t *testing.T) (*Sidecar, *testSshDevices, string, *atomic.Int32, func(), *testEnclaveNet) {
	t.Helper()
	core, network := testRemoteHarnessController(t)
	devices := newTestSshDevices(t)
	testHarnessManagementHost(t, devices, false)
	core.settings = DefaultSidecarSettings()
	core.networkId = &network.networkId
	desktop := network.admitRemoteHarnessDevice("desktop")
	network.registerRemoteHarnessKey(desktop, "desktop ssh", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	if devices.local.device != network.sponsorDevice.sidecarId || desktop.sidecarId != devices.desktop.sidecarId {
		t.Fatal("roster mismatch")
	}
	count := &atomic.Int32{}
	open := func(ctx context.Context, target RemoteHarnessTarget, id Id) (*HarnessRemoteSessionArgs, error) {
		if target.DeviceId != desktop.sidecarId || target.CallerId != devices.local.device || target.NetworkId != devices.local.network {
			return nil, ErrHarnessRpcRefused
		}
		count.Add(1)
		_, conn, done := devices.connect(t)
		t.Cleanup(func() {
			conn.Close()
			select {
			case <-done:
			case <-ctx.Done():
			}
		})
		return devices.local.openSession(ctx, conn, desktop.sidecarId, id, devices.sign)
	}
	detach, err := core.InstallRemoteHarnessHost(RemoteHarnessHost{shared: true, Observe: func(context.Context, RemoteHarnessTarget) (*RemoteHarnessObservation, error) {
		return &RemoteHarnessObservation{Allowed: true, Answered: true}, nil
	}, Open: open, Manage: func(ctx context.Context, target RemoteHarnessTarget) (*HarnessRemoteSessionArgs, error) {
		return open(ctx, target, Id{})
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(detach)
	return core, devices, "device:" + desktop.sidecarId.String(), count, detach, network
}

// Two verified callers each get an independent lease. Closing one
// releases only its own view, and a stale host can no longer be used.
func TestHarnessRemoteControlOwnership(t *testing.T) {
	core, devices, name, count, detach := testHarnessRemoteControl(t)
	a, b := core.NewHarnessRemoteControl(t.Context()), core.NewHarnessRemoteControl(t.Context())
	defer a.Close()
	defer b.Close()
	manage := &HarnessRemoteParams{Operation: "manage", Harness: name}
	views := []*HarnessRemoteReply{}
	for _, client := range []*HarnessRemoteControl{a, b} {
		view, err := client.Call(t.Context(), manage)
		if err != nil || view.View == "" || len(view.Agents) != 1 || view.Agents[0].Id != devices.agent.id {
			t.Fatalf("management: %+v %v", view, err)
		}
		views = append(views, view)
	}
	if views[0].View == views[1].View || count.Load() != 1 {
		t.Fatalf("views or dials: %v %d", views, count.Load())
	}
	list, err := core.RemoteHarnessSnapshot(t.Context(), "", true)
	if err != nil || len(list.Harnesses) != 1 || !list.Harnesses[0].Live || count.Load() != 1 {
		t.Fatalf("live list: %+v %v", list, err)
	}
	release := &HarnessRemoteParams{Operation: "unmanage", Harness: name, View: views[0].View}
	if _, err := b.Call(t.Context(), release); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatal("foreign release", err)
	}
	if _, err := a.Call(t.Context(), release); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Call(t.Context(), release); err == nil {
		t.Fatal("replayed release")
	}
	check := &HarnessRemoteParams{Operation: "manage", Harness: name, View: views[1].View}
	if _, err := b.Call(t.Context(), check); err != nil || count.Load() != 1 {
		t.Fatal("sibling close affected live view", err)
	}
	for _, invalid := range []*HarnessRemoteParams{
		{View: check.View, Harness: name, Operation: "command", Body: json.RawMessage(`{"agent":"` + devices.agent.id.String() + `","mode":"prompt","text":"wrong","origin":"person"}`)},
		{View: check.View, Harness: name, Operation: "launch", Body: json.RawMessage(`{"name":"child","parent":"other"}`)},
		{View: check.View, Harness: name, Operation: "respond_ui", Body: json.RawMessage(`{"id":"x","acknowledged":true}`)},
		{View: check.View, Harness: name, Operation: "watch", Body: json.RawMessage(`{"level":"admin"}`)},
		{View: check.View, Harness: name, Operation: "events", Body: json.RawMessage(`null`)},
		{View: check.View, Harness: name, Operation: "get_secret"},
		{View: check.View, Harness: name + "x", Operation: "events"},
	} {
		if _, err := b.Call(t.Context(), invalid); !errors.Is(err, ErrHarnessRpcRefused) {
			t.Fatalf("accepted %+v %v", invalid, err)
		}
	}
	detach()
	if _, err := b.Call(t.Context(), check); err == nil {
		t.Fatal("detached host returned agents")
	}
	b.Close()
	if _, err := b.Call(t.Context(), manage); err == nil || count.Load() != 1 {
		t.Fatal("closed view reopened")
	}
}

// A watch can expose only the chosen agent. Declining a disclosure
// consumes only the local alias, never the remote's original id.
func TestHarnessRemoteControlDialog(t *testing.T) {
	agent := NewId()
	channel := &HarnessRemoteSession{}
	view := &harnessRemoteControlView{control: &HarnessRemoteControl{settings: DefaultHarnessSettings()}, name: "enclave:studio", attached: agent, dialogs: map[string]*harnessRemoteDialog{}}
	request := &HarnessUiRequest{Id: "remote", Method: HarnessUiDisclosure, DisclosureId: "policy", DisclosureVersion: 2}
	event := NewHarnessUiRequestEvent(request)
	event.Enclave, event.Seq, event.Agent = view.name, 1, NewId().String()
	view.deliver(channel, event)
	event.Agent = agent.String()
	view.deliver(channel, event)
	raw, err := view.read()
	if err != nil || len(raw) != 1 {
		t.Fatalf("%v %v", raw, err)
	}
	delivered := &HarnessEvent{}
	if err := json.Unmarshal(raw[0], delivered); err != nil {
		t.Fatal(err)
	}
	dialog := delivered.UiRequest()
	if dialog == nil || dialog.Id == request.Id || dialog.DisclosureId != request.DisclosureId || view.dialogs[dialog.Id].channel != channel {
		t.Fatal("bad alias")
	}
	if !errors.Is(view.answer(t.Context(), &HarnessUiResponse{Id: request.Id, Cancelled: true}), ErrHarnessRpcRefused) {
		t.Fatal("accepted original id")
	}
	if !errors.Is(view.answer(t.Context(), &HarnessUiResponse{Id: dialog.Id, Acknowledged: true}), ErrHarnessRpcRefused) || len(view.dialogs) != 0 {
		t.Fatal("accepted disclosure")
	}
	if !errors.Is(view.answer(t.Context(), &HarnessUiResponse{Id: dialog.Id, Cancelled: true}), ErrHarnessRpcRefused) {
		t.Fatal("accepted replay")
	}
}

// An ordinary root requires the confirmed person. A caller-selected
// parent must use the independent child-launch authorization instead.
func TestHarnessRemoteRootCommand(t *testing.T) {
	cmd := NewHarnessRpcCommand(NewId().String(), HarnessRpcLaunchAgent)
	cmd.Origin = HarnessPersonOrigin()
	for name, value := range map[string]string{"name": "editor", "model": "local-gemma", "instructions": "review notes"} {
		if err := cmd.SetField(name, value); err != nil {
			t.Fatal(err)
		}
	}
	if spec, err := harnessPersonLaunch(cmd); err != nil || spec.Name != "editor" {
		t.Fatal(err)
	}
	// the person's git repositories come with it, each in its one form
	for _, repositories := range [][]string{{"code.example/acme/app"}, {}, {"git@code.example:acme/app.git"}} {
		chosen := NewHarnessRpcCommand(cmd.Id, HarnessRpcLaunchAgent)
		chosen.Origin = HarnessPersonOrigin()
		for name, value := range map[string]any{"name": "editor", "model": "local-gemma", "instructions": "review notes", "git_repositories": repositories} {
			if err := chosen.SetField(name, value); err != nil {
				t.Fatal(err)
			}
		}
		spec, err := harnessPersonLaunch(chosen)
		if held := len(repositories) == 1 && repositories[0] == "code.example/acme/app"; held != (err == nil) || held && !slices.Equal(spec.GitHostRepositories, repositories) {
			t.Errorf("%q: %+v, %v", repositories, spec, err)
		}
	}
	cmd.Origin = HarnessRunOrigin(NewId(), NewId(), false)
	if _, err := harnessPersonLaunch(cmd); err == nil {
		t.Fatal("admitted parentless run")
	}
	cmd.Origin = HarnessPersonOrigin()
	if err := cmd.SetField("parent", NewId().String()); err != nil {
		t.Fatal(err)
	}
	if _, err := harnessPersonLaunch(cmd); err == nil {
		t.Fatal("accepted caller-selected parent")
	}
}

// A restart preserves the spend. No absent store, identity or key is
// an alternate way to claim the same request.
func TestHarnessRemoteRootClaimSurvivesRestart(t *testing.T) {
	store := newTestAgentsStore()
	open := func() *harnessStoreOpenRuns {
		return &harnessStoreOpenRuns{store: func() (SidecarStore, error) { return store, nil }}
	}
	caller, dest, request := NewId(), NewId(), NewId()
	if !open().claimRemoteRoot(caller, dest, request) || open().claimRemoteRoot(caller, dest, request) {
		t.Fatal("launch key was not single use")
	}
	if open().claimRemoteRoot(Id{}, dest, request) || open().claimRemoteRoot(caller, dest, Id{}) || open().claimRemoteRoot(caller, caller, request) || (&harnessStoreOpenRuns{}).claimRemoteRoot(caller, dest, request) {
		t.Fatal("incomplete launch proof")
	}
}
