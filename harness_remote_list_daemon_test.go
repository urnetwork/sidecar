//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// The member's other devices as ur daemon lists them to the person's own control session, over a real daemon socket
// with the daemon's own ancestry check (§7.10): names, ids and states, for the daemon's member alone, and never a link.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A daemon that hosts a member's device with no member replica, as ur does, and the member's other device.
type testDaemonDevicesWorld struct {
	core    *Sidecar
	net     *testEnclaveNet
	started *testDaemon
	desktop testConfigDevice
	key     *protocol.KeyRegister
	// opened counts the links that the daemon asked its transport for
	opened int
	// answers says whether the other device answers a probe
	answers bool
}

func newTestDaemonDevicesWorld(t *testing.T) *testDaemonDevicesWorld {
	t.Helper()
	return newTestDaemonDevicesWorldOn(t, newTestEnclaveNet(t))
}

func newTestDaemonDevicesWorldOn(t *testing.T, net *testEnclaveNet) *testDaemonDevicesWorld {
	t.Helper()
	core := testRemoteHarnessControllerOn(t, net)
	core.settings = testDefaultSettings()
	core.networkId = &net.networkId
	world := &testDaemonDevicesWorld{core: core, net: net, desktop: net.admitRemoteHarnessDevice("desktop"), answers: true}
	if net.log.State().AuthFeatureOn(AuthFeatureEnclaves) {
		// a key's registration is refused before that
		world.key = net.registerRemoteHarnessKey(world.desktop, "desktop ssh", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	}
	open := func(context.Context, RemoteHarnessTarget) (*HarnessRemoteSessionArgs, error) {
		world.opened += 1
		return nil, ErrRemoteHarnessUnavailable
	}
	detach, err := core.InstallRemoteHarnessHost(RemoteHarnessHost{
		Observe: func(ctx context.Context, target RemoteHarnessTarget) (*RemoteHarnessObservation, error) {
			return &RemoteHarnessObservation{Allowed: true, Answered: world.answers, Agents: []HarnessManageAgent{{
				Name: "builder", Id: testConfigId("builder"), Model: "example-model", Run: testConfigId("builder run"),
				Status: AgentStateWorking, Summary: &HarnessManageSummary{Text: "what the person asked of it"},
			}}}, nil
		},
		Open: func(ctx context.Context, target RemoteHarnessTarget, sessionId Id) (*HarnessRemoteSessionArgs, error) {
			return open(ctx, target)
		},
		Manage: open,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(detach)
	requireTestDaemonMemberScope(t, core, net.member)
	world.started = startTestDaemon(t, nil)
	for _, method := range world.started.daemon.HarnessMethods() {
		if err := world.started.daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	if err := world.started.daemon.AddSidecar(net.networkId, core); err != nil {
		t.Fatal(err)
	}
	return world
}

// One listing over client, with the member the app says is its own, "" for none.
func (self *testDaemonDevicesWorld) list(t *testing.T, client *DaemonClient, memberId string, confirmed bool) (*RemoteHarnessList, error) {
	t.Helper()
	params := &HarnessRemoteParams{Network: self.net.networkId.String(), Operation: "list"}
	if memberId != "" {
		params.Body = json.RawMessage(`{"expected_member_id":"` + memberId + `"}`)
	}
	reply := &HarnessRemoteReply{}
	err := client.Call(t.Context(), HarnessDaemonMethodRemote, params, confirmed, reply)
	return reply.List, err
}

// One read as ur harness ls sends it, with no confirmation: a nil request for all of the devices.
func (self *testDaemonDevicesWorld) read(t *testing.T, client *DaemonClient, operation string, request *HarnessDeviceRequest) (*RemoteHarnessList, error) {
	t.Helper()
	var body json.RawMessage
	if request != nil {
		data, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		body = data
	}
	list := &RemoteHarnessList{}
	err := client.Call(t.Context(), HarnessDaemonMethodDeviceRead,
		&HarnessRemoteParams{Network: self.net.networkId.String(), Operation: operation, Body: body}, false, list)
	return list, err
}

// Gives the network an access policy, as the state the daemon reads has it.
func (self *testDaemonDevicesWorld) setAccessPolicy(t *testing.T) {
	t.Helper()
	state, err := self.core.verifiedConfigState()
	if err != nil {
		t.Fatal(err)
	}
	acl, err := state.Acl()
	if err != nil {
		t.Fatal(err)
	}
	rows := aclRowsCopy(acl.rows)
	rows.HasDocument = true
	if state.acl, err = NewAclState(rows, state); err != nil {
		t.Fatal(err)
	}
}

// How the daemon answers one who opens the other device's agents.
func (self *testDaemonDevicesWorld) manage(t *testing.T, client *DaemonClient) error {
	t.Helper()
	return client.Call(t.Context(), HarnessDaemonMethodRemote, &HarnessRemoteParams{Network: self.net.networkId.String(),
		Operation: "manage", Harness: "device:" + self.desktop.sidecarId.String()}, true, nil)
}

func requireTestDaemonRefusal(t *testing.T, err error, expected error) {
	t.Helper()
	refusal := &DaemonRpcError{}
	if !errors.As(err, &refusal) || !strings.Contains(refusal.Message, expected.Error()) {
		t.Errorf("answered %v, want the refusal %q", err, expected)
	}
}

func TestDaemonListsTheMembersOtherDevices(t *testing.T) {
	world := newTestDaemonDevicesWorld(t)
	client := dialTestDaemon(t, world.started, DaemonModeControl)
	deviceId := "device:" + world.desktop.sidecarId.String()
	for _, memberId := range []string{"", world.net.member.String()} {
		list, err := world.list(t, client, memberId, true)
		if err != nil || len(list.Harnesses) != 1 {
			t.Fatalf("the devices for member %q: %+v, %v", memberId, list, err)
		}
		row := list.Harnesses[0]
		if row.Id != deviceId || row.Kind != "device" || row.State != "reachable" || row.Reach != "allowed" || row.DeniedBy != "" || row.Live ||
			len(row.Agents) != 1 || row.Agents[0].Name != "builder" || row.Agents[0].Status != AgentStateWorking {
			t.Errorf("the device: %+v", row)
		}
		if row.Agents[0].Summary != nil {
			t.Error("a listing tells what an agent works on")
		}
	}
	if list, err := world.read(t, client, HarnessDeviceList, &HarnessDeviceRequest{Selector: world.desktop.sidecarId.String()}); err != nil ||
		len(list.Harnesses) != 1 || list.Harnesses[0].Id != deviceId || list.Harnesses[0].Agents[0].Summary != nil {
		t.Errorf("the one device: %+v, %v", list, err)
	}
	if list, err := world.read(t, client, HarnessDeviceRoster, nil); err != nil || len(list.Harnesses) != 1 ||
		list.Harnesses[0].Id != deviceId || len(list.Harnesses[0].Agents) != 1 || list.Harnesses[0].Agents[0].Summary != nil {
		t.Errorf("the devices as ur harness ls reads them: %+v, %v", list, err)
	}

	world.answers = false
	if list, err := world.list(t, client, "", true); err != nil || list.Harnesses[0].State != "not answering" || len(list.Harnesses[0].Agents) != 0 {
		t.Errorf("a device that is away: %+v, %v", list, err)
	}
	world.net.mustPost(world.desktop, bridge.SignedType_SIGNED_KEY_REVOKE, &protocol.KeyRevoke{Header: world.net.header(), KeyId: world.key.KeyId})
	if list, err := world.list(t, client, "", true); err != nil || len(list.Harnesses) != 0 {
		t.Errorf("a device whose key was withdrawn: %+v, %v", list, err)
	}
	if world.opened != 0 {
		t.Errorf("a listing opened %d links", world.opened)
	}
}

// Another person of the network with an app on this computer reads nothing of the daemon's member.
func TestDaemonListsNoDeviceToAnotherMember(t *testing.T) {
	world := newTestDaemonDevicesWorld(t)
	client := dialTestDaemon(t, world.started, DaemonModeControl)
	list, err := world.list(t, client, world.net.ownerMemberId.String(), true)
	requireTestDaemonRefusal(t, err, ErrMemberTeamScopeRefused)
	if list != nil {
		t.Errorf("another member got %+v", list)
	}
}

func TestDaemonListsDevicesToAPersonOnly(t *testing.T) {
	world := newTestDaemonDevicesWorld(t)
	client := dialTestDaemon(t, world.started, DaemonModeControl)
	if list, err := world.list(t, client, "", false); err == nil || list != nil {
		t.Errorf("an unconfirmed call got %+v", list)
	}
	hook := dialTestDaemon(t, world.started, DaemonModeHook)
	if list, err := world.list(t, hook, "", true); err == nil || list != nil {
		t.Errorf("a hook got %+v", list)
	}
	if list, err := world.list(t, client, "", true); err != nil || list == nil {
		t.Fatalf("the person got %+v, %v", list, err)
	}

	// this process is an agent's from here on, as ur's run files say it
	process, err := SystemProcessTable().Process(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	runs, err := world.core.Runs()
	if err != nil {
		t.Fatal(err)
	}
	if err := runs.Create(t.Context(), &RunFile{RunId: NewId(), Harness: "fixture", ProcessId: os.Getpid(),
		ProcessStartMillis: process.Identity.StartMillis}); err != nil {
		t.Fatal(err)
	}
	list, err := world.list(t, client, "", true)
	requireTestDaemonRefusal(t, err, ErrDaemonMethodPersonOnly)
	if list != nil {
		t.Errorf("an agent got %+v", list)
	}
	for operation, request := range map[string]*HarnessDeviceRequest{
		HarnessDeviceList:   {Selector: world.desktop.sidecarId.String()},
		HarnessDeviceRoster: nil,
	} {
		list, err = world.read(t, client, operation, request)
		requireTestDaemonRefusal(t, err, ErrHarnessPersonOnly)
		if len(list.Harnesses) != 0 {
			t.Errorf("an agent got %+v by %s", list, operation)
		}
	}
}

// While another network on this computer has lost its keys, its sessions can't be told from the person's programs, so the
// person's own app reads no device and opens none, and is told why. A caller that a network knows as an agent's hears
// nothing of the loss.
func TestDaemonListingSaysThatANetworkLostItsKeys(t *testing.T) {
	world := newTestDaemonDevicesWorld(t)
	client := dialTestDaemon(t, world.started, DaemonModeControl)
	if _, err := world.list(t, client, "", true); err != nil {
		t.Fatal(err)
	}
	lost := newStartOverTestWorld(t)
	if err := world.started.daemon.AddSidecar(lost.api.networkId, lost.sidecar); err != nil {
		t.Fatal(err)
	}
	calls := map[string]func() error{
		"a list": func() error {
			_, err := world.list(t, client, "", true)
			return err
		},
		"ur harness ls": func() error {
			_, err := world.read(t, client, HarnessDeviceRoster, nil)
			return err
		},
		"a device's rows": func() error {
			_, err := world.read(t, client, HarnessDeviceList, &HarnessDeviceRequest{Selector: world.desktop.sidecarId.String()})
			return err
		},
		"a link": func() error { return world.manage(t, client) },
	}
	for name, call := range calls {
		t.Log(name)
		requireTestLinkRefusal(t, call(), HarnessLinkUnlockKeysLost)
	}

	runs, err := world.core.Runs()
	if err != nil {
		t.Fatal(err)
	}
	own, err := SystemProcessTable().Process(os.Getpid())
	if err != nil {
		t.Skipf("this system names no process: %v", err)
	}
	if err := runs.Create(t.Context(), &RunFile{RunId: NewId(), Harness: "fixture", ProcessId: own.Identity.Pid,
		ProcessStartMillis: own.Identity.StartMillis}); err != nil {
		t.Fatal(err)
	}
	// what needs the person's yes is refused before its handler, a read by the handler itself
	refusals := map[string]error{"a list": ErrDaemonMethodPersonOnly, "a link": ErrDaemonMethodPersonOnly,
		"ur harness ls": ErrHarnessPersonOnly, "a device's rows": ErrHarnessPersonOnly}
	for name, call := range calls {
		t.Log(name + " by an agent")
		requireTestDaemonRefusal(t, call(), refusals[name])
	}
	if world.opened != 0 {
		t.Errorf("%d links were opened", world.opened)
	}
}

// A listing gives no way to a link: what opens one is refused, whoever confirms it, by a daemon with no unlock to ask
// for, and it says so.
func TestDaemonListingOpensNoLink(t *testing.T) {
	world := newTestDaemonDevicesWorld(t)
	client := dialTestDaemon(t, world.started, DaemonModeControl)
	list, err := world.list(t, client, "", true)
	if err != nil {
		t.Fatal(err)
	}
	name := list.Harnesses[0].Id
	for _, params := range []*HarnessRemoteParams{
		{Operation: "manage", Harness: name},
		{Operation: "attach", Harness: name, Body: json.RawMessage(`{"session":"` + NewId().String() + `"}`)},
		{Operation: "join", Harness: name, Body: json.RawMessage(`{"session":"` + NewId().String() + `"}`)},
	} {
		params.Network = world.net.networkId.String()
		err := client.Call(t.Context(), HarnessDaemonMethodRemote, params, true, nil)
		if err == nil {
			t.Errorf("%s with %s was not refused", params.Operation, params.Body)
		} else if params.Harness != "" {
			requireTestLinkRefusal(t, err, HarnessLinkUnlockUnsupported)
		}
	}
	// a live list asks the member's own enclaves for their agents, and leaves a device's row as it is listed
	live := &HarnessRemoteReply{}
	if err := client.Call(t.Context(), HarnessDaemonMethodRemote, &HarnessRemoteParams{Network: world.net.networkId.String(),
		Operation: "list", Body: json.RawMessage(`{"live":true}`)}, true, live); err != nil || live.List == nil || len(live.List.Harnesses) != 1 {
		t.Errorf("a live list: %+v, %v", live.List, err)
	} else if row := live.List.Harnesses[0]; row.Id != name || row.Live || slices.ContainsFunc(row.Agents, func(agent HarnessManageAgent) bool { return agent.Summary != nil }) {
		t.Errorf("a live list says of the device: %+v", row)
	}
	if _, err := world.read(t, client, HarnessDeviceList, &HarnessDeviceRequest{Selector: world.desktop.sidecarId.String(), Live: true}); err == nil {
		t.Error("a live row was not refused")
	}
	// a device that did not answer the last probe may have come back since: it is dialed too, so the unlock comes first
	world.answers = false
	err = client.Call(t.Context(), HarnessDaemonMethodRemote,
		&HarnessRemoteParams{Network: world.net.networkId.String(), Operation: "manage", Harness: name}, true, nil)
	requireTestLinkRefusal(t, err, HarnessLinkUnlockUnsupported)
	if world.opened != 0 {
		t.Errorf("%d links were opened", world.opened)
	}
}

// A list says which of the network's settings keeps the member's devices apart, by an id a page can say. Before a network
// turns on enclaves none of them can be listed, and an empty list alone would read as "you have no other device".
func TestDaemonListingSaysWhatDeniesADevice(t *testing.T) {
	net := newTestConfigNet(t)
	member, device := net.consentedMember("sponsor")
	early := newTestDaemonDevicesWorldOn(t, &testEnclaveNet{testConfigNet: net, member: member, sponsorDevice: device})
	client := dialTestDaemon(t, early.started, DaemonModeControl)
	list, err := early.list(t, client, "", true)
	if err != nil || len(list.Harnesses) != 0 || list.DevicesDeniedBy != RemoteHarnessDeniedByFeature {
		t.Fatalf("the devices before enclaves: %+v, %v", list, err)
	}
	requireTestLinkRefusal(t, early.manage(t, client), RemoteHarnessDeniedByFeature)

	world := newTestDaemonDevicesWorld(t)
	client = dialTestDaemon(t, world.started, DaemonModeControl)
	// this computer has no unlock, which the network's settings are said before
	if list, err = world.list(t, client, "", true); err != nil || len(list.Harnesses) != 1 || list.DevicesDeniedBy != HarnessLinkUnlockUnsupported {
		t.Fatalf("the devices with enclaves: %+v, %v", list, err)
	}
	if row := list.Harnesses[0]; row.Reach != "allowed" || row.DeniedBy != "" {
		t.Errorf("a device no setting keeps apart: %+v", row)
	}
	if list, err = world.read(t, client, HarnessDeviceRoster, nil); err != nil || list.DevicesDeniedBy != HarnessLinkUnlockUnsupported {
		t.Errorf("ur harness ls: %+v, %v", list, err)
	}
	world.setAccessPolicy(t)
	list, err = world.list(t, client, "", true)
	if err != nil || len(list.Harnesses) != 1 || list.DevicesDeniedBy != RemoteHarnessDeniedByPolicy {
		t.Fatalf("the devices with an access policy: %+v, %v", list, err)
	}
	if row := list.Harnesses[0]; row.Reach != "denied" || row.DeniedBy != RemoteHarnessDeniedByPolicy || len(row.Agents) != 0 {
		t.Errorf("the device: %+v", row)
	}
	requireTestLinkRefusal(t, world.manage(t, client), RemoteHarnessDeniedByPolicy)
	if early.opened+world.opened != 0 {
		t.Errorf("%d links were opened", early.opened+world.opened)
	}
}
