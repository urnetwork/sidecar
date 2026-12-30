//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The person at the computer of ur daemon: what the prompts named, and what they answer.
type testTeamAgentUnlock struct {
	devices []string
	refuses bool
}

// Answers a prompt for a link to another device.
func (self *testTeamAgentUnlock) Unlock(_ context.Context, prompt *PersonUnlockPrompt) error {
	if prompt.Purpose != PersonUnlockDeviceLink {
		return &PersonUnlockRefusal{Reason: PersonUnlockFailed}
	}
	self.devices = append(self.devices, prompt.Device)
	if self.refuses {
		return &PersonUnlockRefusal{Reason: PersonUnlockDeclined}
	}
	return nil
}

// ur daemon, whose core has no member replica, reaches a teammate's session that this person was given once they gave this
// computer's unlock, and for that connection alone (DESIGN-COMPUTE 7.10). A list asks nobody, and says nothing of what the
// session does.
func TestDaemonReachesATeammatesSessionAfterTheUnlock(t *testing.T) {
	testAgentRequestsImplemented(t)
	device, net, client, transport := newTestSshRegistration(t)
	testAgentRequestsOn(t, net)
	settings := *device.settings
	directory := *settings.Directory
	directory.AccessRequests = true
	settings.Directory = &directory
	device.settings = &settings
	device.storage.limits.limits = &QuotaLimits{Tier: quotaTierTeam}
	followCtx, endFollow := context.WithCancel(t.Context())
	defer endFollow()
	// as a running daemon's has, under which alone its member's scope stands
	device.ctx = followCtx
	runInstance, _, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	store := storeOf(t, runInstance, testNetworkId, teamAgentsName)
	registrations := slices.DeleteFunc(slices.Clone(sidecarComputeRegistrations), func(registration *sidecarComputeRegistration) bool {
		return registration.name != sshKeysComponentName && registration.name != remoteHarnessComponentName
	})
	device.compute.Store(newSidecarComputeComponents(device, append(registrations, &sidecarComputeRegistration{
		name: teamAgentsName,
		construct: func(*Sidecar) (any, error) {
			keeper := &teamAgents{sidecar: device, wake: make(chan struct{}, 1), links: map[teamAgentLinkKey]*teamAgentLink{}, tries: map[Id]*teamAgentTry{},
				store: func() (SidecarStore, error) { return store, nil }}
			keeper.ctx, keeper.cancel = context.WithCancel(followCtx)
			return keeper, nil
		},
	})))
	keys, err := device.SshDeviceKeys()
	if err != nil {
		t.Fatal(err)
	}
	if err := keys.Register(t.Context(), SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if err := transport.publish(); err != nil {
		t.Fatal(err)
	}
	client.position, client.stopped = NewMonitorValue(net.n), NewMonitorValue[*ConfigForkError](nil)
	// the device's clock has passed the log's newest entry; before it no device stands
	clock := client.clock.(*testConfigClock)
	clock.Advance(time.UnixMilli(net.timeMs).Sub(clock.Now()))
	device.configFollower.Store(&SidecarConfigFollower{
		sidecar: device, log: device.log, state: NewMonitorValue(SidecarConfigFollowerStanding), client: client, ctx: followCtx, cancel: endFollow,
	})
	ref := TeamAgentRef{DeviceId: net.owner.sidecarId, AgentId: NewId()}
	errDialed := errors.New("the fixture was dialed")
	dialed := []RemoteHarnessTarget{}
	detach, err := device.InstallRemoteHarnessHost(RemoteHarnessHost{
		Observe: func(context.Context, RemoteHarnessTarget) (*RemoteHarnessObservation, error) {
			return &RemoteHarnessObservation{Allowed: true, Answered: true}, nil
		},
		Open: func(context.Context, RemoteHarnessTarget, Id) (*HarnessRemoteSessionArgs, error) {
			return nil, errDialed
		},
		Manage: func(_ context.Context, target RemoteHarnessTarget) (*HarnessRemoteSessionArgs, error) {
			dialed = append(dialed, target)
			return nil, errDialed
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer detach()

	unlock := &testTeamAgentUnlock{}
	daemon := &Daemon{clock: device.clock, log: device.log}
	daemon.SetPersonUnlock(unlock)
	methods := DaemonTeamAgentsMethods(func() []DaemonNetwork {
		return []DaemonNetwork{{NetworkId: net.networkId, Sidecar: device}}
	})
	connection := func() chan struct{} {
		done := make(chan struct{})
		t.Cleanup(func() { close(done) })
		return done
	}
	call := func(done chan struct{}, name string, params any) (any, error) {
		t.Helper()
		body, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		method := methods[slices.IndexFunc(methods, func(method *DaemonMethod) bool { return method.Name == name })]
		return method.Handler(t.Context(), &DaemonCall{daemon: daemon, Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: int64(os.Getpid())},
			Params: body, NetworkId: net.networkId, Sidecar: device, Confirmed: method.Confirm, SessionDone: done})
	}
	first, second := connection(), connection()
	use := func(done chan struct{}) (*TeamAgentUse, error) {
		t.Helper()
		answer, err := call(done, DaemonMethodTeamAgentUse, &DaemonTeamAgentParams{Ref: &ref})
		read, _ := answer.(*TeamAgentUse)
		return read, err
	}
	expect := func(what string, asked int, dials int) {
		t.Helper()
		if len(unlock.devices) != asked || len(dialed) != dials {
			t.Fatalf("%s: the person was asked %d times, not %d, and the device was dialed %d times, not %d", what, len(unlock.devices), asked, len(dialed), dials)
		}
	}

	if answer, err := use(first); err != nil || answer.Work != TeamAgentOver || answer.Opened {
		t.Fatalf("a session that nobody gave: %v, %v", answer, err)
	}
	expect("a session that nobody gave", 0, 0)
	log := client.configLog.Load()
	log.state.Store(testTeamAgentGranted(t, net, log.state.Load(), device.Identity().SidecarId, ref))
	list, err := call(first, DaemonMethodTeamAgents, &DaemonTeamAgentParams{})
	if err != nil {
		t.Fatal(err)
	}
	agents := list.(*TeamAgents).Agents
	if len(agents) != 1 || agents[0].Given == nil {
		t.Fatalf("the list before the unlock has %d sessions, and not the one that was given", len(agents))
	}
	if agents[0].Work != "" {
		t.Fatalf("the list before the unlock says %q of a session whose device wasn't asked", agents[0].Work)
	}
	expect("a list", 0, 0)
	unlock.refuses = true
	refusal := (*HarnessLinkRefusal)(nil)
	if _, err := use(first); !errors.As(err, &refusal) || refusal.Reason != HarnessLinkUnlockPrefix+string(PersonUnlockDeclined) {
		t.Fatalf("without the person's unlock: %v", err)
	}
	expect("without the person's unlock", 1, 0)
	unlock.refuses = false
	// the fixture's device ends each link, so the session is away once it was asked
	if answer, err := use(first); err != nil || answer.Work != TeamAgentAway || !answer.Opened {
		t.Fatalf("with the person's unlock: %+v, %v", answer, err)
	}
	// a read is tried once more where its link ended
	expect("with the person's unlock", 2, 2)
	if unlock.devices[1] != ref.DeviceId.String() || dialed[0].DeviceId != ref.DeviceId || dialed[0].CallerId != device.Identity().SidecarId || !dialed[0].personOnly {
		t.Fatalf("the prompt named %q, and the link was to %+v", unlock.devices[1], dialed[0])
	}
	if _, err := use(first); err != nil {
		t.Fatal(err)
	}
	expect("the same connection again", 2, 4)
	if _, err := use(second); err != nil {
		t.Fatal(err)
	}
	expect("another connection", 3, 6)
}

// state with a grant to look at the session of ref by which source reaches it, as its person gave it.
func testTeamAgentGranted(t *testing.T, net *testEnclaveNet, state *ConfigState, source Id, ref TeamAgentRef) *ConfigState {
	t.Helper()
	rows, request := testHarnessRequestRowsFrom(t, net, source, ref.DeviceId)
	acl, err := NewAclState(rows, state)
	if err != nil {
		t.Fatal(err)
	}
	endMs := time.UnixMilli(net.timeMs).Add(time.Hour).UnixMilli()
	action := testAgentRequestAction(source, ref.DeviceId, ref.AgentId, protocol.AclAgentLevel_ACL_AGENT_LEVEL_LOOK)
	action.RuleId, action.ExpiresMillis = request.RuleId, endMs
	grant := newAclTestGrantOf(testConfigMarshal(t, action), source).approve(t, net.ownerMemberId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, endMs).activate()
	verdict, err := acl.CheckGrantActivate(&AclStatement{
		Type: bridge.SignedType_SIGNED_GRANT_ACTIVATE, TimeMs: net.timeMs, Signers: []ConfigSigner{{Kind: ConfigSignerSidecar, SidecarId: source}}, Body: grant,
	}, &aclTestSpendCheck{})
	if err != nil {
		t.Fatal(err)
	}
	granted := configCopyState(state)
	if granted.aclRows, err = aclFoldGrantActivate(rows, verdict); err != nil {
		t.Fatal(err)
	}
	return granted
}
