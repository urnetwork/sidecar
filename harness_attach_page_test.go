//go:build !ios_extension && !sidecar_http && !js

// The Worker transport against an in-process C4 peer and an actual
// restricted SSH endpoint. No operating-system listener is used.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Register a distinct full member page device and let the peer’s verified
// flow identify it independently of the SSH exchange.
func testPageHarnessClient(t *testing.T, devices *testSshDevices) (*Sidecar, *pageHarnessRemote, *testPageOverlayNetwork) {
	t.Helper()
	team := devices.net
	page := team.device("remote page", team.member)
	team.admitDevice(team.sponsorDevice, page, configCapabilityBrowser)
	binding := testBindingFields()
	binding.NetworkId, binding.SidecarId, binding.IssuedAt = team.networkId, page.sidecarId, time.UnixMilli(team.timeMs)
	_, clientSeed := testBindingSeeds()
	keys := &sidecarIdentityKeys{identitySeed: page.key.Seed(), clientKeySeed: clientSeed}
	instance, _ := newTestSshEnrollment(t, binding, keys, binding.Generation)
	core := newTestSshEnrolledSidecar(t, instance, team.networkId)
	client := newTestSshConfigClient(t, team)
	core.clock = client.clock
	t.Cleanup(core.InstallAuthority(client.Authority()))
	follower := &SidecarConfigFollower{state: NewMonitorValue(SidecarConfigFollowerStanding), client: client, sidecar: core, ctx: t.Context()}
	core.configFollower.Store(follower)
	t.Cleanup(func() { core.configFollower.Store((*SidecarConfigFollower)(nil)) })
	var registrations []*sidecarComputeRegistration
	for _, r := range sidecarComputeRegistrations {
		if r.name == sshKeysComponentName || r.name == remoteHarnessComponentName {
			registrations = append(registrations, r)
		}
	}
	components := newSidecarComputeComponents(core, registrations)
	core.compute.Store(components)
	t.Cleanup(components.close)
	sshKeys, err := core.SshDeviceKeys()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := sshKeys.signer()
	if err != nil {
		t.Fatal(err)
	}
	idBody := append([]byte("urnetwork-sidecar-v1/ssh-client-key\x00"), page.sidecarId[:]...)
	keyId := sha256.Sum256(append(idBody, signer.public...))
	team.mustPost(page, bridge.SignedType_SIGNED_KEY_REGISTER, &protocol.KeyRegister{Header: team.header(), KeyId: keyId[:], MemberId: page.memberId.Bytes(), PublicKey: bytes.Clone(signer.public), Alg: bridge.KeyAlg_KEY_ALG_SSH_ED25519, Purpose: bridge.KeyPurpose_KEY_PURPOSE_SSH, NotAfter: team.timeMs + time.Hour.Milliseconds()})
	devices.local, err = core.sshAttachIdentity()
	if err != nil {
		t.Fatal(err)
	}
	devices.server.flow = func(context.Context, net.Conn) (Id, AclSubject, error) {
		return team.networkId, AclSidecarSubject(page.sidecarId), nil
	}
	generation, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	peer := devices.server.local.device
	link := &bridge.BridgeRuleLink{TargetClientId: NewId().Bytes(), TargetSidecarId: peer.Bytes(), TargetIdentityKeySha256: bridgeCompileKeyHash(team.log.State().IdentityKey(peer)), Weight: 1}
	network := &testPageOverlayNetwork{identity: core.Identity(), identityKey: page.key, generationCtx: generation}
	entry := testPageEntry(testPageHarnessAddress.Addr(), link)
	if devices.server.enclave != nil {
		network.dedicated = []*bridge.BridgeRuleEntry{entry}
		network.links = []*bridge.BridgeRuleEntry{{Prefix: &bridge.BridgeIpv4Prefix{Address: 0x64400000, Length: 16}, Kind: bridge.BridgeRuleEntryKind_BRIDGE_RULE_ENTRY_KIND_UNASSIGNED}}
	} else {
		link.TargetMemberId = devices.desktop.memberId.Bytes()
		network.set([]*bridge.BridgeRuleEntry{entry}, []Id{peer}, nil)
	}
	links := &testPagePeerLinks{t: t, dedicated: devices.server.enclave != nil, openedCount: NewMonitorValue(0), route: func(ctx context.Context, network string, address string) (net.Conn, error) {
		if address != testPageHarnessAddress.String() {
			return nil, ErrPageOverlayRefused
		}
		_, conn, _ := devices.connect(t)
		return conn, nil
	}}
	overlay, err := newPageOverlay(t.Context(), core, network, links, DefaultPageOverlaySettings())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(overlay.close)
	previous := core.leg
	core.leg = &sidecarConnectLeg{components: []SidecarComponent{&PageConnect{overlay: overlay}}}
	t.Cleanup(func() { core.leg = previous })
	remote := core.NewPageHarnessRemote().(*pageHarnessRemote)
	t.Cleanup(remote.Close)
	return core, remote, network
}

// Exercise the actual management wire over the userspace TCP stack,
// including the caller's original signed origin and a replayed event.
func TestPageAttachDesktopOverCarrier(t *testing.T) {
	devices := newTestSshDevices(t)
	core, remote, network := testPageHarnessClient(t, devices)
	_, _, _, registration := testHarnessManagementHost(t, devices, false)
	testHarnessAtWork(devices.agent)
	devices.server.target.viewLog()
	agent := registration.AgentId
	if err := devices.server.target.Emit(agent, NewHarnessAgentStartEvent()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), testPageTimeout)
	defer cancel()
	b, err := remote.bind()
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []Id{NewId(), devices.local.device, Id{}} {
		if conn, err := b.dial(ctx, core.Identity().NetworkId, id); err == nil || conn != nil {
			t.Fatal("unbound peer dialed")
		}
	}
	if conn, err := b.dial(ctx, NewId(), devices.desktop.sidecarId); err == nil || conn != nil {
		t.Fatal("other network dialed")
	}
	conn, err := b.dial(ctx, core.Identity().NetworkId, devices.desktop.sidecarId)
	if err != nil {
		t.Fatal(err)
	}
	args, err := devices.local.openSession(ctx, conn, devices.desktop.sidecarId, Id{}, core.SignHarnessAttachOrigin)
	if err != nil {
		t.Fatal(err)
	}
	name := "device:" + devices.desktop.sidecarId.String()
	args.targetName = name
	session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	events := make(chan *HarnessEvent, 4)
	if _, err := session.Watch(ctx, &HarnessWatchOptions{Agents: []string{agent.String()}, From: map[string]uint64{agent.String(): 0}}, func(e *HarnessEvent) { events <- e }); err != nil {
		t.Fatal(err)
	}
	if _, err := session.ManageAgent(ctx, agent, HarnessRpcSteer, "review locally"); err != nil {
		t.Fatal(err)
	}
	if len(devices.agent.steering) != 1 || devices.agent.steering[0].text != "review locally" || !devices.agent.steering[0].origin.Trusted() {
		t.Fatal("page instruction was not delivered exactly once")
	}
	select {
	case e := <-events:
		if e.Agent != agent.String() || e.Type != HarnessEventAgentStart || e.Enclave != name {
			t.Fatalf("unexpected event %v", e)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	network.set(nil, nil, nil)
	if conn, err := b.dial(ctx, core.Identity().NetworkId, devices.desktop.sidecarId); err == nil || conn != nil {
		t.Fatal("withdrawn route dialed")
	}
	remote.Close()
	if b.current() {
		t.Fatal("closed worker retained binding")
	}
}

// A working encrypted route and live host key give no permission to
// skip the session-specific evidence exchange.
func TestPageAttachEnclaveChecksEvidence(t *testing.T) {
	for _, mode := range []string{"missing", "substituted", "verified"} {
		devices, world, host := testSshIncarnation(t)
		core, remote, _ := testPageHarnessClient(t, devices)
		b, err := remote.bind()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), testPageTimeout)
		defer cancel()
		quote := devices.server.quote
		switch mode {
		case "missing":
			devices.server.quote = nil
		case "substituted":
			devices.server.quote = func(ctx context.Context, nonce, exchange []byte) (*protocol.EnclaveEvidenceAnswer, error) {
				return quote(ctx, nonce, []byte("other exchange"))
			}
		}
		if conn, err := b.dial(ctx, host.network, host.device); err == nil || conn != nil {
			t.Fatal("generic route to an enclave")
		}
		if conn, err := b.private.dialEnclave(ctx, host.network, host.device); err == nil || conn != nil {
			t.Fatal("missing admission opened a private link")
		}
		key, err := devices.local.registry.HostKey(host.id, host.device, host.keys.GetSshHostPublicKey())
		if err != nil {
			t.Fatal(err)
		}
		grant := &sshDeviceGrant{local: devices.local, enclave: host, source: AclSidecarSubject(devices.local.device), target: host.device, sourceKey: devices.local.signer.PublicKey(), targetKey: key}
		if err := grant.verify(); err != nil {
			t.Fatal(err)
		}
		private := context.WithValue(ctx, sshEnclaveWindowKey{}, &sshEnclaveWindow{core: core, network: host.network, device: host.device, allowed: func() bool { return b.current() && grant.verify() == nil }})
		conn, err := b.private.dialEnclave(private, host.network, host.device)
		if err != nil {
			t.Fatal(err)
		}
		signed := false
		sign := func(statement *protocol.HarnessAttachOrigin) (*bridge.Signed, error) {
			signed = true
			return core.SignHarnessAttachOrigin(statement)
		}
		args, err := devices.local.openAttachChannel(ctx, conn, host.device, Id{}, sign, HarnessPersonOrigin(), false, host, world.verifier)
		if mode != "verified" {
			if err == nil || args != nil || signed {
				t.Fatalf("admitted %s evidence", mode)
			}
			continue
		}
		if err != nil || !signed || !args.enclaveEntry {
			t.Fatal("valid evidence rejected", err)
		}
		session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := session.listAgents(ctx)
		session.Close()
		if err != nil || len(rows) != 1 || rows[0].Id != devices.agent.id {
			t.Fatal("wrong verified host", err)
		}
	}
}

// The first-party approval channel displays the canonical request. The
// SSH stream cannot deliver that event, a protected input or its answer.
func TestPageRemoteApprovalReachesPageNotLink(t *testing.T) {
	world := newTestApproverWorld(t)
	t.Cleanup(world.sidecar.InstallApproverLog(world.log))
	channel, err := newPageApprovalChannel(t.Context(), world.sidecar, func() error { return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer channel.Close()
	request := world.put(world.requesterId, testApproverDnsSet(t, "198.51.100.7"), "")
	view, err := channel.Pending(t.Context(), "")
	if err != nil || len(view.Items) != 1 || view.Items[0].Id != request.ApprovalId().String() {
		t.Fatal("missing page approval", err)
	}
	for _, e := range []*HarnessEvent{
		NewHarnessApprovalPendingEvent(&HarnessApprovalPending{ApprovalId: request.ApprovalId(), Text: "private action"}),
		NewHarnessEvent(HarnessEventApprovalResolved),
		NewHarnessUiRequestEvent(&HarnessUiRequest{Id: "private", Method: HarnessUiInput, Title: "credential"}),
		NewHarnessUiRequestEvent(&HarnessUiRequest{Id: "private", Method: HarnessUiConfirm, Title: "approve"}),
	} {
		e.Seq, e.Agent = 1, NewId().String()
		if harnessRemoteEvent(e, false) != nil || harnessRemoteEvent(e, true) != nil {
			t.Fatal("an approval or protected input crossed the link")
		}
	}
}

// A run's approval_pending event is another device's word about a request. One
// that names a request's id beside a harmless text and page never crosses a link,
// what is shown and decided is this device's own reading of the stored request,
// and the harmless request's hash decides nothing.
func TestApprovalEventNeverStandsForTheRequest(t *testing.T) {
	world := newTestApproverWorld(t)
	request := world.put(world.requesterId, testApproverDnsSet(t, "198.51.100.7"), "")
	harmless := world.put(world.requesterId, testApproverDnsSet(t, "192.0.2.1"), "")
	told := RenderApprovalRequest(harmless)
	event := NewHarnessApprovalPendingEvent(&HarnessApprovalPending{ApprovalId: request.ApprovalId(), Kind: told.KindName, Text: told.Text(), Page: told.Page()})
	event.Seq, event.Agent = 1, NewId().String()
	if harnessRemoteEvent(event, false) != nil || harnessRemoteEvent(event, true) != nil {
		t.Fatal("the event crossed the link")
	}
	item := world.item(request.ApprovalId())
	if text := item.Render.Text(); !strings.Contains(text, "198.51.100.7") || strings.Contains(text, "192.0.2.1") || item.RequestSha256 != request.Sha256Hex() {
		t.Fatalf("the request reads %q", text)
	}
	if err := world.approver.Decide(t.Context(), request.ApprovalId(), testShownApproval(harmless), SidecarActConfirmed, nil); !errors.Is(err, ErrApprovalNotShown) {
		t.Errorf("the harmless request's hash: %v", err)
	}
	if world.decisionCount() != 0 {
		t.Fatalf("%d decisions filed", world.decisionCount())
	}
	decision := &SidecarRequestDecision{Decision: SidecarDecisionApprove, RequestSha256: item.RequestSha256}
	if err := world.approver.Decide(t.Context(), request.ApprovalId(), decision, SidecarActConfirmed, nil); err != nil {
		t.Fatal(err)
	}
	if !world.lastDecision().Binds(request) || world.lastDecision().Binds(harmless) {
		t.Error("the approval binds another request")
	}
}

// No caller field or spelling can select a different authority. A local
// operation also cannot smuggle a remote request through its envelope.
func TestPageRemoteClosedOperations(t *testing.T) {
	remote := (&Sidecar{}).NewPageHarnessRemote()
	defer remote.Close()
	for _, raw := range []string{
		`{"operation":"list","network":""}`,
		`{"operation":"list","Network":""}`,
		`{"operation":"list","origin":"person"}`,
		`{"operation":"list","operation":"manage"}`,
		`{"operation":"command","body":{"agent":"a","origin":"person"}}`,
		`{"operation":"command","body":{"text":"","text":"other"}}`,
		`{"operation":"join","body":{"session":"abc"}}`,
		`{"operation":"join","harness":"device:10000000-0000-4000-8000-000000000001","body":{"session":"10000000-0000-4000-8000-000000000002"}}`,
		`{"operation":"approve"}`,
		`{"operation":"respond_ui","body":{"acknowledged":true}}`,
		`{"operation":"watch","body":{"from":{"caller":3}}}`,
		`{"operation":"launch","body":{"budget":{"Id":"other"}}}`,
		`{"operation":"tune","body":{"method":"tune.use","params":{"id":"a","row":{}}}}`,
		`{"operation":"tune","body":{"method":"tune.start","params":{"limit":{"usd":1}}}}`,
		`{"operation":"tune","body":{"method":"tune.start","params":{"model":"a","model":"b"}}}`,
		`{"operation":"stop_asking","body":{"approval":"a","device":"b"}}`,
	} {
		if _, err := remote.Call(t.Context(), json.RawMessage(raw)); !errors.Is(err, ErrHarnessSpecInvalid) {
			t.Fatalf("%s: %v", raw, err)
		}
	}
	world := newHarnessTestWorld(t, newHarnessScriptedRouter(t), nil, nil)
	host, err := NewHarnessPageHost(&HarnessPageHostArgs{Harness: world.harness, Port: newHarnessTestPagePort(), Remote: remote})
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	for _, raw := range []string{
		`{"op":"harness_remote","id":"test","remote":{"operation":"list"},"network":""}`,
		`{"op":"harness_remote","id":"test","remote":{"operation":"list"},"name":""}`,
		`{"op":"harness_remote","id":"test","remote":{},"remote":{"operation":"list"}}`,
		`{"op":"harness_agents","id":"test","remote":null}`,
	} {
		if reply := harnessTestPageCall(t, host, raw, nil); reply.Ok || reply.Code != harnessPageCodeInvalid {
			t.Fatalf("%s: %+v", raw, reply)
		}
	}
	host.Close()
	if _, err := remote.Call(t.Context(), json.RawMessage(`{"operation":"list"}`)); !errors.Is(err, ErrHarnessPageClosed) {
		t.Fatal("closed page accepted a view", err)
	}
}

// Only the original enrolled page can confirm its own SSH key. The
// standing key from this device’s signed log needs no network post.
func TestPageAttachDeviceKey(t *testing.T) {
	devices := newTestSshDevices(t)
	core, remote, _ := testPageHarnessClient(t, devices)
	snapshot := devices.net.log.State()
	result, err := remote.Call(t.Context(), []byte(`{"operation":"register_key_preview"}`))
	if err != nil {
		t.Fatal(err)
	}
	reply := result.(*HarnessRemoteReply)
	if reply.Key == nil || reply.Key.Purpose != "ssh" || reply.Key.Device != core.Identity().SidecarId.String() || reply.Key.Fingerprint == "" {
		t.Fatal("unbound page key")
	}
	command, err := json.Marshal(map[string]any{"operation": "register_key", "body": HarnessRemoteKeyConfirmation{Reference: reply.Key.Reference, Confirmed: true}})
	if err != nil {
		t.Fatal(err)
	}
	foreign := core.NewHarnessRemoteControl(t.Context())
	defer foreign.Close()
	if testHarnessConfirmKey(t, foreign, reply.Key, true) == nil {
		t.Fatal("accepted foreign control")
	}
	if _, err := remote.Call(t.Context(), command); err != nil {
		t.Fatal(err)
	}
	if _, err := remote.Call(t.Context(), command); err == nil || snapshot != devices.net.log.State() {
		t.Fatal("page replay or duplicate filing")
	}
	for _, raw := range []string{
		`{"operation":"register_key_preview","view":""}`,
		`{"operation":"register_key_preview","network":""}`,
		`{"operation":"register_key_preview","body":{"key":"injected"}}`,
		`{"operation":"register_key","body":{"reference":"unknown","confirmed":false,"confirmed":true}}`,
	} {
		if _, err := remote.Call(t.Context(), []byte(raw)); err == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
}

// A refused review of the page's own key says why, in the words the apps and ur have for it (QD-2100). No other
// operation's error reaches the page, which is of another origin, and none that came with a refusal does.
func TestPageAttachDeviceKeySaysWhyItIsRefused(t *testing.T) {
	devices := newTestSshDevices(t)
	core, remote, _ := testPageHarnessClient(t, devices)
	world := newHarnessTestWorld(t, newHarnessScriptedRouter(t), nil, nil)
	host, err := NewHarnessPageHost(&HarnessPageHostArgs{Harness: world.harness, Port: newHarnessTestPagePort(), Remote: remote})
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	ask := func(operation string) *harnessPageReply {
		t.Helper()
		return harnessTestPageCall(t, host, `{"op":"harness_remote","id":"key","remote":{"operation":"`+operation+`"}}`, nil)
	}
	if reply := ask("register_key_preview"); !reply.Ok || reply.Message != "" {
		t.Fatalf("a review that stands: %+v", reply)
	}
	core.settings.Ssh.ConfigWaitTimeout = time.Millisecond
	client := core.ConfigFollower().Client()
	checked := client.State().n
	client.position = NewMonitorValue(checked)
	client.stopped = NewMonitorValue[*ConfigForkError](nil)
	func() {
		client.stateLock.Lock()
		defer client.stateLock.Unlock()
		client.hinted = checked + 1
	}()
	want := fmt.Sprintf("SSH device key refused: this device knows of configuration %d and has checked %d", checked+1, checked)
	if reply := ask("register_key_preview"); reply.Ok || reply.Code != harnessPageCodeFailed || reply.Message != want {
		t.Errorf("a review the configuration refuses answers %+v, want the words %q", reply, want)
	}
	if reply := ask("manage"); reply.Ok || reply.Message != "" {
		t.Errorf("another operation answers %+v", reply)
	}

	inner := errors.New("open /home/dana/keychain: refused")
	for _, test := range []struct {
		err  error
		want string
	}{
		{err: fmt.Errorf("register: %w", sshKeyRefused("this device's admission does not stand")), want: "SSH device key refused: this device's admission does not stand"},
		{err: fmt.Errorf("%w: %w", ErrSshDeviceKeyRefused, inner), want: ErrSshDeviceKeyRefused.Error()},
		{err: fmt.Errorf("%w: %w", ErrSidecarActPresence, inner), want: ErrSidecarActPresence.Error()},
		{err: fmt.Errorf("%w: %w", ErrSidecarActPending, inner), want: ErrSidecarActPending.Error()},
		{err: fmt.Errorf("%w: %w", ErrSidecarActRefused, inner), want: ErrSidecarActRefused.Error()},
		{err: fmt.Errorf("%w: %w", ErrSidecarStoreLocked, inner), want: ErrSidecarStoreLocked.Error()},
		{err: ErrHarnessRpcRefused},
		{err: inner},
	} {
		if got := harnessKeyRefusal(test.err); got != test.want {
			t.Errorf("%v tells the page %q, want %q", test.err, got, test.want)
		}
	}
}

// The page peer advertises only its own simulated binary capability.
func (self *testPagePeerLinks) SupportsDedicatedHarness() bool {
	return self != nil && self.dedicated
}
