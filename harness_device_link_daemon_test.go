//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// A person's links to their other device over a real daemon socket, with the daemon's own ancestry check, to a device
// that answers over SSH (§7.10): the computer's unlock before the first, what ends one, and who gets none.

package sidecar

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The person at the computer: what they were asked, and what they answer.
type testLinkPerson struct {
	stateLock sync.Mutex
	asked     []string
	reason    string
	// runs while the prompt stands, nil for nothing
	during func()
}

func (self *testLinkPerson) ask(ctx context.Context, device string, shortId string) string {
	reason, during := func() (string, func()) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.asked = append(self.asked, device+"|"+shortId)
		return self.reason, self.during
	}()
	if during == nil {
		return reason
	}
	during()
	return reason
}

func (self *testLinkPerson) askedCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.asked)
}

// The calling device's record.
type testLinkRecord struct {
	stateLock sync.Mutex
	refuse    bool
	receipts  []*protocol.ReachReceipt
	actions   []string
}

func (self *testLinkRecord) Append(draft *RecordDraft) ([]*RecordEntryRef, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.refuse || draft.Kind != RecordKindReach {
		return nil, ErrRecordDraftInvalid
	}
	if err := RecordBodyValidate(draft.Kind, draft.Body); err != nil {
		return nil, err
	}
	self.receipts = append(self.receipts, draft.Body.(*protocol.ReachReceipt))
	self.actions = append(self.actions, string(draft.ActionId))
	return nil, nil
}

func (self *testLinkRecord) writer(*Sidecar) (RecordWriter, error) {
	return self, nil
}

// The links opened and those that ended.
func (self *testLinkRecord) counts() (opened int, closed int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, receipt := range self.receipts {
		if receipt.GetClosedMillis() == 0 {
			opened += 1
		} else {
			closed += 1
		}
	}
	return opened, closed
}

// A daemon's links with a person who unlocks and a record that takes every link.
func testHarnessDaemonLinks(remote *harnessDaemonRemote) {
	person := &testLinkPerson{}
	remote.askLink = func() harnessLinkAsk { return person.ask }
	remote.linkRecord = (&testLinkRecord{}).writer
}

func requireTestLinkRefusal(t *testing.T, err error, reason string) {
	t.Helper()
	refusal := &DaemonRpcError{}
	if !errors.As(err, &refusal) {
		t.Errorf("answered %v, want the refusal %q", err, reason)
		return
	}
	if link, ok := HarnessLinkRefusalIn(refusal.Message); !ok || link.Reason != reason {
		t.Errorf("refused with %q, want the reason %q", refusal.Message, reason)
	}
}

// A daemon that hosts the member's device with no member replica, and the member's other device.
type testDaemonLinkWorld struct {
	core    *Sidecar
	net     *testEnclaveNet
	devices *testSshDevices
	started *testDaemon
	clock   *harnessTestClock
	person  *testLinkPerson
	record  *testLinkRecord
	name    string
	dials   *atomic.Int32
	// asked for at the daemon's own desk instead of person
	desk atomic.Bool
}

func newTestDaemonLinkWorld(t *testing.T) *testDaemonLinkWorld {
	t.Helper()
	core, devices, name, dials, _, net := testHarnessRemoteControlNet(t)
	clock := newHarnessTestClock()
	clock.now = time.UnixMilli(net.timeMs)
	core.clock = clock
	world := &testDaemonLinkWorld{core: core, net: net, devices: devices, clock: clock, person: &testLinkPerson{}, record: &testLinkRecord{},
		name: name, dials: dials}
	requireTestDaemonMemberScope(t, core, net.member)
	world.started = startTestDaemon(t, nil)
	source := harnessDaemonSourceOver(world.started.daemon.Sidecars)
	source.linkRecord = world.record.writer
	source.askLink = func() harnessLinkAsk {
		if world.desk.Load() {
			return world.started.daemon.deviceLinkAsk()
		}
		return world.person.ask
	}
	for _, method := range harnessDaemonMethods(source) {
		if err := world.started.daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	if err := world.started.daemon.AddSidecar(net.networkId, core); err != nil {
		t.Fatal(err)
	}
	return world
}

// One operation on the other device, view "" to open one.
func (self *testDaemonLinkWorld) call(t *testing.T, client *DaemonClient, operation string, view string, args any) (*HarnessRemoteReply, error) {
	t.Helper()
	params := testJoinParams(t, self.name, view, operation, args)
	params.Network = self.net.networkId.String()
	reply := &HarnessRemoteReply{}
	err := client.Call(t.Context(), HarnessDaemonMethodRemote, params, true, reply)
	return reply, err
}

// Opens a management view, which is refused to nobody here.
func (self *testDaemonLinkWorld) manage(t *testing.T, client *DaemonClient) string {
	t.Helper()
	reply, err := self.call(t, client, "manage", "", nil)
	if err != nil || reply.View == "" || len(reply.Agents) != 1 || reply.Agents[0].Id != self.devices.agent.id {
		t.Fatalf("the device's agents: %+v, %v", reply, err)
	}
	return reply.View
}

// Waits for the record to say that count links ended.
func (self *testDaemonLinkWorld) awaitEnded(t *testing.T, count int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	for {
		opened, closed := self.record.counts()
		if closed == count {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("%d links opened and %d ended, want %d ended", opened, closed, count)
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func TestDaemonLinkAsksThePersonOncePerConnection(t *testing.T) {
	world := newTestDaemonLinkWorld(t)
	client := dialTestDaemon(t, world.started, DaemonModeControl)
	view := world.manage(t, client)
	// the fixture's config names no device, so the id tells it
	if want := "|" + strings.TrimPrefix(world.name, "device:")[:8]; !slices.Equal(world.person.asked, []string{want}) {
		t.Errorf("the person was asked %q, want %q", world.person.asked, want)
	}
	if !slices.Equal(world.record.actions, []string{string(world.devices.actions[0])}) {
		t.Error("the two devices' records say different actions")
	}
	receipt := world.record.receipts[0]
	if !slices.Equal(receipt.GetOwner(), world.devices.desktop.sidecarId.Bytes()) || len(receipt.GetPeers()) != 1 ||
		!slices.Equal(receipt.GetPeers()[0], world.net.sponsorDevice.sidecarId.Bytes()) || receipt.GetSshUser() != "agent" {
		t.Errorf("the link in the record: %v", receipt)
	}

	testJoinLease(t, world.devices)
	joined, err := world.call(t, client, "join", "", map[string]string{"session": world.devices.agent.run.Id().String()})
	if err != nil || !joined.Joined || joined.Agent != world.devices.agent.id.String() {
		t.Fatalf("the joined session: %+v, %v", joined, err)
	}
	world.manage(t, client)
	if count := world.person.askedCount(); count != 1 {
		t.Errorf("one connection asked %d times", count)
	}
	if count := world.dials.Load(); count != 2 {
		t.Errorf("%d links for a joined session and two views of the device", count)
	}

	other := dialTestDaemon(t, world.started, DaemonModeControl)
	if _, err := world.call(t, other, "events", view, nil); err == nil {
		t.Error("another connection reads the first one's view")
	}
	otherView := world.manage(t, other)
	if count := world.person.askedCount(); count != 2 {
		t.Errorf("a second connection left it at %d askings", count)
	}
	if count := world.dials.Load(); count != 3 {
		t.Errorf("a second connection shares a link: %d", count)
	}
	client.Close()
	world.awaitEnded(t, 2)
	if _, err := world.call(t, other, "events", otherView, nil); err != nil {
		t.Errorf("the second connection's view ended with the first: %v", err)
	}
}

// An app asks first and opens then, so that nothing of its own waits for the person.
func TestDaemonLinkPermitOpensNothing(t *testing.T) {
	world := newTestDaemonLinkWorld(t)
	client := dialTestDaemon(t, world.started, DaemonModeControl)
	world.person.reason = HarnessLinkUnlockPrefix + "declined"
	_, err := world.call(t, client, HarnessRemotePermit, "", nil)
	requireTestLinkRefusal(t, err, HarnessLinkUnlockPrefix+"declined")
	world.person.reason = ""
	if reply, err := world.call(t, client, HarnessRemotePermit, "", nil); err != nil || reply.View != "" || len(reply.Agents) != 0 || world.dials.Load() != 0 {
		t.Fatalf("the permission: %+v, %v, %d links", reply, err, world.dials.Load())
	}
	world.manage(t, client)
	if count := world.person.askedCount(); count != 2 {
		t.Errorf("asked %d times", count)
	}
	// a computer with an unlock says nothing against opening them
	params := testJoinParams(t, "", "", "list", map[string]string{"expected_member_id": world.net.member.String()})
	params.Network = world.net.networkId.String()
	listed := &HarnessRemoteReply{}
	if err := client.Call(t.Context(), HarnessDaemonMethodRemote, params, true, listed); err != nil || listed.List == nil || listed.List.DevicesDeniedBy != "" {
		t.Errorf("the list: %+v, %v", listed.List, err)
	}
	// it is one connection's
	world.person.reason = HarnessLinkUnlockPrefix + "declined"
	_, err = world.call(t, dialTestDaemon(t, world.started, DaemonModeControl), "manage", "", nil)
	requireTestLinkRefusal(t, err, HarnessLinkUnlockPrefix+"declined")
}

// A terminal reads which device was chosen, unconfirmed and on the connection it opens the device on once the person
// said yes. That link is asked for and opened as any other, and the choice alone asks nobody.
func TestDaemonLinkAfterATerminalsPreview(t *testing.T) {
	world := newTestDaemonLinkWorld(t)
	client := dialTestDaemon(t, world.started, DaemonModeControl)
	request := &HarnessDeviceRequest{Selector: strings.TrimPrefix(world.name, "device:")}
	send := func(method string, operation string, confirmed bool, reply any) error {
		body, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		return client.Call(t.Context(), method,
			&HarnessRemoteParams{Network: world.net.networkId.String(), Operation: operation, Body: body}, confirmed, reply)
	}
	target := &HarnessDeviceTarget{}
	if err := send(HarnessDaemonMethodDeviceRead, HarnessDeviceSelect, false, target); err != nil || "device:"+target.Device.String() != world.name {
		t.Fatalf("the device chosen: %+v, %v", target, err)
	}
	if world.person.askedCount() != 0 || world.dials.Load() != 0 {
		t.Errorf("a choice asked %d times and dialed %d", world.person.askedCount(), world.dials.Load())
	}
	request.Target = target
	reply := &HarnessRemoteReply{}
	if err := send(HarnessDaemonMethodRemote, HarnessDeviceManage, true, reply); err != nil || reply.View == "" {
		t.Fatalf("the device opened: %+v, %v", reply, err)
	}
	if world.person.askedCount() != 1 || world.dials.Load() != 1 {
		t.Errorf("asked %d times and dialed %d, want one each", world.person.askedCount(), world.dials.Load())
	}
}

func TestDaemonLinkNeedsTheUnlock(t *testing.T) {
	world := newTestDaemonLinkWorld(t)
	client := dialTestDaemon(t, world.started, DaemonModeControl)
	params := &HarnessRemoteParams{Network: world.net.networkId.String(), Operation: "manage", Harness: world.name}
	if err := client.Call(t.Context(), HarnessDaemonMethodRemote, params, false, nil); err == nil || world.person.askedCount() != 0 {
		t.Errorf("an unconfirmed call: %v, asked %d times", err, world.person.askedCount())
	}
	// a program that confirms by itself gets as far as the prompt
	world.person.reason = HarnessLinkUnlockPrefix + "declined"
	for count := 1; count <= 2; count += 1 {
		_, err := world.call(t, client, "manage", "", nil)
		requireTestLinkRefusal(t, err, HarnessLinkUnlockPrefix+"declined")
		if world.person.askedCount() != count {
			t.Errorf("asked %d times, want %d", world.person.askedCount(), count)
		}
	}
	testJoinLease(t, world.devices)
	_, err := world.call(t, client, "join", "", map[string]string{"session": world.devices.agent.run.Id().String()})
	requireTestLinkRefusal(t, err, HarnessLinkUnlockPrefix+"declined")
	if count := world.dials.Load(); count != 0 {
		t.Errorf("%d links without an unlock", count)
	}
	// nothing but the member's own device is asked about
	world.person.reason = ""
	asked := world.person.askedCount()
	for _, name := range []string{"enclave:builder", "device:" + NewId().String(), "device:" + world.net.sponsorDevice.sidecarId.String(), world.name + " "} {
		params.Harness = name
		if err := client.Call(t.Context(), HarnessDaemonMethodRemote, params, true, nil); err == nil {
			t.Errorf("%q opened", name)
		}
	}
	if world.person.askedCount() != asked || world.dials.Load() != 0 {
		t.Errorf("asked %d times and dialed %d for others", world.person.askedCount()-asked, world.dials.Load())
	}
	// a link that this device can't record is refused
	world.record.refuse = true
	if _, err := world.call(t, client, "manage", "", nil); err == nil {
		t.Error("a link that is in no record")
	}
}

// Another person of the network with an app on this computer opens nothing of the daemon's member.
func TestDaemonLinkIsTheDaemonsMembersAlone(t *testing.T) {
	world := newTestDaemonLinkWorld(t)
	client := dialTestDaemon(t, world.started, DaemonModeControl)
	open := func(memberId Id) error {
		return client.Call(t.Context(), HarnessDaemonMethodRemote, &HarnessRemoteParams{Network: world.net.networkId.String(),
			Operation: "manage", Harness: world.name, ExpectedMemberId: &memberId}, true, nil)
	}
	requireTestDaemonRefusal(t, open(world.net.ownerMemberId), ErrMemberTeamScopeRefused)
	if world.person.askedCount() != 0 || world.dials.Load() != 0 {
		t.Errorf("another member: asked %d times, dialed %d", world.person.askedCount(), world.dials.Load())
	}
	if err := open(world.net.member); err != nil {
		t.Errorf("the daemon's member: %v", err)
	}
}

func TestDaemonLinkIsNoAgents(t *testing.T) {
	world := newTestDaemonLinkWorld(t)
	process, err := SystemProcessTable().Process(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	runs, err := world.core.Runs()
	if err != nil {
		t.Fatal(err)
	}
	// this process is an agent's from the prompt on, as ur's run files say it
	world.person.during = func() {
		if err := runs.Create(context.Background(), &RunFile{RunId: NewId(), Harness: "fixture", ProcessId: os.Getpid(),
			ProcessStartMillis: process.Identity.StartMillis}); err != nil {
			t.Error(err)
		}
	}
	client := dialTestDaemon(t, world.started, DaemonModeControl)
	if _, err := world.call(t, client, "manage", "", nil); err == nil {
		t.Error("a caller that turned out an agent's got a link")
	}
	world.person.during = nil
	_, err = world.call(t, client, "manage", "", nil)
	requireTestDaemonRefusal(t, err, ErrHarnessPersonOnly)
	if world.person.askedCount() != 1 || world.dials.Load() != 0 {
		t.Errorf("an agent: asked %d times, dialed %d", world.person.askedCount(), world.dials.Load())
	}
}

// Every link ends when the daemon's keys are locked and when the daemon hosts the network no more, and a prompt that
// stands then opens nothing.
func TestDaemonLinkEndsWithASignOut(t *testing.T) {
	world := newTestDaemonLinkWorld(t)
	client := dialTestDaemon(t, world.started, DaemonModeControl)
	view := world.manage(t, client)
	world.core.instance.Lock()
	world.awaitEnded(t, 1)
	if _, err := world.call(t, client, "events", view, nil); err == nil {
		t.Error("a view outlived the lock")
	}

	world = newTestDaemonLinkWorld(t)
	client = dialTestDaemon(t, world.started, DaemonModeControl)
	world.person.during = world.core.instance.Lock
	if _, err := world.call(t, client, "manage", "", nil); err == nil || world.dials.Load() != 0 {
		t.Errorf("a prompt that the lock ended: %v, %d links", err, world.dials.Load())
	}

	world = newTestDaemonLinkWorld(t)
	client = dialTestDaemon(t, world.started, DaemonModeControl)
	view = world.manage(t, client)
	if world.started.daemon.RemoveSidecar(world.net.networkId) != world.core {
		t.Fatal("the daemon did not host the network")
	}
	if _, err := world.call(t, client, "command", view, &HarnessRemoteCommand{Agent: world.devices.agent.id.String(), Mode: HarnessRpcAbort}); err == nil {
		t.Error("a view outlived the sign-out")
	}
}

func TestDaemonLinkEndsWithTheDevice(t *testing.T) {
	world := newTestDaemonLinkWorld(t)
	client := dialTestDaemon(t, world.started, DaemonModeControl)
	view := world.manage(t, client)
	if _, err := world.call(t, client, "events", view, nil); err != nil {
		t.Fatal(err)
	}
	world.net.mustPost(world.net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
		world.net.revocation(world.devices.desktop, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	if _, err := world.call(t, client, "command", view, &HarnessRemoteCommand{Agent: world.devices.agent.id.String(), Mode: HarnessRpcAbort}); err == nil {
		t.Error("a view of a removed device takes a command")
	}
	if _, err := world.call(t, client, "manage", "", nil); err == nil || world.person.askedCount() != 1 {
		t.Errorf("a removed device: %v, asked %d times", err, world.person.askedCount())
	}
	world.awaitEnded(t, 1)
}

func TestDaemonLinkLastsTwelveHoursAtMost(t *testing.T) {
	world := newTestDaemonLinkWorld(t)
	// a key that outlives the permission
	world.net.mustPost(world.devices.desktop, bridge.SignedType_SIGNED_KEY_REGISTER, &protocol.KeyRegister{
		Header: world.net.header(), MemberId: world.net.member.Bytes(), KeyId: testConfigId("desktop lasting").Bytes(),
		Alg: bridge.KeyAlg_KEY_ALG_SSH_ED25519, PublicKey: testConfigDeviceKey("desktop lasting").Public().(ed25519.PublicKey),
		Purpose: bridge.KeyPurpose_KEY_PURPOSE_SSH, NotAfter: world.net.timeMs + (48 * time.Hour).Milliseconds(),
	})
	client := dialTestDaemon(t, world.started, DaemonModeControl)
	view := world.manage(t, client)
	world.clock.Advance(harnessLinkMaxDuration - time.Millisecond)
	if _, err := world.call(t, client, "events", view, nil); err != nil {
		t.Fatalf("the view before its end: %v", err)
	}
	world.clock.Advance(time.Millisecond)
	if _, err := world.call(t, client, "events", view, nil); err == nil {
		t.Error("the view outlived its permission")
	}
	world.awaitEnded(t, 1)
	world.manage(t, client)
	if count := world.person.askedCount(); count != 2 {
		t.Errorf("asked %d times", count)
	}
}

// A session that a person attached is theirs: no other caller of the daemon finds its files, and no agent a place on the
// device.
func TestDaemonLinkIsTheConnectionsAlone(t *testing.T) {
	world := newTestDaemonLinkWorld(t)
	client := dialTestDaemon(t, world.started, DaemonModeControl)
	reply, err := world.call(t, client, "attach", "", map[string]string{"session": world.devices.agent.run.Id().String()})
	if err != nil || reply.Agent != world.devices.agent.id.String() {
		t.Fatalf("the attached session: %+v, %v", reply, err)
	}
	if _, err := world.core.fileSession(world.name); !errors.Is(err, ErrFileHostAway) {
		t.Errorf("the session's files are open to the whole daemon: %v", err)
	}
}

// The name alone tells a device from the person's others, or the id stands beside it.
func TestHarnessLinkNamesAlike(t *testing.T) {
	for _, test := range []struct {
		a     string
		b     string
		alike bool
	}{
		{a: "dana-laptop", b: "dana-laptop-2", alike: true},
		{a: "dana-laptop-3", b: "dana-laptop-2", alike: true},
		{a: "dana-laptop", b: "dana-phone", alike: false},
		{a: "nas", b: "nas2", alike: false},
		{a: "", b: "nas", alike: false},
	} {
		if alike := harnessLinkNamesAlike(test.a, test.b); alike != test.alike {
			t.Errorf("%q and %q: %t", test.a, test.b, alike)
		}
	}
}

func TestHarnessLinkRefusalText(t *testing.T) {
	for _, reason := range []string{RemoteHarnessDeniedByFeature, RemoteHarnessDeniedByPolicy, HarnessLinkUnlockChanged} {
		refusal := &HarnessLinkRefusal{Reason: reason}
		if read, ok := HarnessLinkRefusalIn("harness.remote: " + refusal.Error() + ", refused"); !ok || read.Reason != reason {
			t.Errorf("%q reads %+v", refusal.Error(), read)
		}
		if !errors.Is(refusal, ErrHarnessRpcRefused) {
			t.Errorf("%q is no refusal", reason)
		}
	}
	if _, ok := HarnessLinkRefusalIn(ErrHarnessRpcRefused.Error()); ok {
		t.Error("a refusal with no reason got one")
	}
	if data, err := json.Marshal(&HarnessRemoteParams{Operation: "list"}); err != nil || strings.Contains(string(data), "member") {
		t.Errorf("params that name no member: %s, %v", data, err)
	}
}

// The unlock is the daemon's own, which names what it is for and the device. None set, none given and an asking whose
// app closed are no link, each with its reason.
func TestDaemonLinkTakesTheComputersUnlock(t *testing.T) {
	world := newTestDaemonLinkWorld(t)
	world.desk.Store(true)
	client := dialTestDaemon(t, world.started, DaemonModeControl)
	_, err := world.call(t, client, "manage", "", nil)
	requireTestLinkRefusal(t, err, HarnessLinkUnlockUnsupported)

	unlock := &testPersonUnlock{prompts: make(chan *testPersonPrompt, 1)}
	world.started.daemon.SetPersonUnlock(unlock)
	open := func(ctx context.Context, client *DaemonClient) chan error {
		params := testJoinParams(t, world.name, "", "manage", nil)
		params.Network = world.net.networkId.String()
		done := make(chan error, 1)
		go func() { done <- client.Call(ctx, HarnessDaemonMethodRemote, params, true, nil) }()
		return done
	}
	declined := open(t.Context(), client)
	prompt := <-unlock.prompts
	// the fixture's config names no device, so its short id is the name
	want := PersonUnlockPrompt{Purpose: PersonUnlockDeviceLink, Device: strings.TrimPrefix(world.name, "device:")[:8]}
	if prompt.PersonUnlockPrompt != want || !strings.Contains(prompt.Words(), "open and control agent sessions on \""+want.Device+"\"") {
		t.Errorf("the prompt %+v says %q", prompt.PersonUnlockPrompt, prompt.Words())
	}
	prompt.answer <- &PersonUnlockRefusal{Reason: PersonUnlockDeclined}
	requireTestLinkRefusal(t, <-declined, HarnessLinkUnlockPrefix+string(PersonUnlockDeclined))

	closing := dialTestDaemon(t, world.started, DaemonModeControl)
	ctx, closeApp := context.WithCancel(t.Context())
	ended := open(ctx, closing)
	<-unlock.prompts
	closeApp()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Errorf("a closed app: %v", err)
	}
	if count := world.dials.Load(); count != 0 {
		t.Fatalf("%d links without an unlock", count)
	}

	// the closed app's prompt goes from the screen first
	var opened chan error
	for attempt := range 200 {
		opened = open(t.Context(), client)
		select {
		case prompt := <-unlock.prompts:
			prompt.answer <- nil
		case err := <-opened:
			if link, ok := HarnessLinkRefusalIn(err.Error()); !ok || link.Reason != HarnessLinkUnlockPrefix+string(PersonUnlockStillOpen) || attempt == 199 {
				t.Fatalf("after a closed app: %v", err)
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		break
	}
	if err := <-opened; err != nil {
		t.Fatalf("unlocked: %v", err)
	}
	world.manage(t, client)
	if count := len(unlock.prompts); count != 0 {
		t.Errorf("one connection asked again")
	}
}
