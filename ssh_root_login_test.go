//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// Commands in the member's own enclave from a computer that runs ur (owner decisions 1664 and 1665; DESIGN-COMPUTE §7.10,
// §12.8), over a real daemon socket: the login agent and an agent's tools as in an app, and root for the person's own yes
// alone, whatever a program on the socket says it confirmed.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A computer that hosts the member's device with no member replica, and their enclave studio.
type testRootLoginWorld struct {
	core    *Sidecar
	devices *testSshDevices
	host    *sshEnclaveInstance
	backend *testSshCommandHost
	started *testDaemon
	client  *DaemonClient
	unlock  *testPersonUnlock
}

func newTestRootLoginWorld(t *testing.T) *testRootLoginWorld {
	t.Helper()
	core, devices, host := newTestSshCommandCore(t)
	requireTestDaemonMemberScope(t, core, devices.net.member)
	clock := newHarnessTestClock()
	clock.now = time.UnixMilli(devices.net.timeMs)
	core.clock = clock
	world := &testRootLoginWorld{core: core, devices: devices, host: host, backend: &testSshCommandHost{}, started: startTestDaemon(t, nil),
		unlock: &testPersonUnlock{prompts: make(chan *testPersonPrompt, 1)}}
	(&testSshCommand{caller: devices, host: host, backend: world.backend, store: newTestAgentsStore()}).reopen()
	devices.server.commands = world.backend
	for _, method := range world.started.daemon.HarnessMethods() {
		if err := world.started.daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	if err := world.started.daemon.AddSidecar(devices.net.networkId, core); err != nil {
		t.Fatal(err)
	}
	world.client = dialTestDaemon(t, world.started, DaemonModeControl)
	return world
}

// What any program of the same user may send: a call that says it is confirmed.
func (self *testRootLoginWorld) call(t *testing.T, operation string, body any) (*HarnessRemoteReply, error) {
	t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	reply := &HarnessRemoteReply{}
	err = self.client.Call(t.Context(), HarnessDaemonMethodRemote,
		&HarnessRemoteParams{Network: self.devices.net.networkId.String(), Operation: operation, Body: data}, true, reply)
	return reply, err
}

// The review of a login as user, for command or for a terminal where it is empty.
func (self *testRootLoginWorld) preview(t *testing.T, user string, command string) *HarnessRemoteKeyConfirmation {
	t.Helper()
	body := map[string]any{"host": "studio", "user": user}
	if command == "" {
		body["cols"], body["rows"] = 80, 24
	} else {
		body["command"] = command
	}
	reply, err := self.call(t, "ssh_preview", body)
	if err != nil || reply.SshReview == nil || reply.SshReview.EnclaveId != self.host.id.String() || reply.SshReview.User != user {
		t.Fatalf("the review of a login as %s: %+v, %v", user, reply, err)
	}
	return &HarnessRemoteKeyConfirmation{Reference: reply.SshReview.Reference, Confirmed: true}
}

// Opens confirmation's login while answer stands for what the person does at the prompt, which is given back.
func (self *testRootLoginWorld) open(t *testing.T, confirmation *HarnessRemoteKeyConfirmation, answer func() error) (*testPersonPrompt, error) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := self.call(t, "ssh_open", confirmation)
		done <- err
	}()
	select {
	case prompt := <-self.unlock.prompts:
		prompt.answer <- answer()
		return prompt, <-done
	case err := <-done:
		t.Fatalf("a login as root asked nobody: %v", err)
		return nil, nil
	}
}

// The daemon's own form of the member's scope reaches their enclave as an app's does: the route of a command, and an
// agent's tools for its live run. Nobody's enclave, and a device that was removed since, are refused.
func TestDaemonCommandsReachTheMembersEnclave(t *testing.T) {
	core, devices, host := newTestSshCommandCore(t)
	requireTestDaemonMemberScope(t, core, devices.net.member)
	runs, err := core.Runs()
	if err != nil {
		t.Fatal(err)
	}
	runId := NewId()
	if err := runs.Create(t.Context(), &RunFile{RunId: runId}); err != nil {
		t.Fatal(err)
	}
	tools := func() (*EnclaveTools, error) {
		return core.EnclaveTools(t.Context(), runId, NewId(), func(context.Context) bool { return true },
			func(context.Context, RunTaintReason) error { return nil })
	}
	if held, err := tools(); err != nil || held.current(t.Context()) == nil {
		t.Fatalf("an agent's enclave tools: %v", err)
	}
	route, err := core.resolveSshCommand(t.Context(), "studio", "agent")
	if err != nil || route.target.EnclaveId != host.id || route.target.writer != host.device || !route.current(t.Context()) {
		t.Fatalf("a command's route: %+v, %v", route, err)
	}
	if other, err := core.resolveSshCommand(t.Context(), "somebody-elses", "agent"); other != nil || !errors.Is(err, ErrSshCommandRefused) {
		t.Errorf("a route to an enclave that is not the member's: %v", err)
	}
	net := devices.net
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(net.sponsorDevice, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	core.ConfigFollower().Client().position.Set(net.n)
	if route.current(t.Context()) {
		t.Error("a removed device's route still stands")
	}
	if route, err := core.resolveSshCommand(t.Context(), "studio", "agent"); route != nil || !errors.Is(err, ErrSshCommandRefused) {
		t.Errorf("a removed device's new route: %v", err)
	}
	if held, err := tools(); held != nil || !errors.Is(err, ErrSidecarGateDenied) {
		t.Errorf("a removed device's enclave tools: %v", err)
	}
}

// A program on the socket that says the person confirmed gets no root: a computer that can't ask refuses, and one that can
// shows what the login is for. What moved during the prompt is not what the person said yes to, and an agent isn't asked
// about at all.
func TestDaemonRootLoginAsksThePerson(t *testing.T) {
	world := newTestRootLoginWorld(t)
	confirmed := world.preview(t, "root", "")
	_, err := world.call(t, "ssh_open", confirmed)
	requireTestLinkRefusal(t, err, HarnessLinkUnlockUnsupported)

	world.started.daemon.SetPersonUnlock(world.unlock)
	if _, err := world.call(t, "ssh_open", confirmed); err == nil || len(world.unlock.prompts) != 0 {
		t.Errorf("a review that was used up opened or asked again: %v", err)
	}
	prompt, err := world.open(t, world.preview(t, "root", ""), func() error { return &PersonUnlockRefusal{Reason: PersonUnlockDeclined} })
	requireTestLinkRefusal(t, err, HarnessLinkUnlockPrefix+string(PersonUnlockDeclined))
	want := PersonUnlockPrompt{Purpose: PersonUnlockEnclaveRoot, Network: world.core.promptNetwork(), Device: "studio"}
	if prompt.PersonUnlockPrompt != want || !strings.Contains(prompt.Words(), `log in as root to your cloud computer "studio"`) ||
		!strings.Contains(prompt.Words(), "open a terminal there") {
		t.Errorf("the prompt %+v says %q", prompt.PersonUnlockPrompt, prompt.Words())
	}

	prompt, err = world.open(t, world.preview(t, "root", "synthetic reset"), func() error {
		world.devices.net.admitRemoteHarnessDevice("tablet")
		world.core.ConfigFollower().Client().position.Set(world.devices.net.n)
		return nil
	})
	requireTestLinkRefusal(t, err, HarnessLinkUnlockChanged)
	if prompt.Command != "synthetic reset" || !strings.Contains(prompt.Words(), `run "synthetic reset" there`) {
		t.Errorf("the prompt %+v says %q", prompt.PersonUnlockPrompt, prompt.Words())
	}
	if world.backend.calls != 0 {
		t.Fatalf("%d logins as root without the person's yes", world.backend.calls)
	}

	process, err := SystemProcessTable().Process(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	held := world.preview(t, "root", "synthetic reset")
	runs, err := world.core.Runs()
	if err != nil {
		t.Fatal(err)
	}
	if err := runs.Create(t.Context(), &RunFile{RunId: NewId(), Harness: "fixture", ProcessId: os.Getpid(), ProcessStartMillis: process.Identity.StartMillis}); err != nil {
		t.Fatal(err)
	}
	if _, err := world.call(t, "ssh_open", held); err == nil || len(world.unlock.prompts) != 0 || world.backend.calls != 0 {
		t.Errorf("an agent's program opened a login as root, or had the person asked: %v", err)
	}
}

// The person's yes opens the one login that they read, and the login agent asks nobody.
func TestDaemonRootLoginOpensOnce(t *testing.T) {
	for _, user := range []string{"root", "agent"} {
		control, _, open := newTestSshControl(t)
		control.terminals.pending.op.user, control.terminals.pending.review.User = user, user
		asked := []SshReview{}
		control.rootLogin = func(_ context.Context, login *SshReview) error {
			asked = append(asked, *login)
			return nil
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		reply, err := control.Call(ctx, open)
		if err != nil || reply.View == "" {
			t.Fatalf("the login as %s: %v", user, err)
		}
		if _, err := control.Call(ctx, open); err == nil {
			t.Errorf("one yes opened a second login as %s", user)
		}
		cancel()
		if user == "root" && (len(asked) != 1 || asked[0].User != "root") || user == "agent" && len(asked) != 0 {
			t.Errorf("a login as %s asked about %+v", user, asked)
		}
	}
	control, route, open := newTestSshControl(t)
	control.rootLogin = func(context.Context, *SshReview) error {
		return &HarnessLinkRefusal{Reason: HarnessLinkUnlockUnsupported}
	}
	if reply, err := control.Call(t.Context(), open); err == nil || reply != nil || route.test.backend.calls != 0 {
		t.Errorf("a login as root without a yes: %+v, %v", reply, err)
	}
}

// A presence key of the person's, as this computer's authenticator holds it.
type testRootLoginKey struct {
	PresenceProvider
	keyId []byte
	check SidecarPresenceCheck
	err   error
	asked int
}

func (self *testRootLoginKey) Holds(keyId []byte) bool { return bytes.Equal(keyId, self.keyId) }

func (self *testRootLoginKey) Assert(ctx context.Context, keyId []byte, message []byte) (*bridge.WebAuthnEvidence, error) {
	self.asked += 1
	if self.err != nil {
		return nil, self.err
	}
	return self.check(message)
}

// Where the computer has nothing to ask with, the person's key signs the one login. It is no second way past a prompt that
// was turned down or broke, and another's key, a refused touch and a signature over something else open nothing.
func TestDaemonRootLoginTakesTheKeyWhereNothingAsks(t *testing.T) {
	device, world, _ := newTestHumanDevice(t)
	core := world.sidecar
	keyId := world.authority.LiveKeys(core.Identity().SidecarId)[0].GetKeyId()
	key := &testRootLoginKey{keyId: keyId, check: device.check}
	started := startTestDaemon(t, nil)
	login := &SshReview{Reference: NewId().String(), Network: "network", Host: "studio", EnclaveId: NewId().String(), Incarnation: 1, User: "root", Command: "synthetic reset"}
	require := func(what string, reason string, asked int) {
		t.Helper()
		before := key.asked
		if got := started.daemon.askRootLogin(t.Context(), core, login); got != reason || key.asked-before != asked {
			t.Errorf("%s: %q after %d touches, want %q after %d", what, got, key.asked-before, reason, asked)
		}
	}
	require("no unlock and no key", HarnessLinkUnlockUnsupported, 0)
	started.daemon.SetPresenceProvider(key)
	require("the person's key", "", 1)
	key.err = errors.New("the key was not touched")
	require("a key nobody touched", HarnessLinkUnlockPrefix+string(PersonUnlockFailed), 1)
	key.err = nil
	key.check = func([]byte) (*bridge.WebAuthnEvidence, error) { return device.check([]byte("another message")) }
	require("a signature over something else", HarnessLinkUnlockPrefix+string(PersonUnlockFailed), 1)
	key.check, key.keyId = device.check, []byte("another key")
	require("a key that is not registered", HarnessLinkUnlockUnsupported, 0)
	key.keyId = keyId
	for reason, asked := range map[PersonUnlockReason]int{PersonUnlockNoAgent: 1, PersonUnlockDeclined: 0, PersonUnlockFailed: 0} {
		started.daemon.SetPersonUnlock(personUnlockFunc(func(context.Context, *PersonUnlockPrompt) error { return &PersonUnlockRefusal{Reason: reason} }))
		want := HarnessLinkUnlockPrefix + string(reason)
		if asked != 0 {
			want = ""
		}
		require("an unlock that answers "+string(reason), want, asked)
	}
}

// The prompt names the enclave, the network and the command, in quotes that nothing in them closes, and one that lacks
// either name is not shown.
func TestARootLoginsPromptSaysWhatRuns(t *testing.T) {
	prompt := &PersonUnlockPrompt{Purpose: PersonUnlockEnclaveRoot, Network: "acme\" now", Device: "studio\" now"}
	if want := `log in as root to your cloud computer "studio? now" in the network "acme? now", and open a terminal there. Root can change everything there`; prompt.Words() != want || !prompt.whole() {
		t.Errorf("%q, whole %t", prompt.Words(), prompt.whole())
	}
	prompt.Command = "echo \"a\"\n now"
	if want := `and run "echo 'a' now" there. Root`; !strings.Contains(prompt.Words(), want) || !prompt.whole() {
		t.Errorf("%q, whole %t", prompt.Words(), prompt.whole())
	}
	prompt.Command = strings.Repeat("d", 1000)
	if words := prompt.CommandWords(); !strings.Contains(words, "a command of 1000 characters there that begins \"ddd") || 400 < len([]rune(words)) {
		t.Errorf("%q", words)
	}
	for _, unsaid := range []*PersonUnlockPrompt{{Network: "acme"}, {Device: "studio"}, {Network: "acme", Device: "studio", Command: "\n"}} {
		unsaid.Purpose = PersonUnlockEnclaveRoot
		if unsaid.whole() {
			t.Errorf("a prompt with %q, %q and %q is one to answer", unsaid.Network, unsaid.Device, unsaid.Command)
		}
	}
}
