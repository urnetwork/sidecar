//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !windows

// network.start over a real control socket (daemon_network_start.go): the person's app starts its network in two calls
// and pairs again; an agent's shell, which the daemon's dispatch refuses (agents-guard), a hook, an unconfirmed call,
// another member's app and a client of another network start nothing; a client nothing runs on is removed; and no answer
// or log line holds the token. The person unlocks the computer once for a start, and that unlock is also the one of the
// code they wrote down for it, in the same session, once and within minutes.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

// The app of a networkStartWorld's device, which reaches it through ur daemon.
type networkStartDaemonWorld struct {
	*networkStartWorld
	started *testDaemon
	client  *DaemonClient
	logged  *testLineLogger
	unlock  *testRecoveryUnlock
	// what the daemon answered, replies and refusals alike
	said []string
}

func newNetworkStartDaemonWorld(t *testing.T) *networkStartDaemonWorld {
	t.Helper()
	world := &networkStartDaemonWorld{networkStartWorld: newNetworkStartWorld(t), logged: &testLineLogger{}, unlock: &testRecoveryUnlock{}}
	world.started = startTestDaemon(t, func(settings *DaemonSettings) { settings.Log = world.logged })
	if err := world.started.daemon.RegisterMethod(world.started.daemon.NetworkStartMethod()); err != nil {
		t.Fatal(err)
	}
	world.started.daemon.SetPersonUnlock(world.unlock)
	if err := world.started.daemon.AddSidecar(world.api.networkId, world.sidecar); err != nil {
		t.Fatal(err)
	}
	world.client = dialTestDaemon(t, world.started, DaemonModeControl)
	if world.memberId() == "" {
		t.Fatal("the enrollment names no member")
	}
	return world
}

func (self *networkStartDaemonWorld) memberId() string {
	return self.sidecar.Enrollment().MemberId
}

func (self *networkStartDaemonWorld) startOn(client *DaemonClient, params *DaemonNetworkStartParams, confirmed bool) (*DaemonNetworkStartReply, error) {
	self.t.Helper()
	reply := &DaemonNetworkStartReply{}
	if err := client.Call(self.t.Context(), DaemonMethodNetworkStart, params, confirmed, reply); err != nil {
		self.said = append(self.said, err.Error())
		return nil, err
	}
	encoded, err := json.Marshal(reply)
	if err != nil {
		self.t.Fatal(err)
	}
	self.said = append(self.said, string(encoded))
	return reply, nil
}

func (self *networkStartDaemonWorld) start(clientJwt string) (*DaemonNetworkStartReply, error) {
	self.t.Helper()
	return self.startOn(self.client, &DaemonNetworkStartParams{ExpectedMemberId: self.memberId(), ClientJwt: clientJwt}, true)
}

func (self *networkStartDaemonWorld) removed(clientId Id) bool {
	self.api.stateLock.Lock()
	defer self.api.stateLock.Unlock()
	return slices.Contains(self.api.removed, clientId)
}

func TestDaemonStartsANetworkForThePersonsApp(t *testing.T) {
	world := newNetworkStartDaemonWorld(t)
	running := world.sidecar
	child := running.Identity()
	shownOnce := func() {
		t.Helper()
		prompts := world.unlock.shown()
		if len(prompts) != 1 || prompts[0].Purpose != PersonUnlockNetworkStart || prompts[0].Network == "" {
			t.Fatalf("the prompts %+v", prompts)
		}
	}
	reply, err := world.start("")
	if err != nil || !reply.NeedsClient || running.NetworkStart() == SidecarNetworkStartAsked || !running.Paired() {
		t.Fatalf("the first call: %+v, %v", reply, err)
	}
	shownOnce()
	minted := testPageMint(world.api.networkId, NewId())
	// the same member in the id's other form
	reply, err = world.startOn(world.client, &DaemonNetworkStartParams{ExpectedMemberId: ToolIdDigits(world.memberId()), ClientJwt: minted.ByClientJwt}, true)
	if err != nil || reply.NeedsClient || reply.NetworkStart != string(SidecarNetworkStartAsked) {
		t.Fatalf("with a client: %+v, %v", reply, err)
	}
	awaitSidecarStatus(t, running, atStatus(SidecarStateOnline, 2))
	if first := running.Identity(); first.ClientId != minted.ClientId || first.SidecarId != child.SidecarId || running.Paired() {
		t.Fatal("the daemon doesn't run on the client the app made")
	}
	// the page asks again, with no client and with one more: the start stands, and the one more is gone
	if reply, err = world.start(""); err != nil || reply.NeedsClient || reply.NetworkStart != string(SidecarNetworkStartAsked) {
		t.Fatalf("asked again: %+v, %v", reply, err)
	}
	spare := testPageMint(world.api.networkId, NewId())
	if reply, err = world.start(spare.ByClientJwt); err != nil || reply.NeedsClient || !world.removed(spare.ClientId) || world.removed(minted.ClientId) {
		t.Fatalf("a client nothing runs on: %+v, %v, removed %t", reply, err, world.removed(spare.ClientId))
	}

	shownOnce()

	starter := testNetworkStarter()
	starter.sidecarId = child.SidecarId
	world.serve(running, starter)
	if start := running.NetworkStart(); start != SidecarNetworkStartReturn {
		t.Fatalf("with the log standing: %q", start)
	}
	requireTestDaemonRefusal(t, func() error { _, err := world.start(""); return err }(), ErrSidecarNetworkStarted)
	// the app's own pairing ends the start, as an enrollment with its child does
	if err := running.Pair(t.Context(), testPairChildToken(world.api.networkId, NewId(), true)); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, running, atStatus(SidecarStateOnline, 3))
	if running.NetworkStart() != SidecarNetworkStartNone || testNetworkStartAsked(running) || !running.Paired() {
		t.Fatalf("after pairing again: %q", running.NetworkStart())
	}
	secrets := world.instance.secrets(world.api.networkId, sidecarCoreSecretsNamespace)
	if _, err := secrets.Get(sidecarNetworkStartName); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Errorf("the pairing left the ask behind: %v", err)
	}

	said := strings.Join(append(world.said, world.logged.text()), "\n")
	for _, byJwt := range []string{minted.ByClientJwt, spare.ByClientJwt} {
		for _, part := range strings.Split(byJwt, ".")[1:] {
			if part != "" && strings.Contains(said, part) {
				t.Error("the daemon said a token")
			}
		}
	}
}

// What keeps everyone but the person's app from it, each before the network is asked for or a client is taken.
func TestDaemonStartsNoNetworkForAnyoneElse(t *testing.T) {
	world := newNetworkStartDaemonWorld(t)
	other := NewId().String()
	client := testPageMint(world.api.networkId, NewId())
	refuse := func(name string, params *DaemonNetworkStartParams, expected error) {
		t.Helper()
		if params.ExpectedMemberId == "" {
			params.ExpectedMemberId = world.memberId()
		}
		_, err := world.startOn(world.client, params, true)
		t.Log(name)
		requireTestDaemonRefusal(t, err, expected)
	}
	if _, err := world.startOn(world.client, &DaemonNetworkStartParams{ExpectedMemberId: world.memberId(), ClientJwt: client.ByClientJwt}, false); err == nil {
		t.Error("an unconfirmed call started a network")
	}
	hook := dialTestDaemon(t, world.started, DaemonModeHook)
	if _, err := world.startOn(hook, &DaemonNetworkStartParams{ExpectedMemberId: world.memberId(), ClientJwt: client.ByClientJwt}, true); err == nil {
		t.Error("a hook started a network")
	}
	refuse("another member", &DaemonNetworkStartParams{ExpectedMemberId: other, ClientJwt: client.ByClientJwt}, ErrSidecarOtherMember)
	_, err := world.startOn(world.client, &DaemonNetworkStartParams{ClientJwt: client.ByClientJwt}, true)
	requireTestDaemonRefusal(t, err, ErrSidecarOtherMember)
	refuse("another network's client", &DaemonNetworkStartParams{ClientJwt: testPageMint(NewId(), NewId()).ByClientJwt}, ErrNetworkStartToken)
	refuse("no token", &DaemonNetworkStartParams{ClientJwt: "not a token"}, ErrNetworkStartToken)
	// a client that could administer the network, or one with a source client, has other marks
	refuse("a child's client", &DaemonNetworkStartParams{ClientJwt: testPairChildToken(world.api.networkId, NewId(), true)}, ErrSidecarEnrollNotAdminRefused)
	if world.sidecar.Identity().Generation != 1 || !world.sidecar.Paired() || testNetworkStartAsked(world.sidecar) {
		t.Fatal("a refused start changed the device")
	}

	lost := newStartOverTestWorld(t)
	if err := world.started.daemon.AddSidecar(lost.api.networkId, lost.sidecar); err != nil {
		t.Fatal(err)
	}
	named := func() *DaemonNetworkStartParams {
		return &DaemonNetworkStartParams{Network: world.api.networkId.String()}
	}
	// another network's lost keys keep nobody from starting this one
	person := named()
	person.ExpectedMemberId, person.ClientJwt = world.memberId(), ""
	if reply, err := world.startOn(world.client, person, true); err != nil || !reply.NeedsClient {
		t.Fatalf("while another network's keys are lost: %+v, %v", reply, err)
	}
	runTestAgentHere(t, world.sidecar)
	for _, clientJwt := range []string{"", client.ByClientJwt} {
		agent := named()
		agent.ExpectedMemberId, agent.ClientJwt = world.memberId(), clientJwt
		_, err := world.startOn(world.client, agent, true)
		requireTestAgentRefused(t, err)
	}
	if world.sidecar.Identity().Generation != 1 || testNetworkStartAsked(world.sidecar) || world.removed(client.ClientId) {
		t.Fatal("a refused start changed the device, or took the client")
	}
}

// Nothing starts without the person's unlock, which a refused one says by its reason, and a computer that can't ask sets
// the network up all the same.
func TestDaemonAsksThePersonBeforeANetworkStarts(t *testing.T) {
	world := newNetworkStartDaemonWorld(t)
	client := testPageMint(world.api.networkId, NewId())
	world.unlock.setAnswer(func(ctx context.Context) error { return &PersonUnlockRefusal{Reason: PersonUnlockDeclined} })
	for _, clientJwt := range []string{"", client.ByClientJwt} {
		reply, err := world.start(clientJwt)
		if err != nil || reply.RefusalCode != "unlock_declined" || reply.NeedsClient || reply.NetworkStart != "" {
			t.Fatalf("turned down: %+v, %v", reply, err)
		}
	}
	if world.sidecar.Identity().Generation != 1 || testNetworkStartAsked(world.sidecar) || !world.removed(client.ClientId) {
		t.Fatal("a start that was turned down changed the device, or left its client")
	}
	world.started.daemon.SetPersonUnlock(nil)
	if reply, err := world.start(""); err != nil || !reply.NeedsClient {
		t.Fatalf("with nothing to ask with: %+v, %v", reply, err)
	}
}

// The unlock of a start with a code: the code's own prompt, once. It is the binding's of that code alone, in the session
// that has it, once, and until its bound.
func TestDaemonsStartUnlockIsItsCodesOwn(t *testing.T) {
	world := newNetworkStartDaemonWorld(t)
	daemon := world.started.daemon
	key, other := bytes.Repeat([]byte{7}, sha256.Size), bytes.Repeat([]byte{8}, sha256.Size)
	calls := make(chan *DaemonCall, 1)
	if err := daemon.RegisterMethod(&DaemonMethod{Name: "test.session", Network: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
		calls <- &DaemonCall{NetworkId: call.NetworkId, SessionDone: call.SessionDone}
		return struct{}{}, nil
	}}); err != nil {
		t.Fatal(err)
	}
	sessionOf := func(client *DaemonClient) *DaemonCall {
		t.Helper()
		if err := client.Call(t.Context(), "test.session", struct{}{}, false, nil); err != nil {
			t.Fatal(err)
		}
		return <-calls
	}
	start := func(keySha256 []byte) {
		t.Helper()
		reply, err := world.startOn(world.client, &DaemonNetworkStartParams{ExpectedMemberId: world.memberId(), RecoveryKeySha256: keySha256}, true)
		if err != nil || !reply.NeedsClient {
			t.Fatalf("a start with a code: %+v, %v", reply, err)
		}
	}
	if _, err := world.startOn(world.client, &DaemonNetworkStartParams{ExpectedMemberId: world.memberId(), RecoveryKeySha256: key[:5]}, true); err == nil {
		t.Error("half a hash named a code")
	}
	start(key)
	start(key)
	if prompts := world.unlock.shown(); len(prompts) != 1 || prompts[0].Purpose != PersonUnlockRecoveryCode {
		t.Fatalf("the prompts %+v", prompts)
	}
	mine, another := sessionOf(world.client), sessionOf(dialTestDaemon(t, world.started, DaemonModeControl))
	if daemon.takeStartUnlock(another, key) {
		t.Error("another session took the unlock")
	}
	if daemon.takeStartUnlock(mine, other) || daemon.takeStartUnlock(mine, nil) {
		t.Error("another code took the unlock")
	}
	if !daemon.takeStartUnlock(mine, key) || daemon.takeStartUnlock(mine, key) {
		t.Error("the code's binding takes the unlock once")
	}
	// one without a code stands for none
	start(nil)
	if daemon.takeStartUnlock(mine, nil) || daemon.takeStartUnlock(mine, key) {
		t.Error("a code was bound by the unlock of a start without one")
	}
	start(other)
	func() {
		daemon.stateLock.Lock()
		defer daemon.stateLock.Unlock()
		daemon.networkIdStartUnlocks[world.api.networkId].ends = daemon.clock.Now()
	}()
	if daemon.takeStartUnlock(mine, other) {
		t.Error("an unlock outlived its bound")
	}
}
