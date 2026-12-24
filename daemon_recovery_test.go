//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !windows

// A member's recovery code over ur daemon (daemon_recovery.go): the person's own app binds a code by its public half and
// gets back in with its words, also while another network's keys are lost; an agent of any hosted network, a hook and an
// unconfirmed call do neither; the person unlocks the computer for a new code where the log asks for no presence key, and
// without it none is bound; a call for another member is refused before anything is signed; and no word of a code
// reaches a reply, an error or the log. The daemon's dispatch refuses the agents (agents-guard), so these go through a
// real socket.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The computer's unlock as a recovery test answers it: yes, until answer says otherwise.
type testRecoveryUnlock struct {
	stateLock sync.Mutex
	prompts   []PersonUnlockPrompt
	answer    func(ctx context.Context) error
}

func (self *testRecoveryUnlock) Unlock(ctx context.Context, prompt *PersonUnlockPrompt) error {
	self.stateLock.Lock()
	self.prompts = append(self.prompts, *prompt)
	answer := self.answer
	self.stateLock.Unlock()
	if answer == nil {
		return nil
	}
	return answer(ctx)
}

func (self *testRecoveryUnlock) setAnswer(answer func(ctx context.Context) error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.answer = answer
}

// The prompts shown so far.
func (self *testRecoveryUnlock) shown() []PersonUnlockPrompt {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.prompts)
}

// The unlock of a daemon that startTestRecoveryDaemon started.
func testRecoveryUnlockOf(t *testing.T, started *testDaemon) *testRecoveryUnlock {
	t.Helper()
	unlock, ok := started.daemon.PersonUnlock().(*testRecoveryUnlock)
	if !ok {
		t.Fatal("the daemon has another unlock")
	}
	return unlock
}

// A daemon that serves the recovery methods of core's network, on a computer whose person unlocks.
func startTestRecoveryDaemon(t *testing.T, core *Sidecar, edit func(settings *DaemonSettings)) *testDaemon {
	t.Helper()
	started := startTestDaemon(t, edit)
	started.daemon.SetPersonUnlock(&testRecoveryUnlock{})
	for _, method := range started.daemon.RecoveryMethods() {
		if err := started.daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	networkId := core.currentIdentity().NetworkId
	func() {
		core.stateLock.Lock()
		defer core.stateLock.Unlock()
		if core.networkId == nil {
			// the daemon reads the callers of a network it hosts from that network's runs, which a Sidecar in no network has none of
			core.networkId = &networkId
		}
	}()
	if err := started.daemon.AddSidecar(networkId, core); err != nil {
		t.Fatal(err)
	}
	return started
}

// What the person's app does for a new code: asks what it signs, and binds its public half.
func bindTestRecoveryCode(t *testing.T, client *DaemonClient, keys *RecoveryKeys, confirmed bool) (*DaemonRecoveryBindReply, error) {
	t.Helper()
	anchor := &DaemonRecoveryAnchorReply{}
	if err := client.Call(t.Context(), DaemonMethodRecoveryAnchor, &DaemonRecoveryScope{}, false, anchor); err != nil {
		return nil, err
	}
	return bindTestRecoveryCodeAt(t, client, keys, anchor, confirmed)
}

func bindTestRecoveryCodeAt(t *testing.T, client *DaemonClient, keys *RecoveryKeys, anchor *DaemonRecoveryAnchorReply, confirmed bool) (*DaemonRecoveryBindReply, error) {
	t.Helper()
	genesisSig, err := keys.SignGenesis(anchor.NetworkId, anchor.GenesisSha256)
	if err != nil {
		t.Fatal(err)
	}
	reply := &DaemonRecoveryBindReply{}
	return reply, client.Call(t.Context(), DaemonMethodRecoveryBind, &DaemonRecoveryBindParams{
		SigningPublicKey: keys.SigningPublicKey(), XwingPublicKey: keys.XwingPublicKey(), GenesisSig: genesisSig,
	}, confirmed, reply)
}

// Makes this test's process, whose connections the daemon sees, an agent's of core.
func runTestAgentHere(t *testing.T, core *Sidecar) {
	t.Helper()
	runs, err := core.Runs()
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
}

// The dispatch's refusal of an agent's caller, and not one that any caller would get.
func requireTestAgentRefused(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Error("an agent's call was taken")
	}
	for _, other := range []error{ErrSidecarRecoveryUnavailable, ErrSidecarRecoveryUnbound, ErrDaemonPresenceActUnknown, ErrSidecarActPresence} {
		if err != nil && strings.Contains(err.Error(), other.Error()) {
			t.Errorf("an agent's call came as far as the Sidecar: %v", err)
		}
	}
}

// Whoever binds a code of their own takes the member's place, so an agent's shell binds none, though it can confirm its
// own call: regression test for keychain.recovery_bind, which asked for nothing but the caller's word.
func TestDaemonRecoveryCodeIsThePersonsAlone(t *testing.T) {
	world, _, _ := newRecoveryBindWorld(t)
	started := startTestRecoveryDaemon(t, world.sidecar, nil)
	client := dialTestDaemon(t, started, DaemonModeControl)
	keys := testRecoveryKeys(t, 0x21)

	if _, err := bindTestRecoveryCode(t, client, keys, false); err == nil {
		t.Error("an unconfirmed call bound a code")
	}
	unlock := testRecoveryUnlockOf(t, started)
	if posts := world.posted(t); len(posts) != 0 || len(unlock.shown()) != 0 {
		t.Fatalf("%d statements and %d prompts before a person confirmed", len(posts), len(unlock.shown()))
	}
	reply, err := bindTestRecoveryCode(t, client, keys, true)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(reply.KeySha256, keys.KeySha256()) || reply.Position == 0 {
		t.Errorf("the binding: %+v", reply)
	}
	posts := world.posted(t)
	if len(posts) != 1 || bridge.SignedType(posts[0].GetType()) != bridge.SignedType_SIGNED_RECOVERY_BIND {
		t.Fatalf("%d statements for one binding", len(posts))
	}

	// what an agent's shell needs it may know already
	networkId, genesisSha256, err := world.sidecar.RecoveryAnchor()
	if err != nil {
		t.Fatal(err)
	}
	anchor := &DaemonRecoveryAnchorReply{NetworkId: networkId, GenesisSha256: genesisSha256}
	hook := dialTestDaemon(t, started, DaemonModeHook)
	if _, err := bindTestRecoveryCodeAt(t, hook, testRecoveryKeys(t, 0x22), anchor, true); err == nil {
		t.Error("a hook bound a code")
	}

	runTestAgentHere(t, world.sidecar)
	_, err = bindTestRecoveryCodeAt(t, client, testRecoveryKeys(t, 0x23), anchor, true)
	requireTestAgentRefused(t, err)
	err = client.Call(t.Context(), DaemonMethodRecoveryRecover, &DaemonRecoverParams{Words: []byte(recoverTestWords(t, 0x24))}, true, nil)
	requireTestAgentRefused(t, err)
	if posts := world.posted(t); len(posts) != 1 || len(unlock.shown()) != 1 {
		t.Errorf("%d statements and %d prompts after an agent's calls", len(posts), len(unlock.shown()))
	}
}

// A confirmation is any program's to send, so the person unlocks the computer for a new code, in ur's one call and in an
// app's two, and the prompt names the network. While the prompt stands nothing is signed. A person who turns it down, a
// computer with nothing to ask with and a caller that left bind none (owner decision 1151).
func TestDaemonRecoveryCodeTakesTheComputersUnlock(t *testing.T) {
	world, _, _ := newRecoveryBindWorld(t)
	started := startTestRecoveryDaemon(t, world.sidecar, nil)
	unlock := testRecoveryUnlockOf(t, started)
	client := dialTestDaemon(t, started, DaemonModeControl)
	networkId, genesisSha256, err := world.sidecar.RecoveryAnchor()
	if err != nil {
		t.Fatal(err)
	}
	paramsOf := func(first byte) (*DaemonRecoveryBindParams, *RecoveryKeys) {
		keys := testRecoveryKeys(t, first)
		genesisSig, err := keys.SignGenesis(networkId, genesisSha256)
		if err != nil {
			t.Fatal(err)
		}
		return &DaemonRecoveryBindParams{SigningPublicKey: keys.SigningPublicKey(), XwingPublicKey: keys.XwingPublicKey(), GenesisSig: genesisSig}, keys
	}
	postCount := func() int { return len(world.posted(t)) }
	params, _ := paramsOf(0x71)
	bothRefused := func(name string, code string) {
		t.Helper()
		reply := &DaemonRecoveryBindReply{}
		if err := client.Call(t.Context(), DaemonMethodRecoveryBind, params, true, reply); err != nil || reply.RefusalCode != code || len(reply.KeySha256) != 0 {
			t.Errorf("%s: ur's call answered %+v, %v", name, reply, err)
		}
		begun := &DaemonPresenceBeginReply{}
		if err := client.Call(t.Context(), DaemonMethodRecoveryBindBegin, params, true, begun); err != nil || begun.Refusal == nil ||
			begun.Refusal.Code != code || begun.ActId != nil {
			t.Errorf("%s: an app's first call answered %+v, %v", name, begun, err)
		}
		if posts := postCount(); posts != 0 {
			t.Fatalf("%s: %d statements", name, posts)
		}
	}
	unlock.setAnswer(func(ctx context.Context) error { return &PersonUnlockRefusal{Reason: PersonUnlockDeclined} })
	bothRefused("turned down", "unlock_declined")
	for _, prompt := range unlock.shown() {
		if prompt.Purpose != PersonUnlockRecoveryCode || prompt.Network != networkId.String() {
			t.Errorf("the prompt: %+v", prompt)
		}
	}
	if shown := len(unlock.shown()); shown != 2 {
		t.Errorf("%d prompts for two calls", shown)
	}
	started.daemon.SetPersonUnlock(nil)
	bothRefused("nothing to ask with", "unlock_unsupported")
	started.daemon.SetPersonUnlock(unlock)

	// an app that goes while the prompt stands takes it along
	asked, gone := make(chan struct{}), make(chan struct{})
	unlock.setAnswer(func(ctx context.Context) error {
		close(asked)
		<-ctx.Done()
		close(gone)
		return ctx.Err()
	})
	left := dialTestDaemon(t, started, DaemonModeControl)
	answered := make(chan error, 1)
	go func() { answered <- left.Call(t.Context(), DaemonMethodRecoveryBindBegin, params, true, nil) }()
	<-asked
	left.Close()
	<-gone
	if err := <-answered; err == nil {
		t.Error("a caller that left was answered")
	}
	if posts := postCount(); posts != 0 {
		t.Fatalf("%d statements for a caller that left", posts)
	}

	// the person unlocks: ur's one call binds, and an app's first call still signs nothing
	unlock.setAnswer(func(ctx context.Context) error {
		if posts := postCount(); posts != 0 {
			t.Errorf("%d statements while the prompt stood", posts)
		}
		return nil
	})
	bound, keys := paramsOf(0x72)
	reply := &DaemonRecoveryBindReply{}
	if err := client.Call(t.Context(), DaemonMethodRecoveryBind, bound, true, reply); err != nil || !slices.Equal(reply.KeySha256, keys.KeySha256()) {
		t.Fatalf("ur's call after the unlock: %+v, %v", reply, err)
	}
	if posts := postCount(); posts != 1 {
		t.Fatalf("%d statements for ur's one code", posts)
	}
	unlock.setAnswer(nil)
	before := len(unlock.shown())
	second, _ := paramsOf(0x73)
	begun := &DaemonPresenceBeginReply{}
	if err := client.Call(t.Context(), DaemonMethodRecoveryBindBegin, second, true, begun); err != nil || begun.ActId == nil || len(begun.Countersigned) != 0 {
		t.Fatalf("an app's first call after the unlock: %+v, %v", begun, err)
	}
	if posts := postCount(); posts != 1 || len(unlock.shown()) != before+1 {
		t.Fatalf("%d statements and %d prompts after an app's first call", posts, len(unlock.shown())-before)
	}
	// the second call asks nobody again
	if err := client.Call(t.Context(), DaemonMethodRecoveryBindFinish, &DaemonPresenceFinishParams{ActId: *begun.ActId}, true, &DaemonRecoveryBindReply{}); err != nil {
		t.Fatalf("an app's second call: %v", err)
	}
	if posts := postCount(); posts != 2 || len(unlock.shown()) != before+1 {
		t.Errorf("%d statements and %d prompts for an app's one code", posts, len(unlock.shown())-before)
	}
}

// While another network here has lost its keys the person still makes a code and gets back in with one. A caller that the
// network knows as an agent's does neither.
func TestDaemonRecoveryWhileANetworkLostItsKeys(t *testing.T) {
	world, _, _ := newRecoveryBindWorld(t)
	started := startTestRecoveryDaemon(t, world.sidecar, nil)
	lost := newStartOverTestWorld(t)
	if err := started.daemon.AddSidecar(lost.api.networkId, lost.sidecar); err != nil {
		t.Fatal(err)
	}
	client := dialTestDaemon(t, started, DaemonModeControl)
	networkId, genesisSha256, err := world.sidecar.RecoveryAnchor()
	if err != nil {
		t.Fatal(err)
	}
	scope := DaemonRecoveryScope{Network: networkId.String()}
	bind := func(first byte) error {
		keys := testRecoveryKeys(t, first)
		genesisSig, err := keys.SignGenesis(networkId, genesisSha256)
		if err != nil {
			t.Fatal(err)
		}
		return client.Call(t.Context(), DaemonMethodRecoveryBind, &DaemonRecoveryBindParams{DaemonRecoveryScope: scope,
			SigningPublicKey: keys.SigningPublicKey(), XwingPublicKey: keys.XwingPublicKey(), GenesisSig: genesisSig}, true, nil)
	}
	getBackIn := func() error {
		return client.Call(t.Context(), DaemonMethodRecoveryRecover,
			&DaemonRecoverParams{DaemonRecoveryScope: scope, Words: []byte(recoverTestWords(t, 0x32))}, true, nil)
	}
	if err := bind(0x31); err != nil {
		t.Fatalf("the person made no code: %v", err)
	}
	// this world's log takes no recovery: the call came as far as the Sidecar
	requireTestDaemonRefusal(t, getBackIn(), ErrSidecarRecoveryUnavailable)

	runTestAgentHere(t, world.sidecar)
	requireTestAgentRefused(t, bind(0x33))
	requireTestAgentRefused(t, getBackIn())
	if posts := world.posted(t); len(posts) != 1 {
		t.Errorf("%d statements for the person's one code", len(posts))
	}
}

// The words cross once and bring the device back in, and nothing the daemon answers or logs holds one.
func TestDaemonRecoverByCode(t *testing.T) {
	world := newRecoverTestWorld(t, true)
	logged := &testLineLogger{}
	world.sidecar.log = logged
	started := startTestRecoveryDaemon(t, world.sidecar, func(settings *DaemonSettings) { settings.Log = logged })
	client := dialTestDaemon(t, started, DaemonModeControl)
	said := []string{}
	getBackIn := func(words string) (*DaemonRecoverReply, error) {
		reply := &DaemonRecoverReply{}
		err := client.Call(t.Context(), DaemonMethodRecoveryRecover, &DaemonRecoverParams{Words: []byte(words)}, true, reply)
		if err != nil {
			said = append(said, err.Error())
			return nil, err
		}
		encoded, err := json.Marshal(reply)
		if err != nil {
			t.Fatal(err)
		}
		said = append(said, string(encoded))
		return reply, nil
	}
	other := recoverTestWords(t, 0x41)
	_, err := getBackIn(other)
	requireTestDaemonRefusal(t, err, ErrSidecarRecoveryUnbound)
	_, err = getBackIn("sausage " + world.words)
	requireTestDaemonRefusal(t, err, ErrRecoveryCodeWords)
	if world.row() != nil {
		t.Fatal("a wrong code admitted the device")
	}

	reply, err := getBackIn(world.words)
	if err != nil {
		t.Fatal(err)
	}
	if world.row() == nil && reply.Phase != string(SidecarRecoveryPending) {
		t.Errorf("a recovery that filed nothing answers %+v", reply)
	}
	recovery := reply.Recovery()
	if string(recovery.Phase) != reply.Phase || recovery.MemberId != world.memberId || recovery.Proposal != reply.Proposal {
		t.Errorf("the reply %+v reads as %+v", reply, recovery)
	}
	said = append(said, logged.text())
	for _, word := range strings.Fields(world.words + " " + other) {
		// a shorter word is in ordinary text
		if 5 < len(word) && strings.Contains(strings.Join(said, "\n"), word) {
			t.Errorf("the daemon said %q", word)
		}
	}
}

// A stand-in for a network's Sidecar, of a member.
type testRecoveryTarget struct {
	memberId   Id
	bindCount  int
	recoverErr error
	recovered  int
}

func (self *testRecoveryTarget) Enrollment() SidecarEnrollment {
	return SidecarEnrollment{Enrolled: true, MemberId: self.memberId.String()}
}

func (self *testRecoveryTarget) RecoveryAnchor() (Id, []byte, error) {
	return testNetworkId, make([]byte, 32), nil
}

func (self *testRecoveryTarget) IslandRecoveryBindOffer() (bool, error) {
	return true, nil
}

func (self *testRecoveryTarget) BindRecovery(ctx context.Context, binding *RecoveryBinding, compromise bool, origin SidecarActOrigin,
	check SidecarPresenceCheck) (*RecoveryRotation, error) {
	self.bindCount += 1
	return &RecoveryRotation{KeySha256: RecoveryKeySha256(binding.SigningPublicKey), Pending: true}, ErrSidecarActPending
}

func (self *testRecoveryTarget) RecoverWithCode(ctx context.Context, code *RecoveryCode, origin SidecarActOrigin) (*SidecarRecovery, error) {
	code.Erase()
	self.recovered += 1
	return &SidecarRecovery{Phase: SidecarRecoveryStopped, MemberId: self.memberId}, ErrSidecarRecoveryStopped
}

// An app that names another member than this computer's gets nothing, and one that names nobody is ur in a terminal. A
// binding that is signed and still to land is an answer. The words are cleared with the request that brought them.
func TestDaemonRecoveryHoldsACallToItsMember(t *testing.T) {
	target := &testRecoveryTarget{memberId: NewId()}
	methods := map[string]*DaemonMethod{}
	for _, method := range DaemonRecoveryMethods(&DaemonRecoveryArgs{Target: target}) {
		methods[method.Name] = method
	}
	call := func(name string, params any) (any, error) {
		encoded, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		request := &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 4321}, Params: encoded, Confirmed: true}
		result, err := methods[name].Handler(t.Context(), request)
		if name == DaemonMethodRecoveryRecover && slices.ContainsFunc(request.Params, func(value byte) bool { return value != 0 }) {
			t.Errorf("the request still holds %q", request.Params)
		}
		return result, err
	}
	keys := testRecoveryKeys(t, 0x51)
	for _, member := range []struct {
		expected string
		refused  bool
	}{
		{expected: ""}, {expected: target.memberId.String()},
		{expected: NewId().String(), refused: true}, {expected: "nobody", refused: true},
	} {
		scope := DaemonRecoveryScope{ExpectedMemberId: member.expected}
		bound, recovered := target.bindCount, target.recovered
		anchor, anchorErr := call(DaemonMethodRecoveryAnchor, &scope)
		bind, bindErr := call(DaemonMethodRecoveryBind, &DaemonRecoveryBindParams{DaemonRecoveryScope: scope, SigningPublicKey: keys.SigningPublicKey()})
		back, backErr := call(DaemonMethodRecoveryRecover, &DaemonRecoverParams{DaemonRecoveryScope: scope, Words: []byte(recoverTestWords(t, 0x52))})
		if member.refused {
			for _, err := range []error{anchorErr, bindErr, backErr} {
				if !errors.Is(err, ErrSidecarOtherMember) {
					t.Errorf("a call for %q: %v", member.expected, err)
				}
			}
			if target.bindCount != bound || target.recovered != recovered {
				t.Errorf("a call for %q reached the Sidecar", member.expected)
			}
			continue
		}
		if anchorErr != nil || bindErr != nil || backErr != nil {
			t.Fatalf("a call for %q: %v, %v, %v", member.expected, anchorErr, bindErr, backErr)
		}
		if reply := anchor.(*DaemonRecoveryAnchorReply); reply.MemberId != target.memberId.String() || !reply.OfferIslandBind {
			t.Errorf("the anchor: %+v", reply)
		}
		if rotation := bind.(*DaemonRecoveryBindReply).Rotation(false); !rotation.Pending || !slices.Equal(rotation.KeySha256, keys.KeySha256()) {
			t.Errorf("a binding still to land: %+v", rotation)
		}
		if reply := back.(*DaemonRecoverReply); reply.Phase != string(SidecarRecoveryStopped) || reply.Error != ErrSidecarRecoveryStopped.Error() {
			t.Errorf("a stopped recovery: %+v", reply)
		}
	}
	// a request nobody can read the rest of is refused whole
	if _, err := call(DaemonMethodRecoveryRecover, map[string]any{"words": []byte(recoverTestWords(t, 0x53)), "later": true}); err == nil {
		t.Error("a request with an unknown part was taken")
	}
	// the dispatch keeps an agent and an unconfirmed caller out of what needs confirmation: all but the public anchor
	for name, method := range methods {
		if method.Confirm == (name == DaemonMethodRecoveryAnchor) {
			t.Errorf("%s: confirm %t", name, method.Confirm)
		}
	}
}

// Where the log asks for a presence key that the app holds and this host doesn't, ur's one call binds nothing, and the
// app binds in two: the first signs nothing and answers the bytes, the second signs under the app's evidence over exactly
// those. No evidence, an unconfirmed call, another session and a caller that is an agent's by then sign nothing.
func TestDaemonRecoveryCodeUnderTheAppsPresenceKey(t *testing.T) {
	world, _, _ := newRecoveryBindWorld(t)
	provider := newTestPresenceProvider(t, bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
	handle, err := provider.Register(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	row := provider.row(handle.KeyId, world.memberId, world.selfId)
	world.authority.edit(func() {
		world.authority.liveKeys = append(world.authority.liveKeys, row)
		world.authority.covered[bridge.SignedType_SIGNED_RECOVERY_BIND] = true
	})
	started := startTestRecoveryDaemon(t, world.sidecar, nil)
	client := dialTestDaemon(t, started, DaemonModeControl)
	keys := testRecoveryKeys(t, 0x61)
	networkId, genesisSha256, err := world.sidecar.RecoveryAnchor()
	if err != nil {
		t.Fatal(err)
	}
	genesisSig, err := keys.SignGenesis(networkId, genesisSha256)
	if err != nil {
		t.Fatal(err)
	}
	params := &DaemonRecoveryBindParams{SigningPublicKey: keys.SigningPublicKey(), XwingPublicKey: keys.XwingPublicKey(), GenesisSig: genesisSig}
	begin := func() *DaemonPresenceBeginReply {
		t.Helper()
		reply := &DaemonPresenceBeginReply{}
		if err := client.Call(t.Context(), DaemonMethodRecoveryBindBegin, params, true, reply); err != nil {
			t.Fatal(err)
		}
		if reply.ActId == nil || reply.Refusal != nil || len(reply.Countersigned) == 0 {
			t.Fatalf("the first call: %+v", reply)
		}
		return reply
	}
	sign := func(message []byte) []byte {
		t.Helper()
		evidence, err := provider.Assert(t.Context(), handle.KeyId, message)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := proto.Marshal(evidence)
		if err != nil {
			t.Fatal(err)
		}
		return encoded
	}

	requireTestDaemonRefusal(t, client.Call(t.Context(), DaemonMethodRecoveryBind, params, true, nil), ErrSidecarActPresence)
	if err := client.Call(t.Context(), DaemonMethodRecoveryBindBegin, params, false, nil); err == nil {
		t.Error("an unconfirmed first call was taken")
	}
	unanswered := begin()
	reply := &DaemonRecoveryBindReply{}
	if err := client.Call(t.Context(), DaemonMethodRecoveryBindFinish, &DaemonPresenceFinishParams{ActId: *unanswered.ActId}, true, reply); err != nil ||
		reply.RefusalCode != DeviceRevokeCodeCancelled || len(reply.KeySha256) != 0 {
		t.Errorf("a second call with no evidence: %+v, %v", reply, err)
	}
	held := begin()
	evidence := sign(held.Countersigned)
	finish := &DaemonPresenceFinishParams{ActId: *held.ActId, Evidence: evidence}
	requireTestDaemonRefusal(t, dialTestDaemon(t, started, DaemonModeControl).Call(t.Context(), DaemonMethodRecoveryBindFinish, finish, true, nil), ErrDaemonPresenceActUnknown)
	if err := client.Call(t.Context(), DaemonMethodRecoveryBindFinish, finish, false, nil); err == nil {
		t.Error("an unconfirmed second call was taken")
	}
	if posts := world.posted(t); len(posts) != 0 {
		t.Fatalf("%d statements before the person's second call", len(posts))
	}
	reply = &DaemonRecoveryBindReply{}
	if err := client.Call(t.Context(), DaemonMethodRecoveryBindFinish, finish, true, reply); err != nil {
		t.Fatal(err)
	}
	if reply.RefusalCode != "" || !slices.Equal(reply.KeySha256, keys.KeySha256()) || reply.Position == 0 {
		t.Errorf("the binding: %+v", reply)
	}
	posts := world.posted(t)
	// the key was the person's yes: nobody was asked to unlock beside it
	if shown := testRecoveryUnlockOf(t, started).shown(); len(shown) != 0 {
		t.Errorf("%d prompts beside the presence key", len(shown))
	}
	if len(posts) != 1 || !presenceActTestChallengeIs(posts[0].GetWebauthn(), held.Countersigned) {
		t.Fatalf("%d statements, or one under other bytes than the app was shown", len(posts))
	}

	// begun by the person, finished by an agent
	begun := begin()
	evidence = sign(begun.Countersigned)
	runTestAgentHere(t, world.sidecar)
	requireTestAgentRefused(t, client.Call(t.Context(), DaemonMethodRecoveryBindFinish,
		&DaemonPresenceFinishParams{ActId: *begun.ActId, Evidence: evidence}, true, nil))
	requireTestAgentRefused(t, client.Call(t.Context(), DaemonMethodRecoveryBindBegin, params, true, nil))
	if posts := world.posted(t); len(posts) != 1 {
		t.Errorf("%d statements after an agent's calls", len(posts))
	}
}
