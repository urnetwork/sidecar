//go:build !js && !ios && !android && !sdk_mobile_bind

package sidecar

// §5.8's two calls (CORE-M8-03; D-CORE-20, D-SDK-30, FS-98, FS-124) on the devices tests' world: the dispatcher with
// no socket, each call on a session whose end the test controls, a scripted delta route, and the remote-mode app's
// presence key on a fake authenticator that is not the daemon's, registered as a live key of this sidecar's. The first
// call answers the act's bytes and signs nothing; only the second, with the app's evidence over exactly those bytes,
// signs; no evidence, evidence of another key or bytes that do not decode sign nothing; and a held act ends unsigned
// at its bound, with its session, when a later first call supersedes it, and when a call comes out of order.
//
// Where the hold decides (owner decision 290, QD-897): with every live presence key on the daemon host's own fake
// authenticator, a revocation, a decision and the app's own KeyRegister answer no bytes and sign at their last call
// under the daemon's prompt, no app signature asked; an app key live, alone or beside a host key, keeps the app's path
// and never asks the host; a declined prompt signs nothing; the person's wait at the prompt is outside the call's
// request bound (QD-518); and an act that ends mid-prompt signs nothing.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A clock a test moves by hand, firing each timer it passes outside its lock, in time order.
type presenceActTestClock struct {
	stateLock sync.Mutex
	now       time.Time
	timers    []*presenceActTestTimer
}

type presenceActTestTimer struct {
	at       time.Time
	function func()
	// stopped or fired
	spent bool
}

func newPresenceActTestClock() *presenceActTestClock {
	return &presenceActTestClock{now: time.Date(2026, time.November, 15, 9, 0, 0, 0, time.UTC)}
}

func (self *presenceActTestClock) Now() time.Time {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.now
}

func (self *presenceActTestClock) After(timeout time.Duration) <-chan time.Time {
	fired := make(chan time.Time, 1)
	self.AfterFunc(timeout, func() {
		fired <- self.Now()
	})
	return fired
}

func (self *presenceActTestClock) AfterFunc(timeout time.Duration, function func()) func() bool {
	timer := func() *presenceActTestTimer {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		timer := &presenceActTestTimer{at: self.now.Add(timeout), function: function}
		self.timers = append(self.timers, timer)
		return timer
	}()
	return func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if timer.spent {
			return false
		}
		timer.spent = true
		return true
	}
}

// Moves the clock on by timeout, firing every timer it passes.
func (self *presenceActTestClock) advance(timeout time.Duration) {
	due := func() []*presenceActTestTimer {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.now = self.now.Add(timeout)
		due := []*presenceActTestTimer{}
		for _, timer := range self.timers {
			if !timer.spent && !timer.at.After(self.now) {
				timer.spent = true
				due = append(due, timer)
			}
		}
		slices.SortFunc(due, func(a *presenceActTestTimer, b *presenceActTestTimer) int { return a.at.Compare(b.at) })
		return due
	}()
	for _, timer := range due {
		timer.function()
	}
}

// The devices world with the two-call methods registered, a clock the test moves on the daemon, and the app's presence
// key as a live key of this sidecar's, its statements covered.
type presenceActTestWorld struct {
	*devicesTestWorld
	clock *presenceActTestClock
	// the remote-mode app's authenticator, never the daemon's
	app      *testPresenceProvider
	appKeyId []byte
	// the app's control session
	session chan struct{}
}

func newPresenceActTestWorld(t *testing.T) *presenceActTestWorld {
	t.Helper()
	world := newDevicesTestWorld(t)
	clock := newPresenceActTestClock()
	world.daemon.clock = clock
	for _, method := range DaemonApprovalsMethods(world.daemon) {
		if err := world.daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	// held acts end with the daemon
	t.Cleanup(world.daemon.cancel)
	return &presenceActTestWorld{devicesTestWorld: world, clock: clock, session: make(chan struct{})}
}

// The app's presence key, made on its own authenticator and live for this sidecar, with types covered.
func (self *presenceActTestWorld) addAppKey(t *testing.T, signedTypes ...bridge.SignedType) {
	t.Helper()
	self.app = newTestPresenceProvider(t, bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
	handle, err := self.app.Register(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	self.appKeyId = handle.KeyId
	row := self.app.row(handle.KeyId, self.memberId, self.selfId)
	self.authority.edit(func() {
		self.authority.liveKeys = append(self.authority.liveKeys, row)
		for _, signedType := range signedTypes {
			self.authority.covered[signedType] = true
		}
	})
}

// What the app's SignWithPresence answers over message: §6.9's evidence, encoded.
func (self *presenceActTestWorld) appSign(t *testing.T, message []byte) []byte {
	t.Helper()
	evidence, err := self.app.Assert(t.Context(), self.appKeyId, message)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := proto.Marshal(evidence)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// One confirmed control call of the test's own process, which stands for the app, on done's session, its reply decoded into reply, or the rpc's error.
func (self *presenceActTestWorld) callOn(t *testing.T, done <-chan struct{}, method string, params any, reply any) *DaemonRpcError {
	t.Helper()
	encoded, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	line, err := json.Marshal(&daemonRpcRequest{JsonRpc: "2.0", Id: json.RawMessage("1"), Method: method, Params: encoded, UrConfirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	session := &daemonSession{hello: &DaemonHello{UrLocal: 1, Mode: DaemonModeControl, Version: "synthetic-version", PeerPid: int64(os.Getpid())}, done: done}
	response := self.daemon.dispatch(line, session, runUnbounded)
	if response.Error != nil {
		return response.Error
	}
	if reply != nil {
		if err := json.Unmarshal(response.Result, reply); err != nil {
			t.Fatal(err)
		}
	}
	return nil
}

// A confirmed control call on the app's session.
func (self *presenceActTestWorld) appCall(t *testing.T, method string, params any, reply any) *DaemonRpcError {
	t.Helper()
	return self.callOn(t, self.session, method, params, reply)
}

// A previewed lost revocation of the other device.
func (self *presenceActTestWorld) previewOther(t *testing.T) *DaemonDeviceRevokePlan {
	t.Helper()
	reply := &DaemonDevicesPreviewReply{}
	if rpcErr := self.call(t, DaemonModeControl, DaemonMethodDevicesPreview,
		&DaemonDevicesPreviewParams{Device: self.otherId.String(), Reason: DeviceRevokeLost}, false, reply); rpcErr != nil || reply.Plan == nil {
		t.Fatalf("the preview: %+v, %v", reply, rpcErr)
	}
	return reply.Plan
}

// The first call of the other device's revocation: an act waiting, with its bytes.
func (self *presenceActTestWorld) beginRevoke(t *testing.T, plan *DaemonDeviceRevokePlan, revokeKeyIds ...[]byte) *DaemonPresenceBeginReply {
	t.Helper()
	params := &DaemonDevicesRevokeParams{PlanId: plan.PlanId}
	for _, keyId := range revokeKeyIds {
		params.RevokeKeyIds = append(params.RevokeKeyIds, hex.EncodeToString(keyId))
	}
	begin := &DaemonPresenceBeginReply{}
	if rpcErr := self.appCall(t, DaemonMethodDevicesRevokeBegin, params, begin); rpcErr != nil || begin.Refusal != nil || begin.ActId == nil {
		t.Fatalf("the first call: %+v, %v", begin, rpcErr)
	}
	return begin
}

// The held act of actId, nil for none.
func (self *presenceActTestWorld) heldAct(actId Id) *daemonPresenceAct {
	acts := self.daemon.heldActs()
	acts.stateLock.Lock()
	defer acts.stateLock.Unlock()
	return acts.actIdActs[actId]
}

// How many acts the daemon holds.
func (self *presenceActTestWorld) heldCount() int {
	acts := self.daemon.heldActs()
	acts.stateLock.Lock()
	defer acts.stateLock.Unlock()
	return len(acts.actIdActs)
}

// Whether a webauthn assertion's client data names message's SHA-256 as its challenge.
func presenceActTestChallengeIs(evidence *bridge.WebAuthnEvidence, message []byte) bool {
	digest := sha256.Sum256(message)
	return bytes.Contains(evidence.GetClientDataJson(), []byte(base64.RawURLEncoding.EncodeToString(digest[:])))
}

// TestSecondCallRequired: under Presence the first call answers the act's countersigned bytes and an act id and signs
// nothing; the app signs exactly those bytes, and only the second call, carrying that evidence, signs, each statement
// with the app key's countersignature, which verifies against its live row. An act the log does not cover answers no
// bytes at the first call and still signs nothing until the second, on the person's confirmation alone.
func TestSecondCallRequired(t *testing.T) {
	world := newPresenceActTestWorld(t)
	world.addAppKey(t, bridge.SignedType_SIGNED_SIDECAR_REVOKE, bridge.SignedType_SIGNED_KEY_REVOKE)
	otherKeyId := countingBytes(0x40, 32)
	world.authority.edit(func() {
		world.authority.keys[world.otherId] = []*bridge.KeyRow{{KeyId: otherKeyId, Purpose: bridge.KeyPurpose_KEY_PURPOSE_PRESENCE, Signer: world.otherId.Bytes(), At: 8}}
	})
	plan := world.previewOther(t)
	if !plan.Presence {
		t.Fatalf("the plan sets no Presence: %+v", plan)
	}
	begin := world.beginRevoke(t, plan, otherKeyId)
	if len(begin.Countersigned) == 0 {
		t.Fatal("the first call answered no bytes under Presence")
	}
	if posts := world.deltaApi.postsSoFar(); len(posts) != 0 {
		t.Fatalf("the first call posted %d statements", len(posts))
	}
	if world.heldAct(*begin.ActId) == nil {
		t.Fatal("no act waits for the second call")
	}

	reply := &DaemonDevicesRevokeReply{}
	finish := &DaemonPresenceFinishParams{ActId: *begin.ActId, Evidence: world.appSign(t, begin.Countersigned)}
	if rpcErr := world.appCall(t, DaemonMethodDevicesRevokeFinish, finish, reply); rpcErr != nil || reply.Refusal != nil || reply.Position == 0 {
		t.Fatalf("the second call: %+v, %v", reply, rpcErr)
	}
	if len(reply.RevokedKeyIds) != 1 || reply.RevokedKeyIds[0] != hex.EncodeToString(otherKeyId) {
		t.Errorf("the keys revoked: %v", reply.RevokedKeyIds)
	}
	posts := world.posted(t)
	if len(posts) != 2 || bridge.SignedType(posts[0].GetType()) != bridge.SignedType_SIGNED_SIDECAR_REVOKE ||
		bridge.SignedType(posts[1].GetType()) != bridge.SignedType_SIGNED_KEY_REVOKE {
		t.Fatalf("posted %d statements", len(posts))
	}
	liveKey := world.authority.LiveKeys(world.selfId)[0]
	for index, signed := range posts {
		if err := VerifyPresenceCountersignature(signed, bridge.SignedPurposeAuthority, liveKey); err != nil {
			t.Errorf("statement %d's countersignature: %v", index, err)
		}
		// the one check covers exactly the bytes the first call answered
		if !presenceActTestChallengeIs(signed.GetWebauthn(), begin.Countersigned) || !bytes.Equal(signed.GetWebauthn().GetKeyId(), world.appKeyId) {
			t.Errorf("statement %d's countersignature is over other bytes or another key", index)
		}
	}
	if world.heldCount() != 0 {
		t.Errorf("%d acts held after the second call", world.heldCount())
	}
	// the daemon's own authenticator asked nothing: the key is the app's
	if world.daemon.PresenceProvider() != nil {
		t.Error("the daemon has an authenticator in this world")
	}

	// a statement the log does not cover: no bytes, and still nothing signed before the second call
	world.authority.edit(func() { world.authority.covered = map[bridge.SignedType]bool{} })
	thirdId := NewId()
	world.admit(thirdId, world.memberId, 9)
	preview := &DaemonDevicesPreviewReply{}
	if rpcErr := world.call(t, DaemonModeControl, DaemonMethodDevicesPreview,
		&DaemonDevicesPreviewParams{Device: thirdId.String(), Reason: DeviceRevokeLost}, false, preview); rpcErr != nil || preview.Plan == nil || preview.Plan.Presence {
		t.Fatalf("an uncovered plan: %+v, %v", preview, rpcErr)
	}
	uncovered := world.beginRevoke(t, preview.Plan)
	if len(uncovered.Countersigned) != 0 {
		t.Fatal("an act the log does not cover answered bytes to sign")
	}
	if posts := world.deltaApi.postsSoFar(); len(posts) != 2 {
		t.Fatalf("the first call of an uncovered act posted: %d statements in all", len(posts))
	}
	confirmed := &DaemonDevicesRevokeReply{}
	if rpcErr := world.appCall(t, DaemonMethodDevicesRevokeFinish, &DaemonPresenceFinishParams{ActId: *uncovered.ActId}, confirmed); rpcErr != nil ||
		confirmed.Refusal != nil || confirmed.Position == 0 {
		t.Fatalf("the uncovered act's second call: %+v, %v", confirmed, rpcErr)
	}
	posts = world.posted(t)
	if len(posts) != 3 || posts[2].GetWebauthn() != nil {
		t.Fatalf("posted %d statements, the last with a countersignature %v", len(posts), posts[len(posts)-1].GetWebauthn() != nil)
	}
}

// TestNoEvidenceCancels: under Presence a second call with no evidence answers REVOKE_CANCELLED with nothing signed,
// and so do evidence of a key that is not live for this sidecar and evidence that does not decode; each spends its act,
// whose id then names nothing, and the plan stands for the next first call.
func TestNoEvidenceCancels(t *testing.T) {
	world := newPresenceActTestWorld(t)
	world.addAppKey(t, bridge.SignedType_SIGNED_SIDECAR_REVOKE)
	// a provider's keys follow one seed sequence: its second key is none of the app's
	stranger := newTestPresenceProvider(t, bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
	if _, err := stranger.Register(t.Context()); err != nil {
		t.Fatal(err)
	}
	strangerHandle, err := stranger.Register(t.Context())
	if err != nil || bytes.Equal(strangerHandle.KeyId, world.appKeyId) {
		t.Fatalf("a stranger's key: %v", err)
	}
	plan := world.previewOther(t)
	strangerEvidence := func(message []byte) []byte {
		evidence, err := stranger.Assert(t.Context(), strangerHandle.KeyId, message)
		if err != nil {
			t.Fatal(err)
		}
		encoded, _ := proto.Marshal(evidence)
		return encoded
	}
	for name, evidenceOf := range map[string]func(message []byte) []byte{
		"no evidence":       func(message []byte) []byte { return nil },
		"another key's":     strangerEvidence,
		"bytes that do not": func(message []byte) []byte { return []byte("not a WebAuthnEvidence") },
		// the app's key over other bytes than the first call's
		"over other bytes": func(message []byte) []byte { return world.appSign(t, append(bytes.Clone(message), 0)) },
	} {
		begin := world.beginRevoke(t, plan)
		reply := &DaemonDevicesRevokeReply{}
		if rpcErr := world.appCall(t, DaemonMethodDevicesRevokeFinish, &DaemonPresenceFinishParams{ActId: *begin.ActId, Evidence: evidenceOf(begin.Countersigned)}, reply); rpcErr != nil ||
			reply.Refusal == nil || reply.Refusal.Code != DeviceRevokeCodeCancelled {
			t.Fatalf("%s: %+v, %v", name, reply, rpcErr)
		}
		// spent: its id names nothing now
		again := &DaemonDevicesRevokeReply{}
		if rpcErr := world.appCall(t, DaemonMethodDevicesRevokeFinish, &DaemonPresenceFinishParams{ActId: *begin.ActId, Evidence: world.appSign(t, begin.Countersigned)}, again); rpcErr == nil ||
			!strings.Contains(rpcErr.Message, ErrDaemonPresenceActUnknown.Error()) {
			t.Fatalf("%s: a second answer of a spent act: %+v, %v", name, again, rpcErr)
		}
	}
	if posts := world.deltaApi.postsSoFar(); len(posts) != 0 {
		t.Fatalf("%d statements posted with no verifying evidence", len(posts))
	}
	// the plan stands for the person's next try
	begin := world.beginRevoke(t, plan)
	reply := &DaemonDevicesRevokeReply{}
	if rpcErr := world.appCall(t, DaemonMethodDevicesRevokeFinish, &DaemonPresenceFinishParams{ActId: *begin.ActId, Evidence: world.appSign(t, begin.Countersigned)}, reply); rpcErr != nil ||
		reply.Refusal != nil || reply.Position == 0 {
		t.Fatalf("the next try: %+v, %v", reply, rpcErr)
	}
}

// D-CORE-13: every two-call method is a Confirm method, refused before its handler from an MCP session, a harness
// hook's and an unconfirmed control call, whatever their flag says, with nothing held or signed; what ur native-host
// sends, never confirmed, is refused alike.
func TestTwoCallMethodsNeedTheConfirmation(t *testing.T) {
	world := newPresenceActTestWorld(t)
	world.addAppKey(t, bridge.SignedType_SIGNED_SIDECAR_REVOKE)
	plan := world.previewOther(t)
	twoCall := []string{
		DaemonMethodDevicesRevokeBegin, DaemonMethodDevicesRevokeFinish, DaemonMethodDevicesCosignBegin, DaemonMethodDevicesCosignFinish,
		DaemonMethodApprovalsDecideBegin, DaemonMethodApprovalsDecideFinish,
		DaemonMethodKeysPresenceBegin, DaemonMethodKeysPresenceProve, DaemonMethodKeysPresenceFinish,
	}
	methods := append(DaemonDevicesMethods(world.daemon), DaemonApprovalsMethods(world.daemon)...)
	for _, name := range twoCall {
		index := slices.IndexFunc(methods, func(method *DaemonMethod) bool { return method.Name == name })
		if index < 0 || !methods[index].Confirm || !methods[index].Network {
			t.Errorf("%s is not a registered network Confirm method", name)
		}
	}
	for _, name := range twoCall {
		for _, c := range []struct {
			mode      string
			confirmed bool
		}{
			{mode: DaemonModeMcp, confirmed: true},
			{mode: DaemonModeHook, confirmed: true},
			{mode: DaemonModeHook, confirmed: false},
			{mode: DaemonModeControl, confirmed: false},
		} {
			rpcErr := world.call(t, c.mode, name, &DaemonDevicesRevokeParams{PlanId: plan.PlanId}, c.confirmed, nil)
			if rpcErr == nil || rpcErr.Code != DaemonRpcConfirmationRequired {
				t.Errorf("%s from %s, confirmed %t: %v", name, c.mode, c.confirmed, rpcErr)
			}
		}
	}
	if world.heldCount() != 0 || len(world.deltaApi.postsSoFar()) != 0 {
		t.Fatalf("refused calls held %d acts and posted %d statements", world.heldCount(), len(world.deltaApi.postsSoFar()))
	}
}

// A held act ends unsigned at Local.PresenceActTimeout: its second call then names nothing, and nothing is posted.
func TestTwoCallActLapses(t *testing.T) {
	world := newPresenceActTestWorld(t)
	world.addAppKey(t, bridge.SignedType_SIGNED_SIDECAR_REVOKE)
	begin := world.beginRevoke(t, world.previewOther(t))
	act := world.heldAct(*begin.ActId)
	world.clock.advance(world.daemon.settings.Local.PresenceActTimeout - time.Second)
	if world.heldAct(*begin.ActId) == nil {
		t.Fatal("the act ended before its bound")
	}
	world.clock.advance(time.Second)
	<-act.done
	if world.heldCount() != 0 {
		t.Fatal("the act stands past its bound")
	}
	reply := &DaemonDevicesRevokeReply{}
	if rpcErr := world.appCall(t, DaemonMethodDevicesRevokeFinish, &DaemonPresenceFinishParams{ActId: *begin.ActId, Evidence: world.appSign(t, begin.Countersigned)}, reply); rpcErr == nil ||
		!strings.Contains(rpcErr.Message, ErrDaemonPresenceActUnknown.Error()) {
		t.Fatalf("the second call past the bound: %+v, %v", reply, rpcErr)
	}
	if revokeCode(act.err) != DeviceRevokeCodeCancelled {
		t.Errorf("the lapsed act's run answered %v", act.err)
	}
	if posts := world.deltaApi.postsSoFar(); len(posts) != 0 {
		t.Fatalf("%d statements posted by a lapsed act", len(posts))
	}
}

// A held act belongs to the session that began it: another session's second call names nothing and leaves it, and the
// session's end ends it unsigned.
func TestTwoCallActEndsWithItsSession(t *testing.T) {
	world := newPresenceActTestWorld(t)
	world.addAppKey(t, bridge.SignedType_SIGNED_SIDECAR_REVOKE)
	plan := world.previewOther(t)
	begin := world.beginRevoke(t, plan)
	evidence := world.appSign(t, begin.Countersigned)
	other := make(chan struct{})
	reply := &DaemonDevicesRevokeReply{}
	if rpcErr := world.callOn(t, other, DaemonMethodDevicesRevokeFinish, &DaemonPresenceFinishParams{ActId: *begin.ActId, Evidence: evidence}, reply); rpcErr == nil ||
		!strings.Contains(rpcErr.Message, ErrDaemonPresenceActUnknown.Error()) {
		t.Fatalf("another session's second call: %+v, %v", reply, rpcErr)
	}
	act := world.heldAct(*begin.ActId)
	if act == nil {
		t.Fatal("another session's call ended the act")
	}
	close(world.session)
	<-act.ended
	<-act.done
	if rpcErr := world.callOn(t, world.session, DaemonMethodDevicesRevokeFinish, &DaemonPresenceFinishParams{ActId: *begin.ActId, Evidence: evidence}, reply); rpcErr == nil {
		t.Fatalf("a second call after the session ended: %+v", reply)
	}
	if posts := world.deltaApi.postsSoFar(); len(posts) != 0 {
		t.Fatalf("%d statements posted after the session ended", len(posts))
	}
}

// A later first call of the same plan supersedes a held act, which ends unsigned; the daemon holds at most
// Local.PresenceActCount acts and refuses a first call past it.
func TestTwoCallActSupersededAndBounded(t *testing.T) {
	world := newPresenceActTestWorld(t)
	world.addAppKey(t, bridge.SignedType_SIGNED_SIDECAR_REVOKE)
	plan := world.previewOther(t)
	first := world.beginRevoke(t, plan)
	firstAct := world.heldAct(*first.ActId)
	second := world.beginRevoke(t, plan)
	<-firstAct.done
	if world.heldAct(*first.ActId) != nil || world.heldAct(*second.ActId) == nil || world.heldCount() != 1 {
		t.Fatalf("the superseded act stands, or the new one does not: %d held", world.heldCount())
	}
	reply := &DaemonDevicesRevokeReply{}
	if rpcErr := world.appCall(t, DaemonMethodDevicesRevokeFinish, &DaemonPresenceFinishParams{ActId: *first.ActId, Evidence: world.appSign(t, first.Countersigned)}, reply); rpcErr == nil {
		t.Fatalf("the superseded act's second call: %+v", reply)
	}

	// the bound: each other device's plan holds one act
	world.daemon.settings.Local.PresenceActCount = 2
	thirdId := NewId()
	world.admit(thirdId, world.memberId, 9)
	preview := &DaemonDevicesPreviewReply{}
	if rpcErr := world.call(t, DaemonModeControl, DaemonMethodDevicesPreview,
		&DaemonDevicesPreviewParams{Device: thirdId.String(), Reason: DeviceRevokeLost}, false, preview); rpcErr != nil || preview.Plan == nil {
		t.Fatalf("the third device's plan: %+v, %v", preview, rpcErr)
	}
	world.beginRevoke(t, preview.Plan)
	fourthId := NewId()
	world.admit(fourthId, world.memberId, 10)
	if rpcErr := world.call(t, DaemonModeControl, DaemonMethodDevicesPreview,
		&DaemonDevicesPreviewParams{Device: fourthId.String(), Reason: DeviceRevokeLost}, false, preview); rpcErr != nil || preview.Plan == nil {
		t.Fatalf("the fourth device's plan: %+v, %v", preview, rpcErr)
	}
	begin := &DaemonPresenceBeginReply{}
	if rpcErr := world.appCall(t, DaemonMethodDevicesRevokeBegin, &DaemonDevicesRevokeParams{PlanId: preview.Plan.PlanId}, begin); rpcErr == nil ||
		!strings.Contains(rpcErr.Message, ErrDaemonPresenceActCount.Error()) {
		t.Fatalf("a first call past the bound: %+v, %v", begin, rpcErr)
	}
	if posts := world.deltaApi.postsSoFar(); len(posts) != 0 {
		t.Fatalf("%d statements posted", len(posts))
	}
}

// A first call of a plan this Sidecar never previewed is §5.6's refusal, answered with nothing held, and a second call
// of another family's act names nothing.
func TestTwoCallFirstCallRefusesAndFamiliesStayApart(t *testing.T) {
	world := newPresenceActTestWorld(t)
	world.addAppKey(t, bridge.SignedType_SIGNED_SIDECAR_REVOKE)
	stale := &DaemonPresenceBeginReply{}
	if rpcErr := world.appCall(t, DaemonMethodDevicesRevokeBegin, &DaemonDevicesRevokeParams{PlanId: NewId()}, stale); rpcErr != nil ||
		stale.Refusal == nil || stale.Refusal.Code != DeviceRevokeCodeStale || stale.ActId != nil {
		t.Fatalf("a plan never previewed: %+v, %v", stale, rpcErr)
	}
	if world.heldCount() != 0 {
		t.Fatal("a refused first call holds an act")
	}
	begin := world.beginRevoke(t, world.previewOther(t))
	reply := &DaemonApprovalsDecideReply{}
	if rpcErr := world.appCall(t, DaemonMethodApprovalsDecideFinish, &DaemonPresenceFinishParams{ActId: *begin.ActId, Evidence: world.appSign(t, begin.Countersigned)}, reply); rpcErr == nil ||
		!strings.Contains(rpcErr.Message, ErrDaemonPresenceActUnknown.Error()) {
		t.Fatalf("a decision's second call of a revocation's act: %+v, %v", reply, rpcErr)
	}
	if world.heldAct(*begin.ActId) == nil {
		t.Fatal("another family's call ended the act")
	}
}

// Decide by two calls: an admission's SidecarAdmit, covered, signs only with the app's evidence over the first call's
// bytes; a refused check (no evidence) cancels it and leaves the item open; and a deny, which signs nothing, answers
// no bytes and closes the item at its second call.
func TestDecideByTwoCalls(t *testing.T) {
	world := newPresenceActTestWorld(t)
	world.addAppKey(t, bridge.SignedType_SIGNED_SIDECAR_ADMIT)
	newDevice := NewId()
	approvalId, err := world.sidecar.OpenAdmission(&SidecarAdmissionRequest{SidecarId: newDevice, MemberId: world.memberId, IdentityPublicKey: bytes.Repeat([]byte{9}, bridge.SigningPublicKeySize)})
	if err != nil {
		t.Fatal(err)
	}
	beginDecide := func(decision string) *DaemonPresenceBeginReply {
		begin := &DaemonPresenceBeginReply{}
		if rpcErr := world.appCall(t, DaemonMethodApprovalsDecideBegin, &DaemonApprovalsDecideParams{ApprovalId: approvalId, Decision: decision}, begin); rpcErr != nil ||
			begin.Refusal != nil || begin.ActId == nil {
			t.Fatalf("the first call: %+v, %v", begin, rpcErr)
		}
		return begin
	}
	begin := beginDecide(SidecarDecisionApprove)
	if len(begin.Countersigned) == 0 || len(world.deltaApi.postsSoFar()) != 0 {
		t.Fatalf("the first call answered %d bytes and posted %d statements", len(begin.Countersigned), len(world.deltaApi.postsSoFar()))
	}
	cancelled := &DaemonApprovalsDecideReply{}
	if rpcErr := world.appCall(t, DaemonMethodApprovalsDecideFinish, &DaemonPresenceFinishParams{ActId: *begin.ActId}, cancelled); rpcErr != nil ||
		cancelled.Refusal == nil || cancelled.Refusal.Code != DeviceRevokeCodeCancelled {
		t.Fatalf("no evidence: %+v, %v", cancelled, rpcErr)
	}
	items, err := world.sidecar.PendingApprovals()
	if err != nil || !slices.ContainsFunc(items, func(item *SidecarApprovalItem) bool { return item.ApprovalId == approvalId }) {
		t.Fatalf("a cancelled admission closed its item: %+v %v", items, err)
	}

	begin = beginDecide(SidecarDecisionApprove)
	reply := &DaemonApprovalsDecideReply{}
	if rpcErr := world.appCall(t, DaemonMethodApprovalsDecideFinish, &DaemonPresenceFinishParams{ActId: *begin.ActId, Evidence: world.appSign(t, begin.Countersigned)}, reply); rpcErr != nil ||
		reply.Refusal != nil || reply.Pending {
		t.Fatalf("the admission: %+v, %v", reply, rpcErr)
	}
	posts := world.posted(t)
	if len(posts) != 1 || bridge.SignedType(posts[0].GetType()) != bridge.SignedType_SIGNED_SIDECAR_ADMIT {
		t.Fatalf("posted %d statements", len(posts))
	}
	if err := VerifyPresenceCountersignature(posts[0], bridge.SignedPurposeAuthority, world.authority.LiveKeys(world.selfId)[0]); err != nil ||
		!presenceActTestChallengeIs(posts[0].GetWebauthn(), begin.Countersigned) {
		t.Errorf("the admission's countersignature: %v", err)
	}
	admit := &protocol.SidecarAdmit{}
	postedBody(t, posts[0], admit)
	if !bytes.Equal(admit.GetSidecarId(), newDevice.Bytes()) {
		t.Errorf("the admission: %+v", admit)
	}

	// a deny of another admission signs nothing: no bytes, and the item closes at the second call
	otherApprovalId, err := world.sidecar.OpenAdmission(&SidecarAdmissionRequest{SidecarId: NewId(), MemberId: world.memberId, IdentityPublicKey: bytes.Repeat([]byte{8}, bridge.SigningPublicKeySize)})
	if err != nil {
		t.Fatal(err)
	}
	approvalId = otherApprovalId
	deny := beginDecide(SidecarDecisionDeny)
	if len(deny.Countersigned) != 0 {
		t.Fatal("a deny answered bytes to sign")
	}
	denied := &DaemonApprovalsDecideReply{}
	if rpcErr := world.appCall(t, DaemonMethodApprovalsDecideFinish, &DaemonPresenceFinishParams{ActId: *deny.ActId}, denied); rpcErr != nil || denied.Refusal != nil {
		t.Fatalf("the deny: %+v, %v", denied, rpcErr)
	}
	items, err = world.sidecar.PendingApprovals()
	if err != nil || slices.ContainsFunc(items, func(item *SidecarApprovalItem) bool { return item.ApprovalId == otherApprovalId }) {
		t.Fatalf("the denied item is open: %+v %v", items, err)
	}
	if posts := world.deltaApi.postsSoFar(); len(posts) != 1 {
		t.Errorf("%d statements posted, want the one admission", len(posts))
	}
}

// A cosign by two calls: devices.cosign.begin answers the act's bytes, and the second call's evidence becomes the
// cosign's countersignature.
func TestCosignByTwoCalls(t *testing.T) {
	world := newPresenceActTestWorld(t)
	world.addAppKey(t, bridge.SignedType_SIGNED_AUTHORITY_COSIGN)
	world.authority.edit(func() { world.authority.suspended[world.otherId] = true })
	proposalId := world.propose(world.otherId, NewId(), bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST, 0)
	params := &DaemonDevicesProposalParams{ProposalId: hex.EncodeToString(proposalId)}
	begin := &DaemonPresenceBeginReply{}
	if rpcErr := world.appCall(t, DaemonMethodDevicesCosignBegin, params, begin); rpcErr != nil || begin.ActId == nil || len(begin.Countersigned) == 0 {
		t.Fatalf("the first call: %+v, %v", begin, rpcErr)
	}
	if len(world.deltaApi.postsSoFar()) != 0 {
		t.Fatal("the first call posted")
	}
	reply := &DaemonDevicesCosignReply{}
	if rpcErr := world.appCall(t, DaemonMethodDevicesCosignFinish, &DaemonPresenceFinishParams{ActId: *begin.ActId, Evidence: world.appSign(t, begin.Countersigned)}, reply); rpcErr != nil ||
		reply.Refusal != nil || reply.Position == 0 {
		t.Fatalf("the second call: %+v, %v", reply, rpcErr)
	}
	posts := world.posted(t)
	if len(posts) != 1 || bridge.SignedType(posts[0].GetType()) != bridge.SignedType_SIGNED_AUTHORITY_COSIGN {
		t.Fatalf("posted %d statements", len(posts))
	}
	if err := VerifyPresenceCountersignature(posts[0], bridge.SignedPurposeAuthority, world.authority.LiveKeys(world.selfId)[0]); err != nil {
		t.Errorf("the cosign's countersignature: %v", err)
	}
	// a proposal that is not open refuses at the first call with nothing held
	unknown := &DaemonPresenceBeginReply{}
	if rpcErr := world.appCall(t, DaemonMethodDevicesCosignBegin, &DaemonDevicesProposalParams{ProposalId: hex.EncodeToString(countingBytes(0x77, 32))}, unknown); rpcErr == nil ||
		!strings.Contains(rpcErr.Message, ErrSidecarRevokeProposalUnknown.Error()) || world.heldCount() != 0 {
		t.Fatalf("an unknown proposal: %+v, %v", unknown, rpcErr)
	}
}

// The app's KeyRegister by three calls: the first answers the bytes the new key proves itself over, the second takes
// the proof and answers the act's bytes, none for a first key, which the log does not cover, and the third signs the
// KeyRegister carrying that proof. A second key, covered by the app's live one, carries its countersignature. A proof
// that does not verify, and a call out of order, sign nothing.
func TestAppKeyRegisterByThreeCalls(t *testing.T) {
	for _, alg := range []bridge.KeyAlg{bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256, bridge.KeyAlg_KEY_ALG_WEBAUTHN_RS256} {
		t.Log(testPresenceProfileName(alg))
		testAppKeyRegisterByThreeCalls(t, alg)
	}
}

// TestAppKeyRegisterByThreeCalls with keys of one algorithm.
func testAppKeyRegisterByThreeCalls(t *testing.T, alg bridge.KeyAlg) {
	algName := testPresenceProfileName(alg)
	world := newPresenceActTestWorld(t)
	world.authority.edit(func() { world.authority.covered[bridge.SignedType_SIGNED_KEY_REGISTER] = true })
	app := newTestPresenceProvider(t, alg)
	register := func(handle *PresenceKeyHandle, prove func(message []byte) []byte, countersign func(message []byte) []byte) (*DaemonKeysPresenceReply, *DaemonPresenceBeginReply) {
		t.Helper()
		begin := &DaemonKeysPresenceBeginReply{}
		if rpcErr := world.appCall(t, DaemonMethodKeysPresenceBegin, &DaemonKeysPresenceBeginParams{
			KeyId: handle.KeyId, Alg: algName, PublicKey: handle.PublicKey,
		}, begin); rpcErr != nil || begin.ActId == nil || len(begin.Proof) == 0 {
			t.Fatalf("the first call: %+v, %v", begin, rpcErr)
		}
		proved := &DaemonPresenceBeginReply{}
		if rpcErr := world.appCall(t, DaemonMethodKeysPresenceProve, &DaemonPresenceFinishParams{ActId: *begin.ActId, Evidence: prove(begin.Proof)}, proved); rpcErr != nil {
			t.Fatalf("the second call: %v", rpcErr)
		}
		if proved.Refusal != nil {
			return nil, proved
		}
		reply := &DaemonKeysPresenceReply{}
		if rpcErr := world.appCall(t, DaemonMethodKeysPresenceFinish, &DaemonPresenceFinishParams{ActId: *begin.ActId, Evidence: countersign(proved.Countersigned)}, reply); rpcErr != nil {
			t.Fatalf("the third call: %v", rpcErr)
		}
		return reply, proved
	}
	assertWith := func(keyId []byte) func(message []byte) []byte {
		return func(message []byte) []byte {
			if len(message) == 0 {
				return nil
			}
			evidence, err := app.Assert(t.Context(), keyId, message)
			if err != nil {
				t.Fatal(err)
			}
			encoded, _ := proto.Marshal(evidence)
			return encoded
		}
	}

	// a first key: proved, uncovered, signed at the third call
	first, err := app.Register(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	reply, proved := register(first, assertWith(first.KeyId), assertWith(first.KeyId))
	if len(proved.Countersigned) != 0 || reply.Refusal != nil || reply.Position == 0 || !bytes.Equal(reply.KeyId, first.KeyId) {
		t.Fatalf("the first key: %+v, %+v", proved, reply)
	}
	posts := world.posted(t)
	if len(posts) != 1 || bridge.SignedType(posts[0].GetType()) != bridge.SignedType_SIGNED_KEY_REGISTER || posts[0].GetWebauthn() != nil {
		t.Fatalf("posted %d statements", len(posts))
	}
	registered := &protocol.KeyRegister{}
	postedBody(t, posts[0], registered)
	if err := VerifyPresenceRegistration(registered, posts[0]); err != nil || !bytes.Equal(registered.GetKeyId(), first.KeyId) {
		t.Fatalf("the KeyRegister's proof: %v", err)
	}
	// the key is live now: the app's second key is covered, and the first one countersigns it
	world.authority.edit(func() {
		world.authority.liveKeys = append(world.authority.liveKeys, app.row(first.KeyId, world.memberId, world.selfId))
	})
	second, err := app.Register(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	reply, proved = register(second, assertWith(second.KeyId), assertWith(first.KeyId))
	if len(proved.Countersigned) == 0 || reply.Refusal != nil || reply.Position == 0 {
		t.Fatalf("the second key: %+v, %+v", proved, reply)
	}
	posts = world.posted(t)
	if len(posts) != 2 || VerifyPresenceCountersignature(posts[1], bridge.SignedPurposeAuthority, app.row(first.KeyId, world.memberId, world.selfId)) != nil {
		t.Fatalf("the second key's countersignature: %d posts", len(posts))
	}

	// a proof by another key cancels at the second call; nothing posted
	third, err := app.Register(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, refused := register(third, assertWith(first.KeyId), assertWith(first.KeyId)); refused.Refusal == nil || refused.Refusal.Code != DeviceRevokeCodeCancelled {
		t.Fatalf("a proof by another key: %+v", refused)
	}
	// the third call before the second spends the act
	begin := &DaemonKeysPresenceBeginReply{}
	if rpcErr := world.appCall(t, DaemonMethodKeysPresenceBegin, &DaemonKeysPresenceBeginParams{
		KeyId: third.KeyId, Alg: algName, PublicKey: third.PublicKey,
	}, begin); rpcErr != nil || begin.ActId == nil {
		t.Fatalf("the first call: %+v, %v", begin, rpcErr)
	}
	outOfOrder := &DaemonKeysPresenceReply{}
	if rpcErr := world.appCall(t, DaemonMethodKeysPresenceFinish, &DaemonPresenceFinishParams{ActId: *begin.ActId}, outOfOrder); rpcErr == nil ||
		!strings.Contains(rpcErr.Message, ErrDaemonPresenceActStage.Error()) {
		t.Fatalf("the third call first: %+v, %v", outOfOrder, rpcErr)
	}
	if world.heldAct(*begin.ActId) != nil {
		t.Fatal("an act out of order stands")
	}
	if posts := world.deltaApi.postsSoFar(); len(posts) != 2 {
		t.Fatalf("%d statements posted, want the two keys", len(posts))
	}
	// an algorithm no profile names refuses at the first call
	if rpcErr := world.appCall(t, DaemonMethodKeysPresenceBegin, &DaemonKeysPresenceBeginParams{
		KeyId: third.KeyId, Alg: "rsa", PublicKey: third.PublicKey,
	}, begin); rpcErr == nil {
		t.Fatal("an algorithm no profile names began an act")
	}
}

// The daemon's close ends every held act unsigned.
func TestTwoCallActsEndWithTheDaemon(t *testing.T) {
	world := newPresenceActTestWorld(t)
	world.addAppKey(t, bridge.SignedType_SIGNED_SIDECAR_REVOKE)
	begin := world.beginRevoke(t, world.previewOther(t))
	act := world.heldAct(*begin.ActId)
	world.daemon.cancel()
	<-act.ended
	<-act.done
	if world.heldCount() != 0 || len(world.deltaApi.postsSoFar()) != 0 {
		t.Fatalf("after the daemon closed: %d held, %d posted", world.heldCount(), len(world.deltaApi.postsSoFar()))
	}
	if revokeCode(act.err) != DeviceRevokeCodeCancelled {
		t.Errorf("the act's run answered %v", act.err)
	}
}

// The daemon host's own authenticator in the host-key tests (owner decision 290): the fake one, its keys from seeds of
// their own so none is a key an app's fake authenticator makes, and each assertion, where the test asks, sending asked
// the request bound its context carries, nil for none, then waiting for release, or for its context's end where it is
// cancellable, as a platform prompt its caller dismisses is, which ended then answers.
type presenceActTestHostProvider struct {
	*testPresenceProvider
	// nil: assertions answer at once
	asked       chan *daemonRequestBound
	release     chan struct{}
	cancellable bool
	ended       chan error
}

func newPresenceActTestHostProvider(t *testing.T) *presenceActTestHostProvider {
	return &presenceActTestHostProvider{testPresenceProvider: newTestPresenceProvider(t, bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)}
}

// Holds each assertion until release closes; cancellable ends it with its context too.
func (self *presenceActTestHostProvider) holdAssertions(cancellable bool) {
	self.asked = make(chan *daemonRequestBound, 1)
	self.release = make(chan struct{})
	self.cancellable = cancellable
	self.ended = make(chan error, 1)
}

func (self *presenceActTestHostProvider) Register(ctx context.Context) (*PresenceKeyHandle, error) {
	inner := self.testPresenceProvider
	inner.stateLock.Lock()
	defer inner.stateLock.Unlock()
	inner.registerCount += 1
	key := newTestPresenceKey(inner.t, fmt.Sprintf("host key %d", inner.registerCount), inner.alg)
	inner.keyIdKeys[hex.EncodeToString(key.keyId)] = key
	return &PresenceKeyHandle{KeyId: bytes.Clone(key.keyId), Alg: key.alg, PublicKey: bytes.Clone(key.publicKey)}, nil
}

func (self *presenceActTestHostProvider) Assert(ctx context.Context, keyId []byte, message []byte) (*bridge.WebAuthnEvidence, error) {
	if self.asked != nil {
		self.asked <- daemonRequestBoundOf(ctx)
		if self.cancellable {
			select {
			case <-self.release:
			case <-ctx.Done():
				self.ended <- ctx.Err()
				return nil, ctx.Err()
			}
		} else {
			<-self.release
		}
	}
	return self.testPresenceProvider.Assert(ctx, keyId, message)
}

// What the host's authenticator answers in place of an assertion, nil to assert.
func (self *presenceActTestHostProvider) refuseWith(err error) {
	self.testPresenceProvider.stateLock.Lock()
	defer self.testPresenceProvider.stateLock.Unlock()
	self.testPresenceProvider.refuse = err
}

// How many assertions the host's authenticator made or refused.
func (self *presenceActTestHostProvider) assertCount() int {
	_, asserts := self.counts()
	return asserts
}

// A live presence key of this sidecar's on the daemon host's own authenticator, set as the daemon's, with types
// covered: the authenticator and the key's row.
func (self *presenceActTestWorld) addHostKey(t *testing.T, signedTypes ...bridge.SignedType) (*presenceActTestHostProvider, *bridge.KeyRow) {
	t.Helper()
	host := newPresenceActTestHostProvider(t)
	handle, err := host.Register(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	row := host.row(handle.KeyId, self.memberId, self.selfId)
	self.authority.edit(func() {
		self.authority.liveKeys = append(self.authority.liveKeys, row)
		for _, signedType := range signedTypes {
			self.authority.covered[signedType] = true
		}
	})
	self.daemon.SetPresenceProvider(host)
	return host, row
}

// The app's live key's row.
func (self *presenceActTestWorld) appRow() *bridge.KeyRow {
	return self.app.row(self.appKeyId, self.memberId, self.selfId)
}

// One confirmed control call on the app's session as a session runs it, under the daemon's request bound on the
// test's clock, dispatched on a goroutine of its own: its response comes on the channel.
func (self *presenceActTestWorld) boundedCall(t *testing.T, method string, params any) <-chan *daemonRpcResponse {
	t.Helper()
	encoded, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	line, err := json.Marshal(&daemonRpcRequest{JsonRpc: "2.0", Id: json.RawMessage("1"), Method: method, Params: encoded, UrConfirmed: true})
	if err != nil {
		t.Fatal(err)
	}
	session := &daemonSession{hello: &DaemonHello{UrLocal: 1, Mode: DaemonModeControl, Version: "synthetic-version", PeerPid: int64(os.Getpid())}, done: self.session}
	answered := make(chan *daemonRpcResponse, 1)
	go func() {
		answered <- self.daemon.dispatch(line, session, self.daemon.runBounded)
	}()
	return answered
}

// A response's revocation reply.
func presenceActTestRevokeReply(t *testing.T, response *daemonRpcResponse) *DaemonDevicesRevokeReply {
	t.Helper()
	if response.Error != nil {
		t.Fatalf("the call: %v", response.Error)
	}
	reply := &DaemonDevicesRevokeReply{}
	if err := json.Unmarshal(response.Result, reply); err != nil {
		t.Fatal(err)
	}
	return reply
}

// The statements posted so far, each countersigned by key over one act of their count.
func presenceActTestCountersignedBy(t *testing.T, posts []*bridge.Signed, key *bridge.KeyRow) {
	t.Helper()
	for index, signed := range posts {
		if signed.GetWebauthn() == nil || signed.GetWebauthn().GetActSize() != uint32(len(posts)) {
			t.Fatalf("statement %d carries no countersignature of the act", index)
		}
		if err := VerifyPresenceCountersignature(signed, bridge.SignedPurposeAuthority, key); err != nil {
			t.Errorf("statement %d's countersignature: %v", index, err)
		}
	}
}

// QD-897's host case (owner decision 290): where the only live presence key is one the daemon host's own
// authenticator holds, devices.revoke.begin answers no bytes, asking nothing of the person and signing nothing, and
// devices.revoke.finish, with no app signature, runs the daemon's presence prompt once over the act's bytes, each
// statement then carrying the host key's countersignature, the selected key's KeyRevoke among them.
func TestHostKeyRevokesByTwoCalls(t *testing.T) {
	world := newPresenceActTestWorld(t)
	host, hostRow := world.addHostKey(t, bridge.SignedType_SIGNED_SIDECAR_REVOKE, bridge.SignedType_SIGNED_KEY_REVOKE)
	otherKeyId := countingBytes(0x40, 32)
	world.authority.edit(func() {
		world.authority.keys[world.otherId] = []*bridge.KeyRow{{KeyId: otherKeyId, Purpose: bridge.KeyPurpose_KEY_PURPOSE_PRESENCE, Signer: world.otherId.Bytes(), At: 8}}
	})
	plan := world.previewOther(t)
	if !plan.Presence {
		t.Fatalf("the plan sets no Presence: %+v", plan)
	}
	begin := world.beginRevoke(t, plan, otherKeyId)
	if len(begin.Countersigned) != 0 {
		t.Fatal("the first call answered bytes for the app to sign where the host's authenticator holds every live key")
	}
	if host.assertCount() != 0 || len(world.deltaApi.postsSoFar()) != 0 {
		t.Fatalf("the first call asked the host %d times and posted %d statements", host.assertCount(), len(world.deltaApi.postsSoFar()))
	}
	if world.heldAct(*begin.ActId) == nil {
		t.Fatal("no act waits for the second call")
	}

	reply := &DaemonDevicesRevokeReply{}
	if rpcErr := world.appCall(t, DaemonMethodDevicesRevokeFinish, &DaemonPresenceFinishParams{ActId: *begin.ActId}, reply); rpcErr != nil ||
		reply.Refusal != nil || reply.Position == 0 {
		t.Fatalf("the second call: %+v, %v", reply, rpcErr)
	}
	if host.assertCount() != 1 {
		t.Errorf("the act ran %d host prompts, want one", host.assertCount())
	}
	if len(reply.RevokedKeyIds) != 1 || reply.RevokedKeyIds[0] != hex.EncodeToString(otherKeyId) {
		t.Errorf("the keys revoked: %v", reply.RevokedKeyIds)
	}
	posts := world.posted(t)
	if len(posts) != 2 || bridge.SignedType(posts[0].GetType()) != bridge.SignedType_SIGNED_SIDECAR_REVOKE ||
		bridge.SignedType(posts[1].GetType()) != bridge.SignedType_SIGNED_KEY_REVOKE {
		t.Fatalf("posted %d statements", len(posts))
	}
	presenceActTestCountersignedBy(t, posts, hostRow)
	if world.heldCount() != 0 {
		t.Errorf("%d acts held after the second call", world.heldCount())
	}
}

// approvals.decide by the two calls under a host-held live key: an admission's SidecarAdmit answers no bytes at the
// first call and signs at the second under the daemon's prompt.
func TestHostKeyDecidesByTwoCalls(t *testing.T) {
	world := newPresenceActTestWorld(t)
	host, hostRow := world.addHostKey(t, bridge.SignedType_SIGNED_SIDECAR_ADMIT)
	newDevice := NewId()
	approvalId, err := world.sidecar.OpenAdmission(&SidecarAdmissionRequest{SidecarId: newDevice, MemberId: world.memberId, IdentityPublicKey: bytes.Repeat([]byte{9}, bridge.SigningPublicKeySize)})
	if err != nil {
		t.Fatal(err)
	}
	begin := &DaemonPresenceBeginReply{}
	if rpcErr := world.appCall(t, DaemonMethodApprovalsDecideBegin, &DaemonApprovalsDecideParams{ApprovalId: approvalId, Decision: SidecarDecisionApprove}, begin); rpcErr != nil ||
		begin.Refusal != nil || begin.ActId == nil || len(begin.Countersigned) != 0 {
		t.Fatalf("the first call: %+v, %v", begin, rpcErr)
	}
	if host.assertCount() != 0 || len(world.deltaApi.postsSoFar()) != 0 {
		t.Fatal("the first call asked the host or posted")
	}
	reply := &DaemonApprovalsDecideReply{}
	if rpcErr := world.appCall(t, DaemonMethodApprovalsDecideFinish, &DaemonPresenceFinishParams{ActId: *begin.ActId}, reply); rpcErr != nil ||
		reply.Refusal != nil || reply.Pending {
		t.Fatalf("the admission: %+v, %v", reply, rpcErr)
	}
	posts := world.posted(t)
	if len(posts) != 1 || bridge.SignedType(posts[0].GetType()) != bridge.SignedType_SIGNED_SIDECAR_ADMIT || host.assertCount() != 1 {
		t.Fatalf("posted %d statements after %d host prompts", len(posts), host.assertCount())
	}
	presenceActTestCountersignedBy(t, posts, hostRow)
	admit := &protocol.SidecarAdmit{}
	postedBody(t, posts[0], admit)
	if !bytes.Equal(admit.GetSidecarId(), newDevice.Bytes()) {
		t.Errorf("the admission: %+v", admit)
	}
}

// An app-held live key keeps the app's path whatever the host holds: where the host has an authenticator but the only
// live key is the app's, and where a host key and an app key are both live, the first call answers the act's bytes,
// the second signs with the app's evidence alone, and the host is never asked.
func TestAppKeyKeepsTheAppsPath(t *testing.T) {
	for _, hostKeyLive := range []bool{false, true} {
		world := newPresenceActTestWorld(t)
		world.addAppKey(t, bridge.SignedType_SIGNED_SIDECAR_REVOKE)
		host := newPresenceActTestHostProvider(t)
		if hostKeyLive {
			host, _ = world.addHostKey(t)
		} else {
			// a key the host holds, none of this sidecar's live ones
			if _, err := host.Register(t.Context()); err != nil {
				t.Fatal(err)
			}
			world.daemon.SetPresenceProvider(host)
		}
		begin := world.beginRevoke(t, world.previewOther(t))
		if len(begin.Countersigned) == 0 {
			t.Fatalf("host key live %t: the first call answered no bytes for the app's live key", hostKeyLive)
		}
		reply := &DaemonDevicesRevokeReply{}
		if rpcErr := world.appCall(t, DaemonMethodDevicesRevokeFinish, &DaemonPresenceFinishParams{ActId: *begin.ActId, Evidence: world.appSign(t, begin.Countersigned)}, reply); rpcErr != nil ||
			reply.Refusal != nil || reply.Position == 0 {
			t.Fatalf("host key live %t: the second call: %+v, %v", hostKeyLive, reply, rpcErr)
		}
		posts := world.posted(t)
		if len(posts) != 1 {
			t.Fatalf("host key live %t: posted %d statements", hostKeyLive, len(posts))
		}
		presenceActTestCountersignedBy(t, posts, world.appRow())
		if !presenceActTestChallengeIs(posts[0].GetWebauthn(), begin.Countersigned) {
			t.Errorf("host key live %t: the countersignature is over other bytes than the first call's", hostKeyLive)
		}
		if host.assertCount() != 0 {
			t.Errorf("host key live %t: the host was asked %d times on the app's path", hostKeyLive, host.assertCount())
		}
	}
}

// The app's own KeyRegister beside a host-held live key: the first call answers the bytes the app's new key proves
// itself over, the second takes that proof and answers no bytes, and the third, with no app signature, signs under the
// daemon's prompt: the KeyRegister carries the new key's proof and the host key's countersignature.
func TestAppRegistersItsKeyBesideAHostKey(t *testing.T) {
	world := newPresenceActTestWorld(t)
	host, hostRow := world.addHostKey(t, bridge.SignedType_SIGNED_KEY_REGISTER)
	app := newTestPresenceProvider(t, bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
	handle, err := app.Register(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if host.Holds(handle.KeyId) {
		t.Fatal("the host holds the app's new key")
	}
	begin := &DaemonKeysPresenceBeginReply{}
	if rpcErr := world.appCall(t, DaemonMethodKeysPresenceBegin, &DaemonKeysPresenceBeginParams{
		KeyId: handle.KeyId, Alg: DaemonPresenceAlgWebAuthnEs256, PublicKey: handle.PublicKey,
	}, begin); rpcErr != nil || begin.ActId == nil || len(begin.Proof) == 0 {
		t.Fatalf("the first call: %+v, %v", begin, rpcErr)
	}
	proof, err := app.Assert(t.Context(), handle.KeyId, begin.Proof)
	if err != nil {
		t.Fatal(err)
	}
	encodedProof, err := proto.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	proved := &DaemonPresenceBeginReply{}
	if rpcErr := world.appCall(t, DaemonMethodKeysPresenceProve, &DaemonPresenceFinishParams{ActId: *begin.ActId, Evidence: encodedProof}, proved); rpcErr != nil ||
		proved.Refusal != nil || proved.ActId == nil || len(proved.Countersigned) != 0 {
		t.Fatalf("the second call: %+v, %v", proved, rpcErr)
	}
	if host.assertCount() != 0 || len(world.deltaApi.postsSoFar()) != 0 {
		t.Fatal("the second call asked the host or posted")
	}
	reply := &DaemonKeysPresenceReply{}
	if rpcErr := world.appCall(t, DaemonMethodKeysPresenceFinish, &DaemonPresenceFinishParams{ActId: *begin.ActId}, reply); rpcErr != nil ||
		reply.Refusal != nil || reply.Position == 0 || !bytes.Equal(reply.KeyId, handle.KeyId) {
		t.Fatalf("the third call: %+v, %v", reply, rpcErr)
	}
	posts := world.posted(t)
	if len(posts) != 1 || bridge.SignedType(posts[0].GetType()) != bridge.SignedType_SIGNED_KEY_REGISTER || host.assertCount() != 1 {
		t.Fatalf("posted %d statements after %d host prompts", len(posts), host.assertCount())
	}
	registered := &protocol.KeyRegister{}
	postedBody(t, posts[0], registered)
	if err := VerifyPresenceRegistration(registered, posts[0]); err != nil || !bytes.Equal(registered.GetKeyId(), handle.KeyId) {
		t.Fatalf("the KeyRegister's proof by the app's new key: %v", err)
	}
	presenceActTestCountersignedBy(t, posts, hostRow)
}

// A declined host prompt signs nothing: a revocation, a decision and the app's own KeyRegister each answer
// REVOKE_CANCELLED at their last call, nothing posted, the act spent and the decision's item still open; the plan
// stands, and the person's yes at the next prompt signs it.
func TestDeclinedHostPromptSignsNothing(t *testing.T) {
	world := newPresenceActTestWorld(t)
	host, hostRow := world.addHostKey(t, bridge.SignedType_SIGNED_SIDECAR_REVOKE, bridge.SignedType_SIGNED_SIDECAR_ADMIT, bridge.SignedType_SIGNED_KEY_REGISTER)
	host.refuseWith(errors.New("the person declined"))

	plan := world.previewOther(t)
	begin := world.beginRevoke(t, plan)
	reply := &DaemonDevicesRevokeReply{}
	if rpcErr := world.appCall(t, DaemonMethodDevicesRevokeFinish, &DaemonPresenceFinishParams{ActId: *begin.ActId}, reply); rpcErr != nil ||
		reply.Refusal == nil || reply.Refusal.Code != DeviceRevokeCodeCancelled {
		t.Fatalf("a declined revocation: %+v, %v", reply, rpcErr)
	}
	if rpcErr := world.appCall(t, DaemonMethodDevicesRevokeFinish, &DaemonPresenceFinishParams{ActId: *begin.ActId}, reply); rpcErr == nil ||
		!strings.Contains(rpcErr.Message, ErrDaemonPresenceActUnknown.Error()) {
		t.Fatalf("a second answer of a declined act: %v", rpcErr)
	}

	approvalId, err := world.sidecar.OpenAdmission(&SidecarAdmissionRequest{SidecarId: NewId(), MemberId: world.memberId, IdentityPublicKey: bytes.Repeat([]byte{9}, bridge.SigningPublicKeySize)})
	if err != nil {
		t.Fatal(err)
	}
	decide := &DaemonPresenceBeginReply{}
	if rpcErr := world.appCall(t, DaemonMethodApprovalsDecideBegin, &DaemonApprovalsDecideParams{ApprovalId: approvalId, Decision: SidecarDecisionApprove}, decide); rpcErr != nil ||
		decide.ActId == nil || len(decide.Countersigned) != 0 {
		t.Fatalf("the decision's first call: %+v, %v", decide, rpcErr)
	}
	decided := &DaemonApprovalsDecideReply{}
	if rpcErr := world.appCall(t, DaemonMethodApprovalsDecideFinish, &DaemonPresenceFinishParams{ActId: *decide.ActId}, decided); rpcErr != nil ||
		decided.Refusal == nil || decided.Refusal.Code != DeviceRevokeCodeCancelled {
		t.Fatalf("a declined decision: %+v, %v", decided, rpcErr)
	}
	items, err := world.sidecar.PendingApprovals()
	if err != nil || !slices.ContainsFunc(items, func(item *SidecarApprovalItem) bool { return item.ApprovalId == approvalId }) {
		t.Fatalf("a declined admission closed its item: %+v %v", items, err)
	}

	app := newTestPresenceProvider(t, bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
	handle, err := app.Register(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	keyBegin := &DaemonKeysPresenceBeginReply{}
	if rpcErr := world.appCall(t, DaemonMethodKeysPresenceBegin, &DaemonKeysPresenceBeginParams{
		KeyId: handle.KeyId, Alg: DaemonPresenceAlgWebAuthnEs256, PublicKey: handle.PublicKey,
	}, keyBegin); rpcErr != nil || keyBegin.ActId == nil {
		t.Fatalf("the key's first call: %+v, %v", keyBegin, rpcErr)
	}
	proof, err := app.Assert(t.Context(), handle.KeyId, keyBegin.Proof)
	if err != nil {
		t.Fatal(err)
	}
	encodedProof, _ := proto.Marshal(proof)
	proved := &DaemonPresenceBeginReply{}
	if rpcErr := world.appCall(t, DaemonMethodKeysPresenceProve, &DaemonPresenceFinishParams{ActId: *keyBegin.ActId, Evidence: encodedProof}, proved); rpcErr != nil ||
		proved.Refusal != nil || len(proved.Countersigned) != 0 {
		t.Fatalf("the key's second call: %+v, %v", proved, rpcErr)
	}
	registered := &DaemonKeysPresenceReply{}
	if rpcErr := world.appCall(t, DaemonMethodKeysPresenceFinish, &DaemonPresenceFinishParams{ActId: *keyBegin.ActId}, registered); rpcErr != nil ||
		registered.Refusal == nil || registered.Refusal.Code != DeviceRevokeCodeCancelled {
		t.Fatalf("a declined KeyRegister: %+v, %v", registered, rpcErr)
	}
	if posts := world.deltaApi.postsSoFar(); len(posts) != 0 {
		t.Fatalf("%d statements posted under declined prompts", len(posts))
	}
	if host.assertCount() != 3 {
		t.Errorf("%d host prompts, want one an act", host.assertCount())
	}

	// the plan stands for the person's next try, and a yes signs it
	host.refuseWith(nil)
	begin = world.beginRevoke(t, plan)
	signed := &DaemonDevicesRevokeReply{}
	if rpcErr := world.appCall(t, DaemonMethodDevicesRevokeFinish, &DaemonPresenceFinishParams{ActId: *begin.ActId}, signed); rpcErr != nil ||
		signed.Refusal != nil || signed.Position == 0 {
		t.Fatalf("the next try: %+v, %v", signed, rpcErr)
	}
	presenceActTestCountersignedBy(t, world.posted(t), hostRow)
}

// QD-518: the person's wait at the host's prompt is outside the second call's request bound. The prompt asks under
// that call's bound, which stands still while it is held past twice the bound on the daemon's clock; the call, run as a
// session runs it, neither times out nor ends its act, and answers the revocation once the person says yes.
func TestHostPromptWaitsOutsideTheRequestBound(t *testing.T) {
	world := newPresenceActTestWorld(t)
	host, hostRow := world.addHostKey(t, bridge.SignedType_SIGNED_SIDECAR_REVOKE)
	host.holdAssertions(false)
	begin := world.beginRevoke(t, world.previewOther(t))
	answered := world.boundedCall(t, DaemonMethodDevicesRevokeFinish, &DaemonPresenceFinishParams{ActId: *begin.ActId})
	bound := <-host.asked
	if bound == nil {
		t.Fatal("the host's prompt asks under no request's bound")
	}
	world.clock.advance(2 * world.daemon.settings.Local.RequestTimeout)
	expired := func() bool {
		bound.stateLock.Lock()
		defer bound.stateLock.Unlock()
		return bound.done
	}()
	if expired {
		t.Fatal("the second call's bound ran out while the person was asked")
	}
	close(host.release)
	reply := presenceActTestRevokeReply(t, <-answered)
	if reply.Refusal != nil || reply.Position == 0 {
		t.Fatalf("the second call: %+v", reply)
	}
	posts := world.posted(t)
	if len(posts) != 1 {
		t.Fatalf("posted %d statements", len(posts))
	}
	presenceActTestCountersignedBy(t, posts, hostRow)
}

// An act that ends while the host's prompt asks the person signs nothing: the app's session ends mid-prompt, and the
// prompt ends with the act where the authenticator honours that; where it answers yes all the same, nothing is signed
// either. The second call answers REVOKE_CANCELLED.
func TestHostPromptEndsWithItsSession(t *testing.T) {
	for _, cancellable := range []bool{true, false} {
		world := newPresenceActTestWorld(t)
		host, _ := world.addHostKey(t, bridge.SignedType_SIGNED_SIDECAR_REVOKE)
		host.holdAssertions(cancellable)
		begin := world.beginRevoke(t, world.previewOther(t))
		act := world.heldAct(*begin.ActId)
		answered := world.boundedCall(t, DaemonMethodDevicesRevokeFinish, &DaemonPresenceFinishParams{ActId: *begin.ActId})
		<-host.asked
		close(world.session)
		<-act.ended
		if cancellable {
			if err := <-host.ended; !errors.Is(err, context.Canceled) {
				t.Errorf("the prompt ended by %v, not with its act", err)
			}
		} else {
			// the person says yes after the act ended
			close(host.release)
		}
		reply := presenceActTestRevokeReply(t, <-answered)
		if reply.Refusal == nil || reply.Refusal.Code != DeviceRevokeCodeCancelled {
			t.Fatalf("cancellable %t: the second call after its session ended: %+v", cancellable, reply)
		}
		<-act.done
		if revokeCode(act.err) != DeviceRevokeCodeCancelled {
			t.Errorf("cancellable %t: the act's run answered %v", cancellable, act.err)
		}
		if posts := world.deltaApi.postsSoFar(); len(posts) != 0 {
			t.Fatalf("cancellable %t: %d statements posted by an act that ended mid-prompt", cancellable, len(posts))
		}
	}
}

// A cosign by the two calls under a host-held live key: devices.cosign.begin answers no bytes, and the second call
// signs the AuthorityCosign under the daemon's prompt, carrying the host key's countersignature.
func TestHostKeyCosignsByTwoCalls(t *testing.T) {
	world := newPresenceActTestWorld(t)
	host, hostRow := world.addHostKey(t, bridge.SignedType_SIGNED_AUTHORITY_COSIGN)
	world.authority.edit(func() { world.authority.suspended[world.otherId] = true })
	proposalId := world.propose(world.otherId, NewId(), bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST, 0)
	begin := &DaemonPresenceBeginReply{}
	if rpcErr := world.appCall(t, DaemonMethodDevicesCosignBegin, &DaemonDevicesProposalParams{ProposalId: hex.EncodeToString(proposalId)}, begin); rpcErr != nil ||
		begin.ActId == nil || len(begin.Countersigned) != 0 {
		t.Fatalf("the first call: %+v, %v", begin, rpcErr)
	}
	if host.assertCount() != 0 || len(world.deltaApi.postsSoFar()) != 0 {
		t.Fatal("the first call asked the host or posted")
	}
	reply := &DaemonDevicesCosignReply{}
	if rpcErr := world.appCall(t, DaemonMethodDevicesCosignFinish, &DaemonPresenceFinishParams{ActId: *begin.ActId}, reply); rpcErr != nil ||
		reply.Refusal != nil || reply.Position == 0 {
		t.Fatalf("the second call: %+v, %v", reply, rpcErr)
	}
	posts := world.posted(t)
	if len(posts) != 1 || bridge.SignedType(posts[0].GetType()) != bridge.SignedType_SIGNED_AUTHORITY_COSIGN || host.assertCount() != 1 {
		t.Fatalf("posted %d statements after %d host prompts", len(posts), host.assertCount())
	}
	presenceActTestCountersignedBy(t, posts, hostRow)
}

// An app that decides a cleanup by the daemon's two calls reads which revocations wait for another admin, and in words what
// was done: a plain "done" let the person believe that the Workers were revoked.
func TestCleanupDecidedByTwoCallsTellsWhatWaits(t *testing.T) {
	cleanup, _, workerB, item := newTestCleanupProposalWorld(t)
	daemon := newDispatchTestDaemon(t)
	// as every device a daemon hosts: without its network it keeps no runs, and the guard takes each caller for an agent's
	networkId := cleanup.sidecar.currentIdentity().NetworkId
	cleanup.sidecar.instance, _ = newIdentityTestSecrets(t, networkId)
	cleanup.sidecar.networkId = &networkId
	if err := daemon.AddSidecar(networkId, cleanup.sidecar); err != nil {
		t.Fatal(err)
	}
	for _, method := range DaemonApprovalsMethods(daemon) {
		if err := daemon.RegisterMethod(method); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(daemon.cancel)
	world := &presenceActTestWorld{devicesTestWorld: &devicesTestWorld{daemon: daemon}, session: make(chan struct{})}
	// the revoke signs the list its device showed last
	if _, err := cleanup.sidecar.PreviewCleanup(t.Context(), item.ApprovalId); err != nil {
		t.Fatal(err)
	}
	begin := &DaemonPresenceBeginReply{}
	if rpcErr := world.appCall(t, DaemonMethodApprovalsDecideBegin, &DaemonApprovalsDecideParams{ApprovalId: item.ApprovalId, Decision: SidecarDecisionRevoke}, begin); rpcErr != nil ||
		begin.Refusal != nil || begin.ActId == nil {
		t.Fatalf("the first call: %+v, %v", begin, rpcErr)
	}
	reply := &DaemonApprovalsDecideReply{}
	if rpcErr := world.appCall(t, DaemonMethodApprovalsDecideFinish, &DaemonPresenceFinishParams{ActId: *begin.ActId}, reply); rpcErr != nil || reply.Refusal != nil {
		t.Fatalf("the second call: %+v, %v", reply, rpcErr)
	}
	if len(reply.ProposalIds) != 2 || !strings.HasPrefix(reply.Text, "No page Worker is revoked yet. 2 page Workers wait for another Owner's or Admin's signature") {
		t.Fatalf("the app reads %q with the proposals %v", reply.Text, reply.ProposalIds)
	}
	cleanup.catchUp()
	if !cleanup.admitted(workerB) {
		t.Fatal("a proposal short of k revoked the Worker")
	}
}

// The second call of a cleanup's revoke answers what others must still sign, with a post's answer lost too, and any
// other decision answers as before.
func TestDaemonDecideAnswersWhatACleanupLeavesWaiting(t *testing.T) {
	workerId := NewId()
	revocation := &SidecarCleanupRevocation{Revoked: []Id{NewId(), workerId}, Proposals: map[Id][]byte{workerId: {0xab}}, NotAfter: time.Unix(1800000000, 0)}
	for _, err := range []error{nil, fmt.Errorf("%w: lost", ErrSidecarActPending)} {
		reply, replyErr := newDaemonApprovalsDecideReply(revocation, err)
		if replyErr != nil || reply.Pending != (err != nil) || !slices.Equal(reply.ProposalIds, []string{"ab"}) || reply.Text != revocation.Text() || reply.Text == "" {
			t.Errorf("after %v: %+v %v", err, reply, replyErr)
		}
	}
	if reply, err := newDaemonApprovalsDecideReply(nil, nil); err != nil || reply.Text != "" || len(reply.ProposalIds) != 0 {
		t.Errorf("another decision: %+v %v", reply, err)
	}
}
