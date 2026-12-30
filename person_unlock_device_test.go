//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !windows

// The computer's own unlock before another device is let in (person_unlock_device.go; owner decision 1489): a confirmed
// call alone lets nobody in where the computer can ask, by whichever call it comes, nor adds this device's first key; a no
// asks nothing, a presence key answers for itself, and a computer that asked once never goes on without its prompt.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The two-call world on a computer whose person answers its prompts.
type deviceUnlockWorld struct {
	*presenceActTestWorld
	unlock *testRecoveryUnlock
	// the key that the next device waits with
	nextKey byte
}

func newDeviceUnlockWorld(t *testing.T) *deviceUnlockWorld {
	t.Helper()
	world := &deviceUnlockWorld{presenceActTestWorld: newPresenceActTestWorld(t), unlock: &testRecoveryUnlock{}, nextKey: 0x51}
	world.daemon.SetPersonUnlock(world.unlock)
	return world
}

// The computer answers every prompt with reason from now on, "" for an unlock. The desk's limits don't count over tests.
func (self *deviceUnlockWorld) answer(reason PersonUnlockReason) {
	self.clock.advance(10 * time.Minute)
	self.unlock.setAnswer(func(ctx context.Context) error {
		if reason == "" {
			return nil
		}
		return &PersonUnlockRefusal{Reason: reason}
	})
}

// A device that waits to be let in.
func (self *deviceUnlockWorld) waiting(t *testing.T) Id {
	t.Helper()
	self.nextKey += 1
	approvalId, err := self.sidecar.OpenAdmission(&SidecarAdmissionRequest{SidecarId: NewId(), MemberId: self.memberId,
		IdentityPublicKey: bytes.Repeat([]byte{self.nextKey}, bridge.SigningPublicKeySize)})
	if err != nil {
		t.Fatal(err)
	}
	return approvalId
}

// An app's two calls for approvalId: whether something was signed, else the refusal's code.
func (self *deviceUnlockWorld) decide(t *testing.T, approvalId Id, decision string) (bool, string) {
	t.Helper()
	before := len(self.deltaApi.postsSoFar())
	begin := &DaemonPresenceBeginReply{}
	if rpcErr := self.appCall(t, DaemonMethodApprovalsDecideBegin, &DaemonApprovalsDecideParams{ApprovalId: approvalId, Decision: decision}, begin); rpcErr != nil {
		t.Fatal(rpcErr)
	}
	if posts := len(self.deltaApi.postsSoFar()); posts != before {
		t.Fatalf("the first call posted %d statements", posts-before)
	}
	if begin.Refusal != nil {
		if begin.ActId != nil || self.heldCount() != 0 {
			t.Fatalf("a refused yes left an act: %+v", begin)
		}
		return false, begin.Refusal.Code
	}
	finish, reply := &DaemonPresenceFinishParams{ActId: *begin.ActId}, &DaemonApprovalsDecideReply{}
	if len(begin.Countersigned) != 0 {
		finish.Evidence = self.appSign(t, begin.Countersigned)
	}
	if rpcErr := self.appCall(t, DaemonMethodApprovalsDecideFinish, finish, reply); rpcErr != nil {
		t.Fatal(rpcErr)
	}
	signed := len(self.deltaApi.postsSoFar()) != before
	if reply.Refusal != nil {
		return signed, reply.Refusal.Code
	}
	return signed, ""
}

// A program's calls that add a key it made itself: whether something was signed, else the refusal's code. lost, nil for
// none, runs once the first call answered.
func (self *deviceUnlockWorld) addKey(t *testing.T, lost func()) (bool, string) {
	t.Helper()
	before := len(self.deltaApi.postsSoFar())
	key := newTestPresenceProvider(t, bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
	handle, err := key.Register(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	begin := &DaemonKeysPresenceBeginReply{}
	if rpcErr := self.appCall(t, DaemonMethodKeysPresenceBegin, &DaemonKeysPresenceBeginParams{
		KeyId: handle.KeyId, Alg: testPresenceProfileName(bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256), PublicKey: handle.PublicKey}, begin); rpcErr != nil {
		t.Fatal(rpcErr)
	}
	if begin.Refusal != nil {
		if begin.ActId != nil || len(begin.Proof) != 0 || self.heldCount() != 0 || len(self.deltaApi.postsSoFar()) != before {
			t.Fatalf("a refused key left something: %+v", begin)
		}
		return false, begin.Refusal.Code
	}
	if lost != nil {
		lost()
	}
	proof, err := key.Assert(t.Context(), handle.KeyId, begin.Proof)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := proto.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	proved := &DaemonPresenceBeginReply{}
	if rpcErr := self.appCall(t, DaemonMethodKeysPresenceProve, &DaemonPresenceFinishParams{ActId: *begin.ActId, Evidence: encoded}, proved); rpcErr != nil {
		t.Fatal(rpcErr)
	}
	if proved.Refusal != nil {
		return len(self.deltaApi.postsSoFar()) != before, proved.Refusal.Code
	}
	finish, reply := &DaemonPresenceFinishParams{ActId: *begin.ActId}, &DaemonKeysPresenceReply{}
	if len(proved.Countersigned) != 0 {
		finish.Evidence = self.appSign(t, proved.Countersigned)
	}
	if rpcErr := self.appCall(t, DaemonMethodKeysPresenceFinish, finish, reply); rpcErr != nil {
		t.Fatal(rpcErr)
	}
	signed := len(self.deltaApi.postsSoFar()) != before
	if reply.Refusal != nil {
		return signed, reply.Refusal.Code
	}
	return signed, ""
}

// Whether approvalId still waits.
func (self *deviceUnlockWorld) waits(t *testing.T, approvalId Id) bool {
	t.Helper()
	items, err := self.sidecar.PendingApprovals()
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range items {
		if item.ApprovalId == approvalId {
			return true
		}
	}
	return false
}

func TestNobodyIsLetInWithoutTheComputersUnlock(t *testing.T) {
	world := newDeviceUnlockWorld(t)
	approvalId := world.waiting(t)
	for _, reason := range []PersonUnlockReason{PersonUnlockDeclined, PersonUnlockFailed, PersonUnlockEnded} {
		world.answer(reason)
		if signed, code := world.decide(t, approvalId, SidecarDecisionApprove); signed || code != DaemonRecoveryUnlockPrefix+string(reason) || !world.waits(t, approvalId) {
			t.Errorf("%s: signed %t, refused with %q, waits %t", reason, signed, code, world.waits(t, approvalId))
		}
	}
	// the number is of the network's log, which this device followed
	if err := persistSidecarAnchor(world.sidecar.currentCoreSecrets(), &SidecarAnchor{GenesisSha256: bytes.Repeat([]byte{0x5a}, 32), Source: SidecarAnchorFirstUse}); err != nil {
		t.Fatal(err)
	}
	number := ""
	items, err := world.sidecar.PendingApprovals()
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range items {
		if item.ApprovalId == approvalId {
			number = item.SafetyNumber
		}
	}
	world.answer("")
	before := len(world.unlock.shown())
	if signed, code := world.decide(t, approvalId, SidecarDecisionApprove); !signed || code != "" || world.waits(t, approvalId) {
		t.Fatalf("an unlock lets nobody in: signed %t, %q", signed, code)
	}
	prompts := world.unlock.shown()[before:]
	if len(prompts) != 1 || prompts[0].Purpose != PersonUnlockDeviceAdmit || prompts[0].Network == "" ||
		len(number) != sidecarSafetyNumberDigitCount || strings.ReplaceAll(prompts[0].DeviceNumber, " ", "") != number[:2*sidecarSafetyNumberGroupDigits] {
		t.Errorf("the device with the number %s: %+v", number, prompts)
	}
	posts := world.posted(t)
	if len(posts) != 1 || bridge.SignedType(posts[0].GetType()) != bridge.SignedType_SIGNED_SIDECAR_ADMIT || posts[0].GetWebauthn() != nil {
		t.Errorf("%d statements", len(posts))
	}
}

func TestANoAndAKeysYesAskNoUnlock(t *testing.T) {
	world := newDeviceUnlockWorld(t)
	world.answer(PersonUnlockDeclined)
	approvalId := world.waiting(t)
	if signed, code := world.decide(t, approvalId, SidecarDecisionDeny); signed || code != "" || world.waits(t, approvalId) {
		t.Errorf("a no: signed %t, %q", signed, code)
	}
	world.addAppKey(t, bridge.SignedType_SIGNED_SIDECAR_ADMIT)
	if signed, code := world.decide(t, world.waiting(t), SidecarDecisionApprove); !signed || code != "" {
		t.Errorf("the key's yes: signed %t, %q", signed, code)
	}
	if prompts := world.unlock.shown(); len(prompts) != 0 {
		t.Errorf("the person was asked %d times", len(prompts))
	}
}

// A no that somebody gives while the prompt is open stands against the yes that comes after it.
func TestAYesIsJudgedAgainAfterThePrompt(t *testing.T) {
	world := newDeviceUnlockWorld(t)
	approvalId := world.waiting(t)
	world.unlock.setAnswer(func(ctx context.Context) error {
		return world.sidecar.DecideApproval(ctx, approvalId, SidecarDecisionDeny, SidecarActConfirmed, nil)
	})
	// the person did unlock: what they read is that the request is no longer open, and not that they refused
	begin := &DaemonPresenceBeginReply{}
	rpcErr := world.appCall(t, DaemonMethodApprovalsDecideBegin, &DaemonApprovalsDecideParams{ApprovalId: approvalId, Decision: SidecarDecisionApprove}, begin)
	if rpcErr == nil || !strings.Contains(rpcErr.Message, ErrSidecarApprovalUnknown.Error()) || strings.Contains(rpcErr.Message, ErrSidecarActPresence.Error()) ||
		len(world.unlock.shown()) != 1 || len(world.deltaApi.postsSoFar()) != 0 || world.heldCount() != 0 {
		t.Errorf("%v after %d prompts, with %d statements and %d acts held", rpcErr, len(world.unlock.shown()), len(world.deltaApi.postsSoFar()), world.heldCount())
	}
}

// A computer that can't ask shows no prompt, so its person lets in as many devices at one sitting as they have, and the
// limit still counts each prompt that is shown.
func TestAComputerThatCantAskCountsNoPrompt(t *testing.T) {
	settings := DefaultPersonUnlockSettings()
	for reason := range personUnlockNone {
		unlock := &testRecoveryUnlock{answer: func(ctx context.Context) error { return &PersonUnlockRefusal{Reason: reason} }}
		desk := NewPersonUnlockDesk(unlock, &testConfigClock{now: time.UnixMilli(1_800_000_000_000)}, nil)
		ask := func() PersonUnlockReason {
			err := desk.Ask(t.Context(), &PersonUnlockPrompt{Purpose: PersonUnlockKeyAdd, Network: "a network"})
			if refusal := (*PersonUnlockRefusal)(nil); errors.As(err, &refusal) {
				return refusal.Reason
			}
			if err != nil {
				t.Fatal(err)
			}
			return ""
		}
		for at := range 2 * settings.PromptMaxCount {
			if refused := ask(); refused != reason {
				t.Fatalf("%s: asking %d was refused with %q", reason, at, refused)
			}
		}
		// the computer can ask from now on, all within the same moment
		unlock.setAnswer(nil)
		for at := range settings.PromptMaxCount {
			if refused := ask(); refused != "" {
				t.Fatalf("%s: prompt %d was refused with %q", reason, at, refused)
			}
		}
		if refused := ask(); refused != PersonUnlockTooMany {
			t.Errorf("%s: past the limit: %q", reason, refused)
		}
	}
}

// A computer that has nothing to ask with goes on with the person's yes, until it asked once: from then on nobody is let
// in without a prompt, after a restart too.
func TestAComputerThatAskedOnceNeverGoesOnWithoutItsPrompt(t *testing.T) {
	for reason := range personUnlockNone {
		world := newDeviceUnlockWorld(t)
		world.answer(reason)
		if signed, code := world.decide(t, world.waiting(t), SidecarDecisionApprove); !signed || code != "" {
			t.Fatalf("%s: a computer that never asked: signed %t, %q", reason, signed, code)
		}
		// whatever a person was asked for: here they turned it down
		world.answer(PersonUnlockDeclined)
		if err := world.daemon.askPerson(t.Context(), &PersonUnlockPrompt{Purpose: PersonUnlockFirstPass}); err == nil {
			t.Fatal("the prompt was not turned down")
		}
		refused := DaemonRecoveryUnlockPrefix + string(reason)
		world.answer(reason)
		if signed, code := world.decide(t, world.waiting(t), SidecarDecisionApprove); signed || code != refused {
			t.Errorf("%s: a computer that asked: signed %t, %q", reason, signed, code)
		}
		// a daemon that starts again has a new desk
		world.daemon.stateLock.Lock()
		world.daemon.unlockDesk = nil
		world.daemon.stateLock.Unlock()
		if signed, code := world.decide(t, world.waiting(t), SidecarDecisionApprove); signed || code != refused {
			t.Errorf("%s: after a restart: signed %t, %q", reason, signed, code)
		}
		// a computer that has no unlock at all any more
		world.daemon.SetPersonUnlock(nil)
		if signed, code := world.decide(t, world.waiting(t), SidecarDecisionApprove); signed || code != DaemonRecoveryUnlockPrefix+string(PersonUnlockUnsupported) {
			t.Errorf("%s: without an unlock: signed %t, %q", reason, signed, code)
		}
	}
}

// A key that a program brings could let in devices from then on: this device's first one takes the unlock, and each later
// one the answer of a key before it.
func TestAProgramsFirstKeyTakesTheComputersUnlock(t *testing.T) {
	world := newDeviceUnlockWorld(t)
	world.authority.edit(func() { world.authority.covered[bridge.SignedType_SIGNED_KEY_REGISTER] = true })
	for _, reason := range []PersonUnlockReason{PersonUnlockDeclined, PersonUnlockFailed, PersonUnlockEnded} {
		world.answer(reason)
		if signed, code := world.addKey(t, nil); signed || code != DaemonRecoveryUnlockPrefix+string(reason) {
			t.Errorf("%s: signed %t, refused with %q", reason, signed, code)
		}
	}
	world.answer("")
	before := len(world.unlock.shown())
	if signed, code := world.addKey(t, nil); !signed || code != "" {
		t.Fatalf("an unlock adds no key: signed %t, %q", signed, code)
	}
	if prompts := world.unlock.shown()[before:]; len(prompts) != 1 || prompts[0].Purpose != PersonUnlockKeyAdd || prompts[0].Network == "" {
		t.Errorf("the key's prompt: %+v", prompts)
	}
	world.addAppKey(t)
	world.answer(PersonUnlockDeclined)
	before = len(world.unlock.shown())
	if signed, code := world.addKey(t, nil); !signed || code != "" || len(world.unlock.shown()) != before {
		t.Errorf("a key beside a live one: signed %t, %q, after %d prompts", signed, code, len(world.unlock.shown())-before)
	}
	// the key that would have answered for it goes while the new one proves itself
	noKey := func() { world.authority.edit(func() { world.authority.liveKeys = nil }) }
	if signed, code := world.addKey(t, noKey); signed || !strings.HasPrefix(code, DaemonRecoveryUnlockPrefix) {
		t.Errorf("a key whose elder went: signed %t, %q", signed, code)
	}
	if signed, code := world.addKey(t, nil); signed || code != DaemonRecoveryUnlockPrefix+string(PersonUnlockDeclined) {
		t.Errorf("a first key once more: signed %t, %q", signed, code)
	}
}

// As for a device, a computer that has nothing to ask with goes on with the person's yes, until it asked once.
func TestAFirstKeyOnAComputerThatCantAsk(t *testing.T) {
	world := newDeviceUnlockWorld(t)
	world.authority.edit(func() { world.authority.covered[bridge.SignedType_SIGNED_KEY_REGISTER] = true })
	world.answer(PersonUnlockNoDisplay)
	if signed, code := world.addKey(t, nil); !signed || code != "" {
		t.Fatalf("a computer that never asked: signed %t, %q", signed, code)
	}
	world.answer(PersonUnlockDeclined)
	if err := world.daemon.askPerson(t.Context(), &PersonUnlockPrompt{Purpose: PersonUnlockFirstPass}); err == nil {
		t.Fatal("the prompt was not turned down")
	}
	world.answer(PersonUnlockNoDisplay)
	if signed, code := world.addKey(t, nil); signed || code != DaemonRecoveryUnlockPrefix+string(PersonUnlockNoDisplay) {
		t.Errorf("a computer that asked: signed %t, %q", signed, code)
	}
}

// ur's one call and an app's two for a pairing: a match is the yes, and a mismatch asks nothing.
func TestAPairingsMatchTakesTheComputersUnlock(t *testing.T) {
	daemon := newDispatchTestDaemon(t)
	unlock := &testRecoveryUnlock{}
	unlock.setAnswer(func(ctx context.Context) error { return &PersonUnlockRefusal{Reason: PersonUnlockDeclined} })
	daemon.SetPersonUnlock(unlock)
	methods := daemonStoragePairMethodsByName(daemon)
	core, _, deltaApi, peer := newDaemonStoragePairTestSidecar(t)
	pair := func(confirm string) *DaemonStoragePairReply {
		reply := &DaemonStoragePairReply{}
		if err := callDaemonStoragePair(t, methods[DaemonMethodStoragePair], core, &DaemonStoragePairParams{Peer: &peer.sidecarId, Confirm: confirm}, true, reply); err != nil {
			t.Fatal(err)
		}
		return reply
	}
	offered := pair("")
	if offered.Refusal != nil || offered.Pairing == nil || len(unlock.shown()) != 0 {
		t.Fatalf("the offer: %+v after %d prompts", offered, len(unlock.shown()))
	}
	refused := DaemonRecoveryUnlockPrefix + string(PersonUnlockDeclined)
	if reply := pair(DaemonStoragePairMatch); reply.Refusal == nil || reply.Refusal.Code != refused {
		t.Errorf("a match without the unlock: %+v", reply)
	}
	begin, finished := &DaemonPresenceBeginReply{}, &DaemonStoragePairReply{}
	if err := callDaemonStoragePair(t, methods[DaemonMethodStoragePairBegin], core, &DaemonStoragePairParams{Peer: &peer.sidecarId, Confirm: DaemonStoragePairMatch}, true, begin); err != nil || begin.ActId == nil {
		t.Fatalf("the first call: %+v, %v", begin, err)
	}
	if err := callDaemonStoragePair(t, methods[DaemonMethodStoragePairFinish], core, &DaemonPresenceFinishParams{ActId: *begin.ActId}, true, finished); err != nil ||
		finished.Refusal == nil || finished.Refusal.Code != refused {
		t.Errorf("a match in two calls without the unlock: %+v, %v", finished, err)
	}
	if prompts := unlock.shown(); len(prompts) != 2 || prompts[0].Purpose != PersonUnlockDeviceAdmit ||
		strings.ReplaceAll(prompts[0].DeviceNumber, " ", "") != offered.Pairing.Number[:2*sidecarSafetyNumberGroupDigits] || len(deltaApi.postsSoFar()) != 0 {
		t.Fatalf("%d statements after %+v", len(deltaApi.postsSoFar()), prompts)
	}
	unlock.setAnswer(nil)
	if reply := pair(DaemonStoragePairMatch); reply.Refusal != nil || reply.Pairing == nil || reply.Pairing.State != IslandPairingPaired || len(deltaApi.postsSoFar()) != 1 {
		t.Errorf("a match with the unlock: %+v", reply)
	}
	other, _, _, otherPeer := newDaemonStoragePairTestSidecar(t)
	asked := len(unlock.shown())
	for _, confirm := range []string{"", DaemonStoragePairMismatch} {
		reply := &DaemonStoragePairReply{}
		if err := callDaemonStoragePair(t, methods[DaemonMethodStoragePair], other, &DaemonStoragePairParams{Peer: &otherPeer.sidecarId, Confirm: confirm}, true, reply); err != nil {
			t.Fatal(err)
		}
	}
	if len(unlock.shown()) != asked {
		t.Error("a mismatch asked the person to unlock")
	}
}
