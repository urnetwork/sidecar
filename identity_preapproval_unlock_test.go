//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !windows

// The unlock before an auth key that lets devices in is made (SignPreApproval; owner decision 1611): an approval key where
// the device has one, else the computer's prompt, asked once. What the log asks is config_presence_test.go's.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One prompt that says how many devices the key lets in, however often its statement is signed. Where the person turns it
// down nothing is signed, nor where they lost the right to make the key while the prompt stood. A computer that has nothing
// to ask with goes on with the person's yes until it asked once, as for a device that is let in.
func TestAKeyThatLetsDevicesInTakesTheComputersUnlock(t *testing.T) {
	world := newTestPreApprovalWorld(t, true)
	unlock := &testRecoveryUnlock{}
	desk := NewPersonUnlockDesk(unlock, world.clock, nil)
	keyOf := func(answer func(ctx context.Context) error) (string, error) {
		t.Helper()
		// the desk's limits don't count over a test's prompts
		world.advance(10 * time.Minute)
		unlock.setAnswer(answer)
		return world.sidecar.PreApproveAuthKey(desk.WithDeviceUnlock(t.Context()), world.args(3, time.Hour), SidecarActConfirmed, nil)
	}
	noScreen := func(ctx context.Context) error { return &PersonUnlockRefusal{Reason: PersonUnlockNoDisplay} }
	if text, err := keyOf(noScreen); text == "" || err != nil {
		t.Fatalf("a computer that never asked: %v", err)
	}
	made := world.api.postCount()
	for _, reason := range []PersonUnlockReason{PersonUnlockDeclined, PersonUnlockFailed, PersonUnlockNoDisplay, PersonUnlockUnsupported} {
		text, err := keyOf(func(ctx context.Context) error { return &PersonUnlockRefusal{Reason: reason} })
		var refusal *PersonUnlockRefusal
		if text != "" || !errors.Is(err, ErrSidecarActPresence) || !errors.As(err, &refusal) || refusal.Reason != reason {
			t.Errorf("%s: a key %t, %v", reason, text != "", err)
		}
	}
	if text, err := keyOf(func(ctx context.Context) error {
		world.sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierCommunity})
		return nil
	}); text != "" || !errors.Is(err, ErrPreApprovalStorage) {
		t.Errorf("a key that nobody could make after the prompt: %t, %v", text != "", err)
	}
	world.sidecar.setStorageLimits(&QuotaLimits{Tier: storageTierPro})
	if posts := world.api.postCount() - made; posts != 0 {
		t.Fatalf("%d statements were posted without an unlock", posts)
	}

	before := len(unlock.shown())
	world.api.answers = []string{"moved", "moved"}
	if text, err := keyOf(nil); text == "" || err != nil {
		t.Fatalf("an unlock makes no key: %v", err)
	}
	prompts := unlock.shown()[before:]
	if len(prompts) != 1 || prompts[0].Purpose != PersonUnlockAuthKey || prompts[0].Network == "" || prompts[0].DeviceCount != 3 {
		t.Errorf("the key's prompts: %+v", prompts)
	}
}

// A device with an approval key asks by it alone, a computer too: once, and the prompt is not shown beside it. A key that
// isn't this device's, a person who says no and a caller with nothing to ask by make nothing.
func TestAnApprovalKeyConfirmsAKeyThatLetsDevicesIn(t *testing.T) {
	world := newTestPreApprovalWorld(t, true)
	device := newTestPresenceProvider(t, bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256)
	handle, err := device.Register(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	asked := 0
	sign := func(message []byte) (*bridge.WebAuthnEvidence, error) {
		asked += 1
		return device.Assert(t.Context(), handle.KeyId, message)
	}
	// the first key of every such provider is the same one, so another device's is its second
	other, otherHandle := newTestPresenceProvider(t, bridge.KeyAlg_KEY_ALG_WEBAUTHN_ES256), (*PresenceKeyHandle)(nil)
	for range 2 {
		if otherHandle, err = other.Register(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if bytes.Equal(otherHandle.KeyId, handle.KeyId) {
		t.Fatal("the other device has this one's key")
	}
	authority := &testBridgeFileAuthority{testActAuthority: newTestActAuthority(), net: world.net}
	authority.liveKeys = append(authority.liveKeys, device.row(handle.KeyId, world.net.ownerMemberId, world.hostId))
	authority.covered[bridge.SignedType_SIGNED_DELEGATION] = true
	t.Cleanup(world.sidecar.InstallAuthority(authority))
	refused := errors.New("the person said no")
	for name, check := range map[string]SidecarPresenceCheck{
		"nothing to ask by": nil,
		"an unknown key": func(message []byte) (*bridge.WebAuthnEvidence, error) {
			return other.Assert(t.Context(), otherHandle.KeyId, message)
		},
		"the person says no": func(message []byte) (*bridge.WebAuthnEvidence, error) { return nil, refused },
	} {
		if text, err := world.sidecar.PreApproveAuthKey(world.unlocking(), world.args(1, time.Hour), SidecarActConfirmed, check); text != "" || !errors.Is(err, ErrSidecarActPresence) {
			t.Errorf("%s: a key %t, %v", name, text != "", err)
		}
	}
	if posts := world.api.postCount(); posts != 0 {
		t.Fatalf("%d statements were posted without the device's key", posts)
	}
	text, err := world.sidecar.PreApproveAuthKey(world.unlocking(), world.args(1, time.Hour), SidecarActConfirmed, sign)
	if err != nil {
		t.Fatal(err)
	}
	authKey, err := ParseAuthKey(text, nil)
	if err != nil {
		t.Fatal(err)
	}
	if row := world.net.log.State().Delegation(authKey.Bundle().DelegationId); asked != 1 || len(world.asked) != 0 || row == nil || row.GetMaxAdmits() != 1 {
		t.Errorf("asked %d times, and %d for the computer, for %v", asked, len(world.asked), row)
	}
}

// By ur's one call and by an app's two: the person at the daemon's computer is asked within the call that waits for it, a
// refusal carries the reason, and the answer to the second call is the signed statement.
func TestTheDaemonAsksBeforeItSignsAKey(t *testing.T) {
	world := newTestPreApprovalWorld(t, true)
	daemon, unlock := newDispatchTestDaemon(t), &testRecoveryUnlock{}
	t.Cleanup(daemon.cancel)
	daemon.clock = world.clock
	daemon.SetPersonUnlock(unlock)
	call := func(name string, params any, reply any) {
		t.Helper()
		world.advance(10 * time.Minute)
		sent, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		for _, method := range DaemonAuthKeyApproveMethods(daemon) {
			if method.Name != name {
				continue
			}
			answer, err := method.Handler(t.Context(), &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl}, Params: sent, Sidecar: world.sidecar, Confirmed: true, daemon: daemon})
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			encoded, err := json.Marshal(answer)
			if err == nil {
				err = json.Unmarshal(encoded, reply)
			}
			if err != nil {
				t.Fatal(err)
			}
			return
		}
		t.Fatalf("no method %s", name)
	}
	params := func() *DaemonAuthKeyApproveParams {
		approval, err := NewPreApproval(world.args(2, 5*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		defer approval.Erase()
		statement := approval.Statement()
		return &DaemonAuthKeyApproveParams{SigningPublicKey: bytes.Clone(statement.SigningPublicKey), ReaderPublicKey: bytes.Clone(statement.ReaderPublicKey),
			TagIds: statement.TagIds, MaxUses: statement.MaxUses, NotAfterMs: statement.NotAfter.UnixMilli()}
	}

	for _, reason := range []PersonUnlockReason{PersonUnlockDeclined, PersonUnlockFailed} {
		unlock.setAnswer(func(ctx context.Context) error { return &PersonUnlockRefusal{Reason: reason} })
		want := DaemonRecoveryUnlockPrefix + string(reason)
		one, begin := &DaemonAuthKeyApproveReply{}, &DaemonPresenceBeginReply{}
		call(DaemonMethodAuthKeyApprove, params(), one)
		call(DaemonMethodAuthKeyApproveBegin, params(), begin)
		if one.Refusal == nil || one.Refusal.Code != want || begin.Refusal == nil || begin.Refusal.Code != want || begin.ActId != nil {
			t.Errorf("%s: %+v, %+v", reason, one.Refusal, begin)
		}
	}
	if posts := world.api.postCount(); posts != 0 {
		t.Fatalf("%d statements were posted without an unlock", posts)
	}

	unlock.setAnswer(nil)
	before := len(unlock.shown())
	one, begin, finish := &DaemonAuthKeyApproveReply{}, &DaemonPresenceBeginReply{}, &DaemonAuthKeyApproveReply{}
	call(DaemonMethodAuthKeyApprove, params(), one)
	call(DaemonMethodAuthKeyApproveBegin, params(), begin)
	if one.Refusal != nil || one.DelegationId == "" || begin.Refusal != nil || begin.ActId == nil || len(begin.Countersigned) != 0 {
		t.Fatalf("after the unlock: %+v, %+v", one, begin)
	}
	call(DaemonMethodAuthKeyApproveFinish, &DaemonPresenceFinishParams{ActId: *begin.ActId}, finish)
	if prompts := unlock.shown()[before:]; finish.DelegationId == "" || len(prompts) != 2 || prompts[1].Purpose != PersonUnlockAuthKey || prompts[1].DeviceCount != 2 {
		t.Errorf("the second call answers %+v after %+v", finish, prompts)
	}
}
