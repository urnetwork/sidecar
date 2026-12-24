//go:build !ios_extension && !sidecar_http

// QD-2000 using a synthetic enrolled member and real signature checks.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One private device with the fixture's current member, an admitted
// identity key and a live synthetic P-256 presence key.
func newTestHumanDevice(t *testing.T) (*humanInputDevice, *testApproverWorld, *HumanInputRequest) {
	t.Helper()
	world := newTestApproverWorld(t)
	key, keyId := addTestPresenceKey(t, world.authority)
	world.authority.stateLock.Lock()
	world.authority.liveKeys[len(world.authority.liveKeys)-1].MemberId = world.memberId.Bytes()
	world.authority.stateLock.Unlock()
	seen := []byte{}
	device := &humanInputDevice{
		owner: world.sidecar, check: testPresenceCheck(t, key, keyId, &seen),
		dialog: func(context.Context, *HumanInputRequest) (*HumanInputAnswer, error) {
			return &HumanInputAnswer{Uses: []string{""}, Values: [][]byte{[]byte("synthetic-private-response")}}, nil
		},
	}
	request := &HumanInputRequest{
		RequestId: NewId(), DeviceId: world.sidecar.Identity().SidecarId, RunId: NewId(), AgentId: NewId(),
		Tool: "service_call", Task: "synthetic test", Call: "stand-in",
		Destination: HumanDestination{Origin: "https://demo.example:443", ConnectionId: NewId()},
		Fields:      []HumanInputField{{Kind: "text", Label: "test"}},
		NotAfterMs:  world.sidecar.clock.Now().Add(time.Minute).UnixMilli(),
	}
	return device, world, request
}

// Check the bytes independently of the encoder, verify both signatures,
// then concurrently attempt to consume exactly one live authorization.
func TestHumanInputDeviceProof(t *testing.T) {
	device, world, request := newTestHumanDevice(t)
	answer, err := device.Prompt(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	defer answer.clear()
	transcript, err := request.Approval(answer.Uses)
	if err != nil {
		t.Fatal(err)
	}
	signed := &bridge.Signed{}
	if proto.Unmarshal(answer.Proof, signed) != nil || len(signed.GetBody()) != 65 || signed.GetType() != 0x180c ||
		signed.GetWebauthn().GetActSize() != 1 || bytes.Contains(answer.Proof, answer.Values[0]) || bytes.Contains(transcript, answer.Values[0]) {
		t.Fatal("wrong proof format")
	}
	identity := world.sidecar.Identity()
	digest := sha256.Sum256(transcript)
	expected := bytes.Join([][]byte{{1}, identity.NetworkId.Bytes(), world.memberId.Bytes(), digest[:]}, nil)
	keys := world.authority.LiveKeys(identity.SidecarId)
	if !bytes.Equal(expected, signed.GetBody()) || len(keys) != 1 ||
		VerifyPresenceSigned(signed, "human-input", bridge.SignedType_SIGNED_HUMAN_INPUT, identity.IdentityPublicKey, keys[0]) != nil ||
		VerifyPresenceSigned(signed, ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_DECISION, identity.IdentityPublicKey, keys[0]) == nil {
		t.Fatal("missing signatures or wrong domain")
	}
	raw, err := json.Marshal(answer)
	if err != nil || string(raw) != "{}" || world.decisionCount() != 0 {
		t.Fatal("proof entered an ordinary authorization path")
	}
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- device.Verify(t.Context(), answer.DeviceId, transcript, answer.Proof) }()
	}
	first, second := <-results, <-results
	if (first == nil) == (second == nil) || device.Verify(t.Context(), answer.DeviceId, transcript, answer.Proof) == nil {
		t.Fatal("proof did not authorize exactly once")
	}
}

// No substitute request, key, owner, time, or ordinary approval can
// authorize filling after the person's private confirmation.
func TestHumanInputDeviceRefusal(t *testing.T) {
	testHumanInputDeviceRefusal(t, "revoke")
}

// A withdrawn consent voids the answer.
func TestHumanInputDeviceRefusalConsent(t *testing.T) {
	testHumanInputDeviceRefusal(t, "consent")
}

// A different device cannot use the proof.
func TestHumanInputDeviceRefusalDevice(t *testing.T) {
	testHumanInputDeviceRefusal(t, "device")
}

// A changed destination needs fresh authorization.
func TestHumanInputDeviceRefusalCall(t *testing.T) {
	testHumanInputDeviceRefusal(t, "call")
}

// A one-time answer cannot be saved.
func TestHumanInputDeviceRefusalReuse(t *testing.T) {
	testHumanInputDeviceRefusal(t, "reuse")
}

// An expired proof cannot authorize an effect.
func TestHumanInputDeviceRefusalExpired(t *testing.T) {
	testHumanInputDeviceRefusal(t, "expired")
}

// Cancellation invalidates the pending answer.
func TestHumanInputDeviceRefusalCanceled(t *testing.T) {
	testHumanInputDeviceRefusal(t, "cancel")
}

// Any change to the proof must be refused.
func TestHumanInputDeviceRefusalTampered(t *testing.T) {
	testHumanInputDeviceRefusal(t, "tamper")
}

// Change one condition after a fresh private confirmation.
func testHumanInputDeviceRefusal(t *testing.T, scenario string) {
	t.Helper()
	device, world, request := newTestHumanDevice(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	answer, err := device.Prompt(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	defer answer.clear()
	switch scenario {
	case "revoke":
		world.authority.stateLock.Lock()
		world.authority.liveKeys = nil
		world.authority.stateLock.Unlock()
	case "consent":
		world.authority.stateLock.Lock()
		clear(world.authority.consents)
		world.authority.stateLock.Unlock()
	case "device":
		answer.DeviceId = NewId()
	case "call":
		request.Destination.Origin = "https://different.example:443"
	case "reuse":
		answer.Uses[0] = HumanInputSave
	case "expired":
		world.sidecar.clock.(*identityTestClock).advance(time.Minute)
	case "cancel":
		cancel()
	case "tamper":
		answer.Proof[len(answer.Proof)-1] ^= 1
	}
	transcript, err := request.Approval(answer.Uses)
	if err != nil {
		t.Fatal(err)
	}
	if device.Verify(t.Context(), answer.DeviceId, transcript, answer.Proof) == nil || world.decisionCount() != 0 {
		t.Fatal("invalid authorization accepted")
	}
}

// No unverified fallback when a registered key is absent, a check is
// refused or a submitted code asks for prohibited reuse.
func TestHumanInputDeviceUnsupported(t *testing.T) {
	device, world, request := newTestHumanDevice(t)
	if _, err := world.sidecar.NewHumanInputDevice(device.dialog, nil); !errors.Is(err, ErrHumanInputUnavailable) {
		t.Fatal("accepted an unsupported device")
	}
	request.Fields[0].Kind = "code"
	held := []byte("314159")
	device.dialog = func(context.Context, *HumanInputRequest) (*HumanInputAnswer, error) {
		return &HumanInputAnswer{Values: [][]byte{held}, Uses: []string{HumanInputUseRun}}, nil
	}
	if _, err := device.Prompt(t.Context(), request); !errors.Is(err, ErrHumanInputField) || !bytes.Equal(held, make([]byte, len(held))) {
		t.Fatal("accepted or retained reusable code")
	}
	world.authority.stateLock.Lock()
	world.authority.liveKeys = nil
	world.authority.stateLock.Unlock()
	held = []byte("271804")
	if _, err := device.Prompt(t.Context(), request); !errors.Is(err, ErrHumanInputUnavailable) || !bytes.Equal(held, make([]byte, len(held))) {
		t.Fatal("accepted or retained a code with no presence credential")
	}
	// without one, the person's Cancel and the end of the wait are all it takes
	device.dialog = func(_ context.Context, shown *HumanInputRequest) (*HumanInputAnswer, error) {
		if !shown.NoPresence || request.NoPresence {
			t.Error("the dialog was not told that this device can't answer")
		}
		return nil, ErrHumanInputDeclined
	}
	if _, err := device.Prompt(t.Context(), request); !errors.Is(err, ErrHumanInputUnavailable) {
		t.Fatal(err)
	}
	ended, end := context.WithCancel(t.Context())
	device.dialog = func(ctx context.Context, _ *HumanInputRequest) (*HumanInputAnswer, error) {
		end()
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if _, err := device.Prompt(ended, request); !errors.Is(err, ErrHumanInputUnavailable) {
		t.Fatal(err)
	}
}

// Closing a dialog that this device could not answer is no decline: once the
// person can be checked, the same field is asked for in the same run.
func TestHumanInputDeviceNoPresenceIsNoDecline(t *testing.T) {
	device, world, request := newTestHumanDevice(t)
	answer := device.dialog
	settings := DefaultHumanInputSettings()
	settings.DeviceId = request.DeviceId
	settings.Clock = world.sidecar.clock
	settings.Host = device
	input, err := NewHumanInput(settings)
	if err != nil {
		t.Fatal(err)
	}
	defer input.EndRun(request.RunId)
	world.authority.stateLock.Lock()
	keys := world.authority.liveKeys
	world.authority.liveKeys = nil
	world.authority.stateLock.Unlock()
	shownCount := 0
	device.dialog = func(_ context.Context, shown *HumanInputRequest) (*HumanInputAnswer, error) {
		shownCount += 1
		if !shown.NoPresence {
			t.Error("the dialog was not told that this device can't answer")
		}
		return nil, ErrHumanInputDeclined
	}
	for range settings.DeclineCount {
		if _, err := input.resolve(t.Context(), *request, request.Fields); !errors.Is(err, ErrHumanInputNotHere) {
			t.Fatal(err)
		}
	}
	// and it opens no further dialog that could not be answered
	if _, err := input.resolve(t.Context(), *request, request.Fields); !errors.Is(err, ErrHumanInputNotHere) {
		t.Fatal(err)
	}
	if shownCount != settings.DeclineCount {
		t.Fatalf("the dialog was shown %d times", shownCount)
	}
	world.authority.stateLock.Lock()
	world.authority.liveKeys = keys
	world.authority.stateLock.Unlock()
	device.dialog = answer
	values, err := input.resolve(t.Context(), *request, request.Fields)
	if err != nil {
		t.Fatal(err)
	}
	defer values.close()
	if len(values.byField[request.Fields[0]]) == 0 {
		t.Error("the field was not filled")
	}
}

// Neither an ordinary signing caller nor a read-only device can authorize
// a private action. An identity key alone cannot turn a tap into consent.
func TestHumanInputDeviceCannotSignDirectly(t *testing.T) {
	device, world, request := newTestHumanDevice(t)
	transcript, err := request.Approval([]string{""})
	if err != nil {
		t.Fatal(err)
	}
	body := humanInputAuthorization(world.sidecar.Identity().NetworkId, world.memberId, transcript)
	if _, err := world.sidecar.Sign(humanInputPurpose, bridge.SignedType_SIGNED_HUMAN_INPUT, body, nil); !errors.Is(err, ErrSidecarSignRefused) {
		t.Fatal("signed a private authorization without presence")
	}
	world.authority.stateLock.Lock()
	world.authority.sidecars[request.DeviceId].Row.Capabilities = uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY)
	world.authority.stateLock.Unlock()
	if _, err := device.Prompt(t.Context(), request); !errors.Is(err, ErrHumanInputUnavailable) {
		t.Fatal("read-only device signed a private authorization")
	}
}

// Refuse a UI which changed a field or destination before returning the
// user's choice. The original request is never shared with a dialog.
func TestHumanInputDeviceDialogMutation(t *testing.T) {
	device, _, request := newTestHumanDevice(t)
	held := []byte("synthetic-private-response")
	device.dialog = func(_ context.Context, shown *HumanInputRequest) (*HumanInputAnswer, error) {
		shown.Fields[0].Label = "another label"
		shown.Destination.ConnectionId = NewId()
		return &HumanInputAnswer{Uses: []string{""}, Values: [][]byte{held}}, nil
	}
	if _, err := device.Prompt(t.Context(), request); !errors.Is(err, ErrHumanInputDeclined) ||
		!bytes.Equal(held, make([]byte, len(held))) || request.Fields[0].Label != "test" {
		t.Fatal("issued an authorization for a mismatched request or retained private input")
	}
}

// A key of another member, of the wrong purpose or revoked checks nobody:
// the request is shown as one that this device can't answer.
func TestHumanInputDeviceKeyBeforePrompt(t *testing.T) {
	testHumanInputDeviceKeyBeforePrompt(t, "member")
}

// A key with the wrong purpose cannot answer.
func TestHumanInputDeviceKeyBeforePromptPurpose(t *testing.T) {
	testHumanInputDeviceKeyBeforePrompt(t, "purpose")
}

// A revoked key cannot answer.
func TestHumanInputDeviceKeyBeforePromptRevoked(t *testing.T) {
	testHumanInputDeviceKeyBeforePrompt(t, "revoked")
}

// Exercise the registered key check before the native prompt.
func testHumanInputDeviceKeyBeforePrompt(t *testing.T, fault string) {
	t.Helper()
	device, world, request := newTestHumanDevice(t)
	world.authority.stateLock.Lock()
	for _, key := range world.authority.liveKeys {
		switch fault {
		case "member":
			key.MemberId = NewId().Bytes()
		case "purpose":
			key.Purpose = 0
		case "revoked":
			key.RevokedAt = 1
		}
	}
	world.authority.stateLock.Unlock()
	held := []byte("synthetic-private-response")
	device.dialog = func(_ context.Context, shown *HumanInputRequest) (*HumanInputAnswer, error) {
		if !shown.NoPresence {
			t.Error("opened as one that can be answered without a usable registered key")
		}
		return &HumanInputAnswer{Uses: []string{""}, Values: [][]byte{held}}, nil
	}
	if _, err := device.Prompt(t.Context(), request); !errors.Is(err, ErrHumanInputUnavailable) || !bytes.Equal(held, make([]byte, len(held))) {
		t.Fatal("accepted an unusable key or retained private input")
	}
}
