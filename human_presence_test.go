//go:build !ios_extension && !sidecar_http

// QD-2000 using a synthetic enrolled member and real signature checks.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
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
	// the agent's name is shown and never signed: AgentId is what the authorization binds (QD-2000)
	named := *request
	named.AgentName = "build-helper"
	if same, err := named.Approval(answer.Uses); err != nil || !bytes.Equal(same, transcript) {
		t.Fatal("the shown name changed the signed request")
	}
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
	// a run that read outside content takes a value once, whatever a dialog answers, and gives the same one back to a run
	// that did not
	request.Fields[0].Kind = "text"
	for _, tainted := range []bool{true, false} {
		request.Tainted, held = tainted, []byte("synthetic answer")
		answer, err := device.Prompt(t.Context(), request)
		if tainted && (!errors.Is(err, ErrHumanInputField) || !bytes.Equal(held, make([]byte, len(held)))) || !tainted && err != nil {
			t.Errorf("a run that read outside content %v keeps a value for the run: %v", tainted, err)
		}
		answer.clear()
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
	body := humanInputAuthorization(humanInputVersion, world.sidecar.Identity().NetworkId, world.memberId, transcript)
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

// A device says before anything is asked whether its person can answer, and
// one that cannot refuses with the plain words where it knows no other.
func TestHumanInputDeviceReady(t *testing.T) {
	device, world, request := newTestHumanDevice(t)
	broker := &HumanInput{settings: HumanInputSettings{Host: device}}
	if !broker.ready() {
		t.Fatal("a device with a registered presence key cannot ask")
	}
	if (*HumanInput)(nil).ready() {
		t.Fatal("a device with no dialog can ask")
	}
	setCapabilities := func(capabilities uint32) {
		world.authority.stateLock.Lock()
		defer world.authority.stateLock.Unlock()
		world.authority.sidecars[request.DeviceId].Row.Capabilities = capabilities
	}
	setCapabilities(uint32(bridge.SidecarCapability_SIDECAR_CAPABILITY_READ_ONLY))
	if broker.ready() {
		t.Fatal("a read-only device can ask")
	}
	setCapabilities(0)
	if !broker.ready() {
		t.Fatal("the device's capability did not come back")
	}
	world.authority.stateLock.Lock()
	world.authority.liveKeys = nil
	world.authority.stateLock.Unlock()
	if broker.ready() {
		t.Fatal("a device with no presence key can ask")
	}
	if err := world.sidecar.humanInputRefusal(t.Context()); err != ErrHumanInputUnavailable {
		t.Fatalf("a member with no other device was told %v", err)
	}
}

// Over a verified log and the head its base names: the refusal offers the
// member's other device once that one holds a presence key, and never the
// device of another member (HUMAN-7, §37.15).
func TestHumanInputRefusalNamesTheDevice(t *testing.T) {
	net := newTestBridgeCompileNet(t)
	net.namesFile = testConfigMarshal(t, &protocol.ConfigNameTable{Names: []*protocol.ConfigName{
		{SidecarId: net.host.sidecarId.Bytes(), Name: "dana-laptop"},
		{SidecarId: net.peer.sidecarId.Bytes(), Name: "dana-phone"},
		{SidecarId: net.other.sidecarId.Bytes(), Name: "sam-phone"},
	}})
	keys := testPresenceKeys(t)
	net.registerPresenceKey(net.other, keys[0])
	client := &ConfigClient{}
	client.configLog.Store(net.log)
	device := &Sidecar{settings: &SidecarSettings{Clock: &testModelExitClock{now: time.UnixMilli(net.timeMs)}}}
	device.identity = &SidecarIdentity{NetworkId: net.networkId, SidecarId: net.host.sidecarId}
	device.authorities.authority = &ConfigAuthority{client: client}
	device.configFollower.Store(&SidecarConfigFollower{
		sidecar: device, state: NewMonitorValue(SidecarConfigFollowerStanding), client: client,
	})
	hold := func() {
		base := net.log.State().Base()
		held := &configClientLocalHead{version: base.GetConfigVersion(), head: net.view().Head()}
		if copy(held.chain[:], base.GetConfigHeadSha256()) != len(held.chain) {
			t.Fatal("missing head digest")
		}
		client.localHead.Store(held)
	}
	hold()
	if err := device.humanInputRefusal(t.Context()); err != ErrHumanInputUnavailable {
		t.Fatalf("with no presence key of the member's own: %v", err)
	}
	net.registerPresenceKey(net.peer, keys[1])
	hold()
	// a private input's record names the device that asked by the same table
	if name := device.humanInputOwnName(t.Context()); name != "dana-laptop" {
		t.Fatalf("the device calls itself %q", name)
	}
	err := device.humanInputRefusal(t.Context())
	if !errors.Is(err, ErrHumanInputUnavailable) || err.Error() != ErrHumanInputUnavailable.Error()+", such as dana-phone" {
		t.Fatalf("with the phone's presence key registered: %v", err)
	}
}

// The refusal offers the member's own named device whose presence key is
// the newest, and none where no device qualifies (§37.15).
func TestHumanInputDeviceName(t *testing.T) {
	memberId, phone, tablet, desktop := NewId(), NewId(), NewId(), NewId()
	key := func(owner Id, purpose bridge.KeyPurpose, at uint64, revokedAt uint64) *bridge.KeyRow {
		return &bridge.KeyRow{MemberId: owner.Bytes(), Purpose: purpose, Alg: bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256, At: at, RevokedAt: revokedAt}
	}
	const presence = bridge.KeyPurpose_KEY_PURPOSE_PRESENCE
	names := map[Id]string{phone: "dana-phone", tablet: "dana-tablet"}
	for i, test := range []struct {
		keys map[Id][]*bridge.KeyRow
		want string
	}{
		{want: ""},
		{keys: map[Id][]*bridge.KeyRow{phone: {key(memberId, presence, 7, 0)}}, want: "dana-phone"},
		{keys: map[Id][]*bridge.KeyRow{phone: {key(memberId, presence, 7, 0)}, tablet: {key(memberId, presence, 9, 0)}}, want: "dana-tablet"},
		{keys: map[Id][]*bridge.KeyRow{phone: {key(memberId, presence, 7, 0)}, tablet: {key(memberId, presence, 9, 11)}}, want: "dana-phone"},
		{keys: map[Id][]*bridge.KeyRow{phone: {key(NewId(), presence, 7, 0)}}, want: ""},
		{keys: map[Id][]*bridge.KeyRow{phone: {key(memberId, bridge.KeyPurpose_KEY_PURPOSE_SSHSIG, 7, 0)}}, want: ""},
		// a device with no name in the config cannot be told apart by one
		{keys: map[Id][]*bridge.KeyRow{desktop: {key(memberId, presence, 12, 0)}}, want: ""},
	} {
		keysOf := func(deviceId Id) []*bridge.KeyRow { return test.keys[deviceId] }
		if got := humanInputDeviceName([]Id{phone, tablet, desktop}, names, keysOf, memberId); got != test.want {
			t.Errorf("case %d names %q, want %q", i, got, test.want)
		}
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

// A presence check that fails or is dismissed declines nothing in an app either (§37.15): the dialog asks again, says
// that nothing was sent, and the answer that verifies is the one that goes. The first one's buffer is cleared.
func TestHumanInputDeviceAsksAgain(t *testing.T) {
	device, world, request := newTestHumanDevice(t)
	verify := device.check
	checkCount := 0
	check := func(message []byte) (*bridge.WebAuthnEvidence, error) {
		checkCount++
		if checkCount <= 3 {
			return nil, errors.New("the person dismissed the check")
		}
		return verify(message)
	}
	typed, unverified := [][]byte{}, []bool{}
	dialog := func(_ context.Context, shown *HumanInputRequest) (*HumanInputAnswer, error) {
		unverified = append(unverified, shown.Unverified)
		value := []byte("synthetic-try-" + string(rune('1'+len(typed))))
		typed = append(typed, value)
		return &HumanInputAnswer{Uses: []string{""}, Values: [][]byte{value}}, nil
	}
	var host HumanInputHost = &humanInputAppDevice{humanInputDevice: &humanInputDevice{owner: world.sidecar, dialog: dialog, check: check}}
	answer, err := host.Prompt(t.Context(), request)
	if err != nil || string(answer.Values[0]) != "synthetic-try-4" || !slices.Equal(unverified, []bool{false, true, true, true}) || request.Unverified {
		t.Fatalf("after three failed checks the dialogs were %v, the caller's request %t: %v", unverified, request.Unverified, err)
	}
	for i, value := range typed[:3] {
		if !bytes.Equal(value, make([]byte, len(value))) {
			t.Fatalf("try %d kept what was typed", i+1)
		}
	}
	transcript, err := request.Approval(answer.Uses)
	if err != nil || host.Verify(t.Context(), answer.DeviceId, transcript, answer.Proof) != nil {
		t.Fatalf("the verified answer does not fill the call: %v", err)
	}
	if ready, ok := host.(HumanInputReadiness); !ok || !ready.HumanInputReady() {
		t.Fatal("the app's host no longer says that it can ask")
	}
}

// A dialog that ends because its app or the app's key went is no Cancel (§37.17): the request ends once, as a device that
// can't ask, and any other end of a dialog is the person's.
func TestHumanInputDeviceEndIsNoCancel(t *testing.T) {
	for _, ending := range []error{ErrHumanInputUnavailable, ErrHumanInputNotHere, ErrHumanInputDeclined, errors.New("the dialog closed")} {
		device, _, request := newTestHumanDevice(t)
		dialogCount := 0
		device.dialog = func(context.Context, *HumanInputRequest) (*HumanInputAnswer, error) {
			dialogCount++
			return nil, ending
		}
		wants := ErrHumanInputDeclined
		if errors.Is(ending, ErrHumanInputUnavailable) {
			wants = ending
		}
		answer, err := (&humanInputAppDevice{humanInputDevice: device}).Prompt(t.Context(), request)
		if answer != nil || err != wants || dialogCount != 1 {
			t.Errorf("a dialog that ended with %v, %d times: %v", ending, dialogCount, err)
		}
	}
}

// Only the person's Cancel, the call's end or its deadline ends the tries, and none of them waits for another answer.
func TestHumanInputDeviceTriesEnd(t *testing.T) {
	for _, ending := range []string{"cancel", "call", "deadline"} {
		device, world, request := newTestHumanDevice(t)
		ctx, cancel := context.WithCancel(t.Context())
		dialogCount := 0
		device.dialog = func(context.Context, *HumanInputRequest) (*HumanInputAnswer, error) {
			dialogCount++
			if dialogCount == 2 && ending == "cancel" {
				return nil, ErrHumanInputDeclined
			}
			return &HumanInputAnswer{Uses: []string{""}, Values: [][]byte{[]byte("synthetic-private-response")}}, nil
		}
		device.check = func([]byte) (*bridge.WebAuthnEvidence, error) {
			if dialogCount == 2 {
				switch ending {
				case "call":
					cancel()
				case "deadline":
					world.sidecar.clock.(*identityTestClock).advance(time.Minute)
				}
			}
			return nil, errors.New("the person dismissed the check")
		}
		host := &humanInputAppDevice{humanInputDevice: device}
		answer, err := host.Prompt(ctx, request)
		cancel()
		if answer != nil || !errors.Is(err, ErrHumanInputDeclined) || errors.Is(err, errHumanInputUnverified) || dialogCount != 2 {
			t.Fatalf("%s: %d dialogs, then %v", ending, dialogCount, err)
		}
		if _, err := host.Prompt(t.Context(), nil); !errors.Is(err, ErrHumanInputUnavailable) {
			t.Fatalf("%s: no request: %v", ending, err)
		}
	}
}
