//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The preview is scoped to its own UI and device. Only a fingerprint
// can cross the control channel.
func testHarnessKeyPreview(t *testing.T, a *HarnessRemoteControl) *HarnessRemoteKeyPreview {
	t.Helper()
	response, err := a.Call(t.Context(), &HarnessRemoteParams{Operation: "register_key_preview"})
	if err != nil || response == nil || response.Key == nil {
		t.Fatalf("preview failed: %v", err)
	}
	identity := a.core.Identity()
	key := response.Key
	if key.Device != identity.SidecarId.String() || key.Network != identity.NetworkId.String() || key.Reference == "" || key.Purpose != "ssh" || !strings.HasPrefix(key.Fingerprint, "SHA256:") {
		t.Fatal("preview omitted reviewed key details")
	}
	var fields map[string]any
	encoded, err := json.Marshal(key)
	if err != nil || json.Unmarshal(encoded, &fields) != nil || len(fields) != 5 {
		t.Fatal("unexpected key material")
	}
	return key
}

// Confirm on a specified control, allowing a deliberate foreign replay.
func testHarnessConfirmKey(t *testing.T, a *HarnessRemoteControl, key *HarnessRemoteKeyPreview, confirmed bool) error {
	t.Helper()
	raw, err := json.Marshal(HarnessRemoteKeyConfirmation{Reference: key.Reference, Confirmed: confirmed})
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.Call(t.Context(), &HarnessRemoteParams{Operation: "register_key", Body: raw})
	return err
}

// A member confirms one specific local key. Replaying a decision, even
// from another confirmed UI, cannot manufacture an authorization.
func TestHarnessRemoteDeviceKey(t *testing.T) {
	device, _, _, transport := newTestSshRegistration(t)
	keys := testSshComponent(t, device)
	first := device.NewHarnessRemoteControl(t.Context())
	other := device.NewHarnessRemoteControl(t.Context())
	defer first.Close()
	defer other.Close()
	if _, err := keys.readSigner(false); err == nil {
		t.Fatal("ordinary access created a key")
	}
	previous := testHarnessKeyPreview(t, first)
	signer, err := keys.readSigner(false)
	if err != nil || previous.Fingerprint != ssh.FingerprintSHA256(signer.PublicKey()) {
		t.Fatalf("wrong fingerprint: %v", err)
	}
	current := testHarnessKeyPreview(t, first)
	if previous.Reference == current.Reference || previous.Fingerprint != current.Fingerprint || testHarnessConfirmKey(t, first, previous, true) == nil || testHarnessConfirmKey(t, other, current, true) == nil {
		t.Fatal("unbound review")
	}
	if testHarnessConfirmKey(t, first, current, false) == nil || testHarnessConfirmKey(t, first, current, true) == nil {
		t.Fatal("decline left a live reference")
	}
	current = testHarnessKeyPreview(t, first)
	for _, body := range []string{
		`{"reference":"X","confirmed":false,"confirmed":true}`,
		`{"reference":"X","Confirmed":true}`,
		`{"reference":"X","confirmed":true,"origin":"person"}`,
		`{"reference":"X","confirmed":true}{}`,
		`{"reference":"X","confirmed":"yes"}`,
	} {
		if _, err := first.Call(t.Context(), &HarnessRemoteParams{Operation: "register_key", Body: []byte(strings.ReplaceAll(body, "X", current.Reference))}); err == nil {
			t.Fatal("malformed confirmation")
		}
	}
	if _, err := first.Call(t.Context(), &HarnessRemoteParams{Operation: "register_key_preview", Harness: "enclave:example"}); err == nil {
		t.Fatal("preview accepted a target")
	}
	if len(transport.posts) != 0 {
		t.Fatal("preview or refused action posted")
	}
	if err := testHarnessConfirmKey(t, first, current, true); err != nil {
		t.Fatal(err)
	}
	if testHarnessConfirmKey(t, first, current, true) == nil {
		t.Fatal("confirmation replay")
	}
	standing := testHarnessKeyPreview(t, other)
	if err := testHarnessConfirmKey(t, other, standing, true); err != nil || len(transport.posts) != 1 {
		t.Fatalf("same-key standing: %v (%d posts)", err, len(transport.posts))
	}
	next := testHarnessKeyPreview(t, first)
	first.Close()
	if testHarnessConfirmKey(t, first, next, true) == nil || first.key != nil {
		t.Fatal("confirmation after close")
	}
}

// Retiring a key or its authority during review revokes the capability.
// The authenticating operation cannot recreate a deleted seed.
func TestHarnessRemoteDeviceKeyRevoked(t *testing.T) {
	device, _, client, transport := newTestSshRegistration(t)
	keys := testSshComponent(t, device)
	control := device.NewHarnessRemoteControl(t.Context())
	defer control.Close()
	name := "ssh/client/" + device.Identity().SidecarId.String()
	previous := testHarnessKeyPreview(t, control)
	if err := device.coreSecrets.Delete(name); err != nil {
		t.Fatal(err)
	}
	if testHarnessConfirmKey(t, control, previous, true) == nil {
		t.Fatal("key deletion ignored")
	}
	if _, err := keys.readSigner(false); err == nil {
		t.Fatal("recreated key on confirmation")
	}
	previous = testHarnessKeyPreview(t, control)
	if err := device.coreSecrets.Put(name, bytes.Repeat([]byte{0x51}, ed25519.SeedSize)); err != nil {
		t.Fatal(err)
	}
	if testHarnessConfirmKey(t, control, previous, true) == nil {
		t.Fatal("replacement key confirmed")
	}
	current := testHarnessKeyPreview(t, control)
	if current.Fingerprint == previous.Fingerprint {
		t.Fatal("fixture did not replace key")
	}
	t.Cleanup(device.InstallAuthority(device.authority()))
	if testHarnessConfirmKey(t, control, current, true) == nil {
		t.Fatal("survived authority change")
	}
	current = testHarnessKeyPreview(t, control)
	device.instance.Lock()
	if err := device.instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	if testHarnessConfirmKey(t, control, current, true) == nil {
		t.Fatal("survived keychain reopen")
	}
	current = testHarnessKeyPreview(t, control)
	client.configLog.Store(transport.net.newReader())
	if testHarnessConfirmKey(t, control, current, true) == nil || len(transport.posts) != 0 {
		t.Fatal("registration on replaced state")
	}
}

// A lost registration response needs a new explicit confirmation. Even
// with the new reference only the original signed bytes are retried.
func TestHarnessRemoteDeviceKeyPending(t *testing.T) {
	device, _, _, transport := newTestSshRegistration(t)
	testSshComponent(t, device)
	a := device.NewHarnessRemoteControl(t.Context())
	defer a.Close()
	first := testHarnessKeyPreview(t, a)
	transport.loseReply = true
	if err := testHarnessConfirmKey(t, a, first, true); !errors.Is(err, ErrSidecarActPending) {
		t.Fatal(err)
	}
	if testHarnessConfirmKey(t, a, first, true) == nil || len(transport.posts) != 1 {
		t.Fatal("automatic resubmission")
	}
	next := testHarnessKeyPreview(t, a)
	if err := testHarnessConfirmKey(t, a, next, true); err != nil || len(transport.posts) != 2 || !bytes.Equal(transport.posts[0], transport.posts[1]) {
		t.Fatalf("pending registration changed: %v", err)
	}
}

// The person's original control must still exist when signing starts,
// even if authority and key have not changed since the preview.
func TestHarnessRemoteDeviceKeyLostControl(t *testing.T) {
	device, _, _, transport := newTestSshRegistration(t)
	testSshComponent(t, device)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a := device.NewHarnessRemoteControl(ctx)
	defer a.Close()
	first := testHarnessKeyPreview(t, a)
	a.presence = func(*Sidecar) SidecarPresenceCheck { a.Close(); return nil }
	if testHarnessConfirmKey(t, a, first, true) == nil || len(transport.posts) != 0 {
		t.Fatal("registration after loss of control")
	}
}

// Returns once asking, the function whose goroutine answers on answered, waits for a configuration its device was told
// of. An answer before that fails the test.
func testAwaitHarnessKeyWait(t *testing.T, name string, asking string, answered <-chan error) {
	t.Helper()
	stacks := make([]byte, 1024*1024)
	for {
		select {
		case err := <-answered:
			t.Fatalf("%s: %s did not wait for the configuration: %v", name, asking, err)
		case <-t.Context().Done():
			t.Fatal(t.Context().Err())
		default:
		}
		for _, stack := range bytes.Split(stacks[:runtime.Stack(stacks, true)], []byte("\n\n")) {
			if bytes.Contains(stack, []byte(asking+"(")) && bytes.Contains(stack, []byte(").waitApplied(")) {
				return
			}
		}
		runtime.Gosched()
	}
}

// SITE-3. Sam registers the laptop's key and confirms the browser's right after, while the laptop's entry is still on
// its way to the browser. The entry changes nothing the browser showed, so the confirmation waits for it and files the
// key. One that never comes refuses, and so does one that takes the confirming device out.
func TestHarnessRemoteDeviceKeyFollowsConfig(t *testing.T) {
	for _, change := range []struct {
		name string
		// the device knows of the entry when the person confirms, and follows it later
		later bool
		post  func(net *testEnclaveNet, laptop testConfigDevice)
		want  error
	}{
		{name: "another device's key, followed", post: func(net *testEnclaveNet, laptop testConfigDevice) {
			net.registerRemoteHarnessKey(laptop, "laptop ssh", bridge.KeyPurpose_KEY_PURPOSE_SSH)
		}},
		{name: "another device's key, on its way", later: true, post: func(net *testEnclaveNet, laptop testConfigDevice) {
			net.registerRemoteHarnessKey(laptop, "laptop ssh", bridge.KeyPurpose_KEY_PURPOSE_SSH)
		}},
		{name: "an entry that never comes", later: true, want: ErrSshDeviceKeyRefused},
		{name: "this device revoked", post: func(net *testEnclaveNet, _ testConfigDevice) {
			net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(net.sponsorDevice, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
		}, want: ErrSshDeviceKeyRefused},
	} {
		device, net, client, transport := newTestSshRegistration(t)
		testSshComponent(t, device)
		laptop := net.admitRemoteHarnessDevice("laptop")
		if err := transport.publish(); err != nil {
			t.Fatal(err)
		}
		client.position = NewMonitorValue(net.n)
		client.stopped = NewMonitorValue[*ConfigForkError](nil)
		if change.post == nil {
			device.settings.Ssh.ConfigWaitTimeout = time.Millisecond
		}
		control := device.NewHarnessRemoteControl(t.Context())
		preview := testHarnessKeyPreview(t, control)
		follow := func() {
			if change.post == nil {
				return
			}
			change.post(net, laptop)
			if err := transport.publish(); err != nil {
				t.Fatal(err)
			}
			client.position.Set(net.n)
		}
		if change.later {
			client.noteHint(net.n + 1)
		} else {
			follow()
		}
		confirmed := make(chan error, 1)
		go func() { confirmed <- testHarnessConfirmKey(t, control, preview, true) }()
		if change.later && change.post != nil {
			testAwaitHarnessKeyWait(t, change.name, "testHarnessConfirmKey", confirmed)
			follow()
		}
		posts := 1
		if change.want != nil {
			posts = 0
		}
		if err := <-confirmed; !errors.Is(err, change.want) || len(transport.posts) != posts {
			t.Fatalf("%s: the confirmation gave %v, want %v, after %d posts", change.name, err, change.want, len(transport.posts))
		}
		control.Close()
	}
}
