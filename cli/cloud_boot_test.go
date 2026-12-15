// Synthetic boot records. Every serial write goes to a function in the test.

package main

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Keep the production target checked on every CLI test host.
var _ cloudBootConsoleTarget = (*sidecar.Sidecar)(nil)

// The fixture's safety number: genesis bytes 1 to 32 and the hash of a double identity key, bridge.SigningPublicKeySize
// bytes counting up from 33 and wrapping.
const cloudBootConsoleTestSafety = "181321389010923712580488528855425669171074755597313532579892"

// A committed first client, with a hook to deliver the adoption event during a status read.
type cloudBootConsoleFixture struct {
	invite   *cloudBootMetadataInvite
	record   sidecar.SidecarNetworkRecord
	status   sidecar.SidecarStatus
	identity *sidecar.SidecarIdentity
	anchor   *sidecar.SidecarAnchor
	admitted bool
	callback sidecar.SidecarEventFunction
	onRead   func()
}

// Keep the real metadata decoder and the core's safety-number vector on this path.
func newCloudBootConsoleFixture(t *testing.T) *cloudBootConsoleFixture {
	t.Helper()
	bundle := cloudBootMetadataTestBundle(nil)
	for i := range bundle.GenesisSha256 {
		bundle.GenesisSha256[i] = byte(i + 1)
	}
	key := make([]byte, bridge.SigningPublicKeySize)
	for i := range key {
		key[i] = byte(i + 33)
	}
	text := cloudBootMetadataTestText(t, cloudBootMetadataTestKey(5), bundle)
	invite, err := parseCloudBootMetadataInvite([]byte(text), sidecar.DefaultAuthKeySettings())
	if err != nil {
		t.Fatal(err)
	}
	// Enroll erases its bearer before returning. Nothing here requests enrollment.
	invite.credential.Erase()
	id, err := sidecar.ParseId("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	record := sidecar.SidecarNetworkRecord{
		NetworkId: sidecar.Id{1}, ClientId: sidecar.Id{2}, SidecarId: id, Generation: 1,
	}
	return &cloudBootConsoleFixture{
		invite: invite,
		record: record,
		status: sidecar.SidecarStatus{State: sidecar.SidecarStateOffline, Generation: 1},
		identity: &sidecar.SidecarIdentity{
			NetworkId: record.NetworkId, ClientId: record.ClientId, SidecarId: id, Generation: 1, IdentityPublicKey: key,
		},
		anchor: &sidecar.SidecarAnchor{
			GenesisSha256: bytes.Clone(bundle.GenesisSha256), Source: sidecar.SidecarAnchorInvite,
			Head: &bridge.AuthPin{Version: bundle.Head.Version, Chain: bytes.Clone(bundle.Head.Chain)},
		},
	}
}

// The state subscription belongs to one attempt.
func (self *cloudBootConsoleFixture) AddEventCallback(callback sidecar.SidecarEventFunction) func() {
	self.callback = callback
	return func() { self.callback = nil }
}

// The callback can arrive after the snapshot but before its caller waits.
func (self *cloudBootConsoleFixture) Status() sidecar.SidecarStatus {
	snapshot := self.status
	if hook := self.onRead; hook != nil {
		self.onRead = nil
		hook()
	}
	return snapshot
}

// Public material only.
func (self *cloudBootConsoleFixture) Identity() *sidecar.SidecarIdentity {
	return self.identity
}

// A separate copy of the invite's pin.
func (self *cloudBootConsoleFixture) Anchor() (*sidecar.SidecarAnchor, error) {
	return self.anchor, nil
}

// The VM waits for admission by the wizard.
func (self *cloudBootConsoleFixture) Admitted() bool {
	return self.admitted
}

// The T65 reader's vector includes leading zeroes in both fields.
func TestCloudBootConsoleLineVector(t *testing.T) {
	fixture := newCloudBootConsoleFixture(t)
	const digits = "012345678901234567890123456789012345678901234567890123456789"
	const want = "ur-cloud-v1 boot sidecar_id=0123456789abcdef0123456789abcdef safety=" + digits + "\n"
	if line := cloudBootConsoleLine(fixture.record.SidecarId, digits); string(line) != want {
		t.Fatal("the boot line differs from the console parser vector")
	}
}

// A state transition during the first read must wake the writer. Only the derived number goes out.
func TestCloudBootConsolePublishesFirstBindingOnce(t *testing.T) {
	f := newCloudBootConsoleFixture(t)
	f.status = sidecar.SidecarStatus{State: sidecar.SidecarStateUnenrolled}
	f.onRead = func() {
		if f.callback == nil {
			t.Fatal("read the state before subscribing")
		}
		f.status = sidecar.SidecarStatus{State: sidecar.SidecarStateOffline, Generation: 1}
		f.callback(sidecar.SidecarEvent{Kind: sidecar.SidecarEventState})
	}
	settings := defaultCloudBootConsoleSettings()
	settings.DevicePath = "/dev/fixture"
	calls := 0
	// the core's number over the identity key's hash (QD-1731), which the wizard's admitter compares
	number, err := sidecar.SafetyNumber(f.anchor.GenesisSha256, bridge.SigningKeyHash(f.identity.IdentityPublicKey))
	if err != nil || number != cloudBootConsoleTestSafety {
		t.Fatalf("the fixture's safety number is %s", number)
	}
	write := func(device string, line []byte) (int, error) {
		calls++
		const want = "ur-cloud-v1 boot sidecar_id=0123456789abcdef0123456789abcdef safety=" + cloudBootConsoleTestSafety + "\n"
		if device != "/dev/fixture" || string(line) != want {
			t.Fatalf("unexpected device or serial record: %s %q", device, line)
		}
		return len(line), nil
	}
	if err := f.invite.writeCloudBootConsole(t.Context(), f, f.record, settings, write); err != nil {
		t.Fatal(err)
	}
	if err := f.invite.writeCloudBootConsole(t.Context(), f, f.record, settings, write); !errors.Is(err, errCloudBootConsoleClaimed) {
		t.Fatalf("second attempt returned %v", err)
	}
	if calls != 1 || f.callback != nil || f.admitted {
		t.Fatal("unexpected write count, retained subscription or admission")
	}
}

// An unbound, stale, replaced or already admitted identity cannot announce a new first boot.
func TestCloudBootConsoleRefusesUnmatchedEnrollment(t *testing.T) {
	cases := []struct {
		name   string
		change func(*cloudBootConsoleFixture)
	}{
		{name: "unspent", change: func(f *cloudBootConsoleFixture) { f.invite.credential.AuthKey = cloudBootMetadataTestKey(6) }},
		{name: "missing record", change: func(f *cloudBootConsoleFixture) { f.record = sidecar.SidecarNetworkRecord{} }},
		{name: "child", change: func(f *cloudBootConsoleFixture) { f.record.Child = true }},
		{name: "restored", change: func(f *cloudBootConsoleFixture) { f.record.ReplaceRequired = true }},
		{name: "reenrolled", change: func(f *cloudBootConsoleFixture) { f.record.Generation++ }},
		{name: "zero id", change: func(f *cloudBootConsoleFixture) { f.record.SidecarId = sidecar.Id{} }},
		{name: "revoked", change: func(f *cloudBootConsoleFixture) { f.status.State = sidecar.SidecarStateRevoked }},
		{name: "other generation", change: func(f *cloudBootConsoleFixture) { f.status.Generation++ }},
		{name: "no identity", change: func(f *cloudBootConsoleFixture) { f.identity = nil }},
		{name: "other sidecar", change: func(f *cloudBootConsoleFixture) { f.identity.SidecarId[0]++ }},
		{name: "other client", change: func(f *cloudBootConsoleFixture) { f.identity.ClientId[0]++ }},
		{name: "other network", change: func(f *cloudBootConsoleFixture) { f.identity.NetworkId[0]++ }},
		{name: "short key", change: func(f *cloudBootConsoleFixture) { f.identity.IdentityPublicKey = nil }},
		{name: "classical key", change: func(f *cloudBootConsoleFixture) { f.identity.IdentityPublicKey = f.identity.IdentityPublicKey[:32] }},
		{name: "no anchor", change: func(f *cloudBootConsoleFixture) { f.anchor = nil }},
		{name: "first use", change: func(f *cloudBootConsoleFixture) { f.anchor.Source = sidecar.SidecarAnchorFirstUse }},
		{name: "other genesis", change: func(f *cloudBootConsoleFixture) { f.anchor.GenesisSha256[0]++ }},
		{name: "missing head", change: func(f *cloudBootConsoleFixture) { f.anchor.Head = nil }},
		{name: "other version", change: func(f *cloudBootConsoleFixture) { f.anchor.Head.Version++ }},
		{name: "other chain", change: func(f *cloudBootConsoleFixture) { f.anchor.Head.Chain[0]++ }},
		{name: "admitted", change: func(f *cloudBootConsoleFixture) { f.admitted = true }},
		{name: "generation changed", change: func(f *cloudBootConsoleFixture) {
			f.onRead = func() { f.status.Generation++ }
		}},
	}
	for _, c := range cases {
		f := newCloudBootConsoleFixture(t)
		c.change(f)
		err := f.invite.writeCloudBootConsole(t.Context(), f, f.record, nil, func(string, []byte) (int, error) {
			t.Fatalf("%s reached serial output", c.name)
			return 0, nil
		})
		f.invite.credential.Erase()
		if !errors.Is(err, errCloudBootConsoleIdentity) || f.callback != nil {
			t.Fatalf("%s left a callback or returned %v", c.name, err)
		}
	}
}

// Invalid settings or cancellation while waiting cannot touch the device.
func TestCloudBootConsoleRefusesBadDeviceAndCancellation(t *testing.T) {
	f := newCloudBootConsoleFixture(t)
	write := func(string, []byte) (int, error) {
		t.Fatal("unexpected serial write")
		return 0, nil
	}
	settings := defaultCloudBootConsoleSettings()
	for _, device := range []string{"", ".", "fixture", "/tmp/fixture", "/dev/../fixture", "/dev/fixture/child", "/dev/fixture\x00"} {
		settings.DevicePath = device
		if err := f.invite.writeCloudBootConsole(t.Context(), f, f.record, settings, write); !errors.Is(err, errCloudBootConsoleDevice) {
			t.Fatalf("bad device returned %v", err)
		}
	}
	settings.DevicePath = "/dev/fixture"
	settings.IdentityWait = 0
	if err := f.invite.writeCloudBootConsole(t.Context(), f, f.record, settings, write); !errors.Is(err, errCloudBootConsoleDevice) {
		t.Fatalf("invalid wait returned %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f.status = sidecar.SidecarStatus{State: sidecar.SidecarStateUnenrolled}
	f.onRead = cancel
	err := f.invite.writeCloudBootConsole(ctx, f, f.record, nil, write)
	if !errors.Is(err, context.Canceled) || f.callback != nil {
		t.Fatalf("canceled wait retained a callback or returned %v", err)
	}
}

// A short write or failing close leaves the outcome uncertain. Never append a second record.
func TestCloudBootConsoleDoesNotRepeatAmbiguousWrite(t *testing.T) {
	for _, short := range []bool{true, false} {
		f := newCloudBootConsoleFixture(t)
		calls := 0
		write := func(device string, line []byte) (int, error) {
			calls++
			if device != "/dev/ttyS0" {
				t.Fatal("default serial path changed")
			}
			if short {
				return len(line) - 1, nil
			}
			return len(line), errors.New("synthetic close failure")
		}
		if err := f.invite.writeCloudBootConsole(t.Context(), f, f.record, nil, write); err != errCloudBootConsoleWrite {
			t.Fatalf("ambiguous write returned %v", err)
		}
		if err := f.invite.writeCloudBootConsole(t.Context(), f, f.record, nil, write); !errors.Is(err, errCloudBootConsoleClaimed) || calls != 1 {
			t.Fatalf("ambiguous write repeated or returned %v", err)
		}
	}
}
