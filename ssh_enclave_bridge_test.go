//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Both boot paths retain the measured host keys and nonce history
// when the daemon reserves its bridge.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A broker boot passes the exact state that reached the provisioning poll.
func TestEnclaveSshBindingManagedGuest(t *testing.T) {
	guest, raw, stop := testEnclaveGuestAtPoll(t, &testEnclaveGuestQuoter{}, DefaultEnclaveGuestSettings())
	defer stop()
	bootstrap, err := ParseEnclaveBootstrap(raw, guest.settings.Formats)
	if err != nil {
		t.Fatal(err)
	}
	joined := &EnclaveGuestJoined{Bootstrap: bootstrap, BootstrapBytes: raw, SidecarId: NewId()}
	running := &Sidecar{}
	binding, err := running.NewEnclaveSshBinding(t.Context(), guest, joined)
	if err != nil {
		t.Fatal(err)
	}
	defer binding.Close()
	if binding.ownCloud {
		t.Fatal("a provider's guest passes for one in the person's own cloud")
	}
	if binding.guest != guest || binding.host.device != joined.SidecarId || !bytes.Equal(binding.host.bootstrap, raw) {
		t.Fatal("the bridge lost the broker guest's measured identity")
	}
}

// The maker supplies settings before the join. Session evidence must
// spend a nonce on the same guest as the daemon's answers.
func TestEnclaveSshBindingCloudGuest(t *testing.T) {
	cloud := EnclaveProviderGcp
	raw := testEnclaveCloudBootstrap(t, cloud, NewId())
	world := newTestEnclaveGuestCloudWorld(t, raw, testEnclaveCloudGcpMetadata, cloud)
	ctx, cancel := context.WithCancel(t.Context())
	booted := make(chan error, 1)
	go func() {
		defer close(booted)
		booted <- world.guest.Boot(ctx)
	}()
	defer func() {
		cancel()
		<-booted
	}()
	select {
	case server := <-world.served:
		defer server.Close()
		if _, err := world.sendSettings(t, server, cloud, nil); err != nil {
			t.Fatal(err)
		}
	case err := <-booted:
		t.Fatalf("boot ended before the settings exchange: %v", err)
	}
	if err := <-booted; err != nil {
		t.Fatal(err)
	}
	running := &Sidecar{}
	binding, err := running.NewEnclaveSshBinding(ctx, world.guest, world.joined)
	if err != nil {
		t.Fatal(err)
	}
	defer binding.Close()
	if !binding.ownCloud {
		t.Fatal("a guest in the person's own cloud waits to be asked for evidence")
	}
	if binding.guest != world.guest.guest || !proto.Equal(binding.host.keys, world.answer(t, cloud).GetKeys()) {
		t.Fatal("the bridge lost the measured cloud host")
	}
	nonce := bytes.Repeat([]byte{0x32}, len(world.nonce))
	if _, err := binding.guest.quoteEvidence(ctx, nonce, []byte("synthetic session")); err != nil {
		t.Fatal(err)
	}
	if _, err := world.guest.Evidence(ctx, nonce); !errors.Is(err, ErrEnclaveGuestNonce) {
		t.Fatalf("expected the daemon to reject a spent session nonce, got %v", err)
	}
}

// A forwarding wrapper, an unbooted guest and a different incarnation
// must all be refused before the bridge can accept traffic.
func TestEnclaveSshBindingRequiresMeasuredGuest(t *testing.T) {
	guest, raw, stop := testEnclaveGuestAtPoll(t, &testEnclaveGuestQuoter{}, DefaultEnclaveGuestSettings())
	defer stop()
	bootstrap, err := ParseEnclaveBootstrap(raw, guest.settings.Formats)
	if err != nil {
		t.Fatal(err)
	}
	joined := &EnclaveGuestJoined{Bootstrap: bootstrap, BootstrapBytes: raw, SidecarId: NewId()}
	running := &Sidecar{}
	// Mirror the evidence-only contract at the measured boot boundary.
	type source interface {
		Evidence(context.Context, []byte) (*protocol.EnclaveEvidenceAnswer, error)
	}
	refuse := func(reason string, boot source) {
		t.Helper()
		binding, err := running.NewEnclaveSshBinding(t.Context(), boot, joined)
		if binding != nil || !errors.Is(err, ErrEnclaveDaemonUnavailable) {
			binding.Close()
			t.Fatalf("%s returned an unexpected binding or error: %v", reason, err)
		}
	}
	refuse("missing source", nil)
	refuse("nil managed guest", (*EnclaveGuest)(nil))
	refuse("nil cloud guest", (*EnclaveGuestCloud)(nil))
	refuse("uninitialized cloud guest", &EnclaveGuestCloud{})
	refuse("unbooted guest", &EnclaveGuest{})
	refuse("forwarding wrapper", &struct{ *EnclaveGuest }{EnclaveGuest: guest})
	joined.BootstrapBytes = append(bytes.Clone(raw), 0)
	refuse("changed encoding", guest)
	joined.BootstrapBytes = raw
	bootstrap.Incarnation++
	refuse("changed incarnation", guest)
}
