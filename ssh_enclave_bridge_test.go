//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Both boot paths retain the measured host keys and nonce history
// when the daemon reserves its bridge.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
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

// OPEN-8. Dana's desktop registers its SSH key and her phone starts an agent in her enclave right after, while the
// desktop's entry is still on its way to the enclave, which checks its own key before it reads her models key. The entry
// takes nothing from the enclave, so both that read and the start of its SSH server wait for it. An entry that never comes
// refuses after the bound, one that revokes the enclave refuses once it is followed, and an enrollment that ended
// refuses at once.
func TestEnclaveSshOwnKeyFollowsConfig(t *testing.T) {
	const revoked = "this enclave's host key does not stand in the configuration"
	for _, change := range []struct {
		name string
		post func(net *testEnclaveNet, laptop testConfigDevice)
		// what the refusal says, empty for none
		want  string
		ended bool
	}{
		{name: "another device's key", post: func(net *testEnclaveNet, laptop testConfigDevice) {
			net.registerRemoteHarnessKey(laptop, "laptop ssh", bridge.KeyPurpose_KEY_PURPOSE_SSH)
		}},
		{name: "an entry that never comes", want: "this device knows of configuration "},
		{name: "the enclave revoked", want: revoked, post: func(net *testEnclaveNet, _ testConfigDevice) {
			net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_REVOKE,
				net.revocation(net.incarnation("attach agents"), bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
		}},
		{name: "an enrollment that ended", want: "this enclave's enrollment ended", ended: true},
	} {
		for _, start := range []bool{false, true} {
			if start && change.ended {
				// the server starts under the enrollment that stands
				continue
			}
			caller, _, host := testSshIncarnation(t)
			net, local := caller.net, caller.server.local
			laptop := net.admitRemoteHarnessDevice("laptop")
			synctest.Test(t, func(t *testing.T) {
				client := local.registry.client
				client.ctx = t.Context()
				client.position = NewMonitorValue(net.n)
				client.stopped = NewMonitorValue[*ConfigForkError](nil)
				if change.ended {
					local.active = func() bool { return false }
				}

				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				core := &Sidecar{settings: DefaultSidecarSettings()}
				core.identity = &SidecarIdentity{NetworkId: host.network, SidecarId: host.device, Generation: 1}
				core.authorities.authority = &ConfigAuthority{client: client}
				role := &enclaveHarnessRole{}
				core.settings.Harness.container = role
				read := func(context.Context) (*EnclaveDaemonSponsorSettings, error) {
					return &EnclaveDaemonSponsorSettings{
						Enclave: &EnclaveSettingsFile{Role: "agents", EnclaveId: host.id, Incarnations: []*EnclaveProvisionState{
							{Incarnation: host.incarnation, SidecarId: &host.device, Bootstrap: host.bootstrap},
						}},
						Harness: &MemberHarnessConfigRead{Source: MemberHarnessConfigSourceMissing},
					}, nil
				}
				stop, err := role.start(&enclaveHarnessService{
					ctx: ctx, container: &EnclaveContainer{}, mark: func() {}, check: func(ctx context.Context) error { return ctx.Err() },
					read: func(ctx context.Context) (*MemberHarnessConfigRead, error) {
						settings, err := host.sponsorSettings(ctx, local, read)
						if err != nil {
							return nil, err
						}
						return settings.Harness, nil
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				defer stop()
				use := func() error {
					key, err := core.ModelsKey(ctx)
					if (err == nil) != (key != nil && !key.Unreadable) {
						t.Errorf("%s: the models key reads %+v, %v", change.name, key, err)
					}
					return err
				}
				if start {
					binding := &EnclaveSshBinding{
						bridge: &sshDeviceBridge{owner: core, network: host.network, ctx: ctx, enclave: true}, host: host, cancel: cancel,
					}
					use = func() error {
						service, err := binding.Start(ctx, testConfigDeviceKey("measured host key"))
						if (err == nil) != (service != nil) || (err == nil) != (binding.local != nil) {
							t.Errorf("%s: the server's start answered %v, %v", change.name, service, err)
						}
						return err
					}
				}

				if !change.ended {
					client.noteHint(net.n + 1)
				}
				begun := time.Now()
				done := make(chan error, 1)
				go func() { done <- use() }()
				synctest.Wait()
				if !change.ended {
					select {
					case err := <-done:
						t.Fatalf("%s, start %t: the check did not wait for the configuration: %v", change.name, start, err)
					default:
					}
				}
				if change.post != nil {
					change.post(net, laptop)
					client.position.Set(net.n)
				}
				err = <-done
				if change.want == "" && err != nil || change.want != "" && (!errors.Is(err, ErrSshDeviceKeyRefused) || !strings.Contains(err.Error(), change.want)) {
					t.Fatalf("%s, start %t: the check gave %v, want %q", change.name, start, err, change.want)
				}
				bound := time.Duration(0)
				if change.post == nil && !change.ended {
					bound = local.settings.ConfigWaitTimeout
				}
				if took := time.Since(begun); took != bound {
					t.Fatalf("%s, start %t: the check took %s, want %s", change.name, start, took, bound)
				}
			})
		}
	}
}
