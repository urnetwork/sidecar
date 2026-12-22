//go:build !ios_extension && !sidecar_http && !js

// Keep one scope per signed discovery, including during a transport open.
package sidecar

import (
	"context"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A change to the signed enrollment invalidates every copy. Sharing
// the lock across checks cannot substitute for checking the live state.
func TestRemoteHarnessesTargetsShareCurrentScope(t *testing.T) {
	core, net := testRemoteHarnessController(t)
	first, second := net.admitRemoteHarnessDevice("first"), net.admitRemoteHarnessDevice("second")
	key := net.registerRemoteHarnessKey(first, "first key", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	net.registerRemoteHarnessKey(second, "second key", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	var opened RemoteHarnessTarget
	detach, err := core.InstallRemoteHarnessHost(RemoteHarnessHost{
		Observe: func(context.Context, RemoteHarnessTarget) (*RemoteHarnessObservation, error) {
			return &RemoteHarnessObservation{Allowed: true, Answered: true}, nil
		},
		Open: func(_ context.Context, target RemoteHarnessTarget, _ Id) (*HarnessRemoteSessionArgs, error) {
			opened = target
			return nil, ErrRemoteHarnessUnavailable
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer detach()
	_, targets, host, err := core.remoteHarnessList(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	a := targets["device:"+first.sidecarId.String()]
	b := targets["device:"+second.sidecarId.String()]
	if a.scope == nil || a.scope != b.scope || a.scopeLock == nil || a.scopeLock != b.scopeLock || !a.currentScope() || !b.currentScope() {
		t.Fatal("sibling targets lost the live discovery scope")
	}
	if _, err := core.openRemoteHarnessTarget(t.Context(), host, a, NewId()); !errors.Is(err, ErrRemoteHarnessUnavailable) ||
		opened.scope != a.scope || opened.scopeLock != a.scopeLock {
		t.Fatal("opening a copy replaced its scope", err)
	}
	net.mustPost(first, bridge.SignedType_SIGNED_KEY_REVOKE, &protocol.KeyRevoke{Header: net.header(), KeyId: key.KeyId})
	if a.currentScope() || b.currentScope() || opened.currentScope() {
		t.Fatal("the original scope survived a signed revocation")
	}
}

// A person's live list names this device's own unconfirmed configuration, which asking again answers, and leaves a
// denied grant a bare refusal, which asking again doesn't.
func TestRemoteHarnessesRefusalNamesUnconfirmedScope(t *testing.T) {
	core, net := testRemoteHarnessController(t)
	device := net.admitRemoteHarnessDevice("desktop")
	net.registerRemoteHarnessKey(device, "desktop", bridge.KeyPurpose_KEY_PURPOSE_SSH)
	denied, held := false, false
	header := &HarnessAttachHeader{SidecarId: net.sponsorDevice.sidecarId, Mode: HarnessAttachModeCarried, Origin: HarnessPersonOrigin()}
	detach, err := core.InstallRemoteHarnessHost(RemoteHarnessHost{
		Observe: func(context.Context, RemoteHarnessTarget) (*RemoteHarnessObservation, error) {
			return &RemoteHarnessObservation{Allowed: true, Answered: true}, nil
		},
		Manage: func(context.Context, RemoteHarnessTarget) (*HarnessRemoteSessionArgs, error) {
			caller, receiver := NewHarnessAttachPipe(header, nil)
			t.Cleanup(func() { receiver.Close() })
			if !denied {
				// an enrollment holds this lock while it writes, which the scope check never waits for
				core.enrollLock.Lock()
				held = true
			}
			return &HarnessRemoteSessionArgs{Link: caller, Authorize: func(context.Context, HarnessAttachLink, Id) error {
				if denied {
					return ErrHarnessRpcRefused
				}
				return nil
			}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer detach()
	list, err := core.RemoteHarnessSnapshot(t.Context(), "", true)
	if !held {
		t.Fatalf("the live list never opened the device: %v", err)
	}
	core.enrollLock.Unlock()
	if list != nil || !errors.Is(err, ErrMemberTeamScopeRefused) || !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatalf("the unconfirmed configuration was refused with %v", err)
	}
	denied = true
	if list, err := core.RemoteHarnessSnapshot(t.Context(), "", true); list != nil || !errors.Is(err, ErrHarnessRpcRefused) || errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Fatalf("the denied grant was refused with %v", err)
	}
}
