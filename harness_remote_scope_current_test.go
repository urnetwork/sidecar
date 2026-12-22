//go:build !ios_extension && !sidecar_http && !js

// Keep one scope per signed discovery, including during a transport open.
package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"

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
	// DUE-17 to DUE-20. Another write of this device, or a check on another host, holds what the scope reads for a
	// moment. That refuses no link: the check waits for it, but not for ever.
	core.settings = DefaultSidecarSettings()
	for _, lock := range []interface {
		Lock()
		Unlock()
	}{&core.enrollLock, &core.stateLock, a.scope.keychain.persistLock} {
		core.settings.Ssh.ScopeBusyTimeout = time.Millisecond
		lock.Lock()
		busy := a.currentScope()
		core.settings.Ssh.ScopeBusyTimeout = time.Hour
		answered, checking := make(chan bool, 1), make(chan struct{})
		go func() {
			close(checking)
			answered <- a.currentScope()
		}()
		<-checking
		lock.Unlock()
		if busy || !<-answered {
			t.Fatal("a check of a busy scope answered while it was busy, or refused it afterwards")
		}
	}
	// DUE-16 to DUE-20. An agent's own repo moves the configuration as its host starts it. That takes no device's right
	// to reach that host away, so its links go on. A new device or a revoked key ends every copy.
	pinned := a.scope.state
	repo := testConfigId("an agent's repo")
	net.mustPost(net.sponsorDevice, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: repo.Bytes(),
		Kind: protocol.RepoKind_REPO_KIND_AGENT, OwnerMemberId: net.member.Bytes()})
	if net.log.State() == pinned || net.log.State().Repo(repo) == nil || a.scope.Current() {
		t.Fatal("the agent's repo did not move the configuration")
	}
	if !a.currentScope() || !b.currentScope() || !opened.currentScope() {
		t.Fatal("an agent's own repo ended the links between its member's devices")
	}
	_, later, _, err := core.remoteHarnessList(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	net.admitRemoteHarnessDevice("third")
	if a.currentScope() || later["device:"+second.sidecarId.String()].currentScope() {
		t.Fatal("the original scope survived a new device")
	}
	_, later, _, err = core.remoteHarnessList(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	c := later["device:"+second.sidecarId.String()]
	if !c.currentScope() {
		t.Fatal("a scope found under the new enrollment does not stand")
	}
	net.mustPost(first, bridge.SignedType_SIGNED_KEY_REVOKE, &protocol.KeyRevoke{Header: net.header(), KeyId: key.KeyId})
	if a.currentScope() || b.currentScope() || opened.currentScope() || c.currentScope() {
		t.Fatal("the original scope survived a signed revocation")
	}
}
