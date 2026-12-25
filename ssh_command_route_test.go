//go:build !ios_extension && !sidecar_http && !js

package sidecar

// An ssh command's route while this device writes its config (ssh_command_route.go).

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// DUE-24. Following a new repo, which an agent makes as it starts, or another
// write of this device holds what a route's scope reads for a moment. The
// command waits for that, but not for ever, and a scope that ended refuses.
func TestSshCommandRouteWaitsForABusyScope(t *testing.T) {
	core, _, net, scope := newTestMemberTeamScope(t)
	core.settings = DefaultSidecarSettings()
	for name, lock := range map[string]sync.Locker{
		"enrollment":      &core.enrollLock,
		"sidecar":         &core.stateLock,
		"config follower": &scope.follower.stateLock,
		"keychain write":  scope.keychain.persistLock,
	} {
		core.settings.Ssh.ScopeBusyTimeout = time.Millisecond
		lock.Lock()
		// only a wait that ran out answers with the deadline
		if busy, err := core.sshCommandScope(t.Context(), net.ownerMemberId); busy != nil || !errors.Is(err, context.DeadlineExceeded) {
			lock.Unlock()
			t.Fatalf("with the %s lock held a route did not wait for its scope: %v", name, err)
		}
		core.settings.Ssh.ScopeBusyTimeout = time.Hour
		type answer struct {
			scope *MemberTeamScope
			err   error
		}
		answered, asking := make(chan answer, 1), make(chan struct{})
		go func() {
			close(asking)
			scope, err := core.sshCommandScope(t.Context(), net.ownerMemberId)
			answered <- answer{scope: scope, err: err}
		}()
		<-asking
		lock.Unlock()
		if got := <-answered; got.err != nil || got.scope == nil || !got.scope.Current() {
			t.Fatalf("a route was refused once the %s lock was let go: %v", name, got.err)
		}
	}
	core.generationRefused(scope.owner.identity.Generation)
	if ended, err := core.sshCommandScope(t.Context(), net.ownerMemberId); ended != nil || !errors.Is(err, ErrMemberTeamScopeRefused) {
		t.Fatalf("a route got the scope of a generation that ended, %v", err)
	}
}
