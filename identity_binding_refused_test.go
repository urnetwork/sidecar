//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

package sidecar

// A re-enrollment that never finished: the next one goes past it, and a logout removes the client it left.

import (
	"bytes"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"
)

// A re-enrollment whose bind got no answer, and whose client's token api refuses from then on, as one that was removed
// in the network's list or expired while the device was away, keeps the person from nothing: the next enrollment goes
// past it, whichever action it is, as the generation after it where api had bound it. Its client's removal is asked
// for, so it ends where it lives after all.
func TestEnrollGoesPastACandidateWhoseClientApiRefuses(t *testing.T) {
	for _, c := range []struct {
		name string
		// each candidate before the enrollment that lands: whether api bound it, its answer lost
		landed []bool
		// the first candidate is a child's, and the person's next enrollment is not
		child bool
		// api takes the candidate's token again by the next bind
		lives      bool
		generation int64
	}{
		{name: "never bound", landed: []bool{false}, generation: 2},
		{name: "never bound, its client alive", landed: []bool{false}, lives: true, generation: 2},
		{name: "bound", landed: []bool{true}, generation: 3},
		{name: "bound by another action", landed: []bool{true}, child: true, generation: 3},
		{name: "bound, and the next one not", landed: []bool{true, false}, generation: 3},
	} {
		world := newPairTestWorld(t)
		first := world.sidecar.currentIdentity()
		world.sidecar.runningGeneration().tokenManager.Load().end(SidecarReasonRefused)
		awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateUnenrolled, 1))
		func() {
			world.api.stateLock.Lock()
			defer world.api.stateLock.Unlock()
			world.api.identities = true
			world.api.goneBearers = map[string]bool{}
			// runs with api's lock held, in the bind that calls it
			var bindOf func(landed []bool) func()
			bindOf = func(landed []bool) func() {
				return func() {
					world.api.bindRefusal, world.api.onBind = nil, nil
					if len(landed) == 0 {
						if c.lives {
							world.api.goneBearers = nil
						}
						return
					}
					world.api.goneBearers[world.api.bearers[len(world.api.bearers)-1]] = true
					world.api.loseBindReply = landed[0]
					if !landed[0] {
						world.api.bindRefusal = &testApiRefusal{status: http.StatusServiceUnavailable, code: "unavailable"}
					}
					world.api.onBind = bindOf(landed[1:])
				}
			}
			world.api.onBind = bindOf(c.landed)
		}()
		credential, candidateId := &SidecarEnrollCredential{AuthKey: testAuthKeyBearer()}, NewId()
		if c.child {
			credential = testChildCredential(world.api.networkId, NewId(), candidateId)
		}
		for range c.landed {
			if err := world.sidecar.Enroll(t.Context(), credential); !errors.Is(err, ErrSidecarBindingPending) {
				t.Fatalf("%s: a bind with no answer: %v", c.name, err)
			}
		}
		if c.child {
			// the run loop's own try, which another action's enrollment leaves the candidate to
			err := func() error {
				world.sidecar.enrollLock.Lock()
				defer world.sidecar.enrollLock.Unlock()
				_, err := world.sidecar.resumeBinding(t.Context(), &world.api.networkId, false, sidecarBindingSource{operation: bindingRecovery}, nil)
				return err
			}()
			if !errors.Is(err, ErrSidecarBindingPending) {
				t.Fatalf("%s: the recovery of a refused candidate: %v", c.name, err)
			}
		}
		if err := world.enroll(t.Context()); err != nil {
			t.Fatalf("%s: the next enrollment: %v", c.name, err)
		}
		awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, c.generation))
		<-world.sidecar.runningGeneration().replacedDone
		identity := world.sidecar.currentIdentity()
		if identity.SidecarId != first.SidecarId || !bytes.Equal(identity.IdentityPublicKey, first.IdentityPublicKey) ||
			identity.ClientId == first.ClientId || identity.ClientId == candidateId {
			t.Errorf("%s: enrolled as %+v after %+v", c.name, identity, first)
		}
		want := []Id{first.ClientId}
		if c.lives {
			func() {
				world.api.stateLock.Lock()
				defer world.api.stateLock.Unlock()
				want = append(want, world.api.clients[1])
			}()
		}
		if removed := world.api.removedSoFar(); !slices.Equal(removed, want) {
			t.Errorf("%s: removed %v, want %v", c.name, removed, want)
		}
		if kept, err := world.sidecar.pendingReplacedRemoves(); err != nil || len(kept) != 0 {
			t.Errorf("%s: %d removals kept: %v", c.name, len(kept), err)
		}
	}
}

// A logout removes the client of a re-enrollment whose binding never finished before it wipes that client's token, the
// only credential that names it: api bound it to nothing, so no sign-out ends it, and after a confirmed rejection none
// is signed. It asks for a replaced client's kept removal then too, though the Sidecar holds no identity meanwhile.
func TestLogoutRemovesThePendingBindingsClient(t *testing.T) {
	for _, live := range []bool{false, true} {
		world := newPairTestWorld(t)
		first := world.sidecar.currentIdentity()
		// the start's own post of the kept removals has run, so only the logout posts
		<-world.sidecar.runningGeneration().replacedDone
		if !live {
			world.sidecar.runningGeneration().tokenManager.Load().end(SidecarReasonRefused)
			awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateUnenrolled, 1))
		}
		func() {
			world.api.stateLock.Lock()
			defer world.api.stateLock.Unlock()
			world.api.bindRefusal = &testApiRefusal{status: http.StatusServiceUnavailable, code: "unavailable"}
		}()
		replacedId, candidateId := NewId(), NewId()
		replaced := &sidecarPendingRemove{id: replacedId.String(), replacedByJwt: testMemberTokenOf(first.NetworkId, replacedId, nil)}
		if err := world.sidecar.keepPendingRemove(replaced); err != nil {
			t.Fatal(err)
		}
		want := []Id{replacedId, candidateId}
		var err error
		if live {
			world.installAuthority(t, nil)
			want = []Id{replacedId, first.ClientId, candidateId}
			err = world.sidecar.Pair(t.Context(), testPairChildToken(world.api.networkId, candidateId, true))
		} else {
			err = world.sidecar.Enroll(t.Context(), testChildCredential(world.api.networkId, NewId(), candidateId))
		}
		if !errors.Is(err, ErrSidecarBindingPending) {
			t.Fatalf("live %t: a bind api could not take: %v", live, err)
		}
		if !live {
			// as the run loop's pass leaves the Sidecar after its own try at the binding
			world.sidecar.setIdentity(nil, nil)
		}
		if err := world.logoutWithin(t, testScaled(20*time.Second)); err != nil {
			t.Fatalf("live %t: %v", live, err)
		}
		if removed := world.api.removedSoFar(); !slices.Equal(removed, want) {
			t.Errorf("live %t: removed %v, want %v", live, removed, want)
		}
		if files := networkFiles(t, world.backend, first.NetworkId); len(files) != 0 {
			t.Errorf("live %t: the logout left %d network files", live, len(files))
		}
	}
}
