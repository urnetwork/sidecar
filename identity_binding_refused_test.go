//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

package sidecar

// A re-enrollment that never finished: the next one goes past it, and a logout removes the client it left.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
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
		candidateId := NewId()
		for range c.landed {
			// a credential for each try, since Enroll erases the one it takes
			credential := &SidecarEnrollCredential{AuthKey: testAuthKeyBearer()}
			if c.child {
				credential = testChildCredential(world.api.networkId, NewId(), candidateId)
			}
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

// A pairing whose bind got no answer holds up no later one, though the device still runs on its old client, so that no
// pass of the run loop posts the candidate again: an app mints a child for each try. The next pairing finishes the earlier
// one first, or goes past it where api refuses its client by then, and its own child binds after it.
func TestPairAfterAPairingThatGotNoAnswer(t *testing.T) {
	for _, c := range []struct {
		name string
		// api bound the earlier child, its answer lost
		landed bool
		// api refuses the earlier child's token by the next pairing
		gone       bool
		generation int64
	}{
		{name: "never bound", generation: 3},
		{name: "bound", landed: true, generation: 3},
		{name: "never bound, its client gone", gone: true, generation: 2},
		{name: "bound, its client gone", landed: true, gone: true, generation: 3},
	} {
		world := newPairTestWorld(t)
		first := world.sidecar.currentIdentity()
		earlierId, childId := NewId(), NewId()
		earlierByJwt := testPairChildToken(world.api.networkId, earlierId, true)
		world.loseBind(c.landed)
		if err := world.sidecar.Pair(t.Context(), earlierByJwt); !errors.Is(err, ErrSidecarBindingPending) {
			t.Fatalf("%s: a bind with no answer: %v", c.name, err)
		}
		if status := world.sidecar.Status(); status.State != SidecarStateOnline || status.Generation != 1 {
			t.Fatalf("%s: the device does not run on its old client: %+v", c.name, status)
		}
		world.bindAgain(c.gone, earlierByJwt)
		if err := world.sidecar.Pair(t.Context(), testPairChildToken(world.api.networkId, childId, true)); err != nil {
			t.Fatalf("%s: the next pairing: %v", c.name, err)
		}
		awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, c.generation))
		<-world.sidecar.runningGeneration().replacedDone
		if identity := world.sidecar.currentIdentity(); identity.SidecarId != first.SidecarId || identity.ClientId != childId || !world.sidecar.Paired() {
			t.Errorf("%s: paired as %+v after %+v", c.name, identity, first)
		}
		want := []Id{first.ClientId}
		if !c.gone {
			want = append(want, earlierId)
		}
		if removed := world.api.removedSoFar(); !slices.Equal(removed, want) {
			t.Errorf("%s: removed %v, want %v", c.name, removed, want)
		}
	}
}

// A pairing tried again with the very child whose bind got no answer never goes past that child, where one host of api's
// refuses its token for a while: api binds a client once, and the removal of the one passed would end the one the device
// then runs on. It is told of the refusal, and the next try finishes the child.
func TestPairWithTheSameChildNeverGoesPastIt(t *testing.T) {
	for _, landed := range []bool{false, true} {
		world := newPairTestWorld(t)
		first := world.sidecar.currentIdentity()
		childId := NewId()
		childByJwt := testPairChildToken(world.api.networkId, childId, true)
		world.loseBind(landed)
		if err := world.sidecar.Pair(t.Context(), childByJwt); !errors.Is(err, ErrSidecarBindingPending) {
			t.Fatalf("landed %t: a bind with no answer: %v", landed, err)
		}
		world.bindAgain(true, childByJwt)
		if err := world.sidecar.Pair(t.Context(), childByJwt); !errors.Is(err, ErrSidecarBindingPending) || !sidecarBearerRefused(err) {
			t.Fatalf("landed %t: the same child while api refuses its token: %v", landed, err)
		}
		func() {
			world.api.stateLock.Lock()
			defer world.api.stateLock.Unlock()
			world.api.goneBearers = nil
		}()
		if err := world.sidecar.Pair(t.Context(), childByJwt); err != nil {
			t.Fatalf("landed %t: the same child once api takes its token: %v", landed, err)
		}
		awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 2))
		<-world.sidecar.runningGeneration().replacedDone
		if identity := world.sidecar.currentIdentity(); identity.ClientId != childId || identity.SidecarId != first.SidecarId {
			t.Errorf("landed %t: paired as %+v after %+v", landed, identity, first)
		}
		if removed := world.api.removedSoFar(); !slices.Equal(removed, []Id{first.ClientId}) {
			t.Errorf("landed %t: removed %v, want the old client %s alone and not the child %s", landed, removed, first.ClientId, childId)
		}
	}
}

// A candidate that an earlier build wrote as going past its own client ends without a removal of that client.
func TestABindingThatPassedItsOwnClientKeepsIt(t *testing.T) {
	world := newPairTestWorld(t)
	first := world.sidecar.currentIdentity()
	childId := NewId()
	childByJwt := testPairChildToken(world.api.networkId, childId, true)
	world.loseBind(false)
	if err := world.sidecar.Pair(t.Context(), childByJwt); !errors.Is(err, ErrSidecarBindingPending) {
		t.Fatalf("a bind with no answer: %v", err)
	}
	secrets := world.instance.secrets(first.NetworkId, sidecarCoreSecretsNamespace)
	pending, err := loadSidecarPendingBinding(secrets)
	if err != nil || pending == nil {
		t.Fatalf("the candidate was not kept: %v", err)
	}
	pending.PassedByJwt = childByJwt
	encoded, err := json.Marshal(pending)
	if err != nil {
		t.Fatal(err)
	}
	if err := secrets.Put(sidecarPendingBindingName, encoded); err != nil {
		t.Fatal(err)
	}
	world.bindAgain(false, "")
	if err := world.sidecar.Pair(t.Context(), childByJwt); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 2))
	<-world.sidecar.runningGeneration().replacedDone
	if removed := world.api.removedSoFar(); !slices.Equal(removed, []Id{first.ClientId}) {
		t.Errorf("removed %v, want the old client %s alone and not the child %s", removed, first.ClientId, childId)
	}
}

// ur login after such a pairing finishes it and says so, as it has no client of its own yet; the next one unpairs the
// device, as after any pairing.
func TestLoginAfterAPairingThatGotNoAnswer(t *testing.T) {
	world := newPairTestWorld(t)
	world.loseBind(false)
	childId := NewId()
	if err := world.sidecar.Pair(t.Context(), testPairChildToken(world.api.networkId, childId, true)); !errors.Is(err, ErrSidecarBindingPending) {
		t.Fatalf("a bind with no answer: %v", err)
	}
	world.bindAgain(false, "")
	if err := world.enroll(t.Context()); !errors.Is(err, ErrSidecarBindingPending) {
		t.Fatalf("a login over the pairing: %v", err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 2))
	if identity := world.sidecar.currentIdentity(); identity.ClientId != childId || !world.sidecar.Paired() {
		t.Fatalf("the pairing was not finished: %+v", identity)
	}
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 3))
	if world.sidecar.Paired() {
		t.Error("the login left the device paired")
	}
}

// Has the next bind get no answer the device can act on: bound with its answer lost where landed says so, and refused as
// by an api that is away otherwise, until bindAgain.
func (self *testEnrollWorld) loseBind(landed bool) {
	self.api.stateLock.Lock()
	defer self.api.stateLock.Unlock()
	self.api.identities, self.api.loseBindReply = true, landed
	if !landed {
		self.api.bindRefusal = &testApiRefusal{status: http.StatusServiceUnavailable, code: "unavailable"}
	}
}

// Has api take binds again, and refuse byJwt from now on where gone says so.
func (self *testEnrollWorld) bindAgain(gone bool, byJwt string) {
	self.api.stateLock.Lock()
	defer self.api.stateLock.Unlock()
	self.api.bindRefusal = nil
	if gone {
		self.api.goneBearers = map[string]bool{byJwt: true}
	}
}

// A device that ran on its old client beside a pairing that got no answer runs on it after a restart too, once api refuses
// the child: api never bound the child, so the old client is the device's still. The next pairing goes past the child. Where
// api had bound it, the old client is no longer the device's, and it waits for the person.
func TestStartRunsTheOldClientWhereACandidatesClientIsGone(t *testing.T) {
	for _, landed := range []bool{false, true} {
		world := newPairTestWorld(t)
		first := world.sidecar.currentIdentity()
		goneByJwt := testPairChildToken(world.api.networkId, NewId(), true)
		world.loseBind(landed)
		if err := world.sidecar.Pair(t.Context(), goneByJwt); !errors.Is(err, ErrSidecarBindingPending) {
			t.Fatalf("landed %t: a bind with no answer: %v", landed, err)
		}
		if err := world.sidecar.CloseAndWait(t.Context()); err != nil {
			t.Fatal(err)
		}
		world.instance.Close()
		world.bindAgain(true, goneByJwt)
		instance := newInstanceOn(t, world.backend, newFakeKeyStore())
		running := newTestRunningSidecar(t, instance, &world.api.networkId, testSidecarSettings(newTestSidecarPlatform()))
		running.sidecarApi.setTransport(world.api)
		if err := instance.Unlock(testPass); err != nil {
			t.Fatal(err)
		}
		generation := int64(2)
		if landed {
			generation = 3
			awaitSidecarStatus(t, running, atStatus(SidecarStateUnenrolled, 0))
			if running.runningGeneration() != nil {
				t.Error("the client a bound child replaced runs again")
			}
		} else {
			awaitSidecarStatus(t, running, atStatus(SidecarStateOffline, 1))
			if identity := running.Identity(); identity == nil || identity.ClientId != first.ClientId || running.Paired() {
				t.Errorf("the device runs as %+v, not as %+v", identity, first)
			}
		}
		childId := NewId()
		if err := running.Pair(t.Context(), testPairChildToken(world.api.networkId, childId, true)); err != nil {
			t.Fatalf("landed %t: the next pairing: %v", landed, err)
		}
		awaitSidecarStatus(t, running, atStatus(SidecarStateOffline, generation))
		if identity := running.Identity(); identity == nil || identity.ClientId != childId {
			t.Errorf("landed %t: paired as %+v", landed, identity)
		}
	}
}

// An enrollment that goes past a refused candidate still ends that one's client where it lives after all, though the
// device was killed as soon as the new candidate was written: the new one names the client until it is bound.
func TestAKillAfterACandidateWasPassedKeepsItsRemoval(t *testing.T) {
	world := newPairTestWorld(t)
	first := world.sidecar.currentIdentity()
	world.sidecar.runningGeneration().tokenManager.Load().end(SidecarReasonRefused)
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateUnenrolled, 1))
	world.loseBind(false)
	if err := world.enroll(t.Context()); !errors.Is(err, ErrSidecarBindingPending) {
		t.Fatalf("a bind with no answer: %v", err)
	}
	secrets := world.instance.secrets(first.NetworkId, sidecarCoreSecretsNamespace)
	passed, err := loadSidecarPendingBinding(secrets)
	if err != nil || passed == nil {
		t.Fatalf("the candidate was not kept: %v", err)
	}
	func() {
		world.api.stateLock.Lock()
		defer world.api.stateLock.Unlock()
		world.api.goneBearers = map[string]bool{passed.ByJwt: true}
	}()
	if err := world.enroll(t.Context()); !errors.Is(err, ErrSidecarBindingPending) {
		t.Fatalf("the enrollment that goes past it, unanswered too: %v", err)
	}
	// what a kill between the candidate's write and the removal's leaves
	_, passedId, _ := sidecarJwtClient(passed.ByJwt)
	if err := secrets.Delete(sidecarPendingReplacedPrefix + passedId.String()); err != nil {
		t.Fatal(err)
	}
	func() {
		// api takes the refused token again
		world.api.stateLock.Lock()
		defer world.api.stateLock.Unlock()
		world.api.bindRefusal, world.api.goneBearers = nil, nil
	}()
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 2))
	<-world.sidecar.runningGeneration().replacedDone
	if removed, want := world.api.removedSoFar(), []Id{first.ClientId, passedId}; !slices.Equal(removed, want) {
		t.Errorf("removed %v, want %v", removed, want)
	}
}

// A logout whose removal of a pending binding's client api never answers still wipes within its caller's time: the device
// is signed out by then, and one that kept its keys could not be asked to log out again.
func TestLogoutWipesInTimeWhereAPendingBindingsRemovalHangs(t *testing.T) {
	world := newPairTestWorld(t)
	first := world.sidecar.currentIdentity()
	<-world.sidecar.runningGeneration().replacedDone
	world.installAuthority(t, nil)
	candidateByJwt := testPairChildToken(world.api.networkId, NewId(), true)
	world.loseBind(false)
	if err := world.sidecar.Pair(t.Context(), candidateByJwt); !errors.Is(err, ErrSidecarBindingPending) {
		t.Fatalf("a bind with no answer: %v", err)
	}
	world.sidecar.settings.ReplacedRemoveTimeout = testScaled(time.Minute)
	world.api.hangRemovalsOf(candidateByJwt)
	if err := world.logoutWithin(t, testScaled(6*time.Second)); err != nil {
		t.Fatalf("the logout: %v", err)
	}
	if files := networkFiles(t, world.backend, first.NetworkId); len(files) != 0 {
		t.Errorf("the logout left %d network files", len(files))
	}
}

// A device that starts with a binding api does not finish holds no identity, while the network's log still admits it and
// its client lives. Its logout signs and posts the sign-out all the same, with the identity and the token its keychain
// holds, where the person was told that nothing is enrolled and the client and the keys stayed. A copy of another
// machine's device signs nothing: the device it names lives on there.
func TestLogoutSignsOutWithABindingThatDoesNotFinish(t *testing.T) {
	for _, copied := range []bool{false, true} {
		world := newPairTestWorld(t)
		first := world.sidecar.currentIdentity()
		func() {
			world.api.stateLock.Lock()
			defer world.api.stateLock.Unlock()
			world.api.bindRefusal = &testApiRefusal{status: http.StatusServiceUnavailable, code: "unavailable"}
		}()
		candidateId := NewId()
		if err := world.sidecar.Pair(t.Context(), testPairChildToken(world.api.networkId, candidateId, true)); !errors.Is(err, ErrSidecarBindingPending) {
			t.Fatalf("copied %t: a bind api could not take: %v", copied, err)
		}
		if err := world.sidecar.CloseAndWait(t.Context()); err != nil {
			t.Fatal(err)
		}
		if copied {
			record := world.instance.Networks()[0]
			record.ReplaceRequired = true
			if err := world.instance.RecordNetwork(record); err != nil {
				t.Fatal(err)
			}
		}
		world.instance.Close()
		instance := newInstanceOn(t, world.backend, newFakeKeyStore())
		world.sidecar = newTestRunningSidecar(t, instance, &world.api.networkId, testSidecarSettings(newTestSidecarPlatform()))
		world.sidecar.sidecarApi.setTransport(world.api)
		if err := instance.Unlock(testPass); err != nil {
			t.Fatal(err)
		}
		awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateUnenrolled, 0))
		if identity := world.sidecar.currentIdentity(); identity != nil {
			t.Fatalf("copied %t: a start with the binding pending holds %+v", copied, identity)
		}
		installTestRevocationAuthority(t, world.sidecar, first.SidecarId, testAdmissionRow(first.SidecarId, 0))

		err := world.logoutWithin(t, testScaled(20*time.Second))
		posted := func() int {
			world.api.stateLock.Lock()
			defer world.api.stateLock.Unlock()
			return len(world.api.deltaPosts)
		}()
		removed, files := world.api.removedSoFar(), networkFiles(t, world.backend, first.NetworkId)
		if copied {
			if !errors.Is(err, ErrSidecarNoIdentity) || posted != 0 || len(removed) != 0 || len(files) == 0 {
				t.Errorf("a copy's logout: %v, %d statements, removed %v, %d network files", err, posted, removed, len(files))
			}
			continue
		}
		if err != nil || posted != 1 || !slices.Equal(removed, []Id{first.ClientId, candidateId}) || len(files) != 0 {
			t.Errorf("the logout: %v, %d statements, removed %v, want %v, %d network files", err, posted, removed, []Id{first.ClientId, candidateId}, len(files))
		}
		if byJwt := world.sidecar.sidecarApi.currentByJwt(); byJwt != "" {
			t.Error("the logout left the removed client's token installed")
		}
	}
}

// Leaves the device with a pairing whose bind got no answer, and starts it again on its files with settings and
// transport, nil for the world's api. Answers the child of the pairing.
func (self *testEnrollWorld) startWithPendingPairing(t *testing.T, settings *SidecarSettings, transport http.RoundTripper) Id {
	t.Helper()
	childId := NewId()
	self.loseBind(false)
	if err := self.sidecar.Pair(t.Context(), testPairChildToken(self.api.networkId, childId, true)); !errors.Is(err, ErrSidecarBindingPending) {
		t.Fatalf("a bind with no answer: %v", err)
	}
	self.startAgain(t, settings, transport)
	return childId
}

// An api that leaves the first binds without an answer, until their requests end.
type testHangingBinds struct {
	http.RoundTripper
	// how many binds more get no answer
	left atomic.Int64
}

func (self *testHangingBinds) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Path != "/sidecar/bind" || self.left.Add(-1) < 0 {
		return self.RoundTripper.RoundTrip(request)
	}
	<-request.Context().Done()
	return nil, request.Context().Err()
}

// A start whose pending binding api never answers doesn't wait for it without end, which held up a lock, a logout and an
// enrollment, and it asks again by itself: once api answers, the device runs on the child with nobody's help. Api leaves
// more binds without an answer than the loop makes on its own at a start, one as the instance opens and one after its look
// at the host's stores, so only the device's own next try reaches the answer.
func TestAStartTriesItsPendingBindingAgainByItself(t *testing.T) {
	world := newPairTestWorld(t)
	settings := testSidecarSettings(newTestSidecarPlatform())
	settings.PendingBindingTimeout = testScaled(200 * time.Millisecond)
	settings.PendingBindingRetryInterval = testScaled(50 * time.Millisecond)
	hanging := &testHangingBinds{RoundTripper: world.api}
	hanging.left.Store(5)
	childId := world.startWithPendingPairing(t, settings, hanging)
	world.bindAgain(false, "")
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateUnenrolled, 0))
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 2))
	if identity := world.sidecar.Identity(); identity == nil || identity.ClientId != childId {
		t.Errorf("the device runs as %+v, not on the child %s", identity, childId)
	}
}

// Settings that leave the pending binding's times out take the defaults' own, so the two never differ.
func TestPendingBindingTimesLeftOutAreTheDefaults(t *testing.T) {
	defaults := DefaultSidecarSettings()
	left := &SidecarSettings{}
	if left.pendingBindingTimeout() != defaults.PendingBindingTimeout || defaults.PendingBindingTimeout <= 0 {
		t.Errorf("a start's try at a pending binding has %s, by default %s", left.pendingBindingTimeout(), defaults.PendingBindingTimeout)
	}
	if left.pendingBindingRetryInterval() != defaults.PendingBindingRetryInterval || defaults.PendingBindingRetryInterval <= 0 {
		t.Errorf("a pending binding goes again after %s, by default %s", left.pendingBindingRetryInterval(), defaults.PendingBindingRetryInterval)
	}
}

// A start whose pending binding api refuses for good, as for a generation that another copy of the device bound, goes on
// with the client it has in the same pass. It ran none until something else woke the loop, which could take an hour. The
// device's clock stands still, so the loop makes that one pass alone: neither the retry interval nor its look at the host's
// stores, which is due as it starts and may come after the refusal, wakes it again.
func TestAStartGoesOnWhereApiRefusesItsPendingBindingForGood(t *testing.T) {
	world := newPairTestWorld(t)
	first := world.sidecar.currentIdentity()
	settings := testSidecarSettings(newTestSidecarPlatform())
	clock := newTestEnvelopeClock()
	clock.now = time.Now()
	settings.Clock = clock
	conflict := testRefusingBinds{RoundTripper: world.api, refusal: &testApiRefusal{status: http.StatusConflict, code: SidecarApiCodeGenerationConflict}}
	childId := world.startWithPendingPairing(t, settings, conflict)
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	if identity := world.sidecar.Identity(); identity == nil || identity.ClientId != first.ClientId || world.sidecar.Paired() {
		t.Errorf("the device runs as %+v, not as %+v", identity, first)
	}
	if removed := world.api.removedSoFar(); !slices.Equal(removed, []Id{childId}) {
		t.Errorf("removed %v, want the child %s alone", removed, childId)
	}
}

// An api that answers every bind with refusal.
type testRefusingBinds struct {
	http.RoundTripper
	refusal *testApiRefusal
}

func (self testRefusingBinds) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Path != "/sidecar/bind" {
		return self.RoundTripper.RoundTrip(request)
	}
	return testApiAnswer(self.refusal.status, map[string]string{"error": "synthetic refusal", "code": self.refusal.code})
}

// No network: every request ends unanswered.
type testNoNetwork struct{}

func (testNoNetwork) RoundTrip(request *http.Request) (*http.Response, error) {
	return nil, errors.New("synthetic: no route to api")
}

// A device that api let go on beside a pairing whose child it refuses goes on after a start with no network too: api said
// that the old client is the device's, and such a start hears nothing else. It ran no client then. Once api names the
// child's binding as the newest, the device waits for the person, also at a start with no network after that.
func TestAStartWithNoNetworkRunsBesideARefusedCandidate(t *testing.T) {
	world := newPairTestWorld(t)
	first := world.sidecar.currentIdentity()
	settingsOf := func() *SidecarSettings {
		settings := testSidecarSettings(newTestSidecarPlatform())
		settings.PendingBindingRetryInterval = time.Hour
		return settings
	}
	childByJwt := testPairChildToken(world.api.networkId, NewId(), true)
	world.loseBind(false)
	if err := world.sidecar.Pair(t.Context(), childByJwt); !errors.Is(err, ErrSidecarBindingPending) {
		t.Fatalf("a bind with no answer: %v", err)
	}
	world.bindAgain(true, childByJwt)
	for _, transport := range []http.RoundTripper{nil, testNoNetwork{}} {
		world.startAgain(t, settingsOf(), transport)
		awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
		if identity := world.sidecar.Identity(); identity == nil || identity.ClientId != first.ClientId {
			t.Fatalf("with the network %t the device runs as %+v, not as %+v", transport == nil, identity, first)
		}
	}
	pending, err := loadSidecarPendingBinding(world.instance.secrets(first.NetworkId, sidecarCoreSecretsNamespace))
	if err != nil || pending == nil {
		t.Fatalf("the candidate was not kept: %v", err)
	}
	func() {
		world.api.stateLock.Lock()
		defer world.api.stateLock.Unlock()
		world.api.bindingsBy[first.SidecarId] = pending.Signed
	}()
	for _, transport := range []http.RoundTripper{nil, testNoNetwork{}} {
		world.startAgain(t, settingsOf(), transport)
		awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateUnenrolled, 0))
		if world.sidecar.runningGeneration() != nil {
			t.Errorf("with the network %t the client that a bound child replaced runs", transport == nil)
		}
	}
}

// What else the device does holds its enrollment for a moment, as the support client's first look while the device starts,
// and the run loop's pass at a start can meet that. It judged no pending binding then and started the client the device
// had, and as the loop judges none while a client runs, one that api had replaced ran until the next start. The pass
// starts none now, says that the keychain still opens and counts as unsettled, and the loop judges the binding by itself
// once the enrollment is free. Nothing else wakes it here: the device's clock stands still.
func TestAStartJudgesItsPendingBindingOnceTheEnrollmentIsFree(t *testing.T) {
	ended, end := context.WithCancel(t.Context())
	end()
	for _, c := range []struct {
		name string
		// a pairing got no answer, and whether api bound its child
		pending, bound bool
		// api refuses the child's token by the start
		gone       bool
		state      SidecarState
		generation int64
	}{
		{name: "a child that api bound and then refused", pending: true, bound: true, gone: true, state: SidecarStateUnenrolled},
		{name: "a child that api never bound and refuses", pending: true, gone: true, state: SidecarStateOffline, generation: 1},
		{name: "a child that api takes", pending: true, state: SidecarStateOffline, generation: 2},
		{name: "no pairing", state: SidecarStateOffline, generation: 1},
	} {
		world := newPairTestWorld(t)
		clientId := world.sidecar.currentIdentity().ClientId
		if c.pending {
			childId := NewId()
			childByJwt := testPairChildToken(world.api.networkId, childId, true)
			world.loseBind(c.bound)
			if err := world.sidecar.Pair(t.Context(), childByJwt); !errors.Is(err, ErrSidecarBindingPending) {
				t.Fatalf("%s: a bind with no answer: %v", c.name, err)
			}
			world.bindAgain(c.gone, childByJwt)
			if !c.gone {
				clientId = childId
			}
		}
		settings := testSidecarSettings(newTestSidecarPlatform())
		clock := newTestEnvelopeClock()
		clock.now = time.Now()
		settings.Clock = clock
		world.startAgainLocked(t, settings, nil)
		running := world.sidecar

		running.enrollLock.Lock()
		free := sync.OnceFunc(running.enrollLock.Unlock)
		// before the sidecar's close, which waits for its loop
		t.Cleanup(free)
		if err := world.instance.Unlock(testPass); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			// whoever holds the enrollment may wait for a pass, as a logout does, and gets it
			running.wake()
			if !running.awaitRunLoop(t.Context(), running.wakes.Value()) {
				t.Fatalf("%s: no pass while the enrollment is held", c.name)
			}
		}
		if c.pending {
			if generation := running.runningGeneration(); generation != nil {
				t.Errorf("%s: a pass that judged no binding started generation %d", c.name, generation.generation)
			}
			if status := running.Status(); status.State != SidecarStateLocked || !status.Opening {
				t.Errorf("%s: a start that waits for the enrollment is %+v", c.name, status)
			}
			for name, wait := range map[string]func(ctx context.Context) error{
				"a host's look": running.WaitSettled, "an unlock": running.awaitUnlocked, "the next enrollment": running.awaitUnlockReconciled,
			} {
				if err := wait(ended); !errors.Is(err, context.Canceled) {
					t.Errorf("%s: %s does not wait for the binding: %v", c.name, name, err)
				}
			}
			free()
		}
		// with no binding to judge, the client runs while the enrollment is still held
		if err := running.WaitSettled(t.Context()); err != nil {
			t.Fatal(err)
		}
		if status := running.Status(); status.State != c.state || status.Generation != c.generation {
			t.Errorf("%s: the device is %+v, not %s at generation %d", c.name, status, c.state, c.generation)
		}
		if generation := running.runningGeneration(); (generation != nil) != (c.state == SidecarStateOffline) {
			t.Errorf("%s: a client runs: %t", c.name, generation != nil)
		} else if generation != nil && generation.identity.ClientId != clientId {
			t.Errorf("%s: the client %s runs, not %s", c.name, generation.identity.ClientId, clientId)
		}
		free()
	}
}

// A person may log out right after the unlock too, before the run loop could judge a pending binding. The logout waits for
// that, as an enrollment does: while the device still reads as locked it signs nothing, so its sign-out would be refused.
func TestALogoutAtAStartWaitsForThePendingBinding(t *testing.T) {
	world := newPairTestWorld(t)
	first := world.sidecar.currentIdentity()
	childId := NewId()
	world.loseBind(false)
	if err := world.sidecar.Pair(t.Context(), testPairChildToken(world.api.networkId, childId, true)); !errors.Is(err, ErrSidecarBindingPending) {
		t.Fatalf("a bind with no answer: %v", err)
	}
	world.startAgainLocked(t, testSidecarSettings(newTestSidecarPlatform()), nil)
	running := world.sidecar
	installTestRevocationAuthority(t, running, first.SidecarId, testAdmissionRow(first.SidecarId, 0))

	running.enrollLock.Lock()
	free := sync.OnceFunc(running.enrollLock.Unlock)
	// before the sidecar's close, which waits for its loop
	t.Cleanup(free)
	if err := world.instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	running.wake()
	if !running.awaitRunLoop(t.Context(), running.wakes.Value()) {
		t.Fatal("no pass while the enrollment is held")
	}
	loggedOut := make(chan error, 1)
	go func() {
		loggedOut <- world.logoutWithin(t, testScaled(20*time.Second))
	}()
	awaitTestParked(t, "a logout before the binding is judged", "select", "sidecar.(*Sidecar).awaitUnlockReconciled", loggedOut)
	free()
	if err := <-loggedOut; err != nil {
		t.Fatalf("the logout: %v", err)
	}
	if count, removed := world.api.deltaPostCount(), world.api.removedSoFar(); count != 1 || !slices.Equal(removed, []Id{first.ClientId, childId}) {
		t.Errorf("%d statements posted, removed %v, want one and the clients %s and %s", count, removed, first.ClientId, childId)
	}
	if files := networkFiles(t, world.backend, first.NetworkId); len(files) != 0 {
		t.Errorf("the logout left %d network files", len(files))
	}
}
