//go:build !sidecar_http && !js && !ios_extension

// Sidecar.Logout beside a pass of the run loop that read the network before the logout took it away (§5.6): the erase
// waits for that pass and what it started, and the pass puts no signed-out identity back.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"
)

// A platform that opens no client until release is closed, and closes opening once it is asked for one.
type testHeldPlatform struct {
	*testSidecarPlatform
	opening chan struct{}
	release chan struct{}
}

// Tells that a client is asked for, and opens it once released.
func (self *testHeldPlatform) OpenClient(ctx context.Context, args *SidecarPlatformClientArgs) (*SidecarPlatformClient, error) {
	close(self.opening)
	<-self.release
	return self.testSidecarPlatform.OpenClient(ctx, args)
}

// A logout while the loop is still starting the generation wipes nothing under it: one that is given up then has wiped
// nothing, and the next one signs the device out, and one that goes on wipes once the generation has started and ended.
func TestLogoutWaitsForThePassThatStartsAGeneration(t *testing.T) {
	for _, givenUp := range []bool{true, false} {
		world := newTestEnrollWorld(t)
		if err := world.enroll(t.Context()); err != nil {
			t.Fatal(err)
		}
		awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
		identity := world.sidecar.currentIdentity()
		if err := world.sidecar.CloseAndWait(t.Context()); err != nil {
			t.Fatal(err)
		}
		world.instance.Close()

		platform := &testHeldPlatform{testSidecarPlatform: newTestSidecarPlatform(), opening: make(chan struct{}), release: make(chan struct{})}
		instance := newInstanceOn(t, world.backend, newFakeKeyStore())
		running := newTestRunningSidecar(t, instance, &identity.NetworkId, testSidecarSettings(platform))
		running.sidecarApi.setTransport(world.api)
		if err := instance.Unlock(testPass); err != nil {
			t.Fatal(err)
		}
		<-platform.opening
		// a verified log that never admitted it: nothing to sign out of
		installTestRevocationAuthority(t, running, identity.SidecarId, nil)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		ended := make(chan error, 1)
		go func() { ended <- running.Logout(ctx) }()
		for {
			_, changed := running.wakes.Get()
			if running.enrolledNetworkId() == nil {
				break
			}
			<-changed
		}
		if givenUp {
			cancel()
			err := <-ended
			files := len(networkFiles(t, world.backend, identity.NetworkId))
			close(platform.release)
			if !errors.Is(err, ErrSidecarErasePending) || files == 0 {
				t.Errorf("a logout given up while a generation starts: %v, with %d files of the network left", err, files)
			}
			// the device is signed out by then, so the next one names the network that the person means
			if err := running.LogoutWith(t.Context(), &SidecarLogoutArgs{NetworkId: identity.NetworkId, Origin: SidecarActConfirmed}); err != nil {
				t.Fatalf("the next logout: %v", err)
			}
			if files := networkFiles(t, world.backend, identity.NetworkId); len(files) != 0 || running.Identity() != nil {
				t.Errorf("the next logout left %d network files and the identity %+v", len(files), running.Identity())
			}
			continue
		}
		close(platform.release)
		if err := <-ended; err != nil {
			t.Fatal(err)
		}
		if number := running.runningGenerationNumber.Value(); number != 0 || running.Identity() != nil {
			t.Errorf("after the logout generation %d runs with the identity %+v", number, running.Identity())
		}
		if files := networkFiles(t, world.backend, identity.NetworkId); len(files) != 0 {
			t.Errorf("the logout left %d network files", len(files))
		}
	}
}

// What a pass read of a keychain before a logout is not installed after it.
func TestALateKeychainReadBringsNoSignedOutIdentityBack(t *testing.T) {
	world := newTestEnrollWorld(t)
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	world.installAuthority(t, nil)
	identity := world.sidecar.currentIdentity()
	secrets := world.instance.secrets(identity.NetworkId, sidecarCoreSecretsNamespace)
	if !world.sidecar.setIdentityOf(identity.NetworkId, secrets, identity) {
		t.Fatal("a pass on the enrolled network installs nothing")
	}
	if err := world.sidecar.Logout(t.Context()); err != nil {
		t.Fatal(err)
	}
	if world.sidecar.setIdentityOf(identity.NetworkId, secrets, identity) || world.sidecar.Identity() != nil {
		t.Error("a read that ended after the logout put the signed-out identity back")
	}
}

// A platform that opens no client.
type testShutPlatform struct {
	*testSidecarPlatform
}

func (testShutPlatform) OpenClient(context.Context, *SidecarPlatformClientArgs) (*SidecarPlatformClient, error) {
	return nil, errors.New("synthetic: no client opens")
}

// A platform that opens no client, and refuses the first only once release is closed. It closes opening as it is asked.
type testLateShutPlatform struct {
	*testSidecarPlatform
	asked   sync.Once
	opening chan struct{}
	release chan struct{}
}

func (self *testLateShutPlatform) OpenClient(context.Context, *SidecarPlatformClientArgs) (*SidecarPlatformClient, error) {
	self.asked.Do(func() { close(self.opening) })
	<-self.release
	return nil, errors.New("synthetic: no client opens")
}

// Waits until the run loop is between two passes and running, whose client does not start, holds no token. The loop makes
// another pass after it settled, as for its look at the host's stores, and each has the token in while it tries a client.
func awaitTestNoClientToken(t *testing.T, running *Sidecar) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(20*time.Second))
	defer cancel()
	for {
		reconciled, changed := running.reconciledInstanceState.Get()
		if running.currentIdentity() == nil || running.runningGeneration() != nil {
			t.Fatal("the fixture's client started, or its identity is gone")
		}
		if reconciled == SidecarInstanceOpen && running.sidecarApi.currentByJwt() == "" {
			return
		}
		select {
		case <-changed:
		case <-ctx.Done():
			t.Fatal("a device whose client does not start keeps a token")
		}
	}
}

// A device whose client does not start, as over a damaged subprotocol store, holds its identity and no token. Its logout
// posts the sign-out with the token of its keychain, where each one was told to try again once api answers.
func TestLogoutSignsOutADeviceWhoseClientDoesNotStart(t *testing.T) {
	world := newTestEnrollWorld(t)
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	identity := world.sidecar.currentIdentity()
	world.startAgain(t, testSidecarSettings(testShutPlatform{testSidecarPlatform: newTestSidecarPlatform()}), nil)
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	if err := world.sidecar.WaitSettled(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitTestNoClientToken(t, world.sidecar)
	installTestRevocationAuthority(t, world.sidecar, identity.SidecarId, testAdmissionRow(identity.SidecarId, 0))
	if err := world.logoutWithin(t, testScaled(20*time.Second)); err != nil {
		t.Fatal(err)
	}
	if count, removed := world.api.deltaPostCount(), world.api.removedSoFar(); count != 1 || !slices.Equal(removed, []Id{identity.ClientId}) {
		t.Errorf("%d statements posted, removed %v, want one and the client %s", count, removed, identity.ClientId)
	}
	if files := networkFiles(t, world.backend, identity.NetworkId); len(files) != 0 {
		t.Errorf("the logout left %d network files", len(files))
	}
}

// While a logout posts with the keychain's token, a pass of the run loop starts no client: one that does not start takes
// the token away with it, and the logout's next request had none.
func TestNoPassTakesTheTokenOfALogoutAway(t *testing.T) {
	world := newTestEnrollWorld(t)
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	identity := world.sidecar.currentIdentity()
	world.startAgain(t, testSidecarSettings(testShutPlatform{testSidecarPlatform: newTestSidecarPlatform()}), nil)
	running := world.sidecar
	awaitSidecarStatus(t, running, atStatus(SidecarStateOffline, 1))
	if err := running.WaitSettled(t.Context()); err != nil {
		t.Fatal(err)
	}
	running.enrollLock.Lock()
	defer running.enrollLock.Unlock()
	release := running.holdForSignOut(identity.NetworkId, world.instance.secrets(identity.NetworkId, sidecarCoreSecretsNamespace), identity)
	defer release()
	if running.sidecarApi.currentByJwt() == "" {
		t.Fatal("the logout holds no token")
	}
	// a pass, while the run loop is in none
	running.reconcileOpen()
	if running.sidecarApi.currentByJwt() == "" {
		t.Error("a pass took the logout's token away")
	}
}

// A logout that begins while a pass still tries to start a client finds that pass's token in place. The start that fails
// after it takes no token away: the logout's next request had none, and the device stayed signed in.
func TestAStartThatFailsLeavesALogoutItsToken(t *testing.T) {
	world := newTestEnrollWorld(t)
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	identity := world.sidecar.currentIdentity()
	platform := &testLateShutPlatform{testSidecarPlatform: newTestSidecarPlatform(), opening: make(chan struct{}), release: make(chan struct{})}
	refuse := sync.OnceFunc(func() { close(platform.release) })
	defer refuse()
	world.startAgain(t, testSidecarSettings(platform), nil)
	running := world.sidecar
	<-platform.opening
	running.enrollLock.Lock()
	defer running.enrollLock.Unlock()
	release := running.holdForSignOut(identity.NetworkId, world.instance.secrets(identity.NetworkId, sidecarCoreSecretsNamespace), identity)
	defer release()
	if running.sidecarApi.currentByJwt() == "" {
		t.Fatal("the logout holds no token")
	}
	refuse()
	if err := running.WaitSettled(t.Context()); err != nil {
		t.Fatal(err)
	}
	if running.runningGeneration() != nil {
		t.Fatal("the fixture's client started")
	}
	if running.sidecarApi.currentByJwt() == "" {
		t.Error("a start that failed took the logout's token away")
	}
}

// A context that takes the run loop's next step each time its bearer is about to wait, so a wait meets each state of the
// loop once and in its order, with no other goroutine.
type testRunLoopStepContext struct {
	context.Context
	step func()
}

// Takes the next step before the wait begins.
func (self testRunLoopStepContext) Done() <-chan struct{} {
	self.step()
	return self.Context.Done()
}

// The pass that ends a signed-out device's generation moves the Sidecar off the network only after it. A logout that
// returned between the two left the device on, and the person's next enrollment was refused as a second one.
func TestLogoutReturnsOnceTheDeviceIsOffItsNetwork(t *testing.T) {
	world := newRecoverTestWorld(t, false)
	running, networkId := world.sidecar, world.net.networkId
	// as the logout of a device whose generation runs reaches the network's end, its run loop in no pass
	loopEnded := make(chan struct{})
	running.done = loopEnded
	defer close(loopEnded)
	running.runningGenerationNumber.Set(1)
	stepCount := 0
	ctx := testRunLoopStepContext{Context: t.Context(), step: func() {
		stepCount += 1
		switch stepCount {
		case 1:
			// the end of a pass that began before the logout took the network away says nothing
			running.passes.Set(sidecarPass{wakeCount: running.wakes.Value() - 1, instanceState: SidecarInstanceOpen})
		case 2:
			running.runningGenerationNumber.Set(0)
			running.leaveForUnenrolled("")
			running.passes.Set(sidecarPass{wakeCount: running.wakes.Value(), instanceState: SidecarInstanceOpen})
		}
	}}
	if status := running.Status(); status.State != SidecarStateOffline || status.Generation != 1 {
		t.Fatalf("the fixture's device is %+v", status)
	}
	if err := running.endNetwork(ctx, networkId, false); err != nil {
		t.Fatal(err)
	}
	if number := running.runningGenerationNumber.Value(); number != 0 {
		t.Errorf("the logout ended beside generation %d", number)
	}
	if status := running.Status(); status.State != SidecarStateUnenrolled {
		t.Errorf("after the network's end the device is %+v", status)
	}
	if err := running.checkEnrollable(&SidecarEnrollCredential{}); errors.Is(err, ErrSidecarEnrolled) {
		t.Errorf("the next enrollment is refused: %v", err)
	}
	if stepCount < 2 {
		t.Errorf("the logout waited %d times, for the pass it woke and not for the one before", stepCount)
	}
}
