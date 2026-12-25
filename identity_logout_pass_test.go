//go:build !sidecar_http && !js && !ios_extension

// Sidecar.Logout beside a pass of the run loop that read the network before the logout took it away (§5.6): the wipe
// waits for that pass and what it started, and the pass puts no signed-out identity back.

package sidecar

import (
	"context"
	"errors"
	"testing"
)

// A platform that opens no client until release is closed, and closes opening once it is asked for one.
type testHeldPlatform struct {
	*testSidecarPlatform
	opening chan struct{}
	release chan struct{}
}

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
			if !errors.Is(err, context.Canceled) || files == 0 {
				t.Errorf("a logout given up while a generation starts: %v, with %d files of the network left", err, files)
			}
			if err := running.Logout(t.Context()); err != nil {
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
