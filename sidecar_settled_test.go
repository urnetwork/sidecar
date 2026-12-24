//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
)

// A store that holds every read of one network's files until it is released, and says when the first one waits.
type testHeldNetworkBackend struct {
	SidecarStoreBackend
	prefix   string
	once     sync.Once
	waiting  chan struct{}
	released chan struct{}
}

func (self *testHeldNetworkBackend) Open(path string) (io.ReadCloser, error) {
	if strings.HasPrefix(path, self.prefix) {
		self.once.Do(func() { close(self.waiting) })
		<-self.released
	}
	return self.SidecarStoreBackend.Open(path)
}

// A sidecar opened again starts Locked and passes through Unenrolled before it stands where its keychain puts it. A
// host that answers for it waits that out, and no longer: a locked instance's sidecar stands as it is.
func TestWaitSettledPassesTheStatesASidecarStartsThrough(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), sidecarTestTimeout)
	defer cancel()
	ended, end := context.WithCancel(ctx)
	end()
	first := newTestEnrollWorld(t)
	if err := first.enroll(ctx); err != nil {
		t.Fatal(err)
	}
	if err := first.sidecar.CloseAndWait(ctx); err != nil {
		t.Fatal(err)
	}
	first.instance.Close()

	backend := &testHeldNetworkBackend{
		SidecarStoreBackend: first.backend, prefix: networkFilePath(first.api.networkId, ""), waiting: make(chan struct{}), released: make(chan struct{}),
	}
	var once sync.Once
	release := func() { once.Do(func() { close(backend.released) }) }
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	running := newTestRunningSidecar(t, instance, &first.api.networkId, testSidecarSettings(newTestSidecarPlatform()))
	running.sidecarApi.setTransport(first.api)
	// before the sidecar's close, which waits for its loop
	t.Cleanup(release)
	if err := running.WaitSettled(ctx); err != nil || running.Status().State != SidecarStateLocked {
		t.Fatalf("a locked instance's sidecar: %+v, %v", running.Status(), err)
	}

	if err := instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	select {
	case <-backend.waiting:
	case <-ctx.Done():
		t.Fatal("the sidecar never read its keychain")
	}
	if err := running.WaitSettled(ended); !errors.Is(err, context.Canceled) {
		t.Fatalf("a sidecar that reads its keychain, %s, counts as settled: %v", running.Status().State, err)
	}
	release()
	if err := running.WaitSettled(ctx); err != nil {
		t.Fatal(err)
	}
	if status := running.Status(); status.State != SidecarStateOffline || status.Generation != 1 {
		t.Fatalf("an enrolled sidecar settled as %+v", status)
	}

	if err := running.CloseAndWait(ctx); err != nil {
		t.Fatal(err)
	}
	running.wake()
	if err := running.WaitSettled(ctx); !errors.Is(err, ErrSidecarClosed) {
		t.Fatalf("a closed sidecar: %v", err)
	}
}

// A part of a host that waits for the identity has it at the unlock of a keychain that was locked as the sidecar
// started, and at once from then on. It is let go when its caller ends, and when the sidecar closes.
func TestAwaitIdentityAnswersAtTheUnlock(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), sidecarTestTimeout)
	defer cancel()
	ended, end := context.WithCancel(ctx)
	end()
	first := newTestEnrollWorld(t)
	if err := first.enroll(ctx); err != nil {
		t.Fatal(err)
	}
	if err := first.sidecar.CloseAndWait(ctx); err != nil {
		t.Fatal(err)
	}
	first.instance.Close()

	instance := newInstanceOn(t, first.backend, newFakeKeyStore())
	running := newTestRunningSidecar(t, instance, &first.api.networkId, testSidecarSettings(newTestSidecarPlatform()))
	running.sidecarApi.setTransport(first.api)
	if err := running.WaitSettled(ctx); err != nil || running.Identity() != nil {
		t.Fatalf("a locked instance's sidecar: %+v, %v", running.Status(), err)
	}
	if _, err := running.AwaitIdentity(ended); !errors.Is(err, context.Canceled) {
		t.Fatalf("a caller that ended: %v", err)
	}
	type answer struct {
		identity *SidecarIdentity
		err      error
	}
	wait := func() chan answer {
		answers := make(chan answer, 1)
		go func() {
			identity, err := running.AwaitIdentity(ctx)
			answers <- answer{identity: identity, err: err}
		}()
		return answers
	}
	waiting := wait()
	if err := instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	if got := <-waiting; got.err != nil || got.identity == nil || got.identity.NetworkId != first.api.networkId {
		t.Fatalf("at the unlock: %+v, %v", got.identity, got.err)
	}
	if identity, err := running.AwaitIdentity(ctx); err != nil || identity == nil {
		t.Fatalf("an open keychain: %v", err)
	}

	// a lock takes the keys and leaves the ids, which are no secret
	instance.Lock()
	if err := running.WaitSettled(ctx); err != nil || running.Status().State != SidecarStateLocked || running.Identity() == nil {
		t.Fatalf("a keychain locked again: %+v, %v", running.Status(), err)
	}
	if err := running.CloseAndWait(ctx); err != nil {
		t.Fatal(err)
	}
	instance.Close()

	// one that closes while a caller waits for its first unlock
	running = newTestRunningSidecar(t, newInstanceOn(t, first.backend, newFakeKeyStore()), &first.api.networkId, testSidecarSettings(newTestSidecarPlatform()))
	running.sidecarApi.setTransport(first.api)
	waiting = wait()
	if err := running.CloseAndWait(ctx); err != nil {
		t.Fatal(err)
	}
	if got := <-waiting; !errors.Is(got.err, ErrSidecarClosed) {
		t.Fatalf("a sidecar that closed: %v", got.err)
	}
}
