//go:build !js && !ios && !android && !sdk_mobile_bind && !windows && !sidecar_http

// A key store that is locked or away when it is first read, and answers later (D-CORE-15's Locked row: once the store
// unlocks, the host calls Unlock(nil)): the instance opens with the same identity and nothing restarted.

package sidecar

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// A key store that counts how often it is read.
type readCountingKeyStore struct {
	*fakeKeyStore
	readCount atomic.Int64
}

// Counts the reads.
func (self *readCountingKeyStore) GetSecret(name string) ([]byte, SidecarKeyStoreStatus) {
	self.readCount.Add(1)
	return self.fakeKeyStore.GetSecret(name)
}

// An enrolled instance opened again on a key store that refuses with status, tried once.
func refusedInstance(t *testing.T, status SidecarKeyStoreStatus) (*SidecarInstance, *testClock, SidecarStoreBackend, *readCountingKeyStore) {
	t.Helper()
	instance, backend, keyStore := enrolledInstance(t)
	instance.Close()
	keyStore.answer(status)
	settings := cheapKeychainSettings()
	settings.KeychainSettings.AutoLockTimeout = 0
	clock, counting := newTestClock(), &readCountingKeyStore{fakeKeyStore: keyStore}
	reopened := openTestInstance(t, backend, counting, settings, clock)
	want := ErrSidecarStoreLocked
	if status != SidecarKeyStoreLocked {
		want = ErrSidecarStoreFailed
	}
	if err := reopened.Unlock(nil); !errors.Is(err, want) {
		t.Fatalf("a key store that answers %v: %v", status, err)
	}
	return reopened, clock, backend, counting
}

// Requires the identity that enrolledInstance made.
func requireEnrolledSeed(t *testing.T, instance *SidecarInstance) {
	t.Helper()
	keychain, err := instance.keychainFor(testNetworkId)
	if err != nil {
		t.Fatal(err)
	}
	if seed, err := keychain.secrets("identity").Get("seed"); err != nil || string(seed) != "synthetic seed of "+testNetworkId.String() {
		t.Errorf("the identity reads %q, %v", seed, err)
	}
}

// A desktop's keyring that the person unlocks after the daemon started, or that comes up after it, opens the instance by
// itself, and until then nothing on the medium changes.
func TestADaemonOpensOnceItsKeyStoreAnswers(t *testing.T) {
	for _, status := range []SidecarKeyStoreStatus{SidecarKeyStoreLocked, SidecarKeyStoreFailed} {
		instance, instanceClock, backend, keyStore := refusedInstance(t, status)
		before := backendSnapshot(t, backend)
		clock := newTokenTestClock()
		daemon := startTestDaemon(t, func(settings *DaemonSettings) { settings.Clock = clock }).daemon
		daemon.ServeKeychain(instance, "synthetic.unlock")
		advance := func() {
			instanceClock.advance(5 * time.Second)
			clock.Advance(5 * time.Second)
		}
		if wait := clock.awaitArmed(t, 1); wait != 5*time.Second {
			t.Fatalf("%v: the daemon reads the key store again after %v", status, wait)
		}
		advance()
		clock.awaitArmed(t, 2)
		if refusal, _ := instance.StoreRefusal(); refusal != status || keyStore.readCount.Load() != 2 {
			t.Errorf("%v: after two reads of %d the refusal reads %v", status, keyStore.readCount.Load(), refusal)
		}
		requireSameBackend(t, before, backend)

		keyStore.recover()
		advance()
		awaitState(t, instance, SidecarInstanceOpen)
		requireEnrolledSeed(t, instance)
		if refusal, _ := instance.StoreRefusal(); refusal != SidecarKeyStoreOk {
			t.Errorf("%v: an open instance still reads refused, %v", status, refusal)
		}
	}
}

// A request finds the instance opened too, reads a refusing key store at most once each StoreRetryInterval, and opens
// nothing that the person locked meanwhile.
func TestReopenAsksARefusingKeyStoreAgain(t *testing.T) {
	instance, clock, _, keyStore := refusedInstance(t, SidecarKeyStoreLocked)
	requireReads := func(when string, opens bool, reads int64) {
		t.Helper()
		if opened := instance.Reopen(); opened != opens || keyStore.readCount.Load() != reads {
			t.Fatalf("%s: a request finds it open %v after %d reads, not %v after %d", when, opened, keyStore.readCount.Load(), opens, reads)
		}
	}
	requireReads("at once", false, 1)
	clock.advance(5 * time.Second)
	requireReads("five seconds later", false, 2)
	keyStore.recover()
	requireReads("unlocked, at once", false, 2)
	clock.advance(5 * time.Second)
	requireReads("unlocked, five seconds later", true, 3)
	requireEnrolledSeed(t, instance)
	instance.Lock()
	clock.advance(time.Hour)
	requireReads("once the person locked it", false, 3)
}

// A key store that answers that it holds nothing is a loss, which only the person ends: no request and no wait asks again.
func TestALostKeyStoreIsNotAskedAgain(t *testing.T) {
	instance, clock, _, keyStore := refusedInstance(t, SidecarKeyStoreLocked)
	keyStore.recover()
	keyStore.lose()
	clock.advance(5 * time.Second)
	for range 2 {
		if instance.Reopen() {
			t.Fatal("a lost key store opened the instance")
		}
		clock.advance(5 * time.Second)
	}
	requireState(t, instance, SidecarInstanceLost)
	if refusal, _ := instance.StoreRefusal(); refusal != SidecarKeyStoreOk || keyStore.readCount.Load() != 2 {
		t.Errorf("after the loss the refusal reads %v, and the key store was read %d times", refusal, keyStore.readCount.Load())
	}
}

// What wraps U, as a host asks before it opens a key store and before it unlocks with no pass.
func TestWhatWrapsU(t *testing.T) {
	for _, c := range []struct {
		name     string
		keyStore SidecarKeyStore
		pass     []byte
		stored   bool
	}{
		{name: "a key store", keyStore: newFakeKeyStore(), stored: true},
		{name: "a pass", pass: testPass},
		{name: "both", keyStore: newFakeKeyStore(), pass: testPass, stored: true},
	} {
		backend := NewSidecarMemoryBackend()
		instance := newInstanceOn(t, backend, c.keyStore)
		wraps := func() (bool, bool) {
			t.Helper()
			stored, err := SidecarKeyStoreWrapsUnlockKey(backend)
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			passSet, err := instance.PassSet()
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			return stored, passSet
		}
		if stored, passSet := wraps(); stored || passSet {
			t.Errorf("%s: before the first unlock a key store %v and a pass %v wrap U", c.name, stored, passSet)
		}
		if err := instance.Unlock(c.pass); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if stored, passSet := wraps(); stored != c.stored || passSet != (c.pass != nil) {
			t.Errorf("%s: a key store %v and a pass %v wrap U", c.name, stored, passSet)
		}
	}
	backend := NewSidecarMemoryBackend()
	if err := writeBackendFile(backend, unlockWrapPath, []byte("not a wrap")); err != nil {
		t.Fatal(err)
	}
	if stored, err := SidecarKeyStoreWrapsUnlockKey(backend); err == nil {
		t.Errorf("a wrap that does not decode answers %v", stored)
	}
}
