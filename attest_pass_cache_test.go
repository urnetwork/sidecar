//go:build !ios_extension && !sidecar_http && !js

// ATTEST-M14-05's pass cache (DESIGN-COMPUTE §5.6, Q-ATTEST-3) on a fake clock: ten minutes or until the instance's key
// changes, never across keys or policies, an enclave's pass one use.

package sidecar

import (
	"crypto/sha256"
	"fmt"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A pass of provider's instance for key, verified now under policyVersion, kept for lifetime.
func testAttestPass(provider string, instance string, key []byte, policyVersion uint64, now time.Time, lifetime time.Duration, oneUse bool) *AttestPass {
	return &AttestPass{
		Result:     &protocol.AttestationResult{Provider: provider, InstanceId: instance, PolicyVersion: policyVersion},
		KeySha256:  sha256.Sum256(key),
		VerifiedAt: now,
		Expires:    now.Add(lifetime),
		OneUse:     oneUse,
	}
}

// A pass answers its provider, instance and key for ten minutes and not a moment after; another key misses and drops
// it, so the next lookup under the first key misses too; another policy version misses.
func TestPassCacheTenMinutesOrKeyChange(t *testing.T) {
	clock := newTestAttestClock(testAttestNow)
	settings := DefaultAttestSettings()
	cache := NewAttestPassCache(settings, clock)
	key, otherKey := []byte("instance key one"), []byte("instance key two")
	cache.Put(testAttestPass("chutes", "instance-1", key, 7, testAttestNow, settings.PassLifetime, false))

	if cache.Get("chutes", "instance-1", sha256.Sum256(key), 7) == nil {
		t.Fatal("a fresh pass missed")
	}
	clock.Set(testAttestNow.Add(settings.PassLifetime - time.Second))
	if cache.Get("chutes", "instance-1", sha256.Sum256(key), 7) == nil {
		t.Fatal("a pass missed inside its ten minutes")
	}
	// it is kept for the conversation's turns, not taken
	if cache.Get("chutes", "instance-1", sha256.Sum256(key), 7) == nil {
		t.Fatal("a pass was taken by a lookup")
	}
	clock.Set(testAttestNow.Add(settings.PassLifetime))
	if cache.Get("chutes", "instance-1", sha256.Sum256(key), 7) != nil {
		t.Fatal("a pass answered at ten minutes")
	}

	// the key changes
	clock.Set(testAttestNow)
	cache.Put(testAttestPass("chutes", "instance-1", key, 7, testAttestNow, settings.PassLifetime, false))
	if cache.Get("chutes", "instance-1", sha256.Sum256(otherKey), 7) != nil {
		t.Fatal("a pass was shared across keys")
	}
	if cache.Get("chutes", "instance-1", sha256.Sum256(key), 7) != nil {
		t.Fatal("a pass outlived its instance's key change")
	}

	// another policy, and another instance or provider
	cache.Put(testAttestPass("chutes", "instance-1", key, 7, testAttestNow, settings.PassLifetime, false))
	if cache.Get("chutes", "instance-2", sha256.Sum256(key), 7) != nil || cache.Get("other", "instance-1", sha256.Sum256(key), 7) != nil {
		t.Fatal("a pass answered for another instance or provider")
	}
	if cache.Get("chutes", "instance-1", sha256.Sum256(key), 8) != nil {
		t.Fatal("a pass answered under a newer policy")
	}
	if cache.Get("chutes", "instance-1", sha256.Sum256(key), 7) != nil {
		t.Fatal("a pass a newer policy refused was kept")
	}
}

// A one-use pass is taken by its first lookup.
func TestPassCacheOneUseTakenOnce(t *testing.T) {
	clock := newTestAttestClock(testAttestNow)
	settings := DefaultAttestSettings()
	cache := NewAttestPassCache(settings, clock)
	key := []byte("H")
	cache.Put(testAttestPass("testtee", "vm-1", key, 3, testAttestNow, settings.EnclavePassLifetime, true))
	if cache.Get("testtee", "vm-1", sha256.Sum256(key), 3) == nil {
		t.Fatal("a one-use pass missed its use")
	}
	if cache.Get("testtee", "vm-1", sha256.Sum256(key), 3) != nil {
		t.Fatal("a one-use pass answered twice")
	}
}

// The cache holds at most PassMaxCount passes, the one verified longest ago going first, and keeps no expired one or
// one with no instance.
func TestPassCacheBounded(t *testing.T) {
	clock := newTestAttestClock(testAttestNow)
	settings := DefaultAttestSettings()
	settings.PassMaxCount = 3
	cache := NewAttestPassCache(settings, clock)
	key := []byte("key")
	for i := range 5 {
		at := testAttestNow.Add(time.Duration(i) * time.Second)
		clock.Set(at)
		cache.Put(testAttestPass("chutes", fmt.Sprintf("instance-%d", i), key, 1, at, settings.PassLifetime, false))
	}
	if cache.Len() != 3 {
		t.Fatalf("%d passes kept", cache.Len())
	}
	for i, want := range []bool{false, false, true, true, true} {
		if got := cache.Get("chutes", fmt.Sprintf("instance-%d", i), sha256.Sum256(key), 1) != nil; got != want {
			t.Errorf("instance-%d kept %t", i, got)
		}
	}
	cache.Put(testAttestPass("chutes", "", key, 1, clock.Now(), settings.PassLifetime, false))
	cache.Put(testAttestPass("chutes", "expired", key, 1, clock.Now().Add(-settings.PassLifetime), settings.PassLifetime, false))
	if cache.Get("chutes", "", sha256.Sum256(key), 1) != nil || cache.Get("chutes", "expired", sha256.Sum256(key), 1) != nil {
		t.Fatal("a pass with no instance or already expired was kept")
	}
	cache.Forget("chutes", "instance-4")
	if cache.Get("chutes", "instance-4", sha256.Sum256(key), 1) != nil {
		t.Fatal("a forgotten pass answered")
	}
}

// The ten minutes count the time the device slept too, for every window of the evidence a call is sealed under: a
// laptop opened after an hour in a bag holds no pass of before, though its process ran one minute since.
func TestPassCacheCountsTheTimeADeviceSlept(t *testing.T) {
	at := time.Now()
	clock := newTestAttestClock(at)
	settings := DefaultAttestSettings()
	cache := NewAttestPassCache(settings, clock)
	key := []byte("instance key")
	cache.Put(testAttestPass("chutes", "instance-1", key, 7, at, settings.PassLifetime, false))
	selection := &inferTeeSelection{required: 1, expires: []time.Time{at.Add(settings.PassLifetime)}}

	clock.Set(testClockSlept(t, at, time.Minute, settings.PassLifetime-2*time.Minute))
	if cache.Get("chutes", "instance-1", sha256.Sum256(key), 7) == nil || !selection.covered(clock.Now()) {
		t.Fatal("a pass a minute inside its lifetime missed")
	}
	clock.Set(testClockSlept(t, at, time.Minute, time.Hour))
	if selection.covered(clock.Now()) {
		t.Fatal("a selection made before the device slept an hour still covered its call")
	}
	if cache.Get("chutes", "instance-1", sha256.Sum256(key), 7) != nil {
		t.Fatal("a pass of before the device slept an hour answered")
	}
}
