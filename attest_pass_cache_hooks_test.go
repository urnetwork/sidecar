//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// The pass cache's one-use take (ATTEST-M14-05, DESIGN-COMPUTE §5.6) on its barriers: two lookups of an enclave's pass
// held at the take's door together, then let through, give it to one of them alone.

package sidecar

import (
	"crypto/sha256"
	"sync"
	"testing"
)

// Two lookups held before the take and released at once: exactly one gets the one-use pass.
func TestPassCacheOneUseTakenOnceUnderRace(t *testing.T) {
	clock := newTestAttestClock(testAttestNow)
	settings := DefaultAttestSettings()
	cache := NewAttestPassCache(settings, clock)
	key := []byte("H")
	cache.Put(testAttestPass("testtee", "vm-race", key, 3, testAttestNow, settings.EnclavePassLifetime, true))

	var arrived sync.WaitGroup
	arrived.Add(2)
	release := make(chan struct{})
	SetTestHooks(&TestHooks{
		Barrier: func(name string, barrierKey string) {
			if name == "attest_pass_cache.take.before" && barrierKey == "vm-race" {
				arrived.Done()
				<-release
			}
		},
	})
	t.Cleanup(func() {
		SetTestHooks(nil)
	})
	taken := make(chan bool, 2)
	for range 2 {
		go func() {
			taken <- cache.Get("testtee", "vm-race", sha256.Sum256(key), 3) != nil
		}()
	}
	arrived.Wait()
	close(release)
	count := 0
	for range 2 {
		if <-taken {
			count += 1
		}
	}
	if count != 1 {
		t.Fatalf("a one-use pass was taken %d times", count)
	}
}
