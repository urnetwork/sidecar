//go:build !sidecar_http && !ios_extension

package sidecar

import "context"

// One pass over what the cache holds and the network's ERASEs name, as a generation's first (evs_mirror_cache_erased.go).
func PassCacheErasuresForTest(ctx context.Context, client *EvsClient) error {
	_, err := client.passCacheErasures(ctx, map[Id]evsCacheErased{}, nil)
	return err
}

// A generation's passes, until ctx ends.
func RunCacheErasuresForTest(ctx context.Context, client *EvsClient) {
	client.runCacheErasures(ctx)
}

// Returns once the passes RunCacheErasuresForTest runs are past their first: a second wake finds room only when they
// took the one before it, which they do between two passes.
func AwaitCacheErasuresPassForTest(client *EvsClient) {
	for range 2 {
		client.subscriber.erasedWake <- struct{}{}
	}
}

// Whether client's cache holds a copy of the slot.
func CacheHoldsSlotForTest(client *EvsClient, repoId Id, slotId Id) (bool, error) {
	cache := client.mirrorCache()
	cache.lock.Lock()
	defer cache.lock.Unlock()
	if made, err := cache.loadIfMadeWithLock(); err != nil || !made {
		return false, err
	}
	return cache.heldWithLock(repoId, evsCacheSlotName(slotId.Bytes()))
}
