//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"sync"
	"testing"
)

// An ended context bounds the wait for a lock alone: a free one is taken under it, which a reader that asks for what is
// held here and never for a fetch relies on (searchRemoteHeldKeys). One another holds answers the context, and is free
// again once its holder lets it go.
func TestALockIsWaitedForOnlyWhileItsContextLasts(t *testing.T) {
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	var lock sync.Mutex
	if err := recordLockContext(ended, &lock); err != nil {
		t.Fatalf("a free lock under an ended context: %v", err)
	}
	if lock.TryLock() {
		t.Fatal("the free lock was not taken")
	}
	if err := recordLockContext(ended, &lock); !errors.Is(err, context.Canceled) {
		t.Fatalf("a held lock under an ended context: %v", err)
	}
	lock.Unlock()
	if err := recordLockContext(t.Context(), &lock); err != nil {
		t.Fatalf("the lock once its holder let it go: %v", err)
	}
	lock.Unlock()
}
