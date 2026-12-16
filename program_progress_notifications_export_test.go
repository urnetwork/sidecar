//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
)

// How many finishes notifier has admitted or refused so far: each goal report or terminal outcome of a program's entry
// agent it took from its Harness.
func ProgramFinishObservedForTest(notifier *ProgramFinishNotifier) uint64 {
	notifier.stateLock.Lock()
	defer notifier.stateLock.Unlock()
	return notifier.observed
}

// Waits until notifier has admitted or refused count finishes in all, or ctx ends.
func WaitProgramFinishObservedForTest(ctx context.Context, notifier *ProgramFinishNotifier, count uint64) error {
	return notifier.waitObserved(ctx, count)
}
