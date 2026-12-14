//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

package sidecar

// The pulls' end on its barrier (infer_pulls.go): read while the pull's goroutine is held right where it published the
// end, which is answered once all the same.

import (
	"context"
	"sync"
	"testing"
)

// A pull's end and its state's ending are one step: a follower that reads the end while the pull's goroutine is held
// right after publishing it forgets the state, so the end is answered once and a read after it starts the pull again.
func TestPullsEndForgottenByItsFirstReader(t *testing.T) {
	held := make(chan struct{})
	releasing := make(chan struct{})
	holdOnce := sync.Once{}
	SetTestHooks(&TestHooks{
		Barrier: func(name string, key string) {
			if name == "infer_pulls.ended" {
				holdOnce.Do(func() {
					close(held)
					<-releasing
				})
			}
		},
	})
	release := sync.OnceFunc(func() { close(releasing) })
	t.Cleanup(func() {
		release()
		SetTestHooks(nil)
	})
	startedLock := sync.Mutex{}
	started := 0
	pulls := NewInferPulls(context.Background(), func(ctx context.Context, name string, listener func(*InferPullProgress)) error {
		startedLock.Lock()
		defer startedLock.Unlock()
		started += 1
		return nil
	}, nil)
	ignore := func(*InferPullStatus) error { return nil }
	end, err := pulls.Follow(context.Background(), "local-test-model-off", nil, ignore)
	if err != nil || end.State != InferPullDone {
		t.Fatalf("the pull ended %+v, %v", end, err)
	}
	// the pull's goroutine waits where it published the end, which the follower has read
	<-held
	kept := func() int {
		pulls.stateLock.Lock()
		defer pulls.stateLock.Unlock()
		return len(pulls.nameStates)
	}()
	if kept != 0 {
		t.Errorf("an end its follower read kept %d states", kept)
	}
	if status := pulls.Status("local-test-model-off"); status.Ended() {
		t.Errorf("a read after the answered end answered %+v", status)
	}
	release()
	end, err = pulls.Follow(context.Background(), "local-test-model-off", nil, ignore)
	if err != nil || end.State != InferPullDone {
		t.Fatalf("the second pull ended %+v, %v", end, err)
	}
	startedLock.Lock()
	defer startedLock.Unlock()
	if started != 2 {
		t.Errorf("%d pulls ran", started)
	}
}
