//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The pulls a device's surfaces share (infer_pulls.go): one pull a model however many follow it, a follower that leaves
// leaving it running, and its end answered to each follower and then once more, after which a read starts it again.

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
)

// A pull held at a gate: it reports one chunk, waits for release, then ends with end.
type testInferPullsGate struct {
	stateLock sync.Mutex
	started   int
	release   chan struct{}
	end       error
}

func (self *testInferPullsGate) pull(ctx context.Context, name string, listener func(*InferPullProgress)) error {
	self.stateLock.Lock()
	self.started += 1
	self.stateLock.Unlock()
	listener(&InferPullProgress{Name: name, Phase: InferPullPhaseModel, ChunkCount: 2, DoneChunkCount: 1})
	select {
	case <-self.release:
	case <-ctx.Done():
		return ctx.Err()
	}
	listener(&InferPullProgress{Name: name, Phase: InferPullPhaseModel, ChunkCount: 2, DoneChunkCount: 2})
	return self.end
}

func (self *testInferPullsGate) startedCount() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.started
}

// Two followers share one pull; one that leaves leaves it running; both hear the end, which is answered once.
func TestPullsShareOnePullAndOutliveAFollower(t *testing.T) {
	gate := &testInferPullsGate{release: make(chan struct{})}
	pulls := NewInferPulls(context.Background(), gate.pull, nil)
	t.Cleanup(pulls.Close)
	heardChunk := make(chan struct{}, 4)
	tell := func(status *InferPullStatus) error {
		if status.Progress != nil && status.Progress.DoneChunkCount == 1 {
			heardChunk <- struct{}{}
		}
		return nil
	}
	ends := make(chan *InferPullStatus, 2)
	for range 2 {
		go func() {
			end, err := pulls.Follow(context.Background(), "local-test-model-off", nil, tell)
			if err != nil {
				t.Error(err)
			}
			ends <- end
		}()
	}
	// a third follower leaves once it has heard the first chunk
	left := make(chan struct{})
	leave := sync.OnceFunc(func() { close(left) })
	leftEnd := make(chan error, 1)
	go func() {
		_, err := pulls.Follow(context.Background(), "local-test-model-off", left, func(status *InferPullStatus) error {
			if status.Progress != nil {
				leave()
			}
			return nil
		})
		leftEnd <- err
	}()
	if err := <-leftEnd; !errors.Is(err, ErrInferPullLeft) {
		t.Fatalf("the follower that left answered %v", err)
	}
	<-heardChunk
	<-heardChunk
	close(gate.release)
	for range 2 {
		if end := <-ends; end.State != InferPullDone || end.Progress == nil || end.Progress.DoneChunkCount != 2 {
			t.Errorf("a follower's end %+v", end)
		}
	}
	if gate.startedCount() != 1 {
		t.Errorf("%d pulls ran for one model", gate.startedCount())
	}
	// the end was taken by the followers: a read now starts the pull again
	gate.end = errors.New("the disk is gone")
	gate.release = make(chan struct{})
	close(gate.release)
	status := pulls.Status("local-test-model-off")
	if status.Ended() {
		t.Errorf("a read after the end answered %+v", status)
	}
	end, err := pulls.Follow(context.Background(), "local-test-model-off", nil, func(*InferPullStatus) error { return nil })
	if err != nil || end.State != InferPullFailed || end.Error == nil || end.Error.Code != "pull_failed" {
		t.Errorf("the second pull ended %+v, %v", end, err)
	}
	if gate.startedCount() != 2 {
		t.Errorf("%d pulls ran", gate.startedCount())
	}
}

// Shutdown cancels both workers, prevents new work and waits through the last worker's cleanup.
func TestInferPullsCloseWaitsForEveryWorker(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		parent, cancelParent := context.WithCancel(context.Background())
		defer cancelParent()
		first := make(chan struct{})
		second := make(chan struct{})
		releaseFirst := sync.OnceFunc(func() { close(first) })
		releaseSecond := sync.OnceFunc(func() { close(second) })
		releases := map[string]<-chan struct{}{"first-test-model": first, "second-test-model": second}
		canceled := make(chan string, 2)
		pulls := NewInferPulls(parent, func(ctx context.Context, name string, _ func(*InferPullProgress)) error {
			release, ok := releases[name]
			if !ok {
				t.Errorf("shutdown admitted a new worker for %s", name)
				return errors.New("unexpected worker")
			}
			<-ctx.Done()
			canceled <- name
			<-release
			return ctx.Err()
		}, nil)
		defer func() {
			releaseFirst()
			releaseSecond()
			pulls.Close()
		}()

		for name := range releases {
			if status := pulls.Status(name); status.State != InferPullRunning {
				t.Fatalf("starting %s answered %+v", name, status)
			}
		}
		closed := make(chan struct{})
		go func() {
			pulls.Close()
			close(closed)
		}()
		if a, b := <-canceled, <-canceled; a == b {
			t.Fatalf("canceled the same worker twice: %s", a)
		}
		if status := pulls.Status("third-test-model"); status.State != InferPullFailed || status.Error == nil || status.Error.Code != string(InferErrorCanceled) {
			t.Errorf("new pull during shutdown answered %+v", status)
		}
		releaseFirst()
		synctest.Wait()
		select {
		case <-closed:
			t.Fatal("shutdown returned while the second worker was held")
		default:
		}
		releaseSecond()
		<-closed
		if pulls.Running() || parent.Err() != nil {
			t.Fatalf("after shutdown, pulling=%v parent error=%v", pulls.Running(), parent.Err())
		}
	})
}
