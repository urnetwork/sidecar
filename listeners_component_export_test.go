//go:build !ios_extension && !sidecar_http

// The publisher's loop for the external tests (package sidecar_test), which cannot reach it.

package sidecar

import (
	"context"
)

// Two builds' round trips on the bound publisher, with no dump asked: once the second build is taken, every pass before
// it has ended, its hook's calls made and its write begun, so a test reads PublishCounts and the sink's calls as of the
// clock's time.
func (self *ListenersComponent) SyncForTest(ctx context.Context) error {
	binding := self.currentBinding()
	if binding == nil {
		return ErrListenersUnbound
	}
	for range 2 {
		if _, err := binding.publisher.Rebuilt(ctx, binding.publisher.Rebuild(false)); err != nil {
			return err
		}
	}
	return nil
}

// Waits for the newest write to hand its result to the loop, then for the passes that take it (SyncForTest). A test
// calls it only for a write whose result it knows will come.
func (self *ListenersComponent) SettleWriteForTest(ctx context.Context) error {
	binding := self.currentBinding()
	if binding == nil {
		return ErrListenersUnbound
	}
	if ended := binding.publisher.LastWriteEnded(); ended != nil {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ended:
		}
	}
	return self.SyncForTest(ctx)
}

// Waits for the component's first read of the acknowledgments, then for the passes it asked (SyncForTest), so a test's
// schedule starts from a gate that has been read.
func (self *ListenersComponent) AwaitAcknowledgmentsForTest(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-self.ackReady:
	}
	return self.SyncForTest(ctx)
}

// Wakes the watch and waits for a round of it that began after the call, its reading of the acknowledgments and its
// claim of the desktop's address both made, then for the passes it asked (SyncForTest): what a test calls after changing
// the acknowledgments its fake answers.
func (self *ListenersComponent) RereadAcknowledgmentsForTest(ctx context.Context) error {
	binding := self.currentBinding()
	if binding == nil {
		return ErrListenersUnbound
	}
	begun := func() uint64 {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.watchRoundsBegun
	}()
	select {
	case binding.watchWake <- struct{}{}:
	default:
	}
	for {
		ended, wait := func() (bool, chan struct{}) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return begun < self.watchRoundsEnded, self.watchRoundEnded
		}()
		if ended {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-wait:
		}
	}
	return self.SyncForTest(ctx)
}
