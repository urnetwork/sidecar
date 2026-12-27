//go:build !js && !ios_extension && !sidecar_http && !sidecar_page

// The record's loop and pump, whose one goroutine and lock serve every log, wait for no key made past what this device
// has read (gkm_pin_wait.go's never row).

package sidecar

import (
	"context"
	"testing"
)

// evs as a writer pushes to it, noting of each call whether a key call it makes may wait for this device's log.
type testKeyWaitStreams struct {
	*testSessionPushStreams

	waits []string
}

// Notes call when a key call under ctx may wait.
func (self *testKeyWaitStreams) note(ctx context.Context, call string) {
	if ctx.Value(gkmPinWaitOffKey{}) == nil {
		self.waits = append(self.waits, call)
	}
}

func (self *testKeyWaitStreams) Append(ctx context.Context, repoId Id, push *RecordStreamPush) (*RecordStreamCommit, error) {
	self.note(ctx, "a push")
	return self.testSessionPushStreams.Append(ctx, repoId, push)
}

func (self *testKeyWaitStreams) Streams(ctx context.Context, repoId Id) ([]*RecordStreamHead, error) {
	self.note(ctx, "a stream's reading")
	return self.testSessionPushStreams.Streams(ctx, repoId)
}

func (self *testKeyWaitStreams) ReadStream(ctx context.Context, repoId Id, writerSidecarId Id, afterVersion uint64) ([]*RecordStreamVersion, error) {
	self.note(ctx, "a stream's reading")
	return self.testSessionPushStreams.ReadStream(ctx, repoId, writerSidecarId, afterVersion)
}

// One goroutine carries every log of the record and one lock is held for each push, so neither a pass of the loop, a
// flush nor a log's start waits for a key made past what this device has read: that log goes again at its next attempt,
// and the others go now.
func TestRecordPumpNeverWaitsForAKeyAhead(t *testing.T) {
	session := newTestSessionWriter(t)
	streams := &testKeyWaitStreams{testSessionPushStreams: session.streams}
	// binding again has each log read its stream again
	session.writer.bind(streams, nil)
	if err := session.writer.prepareLog(t.Context(), session.logId); err != nil {
		t.Fatal(err)
	}
	session.append(RecordKindSessionEntry, testSessionLayoutNode("a flush's"))
	if err := session.writer.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	session.writer.bind(streams, nil)
	session.append(RecordKindSessionEntry, testSessionLayoutNode("the loop's"))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	session.clock.now = session.clock.now.Add(session.args.Settings.DepositInterval)
	session.streams.appended = cancel
	session.writer.run(ctx, func(ctx context.Context) { streams.note(ctx, "the loop's own work") })
	if len(session.streams.taken()) != 2 {
		t.Fatalf("%d pushes went, not the flush's and the loop's", len(session.streams.taken()))
	}
	if len(streams.waits) != 0 {
		t.Errorf("these may wait for the log with every other log behind them: %v", streams.waits)
	}
}
