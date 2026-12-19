//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"testing"
	"time"
)

// Observe the already framed writes outside the guest.
type enclaveStreamCapture struct {
	clock  Clock
	frames [][]byte
	times  []time.Time
}

func (self *enclaveStreamCapture) Write(data []byte) (int, error) {
	self.frames = append(self.frames, slices.Clone(data))
	self.times = append(self.times, self.clock.Now())
	return len(data), nil
}

// Advance fake time only after the sender arms its next slot.
func testEnclaveStreamTick(t *testing.T, ctx context.Context, clock *harnessTestClock) {
	t.Helper()
	if err := clock.AwaitTimers(ctx, 1); err != nil {
		t.Fatal(err)
	}
	clock.Advance(enclaveRecordInterval)
}

// Place the next operation before advancing the simulated clock.
func testEnclaveStreamSubmit(t *testing.T, ctx context.Context, writer *enclaveStreamWriter, request *enclaveStreamWrite) {
	t.Helper()
	request.done = make(chan struct{})
	select {
	case writer.next <- request:
	case <-writer.stopped:
		t.Fatal("sender stopped early")
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

// A short answer leaves immediately. A longer one is split into equally
// sized records, padded to the same total, and reconstructed byte for byte.
func TestEnclaveStreamRecords(t *testing.T) {
	for _, answer := range [][]byte{[]byte("Yes"), bytes.Repeat([]byte("café"), 900)} {
		ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
		clock := newHarnessTestClock()
		relay := &enclaveStreamCapture{clock: clock}
		writer := newEnclaveStreamWriter(ctx, clock, relay, func() bool { return true }, nil)
		first := clock.Now()
		request := &enclaveStreamWrite{data: answer}
		testEnclaveStreamSubmit(t, ctx, writer, request)
		for frame := 1; frame < enclaveRecordGroup; frame++ {
			testEnclaveStreamTick(t, ctx, clock)
		}
		if err := writer.finish(); err != nil {
			t.Fatal(err)
		}
		cancel()
		if request.err != nil || request.sent != len(answer) || len(relay.frames) != enclaveRecordGroup {
			t.Fatal("unexpected total")
		}
		for i, frame := range relay.frames {
			if len(frame) != enclaveRecordSize || !relay.times[i].Equal(first.Add(time.Duration(i)*enclaveRecordInterval)) {
				t.Fatalf("record %d has %d bytes at %s", i, len(frame), relay.times[i])
			}
		}
		if !relay.times[0].Equal(first) || relay.frames[0][0] != enclaveRecordPrimary {
			t.Fatal("delayed first token")
		}
		reader := &enclaveStreamReader{source: bytes.NewReader(bytes.Join(relay.frames, nil))}
		got, err := io.ReadAll(reader)
		if err != nil || !bytes.Equal(got, answer) {
			t.Fatalf("answer did not round trip: %v", err)
		}
	}
}

// All streams use the same clock. An open message keeps its cadence
// even across a group boundary without a token or a command update.
func TestEnclaveStreamGapsAndStderr(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	clock := newHarnessTestClock()
	relay := &enclaveStreamCapture{clock: clock}
	writer := newEnclaveStreamWriter(ctx, clock, relay, func() bool { return true }, nil)
	if n, err := writer.write(&enclaveStreamWrite{data: []byte("first"), open: "command"}); n != 5 || err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= enclaveRecordGroup; i++ {
		testEnclaveStreamTick(t, ctx, clock)
	}
	output := &enclaveStreamWrite{data: []byte("last"), stderr: true, end: "command"}
	testEnclaveStreamSubmit(t, ctx, writer, output)
	testEnclaveStreamTick(t, ctx, clock)
	finish := &enclaveStreamWrite{finish: true}
	testEnclaveStreamSubmit(t, ctx, writer, finish)
	for i := enclaveRecordGroup + 2; i < 2*enclaveRecordGroup; i++ {
		testEnclaveStreamTick(t, ctx, clock)
	}
	select {
	case <-finish.done:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if len(relay.frames) != 2*enclaveRecordGroup || finish.err != nil || output.err != nil || output.sent != 4 {
		t.Fatal("bad drain")
	}
	raw := bytes.Join(relay.frames, nil)
	reader := &enclaveStreamReader{source: bytes.NewReader(raw)}
	if data, stderr, err := reader.next(true); err != nil || stderr || string(data) != "first" {
		t.Fatal("stdout")
	}
	if data, stderr, err := reader.next(true); err != nil || !stderr || string(data) != "last" {
		t.Fatal("stderr")
	}
	if _, _, err := reader.next(true); err != io.EOF {
		t.Fatal("missing clean end")
	}
	if _, err := io.ReadAll(&enclaveStreamReader{source: bytes.NewReader(raw)}); !errors.Is(err, errEnclaveStream) {
		t.Fatal("a Harness connection accepted stderr")
	}
}

// Frames with inconsistent type, padding, trailing bytes or totals are
// terminal errors. Never resynchronize at a later apparent header.
func TestEnclaveStreamRefusesMalformed(t *testing.T) {
	valid := make([]byte, enclaveRecordSize*enclaveRecordGroup)
	valid[0], valid[2], valid[3] = enclaveRecordPrimary, 1, 'x'
	for _, edit := range []func([]byte) []byte{
		func(data []byte) []byte { return data[:1] },
		func(data []byte) []byte { return data[:enclaveRecordSize] },
		func(data []byte) []byte { return data[:len(data)-1] },
		func(data []byte) []byte { data[0] = 3; return data },
		func(data []byte) []byte { data[1] = 255; return data },
		func(data []byte) []byte { data[2] = 0; return data },
		func(data []byte) []byte { data[0] = enclaveRecordPad; return data },
		func(data []byte) []byte { data[4] = 1; return data },
		func(data []byte) []byte { data[len(data)-1] = 1; return data },
		func(data []byte) []byte { clear(data); return data },
	} {
		reader := &enclaveStreamReader{source: bytes.NewReader(edit(slices.Clone(valid)))}
		if _, err := io.ReadAll(reader); !errors.Is(err, errEnclaveStream) {
			t.Fatalf("accepted malformed stream: %v", err)
		}
		if _, _, err := reader.next(true); !errors.Is(err, errEnclaveStream) {
			t.Fatal("continued after framing error")
		}
	}
}

// An invalidated request may have sent an earlier record. Its remainder
// and all queued work must be refused before the next scheduled slot.
func TestEnclaveStreamWithdrawal(t *testing.T) {
	for _, withdrawLink := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
		clock := newHarnessTestClock()
		relay := &enclaveStreamCapture{clock: clock}
		calls := 0
		current := func() bool { calls++; return calls == 1 }
		live := func() bool { return true }
		op := &enclaveStreamWrite{data: bytes.Repeat([]byte{1}, enclaveRecordSize*2)}
		if withdrawLink {
			live = current
		} else {
			op.current = current
		}
		interrupted := make(chan struct{})
		writer := newEnclaveStreamWriter(ctx, clock, relay, live, func() { close(interrupted) })
		testEnclaveStreamSubmit(t, ctx, writer, op)
		testEnclaveStreamTick(t, ctx, clock)
		select {
		case <-interrupted:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		cancel()
		if len(relay.frames) != 1 || op.sent != enclaveRecordSize-enclaveRecordHeader || !errors.Is(op.err, errEnclaveStream) ||
			!errors.Is(writer.finish(), errEnclaveStream) {
			t.Fatal("released bytes after withdrawal")
		}
	}
}
