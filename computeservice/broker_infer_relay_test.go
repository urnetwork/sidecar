// The downstream TEE relay through the production stream writer, with synthetic bodies and an in-memory response.
package computeservice

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/urnetwork/sidecar/sidecartest"
)

// A synthetic provider body that counts each Close and can unblock a test's pending Read.
type computeInferRelayTestBody struct {
	io.Reader
	closeCount atomic.Int32
	onClose    func()
}

// Counts closure, notifying the reader on the first call.
func (self *computeInferRelayTestBody) Close() error {
	if self.closeCount.Add(1) == 1 && self.onClose != nil {
		self.onClose()
	}
	return nil
}

// A scripted provider read where a simple reader will not model the needed ordering.
type computeInferRelayTestReadFunc func([]byte) (int, error)

// Reads according to the test's script.
func (self computeInferRelayTestReadFunc) Read(p []byte) (int, error) {
	return self(p)
}

// An in-memory response writer that captures each frame and can fail a write or flush.
type computeInferRelayTestWriter struct {
	*httptest.ResponseRecorder
	frameStrings []string
	onWrite      func([]byte) (int, error)
	onFlush      func() error
}

// Records a complete frame or invokes the test's scripted write.
func (self *computeInferRelayTestWriter) Write(p []byte) (int, error) {
	if self.onWrite != nil {
		return self.onWrite(p)
	}
	self.frameStrings = append(self.frameStrings, string(p))
	return self.ResponseRecorder.Write(p)
}

// Flushes the response with the same error path the real response controller uses.
func (self *computeInferRelayTestWriter) FlushError() error {
	if self.onFlush != nil {
		if err := self.onFlush(); err != nil {
			return err
		}
	}
	self.ResponseRecorder.Flush()
	return nil
}

// Opens a stream with keepalives disabled, on the ordinary stream constructor and writer.
func openComputeInferRelayTestStream(t *testing.T, ctx context.Context, writer http.ResponseWriter) *ComputeStream {
	t.Helper()
	request := &ComputeRequest{
		engine: &ComputeEngine{
			clock:    sidecartest.NewFakeClock(sidecartest.DefaultClockStart()),
			settings: &ComputeEngineSettings{},
			metrics:  newComputeMetrics(sidecartest.NewFakeMetrics(nil)),
		},
		route:  &ComputeRoute{Name: ComputeRouteInfer, Streams: true},
		writer: &computeResponseWriter{ResponseWriter: writer},
		Ctx:    ctx,
	}
	stream, ok := request.Stream()
	if !ok {
		t.Fatal("could not open the test stream")
	}
	t.Cleanup(stream.Close)
	return stream
}

// Waits for a test's barrier or operation, with the context as a failure bound.
func awaitComputeInferRelayTestValue[T any](t *testing.T, ctx context.Context, values <-chan T) T {
	t.Helper()
	select {
	case value := <-values:
		return value
	case <-ctx.Done():
		t.Fatal(ctx.Err())
		var zero T
		return zero
	}
}

// Complete frames travel byte for byte under the exact wire bound, and the broker can send its own event after EOF.
func TestComputeInferRelayPreservesFrames(t *testing.T) {
	frames := []string{
		"\xef\xbb\xbf: synthetic comment\r\n\r\n",
		"event:synthetic_init\r\ndata:sealed-zero\r\nid: synthetic\n\r\n",
		"event: synthetic_chunk\rdata:\tsealed-one\rdata: sealed-two\r\r",
		": spaced  comment\r\nunknown:x:y\ndata: event: ur_usage\r\n\n",
		"event:  ur_usage\ndata: sealed-three\n\n",
		"\n",
		"data:\x00sealed-four\r\r",
	}
	maxFrameByteCount := 0
	for _, frame := range frames {
		maxFrameByteCount = max(maxFrameByteCount, len(frame))
	}
	writer := &computeInferRelayTestWriter{ResponseRecorder: httptest.NewRecorder()}
	stream := openComputeInferRelayTestStream(t, t.Context(), writer)
	body := &computeInferRelayTestBody{Reader: iotest.OneByteReader(strings.NewReader(strings.Join(frames, "")))}
	if err := relayComputeInferBody(t.Context(), stream, body, maxFrameByteCount); err != nil {
		t.Fatal(err)
	}
	if body.closeCount.Load() != 1 || !slices.Equal(writer.frameStrings, frames) {
		t.Fatalf("provider closed %d times, received frames %q, want %q", body.closeCount.Load(), writer.frameStrings, frames)
	}

	if err := stream.Send(computeInferUsageEvent, []byte("synthetic-settlement")); err != nil {
		t.Fatal(err)
	}
	wantBody := strings.Join(frames, "") + "event: ur_usage\ndata: synthetic-settlement\n\n"
	if gotBody := writer.Body.String(); gotBody != wantBody {
		t.Fatalf("response = %q, want %q", gotBody, wantBody)
	}
}

// Reserved, oversized, and incomplete frames and their successors stay outside the response.
func TestComputeInferRelayRefusesBadFrames(t *testing.T) {
	const accepted = "data:x\n\n"
	cases := []struct {
		name              string
		input             string
		maxFrameByteCount int
		wantBody          string
		wantError         error
	}{
		{
			name:              "reserved event with optional space",
			input:             accepted + "event: ur_usage\r\ndata: synthetic\r\n\r\n" + accepted,
			maxFrameByteCount: 128,
			wantBody:          accepted,
			wantError:         errComputeInferReservedEvent,
		},
		{
			name:              "reserved event after the leading BOM",
			input:             "\xef\xbb\xbfevent:ur_usage\rdata:synthetic\r\r" + accepted,
			maxFrameByteCount: 128,
			wantError:         errComputeInferReservedEvent,
		},
		{
			name:              "reserved event after another event field",
			input:             accepted + "event: chunk\nevent:ur_usage\ndata:synthetic\n\n",
			maxFrameByteCount: 128,
			wantBody:          accepted,
			wantError:         errComputeInferReservedEvent,
		},
		{
			name:              "final LF of a CRLF exceeds the bound",
			input:             accepted + "data:y\r\n\r\n" + accepted,
			maxFrameByteCount: len("data:y\r\n\r"),
			wantBody:          accepted,
			wantError:         errComputeInferFrameTooLarge,
		},
		{
			name:              "line exceeds the bound before any delimiter",
			input:             accepted + "data:" + strings.Repeat("x", 32),
			maxFrameByteCount: 16,
			wantBody:          accepted,
			wantError:         errComputeInferFrameTooLarge,
		},
		{
			name:              "EOF before the blank line",
			input:             accepted + "data:partial\r",
			maxFrameByteCount: 128,
			wantBody:          accepted,
			wantError:         io.ErrUnexpectedEOF,
		},
		{
			name:              "space-only line does not end a frame",
			input:             accepted + "data:partial\n \n",
			maxFrameByteCount: 128,
			wantBody:          accepted,
			wantError:         io.ErrUnexpectedEOF,
		},
	}
	for _, c := range cases {
		writer := httptest.NewRecorder()
		stream := openComputeInferRelayTestStream(t, t.Context(), writer)
		body := &computeInferRelayTestBody{Reader: strings.NewReader(c.input)}
		err := relayComputeInferBody(t.Context(), stream, body, c.maxFrameByteCount)
		if !errors.Is(err, c.wantError) || writer.Body.String() != c.wantBody || body.closeCount.Load() != 1 {
			t.Errorf("%s: relay returned %v, wrote %q and closed the body %d times", c.name, err, writer.Body.String(), body.closeCount.Load())
		}
		stream.Close()
	}
}

// Bytes returned with a provider read error can complete earlier frames. An unfinished frame stays buffered.
func TestComputeInferRelayKeepsCompletedFramesOnReadError(t *testing.T) {
	readError := errors.New("synthetic provider read error")
	cases := []struct {
		input    string
		wantBody string
	}{
		{input: "data:x\n\ndata:partial", wantBody: "data:x\n\n"},
		{input: "data:x\r\r", wantBody: "data:x\r\r"},
	}
	for _, c := range cases {
		body := &computeInferRelayTestBody{Reader: computeInferRelayTestReadFunc(func(p []byte) (int, error) {
			return copy(p, c.input), readError
		})}
		writer := httptest.NewRecorder()
		stream := openComputeInferRelayTestStream(t, t.Context(), writer)
		err := relayComputeInferBody(t.Context(), stream, body, 128)
		if !errors.Is(err, readError) || writer.Body.String() != c.wantBody || body.closeCount.Load() != 1 {
			t.Errorf("%q: relay returned %v, wrote %q and closed the body %d times",
				c.input, err, writer.Body.String(), body.closeCount.Load())
		}
		stream.Close()
	}
}

// A missing bound or unavailable destination closes its provider body without reading.
func TestComputeInferRelayRejectsInvalidInputsBeforeRead(t *testing.T) {
	writer := httptest.NewRecorder()
	stream := openComputeInferRelayTestStream(t, t.Context(), writer)
	body := &computeInferRelayTestBody{Reader: computeInferRelayTestReadFunc(func([]byte) (int, error) {
		t.Error("read the provider body")
		return 0, io.EOF
	})}
	if err := relayComputeInferBody(t.Context(), stream, body, 0); err == nil || body.closeCount.Load() != 1 {
		t.Fatalf("unbounded relay returned %v and closed its body %d times", err, body.closeCount.Load())
	}
	stream.Close()
	otherBody := &computeInferRelayTestBody{Reader: body.Reader}
	if err := relayComputeInferBody(t.Context(), stream, otherBody, 128); !errors.Is(err, ErrComputeStreamEnded) || otherBody.closeCount.Load() != 1 {
		t.Fatalf("closed destination returned %v and closed its body %d times", err, otherBody.closeCount.Load())
	}
	if writer.Body.Len() != 0 {
		t.Fatalf("wrote %q to the destination", writer.Body.String())
	}
}

// Stopping either side closes the provider and releases an outstanding read before the relay returns.
func TestComputeInferRelayClosesBlockedProvider(t *testing.T) {
	const (
		stopCaller  = "caller cancellation"
		stopRequest = "request cancellation"
		closeStream = "stream close"
	)
	for _, stop := range []string{stopCaller, stopRequest, closeStream} {
		testCtx, cancelTest := context.WithTimeout(t.Context(), 5*time.Second)
		t.Cleanup(cancelTest)
		ctx, cancel := context.WithCancel(testCtx)
		t.Cleanup(cancel)
		requestCtx, cancelRequest := context.WithCancel(testCtx)
		t.Cleanup(cancelRequest)

		readStarted := make(chan struct{})
		bodyClosed := make(chan struct{})
		body := &computeInferRelayTestBody{
			Reader: computeInferRelayTestReadFunc(func([]byte) (int, error) {
				close(readStarted)
				select {
				case <-bodyClosed:
					return 0, io.ErrClosedPipe
				case <-testCtx.Done():
					return 0, testCtx.Err()
				}
			}),
			onClose: func() { close(bodyClosed) },
		}
		writer := httptest.NewRecorder()
		stream := openComputeInferRelayTestStream(t, requestCtx, writer)
		result := make(chan error, 1)
		go func() {
			result <- relayComputeInferBody(ctx, stream, body, 128)
		}()
		awaitComputeInferRelayTestValue(t, testCtx, readStarted)
		var wantError error = ErrComputeStreamEnded
		switch stop {
		case stopCaller:
			cancel()
			wantError = context.Canceled
		case stopRequest:
			cancelRequest()
		case closeStream:
			stream.Close()
		}
		err := awaitComputeInferRelayTestValue(t, testCtx, result)
		if !errors.Is(err, wantError) || body.closeCount.Load() != 1 || writer.Body.Len() != 0 {
			t.Errorf("%s: relay returned %v, wrote %q and closed its body %d times", stop, err, writer.Body.String(), body.closeCount.Load())
		}
		stream.Close()
		cancelTest()
	}
}

// A downstream write error preserves the writer's cause and stops with just the partial write it accepted.
func TestComputeInferRelayStopsOnPartialWrite(t *testing.T) {
	writer := &computeInferRelayTestWriter{ResponseRecorder: httptest.NewRecorder()}
	writer.onWrite = func(p []byte) (int, error) {
		n, _ := writer.ResponseRecorder.Write(p[:1])
		return n, io.ErrShortWrite
	}
	stream := openComputeInferRelayTestStream(t, t.Context(), writer)
	body := &computeInferRelayTestBody{Reader: strings.NewReader("data:x\n\ndata:y\n\n")}
	err := relayComputeInferBody(t.Context(), stream, body, 128)
	stream.Close()
	if !errors.Is(err, ErrComputeStreamEnded) || !errors.Is(err, io.ErrShortWrite) ||
		writer.Body.String() != "d" || body.closeCount.Load() != 1 {
		t.Fatalf("relay returned %v, wrote %q and closed the body %d times", err, writer.Body.String(), body.closeCount.Load())
	}
}

// While a downstream flush is blocked, cancellation closes the provider. The relay still waits for the frame's
// acknowledgment and returns its writer error.
func TestComputeInferRelayWaitsForFrameAcknowledgment(t *testing.T) {
	testCtx, cancelTest := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancelTest()
	ctx, cancel := context.WithCancel(testCtx)
	defer cancel()
	flushEntered := make(chan struct{})
	releaseFlush := make(chan struct{})
	flushError := errors.New("synthetic flush error")
	flushCount := 0
	writer := &computeInferRelayTestWriter{ResponseRecorder: httptest.NewRecorder()}
	writer.onFlush = func() error {
		flushCount++
		if flushCount == 1 {
			return nil
		}
		close(flushEntered)
		select {
		case <-releaseFlush:
			return flushError
		case <-testCtx.Done():
			return testCtx.Err()
		}
	}
	stream := openComputeInferRelayTestStream(t, testCtx, writer)
	bodyClosed := make(chan struct{})
	var readCount atomic.Int32
	body := &computeInferRelayTestBody{
		Reader: computeInferRelayTestReadFunc(func(p []byte) (int, error) {
			if readCount.Add(1) == 1 {
				return copy(p, "data:x\n\n"), nil
			}
			return 0, io.EOF
		}),
		onClose: func() { close(bodyClosed) },
	}
	result := make(chan error, 1)
	go func() {
		result <- relayComputeInferBody(ctx, stream, body, 128)
	}()
	awaitComputeInferRelayTestValue(t, testCtx, flushEntered)
	cancel()
	awaitComputeInferRelayTestValue(t, testCtx, bodyClosed)
	if readCount.Load() != 1 {
		t.Errorf("provider read %d times while the frame awaited acknowledgment", readCount.Load())
	}
	close(releaseFlush)
	err := awaitComputeInferRelayTestValue(t, testCtx, result)
	stream.Close()
	if !errors.Is(err, ErrComputeStreamEnded) || !errors.Is(err, flushError) ||
		writer.Body.String() != "data:x\n\n" || body.closeCount.Load() != 1 {
		t.Fatalf("relay returned %v, wrote %q and closed the body %d times", err, writer.Body.String(), body.closeCount.Load())
	}
}
