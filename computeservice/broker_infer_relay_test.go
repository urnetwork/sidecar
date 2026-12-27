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

	"github.com/urnetwork/sidecar"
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

// The inference route with keepalives disabled unless the test sets their interval.
func newComputeInferRelayTestRequest(ctx context.Context, writer http.ResponseWriter) *ComputeRequest {
	return &ComputeRequest{
		engine: &ComputeEngine{
			clock:    sidecartest.NewFakeClock(sidecartest.DefaultClockStart()),
			settings: &ComputeEngineSettings{DrainEndTimeout: 5 * time.Second, RequestBodyMaxByteCount: 128},
			metrics:  newComputeMetrics(sidecartest.NewFakeMetrics(nil)),
			log:      sidecar.NewNoopLogger(),
		},
		route:  &ComputeRoute{Name: ComputeRouteInfer, Streams: true},
		writer: &computeResponseWriter{ResponseWriter: writer},
		Http:   httptest.NewRequestWithContext(ctx, http.MethodPost, "/v1/infer", nil),
		Ctx:    ctx,
	}
}

// Exercise the bounded stream on a recorder with an error-reporting flush and controlled deadlines.
func withComputeInferRelayTestStream(t *testing.T, ctx context.Context, writer http.ResponseWriter, use func(*ComputeStream)) {
	t.Helper()
	if recorder, ok := writer.(*httptest.ResponseRecorder); ok {
		writer = &computeInferRelayTestWriter{ResponseRecorder: recorder}
	}
	request := newComputeInferRelayTestRequest(ctx, &computeInferTestDeadlineWriter{ResponseWriter: writer})
	_, downstream := readComputeInferRequest(request)
	if downstream == nil {
		t.Fatal("could not read the test request")
	}
	if err := downstream.serve(func(stream *ComputeStream) error {
		use(stream)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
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
		": synthetic comment\n\n",
		"event:synthetic_init\ndata:sealed-zero\nid: synthetic\n\n",
		"event: synthetic_chunk\ndata:\tsealed-one\ndata: sealed-two\n\n",
		": spaced  comment\nunknown:x:y\ndata: event: ur_usage\n\n",
		"event:  ur_usage\ndata: sealed-three\n\n",
		"\n",
		"data:\x00sealed-four\n\n",
	}
	maxFrameByteCount := 0
	for _, frame := range frames {
		maxFrameByteCount = max(maxFrameByteCount, len(frame))
	}
	writer := &computeInferRelayTestWriter{ResponseRecorder: httptest.NewRecorder()}
	withComputeInferRelayTestStream(t, t.Context(), writer, func(stream *ComputeStream) {
		body := &computeInferRelayTestBody{Reader: iotest.OneByteReader(strings.NewReader(strings.Join(frames, "")))}
		if err := relayComputeInferBody(t.Context(), stream, body, computeInferChutesSseLf, maxFrameByteCount); err != nil {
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
	})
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
			input:             accepted + "event: ur_usage\ndata: synthetic\n\n" + accepted,
			maxFrameByteCount: 128,
			wantBody:          accepted,
			wantError:         errComputeInferReservedEvent,
		},
		{
			name:              "refused event",
			input:             accepted + "event: ur_refused\ndata: synthetic\n\n" + accepted,
			maxFrameByteCount: 128,
			wantBody:          accepted,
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
			name:              "a provider that names the broker's status event",
			input:             accepted + "event: ur_provider_status\ndata: 429\n\n" + accepted,
			maxFrameByteCount: 128,
			wantBody:          accepted,
			wantError:         errComputeInferReservedEvent,
		},
		{
			name:              "blank line exceeds the bound",
			input:             accepted + "data:yyy\n\n" + accepted,
			maxFrameByteCount: len("data:yyy\n"),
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
			input:             accepted + "data:partial\n",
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
		withComputeInferRelayTestStream(t, t.Context(), writer, func(stream *ComputeStream) {
			body := &computeInferRelayTestBody{Reader: strings.NewReader(c.input)}
			err := relayComputeInferBody(t.Context(), stream, body, computeInferChutesSseLf, c.maxFrameByteCount)
			if !errors.Is(err, c.wantError) || writer.Body.String() != c.wantBody || body.closeCount.Load() != 1 {
				t.Errorf("%s: relay returned %v, wrote %q and closed the body %d times", c.name, err, writer.Body.String(), body.closeCount.Load())
			}
		})
	}
}

// A CR or a leading BOM is enough to refuse the frame even if the provider pauses there.
func TestComputeInferRelayRefusesUnapprovedFramingWithoutAnotherRead(t *testing.T) {
	for _, prefix := range []string{"data:synthetic\r", "\xef\xbb\xbf"} {
		readCount := 0
		body := &computeInferRelayTestBody{Reader: computeInferRelayTestReadFunc(func(p []byte) (int, error) {
			readCount++
			if readCount == 1 {
				return copy(p, prefix), nil
			}
			t.Error("read again after an unsupported framing prefix")
			return 0, io.ErrNoProgress
		})}
		writer := httptest.NewRecorder()
		withComputeInferRelayTestStream(t, t.Context(), writer, func(stream *ComputeStream) {
			err := relayComputeInferBody(t.Context(), stream, body, computeInferChutesSseLf, 128)
			if !errors.Is(err, errComputeInferSseFormat) || writer.Body.Len() != 0 || body.closeCount.Load() != 1 {
				t.Errorf("%q: relay returned %v, wrote %q and closed the body %d times",
					prefix, err, writer.Body.String(), body.closeCount.Load())
			}
		})
	}
}

// Bytes returned with a provider read error can complete earlier frames. An unfinished frame stays buffered.
func TestComputeInferRelayKeepsCompletedFramesOnReadError(t *testing.T) {
	readError := errors.New("synthetic provider read error")
	const accepted = "data:x\n\n"
	body := &computeInferRelayTestBody{Reader: computeInferRelayTestReadFunc(func(p []byte) (int, error) {
		return copy(p, accepted+"data:partial"), readError
	})}
	writer := httptest.NewRecorder()
	withComputeInferRelayTestStream(t, t.Context(), writer, func(stream *ComputeStream) {
		err := relayComputeInferBody(t.Context(), stream, body, computeInferChutesSseLf, 128)
		if !errors.Is(err, readError) || writer.Body.String() != accepted || body.closeCount.Load() != 1 {
			t.Errorf("relay returned %v, wrote %q and closed the body %d times",
				err, writer.Body.String(), body.closeCount.Load())
		}
	})
}

// Missing wire format, missing limit or unavailable destination closes its provider body before reading.
func TestComputeInferRelayRejectsInvalidInputsBeforeRead(t *testing.T) {
	writer := httptest.NewRecorder()
	withComputeInferRelayTestStream(t, t.Context(), writer, func(stream *ComputeStream) {
		read := computeInferRelayTestReadFunc(func([]byte) (int, error) {
			t.Error("read the provider body")
			return 0, io.EOF
		})
		for _, format := range []computeInferSseWireFormat{0, 2} {
			body := &computeInferRelayTestBody{Reader: read}
			err := relayComputeInferBody(t.Context(), stream, body, format, 128)
			if !errors.Is(err, errComputeInferSseUnsupported) || body.closeCount.Load() != 1 {
				t.Errorf("wire format %d returned %v and closed its body %d times", format, err, body.closeCount.Load())
			}
		}

		body := &computeInferRelayTestBody{Reader: read}
		err := relayComputeInferBody(t.Context(), stream, body, computeInferChutesSseLf, 0)
		if err == nil || body.closeCount.Load() != 1 {
			t.Errorf("unbounded relay returned %v and closed its body %d times", err, body.closeCount.Load())
		}
		stream.Close()
		body = &computeInferRelayTestBody{Reader: read}
		err = relayComputeInferBody(t.Context(), stream, body, computeInferChutesSseLf, 128)
		if !errors.Is(err, ErrComputeStreamEnded) || body.closeCount.Load() != 1 {
			t.Errorf("closed destination returned %v and closed its body %d times", err, body.closeCount.Load())
		}
		if writer.Body.Len() != 0 {
			t.Fatalf("wrote %q to the destination", writer.Body.String())
		}
	})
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
		withComputeInferRelayTestStream(t, requestCtx, writer, func(stream *ComputeStream) {
			result := make(chan error, 1)
			go func() {
				result <- relayComputeInferBody(ctx, stream, body, computeInferChutesSseLf, 128)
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
		})
	}
}

// A downstream write error preserves the writer's cause and stops with just the partial write it accepted.
func TestComputeInferRelayStopsOnPartialWrite(t *testing.T) {
	writer := &computeInferRelayTestWriter{ResponseRecorder: httptest.NewRecorder()}
	writer.onWrite = func(p []byte) (int, error) {
		n, _ := writer.ResponseRecorder.Write(p[:1])
		return n, io.ErrShortWrite
	}
	withComputeInferRelayTestStream(t, t.Context(), writer, func(stream *ComputeStream) {
		body := &computeInferRelayTestBody{Reader: strings.NewReader("data:x\n\ndata:y\n\n")}
		err := relayComputeInferBody(t.Context(), stream, body, computeInferChutesSseLf, 128)
		stream.Close()
		if !errors.Is(err, ErrComputeStreamEnded) || !errors.Is(err, io.ErrShortWrite) ||
			writer.Body.String() != "d" || body.closeCount.Load() != 1 {
			t.Fatalf("relay returned %v, wrote %q and closed the body %d times", err, writer.Body.String(), body.closeCount.Load())
		}
	})
}

// The relay waits before reading another frame. Cancellation returns the relay and closes its body while the
// accepted frame is still owned by the writer.
func TestComputeInferRelayFrameAcknowledgment(t *testing.T) {
	for _, cancelDuringFlush := range []bool{false, true} {
		testCtx, cancelTest := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancelTest()
		ctx, cancel := context.WithCancel(testCtx)
		defer cancel()

		flushEntered := make(chan struct{})
		releaseFlush := make(chan struct{})
		flushReleased := make(chan struct{})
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
				close(flushReleased)
				return nil
			case <-testCtx.Done():
				return testCtx.Err()
			}
		}
		withComputeInferRelayTestStream(t, testCtx, writer, func(stream *ComputeStream) {
			const firstFrame = "data:x\n\n"
			var readCount atomic.Int32
			body := &computeInferRelayTestBody{Reader: computeInferRelayTestReadFunc(func(p []byte) (int, error) {
				if readCount.Add(1) == 1 {
					return copy(p, firstFrame), nil
				}
				select {
				case <-flushReleased:
					return 0, io.EOF
				default:
					return 0, errors.New("provider read before the previous flush was released")
				}
			})}
			result := make(chan error, 1)
			go func() {
				result <- relayComputeInferBody(ctx, stream, body, computeInferChutesSseLf, 128)
			}()
			awaitComputeInferRelayTestValue(t, testCtx, flushEntered)
			if got := readCount.Load(); got != 1 {
				t.Errorf("provider read %d times while the frame awaited acknowledgment", got)
			}

			if cancelDuringFlush {
				cancel()
				err := awaitComputeInferRelayTestValue(t, testCtx, result)
				if !errors.Is(err, context.Canceled) || body.closeCount.Load() != 1 || readCount.Load() != 1 {
					t.Errorf("canceled relay returned %v, closed the body %d times and read it %d times",
						err, body.closeCount.Load(), readCount.Load())
				}
				close(releaseFlush)
			} else {
				close(releaseFlush)
				err := awaitComputeInferRelayTestValue(t, testCtx, result)
				if err != nil || body.closeCount.Load() != 1 || readCount.Load() != 2 {
					t.Errorf("acknowledged relay returned %v, closed the body %d times and read it %d times",
						err, body.closeCount.Load(), readCount.Load())
				}
			}
			stream.Close()
			if got := writer.Body.String(); got != firstFrame {
				t.Errorf("response = %q, want %q", got, firstFrame)
			}
		})
	}
}
