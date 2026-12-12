// Deterministic downstream deadline and cancellation checks through the inference stream's real writer.
package computeservice

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// An in-memory connection with an observable deadline and optional failures at the controller boundary.
type computeInferTestDeadlineWriter struct {
	http.ResponseWriter
	deadline   time.Time
	onDeadline func(time.Time) error
}

// Preserve the recorder's flush behavior through the response controller.
func (self *computeInferTestDeadlineWriter) Unwrap() http.ResponseWriter {
	return self.ResponseWriter
}

// Record only deadlines accepted by the simulated connection.
func (self *computeInferTestDeadlineWriter) SetWriteDeadline(at time.Time) error {
	if self.onDeadline != nil {
		if err := self.onDeadline(at); err != nil {
			return err
		}
	}
	self.deadline = at
	return nil
}

// Consume the complete test request before opening a response.
func serveComputeInferTestRequest(t *testing.T, request *ComputeRequest, send func(*ComputeStream) error) error {
	t.Helper()
	_, writer := readComputeInferRequest(request)
	if writer == nil {
		t.Fatal("could not read the test request")
	}
	return writer.serve(send)
}

// A server that cannot bound a commit never opens the relay. A bare generic stream cannot bypass that check.
func TestComputeInferRelayRequiresDownstreamDeadline(t *testing.T) {
	recorder := httptest.NewRecorder()
	request := newComputeInferRelayTestRequest(t.Context(), &computeInferRelayTestWriter{ResponseRecorder: recorder})
	serveErr := serveComputeInferTestRequest(t, request, func(*ComputeStream) error {
		t.Error("opened an unbounded response")
		return nil
	})
	if !errors.Is(serveErr, ErrComputeStreamEnded) || request.stream != nil || recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("unsupported deadline opened a stream or returned status %d", recorder.Code)
	}

	request = newComputeInferRelayTestRequest(t.Context(), httptest.NewRecorder())
	stream, ok := request.Stream()
	if !ok {
		t.Fatal("the ordinary stream refused the recorder")
	}
	defer stream.Close()
	body := &computeInferRelayTestBody{Reader: computeInferRelayTestReadFunc(func([]byte) (int, error) {
		t.Error("read ciphertext on an unbounded stream")
		return 0, io.EOF
	})}
	err := relayComputeInferBody(t.Context(), stream, body, computeInferChutesSseLf, 128)
	if !errors.Is(err, errComputeInferWriterUnsupported) || body.closeCount.Load() != 1 {
		t.Fatalf("unbounded relay returned %v and closed its body %d times", err, body.closeCount.Load())
	}
}

// The opening flush is a prerequisite even though the stream already committed its HTTP status.
func TestComputeInferRelayJoinsAfterOpeningFlushFailure(t *testing.T) {
	response := &computeInferRelayTestWriter{ResponseRecorder: httptest.NewRecorder()}
	writer := &computeInferTestDeadlineWriter{ResponseWriter: response}
	response.onFlush = func() error {
		if writer.deadline.IsZero() {
			t.Error("opening flush had no deadline")
		}
		return os.ErrDeadlineExceeded
	}
	request := newComputeInferRelayTestRequest(t.Context(), writer)
	err := serveComputeInferTestRequest(t, request, func(*ComputeStream) error {
		t.Error("continued after the opening flush failed")
		return nil
	})
	if !errors.Is(err, os.ErrDeadlineExceeded) || request.stream == nil {
		t.Fatal("an unsuccessful opening flush must end the committed stream")
	}
	select {
	case <-request.stream.Done():
	default:
		t.Fatal("the failed stream left its writer running")
	}
}

// Header, keepalive, provider frame and settlement each have a single deadline through their flush and clear it
// before idling. A shorter request deadline always wins over the per-frame budget.
func TestComputeInferRelayBoundsAllFrames(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	at, _ := ctx.Deadline()
	response := &computeInferRelayTestWriter{ResponseRecorder: httptest.NewRecorder()}
	writer := &computeInferTestDeadlineWriter{ResponseWriter: response}
	var deadlines []time.Time
	writer.onDeadline = func(deadline time.Time) error {
		deadlines = append(deadlines, deadline)
		return nil
	}
	response.onFlush = func() error {
		if !writer.deadline.Equal(at) {
			return errors.New("flush missed the earlier request deadline")
		}
		return nil
	}
	request := newComputeInferRelayTestRequest(ctx, writer)
	request.engine.settings.DrainEndTimeout = time.Minute
	request.engine.settings.StreamCommentInterval = 15 * time.Second
	const frame = "data:opaque\n\n"
	err := serveComputeInferTestRequest(t, request, func(stream *ComputeStream) error {
		clock := request.engine.clock.(*sidecartest.FakeClock)
		interval := request.engine.settings.StreamCommentInterval
		awaitComputeTimerAt(t, ctx, clock, clock.Now().Add(interval))
		clock.Advance(interval)
		awaitComputeTimerAt(t, ctx, clock, clock.Now().Add(interval))
		body := &computeInferRelayTestBody{Reader: strings.NewReader(frame)}
		if err := relayComputeInferBody(ctx, stream, body, computeInferChutesSseLf, len(frame)); err != nil {
			return err
		}
		return stream.Send(computeInferUsageEvent, []byte("settled"))
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(response.frameStrings, []string{string(computeStreamComment), frame, "event: ur_usage\ndata: settled\n\n"}) {
		t.Fatalf("unexpected downstream frames %q", response.frameStrings)
	}
	if len(deadlines) != 9 || !deadlines[8].Equal(at) {
		t.Fatalf("expected four complete deadline pairs and a final bound, got %v", deadlines)
	}
	for i := 0; i < len(deadlines)-1; i += 2 {
		if !deadlines[i].Equal(at) || !deadlines[i+1].IsZero() {
			t.Fatalf("deadline pair %d was %v", i/2, deadlines[i:i+2])
		}
	}
}

// A client that stops consuming data can hold the writer only until its armed deadline. A caller may abandon
// the relay earlier, while the stream still owns the accepted frame.
func TestComputeInferRelayExpiresStalledWriter(t *testing.T) {
	for _, stallFlush := range []bool{false, true} {
		testCtx, cancelTest := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancelTest()
		ctx, cancel := context.WithCancel(testCtx)
		defer cancel()
		response := &computeInferRelayTestWriter{ResponseRecorder: httptest.NewRecorder()}
		writer := &computeInferTestDeadlineWriter{ResponseWriter: response}
		entered := make(chan time.Time, 1)
		expire := make(chan struct{})
		stall := func() error {
			entered <- writer.deadline
			select {
			case <-expire:
				return os.ErrDeadlineExceeded
			case <-testCtx.Done():
				return testCtx.Err()
			}
		}
		request := newComputeInferRelayTestRequest(t.Context(), writer)
		request.engine.settings.DrainEndTimeout = time.Second
		err := serveComputeInferTestRequest(t, request, func(stream *ComputeStream) error {
			if stallFlush {
				response.onFlush = stall
			} else {
				response.onWrite = func([]byte) (int, error) { return 0, stall() }
			}
			body := &computeInferRelayTestBody{Reader: strings.NewReader("data:one\n\ndata:two\n\n")}
			result := make(chan error, 1)
			clock := sidecar.RealClock{}
			start := clock.Now()
			go func() {
				result <- relayComputeInferBody(ctx, stream, body, computeInferChutesSseLf, 128)
			}()
			deadline := awaitComputeInferRelayTestValue(t, testCtx, entered)
			budget := request.engine.settings.DrainEndTimeout
			if deadline.Before(start.Add(budget)) || deadline.After(clock.Now().Add(budget)) {
				t.Fatalf("stall during flush %v had invalid deadline %v", stallFlush, deadline)
			}
			cancel()
			if err := awaitComputeInferRelayTestValue(t, testCtx, result); !errors.Is(err, context.Canceled) || body.closeCount.Load() != 1 {
				t.Fatalf("canceled relay returned %v and closed the body %d times", err, body.closeCount.Load())
			}
			close(expire)
			awaitComputeInferRelayTestValue(t, testCtx, stream.Done())
			if err := stream.Send(computeInferUsageEvent, nil); !errors.Is(err, ErrComputeStreamEnded) {
				t.Fatalf("settled on a stalled response: %v", err)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// A failed rearm refuses even the first frame. A failed clear stops before acknowledging any further frame.
func TestComputeInferRelayStopsOnDownstreamDeadlineError(t *testing.T) {
	for _, failClear := range []bool{false, true} {
		recorder := httptest.NewRecorder()
		writer := &computeInferTestDeadlineWriter{ResponseWriter: &computeInferRelayTestWriter{ResponseRecorder: recorder}}
		request := newComputeInferRelayTestRequest(t.Context(), writer)
		const firstFrame = "data:one\n\n"
		body := &computeInferRelayTestBody{Reader: strings.NewReader(firstFrame + "data:two\n\n")}
		err := serveComputeInferTestRequest(t, request, func(stream *ComputeStream) error {
			writer.onDeadline = func(at time.Time) error {
				if at.IsZero() == failClear {
					writer.onDeadline = nil
					return http.ErrNotSupported
				}
				return nil
			}
			return relayComputeInferBody(t.Context(), stream, body, computeInferChutesSseLf, 128)
		})
		want := ""
		if failClear {
			want = firstFrame
		}
		if !errors.Is(err, errComputeInferWriterUnsupported) || recorder.Body.String() != want || body.closeCount.Load() != 1 {
			t.Fatalf("failed clear %v returned %v, wrote %q and closed %d times", failClear, err, recorder.Body.String(), body.closeCount.Load())
		}
	}
}

// A short write with no transport error still fails before the frame's flush or a later frame.
func TestComputeInferRelayRefusesSilentShortWrite(t *testing.T) {
	response := &computeInferRelayTestWriter{ResponseRecorder: httptest.NewRecorder()}
	response.onWrite = func(p []byte) (int, error) {
		return response.ResponseRecorder.Write(p[:1])
	}
	withComputeInferRelayTestStream(t, t.Context(), response, func(stream *ComputeStream) {
		body := &computeInferRelayTestBody{Reader: strings.NewReader("data:x\n\ndata:y\n\n")}
		err := relayComputeInferBody(t.Context(), stream, body, computeInferChutesSseLf, 128)
		stream.Close()
		if !errors.Is(err, io.ErrShortWrite) || response.Body.String() != "d" {
			t.Fatalf("short write returned %v and wrote %q", err, response.Body.String())
		}
	})
}

// A writer with only a void Flush cannot tell the broker when downstream delivery fails.
func TestComputeInferRelayRefusesVoidFlushBeforeCommit(t *testing.T) {
	recorder := httptest.NewRecorder()
	request := newComputeInferRelayTestRequest(t.Context(), &computeInferTestDeadlineWriter{ResponseWriter: recorder})
	if _, downstream := readComputeInferRequest(request); downstream != nil || request.stream != nil ||
		recorder.Code != http.StatusServiceUnavailable || recorder.Flushed {
		t.Fatalf("unobservable flush opened a stream or returned status %d", recorder.Code)
	}
}

// An incomplete POST must fail before a success header can cause net/http to drain any unread bytes.
func TestComputeInferRelayRequiresCompleteRequest(t *testing.T) {
	response := &computeInferRelayTestWriter{ResponseRecorder: httptest.NewRecorder()}
	writer := &computeInferTestDeadlineWriter{ResponseWriter: response}
	request := newComputeInferRelayTestRequest(t.Context(), writer)
	request.Http.Body = io.NopCloser(computeInferRelayTestReadFunc(func(p []byte) (int, error) {
		return copy(p, "partial"), io.ErrUnexpectedEOF
	}))
	request.Http.ContentLength = -1
	if body, downstream := readComputeInferRequest(request); body != nil || downstream != nil ||
		response.Code != http.StatusServiceUnavailable || response.Flushed || request.stream != nil {
		t.Fatalf("partial input returned %d bytes and status %d", len(body), response.Code)
	}
}

// The host writes after the callback, including when the caller canceled in an idle interval. Its deadline is
// armed after the last writer has exited and remains set when the request returns.
func TestComputeInferRelayBoundsHostFinishAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	response := &computeInferRelayTestWriter{ResponseRecorder: httptest.NewRecorder()}
	writer := &computeInferTestDeadlineWriter{ResponseWriter: response}
	request := newComputeInferRelayTestRequest(ctx, writer)
	clock := sidecar.RealClock{}
	var start time.Time
	err := serveComputeInferTestRequest(t, request, func(stream *ComputeStream) error {
		if !writer.deadline.IsZero() {
			t.Fatal("response stayed armed while idle")
		}
		writer.onDeadline = func(at time.Time) error {
			select {
			case <-stream.Done():
			default:
				t.Error("host deadline was installed before writer exit")
			}
			return nil
		}
		start = clock.Now()
		cancel()
		return ctx.Err()
	})
	budget := request.engine.settings.DrainEndTimeout
	if !errors.Is(err, context.Canceled) || writer.deadline.Before(start.Add(budget)) || writer.deadline.After(clock.Now().Add(budget)) {
		t.Fatalf("canceled response returned %v with host deadline %v", err, writer.deadline)
	}
}

// If the last arm fails, the HTTP server must abort instead of attempting an unbounded final write.
func TestComputeInferRelayAbortsWhenHostDeadlineFails(t *testing.T) {
	response := &computeInferRelayTestWriter{ResponseRecorder: httptest.NewRecorder()}
	writer := &computeInferTestDeadlineWriter{ResponseWriter: response}
	request := newComputeInferRelayTestRequest(t.Context(), writer)
	var aborted any
	func() {
		defer func() { aborted = recover() }()
		err := serveComputeInferTestRequest(t, request, func(stream *ComputeStream) error {
			writer.onDeadline = func(time.Time) error { return http.ErrNotSupported }
			return nil
		})
		t.Errorf("response returned %v after losing its final deadline", err)
	}()
	if aborted != http.ErrAbortHandler {
		t.Fatalf("unexpected abort %v", aborted)
	}
	select {
	case <-request.stream.Done():
	default:
		t.Fatal("aborted before joining the writer")
	}
}
