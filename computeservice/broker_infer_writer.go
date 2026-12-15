// The TEE relay's downstream bound covers an entire frame, including its flush. The stream's single writer also
// sends the keepalives and the broker's final usage event, so all three take the same bound.
package computeservice

import (
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/urnetwork/sidecar"
)

// The response controller treats unsupported operations as optional on ordinary streams. Here a missing deadline
// or flush would let a stalled client hold the request open after cancellation.
var errComputeInferWriterUnsupported = errors.New("inference response needs write deadlines and flushing")

// Read through EOF under the route's byte limit before offering the stream. Otherwise an HTTP/1 header flush
// may itself wait to drain the POST body. The handler checks the returned input before it commits a response.
func readComputeInferRequest(request *ComputeRequest) ([]byte, *computeInferWriter) {
	if request.answered {
		return nil, nil
	}
	if request.route.Name != ComputeRouteInfer || !request.route.Streams || request.engine.settings.DrainEndTimeout <= 0 {
		request.Unavailable()
		return nil, nil
	}
	body, ok := request.ReadBody()
	if !ok {
		return nil, nil
	}
	flush := computeInferFlush(request.writer.ResponseWriter)
	if flush == nil {
		request.Unavailable()
		return nil, nil
	}
	return body, &computeInferWriter{
		ResponseWriter: request.writer.ResponseWriter,
		controller:     http.NewResponseController(request.writer.ResponseWriter),
		flush:          flush,
		request:        request,
		opening:        true,
	}
}

// Follow the response controller's unwrap order. A void Flush cannot attest delivery or propagate a timeout.
func computeInferFlush(writer http.ResponseWriter) func() error {
	for {
		switch response := writer.(type) {
		case interface{ FlushError() error }:
			return response.FlushError
		case http.Flusher:
			return nil
		case interface{ Unwrap() http.ResponseWriter }:
			writer = response.Unwrap()
		default:
			return nil
		}
	}
}

// Own the stream through the writer join. The host still has to flush the final HTTP chunk or end the HTTP/2
// stream after the handler returns. Arm that last write even on cancellation, or abort the response at the host.
func (self *computeInferWriter) serve(send func(*ComputeStream) error) error {
	if self.request.answered {
		return ErrComputeStreamEnded
	}
	self.request.writer.ResponseWriter = self
	stream, ok := self.request.Stream()
	if !ok {
		return ErrComputeStreamEnded
	}
	defer func() {
		stream.Close()
		if err := self.controller.SetWriteDeadline(self.bound()); err != nil {
			panic(http.ErrAbortHandler)
		}
	}()
	// The first flush runs on this goroutine before the stream starts its writer. Later flushes leave openErr alone.
	if self.openErr != nil {
		return self.openErr
	}
	return send(stream)
}

// Only the initial flush can set openErr. The stream owns every write after that flush.
type computeInferWriter struct {
	http.ResponseWriter
	controller *http.ResponseController
	flush      func() error
	request    *ComputeRequest
	opening    bool
	openErr    error
}

// The response controller can still reach the host writer for other operations.
func (self *computeInferWriter) Unwrap() http.ResponseWriter {
	return self.ResponseWriter
}

// The engine gives a canceled handler DrainEndTimeout to join the writer. Each frame gets at most that budget.
// Socket deadlines use the host clock even in a simulated engine.
func (self *computeInferWriter) bound() time.Time {
	bound := sidecar.RealClock{}.Now().Add(self.request.engine.settings.DrainEndTimeout)
	if at, ok := self.request.Ctx.Deadline(); ok && at.Before(bound) {
		return at
	}
	return bound
}

// Stream clears the host's response-wide deadline as it opens. Replace it with the opening frame's bound.
func (self *computeInferWriter) SetWriteDeadline(deadline time.Time) error {
	if err := self.request.Ctx.Err(); err != nil {
		return err
	}
	bound := self.bound()
	if deadline.IsZero() || bound.Before(deadline) {
		deadline = bound
	}
	err := self.controller.SetWriteDeadline(deadline)
	if errors.Is(err, http.ErrNotSupported) {
		return errComputeInferWriterUnsupported
	}
	return err
}

// A frame gets a fresh deadline after any idle interval. The initial refusal is an ordinary HTTP response.
func (self *computeInferWriter) Write(p []byte) (int, error) {
	if self.request.status != http.StatusOK {
		return self.ResponseWriter.Write(p)
	}
	if self.openErr != nil {
		return 0, self.openErr
	}
	if err := self.SetWriteDeadline(time.Time{}); err != nil {
		return 0, err
	}
	n, err := self.ResponseWriter.Write(p)
	if err == nil && n != len(p) {
		err = io.ErrShortWrite
	}
	return n, err
}

// Keep the same deadline across the write and its flush. Only a complete flush may enter an idle interval.
func (self *computeInferWriter) FlushError() error {
	err := self.flush()
	if err == nil {
		err = self.controller.SetWriteDeadline(time.Time{})
	}
	if errors.Is(err, http.ErrNotSupported) {
		err = errComputeInferWriterUnsupported
	}
	if self.opening {
		self.opening = false
		self.openErr = err
	}
	return err
}
