// Relays the complete SSE frames from a TEE provider through an already open ComputeStream (§6.6). The provider's
// ciphertext is opaque. The broker owns ur_usage, ur_refused and ur_provider_status, and the stream's writer owns its
// keepalives. A buffered call's answer (QD-1832) is read whole and carried as one e2e_buffered event
// (relayComputeInferBuffered). An answer that alone says what its call used is read to its end, whoever still listens
// (relayComputeInferMetered).
package computeservice

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
)

// The broker's settlement event (§6.6), the status of a call that nothing ran for, in place of its answer, a buffered
// call's one answer event (QD-1832), and the provider's status where it failed a call that may have run (QD-1831), whose
// holds stay for the lookup: identifiers of the TEE stream's wire, which the device's client (the root's
// infer_tee_broker_client.go) reads.
const (
	computeInferUsageEvent    = "ur_usage"
	computeInferRefusedEvent  = "ur_refused"
	computeInferBufferedEvent = "e2e_buffered"
	computeInferStatusEvent   = "ur_provider_status"
)

// The relay's framing contract for a policy-pinned codec.
type computeInferSseWireFormat uint8

// Chutes' encrypted SSE uses LF-delimited frames without a leading UTF-8 BOM
// (chutes 08d79872854a664de16b32b14cd0bf947e427517, chutes/entrypoint/run.py).
const computeInferChutesSseLf computeInferSseWireFormat = 1

const computeInferSseBom = "\xef\xbb\xbf"

var (
	errComputeInferFrameTooLarge  = errors.New("provider SSE frame exceeds its byte limit")
	errComputeInferReservedEvent  = errors.New("provider SSE frame names one of the broker's events")
	errComputeInferSseFormat      = errors.New("provider SSE must use LF endings and omit the leading BOM")
	errComputeInferSseUnsupported = errors.New("unsupported provider SSE wire format")
	errComputeInferPastLimits     = errors.New("the answer goes past what the call was admitted for")
	errComputeInferUncounted      = errors.New("the answer's text came before any count")
	errComputeInferBrokenOff      = errors.New("the provider broke the answer off")
)

// Takes ownership of the provider's body. Its Close must unblock a concurrent Read. The caller supplies the pinned
// codec's wire format and a positive byte limit for a frame with its delimiters. Only a stream opened with the
// downstream write bound can accept a provider body. Clean EOF leaves the stream open for settlement.
func relayComputeInferBody(ctx context.Context, stream *ComputeStream, body io.ReadCloser, wireFormat computeInferSseWireFormat, maxFrameByteCount int) error {
	if err := computeInferRelayable(stream, body, wireFormat, maxFrameByteCount); err != nil {
		return err
	}

	requestDone := stream.request.Ctx.Done()
	streamDone := stream.Done()
	relayDone := make(chan struct{})
	bodyClosed := make(chan struct{})
	go func() {
		defer close(bodyClosed)
		select {
		case <-ctx.Done():
		case <-requestDone:
		case <-stream.closed:
		case <-streamDone:
		case <-relayDone:
		}
		body.Close()
	}()
	defer func() {
		close(relayDone)
		<-bodyClosed
	}()

	endError := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		select {
		case <-requestDone:
		case <-stream.closed:
		case <-streamDone:
		default:
			return nil
		}
		return ErrComputeStreamEnded
	}
	reader := &computeInferFrameReader{
		input:             bufio.NewReader(body),
		maxFrameByteCount: maxFrameByteCount,
		firstFrame:        true,
	}
	for {
		if err := endError(); err != nil {
			return err
		}
		frameBytes, readErr := reader.readFrame()
		if err := endError(); err != nil {
			return err
		}
		if readErr == io.EOF {
			return nil
		}
		if readErr != nil {
			return readErr
		}

		frame := &computeStreamFrame{bytes: frameBytes, result: make(chan error, 1)}
		select {
		case stream.frames <- frame:
		case <-ctx.Done():
			return ctx.Err()
		case <-requestDone:
			return ErrComputeStreamEnded
		case <-stream.closed:
			return ErrComputeStreamEnded
		case <-streamDone:
			return ErrComputeStreamEnded
		}
		// The writer owns this frame through Write and Flush. Its buffered result can receive an acknowledgment
		// after the relay returns on cancellation.
		select {
		case err := <-frame.result:
			if err != nil {
				return err
			}
		case <-ctx.Done():
			return ctx.Err()
		case <-requestDone:
			return ErrComputeStreamEnded
		case <-stream.closed:
			return ErrComputeStreamEnded
		}
	}
}

// Whether body can go through stream: an error, with body closed, where it can't.
func computeInferRelayable(stream *ComputeStream, body io.ReadCloser, wireFormat computeInferSseWireFormat, maxFrameByteCount int) error {
	if body == nil {
		return errors.New("missing provider inference stream body")
	}
	var validationError error
	switch {
	case stream == nil || stream.request == nil || stream.request.writer == nil:
		validationError = ErrComputeStreamEnded
	case wireFormat != computeInferChutesSseLf:
		validationError = errComputeInferSseUnsupported
	case maxFrameByteCount <= 0:
		validationError = errors.New("provider SSE frame byte limit must be positive")
	default:
		if _, ok := stream.request.writer.ResponseWriter.(*computeInferWriter); !ok {
			validationError = errComputeInferWriterUnsupported
		}
	}
	if validationError != nil {
		body.Close()
	}
	return validationError
}

// relayComputeInferBody for an answer whose own clear frames say what the call used: each frame goes to meter, then to
// the device while it listens. The provider runs the call to its end and is paid for it whether the device stays or
// not, so a device that leaves ends what it is sent and nothing else: the answer is read on to its EOF, for the counts
// at its end, until ctx ends, which must not be the request's own. An answer that goes past maxInput or maxOutput, or
// that no count comes before, ends there, since only a changed app can ask the instance for one: that frame is not sent
// on, and closing the body ends the provider's call. A body that fails, or ends inside a frame, while ctx lives is
// errComputeInferBrokenOff.
func relayComputeInferMetered(ctx context.Context, stream *ComputeStream, body io.ReadCloser, wireFormat computeInferSseWireFormat,
	maxFrameByteCount int, meter computeTeeMeter, maxInput uint64, maxOutput uint64) error {
	if err := computeInferRelayable(stream, body, wireFormat, maxFrameByteCount); err != nil {
		return err
	}
	defer body.Close()
	stopClose := context.AfterFunc(ctx, func() { body.Close() })
	defer stopClose()
	reader := &computeInferFrameReader{input: bufio.NewReader(body), maxFrameByteCount: maxFrameByteCount, firstFrame: true}
	listening := true
	for {
		frameBytes, err := reader.readFrame()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			for _, own := range []error{errComputeInferFrameTooLarge, errComputeInferReservedEvent, errComputeInferSseFormat, errComputeTeePending} {
				if errors.Is(err, own) {
					// this side refuses the frame, or the answer's length
					return err
				}
			}
			return fmt.Errorf("%w: %w", errComputeInferBrokenOff, err)
		}
		if err := meter.frame(frameBytes, maxInput, maxOutput); err != nil {
			return err
		}
		if listening {
			listening = stream.sendFrame(ctx, frameBytes) == nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}

// Writes one whole frame and waits until it is written: ErrComputeStreamEnded once the stream has ended.
func (self *ComputeStream) sendFrame(ctx context.Context, frameBytes []byte) error {
	frame := &computeStreamFrame{bytes: frameBytes, result: make(chan error, 1)}
	select {
	case self.frames <- frame:
	case <-ctx.Done():
		return ctx.Err()
	case <-self.closed:
		return ErrComputeStreamEnded
	case <-self.done:
		return ErrComputeStreamEnded
	}
	// the writer bounds its write and answers every frame it takes
	return <-frame.result
}

// Holds at most one frame within the caller's wire bound, plus the buffered reader's bounded read-ahead.
type computeInferFrameReader struct {
	input             *bufio.Reader
	maxFrameByteCount int
	firstFrame        bool
}

// Reads one LF-delimited frame through its blank line. Framing violations and reserved event fields stop the
// relay before it submits the frame. EOF between frames is clean.
func (self *computeInferFrameReader) readFrame() ([]byte, error) {
	firstFrame := self.firstFrame
	self.firstFrame = false
	var frameBytes []byte
	lineStart := 0
	for {
		nextByte, err := self.input.ReadByte()
		if err != nil {
			if err == io.EOF && 0 < len(frameBytes) {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
		if nextByte == '\r' {
			return nil, errComputeInferSseFormat
		}
		if len(frameBytes) == self.maxFrameByteCount {
			return nil, errComputeInferFrameTooLarge
		}
		frameBytes = append(frameBytes, nextByte)
		if firstFrame && len(frameBytes) == len(computeInferSseBom) && bytes.Equal(frameBytes, []byte(computeInferSseBom)) {
			return nil, errComputeInferSseFormat
		}
		if nextByte != '\n' {
			continue
		}

		lineBytes := frameBytes[lineStart : len(frameBytes)-1]
		if len(lineBytes) == 0 {
			return frameBytes, nil
		}
		if value, ok := bytes.CutPrefix(lineBytes, []byte("event:")); ok {
			switch string(bytes.TrimPrefix(value, []byte(" "))) {
			case computeInferUsageEvent, computeInferRefusedEvent, computeInferStatusEvent:
				return nil, errComputeInferReservedEvent
			}
		}
		lineStart = len(frameBytes)
	}
}

// A buffered call's answer (QD-1832): body, the provider's octet-stream answer bounded by the caller (computeTeeAnswer),
// read whole and carried through the already open stream as one e2e_buffered event whose data is the answer's unpadded
// base64url, unread. Takes ownership of body, whose Close must unblock a concurrent Read; it is closed when the stream,
// the request or ctx ends. An empty answer, one the bound cut, or a stream that ended sends nothing and is an error, so
// no ur_usage follows it.
func relayComputeInferBuffered(ctx context.Context, stream *ComputeStream, body io.ReadCloser) error {
	if body == nil {
		return errors.New("missing provider inference answer body")
	}
	if stream == nil || stream.request == nil || stream.request.writer == nil {
		body.Close()
		return ErrComputeStreamEnded
	}
	if _, ok := stream.request.writer.ResponseWriter.(*computeInferWriter); !ok {
		body.Close()
		return errComputeInferWriterUnsupported
	}
	read := make(chan struct{})
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		select {
		case <-ctx.Done():
		case <-stream.request.Ctx.Done():
		case <-stream.closed:
		case <-stream.Done():
		case <-read:
		}
		body.Close()
	}()
	answer, readErr := io.ReadAll(body)
	close(read)
	<-closed
	if err := ctx.Err(); err != nil {
		return err
	}
	if readErr != nil {
		return readErr
	}
	if len(answer) == 0 {
		return errors.New("provider sent an empty buffered answer")
	}
	return stream.Send(computeInferBufferedEvent, []byte(base64.RawURLEncoding.EncodeToString(answer)))
}
