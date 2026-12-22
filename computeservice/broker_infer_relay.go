// Relays the complete SSE frames from a TEE provider through an already open ComputeStream (§6.6). The provider's
// ciphertext is opaque. The broker owns ur_usage and ur_provider_status, and the stream's writer owns its keepalives. A
// buffered call's answer (QD-1832) is read whole and carried as one e2e_buffered event (relayComputeInferBuffered).
package computeservice

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
)

// The broker's settlement event (§6.6), a buffered call's one answer event (QD-1832), and the provider's status where it
// refused the call (QD-1831: a 429 moves the device to its run's second instance): identifiers of the TEE stream's wire,
// which the device's client (the root's infer_tee_broker_client.go) reads.
const (
	computeInferUsageEvent    = "ur_usage"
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
	errComputeInferReservedEvent  = errors.New("provider SSE frame names an event of the broker's")
	errComputeInferSseFormat      = errors.New("provider SSE must use LF endings and omit the leading BOM")
	errComputeInferSseUnsupported = errors.New("unsupported provider SSE wire format")
)

// Takes ownership of the provider's body. Its Close must unblock a concurrent Read. The caller supplies the pinned
// codec's wire format and a positive byte limit for a frame with its delimiters. Only a stream opened with the
// downstream write bound can accept a provider body. Clean EOF leaves the stream open for settlement.
func relayComputeInferBody(ctx context.Context, stream *ComputeStream, body io.ReadCloser, wireFormat computeInferSseWireFormat, maxFrameByteCount int) error {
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
		return validationError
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
			case computeInferUsageEvent, computeInferStatusEvent:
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
