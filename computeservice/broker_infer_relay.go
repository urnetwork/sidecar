// Relays the complete SSE frames from a TEE provider through an already open ComputeStream (§6.6). The provider's
// ciphertext is opaque. The broker owns ur_usage and the stream's writer owns its keepalives.
package computeservice

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
)

// The broker's settlement event (§6.6).
const computeInferUsageEvent = "ur_usage"

var (
	errComputeInferFrameTooLarge = errors.New("provider SSE frame exceeds its byte limit")
	errComputeInferReservedEvent = errors.New("provider SSE frame names the broker's usage event")
)

// Takes ownership of the provider's body. Its Close must run concurrently with Read and unblock it. The caller
// supplies the wire byte limit for each frame, including its delimiters, and owns the destination stream so it
// can write settlement after a clean EOF.
func relayComputeInferBody(ctx context.Context, stream *ComputeStream, body io.ReadCloser, maxFrameByteCount int) error {
	if body == nil {
		return errors.New("missing provider inference stream body")
	}
	if stream == nil || stream.request == nil {
		body.Close()
		return ErrComputeStreamEnded
	}
	if maxFrameByteCount <= 0 {
		body.Close()
		return errors.New("provider SSE frame byte limit must be positive")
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
		firstLine:         true,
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
		// Once the writer takes a frame it will acknowledge the write and flush. The body watcher can still
		// interrupt the provider while the writer owns this frame.
		if err := <-frame.result; err != nil {
			return err
		}
	}
}

// Holds at most one frame within the caller's wire bound, plus the buffered reader's bounded read-ahead.
type computeInferFrameReader struct {
	input             *bufio.Reader
	maxFrameByteCount int
	firstLine         bool
	terminalError     error
}

// Reads through the blank line, retaining every byte of the input. Inspects only the line framing and the reserved
// SSE event field. EOF partway through a frame is an error.
func (self *computeInferFrameReader) readFrame() ([]byte, error) {
	if self.terminalError != nil {
		return nil, self.terminalError
	}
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
		if len(frameBytes) == self.maxFrameByteCount {
			return nil, errComputeInferFrameTooLarge
		}
		frameBytes = append(frameBytes, nextByte)
		if nextByte != '\r' && nextByte != '\n' {
			continue
		}

		lineBytes := frameBytes[lineStart : len(frameBytes)-1]
		if self.firstLine {
			lineBytes = bytes.TrimPrefix(lineBytes, []byte("\xef\xbb\xbf"))
			self.firstLine = false
		}
		if value, ok := bytes.CutPrefix(lineBytes, []byte("event:")); ok &&
			bytes.Equal(bytes.TrimPrefix(value, []byte(" ")), []byte(computeInferUsageEvent)) {
			return nil, errComputeInferReservedEvent
		}

		if nextByte == '\r' {
			// A following LF belongs to this line ending, including at the end of a frame.
			nextBytes, err := self.input.Peek(1)
			switch {
			case err != nil:
				// A terminal read error leaves the received CR as the line ending.
				self.terminalError = err
			case nextBytes[0] == '\n':
				if len(frameBytes) == self.maxFrameByteCount {
					return nil, errComputeInferFrameTooLarge
				}
				nextByte, _ := self.input.ReadByte()
				frameBytes = append(frameBytes, nextByte)
			}
		}
		if len(lineBytes) == 0 {
			return frameBytes, nil
		}
		if self.terminalError == io.EOF {
			return nil, io.ErrUnexpectedEOF
		}
		if self.terminalError != nil {
			return nil, self.terminalError
		}
		lineStart = len(frameBytes)
	}
}
