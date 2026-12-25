package wire

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
)

// A message is the length of its head in four little-endian bytes, the head as JSON, and its content, which goes to the
// end of the sender's direction. Each call has a stream of its own: the file writes a RequestHead and ends its direction,
// the host an AnswerHead and ends the stream. A stream that goes on, as a listener or a watch, carries heads alone.

// The most bytes of a head.
const HeadByteCount = 8 * 1024 * 1024

var ErrHead = errors.New("the message's head doesn't read")

type RequestHead struct {
	// the call's name in its area, as "read" for ur.evs
	Call string          `json:"call"`
	Args json.RawMessage `json:"args,omitempty"`
}

type AnswerHead struct {
	Code   Code            `json:"code"`
	Result json.RawMessage `json:"result,omitempty"`
	// of an error: the app's own words, and of CodeCannotListen the person's devices that can
	Message string   `json:"message,omitempty"`
	Devices []string `json:"devices,omitempty"`
}

// Writes a head and the start of what follows it.
func WriteMessage(writer io.Writer, head any, content []byte) error {
	headBytes, err := json.Marshal(head)
	if err != nil {
		return err
	}
	if HeadByteCount < len(headBytes) {
		return ErrHead
	}
	message := make([]byte, 0, 4+len(headBytes)+len(content))
	message = binary.LittleEndian.AppendUint32(message, uint32(len(headBytes)))
	message = append(message, headBytes...)
	_, err = writer.Write(append(message, content...))
	return err
}

// Reads a head's JSON and nothing after it. io.EOF says that there is none, and ErrHead one that is too long or cut off.
func ReadHeadBytes(reader io.Reader) ([]byte, error) {
	lengthBytes := make([]byte, 4)
	if _, err := io.ReadFull(reader, lengthBytes); errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, ErrHead
	} else if err != nil {
		return nil, err
	}
	byteCount := binary.LittleEndian.Uint32(lengthBytes)
	if HeadByteCount < byteCount {
		return nil, ErrHead
	}
	headBytes := make([]byte, byteCount)
	if _, err := io.ReadFull(reader, headBytes); errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, ErrHead
	} else if err != nil {
		return nil, err
	}
	return headBytes, nil
}

// Reads a head into head, passing over what it doesn't know.
func ReadHead(reader io.Reader, head any) error {
	headBytes, err := ReadHeadBytes(reader)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(headBytes, head); err != nil {
		return errors.Join(ErrHead, err)
	}
	return nil
}
