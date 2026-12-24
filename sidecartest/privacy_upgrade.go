// An upgraded connection in CC1 and CC2 (§22.7): the messages that pass once a request became a WebSocket or connect's
// framed stream, cut from the connection's bytes as they go by. A client masks what it sends on a WebSocket, so a scan
// of the raw bytes would find nothing in them whatever they held.
//
// The exchange's own messages are its TransferFrames, which CC2 holds to its rule: WrapExchange takes each as the
// exchange does, from a client as it comes in and from ControlId as it goes out. Any other server's are CC1's, as its
// bodies are.
//
// The bytes pass at once and unchanged; the capture reads a copy. A connection whose bytes it cannot read, one that
// chose another protocol or a compression, is a finding: nothing in it was looked at.

package sidecartest

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/protocol"
)

// The bytes that connect's delay header puts before each message of a connection that agreed to one (DELAY.md §5).
// connect does not export it; TestPrivacyExchangeTakesEachFrameOnce runs connect's own writer against it.
const privacyDelayHeaderByteCount = 12

// The longest message that is no TransferFrame, which the platform tells a keepalive and a typed close by.
const privacyControlMessageByteCount = 16

// Takes one whole message of an upgraded connection: input is what the client sent.
type privacyUpgradeTake func(input bool, message []byte)

// A connection a handler took from its server, whose two directions the capture reads as they pass.
type privacyUpgradeConn struct {
	net.Conn
	// the head of the server's answer, once
	takeHead func(head []byte)
	// why nothing more of the connection could be looked at, once
	refuse func(reason string)

	stateLock sync.Mutex
	input     *privacyUpgradeStream
	output    *privacyUpgradeStream
	// the server's answer so far, until its head is whole
	answer   bytes.Buffer
	answered bool
	refused  bool
}

// One direction's bytes, cut into messages once the answer says how they are framed.
type privacyUpgradeStream struct {
	// Cuts the first frame off buffer: its length, 0 while more must come, and the message it completes, if it does.
	next func(buffer []byte) (byteCount int, message []byte, whole bool, returnErr error)
	// what stands before each message
	headerByteCount int
	take            func(message []byte)

	buffer []byte
	// the fragments of a WebSocket message not yet whole
	fragments []byte
}

// Takes every message that data completes.
func (self *privacyUpgradeStream) read(data []byte) error {
	self.buffer = append(self.buffer, data...)
	if self.next == nil {
		return nil
	}
	offset := 0
	for {
		byteCount, message, whole, err := self.next(self.buffer[offset:])
		if err != nil {
			return err
		}
		if byteCount == 0 {
			break
		}
		offset += byteCount
		if !whole {
			continue
		}
		if self.headerByteCount <= len(message) {
			message = message[self.headerByteCount:]
		}
		if 0 < len(message) {
			self.take(bytes.Clone(message))
		}
	}
	self.buffer = append(self.buffer[:0], self.buffer[offset:]...)
	return nil
}

// One WebSocket frame (RFC 6455 §5.2). A control frame may stand between two fragments of a message, and carries words
// of its own: a close's reason, a ping's body.
func (self *privacyUpgradeStream) nextWebSocket(buffer []byte) (byteCount int, message []byte, whole bool, returnErr error) {
	if len(buffer) < 2 {
		return 0, nil, false, nil
	}
	final, reserved, opcode := buffer[0]&0x80 != 0, buffer[0]&0x70, buffer[0]&0x0f
	masked, length, offset := buffer[1]&0x80 != 0, uint64(buffer[1]&0x7f), 2
	if reserved != 0 {
		return 0, nil, false, errors.New("a WebSocket frame uses an extension, as a compressed one does")
	}
	lengthByteCount := map[uint64]int{126: 2, 127: 8}[length]
	if len(buffer) < offset+lengthByteCount {
		return 0, nil, false, nil
	}
	switch lengthByteCount {
	case 2:
		length = uint64(binary.BigEndian.Uint16(buffer[offset:]))
	case 8:
		length = binary.BigEndian.Uint64(buffer[offset:])
	}
	offset += lengthByteCount
	mask := []byte{0, 0, 0, 0}
	if masked {
		if len(buffer) < offset+len(mask) {
			return 0, nil, false, nil
		}
		copy(mask, buffer[offset:])
		offset += len(mask)
	}
	if uint64(len(buffer)-offset) < length {
		return 0, nil, false, nil
	}
	end := offset + int(length)
	payload := bytes.Clone(buffer[offset:end])
	for index := range payload {
		payload[index] ^= mask[index%len(mask)]
	}
	if 0x8 <= opcode {
		if 0 < len(payload) {
			self.take(payload)
		}
		return end, nil, false, nil
	}
	self.fragments = append(self.fragments, payload...)
	if !final {
		return end, nil, false, nil
	}
	message, self.fragments = self.fragments, nil
	return end, message, true, nil
}

// One message of connect's framer: its length in two bytes, two bytes of the writer's own, and the message.
func (self *privacyUpgradeStream) nextFramed(buffer []byte) (byteCount int, message []byte, whole bool, returnErr error) {
	if len(buffer) < 4 {
		return 0, nil, false, nil
	}
	end := 4 + int(binary.BigEndian.Uint16(buffer))
	if len(buffer) < end {
		return 0, nil, false, nil
	}
	return end, buffer[4:end], true, nil
}

// Reads the server's answer, whose head says how both directions are framed, and answers what follows it. What the
// client sent before the answer is read then.
func (self *privacyUpgradeConn) readAnswer(data []byte) (rest []byte, returnErr error) {
	self.answer.Write(data)
	head, after, whole := bytes.Cut(self.answer.Bytes(), []byte("\r\n\r\n"))
	if !whole {
		return nil, nil
	}
	self.answered = true
	self.takeHead(bytes.Clone(head))
	response, err := http.ReadResponse(bufio.NewReader(io.MultiReader(bytes.NewReader(head), strings.NewReader("\r\n\r\n"))), nil)
	if err != nil {
		return nil, fmt.Errorf("the answer to the upgrade does not read: %w", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusSwitchingProtocols {
		return nil, fmt.Errorf("the handler took the connection over and answered %d", response.StatusCode)
	}
	for _, stream := range []*privacyUpgradeStream{self.input, self.output} {
		switch chosen := strings.ToLower(response.Header.Get("Upgrade")); chosen {
		case "websocket":
			stream.next = stream.nextWebSocket
		case connect.H1FramerProtocol:
			stream.next = stream.nextFramed
		default:
			return nil, fmt.Errorf("the connection became %q, which the capture does not read", chosen)
		}
		if response.Header.Get("Sec-WebSocket-Protocol") == connect.TransportDelayH1Subprotocol {
			stream.headerByteCount = privacyDelayHeaderByteCount
		}
	}
	return bytes.Clone(after), self.input.read(nil)
}

// Reads what passed in one direction. After the first fault nothing more of the connection can be read.
func (self *privacyUpgradeConn) pass(input bool, data []byte) {
	if len(data) == 0 {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.refused {
		return
	}
	err := func() error {
		if input {
			return self.input.read(data)
		}
		if !self.answered {
			rest, err := self.readAnswer(data)
			if err != nil || !self.answered {
				return err
			}
			data = rest
		}
		return self.output.read(data)
	}()
	if err != nil {
		self.refused = true
		self.refuse("what followed was not looked at: " + err.Error())
	}
}

func (self *privacyUpgradeConn) Read(buffer []byte) (int, error) {
	n, err := self.Conn.Read(buffer)
	self.pass(true, buffer[:n])
	return n, err
}

func (self *privacyUpgradeConn) Write(data []byte) (int, error) {
	n, err := self.Conn.Write(data)
	self.pass(false, data[:n])
	return n, err
}

// Ends the server's direction alone, as a proxy does when its upstream has.
func (self *privacyUpgradeConn) CloseWrite() error {
	if closer, ok := self.Conn.(interface{ CloseWrite() error }); ok {
		return closer.CloseWrite()
	}
	return errors.ErrUnsupported
}

// Takes writer's connection for the handler that asked for it, as the capture reads it: the answer's head is
// engineName's, and each message goes to take.
func (self *PrivacyCapture) hijack(engineName string, writer http.ResponseWriter, take privacyUpgradeTake) (net.Conn, *bufio.ReadWriter, error) {
	conn, readWriter, err := http.NewResponseController(writer).Hijack()
	if err != nil {
		return nil, nil, err
	}
	source := engineName + " connection"
	read := &privacyUpgradeConn{
		Conn: conn,
		takeHead: func(head []byte) {
			self.AddItem(&PrivacyItem{Class: PrivacyClassHandler, Name: engineName + " response head", Body: head})
		},
		refuse: func(reason string) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.ruleFindings = append(self.ruleFindings, &PrivacyFinding{
				Needle: source, NeedleKind: privacyNeedleRefused, Class: PrivacyClassHandler, Source: source, Form: reason,
			})
		},
		input:  &privacyUpgradeStream{take: func(message []byte) { take(true, message) }},
		output: &privacyUpgradeStream{take: func(message []byte) { take(false, message) }},
	}
	// what the server read past the request's head is the client's too, and stands buffered for the handler as it did
	ahead, _ := readWriter.Reader.Peek(readWriter.Reader.Buffered())
	ahead = bytes.Clone(ahead)
	read.pass(true, ahead)
	reader := bufio.NewReaderSize(io.MultiReader(bytes.NewReader(ahead), read), max(readWriter.Reader.Size(), len(ahead)))
	if _, err := reader.Peek(len(ahead)); err != nil {
		conn.Close()
		return nil, nil, err
	}
	return read, bufio.NewReadWriter(reader, bufio.NewWriterSize(read, readWriter.Writer.Size())), nil
}

// CC1 and CC2 for server's exchange: each request's head and a refusal's answer are the handler's, and once the
// connection is upgraded each TransferFrame is AddFrame's, its client the one api's token names, which the platform
// checked. A frame between two clients is taken as the exchange gets it, once, and one of ControlId's as the exchange
// sends it. A message that is no TransferFrame, the one that signs a client in and its echo, is the handler's. signedIn,
// where it is not nil, is told of each client whose request named nobody and whose message signed it in, as a page's does.
func (self *PrivacyCapture) WrapExchange(engineName string, handler http.Handler, signedIn func(byJwt *connect.ByJwt)) http.Handler {
	return self.wrapHandler(engineName, handler, func(request *http.Request) privacyUpgradeTake {
		// until a client says who it is, a client like any other: never ControlId, which has a rule of its own
		clientId, address := connect.NewId(), exchangeClientAddress(request)
		named := false
		learn := func(token string) *connect.ByJwt {
			byJwt, err := connect.ParseByJwtUnverified(token)
			if err != nil || byJwt.ClientId == (connect.Id{}) {
				return nil
			}
			clientId, named = byJwt.ClientId, true
			self.addExchangeAddress(clientId, address)
			return byJwt
		}
		if scheme, token, ok := strings.Cut(request.Header.Get("Authorization"), " "); ok && strings.EqualFold(scheme, "bearer") {
			learn(token)
		}
		handlerTake := self.takeHandlerMessage(engineName)
		return func(input bool, message []byte) {
			if len(message) <= privacyControlMessageByteCount {
				return
			}
			frame := &protocol.FilteredTransferFrame{}
			if err := proto.Unmarshal(message, frame); err != nil || frame.TransferPath == nil {
				handlerTake(input, message)
				if opened, err := connect.DecodeFrame(message); err == nil && input {
					if auth, ok := opened.(*protocol.Auth); ok {
						first := !named
						if byJwt := learn(auth.ByJwt); byJwt != nil && first && signedIn != nil {
							signedIn(byJwt)
						}
					}
				}
				return
			}
			source, destination := privacyPathId(frame.TransferPath.SourceId), privacyPathId(frame.TransferPath.DestinationId)
			stream := privacyPathId(frame.TransferPath.StreamId)
			switch {
			case input && destination == connect.ControlId && stream != (connect.Id{}):
				// a stream's frame names the stream alone, and is not the platform's to read
				self.AddFrame(clientId, stream, message)
			case input:
				self.AddFrame(clientId, destination, message)
			case source == connect.ControlId && stream == (connect.Id{}):
				self.addFrame(connect.ControlId, clientId, message, func(frame *protocol.Frame) string {
					return self.exchangeControlReason(frame, func(address netip.Addr) bool { return self.isExchangeAddress(clientId, address) })
				})
			}
		}
	})
}

// The id a path carries, zero for none.
func privacyPathId(encoded []byte) connect.Id {
	if id, err := connect.IdFromBytes(encoded); err == nil {
		return id
	}
	return connect.Id{}
}

// Each message of a server's upgraded connections as an item of CC1, beside its requests' and answers' bodies.
func (self *PrivacyCapture) takeHandlerMessage(engineName string) privacyUpgradeTake {
	return func(input bool, message []byte) {
		name := engineName + " response message"
		if input {
			name = engineName + " request message"
		}
		self.AddItem(&PrivacyItem{Class: PrivacyClassHandler, Name: name, Body: message})
	}
}
