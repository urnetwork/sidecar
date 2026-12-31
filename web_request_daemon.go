//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's web mode (DESIGN-COMPUTE §22.14, §61.4; CO-291): one request of ur bash's curl in a terminal, and the bytes
// that the site answers. The daemon sends it itself, by the way out that its network's fetches have, and reads who asks from
// the peer's pid, which a caller can't set:
//
//	person   nothing of a harness runs above the caller: the request goes as it is, whatever it sends
//	agent    a harness does, as over a shell of its own: GET, HEAD and OPTIONS alone, the site's robots.txt has a say, and
//	         each run above the caller is tainted, fsynced, before the first byte is answered (§16.6), as for ur fetch
//	unknown  a caller that can't be read is refused
//	local    this computer and its network (WebIsLocalHost) are a person's to reach, by the caller's own connection, so the
//	         daemon only says whether a person asks
//
//	line     the caller's: {network, keep, request}, then the body's bytes as they go on the wire, or {network, local}
//	line     the daemon's: a refusal's code and words, or where the connection stands
//	blocks   then the answer's bytes, each block after its length in four bytes. One of no length is the last, with a line
//	         after it that says how the connection ended, so that an answer that was cut never passes for a whole one
//
// The caller's end of the session ends the request. Nothing of either is logged (I-13).

package sidecar

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sync"
	"syscall"
	"time"
)

type daemonWebCall struct {
	Network string `json:"network,omitempty"`
	// Whom the window out is kept for between requests.
	Keep    Id          `json:"keep"`
	Request *WebRequest `json:"request,omitempty"`
	// Asks whether the caller may connect to this host by itself, and nothing else. "" for a request.
	Local string `json:"local,omitempty"`
}

type daemonWebReply struct {
	// A refusal's, "" for a request that is on its way (FetchError).
	Code       string        `json:"code,omitempty"`
	Message    string        `json:"message,omitempty"`
	RetryAfter time.Duration `json:"retry_after,omitempty"`

	Remote         netip.AddrPort `json:"remote"`
	ResolvedAfter  time.Duration  `json:"resolved_after,omitempty"`
	ConnectedAfter time.Duration  `json:"connected_after,omitempty"`
	SecuredAfter   time.Duration  `json:"secured_after,omitempty"`
}

// How an answer's connection ended.
type daemonWebEnd struct {
	Error   string `json:"error,omitempty"`
	IsReset bool   `json:"reset,omitempty"`
}

type DaemonWebSettings struct {
	// A line at most: 2 MiB, past the largest request with every quote in it escaped.
	LineByteCount int64
	// A block of the answer at most: 64 KiB.
	BlockByteCount int
}

func DefaultDaemonWebSettings() *DaemonWebSettings {
	return &DaemonWebSettings{LineByteCount: 2 * 1024 * 1024, BlockByteCount: 64 * 1024}
}

// What an agent hears that would send something over a shell that isn't ur's own.
const webAgentSendText = "curl only reads for an agent here (GET, HEAD). To send this, ask your person to run the same command in a terminal of their own, or use one of their connections (`ur connections ls`)"

// What the mode acts through.
type daemonWebBackend interface {
	// Whether an agent asks, pid being the caller's.
	underHarness(ctx context.Context, pid int) bool
	// Taints, fsynced, every run above pid.
	taint(ctx context.Context, pid int) error
	exchange(ctx context.Context, request *WebRequest, keep Id, robots bool) (*WebAnswer, error)
}

type sidecarWebBackend struct {
	daemon  *Daemon
	sidecar *Sidecar
}

func (self *sidecarWebBackend) underHarness(ctx context.Context, pid int) bool {
	return self.daemon.HarnessAncestor(ctx, pid)
}

func (self *sidecarWebBackend) taint(ctx context.Context, pid int) error {
	return self.sidecar.TaintAncestorRuns(ctx, pid)
}

func (self *sidecarWebBackend) exchange(ctx context.Context, request *WebRequest, keep Id, robots bool) (*WebAnswer, error) {
	return self.sidecar.WebExchange(ctx, request, keep, robots)
}

// The web mode's handler on daemon, which ur daemon registers with RegisterMode.
func NewWebDaemonMode(daemon *Daemon) DaemonModeHandler {
	return newWebDaemonMode(DefaultDaemonWebSettings(), func(hello *DaemonHello, network string) (daemonWebBackend, error) {
		networkId, err := daemon.ResolveNetwork(hello, network)
		if err != nil {
			return nil, err
		}
		sidecar, ok := daemon.SidecarForNetwork(networkId)
		if !ok {
			return nil, errors.New("that network is not hosted here")
		}
		return &sidecarWebBackend{daemon: daemon, sidecar: sidecar}, nil
	})
}

func newWebDaemonMode(settings *DaemonWebSettings, resolve func(hello *DaemonHello, network string) (daemonWebBackend, error)) DaemonModeHandler {
	return func(ctx context.Context, hello *DaemonHello, stream io.ReadWriter) error {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		reader := bufio.NewReader(stream)
		line, err := readDaemonLine(reader, settings.LineByteCount)
		if err != nil {
			return err
		}
		call := &daemonWebCall{}
		if err := json.Unmarshal(line, call); err == nil && call.Local != "" {
			if err := answerDaemonWebLocal(ctx, hello, call, resolve); err != nil {
				return writeDaemonWebLine(stream, daemonWebRefusal(err))
			}
			return writeDaemonWebLine(stream, &daemonWebReply{})
		} else if err != nil || call.Request == nil {
			return writeDaemonWebLine(stream, daemonWebRefusal(fetchRefusal(FetchCodeUrlRefused, nil, "the request doesn't read")))
		}
		body, bodyEnd := io.Pipe()
		defer body.Close()
		go func() {
			if 0 < call.Request.BodyByteCount {
				_, err := io.CopyN(bodyEnd, reader, call.Request.BodyByteCount)
				bodyEnd.CloseWithError(err)
			} else if call.Request.BodyByteCount < 0 {
				_, err := io.Copy(bodyEnd, reader)
				bodyEnd.CloseWithError(err)
			}
			// nothing more comes of the caller but its end
			io.Copy(io.Discard, reader)
			cancel()
		}()
		if call.Request.BodyByteCount != 0 {
			call.Request.Body = body
		}
		answer, err := answerDaemonWeb(ctx, hello, call, resolve)
		if err != nil {
			return writeDaemonWebLine(stream, daemonWebRefusal(err))
		}
		defer answer.Stream.Close()
		reply := &daemonWebReply{Remote: answer.Remote, ResolvedAfter: answer.ResolvedAfter, ConnectedAfter: answer.ConnectedAfter, SecuredAfter: answer.SecuredAfter}
		if err := writeDaemonWebLine(stream, reply); err != nil {
			return err
		}
		block := make([]byte, 4+settings.BlockByteCount)
		for {
			count, readErr := answer.Stream.Read(block[4:])
			if 0 < count {
				binary.BigEndian.PutUint32(block, uint32(count))
				if _, err := stream.Write(block[:4+count]); err != nil {
					return err
				}
			}
			if readErr == nil {
				continue
			}
			end := &daemonWebEnd{IsReset: errors.Is(readErr, syscall.ECONNRESET)}
			if readErr != io.EOF {
				end.Error = readErr.Error()
			}
			if _, err := stream.Write(make([]byte, 4)); err != nil {
				return err
			}
			return writeDaemonWebLine(stream, end)
		}
	}
}

// Reads who asks: the network's backend, the caller's pid, and whether a harness is above it.
func judgeDaemonWeb(ctx context.Context, hello *DaemonHello, network string, resolve func(hello *DaemonHello, network string) (daemonWebBackend, error)) (backend daemonWebBackend, pid int, isAgent bool, err error) {
	if backend, err = resolve(hello, network); err != nil {
		return nil, 0, false, fetchRefusal(FetchCodeDenied, err, "%s", err)
	}
	if pid = int(hello.PeerPid); pid <= 0 {
		return nil, 0, false, fetchRefusal(FetchCodeDenied, nil, "this process can't be read, so nothing is asked for it. Run it in a terminal")
	}
	return backend, pid, backend.underHarness(ctx, pid), nil
}

func answerDaemonWebLocal(ctx context.Context, hello *DaemonHello, call *daemonWebCall, resolve func(hello *DaemonHello, network string) (daemonWebBackend, error)) error {
	_, _, isAgent, err := judgeDaemonWeb(ctx, hello, call.Network, resolve)
	if err == nil && (isAgent || !WebIsLocalHost(call.Local)) {
		return sidecarEgressRefusal(SidecarEgressCodeAddressRefused, nil, "not a caller's own to dial")
	}
	return err
}

// Judges who asks, and sends what they may.
func answerDaemonWeb(ctx context.Context, hello *DaemonHello, call *daemonWebCall, resolve func(hello *DaemonHello, network string) (daemonWebBackend, error)) (*WebAnswer, error) {
	backend, pid, isAgent, err := judgeDaemonWeb(ctx, hello, call.Network, resolve)
	if err != nil {
		return nil, err
	}
	if !isAgent {
		return backend.exchange(ctx, call.Request, call.Keep, false)
	}
	if call.Request.Sends() {
		return nil, fetchRefusal(FetchCodeDenied, nil, webAgentSendText)
	}
	answer, err := backend.exchange(ctx, call.Request, call.Keep, true)
	if err != nil {
		return nil, err
	}
	if err := backend.taint(ctx, pid); err != nil {
		answer.Stream.Close()
		return nil, fetchRefusal(FetchCodeDenied, err, "the answer is withheld, since it couldn't be noted that this session reads text from outside. Try again")
	}
	return answer, nil
}

// err as the caller is told it.
func daemonWebRefusal(err error) *daemonWebReply {
	reply := &daemonWebReply{Code: FetchCodeOf(err), Message: err.Error()}
	if reply.Code == "" {
		reply.Code = FetchCodeUnreachable
	}
	if refusal := (*FetchError)(nil); errors.As(err, &refusal) {
		reply.Message, reply.RetryAfter = refusal.Message, refusal.RetryAfter
	}
	return reply
}

func writeDaemonWebLine(writer io.Writer, value any) error {
	line, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = writer.Write(append(line, '\n'))
	return err
}

// The caller's half: sends request over client's session, which the answer's stream takes over, and whose end ends the
// request. A refusal is a *FetchError.
func (self *DaemonClient) WebExchange(ctx context.Context, network string, keep Id, request *WebRequest) (*WebAnswer, error) {
	settings := DefaultDaemonWebSettings()
	stream := self.Stream()
	end := sync.OnceValue(self.Close)
	stop := context.AfterFunc(ctx, func() { end() })
	fail := func(err error) (*WebAnswer, error) {
		stop()
		end()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if err := writeDaemonWebLine(stream, &daemonWebCall{Network: network, Keep: keep, Request: request}); err != nil {
		return fail(err)
	}
	sending := &daemonWebSending{}
	if request.Body != nil {
		go func() {
			if _, err := io.Copy(stream, request.Body); err != nil && sending.failed(err) {
				// what was to be sent couldn't be read, so no answer will come
				end()
			}
		}()
	}
	reader := bufio.NewReader(stream)
	line, err := readDaemonLine(reader, settings.LineByteCount)
	if err != nil {
		if sent := sending.err(); sent != nil {
			err = sent
		}
		return fail(fmt.Errorf("the daemon ended the request: %w", err))
	}
	reply := &daemonWebReply{}
	if err := json.Unmarshal(line, reply); err != nil {
		return fail(err)
	}
	if reply.Code != "" {
		return fail(&FetchError{Code: reply.Code, Message: reply.Message, RetryAfter: reply.RetryAfter})
	}
	return &WebAnswer{
		Stream: &daemonWebStream{reader: reader, settings: settings, sending: sending, end: func() error {
			stop()
			return end()
		}},
		Remote: reply.Remote, ResolvedAfter: reply.ResolvedAfter, ConnectedAfter: reply.ConnectedAfter, SecuredAfter: reply.SecuredAfter,
	}, nil
}

// Asks whether a person is the caller, who may connect to host, one of this computer or its network, by themselves. The
// session ends with it. A refusal is a *FetchError.
func (self *DaemonClient) WebMayDial(ctx context.Context, network string, host string) error {
	defer self.Close()
	defer context.AfterFunc(ctx, func() { self.Close() })()
	if err := writeDaemonWebLine(self.Stream(), &daemonWebCall{Network: network, Local: host}); err != nil {
		return err
	}
	line, err := readDaemonLine(bufio.NewReader(self.Stream()), DefaultDaemonWebSettings().LineByteCount)
	if err != nil {
		return fmt.Errorf("the daemon ended the request: %w", err)
	}
	reply := &daemonWebReply{}
	if err := json.Unmarshal(line, reply); err != nil {
		return err
	}
	if reply.Code != "" {
		return &FetchError{Code: reply.Code, Message: reply.Message, RetryAfter: reply.RetryAfter}
	}
	return nil
}

// How the sending of a body went.
type daemonWebSending struct {
	stateLock sync.Mutex
	readErr   error
}

// Notes why a body's copy ended, and answers whether that was the body's own fault.
func (self *daemonWebSending) failed(err error) bool {
	if errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, io.ErrClosedPipe) {
		// the daemon had answered, and reads no more
		return false
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.readErr = err
	return true
}

func (self *daemonWebSending) err() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.readErr
}

// An answer's bytes out of their blocks.
type daemonWebStream struct {
	reader   *bufio.Reader
	settings *DaemonWebSettings
	sending  *daemonWebSending
	end      func() error
	// Of the block that is being read.
	restByteCount int
	// How the answer ended, once it has.
	ended error
}

func (self *daemonWebStream) Read(buffer []byte) (int, error) {
	if self.ended == nil && self.restByteCount == 0 {
		self.ended = self.next()
	}
	if self.ended != nil {
		return 0, self.ended
	}
	count, err := self.reader.Read(buffer[:min(len(buffer), self.restByteCount)])
	self.restByteCount -= count
	if err != nil {
		self.ended = self.cut(err)
	}
	return count, self.ended
}

// Begins the next block, or answers how the answer ended.
func (self *daemonWebStream) next() error {
	length := make([]byte, 4)
	if _, err := io.ReadFull(self.reader, length); err != nil {
		return self.cut(err)
	}
	if self.restByteCount = int(binary.BigEndian.Uint32(length)); 0 < self.restByteCount {
		return nil
	}
	line, err := readDaemonLine(self.reader, self.settings.LineByteCount)
	if err != nil {
		return self.cut(err)
	}
	end := &daemonWebEnd{}
	if err := json.Unmarshal(line, end); err != nil {
		return self.cut(err)
	}
	switch {
	case end.IsReset:
		return syscall.ECONNRESET
	case end.Error != "":
		return errors.New(end.Error)
	}
	return io.EOF
}

// The daemon went before the answer had ended.
func (self *daemonWebStream) cut(err error) error {
	if sent := self.sending.err(); sent != nil {
		return sent
	}
	return fmt.Errorf("the daemon ended the request: %w", err)
}

func (self *daemonWebStream) Close() error {
	return self.end()
}
