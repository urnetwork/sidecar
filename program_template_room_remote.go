//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// An installation that one of the person's devices opens in their agents' enclave: one stream over the connection that
// admitted the enclave, on which the device asks and the enclave answers in turn. The stream's end closes the
// installation, and a later one finds what was delivered by its receipt.
package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

const templateRoomTarget = "ur/enclave/templates"

const (
	// the most one request or answer may hold, without a tool's bytes
	templateRoomMessageByteCount = 64 << 20
	// how long one device may keep the enclave's one checkout
	templateRoomInstallTimeout = 2 * time.Hour
)

const (
	templateRoomCallCurrent = "current"
	templateRoomCallTool    = "tool"
	templateRoomCallReceipt = "receipt"
	templateRoomCallPrepare = "prepare"
	templateRoomCallCheck   = "check"
	templateRoomCallChanges = "changes"
	templateRoomCallCommit  = "commit"
)

// A device's request. The first one of a stream opens the installation and names no call.
type templateRoomRequest struct {
	Open     *ProgramTemplateCheckout `json:"open,omitempty"`
	Call     string                   `json:"call,omitempty"`
	Tool     string                   `json:"tool,omitempty"`
	Version  string                   `json:"version,omitempty"`
	Check    *ProgramTemplateCheck    `json:"check,omitempty"`
	Pin      ProgramSha256            `json:"pin"`
	Env      map[string]string        `json:"env,omitempty"`
	Delivery *ProgramTemplateDelivery `json:"delivery,omitempty"`
	// Prepare's files, or Delivery's, which leaves its own empty
	Files map[string][]byte `json:"files,omitempty"`
}

// The room's answer to one call.
type templateRoomAnswer struct {
	// a word of templateRoomErrors, "" where the call was done
	Error  string                 `json:"error,omitempty"`
	Result *ProgramTemplateResult `json:"result,omitempty"`
	Files  map[string][]byte      `json:"files,omitempty"`
	Output []byte                 `json:"output,omitempty"`
	Exit   int                    `json:"exit,omitempty"`
	Pin    ProgramSha256          `json:"pin"`
	// a tool's bytes, which follow the answer
	ByteCount int64 `json:"byte_count,omitempty"`
}

// Files cross as bytes: JSON's strings would change one that isn't UTF-8.
func templateRoomFiles(files map[string]string) map[string][]byte {
	if files == nil {
		return nil
	}
	bytesOf := map[string][]byte{}
	for name, text := range files {
		bytesOf[name] = []byte(text)
	}
	return bytesOf
}

// The files' contents as texts.
func templateRoomTexts(files map[string][]byte) map[string]string {
	texts := map[string]string{}
	for name, content := range files {
		texts[name] = string(content)
	}
	return texts
}

// Writes one message, its length first.
func writeTemplateRoomMessage(stream io.Writer, message any) error {
	raw, err := json.Marshal(message)
	if err != nil {
		return err
	}
	if len(raw) > templateRoomMessageByteCount {
		return ErrProgramInvalid
	}
	_, err = stream.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(raw))), raw...))
	return err
}

// Reads one message, refusing a length above the limit.
func readTemplateRoomMessage(stream io.Reader, message any) error {
	var size [4]byte
	if _, err := io.ReadFull(stream, size[:]); err != nil {
		return err
	}
	count := binary.BigEndian.Uint32(size[:])
	if count > templateRoomMessageByteCount {
		return ErrProgramInvalid
	}
	// grows as the bytes come, so that a length alone takes no memory
	raw := &bytes.Buffer{}
	if n, err := io.Copy(raw, io.LimitReader(stream, int64(count))); err != nil || n != int64(count) {
		return cmp.Or(err, io.ErrUnexpectedEOF)
	}
	return strictProgramJson(raw.Bytes(), message)
}

// Reads one JSON value whole, with no field that value doesn't have and nothing after it.
func strictProgramJson(raw []byte, value any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return ErrProgramInvalid
	}
	return nil
}

// Accepts a stream from one of the person's own devices alone.
func (self *templateRoom) accept(ctx context.Context, incoming *StreamIncoming) error {
	if incoming == nil || incoming.Edge || incoming.Target != templateRoomTarget || len(incoming.Ticket) != 0 || len(incoming.Metadata) != 0 ||
		incoming.Peer == nil || incoming.Peer.Restricted || incoming.Peer.Admission == nil || incoming.Peer.SidecarId == (Id{}) ||
		self.ctx.Err() != nil || !self.permits(incoming.Peer.SidecarId) {
		return ErrProgramTemplateUnavailable
	}
	go self.serve(incoming.Stream, incoming.Peer.SidecarId)
	return nil
}

// Answers one device's installation until the stream, the time or the service ends.
func (self *templateRoom) serve(stream net.Conn, peer Id) {
	ctx, cancel := context.WithTimeout(self.ctx, templateRoomInstallTimeout)
	defer cancel()
	defer stream.Close()
	stop := context.AfterFunc(ctx, func() { stream.Close() })
	defer stop()
	request := &templateRoomRequest{}
	if err := readTemplateRoomMessage(stream, request); err != nil || request.Open == nil || request.Call != "" {
		return
	}
	var install *templateRoomInstall
	err := ErrProgramStandingNotCovered
	if request.Open.Owner.DeviceId == peer {
		install, err = self.install(ctx, *request.Open)
	}
	if err != nil {
		writeTemplateRoomMessage(stream, &templateRoomAnswer{Error: templateRoomWord(err)})
		return
	}
	defer install.Close()
	if writeTemplateRoomMessage(stream, &templateRoomAnswer{}) != nil {
		return
	}
	serveTemplateInstall(ctx, stream, install, *request.Open, func() bool { return self.permits(peer) })
}

// Answers the calls on an open installation, one at a time, while the device is permitted.
func serveTemplateInstall(ctx context.Context, stream net.Conn, install ProgramTemplateInstaller, target ProgramTemplateCheckout, permitted func() bool) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// read beside the work, so that a device that goes away ends it
	requests := make(chan *templateRoomRequest)
	go func() {
		defer cancel()
		for {
			request := &templateRoomRequest{}
			if readTemplateRoomMessage(stream, request) != nil {
				return
			}
			select {
			case requests <- request:
			case <-ctx.Done():
				return
			}
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case request := <-requests:
			if !permitted() || answerTemplateInstall(ctx, stream, install, target, request) != nil {
				return
			}
		}
	}
}

// Does one call and writes its answer. An error is the stream's: a refusal goes to the device in its answer.
func answerTemplateInstall(ctx context.Context, stream io.Writer, install ProgramTemplateInstaller, target ProgramTemplateCheckout, request *templateRoomRequest) error {
	answer := &templateRoomAnswer{}
	var err error
	switch request.Call {
	case templateRoomCallCurrent:
		err = install.Current(ctx, target)
	case templateRoomCallTool:
		return answerTemplateTool(ctx, stream, install, request)
	case templateRoomCallReceipt:
		answer.Result, err = install.Receipt(ctx)
	case templateRoomCallPrepare:
		err = install.Prepare(ctx, templateRoomTexts(request.Files))
	case templateRoomCallCheck:
		if request.Check == nil {
			err = ErrProgramInvalid
			break
		}
		answer.Output, answer.Exit, err = install.Check(ctx, *request.Check, request.Pin, request.Env)
	case templateRoomCallChanges:
		var changes map[string]string
		changes, err = install.Changes(ctx)
		answer.Files = templateRoomFiles(changes)
	case templateRoomCallCommit:
		if request.Delivery == nil {
			err = ErrProgramInvalid
			break
		}
		delivery := *request.Delivery
		delivery.Files = templateRoomTexts(request.Files)
		err = install.Commit(ctx, target, &delivery)
	default:
		err = ErrProgramInvalid
	}
	if err != nil {
		answer = &templateRoomAnswer{Error: templateRoomWord(err)}
	}
	return writeTemplateRoomMessage(stream, answer)
}

// Answers a call for a tool with its hash, and then its bytes.
func answerTemplateTool(ctx context.Context, stream io.Writer, install ProgramTemplateInstaller, request *templateRoomRequest) error {
	source, pin, err := install.Tool(ctx, request.Tool, request.Version)
	if err != nil {
		return writeTemplateRoomMessage(stream, &templateRoomAnswer{Error: templateRoomWord(err)})
	}
	defer source.Close()
	byteCount := int64(0)
	err = ErrProgramTemplateUnavailable
	if file, ok := source.(io.Seeker); ok {
		if byteCount, err = file.Seek(0, io.SeekEnd); err == nil {
			_, err = file.Seek(0, io.SeekStart)
		}
	}
	if err != nil {
		return writeTemplateRoomMessage(stream, &templateRoomAnswer{Error: templateRoomWord(err)})
	}
	if err := writeTemplateRoomMessage(stream, &templateRoomAnswer{Pin: pin, ByteCount: byteCount}); err != nil {
		return err
	}
	_, err = io.CopyN(stream, source, byteCount)
	return err
}

// The device's end of an installation. Its calls come one at a time; one that is cut off ends the stream.
type templateRoomRemote struct {
	stream net.Conn
	target ProgramTemplateCheckout
}

var _ ProgramTemplateInstaller = (*templateRoomRemote)(nil)

// Opens the installation in the room of the enclave that the runner names.
func (self *templateRoomProvider) openRemoteTemplateInstall(ctx context.Context, target ProgramTemplateCheckout, runner *templateRunner) (ProgramTemplateInstaller, error) {
	link, clientId, err := self.peer(ctx, runner.target)
	if err != nil {
		return nil, err
	}
	stream, err := link.OpenStream(ctx, clientId, &StreamOpenRequest{Target: templateRoomTarget})
	if err != nil {
		return nil, err
	}
	if peer, ok := stream.Peer(); !ok || peer == nil || peer.Restricted || peer.Admission == nil || peer.SidecarId != runner.target.SidecarId {
		stream.Close()
		return nil, ErrProgramTemplateUnavailable
	}
	return openTemplateRoomRemote(ctx, stream, target)
}

// Opens target over stream, which the answer owns.
func openTemplateRoomRemote(ctx context.Context, stream net.Conn, target ProgramTemplateCheckout) (*templateRoomRemote, error) {
	remote := &templateRoomRemote{stream: stream, target: target}
	if _, err := remote.call(ctx, &templateRoomRequest{Open: &target}); err != nil {
		stream.Close()
		return nil, err
	}
	return remote, nil
}

// Sends one call and waits for its answer. The stream closes when ctx ends first.
func (self *templateRoomRemote) call(ctx context.Context, request *templateRoomRequest) (*templateRoomAnswer, error) {
	stop := context.AfterFunc(ctx, func() { self.stream.Close() })
	defer stop()
	answer := &templateRoomAnswer{}
	err := writeTemplateRoomMessage(self.stream, request)
	if err == nil {
		err = readTemplateRoomMessage(self.stream, answer)
	}
	if err != nil {
		self.stream.Close()
		return nil, cmp.Or(ctx.Err(), ErrProgramTemplateUnavailable)
	}
	if answer.Error != "" {
		return nil, templateRoomError(answer.Error)
	}
	return answer, nil
}

// See ProgramTemplateInstaller.
func (self *templateRoomRemote) Current(ctx context.Context, target ProgramTemplateCheckout) error {
	if target != self.target {
		return ErrProgramStandingNotCovered
	}
	_, err := self.call(ctx, &templateRoomRequest{Call: templateRoomCallCurrent})
	return err
}

// The tool's bytes come behind the answer, so the reader is closed before the next call.
func (self *templateRoomRemote) Tool(ctx context.Context, tool string, version string) (io.ReadCloser, ProgramSha256, error) {
	answer, err := self.call(ctx, &templateRoomRequest{Call: templateRoomCallTool, Tool: tool, Version: version})
	if err != nil {
		return nil, ProgramSha256{}, err
	}
	reader := &templateRoomToolReader{content: io.LimitReader(self.stream, answer.ByteCount)}
	reader.stop = context.AfterFunc(ctx, func() { self.stream.Close() })
	reader.once = sync.OnceValue(func() error {
		defer reader.stop()
		_, err := io.Copy(io.Discard, reader.content)
		return err
	})
	return reader, answer.Pin, nil
}

// A tool's bytes as they come from the room.
type templateRoomToolReader struct {
	content io.Reader
	stop    func() bool
	once    func() error
}

// See io.Reader.
func (self *templateRoomToolReader) Read(data []byte) (int, error) { return self.content.Read(data) }

// Reads past what the caller left.
func (self *templateRoomToolReader) Close() error { return self.once() }

// See ProgramTemplateInstaller.
func (self *templateRoomRemote) Receipt(ctx context.Context) (*ProgramTemplateResult, error) {
	answer, err := self.call(ctx, &templateRoomRequest{Call: templateRoomCallReceipt})
	if err != nil {
		return nil, err
	}
	return answer.Result, nil
}

// See ProgramTemplateInstaller.
func (self *templateRoomRemote) Prepare(ctx context.Context, files map[string]string) error {
	_, err := self.call(ctx, &templateRoomRequest{Call: templateRoomCallPrepare, Files: templateRoomFiles(files)})
	return err
}

// See ProgramTemplateInstaller.
func (self *templateRoomRemote) Check(ctx context.Context, check ProgramTemplateCheck, pin ProgramSha256, env map[string]string) ([]byte, int, error) {
	answer, err := self.call(ctx, &templateRoomRequest{Call: templateRoomCallCheck, Check: &check, Pin: pin, Env: env})
	if err != nil {
		return nil, 0, err
	}
	return answer.Output, answer.Exit, nil
}

// See ProgramTemplateInstaller.
func (self *templateRoomRemote) Changes(ctx context.Context) (map[string]string, error) {
	answer, err := self.call(ctx, &templateRoomRequest{Call: templateRoomCallChanges})
	if err != nil {
		return nil, err
	}
	return templateRoomTexts(answer.Files), nil
}

// See ProgramTemplateInstaller.
func (self *templateRoomRemote) Commit(ctx context.Context, target ProgramTemplateCheckout, delivery *ProgramTemplateDelivery) error {
	if target != self.target || delivery == nil {
		return ErrProgramStandingNotCovered
	}
	bare := *delivery
	bare.Files = nil
	_, err := self.call(ctx, &templateRoomRequest{Call: templateRoomCallCommit, Delivery: &bare, Files: templateRoomFiles(delivery.Files)})
	return err
}

// See io.Closer.
func (self *templateRoomRemote) Close() error { return self.stream.Close() }

// Serves the person's templates beside the agents of the enclave that this device is, until ctx or the answer ends it.
// An enclave that can't leaves templates unavailable, and its agents work on.
func (self *Sidecar) startTemplateRoom(ctx context.Context, container HarnessContainer, enclaveId Id, sidecarId Id, current func(context.Context) error) (stop func()) {
	dispatcher := self.runningSubprotocol()
	if dispatcher == nil {
		return func() {}
	}
	room, err := openTemplateRoom(ctx, templateRoomArgs{device: self, container: container, enclaveId: enclaveId, current: current,
		permits: func(peer Id) bool {
			state, installed, err := self.computePolicySnapshot()
			return err == nil && installed.self.Id == sidecarId && dispatcher == self.runningSubprotocol() &&
				modelEnclavePair(state, peer, sidecarId, self.clock.Now())
		}})
	if err != nil {
		return func() {}
	}
	remove, err := dispatcher.Listen(templateRoomTarget, room.accept)
	if err != nil {
		room.close()
		return func() {}
	}
	return func() {
		remove()
		room.close()
	}
}
