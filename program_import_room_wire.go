//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// What an import's owner and its enclave say to each other (§43.7 to §43.11): one data-class stream for each call,
// opened by the person's own device to the enclave's daemon, never by the enclave and never to the container. The
// stream runs under both sides' verified Hello and its post-quantum session, so a frame here needs no seal of its own.
//
//	frame     one byte of kind, four of length, then that many bytes
//	call      the first frame: the operation, the enclave and incarnation it is for, and its arguments, JSON
//	body      a part of a call's or an answer's bytes, and an empty end after the last
//	alive     sent while an operation runs or a link waits, so each end learns that the other is gone
//	answer    the operation's result, JSON, or failure: a code of programImportRoomErrors. No text of the container's
//	          crosses in either, since a pack writes what it likes to its own output
//	ask       on a runtime link alone, the enclave's question to the owner (program_import_room_link.go)
//
// A side that reads a kind it does not know at that point ends the stream.
package sidecar

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
)

// The stream target of an import's room. The daemon listens for it, outside the container.
const programImportRoomTarget = "ur/enclave/import"

// Why a room refused, in the product's own words.
var (
	// The pack's approved setup ran and failed, or passed its time.
	ErrProgramImportSetupFailed = errors.New("the pack's setup did not finish")
	// The harness's own installer, or `ur install`, failed in the container.
	ErrProgramImportInstallFailed = errors.New("the pack could not be placed in its harness")
	// The installed import packs to more than a snapshot may hold.
	ErrProgramImportSnapshotSize = errors.New("the installed import is too large to keep")
	// The sealed snapshot could not be read, or is not the one that was installed.
	ErrProgramImportSnapshot = errors.New("the import's snapshot could not be read back whole")
	// A link among the files a seal covers leads where none can.
	ErrProgramImportLink = errors.New("a link among the import's settings leads to a folder that no seal can cover")
	// This release's enclave cannot run the harness the import is set to.
	ErrProgramImportNoDriver = errors.New("this enclave's release cannot run an import's harness")
	// The package of Claude Code or Codex could not be fetched whole, or is not the one the release pins.
	ErrProgramImportPackage = errors.New("the import's harness could not be downloaded and checked")
)

// The kinds of frame.
const (
	programImportFrameCall    = byte(1)
	programImportFrameBody    = byte(2)
	programImportFrameEnd     = byte(3)
	programImportFrameAlive   = byte(4)
	programImportFrameAnswer  = byte(5)
	programImportFrameFailure = byte(6)
	programImportFrameAsk     = byte(7)
	programImportFrameReply   = byte(8)
	programImportFrameWaiting = byte(9)
	programImportFrameCancel  = byte(10)
)

// The operations a room serves.
const (
	programImportOpAddresses     = "addresses"
	programImportOpArchive       = "archive"
	programImportOpResource      = "resource"
	programImportOpSetup         = "setup"
	programImportOpInstall       = "install"
	programImportOpConfiguration = "configuration"
	programImportOpSnapshot      = "snapshot"
	programImportOpRestore       = "restore"
	programImportOpObserve       = "observe"
	programImportOpRuntime       = "runtime"
)

// The first frame of a stream.
type programImportRoomCall struct {
	Op          string          `json:"op"`
	EnclaveId   Id              `json:"enclave_id"`
	Incarnation uint64          `json:"incarnation"`
	Args        json.RawMessage `json:"args,omitempty"`
}

// Why an operation failed, and what the setup's network log had when it did.
type programImportRoomFailure struct {
	Code  string               `json:"code"`
	Usage []ProgramImportUsage `json:"usage,omitempty"`
}

// Every code a failure may carry, in the order an error is matched against them. A reason is a code of a later release,
// which goes only to a side that says it knows it (programImportCheckArgs): any other gets the next code that matches.
func programImportRoomErrors() []struct {
	code   string
	err    error
	reason bool
} {
	return []struct {
		code   string
		err    error
		reason bool
	}{
		{code: "package", err: ErrProgramImportPackage},
		{code: "setup_failed", err: ErrProgramImportSetupFailed},
		{code: "install_failed", err: ErrProgramImportInstallFailed},
		{code: "snapshot_size", err: ErrProgramImportSnapshotSize},
		{code: "snapshot", err: ErrProgramImportSnapshot},
		{code: "link", err: ErrProgramImportLink},
		{code: "no_driver", err: ErrProgramImportNoDriver},
		{code: "held", err: ErrProgramImportHeld},
		{code: "budget_held", err: ErrProgramImportBudgetHeld, reason: true},
		{code: "budget_other", err: ErrProgramImportBudgetOther, reason: true},
		{code: "budget", err: ErrProgramImportBudget},
		{code: "tree", err: ErrProgramImportTree},
		{code: "changed", err: ErrProgramImportChanged},
		{code: "timeout", err: context.DeadlineExceeded},
		{code: "unavailable", err: ErrProgramImportUnavailable},
	}
}

// The code err goes under, a reason only where the other side knows them. An error with none says only that the room could
// not.
func programImportRoomCode(err error, reasons bool) string {
	for _, known := range programImportRoomErrors() {
		if errors.Is(err, known.err) && (reasons || !known.reason) {
			return known.code
		}
	}
	return "unavailable"
}

// The error a code stands for.
func programImportRoomError(code string) error {
	for _, known := range programImportRoomErrors() {
		if known.code == code {
			return known.err
		}
	}
	return ErrProgramImportUnavailable
}

// One end of a room's stream. One reader at a time; any number may write.
type programImportRoomLink struct {
	conn      net.Conn
	settings  ProgramImportWireSettings
	writeLock sync.Mutex
	// What is left of a body being read, and whether its end came.
	part  []byte
	ended bool
}

// A link over conn, whose frames are held to settings.
func newProgramImportRoomLink(conn net.Conn, settings *ProgramImportWireSettings) *programImportRoomLink {
	return &programImportRoomLink{conn: conn, settings: *settings}
}

// Writes one frame whole, or ends the link.
func (self *programImportRoomLink) send(kind byte, payload []byte) error {
	if self.settings.MessageMaxByteCount < len(payload) {
		return ErrProgramImportUnavailable
	}
	frame := make([]byte, 5, 5+len(payload))
	frame[0] = kind
	binary.BigEndian.PutUint32(frame[1:], uint32(len(payload)))
	frame = append(frame, payload...)
	self.writeLock.Lock()
	defer self.writeLock.Unlock()
	self.conn.SetWriteDeadline(RealClock{}.Now().Add(self.settings.SilenceTimeout))
	if _, err := self.conn.Write(frame); err != nil {
		self.conn.Close()
		return err
	}
	return nil
}

// Writes one message as JSON.
func (self *programImportRoomLink) sendJson(kind byte, message any) error {
	payload, err := json.Marshal(message)
	if err != nil {
		return err
	}
	return self.send(kind, payload)
}

// Reads the next frame, passing over the other side's signs of life.
func (self *programImportRoomLink) receive() (byte, []byte, error) {
	for {
		self.conn.SetReadDeadline(RealClock{}.Now().Add(self.settings.SilenceTimeout))
		var head [5]byte
		if _, err := io.ReadFull(self.conn, head[:]); err != nil {
			return 0, nil, err
		}
		size := binary.BigEndian.Uint32(head[1:])
		if uint64(self.settings.MessageMaxByteCount) < uint64(size) {
			return 0, nil, ErrProgramImportUnavailable
		}
		payload := make([]byte, size)
		if _, err := io.ReadFull(self.conn, payload); err != nil {
			return 0, nil, err
		}
		if head[0] != programImportFrameAlive {
			return head[0], payload, nil
		}
	}
}

// Writes body's bytes and their end.
func (self *programImportRoomLink) sendBody(body io.Reader) error {
	part := make([]byte, self.settings.PartByteCount)
	for body != nil {
		n, err := io.ReadFull(body, part)
		if 0 < n {
			if err := self.send(programImportFrameBody, part[:n]); err != nil {
				return err
			}
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			break
		}
		if err != nil {
			return err
		}
	}
	return self.send(programImportFrameEnd, nil)
}

// Passes over what the other side still sends, until it has read this side's refusal and closed, or for SilenceTimeout: a
// stream closed over unread bytes may lose the refusal.
func (self *programImportRoomLink) drain() {
	self.conn.SetReadDeadline(RealClock{}.Now().Add(self.settings.SilenceTimeout))
	io.Copy(io.Discard, self.conn)
}

// Reads the body the other side sends, to its end. See io.Reader.
func (self *programImportRoomLink) Read(p []byte) (int, error) {
	for len(self.part) == 0 {
		if self.ended {
			return 0, io.EOF
		}
		kind, payload, err := self.receive()
		if err != nil {
			return 0, err
		}
		switch kind {
		case programImportFrameBody:
			self.part = payload
		case programImportFrameEnd:
			self.ended = true
		case programImportFrameFailure:
			return 0, self.failure(payload)
		default:
			return 0, ErrProgramImportUnavailable
		}
	}
	n := copy(p, self.part)
	self.part = self.part[n:]
	return n, nil
}

// A failure of the other side's, with what it says of the setup's network.
type programImportRoomRefusal struct {
	err   error
	usage []ProgramImportUsage
}

// The failure's own words.
func (self *programImportRoomRefusal) Error() string { return self.err.Error() }

// The failure as this side's own error.
func (self *programImportRoomRefusal) Unwrap() error { return self.err }

// The refusal a failure frame carries.
func (self *programImportRoomLink) failure(payload []byte) error {
	failure := programImportRoomFailure{}
	if err := programImportRoomDecode(payload, &failure); err != nil {
		return err
	}
	return &programImportRoomRefusal{err: programImportRoomError(failure.Code), usage: failure.Usage}
}

// Reads one JSON message whole, and refuses a field it does not know.
func programImportRoomDecode(payload []byte, message any) error {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(message); err != nil {
		return fmt.Errorf("%w: a message of the import's room", ErrProgramImportUnavailable)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return ErrProgramImportUnavailable
	}
	return nil
}

// Says every AliveInterval that this side is there, until the answered function is called.
func (self *programImportRoomLink) alive() func() {
	done, ended := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		for {
			select {
			case <-(RealClock{}).After(self.settings.AliveInterval):
				if self.send(programImportFrameAlive, nil) != nil {
					return
				}
			case <-done:
				return
			}
		}
	}()
	return sync.OnceFunc(func() {
		close(done)
		<-ended
	})
}

// One call as its opener makes it: args and body go out, the answer's body goes to reply, up to limit, and its result
// to result. Ending ctx ends the stream, which stops the operation in the room.
func (self *programImportRoomLink) call(ctx context.Context, target EnclaveLifecycleTarget, op string, args any, body io.Reader, reply io.Writer, limit int64, result any) error {
	defer self.conn.Close()
	stop := context.AfterFunc(ctx, func() { self.conn.Close() })
	defer stop()
	sent, sendErr := make(chan struct{}), error(nil)
	ended := func(err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var refusal *programImportRoomRefusal
		if errors.As(err, &refusal) || errors.Is(err, ErrProgramImportSnapshotSize) {
			return err
		}
		return fmt.Errorf("%w: %w", ErrProgramImportUnavailable, err)
	}
	raw, err := json.Marshal(args)
	if err != nil {
		return err
	}
	if err := self.sendJson(programImportFrameCall, &programImportRoomCall{Op: op, EnclaveId: target.EnclaveId, Incarnation: target.Incarnation, Args: raw}); err != nil {
		return ended(err)
	}
	stopAlive := self.alive()
	defer stopAlive()
	// a room may refuse before it has read the body, so its answer is read while the body goes out
	go func() {
		defer close(sent)
		if sendErr = self.sendBody(body); sendErr != nil {
			self.conn.Close()
		}
	}()
	// nothing reads body once this has returned
	defer func() {
		self.conn.Close()
		<-sent
	}()
	if reply == nil {
		reply, limit = io.Discard, 0
	}
	n, err := io.Copy(reply, io.LimitReader(self, limit+1))
	if err != nil {
		if errors.As(err, new(*programImportRoomRefusal)) {
			return ended(err)
		}
		self.conn.Close()
		<-sent
		return ended(errors.Join(err, sendErr))
	}
	if limit < n {
		return ErrProgramImportSnapshotSize
	}
	kind, payload, err := self.receive()
	switch {
	case err != nil:
		return ended(err)
	case kind == programImportFrameFailure:
		return ended(self.failure(payload))
	case kind != programImportFrameAnswer:
		return ErrProgramImportUnavailable
	case result == nil:
		return ctx.Err()
	}
	return errors.Join(programImportRoomDecode(payload, result), ctx.Err())
}
