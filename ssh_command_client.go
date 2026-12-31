//go:build !ios_extension && !sidecar_http && !js

// One SSH operation over the private, admitted and evidence-bound
// device session. A response loss ends this operation with no retry.
package sidecar

import (
	"bytes"
	"context"
	"io"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Streaming input is exposed only after the signed shell request.
type sshInteractive struct {
	link     *sshDeviceLink
	current  func() bool
	sendLock sync.Mutex
}

// Writes cannot change the user, route, initial size or session.
func (self *sshInteractive) write(input []byte) error {
	self.sendLock.Lock()
	defer self.sendLock.Unlock()
	if !self.current() {
		return ErrSshCommandRefused
	}
	n, err := self.link.Write(input)
	if err != nil || n != len(input) {
		return ErrSshCommandRefused
	}
	return nil
}

// Wait for the same channel to acknowledge the size. A dropped
// connection never reopens or moves the terminal.
func (self *sshInteractive) resize(size sshShellSize) error {
	self.sendLock.Lock()
	defer self.sendLock.Unlock()
	if !size.valid() || !self.current() {
		return ErrSshCommandRefused
	}
	ok, err := self.link.channel.SendRequest("window-change", true, ssh.Marshal(size))
	if err != nil || !ok || !self.current() {
		return ErrSshCommandRefused
	}
	return nil
}

// One caller owns this result. Archive no proof or secret on failure.
type sshCommandClient struct {
	matches func(*sshDeviceGrant) bool
	// those that the command shares with others, nil for a connection of its own
	shared     *sshCommandConnections
	onStart    func()
	op         sshOperation
	settings   *SshSettings
	current    func() bool
	origin     *HarnessOrigin
	onOpen     func(*sshInteractive)
	onOutput   func(stderr bool, chunk []byte) error
	outputLock sync.Mutex
	exit       uint32
	timedOut   bool
	claimed    bool
}

// Both streams must drain before acknowledging exit. Serialize
// callbacks and check the original live user before revealing bytes.
func (self *sshCommandClient) copy(stream io.Reader, stderr bool, live func() bool) error {
	var b [8192]byte
	for {
		n, err := stream.Read(b[:])
		if n > 0 {
			if !live() {
				return ErrSshCommandRefused
			}
			self.outputLock.Lock()
			writeErr := self.onOutput(stderr, b[:n])
			self.outputLock.Unlock()
			if writeErr != nil {
				return ErrSshCommandRefused
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return ErrSshCommandRefused
		}
	}
}

// Keep stdout and stderr distinct at the callback. The authenticated
// channel orders their records. The same per-stream clipping and grant
// checks apply as on an ordinary command.
func (self *sshCommandClient) copyShaped(link *sshDeviceLink, live func() bool) error {
	for {
		data, stderr, err := link.receive.next(true)
		if err == io.EOF {
			return nil
		}
		if err != nil || !live() {
			return ErrSshCommandRefused
		}
		link.received(len(data))
		if err := self.copy(bytes.NewReader(data), stderr, live); err != nil {
			return err
		}
	}
}

// A private dial is bound both to the exact peer and to the same
// authority used at the last dispatch check.
func (self *sshCommandClient) dial(ctx context.Context, target Id) context.Context {
	request := &sshCommandDial{origin: self.origin, current: self.current, user: self.op.user, target: target, connections: self.shared,
		serve: func(link *sshDeviceLink, requests <-chan *ssh.Request, binding *HarnessAttachOriginArgs, sign func(*protocol.HarnessAttachOrigin) (*bridge.Signed, error)) error {
			return self.serve(ctx, link, requests, binding, sign)
		}}
	return context.WithValue(ctx, sshCommandDialKey{}, request)
}

// Ask for the signed purpose only after the ordinary signed origin has
// been accepted. No shell, probe, generic exec or alternate user on error.
// ctx bounds the wait for a configuration this device was told of.
func (self *sshCommandClient) serve(ctx context.Context, link *sshDeviceLink, requests <-chan *ssh.Request, binding *HarnessAttachOriginArgs, sign func(*protocol.HarnessAttachOrigin) (*bridge.Signed, error)) error {
	live := func() bool {
		return ctx.Err() == nil && self.current != nil && self.current() && link.grant.verifyFollowed(ctx) == nil && link.grant.login == self.op.user
	}
	if !live() || self.matches != nil && !self.matches(link.grant) || !sshEffectSameOrigin(self.origin, binding.Origin) || self.op.operation == "shell" && self.onOpen == nil || self.op.operation != "lookup" && self.onOutput == nil {
		return ErrSshCommandRefused
	}
	raw, err := self.op.proof(self.settings, binding, sign)
	if err != nil || !live() {
		return ErrSshCommandRefused
	}
	accepted, err := link.channel.SendRequest(sshEffectRequest, true, raw)
	if err != nil || !accepted || !live() {
		return ErrSshCommandRefused
	}
	if self.op.operation == "lookup" {
		self.claimed = true
		return nil
	}
	var body []byte
	if self.op.operation == "shell" {
		body = ssh.Marshal(self.op.shell)
	} else {
		body = self.op.execBody()
	}
	defer clear(body)
	accepted, err = link.channel.SendRequest(self.op.operation, true, body)
	if !accepted || err != nil || !live() {
		return ErrSshCommandRefused
	}
	if self.onStart != nil {
		self.onStart()
	}
	drained := make(chan error, 2)
	read := func(stream io.Reader, stderr bool) {
		err := self.copy(stream, stderr, live)
		if err != nil {
			link.Close()
		}
		drained <- err
	}
	if link.receive == nil {
		go read(link, false)
		go read(link.channel.Stderr(), true)
	} else {
		// This version multiplexes both outputs on one channel. Never
		// forward an unframed extended-data packet, even on a live grant.
		go func() {
			var probe [1]byte
			if n, err := link.channel.Stderr().Read(probe[:]); n != 0 || err != io.EOF {
				_ = link.Close()
				drained <- ErrSshCommandRefused
				return
			}
			drained <- nil
		}()
		go func() {
			err := self.copyShaped(link, live)
			if err != nil {
				_ = link.Close()
			}
			drained <- err
		}()
	}
	if self.op.operation == "shell" {
		self.onOpen(&sshInteractive{link: link, current: live})
	}
	first, second := <-drained, <-drained
	if first != nil || second != nil {
		return sshCommandRefusal("its output ended early, or came once this device was no longer current")
	}
	if !live() {
		return sshCommandRefusal("this device was no longer current at the end of its output")
	}
	request, ok := <-requests
	if !ok || request == nil || !request.WantReply || request.Type != "exit-status" || !self.readExitStatus(request.Payload) {
		return sshCommandRefusal("no exit status came")
	}
	if !live() {
		return sshCommandRefusal("this device was no longer current at its exit status")
	}
	if err := request.Reply(true, nil); err != nil {
		return sshCommandRefusal("its exit status could not be answered")
	}
	return nil
}

// Retain the prefix independently for each stream. The reader keeps
// draining once full so the server can close without losing exit status.
type sshExecOutput struct {
	stdout    bytes.Buffer
	stderr    bytes.Buffer
	limit     int
	truncated bool
	progress  func()
}

// Progress conveys activity only, never unreviewed output.
func (self *sshExecOutput) append(stderr bool, chunk []byte) error {
	if self.limit <= 0 {
		return ErrSshCommandRefused
	}
	out := &self.stdout
	if stderr {
		out = &self.stderr
	}
	n := min(len(chunk), self.limit-out.Len())
	if n < len(chunk) {
		self.truncated = true
	}
	out.Write(chunk[:n])
	if self.progress != nil {
		self.progress()
	}
	return nil
}
