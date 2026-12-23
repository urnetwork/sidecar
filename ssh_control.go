//go:build !ios_extension && !sidecar_http && !js

// A native UI can review and confirm one exact command or shell. Its
// views and their output exist only on that authenticated connection.
package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

// Hold at most one review. An unmatched reference never falls back
// to the latest selection or to a management grant.
type sshPersonTerminals struct {
	control  *HarnessRemoteControl
	lock     sync.Mutex
	pending  *sshPersonReview
	sessions map[string]*sshPersonSession
}

// Review fixes the authority and the single dispatch together. Only
// resolveSshCommand can create the production implementation.
type sshReviewedRoute interface {
	current(context.Context) bool
	invoke(context.Context, *sshCommandClient) error
}

// All authority stays here. A caller gets a detached copy of the
// human-readable fields only.
type sshPersonReview struct {
	review  SshReview
	route   sshReviewedRoute
	op      sshOperation
	expires time.Time
}

// The reader owns the queue. A close never waits for transport under
// the queue lock, so a blocked writer cannot prevent cancellation.
type sshPersonSession struct {
	owner  *sshPersonTerminals
	route  sshReviewedRoute
	ctx    context.Context
	cancel context.CancelFunc
	lock   sync.Mutex
	input  *sshInteractive
	queue  []*SshTerminalEvent
	queued int64
	done   bool
	// why the exchange with the enclave ended, set before life does
	ended error
}

// Decode once, requiring the exact spelling, no aliases, nulls or
// duplicates, even on requests carrying optional fields.
func sshControlFields(raw json.RawMessage, dst any, names ...string) bool {
	var fields map[string]json.RawMessage
	if !utf8.Valid(raw) || !harnessRemoteBody(raw, &fields) || !harnessRemoteBody(raw, dst) {
		return false
	}
	for _, name := range names {
		if value, present := fields[name]; present {
			if bytes.Equal(bytes.TrimSpace(value), []byte("null")) {
				return false
			}
			delete(fields, name)
		}
	}
	return len(fields) == 0
}

// The authenticated person's own native UI is the only in-process
// caller. A daemon also pins a live process and checks ancestry.
func (self *sshPersonTerminals) current(ctx context.Context) bool {
	control := self.control
	return ctx.Err() == nil && control.owner.Err() == nil && (control.terminalOwner == nil || control.terminalOwner(ctx))
}

// Clear the pending review and end every stream on this control.
func (self *sshPersonTerminals) close() {
	self.lock.Lock()
	views := self.sessions
	self.sessions = nil
	self.pending = nil
	self.lock.Unlock()
	for _, view := range views {
		view.close()
	}
}

// No user, name, origin or command may be supplied on a view operation.
func (self *HarnessRemoteControl) terminalCall(ctx context.Context, p *HarnessRemoteParams) (*HarnessRemoteReply, error) {
	if p.Harness != "" || self.settings == nil || self.core.settings == nil || self.core.settings.Ssh == nil {
		return nil, ErrSshCommandRefused
	}
	self.lock.Lock()
	if self.closed {
		self.lock.Unlock()
		return nil, ErrSshCommandRefused
	}
	if self.terminals == nil {
		self.terminals = &sshPersonTerminals{control: self, sessions: map[string]*sshPersonSession{}}
	}
	controls := self.terminals
	self.lock.Unlock()
	if !controls.current(ctx) {
		if ctx.Err() == nil {
			controls.close()
		}
		return nil, ErrSshCommandRefused
	}
	if p.View == "" {
		switch p.Operation {
		case "ssh_preview":
			return controls.preview(ctx, p.Body)
		case "ssh_open":
			return controls.open(ctx, p.Body)
		}
		return nil, ErrSshCommandRefused
	}
	controls.lock.Lock()
	view := controls.sessions[p.View]
	controls.lock.Unlock()
	if view == nil {
		return nil, ErrSshCommandRefused
	}
	reply, remove, err := view.command(ctx, p)
	if remove {
		controls.lock.Lock()
		delete(controls.sessions, p.View)
		controls.lock.Unlock()
		view.close()
	}
	return reply, err
}

// Nothing in the reply supplies authority. A failed review cannot
// leave a previous reference active.
func (self *sshPersonTerminals) preview(ctx context.Context, raw json.RawMessage) (*HarnessRemoteReply, error) {
	self.lock.Lock()
	self.pending = nil
	self.lock.Unlock()
	var request struct {
		Host    string  `json:"host"`
		User    string  `json:"user"`
		Command *string `json:"command"`
		Cols    *uint32 `json:"cols"`
		Rows    *uint32 `json:"rows"`
	}
	if !sshControlFields(raw, &request, "host", "user", "command", "cols", "rows") || request.Host == "" {
		return nil, ErrSshCommandRefused
	}
	op := sshOperation{user: request.User, key: make([]byte, sha256.Size)}
	if _, err := rand.Read(op.key); err != nil {
		return nil, ErrSshCommandRefused
	}
	switch {
	case request.Command != nil && request.Cols == nil && request.Rows == nil:
		op.operation = "exec"
		op.exec.Command = *request.Command
	case request.Command == nil && request.Cols != nil && request.Rows != nil:
		op.operation = "shell"
		op.shell = sshShellSize{Cols: *request.Cols, Rows: *request.Rows}
	default:
		return nil, ErrSshCommandRefused
	}
	core := self.control.core
	settings := core.settings.Ssh
	if _, err := op.scope(settings, HarnessPersonOrigin()); err != nil || settings.CommandReviewTimeout <= 0 {
		return nil, ErrSshCommandRefused
	}
	// the review shows the name the person typed, an import's own among them (DESIGN-COMPUTE 43.11), with the enclave's id
	route, err := core.resolveSshCommand(ctx, core.typedEnclaveName(ctx, request.Host), request.User)
	if err != nil {
		return nil, sshEnclaveRefusalOf(err, ErrSshCommandRefused)
	}
	if !self.current(ctx) || !route.current(ctx) {
		return nil, ErrSshCommandRefused
	}
	review := SshReview{Reference: NewId().String(), Network: route.target.NetworkId.String(), Host: request.Host, EnclaveId: route.target.EnclaveId.String(),
		Incarnation: route.target.Incarnation, Fingerprint: ssh.FingerprintSHA256(route.grant.targetKey), User: request.User,
		Cols: op.shell.Cols, Rows: op.shell.Rows, Command: op.exec.Command}
	clock := clockOrReal(core.clock)
	candidate := &sshPersonReview{review: review, route: route, op: op, expires: clock.Now().Add(settings.CommandReviewTimeout)}
	self.lock.Lock()
	if self.sessions == nil {
		self.lock.Unlock()
		return nil, ErrSshCommandRefused
	}
	self.pending = candidate
	self.lock.Unlock()
	// Retain only the reference in the expiry callback.
	reference := review.Reference
	clock.AfterFunc(settings.CommandReviewTimeout, func() {
		self.lock.Lock()
		if self.pending != nil && self.pending.review.Reference == reference {
			self.pending = nil
		}
		self.lock.Unlock()
	})
	return &HarnessRemoteReply{SshReview: &review}, nil
}

// The decision is consumed before resolving the stream. Decline,
// expiry, cancellation and lost replies all require a fresh review.
func (self *sshPersonTerminals) open(ctx context.Context, raw json.RawMessage) (*HarnessRemoteReply, error) {
	decision, ok := harnessKeyDecision(raw)
	self.lock.Lock()
	candidate := self.pending
	self.pending = nil
	self.lock.Unlock()
	if !ok || !decision.Confirmed || candidate == nil || candidate.route == nil || candidate.review.Reference != decision.Reference ||
		!clockOrReal(self.control.core.clock).Now().Before(candidate.expires) || !self.current(ctx) || !candidate.route.current(ctx) {
		return nil, ErrSshCommandRefused
	}
	life, cancel := context.WithCancel(self.control.owner)
	view := &sshPersonSession{owner: self, route: candidate.route, ctx: life, cancel: cancel}
	settings := self.control.core.settings.Ssh
	id := NewId().String()
	self.lock.Lock()
	if self.sessions == nil || len(self.sessions) >= settings.ClientSessionMaxCount || settings.CommandRecheckInterval <= 0 {
		self.lock.Unlock()
		cancel()
		return nil, ErrSshCommandRefused
	}
	self.sessions[id] = view
	self.lock.Unlock()
	context.AfterFunc(life, func() {
		self.lock.Lock()
		delete(self.sessions, id)
		self.lock.Unlock()
	})
	opened := make(chan struct{})
	stop := context.AfterFunc(ctx, cancel)
	go view.run(candidate.op, opened)
	select {
	case <-opened:
		if stop() && ctx.Err() == nil && view.current() {
			return &HarnessRemoteReply{View: id}, nil
		}
	case <-life.Done():
		stop()
	case <-ctx.Done():
		stop()
	}
	self.lock.Lock()
	delete(self.sessions, id)
	self.lock.Unlock()
	view.close()
	view.lock.Lock()
	defer view.lock.Unlock()
	return nil, sshEnclaveRefusalOf(view.ended, ErrSshCommandRefused)
}

// Silent shells must also stop when the controlling process or the
// measured incarnation disappears. A stream is never resumed.
func (self *sshPersonSession) current() bool {
	return self.owner.current(self.ctx) && self.route.current(self.ctx)
}

// End the channel and discard unread output on loss of authority.
func (self *sshPersonSession) close() {
	self.cancel()
	self.lock.Lock()
	self.input = nil
	self.queue = nil
	self.queued = 0
	self.lock.Unlock()
}

// Backpressure is bounded even if the app never reads another event.
func (self *sshPersonSession) output(stderr bool, data []byte) error {
	settings := self.owner.control.settings
	self.lock.Lock()
	defer self.lock.Unlock()
	if self.ctx.Err() != nil || self.done || len(self.queue) >= settings.DaemonViewEventCount ||
		len(data) > settings.DaemonViewEventMaxByteCount || int64(len(data)) > settings.DaemonViewEventByteCount-self.queued {
		return ErrSshCommandRefused
	}
	self.queue = append(self.queue, &SshTerminalEvent{Data: bytes.Clone(data), Stderr: stderr})
	self.queued += int64(len(data))
	return nil
}

// A successful open waits for the server's acceptance, and input is
// installed only on a shell. The final status follows both streams.
func (self *sshPersonSession) run(op sshOperation, opened chan<- struct{}) {
	settings := self.owner.control.core.settings.Ssh
	client := &sshCommandClient{op: op, settings: settings, origin: HarnessPersonOrigin(), current: self.current, onOutput: self.output}
	if op.operation == "shell" {
		client.onOpen = func(input *sshInteractive) {
			self.lock.Lock()
			self.input = input
			self.lock.Unlock()
			close(opened)
		}
	} else {
		client.onStart = func() { close(opened) }
	}
	clock := clockOrReal(self.owner.control.core.clock)
	var check func()
	check = func() {
		if !self.current() {
			self.close()
			return
		}
		self.lock.Lock()
		active := !self.done && self.ctx.Err() == nil
		self.lock.Unlock()
		if active {
			clock.AfterFunc(settings.CommandRecheckInterval, check)
		}
	}
	clock.AfterFunc(settings.CommandRecheckInterval, check)
	if err := self.route.invoke(self.ctx, client); err != nil {
		self.lock.Lock()
		self.ended = err
		self.lock.Unlock()
		self.close()
		return
	}
	exit := client.exit
	self.lock.Lock()
	self.input = nil
	self.done = true
	if self.ctx.Err() == nil {
		self.queue = append(self.queue, &SshTerminalEvent{Exit: &exit})
		// A connected but abandoned control must eventually release the
		// unread status and every byte awaiting delivery.
		stopIdle := clock.AfterFunc(settings.SessionIdleTimeout, self.close)
		context.AfterFunc(self.ctx, func() { stopIdle() })
	}
	self.lock.Unlock()
}

// Dequeue once. Ordered terminal input and resize can never enter a
// completed session or the separate noninteractive exec path.
func (self *sshPersonSession) command(ctx context.Context, p *HarnessRemoteParams) (*HarnessRemoteReply, bool, error) {
	if p.Operation == "ssh_close" && sshControlFields(p.Body, &struct{}{}) {
		return &HarnessRemoteReply{}, true, nil
	}
	if !self.current() || ctx.Err() != nil {
		return nil, true, ErrSshCommandRefused
	}
	reply := &HarnessRemoteReply{}
	if p.Operation == "ssh_read" && sshControlFields(p.Body, &struct{}{}) {
		self.lock.Lock()
		if len(self.queue) > 0 {
			reply.SshEvent = self.queue[0]
			self.queue[0] = nil
			self.queue = self.queue[1:]
			self.queued -= int64(len(reply.SshEvent.Data))
		}
		self.lock.Unlock()
		if ctx.Err() != nil || !self.current() {
			return nil, true, ErrSshCommandRefused
		}
		return reply, reply.SshEvent != nil && reply.SshEvent.Exit != nil, nil
	}
	self.lock.Lock()
	input := self.input
	self.lock.Unlock()
	if input == nil {
		return nil, false, ErrSshCommandRefused
	}
	var err error
	switch p.Operation {
	case "ssh_write":
		var body struct {
			Data []byte `json:"data"`
		}
		if !sshControlFields(p.Body, &body, "data") || len(body.Data) == 0 || len(body.Data) > self.owner.control.core.settings.Ssh.ExecInputMaxByteCount {
			return nil, false, ErrSshCommandRefused
		}
		err = input.write(body.Data)
		clear(body.Data)
	case "ssh_resize":
		var size sshShellSize
		if !sshControlFields(p.Body, &size, "cols", "rows") || !size.valid() {
			return nil, false, ErrSshCommandRefused
		}
		err = input.resize(size)
	default:
		return nil, false, ErrSshCommandRefused
	}
	if err != nil || ctx.Err() != nil || !self.current() {
		return nil, true, ErrSshCommandRefused
	}
	return reply, false, nil
}
