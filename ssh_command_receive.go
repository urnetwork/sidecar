//go:build !ios_extension && !sidecar_http && !js

// A command has no Harness session. The measured recipient owns the
// sealed replay registry and chooses the isolated namespace at dispatch.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"

	"golang.org/x/crypto/ssh"
)

// A command on a link that holds the management class, whose client named
// no other user: the same caller as agent, under the rule that user has
// now, held from here on. What let the link in gives a command nothing.
func (self *sshDeviceGrant) command() (*sshDeviceGrant, error) {
	login := *self
	if login.login == "" {
		login.login, login.identity = "agent", nil
		if err := login.verify(); err != nil || !bytes.Equal(login.identity, self.identity) {
			return nil, ErrSshCommandRefused
		}
	}
	return &login, nil
}

// A valid reach exemption requires the guest’s independently applied
// network settings. Commands retain the same sponsor for every byte.
func (self *SshDeviceEndpoint) commandReach(ctx context.Context, login *sshDeviceGrant, op *sshOperation) bool {
	role, ok := self.target.container.(harnessCrossingRole)
	if !ok || login.enclave == nil || login.login != "agent" {
		return false
	}
	view, err := role.crossingView(ctx)
	if err != nil || !view.valid() || view.guest != login.target || Id(view.enclave.GetEnclaveId()) != login.enclave.id ||
		view.enclave.GetIncarnation() != login.enclave.incarnation || view.mode != op.egress || view.dials != op.dials {
		return false
	}
	state, at := login.local.registry.current()
	if state == nil {
		return false
	}
	acl, err := state.Acl()
	return err == nil && acl != nil && acl.harnessDeviceMember(login.source, at) == view.sponsor && state == sshKeyConfigState(login.local.registry.client)
}

// Only the private, admitted guest may supply this host. An unavailable
// user, namespace or terminal capability fails before the claim.
type sshCommandHost interface {
	ready(user, operation string) bool
	run(ctx context.Context, op *sshOperation, streams *sshCommandStreams) (uint32, error)
}

// The host uses checked streams and changes its own terminal size.
type sshCommandStreams struct {
	settings *HarnessSettings
	clock    Clock
	timedOut bool
	input    io.Reader
	output   io.Writer
	stderr   io.Writer
	sizes    <-chan sshShellSize
	current  func() bool
}

// Check before forwarding any data to the session, including stderr.
type sshCheckedOutput struct {
	link    *sshDeviceLink
	stderr  bool
	current func() bool
}

// Count only bytes sent on the verified channel.
func (self *sshCheckedOutput) Write(data []byte) (int, error) {
	if !self.current() {
		return 0, ErrSshCommandRefused
	}
	if self.link.transmit != nil {
		return self.link.sendShaped(&enclaveStreamWrite{data: data, stderr: self.stderr, open: "command", current: self.current})
	}
	if !self.stderr {
		return self.link.Write(data)
	}
	n, err := self.link.channel.Stderr().Write(data)
	if n > 0 {
		self.link.written.Add(uint64(n))
	}
	return n, err
}

// A person’s terminal is the only session with streaming input.
// A command’s entire stdin is already part of its signed purpose.
type sshCheckedInput struct {
	link    *sshDeviceLink
	current func() bool
}

// Discard an input chunk if authority expired during the read.
func (self *sshCheckedInput) Read(data []byte) (int, error) {
	n, err := self.link.Read(data)
	if !self.current() {
		clear(data[:n])
		return 0, ErrSshCommandRefused
	}
	return n, err
}

// The second signed purpose commits to the carried origin, identity,
// login and operation. Neither a management channel nor a second exec
// on the same session can enter this handler.
func (self *SshDeviceEndpoint) serveCommand(ctx context.Context, link *sshDeviceLink, grant *sshDeviceGrant, expect *HarnessAttachExpect, request *ssh.Request, requests <-chan *ssh.Request) (result error) {
	refuse := func() error {
		if request != nil && request.WantReply {
			request.Reply(false, nil)
		}
		return ErrSshCommandRefused
	}
	if request == nil || !request.WantReply || self.commands == nil || self.enclave == nil || grant.enclave != self.enclave || len(grant.requested) != 0 || self.target == nil || link.launchOnly {
		return refuse()
	}
	scope, err := sshCheckEffectProof(request.Payload, grant.identity, expect, &link.header)
	if err != nil {
		return refuse()
	}
	login, err := grant.command()
	if err != nil {
		return refuse()
	}
	if login.login == "root" && link.header.Origin.Kind != HarnessOriginPerson || scope.Operation == "shell" && link.header.Origin.Kind != HarnessOriginPerson {
		return refuse()
	}
	action, err := login.commandAction(scope.Key, link.header.Origin)
	registry, ok := self.target.openRuns.(*harnessStoreOpenRuns)
	current := func() bool {
		return ctx.Err() == nil && self.commands.ready(login.login, scope.Operation) && self.checkFlow(ctx, link.conn, login) == nil
	}
	if err != nil || !ok || registry == nil || !current() {
		return refuse()
	}
	op := &sshOperation{user: login.login, operation: scope.Operation, key: scope.Key}
	matches := func() bool {
		actual, err := op.scope(self.local.settings, link.header.Origin)
		return err == nil && bytes.Equal(actual, ssh.Marshal(scope))
	}
	if op.operation == "lookup" {
		if !matches() || !registry.sshWasClaimed(scope.Key, action) || !current() {
			return refuse()
		}
		return request.Reply(true, nil)
	}
	if err := request.Reply(true, nil); err != nil {
		return err
	}
	request, ok = <-requests
	if !ok || request == nil || request.Type != scope.Operation || !request.WantReply || !current() {
		return refuse()
	}
	switch scope.Operation {
	case "exec":
		if !op.readExec(scope.Version, request.Payload) {
			return refuse()
		}
		defer clear(op.exec.Stdin)
	case "shell":
		if ssh.Unmarshal(request.Payload, &op.shell) != nil {
			return refuse()
		}
	default:
		return refuse()
	}
	if scope.Version == 2 {
		if !sshCommandLimit(self.target.settings, op.timeout) {
			return refuse()
		}
		authority := current
		current = func() bool { return authority() && self.commandReach(ctx, login, op) }
	}
	if !matches() || !current() {
		return refuse()
	}
	publish, err := registry.reserveSsh(scope.Key, action)
	if err != nil || !current() {
		return refuse()
	}
	opened := self.clock.Now().UnixMilli()
	if err := self.receipt(login, action, opened, 0, link); err != nil {
		return refuse()
	}
	defer func() {
		result = errors.Join(result, self.receipt(login, action, opened, max(opened, self.clock.Now().UnixMilli()), link))
	}()
	if publish() != nil || !current() {
		return refuse()
	}
	if err := request.Reply(true, nil); err != nil {
		return err
	}
	return self.runCommand(ctx, link, op, requests, current)
}

// Consume only resize events after a shell start. Closing a link, a
// second command or a role change must cancel even a silent job.
func (self *SshDeviceEndpoint) runCommand(ctx context.Context, link *sshDeviceLink, op *sshOperation, requests <-chan *ssh.Request, current func() bool) error {
	life, cancel := context.WithCancel(ctx)
	defer cancel()
	live := func() bool { return life.Err() == nil && current() }
	resize := make(chan sshShellSize, 1)
	done := make(chan struct{})
	interval := self.local.settings.CommandRecheckInterval
	if interval <= 0 || !live() {
		return ErrSshCommandRefused
	}
	go func() {
		defer close(done)
		defer close(resize)
		defer cancel()
		for {
			select {
			case <-life.Done():
				return
			case <-self.clock.After(interval):
				if !live() {
					return
				}
			case req, ok := <-requests:
				var size sshShellSize
				if !ok || req == nil {
					return
				}
				if op.operation != "shell" || req.Type != "window-change" || !req.WantReply || ssh.Unmarshal(req.Payload, &size) != nil || !size.valid() || !live() {
					if req.WantReply {
						req.Reply(false, nil)
					}
					return
				}
				select {
				case resize <- size:
					if req.Reply(true, nil) != nil {
						return
					}
				default:
					req.Reply(false, nil)
					return
				}
			}
		}
	}()
	stop := context.AfterFunc(life, func() { link.Close() })
	streams := &sshCommandStreams{settings: self.target.settings, clock: self.clock, input: bytes.NewReader(op.exec.Stdin), output: &sshCheckedOutput{link: link, current: live}, stderr: &sshCheckedOutput{link: link, stderr: true, current: live}, sizes: resize, current: live}
	if op.operation == "shell" {
		streams.input = &sshCheckedInput{link: link, current: live}
	} else {
		link.read.Add(uint64(len(op.exec.Stdin)))
	}
	code, err := self.commands.run(life, op, streams)
	if err == nil && live() && link.transmit != nil {
		err = link.transmit.finish()
	}
	if err == nil && live() && link.channel.CloseWrite() == nil {
		// Exit status describes completion, never the lookup of a claim.
		var accepted bool
		accepted, err = link.channel.SendRequest("exit-status", true, op.exitStatus(code, streams.timedOut))
		if !accepted {
			err = ErrSshCommandRefused
		}
	} else {
		err = ErrSshCommandRefused
	}
	stop()
	cancel()
	<-done
	return err
}
