//go:build !ios_extension && !sidecar_http && !js

// A command has no Harness session. The measured recipient owns the
// sealed replay registry and chooses the isolated namespace at dispatch.
package sidecar

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/ssh"
)

// A command on a link that holds the management class, whose client named
// no other user: the same caller as agent, under the rule that user has
// now, held from here on. What let the link in gives a command nothing.
func (self *sshDeviceGrant) command(ctx context.Context) (*sshDeviceGrant, error) {
	login := *self
	if login.login == "" {
		login.login, login.identity = "agent", nil
		if err := login.verifyFollowed(ctx); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSshCommandRefused, err)
		}
		if !bytes.Equal(login.identity, self.identity) {
			return nil, sshCommandRefusal("the caller's identity changed")
		}
	}
	return &login, nil
}

// Name what a refused command lacked, for this device's own log. Its
// caller learns only that it was refused.
func sshCommandRefusal(why string) error {
	return fmt.Errorf("%w: %s", ErrSshCommandRefused, why)
}

// A valid reach exemption requires the guest’s independently applied
// network settings. Commands retain the same sponsor for every byte.
func (self *SshDeviceEndpoint) commandReach(ctx context.Context, login *sshDeviceGrant, op *sshOperation) error {
	role, ok := self.target.container.(harnessCrossingRole)
	if !ok || login.enclave == nil || login.login != "agent" {
		return sshCommandRefusal("a run's command only reaches the agents' container")
	}
	view, err := role.crossingView(ctx)
	if err != nil {
		return fmt.Errorf("%w: what this enclave reaches: %w", ErrSshCommandRefused, err)
	}
	if !view.valid() || view.guest != login.target || Id(view.enclave.GetEnclaveId()) != login.enclave.id ||
		view.enclave.GetIncarnation() != login.enclave.incarnation {
		return sshCommandRefusal("the network settings are another incarnation's")
	}
	if view.mode != op.egress || view.dials != op.dials {
		return fmt.Errorf("%w: the caller reviewed another reach than egress %s, dials %t", ErrSshCommandRefused, view.mode, view.dials)
	}
	// A repo made meanwhile, as the run's own agent does at its start, moves the configuration and not the sponsor.
	return login.local.checkFollowed(ctx, func() error {
		state, at := login.local.registry.current()
		if state == nil {
			return sshCommandRefusal("no newest configuration to check its sponsor under")
		}
		acl, err := state.Acl()
		if err != nil || acl == nil || acl.harnessDeviceMember(login.source, at) != view.sponsor || state != sshKeyConfigState(login.local.registry.client) {
			return sshCommandRefusal("the caller is not its sponsor's device")
		}
		return nil
	})
}

// Only the private, admitted guest may supply this host. An unavailable
// user, namespace or terminal capability fails before the claim.
type sshCommandHost interface {
	ready(user, operation string) bool
	run(ctx context.Context, op *sshOperation, streams *sshCommandStreams) (uint32, error)
}

// The guest's own private half of a ReaderKey a private command's values are
// sealed to. A host without one takes no such value.
type sshPrivateCommandHost interface {
	privateKey(readerSha256 []byte) (hpke.PrivateKey, error)
}

// Open the values of one signed private command, for the daemon alone. A
// failure names no value, and none of them reaches a log or the receipt.
func (self *SshDeviceEndpoint) openPrivate(op *sshOperation, action [sha256.Size]byte) error {
	if op.private.count == 0 {
		return nil
	}
	host, ok := self.commands.(sshPrivateCommandHost)
	if !ok {
		return sshCommandRefusal("this guest opens no private values")
	}
	key, err := host.privateKey(op.private.reader)
	if err != nil || key == nil {
		return sshCommandRefusal("the values are sealed to no ReaderKey held here")
	}
	op.values, err = openHumanPrivate(self.local.settings, key, op.privateBinding(action), op.private.sealed)
	if err != nil {
		return sshCommandRefusal("the private values do not open for this command")
	}
	return nil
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
	refuse := func(why string) error {
		if request != nil && request.WantReply {
			request.Reply(false, nil)
		}
		return sshCommandRefusal(why)
	}
	if request == nil || !request.WantReply || self.commands == nil || self.enclave == nil || grant.enclave != self.enclave || len(grant.requested) != 0 || self.target == nil || link.launchOnly {
		return refuse("this session takes no command")
	}
	scope, err := sshCheckEffectProof(request.Payload, grant.identity, expect, &link.header)
	if err != nil {
		return refuse("its signed purpose does not hold")
	}
	login, err := grant.command(ctx)
	if err != nil {
		request.Reply(false, nil)
		return err
	}
	if login.login == "root" && link.header.Origin.Kind != HarnessOriginPerson || scope.Operation == "shell" && link.header.Origin.Kind != HarnessOriginPerson {
		return refuse("only a person opens a shell or signs in as root")
	}
	action, err := login.commandAction(scope.Key, link.header.Origin)
	registry, ok := self.target.openRuns.(*harnessStoreOpenRuns)
	current := func() bool {
		return ctx.Err() == nil && self.commands.ready(login.login, scope.Operation) && self.checkFlow(ctx, link.conn, login) == nil
	}
	if err != nil || !ok || registry == nil {
		return refuse("no registry of the openings here")
	}
	if !current() {
		return refuse("the caller or the container is no longer current")
	}
	op := &sshOperation{user: login.login, operation: scope.Operation, key: scope.Key}
	matches := func() bool {
		actual, err := op.scope(self.local.settings, link.header.Origin)
		return err == nil && bytes.Equal(actual, ssh.Marshal(scope))
	}
	if op.operation == "lookup" {
		if !matches() || !registry.sshWasClaimed(scope.Key, action) || !current() {
			return refuse("no opening of that key to confirm")
		}
		return request.Reply(true, nil)
	}
	if err := request.Reply(true, nil); err != nil {
		return err
	}
	request, ok = <-requests
	if !ok || request == nil || request.Type != scope.Operation || !request.WantReply || !current() {
		return refuse("the request is not the signed operation")
	}
	switch scope.Operation {
	case "exec", "private":
		if !op.readExec(scope.Version, request.Payload) {
			return refuse("the command's fields can't be read")
		}
		defer clear(op.exec.Stdin)
	case "shell":
		if ssh.Unmarshal(request.Payload, &op.shell) != nil {
			return refuse("the terminal's size can't be read")
		}
	default:
		return refuse("no such operation")
	}
	if 2 <= scope.Version {
		if !sshCommandLimit(self.target.settings, op.timeout) {
			return refuse("its time limit is outside the settings")
		}
		if err := self.commandReach(ctx, login, op); err != nil {
			request.Reply(false, nil)
			return err
		}
		authority := current
		current = func() bool { return authority() && self.commandReach(ctx, login, op) == nil }
	}
	if !matches() || !current() {
		return refuse("the command is not the signed one")
	}
	defer func() { clearHumanPrivate(op.values) }()
	if err := self.openPrivate(op, action); err != nil {
		request.Reply(false, nil)
		return err
	}
	publish, err := registry.reserveSsh(scope.Key, action)
	if err != nil || !current() {
		return refuse("its key was used before, or could not be claimed")
	}
	opened := self.clock.Now().UnixMilli()
	if err := self.receipt(login, action, opened, 0, link); err != nil {
		request.Reply(false, nil)
		return fmt.Errorf("%w: its receipt: %w", ErrSshCommandRefused, err)
	}
	defer func() {
		result = errors.Join(result, self.receipt(login, action, opened, max(opened, self.clock.Now().UnixMilli()), link))
	}()
	if publish() != nil || !current() {
		return refuse("its opening could not be published")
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
		return sshCommandRefusal("the caller was no longer current as it started")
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
	if err != nil {
		err = fmt.Errorf("%w: its process: %w", ErrSshCommandRefused, err)
	} else if !live() {
		err = sshCommandRefusal("the caller was no longer current as it ended")
	} else if link.transmit != nil && link.transmit.finish() != nil {
		err = sshCommandRefusal("the end of its output could not be sent")
	} else if !live() || link.channel.CloseWrite() != nil {
		err = sshCommandRefusal("the session ended before its exit status")
	} else if accepted, sendErr := link.channel.SendRequest("exit-status", true, op.exitStatus(code, streams.timedOut)); sendErr != nil || !accepted {
		// Exit status describes completion, never the lookup of a claim.
		err = sshCommandRefusal("the caller did not take its exit status")
	}
	stop()
	cancel()
	<-done
	return err
}
