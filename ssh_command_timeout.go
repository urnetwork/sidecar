//go:build !ios_extension && !sidecar_http && !js

// QD-2117. The measured guest applies K-22 and positively confirms
// interruption. A transport close never implies that the process exited.
package sidecar

import (
	"bytes"
	"context"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"
)

// Validate whole seconds independently on both sides.
func sshCommandLimit(settings *HarnessSettings, seconds uint32) bool {
	d := time.Duration(seconds) * time.Second
	return settings != nil && settings.BashMinTimeout > 0 && settings.BashStopTimeout > 0 &&
		d >= settings.BashMinTimeout && d <= settings.BashMaxTimeout
}

// The job-specific owner joins Wait after killing the command and
// its descendants. A late natural exit is not evidence of a stop.
func (self *sshCommandStreams) wait(ctx context.Context, op *sshOperation, process EnclaveContainerProcess) (uint32, error) {
	if !sshCommandLimit(self.settings, op.timeout) || self.clock == nil {
		process.Kill()
		process.Wait()
		return 0, ErrSshCommandRefused
	}
	job := newHarnessEnclaveProcess(self.settings)
	go job.own(process, self.clock)
	result, err := job.wait(ctx, self.clock, time.Duration(op.timeout)*time.Second, self.settings.BashStopTimeout)
	if err != nil {
		return 0, fmt.Errorf("%w: its end was not seen: %w", ErrSshCommandRefused, err)
	}
	if result == nil {
		return 0, sshCommandRefusal("its end was not seen")
	}
	if err := process.Kill(); err != nil {
		return 0, fmt.Errorf("%w: what it left running: %w", ErrSshCommandRefused, err)
	}
	if !self.current() {
		return 0, sshCommandRefusal("the caller was no longer current at its end")
	}
	if result.timedOut {
		if !job.completion.stopped {
			return 0, ErrSshCommandRefused
		}
		// The bit, never a command-controlled exit value, proves timeout.
		self.timedOut = true
		return 124, nil
	}
	if result.exitCode < 0 || result.exitCode > 255 {
		return 0, ErrSshCommandRefused
	}
	return uint32(result.exitCode), nil
}

// No second field on an ordinary human session.
func (self *sshOperation) exitStatus(code uint32, timedOut bool) []byte {
	if self.egress == "" {
		return ssh.Marshal(struct{ Code uint32 }{Code: code})
	}
	return ssh.Marshal(struct {
		Code     uint32
		TimedOut bool
	}{Code: code, TimedOut: timedOut})
}

// Require the exact status type, including the canonical boolean.
func (self *sshCommandClient) readExitStatus(raw []byte) bool {
	var code uint32
	var timedOut bool
	if self.op.egress == "" {
		var ordinary struct{ Code uint32 }
		if ssh.Unmarshal(raw, &ordinary) != nil {
			return false
		}
		code = ordinary.Code
	} else {
		var run struct {
			Code     uint32
			TimedOut bool
		}
		if ssh.Unmarshal(raw, &run) != nil || run.TimedOut && run.Code != 124 {
			return false
		}
		code, timedOut = run.Code, run.TimedOut
	}
	if code > 255 || !bytes.Equal(raw, self.op.exitStatus(code, timedOut)) {
		return false
	}
	self.exit, self.timedOut = code, timedOut
	return true
}
