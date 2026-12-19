//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// A synthetic confined process that does not exit until stopped.
type testSshWaitingProcess struct {
	EnclaveContainerProcess
	once    sync.Once
	stopped chan struct{}
	reaped  bool
	fail    bool
}

func (self *testSshWaitingProcess) Kill() error {
	self.once.Do(func() { close(self.stopped) })
	if self.fail {
		return ErrSshCommandRefused
	}
	return nil
}

func (self *testSshWaitingProcess) Wait() (int, error) {
	<-self.stopped
	self.reaped = true
	return -1, nil
}

// A stop acknowledgement requires both a successful kill and reaping.
func TestSshCommandTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, fail := range []bool{false, true} {
			p := &testSshWaitingProcess{stopped: make(chan struct{}), fail: fail}
			s := &sshCommandStreams{settings: DefaultHarnessSettings(), clock: RealClock{}, current: func() bool { return true }}
			start := s.clock.Now()
			code, err := s.wait(t.Context(), &sshOperation{timeout: 1}, p)
			if !p.reaped || s.clock.Now().Sub(start) != time.Second || (err != nil) != fail || s.timedOut == fail || !fail && code != 124 {
				t.Fatal("unproved stop", fail, code, err, p.reaped, s.timedOut)
			}
		}
	})
}

// A command's exit value on its own does not prove an interruption.
// Different versions and malformed SSH booleans are refused.
func TestSshCommandTimeoutReply(t *testing.T) {
	client := &sshCommandClient{op: sshOperation{egress: EnclaveEgressNone}}
	v1 := new(sshOperation).exitStatus(124, false)
	v2 := client.op.exitStatus(124, true)
	if client.readExitStatus(v1) || !client.readExitStatus(v2) || !client.timedOut ||
		!client.readExitStatus(client.op.exitStatus(124, false)) || client.timedOut || new(sshCommandClient).readExitStatus(v2) {
		t.Fatal("timeout variant")
	}
	v2[len(v2)-1] = 2
	if client.readExitStatus(v2) || client.readExitStatus(client.op.exitStatus(0, true)) || client.readExitStatus(v2[:4]) {
		t.Fatal("ambiguous timeout")
	}
}

// Authentication of the device does not entitle another run or a
// personal session on it to query a private command receipt.
func TestSshCommandLookupOrigin(t *testing.T) {
	test := newTestSshCommand(t)
	first := test.client("exec")
	test.reach(t, first)
	if err := test.invoke(t, first, nil); err != nil {
		t.Fatal(err)
	}
	test.reopen()
	for _, origin := range []*HarnessOrigin{HarnessPersonOrigin(), HarnessRunOrigin(NewId(), *first.origin.AgentId, true), HarnessRunOrigin(*first.origin.RunId, NewId(), true), first.origin} {
		lookup := test.client("lookup")
		lookup.origin = origin
		err := test.invoke(t, lookup, nil)
		if (err == nil) != (origin == first.origin) || lookup.claimed != (origin == first.origin) {
			t.Fatal("claim disclosure", err, lookup.claimed)
		}
	}
	if test.backend.calls != 1 || len(test.caller.receipts) != 2 {
		t.Fatal("duplicate execution")
	}
}
