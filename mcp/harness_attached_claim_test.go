//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"context"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The private peer can disappear even while its process is being read.
type testClaimProcessTable struct {
	process *sidecar.ProcessInfo
	after   func()
}

// Only the exact queried process has an entry.
func (self *testClaimProcessTable) Process(pid int) (*sidecar.ProcessInfo, error) {
	if self.after != nil {
		self.after()
	}
	if self.process == nil || pid != self.process.Identity.Pid {
		return nil, sidecar.ErrProcessUnknown
	}
	return self.process, nil
}

// The grant ends on PID recycling, process loss or executable substitution.
// A later callback on a closed connection cannot revive it.
func TestAttachedClaimProcessIdentity(t *testing.T) {
	key := mcpAttachedKey{network: sidecar.NewId(), process: sidecar.ProcessIdentity{Pid: 62, StartMillis: 5}, binary: "claude"}
	proof := &sidecar.ProcessInfo{Identity: key.process, Name: "claude"}
	source := &testClaimProcessTable{process: proof}
	current, end := attachedRelayLifetime(source, key)
	defer end()
	if !current() {
		t.Fatal("verified relay unavailable")
	}
	for _, stale := range []*sidecar.ProcessInfo{
		nil,
		{Identity: sidecar.ProcessIdentity{Pid: 62, StartMillis: 6}, Name: "claude"},
		{Identity: key.process, Name: "another"},
	} {
		source.process = stale
		if current() {
			t.Fatal("accepted missing, reused or replaced process")
		}
	}
	source.process = proof
	session := &McpSession{attachedEnd: end}
	bindings := &mcpAttachedBindings{}
	source.after = func() { bindings.closeSession(context.Background(), session) }
	if current() || !session.attachedClosed || session.attachedEnd != nil || current() {
		t.Fatal("connection closure during the lookup left a usable authority")
	}
	for _, invalid := range []mcpAttachedKey{
		{process: key.process, binary: key.binary},
		{network: key.network, process: sidecar.ProcessIdentity{Pid: 62}, binary: key.binary},
	} {
		check, closeBinding := attachedRelayLifetime(source, invalid)
		if check() {
			t.Fatal("accepted incomplete peer scope")
		}
		closeBinding()
	}
}
