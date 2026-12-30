//go:build sidecar_testhooks && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !sidecar_http && !ios_extension

// The seam an attached session's hooks are tested through from outside this package: only the root's tests can build a
// host that has a run, and this leaves the server as the session's handshake and the recording of its hooks do.
package mcp

import (
	"context"

	"github.com/urnetwork/sidecar"
)

// Takes the hooks of relay's process for the sessions of host. In each event's run the assistant last said answer.
func (self *McpServer) AttachForTest(host *sidecar.AttachedHarnessHost, relay *sidecar.AttachedHarnessRelay, answer string) {
	bindings := &self.attached
	bindings.stateLock.Lock()
	defer bindings.stateLock.Unlock()
	bindings.hosts = map[sidecar.Id]*sidecar.AttachedHarnessHost{relay.NetworkId: host}
	bindings.relays = map[*McpSession]*sidecar.AttachedHarnessRelay{{}: relay}
	self.SetHookCapture(func(ctx context.Context, captured *HookCaptured) error {
		captured.Event.attached = &attachedRecordTarget{run: &ingestRun{threadAssistant: answer}}
		return nil
	})
}
