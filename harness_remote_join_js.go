//go:build !ios_extension && !sidecar_http && js && sidecar_page

// QD-2098 excludes the page Worker. Reject the native operation before
// creating a view and also at the session and SSH boundaries. This build
// has no Join signer, request or exec command.
package sidecar

import (
	"context"
	"encoding/json"

	"golang.org/x/crypto/ssh"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Reject even the exact request an authorized native client could use.
func harnessJoinExact(body json.RawMessage, args any) bool {
	return false
}

// A view cannot acquire Join authority through a forwarded operation.
func (self *harnessRemoteControlView) joinedCall(ctx context.Context, p *HarnessRemoteParams) (*HarnessRemoteReply, error) {
	return nil, ErrHarnessRpcRefused
}

// Never accept a Join credential in place of session authority.
func sshJoinLink(link HarnessAttachLink, runId Id) bool {
	return false
}

// A selected device or enclave is insufficient to prove the holder.
func sshJoinTargetMatches(link HarnessAttachLink, target RemoteHarnessTarget) bool {
	return false
}

// A restricted link cannot be used even for otherwise valid commands.
func sshJoinCommandAllowed(command *HarnessRpcCommand) bool {
	return false
}

// No remote Join proof can be made by this transport.
func (self *sshDeviceGrant) requestJoin(channel ssh.Channel, binding *HarnessAttachOriginArgs, sessionId Id,
	sign func(*protocol.HarnessAttachOrigin) (*bridge.Signed, error)) (string, error) {
	return "", ErrHarnessRpcRefused
}
