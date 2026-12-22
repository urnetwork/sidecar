//go:build !ios_extension && !sidecar_http && !js

// The codec publishes its mode only after a successful handshake.
package sidecar

import (
	"context"
	"testing"
)

// A carried run may propose only management. No operation can treat
// this preflight as an already negotiated session.
func TestHarnessRemoteRunAdmissionBeforeHello(t *testing.T) {
	ctx := t.Context()
	peer := NewId()
	for _, purpose := range []string{"hosts", "launch", "list"} {
		link := &sshDeviceLink{
			header:    HarnessAttachHeader{SidecarId: peer, Mode: HarnessAttachModeCarried, Origin: HarnessRunOrigin(NewId(), NewId(), false)},
			hostsOnly: purpose == "hosts", launchOnly: purpose == "launch",
		}
		allowed := true
		session := &HarnessRemoteSession{
			peer: peer, codec: NewHarnessRpcCodec(link, HarnessRpcCaller, nil),
			runHosts: link.hostsOnly, runLaunch: link.launchOnly, runList: purpose == "list",
			authorize: func(_ context.Context, current HarnessAttachLink, id Id) error {
				if !allowed || current != link || id != peer {
					return ErrHarnessRpcRefused
				}
				return nil
			},
		}
		if session.codec.Mode() != "" || session.allowed(ctx) ||
			session.allowedInMode(ctx, HarnessRpcModeSession) || !session.allowedInMode(ctx, HarnessRpcModeManage) {
			t.Fatal("incorrect management preflight", purpose)
		}
		allowed = false
		if session.allowedInMode(ctx, HarnessRpcModeManage) {
			t.Fatal("revoked authority still admitted", purpose)
		}
	}
}
