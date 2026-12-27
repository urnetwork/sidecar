//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"errors"
)

// The daemon's connections.connect with the purpose replace, of repoId's connection, over the device's connector and
// lifecycle, as the person's confirmed call runs it: each page the caller is sent goes to browser, nil for a caller with
// no session to be told on.
func (self *ConnectionLifecycleForTest) DaemonReplace(ctx context.Context, repoId Id, browser func(page *DaemonConnectionBrowser) error) (*DaemonConnectionConnected, error) {
	call := &DaemonCall{Confirmed: true}
	if browser != nil {
		call.Notify = func(method string, params any) error {
			page, ok := params.(*DaemonConnectionBrowser)
			if method != DaemonNotifyConnectionsConnectBrowser || !ok {
				return errors.New("another notification: " + method)
			}
			return browser(page)
		}
	}
	return daemonConnectionRun(ctx, call, nil, self.device.Connector, func() (*ConnectionReplace, error) { return self.lifecycle.replace, nil },
		newDaemonConnectionAttempts(), &ConnectArgs{Origin: daemonConnectionOrigin(call), Purpose: ConnectPurposeReplace, RepoId: repoId})
}
