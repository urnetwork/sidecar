//go:build js && sidecar_page && !ios_extension && !sidecar_http

// Only the native scheduler can request device measurements.
package sidecar

import "context"

// A page attachment has no native scheduler or polling lifetime.
func (self *Sidecar) attachRemoteHost(host *RemoteHarnessHost, target RemoteHarnessTarget, permit *harnessLinkPermit, session *HarnessRemoteSession) func() {
	return func() {}
}

// A page must never turn an existing device list into a capacity grant.
func (self *Sidecar) schedulerHost(ctx context.Context, target RemoteHarnessTarget, dial, dialEnclave SshDeviceDial) (*HarnessHostSample, error) {
	return nil, ErrHarnessRpcRefused
}
