//go:build !ios_extension && !sidecar_http && js && !sidecar_page

// A page's read-only inventory. Connection and approval channels are
// not capabilities of this controller.
package sidecar

import "context"

// Only the Worker's verified, local observations may extend its
// signed device roster with the member's agents' enclaves.
type RemoteHarnessHost struct {
	Enclaves func(context.Context, Id) ([]RemoteHarnessEnclave, error)
	Observe  func(context.Context, RemoteHarnessTarget) (*RemoteHarnessObservation, error)
	Watch    func(func()) func()
}

// The page never supplies a session opener.
func (self *RemoteHarnessHost) valid() bool {
	return self.Enclaves != nil || self.Observe != nil || self.Watch != nil
}
