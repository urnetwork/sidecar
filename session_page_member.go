//go:build !ios_extension && !sidecar_http && (!js || (wasm && sidecar_page))

// A run's session a page at a time (session_page.go) for a view in the same process, an app's or ur.io's page Worker's,
// bound to the network and the device that asked, as a session search is (session_search_native.go).

package sidecar

import "context"

// Reads one page of a run of the member's history, as they may see it (session_page_shown.go).
func (self *Sidecar) SessionPage(ctx context.Context, args *SessionPageArgs) (*SessionPage, error) {
	return sidecarSessionRead(ctx, self, nil, func(ctx context.Context, reader *SessionReader) (*SessionPage, error) {
		return self.shownSessionPage(ctx, reader, args)
	})
}

// Reads a range of one large part of a run's node.
func (self *Sidecar) SessionPart(ctx context.Context, args *SessionPartArgs) (*SessionPartRange, error) {
	return sidecarSessionRead(ctx, self, nil, func(ctx context.Context, reader *SessionReader) (*SessionPartRange, error) {
		return self.shownSessionPart(ctx, reader, args)
	})
}

// Holds the network and device binding across a read, including the daemon's selected network where supplied.
func sidecarSessionRead[T any](ctx context.Context, self *Sidecar, expectedNetwork *Id, read func(ctx context.Context, reader *SessionReader) (*T, error)) (*T, error) {
	network := self.knownNetworkId()
	if expectedNetwork != nil && (network == nil || *network != *expectedNetwork) {
		return nil, errSessionSearchVault
	}
	// the session component gives the record this device's copy of session text
	if _, err := self.SessionStorage(); err != nil {
		return nil, err
	}
	record, err := self.Record()
	if err != nil {
		return nil, err
	}
	if !self.sessionSearchDeviceMatches(network, record.writer.sidecarId) {
		return nil, errSessionSearchVault
	}
	reader := record.SessionReader()
	vaultId, err := reader.VaultId()
	if err != nil {
		return nil, err
	}
	answer, err := read(ctx, reader)
	if err != nil {
		return nil, err
	}
	if current, err := reader.VaultId(); err != nil || current != vaultId || !self.sessionSearchDeviceMatches(network, record.writer.sidecarId) {
		return nil, errSessionSearchVault
	}
	return answer, nil
}
