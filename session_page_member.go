//go:build !ios_extension && !sidecar_http && (!js || (wasm && sidecar_page))

// A run's session a page at a time (session_page.go) for a view in the same process, an app's or ur.io's page Worker's,
// bound to the network and the device that asked, as a session search is (session_search_native.go).

package sidecar

import "context"

// Reads one page of a run of the member's history, as their screens show it (session_page_shown.go).
func (self *Sidecar) SessionPage(ctx context.Context, args *SessionPageArgs) (*SessionPage, error) {
	return sidecarSessionPage(ctx, self, nil, args)
}

// Reads a range of one large part of a run's node, likewise.
func (self *Sidecar) SessionPart(ctx context.Context, args *SessionPartArgs) (*SessionPartRange, error) {
	return sidecarSessionPart(ctx, self, nil, args)
}

// Waits until this device's list took another number of redactions than count since it was made, from this device or another, and
// answers how many: a view of a run draws it again then (DESIGN-COMPUTE §37.11). A list that this device has not, or that doesn't
// apply to it, takes none.
func (self *Sidecar) AwaitRedacted(ctx context.Context, count int) (int, error) {
	list, err := self.appliedRedactions()
	if err != nil {
		return 0, err
	}
	if list == nil {
		<-ctx.Done()
		return 0, ctx.Err()
	}
	told := make(chan struct{}, 1)
	defer list.onRedacted(func() {
		select {
		case told <- struct{}{}:
		default:
		}
	})()
	for {
		if now := list.redactedTold(); now != count {
			return now, nil
		}
		select {
		case <-told:
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
}

// The page as the person's screens show it (RedactionList.showPage).
func sidecarSessionPage(ctx context.Context, self *Sidecar, expectedNetwork *Id, args *SessionPageArgs) (*SessionPage, error) {
	return sidecarSessionRead(ctx, self, expectedNetwork, func(ctx context.Context, reader *SessionReader) (*SessionPage, error) {
		page, err := reader.Page(ctx, args)
		if err != nil {
			return nil, err
		}
		list, err := self.appliedRedactions()
		if err != nil || list == nil {
			return page, err
		}
		return page, list.showPage(page)
	})
}

// The range as the person's screens show it (RedactionList.showPart).
func sidecarSessionPart(ctx context.Context, self *Sidecar, expectedNetwork *Id, args *SessionPartArgs) (*SessionPartRange, error) {
	return sidecarSessionRead(ctx, self, expectedNetwork, func(ctx context.Context, reader *SessionReader) (*SessionPartRange, error) {
		part, err := reader.Part(ctx, args)
		if err != nil {
			return nil, err
		}
		list, err := self.appliedRedactions()
		if err != nil || list == nil {
			return part, err
		}
		return part, list.showPart(part, func(offset int64, count int) ([]byte, error) {
			around := *args
			around.Offset, around.FromEnd, around.Count = offset, false, count
			read, err := reader.Part(ctx, &around)
			if err != nil {
				return nil, err
			}
			return read.Data, nil
		})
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
