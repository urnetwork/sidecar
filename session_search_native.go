//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
)

// Searches the member's held history from the in-process app.
func (self *Sidecar) SearchSessions(ctx context.Context, filter *SessionSearchFilter) (*SessionSearchResult, error) {
	return self.searchSessions(ctx, filter, nil)
}

// Holds the network and device binding across the read, including the daemon's selected network where supplied.
func (self *Sidecar) searchSessions(ctx context.Context, filter *SessionSearchFilter, expectedNetwork *Id) (*SessionSearchResult, error) {
	network := self.knownNetworkId()
	if expectedNetwork != nil && (network == nil || *network != *expectedNetwork) {
		return nil, errSessionSearchVault
	}
	record, err := self.Record()
	if err != nil {
		return nil, err
	}
	if !self.sessionSearchDeviceMatches(network, record.writer.sidecarId) {
		return nil, errSessionSearchVault
	}
	storage, err := self.sessionSearchStorage(record)
	if err != nil {
		return nil, err
	}
	result, err := storage.Search(ctx, filter)
	if _, failedRead := err.(*sessionSearchBodyError); err != nil && !failedRead {
		return nil, err
	}
	if !self.sessionSearchDeviceMatches(network, record.writer.sidecarId) {
		return nil, errSessionSearchVault
	}
	return result, err
}

// The storage view a search reads: the record, with the runs this device's Harness has open.
func (self *Sidecar) sessionSearchStorage(record *SidecarRecord) (*SessionStorage, error) {
	return NewSessionStorage(&SessionStorageArgs{Record: record, Settings: self.settings.Session,
		Harness: func() *Harness {
			component, err := sidecarComputeComponent[sidecarHarness](self, harnessComponentName)
			if err != nil {
				return nil
			}
			return component.harness
		}})
}

// Checks that the current network and identity still own this record.
func (self *Sidecar) sessionSearchDeviceMatches(network *Id, device Id) bool {
	current := self.knownNetworkId()
	identity := self.Identity()
	return network != nil && current != nil && *current == *network && identity != nil && identity.SidecarId == device
}

// Checks held text in the selected runs under the session settings' budgets.
func (self *SessionStorage) Search(ctx context.Context, filter *SessionSearchFilter) (*SessionSearchResult, error) {
	result, _, err := self.search(ctx, filter, nil)
	return result, err
}

// Native search callers retain their existing response shape.
func encodeMemberSessionSearch(result *SessionSearchResult) ([]byte, error) {
	return json.Marshal(result)
}
