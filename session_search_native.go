//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"slices"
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
	result, _, err := storage.searchForPerson(ctx, filter, nil)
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

// The search that a person asks for: what session_search.go finds in held text, and, where runs were left out since their
// text was never read on this device, again with their text. It reads the newest runs first, within the bytes that a
// search may hold and SearchReadTimeout. What it still lacks then stays named in the answer, and a later search goes on
// from there. A failure to read leaves the answer as it was.
func (self *SessionStorage) searchForPerson(ctx context.Context, filter *SessionSearchFilter, scope *sessionSearchScope) (*SessionSearchResult, sessionSearchWitness, error) {
	result, witness, err := self.search(ctx, filter, scope)
	readCtx, cancel := context.WithTimeout(ctx, self.settings.SearchReadTimeout)
	defer cancel()
	for err == nil && result.Incomplete != nil && self.readUnsearched(readCtx, result.Incomplete, scope, witness.readByteCount) {
		result, witness, err = self.search(ctx, filter, scope)
	}
	return result, witness, err
}

// Reads the text of the runs that a search left out, readByteCount bytes of the searches' budget being used already.
// True if a search can find more now: a body came, or the vault that was being read is whole.
func (self *SessionStorage) readUnsearched(ctx context.Context, incomplete *SessionSearchIncomplete, scope *sessionSearchScope, readByteCount int) bool {
	unread := slices.Concat(incomplete.NotSearched, incomplete.PartiallySearched)
	if len(unread) == 0 && (!incomplete.HistoryUnavailable || incomplete.StoppedEarly) {
		return false
	}
	if scope == nil {
		current, err := self.record.SessionReader().searchScope()
		if err != nil {
			return false
		}
		scope = &current
	}
	reader := self.record.reader
	if err := reader.Sync(ctx, scope.vault); err != nil {
		return false
	}
	if incomplete.HistoryUnavailable {
		return ctx.Err() == nil
	}
	left := int64(self.settings.SearchBodyByteCount - readByteCount)
	fetched := 0
	for _, runId := range unread {
		count, err := reader.fetchBodies(ctx, scope.vault, recordBodySelection{
			sessionRunId: &runId,
			newest:       true,
			selects: func(entry *RecordReadEntry) bool {
				byteCount := sessionEntryByteCount(entry)
				if left < byteCount {
					return false
				}
				left -= byteCount
				return true
			},
		})
		fetched += count
		if err != nil {
			break
		}
	}
	return 0 < fetched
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
