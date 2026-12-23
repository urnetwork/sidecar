//go:build !ios_extension && !sidecar_http

// ATTACH-10. This projection cannot grant permission to read a session
// or disclose it to a model. The editor checks those separately.
package sidecar

// Only an available personal list can shape the editor's source words.
// Every projected node and every call must still use the same enrollment.
func (self *Sidecar) programHistoryList() (*RedactionList, uint64, error) {
	if self == nil || self.Identity() == nil || !self.RedactionsPersonal() {
		return nil, 0, ErrRedactionListUnavailable
	}
	list := self.activeRedactions()
	if list == nil {
		return nil, 0, ErrRedactionListUnavailable
	}
	list.stateLock.Lock()
	defer list.stateLock.Unlock()
	if err := list.loadWithLock(); err != nil {
		return nil, 0, err
	}
	return list, list.historyRevision, nil
}

// A history edit walks JSON strings and keys as decoded, refusing
// duplicate fields and removing encrypted reasoning before the proposal.
func (self *Sidecar) programHistoryText(data []byte) ([]byte, int, error) {
	list, revision, err := self.programHistoryList()
	if err != nil {
		return nil, 0, err
	}
	clean, count, err := (scrubHistory{RedactionList: list}).projectHistoryJson(data)
	if err != nil {
		return nil, 0, err
	}
	current, at, err := self.programHistoryList()
	if err != nil || list != current || at != revision {
		return nil, 0, ErrRedactionListUnavailable
	}
	return clean, count, nil
}

// Inspect the public projection after it has replaced complete private
// markers. A remaining marker, a partial scan or a different reader
// withholds the projection. This guard grants no access to the archive.
func (self *Sidecar) programHistoryUnsafeMarker(raw []byte) bool {
	list, revision, err := self.programHistoryList()
	if err != nil || list.unsafeDetachedMarker(raw) {
		return true
	}
	current, at, err := self.programHistoryList()
	return err != nil || list != current || at != revision
}

// Keep the editor on the ordinary live check. Losing its personal list
// must withhold all text, including values only that list can recognize.
func (self *Sidecar) programEditorRedactions(args *HarnessArgs) bool {
	if args == nil {
		return false
	}
	list, _, err := self.programHistoryList()
	if err != nil {
		return false
	}
	closed, err := NewRedactionList(&RedactionListArgs{
		Store: NewRedactionListLocalStore(func() (SidecarStore, error) { return nil, ErrSidecarStoreLocked }),
	})
	if err != nil {
		return false
	}
	args.Redactions = func() *RedactionList {
		current, _, err := self.programHistoryList()
		if err != nil || current != list {
			return closed
		}
		return current
	}
	return true
}
