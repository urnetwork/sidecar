//go:build !ios_extension && !sidecar_http

// QD-2040. A marker can replace an older thread's words, but never its
// operational address. Suppress such a row even from counts and matching.
package sidecar

// Recheck authority after reading the held log and before a notification.
func (self *threadRecordLog) historyList() (*RedactionList, error) {
	writer := self.record.writer
	auth := writer.auth()
	vault, ok := recordThreadVault(auth, writer.sidecarId)
	if !ok || !auth.Reads(vault, writer.sidecarId) {
		return nil, ErrThreadVaultUnavailable
	}
	return self.redactor.activeList(), nil
}

// The caller owns every detached thread. A hidden id remains reserved in
// the newest map. No part of its signed original is edited or refiled.
func (self *ThreadStore) projectThreads(newest map[Id]*ThreadVersion) error {
	if self.history == nil {
		return nil
	}
	list, err := self.history()
	if err != nil || list == nil {
		return err
	}
	list.stateLock.Lock()
	defer list.stateLock.Unlock()
	if err := list.loadWithLock(); err != nil {
		return err
	}
	projection := scrubHistory{RedactionList: list}
	for id, version := range newest {
		if !projection.projectThreadWithLock(version.Thread, self.settings) {
			newest[id] = nil
		}
	}
	return nil
}

// Reject unsafe addresses before recording a sighting. Apply the ordinary
// live check to the untouched words so a first match is still counted. A
// new decision made during that check applies before filing or matching.
func (self *ThreadStore) prepareThread(thread *Thread) error {
	if err := self.projectThread(thread.Clone()); err != nil {
		return err
	}
	self.redactWords(thread)
	return self.projectThread(thread)
}

// Filings and listeners apply the same test to an individual private copy.
func (self *ThreadStore) projectThread(thread *Thread) error {
	versions := map[Id]*ThreadVersion{thread.Id: {Thread: thread}}
	if err := self.projectThreads(versions); err != nil {
		return err
	}
	if versions[thread.Id] == nil {
		return ErrThreadInvalid
	}
	return nil
}

// An attached session, repository, branch or tool call remains either
// exactly as verified or unavailable. Never operate on a substituted id.
func (self scrubHistory) projectThreadWithLock(thread *Thread, settings *ThreadSettings) bool {
	where, source := &thread.Where, &thread.Source
	unsafe := func(text string) bool {
		if text == "" {
			return false
		}
		_, n := self.projectHistoryWithLock([]byte(text))
		return n != 0
	}
	for _, name := range []string{source.Session, source.Folder, source.Harness, source.Model, where.Repository, where.Branch, where.PullRequest, where.Worktree} {
		if unsafe(name) {
			return false
		}
	}
	for _, name := range where.Paths {
		if unsafe(name) {
			return false
		}
	}
	words := func(field *string, limit int) {
		if *field != "" {
			if clean, n := self.projectHistoryWithLock([]byte(*field)); n != 0 {
				*field = threadTextCut(string(clean), limit)
			}
		}
	}
	if thread.Kind == ThreadKindQuestion && thread.What == ThreadWhatAsk || thread.What == ThreadWhatStash {
		words(&where.Message, settings.WhereMaxCharCount)
	} else if unsafe(where.Message) {
		return false
	}
	words(&thread.Title, settings.TitleMaxCharCount)
	words(&thread.Why, settings.WhyMaxCharCount)
	words(&thread.Next, settings.NextMaxCharCount)
	words(&thread.DefaultChoice, settings.DefaultMaxCharCount)
	if thread.Close != nil {
		words(&thread.Close.Text, settings.WhyMaxCharCount)
		words(&thread.Close.Who, settings.WhereMaxCharCount)
	}
	return true
}
