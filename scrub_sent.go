//go:build !ios_extension

// Which entries of the person's list a text holds, and the note that their values went somewhere as written before the
// redactor saw them, for the caveats of a redaction (DESIGN-COMPUTE §37.10, §37.13; D-SCRUB-7): what captures an attached
// session calls both. The iOS extension captures none. The kinds a destination has are scrub_list.go's, and the company
// an attached harness's own model answers from scrub_history_reads.go's.

package sidecar

import "slices"

// The entries of the person's list whose values text holds, by id, each once: none where no list applies or it does not
// read. Nothing joins the list.
func (self *Redactor) ListedIn(text []byte) []string {
	list := self.activeList()
	if list == nil {
		return nil
	}
	list.stateLock.Lock()
	defer list.stateLock.Unlock()
	if list.loadWithLock() != nil {
		return nil
	}
	var ids []string
	for _, candidate := range scrubFindCandidates(text, false, list.decodeSettingsWithLock(), list.windowCandidatesWithLock) {
		entry := candidate.entry
		if entry == nil {
			entry = list.lookupWithLock(candidate.value)
		}
		if entry != nil && !slices.Contains(ids, entry.Id) {
			ids = append(ids, entry.Id)
		}
	}
	return ids
}

// Notes that every value of the person's list met in run so far went to sentTo as written: a whole session was sent.
func (self *Redactor) NoteRunSent(run Id, sentTo *RedactionSentTo) {
	list := self.activeList()
	if list == nil {
		return
	}
	entryIds := func() []string {
		list.stateLock.Lock()
		defer list.stateLock.Unlock()
		if list.loadWithLock() != nil {
			return nil
		}
		ids := []string{}
		for id, entry := range list.entries {
			if entry.FirstSeenRunId != nil && *entry.FirstSeenRunId == run || slices.Contains(entry.SeenAgainRunIds, run) ||
				slices.ContainsFunc(entry.SentTo, func(sent RedactionSentTo) bool { return sent.RunId != nil && *sent.RunId == run }) {
				ids = append(ids, id)
			}
		}
		return ids
	}()
	self.NoteSent(entryIds, sentTo)
}

// Notes on the person's list that the entries' values went to sentTo as written, once a destination and run.
func (self *Redactor) NoteSent(entryIds []string, sentTo *RedactionSentTo) {
	list := self.activeList()
	if list == nil || len(entryIds) == 0 || sentTo == nil {
		return
	}
	list.stateLock.Lock()
	defer list.stateLock.Unlock()
	if list.loadWithLock() != nil {
		return
	}
	entries := []*RedactionEntry{}
	for _, id := range entryIds {
		if entry := list.entries[id]; entry != nil {
			entries = append(entries, entry)
		}
	}
	list.noteSentWithLock(entries, sentTo)
	// a write that fails leaves the note in memory, written again with the list's next change
	_ = list.flushWithLock()
}
