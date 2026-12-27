// What a redaction says of itself while it goes through the person's history (DESIGN-COMPUTE §37.9's confirms and result
// rows, Appendix K's K-101): how many places it was replaced in, on how many devices, and whom it still waits for.
// scrub_confirm.go reads it from the vault; a leg that runs no such pass shows what another told it.

package sidecar

import (
	"fmt"
	"slices"
	"strings"
)

// One device or enclave a redaction still waits for.
type RedactionHolder struct {
	SidecarId Id `json:"sidecar_id"`
	// The name the person gave it, its id's first characters where this device knows none.
	Name string `json:"name,omitempty"`
	// It said that its redaction list is full, so it cannot take the value: only its removal from the person's devices
	// ends the wait.
	ListFull bool `json:"list_full,omitempty"`
	// The search index's files still list what was erased, and it is this device's to write them again. Another device
	// that may does it in its place, about 25 hours after this one last did anything of it.
	Indexing bool `json:"indexing,omitempty"`
}

// How far one value's redaction came.
type RedactionProgress struct {
	// every copy on every holder is rewritten and purged
	Done bool `json:"done,omitempty"`
	// the entries of the person's history the value was replaced in, so far
	PlaceCount int `json:"place_count"`
	// the entries a provider's encrypted reasoning went from, since the value may have been in it and nothing can tell
	ReasoningCount int `json:"reasoning_count,omitempty"`
	// the devices and enclaves that hold that history now
	DeviceCount int `json:"device_count"`
	// those that have not confirmed yet, or whose part of the search index is still to come; with neither, those that may
	// rewrite the history, as a device that may not tells it
	WaitingFor []RedactionHolder `json:"waiting_for,omitempty"`
	// entries that hold the value and are of a kind no replacement takes, which keep the redaction open: known to the
	// device that rewrites alone
	LeftCount int `json:"left_count,omitempty"`
	// None of those devices may erase in the person's history, so nobody rewrites it until one may: a device files that
	// right with the first erasure its person confirms on it (record_erase.go's who row).
	NoneErases bool `json:"none_erases,omitempty"`
	// a whole scan of the history found the value nowhere, past every confirmation there is
	swept bool
}

// A copy, sharing nothing.
func (self *RedactionProgress) clone() *RedactionProgress {
	copied := *self
	copied.WaitingFor = slices.Clone(self.WaitingFor)
	return &copied
}

// The one line that says it (§37.9's confirms and result rows): "Redacted from 14 places on 3 devices" once done, and
// "Redacting: waits for dana-phone" until then.
func (self *RedactionProgress) Text() string {
	noun := func(count int, name string) string {
		if count == 1 {
			return fmt.Sprintf("%d %s", count, name)
		}
		return fmt.Sprintf("%d %ss", count, name)
	}
	switch {
	case self.Done:
		return fmt.Sprintf("Redacted from %s on %s", noun(self.PlaceCount, "place"), noun(self.DeviceCount, "device"))
	case self.LeftCount != 0:
		return fmt.Sprintf("Redacting: %s cannot be rewritten", noun(self.LeftCount, "place"))
	case self.NoneErases:
		return "Redacting: waits for a device that may erase in your history"
	case len(self.WaitingFor) != 0:
		names := []string{}
		for _, holder := range self.WaitingFor {
			name := holder.label()
			if holder.ListFull {
				name += " (its redaction list is full)"
			}
			if holder.Indexing {
				name += " (the search index still lists it, which can take a day)"
			}
			names = append(names, name)
		}
		return "Redacting: waits for " + redactionWaitOn(strings.Join(names, ", "))
	}
	return "Redacting"
}

// What else the redaction took out of history (§37.9's reasoning row), empty for nothing.
func (self *RedactionProgress) ReasoningText() string {
	switch self.ReasoningCount {
	case 0:
		return ""
	case 1:
		return "A model provider's encrypted reasoning was dropped from 1 place, since it may have held this text."
	}
	return fmt.Sprintf("A model provider's encrypted reasoning was dropped from %d places, since it may have held this text.", self.ReasoningCount)
}

// The holder's name, or the start of its id.
func (self RedactionHolder) label() string {
	if self.Name != "" {
		return self.Name
	}
	return self.SidecarId.String()[:8]
}

// Whether the list redacts the value of entry id.
func (self *RedactionList) redacts(id string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entry := self.entries[id]
	return entry != nil && entry.State == RedactionStateRedact
}

// Takes how far each value's redaction came, by its entry's id.
func (self *RedactionList) setProgress(progress map[string]*RedactionProgress) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.progress = progress
}

// Whether entry's value may stand in earlier history as written: it was kept or asked about once, the person gave it
// themselves, or a scan met it there. One a rule redacts at first sight never was.
func (self *RedactionEntry) pastWritten() bool {
	if self.State != RedactionStateRedact {
		return self.Class == ScrubClassAlways && self.InHistory
	}
	return self.InHistory || self.DecidedBy != RedactionDeciderRule || self.FirstSeenMs < self.DecidedMs
}

// The entries whose values earlier history may hold as written, by id, each a copy.
func (self *RedactionList) historyValues() (map[string]*RedactionEntry, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return nil, err
	}
	values := map[string]*RedactionEntry{}
	for id, entry := range self.entries {
		if entry.pastWritten() {
			copied := *entry
			values[id] = &copied
		}
	}
	return values, nil
}

// Whether some value is redacted that is not known gone from every device's history.
func (self *RedactionList) historyPendingWithLock() bool {
	if !self.historyRedacted {
		return false
	}
	for id, entry := range self.entries {
		if entry.pastWritten() && (self.progress[id] == nil || !self.progress[id].Done) {
			return true
		}
	}
	return self.file.MandatoryHistory
}
