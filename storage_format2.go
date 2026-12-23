// Storage format 2 in a store a device holds (§11.6, §11.13.1's format row; owner decisions 163, 169, 174, 513, 816).
// The hosted store's format 2, its purge and its drops are turned on by an operator's edit of sidecar.yml. A held store
// has no such file and no operator but the person who holds it, so one confirmed command of theirs on the holder does
// it, off until then: `ur storage format2` (storage.format2, SetStorageFormat2), never an agent's.
//
//	choice   {on, purge, drop}, kept in the holder's storage.state, over the storage settings' Format2 fields. Purge and
//	         drop delete, so each is turned on in words of its own and neither stands without format 2
//	engines  the store's gates take the choice while the store is open (StorageGates.SetFormat2), the purge's turn-on
//	         queueing the pass that deletes what observing kept (StorageFormat2Engine)
//	devices  every answer the holder's service gives a device its store admits carries StorageFormat2Header, so each
//	         device writes format 2 from the holder's first answer after the command on, and stops as soon. The header
//	         opens nothing: the store's engine judges each push by its own gate
//	history  a repo written at format 2 comes into a held store whole, off or not: a move, a merge and a recovery bring
//	         what its writers signed before, and refusing it would strand the content in the store it leaves
//	         (Format2HistoryGates). New pushes, and what is deleted, still follow the choice
//
// Safe for concurrent use.

package sidecar

import (
	"strings"
)

// What a holder's answers say of its store's format 2: `off`, or `on` with `purge` and `drop` after it where those
// delete, separated by a comma. A holder of a release before it sends none, which reads as off.
const StorageFormat2Header = "X-Urnetwork-Store-Format2"

// The header's words.
const (
	storageFormat2WordOff   = "off"
	storageFormat2WordOn    = "on"
	storageFormat2WordPurge = "purge"
	storageFormat2WordDrop  = "drop"
)

// Whether a held store takes format 2, and which of its deletions run.
type StorageFormat2 struct {
	// Its pushes may carry format 2, each repo migrating at its first such push, which nothing lowers again (§11.6).
	On bool `json:"on,omitempty"`
	// The purge deletes a versionless path's replaced content; false only counts it.
	Purge bool `json:"purge,omitempty"`
	// A drop deletes the history it names; false runs it through verify and deletes nothing.
	Drop bool `json:"drop,omitempty"`
}

// The choice as it holds: a store whose format 2 is off deletes nothing.
func (self StorageFormat2) normalized() StorageFormat2 {
	if !self.On {
		return StorageFormat2{}
	}
	return self
}

// StorageFormat2Header's value.
func (self StorageFormat2) headerValue() string {
	format2 := self.normalized()
	if !format2.On {
		return storageFormat2WordOff
	}
	words := []string{storageFormat2WordOn}
	if format2.Purge {
		words = append(words, storageFormat2WordPurge)
	}
	if format2.Drop {
		words = append(words, storageFormat2WordDrop)
	}
	return strings.Join(words, ", ")
}

// The choice a header's values say: off for none, for more than one, and for one that does not begin with `on`. A word
// a later release adds is passed over.
func parseStorageFormat2Header(values []string) StorageFormat2 {
	if len(values) != 1 {
		return StorageFormat2{}
	}
	words := strings.Split(values[0], ",")
	if strings.TrimSpace(words[0]) != storageFormat2WordOn {
		return StorageFormat2{}
	}
	format2 := StorageFormat2{On: true}
	for _, word := range words[1:] {
		switch strings.TrimSpace(word) {
		case storageFormat2WordPurge:
			format2.Purge = true
		case storageFormat2WordDrop:
			format2.Drop = true
		}
	}
	return format2
}

// A host's gates that take format-2 history whatever §19.11's format2 gate says of new pushes: a held store's, whose
// migrations and recoveries bring what was written elsewhere (the file header's history row). The hosted store's do not
// have it: what a network brings there is its rollout's to admit.
type Format2HistoryGates interface {
	TakesFormat2History() bool
}
