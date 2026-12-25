//go:build !ios_extension && !sidecar_http

// Which Go apps changed since a caller last asked, for one that polls instead of following (go_app_daemon.go): each
// key's newest change by a count that goes up with every change.

package sidecar

import (
	"slices"
	"strconv"
	"strings"
	"sync"
)

// A Go app that isn't as it was.
type GoAppKeyChange struct {
	Key string `json:"key"`
	// only its log grew
	LogOnly bool `json:"log_only,omitempty"`
}

// The changes of one GoApps. Safe for concurrent use.
type goAppChanges struct {
	// tells this one's counts from another's, as after a restart
	id string

	stateLock sync.Mutex
	count     uint64
	// the last change that named no Go app: any of them may be another
	allCount uint64
	// each key's last change, and its last one that was more than a line in the log
	keyCounts    map[string]uint64
	keyAppCounts map[string]uint64
	// closed at the next change
	updated chan struct{}
}

// Counts nothing yet, under an id that no other start has.
func newGoAppChanges() *goAppChanges {
	return &goAppChanges{id: NewId().String(), keyCounts: map[string]uint64{}, keyAppCounts: map[string]uint64{}, updated: make(chan struct{})}
}

// Counts one change of a Go app, "" for all of them, and wakes who waits.
func (self *goAppChanges) note(key string, logOnly bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.count += 1
	if key == "" {
		self.allCount = self.count
	} else {
		self.keyCounts[key] = self.count
		if !logOnly {
			self.keyAppCounts[key] = self.count
		}
	}
	close(self.updated)
	self.updated = make(chan struct{})
}

// What changed after since, in the keys' order, with the count by now and what is closed at the next change.
func (self *goAppChanges) after(since uint64) (count uint64, all bool, changes []*GoAppKeyChange, updated <-chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for key, keyCount := range self.keyCounts {
		if since < keyCount {
			changes = append(changes, &GoAppKeyChange{Key: key, LogOnly: self.keyAppCounts[key] <= since})
		}
	}
	slices.SortFunc(changes, func(a *GoAppKeyChange, b *GoAppKeyChange) int { return strings.Compare(a.Key, b.Key) })
	return self.count, since < self.allCount, changes, self.updated
}

// A count as a caller keeps it, good for this start alone.
func (self *goAppChanges) cursor(count uint64) string {
	return self.id + "-" + strconv.FormatUint(count, 10)
}

// The count in a cursor of this one's, false for another's and for none.
func (self *goAppChanges) parse(cursor string) (uint64, bool) {
	text, ok := strings.CutPrefix(cursor, self.id+"-")
	count, err := strconv.ParseUint(text, 10, 64)
	return count, ok && err == nil
}
