//go:build !ios_extension && !sidecar_http

// The copies of the run's repository that a Harness makes beside it in the agents' container: an attempt's, an idle
// step's and a later item's. Each is a clone, and is removed as its work ends. A daemon that stopped before then left its
// copies there for as long as the container lived, so the next daemon removes them once, before its first run works.
package sidecar

import (
	"context"
	"encoding/hex"
	"regexp"
	"strings"
	"sync"
)

// What a copy is for, in its name.
const (
	harnessCopyAttempt = "attempt"
	harnessCopyIdle    = "idle"
	harnessCopyLater   = "later"
)

var harnessCopyName = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^/tmp/ur-(?:` + harnessCopyAttempt + `|` + harnessCopyIdle + `|` + harnessCopyLater + `)-[0-9a-f]{32}$`)
})

// Lists every copy in the container, one to a line. A pattern that matches nothing prints itself.
const harnessCopyList = `for copy in /tmp/ur-` + harnessCopyAttempt + `-* /tmp/ur-` + harnessCopyIdle + `-* /tmp/ur-` + harnessCopyLater + `-*; do [[ ! -d $copy || -L $copy ]] || printf '%s\n' "$copy"; done`

// The copies this Harness made. It is the container's only one, so any other copy there is an earlier daemon's.
type harnessContainerCopies struct {
	stateLock sync.Mutex
	made      map[string]bool
	swept     bool
}

// The folder of a new copy, noted before it exists so that no sweep takes it for an earlier daemon's.
func (self *harnessContainerCopies) add(kind string, id Id) string {
	directory := "/tmp/ur-" + kind + "-" + hex.EncodeToString(id.Bytes())
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.made == nil {
		self.made = map[string]bool{}
	}
	self.made[directory] = true
	return directory
}

// Whether the caller is the first to ask, and so the one that sweeps.
func (self *harnessContainerCopies) sweep() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	first := !self.swept
	self.swept = true
	return first
}

// Those of the listed folders that are copies and not this Harness's.
func (self *harnessContainerCopies) others(listed string) []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	others := []string{}
	for line := range strings.Lines(listed) {
		if directory := strings.TrimSuffix(line, "\n"); harnessCopyName().MatchString(directory) && !self.made[directory] {
			others = append(others, directory)
		}
	}
	return others
}

// Removes what an earlier daemon left, at this one's first checkout. A copy that stays costs room and nothing else, so
// the run goes on without a word to it.
func (self *harnessAgent) removeLeftCopies(ctx context.Context) {
	copies := &self.harness.copies
	if !copies.sweep() {
		return
	}
	listed, err := self.checkoutCommand(ctx, harnessCopyList)
	if err == nil {
		others := copies.others(listed)
		if len(others) == 0 {
			return
		}
		_, err = self.checkoutCommand(ctx, "rm -rf -- "+strings.Join(others, " "))
	}
	if err != nil {
		self.harness.log.Warningf("[harness]could not remove the copies an earlier daemon left")
	}
}
