package main

import (
	"fmt"
	"io"
	"sync"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/goapp"
)

// The start of a terminal's line, and everything after it erased.
const urGoClearLine = "\r\x1b[K"

// One line on the terminal that a build rewrites as it goes on. Safe for concurrent use.
type urGoProgress struct {
	stderr io.Writer

	stateLock sync.Mutex
	shown     bool
}

func (self *urGoProgress) show(progress goapp.BuildProgress) {
	name := sidecar.HarnessSanitizeLine(progress.Name)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.shown = true
	switch progress.Phase {
	case goapp.BuildPhaseModules:
		fmt.Fprintf(self.stderr, "%smodules %d of %d %s", urGoClearLine, progress.DoneCount, progress.TotalCount, name)
	case goapp.BuildPhaseCompile:
		fmt.Fprintf(self.stderr, "%scompiling %d of %d %s", urGoClearLine, progress.DoneCount, progress.TotalCount, name)
	case goapp.BuildPhaseLink:
		fmt.Fprintf(self.stderr, "%slinking", urGoClearLine)
	}
}

// Leaves a clean line for what comes next.
func (self *urGoProgress) clear() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.shown {
		fmt.Fprint(self.stderr, urGoClearLine)
		self.shown = false
	}
}
