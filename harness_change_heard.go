//go:build !ios_extension && !sidecar_http

// What a script did to its files beside what they hold, and that it changed nothing (DESIGN-COMPUTE §31.5; CO-280). Every
// call of an agent that changes something says what, and one that could have changed something and didn't says so first:
//
//	made 2 folders: /evs/shed/new, /evs/shed/new/in
//	Nothing was changed: no line of /evs/shed/a.md fits s/lamp/bulb/
//	Nothing was changed: sed never ran
//	Nothing was changed: the folder /evs/shed/old is there already
//
// It is taken from what the script asked of its files and what came of it, whichever command asked (bash/changes.go), so that
// a command nobody thought of is told of too. That a script was there to change something and never got to it is known from
// its words alone. A script that only read says nothing of changes.

package sidecar

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
)

// The kinds of a script's change, as bash has them.
const (
	harnessAskedWrite  = "write"
	harnessAskedFolder = "folder"
	harnessAskedRemove = "remove"
	harnessAskedMove   = "move"
	harnessAskedLink   = "link"
	harnessAskedMode   = "mode"
	harnessAskedTime   = "time"
)

// A change that a command asked a script's files for.
type HarnessScriptChange struct {
	Kind string
	// By its whole name, and where a moved file is now or what a link leads to.
	Name, To string
	// What was removed or moved is a folder.
	IsFolder bool
	// The permissions of a new mode, and those before it.
	Mode, OldMode fs.FileMode
	// Why it wasn't made, nil for one that was.
	Err error
}

// What a script asked for and was there for. The lock is that of the harnessShellSeen it is in.
type harnessShellAsks struct {
	asked []*HarnessScriptChange
	// The commands that change files, as they began, and those that the script's words have, a redirection as "> a.md".
	begun, meant []string
	// Files that a command left as they are, each with why.
	kept [][2]string
	// The folders that the script made and left empty.
	empty []string
	// What its commands of ur changed, as their tools say it, and whether one changed anything else.
	told    []string
	isOther bool
}

func (self *harnessShellSeen) Changing(command string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !slices.Contains(self.asks.begun, command) {
		self.asks.begun = append(self.asks.begun, command)
	}
}

func (self *harnessShellSeen) Asked(change *HarnessScriptChange) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.asks.asked) < self.settings.ListedCount {
		self.asks.asked = append(self.asks.asked, change)
	}
}

func (self *harnessShellSeen) Kept(name string, reason string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.asks.kept) < self.settings.SearchCount {
		self.asks.kept = append(self.asks.kept, [2]string{name, reason})
	}
}

func (self *harnessShellSeen) Changes(commands []string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asks.meant = commands
}

func (self *harnessShellSeen) Empty(names []string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.asks.empty = names
}

// A command of ur in the script changed something. text is what its tool says of it, "" for one whose own answer does.
func (self *harnessShellSeen) noteTold(text string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if text == "" {
		self.asks.isOther = true
	} else if len(self.asks.told) < self.settings.SaidCount {
		self.asks.told = append(self.asks.told, text)
	}
}

// Whether the script was there to change something.
func (self *harnessShellAsks) isMeant() bool {
	return len(self.begun)+len(self.meant)+len(self.kept) != 0 || slices.ContainsFunc(self.asked, func(change *HarnessScriptChange) bool { return change.Err == nil })
}

// What the script did to folders, links, modes and times, its steps together: a folder that it made and took away again is
// nobody's news. files are its changes of files, which tell of the folders that went with them. isKnown is whether what it
// did to files of a name is among them.
func (self *harnessShellAsks) effects(files []*harnessChange, isKnown func(name string) bool) []*harnessChange {
	effects := []*harnessChange{}
	indexOf := func(name string, isOne func(change *harnessChange) bool) int {
		return slices.IndexFunc(effects, func(change *harnessChange) bool { return change.path == name && isOne(change) })
	}
	isMade := func(change *harnessChange) bool { return !change.removed && change.movedTo == "" }
	for _, asked := range self.asked {
		if asked.Err != nil {
			continue
		}
		change := &harnessChange{path: asked.Name, kind: asked.Kind}
		switch asked.Kind {
		case harnessAskedFolder:
			if at := indexOf(asked.Name, func(change *harnessChange) bool { return change.removed }); 0 <= at {
				effects = slices.Delete(effects, at, at+1)
				continue
			}
			change.isEmpty = slices.Contains(self.empty, asked.Name)
		case harnessAskedLink:
			change.how = " to " + harnessShownName(asked.To)
		case harnessAskedWrite:
			if isKnown(asked.Name) || 0 <= indexOf(asked.Name, isMade) {
				continue
			}
			change.kind, change.stood = "", true
		case harnessAskedRemove:
			effects = slices.DeleteFunc(effects, func(change *harnessChange) bool {
				return change.path == asked.Name && (change.kind == harnessAskedMode || change.kind == harnessAskedTime)
			})
			if at := indexOf(asked.Name, isMade); 0 <= at {
				effects = slices.Delete(effects, at, at+1)
				continue
			}
			if !asked.IsFolder && isKnown(asked.Name) {
				continue
			}
			if change.kind, change.stood, change.removed = "", true, true; asked.IsFolder {
				change.kind = harnessAskedFolder
			}
		case harnessAskedMove:
			for _, one := range effects {
				if one.path == asked.Name {
					one.path = asked.To
				} else if rest, ok := strings.CutPrefix(one.path, asked.Name+"/"); ok {
					one.path = path.Join(asked.To, rest)
				}
			}
			if 0 <= indexOf(asked.To, isMade) || !asked.IsFolder && isKnown(asked.Name) {
				continue
			}
			if change.kind, change.stood, change.removed, change.movedTo = "", true, true, asked.To; asked.IsFolder {
				change.kind = harnessAskedFolder
			}
		case harnessAskedMode:
			if asked.Mode.Perm() == asked.OldMode.Perm() {
				continue
			}
			change.how = fmt.Sprintf("%03o", asked.Mode.Perm())
		case harnessAskedTime:
			if 0 <= indexOf(asked.Name, func(*harnessChange) bool { return true }) {
				continue
			}
		}
		effects = append(effects, change)
	}
	return slices.DeleteFunc(effects, func(change *harnessChange) bool {
		return slices.ContainsFunc(files, func(file *harnessChange) bool {
			at := file.path
			if file.movedTo != "" {
				at = file.movedTo
			}
			switch {
			case change.kind == harnessAskedTime:
				return at == change.path
			case change.kind == harnessAskedMode:
				// a copy has the mode of its original, and a new file that of the script
				return at == change.path && !file.stood && !slices.Contains(self.begun, "chmod") && !slices.Contains(self.begun, "install")
			case change.kind == harnessAskedFolder && change.movedTo != "":
				return file.movedTo != "" && strings.HasPrefix(file.path, change.path+"/")
			case change.kind == harnessAskedFolder && change.removed && file.removed && path.Dir(file.path) == change.path:
				file.isFolderGone = true
				return true
			}
			return false
		})
	})
}

// Why a script that was there to change something changed nothing, "" where its own words say it.
func (self *harnessShellNoter) whyNothing() string {
	asks, settings := &self.seen.asks, self.seen.settings.HarnessNoteSettings
	written, there, taken, reasons := []string{}, []string{}, false, []string{}
	for i, change := range asks.asked {
		switch {
		case change.Err == nil && change.Kind == harnessAskedWrite:
			if slices.ContainsFunc(asks.asked[i:], func(later *HarnessScriptChange) bool {
				return later.Err == nil && later.Kind == harnessAskedRemove && later.Name == change.Name
			}) {
				taken = true
			} else if !slices.Contains(written, change.Name) {
				written = append(written, change.Name)
			}
		case change.Err == nil && change.Kind == harnessAskedFolder:
			taken = true
		case change.Kind == harnessAskedFolder && errors.Is(change.Err, fs.ErrExist) && !slices.Contains(there, change.Name):
			there = append(there, change.Name)
		case change.Err != nil && change.Kind == harnessAskedTime:
			reasons = append(reasons, harnessShownName(change.Name)+" is there already, and only a change of what it holds gives it a new time")
		}
	}
	for _, one := range asks.kept {
		reasons = append(reasons, harnessShownName(one[0])+" "+HarnessSanitizeLine(one[1]))
	}
	switch {
	case self.stderr != "" || self.status != 0:
		return ""
	case len(written) == 1:
		return harnessShownName(written[0]) + " held that already"
	case len(written) != 0:
		return harnessCounted(len(written), "file", "files") + " held that already: " + harnessNoteNames(written, settings)
	case taken:
		return "what the script made it took away again"
	case len(reasons) != 0:
		more := ""
		if 1 < len(reasons) {
			more = fmt.Sprintf(", and %d more of that kind", len(reasons)-1)
		}
		return reasons[0] + more
	case len(there) != 0:
		// the last is the one that was asked for, and the others stand on its way
		return "the folder " + harnessShownName(there[len(there)-1]) + " is there already"
	}
	unbegun := slices.DeleteFunc(slices.Clone(asks.meant), func(command string) bool {
		name, isRedirection := strings.CutPrefix(command, "> ")
		return slices.Contains(asks.begun, command) || isRedirection && slices.ContainsFunc(asks.asked, func(change *HarnessScriptChange) bool {
			return change.Kind == harnessAskedWrite && (change.Name == name || strings.HasSuffix(change.Name, "/"+name))
		})
	})
	if len(unbegun) != 0 {
		return harnessNoteNames(unbegun, settings) + " never ran"
	}
	if len(asks.begun) != 0 {
		return harnessNoteNames(asks.begun, settings) + " found nothing to change"
	}
	return ""
}
