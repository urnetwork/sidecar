//go:build !ios_extension && !sidecar_http

// What a session's own calls wrote, for the check of what a report claims (harness_outcome.go, §31.7). A claim is held to
// this record, and not to the workspace alone: most of what an agent writes for its person is a file of the network.
//
//	network    each save that evs took of evs_write, of write and edit on a path of /evs, and of a script, with its size
//	workspace  what write and edit answer with, and what a script changed (harness_shell_workspace.go)
//	unnamed    a tool may have written files without saying which: another agent, a command of bash or ssh, a git that brought
//	           work back, a tool that isn't sidecar's. No claim is false then for having no record
//	session    the record stands from one prompt to the next, since a report may tell of earlier work. An agent that goes on
//	           from its journal has no record of what came before
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
)

type harnessWritten struct {
	stateLock sync.Mutex
	// How long each file of the network is, as this session last wrote it.
	places map[EvsPlace]int64
	// The files and folders of the workspace that a script changed.
	scripted map[string]bool
	unnamed  bool
}

// The tools of sidecar's that write no file, or that say here which.
var harnessWritesNamed = map[string]bool{
	"write": true, "edit": true, HarnessToolUrBash: true, HarnessToolEvsWrite: true, HarnessToolEvsDelete: true, HarnessToolGit: true, HarnessToolJj: true,
	HarnessToolAskPerson: true, AgentToolWorkPlan: true, AgentToolWorkItems: true, AgentToolSummary: true, AgentToolRegister: true,
	AgentToolSend: true, AgentToolBroadcast: true, AgentToolInbox: true, AgentToolClose: true, HarnessToolMemoryNote: true, HarnessToolRecordAppend: true,
	HarnessToolReportProblem: true, HarnessToolSupportSend: true, HarnessToolThreadFile: true, harnessToolContextEdit: true, HarnessToolJobStop: true,
	HarnessToolAgentStop: true, CalendarToolAdd: true, CalendarToolUpdate: true, CalendarToolDelete: true,
}

// The commands of git that may bring work back into the workspace's files. A clone's files are nobody's work here.
var harnessGitBringsFiles = map[string]bool{"merge": true, "pull": true, "checkout": true, "switch": true, "restore": true, "reset": true, "stash": true, "mv": true}

// A file of the network that a call of this session wrote, byteCount long, or removed. Nothing for a call that no agent made.
func (self *HarnessCall) wrotePlace(place EvsPlace, byteCount int64, removed bool) {
	if self == nil || self.agent == nil {
		return
	}
	written := &self.agent.written
	written.stateLock.Lock()
	defer written.stateLock.Unlock()
	if removed {
		delete(written.places, place)
		return
	}
	if written.places == nil {
		written.places = map[EvsPlace]int64{}
	}
	written.places[place] = byteCount
}

// A file or a folder of the workspace that a script is about to change.
func (self *HarnessCall) wroteScripted(held string) {
	if self == nil || self.agent == nil {
		return
	}
	written := &self.agent.written
	written.stateLock.Lock()
	defer written.stateLock.Unlock()
	if written.scripted == nil {
		written.scripted = map[string]bool{}
	}
	written.scripted[held] = true
}

// Something ran that may have written files, and nothing says which.
func (self *HarnessCall) wroteUnnamed() {
	if self != nil && self.agent != nil {
		self.agent.written.hide()
	}
}

func (self *harnessWritten) hide() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.unnamed = true
}

// Whether a call that ran may have written files it doesn't name.
func (self *harnessCallResult) hidesWrites() bool {
	if self.isError {
		return self.commandStarted
	}
	return self.executed != nil && !self.readResult && !(self.builtIn && harnessWritesNamed[self.executed.Name])
}

// How a claim that a file was written stands to what this session wrote. failure is "" for one that holds, and for one that
// can't be known, where isKnown is false.
func (self *harnessAgent) fileClaim(workspace *harnessWorkspace, name string, byteCount string) (isKnown bool, failure string) {
	sizes := append(self.writtenPlaces(name), self.writtenFiles(workspace, name)...)
	if len(sizes) != 0 {
		slices.Sort(sizes)
		if byteCount != "" && !slices.ContainsFunc(sizes, func(size int64) bool { return byteCount == strconv.FormatInt(size, 10) }) {
			return true, fmt.Sprintf("%s has %d bytes", name, sizes[0])
		}
		return true, ""
	}
	self.written.stateLock.Lock()
	defer self.written.stateLock.Unlock()
	if self.written.unnamed {
		return false, ""
	}
	return true, "no recorded write to " + name
}

// How long the files of the workspace are that name names, of those that this session wrote and that stand there: the one at
// its path, as scripts write it with /tmp or without, else those whose path ends in it.
func (self *harnessAgent) writtenFiles(workspace *harnessWorkspace, name string) []int64 {
	held, ok := harnessShellPath(workspace, name)
	if !ok {
		held = name
	}
	held, err := harnessWorkspacePath(held)
	if err != nil {
		return nil
	}
	scripted := func() map[string]bool {
		self.written.stateLock.Lock()
		defer self.written.stateLock.Unlock()
		return maps.Clone(self.written.scripted)
	}()
	files := []string{}
	for above := held; above != "."; above = path.Dir(above) {
		// a folder that a script moved here has the files that it had
		if scripted[above] {
			files = []string{held}
			break
		}
	}
	if self.amplifier.files[held] {
		files = []string{held}
	}
	if len(files) == 0 {
		for _, written := range []map[string]bool{self.amplifier.files, scripted} {
			for file := range written {
				if strings.HasSuffix(file, "/"+held) && !slices.Contains(files, file) {
					files = append(files, file)
				}
			}
		}
	}
	sizes := []int64{}
	for _, file := range files {
		if info, _, err := workspace.Stat(file); err == nil && info.Mode().IsRegular() {
			sizes = append(sizes, info.Size())
		}
	}
	return sizes
}

// How long the files of the network are that name names, of those that this session wrote: the one at its path, in any form
// that a tool takes (CO-261), else those whose path ends in it, as a report calls a file that it told of before.
func (self *harnessAgent) writtenPlaces(name string) []int64 {
	written := func() map[EvsPlace]int64 {
		self.written.stateLock.Lock()
		defer self.written.stateLock.Unlock()
		return maps.Clone(self.written.places)
	}()
	network := self.harness.network
	if network == nil || len(written) == 0 {
		return nil
	}
	places := harnessPlacesOf(context.Background(), network, self.harness.clock.Now())
	sizes := []int64{}
	if rooted := evsPlaceRooted(name); isEvsPlaceText(rooted) {
		if place, err := places.Place("", rooted); err == nil {
			if byteCount, ok := written[EvsPlace{RepoId: place.RepoId, Path: place.Path}]; ok {
				sizes = append(sizes, byteCount)
			}
		}
		return sizes
	}
	if name = path.Clean(name); !fs.ValidPath(name) {
		return nil
	}
	for place, byteCount := range written {
		if strings.HasSuffix(places.Path(place.RepoId, place.Path), "/"+name) {
			sizes = append(sizes, byteCount)
		}
	}
	return sizes
}

// The changes of one save of a script's, where evs took them.
func (self *HarnessCall) wroteSaved(params any, result any) {
	saved, isSave := params.(*ScriptSaveParams)
	reply, isAnswer := result.(*ScriptSaveReply)
	if !isSave || !isAnswer || reply.Refusal != nil || reply.Copied {
		return
	}
	for _, change := range saved.Changes {
		self.wrotePlace(EvsPlace{RepoId: saved.RepoId, Path: change.Path}, int64(len(change.Content)), change.Remove)
	}
}
