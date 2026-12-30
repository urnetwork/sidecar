//go:build !ios_extension && !sidecar_http

// What a session's own calls wrote, for the check of what a report claims (harness_outcome.go, §31.7). A claim is held to
// this record, and not to the workspace alone: most of what an agent writes for its person is a file of the network.
//
//	network    each save that evs took of evs_write, of write and edit on a path of /evs, and of a script, with its size,
//	           and the files of the commits that a push brought there
//	workspace  what write and edit answer with, and what a script changed (harness_shell_workspace.go)
//	unnamed    a tool may have written files without saying which: another agent, a command of bash or ssh, a git that brought
//	           work back, a tool that isn't sidecar's. No claim is false then for having no record
//	session    the record stands from one prompt to the next, since a report may tell of earlier work. An agent that goes on
//	           from its journal has no record of what came before
//	changes    every change is counted, so that a turn which changed something in silence isn't taken for one that did
//	           nothing (harness_progress.go), and the status line names the last files of them (harness_turn_meter.go)
//
// Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
)

// What a session wrote and ran, to hold its report against.
type harnessWritten struct {
	stateLock sync.Mutex
	// How long each file of the network is, as this session last wrote it.
	places map[EvsPlace]int64
	// The files and folders of the workspace that a script changed.
	scripted map[string]bool
	unnamed  bool
	// The files of the network, and those of the workspace that a file tool wrote, in the order of their first change. What a
	// script does in the workspace is counted alone: most of it is the script's own.
	changed   []harnessWrittenChange
	isChanged map[harnessWrittenChange]bool
	// How many changes there were, of one file too.
	changeCount uint64
	// How many of changed the model was told of by the status line, and how many there were at the last line.
	toldCount int
	lineCount int
	// The session goes on from its journal, which says nothing of what it changed before.
	reopened bool
	// The files that the prompt changed, for its end (harness_run_end.go), and how many changes there were before it.
	prompt            []harnessWrittenChange
	isPrompt          map[harnessWrittenChange]bool
	promptChangeCount uint64
	// The words of each command that the session's scripts and its git ran, and how many there are. Past
	// harnessRanWordCount, or once a tool that isn't sidecar's ran something, no claim of a command is false.
	ran       [][]string
	wordCount int
	isUnheld  bool
}

// A file that a call of the session changed: one of the network, or at held in the workspace.
type harnessWrittenChange struct {
	place EvsPlace
	held  string
}

// Counts a change of a file, and keeps the file once.
func (self *harnessWritten) noteChangeWithLock(change harnessWrittenChange) {
	self.changeCount += 1
	if !self.isPrompt[change] {
		if self.isPrompt == nil {
			self.isPrompt = map[harnessWrittenChange]bool{}
		}
		self.isPrompt[change] = true
		self.prompt = append(self.prompt, change)
	}
	if self.isChanged[change] {
		return
	}
	if self.isChanged == nil {
		self.isChanged = map[harnessWrittenChange]bool{}
	}
	self.isChanged[change] = true
	self.changed = append(self.changed, change)
}

// A file of the workspace that write or edit wrote.
func (self *harnessWritten) wroteHeld(name string) {
	held, err := harnessWorkspacePath(name)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err != nil {
		self.changeCount += 1
		return
	}
	self.noteChangeWithLock(harnessWrittenChange{held: held})
}

// How many changes the session's calls made so far, and whether that is all of them.
func (self *harnessWritten) changes() (count uint64, isKnown bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.changeCount, !self.unnamed
}

// The next status line names the files again, for a context that begins without the results which said so.
func (self *harnessWritten) tellAgain() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.toldCount, self.lineCount = 0, len(self.changed)
}

// The files that the session changed so far, for the status line of the turn that changed one more: the last of them by
// name and how many others there are. Nothing for a turn that changed no other file, and nothing where all of them are the
// turn's own, which its results name. A name that isn't plain is counted.
func (self *harnessAgent) changedSoFar(ctx context.Context) *harnessChangedSoFar {
	written := &self.written
	changed, reopened := func() ([]harnessWrittenChange, bool) {
		written.stateLock.Lock()
		defer written.stateLock.Unlock()
		count, before := len(written.changed), written.lineCount
		written.lineCount = count
		if before == 0 {
			// the results of the turn that changed the first ones name them all
			written.toldCount = count
		}
		if count < 2 || count <= written.toldCount {
			return nil, false
		}
		written.toldCount = count
		return written.changed[:len(written.changed):len(written.changed)], written.reopened
	}()
	soFar := &harnessChangedSoFar{reopened: reopened}
	if len(changed) == 0 {
		return soFar
	}
	memory, standing := self.runMemory(self.run.runId), []string{}
	for _, name := range self.changeNames(ctx, changed) {
		// one that isn't there is told by its count, and so is one that was moved and not changed
		if file := memory.file(name); file == nil || !file.isGone && (file.origin == "" || file.isEdited) {
			standing = append(standing, name)
		}
	}
	for _, name := range standing[max(0, len(standing)-max(0, self.harness.settings.MeterChangedCount)):] {
		if self.run.plainName(name) {
			soFar.names = append(soFar.names, name)
		}
	}
	soFar.more = len(standing) - len(soFar.names)
	soFar.movedCount, soFar.deletedCount = memory.goneCounts()
	return soFar
}

type harnessChangedSoFar struct {
	names                    []string
	more                     int
	movedCount, deletedCount int
	reopened                 bool
}

// The files of changed as tools and people name them, "" for one that has no name now.
func (self *harnessAgent) changeNames(ctx context.Context, changed []harnessWrittenChange) []string {
	var places *EvsPlaces
	if network := self.harness.network; network != nil {
		places = harnessPlacesOf(ctx, network, self.harness.clock.Now())
	}
	names := []string{}
	for _, change := range changed {
		name := change.held
		if name == "" && places != nil {
			name = places.Path(change.place.RepoId, change.place.Path)
		}
		names = append(names, name)
	}
	return names
}

// How many words of commands a session's record holds.
const harnessRanWordCount = 65536

// The tools of sidecar's that write no file, or that say here which.
var harnessWritesNamed = map[string]bool{
	"write": true, "edit": true, HarnessToolUrBash: true, HarnessToolEvsWrite: true, HarnessToolEvsDelete: true, HarnessToolGit: true, HarnessToolJj: true,
	HarnessToolAskPerson: true, AgentToolWorkPlan: true, AgentToolWorkItems: true, AgentToolSummary: true, AgentToolRegister: true,
	AgentToolSend: true, AgentToolBroadcast: true, AgentToolInbox: true, AgentToolClose: true, HarnessToolMemoryNote: true, HarnessToolRecordAppend: true,
	HarnessToolReportProblem: true, HarnessToolSupportSend: true, HarnessToolThreadFile: true, harnessToolContextEdit: true, HarnessToolJobStop: true,
	HarnessToolAgentStop: true, CalendarToolAdd: true, CalendarToolUpdate: true, CalendarToolDelete: true,
}

// A push of more commits than this is recorded as work that nothing names.
const harnessPushedCommitCount = 64

// The commands of git that may bring work back into the workspace's files. A clone's files are nobody's work here.
var harnessGitBringsFiles = map[string]bool{"merge": true, "pull": true, "checkout": true, "switch": true, "restore": true, "reset": true, "stash": true, "mv": true}

// A file of the network that a call of this session wrote, byteCount long, or removed. Nothing for a call that no agent made.
func (self *HarnessCall) wrotePlace(place EvsPlace, byteCount int64, removed bool) {
	if self == nil || self.agent == nil {
		return
	}
	if !removed {
		self.runCounts().wrote(harnessWrittenChange{place: place})
	}
	written := &self.agent.written
	written.stateLock.Lock()
	defer written.stateLock.Unlock()
	written.noteChangeWithLock(harnessWrittenChange{place: place})
	if removed {
		delete(written.places, place)
		return
	}
	if written.places == nil {
		written.places = map[EvsPlace]int64{}
	}
	written.places[place] = byteCount
}

// The files that the commits of a push changed, as its branch has them now. Nothing for a push that moved nothing.
func (self *HarnessCall) wrotePushed(ctx context.Context, repository *GitRepository, push *GitPushResult) {
	if self == nil || self.agent == nil || repository == nil || push == nil || push.UpToDate || push.NewTip == nil {
		return
	}
	remote, err := ParseGitRemoteUrl(repository.Remote())
	if err != nil {
		return
	}
	pushed, err := repository.pushedFiles(ctx, push)
	if err != nil || pushed == nil {
		self.wroteUnnamed()
		return
	}
	for name, byteCount := range pushed {
		self.wrotePlace(EvsPlace{RepoId: remote.RepoId, Path: name}, max(byteCount, 0), byteCount < 0)
	}
}

// Each file that a commit of a push changed, with its size at the branch's new tip, -1 for one that is gone. A merge's own
// changes are its branches'. Nil for a push of too many commits.
func (self *GitRepository) pushedFiles(ctx context.Context, push *GitPushResult) (map[string]int64, error) {
	if harnessPushedCommitCount < len(push.Commits) {
		return nil, nil
	}
	files := map[string]int64{}
	for _, oid := range push.Commits {
		commit, err := self.objects.ReadCommit(ctx, oid)
		if err != nil {
			return nil, err
		}
		if 1 < len(commit.ParentOids) {
			continue
		}
		var from *EvsGitOid
		if len(commit.ParentOids) == 1 {
			if from, err = self.treeOfCommit(ctx, commit.ParentOids[0]); err != nil {
				return nil, err
			}
		}
		changes, err := self.diffPairsAt(ctx, from, &commit.TreeOid, nil)
		if err != nil {
			return nil, err
		}
		for _, change := range changes {
			files[change.OldPath], files[change.NewPath] = -1, -1
		}
	}
	delete(files, "")
	tree, err := self.treeOfCommit(ctx, *push.NewTip)
	if err != nil {
		return nil, err
	}
	sides, err := self.diffTreeSides(ctx, tree)
	if err != nil {
		return nil, err
	}
	for name := range files {
		if side := sides[name]; side != nil {
			content, err := self.diffBlob(ctx, side.oid)
			if err != nil {
				return nil, err
			}
			files[name] = int64(len(content))
		}
	}
	return files, nil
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
	written.changeCount += 1
}

// Something ran that may have written files, and nothing says which.
func (self *HarnessCall) wroteUnnamed() {
	if self != nil && self.agent != nil {
		self.agent.written.hide()
	}
}

// Something that no record names was changed by a command which passed, such as a repository's own files.
func (self *HarnessCall) changedUnnamed() {
	if self == nil || self.agent == nil {
		return
	}
	written := &self.agent.written
	written.stateLock.Lock()
	defer written.stateLock.Unlock()
	written.changeCount += 1
}

// From here on no claim about a file of the workspace is false, since anything may have written it.
func (self *harnessWritten) hide() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.unnamed = true
}

// Notes what a call ran, for a report that says so.
func (self *harnessWritten) noteRan(result *harnessCallResult) {
	call := result.executed
	if call == nil || call.Name == harnessToolBash {
		return
	}
	text := ""
	switch call.Name {
	case HarnessToolUrBash:
		in := struct {
			Command string `json:"command"`
		}{}
		_ = json.Unmarshal(call.Arguments, &in)
		text = in.Command
	case HarnessToolGit, HarnessToolJj:
		in := struct {
			Args []string `json:"args"`
		}{}
		_ = json.Unmarshal(call.Arguments, &in)
		text = call.Name + " " + strings.Join(in.Args, " ")
	default:
		if result.hidesWrites() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.isUnheld = true
		}
		return
	}
	commands := harnessCommandsIn(text)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, words := range commands {
		if self.wordCount += len(words); harnessRanWordCount < self.wordCount {
			self.isUnheld, self.ran = true, nil
			return
		}
		self.ran = append(self.ran, words)
	}
}

// Whether a report may say that it ran text: each command of it has its words, in their order, in one that ran. So a git
// status that a script ran with -C is one.
func (self *harnessWritten) isRun(text string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.isUnheld {
		return true
	}
	commands := harnessCommandsIn(text)
	return len(commands) != 0 && !slices.ContainsFunc(commands, func(claimed []string) bool {
		return !slices.ContainsFunc(self.ran, func(ran []string) bool {
			at := 0
			for _, word := range ran {
				if at < len(claimed) && word == claimed[at] {
					at += 1
				}
			}
			return at == len(claimed)
		})
	})
}

// The words of each command in a script's text, without its quotation marks and the ur before a command of ours.
func harnessCommandsIn(text string) [][]string {
	commands := [][]string{}
	for _, command := range strings.FieldsFunc(text, func(r rune) bool { return strings.ContainsRune("\n;|&", r) }) {
		words := strings.FieldsFunc(command, func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune("\"'`()", r) })
		if 1 < len(words) && words[0] == "ur" {
			words = words[1:]
		}
		if len(words) != 0 {
			commands = append(commands, words)
		}
	}
	return commands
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
	if !isSave || !isAnswer || reply.Refusal != nil {
		return
	}
	for _, change := range saved.Changes {
		place := EvsPlace{RepoId: saved.RepoId, Path: change.Path}
		if !reply.Copied {
			self.wrotePlace(place, int64(len(change.Content)), change.Remove)
		} else if !change.Remove {
			// it is in the agent's copy of the repository, and the record has it once it is pushed
			self.runCounts().wrote(harnessWrittenChange{place: place})
		}
	}
}
