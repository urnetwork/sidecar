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
	// The words of each command that the session's scripts and its git ran, and how many there are. Past
	// harnessRanWordCount, or once a tool that isn't sidecar's ran something, no claim of a command is false.
	ran       [][]string
	wordCount int
	isUnheld  bool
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
}

// Something ran that may have written files, and nothing says which.
func (self *HarnessCall) wroteUnnamed() {
	if self != nil && self.agent != nil {
		self.agent.written.hide()
	}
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
	if !isSave || !isAnswer || reply.Refusal != nil || reply.Copied {
		return
	}
	for _, change := range saved.Changes {
		self.wrotePlace(EvsPlace{RepoId: saved.RepoId, Path: change.Path}, int64(len(change.Content)), change.Remove)
	}
}
