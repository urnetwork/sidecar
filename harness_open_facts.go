//go:build !ios_extension && !sidecar_http

// What a run's own calls left open, for the one look at its record before it ends (harness_run_end.go; DESIGN-COMPUTE
// §36.10).
//
//	failed     a change of a file of the network that its tool refused, that a command of a script couldn't make, or that
//	           fitted nothing in it: kept by the file, the last of each. Closed by a change of that same file since, in the
//	           network, in its working copy or in a clone of its repository; for a file that was to move or go, by its being
//	           gone from there; for one that was to be made, by its being there. A person's no is no such one
//	standing   what a call left in the files that it changed, looked up as they are now
//	said       in words of the Harness's own, by turns, plain names, lines and versions. No line of a file and no word that
//	           was searched for stands in one, since it is said outside the marks of what a stranger wrote
//
// It is kept for the prompt at hand and is in no record.

package sidecar

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode/utf8"
)

// How a change that wasn't made is known to be made after all.
type harnessOpenUntil int

const (
	harnessOpenUntilChanged harnessOpenUntil = iota
	harnessOpenUntilGone
	harnessOpenUntilThere
)

type harnessOpenChange struct {
	// The whole name of the file, "" for one that has none here.
	file string
	turn int
	// "edit", "mv", and why in the tool's words, "" for a reason that isn't said again.
	how, why string
	until    harnessOpenUntil
}

// Something that a call left in the files. now is what stands so still, "" for nothing.
type harnessOpenStanding struct {
	key string
	now func(ctx context.Context, look *harnessOpenLook) string
}

// What an end looks things up with.
type harnessOpenLook struct {
	look   *harnessQuietLook
	places *EvsPlaces
}

// How many of each are kept.
const harnessOpenCount = 100

// Keeps a change that wasn't made, in place of an earlier one of the same file.
func (self *harnessRunMemory) failed(change *harnessOpenChange) {
	if self == nil {
		return
	}
	if change.turn == 0 && self.turn != nil {
		change.turn = self.turn()
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.isTried = true
	self.open = slices.DeleteFunc(self.open, func(held *harnessOpenChange) bool { return held.file == change.file && held.file != "" })
	if len(self.open) < harnessOpenCount {
		self.open = append(self.open, change)
	}
}

// Keeps what a call left in the files, in place of what had the same key.
func (self *harnessRunMemory) stands(key string, now func(ctx context.Context, look *harnessOpenLook) string) {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.standing = slices.DeleteFunc(self.standing, func(held *harnessOpenStanding) bool { return held.key == key })
	if len(self.standing) < harnessOpenCount {
		self.standing = append(self.standing, &harnessOpenStanding{key: key, now: now})
	}
}

// The changes in a folder that weren't made, oldest first.
func (self *harnessRunMemory) openIn(folder string) []*harnessOpenChange {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.DeleteFunc(slices.Clone(self.open), func(change *harnessOpenChange) bool { return !harnessIsWithin(change.file, folder) })
}

// The turn at which the next call of the run is made, as its status line numbers it.
func (self *harnessRunMemory) atTurn() int {
	if self == nil || self.turn == nil {
		return 0
	}
	return self.turn()
}

// Begins a prompt's own record: what was open under the one before is no part of its end.
func (self *harnessRunMemory) startPrompt() {
	if self == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.open, self.standing, self.isTried, self.isPlaceChanged, self.looked = nil, nil, false, false, nil
}

// Closes what was open of a file that is another one now.
func (self *harnessRunMemory) closeWithLock(change *harnessChange) {
	if change.before != nil && change.after != nil && *change.before == *change.after {
		return
	}
	self.isPlaceChanged = self.isPlaceChanged || isEvsPlaceText(change.path) || isEvsPlaceText(change.movedTo)
	self.open = slices.DeleteFunc(self.open, func(held *harnessOpenChange) bool {
		return held.file == "" || held.file == change.path && (held.until == harnessOpenUntilChanged || change.removed)
	})
}

// Closes what was open of a file of the workspace that write or edit wrote.
func (self *harnessRunMemory) wroteHeld(name string, workspace *harnessWorkspace) {
	if self == nil {
		return
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closeWithLock(&harnessChange{path: name})
	}()
	if held, err := harnessWorkspacePath(name); err == nil {
		self.closeCloned(harnessPathInClone(workspace, held))
	}
}

// Whether the prompt tried to change something and changed no file of the network.
func (self *harnessRunMemory) isInVain() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.isTried && !self.isPlaceChanged
}

// Closes what was open of a file of a repository that a clone of it holds changed, inRepo being its path there.
func (self *harnessRunMemory) closeCloned(inRepo string) {
	if self == nil || inRepo == "" {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.open = slices.DeleteFunc(self.open, func(held *harnessOpenChange) bool {
		_, rest, ok := strings.Cut(strings.TrimPrefix(held.file, evsPlaceRoot+"/"), "/")
		return ok && rest == inRepo && held.until == harnessOpenUntilChanged
	})
}

// The path that a file of the workspace has in the clone that it is in, "" for one that is in none.
func harnessPathInClone(workspace *harnessWorkspace, held string) string {
	if workspace == nil {
		return ""
	}
	for folder := path.Dir(held); ; folder = path.Dir(folder) {
		if _, _, err := workspace.Stat(path.Join(folder, ".git")); err == nil {
			if folder == "." {
				return held
			}
			return strings.TrimPrefix(held, folder+"/")
		}
		if folder == "." || folder == "/" {
			return ""
		}
	}
}

// What a script's commands couldn't do to files of the network, and what sed fitted nowhere in.
func (self *harnessShellNoter) failed() {
	for _, one := range self.seen.failed {
		name := one.names[0]
		until := harnessOpenUntilChanged
		switch one.command {
		case "mv":
			if until = harnessOpenUntilGone; len(one.names) == 1 {
				until = harnessOpenUntilThere
			}
		case "rm", "rmdir":
			until = harnessOpenUntilGone
		case "cp", "ln", "install", "mkdir", "touch":
			until = harnessOpenUntilThere
		}
		if !isEvsPlaceText(name) && len(one.names) == 2 {
			// a file of the run's own that didn't get to its person
			name, until = one.names[1], harnessOpenUntilThere
		}
		if !isEvsPlaceText(name) || one.reason == "File exists" || until == harnessOpenUntilGone && self.memory.isHeldDeletion(name) {
			continue
		}
		how := one.command
		if how == "" {
			how = "the script's >"
		}
		self.memory.failed(&harnessOpenChange{file: name, how: how, why: one.reason, until: until})
	}
	for _, one := range self.seen.unchanged {
		if isEvsPlaceText(one[0]) {
			self.memory.failed(&harnessOpenChange{file: one[0], how: harnessOpenSed})
		}
	}
}

const harnessOpenSed = "sed"

// The words between quotation marks in a reason.
var harnessQuotedPattern = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`"([^"]*)"|'([^']*)'`) })

// Why a change failed, as it may stand among the Harness's own words: "" where a name in it isn't plain.
func (self *harnessAgent) openReason(why string) string {
	why = HarnessSanitizeLine(why)
	if harnessOpenReasonLength < utf8.RuneCountInString(why) || self.run.checkedText(why) != why {
		return ""
	}
	for _, quoted := range harnessQuotedPattern().FindAllStringSubmatch(why, -1) {
		if name := quoted[1] + quoted[2]; name != "" && !harnessPlainName(name) {
			return ""
		}
	}
	return why
}

const harnessOpenReasonLength = 200

// What the calls of the prompt left open by the files as they are now: the changes that weren't made, those of one kind and
// one turn together, and what others left standing.
func (self *harnessAgent) openFacts(ctx context.Context) (failed []string, left []string) {
	memory := self.runMemory(self.run.runId)
	memory.stateLock.Lock()
	changes, standing := slices.Clone(memory.open), slices.Clone(memory.standing)
	memory.stateLock.Unlock()
	if len(changes) == 0 && len(standing) == 0 {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, DefaultHarnessShellNoteSettings().Time)
	defer cancel()
	look := &harnessOpenLook{}
	if network := self.harness.network; network != nil {
		call := self.newLoopCall(self.run, &HarnessPiToolCall{Name: "read"})
		ctx = harnessCallContext(ctx, call)
		look.look = newHarnessQuietLook(network, self.harness.clock, &harnessShellGuard{network: network, call: call})
		look.places = harnessPlacesOf(ctx, network, self.harness.clock.Now())
	}
	type group struct {
		*harnessOpenChange
		names []string
	}
	groups := []*group{}
	for _, change := range changes {
		// a file that a change in it was meant for and that isn't there was a wrong name
		if wants := change.until == harnessOpenUntilThere; change.how != "write" && change.how != HarnessToolEvsWrite {
			if isThere, isKnown := look.isThere(ctx, change.file); isKnown && isThere == wants {
				continue
			}
		}
		name := "a file"
		if self.run.plainName(change.file) {
			name = change.file
		}
		at := slices.IndexFunc(groups, func(one *group) bool {
			return one.turn == change.turn && one.how == change.how && one.why == change.why && one.until == change.until
		})
		if at < 0 {
			at, groups = len(groups), append(groups, &group{harnessOpenChange: change})
		}
		if !slices.Contains(groups[at].names, name) {
			groups[at].names = append(groups[at].names, name)
		}
	}
	for _, one := range groups {
		names := harnessNoteNames(one.names, DefaultHarnessNoteSettings())
		if one.how == harnessOpenSed {
			failed = append(failed, fmt.Sprintf("turn %d: sed changed nothing in %s, and nothing was changed there since", one.turn, names))
			continue
		}
		fact := fmt.Sprintf("turn %d: %s of %s failed", one.turn, one.how, names)
		if why := self.openReason(one.why); why != "" {
			fact += ": " + strings.TrimSuffix(why, ".")
		}
		if one.until == harnessOpenUntilGone {
			fact += map[bool]string{true: ". The file is where it was", false: ". The files are where they were"}[len(one.names) == 1]
		}
		failed = append(failed, fact)
	}
	for _, one := range standing {
		if fact := one.now(ctx, look); fact != "" {
			left = append(left, fact)
		}
	}
	return failed, left
}

// A file as it is now, nil for one that isn't there or isn't to be read here.
func (self *harnessOpenLook) read(ctx context.Context, name string) *harnessShellRead {
	if self.look == nil {
		return nil
	}
	place, err := self.places.Place("", name)
	if err != nil || place.Path == "" || place.Ref != "" {
		return nil
	}
	return self.look.read(ctx, harnessShellPlace{repoId: place.RepoId, path: place.Path}, 0)
}

// Whether something stands at a whole name now, and whether that is known.
func (self *harnessOpenLook) isThere(ctx context.Context, name string) (isThere bool, isKnown bool) {
	if self.look == nil {
		return false, false
	}
	place, err := self.places.Place("", name)
	if err != nil || place.Path == "" {
		return false, false
	}
	names := self.look.names(ctx, harnessShellPlace{repoId: place.RepoId, ref: place.Ref, path: path.Dir(place.Path)})
	if names == nil {
		return false, false
	}
	base := path.Base(place.Path)
	return slices.Contains(names, base) || slices.Contains(names, base+"/"), true
}

// What a call that a tool refused was to change, "" for none that has a name.
func harnessRefusedFile(result *harnessCallResult, places *EvsPlaces) string {
	args := struct {
		Path string `json:"path"`
		Repo string `json:"repo"`
	}{}
	if json.Unmarshal(result.toolCall.Arguments, &args) != nil || args.Path == "" {
		return ""
	}
	if places == nil || args.Repo == "" && !isEvsPlaceText(args.Path) {
		return args.Path
	}
	place, err := places.Place(args.Repo, args.Path)
	if err != nil || place.Path == "" {
		return args.Path
	}
	return places.Path(place.RepoId, place.Path)
}

// The files in the agent's own folder that its last message names, where nothing of its person's was changed: they get
// none of them. None where the folder is a checkout, which is where that agent's work belongs.
func (self *harnessAgent) keptToItself(answer string) []string {
	memory, workspace := self.runMemory(self.run.runId), self.workspace
	memory.stateLock.Lock()
	isPlaceChanged := memory.isPlaceChanged
	memory.stateLock.Unlock()
	if isPlaceChanged || workspace == nil || self.harness.network == nil {
		return nil
	}
	names := []string{}
	for _, name := range harnessShellNamePattern().FindAllString(answer, -1) {
		name = strings.TrimRight(name, ".,:;")
		held, ok := harnessShellPath(workspace, name)
		if !ok || slices.Contains(names, name) || !self.run.plainName(name) {
			continue
		}
		if info, _, err := workspace.Stat(held); err != nil || !info.Mode().IsRegular() || harnessPathInClone(workspace, held) != "" {
			continue
		}
		names = append(names, name)
	}
	return names
}

var harnessShellNamePattern = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(regexp.QuoteMeta(harnessShellFolder) + "/[^\\s'\"`)\\]>*]+")
})
