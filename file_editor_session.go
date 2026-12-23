//go:build !ios_extension && !sidecar_http

// Every save compares the file to the version the person opened. A host
// and a local store use the same state transitions and conflict choices.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"path"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar/protocol"
)

// An authorized target is unreachable. A save remains a waiting draft.
var ErrFileHostAway = errors.New("the file's host is offline")

// The version moved after the last read. Never replay a merge over itself.
var ErrFileVersionChanged = errors.New("the file changed again")

// An operation is already pending for this editor session.
var ErrFileEditorBusy = errors.New("a file operation is already in progress")

// A conflict requires a fresh, explicit choice.
var ErrFileConflictChoice = errors.New("resolve the conflict before saving")

// The opaque token binds both path and opened version, including a local
// file's digest. An empty token permits creation only.
type fileEditorVersion struct {
	link           *protocol.FileLink
	size           uint64
	changedSeconds int64
	writer         string
	location       string
	viewOnly       string
	path           string
	token          string
	data           []byte
	// The agents told of the save that made this version, by name.
	told []string
}

// A session-scoped store verifies the person's authority on every call.
// Save writes with compare-and-swap and records the person's attribution.
// Draft and finish operate on the sealed draft with its own version check.
// A finish failure leaves the draft intact for recovery.
type fileEditorStore interface {
	read(context.Context, string) (*fileEditorVersion, error)
	save(context.Context, *fileEditorVersion, []byte) (*fileEditorVersion, error)
	draft(ctx context.Context, base *fileEditorVersion, edit []byte, waiting bool) error
	finish(ctx context.Context, dropped bool) error
}

// A response never carries bytes from another version unless the store
// just authorized the person for that version.
type FileEditorResult struct {
	SessionId           string `json:"session_id,omitempty"`
	DraftId             string `json:"draft_id,omitempty"`
	EditByteCount       int    `json:"edit_byte_count"`
	DraftIntervalMillis int64  `json:"draft_interval_millis"`
	Writer              string `json:"writer,omitempty"`
	ChangedSeconds      int64  `json:"changed_seconds,omitempty"`
	Waiter              string `json:"waiter,omitempty"`
	State               string `json:"state"`
	Path                string `json:"path"`
	Version             string `json:"version"`
	Text                string `json:"text"`
	ReadOnly            string `json:"read_only,omitempty"`
	// What a save tells the person: the file's name in its own place, the version an EVS file has now, and the lines
	// the save added to and removed from the version it replaced.
	Name          string `json:"name,omitempty"`
	VersionNumber uint64 `json:"version_number,omitempty"`
	AddedCount    int    `json:"added_count,omitempty"`
	RemovedCount  int    `json:"removed_count,omitempty"`
	// Where the file lives, as its card says it, and the agents told of the save.
	Location string   `json:"location,omitempty"`
	Told     []string `json:"told,omitempty"`
}

// Takes the file's own name and version from its verified link. A disk file has no version number.
func (self *FileEditorResult) describe(version *fileEditorVersion) {
	self.Name, self.VersionNumber = version.link.GetPath(), version.link.GetVersion()
	self.Location, self.Told = version.location, version.told
}

// Counts what a save changed in the version it replaced.
func (self *FileEditorResult) countLines(before, after []byte) {
	self.AddedCount, self.RemovedCount = 0, 0
	changes, _, _ := gitMyers(before, after, DefaultGitDiffSettings())
	for _, change := range changes {
		self.RemovedCount += change.Count1
		self.AddedCount += change.Count2
	}
}

// State belongs to one editor. Only one operation can use its current
// version, and no lock spans a storage or host call.
type fileEditorSession struct {
	stateLock sync.Mutex
	// A checkpoint or an in-place external edit holds agent writes.
	setHold  func(bool)
	busy     bool
	settings *FileEditorSettings
	store    fileEditorStore
	base     *fileEditorVersion
	conflict *fileEditorVersion
	mine     []byte
	waiting  bool
}

// Serialize every save, retry and draft checkpoint.
func (self *fileEditorSession) begin() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.busy {
		return ErrFileEditorBusy
	}
	self.busy = true
	return nil
}

// Publish the new state to the next caller.
func (self *fileEditorSession) end() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.busy = false
}

// Keep unsaved edits separate from the file. A fresh change supersedes
// any earlier request to save when the host returns.
func (self *fileEditorSession) draft(ctx context.Context, text string) error {
	if err := self.begin(); err != nil {
		return err
	}
	defer self.end()
	data, err := fileEditorDecode(self.base.data, self.settings).encode(text)
	if err != nil {
		return err
	}
	if err := self.store.draft(ctx, self.base, data, false); err != nil {
		return err
	}
	self.mine, self.waiting = data, false
	if self.setHold != nil {
		self.setHold(true)
	}
	return nil
}

// Drop only the draft. History remains available through the restore window.
func (self *fileEditorSession) drop(ctx context.Context) error {
	if err := self.begin(); err != nil {
		return err
	}
	defer self.end()
	if err := self.store.finish(ctx, true); err != nil {
		return err
	}
	self.mine, self.conflict, self.waiting = nil, nil, false
	return nil
}

// A waiting save is the person's earlier explicit request. It runs the
// same read, merge and version checks anew, without overwriting a new draft.
func (self *fileEditorSession) retry(ctx context.Context) (*FileEditorResult, error) {
	if err := self.begin(); err != nil {
		return nil, err
	}
	defer self.end()
	if !self.waiting {
		return nil, ErrFileConflictChoice
	}
	return self.commit(ctx, self.mine, "")
}

// Saves the draft as it stands, with the checks of a Save in the editor.
func (self *fileEditorSession) finish(ctx context.Context) (*FileEditorResult, error) {
	if err := self.begin(); err != nil {
		return nil, err
	}
	defer self.end()
	if self.conflict != nil || self.mine == nil {
		return nil, ErrFileConflictChoice
	}
	return self.commit(ctx, self.mine, "")
}

// Return the bytes and conflict state the session will show next.
func (self *fileEditorSession) result(state string, version *fileEditorVersion, data []byte) *FileEditorResult {
	text := fileEditorDecode(data, self.settings)
	result := &FileEditorResult{State: state, DraftIntervalMillis: self.settings.DraftInterval.Milliseconds(), Writer: version.writer, ChangedSeconds: version.changedSeconds, Path: version.path, Version: version.token, Text: text.text, ReadOnly: text.reason}
	result.describe(version)
	return result
}

// No version is written until a draft checkpoint has succeeded. If the
// host disappears during a conflict, the old choice cannot authorize an
// overwrite of an unseen version.
func (self *fileEditorSession) save(ctx context.Context, text, choice string) (*FileEditorResult, error) {
	if err := self.begin(); err != nil {
		return nil, err
	}
	defer self.end()
	var mine []byte
	var err error
	switch choice {
	case "":
		if self.conflict != nil {
			return nil, ErrFileConflictChoice
		}
		mine, err = fileEditorDecode(self.base.data, self.settings).encode(text)
	case "mine", "theirs", "copy", "resolve":
		if self.conflict == nil {
			return nil, ErrFileConflictChoice
		}
		mine = self.mine
		if choice == "resolve" {
			if fileEditorUnresolved(text) {
				return nil, ErrFileConflictChoice
			}
			mine, err = fileEditorDecode(self.conflict.data, self.settings).encode(text)
		}
	default:
		return nil, ErrFileConflictChoice
	}
	if err != nil {
		return nil, err
	}
	if err := self.store.draft(ctx, self.base, mine, false); err != nil {
		return nil, err
	}
	self.mine, self.waiting = mine, false
	if self.setHold != nil {
		self.setHold(true)
	}
	return self.commit(ctx, mine, choice)
}

// Save mine as a copy never overwrites a sibling. The store uses
// creation-only compare-and-swap and reports a collision to the caller.
func fileEditorCopyPath(name string) string {
	extension := path.Ext(name)
	if extension == path.Base(name) {
		extension = ""
	}
	return strings.TrimSuffix(name, extension) + " (my copy)" + extension
}

// Keep the exact requested bytes for a future retry on a returning host.
func (self *fileEditorSession) wait(ctx context.Context, mine []byte, choice string, err error) (*FileEditorResult, error) {
	if !errors.Is(err, ErrFileHostAway) || choice != "" {
		return nil, err
	}
	if self.waiting {
		return self.result("waiting", self.base, mine), nil
	}
	if err := self.store.draft(ctx, self.base, mine, true); err != nil {
		return nil, err
	}
	self.waiting = true
	return self.result("waiting", self.base, mine), nil
}

// The one merge is over the opening and two current versions. The output
// of a failed compare-and-swap is never used as the input to another merge.
func (self *fileEditorSession) commit(ctx context.Context, mine []byte, choice string) (*FileEditorResult, error) {
	current, err := self.store.read(ctx, self.base.path)
	if err != nil {
		return self.wait(ctx, mine, choice, err)
	}
	if current == nil || current.path != self.base.path || current.token == "" {
		return nil, ErrFileVersionChanged
	}
	if self.base.link != nil {
		original, known := fileLinkIdentity(self.base.link)
		now, ok := fileLinkIdentity(current.link)
		if !known || !ok || original != now {
			return nil, ErrFileVersionChanged
		}
	}
	if choice != "" && current.token != self.conflict.token {
		return nil, ErrFileVersionChanged
	}
	output, previous := mine, current.data
	previousWriter, previousChanged := current.writer, current.changedSeconds
	state := "saved"
	switch choice {
	case "theirs":
		self.base, self.conflict, self.waiting, self.mine = current, nil, false, nil
		if self.setHold != nil {
			self.setHold(false)
		}
		return self.result("draft_kept", current, current.data), nil
	case "copy":
		current, previous = &fileEditorVersion{path: fileEditorCopyPath(current.path)}, nil
		state = "copied"
	case "":
		if self.base.token != current.token && !bytes.Equal(mine, current.data) {
			if fileEditorDecode(current.data, self.settings).reason != "" {
				return nil, ErrFileEditorReadOnly
			}
			merged := fileEditorMerge(self.base.data, mine, current.data)
			if len(merged.Regions) > 0 {
				self.conflict, self.waiting = current, false
				return self.result("conflict", current, merged.Content), nil
			}
			state, output = "merged", merged.Content
		}
	}
	if len(output) > self.settings.EditByteCount {
		return nil, ErrFileEditorReadOnly
	}
	if current.token == "" || !bytes.Equal(output, current.data) {
		// A queued remote save is a single authorization. Consume the
		// durable request before dispatch, keeping the original draft.
		// A host already away before dispatch can queue it anew.
		if store, ok := self.store.(*fileOpenStore); ok && store.route.Host != "" && self.waiting {
			if err := store.draft(ctx, self.base, mine, false); err != nil {
				return nil, err
			}
			self.waiting = false
		}
		current, err = self.store.save(ctx, current, output)
		if err != nil {
			return self.wait(ctx, mine, choice, err)
		}
	}
	// The version is committed even if its thread cannot close immediately.
	self.base, self.conflict, self.waiting = current, nil, false
	if self.setHold != nil {
		self.setHold(false)
	}
	result := self.result(state, current, current.data)
	result.countLines(previous, current.data)
	if state == "merged" {
		result.Writer, result.ChangedSeconds = previousWriter, previousChanged
	}
	if err := self.store.finish(ctx, false); err != nil {
		return result, err
	}
	self.mine = nil
	return result, nil
}
