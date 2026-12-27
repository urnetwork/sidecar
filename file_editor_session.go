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
	// The device that signed it, in a repo.
	signerId Id
	// Who changed it, once named (file_change.go).
	change   fileChange
	named    bool
	location string
	viewOnly string
	path     string
	token    string
	data     []byte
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
	// Who changed it, as a FileCard says it.
	ChangedBy      string `json:"changed_by,omitempty"`
	Writer         string `json:"writer,omitempty"`
	WriterDevice   string `json:"writer_device,omitempty"`
	ChangedSeconds int64  `json:"changed_seconds,omitempty"`
	Waiter         string `json:"waiter,omitempty"`
	State          string `json:"state"`
	Path           string `json:"path"`
	Version        string `json:"version"`
	Text           string `json:"text"`
	ReadOnly       string `json:"read_only,omitempty"`
	// A FileKind value, "" where nobody told. A file that isn't text has no Text but its bytes, and of what isn't saved
	// the steps on them, or the whole file as another app left it.
	Kind    string `json:"kind,omitempty"`
	Content []byte `json:"content,omitempty"`
	Steps   []byte `json:"steps,omitempty"`
	Edited  []byte `json:"edited,omitempty"`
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
	// the new file that an edited picture becomes, for the save that is being made
	beside string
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
	return self.draftChange(ctx, &fileEditorChange{text: text})
}

func (self *fileEditorSession) draftChange(ctx context.Context, change *fileEditorChange) error {
	if err := self.begin(); err != nil {
		return err
	}
	defer self.end()
	data, err := self.editOf(self.base, change)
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

// Says who changed the version that the person is shown next.
func (self *fileEditorSession) nameChange(ctx context.Context, version *fileEditorVersion) {
	if store, ok := self.store.(*fileOpenStore); ok && store.sidecar != nil {
		store.sidecar.nameFileChange(ctx, version)
	}
}

// Return the bytes and conflict state the session will show next.
func (self *fileEditorSession) result(state string, version *fileEditorVersion, data []byte) *FileEditorResult {
	kind := self.settings.kind(version.path, version.data)
	if fileKindIsBinary(kind) {
		out := &FileEditorResult{State: state, Kind: kind, ChangedBy: version.change.by, Writer: version.change.writer, WriterDevice: version.change.device, ChangedSeconds: version.changedSeconds, Path: version.path, Version: version.token}
		self.documentResult(out, version, data)
		return out
	}
	text := fileEditorDecode(data, self.settings)
	return &FileEditorResult{Kind: kind, State: state, DraftIntervalMillis: self.settings.DraftInterval.Milliseconds(), ChangedBy: version.change.by, Writer: version.change.writer, WriterDevice: version.change.device, ChangedSeconds: version.changedSeconds, Path: version.path, Version: version.token, Text: text.text, ReadOnly: text.reason}
}

// No version is written until a draft checkpoint has succeeded. If the
// host disappears during a conflict, the old choice cannot authorize an
// overwrite of an unseen version.
func (self *fileEditorSession) save(ctx context.Context, text, choice string) (*FileEditorResult, error) {
	return self.saveChange(ctx, &fileEditorChange{text: text}, choice)
}

func (self *fileEditorSession) saveChange(ctx context.Context, change *fileEditorChange, choice string) (*FileEditorResult, error) {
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
		mine, err = self.editOf(self.base, change)
	case "beside":
		// a picture of a kind that can't be written: the edited one is a new file, and the old one stays
		if self.conflict != nil || change.content == nil {
			return nil, ErrFileConflictChoice
		}
		if _, err := fileEditorNamesBeside(self.base.path, change.name); err != nil {
			return nil, err
		}
		self.beside = change.name
		mine, err = self.editOf(self.base, change)
	case "mine", "theirs", "copy", "resolve":
		if self.conflict == nil {
			return nil, ErrFileConflictChoice
		}
		mine = self.mine
		if choice == "resolve" {
			if fileKindIsBinary(self.settings.kind(self.conflict.path, self.conflict.data)) || fileEditorUnresolved(change.text) {
				return nil, ErrFileConflictChoice
			}
			mine, err = fileEditorDecode(self.conflict.data, self.settings).encode(change.text)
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
	if choice != "" && choice != "beside" && current.token != self.conflict.token {
		return nil, ErrFileVersionChanged
	}
	if choice == "beside" {
		return self.commitBeside(ctx, mine)
	}
	var output []byte
	if choice != "theirs" && (choice != "" || self.base.token == current.token || !fileEditIsSteps(self.settings.kind(self.base.path, self.base.data), mine)) {
		// steps on a file that changed since are made on that one, below
		if output, err = self.fileOf(self.base, mine); err != nil {
			return nil, err
		}
	}
	previous := current
	state := "saved"
	switch choice {
	case "theirs":
		self.base, self.conflict, self.waiting, self.mine = current, nil, false, nil
		if self.setHold != nil {
			self.setHold(false)
		}
		self.nameChange(ctx, current)
		return self.result("draft_kept", current, current.data), nil
	case "copy":
		current = &fileEditorVersion{path: fileEditorCopyPath(current.path)}
		state = "copied"
	case "":
		if self.base.token == current.token {
			break
		}
		if fileKindIsBinary(self.settings.kind(self.base.path, self.base.data)) || fileKindIsBinary(self.settings.kind(current.path, current.data)) {
			if output != nil && bytes.Equal(output, current.data) {
				break
			}
			merged, ok := self.mergeDocument(mine, current)
			if !ok {
				self.nameChange(ctx, current)
				self.conflict, self.waiting = current, false
				return self.result("conflict", current, current.data), nil
			}
			state, output = "merged", merged
		} else if !bytes.Equal(mine, current.data) {
			if fileEditorDecode(current.data, self.settings).reason != "" {
				return nil, ErrFileEditorReadOnly
			}
			merged := fileEditorMerge(self.base.data, mine, current.data)
			if len(merged.Regions) > 0 {
				self.nameChange(ctx, current)
				self.conflict, self.waiting = current, false
				return self.result("conflict", current, merged.Content), nil
			}
			state, output = "merged", merged.Content
		}
	}
	if self.settings.refusal(current.path, output) != "" {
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
	named := current
	if state == "merged" {
		named = previous
	}
	self.nameChange(ctx, named)
	result := self.result(state, current, current.data)
	result.ChangedBy, result.Writer, result.WriterDevice, result.ChangedSeconds = named.change.by, named.change.writer, named.change.device, named.changedSeconds
	if err := self.store.finish(ctx, false); err != nil {
		return result, err
	}
	self.mine = nil
	return result, nil
}

// Makes the edited picture a new file beside the open one, under the first name that nobody has. It is the open file
// then.
func (self *fileEditorSession) commitBeside(ctx context.Context, content []byte) (*FileEditorResult, error) {
	names, err := fileEditorNamesBeside(self.base.path, self.beside)
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		saved, err := self.store.save(ctx, &fileEditorVersion{path: name}, content)
		if errors.Is(err, ErrFileVersionChanged) {
			continue
		}
		if err != nil {
			return nil, err
		}
		self.base, self.waiting = saved, false
		if self.setHold != nil {
			self.setHold(false)
		}
		result := self.result("copied", saved, saved.data)
		if err := self.store.finish(ctx, false); err != nil {
			return result, err
		}
		self.mine = nil
		return result, nil
	}
	return nil, ErrFileVersionChanged
}
