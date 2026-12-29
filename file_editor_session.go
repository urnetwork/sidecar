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

// The file's name went in a push that the repo's index has yet to take in, which may have given it another.
var ErrFileNamesIndexing = errors.New("the repo's newest changes are being indexed; try again in a few minutes")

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
	// Who made a repo's version by the word of the version itself (fileWriter), and whether its sealed provenance names
	// an agent.
	writer  string
	byAgent bool
	// Who changed it, once named (file_change.go).
	change   fileChange
	named    bool
	location string
	viewOnly string
	path     string
	token    string
	data     []byte
	// The push that made an EVS file's version, zero for any other file's, and for one a draft or a lease was kept on.
	pushId Id
	// The agents told of the save that made this version, by name.
	told []string
}

// Who changed the version, as the person is told: what the config and their record say, else the agent that the version's
// own provenance names. Of a version with neither only its writer is known, and an id is never said.
//
// A version that no write of the record stands for is left to the person (fileChanges.repo), and an agent's last write may
// not be in the record yet. So the provenance, which the version was pushed with, comes before that.
func (self *fileEditorVersion) changedBy() fileChange {
	if self.byAgent && self.writer != "" && (self.change.by == "" || self.change.by == FileChangedByYou) {
		return fileChange{by: FileChangedByAgent, writer: self.writer, device: self.change.device}
	}
	if self.change.by != "" || self.writer == "" || self.writer == fileWriterPerson {
		return self.change
	}
	if _, err := ParseId(self.writer); err == nil {
		return self.change
	}
	return fileChange{writer: self.writer}
}

// A session-scoped store verifies the person's authority on every call.
// Save writes with compare-and-swap and records the person's attribution.
// Draft and finish operate on the sealed draft with its own version check.
// A finish failure leaves the draft intact for recovery. Keep leaves the
// draft to the person's threads, and the next edit starts one of its own.
// Settle records a save whose answer never came, once the file is seen to
// hold it.
type fileEditorStore interface {
	read(context.Context, string) (*fileEditorVersion, error)
	save(context.Context, *fileEditorVersion, []byte) (*fileEditorVersion, error)
	draft(ctx context.Context, base *fileEditorVersion, edit []byte, waiting bool) error
	finish(ctx context.Context, dropped bool) error
	keep()
	settle(ctx context.Context, base, saved *fileEditorVersion) error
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

// Says on the answer who changed version.
func (self *FileEditorResult) setChange(version *fileEditorVersion) {
	change := version.changedBy()
	self.ChangedBy, self.Writer, self.WriterDevice, self.ChangedSeconds = change.by, change.writer, change.device, version.changedSeconds
}

// Who changed it in the one name a transcript's line has for them: the person, or their other device by its name.
func (self *FileEditorResult) writerName() string {
	switch {
	case self.ChangedBy != FileChangedByYou:
		return self.Writer
	case self.WriterDevice != "":
		return self.WriterDevice
	}
	return fileWriterPerson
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
	// The last save that ended in an error, nil once the file told of it.
	sent *fileSentSave
	// The token of the version that steps on base made in a save nobody answered for, "" for none. They go on from base,
	// since the app has only that one.
	own string
}

// A save with no answer: the version it was sent over, the person's text,
// and what was sent of it, a merge at times. The file may hold it all the
// same, with nothing recorded of it.
type fileSentSave struct {
	over  *fileEditorVersion
	mine  []byte
	text  []byte
	state string
}

// Goes on from a draft of the vault's. One that waits was saved before,
// and nobody heard whether that got through.
func (self *fileEditorSession) resume(base *fileEditorVersion, edit []byte, waiting bool) {
	self.base, self.mine, self.waiting = base, edit, waiting
	if waiting {
		if content, err := self.fileOf(base, edit); err == nil {
			self.sent = &fileSentSave{over: base, mine: edit, text: content, state: "saved"}
		}
	}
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

// Keeps change as the session's draft, against the version that the person opened.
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

// The save nobody answered for, where the file's current version is it. It
// is recorded then. An edit made since goes on from it, so that the
// person's own text never comes back to them as a conflict, unless what was
// sent was a merge that the edit has not seen.
func (self *fileEditorSession) settle(ctx context.Context, current *fileEditorVersion) (*fileSentSave, error) {
	sent := self.sent
	if sent == nil || sent.over.token == current.token {
		return nil, nil
	}
	if !bytes.Equal(sent.text, current.data) {
		self.sent = nil
		return nil, nil
	}
	if err := self.store.settle(ctx, sent.over, current); err != nil {
		return nil, err
	}
	self.sent = nil
	if self.conflict == nil && bytes.Equal(sent.mine, sent.text) {
		self.base = current
	} else if self.conflict == nil && sent.state == "saved" && fileEditIsSteps(self.settings.kind(self.base.path, self.base.data), sent.mine) {
		self.own = current.token
	}
	return sent, nil
}

// Return the bytes and conflict state the session will show next.
func (self *fileEditorSession) result(state string, version *fileEditorVersion, data []byte) *FileEditorResult {
	kind := self.settings.kind(version.path, version.data)
	if fileKindIsBinary(kind) {
		out := &FileEditorResult{State: state, Kind: kind, Path: version.path, Version: version.token}
		self.documentResult(out, version, data)
		out.setChange(version)
		out.describe(version)
		return out
	}
	text := fileEditorDecode(data, self.settings)
	result := &FileEditorResult{Kind: kind, State: state, DraftIntervalMillis: self.settings.DraftInterval.Milliseconds(), Path: version.path, Version: version.token, Text: text.text, ReadOnly: text.reason}
	result.setChange(version)
	result.describe(version)
	return result
}

// No version is written until a draft checkpoint has succeeded. If the
// host disappears during a conflict, the old choice cannot authorize an
// overwrite of an unseen version.
func (self *fileEditorSession) save(ctx context.Context, text, choice string) (*FileEditorResult, error) {
	return self.saveChange(ctx, &fileEditorChange{text: text}, choice)
}

// Saves change against the version that the person opened. choice says what to do with a file that somebody else
// changed meanwhile.
func (self *fileEditorSession) saveChange(ctx context.Context, change *fileEditorChange, choice string) (*FileEditorResult, error) {
	if err := self.begin(); err != nil {
		return nil, err
	}
	defer self.end()
	base, mine := self.base, self.mine
	var err error
	switch choice {
	case "":
		if self.conflict != nil {
			return nil, ErrFileConflictChoice
		}
		mine, err = self.editOf(base, change)
	case "beside":
		// a picture of a kind that can't be written: the edited one is a new file, and the old one stays
		if self.conflict != nil || change.content == nil {
			return nil, ErrFileConflictChoice
		}
		if _, err := fileEditorNamesBeside(self.base.path, change.name); err != nil {
			return nil, err
		}
		self.beside = change.name
		mine, err = self.editOf(base, change)
	case "mine", "theirs", "copy", "resolve":
		if self.conflict == nil {
			return nil, ErrFileConflictChoice
		}
		if choice == "resolve" {
			if fileKindIsBinary(self.settings.kind(self.conflict.path, self.conflict.data)) || fileEditorUnresolved(change.text) {
				return nil, ErrFileConflictChoice
			}
			// what they settled goes on from the version they settled it with
			base = self.conflict
			mine, err = fileEditorDecode(base.data, self.settings).encode(change.text)
		}
	default:
		return nil, ErrFileConflictChoice
	}
	if err != nil {
		return nil, err
	}
	if err := self.store.draft(ctx, base, mine, false); err != nil {
		return nil, err
	}
	self.base, self.mine, self.waiting = base, mine, false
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

// The one merge is over the version the person's text goes on from, their
// text and the current version. The output of a failed compare-and-swap is
// never used as the input to another merge. A choice is for the version it
// was made on: where the file moved past it, nothing is written, and the
// person chooses again over the merge with the version there is now.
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
	current.data = sameFileText(current.data, self.base.data)
	sent, err := self.settle(ctx, current)
	if err != nil {
		return nil, err
	}
	if sent != nil && choice != "theirs" && choice != "copy" && bytes.Equal(mine, sent.mine) {
		// this very save got through the first time
		return self.saved(ctx, sent.state, sent.over, current)
	}
	if sent != nil && choice == "resolve" && bytes.Equal(sent.mine, sent.text) {
		// what they typed since goes on from their own save
		self.conflict = current
	}
	if choice == "beside" {
		return self.commitBeside(ctx, mine)
	}
	over, output, state := current, mine, "saved"
	passed := choice != "" && current.token != self.conflict.token
	if fileKindIsBinary(self.settings.kind(self.base.path, self.base.data)) || fileKindIsBinary(self.settings.kind(current.path, current.data)) {
		if choice != "theirs" && !passed {
			if output, state, err = self.documentOutput(mine, choice, current); err != nil {
				return nil, err
			}
		}
		if passed || output == nil {
			self.nameChange(ctx, current)
			self.conflict, self.waiting = current, false
			return self.result("conflict", current, current.data), nil
		}
	} else if passed || choice == "" && self.base.token != current.token && !bytes.Equal(mine, current.data) {
		if fileEditorDecode(current.data, self.settings).reason != "" {
			return nil, ErrFileEditorReadOnly
		}
		merged := fileEditorMerge(self.base.data, mine, current.data)
		if passed || len(merged.Regions) > 0 {
			self.nameChange(ctx, current)
			self.conflict, self.waiting = current, false
			return self.result("conflict", current, merged.Content), nil
		}
		state, output = "merged", merged.Content
	}
	switch choice {
	case "theirs":
		self.store.keep()
		self.base, self.own, self.conflict, self.waiting, self.mine = current, "", nil, false, nil
		if self.setHold != nil {
			self.setHold(false)
		}
		self.nameChange(ctx, current)
		return self.result("draft_kept", current, current.data), nil
	case "copy":
		over, state = &fileEditorVersion{path: fileEditorCopyPath(current.path)}, "copied"
	}
	if self.settings.refusal(current.path, output) != "" {
		return nil, ErrFileEditorReadOnly
	}
	if over.token == "" || !bytes.Equal(output, over.data) {
		// A queued remote save is a single authorization. Consume the
		// durable request before dispatch, keeping the original draft.
		// A host already away before dispatch can queue it anew.
		if store, ok := self.store.(*fileOpenStore); ok && store.route.Host != "" && self.waiting {
			if err := store.draft(ctx, self.base, mine, false); err != nil {
				return nil, err
			}
			self.waiting = false
		}
		current, err = self.store.save(ctx, over, output)
		if err != nil {
			if over.token != "" {
				self.sent = &fileSentSave{over: over, mine: mine, text: output, state: state}
			}
			return self.wait(ctx, mine, choice, err)
		}
	}
	return self.saved(ctx, state, over, current)
}

// The file holds the person's save of over. The version is committed even
// if its thread cannot close immediately.
func (self *fileEditorSession) saved(ctx context.Context, state string, over, current *fileEditorVersion) (*FileEditorResult, error) {
	self.base, self.own, self.conflict, self.waiting, self.sent = current, "", nil, false, nil
	if self.setHold != nil {
		self.setHold(false)
	}
	named := current
	if state == "merged" {
		named = over
	}
	self.nameChange(ctx, named)
	result := self.result(state, current, current.data)
	result.countLines(self.settings.projected(over.path, over.data), self.settings.projected(current.path, current.data))
	result.setChange(named)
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
		over := &fileEditorVersion{path: name}
		saved, err := self.store.save(ctx, over, content)
		if errors.Is(err, ErrFileVersionChanged) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return self.saved(ctx, "copied", over, saved)
	}
	return nil, ErrFileVersionChanged
}
