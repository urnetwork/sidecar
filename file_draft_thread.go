//go:build !ios_extension && !sidecar_http

// Finish, Drop and Restore of an editor's draft in the review (§36.12, §36.13, §39.16). The thread never carries the
// draft's text, so the decision is made on the sealed draft, which closes or reopens its own thread.
package sidecar

import (
	"context"
	"encoding/json"
)

// The person's drafts as a review decides about them.
type fileDraftReview struct {
	vault    fileDraftVault
	clock    Clock
	settings *FileEditorSettings
	// Withdraws this device's waiting save of a draft.
	forget func(Id)
	// Saves a draft on the file at a path, with the editor's conflict check.
	save func(ctx context.Context, id Id, path string) error
}

// Saves the draft as the file's new version, which closes its thread. Changes that need the person's choice leave both
// the draft and its thread as they were.
func (self *fileDraftReview) finish(ctx context.Context, thread *Thread) error {
	checkpoint, err := self.checkpoint(ctx, thread)
	if err != nil {
		return err
	}
	if checkpoint.body.DroppedMillis != 0 {
		return ErrFileDraftChanged
	}
	return self.save(ctx, thread.Id, thread.Where.Paths[0])
}

// Reopens a dropped draft inside its window, with its edit as it was, and its thread with it.
func (self *fileDraftReview) restore(ctx context.Context, thread *Thread) error {
	checkpoint, err := self.checkpoint(ctx, thread)
	if err != nil {
		return err
	}
	return checkpoint.reopen(ctx, thread.Where.Paths[0])
}

// Discards a draft, whose bytes stay for Restore. The file keeps the version it has.
func (self *fileDraftReview) drop(ctx context.Context, thread *Thread) error {
	checkpoint, err := self.checkpoint(ctx, thread)
	if err != nil {
		return err
	}
	if checkpoint.body.DroppedMillis != 0 {
		// an earlier drop ended before its thread closed
		return self.vault.close(ctx, thread.Id, true)
	}
	if err := checkpoint.finish(ctx, true); err != nil {
		return err
	}
	self.forget(thread.Id)
	return nil
}

// The draft the thread names. It is checked as the editor checks one, against the file it says it edits: no file is
// read or written here, so the thread's path has to be that file's.
func (self *fileDraftReview) checkpoint(ctx context.Context, thread *Thread) (*fileDraftCheckpoint, error) {
	if !thread.isEditorDraft() {
		return nil, ErrFileDraftChanged
	}
	data, version, err := self.vault.load(ctx, thread.Id)
	if err != nil {
		return nil, err
	}
	held := &fileDraftBody{}
	if json.Unmarshal(data, held) != nil || version == 0 {
		return nil, ErrFileDraftChanged
	}
	body, err := fileDraftDecode(data, thread.Id, held.File, thread.Where.Paths[0], self.settings, self.clock.Now())
	if err != nil {
		return nil, err
	}
	return &fileDraftCheckpoint{id: thread.Id, version: version, vault: self.vault, clock: self.clock, body: body, filed: true}, nil
}

// What Finish, Drop and Restore of a draft say before the person confirms.
func (self *Harness) previewDraft(decision *threadDecision, choice *ThreadChoice) error {
	threads, ok := self.threads.store.(*harnessSidecarThreads)
	if !ok {
		return ErrThreadNeedsOwner
	}
	if t := decision.version.Thread; choice.Verb == ThreadFinish &&
		(decision.version.Flagged || !t.isEditorDraft() || !fileNameRooted(t.Where.Paths[0])) {
		// a session's own name for a file means nothing outside that session
		return ErrThreadNeedsOwner
	}
	drafts, err := threads.sidecar.personDrafts(threads.sidecar.fileEditorSettings())
	if err != nil {
		return err
	}
	vault, err := drafts.local()
	if err != nil {
		return err
	}
	decision.draft = &fileDraftReview{vault: vault, clock: threads.sidecar.clock, settings: drafts.settings, forget: threads.sidecar.forgetSave,
		save: threads.sidecar.finishFileDraft}
	line := "Discard these unsaved changes. The file keeps its saved version. Restore within 30 days."
	switch choice.Verb {
	case ThreadFinish:
		line = "Save these changes as the file's new version. If the file changed too, both changes are kept, or you choose."
	case ThreadRestore:
		line = "Reopen this draft. The file changes only when you save it."
	}
	decision.preview.Lines = append(decision.preview.Lines, line)
	return nil
}
