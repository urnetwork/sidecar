//go:build !ios_extension && !sidecar_http

// Keep the file and the thread separate. Recheck the consented vault and
// the same enrolled person and device before every operation.
package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

// The only production store of editor drafts. No argument contains a vault
// name, host path, network, run, agent, signer or arbitrary destination.
type filePersonDrafts struct {
	sidecar  *Sidecar
	device   Id
	vault    Id
	settings *FileEditorSettings
}

// The caller is already bound to the device holding this record.
func (self *Sidecar) personDrafts(settings *FileEditorSettings) (*filePersonDrafts, error) {
	record, err := self.Record()
	if err != nil {
		return nil, err
	}
	writer := record.writer
	auth := writer.auth()
	vault, ok := recordProgramVault(auth, writer.sidecarId)
	if !ok {
		return nil, recordVaultWaiting(auth, writer.sidecarId, ErrThreadVaultUnavailable)
	}
	return &filePersonDrafts{sidecar: self, device: writer.sidecarId, vault: vault, settings: settings}, nil
}

// The drafts of a person who opens a file to edit it. Where they have no
// vault yet, this device makes it (§11.12): the person's own act is the yes
// it takes, as it is when ur install turns a harness's recording on.
func (self *Sidecar) makePersonDrafts(ctx context.Context, settings *FileEditorSettings) (*filePersonDrafts, error) {
	drafts, err := self.personDrafts(settings)
	if !errors.Is(err, ErrThreadVaultUnavailable) {
		return drafts, err
	}
	if makeErr := self.FileMemberVaultConfirmed(ctx); makeErr != nil {
		return nil, fmt.Errorf("%w: %w", err, makeErr)
	}
	return self.personDrafts(settings)
}

// A locked, logged-out, re-enrolled or nonconsenting device cannot use
// an editor that it happened to leave open.
func (self *filePersonDrafts) repo() (*EvsRepo, error) {
	current, err := self.sidecar.personDrafts(self.settings)
	if err != nil {
		return nil, err
	}
	if current.device != self.device || current.vault != self.vault {
		return nil, ErrThreadVaultUnavailable
	}
	client := self.sidecar.EvsClient()
	if client == nil {
		return nil, ErrThreadVaultUnavailable
	}
	repo := client.Repo(current.vault)
	row, err := repo.repoRow()
	if err != nil {
		return nil, err
	}
	if row.GetKind() != protocol.RepoKind_REPO_KIND_VAULT {
		return nil, ErrThreadVaultUnavailable
	}
	return repo, nil
}

// Reject a large, malformed or separately replaced checkpoint before it
// can be decoded or presented. A partial read is never a draft.
type fileBoundedContent struct {
	buffer bytes.Buffer
	limit  int
}

// Respect the declared byte limit even when the source streams in chunks.
func (self *fileBoundedContent) Write(data []byte) (int, error) {
	if len(data) > self.limit-self.buffer.Len() {
		return 0, ErrFileEditorReadOnly
	}
	return self.buffer.Write(data)
}

// An opaque lowercase identifier is the entire suffix.
func fileDraftPath(id Id) string { return vaultDraftPrefix + hex.EncodeToString(id[:]) }

// Live checked reads only. A sealed draft still has to match the
// current file identity before it can be used.
func (self *filePersonDrafts) load(ctx context.Context, id Id) ([]byte, uint64, error) {
	repo, err := self.repo()
	if err != nil {
		return nil, 0, err
	}
	if id == (Id{}) {
		return nil, 0, ErrFileDraftChanged
	}
	body := &fileBoundedContent{limit: self.settings.DraftByteCount}
	info, err := repo.ReadHead(ctx, &EvsReadArgs{Path: fileDraftPath(id), Fresh: true, NoWait: true}, body)
	if err != nil {
		return nil, 0, err
	}
	if info == nil || info.Version == 0 || info.Kind != protocol.EvsEntryKind_EVS_ENTRY_FILE || info.Size != uint64(body.buffer.Len()) {
		return nil, 0, ErrFileDraftChanged
	}
	if _, err := self.repo(); err != nil {
		return nil, 0, err
	}
	return body.buffer.Bytes(), info.Version, nil
}

// The direct path write commits exactly this version, with no queued
// substitute that could race a newer checkpoint from another device.
func (self *filePersonDrafts) replace(ctx context.Context, id Id, version uint64, data BlobSource) (uint64, error) {
	repo, err := self.repo()
	if err != nil {
		return 0, err
	}
	if id == (Id{}) || data != nil && int64(self.settings.DraftByteCount) < data.Size() || version == 0 && data == nil {
		return 0, ErrFileDraftChanged
	}
	write := &EvsPathWrite{Path: fileDraftPath(id), IfBaseVersion: &version, Remove: data == nil}
	if data != nil {
		write.Content = data
	}
	result, err := repo.WritePaths(withEvsWriteKept(ctx), &EvsWritePathsArgs{Writes: []*EvsPathWrite{write}, insists: true})
	if err != nil {
		var conflict *EvsPathConflictError
		if errors.Is(err, ErrEvsPathMoved) || errors.As(err, &conflict) {
			return 0, ErrFileDraftChanged
		}
		return 0, fileEvsEditError(err)
	}
	if result == nil || len(result.PathVersions) != 1 {
		return 0, ErrFileDraftChanged
	}
	return result.PathVersions[0], nil
}

// Use the daemon's shared thread store, including its pending changes.
func (self *filePersonDrafts) threads() (HarnessThreads, error) {
	if _, err := self.repo(); err != nil {
		return nil, err
	}
	harness, err := self.sidecar.Harness()
	if err != nil {
		return nil, err
	}
	if harness == nil || harness.threads == nil {
		return nil, ErrHarnessThreadsUnavailable
	}
	return harness.threads.store, nil
}

// The name a person knows a draft's file by: an EVS file's inside its repo, and any other's whole path.
func fileDraftName(name string) string {
	if parts := strings.SplitN(name, "/", 5); len(parts) == 5 && parts[0] == "ur:" {
		return parts[4]
	}
	return name
}

// A new checkpoint files one work thread. Explicitly restoring a dropped
// checkpoint reopens the same thread and only the same target.
func (self *filePersonDrafts) file(ctx context.Context, id Id, name string) error {
	store, err := self.threads()
	if err != nil {
		return err
	}
	now := store.Now().UnixMilli()
	thread := &Thread{Id: id, Kind: ThreadKindWork, What: ThreadWhatEditorDraft, Source: ThreadSource{Kind: ThreadSourceFolder, SidecarId: &self.device}, Title: threadTextCut("Draft of "+fileDraftName(name)+", not saved", store.Settings().TitleMaxCharCount), Where: ThreadWhere{Paths: []string{name}}, OpenedMillis: now, ActivityMillis: now, State: ThreadStateOpen, WaitsOn: ThreadWaitsOnPerson}
	filed, err := store.File(withEvsWriteKept(ctx), &ThreadFileArgs{Thread: thread, Source: RecordSourceApprover})
	if err != nil {
		return fileEvsEditError(err)
	}
	if filed == nil || filed.Version == nil || filed.Version.Thread.Id != id {
		return ErrFileDraftChanged
	}
	if !filed.KeptDropped {
		return nil
	}
	_, err = store.Change(ctx, id, RecordSourceApprover, func(current *Thread) error {
		if current.What != ThreadWhatEditorDraft || current.State != ThreadStateDropped || len(current.Where.Paths) != 1 || current.Where.Paths[0] != name {
			return ErrFileDraftChanged
		}
		current.State, current.Close, current.ActivityMillis = ThreadStateOpen, nil, now
		return nil
	})
	return err
}

// Only the person finishes or drops the draft. The thread carries no
// bytes from either file or from the still-recoverable checkpoint.
func (self *filePersonDrafts) close(ctx context.Context, id Id, dropped bool) error {
	store, err := self.threads()
	if err != nil {
		return err
	}
	state, evidence := ThreadStateFinished, ThreadEvidenceFinished
	if dropped {
		state, evidence = ThreadStateDropped, ThreadEvidenceDropped
	}
	_, err = store.Close(ctx, id, state, &ThreadClose{By: ThreadCloserPerson, AtMillis: store.Now().UnixMilli(), Evidence: evidence}, RecordSourceApprover)
	return err
}

// A path may have more than one draft. Surface the ids for a person to
// choose. A match never substitutes one draft's body for another.
func (self *filePersonDrafts) sharedMatches(ctx context.Context, name string) ([]Id, error) {
	store, err := self.threads()
	if err != nil {
		return nil, err
	}
	held, err := store.List(ctx)
	if err != nil {
		return nil, err
	}
	var ids []Id
	for _, entry := range held {
		thread := entry.Thread
		if !entry.Flagged && thread.Kind == ThreadKindWork && thread.What == ThreadWhatEditorDraft && thread.State.Counted() && len(thread.Where.Paths) == 1 && thread.Where.Paths[0] == name {
			ids = append(ids, thread.Id)
		}
	}
	return ids, nil
}
