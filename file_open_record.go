//go:build !ios_extension && !sidecar_http

// A person's act uses the person's attribution. The redacted record,
// and only that record, receives the redacted contents and their hashes.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Human exports must name the boundary which received the copy.
const FileExportWarning = "Exported files are no longer protected by URnetwork."

// An authenticated handoff goes only to a host selected by the person.
type FileExportData struct {
	Ticket  string `json:"ticket"`
	Name    string `json:"name"`
	Content []byte `json:"content"`
	Version string `json:"version"`
	Warning string `json:"warning"`
	// The picture said where it was taken, and Content doesn't.
	LocationRemoved bool `json:"location_removed,omitempty"`
}

// The platform's report, with no copy of the contents.
type FileDestination struct {
	Kind   string `json:"kind"`
	Target string `json:"target,omitempty"`
}

// A refused or canceled share never becomes a completed disclosure.
var ErrFileExportCanceled = errors.New("the file was not exported")

// Use the very same matcher as attached-session capture.
func (self *Sidecar) fileRecorder() (*SidecarRecord, *Redactor, Id, error) {
	record, err := self.Record()
	if err != nil {
		return nil, nil, Id{}, err
	}
	writer := record.writer
	auth := writer.auth()
	vault, ok := recordProgramVault(auth, writer.sidecarId)
	if !ok {
		return nil, nil, Id{}, recordVaultWaiting(auth, writer.sidecarId, ErrThreadVaultUnavailable)
	}
	spool, err := self.Spool()
	if err != nil {
		return nil, nil, Id{}, err
	}
	redactor := spool.Redactor()
	if redactor == nil {
		return nil, nil, Id{}, ErrThreadVaultUnavailable
	}
	return record, redactor, vault, nil
}

// A resolved path that would be redacted must not be recorded as a link. An exported copy's, kind 8, stands in a
// disclosure, which takes no replacement, so there a value nobody answered for refuses it as well.
func filePersonLink(revision *fileEditorVersion, kind uint32, redactor *Redactor) (*protocol.FileLink, error) {
	if revision == nil || revision.link == nil || fileVersionToken(revision.link) != revision.token || revision.token == "" {
		return nil, ErrFileVersionChanged
	}
	link := proto.CloneOf(revision.link)
	link.Kind, link.Who = kind, 1
	link.AgentId = nil
	if !recordFileLinkValid(link, DefaultRecordBodySettings()) {
		return nil, ErrFileVersionChanged
	}
	for _, value := range []string{link.Path, link.Written} {
		if _, matches := redactor.RedactAt(&RedactWhere{Masked: kind == 8}, []byte(value)); len(matches) != 0 {
			return nil, errHarnessDesignNotAllowed
		}
	}
	return link, nil
}

// A person opening a file outside a session still leaves an opened link
// in the vault. Neither a prompt nor an agent tool call is scheduled.
func (self *Sidecar) recordFileOpen(ctx context.Context, revision *fileEditorVersion, target fileOpenTarget, session *harnessAgent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	record, redactor, _, err := self.fileRecorder()
	if err != nil {
		return err
	}
	link, err := filePersonLink(revision, 7, redactor)
	if err != nil {
		return err
	}
	now := self.clock.Now().UnixMilli()
	draft, err := fileOpenedDraft(target, session, link, now)
	if err != nil {
		return err
	}
	_, err = record.Writer().Append(draft)
	return err
}

// The run is the workspace's that authorized this read, or for a file that lives elsewhere the session's it was
// opened from. The header identifies that session while the link identifies the person.
func fileOpenedDraft(target fileOpenTarget, session *harnessAgent, link *protocol.FileLink, now int64) (*RecordDraft, error) {
	draft := &RecordDraft{Kind: RecordKindToolCall, Source: RecordSourceApprover, NoSession: true, Body: &protocol.ToolCallBody{ToolName: "open", ToolClass: 5, StartedMillis: now, EndedMillis: now, Links: []*protocol.FileLink{link}}}
	if workspace, ok := target.(*fileWorkspaceTarget); ok {
		if workspace == nil || workspace.agent == nil {
			return nil, errHarnessDesignNotAllowed
		}
		session = workspace.agent
	}
	if err := bindFileSession(draft, session); err != nil {
		return nil, err
	}
	return draft, nil
}

// Files an entry of the person's own act under the run of the session they act in, and under none where session is nil.
func bindFileSession(draft *RecordDraft, session *harnessAgent) error {
	if session == nil {
		return nil
	}
	if session.run == nil {
		return errHarnessDesignNotAllowed
	}
	runId, agentId := session.run.Id(), session.run.AgentId()
	if agentId != session.id || agentId == (Id{}) || runId == (Id{}) {
		return errHarnessDesignNotAllowed
	}
	draft.NoSession, draft.RunId, draft.AgentId = false, &runId, &agentId
	return nil
}

// A file's text as the record holds it, and whether that covers a secret.
// Where it covers none the bytes are the file's own, not a second copy.
func recordedFileText(redactor *Redactor, data []byte) ([]byte, bool) {
	text, redacted := redactor.Redact(data)
	return sameFileText(text, data), len(redacted) != 0
}

// text, or held where that says the same: an editor holds a large file once
// for all its versions that are equal. Nothing writes into a version's bytes.
func sameFileText(text, held []byte) []byte {
	if bytes.Equal(text, held) {
		return held
	}
	return text
}

// Redaction precedes hashing, the blob and the change. The written file
// is never substituted with the redacted bytes used for the record.
// Answers the names of the agents told of the save. session is the one it was made from, nil for none.
func (self *Sidecar) recordFileChange(ctx context.Context, session *harnessAgent, base, saved *fileEditorVersion) ([]string, error) {
	record, redactor, vault, err := self.fileRecorder()
	if err != nil {
		return nil, err
	}
	link, err := filePersonLink(saved, 3, redactor)
	if err != nil {
		return nil, err
	}
	settings := self.fileEditorSettings()
	after, afterText, redacted := settings.recorded(redactor, saved)
	sum := sha256.Sum256(after)
	changed := &protocol.ChangedPath{Path: link.Path, AfterSha256: sum[:], Attribution: 4}
	var before, beforeText []byte
	if base.token != "" {
		before, beforeText, _ = settings.recorded(redactor, base)
		hash := sha256.Sum256(before)
		changed.BeforeSha256 = hash[:]
	}
	blob := &protocol.BlobBody{Path: link.Path, Content: after, Sha256: sum[:], Redacted: redacted, Size: uint64(len(after))}
	if len(after) > DefaultRecordBodySettings().BlobByteCount {
		// a large file is recorded by its hash and size
		blob.Content = nil
	}
	refs, err := record.Writer().Append(&RecordDraft{Kind: RecordKindBlob, Source: RecordSourceApprover, NoSession: true, Body: blob})
	if err != nil {
		return nil, err
	}
	for _, ref := range refs {
		if ref != nil && !ref.Spooled && ref.LogId == vault {
			changed.BlobEntryId = ref.EntryId.Bytes()
			break
		}
	}
	if changed.BlobEntryId == nil {
		return nil, ErrThreadVaultUnavailable
	}
	body := &protocol.ChangeBody{RepoId: link.RepoId, PathCount: 1, Paths: []*protocol.ChangedPath{changed}}
	if _, err := record.Writer().Append(&RecordDraft{Kind: RecordKindChange, Source: RecordSourceApprover, NoSession: true, Body: body}); err != nil {
		return nil, err
	}
	if session != nil {
		if err := session.journalFileEdit(ctx, link, base, beforeText, afterText); err != nil {
			// the file is written and the vault has the change, so a session that ends meanwhile is no failed save
			session.harness.log.Warningf("[harness]a person's save is not in the session it was made from: %v", err)
		}
	}
	return self.fileSaveNotice(link, base, saved, beforeText, afterText), nil
}

// Check authority and pin the committed version before the app or
// terminal receives its contents. Never export the uncommitted draft.
func (self *Sidecar) fileExportBegin(ctx context.Context, id, action string) (*FileExportData, error) {
	// "open" is a copy for another app of this device, whose changes come back
	if action != "share" && action != "export" && action != "open" {
		return nil, ErrFileExportCanceled
	}
	editor, err := self.editor(id)
	if err != nil {
		return nil, err
	}
	session := editor.session
	if err := session.begin(); err != nil {
		return nil, err
	}
	defer session.end()
	if err := self.recordOwedExport(editor); err != nil {
		return nil, err
	}
	current, err := editor.store.read(ctx, session.base.path)
	if err != nil {
		return nil, err
	}
	if current.token == "" || current.token != session.base.token {
		return nil, ErrFileVersionChanged
	}
	_, redactor, vault, err := self.fileRecorder()
	if err != nil {
		return nil, err
	}
	link, err := filePersonLink(current, 8, redactor)
	if err != nil {
		return nil, err
	}
	export, err := editor.prepareExport(current, action, link, vault)
	if err == nil && action != "open" && session.settings.Documents != nil {
		// a photo that leaves here doesn't tell where it was taken
		export.Content, export.LocationRemoved = session.settings.Documents.WithoutLocation(export.Content)
	}
	return export, err
}

// Consume the handoff once on success, cancellation or a malformed
// platform response. Record the exact version given to the platform.
func (self *Sidecar) fileExportEnd(id, ticket string, destination *FileDestination) (*FileDestination, error) {
	editor, err := self.editor(id)
	if err != nil {
		return nil, err
	}
	if err := editor.session.begin(); err != nil {
		return nil, err
	}
	defer editor.session.end()
	return self.recordFileExport(editor, ticket, destination)
}

// Where a copy went as its disclosure names it. A disclosure takes no replacement, so a value nobody answered for is its
// marker there.
func fileDisclosureTarget(redactor *Redactor, target string) string {
	label, _ := redactor.RedactKind(RecordKindDisclosure, []byte(strings.Join(strings.Fields(target), " ")))
	return indexCutUtf8(string(label), DefaultRecordBodySettings().FileTargetByteCount)
}

// Files what the platform did with a copy. The caller holds the session.
func (self *Sidecar) recordFileExport(editor *fileOpenSession, ticket string, destination *FileDestination) (*FileDestination, error) {
	var told *FileDestination
	err := editor.endExport(ticket, destination, func(handoff *fileExportTicket) error {
		record, redactor, vault, err := self.fileRecorder()
		if err != nil {
			return err
		}
		if handoff.vault != vault {
			return ErrFileExportCanceled
		}
		if workspace, ok := editor.store.fileOpenTarget.(*fileWorkspaceTarget); ok {
			workspace.handedOut(handoff.path, handoff.data)
		}
		kind := map[string]uint32{"share": 1, "folder": 2, "download": 3}[handoff.owed.Kind]
		target := fileDisclosureTarget(redactor, handoff.owed.Target)
		body := &protocol.DisclosureBody{Act: RecordDisclosureActFile, Destination: kind, Target: target, File: handoff.link}
		draft := &RecordDraft{Kind: RecordKindDisclosure, Source: RecordSourceApprover, NoSession: true, LogId: &vault, Body: body}
		// the exported link is the session's too, where the file was opened from one
		if err := bindFileSession(draft, editor.store.sessionAgent()); err != nil {
			return err
		}
		if _, err := record.Writer().Append(draft); err != nil {
			return err
		}
		exported := editor.session.result(HarnessFileExported, editor.session.base, nil)
		if kind == 1 {
			exported.State = HarnessFileShared
		}
		editor.store.sessionAgent().emitFile(exported.File())
		told = &FileDestination{Kind: handoff.owed.Kind, Target: target}
		return nil
	})
	return told, err
}

// Files a copy that left and that the record could not take then.
func (self *Sidecar) recordOwedExport(editor *fileOpenSession) error {
	if editor.export == nil || editor.export.owed == nil {
		return nil
	}
	_, err := self.recordFileExport(editor, editor.export.id, nil)
	return err
}

// A local app can perform both steps with a callback to its picker.
func (self *Sidecar) FileExport(ctx context.Context, id, action string, host func(context.Context, *FileExportData) (*FileDestination, error)) (*FileDestination, error) {
	if host == nil {
		return nil, ErrFileExportCanceled
	}
	packet, err := self.fileExportBegin(ctx, id, action)
	if err != nil {
		return nil, err
	}
	ticket := packet.Ticket
	packet.Ticket = ""
	destination, err := host(ctx, packet)
	if err != nil {
		_, _ = self.fileExportEnd(id, ticket, nil)
		return nil, err
	}
	return self.fileExportEnd(id, ticket, destination)
}
