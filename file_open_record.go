//go:build !ios_extension && !sidecar_http

// A person's act uses the person's attribution. The redacted record,
// and only that record, receives the redacted contents and their hashes.
package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Human exports must name the boundary which received the copy.
const FileExportWarning = "Exported files are no longer protected by sidecar."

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

// A resolved path that would be redacted must not be recorded as a link.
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
		if _, matches := redactor.Redact([]byte(value)); len(matches) != 0 {
			return nil, errHarnessDesignNotAllowed
		}
	}
	return link, nil
}

// A person opening a file outside a session still leaves an opened link
// in the vault. Neither a prompt nor an agent tool call is scheduled.
func (self *Sidecar) recordFileOpen(ctx context.Context, revision *fileEditorVersion, target fileOpenTarget) error {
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
	draft, err := fileOpenedDraft(target, link, now)
	if err != nil {
		return err
	}
	_, err = record.Writer().Append(draft)
	return err
}

// Only the workspace that authorized this read can supply its run.
// The header identifies that session while the link identifies the person.
func fileOpenedDraft(target fileOpenTarget, link *protocol.FileLink, now int64) (*RecordDraft, error) {
	draft := &RecordDraft{Kind: RecordKindToolCall, Source: RecordSourceApprover, NoSession: true, Body: &protocol.ToolCallBody{ToolName: "open", ToolClass: 5, StartedMillis: now, EndedMillis: now, Links: []*protocol.FileLink{link}}}
	workspace, ok := target.(*fileWorkspaceTarget)
	if !ok {
		return draft, nil
	}
	if workspace == nil || workspace.agent == nil || workspace.agent.run == nil {
		return nil, errHarnessDesignNotAllowed
	}
	run := workspace.agent.run
	runId, agentId := run.Id(), run.AgentId()
	if agentId != workspace.agent.id || agentId == (Id{}) || runId == (Id{}) {
		return nil, errHarnessDesignNotAllowed
	}
	draft.NoSession = false
	draft.RunId = &runId
	draft.AgentId = &agentId
	return draft, nil
}

// Redaction precedes hashing, the blob and the change. The written file
// is never substituted with the redacted bytes used for the record.
func (self *Sidecar) recordFileChange(ctx context.Context, base, saved *fileEditorVersion) error {
	record, redactor, vault, err := self.fileRecorder()
	if err != nil {
		return err
	}
	link, err := filePersonLink(saved, 3, redactor)
	if err != nil {
		return err
	}
	settings := self.fileEditorSettings()
	// a secret in a packed file is found in the file's text, and then the record holds that text without it
	redact := func(content []byte) ([]byte, []byte, bool) {
		after, matches := redactor.Redact(content)
		if !fileKindIsBinary(settings.kind(saved.path, content)) {
			return after, after, len(matches) > 0
		}
		text, found := redactor.Redact([]byte(settings.projection(saved.path, content)))
		if len(found) > 0 {
			return text, text, true
		}
		return after, text, len(matches) > 0
	}
	after, afterText, redacted := redact(saved.data)
	sum := sha256.Sum256(after)
	changed := &protocol.ChangedPath{Path: link.Path, AfterSha256: sum[:], Attribution: 4}
	var before, beforeText []byte
	if base.token != "" {
		before, beforeText, _ = redact(base.data)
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
		return err
	}
	for _, ref := range refs {
		if ref != nil && !ref.Spooled && ref.LogId == vault {
			changed.BlobEntryId = ref.EntryId.Bytes()
			break
		}
	}
	if changed.BlobEntryId == nil {
		return ErrThreadVaultUnavailable
	}
	body := &protocol.ChangeBody{RepoId: link.RepoId, PathCount: 1, Paths: []*protocol.ChangedPath{changed}}
	if _, err := record.Writer().Append(&RecordDraft{Kind: RecordKindChange, Source: RecordSourceApprover, NoSession: true, Body: body}); err != nil {
		return err
	}
	self.fileSaveNotice(link, base, saved, beforeText, afterText)
	return nil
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
	session := editor.session
	if err := session.begin(); err != nil {
		return nil, err
	}
	defer session.end()
	handoff := editor.takeExport(ticket)
	if handoff == nil || destination == nil {
		return nil, ErrFileExportCanceled
	}
	record, redactor, vault, err := self.fileRecorder()
	if err != nil {
		return nil, err
	}
	if handoff.vault != vault {
		return nil, ErrFileExportCanceled
	}
	link, action := handoff.link, handoff.action
	kinds := map[string]uint32{"share": 1, "folder": 2, "download": 3}
	kind, ok := kinds[destination.Kind]
	if !ok || kind == 1 && action != "share" {
		return nil, ErrFileExportCanceled
	}
	if workspace, ok := editor.store.fileOpenTarget.(*fileWorkspaceTarget); ok {
		workspace.handedOut(handoff.path, handoff.data)
	}
	label, _ := redactor.Redact([]byte(strings.Join(strings.Fields(destination.Target), " ")))
	target := indexCutUtf8(string(label), DefaultRecordBodySettings().FileTargetByteCount)
	body := &protocol.DisclosureBody{Act: RecordDisclosureActFile, Destination: kind, Target: target, File: link}
	_, err = record.Writer().Append(&RecordDraft{Kind: RecordKindDisclosure, Source: RecordSourceApprover, NoSession: true, LogId: &vault, Body: body})
	if err != nil {
		return destination, err
	}
	return &FileDestination{Kind: destination.Kind, Target: target}, nil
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
