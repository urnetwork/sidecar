//go:build !ios_extension && !sidecar_http

// Keep the session's line bound even when JSON or base64 expands the file.
package sidecar

import (
	"context"
	"encoding/base64"
	"math"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Send one save, including when JSON escapes expand editable control
// characters past the line limit. A normal request keeps its original shape.
func fileSessionBoundCommand(command *HarnessRpcCommand, settings *FileEditorSettings) error {
	line, err := command.MarshalJSON()
	if err != nil {
		return err
	}
	if len(line) <= settings.SessionLineByteCount {
		return nil
	}
	var text string
	if command.Field("text_encoding") != nil {
		return ErrHarnessRpcLineTooLong
	}
	if command.Type != HarnessRpcFileSave || !command.Decode("text", &text) || len(text) > settings.EditByteCount {
		return ErrHarnessRpcLineTooLong
	}
	if err := command.SetField("text", base64.StdEncoding.EncodeToString([]byte(text))); err != nil {
		return err
	}
	if err := command.SetField("text_encoding", "base64"); err != nil {
		return err
	}
	line, err = command.MarshalJSON()
	if err != nil {
		return err
	}
	if len(line) > settings.SessionLineByteCount {
		return ErrHarnessRpcLineTooLong
	}
	return nil
}

// Only a complete, canonical value can be offered to the workspace.
func fileSessionSaveText(command *HarnessRpcCommand, name string, settings *FileEditorSettings) ([]byte, error) {
	var text string
	if string(command.Field("text")) == "null" || string(command.Field("base")) == "null" || !command.Decode("text", &text) {
		return nil, ErrHarnessRpcMalformed
	}
	var data []byte
	switch len(command.fields) {
	case 3:
		if len(text) > settings.EditByteCount {
			return nil, ErrHarnessRpcMalformed
		}
		data = []byte(text)
	case 4:
		var encoding string
		if !command.Decode("text_encoding", &encoding) || encoding != "base64" ||
			len(text) > base64.StdEncoding.EncodedLen(fileDocumentByteCount) {
			return nil, ErrHarnessRpcMalformed
		}
		raw, err := base64.StdEncoding.Strict().DecodeString(text)
		if err != nil || base64.StdEncoding.EncodeToString(raw) != text {
			return nil, ErrHarnessRpcMalformed
		}
		if !utf8.Valid(raw) {
			// JSON has no other form for them
			data = raw
			break
		}
		// Refuse an alternate spelling where the normal command fits.
		ordinary := NewHarnessRpcCommand(command.Id, command.Type)
		ordinary.fields.setRaw("path", command.Field("path"))
		ordinary.fields.setRaw("base", command.Field("base"))
		if err := ordinary.SetField("text", string(raw)); err != nil {
			return nil, err
		}
		if line, err := ordinary.MarshalJSON(); err != nil || len(line) <= settings.SessionLineByteCount {
			return nil, ErrHarnessRpcMalformed
		}
		data = raw
	default:
		return nil, ErrHarnessRpcMalformed
	}
	if settings.refusal(name, data) != "" {
		return nil, ErrFileEditorReadOnly
	}
	return data, nil
}

// One admission remembers the next permitted byte of each pending read.
// Zero means the complete previous version was delivered.
type fileSessionRead struct {
	token    string
	next     int
	size     int
	identity fileIdentity
	device   Id
	agent    *harnessAgent
}

// Re-check the exact scope and digest before continuing or replacing a read.
func (self fileSessionRead) matches(version *fileEditorVersion, workspace *fileWorkspaceTarget) bool {
	key, ok := fileLinkIdentity(version.link)
	return ok && key == self.identity && self.device == workspace.device && self.agent == workspace.agent &&
		self.token == version.token && self.size == len(version.data)
}

// A long command id or path must never cause an acknowledged write to
// disappear behind a failed response. Reserve the largest timestamp.
func fileSessionSaveFits(command *HarnessRpcCommand, name string, data []byte, settings *FileEditorSettings) bool {
	link := &protocol.FileLink{
		Kind: 7, Who: 1, Where: 2, Path: name, Written: name,
		SidecarId: make([]byte, recordIdByteCount), FileId: make([]byte, recordIdByteCount),
		Sha256: make([]byte, recordHashByteCount),
	}
	reply := &fileSessionVersion{Name: name, File: link, Bytes: data, ChangedSeconds: math.MinInt64}
	return reply.fits(command, settings.SessionLineByteCount)
}

// Size the envelope including the command id, paths and full link. The
// base64 payload has a known length and contains no JSON escape sequences.
func (self *fileSessionVersion) fits(command *HarnessRpcCommand, limit int) bool {
	header := *self
	header.Bytes = []byte{}
	response, err := NewHarnessRpcSuccess(command.Id, command.Type, &header)
	if err != nil {
		return false
	}
	line, err := response.MarshalJSON()
	return err == nil && base64.StdEncoding.EncodedLen(len(self.Bytes)) <= limit-len(line)
}

// A read that fits still has the old single-response representation.
// A continued read always repeats the full identity and size.
func fileSessionReply(command *HarnessRpcCommand, version *fileEditorVersion, offset int, settings *FileEditorSettings) (*HarnessRpcResponse, int, error) {
	change := version.changedBy()
	wire := &fileSessionVersion{Name: version.path, File: version.link, Bytes: version.data, ChangedSeconds: version.changedSeconds, ChangedBy: change.by, Writer: change.writer, WriterDevice: change.device, ReadOnly: version.viewOnly}
	if len(version.data) > settings.ReadByteCount || offset < 0 || offset != 0 && offset >= len(version.data) {
		return nil, 0, ErrHarnessRpcMalformed
	}
	if wire.Bytes == nil {
		wire.Bytes = []byte{}
	}
	next := 0
	if offset > 0 || !wire.fits(command, settings.SessionLineByteCount) {
		if command.Type != HarnessRpcFileRead || settings.SessionChunkByteCount <= 0 || len(version.data) <= settings.SessionChunkByteCount {
			return nil, 0, ErrHarnessRpcLineTooLong
		}
		wire.Offset, wire.Total = &offset, len(version.data)
		end := offset + min(settings.SessionChunkByteCount, len(version.data)-offset)
		wire.Bytes = version.data[offset:end]
		if !wire.fits(command, settings.SessionLineByteCount) {
			return nil, 0, ErrHarnessRpcLineTooLong
		}
		if end < wire.Total {
			next = end
		}
	}
	response, err := NewHarnessRpcSuccess(command.Id, command.Type, wire)
	return response, next, err
}

// Assemble only consecutive slices of that same authorized version.
// The caller verifies the digest of the whole file before exposing it.
func (self *fileRemoteTarget) completeRead(ctx context.Context, first *fileSessionVersion) error {
	chunk := self.settings.SessionChunkByteCount
	token := fileVersionToken(first.File)
	if first.Offset == nil || *first.Offset != 0 || token == "" || chunk <= 0 || first.Total <= chunk ||
		first.Total > self.settings.ReadByteCount || len(first.Bytes) != chunk {
		return ErrHarnessRpcMalformed
	}
	data := make([]byte, 0, first.Total)
	data = append(data, first.Bytes...)
	for len(data) < first.Total {
		fields := map[string]any{"path": first.Name, "base": token, "offset": len(data)}
		part := &fileSessionVersion{}
		if err := self.request(ctx, HarnessRpcFileRead, fields, part); err != nil {
			return err
		}
		if part.Name != first.Name || !proto.Equal(part.File, first.File) || part.Total != first.Total ||
			part.Offset == nil || *part.Offset != len(data) || len(part.Bytes) != min(chunk, first.Total-len(data)) ||
			part.ReadOnly != first.ReadOnly || part.ChangedSeconds != first.ChangedSeconds {
			return ErrHarnessRpcMalformed
		}
		data = append(data, part.Bytes...)
	}
	first.Bytes = data
	return nil
}
