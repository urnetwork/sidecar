//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// ErrProgramRunUnavailable means the local journal could not establish the run's root association.
var ErrProgramRunUnavailable = errors.New("program association unavailable for this run")

// Reads the optional program id on a checked local native root in the member's own vault.
// The id identifies the association alone. A legacy or gateway hook root can have no association.
func (self *ProgramStore) ProgramOfRun(ctx context.Context, runId Id) (*Id, error) {
	if runId == (Id{}) {
		return nil, ErrSessionRunUnknown
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	vaultId, err := self.readableVault()
	if err != nil {
		return nil, err
	}
	checkVault := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if current, err := self.readableVault(); err != nil || current != vaultId {
			return ErrProgramVaultUnavailable
		}
		return nil
	}
	reader := self.record.Reader()
	if err := reader.Sync(ctx, vaultId); err != nil {
		return nil, err
	}

	var leaf [sha256.Size]byte
	var state RecordEntryState
	var source RecordSource
	if err := self.viewProgramRun(ctx, vaultId, runId, func(root *RecordReadEntry, _ []*RecordReadEntry) error {
		leaf, state = root.Leaf, root.State
		source = RecordSource(root.Header.Header.GetSource())
		if root.Flagged {
			return ErrProgramRunUnavailable
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if err := checkVault(); err != nil {
		return nil, err
	}
	if source == RecordSourceHook {
		return nil, nil
	}
	if source != RecordSourceObserved {
		return nil, ErrProgramRunUnavailable
	}
	if state == RecordEntryDeferred {
		if _, err := reader.FetchBodies(ctx, vaultId, func(entry *RecordReadEntry) bool {
			return entry.Leaf == leaf
		}); err != nil {
			return nil, err
		}
	}

	var programId *Id
	deferred := map[[sha256.Size]byte]bool{}
	if err := self.viewProgramRun(ctx, vaultId, runId, func(root *RecordReadEntry, entries []*RecordReadEntry) error {
		var err error
		programId, err = programRunRootId(runId, leaf, root, entries, deferred)
		return err
	}); err != nil {
		return nil, err
	}
	if err := checkVault(); err != nil {
		return nil, err
	}
	if len(deferred) == 0 {
		return programId, nil
	}
	// Another entry of this same run might be a competing root. Its parent is in its body.
	if _, err := reader.FetchBodies(ctx, vaultId, func(entry *RecordReadEntry) bool {
		return deferred[entry.Leaf]
	}); err != nil {
		return nil, err
	}
	if err := self.viewProgramRun(ctx, vaultId, runId, func(root *RecordReadEntry, entries []*RecordReadEntry) error {
		var err error
		programId, err = programRunRootId(runId, leaf, root, entries, nil)
		return err
	}); err != nil {
		return nil, err
	}
	if err := checkVault(); err != nil {
		return nil, err
	}
	return programId, nil
}

// Views the first entry and the other session entries of this locally written run under the reader's locks.
func (self *ProgramStore) viewProgramRun(ctx context.Context, vaultId Id, runId Id,
	view func(root *RecordReadEntry, entries []*RecordReadEntry) error) error {
	result := ErrProgramRunUnavailable
	writer := self.record.writer.sidecarId
	if err := self.record.Reader().viewSynced(ctx, vaultId, nil, func(log *recordReadLog) {
		if log == nil || !log.complete || log.pins == nil {
			return
		}
		chain := log.writerChains[writer]
		if chain == nil || len(chain.forkedLeafs) != 0 {
			return
		}
		head := programVerifiedHead(log, chain, RecordChainHead{})
		if head.Seq == 0 || head.Seq != chain.highest() || log.pins.writerHeads[writer] != head {
			return
		}
		var root *RecordReadEntry
		var entries []*RecordReadEntry
		for _, entry := range log.ordered {
			kind := entry.Kind()
			if (kind != RecordKindSessionEntry && kind != RecordKindModelCall) || !sessionEntryOfRun(entry, runId) {
				continue
			}
			header := entry.Header.Header
			if !bytes.Equal(header.GetWriterSidecarId(), writer[:]) ||
				chain.seqLeafs[header.GetSeq()] != entry.Leaf || entry.State == RecordEntryForked {
				return
			}
			if kind == RecordKindSessionEntry {
				if root == nil || header.GetSeq() < root.Header.Header.GetSeq() {
					root = entry
				}
				entries = append(entries, entry)
			}
		}
		if root != nil && slices.ContainsFunc(root.Copies, func(entryCopy *RecordEntryCopy) bool {
			return entryCopy.StreamSidecarId == writer
		}) {
			result = view(root, entries)
		}
	}); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return result
}

// Checks the held candidate and rules out other roots in the same run. deferred can collect bodies still needed.
func programRunRootId(runId Id, leaf [sha256.Size]byte, root *RecordReadEntry, entries []*RecordReadEntry,
	deferred map[[sha256.Size]byte]bool) (*Id, error) {
	if root.Leaf != leaf || root.Flagged || root.BodyInvalid ||
		(root.State != RecordEntryLive && root.State != RecordEntryArchived) ||
		RecordSource(root.Header.Header.GetSource()) != RecordSourceObserved {
		return nil, ErrProgramRunUnavailable
	}
	body := &protocol.SessionEntryBody{}
	if proto.Unmarshal(root.Body, body) != nil ||
		len(body.GetParentNodeId()) != 0 || len(body.GetParentRunId()) != 0 || len(body.GetSameAs()) != 0 ||
		SessionNodeCheck(body, nil) != nil || recordIdOf(body.GetNodeId()) == (Id{}) {
		return nil, ErrProgramRunUnavailable
	}
	var programId *Id
	if program := body.GetProgramId(); len(program) != 0 {
		id, err := IdFromBytes(program)
		agentId, agentErr := IdFromBytes(root.Header.Header.GetAgentId())
		if err != nil || id == (Id{}) || agentErr != nil || agentId == (Id{}) || !nativeProgramRunRoot(runId, body) {
			return nil, ErrProgramRunUnavailable
		}
		programId = &id
	}
	for _, entry := range entries {
		if entry == root {
			continue
		}
		if programId != nil && deferred != nil && entry.State == RecordEntryDeferred {
			deferred[entry.Leaf] = true
			continue
		}
		child := &protocol.SessionEntryBody{}
		if entry.BodyInvalid || proto.Unmarshal(entry.Body, child) != nil ||
			len(child.GetParentNodeId()) == 0 || len(child.GetParentRunId()) != 0 ||
			bytes.Equal(child.GetNodeId(), body.GetNodeId()) {
			return nil, ErrProgramRunUnavailable
		}
	}
	return programId, nil
}

// Holds the signed root item to the system and local parent-link shapes written by the native Harness.
func nativeProgramRunRoot(runId Id, body *protocol.SessionEntryBody) bool {
	item := &HarnessPiEntry{}
	if json.Unmarshal(body.GetItem(), item) != nil || !programPiEntryKey(item.Id()) ||
		!bytes.Equal(bytes.TrimSpace(item.Field("parentId")), []byte("null")) || item.Timestamp().IsZero() {
		return false
	}
	if untrusted, _ := sessionHarnessEntryTrust(item); untrusted {
		return false
	}
	switch SessionNodeType(body.GetType()) {
	case SessionNodeMessage:
		return nativeProgramSystemMessage(item.Message(), body.GetParts())
	case SessionNodeLink:
		link := item.Link()
		return link != nil && link.To == HarnessPiLinkParent && link.Place == HarnessLaunchWhereLocal &&
			link.AgentId != (Id{}) && link.RunId != (Id{}) && link.RunId != runId && programPiEntryKey(link.NodeId)
	}
	return false
}

// Matches a key generated by the native Pi entry constructor.
func programPiEntryKey(key string) bool {
	return len(key) == 8 && strings.Trim(key, "0123456789abcdef") == ""
}

// Checks the full first system-message shape, including typed tool and section fields.
func nativeProgramSystemMessage(message *HarnessPiMessage, parts []*protocol.SessionPart) bool {
	if message == nil || message.Role() != HarnessPiRoleSystem ||
		!bytes.Equal(bytes.TrimSpace(message.Field("content")), []byte(`""`)) {
		return false
	}
	var timestamp int64
	var sections map[string]json.RawMessage
	var tools []struct {
		Name        json.RawMessage `json:"name"`
		Description json.RawMessage `json:"description"`
		Parameters  json.RawMessage `json:"parameters"`
	}
	if json.Unmarshal(message.Field("timestamp"), &timestamp) != nil || timestamp <= 0 ||
		json.Unmarshal(message.Field("sections"), &sections) != nil || sections[sessionHarnessSectionFirst] == nil ||
		json.Unmarshal(message.Field("toolsAdded"), &tools) != nil || tools == nil {
		return false
	}
	for name, value := range sections {
		if name == "" || !programSystemText(value, parts, "/message/sections/"+SessionPointerEscape(name)) {
			return false
		}
	}
	for i, tool := range tools {
		path := "/message/toolsAdded/" + strconv.Itoa(i)
		if !programSystemText(tool.Name, parts, path+"/name") || bytes.Equal(bytes.TrimSpace(tool.Name), []byte(`""`)) ||
			!programSystemText(tool.Description, parts, path+"/description") {
			return false
		}
		switch schema := bytes.TrimSpace(tool.Parameters); {
		case len(schema) != 0 && schema[0] == '{':
		case bytes.Equal(schema, []byte("true")), bytes.Equal(schema, []byte("false")), bytes.Equal(schema, []byte("null")):
		default:
			return false
		}
	}
	return true
}

// Accepts native text or the exact part reference already checked on the signed root.
func programSystemText(value json.RawMessage, parts []*protocol.SessionPart, pointer string) bool {
	value = bytes.TrimSpace(value)
	if len(value) != 0 && value[0] == '"' {
		return true
	}
	return slices.ContainsFunc(parts, func(part *protocol.SessionPart) bool {
		return part.GetPointer() == pointer
	})
}
