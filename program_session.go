//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"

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
	program := body.GetProgramId()
	if len(program) == 0 {
		return nil, nil
	}
	programId, err := IdFromBytes(program)
	agentId, agentErr := IdFromBytes(root.Header.Header.GetAgentId())
	if err != nil || programId == (Id{}) || agentErr != nil || agentId == (Id{}) || !nativeProgramRunRoot(runId, body) {
		return nil, ErrProgramRunUnavailable
	}
	for _, entry := range entries {
		if entry == root {
			continue
		}
		if deferred != nil && entry.State == RecordEntryDeferred {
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
	return &programId, nil
}

// Holds the signed root item to the system and local parent-link shapes written by the native Harness.
func nativeProgramRunRoot(runId Id, body *protocol.SessionEntryBody) bool {
	item := &HarnessPiEntry{}
	if json.Unmarshal(body.GetItem(), item) != nil || item.Id() == "" {
		return false
	}
	if _, hasParent := item.ParentId(); hasParent {
		return false
	}
	if untrusted, _ := sessionHarnessEntryTrust(item); untrusted {
		return false
	}
	switch SessionNodeType(body.GetType()) {
	case SessionNodeMessage:
		message := item.Message()
		if message == nil || message.Role() != HarnessPiRoleSystem {
			return false
		}
		var sections map[string]json.RawMessage
		var tools []json.RawMessage
		if json.Unmarshal(message.Field("sections"), &sections) != nil ||
			json.Unmarshal(message.Field("toolsAdded"), &tools) != nil || tools == nil {
			return false
		}
		skill, hasSkill := sections[sessionHarnessSectionFirst]
		if !hasSkill {
			return false
		}
		if len(skill) != 0 && skill[0] == '"' {
			return true
		}
		// The root's checked item can retain the skill by a verified part reference.
		return slices.ContainsFunc(body.GetParts(), func(part *protocol.SessionPart) bool {
			return part.GetPointer() == "/message/sections/"+sessionHarnessSectionFirst
		})
	case SessionNodeLink:
		link := item.Link()
		return link != nil && link.To == "parent" && link.Place == HarnessLaunchWhereLocal &&
			link.AgentId != (Id{}) && link.RunId != (Id{}) && link.RunId != runId && link.NodeId != ""
	}
	return false
}
