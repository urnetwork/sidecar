//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"cmp"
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
// A local continuation or fork can inherit from one directly rooted run through a checked signed node.
// The id identifies the association alone. A legacy or gateway hook root can have no association.
func (self *ProgramStore) ProgramOfRun(ctx context.Context, runId Id) (*Id, error) {
	binding, err := self.programRunBinding(ctx, runId)
	if err != nil || binding == nil {
		return nil, err
	}
	id := binding.programId
	return &id, nil
}

// Only the checked association, including which agent and which kind of root
// supplied it. A child's link is not the system root of a fresh prompt.
// Neither shape proves who started the run or whether a turn was dispatched.
type programRunBinding struct {
	programId Id
	agentId   Id
	rootType  SessionNodeType
	rootEntry Id
	rootLeaf  [sha256.Size]byte
}

// Takes the binding from one verified view, without retaining a body or reader-owned storage.
func (self *ProgramStore) programRunBinding(ctx context.Context, runId Id) (*programRunBinding, error) {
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
	if err := self.viewProgramRun(ctx, vaultId, runId, func(_ *recordReadLog, root *RecordReadEntry, _ []*RecordReadEntry) error {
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

	var binding *programRunBinding
	deferred := map[[sha256.Size]byte]bool{}
	if err := self.viewProgramRun(ctx, vaultId, runId, func(log *recordReadLog, root *RecordReadEntry, entries []*RecordReadEntry) error {
		var err error
		binding, err = checkedProgramRun(ctx, log, runId, leaf, root, entries, deferred)
		return err
	}); err != nil {
		return nil, err
	}
	if err := checkVault(); err != nil {
		return nil, err
	}
	if len(deferred) == 0 {
		return binding, nil
	}
	// Read the remaining nodes of this run and, for a local continuation, its signed source run.
	if _, err := reader.FetchBodies(ctx, vaultId, func(entry *RecordReadEntry) bool {
		return deferred[entry.Leaf]
	}); err != nil {
		return nil, err
	}
	if err := self.viewProgramRun(ctx, vaultId, runId, func(log *recordReadLog, root *RecordReadEntry, entries []*RecordReadEntry) error {
		var err error
		binding, err = checkedProgramRun(ctx, log, runId, leaf, root, entries, nil)
		return err
	}); err != nil {
		return nil, err
	}
	if err := checkVault(); err != nil {
		return nil, err
	}
	return binding, nil
}

// Views the first entry and the other session entries of this locally written run under the reader's locks.
func (self *ProgramStore) viewProgramRun(ctx context.Context, vaultId Id, runId Id,
	view func(log *recordReadLog, root *RecordReadEntry, entries []*RecordReadEntry) error) error {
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
		if root, entries := localProgramRun(log, writer, runId); root != nil {
			result = view(log, root, entries)
		}
	}); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return result
}

// Selects one run under the same reader lock and verified writer head as the requested root.
func localProgramRun(log *recordReadLog, writer, runId Id) (*RecordReadEntry, []*RecordReadEntry) {
	chain := log.writerChains[writer]
	if chain == nil {
		return nil, nil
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
			return nil, nil
		}
		if kind == RecordKindSessionEntry {
			if root == nil || header.GetSeq() < root.Header.Header.GetSeq() {
				root = entry
			}
			entries = append(entries, entry)
		}
	}
	if root == nil || !slices.ContainsFunc(root.Copies, func(entryCopy *RecordEntryCopy) bool {
		return entryCopy.StreamSidecarId == writer
	}) {
		return nil, nil
	}
	return root, entries
}

// Reads a native root under the pinned writer head. A continued root still needs the selected parent's chain.
func programRootBody(runId Id, root *RecordReadEntry) (*protocol.SessionEntryBody, error) {
	if root.Flagged || root.BodyInvalid || (root.State != RecordEntryLive && root.State != RecordEntryArchived) ||
		RecordSource(root.Header.Header.GetSource()) != RecordSourceObserved {
		return nil, ErrProgramRunUnavailable
	}
	body := &protocol.SessionEntryBody{}
	if proto.Unmarshal(root.Body, body) != nil || len(body.GetSameAs()) != 0 ||
		recordIdOf(body.GetNodeId()) == (Id{}) || !nativeProgramRunRoot(runId, body) {
		return nil, ErrProgramRunUnavailable
	}
	return body, nil
}

// Checks the held candidate and rules out other roots. Both runs are read from this one locked, verified view.
func checkedProgramRun(ctx context.Context, log *recordReadLog, runId Id, leaf [sha256.Size]byte, root *RecordReadEntry,
	entries []*RecordReadEntry, deferred map[[sha256.Size]byte]bool) (*programRunBinding, error) {
	if root.Leaf != leaf {
		return nil, ErrProgramRunUnavailable
	}
	body, err := programRootBody(runId, root)
	if err != nil {
		return nil, err
	}
	var parent *SessionNodeCheckArgs
	if len(body.GetParentRunId()) != 0 {
		parent, err = programContinuationParent(ctx, log, runId, root, body, entries, deferred)
		if err != nil {
			return nil, err
		}
		if parent == nil {
			// The reader will repeat both proofs after fetching the pending bodies.
			return nil, nil
		}
	}
	if SessionNodeCheck(body, parent) != nil {
		return nil, ErrProgramRunUnavailable
	}
	return checkedProgramEntries(ctx, root, body, entries, deferred, nil)
}

// One local continuation from a directly rooted source. A missing source, another writer, or a further
// cross-run link needs a separate proof. A caller's raw parent ids alone never supply the chain.
func programContinuationParent(ctx context.Context, log *recordReadLog, runId Id, root *RecordReadEntry,
	body *protocol.SessionEntryBody, continued []*RecordReadEntry, deferred map[[sha256.Size]byte]bool) (*SessionNodeCheckArgs, error) {
	sourceId, nodeId := recordIdOf(body.GetParentRunId()), recordIdOf(body.GetParentNodeId())
	if sourceId == (Id{}) || sourceId == runId || nodeId == (Id{}) || recordIdOf(body.GetProgramId()) == (Id{}) ||
		SessionNodeCheck(body, &SessionNodeCheckArgs{ParentUnread: true}) != nil {
		return nil, ErrProgramRunUnavailable
	}
	writer := recordIdOf(root.Header.Header.GetWriterSidecarId())
	source, entries := localProgramRun(log, writer, sourceId)
	if source == nil || source.Header.Header.GetSeq() >= root.Header.Header.GetSeq() {
		return nil, ErrProgramRunUnavailable
	}
	// Check ownership before selecting any deferred bodies. Collect the two runs together so no
	// partial result or reader-owned byte slice is kept across an unlock.
	if source.Flagged {
		return nil, ErrProgramRunUnavailable
	}
	for _, run := range [][]*RecordReadEntry{continued, entries} {
		agent := run[0].Header.Header.GetAgentId()
		if recordIdOf(agent) == (Id{}) {
			return nil, ErrProgramRunUnavailable
		}
		for _, entry := range run {
			header := entry.Header.Header
			if RecordSource(header.GetSource()) != RecordSourceObserved ||
				!bytes.Equal(header.GetAgentId(), agent) {
				return nil, ErrProgramRunUnavailable
			}
			if entry.State == RecordEntryDeferred && deferred != nil {
				deferred[entry.Leaf] = true
			}
		}
	}
	if len(deferred) != 0 {
		return nil, nil
	}
	sourceBody, err := programRootBody(sourceId, source)
	if err != nil || len(sourceBody.GetParentRunId()) != 0 || !bytes.Equal(sourceBody.GetProgramId(), body.GetProgramId()) ||
		SessionNodeCheck(sourceBody, nil) != nil {
		return nil, ErrProgramRunUnavailable
	}
	selected := &programSelectedNode{id: nodeId}
	if _, err := checkedProgramEntries(ctx, source, sourceBody, entries, nil, selected); err != nil {
		return nil, err
	}
	if selected.seq == 0 || selected.seq >= root.Header.Header.GetSeq() {
		return nil, ErrProgramRunUnavailable
	}
	return &SessionNodeCheckArgs{ParentChainSha256: selected.chain}, nil
}

// Only a node that passed its full run's ancestry checks may supply a continuation's parent chain.
type programSelectedNode struct {
	id    Id
	seq   uint64
	chain []byte
}

func checkedProgramEntries(ctx context.Context, root *RecordReadEntry, body *protocol.SessionEntryBody, entries []*RecordReadEntry,
	deferred map[[sha256.Size]byte]bool, selected *programSelectedNode) (*programRunBinding, error) {
	var binding *programRunBinding
	if program := body.GetProgramId(); len(program) != 0 {
		id, err := IdFromBytes(program)
		agentId, agentErr := IdFromBytes(root.Header.Header.GetAgentId())
		if err != nil || id == (Id{}) || agentErr != nil || agentId == (Id{}) {
			return nil, ErrProgramRunUnavailable
		}
		binding = &programRunBinding{
			programId: id, agentId: agentId, rootType: SessionNodeType(body.GetType()),
			rootEntry: root.EntryId, rootLeaf: root.Leaf,
		}
	}
	var nodes map[Id]*protocol.SessionEntryBody
	if binding != nil {
		// A stream can deliver records out of order. The signed writer sequence
		// puts a parent and any original item before nodes referring to them.
		slices.SortFunc(entries, func(a, b *RecordReadEntry) int {
			return cmp.Compare(a.Header.Header.GetSeq(), b.Header.Header.GetSeq())
		})
		nodes = map[Id]*protocol.SessionEntryBody{recordIdOf(body.GetNodeId()): programNodeHashes(body)}
		if selected != nil && selected.id == recordIdOf(body.GetNodeId()) {
			selected.seq, selected.chain = root.Header.Header.GetSeq(), body.GetChainSha256()
		}
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if entry == root {
			continue
		}
		// A native agent owns its run. A launched child journals a different run,
		// and a prompt from another agent still names the receiving agent here.
		if binding != nil && (RecordSource(entry.Header.Header.GetSource()) != RecordSourceObserved ||
			!bytes.Equal(entry.Header.Header.GetAgentId(), binding.agentId[:])) {
			return nil, ErrProgramRunUnavailable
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
		if binding == nil || len(deferred) != 0 {
			// Legacy absence needs no ancestry proof. With missing bodies the
			// caller repeats the whole check on the completed view.
			continue
		}
		id := recordIdOf(child.GetNodeId())
		parent := nodes[recordIdOf(child.GetParentNodeId())]
		if (entry.State != RecordEntryLive && entry.State != RecordEntryArchived) ||
			id == (Id{}) || nodes[id] != nil || parent == nil {
			return nil, ErrProgramRunUnavailable
		}
		args := &SessionNodeCheckArgs{ParentChainSha256: parent.GetChainSha256()}
		if same := child.GetSameAs(); len(same) != 0 {
			args.SameAs = nodes[recordIdOf(same)]
		}
		if SessionNodeCheck(child, args) != nil {
			return nil, ErrProgramRunUnavailable
		}
		nodes[id] = programNodeHashes(child)
		if selected != nil && selected.id == id {
			if entry.Flagged {
				return nil, ErrProgramRunUnavailable
			}
			selected.seq, selected.chain = entry.Header.Header.GetSeq(), child.GetChainSha256()
		}
	}
	if len(deferred) != 0 {
		return nil, nil
	}
	return binding, nil
}

// Keep just the commitments required by a later parent or same_as reference.
func programNodeHashes(node *protocol.SessionEntryBody) *protocol.SessionEntryBody {
	return &protocol.SessionEntryBody{
		NodeId: node.GetNodeId(), ItemSha256: node.GetItemSha256(),
		ChainSha256: node.GetChainSha256(), SameAs: node.GetSameAs(),
	}
}

// Holds the signed root item to the system and local parent-link shapes written by the native Harness.
func nativeProgramRunRoot(runId Id, body *protocol.SessionEntryBody) bool {
	item := &HarnessPiEntry{}
	if json.Unmarshal(body.GetItem(), item) != nil || !programPiEntryKey(item.Id()) || item.Timestamp().IsZero() {
		return false
	}
	if len(body.GetParentRunId()) != 0 {
		// harnessSessionRootEntry removes the Pi parent. The native body alone links the selected node.
		if SessionNodeType(body.GetType()) != SessionNodeMessage || item.Field("parentId") != nil {
			return false
		}
	} else if len(body.GetParentNodeId()) != 0 || !bytes.Equal(bytes.TrimSpace(item.Field("parentId")), []byte("null")) {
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
