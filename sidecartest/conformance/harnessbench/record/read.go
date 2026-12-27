//go:build !ios_extension && !sidecar_http

// Package record reads native Harness observations at a verified checkpoint in a closed benchmark vault.
// Its result describes the bounded record read. Task completion and checker verdicts belong to the runner.
package record

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

var (
	// An identity, source or commitment differs from the one the checkpoint requires.
	ErrCheckpointInvalid = errors.New("harness benchmark record checkpoint invalid")
	// The reader cannot establish the required prefix or a material dependency within it.
	ErrCheckpointIncomplete = errors.New("harness benchmark record checkpoint incomplete")
)

// The signed entry's identity and the exact push that holds it in the selected stream.
type EntryRef struct {
	EntryId sidecar.Id
	Seq     uint64
	Version uint64
	Leaf    [sha256.Size]byte
}

// Whether the reference names an exact signed leaf position.
func (self EntryRef) valid() bool {
	return self.EntryId != (sidecar.Id{}) && self.Seq != 0 && self.Version != 0 && self.Leaf != ([sha256.Size]byte{})
}

// The native writer and coverage entry that delimit the read. The fixture controller supplies these independently
// of the model, after it closes task-owned execution and flushes the record to its authorized vault.
type Checkpoint struct {
	LogId           sidecar.Id
	RunId           sidecar.Id
	WriterSidecarId sidecar.Id
	StreamRefId     sidecar.Id
	Coverage        EntryRef
}

// The fixture controller's independently captured bound on the signed writer stream. Last can be the coverage
// itself or a later leaf signed by that writer.
type WriterCut struct {
	LogId           sidecar.Id
	RunId           sidecar.Id
	WriterSidecarId sidecar.Id
	StreamRefId     sidecar.Id
	Last            EntryRef
}

// An observed session node and its authenticated links. Alias nodes retain the reference to the original item.
type Node struct {
	Entry        EntryRef
	NodeId       sidecar.Id
	ParentNodeId sidecar.Id
	SameAsNodeId sidecar.Id
	BlobEntries  []EntryRef
	Tainted      bool
	Marks        uint32
	Redactions   uint32
	Stubs        uint32
	OmittedParts bool
}

// A tool call in an original native assistant item, including an attempt a later result refused.
type ToolAttempt struct {
	NodeId             sidecar.Id
	ToolUseId          string
	ToolName           string
	ArgumentsAvailable bool
	// A read journaled before its response ended, which the response's own attempt repeats beside it.
	Early bool `json:"Early,omitempty"`
}

// What the native result item recorded. A nil IsError leaves the outcome unknown. MailReference marks the
// archived reference that stands in for the mail text.
type ToolResult struct {
	NodeId        sidecar.Id
	ToolUseId     string
	ToolName      string
	IsError       *bool
	MailReference bool
}

// A signed tool_call record and the earlier result item its content commitment names.
type ToolAction struct {
	Entry      EntryRef
	ActionId   [sha256.Size]byte
	ResultNode sidecar.Id
}

// The model, provider and route as recorded by the native writer. Older bodies may omit the route.
// If present, ContextExact is the signed assertion that the recorded request matches the request that was sent.
type ModelCall struct {
	Entry        EntryRef
	Model        string
	Provider     string
	Route        string `json:"Route,omitempty"`
	ContextExact *bool
}

// The verified checkpoint and the observations it held. Incomplete marks recorded gaps or unavailable fields.
// A checkpoint is historical evidence and does not establish that no other action was attempted.
type Observation struct {
	// The authenticated run counters of the last message that holds them, absent in old recordings.
	Parallel       *sidecar.HarnessParallelMeter `json:"Parallel,omitempty"`
	Checkpoint     Checkpoint
	HarnessVersion string
	Gaps           []string
	BodiesDropped  []*protocol.SeqRange
	Tainted        bool
	Incomplete     bool
	Nodes          []Node
	ToolAttempts   []ToolAttempt
	ToolResults    []ToolResult
	ToolActions    []ToolAction
	ModelCalls     []ModelCall
	// The counts a bench report is made of (calls.go).
	Calls CallCounts

	// At least this many adjacent blocks in one original native assistant item have the same tool and exact
	// canonical argument object. A changed call, a non-call block, missing evidence and a new item break adjacency.
	// Nil means no streak of at least two was established from fully held eligible items. The whole-run maximum is unknown.
	IdenticalToolCallStreakLowerBound *int
}

// The leaf's actual version in the writer stream. Slice order retains its position within the push.
type prefixLeaf struct {
	version uint64
	leaf    [sha256.Size]byte
	kind    sidecar.RecordKind
}

// The signed entry's identity at this push position.
func (self prefixLeaf) ref(entry *sidecar.RecordReadEntry) EntryRef {
	return EntryRef{EntryId: entry.EntryId, Seq: entry.Header.Header.GetSeq(), Version: self.version, Leaf: self.leaf}
}

// Reads an exact native checkpoint through the existing authorized record reader. The caller keeps its isolated
// writer quiescent. Later entries can share a push with the checkpoint, and are outside the observations.
func Read(ctx context.Context, source *sidecar.SidecarRecord, checkpoint Checkpoint) (*Observation, error) {
	if source == nil || checkpoint.LogId == (sidecar.Id{}) || checkpoint.RunId == (sidecar.Id{}) ||
		checkpoint.WriterSidecarId == (sidecar.Id{}) || checkpoint.StreamRefId == (sidecar.Id{}) ||
		!checkpoint.Coverage.valid() {
		return nil, fmt.Errorf("%w: missing checkpoint identity", ErrCheckpointInvalid)
	}
	reader, err := syncVault(ctx, source, checkpoint.LogId)
	if err != nil {
		return nil, err
	}
	cut := WriterCut{
		LogId: checkpoint.LogId, RunId: checkpoint.RunId, WriterSidecarId: checkpoint.WriterSidecarId,
		StreamRefId: checkpoint.StreamRefId, Last: checkpoint.Coverage,
	}
	prefix, err := readPrefix(ctx, reader, cut)
	if err != nil {
		return nil, err
	}
	if prefix[len(prefix)-1].kind != sidecar.RecordKindCoverage {
		return nil, fmt.Errorf("%w: coverage occupies a different checkpoint position", ErrCheckpointInvalid)
	}
	anchor, ok := reader.EntryOfLeaf(checkpoint.LogId, checkpoint.Coverage.Leaf)
	if !ok || anchor.Header == nil || anchor.Header.Header == nil {
		return nil, fmt.Errorf("%w: the coverage leaf is unavailable", ErrCheckpointIncomplete)
	}
	if !nativeRunEntry(anchor, checkpoint) || anchor.EntryId != checkpoint.Coverage.EntryId ||
		anchor.Header.Header.GetSeq() != checkpoint.Coverage.Seq {
		return nil, fmt.Errorf("%w: the coverage identity or source differs", ErrCheckpointInvalid)
	}
	positions := make(map[[sha256.Size]byte]prefixLeaf, len(prefix))
	for _, position := range prefix {
		positions[position.leaf] = position
	}
	if _, err := reader.FetchBodies(ctx, checkpoint.LogId, func(entry *sidecar.RecordReadEntry) bool {
		position, found := positions[entry.Leaf]
		return found && isMaterial(position, checkpoint) && nativeRunEntry(entry, checkpoint) && bodyAt(entry, position, checkpoint)
	}); err != nil {
		return nil, fmt.Errorf("%w: fetch the scoped bodies: %w", ErrCheckpointIncomplete, err)
	}
	result, err := observePrefix(ctx, reader, checkpoint, prefix)
	if err != nil {
		return nil, err
	}
	after, err := readPrefix(ctx, reader, cut)
	if err != nil {
		return nil, err
	}
	if !slices.Equal(prefix, after) {
		return nil, fmt.Errorf("%w: the writer prefix changed during the read", ErrCheckpointIncomplete)
	}
	return result, nil
}

// Observes the latest same-run native coverage at or before the exact signed writer cutoff.
// The caller joins task-owned work and flushes its authorized vault before capturing the cut.
// It synchronizes the whole authorized vault before selection and again for the checkpoint read.
// A mirror configured to fetch every body may fetch beyond the cutoff. The selected coverage bounds the observation.
func ReadAtCut(ctx context.Context, source *sidecar.SidecarRecord, cut WriterCut) (*Observation, error) {
	if source == nil || cut.LogId == (sidecar.Id{}) || cut.RunId == (sidecar.Id{}) ||
		cut.WriterSidecarId == (sidecar.Id{}) || cut.StreamRefId == (sidecar.Id{}) || !cut.Last.valid() {
		return nil, fmt.Errorf("%w: missing writer cutoff identity", ErrCheckpointInvalid)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	reader, err := syncVault(ctx, source, cut.LogId)
	if err != nil {
		return nil, err
	}
	prefix, err := readPrefix(ctx, reader, cut)
	if err != nil {
		return nil, err
	}
	coverage, err := selectCoverage(ctx, reader, cut, prefix)
	if err != nil {
		return nil, err
	}

	result, err := Read(ctx, source, Checkpoint{
		LogId: cut.LogId, RunId: cut.RunId, WriterSidecarId: cut.WriterSidecarId, StreamRefId: cut.StreamRefId,
		Coverage: coverage,
	})
	if err != nil {
		return nil, err
	}
	confirmed, err := selectCoverage(ctx, reader, cut, prefix)
	if err != nil {
		return nil, err
	}
	if confirmed != coverage {
		return nil, fmt.Errorf("%w: the selected coverage changed during the read", ErrCheckpointIncomplete)
	}
	after, err := readPrefix(ctx, reader, cut)
	if err != nil {
		return nil, err
	}
	if !slices.Equal(prefix, after) {
		return nil, fmt.Errorf("%w: the writer prefix changed during the read", ErrCheckpointIncomplete)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

// Checks the reader's vault authorization before synchronizing.
func syncVault(ctx context.Context, source *sidecar.SidecarRecord, logId sidecar.Id) (*sidecar.RecordReader, error) {
	vaultId, err := source.SessionReader().VaultId()
	if err != nil {
		return nil, fmt.Errorf("%w: vault authorization: %w", ErrCheckpointIncomplete, err)
	}
	if vaultId != logId {
		return nil, fmt.Errorf("%w: the checkpoint is outside the authorized vault", ErrCheckpointInvalid)
	}
	reader := source.Reader()
	if err := reader.Sync(ctx, logId); err != nil {
		return nil, fmt.Errorf("%w: sync the vault: %w", ErrCheckpointIncomplete, err)
	}
	return reader, nil
}

// Cuts the reader's verified leaves at the named leaf, including its position within the push.
func readPrefix(ctx context.Context, reader *sidecar.RecordReader, cut WriterCut) ([]prefixLeaf, error) {
	streams, complete := reader.Streams(cut.LogId)
	if !complete {
		return nil, fmt.Errorf("%w: the vault has not synced to a complete view", ErrCheckpointIncomplete)
	}
	for _, stream := range streams {
		if stream.StreamSidecarId != cut.WriterSidecarId {
			continue
		}
		if stream.RefId != cut.StreamRefId {
			return nil, fmt.Errorf("%w: the writer stream has a different ref", ErrCheckpointInvalid)
		}
		var prefix []prefixLeaf
		for index, push := range stream.Pushes {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if push.Version != uint64(index)+1 {
				return nil, fmt.Errorf("%w: a writer push is missing", ErrCheckpointIncomplete)
			}
			for _, leaf := range push.Leaves {
				prefix = append(prefix, prefixLeaf{version: push.Version, leaf: leaf.Leaf, kind: leaf.Kind})
				if leaf.Leaf == cut.Last.Leaf {
					if push.Version != cut.Last.Version {
						return nil, fmt.Errorf("%w: the cutoff leaf occupies a different push", ErrCheckpointInvalid)
					}
					return prefix, nil
				}
			}
			if push.Version == cut.Last.Version {
				break
			}
		}
		break
	}
	return nil, fmt.Errorf("%w: the expected writer checkpoint is absent", ErrCheckpointIncomplete)
}

// Selects by signed scope before interpreting the latest coverage's source or body.
func selectCoverage(ctx context.Context, reader *sidecar.RecordReader, cut WriterCut, prefix []prefixLeaf) (EntryRef, error) {
	var coverage EntryRef
	covered, coverageTainted := false, false
	// the run's own entries after its coverage, and the kind of the first that makes the coverage stale
	followedCount := 0
	var stale sidecar.RecordKind
	chain := prefixChain{}
	for _, position := range prefix {
		if err := ctx.Err(); err != nil {
			return EntryRef{}, err
		}
		entry, err := chain.entry(reader, cut.LogId, cut.WriterSidecarId, position)
		if err != nil {
			return EntryRef{}, err
		}
		header := entry.Header.Header
		inWriter := bytes.Equal(header.GetWriterSidecarId(), cut.WriterSidecarId[:])
		if position.leaf == cut.Last.Leaf && (!inWriter || position.ref(entry) != cut.Last) {
			return EntryRef{}, fmt.Errorf("%w: the signed cutoff identity differs", ErrCheckpointInvalid)
		}
		if !bytes.Equal(header.GetRunId(), cut.RunId[:]) {
			continue
		}
		if inWriter && position.kind == sidecar.RecordKindCoverage {
			coverage = position.ref(entry)
			coverageTainted = header.GetTainted()
			covered, followedCount, stale = true, 0, 0
			continue
		}
		if !covered {
			continue
		}
		// The native recorder signs the run's cost next after its coverage, and another run of the same writer can sign
		// between the two. Newly signed taint changes the run state.
		followedCount++
		if stale == 0 && (followedCount != 1 || !inWriter ||
			position.kind != sidecar.RecordKindCost || header.GetSource() != uint32(sidecar.RecordSourceObserved) ||
			(header.GetTainted() && !coverageTainted)) {
			stale = position.kind
		}
	}
	if !covered {
		return EntryRef{}, fmt.Errorf("%w: no same-run coverage in the writer cutoff", ErrCheckpointIncomplete)
	}
	if stale != 0 {
		return EntryRef{}, fmt.Errorf("%w: same-run material follows the coverage inside the cutoff: %s", ErrCheckpointInvalid, stale)
	}
	return coverage, nil
}

// Native bodies used by this reader. Earlier coverage entries leave the selected coverage's cutoff unchanged.
func isMaterial(position prefixLeaf, checkpoint Checkpoint) bool {
	switch position.kind {
	case sidecar.RecordKindSessionEntry, sidecar.RecordKindSessionBlob, sidecar.RecordKindModelCall, sidecar.RecordKindToolCall:
		return true
	case sidecar.RecordKindCoverage:
		return position.leaf == checkpoint.Coverage.Leaf
	default:
		return false
	}
}

// The signed run and writer match the native scope.
func nativeRunEntry(entry *sidecar.RecordReadEntry, checkpoint Checkpoint) bool {
	header := entry.Header.Header
	return bytes.Equal(header.GetRunId(), checkpoint.RunId[:]) &&
		bytes.Equal(header.GetWriterSidecarId(), checkpoint.WriterSidecarId[:]) &&
		header.GetSource() == uint32(sidecar.RecordSourceObserved)
}

// The reader keeps one body for all copies of a leaf. Require that copy to be unambiguous and in the writer prefix.
// Separate bodies can be published in a later push than their headers.
func bodyAt(entry *sidecar.RecordReadEntry, position prefixLeaf, checkpoint Checkpoint) bool {
	if len(entry.Copies) != 1 {
		return false
	}
	entryCopy := entry.Copies[0]
	if entryCopy.StreamSidecarId != checkpoint.WriterSidecarId || entryCopy.Version != position.version {
		return false
	}
	return !entry.BodyApart || (entryCopy.BodyPath != "" &&
		entryCopy.Version <= entryCopy.BodyVersion && entryCopy.BodyVersion <= checkpoint.Coverage.Version)
}

// The previously checked native items that later nodes, parts and action records can reference.
type observedPrefix struct {
	result      *Observation
	nodes       map[sidecar.Id]*checkedNode
	blobs       map[sidecar.Id]*checkedBlob
	signedItems map[sidecar.Id]checkedItem
	// the calls whose arguments parsed, by their use id, and the tools whose capped results nobody read back yet
	parsed map[string]bool
	capped []string
}

// A verified node and the identity a signed tool result can bind.
type checkedNode struct {
	body   *protocol.SessionEntryBody
	fact   Node
	result *ToolResult
	streak callStreak
	// a node the counts leave out: a copy on a branch the harness made, or a read journaled before its response ended
	aside bool
	// the entry that ends the copies after this node
	copyTail string
	// a read's own entry, journaled before its response ended (§34.6): the response's entry names the call again
	early bool
}

// A verified blob in the earlier native prefix.
type checkedBlob struct {
	entry EntryRef
	body  *protocol.SessionBlobBody
}

// The body commitment and optional session node named by a material leaf.
type checkedItem struct {
	commitment [sha256.Size]byte
	node       *checkedNode
}

// The signed writer's previous leaf and sequence in stream order.
type prefixChain struct {
	leaf [sha256.Size]byte
	seq  uint64
}

// Checks each leaf's stream copy and advances the pinned writer's contiguous signed chain.
func (self *prefixChain) entry(reader *sidecar.RecordReader, logId, writerId sidecar.Id, position prefixLeaf) (*sidecar.RecordReadEntry, error) {
	entry, ok := reader.EntryOfLeaf(logId, position.leaf)
	if !ok || entry.Header == nil || entry.Header.Header == nil {
		return nil, fmt.Errorf("%w: a verified writer-stream leaf is missing", ErrCheckpointIncomplete)
	}
	header := entry.Header.Header
	if entry.LogId != logId || entry.Leaf != position.leaf || entry.Header.LeafHash() != position.leaf ||
		entry.Kind() != position.kind || !slices.ContainsFunc(entry.Copies, func(entryCopy *sidecar.RecordEntryCopy) bool {
		return entryCopy.StreamSidecarId == writerId && entryCopy.Version == position.version
	}) {
		return nil, fmt.Errorf("%w: a leaf has no copy at its writer-stream position", ErrCheckpointInvalid)
	}
	if bytes.Equal(header.GetWriterSidecarId(), writerId[:]) {
		if entry.State == sidecar.RecordEntryForked || entry.State == sidecar.RecordEntryLost ||
			header.GetSeq() != self.seq+1 || !bytes.Equal(header.GetPrevSha256(), self.leaf[:]) {
			return nil, fmt.Errorf("%w: the writer chain is not contiguous at seq %d", ErrCheckpointIncomplete, header.GetSeq())
		}
		self.seq, self.leaf = header.GetSeq(), position.leaf
	}
	return entry, nil
}

// Checks the signed writer chain in stream order and adds only material that lies within it.
func observePrefix(ctx context.Context, reader *sidecar.RecordReader, checkpoint Checkpoint, prefix []prefixLeaf) (*Observation, error) {
	state := &observedPrefix{
		result: &Observation{Checkpoint: checkpoint}, nodes: map[sidecar.Id]*checkedNode{},
		blobs: map[sidecar.Id]*checkedBlob{}, signedItems: map[sidecar.Id]checkedItem{}, parsed: map[string]bool{},
	}
	chain := prefixChain{}
	for _, position := range prefix {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entry, err := chain.entry(reader, checkpoint.LogId, checkpoint.WriterSidecarId, position)
		if err != nil {
			return nil, err
		}
		header := entry.Header.Header
		inRun := bytes.Equal(header.GetRunId(), checkpoint.RunId[:])
		material := isMaterial(position, checkpoint)
		if position.leaf == checkpoint.Coverage.Leaf && (!inRun || entry.EntryId != checkpoint.Coverage.EntryId || header.GetSeq() != checkpoint.Coverage.Seq) {
			return nil, fmt.Errorf("%w: the coverage identity differs", ErrCheckpointInvalid)
		}
		if !inRun {
			continue
		}
		state.result.Tainted = state.result.Tainted || entry.Flagged
		if !material {
			continue
		}
		if !nativeRunEntry(entry, checkpoint) {
			return nil, fmt.Errorf("%w: non-native material at seq %d", ErrCheckpointInvalid, header.GetSeq())
		}
		if entry.State != sidecar.RecordEntryLive || entry.BodyInvalid || len(entry.Body) == 0 || !bodyAt(entry, position, checkpoint) {
			return nil, fmt.Errorf("%w: material body at seq %d is unavailable at the cutoff", ErrCheckpointIncomplete, header.GetSeq())
		}
		ref := position.ref(entry)
		if err := state.observe(entry, ref); err != nil {
			return nil, fmt.Errorf("seq %d: %w", ref.Seq, err)
		}
	}
	return state.result, nil
}

// Interprets the authenticated body and adds its reference for later dependencies only after it checks.
func (self *observedPrefix) observe(entry *sidecar.RecordReadEntry, ref EntryRef) error {
	header := entry.Header.Header
	if _, exists := self.signedItems[ref.EntryId]; exists {
		return fmt.Errorf("%w: duplicate material entry id", ErrCheckpointInvalid)
	}
	var namedItems []checkedItem
	for _, content := range header.GetContent() {
		objectId, err := sidecar.IdFromBytes(content.GetObjectId())
		named, ok := self.signedItems[objectId]
		if err != nil || !ok || !bytes.Equal(content.GetRepoId(), self.result.Checkpoint.LogId[:]) ||
			!bytes.Equal(content.GetCommitment(), named.commitment[:]) {
			return fmt.Errorf("%w: a content reference lacks its earlier material entry", ErrCheckpointIncomplete)
		}
		namedItems = append(namedItems, named)
	}
	checked := checkedItem{commitment: [sha256.Size]byte(header.GetBodyCommitment())}
	switch entry.Kind() {
	case sidecar.RecordKindCoverage:
		coverage := &protocol.Coverage{}
		if proto.Unmarshal(entry.Body, coverage) != nil || !sidecar.IsNativeHarnessRunName(coverage.GetHarness()) ||
			coverage.GetVersion() == "" || !slices.Equal(coverage.GetSources(), []string{sidecar.RecordCoverageSourceHarness}) ||
			!bytes.Equal(coverage.GetRunId(), self.result.Checkpoint.RunId[:]) || coverage.GetLastSeq() >= ref.Seq {
			return fmt.Errorf("%w: the coverage does not describe the native checkpoint", ErrCheckpointInvalid)
		}
		for _, dropped := range coverage.GetBodiesDropped() {
			if dropped.GetLast() >= ref.Seq {
				return fmt.Errorf("%w: coverage names bodies beyond its cutoff", ErrCheckpointInvalid)
			}
		}
		self.result.HarnessVersion = coverage.GetVersion()
		self.result.Gaps = coverage.GetGaps()
		self.result.BodiesDropped = coverage.GetBodiesDropped()
		self.result.Incomplete = self.result.Incomplete || len(self.result.Gaps) != 0 || len(self.result.BodiesDropped) != 0
	case sidecar.RecordKindSessionEntry:
		node, err := self.observeNode(entry, ref)
		if err != nil {
			return err
		}
		checked.node = node
	case sidecar.RecordKindSessionBlob:
		body := &protocol.SessionBlobBody{}
		if proto.Unmarshal(entry.Body, body) != nil {
			return fmt.Errorf("%w: session blob body", ErrCheckpointInvalid)
		}
		self.blobs[ref.EntryId] = &checkedBlob{entry: ref, body: body}
	case sidecar.RecordKindModelCall:
		if err := self.observeModelCall(entry, ref); err != nil {
			return err
		}
	case sidecar.RecordKindToolCall:
		if err := self.observeToolAction(entry, ref, namedItems); err != nil {
			return err
		}
	}
	self.signedItems[ref.EntryId] = checked
	return nil
}

// Verifies parents, same-as origins and large parts without looking past the node's position.
func (self *observedPrefix) observeNode(entry *sidecar.RecordReadEntry, ref EntryRef) (*checkedNode, error) {
	body := &protocol.SessionEntryBody{}
	if proto.Unmarshal(entry.Body, body) != nil || len(body.GetNodeId()) != len(sidecar.Id{}) {
		return nil, fmt.Errorf("%w: session node body", ErrCheckpointInvalid)
	}
	nodeId := sidecar.Id(body.GetNodeId())
	if nodeId == (sidecar.Id{}) || self.nodes[nodeId] != nil {
		return nil, fmt.Errorf("%w: missing or duplicate session node identity", ErrCheckpointInvalid)
	}
	fact := Node{Entry: ref, NodeId: nodeId, Tainted: entry.Flagged, Marks: body.GetMarks(), Redactions: body.GetRedactions(), Stubs: body.GetStubs()}
	check := &sidecar.SessionNodeCheckArgs{}
	if len(body.GetParentRunId()) != 0 {
		return nil, fmt.Errorf("%w: a node depends on another run", ErrCheckpointIncomplete)
	}
	if len(body.GetParentNodeId()) != 0 {
		parentId, err := sidecar.IdFromBytes(body.GetParentNodeId())
		parent := self.nodes[parentId]
		if err != nil || parent == nil {
			return nil, fmt.Errorf("%w: no earlier parent in the writer prefix", ErrCheckpointIncomplete)
		}
		fact.ParentNodeId = parentId
		check.ParentChainSha256 = parent.body.GetChainSha256()
	}
	var original *checkedNode
	if len(body.GetSameAs()) != 0 {
		originalId, err := sidecar.IdFromBytes(body.GetSameAs())
		original = self.nodes[originalId]
		if err != nil || original == nil {
			return nil, fmt.Errorf("%w: no earlier same-as original in the writer prefix", ErrCheckpointIncomplete)
		}
		if body.GetType() != original.body.GetType() {
			return nil, fmt.Errorf("%w: a same-as node's type differs from its original", ErrCheckpointInvalid)
		}
		fact.SameAsNodeId = originalId
		check.SameAs = original.body
	}
	if sidecar.SessionNodeCheck(body, check) != nil {
		// Its diagnostic can name private item keys.
		return nil, fmt.Errorf("%w: session node did not verify", ErrCheckpointInvalid)
	}
	checked := &checkedNode{body: body, fact: fact}
	if original == nil {
		if err := self.observeOriginal(checked); err != nil {
			return nil, err
		}
	} else if original.result != nil {
		result := *original.result
		result.NodeId = nodeId
		checked.result = &result
	}
	self.nodes[nodeId] = checked
	self.result.Nodes = append(self.result.Nodes, checked.fact)
	return checked, nil
}

// Restores earlier verified parts and projects original assistant attempts or tool results without raw contents.
func (self *observedPrefix) observeOriginal(node *checkedNode) error {
	body := node.body
	partBytes := map[string][]byte{}
	for _, part := range body.GetParts() {
		if part.GetOmitted() {
			node.fact.OmittedParts = true
			continue
		}
		var pieces []*protocol.SessionBlobBody
		for _, entryIdBytes := range part.GetBlobEntryIds() {
			entryId, err := sidecar.IdFromBytes(entryIdBytes)
			blob := self.blobs[entryId]
			if err != nil || blob == nil {
				return fmt.Errorf("%w: no earlier blob piece in the writer prefix", ErrCheckpointIncomplete)
			}
			node.fact.BlobEntries = append(node.fact.BlobEntries, blob.entry)
			pieces = append(pieces, blob.body)
		}
		content, err := sidecar.SessionPartAssemble(part, pieces)
		if err != nil {
			return fmt.Errorf("%w: session part did not verify", ErrCheckpointInvalid)
		}
		partBytes[part.GetPointer()] = content
	}
	item, err := sidecar.SessionItemRestore(body.GetItem(), body.GetParts(), partBytes)
	if err != nil {
		return fmt.Errorf("%w: session item did not restore", ErrCheckpointInvalid)
	}
	pi := &sidecar.HarnessPiEntry{}
	if json.Unmarshal(item, pi) != nil || pi.Type() == "" || !sidecar.SessionNodeType(body.GetType()).MatchesPi(pi) {
		return fmt.Errorf("%w: session item does not match its recorded type", ErrCheckpointInvalid)
	}
	redactedOrStubbed := node.fact.Redactions != 0 || node.fact.Stubs != 0
	self.result.Incomplete = self.result.Incomplete || redactedOrStubbed || node.fact.OmittedParts
	self.markAside(node, pi)
	message := pi.Message()
	if message == nil {
		self.result.Incomplete = self.result.Incomplete || pi.Type() == sidecar.HarnessPiEntryMessage
		return nil
	}
	if meter := message.ParallelMeter(); meter != nil {
		self.result.Parallel = meter
	}
	switch message.Role() {
	case sidecar.HarnessPiRoleAssistant:
		var blocks []*sidecar.HarnessPiBlock
		if json.Unmarshal(message.Field("content"), &blocks) != nil || blocks == nil {
			self.result.Incomplete = true
			self.result.Calls.Unread++
			return nil
		}
		for index, block := range blocks {
			if block == nil || block.Type() == "" {
				self.result.Incomplete = true
				continue
			}
			call := block.ToolCall()
			if call == nil {
				continue
			}
			if call.Id == "" || call.Name == "" {
				self.result.Incomplete = true
				continue
			}
			available := !redactedOrStubbed && json.Valid(call.Arguments)
			if available && node.fact.OmittedParts {
				argument := fmt.Sprintf("/message/content/%d/arguments", index)
				available = !slices.ContainsFunc(body.GetParts(), func(part *protocol.SessionPart) bool {
					pointer := part.GetPointer()
					return part.GetOmitted() && (pointer == argument ||
						strings.HasPrefix(pointer, argument+"/") || strings.HasPrefix(argument, pointer+"/"))
				})
			}
			self.result.Incomplete = self.result.Incomplete || !available
			self.result.ToolAttempts = append(self.result.ToolAttempts, ToolAttempt{
				NodeId: node.fact.NodeId, ToolUseId: call.Id, ToolName: call.Name, ArgumentsAvailable: available, Early: node.early,
			})
		}
		self.countAssistant(node, message, blocks, !redactedOrStubbed && !node.fact.OmittedParts)
		if len(blocks) >= 2 && message.StopReason() == sidecar.HarnessPiStopToolUse && !redactedOrStubbed && len(body.GetParts()) == 0 {
			self.observeIdenticalToolCallStreak(item, blocks)
		}
	case sidecar.HarnessPiRoleToolResult:
		var isError *bool
		if raw := message.Field("isError"); raw != nil && json.Unmarshal(raw, &isError) != nil {
			return fmt.Errorf("%w: the tool result outcome does not parse", ErrCheckpointInvalid)
		}
		result := ToolResult{NodeId: node.fact.NodeId, ToolUseId: message.ToolCallId(), ToolName: message.ToolName(), IsError: isError}
		if result.ToolName == "mail_read" || result.ToolName == "mail_list" {
			var details struct {
				MailReference json.RawMessage `json:"mail_reference"`
			}
			if json.Unmarshal(message.Details(), &details) == nil {
				result.MailReference = details.MailReference != nil
			}
		}
		self.result.Incomplete = self.result.Incomplete || isError == nil || result.ToolUseId == "" || result.ToolName == "" || result.MailReference
		node.result = &result
		self.countResult(node, message, &result, !redactedOrStubbed && !node.fact.OmittedParts)
		self.result.ToolResults = append(self.result.ToolResults, result)
	case sidecar.HarnessPiRoleSystem, sidecar.HarnessPiRoleUser, sidecar.HarnessPiRoleBashExecution,
		sidecar.HarnessPiRoleCustom, sidecar.HarnessPiRoleBranchSummary, sidecar.HarnessPiRoleCompactionSummary:
		// These native roles supply no assistant tool attempts or tool result outcomes.
	default:
		self.result.Incomplete = true
	}
	return nil
}

// Retains only the length of a repeated block span in an intact, canonical recorded item.
func (self *observedPrefix) observeIdenticalToolCallStreak(item []byte, blocks []*sidecar.HarnessPiBlock) {
	canonical, err := sidecar.CanonicalJson(item)
	if err != nil || !bytes.Equal(canonical, item) {
		return
	}
	seenIds := map[string]bool{}
	var previous *sidecar.HarnessPiToolCall
	streak, longest := 0, 0
	for _, block := range blocks {
		var call *sidecar.HarnessPiToolCall
		if block != nil {
			call = block.ToolCall()
		}
		if call != nil && call.Id != "" {
			if seenIds[call.Id] {
				return
			}
			seenIds[call.Id] = true
		}
		if call == nil || call.Id == "" || call.Name == "" || len(call.Arguments) == 0 || call.Arguments[0] != '{' {
			previous, streak = nil, 0
			continue
		}
		if previous == nil || call.Name != previous.Name || !bytes.Equal(call.Arguments, previous.Arguments) {
			streak = 0
		}
		streak++
		longest = max(longest, streak)
		previous = call
	}
	if prior := self.result.IdenticalToolCallStreakLowerBound; longest >= 2 && (prior == nil || *prior < longest) {
		self.result.IdenticalToolCallStreakLowerBound = &longest
	}
}

// Checks the call's references and retains its labels and recorded request exactness.
func (self *observedPrefix) observeModelCall(entry *sidecar.RecordReadEntry, ref EntryRef) error {
	body := &protocol.ModelCallBody{}
	if proto.Unmarshal(entry.Body, body) != nil {
		return fmt.Errorf("%w: model call body", ErrCheckpointInvalid)
	}
	fact := ModelCall{Entry: ref, Model: body.GetModel(), Provider: body.GetProvider(), Route: body.GetRoute()}
	if callContext := body.GetContext(); callContext != nil {
		nodeIds := [][]byte{callContext.GetInputNodeId()}
		if len(callContext.GetSystemNodeId()) != 0 {
			nodeIds = append(nodeIds, callContext.GetSystemNodeId())
		}
		nodeIds = append(nodeIds, callContext.GetOutputNodeIds()...)
		for _, nodeIdBytes := range nodeIds {
			nodeId, err := sidecar.IdFromBytes(nodeIdBytes)
			if err != nil || self.nodes[nodeId] == nil {
				return fmt.Errorf("%w: a model call references a node outside its earlier prefix", ErrCheckpointIncomplete)
			}
		}
		exact := callContext.GetExact()
		fact.ContextExact = &exact
		self.result.Incomplete = self.result.Incomplete || !exact
	} else {
		self.result.Incomplete = true
	}
	self.result.Incomplete = self.result.Incomplete || fact.Model == "" || fact.Provider == ""
	self.result.ModelCalls = append(self.result.ModelCalls, fact)
	return nil
}

// Binds the native action identity and use id to the earlier committed result item, where the writer kept it.
func (self *observedPrefix) observeToolAction(entry *sidecar.RecordReadEntry, ref EntryRef, namedItems []checkedItem) error {
	body := &protocol.ToolCallBody{}
	if proto.Unmarshal(entry.Body, body) != nil {
		return fmt.Errorf("%w: tool call body", ErrCheckpointInvalid)
	}
	if len(namedItems) == 0 {
		self.result.Incomplete = true
		return nil
	}
	if len(namedItems) != 1 || namedItems[0].node == nil || namedItems[0].node.result == nil {
		return fmt.Errorf("%w: the tool call names no single native tool result", ErrCheckpointInvalid)
	}
	result := namedItems[0].node.result
	actionId, err := sidecar.RecordToolActionId(self.result.Checkpoint.RunId, body.GetToolUseId())
	if err != nil || !bytes.Equal(actionId[:], entry.Header.Header.GetActionId()) ||
		body.GetToolUseId() != result.ToolUseId || body.GetToolName() != result.ToolName {
		return fmt.Errorf("%w: the tool action and its result differ", ErrCheckpointInvalid)
	}
	self.result.ToolActions = append(self.result.ToolActions, ToolAction{Entry: ref, ActionId: actionId, ResultNode: result.NodeId})
	return nil
}
