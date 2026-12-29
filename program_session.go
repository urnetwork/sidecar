//go:build !ios_extension && !sidecar_http

// Every agent's program (DESIGN-COMPUTE §29.4, §29.5; PROG-M13-03), as the session journal and the member's vault hold
// it:
//
//	prompt     a new session's first agent takes a new program's id where the Harness records programs
//	           (HarnessPrograms, ProgramSession on a Sidecar); its first prompt names the program from its first line
//	           that is not blank after the record's redaction, within ProgramSettings.NameMaxCharCount, and writes its
//	           first version, kind prompt, source observed, the entry that agent and its first ProgramAgent that
//	           agent's spec; later prompts, steers and follow-ups stay in it, and a new session starts another. Its
//	           agents and edges are read from its runs, never written as a version at a launch or a thread (QD-1647,
//	           S-PROGRAMS-7); a later version is the person's act (rename, favorite, trust, export, schedule, share)
//	root       the id rides each agent's first session entry alone (§24.4): a root agent's system message, a child's
//	           link back to its parent, which takes its parent's id and no other, or a continuation's first node
//	read       ProgramOfRun reads a run's program from its checked, locally written root, a continuation's against its
//	           signed source node; a gateway's or an ingested transcript's run has none (§29.5's External)
//	card       the agent's card names the program its registration gave it (agents_card.go)
//
// A version that does not land at the first prompt (the vault unreadable, the writer's head moving under it) leaves the
// run naming a program with no version yet; the session's next prompt tries again, and a reopened run's first prompt
// does, a version found already standing counting as recorded. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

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

	// Reads the remaining nodes of this run and, for a local continuation, its signed source run.
	var binding *programRunBinding
	if err := self.viewFetched(ctx, vaultId, func(deferred map[[sha256.Size]byte]bool) error {
		if err := self.viewProgramRun(ctx, vaultId, runId, func(log *recordReadLog, root *RecordReadEntry, entries []*RecordReadEntry) error {
			var err error
			binding, err = checkedProgramRun(ctx, log, runId, leaf, root, entries, deferred)
			return err
		}); err != nil {
			return err
		}
		return checkVault()
	}); err != nil {
		return nil, err
	}
	return binding, nil
}

// Runs view until it names no body of the vault that is still to be read, fetching the ones it names in between. A run
// that goes on writes while its entries are read, so each view can name bodies the one before it had no entry of.
func (self *ProgramStore) viewFetched(ctx context.Context, vaultId Id, view func(deferred map[[sha256.Size]byte]bool) error) error {
	fetched := map[[sha256.Size]byte]bool{}
	for {
		deferred := map[[sha256.Size]byte]bool{}
		if err := view(deferred); err != nil {
			return err
		}
		if len(deferred) == 0 {
			return nil
		}
		for leaf := range deferred {
			if fetched[leaf] {
				return fmt.Errorf("%w: a body of its run is not readable here", ErrProgramRunUnavailable)
			}
		}
		if _, err := self.record.Reader().FetchBodies(ctx, vaultId, func(entry *RecordReadEntry) bool { return deferred[entry.Leaf] }); err != nil {
			return err
		}
		fetched = deferred
	}
}

// Views the first entry and the other session entries of this locally written run under the reader's locks.
func (self *ProgramStore) viewProgramRun(ctx context.Context, vaultId Id, runId Id,
	view func(log *recordReadLog, root *RecordReadEntry, entries []*RecordReadEntry) error) error {
	return self.viewProgramWriter(ctx, vaultId, self.record.writer.sidecarId, runId, view)
}

// Where this device's reading of a writer's record stood when a view needed it read to its end.
type programRecordBehindError struct {
	complete, forked      bool
	read, highest, pinned uint64
}

// How far the writer's record was read here, beside where it ends.
func (self *programRecordBehindError) Error() string {
	return fmt.Sprintf("%s: its writer's record is read to entry %d of %d here, pinned at %d, forked %t, the last sync whole %t",
		ErrProgramRunUnavailable, self.read, self.highest, self.pinned, self.forked, self.complete)
}

// A run whose record is behind is unavailable.
func (self *programRecordBehindError) Unwrap() error { return ErrProgramRunUnavailable }

// QD-2074 also checks a remote parent in this member's authenticated
// vault. Only that private verifier can select another writer. Another reader's sync that stopped halfway leaves the
// record short of its end, so the view syncs it itself, and gives up where that brings it no further.
func (self *ProgramStore) viewProgramWriter(ctx context.Context, vaultId, writer, runId Id,
	view func(log *recordReadLog, root *RecordReadEntry, entries []*RecordReadEntry) error) error {
	var stood programRecordBehindError
	for tried := false; ; tried = true {
		err := self.viewProgramWriterOnce(ctx, vaultId, writer, runId, view)
		var behind *programRecordBehindError
		if !errors.As(err, &behind) || tried && *behind == stood {
			return err
		}
		stood = *behind
		if err := self.record.Reader().Sync(ctx, vaultId); err != nil {
			return err
		}
	}
}

// One view of the run as this device's last sync left its writer's record.
func (self *ProgramStore) viewProgramWriterOnce(ctx context.Context, vaultId, writer, runId Id,
	view func(log *recordReadLog, root *RecordReadEntry, entries []*RecordReadEntry) error) error {
	behind := &programRecordBehindError{}
	var result error = behind
	if err := self.record.Reader().viewSynced(ctx, vaultId, nil, func(log *recordReadLog) {
		if log == nil {
			return
		}
		behind.complete = log.complete
		chain := log.writerChains[writer]
		if chain == nil {
			return
		}
		head := programVerifiedHead(log, chain, RecordChainHead{})
		behind.read, behind.highest, behind.forked = head.Seq, chain.highest(), len(chain.forkedLeafs) != 0
		if log.pins == nil {
			return
		}
		pin, err := self.record.Reader().pinnedHead(log, writer)
		if err != nil {
			result = err
			return
		}
		behind.pinned = pin.Seq
		if !log.complete || behind.forked || head.Seq == 0 || head.Seq != behind.highest || pin != head {
			return
		}
		result = fmt.Errorf("%w: its writer's record holds no whole run of it", ErrProgramRunUnavailable)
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

// Checks entries as children of root's run, a program run's chained to checked parents; nil while a body is deferred.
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
			return nil, fmt.Errorf("%w: an entry of it is not its agent's own", ErrProgramRunUnavailable)
		}
		if deferred != nil && entry.State == RecordEntryDeferred {
			deferred[entry.Leaf] = true
			continue
		}
		child := &protocol.SessionEntryBody{}
		if entry.BodyInvalid || proto.Unmarshal(entry.Body, child) != nil ||
			len(child.GetParentNodeId()) == 0 || len(child.GetParentRunId()) != 0 ||
			bytes.Equal(child.GetNodeId(), body.GetNodeId()) {
			return nil, fmt.Errorf("%w: a later entry of it does not read as one", ErrProgramRunUnavailable)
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
			return nil, fmt.Errorf("%w: an entry of it follows none of its earlier ones", ErrProgramRunUnavailable)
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

// What records a new session's prompt program for the Harness (§29.4, QD-1647): ProgramSession on a Sidecar.
type HarnessPrograms interface {
	// The program's name from its first prompt's text: its first line that is not blank once the record's redaction
	// has run over the whole text, control characters as spaces, within ProgramSettings.NameMaxCharCount; fallback
	// where no line is left, or where the text cannot be redacted.
	PromptProgramName(text string, fallback string) string
	// Freezes only the first admitted prompt, redacted and scoped to the current vault.
	CapturePromptProgram(text string, fallback string) (*ProgramPromptStart, error)
	// Writes the program's first version in the member's vault, kind prompt, source observed: nil once a version
	// stands, by this call or an earlier one.
	RecordPromptProgram(ctx context.Context, start *ProgramPromptStart) error
}

// Captures a prompt for the run it opens, where a Harness's programs can. A program's prompt is redacted before the
// run journals it, so this is where the redaction list first meets what the person pasted, and its question is the
// run's (§37.7).
type harnessPromptCaptures interface {
	capturePromptProgram(runId Id, text string, fallback string) (*ProgramPromptStart, error)
}

var _ harnessPromptCaptures = (*ProgramSession)(nil)

// A new session's prompt program as its first prompt starts it.
type ProgramPromptStart struct {
	// Private until prepared for the encrypted vault or its sealed retry.
	startingPrompt string
	scope          programVaultScope
	ProgramId      Id
	// The run whose root names the program, which the support log's codes name.
	RunId Id
	// The entry agent: its registered name and the spec it runs on, with no per-run settings.
	Entry HarnessAgentSpec
	Name  string
	// Whether the first prompt was the person's own into a clean run. A prompt from another origin makes a program that
	// stays untrusted until the person trusts it (§29.9).
	Trusted bool
}

// What a ProgramSession runs on.
type ProgramSessionArgs struct {
	// The member's program records, read at use.
	Store func() (*ProgramStore, error)
	// The network's capture redactor, read at use, which a name passes before it is cut.
	Redactor func() (*Redactor, error)
	// Nil takes DefaultProgramSettings.
	Settings *ProgramSettings
	// Nil writes nothing.
	SupportLog SupportLogWriter
}

// A session's prompt program on a Sidecar, over its ProgramStore: see the file header.
type ProgramSession struct {
	store    func() (*ProgramStore, error)
	redactor func() (*Redactor, error)
	settings *ProgramSettings
	log      SupportLogWriter
}

var _ HarnessPrograms = (*ProgramSession)(nil)

// A ProgramSession over args.
func NewProgramSession(args *ProgramSessionArgs) (*ProgramSession, error) {
	if args == nil || args.Store == nil || args.Redactor == nil {
		return nil, fmt.Errorf("%w: a program session needs its store and redactor", ErrProgramInvalid)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultProgramSettings()
	}
	return &ProgramSession{store: args.Store, redactor: args.Redactor, settings: settings, log: SupportLogOrNone(args.SupportLog)}, nil
}

// See HarnessPrograms. The whole text is redacted before any line is taken, so a secret across a cut leaves nothing.
func (self *ProgramSession) PromptProgramName(text string, fallback string) string {
	_, name := self.redactedPrompt(nil, text, fallback)
	return name
}

// Where the redaction list meets the prompt that opens runId.
func programPromptWhere(runId Id) *RedactWhere {
	return &RedactWhere{RunId: &runId, Place: programPromptRedactPlace}
}

// The place of a prompt in the redaction list, as the record's own prompts have it.
const programPromptRedactPlace = "prompt"

// Computes both fields from one redaction, before cutting the first line to the name limit. where is the run the text
// opens, nil for none.
func (self *ProgramSession) redactedPrompt(where *RedactWhere, text string, fallback string) (string, string) {
	redactor, err := self.redactor()
	if err != nil || redactor == nil {
		return "", programPromptLine(fallback, self.settings)
	}
	redacted, _ := redactor.RedactKindAt(RecordKindProgram, where, []byte(text))
	prompt := string(redacted)
	if name := programPromptName(prompt, self.settings); name != "" {
		return prompt, name
	}
	return prompt, programPromptLine(fallback, self.settings)
}

// The name a prompt gives its program: its first line with words in it, empty for none.
func programPromptName(prompt string, settings *ProgramSettings) string {
	for line := range strings.SplitSeq(prompt, "\n") {
		if name := programPromptLine(line, settings); name != "" {
			return name
		}
	}
	return ""
}

// Freezes a prompt in the member's own vault scope. A failed capture is never retried with a different prompt.
func (self *ProgramSession) CapturePromptProgram(text string, fallback string) (*ProgramPromptStart, error) {
	return self.capturePrompt(nil, text, fallback)
}

// See harnessPromptCaptures.
func (self *ProgramSession) capturePromptProgram(runId Id, text string, fallback string) (*ProgramPromptStart, error) {
	return self.capturePrompt(programPromptWhere(runId), text, fallback)
}

// CapturePromptProgram, for the run in where.
func (self *ProgramSession) capturePrompt(where *RedactWhere, text string, fallback string) (*ProgramPromptStart, error) {
	store, err := self.store()
	if err != nil || store == nil {
		return nil, ErrProgramVaultUnavailable
	}
	scope, err := store.readableVaultScope()
	if err != nil {
		return nil, err
	}
	prompt, name := self.redactedPrompt(where, text, fallback)
	program := Program{Kind: ProgramKindPrompt, startingPrompt: prompt}
	if prompt == "" || !program.startingPromptValid(self.settings) {
		return nil, ErrProgramInvalid
	}
	return &ProgramPromptStart{startingPrompt: prompt, Name: name, scope: scope}, nil
}

// A line as a name: valid UTF-8, control characters and line separators as spaces, trimmed, within the bound.
func programPromptLine(line string, settings *ProgramSettings) string {
	line = strings.Map(func(character rune) rune {
		if unicode.IsControl(character) || character == '\u2028' || character == '\u2029' {
			return ' '
		}
		return character
	}, strings.ToValidUTF8(line, string(utf8.RuneError)))
	return strings.TrimSpace(ProgramNameFromFirstPrompt(strings.TrimSpace(line), settings))
}

// See HarnessPrograms. A write the writer's head moved under is tried again, up to PromptWriteCount writes in
// PromptRecordTimeout; a version already standing for the id counts as recorded.
func (self *ProgramSession) RecordPromptProgram(ctx context.Context, start *ProgramPromptStart) error {
	if start == nil || start.ProgramId == (Id{}) {
		return fmt.Errorf("%w: no program", ErrProgramInvalid)
	}
	err := self.record(ctx, start)
	if err != nil {
		self.log.Event(SupportLogCodeProgramsPromptUnrecorded, SupportLogFieldRun(start.RunId.Bytes()))
		return err
	}
	self.log.Event(SupportLogCodeProgramsPromptRecorded, SupportLogFieldRun(start.RunId.Bytes()))
	return nil
}

// Tells a person's session from a run of a program, where a Harness's programs can.
type harnessPromptSessions interface {
	promptSession(ctx context.Context, programId Id) bool
}

var _ harnessPromptSessions = (*ProgramSession)(nil)

// Whether programId is still only the record of a session's first prompt, as the Harness observed it: every session
// draws a program (§29.5), so its id alone does not make a run unattended (§49.10). Nor does a plan kept in it since,
// whose Go was the person's word on the plan and not on a program (§34.8). A definition the person has confirmed since,
// an imported or derived one, and one that cannot be read are programs. An id no version was ever recorded for is a
// session whose prompts could not be recorded, as while the device's writer still spools, since every run of a program
// starts from its recorded definition.
func (self *ProgramSession) promptSession(ctx context.Context, programId Id) bool {
	store, err := self.store()
	if err != nil || store == nil {
		return false
	}
	versions, err := store.versionPath(ctx, programId)
	if errors.Is(err, ErrProgramNotFound) {
		return store.neverRecorded(ctx, programId)
	}
	if err != nil {
		return false
	}
	first := versions[len(versions)-1]
	for i := range len(versions) - 1 {
		if !versions[i].keepsPlanOver(versions[i+1]) {
			return false
		}
	}
	return first.Program.Kind == ProgramKindPrompt && first.Source == RecordSourceObserved
}

// RecordPromptProgram's write.
func (self *ProgramSession) record(ctx context.Context, start *ProgramPromptStart) error {
	store, err := self.store()
	if err != nil {
		return err
	}
	if store == nil {
		return ErrProgramVaultUnavailable
	}
	name := start.Name
	var expected *programVaultScope
	if start.startingPrompt != "" {
		// A retry can cross a change in redaction policy or consent. Never substitute new text.
		if scope, err := store.readableVaultScope(); err != nil || scope != start.scope {
			return ErrProgramInvalid
		}
		var prompt string
		prompt, name = self.redactedPrompt(programPromptWhere(start.RunId), start.startingPrompt, start.Entry.Name)
		if prompt != start.startingPrompt {
			return ErrProgramInvalid
		}
		expected = &start.scope
	}
	ctx, cancel := context.WithTimeout(ctx, self.settings.PromptRecordTimeout)
	defer cancel()
	program := &Program{
		Id: start.ProgramId, Kind: ProgramKindPrompt, Name: name, Entry: start.Entry.Name, Trusted: start.Trusted,
		Agents: []ProgramAgent{{Spec: start.Entry}}, startingPrompt: start.startingPrompt,
	}
	err = fmt.Errorf("%w: no write attempted", ErrProgramJournalUnavailable)
	for range max(self.settings.PromptWriteCount, 0) {
		_, err = store.Put(ctx, &ProgramPutArgs{Program: program, Source: RecordSourceObserved, expectedScope: expected, save: harnessSaveRunPrompt})
		if !errors.Is(err, ErrProgramJournalUnavailable) || ctx.Err() != nil {
			break
		}
	}
	if errors.Is(err, ErrProgramVersionConflict) {
		// a version this session's earlier prompt wrote, before a restart or a lost answer
		if version, getErr := store.Get(ctx, start.ProgramId); getErr == nil && version != nil &&
			version.Program.Kind == ProgramKindPrompt {
			return nil
		}
	}
	return err
}

// The program an agent starts in (§29.5), and whether it is a new prompt program its first prompt records: a launched
// child its parent's and no other; a run of an existing program the one its caller named; a continuation or fork only
// the one its caller copied from the continued run (session_continue.go), none where it gave none; and a new session's
// first agent a new prompt program's, where the Harness records programs. No tool, launch or command names one, so no
// program id is ever taken from text a model wrote.
func (self *Harness) agentProgram(spec *HarnessAgentSpec, start *harnessAgentStart) (*Id, bool, error) {
	if spec.Program != nil && *spec.Program == (Id{}) {
		return nil, false, fmt.Errorf("%w: the zero program", ErrHarnessSpecInvalid)
	}
	switch {
	case start.remoteParent != "":
		if start.parent != nil || spec.Parent == nil || spec.Program != start.remoteGroup || start.continuation != nil {
			return nil, false, ErrHarnessSpecInvalid
		}
		return harnessProgramCopy(start.remoteGroup), false, nil
	case start.parent != nil:
		parentProgram := start.parent.spec.Program
		if (spec.Program == nil) != (parentProgram == nil) || (spec.Program != nil && *spec.Program != *parentProgram) {
			return nil, false, fmt.Errorf("%w: a child takes its parent's program and no other", ErrHarnessSpecInvalid)
		}
		return harnessProgramCopy(parentProgram), false, nil
	case start.carries != nil:
		// the work is another device's, whose own agent has no program either
		return nil, false, nil
	case spec.Program != nil:
		return harnessProgramCopy(spec.Program), false, nil
	case start.continuation != nil || start.driver != nil || self.programs == nil:
		return nil, false, nil
	}
	program := NewId()
	return &program, true, nil
}

// A copy of program, nil for none.
func harnessProgramCopy(program *Id) *Id {
	if program == nil {
		return nil
	}
	copied := *program
	return &copied
}

// The first admitted prompt fixes the definition until a write stands or a refusal ends capture.
type harnessPromptProgram struct {
	start *ProgramPromptStart
}

// A running agent admits one prompt at a time. Each retry uses that same definition, including the original trust.
func (self *harnessAgent) promptProgramStart(origin *HarnessOrigin, text string) *ProgramPromptStart {
	self.stateLock.Lock()
	pending := self.promptProgram
	if pending == nil || pending.start != nil {
		self.stateLock.Unlock()
		if pending != nil {
			return pending.start
		}
		return nil
	}
	entry := HarnessAgentSpec{
		Name: self.name, Model: self.model, Profile: self.profile, Tools: slices.Clone(self.spec.Tools),
		Task: self.spec.Task, SingleAttempt: self.spec.SingleAttempt, PlanFirst: self.spec.PlanFirst, Mentor: self.spec.Mentor, Fallback: self.spec.Fallback, Test: self.spec.Test, MentorLabelAcknowledged: self.spec.MentorLabelAcknowledged,
		Instructions: self.spec.Instructions,
	}
	if budget := self.spec.Budget; budget != nil {
		copied := *budget
		entry.Budget = &copied
	}
	self.stateLock.Unlock()
	capture := self.harness.programs.CapturePromptProgram
	if programs, ok := self.harness.programs.(harnessPromptCaptures); ok {
		capture = func(text string, fallback string) (*ProgramPromptStart, error) {
			return programs.capturePromptProgram(self.run.Id(), text, fallback)
		}
	}
	start, err := capture(text, entry.Name)
	if err != nil || start == nil || start.startingPrompt == "" {
		self.finishPromptProgram(nil)
		return nil
	}
	start.ProgramId, start.RunId, start.Entry = *self.spec.Program, self.run.Id(), entry
	start.Trusted = origin.Trusted() && !self.run.Tainted()
	self.stateLock.Lock()
	pending.start = start
	self.stateLock.Unlock()
	return start
}

// Clears the in-memory and sealed marks after the first version lands or a terminal refusal.
func (self *harnessAgent) finishPromptProgram(verified *ProgramPromptStart) {
	self.stateLock.Lock()
	if self.promptProgram == nil {
		// another try has ended it
		self.stateLock.Unlock()
		return
	}
	// Clearing pending state also happens on terminal refusal. A QD-2074
	// group is eligible only after this exact trusted first version lands.
	self.ordinaryPrompt = self.ordinaryPrompt && verified != nil && verified.Trusted &&
		self.promptProgram != nil && self.promptProgram.start == verified &&
		self.spec.Program != nil && *self.spec.Program == verified.ProgramId && self.run.Id() == verified.RunId
	self.promptProgram = nil
	self.stateLock.Unlock()
	self.harness.openRunPromptUpdate(self, nil)
}

// A transient failure leaves only the frozen definition for another attempt, never a newly named prompt.
func (self *harnessAgent) recordPromptProgram(ctx context.Context, start *ProgramPromptStart) {
	if start == nil {
		return
	}
	self.harness.openRunPromptUpdate(self, start)
	if self.run.awaitsCard() {
		// the program names the agent as it is registered, which records it then
		return
	}
	if self.lease.lateCard() != nil {
		start = func() *ProgramPromptStart {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.promptProgram == nil {
				return nil
			}
			return self.promptProgram.start
		}()
		if start == nil {
			// it was recorded as the agent got its card
			return
		}
	}
	err := self.harness.programs.RecordPromptProgram(ctx, start)
	if err != nil && !errors.Is(err, ErrProgramInvalid) {
		self.harness.log.Warningf("[harness]a session's program was not recorded, its next prompt tries again")
		return
	}
	if err != nil {
		self.finishPromptProgram(nil)
		return
	}
	self.finishPromptProgram(start)
}

// The Program of each agent of a Sidecar's Harness: the session's records in the member's vault, through its
// ProgramStore, the names redacted by the network's capture redactor.
func init() {
	RegisterHarnessSources("programs", func(sidecar *Sidecar, sources *HarnessSources) error {
		session, err := NewProgramSession(&ProgramSessionArgs{
			Store: sidecar.ProgramStore,
			Redactor: func() (*Redactor, error) {
				spool, err := sidecar.Spool()
				if err != nil {
					return nil, err
				}
				return spool.Redactor(), nil
			},
			Settings:   sidecar.settings.Program,
			SupportLog: sidecar.settings.SupportLog,
		})
		if err != nil {
			return err
		}
		sources.Programs = session
		return nil
	})
}
