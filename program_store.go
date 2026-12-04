//go:build !ios_extension && !sidecar_http

// Writes and projects program version records in the member's vault (DESIGN-COMPUTE §29.13). The store is safe for
// concurrent use, and its listeners run outside record locks.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var (
	ErrProgramVaultUnavailable     = errors.New("program vault unavailable")
	ErrProgramNotFound             = errors.New("program not found")
	ErrProgramConfirmationRequired = errors.New("a program change requires the person's confirmation")
	ErrProgramVersionConflict      = errors.New("program version conflicts with its history")
)

// A definition as written in the member's vault.
type ProgramVersion struct {
	Program         *Program
	EntryId         Id
	Replaces        *Id
	WriterSidecarId Id
	Seq             uint64
	PushTimeMillis  int64
	Source          RecordSource
}

// One version to append. The first prompt supplies a missing name only when its program starts.
type ProgramPutArgs struct {
	Program     *Program
	Replaces    *Id
	Source      RecordSource
	Confirmed   bool
	FirstPrompt string
}

// The member's program view over their verified vault record.
type ProgramStore struct {
	record   *SidecarRecord
	settings ProgramSettings
}

// Opens a view over the record. The current member's vault is resolved each time it is used.
func NewProgramStore(record *SidecarRecord, settings *ProgramSettings) (*ProgramStore, error) {
	if record == nil {
		return nil, ErrProgramVaultUnavailable
	}
	if settings == nil {
		settings = DefaultProgramSettings()
	}
	return &ProgramStore{record: record, settings: *settings}, nil
}

// Opens a program view with this device's record and settings.
func (self *Sidecar) ProgramStore() (*ProgramStore, error) {
	record, err := self.Record()
	if err != nil {
		return nil, err
	}
	return NewProgramStore(record, self.settings.Program)
}

// Appends a version to the direct journal. A first version requires a complete vault view. A confirmed edit uses a
// proved predecessor from the journal or verified history. The reader sees a version once its stream is pushed.
func (self *ProgramStore) Put(ctx context.Context, args *ProgramPutArgs) (*RecordEntryRef, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if args == nil || args.Program == nil || args.Replaces != nil && *args.Replaces == (Id{}) {
		return nil, fmt.Errorf("%w: missing program or invalid predecessor", ErrProgramInvalid)
	}
	program := *args.Program
	switch args.Source {
	case RecordSourceApprover:
		if !args.Confirmed {
			return nil, ErrProgramConfirmationRequired
		}
	case RecordSourceObserved:
		if program.Kind != ProgramKindPrompt || args.Replaces != nil || program.Favorite {
			return nil, ErrProgramConfirmationRequired
		}
		if program.Name == "" {
			program.Name = ProgramNameFromFirstPrompt(args.FirstPrompt, &self.settings)
		}
	default:
		return nil, ErrProgramConfirmationRequired
	}
	if err := program.Validate(&self.settings); err != nil {
		return nil, err
	}
	body, err := programBodyOf(&program, args.Replaces)
	if err != nil {
		return nil, err
	}
	self.record.programWriteLock.Lock()
	defer self.record.programWriteLock.Unlock()
	writer := self.record.writer
	vaultId, ok := recordProgramVault(writer.auth(), writer.sidecarId)
	if !ok {
		return nil, ErrProgramVaultUnavailable
	}
	pending, err := self.pendingVersions(vaultId)
	if err != nil {
		return nil, err
	}
	// Take the journal snapshot first. A push that acknowledges one of those entries can now only move it into
	// the reader's view. A disconnected writer can still use its journal and the entries it already verified.
	reader := self.record.Reader()
	syncErr := reader.Sync(ctx, vaultId)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	history, complete, err := self.readProgramHistory(ctx, vaultId, pending)
	if err != nil {
		return nil, err
	}
	var content []*RecordContentRef
	if args.Replaces == nil {
		for _, entry := range history.entries {
			if entry != nil && entry.version != nil && entry.version.Program.Id == program.Id {
				return nil, fmt.Errorf("%w: the program already has a version", ErrProgramVersionConflict)
			}
		}
		if syncErr != nil || !complete {
			return nil, errors.Join(fmt.Errorf("%w: the program history is incomplete", ErrProgramVaultUnavailable), syncErr)
		}
	} else {
		predecessor := programVersionLineage(history)[*args.Replaces]
		if predecessor == nil || predecessor.version.Program.Id != program.Id {
			return nil, errors.Join(fmt.Errorf("%w: no such predecessor in this program", ErrProgramVersionConflict), syncErr)
		}
		if predecessor.version.Program.Kind != program.Kind {
			return nil, fmt.Errorf("%w: a version changes the program's kind", ErrProgramVersionConflict)
		}
		content = []*RecordContentRef{&predecessor.ref}
	}
	refs, err := writer.Append(&RecordDraft{
		Kind: RecordKindProgram, Source: args.Source, NoSession: true, Body: body, LogId: &vaultId, Content: content,
	})
	if err != nil {
		return nil, err
	}
	if len(refs) != 1 || refs[0] == nil || refs[0].Spooled || refs[0].LogId != vaultId {
		return nil, ErrProgramVaultUnavailable
	}
	return refs[0], nil
}

// Opens signed program journal entries before a predecessor check, including entries replayed at open.
func (self *ProgramStore) pendingVersions(vaultId Id) ([]*programHistoryEntry, error) {
	writer := self.record.writer
	if err := writer.load(); err != nil {
		return nil, err
	}
	pending, err := writer.chain.Pending(vaultId)
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, entry := range pending {
			entry.Clear()
		}
	}()
	versions := []*programHistoryEntry{}
	for _, sealed := range pending {
		header, signed, err := recordSignedHeader(sealed.Signed)
		if err != nil {
			return nil, err
		}
		if header.Kind() != RecordKindProgram {
			continue
		}
		if !bytes.Equal(header.Header.GetWriterSidecarId(), writer.sidecarId[:]) || !bytes.Equal(signed.GetSignerId(), writer.sidecarId[:]) {
			return nil, fmt.Errorf("%w: a program journal entry names another writer", ErrRecordChainCorrupt)
		}
		if err := bridge.VerifySigned(signed, RecordEntryPurpose, bridge.SignedType_SIGNED_RECORD_HEADER,
			bridge.SignedKeyAlgEd25519, writer.identityPublicKey); err != nil {
			return nil, fmt.Errorf("%w: a program journal entry's signature", ErrRecordChainCorrupt)
		}
		body, err := RecordOpen(header, sealed.SealedBody, sealed.Key, sealed.Salt)
		if err != nil {
			return nil, fmt.Errorf("%w: a program journal entry's body", ErrRecordChainCorrupt)
		}
		entry := &RecordReadEntry{LogId: vaultId, EntryId: sealed.EntryId, Header: header, State: RecordEntryLive, Body: body}
		version := self.programHistoryEntry(entry, true)
		clear(body)
		if version != nil {
			versions = append(versions, version)
		}
	}
	return versions, nil
}

// Reads the newest definition of id with a proved and unambiguous lineage.
func (self *ProgramStore) Get(ctx context.Context, id Id) (*ProgramVersion, error) {
	newest, err := self.versions(ctx, &id)
	if err != nil {
		return nil, err
	}
	if version := newest[id]; version != nil {
		return version, nil
	}
	return nil, ErrProgramNotFound
}

// Reads each program's newest verified version, in program-id order.
func (self *ProgramStore) List(ctx context.Context) ([]*ProgramVersion, error) {
	newest, err := self.versions(ctx, nil)
	if err != nil {
		return nil, err
	}
	versions := make([]*ProgramVersion, 0, len(newest))
	for _, id := range slices.SortedFunc(maps.Keys(newest), Id.Cmp) {
		versions = append(versions, newest[id])
	}
	return versions, nil
}

// Subscribes to changes of the current vault. The listener can read the new view and remove itself. The returned
// function ends the subscription. Register again after changing the record's stream binding.
func (self *ProgramStore) AddListener(listener func()) (func(), error) {
	if listener == nil {
		return nil, fmt.Errorf("%w: no listener", ErrProgramInvalid)
	}
	vaultId, err := self.readableVault()
	if err != nil {
		return nil, err
	}
	changed := make(chan struct{}, 1)
	stopped := make(chan struct{})
	remove := self.record.writer.boundStreams().Subscribe(vaultId, func(Id) {
		select {
		case <-stopped:
		case changed <- struct{}{}:
		default:
		}
	})
	go func() {
		for {
			select {
			case <-stopped:
				return
			case <-changed:
				select {
				case <-stopped:
					return
				default:
				}
				if current, err := self.readableVault(); err == nil && current == vaultId {
					listener()
				}
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(stopped)
			remove()
		})
	}, nil
}

// Resolves the member's own vault and checks its current read rights.
func (self *ProgramStore) readableVault() (Id, error) {
	writer := self.record.writer
	auth := writer.auth()
	memberId, member := auth.Member(writer.sidecarId)
	if member {
		vaultId, ok := auth.Vault(memberId)
		if ok && !recordIsTeamLog(auth, vaultId) && auth.Consented(vaultId, writer.sidecarId) && auth.Reads(vaultId, writer.sidecarId) {
			return vaultId, nil
		}
	}
	return Id{}, ErrProgramVaultUnavailable
}

// Syncs the current vault and selects the newest version of each linked program.
func (self *ProgramStore) versions(ctx context.Context, id *Id) (map[Id]*ProgramVersion, error) {
	vaultId, err := self.readableVault()
	if err != nil {
		return nil, err
	}
	reader := self.record.Reader()
	if err := reader.Sync(ctx, vaultId); err != nil {
		return nil, err
	}
	if current, err := self.readableVault(); err != nil || current != vaultId {
		return nil, ErrProgramVaultUnavailable
	}
	history, _, err := self.readProgramHistory(ctx, vaultId, nil)
	if err != nil {
		return nil, err
	}
	byWriter := map[Id]map[Id]*ProgramVersion{}
	for _, entry := range programVersionLineage(history) {
		version := entry.version
		programId := version.Program.Id
		if id != nil && programId != *id {
			continue
		}
		if byWriter[programId] == nil {
			byWriter[programId] = map[Id]*ProgramVersion{}
		}
		versions := byWriter[programId]
		if held := versions[version.WriterSidecarId]; held == nil || held.Seq < version.Seq {
			versions[version.WriterSidecarId] = version
		}
	}
	// Each writer's newest by sequence represents that writer. Across writers the latest signed push wins, then
	// the higher writer id (RECORD.md §5.5).
	newest := make(map[Id]*ProgramVersion, len(byWriter))
	for programId, versions := range byWriter {
		for _, version := range versions {
			held := newest[programId]
			if held == nil || held.PushTimeMillis < version.PushTimeMillis ||
				(held.PushTimeMillis == version.PushTimeMillis && held.WriterSidecarId.Cmp(version.WriterSidecarId) < 0) {
				newest[programId] = version
			}
		}
	}
	return newest, nil
}

// A verified definition, or the signed header that remains after its body has been erased or expired.
type programHistoryEntry struct {
	ref            RecordContentRef
	leaf           [sha256.Size]byte
	writer         Id
	seq            uint64
	pushTimeMillis int64
	pending        bool
	source         RecordSource
	version        *ProgramVersion
	replaces       *Id
	content        *protocol.ContentRef
}

type programHistory struct {
	entries map[Id]*programHistoryEntry
	// A gap in verified history or an existing erasure can leave this predecessor unavailable.
	missing map[Id]bool
}

// Reads program entries and completeness atomically. A verified disposition, including an erasure or fork, takes
// precedence over a journal copy captured before the sync.
func (self *ProgramStore) readProgramHistory(ctx context.Context, vaultId Id, pending []*programHistoryEntry) (
	programHistory, bool, error) {
	history := programHistory{entries: make(map[Id]*programHistoryEntry, len(pending))}
	complete := false
	err := self.record.Reader().viewSynced(ctx, vaultId, nil, func(log *recordReadLog) {
		mayHaveMissingEntries := true
		if log != nil {
			complete = log.complete
			mayHaveMissingEntries = !complete
			for _, chain := range log.writerChains {
				if chain.head < uint64(len(chain.seqLeafs)) {
					mayHaveMissingEntries = true
					break
				}
			}
			if log.pins != nil && !mayHaveMissingEntries {
				for writer, pin := range log.pins.writerHeads {
					if chain := log.writerChains[writer]; chain == nil || chain.head < pin.Seq {
						mayHaveMissingEntries = true
						break
					}
				}
			}
			for _, entry := range log.ordered {
				if entry.Kind() != RecordKindProgram {
					continue
				}
				id := entry.EntryId
				writer := recordIdOf(entry.Header.Header.GetWriterSidecarId())
				chain := log.writerChains[writer]
				_, seen := history.entries[id]
				if seen || entry.State == RecordEntryForked || chain != nil && chain.forkedLeafs[entry.Leaf] {
					history.entries[id] = nil
					continue
				}
				history.entries[id] = self.programHistoryEntry(entry, false)
			}
		}
		for _, entry := range pending {
			id := entry.ref.EntryId
			if _, seen := history.entries[id]; seen {
				continue
			}
			if log != nil {
				if log.erasedEntryIds[id] {
					continue
				}
				if chain := log.writerChains[entry.writer]; chain != nil {
					if leaf, held := chain.seqLeafs[entry.seq]; held && leaf != entry.leaf {
						history.entries[id] = nil
						continue
					}
				}
			}
			history.entries[id] = entry
		}
		for _, entry := range history.entries {
			if entry == nil || entry.replaces == nil {
				continue
			}
			id := *entry.replaces
			if _, seen := history.entries[id]; !seen && (mayHaveMissingEntries || log != nil && log.erasedEntryIds[id]) {
				if history.missing == nil {
					history.missing = make(map[Id]bool)
				}
				history.missing[id] = true
			}
		}
		if log != nil && len(history.missing) != 0 {
			for _, entry := range log.ordered {
				delete(history.missing, entry.EntryId)
			}
		}
	})
	return history, complete, err
}

// Matches a live version's predecessor to its signed content reference. An erased entry has only the signed
// reference. Older body-only links still work when the predecessor's definition is readable.
func (self *ProgramStore) programHistoryEntry(entry *RecordReadEntry, pending bool) *programHistoryEntry {
	header := entry.Header.Header
	commitment := header.GetBodyCommitment()
	if len(commitment) != sha256.Size || !bytes.Equal(header.GetLogId(), entry.LogId[:]) ||
		!bytes.Equal(header.GetEntryId(), entry.EntryId[:]) {
		return nil
	}
	source := RecordSource(header.GetSource())
	if source != RecordSourceObserved && source != RecordSourceApprover {
		return nil
	}
	candidate := &programHistoryEntry{
		ref:    RecordContentRef{LogId: entry.LogId, EntryId: entry.EntryId, Commitment: [sha256.Size]byte(commitment)},
		leaf:   entry.Header.LeafHash(),
		writer: recordIdOf(header.GetWriterSidecarId()), seq: header.GetSeq(),
		pushTimeMillis: entry.PushTimeMillis, pending: pending, source: source,
	}
	if !entry.State.KeyGone() {
		version, err := programVersionOf(entry, &self.settings)
		if err != nil {
			return nil
		}
		candidate.version = version
		candidate.replaces = version.Replaces
	}
	if refs := header.GetContent(); len(refs) != 0 {
		if len(refs) != 1 || source != RecordSourceApprover {
			return nil
		}
		ref := refs[0]
		id, err := IdFromBytes(ref.GetObjectId())
		if err != nil || id == (Id{}) || !bytes.Equal(ref.GetRepoId(), entry.LogId[:]) ||
			len(ref.GetCommitment()) != sha256.Size {
			return nil
		}
		if candidate.version != nil && (candidate.replaces == nil || *candidate.replaces != id) {
			return nil
		}
		candidate.replaces = &id
		candidate.content = ref
	}
	return candidate
}

// Finds the fully verified descendants of each unambiguous first definition.
func programVersionLineage(history programHistory) map[Id]*programHistoryEntry {
	type path struct {
		entry   *programHistoryEntry
		root    *programHistoryEntry
		program *Program
		proved  bool
	}
	children := map[Id][]*programHistoryEntry{}
	queue := []path{}
	for _, entry := range history.entries {
		if entry == nil {
			continue
		}
		if entry.replaces == nil {
			first := path{entry: entry, root: entry, proved: entry.version != nil}
			if !first.proved && entry.source == RecordSourceApprover {
				// An erased approver body may have carried a legacy predecessor.
				first.root = nil
			}
			queue = append(queue, first)
			continue
		}
		parent := history.entries[*entry.replaces]
		if parent == nil {
			if history.missing[*entry.replaces] {
				queue = append(queue, path{entry: entry})
			}
			continue
		}
		if parent.writer == entry.writer && parent.seq >= entry.seq {
			continue
		}
		if entry.content != nil && !bytes.Equal(entry.content.GetCommitment(), parent.ref.Commitment[:]) {
			continue
		}
		children[parent.ref.EntryId] = append(children[parent.ref.EntryId], entry)
	}

	type writerProgram struct {
		programId Id
		writerId  Id
	}
	firstByWriter := map[writerProgram]*programHistoryEntry{}
	reachable := map[Id]path{}
	for len(queue) != 0 {
		step := queue[0]
		queue[0] = path{}
		queue = queue[1:]
		step.proved = step.proved && step.entry.version != nil
		if version := step.entry.version; version != nil {
			program := version.Program
			if step.program != nil && (step.program.Id != program.Id || step.program.Kind != program.Kind) {
				continue
			}
			step.program = program
			reachable[version.EntryId] = step
			if step.proved {
				key := writerProgram{programId: program.Id, writerId: step.root.writer}
				if held := firstByWriter[key]; held == nil || step.root.seq < held.seq {
					firstByWriter[key] = step.root
				}
			}
		}
		for _, child := range children[step.entry.ref.EntryId] {
			queue = append(queue, path{entry: child, root: step.root, program: step.program, proved: step.proved})
		}
	}
	roots := map[Id]*programHistoryEntry{}
	for key, version := range firstByWriter {
		id := key.programId
		if root := roots[id]; root == nil || programRootBefore(version, root) {
			roots[id] = version
		}
	}
	// A possible earlier root prevents the apparent first definition from taking over its program.
	for _, step := range reachable {
		id := step.program.Id
		chosen := roots[id]
		if step.proved || chosen == nil || step.root == chosen {
			continue
		}
		if step.root == nil {
			delete(roots, id)
			continue
		}
		earlier := firstByWriter[writerProgram{programId: id, writerId: step.root.writer}]
		if earlier != nil && earlier.seq < step.root.seq {
			continue
		}
		if step.root.writer == chosen.writer || programRootBefore(step.root, chosen) {
			delete(roots, id)
		}
	}
	linked := make(map[Id]*programHistoryEntry, len(reachable))
	for id, step := range reachable {
		if step.proved && roots[step.program.Id] == step.root {
			linked[id] = step.entry
		}
	}
	return linked
}

// Orders different writers' first versions by their effective publication order.
func programRootBefore(a *programHistoryEntry, b *programHistoryEntry) bool {
	if a.pending != b.pending {
		return !a.pending
	}
	if a.pushTimeMillis != b.pushTimeMillis {
		return a.pushTimeMillis < b.pushTimeMillis
	}
	return a.writer.Cmp(b.writer) < 0
}

// Encodes a validated definition, including the manifest digest and the predecessor's entry id.
func programBodyOf(program *Program, replaces *Id) (*protocol.ProgramBody, error) {
	hash, err := ProgramManifestSha256(program)
	if err != nil {
		return nil, err
	}
	body := &protocol.ProgramBody{
		ProgramId: program.Id.Bytes(), Kind: programKindNumber(program.Kind), Name: program.Name,
		Description: program.Description, Source: program.Source, Entry: program.Entry, Trusted: program.Trusted,
		Favorite: program.Favorite, ManifestSha256: hash[:],
	}
	if replaces != nil {
		body.Replaces = replaces.Bytes()
	}
	if program.Parent != nil {
		body.Parent = program.Parent.Bytes()
	}
	for _, agent := range program.Agents {
		definition, err := programAgentSpecOf(agent.Spec)
		if err != nil {
			return nil, err
		}
		spec, err := programCanonicalJson(definition)
		if err != nil {
			return nil, err
		}
		body.Agents = append(body.Agents, &protocol.ProgramAgentBody{SpecJson: spec, Role: agent.Role})
	}
	for _, edge := range program.Edges {
		body.Edges = append(body.Edges, &protocol.ProgramEdgeBody{From: edge.From, To: edge.To, Kind: edge.Kind})
	}
	for _, input := range program.Inputs {
		body.Inputs = append(body.Inputs, &protocol.ProgramInputBody{Name: input.Name, Kind: input.Kind, Prompt: input.Prompt})
	}
	return body, nil
}

// Reads a program version and its verified record provenance.
func programVersionOf(entry *RecordReadEntry, settings *ProgramSettings) (*ProgramVersion, error) {
	body := &protocol.ProgramBody{}
	if entry.BodyInvalid || proto.Unmarshal(entry.Body, body) != nil || protoMessageHoldsUnknown(body.ProtoReflect()) {
		return nil, ErrProgramInvalid
	}
	header := entry.Header.Header
	source := RecordSource(header.GetSource())
	switch source {
	case RecordSourceObserved:
		if body.GetKind() != programKindNumber(ProgramKindPrompt) || len(body.GetReplaces()) != 0 || body.GetFavorite() {
			return nil, ErrProgramInvalid
		}
	case RecordSourceApprover:
	default:
		return nil, ErrProgramInvalid
	}
	program, err := programFromBody(body, settings)
	if err != nil {
		return nil, err
	}
	version := &ProgramVersion{
		Program: program, EntryId: entry.EntryId, WriterSidecarId: recordIdOf(header.GetWriterSidecarId()),
		Seq: header.GetSeq(), PushTimeMillis: entry.PushTimeMillis, Source: source,
	}
	if len(body.GetReplaces()) != 0 {
		replaces, err := IdFromBytes(body.GetReplaces())
		if err != nil || replaces == (Id{}) {
			return nil, ErrProgramInvalid
		}
		version.Replaces = &replaces
	}
	return version, nil
}

// Decodes a definition, enforcing settings and the stored manifest binding.
func programFromBody(body *protocol.ProgramBody, settings *ProgramSettings) (*Program, error) {
	if len(body.GetAgents()) > settings.AgentMaxCount || len(body.GetEdges()) > settings.EdgeMaxCount ||
		len(body.GetInputs()) > settings.InputMaxCount {
		return nil, ErrProgramInvalid
	}
	id, err := IdFromBytes(body.GetProgramId())
	if err != nil {
		return nil, ErrProgramInvalid
	}
	program := &Program{
		Id: id, Name: body.GetName(), Description: body.GetDescription(), Source: body.GetSource(), Entry: body.GetEntry(),
		Trusted: body.GetTrusted(), Favorite: body.GetFavorite(),
	}
	switch body.GetKind() {
	case 1:
		program.Kind = ProgramKindPrompt
	case 2:
		program.Kind = ProgramKindImported
	case 3:
		program.Kind = ProgramKindDerived
	default:
		return nil, ErrProgramInvalid
	}
	if len(body.GetParent()) != 0 {
		parent, err := IdFromBytes(body.GetParent())
		if err != nil {
			return nil, ErrProgramInvalid
		}
		program.Parent = &parent
	}
	for _, agent := range body.GetAgents() {
		raw := agent.GetSpecJson()
		var definition programAgentSpec
		if err := json.Unmarshal(raw, &definition); err != nil || definition.Tools == nil {
			return nil, ErrProgramInvalid
		}
		canonical, err := programCanonicalJson(definition)
		if err != nil || !bytes.Equal(canonical, raw) {
			return nil, ErrProgramInvalid
		}
		spec := HarnessAgentSpec{
			Name: definition.Name, Model: definition.Model, Profile: definition.Profile,
			Tools: definition.Tools, Budget: definition.Budget, Instructions: definition.Instructions,
		}
		program.Agents = append(program.Agents, ProgramAgent{Spec: spec, Role: agent.GetRole()})
	}
	for _, edge := range body.GetEdges() {
		program.Edges = append(program.Edges, ProgramEdge{From: edge.GetFrom(), To: edge.GetTo(), Kind: edge.GetKind()})
	}
	for _, input := range body.GetInputs() {
		program.Inputs = append(program.Inputs, ProgramInput{Name: input.GetName(), Kind: input.GetKind(), Prompt: input.GetPrompt()})
	}
	if err := program.Validate(settings); err != nil {
		return nil, err
	}
	hash, err := ProgramManifestSha256(program)
	if err != nil || !bytes.Equal(hash[:], body.GetManifestSha256()) {
		return nil, ErrProgramInvalid
	}
	return program, nil
}
