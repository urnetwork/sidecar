//go:build !ios_extension && !sidecar_http

// Writes and projects program version records in the member's vault (DESIGN-COMPUTE §29.13). The store is safe for
// concurrent use, and its listeners run outside record locks.

package sidecar

import (
	"bytes"
	"context"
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
	pending         bool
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

// Appends a version to the direct journal. The reader sees it once its stream is pushed.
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
	pending, err := self.pendingVersions(vaultId, program.Id)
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
	entries, _ := reader.EntriesOfKinds(vaultId, 0, RecordKindProgram)
	published := self.readProgramVersions(entries, &program.Id)
	lineage := programVersionLineage(append(published, pending...))
	if args.Replaces == nil {
		if len(lineage) != 0 {
			return nil, fmt.Errorf("%w: the program already has a first version", ErrProgramVersionConflict)
		}
	} else {
		predecessor := lineage[*args.Replaces]
		if predecessor == nil {
			return nil, errors.Join(fmt.Errorf("%w: no such predecessor in this program", ErrProgramVersionConflict), syncErr)
		}
		if predecessor.Program.Kind != program.Kind {
			return nil, fmt.Errorf("%w: a version changes the program's kind", ErrProgramVersionConflict)
		}
	}
	refs, err := writer.Append(&RecordDraft{
		Kind: RecordKindProgram, Source: args.Source, NoSession: true, Body: body, LogId: &vaultId,
	})
	if err != nil {
		return nil, err
	}
	if len(refs) != 1 || refs[0] == nil || refs[0].Spooled || refs[0].LogId != vaultId {
		return nil, ErrProgramVaultUnavailable
	}
	return refs[0], nil
}

// Opens this program's signed local journal entries before a predecessor check, including entries replayed at open.
func (self *ProgramStore) pendingVersions(vaultId Id, programId Id) ([]*ProgramVersion, error) {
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
	versions := []*ProgramVersion{}
	for _, sealed := range pending {
		header, signed, err := recordSignedHeader(sealed.Signed)
		if err != nil {
			return nil, err
		}
		if header.Kind() != RecordKindProgram {
			continue
		}
		if err := bridge.VerifySigned(signed, RecordEntryPurpose, bridge.SignedType_SIGNED_RECORD_HEADER,
			bridge.SignedKeyAlgEd25519, writer.identityPublicKey); err != nil {
			return nil, fmt.Errorf("%w: a program journal entry's signature", ErrRecordChainCorrupt)
		}
		body, err := RecordOpen(header, sealed.SealedBody, sealed.Key, sealed.Salt)
		if err != nil {
			return nil, fmt.Errorf("%w: a program journal entry's body", ErrRecordChainCorrupt)
		}
		version, err := programVersionOf(&RecordReadEntry{EntryId: sealed.EntryId, Header: header, Body: body}, &self.settings, &programId)
		clear(body)
		if err == nil && version != nil {
			version.pending = true
			versions = append(versions, version)
		}
	}
	return versions, nil
}

// Reads the newest verified version of id.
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
	entries, _ := reader.EntriesOfKinds(vaultId, 0, RecordKindProgram)
	lineage := programVersionLineage(self.readProgramVersions(entries, id))
	byWriter := map[Id]map[Id]*ProgramVersion{}
	for _, version := range lineage {
		programId := version.Program.Id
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

// Parses verified history into candidate versions. Erased entries and record-chain forks carry no definition.
func (self *ProgramStore) readProgramVersions(entries []*RecordReadEntry, id *Id) []*ProgramVersion {
	versions := []*ProgramVersion{}
	for _, entry := range entries {
		if entry.State == RecordEntryForked || entry.State.KeyGone() {
			continue
		}
		version, err := programVersionOf(entry, &self.settings, id)
		if err == nil && version != nil {
			versions = append(versions, version)
		}
	}
	return versions
}

// Keeps the first valid root of each program and the branches using its predecessors. Published versions precede
// pending snapshots of the same entry, so a push that lands during a snapshot retains its verified push time.
func programVersionLineage(candidates []*ProgramVersion) map[Id]*ProgramVersion {
	type writerProgram struct {
		programId Id
		writerId  Id
	}
	firstByWriter := map[writerProgram]*ProgramVersion{}
	successors := map[Id][]*ProgramVersion{}
	seen := map[Id]bool{}
	for _, version := range candidates {
		if seen[version.EntryId] {
			continue
		}
		seen[version.EntryId] = true
		if version.Replaces != nil {
			successors[*version.Replaces] = append(successors[*version.Replaces], version)
			continue
		}
		key := writerProgram{programId: version.Program.Id, writerId: version.WriterSidecarId}
		if root := firstByWriter[key]; root == nil || version.Seq < root.Seq {
			firstByWriter[key] = version
		}
	}
	roots := map[Id]*ProgramVersion{}
	for key, version := range firstByWriter {
		id := key.programId
		if root := roots[id]; root == nil || programRootBefore(version, root) {
			roots[id] = version
		}
	}
	queue := slices.Collect(maps.Values(roots))
	linked := make(map[Id]*ProgramVersion, len(candidates))
	for len(queue) != 0 {
		version := queue[0]
		queue[0] = nil
		queue = queue[1:]
		linked[version.EntryId] = version
		for _, next := range successors[version.EntryId] {
			if next.Program.Id == version.Program.Id && next.Program.Kind == version.Program.Kind &&
				(next.WriterSidecarId != version.WriterSidecarId || next.Seq > version.Seq) {
				queue = append(queue, next)
			}
		}
	}
	return linked
}

// Orders different writers' first versions by their effective publication order.
func programRootBefore(a *ProgramVersion, b *ProgramVersion) bool {
	if a.pending != b.pending {
		return !a.pending
	}
	if a.PushTimeMillis != b.PushTimeMillis {
		return a.PushTimeMillis < b.PushTimeMillis
	}
	return a.WriterSidecarId.Cmp(b.WriterSidecarId) < 0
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

// Reads a program version and its verified record provenance. With a selected id, a different program is skipped.
func programVersionOf(entry *RecordReadEntry, settings *ProgramSettings, id *Id) (*ProgramVersion, error) {
	body := &protocol.ProgramBody{}
	if entry.BodyInvalid || proto.Unmarshal(entry.Body, body) != nil || protoMessageHoldsUnknown(body.ProtoReflect()) {
		return nil, ErrProgramInvalid
	}
	if id != nil && !bytes.Equal(body.GetProgramId(), id[:]) {
		return nil, nil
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
		canonical, err := CanonicalJson(raw)
		if err != nil || !bytes.Equal(canonical, raw) {
			return nil, ErrProgramInvalid
		}
		var definition programAgentSpec
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&definition); err != nil {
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
