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
)

var (
	ErrProgramVaultUnavailable     = errors.New("program vault unavailable")
	ErrProgramNotFound             = errors.New("program not found")
	ErrProgramConfirmationRequired = errors.New("a program change requires the person's confirmation")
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

// Appends a version, returning its durable journal or spool reference. The reader sees it once its stream is pushed.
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
	writer := self.record.writer
	vaultId, ok := recordProgramVault(writer.auth(), writer.sidecarId)
	if !ok {
		return nil, ErrProgramVaultUnavailable
	}
	refs, err := writer.Append(&RecordDraft{
		Kind: RecordKindProgram, Source: args.Source, NoSession: true, Body: body, LogId: &vaultId,
	})
	if err != nil {
		return nil, err
	}
	if len(refs) != 1 || refs[0] == nil || !refs[0].Spooled && refs[0].LogId != vaultId {
		return nil, ErrProgramVaultUnavailable
	}
	return refs[0], nil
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

// Each writer's most recent sequence represents that writer, then earliest signed push time of each representative
// orders them across writers (RECORD.md §5.5). Invalid, erased and forked rows carry no definition.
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
	byWriter := map[Id]map[Id]*ProgramVersion{}
	for _, entry := range entries {
		if entry.State == RecordEntryForked || entry.State.KeyGone() {
			continue
		}
		version, err := programVersionOf(entry, &self.settings)
		if err != nil || id != nil && version.Program.Id != *id {
			continue
		}
		programId := version.Program.Id
		if byWriter[programId] == nil {
			byWriter[programId] = map[Id]*ProgramVersion{}
		}
		versions := byWriter[programId]
		if held := versions[version.WriterSidecarId]; held == nil || held.Seq < version.Seq {
			versions[version.WriterSidecarId] = version
		}
	}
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
		spec, err := programCanonicalJson(agent.Spec)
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
		canonical, err := CanonicalJson(raw)
		if err != nil || !bytes.Equal(canonical, raw) {
			return nil, ErrProgramInvalid
		}
		var spec HarnessAgentSpec
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&spec); err != nil {
			return nil, ErrProgramInvalid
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
