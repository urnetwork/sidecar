//go:build !ios_extension && !sidecar_http && !js

// Synthetic approval, setup and snapshot feed the actual record codecs.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Prepare a completed personal install through the sealed approval callback.
func testProgramImportDefinition(t *testing.T) (*Program, *ProgramSettings) {
	t.Helper()
	settings := DefaultProgramSettings()
	host := &importRunnerFixture{importFixture: testImportFixture(t)}
	review, err := settings.DetectProgramImport(t.Context(), host, host, "fixtures/folding", ProgramImportOptions{Harness: "codex", SetupHosts: []string{"registry.example"}, Items: map[string]bool{"setup": true, "plugin/hooks/hooks.json": true}})
	if err != nil {
		t.Fatal(err)
	}
	state, err := settings.GetProgramImport(t.Context(), host, host, review.Reference)
	if err != nil {
		t.Fatal(err)
	}
	program, err := state.definition(state.programId, settings)
	if err != nil {
		t.Fatal(err)
	}
	state.Reference.Fields.On[0] = "replaced"
	if program.Import.Fields.On[0] == "replaced" {
		t.Fatal("caller retained import fields")
	}
	return program, settings
}

// Change the repository while keeping the installed source's exact origin.
func testProgramImportOtherSource(t *testing.T, source, repository string) string {
	t.Helper()
	origin, ok := strings.CutSuffix(source, "/fixtures/folding")
	if !ok {
		t.Fatal("unexpected installed repository")
	}
	return origin + "/" + repository
}

// Kind 5 is distinct from kind 2. Its reference is a mandatory part of the
// manifest, the sole typed attachment and the only shareable payload.
func TestProgramImportInstalledRecord(t *testing.T) {
	program, settings := testProgramImportDefinition(t)
	body, err := programBodyOf(program, nil, settings)
	if err != nil || body.GetKind() != 5 || len(body.GetImportJson()) == 0 || len(body.GetTemplateJson()) != 0 {
		t.Fatalf("missing import attachment %v", err)
	}
	decoded, err := programFromBody(body, settings)
	if err != nil || decoded.Trusted || len(decoded.Agents) != 1 || decoded.Kind != ProgramKindImport || !proto.Equal(decoded.Import.detail(), program.Import.detail()) {
		t.Fatalf("bad record %v", err)
	}
	changed := decoded.clone()
	changed.Import.Fields.BudgetMonth++
	before, err := ProgramManifestSha256(decoded)
	if err != nil {
		t.Fatal(err)
	}
	after, err := ProgramManifestSha256(changed)
	if err != nil || before == after {
		t.Fatalf("budget escaped the signed manifest %v", err)
	}
	edited, err := programBodyOf(changed, nil, settings)
	if err != nil {
		t.Fatal(err)
	}
	for name, alter := range map[string]func(*protocol.ProgramBody){
		"missing":      func(b *protocol.ProgramBody) { b.ImportJson = nil },
		"noncanonical": func(b *protocol.ProgramBody) { b.ImportJson = append(b.ImportJson, ' ') },
		"duplicate": func(b *protocol.ProgramBody) {
			b.ImportJson = bytes.Replace(b.ImportJson, []byte("{"), []byte(`{"task":"build",`), 1)
		},
		"unknown": func(b *protocol.ProgramBody) {
			b.ImportJson = bytes.Replace(b.ImportJson, []byte("{"), []byte(`{"advanced":true,`), 1)
		},
		"unapproved change": func(b *protocol.ProgramBody) { b.ImportJson = edited.ImportJson },
		"template":          func(b *protocol.ProgramBody) { b.TemplateJson = []byte("{}") },
		"ordinary imported": func(b *protocol.ProgramBody) { b.Kind = 2 },
		"trusted":           func(b *protocol.ProgramBody) { b.Trusted = true },
		"other source":      func(b *protocol.ProgramBody) { b.Source = testProgramImportOtherSource(t, b.Source, "other/project") },
		"other agent":       func(b *protocol.ProgramBody) { b.Agents = append(b.Agents, b.Agents[0]) },
	} {
		copy := proto.Clone(body).(*protocol.ProgramBody)
		alter(copy)
		if _, err := programFromBody(copy, settings); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
	archive, err := encodeAgentxDefinition(decoded, time.Time{}, settings)
	if err != nil {
		t.Fatal(err)
	}
	reference, err := settings.ReadImportReference(archive)
	if err != nil || reference.Enclave != "" || reference.Snapshot != "" || !proto.Equal(reference.detail(), program.Import.detail()) {
		t.Fatalf("incorrect shared reference %v", err)
	}
	if _, err := encodeAgentxPreparedDefinition(decoded, time.Time{}, &agentxPreparedMembers{files: []agentxPreparedFile{{}}}, settings); err == nil {
		t.Fatal("exported an attached file")
	}
}

// An import never converts to a general-purpose runner, even with a new
// valid manifest digest. Removed records have no usable device or snapshot.
func TestProgramImportInstallationLimits(t *testing.T) {
	program, settings := testProgramImportDefinition(t)
	for name, change := range map[string]func(*Program){
		"plan selection":     func(p *Program) { p.Agents[0].planModelPicked = true },
		"task":               func(p *Program) { p.Agents[0].Spec.Task = "build" },
		"test command":       func(p *Program) { p.Agents[0].Spec.Test = "echo test" },
		"reviewer":           func(p *Program) { p.Agents[0].Spec.Reviewer = &HarnessReviewer{Model: "auto", On: true} },
		"review disclosure":  func(p *Program) { p.Agents[0].Spec.ReviewerDisclosure = &HarnessReviewDisclosure{} },
		"hedge":              func(p *Program) { p.Agents[0].Spec.Hedge = HarnessHedgeOn },
		"fallback":           func(p *Program) { p.Agents[0].Spec.Fallback = "other" },
		"starting prompt":    func(p *Program) { p.startingPrompt = "different" },
		"missing import":     func(p *Program) { p.Import = nil },
		"ordinary kind":      func(p *Program) { p.Kind = ProgramKindImported },
		"trusted":            func(p *Program) { p.Trusted = true },
		"extra instructions": func(p *Program) { p.Agents[0].Spec.Instructions = "run another task" },
		"local":              func(p *Program) { p.Agents[0].Spec.Profile = HarnessProfileLocal },
		"model":              func(p *Program) { p.Agents[0].Spec.Model = "different" },
		"missing device":     func(p *Program) { p.Import.Enclave = "" },
		"removed still live": func(p *Program) { p.Import.Removed = true },
		"missing snapshot":   func(p *Program) { p.Import.Snapshot = "" },
	} {
		copy := program.clone()
		change(copy)
		if copy.Validate(settings) == nil {
			t.Errorf("accepted %s", name)
		}
	}
	program.Import.Removed = true
	program.Import.Enclave = ""
	program.Import.Snapshot = ""
	if err := program.Validate(settings); err != nil {
		t.Fatal(err)
	}
	if _, err := encodeAgentxDefinition(program, time.Time{}, settings); err == nil {
		t.Fatal("shared removed import")
	}
}

// Check the unmerged bytes a vault reader actually receives. A second
// attachment must be rejected even when protobuf would retain a valid one.
func TestProgramImportStoredRecord(t *testing.T) {
	program, settings := testProgramImportDefinition(t)
	if _, err := (&ProgramStore{}).Put(t.Context(), &ProgramPutArgs{Program: program, Source: RecordSourceApprover, Confirmed: true}); err != ErrProgramConfirmationRequired {
		t.Fatalf("generic Put bypassed setup %v", err)
	}
	body, err := programBodyOf(program, nil, settings)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := proto.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	read := func(raw []byte, source RecordSource) (*ProgramVersion, error) {
		return programVersionOf(&RecordReadEntry{
			Body: raw, Header: &StoredRecordHeader{Header: &protocol.RecordHeader{Source: uint32(source)}},
		}, settings)
	}
	version, err := read(stored, RecordSourceApprover)
	if err != nil || version.Program.Kind != ProgramKindImport || !proto.Equal(version.Program.Import.detail(), program.Import.detail()) {
		t.Fatalf("refused approved installed import %v", err)
	}
	if _, err := read(stored, RecordSourceObserved); err == nil {
		t.Fatal("installed an observed import")
	}
	attach := func(number protowire.Number, value []byte) []byte {
		return protowire.AppendBytes(protowire.AppendTag(nil, number, protowire.BytesType), value)
	}
	for name, extra := range map[string][]byte{
		"empty":           attach(17, nil),
		"duplicate":       attach(17, body.GetImportJson()),
		"wrong wire type": protowire.AppendVarint(protowire.AppendTag(nil, 17, protowire.VarintType), 1),
		"template":        attach(16, []byte("{}")),
		"template health": attach(21, []byte("{}")),
	} {
		for _, raw := range [][]byte{append(bytes.Clone(extra), stored...), append(bytes.Clone(stored), extra...)} {
			if _, err := programStoredWorkPresent(raw, settings); err == nil {
				t.Errorf("accepted %s in stored import", name)
			}
		}
	}
	body.ImportJson = nil
	plain, err := proto.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := programStoredWorkPresent(append(plain, attach(17, nil)...), settings); err == nil {
		t.Fatal("empty import became absent")
	}
	settings.ExpandedMaxByteCount = 1
	if _, err := programStoredWorkPresent(stored, settings); err == nil {
		t.Fatal("accepted oversized import")
	}
}

// The two services are optional. Real numeric limits still apply when a
// host is absent, and a nil program settings block is always invalid.
func TestProgramImportServiceSettings(t *testing.T) {
	settings := validSidecarSettings()
	sc := &Sidecar{settings: settings}
	if err := settings.validate(); err != nil || sc.ProgramImportWrites() != nil {
		t.Fatalf("invalid ordinary settings or unexpected import authority: %v", err)
	}
	if _, err := sc.ProgramPacks(); err == nil {
		t.Fatal("opened a personal import service with no enrolled host")
	}
	settings.Program.TemplateMaxByteCount = 0
	if settings.validate() == nil {
		t.Fatal("accepted a zero template size limit")
	}
	settings.Program = nil
	if settings.validate() == nil {
		t.Fatal("accepted missing program settings")
	}
}

// The member and the container use separate copies of the same settings.
// The runtime holds one verified write guard and no personal store.
func CheckImportRuntimeFixture(t *testing.T, store *ProgramStore, ref *ProgramImportReference, entryId Id) {
	t.Helper()
	settings := validSidecarSettings()
	member := settings.Program
	member.importStore = store
	member.ImportHost = &importRunnerFixture{importFixture: testImportFixture(t)}
	if err := settings.validate(); err != nil {
		t.Fatal(err)
	}
	gate, host := testImportWrites()
	ownerId := NewId()
	runtime, err := member.ImportRuntimeSettings(t.Context(), ref, gate.networkId, ownerId, host, gate.clock)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.importStore != nil || runtime.ImportHost != nil || runtime.TemplateHost != nil ||
		member.importStore != store || member.ImportHost == nil || member.importWrites != nil {
		t.Fatal("mixed personal and runtime import services")
	}
	settings.Program = runtime
	if err := settings.validate(); err != nil {
		t.Fatal(err)
	}
	sc := &Sidecar{settings: settings}
	scope := sc.ProgramImportWrites()
	if scope == nil || scope.entryId != entryId || scope.networkId != gate.networkId ||
		scope.enclaveId.String() != ref.Enclave || sc.ProgramImportWrites() != scope {
		t.Fatal("lost the verified import runtime")
	}
	if !scope.owner(t.Context(), ownerId) || scope.owner(t.Context(), NewId()) {
		t.Fatal("the runtime does not know its person's device")
	}
	if _, err := runtime.ImportRuntimeSettings(t.Context(), ref, gate.networkId, ownerId, host, gate.clock); err == nil {
		t.Fatal("allowed a second import on the same runtime")
	}
}

// InstallImportFixture is compiled for the vault reader tests only. It
// uses the ordinary approval, fetch, setup and personal Get entry point.
func InstallImportFixture(t *testing.T, store *ProgramStore) (Id, *ProgramImportReference) {
	t.Helper()
	host := &importRunnerFixture{importFixture: testImportFixture(t)}
	settings := DefaultProgramSettings()
	settings.ImportHost = host
	settings.importStore = store
	review, err := settings.DetectPack(t.Context(), &ProgramPackRequest{Input: "fixtures/folding", Options: ProgramImportOptions{
		Harness: "codex", SetupHosts: []string{"registry.example"}, Items: map[string]bool{"setup": true, "plugin/hooks/hooks.json": true},
	}})
	if err != nil {
		t.Fatal(err)
	}
	state, err := settings.GetPack(t.Context(), review.Reference, review.Offer, true)
	if err != nil || state == nil || state.programId == (Id{}) || len(host.saved) != 1 || len(host.broker) != 1 {
		t.Fatalf("missing approved Get %v", err)
	}
	return state.programId, state.Reference
}

// What a sharer says of an import is the share's alone: checked as any description is, never in the stored program or its
// file, and refused for a program that has its own, beside a piece or history, or where nothing scans it (43.5).
func TestProgramShareDescribesAnImport(t *testing.T) {
	program, settings := testProgramImportDefinition(t)
	before, err := settings.ExportImportReference(program.Import)
	if err != nil {
		t.Fatal(err)
	}
	args := &ProgramShareArgs{ProgramId: program.Id, Description: "Folds our sheets."}
	described, err := args.described(program, settings)
	if err != nil || described.Description != "Folds our sheets." || program.Description != "" {
		t.Fatalf("the shared definition is %+v, the stored one says %q: %v", described, program.Description, err)
	}
	var file bytes.Buffer
	if err := encodeAgentxPreparedDefinitionTo(&file, described, time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC), nil, settings, nil); err != nil || !bytes.Equal(file.Bytes(), before) {
		t.Fatalf("the file changed with the description: %v", err)
	}
	if plain, err := (&ProgramShareArgs{ProgramId: program.Id}).described(program, settings); err != nil || plain != program {
		t.Errorf("with none typed the definition is %+v, %v", plain, err)
	}
	for name, text := range map[string]string{"too long": strings.Repeat("a", settings.DescriptionMaxCharCount+1), "a control character": "Folds\x1b[2K"} {
		if _, err := (&ProgramShareArgs{Description: text}).described(program, settings); !errors.Is(err, ErrProgramInvalid) {
			t.Errorf("%s was taken: %v", name, err)
		}
	}
	other := &Program{Id: NewId(), Kind: ProgramKindPrompt, Name: "Weekly report"}
	if _, err := args.described(other, settings); !errors.Is(err, ErrProgramInvalid) {
		t.Errorf("another program was described on its share: %v", err)
	}

	shares, err := NewProgramShares(&ProgramSharesArgs{
		Record: func() (*SidecarRecord, error) { return nil, ErrProgramVaultUnavailable },
		Authorize: func(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
			return ErrProgramVaultUnavailable
		},
		Source: func(ctx context.Context, programId Id, daemon bool) (*ProgramShareSource, error) {
			t.Error("a description was dropped for the plain source")
			return nil, ErrProgramNotFound
		},
		Policy: func() (protocol.ProgramsShareMode, error) {
			return protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := shares.Review(t.Context(), args, true); !errors.Is(err, errProgramShareDescription) {
		t.Errorf("a description was reviewed where nothing scans it: %v", err)
	}
	asked := []*ProgramShareArgs{}
	shares.reviewed = func(ctx context.Context, args *ProgramShareArgs) (*ProgramShareSource, error) {
		asked = append(asked, args)
		return &ProgramShareSource{Program: described, Host: "programs-xzc4wjqf", Zone: "net.example", Write: func(ctx context.Context, output io.Writer) error {
			_, err := output.Write(before)
			return err
		}}, nil
	}
	sheet, err := shares.Review(t.Context(), args, true)
	if err != nil || sheet.Description != "Folds our sheets." || !slices.Contains(sheet.Lines, "Description: Folds our sheets.") || len(asked) != 1 || asked[0].Description != args.Description {
		t.Errorf("the sheet is %+v, %v", sheet, err)
	}
	if _, err := shares.Review(t.Context(), &ProgramShareArgs{ProgramId: program.Id, Description: "Folds.", History: true}, true); !errors.Is(err, errProgramShareDescription) {
		t.Errorf("a description was taken beside history: %v", err)
	}
}
