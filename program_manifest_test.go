//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/urnetwork/sidecar/protocol"
)

func TestProgramManifestShaGolden(t *testing.T) {
	const canonical = `{"agents":[{"budget":null,"instructions":"  List\nfirst  ","model":"model-a","name":"alpha","profile":"local","role":"Entry","tools":["file_read"]},{"budget":null,"instructions":"","model":"model-b","name":"beta","profile":"enclave","role":"Helper","tools":[]}],"edges":[{"from":"alpha","kind":"launches","to":"beta"},{"from":"beta","kind":"messages","to":"alpha"}],"entry":"alpha","format":1,"inputs":[{"kind":"text","name":"query","prompt":"What to list?"}],"kind":"prompt"}`
	want := sha256.Sum256([]byte(canonical))
	program := testProgramDefinition()
	got, err := ProgramManifestSha256(program)
	if err != nil || got != want {
		t.Fatalf("hash %x, want %x: %v", got, want, err)
	}
	slices.Reverse(program.Agents)
	slices.Reverse(program.Edges)
	if reordered, err := ProgramManifestSha256(program); err != nil || reordered != want {
		t.Errorf("hash after agent and edge reorder %x: %v", reordered, err)
	}
}

func TestProgramManifestShaIgnoresNameDescriptionFavoriteTrust(t *testing.T) {
	program := testProgramDefinition()
	before, err := ProgramManifestSha256(program)
	if err != nil {
		t.Fatal(err)
	}
	program.Name = "Different name"
	program.Description = "Different description"
	program.Favorite = true
	program.Trusted = true
	program.Id = Id{2}
	program.Parent = &Id{3}
	program.Source = "another source"
	after, err := ProgramManifestSha256(program)
	if err != nil || before != after {
		t.Errorf("local metadata changed hash from %x to %x: %v", before, after, err)
	}
}

func TestProgramManifestShaChangesWithInstructions(t *testing.T) {
	before, err := ProgramManifestSha256(testProgramDefinition())
	if err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Program){
		"instructions": func(program *Program) { program.Agents[1].Spec.Instructions += " " },
		"tool":         func(program *Program) { program.Agents[1].Spec.Tools = []string{"another_tool"} },
		"budget":       func(program *Program) { program.Agents[1].Spec.Budget = &HarnessBudget{RunNanoUsd: 10} },
		"profile":      func(program *Program) { program.Agents[1].Spec.Profile = HarnessProfileEnclave },
		"model":        func(program *Program) { program.Agents[1].Spec.Model = "model-b" },
		"entry":        func(program *Program) { program.Entry = "beta" },
		"input":        func(program *Program) { program.Inputs[0].Prompt += " Extra text" },
		"edge":         func(program *Program) { program.Edges[0].Kind = ProgramEdgeLaunches },
	} {
		program := testProgramDefinition()
		mutate(program)
		after, err := ProgramManifestSha256(program)
		if err != nil || before == after {
			t.Errorf("%s did not change the hash: %v", name, err)
		}
	}
}

func TestProgramManifestShaRefusesBudgetThatWouldRound(t *testing.T) {
	program := testProgramDefinition()
	program.Agents[1].Spec.Budget = &HarnessBudget{RunNanoUsd: math.MaxUint64}
	if _, err := ProgramManifestSha256(program); !errors.Is(err, ErrProgramInvalid) {
		t.Errorf("hashing a rounded budget: %v", err)
	}
}

func TestProgramManifestRefusesPerRunAgentSettings(t *testing.T) {
	for _, edit := range []func(*HarnessAgentSpec){
		func(spec *HarnessAgentSpec) { spec.Parent = &Id{2} },
		func(spec *HarnessAgentSpec) { spec.MaxTurnCount = 1000 },
	} {
		program := testProgramDefinition()
		edit(&program.Agents[1].Spec)
		if err := program.Validate(nil); !errors.Is(err, ErrProgramInvalid) {
			t.Errorf("program validation accepted per-run settings: %v", err)
		}
		if _, err := ProgramManifestSha256(program); !errors.Is(err, ErrProgramInvalid) {
			t.Errorf("manifest accepted per-run settings: %v", err)
		}
	}
}

func TestStoredProgramRefusesPerRunAgentSettings(t *testing.T) {
	for name, value := range map[string]json.RawMessage{
		"MaxTurnCount": json.RawMessage("1000"),
		"Parent":       json.RawMessage(`"00000000-0000-0000-0000-000000000002"`),
	} {
		body, err := programBodyOf(testProgramDefinition(), nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		spec := map[string]json.RawMessage{}
		if err := json.Unmarshal(body.Agents[1].SpecJson, &spec); err != nil {
			t.Fatal(err)
		}
		spec[name] = value
		raw, err := json.Marshal(spec)
		if err != nil {
			t.Fatal(err)
		}
		body.Agents[1].SpecJson, err = CanonicalJson(raw)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := programFromBody(body, DefaultProgramSettings()); !errors.Is(err, ErrProgramInvalid) {
			t.Errorf("stored agent with %s: %v", name, err)
		}
	}
}

func TestStoredProgramRefusesAmbiguousAgentFields(t *testing.T) {
	testStoredProgramRefusesAmbiguousAgentFields(t, "model alias")
}

func TestStoredProgramRefusesAmbiguousAgentFieldsBudgetAlias(t *testing.T) {
	testStoredProgramRefusesAmbiguousAgentFields(t, "budget alias")
}

func TestStoredProgramRefusesAmbiguousAgentFieldsMissingTools(t *testing.T) {
	testStoredProgramRefusesAmbiguousAgentFields(t, "missing tools")
}

func TestStoredProgramRefusesAmbiguousAgentFieldsNullTools(t *testing.T) {
	testStoredProgramRefusesAmbiguousAgentFields(t, "null tools")
}

func testStoredProgramRefusesAmbiguousAgentFields(t *testing.T, name string) {
	t.Helper()
	program := testProgramDefinition()
	program.Agents[0].Spec.Budget = &HarnessBudget{Id: Id{2}, DayNanoUsd: 25}
	body, err := programBodyOf(program, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	spec := map[string]json.RawMessage{}
	if err := json.Unmarshal(body.Agents[0].SpecJson, &spec); err != nil {
		t.Fatal(err)
	}
	switch name {
	case "model alias":
		spec["Model"] = json.RawMessage(`"other-model"`)
	case "budget alias":
		budget := map[string]json.RawMessage{}
		if err := json.Unmarshal(spec["budget"], &budget); err != nil {
			t.Fatal(err)
		}
		budget["dayNanoUsd"] = budget["DayNanoUsd"]
		budget["DayNanoUsd"] = json.RawMessage("99")
		spec["budget"], err = json.Marshal(budget)
		if err != nil {
			t.Fatal(err)
		}
	case "missing tools":
		delete(spec, "tools")
	case "null tools":
		spec["tools"] = json.RawMessage("null")
	}
	raw, err := json.Marshal(spec)
	if err != nil {
		t.Fatal(err)
	}
	body.Agents[0].SpecJson, err = CanonicalJson(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := programFromBody(body, DefaultProgramSettings()); !errors.Is(err, ErrProgramInvalid) {
		t.Errorf("stored agent with %s: %v", name, err)
	}
}

func testProgramWithDeclaredWork(done int64) *Program {
	program := testProgramDefinition()
	program.DeclaredWork = &AgentWorkPlan{
		Goal: "Check files",
		Steps: []AgentWorkStep{{
			Id: "scan", Title: "Scan files", State: AgentWorkDoing,
			Count: &AgentWorkCount{Done: done, Total: math.MaxInt64, Unit: "files"},
		}},
	}
	return program
}

func TestProgramManifestAndBodyBindDeclaredWork(t *testing.T) {
	for _, test := range []struct {
		done         int64
		manifestHash string
		bodyBytes    int
		bodyHash     string
	}{
		{done: 1 << 53, manifestHash: "cd1ab0b0eab9cad012f0e6f5604501e42120b918f868b74cc12cb4df30234d19",
			bodyBytes: 558, bodyHash: "64986d1a90295d24cf9f40b0f8e500990c000fdf5b38c5d997399d2a5c20895a"},
		{done: 1<<53 + 1, manifestHash: "db12ed50f498179c096dcd8058c4735721b064ebcfd62d7f2147c97b447762ff",
			bodyBytes: 558, bodyHash: "1a5a2ff01048f829af354d11bcf4f3dd803eec506688295ae1f068c837cb3eb6"},
		{done: math.MaxInt64, manifestHash: "59359413ac90cf1818aa1b6fa888815b1736fe77999361226acccd21160375cf",
			bodyBytes: 561, bodyHash: "ec22eb7b68a9f75ad979f7890e96f1bc9a5c822cfe9e73fcf24df1e57c234dd6"},
	} {
		program := testProgramWithDeclaredWork(test.done)
		if err := program.Validate(nil); err != nil {
			t.Fatal(err)
		}
		digest, err := ProgramManifestSha256(program)
		if err != nil || fmt.Sprintf("%x", digest) != test.manifestHash {
			t.Fatalf("manifest for %d: %x, %v", test.done, digest, err)
		}
		body, err := programBodyOf(program, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		want := fmt.Sprintf(`{"goal":"Check files","steps":[{"count":{"done":"%d","total":"9223372036854775807","unit":"files"},"id":"scan","state":"doing","title":"Scan files"}]}`, test.done)
		program.DeclaredWork.Steps[0].Count.Done = 0
		if string(body.GetWorkJson()) != want || !bytes.Equal(body.GetManifestSha256(), digest[:]) {
			t.Fatalf("frozen body for %d: %s, %x", test.done, body.GetWorkJson(), body.GetManifestSha256())
		}
		wire, err := (proto.MarshalOptions{Deterministic: true}).Marshal(body)
		if err != nil || len(wire) != test.bodyBytes || fmt.Sprintf("%x", sha256.Sum256(wire)) != test.bodyHash {
			t.Fatalf("body for %d: %d bytes (%x), %v", test.done, len(wire), sha256.Sum256(wire), err)
		}
	}
}

func TestProgramManifestChangesForDeclaredWorkOnlyWhenNormalizedWorkChanges(t *testing.T) {
	plan := testProgramWithDeclaredWork(1)
	plan.DeclaredWork.Steps = append(plan.DeclaredWork.Steps, AgentWorkStep{Id: "check", Title: "Review", State: AgentWorkTodo})
	before, err := ProgramManifestSha256(plan)
	if err != nil {
		t.Fatal(err)
	}
	plan.Name, plan.Favorite = "Renamed", true
	plan.DeclaredWork.Steps[0].State = "in_progress"
	if got, err := ProgramManifestSha256(plan); err != nil || got != before {
		t.Fatalf("alias or metadata edit changed the manifest: %x, %v", got, err)
	}
	for name, change := range map[string]func(*AgentWorkPlan){
		"goal":  func(work *AgentWorkPlan) { work.Goal = "Check other files" },
		"order": func(work *AgentWorkPlan) { slices.Reverse(work.Steps) },
		"id":    func(work *AgentWorkPlan) { work.Steps[0].Id = "other" },
		"title": func(work *AgentWorkPlan) { work.Steps[0].Title = "Review files" },
		"state": func(work *AgentWorkPlan) { work.Steps[0].State = AgentWorkTodo },
		"note":  func(work *AgentWorkPlan) { work.Steps[0].Note = "Check for duplicates" },
		"done":  func(work *AgentWorkPlan) { work.Steps[0].Count.Done++ },
		"total": func(work *AgentWorkPlan) { work.Steps[0].Count.Total-- },
		"unit":  func(work *AgentWorkPlan) { work.Steps[0].Count.Unit = "entries" },
		"open":  func(work *AgentWorkPlan) { work.OpenEnded = true },
	} {
		next := testProgramWithDeclaredWork(1)
		next.DeclaredWork.Steps = append(next.DeclaredWork.Steps, AgentWorkStep{Id: "check", Title: "Review", State: AgentWorkTodo})
		change(next.DeclaredWork)
		if got, err := ProgramManifestSha256(next); err != nil || got == before {
			t.Errorf("%s edit did not produce a new manifest: %x, %v", name, got, err)
		}
	}
	withWork, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	plan.DeclaredWork = nil
	withoutWork, err := json.Marshal(plan)
	if err != nil || !bytes.Equal(withWork, withoutWork) {
		t.Fatalf("generic JSON changed with the declared plan: %v", err)
	}
	if got, err := ProgramManifestSha256(plan); err != nil || got != sha256.Sum256([]byte(legacyProgramDeclaredWorkManifest)) {
		t.Fatalf("removal did not restore the legacy digest: %x, %v", got, err)
	}
	plan.DeclaredWork = &AgentWorkPlan{}
	if err := plan.Validate(nil); !errors.Is(err, ErrProgramInvalid) {
		t.Fatalf("validation accepted a supplied empty plan: %v", err)
	}
}

func TestProgramStoredWorkChecksRawPresenceAndCanonicalBytes(t *testing.T) {
	encode := func(body *protocol.ProgramBody) []byte {
		t.Helper()
		raw, err := (proto.MarshalOptions{Deterministic: true}).Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	read := func(raw []byte, source RecordSource) (*ProgramVersion, error) {
		return programVersionOf(&RecordReadEntry{
			Body: raw, Header: &StoredRecordHeader{Header: &protocol.RecordHeader{Source: uint32(source)}},
		}, DefaultProgramSettings())
	}
	withField := func(raw []byte, work []byte) []byte {
		return protowire.AppendBytes(protowire.AppendTag(bytes.Clone(raw), 15, protowire.BytesType), work)
	}
	legacy, err := programBodyOf(testProgramDefinition(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	present, err := programBodyOf(testProgramWithDeclaredWork(1<<53+1), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	oldWire, presentWire := encode(legacy), encode(present)
	work := present.GetWorkJson()
	stripped := proto.Clone(present).(*protocol.ProgramBody)
	stripped.WorkJson = nil
	strippedWire := encode(stripped)
	wrongType := protowire.AppendVarint(protowire.AppendTag(bytes.Clone(oldWire), 15, protowire.VarintType), 1)
	nestedUnknown := proto.Clone(present).(*protocol.ProgramBody)
	nestedUnknown.Agents[0].ProtoReflect().SetUnknown([]byte{0x20, 0x01})
	unknownMember := strings.Replace(string(work), `"done":`, `"source":"agent","done":`, 1)
	changedWork := strings.Replace(string(work), "Check files", "Check other files", 1)
	for name, bad := range map[string][]byte{
		"duplicate exact":     withField(presentWire, work),
		"discarded first":     withField(withField(strippedWire, []byte("{}")), work),
		"empty last":          withField(presentWire, nil),
		"explicit empty":      withField(oldWire, nil),
		"wrong wire type":     wrongType,
		"truncated field":     append(bytes.Clone(oldWire), 0x7a, 0x05, '{'),
		"outer unknown":       append(bytes.Clone(presentWire), 0x80, 0x01, 0x01),
		"nested unknown":      encode(nestedUnknown),
		"noncanonical JSON":   withField(strippedWire, append(bytes.Clone(work), ' ')),
		"unknown work member": withField(strippedWire, []byte(unknownMember)),
		"substituted work":    withField(strippedWire, []byte(changedWork)),
		"stripped work":       strippedWire,
	} {
		if version, err := read(bad, RecordSourceApprover); version != nil || !errors.Is(err, ErrProgramInvalid) {
			t.Errorf("%s produced a version: %+v, %v", name, version, err)
		}
	}
	if version, err := read(presentWire, RecordSourceObserved); version != nil || !errors.Is(err, ErrProgramInvalid) {
		t.Fatalf("observed work became a definition: %+v, %v", version, err)
	}
	if version, err := read(oldWire, RecordSourceObserved); err != nil || version == nil || version.Program.DeclaredWork != nil {
		t.Fatalf("legacy observed definition: %+v, %v", version, err)
	}
	length := protowire.AppendVarint(nil, uint64(len(work)))
	length[len(length)-1] |= 0x80
	nonminimal := append([]byte{0xfa, 0x00}, length...)
	nonminimal = append(nonminimal, 0)
	nonminimal = append(nonminimal, work...)
	nonminimal = append(nonminimal, strippedWire...)
	for _, raw := range [][]byte{presentWire, nonminimal} {
		version, err := read(raw, RecordSourceApprover)
		if err != nil || version == nil || version.Program.DeclaredWork == nil {
			t.Fatalf("the signed shape did not decode: %+v, %v", version, err)
		}
		if got := version.Program.DeclaredWork.Steps[0].Count.Done; got != 1<<53+1 {
			t.Fatalf("the stored count changed to %d", got)
		}
	}
}

func TestProgramDeclaredWorkFormatBoundsStayFixed(t *testing.T) {
	settings := DefaultProgramSettings()
	limits := settings.declaredWorkSettings()
	if limits.TitleCharCount != 120 || limits.NoteCharCount != 200 || limits.IdCharCount != 120 ||
		limits.StepCount != 100 || limits.ToolArgumentByteCount != 4*1024*1024 {
		t.Fatalf("declared-work format limits changed: %+v", limits)
	}
	oversized := protowire.AppendBytes(protowire.AppendTag(nil, 15, protowire.BytesType), make([]byte, 4*1024*1024+1))
	if present, err := programStoredWorkPresent(oversized, settings); present || !errors.Is(err, ErrProgramInvalid) {
		t.Fatalf("oversized stored work passed the raw field bound: %t, %v", present, err)
	}
}

func TestProgramPreviousReaderSkipsValidDeclaredWorkVersion(t *testing.T) {
	prior := protodesc.ToFileDescriptorProto(protocol.File_protocol_program_proto)
	for _, message := range prior.GetMessageType() {
		if message.GetName() == "ProgramBody" {
			if len(message.GetField()) != 18 || message.GetField()[14].GetNumber() != 15 ||
				message.GetField()[15].GetNumber() != 16 || message.GetField()[16].GetNumber() != 17 ||
				message.GetField()[17].GetNumber() != 18 {
				t.Fatal("unexpected ProgramBody field layout")
			}
			message.Field = message.Field[:14]
		}
	}
	file, err := protodesc.NewFile(prior, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	previous := file.Messages().ByName("ProgramBody")
	for _, program := range []*Program{testProgramDefinition(), testProgramWithDeclaredWork(1<<53 + 1)} {
		body, err := programBodyOf(program, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		stored, err := (proto.MarshalOptions{Deterministic: true}).Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		old := dynamicpb.NewMessage(previous)
		if err := proto.Unmarshal(stored, old); err != nil {
			t.Fatal(err)
		}
		hasWork := program.DeclaredWork != nil
		var wantUnknown []byte
		if hasWork {
			wantUnknown = protowire.AppendBytes(protowire.AppendTag(nil, 15, protowire.BytesType), body.GetWorkJson())
		}
		if protoMessageHoldsUnknown(old.ProtoReflect()) != hasWork || !bytes.Equal(old.GetUnknown(), wantUnknown) {
			t.Fatalf("previous reader policy differed for work=%t: %x", hasWork, old.GetUnknown())
		}
		version, err := programVersionOf(&RecordReadEntry{
			Body: stored, Header: &StoredRecordHeader{Header: &protocol.RecordHeader{Source: uint32(RecordSourceApprover)}},
		}, DefaultProgramSettings())
		if err != nil || version == nil || version.Program.Id != program.Id || (version.Program.DeclaredWork != nil) != hasWork {
			t.Fatalf("capable reader did not accept work=%t: %+v, %v", hasWork, version, err)
		}
	}
}

// Bind every byte of the prompt to approval, including whitespace, while keeping it out of the public view.
func TestProgramStartingPromptBindsExactDefinition(t *testing.T) {
	settings := DefaultProgramSettings()
	program := testProgramDefinition()
	program.Inputs = nil
	absent, err := ProgramManifestSha256(program)
	if err != nil {
		t.Fatal(err)
	}
	program.startingPrompt = "  Review\n\tweekly notes.  "
	before, err := ProgramManifestSha256(program)
	if err != nil || before == absent {
		t.Fatal("starting prompt missing from the approval digest")
	}
	body, err := programBodyOf(program, nil, settings)
	if err != nil || body.GetStartingPrompt() != program.startingPrompt {
		t.Fatal("version lost the exact starting text")
	}
	program.startingPrompt += " "
	after, err := ProgramManifestSha256(program)
	if err != nil || before == after {
		t.Fatal("even an edit to whitespace must change the standing approval")
	}
	read := func(wire []byte) (*ProgramVersion, error) {
		return programVersionOf(&RecordReadEntry{Body: wire,
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{Source: uint32(RecordSourceObserved)}}}, settings)
	}
	wire, err := proto.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	version, err := read(wire)
	if err != nil || version.Program.startingPrompt != body.GetStartingPrompt() {
		t.Fatal("verified prompt did not round trip")
	}
	view, err := json.Marshal(version)
	if err != nil || bytes.Contains(view, []byte("weekly notes")) {
		t.Fatal("execution text reached an ordinary program projection")
	}
	body.StartingPrompt = ""
	stripped, err := proto.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	field := func(wire []byte, value string) []byte {
		return protowire.AppendString(protowire.AppendTag(bytes.Clone(wire), 18, protowire.BytesType), value)
	}
	for label, bad := range map[string][]byte{
		"missing": stripped, "edited": field(stripped, program.startingPrompt),
		"duplicate": field(wire, program.startingPrompt), "empty": field(stripped, ""),
		"space": field(stripped, " \n"), "control": field(stripped, "x\x00y"),
		"invalid utf8": field(stripped, "\xff"), "oversize": field(stripped, strings.Repeat("x", settings.RunInputMaxByteCount+1)),
		"wrong type": protowire.AppendVarint(protowire.AppendTag(bytes.Clone(stripped), 18, protowire.VarintType), 1),
	} {
		if got, err := read(bad); got != nil || !errors.Is(err, ErrProgramInvalid) {
			t.Errorf("read %s", label)
		}
	}
	for _, text := range []string{" \n", "x\x00y", "\xff", strings.Repeat("x", settings.RunInputMaxByteCount+1)} {
		program.startingPrompt = text
		if _, err := ProgramManifestSha256(program); !errors.Is(err, ErrProgramInvalid) {
			t.Error("signed an unusable prompt")
		}
	}
	program.startingPrompt = "One task"
	for _, kind := range []ProgramKind{ProgramKindImported, ProgramKindDerived, ProgramKindPrompt} {
		program.Kind = kind
		if kind == ProgramKindPrompt {
			program.Inputs = testProgramDefinition().Inputs
		}
		if _, err := ProgramManifestSha256(program); !errors.Is(err, ErrProgramInvalid) {
			t.Errorf("starting prompt admitted on %s with incompatible definition", kind)
		}
	}
}
