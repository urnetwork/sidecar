//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"testing"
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
		body, err := programBodyOf(testProgramDefinition(), nil)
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
	body, err := programBodyOf(program, nil)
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
