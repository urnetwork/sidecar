//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func testProgramDefinition() *Program {
	return &Program{
		Id: Id{1}, Kind: ProgramKindPrompt, Name: "Example", Entry: "alpha",
		Agents: []ProgramAgent{
			{Spec: HarnessAgentSpec{Name: "beta", Model: "model-b", Profile: HarnessProfileEnclave}, Role: "Helper"},
			{Spec: HarnessAgentSpec{
				Name: "alpha", Model: "model-a", Profile: HarnessProfileLocal, Tools: []string{"file_read"},
				Instructions: "  List\nfirst  ",
			}, Role: "Entry"},
		},
		Edges: []ProgramEdge{
			{From: "beta", To: "alpha", Kind: ProgramEdgeMessages},
			{From: "alpha", To: "beta", Kind: ProgramEdgeLaunches},
		},
		Inputs: []ProgramInput{{Name: "query", Kind: ProgramInputText, Prompt: "What to list?"}},
	}
}

func TestProgramValidate(t *testing.T) {
	settings := DefaultProgramSettings()
	if err := testProgramDefinition().Validate(settings); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Program, *ProgramSettings){
		"id":     func(program *Program, settings *ProgramSettings) { program.Id = Id{} },
		"kind":   func(program *Program, settings *ProgramSettings) { program.Kind = "new" },
		"parent": func(program *Program, settings *ProgramSettings) { program.Kind = ProgramKindDerived },
		"name": func(program *Program, settings *ProgramSettings) {
			program.Name = strings.Repeat("🙂", settings.NameMaxCharCount+1)
		},
		"description": func(program *Program, settings *ProgramSettings) { program.Description = "shape\x1b" },
		"description size": func(program *Program, settings *ProgramSettings) {
			program.Description = strings.Repeat("x", settings.DescriptionMaxCharCount+1)
		},
		"agent count": func(program *Program, settings *ProgramSettings) { settings.AgentMaxCount = len(program.Agents) - 1 },
		"edge count":  func(program *Program, settings *ProgramSettings) { settings.EdgeMaxCount = len(program.Edges) - 1 },
		"input count": func(program *Program, settings *ProgramSettings) { settings.InputMaxCount = len(program.Inputs) - 1 },
		"agent name":  func(program *Program, settings *ProgramSettings) { program.Agents[0].Spec.Name = "Invalid" },
		"agent name repeated": func(program *Program, settings *ProgramSettings) {
			program.Agents[0].Spec.Name = program.Agents[1].Spec.Name
		},
		"model":   func(program *Program, settings *ProgramSettings) { program.Agents[0].Spec.Model = "" },
		"profile": func(program *Program, settings *ProgramSettings) { program.Agents[0].Spec.Profile = "server" },
		"role":    func(program *Program, settings *ProgramSettings) { program.Agents[0].Role = "two\nlines" },
		"role size": func(program *Program, settings *ProgramSettings) {
			program.Agents[0].Role = strings.Repeat("x", settings.RoleMaxCharCount+1)
		},
		"entry":      func(program *Program, settings *ProgramSettings) { program.Entry = "missing" },
		"edge name":  func(program *Program, settings *ProgramSettings) { program.Edges[0].From = "missing" },
		"edge kind":  func(program *Program, settings *ProgramSettings) { program.Edges[0].Kind = "reviews" },
		"input kind": func(program *Program, settings *ProgramSettings) { program.Inputs[0].Kind = "untyped" },
	} {
		program, settings := testProgramDefinition(), DefaultProgramSettings()
		change(program, settings)
		if err := program.Validate(settings); !errors.Is(err, ErrProgramInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestProgramNameFromFirstPrompt(t *testing.T) {
	settings := DefaultProgramSettings()
	firstLine := strings.Repeat("文", settings.NameMaxCharCount)
	if name := ProgramNameFromFirstPrompt(firstLine+"more\nsecond line", settings); name != firstLine {
		t.Errorf("truncated name %q", name)
	}
	if name := ProgramNameFromFirstPrompt("First line\r\nSecond line", settings); name != "First line" {
		t.Errorf("multiline name %q", name)
	}
}

func TestProgramSettingsDefaults(t *testing.T) {
	settings := DefaultSidecarSettings().Program
	if settings == nil || settings.importWrites != nil || !reflect.DeepEqual(settings, DefaultProgramSettings()) || settings.NameMaxCharCount != 80 ||
		settings.DescriptionMaxCharCount != 2000 || settings.RoleMaxCharCount != 200 ||
		settings.AgentMaxCount != 64 || settings.EdgeMaxCount != 512 || settings.InputMaxCount != 16 ||
		settings.RecentWindow != 30*24*time.Hour || settings.CompressedMaxByteCount != 64*1024*1024 ||
		settings.ExpandedMaxByteCount != 512*1024*1024 || settings.EntryMaxCount != 10_000 || settings.NameMaxByteCount != 255 ||
		settings.ScheduleMaxCount != 20 || settings.ScheduleRunDayMaxCount != 24 ||
		settings.EveryMinHours != 1 || settings.EveryMaxHours != 24 || settings.CatchUpMin != 0 ||
		settings.CatchUpDefault != 6*time.Hour || settings.CatchUpMax != 24*time.Hour || settings.PauseLimitMin != time.Hour ||
		settings.PauseLimitDefault != 24*time.Hour || settings.PauseLimitMax != 72*time.Hour ||
		settings.ShareIdByteCount != 16 || settings.HostHashCharCount != 8 || settings.IslandHostHashCharCount != 26 || settings.EditorProposalMaxCount != 3 ||
		settings.ReviewTtl != 30*time.Minute || settings.StatusStaleAfter != 15*time.Minute {
		t.Errorf("program defaults: %+v", settings)
	}
}
