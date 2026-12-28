//go:build !js && !ios_extension && !sidecar_http

// The tool pins a template's version carries (DESIGN-COMPUTE §41.21): recorded as its release is cut, covered by the
// version's own hash, and never guessed where a cut recorded none.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// A synthetic pin for one of the template's own checks.
func testTemplatePin(check ProgramTemplateCheck, content string) ProgramTemplateTool {
	return ProgramTemplateTool{Tool: check.Tool, Version: check.Version, Platform: "linux/amd64", Url: "https://example.com/" + check.Tool,
		Sha256: ProgramSha256(sha256.Sum256([]byte(content))).String(), Format: ProgramTemplateToolFile, Commands: map[string]string{check.Command[0]: ""}}
}

// The pins travel in the archive under its hash, a version without any keeps its bytes, and a changed pin is another
// version of the template.
func TestProgramTemplatePinsInArchive(t *testing.T) {
	program := testSharedTemplate(t)
	program.Template.Selection = nil
	encode := func(program *Program) []byte {
		t.Helper()
		data, err := encodeAgentxDefinition(program, testAgentxWrittenTime(), nil)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	plain := encode(program)
	if bytes.Contains(testAgentxWrittenTar(t, plain), []byte(templateToolManifest+"\x00")) {
		t.Fatal("a version with no pins gained a manifest of them")
	}
	pinned := program.clone()
	pinned.Template.Tools = []ProgramTemplateTool{testTemplatePin(program.Template.Checks[0], "artifact")}
	data := encode(pinned)
	read := testReadAgentxWrittenDefinition(t, data, DefaultProgramSettings()).definition
	if read.Template == nil || !reflect.DeepEqual(read.Template.Tools, pinned.Template.Tools) || !bytes.Equal(data, encode(pinned)) {
		t.Fatalf("the pins read back %+v", read.Template)
	}
	if bytes.Equal(data, plain) {
		t.Fatal("the pins changed no byte of the archive")
	}
	before, err := ProgramManifestSha256(pinned)
	if err != nil {
		t.Fatal(err)
	}
	pinned.Template.Tools[0].Sha256 = strings.Repeat("0", 64)
	if after, err := ProgramManifestSha256(pinned); err != nil || after == before {
		t.Fatalf("an approval of one artifact covers another: %v", err)
	}
	copied := pinned.clone()
	copied.Template.Tools[0].Commands["other"] = ""
	if len(pinned.Template.Tools[0].Commands) != 1 {
		t.Fatal("a copy shares its commands")
	}
}

// A pin names one of its version's own checks, an https address without a person's name in it and plain commands. Any
// other is refused, and so is the template that carries it.
func TestProgramTemplatePinsRefused(t *testing.T) {
	template := testSharedTemplate(t).Template
	good := testTemplatePin(template.Checks[0], "artifact")
	valid := func(tools ...ProgramTemplateTool) bool {
		copied := template.clone()
		copied.Tools = tools
		return copied.toolsValid()
	}
	if !valid() || !valid(good) {
		t.Fatal("a plain pin was refused")
	}
	if valid(good, good) {
		t.Fatal("one check has two pins for one platform")
	}
	for name, edit := range map[string]func(tool *ProgramTemplateTool){
		"another tool":       func(tool *ProgramTemplateTool) { tool.Tool = "other" },
		"another version":    func(tool *ProgramTemplateTool) { tool.Version = "99" },
		"plain http":         func(tool *ProgramTemplateTool) { tool.Url = "http://example.com/tool" },
		"a name in the url":  func(tool *ProgramTemplateTool) { tool.Url = "https://user@example.com/tool" },
		"no digest":          func(tool *ProgramTemplateTool) { tool.Sha256 = "" },
		"a short digest":     func(tool *ProgramTemplateTool) { tool.Sha256 = "ab" },
		"no command":         func(tool *ProgramTemplateTool) { tool.Commands = nil },
		"a command's path":   func(tool *ProgramTemplateTool) { tool.Commands = map[string]string{"../sh": ""} },
		"an unknown format":  func(tool *ProgramTemplateTool) { tool.Format = "installer" },
		"a file in an entry": func(tool *ProgramTemplateTool) { tool.Commands = map[string]string{"tool": "bin/tool"} },
	} {
		tool := good
		tool.Commands = maps.Clone(good.Commands)
		edit(&tool)
		if valid(tool) {
			t.Errorf("%s was taken as a pin", name)
		}
	}
}

// Two templates that name one tool with different bytes prove neither, another platform's pin is none of this one's,
// and an installed version keeps the pins its person approved over a later release's.
func TestProgramTemplatePinsOffered(t *testing.T) {
	first := testSharedTemplate(t).Template
	first.Tools = []ProgramTemplateTool{testTemplatePin(first.Checks[0], "one"), testTemplatePin(first.Checks[1], "two")}
	second := first.clone()
	second.Tools[0].Sha256 = ProgramSha256(sha256.Sum256([]byte("another build"))).String()
	key := func(check ProgramTemplateCheck) string { return templateToolKey(check.Tool, check.Version) }
	names := func(tools map[string]*ProgramTemplateTool) []string { return slices.Sorted(maps.Keys(tools)) }
	if found := names(templateTools("linux/amd64", first, second)); !slices.Equal(found, []string{key(first.Checks[1])}) {
		t.Fatalf("conflicting pins offered %q", found)
	}
	if found := names(templateTools("linux/arm64", first)); len(found) != 0 {
		t.Fatalf("another platform's pins offered %q", found)
	}
	release := ProgramSha256(sha256.Sum256([]byte("the release's")))
	repository := &ProgramTemplateRepository{ReleaseTool: func(tool, version string) (ProgramSha256, bool) { return release, tool == "suite" }}
	installed := repository.withInstalledPins(first, "linux/amd64")
	if digest, ok := installed.ReleaseTool(first.Checks[0].Tool, first.Checks[0].Version); !ok || digest != ProgramSha256(sha256.Sum256([]byte("one"))) {
		t.Fatal("the installed version lost its own pin")
	}
	if digest, ok := installed.ReleaseTool("suite", "1"); !ok || digest != release {
		t.Fatal("the release's own suite has no pin")
	}
	if _, ok := installed.ReleaseTool("none", "1"); ok {
		t.Fatal("a tool nobody pinned was offered")
	}
	if repository.withInstalledPins(&ProgramTemplate{}, "linux/amd64") != repository {
		t.Fatal("a version without pins changed the release's")
	}
	// the enclaves' image holds each tool of its list, and there is none for another platform
	shipped := releaseTemplateTools("linux/amd64")
	for name, tool := range releaseTemplateInventory().tools {
		if pin := shipped[name]; pin == nil || pin.image == nil || len(pin.needs) != len(tool.Needs) || templateToolPins(shipped)[name] != tool.Sha256 {
			t.Errorf("%s of the image is pinned as %+v", name, pin)
		}
	}
	if len(shipped) == 0 {
		t.Error("the release pins no tool")
	}
	if found := names(releaseTemplateTools("linux/arm64")); len(found) != 0 {
		t.Fatalf("the shipped release pins %q", found)
	}
}
