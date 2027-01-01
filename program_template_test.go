//go:build !ios_extension && !sidecar_http

// Archive and vault checks for the template extension.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"google.golang.org/protobuf/encoding/protowire"
)

// Exercises the shipped bytes through the untrusted reader, the writer and the canonical vault format.
func TestProgramTemplateArchiveAndBody(t *testing.T) {
	rows := ProgramTemplates()
	if len(rows) != 6 {
		entries, _ := fs.Glob(templateRelease, "programtemplates/*.agentx")
		for _, name := range entries {
			data, _ := templateRelease.ReadFile(name)
			if _, err := readAgentxArchive(bytes.NewReader(data), DefaultProgramSettings()); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
		t.Fatalf("gallery has %d entries", len(rows))
	}
	for _, row := range rows {
		if row.Drafts != (row.Id == "evals") {
			t.Errorf("%s offers a model that drafts: %t", row.Id, row.Drafts)
		}
		program := releaseTemplate(row.Id)
		data, err := templateRelease.ReadFile("programtemplates/" + row.Id + ".agentx")
		if err != nil {
			t.Fatal(err)
		}
		archive, err := readAgentxArchive(bytes.NewReader(data), DefaultProgramSettings())
		if err != nil || row.Sha256 != fmt.Sprintf("%x", sha256.Sum256(archive.manifest)) {
			t.Fatalf("%s release manifest: %v", row.Id, err)
		}
		if program.templateProvenance() != row.Name+" "+row.Version+", unchanged" {
			t.Fatal(row.Id)
		}
		body, err := programBodyOf(program, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		restored, err := programFromBody(body, DefaultProgramSettings())
		if err != nil || !reflect.DeepEqual(restored.Template, program.Template) {
			t.Fatalf("%s: %v", row.Id, err)
		}
		archived, err := encodeAgentxDefinition(restored, testAgentxWrittenTime(), nil)
		if err != nil {
			t.Fatal(err)
		}
		read, err := readAgentxArchive(bytes.NewReader(archived), DefaultProgramSettings())
		if err != nil || !reflect.DeepEqual(read.definition.Template, program.Template) {
			t.Fatalf("round trip %s: %v", row.Id, err)
		}
		changed := read.definition.clone()
		changed.Template.Install[0].Content += " "
		digest, err := ProgramManifestSha256(changed)
		if err != nil || bytes.Equal(digest[:], body.ManifestSha256) || !strings.HasPrefix(changed.templateProvenance(), "changed from ") {
			t.Fatal("unbound file", err)
		}
		body.TemplateJson = append(body.TemplateJson, ' ')
		if _, err := programFromBody(body, DefaultProgramSettings()); !errors.Is(err, ErrProgramInvalid) {
			t.Fatal("noncanonical body", err)
		}
	}
}

// A digest in an archive never authenticates itself.
func TestProgramTemplateReleaseIntegrity(t *testing.T) {
	manifest, err := templateRelease.ReadFile("programtemplates/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{"programtemplates/manifest.json": {Data: manifest}}
	for _, id := range []string{"guardrails", "ci-gate"} {
		name := "programtemplates/" + id + ".agentx"
		data, err := templateRelease.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if id == "guardrails" {
			data[0] ^= 1
		}
		files[name] = &fstest.MapFile{Data: data}
	}
	programs := readTemplateRelease(files)
	if len(programs) != 1 || programs[0].Template.Id != "ci-gate" {
		t.Fatal("wrong archive admitted")
	}
}

// Refuses aliases, unsigned extra members, unrelated program kinds, local execution and ambiguous wire fields.
func TestProgramTemplateRefusals(t *testing.T) {
	settings := DefaultProgramSettings()
	raw := protowire.AppendBytes(protowire.AppendTag(nil, programTemplateField, protowire.BytesType), []byte("{}"))
	if _, err := programStoredWorkPresent(append(raw, raw...), settings); !errors.Is(err, ErrProgramInvalid) {
		t.Fatal("duplicate field", err)
	}
	for _, name := range []string{"../path", ".git/config", "x/../path", "/absolute", "x\\y", "A/.GiT/config", "."} {
		if _, err := agentxMemberOf("install/"+name, false, settings, nil); err == nil {
			t.Error("accepted", name)
		}
	}
	members := append(testAgentxMembers(), testAgentxFile("install/config", "unused"))
	tarData, _ := testAgentxTar(t, members, nil)
	if _, err := readAgentxArchive(bytes.NewReader(testAgentxGzip(t, tarData)), settings); err == nil {
		t.Fatal("accepted unclaimed archive member")
	}
	if _, err := readAgentxTemplate(nil, map[string]agentxMember{"install/config": {kind: agentxInstallMember}}, settings); err == nil {
		t.Fatal("unclaimed file")
	}
	program := releaseTemplate("guardrails")
	if program == nil {
		t.Fatal("missing guardrails")
	}
	program.Kind = ProgramKindPrompt
	if program.Validate(settings) == nil {
		t.Fatal("template on ordinary program")
	}
	program.Kind = ProgramKindTemplate
	program.Agents[0].Spec.Profile = HarnessProfileLocal
	if program.Validate(settings) == nil {
		t.Fatal("template with local execution")
	}
}

// A successful exit cannot hide findings, flaky passes, empty tests or broken output.
func TestProgramTemplateReaders(t *testing.T) {
	for _, row := range []struct {
		reader, output string
		broken         bool
	}{
		{reader: "golangci", output: `{"Issues":[{"Text":"synthetic"}]}`},
		{reader: "golangci", output: `{}`, broken: true},
		{reader: "test2json", output: "{\"Action\":\"fail\",\"Test\":\"a\"}\n{\"Action\":\"pass\",\"Test\":\"a\"}"},
		{reader: "junit", output: `<testsuite><testcase name="a"><flakyFailure/></testcase></testsuite>`},
		{reader: "junit", output: `<testsuite/>`, broken: true},
		{reader: "vitest", output: `{"testResults":[{"assertionResults":[{"fullName":"a","status":"passed","retryCount":1}]}]}`},
		{reader: "unknown", output: `[]`, broken: true},
	} {
		findings, err := templateReadCheck(row.reader, []byte(row.output), 0)
		if (err != nil) != row.broken || !row.broken && len(findings) == 0 {
			t.Fatalf("%s %+v %v", row.reader, findings, err)
		}
	}
}

// A new module may be inserted in sort order. An existing entry cannot be changed or repeated.
func TestProgramTemplateLockAdditions(t *testing.T) {
	old := "example.org/a v1.0.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
	extra := strings.Replace(old, "example.org/a", "example.org/b", 1)
	if !templateLockAddsOnly("go.sum", old, old+extra) {
		t.Fatal("additive entry refused")
	}
	for _, bad := range []string{extra, old + old, old + "new module\n", strings.Replace(old, "AAAA", "BBBB", 1) + extra} {
		if templateLockAddsOnly("go.sum", old, bad) {
			t.Fatal("accepted changed lock", bad)
		}
	}
	source := `{"lockfileVersion":3,"packages":{"":{"name":"acme"}}}`
	updated := `{"lockfileVersion":3,"packages":{"":{"name":"acme"},"node_modules/new":{"version":"1.0.0","resolved":"` + templateNpmRegistry + `new/-/new-1.0.0.tgz","integrity":"sha512-` + strings.Repeat("A", 86) + `=="}}}`
	if !templateLockAddsOnly("package-lock.json", source, updated) {
		t.Fatal("npm addition refused")
	}
	for _, bad := range []string{
		strings.Replace(updated, "acme", "changed", 1),
		strings.Replace(updated, `"version"`, `"hasInstallScript":true,"version"`, 1),
		strings.Replace(updated, templateNpmRegistry, "https://registry.example/", 1),
	} {
		if templateLockAddsOnly("package-lock.json", source, bad) {
			t.Fatal("accepted changed npm lock")
		}
	}
}

// A failed invocation may emit a partial report before a command or configuration
// error. Such output cannot become a successful baseline even if a finding parses.
func TestProgramTemplateBrokenInvocation(t *testing.T) {
	for _, row := range []struct {
		reader string
		output string
		exit   int
	}{
		{reader: "golangci", output: `{"Issues":[{"Text":"synthetic"}]}`, exit: 3},
		{reader: "eslint", output: `[{"filePath":"x","messages":[{}]}]`, exit: 2},
		{reader: "json", output: `[{}]`, exit: -1},
		{reader: "junit", output: `<unrelated><testcase name="one"/></unrelated>`, exit: 0},
		{reader: "junit", output: `<testsuite tests="2"><testcase name="one"/></testsuite>`, exit: 0},
		{reader: "junit", output: `<testsuite><testcase name="one"/></testsuite><testsuite/>`, exit: 0},
		{reader: "test2json", output: `{"Action":"pass","Test":"one"}
{"Action":"run","Test":"two"}`, exit: 0},
	} {
		if _, err := templateReadCheck(row.reader, []byte(row.output), row.exit); err == nil {
			t.Errorf("accepted incomplete %s report %q with exit %d", row.reader, row.output, row.exit)
		}
	}
}

// An install never drops a second YAML document, or replaces an existing scalar of a different type.
func TestProgramTemplateMergePreservesConfig(t *testing.T) {
	for _, text := range []string{"version: \"2\"\n---\ncustom: true\n", "version: 2\n"} {
		if merged, ok := templateMergeConfig(text, "version: \"2\"\n"); ok {
			t.Errorf("unsafe merge %q into %q", text, merged)
		}
	}
}

// A merge leaves the lines a person wrote as they are, whatever they indent by, and its diff shows only what it adds.
func TestProgramTemplateMergeDiff(t *testing.T) {
	for _, unit := range []string{"  ", "    "} {
		before := strings.ReplaceAll("# ours\nversion: \"2\"\nlinters:\n>enable:\n>>- errcheck # always\n>>- gosec\n>exclusions:\n>>paths:\n>>>- old\nrun:\n>timeout: 5m\n>tests: true\n>go: \"1.27\"\n", ">", unit)
		merged, ok := templateMergeConfig(before, "linters:\n  enable:\n    - gosec\n    - depguard\nissues:\n  max-same-issues: 0\n")
		if !ok {
			t.Fatalf("no merge into %q", before)
		}
		change := ProgramTemplateChange{Path: ".golangci.yml", Action: "merge", Before: before, After: merged}
		want := []string{"  " + unit + "enable:", "  " + unit + unit + "- errcheck # always", "  " + unit + unit + "- gosec", "+ " + unit + unit + "- depguard",
			"  " + unit + "exclusions:", "  " + unit + unit + "paths:", "  " + unit + unit + unit + "- old", "...",
			"  " + unit + "timeout: 5m", "  " + unit + "tests: true", "  " + unit + "go: \"1.27\"", "+ issues:", "+ " + unit + "max-same-issues: 0"}
		if lines := change.DiffLines(); !slices.Equal(lines, want) {
			t.Errorf("the diff reads\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
		}
	}
}
