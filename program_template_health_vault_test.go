//go:build !ios_extension && !sidecar_http

// Field 21 belongs to the person's private history, outside the installed
// definition. Merely adding the protobuf field must not admit it anywhere.
package sidecar

import (
	"bytes"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Use the shipped release, a private fixture selection and a nonempty rule.
func testTemplateHealthVersion(t *testing.T) (*ProgramVersion, *templateHealthRecord) {
	t.Helper()
	program := releaseTemplate("guardrails")
	if program == nil {
		t.Fatal("missing guardrails")
	}
	program.Id = NewId()
	program.Trusted = true
	template := program.Template
	template.Selection = &ProgramTemplateSelection{
		ScheduleId: NewId(), Repository: "example/project", Base: "main", Zone: "UTC", Schedule: template.Trigger,
		Model: program.Agents[0].Spec.Model, Files: []string{"checks.yml"}, PreviewSha256: template.Sha256,
	}
	template.Selection.Original = program.templateOrigin()
	if !program.matchesTemplateOrigin() {
		t.Fatal("missing test install")
	}
	var first *templateHealthRecord
	next, err := first.observed(template, []templateObservation{
		{Rule: templateCheckName(template.Checks[0]), FindingId: NewId()},
	}, DefaultProgramSettings().TemplateMaxByteCount)
	if err != nil {
		t.Fatal(err)
	}
	return &ProgramVersion{Program: program, EntryId: NewId(), Source: RecordSourceApprover}, next
}

// The guardrails template as its install leaves it, for the tests that put it in a vault.
func InstalledTemplateForTest(t *testing.T) *Program {
	t.Helper()
	version, _ := testTemplateHealthVersion(t)
	return version.Program
}

// Whether program is still the guardrails template that its person installed.
func MatchesInstalledTemplateForTest(program *Program) bool {
	return program.matchesTemplateRelease(releaseTemplate("guardrails"))
}

// Unknown-field handling alone no longer protects these bytes on the new
// reader. Reject empty, repeated and oversized bytes before decoding.
func TestProgramTemplateVaultPresence(t *testing.T) {
	settings := DefaultProgramSettings()
	field := func(value []byte) []byte {
		return protowire.AppendBytes(protowire.AppendTag(nil, 21, protowire.BytesType), value)
	}
	valid := field([]byte("[]"))
	if _, err := programStoredWorkPresent(valid, settings); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{
		"empty":      field(nil),
		"repeated":   bytes.Repeat(valid, 2),
		"oversized":  field(make([]byte, settings.TemplateMaxByteCount+1)),
		"wrong type": protowire.AppendVarint(protowire.AppendTag(nil, 21, protowire.VarintType), 1),
	} {
		if _, err := programStoredWorkPresent(raw, settings); err == nil {
			t.Errorf("admitted %s health bytes", name)
		}
	}
}

// A root cannot arrive with a fabricated history, even on an otherwise
// authentic template and even through an approval-capable device.
func TestProgramTemplateVaultRoot(t *testing.T) {
	settings := DefaultProgramSettings()
	version, health := testTemplateHealthVersion(t)
	body, err := programBodyOf(version.Program, nil, settings)
	if err != nil {
		t.Fatal(err)
	}
	read := func() error {
		raw, err := proto.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		_, err = programVersionOf(&RecordReadEntry{EntryId: version.EntryId, Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
			Source: uint32(RecordSourceApprover), WriterSidecarId: NewId().Bytes(),
		}}, Body: raw}, settings)
		return err
	}
	if err := read(); err != nil {
		t.Fatal(err)
	}
	body.TemplateHealthJson, err = health.encode(version.Program.Template, settings.TemplateMaxByteCount)
	if err != nil {
		t.Fatal(err)
	}
	if read() == nil {
		t.Error("admitted health without a sealed predecessor")
	}
	body.TemplateHealthJson = []byte("{}")
	if read() == nil {
		t.Error("admitted malformed health on a root")
	}
}
