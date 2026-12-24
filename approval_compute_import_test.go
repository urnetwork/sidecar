//go:build !ios_extension && !js

// An import's full, sealed kind 19 and a device that can show its two disclosures.
package sidecar

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A public skills pack with telemetry off and no explicit repository access.
func testComputeImportDetail() *protocol.CanonicalActionDetail5 {
	return &protocol.CanonicalActionDetail5{Name: "paper-folding", Role: approvalComputeDetailRoleAgents, Harness: "codex", Import: &protocol.ImportFields{
		Source: "https://source.example/skills.git", Ref: "main", Commit: strings.Repeat("a", 40), TreeSha256: bytes.Repeat([]byte{0x71}, 32),
		Formats: []string{"Agent Skills"}, Harness: "codex", Model: "fixture-model", Size: "cpu-2", SetupHosts: []string{"source.example"}, Egress: "default",
		Env:  []*protocol.ImportEnv{{Name: "DISABLE_TELEMETRY", Value: "1"}, {Name: "DO_NOT_TRACK", Value: "1"}},
		Repo: "ask", On: []string{"skills/fold"}, Off: []string{"setup"}, IdleStop: 30, BudgetMonth: 20_000_000_000,
		Licences: []*protocol.ImportLicence{{Path: "skills/fold", Spdx: "MIT"}},
	}}
}

// Clear bytes omit the source, tree and selected items. Either missing notice blocks approval.
func TestProgramImportApproval(t *testing.T) {
	action := testComputeActions(t)[SidecarActionEnclaveCreate]
	detail := testComputeImportDetail()
	stored := testComputeBuilt(t, action, detail)
	disclosures := testComputeDisclosures()
	delete(disclosures, "import:enclave")
	if testComputeRender(t, stored, disclosures).Whole() {
		t.Fatal("provider alone allowed Get")
	}
	disclosures["import:enclave"] = "An import runs skills in your enclave."
	rendered := testComputeRender(t, stored, disclosures)
	if !rendered.Whole() {
		t.Fatal(approvalNoteTexts(rendered.Compute.Withheld))
	}
	for _, value := range []string{detail.Name, detail.Import.Source, detail.Import.Commit, detail.Import.Model, "skills/fold", "DISABLE_TELEMETRY"} {
		if bytes.Contains(stored.Bytes, []byte(value)) || !strings.Contains(rendered.Text(), value) {
			t.Fatalf("wrong visibility for %q", value)
		}
	}
	delete(disclosures, "enclave:hippius")
	if testComputeRender(t, stored, disclosures).Whole() {
		t.Fatal("import alone allowed Get")
	}
}

// Even a validly sealed action may never hide fields or substitute an enclave.
func TestProgramImportApprovalRefusals(t *testing.T) {
	action := testComputeActions(t)[SidecarActionEnclaveCreate]
	for _, change := range []func(*protocol.ImportFields){
		func(fields *protocol.ImportFields) { fields.Env[0].ProtoReflect().SetUnknown([]byte{0x78, 1}) },
		func(fields *protocol.ImportFields) { fields.Size = "cpu-8" },
		func(fields *protocol.ImportFields) { fields.TreeSha256 = nil },
		func(fields *protocol.ImportFields) { fields.Commit = "main" },
		func(fields *protocol.ImportFields) { fields.Source = "https://token@source.example/pack" },
		func(fields *protocol.ImportFields) { fields.Source = "http://source.example/pack" },
		func(fields *protocol.ImportFields) { fields.SetupHosts = []string{"*.com"} },
		func(fields *protocol.ImportFields) { fields.SetupHosts = []string{"192.0.2.10"} },
		func(fields *protocol.ImportFields) { fields.Egress = "direct" },
		func(fields *protocol.ImportFields) { fields.Off = fields.On },
		func(fields *protocol.ImportFields) {
			fields.Env = append(fields.Env, &protocol.ImportEnv{Name: "OPENAI_BASE_URL", Value: "x"})
		},
		func(fields *protocol.ImportFields) {
			fields.Env = append(fields.Env, &protocol.ImportEnv{Name: "PATH", Value: "x"})
		},
		func(fields *protocol.ImportFields) { fields.IdleStop = 241 },
	} {
		detail := testComputeImportDetail()
		change(detail.Import)
		if err := CheckCanonicalActionDetail5(action, detail); !errors.Is(err, ErrCanonicalActionDetailInvalid) {
			t.Fatal(err)
		}
	}
}
