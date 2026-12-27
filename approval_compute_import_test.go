//go:build !ios_extension && !js

// An import's full, sealed kind 19 and a device that can show its two disclosures.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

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

// The card gives the model's three prices by the approving device's own catalog, and a device that lists no such model
// says that it can't read them and still takes the approval (§43.13).
func TestProgramImportApprovalModelPrice(t *testing.T) {
	stored := testComputeBuilt(t, testComputeActions(t)[SidecarActionEnclaveCreate], testComputeImportDetail())
	disclosures := testComputeDisclosures()
	disclosures["import:enclave"] = "An import runs skills in your enclave."
	price := ProgramImportModelPrice{Model: "fixture-model", InputNanoUsdPerMillion: 46_800_000, CachedInputNanoUsdPerMillion: 4_680_000, OutputNanoUsdPerMillion: 1_500_000_000}
	uncached := price
	if uncached.CachedInputNanoUsdPerMillion = 0; uncached.Text() != "$0.0468 input, $1.50 output" {
		t.Fatalf("a model with no cached rate costs %q", uncached.Text())
	}
	for _, test := range []struct{ price, words string }{
		{price: price.Text() + " per million tokens", words: "Its model costs $0.0468 input, $0.00468 cached input, $1.50 output per million tokens."},
		{words: "This device can't read its model's price."},
	} {
		request := testComputeApprovalRequest(t, stored)
		detail, err := testComputeDetailOpener{}.OpenActionDetail5(request.Action)
		if err != nil {
			t.Fatal(err)
		}
		rendered := RenderApprovalRequestCompute(&ApprovalComputeRenderArgs{Request: request, Detail: detail, Disclosures: disclosures, ImportPrice: test.price})
		if !rendered.Whole() || !strings.Contains(rendered.Text(), "The import has a monthly budget of $20.00. Nothing while stopped. "+test.words) {
			t.Fatalf("the card with the price %q: %v\n%s", test.price, rendered.Compute.Withheld, rendered.Text())
		}
	}

	// the approver of a device reads the price of the model that its request names, for the card it shows
	approver := NewApprovalApprover(&Sidecar{}, nil).WithDetailOpener5(testComputeDetailOpener{})
	if approver.importPrices == nil {
		t.Fatal("a device's approver reads no import's price")
	}
	approver.disclosures = disclosures
	for _, test := range []struct {
		prices testApprovalImportPrices
		words  string
	}{
		{prices: testApprovalImportPrices{testComputeImportDetail().Import.Model: price.Text() + " per million tokens"}, words: "Its model costs $0.0468 input, $0.00468 cached input, $1.50 output per million tokens."},
		{prices: testApprovalImportPrices{"another-model": price.Text()}, words: "This device can't read its model's price."},
	} {
		approver.importPrices = test.prices
		rendered, _, err := approver.render(t.Context(), testComputeApprovalRequest(t, stored))
		if err != nil || !rendered.Whole() || !strings.Contains(rendered.Text(), test.words) {
			t.Fatalf("the approver's card with the prices %v: %v\n%s", test.prices, err, rendered.Text())
		}
	}
}

// The words of each model's price by its id, as the device's catalog holds them.
type testApprovalImportPrices map[string]string

func (self testApprovalImportPrices) ApprovalImportPrice(ctx context.Context, model string) (string, error) {
	if price, ok := self[model]; ok {
		return price, nil
	}
	return "", ErrProgramImportUnavailable
}

// A setup's minutes are signed with the import's other values and shown on its card. An import signed before its values had
// them has the same bytes as then, and is still an import an approver reads.
func TestProgramImportApprovalSetupMinutes(t *testing.T) {
	before, err := proto.MarshalOptions{Deterministic: true}.Marshal(testComputeImportDetail())
	if err != nil {
		t.Fatal(err)
	}
	limits := DefaultProgramImportSettings()
	for minutes, valid := range map[uint32]bool{0: true, 1: false, limits.SetupMinMinutes - 1: false, limits.SetupMinMinutes: true, 45: true, limits.SetupMaxMinutes: true, limits.SetupMaxMinutes + 1: false} {
		detail := testComputeImportDetail()
		detail.Import.SetupMinutes = minutes
		if err := CheckCanonicalActionDetail5(nil, detail); (err == nil) != valid {
			t.Errorf("%d minutes: %v", minutes, err)
		}
		if !valid {
			continue
		}
		data, err := proto.MarshalOptions{Deterministic: true}.Marshal(detail)
		if err != nil || bytes.Equal(data, before) != (minutes == 0) {
			t.Errorf("%d minutes are not signed as they are: %v", minutes, err)
		}
		card := testComputeRender(t, testComputeBuilt(t, testComputeActions(t)[SidecarActionEnclaveCreate], detail), testComputeDisclosures())
		if line := fmt.Sprintf("  sealed_detail.import.setup_minutes: %d\n", minutes); !card.Whole() || strings.Contains(card.Text(), line) != (minutes != 0) {
			t.Errorf("the card of %d minutes: whole %v\n%s", minutes, card.Whole(), card.Text())
		}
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

// The import a removed enclave runs, as this device's own copy of the person's vault names it.
type testApprovalImportNames map[Id]string

// The import recorded for enclaveId, "" for none.
func (self testApprovalImportNames) ApprovalImportName(_ context.Context, enclaveId Id) string {
	return self[enclaveId]
}

// Kind 22's card for an import's enclave names the import and says what is deleted and what stays (§43.16). The signed
// action holds no import's name, and any other enclave's card says neither (IMP-14).
func TestProgramImportRemovalApproval(t *testing.T) {
	action := testComputeActions(t)[SidecarActionEnclaveDelete]
	enclaveId := NewId()
	action.Enclave.EnclaveId = enclaveId.Bytes()
	stored := testComputeBuilt(t, action, nil)
	world := newTestApproverWorld(t)
	request := world.put(world.requesterId, stored, "")
	const name, says = "paper-folding", "It runs your import paper-folding. This deletes the enclave and its snapshot. Your program history, branches and open pull requests stay."
	for _, names := range []testApprovalImportNames{{enclaveId: name}, {NewId(): name}} {
		world.approver.importNames = names
		render, _, err := world.approver.render(t.Context(), request)
		if err != nil || !render.Whole() {
			t.Fatalf("the card: %v\n%s", err, render.Text())
		}
		if strings.Contains(render.Text(), says) != (names[enclaveId] != "") || strings.Contains(render.Text(), name) != (names[enclaveId] != "") {
			t.Fatalf("the card of a removal, with the imports %v:\n%s", names, render.Text())
		}
	}
	if bytes.Contains(stored.Bytes, []byte(name)) {
		t.Fatal("the signed action names the import")
	}
}
