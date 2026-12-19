//go:build !ios_extension && !sidecar_http

// Covers catalog preparation for weak tool loading and dispatch through the existing approval gate.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A load builds a separate catalog in declaration order and counts the skill and each shared tool skill once.
func TestHarnessToolsLoadProposesOrderedCatalog(t *testing.T) {
	settings := DefaultHarnessSettings()
	shared := &HarnessToolSkill{Name: "shared", Text: "shared skill"}
	extra := &HarnessToolSkill{Name: "extra", Text: "note"}
	wantSkills := []HarnessToolSkill{*shared, *extra}
	read := harnessTestSpec(&harnessTestTool{name: "read"}, true, HarnessProfileLocal)
	list := harnessTestSpec(&harnessTestTool{name: "list"}, true, HarnessProfileLocal)
	post := &harnessTestTool{name: "post", tier: HarnessToolTierWrite}
	postSpec := harnessTestSpec(post, true, HarnessProfileLocal)
	read.Skill = shared
	list.Skill = shared
	postSpec.Skill = extra
	registry := harnessTestRegistry(read, list, postSpec)
	const skillText = "core txt"
	// Each four-letter tool declares the optional job flag. The core uses
	// two tokens and the shared and extra skills use three and one.
	const schema = `{"properties":{"background":{"type":"boolean"}},"type":"object"}`
	budget := 3*harnessEstimateTokens(settings, len("read")+len(schema)) + 2 + 3 + 1
	current, err := newHarnessToolSet(settings, registry, HarnessProfileLocal, []string{"read"}, skillText, budget)
	if err != nil || current == nil {
		t.Fatalf("current catalog: set %v, error %v", current, err)
	}
	ceiling := []string{"list", "read", "post"}
	requested := []string{"post", "read", "list", "post"}
	if set, err := current.prepareLoad(t.Context(), settings, registry, HarnessProfileLocal, ceiling, requested, skillText, budget-1); set != nil || !errors.Is(err, ErrHarnessToolBudget) {
		t.Fatalf("one token below the total: set %v, error %v", set, err)
	}
	next, err := current.prepareLoad(t.Context(), settings, registry, HarnessProfileLocal, ceiling, requested, skillText, budget)
	if err != nil || next == nil {
		t.Fatalf("proposed catalog: set %v, error %v", next, err)
	}
	requested[0] = "changed"
	wantNames := []string{"read", "post", "list"}
	if !slices.Equal(next.names, wantNames) || len(next.declarations) != len(wantNames) {
		t.Fatalf("proposed names %v, declarations %v", next.names, next.declarations)
	}
	for index, name := range wantNames {
		if string(next.declarations[index].Parameters) != schema {
			t.Fatalf("unexpected public declaration for %s", name)
		}
		if next.declarations[index].Name != name {
			t.Fatalf("declaration %d has name %q, expected %q", index, next.declarations[index].Name, name)
		}
	}
	if len(next.skills) != len(wantSkills) || next.skills[0] == shared || next.skills[1] == extra {
		t.Fatalf("proposal does not own its skills: %v", next.skills)
	}
	if tool, spec, ok := next.tool("post"); !ok || tool != post || spec != postSpec || tool.Tier() != HarnessToolTierWrite {
		t.Fatalf("loaded write tool resolved to %v, registration %v", tool, spec)
	}
	if !slices.Equal(current.names, []string{"read"}) || !slices.Equal(current.skills, []*HarnessToolSkill{shared}) || current.declarations != nil {
		t.Fatalf("strong names %v, skills %v, declarations %v", current.names, current.skills, current.declarations)
	}
	if _, _, ok := current.tool("post"); ok {
		t.Fatal("the current catalog already dispatches post")
	}
	shared.Name = "renamed"
	extra.Text = strings.Repeat("changed", 16)
	repeated, err := next.prepareLoad(t.Context(), settings, registry, HarnessProfileLocal, ceiling, []string{"list", "post"}, strings.Repeat("changed", 16), budget)
	if err != nil || repeated == nil || !slices.Equal(repeated.names, next.names) || repeated.coreSkill != skillText || len(repeated.skills) != len(wantSkills) {
		t.Fatalf("repeated load: set %v, error %v", repeated, err)
	}
	for index, want := range wantSkills {
		if *next.skills[index] != want || *repeated.skills[index] != want || repeated.skills[index] == next.skills[index] {
			t.Fatalf("skill %d changed or aliases another set: first %+v, repeated %+v", index, next.skills[index], repeated.skills[index])
		}
	}
}

// A test tool whose entitlement can change after the catalog is built.
type harnessToolsLoadAvailableTool struct {
	HarnessTool
	available bool
}

// Reports the tool's current entitlement for catalog selection.
func (self *harnessToolsLoadAvailableTool) Available(context.Context) bool {
	return self.available
}

// A strict load requires every name in the proposed catalog to satisfy the current tool constraints.
func TestHarnessToolsLoadRejectsIneligibleNamesAtomically(t *testing.T) {
	settings := DefaultHarnessSettings()
	read := &harnessToolsLoadAvailableTool{HarnessTool: &harnessTestTool{name: "read"}, available: true}
	feature := &harnessToolsLoadAvailableTool{HarnessTool: &harnessTestTool{name: "feature"}}
	registry := harnessTestRegistry(
		harnessTestSpec(read, true, HarnessProfileLocal),
		harnessTestSpec(feature, true, HarnessProfileLocal),
		harnessTestSpec(&harnessTestTool{name: "list"}, true, HarnessProfileLocal),
		harnessTestSpec(&harnessTestTool{name: "bash"}, true, HarnessProfileEnclave),
	)
	// The strong named selection skips even explicitly named tools whose entitlement is unavailable.
	strong, err := newHarnessToolSet(settings, registry, HarnessProfileLocal, []string{"read", "feature"}, "", 100)
	if err != nil || strong == nil || !slices.Equal(strong.names, []string{"read"}) {
		t.Fatalf("strong catalog: set %v, error %v", strong, err)
	}
	current, err := strong.prepareLoad(t.Context(), settings, registry, HarnessProfileLocal, nil, nil, "", 100)
	if err != nil || current == nil || len(current.declarations) != 1 {
		t.Fatalf("strict catalog: set %v, error %v", current, err)
	}
	tests := []struct {
		name         string
		requested    []string
		ceiling      []string
		revokeActive bool
		want         error
	}{
		{name: "unregistered", requested: []string{"list", "missing"}, want: ErrHarnessToolOutsideProfile},
		{name: "outside profile", requested: []string{"list", "bash"}, want: ErrHarnessToolOutsideProfile},
		{name: "outside ceiling", requested: []string{"list"}, ceiling: []string{"read"}, want: errHarnessToolOutsideCeiling},
		{name: "active outside ceiling", requested: []string{"list"}, ceiling: []string{"list"}, want: errHarnessToolOutsideCeiling},
		{name: "unavailable", requested: []string{"list", "feature"}, want: errHarnessToolUnavailable},
		{name: "revoked after selection", requested: []string{"list"}, revokeActive: true, want: errHarnessToolUnavailable},
	}
	for _, test := range tests {
		read.available = !test.revokeActive
		next, err := current.prepareLoad(t.Context(), settings, registry, HarnessProfileLocal, test.ceiling, test.requested, "", 100)
		if next != nil || !errors.Is(err, test.want) {
			t.Errorf("%s: expected %v, got set %v, error %v", test.name, test.want, next, err)
		}
		if !slices.Equal(current.names, []string{"read"}) {
			t.Fatalf("%s: rejected load changed current names to %v", test.name, current.names)
		}
	}
}

// A test tool exposing its raw schema slice, including nil and invalid values.
type harnessToolsLoadRawSchemaTool struct {
	*harnessTestTool
}

// Returns the exact schema for the declaration fixture.
func (self *harnessToolsLoadRawSchemaTool) Schema() []byte {
	return self.schema
}

// The exact canonical and null schema bytes determine the proposal budget and are owned by each snapshot.
func TestHarnessToolsLoadOwnsCanonicalSchemas(t *testing.T) {
	settings := DefaultHarnessSettings()
	raw := []byte(`{ "type": "object", "description": "read" }`)
	read := &harnessToolsLoadRawSchemaTool{harnessTestTool: &harnessTestTool{name: "read", schema: raw}}
	list := &harnessToolsLoadRawSchemaTool{harnessTestTool: &harnessTestTool{name: "list"}}
	registry := harnessTestRegistry(harnessTestSpec(read, true, HarnessProfileLocal), harnessTestSpec(list, true, HarnessProfileLocal))
	requested := []string{"read", "list"}
	const canonical = `{"description":"read","properties":{"background":{"type":"boolean"}},"type":"object"}`
	budget := harnessEstimateTokens(settings, len("read")+len(canonical)) + harnessEstimateTokens(settings, len("list")+len("null"))
	current := &harnessToolSet{}
	if set, err := current.prepareLoad(t.Context(), settings, registry, HarnessProfileLocal, nil, requested, "", budget-1); set != nil || !errors.Is(err, ErrHarnessToolBudget) {
		t.Fatalf("one token below the canonical budget: set %v, error %v", set, err)
	}
	next, err := current.prepareLoad(t.Context(), settings, registry, HarnessProfileLocal, nil, requested, "", budget)
	if err != nil || next == nil || len(next.declarations) != 2 {
		t.Fatalf("canonical schema proposal: set %v, error %v", next, err)
	}
	raw[1] = '#'
	if string(next.declarations[0].Parameters) != canonical || string(next.declarations[1].Parameters) != "null" {
		t.Fatalf("captured schemas %q and %q", next.declarations[0].Parameters, next.declarations[1].Parameters)
	}
	message := NewHarnessPiSystemMessage(nil, []*HarnessPiTool{&next.declarations[0], &next.declarations[1]}, 0)
	var recorded []HarnessPiTool
	if err := json.Unmarshal(message.Field("toolsAdded"), &recorded); err != nil || len(recorded) != 2 {
		t.Fatalf("encoded declarations: set %v, error %v", recorded, err)
	}
	if string(recorded[0].Parameters) != canonical || string(recorded[1].Parameters) != "null" {
		t.Fatalf("encoded schemas %q and %q", recorded[0].Parameters, recorded[1].Parameters)
	}
	repeated, err := next.prepareLoad(t.Context(), settings, registry, HarnessProfileLocal, nil, requested, "", budget)
	if err != nil || repeated == nil || len(repeated.declarations) != 2 || string(repeated.declarations[0].Parameters) != canonical {
		t.Fatalf("repeated schema proposal: set %v, error %v", repeated, err)
	}
	repeated.declarations[0].Parameters[0] = '#'
	if string(next.declarations[0].Parameters) != canonical {
		t.Fatal("repeated proposal aliases the prior schema bytes")
	}
}

// A malformed declaration or a mismatched registration name refuses the entire requested addition.
func TestHarnessToolsLoadRejectsMalformedDeclarationsAtomically(t *testing.T) {
	settings := DefaultHarnessSettings()
	read := &harnessTestTool{name: "read"}
	empty := &harnessToolsLoadRawSchemaTool{harnessTestTool: &harnessTestTool{name: "empty", schema: []byte{}}}
	duplicate := &harnessToolsLoadRawSchemaTool{harnessTestTool: &harnessTestTool{name: "duplicate", schema: []byte(`{"type":"string","type":"object"}`)}}
	mismatchedTool := harnessTestSpec(&harnessTestTool{name: "outside"}, true, HarnessProfileLocal)
	mismatchedTool.Name = "tool_key"
	mismatchedSpec := harnessTestSpec(&harnessTestTool{name: "spec_key"}, true, HarnessProfileLocal)
	registry := harnessTestRegistry(
		harnessTestSpec(read, true, HarnessProfileLocal),
		harnessTestSpec(&harnessTestTool{name: "list"}, true, HarnessProfileLocal),
		harnessTestSpec(empty, true, HarnessProfileLocal),
		harnessTestSpec(duplicate, true, HarnessProfileLocal),
		mismatchedTool, mismatchedSpec,
	)
	mismatchedSpec.Name = "outside"
	current, err := (&harnessToolSet{}).prepareLoad(t.Context(), settings, registry, HarnessProfileLocal, nil, []string{"read"}, "", 100)
	if err != nil || current == nil || len(current.declarations) != 1 {
		t.Fatalf("initial catalog: set %v, error %v", current, err)
	}
	tests := []struct {
		name string
		want error
	}{
		{name: "empty", want: ErrCanonicalJsonInvalid},
		{name: "duplicate", want: ErrCanonicalJsonInvalid},
		{name: "tool_key", want: errHarnessToolNameMismatch},
		{name: "spec_key", want: errHarnessToolNameMismatch},
	}
	for _, test := range tests {
		ceiling := []string{"read", "list", test.name}
		next, err := current.prepareLoad(t.Context(), settings, registry, HarnessProfileLocal, ceiling, []string{"list", test.name}, "", 100)
		if next != nil || !errors.Is(err, test.want) {
			t.Errorf("%s: expected %v, got set %v, error %v", test.name, test.want, next, err)
		}
		if !slices.Equal(current.names, []string{"read"}) || len(current.declarations) != 1 || current.declarations[0].Name != "read" {
			t.Fatalf("%s: rejected proposal changed current names or declarations", test.name)
		}
	}
	read.name = "outside"
	if next, err := current.prepareLoad(t.Context(), settings, registry, HarnessProfileLocal, []string{"read", "list"}, []string{"list"}, "", 100); next != nil || !errors.Is(err, errHarnessToolNameMismatch) {
		t.Fatalf("renamed active tool: set %v, error %v", next, err)
	}
}

// Malformed UTF-8 in any rendered declaration or skill refuses the proposal before JSON can replace it.
func TestHarnessToolsLoadRejectsInvalidDeclarationText(t *testing.T) {
	settings := DefaultHarnessSettings()
	const invalidName = "tool-\xff"
	const replacementName = "tool-\ufffd"
	description := &harnessToolsLoadRawSchemaTool{harnessTestTool: &harnessTestTool{name: "key", description: "\xff"}}
	skillName := harnessTestSpec(&harnessTestTool{name: "skill_name"}, true, HarnessProfileLocal)
	skillName.Skill = &HarnessToolSkill{Name: "name-\xff", Text: "body"}
	skillBody := harnessTestSpec(&harnessTestTool{name: "skill_body"}, true, HarnessProfileLocal)
	skillBody.Skill = &HarnessToolSkill{Name: "name", Text: "body-\xff"}
	valid := harnessTestSpec(&harnessTestTool{name: replacementName, description: "description-\ufffd"}, true, HarnessProfileLocal)
	valid.Skill = &HarnessToolSkill{Name: "name-\ufffd", Text: "body-\ufffd"}
	registry := harnessTestRegistry(
		harnessTestSpec(&harnessTestTool{name: "read"}, true, HarnessProfileLocal),
		harnessTestSpec(&harnessTestTool{name: "list"}, true, HarnessProfileLocal),
		harnessTestSpec(&harnessTestTool{name: invalidName}, true, HarnessProfileLocal),
		harnessTestSpec(description, true, HarnessProfileLocal),
		skillName, skillBody, valid,
	)
	strong, err := newHarnessToolSet(settings, registry, HarnessProfileLocal, []string{"read"}, "core-\xff", 100)
	if err != nil || strong == nil {
		t.Fatalf("strong catalog: set %v, error %v", strong, err)
	}
	if next, err := strong.prepareLoad(t.Context(), settings, registry, HarnessProfileLocal, nil, []string{"list"}, "core-\xff", 100); next != nil || !errors.Is(err, errHarnessToolTextInvalid) {
		t.Fatalf("invalid effective core skill: set %v, error %v", next, err)
	}
	const core = "core skill"
	current, err := strong.prepareLoad(t.Context(), settings, registry, HarnessProfileLocal, nil, nil, core, 100)
	if err != nil || current == nil || len(current.declarations) != 1 {
		t.Fatalf("initial strict catalog: set %v, error %v", current, err)
	}
	for _, name := range []string{invalidName, "key", "skill_name", "skill_body"} {
		ceiling := []string{"read", "list", name}
		next, err := current.prepareLoad(t.Context(), settings, registry, HarnessProfileLocal, ceiling, []string{"list", name}, "", 100)
		if next != nil || !errors.Is(err, errHarnessToolTextInvalid) {
			t.Errorf("addition %q: set %v, error %v", name, next, err)
		}
		if !slices.Equal(current.names, []string{"read"}) || len(current.declarations) != 1 || len(current.skills) != 0 || current.coreSkill != core {
			t.Fatalf("rejected addition %q changed the current catalog", name)
		}
	}
	next, err := current.prepareLoad(t.Context(), settings, registry, HarnessProfileLocal, []string{"read", replacementName}, []string{replacementName}, "discarded-\xff", 100)
	if err != nil || next == nil || len(next.declarations) != 2 || len(next.skills) != 1 {
		t.Fatalf("valid replacement character: set %v, error %v", next, err)
	}
	if next.declarations[1].Name != replacementName || next.declarations[1].Description != "description-\ufffd" || *next.skills[0] != *valid.Skill || next.coreSkill != core {
		t.Fatalf("valid UTF-8 changed: declaration %+v, skill %+v", next.declarations[1], next.skills[0])
	}
}

// Tool skills may share a section when their text agrees. The core, person's instructions and instruction section
// names are reserved.
func TestHarnessToolsLoadRequiresUnambiguousSkillSections(t *testing.T) {
	settings := DefaultHarnessSettings()
	const core = "core skill"
	wantSkill := HarnessToolSkill{Name: "shared", Text: "retained body"}
	read := &harnessTestTool{name: "read"}
	list := &harnessTestTool{name: "list"}
	readSpec := harnessTestSpec(read, true, HarnessProfileLocal)
	readSpec.Skill = &HarnessToolSkill{Name: wantSkill.Name, Text: wantSkill.Text}
	listSpec := harnessTestSpec(list, true, HarnessProfileLocal)
	listSpec.Skill = &HarnessToolSkill{Name: wantSkill.Name, Text: wantSkill.Text}
	conflict := harnessTestSpec(&harnessTestTool{name: "conflict"}, true, HarnessProfileLocal)
	conflict.Skill = &HarnessToolSkill{Name: wantSkill.Name, Text: "different body"}
	reservedCore := harnessTestSpec(&harnessTestTool{name: "reserved_core"}, true, HarnessProfileLocal)
	reservedCore.Skill = &HarnessToolSkill{Name: sessionHarnessSectionFirst, Text: core}
	reservedInstructions := harnessTestSpec(&harnessTestTool{name: "reserved_instructions"}, true, HarnessProfileLocal)
	reservedInstructions.Skill = &HarnessToolSkill{Name: sessionHarnessSectionLast, Text: "tool instructions"}
	// a tool's skill under the person's section would replace their standing instructions in the render (§33.7)
	reservedPerson := harnessTestSpec(&harnessTestTool{name: "reserved_person"}, true, HarnessProfileLocal)
	reservedPerson.Skill = &HarnessToolSkill{Name: harnessPersonInstructionsSection, Text: "tool's own rules"}
	registry := harnessTestRegistry(readSpec, listSpec, conflict, reservedCore, reservedInstructions, reservedPerson)
	strong, err := newHarnessToolSet(settings, registry, HarnessProfileLocal, []string{"read", "conflict"}, core, 100)
	if err != nil || strong == nil || len(strong.skills) != 1 || strong.skills[0] != readSpec.Skill {
		t.Fatalf("strong shared skill: set %v, error %v", strong, err)
	}
	if next, err := strong.prepareLoad(t.Context(), settings, registry, HarnessProfileLocal, nil, nil, core, 100); next != nil || !errors.Is(err, errHarnessToolSkillConflict) {
		t.Fatalf("same-name conflict in first capture: set %v, error %v", next, err)
	}
	current, err := (&harnessToolSet{}).prepareLoad(t.Context(), settings, registry, HarnessProfileLocal, nil, []string{"read"}, core, 100)
	if err != nil || current == nil || len(current.skills) != 1 {
		t.Fatalf("initial strict catalog: set %v, error %v", current, err)
	}
	readSpec.Skill.Text = "changed live text"
	tests := []struct {
		name string
		want error
	}{
		{name: "conflict", want: errHarnessToolSkillConflict},
		{name: "reserved_core", want: errHarnessToolSkillReserved},
		{name: "reserved_instructions", want: errHarnessToolSkillReserved},
		{name: "reserved_person", want: errHarnessToolSkillReserved},
	}
	for _, test := range tests {
		next, err := current.prepareLoad(t.Context(), settings, registry, HarnessProfileLocal, nil, []string{"list", test.name}, "", 100)
		if next != nil || !errors.Is(err, test.want) {
			t.Errorf("%s: expected %v, got set %v, error %v", test.name, test.want, next, err)
		}
		if !slices.Equal(current.names, []string{"read"}) || len(current.declarations) != 1 || current.declarations[0].Name != "read" ||
			len(current.skills) != 1 || *current.skills[0] != wantSkill || current.coreSkill != core {
			t.Fatalf("%s: rejected proposal changed the current catalog", test.name)
		}
	}
	budget := harnessToolTokens(settings, read) + harnessToolTokens(settings, list) +
		harnessEstimateTokens(settings, len(core)) + harnessEstimateTokens(settings, len(wantSkill.Text))
	next, err := current.prepareLoad(t.Context(), settings, registry, HarnessProfileLocal, nil, []string{"list"}, "", budget)
	if err != nil || next == nil || !slices.Equal(next.names, []string{"read", "list"}) || len(next.skills) != 1 || *next.skills[0] != wantSkill {
		t.Fatalf("equal bodies at the exact single-skill budget: set %v, error %v", next, err)
	}
}

// Repeated additive loads count the first search declaration even after the real description reads a new price.
func TestHarnessToolsLoadKeepsFrozenSearchPrice(t *testing.T) {
	settings := DefaultHarnessSettings()
	search := &WebSearchTool{settings: DefaultWebSearchSettings()}
	offered := &harnessToolsLoadAvailableTool{HarnessTool: search, available: true}
	list := &harnessTestTool{name: "list"}
	registry := harnessTestRegistry(harnessTestSpec(offered, true, HarnessProfileLocal), harnessTestSpec(list, true, HarnessProfileLocal))
	canonicalSchema, err := CanonicalJson(harnessJobSchema(search))
	if err != nil {
		t.Fatal(err)
	}
	description := search.Description()
	if !strings.Contains(description, webSearchUnknownPriceText) {
		t.Fatalf("initial search description %q", description)
	}
	frozenTokens := harnessEstimateTokens(settings, len(WebSearchToolName)+len(description)+len(canonicalSchema))
	ceiling := []string{WebSearchToolName, "list"}
	current, err := (&harnessToolSet{}).prepareLoad(t.Context(), settings, registry, HarnessProfileLocal, ceiling, []string{WebSearchToolName}, "", frozenTokens)
	if err != nil || current == nil || len(current.declarations) != 1 || current.declarations[0].Description != description {
		t.Fatalf("initial search proposal: set %v, error %v", current, err)
	}
	// Apply the synthetic price through the same atomic field updated by a completed search.
	search.price.Store(12_000_000)
	live := search.Description()
	liveTokens := harnessEstimateTokens(settings, len(WebSearchToolName)+len(live)+len(canonicalSchema))
	if !strings.Contains(live, "$0.012") || liveTokens >= frozenTokens {
		t.Fatalf("expected a shorter priced declaration, got %q", live)
	}
	budget := frozenTokens + harnessToolTokens(settings, list)
	requested := []string{"list", WebSearchToolName}
	if set, err := current.prepareLoad(t.Context(), settings, registry, HarnessProfileLocal, ceiling, requested, "", budget-1); set != nil || !errors.Is(err, ErrHarnessToolBudget) {
		t.Fatalf("one token below the frozen budget: set %v, error %v", set, err)
	}
	next, err := current.prepareLoad(t.Context(), settings, registry, HarnessProfileLocal, ceiling, requested, "", budget)
	if err != nil || next == nil || len(next.declarations) != 2 {
		t.Fatalf("additive search proposal: set %v, error %v", next, err)
	}
	if next.declarations[0].Description != description || string(next.declarations[0].Parameters) != string(canonicalSchema) || next.declarations[1].Name != "list" {
		t.Fatalf("additive search declarations %v", next.declarations)
	}
}

// Staging a load requires the preceding snapshot and a tool-capable weak selection, even on a repeated request.
func TestHarnessToolsLoadPatchChecksEveryProposal(t *testing.T) {
	settings := DefaultHarnessSettings()
	read := &harnessToolsLoadAvailableTool{HarnessTool: &harnessTestTool{name: "read"}, available: true}
	list := &harnessTestTool{name: "list"}
	grep := &harnessTestTool{name: "grep"}
	registry := harnessTestRegistry(harnessTestSpec(read, true, HarnessProfileLocal), harnessTestSpec(list, true, HarnessProfileLocal),
		harnessTestSpec(grep, true, HarnessProfileLocal))
	ceiling := []string{"read", "list", "grep"}
	budget := harnessToolTokens(settings, read) + harnessToolTokens(settings, list)
	selection := &InferCatalogResolution{Entry: &InferCatalogEntry{HarnessStrength: HarnessStrengthWeak, Tools: true, ToolBudget: budget}}
	live, err := newHarnessToolSet(settings, registry, HarnessProfileLocal, []string{"read"}, "", budget)
	if err != nil {
		t.Fatal(err)
	}
	if patch, err := live.prepareLoadPatch(t.Context(), settings, registry, HarnessProfileLocal, ceiling, []string{"list"}, selection, HarnessStrengthWeak); patch != nil || !errors.Is(err, errHarnessToolLoadSnapshot) {
		t.Fatalf("live declarations produced patch %v, error %v", patch, err)
	}
	current, err := live.prepareLoad(t.Context(), settings, registry, HarnessProfileLocal, ceiling, nil, "", budget)
	if err != nil {
		t.Fatal(err)
	}
	for _, denied := range []*InferCatalogResolution{
		nil, {}, {Entry: &InferCatalogEntry{Tools: true, ToolBudget: budget}},
		{Entry: &InferCatalogEntry{HarnessStrength: HarnessStrengthStrong, Tools: true, ToolBudget: budget}},
		{Entry: &InferCatalogEntry{HarnessStrength: HarnessStrengthWeak, ToolBudget: budget}},
	} {
		strength := HarnessStrengthStrong
		if denied != nil && denied.Entry != nil {
			strength = denied.Entry.HarnessStrength
		}
		if patch, err := current.prepareLoadPatch(t.Context(), settings, registry, HarnessProfileLocal, ceiling, []string{"list"}, denied, strength); patch != nil || !errors.Is(err, errHarnessToolLoadMode) {
			t.Fatalf("ineligible selection %v produced patch %v, error %v", denied, patch, err)
		}
	}
	if patch, err := current.prepareLoadPatch(t.Context(), settings, registry, HarnessProfileLocal, ceiling, []string{"list", "outside"}, selection, HarnessStrengthWeak); patch != nil || !errors.Is(err, errHarnessToolOutsideCeiling) {
		t.Fatalf("partly ineligible request produced patch %v, error %v", patch, err)
	}
	accepted, err := current.prepareLoadPatch(t.Context(), settings, registry, HarnessProfileLocal, ceiling, []string{"list"}, selection, HarnessStrengthWeak)
	if err != nil || accepted == nil || len(accepted.tools) != 1 || accepted.tools[0].Name != "list" {
		t.Fatalf("exact budget produced patch %v, error %v", accepted, err)
	}
	repeat := func() (*harnessToolLoadPatch, error) {
		return accepted.next.prepareLoadPatch(t.Context(), settings, registry, HarnessProfileLocal, ceiling, []string{"list"}, selection, HarnessStrengthWeak)
	}
	if patch, err := repeat(); err != nil || patch == nil || len(patch.tools) != 0 || len(patch.sections) != 0 {
		t.Fatalf("repeated proposal produced patch %v, error %v", patch, err)
	}
	addGrep := func() (*harnessToolLoadPatch, error) {
		return accepted.next.prepareLoadPatch(t.Context(), settings, registry, HarnessProfileLocal, ceiling, []string{"grep"}, selection, HarnessStrengthWeak)
	}
	if patch, err := addGrep(); patch != nil || !errors.Is(err, ErrHarnessToolBudget) {
		t.Fatalf("second addition past the combined budget produced patch %v, error %v", patch, err)
	}
	selection.Entry.ToolBudget += harnessToolTokens(settings, grep)
	if patch, err := addGrep(); err != nil || patch == nil || len(patch.tools) != 1 || patch.tools[0].Name != "grep" || !slices.Equal(patch.next.names, ceiling) {
		t.Fatalf("second addition at the combined budget produced patch %v, error %v", patch, err)
	}
	selection.Entry.ToolBudget = budget - 1
	if patch, err := repeat(); patch != nil || !errors.Is(err, ErrHarnessToolBudget) {
		t.Fatalf("lowered budget produced patch %v, error %v", patch, err)
	}
	selection.Entry.ToolBudget = budget
	read.available = false
	if patch, err := repeat(); patch != nil || !errors.Is(err, errHarnessToolUnavailable) {
		t.Fatalf("revoked predecessor produced patch %v, error %v", patch, err)
	}
	if !slices.Equal(current.names, []string{"read"}) || !slices.Equal(accepted.next.names, ceiling[:2]) {
		t.Fatalf("current or pending tools changed: %v, %v", current.names, accepted.next.names)
	}
}

// The new system entry adds only frozen declarations and new skill sections. Choosing the old system keeps the old view.
func TestHarnessToolsLoadPatchRendersFrozenAdditions(t *testing.T) {
	settings := DefaultHarnessSettings()
	read := harnessTestSpec(&harnessTestTool{name: "read"}, true, HarnessProfileLocal)
	list := harnessTestSpec(&harnessToolsLoadRawSchemaTool{harnessTestTool: &harnessTestTool{name: "list"}}, true, HarnessProfileLocal)
	raw := []byte(`{ "type": "object", "title": "post" }`)
	post := &harnessTestTool{name: "post", description: "original", schema: raw}
	postSpec := harnessTestSpec(post, true, HarnessProfileLocal)
	read.Skill = &HarnessToolSkill{Name: "common", Text: "shared"}
	list.Skill = read.Skill
	postSpec.Skill = &HarnessToolSkill{Name: "extra", Text: "added"}
	registry := harnessTestRegistry(read, list, postSpec)
	selection := &InferCatalogResolution{Entry: &InferCatalogEntry{HarnessStrength: HarnessStrengthWeak, Tools: true, ToolBudget: 100}}
	current, err := (&harnessToolSet{}).prepareLoad(t.Context(), settings, registry, HarnessProfileLocal, nil, []string{"read"}, "core", selection.Entry.ToolBudget)
	if err != nil {
		t.Fatal(err)
	}
	requested := []string{"post", "read", "list", "post"}
	patch, err := current.prepareLoadPatch(t.Context(), settings, registry, HarnessProfileLocal, nil, requested, selection, HarnessStrengthWeak)
	if err != nil || patch == nil || len(patch.tools) != 2 || len(patch.sections) != 1 {
		t.Fatalf("staged patch %v, error %v", patch, err)
	}
	if patch.tools[0].Name != "post" || patch.tools[1].Name != "list" || patch.sections[0].Name != "extra" {
		t.Fatalf("unexpected additions %v, sections %v", patch.tools, patch.sections)
	}
	if _, _, ok := current.tool("post"); ok {
		t.Fatal("the staged tool was already callable")
	}
	post.description = "changed"
	raw[0] = '#'
	postSpec.Skill.Text = "changed"
	system := func(id, parent string, nodeId Id, sections []*HarnessPiSection, tools []*HarnessPiTool) *SessionRenderNode {
		t.Helper()
		entry := NewHarnessPiMessageEntry(id, parent, time.UnixMilli(0), NewHarnessPiSystemMessage(sections, tools, 0))
		item, err := entry.Json()
		if err != nil {
			t.Fatal(err)
		}
		return &SessionRenderNode{NodeId: nodeId, Type: SessionNodeTypeOfPi(entry.Type()), Item: item}
	}
	initial := []*HarnessPiSection{{Name: "skill", Text: current.coreSkill}, {Name: "common", Text: "shared"}, {Name: "instructions", Text: "last"}}
	first := system("00000001", "", Id{1}, initial, []*HarnessPiTool{&current.declarations[0]})
	second := system("00000002", "00000001", Id{2}, patch.sections, patch.tools)
	patch.tools[0].Parameters[0] = '#'
	patch.sections[0].Text = "changed"
	const canonical = `{"properties":{"background":{"type":"boolean"}},"title":"post","type":"object"}`
	if string(patch.next.declarations[1].Parameters) != canonical || patch.next.skills[1].Text != "added" {
		t.Fatal("the system patch aliases the pending catalog")
	}
	renderer := sessionHarnessRenderer{}
	render := func(node *SessionRenderNode) *InferRequest {
		t.Helper()
		input, err := renderer.Context([]*SessionRenderNode{first, second}, &node.NodeId, nil)
		if err != nil {
			t.Fatal(err)
		}
		request, err := SessionRenderRequest(renderer, input)
		if err != nil {
			t.Fatal(err)
		}
		if len(request.Messages) != 1 || len(request.Messages[0].Parts) != 1 {
			t.Fatalf("unexpected system messages: %v", request.Messages)
		}
		recorded, err := SessionRequestSha256(renderer, input)
		if err != nil {
			t.Fatal(err)
		}
		if sent, err := SessionRequestSha256Of(request); err != nil || sent != recorded {
			t.Fatalf("sent hash %x, recorded hash %x, error %v", sent, recorded, err)
		}
		return request
	}
	if before := render(first); len(before.Tools) != 1 || before.Tools[0].Name != "read" || before.Messages[0].Parts[0].Text != "core\n\nshared\n\nlast" {
		t.Fatalf("previous system changed: %+v", before)
	}
	after := render(second)
	if len(after.Tools) != 3 || after.Tools[0].Name != "read" || after.Tools[1].Name != "post" || after.Tools[1].Description != "original" ||
		string(after.Tools[1].Schema) != canonical || after.Tools[2].Name != "list" || string(after.Tools[2].Schema) != "null" ||
		after.Messages[0].Parts[0].Text != "core\n\nshared\n\nadded\n\nlast" {
		t.Fatalf("rendered patch changed the proposed declarations or skills: %+v", after)
	}
}

// A loaded outward tool still goes through its original approval gate with the run's taint and private mark.
func TestHarnessToolsLoadKeepsApprovalGate(t *testing.T) {
	world := newHarnessApprovalWorld(t, nil)
	if err := world.run.Taint(t.Context(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	if err := world.run.Mark(t.Context(), HarnessMarkPrivate); err != nil {
		t.Fatal(err)
	}
	var executed bool
	outward := &harnessTestOutwardTool{harnessTestTool: &harnessTestTool{
		name: "make_alias",
		tier: HarnessToolTierOutward,
		outward: func(*HarnessCall, []byte) (*HarnessAuthorizeRequest, error) {
			return world.request(t), nil
		},
		execute: func(context.Context, string, []byte, func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
			executed = true
			return &HarnessToolResult{Text: "made", Trust: HarnessToolTrusted}, nil
		},
	}}
	registered := harnessTestSpec(outward, true, HarnessProfileLocal)
	registry := harnessTestRegistry(registered)
	current := &harnessToolSet{}
	next, err := current.prepareLoad(t.Context(), DefaultHarnessSettings(), registry, HarnessProfileLocal, nil, []string{"make_alias"}, "", 100)
	if err != nil || next == nil {
		t.Fatalf("proposed catalog: set %v, error %v", next, err)
	}
	if presentations, reserves := world.gate.counts(); presentations != 0 || reserves != 0 || executed || world.effect.count() != 0 {
		t.Fatal("preparing a tool catalog affected approvals or executed an action")
	}
	tool, spec, ok := next.tool("make_alias")
	if !ok || tool != outward || spec != registered || tool.Tier() != HarnessToolTierOutward {
		t.Fatalf("loaded outward tool resolved to %v, registration %v", tool, spec)
	}
	world.approvals.file(world.gate.approvalId)
	world.approvals.decide(world.gate.approvalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusDenied)
	call := NewHarnessCall(&HarnessCallArgs{Run: world.run, Profile: HarnessProfileLocal, ToolName: "make_alias", ToolCallId: "load-test"})
	if result, err := harnessRunToolCall(t.Context(), call, spec, tool, nil, nil); result != nil || !errors.Is(err, ErrHarnessApprovalRefused) {
		t.Fatalf("denied tool call: result %v, error %v", result, err)
	}
	if presentations, reserves := world.gate.counts(); presentations != 1 || reserves != 0 || executed || world.effect.count() != 0 {
		t.Fatalf("denial allowed a reserve or an effect: %d presentations, %d reserves, execute %v", presentations, reserves, executed)
	}
	if marks, err := world.run.Marks(); err != nil || marks != HarnessMarkPrivate || !world.run.Tainted() {
		t.Fatalf("run after loading: marks %v, taint %t, error %v", marks, world.run.Tainted(), err)
	}
}
