//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// The snapshot has no writer. A preview never asks it to persist a version.
type importControlStore struct {
	current *ProgramVersion
	advance bool
}

func (self *importControlStore) DefinitionSnapshot(ctx context.Context) (*ProgramDefinitionSnapshot, error) {
	if self.current == nil {
		return nil, ErrProgramImportChanged
	}
	version := *self.current
	if self.advance {
		self.current.EntryId = NewId()
	}
	return &ProgramDefinitionSnapshot{Versions: []*ProgramVersion{&version}}, nil
}

func (self *importControlStore) saveNewImport(context.Context, *ProgramImportProgress) error {
	return ErrProgramImportChanged
}

func (self *importControlStore) replaceImport(context.Context, *ProgramVersion, *ProgramImportProgress) error {
	return ErrProgramImportChanged
}

func testImportControls(t *testing.T) (*ProgramSettings, *importRunnerFixture, *importControlStore) {
	t.Helper()
	p, settings := testProgramImportDefinition(t)
	host := &importRunnerFixture{importFixture: testImportFixture(t)}
	store := &importControlStore{current: &ProgramVersion{Program: p, EntryId: NewId(), Source: RecordSourceApprover}}
	settings.ImportHost = host
	settings.importStore = store
	return settings, host, store
}

func TestProgramPackCopyReview(t *testing.T) {
	settings, host, store := testImportControls(t)
	ref := store.current.Program.Import.clone()
	req := &ProgramPackRequest{Copy: ref, Input: ref.Name, Options: ProgramImportOptions{Name: "review-copy", Harness: "codex", IdleStop: 42, BudgetMonth: 1_000_000_000}}
	review, err := settings.DetectPack(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	fields := review.Reference.Fields
	if review.Reference.Name != req.Options.Name || fields.Featured != nil || fields.Commit != ref.Fields.Commit ||
		!slices.Equal(fields.TreeSha256, ref.Fields.TreeSha256) || fields.IdleStop != 42 || fields.BudgetMonth != 1_000_000_000 ||
		!slices.Contains(fields.Off, "setup") || !slices.Contains(fields.Off, "plugin/hooks/hooks.json") ||
		!slices.Contains(fields.On, "plugin/skills/one/SKILL.md") || !slices.Contains(ref.Fields.On, "setup") ||
		review.Reference.Enclave != "" || review.Reference.Snapshot != "" || review.Offer == nil || len(host.broker) != 0 ||
		!strings.Contains(review.Notices[len(review.Notices)-1], "separate link import") {
		t.Fatal("the new review inherited an effect or lost the source")
	}
	if _, err := settings.GetPack(t.Context(), review.Reference, review.Offer, false); !errors.Is(err, ErrProgramConfirmationRequired) {
		t.Fatal("reused the initial approval")
	}
	req.Options.Items = map[string]bool{"plugin/hooks/hooks.json": true}
	review, err = settings.DetectPack(t.Context(), req)
	if err != nil || !slices.Contains(review.Reference.Fields.On, "plugin/hooks/hooks.json") {
		t.Fatal("lost an explicit choice", err)
	}
	for _, name := range []string{"", ref.Name, "superpowers"} {
		req.Options.Name = name
		if _, err := settings.DetectPack(t.Context(), req); err == nil {
			t.Fatal("accepted a missing or reserved name")
		}
	}
	req.Options.Name = "review-copy"
	store.advance = true
	if _, err := settings.DetectPack(t.Context(), req); err == nil {
		t.Fatal("the version changed during review")
	}
	store.advance = false
	ref.Snapshot = strings.Repeat("5", 64)
	if _, err := settings.DetectPack(t.Context(), req); err == nil || len(host.broker) != 0 {
		t.Fatal("stale source reached a review or approval")
	}
}

func TestProgramPackCopyLimits(t *testing.T) {
	prior := &ProgramPackReview{
		Reference: &ProgramImportReference{Fields: &protocol.ImportFields{Featured: &protocol.FeaturedRef{}}},
		Items: []ProgramImportItem{
			{Path: "chosen", Kind: "skill", Enabled: true},
			{Path: "withheld", Kind: "skill"},
			{Path: "blocked", Kind: "hook", Blocked: true},
			{Path: "command", Kind: "commands", Enabled: true},
		},
	}
	on, err := packCopyItems(prior, nil)
	if err != nil || !on["chosen"] || on["command"] || on["withheld"] {
		t.Fatal("expected reviewed skills only")
	}
	for _, key := range []string{"blocked", "withheld", "missing"} {
		if _, err := packCopyItems(prior, map[string]bool{key: true}); err == nil {
			t.Fatal("accepted unreviewed content", key)
		}
	}
}
