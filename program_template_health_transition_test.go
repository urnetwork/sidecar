//go:build !ios_extension && !sidecar_http

// Exercise both sources on the exact sealed body, including the old
// reader projection and the independent definition and execution digest.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Simulate a verified opener's two adjacent entries. This builder supplies
// no historical authorization and cannot itself admit an observation.
func testTemplateHealthEntries(t *testing.T) (*programHistoryEntry, *programHistoryEntry) {
	t.Helper()
	return testTemplateObservedEntries(t, nil)
}

// Reviewer choices remain part of the signed predecessor, including
// an explicit decision to turn review off.
func testTemplateObservedEntries(t *testing.T, reviewer *HarnessReviewer) (*programHistoryEntry, *programHistoryEntry) {
	t.Helper()
	version, health := testTemplateHealthVersion(t)
	if reviewer != nil {
		program := version.Program
		program.Agents[0].Spec.Reviewer = reviewer
		program.Template.Selection.Original = program.templateOrigin()
		if !program.matchesTemplateRelease(releaseTemplate(program.Template.Id)) {
			t.Fatal("personal reviewer changed release")
		}
	}
	vault, runner := NewId(), NewId()
	prior := &programHistoryEntry{ref: RecordContentRef{LogId: vault, EntryId: version.EntryId, Commitment: sha256.Sum256([]byte("parent"))},
		version: version, source: RecordSourceApprover, writer: NewId(), seq: 1}
	health.Observed = &templateHealthOrigin{ScheduleId: version.Program.Template.Selection.ScheduleId, ActivationId: NewId(),
		ApprovalId: NewId(), ClaimId: NewId(), RunId: NewId(), Heads: []templateHealthHead{{WriterId: runner, Sequence: 3, Leaf: ProgramSha256{1}}}}
	body, err := programBodyOf(version.Program, &version.EntryId, DefaultProgramSettings())
	if err != nil {
		t.Fatal(err)
	}
	body.TemplateHealthJson, err = health.encode(version.Program.Template, DefaultProgramSettings().TemplateMaxByteCount)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := proto.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	entryId := NewId()
	entry := &RecordReadEntry{LogId: vault, EntryId: entryId, Body: raw, State: RecordEntryLive, Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
		EntryId: entryId.Bytes(), LogId: vault.Bytes(), Kind: uint32(RecordKindProgram), WriterSidecarId: runner.Bytes(),
		Seq: 4, Source: uint32(RecordSourceObserved), BodyCommitment: bytes.Repeat([]byte{4}, sha256.Size),
		Content: []*protocol.ContentRef{{RepoId: vault.Bytes(), ObjectId: version.EntryId.Bytes(), Commitment: bytes.Clone(prior.ref.Commitment[:])}},
	}}}
	store := &ProgramStore{settings: *DefaultProgramSettings()}
	next := store.programHistoryEntry(entry, false)
	if next == nil || next.version == nil || next.version.health == nil {
		t.Fatal("could not recover observed health")
	}
	return prior, next
}

// A mark is separate from an unrelated Favorite edit. An untouched
// Favorite-only version keeps the exact health. No copy changes the
// signed program manifest or exposes field 21 as an archive definition.
func TestProgramTemplateVaultTransitions(t *testing.T) {
	settings := DefaultProgramSettings()
	prior, next := testTemplateHealthEntries(t)
	if err := next.healthTransition(prior, settings); err != nil {
		t.Fatal(err)
	}
	if !prior.version.sameHealthDefinition(next.version, settings) {
		t.Fatal("health changed the definition")
	}
	before, err := ProgramManifestSha256(prior.version.Program)
	if err != nil {
		t.Fatal(err)
	}
	after, err := ProgramManifestSha256(next.version.Program)
	if err != nil || after != before {
		t.Fatal("health changed the execution digest", err)
	}
	body, err := programBodyOf(next.version.Program, nil, settings)
	if err != nil || len(body.GetTemplateHealthJson()) != 0 {
		t.Fatal("private state entered a portable definition")
	}
	version := next.version
	raw, err := version.health.encode(version.Program.Template, settings.TemplateMaxByteCount)
	if err != nil {
		t.Fatal(err)
	}
	favorite := version.Program.clone()
	favorite.Favorite = !favorite.Favorite
	carried, err := version.carryHealth(favorite, false, settings.TemplateMaxByteCount)
	if err != nil || !bytes.Equal(raw, carried) {
		t.Fatal("lost health in a favorite edit", err)
	}
	rule := version.health.Rules[0]
	request := &ProgramTemplateCheckRequest{ProgramId: version.Program.Id, EntryId: version.EntryId, Rule: rule.Rule, FindingId: &rule.Findings[0].Id}
	marked, err := request.change(version, version.health, false, true, settings.TemplateMaxByteCount)
	if err != nil {
		t.Fatal(err)
	}
	following := &programHistoryEntry{version: &ProgramVersion{Program: version.Program, EntryId: NewId(), Replaces: &version.EntryId, health: marked},
		replaces: &version.EntryId, source: RecordSourceApprover, ref: RecordContentRef{LogId: next.ref.LogId},
		content: &protocol.ContentRef{RepoId: next.ref.LogId.Bytes(), ObjectId: version.EntryId.Bytes(), Commitment: next.ref.Commitment[:]}}
	if err := following.healthTransition(next, settings); err != nil {
		t.Fatal(err)
	}
	following.source = RecordSourceObserved
	if following.healthTransition(next, settings) == nil {
		t.Fatal("runner marked a finding")
	}
	following.source = RecordSourceApprover
	following.version.Program = favorite
	if following.healthTransition(next, settings) == nil {
		t.Fatal("bundled a mark with another edit")
	}
	following.version.health = nil
	if following.healthTransition(next, settings) == nil {
		t.Fatal("cleared health on ordinary edit")
	}
	following.version.health = version.health
	if err := following.healthTransition(next, settings); err != nil {
		t.Fatal("unchanged favorite history", err)
	}
}

// The historical reader has no authority to recover a count from an
// unproved predecessor or unverified claim, even on otherwise valid bytes.
func TestProgramTemplateVaultTampering(t *testing.T) {
	settings := DefaultProgramSettings()
	for name, change := range map[string]func(*programHistoryEntry){
		"favorite":          func(entry *programHistoryEntry) { entry.version.Program.Favorite = !entry.version.Program.Favorite },
		"trust":             func(entry *programHistoryEntry) { entry.version.Program.Trusted = !entry.version.Program.Trusted },
		"name":              func(entry *programHistoryEntry) { entry.version.Program.Name += " changed" },
		"parent commitment": func(entry *programHistoryEntry) { entry.content.Commitment[0] ^= 1 },
		"vault":             func(entry *programHistoryEntry) { entry.ref.LogId = NewId() },
		"parent id":         func(entry *programHistoryEntry) { entry.content.ObjectId = NewId().Bytes() },
		"missing ref":       func(entry *programHistoryEntry) { entry.content = nil },
		"missing claim":     func(entry *programHistoryEntry) { entry.version.health.Observed = nil },
		"wrong authority":   func(entry *programHistoryEntry) { entry.source = RecordSourceApprover },
		"forged finding":    func(entry *programHistoryEntry) { entry.version.health.Rules[0].Findings[0].NotUseful = true },
	} {
		prior, next := testTemplateHealthEntries(t)
		change(next)
		if next.healthTransition(prior, settings) == nil {
			t.Errorf("accepted %s", name)
		}
	}
	prior, next := testTemplateHealthEntries(t)
	history := programHistory{entries: map[Id]*programHistoryEntry{prior.ref.EntryId: prior, next.ref.EntryId: next}}
	history.verifyHealth(&recordReadLog{complete: true}, nil, RecordAuthUnavailable{}, settings)
	if !history.unavailable[prior.version.Program.Id] || history.currentHealthVersion(next) || history.currentHealthVersion(prior) {
		t.Fatal("missing historical authority allowed a fallback or another edit")
	}
	if entry, err := (&ProgramScheduler{}).observeTemplateChecks(t.Context(), nil, nil); entry != (Id{}) || err == nil {
		t.Fatal("opened an unproved scheduler")
	}
	if (&ProgramStore{}).replaceTemplateHealth(t.Context(), nil, false, nil) == nil {
		t.Fatal("opened an unproved person")
	}
}

// A recomputed manifest hash identifies bytes, not a signed replacement
// rule. It cannot clear findings by claiming a higher release number.
func TestProgramTemplateVaultUpgrade(t *testing.T) {
	_, entry := testTemplateHealthEntries(t)
	version := entry.version
	edit := version.Program.clone()
	edit.Template.Selection.Update = true
	edit.Template.Version += ".1"
	edit.Template.Checks[0].Seconds++
	edit.Template.Selection.Original = edit.templateOrigin()
	if !edit.matchesTemplateOrigin() || !templateNewer(edit.Template.Version, version.Program.Template.Version) {
		t.Fatal("invalid upgrade fixture")
	}
	for _, replay := range []bool{false, true} {
		if _, err := version.carryHealth(edit, replay, DefaultProgramSettings().TemplateMaxByteCount); err == nil {
			t.Fatal("accepted a self-authored replacement rule")
		}
	}
}

// Even a truncated personal edit references its sealed private parent.
// The reader cannot substitute that parent for the unreadable edit.
func TestProgramTemplateVaultBrokenLink(t *testing.T) {
	prior, entry := testTemplateHealthEntries(t)
	history := programHistory{entries: map[Id]*programHistoryEntry{entry.ref.EntryId: entry, prior.ref.EntryId: prior}}
	broken := &RecordReadEntry{Body: []byte{255}, Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
		Source:  uint32(RecordSourceApprover),
		Content: []*protocol.ContentRef{{RepoId: entry.ref.LogId.Bytes(), ObjectId: entry.ref.EntryId.Bytes(), Commitment: bytes.Clone(entry.ref.Commitment[:])}},
	}}}
	history.blockUnknownHealth(broken)
	if !history.unavailable[entry.version.Program.Id] {
		t.Fatal("unreadable health edit exposed its predecessor")
	}
}

// An observed update can carry a setting previously selected by the
// owner. It cannot create, forget or change that choice. Only the
// complete activation history admits an observation to a real run.
func TestProgramTemplateVaultReviewer(t *testing.T) {
	settings := DefaultProgramSettings()
	prior, next := testTemplateObservedEntries(t, &HarnessReviewer{Model: "auto", On: false})
	if err := next.healthTransition(prior, settings); err != nil {
		t.Fatal(err)
	}
	if !next.version.Program.hasReviewerChoice() {
		t.Fatal("omitted personal choice")
	}
	next.version.Program.Agents[0].Spec.Reviewer = nil
	if err := next.healthTransition(prior, settings); err == nil {
		t.Fatal("runner erased the choice")
	}
	next.version.Program.Agents[0].Spec.Reviewer = &HarnessReviewer{Model: "auto", On: true}
	if err := next.healthTransition(prior, settings); err == nil {
		t.Fatal("runner changed the choice")
	}
	prior, next = testTemplateHealthEntries(t)
	next.version.Program.Agents[0].Spec.Reviewer = &HarnessReviewer{Model: "auto", On: false}
	if err := next.healthTransition(prior, settings); err == nil {
		t.Fatal("runner suppressed review")
	}
}
