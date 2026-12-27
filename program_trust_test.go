//go:build !js && !ios_extension && !sidecar_http

// Trust (DESIGN-COMPUTE §29.9; R-PROG-11, D-PROG-5; PROG-M13-10): an imported program's runs start tainted until the
// person, having read its instructions, trusts it, and only the person does.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
)

// A list over the import world's store, tagged as tagged says.
func (self *testProgramImportWorld) list(t *testing.T, tagged *bool) *ProgramList {
	t.Helper()
	list, err := NewProgramList(&ProgramListSources{
		Definitions: self.store.definitions,
		Put:         self.store.put,
		Tagged:      func() bool { return *tagged },
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

// An imported program's runs start tainted, its first outward action asking on the device and presence alone, though
// the file said trusted; after the person reads its instructions and trusts it, a new run starts clean and its first
// outward action asks as a clean run's does.
func TestProgramImportUntrustedUntilTrust(t *testing.T) {
	exported := testRunProgram(true)
	runs := newTestProgramRunWorld(t, nil, nil)
	world := newTestProgramImportWorld(t, runs.harnessTestWorld)
	sheet := world.review(t, testImportFile(t, exported, nil))
	result, err := world.importer.Import(context.Background(), sheet.ReviewId, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	// Only the synthetic signer can put the run fixture's choice back.
	runs.program = world.store.program(result.ProgramId).clone()
	if runs.program.hasReviewerChoice() {
		t.Fatal("a file or trust action changed the reviewer")
	}
	runs.program.Agents[0].Spec.Reviewer = &HarnessReviewer{On: false, Model: "auto"}
	if runs.program.Trusted {
		t.Fatal("the import carried the file's trust")
	}
	runs.router.script(harnessTextCall("Drafted."))
	first := runs.start(t, testRunInputs())
	agent := runs.idle(t, first.Agent)
	if !first.Tainted || !slices.Contains(agent.Run().TaintReasons(), RunTaintUntrustedProgram) {
		t.Fatalf("the imported program's run started %+v", first)
	}
	if evidence := runs.firstSendEvidence(t, agent); !slices.Equal(evidence, []string{"device", "presence"}) {
		t.Fatalf("an untrusted import's first send takes %v", evidence)
	}
	agent.Close()

	tagged := false
	list := world.list(t, &tagged)
	// a run started right after the answer reads what has landed
	landed := 0
	list.sources.Land = func(ctx context.Context, refs []*RecordEntryRef) error {
		landed += len(refs)
		return nil
	}
	review, err := list.TrustReview(context.Background(), result.ProgramId)
	if err != nil {
		t.Fatal(err)
	}
	if review.Trusted || review.Version == (Id{}) || review.Source != sheet.Sha256 || len(review.Agents) != 2 ||
		review.Agents[0].Name != "lead" || review.Agents[0].Instructions != exported.Agents[0].Spec.Instructions ||
		review.Agents[1].Instructions != exported.Agents[1].Spec.Instructions {
		t.Fatalf("the instructions to read: %+v", review)
	}
	trusted, err := list.Trust(context.Background(), result.ProgramId, &review.Version, true)
	if err != nil || !trusted.Trusted || !trusted.Changed || landed != 1 {
		t.Fatalf("trust: %+v with %d versions landed, %v", trusted, landed, err)
	}
	put := world.store.puts[len(world.store.puts)-1]
	if put.Source != RecordSourceApprover || !put.Confirmed || put.Replaces == nil || *put.Replaces != review.Version ||
		!put.NoPending || put.Program.Kind != ProgramKindImported {
		t.Fatalf("the trust's write: %+v", put)
	}
	runs.program = world.store.program(result.ProgramId).clone()
	if runs.program.hasReviewerChoice() {
		t.Fatal("a file or trust action changed the reviewer")
	}
	runs.program.Agents[0].Spec.Reviewer = &HarnessReviewer{On: false, Model: "auto"}
	if !runs.program.Trusted {
		t.Fatal("trust wrote no trusted version")
	}
	runs.router.script(harnessTextCall("Drafted again."))
	second := runs.start(t, testRunInputs())
	agent = runs.idle(t, second.Agent)
	if second.Tainted || agent.Run().Tainted() {
		t.Fatalf("a trusted import's new run started tainted: %v", agent.Run().TaintReasons())
	}
	if evidence := runs.firstSendEvidence(t, agent); !slices.Equal(evidence, []string{"device", "presence", "harness"}) {
		t.Fatalf("a trusted import's first send takes %v", evidence)
	}
	// trusting a trusted program writes nothing
	puts := world.store.putCount()
	if again, err := list.Trust(context.Background(), result.ProgramId, nil, true); err != nil || again.Changed || !again.Trusted ||
		world.store.putCount() != puts || landed != 1 {
		t.Fatalf("trust again: %+v, %v", again, err)
	}
}

// Trust is the person's act: unconfirmed, on a tagged sidecar, or after the program changed from the version whose
// instructions were read, nothing is written; no Harness tool imports or trusts a program; and an unknown program is
// not found.
func TestProgramTrustIsPersonsAct(t *testing.T) {
	world := newTestProgramImportWorld(t, nil)
	sheet := world.review(t, testImportFile(t, testImportProgram(), nil))
	result, err := world.importer.Import(context.Background(), sheet.ReviewId, testImportChoices(), true)
	if err != nil {
		t.Fatal(err)
	}
	tagged := false
	list := world.list(t, &tagged)
	review, err := list.TrustReview(context.Background(), result.ProgramId)
	if err != nil {
		t.Fatal(err)
	}
	puts := world.store.putCount()
	if _, err := list.Trust(context.Background(), result.ProgramId, &review.Version, false); !errors.Is(err, ErrProgramConfirmationRequired) {
		t.Fatalf("an unconfirmed trust: %v", err)
	}
	tagged = true
	if _, err := list.Trust(context.Background(), result.ProgramId, &review.Version, true); !errors.Is(err, ErrProgramTaggedSidecar) {
		t.Fatalf("a tagged sidecar's trust: %v", err)
	}
	if _, err := list.TrustReview(context.Background(), result.ProgramId); !errors.Is(err, ErrProgramTaggedSidecar) {
		t.Fatalf("a tagged sidecar's review: %v", err)
	}
	tagged = false
	if _, err := list.Trust(context.Background(), NewId(), nil, true); !errors.Is(err, ErrProgramNotFound) {
		t.Fatalf("an unknown program: %v", err)
	}
	// the program changes after its instructions were read: a new version, here a star
	if _, err := list.Favorite(context.Background(), result.ProgramId, true, true); err != nil {
		t.Fatal(err)
	}
	puts += 1
	if _, err := list.Trust(context.Background(), result.ProgramId, &review.Version, true); !errors.Is(err, ErrProgramTrustChanged) {
		t.Fatalf("a trust of a changed program: %v", err)
	}
	if world.store.putCount() != puts || world.store.program(result.ProgramId).Trusted {
		t.Fatal("a refused trust wrote a version")
	}
	if findings := testProgramToolFindings([]string{"program_import", "program_trust", "agentx_import"}); len(findings) != 3 {
		t.Fatalf("the planted import and trust tools found %v", findings)
	}
	for name := range harnessToolSpecs {
		if findings := testProgramToolFindings([]string{name}); len(findings) != 0 {
			t.Fatalf("a Harness tool acts on a program: %s", name)
		}
	}
	// what an unconfirmed review of the import itself leaves: nothing read
	if _, err := world.importer.Review(context.Background(), bytes.NewReader(nil), false); !errors.Is(err, ErrProgramConfirmationRequired) {
		t.Fatalf("an unconfirmed import review: %v", err)
	}
}
