//go:build !js && !ios_extension && !sidecar_http

// Test bridge for a signed local prompt, the private editor, an actual kind-58 write, and kind-28
// release with kind-60 pieces. No production controller accepts a replacement approval source.
package sidecar

import (
	"context"
	"errors"
	"io"
	"testing"
)

// How many runs of the program at programId its history export finds on store's own device, which holds no run's file.
func ProgramHistoryRunsForTest(t *testing.T, store *ProgramStore, programId Id) (int, error) {
	t.Helper()
	vault, err := store.readableVaultScope()
	if err != nil {
		t.Fatal(err)
	}
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	found, err := store.historyRuns(t.Context(), vault.vaultId, runs, &Program{Id: programId}, DefaultProgramSettings().EntryMaxCount)
	return len(found), err
}

// Whether a look at store's vault that reads nothing itself finds it read whole.
func ProgramVaultViewedWholeForTest(t *testing.T, store *ProgramStore) bool {
	t.Helper()
	vault, err := store.readableVaultScope()
	if err != nil {
		t.Fatal(err)
	}
	isWhole := false
	if err := store.record.Reader().viewSynced(t.Context(), vault.vaultId, nil, func(log *recordReadLog) {
		isWhole = log != nil && log.complete
	}); err != nil {
		t.Fatal(err)
	}
	return isWhole
}

// Attach the real reviewed source path to the synthetic member vault and sharing gate used by
// program_share_test.go. The writer owns the agent and the source chain must prove all its entries.
func ProgramHistoryShareForTest(t *testing.T, store *ProgramStore, shares *ProgramShares, runId, nodeId Id, seed func(*Program)) (*ProgramShareReview, func() int) {
	t.Helper()
	world := newTestProgramEditor(t)
	fixture, controller := world.fixture, world.controller
	source := world.versions[world.args.ProgramId].program
	seed(source)
	vault, err := store.readableVaultScope()
	if err != nil {
		t.Fatal(err)
	}
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	if err := runs.Create(t.Context(), &RunFile{RunId: runId, Harness: "native", NativeHarness: true, Program: &source.Id, AgentName: "alpha", Tainted: true}); err != nil {
		t.Fatal(err)
	}
	// another program's export finds none of the run, and a run whose file and marks are gone refuses its program's
	if found, err := store.historyRuns(t.Context(), vault.vaultId, runs, &Program{Id: NewId()}, 8); err != nil || len(found) != 0 {
		t.Fatalf("another program's runs: %d %v", len(found), err)
	}
	_, swept, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	if _, err := store.historyRuns(t.Context(), vault.vaultId, swept, source, 8); !errors.Is(err, errProgramExportUnavailable) {
		t.Fatalf("a run without its file: %v", err)
	}
	if found, err := store.historyRuns(t.Context(), vault.vaultId, swept, &Program{Id: NewId()}, 8); err != nil || len(found) != 0 {
		t.Fatalf("another program's run without its file: %d %v", len(found), err)
	}
	controller.read = func(ctx context.Context, id Id) (*programExportSource, error) {
		version, err := store.Get(ctx, id)
		if err != nil {
			return nil, err
		}
		return &programExportSource{program: version.Program, version: version.EntryId, created: testAgentxWrittenTime(), scope: fixture.scope}, nil
	}
	receipts := 0
	controller.history = func(ctx context.Context, review *programExportReview) (*programHistorySet, error) {
		projection, err := store.projectHistory(ctx, review, vault, runs, controller.project)
		if err != nil {
			return nil, err
		}
		disclose := projection.disclose
		projection.disclose = func(ctx context.Context, run Id, ids []Id) error {
			if run != runId || len(ids) != 1 {
				return errProgramExportUnavailable
			}
			if err := disclose(ctx, run, ids); err != nil {
				return err
			}
			receipts++
			return nil
		}
		return projection, nil
	}
	controller.saveEditor = func(ctx context.Context, program *Program, selected map[string]string) (Id, error) {
		ref, err := store.Put(ctx, &ProgramPutArgs{Program: program, Confirmed: true, Source: RecordSourceApprover, NoPending: true})
		if err != nil {
			return Id{}, err
		}
		return ref.EntryId, store.record.Land(ctx, []*RecordEntryRef{ref})
	}
	world.citation = programHistoryId(runId, nodeId)
	preview := world.proposal(t)
	if _, err := store.Get(t.Context(), preview.ProgramId); err == nil {
		t.Fatal("unaccepted definition in the vault")
	}
	accepted := world.decide(t, preview, "accept", nil)
	if !accepted.Accepted || !accepted.Untrusted || receipts != 0 {
		t.Fatal("proposal lost its source taint or disclosed history")
	}
	shares.reviewed = func(ctx context.Context, args *ProgramShareArgs) (*ProgramShareSource, error) {
		read, err := controller.read(ctx, args.ProgramId)
		if err != nil {
			return nil, err
		}
		review, sheet, err := fixture.host.reviewProgramExportDefinition(ctx, read.scope, read.program, read.created, controller.limits)
		if err != nil {
			return nil, err
		}
		choices := &ProgramExportArgs{ProgramId: args.ProgramId, Proposal: args.Proposal, History: args.History, Citations: args.Citations, Binary: args.Binary}
		if err := controller.reviewArchive(ctx, choices, read, review, sheet); err != nil {
			return nil, err
		}
		return &ProgramShareSource{Program: review.definition, Removed: sheet.removedByRule, archive: review.archive, Host: "programs-xzc4wjqf", Zone: "net.example",
			Write: func(ctx context.Context, out io.Writer) error {
				return fixture.host.withProgramAgentxStaging(ctx, func(ctx context.Context, stage *agentxStaging, settings *ProgramSettings) error {
					return review.writeFrozen(ctx, review.scope, stage, out)
				})
			}}, nil
	}
	args := &ProgramShareArgs{ProgramId: accepted.ProgramId, Proposal: accepted.Proposal, History: true, Citations: []string{world.citation}}
	sheet, err := shares.Review(t.Context(), args, true)
	if err != nil {
		t.Fatal(err)
	}
	return sheet, func() int { return receipts }
}
