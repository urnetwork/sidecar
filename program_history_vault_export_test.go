//go:build !js && !ios_extension && !sidecar_http

// Test bridge for a signed local prompt, the private editor, an actual kind-58 write, and kind-28
// release with kind-60 pieces. No production controller accepts a replacement approval source.
package sidecar

import (
	"context"
	"io"
	"testing"
)

// Attach the real reviewed source path to the synthetic member vault and sharing gate used by
// program_share_test.go. The writer owns the agent and the source chain must prove all its entries.
func ProgramHistoryShareForTest(t *testing.T, store *ProgramStore, shares *ProgramShares, agentId, runId, nodeId Id, seed func(*Program)) (*ProgramShareReview, func() int) {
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
	if err := runs.Create(t.Context(), &RunFile{RunId: runId, Harness: "native", NativeHarness: true, Tainted: true}); err != nil {
		t.Fatal(err)
	}
	cards := []*ProgramListAgent{{Name: "alpha", Program: source.Id, SidecarId: store.record.writer.sidecarId, AgentId: agentId, Retired: true}}
	controller.read = func(ctx context.Context, id Id) (*programExportSource, error) {
		version, err := store.Get(ctx, id)
		if err != nil {
			return nil, err
		}
		return &programExportSource{program: version.Program, version: version.EntryId, created: testAgentxWrittenTime(), scope: fixture.scope}, nil
	}
	receipts := 0
	controller.history = func(ctx context.Context, review *programExportReview) (*programHistorySet, error) {
		projection, err := store.projectHistory(ctx, review, vault, runs, cards, controller.project)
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
