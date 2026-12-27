//go:build !js && !ios_extension && !sidecar_http

// Export's review sheet and its write (program_export_sheet.go) against the signed synthetic member scope and private
// native store of program_export_test.go.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The holder over the fixture's member, its one program read as program is now.
func (self *testProgramExport) exporter(t *testing.T, program *Program) *ProgramExport {
	t.Helper()
	if self.host.enrolledNetworkId() == nil {
		networkId := self.scope.NetworkId()
		self.host.stateLock.Lock()
		self.host.networkId = &networkId
		self.host.stateLock.Unlock()
	}
	return newProgramExportOver(self.host, func(ctx context.Context, id Id) (*programExportSource, error) {
		if id != program.Id {
			return nil, ErrProgramNotFound
		}
		return &programExportSource{program: program, created: testAgentxWrittenTime(), scope: self.scope}, nil
	})
}

// Neither half runs unconfirmed, and an unconfirmed export leaves its review for the confirmed one.
func TestProgramExportIsPersonsAct(t *testing.T) {
	fixture := newTestProgramExport(t, true, nil)
	program := testProgramDefinition()
	exporter := fixture.exporter(t, program)
	if sheet, err := exporter.Review(t.Context(), &ProgramExportArgs{ProgramId: program.Id}, false); sheet != nil ||
		!errors.Is(err, ErrProgramConfirmationRequired) {
		t.Fatalf("an unconfirmed review: %v, %v", sheet, err)
	}
	sheet, err := exporter.Review(t.Context(), &ProgramExportArgs{ProgramId: program.Id}, true)
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if result, err := exporter.Export(t.Context(), sheet.ReviewId, &output, false); result != nil || output.Len() != 0 ||
		!errors.Is(err, ErrProgramConfirmationRequired) {
		t.Fatalf("an unconfirmed export: %v, %v", result, err)
	}
	if _, err := exporter.Export(t.Context(), sheet.ReviewId, &output, true); err != nil || output.Len() == 0 {
		t.Fatalf("the confirmed export after an unconfirmed one: %v", err)
	}
}

// The sheet names the agents, models and each rule's removals; the file is exactly the frozen definition; and the
// review is spent at its first export.
func TestProgramExportSheetShowsWhatItWrites(t *testing.T) {
	held := []byte("synthetic credential for the sheet fixture")
	fixture := newTestProgramExport(t, true, nil)
	fixture.custody.credentials = [][]byte{held}
	program := testProgramDefinition()
	program.Name = "Weekly " + string(held)
	program.Agents[1].Spec.Instructions = "begin\n" + string(held) + "\nend " + string(held)
	exporter := fixture.exporter(t, program)
	sheet, err := exporter.Review(t.Context(), &ProgramExportArgs{ProgramId: program.Id}, true)
	if err != nil {
		t.Fatal(err)
	}
	if sheet.ReviewId == "" || sheet.ProgramId != program.Id || sheet.Kind != ProgramKindPrompt || sheet.History ||
		sheet.Name != "Weekly [removed]" || sheet.RemovedCount != 3 ||
		!slices.Equal(sheet.Removed, []ProgramExportRemoved{{Rule: SecretMatchCredential, Count: 3}}) ||
		!slices.Equal(sheet.Agents, []ProgramExportSheetAgent{{Name: "beta", Model: "model-b"}, {Name: "alpha", Model: "model-a"}}) ||
		!sheet.Expires.Equal(fixture.clock.Now().Add(fixture.host.settings.Program.ReviewTtl)) {
		t.Fatalf("the sheet: %+v", sheet)
	}
	// what the person saw is theirs to keep: changing it changes nothing written
	sheet.Agents[0].Model, sheet.Removed[0].Count = "other", 0
	// nor does a version written after the review
	program.Agents[1].Spec.Instructions = "changed after the review"
	var output bytes.Buffer
	result, err := exporter.Export(t.Context(), sheet.ReviewId, &output, true)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(output.Bytes())
	if result.ProgramId != program.Id || result.ByteCount != int64(output.Len()) || result.Sha256 != hex.EncodeToString(sum[:]) ||
		result.MediaType != AgentxMediaType || result.Path != "" {
		t.Fatalf("the result: %+v", result)
	}
	got := testReadAgentxWrittenDefinition(t, output.Bytes(), nil).definition
	if got.Name != "Weekly [removed]" || got.Agents[1].Spec.Instructions != "begin\n[removed]\nend [removed]" ||
		bytes.Contains(output.Bytes(), held) {
		t.Fatalf("the file is not what the sheet showed: %q, %q", got.Name, got.Agents[1].Spec.Instructions)
	}
	if result, err := exporter.Export(t.Context(), sheet.ReviewId, &bytes.Buffer{}, true); result != nil ||
		!errors.Is(err, ErrProgramExportReviewExpired) {
		t.Fatalf("a spent review exported again: %v, %v", result, err)
	}
	if _, err := exporter.Export(t.Context(), "an id never issued", &bytes.Buffer{}, true); !errors.Is(err, ErrProgramExportReviewExpired) {
		t.Fatalf("an unknown review: %v", err)
	}
}

// A review past ReviewTtl writes nothing and is forgotten.
func TestProgramExportSheetExpires(t *testing.T) {
	fixture := newTestProgramExport(t, true, nil)
	program := testProgramDefinition()
	exporter := fixture.exporter(t, program)
	sheet, err := exporter.Review(t.Context(), &ProgramExportArgs{ProgramId: program.Id}, true)
	if err != nil {
		t.Fatal(err)
	}
	fixture.clock.Advance(fixture.host.settings.Program.ReviewTtl)
	var output bytes.Buffer
	if result, err := exporter.Export(t.Context(), sheet.ReviewId, &output, true); result != nil || output.Len() != 0 ||
		!errors.Is(err, ErrProgramExportReviewExpired) {
		t.Fatalf("an expired review: %v, %v", result, err)
	}
}

// Where nothing reads the program's runs, asking for their history refuses rather than writing the manifest alone; an
// unknown program and a missing id refuse too.
func TestProgramExportHistoryRefusedUnread(t *testing.T) {
	fixture := newTestProgramExport(t, true, nil)
	program := testProgramDefinition()
	exporter := fixture.exporter(t, program)
	if sheet, err := exporter.Review(t.Context(), &ProgramExportArgs{ProgramId: program.Id, History: true}, true); sheet != nil ||
		!errors.Is(err, ErrProgramExportHistoryUnavailable) {
		t.Fatalf("a history review: %v, %v", sheet, err)
	}
	if _, err := exporter.Review(t.Context(), &ProgramExportArgs{ProgramId: Id{7}}, true); !errors.Is(err, ErrProgramNotFound) {
		t.Fatalf("an unknown program: %v", err)
	}
	if _, err := exporter.Review(t.Context(), &ProgramExportArgs{}, true); !errors.Is(err, ErrProgramInvalid) {
		t.Fatalf("no program: %v", err)
	}
	if len(exporter.reviews) != 0 {
		t.Fatal("a refused review was held")
	}
}

// At most reviewMaxCount reviews are open; an expired one frees its place.
func TestProgramExportOpenReviewsBounded(t *testing.T) {
	fixture := newTestProgramExport(t, true, nil)
	program := testProgramDefinition()
	exporter := fixture.exporter(t, program)
	exporter.limits.reviewMaxCount = 2
	for range 2 {
		if _, err := exporter.Review(t.Context(), &ProgramExportArgs{ProgramId: program.Id}, true); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := exporter.Review(t.Context(), &ProgramExportArgs{ProgramId: program.Id}, true); !errors.Is(err, errProgramExportUnavailable) {
		t.Fatalf("a third open review: %v", err)
	}
	fixture.clock.Advance(fixture.host.settings.Program.ReviewTtl)
	if _, err := exporter.Review(t.Context(), &ProgramExportArgs{ProgramId: program.Id}, true); err != nil || len(exporter.reviews) != 1 {
		t.Fatalf("a review after the others expired: %v, %d held", err, len(exporter.reviews))
	}
}

// ExportFile publishes the file whole at a path where none stood, leaves nothing beside it, and never replaces a file;
// a relative path is refused before the review is spent.
func TestProgramExportFilePublishesOnce(t *testing.T) {
	fixture := newTestProgramExport(t, true, nil)
	program := testProgramDefinition()
	exporter := fixture.exporter(t, program)
	directory := t.TempDir()
	path := filepath.Join(directory, "weekly.agentx")
	review := func() string {
		t.Helper()
		sheet, err := exporter.Review(t.Context(), &ProgramExportArgs{ProgramId: program.Id}, true)
		if err != nil {
			t.Fatal(err)
		}
		return sheet.ReviewId
	}
	reviewId := review()
	for _, bad := range []string{"", "weekly.agentx", directory + "/../" + filepath.Base(directory) + "/weekly.agentx", directory + "/"} {
		if _, err := exporter.ExportFile(t.Context(), reviewId, bad, true); !errors.Is(err, ErrProgramExportDestination) {
			t.Errorf("path %q: %v", bad, err)
		}
	}
	result, err := exporter.ExportFile(t.Context(), reviewId, path, true)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	sum := sha256.Sum256(data)
	if err != nil || result.Path != path || result.ByteCount != int64(len(data)) || result.Sha256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("the published file: %+v, %v", result, err)
	}
	want, err := encodeAgentxDefinition(program, testAgentxWrittenTime(), nil)
	if err != nil || !bytes.Equal(data, want) {
		t.Fatalf("the file is not the definition's archive: %v", err)
	}
	if _, err := exporter.ExportFile(t.Context(), review(), path, true); !errors.Is(err, ErrProgramExportDestination) {
		t.Fatalf("an export over an existing file: %v", err)
	}
	if again, err := os.ReadFile(path); err != nil || !bytes.Equal(again, data) {
		t.Fatal("an export replaced the file")
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 1 {
		t.Fatalf("the directory holds %d entries: %v", len(entries), err)
	}
	// a write that fails leaves no file and no temporary
	failed := filepath.Join(directory, "failed.agentx")
	failedId := review()
	fixture.clock.Advance(fixture.host.settings.Program.ReviewTtl)
	if _, err := exporter.ExportFile(t.Context(), failedId, failed, true); !errors.Is(err, ErrProgramExportReviewExpired) {
		t.Fatalf("an expired export to a file: %v", err)
	}
	entries, err = os.ReadDir(directory)
	if err != nil || len(entries) != 1 || strings.Contains(entries[0].Name(), "failed") {
		t.Fatalf("a failed export left %d entries: %v", len(entries), err)
	}
}
