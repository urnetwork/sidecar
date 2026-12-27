//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The daemon's export methods (program_export_daemon.go) over the signed synthetic member of program_export_test.go:
// the route ur program export and a remote app take, from the control call to the published file.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// None without an Export. With no harness reading a caller reads as under a harness, so each half is refused
// unconfirmed and taken confirmed; the review answers the sheet, and program.export writes exactly it to the path.
func TestProgramExportDaemonMethodsServeTheSheet(t *testing.T) {
	if methods := NewDaemonProgramExportMethods(nil); methods != nil {
		t.Fatalf("no args built %d methods", len(methods))
	}
	if methods := NewDaemonProgramExportMethods(&DaemonProgramExportArgs{}); methods != nil {
		t.Fatalf("no export built %d methods", len(methods))
	}
	fixture := newTestProgramExport(t, true, nil)
	program := testProgramDefinition()
	exporter := fixture.exporter(t, program)
	methods := map[string]*DaemonMethod{}
	for _, method := range NewDaemonProgramExportMethods(&DaemonProgramExportArgs{
		Export: func(ctx context.Context, call *DaemonCall, network string) (*ProgramExport, error) {
			return exporter, nil
		},
	}) {
		if method.Confirm {
			t.Errorf("%s is a Confirm method; the person's act is read from Confirmed under a harness", method.Name)
		}
		methods[method.Name] = method
	}
	call := func(method string, params any, confirmed bool) (any, error) {
		t.Helper()
		data, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		return methods[method].Handler(t.Context(), &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl},
			Params: json.RawMessage(data), Confirmed: confirmed})
	}
	reviewParams := &DaemonProgramExportReviewParams{Program: program.Id.String()}
	if _, err := call(DaemonMethodProgramExportReview, reviewParams, false); !errors.Is(err, ErrProgramPersonAct) {
		t.Fatalf("an unconfirmed review under a harness: %v", err)
	}
	if _, err := call(DaemonMethodProgramExportReview, map[string]any{"program": program.Id.String(), "goal": "x"}, true); !errors.Is(err, ErrProgramInvalid) {
		t.Fatalf("a review with a field the method does not take: %v", err)
	}
	if _, err := call(DaemonMethodProgramExportReview, &DaemonProgramExportReviewParams{Program: program.Id.String(), History: true}, true); !errors.Is(err, ErrProgramExportHistoryUnavailable) {
		t.Fatalf("a history review: %v", err)
	}
	answer, err := call(DaemonMethodProgramExportReview, reviewParams, true)
	if err != nil {
		t.Fatal(err)
	}
	sheet := answer.(*ProgramExportReview)
	if sheet.ReviewId == "" || len(sheet.Agents) != 2 {
		t.Fatalf("the sheet: %+v", sheet)
	}
	path := filepath.Join(t.TempDir(), "weekly.agentx")
	exportParams := &DaemonProgramExportParams{Review: sheet.ReviewId, Path: path}
	if _, err := call(DaemonMethodProgramExport, exportParams, false); !errors.Is(err, ErrProgramPersonAct) {
		t.Fatalf("an unconfirmed export under a harness: %v", err)
	}
	if _, err := call(DaemonMethodProgramExport, &DaemonProgramExportParams{Path: path}, true); !errors.Is(err, ErrProgramInvalid) {
		t.Fatalf("an export naming no review: %v", err)
	}
	answer, err = call(DaemonMethodProgramExport, exportParams, true)
	if err != nil {
		t.Fatal(err)
	}
	result := answer.(*ProgramExportResult)
	archive, err := os.ReadFile(path)
	if err != nil || result.Path != path || result.ByteCount != int64(len(archive)) {
		t.Fatalf("the published file: %+v, %v", result, err)
	}
	if got := testReadAgentxWrittenDefinition(t, archive, nil).definition; got.Id != program.Id || got.Entry != program.Entry {
		t.Fatal("the file holds another program")
	}
	if _, err := call(DaemonMethodProgramExport, exportParams, true); !errors.Is(err, ErrProgramExportDestination) {
		t.Fatalf("the same export again: %v", err)
	}
}
