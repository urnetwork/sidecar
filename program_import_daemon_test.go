//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The daemon's import and trust methods (program_import_daemon.go) over program_import_test.go's world: the route ur
// program import, ur program trust and a remote app take, from the control call to the written program.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// None without an Import and a List. With no harness reading a caller reads as under a harness, so each method is
// refused unconfirmed, before any file is read, and taken confirmed: the review answers the sheet, program.import
// writes the untrusted program with the person's model, program.trust.review answers its instructions and program.trust
// trusts the version read. A hook session reaches none of them.
func TestProgramImportDaemonMethodsServeTheSheet(t *testing.T) {
	if methods := NewDaemonProgramImportMethods(nil); methods != nil {
		t.Fatalf("no args built %d methods", len(methods))
	}
	world := newTestProgramImportWorld(t, nil)
	tagged := false
	list := world.list(t, &tagged)
	if methods := NewDaemonProgramImportMethods(&DaemonProgramImportArgs{List: func(ctx context.Context, call *DaemonCall, network string) (*ProgramList, error) {
		return list, nil
	}}); methods != nil {
		t.Fatalf("no import built %d methods", len(methods))
	}
	methods := map[string]*DaemonMethod{}
	for _, method := range NewDaemonProgramImportMethods(&DaemonProgramImportArgs{
		Import: func(ctx context.Context, call *DaemonCall, network string) (*ProgramImport, error) {
			return world.importer, nil
		},
		List: func(ctx context.Context, call *DaemonCall, network string) (*ProgramList, error) { return list, nil },
	}) {
		if method.Confirm {
			t.Errorf("%s is a Confirm method; the person's act is read from Confirmed under a harness", method.Name)
		}
		methods[method.Name] = method
	}
	if len(methods) != 5 {
		t.Fatalf("methods: %v", methods)
	}
	call := func(method string, params any, confirmed bool, mode string) (any, error) {
		t.Helper()
		data, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		return methods[method].Handler(t.Context(), &DaemonCall{Hello: &DaemonHello{Mode: mode}, Params: json.RawMessage(data),
			Confirmed: confirmed})
	}
	path := filepath.Join(t.TempDir(), "weekly.agentx")
	if err := os.WriteFile(path, testImportFile(t, testImportProgram(), nil), 0o600); err != nil {
		t.Fatal(err)
	}
	reviewParams := &DaemonProgramImportReviewParams{Path: path}
	if _, err := call(DaemonMethodProgramImportReview, reviewParams, false, DaemonModeControl); !errors.Is(err, ErrProgramPersonAct) {
		t.Fatalf("an unconfirmed review under a harness: %v", err)
	}
	if _, err := call(DaemonMethodProgramImportReview, reviewParams, true, DaemonModeHook); err == nil {
		t.Fatal("a hook session reviewed an import")
	}
	if _, err := call(DaemonMethodProgramImportReview, map[string]any{"path": path, "trusted": true}, true, DaemonModeControl); !errors.Is(err, ErrProgramInvalid) {
		t.Fatalf("a review with a field the method does not take: %v", err)
	}
	if world.reads != 0 {
		t.Fatalf("refused reviews read the file %d times", world.reads)
	}
	answer, err := call(DaemonMethodProgramImportReview, reviewParams, true, DaemonModeControl)
	if err != nil {
		t.Fatal(err)
	}
	sheet := answer.(*ProgramImportReview)
	importParams := &DaemonProgramImportParams{Review: sheet.ReviewId, Models: map[string]string{"checker": testImportOtherModel}}
	if _, err := call(DaemonMethodProgramImport, importParams, false, DaemonModeControl); !errors.Is(err, ErrProgramPersonAct) {
		t.Fatalf("an unconfirmed import under a harness: %v", err)
	}
	if _, err := call(DaemonMethodProgramImport, &DaemonProgramImportParams{}, true, DaemonModeControl); !errors.Is(err, ErrProgramInvalid) {
		t.Fatalf("an import naming no review: %v", err)
	}
	answer, err = call(DaemonMethodProgramImport, importParams, true, DaemonModeControl)
	if err != nil {
		t.Fatal(err)
	}
	result := answer.(*ProgramImportResult)
	if stored := world.store.program(result.ProgramId); stored == nil || stored.Trusted || stored.Agents[1].Spec.Model != testImportOtherModel {
		t.Fatalf("the program written: %+v", stored)
	}
	programParams := &DaemonProgramParams{Program: result.ProgramId.String()}
	if _, err := call(DaemonMethodProgramTrustReview, programParams, false, DaemonModeControl); !errors.Is(err, ErrProgramPersonAct) {
		t.Fatalf("an unconfirmed trust review under a harness: %v", err)
	}
	answer, err = call(DaemonMethodProgramTrustReview, programParams, true, DaemonModeControl)
	if err != nil {
		t.Fatal(err)
	}
	review := answer.(*ProgramTrustReview)
	trustParams := &DaemonProgramTrustParams{Program: result.ProgramId.String(), Version: review.Version.String()}
	if _, err := call(DaemonMethodProgramTrust, trustParams, false, DaemonModeControl); !errors.Is(err, ErrProgramPersonAct) {
		t.Fatalf("an unconfirmed trust under a harness: %v", err)
	}
	if _, err := call(DaemonMethodProgramTrust, &DaemonProgramTrustParams{Program: result.ProgramId.String(), Version: "x"}, true, DaemonModeControl); !errors.Is(err, ErrProgramInvalid) {
		t.Fatalf("a trust naming no valid version: %v", err)
	}
	if !world.store.program(result.ProgramId).Trusted {
		answer, err = call(DaemonMethodProgramTrust, trustParams, true, DaemonModeControl)
		if err != nil {
			t.Fatal(err)
		}
		if trusted := answer.(*ProgramTrustResult); !trusted.Changed || !world.store.program(result.ProgramId).Trusted {
			t.Fatalf("trust: %+v", trusted)
		}
	} else {
		t.Fatal("refused calls trusted the program")
	}
}
