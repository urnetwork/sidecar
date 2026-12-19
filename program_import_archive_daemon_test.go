//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The existing daemon file-review method must preserve the stricter
// personal pack boundary, even for a confirmed control call.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// An ordinary file's tty exception never permits a harness to read a pack.
func TestProgramImportReferenceDaemonAuthority(t *testing.T) {
	world, host, _, data := testProgramImportRecipient(t)
	path := filepath.Join(t.TempDir(), "reference.agentx")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	params, err := json.Marshal(&DaemonProgramImportReviewParams{Path: path, Network: "recipient"})
	if err != nil {
		t.Fatal(err)
	}
	call := &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl}, Params: params, Confirmed: true}
	underHarness := true
	args := &DaemonProgramImportArgs{
		Import: func(ctx context.Context, call *DaemonCall, network string) (*ProgramImport, error) {
			if network != "recipient" {
				return nil, ErrProgramVaultUnavailable
			}
			return world.importer, nil
		},
		List: func(context.Context, *DaemonCall, string) (*ProgramList, error) {
			return nil, ErrProgramVaultUnavailable
		},
		HarnessAncestor: func(context.Context, *DaemonCall) bool { return underHarness },
	}
	review := func() (any, error) {
		t.Helper()
		for _, method := range NewDaemonProgramImportMethods(args) {
			if method.Name == DaemonMethodProgramImportReview {
				return method.Handler(t.Context(), call)
			}
		}
		t.Fatal("missing review method")
		return nil, nil
	}
	if _, err := review(); !errors.Is(err, ErrProgramPersonAct) || len(host.requests) != 0 {
		t.Fatal("confirmed harness reached a pack", err)
	}
	underHarness = false
	call.Confirmed = false
	value, err := review()
	sheet, ok := value.(*ProgramImportReview)
	if err != nil || !ok || sheet == nil || sheet.ReviewId != "" || sheet.ProgramPackReview == nil ||
		sheet.Offer == nil || sheet.Reference == nil || len(host.requests) == 0 || len(host.broker) != 0 || len(host.saved) != 0 {
		t.Fatal("missing read-only recipient review", err)
	}
	args.HarnessAncestor = nil
	call.Confirmed = true
	before := len(host.requests)
	if _, err := review(); !errors.Is(err, ErrProgramPersonAct) || len(host.requests) != before {
		t.Fatal("unknown ancestry reached a pack", err)
	}
}
