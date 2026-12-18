// FS-150 on the in-process exchange. Each case runs the same rules as on
// server's exchange, including its clean twin and interleaving seeds.
package fault

import (
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/sidecartest"
)

// Exercise the device and service readers before and after each refusal.
func TestFs150(t *testing.T) {
	RunRow(t, "FS-150", "", nil)
}

// The written gate builds both schedules without running them. The invariant
// itself requires a completed reader step and the original observations.
func TestFs150ReaderStateIsCheckedOnBothSchedules(t *testing.T) {
	catalog := DefaultCatalog()
	written := GateWritten(t.Context(), catalog.Case("FS-150", ""), Lookup, nil)
	if written.Outcome != GateOutcomePass {
		t.Fatal(written.Reason)
	}
	state := &fs150ReaderState{}
	if err := state.check(t.Context(), nil); err == nil {
		t.Fatal("a schedule with no reader observations passed")
	}
	if err := state.verifyReaders(sidecartest.DefaultClockStart(), false); err != nil {
		t.Fatal(err)
	}
	if err := state.check(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	original := state.original
	state.original = original[1:]
	if err := state.check(t.Context(), nil); err == nil {
		t.Fatal("an incomplete set of observations passed")
	}
	state.original = original
	state.pin = nil
	if err := state.check(t.Context(), nil); err == nil {
		t.Fatal("a missing authorization pin passed")
	}
}

// Invalid proofs leave both gates closed and permit a retry.
func TestFs150Hello(t *testing.T) {
	RunRow(t, "FS-150", "hello", nil)
}

// An edge charges only on a token with both signatures.
func TestFs150Tokens(t *testing.T) {
	RunRow(t, "FS-150", "tokens", nil)
}

// Signature evidence without the listener's MAC grants no admission.
func TestFs150AdmissionTicket(t *testing.T) {
	RunRegisteredClause(t, "FS-150", "admission ticket", nil)
}

// No refused statement can change the tip.
func TestFs150ConfigStatements(t *testing.T) {
	RunRegisteredClause(t, "FS-150", "config statements", nil)
}

// An independent reader refuses even when the sequencer skipped its check.
func TestFs150ConfigStatementsSequenced(t *testing.T) {
	RunRegisteredClause(t, "FS-150", "config statements sequenced", nil)
}

// Each sweep must keep both tiers and the consuming services' own checks.
// The server holds its test declarations to their tags in gate_sweep_test.go.
func TestGateFs150NamesTheDispatchersAndReaders(t *testing.T) {
	catalog := DefaultCatalog()
	data, err := GateFile(catalog)
	if err != nil {
		t.Fatal(err)
	}
	file := parseGateFileForTest(t, data)
	rows := []*GateRow{}
	for _, test := range []struct {
		gate   string
		name   string
		checks []string
	}{
		{gate: "M1", name: "hello", checks: []string{
			"TestSessionProofTwoSessionsJoinedInTheMiddleNeverPass", "TestSessionProofReplayedOnAnotherSessionIsRefused",
		}},
		{gate: "M1", name: "tokens", checks: []string{
			"TestTokenPairNeedsBothSignatures", "TestServiceTokenVerifierTakesOnlyServiceKeys", "TestRevocationObjectRefusals",
		}},
		{gate: "M2", checks: []string{
			"TestFs150AdmissionTicket", "TestFs150AdmissionTicketOnT3",
			"TestFs150ConfigStatements", "TestFs150ConfigStatementsOnT3", "TestFs150ConfigStatementsSequenced",
			"TestGkmReaderKeyRefusedUnlessTheUploadersOwn", "TestPushRefusesAForeignSignatureBeforeAnyRead",
			"TestFs102CommunityForged", "TestSocketTicketMacIsWhatAdmits", "TestHygieneCurveUsesAreListed",
			"TestMailReceiverCountsOlderSenderSessions", "TestTlsFrontCountsOlderVisitorSessions",
		}},
	} {
		row := gateFileRow(file, test.gate, "FS-150", test.name)
		if row == nil {
			t.Fatalf("%s lacks FS-150 %q", test.gate, test.name)
		}
		rows = append(rows, row)
		names := []string{}
		for _, entry := range row.Tests {
			names = append(names, entry.Names...)
		}
		testCase := catalog.Case("FS-150", test.name)
		for _, name := range append(test.checks, GateT2TestName(testCase), GateT3TestName(testCase)) {
			if !slices.Contains(names, name) {
				t.Errorf("%s at %s omits %s", testCase, test.gate, name)
			}
		}
	}
	for _, name := range gateUndeclaredSidecarTestsForTest(t, catalog, rows) {
		t.Errorf("FS-150 names %s outside its build tags", name)
	}
}
