//go:build !ios_extension && !sidecar_http

package sidecar

// What a command says while its device has not read the network's log yet.

import (
	"errors"
	"strings"
	"testing"
)

// A device that holds no state of its network's log, as in the first moments after its daemon started, says that it
// has not read it yet, for each log a command names. It does not say that its author has no vault, or the network no team
// record. What asks the vault for threads or sessions still takes that for a vault that can't answer now.
func TestRecordLogNameWaitsForTheNetworksLog(t *testing.T) {
	for _, auth := range []func() RecordAuthView{nil, func() RecordAuthView { return nil }, func() RecordAuthView { return RecordAuthUnavailable{} }} {
		record := &SidecarRecord{writer: &recordWriter{authFunc: auth}}
		for _, name := range []string{RecordLogNameTeam, RecordLogNameVault} {
			if logId, err := record.ResolveLog(name); !errors.Is(err, ErrRecordLogUnread) || errors.Is(err, ErrRecordLogUnsupported) || logId != (Id{}) {
				t.Errorf("%s with no state read: %s, %v", name, logId, err)
			}
		}
		if vaultId, err := (&SessionReader{record: record}).VaultId(); !errors.Is(err, ErrRecordLogUnread) || !ThreadVaultUnavailable(err) || vaultId != (Id{}) {
			t.Errorf("the sessions' vault with no state read: %s, %v", vaultId, err)
		}
		logId := NewId()
		if resolved, err := record.ResolveLog(logId.String()); err != nil || resolved != logId {
			t.Errorf("a log named by its id: %s, %v", resolved, err)
		}
		if err := recordNotReader(record.writer.auth(), logId); !errors.Is(err, ErrRecordNotReader) || !errors.Is(err, ErrRecordLogUnread) {
			t.Errorf("the read of a log named by its id: %v", err)
		}
		if refs, err := record.Attest(t.Context(), &RecordAttestArgs{
			Statement: RecordStatementReviewed, Commits: []string{strings.Repeat("1", 40)}, Confirmed: true,
		}); !errors.Is(err, ErrRecordLogUnread) || errors.Is(err, ErrRecordAttestNoMember) || len(refs) != 0 {
			t.Errorf("a person's statement with no state read: %d entries, %v", len(refs), err)
		}
		projection := &RecordProjection{record: record}
		for _, name := range []string{"", RecordProjectionLogVault, RecordProjectionLogTeam, RecordProjectionLogDirectory, recordChainIdText(logId)} {
			if log, err := projection.ResolveLog(name); log != nil || !errors.Is(err, ErrRecordLogUnread) || errors.Is(err, ErrRecordProjectionLog) {
				t.Errorf("a tool's log %q with no state read: %+v, %v", name, log, err)
			}
		}
		if _, err := projection.ResolveLog("mail"); !errors.Is(err, ErrRecordProjectionLog) || errors.Is(err, ErrRecordLogUnread) {
			t.Errorf("a tool's log of no known form with no state read: %v", err)
		}
		// a page with no run would tell ur doctor that a restart interrupts none
		if page, err := projection.Coverage(t.Context(), nil); page != nil || !errors.Is(err, ErrRecordLogUnread) {
			t.Errorf("the runs with no state read: %+v, %v", page, err)
		}
		if log, _, err := projection.AppendLog(RecordKindNote); log != nil || !errors.Is(err, ErrRecordLogUnread) || errors.Is(err, ErrRecordProjectionLog) {
			t.Errorf("the log a tool's note goes to with no state read: %+v, %v", log, err)
		}
	}
	if err := harnessRecordError(ErrRecordLogUnread); err != errHarnessRecordUnread {
		t.Errorf("the record tools answer a config not read with %v", err)
	}
}
