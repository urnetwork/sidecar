//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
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
	}
}
