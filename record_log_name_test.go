package sidecar

// A log's name before the device has read its network's config.

import (
	"errors"
	"testing"
	"time"
)

// A log's name before the device has read the network's config is not answered with a log the network lacks: the daemon
// says it has not read it yet, and answers the name once it has.
func TestRecordLogNameWaitsForTheConfig(t *testing.T) {
	net := newTestEnclaveNet(t)
	vaultId, runner := net.sponsorVaultRunner(true)
	var auth RecordAuthView
	record := &SidecarRecord{writer: &recordWriter{sidecarId: runner.sidecarId, authFunc: func() RecordAuthView { return auth }}}
	for _, name := range []string{RecordLogNameVault, RecordLogNameTeam} {
		if logId, err := record.ResolveLog(name); !errors.Is(err, ErrRecordLogUnread) || errors.Is(err, ErrRecordLogUnsupported) {
			t.Errorf("the log %q of an unread config is %s, %v", name, logId, err)
		}
	}
	if logId, err := record.ResolveLog(vaultId.String()); err != nil || logId != vaultId {
		t.Errorf("a log's id before the config is read is %s, %v", logId, err)
	}
	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		auth = newConfigRecordAuth(phase.state, time.UnixMilli(phase.state.TimeMs()))
		if logId, err := record.ResolveLog(RecordLogNameVault); err != nil || logId != vaultId {
			t.Errorf("%s: the vault is %s, %v", phase.name, logId, err)
		}
		record.writer.sidecarId = NewId()
		if logId, err := record.ResolveLog(RecordLogNameVault); !errors.Is(err, ErrRecordLogUnsupported) || errors.Is(err, ErrRecordLogUnread) {
			t.Errorf("%s: a stranger's vault is %s, %v", phase.name, logId, err)
		}
		record.writer.sidecarId = runner.sidecarId
	}
}
