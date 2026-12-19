// Verify how wallet grace periods and funded deadlines bound a running room.
package computeservice

import (
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A future month end alone cannot protect a room whose reserve ran out.
// An indexer gets one grace window measured from its later protected edge.
func TestEnclaveWalletMonthAndIndexerGrace(t *testing.T) {
	now := time.Date(2026, time.December, 12, 0, 0, 0, 0, time.UTC)
	suspended := now.Add(-5 * 24 * time.Hour)
	ended := now.Add(-24 * time.Hour)
	funded := now.Add(10 * 24 * time.Hour)
	grace := 72 * time.Hour
	for _, tc := range []struct {
		name    string
		indexer bool
		month   time.Time
		last    time.Time
		want    time.Time
	}{
		{name: "ordinary"},
		{name: "ordinary spent", last: funded},
		{name: "ordinary funded", month: funded, last: funded, want: funded},
		{name: "indexer no month", indexer: true, want: suspended.Add(grace)},
		{name: "indexer spent", indexer: true, last: funded, want: suspended.Add(grace)},
		{name: "indexer expired after suspension", indexer: true, last: ended, want: ended.Add(grace)},
		{name: "indexer funded", indexer: true, month: funded, last: funded, want: funded.Add(grace)},
	} {
		role := protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS
		if tc.indexer {
			role = protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER
		}
		room := enclaveWalletRoom{role: role, monthUntil: tc.month, lastMonthEnd: tc.last}
		if got := room.coveredUntil(now, &suspended, grace); !got.Equal(tc.want) {
			t.Errorf("%s protected through %v, want %v", tc.name, got, tc.want)
		}
	}
}

// Neither an unscoped meter event nor a zero deadline may reach storage.
func TestEnclaveWalletRejectsUnboundStop(t *testing.T) {
	store := NewEnclaveStore(nil)
	ref := EnclaveIncarnation{NetworkId: sidecar.NewId(), EnclaveId: sidecar.NewId(), Incarnation: 1}
	if err := store.ScheduleBalanceStop(t.Context(), ref, time.Time{}); !errors.Is(err, ErrEnclaveInvalid) {
		t.Fatal("accepted a missing cutoff")
	}
	for _, bad := range []EnclaveIncarnation{
		{EnclaveId: ref.EnclaveId, Incarnation: 1},
		{NetworkId: ref.NetworkId, Incarnation: 1},
		{NetworkId: ref.NetworkId, EnclaveId: ref.EnclaveId},
		{NetworkId: ref.NetworkId, EnclaveId: ref.EnclaveId, Incarnation: ^uint64(0)},
	} {
		if err := store.ScheduleBalanceStop(t.Context(), bad, time.Now()); !errors.Is(err, ErrEnclaveInvalid) {
			t.Fatal("accepted a missing or invalid target")
		}
		if at, err := store.BalanceStopTime(t.Context(), bad); !errors.Is(err, ErrEnclaveInvalid) || !at.IsZero() {
			t.Fatal("read a cutoff for an invalid target")
		}
	}
}
