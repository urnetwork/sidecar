package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

func TestUrStorageStatusSaysThatThePlanHasEnded(t *testing.T) {
	now := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	at := func(after time.Duration) *time.Time {
		day := now.Add(after)
		return &day
	}
	for _, test := range []struct {
		state string
		day   *time.Time
		want  string
		ways  bool
	}{
		{sidecar.QuotaPlanEndStateKept, at(48 * time.Hour), "URnetwork keeps what you stored until Jan 12, 2027 (2 days left). Then it's deleted for good.", true},
		{sidecar.QuotaPlanEndStateKept, at(time.Hour), "(1 day left)", true},
		{sidecar.QuotaPlanEndStateKept, at(0), "The last day has come.", true},
		{sidecar.QuotaPlanEndStateKept, nil, "No day is set for deleting it", true},
		{"a state of later", at(time.Hour), "No day is set for deleting it", true},
		{sidecar.QuotaPlanEndStateMoving, nil, "Nothing is deleted meanwhile.", false},
		{sidecar.QuotaPlanEndStateDeleted, nil, "has been deleted.", false},
	} {
		state := &sidecar.DaemonStorageState{CanMoveHome: true, PlanEnd: &sidecar.QuotaPlanEnd{State: test.state, DeleteTime: test.day}}
		said := strings.Join(urStoragePlanEndLines(state, now), "\n")
		if !strings.HasPrefix(said, "plan:       ended. ") || !strings.Contains(said, test.want) || strings.Contains(said, "ur storage home") != test.ways ||
			strings.Contains(said, urStorageEndReadOnly) != test.ways {
			t.Errorf("%s: %s", test.state, said)
		}
		state.CanMoveHome = false
		if said := strings.Join(urStoragePlanEndLines(state, now), "\n"); strings.Contains(said, "ur storage home") {
			t.Errorf("%s offers a move that this computer can't do: %s", test.state, said)
		}
	}
	for _, mode := range []string{"hosted", "island", "network"} {
		state := &sidecar.DaemonStorageState{
			Mode: mode, GraceKind: sidecar.StorageGraceKindLapse, GraceEndMs: now.UnixMilli(),
			PlanEnd: &sidecar.QuotaPlanEnd{State: sidecar.QuotaPlanEndStateDeleted},
		}
		said := strings.Join(urStorageStatusLines(state), "\n")
		if !strings.Contains(said, "What was stored with URnetwork has been deleted.") || strings.Contains(said, "grace:") {
			t.Errorf("%s: %s", mode, said)
		}
		state.PlanEnd = nil
		if said := strings.Join(urStorageStatusLines(state), "\n"); strings.Contains(said, "plan:") {
			t.Errorf("%s speaks of an end that is none: %s", mode, said)
		}
	}
}
