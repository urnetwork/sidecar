//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An authority whose log folded every entry from the instant asked for away, so what it proposes is a position with no time.
type tlsCtFoldedAuthority struct {
	*testActAuthority
}

func (self *tlsCtFoldedAuthority) ProposedSince(at time.Time) (uint64, time.Time, bool) {
	return 1, time.Time{}, true
}

// The age of an identity's pin is its admission's own time, however few entries the log still keeps. Where the row has none,
// a position that only stands for entries folded away makes no old identity look new, which would raise ct_alarm.
func TestTlsCtReadsThePinsAgeFromItsRow(t *testing.T) {
	admitted := time.Date(2026, time.March, 1, 0, 0, 0, 0, time.UTC)
	authority := &tlsCtFoldedAuthority{testActAuthority: newTestActAuthority()}
	timed, untimed := tlsCertTestId("a row with its time"), tlsCertTestId("a row from before rows kept times")
	authority.sidecars[timed] = &AclSidecar{Row: &bridge.SidecarRow{SidecarId: timed[:], AdmittedAt: 50, AdmittedTimeMs: admitted.UnixMilli()}}
	authority.sidecars[untimed] = &AclSidecar{Row: &bridge.SidecarRow{SidecarId: untimed[:], AdmittedAt: 50}}
	identities := NewTlsCtAuthorityIdentities(authority)
	if !identities.PinnedSince(timed, admitted) || !identities.PinnedSince(timed, admitted.Add(-time.Hour)) {
		t.Errorf("an identity pinned at or after the instant reads as older")
	}
	if identities.PinnedSince(timed, admitted.Add(time.Second)) {
		t.Errorf("an identity pinned before the instant reads as newer")
	}
	if identities.PinnedSince(untimed, admitted) {
		t.Errorf("an identity whose time nobody kept reads as pinned since an instant the log no longer reaches")
	}
}
