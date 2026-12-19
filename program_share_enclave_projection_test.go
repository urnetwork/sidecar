//go:build !ios_extension && !sidecar_http

// The live projection is taken from signed admission and the restored
// configuration. No listener, provider or outside account is required.
package sidecar

import (
	"testing"
	"time"
)

// Only the sponsor's derived host is admitted in the signed interval.
func TestShareHostAdmittedForMembersEnclave(t *testing.T) {
	net := newTestEnclaveNet(t)
	_, guest := net.sponsorVaultRunner(true)
	id := guest.sidecarId
	host := func(member Id) string {
		label, err := ProgramCommunityShareHost(member, StorageStoreRef{Mode: StorageModeHosted}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return label
	}
	right, wrong := host(net.member), host(NewId())
	for _, phase := range testEnclaveAclStartAndRestore(t, net.testConfigNet) {
		state := phase.state
		acl, err := state.Acl()
		if err != nil {
			t.Fatal(err)
		}
		snapshot := &AclGateSnapshot{Config: state, Acl: acl, Pin: state.Pin()}
		row := state.SidecarRow(id)
		start := time.UnixMilli(row.GetAdmittedTimeMs())
		end := time.UnixMilli(row.GetNotAfter())
		for _, at := range []time.Time{start, end.Add(-time.Millisecond)} {
			evidence := snapshot.ProgramShareEvidence(state.NetworkId(), id, at)
			if evidence == nil || evidence.Member != net.member || !evidence.Holds(right) ||
				evidence.Holds(wrong) || evidence.Holds(right+".design") {
				t.Fatalf("%s: unexpected sponsor binding at %v", phase.name, at)
			}
		}
		if snapshot.ProgramShareEvidence(state.NetworkId(), id, start.Add(-time.Millisecond)) != nil ||
			snapshot.ProgramShareEvidence(state.NetworkId(), id, end) != nil ||
			snapshot.ProgramShareEvidence(NewId(), id, start) != nil ||
			snapshot.ProgramShareEvidence(state.NetworkId(), NewId(), start) != nil {
			t.Fatalf("%s: accepted expired or unrelated admission", phase.name)
		}
	}
}
