//go:build !ios_extension && !sidecar_http

// A share host needs current serving evidence before it can be advertised.
package sidecar

import (
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A share created on a local store retains its exact link, and a hosted
// migration does not silently assign a different member hash to it: its
// record says from which island it was made, and only that proves the host.
func TestProgramShareHostNeedsCurrentEvidence(t *testing.T) {
	member := NewId()
	digest := sha256.Sum256([]byte("synthetic local program store"))
	other := sha256.Sum256([]byte("another local program store"))
	island := StorageStoreRef{Mode: StorageModeIsland, GenesisSha256: digest[:]}
	hosted := StorageStoreRef{Mode: StorageModeHosted}
	historical, err := ProgramCommunityShareHost(member, island, nil)
	if err != nil {
		t.Fatal(err)
	}
	current, err := ProgramCommunityShareHost(member, hosted, nil)
	if err != nil {
		t.Fatal(err)
	}
	if programShareHostProved(member, historical, nil) || programShareHostProved(member, historical, other[:]) ||
		programShareHostProved(member, current, digest[:]) || programShareHostProved(NewId(), current, nil) ||
		programShareHostProved(NewId(), historical, digest[:]) || programShareHostProved(member, "programs-", nil) {
		t.Fatal("accepted a missing binding")
	}
	if !programShareHostProved(member, current, nil) || !programShareHostProved(member, current+".design", nil) || !programShareHostProved(member, historical, digest[:]) {
		t.Fatal("lost the verified member's own host")
	}
	// the hosted log's own projection holds the member's host by itself, and the island's by the device's statement
	evidence := &ProgramShareEvidence{Member: member}
	if !evidence.Holds(current) || evidence.Holds(historical) || !evidence.HoldsMade(historical, &ProgramShareHostOrigin{MemberId: member, StoreGenesis: digest[:]}) ||
		evidence.HoldsMade(historical, &ProgramShareHostOrigin{MemberId: NewId(), StoreGenesis: digest[:]}) || evidence.HoldsMade(historical, nil) {
		t.Fatal("the hosted projection holds another host")
	}
	evidence.Mode = protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_OFF
	if evidence.Holds(current) || evidence.HoldsMade(historical, &ProgramShareHostOrigin{MemberId: member, StoreGenesis: digest[:]}) {
		t.Fatal("a policy of off holds a host")
	}
}

// A statement counts for its one host and its own time (QD-1984).
func TestCheckProgramShareClaim(t *testing.T) {
	now := time.Unix(1800000000, 0)
	genesis := sha256.Sum256([]byte("synthetic local program store"))
	origin := &ProgramShareHostOrigin{MemberId: NewId(), StoreGenesis: genesis[:]}
	host, err := origin.label()
	if err != nil {
		t.Fatal(err)
	}
	claim := origin.claimAt(now)
	if read, err := CheckProgramShareClaim(claim, host, now); err != nil || read.MemberId != origin.MemberId || !read.made(host) {
		t.Fatalf("a fresh statement: %+v, %v", read, err)
	}
	if _, err := CheckProgramShareClaim(claim, host, now.Add(ProgramShareClaimLifetime-time.Millisecond)); err != nil {
		t.Errorf("a statement in its last instant: %v", err)
	}
	for name, at := range map[string]time.Time{"stale": now.Add(ProgramShareClaimLifetime), "from too far ahead": now.Add(-ProgramShareClaimMaxLead - time.Second)} {
		if _, err := CheckProgramShareClaim(claim, host, at); !errors.Is(err, ErrProgramShareClaim) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, change := range map[string]func(claim *protocol.SocketProgramShareClaim){
		"no member":           func(claim *protocol.SocketProgramShareClaim) { claim.MemberId = nil },
		"another member":      func(claim *protocol.SocketProgramShareClaim) { claim.MemberId = NewId().Bytes() },
		"no island":           func(claim *protocol.SocketProgramShareClaim) { claim.StoreGenesis = nil },
		"half a Genesis":      func(claim *protocol.SocketProgramShareClaim) { claim.StoreGenesis = genesis[:16] },
		"longer than an hour": func(claim *protocol.SocketProgramShareClaim) { claim.ExpireTimeMillis += 1 },
	} {
		changed := origin.claimAt(now)
		change(changed)
		if _, err := CheckProgramShareClaim(changed, host, now); !errors.Is(err, ErrProgramShareClaim) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := CheckProgramShareClaim(nil, host, now); !errors.Is(err, ErrProgramShareClaim) {
		t.Errorf("no statement: %v", err)
	}
}
