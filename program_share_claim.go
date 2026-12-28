//go:build !ios_extension && !sidecar_http

// The evidence for a program page's host where no log at our servers proves it (DESIGN-COMPUTE §29.11, QD-1984): in a
// network that keeps its own storage, and for a link made on an island whose shares have moved to us since.
//
//	statement  SocketRegistrationClaim.program_share, under the serving device's own signature: whose host the name is, and
//	           from which island's Genesis it was made. The claim ties it to the network, the exact host, the one listen
//	           and app mode http. The device signs it only while its vault holds an active share that names the host
//	           (ProgramShareServer), so a share that ended takes the name down with it
//	host       computed from the statement and compared, never believed: 8 characters for the member alone, whose id our
//	           servers gave them, and 26 where an island's Genesis goes in, which a member's device chooses, so that nobody
//	           can try Geneses until one meets a colleague's host
//	time       at most ProgramShareClaimLifetime, issued at most ProgramShareClaimMaxLead ahead. The device signs again at
//	           half of it (socket_registrar.go)
//	consent    not here: whether the device is that member's by the member's own yes is for who checks it, by the hosted log
//	           (AclGateSnapshot.ProgramShareEvidence) or by what the network's devices signed for api (server's
//	           sidecar_let_in_consent.go)
//
// It says nothing of the program or of how many are shared. Without it the share and its link stay, and nothing serves them.

package sidecar

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

const (
	// How long one statement counts.
	ProgramShareClaimLifetime = time.Hour
	// How far ahead of the reader's clock a statement may be issued.
	ProgramShareClaimMaxLead = 5 * time.Minute
)

// No statement, or one that is malformed, out of its time or about another host.
var ErrProgramShareClaim = errors.New("programs: no current statement of whose host this is")

// What a share host was made from.
type ProgramShareHostOrigin struct {
	MemberId Id
	// The SHA-256 of the island's Signed Genesis; empty for a host of the member alone.
	StoreGenesis []byte
}

// The host's label, programs-<h>.
func (self *ProgramShareHostOrigin) label() (string, error) {
	ref := StorageStoreRef{Mode: StorageModeHosted}
	if len(self.StoreGenesis) != 0 {
		ref = StorageStoreRef{Mode: StorageModeIsland, GenesisSha256: self.StoreGenesis}
	}
	return ProgramCommunityShareHost(self.MemberId, ref, nil)
}

// Whether host, with a Team scope or none, was made from this.
func (self *ProgramShareHostOrigin) made(host string) bool {
	label, _, ok := ParseProgramShareHost(host)
	if !ok {
		return false
	}
	made, err := self.label()
	return err == nil && label == made
}

// The statement of a device that signs at now.
func (self *ProgramShareHostOrigin) claimAt(now time.Time) *protocol.SocketProgramShareClaim {
	return &protocol.SocketProgramShareClaim{
		MemberId:         self.MemberId.Bytes(),
		StoreGenesis:     self.StoreGenesis,
		IssueTimeMillis:  uint64(now.UnixMilli()),
		ExpireTimeMillis: uint64(now.Add(ProgramShareClaimLifetime).UnixMilli()),
	}
}

// What claim says host was made from, once it is that host's and in its time at now. The signature over it and the
// member's consent to the device are the caller's to check.
func CheckProgramShareClaim(claim *protocol.SocketProgramShareClaim, host string, now time.Time) (*ProgramShareHostOrigin, error) {
	memberId, err := IdFromBytes(claim.GetMemberId())
	if err != nil || memberId == (Id{}) || len(claim.GetStoreGenesis()) != 0 && len(claim.GetStoreGenesis()) != sha256.Size {
		return nil, fmt.Errorf("%w: malformed", ErrProgramShareClaim)
	}
	nowMillis, issueMillis, expireMillis := uint64(max(now.UnixMilli(), 0)), claim.GetIssueTimeMillis(), claim.GetExpireTimeMillis()
	if expireMillis <= nowMillis || expireMillis <= issueMillis || uint64(ProgramShareClaimLifetime.Milliseconds()) < expireMillis-issueMillis ||
		nowMillis+uint64(ProgramShareClaimMaxLead.Milliseconds()) < issueMillis {
		return nil, fmt.Errorf("%w: out of its time", ErrProgramShareClaim)
	}
	origin := &ProgramShareHostOrigin{MemberId: memberId, StoreGenesis: claim.GetStoreGenesis()}
	if !origin.made(host) {
		return nil, fmt.Errorf("%w: another host", ErrProgramShareClaim)
	}
	return origin, nil
}
