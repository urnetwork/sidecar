//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The merge entry of a real log as the record's readers judge a merge stream's signer by it (record_merge_vouched.go):
// for its own device, its own move and at or after its place alone, and also once that device is removed.
func TestRecordMergeSignerIsJudgedByTheLogsEntry(t *testing.T) {
	revocations := map[string]struct {
		reason bridge.SidecarRevokeReason
		// from the entry's position
		sinceOffset uint64
		refused     bool
	}{
		"standing":                    {},
		"lost":                        {reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST},
		"compromised at the entry":    {reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE, refused: true},
		"compromised after the entry": {reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE, sinceOffset: 1},
	}
	for name, revocation := range revocations {
		net := newTestConfigNet(t)
		laptop := net.designated("laptop")
		old, other := net.device("an old phone", net.ownerMemberId), net.device("another phone", net.ownerMemberId)
		vaultId := testConsentRowsRepo(net, net.owner, "the vault", protocol.RepoKind_REPO_KIND_VAULT)
		// only an admin of the vault closes a merge stream in it
		net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_ADMIN, &protocol.RepoAdmin{
			Header: net.header(), RepoId: vaultId.Bytes(), SidecarId: laptop.sidecarId.Bytes(), Change: protocol.RepoAdminChange_REPO_ADMIN_CHANGE_ADD,
		})
		before := net.log.State().Pin()
		at := net.mustPost(laptop, bridge.SignedType_SIGNED_INDEXER_SET, net.hostedMergeSet(laptop, "laptop", old)).Pin.GetVersion()
		genesisSha256 := sha256.Sum256([]byte("laptop"))
		boundary := EvsMovedBoundary{
			RepoId: vaultId, RefId: testConfigId("ref"), MigrationId: testConfigId("laptop's move"),
			SourceGenesisSha256: genesisSha256[:], SignerId: laptop.sidecarId, Auth: net.log.State().Pin(),
		}
		judge := func(change func(boundary *EvsMovedBoundary)) (*recordMergeVouched, error) {
			changed := boundary
			if change != nil {
				change(&changed)
			}
			return judgeRecordMergeSigner(NewRecordAuthView(net.log.State()), vaultId, &changed, [][]byte{old.publicKey(), other.publicKey()})
		}
		if revocation.reason != 0 {
			net.admitDevice(net.owner, net.device("a later one", net.ownerMemberId), 0)
			revoke := net.revocation(laptop, revocation.reason)
			if revocation.reason == bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_COMPROMISE {
				revoke.SinceN = at + revocation.sinceOffset
			}
			net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, revoke)
		}
		vouched, err := judge(nil)
		if revocation.refused {
			if !errors.Is(err, ErrRecordEntryRefused) {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err != nil || vouched == nil || vouched.deviceId != laptop.sidecarId {
			t.Errorf("%s: %+v, %v", name, vouched, err)
			continue
		}
		if !bytes.Equal(vouched.key(old.sidecarId), old.publicKey()) || vouched.key(other.sidecarId) != nil {
			t.Errorf("%s: it vouches for %d writers", name, len(vouched.writerIdKeys))
		}
		for change, edit := range map[string]func(boundary *EvsMovedBoundary){
			"another move":         func(boundary *EvsMovedBoundary) { boundary.MigrationId = testConfigId("another move") },
			"another store":        func(boundary *EvsMovedBoundary) { boundary.SourceGenesisSha256 = make([]byte, sha256.Size) },
			"a pin before it":      func(boundary *EvsMovedBoundary) { boundary.Auth = before },
			"no pin":               func(boundary *EvsMovedBoundary) { boundary.Auth = nil },
			"another own device's": func(boundary *EvsMovedBoundary) { boundary.SignerId = net.owner.sidecarId },
		} {
			// an admin's stream then, or no stream at all once its device is gone: nobody is vouched for either way
			if vouched, err := judge(edit); vouched != nil || err != nil && !errors.Is(err, ErrRecordEntryRefused) {
				t.Errorf("%s, %s: %+v, %v", name, change, vouched, err)
			}
		}
	}
}
