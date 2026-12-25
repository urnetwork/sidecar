// Who stands for a vault's merged history (§11.13.1's vouch row; RECORD.md section 4.1; D-RECORD-16). A merge stream is
// taken on the word of the repo admin whose EvsMoved closes it, in the state now, and that word stands inside a stream
// which its ingester alone may push. So before that device is removed, or stops administering the vault, another of the
// member's devices signs the very same boundary and files it beside the stream (RecordMergeStreams.VouchMerged), and
// readers take the stream from either. Without it a device admitted later would refuse the merged entries, with an
// alarm, and hold the log for incomplete.
//
//	owed     a closed stream for which no repo admin stands once the leaving ones are gone, whoever closed it and
//	         however many vouched since
//	proof    this device vouches only for a stream it can itself take: a repo admin stands for it still, or its own
//	         reader took it to that head before, in this run or by its pin
//	when     sidecar_moved_again.go's rows but the base's: readers judge the signer in the state now, never at a pin, so
//	         no base has to wait
//
// A vault may be merged into at any time, so a device goes on looking at one that holds no merge stream yet.

package sidecar

import (
	"bytes"
	"context"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// No repo admin of the log in the state now signed for a merge stream's boundary.
var errRecordMergeUnvouched = fmt.Errorf("%w: no repo admin stands who signed for its boundary", ErrRecordEntryRefused)

// A merge stream's EvsMoved checked for logId's reader (record_reader.go's merge row): naming the log, the stream's ref
// and migration and the exact head the binding states, v and C_v, and signed by a repo admin of the log in auth, or
// vouched for by one. The boundary it names, or ErrRecordEntryRefused, errRecordMergeUnvouched where a signer who stands
// is all it lacks.
func recordMergeBoundary(auth RecordAuthView, logId Id, head *RecordMergeHead) (*EvsMovedBoundary, error) {
	_, boundary, err := recordMergeClosed(logId, head)
	if err != nil {
		return nil, err
	}
	if len(recordMergeSigners(auth, logId, head)) == 0 {
		return nil, errRecordMergeUnvouched
	}
	return boundary, nil
}

// The Signed EvsMoved that closes a merge stream of logId and the boundary it names: its ingester's word for the exact
// head the binding states, its signature and its signer's standing still to be checked. Else ErrRecordEntryRefused.
func recordMergeClosed(logId Id, head *RecordMergeHead) (*bridge.Signed, *EvsMovedBoundary, error) {
	signed, boundary, err := parseEvsMoved(head.Moved)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrRecordEntryRefused, err)
	}
	if boundary.RepoId != logId || boundary.MigrationId != head.MigrationId || head.RefId == (Id{}) || boundary.RefId != head.RefId || boundary.SignerId != head.SidecarId {
		return nil, nil, fmt.Errorf("%w: an EvsMoved of another log, ref, migration or owner", ErrRecordEntryRefused)
	}
	if head.Version != boundary.Version || !bytes.Equal(head.Chain, boundary.Chain[:]) {
		return nil, nil, fmt.Errorf("%w: an EvsMoved of another head than the stream's", ErrRecordEntryRefused)
	}
	return signed, boundary, nil
}

// The repo admins of logId in auth whose word stands for a closed merge stream, none for one recordMergeClosed refuses:
// who closed it first, then each who vouches for the very boundary it names.
func recordMergeSigners(auth RecordAuthView, logId Id, head *RecordMergeHead) []Id {
	signed, boundary, err := recordMergeClosed(logId, head)
	if err != nil {
		return nil
	}
	signerIds := []Id{}
	if recordMergeSignerStands(auth, logId, signed, boundary.SignerId) {
		signerIds = append(signerIds, boundary.SignerId)
	}
	for _, vouch := range head.Vouches {
		signed, vouched, err := parseEvsMoved(vouch)
		if err == nil && recordMergeSameBoundary(boundary, vouched) && recordMergeSignerStands(auth, logId, signed, vouched.SignerId) {
			signerIds = append(signerIds, vouched.SignerId)
		}
	}
	return signerIds
}

// Whether a Signed EvsMoved's signer is a repo admin of the log in auth whose identity key there verifies it.
func recordMergeSignerStands(auth RecordAuthView, logId Id, signed *bridge.Signed, signerId Id) bool {
	if !auth.Admins(logId, signerId) {
		return false
	}
	key := auth.IdentityKey(signerId)
	return len(key) != 0 &&
		bridge.VerifySigned(signed, evsMovedPurpose, bridge.SignedType_SIGNED_EVS_MOVED, bridge.SignedKeyAlgSigning, key) == nil
}

// Whether two EvsMoved name one boundary: the ref, its head, the migration and the source store, whoever signed each and
// at whatever pin.
func recordMergeSameBoundary(a *EvsMovedBoundary, b *EvsMovedBoundary) bool {
	return a.RepoId == b.RepoId && a.RefId == b.RefId && a.Version == b.Version && a.Chain == b.Chain &&
		a.MigrationId == b.MigrationId && bytes.Equal(a.SourceGenesisSha256, b.SourceGenesisSha256)
}

// evsMovedRecords over the record's own streams and reader. Safe for concurrent use.
type recordMergeVoucher struct {
	streams func() RecordStreams
	auth    func() RecordAuthView
	reader  *RecordReader
	sign    EvsMovedSign
}

// The vault's closed merge streams: who stands for each, and those for which nobody does once leavingIds are gone.
func (self *recordMergeVoucher) lookMergedStreams(ctx context.Context, repoId Id, leavingIds []Id) ([]Id, []*EvsMovedOwed, error) {
	merge, ok := self.streams().(RecordMergeStreams)
	if !ok {
		return nil, nil, nil
	}
	heads, err := merge.MergedStreams(ctx, repoId)
	if err != nil {
		return nil, nil, err
	}
	auth := self.auth()
	if auth.Pin() == nil {
		return nil, nil, ErrEvsNoConfig
	}
	standingIds, owed := []Id{}, []*EvsMovedOwed{}
	for _, head := range heads {
		_, boundary, err := recordMergeClosed(repoId, head)
		if head.Moved == nil || err != nil {
			// an open one is still its ingester's to close, and one closed at another head no reader takes from anybody
			continue
		}
		signerIds := recordMergeSigners(auth, repoId, head)
		staying := slices.IndexFunc(signerIds, func(signerId Id) bool { return !slices.Contains(leavingIds, signerId) })
		if 0 <= staying {
			standingIds = append(standingIds, signerIds[staying])
			continue
		}
		ref := &EvsMovedOwed{RefId: head.RefId, Version: head.Version, SignerId: boundary.SignerId, boundary: boundary, owed: true}
		if 0 < len(signerIds) {
			ref.SignerId = signerIds[0]
		} else {
			ref.Err = self.proveMerged(ctx, repoId, head)
		}
		standingIds = append(standingIds, ref.SignerId)
		ref.vouch = func(ctx context.Context, auth *bridge.AuthPin) error {
			signed, err := SignEvsMoved(self.sign, &EvsMovedArgs{
				RepoId: repoId, RefId: boundary.RefId, Version: boundary.Version, Chain: boundary.Chain,
				MigrationId: boundary.MigrationId, SourceGenesisSha256: boundary.SourceGenesisSha256, Auth: auth,
			})
			if err != nil {
				return err
			}
			return merge.VouchMerged(ctx, repoId, head.SidecarId, head.MigrationId, signed)
		}
		owed = append(owed, ref)
	}
	return standingIds, owed, nil
}

// Whether this device's reader took the stream to head before (the file header's proof row), nil where it did.
func (self *recordMergeVoucher) proveMerged(ctx context.Context, repoId Id, head *RecordMergeHead) error {
	took := false
	err := self.reader.syncLogThen(ctx, repoId, nil, func(log *recordReadLog) error {
		var err error
		took, err = self.reader.tookMergedWithLock(log, head)
		return err
	})
	switch {
	case err != nil:
		return err
	case !took:
		return fmt.Errorf("%w: this device never read the merged entries", ErrEvsMovedUnproven)
	}
	return nil
}
