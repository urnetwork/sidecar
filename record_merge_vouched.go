// The writers that a device vouches for in its merge (STORE-MOVE.md's second device's storage; config_hosted_merge.go).
//
// A person's second device kept a vault of its own, and sidecars wrote sessions there that this log never admitted. The
// device's merge entry in this log names each with its identity key's hash, and the close of its merge stream carries
// the keys themselves. They verify the entries of that one stream and nothing else:
//
//	entry   the log's merge entry of the source store the stream's EvsMoved names. It counts for the stream where its
//	        device signed the EvsMoved, for the same migration, at a pin no older than the entry, and where the log is
//	        the vault of that device's own member
//	key     one the close carried whose hash is the one the entry gives for the writer. Any other key counts for nobody
//	reach   only an entry whose log_id is the source's. One that names this log needs this log's own word for its
//	        writer. And what this log says of the writer's id later, admitted or removed, changes nothing here
//	mark    such an entry is RecordEntryRightVouched with VouchedBy, and stays so: shown, and never the reason to start
//	        or allow something. No pin, no kept chain and no other device's word ever makes it judged
//	signer  judged by the entry in the log, not by what the device may do today, so the stream outlives its device. Only
//	        its removal as compromised from the entry's position or before refuses it
//
// No answer of IdentityKey, and no check outside a merge stream, knows any of these keys. Every leg.

package sidecar

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The writers one merge stream's entries verify by beside the log's own.
type recordMergeVouched struct {
	// the device whose merge entry names them
	deviceId     Id
	writerIdKeys map[Id][]byte
}

// The writers merge vouches for whose key is among keys.
func newRecordMergeVouched(merge ConfigHostedMerge, keys [][]byte) *recordMergeVouched {
	hashKeys := map[[bridge.SigningKeyHashSize]byte][]byte{}
	for _, key := range keys {
		hashKeys[bridge.SigningKeyHash(key)] = key
	}
	vouched := &recordMergeVouched{deviceId: merge.SidecarId, writerIdKeys: map[Id][]byte{}}
	for _, writer := range merge.Writers {
		if key, ok := hashKeys[writer.IdentityKeySha256]; ok && len(key) != 0 {
			vouched.writerIdKeys[writer.SidecarId] = key
		}
	}
	return vouched
}

// The key a writer is vouched for with, nil for one that isn't.
func (self *recordMergeVouched) key(writerId Id) []byte {
	if self == nil {
		return nil
	}
	return self.writerIdKeys[writerId]
}

// The log's merge entry of a source store, false where the state holds none or can't tell.
func recordMergeEntryOf(auth RecordAuthView, sourceGenesisSha256 []byte) (ConfigHostedMerge, bool) {
	entries, ok := auth.(RecordMergeEntries)
	if !ok || len(sourceGenesisSha256) != sha256.Size {
		return ConfigHostedMerge{}, false
	}
	return entries.HostedStoreMergeOf([sha256.Size]byte(sourceGenesisSha256))
}

// Whether logId is the vault of the device's own member, a removed device's too.
func recordOwnVault(auth RecordAuthView, logId Id, sidecarId Id) bool {
	if rows, ok := auth.(recordPastRights); ok {
		return rows.ownVault(logId, sidecarId) == recordPastYes
	}
	memberId, ok := auth.Member(sidecarId)
	if !ok {
		return false
	}
	vaultId, ok := auth.Vault(memberId)
	return ok && vaultId == logId
}

// Judges the signer of a merge stream's boundary in logId and answers whom it vouches for, nil for nobody (the file
// header). A boundary at a pin this state hasn't reached is ErrRecordAuthAhead: the entry may be what the state lacks,
// and an entry refused for that would never be read again.
func judgeRecordMergeSigner(auth RecordAuthView, logId Id, boundary *EvsMovedBoundary, writerKeys [][]byte) (*recordMergeVouched, error) {
	signerId := boundary.SignerId
	if boundary.Auth != nil {
		view, err := auth.At(boundary.Auth)
		switch {
		case errors.Is(err, ErrRecordAuthAhead):
			return nil, err
		case errors.Is(err, ErrRecordAuthNotRetained):
			// the rows below say what they can
		case err != nil:
			return nil, fmt.Errorf("%w: an EvsMoved's pin: %w", ErrRecordEntryRefused, err)
		case !view.Admins(logId, signerId):
			return nil, fmt.Errorf("%w: an EvsMoved by a non-admin at its pin", ErrRecordEntryRefused)
		}
	}
	merge, ok := recordMergeEntryOf(auth, boundary.SourceGenesisSha256)
	if ok && merge.GivesOver(signerId) && merge.MigrationId == boundary.MigrationId &&
		boundary.Auth != nil && merge.At <= boundary.Auth.GetVersion() && recordOwnVault(auth, logId, signerId) {
		if since, compromised := auth.CompromisedSince(signerId); compromised && since <= merge.At {
			return nil, fmt.Errorf("%w: its signer's compromise revocation reaches the merge's entry", ErrRecordEntryRefused)
		}
		return newRecordMergeVouched(merge, writerKeys), nil
	}
	if !auth.Admins(logId, signerId) {
		return nil, fmt.Errorf("%w: an EvsMoved by a non-admin", ErrRecordEntryRefused)
	}
	return nil, nil
}
