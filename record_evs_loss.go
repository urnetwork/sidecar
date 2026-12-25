//go:build !ios_extension

// RecordLosses over a network's EvsClient (§11.13's re-seed row, §11.13.1's older row; RECORD.md section 5.5's cut row):
// what evs's pins took as a loss, for the readers of the record and of the directory, whose own pins and chains lie past
// it too.
//
//	losses  each pin of the repo that a verified EvsReseed lowered (EvsPin.Loss), and each ref an import settled here
//	        lowered (EvsImportTaken.Losses), which outlives a later loss of the ref: this device's own state, no request
//	ref     a merge stream's as its head's name said, else that of the sidecar's stream, where this device pinned it
//	cuts    asked of evs for a gap this device's own losses do not explain, as on a device enrolled since: the import's
//	        statement, and each ref's EvsReseed, which evs serves with a head below the version a read names, so the read
//	        names one no head reaches. Each is verified as the loss it was: its signer a repo admin, its signature. The
//	        reader holds a cut's chain value to its own copy, since evs keeps a statement after a later loss of the ref
//
// Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"

	"github.com/urnetwork/sidecar/protocol"
)

// The losses of the repo's refs, as one client's pins hold them.
type evsRecordLosses struct {
	client *EvsClient
}

// The losses row.
func (self *evsRecordLosses) StreamLosses(ctx context.Context, repoId Id) ([]*RecordStreamLoss, error) {
	type refIncident struct {
		refId      Id
		incidentId string
	}
	losses := []*RecordStreamLoss{}
	held := map[refIncident]bool{}
	take := func(refId Id, incidentId []byte, version uint64) {
		key := refIncident{refId: refId, incidentId: string(incidentId)}
		if held[key] {
			return
		}
		held[key] = true
		losses = append(losses, &RecordStreamLoss{RefId: refId, IncidentId: bytes.Clone(incidentId), Version: version})
	}
	imports, err := self.client.pins.Imports(repoId)
	if err != nil {
		return nil, err
	}
	for _, taken := range imports {
		if !taken.Settled {
			// its pins are still falling, and the read that finishes it comes first
			continue
		}
		for _, loss := range taken.Losses {
			take(loss.RefId, taken.MigrationId.Bytes(), loss.Version)
		}
	}
	pins, err := self.client.pins.Pins(&repoId)
	if err != nil {
		return nil, err
	}
	for _, pin := range pins {
		if pin.Loss != nil {
			take(pin.RefId, pin.Loss.IncidentId, pin.Loss.ToVersion)
		}
	}
	return losses, nil
}

// The ref row, of a sidecar's stream: the binding of the record knows a merge stream's (RecordEvsStreams.StreamRefId).
func (self *evsRecordLosses) StreamRefId(ctx context.Context, repoId Id, streamId Id) (Id, bool, error) {
	refId, err := self.client.Repo(repoId).resolveRefId(ctx, RecordStreamRefName(streamId), nil)
	if err != nil {
		return Id{}, false, err
	}
	_, pinned, err := self.client.pins.Pin(repoId, refId)
	return refId, pinned, err
}

// The cuts row.
func (self *evsRecordLosses) StreamCuts(ctx context.Context, repoId Id, refIds []Id) ([]*RecordStreamLoss, error) {
	if len(refIds) == 0 {
		return nil, nil
	}
	state, err := self.client.verifier.config()
	if err != nil {
		return nil, err
	}
	cuts, err := self.importCuts(ctx, state, repoId, refIds)
	if err != nil {
		return nil, err
	}
	for _, refId := range refIds {
		cut, err := self.reseedCut(ctx, state, repoId, refId)
		if err != nil {
			return nil, err
		}
		if cut != nil {
			cuts = append(cuts, cut)
		}
	}
	return cuts, nil
}

// Where the repo's import ended refIds; none where evs keeps no import of it, or one that does not verify.
func (self *evsRecordLosses) importCuts(ctx context.Context, state GkmAuthView, repoId Id, refIds []Id) ([]*RecordStreamLoss, error) {
	imported, err := self.client.askImported(ctx, repoId, refIds[0])
	if err != nil || imported == nil {
		return nil, recordEvsRefusal(err)
	}
	statement, err := ParseEvsImported(imported, self.client.settings.ImportedMaxByteCount)
	if err == nil && statement.RepoId != repoId {
		err = fmt.Errorf("%w: an import of another repo", ErrEvsStatementRefused)
	}
	if err == nil {
		err = statement.Verify(state)
	}
	if errors.Is(err, ErrEvsStatementRefused) || errors.Is(err, ErrEvsPushInvalid) {
		self.client.log.Warningf("[evs]the import served for repo %s explains no gap: %v", repoId, err)
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	cuts := []*RecordStreamLoss{}
	for _, refId := range refIds {
		cut := &RecordStreamLoss{RefId: refId, IncidentId: statement.MigrationId.Bytes()}
		if version, chain, ok := statement.Ref(refId); ok {
			cut.Version, cut.Chain = version, chain[:]
		}
		cuts = append(cuts, cut)
	}
	return cuts, nil
}

// Where the ref's EvsReseed ends it, nil for a ref evs keeps none of, or one that does not verify.
func (self *evsRecordLosses) reseedCut(ctx context.Context, state GkmAuthView, repoId Id, refId Id) (*RecordStreamLoss, error) {
	reply, objects, err := self.client.postRead(ctx, repoId, &protocol.EvsReadRequest{RefId: refId.Bytes(), PinVersion: math.MaxInt64, Fresh: true})
	if err != nil {
		return nil, recordEvsRefusal(err)
	}
	objects.close()
	if len(reply.reseed) == 0 {
		return nil, nil
	}
	statement, err := ParseEvsReseedStatement(reply.reseed, DefaultEvsFormatSettings().ReseedStatementMaxByteCount)
	if err == nil {
		err = verifyEvsReseedCut(statement, state, repoId, refId)
	}
	if errors.Is(err, ErrEvsStatementRefused) || errors.Is(err, ErrEvsPushInvalid) {
		self.client.log.Warningf("[evs]the reseed served for repo %s ref %s explains no gap: %v", repoId, refId, err)
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &RecordStreamLoss{RefId: refId, IncidentId: bytes.Clone(statement.Reseed.GetIncidentId()), Version: statement.Version, Chain: bytes.Clone(statement.Chain[:])}, nil
}

// Holds a reseed statement to its ref and to a repo admin's signature, as AcceptReseed does, but to no head: the ref may
// have gone on from it since.
func verifyEvsReseedCut(statement *EvsReseedStatement, state GkmAuthView, repoId Id, refId Id) error {
	if statement.RepoId != repoId || statement.RefId != refId {
		return fmt.Errorf("%w: a reseed of another ref", ErrEvsStatementRefused)
	}
	if !EvsRepoAdminOnce(state, repoId, statement.SignerSidecarId) {
		return fmt.Errorf("%w: a reseed by a non-admin", ErrEvsStatementRefused)
	}
	return statement.Verify(state.IdentityKey(statement.SignerSidecarId))
}

// RecordLosses, a merge stream's ref among them.
func (self *RecordEvsStreams) StreamLosses(ctx context.Context, repoId Id) ([]*RecordStreamLoss, error) {
	return (&evsRecordLosses{client: self.client}).StreamLosses(ctx, repoId)
}

// The ref a stream's head named, or the sidecar's own stream's.
func (self *RecordEvsStreams) StreamRefId(ctx context.Context, repoId Id, streamId Id) (Id, bool, error) {
	mergeRefId, ok := func() (Id, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for ref, key := range self.refMergeStreams {
			if ref.repoId == repoId && key.migrationId != (Id{}) && key.vouchedSidecarId == (Id{}) &&
				RecordMergeStreamId(key.writerSidecarId, key.migrationId) == streamId {
				return ref.refId, true
			}
		}
		return Id{}, false
	}()
	if ok {
		return mergeRefId, true, nil
	}
	return (&evsRecordLosses{client: self.client}).StreamRefId(ctx, repoId, streamId)
}

// The statements evs keeps of refIds.
func (self *RecordEvsStreams) StreamCuts(ctx context.Context, repoId Id, refIds []Id) ([]*RecordStreamLoss, error) {
	return (&evsRecordLosses{client: self.client}).StreamCuts(ctx, repoId, refIds)
}
