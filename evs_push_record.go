// A push's record as a replaying reader takes it (§11.8's replay row, §11.6's checks row; QD-806, QD-818): the record
// of one verified statement, read by its push id and version and checked against that statement, a one-part push's
// payload or a sealed push's parts, a part at a time, its changes held or walked from disk (owner decision 815), and
// the key a replayed tree names a path by. Export, history, provenance, the local tier's sync and the config head
// reader all read a push through these, so they stand apart from the git export machinery (evs_export.go,
// evs_export_file.go), which only a desktop host runs.
//
// On every leg, the ios_extension leg included: a VPN component's config head reader replays the config repo's main
// ref through them (QD-839; DESIGN-DETAILS 4.2.3, 4.2.5's Compile, step 3). Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// A replayed tree's key for a path: its names joined with a NUL, which no name holds.
func evsExportKey(names [][]byte) string {
	return string(bytes.Join(names, []byte{0}))
}

// Whether names is prefix or a path below it.
func evsNamesHavePrefix(names [][]byte, prefix [][]byte) bool {
	if len(names) < len(prefix) {
		return false
	}
	for i, name := range prefix {
		if !bytes.Equal(names[i], name) {
			return false
		}
	}
	return true
}

// The push record of one verified statement, read by its push id and version, its statement equal to the one
// verified and its payload checked against it (§11.6's checks row): a one-part push's payload, or a sealed push's
// parts, read in rounds and checked as its stored seal is, a part at a time as each round brings it
// (evsSealChecker), so no more than a round's reply and one part is ever held (owner decision 815). Every change in
// the payload's Changes: a reader that needs no more than one at a time walks them instead (pushContentWalked).
func (self *EvsRepo) pushContent(ctx context.Context, head *EvsVerifiedHead, statement *EvsVerifiedStatement) (*EvsCheckedPayload, error) {
	return self.pushContentOf(ctx, head, statement, false)
}

// pushContent, its entry versions as evsPayloadCheck.elided says.
func (self *EvsRepo) pushContentOf(ctx context.Context, head *EvsVerifiedHead, statement *EvsVerifiedStatement, elided bool) (*EvsCheckedPayload, error) {
	if statement.Statement.Push.GetPartCount() == 0 {
		return self.readPushPayload(ctx, head, statement, elided)
	}
	return self.pushParts(ctx, head, statement, nil, elided)
}

// A push's checked payload as a replaying reader walks it (owner decision 815's answer on a push's decoded changes:
// stream them): a one-part push's changes in its payload, at most a part's; a push in parts' on disk in their order,
// the payload's Changes nil, which EachChange reads back one at a time, so a reader looking for one path never holds
// them all. Close takes them away.
type evsPushContent struct {
	Payload *EvsCheckedPayload
	spool   *evsChangeSpool
}

// Calls visit with each change in order, until visit answers an error, which this answers: an evsChangeWalk.
func (self *evsPushContent) EachChange(visit func(change *EvsCheckedChange) error) error {
	if self.spool == nil {
		return evsChangesWalk(self.Payload.Changes)(visit)
	}
	return self.spool.each(visit)
}

// Takes the changes on disk away. Safe to call again, and on nil.
func (self *evsPushContent) Close() {
	if self != nil {
		self.spool.close()
	}
}

// Closes each of contents, nil ones and those closed already among them.
func evsClosePushContents(contents []*evsPushContent) {
	for _, content := range contents {
		content.Close()
	}
}

// A push's changes walked in their order: visit sees each until it answers an error, which the walk answers
// (evsPushContent.EachChange).
type evsChangeWalk func(visit func(change *EvsCheckedChange) error) error

// A walk over changes held in memory.
func evsChangesWalk(changes []*EvsCheckedChange) evsChangeWalk {
	return func(visit func(change *EvsCheckedChange) error) error {
		for _, change := range changes {
			if err := visit(change); err != nil {
				return err
			}
		}
		return nil
	}
}

// pushContent's record and checks, its changes walked rather than held (evsPushContent), which the caller closes.
func (self *EvsRepo) pushContentWalked(ctx context.Context, head *EvsVerifiedHead, statement *EvsVerifiedStatement) (*evsPushContent, error) {
	return self.readPushContentWalked(ctx, head, statement, false)
}

// The sealed metadata of a push's checked record, for a reader of nothing else in it: a push in parts' changes stay on
// disk, never walked (owner decision 815). The statement signs its hash beside the changes', so an entry version evs
// withholds after a drop (EvsCheckedChange.Elided) says nothing against it.
func (self *EvsRepo) pushSealedMetadata(ctx context.Context, head *EvsVerifiedHead, statement *EvsVerifiedStatement) ([]byte, error) {
	content, err := self.pushContentElided(ctx, head, statement)
	if err != nil {
		return nil, err
	}
	defer content.Close()
	return bytes.Clone(content.Payload.SealedMetadata), nil
}

// pushContentWalked, its entry versions as evsPayloadCheck.elided says.
func (self *EvsRepo) readPushContentWalked(ctx context.Context, head *EvsVerifiedHead, statement *EvsVerifiedStatement, elided bool) (*evsPushContent, error) {
	if statement.Statement.Push.GetPartCount() == 0 {
		payload, err := self.readPushPayload(ctx, head, statement, elided)
		if err != nil {
			return nil, err
		}
		return &evsPushContent{Payload: payload}, nil
	}
	// the read's blobs and the changes' share one budget (owner decision 815)
	budget := self.client.newBlobBudget()
	spool := newEvsChangeSpool(self.client.args.Store, budget)
	payload, err := self.pushPartsWithin(ctx, head, statement, spool, budget, elided)
	if err != nil {
		spool.close()
		return nil, err
	}
	return &evsPushContent{Payload: payload, spool: spool}, nil
}

// pushContentWalked for a caller that takes no entry version of the push, only its paths or its sealed metadata: an
// entry version the store withholds, dropped since, does not fail it (evsPayloadCheck.elided).
func (self *EvsRepo) pushContentElided(ctx context.Context, head *EvsVerifiedHead, statement *EvsVerifiedStatement) (*evsPushContent, error) {
	return self.readPushContentWalked(ctx, head, statement, true)
}

// A sealed push's parts read in rounds and checked a part at a time, its changes to spool, nil for the payload's
// Changes. The checks answer as the whole seal's would: a part record evs serves that is not the statement's refuses
// the push as it comes, a part evs did not serve answers missing once every round is read, and only then what the
// seal found. A part is taken from the round that asked for it; one a reply carries unasked is held to the statement
// and not used.
func (self *EvsRepo) pushParts(ctx context.Context, head *EvsVerifiedHead, statement *EvsVerifiedStatement, spool *evsChangeSpool, elided bool) (*EvsCheckedPayload, error) {
	return self.pushPartsWithin(ctx, head, statement, spool, self.client.newBlobBudget(), elided)
}

// pushParts, the rounds' replies in budget.
func (self *EvsRepo) pushPartsWithin(ctx context.Context, head *EvsVerifiedHead, statement *EvsVerifiedStatement, spool *evsChangeSpool, budget *BlobBudget, elided bool) (*EvsCheckedPayload, error) {
	push := statement.Statement.Push
	check, checkErr := self.readSealChecker(statement.Statement, spool)
	if checkErr == nil {
		check.elided = elided
	}
	// a count the settings leave non-positive reads a part a round
	partCount := uint64(push.GetPartCount())
	readCount := min(uint64(max(1, self.client.settings.PushPartReadCount)), partCount)
	pushIdHex := hex.EncodeToString(push.GetPushId())
	// the first part evs did not serve, 0 while it served each
	missing := uint64(0)
	for start := uint64(1); start <= partCount; start += readCount {
		end := min(partCount, start+readCount-1)
		request := &protocol.EvsReadRequest{RefId: head.RefId.Bytes(), PinVersion: head.Version}
		for part := start; part <= end; part += 1 {
			request.Pushes = append(request.Pushes, &protocol.EvsReadPush{PushId: push.GetPushId(), Version: statement.Version, Part: uint32(part)})
		}
		if err := func() error {
			_, objects, err := self.client.postReadWithin(ctx, self.repoId, request, budget)
			if err != nil {
				return err
			}
			defer objects.close()
			served := map[uint64][]evsReadObjectKey{}
			for key := range objects.objects {
				if key.kind != protocol.EvsReadObjectKind_EVS_READ_OBJECT_BATCH_RECORD || key.number == 0 || partCount < key.number {
					continue
				}
				served[key.number] = append(served[key.number], key)
			}
			for part := start; part <= end; part += 1 {
				keys := served[part]
				delete(served, part)
				if len(keys) == 0 {
					if missing == 0 {
						missing = part
					}
					continue
				}
				var partBytes []byte
				for _, key := range keys {
					keyBytes, err := self.readPartRecord(objects.objects[key], statement.Statement)
					if err != nil {
						return err
					}
					// of two records for a part, the one under the push's id from its start
					if partBytes == nil || (key.id == pushIdHex && key.offset == 0) {
						partBytes = keyBytes
					}
				}
				if missing == 0 && checkErr == nil {
					if checkErr = check.add(partBytes, nil); errors.Is(checkErr, errEvsChangeSpool) {
						// this device's disk, not the push: it ends the read as it is
						return checkErr
					}
				}
			}
			for _, keys := range served {
				for _, key := range keys {
					if _, err := self.readPartRecord(objects.objects[key], statement.Statement); err != nil {
						return err
					}
				}
			}
			return nil
		}(); err != nil {
			return nil, err
		}
	}
	if missing != 0 {
		return nil, fmt.Errorf("%w: part %d evs did not serve", ErrEvsObjectMissing, missing)
	}
	if checkErr != nil {
		return nil, fmt.Errorf("%w: %w", ErrEvsEntryRefused, checkErr)
	}
	checked, _, err := check.finish()
	if errors.Is(err, errEvsChangeSpool) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEvsEntryRefused, err)
	}
	return checked, nil
}

// A part record a read's reply carried, held to the statement it serves: a part record, or a re-seeded push's part, a
// reseed record holding a part's body (QD-818). Its part's bytes, the record read whole from its blob, a part being
// at most 1 MiB (§11.8's parts row), and the blob let go before the part is checked.
func (self *EvsRepo) readPartRecord(blob *Blob, statement *EvsStatement) ([]byte, error) {
	recordBytes, err := evsBlobBytes(blob)
	if err != nil {
		return nil, err
	}
	record, _, err := self.parseReadBatchRecord(recordBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: a part record that is not one part's", ErrEvsEntryRefused)
	}
	statementBytes, partBytes, _, _, err := ParseEvsSealPartRecord(record)
	if err != nil {
		return nil, fmt.Errorf("%w: a part record that is not one part's", ErrEvsEntryRefused)
	}
	if !bytes.Equal(statementBytes, statement.Bytes) {
		return nil, fmt.Errorf("%w: a part record of another statement", ErrEvsEntryRefused)
	}
	return partBytes, nil
}

// A blob's bytes read whole into one buffer of its size, and the blob closed: a record or a part, within 1 MiB and
// change.
func evsBlobBytes(blob *Blob) ([]byte, error) {
	data := make([]byte, blob.Size())
	reader := blob.Reader()
	defer reader.Close()
	if _, err := io.ReadFull(reader, data); err != nil {
		return nil, err
	}
	blob.Close()
	return data, nil
}

// A stored seal's checks under the reader's admitted format, a part at a time (evsSealChecker), keeping no checked
// part, its changes to spool, nil for the payload. Their signed hashes cover the original parts.
func (self *EvsRepo) readSealChecker(statement *EvsStatement, spool *evsChangeSpool) (*evsSealChecker, error) {
	format2 := self.client.format2Reader() != nil
	return newEvsSealChecker(statement, int(statement.Push.GetPartCount()), nil, format2, false, true, false, spool)
}

// A stored seal and its parts under the reader's admitted format. Their signed hashes cover the original parts.
func (self *EvsRepo) checkReadSeal(statement *EvsStatement, parts [][]byte) (*EvsCheckedPayload, error) {
	check := EvsCheckRecordSeal
	if self.client.format2Reader() != nil {
		check = EvsCheckStoredSeal
	}
	checked, _, err := check(statement, parts)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEvsEntryRefused, err)
	}
	if slices.ContainsFunc(checked.Changes, func(change *EvsCheckedChange) bool { return change.Elided }) {
		// a store's own reading takes zeros; no caller here holds them to a DROP
		return nil, fmt.Errorf("%w: an entry version sent as zeros", ErrEvsEntryRefused)
	}
	return checked, nil
}

// A one-part push's record, read by its push id and version, its statement equal to the one verified and its payload
// checked against it.
func (self *EvsRepo) pushPayload(ctx context.Context, head *EvsVerifiedHead, statement *EvsVerifiedStatement) (*EvsCheckedPayload, error) {
	return self.readPushPayload(ctx, head, statement, false)
}

// pushPayload, its entry versions as evsPayloadCheck.elided says.
func (self *EvsRepo) readPushPayload(ctx context.Context, head *EvsVerifiedHead, statement *EvsVerifiedStatement, elided bool) (*EvsCheckedPayload, error) {
	request := &protocol.EvsReadRequest{
		RefId:      head.RefId.Bytes(),
		PinVersion: head.Version,
		Pushes:     []*protocol.EvsReadPush{{PushId: statement.Statement.Push.GetPushId(), Version: statement.Version}},
	}
	_, objects, err := self.client.postRead(ctx, self.repoId, request)
	if err != nil {
		return nil, err
	}
	defer objects.close()
	var record []byte
	for key, blob := range objects.objects {
		if key.kind == protocol.EvsReadObjectKind_EVS_READ_OBJECT_BATCH_RECORD && key.number == 0 {
			record, err = io.ReadAll(blob.Reader())
			if err != nil {
				return nil, err
			}
		}
	}
	if record == nil {
		return nil, fmt.Errorf("%w: a push record evs did not serve", ErrEvsObjectMissing)
	}
	batchRecord, tail, err := self.parseReadBatchRecord(record)
	if err != nil {
		return nil, fmt.Errorf("%w: a push record that does not parse", ErrEvsEntryRefused)
	}
	return self.checkReadPushPayload(statement.Statement, batchRecord, tail, elided)
}

// Both record read modes use the admitted format and preserve the stored tail when present.
func (self *EvsRepo) parseReadBatchRecord(record []byte) (*EvsBatchRecord, *EvsBatchRecordTail, error) {
	if self.client.format2Reader() != nil {
		return ParseEvsBatchRecordFormat2(record)
	}
	parsed, err := ParseEvsBatchRecord(record)
	return parsed, nil, err
}

// A one-part push or reseed record bound to its verified statement, with any staged tail checked against
// its signed new objects. An evacuated record's tail can be absent. Its entry versions are held as
// evsPayloadCheck.elided says.
func (self *EvsRepo) checkReadPushPayload(statement *EvsStatement, batchRecord *EvsBatchRecord, tail *EvsBatchRecordTail, elided bool) (*EvsCheckedPayload, error) {
	if batchRecord.Type != protocol.EvsBatchRecordType_EVS_BATCH_PUSH && batchRecord.Type != protocol.EvsBatchRecordType_EVS_BATCH_RESEED {
		return nil, fmt.Errorf("%w: a push record that is not one push's", ErrEvsEntryRefused)
	}
	statementBytes, payload, err := ParseEvsPushRecordBody(batchRecord.Body)
	if err != nil || !bytes.Equal(statementBytes, statement.Bytes) {
		return nil, fmt.Errorf("%w: a push record of another statement", ErrEvsEntryRefused)
	}
	if self.client.format2Reader() == nil {
		// as evs keeps it, with no slot body: keys come from slot reads alone (QD-806)
		return evsCheckPayloadOf(statement, payload, &evsPayloadCheck{stored: true, elided: elided})
	}
	checked, err := evsCheckPayloadOf(statement, payload, &evsPayloadCheck{format2: true, stored: true, elided: elided})
	if err != nil {
		return nil, err
	}
	if tail != nil && len(tail.Staged) != 0 {
		segments, err := tail.StagedSegments()
		if err != nil {
			return nil, err
		}
		if checked.Staged, err = evsMatchStaged(statement.Push, checked.NewObjects, segments); err != nil {
			return nil, err
		}
	}
	return checked, nil
}
