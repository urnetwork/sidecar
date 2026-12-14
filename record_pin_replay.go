//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// One Open. On a spill fault continue draining the same limited source:
// its terminal error outranks oversize, and both outrank a local failure.
// Only absence reported by Open denotes a missing file.
func (self *recordPinHost) replay(store SidecarStore, logId Id) (*Blob, error) {
	name := recordPinName(logId)
	reader, err := store.Open(name)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	in := &recordPinInput{file: io.LimitedReader{R: reader, N: recordChainMaxByteCount + 1}}
	out := NewBlobWriter(self.scratch, NewBlobBudget(0))
	defer out.Abort()
	_, spillErr := out.ReadFrom(in)
	if in.err == nil {
		io.Copy(io.Discard, in)
	}
	if in.err != nil && in.err != io.EOF {
		return nil, in.err
	}
	if in.file.N == 0 {
		return nil, fmt.Errorf("%w: %s is past its bound", ErrRecordChainCorrupt, name)
	}
	if spillErr != nil {
		return nil, spillErr
	}
	return out.Blob()
}

var errRecordPinLegacy = errors.New("record pins need the complete v1 decoder")

// Canonical rows may repeat an id. The final sort retains its last row in
// encounter order. A repeated array member has positional semantics and
// must instead use the complete decoder on the exact original bytes.
func recordPinReplayRows(raw *Blob, logId Id) mergeOrderSource {
	return func(emit mergeOrderVisit) error {
		reader := raw.Reader()
		defer reader.Close()
		input := &recordPinInput{file: io.LimitedReader{R: reader, N: raw.Size()}}
		in := bufio.NewReader(input)
		var ordinal uint64
		scan := &recordPinPrefix{emit: func(writer bool, id Id, seq uint64, leaf [sha256.Size]byte) error {
			ordinal++
			row := mergeOrderRow{Writer: id, Seq: seq, Leaf: leaf, Ordinal: ordinal}
			if writer {
				row.Time = recordPinWriterKind
			}
			return emit(row)
		}}
		id, _ := json.Marshal(logId)
		header := fmt.Sprintf(`{"version":%d,"log_id":%s,"streams":`, recordPinVersion, id)
		complete := takeRecordPinText(in, header) && scan.rows(in, false) &&
			takeRecordPinText(in, `,"writers":`) && scan.rows(in, true) && takeRecordPinText(in, "}")
		if scan.err != nil {
			return scan.err
		}
		if input.err != nil && input.err != io.EOF {
			return input.err
		}
		if !complete || input.file.N != 0 || in.Buffered() != 0 {
			return errRecordPinLegacy
		}
		return nil
	}
}

// Seal the full source before deciding whether the canonical decoder applies.
func (self *recordPinHost) cold(ctx context.Context, reader *RecordReader, logId Id) (*recordPinCandidate, error) {
	raw, err := self.replay(reader.chain.store, logId)
	if err != nil {
		return nil, err
	}
	if raw == nil {
		return &recordPinCandidate{index: &recordPinIndex{rows: BlobOf(nil)}, summary: &recordPins{}}, nil
	}
	defer raw.Close()
	candidate, err := self.build(ctx, reader.sidecarId, recordPinReplayRows(raw, logId))
	if err == errRecordPinLegacy {
		candidate, err = self.build(ctx, reader.sidecarId, self.legacyRows(ctx, raw, logId))
	}
	if err != nil {
		return nil, err
	}
	if err := raw.Close(); err != nil {
		return nil, recordMergeCloseError(err, candidate.index.rows.Close())
	}
	return candidate, nil
}
