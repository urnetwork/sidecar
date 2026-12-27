// The room a record of §11.8's batches leaves (one record of at most 1 MiB): evs appends a push's payload, or a part
// with its receipts, beside the push's statement as one record, so a builder that filled a payload or a part to its own
// 1 MiB made a push evs could never append, however often it was sent. Every record of what the builder makes fits a
// batch, whatever the statement's covering prefixes and the receipts take; a payload with no room for its statement
// goes in parts; a change no record holds is refused before anything is sent; and a lone record of exactly 1 MiB is
// taken, as its readers take it.

package sidecar

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The records evs appends for built, each with the receipts its part carries, read back whole from a batch of its own;
// gives the size of the largest.
func evsTestRequireRecordsFit(t testing.TB, label string, built *EvsBuiltPush, segmentIdReceipts map[string]*protocol.EvsUploadReceipt) int {
	t.Helper()
	bodies := [][]byte{}
	recordType := protocol.EvsBatchRecordType_EVS_BATCH_PART
	if len(built.Parts) == 0 {
		recordType = protocol.EvsBatchRecordType_EVS_BATCH_PUSH
		recordPayload, err := EvsRecordPayload(built.Payload)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		bodies = append(bodies, EvsPushRecordBody(built.Statement.Bytes, recordPayload))
	}
	partNamed := map[string]bool{}
	partReceipts := make([][]*protocol.EvsUploadReceipt, len(built.Parts))
	for i, partBytes := range built.Parts {
		checked, err := EvsCheckPart(built.Statement, partBytes)
		if err != nil {
			t.Fatalf("%s: part %d: %v", label, i+1, err)
		}
		partReceipts[i] = evsPartReceipts(checked.Changes, segmentIdReceipts, partNamed)
	}
	for segmentId, receipt := range segmentIdReceipts {
		if 0 < len(built.Parts) && !partNamed[segmentId] {
			// a segment no change names rides the first part's receipts (evs_push.go)
			partReceipts[0] = append(partReceipts[0], receipt)
		}
	}
	for i, partBytes := range built.Parts {
		items := [][]byte{}
		for _, receipt := range partReceipts[i] {
			item, err := proto.MarshalOptions{Deterministic: true}.Marshal(receipt)
			if err != nil {
				t.Fatal(err)
			}
			items = append(items, item)
		}
		bodies = append(bodies, EvsPartRecordBody(built.Statement.Bytes, partBytes, items, 1<<40))
	}
	largest := 0
	for i, body := range bodies {
		record := &EvsBatchRecord{Type: recordType, Body: body}
		// a format-2 evs may add the least purge list, a marked one, to any record
		least, err := EncodeEvsPurgeList(&protocol.EvsPurgeList{Marked: true, Replaced: len(built.Parts) != 0})
		if err != nil {
			t.Fatal(err)
		}
		if !EvsBatchRecordFits(record, nil) || !EvsBatchRecordFits(record, &EvsBatchRecordTail{PurgeList: least}) {
			t.Errorf("%s: record %d of %d body bytes, with a statement of %d, which no batch holds", label, i+1, len(body), len(built.Statement.Bytes))
			continue
		}
		writer := NewEvsBatchWriter(1, 2, 3, 4)
		if _, err := writer.Add(record); err != nil {
			t.Errorf("%s: record %d: %v", label, i+1, err)
			continue
		}
		largest = max(largest, EvsBatchRecordHeaderByteCount+len(body))
	}
	return largest
}

// Receipts as evs issues them, each at its widest, for count segments labeled label.
func evsTestReceipts(count int, segmentId func(i int) []byte) map[string]*protocol.EvsUploadReceipt {
	segmentIdReceipts := map[string]*protocol.EvsUploadReceipt{}
	for i := range count {
		id := segmentId(i)
		segmentIdReceipts[string(id)] = &protocol.EvsUploadReceipt{
			RepoId: evsTestId("repo").Bytes(), SegmentId: id, PaddedSize: 8 * 1024 * 1024, UploadMs: 1767225600000,
			UploaderSidecarId: evsTestId("writer").Bytes(), KeyId: 1 << 31, Mac: evsTestBytes("mac", 16),
		}
	}
	return segmentIdReceipts
}

// The bytes each receipt takes, as a plan names them.
func evsTestReceiptByteCounts(segmentIdReceipts map[string]*protocol.EvsUploadReceipt) map[string]int {
	byteCounts := map[string]int{}
	for segmentId, receipt := range segmentIdReceipts {
		byteCounts[segmentId] = proto.Size(receipt)
	}
	return byteCounts
}

// A push whose sections come to about 1 MiB, sized across the bound: while its record holds the statement beside the
// payload it goes as one, and past that in parts, though its payload is still within 1 MiB; every record fits.
func TestEvsOnePartPushLeavesItsStatementRoomInItsRecord(t *testing.T) {
	signer := newEvsTestSigner("writer")
	format := DefaultEvsFormatSettings()
	inOne, inParts, inPartsWithinOnePayload := 0, 0, 0
	for byteCount := format.PayloadMaxByteCount - 24*1024; byteCount <= format.PayloadMaxByteCount; byteCount += 512 {
		label := fmt.Sprintf("%d bytes of sealed metadata", byteCount)
		plan := evsTestPlan(t, signer, "record room", 16)
		plan.SealedMetadata = bytes.Repeat([]byte{0x5a}, byteCount)
		built, checked := evsTestBuildAndCheck(t, signer, plan)
		if len(checked.SealedMetadata) != byteCount || len(checked.Changes) != 16 {
			t.Fatalf("%s: another push came back", label)
		}
		evsTestRequireRecordsFit(t, label, built, nil)
		if len(built.Parts) == 0 {
			inOne += 1
			if 0 < inParts {
				t.Errorf("%s goes as one part, a smaller push in parts", label)
			}
			continue
		}
		inParts += 1
		// what one payload of it would take: the metadata, and at least each change's leaf and entry version
		sectionByteCount := byteCount
		for _, change := range checked.Changes {
			sectionByteCount += len(change.Leaf) + len(change.EntryVersion)
		}
		if sectionByteCount < format.PayloadMaxByteCount {
			inPartsWithinOnePayload += 1
		}
	}
	if inOne == 0 || inParts == 0 || inPartsWithinOnePayload == 0 {
		t.Fatalf("CONTROL FAILED: %d pushes as one, %d in parts, %d of them within one payload's bound", inOne, inParts, inPartsWithinOnePayload)
	}
}

// Parts filled to their room beside a statement that names a covering prefix for each change's directory, near the bound a
// statement has: each part's record fits its batch, and the room is not given away, a full part's record coming within
// 16 KiB of 1 MiB.
func TestEvsFullPartsLeaveTheStatementRoomInTheirRecords(t *testing.T) {
	signer := newEvsTestSigner("writer")
	plan := evsTestPlan(t, signer, "full parts", 16)
	pathKey := evsTestPathKey(t, plan.RepoId, 2)
	for k, change := range plan.Changes {
		tokenPath, err := EvsPathTokens(pathKey, [][]byte{[]byte(fmt.Sprint("directory ", k)), []byte("f")})
		if err != nil {
			t.Fatal(err)
		}
		change.TokenPath = tokenPath
	}
	plan.SealedMetadata = bytes.Repeat([]byte{0x5a}, 3*1024*1024)
	built, _ := evsTestBuildAndCheck(t, signer, plan)
	if len(built.Parts) < 3 || len(built.Statement.Bytes) < 4000 {
		t.Fatalf("CONTROL FAILED: %d parts under a statement of %d bytes", len(built.Parts), len(built.Statement.Bytes))
	}
	if largest := evsTestRequireRecordsFit(t, "full parts", built, nil); largest < EvsBatchMaxRecordByteCount-16*1024 {
		t.Errorf("the largest record of full parts is %d bytes", largest)
	}
}

// A part's record holds the receipts of the segments its changes name, and the first part's those no change names, a
// git push's history segments: with hundreds of each and parts filled to their room, every record still fits.
func TestEvsFullPartsLeaveTheirReceiptsRoomInTheirRecords(t *testing.T) {
	signer := newEvsTestSigner("writer")
	const changeCount = 1500
	const historySegmentCount = 2000
	plan := evsTestPlan(t, signer, "receipts", changeCount)
	plan.SealedMetadata = bytes.Repeat([]byte{0x5a}, 3*1024*1024)
	receipts := evsTestReceipts(changeCount, func(i int) []byte { return evsTestBytes(fmt.Sprint("segment ", i), 32) })
	for segmentId, receipt := range evsTestReceipts(historySegmentCount, func(i int) []byte { return evsTestBytes(fmt.Sprint("history ", i), 32) }) {
		receipts[segmentId] = receipt
	}
	plan.ReceiptByteCounts = evsTestReceiptByteCounts(receipts)
	built, _ := evsTestBuildAndCheck(t, signer, plan)
	if len(built.Parts) < 4 {
		t.Fatalf("CONTROL FAILED: %d parts", len(built.Parts))
	}
	evsTestRequireRecordsFit(t, "receipts", built, receipts)
}

// The segments a receipt may stand for: those a version names by a kind-1 locator or an unstaged kind-5 one, so a
// versionless upload's receipt rides the part that names it; a staged segment's bytes ride the part and need none.
func TestEvsEntrySegmentIdsNamesWhatWasUploaded(t *testing.T) {
	segment, versionless, staged := evsTestBytes("kind 1", 32), evsTestBytes("kind 5", 32), evsTestBytes("kind 5 staged", 32)
	entryBytes, err := proto.Marshal(&protocol.EvsEntryVersion{Version: 1, Chain: []*protocol.EvsLocator{
		{Kind: uint32(protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT), Id: segment},
		{Kind: uint32(protocol.EvsLocatorKind_EVS_LOCATOR_INLINE), Inline: []byte("inline record")},
		{Kind: uint32(protocol.EvsLocatorKind_EVS_LOCATOR_VERSIONLESS_SEGMENT), Id: versionless},
		{Kind: uint32(protocol.EvsLocatorKind_EVS_LOCATOR_VERSIONLESS_SEGMENT), Id: staged, Staged: true},
	}})
	if err != nil {
		t.Fatal(err)
	}
	got := evsEntrySegmentIds(entryBytes)
	if len(got) != 2 || got[0] != string(segment) || got[1] != string(versionless) {
		t.Errorf("%d segments named: %x", len(got), got)
	}
	if got := evsEntrySegmentIds(nil); len(got) != 0 {
		t.Errorf("a removal names %x", got)
	}
}

// A change whose entry version alone leaves its statement no room in any record is refused before it is signed for
// sending: evs would refuse its part at every retry.
func TestEvsChangePastARecordsRoomIsRefusedByTheBuilder(t *testing.T) {
	signer := newEvsTestSigner("writer")
	for _, c := range []struct {
		below   int
		refused bool
	}{{below: 16 * 1024}, {below: 2000, refused: true}} {
		plan := evsTestPlan(t, signer, "past a record", 1)
		entry := &protocol.EvsEntryVersion{}
		if err := proto.Unmarshal(plan.Changes[0].EntryVersion, entry); err != nil {
			t.Fatal(err)
		}
		entry.SealedFields = bytes.Repeat([]byte{0x5a}, DefaultEvsFormatSettings().PartMaxByteCount-c.below)
		entryBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(entry)
		if err != nil {
			t.Fatal(err)
		}
		plan.Changes[0].EntryVersion = entryBytes
		if !c.refused {
			built, _ := evsTestBuildAndCheck(t, signer, plan)
			evsTestRequireRecordsFit(t, "a change of nearly a record", built, nil)
			continue
		}
		if _, err := NewEvsStatementBuilder(signer.sign).Build(plan); !errors.Is(err, ErrEvsPushInvalid) {
			t.Errorf("a change no record holds: %v", err)
		}
	}
}

// §11.8's batches: a lone record of exactly 1 MiB, its header counted, is taken and read back, and one a byte longer
// is refused, with a format-2 tail counted alike.
func TestEvsBatchTakesALoneRecordOfOneMiB(t *testing.T) {
	for _, format2 := range []bool{false, true} {
		var tail *EvsBatchRecordTail
		tailByteCount := 0
		if format2 {
			least, err := EncodeEvsPurgeList(&protocol.EvsPurgeList{Marked: true})
			if err != nil {
				t.Fatal(err)
			}
			tail = &EvsBatchRecordTail{PurgeList: least}
			tailByteCount = 2*4 + len(least)
		}
		record := func(extra int) *EvsBatchRecord {
			// one item, so a format-2 record's tail splits off its end
			item := make([]byte, EvsBatchMaxRecordByteCount-EvsBatchRecordHeaderByteCount-tailByteCount-4+extra)
			return &EvsBatchRecord{Type: protocol.EvsBatchRecordType_EVS_BATCH_PUSH, Body: evsJoinItems([][]byte{item})}
		}
		writer := NewEvsBatchWriter(1, 2, 3, 4)
		place, err := writer.AddFormat2(record(0), tail)
		if err != nil || place.GetLength() != EvsBatchMaxRecordByteCount || !EvsBatchRecordFits(record(0), tail) {
			t.Fatalf("format 2 %t: a record of 1 MiB: %v, %v", format2, place, err)
		}
		batchBytes, err := writer.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		batch, err := ParseEvsBatchFormat2(batchBytes)
		if err != nil || len(batch.Records) != 1 || len(batch.Records[0].Body) != len(record(0).Body) {
			t.Errorf("format 2 %t: the batch read back: %v", format2, err)
		}
		if _, err := NewEvsBatchWriter(1, 2, 3, 4).AddFormat2(record(1), tail); !errors.Is(err, ErrEvsPushInvalid) || EvsBatchRecordFits(record(1), tail) {
			t.Errorf("format 2 %t: a record a byte past 1 MiB: %v", format2, err)
		}
	}
}
