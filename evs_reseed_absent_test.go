// The item that names what a re-seeded version came back without (evs_reseed_absent.go; EVS-FORMAT.md's Absent
// content): it reads back as written past a record's items and its tail, says nothing in a record of a version's own,
// goes to its unlisted form past its bounds, and in any other shape is refused.

package sidecar

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// An EvsReseedAbsent of one segment a DROP took, one no DROP did, and one DROP's entries.
func evsTestReseedAbsent() *protocol.EvsReseedAbsent {
	return &protocol.EvsReseedAbsent{
		Segments: []*protocol.EvsAbsentSegment{
			{SegmentId: evsTestBytes("absent dropped", 32), DropPushId: evsTestId("absent drop").Bytes()},
			{SegmentId: evsTestBytes("absent versionless", 32)},
		},
		ElidedDrops: [][]byte{evsTestId("absent drop").Bytes()},
	}
}

func evsTestReseedAbsentBytes(t testing.TB, absent *protocol.EvsReseedAbsent) []byte {
	t.Helper()
	encoded, err := EncodeEvsReseedAbsent(absent, EvsBatchMaxRecordByteCount)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

// A reseed record of a one-part push and a seal's, each with and without a purge list, read back from their batch with
// their absent content, their items and their tail as added, and a record beside them that names none.
func TestEvsRecordKeepsItsAbsentContentPastItsTail(t *testing.T) {
	absent := evsTestReseedAbsent()
	absentBytes := evsTestReseedAbsentBytes(t, absent)
	place := &protocol.EvsPlace{Minute: 1, Instance: 2, Seq: 3, Offset: 32, Length: 500}
	push := EvsPushRecordBody(evsTestBody(200), evsTestBytes("payload", 32))
	seal := EvsSealRecordBody(evsTestBody(200), []*EvsSealPart{{Place: place, ChangesRoot: [32]byte(evsTestBytes("root", 32)), FirstTokenPath: EvsTokenPath{evsTestToken("a")}}})
	purge := &EvsBatchRecordTail{PurgeList: evsTestPurgeList(t)}
	records := []struct {
		name   string
		record *EvsBatchRecord
		tail   *EvsBatchRecordTail
	}{
		{name: "a reseed", record: &EvsBatchRecord{Type: protocol.EvsBatchRecordType_EVS_BATCH_RESEED, Body: push, Absent: absentBytes}},
		{name: "a reseed with candidates", record: &EvsBatchRecord{Type: protocol.EvsBatchRecordType_EVS_BATCH_RESEED, Body: push, Absent: absentBytes}, tail: purge},
		{name: "a seal", record: &EvsBatchRecord{Type: protocol.EvsBatchRecordType_EVS_BATCH_SEAL, Body: seal, Absent: absentBytes}},
		{name: "a seal with candidates", record: &EvsBatchRecord{Type: protocol.EvsBatchRecordType_EVS_BATCH_SEAL, Body: seal, Absent: absentBytes}, tail: purge},
		{name: "a whole reseed", record: &EvsBatchRecord{Type: protocol.EvsBatchRecordType_EVS_BATCH_RESEED, Body: push}},
	}
	writer := NewEvsBatchWriter(1, 2, 3, 4)
	places := []*protocol.EvsPlace{}
	for _, c := range records {
		c.record.RepoId, c.record.RefId, c.record.PushId = evsTestId("repo"), evsTestId("ref"), evsTestId(c.name)
		place, err := writer.AddFormat2(c.record, c.tail)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		places = append(places, place)
	}
	batchBytes, err := writer.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	batch, err := ParseEvsBatchFormat2(batchBytes)
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range records {
		at := int(places[i].Offset)
		recordBytes := batchBytes[at : at+int(places[i].Length)]
		if marked := recordBytes[evsBatchRecordAbsentByte] == 1; marked != (len(c.record.Absent) != 0) || recordBytes[3] != 0 {
			t.Errorf("%s: header bytes %x", c.name, recordBytes[:4])
		}
		alone, tail, err := ParseEvsBatchRecordFormat2(recordBytes)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		for from, read := range map[string]*EvsBatchRecord{"its batch": batch.Records[i], "its place": alone} {
			if !bytes.Equal(read.Body, c.record.Body) || !bytes.Equal(read.Absent, c.record.Absent) || read.PushId != c.record.PushId {
				t.Errorf("%s from %s: %d body bytes, %d of absent content", c.name, from, len(read.Body), len(read.Absent))
			}
		}
		if (tail == nil) != (c.tail == nil) || (tail != nil && !bytes.Equal(tail.PurgeList, c.tail.PurgeList)) {
			t.Errorf("%s: its tail read back as %+v", c.name, tail)
		}
		if again := alone.Bytes(tail); !bytes.Equal(again, recordBytes) || len(again) != int(places[i].Length) {
			t.Errorf("%s written again is %d bytes, not the %d read", c.name, len(again), len(recordBytes))
		}
		// evacuation takes the staged bytes and leaves the rest
		if kept, _, err := ParseEvsBatchRecordFormat2(EvsBatchRecordBytesWithoutStaged(alone, tail)); err != nil || !bytes.Equal(kept.Absent, c.record.Absent) {
			t.Errorf("%s without its staged bytes: %v", c.name, err)
		}
		if len(alone.Absent) != 0 {
			if decoded, err := DecodeEvsReseedAbsent(alone.Absent); err != nil || !proto.Equal(decoded, absent) {
				t.Errorf("%s names %v: %v", c.name, decoded, err)
			}
		}
	}
}

// Only a version's own record names absent content, and a header that says it does holds it.
func TestEvsAbsentContentRefusals(t *testing.T) {
	absentBytes := evsTestReseedAbsentBytes(t, evsTestReseedAbsent())
	statement, payload := evsTestBody(200), evsTestBytes("payload", 32)
	for name, record := range map[string]*EvsBatchRecord{
		"a push": {Type: protocol.EvsBatchRecordType_EVS_BATCH_PUSH, Body: EvsPushRecordBody(statement, payload), Absent: absentBytes},
		"a part": {Type: protocol.EvsBatchRecordType_EVS_BATCH_PART, Body: EvsPartRecordBody(statement, payload, nil, 1), Absent: absentBytes},
		"a reseed whose absent content does not parse": {
			Type: protocol.EvsBatchRecordType_EVS_BATCH_RESEED, Body: EvsPushRecordBody(statement, payload), Absent: []byte{0xff},
		},
	} {
		for _, tail := range []*EvsBatchRecordTail{nil, {PurgeList: evsTestPurgeList(t)}} {
			if _, err := NewEvsBatchWriter(1, 2, 3, 4).AddFormat2(record, tail); !errors.Is(err, ErrEvsPushInvalid) {
				t.Errorf("%s written with absent content, a tail %t: %v", name, tail != nil, err)
			}
		}
	}

	reseed := &EvsBatchRecord{Type: protocol.EvsBatchRecordType_EVS_BATCH_RESEED, Body: EvsPushRecordBody(statement, payload), Absent: absentBytes}
	recordBytes := reseed.Bytes(nil)
	for name, change := range map[string]func(recordBytes []byte) []byte{
		"a push's type": func(recordBytes []byte) []byte {
			recordBytes[0] = byte(protocol.EvsBatchRecordType_EVS_BATCH_PUSH)
			return recordBytes
		},
		"a header byte of 2": func(recordBytes []byte) []byte {
			recordBytes[evsBatchRecordAbsentByte] = 2
			return recordBytes
		},
		"header byte 3 set": func(recordBytes []byte) []byte {
			recordBytes[3] = 1
			return recordBytes
		},
	} {
		if _, _, err := ParseEvsBatchRecordFormat2(change(bytes.Clone(recordBytes))); !errors.Is(err, ErrEvsPushInvalid) {
			t.Errorf("a record with %s: %v", name, err)
		}
	}
	// a record that names none, its header saying that it does: its last item is no such thing
	marked := (&EvsBatchRecord{Type: protocol.EvsBatchRecordType_EVS_BATCH_RESEED, Body: EvsPushRecordBody(statement, nil)}).Bytes(nil)
	marked[evsBatchRecordAbsentByte] = 1
	if _, _, err := ParseEvsBatchRecordFormat2(marked); !errors.Is(err, ErrEvsPushInvalid) {
		t.Errorf("a record marked with nothing at its end: %v", err)
	}
}

// Its shape, and its unlisted form past 2,048 segments or the room its record has, which every record a client built has
// room for.
func TestEvsReseedAbsentShapeAndBounds(t *testing.T) {
	segmentId, dropId := evsTestBytes("absent segment", 32), evsTestId("absent drop").Bytes()
	for name, absent := range map[string]*protocol.EvsReseedAbsent{
		"nothing":                       {},
		"unlisted beside a segment":     {Unlisted: true, Segments: []*protocol.EvsAbsentSegment{{SegmentId: segmentId}}},
		"unlisted beside a DROP":        {Unlisted: true, ElidedDrops: [][]byte{dropId}},
		"a segment id cut short":        {Segments: []*protocol.EvsAbsentSegment{{SegmentId: segmentId[:20]}}},
		"a segment named twice":         {Segments: []*protocol.EvsAbsentSegment{{SegmentId: segmentId}, {SegmentId: segmentId, DropPushId: dropId}}},
		"a segment's DROP id cut short": {Segments: []*protocol.EvsAbsentSegment{{SegmentId: segmentId, DropPushId: dropId[:8]}}},
		"a DROP id cut short":           {ElidedDrops: [][]byte{dropId[:8]}},
		"a DROP named twice":            {ElidedDrops: [][]byte{dropId, dropId}},
	} {
		if _, err := EncodeEvsReseedAbsent(absent, EvsBatchMaxRecordByteCount); !errors.Is(err, ErrEvsPushInvalid) {
			t.Errorf("%s written: %v", name, err)
		}
		encoded, err := proto.Marshal(absent)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeEvsReseedAbsent(encoded); !errors.Is(err, ErrEvsPushInvalid) {
			t.Errorf("%s read: %v", name, err)
		}
	}

	many := &protocol.EvsReseedAbsent{}
	for i := range EvsReseedAbsentMaxSegmentCount {
		many.Segments = append(many.Segments, &protocol.EvsAbsentSegment{SegmentId: evsTestBytes(fmt.Sprint("absent ", i), 32)})
	}
	listed := evsTestReseedAbsentBytes(t, many)
	if decoded, err := DecodeEvsReseedAbsent(listed); err != nil || decoded.GetUnlisted() || len(decoded.GetSegments()) != EvsReseedAbsentMaxSegmentCount {
		t.Fatalf("a list at its bound: %d segments, %v", len(decoded.GetSegments()), err)
	}
	past := proto.Clone(many).(*protocol.EvsReseedAbsent)
	past.Segments = append(past.Segments, &protocol.EvsAbsentSegment{SegmentId: segmentId})
	unlisted := func(name string, absent *protocol.EvsReseedAbsent, room int) {
		t.Helper()
		encoded, err := EncodeEvsReseedAbsent(absent, room)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(encoded) != evsReseedAbsentUnlistedByteCount {
			t.Errorf("%s: %d bytes", name, len(encoded))
		}
		if decoded, err := DecodeEvsReseedAbsent(encoded); err != nil || !decoded.GetUnlisted() || len(decoded.GetSegments()) != 0 {
			t.Errorf("%s reads %v: %v", name, decoded, err)
		}
	}
	unlisted("a list past its bound", past, EvsBatchMaxRecordByteCount)
	unlisted("a list past its record's room", many, len(listed)-1)
	encodedPast, err := proto.Marshal(past)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeEvsReseedAbsent(encodedPast); !errors.Is(err, ErrEvsPushInvalid) {
		t.Errorf("a list past its bound read: %v", err)
	}

	// the largest record a client builds of a push still names its absent content
	framed := &EvsBatchRecord{Type: protocol.EvsBatchRecordType_EVS_BATCH_RESEED, Absent: []byte{0x18, 0x01}}
	framed.Body = EvsPushRecordBody(nil, make([]byte, EvsBatchMaxRecordByteCount-evsBatchPushFramingByteCount))
	if tail := (&EvsBatchRecordTail{PurgeList: []byte{0x10, 0x01}}); !EvsBatchRecordFits(framed, tail) {
		t.Errorf("a push of the most bytes a client gives one does not fit once its re-seed names absent content: %d", framed.ByteCount())
	}
}
