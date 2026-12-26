package sidecar

// The segment ranges a read keeps (evsReadObjects): evs answers a segment's header and the first record behind it as
// two aligned ranges that start alike, in whatever order the read named them (§11.9's rounds row).

import (
	"bytes"
	"io"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A chain with two records in one segment names the header beside each. The header's short range, coming after the
// first record's longer one, must not take its place. A slot read again is replaced, however short.
func TestEvsReadObjectsKeepTheLongerOfTwoRangesOfASegment(t *testing.T) {
	client := &EvsClient{args: &EvsClientArgs{Store: newEvsTestStore(t)}, settings: DefaultEvsSettings()}
	const align = 64 * 1024
	segment := make([]byte, 6*align)
	for i := range segment {
		segment[i] = byte(i>>16) ^ byte(i>>8) ^ byte(i)
	}
	segmentId := bytes.Repeat([]byte{0x21}, 32)
	add := func(objects *evsReadObjects, from int, through int) {
		t.Helper()
		// frames of a part each, as evs streams a range
		for at := from; at < through; at += align {
			if err := objects.add(&protocol.EvsReadObject{
				Kind: protocol.EvsReadObjectKind_EVS_READ_OBJECT_SEGMENT, Id: segmentId, Offset: uint32(at), Body: segment[at:min(through, at+align)],
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	check := func(objects *evsReadObjects) {
		t.Helper()
		for _, want := range [][2]int{{0, 88}, {88, 3*align + 5}, {3*align + 5, 5 * align}} {
			reader, ok := objects.segmentRange(segmentId, uint32(want[0]), uint32(want[1]-want[0]))
			if !ok {
				t.Fatalf("the read lost [%d, %d) of the segment", want[0], want[1])
			}
			if got, err := io.ReadAll(reader); err != nil || !bytes.Equal(got, segment[want[0]:want[1]]) {
				t.Fatalf("the read holds %d other bytes of [%d, %d): %v", len(got), want[0], want[1], err)
			}
		}
	}

	one := newEvsReadObjects(client)
	defer one.close()
	add(one, 0, align)
	add(one, 0, 4*align)
	add(one, 0, align)
	add(one, 3*align, 5*align)
	if err := one.finish(); err != nil {
		t.Fatal(err)
	}
	check(one)

	// a later round's header range over what an earlier one held
	later := newEvsReadObjectsWithin(client, one.blobBudget())
	add(later, 0, align)
	if err := later.finish(); err != nil {
		t.Fatal(err)
	}
	one.merge(later)
	check(one)

	slotId := bytes.Repeat([]byte{0x22}, 16)
	for _, body := range []string{"a slot of two keys", "one key"} {
		if err := one.add(&protocol.EvsReadObject{Kind: protocol.EvsReadObjectKind_EVS_READ_OBJECT_SLOT, Id: slotId, Body: []byte(body)}); err != nil {
			t.Fatal(err)
		}
		if err := one.finish(); err != nil {
			t.Fatal(err)
		}
		if held, ok := one.slot(slotId); !ok || string(held) != body {
			t.Fatalf("the read holds the slot as %q, not %q", held, body)
		}
	}
}

// A chain's records may lie in one segment, whose header is asked for once, and a version seen twice adds nothing.
func TestEvsReadMissingAsksForASegmentsHeaderOnce(t *testing.T) {
	objects := newEvsReadObjects(&EvsClient{args: &EvsClientArgs{Store: newEvsTestStore(t)}, settings: DefaultEvsSettings()})
	defer objects.close()
	one, other := bytes.Repeat([]byte{0x31}, 32), bytes.Repeat([]byte{0x32}, 32)
	entry, want := &protocol.EvsEntryVersion{}, [][3]uint32{}
	for _, record := range []struct {
		segmentId []byte
		offset    uint32
		header    bool
	}{
		{segmentId: one, offset: 4096, header: true},
		{segmentId: one, offset: 8192},
		{segmentId: other, offset: 4096, header: true},
	} {
		entry.Chain = append(entry.Chain, &protocol.EvsLocator{
			Kind: uint32(protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT), Id: record.segmentId, Offset: record.offset, Length: 1024,
		})
		if record.header {
			want = append(want, [3]uint32{uint32(record.segmentId[0]), 0, evsSegmentKeyedHeaderByteCount})
		}
		want = append(want, [3]uint32{uint32(record.segmentId[0]), record.offset, 1024})
	}
	missing := &evsReadMissing{}
	for range 2 {
		if err := missing.add(objects, entry); err != nil {
			t.Fatal(err)
		}
	}
	asked := [][3]uint32{}
	for _, wanted := range missing.ranges {
		asked = append(asked, [3]uint32{uint32(wanted.GetSegmentId()[0]), wanted.GetOffset(), wanted.GetLength()})
	}
	if !slices.Equal(asked, want) {
		t.Errorf("the read asks for %v, want %v", asked, want)
	}
}
