// The proofs' settings: the header block's cut (DESIGN-DETAILS 3.2.4) and a record's role by position (3.2.5).

package smtpproof

import (
	"slices"
	"testing"
)

// The cut, by length alone: the head, then rests, the last moved up to its minimum; every cut is one the edge accepts,
// and at the prover's own size every block is one record.
func TestHeaderCutsCoverTheBlock(t *testing.T) {
	settings := DefaultProofSettings()
	for _, c := range []struct {
		length int
		head   int
		rest   int
		want   []int
	}{
		{length: 4, head: 831, rest: 1215, want: []int{4}},
		{length: 831, head: 831, rest: 1215, want: []int{831}},
		{length: 832, head: 831, rest: 1215, want: []int{828, 4}},
		{length: 4095, head: 831, rest: 1215, want: []int{831, 1215, 1215, 834}},
		{length: 2048, head: 831, rest: 1215, want: []int{831, 1213, 4}},
		{length: settings.HeaderBlockMaxByteCount, head: settings.RecordContentMaxByteCount, rest: settings.RecordContentMaxByteCount, want: []int{settings.HeaderBlockMaxByteCount}},
	} {
		sizes, err := settings.headerCut(c.length, c.head, c.rest)
		if err != nil || !slices.Equal(sizes, c.want) {
			t.Errorf("%d octets: %v, %v, want %v", c.length, sizes, err, c.want)
		}
	}
	for _, recordBytes := range []int{1024, 2048, settings.RecordContentMaxByteCount} {
		for length := settings.HeaderLastRecordMinByteCount; length <= settings.HeaderBlockMaxByteCount; length += 1 {
			sizes, err := settings.headerCut(length, recordBytes, recordBytes)
			if err != nil {
				t.Fatalf("%d octets in records of %d: %v", length, recordBytes, err)
			}
			sum := 0
			for _, size := range sizes {
				sum += size
			}
			if sum != length || !settings.headerCutAccepted(sizes) || len(sizes) != (length+recordBytes-1)/recordBytes {
				t.Fatalf("%d octets in records of %d: %v", length, recordBytes, sizes)
			}
		}
	}
	for _, length := range []int{0, 3, settings.HeaderBlockMaxByteCount + 1} {
		if _, err := settings.headerCut(length, 1024, 1024); err == nil {
			t.Errorf("%d octets cut", length)
		}
	}
	if _, err := settings.headerCut(4095, settings.HeaderRecordMinByteCount-1, 1024); err == nil {
		t.Error("a header record shorter than one may be")
	}
}

// The edge's rule for a cut it did not make: a record of 127 octets that is not the last is refused, so
// no literal straddles two boundaries; a last record under 4 octets is too.
func TestHeaderCutsTheEdgeRefuses(t *testing.T) {
	settings := DefaultProofSettings()
	for _, c := range []struct {
		sizes    []int
		accepted bool
	}{
		{sizes: []int{128, 4}, accepted: true},
		{sizes: []int{127, 4}},
		{sizes: []int{128, 127, 4}},
		{sizes: []int{128, 3}},
		{sizes: []int{4}, accepted: true},
		{sizes: nil},
		{sizes: slices.Repeat([]int{128}, 17)},
	} {
		if accepted := settings.headerCutAccepted(c.sizes); accepted != c.accepted {
			t.Errorf("%v: accepted %t", c.sizes, accepted)
		}
	}
}

// 3.2.5's table: a record's role is its position, from f, and the header block's record count once named.
func TestRecordRoleAtFollowsPosition(t *testing.T) {
	for _, mode := range []uint32{partModeBdat, partModeData} {
		want := []recordRole{recordRoleEhlo, recordRoleMail, recordRoleRcpt, recordRoleRcpt, recordRoleBdat, recordRoleHeaderBlock, recordRoleHeaderBlock, recordRoleHeaderBlock, recordRoleBody, recordRoleBody}
		if mode == partModeData {
			want[4] = recordRoleData
		}
		for offset, role := range want {
			got, err := recordRoleAt(uint64(offset), 2, mode, 3)
			if err != nil || got != role {
				t.Errorf("mode %d offset %d: %d, %v", mode, offset, got, err)
			}
		}
		// past the envelope, nothing has a role until the count is named
		if _, err := recordRoleAt(5, 2, mode, 0); err == nil {
			t.Errorf("mode %d: a header record before its count", mode)
		}
		if role, err := recordRoleAt(4, 2, mode, 0); err != nil || (role != recordRoleBdat && role != recordRoleData) {
			t.Errorf("mode %d: the command at the envelope's end: %d, %v", mode, role, err)
		}
	}
	if _, err := recordRoleAt(4, 2, partModeNone, 3); err == nil {
		t.Error("a record at the envelope's end with no mode")
	}
	if _, err := recordRoleAt(0, 0, partModeBdat, 1); err == nil {
		t.Error("a transaction with no recipient")
	}
}
