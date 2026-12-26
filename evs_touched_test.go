//go:build !ios_extension

package sidecar

// Which files another device's pushes touched since a device's last look (evs_touched.go).

import (
	"context"
	"testing"
)

// A device that holds a directory's files learns from the ref's own statements which of them another device's pushes
// touched since its last look, and nothing of the rest. A mark the log does not lead on from tells it nothing, so it
// reads everything.
func TestEvsTouchedSinceNamesWhatPushesTouched(t *testing.T) {
	writer := newEvsTestWriter(t)
	for _, path := range []string{"bw/aa/1", "bw/aa/2", "bw/ab/1", "i/1"} {
		if _, err := writer.write(t, path, []byte("first")); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	reader := writer.otherWriter(t, "touched reader").repo
	marked := func() *evsHeadMark {
		t.Helper()
		listing, err := reader.List(ctx, &EvsReadArgs{Path: "bw"})
		if err != nil {
			t.Fatal(err)
		}
		mark := reader.headMark(listing)
		if mark == nil {
			t.Fatal("a listing of the ref's head gives no mark")
		}
		return mark
	}
	check := func(what string, touched *evsTouched, want map[string]bool) {
		t.Helper()
		if touched == nil {
			t.Fatalf("%s: nothing could be told", what)
		}
		for path, wanted := range want {
			if touched.touches(path) != wanted {
				t.Errorf("%s: %s counts as touched: %t", what, path, !wanted)
			}
		}
	}
	first := marked()
	check("no push", reader.touchedSince(ctx, first, marked(), nil), map[string]bool{"bw": false, "bw/aa/1": false, "i/1": false})
	for _, path := range []string{"bw/aa/1", "bw/ac/1", "i/1"} {
		if _, err := writer.write(t, path, []byte("second")); err != nil {
			t.Fatal(err)
		}
	}
	second := marked()
	check("three pushes", reader.touchedSince(ctx, first, second, nil), map[string]bool{
		"bw": true, "bw/aa": true, "bw/aa/1": true, "bw/aa/2": false, "bw/ab": false, "bw/ab/1": false, "bw/ac": true, "bw/ac/1": true, "i/1": true,
	})
	own := func(version uint64) bool { return version == first.version+2 }
	check("the second of them the reader's own", reader.touchedSince(ctx, first, second, own), map[string]bool{
		"bw": true, "bw/aa": true, "bw/aa/1": true, "bw/ac": false, "bw/ac/1": false, "i/1": true,
	})
	forked := *first
	forked.chain[0] ^= 1
	erased := *first
	erased.erasureVersion += 1
	for what, touched := range map[string]*evsTouched{
		"no mark":                     reader.touchedSince(ctx, nil, second, nil),
		"a mark past the head":        reader.touchedSince(ctx, second, first, nil),
		"an ERASE since":              reader.touchedSince(ctx, &erased, second, nil),
		"a mark on another history":   reader.touchedSince(ctx, &forked, second, nil),
		"a mark of the head's number": reader.touchedSince(ctx, &evsHeadMark{refId: second.refId, version: second.version}, second, nil),
	} {
		if !touched.touches("bw/ab/1") {
			t.Errorf("%s: a file counts as untouched", what)
		}
	}
}

// The read record of a file that no push touched between two heads is raised to the second one, its entry as it was.
// It is left where it stands when it isn't the first head's, when the ref was re-seeded meanwhile, and when the second
// head is none, another ref's or above what this device pinned.
func TestEvsRaiseUntouchedRaisesOnlyTheFirstHeadsRecord(t *testing.T) {
	writer := newEvsTestWriter(t)
	names := []string{"raised", "forked", "again", "reseeded", "no-head", "other-ref", "past-pin", "unread"}
	for _, name := range names {
		if _, err := writer.write(t, "f/"+name, []byte("first")); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	reader := writer.otherWriter(t, "raising reader").repo
	pins := reader.client.pins
	read := func(name string) *evsHeadMark {
		t.Helper()
		result, err := reader.read(ctx, writer.world.refId, []string{"f/" + name}, 0, false)
		if err != nil {
			t.Fatal(err)
		}
		result.objects.close()
		mark := reader.headMarkAt(result.refId, result.head.Version, result.head.Chain)
		if mark == nil {
			t.Fatalf("the head %s was read at gives no mark", name)
		}
		return mark
	}
	var first *evsHeadMark
	for _, name := range names[:len(names)-1] {
		first = read(name)
	}
	reseedCount := pins.reseedCount(reader.repoId, first.refId)
	if _, err := writer.write(t, "g/other", []byte("second")); err != nil {
		t.Fatal(err)
	}
	second := read("again")
	forked, otherRef, past := *first, *second, *second
	forked.chain[0] ^= 1
	otherRef.refId = evsTestId("another ref")
	past.version += 1
	for _, test := range []struct {
		name        string
		read        *evsHeadMark
		head        *evsHeadMark
		reseedCount uint64
		raised      bool
	}{
		{name: "raised", read: first, head: second, reseedCount: reseedCount, raised: true},
		{name: "forked", read: &forked, head: second, reseedCount: reseedCount},
		{name: "again", read: first, head: second, reseedCount: reseedCount},
		{name: "reseeded", read: first, head: second, reseedCount: reseedCount + 1},
		{name: "no-head", read: first, reseedCount: reseedCount},
		{name: "other-ref", read: first, head: &otherRef, reseedCount: reseedCount},
		{name: "past-pin", read: first, head: &past, reseedCount: reseedCount},
		{name: "unread", read: first, head: second, reseedCount: reseedCount},
	} {
		before, held, err := pins.ReadRecord(reader.repoId, first.refId, "f/"+test.name)
		if err != nil || held != (test.name != "unread") {
			t.Fatalf("%s: a record %t before, %v", test.name, held, err)
		}
		if raised := reader.raiseUntouched("f/"+test.name, test.read, test.head, test.reseedCount); raised != test.raised {
			t.Errorf("%s: raised %t", test.name, raised)
		}
		after, stands, err := pins.ReadRecord(reader.repoId, first.refId, "f/"+test.name)
		if err != nil || stands != held {
			t.Fatalf("%s: a record %t after, %v", test.name, stands, err)
		}
		if !held {
			continue
		}
		want := *before
		if test.raised {
			want.PinVersion, want.PinChain = second.version, &second.chain
		}
		if after.PinVersion != want.PinVersion || *after.PinChain != *want.PinChain || after.EntryVersion != want.EntryVersion ||
			after.CommitVersion != want.CommitVersion || after.Floor != want.Floor || after.PinEpoch != want.PinEpoch {
			t.Errorf("%s: the record %+v, want %+v", test.name, after, &want)
		}
	}
}
