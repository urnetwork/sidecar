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
