//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import "testing"

// A part that is gone from a file is its own on what another file's line says by the heading that both stand under, or by half of
// the words. A word or two that all lines have make none.
func TestAPartIsAFilesOwnByItsHeadingOrItsWords(t *testing.T) {
	for _, one := range []struct {
		what    string
		gone    []string
		came    string
		heading string
		want    bool
	}{
		{what: "the heading", gone: []string{"## Without oars", "Stay at home."}, came: "Take the bus.", heading: "without oars", want: true},
		{what: "a line that ends with a colon", gone: []string{"Without oars:", "Stay at home."}, came: "Take the bus.", heading: "without oars", want: true},
		{what: "the words", gone: []string{"- two lamps for the boat"}, came: "two ropes for the boat", want: true},
		{what: "another ending", gone: []string{"- a lamp, green glass"}, came: "lamps of green tin", want: true},
		{what: "the articles alone", gone: []string{"the oars are in the shed"}, came: "the lamp hangs over the door"},
		{what: "one word", gone: []string{"- red paint"}, came: "red wool and needles"},
		{what: "numbers", gone: []string{"- 200 100 50"}, came: "200 100 50 25"},
		{what: "another heading", gone: []string{"## Winter", "Drain the tank."}, came: "Take the bus.", heading: "without oars"},
		{what: "no heading at all", gone: []string{"Drain the tank."}, came: "Take the bus."},
	} {
		if got := harnessIsOwnPart(one.gone, one.came, one.heading); got != one.want {
			t.Errorf("%s: %t", one.what, got)
		}
	}
	lines := []string{"# Boat", "- a sail", "Spare:", "- an oar: long", "- a rope"}
	for at, want := range []string{"boat", "boat", "spare", "spare", "spare"} {
		if got := harnessHeadingOver(lines, at); got != want {
			t.Errorf("line %d stands under %q, not %q", at+1, got, want)
		}
	}
	if got := harnessHeadingOver([]string{"- a sail"}, 0); got != "" {
		t.Errorf("a line under nothing stands under %q", got)
	}
}
