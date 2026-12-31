//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"slices"
	"strings"
	"testing"
)

// SKL-19. An edit whose text isn't in the file says so with the place that comes nearest, and says all that is wrong at once.
// The model that reads only that the text "must match exactly" tries the same words again.
func TestHarnessEditSaysWhatIsWrongWithItsText(t *testing.T) {
	const boat = "mast:\n\theight 12 m\n\twood: oak\nIts sail is blue and hangs dry.\nrope\nrope\n"
	edit := func(pairs ...string) (edits []*harnessEditReplacement) {
		for i := 0; i < len(pairs); i += 2 {
			edits = append(edits, &harnessEditReplacement{OldText: pairs[i], NewText: pairs[i+1]})
		}
		return edits
	}
	for name, one := range map[string]struct {
		content string
		edits   []*harnessEditReplacement
		want    string
	}{
		"the same twice":     {content: boat, edits: edit("oak", "oak"), want: "Nothing was changed: oldText and newText are the same"},
		"each the same":      {content: boat, edits: edit("oak", "oak", "blue", "blue"), want: "Nothing was changed: in each edit oldText and newText are the same"},
		"white space":        {content: boat, edits: edit("mast:\n    height 12 m", "mast: none"), want: "Nothing was changed: oldText isn't in boat.md as it is written. The nearest differs only in white space, lines 1 to 2:\nmast:\n\theight 12 m"},
		"space within words": {content: boat, edits: edit("wood:oak", "wood: ash"), want: "Nothing was changed: oldText isn't in boat.md as it is written. The nearest differs only in white space, line 3:\n\twood: oak"},
		"other words":        {content: boat, edits: edit("sail is red and hangs", "sail is gone"), want: "Nothing was changed: oldText isn't in boat.md as it is written. The nearest is line 4:\nIts sail is blue and hangs dry."},
		"nothing like it":    {content: boat, edits: edit("anchor of iron", "none"), want: "Nothing was changed: boat.md has no text like oldText"},
		"an empty file":      {content: "\n", edits: edit("oak", "ash"), want: "Nothing was changed: boat.md is empty"},
		"no text":            {content: boat, edits: edit("", "ash"), want: "Nothing was changed: oldText is empty. It is the text of boat.md that newText takes the place of. To add newText and replace nothing, give after, before or atEnd"},
		"twice there":        {content: boat, edits: edit("rope", "chain"), want: "Nothing was changed: oldText stands 2 times in boat.md, in lines 5 and 6. Give more of the text around the one that you mean"},
		"two at once":        {content: boat, edits: edit("rope", "chain", "oak", "ash", "iron", "tin"), want: "Nothing was changed: edits[0].oldText stands 2 times in boat.md, in lines 5 and 6. Give more of the text around the one that you mean\nboat.md has no text like edits[2].oldText"},
		"one over another":   {content: boat, edits: edit("wood: oak", "", "oak", "ash"), want: "Nothing was changed: edits[0] and edits[1] overlap in boat.md. Make one edit of them"},
		// the file has the two characters itself, so that they may be meant
		"a \\n of its own": {content: "say \"a\\n\"\nport\nstar\n", edits: edit(`port\nstar`, "red"), want: "Nothing was changed: oldText isn't in boat.md as it is written. The nearest is line 2:\nport"},
		"\\n fits twice":   {content: "port\nstar\nport\nstar\n", edits: edit(`port\nstar`, "red"), want: "Nothing was changed: oldText isn't in boat.md as it is written. The nearest is line 1:\nport"},
	} {
		if edited, readSo, err := harnessApplyEdits(one.content, one.edits, "boat.md"); err == nil || err.Error() != one.want || edited != "" || readSo != nil {
			t.Errorf("%s: %q, %q, %v\nwant %s", name, edited, readSo, err, one.want)
		}
	}
	for _, pairs := range [][]string{{`port\nstar`, `red\ngreen`}, {"port\nstar", "red\ngreen"}} {
		edited, readSo, err := harnessApplyEdits("bow\nport\nstar\n", edit(pairs...), "boat.md")
		if err != nil || edited != "bow\nred\ngreen\n" || slices.Contains(readSo, harnessEditLineEndNote) != strings.Contains(pairs[0], `\n`) {
			t.Errorf("%q: %q, %q, %v", pairs, edited, readSo, err)
		}
	}
	// a file's own [sidecar] line is taken as a model was shown it, but as it is written where the file has it so
	for _, one := range []struct {
		content, want string
		isReadSo      bool
	}{
		{content: "port\n[sidecar] exit 0\n", want: "port\n[sidecar] exit 3\n", isReadSo: true},
		{content: "> [sidecar] exit 0\n[sidecar] exit 0\n", want: "> [sidecar] exit 3\n[sidecar] exit 0\n"},
		{content: "[sidecar] exit 0\n[sidecar] exit 0\n"},
	} {
		edited, readSo, err := harnessApplyEdits(one.content, edit("> [sidecar] exit 0", "> [sidecar] exit 3"), "boat.md")
		if edited != one.want || (err == nil) != (one.want != "") || slices.Contains(readSo, harnessEditQuoteNote) != one.isReadSo {
			t.Errorf("%q: %q, %q, %v", one.content, edited, readSo, err)
		}
	}
	// what newText has of the two characters stays, where oldText is taken as it is written
	if edited, readSo, err := harnessApplyEdits("say hello\n", edit("hello", `"hello\n"`), "boat.py"); err != nil || edited != "say \"hello\\n\"\n" || readSo != nil {
		t.Errorf("%q, %q, %v", edited, readSo, err)
	}
}

// A refusal stays within what a refused call may answer with, and leaves out the lines of a file that others wrote.
func TestHarnessEditRefusalIsBounded(t *testing.T) {
	long := "the keel " + strings.Repeat("é", 4000) + "\n"
	edits := []*harnessEditReplacement{}
	for range 40 {
		edits = append(edits, &harnessEditReplacement{OldText: "the  keel", NewText: "x"})
	}
	_, _, err := harnessApplyEdits(long, edits, "/evs/boat/"+strings.Repeat("deep/", 30)+"keel.md")
	if err == nil || DefaultHarnessSettings().ToolRefusalByteCount < len(err.Error()) || !strings.Contains(err.Error(), "\nand ") {
		t.Errorf("%d bytes: %v", len(err.Error()), err)
	}
	_, _, err = harnessApplyEdits(long, edits[:1], "keel.md")
	if err == nil || !strings.Contains(err.Error(), "more bytes]") || !strings.Contains(err.Error(), "\nthe keel é") {
		t.Errorf("%v", err)
	}
	if outside := harnessEditErrorOutside(err).Error(); outside != "Nothing was changed: oldText isn't in keel.md as it is written. The nearest differs only in white space, line 1" {
		t.Errorf("a file of others: %s", outside)
	}
}

// SKL-19. On a path of /evs an edit answers the same, is told how its text was read, and shows nothing of a file that others
// wrote where no untrusted marks stand around it.
func TestHarnessEditOfTheNetworkSaysHowItReadItsText(t *testing.T) {
	world := newHarnessPlaceWriteTestWorld(t)
	world.workshop.put("rig.md", "port\nstar\n", world.network.identity.SidecarId, &EvsPushProvenance{})
	log := harnessCollect(t, world.agent)
	world.calls(t,
		[3]string{"rig", "edit", `{"path":"/evs/workshop/rig.md","edits":[{"oldText":"port\\nstar","newText":"red\\ngreen"}]}`},
		[3]string{"same", "edit", `{"path":"/evs/workshop/contact.md","edits":[{"oldText":"nine","newText":"nine"}]}`},
		[3]string{"near", "edit", `{"path":"/evs/choir/trip.md","edits":[{"oldText":"the bus leaves  at nine","newText":"b"}]}`})
	events := log.until(t, HarnessEventAgentSettled)
	rig := harnessToolResultOf(t, events, "rig")
	if file := world.workshop.files["rig.md"]; rig.IsError() || string(file.content) != "red\ngreen\n" || rig.callRead() != "[sidecar] The call was read so: "+harnessEditLineEndNote+"." {
		t.Errorf("answered %q, %q; the file holds %q", rig.Text(), rig.callRead(), file.content)
	}
	if same := harnessToolResultOf(t, events, "same"); same.Text() != "Nothing was changed: oldText and newText are the same" {
		t.Errorf("an edit to the same: %q", same.Text())
	}
	near := harnessToolResultOf(t, events, "near").Text()
	if !strings.Contains(near, "differs only in white space, line 1") || strings.Contains(near, "bus") {
		t.Errorf("an outside file: %q", near)
	}
}
