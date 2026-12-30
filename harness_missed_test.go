//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"strings"
	"testing"
)

// A replacement that fits nothing says so first, and where what it looked for nearly stands.
func TestAReplacementThatFitsNothingSaysWhatIsNear(t *testing.T) {
	world := newTestNoteWorld(t)
	own := world.network.identity.SidecarId
	world.repo.put("mast.yml", "mast:\n  length: 20,\n  colour: 30\n- Buy new rope\n- Oil the lamp [new]\n", own, &EvsPushProvenance{})
	for _, one := range []struct {
		pattern, want string
	}{
		{"length: 20,\\n  colour: 30", " fits s/length: 20,\\n  colour: 30/x/. sed takes one line at a time, and that text stands on 2:\n  2  \"  length: 20,\"\n  3  \"  colour: 30\""},
		{"length: 20,\\n  colour: 40", " fits s/length: 20,\\n  colour: 40/x/. sed takes one line at a time, and the pattern has a line end in it"},
		{"the rope is new now", ` fits s/the rope is new now/x/. The nearest is line 4: "- Buy new rope"`},
		{"- Oil the lamp [new]", ` fits s/- Oil the lamp [new]/x/. The nearest is line 5: "- Oil the lamp [new]"`},
		{"colur", ` fits s/colur/x/. The nearest is line 3: "  colour: 30"`},
		// nothing near, and one word of many
		{"paint", " fits s/paint/x/"},
		{"paint for the boats of Oren, new", " fits s/paint for the boats of Oren, new/x/"},
	} {
		_, result := world.answer(t, "sed -i", func(script *testNoteScript) {
			script.read(world.repoId, "mast.yml")
			script.script.Watch.Unchanged("/evs/shed/mast.yml", "s/"+one.pattern+"/x/", []string{one.pattern})
		})
		if want := "Nothing was changed: no line of /evs/shed/mast.yml" + one.want; result.Changed != want {
			t.Errorf("%q:\ngot  %q\nwant %q", one.pattern, result.Changed, want)
		}
		if text := result.text(); text[:len("[sidecar] Nothing was changed")] != "[sidecar] Nothing was changed" {
			t.Errorf("it begins %q", text)
		}
	}
	// where sed did more than replace
	_, result := world.answer(t, "sed -i", func(script *testNoteScript) {
		script.script.Watch.Unchanged("/evs/shed/mast.yml", "", []string{"Buy old rope"})
	})
	if want := `Nothing was changed: sed left /evs/shed/mast.yml as it was. The nearest is line 4: "- Buy new rope"`; result.Changed != want {
		t.Errorf("got %q", result.Changed)
	}
}

// The nearest line is cut where it is long, and what the person hid is out of it before that.
func TestTheNearestLineHidesWhatThePersonHid(t *testing.T) {
	secret := "lantern " + strings.Repeat("k", 600)
	check := func(text string) string { return strings.ReplaceAll(text, secret, "[hidden]") }
	for pattern, want := range map[string]string{
		"the door code is new": `The nearest is line 2: "the door code is [hidden]"`,
		"door\\nthe door code": "sed takes one line at a time, and that text stands on 2:\n  1  \"at the door\"\n  2  \"the door code is [hidden]\"",
	} {
		noter := &harnessShellNoter{seen: &harnessShellSeen{settings: DefaultHarnessShellNoteSettings(), check: check, missed: []string{pattern}}}
		if got := noter.missed("at the door\nthe door code is " + secret + "\n"); got != want {
			t.Errorf("%q: got %q, want %q", pattern, got, want)
		}
	}
}
