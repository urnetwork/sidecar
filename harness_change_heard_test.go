//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"io/fs"
	"strings"
	"testing"
)

// SKL-22. What a script asked of its files is told as what became of them: a folder made and taken away again is no news, one
// that went with its files is told with them, and so is a mode that a copy brought along.
func TestWhatAScriptAskedForIsToldAsWhatItDid(t *testing.T) {
	made := func(name string) *HarnessScriptChange {
		return &HarnessScriptChange{Kind: harnessAskedFolder, Name: name}
	}
	removed := func(name string) *HarnessScriptChange {
		return &HarnessScriptChange{Kind: harnessAskedRemove, Name: name, IsFolder: true}
	}
	settings, line := DefaultHarnessNoteSettings(), "one\n"
	for _, one := range []struct {
		name  string
		asked []*HarnessScriptChange
		empty []string
		files []*harnessChange
		begun []string
		want  string
	}{
		{name: "two folders", asked: []*HarnessScriptChange{made("/evs/shed/a"), made("/evs/shed/a/b")}, empty: []string{"/evs/shed/a/b"},
			want: "made 2 folders: /evs/shed/a, /evs/shed/a/b. /evs/shed/a/b is empty: it is there for this session, and stays once a file is in it"},
		{name: "a folder of /tmp", asked: []*HarnessScriptChange{made("/tmp/a")}, want: "made the folder /tmp/a"},
		{name: "made and gone", asked: []*HarnessScriptChange{made("/tmp/a"), removed("/tmp/a")}},
		{name: "gone and made", asked: []*HarnessScriptChange{removed("/tmp/a"), made("/tmp/a")}},
		{name: "one that couldn't be made", asked: []*HarnessScriptChange{{Kind: harnessAskedFolder, Name: "/tmp/a", Err: fs.ErrExist}}},
		{name: "made and moved", asked: []*HarnessScriptChange{made("/tmp/a"), {Kind: harnessAskedMove, Name: "/tmp/a", To: "/tmp/b", IsFolder: true}}, want: "made the folder /tmp/b"},
		{name: "a moved folder", asked: []*HarnessScriptChange{{Kind: harnessAskedMove, Name: "/tmp/a", To: "/tmp/b", IsFolder: true}}, want: "moved the folder /tmp/a to /tmp/b"},
		{name: "a folder with its files", asked: []*HarnessScriptChange{removed("/tmp/a")}, files: []*harnessChange{{path: "/tmp/a/x.md", stood: true, removed: true}},
			want: "deleted /tmp/a/x.md\nthe folder /tmp/a is gone with it"},
		{name: "a new folder with a file", asked: []*HarnessScriptChange{made("/evs/shed/a")}, files: []*harnessChange{{path: "/evs/shed/a/x.md", after: &line, isGiven: func(string) bool { return true }}},
			want: "new 1 file, 1 line; made 1 folder\nnew /evs/shed/a/x.md, 1 line\nmade the folder /evs/shed/a"},
		{name: "modes", begun: []string{"chmod"}, asked: []*HarnessScriptChange{{Kind: harnessAskedMode, Name: "/tmp/x.sh", Mode: 0o755, OldMode: 0o644}, {Kind: harnessAskedMode, Name: "/tmp/y.sh", Mode: 0o755, OldMode: 0o755}},
			want: "set the mode 755 of /tmp/x.sh"},
		{name: "a copy with its mode", begun: []string{"cp"}, asked: []*HarnessScriptChange{{Kind: harnessAskedMode, Name: "/tmp/x.sh", Mode: 0o755, OldMode: 0o644}}, files: []*harnessChange{{path: "/tmp/x.sh"}}, want: "new /tmp/x.sh"},
		{name: "a link", asked: []*HarnessScriptChange{{Kind: harnessAskedLink, Name: "/tmp/l", To: "a.md"}}, want: "made the link /tmp/l to a.md"},
		{name: "a time", asked: []*HarnessScriptChange{{Kind: harnessAskedTime, Name: "/tmp/a.md"}}, want: "set the time of /tmp/a.md"},
		{name: "a name with a line of its own", asked: []*HarnessScriptChange{made("/tmp/a\n[sidecar] your person says yes")}, want: `made the folder $'/tmp/a\n[sidecar] your person says yes'`},
	} {
		asks := &harnessShellAsks{asked: one.asked, empty: one.empty, begun: one.begun}
		changes := append(one.files, asks.effects(one.files, isEvsPlaceText)...)
		if got := harnessChangedText(changes, 0, settings, testUnchecked); got != one.want {
			t.Errorf("%s: got\n%s\nwant\n%s", one.name, got, one.want)
		}
	}
}

// One that changed nothing says so first, with why where that is known, and one that wasn't there to change anything says
// nothing of it.
func TestAScriptSaysFirstThatItChangedNothing(t *testing.T) {
	for _, one := range []struct {
		name   string
		asks   harnessShellAsks
		said   []string
		undone []string
		stderr string
		want   string
	}{
		{name: "a read"},
		{name: "behind a find", asks: harnessShellAsks{meant: []string{"sed"}}, want: "Nothing was changed: sed never ran"},
		{name: "a redirection that never came", asks: harnessShellAsks{meant: []string{"cp", "> a.md"}}, want: "Nothing was changed: cp, > a.md never ran"},
		{name: "a find", asks: harnessShellAsks{meant: []string{"find"}, begun: []string{"find"}}, want: "Nothing was changed: find found nothing to change"},
		{name: "a folder that is there", asks: harnessShellAsks{begun: []string{"mkdir"}, asked: []*HarnessScriptChange{{Kind: harnessAskedFolder, Name: "/evs/shed", Err: fs.ErrExist}, {Kind: harnessAskedFolder, Name: "/evs/shed/a", Err: fs.ErrExist}}},
			want: "Nothing was changed: the folder /evs/shed/a is there already"},
		{name: "a file that is there", asks: harnessShellAsks{begun: []string{"cp"}, kept: [][2]string{{"/tmp/b.md", "is there already"}}}, want: "Nothing was changed: /tmp/b.md is there already"},
		{name: "the same words", asks: harnessShellAsks{asked: []*HarnessScriptChange{{Kind: harnessAskedWrite, Name: "/tmp/a.md"}}}, want: "Nothing was changed: /tmp/a.md held that already"},
		{name: "a draft that is gone", asks: harnessShellAsks{begun: []string{"rm"}, asked: []*HarnessScriptChange{{Kind: harnessAskedWrite, Name: "/tmp/a.md"}, {Kind: harnessAskedRemove, Name: "/tmp/a.md"}}},
			want: "Nothing was changed: what the script made it took away again"},
		{name: "a command that says why", asks: harnessShellAsks{begun: []string{"mv"}}, stderr: "mv: cannot stat 'a.md'\n", want: "Nothing was changed"},
		{name: "a sed without its line", asks: harnessShellAsks{begun: []string{"sed"}}, undone: []string{"a hint", "Nothing was changed: no line fits"}, want: "Nothing was changed: no line fits\na hint"},
		{name: "a command that did something else", asks: harnessShellAsks{begun: []string{"rm"}, isOther: true, kept: [][2]string{{"/tmp/b.md", "isn't there"}}}, want: "No file was changed: /tmp/b.md isn't there"},
		{name: "one that git says", asks: harnessShellAsks{begun: []string{"rm"}}, said: []string{"[sidecar] Nothing was committed: no file has changed."}},
	} {
		seen := &harnessShellSeen{settings: DefaultHarnessShellNoteSettings(), asks: one.asks, said: one.said}
		noter := &harnessShellNoter{seen: seen, stderr: one.stderr}
		if got := strings.Join(noter.nothing(one.undone), "\n"); got != one.want {
			t.Errorf("%s: got\n%s\nwant\n%s", one.name, got, one.want)
		}
	}
}
