//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"testing"

	"github.com/urnetwork/connect"
)

// The line says which repository is missing and which there are, the nearest name first and never more than a few. The note
// says what the caller itself can do, with the command as it is typed.
func TestRepoAbsentWords(t *testing.T) {
	for _, each := range []struct {
		name  string
		repos []string
		want  string
	}{
		{name: "attic", want: `there is no repository "attic"`},
		{name: "attic", repos: []string{"boat"}, want: `there is no repository "attic". There is one: boat`},
		{name: "boats", repos: []string{"attic", "boat", "club"}, want: `there is no repository "boats". There are 3: boat, attic, club`},
		{name: "hut", repos: []string{"a", "b", "c", "d", "e", "f", "hut2"}, want: `there is no repository "hut". There are 7, hut2, a, b, c, d, e among them`},
	} {
		if got := RepoAbsentText(each.name, each.repos); got != each.want {
			t.Errorf("%q among %q:\n got %s\nwant %s", each.name, each.repos, got, each.want)
		}
	}
	connect.AssertEqual(t, RepoAbsentNote("attic", RepoMakerSelf, false), "ur repo create attic makes it")
	connect.AssertEqual(t, RepoAbsentNote("my notes", RepoMakerAsked, true),
		"Your person makes a new repository, and ur repo create 'my notes' --git asks them for it. The request is kept, so do all the rest of what they asked now: you hear when they answer")
	connect.AssertEqual(t, RepoAbsentNote("attic", RepoMakerPerson, false), "A new repository is made by your person alone. "+
		"Do all the rest of what they asked now. Then ask them in your last message to run: ur repo create attic")
	connect.AssertEqual(t, RepoAbsentNote("attic", RepoMakerTold, false), "")
}

// A write into a repository that isn't there says so with what the agent can do: ask its person where it has the command
// for it, and otherwise tell them.
func TestWriteIntoARepositoryThatIsNotThere(t *testing.T) {
	const line = `nothing was written: there is no repository \"attic\"`
	asks := newTestRepositoryAskWorld(t)
	agent := asks.agent(t, nil)
	asks.router.script(harnessToolsCall([3]string{"w", "write", `{"path":"/evs/attic/a.md","content":"a"}`}), harnessTextCall("Done."))
	harnessPromptIdle(t, agent, "write it down")
	harnessAwaitIdle(t, agent)
	testSays(t, asks.read(), line, "ur repo create attic asks them for it")
	connect.AssertEqual(t, len(asks.gate.cards()), 0)
}
