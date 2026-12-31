//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"slices"
	"strings"
	"testing"
)

// SKL-21. A move into a repository that nobody made says that the files are where they were, and who makes one. The second
// time it is refused as before, and what waits for the person is said again: it isn't that no repository can be made. While
// one waits, a name that the model made up gets that answer too, and not another repository to use in its place.
func TestAMissingRepositorySaysWhatCanStillBeDone(t *testing.T) {
	const missing = `there is no repository "attic". There is one: shed`
	world := newTestNoteWorld(t)
	world.router.script(harnessTextCall("Done."))
	harnessPromptIdle(t, world.agent, "Move it all to a new repository called attic, and the lamps to one called loft.")
	harnessAwaitIdle(t, world.agent)
	try := func(act func(script *testNoteScript)) string {
		_, result := world.answer(t, "mv", func(script *testNoteScript) {
			script.end.Status, script.end.Stderr = 1, "mv: no\n"
			act(script)
		})
		return result.Changed
	}
	const awaited = "The repository attic isn't made yet, and only your person makes it. Leave what is to go there where it is, and do all the rest. " +
		"Ask them in your last message to run: ur repo create attic"
	const rest = "\nA new repository is made by your person alone. Do all the rest of what they asked now. Then ask them in your last message to run: ur repo create attic"
	move := func(names ...string) func(script *testNoteScript) {
		return func(script *testNoteScript) {
			for _, name := range names {
				script.script.Watch.Failed("mv", []string{name, "/evs/attic"}, missing)
			}
		}
	}
	if got := try(move("/evs/shed/a.md")); got != "Nothing was moved: /evs/shed/a.md is where it was, and can be changed there"+rest {
		t.Errorf("one file: %q", got)
	}
	if got := try(move("/evs/shed/a.md", "/evs/shed/b.md")); !strings.HasPrefix(got, "Nothing was moved: /evs/shed/a.md, /evs/shed/b.md are where they were, and can be changed there\nIt is refused as at turn ") ||
		!strings.HasSuffix(got, ", for the same reason. "+awaited) {
		t.Errorf("again: %q", got)
	}
	if got := try(func(script *testNoteScript) {
		script.script.Watch.Failed("mkdir", []string{"/evs/loft"}, strings.Replace(missing, "attic", "loft", 1))
	}); got !=
		"Nothing was changed"+strings.Replace(rest, "attic", "loft", 1) {
		t.Errorf("another one: %q", got)
	}
	// a name that the person never said is none to ask them for: it is nearly that of one that there is, or made up
	for name, want := range map[string]string{
		"sheds":     "There is /evs/shed, and no /evs/sheds: do it there, if that is the one that is meant",
		"documents": awaited,
	} {
		if got := try(func(script *testNoteScript) {
			script.script.Watch.Failed("mkdir", []string{"/evs/" + name}, strings.Replace(missing, "attic", name, 1))
		}); got != "Nothing was changed\n"+want {
			t.Errorf("%s: %q", name, got)
		}
	}
	world = newTestNoteWorld(t)
	if got, want := try(func(script *testNoteScript) {
		script.script.Watch.Failed("mkdir", []string{"/evs/documents"}, strings.Replace(missing, "attic", "documents", 1))
	}), "Nothing was changed\nYour person named no repository \"documents\", and only they make one. Use one that there is: /evs/shed"; got != want {
		t.Errorf("a made-up name where none waits: %q", got)
	}
	// a name of several words, and a new one that has no name yet
	for asked, name := range map[string]string{"Put it all into the winter notes.": "winter-notes", "Make a new repository for the bills.": "costs"} {
		world = newTestNoteWorld(t)
		world.router.script(harnessTextCall("Done."))
		harnessPromptIdle(t, world.agent, asked)
		harnessAwaitIdle(t, world.agent)
		if got := try(func(script *testNoteScript) {
			script.script.Watch.Failed("mkdir", []string{"/evs/" + name}, strings.Replace(missing, "attic", name, 1))
		}); got != "Nothing was changed"+strings.Replace(rest, "attic", name, 1) {
			t.Errorf("%q: %q", asked, got)
		}
	}
	if got := try(func(script *testNoteScript) {
		script.script.Watch.Failed("cp", []string{"/evs/shed/none/a.md"}, "No such file or directory")
	}); got != "Nothing was changed" {
		t.Errorf("a folder that isn't there: %q", got)
	}
	// one that changed something says what it changed
	if got := try(func(script *testNoteScript) {
		script.script.Watch.Failed("cp", []string{"/evs/shed/none/a.md"}, "No such file or directory")
		script.save(world.repoId, &ScriptChange{Path: "new.md", Content: []byte("rope\n")})
	}); strings.Contains(got, "Nothing") {
		t.Errorf("a script that saved a file: %q", got)
	}
	if got := try(func(script *testNoteScript) {
		script.script.Watch.Failed("mkdir", []string{"/evs/shed/in"}, "File exists")
	}); got != "Nothing was changed" {
		t.Errorf("a folder that is there: %q", got)
	}
}

// Names are near each other but for capitals, what joins their words, an ending or a slip.
func TestNamesThatAreNearEachOther(t *testing.T) {
	for _, one := range []struct {
		a, b string
		want bool
	}{
		{"note", "notes", true}, {"My-Notes", "my_notes", true}, {"recipies", "recipes", true}, {"gardn", "garden", true},
		{"2025", "2026", false}, {"bills2025", "bills2026", false}, {"boat", "bolt-parts", false}, {"loft", "left", true}, {"tax", "tar", false}, {"attic", "shed", false},
	} {
		if got := harnessIsNearName(one.a, one.b); got != one.want {
			t.Errorf("%s and %s: %v", one.a, one.b, got)
		}
	}
}

// An agent that can ask its person for a repository is told to, with the command, and in no other words beside those.
func TestAMissingRepositoryCanBeAskedFor(t *testing.T) {
	_, _, _, phone, _ := newTestGitRepositories(t)
	spec := *harnessToolSpecs[HarnessToolRepoCreate]
	spec.New = func(harness *Harness) (HarnessTool, error) {
		return &harnessRepoCreateTool{harness: harness, setup: func() (*GitHostSetup, error) { return phone.setup, nil }}, nil
	}
	world := newTestNoteWorldWith(t, &spec)
	world.router.script(harnessTextCall("Done."))
	harnessPromptIdle(t, world.agent, "Move it all to a new repository called attic.")
	harnessAwaitIdle(t, world.agent)
	answer, result := world.answer(t, "mkdir", func(script *testNoteScript) {
		script.end.Status, script.end.Stderr = 1, "mkdir: no\n"
		script.script.Watch.Failed("mkdir", []string{"/evs/attic"}, `there is no repository "attic". There is one: shed`)
	})
	if want := "Nothing was changed\n" + RepoAbsentNote("attic", RepoMakerAsked, false); result.Changed != want ||
		!strings.Contains(answer, "\n[sidecar] Your person makes a new repository, and ur repo create attic asks them for it. ") {
		t.Errorf("got %q in %s", result.Changed, answer)
	}
	// the look before the end has it as one thing with its call, and not as three that failed
	looks := testLastLooksAt(t, world, "Move both lists to a new repository called attic.", []*harnessScriptedCall{harnessToolsCall(shellCall("s", "a script")), harnessTextCall("No such repository can be made."),
		harnessTextCall("Done.")}, func(script *testNoteScript) {
		script.end.Status, script.end.Stderr = 1, "mkdir: no\n"
		script.script.Watch.Failed("mkdir", []string{"/evs/attic"}, `there is no repository "attic". There is one: shed`)
		for _, name := range []string{"/evs/shed/a.md", "/evs/shed/b.md"} {
			script.script.Watch.Failed("mv", []string{name, "/evs/attic"}, `there is no repository "attic". There is one: shed`)
		}
	})
	if want := "- the repository attic isn't made, so /evs/shed/a.md, /evs/shed/b.md are where they were. Only your person makes one, and this asks them for it: ur repo create attic"; len(looks) != 1 || looks[0] != want {
		t.Errorf("the look says %q, want %q", looks, want)
	}
}

// HSTR-3. A repository that an agent has no way to ask for waits for its person, and that is no work that is left. A last
// message that says so brings no look.
func TestAMissingRepositoryWaitsForThePerson(t *testing.T) {
	const waits = "waits:\n- the repository attic isn't made, so /evs/shed/a.md is where it was. They make it with: ur repo create attic"
	for _, one := range []struct {
		message string
		want    []string
	}{
		{message: "No such repository can be made.", want: []string{waits}},
		{message: "All else is done.\nPlease run ur repo create attic, and I move the list."},
		{message: "All else is done.\nThe repository attic waits for you."},
	} {
		world := newTestNoteWorld(t)
		world.repo.put("a.md", "rope\n", world.network.identity.SidecarId, &EvsPushProvenance{})
		looks := testLastLooksAt(t, world, "Move the list to a new repository called attic.", []*harnessScriptedCall{harnessToolsCall(shellCall("s", "a script")), harnessTextCall(one.message), harnessTextCall("Done.")},
			func(script *testNoteScript) {
				script.end.Status, script.end.Stderr = 1, "mv: no\n"
				script.script.Watch.Failed("mkdir", []string{"/evs/attic"}, `there is no repository "attic". There is one: shed`)
				script.script.Watch.Failed("mv", []string{"/evs/shed/a.md", "/evs/attic"}, `there is no repository "attic". There is one: shed`)
			})
		if !slices.Equal(looks, one.want) {
			t.Errorf("%q: %q, want %q", one.message, looks, one.want)
		}
	}
}

// A file that a command didn't find is answered with those of its name, or with what the folder on its way holds, once a run.
func TestAMissingFileSaysWhatThereIs(t *testing.T) {
	world := newTestNoteWorld(t)
	own := world.network.identity.SidecarId
	for _, name := range []string{"a.md", "in/a.md", "in/deep/a.md", "old/a.md", "old/rope.md"} {
		world.repo.put(name, "rope\n", own, &EvsPushProvenance{})
	}
	for _, one := range []struct{ stderr, want string }{
		{"cat: /evs/attic/rope.md: No such file or directory\n", "/evs/attic/rope.md isn't there. There is /evs/shed/old/rope.md"},
		{"cat: /evs/attic/rope.md: No such file or directory\n", ""},
		{"sed: can't read in/deeper/deep/a.md: No such file or directory\n", "in/deeper/deep/a.md isn't there. There are /evs/shed/in/deep/a.md, /evs/shed/a.md and /evs/shed/in/a.md, and 1 more of that name"},
		{"ls: cannot access '/evs/shed/old/none/tar.md': No such file or directory\n", "/evs/shed/old/none/tar.md isn't there. /evs/shed/old holds 2 files: a.md, rope.md"},
		{"bash: line 1: cd: /evs/attic: No such file or directory\n", "/evs/attic isn't there. /evs holds 1 repository: shed"},
		// one of the run's own, a pattern, and a file that was to be made
		{"cat: tar.md: No such file or directory\n", ""},
		{"ls: cannot access '/evs/shed/*.txt': No such file or directory\n", ""},
		{"cp: cannot create regular file '/evs/shed/none/rope.md': No such file or directory\n", ""},
	} {
		_, result := world.answer(t, "a script", func(script *testNoteScript) { script.end.Status, script.end.Stderr = 1, one.stderr })
		if result.Files != one.want {
			t.Errorf("%q: got %q, want %q", one.stderr, result.Files, one.want)
		}
	}
}
