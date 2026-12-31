//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A network whose person has a skills repository, once it is made. Their own device signs as me.
type testSkillsNetwork struct {
	evs      *harnessTestNetwork
	me       Id
	repoId   Id
	runStore *RunStore
	instance *SidecarInstance
	// Why the person's repository can't be read.
	failed error
}

func (self *testSkillsNetwork) repository(context.Context) (Id, error) {
	return self.repoId, self.failed
}

func (self *testSkillsNetwork) makeRepository(context.Context) (Id, error) {
	self.repoId, _ = self.evs.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	return self.repoId, nil
}

func (self *testSkillsNetwork) repo(repoId Id) (harnessEvsRepo, error) {
	return harnessEvsRepoOf(self.evs, repoId)
}

func (self *testSkillsNetwork) trusts(_ context.Context, info *EvsFileInfo) bool {
	return info.SignerSidecarId == self.me && info.Provenance != nil && !info.Provenance.Tainted
}

func (self *testSkillsNetwork) runs() (*RunStore, error) { return self.runStore, nil }

func (self *testSkillsNetwork) store() (SidecarStore, error) {
	return self.instance.Store(&testNetworkId).Directory(skillsComponentName, skillsComponentName)
}

func (self *testSkillsNetwork) api() (string, http.RoundTripper, error) {
	return "", nil, ErrSkillsUnavailable
}

// A library with one skill, wick, whose search answers every own skill that has the word asked for.
type testSkillsHost struct {
	library []bool
	kept    []bool
}

var testSkillWick = SkillFound{Name: "wick", Description: "Trim a wick", Origin: SkillOriginLibrary, Repository: "https://git.example/author/lamps", License: "MIT"}

func (self *testSkillsHost) Find(_ context.Context, needed string, count int, own []*SkillEntry, library bool) ([]*SkillFound, error) {
	self.library = append(self.library, library)
	found := []*SkillFound{}
	for _, text := range own {
		if strings.Contains(text.Text, needed) {
			found = append(found, &SkillFound{Name: text.Name, Description: text.Description, Origin: text.Origin})
		}
	}
	if library {
		wick := testSkillWick
		found = append(found, &wick)
	}
	return found[:min(count, len(found))], nil
}

func (self *testSkillsHost) Open(_ context.Context, name string, file string) (*SkillContent, error) {
	if name != testSkillWick.Name {
		return nil, ErrSkillAbsent
	}
	content := map[string]string{"SKILL.md": "---\ndescription: Trim a wick\n---\nTrim it.\n", "scripts/trim.sh": "echo trim\n"}[file]
	if content == "" {
		return nil, ErrSkillFileAbsent
	}
	return &SkillContent{SkillFound: testSkillWick, File: file, Content: []byte(content), Files: []string{"scripts/trim.sh"}, Digest: "d1"}, nil
}

func (self *testSkillsHost) Status(context.Context) (*SkillLibraryStatus, error) {
	return &SkillLibraryStatus{Counter: 1}, nil
}
func (self *testSkillsHost) Update(context.Context) error { return nil }
func (self *testSkillsHost) SetKept(_ context.Context, kept bool) error {
	self.kept = append(self.kept, kept)
	return nil
}

func newTestSkills(t *testing.T) (*Skills, *testSkillsNetwork, *testSkillsHost) {
	t.Helper()
	instance, runs, clock := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	network := &testSkillsNetwork{evs: newHarnessTestNetwork(), me: NewId(), runStore: runs, instance: instance}
	host := &testSkillsHost{}
	settings := DefaultSkillSettings()
	// as one whose person turned it on for new sessions
	settings.LibraryOn = true
	skills := &Skills{network: network, settings: settings, support: DefaultSupportSettings(), clock: clock}
	skills.SetHost(host)
	return skills, network, host
}

// Has the person's repository hold a skill that signer's device wrote.
func (self *testSkillsNetwork) putOwn(name string, text string, signer Id, provenance *EvsPushProvenance) {
	if self.repoId == (Id{}) {
		_, _ = self.makeRepository(context.Background())
	}
	self.evs.repos[self.repoId].put("own/"+name+"/SKILL.md", "---\ndescription: About "+name+"\n---\n"+text+"\n", signer, provenance)
}

func foundNames(found []*SkillFound) string {
	names := []string{}
	for _, skill := range found {
		names = append(names, skill.Name)
	}
	return strings.Join(names, " ")
}

// A run goes by its own switch, a run that it launched by it too, now and later, one that goes on with it by the switch
// it had, and one that nobody set by the device's (SKL-16).
func TestSkillLibrarySwitchIsTheSessions(t *testing.T) {
	skills, network, _ := newTestSkills(t)
	ctx := t.Context()
	run := func(start *RunGitHostStart) Id {
		t.Helper()
		id := NewId()
		if err := network.runStore.Create(ctx, &RunFile{RunId: id, Harness: "test"}); err != nil {
			t.Fatal(err)
		}
		if err := network.runStore.StartGitHosts(ctx, id, start); err != nil {
			t.Fatal(err)
		}
		return id
	}
	is := func(when string, id Id, want bool) {
		t.Helper()
		if on, err := skills.LibraryOn(id); err != nil || on != want {
			t.Errorf("%s: %t, %v, want %t", when, on, err, want)
		}
	}
	one, other := run(&RunGitHostStart{}), run(&RunGitHostStart{})
	child := run(&RunGitHostStart{ParentRunId: one})
	grandchild := run(&RunGitHostStart{ParentRunId: child})
	is("a new run", one, true)
	if err := skills.SetLibrary(ctx, one, false); err != nil {
		t.Fatal(err)
	}
	is("the one turned off", one, false)
	is("the other", other, true)
	is("its child", child, false)
	is("its child's child", grandchild, false)
	is("one that goes on with it", run(&RunGitHostStart{FromRunId: one}), false)
	if err := skills.SetLibrary(ctx, grandchild, true); err != nil {
		t.Fatal(err)
	}
	is("the one at the top, by a child's switch", one, true)
	if err := skills.SetLibrary(ctx, Id{}, false); err != nil {
		t.Fatal(err)
	}
	if DefaultSkillSettings().LibraryOn {
		t.Error("the library is on where nobody turned it on")
	}
	is("a run set on, with the device's off", one, true)
	is("a run nobody set, with the device's off", other, false)
	is("a new one, with the device's off", Id{}, false)
}

// With the library off a session finds and opens the release's and the person's own alone.
func TestSkillsFindGoesByTheSwitch(t *testing.T) {
	skills, network, host := newTestSkills(t)
	ctx := t.Context()
	network.putOwn("our-lamps", "Trim the wick at Plum.", network.me, &EvsPushProvenance{})
	if found, err := skills.Find(ctx, Id{}, "Plum", 3); err != nil || foundNames(found) != "our-lamps wick" || found[0].Description != "About our-lamps" {
		t.Errorf("on: %s, %v", foundNames(found), err)
	}
	if opened, err := skills.Open(ctx, Id{}, "wick", ""); err != nil || !strings.Contains(string(opened.Content), "Trim it.") {
		t.Errorf("the library's, on: %+v, %v", opened, err)
	}
	if err := skills.SetLibrary(ctx, Id{}, false); err != nil {
		t.Fatal(err)
	}
	if found, err := skills.Find(ctx, Id{}, "Plum", 3); err != nil || foundNames(found) != "our-lamps" {
		t.Errorf("off: %s, %v", foundNames(found), err)
	}
	if !slices.Equal(host.library, []bool{true, false}) {
		t.Errorf("the host heard %v", host.library)
	}
	if _, err := skills.Open(ctx, Id{}, "wick", ""); !errors.Is(err, ErrSkillAbsent) {
		t.Errorf("the library's, off: %v", err)
	}
	if opened, err := skills.Open(ctx, Id{}, "sidecar-git", ""); err != nil || opened.Origin != SkillOriginRelease || len(opened.Content) == 0 {
		t.Errorf("the release's: %+v, %v", opened, err)
	}
}

// A skill of the person's own that a tainted run or another's device wrote is found by its name alone, and what opens it
// is told, so that the run is tainted before its text comes.
func TestAnUntrustedOwnSkillSaysSo(t *testing.T) {
	skills, network, _ := newTestSkills(t)
	const canary = "canaryword"
	network.putOwn("mine", canary, network.me, &EvsPushProvenance{})
	network.putOwn("tainted", canary, network.me, &EvsPushProvenance{Tainted: true})
	network.putOwn("theirs", canary, NewId(), &EvsPushProvenance{})
	network.putOwn("unknown", canary, network.me, nil)
	found, err := skills.Find(t.Context(), Id{}, canary, 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, skill := range found {
		if skill.Origin == SkillOriginOwn && (skill.Untrusted != (skill.Name != "mine") || skill.Untrusted && skill.Description != "") {
			t.Errorf("%+v", skill)
		}
	}
	for name, untrusted := range map[string]bool{"mine": false, "tainted": true, "theirs": true, "unknown": true} {
		text, said, err := skills.Answer(t.Context(), Id{}, &SkillFindArgs{Name: name})
		if err != nil || said != untrusted || !strings.Contains(text, canary) {
			t.Errorf("%s: %t, %q, %v", name, said, text, err)
		}
	}
	if text, untrusted, err := skills.Answer(t.Context(), Id{}, &SkillFindArgs{Needed: canary}); err != nil || untrusted || strings.Contains(text, "About tainted") || !strings.Contains(text, "- tainted (") {
		t.Errorf("a search: %t, %q, %v", untrusted, text, err)
	}
	// its script is judged by itself: one file of a trusted skill may be another's
	network.evs.repos[network.repoId].put("own/mine/run.sh", "echo\n", NewId(), &EvsPushProvenance{})
	skills.forget()
	if opened, err := skills.Open(t.Context(), Id{}, "mine", "run.sh"); err != nil || !opened.Untrusted {
		t.Errorf("another's file in a trusted skill: %+v, %v", opened, err)
	}
}

// A copy has the skill's files and where it came from, makes the repository the first time, stands in the library's
// place, and goes again whole (SKL-17).
func TestSkillGetAndRemove(t *testing.T) {
	skills, network, _ := newTestSkills(t)
	ctx := t.Context()
	if got, err := skills.Get(ctx, "wick"); err != nil || got.Origin != SkillOriginOwn {
		t.Fatalf("%+v, %v", got, err)
	}
	repo := network.evs.repos[network.repoId]
	files := func() []string {
		names := []string{}
		for name := range repo.files {
			names = append(names, name)
		}
		slices.Sort(names)
		return names
	}
	if !slices.Equal(files(), []string{"own/wick/SKILL.md", "own/wick/scripts/trim.sh", "own/wick/source.json"}) {
		t.Errorf("the copy: %v", files())
	}
	if source := string(repo.files["own/wick/source.json"].content); !strings.Contains(source, "git.example/author/lamps") || !strings.Contains(source, `"d1"`) || !strings.Contains(source, "MIT") {
		t.Errorf("where it came from: %s", source)
	}
	if err := skills.SetLibrary(ctx, Id{}, false); err != nil {
		t.Fatal(err)
	}
	if opened, err := skills.Open(ctx, Id{}, "wick", ""); err != nil || opened.Origin != SkillOriginOwn || !slices.Equal(opened.Files, []string{"scripts/trim.sh", "source.json"}) {
		t.Errorf("opened with the library off: %+v, %v", opened, err)
	}
	if _, err := skills.Get(ctx, "wick"); !errors.Is(err, ErrSkillOwned) {
		t.Errorf("got twice: %v", err)
	}
	if _, err := skills.Get(ctx, "zebra"); !errors.Is(err, ErrSkillAbsent) {
		t.Errorf("no such skill: %v", err)
	}
	if err := skills.Remove(ctx, "wick"); err != nil || len(files()) != 0 {
		t.Errorf("removed: %v, %v", files(), err)
	}
	if err := skills.Remove(ctx, "wick"); !errors.Is(err, ErrSkillAbsent) {
		t.Errorf("removed twice: %v", err)
	}
}

// Turning the library on brings it to this device, and turning it off asks for nothing.
func TestTurningTheLibraryOnBringsIt(t *testing.T) {
	skills, _, host := newTestSkills(t)
	for _, on := range []bool{false, true, false} {
		if err := skills.SetLibrary(t.Context(), Id{}, on); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(host.kept, []bool{true}) {
		t.Errorf("it was kept by %v", host.kept)
	}
	if err := errors.Join(skills.SetLibrary(t.Context(), Id{}, true), skills.SetKept(t.Context(), false)); err != nil {
		t.Fatal(err)
	}
	if on, err := skills.LibraryOn(Id{}); err != nil || on || host.kept[len(host.kept)-1] {
		t.Errorf("after it was deleted: on %t, %v, kept %v", on, err, host.kept)
	}
}

// A person finds and opens the library's skills whatever the switch says, and a session that this device doesn't hold has
// no switch here.
func TestAPersonLooksInTheLibraryItself(t *testing.T) {
	skills, _, _ := newTestSkills(t)
	ctx := t.Context()
	if err := skills.SetLibrary(ctx, Id{}, false); err != nil {
		t.Fatal(err)
	}
	if found, err := skills.FindInLibrary(ctx, "trim", 3); err != nil || len(found) != 1 || found[0].Name != testSkillWick.Name {
		t.Errorf("found %+v, %v", found, err)
	}
	if _, err := skills.Open(ctx, Id{}, testSkillWick.Name, ""); !errors.Is(err, ErrSkillAbsent) {
		t.Errorf("a new session opened it with the library off: %v", err)
	}
	if opened, err := skills.OpenForPerson(ctx, testSkillWick.Name, ""); err != nil || opened.Digest != "d1" {
		t.Errorf("opened %+v, %v", opened, err)
	}
	if view, err := skills.View(ctx, NewId()); err != nil || view.On != nil {
		t.Errorf("a session elsewhere: %+v, %v", view, err)
	}
}

// Own skills that can't be read hide neither the library nor the switch.
func TestSkillsViewSaysWhatItCan(t *testing.T) {
	skills, network, _ := newTestSkills(t)
	network.failed = errors.New("the storage is locked")
	view, err := skills.View(t.Context(), Id{})
	if err != nil || view.OwnProblem != "the storage is locked" || len(view.Own) != 0 || view.Library == nil || view.Library.Counter != 1 || view.DefaultOn != skills.settings.LibraryOn {
		t.Errorf("%+v, %v", view, err)
	}
}

// A network whose person's skills are in one of its repositories.
type testSkillsOwnNetwork struct {
	*harnessTestNetwork
	skillsId Id
}

func (self *testSkillsOwnNetwork) skillsOwnPath(repoId Id, path string) bool {
	return repoId == self.skillsId && strings.HasPrefix(path, skillsOwnFolder+"/")
}

// What an agent writes among the person's own skills waits for the person, by its file tool, and a script of its own is
// refused it. The same path elsewhere, and another file of that repository, are written (SKL-10).
func TestAnAgentsSkillWaitsForThePerson(t *testing.T) {
	network := &testSkillsOwnNetwork{harnessTestNetwork: newHarnessTestNetwork()}
	otherId, other := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	skillsId, skills := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	network.skillsId = skillsId
	files := &scriptFiles{network: network, clock: RealClock{}, settings: DefaultScriptSettings(), agent: true,
		isInstruction: func(repoId Id, path string) bool { return harnessSkillsOwnPath(network, repoId, path) }}
	for _, one := range []struct {
		repoId Id
		path   string
		waits  bool
	}{{repoId: skillsId, path: "own/wick/SKILL.md", waits: true}, {repoId: skillsId, path: "own/wick/run.sh", waits: true}, {repoId: skillsId, path: "notes.md"}, {repoId: otherId, path: "own/wick/SKILL.md"}} {
		plan, err := harnessEvsWritePlanOf(t.Context(), &harnessDesignTool{}, network, []byte(`{"repo":"`+one.repoId.String()+`","path":"`+one.path+`","content":"Trim it.","base_version":0}`))
		if err != nil || plan.outward != one.waits {
			t.Errorf("%s: %+v, %v", one.path, plan, err)
		}
		saved, err := files.save(t.Context(), &ScriptSaveParams{RepoId: one.repoId, Changes: []*ScriptChange{{Path: one.path, Content: []byte("Trim it.")}}})
		if err != nil || (saved.Refusal != nil) != one.waits {
			t.Errorf("a script's %s: %+v, %v", one.path, saved, err)
		}
	}
	if len(skills.written()) != 1 || len(other.written()) != 1 {
		t.Errorf("%d and %d writes", len(skills.written()), len(other.written()))
	}
}

// SKL-19. skill_find is left out where the device can't search skills, and stands where it can.
func TestSkillFindIsOfferedWhereSkillsAre(t *testing.T) {
	skills, _, host := newTestSkills(t)
	tool := &harnessSkillFindTool{network: testHarnessSkills{held: skills}}
	if !tool.Available(t.Context()) {
		t.Error("a device that searches skills does not offer the tool")
	}
	skills.SetHost(nil)
	if tool.Available(t.Context()) {
		t.Error("a device without skills offers the tool")
	}
	skills.SetHost(host)
}

// SKL-20. skill_find answers in words, with a skill's name to read it by.
func TestSkillFindAnswersInWords(t *testing.T) {
	skills, network, _ := newTestSkills(t)
	network.putOwn("hedge-trimming", "Trim it in March.", network.me, &EvsPushProvenance{})
	for want, args := range map[string]*SkillFindArgs{"Read one with its name": {Needed: "hedge trimming"}, "Trim it in March.": {Name: "hedge-trimming"}} {
		text, _, err := skills.Answer(t.Context(), NewId(), args)
		if err != nil || !strings.Contains(text, want) {
			t.Errorf("%+v: %q, %v", args, text, err)
		}
		testHarnessAnswer(HarnessToolSkillFind, &HarnessToolResult{Text: text})
	}
}

type testHarnessSkills struct{ held *Skills }

func (self testHarnessSkills) skills() (*Skills, error) { return self.held, nil }
