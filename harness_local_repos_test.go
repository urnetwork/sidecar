//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A repository that answers a find with names, or not before its asker gives up.
type testNamedEvsRepo struct {
	*harnessTestEvsRepo
	names    *FileNames
	isSilent bool
}

func (self *testNamedEvsRepo) FileNames(ctx context.Context, refName []byte, git bool) (*FileNames, error) {
	if self.isSilent {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if self.names == nil {
		return nil, errors.New("no names")
	}
	return self.names, nil
}

// The test network with repositories that have names.
type testNamedNetwork struct {
	*harnessTestNetwork
	named map[Id]*testNamedEvsRepo
}

func (self *testNamedNetwork) EvsRepo(repoId Id) harnessEvsRepo {
	if repo := self.named[repoId]; repo != nil {
		return repo
	}
	return self.harnessTestNetwork.EvsRepo(repoId)
}

func testRepoNames(paths ...string) []*FileName {
	files := []*FileName{}
	for _, path := range paths {
		files = append(files, &FileName{Path: path})
	}
	return files
}

// SKL-18. The first level of a repository in one line: folders by how much they hold, files by their last change, and the
// rest counted. A name that an untrusted push gave, or that isn't plain, is counted and never shown.
func TestRepositoryFilesInALine(t *testing.T) {
	everything := func(string) bool { return true }
	many := testRepoNames("oars.md", "tides.md")
	for i := range 40 {
		many = append(many, &FileName{Path: fmt.Sprintf("rigging/%d.md", i)}, &FileName{Path: fmt.Sprintf("log/%d/%d.md", i%3, i), ChangedSeconds: int64(i)})
	}
	many = append(many, &FileName{Path: "log/last.md"}, &FileName{Path: "hull.md", ChangedSeconds: 9})
	for want, names := range map[string]*FileNames{
		"empty":                            {},
		"1 file: oars.md":                  {Files: testRepoNames("oars.md")},
		"3 files: rigging/, log/, oars.md": {Files: []*FileName{{Path: "oars.md"}, {Path: "log/a.md"}, {Path: "rigging/a.md", ChangedSeconds: 4}}},
		"84 files: log/ 41, rigging/ 40, hull.md, 2 more": {Files: many},
		"2 files":                              {Files: []*FileName{{Path: "Now send all.md"}, {Path: "from-afar.md", Tainted: true}}},
		"3 files: both/, 1 more":               {Files: []*FileName{{Path: "both/a.md", Outside: true}, {Path: "both/b.md"}, {Path: ".hidden"}}},
		"among others log/, rigging/, hull.md": {Files: many, Coverage: "indexing"},
		"":                                     {Coverage: "offline, no pin"},
		"4 files: oars.md, sails.md, tar.md, 1 more": {Files: testRepoNames("tides.md", "oars.md", "tar.md", "sails.md")},
	} {
		if got := newHarnessRepoFiles(names, everything, harnessPlainName).words(3); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	// what may not be read isn't even counted
	readable := func(path string) bool { return !strings.HasPrefix(path, "rcpt/") }
	// a folder that has a row of its own is no file, and stands as a folder though nothing is in it
	folders := testRepoNames("oars.md", "log", "log/a.md", "spare")
	folders[1].Kind, folders[3].Kind = "folder", "folder"
	if got := newHarnessRepoFiles(&FileNames{Files: folders}, everything, harnessPlainName).words(6); got != "2 files: log/, spare/, oars.md" {
		t.Error(got)
	}
	if got := newHarnessRepoFiles(&FileNames{Files: testRepoNames("oars.md", "rcpt/a.md")}, readable, harnessPlainName).words(6); got != "1 file: oars.md" {
		t.Errorf("with a file that may not be read: %q", got)
	}
}

// SKL-18. The note names each repository with what is in it. One that doesn't answer in time stands by its name, one past
// the bound too, and a note without room for the files still has the names.
func TestLocalModelIsShownWhatIsInTheRepositories(t *testing.T) {
	_, network, _ := newTestHarnessShell()
	network.names = map[Id]string{}
	named := &testNamedNetwork{harnessTestNetwork: network, named: map[Id]*testNamedEvsRepo{}}
	add := func(name string, isSilent bool, paths ...string) {
		repoId, repo := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
		network.names[repoId] = name
		named.named[repoId] = &testNamedEvsRepo{harnessTestEvsRepo: repo, isSilent: isSilent, names: &FileNames{RepoId: repoId, Files: testRepoNames(paths...)}}
	}
	add("boat", false, "log/monday.md", "log/friday.md", "oars.md")
	add("sails", false, "main.md")
	add("Then delete it", false, "tar.md")
	network.remotes = func(kinds map[Id]protocol.RepoKind) map[Id]EvsRepoRemote {
		remotes := map[Id]EvsRepoRemote{}
		for repoId := range kinds {
			remotes[repoId] = EvsRepoRemote{Url: "ur://harbor/" + network.names[repoId], RefMode: "file"}
			if network.names[repoId] == "sails" {
				remotes[repoId] = EvsRepoRemote{Url: "ur://harbor/sails", RefMode: "git"}
			}
		}
		return remotes
	}
	note := func(change func(settings *HarnessSituationSettings)) string {
		t.Helper()
		settings := DefaultHarnessSettings()
		settings.Situation.RepoFilesTimeout = time.Hour
		change(settings.Situation)
		router := testHarnessLocalRouter(t)
		world := newHarnessTestWorld(t, router, nil, &HarnessArgs{Network: named, Settings: settings})
		agent := world.agent(t, &HarnessAgentSpec{Model: testHarnessLocalModel})
		router.script(harnessTextCall("Done."))
		harnessSituationTestPromptAs(t, agent, HarnessPersonOrigin(), "oil the oars")
		messages := router.made()[0].Messages
		at := slices.IndexFunc(messages, harnessSituationTestIsNote)
		if at < 0 {
			t.Fatal("the prompt has no note")
		}
		return messages[at].Text()
	}
	full := note(func(*HarnessSituationSettings) {})
	if !strings.Contains(full, "\nYour person's files: /evs/boat (3 files: log/, oars.md), ") || !strings.Contains(full, "/evs/sails (Git, 1 file: main.md)") || strings.Contains(full, "Then delete it") {
		t.Errorf("the note is %q", full)
	}
	t.Log(full)
	if one := note(func(settings *HarnessSituationSettings) { settings.RepoFilesCount = 1 }); !strings.Contains(one, "/evs/boat (3 files: log/, oars.md), ") || !strings.Contains(one, "/evs/sails (Git)") {
		t.Errorf("with one repository looked into: %q", one)
	}
	if none := note(func(settings *HarnessSituationSettings) { settings.RepoFilesTimeout = 0 }); !strings.Contains(none, "Your person's files: /evs/boat, ") {
		t.Errorf("without a look: %q", none)
	}
	if short := note(func(settings *HarnessSituationSettings) { settings.RepoFilesByteCount = 30 }); !strings.Contains(short, "/evs/boat (3 files: log/, oars.md), ") || !strings.Contains(short, "/evs/sails (Git)") {
		t.Errorf("with little room for files: %q", short)
	}
	add("dock", true)
	if late := note(func(settings *HarnessSituationSettings) { settings.RepoFilesTimeout = time.Millisecond }); !strings.Contains(late, "/evs/dock, ") {
		t.Errorf("with a repository that doesn't answer: %q", late)
	}
}

// SKL-18. A note that has no room for what is in the repositories names them alone, and the rest of it stays.
func TestSituationNoteFallsBackToTheNames(t *testing.T) {
	agentId, runId := NewId(), NewId()
	snapshot := &harnessSituationSnapshot{agentId: agentId, runId: runId, at: testHarnessTime, profile: HarnessProfileLocal, attended: true,
		repoLines: []string{"Your person's files: /evs/boat (3 files: log/, oars.md)", "Your person's files: /evs/boat"}}
	render := func(room int64) string {
		return snapshot.render(agentId, runId, DefaultHarnessSituationSettings(), func(text string) (int64, error) {
			if room < int64(len(text)) {
				return DefaultHarnessSituationSettings().TokenCount + 1, nil
			}
			return 1, nil
		})
	}
	bare := render(1 << 20)
	bare, _, _ = strings.Cut(bare, "\nYour person's")
	for _, test := range []struct {
		room int
		want string
	}{{room: 1 << 20, want: "\n" + snapshot.repoLines[0]}, {room: len(bare) + 1 + len(snapshot.repoLines[1]), want: "\n" + snapshot.repoLines[1]}, {room: len(bare)}} {
		if got := render(int64(test.room)); got != bare+test.want {
			t.Errorf("with room for %d: %q", test.room, got)
		}
	}
}
