//go:build !ios_extension && !sidecar_http && !js

// A ur:// name written in a session's text links to its file before any tool has been there.
package sidecar

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A repo that answers its ref's names and counts how often it was asked.
type testMentionRepo struct {
	*harnessTestEvsRepo
	names *FileNames
	asked atomic.Int64
}

// See EvsRepo.FileNames.
func (self *testMentionRepo) FileNames(context.Context, []byte, bool) (*FileNames, error) {
	self.asked.Add(1)
	return self.names, nil
}

// A network of such repos.
type testMentionNetwork struct {
	*harnessTestNetwork
	repos map[Id]*testMentionRepo
}

// The repo set for repoId, nil for none.
func (self *testMentionNetwork) EvsRepo(repoId Id) harnessEvsRepo { return self.repos[repoId] }

// Adds a repo of files, answering it, its ref and what ur calls it.
func (self *testMentionNetwork) addNames(files ...*FileName) (repo *testMentionRepo, remote string) {
	repoId, held := self.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	repo = &testMentionRepo{harnessTestEvsRepo: held, names: &FileNames{RepoId: repoId, RefId: NewId(), HeadVersion: 9, Files: files}}
	if self.repos == nil {
		self.repos = map[Id]*testMentionRepo{}
	}
	self.repos[repoId] = repo
	self.remotes = func(map[Id]protocol.RepoKind) map[Id]EvsRepoRemote {
		remotes := map[Id]EvsRepoRemote{}
		for id := range self.repos {
			remotes[id] = EvsRepoRemote{Url: (&GitRemoteUrl{Network: "acme", RepoId: id}).String()}
		}
		return remotes
	}
	return repo, (&GitRemoteUrl{Network: "acme", RepoId: repoId}).String()
}

// The links of a message's text, once the agent has looked for the names in it.
func testMentionLinks(t *testing.T, agent *harnessAgent, message *HarnessPiMessage) []*protocol.FileLink {
	t.Helper()
	entry := NewHarnessPiMessageEntry("11111111", "", time.Unix(978307200, 0), message)
	agent.rememberMentions(t.Context(), entry)
	item, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	return agent.workspaceNames().linkIndex().links(fileVisibleWords(item), nil, 16)
}

// A repo's ur:// name in an agent's words links the file it names, read once however often it is written. Words with no
// such name ask no repo.
func TestHarnessLinksAWrittenRepoName(t *testing.T) {
	network := &testMentionNetwork{harnessTestNetwork: newHarnessTestNetwork()}
	fileId := NewId()
	repo, remote := network.addNames(&FileName{Path: "plan.md", FileId: fileId, Kind: "file", Version: 3})
	repoId, refId := repo.names.RepoId, repo.names.RefId
	agent := &harnessAgent{harness: &Harness{network: network, clock: RealClock{}}, workspace: newTestFileNames(t, "docs/setup.md")}
	say := func(text string) []*protocol.FileLink {
		t.Helper()
		return testMentionLinks(t, agent, NewHarnessPiUserMessage(text, nil, 978307200000))
	}

	links := say("see docs/setup.md and " + remote + "/plan.md, but not " + remote + "/gone.md.")
	if len(links) != 2 || links[0].Written != "docs/setup.md" || links[1].Written != remote+"/plan.md" {
		t.Fatalf("the words link %v", links)
	}
	if plan := links[1]; plan.Where != 1 || recordIdOf(plan.RepoId) != repoId || recordIdOf(plan.RefId) != refId || recordIdOf(plan.FileId) != fileId || plan.Version != 3 {
		t.Fatalf("the ur:// name links %v", plan)
	}
	// a name that is known is not read again
	asked := repo.asked.Load()
	if links := say("back to " + remote + "/plan.md"); len(links) != 1 || repo.asked.Load() != asked {
		t.Fatalf("the name written again links %v after %d reads of the ref, was %d", links, repo.asked.Load(), asked)
	}
	// text with no ur:// name asks no repo
	if links := say("and my notes"); len(links) != 0 || repo.asked.Load() != asked {
		t.Fatalf("plain words link %v", links)
	}
}

// A bare name in the person's words links the one file the repos have of it, and none where two have it (Q-FILE-7).
func TestHarnessLinksABareRepoName(t *testing.T) {
	network := &testMentionNetwork{harnessTestNetwork: newHarnessTestNetwork()}
	budget := &FileName{Path: "finance/budget.md", FileId: NewId(), Kind: "file", Version: 4}
	first, _ := network.addNames(budget, &FileName{Path: "README.md", FileId: NewId(), Kind: "file", Version: 1}, &FileName{Path: "setup.md", FileId: NewId(), Kind: "file", Version: 2},
		&FileName{Path: "drafts.old", FileId: NewId(), Kind: "folder"}, &FileName{Path: "scraped.md", FileId: NewId(), Kind: "file", Version: 5, Tainted: true})
	second, _ := network.addNames(&FileName{Path: "docs/README.md", FileId: NewId(), Kind: "file", Version: 1})
	agent := &harnessAgent{harness: &Harness{network: network, clock: RealClock{}}, workspace: newTestFileNames(t, "docs/setup.md")}

	// an agent's own words ask no repo
	reply := NewHarnessPiAssistantMessage(&HarnessPiAssistant{Content: []*HarnessPiBlock{NewHarnessPiTextBlock("I have not opened budget.md.")}, StopReason: HarnessPiStopStop, TimestampMs: 978307200000})
	if links := testMentionLinks(t, agent, reply); len(links) != 0 || first.asked.Load() != 0 {
		t.Fatalf("an agent's words link %v after %d reads", links, first.asked.Load())
	}
	links := testMentionLinks(t, agent, NewHarnessPiUserMessage("Check budget.md, README.md, setup.md, scraped.md and drafts.old against gone.md, version 1.2 of my notes.", nil, 978307200000))
	if len(links) != 2 || links[0].Written != "budget.md" || links[1].Written != "setup.md" {
		t.Fatalf("the words link %v", links)
	}
	if links[0].Where != 1 || recordIdOf(links[0].RepoId) != first.names.RepoId || recordIdOf(links[0].FileId) != budget.FileId || links[0].Path != "finance/budget.md" || links[0].Version != 4 {
		t.Fatalf("budget.md links %v", links[0])
	}
	// the workspace's own file is the one meant, though a repo has one of the name
	if links[1].Where != 2 || links[1].Path != "docs/setup.md" {
		t.Fatalf("setup.md links %v", links[1])
	}
	// a name that is known is not looked for again
	asked := second.asked.Load()
	if links := testMentionLinks(t, agent, NewHarnessPiUserMessage("Back to budget.md.", nil, 978307200000)); len(links) != 1 || second.asked.Load() != asked {
		t.Fatalf("the name written again links %v after %d reads, was %d", links, second.asked.Load(), asked)
	}
}
