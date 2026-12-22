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

// A network of that one repo.
type testMentionNetwork struct {
	*harnessTestNetwork
	repo *testMentionRepo
}

func (self *testMentionNetwork) EvsRepo(Id) harnessEvsRepo { return self.repo }

func TestHarnessLinksAWrittenRepoName(t *testing.T) {
	network := &testMentionNetwork{harnessTestNetwork: newHarnessTestNetwork()}
	repoId, held := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	remote := (&GitRemoteUrl{Network: "acme", RepoId: repoId}).String()
	network.remotes = func(map[Id]protocol.RepoKind) map[Id]EvsRepoRemote {
		return map[Id]EvsRepoRemote{repoId: {Url: remote}}
	}
	fileId, refId := NewId(), NewId()
	network.repo = &testMentionRepo{harnessTestEvsRepo: held, names: &FileNames{RepoId: repoId, RefId: refId, HeadVersion: 9,
		Files: []*FileName{{Path: "plan.md", FileId: fileId, Kind: "file", Version: 3}}}}
	agent := &harnessAgent{harness: &Harness{network: network, clock: RealClock{}}, workspace: newTestFileNames(t, "docs/setup.md")}
	say := func(text string) []*protocol.FileLink {
		t.Helper()
		entry := NewHarnessPiMessageEntry("11111111", "", time.Unix(978307200, 0), NewHarnessPiUserMessage(text, nil, 978307200000))
		agent.rememberMentions(t.Context(), entry)
		item, err := json.Marshal(entry)
		if err != nil {
			t.Fatal(err)
		}
		return agent.workspaceNames().linkIndex().links(fileVisibleWords(item), nil, 16)
	}

	links := say("see docs/setup.md and " + remote + "/plan.md, but not " + remote + "/gone.md.")
	if len(links) != 2 || links[0].Written != "docs/setup.md" || links[1].Written != remote+"/plan.md" {
		t.Fatalf("the words link %v", links)
	}
	if plan := links[1]; plan.Where != 1 || recordIdOf(plan.RepoId) != repoId || recordIdOf(plan.RefId) != refId || recordIdOf(plan.FileId) != fileId || plan.Version != 3 {
		t.Fatalf("the ur:// name links %v", plan)
	}
	// a name that is known is not read again
	asked := network.repo.asked.Load()
	if links := say("back to " + remote + "/plan.md"); len(links) != 1 || network.repo.asked.Load() != asked {
		t.Fatalf("the name written again links %v after %d reads of the ref, was %d", links, network.repo.asked.Load(), asked)
	}
	// text with no ur:// name asks no repo
	if links := say("and my notes"); len(links) != 0 || network.repo.asked.Load() != asked {
		t.Fatalf("plain words link %v", links)
	}
}
