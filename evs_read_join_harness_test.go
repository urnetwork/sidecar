//go:build !ios_extension && !sidecar_http && !js

// MANY-4 at evs_read (DESIGN-THIRD-PASS §53.4; R-MANY-3; evs_read_shared.go): agents' runs ask for one tainted file at
// once, each held to its own policy and its own taint, over one download.

package sidecar

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A scripted network whose one repo is a client's own.
type harnessTestSharedNetwork struct {
	*harnessTestNetwork
	repo *EvsRepo
}

func (self *harnessTestSharedNetwork) EvsRepo(repoId Id) harnessEvsRepo {
	return self.repo
}

// A trusted run, one its policy refuses and one whose taint cannot be written ask for one file at once. One download
// and one push record serve them. The first run is tainted before it has the words, as it is alone. The second is
// refused while the download is on its way, in the words it is refused in alone, and asks evs for nothing. The third
// fails with nothing, though the work it joined succeeded.
func TestHarnessEvsReadsShareADownloadAndNoTrust(t *testing.T) {
	writer := newEvsTestWriter(t)
	writer.world.entriesAlone = true
	words := strings.Repeat("words an injected page chose\n", 2048)
	writer.server.know("notes.md")
	if _, err := writer.repo.WritePaths(t.Context(), &EvsWritePathsArgs{Tainted: true, Writes: []*EvsPathWrite{
		{Path: "notes.md", Content: bytes.NewReader([]byte(words))},
	}}); err != nil {
		t.Fatal(err)
	}
	reader := writer.provenanceReader(t, "one device")
	counts := reader.countReads(writer.server)
	repoId := writer.world.repoId
	// a run of its own over the device's one client, refused by policy or with a run store that cannot taint
	begin := func(refused bool, failsTaint bool) *harnessDesignTestWorld {
		network := &harnessTestSharedNetwork{harnessTestNetwork: newHarnessTestNetwork(), repo: reader.client.Repo(repoId)}
		network.repoKinds[repoId] = protocol.RepoKind_REPO_KIND_GENERAL
		network.refused[protocol.AclAction_ACL_ACTION_READ] = map[Id]bool{repoId: refused}
		world := newHarnessTestWorld(t, nil, harnessDesignTestSpecs(), &HarnessArgs{Network: network})
		args := &HarnessRunArgs{RunId: NewId(), AgentId: NewId(), Runs: world.runs}
		if failsTaint {
			args.Runs = &harnessFailingTaintRuns{HarnessRunStore: world.runs}
		}
		run, err := NewHarnessRun(context.Background(), args)
		if err != nil {
			t.Fatal(err)
		}
		return &harnessDesignTestWorld{harnessTestWorld: world, network: network.harnessTestNetwork, run: run}
	}
	args := `{"repo":"` + repoId.String() + `","path":"notes.md"}`
	refuse := func(when string) string {
		t.Helper()
		world := begin(true, false)
		result, err := world.call(t, HarnessToolEvsRead, args)
		if err == nil || result != nil || world.run.Tainted() {
			t.Fatalf("%s: %+v, %v, tainted %t", when, result, err, world.run.Tainted())
		}
		return err.Error()
	}
	alone := refuse("refused with nobody reading")
	evsTestRequireReads(t, "a refused run", counts.take(), nil)

	entered, _, release := counts.holdFirst(t, evsTestReadsContent)
	type answer struct {
		result *HarnessToolResult
		err    error
	}
	call := func(world *harnessDesignTestWorld) chan *answer {
		answers := make(chan *answer, 1)
		go func() {
			result, err := world.call(t, HarnessToolEvsRead, args)
			answers <- &answer{result: result, err: err}
		}()
		return answers
	}
	trusted, untaintable := begin(false, false), begin(false, true)
	trustedAnswer := call(trusted)
	<-entered
	untaintableAnswer := call(untaintable)
	evsTestAwait(t, "the other run joining", func() bool { return evsTestJoinedCount(reader.shares().files) == 2 })
	if during := refuse("refused during the download"); during != alone {
		t.Errorf("refused during the download: %q, alone %q", during, alone)
	}
	if trusted.run.Tainted() {
		t.Error("tainted before the file came")
	}
	release()
	first := <-trustedAnswer
	if first.err != nil {
		t.Fatal(first.err)
	}
	out := &harnessEvsReadOut{}
	envelope := harnessDesignTestEnvelope(t, first.result, out)
	if !trusted.run.Tainted() || !slices.Contains(trusted.run.TaintReasons(), RunTaintUntrustedData) || first.result.Trust != HarnessToolUntrusted ||
		envelope.Trust != harnessDesignTrustUntrusted || !strings.HasPrefix(out.Content, HarnessUntrustedBegin+"\n") || !strings.Contains(out.Content, words) {
		t.Errorf("the trusted run: tainted %t, %+v, %d bytes", trusted.run.Tainted(), envelope, len(out.Content))
	}
	if other := <-untaintableAnswer; other.err == nil || other.result != nil || strings.Contains(other.err.Error(), "injected page") {
		t.Errorf("the run whose taint failed: %+v, %v", other.result, other.err)
	}
	reads := counts.take()
	if reads[evsTestReadsContent] != 1 || reads[evsTestReadsPush] != 1 {
		t.Errorf("two runs made %d downloads and %d push reads", reads[evsTestReadsContent], reads[evsTestReadsPush])
	}

	// a run after them, served from what is kept, is tainted as the first was
	later := begin(false, false)
	if result, err := later.call(t, HarnessToolEvsRead, args); err != nil || !later.run.Tainted() || result.Trust != HarnessToolUntrusted {
		t.Errorf("a later run: %+v, %v, tainted %t", result, err, later.run.Tainted())
	}
	if kept := refuse("refused with the file kept"); kept != alone {
		t.Errorf("refused with the file kept: %q, alone %q", kept, alone)
	}
	if reads := counts.take(); reads[evsTestReadsContent] != 0 || reads[evsTestReadsPush] != 0 {
		t.Errorf("a later run made %d downloads and %d push reads", reads[evsTestReadsContent], reads[evsTestReadsPush])
	}
}
