//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// What a measured host's agents learn of the hits its hold leaves out (SearchToolEnv.Visible): search_agents and search
// answer as if those were not there, by name, by count and by coverage, and say only that a search was not complete.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Both tools' answers over the test's own repos, whose hit ids, new with every search, are taken out.
func (self *testMcpSearchWorld) visibleAnswers(t *testing.T) (*SearchAgentsToolResult, *SearchToolResult, []byte) {
	t.Helper()
	wait := 2000
	self.engine.engine.args.Scope = self.engine.scope
	agents, err := self.tools.Agents(t.Context(), self.env, &SearchAgentsToolArgs{Task: "limiter", Since: "2000-01-01T00:00:00Z", WaitMs: &wait})
	if err != nil {
		t.Fatal(err)
	}
	self.engine.engine.args.Scope = self.engine.scope
	found, err := self.tools.Search(t.Context(), self.env, &SearchToolArgs{Query: "limiter", WaitMs: &wait})
	if err != nil {
		t.Fatal(err)
	}
	hits := found.Hits
	for _, group := range agents.Groups {
		hits = append(hits, group.Top...)
	}
	for _, hit := range hits {
		hit.HitId = ""
	}
	data, err := json.Marshal([]any{agents, found.Hits, found.Counts, found.Coverage, found.Status.Complete, found.Status.TooBroad})
	if err != nil {
		t.Fatal(err)
	}
	return agents, found, data
}

// Adds repos no hit is in: the network's config, which never has an index, and with gap one whose index is off.
func (self *testMcpSearchWorld) addSilentRepos(gap bool) {
	silent := []*SearchScopeRepo{{RepoId: evsTestId("config"), Kind: protocol.RepoKind_REPO_KIND_CONFIG, Readable: true,
		Refs: []*SearchScopeRef{{RefId: evsTestId("config ref"), Default: true}}}}
	if gap {
		silent = append(silent, &SearchScopeRepo{RepoId: evsTestId("off"), Kind: protocol.RepoKind_REPO_KIND_GENERAL, Readable: true,
			Refs: []*SearchScopeRef{{RefId: evsTestId("off ref"), Default: true, IndexOff: true}}})
	}
	self.engine.scope.repos = append(self.engine.scope.repos, silent...)
}

// Four notes of two agents, one of which the host hides, then all: neither tool names a hidden note, its agent or its
// run, or counts it, and with every note hidden the answers are those of a vault that holds none.
func TestSearchHidesWhatTheHostHoldsByNameAndCount(t *testing.T) {
	documents := testMcpAgentsDocuments(t, 4)
	hiddenKey := documents[3].key
	world := newTestMcpSearchWorld(t, documents...)
	seen, found, _ := world.visibleAnswers(t)
	if len(seen.Groups) != 2 || seen.Counts.Confirmed != 4 || len(found.Hits) != 4 || found.Counts.Confirmed != 4 {
		t.Fatalf("with no hold: %d groups, %+v, %d hits, %+v", len(seen.Groups), seen.Counts, len(found.Hits), found.Counts)
	}

	world = newTestMcpSearchWorld(t, documents...)
	asked := 0
	world.env.Visible = func(_ context.Context, hit *SearchHitRef) bool {
		asked += 1
		if hit.RepoId != world.engine.sync.repoId || hit.RefId != world.engine.sync.refId || hit.Version != 1 ||
			hit.DocKind != int(IndexDocRecord) || hit.Path == "" {
			t.Errorf("asked for %+v", hit)
		}
		return hit.DocKey != hiddenKey
	}
	agents, found, data := world.visibleAnswers(t)
	// each tool asks of its 4 hits before it counts them, and of the 3 it shows again as it returns them (search_admission.go)
	if asked != 2*(4+3) {
		t.Errorf("%d hits asked for, want each tool's 4 and the 3 it shows again", asked)
	}
	if len(agents.Groups) != 1 || agents.Groups[0].HitCount != 3 || len(found.Hits) != 3 {
		t.Fatalf("%d groups, %d hits", len(agents.Groups), len(found.Hits))
	}
	want := SearchToolCounts{Confirmed: 3, Repos: 1}
	if agents.Counts != want || found.Counts != want {
		t.Errorf("counts %+v and %+v, want %+v", agents.Counts, found.Counts, want)
	}
	for _, name := range []string{"agent 1", evsTestId("run of agent 1").String(), hex.EncodeToString(hiddenKey[:])} {
		if bytes.Contains(data, []byte(name)) {
			t.Errorf("the answers name %q", name)
		}
	}
	if !bytes.Contains(data, []byte("agent 0")) {
		t.Error("the answers do not name the agent that is seen")
	}

	answers := [][]byte{}
	lunch := testAgentsDocument(t, "other", 1, "note", evsTestId("my laptop"), "agent 2", "notes on lunch", time.Time{}, false)
	for _, held := range [][]*indexPendingDocument{documents, {lunch}} {
		world := newTestMcpSearchWorld(t, held...)
		world.env.Visible = func(context.Context, *SearchHitRef) bool { return false }
		_, found, data := world.visibleAnswers(t)
		if len(found.Coverage) != 0 {
			t.Errorf("with every note hidden the coverage lists %+v", found.Coverage[0])
		}
		answers = append(answers, data)
	}
	if !bytes.Equal(answers[0], answers[1]) {
		t.Errorf("four hidden notes answer %s, none %s", answers[0], answers[1])
	}
}

// On a measured host the coverage lists the refs of the hits shown, and a gap anywhere else is one word: not complete. A
// repo that never has an index is no gap. Any other host lists each repo with its state, and complete says its pages ended.
func TestSearchCoverageOnAMeasuredHostNamesNoOtherRef(t *testing.T) {
	documents := testMcpAgentsDocuments(t, 3)
	for _, gap := range []bool{false, true} {
		world := newTestMcpSearchWorld(t, documents...)
		world.addSilentRepos(gap)
		agents, found, data := world.visibleAnswers(t)
		if !agents.Complete || !found.Status.Complete || !bytes.Contains(data, []byte(evsTestId("config").String())) ||
			bytes.Contains(data, []byte(evsTestId("off").String())) != gap {
			t.Fatalf("an ordinary host, a gap %t: complete %t and %t, %s", gap, agents.Complete, found.Status.Complete, data)
		}

		world = newTestMcpSearchWorld(t, documents...)
		world.addSilentRepos(gap)
		reports := 0
		world.env.Report = func(*SearchToolProgress) { reports += 1 }
		world.env.Visible = func(context.Context, *SearchHitRef) bool { return true }
		agents, found, data = world.visibleAnswers(t)
		if agents.Complete != !gap || found.Status.Complete != !gap {
			t.Errorf("a measured host, a gap %t: complete %t and %t", gap, agents.Complete, found.Status.Complete)
		}
		if len(found.Coverage) != 1 || found.Coverage[0].RepoId != world.engine.sync.repoId.String() || found.Coverage[0].RefId != world.engine.sync.refId.String() ||
			found.Counts.Excluded != 0 || agents.Counts.Excluded != 0 || agents.Counts.Repos != 1 || reports != 0 {
			t.Errorf("a measured host, a gap %t: %+v, counts %+v and %+v, %d reports", gap, found.Coverage[0], found.Counts, agents.Counts, reports)
		}
		for _, silent := range []string{"config", "off"} {
			if bytes.Contains(data, []byte(evsTestId(silent).String())) || bytes.Contains(data, []byte(evsTestId(silent+" ref").String())) {
				t.Errorf("a measured host names the %s repo: %s", silent, data)
			}
		}
	}
}

// What keeps a search from having read all of its breadth.
func TestSearchProgressReadWhole(t *testing.T) {
	searched := SearchRepoCoverage{RepoId: NewId(), RefId: NewId(), State: "searched", All: SearchAllAbsent}
	covered := func(edit func(coverage *SearchRepoCoverage)) SearchProgress {
		coverage := searched
		edit(&coverage)
		return SearchProgress{Coverage: []SearchRepoCoverage{searched, coverage}}
	}
	for name, test := range map[string]struct {
		progress SearchProgress
		whole    bool
	}{
		"nothing in its breadth":  {progress: SearchProgress{}, whole: true},
		"one ref by its index":    {progress: covered(func(*SearchRepoCoverage) {}), whole: true},
		"its older shards too":    {progress: covered(func(coverage *SearchRepoCoverage) { coverage.All, coverage.AllTotal = SearchAllCurrent, 2 }), whole: true},
		"the config left out":     {progress: SearchProgress{Excluded: []SearchExclusion{{RepoId: NewId(), Reason: SearchExcludedNoIndex}}}, whole: true},
		"older shards not usable": {progress: covered(func(coverage *SearchRepoCoverage) { coverage.All, coverage.AllTotal = SearchAllStale, 2 }), whole: false},
		"older shards on the way": {progress: covered(func(coverage *SearchRepoCoverage) { coverage.All, coverage.AllTotal = SearchAllFetching, 2 }), whole: false},
		"a scan, its index off":   {progress: covered(func(coverage *SearchRepoCoverage) { coverage.State = SearchExcludedIndexOff }), whole: false},
		"a ref not built":         {progress: SearchProgress{Excluded: []SearchExclusion{{RepoId: NewId(), Reason: SearchExcludedUnbuilt}}}, whole: false},
		"a deposit-only repo":     {progress: SearchProgress{Excluded: []SearchExclusion{{RepoId: NewId(), Reason: SearchExcludedDepositOnly}}}, whole: false},
		"a partition too broad":   {progress: SearchProgress{TooBroad: true}, whole: false},
	} {
		if whole := test.progress.readWhole(); whole != test.whole {
			t.Errorf("%s: whole %t", name, whole)
		}
	}
}

// Only a measured host checks its agents' hits. Its check refuses each one while the host has no hold to read by.
func TestAgentSearchVisibleIsAMeasuredHostsAlone(t *testing.T) {
	running := &Sidecar{settings: testDefaultSettings()}
	if running.AgentSearchVisible() != nil {
		t.Fatal("a sidecar with no container checks its agents' hits")
	}
	running.settings.Harness.container = &enclaveHarnessRole{}
	visible := running.AgentSearchVisible()
	if visible == nil {
		t.Fatal("a measured host does not check its agents' hits")
	}
	if visible(t.Context(), &SearchHitRef{RepoId: NewId(), RefId: NewId(), Path: "notes.md", Version: 1, DocKind: int(IndexDocFile)}) || visible(t.Context(), nil) {
		t.Fatal("a measured host with no hold lets a hit through")
	}
	var none *Sidecar
	if visible := none.AgentSearchVisible(); visible == nil || visible(t.Context(), &SearchHitRef{}) {
		t.Fatal("no sidecar lets a hit through")
	}
}
