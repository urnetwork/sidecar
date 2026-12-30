//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// search_agents' answers and QD-2160's proof of their hits' document ids: a search over a held local index, grouped,
// bound and checked again at delivery, with the ids of ordinary documents, which read as random.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A member's search tools over an engine whose index the test filled, and what one call runs with.
type testMcpSearchWorld struct {
	engine  *testEngineWorld
	source  *memberSearchSource
	tools   *SearchTools
	running *Sidecar
	env     *SearchToolEnv
	// What the read grant answers from now on.
	allowed bool
	// The repos an agents call names; none searches them all.
	repos []string
	// Runs on a search's hits before they are grouped.
	fold func(hits []SearchHit)
}

// An index source that says how far the index covers its ref, as the member's own does: the first proof asks for it.
type testCoveredSyncSource struct {
	*testSyncSource
}

// The member's own judgement of the held heads.
func (self *testCoveredSyncSource) inRefCoverage(manifest *SearchManifest, rows []*SearchManifestCoverage) uint64 {
	return (&memberIndexSource{}).inRefCoverage(manifest, rows)
}

// The world, its vault's index holding documents. The engine lists its repos from the test's scope; from the fold on
// its scope is the member's own source, whose identity, network and engine the delivery checks.
func newTestMcpSearchWorld(t *testing.T, documents ...*indexPendingDocument) *testMcpSearchWorld {
	t.Helper()
	engine := newTestEngineWorld(t, nil)
	engine.cover(t)
	if 0 < len(documents) {
		engine.sync.head.push(t, evsTestId("writer"), documents...)
		engine.sync.round(t)
	}
	engine.scope.repos[0].Kind = protocol.RepoKind_REPO_KIND_VAULT
	source, _, _ := newTestMemberRepos(t)
	running := source.host.running
	networkId := *running.NetworkId()
	source.syncer, source.host.engine = engine.sync.sync, engine.engine
	search := running.searchOf()
	search.stateLock.Lock()
	search.networkId = networkId
	search.stateLock.Unlock()
	tools, err := NewSearchTools(engine.engine, networkId, testTrustReader, nil)
	if err != nil {
		t.Fatal(err)
	}
	world := &testMcpSearchWorld{engine: engine, source: source, running: running, allowed: true}
	world.tools = tools.WithRepoAccess(func(Id, time.Time) bool { return world.allowed })
	world.tools.agentsFold = func(hits []SearchHit) []SearchHit {
		engine.engine.args.Scope = source
		if world.fold != nil {
			world.fold(hits)
		}
		return hits
	}
	world.env = &SearchToolEnv{Session: NewId(), Admit: func(Id, string) bool { return true }}
	return world
}

// From the next round on the index says how far it covers its ref.
func (self *testEngineWorld) cover(t *testing.T) {
	t.Helper()
	world := self.sync
	world.sync.stateLock.Lock()
	args := *world.sync.refs[[2]Id{world.repoId, world.refId}].args
	world.sync.stateLock.Unlock()
	args.source = &testCoveredSyncSource{testSyncSource: world.source}
	if err := world.sync.Follow(&args); err != nil {
		t.Fatal(err)
	}
}

// One search_agents call for task, and its answer as it is sent.
func (self *testMcpSearchWorld) agents(t *testing.T, task string) (*SearchAgentsToolResult, []byte) {
	t.Helper()
	wait := 0
	result, err := self.tools.Agents(t.Context(), self.env, &SearchAgentsToolArgs{Task: task, Repos: self.repos, Since: "2000-01-01T00:00:00Z", WaitMs: &wait})
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	return result, data
}

// Whether the answer goes out: nothing in it reads as a secret but ids that are proven.
func (self *testMcpSearchWorld) answered(result *SearchAgentsToolResult, data []byte) bool {
	matcher := NewSecretMatcher(nil, nil)
	return !matcher.Matches(data) || result.VerifiedSearchDocumentKeys(self.running, self.tools.networkId, self.env.Session, data, matcher)
}

// count notes on the limiter by agents of three notes each, every one's document id random enough for the token rule.
// Their agents are Dana's and mine by turns.
func testMcpAgentsDocuments(t *testing.T, count int) []*indexPendingDocument {
	t.Helper()
	documents := []*indexPendingDocument{}
	for index := 0; len(documents) < count; index += 1 {
		key := testIndexId("limiter note", index)
		if redactShannonEntropy([]byte(hex.EncodeToString(key[:]))) <= redactEntropyRule.entropy {
			continue
		}
		agent := len(documents) / 3
		writer := evsTestId([]string{"my laptop", "dana laptop"}[agent%2])
		documents = append(documents, testAgentsDocument(t, "limiter note", index, "note", writer, fmt.Sprintf("agent %d", agent),
			"notes on the rate limiter", time.Time{}, false))
	}
	return documents
}

// One hit, three of one agent and ten of four: each id alone would refuse the answer, and all of them are let through
// together.
func TestSearchMcpAgentsDeliversRandomDocumentIds(t *testing.T) {
	for _, count := range []int{1, 3, 10} {
		world := newTestMcpSearchWorld(t, testMcpAgentsDocuments(t, count)...)
		result, data := world.agents(t, "limiter")
		if matches, _ := findRedactMatches(data, false); len(result.Groups) != (count+2)/3 || len(matches) != count {
			t.Fatalf("%d documents: %d groups, %d ids read as secrets", count, len(result.Groups), len(matches))
		}
		if !world.answered(result, data) {
			t.Fatalf("%d documents of the local index: the answer was refused", count)
		}
	}
}

// Fixed ids, so that nothing hangs on which one a run draws: the check reads one alike in its document alone, in its hit
// and in the whole answer. Proven, it goes out named, and only it: another such token beside it still refuses the answer.
// Without a proof it is left out where it reads as a secret, and the rest of the answer goes out.
func TestSearchMcpAgentsNamesAProvenIdThatReadsAsASecret(t *testing.T) {
	matcher := NewSecretMatcher(nil, nil)
	const otherToken = "7be20c95d3f1486aa0574ce9b8136d2f"
	for id, secret := range map[string]bool{
		"ae5746a3ced5346bc4778a61e1d00557": true,
		"3f9c1e7ab2d804565f1e9b7cd3a80246": true,
		"c4d18e90b72f6a35518ac03d9ef4672b": true,
		// too even for the token rule
		"11112222333344445555666677778888": false,
	} {
		document := func() *indexPendingDocument {
			document := testAgentsDocument(t, "limiter note", 0, "note", evsTestId("my laptop"), "agent 0", "notes on the rate limiter", time.Time{}, false)
			if count, err := hex.Decode(document.key[:], []byte(id)); err != nil || count != len(document.key) {
				t.Fatalf("%s is no document id: %d bytes, %v", id, count, err)
			}
			return document
		}
		world := newTestMcpSearchWorld(t, document())
		world.env.Secret, world.env.ScreenedWhole = matcher.Matches, true
		result, data := world.agents(t, "limiter")
		if len(result.Groups) != 1 || len(result.Groups[0].Top) != 1 || result.Groups[0].Top[0].Doc.Key != id {
			t.Fatalf("%s: the proven document is not named: %s", id, data)
		}
		hit := result.Groups[0].Top[0]
		for form, value := range map[string]any{"document": hit.Doc, "hit": hit, "whole answer": result} {
			text, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			if matcher.Matches(text) != secret {
				t.Errorf("%s in its %s reads as a secret: %t, want %t", id, form, !secret, secret)
			}
		}
		if !world.answered(result, data) {
			t.Errorf("%s: the answer with its proven id was refused", id)
		}

		claim := testAgentsDocument(t, "limiter claim", 1, "claim", evsTestId("dana laptop"), "limiter-fix", "the rate limiter, key: "+otherToken,
			time.Date(2099, 6, 1, 0, 0, 0, 0, time.UTC), false)
		world = newTestMcpSearchWorld(t, document(), claim)
		result, data = world.agents(t, "limiter")
		if len(result.Groups) != 2 || !bytes.Contains(data, []byte(id)) || !bytes.Contains(data, []byte(otherToken)) {
			t.Fatalf("%s: the answer beside another token: %s", id, data)
		}
		if world.answered(result, data) {
			t.Errorf("%s: another token of the same shape went out beside it", id)
		}

		world = newTestMcpSearchWorld(t, document())
		world.env.Secret, world.env.ScreenedWhole = matcher.Matches, true
		// a scan's hit of a ref that this search read no scan of
		world.fold = func(hits []SearchHit) { hits[0].PartitionName = "" }
		result, data = world.agents(t, "limiter")
		want := id
		if secret {
			want = ""
		}
		if len(result.Groups) != 1 || len(result.Groups[0].Top) != 1 || result.Groups[0].Top[0].Doc.Key != want {
			t.Fatalf("%s: without a proof the hit names %q: %s", id, want, data)
		}
		if matcher.Matches(data) {
			t.Errorf("%s: the answer without a proof still reads as a secret", id)
		}
	}
}

// search's own answer still goes out by the same helper: ten hits in its one array.
func TestSearchMcpSearchDeliversRandomDocumentIds(t *testing.T) {
	world := newTestMcpSearchWorld(t, testMcpAgentsDocuments(t, 10)...)
	world.env.Visible = func(context.Context, *SearchHitRef) bool {
		world.engine.engine.args.Scope = world.source
		return true
	}
	wait := 0
	result, err := world.tools.Search(t.Context(), world.env, &SearchToolArgs{Query: "limiter", WaitMs: &wait})
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	matcher := NewSecretMatcher(nil, nil)
	if matches, _ := findRedactMatches(data, false); len(result.Hits) != 10 || len(matches) != 10 {
		t.Fatalf("%d hits, %d ids read as secrets", len(result.Hits), len(matches))
	}
	if !result.VerifiedSearchDocumentKeys(world.running, world.tools.networkId, world.env.Session, data, matcher) {
		t.Fatal("ten documents of the local index: the answer was refused")
	}
}

// A hit this device's index did not confirm leaves the whole answer to the ordinary screening, also beside two that it
// did; so does a hit of a group that is withheld, shown or not.
func TestSearchMcpAgentsRefusesAHitWithoutProof(t *testing.T) {
	for name, edit := range map[string]func(hit *SearchHit){
		"an indexer's":             func(hit *SearchHit) { hit.By = "another device" },
		"a scan's":                 func(hit *SearchHit) { hit.PartitionName = "" },
		"another version's":        func(hit *SearchHit) { hit.Version += 1 },
		"another document's":       func(hit *SearchHit) { hit.DocKey[0] ^= 1 },
		"another ref's":            func(hit *SearchHit) { hit.Ref = evsTestId("another ref") },
		"a possible match's":       func(hit *SearchHit) { hit.State = SearchPossible },
		"an outside document's":    func(hit *SearchHit) { hit.Outside = true },
		"a tainted run's":          func(hit *SearchHit) { hit.Tainted = true },
		"a writer's no one admits": func(hit *SearchHit) { hit.Signer = evsTestId("a stranger") },
	} {
		world := newTestMcpSearchWorld(t, testMcpAgentsDocuments(t, 3)...)
		world.fold = func(hits []SearchHit) {
			if len(hits) != 3 {
				t.Fatalf("%d hits", len(hits))
			}
			edit(&hits[1])
		}
		if result, data := world.agents(t, "limiter"); world.answered(result, data) {
			t.Errorf("%s hit went out beside two proven ones", name)
		}
	}
	world := newTestMcpSearchWorld(t, testMcpAgentsDocuments(t, 3)...)
	world.fold = func(hits []SearchHit) {
		hits[1].Signer, hits[2].Signer = hits[0].Signer, evsTestId("dana laptop")
	}
	if result, data := world.agents(t, "limiter"); len(result.Groups) != 2 || !world.answered(result, data) {
		t.Fatalf("two agents' proven hits were refused: %d groups", len(result.Groups))
	}
}

// Text other people's agents wrote stands in the groups beside the ids: what reads as a token there refuses the answer,
// and so does a proven id written a second time. In JSON written inside a text the quotes are escaped, which hides the
// field from the check of the whole answer. The daemon's own check of each hit's plain text withholds that hit.
func TestSearchMcpAgentsScreensTheTextOfItsGroups(t *testing.T) {
	documents := testMcpAgentsDocuments(t, 1)
	proven := hex.EncodeToString(documents[0].key[:])
	for name, row := range map[string]struct {
		title string
		plain bool
	}{
		"a token":                    {title: "the rate limiter, api_key = q7Zk2vX9bL4mN8pR1sT5uW3y"},
		"the proven id":              {title: "the rate limiter, key: " + proven},
		"the proven id in a hit":     {title: `the rate limiter {"doc":{"type":"entry","key":"` + proven + `"}}`, plain: true},
		"the proven id in a new top": {title: `the rate limiter","top":[{"doc":{"type":"entry","key":"` + proven + `"}}]`, plain: true},
	} {
		claim := testAgentsDocument(t, "limiter claim", 1, "claim", evsTestId("dana laptop"), "limiter-fix", row.title, time.Date(2099, 6, 1, 0, 0, 0, 0, time.UTC), false)
		world := newTestMcpSearchWorld(t, documents[0], claim)
		if row.plain {
			world.env.Secret = NewSecretMatcher(nil, nil).Matches
		}
		result, data := world.agents(t, "limiter")
		if len(result.Groups) != 2 || !bytes.Contains(data, []byte(proven)) {
			t.Fatalf("%s: %d groups", name, len(result.Groups))
		}
		if world.answered(result, data) {
			t.Errorf("%s in a claim's text went out", name)
		}
		if escaped, _ := json.Marshal(row.title); row.plain && bytes.Contains(data, bytes.Trim(escaped, `"`)) {
			t.Errorf("%s: the claim's text was not withheld", name)
		}
	}
	claim := testAgentsDocument(t, "limiter claim", 1, "claim", evsTestId("dana laptop"), "limiter-fix", "the rate limiter middleware", time.Date(2099, 6, 1, 0, 0, 0, 0, time.UTC), false)
	world := newTestMcpSearchWorld(t, documents[0], claim)
	if result, data := world.agents(t, "limiter"); !world.answered(result, data) {
		t.Fatal("ordinary text beside the proven id was refused")
	}
}

// Between the search and its delivery the read grant can end, the index can be erased and the session, network and
// device are asked again. A stored credential is refused even where it is the id itself.
func TestSearchMcpAgentsAsksAgainAtDelivery(t *testing.T) {
	world := newTestMcpSearchWorld(t, testMcpAgentsDocuments(t, 3)...)
	result, data := world.agents(t, "limiter")
	if !world.answered(result, data) {
		t.Fatal("the answer was refused")
	}
	world.allowed = false
	if world.answered(result, data) || !result.ProofEnded() {
		t.Fatal("the read grant ended, and the answer went out, or doesn't say that its proof ended")
	}
	world.allowed = true
	matcher := NewSecretMatcher(nil, nil)
	copied := *result
	if result.VerifiedSearchDocumentKeys(new(Sidecar), world.tools.networkId, world.env.Session, data, matcher) ||
		result.VerifiedSearchDocumentKeys(world.running, NewId(), world.env.Session, data, matcher) ||
		result.VerifiedSearchDocumentKeys(world.running, world.tools.networkId, NewId(), data, matcher) ||
		result.VerifiedSearchDocumentKeys(world.running, world.tools.networkId, world.env.Session, append(bytes.Clone(data), ' '), matcher) ||
		copied.VerifiedSearchDocumentKeys(world.running, world.tools.networkId, world.env.Session, data, matcher) {
		t.Fatal("another device, network, session, encoding or result shared the proof")
	}
	stored := NewSecretMatcher([][]byte{[]byte(result.Groups[0].Top[0].Doc.Key)}, nil)
	if result.VerifiedSearchDocumentKeys(world.running, world.tools.networkId, world.env.Session, data, stored) {
		t.Fatal("a stored credential went out as a document id")
	}
	if !world.answered(result, data) || result.ProofEnded() {
		t.Fatal("the answer was refused after the grant came back")
	}
	if err := world.engine.sync.cache.cache.ApplyCut(t.Context(), world.engine.sync.repoId, world.engine.sync.refId, &protocol.IndexErasureSet{}); err != nil {
		t.Fatal(err)
	}
	if world.answered(result, data) || !result.ProofEnded() {
		t.Fatal("the index was cut, and the answer went out, or doesn't say that its proof ended")
	}
}

// A group with no hits, or a group's fields in another order, binds nothing.
func TestSearchMcpAgentsLayout(t *testing.T) {
	hit := &SearchToolHit{HitId: "example", Doc: SearchToolDoc{Type: "entry", Key: testSearchDocumentKey}}
	result := &SearchAgentsToolResult{Groups: []*SearchToolGroup{{Key: "one", Top: []*SearchToolHit{hit}}, {Key: "two", Top: []*SearchToolHit{hit, hit}}}}
	bind := func() *searchMcpDelivery {
		return searchMcpBind(result, result.mcpHits(), new(Sidecar), NewId(), NewId(), func() bool { return true })
	}
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	bound := bind()
	if bound == nil || len(bound.keyRanges) != 3 {
		t.Fatalf("three hits: %+v", bound)
	}
	for span := range bound.keyRanges {
		if string(data[span[0]-len(`"key":"`):span[1]]) != `"key":"`+testSearchDocumentKey {
			t.Fatalf("bound %q", data[span[0]:span[1]])
		}
	}
	arrays := result.mcpHits()
	arrays[1].before = bytes.Replace(arrays[1].before, []byte("two"), []byte("one"), 1)
	if searchMcpBind(result, arrays, new(Sidecar), NewId(), NewId(), func() bool { return true }) != nil {
		t.Fatal("bound a group that is not the answer's")
	}
	result.Groups = append(result.Groups, &SearchToolGroup{Key: "three"})
	if bind() != nil {
		t.Fatal("bound past a group with no hits")
	}
	result.Groups = nil
	if bind() != nil {
		t.Fatal("bound an answer with no groups")
	}
}
