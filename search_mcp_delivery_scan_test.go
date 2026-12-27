//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// QD-2160 on a store a device holds, which has no signed index until its owner turns format 2 on. A hit of this
// device's own scan has its document key let through only where the key can be made again from the repo key the device
// holds, the ref's verified name and the path shown (FL-4). Everything else in the result meets the ordinary check.
package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

// The search of a session on a device that holds a repo's key and no index of it.
type testScanDelivery struct {
	source *memberSearchSource
	tools  *SearchTools
	// The scan of the repo's main ref, and the scans a search of it opens.
	scan   *searchEngineScan
	scans  []*searchEngineScan
	repo   Id
	ref    Id
	refKey *EvsRefKey
	valid  bool
}

// A repo whose deliveries are scanned, its source in a member's directory.
func newTestScanDelivery(t *testing.T) *testScanDelivery {
	t.Helper()
	net := newTestConfigNet(t)
	source, _ := newTestMemberReposOf(t, net, net.owner, testConfigId("directory repo"))
	running := source.host.running
	self := &testScanDelivery{source: source, repo: testConfigId("scanned repo"), valid: true}
	refKey, err := NewEvsRefKey(testHostedSearchKey(t, running, self.repo, net.owner))
	if err != nil {
		t.Fatal(err)
	}
	self.refKey = refKey
	if self.ref, err = EvsRefId(refKey, EvsMainRefName); err != nil {
		t.Fatal(err)
	}
	cursors, err := newSearchCursorTable(running.settings.Search, running.clock)
	if err != nil {
		t.Fatal(err)
	}
	source.syncer = new(SearchSync)
	engine := &SearchEngine{args: SearchEngineArgs{Scope: source, Sync: source.syncer, Cache: newTestSearchCacheWorld(t, 1024*1024*1024*1024).cache}, clock: running.clock, cursors: cursors}
	source.host.engine = engine
	search := running.searchOf()
	search.stateLock.Lock()
	search.networkId = net.networkId
	search.stateLock.Unlock()
	self.scan = &searchEngineScan{
		view:   &SearchScanView{RefKey: refKey, valid: func() bool { return self.valid }},
		scope:  &searchScopedRef{repo: &SearchScopeRepo{RepoId: self.repo}, ref: &SearchScopeRef{RefId: self.ref, Name: string(EvsMainRefName), Unbuilt: true}},
		reason: SearchExcludedUnbuilt,
	}
	self.scans = []*searchEngineScan{self.scan}
	self.tools = &SearchTools{engine: engine, networkId: net.networkId, settings: DefaultSearchToolSettings(), allowRepo: func(repo Id) bool { return repo == self.repo }}
	return self
}

// The document keys a scanned hit of path must not carry, by what each is the key of, and "" for the hit's own.
func (self *testScanDelivery) docKeys(t *testing.T, path string) map[string][indexIdByteCount]byte {
	t.Helper()
	other, err := EvsRefId(self.refKey, []byte("refs/heads/other"))
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string][indexIdByteCount]byte{}
	for name, of := range map[string]struct {
		key   []byte
		ref   Id
		path  string
		chunk uint32
	}{
		"":                {key: self.refKey.key, ref: self.ref, path: path},
		"another path":    {key: self.refKey.key, ref: self.ref, path: path + ".old"},
		"another chunk":   {key: self.refKey.key, ref: self.ref, path: path, chunk: 1},
		"another ref":     {key: self.refKey.key, ref: other, path: path},
		"another ref key": {key: bytes.Repeat([]byte{7}, evsKeyByteCount), ref: self.ref, path: path},
	} {
		if keys[name], err = indexDocKey(of.key, of.ref, []byte(of.path), of.chunk); err != nil {
			t.Fatal(err)
		}
	}
	altered := keys[""]
	altered[15] ^= 1
	keys["nothing, one bit off"] = altered
	return keys
}

// The hit a scan gives of a path whose own key, and each key of docKeys, reads as a token, so that a refusal is the
// proof's and never the ordinary check's finding nothing.
func (self *testScanDelivery) hit(t *testing.T) *SearchHit {
	t.Helper()
	for index := range 1024 {
		path := fmt.Sprintf("notes/room-%d.txt", index)
		keys := self.docKeys(t, path)
		random := true
		for _, key := range keys {
			random = random && redactEntropyRule.entropy < redactShannonEntropy([]byte(hex.EncodeToString(key[:])))
		}
		if random {
			return &SearchHit{Repo: self.repo, Ref: self.ref, Path: path, Version: 3, Time: time.Unix(1700000000, 0).UTC(), DocKey: keys[""],
				DocKind: int(IndexDocFile), State: SearchConfirmed, Trust: SearchTrustOwn}
		}
	}
	t.Fatal("no path's document keys all read as tokens")
	return nil
}

// Delivers view as a search does, and answers whether its document key may pass matcher.
func (self *testScanDelivery) delivers(t *testing.T, view *SearchHit, matcher *SecretMatcher, edits ...func(result *SearchToolResult)) bool {
	t.Helper()
	engine, session := self.tools.engine, NewId()
	lifetime, endLifetime := context.WithCancel(t.Context())
	stream := &searchEngineStream{engine: engine, session: session, scans: self.scans, more: newSearchEngineMore(), lifetime: lifetime,
		endLifetime: endLifetime, validScope: []func() bool{func() bool { return self.valid }}}
	defer stream.Close()
	cursors := engine.cursors
	token, err := cursors.open(session, stream)
	if err != nil {
		t.Fatal(err)
	}
	views := []SearchHit{*view}
	cursors.noteHits(session, token, views, self.tools.settings.OpenHitCount)
	result := &SearchToolResult{
		Hits:     []*SearchToolHit{self.tools.toolHitOf(session, view, nil, nil)},
		Coverage: []*SearchToolCoverage{{RepoId: self.repo.String(), RefId: self.ref.String(), State: self.scan.reason}},
	}
	for _, edit := range edits {
		edit(result)
	}
	env := &SearchToolEnv{Session: session, Admit: func(repo Id, path string) bool { return repo == self.repo && path == view.Path }}
	result.delivery = self.tools.mcpDelivery(env, stream, result, result.mcpHits(), result.Coverage, views)
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if !matcher.Matches(data) {
		t.Fatal("the ordinary check finds nothing in this result, so it proves nothing")
	}
	return result.VerifiedSearchDocumentKeys(self.source.host.running, self.tools.networkId, session, data, matcher)
}

// A key the device makes again passes. A key of anything else than the shown path on this ref does not.
func TestSearchMcpScannedDocumentKeyIsMadeAgain(t *testing.T) {
	world, ordinary := newTestScanDelivery(t), NewSecretMatcher(nil, nil)
	view := world.hit(t)
	if !world.delivers(t, view, ordinary) {
		t.Fatal("a scanned hit's own document key was refused")
	}
	for name, key := range world.docKeys(t, view.Path) {
		changed := *view
		changed.DocKey = key
		if name != "" && world.delivers(t, &changed, ordinary) {
			t.Errorf("the document key of %s passed", name)
		}
	}
	for name, edit := range map[string]func(hit *SearchHit){
		"another path":            func(hit *SearchHit) { hit.Path = "notes/another.txt" },
		"a hit nobody confirmed":  func(hit *SearchHit) { hit.State = SearchPossible },
		"an untrusted hit":        func(hit *SearchHit) { hit.Trust = SearchTrustUntrusted },
		"a tainted hit":           func(hit *SearchHit) { hit.Tainted = true },
		"a hit from outside":      func(hit *SearchHit) { hit.Outside = true },
		"an indexer's hit":        func(hit *SearchHit) { hit.By = "indexer" },
		"a hit of a partition":    func(hit *SearchHit) { hit.PartitionName = "current" },
		"a hit of an unread repo": func(hit *SearchHit) { hit.Repo = NewId() },
	} {
		changed := *view
		edit(&changed)
		if world.delivers(t, &changed, ordinary) {
			t.Errorf("the document key of %s passed", name)
		}
	}
}

// The proof covers the key's own bytes in its own place, and no credential the daemon holds.
func TestSearchMcpScannedDocumentKeyCoversNothingElse(t *testing.T) {
	world, ordinary := newTestScanDelivery(t), NewSecretMatcher(nil, nil)
	view := world.hit(t)
	key := hex.EncodeToString(view.DocKey[:])
	for name, edit := range map[string]func(result *SearchToolResult){
		"a snippet":        func(result *SearchToolResult) { result.Hits[0].Snippet = "token=" + testSearchDocumentKey },
		"the key repeated": func(result *SearchToolResult) { result.Hits[0].Snippet = "key: " + key },
		"a field": func(result *SearchToolResult) {
			result.Hits[0].Fields = map[string]string{"title": "secret=" + testSearchDocumentKey}
		},
		"a correction":       func(result *SearchToolResult) { result.Hits[0].Correction = "password=" + testSearchDocumentKey },
		"the status":         func(result *SearchToolResult) { result.Status.NextCursor = "token=" + testSearchDocumentKey },
		"a replaced key":     func(result *SearchToolResult) { result.Hits[0].Doc.Key = testSearchDocumentKey },
		"no coverage":        func(result *SearchToolResult) { result.Coverage = nil },
		"other coverage":     func(result *SearchToolResult) { result.Coverage[0].State = "searched" },
		"two coverage rows":  func(result *SearchToolResult) { result.Coverage = append(result.Coverage, result.Coverage[0]) },
		"an index's source":  func(result *SearchToolResult) { result.Hits[0].Source = "index" },
		"an indexer's name":  func(result *SearchToolResult) { result.Hits[0].Indexer = "indexer" },
		"a second, own hit":  func(result *SearchToolResult) { result.Hits = append(result.Hits, result.Hits[0]) },
		"another hit's name": func(result *SearchToolResult) { result.Hits[0].HitId = "another" },
	} {
		if world.delivers(t, view, ordinary, edit) {
			t.Errorf("a result with %s passed", name)
		}
	}
	for _, credential := range [][]byte{view.DocKey[:], []byte(key), []byte(key[7:27])} {
		if world.delivers(t, view, NewSecretMatcher([][]byte{credential}, nil)) {
			t.Error("a credential the daemon holds passed as a document key")
		}
	}
}

// What the proof rests on is read as the result leaves: the scan's view, the ref's name, the erasures and the held key.
func TestSearchMcpScannedDocumentKeyStandsOnTheRefAsItIsNow(t *testing.T) {
	ordinary := NewSecretMatcher(nil, nil)
	for name, change := range map[string]func(t *testing.T, world *testScanDelivery, view *SearchHit){
		"a changed view": func(t *testing.T, world *testScanDelivery, view *SearchHit) { world.valid = false },
		"no view to ask": func(t *testing.T, world *testScanDelivery, view *SearchHit) { world.scan.view.valid = nil },
		"another ref name": func(t *testing.T, world *testScanDelivery, view *SearchHit) {
			world.scan.scope.ref.Name = "refs/heads/other"
		},
		"an unnamed ref": func(t *testing.T, world *testScanDelivery, view *SearchHit) { world.scan.scope.ref.Name = "" },
		"a ref scanned twice": func(t *testing.T, world *testScanDelivery, view *SearchHit) {
			world.scans = append(world.scans, world.scan)
		},
		"a search of no scan": func(t *testing.T, world *testScanDelivery, view *SearchHit) { world.scans = nil },
		"another engine": func(t *testing.T, world *testScanDelivery, view *SearchHit) {
			world.source.host.engine = new(SearchEngine)
		},
		"a repo no more read": func(t *testing.T, world *testScanDelivery, view *SearchHit) {
			world.tools.allowRepo = func(Id) bool { return false }
		},
		"an erased document": func(t *testing.T, world *testScanDelivery, view *SearchHit) {
			cache := world.tools.engine.args.Cache
			if err := cache.SetRefVersion(world.repo, world.ref, 1); err != nil {
				t.Fatal(err)
			}
			if err := cache.maskErased(world.repo, world.ref, [][indexIdByteCount]byte{view.DocKey}); err != nil {
				t.Fatal(err)
			}
		},
		"a key no longer held": func(t *testing.T, world *testScanDelivery, view *SearchHit) {
			running := world.source.host.running
			secrets := running.instance.secrets(*running.NetworkId(), gkmUpkeepSecretsNamespace)
			if err := secrets.Delete(gkmGenerationRecordName(world.repo, 1)); err != nil {
				t.Fatal(err)
			}
		},
	} {
		world := newTestScanDelivery(t)
		view := world.hit(t)
		if !world.delivers(t, view, ordinary) {
			t.Fatalf("before %s: a scanned hit's own document key was refused", name)
		}
		change(t, world, view)
		if world.delivers(t, view, ordinary) {
			t.Errorf("after %s: the document key passed", name)
		}
	}
}
