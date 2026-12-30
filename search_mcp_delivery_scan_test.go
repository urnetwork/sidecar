//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// QD-2160 on a store whose repo has no signed index yet. A hit of this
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
	// How many searches it has opened.
	searchCount int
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
	session := NewId()
	result, data := self.answer(t, session, self.searched(t, session, view), view, edits...)
	if !matcher.Matches(data) {
		t.Fatal("the ordinary check finds nothing in this result, so it proves nothing")
	}
	return result.VerifiedSearchDocumentKeys(self.source.host.running, self.tools.networkId, session, data, matcher)
}

// A finished search of session that found view: its cursor lives and keeps the hit.
func (self *testScanDelivery) searched(t *testing.T, session Id, view *SearchHit) *searchEngineStream {
	t.Helper()
	engine := self.tools.engine
	lifetime, endLifetime := context.WithCancel(t.Context())
	stream := &searchEngineStream{engine: engine, session: session, scans: self.scans, more: newSearchEngineMore(), lifetime: lifetime,
		endLifetime: endLifetime, validScope: []func() bool{func() bool { return self.valid }}}
	cursors := engine.cursors
	token, err := cursors.open(session, stream)
	if err != nil {
		t.Fatal(err)
	}
	cursors.noteHits(session, token, []SearchHit{*view}, self.tools.settings.OpenHitCount)
	cursors.finish(session, token)
	id, ok := cursors.cursorId(session, token)
	if !ok {
		t.Fatal("the session cannot hold its own cursor's token")
	}
	// each search begins a second after the last, whatever the clock's step, and also where its scope has ended already
	self.searchCount += 1
	cursors.stateLock.Lock()
	defer cursors.stateLock.Unlock()
	cursors.cursors[id].openedAt = cursors.cursors[id].openedAt.Add(time.Duration(self.searchCount) * time.Second)
	return stream
}

// The answer of session's search stream, which found view, with its proof, and as it is sent.
func (self *testScanDelivery) answer(t *testing.T, session Id, stream *searchEngineStream, view *SearchHit, edits ...func(result *SearchToolResult)) (*SearchToolResult, []byte) {
	t.Helper()
	result := &SearchToolResult{
		Hits:     []*SearchToolHit{self.tools.toolHitOf(&SearchToolEnv{Session: session}, view, nil)},
		Coverage: []*SearchToolCoverage{{RepoId: self.repo.String(), RefId: self.ref.String(), State: self.scan.reason}},
	}
	for _, edit := range edits {
		edit(result)
	}
	env := &SearchToolEnv{Session: session, Admit: func(repo Id, path string) bool { return repo == self.repo && path == view.Path }}
	result.delivery = self.tools.mcpDelivery(env, stream, result, result.mcpHits(), result.Coverage, []SearchHit{*view})
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	return result, data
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

// FIND-1. One session finds a file in the repo's index, whose row names no writer, and once the index is off in this
// device's own scan of the file, which names one. Both hits have one id, and the first is judged a member's and the second
// the person's own. The proof of each answer stands on what its own search kept, in whatever order the session's cursors
// are asked, and the id opens as the newest search judged it.
func TestSearchMcpProofStandsBesideAnotherSearchOfItsSession(t *testing.T) {
	world, matcher := newTestScanDelivery(t), NewSecretMatcher(nil, nil)
	memberId, laptopId := testConfigId("dana"), testConfigId("dana's laptop")
	reader := &SearchTrustReader{MemberId: memberId, MemberOf: func(sidecarId Id) (Id, bool) { return memberId, sidecarId == laptopId }}
	scanned := world.hit(t)
	indexed := *scanned
	scanned.Signer = laptopId
	scanned.Trust, indexed.Trust = searchTrustOf(scanned, reader), searchTrustOf(&indexed, reader)
	if scanned.Trust != SearchTrustOwn || indexed.Trust != SearchTrustMember {
		t.Fatalf("the scan's hit is judged %s and the index's %s", scanned.Trust, indexed.Trust)
	}
	session, running, networkId := NewId(), world.source.host.running, world.tools.networkId
	world.searched(t, session, &indexed)
	result, data := world.answer(t, session, world.searched(t, session, scanned), scanned)
	if !matcher.Matches(data) {
		t.Fatal("the ordinary check finds nothing in this result, so it proves nothing")
	}
	// the cursors are a map: each time they are asked is another order of them
	const askCount = 256
	refusedCount, falseCount := 0, 0
	for range askCount {
		if !result.VerifiedSearchDocumentKeys(running, networkId, session, data, matcher) {
			refusedCount += 1
			if !result.ProofEnded() {
				falseCount += 1
			}
		}
	}
	if refusedCount != 0 {
		t.Errorf("the scan's answer was refused %d of %d times beside the index's, %d of them as a secret", refusedCount, askCount, falseCount)
	}
	opensAs := func(want SearchTrust) {
		t.Helper()
		otherCount := 0
		for range askCount {
			if ref, err := world.tools.OpenHit(session, result.Hits[0].HitId); err != nil || ref.trust != want {
				otherCount += 1
			}
		}
		if otherCount != 0 {
			t.Errorf("the id opened otherwise than as %s, as the newest search judged it, %d of %d times", want, otherCount, askCount)
		}
	}
	opensAs(SearchTrustOwn)
	// a search of the session that ends while this answer is on its way takes nothing from its proof
	world.searched(t, session, &indexed)
	opensAs(SearchTrustMember)
	if !result.VerifiedSearchDocumentKeys(running, networkId, session, data, matcher) || result.ProofEnded() {
		t.Error("a later search of the session ended the proof")
	}
	// what other searches keep of the id proves nothing for this one
	changed := *scanned
	changed.Trust = SearchTrustMember
	changed.inexact = true
	if other, data := world.answer(t, session, world.searched(t, session, scanned), &changed); other.VerifiedSearchDocumentKeys(running, networkId, session, data, matcher) {
		t.Error("a hit that no search of the session kept so passed")
	}
	world.tools.engine.cursors.endSession(session)
	if result.VerifiedSearchDocumentKeys(running, networkId, session, data, matcher) || !result.ProofEnded() {
		t.Error("the session ended, and the answer went out, or doesn't say that its proof ended")
	}
}

// What a proof rests on can be away for one read and back at the next. The answer refused for that says that its proof
// ended, so its search begins anew, and is not taken for one that holds a secret. An answer that holds one says nothing
// of its proof.
func TestSearchMcpProofAwayForOneReadHasEnded(t *testing.T) {
	world, matcher := newTestScanDelivery(t), NewSecretMatcher(nil, nil)
	view, session := world.hit(t), NewId()
	running, networkId := world.source.host.running, world.tools.networkId
	awayCount := 0
	world.scan.view.valid = func() bool {
		if awayCount == 0 {
			return true
		}
		awayCount -= 1
		return false
	}
	result, data := world.answer(t, session, world.searched(t, session, view), view)
	awayCount = 1
	if result.VerifiedSearchDocumentKeys(running, networkId, session, data, matcher) {
		t.Fatal("an answer went out whose proof did not stand")
	}
	if !result.ProofEnded() {
		t.Error("an answer refused because its proof did not stand reads as one that holds a secret")
	}
	if !result.VerifiedSearchDocumentKeys(running, networkId, session, data, matcher) || result.ProofEnded() {
		t.Error("the proof stands again, and the answer was refused")
	}
	result, data = world.answer(t, session, world.searched(t, session, view), view, func(result *SearchToolResult) { result.Hits[0].Snippet = "token=" + testSearchDocumentKey })
	if result.VerifiedSearchDocumentKeys(running, networkId, session, data, matcher) || result.ProofEnded() {
		t.Error("an answer with a secret went out, or reads as one whose proof ended")
	}
}
