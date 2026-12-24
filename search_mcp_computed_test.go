//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// QD-2160's second proof: a record entry's or a run card's document id, made again by this device's own ref key from
// the document's ref and name, in search's and search_agents' answers over a vault this device scans.

package sidecar

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"google.golang.org/protobuf/proto"
)

// A search world that also holds a vault with no index, read whole: its claims stand in one writer's stream, and the
// engine scans them.
type testMcpRecordWorld struct {
	*testMcpSearchWorld
	vaultId Id
	refId   Id
	refKey  *EvsRefKey
	log     *recordReadLog
}

// The id of the vault's document at path.
func (self *testMcpRecordWorld) docKey(t *testing.T, refId Id, path string, chunk uint32) [indexIdByteCount]byte {
	t.Helper()
	key, err := indexDocKey(self.refKey.key, refId, []byte(path), chunk)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// The world with a claim of its own run for each of texts, their documents' and cards' ids all random enough for the
// token rule. documents are in the index beside the vault. A text may name the id of its claim: it follows idWord.
func newTestMcpRecordWorld(t *testing.T, texts []string, documents ...*indexPendingDocument) *testMcpRecordWorld {
	t.Helper()
	world := &testMcpRecordWorld{testMcpSearchWorld: newTestMcpSearchWorld(t, documents...), vaultId: evsTestId("claims vault")}
	key := testHostedSearchKey(t, world.running, world.vaultId, newTestConfigNet(t).owner)
	refKey, err := NewEvsRefKey(key)
	if err != nil {
		t.Fatal(err)
	}
	world.refKey = refKey
	writer := evsTestId("dana laptop")
	if world.refId, err = EvsRefId(refKey, RecordStreamRefName(writer)); err != nil {
		t.Fatal(err)
	}
	indexRef, err := EvsRefId(refKey, EvsIndexRefName)
	if err != nil {
		t.Fatal(err)
	}
	world.log = &recordReadLog{logId: world.vaultId, complete: true, searchRevision: 1, streamRefIds: map[Id]Id{writer: world.refId}}
	random := func(path string) bool {
		docKey := world.docKey(t, world.refId, path, 0)
		return redactEntropyRule.entropy < redactShannonEntropy([]byte(hex.EncodeToString(docKey[:])))
	}
	run := 0
	for n := uint64(1); len(world.log.ordered) < len(texts); n += 1 {
		path, err := RecordStreamPath(n)
		if err != nil {
			t.Fatal(err)
		}
		if !random(path) {
			continue
		}
		for run += 1; !random(string(indexRunCardName(testRunIdOf(run)))); run += 1 {
		}
		entryId, runId := testIdOf("claim entry", run), testRunIdOf(run)
		docKey := world.docKey(t, world.refId, path, 0)
		text := texts[len(world.log.ordered)]
		if text == testMcpOwnId {
			text = "the rate limiter, key: " + hex.EncodeToString(docKey[:])
		}
		body, err := proto.Marshal(&protocol.CoordinationBody{Text: text, ClaimState: 1, ExpiresMillis: world.engine.sync.cache.clock.Now().AddDate(1, 0, 0).UnixMilli()})
		if err != nil {
			t.Fatal(err)
		}
		world.log.ordered = append(world.log.ordered, &RecordReadEntry{
			LogId: world.vaultId, EntryId: entryId, State: RecordEntryLive, Body: body,
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
				EntryId: entryId.Bytes(), RunId: runId.Bytes(), WriterSidecarId: writer.Bytes(), Kind: uint32(RecordKindClaim),
			}},
			Copies: []*RecordEntryCopy{{StreamSidecarId: writer, Version: n, Path: path, TimeMillis: world.running.clock.Now().UnixMilli()}},
		})
	}
	world.source.record.reader.logs[world.vaultId] = world.log
	// the vault is this device's own member's, and nothing in it is on the member's list of what to leave out
	own := world.source.record.writer
	auth := &testScrubRecordAuth{fuzzRecordAuth: &fuzzRecordAuth{writerId: own.sidecarId, logId: world.vaultId}, memberId: evsTestId("this member"), consent: true}
	own.authFunc = func() RecordAuthView { return auth }
	world.running.records.redactions = newTestRedactionList(t, &testRedactionListStore{}, 55)
	world.engine.engine.args.Scan = func(ctx context.Context, repoId Id, refId Id) (*SearchScanView, error) {
		return world.source.recordScan(ctx, repoId, refId, protocol.RepoKind_REPO_KIND_VAULT, refKey)
	}
	world.engine.scope.repos = append(world.engine.scope.repos, &SearchScopeRepo{
		RepoId: world.vaultId, Kind: protocol.RepoKind_REPO_KIND_VAULT, Readable: true, valid: func() bool { return true },
		Refs: []*SearchScopeRef{{RefId: world.refId, Name: string(RecordStreamRefName(writer)), indexRef: indexRef, Companion: true, Unbuilt: true}},
	})
	// a scan reads only a repo the call names
	world.repos = []string{world.engine.sync.repoId.String(), world.vaultId.String()}
	return world
}

// A claim's text that names the claim's own document id.
const testMcpOwnId = "the document's own id"

// The nth id of label.
func testIdOf(label string, n int) Id {
	key := testIndexId(label, n)
	return Id(key)
}

// The nth claim's run.
func testRunIdOf(n int) Id {
	return testIdOf("claim run", n)
}

// Changes the vault's log, as an entry's erasure or a newer entry read from its stream does.
func (self *testMcpRecordWorld) change() {
	reader := self.source.record.Reader()
	reader.stateLock.Lock()
	defer reader.stateLock.Unlock()
	self.log.searchChangedWithLock()
}

// The claims and run cards of a vault this device scans go out, one, three and ten of them, alone and beside a document
// its index holds: no id is the index's to prove, and each would refuse the answer.
func TestSearchMcpRecordDeliversTheIdsItsKeyMakes(t *testing.T) {
	for _, count := range []int{1, 3, 10} {
		for _, held := range []int{0, 1} {
			texts := make([]string, count)
			for index := range texts {
				texts[index] = "the rate limiter middleware"
			}
			world := newTestMcpRecordWorld(t, texts, testMcpAgentsDocuments(t, held)...)
			kinds := map[string]int{}
			world.fold = func(hits []SearchHit) {
				for _, hit := range hits {
					if hit.Repo == world.vaultId {
						kinds[searchHitField(&hit, searchFieldKind)] += 1
					}
				}
			}
			result, data := world.agents(t, "limiter")
			if matches, _ := findRedactMatches(data, false); kinds["claim"] != count || len(matches) == 0 || len(result.Groups) != 1+held {
				t.Fatalf("%d claims, %d in the index: %v, %d groups, %d ids read as secrets", count, held, kinds, len(result.Groups), len(matches))
			}
			if !world.answered(result, data) {
				t.Fatalf("%d claims, %d in the index: the answer was refused", count, held)
			}
		}
	}
}

// search's one array of hits, over the same vault.
func TestSearchMcpRecordDeliversASearch(t *testing.T) {
	world := newTestMcpRecordWorld(t, []string{"the rate limiter middleware", "the rate limiter's tests"})
	world.env.Visible = func(context.Context, *SearchHitRef) bool {
		world.engine.engine.args.Scope = world.source
		return true
	}
	wait := 0
	result, err := world.tools.Search(t.Context(), world.env, &SearchToolArgs{Query: "limiter", Repos: world.repos, WaitMs: &wait})
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	matcher := NewSecretMatcher(nil, nil)
	if len(result.Hits) < 2 || !matcher.Matches(data) {
		t.Fatalf("%d hits", len(result.Hits))
	}
	if !result.VerifiedSearchDocumentKeys(world.running, world.tools.networkId, world.env.Session, data, matcher) {
		t.Fatal("the vault's claims were refused")
	}
	world.change()
	if result.VerifiedSearchDocumentKeys(world.running, world.tools.networkId, world.env.Session, data, matcher) {
		t.Fatal("the vault's log changed, and the answer went out")
	}
}

// One claim of three without the proof leaves the whole answer to the ordinary screening.
func TestSearchMcpRecordRefusesAnIdItsKeyDoesNotMake(t *testing.T) {
	texts := []string{"the rate limiter middleware", "the rate limiter's tests", "the rate limiter's notes"}
	var world *testMcpRecordWorld
	rename := func(hit *SearchHit, docKind IndexDocKind, path string) {
		hit.DocKind, hit.Path, hit.DocKey = int(docKind), path, world.docKey(t, world.refId, path, 0)
	}
	cardOf := hex.EncodeToString(testRunIdOf(1).Bytes())
	for name, edit := range map[string]func(hit *SearchHit){
		"with one bit changed":           func(hit *SearchHit) { hit.DocKey[7] ^= 1 },
		"of another ref":                 func(hit *SearchHit) { hit.Ref = evsTestId("another stream") },
		"of another repo":                func(hit *SearchHit) { hit.Repo = evsTestId("another vault") },
		"of another name":                func(hit *SearchHit) { hit.Path = "e/0/0/999" },
		"of chunk 1":                     func(hit *SearchHit) { hit.DocKey = world.docKey(t, world.refId, hit.Path, 1) },
		"of a file":                      func(hit *SearchHit) { hit.DocKind = int(IndexDocFile) },
		"of a turn":                      func(hit *SearchHit) { rename(hit, IndexDocDerived, "turn/"+cardOf+"/"+cardOf) },
		"of an announcement":             func(hit *SearchHit) { rename(hit, IndexDocDerived, directoryIndexAnnouncementPrefix+cardOf) },
		"of an entry's body":             func(hit *SearchHit) { rename(hit, IndexDocRecord, "s/0/0/1") },
		"of a card that names no run":    func(hit *SearchHit) { rename(hit, IndexDocDerived, indexRunCardPrefix+cardOf[1:]) },
		"of a card under a record's row": func(hit *SearchHit) { rename(hit, IndexDocRecord, indexRunCardPrefix+cardOf) },
		"of a stream it did not read": func(hit *SearchHit) {
			hit.Ref, hit.DocKey = evsTestId("another stream"), world.docKey(t, evsTestId("another stream"), hit.Path, 0)
		},
		"from an indexer":     func(hit *SearchHit) { hit.By = "another device" },
		"of no version":       func(hit *SearchHit) { hit.Version = 0 },
		"of a possible match": func(hit *SearchHit) { hit.State = SearchPossible },
		"from outside":        func(hit *SearchHit) { hit.Outside = true },
		"of a tainted run":    func(hit *SearchHit) { hit.Tainted = true },
	} {
		world = newTestMcpRecordWorld(t, texts)
		world.fold = func(hits []SearchHit) {
			for index := range hits {
				if searchHitField(&hits[index], searchFieldKind) == "claim" {
					edit(&hits[index])
					return
				}
			}
			t.Fatalf("%s: no claim among %d hits", name, len(hits))
		}
		if result, data := world.agents(t, "limiter"); world.answered(result, data) {
			t.Errorf("an id %s went out beside proven ones", name)
		}
	}
	// a claim renamed to a run's card, whose id the key makes, is one of the listed kinds
	world = newTestMcpRecordWorld(t, texts)
	world.fold = func(hits []SearchHit) { rename(&hits[0], IndexDocDerived, indexRunCardPrefix+cardOf) }
	if result, data := world.agents(t, "limiter"); !world.answered(result, data) {
		t.Fatal("a run card's id was refused")
	}
}

// What the first proof asks of a hit beside its index and coverage, this one asks too: of the engine's own view and of
// the hit made from it.
func TestSearchMcpRecordOrigin(t *testing.T) {
	view, page := testSearchDelivery(t)
	view.PartitionName = ""
	hit := page.Hits[0]
	hit.Source = "content"
	if !searchMcpConfirmed(view, hit, nil, SearchSyncPin{}, true) {
		t.Fatal("a scanned hit whose id is computed was refused")
	}
	if searchMcpConfirmed(view, hit, page.Coverage, SearchSyncPin{}, false) {
		t.Fatal("a scanned hit went without the computed id")
	}
	for index, edit := range []func(view *SearchHit, hit *SearchToolHit){
		func(view *SearchHit, hit *SearchToolHit) { view.By = "other" },
		func(view *SearchHit, hit *SearchToolHit) { view.Repo = Id{} },
		func(view *SearchHit, hit *SearchToolHit) { view.Ref = NewId() },
		func(view *SearchHit, hit *SearchToolHit) { view.DocKey[0]++ },
		func(view *SearchHit, hit *SearchToolHit) { view.Version++ },
		func(view *SearchHit, hit *SearchToolHit) { view.Version, hit.Version = 0, 0 },
		func(view *SearchHit, hit *SearchToolHit) { view.State = SearchPossible },
		func(view *SearchHit, hit *SearchToolHit) { view.State = SearchNear },
		func(view *SearchHit, hit *SearchToolHit) { view.Trust = SearchTrustUntrusted },
		func(view *SearchHit, hit *SearchToolHit) { view.Withheld = true },
		func(view *SearchHit, hit *SearchToolHit) { view.Tainted = true },
		func(view *SearchHit, hit *SearchToolHit) { view.Outside = true },
		func(view *SearchHit, hit *SearchToolHit) { view.PartitionName = "current" },
		func(view *SearchHit, hit *SearchToolHit) { hit.Source = "index" },
		func(view *SearchHit, hit *SearchToolHit) { hit.Indexer = "remote" },
		func(view *SearchHit, hit *SearchToolHit) { hit.Stub = true },
		func(view *SearchHit, hit *SearchToolHit) { hit.Match = "possible" },
	} {
		changedView, changedHit := *view, *hit
		edit(&changedView, &changedHit)
		if searchMcpConfirmed(&changedView, &changedHit, nil, SearchSyncPin{}, true) {
			t.Errorf("accepted a changed hit at %d", index)
		}
	}
}

// The proven id written a second time, in the claim's own text, is screened as any text.
func TestSearchMcpRecordScreensTheIdElsewhere(t *testing.T) {
	world := newTestMcpRecordWorld(t, []string{testMcpOwnId})
	if result, data := world.agents(t, "limiter"); len(result.Groups) != 1 || world.answered(result, data) {
		t.Fatalf("the id in the claim's text went out, %d groups", len(result.Groups))
	}
}

// What is asked again as the answer goes out: the read grant, the guard, the scan's own log, the key and this device's
// stored credentials.
func TestSearchMcpRecordAsksAgainAtDelivery(t *testing.T) {
	newWorld := func() (*testMcpRecordWorld, *SearchAgentsToolResult, []byte) {
		world := newTestMcpRecordWorld(t, []string{"the rate limiter middleware"})
		result, data := world.agents(t, "limiter")
		if len(result.Groups) != 1 || len(result.Groups[0].Top) == 0 {
			t.Fatalf("%d groups", len(result.Groups))
		}
		if !world.answered(result, data) {
			t.Fatal("the answer was refused")
		}
		return world, result, data
	}
	world, result, data := newWorld()
	for _, credential := range [][]byte{[]byte(result.Groups[0].Top[0].Doc.Key), []byte(result.Groups[0].Top[0].Doc.Key[5:25])} {
		if result.VerifiedSearchDocumentKeys(world.running, world.tools.networkId, world.env.Session, data, NewSecretMatcher([][]byte{credential}, nil)) {
			t.Fatal("a stored credential went out as a document id")
		}
	}
	world.allowed = false
	if world.answered(result, data) {
		t.Fatal("the read grant ended, and the answer went out")
	}
	world.allowed = true
	if !world.answered(result, data) {
		t.Fatal("the answer was refused after the grant came back")
	}
	world.change()
	if world.answered(result, data) {
		t.Fatal("the claim's log changed, and the answer went out")
	}
	world, result, data = newWorld()
	secrets := world.running.instance.secrets(world.tools.networkId, gkmUpkeepSecretsNamespace)
	if err := secrets.Delete(gkmGenerationRecordName(world.vaultId, 1)); err != nil {
		t.Fatal(err)
	}
	if world.answered(result, data) {
		t.Fatal("this device no longer holds the vault's key, and the answer went out")
	}
	world = newTestMcpRecordWorld(t, []string{"the rate limiter middleware"})
	admitted := true
	world.env.Admit = func(Id, string) bool { return admitted }
	result, data = world.agents(t, "limiter")
	if !world.answered(result, data) {
		t.Fatal("the answer was refused")
	}
	admitted = false
	if world.answered(result, data) {
		t.Fatal("the guard no longer admits the claim, and the answer went out")
	}
}

// No key, a key of another repo or one of another length makes no id.
func TestSearchMcpComputesWithItsOwnKeyAlone(t *testing.T) {
	repoId, refId := evsTestId("vault"), evsTestId("stream")
	key, err := NewEvsRefKey(evsTestRepoKey(repoId, 1))
	if err != nil {
		t.Fatal(err)
	}
	path, err := RecordStreamPath(1)
	if err != nil {
		t.Fatal(err)
	}
	docKey, err := indexDocKey(key.key, refId, []byte(path), 0)
	if err != nil {
		t.Fatal(err)
	}
	ref := &SearchHitRef{RepoId: repoId, RefId: refId, Path: path, Version: 1, DocKey: docKey, DocKind: int(IndexDocRecord)}
	if !searchMcpComputes(key, ref) {
		t.Fatal("the id this key makes was not recognized")
	}
	short := &EvsRefKey{repoId: repoId, key: key.key[:16]}
	shortDocKey, err := indexDocKey(short.key, refId, []byte(path), 0)
	if err != nil {
		t.Fatal(err)
	}
	if searchMcpComputes(short, &SearchHitRef{RepoId: repoId, RefId: refId, Path: path, Version: 1, DocKey: shortDocKey, DocKind: int(IndexDocRecord)}) {
		t.Fatal("a key of another length proved an id")
	}
	if searchMcpComputes(nil, ref) || searchMcpComputes(&EvsRefKey{repoId: evsTestId("another vault"), key: key.key}, ref) {
		t.Fatal("no key, or another repo's, proved an id")
	}
}

// Only a record stream this engine read itself counts: scanned with a check of its log, or in the shared index it holds.
func TestSearchMcpRecordRefsAreTheEnginesOwn(t *testing.T) {
	engine := &SearchEngine{args: SearchEngineArgs{Sync: new(SearchSync)}}
	repoId, refId, indexRef := NewId(), NewId(), NewId()
	valid := func() bool { return true }
	stream := func() *searchEngineStream {
		scoped := func() *searchScopedRef {
			return &searchScopedRef{repo: &SearchScopeRepo{RepoId: repoId, valid: valid}, ref: &SearchScopeRef{RefId: refId, indexRef: indexRef, Companion: true}}
		}
		return &searchEngineStream{
			refs: []*searchOpenedRef{{
				engine: engine, repoId: repoId, refId: refId, scoped: scoped(),
				snap: &SearchSyncSnapshot{sync: engine.args.Sync, manifest: &SearchManifest{Root: "i1"},
					ref: &searchSyncRef{args: &searchSyncRefArgs{repoId: repoId, refId: indexRef, companion: true}}},
			}},
			scans: []*searchEngineScan{{view: &SearchScanView{valid: valid}, scope: scoped()}},
		}
	}
	read := func(edit func(stream *searchEngineStream)) bool {
		changed := stream()
		edit(changed)
		return searchMcpRecordRefs(engine, changed)[[2]Id{repoId, refId}]
	}
	if !read(func(stream *searchEngineStream) { stream.refs = nil }) || !read(func(stream *searchEngineStream) { stream.scans = nil }) {
		t.Fatal("a stream this engine read is missing")
	}
	for index, edit := range []func(stream *searchEngineStream){
		func(stream *searchEngineStream) { stream.scans[0].view.valid = nil },
		func(stream *searchEngineStream) { stream.scans[0].scope.ref.Companion = false },
		func(stream *searchEngineStream) { stream.scans[0].scope.ref.RefId = NewId() },
	} {
		if read(func(stream *searchEngineStream) { stream.refs = nil; edit(stream) }) {
			t.Errorf("scan %d counted", index)
		}
	}
	for index, edit := range []func(ref *searchOpenedRef){
		func(ref *searchOpenedRef) { ref.engine = new(SearchEngine) },
		func(ref *searchOpenedRef) { ref.scoped.repo.valid = nil },
		func(ref *searchOpenedRef) { ref.scoped.ref.Companion = false },
		func(ref *searchOpenedRef) { ref.scoped.ref.indexRef = Id{} },
		func(ref *searchOpenedRef) { ref.scoped.ref.indexRef = NewId() },
		func(ref *searchOpenedRef) { ref.snap.sync = new(SearchSync) },
		func(ref *searchOpenedRef) { ref.snap.manifest = nil },
		func(ref *searchOpenedRef) { ref.snap.manifest.Root = ".ur-index/i1" },
		func(ref *searchOpenedRef) { ref.snap.ref.args.companion = false },
		func(ref *searchOpenedRef) { ref.snap.ref.args.repoId = NewId() },
	} {
		if read(func(stream *searchEngineStream) { stream.scans = nil; edit(stream.refs[0]) }) {
			t.Errorf("index %d counted", index)
		}
	}
}
