//go:build !ios_extension && !sidecar_http

// The hosted FL-4 run supplies a real member index. These cases isolate the checks after a local search
// has produced an entry, including assignments and credentials that overlap its identifier.
package sidecar

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"testing"
)

// Fixed non-secret values with the entropy of ordinary opaque document ids.
const testSearchDocumentKey = "0123456789abcdef0123456789abcdef"

// Keep the synthetic view and the DTO disjoint so substitutions can be made on either side.
func testSearchDelivery(t *testing.T) (*SearchHit, *SearchToolResult) {
	t.Helper()
	view := &SearchHit{Repo: NewId(), Ref: NewId(), Version: 1, PartitionName: "current", State: SearchVerified, Trust: SearchTrustMember}
	if _, err := hex.Decode(view.DocKey[:], []byte(testSearchDocumentKey)); err != nil {
		t.Fatal(err)
	}
	hit := &SearchToolHit{HitId: "example", RepoId: view.Repo.String(), Network: NewId().String(), Ref: view.Ref.String(),
		Doc: SearchToolDoc{Type: "file", Key: testSearchDocumentKey}, Version: 1, Source: "index", Match: "confirmed"}
	return view, &SearchToolResult{Hits: []*SearchToolHit{hit},
		Coverage: []*SearchToolCoverage{{RepoId: hit.RepoId, RefId: hit.Ref, State: "searched", IndexedThrough: 1}}}
}

// Even a correct-looking wire shape cannot vouch for an unsigned, unconfirmed or missing index observation.
func TestSearchMcpDocumentOrigin(t *testing.T) {
	view, page := testSearchDelivery(t)
	hit := page.Hits[0]
	pin := SearchSyncPin{Version: 1}
	pin.Chain[0] = 1
	if !searchMcpConfirmed(view, hit, page.Coverage, pin, false) {
		t.Fatal("missing match to local coverage")
	}
	for _, edit := range []func(*SearchHit){
		func(hit *SearchHit) { hit.By = "other" },
		func(hit *SearchHit) { hit.Repo = NewId() },
		func(hit *SearchHit) { hit.Ref = NewId() },
		func(hit *SearchHit) { hit.DocKey[0]++ },
		func(hit *SearchHit) { hit.Version++ },
		func(hit *SearchHit) { hit.State = SearchPossible },
		func(hit *SearchHit) { hit.Trust = SearchTrustUntrusted },
		func(hit *SearchHit) { hit.Withheld = true },
		func(hit *SearchHit) { hit.PartitionName = "" },
		func(hit *SearchHit) { hit.Tainted = true },
		func(hit *SearchHit) { hit.Outside = true },
	} {
		changed := *view
		edit(&changed)
		if searchMcpConfirmed(&changed, hit, page.Coverage, pin, false) {
			t.Fatal("accepted a substituted or unverified view")
		}
	}
	if searchMcpConfirmed(view, hit, nil, pin, false) {
		t.Fatal("accepted absent coverage")
	}
	page.Coverage[0].State = "excluded"
	if searchMcpConfirmed(view, hit, page.Coverage, pin, false) {
		t.Fatal("accepted an excluded ref")
	}
	page.Coverage[0].State = "searched"
	newer := pin
	newer.Version++
	changed := pin
	changed.Chain[0]++
	document := searchMcpDocument{pin: pin, ref: SearchHitRef{Version: 1}}
	if searchMcpConfirmed(view, hit, page.Coverage, newer, false) || searchMcpConfirmed(view, hit, page.Coverage, SearchSyncPin{}, false) ||
		document.covers(changed, 1) || document.covers(newer, 2) || document.covers(pin, 0) ||
		searchMcpConfirmed(view, hit, append(page.Coverage, page.Coverage[0]), pin, false) {
		t.Fatal("accepted partial, ambiguous or stale coverage")
	}
	hit.Source = "content"
	if searchMcpConfirmed(view, hit, page.Coverage, pin, false) {
		t.Fatal("accepted a content scan")
	}
	hit.Source = "index"
	hit.Indexer = "remote"
	if searchMcpConfirmed(view, hit, page.Coverage, pin, false) {
		t.Fatal("accepted a substituted indexer")
	}
}

// Keep scope, physical snapshot and engine evidence independent. A lookalike or companion ref cannot vouch
// for a local result even if its numeric pin happens to match.
func TestSearchMcpDocumentHeldIndex(t *testing.T) {
	engine := &SearchEngine{args: SearchEngineArgs{Sync: new(SearchSync)}}
	repoId, refId := NewId(), NewId()
	ref := func() *searchOpenedRef {
		args := &searchSyncRefArgs{repoId: repoId, refId: refId}
		return &searchOpenedRef{
			engine: engine, repoId: repoId, refId: refId,
			scoped: &searchScopedRef{repo: &SearchScopeRepo{RepoId: repoId}, ref: &SearchScopeRef{RefId: refId}},
			snap:   &SearchSyncSnapshot{sync: engine.args.Sync, ref: &searchSyncRef{args: args}, manifest: &SearchManifest{Root: ".ur-index/i1"}},
		}
	}
	if !searchMcpHeldIndex(engine, ref(), false) {
		t.Fatal("missing held local index")
	}
	for i, edit := range []func(*searchOpenedRef){
		func(r *searchOpenedRef) { r.engine = new(SearchEngine) },
		func(r *searchOpenedRef) { r.snap.sync = new(SearchSync) },
		func(r *searchOpenedRef) { r.snap.manifest = nil },
		func(r *searchOpenedRef) { r.snap.manifest.Root = "i1" },
		func(r *searchOpenedRef) { r.snap.ref.args.repoId = NewId() },
		func(r *searchOpenedRef) { r.snap.ref.args.refId = NewId() },
		func(r *searchOpenedRef) { r.snap.ref.args.companion = true },
		func(r *searchOpenedRef) { r.scoped.repo.RepoId = NewId() },
		func(r *searchOpenedRef) { r.scoped.ref.RefId = NewId() },
		func(r *searchOpenedRef) { r.scoped.ref.indexRef = NewId() },
		func(r *searchOpenedRef) { r.scoped.ref.Companion = true },
	} {
		changed := ref()
		edit(changed)
		if searchMcpHeldIndex(engine, changed, false) {
			t.Fatalf("accepted changed index evidence at %d", i)
		}
	}
}

// Exercise the ordinary disk-backed version probe. A newer or retired document is no longer the reviewed hit.
func TestSearchMcpDocumentPinnedVersion(t *testing.T) {
	world := newVersionTableTestWorld(t, 0)
	run := world.merge(t, SearchVersionSlot{Kind: SearchVersionShards, StartDay: 20400}, SearchVersionRecordsSource{
		versionTestRecord("doc", 1, 2, false, "b/20400/0"),
		versionTestRecord("doc", 2, 2, true, "b/20400/0"),
		versionTestRecord("doc", 4, 2, false, "b/20400/0"),
	})
	erased := world.merge(t, SearchVersionSlot{Kind: SearchVersionErased}, SearchVersionRecordsSource{
		{Key: versionTestKey("doc", 4), Version: SearchVersionErasedAll},
	})
	versions, err := world.table.Snapshot([]SearchVersionRunId{run, erased})
	if err != nil {
		t.Fatal(err)
	}
	defer versions.Close()
	pin := SearchSyncPin{Version: 4}
	pin.Chain[0] = 1
	content := &SearchManifestContent{RefId: world.refId, IndexedThrough: 4}
	snapshot := &SearchSyncSnapshot{manifest: &SearchManifest{Pin: pin, Content: []*SearchManifestContent{content}}, versions: versions, ended: make(chan struct{})}
	doc := searchMcpDocument{pin: pin, ref: SearchHitRef{RepoId: world.repoId, RefId: world.refId, DocKey: versionTestKey("doc", 1), Version: 2}}
	if !doc.inSnapshot(snapshot) {
		t.Fatal("missing held current version")
	}
	for _, edit := range []func(*searchMcpDocument){
		func(doc *searchMcpDocument) { doc.ref.Version-- },
		func(doc *searchMcpDocument) { doc.ref.Version++ },
		func(doc *searchMcpDocument) { doc.ref.RefId = NewId() },
		func(doc *searchMcpDocument) { doc.ref.DocKey = versionTestKey("doc", 2) },
		func(doc *searchMcpDocument) { doc.ref.DocKey = versionTestKey("doc", 3) },
		func(doc *searchMcpDocument) { doc.ref.DocKey = versionTestKey("doc", 4) },
		func(doc *searchMcpDocument) { doc.pin.Chain[0]++ },
	} {
		stale := doc
		edit(&stale)
		if stale.inSnapshot(snapshot) {
			t.Fatal("accepted a stale, substituted or tombstoned hit")
		}
	}
	content.IndexedThrough--
	if doc.inSnapshot(snapshot) {
		t.Fatal("accepted only partial coverage of this pin")
	}
	content.IndexedThrough++
	close(snapshot.ended)
	if doc.inSnapshot(snapshot) {
		t.Fatal("accepted an ended snapshot")
	}
}

// Reject replay, replacement and credential matches while retaining the original raw rule on all other paths.
func TestSearchMcpDocumentRanges(t *testing.T) {
	_, page := testSearchDelivery(t)
	running := new(Sidecar)
	networkId, err := ParseId(page.Hits[0].Network)
	if err != nil {
		t.Fatal(err)
	}
	sessionId := NewId()
	current := true
	bind := func() []byte {
		t.Helper()
		page.delivery = searchMcpBind(page, page.mcpHits(), running, networkId, sessionId, func() bool { return current })
		raw, err := json.Marshal(page)
		if err != nil || page.delivery == nil {
			t.Fatalf("bind the original result: %v", err)
		}
		return raw
	}
	ordinary := NewSecretMatcher(nil, nil)
	raw := bind()
	if match := ordinary.Match(raw); match == nil || match.Class != "high-entropy" || match.Offset != bytes.Index(raw, []byte(testSearchDocumentKey)) {
		t.Fatal("the positive control did not exercise the original assignment detector")
	}
	if !page.VerifiedSearchDocumentKeys(running, networkId, sessionId, raw, ordinary) {
		t.Fatal("expected exactly this delivery's document identifier")
	}
	if !ordinary.Matches(raw) {
		t.Fatal("the ordinary detector changed")
	}
	copied := *page
	decoded := new(SearchToolResult)
	if err := json.Unmarshal(raw, decoded); err != nil {
		t.Fatal(err)
	}
	if copied.VerifiedSearchDocumentKeys(running, networkId, sessionId, raw, ordinary) ||
		decoded.VerifiedSearchDocumentKeys(running, networkId, sessionId, raw, ordinary) ||
		page.VerifiedSearchDocumentKeys(new(Sidecar), networkId, sessionId, raw, ordinary) ||
		page.VerifiedSearchDocumentKeys(running, NewId(), sessionId, raw, ordinary) ||
		page.VerifiedSearchDocumentKeys(running, networkId, NewId(), raw, ordinary) ||
		page.VerifiedSearchDocumentKeys(running, networkId, sessionId, raw, nil) ||
		page.VerifiedSearchDocumentKeys(running, networkId, sessionId, bytes.Replace(raw, []byte("example"), []byte("changed"), 1), ordinary) {
		t.Fatal("an unproven result shared the original result's authority")
	}
	current = false
	if page.VerifiedSearchDocumentKeys(running, networkId, sessionId, raw, ordinary) {
		t.Fatal("a stale result was authorized")
	}
	current = true
	binaryKey, err := hex.DecodeString(testSearchDocumentKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, credential := range [][]byte{binaryKey, []byte(testSearchDocumentKey), []byte(testSearchDocumentKey[7:27]), []byte(`"key":"` + testSearchDocumentKey[:17]), []byte(testSearchDocumentKey[16:] + `"}`)} {
		held := NewSecretMatcher([][]byte{credential}, nil)
		if page.VerifiedSearchDocumentKeys(running, networkId, sessionId, raw, held) {
			t.Fatal("a stored form overlapping an identifier escaped")
		}
	}
	hit := page.Hits[0]
	for _, edit := range []func(*SearchToolHit){
		func(hit *SearchToolHit) { hit.Snippet = "key: " + testSearchDocumentKey },
		func(hit *SearchToolHit) { hit.Fields = map[string]string{"key": testSearchDocumentKey} },
		func(hit *SearchToolHit) { hit.Correction = "token=" + testSearchDocumentKey },
		func(hit *SearchToolHit) { hit.HitId = "key: " + testSearchDocumentKey },
	} {
		changed := *hit
		edit(&changed)
		page.Hits[0] = &changed
		wire := bind()
		if page.VerifiedSearchDocumentKeys(running, networkId, sessionId, wire, ordinary) {
			t.Fatal("a second assignment was treated as a document key")
		}
	}
}
