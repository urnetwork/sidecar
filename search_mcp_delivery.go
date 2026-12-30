//go:build !ios_extension && !sidecar_http

// A search or search_agents answer includes an opaque 16-byte doc_key a hit. Its public hex encoding can look like a
// high-entropy assignment to a field called "key". QD-2160 recognizes only those bytes of a verified local search,
// before matches merge. A hit has one of three proofs: this device's own signed index of its ref holds the document; or,
// for a record entry or a run card, this device's own ref key makes the id from the document's ref and name; or, for a
// hit of this device's own scan of a ref with no index, that key makes the ref's id and the document's again.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"sync/atomic"
)

// Bound to this result object, its original encoding and the engine that verified it. None of this crosses the wire.
type searchMcpDelivery struct {
	// The pointer the tool answered with: a *SearchToolResult or a *SearchAgentsToolResult.
	result    any
	running   *Sidecar
	networkId Id
	sessionId Id
	digest    [sha256.Size]byte
	keyRanges map[[2]int]bool
	current   func() bool
	// Whether the proof did not stand when the answer was last checked by it.
	lapsed atomic.Bool
}

// One hits array of an answer: the exact bytes the encoding has before its first hit, from the last array's last hit
// or the answer's start, and its hits in order.
type searchMcpHits struct {
	before []byte
	hits   []*SearchToolHit
}

// Each identifier must still open the same signed version under the query's live scope.
type searchMcpDocument struct {
	hitId string
	ref   SearchHitRef
	pin   SearchSyncPin
	// The id is proven by the ref key, and pin is unset.
	computed bool
	// The scan that found it on a ref with no index; nil for an index's hit.
	scan *searchEngineScan
}

// The documents whose id this device may compute itself, each by its kind and the names of that kind: a record entry at
// its place in a writer's stream, and a run's card. Both are one document a name, at chunk 0. Any other kind has no
// such proof.
var searchMcpComputedDocuments = []struct {
	docKind IndexDocKind
	named   func(path string) bool
}{
	{docKind: IndexDocRecord, named: searchMcpNamesRecord},
	{docKind: IndexDocDerived, named: func(path string) bool {
		text, ok := strings.CutPrefix(path, indexRunCardPrefix)
		runId, err := hex.DecodeString(text)
		return ok && err == nil && len(runId) == len(Id{}) && hex.EncodeToString(runId) == text
	}},
}

// Whether path is an entry's place in a writer's stream.
func searchMcpNamesRecord(path string) bool {
	_, ok := RecordStreamPathCounter(path)
	return ok
}

// Whether key, the ref key this device holds of the hit's repo, makes the hit's id from its ref and name. The id is
// then a keyed hash, whose bytes no writer of an entry chooses. No key, another repo's or an error proves nothing.
func searchMcpComputes(key *EvsRefKey, ref *SearchHitRef) bool {
	if key.checkHeld() != nil || key.RepoId() != ref.RepoId || ref.RefId == (Id{}) {
		return false
	}
	listed := false
	for _, document := range searchMcpComputedDocuments {
		listed = listed || int(document.docKind) == ref.DocKind && document.named(ref.Path)
	}
	if !listed {
		return false
	}
	docKey, err := indexDocKey(key.key, ref.RefId, []byte(ref.Path), 0)
	return err == nil && docKey == ref.DocKey
}

// The record streams stream itself read: each scanned from this device's verified log, or searched in the shared index
// its engine holds. Each has a check of its own that the log still stands as it was read, which the stream's scope
// asks again at delivery.
func searchMcpRecordRefs(engine *SearchEngine, stream *searchEngineStream) map[[2]Id]bool {
	refs := map[[2]Id]bool{}
	for _, ref := range stream.refs {
		if searchMcpHeldIndex(engine, ref, true) && ref.scoped.repo.valid != nil {
			refs[[2]Id{ref.repoId, ref.refId}] = true
		}
	}
	for _, scan := range stream.scans {
		if scan.scope.ref.Companion && scan.view.valid != nil {
			refs[[2]Id{scan.scope.repo.RepoId, scan.scope.ref.RefId}] = true
		}
	}
	return refs
}

// Each repo's ref key as this device holds it now, read once; nil for none.
func (self *memberSearchSource) heldRefKeys() func(repoId Id) *EvsRefKey {
	keys := map[Id]*EvsRefKey{}
	return func(repoId Id) *EvsRefKey {
		key, read := keys[repoId]
		if !read {
			key, _ = self.refKey(repoId)
			keys[repoId] = key
		}
		return key
	}
}

// A content ref's own snapshot proves complete signed coverage up to its pin. An independent companion ref's
// version space cannot prove that. In either case never compare a path version alone to a commit counter.
func (self *searchMcpDocument) covers(pin SearchSyncPin, through uint64) bool {
	return pin == self.pin && pin.Chain != ([sha256.Size]byte{}) && pin.Version > 0 && pin.Version == through &&
		self.ref.Version > 0 && self.ref.Version <= through
}

// Reopen held local snapshots once per repo and ref. The index can have advanced between the signed query
// and result delivery. Use the version table's erasure and tombstone rules for this exact key.
func searchMcpCurrent(syncer *SearchSync, documents []searchMcpDocument) bool {
	snapshots := map[[2]Id]*SearchSyncSnapshot{}
	defer func() {
		for _, snapshot := range snapshots {
			snapshot.Release()
		}
	}()
	for _, document := range documents {
		ref := document.ref
		key := [2]Id{ref.RepoId, ref.RefId}
		snapshot := snapshots[key]
		if snapshot == nil {
			var err error
			snapshot, err = syncer.Snapshot(ref.RepoId, ref.RefId)
			if err != nil || snapshot == nil {
				return false
			}
			snapshots[key] = snapshot
		}
		if !document.inSnapshot(snapshot) {
			return false
		}
	}
	return len(documents) > 0
}

// Require the authenticated document key at its own current path version in the very same in-ref index.
func (self *searchMcpDocument) inSnapshot(snapshot *SearchSyncSnapshot) bool {
	if snapshot == nil || !snapshot.Whole() || !self.covers(snapshot.Pin(), snapshot.IndexedThrough(self.ref.RefId)) ||
		snapshot.Versions() == nil {
		return false
	}
	probe, err := snapshot.Versions().Probe(self.ref.DocKey, nil)
	if err != nil || !probe.Current(self.ref.Version) {
		return false
	}
	select {
	case <-snapshot.Ended():
		return false
	default:
		return true
	}
}

// Link the content ref to the actual index held by this engine: the ref's own, or with companion the one its repo's
// record streams share. Serving an indexer's corpus uses a separate key source, and a companion's own pin describes a
// different version space.
func searchMcpHeldIndex(engine *SearchEngine, ref *searchOpenedRef, companion bool) bool {
	if engine == nil || engine.args.Sync == nil || ref == nil || ref.engine != engine || ref.keys != nil ||
		ref.scoped == nil || ref.scoped.repo == nil || ref.scoped.ref == nil || ref.scoped.repo.RepoId != ref.repoId ||
		ref.scoped.ref.RefId != ref.refId || ref.scoped.ref.Companion != companion || (ref.scoped.ref.indexId() != ref.refId) != companion {
		return false
	}
	snapshot := ref.snap
	if snapshot == nil || snapshot.sync != engine.args.Sync || snapshot.ref == nil || !snapshot.Whole() ||
		searchRootCompanion(snapshot.manifest.Root) != companion {
		return false
	}
	args := snapshot.ref.args
	return args != nil && args.companion == companion && args.repoId == ref.repoId && args.refId == ref.scoped.ref.indexId()
}

// Makes a scanned hit's document key again from key, the repo's ref key as this device holds it: the ref's verified name
// has to give the ref's id, and that ref with the path the hit shows the key itself. A scan shows a document's first
// chunk alone, and a path cut to its row's cap gives another key, so a hit of either kind keeps the ordinary check.
func (self *searchMcpDocument) derives(key *EvsRefKey) bool {
	if self.scan == nil || self.scan.scope == nil || self.scan.scope.repo == nil || self.scan.scope.ref == nil || key.checkHeld() != nil {
		return false
	}
	scoped := self.scan.scope
	if key.RepoId() != self.ref.RepoId || scoped.repo.RepoId != self.ref.RepoId || scoped.ref.RefId != self.ref.RefId {
		return false
	}
	refId, err := EvsRefId(key, []byte(scoped.ref.Name))
	if err != nil || refId != self.ref.RefId {
		return false
	}
	docKey, err := indexDocKey(key.key, refId, []byte(self.ref.Path), 0)
	return err == nil && docKey == self.ref.DocKey
}

// Whether a scanned hit's key can be made again now, from the key this device holds now, while the view the scan read is
// still the ref's and no erasure covers the version.
func (self *memberSearchSource) searchMcpScanCurrent(cache *SearchCache, document *searchMcpDocument) bool {
	key, err := self.refKey(document.ref.RepoId)
	if err != nil || key == nil || !document.derives(key) || document.scan.view == nil || document.scan.view.valid == nil || !document.scan.view.valid() {
		return false
	}
	erased, err := cache.erasedMask(document.ref.RepoId, document.scan.scope.ref.indexId(), document.ref.DocKey)
	return err == nil && !erased.Erase && erased.Through < document.ref.Version
}

// Only the member's actual local search engine can attach proof. A replacement, a withheld result or an indexer's answer
// keeps the ordinary whole-response check. arrays are the answer's hits as it encodes them, and views the engine's own
// hits they were made from, in the same order: one hit no proof covers leaves the whole answer to that check.
func (self *SearchTools) mcpDelivery(env *SearchToolEnv, stream *searchEngineStream, result any, arrays []searchMcpHits, coverage []*SearchToolCoverage, views []SearchHit) *searchMcpDelivery {
	hits := []*SearchToolHit{}
	for _, array := range arrays {
		hits = append(hits, array.hits...)
	}
	if self.allowRepo == nil || env.Admit == nil || env.Session == (Id{}) || stream == nil || stream.session != env.Session || stream.engine != self.engine ||
		len(views) == 0 || len(views) != len(hits) {
		return nil
	}
	source, ok := self.engine.args.Scope.(*memberSearchSource)
	if !ok || source == nil || source.host == nil || source.host.running == nil || source.syncer != self.engine.args.Sync {
		return nil
	}
	running := source.host.running
	sessionId := env.Session
	admit := env.Admit
	pins := map[[2]Id]SearchSyncPin{}
	for _, ref := range stream.refs {
		if !searchMcpHeldIndex(self.engine, ref, false) {
			continue
		}
		key := [2]Id{ref.repoId, ref.refId}
		if _, duplicate := pins[key]; duplicate {
			return nil
		}
		pins[key] = ref.snap.Pin()
	}
	scans := map[[2]Id]*searchEngineScan{}
	for _, scan := range stream.scans {
		key := [2]Id{scan.scope.repo.RepoId, scan.scope.ref.RefId}
		if _, indexed := pins[key]; indexed || scans[key] != nil {
			return nil
		}
		scans[key] = scan
	}
	recordRefs := searchMcpRecordRefs(self.engine, stream)
	refKey := source.heldRefKeys()
	documents := make([]searchMcpDocument, 0, len(views))
	for index := range views {
		view := &views[index]
		hit := hits[index]
		ref := view.opened()
		key := [2]Id{view.Repo, view.Ref}
		pin, scan := pins[key], scans[key]
		computed := recordRefs[key] && searchMcpComputes(refKey(view.Repo), &ref)
		confirmed := (computed || scan == nil) && searchMcpConfirmed(view, hit, coverage, pin, computed)
		if !confirmed && (scan == nil || scan.scope.ref.Companion || !searchMcpScanned(view, hit, coverage, scan)) {
			// a record stream's hit is proven by the kinds one name has one document of, or not at all
			return nil
		}
		if hit.Network != self.networkId.String() || hit.HitId != self.engine.cursors.hitId(sessionId, view) {
			return nil
		}
		documents = append(documents, searchMcpDocument{hitId: hit.HitId, pin: pin, scan: scan, ref: ref, computed: computed})
	}
	current := func() bool {
		state := source.state()
		if state == nil || state.NetworkId() != self.networkId || stream.scopeEnded() {
			return false
		}
		search := running.searchOf()
		search.stateLock.Lock()
		installed := search.networkId == self.networkId && search.member == source.host && (search.engine == nil || search.engine == self.engine)
		search.stateLock.Unlock()
		if !installed {
			return false
		}
		source.host.buildLock.Lock()
		current := source.host.engine == self.engine
		source.host.buildLock.Unlock()
		if !current {
			return false
		}
		refKey := source.heldRefKeys()
		indexed := []searchMcpDocument{}
		for _, document := range documents {
			ref := &document.ref
			if !self.engine.cursors.keepsHit(sessionId, document.hitId, *ref) || !self.allowRepo(ref.RepoId) || !admit(ref.RepoId, ref.Path) ||
				document.computed && !searchMcpComputes(refKey(ref.RepoId), ref) {
				return false
			}
			if document.scan != nil && !source.searchMcpScanCurrent(self.engine.args.Cache, &document) {
				return false
			}
			if document.scan == nil && !document.computed {
				indexed = append(indexed, document)
			}
		}
		return (len(indexed) == 0 || searchMcpCurrent(source.syncer, indexed)) && !stream.scopeEnded()
	}
	return searchMcpBind(result, arrays, running, self.networkId, sessionId, current)
}

// Takes a document id out of an answer that no proof vouches for, one hit of outside mail being enough for that, where the
// whole-response check reads the id as a secret: it refused the whole answer for it. A hit opens by its hit id or its open
// action, never by this one. An answer the check passes stays as it is, and all that is left is screened as before.
// The Harness's search, which takes no proof, passes every answer through here.
func searchMcpUnproven(secret func([]byte) bool, hits []*SearchToolHit, groups []*SearchToolGroup) error {
	if secret == nil {
		return nil
	}
	for _, hit := range hits {
		doc, err := json.Marshal(hit.Doc)
		if err != nil {
			return err
		}
		if secret(doc) {
			hit.Doc.Key = ""
		}
	}
	for _, group := range groups {
		if err := searchMcpUnproven(secret, group.Top, nil); err != nil {
			return err
		}
	}
	return nil
}

// Whether hit shows view, a document this device confirmed itself and may show whole. No field in the result is evidence
// on its own.
func searchMcpShown(view *SearchHit, hit *SearchToolHit) bool {
	return hit != nil && view.Repo != (Id{}) && view.Ref != (Id{}) && view.Version != 0 && view.DocKey != ([16]byte{}) &&
		!view.Withheld && view.Trust.shown() && !view.Tainted && !view.Outside && view.By == "" &&
		(view.State == SearchVerified || view.State == SearchConfirmed) && !hit.Stub && hit.Match == "confirmed" &&
		hit.Indexer == "" && hit.isIn(view.Repo, view.Ref) &&
		hit.Version == view.Version && (hit.Doc.Key == hex.EncodeToString(view.DocKey[:]) || hit.Doc.Key == ToolIdText(view.DocKey))
}

// Whether the hit's place is that repo and ref; a hit whose place can't be read is in none.
func (self *SearchToolHit) isIn(repoId Id, refId Id) bool {
	heldRepoId, heldRefId, err := self.Place()
	return err == nil && heldRepoId == repoId && heldRefId == refId
}

// Whether the row is of the hit's repo and ref.
func (self *SearchToolCoverage) covers(hit *SearchToolHit) bool {
	repoId, refId, err := hit.Place()
	if err != nil {
		return false
	}
	if self.repoId == (Id{}) {
		return self.RepoId == repoId.String() && self.RefId == refId.String()
	}
	return self.repoId == repoId && self.RefId == refId.String()
}

// A hit this device's scan found on a ref with no index, which the coverage names once and by the scan's own reason.
func searchMcpScanned(view *SearchHit, hit *SearchToolHit, coverage []*SearchToolCoverage, scan *searchEngineScan) bool {
	if scan == nil || !searchMcpShown(view, hit) || view.PartitionName != "" || hit.Source != "content" {
		return false
	}
	covered := false
	for _, row := range coverage {
		if row != nil && row.covers(hit) {
			if covered || row.State != scan.reason {
				return false
			}
			covered = true
		}
	}
	return covered
}

// The source comes from the verified search view of the signed index. A hit whose id this device computed needs no
// coverage by an index, and may come from a scan, which names no partition.
func searchMcpConfirmed(view *SearchHit, hit *SearchToolHit, coverage []*SearchToolCoverage, pin SearchSyncPin, computed bool) bool {
	if !searchMcpShown(view, hit) {
		return false
	}
	indexed := view.PartitionName != "" && hit.Source == "index"
	if computed {
		return indexed || view.PartitionName == "" && hit.Source == "content"
	}
	if !indexed {
		return false
	}
	document := searchMcpDocument{ref: SearchHitRef{Version: view.Version}, pin: pin}
	covered := false
	for _, row := range coverage {
		if row != nil && row.covers(hit) {
			if covered || row.State != "searched" || !document.covers(pin, row.IndexedThrough) {
				return false
			}
			covered = true
		}
	}
	return covered
}

// A search's one array of hits.
func (self *SearchToolResult) mcpHits() []searchMcpHits {
	return []searchMcpHits{{before: []byte(`{"hits":[`), hits: self.Hits}}
}

// Each group's newest hits, the last field of its group. What stands before them is the group as it encodes without
// them, so a text another agent wrote there is matched as text and can never be read as a hit. Nil where a group has no
// hits.
func (self *SearchAgentsToolResult) mcpHits() []searchMcpHits {
	arrays := make([]searchMcpHits, 0, len(self.Groups))
	between := `{"groups":[`
	for _, group := range self.Groups {
		if group == nil || len(group.Top) == 0 {
			return nil
		}
		head := *group
		head.Top = nil
		data, err := json.Marshal(&head)
		if err != nil {
			return nil
		}
		before := append([]byte(between), bytes.TrimSuffix(data, []byte("}"))...)
		arrays = append(arrays, searchMcpHits{before: append(before, `,"top":[`...), hits: group.Top})
		between = `]},`
	}
	return arrays
}

// The engine's own views of the hits the groups show, in their order. None where a group holds a hit withheld or not
// trusted, shown or not: its runs and claims come from every hit, so they can name that one's document too.
func searchMcpAgentViews(groups []*SearchGroup) []SearchHit {
	views := []SearchHit{}
	for _, group := range groups {
		if group.Stub || !group.Trust.shown() {
			return nil
		}
		views = append(views, group.Top...)
	}
	return views
}

// Walk the answer's hits arrays in order, locating the typed document object in its own hit. Require an exact
// layout and unique positions. An encoding change falls back to screening every assignment.
func searchMcpBind(result any, arrays []searchMcpHits, running *Sidecar, networkId Id, sessionId Id, current func() bool) *searchMcpDelivery {
	data, err := json.Marshal(result)
	if err != nil || len(arrays) == 0 {
		return nil
	}
	offset := 0
	keyRanges := map[[2]int]bool{}
	for _, array := range arrays {
		if len(array.hits) == 0 || !bytes.HasPrefix(data[offset:], array.before) {
			return nil
		}
		offset += len(array.before)
		for index, hit := range array.hits {
			if hit == nil {
				return nil
			}
			if index != 0 {
				if offset >= len(data) || data[offset] != ',' {
					return nil
				}
				offset++
			}
			row, err := json.Marshal(hit)
			if err != nil || !bytes.HasPrefix(data[offset:], row) {
				return nil
			}
			doc, err := json.Marshal(hit.Doc)
			// as either form of the answer has it
			key, keyErr := ParseId(hit.Doc.Key)
			if keyErr != nil || hex.EncodeToString(key.Bytes()) != hit.Doc.Key && key.String() != hit.Doc.Key {
				return nil
			}
			if err != nil || !bytes.HasSuffix(doc, []byte(`"key":"`+hit.Doc.Key+`"}`)) {
				return nil
			}
			field := append([]byte(`"doc":`), doc...)
			if bytes.Count(row, field) != 1 {
				return nil
			}
			end := offset + bytes.Index(row, field) + len(field) - len(`"}`)
			keyRanges[[2]int{end - len(hit.Doc.Key), end}] = true
			offset += len(row)
		}
		if offset >= len(data) || data[offset] != ']' {
			return nil
		}
	}
	return &searchMcpDelivery{result: result, running: running, networkId: networkId, sessionId: sessionId,
		digest: sha256.Sum256(data), keyRanges: keyRanges, current: current}
}

// See searchMcpDelivery.verified.
func (self *SearchToolResult) VerifiedSearchDocumentKeys(running *Sidecar, networkId Id, sessionId Id, data []byte, matcher *SecretMatcher) bool {
	return self != nil && self.delivery.verified(self, running, networkId, sessionId, data, matcher)
}

// See searchMcpDelivery.verified.
func (self *SearchAgentsToolResult) VerifiedSearchDocumentKeys(running *Sidecar, networkId Id, sessionId Id, data []byte, matcher *SecretMatcher) bool {
	return self != nil && self.delivery.verified(self, running, networkId, sessionId, data, matcher)
}

// Whether the answer had a proof of its document ids that holds no more, since what its search read changed.
func (self *SearchToolResult) ProofEnded() bool {
	return self != nil && self.delivery.ended()
}

// See SearchToolResult.ProofEnded.
func (self *SearchAgentsToolResult) ProofEnded() bool {
	return self != nil && self.delivery.ended()
}

// Whether what the answer's search read has changed since, so that nothing vouches for its document ids any more. An answer
// that verified refused for that has ended whatever is read now: what was away then and is back would leave the refusal
// with no reason but a secret, which the answer does not hold.
func (self *searchMcpDelivery) ended() bool {
	return self != nil && self.current != nil && (self.lapsed.Load() || !self.current())
}

// Verifies the complete original result before delivery. Exact credentials are always refused, even when
// coincident with the entire identifier. Every other token rule still sees every original byte.
func (self *searchMcpDelivery) verified(result any, running *Sidecar, networkId Id, sessionId Id, data []byte, matcher *SecretMatcher) bool {
	if self == nil || running == nil || networkId == (Id{}) || sessionId == (Id{}) || matcher == nil {
		return false
	}
	if self.result != result || self.running != running || self.networkId != networkId || self.sessionId != sessionId ||
		self.digest != sha256.Sum256(data) || self.current == nil || len(self.keyRanges) == 0 {
		return false
	}
	for _, form := range matcher.forms {
		if bytes.Contains(data, form) {
			return false
		}
	}
	if matches, _ := redactMatchesIn(data, false, true, self.keyRanges); len(matches) != 0 {
		return false
	}
	current := self.current()
	self.lapsed.Store(!current)
	return current
}
