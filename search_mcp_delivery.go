//go:build !ios_extension && !sidecar_http

// A search or search_agents answer includes an opaque 16-byte doc_key a hit. Its public hex encoding can look like a
// high-entropy assignment to a field called "key". QD-2160 recognizes only those bytes of a verified local search,
// before matches merge. A hit has one of two proofs: this device's own signed index of its ref holds the document, or,
// for a record entry or a run card, this device's own ref key makes the id from the document's ref and name.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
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
}

// The documents whose id this device may compute itself, each by its kind and the names of that kind: a record entry at
// its place in a writer's stream, and a run's card. Both are one document a name, at chunk 0. Any other kind has no
// such proof.
var searchMcpComputedDocuments = []struct {
	docKind IndexDocKind
	named   func(path string) bool
}{
	{docKind: IndexDocRecord, named: func(path string) bool {
		_, ok := RecordStreamPathCounter(path)
		return ok
	}},
	{docKind: IndexDocDerived, named: func(path string) bool {
		text, ok := strings.CutPrefix(path, indexRunCardPrefix)
		runId, err := hex.DecodeString(text)
		return ok && err == nil && len(runId) == len(Id{}) && hex.EncodeToString(runId) == text
	}},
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

// Only the member's actual local search engine can attach proof. A replacement, a scan of an unindexed ref that is no
// record stream, a withheld result or an indexer's answer keeps the ordinary whole-response check. arrays are the answer's hits as it
// encodes them, and views the engine's own hits they were made from, in the same order: one hit no proof covers leaves
// the whole answer to that check.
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
	recordRefs := searchMcpRecordRefs(self.engine, stream)
	refKey := source.heldRefKeys()
	documents := make([]searchMcpDocument, 0, len(views))
	for index := range views {
		view := &views[index]
		hit := hits[index]
		ref := SearchHitRef{RepoId: view.Repo, RefId: view.Ref, RefName: view.refName, Path: view.Path, Version: view.Version,
			DocKey: view.DocKey, DocKind: view.DocKind}
		pin := pins[[2]Id{view.Repo, view.Ref}]
		computed := recordRefs[[2]Id{view.Repo, view.Ref}] && searchMcpComputes(refKey(view.Repo), &ref)
		if !searchMcpConfirmed(view, hit, coverage, pin, computed) || hit.Network != self.networkId.String() ||
			hit.HitId != self.engine.cursors.hitId(sessionId, view) {
			return nil
		}
		documents = append(documents, searchMcpDocument{hitId: hit.HitId, pin: pin, ref: ref, computed: computed})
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
		for _, document := range documents {
			ref, err := self.OpenHit(sessionId, document.hitId)
			if err != nil || ref == nil || *ref != document.ref || !self.allowRepo(ref.RepoId) || !admit(ref.RepoId, ref.Path) ||
				document.computed && !searchMcpComputes(refKey(ref.RepoId), ref) {
				return false
			}
		}
		indexed := slices.DeleteFunc(slices.Clone(documents), func(document searchMcpDocument) bool { return document.computed })
		return (len(indexed) == 0 || searchMcpCurrent(source.syncer, indexed)) && !stream.scopeEnded()
	}
	return searchMcpBind(result, arrays, running, self.networkId, sessionId, current)
}

// The source comes from the verified search view. No field in the result is evidence on its own. A hit whose id this
// device computed needs no coverage by an index, and may come from a scan, which names no partition.
func searchMcpConfirmed(view *SearchHit, hit *SearchToolHit, coverage []*SearchToolCoverage, pin SearchSyncPin, computed bool) bool {
	indexed := view.PartitionName != "" && hit != nil && hit.Source == "index"
	scanned := view.PartitionName == "" && hit != nil && hit.Source == "content"
	if hit == nil || view.Repo == (Id{}) || view.Ref == (Id{}) || view.Version == 0 || view.DocKey == ([16]byte{}) ||
		view.Withheld || !view.Trust.shown() || view.Tainted || view.Outside || view.By != "" || !indexed && !(computed && scanned) ||
		view.State != SearchVerified && view.State != SearchConfirmed || hit.Stub || hit.Match != "confirmed" ||
		hit.Indexer != "" || hit.RepoId != view.Repo.String() || hit.Ref != view.Ref.String() ||
		hit.Version != view.Version || hit.Doc.Key != hex.EncodeToString(view.DocKey[:]) {
		return false
	}
	if computed {
		return true
	}
	document := searchMcpDocument{ref: SearchHitRef{Version: view.Version}, pin: pin}
	covered := false
	for _, row := range coverage {
		if row != nil && row.RepoId == hit.RepoId && row.RefId == hit.Ref {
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
			key, decodeErr := hex.DecodeString(hit.Doc.Key)
			if decodeErr != nil || len(key) != indexIdByteCount || hex.EncodeToString(key) != hit.Doc.Key {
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
	matches, _ := redactMatchesIn(data, false, self.keyRanges)
	return len(matches) == 0 && self.current()
}
