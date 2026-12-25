//go:build !ios_extension && !sidecar_http

// A search includes an opaque 16-byte doc_key. Its public hex encoding can look like a high-entropy assignment
// to a field called "key". QD-2160 recognizes only those bytes of a verified local search, before matches merge: a hit
// of the signed index by that index, and a hit of this device's own scan of a ref with no index by making its key again.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// Bound to this result object, its original encoding and the engine that verified it. None of this crosses the wire.
type searchMcpDelivery struct {
	result    *SearchToolResult
	running   *Sidecar
	networkId Id
	sessionId Id
	digest    [sha256.Size]byte
	keyRanges map[[2]int]bool
	current   func() bool
}

// Each identifier must still open the same signed version under the query's live scope.
type searchMcpDocument struct {
	hitId string
	ref   SearchHitRef
	pin   SearchSyncPin
	// The scan that found it on a ref with no index; nil for an index's hit, which pin stands for.
	scan *searchEngineScan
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

// Link the content ref to the actual index held by this engine. Serving an indexer's corpus uses a separate
// key source, and a companion's own pin would describe a different version space.
func searchMcpHeldIndex(engine *SearchEngine, ref *searchOpenedRef) bool {
	if engine == nil || engine.args.Sync == nil || ref == nil || ref.engine != engine || ref.keys != nil ||
		ref.scoped == nil || ref.scoped.repo == nil || ref.scoped.ref == nil || ref.scoped.repo.RepoId != ref.repoId ||
		ref.scoped.ref.RefId != ref.refId || ref.scoped.ref.Companion || ref.scoped.ref.indexId() != ref.refId {
		return false
	}
	snapshot := ref.snap
	if snapshot == nil || snapshot.sync != engine.args.Sync || snapshot.ref == nil || !snapshot.Whole() ||
		searchRootCompanion(snapshot.manifest.Root) {
		return false
	}
	args := snapshot.ref.args
	return args != nil && !args.companion && args.repoId == ref.repoId && args.refId == ref.refId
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

// Only the member's actual local search engine can attach proof. A replacement, a withheld result or an indexer's
// answer keeps the ordinary whole-response check.
func (self *SearchTools) mcpDelivery(env *SearchToolEnv, stream *searchEngineStream, result *SearchToolResult, views []SearchHit) *searchMcpDelivery {
	if self.allowRepo == nil || env.Admit == nil || env.Session == (Id{}) || stream.session != env.Session || stream.engine != self.engine ||
		len(views) == 0 || len(views) != len(result.Hits) {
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
		if !searchMcpHeldIndex(self.engine, ref) {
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
	documents := make([]searchMcpDocument, 0, len(views))
	for index := range views {
		view := &views[index]
		hit := result.Hits[index]
		pin, scan := pins[[2]Id{view.Repo, view.Ref}], scans[[2]Id{view.Repo, view.Ref}]
		confirmed := scan == nil && searchMcpConfirmed(view, hit, result.Coverage, pin) || searchMcpScanned(view, hit, result.Coverage, scan)
		if !confirmed || hit.Network != self.networkId.String() || hit.HitId != self.engine.cursors.hitId(sessionId, view) {
			return nil
		}
		documents = append(documents, searchMcpDocument{
			hitId: hit.HitId, pin: pin, scan: scan, ref: SearchHitRef{RepoId: view.Repo, RefId: view.Ref, RefName: view.refName, Path: view.Path,
				Version: view.Version, DocKey: view.DocKey, DocKind: view.DocKind},
		})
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
		indexed := []searchMcpDocument{}
		for _, document := range documents {
			ref, err := self.OpenHit(sessionId, document.hitId)
			if err != nil || ref == nil || *ref != document.ref || !self.allowRepo(ref.RepoId) || !admit(ref.RepoId, ref.Path) {
				return false
			}
			if document.scan == nil {
				indexed = append(indexed, document)
			} else if !source.searchMcpScanCurrent(self.engine.args.Cache, &document) {
				return false
			}
		}
		return (len(indexed) == 0 || searchMcpCurrent(source.syncer, indexed)) && !stream.scopeEnded()
	}
	return searchMcpBind(result, running, self.networkId, sessionId, current)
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
		hit.Indexer == "" && hit.RepoId == view.Repo.String() && hit.Ref == view.Ref.String() &&
		hit.Version == view.Version && hit.Doc.Key == hex.EncodeToString(view.DocKey[:])
}

// A hit this device's scan found on a ref with no index, which the coverage names once and by the scan's own reason.
func searchMcpScanned(view *SearchHit, hit *SearchToolHit, coverage []*SearchToolCoverage, scan *searchEngineScan) bool {
	if scan == nil || !searchMcpShown(view, hit) || view.PartitionName != "" || hit.Source != "content" {
		return false
	}
	covered := false
	for _, row := range coverage {
		if row != nil && row.RepoId == hit.RepoId && row.RefId == hit.Ref {
			if covered || row.State != scan.reason {
				return false
			}
			covered = true
		}
	}
	return covered
}

// The source comes from the verified search view of the signed index.
func searchMcpConfirmed(view *SearchHit, hit *SearchToolHit, coverage []*SearchToolCoverage, pin SearchSyncPin) bool {
	if !searchMcpShown(view, hit) || view.PartitionName == "" || hit.Source != "index" {
		return false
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

// Walk the canonical hits array in order, locating the typed document object in its own hit. Require an exact
// layout and unique positions. An encoding change falls back to screening every assignment.
func searchMcpBind(result *SearchToolResult, running *Sidecar, networkId Id, sessionId Id, current func() bool) *searchMcpDelivery {
	data, err := json.Marshal(result)
	const prefix = `{"hits":[`
	if err != nil || !bytes.HasPrefix(data, []byte(prefix)) || len(result.Hits) == 0 {
		return nil
	}
	offset := len(prefix)
	keyRanges := map[[2]int]bool{}
	for index, hit := range result.Hits {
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
	return &searchMcpDelivery{result: result, running: running, networkId: networkId, sessionId: sessionId,
		digest: sha256.Sum256(data), keyRanges: keyRanges, current: current}
}

// Verifies the complete original result before delivery. Exact credentials are always refused, even when
// coincident with the entire identifier. Every other token rule still sees every original byte.
func (self *SearchToolResult) VerifiedSearchDocumentKeys(running *Sidecar, networkId Id, sessionId Id, data []byte, matcher *SecretMatcher) bool {
	if self == nil || self.delivery == nil || running == nil || networkId == (Id{}) || sessionId == (Id{}) || matcher == nil {
		return false
	}
	proof := self.delivery
	if proof.result != self || proof.running != running || proof.networkId != networkId || proof.sessionId != sessionId ||
		proof.digest != sha256.Sum256(data) || proof.current == nil || len(proof.keyRanges) == 0 {
		return false
	}
	for _, form := range matcher.forms {
		if bytes.Contains(data, form) {
			return false
		}
	}
	matches, _ := redactMatchesIn(data, false, true, proof.keyRanges)
	return len(matches) == 0 && proof.current()
}
