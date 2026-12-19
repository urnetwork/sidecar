//go:build !ios_extension && !sidecar_http

// A search includes an opaque 16-byte doc_key. Its public hex encoding can look like a high-entropy assignment
// to a field called "key". QD-2160 recognizes only those bytes of a verified local search, before matches merge.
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
}

// Only the member's actual local search engine can attach proof. A replacement, a scan of an unindexed ref,
// a withheld result or an indexer's answer keeps the ordinary whole-response check.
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
	documents := make([]searchMcpDocument, 0, len(views))
	for index := range views {
		view := &views[index]
		hit := result.Hits[index]
		if !searchMcpConfirmed(view, hit, result.Coverage) || hit.Network != self.networkId.String() ||
			hit.HitId != self.engine.cursors.hitId(sessionId, view) {
			return nil
		}
		documents = append(documents, searchMcpDocument{
			hitId: hit.HitId, ref: SearchHitRef{RepoId: view.Repo, RefId: view.Ref, RefName: view.refName, Path: view.Path,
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
		for _, document := range documents {
			ref, err := self.OpenHit(sessionId, document.hitId)
			if err != nil || ref == nil || *ref != document.ref || !self.allowRepo(ref.RepoId) || !admit(ref.RepoId, ref.Path) {
				return false
			}
		}
		return !stream.scopeEnded()
	}
	return searchMcpBind(result, running, self.networkId, sessionId, current)
}

// The source comes from the verified search view. No field in the result is evidence on its own.
func searchMcpConfirmed(view *SearchHit, hit *SearchToolHit, coverage []*SearchToolCoverage) bool {
	if hit == nil || view.Repo == (Id{}) || view.Ref == (Id{}) || view.Version == 0 || view.DocKey == ([16]byte{}) ||
		view.Withheld || !view.Trust.shown() || view.Tainted || view.Outside || view.By != "" || view.PartitionName == "" ||
		view.State != SearchVerified && view.State != SearchConfirmed || hit.Stub || hit.Match != "confirmed" ||
		hit.Source != "index" || hit.Indexer != "" || hit.RepoId != view.Repo.String() || hit.Ref != view.Ref.String() ||
		hit.Version != view.Version || hit.Doc.Key != hex.EncodeToString(view.DocKey[:]) {
		return false
	}
	for _, row := range coverage {
		if row != nil && row.State == "searched" && row.RepoId == hit.RepoId && row.RefId == hit.Ref && row.IndexedThrough != 0 {
			return true
		}
	}
	return false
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
	matches, _ := redactMatchesIn(data, false, proof.keyRanges)
	return len(matches) == 0 && proof.current()
}
