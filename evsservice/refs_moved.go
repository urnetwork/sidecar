// GET /evs/v1/repos/<id>/refs?moved_after=<push sequence> (§11.9's moved row; EVS1-M6-01): return the refs whose
// last commit raised the repo's push sequence (§11.10) past the value. The head cache keeps each ref's sequence
// beside its version and ETag. The durable LIST of head/<repo>/ names every ref and its current ETag. The moved
// form can omit a ref with an older sequence when its ETag matches. Otherwise it reads the durable head.
// This covers the interval between publishing the repo watermark and caching the head that raised it.
//
//	all      a value from before the sequence's restart, which reads as one above the sequence now (§11.10's
//	         sequence row restarts it above every earlier value, so a value past it predates a restart that went
//	         lower), and an unreadable sequence or hash, each answer every ref, as GET .../refs does, with all set;
//	         so does a standing head whose version differs from the cache or whose sequence is unknown.
//	daily    a reader also lists every ref, with no moved_after, at its first sync each UTC day (the client's rule).
//	bad      a value that does not parse is 400 INVALID
//
// A placeholder head stays absent, as GET .../refs leaves it.

package evsservice

import (
	"strconv"

	"github.com/urnetwork/sidecar"
)

// The query parameter.
const evsMovedAfterParameter = "moved_after"

// The moved form's value. false for one that does not parse.
func parseMovedAfter(query string) (uint64, bool) {
	movedAfter, err := strconv.ParseUint(query, 10, 64)
	return movedAfter, err == nil
}

// Which heads the moved form reads, and whether it already needs every ref.
func movedRefCandidates(movedAfter uint64, sequence uint64, sequenceRead bool, cachedRefs map[sidecar.Id]cachedRefHead, hashRead bool, refIds []sidecar.Id, refEtags map[sidecar.Id]string) ([]sidecar.Id, bool) {
	if !sequenceRead || !hashRead || sequence < movedAfter {
		return refIds, true
	}
	candidates := []sidecar.Id{}
	for _, refId := range refIds {
		cached := cachedRefs[refId]
		listedEtag := refEtags[refId]
		if cached.pushSequence == 0 || movedAfter < cached.pushSequence || listedEtag == "" || listedEtag != cached.etag {
			candidates = append(candidates, refId)
		}
	}
	return candidates, false
}
