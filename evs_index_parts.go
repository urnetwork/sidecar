//go:build !ios_extension

// An erasure of more documents than one CUT lists (§11.12's cut row; DESIGN-DETAILS 15.2.13), as a redaction of an entry
// in a long run or a file of many chunks. A ref's erasure set is one file of at most SlotMaxByteCount, which every
// pending erasure shares, so an erasure holds at most DocumentCount documents in it at once. One of more goes out in
// parts, one after the other, and nothing on the wire is new: a part is an erasure of the set as any other.
//
//	order     the documents by doc_key. A part takes the next DocumentCount of them, and the last ones are the erasure's
//	          own CUT, under its own id. So the set lists the erasure itself, and an ERASE says it complete, only once
//	          every part is through: a device that knows nothing of parts never reads it done too early
//	name      a part's erasure id is the first 12 bytes of SHA-256(label || the erasure's id) and, big-endian, the first 4
//	          bytes of the last doc_key it takes. Any device that knows the erasure knows its parts and how far each
//	          reaches, and keys that share those 4 bytes stay in one part
//	next      a part is rewritten to its end (Rewrite, its last ERASE complete under the part's id) before the next CUT,
//	          which drops it from the set in the same push by raising listed_since past its epoch, as any complete
//	          erasure goes. So the set holds one part of an erasure at a time, and never none before the last
//	resume    from evs's state alone. The part the set lists is where the erasure stands; where another erasure's CUT
//	          dropped a complete one, the ERASE that said it complete stands for it (indexEraseParts). An ERASE of the
//	          erasure's own that takes more opens it again, as a late copy's does, and what its parts said before counts
//	          no more. It carries the erasure's note. One of the keys of its index files carries it only where it says
//	          complete, so a rewrite that waits half way leaves the parts before it ended
//	two       a device that meets a part it did not end takes that part up, and lists a document the parts before passed by
//	          where the index still holds it. Two that race find each other's CUT by the
//	          epoch's 409, and a CUT that would leave out a part nobody showed ended takes its documents along, so none is
//	          lost
//	folds     a card's builder reads the erasure's entries erased at its epoch from the first part's CUT
//	          (newIndexRecordErasures): the fence argument of 15.2.10 needs a CUT after the ERASEs, whatever it lists
//
// Not safe for concurrent use, as IndexEraser.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// Separates a part's id from every other use of the erasure's.
const indexErasurePartLabel = "UR evs 1.0 erasure part"

// The bytes of a part's id its erasure draws; the rest say how far it reaches.
const indexErasurePartHeadByteCount = 12

// What names an erasure's parts.
type indexErasurePartHead [indexErasurePartHeadByteCount]byte

// The document names of an index file could not all be read, so nothing says which documents it holds.
var errIndexDocumentsUnread = errors.New("index: a file that may hold the documents did not read")

// What names the parts of erasureId: every device that takes one up draws the same.
func indexErasurePartHeadOf(erasureId Id) indexErasurePartHead {
	hash := sha256.New()
	hash.Write([]byte(indexErasurePartLabel))
	hash.Write(erasureId[:])
	return indexErasurePartHead(hash.Sum(nil)[:indexErasurePartHeadByteCount])
}

// The id of the part of erasureId that reaches through the doc_keys that begin with through.
func indexErasurePartId(erasureId Id, through uint32) Id {
	head := indexErasurePartHeadOf(erasureId)
	return Id(binary.BigEndian.AppendUint32(head[:], through))
}

// How far the part id names reaches, where id is one of head's.
func (self indexErasurePartHead) through(id Id) (uint32, bool) {
	return binary.BigEndian.Uint32(id[indexErasurePartHeadByteCount:]), bytes.Equal(self[:], id[:indexErasurePartHeadByteCount])
}

// Where a doc_key lies in the order parts go by.
func indexErasurePlace(key [indexIdByteCount]byte) uint32 {
	return binary.BigEndian.Uint32(key[:])
}

// The parts of erasureId the set lists.
func indexErasurePartsListed(erasureSet *protocol.IndexErasureSet, erasureId Id) []*protocol.IndexErasure {
	head := indexErasurePartHeadOf(erasureId)
	parts := []*protocol.IndexErasure{}
	for _, erasure := range erasureSet.GetErasures() {
		if id, err := IdFromBytes(erasure.GetErasureId()); err == nil {
			if _, ok := head.through(id); ok {
				parts = append(parts, erasure)
			}
		}
	}
	return parts
}

// What the erasure ref says of an erasure's parts.
type indexErasePartProgress struct {
	// An ERASE said a part complete since the erasure's own last one, and how far the last of those reaches.
	ended   bool
	through uint32
	// The time_ms of the parts' last ERASE, 0 for none.
	lastMs int64
}

// Reads the parts of erasureId from erases, every ERASE of the erasure ref, oldest first. read gives an ERASE's erasure,
// whether it says complete, whether it carries its caller's note and its time.
func indexEraseParts[T any](erases []T, erasureId Id, read func(erase T) (id Id, complete bool, noted bool, timeMs int64)) indexErasePartProgress {
	head := indexErasurePartHeadOf(erasureId)
	parts := indexErasePartProgress{}
	for _, erase := range erases {
		id, complete, noted, timeMs := read(erase)
		if id == erasureId && !complete {
			if noted {
				// it took more: a part that ended before it listed none of that
				parts.ended, parts.through = false, 0
			}
			continue
		}
		through, ok := head.through(id)
		if !ok {
			continue
		}
		parts.lastMs = max(parts.lastMs, timeMs)
		if complete {
			parts.ended, parts.through = true, max(parts.through, through)
		}
	}
	return parts
}

// Which of the erasures erases name went out in parts, of which the set lists one, listed being the ids of the set's
// erasures, or an ERASE ended one since the erasure's own last ERASE. erases is every ERASE of the log, oldest first.
func indexErasuresInParts(erases []*RecordStreamErasure, listed map[Id]bool) map[Id]bool {
	heads := map[indexErasurePartHead]Id{}
	begun := map[Id]bool{}
	for _, erase := range erases {
		id, complete, applies := erase.completionState()
		if !applies {
			continue
		}
		if whole, ok := heads[indexErasurePartHead(id[:indexErasurePartHeadByteCount])]; ok {
			begun[whole] = begun[whole] || complete
			continue
		}
		if !complete {
			delete(begun, id)
		}
		heads[indexErasurePartHeadOf(id)] = id
	}
	for id := range listed {
		if whole, ok := heads[indexErasurePartHead(id[:indexErasurePartHeadByteCount])]; ok {
			begun[whole] = true
		}
	}
	return begun
}

// The erasures erases name that set lists still, whole or in one of their parts.
func indexErasuresListed(erases []*RecordStreamErasure, set *protocol.IndexErasureSet) map[Id]bool {
	listed := map[Id]bool{}
	heads := map[indexErasurePartHead]bool{}
	for _, erasure := range set.GetErasures() {
		if id, err := IdFromBytes(erasure.GetErasureId()); err == nil {
			listed[id] = true
			heads[indexErasurePartHead(id[:indexErasurePartHeadByteCount])] = true
		}
	}
	if len(listed) == 0 {
		return listed
	}
	looked := map[Id]bool{}
	for _, erase := range erases {
		if id := erase.ErasureId; !looked[id] {
			looked[id] = true
			listed[id] = listed[id] || heads[indexErasurePartHeadOf(id)]
		}
	}
	return listed
}

// What a CUT in parts is asked.
type IndexCutPartsArgs struct {
	ErasureId Id
	// Every document of the erasure.
	Documents []*IndexCutDocument
	// The most of them the set holds at once. An erasure of no more is one CUT. 0 or less makes one CUT of any.
	DocumentCount int
	// The erasure took more since the set listed it, as a late copy's does: what the set lists of the erasure itself says
	// nothing of these documents.
	Relisted bool
	// Only the first CUT, where none of the erasure stands: what fences it, before its caller's first ERASE.
	FirstOnly bool
}

// What a CUT in parts did.
type IndexCutPartsResult struct {
	// Every document was listed and every part but the erasure's own CUT rewritten: Rewrite of the erasure ends it.
	Through bool
	// The erasure's own CUT, nil where this call made none.
	Cut *IndexCutResult
	// The parts this call saw to their end.
	EndedCount int
	// Where it is not through: what the part's rewrite came to, under the erasure's id.
	Rewrite *IndexRewriteResult
}

// Lists the erasure's documents: in one CUT where the set may hold them at once, else in parts, each rewritten to its end
// before the next goes (the file header). Called again after a wait, or by another device, it goes on from evs's state.
// ErrIndexErasureSetFull as Cut.
func (self *IndexEraser) CutParts(ctx context.Context, args *IndexCutPartsArgs) (*IndexCutPartsResult, error) {
	if args == nil || args.ErasureId == (Id{}) || len(args.Documents) == 0 || slices.Contains(args.Documents, nil) {
		return nil, errIndexCutArgs
	}
	result := &IndexCutPartsResult{}
	if args.DocumentCount <= 0 || len(args.Documents) <= args.DocumentCount {
		cut, err := self.Cut(ctx, &IndexCutArgs{ErasureId: args.ErasureId, Documents: args.Documents})
		result.Cut, result.Through = cut, err == nil
		return result, err
	}
	if self.args.eraseStore == nil {
		return nil, errIndexEraserArgs
	}
	documents := slices.Clone(args.Documents)
	slices.SortFunc(documents, func(a *IndexCutDocument, b *IndexCutDocument) int { return compareIndexKeys(a.Key, b.Key) })
	head := indexErasurePartHeadOf(args.ErasureId)
	ended, listed := []Id{}, map[[indexIdByteCount]byte]bool{}
	reached, through := false, uint32(0)
	for refused := 0; refused < self.settings.CutAttemptCount; {
		progress, err := self.args.eraseStore.Progress(ctx, args.ErasureId)
		if err != nil {
			return result, err
		}
		view, err := self.loadView(ctx)
		if errors.Is(err, errIndexCollected) {
			refused += 1
			continue
		}
		if err != nil {
			return result, err
		}
		parts := indexErasurePartsListed(view.erasureSet, args.ErasureId)
		if !args.Relisted && (progress.complete() || len(parts) == 0 && indexErasureOf(view.erasureSet, args.ErasureId) != nil) {
			// the erasure's own CUT stands, the last of them, or it has ended since
			result.Through = true
			return result, nil
		}
		if args.FirstOnly && (0 < len(parts) || progress.parts.ended) {
			return result, nil
		}
		reached, through = reached || progress.parts.ended, max(through, progress.parts.through)
		again := false
		for _, part := range parts {
			partId := Id(part.GetErasureId())
			if !slices.Contains(ended, partId) {
				rewritten, err := self.rewritePart(ctx, args.ErasureId, partId)
				if errors.Is(err, ErrIndexEraseNotCut) {
					// another device ended it and went on
					again = true
					break
				}
				if err != nil {
					return result, err
				}
				if rewritten.Unproven || rewritten.Erasure != nil && rewritten.Erasure.State == SidecarErasureWaiting {
					result.Rewrite = rewritten
					return result, nil
				}
				ended = append(ended, partId)
				result.EndedCount += 1
			}
			for _, document := range part.GetDocs() {
				if len(document.GetDocKey()) == indexIdByteCount {
					listed[[indexIdByteCount]byte(document.GetDocKey())] = true
				}
			}
			partThrough, _ := head.through(partId)
			reached, through = true, max(through, partThrough)
		}
		if again {
			refused += 1
			continue
		}
		left := []*IndexCutDocument{}
		for _, document := range documents {
			// one another device's parts passed by, not knowing it, goes with the next
			if !reached || through < indexErasurePlace(document.Key) || document.Held && !listed[document.Key] {
				left = append(left, document)
			}
		}
		if len(left) == 0 {
			// this device knows none past the last part: the erasure's own CUT lists one again
			left = documents[len(documents)-1:]
		}
		next, id := left, args.ErasureId
		if count := indexErasurePartCount(left, args.DocumentCount); count < len(left) {
			next = left[:count]
			id = indexErasurePartId(args.ErasureId, indexErasurePlace(next[count-1].Key))
		}
		cut, err := self.cutPart(ctx, &IndexCutArgs{ErasureId: id, Documents: next, Whole: args.ErasureId, Ended: ended})
		if err != nil {
			return result, err
		}
		if id == args.ErasureId {
			result.Cut, result.Through = cut, true
			return result, nil
		}
		if args.FirstOnly {
			return result, nil
		}
	}
	return result, errIndexCutAttempts
}

// How many of documents, by doc_key, the next part takes: count, and each after it that shares the last one's place.
func indexErasurePartCount(documents []*IndexCutDocument, count int) int {
	count = min(count, len(documents))
	for count < len(documents) && indexErasurePlace(documents[count-1].Key) == indexErasurePlace(documents[count].Key) {
		count += 1
	}
	return count
}

// Commits the CUT of a part of args.Whole, or of its own documents. Its events name the erasure.
func (self *IndexEraser) cutPart(ctx context.Context, args *IndexCutArgs) (*IndexCutResult, error) {
	if args.ErasureId != args.Whole {
		self.partId, self.partOf = args.ErasureId, args.Whole
		defer func() { self.partId, self.partOf = Id{}, Id{} }()
	}
	return self.Cut(ctx, args)
}

// Rewrites a part to its end. Its events and its result name the erasure, which is not done with it.
func (self *IndexEraser) rewritePart(ctx context.Context, erasureId Id, partId Id) (*IndexRewriteResult, error) {
	self.partId, self.partOf = partId, erasureId
	defer func() { self.partId, self.partOf = Id{}, Id{} }()
	rewritten, err := self.Rewrite(ctx, &IndexRewriteArgs{ErasureId: partId, Complete: true, Completion: true})
	if rewritten != nil && rewritten.Erasure != nil {
		rewritten.Erasure = self.shown(rewritten.Erasure)
	}
	return rewritten, err
}

// erasure as its event names it: a part's under its erasure's id, rewriting where the part alone is fenced or done.
func (self *IndexEraser) shown(erasure *SidecarErasure) *SidecarErasure {
	copied := *erasure
	if self.partId != (Id{}) && copied.ErasureId == self.partId {
		copied.ErasureId = self.partOf
		if copied.State == SidecarErasureFenced || copied.State == SidecarErasureDone {
			copied.State = SidecarErasureRewriting
		}
	}
	return &copied
}

// Takes the parts of an erasure out of current for the CUT of added, the erasure itself or its next part: the ids to
// drop, and the documents of each part ended does not name joined to added, so a part nobody showed ended stays listed.
func indexCutTakeParts(current *protocol.IndexErasureSet, added *protocol.IndexErasure, whole Id, ended []Id) []Id {
	taken := []Id{}
	for _, part := range indexErasurePartsListed(current, whole) {
		partId := Id(part.GetErasureId())
		if bytes.Equal(part.GetErasureId(), added.GetErasureId()) {
			continue
		}
		if !slices.Contains(ended, partId) {
			added.Docs = append(added.Docs, part.GetDocs()...)
		}
		taken = append(taken, partId)
	}
	return taken
}

// Marks in complete each of erasureIds that is a part of an erasure complete holds: an erasure ends after its parts.
func indexCompleteParts(erasureIds []Id, complete map[Id]bool) {
	if !slices.ContainsFunc(erasureIds, func(id Id) bool { return !complete[id] }) {
		return
	}
	heads := map[indexErasurePartHead]bool{}
	for id, done := range complete {
		if done {
			heads[indexErasurePartHeadOf(id)] = true
		}
	}
	for _, id := range erasureIds {
		if heads[indexErasurePartHead(id[:indexErasurePartHeadByteCount])] {
			complete[id] = true
		}
	}
}

// The doc_keys of the documents the index holds at its head whose stream is refId's and whose name begins with prefix,
// by key: what a device lists of an erasure whose bodies no longer tell their names. fenced takes only versions of an
// epoch below the head's, those written before the newest CUT. Where a file does not read, those of the files that do
// come beside errIndexDocumentsUnread, so its caller lists them and looks again.
func (self *IndexEraser) DocumentsNamed(ctx context.Context, refId Id, prefix []byte, fenced bool) ([][indexIdByteCount]byte, error) {
	for range self.settings.RewriteAttemptCount {
		// a file collected under the read lists again
		if keys, err := self.documentsNamed(ctx, refId, prefix, fenced); !errors.Is(err, errIndexCollected) {
			return keys, err
		}
	}
	return nil, errIndexEraseAttempts
}

// One read of DocumentsNamed.
func (self *IndexEraser) documentsNamed(ctx context.Context, refId Id, prefix []byte, fenced bool) ([][indexIdByteCount]byte, error) {
	view, err := self.loadView(ctx)
	if err != nil {
		return nil, err
	}
	if view.newerFormat {
		return nil, errIndexMergeNewerFormat
	}
	through := uint64(math.MaxUint64)
	if fenced {
		if view.head.indexEpoch == 0 {
			return nil, nil
		}
		through = indexCardVersionThrough(view.head.indexEpoch-1, self.args.format.CardVersionBitCount)
	}
	named := map[[indexIdByteCount]byte]bool{}
	take := func(key [indexIdByteCount]byte, version uint64, row *indexRow) {
		if row != nil && version <= through && bytes.Equal(row.refId, refId[:]) && bytes.HasPrefix([]byte(row.locator), prefix) {
			named[key] = true
		}
	}
	unread := false
	shards := func(viewShards []*indexViewShard) error {
		for _, shard := range viewShards {
			decoded, err := view.shard(ctx, shard)
			if err != nil {
				return err
			}
			if decoded == nil {
				unread = true
				continue
			}
			for _, document := range decoded.documents {
				take(document.key, document.version, document.row)
			}
		}
		return nil
	}
	for _, root := range view.roots {
		for _, bucket := range root.buckets {
			for _, writer := range bucket.writers {
				for _, file := range slices.Concat(writer.slots, writer.large) {
					for _, entry := range file.slot.entries {
						take(entry.key, entry.version, entry.row)
					}
				}
			}
			if err := shards(bucket.shards); err != nil {
				return nil, err
			}
		}
		if err := shards(root.allShards); err != nil {
			return nil, err
		}
	}
	keys := make([][indexIdByteCount]byte, 0, len(named))
	for key := range named {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, compareIndexKeys)
	if unread || indexViewLacksDocuments(view) {
		return keys, errIndexDocumentsUnread
	}
	return keys, nil
}
