//go:build !ios_extension

// What a full mirror's versions name and it does not hold (§11.13's contents and status rows; R-EVS-17). A sync reads
// the segments each push introduces, and a push also names segments it did not: its base's, or another ref's it took
// over (§11.8's reuse). They are held once the ref that introduced them is. Where they are not, the ref holds every
// version and not all of its content:
//
//	note     each version a sync holds has the segments it names looked up. Those not held are looked up again at the
//	         sync's end, once every ref is held, since a ref may be synced before the one it took them from. What the
//	         hash check finds absent joins them (EvsMirror.Check)
//	ask      evs is asked for the rest under a ref that names them, their sizes read from the held records of the
//	         pushes that introduced them. One evs does not serve, and one no held push introduced, is tried again after
//	         EvsMirrorSettings.CitedAskInterval, not at every sync. One only versions an executed drop lists name
//	         (EvsMirrorDrop.Executed) is never asked for
//	lacking  what evs did not serve is missing, unless each version naming it is replaced, or listed by a held drop
//	         past its window, as at a walk's end (evs_mirror_format2.go). Its ref does not count as mirrored
//	         (Coverage), also after a sync that had nothing to walk. The state names at most MissingNameCount: the rest
//	         are found again in the held records, once an interval
//	dropped  what a drop explains is not missing, and is still content this mirror cannot send evs back: a re-seed
//	         stops at the first version naming it. So its ref does not count as mirrored either

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A segment a held version names that the mirror lacks.
type EvsMirrorCited struct {
	RefId Id `json:"ref_id"`
	// A version naming it.
	Version uint64 `json:"version"`
	// In hex.
	SegmentId string `json:"segment_id"`
	// When the mirror last tried for it, 0 before the first time.
	TriedMs int64 `json:"tried_ms,omitempty"`
}

// A version of a ref.
type evsMirrorRefVersion struct {
	refId   Id
	version uint64
}

// Whether what was last tried for at triedMs is tried for again. A time ahead of the clock says nothing.
func (self *EvsMirrorSettings) isCitedDue(now time.Time, triedMs int64) bool {
	age := now.Sub(evsTime(triedMs))
	return triedMs == 0 || age < 0 || self.CitedAskInterval <= age
}

// The segments a version names that the mirror holds in their own family, by id: not its push's staged ones, which ride
// in its record and which no later version names (§11.7's staged row).
func evsMirrorHeldNames(statement *EvsVerifiedStatement, checked *EvsCheckedPayload) map[string]*evsMirrorNamed {
	names := evsMirrorSegmentNames(statement, checked)
	for _, object := range checked.NewObjects {
		if object.Kind == protocol.EvsNewObjectKind_EVS_NEW_OBJECT_STAGED_SEGMENT {
			delete(names, string(object.Id))
		}
	}
	return names
}

// The segments a version names that its push did not introduce, by id.
func evsMirrorCitedNames(statement *EvsVerifiedStatement, checked *EvsCheckedPayload) map[string]*evsMirrorNamed {
	names := evsMirrorSegmentNames(statement, checked)
	for _, object := range checked.NewObjects {
		delete(names, string(object.Id))
	}
	return names
}

// Notes what a version names, and its push did not introduce, that the mirror lacks as yet.
func (self *evsMirrorRun) noteCited(refId Id, statement *EvsVerifiedStatement, checked *EvsCheckedPayload) error {
	return self.noteLacking(refId, statement, evsMirrorCitedNames(statement, checked))
}

// Notes the segments of names that the mirror lacks.
func (self *evsMirrorRun) noteLacking(refId Id, statement *EvsVerifiedStatement, names map[string]*evsMirrorNamed) error {
	for segmentId := range names {
		if _, noted := self.cited[segmentId]; noted {
			continue
		}
		held, err := self.mirror.store.Has(EvsMirrorSegmentKey([]byte(segmentId)))
		if err != nil {
			return err
		}
		if held {
			continue
		}
		if self.cited == nil {
			self.cited = map[string]evsMirrorRefVersion{}
		}
		self.cited[segmentId] = evsMirrorRefVersion{refId: refId, version: statement.Version}
	}
	return nil
}

// At a sync's end: the named segments the mirror still lacks, those earlier syncs left among them, tried for and kept
// in state as the file header says.
func (self *evsMirrorRun) readCited(ctx context.Context, state *evsMirrorState) error {
	mirror, now := self.mirror, self.mirror.client.clock.Now()
	triedMs := map[string]int64{}
	if self.cited == nil {
		self.cited = map[string]evsMirrorRefVersion{}
	}
	for _, cited := range state.Cited {
		segmentId, err := hex.DecodeString(cited.SegmentId)
		if err != nil {
			return fmt.Errorf("%w: a mirror's state names no segment", ErrSidecarStoreFailed)
		}
		self.cited[string(segmentId)] = evsMirrorRefVersion{refId: cited.RefId, version: cited.Version}
		triedMs[string(segmentId)] = cited.TriedMs
	}
	// those the state only counts
	unnamedCount := state.CitedCount - len(state.Cited)
	if 0 < unnamedCount && mirror.settings.isCitedDue(now, state.CitedLookedMs) {
		// every ref is held by now, so only what is lacking is found
		if err := self.visitHeld(ctx, func(refId Id, statement *EvsVerifiedStatement, checked *EvsCheckedPayload) error {
			return self.noteLacking(refId, statement, evsMirrorHeldNames(statement, checked))
		}); err != nil {
			return err
		}
		unnamedCount = 0
	}
	if unnamedCount == 0 {
		state.CitedLookedMs = now.UnixMilli()
	}
	lacking, due := []string{}, []string{}
	for segmentId := range self.cited {
		held, err := mirror.store.Has(EvsMirrorSegmentKey([]byte(segmentId)))
		switch {
		case err != nil:
			return err
		case held:
		case mirror.settings.isCitedDue(now, triedMs[segmentId]):
			due = append(due, segmentId)
		default:
			lacking = append(lacking, segmentId)
		}
	}
	slices.Sort(due)
	unserved, err := self.tryCited(ctx, due)
	if err != nil {
		return err
	}
	for _, segmentId := range unserved {
		triedMs[segmentId] = now.UnixMilli()
	}
	lacking = append(lacking, unserved...)
	slices.Sort(lacking)
	state.Cited = nil
	for _, segmentId := range lacking {
		cited := self.cited[segmentId]
		name, err := EvsMirrorSegmentKey([]byte(segmentId)).Name()
		if err != nil {
			return err
		}
		self.missing.add(&EvsMirrorMissing{Family: EvsMirrorSegments, Name: name, RefId: cited.refId, Version: cited.version})
		if len(state.Cited) < mirror.settings.MissingNameCount {
			state.Cited = append(state.Cited, &EvsMirrorCited{
				RefId: cited.refId, Version: cited.version, SegmentId: hex.EncodeToString([]byte(segmentId)), TriedMs: triedMs[segmentId],
			})
		}
	}
	state.CitedCount = len(lacking) + unnamedCount
	self.missing.count += unnamedCount
	return nil
}

// Tries for the due segments. Answers those the mirror still lacks that nothing explains.
func (self *evsMirrorRun) tryCited(ctx context.Context, due []string) ([]string, error) {
	if len(due) == 0 {
		return nil, nil
	}
	found, err := self.findNamed(ctx, due)
	if err != nil {
		return nil, err
	}
	taken := self.newDropExplainer(func(drop *EvsMirrorDrop) bool { return drop.Executed })
	refIdObjects := map[Id][]*EvsNewObject{}
	names := map[string]*evsMirrorNamed{}
	for _, segmentId := range due {
		naming, _, err := taken.judge(found, segmentId)
		if err != nil {
			return nil, err
		}
		object := found.objects[segmentId]
		if naming == nil || object == nil {
			continue
		}
		refIdObjects[naming.refId] = append(refIdObjects[naming.refId], object)
		names[segmentId] = naming.item.named
	}
	refIds := []Id{}
	for refId := range refIdObjects {
		refIds = append(refIds, refId)
	}
	slices.SortFunc(refIds, func(a Id, b Id) int { return bytes.Compare(a.Bytes(), b.Bytes()) })
	for _, refId := range refIds {
		ref, ok, err := self.mirror.store.Ref(refId)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		head := &EvsVerifiedHead{RepoId: self.mirror.repoId, RefId: refId, Version: ref.Version}
		if _, err := self.mirrorSegments(ctx, head, &EvsVerifiedStatement{Version: ref.Version}, refIdObjects[refId], names); err != nil {
			return nil, err
		}
		// put off to a walk's end, and judged here
		delete(self.pending, refId)
	}
	now := self.mirror.client.clock.Now()
	ended := self.newDropExplainer(func(drop *EvsMirrorDrop) bool { return !now.Before(evsTime(drop.NotBeforeMs)) })
	unserved := []string{}
	for _, segmentId := range due {
		held, err := self.mirror.store.Has(EvsMirrorSegmentKey([]byte(segmentId)))
		if err != nil {
			return nil, err
		}
		if held {
			continue
		}
		naming, explained, err := ended.judge(found, segmentId)
		if err != nil {
			return nil, err
		}
		if naming != nil {
			// the version left without it, where another one was noted
			self.cited[segmentId] = evsMirrorRefVersion{refId: naming.refId, version: naming.item.version}
		}
		if !explained {
			unserved = append(unserved, segmentId)
		}
	}
	return unserved, nil
}

// Judges whether the drops of one kind, or a replacement, explain a segment the mirror lacks.
type evsMirrorDropExplainer struct {
	run        *evsMirrorRun
	isOf       func(drop *EvsMirrorDrop) bool
	refIdLists map[Id][]*EvsDropLists
}

// A judge that goes by the drops isOf takes, each ref's lists read once.
func (self *evsMirrorRun) newDropExplainer(isOf func(drop *EvsMirrorDrop) bool) *evsMirrorDropExplainer {
	return &evsMirrorDropExplainer{run: self, isOf: isOf, refIdLists: map[Id][]*EvsDropLists{}}
}

// Whether each held version naming the segment is replaced or listed by a drop of the kind, counting it in the sync's
// result and noting the dropped versions where so, and else a version that is not. A segment no held version names is not
// explained and has none.
func (self *evsMirrorDropExplainer) judge(found *evsMirrorFoundNamed, segmentId string) (*evsMirrorNaming, bool, error) {
	run := self.run
	if len(found.naming[segmentId]) == 0 {
		return nil, false, nil
	}
	dropped := []*evsMirrorNaming{}
	for _, naming := range found.naming[segmentId] {
		if naming.item.named.kind5Only && evsMirrorReplacedAll(naming.item, found.refIdChanges[naming.refId]) {
			continue
		}
		lists, ok := self.refIdLists[naming.refId]
		if !ok {
			var err error
			if lists, err = run.dropLists(naming.refId, self.isOf); err != nil {
				return nil, false, err
			}
			self.refIdLists[naming.refId] = lists
		}
		if !evsMirrorDroppedAll(naming.item, lists) {
			return naming, false, nil
		}
		dropped = append(dropped, naming)
	}
	if found.explained[segmentId] {
		return nil, true, nil
	}
	found.explained[segmentId] = true
	if len(dropped) == 0 {
		run.result.ReplacedMissingCount += 1
		return nil, true, nil
	}
	run.result.DroppedMissingCount += 1
	name, err := EvsMirrorSegmentKey([]byte(segmentId)).Name()
	if err != nil {
		return nil, false, err
	}
	for _, naming := range dropped {
		run.noteDroppedLacking(&EvsMirrorMissing{Family: EvsMirrorSegments, Name: name, RefId: naming.refId, Version: naming.item.version})
	}
	return nil, true, nil
}

// Notes a segment a dropped version names and the mirror lacks, each ref's lowest version kept.
func (self *evsMirrorRun) noteDroppedLacking(lacking *EvsMirrorMissing) {
	if self.droppedLacking == nil {
		self.droppedLacking = map[Id]*EvsMirrorMissing{}
	}
	if noted := self.droppedLacking[lacking.RefId]; noted == nil || lacking.Version < noted.Version {
		self.droppedLacking[lacking.RefId] = lacking
	}
}

// The run's lowest dropped version lacking content per ref, by ref id.
func (self *evsMirrorRun) droppedLackings() []*EvsMirrorMissing {
	lackings := []*EvsMirrorMissing{}
	for _, lacking := range self.droppedLacking {
		lackings = append(lackings, lacking)
	}
	slices.SortFunc(lackings, func(a *EvsMirrorMissing, b *EvsMirrorMissing) int {
		return bytes.Compare(a.RefId.Bytes(), b.RefId.Bytes())
	})
	return lackings
}

// A held version naming a segment.
type evsMirrorNaming struct {
	refId Id
	item  *evsMirrorPending
}

// What the held records say of segments a sync tries for, by segment id.
type evsMirrorFoundNamed struct {
	naming map[string][]*evsMirrorNaming
	// the new-objects item of a push that introduced it
	objects map[string]*EvsNewObject
	// per ref, the newest held version that changes each path naming one
	refIdChanges map[Id]map[string]uint64
	// those already counted
	explained map[string]bool
}

// One pass over the held records for the due segments.
func (self *evsMirrorRun) findNamed(ctx context.Context, due []string) (*evsMirrorFoundNamed, error) {
	found := &evsMirrorFoundNamed{
		naming: map[string][]*evsMirrorNaming{}, objects: map[string]*EvsNewObject{}, refIdChanges: map[Id]map[string]uint64{}, explained: map[string]bool{},
	}
	isDue := map[string]bool{}
	for _, segmentId := range due {
		isDue[segmentId] = true
	}
	return found, self.visitHeld(ctx, func(refId Id, statement *EvsVerifiedStatement, checked *EvsCheckedPayload) error {
		for _, object := range checked.NewObjects {
			if object.Kind == protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SEGMENT && isDue[string(object.Id)] {
				found.objects[string(object.Id)] = object
			}
		}
		changes := found.refIdChanges[refId]
		if changes == nil {
			changes = map[string]uint64{}
			found.refIdChanges[refId] = changes
		}
		for _, change := range checked.Changes {
			// a path an earlier version names one by
			if _, ok := changes[change.TokenPath.KeyString()]; ok {
				changes[change.TokenPath.KeyString()] = statement.Version
			}
		}
		for segmentId, named := range evsMirrorHeldNames(statement, checked) {
			if !isDue[segmentId] {
				continue
			}
			found.naming[segmentId] = append(found.naming[segmentId], &evsMirrorNaming{refId: refId, item: &evsMirrorPending{version: statement.Version, named: named}})
			for _, path := range named.paths {
				changes[path.tokenPath.KeyString()] = statement.Version
			}
		}
		return nil
	})
}

// Calls visit with each version the mirror holds, each ref's in order, one version's records in memory at a time. One
// whose statement or records are not held is passed over.
func (self *evsMirrorRun) visitHeld(ctx context.Context, visit func(refId Id, statement *EvsVerifiedStatement, checked *EvsCheckedPayload) error) error {
	refs, err := self.mirror.store.Refs()
	if err != nil {
		return err
	}
	format2 := self.mirror.client.format2Reader() != nil
	for _, ref := range refs {
		for version := uint64(1); version <= ref.Version; version += 1 {
			if err := ctx.Err(); err != nil {
				return err
			}
			statementBytes, err := self.heldBytes(EvsMirrorStatementKey(ref.RefId, version))
			if err != nil {
				return err
			}
			if statementBytes == nil {
				continue
			}
			statement, err := parseEvsStatement(statementBytes, format2)
			if err != nil {
				return fmt.Errorf("%w: a held statement that does not parse", ErrEvsMirrorRecordInvalid)
			}
			pushId, err := IdFromBytes(statement.Push.GetPushId())
			if err != nil {
				return fmt.Errorf("%w: a held statement's push id", ErrEvsMirrorRecordInvalid)
			}
			checked, whole, err := self.checkHeldRecords(statement, pushId)
			if err != nil {
				return err
			}
			if !whole {
				continue
			}
			if err := visit(ref.RefId, &EvsVerifiedStatement{Version: version, Statement: statement}, checked); err != nil {
				return err
			}
		}
	}
	return nil
}

// Keeps what the hash check found named and absent, for Coverage and for the next sync to try for.
func (self *evsMirrorState) keepCited(found []*EvsMirrorCited, limit int) {
	for _, cited := range found {
		if slices.ContainsFunc(self.Cited, func(held *EvsMirrorCited) bool { return held.SegmentId == cited.SegmentId }) {
			continue
		}
		self.CitedCount += 1
		if len(self.Cited) < limit {
			self.Cited = append(self.Cited, cited)
		} else {
			// the next sync finds it in the records
			self.CitedLookedMs = 0
		}
	}
	slices.SortFunc(self.Cited, func(a *EvsMirrorCited, b *EvsMirrorCited) int { return strings.Compare(a.SegmentId, b.SegmentId) })
}
