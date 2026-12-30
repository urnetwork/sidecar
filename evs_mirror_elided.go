//go:build !ios_extension

// What a full mirror makes of an entry version evs withheld in a push's record (evs_drop_elided.go; §11.13's durability
// rows, FS-89, FS-94). A mirror first made after a drop meets the zeros wherever a small file's old version was:
//
//	held     the record is kept as evs sent it, once an executed DROP later on the ref is proved to list the version,
//	         its lists exactly the history held. It counts as dropped content the mirror lacks, so the ref is never
//	         reported mirrored (evs_mirror_coverage.go). A re-seed sends it as zeros again, with the DROP
//	         (evs_reseed_dropped.go)
//	missing  a zeroed entry no such DROP lists is evs's loss or its lie: the head is read again once, as the drop may
//	         stand past it, and then the record is named missing and not kept, the ref stays below its version, and the
//	         next sync asks again. A record held whole from before is never replaced by a zeroed one
//	objects  a push's new segments and slots that no version of it names are taken as its withheld versions' own, so
//	         the drop that explains those explains evs no longer serving them
//	drops    what a withheld version named is not known here. A drop applied beside one that no drop lists waits for
//	         nothing: it takes what evs answers is gone there, which no version evs has can name, and leaves what evs
//	         still serves. The mirror's own copies are held to that at every drop (evs_mirror_format2.go)
//
// On every leg but ios_extension. Not safe for concurrent use: a sync's or a check's own.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// A change of a held push whose entry version evs withheld.
type evsMirrorElided struct {
	refId     Id
	statement *EvsVerifiedStatement
	change    *EvsCheckedChange
}

// The changes of a version's checked payload whose entry versions evs withheld.
func evsMirrorElidedOf(refId Id, statement *EvsVerifiedStatement, checked *EvsCheckedPayload) []*evsMirrorElided {
	elided := []*evsMirrorElided{}
	for _, change := range checked.Changes {
		if change.Elided {
			elided = append(elided, &evsMirrorElided{refId: refId, statement: statement, change: change})
		}
	}
	return elided
}

// Whether the DROP committed on the same ref at dropVersion lists it.
func (self *evsMirrorElided) listedBy(lists *EvsDropLists, dropVersion uint64) bool {
	return lists.listsElided(self.statement.Statement, self.statement.Version, self.change, dropVersion)
}

// Its push's record as the mirror names one, part 0's, which stands for all of a push in parts. Empty for a push id
// that is none, which no verified statement has.
func (self *evsMirrorElided) name() string {
	pushId, err := IdFromBytes(self.statement.Statement.Push.GetPushId())
	if err != nil {
		return ""
	}
	name, _ := EvsMirrorRecordKey(pushId, 0).Name()
	return name
}

// Holds a version's withheld entries over to the walk's end.
func (self *evsMirrorRun) noteElided(refId Id, statement *EvsVerifiedStatement, checked *EvsCheckedPayload) {
	elided := evsMirrorElidedOf(refId, statement, checked)
	if len(elided) == 0 {
		return
	}
	if self.elided == nil {
		self.elided = map[Id][]*evsMirrorElided{}
	}
	self.elided[refId] = append(self.elided[refId], elided...)
}

// Names each slot the push introduced that no version it holds names as its withheld versions'.
func nameElidedSlots(names map[string]*evsMirrorNamed, statement *EvsVerifiedStatement, checked *EvsCheckedPayload) {
	paths := evsElidedPaths(statement.Statement, statement.Version, checked.Changes)
	if len(paths) == 0 {
		return
	}
	for _, object := range checked.NewObjects {
		if object.Kind == protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SLOT && names[string(object.Id)] == nil {
			names[string(object.Id)] = &evsMirrorNamed{paths: paths}
		}
	}
}

// At the walk's end: the withheld entries no executed DROP of the ref explains, each explained one's version noted as
// lacking its dropped content. A DROP is held on the ref the walk read, its window past by this device's clock with no
// cancel held, and explains a version once its lists are proved to be the history held before it.
func (self *evsMirrorRun) unexplainedElided(ctx context.Context, elided []*evsMirrorElided, walked []*EvsVerifiedStatement) ([]*evsMirrorElided, error) {
	now := self.mirror.client.clock.Now()
	left := elided
	for _, statement := range walked {
		if len(left) == 0 {
			break
		}
		drops := slices.DeleteFunc(slices.Clone(self.drops), func(drop *EvsMirrorDrop) bool {
			return drop.RefId != elided[0].refId || drop.Version != statement.Version || now.Before(evsTime(drop.NotBeforeMs))
		})
		if len(drops) == 0 {
			continue
		}
		lists, err := self.exactLists(ctx, elided[0].refId, statement)
		if err != nil {
			return nil, err
		}
		if lists == nil {
			continue
		}
		unlisted := []*evsMirrorElided{}
		for _, item := range left {
			if !item.listedBy(lists, statement.Version) {
				unlisted = append(unlisted, item)
				continue
			}
			self.result.DroppedMissingCount += 1
			self.noteDroppedLacking(&EvsMirrorMissing{Family: EvsMirrorRecords, Name: item.name(), RefId: item.refId, Version: item.statement.Version})
		}
		left = unlisted
	}
	return left, nil
}

// The lists of the held DROP at statement where they are exactly the history held before it, nil where they are not, or
// where a version before it is not held whole, which proves nothing.
func (self *evsMirrorRun) exactLists(ctx context.Context, refId Id, statement *EvsVerifiedStatement) (*EvsDropLists, error) {
	checked, err := self.heldCacheDropPayload(statement.Statement)
	if err != nil || checked == nil || checked.Drop == nil {
		return nil, err
	}
	exact, err := self.cacheDropExact(ctx, refId, statement, checked.Drop, self.mirror.client.newBlobBudget())
	if errors.Is(err, ErrEvsMirrorRecordInvalid) {
		return nil, nil
	}
	if err != nil || !exact {
		return nil, err
	}
	return NewEvsDropLists(statement.Statement.Push, checked.Drop.Body)
}

// Names an unexplained entry's record missing, and keeps none of the push's records that hold a zeroed entry, so the
// next sync asks evs for them again. The push's other parts stay.
func (self *evsMirrorRun) missElided(item *evsMirrorElided) error {
	statement := item.statement.Statement
	pushId, err := IdFromBytes(statement.Push.GetPushId())
	if err != nil {
		return fmt.Errorf("%w: a held statement's push id", ErrEvsMirrorRecordInvalid)
	}
	self.missing.add(&EvsMirrorMissing{Family: EvsMirrorRecords, Name: item.name(), RefId: item.refId, Version: item.statement.Version})
	if statement.Push.GetPartCount() == 0 {
		return self.mirror.store.Remove(EvsMirrorRecordKey(pushId, 0))
	}
	check := newEvsMirrorRecordCheck(statement, int(statement.Push.GetPartCount())+1, self.mirror.client.format2Reader() != nil)
	for part := uint32(1); part <= statement.Push.GetPartCount(); part += 1 {
		key := EvsMirrorRecordKey(pushId, part)
		recordBytes, err := self.heldBytes(key)
		if err != nil {
			return err
		}
		if recordBytes == nil {
			// taken out for another of the push's entries
			continue
		}
		record, _, err := check.parse(recordBytes)
		if err != nil {
			return err
		}
		_, partBytes, _, _, err := ParseEvsSealPartRecord(record)
		if err != nil {
			return err
		}
		checkedPart, err := evsCheckPartOf(statement, partBytes, check.format2, true)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(checkedPart.Changes, func(change *EvsCheckedChange) bool { return change.Elided }) {
			if err := self.mirror.store.Remove(key); err != nil {
				return err
			}
		}
	}
	return nil
}

// Whether every withheld version held, on any ref of the repo, is one the drop lists or one that another executed drop
// took. What any other one named is not known here.
func (self *evsMirrorRun) elidedExplained(drop *EvsMirrorDrop, lists *EvsDropLists, elided []*evsMirrorElided) (bool, error) {
	left := slices.DeleteFunc(slices.Clone(elided), func(item *evsMirrorElided) bool {
		return item.refId == drop.RefId && item.listedBy(lists, drop.Version)
	})
	for _, other := range self.drops {
		if len(left) == 0 {
			return true, nil
		}
		if other == drop || !other.Executed {
			continue
		}
		others, err := self.dropLists(other.RefId, func(held *EvsMirrorDrop) bool { return held == other })
		if err != nil {
			return false, err
		}
		for _, otherLists := range others {
			left = slices.DeleteFunc(left, func(item *evsMirrorElided) bool {
				return item.refId == other.RefId && item.listedBy(otherLists, other.Version)
			})
		}
	}
	return len(left) == 0, nil
}

// Leaves each object evs still serves out of what the drop takes of this device: a withheld version the drop does not
// list may name it. What evs answers missing no version of its can name, whatever that version is, so no proof about it
// is waited for.
func (self *SidecarExecutedDrop) keepServed() {
	live, served := self.Live, self.Served
	self.Live = func(ctx context.Context, object SidecarDropObject) (bool, error) {
		if served[string(object.Id)] {
			return true, nil
		}
		return live(ctx, object)
	}
}
