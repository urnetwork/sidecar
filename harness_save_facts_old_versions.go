//go:build !ios_extension && !sidecar_http

// What a browser asks the person's key for as they delete old versions, or stop such a deletion (harness_save_facts.go),
// from the core's own check and from the deletions that evs shows. A page that showed something else than it sends is found
// out there.
//
//	delete   the file or folder of the check, the place it is in, how many versions, what goes with them that only this
//	         device has, and when it runs and until when it can be stopped, or that it runs at once
//	stop     the first file that the deletion takes and how many more, the place, and when it was to run

package sidecar

import (
	"fmt"
	"math"
)

// A place of files as the lines have it, with the name that its people gave it, "" for none.
type oldVersionsNamedPlace struct {
	repoId Id
	name   string
}

// The lines of a deletion of what preview found, which a browser asks for one file or folder at a time. It runs at runsAtMs
// and can be stopped until stopUntilMs; both are 0 for one that runs at once.
func oldVersionsDeleteFacts(preview *EvsDropPreview, place *oldVersionsNamedPlace, runsAtMs int64, stopUntilMs int64) ([]*ApprovalLine, error) {
	versionCount := preview.OldVersionCount()
	if len(preview.NamedPaths) != 1 || versionCount == 0 || math.MaxInt64 < versionCount {
		return nil, fmt.Errorf("%w: a check of %d names and %d versions", ErrEvsDropConfirm, len(preview.NamedPaths), versionCount)
	}
	return harnessSaveFact(func(facts *harnessSaveFacts) {
		facts.part(HarnessSaveWordVersionsDeleted, "old versions of files are deleted")
		if preview.NamedFolder {
			facts.name(ApprovalLineFolder, preview.NamedPaths[0])
		} else {
			facts.name(ApprovalLineFile, preview.NamedPaths[0])
		}
		facts.oldVersionsPlace(place)
		facts.number(HarnessSaveFactOldVersions, HarnessSaveFactOldVersions, int64(versionCount))
		if 0 < preview.UnsentCount {
			facts.number(HarnessSaveFactUnsent, HarnessSaveFactUnsent, int64(preview.UnsentCount))
		}
		if runsAtMs == 0 {
			facts.word(ApprovalLineRunsAt, ApprovalLineRunsAt, HarnessSaveWordAtOnce, "at once, and it can't be stopped")
			return
		}
		facts.time(ApprovalLineRunsAt, runsAtMs).time(HarnessSaveFactStopUntil, stopUntilMs)
	}), nil
}

// The lines of a stop of drop. Files that this device can't name are said to be unread, and not left out.
func oldVersionsStopFacts(drop *OldVersionsDrop, place *oldVersionsNamedPlace) []*ApprovalLine {
	return harnessSaveFact(func(facts *harnessSaveFacts) {
		facts.part(HarnessSaveWordDeletionStopped, "a deletion of old versions is stopped")
		if len(drop.Paths) == 0 {
			facts.unread(ApprovalLineFile)
		} else {
			facts.name(ApprovalLineFile, drop.Paths[0])
		}
		if 1 < len(drop.Paths) {
			facts.number(HarnessSaveFactMoreFiles, HarnessSaveFactMoreFiles, int64(len(drop.Paths)-1))
		}
		facts.oldVersionsPlace(place)
		facts.time(ApprovalLineRunsAt, drop.RunsAtMs)
	})
}

// Adds a place by its name, or by the beginning of its id where nobody named it, as the page shows it.
func (self *harnessSaveFacts) oldVersionsPlace(place *oldVersionsNamedPlace) {
	if place.name != "" {
		self.name(HarnessSaveFactPlace, place.name)
		return
	}
	self.add(HarnessSaveFactPlace, HarnessSaveFactPlace, &ApprovalNoteValue{Id: HarnessSaveFactPlace, Kind: ApprovalValueCode, Text: place.repoId.String()[:8]})
}

// Adds a time.
func (self *harnessSaveFacts) time(id string, millis int64) *harnessSaveFacts {
	self.add(id, id, &ApprovalNoteValue{Id: id, Kind: ApprovalValueTime, Number: millis})
	return self
}
