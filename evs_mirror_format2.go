//go:build !ios_extension

// A full mirror in format 2 (§11.13's contents row; R-EVS-17, D-EVS-17, D-EVS-37, FI-5, FI-16, FS-70, FS-96;
// EVS2-M10-13): what a mirror keeps of a versionless path and of a version a drop took. A mirror of a format-2 repo
// syncs only on a client whose format-2 reader is installed; one of format 1 alone refuses it, as before.
//
//	newest   for a versionless path the mirror keeps only its newest version's content: when it holds a push whose
//	         version replaces a versionless one, the replaced version's unstaged kind-5 segments that no version of the
//	         push names go from the mirror, read from the replaced version's own entry in the record the mirror holds
//	         of its push, never from evs's purge list. Staged content rides inside its push's record, which the mirror
//	         keeps whole; a replaced version whose push the mirror holds in parts keeps its segments (not built)
//	staged   a record evs evacuated, or took by a re-seed or a store's move, carries no staged bytes: evs keeps each
//	         staged segment at seg/, and the mirror reads and holds it there as any kind-5 upload. A push in parts'
//	         staged segments go from its parts' records to the mirror's seg/ as the records come in, since no reader
//	         holds a push's parts together (owner decision 815)
//	drops    a DROP the mirror holds is kept pending in its state, a cancel it holds removing it. It takes nothing until
//	         all of this holds, and waits for a later sync otherwise:
//	           - its window passed by this device's clock, and evs reports it done, which nothing undoes. Until then
//	             evs may refuse or cancel it, in any phase, and a push that crossed it may still land and name what it
//	             lists: evs's job ends a drop only past its horizon, some 25 h behind its clock, by which each such push
//	             committed or is dead. So one made to start now leaves a device a day or more after it was signed, and
//	             one evs only observed, format2.drop not on, takes nothing here either. A drop evs lists no more is done
//	             (its table keeps one 30 d after it ends, and one cancelled or refused for good), which is taken
//	             DropUnlistedAge after its window by evs's clock, never this device's, and only once evs answers that
//	             what the drop would take here is gone there (goneAtEvs): a drop whose entry was lost, evs stopped
//	             between its commit and the table, never ran, and evs serves all of it still
//	           - evs said so before the sync listed the heads, at the same store, so what crossed the drop is among
//	             them: the list is read from the store itself, past evs's head cache. A drop the sync first meets waits
//	             for the next, unless evs was asked for another
//	           - its statement verifies, its signer is shown to be one who may drop (evsDropSignerProved), as the mirror
//	             took it or now, and its lists are exactly the history the mirror replayed (cacheDropExact); one that
//	             fails is history_drop invalid and never applies
//	           - the mirror holds every version of every ref whole, up to the heads the sync listed: one it lacks may
//	             name what the drop lists. The list must be whole by evs's own word (`all`). A ref it leaves out that
//	             the mirror holds or this device has pinned still counts, held as far as either knows it. Where evs lost
//	             such a ref, or leaves it out for good, the drop waits for good, which `ur status` says
//	         Then the executed drop is built by Covers over every version the mirror holds of every ref
//	         (EvsExecutedDropOf), so what a live version names stays, and handed to the client's drop applier,
//	         Sidecar.ApplyExecutedDrop, which takes the listed versions' copies this device keeps elsewhere. With no
//	         applier set, or where it fails, the drop stays pending and the sync goes on
//
//	taken    the mirror's own copies go too: the segments and slots no other version names, and the content of a small
//	         file inside its push's record (evs_mirror_drop_records.go). A full mirror sends evs its history back after a
//	         site loss all the same: it sends the version without what the DROP took and names the DROP, which evs holds
//	         it to (evs_reseed_dropped.go, evsservice/reseed_absent.go). A segment a queued write holds keeps the drop
//	         waiting until the write has gone. The drop then stays in the state, marked Executed, as what explains the
//	         content the mirror lacks. evs is asked of it no more
//
// What cannot be known here: a ref this device has never seen, that evs leaves out of a list it calls whole. So the
// mirror takes nothing that evs still serves (SidecarExecutedDrop.Served): evs's own job, which sees every ref, left it
// for one. The device's other copies are read again from evs where one was taken by mistake.
//
//	missing  a segment evs does not serve is judged at the walk's end, once the mirror holds what follows its version
//	         (FS-70's syncing mirror): complete with no content when kind-5 locators alone name it and a later version
//	         whose records the walk holds writes or removes each path naming it, or removes a directory above it with
//	         or without listing it (evs_path_changes.go), the replaced version reading
//	         `collected`, or when a held DROP whose window passed with no cancel held lists each version naming it. Where
//	         the push's record says that it came back to evs without the segment after a site loss
//	         (evs_reseed_absent.go), the version is held all the same, and the segment is named with what else the
//	         versions held lack (evs_mirror_cited.go), which is asked for again as any is. Else it is named missing, the ref left below its
//	         version. Where one is still unjudged and kind 5 alone names
//	         it, the ref's head is read again once a sync, the replacement having perhaps committed past the head the
//	         sync listed, and the walk runs on to it: nothing alarms for a purge that lands during a sync
//	         A slot evs does not serve is judged alike, over every version of the walk that names it: a versionless
//	         path's one key is named by version after version, and evs's purge deletes its slot once the last of them is
//	         replaced (§11.7's keys row). So it is complete with none when only versionless versions that cite no
//	         versioned content name it (EvsCitesVersionedContent) and the last one's path was written or removed since,
//	         or when a held DROP lists each version naming it, as a drop's job deletes its versions' slots
//	withheld an entry version evs zeroed for a drop, whose content it held, is judged there too: evs_mirror_elided.go
//
// Coverage counts what the mirror's state names (evs_mirror_coverage.go), so a replaced version counts complete with
// no content, and a drop's listed content stays required until the drop's window passes; a pending drop's listed
// content that evs no longer serves is named missing. Past the window the ref goes on without it, and does not count as
// mirrored, since the mirror holds less than its versions named.
//
// On every leg but ios_extension.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A DROP the mirror holds whose window has not passed, or whose apply has not run.
type EvsMirrorDrop struct {
	RefId       Id     `json:"ref_id"`
	Version     uint64 `json:"version"`
	DropId      Id     `json:"drop_id"`
	NotBeforeMs int64  `json:"not_before_ms"`
	// Its signer's right to drop was shown as the mirror took it, which a later state may no longer show.
	SignerProved bool `json:"signer_proved,omitempty"`
	// evs ended it and it was proved here, for good: this device's copies of what it lists were taken, the mirror's own
	// among them.
	Executed bool `json:"executed,omitempty"`
}

// After a version is held whole: the newest-version rule over its changes, and its DROP noted. See the file header.
func (self *evsMirrorRun) holdFormat2(ctx context.Context, head *EvsVerifiedHead, statement *EvsVerifiedStatement, checked *EvsCheckedPayload) error {
	if self.mirror.client.format2Reader() == nil {
		return nil
	}
	push := statement.Statement.Push
	if push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_DROP) != 0 && checked.Drop != nil {
		history := checked.Drop.History
		switch history.GetAction() {
		case evsDropActionDrop:
			dropId, err := IdFromBytes(history.GetDropId())
			if err != nil {
				return fmt.Errorf("%w: a drop id", ErrEvsMirrorRecordInvalid)
			}
			signerErr := evsDropSignerProved(self.mirror.client.verifier, statement.Statement, self.mirror.repoId)
			if errors.Is(signerErr, ErrEvsStatementRefused) {
				self.dropInvalid(head.RefId, dropId, statement.Statement)
				break
			}
			// a version walked again, below a hole an earlier sync left, holds its DROP once
			held := slices.ContainsFunc(self.drops, func(drop *EvsMirrorDrop) bool {
				return drop.RefId == head.RefId && drop.Version == statement.Version && drop.DropId == dropId
			})
			if !held {
				self.drops = append(self.drops, &EvsMirrorDrop{
					RefId: head.RefId, Version: statement.Version, DropId: dropId, NotBeforeMs: history.GetNotBeforeMs(),
					SignerProved: signerErr == nil,
				})
			}
		case evsDropActionCancel:
			if err := evsDropSignedBy(self.mirror.client.verifier, statement.Statement, self.mirror.repoId, true); errors.Is(err, ErrEvsStatementRefused) {
				// one its signer might not sign cancels nothing
				break
			}
			kept := self.drops[:0]
			for _, drop := range self.drops {
				if drop.RefId != head.RefId || drop.Version != history.GetCancelsVersion() || !bytes.Equal(drop.DropId.Bytes(), history.GetCancelsDropId()) {
					kept = append(kept, drop)
				}
			}
			self.drops = kept
		}
	}
	named := map[string]bool{}
	for _, change := range checked.Changes {
		if !change.WritesEntry() {
			continue
		}
		if change.Elided {
			// what it names is not known, so nothing the push replaced goes
			return nil
		}
		entry := &protocol.EvsEntryVersion{}
		if proto.Unmarshal(change.EntryVersion, entry) != nil {
			continue
		}
		for _, locator := range entry.GetChain() {
			named[string(locator.GetId())] = true
		}
	}
	for _, change := range checked.Changes {
		if !change.WritesEntry() {
			continue
		}
		entry := &protocol.EvsEntryVersion{}
		if proto.Unmarshal(change.EntryVersion, entry) != nil || len(entry.GetPrevPushId()) == 0 {
			continue
		}
		replaced, err := self.heldEntry(ctx, head.RefId, entry.GetPrevPushId(), entry.GetPrevCommitVersion(), change.TokenPath)
		if err != nil || replaced == nil || replaced.GetVersioning() == uint32(protocol.EvsVersioning_EVS_VERSIONING_KEPT) {
			continue
		}
		for _, segmentId := range EvsMirrorReplacedSegmentIds(replaced, named) {
			// a version walked again after a reread finds its replaced copies gone already, and counts nothing
			held, err := self.mirror.store.Has(EvsMirrorSegmentKey(segmentId))
			if err != nil {
				return err
			}
			if !held {
				continue
			}
			if err := self.mirror.store.Remove(EvsMirrorSegmentKey(segmentId)); err != nil {
				return err
			}
			self.result.CollectedCount += 1
		}
	}
	return nil
}

// The kind-5 segments of a replaced versionless version that no version of the replacing push names: what the mirror
// drops of it (the file header's newest row), a staged one too, which it holds only where it lay apart from its record.
func EvsMirrorReplacedSegmentIds(replaced *protocol.EvsEntryVersion, named map[string]bool) [][]byte {
	ids := [][]byte{}
	for _, locator := range replaced.GetChain() {
		if locator.GetKind() != uint32(protocol.EvsLocatorKind_EVS_LOCATOR_VERSIONLESS_SEGMENT) ||
			len(locator.GetId()) == 0 || named[string(locator.GetId())] {
			continue
		}
		ids = append(ids, locator.GetId())
	}
	return ids
}

// Puts what part, 1 or later, of a push in parts stages into the mirror's seg/, from the part's record as the mirror
// holds it: one part's record is held at a time. A segment that is none of stagedSizes', the push's staged items' ids
// and lengths, is a record this mirror does not take.
func (self *evsMirrorRun) holdPartStaged(stagedSizes map[string]uint64, pushId Id, part uint32) error {
	record, err := self.heldBytes(EvsMirrorRecordKey(pushId, part))
	if err != nil {
		return err
	}
	_, tail, err := ParseEvsBatchRecordFormat2(record)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrEvsMirrorRecordInvalid, err)
	}
	if tail == nil {
		return nil
	}
	segments, err := tail.StagedSegments()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrEvsMirrorRecordInvalid, err)
	}
	for _, segment := range segments {
		staged, err := EvsStagedSegmentOf(segment, self.mirror.repoId, pushId)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrEvsMirrorRecordInvalid, err)
		}
		if size, ok := stagedSizes[string(staged.Id[:])]; !ok || size != uint64(len(segment)) {
			return fmt.Errorf("%w: part %d stages a segment its push does not name", ErrEvsMirrorRecordInvalid, part)
		}
		if err := self.mirror.store.Put(EvsMirrorSegmentKey(staged.Id[:]), bytes.NewReader(segment)); err != nil {
			return err
		}
		self.result.ObjectCount += 1
	}
	return nil
}

// The entry the held one-part push pushId, committed at version, wrote at tokenPath, from the records the mirror holds;
// nil where it holds none of them, or the push went in parts.
func (self *evsMirrorRun) heldEntry(ctx context.Context, refId Id, pushIdBytes []byte, version uint64, tokenPath EvsTokenPath) (*protocol.EvsEntryVersion, error) {
	pushId, err := IdFromBytes(pushIdBytes)
	if err != nil {
		return nil, nil
	}
	statementBytes, err := self.heldBytes(EvsMirrorStatementKey(refId, version))
	if err != nil || statementBytes == nil {
		return nil, err
	}
	statement, err := ParseEvsStatementFormat2(statementBytes)
	if err != nil || !bytes.Equal(statement.Push.GetPushId(), pushId.Bytes()) || statement.Push.GetPartCount() != 0 {
		return nil, nil
	}
	record, err := self.heldBytes(EvsMirrorRecordKey(pushId, 0))
	if err != nil || record == nil {
		return nil, err
	}
	checked, err := evsMirrorCheckRecordsOf(statement, [][]byte{record}, true)
	if err != nil {
		return nil, nil
	}
	for _, change := range checked.Changes {
		if change.TokenPath.Equal(tokenPath) && change.WritesEntry() {
			entry := &protocol.EvsEntryVersion{}
			if proto.Unmarshal(change.EntryVersion, entry) == nil {
				return entry, nil
			}
		}
	}
	return nil, nil
}

// Before a sync lists the heads: evs's word on the repo's drops, or nil where the window of none held passed by this
// device's clock, or evs gave none, which leaves each waiting and the sync whole.
func (self *EvsMirror) askDrops(ctx context.Context, drops []*EvsMirrorDrop) (*evsDropTable, error) {
	now := self.client.clock.Now()
	if !slices.ContainsFunc(drops, func(drop *EvsMirrorDrop) bool {
		return !drop.Executed && !now.Before(evsTime(drop.NotBeforeMs))
	}) {
		return nil, nil
	}
	table, err := self.client.Repo(self.repoId).dropTable(ctx)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		self.client.log.Warningf("[evs]the drops of repo %s wait: evs's list: %s", self.repoId, err)
		return nil, nil
	}
	return table, nil
}

// At a sync's end: each pending drop evs reported done applied over what the mirror holds, the rest kept pending. One
// that waits or fails leaves the sync whole and is tried again at the next.
func (self *evsMirrorRun) applyDrops(ctx context.Context, refStates []*EvsMirrorRefState) error {
	if self.dropTable == nil {
		return nil
	}
	client := self.mirror.client
	refStates, err := self.withUnlistedRefs(refStates)
	if err != nil {
		return err
	}
	now := client.clock.Now()
	pending := []*EvsMirrorDrop{}
	for _, drop := range self.drops {
		if drop.Executed {
			pending = append(pending, drop)
			continue
		}
		report := drop.reported(self.dropTable, self.mirror.settings.DropUnlistedAge)
		if report == evsDropReportVoid {
			continue
		}
		if report == evsDropReportWaits || now.Before(evsTime(drop.NotBeforeMs)) {
			pending = append(pending, drop)
			continue
		}
		err := self.applyDrop(ctx, drop, refStates, report)
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case errors.Is(err, ErrEvsDropInvalid):
			client.log.Warningf("[evs]drop %s of repo %s takes nothing: %s", drop.DropId, self.mirror.repoId, err)
		case err != nil:
			client.log.Warningf("[evs]drop %s of repo %s waits: %s", drop.DropId, self.mirror.repoId, err)
			pending = append(pending, drop)
		default:
			self.result.DropCount += 1
			drop.Executed = true
			pending = append(pending, drop)
		}
	}
	self.drops = pending
	return nil
}

// The refs a drop is judged beside: the sync's, and each one evs did not list that the mirror holds or this device has
// pinned, at the newest version either knows. Notes those of the latter that the mirror lacks versions of.
func (self *evsMirrorRun) withUnlistedRefs(refStates []*EvsMirrorRefState) ([]*EvsMirrorRefState, error) {
	refs, err := self.mirror.store.Refs()
	if err != nil {
		return nil, err
	}
	versions, heldVersions := map[Id]uint64{}, map[Id]uint64{}
	for refId, pin := range self.asks.refIdPins {
		versions[refId] = pin.Version
	}
	for _, ref := range refs {
		versions[ref.RefId], heldVersions[ref.RefId] = max(versions[ref.RefId], ref.Version), ref.Version
	}
	for _, refState := range refStates {
		delete(versions, refState.RefId)
	}
	all := slices.Clone(refStates)
	self.unlistedRefIds = nil
	for _, refId := range slices.SortedFunc(maps.Keys(versions), func(a Id, b Id) int { return a.Cmp(b) }) {
		all = append(all, &EvsMirrorRefState{RefId: refId, HeadVersion: versions[refId]})
		if heldVersions[refId] < versions[refId] {
			self.unlistedRefIds = append(self.unlistedRefIds, refId)
		}
	}
	return all, nil
}

// What evs's table says of a drop a mirror holds.
type evsDropReport int

const (
	// Its job has not ended it, or evs says nothing this build can go by.
	evsDropReportWaits evsDropReport = iota
	evsDropReportDone
	// Listed no more, long after its window by evs's clock.
	evsDropReportUnlisted
	// Cancelled or refused, for good.
	evsDropReportVoid
)

// What table says of the drop. One that it lists as done on another ref or at another version waits, and so does one it
// does not list until unlistedAge after the drop's not_before, by evs's clock.
func (self *EvsMirrorDrop) reported(table *evsDropTable, unlistedAge time.Duration) evsDropReport {
	for _, status := range table.statuses {
		if !bytes.Equal(status.GetDropId(), self.DropId.Bytes()) {
			continue
		}
		switch status.GetState() {
		case protocol.EvsDropState_EVS_DROP_DONE:
			if bytes.Equal(status.GetRefId(), self.RefId.Bytes()) && status.GetVersion() == self.Version {
				return evsDropReportDone
			}
		case protocol.EvsDropState_EVS_DROP_CANCELLED, protocol.EvsDropState_EVS_DROP_REFUSED:
			return evsDropReportVoid
		}
		return evsDropReportWaits
	}
	if table.at.IsZero() || table.at.Before(evsTime(self.NotBeforeMs).Add(unlistedAge)) {
		return evsDropReportWaits
	}
	return evsDropReportUnlisted
}

// Raises history_drop invalid for a DROP that fails this device's checks, naming its signer.
func (self *evsMirrorRun) dropInvalid(refId Id, dropId Id, statement *EvsStatement) {
	signerId, err := IdFromBytes(statement.Push.GetSignerSidecarId())
	if err != nil {
		return
	}
	self.mirror.client.raiseHistoryDropOnce(&SidecarHistoryDrop{
		RepoId: self.mirror.repoId, RefId: refId, DropId: dropId, State: SidecarDropInvalid, SignerSidecarId: &signerId,
	})
}

// One done drop applied: see the file header's drops row. An error leaves it waiting, or, ErrEvsDropInvalid, says it
// never applies.
func (self *evsMirrorRun) applyDrop(ctx context.Context, drop *EvsMirrorDrop, refStates []*EvsMirrorRefState, report evsDropReport) error {
	client := self.mirror.client
	held := []*EvsDropHeldVersion{}
	elided := []*evsMirrorElided{}
	inline := []*evsMirrorInlineEntry{}
	// where each held version lies, in held's order
	heldAt := []evsMirrorHeldAt{}
	var walked *EvsVerifiedStatement
	var checkedDrop *EvsCheckedDrop
	for _, refState := range refStates {
		ref, ok, err := self.mirror.store.Ref(refState.RefId)
		if err != nil {
			return err
		}
		if refState.Lower || (refState.HeadVersion != 0 && (!ok || ref.Version < refState.HeadVersion)) {
			return fmt.Errorf("%w: ref %s is held only in part", ErrEvsDropUnproved, refState.RefId)
		}
		if !ok {
			continue
		}
		chain := EvsChainStart(self.mirror.repoId, refState.RefId)
		for version := uint64(1); version <= ref.Version; version += 1 {
			if err := ctx.Err(); err != nil {
				return err
			}
			statementBytes, err := self.heldBytes(EvsMirrorStatementKey(refState.RefId, version))
			if err != nil {
				return err
			}
			if statementBytes == nil {
				return fmt.Errorf("%w: version %d of ref %s has no statement here", ErrEvsDropUnproved, version, refState.RefId)
			}
			statement, err := ParseEvsStatementFormat2(statementBytes)
			if err != nil {
				return err
			}
			pushId, err := IdFromBytes(statement.Push.GetPushId())
			if err != nil {
				return err
			}
			chain = EvsChainNext(chain, pushId, statement.Sha256)
			checked, whole, err := self.checkHeldRecords(statement, pushId)
			if err != nil {
				return err
			}
			if !whole {
				return fmt.Errorf("%w: version %d of ref %s has no record here", ErrEvsDropUnproved, version, refState.RefId)
			}
			verified := &EvsVerifiedStatement{Version: version, Chain: chain, Statement: statement}
			if refState.RefId == drop.RefId && version == drop.Version && checked.Drop != nil {
				walked, checkedDrop = verified, checked.Drop
			}
			elided = append(elided, evsMirrorElidedOf(refState.RefId, verified, checked)...)
			writes := 0
			for _, change := range checked.Changes {
				if !change.WritesEntry() {
					continue
				}
				index := writes
				writes += 1
				entry := &protocol.EvsEntryVersion{}
				if err := proto.Unmarshal(change.EntryVersion, entry); err != nil {
					return fmt.Errorf("%w: an entry that does not parse", ErrEvsMirrorRecordInvalid)
				}
				pathVersion := entry.GetVersion()
				if change.Elided {
					// it names nothing here, so what it names is neither taken nor kept by it
					pathVersion = evsElidedVersion(statement, change)
				} else if refState.RefId == drop.RefId && version < drop.Version && evsEntryHoldsInline(entry) {
					inline = append(inline, &evsMirrorInlineEntry{
						statement: statement, index: index, epoch: max(1, statement.Push.GetPathEpoch()), tokenPath: change.TokenPath, pathVersion: pathVersion,
					})
				}
				held = append(held, &EvsDropHeldVersion{
					RefId: refState.RefId, Epoch: max(1, statement.Push.GetPathEpoch()), TokenPath: change.TokenPath,
					Version: pathVersion, Entry: entry,
				})
				heldAt = append(heldAt, evsMirrorHeldAt{version: version, pushId: pushId, withheld: change.Elided})
			}
		}
		if chain != ref.Chain {
			return fmt.Errorf("%w: ref %s does not chain to its head here", ErrEvsDropUnproved, refState.RefId)
		}
	}
	if walked == nil {
		return fmt.Errorf("%w: the DROP's own version is not held", ErrEvsDropUnproved)
	}
	if err := self.checkDrop(ctx, drop, walked, checkedDrop); err != nil {
		if errors.Is(err, ErrEvsDropInvalid) {
			self.dropInvalid(drop.RefId, drop.DropId, walked.Statement)
		}
		return err
	}
	lists, err := NewEvsDropLists(walked.Statement.Push, checkedDrop.Body)
	if err != nil {
		return err
	}
	executed, err := EvsExecutedDropOf(self.mirror.repoId, drop.RefId, walked.Statement, checkedDrop.Body, held, self.mirror.store)
	if err != nil {
		return err
	}
	if report == evsDropReportUnlisted {
		gone, err := self.goneAtEvs(ctx, executed)
		if err != nil {
			return err
		}
		if !gone {
			return fmt.Errorf("%w: evs lists it no more and still serves what it lists", ErrEvsDropUnproved)
		}
	}
	// what evs still serves matters to the mirror's own copies alone, unless a withheld version may name it: a mirror that
	// lacks what the drop took asks evs for none of it again
	explained, explainErr := self.elidedExplained(drop, lists, elided)
	if executed.Served, err = self.servedAtEvs(ctx, executed, explainErr == nil && explained, 0); err != nil {
		return err
	}
	if 0 < len(executed.Served) {
		client.log.Infof("[evs]drop %s of repo %s leaves %d objects evs still serves", drop.DropId, self.mirror.repoId, len(executed.Served))
		if explainErr != nil {
			return explainErr
		}
		if !explained {
			executed.keepServed()
		}
	}
	if err := client.ApplyExecutedDrop(ctx, executed); err != nil {
		return err
	}
	if err := self.zeroDropped(ctx, lists, inline); err != nil {
		return err
	}
	return self.noteDropTaken(drop, lists, held, heldAt)
}

// Where a held version lies: the ref version that wrote it, its push, and whether its entry version is zeros here.
type evsMirrorHeldAt struct {
	version  uint64
	pushId   Id
	withheld bool
}

// Notes the drop's lowest version whose content the mirror has no more, as a sync notes one that evs did not serve.
func (self *evsMirrorRun) noteDropTaken(drop *EvsMirrorDrop, lists *EvsDropLists, held []*EvsDropHeldVersion, heldAt []evsMirrorHeldAt) error {
	for i, version := range held {
		if version.RefId != drop.RefId || drop.Version <= heldAt[i].version {
			continue
		}
		if _, listed := lists.Lists(version.Epoch, version.TokenPath, version.Version, false); !listed {
			continue
		}
		lacking := &EvsMirrorMissing{RefId: drop.RefId, Version: heldAt[i].version}
		if heldAt[i].withheld || evsEntryHoldsInline(version.Entry) {
			lacking.Family = EvsMirrorRecords
			lacking.Name, _ = EvsMirrorRecordKey(heldAt[i].pushId, 0).Name()
			self.noteDroppedLacking(lacking)
			return nil
		}
		for _, locator := range version.Entry.GetChain() {
			if locator.GetKind() != uint32(protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT) {
				continue
			}
			key := EvsMirrorSegmentKey(locator.GetId())
			has, err := self.mirror.store.Has(key)
			if err != nil {
				return err
			}
			if !has {
				lacking.Family = EvsMirrorSegments
				lacking.Name, _ = key.Name()
				self.noteDroppedLacking(lacking)
				return nil
			}
		}
	}
	return nil
}

// Whether evs answers that what the drop would take here is gone there, asked in one read of at most as much as one may
// name. Nothing to ask of is gone too: such a drop takes nothing. What a hold keeps reads as gone, as its drop reads done.
func (self *evsMirrorRun) goneAtEvs(ctx context.Context, drop *SidecarExecutedDrop) (bool, error) {
	served, err := self.servedAtEvs(ctx, drop, false, 1)
	return len(served) == 0, err
}

// Which of the segments and slots the drop would take here evs does not answer missing, by id: asked of those alone that
// the mirror holds where heldAlone is set, and of all of them where roundLimit is 0, else of as many as that many reads
// may name.
func (self *evsMirrorRun) servedAtEvs(ctx context.Context, drop *SidecarExecutedDrop, heldAlone bool, roundLimit int) (map[string]bool, error) {
	ref, _, err := self.mirror.store.Ref(drop.RefId)
	if err != nil {
		return nil, err
	}
	segmentIds, slotIds := [][]byte{}, [][]byte{}
	asked := map[string]bool{}
	// adds an object listed versions alone name, once
	add := func(ids *[][]byte, kind SidecarDropObjectKind, key EvsMirrorKey, id []byte) error {
		if asked[string(id)] {
			return nil
		}
		if heldAlone {
			if held, err := self.mirror.store.Has(key); err != nil || !held {
				return err
			}
		}
		live, err := drop.Live(ctx, SidecarDropObject{Kind: kind, Id: id})
		if err != nil || live {
			return err
		}
		asked[string(id)] = true
		*ids = append(*ids, id)
		return nil
	}
	for _, version := range drop.Versions {
		for _, segmentId := range version.SegmentIds {
			if err := add(&segmentIds, SidecarDropSegment, EvsMirrorSegmentKey(segmentId), segmentId); err != nil {
				return nil, err
			}
		}
		for _, slotId := range version.SlotIds {
			if err := add(&slotIds, SidecarDropSlot, EvsMirrorSlotKey(slotId.Bytes()), slotId.Bytes()); err != nil {
				return nil, err
			}
		}
	}
	settings := self.mirror.settings
	served := map[string]bool{}
	for round := 0; 0 < len(segmentIds)+len(slotIds) && (roundLimit == 0 || round < roundLimit); round += 1 {
		roundSegmentIds := segmentIds[:min(len(segmentIds), settings.ReadRangeCount)]
		roundSlotIds := slotIds[:min(len(slotIds), settings.ReadObjectCount)]
		segmentIds, slotIds = segmentIds[len(roundSegmentIds):], slotIds[len(roundSlotIds):]
		request := &protocol.EvsReadRequest{RefId: drop.RefId.Bytes(), PinVersion: ref.Version, SlotIds: roundSlotIds}
		for _, segmentId := range roundSegmentIds {
			request.Ranges = append(request.Ranges, &protocol.EvsReadRange{SegmentId: segmentId, Length: EvsSegmentHeaderByteCount})
		}
		if err := func() error {
			_, objects, err := self.mirror.client.postRead(ctx, self.mirror.repoId, request)
			if err != nil {
				return err
			}
			defer objects.close()
			for _, id := range slices.Concat(roundSegmentIds, roundSlotIds) {
				if !objects.missing[hex.EncodeToString(id)] {
					served[string(id)] = true
				}
			}
			return nil
		}(); err != nil {
			return nil, err
		}
	}
	return served, nil
}

// Whether the held DROP may take anything: its signature, its signer at its own pin, and its lists against the history
// the mirror replayed. ErrEvsDropInvalid for one that may not, ever, and ErrEvsDropUnproved for one not shown to.
func (self *evsMirrorRun) checkDrop(ctx context.Context, drop *EvsMirrorDrop, walked *EvsVerifiedStatement, checkedDrop *EvsCheckedDrop) error {
	verifier := self.mirror.client.verifier
	statement, err := verifier.verifyAlone(ctx, walked.Statement.Bytes, self.mirror.repoId, drop.RefId, walked.Version)
	if err != nil {
		return err
	}
	err = evsDropSignerProved(verifier, statement, self.mirror.repoId)
	switch {
	case errors.Is(err, ErrEvsStatementRefused):
		return fmt.Errorf("%w: its signer: %w", ErrEvsDropInvalid, err)
	case err != nil && !(drop.SignerProved && errors.Is(err, ErrEvsDropUnproved)):
		return err
	}
	exact, err := self.cacheDropExact(ctx, drop.RefId, walked, checkedDrop, self.mirror.client.newBlobBudget())
	if err != nil {
		return err
	}
	if !exact {
		return fmt.Errorf("%w: its lists are not its history", ErrEvsDropInvalid)
	}
	return nil
}

// The records a format-2 mirror holds of a push, read a record at a time in part order through the checks
// (evsMirrorRecordCheck; owner decision 815), up to the first it lacks: false when it lacks one, else the push's
// payload or what the checks refuse.
func (self *evsMirrorRun) checkHeldRecords(statement *EvsStatement, pushId Id) (*EvsCheckedPayload, bool, error) {
	check, whole, err := self.heldRecordCheck(statement, pushId)
	if err != nil || !whole {
		return nil, whole, err
	}
	checked, err := check.finish()
	return checked, true, err
}

// The checks over the records the mirror holds of a push, in the format its client reads, read a record at a time up to the first it lacks:
// false when it lacks one. A record that does not read is the error.
func (self *evsMirrorRun) heldRecordCheck(statement *EvsStatement, pushId Id) (*evsMirrorRecordCheck, bool, error) {
	check := newEvsMirrorRecordCheck(statement, int(statement.Push.GetPartCount())+1, self.mirror.client.format2Reader() != nil)
	// a record stays held only where each entry version of zeros in it was held to a DROP (evs_mirror_elided.go)
	check.elided = true
	for part := uint32(0); part <= statement.Push.GetPartCount(); part += 1 {
		record, err := self.heldBytes(EvsMirrorRecordKey(pushId, part))
		if err != nil {
			return nil, false, err
		}
		if record == nil {
			return nil, false, nil
		}
		check.add(record)
	}
	return check, true, nil
}

// A segment or slot of a version the walk holds the records of: the paths whose versions name it, and whether evs lets
// go of it once those versions are replaced: kind-5 locators alone name the segment, or only versionless versions that
// cite no versioned content (EvsCitesVersionedContent) name the slot.
type evsMirrorNamed struct {
	isVersionless bool
	paths         []*evsMirrorNamedPath
}

// One version naming a segment or a slot: its path in its statement's epoch, its path version, and its statement's own
// version.
type evsMirrorNamedPath struct {
	epoch            uint64
	tokenPath        EvsTokenPath
	version          uint64
	statementVersion uint64
}

// Adds what a later version names of the same slot. A versionless version takes the place of the one before it on its
// path, which it replaced.
func (self *evsMirrorNamed) addLater(later *evsMirrorNamed) {
	self.isVersionless = self.isVersionless && later.isVersionless
	for _, path := range later.paths {
		i := slices.IndexFunc(self.paths, func(held *evsMirrorNamedPath) bool {
			return held.epoch == path.epoch && held.tokenPath.Equal(path.tokenPath)
		})
		if self.isVersionless && 0 <= i {
			self.paths[i] = path
			continue
		}
		self.paths = append(self.paths, path)
	}
}

// A segment or slot evs did not serve, judged at the walk's end. version is the one that introduced it.
type evsMirrorPending struct {
	version uint64
	named   *evsMirrorNamed
	missing *EvsMirrorMissing
}

// Notes, for a format-2 reader, the token paths a version whose records the walk holds writes or removes.
func (self *evsMirrorRun) noteChanges(refId Id, version uint64, checked *EvsCheckedPayload) {
	if self.mirror.client.format2Reader() == nil || checked == nil {
		return
	}
	if self.changes == nil {
		self.changes = map[Id]*evsPathChanges{}
	}
	if self.changes[refId] == nil {
		self.changes[refId] = newEvsPathChanges()
	}
	self.changes[refId].note(version, checked.Changes)
}

// For a format-2 reader, by segment id: the versions of the push naming each segment. nil for format 1 alone.
func (self *evsMirrorRun) segmentNames(statement *EvsVerifiedStatement, checked *EvsCheckedPayload) map[string]*evsMirrorNamed {
	if self.mirror.client.format2Reader() == nil || checked == nil {
		return nil
	}
	return evsMirrorSegmentNames(statement, checked)
}

// By segment id, the versions of the push naming each segment.
func evsMirrorSegmentNames(statement *EvsVerifiedStatement, checked *EvsCheckedPayload) map[string]*evsMirrorNamed {
	epoch := max(1, statement.Statement.Push.GetPathEpoch())
	names := map[string]*evsMirrorNamed{}
	for _, change := range checked.Changes {
		if !change.WritesEntry() {
			continue
		}
		entry := &protocol.EvsEntryVersion{}
		if proto.Unmarshal(change.EntryVersion, entry) != nil {
			continue
		}
		for _, locator := range entry.GetChain() {
			kind := protocol.EvsLocatorKind(locator.GetKind())
			if len(locator.GetId()) == 0 || kind == protocol.EvsLocatorKind_EVS_LOCATOR_INLINE {
				continue
			}
			named := names[string(locator.GetId())]
			if named == nil {
				named = &evsMirrorNamed{isVersionless: true}
				names[string(locator.GetId())] = named
			}
			if kind != protocol.EvsLocatorKind_EVS_LOCATOR_VERSIONLESS_SEGMENT {
				named.isVersionless = false
			}
			named.paths = append(named.paths, &evsMirrorNamedPath{epoch: epoch, tokenPath: change.TokenPath, version: entry.GetVersion(), statementVersion: statement.Version})
		}
	}
	if elided := evsElidedPaths(statement.Statement, statement.Version, checked.Changes); 0 < len(elided) {
		// a segment no entry left names was named by one evs sent as zeros
		for _, object := range checked.segmentsApart() {
			if names[string(object.Id)] == nil {
				names[string(object.Id)] = &evsMirrorNamed{paths: elided}
			}
		}
	}
	return names
}

// For a format-2 reader, by slot id: the versions of the push naming each slot. nil for format 1 alone.
func (self *evsMirrorRun) slotNames(statement *EvsVerifiedStatement, checked *EvsCheckedPayload) map[string]*evsMirrorNamed {
	if self.mirror.client.format2Reader() == nil || checked == nil {
		return nil
	}
	epoch := max(1, statement.Statement.Push.GetPathEpoch())
	names := map[string]*evsMirrorNamed{}
	for _, change := range checked.Changes {
		entry := &protocol.EvsEntryVersion{}
		if !change.WritesEntry() || proto.Unmarshal(change.EntryVersion, entry) != nil {
			continue
		}
		goesWithContent := entry.GetVersioning() != uint32(protocol.EvsVersioning_EVS_VERSIONING_KEPT) && !EvsCitesVersionedContent(entry)
		for _, slotId := range entry.GetSlotIds() {
			named := names[string(slotId)]
			if named == nil {
				named = &evsMirrorNamed{isVersionless: true}
				names[string(slotId)] = named
			}
			named.isVersionless = named.isVersionless && goesWithContent
			named.paths = append(named.paths, &evsMirrorNamedPath{epoch: epoch, tokenPath: change.TokenPath, version: entry.GetVersion(), statementVersion: statement.Version})
		}
	}
	nameElidedSlots(names, statement, checked)
	return names
}

// Whether a segment or slot evs did not serve waits for the walk's end: for a format-2 reader, one a version of the
// push names.
func (self *evsMirrorRun) deferMissing(refId Id, version uint64, objectId []byte, names map[string]*evsMirrorNamed, missing *EvsMirrorMissing) bool {
	named := names[string(objectId)]
	if named == nil || len(named.paths) == 0 {
		return false
	}
	if self.pending == nil {
		self.pending = map[Id][]*evsMirrorPending{}
	}
	item := &evsMirrorPending{version: version, named: named, missing: missing}
	self.pending[refId] = append(self.pending[refId], item)
	if missing.Family == EvsMirrorSlots {
		if self.pendingSlots == nil {
			self.pendingSlots = map[Id]map[string]*evsMirrorPending{}
		}
		if self.pendingSlots[refId] == nil {
			self.pendingSlots[refId] = map[string]*evsMirrorPending{}
		}
		self.pendingSlots[refId][string(objectId)] = item
	}
	return true
}

// Notes what a version names of the slots evs did not serve for the earlier versions that introduced them, which alone ask
// for them.
func (self *evsMirrorRun) nameSlotsLater(refId Id, names map[string]*evsMirrorNamed) {
	pending := self.pendingSlots[refId]
	if len(pending) == 0 {
		return
	}
	for slotId, later := range names {
		if item := pending[slotId]; item != nil {
			item.named.addLater(later)
		}
	}
}

// At the walk's end: each segment and slot evs did not serve, and each entry version it withheld, judged by what the mirror holds
// (see the file header), the rest named missing and their versions not whole, a withheld one's records not held. A head
// to walk on to instead, read again once a sync, when evs's head moved past the walk's and one judged missing is an entry
// version, whose drop may stand there, or one that a replacement lets go of.
func (self *evsMirrorRun) resolvePending(
	ctx context.Context, head *EvsVerifiedHead, walked []*EvsVerifiedStatement, wholes []bool, records []bool,
) (*protocol.EvsHeadSummary, *evsHttpEndpoint, error) {
	pending, elided := self.pending[head.RefId], self.elided[head.RefId]
	delete(self.pending, head.RefId)
	delete(self.pendingSlots, head.RefId)
	delete(self.elided, head.RefId)
	if len(pending) == 0 && len(elided) == 0 {
		return nil, nil, nil
	}
	unexplained, err := self.unexplainedElided(ctx, elided, walked)
	if err != nil {
		return nil, nil, err
	}
	executed, err := self.executedDropLists(head.RefId)
	if err != nil {
		return nil, nil, err
	}
	changes := self.changes[head.RefId]
	unjudged := []*evsMirrorPending{}
	for _, item := range pending {
		switch {
		case item.named.isVersionless && evsMirrorReplacedAll(item, changes):
			self.result.ReplacedMissingCount += 1
		case evsMirrorDroppedAll(item, executed):
			self.result.DroppedMissingCount += 1
			self.noteDroppedLacking(item.missing)
		default:
			cameWithout, err := self.cameWithout(head.RefId, item)
			if err != nil {
				return nil, nil, err
			}
			if !cameWithout {
				unjudged = append(unjudged, item)
				continue
			}
			if err := self.citeMissing(head.RefId, item); err != nil {
				return nil, nil, err
			}
		}
	}
	if len(unjudged) == 0 && len(unexplained) == 0 {
		return nil, nil, nil
	}
	rereads := 0 < len(unexplained) || slices.ContainsFunc(unjudged, func(item *evsMirrorPending) bool { return item.named.isVersionless })
	if rereads && !self.reread[head.RefId] {
		if self.reread == nil {
			self.reread = map[Id]bool{}
		}
		self.reread[head.RefId] = true
		heads, _, endpoint, err := self.mirror.listHeadsFrom(ctx)
		if err != nil {
			return nil, nil, err
		}
		for _, summary := range heads {
			if bytes.Equal(summary.GetRefId(), head.RefId.Bytes()) && head.Version < summary.GetVersion() {
				return summary, endpoint, nil
			}
		}
	}
	for _, item := range unexplained {
		if err := self.missElided(item); err != nil {
			return nil, nil, err
		}
		for i, statement := range walked {
			if statement.Version == item.statement.Version {
				wholes[i], records[i] = false, false
			}
		}
	}
	for _, item := range unjudged {
		self.missing.add(item.missing)
		for i, statement := range walked {
			if statement.Version == item.version {
				wholes[i] = false
			}
		}
	}
	return nil, nil, nil
}

// Names the item's segment with what the versions held lack, which each sync tries for again (evs_mirror_cited.go).
func (self *evsMirrorRun) citeMissing(refId Id, item *evsMirrorPending) error {
	key, err := ParseEvsMirrorName(item.missing.Name)
	if err != nil {
		return err
	}
	if self.cited == nil {
		self.cited = map[string]evsMirrorRefVersion{}
	}
	if _, noted := self.cited[string(key.ObjectId)]; !noted {
		self.cited[string(key.ObjectId)] = evsMirrorRefVersion{refId: refId, version: item.version}
	}
	return nil
}

// Whether the record evs keeps of the item's push says that a re-seed brought it back without the segment.
func (self *evsMirrorRun) cameWithout(refId Id, item *evsMirrorPending) (bool, error) {
	key, err := ParseEvsMirrorName(item.missing.Name)
	if err != nil || key.Family != EvsMirrorSegments {
		return false, err
	}
	statementBytes, err := self.heldBytes(EvsMirrorStatementKey(refId, item.version))
	if err != nil || statementBytes == nil {
		return false, err
	}
	statement, err := ParseEvsStatementFormat2(statementBytes)
	if err != nil {
		return false, nil
	}
	return self.mirror.store.cameWithout(statement, key.ObjectId, item.named.isVersionless)
}

// Whether a later version the walk holds the records of replaced each version naming the segment or the slot.
func evsMirrorReplacedAll(item *evsMirrorPending, changes *evsPathChanges) bool {
	return !slices.ContainsFunc(item.named.paths, func(path *evsMirrorNamedPath) bool {
		return !changes.replacedSince(path.statementVersion, path.tokenPath.KeyString())
	})
}

// Whether an executed drop the mirror holds lists each version naming the segment.
func evsMirrorDroppedAll(item *evsMirrorPending, executed []*EvsDropLists) bool {
	if len(executed) == 0 {
		return false
	}
	for _, path := range item.named.paths {
		listed := false
		for _, lists := range executed {
			if _, covered := lists.Lists(path.epoch, path.tokenPath, path.version, false); covered {
				listed = true
				break
			}
		}
		if !listed {
			return false
		}
	}
	return true
}

// The lists of each DROP held on the ref whose window passed by this device's clock with no cancel held.
func (self *evsMirrorRun) executedDropLists(refId Id) ([]*EvsDropLists, error) {
	now := self.mirror.client.clock.Now()
	return self.dropLists(refId, func(drop *EvsMirrorDrop) bool { return !now.Before(evsTime(drop.NotBeforeMs)) })
}

// The lists of each DROP held on the ref that isOf takes: its body read from the records the mirror holds. One whose
// records it lacks lists nothing yet.
func (self *evsMirrorRun) dropLists(refId Id, isOf func(drop *EvsMirrorDrop) bool) ([]*EvsDropLists, error) {
	executed := []*EvsDropLists{}
	for _, drop := range self.drops {
		if drop.RefId != refId || !isOf(drop) {
			continue
		}
		statementBytes, err := self.heldBytes(EvsMirrorStatementKey(refId, drop.Version))
		if err != nil {
			return nil, err
		}
		if statementBytes == nil {
			continue
		}
		statement, err := ParseEvsStatementFormat2(statementBytes)
		if err != nil {
			continue
		}
		pushId, err := IdFromBytes(statement.Push.GetPushId())
		if err != nil {
			continue
		}
		check, whole, err := self.heldRecordCheck(statement, pushId)
		if err != nil {
			return nil, err
		}
		if !whole {
			continue
		}
		checked, err := check.finish()
		if err != nil || checked.Drop == nil {
			continue
		}
		lists, err := NewEvsDropLists(statement.Push, checked.Drop.Body)
		if err != nil {
			continue
		}
		executed = append(executed, lists)
	}
	return executed, nil
}

// A format-2 mirror's hash check of the segments it lacks (Check): one a version of its push names is judged once the
// check walked the ref, complete when kind-5 locators alone name it and a later held version writes or removes each
// path naming it, or when a held DROP whose window passed by this device's clock, with no held cancel, lists each
// version naming it; else it is the check's failure, as for format 1.
type evsMirrorCheckLack struct {
	now time.Time
	// whether a DROP's signer might sign it, or cancel one: one that might not counts for neither
	signed  func(statement *EvsStatement, cancel bool) bool
	changes *evsPathChanges
	// by drop id in hex
	drops     map[string]*evsMirrorHeldDrop
	cancelled map[string]bool
	lacking   []*evsMirrorLacking
	elided    []*evsMirrorElided
}

// A DROP the check walked.
type evsMirrorHeldDrop struct {
	version   uint64
	lists     *EvsDropLists
	notBefore time.Time
}

// A segment a version names that the check found the mirror lacks.
type evsMirrorLacking struct {
	name  string
	named *evsMirrorNamed
	cited *EvsMirrorCited
}

// The check's judge for one ref.
func (self *EvsMirror) newCheckLack() *evsMirrorCheckLack {
	signed := func(statement *EvsStatement, cancel bool) bool {
		return !errors.Is(evsDropSignedBy(self.client.verifier, statement, self.repoId, cancel), ErrEvsStatementRefused)
	}
	return &evsMirrorCheckLack{
		now: self.client.clock.Now(), signed: signed,
		changes: newEvsPathChanges(), drops: map[string]*evsMirrorHeldDrop{}, cancelled: map[string]bool{},
	}
}

// Notes a walked version's changes and DROP.
func (self *evsMirrorCheckLack) note(refId Id, statement *EvsVerifiedStatement, checked *EvsCheckedPayload) {
	self.changes.note(statement.Version, checked.Changes)
	self.elided = append(self.elided, evsMirrorElidedOf(refId, statement, checked)...)
	push := statement.Statement.Push
	if push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_DROP) == 0 || checked.Drop == nil {
		return
	}
	history := checked.Drop.History
	if !self.signed(statement.Statement, history.GetAction() == evsDropActionCancel) {
		return
	}
	switch history.GetAction() {
	case evsDropActionDrop:
		lists, err := NewEvsDropLists(push, checked.Drop.Body)
		if err == nil {
			self.drops[hex.EncodeToString(history.GetDropId())] = &evsMirrorHeldDrop{version: statement.Version, lists: lists, notBefore: evsTime(history.GetNotBeforeMs())}
		}
	case evsDropActionCancel:
		self.cancelled[hex.EncodeToString(history.GetCancelsDropId())] = true
	}
}

// Holds a segment the version names, and the mirror lacks, over to the ref's end.
func (self *evsMirrorCheckLack) hold(refId Id, statement *EvsVerifiedStatement, segmentId string, named *evsMirrorNamed) error {
	name, err := EvsMirrorSegmentKey([]byte(segmentId)).Name()
	if err != nil {
		return err
	}
	self.lacking = append(self.lacking, &evsMirrorLacking{
		name: name, named: named, cited: &EvsMirrorCited{RefId: refId, Version: statement.Version, SegmentId: hex.EncodeToString([]byte(segmentId))},
	})
	return nil
}

// At the ref's end: each lacking segment that a version names which neither a replacement nor an executed drop explains,
// failed once by its name and answered, and each push record with an entry version withheld that no such drop lists.
func (self *evsMirrorCheckLack) failures(fail func(name string, detail string)) []*EvsMirrorCited {
	executed := []*EvsDropLists{}
	executedDrops := []*evsMirrorHeldDrop{}
	for dropId, drop := range self.drops {
		if !self.cancelled[dropId] && !self.now.Before(drop.notBefore) {
			executed = append(executed, drop.lists)
			executedDrops = append(executedDrops, drop)
		}
	}
	failed := []*EvsMirrorCited{}
	names := map[string]bool{}
	for _, item := range self.elided {
		if name := item.name(); !names[name] && !slices.ContainsFunc(executedDrops, func(drop *evsMirrorHeldDrop) bool { return item.listedBy(drop.lists, drop.version) }) {
			names[name] = true
			fail(name, "an entry version evs withheld, and no executed drop lists it")
		}
	}
	for _, lacking := range self.lacking {
		item := &evsMirrorPending{version: lacking.cited.Version, named: lacking.named}
		if names[lacking.name] || (lacking.named.isVersionless && evsMirrorReplacedAll(item, self.changes)) || evsMirrorDroppedAll(item, executed) {
			continue
		}
		names[lacking.name] = true
		fail(lacking.name, "absent, and a version names it")
		failed = append(failed, lacking.cited)
	}
	return failed
}
