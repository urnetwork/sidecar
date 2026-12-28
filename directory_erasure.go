//go:build !ios_extension && !sidecar_http

// §16.11's Erasure and removal block, M6's half (RECORD-M6-20; R-MCP-16, D-MCP-27, D-MCP-33, I-EVS-16, FS-99,
// FS-87): a directory admin's erasure, and the directory's erasure runner. A daemon's alone: the sidecar_http leg,
// the console's page Worker, links none of it, and no app host builds a runner.
//
//	authority  every key destruction in the directory takes admin, which evs checks before any commit (I-EVS-16): the
//	           ERASEs here go through the record's RecordEraser over the directory log (BindEraser), which refuses a
//	           device that is no admin of it, and through nothing else
//	erase      a directory admin's `ur directory erase <id>`, a person's confirmed act: for an entry, 16.8's per-entry
//	           ERASE; for an announcement, the ERASE of every announce entry of its item, M6's form of the card's
//	           erasure. Its reason is moderation when another sidecar wrote any of them, a person's otherwise
//	runner     a network-scope indexer that is itself a directory admin, else each directory admin's daemon. It runs
//	           after each sync of its client: every erasure_request entry is checked, its signer holding D-MCP-35's
//	           right on the repo at the entry's push's pin, the repo's private marker still its newest item, and no
//	           full item of the repo accepted above the request's marker, now or since: a request a full item replaced
//	           lapsed for good, so a later revocation's marker, a higher version, revives none (owner decision 472;
//	           DirectoryErasureRequestView.LapsedVersion). Then each earlier announce entry for the repo, and each
//	           run's that names it, is erased, every ERASE's note naming the request, whose id is the erasure's
//	           (plan-RECORD-small-readings #12). The work waits 0-10 min from the sync that first showed it, so the
//	           first commit wins and a later runner, which has synced that ERASE, finds nothing left; two that race
//	           both send, and evs answers the second NOTHING_TO_ERASE. While the marker stands, for 30 days from the
//	           request, each later sync erases any copy a daemon wrote since. A request whose check fails erases
//	           nothing and alarms bad_erasure, naming its signer, once
//	superseded a request whose signer held the right, whose own marker this copy no longer opens, while a later marker
//	           of its repo stands (QD-1061; DirectoryClient.requestSuperseded): a later request's ERASEs took the
//	           marker, with the item that lapsed the request on a copy that never opened it, or before the request was
//	           worked. It is not worked, not pending and raises nothing, and no bad_erasure: later copies go under the
//	           newer request, whose marker stands
//	expiry     the runner also runs the directory's retention expiry (RECORD-M6-03) through Expire: an announce entry
//	           is held until 30 days after a newer entry or file for its item, or its item's expiry, so a live repo
//	           item keeps its newest copy (directory_retention.go's hold), and then the weekly admin BASE (Base). A
//	           request whose work waits for its delay keeps its own marker from expiry, which under a later marker
//	           would read it superseded with its copies unerased
//	waiting    a request no ERASE names is pending, and is never dropped: past 24 h every directory admin's device
//	           raises directory_erasure, pending, and done once it is erased; StatusLines names each one past 24 h and
//	           the oldest waiting
//
// Format 2's half (RECORD-M10-05; §11.12's cut, rekey, versionless, reconcile and directory rows, §11.14's cut and
// erase rows, DESIGN-DETAILS 15.2.10's directory note; FI-19, FS-87, FS-99), from the directory's first format-2 push,
// when announcements ride cards and repo files and the index holds a document an announcement:
//
//	copies     an announcement's copies beside its M6 announce entries: its document a/ || writer || announcement_id (a
//	           repo's a/ || announcement_id) on the cards ref's own index, from the card or repo file holding it, and on
//	           the streams' ur/index, where its announce entries folded into it; and the stored versions of the file
//	           itself, every version of a versionless d/ or r/ path sealed under the one key its slot holds until a
//	           CLOSURE draws another
//	order      the announce entries' ERASEs first, as at M6, so a body never waits on index work (§11.12's closure
//	           row), saying nothing complete, since this half follows under the same erasure id
//	           (RecordEraseArgs.Journaled; DESIGN-DETAILS 15.2.10's step 2; QD-1158): no ERASE of a format-2 directory
//	           erasure says complete before its CUT; then a CUT on the cards ref and on ur/index listing the documents at
//	           the newest version erased, through each ref's eraser (DirectoryErasureIndex, the index's IndexEraser),
//	           which folds nothing again: an announcement's document goes whole (15.2.10); then each ref's CLOSURE and
//	           ERASE pairs over its index files (IndexEraser.Rewrite); then a CLOSURE a file, rewriting in place under a
//	           fresh key each card and repo file whose earlier versions held a document, and its ERASE of every key a
//	           stored version of the file names. The files go last so that the ERASE that says the erasure complete
//	           names keys that stand: a ref whose index holds none of the documents sends no pair, and where no file is
//	           left either the rewrite of the last ref a CUT of the erasure stands on ends it by a completion ERASE,
//	           which names a key an ERASE of the erasure destroyed (IndexRewriteArgs.Completion; QD-1132, QD-1137).
//	           Every ERASE of a file's keys, and the index's completing one, carries as its sealed note an ErasureBody
//	           naming the erasure, its reason and, for a revocation, the request, whose id is the erasure's
//	note       a moderation, a directory admin's erase of an announcement another sidecar's card holds, names that
//	           announcement in its note too (ErasureBody.announcement_ids; QD-1148), the ERASE of the removed card's
//	           keys carrying it, every later ERASE of the erasure alike: the card's writer reads it at its next sync and
//	           journals it, leaving it out of every card after, so another erasure's CUT that drops this one from the
//	           cards ref's erasure set before the writer's card returns brings nothing back (directory_cards_erasure.go)
//	files      a CLOSURE rewrites the file's standing bytes, which are still its rightful writer's Signed: the eraser
//	           signs no card and no repo file. So it rewrites a file only once its standing version no longer holds
//	           the document: the repo file once the marker stands over it, a card once its writer wrote the run private
//	           or left it out. A card whose standing version still holds one waits for its writer, which rewrites it
//	           at its next write after reading the marker, and is rewritten at a later sync, past the request's 30 days
//	           too where one of them met it (the window row; QD-1166); a directory admin's own erase takes such a card
//	           by moderation's removal (§16.11's path rules) and the ERASE of its keys, and refuses an announcement
//	           that stands on a repo file, which only its owner's revocation takes (question
//	           record-m10-05-card-closure-content)
//	revoke     the runner works a request's files as its entries: the repo file's versions below the marker, each
//	           card holding a run that names the repo, and their documents; a later-signed card naming the repo is
//	           cut at the sync that shows it while the marker stands, for 30 days, and rewritten once its writer has,
//	           past them too (the window row)
//	complete   an erasure is complete while its newest ERASE says so (owner decision 658): each index ref's eraser reads
//	           its progress that way (recordEraseNewestStore), as its CUTs read which erasures are complete, and every
//	           rewrite this half asks lists before it trusts a complete it reads (IndexRewriteArgs.Relisted; QD-1158),
//	           since a CUT it follows may have added documents to an erasure already complete, as the 30-day sweep's
//	           later-signed card's: the index files holding it are rewritten under fresh keys, the first pair's ERASE
//	           opening the erasure again until the files' last ERASE ends it
//	dropped    a CUT of an erasure a ref's set still lists keeps its entry's epoch, so between this device's CUT and
//	           the ref's rewrite another erasure's CUT, on another device, can read the erasure complete by its newest
//	           ERASE and drop it from the set; the rewrite then lists nothing of what the CUT added, which readers no
//	           longer mask (IndexRewriteResult.Dropped; QD-1160). The ledger keeps the documents a ref's CUTs listed
//	           since its rewrite last ran through, so a rewrite that finds the erasure off the set with such documents
//	           owed, in the call of the CUT or after a kill, CUTs them again once (DroppedCutCount), which adds the
//	           entry back at the head's epoch, and rewrites again; off the set once more, they go back uncut in the
//	           ledger, owed a CUT there, nothing of the call says complete, and the next sync cuts them again, as a
//	           CUT a full set refused waits, past the request's sweep window too (the window row). The record's late
//	           copy meets no such race, its ERASE, which opens the erasure, going before its CUT; the directory's
//	           cannot go first, a card's keys waiting for its writer's rewrite
//	ledger     what this device cut, rewrote and still owes of each erasure is kept in the copy (erasure files), so a
//	           later sync repeats nothing; a file whose standing version another admin's CLOSURE left reads as
//	           rewritten there. Each document a sync finds that no CUT of this device listed at its version is
//	           journaled owed a CUT before the announce entries' ERASEs and any CUT, so a kill, a full set or the
//	           window's end between them leaves it owed though the ERASE took the entry that showed it. Two runners
//	           that race meet at the path's CAS and at evs: one CLOSURE commits, the other's is a conflict it reads
//	           past, and a second ERASE of keys already gone is done
//	resume     from evs's state (§11.12's reconcile row): once a process an erasure, and whenever the ledger shows a
//	           CLOSURE of this device that may stand alone, which it journals before sending one, an ERASE for each
//	           CLOSURE of the cards ref no ERASE followed, saying complete where nothing else of the erasure is owed
//	           (QD-1132); and each index ref's rewrite again, which erases its own orphans first. A person's erasure
//	           this device began is resumed at its next erase or pass
//	window     past a request's sweep window (DirectoryErasureSettings.SweepWindow, 30 days) the runner catches no copy
//	           for it: it erases no announce entry, CUTs no document the sync newly shows and touches no path the
//	           ledger first meets then, so the window bounds what is caught (§16.11's revoke and closure rows). It
//	           still finishes what the request's ledger row owes (QD-1161; §11.12's reconcile row): a ref's rewrite,
//	           one waiting on the eraser's allowance (§11.13's wait row) or on a history it could not walk whole among
//	           them, with the CUT again a drop takes; the ERASE after a CLOSURE of this device that a kill cut off;
//	           the CUT of each document the ledger holds owed one, journaled inside the window or put back by a second
//	           drop; and the CLOSURE, and the ERASE of its keys, of each path the ledger met inside the window once its
//	           standing version no longer holds the document, a card whose writer wrote the run private after the
//	           window among them, which ends the erasure, so the next CUT on each ref drops it from the set (QD-1166).
//	           Where every path the ledger met reads rewritten, by this erasure's CLOSURE or another's, with nothing
//	           else owed and no ERASE having said the erasure complete, a rewrite of a ref a CUT of it stands on ends
//	           it, its last ERASE saying complete, a completion ERASE where nothing there is left to rewrite (QD-1168,
//	           QD-1132's form): a superseded erasure whose card the later request rewrote first leaves the set too
//	           (directoryErasureLedgerRow.endOwed). Of what the sync shows it reads only the paths the ledger met,
//	           and only for a request whose ledger row owes work, shows a path still owed its CLOSURE
//	           (directoryErasureLedgerRow.closureOwed) or owes that end: one whose standing version still holds the
//	           document waits for its writer, keeping every ERASE of the call from saying complete, and one first met
//	           past the window is none of the erasure's. A request whose ledger row shows none of these is read no
//	           further
//	begun      a request an ERASE names whose check fails now, its repo announced again, its signer's signature voided
//	           or a later request superseding it, and one whose check cannot be judged now, still has what its ledger
//	           row owes finished, the CLOSUREs of the paths it met and the end that follows them among it (QD-1167,
//	           QD-1168; §11.12's reconcile row; FI-19): the pass reads the ledger whatever the check reads, which gates
//	           only what is new, and takes the window row's form whatever the window, so it erases no announce entry,
//	           CUTs no document newly found and reads no path the ledger first meets after the check failed
//	gone       a begun erasure whose request this copy no longer holds, retention having expired the request's entry
//	           (400 days by default, or a directory admin's shorter keep) or a restarted reader having refused it
//	           after a compromise revocation voided its signer's signature, still has what its ledger row owes
//	           finished (QD-1169; §11.12's reconcile row): each pass works in the begun row's form every row of this
//	           device whose erasure an ERASE names and whose request the copy no longer holds, reading the sync's
//	           files by the repo and marker version the row kept; a row written before it kept them is worked from the
//	           ledger alone where no file need be read, and is otherwise left as it is
//	authority  CUT, CLOSURE, their uploads and ERASE take admin, which evs checks before any commit or slot rewrite
//	           (I-EVS-16): the calls go through DirectoryErasureFiles alone, and with none bound nothing of this half
//	           is cut, rewritten or erased (ErrDirectoryErasureFilesUnbound)
//
// Barriers: directory.erasure.erase.before, before a request's first ERASE, keyed by the request's id;
// directory.erasure.cut.before, before an erasure's CUT on a ref, and directory.erasure.closure.before and .after
// around a file's CLOSURE, the ERASE of its old keys following .after, each keyed by the erasure's id.
//
// Safe for concurrent use: one pass at a time, and one erasure's files at a time a client.

package sidecar

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// Only a directory admin erases in the directory (D-MCP-33): nothing was erased.
	ErrDirectoryEraseNotAdmin = errors.New("directory erase: not a directory admin")
	// A directory admin's erasure is a person's act (§5.8): nothing was erased.
	ErrDirectoryEraseUnconfirmed = errors.New("directory erase is a person's act")
	// No eraser is bound to the client, so nothing is erased.
	ErrDirectoryEraserUnbound = errors.New("directory eraser unbound")
	// Format 2's erasure of cards, repo files and index files has no binding to the directory's evs
	// (DirectoryErasureFiles): nothing of that half is cut, rewritten or erased.
	ErrDirectoryErasureFilesUnbound = errors.New("directory erasure: no binding for the cards ref and the index")
	// The announcement stands on its repo's file, which only a repo admin signs and removes (§16.11's path rules): its
	// owner's revocation takes it, and the runner then erases what named it. Nothing was erased.
	ErrDirectoryEraseStanding = errors.New("directory erase: the announcement stands on its repo file, which its owner revokes")
)

const (
	directoryEraserPart        = "eraser"
	directoryErasureRunnerPart = "erasure runner"
	directoryErasureFilesPart  = "erasure files"
	// the copy's name for what this device cut, rewrote and owes of each erasure, and its document's version
	directoryErasureFilesStoreName    = "erasure_files"
	directoryErasureFilesStoreVersion = 1
)

// The directory log's eraser: RecordEraser.Erase of the record whose writer the client appends through.
type DirectoryEraseFunction func(ctx context.Context, args *RecordEraseArgs) (*RecordEraseResult, error)

// What the runner runs by.
type DirectoryErasureSettings struct {
	// The most a runner waits after the sync that first showed it work: 10 min, the wait drawn in 0 to this (§16.11's
	// runner row).
	Delay time.Duration
	// How long after a request later copies naming its repo are still erased, while the marker stands: 30 days. Past
	// it a pass only finishes what the request's ledger row owes of format 2's half, with the CLOSURE of each path the
	// ledger met once its writer rewrote it (the file header's window row; QD-1161, QD-1166).
	SweepWindow time.Duration
	// A request waiting past this raises directory_erasure on every directory admin's device: 24 h.
	PendingAlarm time.Duration
	// How long an announce entry is held after a newer entry for its item, or its item's expiry: 30 days (§16.11's
	// retention row).
	AnnounceHold time.Duration
	// The entries one erasure names, RecordEraserSettings.EntryCount's: 512. A request with more takes several.
	EntryCount int
	// How long a device keeps what it cut and rewrote of an erasure with nothing owed, no path it met still owed a
	// CLOSURE among it, from when it first worked it: 60 days, twice the sweep window, so no sync inside the window
	// repeats a rewrite.
	LedgerHold time.Duration
	// How many times one call CUTs again what a CUT of this device listed on a ref whose rewrite finds the erasure
	// dropped from the set before it listed them, rewriting again after each: 1 (QD-1160), since dropping it twice
	// takes two other erasures' CUTs inside one call; past it the documents go back uncut and the next sync cuts them
	// again (the file header's dropped row). Zero or negative puts them back uncut at the first drop.
	DroppedCutCount int
}

// §16.11's values.
func DefaultDirectoryErasureSettings() *DirectoryErasureSettings {
	return &DirectoryErasureSettings{
		Delay:           10 * time.Minute,
		SweepWindow:     30 * 24 * time.Hour,
		PendingAlarm:    24 * time.Hour,
		AnnounceHold:    30 * 24 * time.Hour,
		EntryCount:      512,
		LedgerHold:      60 * 24 * time.Hour,
		DroppedCutCount: 1,
	}
}

// One erasure a directory admin asks.
type DirectoryEraseArgs struct {
	// An entry's id, or an announcement's.
	Id Id
	// A person confirmed the command on /dev/tty or in an app's UI (§5.8).
	Confirmed bool
	// The caller has a harness process among its ancestors: the erasure is refused.
	HarnessAncestor bool
}

// What a directory admin's erasure did.
type DirectoryEraseResult struct {
	ErasureId Id
	// The entries whose keys are gone.
	EntryIds []Id
	Reason   RecordErasureReason
	// Format 2's half: what was cut, rewritten and removed of the cards ref and the index; nil where the
	// announcement had no copy there.
	Files *DirectoryErasureFilesResult
}

// The client's bound eraser.
type directoryEraser struct {
	stateLock sync.Mutex
	erase     DirectoryEraseFunction
}

// Binds the directory log's eraser, nil for none: until one is bound nothing here erases.
func (self *DirectoryClient) BindEraser(erase DirectoryEraseFunction) {
	part := self.part(directoryEraserPart, func() any { return &directoryEraser{} }).(*directoryEraser)
	part.stateLock.Lock()
	defer part.stateLock.Unlock()
	part.erase = erase
}

// The bound eraser, nil for none.
func (self *DirectoryClient) boundEraser() DirectoryEraseFunction {
	part := self.part(directoryEraserPart, func() any { return &directoryEraser{} }).(*directoryEraser)
	part.stateLock.Lock()
	defer part.stateLock.Unlock()
	return part.erase
}

// Whether this sidecar is a directory admin at the state now.
func (self *DirectoryClient) directoryAdmin(auth DirectoryAuthView) (bool, []Id, error) {
	admins, err := auth.DirectoryAdmins(auth.Pin())
	if err != nil {
		return false, nil, err
	}
	return slices.Contains(admins, self.sidecarId), admins, nil
}

// A directory admin's erasure of an entry or of an announcement's entries: see the file's header's erase row.
func (self *DirectoryClient) Erase(ctx context.Context, args *DirectoryEraseArgs) (*DirectoryEraseResult, error) {
	if args == nil || args.Id == (Id{}) {
		return nil, fmt.Errorf("%w: an erasure names an announcement or an entry", ErrDirectoryFormatInvalid)
	}
	if !args.Confirmed || args.HarnessAncestor {
		return nil, ErrDirectoryEraseUnconfirmed
	}
	if self.readOnly {
		return nil, ErrDirectoryReadOnly
	}
	auth := self.auth()
	directoryId, ok := auth.Directory()
	if !ok {
		return nil, ErrDirectoryNone
	}
	admin, _, err := self.directoryAdmin(auth)
	if err != nil {
		return nil, err
	}
	if !admin {
		return nil, ErrDirectoryEraseNotAdmin
	}
	erase := self.boundEraser()
	if erase == nil {
		return nil, ErrDirectoryEraserUnbound
	}
	format2 := self.Format2()
	if format2 {
		// a person's erasure of files a kill left unfinished goes first, under its own id
		if err := self.resumeErasureFiles(ctx); err != nil && !errors.Is(err, ErrDirectoryErasureFilesUnbound) {
			return nil, err
		}
	}
	entryIds := []Id{}
	reason := RecordErasureReasonPerson
	take := func(entry *RecordReadEntry) {
		entryIds = append(entryIds, entry.EntryId)
		if recordIdOf(entry.Header.Header.GetWriterSidecarId()) != self.sidecarId {
			reason = RecordErasureReasonModeration
		}
	}
	// format 2's copies of an announcement: a holding card goes by moderation's removal
	work := newDirectoryErasureWork()
	work.own = true
	work.remove = true
	for _, entry := range self.allEntries() {
		if entry.Header == nil || entry.Header.Header == nil || entry.State.KeyGone() {
			continue
		}
		if entry.EntryId == args.Id {
			take(entry)
			continue
		}
		if entry.Header.Kind() != RecordKindAnnounce || entry.Body == nil {
			continue
		}
		if item, err := DirectoryDecodeAnnouncement(entry.Body); err == nil && recordIdOf(item.GetAnnouncementId()) == args.Id {
			take(entry)
			if format2 {
				work.addStreamDocument(entry, item)
			}
		}
	}
	standingRepoFile := false
	if format2 {
		standingRepoFile = self.announcementFiles(args.Id, work)
		for _, holding := range work.holding {
			if holding.rightfulId != self.sidecarId {
				reason = RecordErasureReasonModeration
			}
		}
	}
	if len(entryIds) == 0 && !work.found() && !standingRepoFile {
		return nil, fmt.Errorf("%w: no entry or announcement %s with a key left to erase", ErrDirectoryItemNone, args.Id)
	}
	if standingRepoFile {
		// before anything is erased: the file would go on showing what the entries and the index no longer hold
		return nil, ErrDirectoryEraseStanding
	}
	if work.found() && self.erasureFiles() == nil {
		return nil, ErrDirectoryErasureFilesUnbound
	}
	if reason == RecordErasureReasonModeration && 0 < len(work.holding) {
		// the moderation takes the announcement off the cards holding it: its notes name it (the file's header's note
		// row)
		work.announcementIds = []Id{args.Id}
	}
	result := &DirectoryEraseResult{ErasureId: NewId(), Reason: reason}
	if 0 < len(entryIds) {
		// where format 2's half follows under the erasure's id, it ends the erasure after its CUT: the entries' ERASEs
		// say nothing complete (the file header's order row; QD-1158)
		erased, err := erase(ctx, &RecordEraseArgs{
			LogId: directoryId, EntryIds: entryIds, Reason: reason, Confirmed: true, Journaled: work.found(),
		})
		if err != nil {
			return nil, err
		}
		result.ErasureId = erased.ErasureId
		result.EntryIds = erased.Erased
	}
	if work.found() {
		work.erasureId = result.ErasureId
		work.reason = reason
		files, err := self.eraseFiles(ctx, work)
		result.Files = files
		if err != nil {
			// what committed stands, and the ledger resumes the rest under this id
			self.ViewSync()
			return result, err
		}
	}
	self.ViewSync()
	return result, nil
}

// DaemonDirectoryBackends.Erase: the call's Sidecar's erasure of id through its record's eraser, the daemon having
// run the method only for a confirmed call.
func DirectoryEraseBackend(ctx context.Context, sidecar *Sidecar, id Id) (any, error) {
	client := sidecar.Directory()
	if client == nil {
		return nil, fmt.Errorf("%w: this network is personal, or its team directory does not exist yet", ErrDirectoryNone)
	}
	record, err := sidecar.Record()
	if err != nil {
		return nil, err
	}
	client.BindEraser(record.Eraser().Erase)
	return client.Erase(ctx, &DirectoryEraseArgs{Id: id, Confirmed: true})
}

// What a runner is made over.
type DirectoryErasureRunnerArgs struct {
	Client *DirectoryClient
	// The directory log's eraser; nil takes the client's bound one at each pass.
	Erase DirectoryEraseFunction
	// The directory's retention expiry, RecordRetention.Expire with hold as its Hold; nil runs none.
	Expire func(ctx context.Context, directoryId Id, hold func(entry *RecordReadEntry) bool) error
	// The directory's admin BASE once due, RecordRetention.DirectoryBase; nil runs none.
	Base func(ctx context.Context, directoryId Id) (int, bool, error)
	// The network-scope indexers at the state now (ConfigState.Indexers); nil for none known, when every directory
	// admin's daemon runs.
	Indexers func() []Id
	// Sidecar.RaiseDirectoryErasure; nil raises nothing.
	Raise func(repoId Id, requestId Id, outcome string) error
	// The delay's randomness; nil for the system's.
	Random   io.Reader
	Settings *DirectoryErasureSettings
}

// One request still waiting, as a directory admin's device names it.
type DirectoryErasurePending struct {
	Request *DirectoryErasureRequestView
	Age     time.Duration
}

// What one pass of the runner did.
type DirectoryErasurePass struct {
	// This daemon is the runner now.
	Runs bool
	// Each request it erased copies for, with the entries.
	Erased map[Id][]Id
	// The requests whose check failed at this pass.
	Refused []Id
	// The requests it read as superseded at this pass: no copy is caught for one, and none is pending or raised. One
	// an ERASE names still has what its ledger row owes finished (the file header's begun row).
	Superseded []Id
	// The requests whose work waits for its delay.
	Delayed []Id
	// The requests still pending after it.
	Pending []*DirectoryErasurePending
	// Format 2's half: what the pass cut, rewrote and erased of the cards ref and the index for each request.
	Files map[Id]*DirectoryErasureFilesResult
	// The requests a card still names the repo for at its standing version: its writer rewrites it, and a later
	// pass rewrites it under a fresh key.
	Waiting []Id
	// The directory is at format 2 and no binding reaches its cards ref and index: the requests' files wait.
	FilesUnbound bool
}

// The directory's erasure runner on one daemon: see the file's header.
type DirectoryErasureRunner struct {
	client   *DirectoryClient
	erase    DirectoryEraseFunction
	expire   func(ctx context.Context, directoryId Id, hold func(entry *RecordReadEntry) bool) error
	base     func(ctx context.Context, directoryId Id) (int, bool, error)
	indexers func() []Id
	raise    func(repoId Id, requestId Id, outcome string) error
	random   io.Reader
	settings *DirectoryErasureSettings

	// one pass at a time
	passLock sync.Mutex

	stateLock sync.Mutex
	// when each request's waiting work may run, set at the sync that first showed it
	dueMillis map[Id]int64
	// the requests whose failed check alarmed
	refused map[Id]bool
	// the outcome last raised for each request
	raised map[Id]string
}

// A runner over args, which runs a pass after each sync of its client. It erases nothing on a device that is not the
// runner at the state of the pass.
func NewDirectoryErasureRunner(args *DirectoryErasureRunnerArgs) (*DirectoryErasureRunner, error) {
	if args == nil || args.Client == nil {
		return nil, fmt.Errorf("%w: an erasure runner needs a directory client", ErrDirectoryCardsUnavailable)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultDirectoryErasureSettings()
	}
	random := args.Random
	if random == nil {
		random = cryptorand.Reader
	}
	self := &DirectoryErasureRunner{
		client: args.Client, erase: args.Erase, expire: args.Expire, base: args.Base, indexers: args.Indexers, raise: args.Raise, random: random,
		settings: settings, dueMillis: map[Id]int64{}, refused: map[Id]bool{}, raised: map[Id]string{},
	}
	state := args.Client.erasureFilesState()
	func() {
		state.stateLock.Lock()
		defer state.stateLock.Unlock()
		if 0 < settings.LedgerHold {
			state.ledgerHold = settings.LedgerHold
		}
		state.droppedCutCount = settings.DroppedCutCount
	}()
	args.Client.addSyncHook(func(ctx context.Context) {
		if _, err := self.Pass(ctx); err != nil {
			self.client.log.Infof("[directory]the erasure runner stopped: %s", err)
		}
	})
	return self, nil
}

// The Sidecar's erasure runner, made once over its directory client, its record's eraser and retention and the
// config's indexers: what the daemon's composition calls beside the directory's component.
func (self *Sidecar) DirectoryErasureRunner() (*DirectoryErasureRunner, error) {
	return self.directoryErasureRunner(nil)
}

// DirectoryErasureRunner under settings, nil for the defaults; a runner made before keeps its own.
func (self *Sidecar) directoryErasureRunner(settings *DirectoryErasureSettings) (*DirectoryErasureRunner, error) {
	client, err := self.DirectoryClient()
	if err != nil {
		return nil, err
	}
	record, err := self.Record()
	if err != nil {
		return nil, err
	}
	var made error
	runner, _ := client.composedPart(directoryErasureRunnerPart, func() any {
		client.BindEraser(record.Eraser().Erase)
		// format 2's half runs over the directory's own evs binding, which the client takes where none is bound
		// (erasureFiles); any other cards binding leaves it unbound, and it waits
		runner, err := NewDirectoryErasureRunner(&DirectoryErasureRunnerArgs{
			Client: client,
			Expire: func(ctx context.Context, directoryId Id, hold func(entry *RecordReadEntry) bool) error {
				_, err := record.Retention().Expire(ctx, &RecordRetentionExpireArgs{LogId: directoryId, Hold: hold})
				return err
			},
			Base: record.Retention().DirectoryBase,
			Indexers: func() []Id {
				state, err := self.configState()
				if err != nil {
					return nil
				}
				ids := []Id{}
				for _, indexer := range state.Indexers() {
					if indexer.Scope == protocol.IndexerScope_INDEXER_SCOPE_NETWORK {
						ids = append(ids, indexer.SidecarId)
					}
				}
				return ids
			},
			Raise:    self.RaiseDirectoryErasure,
			Settings: settings,
		})
		if err != nil {
			made = err
			return nil
		}
		return runner
	}).(*DirectoryErasureRunner)
	if runner == nil {
		return nil, made
	}
	return runner, nil
}

// Whether this daemon is the runner at admins: a network-scope indexer that is itself a directory admin, else every
// directory admin's daemon.
func (self *DirectoryErasureRunner) runs(admin bool, admins []Id) bool {
	if !admin || self.client.readOnly {
		return false
	}
	if self.indexers == nil {
		return true
	}
	indexerAdmin := false
	for _, indexerId := range self.indexers() {
		if indexerId == self.client.sidecarId {
			return true
		}
		indexerAdmin = indexerAdmin || slices.Contains(admins, indexerId)
	}
	return !indexerAdmin
}

// The runner's reading of one request's check.
type directoryErasureCheck int

const (
	// Its signer held the right at its pin and its marker stands.
	directoryErasureCheckPassed directoryErasureCheck = iota + 1
	// Not judged yet: its pin is ahead of this state, or its marker has not been read.
	directoryErasureCheckWaits
	// Its signer held no right on the repo at its pin.
	directoryErasureCheckNoRight
	// A full item above its marker stands, or replaced it since: the repo was announced again, and the request lapsed
	// for good.
	directoryErasureCheckLapsed
	// This copy no longer opens its own marker, and a later marker of the repo stands: the newer request's ERASEs
	// cover every copy it could name (QD-1061).
	directoryErasureCheckSuperseded
)

// §16.11's revoke row's step 3 for one request.
func (self *DirectoryErasureRunner) check(auth DirectoryAuthView, request *DirectoryErasureRequestView, nowMillis int64) directoryErasureCheck {
	if request.LapsedVersion != 0 {
		// a full item replaced its marker: whatever marker stands now, a later revocation's among them, the request
		// erases nothing (owner decision 472)
		return directoryErasureCheckLapsed
	}
	if request.PushPin == nil {
		return directoryErasureCheckNoRight
	}
	position := request.PushPin.GetVersion()
	right, err := auth.RepoAdminRight(request.RepoId, request.SignerSidecarId, position)
	switch {
	case errors.Is(err, ErrDirectoryAuthAhead), errors.Is(err, ErrDirectoryAuthUnavailable):
		return directoryErasureCheckWaits
	case err != nil, !right, auth.SignatureVoided(request.SignerSidecarId, position):
		return directoryErasureCheckNoRight
	}
	repo, ok := auth.Repo(request.RepoId)
	if !ok {
		return directoryErasureCheckNoRight
	}
	standing := self.client.standingRepoItem(auth, request.RepoId, nowMillis)
	switch {
	case standing == nil && !repo.Live:
		// the item ended with its repo; the copies that name it are still the request's
		return directoryErasureCheckPassed
	case standing == nil:
		return directoryErasureCheckWaits
	case self.client.requestSuperseded(standing, request.RepoId, request.MarkerVersion):
		// after the signer's right, so a request with none still alarms; before the standing marker passes it
		return directoryErasureCheckSuperseded
	case standing.Display == DirectoryItemPrivate && request.MarkerVersion <= standing.Announcement.GetVersion():
		return directoryErasureCheckPassed
	case standing.Display != DirectoryItemPrivate && request.MarkerVersion < standing.Announcement.GetVersion():
		return directoryErasureCheckLapsed
	}
	// the marker has not been read or judged yet
	return directoryErasureCheckWaits
}

// The entries with a key left that a request erases: each announce entry for the repo's item below the marker's
// version, and each run's announce entry that names the repo. An archived copy still names the repo, so it is among
// them.
func (self *DirectoryErasureRunner) copiesNaming(request *DirectoryErasureRequestView) []Id {
	entryIds := []Id{}
	for _, entry := range self.client.entriesOfKinds(RecordKindAnnounce) {
		if (entry.State != RecordEntryLive && entry.State != RecordEntryArchived) || entry.Body == nil || entry.BodyInvalid {
			continue
		}
		item, err := DirectoryDecodeAnnouncement(entry.Body)
		if err != nil || recordIdOf(item.GetWhere().GetRepoId()) != request.RepoId {
			continue
		}
		switch DirectoryAnnouncementKind(item.GetKind()) {
		case DirectoryAnnouncementKindRepo:
			if item.GetVersion() < request.MarkerVersion {
				entryIds = append(entryIds, entry.EntryId)
			}
		case DirectoryAnnouncementKindRun:
			if !item.GetWhere().GetPrivate() {
				entryIds = append(entryIds, entry.EntryId)
			}
		}
	}
	return entryIds
}

// A wait drawn in 0 to Delay, the whole of it when no draw comes.
func (self *DirectoryErasureRunner) delay() time.Duration {
	most := self.settings.Delay
	if most <= 0 {
		return 0
	}
	draw := make([]byte, 8)
	if _, err := io.ReadFull(self.random, draw); err != nil {
		return most
	}
	return time.Duration(binary.BigEndian.Uint64(draw) % uint64(most+1))
}

// Raises directory_erasure for request once an outcome.
func (self *DirectoryErasureRunner) raiseOnce(request *DirectoryErasureRequestView, outcome string) {
	if self.raise == nil {
		return
	}
	changed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.raised[request.RequestId] == outcome || (outcome == SidecarDirectoryErasureDone && self.raised[request.RequestId] == "") {
			// done is raised only for a request this device raised pending
			return false
		}
		self.raised[request.RequestId] = outcome
		return true
	}()
	if changed {
		if err := self.raise(request.RepoId, request.RequestId, outcome); err != nil {
			self.client.log.Infof("[directory]directory_erasure was not raised: %s", err)
		}
	}
}

// One pass: see the file's header's runner, expiry, waiting, window and begun rows. On a device that is no directory
// admin it does nothing; on an admin's that is not the runner it only raises what waits past 24 h.
func (self *DirectoryErasureRunner) Pass(ctx context.Context) (*DirectoryErasurePass, error) {
	self.passLock.Lock()
	defer self.passLock.Unlock()
	pass := &DirectoryErasurePass{Erased: map[Id][]Id{}, Files: map[Id]*DirectoryErasureFilesResult{}}
	auth := self.client.auth()
	directoryId, ok := auth.Directory()
	if !ok {
		return pass, nil
	}
	admin, admins, err := self.client.directoryAdmin(auth)
	if err != nil {
		return nil, err
	}
	if !admin {
		return pass, nil
	}
	pass.Runs = self.runs(admin, admins)
	nowMillis := self.client.clock.Now().UnixMilli()
	erase := self.erase
	if erase == nil {
		erase = self.client.boundEraser()
	}
	var firstErr error
	format2 := self.client.Format2()
	if format2 && pass.Runs {
		// a person's erasure of files this device began and a kill left unfinished
		if err := self.client.resumeErasureFiles(ctx); err != nil && !errors.Is(err, ErrDirectoryErasureFilesUnbound) {
			firstErr = err
		}
	}
	// when a request's waiting work may run, drawn at the sync that first showed it, and forgotten once it ran
	dueOf := func(requestId Id) int64 {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		due, ok := self.dueMillis[requestId]
		if !ok {
			due = nowMillis + self.delay().Milliseconds()
			self.dueMillis[requestId] = due
		}
		return due
	}
	ran := func(requestId Id) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.dueMillis, requestId)
	}
	// the requests whose work waits for its delay at this pass
	delayedRequests := []*DirectoryErasureRequestView{}
	requests := self.client.ErasureRequests()
	heldRequestIds := map[Id]bool{}
	for _, request := range requests {
		heldRequestIds[request.RequestId] = true
	}
	for _, request := range requests {
		age := max(0, time.Duration(nowMillis-request.PushTimeMillis)*time.Millisecond)
		verdict := self.check(auth, request, nowMillis)
		if request.Erased {
			self.raiseOnce(request, SidecarDirectoryErasureDone)
		}
		// an erasure begun while its check held has what its ledger row owes finished whatever the check reads now,
		// which gates only what is new (the file header's begun row; QD-1167)
		switch verdict {
		case directoryErasureCheckNoRight, directoryErasureCheckLapsed:
			if !request.Erased {
				alarm := func() bool {
					self.stateLock.Lock()
					defer self.stateLock.Unlock()
					if self.refused[request.RequestId] {
						return false
					}
					self.refused[request.RequestId] = true
					return true
				}()
				if alarm {
					signerId := request.SignerSidecarId
					self.client.raise(SidecarRecordAlarmBadErasure, directoryId, &signerId)
					pass.Refused = append(pass.Refused, request.RequestId)
				}
				continue
			}
		case directoryErasureCheckSuperseded:
			pass.Superseded = append(pass.Superseded, request.RequestId)
			if !request.Erased {
				continue
			}
		case directoryErasureCheckWaits:
			if !request.Erased {
				pass.Pending = append(pass.Pending, &DirectoryErasurePending{Request: request, Age: age})
				if self.settings.PendingAlarm < age {
					self.raiseOnce(request, SidecarDirectoryErasurePending)
				}
				continue
			}
		}
		pending := func() {
			pass.Pending = append(pass.Pending, &DirectoryErasurePending{Request: request, Age: age})
			if self.settings.PendingAlarm < age {
				self.raiseOnce(request, SidecarDirectoryErasurePending)
			}
		}
		// past its sweep window, or with its check failing once an ERASE names it, a request catches no copy, and
		// format 2's half still finishes what its ledger row owes (the file header's window and begun rows; QD-1161,
		// QD-1166, QD-1167, QD-1168)
		owedOnly := request.Erased && (verdict != directoryErasureCheckPassed || self.settings.SweepWindow < age)
		if owedOnly && !format2 {
			continue
		}
		if !pass.Runs || erase == nil || firstErr != nil {
			if !request.Erased {
				pending()
			}
			continue
		}
		var entryIds []Id
		var work *directoryErasureWork
		owed := false
		if owedOnly {
			// no announce entry and nothing the sync newly shows: the ledger's work alone, the sync's files read only
			// where the ledger owes work, shows a path still owed its CLOSURE or owes the erasure's end, and then only
			// at the paths it met
			if !self.client.erasureFilesLedger(request.RequestId) {
				continue
			}
			work = self.fileCopies(request)
			work.owedOnly = true
			var waits bool
			owed, waits = self.client.erasureFilesOwed(work)
			if waits {
				pass.Waiting = append(pass.Waiting, request.RequestId)
			}
		} else {
			entryIds = self.copiesNaming(request)
			// format 2's copies: the repo file's versions below the marker, the cards naming the repo and their
			// documents
			if format2 {
				work = self.fileCopies(request)
				var waits bool
				owed, waits = self.client.erasureFilesOwed(work)
				if waits {
					pass.Waiting = append(pass.Waiting, request.RequestId)
				}
			}
		}
		if len(entryIds) == 0 && !owed {
			if !request.Erased {
				// nothing this copy reads names the repo, or what names it waits for its writer: no ERASE names the
				// request yet, so it stays pending
				pending()
			}
			continue
		}
		if owed && self.client.erasureFiles() == nil {
			// fail closed: nothing of the files is cut or erased, and the request waits
			pass.FilesUnbound = true
			owed = false
			if len(entryIds) == 0 {
				if !request.Erased {
					pending()
				}
				continue
			}
		}
		if nowMillis < dueOf(request.RequestId) {
			pass.Delayed = append(pass.Delayed, request.RequestId)
			delayedRequests = append(delayedRequests, request)
			if !request.Erased {
				pending()
			}
			continue
		}
		testHookBarrier("directory.erasure.erase.before", recordChainIdText(request.RequestId))
		for chunk := range slices.Chunk(entryIds, max(1, self.settings.EntryCount)) {
			// where format 2's half of this pass follows under the request's id, it ends the erasure after its CUT: the
			// entries' ERASEs say nothing complete (the file header's order row; QD-1158)
			result, err := erase(ctx, &RecordEraseArgs{
				LogId: directoryId, EntryIds: chunk, Reason: RecordErasureReasonRevocation, RequestId: request.RequestId.Bytes(),
				Journaled: owed,
			})
			if err != nil {
				firstErr = err
				break
			}
			pass.Erased[request.RequestId] = append(pass.Erased[request.RequestId], result.Erased...)
		}
		erasedFiles := false
		if owed && firstErr == nil {
			files, err := self.client.eraseFiles(ctx, work)
			if files != nil {
				pass.Files[request.RequestId] = files
				erasedFiles = files.erased()
			}
			if err != nil {
				firstErr = err
			}
		}
		ran(request.RequestId)
		if !request.Erased && (firstErr != nil || (len(pass.Erased[request.RequestId]) == 0 && !erasedFiles)) {
			// no ERASE of this pass names it: a CUT alone, or a card that waits for its writer
			pending()
		}
	}
	if format2 && pass.Runs && erase != nil && firstErr == nil {
		// a begun erasure whose request this copy no longer holds: its ledger row worked in the begun row's form, by the
		// repo and marker version it kept (the file header's gone row; QD-1169)
		for _, gone := range self.client.erasureFilesGone(heldRequestIds) {
			var work *directoryErasureWork
			if gone.repoId != nil {
				work = self.fileCopies(&DirectoryErasureRequestView{
					RequestId: gone.erasureId, RepoId: *gone.repoId, MarkerVersion: gone.markerVersion, Erased: true,
				})
			} else {
				// a row written before it kept them: the ledger alone, no file read
				work = newDirectoryErasureWork()
				work.erasureId, work.reason, work.requestId, work.began = gone.erasureId, gone.reason, gone.erasureId.Bytes(), true
			}
			work.owedOnly = true
			owed, waits := self.client.erasureFilesOwed(work)
			if waits {
				pass.Waiting = append(pass.Waiting, gone.erasureId)
			}
			if !owed {
				continue
			}
			if self.client.erasureFiles() == nil {
				// fail closed: nothing of the files is cut or erased
				pass.FilesUnbound = true
				continue
			}
			if nowMillis < dueOf(gone.erasureId) {
				pass.Delayed = append(pass.Delayed, gone.erasureId)
				continue
			}
			files, err := self.client.eraseFiles(ctx, work)
			if files != nil {
				pass.Files[gone.erasureId] = files
			}
			ran(gone.erasureId)
			if err != nil {
				firstErr = err
				break
			}
		}
	}
	if pass.Runs && self.expire != nil && firstErr == nil {
		entries := self.client.allEntries()
		hold := directoryAnnounceHold(entries, self.client.foldFileVersions(), nowMillis, self.settings.AnnounceHold)
		// a request whose work waits for its delay keeps its own marker: expired under a later marker, it would read
		// the request superseded with the copies it found still unerased
		delayedMarkerEntryIds := map[Id]bool{}
		for _, request := range delayedRequests {
			for _, entryId := range self.client.repoMarkerEntryIds(request.RepoId, request.MarkerVersion) {
				delayedMarkerEntryIds[entryId] = true
			}
		}
		held := func(entry *RecordReadEntry) bool {
			return delayedMarkerEntryIds[entry.EntryId] || hold(entry)
		}
		if err := self.expire(ctx, directoryId, held); err != nil {
			firstErr = err
		}
	}
	if pass.Runs && firstErr == nil {
		// the weekly admin BASE re-lists the live set (directory_retention.go)
		firstErr = self.rebase(ctx, directoryId)
	}
	if 0 < len(pass.Erased) || 0 < len(pass.Files) {
		// the copy reads its own ERASEs and rewrites at the next sync
		self.client.ViewSync()
	}
	return pass, firstErr
}

// The requests no ERASE names yet, oldest first, as this copy holds them now, with nothing erased or raised: what a
// directory admin's device names.
func (self *DirectoryErasureRunner) Pending() []*DirectoryErasurePending {
	auth := self.client.auth()
	nowMillis := self.client.clock.Now().UnixMilli()
	pending := []*DirectoryErasurePending{}
	for _, request := range self.client.ErasureRequests() {
		if request.Erased {
			continue
		}
		switch self.check(auth, request, nowMillis) {
		case directoryErasureCheckNoRight, directoryErasureCheckLapsed, directoryErasureCheckSuperseded:
			continue
		}
		pending = append(pending, &DirectoryErasurePending{Request: request, Age: max(0, time.Duration(nowMillis-request.PushTimeMillis)*time.Millisecond)})
	}
	return pending
}

// `ur status`'s directory lines on this device, with no runner made and nothing erased or raised: its own revocations
// still waiting (RevocationStatusLines), then on a directory admin's device the runner's lines (StatusLines). settings
// nil reads the defaults.
func (self *DirectoryClient) ErasureStatusLines(settings *DirectoryErasureSettings) []string {
	if settings == nil {
		settings = DefaultDirectoryErasureSettings()
	}
	lines := self.RevocationStatusLines()
	// a runner value for its reading alone: it holds no hook, eraser or timer, so it runs nothing
	reading := &DirectoryErasureRunner{client: self, settings: settings}
	lines = append(lines, reading.StatusLines()...)
	// and on a directory admin's device the oldest entry that waits for retention expiry (RECORD-M6-21)
	return append(lines, self.RetentionStatusLines(settings)...)
}

// `ur status`'s lines on a directory admin's device: each request still pending past 24 h, and the oldest waiting one
// with how many wait (§16.11's revoke and readers rows). None on a device that is no directory admin.
func (self *DirectoryErasureRunner) StatusLines() []string {
	auth := self.client.auth()
	admin, _, err := self.client.directoryAdmin(auth)
	if err != nil || !admin {
		return nil
	}
	pending := self.Pending()
	lines := []string{}
	if 0 < len(pending) {
		oldest := pending[0]
		lines = append(lines, fmt.Sprintf("directory: %d erasure request(s) wait for the erasure runner, the oldest for repo %s, %s old (request %s)",
			len(pending), oldest.Request.RepoId, directoryAgeText(oldest.Age), oldest.Request.RequestId))
	}
	for _, waiting := range pending {
		if self.settings.PendingAlarm < waiting.Age {
			lines = append(lines, fmt.Sprintf("directory: the erasure for repo %s is pending for %s, past %s (request %s, by %s)",
				waiting.Request.RepoId, directoryAgeText(waiting.Age), directoryAgeText(self.settings.PendingAlarm), waiting.Request.RequestId, waiting.Request.SignerSidecarId))
		}
	}
	return lines
}

// One index ref of the directory as its erasure reaches it: the cards ref's own index, or the streams' ur/index. The
// index's eraser of that ref (IndexEraser) with the ref's doc keys. Every push it makes takes admin.
type DirectoryErasureIndex interface {
	// The doc_key of the document registered under name on this ref (§11.14's key row).
	DocKey(name []byte) ([indexIdByteCount]byte, error)
	// The erasure's CUT on the ref: IndexEraser.Cut.
	Cut(ctx context.Context, args *IndexCutArgs) (*IndexCutResult, error)
	// The erasure's CLOSURE and ERASE pairs over the ref's index files, resumed from evs's state: IndexEraser.Rewrite.
	Rewrite(ctx context.Context, args *IndexRewriteArgs) (*IndexRewriteResult, error)
}

// What format 2's erasure asks of the directory's evs beyond DirectoryCards (§11.12's cut, rekey, versionless,
// reconcile and directory rows). Every call that changes anything takes admin, which evs checks before any commit or
// slot rewrite (I-EVS-16); a refusal is a RecordStreamRefusal by §11.8's code. Safe for concurrent use.
type DirectoryErasureFiles interface {
	// The cards ref's own index, .ur-index/ under it.
	CardsIndex(ctx context.Context, repoId Id) (DirectoryErasureIndex, error)
	// The streams' companion index, ur/index, which a CUT creates where it is absent.
	StreamsIndex(ctx context.Context, repoId Id) (DirectoryErasureIndex, error)
	// The key of every slot a stored version of each cards ref path names, a version a hold kept included: what a
	// CLOSURE of the paths lists and the ERASE after it destroys. Where the paths had more versions than one ERASE
	// takes, it destroys the older ones' keys first, by ERASEs of erasureId under note, and names those left. It fails
	// where a path's history cannot be walked whole, so no list reads complete that is not.
	CardKeys(ctx context.Context, repoId Id, erasureId Id, note []byte, paths []string) (*EvsEraseOlderResult, error)
	// A CLOSURE on the cards ref for erasureId, which its note names: write's file written again in place, by its path
	// CAS, under a fresh key in a new slot, the push listing keys for the ERASE that follows. Answers the path's new
	// version. Another push at the path is PATH_CONFLICT, with nothing rewritten.
	CloseCard(ctx context.Context, repoId Id, erasureId Id, write *DirectoryCardWrite, keys []*EvsErasedKey) (uint64, error)
	// An ERASE of args.Keys, its sealed note args.Note. Keys already gone are done.
	EraseCardKeys(ctx context.Context, repoId Id, args *EvsEraseArgs) error
	// The keys erasureId's CLOSUREs on the cards ref listed that none of its ERASEs names, by evs's state: what a
	// resume erases first (§11.12's reconcile row).
	OrphanCardKeys(ctx context.Context, repoId Id, erasureId Id) ([]*EvsErasedKey, error)
}

// What an erasure's format 2 half did at one call.
type DirectoryErasureFilesResult struct {
	ErasureId Id
	// CUTs pushed, one a ref whose set gained a document.
	CutCount int
	// The cards ref's paths rewritten under a fresh key by CLOSURE, and the cards removed as moderation.
	ClosedPaths  []string
	RemovedPaths []string
	// The paths whose standing version still holds a document: each waits for its writer.
	WaitingPaths []string
	// The paths another push changed under this call: judged again at the next sync.
	ConflictPaths []string
	// Keys the cards ref's ERASEs named, and the index refs' pairs.
	ErasedKeyCount int
	IndexPairCount int
	// An index ref's erasure set is full, a rewrite waits for its allowance, one could not prove its list whole, or
	// another erasure's CUT dropped the erasure from a ref's set again after its documents were cut there a second
	// time (QD-1160): the rest runs at a later call, past the request's sweep window too, and once the request's check
	// fails (QD-1161, QD-1167).
	IndexWaiting bool
	// An ERASE of this call said the erasure complete.
	Complete bool
}

// Whether an ERASE of the call named a key.
func (self *DirectoryErasureFilesResult) erased() bool {
	return 0 < self.ErasedKeyCount || 0 < self.IndexPairCount || self.Complete
}

// One cards ref path in an erasure's ledger.
type directoryErasurePathRow struct {
	// The highest path version this device read holding one of the erasure's documents, or took to hold one.
	Held uint64 `json:"held"`
	// The path version the last CLOSURE or removal of it left: no stored version at or below Held has a key once it
	// is above Held.
	Closed uint64 `json:"closed"`
	// The path version this device first met it at, with an earlier version taken to have held a document.
	Met uint64 `json:"met"`
}

// One erasure's format 2 half as this device left it.
type directoryErasureLedgerRow struct {
	// When this device first worked it, by which the ledger forgets it.
	TimeMillis int64  `json:"time_millis"`
	Reason     uint32 `json:"reason"`
	RequestId  []byte `json:"request_id,omitempty"`
	// A person's erasure this device began, which only it resumes; a request's is every runner's.
	Own bool `json:"own,omitempty"`
	// A revocation's repo and marker version, by which a pass reads the sync's files once the copy no longer holds the
	// request's entry (the file header's gone row; QD-1169): nil and 0 in a row written before they were kept.
	RepoId        *Id    `json:"repo_id,omitempty"`
	MarkerVersion uint64 `json:"marker_version,omitempty"`
	// A moderation's announcements its notes name, so a resumed call's ERASEs name them as its first did.
	AnnouncementIds []Id                                `json:"announcement_ids,omitempty"`
	Paths           map[string]*directoryErasurePathRow `json:"paths,omitempty"`
	// The documents its CUTs listed on each ref, by name, at their versions.
	CardsDocuments  map[string]uint64 `json:"cards_documents,omitempty"`
	StreamDocuments map[string]uint64 `json:"stream_documents,omitempty"`
	// A ref's index files are owed their rewrite since its last CUT.
	CardsRewriteOwed   bool `json:"cards_rewrite_owed,omitempty"`
	StreamsRewriteOwed bool `json:"streams_rewrite_owed,omitempty"`
	// The documents a ref's CUTs listed since its rewrite last ran through, by name, at their versions: what the
	// rewrite owed takes out, and what is cut again where a later CUT dropped the erasure from the ref's set before
	// the rewrite listed them (the file header's dropped row; QD-1160).
	CardsRewriteDocuments   map[string]uint64 `json:"cards_rewrite_documents,omitempty"`
	StreamsRewriteDocuments map[string]uint64 `json:"streams_rewrite_documents,omitempty"`
	// The documents owed a CUT on each ref, by name, at their versions: journaled as a sync finds them, before any
	// ERASE or CUT of the call, and put back where a later CUT dropped the erasure from the ref's set again after
	// this device CUT them a second time (the file header's ledger, dropped and window rows; QD-1161). A CUT listing
	// one at its version takes it off. What tells them apart from new finds, so a pass past the request's sweep
	// window CUTs these and nothing else.
	CardsUncutDocuments   map[string]uint64 `json:"cards_uncut_documents,omitempty"`
	StreamsUncutDocuments map[string]uint64 `json:"streams_uncut_documents,omitempty"`
	// A CLOSURE of the cards ref this device sent may stand with no ERASE after it: evs's state is read before
	// anything else.
	Unerased bool `json:"unerased,omitempty"`
	// Its last work ended with an ERASE that said complete, or with nothing sent by a rewrite that read it complete.
	Complete bool `json:"complete,omitempty"`
}

// The document the ledger is kept in.
type directoryErasureLedgerDocument struct {
	Version  int                                   `json:"version"`
	Erasures map[string]*directoryErasureLedgerRow `json:"erasures"`
}

// The client's format 2 erasure state.
type directoryErasureFilesState struct {
	// one erasure's files at a time
	workLock sync.Mutex

	stateLock sync.Mutex
	files     DirectoryErasureFiles
	// the binding made over the client's own evs cards binding, and the binding it was made over
	evsFiles DirectoryErasureFiles
	evsCards *DirectoryEvsCards
	rows     map[Id]*directoryErasureLedgerRow
	loaded   bool
	// the erasures whose state at evs this process has read
	resumed map[Id]bool
	// the erasure an eraseFiles call works now, whose row no keep forgets before the call is over, so none of its
	// updates makes the row again as newly begun; zero for none
	working Id
	// DirectoryErasureSettings.LedgerHold and DroppedCutCount, the runner's where one is built
	ledgerHold      time.Duration
	droppedCutCount int
}

// The client's erasure files part.
func (self *DirectoryClient) erasureFilesState() *directoryErasureFilesState {
	return self.part(directoryErasureFilesPart, func() any {
		defaults := DefaultDirectoryErasureSettings()
		return &directoryErasureFilesState{
			rows: map[Id]*directoryErasureLedgerRow{}, resumed: map[Id]bool{}, ledgerHold: defaults.LedgerHold,
			droppedCutCount: defaults.DroppedCutCount,
		}
	}).(*directoryErasureFilesState)
}

// Binds format 2's erasure to the directory's evs. With none bound, or nil, a client whose cards binding is the
// directory's own evs binding (DirectoryEvsCards) runs over that; any other client cuts, rewrites and erases nothing
// of the cards ref or the index.
func (self *DirectoryClient) BindErasureFiles(files DirectoryErasureFiles) {
	state := self.erasureFilesState()
	state.stateLock.Lock()
	defer state.stateLock.Unlock()
	state.files = files
}

// The bound binding, else one over the client's cards binding where that is the directory's evs binding, else nil.
func (self *DirectoryClient) erasureFiles() DirectoryErasureFiles {
	state := self.erasureFilesState()
	cards := self.boundCards()
	state.stateLock.Lock()
	defer state.stateLock.Unlock()
	if state.files != nil {
		return state.files
	}
	evsCards, ok := cards.(*DirectoryEvsCards)
	if !ok || evsCards == nil {
		return nil
	}
	if state.evsFiles == nil || state.evsCards != evsCards {
		files, err := NewDirectoryEvsErasure(&DirectoryEvsErasureArgs{Cards: evsCards, IsAdmin: self.erasureAdmin})
		if err != nil {
			return nil
		}
		state.evsFiles, state.evsCards = files, evsCards
	}
	return state.evsFiles
}

// Whether signer is a directory admin at the state now: which erasure set and settings versions the index's eraser
// counts.
func (self *DirectoryClient) erasureAdmin(signerSidecarId Id) bool {
	auth := self.auth()
	admins, err := auth.DirectoryAdmins(auth.Pin())
	return err == nil && slices.Contains(admins, signerSidecarId)
}

// Loads the ledger once. The caller holds state.stateLock.
func (self *DirectoryClient) loadErasureLedgerWithLock(state *directoryErasureFilesState) {
	if state.loaded {
		return
	}
	state.loaded = true
	if self.store == nil || self.store.store == nil {
		return
	}
	content, err := self.store.readFile(directoryErasureFilesStoreName)
	if err != nil || content == nil {
		return
	}
	document := &directoryErasureLedgerDocument{}
	if err := json.Unmarshal(content, document); err != nil || document.Version != directoryErasureFilesStoreVersion {
		// unreadable: each erasure is read again from the copy and from evs's state, and repeats at most one rewrite
		self.log.Warningf("[directory]the kept erasure files do not read")
		return
	}
	for text, row := range document.Erasures {
		if erasureId, err := directoryParseIdText(text); err == nil && row != nil {
			state.rows[erasureId] = row
		}
	}
}

// Keeps the ledger, less the erasures with nothing owed first worked past the ledger's hold ago: a path still owed its
// CLOSURE keeps its row, which a pass past the request's sweep window rewrites once its writer has (QD-1166), and so
// does an erasure's end still owed (QD-1168), and the row of the erasure a call works now. The caller holds
// state.stateLock.
func (self *DirectoryClient) keepErasureLedgerWithLock(state *directoryErasureFilesState) error {
	forgetMillis := self.clock.Now().UnixMilli() - state.ledgerHold.Milliseconds()
	document := &directoryErasureLedgerDocument{Version: directoryErasureFilesStoreVersion, Erasures: map[string]*directoryErasureLedgerRow{}}
	for erasureId, row := range state.rows {
		if erasureId != state.working && row.TimeMillis < forgetMillis && !row.owes() && !row.closureOwed() && !row.endOwed() {
			delete(state.rows, erasureId)
			continue
		}
		document.Erasures[recordChainIdText(erasureId)] = row
	}
	if self.store == nil || self.store.store == nil {
		return nil
	}
	return self.store.writeDocument(directoryErasureFilesStoreName, document)
}

// One cards ref file an erasure reads: the version the copy accepted, and the sidecar whose Signed it is.
type directoryErasureFile struct {
	file       *DirectoryCardFile
	rightfulId Id
}

// What one erasure finds of its announcement, or of the copies naming its repo, on format 2's carriers at one sync.
type directoryErasureWork struct {
	erasureId Id
	reason    RecordErasureReason
	// a revocation's request, whose id the erasure's is, with its repo and marker version; zero for a person's erasure
	requestId     []byte
	repoId        Id
	markerVersion uint64
	// a person's erasure this device began
	own bool
	// a moderation's announcements, taken off the cards holding them, which its notes name (the file's header's note
	// row)
	announcementIds []Id
	// some device's ERASE names the erasure already: its state at evs is read before anything else
	began bool
	// each document's name and the newest version erased, on the cards ref's index and on ur/index
	cardsDocuments  map[string]uint64
	streamDocuments map[string]uint64
	// the files whose standing version holds a document, and those an earlier version of which did
	holding []*directoryErasureFile
	held    []*directoryErasureFile
	// a holding card goes by moderation's removal; false waits for its writer
	remove bool
	// past the request's sweep window, or its check failing once an ERASE names it: the call sends only what the
	// ledger owes, the CLOSUREs of the paths it met and the end that follows them among it, and of what the sync
	// showed reads only the paths the ledger met (the file header's window and begun rows)
	owedOnly bool
}

// A work with nothing found yet.
func newDirectoryErasureWork() *directoryErasureWork {
	return &directoryErasureWork{cardsDocuments: map[string]uint64{}, streamDocuments: map[string]uint64{}}
}

// Whether the sync showed any copy on format 2's carriers.
func (self *directoryErasureWork) found() bool {
	return 0 < len(self.cardsDocuments) || 0 < len(self.streamDocuments) || 0 < len(self.holding) || 0 < len(self.held)
}

// Lists the announcement document an announce entry folded into on ur/index, at the entry's item's version.
func (self *directoryErasureWork) addStreamDocument(entry *RecordReadEntry, item *protocol.Announcement) {
	writerId := recordIdOf(entry.Header.Header.GetWriterSidecarId())
	name := string(directoryIndexAnnouncementName(DirectoryAnnouncementKind(item.GetKind()), writerId, recordIdOf(item.GetAnnouncementId())))
	self.streamDocuments[name] = max(self.streamDocuments[name], item.GetVersion())
}

// The sealed note of the erasure's ERASEs: its ErasureBody, naming its reason, any request and a moderation's
// announcements.
func (self *directoryErasureWork) note() ([]byte, error) {
	body := &protocol.ErasureBody{ErasureId: self.erasureId.Bytes(), Reason: uint32(self.reason), RequestId: self.requestId}
	for _, announcementId := range self.announcementIds {
		body.AnnouncementIds = append(body.AnnouncementIds, announcementId.Bytes())
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(body)
}

// The sidecar whose Signed a standing card or repo file is.
func directoryErasureRightful(taken *directoryAcceptedFile) Id {
	if taken.repo != nil {
		return recordIdOf(taken.repo.Signed.GetSignerId())
	}
	sidecarId, _ := directoryCardPathSidecar(taken.file.Path)
	return sidecarId
}

// Adds to work what the cards ref holds of announcement id: each card holding an item of that id, taken whole, and
// the repo file whose marker stands over it. True where the announcement itself stands on a repo file, which an
// eraser neither rewrites nor removes.
func (self *DirectoryClient) announcementFiles(id Id, work *directoryErasureWork) bool {
	standingRepoFile := false
	for _, taken := range self.files().standing() {
		erasureFile := &directoryErasureFile{file: taken.file, rightfulId: directoryErasureRightful(taken)}
		switch {
		case taken.card != nil:
			holds := false
			for _, item := range taken.card.Card.GetItems() {
				if recordIdOf(item.GetAnnouncementId()) != id {
					continue
				}
				name := string(directoryIndexAnnouncementName(DirectoryAnnouncementKind(item.GetKind()), erasureFile.rightfulId, id))
				work.cardsDocuments[name] = max(work.cardsDocuments[name], item.GetVersion())
				holds = true
			}
			if holds {
				work.holding = append(work.holding, erasureFile)
			}
		case taken.repo != nil:
			item := taken.repo.File.GetItem()
			if recordIdOf(item.GetAnnouncementId()) != id {
				continue
			}
			if !item.GetWhere().GetPrivate() {
				standingRepoFile = true
				continue
			}
			if 1 < item.GetVersion() {
				// the versions below the marker held the announcement
				name := string(directoryIndexAnnouncementName(DirectoryAnnouncementKindRepo, erasureFile.rightfulId, id))
				work.cardsDocuments[name] = max(work.cardsDocuments[name], item.GetVersion()-1)
				work.held = append(work.held, erasureFile)
			}
		}
	}
	return standingRepoFile
}

// What a request finds on format 2's carriers at this sync: the repo's file once its marker stands, the versions
// below the marker its document's; each card holding a run that names the repo, holding it still where the run is
// not private, held by an earlier version where its writer wrote it private at a raised version, and at a path the
// ledger met still owed its CLOSURE, held by an earlier version where its standing version names the repo in no run,
// its writer having left the run out (§16.11's closure row); and the documents the request's announce entries folded
// into on ur/index.
func (self *DirectoryErasureRunner) fileCopies(request *DirectoryErasureRequestView) *directoryErasureWork {
	owedPaths := self.client.erasureFilesClosurePaths(request.RequestId)
	work := newDirectoryErasureWork()
	work.erasureId = request.RequestId
	work.reason = RecordErasureReasonRevocation
	work.requestId = request.RequestId.Bytes()
	work.repoId, work.markerVersion = request.RepoId, request.MarkerVersion
	work.began = request.Erased
	repoPath := DirectoryRepoPath(request.RepoId)
	for _, taken := range self.client.files().standing() {
		erasureFile := &directoryErasureFile{file: taken.file, rightfulId: directoryErasureRightful(taken)}
		switch {
		case taken.card != nil:
			holds, held := false, false
			for _, item := range taken.card.Card.GetItems() {
				if DirectoryAnnouncementKind(item.GetKind()) != DirectoryAnnouncementKindRun || recordIdOf(item.GetWhere().GetRepoId()) != request.RepoId {
					continue
				}
				name := string(directoryIndexAnnouncementName(DirectoryAnnouncementKindRun, erasureFile.rightfulId, recordIdOf(item.GetAnnouncementId())))
				switch {
				case !item.GetWhere().GetPrivate():
					work.cardsDocuments[name] = max(work.cardsDocuments[name], item.GetVersion())
					holds = true
				case 1 < item.GetVersion():
					// written private at a raised version: the versions below it named the repo
					work.cardsDocuments[name] = max(work.cardsDocuments[name], item.GetVersion()-1)
					held = true
				}
			}
			switch {
			case holds:
				work.holding = append(work.holding, erasureFile)
			case held, owedPaths[taken.file.Path]:
				work.held = append(work.held, erasureFile)
			}
		case taken.repo != nil && taken.file.Path == repoPath:
			item := taken.repo.File.GetItem()
			if !item.GetWhere().GetPrivate() || item.GetVersion() < request.MarkerVersion {
				continue
			}
			if 1 < request.MarkerVersion {
				name := string(directoryIndexAnnouncementName(DirectoryAnnouncementKindRepo, erasureFile.rightfulId, DirectoryRepoAnnouncementId(request.RepoId)))
				work.cardsDocuments[name] = max(work.cardsDocuments[name], request.MarkerVersion-1)
			}
			work.held = append(work.held, erasureFile)
		}
	}
	for _, entry := range self.client.entriesOfKinds(RecordKindAnnounce) {
		if (entry.State != RecordEntryLive && entry.State != RecordEntryArchived) || entry.Body == nil || entry.BodyInvalid {
			continue
		}
		item, err := DirectoryDecodeAnnouncement(entry.Body)
		if err != nil || recordIdOf(item.GetWhere().GetRepoId()) != request.RepoId {
			continue
		}
		switch DirectoryAnnouncementKind(item.GetKind()) {
		case DirectoryAnnouncementKindRepo:
			if item.GetVersion() < request.MarkerVersion {
				work.addStreamDocument(entry, item)
			}
		case DirectoryAnnouncementKindRun:
			if !item.GetWhere().GetPrivate() {
				work.addStreamDocument(entry, item)
			}
		}
	}
	return work
}

// The ledger's row of an erasure's path, made where absent.
func (self *directoryErasureLedgerRow) path(path string) *directoryErasurePathRow {
	if self.Paths == nil {
		self.Paths = map[string]*directoryErasurePathRow{}
	}
	row, ok := self.Paths[path]
	if !ok {
		row = &directoryErasurePathRow{}
		self.Paths[path] = row
	}
	return row
}

// Whether a stored version of the path at or below Held still has its key: the path is owed a CLOSURE.
func (self *directoryErasurePathRow) owesClosure() bool {
	return 0 < self.Held && self.Closed <= self.Held
}

// Notes a file the sync showed, and answers whether its path is owed a CLOSURE: a stored version at or below Held
// still has its key. A standing version another sidecar than its rightful writer pushed is an admin's CLOSURE, so
// the path reads rewritten there; a file first met with nothing rewritten is taken to have held the document at the
// version below its standing one, none where it has only one.
func (self *directoryErasureLedgerRow) noteHeld(erasureFile *directoryErasureFile) bool {
	row := self.path(erasureFile.file.Path)
	if erasureFile.file.SignerSidecarId != erasureFile.rightfulId {
		row.Closed = max(row.Closed, erasureFile.file.Version)
	}
	if row.Met == 0 {
		row.Met = erasureFile.file.Version
		if row.Closed == 0 {
			row.Held = max(row.Held, erasureFile.file.Version-1)
		}
	}
	return row.owesClosure()
}

// Notes a file whose standing version holds a document.
func (self *directoryErasureLedgerRow) noteHolding(erasureFile *directoryErasureFile) {
	row := self.path(erasureFile.file.Path)
	row.Held = max(row.Held, erasureFile.file.Version)
}

// Whether a sync before showed the erasure the path's file: what a call past the request's sweep window, or for a
// request whose check fails, reads of the files its sync shows (the file header's window and begun rows).
func (self *directoryErasureLedgerRow) met(path string) bool {
	_, ok := self.Paths[path]
	return ok
}

// Whether the row owes work that no copy found at the sync is needed for: a ref's rewrite, the ERASE after a CLOSURE of
// this device, or the CUT of a document it holds owed one (the file header's window row). A row owing none, with no
// path it met still owed a CLOSURE (closureOwed), is forgotten once past the ledger's hold.
func (self *directoryErasureLedgerRow) owes() bool {
	return self.CardsRewriteOwed || self.StreamsRewriteOwed || self.Unerased || 0 < len(self.CardsUncutDocuments) ||
		0 < len(self.StreamsUncutDocuments)
}

// Whether a path the row met is still owed a CLOSURE, a card waiting for its writer among them: a stored version at or
// below its Held still has its key. What a pass past the request's sweep window reads the sync's files for, to rewrite
// such a path once its writer has (the file header's window row; QD-1166).
func (self *directoryErasureLedgerRow) closureOwed() bool {
	for _, row := range self.Paths {
		if row.owesClosure() {
			return true
		}
	}
	return false
}

// Whether the erasure's work here is over with nothing of it said complete: every path the row met reads rewritten, by
// this erasure's CLOSURE or another erasure's, nothing else is owed, and neither an ERASE of this device's work nor a
// rewrite's reading since said it complete, while a CUT of it listed documents a ref rewrite can end it on. What a
// pass past the request's sweep window, or for a request whose check fails, ends by a ref rewrite's completion ERASE
// (the file header's window row; QD-1168).
func (self *directoryErasureLedgerRow) endOwed() bool {
	return !self.Complete && 0 < len(self.Paths) && !self.owes() && !self.closureOwed() &&
		(0 < len(self.CardsDocuments) || 0 < len(self.StreamDocuments))
}

// The documents the CUTs listed on a ref, the cards ref's own index where cards and else ur/index, and those listed
// since its rewrite last ran through, each made where absent.
func (self *directoryErasureLedgerRow) refDocuments(cards bool) (map[string]uint64, map[string]uint64) {
	if cards {
		if self.CardsDocuments == nil {
			self.CardsDocuments = map[string]uint64{}
		}
		if self.CardsRewriteDocuments == nil {
			self.CardsRewriteDocuments = map[string]uint64{}
		}
		return self.CardsDocuments, self.CardsRewriteDocuments
	}
	if self.StreamDocuments == nil {
		self.StreamDocuments = map[string]uint64{}
	}
	if self.StreamsRewriteDocuments == nil {
		self.StreamsRewriteDocuments = map[string]uint64{}
	}
	return self.StreamDocuments, self.StreamsRewriteDocuments
}

// The documents owed a CUT on a ref, made where absent.
func (self *directoryErasureLedgerRow) uncutDocuments(cards bool) map[string]uint64 {
	if cards {
		if self.CardsUncutDocuments == nil {
			self.CardsUncutDocuments = map[string]uint64{}
		}
		return self.CardsUncutDocuments
	}
	if self.StreamsUncutDocuments == nil {
		self.StreamsUncutDocuments = map[string]uint64{}
	}
	return self.StreamsUncutDocuments
}

// Journals each document of found that no CUT of this device listed on the ref at its version as owed a CUT there,
// before anything of the call is sent (the file header's ledger row).
func (self *directoryErasureLedgerRow) noteFound(cards bool, found map[string]uint64) {
	listed, _ := self.refDocuments(cards)
	uncut := self.uncutDocuments(cards)
	for name, version := range found {
		if listed[name] < version {
			uncut[name] = max(uncut[name], version)
		}
	}
}

// The documents owed a CUT on the ref, in name order, with the version each is cut at.
func (self *directoryErasureLedgerRow) owedCuts(cards bool) ([]string, map[string]uint64) {
	listed, _ := self.refDocuments(cards)
	names := []string{}
	versions := map[string]uint64{}
	for name, version := range self.uncutDocuments(cards) {
		if listed[name] < version {
			names = append(names, name)
			versions[name] = version
		}
	}
	slices.Sort(names)
	return names, versions
}

// Notes a CUT on a ref that listed names at their versions: the ref's rewrite is owed, and takes them out, and none of
// them is owed a CUT at or below the version listed.
func (self *directoryErasureLedgerRow) noteCut(cards bool, names []string, versions map[string]uint64) {
	listed, owed := self.refDocuments(cards)
	uncut := self.uncutDocuments(cards)
	for _, name := range names {
		listed[name] = versions[name]
		owed[name] = max(owed[name], versions[name])
		if uncut[name] <= versions[name] {
			delete(uncut, name)
		}
	}
	if cards {
		self.CardsRewriteOwed = true
	} else {
		self.StreamsRewriteOwed = true
	}
	self.Complete = false
}

// Notes a ref's rewrite run through: nothing of it is owed.
func (self *directoryErasureLedgerRow) noteRewritten(cards bool) {
	if cards {
		self.CardsRewriteOwed, self.CardsRewriteDocuments = false, nil
	} else {
		self.StreamsRewriteOwed, self.StreamsRewriteDocuments = false, nil
	}
}

// Puts the documents a ref's CUTs listed since its rewrite last ran through back uncut, owed a CUT again, where a later
// CUT dropped the erasure from the ref's set again before the rewrite listed them (the file header's dropped row;
// QD-1160): the next sync cuts them again, as one a full set refused, whether or not it finds them, past the request's
// sweep window and once its check fails too (QD-1161, QD-1167), and the rewrite stays owed.
func (self *directoryErasureLedgerRow) noteDropped(cards bool) {
	listed, owed := self.refDocuments(cards)
	uncut := self.uncutDocuments(cards)
	for name, version := range owed {
		if listed[name] <= version {
			delete(listed, name)
			uncut[name] = max(uncut[name], version)
		}
	}
	if cards {
		self.CardsRewriteDocuments = nil
	} else {
		self.StreamsRewriteDocuments = nil
	}
}

// The erasure's row, made where absent with work's reason and request. The caller holds state.stateLock.
func (self *DirectoryClient) erasureLedgerRowWithLock(state *directoryErasureFilesState, work *directoryErasureWork) *directoryErasureLedgerRow {
	self.loadErasureLedgerWithLock(state)
	row, ok := state.rows[work.erasureId]
	if !ok {
		row = &directoryErasureLedgerRow{
			TimeMillis: self.clock.Now().UnixMilli(), Reason: uint32(work.reason), RequestId: bytes.Clone(work.requestId), Own: work.own,
			AnnouncementIds: slices.Clone(work.announcementIds), CardsDocuments: map[string]uint64{}, StreamDocuments: map[string]uint64{},
		}
		if work.began {
			// another device began it: its CUTs may stand with rewrites owed, which each ref's rewrite reads from evs
			row.CardsRewriteOwed = true
			row.StreamsRewriteOwed = true
		}
		state.rows[work.erasureId] = row
	}
	if row.CardsDocuments == nil {
		row.CardsDocuments = map[string]uint64{}
	}
	if row.StreamDocuments == nil {
		row.StreamDocuments = map[string]uint64{}
	}
	if row.RepoId == nil && work.repoId != (Id{}) {
		repoId := work.repoId
		row.RepoId, row.MarkerVersion = &repoId, work.markerVersion
	}
	return row
}

// Whether work leaves this device anything to send, and whether a file waits for its writer: read against the
// ledger, which takes note of what the sync showed, each document no CUT of this device listed journaled owed a CUT
// before the pass's ERASEs of the announce entries that showed it (the file header's ledger row). With work.owedOnly
// nothing new is noted: no row is made, no document journaled and no path the ledger has not met read, and once every
// path it met reads rewritten the erasure's end is something to send (the file header's window and begun rows).
// Nothing is sent.
func (self *DirectoryClient) erasureFilesOwed(work *directoryErasureWork) (bool, bool) {
	state := self.erasureFilesState()
	state.stateLock.Lock()
	defer state.stateLock.Unlock()
	self.loadErasureLedgerWithLock(state)
	if _, ok := state.rows[work.erasureId]; !ok && (work.owedOnly || (!work.found() && !work.began)) {
		// nothing on format 2's carriers, and nothing begun, or nothing the ledger owes: no row is made
		return false, false
	}
	row := self.erasureLedgerRowWithLock(state, work)
	var owed bool
	if work.owedOnly {
		owed = row.owes()
	} else {
		row.noteFound(true, work.cardsDocuments)
		row.noteFound(false, work.streamDocuments)
		owed = row.owes() || (work.began && !state.resumed[work.erasureId])
	}
	for _, held := range work.held {
		if work.owedOnly && !row.met(held.file.Path) {
			// first met past the window, or after the check failed: none of the erasure's
			continue
		}
		owed = row.noteHeld(held) || owed
	}
	waits := false
	for _, holding := range work.holding {
		if work.owedOnly && !row.met(holding.file.Path) {
			continue
		}
		row.noteHolding(holding)
		if work.remove && !work.owedOnly {
			owed = true
		} else {
			waits = true
		}
	}
	if work.owedOnly && row.endOwed() {
		owed = true
	}
	if err := self.keepErasureLedgerWithLock(state); err != nil {
		self.log.Warningf("[directory]the erasure files were not kept: %s", err)
	}
	return owed, waits
}

// Whether the erasure's ledger row, with nothing the sync showed read or noted, owes work that no copy found at the sync
// is needed for (owes), shows a path it met still owed a CLOSURE (closureOwed) or owes the erasure's end (endOwed):
// what a pass past the request's sweep window, or for a request whose check fails, reads the sync's files for (the
// file header's window and begun rows). A request this device holds no row of shows none.
func (self *DirectoryClient) erasureFilesLedger(erasureId Id) bool {
	state := self.erasureFilesState()
	state.stateLock.Lock()
	defer state.stateLock.Unlock()
	self.loadErasureLedgerWithLock(state)
	row, ok := state.rows[erasureId]
	return ok && (row.owes() || row.closureOwed() || row.endOwed())
}

// One begun erasure of this device's ledger whose request the copy no longer holds.
type directoryErasureGone struct {
	erasureId Id
	reason    RecordErasureReason
	// the repo and marker version its row kept; nil and 0 in a row written before they were kept
	repoId        *Id
	markerVersion uint64
}

// The begun erasures this device's ledger holds for a request not among held, which an ERASE names and whose row shows
// work for the begun row's form: owed work, a path owed a CLOSURE or the erasure's end (the file header's gone row;
// QD-1169). A row that kept no repo while a path it met is owed a CLOSURE, which only a read of the sync's files judges,
// is left as it is.
func (self *DirectoryClient) erasureFilesGone(held map[Id]bool) []*directoryErasureGone {
	erased := self.erasedRequests()
	state := self.erasureFilesState()
	state.stateLock.Lock()
	defer state.stateLock.Unlock()
	self.loadErasureLedgerWithLock(state)
	gone := []*directoryErasureGone{}
	for _, erasureId := range slices.SortedFunc(maps.Keys(state.rows), func(a Id, b Id) int { return a.Cmp(b) }) {
		row := state.rows[erasureId]
		if row.Own || len(row.RequestId) != len(Id{}) || recordIdOf(row.RequestId) != erasureId || held[erasureId] {
			continue
		}
		if _, ok := erased[erasureId]; !ok {
			continue
		}
		if !row.owes() && !row.closureOwed() && !row.endOwed() {
			continue
		}
		if row.RepoId == nil && row.closureOwed() {
			continue
		}
		each := &directoryErasureGone{erasureId: erasureId, reason: RecordErasureReason(row.Reason), markerVersion: row.MarkerVersion}
		if row.RepoId != nil {
			repoId := *row.RepoId
			each.repoId = &repoId
		}
		gone = append(gone, each)
	}
	return gone
}

// The cards ref paths the erasure's ledger row met that are still owed a CLOSURE; none where this device holds no row.
func (self *DirectoryClient) erasureFilesClosurePaths(erasureId Id) map[string]bool {
	state := self.erasureFilesState()
	state.stateLock.Lock()
	defer state.stateLock.Unlock()
	self.loadErasureLedgerWithLock(state)
	paths := map[string]bool{}
	if row, ok := state.rows[erasureId]; ok {
		for path, pathRow := range row.Paths {
			if pathRow.owesClosure() {
				paths[path] = true
			}
		}
	}
	return paths
}

// Runs fn on the erasure's row and keeps the ledger.
func (self *DirectoryClient) updateErasureLedger(work *directoryErasureWork, fn func(row *directoryErasureLedgerRow)) error {
	state := self.erasureFilesState()
	state.stateLock.Lock()
	defer state.stateLock.Unlock()
	fn(self.erasureLedgerRowWithLock(state, work))
	return self.keepErasureLedgerWithLock(state)
}

// Format 2's half of one erasure: see the file's header's order, files, ledger, resume, window and begun rows. It sends
// what the ledger shows owed of work and no more, so a call that follows a finished one sends nothing; past the
// request's sweep window, or for a request whose check fails (work.owedOnly), it sends only what the ledger owed before
// the call, with the CLOSUREs of the paths it met that their writers rewrote and, once every one reads rewritten, the
// erasure's end. On an error what committed stands and the next call carries on from the ledger and evs's state.
func (self *DirectoryClient) eraseFiles(ctx context.Context, work *directoryErasureWork) (*DirectoryErasureFilesResult, error) {
	state := self.erasureFilesState()
	state.workLock.Lock()
	defer state.workLock.Unlock()
	working := func(erasureId Id) {
		state.stateLock.Lock()
		defer state.stateLock.Unlock()
		state.working = erasureId
	}
	working(work.erasureId)
	defer working(Id{})
	result := &DirectoryErasureFilesResult{ErasureId: work.erasureId}
	if self.readOnly {
		return result, ErrDirectoryReadOnly
	}
	files := self.erasureFiles()
	if files == nil {
		return result, ErrDirectoryErasureFilesUnbound
	}
	auth := self.auth()
	directoryId, ok := auth.Directory()
	if !ok {
		return result, ErrDirectoryNone
	}
	note, err := work.note()
	if err != nil {
		return result, err
	}
	barrierKey := recordChainIdText(work.erasureId)

	// what the ledger shows owed, read once: the documents owed a CUT, those the sync found journaled first, and the
	// files owed a CLOSURE. Past the request's sweep window, or for a request whose check fails, nothing the sync found
	// is journaled and of its files only the paths the ledger met are noted (the file header's window and begun rows)
	var uncutCards, uncutStreams []string
	var cardsVersions, streamsVersions map[string]uint64
	closes := []*directoryErasureFile{}
	removes := []*directoryErasureFile{}
	resume := false
	rewriteOwed := false
	err = func() error {
		state.stateLock.Lock()
		defer state.stateLock.Unlock()
		row := self.erasureLedgerRowWithLock(state, work)
		if !work.owedOnly {
			row.noteFound(true, work.cardsDocuments)
			row.noteFound(false, work.streamDocuments)
		}
		uncutCards, cardsVersions = row.owedCuts(true)
		uncutStreams, streamsVersions = row.owedCuts(false)
		for _, held := range work.held {
			if work.owedOnly && !row.met(held.file.Path) {
				// first met past the window, or after the check failed: none of the erasure's
				continue
			}
			if row.noteHeld(held) {
				closes = append(closes, held)
			}
		}
		for _, holding := range work.holding {
			if work.owedOnly && !row.met(holding.file.Path) {
				continue
			}
			row.noteHolding(holding)
			if work.remove && !work.owedOnly {
				removes = append(removes, holding)
			} else {
				result.WaitingPaths = append(result.WaitingPaths, holding.file.Path)
			}
		}
		resume = row.Unerased || !state.resumed[work.erasureId]
		rewriteOwed = row.CardsRewriteOwed || row.StreamsRewriteOwed
		return self.keepErasureLedgerWithLock(state)
	}()
	if err != nil {
		return result, err
	}
	eraseKeys := func(keys []*EvsErasedKey, complete bool) error {
		if len(keys) == 0 {
			return nil
		}
		if err := files.EraseCardKeys(ctx, directoryId, &EvsEraseArgs{ErasureId: work.erasureId, Keys: keys, Complete: complete, Note: note}); err != nil {
			return err
		}
		result.ErasedKeyCount += len(keys)
		result.Complete = result.Complete || complete
		return nil
	}

	// the keys the ERASE after path's CLOSURE or removal takes, older versions' past one ERASE's destroyed
	keysOf := func(path string) ([]*EvsErasedKey, error) {
		left, err := files.CardKeys(ctx, directoryId, work.erasureId, note, []string{path})
		if err != nil {
			return nil, err
		}
		result.ErasedKeyCount += left.ErasedKeyCount
		return left.Keys, nil
	}

	// the reconcile row: an ERASE first for each CLOSURE of the cards ref no ERASE followed, by evs's state, once a
	// process an erasure and whenever a CLOSURE of this device may stand alone. Where nothing else of the erasure is
	// owed at this call, as after a kill between its last CLOSURE and that CLOSURE's ERASE, that ERASE says it complete
	// (QD-1132), as the index's eraser's orphaned CLOSURE's does: no later ERASE is left to say it
	if resume {
		orphans, err := files.OrphanCardKeys(ctx, directoryId, work.erasureId)
		if err != nil {
			return result, err
		}
		last := len(uncutCards) == 0 && len(uncutStreams) == 0 && len(closes) == 0 && len(removes) == 0 &&
			len(result.WaitingPaths) == 0 && !rewriteOwed
		if err := eraseKeys(orphans, last); err != nil {
			return result, err
		}
		if err := self.updateErasureLedger(work, func(row *directoryErasureLedgerRow) { row.Unerased = false }); err != nil {
			return result, err
		}
		func() {
			state.stateLock.Lock()
			defer state.stateLock.Unlock()
			state.resumed[work.erasureId] = true
		}()
	}

	// a CUT on a ref through its eraser, listing names at their versions
	cutOn := func(eraser DirectoryErasureIndex, names []string, versions map[string]uint64) error {
		documents := make([]*IndexCutDocument, 0, len(names))
		for _, name := range names {
			key, err := eraser.DocKey([]byte(name))
			if err != nil {
				return err
			}
			documents = append(documents, &IndexCutDocument{Key: key, Version: versions[name]})
		}
		testHookBarrier("directory.erasure.cut.before", barrierKey)
		cutResult, err := eraser.Cut(ctx, &IndexCutArgs{ErasureId: work.erasureId, Documents: documents})
		if err != nil {
			return err
		}
		if cutResult != nil && cutResult.Pushed {
			result.CutCount += 1
		}
		return nil
	}
	// the fence: a CUT a ref listing the documents, before any CLOSURE and any list of index files
	cut := func(names []string, versions map[string]uint64, index func(ctx context.Context, repoId Id) (DirectoryErasureIndex, error), cards bool) error {
		if len(names) == 0 {
			return nil
		}
		eraser, err := index(ctx, directoryId)
		if err != nil {
			return err
		}
		if err := cutOn(eraser, names, versions); err != nil {
			return err
		}
		return self.updateErasureLedger(work, func(row *directoryErasureLedgerRow) {
			row.noteCut(cards, names, versions)
		})
	}
	for _, each := range []struct {
		names    []string
		versions map[string]uint64
		index    func(ctx context.Context, repoId Id) (DirectoryErasureIndex, error)
		cards    bool
	}{
		{names: uncutCards, versions: cardsVersions, index: files.CardsIndex, cards: true},
		{names: uncutStreams, versions: streamsVersions, index: files.StreamsIndex, cards: false},
	} {
		if err := cut(each.names, each.versions, each.index, each.cards); err != nil {
			if errors.Is(err, ErrIndexErasureSetFull) {
				// the CUT waits while pending erasures finish, and with it everything it fences (§11.12's cut row), its
				// documents owed a CUT in the ledger, past the request's sweep window too
				result.IndexWaiting = true
				return result, nil
			}
			return result, err
		}
	}

	var cardsOwed, streamsOwed bool
	func() {
		state.stateLock.Lock()
		defer state.stateLock.Unlock()
		row := self.erasureLedgerRowWithLock(state, work)
		cardsOwed, streamsOwed = row.CardsRewriteOwed, row.StreamsRewriteOwed
	}()
	// whether an ERASE may yet say the erasure complete: no file waits for its writer, and none met a conflict
	settled := func() bool {
		return len(result.WaitingPaths) == 0 && len(result.ConflictPaths) == 0
	}

	// each ref's index files: the eraser's CLOSURE and ERASE pairs, which read their own progress from evs's state.
	// Asked to end the erasure, a rewrite that finds no file holding a listed version, or whose orphaned CLOSURE's ERASE
	// found its keys gone, has no ERASE with a key left to say complete: it ends the erasure by a completion ERASE
	// (QD-1132, QD-1137), as the record's and mail's erasers do. Every rewrite the ledger owes follows a CUT, this
	// device's or the device's that began the erasure, which may have listed documents again after the erasure was
	// complete, as the 30-day sweep cuts a later-signed card: it lists before it trusts a complete it reads (the file
	// header's complete row; QD-1158). True where a CUT of the erasure stands on the ref.
	//
	// A rewrite that finds the erasure off the ref's set while the ledger holds documents a CUT of this device listed
	// there since the ref's rewrite last ran through lists nothing of them: another erasure's CUT dropped it in between
	// (the file header's dropped row; QD-1160). They are CUT again, adding the erasure back at the head's epoch, and
	// the ref rewritten again, DroppedCutCount times (once); off the set after that, they go back uncut and the call
	// waits, saying nothing complete. A CUT again that the set cannot hold answers ErrIndexErasureSetFull, the
	// documents back uncut.
	// a rewrite of this call read the erasure complete, by an ERASE of its own or one before
	readDone := false
	rewrite := func(index func(ctx context.Context, repoId Id) (DirectoryErasureIndex, error), cards bool, complete bool) (bool, error) {
		eraser, err := index(ctx, directoryId)
		if err != nil {
			return false, err
		}
		var documents map[string]uint64
		var droppedCutCount int
		func() {
			state.stateLock.Lock()
			defer state.stateLock.Unlock()
			_, owed := self.erasureLedgerRowWithLock(state, work).refDocuments(cards)
			documents, droppedCutCount = maps.Clone(owed), state.droppedCutCount
		}()
		for recuts := 0; ; recuts += 1 {
			rewritten, err := eraser.Rewrite(ctx, &IndexRewriteArgs{
				ErasureId: work.erasureId, Complete: complete, Note: note, Completion: complete, Relisted: true,
			})
			if err != nil && !errors.Is(err, ErrIndexEraseNotCut) {
				return true, err
			}
			// ErrIndexEraseNotCut: no CUT of the erasure stands on this ref, nothing of it listed there
			cut := err == nil
			if rewritten != nil {
				result.IndexPairCount += rewritten.PairCount
				result.Complete = result.Complete || rewritten.Completed
				readDone = readDone || (rewritten.Erasure != nil && rewritten.Erasure.State == SidecarErasureDone)
			}
			// off the set after a CUT of this device listed documents there: complete when another erasure's CUT
			// dropped it, or opened again by an ERASE after that CUT read it complete
			dropped := 0 < len(documents) && (!cut || (rewritten != nil && rewritten.Dropped))
			switch {
			case dropped && recuts < droppedCutCount:
				cutErr := cutOn(eraser, slices.Sorted(maps.Keys(documents)), documents)
				if errors.Is(cutErr, ErrIndexErasureSetFull) {
					// back uncut: the next sync's CUT waits on the set as a first CUT does
					if err := self.updateErasureLedger(work, func(row *directoryErasureLedgerRow) { row.noteDropped(cards) }); err != nil {
						return false, err
					}
					return false, cutErr
				}
				if cutErr != nil {
					return true, cutErr
				}
				continue
			case dropped:
				result.IndexWaiting = true
				return false, self.updateErasureLedger(work, func(row *directoryErasureLedgerRow) { row.noteDropped(cards) })
			case cut && rewritten != nil && (rewritten.Unproven || (rewritten.Erasure != nil && rewritten.Erasure.State == SidecarErasureWaiting)):
				result.IndexWaiting = true
				return true, nil
			}
			return cut, self.updateErasureLedger(work, func(row *directoryErasureLedgerRow) { row.noteRewritten(cards) })
		}
	}
	// a CUT again that the set could not hold waits while pending erasures finish, and with it everything it fences
	// (§11.12's cut row), as the call's first CUTs do
	stopped := func(err error) (*DirectoryErasureFilesResult, error) {
		if errors.Is(err, ErrIndexErasureSetFull) {
			result.IndexWaiting = true
			return result, nil
		}
		return result, err
	}
	// the erasure's last ERASE says it complete: a file's, whose keys always stand, where a file is rewritten or
	// removed at this call, else the rewrite's of the last ref a CUT of it stands on
	fileCount := len(closes) + len(removes)
	ends := func() bool {
		return fileCount == 0 && !result.IndexWaiting && settled()
	}
	cardsCut := false
	if cardsOwed {
		cut, err := rewrite(files.CardsIndex, true, fileCount == 0 && !streamsOwed && settled())
		if err != nil {
			return stopped(err)
		}
		cardsCut = cut
	}
	if streamsOwed {
		cut, err := rewrite(files.StreamsIndex, false, ends())
		if err != nil {
			return stopped(err)
		}
		if !cut && cardsCut && ends() {
			// no CUT of it stands on ur/index, as where another device began it on the cards ref alone and both refs
			// read owed here: the cards ref's rewrite was its last, which is asked again to end it
			if _, err := rewrite(files.CardsIndex, true, true); err != nil {
				return stopped(err)
			}
		}
	}
	if work.owedOnly && !cardsOwed && !streamsOwed && ends() && !result.Complete {
		// every path the ledger met reads rewritten, by this erasure's CLOSURE or another's, and nothing else is owed,
		// with no ERASE having said the erasure complete: a rewrite of a ref a CUT of it stands on ends it, its last
		// ERASE saying complete, by a completion ERASE where nothing there is left to rewrite (the file header's
		// window row; QD-1168)
		var cardsDocuments, streamDocuments bool
		endOwed := func() bool {
			state.stateLock.Lock()
			defer state.stateLock.Unlock()
			row := self.erasureLedgerRowWithLock(state, work)
			cardsDocuments, streamDocuments = 0 < len(row.CardsDocuments), 0 < len(row.StreamDocuments)
			return row.endOwed()
		}()
		if endOwed {
			cut := false
			if cardsDocuments {
				cardsCut, err := rewrite(files.CardsIndex, true, true)
				if err != nil {
					return stopped(err)
				}
				cut = cardsCut
			}
			if !cut && streamDocuments && !result.IndexWaiting {
				if _, err := rewrite(files.StreamsIndex, false, true); err != nil {
					return stopped(err)
				}
			}
		}
	}
	// the cards ref's files, last: a CLOSURE each, then the ERASE of every key its stored versions name
	pin := auth.Pin()
	for index, erasureFile := range closes {
		path := erasureFile.file.Path
		keys, err := keysOf(path)
		if err != nil {
			return result, err
		}
		// journaled first: a kill after the CLOSURE leaves it with no ERASE, which the next call reads from evs's state
		if err := self.updateErasureLedger(work, func(row *directoryErasureLedgerRow) { row.Unerased = true }); err != nil {
			return result, err
		}
		testHookBarrier("directory.erasure.closure.before", barrierKey)
		version, err := files.CloseCard(ctx, directoryId, work.erasureId, &DirectoryCardWrite{
			PushId: NewId(), Path: path, IfVersion: erasureFile.file.Version, Content: bytes.Clone(erasureFile.file.Content), AuthPin: pin,
		}, keys)
		if directoryPathConflict(err) {
			// its writer, or another runner, changed it first: the next sync judges the path again
			result.ConflictPaths = append(result.ConflictPaths, path)
			continue
		}
		if err != nil {
			return result, err
		}
		testHookBarrier("directory.erasure.closure.after", barrierKey)
		last := index == len(closes)-1 && len(removes) == 0 && !result.IndexWaiting && settled()
		if err := eraseKeys(keys, last); err != nil {
			return result, err
		}
		result.ClosedPaths = append(result.ClosedPaths, path)
		if err := self.updateErasureLedger(work, func(row *directoryErasureLedgerRow) {
			pathRow := row.path(path)
			pathRow.Closed = max(pathRow.Closed, version)
			row.Unerased = false
		}); err != nil {
			return result, err
		}
	}
	// a person's erasure of a card that still holds the item: moderation's removal, then its keys
	cards := self.boundCards()
	for index, erasureFile := range removes {
		path := erasureFile.file.Path
		if _, ok := directoryCardPathSidecar(path); !ok {
			continue
		}
		keys, err := keysOf(path)
		if err != nil {
			return result, err
		}
		err = cards.RemoveCard(ctx, directoryId, &DirectoryCardWrite{PushId: NewId(), Path: path, IfVersion: erasureFile.file.Version, AuthPin: pin})
		if directoryPathConflict(err) {
			result.ConflictPaths = append(result.ConflictPaths, path)
			continue
		}
		if err != nil {
			return result, err
		}
		last := index == len(removes)-1 && !result.IndexWaiting && settled()
		if err := eraseKeys(keys, last); err != nil {
			return result, err
		}
		result.RemovedPaths = append(result.RemovedPaths, path)
		if err := self.updateErasureLedger(work, func(row *directoryErasureLedgerRow) {
			pathRow := row.path(path)
			pathRow.Closed = max(pathRow.Closed, erasureFile.file.Version+1)
		}); err != nil {
			return result, err
		}
	}

	slices.Sort(result.WaitingPaths)
	if err := self.updateErasureLedger(work, func(row *directoryErasureLedgerRow) {
		row.Complete = result.Complete || ((row.Complete || readDone) && !result.erased())
	}); err != nil {
		return result, err
	}
	return result, nil
}

// Carries on each person's erasure this device began whose files the ledger shows owed: a kill between its pushes left
// a CLOSURE without its ERASE, a ref's index files unrewritten, or documents owed a CUT, which a full set refused or a
// drop put back. A card it had yet to remove is not journaled: the command, run again, finds it standing. Requests are
// the runner's, at each pass.
func (self *DirectoryClient) resumeErasureFiles(ctx context.Context) error {
	state := self.erasureFilesState()
	owed := func() []*directoryErasureWork {
		state.stateLock.Lock()
		defer state.stateLock.Unlock()
		self.loadErasureLedgerWithLock(state)
		owed := []*directoryErasureWork{}
		for _, erasureId := range slices.SortedFunc(maps.Keys(state.rows), func(a Id, b Id) int { return a.Cmp(b) }) {
			row := state.rows[erasureId]
			if !row.Own || !row.owes() {
				continue
			}
			work := newDirectoryErasureWork()
			work.erasureId = erasureId
			work.reason = RecordErasureReason(row.Reason)
			work.requestId = bytes.Clone(row.RequestId)
			work.announcementIds = slices.Clone(row.AnnouncementIds)
			work.own = true
			owed = append(owed, work)
		}
		return owed
	}()
	for _, work := range owed {
		if _, err := self.eraseFiles(ctx, work); err != nil {
			return err
		}
	}
	return nil
}

// What a DirectoryEvsErasure runs on.
type DirectoryEvsErasureArgs struct {
	// The directory's evs binding, whose client's repo every call goes through.
	Cards *DirectoryEvsCards
	// Whether a sidecar may erase in the directory at the state now: the erasure set and index settings versions an
	// eraser counts are those such a sidecar signed.
	IsAdmin func(signerSidecarId Id) bool
	// The index's format and its erasers' settings; nil for the defaults.
	IndexFormat *IndexFormatSettings
	IndexErase  *IndexEraseSettings
}

// DirectoryErasureFiles over the directory repo's EvsRepo: the cards ref's CLOSUREs and the ERASEs through
// EvsRepo.Closure, EvsRepo.Erase and EvsRepo.EraseOlderVersions, and each index ref's eraser over EvsRepo's index store, as
// the index's own erasers are built (evs_index_store_evs.go). evs holds each call to admin.
type DirectoryEvsErasure struct {
	cards       *DirectoryEvsCards
	isAdmin     func(signerSidecarId Id) bool
	indexFormat *IndexFormatSettings
	indexErase  *IndexEraseSettings
}

var _ DirectoryErasureFiles = (*DirectoryEvsErasure)(nil)

// A binding on args.
func NewDirectoryEvsErasure(args *DirectoryEvsErasureArgs) (*DirectoryEvsErasure, error) {
	if args == nil || args.Cards == nil || args.IsAdmin == nil {
		return nil, fmt.Errorf("%w: the directory's erasure binding needs its evs binding and its admins", ErrDirectoryCardsUnavailable)
	}
	indexFormat := args.IndexFormat
	if indexFormat == nil {
		indexFormat = DefaultIndexFormatSettings()
	}
	indexErase := args.IndexErase
	if indexErase == nil {
		indexErase = DefaultIndexEraseSettings()
	}
	return &DirectoryEvsErasure{cards: args.Cards, isAdmin: args.IsAdmin, indexFormat: indexFormat, indexErase: indexErase}, nil
}

// One index ref's eraser with the ref's K_ref and id, which its documents' keys are drawn under.
type directoryEvsErasureIndex struct {
	*IndexEraser
	refKey []byte
	refId  Id
}

// An announcement's document is one row, chunk 0.
func (self *directoryEvsErasureIndex) DocKey(name []byte) ([indexIdByteCount]byte, error) {
	return indexDocKey(self.refKey, self.refId, name, 0)
}

// The eraser of one index ref of the directory: the file-mode ref refName's own index, or ur/index.
func (self *DirectoryEvsErasure) index(ctx context.Context, repoId Id, refName []byte, companion bool) (DirectoryErasureIndex, error) {
	client := self.cards.client
	repo := client.Repo(repoId)
	store := newIndexEvsStore(repo, refName, companion)
	refId, err := store.refId(ctx)
	if err != nil {
		return nil, recordEvsRefusal(err)
	}
	kind, err := repo.repoKind()
	if err != nil {
		return nil, err
	}
	repoKey, err := client.args.Gkm.CurrentRepoKey(ctx, repoId)
	if err != nil {
		return nil, err
	}
	refKey, err := indexRefKey(repoKey)
	if err != nil {
		return nil, err
	}
	padKey, err := indexNewPadKey(repoKey)
	if err != nil {
		return nil, err
	}
	index, err := directoryNewErasureIndex(&indexEraserArgs{
		store: store, eraseStore: store, repoId: repoId, refId: refId, repoKind: kind, companion: companion,
		isAdmin:  func(file *indexFileVersion) bool { return self.isAdmin(file.signerSidecarId) },
		format:   self.indexFormat,
		settings: self.indexErase,
		eraser:   client.args.Identity().SidecarId,
		complete: func(ctx context.Context, erasureIds []Id) (map[Id]bool, error) {
			erasures, err := repo.ReadErasures(ctx, 0)
			if err != nil {
				return nil, err
			}
			return recordEraseCompleteByNewest(evsErasuresJudged(erasures), (*EvsErasure).completionState), nil
		},
		refKey: refKey, tables: indexLinkedTables(), mayMerge: func() bool { return true },
		padKey: func(ctx context.Context) (*indexPadKey, error) { return padKey, nil },
		clock:  client.clock, log: client.log,
	})
	if err != nil {
		return nil, err
	}
	return index, nil
}

// One index ref's eraser of the directory over args' stores, its documents' keys drawn under args' K_ref and ref id.
// It reads an erasure's progress on the erasure ref by the erasure's newest ERASE (recordEraseNewestStore), as its CUTs
// read which erasures are complete and as the record's and mail's bindings read both (§11.12's reconcile row; owner
// decision 658; QD-1158): an ERASE of a rewrite that a later CUT owes, which says nothing complete, opens an erasure an
// earlier ERASE completed, so the next rewrite of it, on either ref, runs and a completion can end it again. Read by
// any ERASE that once said complete, a rewrite found such an erasure done, and its completion was never sent.
func directoryNewErasureIndex(args *indexEraserArgs) (*directoryEvsErasureIndex, error) {
	wrapped := *args
	if wrapped.eraseStore != nil {
		wrapped.eraseStore = &recordEraseNewestStore{indexEraseStore: wrapped.eraseStore}
	}
	eraser, err := indexNewEraser(&wrapped)
	if err != nil {
		return nil, err
	}
	return &directoryEvsErasureIndex{IndexEraser: eraser, refKey: bytes.Clone(args.refKey), refId: args.refId}, nil
}

// The cards ref's own index.
func (self *DirectoryEvsErasure) CardsIndex(ctx context.Context, repoId Id) (DirectoryErasureIndex, error) {
	return self.index(ctx, repoId, DirectoryCardsRefName(), false)
}

// The streams' ur/index.
func (self *DirectoryEvsErasure) StreamsIndex(ctx context.Context, repoId Id) (DirectoryErasureIndex, error) {
	return self.index(ctx, repoId, nil, true)
}

// EvsRepo.EraseOlderVersions over the cards ref.
func (self *DirectoryEvsErasure) CardKeys(ctx context.Context, repoId Id, erasureId Id, note []byte, paths []string) (*EvsEraseOlderResult, error) {
	for _, path := range paths {
		if !directoryCardPathKept(path) {
			return nil, directoryEvsInvalid()
		}
	}
	left, err := self.cards.client.Repo(repoId).EraseOlderVersions(ctx, &EvsEraseOlderArgs{
		ErasureId: erasureId, Note: note, RefName: DirectoryCardsRefName(), Paths: paths,
	})
	if err != nil {
		return nil, recordEvsRefusal(err)
	}
	return left, nil
}

// One CLOSURE of one file of the cards ref: see DirectoryErasureFiles. The rewrite keeps the path's setting, so a
// versionless card stays versionless, and declares the client's verified pin, which must stand at or above the
// write's and on its chain.
func (self *DirectoryEvsErasure) CloseCard(ctx context.Context, repoId Id, erasureId Id, write *DirectoryCardWrite, keys []*EvsErasedKey) (uint64, error) {
	if write == nil || write.Content == nil || write.IfVersion == 0 || write.AuthPin == nil || !directoryCardPathKept(write.Path) {
		return 0, directoryEvsInvalid()
	}
	client := self.cards.client
	state, err := client.verifier.config()
	if err != nil {
		return 0, err
	}
	if state.Pin().GetVersion() < write.AuthPin.GetVersion() || !state.OnChain(write.AuthPin) {
		return 0, ErrEvsStreamPinBehind
	}
	ifVersion := write.IfVersion
	closed, err := client.Repo(repoId).Closure(ctx, &EvsClosureArgs{
		ErasureId: erasureId, RefName: DirectoryCardsRefName(), Erased: keys,
		Writes: []*EvsPathWrite{{
			Path: write.Path, Content: bytes.NewReader(bytes.Clone(write.Content)), IfVersion: &ifVersion,
			Options: &EvsWriteOptions{Versioning: EvsVersioningKeepSetting, Reserved: EvsReservedDirectory},
		}},
	})
	if err != nil {
		return 0, recordEvsRefusal(err)
	}
	if len(closed.PathVersions) != 1 {
		return 0, directoryEvsInvalid()
	}
	return closed.PathVersions[0], nil
}

// EvsRepo.Erase, which counts keys already gone as done.
func (self *DirectoryEvsErasure) EraseCardKeys(ctx context.Context, repoId Id, args *EvsEraseArgs) error {
	if _, err := self.cards.client.Repo(repoId).Erase(ctx, args); err != nil {
		return recordEvsRefusal(err)
	}
	return nil
}

// The cards ref's CLOSUREs of erasureId against the erasure ref's ERASEs of it, both read from their first statement.
func (self *DirectoryEvsErasure) OrphanCardKeys(ctx context.Context, repoId Id, erasureId Id) ([]*EvsErasedKey, error) {
	repo := self.cards.client.Repo(repoId)
	closures, err := repo.ReadClosures(ctx, DirectoryCardsRefName(), 0)
	if err != nil {
		return nil, recordEvsRefusal(err)
	}
	erasures, err := repo.ReadErasures(ctx, 0)
	if err != nil {
		return nil, recordEvsRefusal(err)
	}
	erased := map[EvsErasedKey]bool{}
	for _, erasure := range erasures {
		if erasure.ErasureId != erasureId {
			continue
		}
		for _, key := range erasure.destroyedKeys() {
			erased[*key] = true
		}
	}
	orphans := []*EvsErasedKey{}
	for _, closure := range closures {
		if closure.ErasureId != erasureId || closure.Unchecked {
			continue
		}
		for _, key := range closure.Keys {
			if !erased[*key] {
				erased[*key] = true
				orphans = append(orphans, &EvsErasedKey{SlotId: key.SlotId, KeyIndex: key.KeyIndex})
			}
		}
	}
	return orphans, nil
}
