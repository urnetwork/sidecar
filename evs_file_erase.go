//go:build !ios_extension

// Erasing one file (§11.12's file row, §18.5; STORE-4): the act a person takes on a file or a deleted file in the app or
// with ur evs erase, over the drop engine and the ERASE. No agent reaches it (§16.6), and nothing undoes it.
//
//	who      a repo admin outside an enclave, on a repo with no lock, as a DROP's signer is judged (dropSigner), read
//	         again from the newest verified state when the erasure runs, never from the preview
//	where    a file, standing or removed, on a shared file-mode ref of a general repo. Every other kind is refused: a
//	         record's entries, mail, the vault, secrets, listeners and agents' repos have erasers of their own, and an
//	         inbox's mail families, the Team inbox, the search index's files and the reserved refs with them
//	order    the path is removed first, held to the version the person was shown, so a write that landed since refuses
//	         the erasure with nothing changed; its content goes next. A run cut off between the two leaves a removed
//	         file whose kept versions stand, which this device carries on by itself from the record it kept before the
//	         removal (evs_file_erase_journal.go), and which the same command, run again on the path, finishes at once
//	keys     a group or admin inbox keeps each file's keys in slots, so an ERASE destroys every key any version of the
//	         path names, at once. In a format-2 repo the file's search documents are CUT before it and their index
//	         files rewritten after it, as mail's are (mail_erase_index.go), the last ERASE saying complete. Keys that an
//	         earlier erasure's ERASE named are left to that one, whose completion needs a key nothing named since
//	history  any other general repo keeps a file's keys beside its content, which no ERASE reaches (§11.12's versionless
//	         row), so its kept versions go by a DROP with now over the removed path (§11.7's removed boundary): evs
//	         serves none of them once it reads the repo's drops again (within 5 s), deletes their segments a day later,
//	         and content written inline stays sealed and unserved until a compaction. It needs format 2. A file with
//	         versioning off keeps no history a DROP lists, so its versioning is turned on first. The DROP must keep
//	         nothing but the removal the person's erasure made: a life of the path written and removed since refuses it
//	id       the erasure's id is drawn from the repo, the ref, the path and the newest version erased, so a run again of
//	         one erasure is that erasure. It is written only inside sealed metadata and the sealed erasure set
//	note     the ERASE's sealed note, and the DROP's, carry what was erased, as evsFileEraseNote lays it out: the ref,
//	         the version, the removal and the path. A device lists the erasure by it (Erasures) and derives who may
//	         still hold a copy (evs_erase_holders.go). A note names nothing of mail's or a record's
//	confirm  the path typed as the preview shows it, and the word erase
//
// Paths are this device's plaintext: in sealed metadata and in answers to the person, never in a log (I-13). On every
// leg but ios_extension. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// This device may not erase in the repo, or the repo is of a kind whose content another command erases.
	ErrEvsFileEraseRefused = errors.New("evs: EVS_ERASE_REFUSED: this file cannot be erased here")
	// A path no file erasure takes: a directory, mail's, the search index's or a reserved ref's.
	ErrEvsFileErasePath = errors.New("evs: EVS_ERASE_PATH: a path a file erasure cannot name")
	// The ref or the repo cannot destroy a file's content: a git-mode ref, a repo outside format 2, or versioning off.
	ErrEvsFileEraseUnsupported = errors.New("evs: EVS_ERASE_UNSUPPORTED: this file's history cannot be destroyed")
	// The typed path or word is not the preview's.
	ErrEvsFileEraseConfirm = errors.New("evs: EVS_ERASE_CONFIRM: the erasure was not confirmed")
	// No preview of that id on this device: preview again.
	ErrEvsFileErasePreviewMissing = errors.New("evs: EVS_ERASE_PREVIEW: no preview of that id; preview the erasure again")
	// The file changed since the preview. Nothing was erased.
	ErrEvsFileEraseStale = errors.New("evs: EVS_ERASE_STALE: the file changed since the preview; preview the erasure again")
	// Every version of the file is erased or dropped already.
	ErrEvsFileErased = errors.New("evs: EVS_ERASED: this file is erased already")
	// The file is removed and its content still stands. Erasing the same path again finishes it.
	ErrEvsFileEraseUnfinished = errors.New("evs: EVS_ERASE_UNFINISHED: the file is removed and its older versions still stand; erase the same path again")
	// More search documents than one erasure cuts (EvsSettings.FileErasePartMaxCount CUTs of FileEraseDocumentMaxCount).
	// Nothing was erased.
	ErrEvsFileEraseTooLarge = errors.New("evs: EVS_ERASE_TOO_LARGE: a file of more search documents than one erasure takes")
)

// How an erasure destroys a file's content.
type EvsFileEraseRoute string

const (
	// Its keys, by an ERASE.
	EvsFileEraseKeys EvsFileEraseRoute = "keys"
	// Its kept versions, by a DROP with now.
	EvsFileEraseHistory EvsFileEraseRoute = "history"
)

// The word a person types beside the path.
const EvsFileEraseConfirmWord = "erase"

// The first line of a file erasure's note, which no path or record body begins with alone on a line of a note of
// theirs.
const evsFileEraseNoteHeader = "ur-file-erasure"

// Separates the erasure id's hash from every other use of the same bytes.
const evsFileErasureIdLabel = "UR evs 1.0 file erasure"

// The first names of an inbox's own families, mail's and its search and approvals' (§15.7), which mail's eraser and
// commands erase.
var evsFileEraseInboxFamilies = []string{"m", "r", "i", "f", "o", "or", "p", "s", "vault", "rcpt", "forward", "ra", "bw"}

// What PreviewFileErase is asked.
type EvsFileErasePreviewArgs struct {
	// Nil is main.
	RefName []byte
	// The file's raw names joined by /.
	Path string
}

// What erasing the file would destroy, and which devices would still hold a copy.
type EvsFileErasePreview struct {
	// Names the preview to EraseFile.
	PreviewId Id
	RefName   []byte
	Path      string
	Route     EvsFileEraseRoute
	// The path's removal stands already: the erasure takes its kept versions.
	Removed bool
	// The versions whose content still stands, which the erasure destroys.
	VersionCount int
	// The history route's, as evs's dry run answered: what the store frees, and what stays sealed and unserved until a
	// compaction. Zero on the keys route.
	FreedBytes  uint64
	SealedBytes uint64
	// Each other device that reads the repo now: it keeps what it copied until it next syncs.
	Holders []*SidecarErasureHolder

	repoId Id
	// The newest version with content.
	version uint64
}

// What EraseFile is asked.
type EvsFileEraseArgs struct {
	PreviewId Id
	// The path as the preview shows it, typed by the person.
	ConfirmPath string
	// EvsFileEraseConfirmWord, typed by the person.
	ConfirmWord string
}

// An erasure this device ran.
type EvsFileErased struct {
	ErasureId Id
	Route     EvsFileEraseRoute
	// SidecarErasure's states: done, or what is left of it, which erasing the path again carries on.
	State string
	// When a waiting erasure may go on.
	NextTry time.Time
	// The latest the store starts deleting the history route's versions, which it stopped serving at the DROP.
	Finish time.Time
}

// What a file erasure's sealed note says it erased.
type evsFileEraseNote struct {
	refId Id
	// The newest version with content, and the ref version that removed the path.
	version        uint64
	removalVersion uint64
	path           string
}

// The note's bytes: the header, the ref, the two versions and the path, a line each, the path last since a name may
// hold a line break.
func (self *evsFileEraseNote) bytes() []byte {
	return []byte(evsFileEraseNoteHeader + "\n" + self.refId.String() + "\n" + strconv.FormatUint(self.version, 10) + " " +
		strconv.FormatUint(self.removalVersion, 10) + "\n" + self.path)
}

// A note read back, false for another eraser's.
func parseEvsFileEraseNote(note []byte) (*evsFileEraseNote, bool) {
	lines := strings.SplitN(string(note), "\n", 4)
	if len(lines) != 4 || lines[0] != evsFileEraseNoteHeader || lines[3] == "" {
		return nil, false
	}
	refId, err := ParseId(lines[1])
	if err != nil {
		return nil, false
	}
	version, removalVersion, ok := strings.Cut(lines[2], " ")
	if !ok {
		return nil, false
	}
	parsed := &evsFileEraseNote{refId: refId, path: lines[3]}
	if parsed.version, err = strconv.ParseUint(version, 10, 64); err != nil {
		return nil, false
	}
	if parsed.removalVersion, err = strconv.ParseUint(removalVersion, 10, 64); err != nil {
		return nil, false
	}
	if !bytes.Equal(parsed.bytes(), note) {
		return nil, false
	}
	return parsed, true
}

// The id of the erasure of path through version on refId: see the file header's id row.
func evsFileErasureId(repoId Id, refId Id, path string, version uint64) Id {
	hash := sha256.New()
	hash.Write([]byte(evsFileErasureIdLabel))
	hash.Write(repoId.Bytes())
	hash.Write(refId.Bytes())
	hash.Write(binary.BigEndian.AppendUint64(nil, version))
	hash.Write([]byte(path))
	id, _ := IdFromBytes(hash.Sum(nil)[:len(Id{})])
	return id
}

// The erasure previews a client keeps, oldest first.
type evsFileErasePreviews struct {
	stateLock sync.Mutex
	previews  []*EvsFileErasePreview
}

// Keeps a preview for EraseFile to name, the oldest out past count.
func (self *evsFileErasePreviews) keep(preview *EvsFileErasePreview, count int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.previews = append(self.previews, preview)
	if extra := len(self.previews) - max(1, count); 0 < extra {
		self.previews = slices.Delete(self.previews, 0, extra)
	}
}

// The kept preview of repoId, nil for none.
func (self *evsFileErasePreviews) get(repoId Id, previewId Id) *EvsFileErasePreview {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, preview := range self.previews {
		if preview.repoId == repoId && preview.PreviewId == previewId {
			return preview
		}
	}
	return nil
}

// Forgets a preview its erasure used.
func (self *evsFileErasePreviews) forget(preview *EvsFileErasePreview) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.previews = slices.DeleteFunc(self.previews, func(kept *EvsFileErasePreview) bool { return kept == preview })
}

// One file as an erasure finds it now.
type evsFileEraseTarget struct {
	refName []byte
	refId   Id
	path    string
	route   EvsFileEraseRoute
	// Newest first, removals included.
	versions []*EvsHistoryVersion
	// The newest version with content.
	version *EvsHistoryVersion
	// The versions whose content still stands.
	count int
	// The keys route's: each key any version names, once.
	keys []*EvsErasedKey
}

// Whether the path's newest event is its removal.
func (self *evsFileEraseTarget) removed() bool {
	return self.versions[0].Removed
}

// Whether evs still serves the version's content: a drop's versions are served to nobody once its waiting time has
// passed, and until then to everybody, and a replaced versionless one's content is gone.
func evsFileEraseStands(version *EvsHistoryVersion) bool {
	return version.State != EvsVersionStateDropped && version.State != "collected"
}

// The greatest padded size of the versions with content.
func (self *evsFileEraseTarget) paddedSize() uint64 {
	return self.paddedSizeThrough(math.MaxUint64)
}

// paddedSize of the versions up to through, those an erasure of through took: a file written at the path since is none.
func (self *evsFileEraseTarget) paddedSizeThrough(through uint64) uint64 {
	size := uint64(0)
	for _, version := range self.versions {
		if version.Version <= through {
			size = max(size, version.paddedSize)
		}
	}
	return size
}

// Whether this device may erase a file of the repo now: see the file header's who.
func (self *EvsRepo) fileEraseSigner() error {
	repo, err := self.repoRow()
	if err != nil {
		return err
	}
	if err := evsFileEraseRepo(repo); err != nil {
		return err
	}
	if err := self.dropSigner(false); err != nil {
		return fmt.Errorf("%w: %w", ErrEvsFileEraseRefused, err)
	}
	return nil
}

// The ref whose file at path this device may erase now, whatever stands at the path: see the file header's who and where.
func (self *EvsRepo) fileEraseRef(ctx context.Context, refName []byte, path string) (*protocol.AclRepo, Id, error) {
	if err := self.fileEraseSigner(); err != nil {
		return nil, Id{}, err
	}
	return self.fileEraseReadRef(ctx, refName, path)
}

// fileEraseRef for any reader: see the file header's where.
func (self *EvsRepo) fileEraseReadRef(ctx context.Context, refName []byte, path string) (*protocol.AclRepo, Id, error) {
	repo, err := self.repoRow()
	if err != nil {
		return nil, Id{}, err
	}
	if err := evsFileEraseRepo(repo); err != nil {
		return nil, Id{}, err
	}
	names, err := evsDropPathNames(refName, path)
	if err != nil {
		return nil, Id{}, fmt.Errorf("%w: %w", ErrEvsFileErasePath, err)
	}
	if AclRepoIsInbox(repo) && slices.Contains(evsFileEraseInboxFamilies, string(names[0])) {
		return nil, Id{}, fmt.Errorf("%w: mail's own, which the mailbox erases", ErrEvsFileErasePath)
	}
	refId, err := self.resolveRefId(ctx, refName, nil)
	if err != nil {
		return nil, Id{}, err
	}
	head, err := self.readHeadAlone(ctx, refId, true)
	if err != nil {
		return nil, Id{}, err
	}
	switch {
	case head.Version == 0 || head.Head.GetDeleted():
		return nil, Id{}, ErrEvsPathAbsent
	case head.Head.GetRefMode() != protocol.EvsRefMode_EVS_REF_FILE || head.Head.GetRefKind() != protocol.EvsRefKind_EVS_REF_SHARED:
		return nil, Id{}, fmt.Errorf("%w: a git branch keeps every commit's files, and this erases only a file ref's", ErrEvsFileEraseUnsupported)
	}
	return repo, refId, nil
}

// The file at refName and path, judged for who may erase it and how: see the file header.
func (self *EvsRepo) fileEraseTarget(ctx context.Context, refName []byte, path string) (*evsFileEraseTarget, error) {
	if err := self.fileEraseSigner(); err != nil {
		return nil, err
	}
	return self.fileEraseReadTarget(ctx, refName, path)
}

// fileEraseTarget for any reader, which learns from it what still stands at the path.
func (self *EvsRepo) fileEraseReadTarget(ctx context.Context, refName []byte, path string) (*evsFileEraseTarget, error) {
	if refName == nil {
		refName = EvsMainRefName
	}
	repo, refId, err := self.fileEraseReadRef(ctx, refName, path)
	if err != nil {
		return nil, err
	}
	if err := self.dropRefuseDirectory(ctx, refId, path); err != nil {
		if errors.Is(err, ErrEvsDropPath) {
			return nil, fmt.Errorf("%w: %w", ErrEvsFileErasePath, err)
		}
		return nil, err
	}
	target := &evsFileEraseTarget{refName: refName, refId: refId, path: path, route: EvsFileEraseHistory}
	if evsRepoSlotKeyed(repo) {
		target.route = EvsFileEraseKeys
		// its whole list of keys, or none (ErrEvsSlotKeysIncomplete)
		if target.versions, err = self.erasureVersions(ctx, refName, path); err != nil {
			return nil, err
		}
	} else {
		if admitted, err := self.fileEraseFormat2(ctx); err != nil {
			return nil, err
		} else if !admitted {
			return nil, fmt.Errorf("%w: this repo keeps every version until its network's storage format is updated", ErrEvsFileEraseUnsupported)
		}
		walk, err := self.dropWalk(ctx, refName, path)
		if err != nil {
			return nil, err
		}
		target.versions = walk.versions
	}
	named := map[Id]bool{}
	gone := true
	for _, version := range target.versions {
		if version.Removed {
			continue
		}
		if target.version == nil {
			target.version = version
		}
		standing := evsFileEraseStands(version)
		if standing {
			target.count += 1
		}
		if target.route == EvsFileEraseKeys && len(version.SlotIds) == 0 && version.State == "kept" {
			// a version whose key no ERASE reaches: nothing here may claim it destroyed
			return nil, fmt.Errorf("%w: a version that names no key slot", ErrEvsFileEraseUnsupported)
		}
		for _, slotId := range version.SlotIds {
			if !named[slotId] {
				named[slotId] = true
				target.keys = append(target.keys, &EvsErasedKey{SlotId: slotId, KeyIndex: evsChainSlotKeyIndex})
			}
		}
		if standing || target.route != EvsFileEraseHistory {
			// a slot may hold its key until a drop's job or a purge deletes it
			gone = false
		}
	}
	switch {
	case target.version == nil:
		return nil, ErrEvsPathAbsent
	case gone:
		return nil, ErrEvsFileErased
	case target.route == EvsFileEraseHistory && !target.removed() && target.version.Versioning != uint32(protocol.EvsVersioning_EVS_VERSIONING_KEPT):
		return nil, fmt.Errorf("%w: turn the file's versioning on first", ErrEvsFileEraseUnsupported)
	case target.route == EvsFileEraseKeys && target.removed():
		// its history still shows each version once its key is gone (§11.12's closure row)
		erasures, err := self.ReadErasures(ctx, 0)
		if err != nil {
			return nil, err
		}
		erasureId := evsFileErasureId(self.repoId, refId, path, target.version.Version)
		complete := false
		for _, erasure := range erasures {
			if id, ended, applies := erasure.completionState(); applies && id == erasureId {
				complete = ended
			}
		}
		if complete {
			return nil, ErrEvsFileErased
		}
	}
	return target, nil
}

// Refuses a repo whose content another command erases, naming it.
func evsFileEraseRepo(repo *protocol.AclRepo) error {
	switch repo.GetKind() {
	case protocol.RepoKind_REPO_KIND_GENERAL:
		if AclRepoIsTeamInbox(repo) {
			return fmt.Errorf("%w: the Team inbox holds agents' messages, not files", ErrEvsFileEraseRefused)
		}
		return nil
	case protocol.RepoKind_REPO_KIND_RECORD:
		return fmt.Errorf("%w: a record's entries go by ur record erase", ErrEvsFileEraseRefused)
	}
	return fmt.Errorf("%w: a repo of this kind erases its own content", ErrEvsFileEraseRefused)
}

// What erasing the file would destroy, changing nothing: see the file header.
func (self *EvsRepo) PreviewFileErase(ctx context.Context, args *EvsFileErasePreviewArgs) (*EvsFileErasePreview, error) {
	if args == nil || args.Path == "" {
		return nil, fmt.Errorf("%w: no file", ErrEvsFileErasePath)
	}
	target, err := self.fileEraseTarget(ctx, args.RefName, args.Path)
	if err != nil {
		return nil, err
	}
	preview := &EvsFileErasePreview{
		PreviewId: NewId(), RefName: target.refName, Path: target.path, Route: target.route, Removed: target.removed(),
		VersionCount: target.count, repoId: self.repoId, version: target.version.Version,
	}
	if target.route == EvsFileEraseHistory {
		// evs's dry run of the history as it stands, so a history the DROP could not take is refused before the path is
		// removed
		dry, err := self.DropHistoryPreview(ctx, &EvsDropPreviewArgs{RefName: target.refName, Paths: []string{target.path}})
		if err != nil {
			return nil, err
		}
		preview.FreedBytes, preview.SealedBytes = dry.FreedBytes, dry.InlineBytes+dry.PackedBytes
		self.client.forgetDropPreview(dry)
	} else if admitted, err := self.fileEraseFormat2(ctx); err != nil {
		return nil, err
	} else if admitted {
		if _, err := self.fileEraseChunkCount(target); err != nil {
			return nil, err
		}
	}
	if preview.Holders, err = self.fileEraseReaders(ctx, target.refId); err != nil {
		return nil, err
	}
	self.client.dropClient().fileErases.keep(preview, self.client.settings.FileErasePreviewKeepCount)
	return preview, nil
}

// Erases the previewed file: see the file header. An erasure with work left answers its state with no error, and this
// device carries it on, as the same path erased again does at once.
func (self *EvsRepo) EraseFile(ctx context.Context, args *EvsFileEraseArgs) (*EvsFileErased, error) {
	if args == nil {
		return nil, ErrEvsFileErasePreviewMissing
	}
	previews := &self.client.dropClient().fileErases
	preview := previews.get(self.repoId, args.PreviewId)
	switch {
	case preview == nil:
		return nil, ErrEvsFileErasePreviewMissing
	case args.ConfirmPath != preview.Path:
		return nil, fmt.Errorf("%w: the typed path is not the previewed one", ErrEvsFileEraseConfirm)
	case args.ConfirmWord != EvsFileEraseConfirmWord:
		return nil, fmt.Errorf("%w: type the word %s", ErrEvsFileEraseConfirm, EvsFileEraseConfirmWord)
	}
	journal := self.client.fileEraseJournal()
	release, err := journal.take(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	target, err := self.fileEraseTarget(ctx, preview.RefName, preview.Path)
	if err != nil {
		return nil, err
	}
	if target.version.Version != preview.version || target.route != preview.Route {
		return nil, ErrEvsFileEraseStale
	}
	record, err := journal.begin(self.repoId, target)
	if err != nil {
		return nil, err
	}
	defer func() {
		if !record.gone {
			journal.changed()
		}
	}()
	removalVersion := target.versions[0].CommitVersion
	if !target.removed() {
		if removalVersion, err = self.fileEraseRemove(ctx, target); err != nil {
			if evsError, ok := EvsErrorOf(err); errors.Is(err, ErrEvsFileEraseStale) || (ok && !evsError.OutcomeUnknown) {
				// the removal did not commit, so nothing began
				journal.forget(record)
			}
			return nil, err
		}
	}
	testHookBarrier("evs.file.erase.removed", self.repoId.String())
	erased, err := self.fileEraseDestroy(ctx, target, removalVersion, record)
	if err != nil {
		return nil, err
	}
	previews.forget(preview)
	return erased, nil
}

// Destroys the content of a target whose path is removed, and keeps in record what is left to do, if anything is.
func (self *EvsRepo) fileEraseDestroy(ctx context.Context, target *evsFileEraseTarget, removalVersion uint64, record *evsFileEraseRecord) (*EvsFileErased, error) {
	journal := self.client.fileEraseJournal()
	erasureId := record.erasureId()
	note := &evsFileEraseNote{refId: target.refId, version: target.version.Version, removalVersion: removalVersion, path: target.path}
	destroy := self.fileEraseHistory
	if target.route == EvsFileEraseKeys {
		destroy = self.fileEraseKeys
	}
	erased, err := destroy(ctx, target, erasureId, note)
	if err != nil {
		if ctx.Err() != nil {
			// the record is due already
			return nil, fmt.Errorf("%w: %w", ErrEvsFileEraseUnfinished, err)
		}
		if _, again := self.fileEraseTarget(ctx, target.refName, target.path); errors.Is(again, ErrEvsFileErased) {
			// another admin's device ended the same erasure, or evs took this one's and its answer was lost, or could not
			// rewrite its slots yet
			if again = self.fileEraseAgain(ctx, target, erasureId); again == nil {
				self.fileEraseFinish(ctx, record)
				return nil, ErrEvsFileErased
			}
			err = again
		}
		if evsFileEraseHeld(err) {
			journal.hold(record)
		} else {
			journal.later(record, time.Time{})
		}
		return nil, fmt.Errorf("%w: %w", ErrEvsFileEraseUnfinished, err)
	}
	self.fileEraseSettle(ctx, record, erased)
	return erased, nil
}

// Keeps in record what a run of its erasure left to do, or takes it away, and raises the erasure's event.
func (self *EvsRepo) fileEraseSettle(ctx context.Context, record *evsFileEraseRecord, erased *EvsFileErased) {
	journal := self.client.fileEraseJournal()
	if record.route == EvsFileEraseHistory || erased.State == SidecarErasureDone {
		self.fileEraseFinish(ctx, record)
	} else {
		journal.later(record, erased.NextTry)
		if journal.running() {
			erased.NextTry = record.nextTry
		}
	}
	self.fileEraseEvent(&SidecarErasure{ErasureId: erased.ErasureId, State: erased.State, NextTry: erased.NextTry, Finish: erased.Finish})
}

// Raises §5.4's erasure event for an erasure of this repo.
func (self *EvsRepo) fileEraseEvent(erasure *SidecarErasure) {
	if err := self.client.raiseErasure(self.repoId, erasure); err != nil {
		self.client.log.Warningf("[evs]a file erasure's event was not raised: %s", err)
	}
}

// Removes the path at the version the person was shown, answering the ref version it committed at.
func (self *EvsRepo) fileEraseRemove(ctx context.Context, target *evsFileEraseTarget) (uint64, error) {
	base := target.versions[0].Version
	removed, err := self.WritePaths(ctx, &EvsWritePathsArgs{
		RefName: target.refName, Writes: []*EvsPathWrite{{Path: target.path, Remove: true, IfBaseVersion: &base}}, insists: true,
	})
	var conflict *EvsPathConflictError
	switch {
	case errors.Is(err, ErrEvsPathMoved) || errors.As(err, &conflict):
		return 0, fmt.Errorf("%w: %w", ErrEvsFileEraseStale, err)
	case err != nil:
		return 0, err
	}
	return removed.Version, nil
}

// Whether the network's storage takes format 2, which an erasure waits to know: a device just back online does not yet,
// and an erasure that took that for a closed gate would refuse the person or leave the index's copy standing.
func (self *EvsRepo) fileEraseFormat2(ctx context.Context) (bool, error) {
	return self.client.awaitFormat2Admitted(ctx, self.client.settings.FileEraseGateWaitTimeout)
}

// The keys route: see the file header.
func (self *EvsRepo) fileEraseKeys(ctx context.Context, target *evsFileEraseTarget, erasureId Id, note *evsFileEraseNote) (*EvsFileErased, error) {
	committed, err := self.fileEraseCommitted(ctx, erasureId)
	if err != nil {
		return nil, err
	}
	if err := self.client.fileEraseJournal().adopt(self.repoId, target, committed.unfinished); err != nil {
		return nil, err
	}
	if committed.erase != nil {
		return self.fileEraseCarryOn(ctx, target, erasureId, committed)
	}
	index, err := self.fileEraseIndex(ctx, target, erasureId)
	if err != nil {
		return nil, err
	}
	if index != nil {
		// a full set makes the CUT wait, which Resume commits, and holds back no key (§11.12's cut row)
		// of a CUT in parts the first, which Resume follows
		if _, err := index.eraser.CutParts(ctx, &IndexCutPartsArgs{
			ErasureId: erasureId, Documents: index.cut, DocumentCount: self.client.settings.FileEraseDocumentMaxCount, FirstOnly: true,
		}); err != nil && !errors.Is(err, ErrIndexErasureSetFull) {
			return nil, err
		}
	}
	testHookBarrier("evs.file.erase.cut", self.repoId.String())
	// an earlier erasure's keys stay its own to end by: a completion names one that no other ERASE named since
	keys := slices.DeleteFunc(slices.Clone(target.keys), func(key *EvsErasedKey) bool {
		return committed.others[*key]
	})
	if len(keys) == 0 {
		keys = target.keys
	}
	result, err := self.Erase(ctx, &EvsEraseArgs{ErasureId: erasureId, Keys: keys, Complete: index == nil, Note: note.bytes()})
	if err != nil {
		return nil, err
	}
	testHookBarrier("evs.file.erase.erased", self.repoId.String())
	if index == nil {
		return &EvsFileErased{ErasureId: erasureId, Route: EvsFileEraseKeys, State: SidecarErasureDone}, nil
	}
	// no version stands and evs found no key: what deleted the content, a versionless file's purge or a drop's job, took
	// the keys with it. Where a version still stands, a slot that is missing may come back with a re-seed
	gone := result.Version == 0 && target.count == 0
	return self.fileEraseRewrite(ctx, index, erasureId, note.bytes(), gone), nil
}

// What evs holds of an erasure on the keys route.
type evsFileEraseCommitted struct {
	// Its first ERASE, which names every key it destroys of its file, nil while none committed.
	erase *EvsErasure
	// Each ERASE of it that destroys keys, oldest first: that one, then its index files'.
	erases []*EvsErasure
	// As erases, under the ids of its parts (evs_index_parts.go): the index files' of an erasure of many documents.
	partErases []*EvsErasure
	// Its newest ERASE says complete.
	complete bool
	// The keys other erasures' ERASEs named.
	others map[EvsErasedKey]bool
	// The keys whose newest ERASE is a completion, any erasure's.
	completed map[EvsErasedKey]bool
	// The other file erasures no ERASE says complete, oldest first.
	unfinished []*evsFileEraseNote
}

// See evsFileEraseCommitted.
func (self *EvsRepo) fileEraseCommitted(ctx context.Context, erasureId Id) (*evsFileEraseCommitted, error) {
	erasures, err := self.ReadErasures(ctx, 0)
	if err != nil {
		return nil, err
	}
	parts := indexErasurePartHeadOf(erasureId)
	committed := &evsFileEraseCommitted{others: map[EvsErasedKey]bool{}, completed: map[EvsErasedKey]bool{}}
	notes, ended, order := map[Id]*evsFileEraseNote{}, map[Id]bool{}, []Id{}
	for _, erasure := range erasures {
		id, complete, applies := erasure.completionState()
		for _, key := range erasure.Keys {
			committed.completed[*key] = erasure.Completion
		}
		if _, part := parts.through(id); part {
			if !erasure.Completion {
				committed.partErases = append(committed.partErases, erasure)
			}
			continue
		}
		if id != erasureId {
			for _, key := range erasure.Keys {
				committed.others[*key] = true
			}
			// one whose id is not its note's has no ERASE under the id a record of it would carry on
			if note, ok := parseEvsFileEraseNote(erasure.Note); ok && notes[id] == nil && id == evsFileErasureId(self.repoId, note.refId, note.path, note.version) {
				notes[id] = note
				order = append(order, id)
			}
			if applies {
				ended[id] = complete
			}
			continue
		}
		if applies {
			committed.complete = complete
		}
		if !erasure.Completion {
			committed.erases = append(committed.erases, erasure)
		}
	}
	if 0 < len(committed.erases) {
		committed.erase = committed.erases[0]
	}
	for _, id := range order {
		if !ended[id] {
			committed.unfinished = append(committed.unfinished, notes[id])
		}
	}
	return committed, nil
}

// Ends an erasure whose ERASE committed, reading nothing of its path. evs rewrites the slots after the commit, so an
// ERASE whose answer never came may have left a key in one, of the file or of an index file that held it, which an
// erasure of many documents destroys under its parts' ids: each one's keys are named to evs again first, which finishes
// the slot or answers that nothing is left. They go together, in as few ERASEs as hold them: evs keeps a record of each
// answer that nothing is left, and holds every ERASE of the repo back while it keeps all it may (evsservice/refuse.go).
// Only then may the erasure be said to be complete, so that ERASE says no more than the newest does, and what follows
// completes it.
func (self *EvsRepo) fileEraseCarryOn(ctx context.Context, target *evsFileEraseTarget, erasureId Id, committed *evsFileEraseCommitted) (*EvsFileErased, error) {
	note := fileEraseNoteOf(target, committed)
	named := map[EvsErasedKey]bool{}
	keys := []*EvsErasedKey{}
	for _, erase := range slices.Concat(committed.erases, committed.partErases) {
		for _, key := range erase.Keys {
			if !named[*key] {
				named[*key] = true
				keys = append(keys, key)
			}
		}
	}
	keyCount := self.client.settings.FileEraseKeyCount
	if keyCount <= 0 {
		keyCount = max(1, len(keys))
	}
	for some := range slices.Chunk(keys, keyCount) {
		if _, err := self.Erase(ctx, &EvsEraseArgs{ErasureId: erasureId, Keys: some, Complete: committed.complete, Note: note}); err != nil {
			return nil, err
		}
	}
	if committed.complete {
		return &EvsFileErased{ErasureId: erasureId, Route: EvsFileEraseKeys, State: SidecarErasureDone}, nil
	}
	index, err := self.fileEraseIndex(ctx, target, erasureId)
	if err != nil {
		return nil, err
	}
	if index == nil {
		return nil, fmt.Errorf("%w: the search index it cut is not open to this device", ErrEvsFileEraseUnfinished)
	}
	return self.fileEraseRewrite(ctx, index, erasureId, note, false), nil
}

// The note what is left of target's erasure goes out with, by which every device lists the file: its file's ERASE's. Where
// the content went before any, the erasure's first ERASE is an index file's, which names nothing: the note is made from
// what this device kept, its removal's version, which nothing reads, left 0.
func fileEraseNoteOf(target *evsFileEraseTarget, committed *evsFileEraseCommitted) []byte {
	for _, erase := range committed.erases {
		if _, ok := parseEvsFileEraseNote(erase.Note); ok {
			return erase.Note
		}
	}
	return (&evsFileEraseNote{refId: target.refId, version: target.version.Version, path: target.path}).bytes()
}

// Has evs finish the slots of a complete erasure whose first ERASE said so already, as a format-1 network's one ERASE
// does: nil once no key of it stands. Any other was completed after its slots, and one of which no ERASE committed is
// over once the search index's erasure set lists nothing of it (fileEraseUnlist).
func (self *EvsRepo) fileEraseAgain(ctx context.Context, target *evsFileEraseTarget, erasureId Id) error {
	if target.route != EvsFileEraseKeys {
		return nil
	}
	committed, err := self.fileEraseCommitted(ctx, erasureId)
	switch {
	case err != nil:
		return err
	case committed.erase == nil:
		return self.fileEraseUnlist(ctx, target, erasureId)
	case !committed.erase.Complete:
		return nil
	}
	_, err = self.fileEraseCarryOn(ctx, target, erasureId, committed)
	return err
}

// Ends in the search index an erasure of which no ERASE committed, since a purge, a drop or a later erasure of the path
// took its content first: it may have committed its CUT, and what that listed leaves the erasure set once no index file
// holds it (IndexEraser.Unlist). The set has room for few erasures, and one that nothing ends would stay in it for good.
func (self *EvsRepo) fileEraseUnlist(ctx context.Context, target *evsFileEraseTarget, erasureId Id) error {
	index, err := self.fileEraseIndex(ctx, target, erasureId)
	if err != nil || index == nil {
		return err
	}
	unlisted, err := index.eraser.Unlist(ctx, erasureId, fileEraseNoteOf(target, &evsFileEraseCommitted{}))
	if err == nil && !unlisted {
		err = fmt.Errorf("%w: its search index waits", ErrEvsFileEraseUnfinished)
	}
	return err
}

// Completes an erasure whose keys are gone and whose index is clear where an ERASE named every key of it again, which
// leaves its completion none by the rule every eraser shares (evs_erase_completion.go): a try's own, an older build's
// erasure of the path since, which named all of its history, or a second device's of this same one. evs and every reader
// take a completion for any key its erasure's own ERASE named, so long as no completion named that key since. False where
// the erasure is not complete after it. One of which no ERASE committed has nothing to complete, and is over where gone
// says that its content and keys went before it, once the index's erasure set lists nothing of it any more.
func (self *EvsRepo) fileEraseComplete(ctx context.Context, index *evsFileEraseIndex, erasureId Id, note []byte, gone bool) (bool, error) {
	committed, err := self.fileEraseCommitted(ctx, erasureId)
	switch {
	case err != nil:
		return false, err
	case committed.erase == nil && gone:
		return index.eraser.Unlist(ctx, erasureId, note)
	case committed.erase == nil:
		return false, nil
	case committed.complete:
		return true, nil
	}
	at := slices.IndexFunc(committed.erase.Keys, func(key *EvsErasedKey) bool { return !committed.completed[*key] })
	if at < 0 {
		return false, nil
	}
	if _, err := self.Erase(ctx, &EvsEraseArgs{
		ErasureId: erasureId, Keys: committed.erase.Keys[at : at+1], Complete: true, Note: note, Completion: true,
	}); err != nil {
		return false, err
	}
	// evs answers a completion it does not take as it does an ERASE whose keys are gone
	if committed, err = self.fileEraseCommitted(ctx, erasureId); err != nil {
		return false, err
	}
	return committed.complete, nil
}

// The search index's side of one erasure on the keys route.
type evsFileEraseIndex struct {
	*mailEraseIndex
	// Every document any erased version may have, each at the newest version erased, so none of a later one's.
	cut  []*IndexCutDocument
	role IndexResumeRole
}

// The index's side of target's erasure, nil where the network's storage takes no format 2, whose repos hold no index.
func (self *EvsRepo) fileEraseIndex(ctx context.Context, target *evsFileEraseTarget, erasureId Id) (*evsFileEraseIndex, error) {
	if admitted, err := self.fileEraseFormat2(ctx); err != nil || !admitted {
		return nil, err
	}
	chunkCount, err := self.fileEraseChunkCount(target)
	if err != nil {
		return nil, err
	}
	index := &evsFileEraseIndex{}
	if index.role, err = self.fileEraseRole(ctx, erasureId); err != nil {
		return nil, err
	}
	if index.mailEraseIndex, err = eraseIndexOf(ctx, self, target.refName, &eraseIndexArgs{
		authority: &evsFileEraseAuthority{client: self.client},
		progress:  self.fileEraseEvent,
	}); err != nil {
		return nil, err
	}
	for chunk := uint32(0); chunk < chunkCount; chunk += 1 {
		key, err := index.docKey(target.path, chunk)
		if err != nil {
			return nil, err
		}
		index.cut = append(index.cut, &IndexCutDocument{Key: key, Version: target.version.Version})
	}
	return index, nil
}

// What follows an erasure's committed ERASE: its CUT where a full set held it back, its index files' rewrite, and its
// completion. A failure leaves the erasure rewriting, for a later try. gone is fileEraseComplete's.
func (self *EvsRepo) fileEraseRewrite(ctx context.Context, index *evsFileEraseIndex, erasureId Id, note []byte, gone bool) *EvsFileErased {
	erased := &EvsFileErased{ErasureId: erasureId, Route: EvsFileEraseKeys, State: SidecarErasureDone}
	resumed, err := index.eraser.Resume(ctx, &IndexResumeArgs{
		ErasureId: erasureId, Role: index.role, Documents: index.cut, DocumentCount: self.client.settings.FileEraseDocumentMaxCount,
		Complete: true, Note: note, Completion: true,
	})
	switch {
	case errors.Is(err, ErrIndexErasureSetFull):
		erased.State = SidecarErasureWaiting
		erased.NextTry = self.client.clock.Now().Add(self.client.settings.FileEraseRetryInterval)
	case err != nil:
		// the content's keys are gone: what is left is the index's, which the same act carries on
		self.client.log.Warningf("[evs]a file erasure's index rewrite did not finish: %s", err)
		erased.State = SidecarErasureRewriting
	case resumed == nil:
		erased.State = SidecarErasureRewriting
	case !resumed.NotBefore.IsZero():
		erased.State, erased.NextTry = SidecarErasureRewriting, resumed.NotBefore
	case resumed.Rewrite == nil || resumed.Rewrite.Erasure == nil:
		erased.State = SidecarErasureRewriting
	default:
		standing := resumed.Rewrite.Erasure
		erased.State, erased.NextTry, erased.Finish = standing.State, standing.NextTry, standing.Finish
		if standing.State == SidecarErasureRewriting && standing.NextTry.IsZero() && !resumed.Rewrite.Unproven {
			// no index file holds an erased version, and no ERASE could say so
			completed, err := self.fileEraseComplete(ctx, index, erasureId, note, gone)
			if err != nil {
				self.client.log.Warningf("[evs]a file erasure was not completed: %s", err)
			}
			if completed {
				erased.State = SidecarErasureDone
			}
		}
	}
	return erased
}

// The history route: see the file header.
func (self *EvsRepo) fileEraseHistory(ctx context.Context, target *evsFileEraseTarget, erasureId Id, note *evsFileEraseNote) (*EvsFileErased, error) {
	dry, err := self.DropHistoryPreview(ctx, &EvsDropPreviewArgs{RefName: target.refName, Paths: []string{target.path}})
	if err != nil {
		return nil, err
	}
	defer self.client.forgetDropPreview(dry)
	// the person confirmed the versions they were shown: a path written again since keeps its new life, whether it
	// stands or was removed too
	removal := target.versions[0].Version
	if !target.removed() {
		removal += 1
	}
	for _, lineage := range dry.Lineages {
		if lineage.DropPath.GetBoundary() != EvsDropBoundaryRemoved || lineage.DropPath.GetThroughVersion() != removal {
			return nil, ErrEvsFileEraseStale
		}
	}
	dropped, err := self.DropHistory(ctx, &EvsDropHistoryArgs{
		PreviewId: dry.PreviewId, ConfirmPath: EvsDropConfirmText(dry), Now: true, ConfirmNow: EvsDropConfirmNow,
		erasureNote: EvsEraseNote(erasureId, true, note.bytes()),
	})
	if err != nil {
		return nil, err
	}
	erased := &EvsFileErased{ErasureId: erasureId, Route: EvsFileEraseHistory, State: SidecarErasureRewriting}
	for _, push := range dropped.Pushes {
		erased.Finish = push.NotBefore.Add(self.client.settings.DropDeleteStartAfter)
	}
	return erased, nil
}

// The most search documents any version of the file has: one a chunk of its text, bounded by its largest version as
// mail's are (mailIndexChunkBound).
func (self *EvsRepo) fileEraseChunkCount(target *evsFileEraseTarget) (uint32, error) {
	count := mailIndexChunkBound(target.paddedSize(), self.client.settings.FileEraseTextGrowthFactor, DefaultIndexFormatSettings())
	settings := self.client.settings
	if most := uint64(max(0, settings.FileEraseDocumentMaxCount)) * uint64(max(1, settings.FileErasePartMaxCount)); most < uint64(count) {
		return 0, fmt.Errorf("%w: %d documents, at most %d", ErrEvsFileEraseTooLarge, count, most)
	}
	return count, nil
}

// The greatest padded size fileEraseChunkCount takes: no erasure of a larger file was begun.
func (self *EvsRepo) fileEraseMaxPaddedSize() uint64 {
	settings := self.client.settings
	most := uint64(max(0, settings.FileEraseDocumentMaxCount)) * uint64(max(1, settings.FileErasePartMaxCount))
	return most * uint64(max(1, DefaultIndexFormatSettings().ChunkByteCount)) / uint64(max(1, settings.FileEraseTextGrowthFactor))
}

// Who this device is to the erasure (§11.12's reconcile row): its eraser, another admin's device, or any admin's once
// the eraser no longer administers the repo.
func (self *EvsRepo) fileEraseRole(ctx context.Context, erasureId Id) (IndexResumeRole, error) {
	erasures, err := self.ReadErasures(ctx, 0)
	if err != nil {
		return IndexResumeEraser, err
	}
	for _, erasure := range erasures {
		if erasure.ErasureId != erasureId {
			continue
		}
		switch {
		case erasure.EraserSidecarId == self.client.args.Identity().SidecarId:
			return IndexResumeEraser, nil
		case !(&evsFileEraseAuthority{client: self.client}).Erases(self.repoId, erasure.EraserSidecarId):
			return IndexResumeAny, nil
		}
		return IndexResumeMember, nil
	}
	return IndexResumeEraser, nil
}

// Whose index settings and erasure sets count: the repo's admins in the newest verified state.
type evsFileEraseAuthority struct {
	client *EvsClient
}

// See MailEraseAuthority.
func (self *evsFileEraseAuthority) Erases(repoId Id, sidecarId Id) bool {
	state, err := self.client.verifier.config()
	return err == nil && EvsRepoAdminIn(state, repoId, sidecarId)
}
