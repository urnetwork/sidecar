//go:build !ios_extension

// Erasure on the client (§11.12's erasure rows; owner decisions 61, 133; R-EVS-11, D-EVS-26, FI-5, FS-47; EVS1-M2-30):
// key destruction. An erasing device names every key of an entry's representations and destroys them by ERASE pushes
// on the repo's erasure ref, a derived chain first re-checkpointed without the entry by a CLOSURE push on its own ref
// (evs_closure.go), whose payload lists the old chain's keys for the ERASE that follows.
//
//	erase     an ERASE (flag 64, admin) on the erasure ref (EvsErasureRefId: shared semantics, file mode, creates only,
//	          path epoch 1 for life) through POST .../slots/delete: the erased list of (slot id, key index) in its
//	          payload, which erased_sha256 binds, and no change: it creates nothing on the erasure ref. evs commits
//	          it, then rewrites each named slot without its keys before its 200; NOTHING_TO_ERASE, once recorded,
//	          means every named key is gone already, and counts done. An erasure's first build reads the erasure
//	          ref's head through evs's head cache, held to this device's own pushes (evs_read.go's own pushes row):
//	          each ERASE it commits is noted, so the next one is based on it
//	note      the erasure's note rides the push's sealed metadata, EvsSealedMetadata.erasure_note, sealed under the
//	          eraser's generation with the rest of it (QD-682; question evs1-m2-30-erasure-note-format; EVS-FORMAT.md's
//	          erasure notes): erasure id 16 B | flags u8, 1 where this ERASE ends the erasure and 2 where a stretch
//	          follows | the stretch of a path's versions whose keys are gone with it (evs_erase_versions.go) | the
//	          caller's note of what the keys covered (RECORD's SealedNote, MAIL's documents). A CLOSURE's note is its
//	          erasure id alone (evs_closure.go)
//	first     an erasure's first ERASE carries at least the entry's own keys and an unconsumed deposit's slot, which
//	          re-key nothing, so at the storage limit the body goes at once and its derived chains follow in CLOSURE
//	          and ERASE pairs; that order is the caller's (§15.7, §16.8), which names the keys
//	read      ReadErasures walks the erasure ref's verified statements and, for each ERASE, reads its push record for
//	          the erased list and its sealed metadata, whose erasure note it opens; an ERASE that changes a path, or
//	          whose note is not one, refuses the read, as does a completion ERASE (format 2's flag COMPLETION beside
//	          ERASE alone; QD-1137) whose note says nothing complete. A completion destroys nothing, and completes its
//	          erasure only where an earlier ordinary ERASE of the erasure named each key it names; one that does not reads as
//	          completing nothing
//	reconcile Erasures reports done while the newest applicable ERASE completes its erasure, else
//	          rewriting, and stalled 25 h after its last ERASE with none since; which device resumes it, its eraser's
//	          at its start or another of its member's after 25 h, is the caller's, from these states and from each
//	          content ref's CLOSUREs, whose notes name their erasure (EvsRepo.ReadClosures)
//	after     a device takes its copies of the keys an ERASE names, and what was kept with them, out of what it holds:
//	          the disk cache when it connects and as it learns of the ERASE (evs_mirror_cache_erased.go), a full mirror
//	          at its sync (evs_mirror.go). ReadErasures gives §15.7's mail stores, §16.8's record caches and §5.9's
//	          index cache the keys to forget
//
// Versionless paths and drops (§11.12's versionless and drops rows; FS-69, FS-96; EVS2-M10-12). A slot-keyed repo's
// versionless path keeps its one key in its own slot, so an ERASE naming it destroys every version of the path at
// once, under a hold too, with nothing to re-checkpoint first; SlotKeysOf names the key of every slot a version of a
// path names, a version a hold kept from before a REMOVE generation or ur evs rekey re-keyed the path included. A
// slot a drop deleted holds no key: evs counts its rewrite done, and an ERASE naming only such slots answers
// NOTHING_TO_ERASE, which counts done here. An erasure never waits for a purge. In a general repo a versionless
// segment's key rides its header, so only the purge that follows the path's removal or replacement takes it.
//
// Erasure and deposit refs stay at path epoch 1 (evsEpochExempt), so an ERASE never meets 412 PATH_EPOCH. ERASE,
// CLOSURE and closure uploads take admin; a 429's retry_after_ms, which may run to the next 00:00 UTC for a closure's
// allowance, goes back to the caller as the refusal.
//
// On desktop and mobile legs. Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What Erase destroys.
type EvsEraseArgs struct {
	// The erasure's id (§11.12): its CLOSUREs' and ERASEs' notes name it.
	ErasureId Id
	// Each key destroyed: a slot id and the key index in it.
	Keys []*EvsErasedKey
	// Whether this ERASE completes the erasure: every key of every representation gone.
	Complete bool
	// The caller's note of what the keys covered, its documents and each one whose last key goes, which Erase seals.
	Note []byte
	// A completion ERASE (§11.12's push row; QD-1132, QD-1137; evs_erase_completion.go): Keys name only keys an earlier
	// ERASE of the erasure destroyed, Complete is set, and the statement is format 2's, flagged COMPLETION beside ERASE
	// alone. evs answers one it does not take NOTHING_TO_ERASE, which Erase returns as for any ERASE whose keys are
	// gone, so the caller reads the erasure ref back to learn whether it ended the erasure.
	Completion bool

	// the versions of one path whose every key this ERASE and those before it destroy, nil for none
	stretch *evsErasedStretch
}

// A committed ERASE.
type EvsEraseResult struct {
	PushId Id
	// The erasure ref's version it committed at, 0 when every named key was gone already (NOTHING_TO_ERASE).
	Version uint64
}

// One committed ERASE as ReadErasures reads it.
type EvsErasure struct {
	Version         uint64
	PushId          Id
	Time            time.Time
	EraserSidecarId Id
	ErasureId       Id
	// Whether the ERASE ends its erasure. False for a completion that an earlier ERASE of its erasure did not name each
	// key of, which completes nothing (QD-1137's readers), whatever its note says.
	Complete bool
	// Flagged COMPLETION: it destroyed nothing (QD-1137).
	Completion bool
	// Nothing says that the eraser was the repo's admin when it signed (evs_erase_judged.go): what the ERASE names is
	// not this device's to destroy.
	Unchecked bool
	Keys      []*EvsErasedKey
	Note      []byte
	// The authorization pin its statement names, whose readers are who could hold a copy (evs_erase_holders.go).
	authPin *bridge.AuthPin

	// the versions of one path whose every key is gone, as its note says (evs_erase_versions.go)
	stretch *evsErasedStretch
}

// A completion signs a claim about an earlier ERASE. Its keys remain visible in the audit log.
func (self *EvsErasure) destroyedKeys() []*EvsErasedKey {
	if self.Completion {
		return nil
	}
	return self.Keys
}

// A matching completion ends its erasure. An unrelated completion changes no state.
func (self *EvsErasure) completionState() (id Id, complete bool, applies bool) {
	return self.ErasureId, self.Complete, !self.Completion || self.Complete
}

// An erasure note's layout (EVS-FORMAT.md's erasure notes; QD-682): the erasure's id, 16 B, which is all of a
// CLOSURE's note, and in an ERASE's a byte of flags after it, the stretch one of them announces, then the caller's bytes.
const (
	evsErasureNoteIdByteCount     = 16
	evsErasureNoteHeaderByteCount = evsErasureNoteIdByteCount + 1
	// The ERASE ends the erasure.
	evsErasureNoteComplete = 1
	// A stretch of erased versions follows (evs_erase_versions.go).
	evsErasureNoteStretch = 2
)

// An ERASE's note: erasure id 16 B | flags u8, 1 when this ERASE ends the erasure | the caller's note bytes.
func EvsEraseNote(erasureId Id, complete bool, callerNote []byte) []byte {
	return evsEraseNote(erasureId, complete, nil, callerNote)
}

// EvsEraseNote with stretch, nil for none, before the caller's bytes.
func evsEraseNote(erasureId Id, complete bool, stretch *evsErasedStretch, callerNote []byte) []byte {
	stretchBytes := stretch.bytes()
	note := make([]byte, 0, evsErasureNoteHeaderByteCount+len(stretchBytes)+len(callerNote))
	note = append(note, erasureId.Bytes()...)
	flags := byte(0)
	if complete {
		flags |= evsErasureNoteComplete
	}
	if 0 < len(stretchBytes) {
		flags |= evsErasureNoteStretch
	}
	note = append(note, flags)
	note = append(note, stretchBytes...)
	return append(note, callerNote...)
}

// A flag this build doesn't know in the note of an ERASE: a newer version wrote it, and what follows the flags can't be
// told apart here. Nothing is damaged, so it raises no alarm and is never ErrEvsEntryRefused.
type EvsErasureNoteNewerError struct {
	// Zero where the note was read apart from its repo.
	RepoId Id
	// The flags this build doesn't know.
	Flags byte
}

// Which feature is missing, in which repo, and what helps.
func (self *EvsErasureNoteNewerError) Error() string {
	where := ""
	if self.RepoId != (Id{}) {
		where = fmt.Sprintf(" of repo %s", self.RepoId)
	}
	return fmt.Sprintf("evs: an erasure%s uses a feature this version doesn't have (erasure note flag 0x%02x): update ur", where, self.Flags)
}

// An ERASE's note opened to its parts. An *EvsErasureNoteNewerError for a flag this build doesn't know, ErrEvsEntryRefused
// for one short of its id and flags, or whose stretch does not parse.
func ParseEvsEraseNote(note []byte) (erasureId Id, complete bool, callerNote []byte, err error) {
	erasureId, complete, _, callerNote, err = parseEvsEraseNote(note)
	return erasureId, complete, callerNote, err
}

// ParseEvsEraseNote with the note's stretch, nil for none.
func parseEvsEraseNote(note []byte) (erasureId Id, complete bool, stretch *evsErasedStretch, callerNote []byte, err error) {
	if len(note) < evsErasureNoteHeaderByteCount {
		return Id{}, false, nil, nil, fmt.Errorf("%w: an ERASE's erasure note of %d bytes", ErrEvsEntryRefused, len(note))
	}
	if unknown := note[evsErasureNoteIdByteCount] &^ (evsErasureNoteComplete | evsErasureNoteStretch); unknown != 0 {
		return Id{}, false, nil, nil, &EvsErasureNoteNewerError{Flags: unknown}
	}
	if erasureId, err = IdFromBytes(note[:evsErasureNoteIdByteCount]); err != nil {
		return Id{}, false, nil, nil, fmt.Errorf("%w: an erasure note's id", ErrEvsEntryRefused)
	}
	flags, callerNote := note[evsErasureNoteIdByteCount], note[evsErasureNoteHeaderByteCount:]
	if flags&evsErasureNoteStretch != 0 {
		if stretch, callerNote, err = parseEvsErasedStretch(callerNote); err != nil {
			return Id{}, false, nil, nil, err
		}
	}
	return erasureId, flags&evsErasureNoteComplete != 0, stretch, callerNote, nil
}

// A CLOSURE's note: its erasure's id, 16 B, and no caller bytes.
func EvsClosureNote(erasureId Id) []byte {
	return erasureId.Bytes()
}

// A CLOSURE's note opened to its erasure's id. ErrEvsEntryRefused for anything but the id's 16 bytes.
func ParseEvsClosureNote(note []byte) (Id, error) {
	if len(note) != evsErasureNoteIdByteCount {
		return Id{}, fmt.Errorf("%w: a CLOSURE's erasure note of %d bytes", ErrEvsEntryRefused, len(note))
	}
	erasureId, err := IdFromBytes(note)
	if err != nil {
		return Id{}, fmt.Errorf("%w: an erasure note's id", ErrEvsEntryRefused)
	}
	return erasureId, nil
}

// Destroys args.Keys by an ERASE: see the file header.
func (self *EvsRepo) Erase(ctx context.Context, args *EvsEraseArgs) (*EvsEraseResult, error) {
	for rebuild := 0; ; rebuild += 1 {
		pushId := NewEvsPushId()
		attempt, err := self.buildErase(ctx, args, pushId, 0 < rebuild)
		if err != nil {
			return nil, err
		}
		reply, err := self.postErase(ctx, attempt)
		attempt.close()
		switch {
		case err == nil:
			// the next ERASE's first build, through evs's head cache, is held to it (the file header's erase row)
			self.client.epochs.noteCommitted(self.repoId, EvsErasureRefId(self.repoId), reply.GetVersion())
			self.holdErasures(&EvsErasure{
				Version: reply.GetVersion(), ErasureId: args.ErasureId, Complete: args.Complete, Completion: args.Completion, Keys: args.Keys, Note: args.Note,
			})
			return &EvsEraseResult{PushId: pushId, Version: reply.GetVersion()}, nil
		case IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_NOTHING_TO_ERASE):
			return &EvsEraseResult{PushId: pushId}, nil
		case rebuild < self.client.settings.PushRebuildCount && evsNeedsRebuild(err):
		default:
			return nil, err
		}
	}
}

// One ERASE of args under pushId, built and signed on the erasure ref's verified head, fresh when asked, and not
// posted: what Erase sends, and what a caller that names its own push id keeps for its retries (record_evs.go).
func (self *EvsRepo) buildErase(ctx context.Context, args *EvsEraseArgs, pushId Id, fresh bool) (*evsPushAttempt, error) {
	if args == nil || len(args.Keys) == 0 {
		return nil, fmt.Errorf("%w: an ERASE of no key", ErrEvsWriteInvalid)
	}
	if args.Completion && !args.Complete {
		return nil, fmt.Errorf("%w: a completion ERASE that says nothing complete", ErrEvsWriteInvalid)
	}
	flags := uint32(protocol.EvsPushFlag_EVS_PUSH_ERASE)
	if args.Completion {
		// format 2's flag, which builds the statement as format 2 (QD-1137)
		flags |= uint32(protocol.EvsPushFlag_EVS_PUSH_COMPLETION)
	}
	slotMaxKeyCount := DefaultEvsFormatSettings().SlotMaxKeyCount
	for _, key := range args.Keys {
		if slotMaxKeyCount <= int(key.KeyIndex) {
			return nil, fmt.Errorf("%w: key index %d", ErrEvsWriteInvalid, key.KeyIndex)
		}
	}
	refId := EvsErasureRefId(self.repoId)
	repoKey, err := self.client.args.Gkm.EnsureWritable(ctx, self.repoId)
	if err != nil {
		return nil, err
	}
	head, err := self.readHeadAlone(ctx, refId, fresh)
	if err != nil {
		return nil, err
	}
	// no change: the note rides the sealed metadata, and the erasure ref, which stays at epoch 1, gains no entry
	plan := &EvsWritePlan{
		RepoId: self.repoId, RefId: refId, RefKind: protocol.EvsRefKind_EVS_REF_ERASURE, RefMode: protocol.EvsRefMode_EVS_REF_FILE,
		BaseVersion: head.Version, BaseChain: head.Chain, Head: head.Head, PathEpoch: 1, Generation: repoKey.Generation(),
		keys: newEvsReadKeys(self), floors: map[string]uint64{},
		Flags: flags, Erased: args.Keys,
		erasureNote: evsEraseNote(args.ErasureId, args.Complete, args.stretch, args.Note),
	}
	sealed, err := self.client.sealWrite(ctx, plan, repoKey)
	if err != nil {
		return nil, err
	}
	defer sealed.Close()
	return self.buildPush(ctx, sealed, pushId)
}

// POST .../slots/delete with the ERASE, admin, the same bytes until evs answers it.
func (self *EvsRepo) postErase(ctx context.Context, attempt *evsPushAttempt) (*protocol.EvsPushReply, error) {
	if 0 < len(attempt.built.Parts) {
		return nil, fmt.Errorf("%w: an ERASE past one part", ErrEvsWriteInvalid)
	}
	call := &evsCall{
		route:  "POST /evs/v1/repos/{repo_id}/slots/delete",
		method: http.MethodPost,
		path:   "/evs/v1/repos/" + evsUrlId(self.repoId) + "/slots/delete",
		repoId: self.repoId,
		role:   evsScopeAdmin,
		body:   &protocol.EvsPushRequest{Statement: attempt.built.Statement.Bytes, Payload: attempt.built.Payload, Receipts: attempt.receipts},
	}
	reply := &protocol.EvsPushReply{}
	err := self.client.retryRefusingNothing(ctx, func() error {
		reply = &protocol.EvsPushReply{}
		return self.client.http.callMessage(ctx, call, reply)
	})
	if err != nil {
		return nil, err
	}
	return reply, nil
}

// The erasure ref's head and its statements from the first, with the versions of the ERASEs that don't count in full
// (evs_erase_judged.go); the head alone, no statements, where it is at afterVersion or below.
func (self *EvsRepo) walkErasures(ctx context.Context, afterVersion uint64) (*EvsVerifiedHead, []*EvsVerifiedStatement, map[uint64]bool, error) {
	head, err := self.readHeadAlone(ctx, EvsErasureRefId(self.repoId), true)
	if err != nil {
		return nil, nil, nil, err
	}
	if head.Version <= afterVersion {
		return head, nil, nil, nil
	}
	walked, unchecked, err := self.walkErasuresTo(ctx, head)
	if err != nil {
		return nil, nil, nil, err
	}
	return head, walked, unchecked, nil
}

// walkErasures to a head of the erasure ref the caller read.
func (self *EvsRepo) walkErasuresTo(ctx context.Context, head *EvsVerifiedHead) ([]*EvsVerifiedStatement, map[uint64]bool, error) {
	walked, err := self.client.verifier.walkToHead(ctx, head)
	if err != nil {
		return nil, nil, err
	}
	unchecked, err := self.uncheckedErasures(walked)
	if err != nil {
		return nil, nil, err
	}
	return walked, unchecked, nil
}

// The cache's seams (evs_erase_offline.go), nil on the legs that build no cache, where nothing answers for the holder.
var (
	// Begins keeping what a ReadErasures is about to verify: nil where nothing is kept.
	evsErasuresCache func(repo *EvsRepo) evsErasuresCacheFunction
	// Every ERASE of the repo as the cache keeps them, without their keys, or offline itself where it cannot answer.
	evsErasuresOffline func(repo *EvsRepo, offline *EvsHolderOfflineError) ([]*EvsErasure, error)
	// Holds ERASEs that committed here or were read, for an import (evs_erase_kept.go).
	evsErasureHeld func(client *EvsClient, repoId Id, erasures []*EvsErasure)
)

// Keeps the ERASEs after afterVersion that a read through head verified.
type evsErasuresCacheFunction func(head *EvsVerifiedHead, afterVersion uint64, erasures []*EvsErasure)

// Every ERASE this device knows of, as its cache keeps them while the store's holder is away (offline), without their
// keys: for a reader that only holds cached content back by them. offline itself where the cache does not hold them all.
func (self *EvsRepo) cachedErasures(offline *EvsHolderOfflineError) ([]*EvsErasure, error) {
	if evsErasuresOffline == nil {
		return nil, offline
	}
	return evsErasuresOffline(self, offline)
}

// The repo's committed ERASEs after afterVersion of its erasure ref, oldest first, each with its erased keys and its
// note opened: see the file header's read row.
func (self *EvsRepo) ReadErasures(ctx context.Context, afterVersion uint64) ([]*EvsErasure, error) {
	// begun before the read, which must not be kept as another store's
	keep := func(*EvsVerifiedHead, uint64, []*EvsErasure) {}
	if evsErasuresCache != nil {
		if begun := evsErasuresCache(self); begun != nil {
			keep = begun
		}
	}
	head, walked, unchecked, err := self.walkErasures(ctx, afterVersion)
	if err != nil {
		return nil, err
	}
	if walked == nil {
		keep(head, afterVersion, nil)
		return nil, nil
	}
	// each ERASE read, by its index in walked, an earlier one read only where a completion needs it
	read := map[int]*EvsErasure{}
	readAt := func(index int) (*EvsErasure, error) {
		if erasure, ok := read[index]; ok {
			return erasure, nil
		}
		erasure, err := self.readErasure(ctx, head, walked[index])
		if err != nil {
			return nil, err
		}
		read[index] = erasure
		return erasure, nil
	}
	erasures := []*EvsErasure{}
	for index, statement := range walked {
		if statement.Version <= afterVersion || !evsIsErase(statement) {
			continue
		}
		erasure, err := readAt(index)
		if err != nil {
			return nil, err
		}
		erasure.Unchecked = unchecked[statement.Version]
		if erasure.Completion {
			// QD-1137's readers: a completion ends its erasure only where an earlier ERASE of the erasure named each
			// key it names; else it completes nothing
			unnamed := map[EvsErasedKey]bool{}
			for _, key := range erasure.Keys {
				unnamed[*key] = true
			}
			for earlier := index - 1; 0 <= earlier && 0 < len(unnamed); earlier -= 1 {
				if !evsIsErase(walked[earlier]) {
					continue
				}
				named, err := readAt(earlier)
				if err != nil {
					return nil, err
				}
				if named.ErasureId != erasure.ErasureId {
					continue
				}
				for _, key := range named.destroyedKeys() {
					delete(unnamed, *key)
				}
			}
			if 0 < len(unnamed) {
				erasure.Complete = false
			}
		}
		erasures = append(erasures, erasure)
	}
	walkedHead := *head
	walkedHead.Statements, walkedHead.FromVersion, walkedHead.fromChain = walked, 0, EvsChainStart(self.repoId, EvsErasureRefId(self.repoId))
	keep(&walkedHead, afterVersion, erasures)
	self.holdErasures(erasures...)
	return erasures, nil
}

// Takes up ERASEs of the repo that committed here or were read: holds them for an import older than they are
// (evs_erase_kept.go), and tells search the keys they destroyed (search_lost_read.go). It leaves out those nobody here
// can vouch for (evs_erase_judged.go): this device would sign a held one again as its own.
func (self *EvsRepo) holdErasures(erasures ...*EvsErasure) {
	erasures = evsErasuresJudged(erasures)
	if evsErasureHeld != nil {
		evsErasureHeld(self.client, self.repoId, erasures)
	}
	searchErased := func() func(repoId Id, keys []*EvsErasedKey) {
		self.client.stateLock.Lock()
		defer self.client.stateLock.Unlock()
		return self.client.searchErased
	}()
	if searchErased == nil {
		return
	}
	keys := []*EvsErasedKey{}
	for _, erasure := range erasures {
		keys = append(keys, erasure.destroyedKeys()...)
	}
	if 0 < len(keys) {
		searchErased(self.repoId, keys)
	}
}

// One ERASE: its push record's erased list, checked against erased_sha256, and its sealed metadata's erasure note,
// opened. An ERASE creates nothing, so one that changes a path is refused.
func (self *EvsRepo) readErasure(ctx context.Context, head *EvsVerifiedHead, statement *EvsVerifiedStatement) (*EvsErasure, error) {
	push := statement.Statement.Push
	pushId, _ := IdFromBytes(push.GetPushId())
	signerId, _ := IdFromBytes(push.GetSignerSidecarId())
	erasure := &EvsErasure{Version: statement.Version, PushId: pushId, Time: evsTime(push.GetTimeMs()), EraserSidecarId: signerId, authPin: push.GetAuth()}
	if len(statement.Statement.Changes) != 0 || push.GetChangeCount() != 0 {
		return nil, fmt.Errorf("%w: an ERASE that changes a path", ErrEvsEntryRefused)
	}
	checked, note, err := self.erasureNoteOf(ctx, head, statement)
	if err != nil {
		return nil, err
	}
	erasure.Keys = checked.Erased
	if err := erasure.openNote(self.repoId, note); err != nil {
		return nil, err
	}
	erasure.Completion = push.GetFlags()&uint32(protocol.EvsPushFlag_EVS_PUSH_COMPLETION) != 0
	if erasure.Completion && !erasure.Complete {
		// its flag and its note's complete disagree (QD-1137)
		return nil, fmt.Errorf("%w: a completion ERASE whose note says nothing complete", ErrEvsEntryRefused)
	}
	return erasure, nil
}

// Reads the erasure note of an ERASE in repoId into the erasure's fields.
func (self *EvsErasure) openNote(repoId Id, note []byte) error {
	var err error
	self.ErasureId, self.Complete, self.stretch, self.Note, err = parseEvsEraseNote(note)
	var newer *EvsErasureNoteNewerError
	if errors.As(err, &newer) {
		newer.RepoId = repoId
	}
	return err
}

// A committed ERASE's, CLOSURE's or DROP's push payload, checked against its statement, and the erasure note its sealed
// metadata carries, opened under the generation the statement names; the note is empty when the metadata carries
// none, which its caller's parse refuses.
func (self *EvsRepo) erasureNoteOf(ctx context.Context, head *EvsVerifiedHead, statement *EvsVerifiedStatement) (*EvsCheckedPayload, []byte, error) {
	// its erased list, its DROP's body and its sealed metadata, none of them an entry version or a change
	content, err := self.pushContentElided(ctx, head, statement)
	if err != nil {
		return nil, nil, err
	}
	defer content.Close()
	checked := content.Payload
	manifest, err := newEvsReadKeys(self).manifest(ctx, statement.Statement.Push.GetGeneration())
	if err != nil {
		return nil, nil, err
	}
	metadata, err := EvsOpenMetadata(manifest, checked.SealedMetadata)
	if err != nil {
		self.client.alarm(self.repoId, head.RefId, SidecarEvsAlarmTamper, "", nil)
		return nil, nil, err
	}
	return checked, metadata.GetErasureNote(), nil
}

// The repo's erasures as this device sees them from evs's state (§18.5, §11.12's reconcile and holders rows): one per
// erasure the committed ERASEs name, done while its newest applicable ERASE completes it, stalled 25 h after the newest
// ERASE, else rewriting; then each file erased by a DROP (evs_file_erase.go), in the state evs gives its drop. Each names
// the devices that may still hold a copy (evs_erase_holders.go). An erasure with no committed ERASE or DROP yet, a crash
// before the first, is its device's journal's: this device's of a file are listed last (evs_file_erase_journal.go). A
// file's found stalled is taken up by this device where it may erase there. One this device can't vouch for is none it
// runs (evs_erase_judged.go).
func (self *EvsRepo) Erasures(ctx context.Context) ([]*SidecarErasure, error) {
	erasures, err := self.ReadErasures(ctx, 0)
	if err != nil {
		return nil, err
	}
	erasures = evsErasuresJudged(erasures)
	now := self.client.clock.Now()
	byId := map[Id]*SidecarErasure{}
	heads := map[indexErasurePartHead]Id{}
	last := map[Id]time.Time{}
	order := []Id{}
	marks := map[Id]*evsErasureMark{}
	fileNotes := map[Id]*evsFileEraseNote{}
	unproven := map[Id]bool{}
	for _, erasure := range erasures {
		id, complete, applies := erasure.completionState()
		if !applies {
			continue
		}
		if whole, ok := heads[indexErasurePartHead(id[:indexErasurePartHeadByteCount])]; ok {
			// a part of an erasure's search documents is none of its own: it says the erasure moved
			last[whole] = erasure.Time
			continue
		}
		heads[indexErasurePartHeadOf(id)] = id
		state := byId[id]
		if state == nil {
			state = &SidecarErasure{ErasureId: id}
			byId[id] = state
			order = append(order, id)
		}
		if complete {
			state.State = "done"
		} else {
			// A late copy's destructive ERASE reopens an earlier completion.
			state.State = "rewriting"
		}
		unproven[id] = complete && !erasure.Completion
		last[id] = erasure.Time
		state.ErasedAt, state.EraserSidecarId = erasure.Time, erasure.EraserSidecarId
		mark := marks[id]
		if mark == nil {
			mark = &evsErasureMark{}
			marks[id] = mark
		}
		mark.reads = append(mark.reads, evsErasureRead{at: erasure.Time, authPin: erasure.authPin})
		mark.at, mark.eraserId, mark.eraseVersion = erasure.Time, erasure.EraserSidecarId, erasure.Version
		if note, ok := parseEvsFileEraseNote(erasure.Note); ok {
			state.Path, mark.refId = note.path, note.refId
			if id == evsFileErasureId(self.repoId, note.refId, note.path, note.version) {
				fileNotes[id] = note
			}
		}
	}
	states := []*SidecarErasure{}
	stalledNotes := []*evsFileEraseNote{}
	for _, erasureId := range order {
		state := byId[erasureId]
		if state.State != "done" && last[erasureId].Add(self.client.settings.ErasureStallAfter).Before(now) {
			state.State = "stalled"
			if note := fileNotes[erasureId]; note != nil {
				stalledNotes = append(stalledNotes, note)
			}
		}
		states = append(states, state)
	}
	mayErase := self.fileEraseSigner() == nil
	if mayErase && 0 < len(stalledNotes) {
		if err := self.fileEraseTakeUp(ctx, stalledNotes); err != nil {
			self.client.log.Warningf("[evs]a stalled file erasure was not taken up: %s", err)
		}
	}
	dropped, err := self.fileEraseDrops(ctx)
	if err != nil {
		return nil, err
	}
	for _, drop := range dropped {
		states = append(states, drop.erasure)
		marks[drop.erasure.ErasureId] = drop.mark
	}
	if err := self.deriveHolders(ctx, states, marks); err != nil {
		return nil, err
	}
	sidecarId, err := self.client.ownSidecarId()
	if err != nil {
		return nil, err
	}
	begun, err := self.client.fileEraseJournal().listed(self.repoId, sidecarId, states, mayErase, unproven)
	if err != nil {
		return nil, err
	}
	return append(states, begun...), nil
}

// The key index a chain's slot holds its one key at, as the sealer draws it (evs_upload.go).
const evsChainSlotKeyIndex = 0

// A path whose versions could not be read down to its first, so one that wasn't read may name a slot the list lacks: an
// erasure never counts such a list whole.
var ErrEvsSlotKeysIncomplete = errors.New("evs: a path's versions not read down to its first")

// ErrEvsSlotKeysIncomplete where a directory stands at the path since: for as long as it does, evs shows no version of
// the file that was there, so another walk finds no more.
var errEvsVersionsUnderDirectory = fmt.Errorf("%w: a directory stands at the path", ErrEvsSlotKeysIncomplete)

// The authenticated versions a file's erasure (evs_file_erase.go) may use for slot discovery, one page of History's: its
// one ERASE names all their keys, so a path of more versions is refused before anything is removed. A displayable prefix
// does not prove that all older keys were found. Keep the proof and the versions from the same fresh walk.
func (self *EvsRepo) erasureVersions(ctx context.Context, refName []byte, path string) ([]*EvsHistoryVersion, error) {
	return self.erasureVersionsThrough(ctx, refName, path, 0)
}

// erasureVersions from the path's version through down, 0 for its newest.
func (self *EvsRepo) erasureVersionsThrough(ctx context.Context, refName []byte, path string, through uint64) ([]*EvsHistoryVersion, error) {
	history, err := self.History(ctx, &EvsReadArgs{RefName: refName, Path: path, Version: through, Fresh: true})
	if err != nil {
		return nil, err
	}
	if history.Whole && !history.BelowUnknown && len(history.Versions) != 0 {
		last := history.Versions[len(history.Versions)-1]
		if !last.Removed && (last.Version == 1 || last.Created) {
			return history.Versions, nil
		}
	}
	if history.underDirectory && len(history.Versions) == 0 {
		return nil, errEvsVersionsUnderDirectory
	}
	return nil, fmt.Errorf("%w: %d versions walked", ErrEvsSlotKeysIncomplete, len(history.Versions))
}

// The key of every slot a version of each path names, by the paths' verified histories, each once, in the paths'
// order and newest version first. A version the history shows names its slots whether or not its content still stands,
// so a version a hold kept is covered; a general repo's versions name none. Each slot is a file chain's, holding its
// one key at index 0 as Write seals it; a caller whose slots hold several keys, as RECORD's entry slots do, names its
// own. refName nil is main. The list is as long as the paths' versions make it, so an eraser, which others' versions
// must not hold up, destroys them in portions instead (EraseOlderVersions, evs_erase_versions.go).
//
// It fails closed, by the one rule every eraser shares (QD-1109; question
// mail-m10-04-closure-of-a-file-born-past-version-1). A walk crosses each creation into the life before it (QD-888), and
// is whole only where its last version is the path's first: version 1, or a creation (base_entry_version 0) below which
// evs answered that nothing stands, so not ended where evs could not read below (BelowUnknown), and not one whose number
// named a removal evs did not show (EvsHistory.Whole). A path first created past its ref's first push starts above
// version 1 under §11.7's versions row (a creation takes max(b, m) + 1), so that is every index file but the first
// push's. Any other walk, such as one ending at a removal or at a version that names the one it replaced, is short:
// ErrEvsSlotKeysIncomplete, with no list.
func (self *EvsRepo) SlotKeysOf(ctx context.Context, refName []byte, paths []string) ([]*EvsErasedKey, error) {
	keys := []*EvsErasedKey{}
	named := map[Id]bool{}
	for _, path := range paths {
		walk := self.eraseWalk(refName, path, nil)
		for {
			version, err := walk.next(ctx)
			if err != nil {
				return nil, err
			}
			if version == nil {
				break
			}
			for _, slotId := range version.SlotIds {
				if !named[slotId] {
					named[slotId] = true
					keys = append(keys, &EvsErasedKey{SlotId: slotId, KeyIndex: evsChainSlotKeyIndex})
				}
			}
		}
	}
	return keys, nil
}
