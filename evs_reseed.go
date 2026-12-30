//go:build !ios_extension

// A re-seed of one repo from this device's mirror (§11.13's re-seed row, §19.10's repos step, D-EVS-17; EVSB-M2-20;
// QD-725): after a site loss, while evs runs with reseed on, a repo admin's device sends evs back what its sealed
// mirror holds (evs_mirror_layout.go), through POST .../reseed, never re-signed:
//
//	order     the repo's erasure ref first, so evs holds every ERASE this device kept before any slot returns; then
//	          each other ref's history in version order, a git-mode ref's versions after those that they name of others
//	          (evs_replay_order.go); and last, after every ref's history, the slots
//	version   its new segments from seg/ through PUT .../segments, which takes re-seed uploads while reseed is on, then
//	          its statement as the mirror's stmt/ holds it with, from rec/, a one-part push's payload in one reseed
//	          call, or a push in parts' every part, each in its own call in part order, and then its seal naming the
//	          places those calls answered (QD-818, QD-836), as the push route's sender posts parts and a seal, so no
//	          call carries more than one part, and the records are checked and the parts read from the mirror a part at
//	          a time (owner decision 815); a version evs already holds answers its version (§11.8's 5a), at its first
//	          part call for a push in parts, and the walk goes on
//	slot      each slot the mirror holds, under the statement of the last re-seeded version that names it, which is
//	          what evs takes a slot by; evs strips what its ERASEs cover (QD-096)
//	statement with SignReseed, for each ref re-seeded as far as the mirror holds it, a Signed EvsReseed over that
//	          head, which a reader whose pin lies above it accepts the shorter history under (§11.6). None for a ref whose
//	          further versions the mirror holds and evs didn't take this time (ErrEvsReseedShorter): they would be lost to
//	          every reader by it, though the next walk may bring them
//	end       for each ref with no such statement, an end that signs nothing: evs answers either with the versions
//	          that came back without their content and that nothing in the ref's history explains, which are lost
//	          (evs_reseed_lost.go)
//
// Every call is retried with the same bytes while evs answers a refusal that refuses nothing or nothing at all. A
// segment's bytes stream from seg/ on each attempt, never held whole (R-EVS-14, owner decision 814), and a mirror file
// that fails its seal ends that call: its version is one the mirror cannot send (below). A part call retried after an
// answer it lost leaves evs a second record of the part, and the seal names the one the last answer gave; a seal
// answered 409 PARTS_MISSING, which records and refuses nothing (a part's record gone to evacuation, say), sends the
// parts again and seals again, at most PartsMissingRetryCount times, as the push route's sender does
// (evs_push_parts.go).
//
// A ref stops at the first version the mirror cannot send or evs does not take, and says why: a version past it cannot
// chain. So does a PATH_EPOCH push whose map evs does not hold, whose parts this walk does not send. One ref's stop
// never ends the walk: the other refs and the slots go on, and the result names each. Where the caller says what the
// store holds of the ref (EvsReseedArgs.Stored), as one does that brings a store what it lacks, a version the store has
// stops nothing: one that the mirror can't send, or evs doesn't take again, is passed over, and those after the store's
// head go. Such a walk first holds the mirror to that store's history, so that nothing deleted there for good comes back
// (evs_reseed_dropped.go): a ref the store went on with otherwise sends nothing at all.
//
// But for that, nothing here reads evs: a head below this device's pin is what a re-seed mends, and the verifier refuses it until
// the EvsReseed is filed. The walk starts each ref at version 1 and lets 5a answer what evs already holds.
//
// A format-2 repo, on a client whose format-2 reader is installed (§11.13's re-seed row; EVS2-M10-13): a versionless
// path re-seeds content only for versions this device holds. A version whose path a later version the mirror holds
// writes or removes, or one that removes a directory above it (evs_path_changes.go), is replaced: its kind-5 content is
// not sent, though the mirror may still hold it, and the version goes as its statement and entry versions, which read
// `collected`, as do its staged segments, which no later version cites. Sent, it would be refused at the next walk, which
// starts at version 1 again, as a stale mirror's below. A move, which goes on where it stopped, sends what its mirror
// holds. A segment that later versions go on with is replaced only with
// the last of them, and never once a versioned one took it over: until then the version goes without it, as the next row
// says. A
// version no held version replaces sends its kind-5 content, and goes without a kind-5 segment the mirror lacks for it,
// which evs then reports lost unless another device sends it (evs_reseed_lost.go); its staged segments, which ride its
// record's tail in the mirror, or lie in its seg/ where
// the record came without them, and ride in no reseed call, go first through PUT .../segments as ordinary kind-5
// uploads. A stale mirror's upload of what another device's
// re-seed replaced is refused by evs at the version's call, 409 VERSIONING, and that ref stops there: such a mirror
// holds nothing past that version that evs lacks.
//
// Before a repo's walk comes its groups step (§19.10's groups row; QD-1062), EvsRepo.ReseedPlace, which the repo's
// first admin device to reach the new site runs once:
//
//	place     PUT /evs/v1/repos/<id>, as a create resuming its id sends it. In a recovery evs writes repo/ keying for
//	          a repo its projection lists live, and deleted{deletion_id, its entry's time, signer} for one whose
//	          projection ends in an unrestored RepoDelete inside the restore window, so such a repo is deleted from
//	          its first object and the walk's segment uploads, which come before a version's first reseed call, meet
//	          the deleted repo/ that §11.12's re-seed exception takes them into (QD-977); one past restoring answers
//	          409 SHREDDING, and the step ends with it. 409 REPO_PLACED says another admin's device placed the repo:
//	          that device re-forms it and activates, restores or deletes it, and this one goes on to its walk
//	restore   for a repo this device's state shows restored, a RepoDelete with a RepoRestore of it, POST .../restore,
//	          the route alone with no statement of its own, whose expected answer is 409 REPO_KEYING, the one refused
//	          call the honest order costs: evs's projection held the RepoRestore, so the place created repo/ keying. A
//	          200 says the place created repo/ deleted, evs's projection not yet holding the RepoRestore this device's
//	          state shows (one filed after the log resumed, within §8.9's 5 s), and that repo/ is now active under
//	          the projected RepoRestore; while the projection trails, its 409 STATEMENT_MISSING is waited out as
//	          delete's is, and past the waits is the step's error with repo/ left deleted, which the step run again
//	          moves on, as taskworker's reconciler does at its daily walk (owner decision 618; QD-1077)
//	group     the re-form's first call (GkmGroupClient.ReformGroup with Reseed): its form, epoch 0 and the ladder
//	          alone, which is all gkm takes while repo/ reads keying or deleted (§10.6's checks row)
//	activate  POST .../activate, which takes a live repo from keying to active once it finds the GroupForm and gen/1,
//	          and is sent for a repo re-seeded as deleted too, whose expected answer is then 409 REPO_DELETED, the one
//	          refused call the honest order costs: repo/ stands deleted from its creation, nothing activates, and it
//	          stays deleted until its RepoRestore, after which this device's GkmGroupClient finishes its group from the
//	          keychain's record at its next sync once gkm takes the rotation's writes, however and on whichever device
//	          the repo is restored (QD-1143). A 200 there says the place created repo/ keying, as it does where the
//	          reseed gate was off at the place or evs's projection did not yet hold the RepoDelete this device's state
//	          shows (one filed after the log resumed, within §8.9's 5 s), and that repo/ is now active, which delete
//	          mends (owner decision 602; QD-1064)
//	rotate    for a live repo, now active, the re-form's second call (ReformGroup with Resume), which resumes from the
//	          keychain's record and rotates to g+1 with its deliveries and then adds the members' devices, the
//	          generation claim and the Adds' commits being gkm writes it takes only for an active repo/, so the
//	          repo's members return a little after repo/ goes active (§10.8's after row; owner decision 618; QD-1076);
//	          a sync of this device's that finished the re-form first leaves the call the group to answer, drafting
//	          nothing (QD-1143)
//	delete    for a repo re-seeded as deleted that activate took to active, DELETE /evs/v1/repos/<id>, the route with
//	          no statement of its own, which moves active to deleted{deletion_id, its entry's time, signer} under the
//	          RepoDelete evs's projection holds and answers a repo/ already deleted under it 200; while the projection
//	          trails this device's state, its 409 STATEMENT_MISSING is asked again after ReseedDeleteWait, at most
//	          ReseedDeleteWaitCount times, and past them is the step's error with repo/ left active, which the step
//	          run again moves on, as taskworker's reconciler does once the projection holds the RepoDelete. Where the
//	          gate's state holds the RepoDelete, it gives the repo's admin admin alone (QD-880), so repo/ reading
//	          active between the two calls opens no read or write there
//
// Which of the three a repo is, live, restored or deleted, the step reads from this device's verified config state,
// the newest RepoDelete of the repo's row and whether a RepoRestore of it stands, as Restore reads it; whether the
// deletion is still inside the restore window is evs's to judge, at place. A repo whose RepoDelete carries now is
// never placed. Every repo takes only §11.12's own transitions, keying to active by activate, deleted to active by
// restore and active to deleted by DELETE, and the step files no statement.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// A version the mirror does not hold whole: its statement, its records or a segment it introduces.
	ErrEvsReseedMirrorPartial = errors.New("evs: the mirror does not hold the version whole")
	// evs answered a version another than the one the mirror holds the statement at.
	ErrEvsReseedVersion = errors.New("evs: a re-seeded push committed at another version")
	// The store holds the ref with other pushes than the mirror, from some version on.
	ErrEvsReseedForked = errors.New("evs: the store went on with another history of the ref")
	// The store the walk goes to deleted history for good, by a DROP this mirror hasn't heard of: nothing was sent, and the
	// next walk after the mirror's sync may.
	ErrEvsReseedDropUnheard = errors.New("evs: the store deleted history for good that this device hasn't heard of yet")
	// No EvsReseed was signed over a ref: the mirror holds more of it, which evs didn't take this time.
	ErrEvsReseedShorter = errors.New("evs: the ref ends in the store before what this device can bring")
	// A repo this device's verified state shows no re-seed can return: one it does not hold, or one shredded by a
	// RepoDelete with now.
	ErrEvsReseedNotRestorable = errors.New("evs: the repo is not one a re-seed returns")
)

// What a repo's groups step is asked.
type EvsReseedPlaceArgs struct {
	// Re-forms the repo's group once the repo is placed: GkmGroupClient.ReformGroup, asked first with Reseed, the
	// form, epoch 0 and the ladder alone, and for a live repo asked again with Resume in its place once activate has
	// taken repo/ to active (owner decision 618; QD-1143). Nil re-forms through the client's key client where that
	// re-forms groups, and where it does not the step stops after the place, and a restored repo's restore, with
	// ErrGkmUnavailable, activating nothing.
	ReformGroup func(ctx context.Context, args *GkmReformArgs) (Id, error)
}

// What a repo's groups step did.
type EvsReseedPlaced struct {
	// The repo is re-seeded as deleted: placed, its group's form and ladder returned, and left with repo/ deleted,
	// its group finished by this device's syncs once it is restored (QD-1143).
	Deleted bool
	// This device's verified state shows the repo restored, a RepoDelete with a RepoRestore of it, and the restore the
	// step sent after its place was answered as the step expects: 409 REPO_KEYING, or a 200 that Mended reports.
	Restored bool
	// The place created repo/ in another state than this device's verified state shows, and the step moved it to that
	// one: for a repo re-seeded as deleted, created keying, which activate and DELETE moved through active to deleted
	// (owner decision 602; QD-1064); for a restored repo, created deleted, evs's projection trailing its RepoRestore,
	// which restore moved to active (owner decision 618; QD-1077). evs answers a restore of a repo/ already active 200
	// as well, so a restored repo's step that finds repo/ active, an earlier run or a restore since having left it
	// so, says so too.
	Mended bool
	// Another admin's device placed the repo first, so this one re-formed and activated nothing.
	PlacedByAnother bool
	// The re-formed group; the zero id when another device placed the repo.
	GroupId Id
}

// A key client that re-forms a repo's group after a site loss: GkmGroupClient.
type evsReseedGroupReformer interface {
	ReformGroup(ctx context.Context, args *GkmReformArgs) (Id, error)
}

// What a re-seed is asked.
type EvsReseedArgs struct {
	// The recovery's incident id, which each EvsReseed names (§19.10).
	IncidentId []byte
	// Sign and file an EvsReseed over each ref's re-seeded head: a repo admin's statement that the history evs now
	// serves is all that survived.
	SignReseed bool
	// A migration's copy (§11.13.1's copy row; storage_migrate_copy.go): each call goes to POST .../migrate under
	// this id, on a repo the destination placed arriving under it, never to .../reseed; SignReseed is refused with
	// it, since a migration loses nothing. The zero id is a recovery's re-seed.
	MigrationId Id
	// The mirror the walk reads, nil for this client's own: a migration reads the mirror its source's client synced.
	Mirror *EvsMirrorStore
	// By ref, the head the store has of it as the walk begins, nil where that isn't known (see the file header).
	Stored map[Id]*EvsReseedStored
	// In place of Stored, for a store in use that doesn't list what it has, a deleted repo's: the walk asks for it itself.
	AskStored bool
	// By ref, how far an earlier walk of this mirror into the same store went: what of that Stored says it has is not sent
	// again.
	Sent map[Id]uint64
}

// A ref's head in the store that a re-seed goes to.
type EvsReseedStored struct {
	Version uint64
	Chain   [32]byte
}

// One ref of a re-seed.
type EvsReseedRef struct {
	RefId Id
	// The version the mirror holds the ref through.
	MirrorVersion uint64
	// The version evs holds the ref through after the walk, and its chain: 0 when not even version 1 went.
	Version uint64
	Chain   [32]byte
	// Why the walk stopped below MirrorVersion; nil when the ref went whole.
	Stopped error
	// The versions evs says stand without their content with nothing in the ref's history to explain it, the first
	// EvsReseedLossesMaxCount of LostCount, and why evs could not say (evs_reseed_lost.go).
	Lost      []*EvsReseedLost
	LostCount uint64
	EndError  error
	// The Signed EvsReseed filed over Version, and why none was when SignReseed asked for one.
	Filed     bool
	FileError error
	// the mirror's, at MirrorVersion
	mirrorChain [32]byte
	// Chain lacks a version that was passed over and whose statement the mirror can't read
	isUnchained bool
}

// What evs answers a push of a history that the ref doesn't have, or not at that place.
var evsReseedForkCodes = []protocol.EvsRefusalCode{
	protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE, protocol.EvsRefusalCode_EVS_REFUSAL_NON_FAST_FORWARD,
	protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT, protocol.EvsRefusalCode_EVS_REFUSAL_PATH_EPOCH,
}

// Whether no later walk of this mirror takes the ref further than this one that stopped: the mirror lacks the version, or
// the store went on with another history. Anything else may pass, and the versions are on this device still.
func (self *EvsReseedRef) Ended() bool {
	for _, end := range []error{ErrEvsReseedMirrorPartial, ErrEvsMirrorRecordInvalid, ErrEvsReseedVersion, ErrEvsReseedForked} {
		if errors.Is(self.Stopped, end) {
			return true
		}
	}
	refusal, refused := EvsErrorOf(self.Stopped)
	return refused && slices.Contains(evsReseedForkCodes, refusal.Code)
}

// One slot evs did not take.
type EvsReseedSlot struct {
	SlotId Id
	// evs's refusal, or nil for a slot no version this walk re-seeded names.
	Refused error
}

// What a re-seed did.
type EvsReseedResult struct {
	Refs []*EvsReseedRef
	// Segments sent, staged ones among them, and slots evs took or dropped as wholly erased.
	SegmentCount int
	SlotCount    int
	// Of format 2: the staged segments sent as uploads, and the replaced versions' kind-5 and staged segments not
	// sent, which those versions read `collected` without.
	StagedCount    int
	CollectedCount int
	// Versionless segments of a path's newest version that the mirror lacks, the version sent without them: each is
	// lost unless another device sends it (evs_reseed_lost.go).
	LackingCount int
	// Segments and slots left out since DROPs whose window passed took every version naming them
	// (evs_reseed_dropped.go).
	DroppedCount int
	// Slots evs did not take.
	Slots []*EvsReseedSlot
	// Of a migration's replay alone: the versions that the arrival holds after it, over the refs that it got to.
	ArrivedVersionCount uint64
}

// How many versions came back without their content with nothing in their history to explain it.
func (self *EvsReseedResult) LostCount() uint64 {
	count := uint64(0)
	for _, ref := range self.Refs {
		count += ref.LostCount
	}
	return count
}

// Whether every ref went as far as the mirror holds it with nothing of it lost, and every slot was taken.
func (self *EvsReseedResult) Whole() bool {
	return self.Returned() && self.LostCount() == 0 && !slices.ContainsFunc(self.Refs, func(ref *EvsReseedRef) bool { return ref.EndError != nil })
}

// Whether everything the mirror holds went, whatever of it evs reports lost: this device has nothing more to send.
func (self *EvsReseedResult) Returned() bool {
	return len(self.Slots) == 0 && !slices.ContainsFunc(self.Refs, func(ref *EvsReseedRef) bool { return ref.Stopped != nil || ref.FileError != nil })
}

// The repo's groups step, before its walk: placed afresh, its group's form and ladder re-formed, and activated, after
// which its group's rotation and Adds follow, or for a repo re-seeded as deleted left with repo/ deleted, through
// activate and DELETE where the place created it keying; a restored repo whose place created repo/ deleted is first
// restored to active. See the file header. ErrEvsNoConfig with no verified state; ErrEvsReseedNotRestorable, with
// nothing sent, for a repo the state does not hold or whose RepoDelete carries now. evs's refusal of the place, 409
// SHREDDING for a repo past its restore window among them, is the error, as is a restore or a DELETE still refused
// past its waits, and an activate refused for a live repo, after which nothing rotates. A step cut short runs again
// whole: the place answers its creator's retry as the first did, restore answers a repo/ already active 200, a re-form
// under way resumes from the keychain's record, and activate answers a repo/ already active 200 and one already
// deleted 409 REPO_DELETED.
func (self *EvsRepo) ReseedPlace(ctx context.Context, args *EvsReseedPlaceArgs) (*EvsReseedPlaced, error) {
	if args == nil {
		args = &EvsReseedPlaceArgs{}
	}
	client := self.client
	if client.args.Config == nil {
		return nil, ErrEvsNoConfig
	}
	state := client.args.Config()
	if state == nil {
		return nil, ErrEvsNoConfig
	}
	repo := state.Repo(self.repoId)
	if repo == nil {
		return nil, fmt.Errorf("%w: this device's verified state holds no such repo", ErrEvsReseedNotRestorable)
	}
	deletion := repo.GetDeletion()
	deleted := deletion != nil && deletion.GetDeletedAt() != 0 && deletion.GetRestoredAt() == 0
	restored := deletion != nil && deletion.GetDeletedAt() != 0 && deletion.GetRestoredAt() != 0
	if deleted && deletion.GetNow() {
		// evs's projection may trail this device's state: never placed on the chance it still reads the repo live
		return nil, fmt.Errorf("%w: its RepoDelete carries now", ErrEvsReseedNotRestorable)
	}
	placed := &EvsReseedPlaced{Deleted: deleted}
	if err := self.callLifecycle(ctx, evsPlaceCall(self.repoId)); err != nil {
		if IsEvsRepoPlaced(err) {
			placed.PlacedByAnother = true
			return placed, nil
		}
		return nil, err
	}
	if restored {
		err := self.callReseedMend(ctx, &evsCall{
			route:  "POST /evs/v1/repos/{repo_id}/restore",
			method: http.MethodPost,
			path:   "/evs/v1/repos/" + evsUrlId(self.repoId) + "/restore",
			repoId: self.repoId,
			role:   evsScopeAdmin,
		})
		switch {
		case IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING):
			// the honest order: the place created repo/ keying, and the refused call restored nothing
		case err != nil:
			return placed, fmt.Errorf("evs: the restore that takes a repo/ placed deleted to active: %w", err)
		default:
			// repo/ stood deleted, evs's projection having trailed the RepoRestore at the place, and is now active
			placed.Mended = true
		}
		placed.Restored = true
	}
	reformGroup := args.ReformGroup
	if reformGroup == nil {
		reformer, ok := client.args.Gkm.(evsReseedGroupReformer)
		if !ok {
			return placed, fmt.Errorf("%w: this key client re-forms no group", ErrGkmUnavailable)
		}
		reformGroup = reformer.ReformGroup
	}
	// the form, epoch 0 and the ladder alone, all gkm takes while repo/ reads keying or deleted
	groupId, err := reformGroup(ctx, &GkmReformArgs{RepoId: self.repoId, Reseed: true})
	if err != nil {
		return placed, fmt.Errorf("evs: the repo's group: %w", err)
	}
	placed.GroupId = groupId
	err = self.callLifecycle(ctx, evsActivateCall(self.repoId))
	switch {
	case !deleted && err != nil:
		// repo/ is not active, so gkm would refuse the rotation's claim: nothing rotates
		return placed, err
	case !deleted:
		// repo/ is active: the re-form resumes from the keychain's record with its rotation and its Adds, unless a
		// sync finished it first, which leaves its group to answer and nothing to draft
		groupId, err := reformGroup(ctx, &GkmReformArgs{RepoId: self.repoId, Resume: true})
		if err != nil {
			return placed, fmt.Errorf("evs: the repo's group, once active: %w", err)
		}
		placed.GroupId = groupId
		return placed, nil
	case IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED):
		// the honest order: repo/ stands deleted from its creation, and the refused call activated nothing
		return placed, nil
	case err != nil:
		return placed, err
	}
	// repo/ stood keying and is now active: the projected RepoDelete takes it to deleted, the route alone
	err = self.callReseedMend(ctx, &evsCall{
		route:  "DELETE /evs/v1/repos/{repo_id}",
		method: http.MethodDelete,
		path:   "/evs/v1/repos/" + evsUrlId(self.repoId),
		repoId: self.repoId,
		role:   evsScopeAdmin,
	})
	if err != nil {
		return placed, fmt.Errorf("evs: the DELETE that takes the activated repo/ to deleted: %w", err)
	}
	placed.Mended = true
	return placed, nil
}

// One of the groups step's mends (owner decisions 602 and 618), a lifecycle route sent alone, with no statement of its
// own: its 409 STATEMENT_MISSING, evs's projection trailing the statement this device's state shows, is asked again
// after ReseedDeleteWait, at most ReseedDeleteWaitCount times. Any other answer, and that refusal past the waits, is
// the call's; a 429 or 503 that refuses nothing goes again as every lifecycle call's does.
func (self *EvsRepo) callReseedMend(ctx context.Context, call *evsCall) error {
	client := self.client
	call.retry = true
	for waits := 0; ; waits += 1 {
		err := client.http.callMessage(ctx, call, nil)
		if !IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_STATEMENT_MISSING) || client.settings.ReseedDeleteWaitCount <= waits {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-client.clock.After(client.settings.ReseedDeleteWait):
		}
	}
}

// One walk.
type evsReseedRun struct {
	repo   *EvsRepo
	store  *EvsMirrorStore
	result *EvsReseedResult
	// by slot id in hex, the statement of the last re-seeded version that names the slot
	slotStatements map[string][]byte
	// the client reads format 2, so the mirror may hold a format-2 repo
	format2 bool
	// a migration's copy: calls go to .../migrate (EvsReseedArgs.MigrationId)
	migrationId  Id
	mapStage     Id
	priorVersion uint64
	// EvsReseedArgs's
	stored map[Id]*EvsReseedStored
	sent   map[Id]uint64
	// the store lists nothing of the repo (AskStored)
	unlisted bool
	// the refs that the store has with another history than the mirror's, and the version of a ref up to which the mirror
	// can't tell what a DROP there took (evs_reseed_dropped.go)
	apart  map[Id]bool
	unsure map[Id]uint64
	// the DROPs of the ref the walk is at, the ids of the repo's DROPs that the store the walk goes to reports done, and
	// the segment and slot ids that the mirror holds past what those left of them, nil where there is none
	// (evs_reseed_dropped.go)
	drops       *evsReplayDrops
	dropsRefId  Id
	doneDropIds map[string]bool
	withheld    map[string]bool
	// the order of the git-mode refs while they are sent (evs_replay_order.go)
	order *evsReplayOrder
}

// Re-seeds the repo from this device's mirror. See the file header. An error is the mirror's or the context's; what
// evs refused is in the result.
func (self *EvsRepo) Reseed(ctx context.Context, args *EvsReseedArgs) (*EvsReseedResult, error) {
	if args == nil {
		args = &EvsReseedArgs{}
	}
	if args.MigrationId != (Id{}) && args.SignReseed {
		return nil, fmt.Errorf("%w: a migration signs no EvsReseed", errInvalidSettings)
	}
	store := args.Mirror
	if store == nil {
		var err error
		if store, err = self.client.Mirror(self.repoId); err != nil {
			return nil, err
		}
	}
	refs, err := store.Refs()
	if err != nil {
		return nil, err
	}
	evsReseedSortRefs(self.repoId, refs)
	run := &evsReseedRun{
		repo: self, store: store, result: &EvsReseedResult{}, slotStatements: map[string][]byte{}, format2: self.client.format2Reader() != nil,
		migrationId: args.MigrationId, stored: args.Stored, sent: args.Sent, apart: map[Id]bool{}, unsure: map[Id]uint64{},
	}
	if run.unlisted = args.AskStored && args.Stored == nil; run.unlisted {
		if err := run.askStored(ctx, refs); err != nil {
			return run.result, err
		}
	} else if err := run.holdToStored(ctx, refs); err != nil {
		return run.result, err
	}
	if err := run.readWithheld(ctx, refs); err != nil {
		return run.result, err
	}
	// those that name each other's versions go in an order of their own (evs_replay_order.go)
	gitRefs := []*EvsReseedRef{}
	for _, ref := range refs {
		refResult := &EvsReseedRef{RefId: ref.RefId, MirrorVersion: ref.Version, Chain: EvsChainStart(self.repoId, ref.RefId), mirrorChain: ref.Chain}
		run.result.Refs = append(run.result.Refs, refResult)
		if run.apart[ref.RefId] {
			if stored := run.stored[ref.RefId]; stored != nil {
				refResult.Version, refResult.Chain = stored.Version, stored.Chain
			}
			refResult.Stopped = ErrEvsReseedForked
			continue
		}
		if run.holdsGitRef(ref.RefId) {
			gitRefs = append(gitRefs, refResult)
			continue
		}
		refResult.Stopped = run.reseedRef(ctx, refResult)
		if err := ctx.Err(); err != nil {
			return run.result, err
		}
	}
	if len(gitRefs) == 1 {
		gitRefs[0].Stopped = run.reseedRef(ctx, gitRefs[0])
	} else if err := run.reseedGitRefs(ctx, gitRefs); err != nil {
		return run.result, err
	}
	if err := ctx.Err(); err != nil {
		return run.result, err
	}
	if err := run.reseedSlots(ctx); err != nil {
		return run.result, err
	}
	if args.SignReseed {
		for _, refResult := range run.result.Refs {
			if refResult.Version == 0 {
				continue
			}
			if refResult.Stopped != nil && !refResult.Ended() {
				refResult.FileError = fmt.Errorf("%w: %w", ErrEvsReseedShorter, refResult.Stopped)
				continue
			}
			refResult.FileError = run.fileReseed(ctx, refResult, args.IncidentId)
			refResult.Filed = refResult.FileError == nil
			if err := ctx.Err(); err != nil {
				return run.result, err
			}
		}
	}
	if args.MigrationId == (Id{}) {
		if err := run.endRefs(ctx); err != nil {
			return run.result, err
		}
		run.nameLost(ctx)
	}
	return run.result, nil
}

// The erasure ref precedes every other ref, which follows in ref ID order.
func evsReseedSortRefs(repoId Id, refs []*EvsMirrorRef) {
	erasureRefId := EvsErasureRefId(repoId)
	slices.SortFunc(refs, func(a *EvsMirrorRef, b *EvsMirrorRef) int {
		// the erasure ref first, then by id
		if (a.RefId == erasureRefId) != (b.RefId == erasureRefId) {
			if a.RefId == erasureRefId {
				return -1
			}
			return 1
		}
		return a.RefId.Cmp(b.RefId)
	})
}

// A stream of what the mirror holds under key, ErrEvsReseedMirrorPartial when it holds nothing there.
func (self *evsReseedRun) open(key EvsMirrorKey) (io.ReadCloser, error) {
	reader, err := self.store.Open(key)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		name, _ := key.Name()
		return nil, fmt.Errorf("%w: no %s", ErrEvsReseedMirrorPartial, name)
	}
	return reader, err
}

// What the mirror holds under key, ErrEvsReseedMirrorPartial when it holds nothing there.
func (self *evsReseedRun) held(key EvsMirrorKey) ([]byte, error) {
	reader, err := self.open(key)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return io.ReadAll(reader)
}

// One reseed call, the same bytes until evs answers anything but a 429, a 503 or nothing.
func (self *evsReseedRun) post(ctx context.Context, request *protocol.EvsReseedRequest) (*protocol.EvsPushReply, error) {
	repo := self.repo
	call := &evsCall{
		route:  "POST /evs/v1/repos/{repo_id}/reseed",
		method: http.MethodPost,
		path:   "/evs/v1/repos/" + evsUrlId(repo.repoId) + "/reseed",
		repoId: repo.repoId,
		role:   evsScopeAdmin,
		body:   request,
	}
	if self.migrationId != (Id{}) {
		// a migration's take row: EvsMigrateRequest's fields 1 to 7 and its drops are EvsReseedRequest's
		call.route = "POST /evs/v1/repos/{repo_id}/migrate"
		call.path = "/evs/v1/repos/" + evsUrlId(repo.repoId) + "/migrate?migration=" + evsUrlId(self.migrationId)
		if self.mapStage != (Id{}) {
			call.path += "&map_stage=" + evsUrlId(self.mapStage)
		}
		if self.priorVersion != 0 {
			call.path += "&prior_version=" + strconv.FormatUint(self.priorVersion, 10)
		}
		call.body = &protocol.EvsMigrateRequest{
			Statement: request.GetStatement(), Payload: request.GetPayload(), Parts: request.GetParts(),
			SlotId: request.GetSlotId(), Slot: request.GetSlot(), PartNumber: request.GetPartNumber(), PartPlaces: request.GetPartPlaces(),
			Drops: request.GetDrops(),
		}
	}
	reply := &protocol.EvsPushReply{}
	err := repo.client.retryRefusingNothing(ctx, func() error {
		reply = &protocol.EvsPushReply{}
		return repo.client.http.callMessage(ctx, call, reply)
	})
	if err != nil {
		return nil, err
	}
	return reply, nil
}

// The ref's versions from 1 through the mirror's, in order, raising ref's version and chain with each evs holds. The
// answer is why the walk stopped short, nil when it did not.
func (self *evsReseedRun) reseedRef(ctx context.Context, ref *EvsReseedRef) error {
	history := newEvsReseedHistory()
	if self.format2 {
		history = self.readHistory(ref)
	}
	for version := uint64(1); version <= ref.MirrorVersion; version += 1 {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := self.reseedNext(ctx, ref, version, history); err != nil {
			return err
		}
	}
	return self.reseedEnd(ref)
}

// Why a ref whose versions all went isn't whole in the store, nil where it is. Sets the chain that a version which was
// passed over left unknown.
func (self *evsReseedRun) reseedEnd(ref *EvsReseedRef) error {
	if ref.isUnchained {
		ref.Chain, ref.isUnchained = ref.mirrorChain, false
	}
	if self.unsure[ref.RefId] != 0 {
		return fmt.Errorf("%w: what the store deleted for good up to version %d", ErrEvsReseedMirrorPartial, self.unsure[ref.RefId])
	}
	return nil
}

// Sends the version after the ref's own, judged by history, or passes over one that the store has and that doesn't go, and
// notes what it names.
func (self *evsReseedRun) reseedNext(ctx context.Context, ref *EvsReseedRef, version uint64, history *evsReseedHistory) error {
	stored := self.stored[ref.RefId]
	passes := func(err error) bool {
		return ctx.Err() == nil && stored != nil && version <= stored.Version && evsReseedPasses(err)
	}
	held, err := self.heldVersion(ref, version)
	if err == nil {
		err = self.reseedHeld(ctx, ref, version, held, history)
	}
	if err != nil {
		if !passes(err) {
			return err
		}
		statement, statementErr := self.heldStatement(ref, version)
		if statementErr == nil {
			var pushId Id
			if pushId, statementErr = IdFromBytes(statement.Push.GetPushId()); statementErr == nil {
				ref.Chain = EvsChainNext(ref.Chain, pushId, statement.Sha256)
			}
		}
		ref.isUnchained = ref.isUnchained || statementErr != nil
		ref.Version = version
	}
	if stored != nil && stored.Version == version {
		if !ref.isUnchained && ref.Chain != stored.Chain {
			return ErrEvsReseedForked
		}
		ref.Chain, ref.isUnchained = stored.Chain, false
	}
	if held == nil {
		return nil
	}
	if err := self.noteOrder(ref.RefId, held.statement, &evsPushContent{Payload: held.checked}); err != nil && !evsReseedMapUnread(err) && !passes(err) {
		return err
	}
	return nil
}

// Whether a version that the store has may be passed over for err: the mirror can't send it, or evs doesn't take it again.
func evsReseedPasses(err error) bool {
	if refusal, refused := EvsErrorOf(err); refused {
		return !refusal.RefusesNothing() && !refusal.OutcomeUnknown && !slices.Contains(evsReseedForkCodes, refusal.Code)
	}
	return errors.Is(err, ErrEvsReseedMirrorPartial) || errors.Is(err, ErrEvsMirrorRecordInvalid) || errors.Is(err, ErrSidecarStoreFailed) ||
		errors.Is(err, errEvsRawBodyUnread)
}

// Sends the ref's version as the mirror holds it, or only reads it where an earlier walk sent it, or where the store has it
// and the mirror can't tell what a DROP there took of it.
func (self *evsReseedRun) reseedHeld(ctx context.Context, ref *EvsReseedRef, version uint64, held *evsReseedHeld, history *evsReseedHistory) error {
	if version <= self.unsure[ref.RefId] {
		ref.Version, ref.Chain = version, EvsChainNext(ref.Chain, held.pushId, held.statement.Sha256)
		return nil
	}
	if stored := self.stored[ref.RefId]; stored != nil && version <= min(stored.Version, self.sent[ref.RefId]) {
		ref.Version, ref.Chain = version, EvsChainNext(ref.Chain, held.pushId, held.statement.Sha256)
	} else {
		content := newEvsReseedContent(version, held.checked)
		if err := self.reseedVersion(ctx, ref, version, held, evsChangesWalk(held.checked.Changes), func(segmentId []byte) (bool, error) {
			return content.collected(segmentId, history), nil
		}); err != nil {
			return err
		}
	}
	self.noteSlots(ctx, ref, version, held)
	return nil
}

// Sends a checked version at its original position. Segments stream from the mirror before the version commits.
func (self *evsReseedRun) reseedVersion(ctx context.Context, ref *EvsReseedRef, version uint64, held *evsReseedHeld, walk evsChangeWalk, isCollected func([]byte) (bool, error)) error {
	statementBytes, statement, pushId, checked := held.statementBytes, held.statement, held.pushId, held.checked
	// what the version comes without, and the DROPs that took it (evs_reseed_dropped.go)
	took, err := self.holdDropped(ctx, ref, version, held, walk)
	if err != nil {
		return err
	}
	isDropped := func(segmentId []byte) (bool, error) {
		by, dropped, err := self.refDrops(ref).absent(ctx, version, statement, walk, evsEntryNamesSegment(segmentId))
		if err != nil || !dropped {
			return false, err
		}
		maps.Copy(took, by)
		self.result.DroppedCount++
		return true, nil
	}
	for _, object := range checked.NewObjects {
		switch object.Kind {
		case protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SEGMENT:
			if self.migrationId == (Id{}) {
				// a mirror still holds what a removal let go of: sent again, it would stop every walk after the first
				collected, err := isCollected(object.Id)
				if err != nil {
					return err
				}
				if collected {
					self.result.CollectedCount++
					continue
				}
			}
			err := error(ErrEvsReseedMirrorPartial)
			if !self.withheld[string(object.Id)] {
				err = self.sendSegment(ctx, object, pushId)
			}
			if errors.Is(err, ErrEvsReseedMirrorPartial) {
				collected, lookupErr := isCollected(object.Id)
				if lookupErr != nil {
					return lookupErr
				}
				if collected {
					self.result.CollectedCount++
					continue
				}
				dropped, lookupErr := isDropped(object.Id)
				if lookupErr != nil {
					return lookupErr
				}
				if dropped {
					continue
				}
				without, lookupErr := self.goesWithout(statement, walk, object.Id)
				if lookupErr != nil {
					return lookupErr
				}
				if without {
					continue
				}
			}
			if err != nil {
				return err
			}
		case protocol.EvsNewObjectKind_EVS_NEW_OBJECT_STAGED_SEGMENT:
			collected, err := isCollected(object.Id)
			if err != nil {
				return err
			}
			if collected {
				self.result.CollectedCount++
				continue
			}
			err = ErrEvsReseedMirrorPartial
			if !self.withheld[string(object.Id)] {
				err = self.sendStaged(ctx, checked.stagedWithin(object.Id), object, pushId)
			}
			if errors.Is(err, ErrEvsReseedMirrorPartial) {
				dropped, lookupErr := isDropped(object.Id)
				if lookupErr != nil {
					return lookupErr
				}
				if dropped {
					continue
				}
				without, lookupErr := self.goesWithout(statement, walk, object.Id)
				if lookupErr != nil {
					return lookupErr
				}
				if without {
					continue
				}
			}
			if err != nil {
				return err
			}
		}
	}
	send := func() (*protocol.EvsPushReply, error) {
		held.drops = self.refDrops(ref).proofsOf(took)
		if statement.Push.GetPartCount() == 0 {
			return self.post(ctx, &protocol.EvsReseedRequest{Statement: statementBytes, Payload: held.payload, Drops: held.drops})
		}
		return self.sendParts(ctx, held)
	}
	reply, err := send()
	if IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_SEGMENT_GONE) {
		// a segment an earlier version brought and evs no longer holds (evs_reseed_lost.go)
		mended, mendErr := self.mendCited(ctx, ref, version, held, walk, took)
		if mendErr != nil {
			return fmt.Errorf("%w: %w", err, mendErr)
		}
		if mended {
			reply, err = send()
		}
	}
	if err != nil {
		return err
	}
	if reply.GetVersion() != version {
		return fmt.Errorf("%w: %d, held at %d", ErrEvsReseedVersion, reply.GetVersion(), version)
	}
	ref.Version = version
	ref.Chain = EvsChainNext(ref.Chain, pushId, statement.Sha256)
	return nil
}

// A version the mirror holds, its records held to its statement (heldVersion).
type evsReseedHeld struct {
	statementBytes []byte
	statement      *EvsStatement
	pushId         Id
	checked        *EvsCheckedPayload
	// a one-part push's payload as its record keeps it, nil for a push in parts, whose parts are read again for their
	// calls
	payload []byte
	// each record's SHA-256, part 0 first, which a part's call holds the record it reads to
	recordSha256s [][sha256.Size]byte
	// the entry versions, by their place among the push's writes, the calls carry as zeros though the mirror holds
	// them, and the DROPs that took what the push comes without, which every call carries (evs_reseed_dropped.go)
	zeroed map[int]bool
	drops  []*protocol.EvsReseedDrop
}

// The statement the mirror holds at the ref's version, its push id and its records, part 0, the push's record or a
// push in parts' seal, and then each part's record, read a record at a time in part order through the checks
// (evsMirrorRecordCheck), so no push's parts are held together (owner decision 815).
func (self *evsReseedRun) heldVersion(ref *EvsReseedRef, version uint64) (*evsReseedHeld, error) {
	return self.heldVersionWithin(ref, version, nil)
}

// The statement the mirror holds at the ref's version.
func (self *evsReseedRun) heldStatement(ref *EvsReseedRef, version uint64) (*EvsStatement, error) {
	statementBytes, err := self.held(EvsMirrorStatementKey(ref.RefId, version))
	if err != nil {
		return nil, err
	}
	statement, err := ParseEvsStatement(statementBytes)
	if err != nil && self.format2 && errors.Is(err, ErrEvsFormatUnsupported) {
		statement, err = ParseEvsStatementFormat2(statementBytes)
	}
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(statement.Push.GetRepoId(), self.repo.repoId.Bytes()) || !bytes.Equal(statement.Push.GetRefId(), ref.RefId.Bytes()) {
		return nil, fmt.Errorf("%w: a statement of another ref at version %d", ErrEvsMirrorRecordInvalid, version)
	}
	return statement, nil
}

// Reads the held records using the caller's multipart change spool when one is supplied.
func (self *evsReseedRun) heldVersionWithin(ref *EvsReseedRef, version uint64, spool *evsChangeSpool) (*evsReseedHeld, error) {
	statement, err := self.heldStatement(ref, version)
	if err != nil {
		return nil, err
	}
	push := statement.Push
	pushId, err := IdFromBytes(push.GetPushId())
	if err != nil {
		return nil, err
	}
	held := &evsReseedHeld{statementBytes: statement.Bytes, statement: statement, pushId: pushId}
	check := newEvsMirrorRecordCheck(statement, int(push.GetPartCount())+1, self.format2)
	// the walk holds each version kept as zeros to a DROP (holdDropped)
	check.spool, check.elided = spool, true
	check.scanPathTail = self.store.migrationReplay
	for part := uint32(0); part <= push.GetPartCount(); part += 1 {
		record, err := self.held(EvsMirrorRecordKey(pushId, part))
		if err != nil {
			return nil, err
		}
		if push.GetPartCount() == 0 {
			if held.payload, err = evsReseedPayloadOf(record, self.format2); err != nil {
				// what the checks below refuse, as they refuse it
				held.payload = nil
			}
		}
		check.add(record)
	}
	if held.checked, err = check.finish(); err != nil {
		return nil, err
	}
	held.recordSha256s = check.sha256s
	return held, nil
}

// For a format-2 mirror, what the versions it holds of a ref say became of each other's kind-5 content.
type evsReseedHistory struct {
	changes *evsPathChanges
	// by segment id, the newest version that goes on with a segment an earlier one introduced: the kept chunks of large
	// files. The rest are named by the version that introduced them alone
	cited map[string]*evsReseedCited
}

// The newest version going on with a kind-5 segment that an earlier one introduced, the token paths it names it by, and
// whether a versioned version took the segment over, which then stays (§11.7's on row).
type evsReseedCited struct {
	version uint64
	paths   []string
	isKept  bool
}

// A history of no version.
func newEvsReseedHistory() *evsReseedHistory {
	return &evsReseedHistory{changes: newEvsPathChanges(), cited: map[string]*evsReseedCited{}}
}

// The history of a ref, read before the walk as far as the mirror holds the ref whole.
func (self *evsReseedRun) readHistory(ref *EvsReseedRef) *evsReseedHistory {
	history := newEvsReseedHistory()
	for version := uint64(1); version <= ref.MirrorVersion; version += 1 {
		held, err := self.heldVersion(ref, version)
		if err != nil {
			break
		}
		history.note(version, held.checked)
		if err := history.changes.noteMoves(self.store, ref.RefId, &EvsVerifiedStatement{Version: version, Statement: held.statement}, held.checked); err != nil {
			break
		}
	}
	return history
}

// Notes the next version.
func (self *evsReseedHistory) note(version uint64, checked *EvsCheckedPayload) {
	introduced := map[string]bool{}
	for _, object := range checked.NewObjects {
		introduced[string(object.Id)] = true
	}
	// only a version over a versionless one, or a rename's target, takes a versionless segment over, so only in a push that
	// changes a path which a versionless version wrote
	overVersionless := slices.ContainsFunc(checked.Changes, func(change *EvsCheckedChange) bool {
		return self.changes.follows(change.TokenPath.KeyString())
	})
	self.changes.note(version, checked.Changes)
	for _, change := range checked.Changes {
		path := change.TokenPath.KeyString()
		entry := &protocol.EvsEntryVersion{}
		if !change.WritesEntry() || proto.Unmarshal(change.EntryVersion, entry) != nil {
			continue
		}
		for _, locator := range entry.GetChain() {
			isKept := locator.GetKind() == uint32(protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT)
			if introduced[string(locator.GetId())] || !(isKept && overVersionless) &&
				locator.GetKind() != uint32(protocol.EvsLocatorKind_EVS_LOCATOR_VERSIONLESS_SEGMENT) {
				continue
			}
			cited := self.cited[string(locator.GetId())]
			if cited == nil {
				cited = &evsReseedCited{}
				self.cited[string(locator.GetId())] = cited
			}
			if cited.version != version {
				cited.version, cited.paths = version, nil
			}
			cited.paths = append(cited.paths, path)
			cited.isKept = cited.isKept || isKept
		}
	}
}

// What one version's kind-5 content is to its walk: see the file header.
type evsReseedContent struct {
	version uint64
	// by segment id: the token paths whose versions name it by a kind-5 locator, staged or not, and whether any
	// version names it by a kind-1 one
	kind5Paths map[string][]string
	kind1      map[string]bool
}

// What version's checked payload names of its kind-5 content, judged by the ref's history.
func newEvsReseedContent(version uint64, checked *EvsCheckedPayload) *evsReseedContent {
	content := &evsReseedContent{version: version, kind5Paths: map[string][]string{}, kind1: map[string]bool{}}
	for _, change := range checked.Changes {
		if !change.WritesEntry() {
			continue
		}
		entry := &protocol.EvsEntryVersion{}
		if proto.Unmarshal(change.EntryVersion, entry) != nil {
			continue
		}
		for _, locator := range entry.GetChain() {
			switch protocol.EvsLocatorKind(locator.GetKind()) {
			case protocol.EvsLocatorKind_EVS_LOCATOR_VERSIONLESS_SEGMENT:
				id := string(locator.GetId())
				content.kind5Paths[id] = append(content.kind5Paths[id], change.TokenPath.KeyString())
			case protocol.EvsLocatorKind_EVS_LOCATOR_SEGMENT:
				content.kind1[string(locator.GetId())] = true
			}
		}
	}
	return content
}

// Whether segmentId, which this version names, is content only of replaced versionless versions: kind-5 locators alone
// name it, and a later version the mirror holds replaced the last one naming it at each of its paths.
func (self *evsReseedContent) collected(segmentId []byte, history *evsReseedHistory) bool {
	named, paths := self.version, self.kind5Paths[string(segmentId)]
	if len(paths) == 0 || self.kind1[string(segmentId)] {
		return false
	}
	if cited := history.cited[string(segmentId)]; cited != nil && named < cited.version {
		if cited.isKept {
			return false
		}
		named, paths = cited.version, cited.paths
	}
	for _, path := range paths {
		if !history.changes.replacedSince(named, path) {
			return false
		}
	}
	return true
}

// What the reseed calls of a version whose records the mirror holds, already held to its statement, carry: a one-part
// push's payload as its record keeps it, with no parts, or a push in parts' every part as its record keeps it, in part
// order (QD-818), with no payload; never re-signed or rebuilt. With format2, a record's format-2 tail, its staged
// segments and its purge list, stays out of every call: staged content goes as uploads, and evs lists its own.
func evsReseedRecordOf(recordBytes []byte, format2 bool) (*EvsBatchRecord, error) {
	if format2 {
		record, _, err := ParseEvsBatchRecordFormat2(recordBytes)
		return record, err
	}
	return ParseEvsBatchRecord(recordBytes)
}

// A one-part push's payload as its record keeps it (evsReseedRecordOf).
func evsReseedPayloadOf(recordBytes []byte, format2 bool) ([]byte, error) {
	record, err := evsReseedRecordOf(recordBytes, format2)
	if err != nil {
		return nil, err
	}
	_, payload, err := ParseEvsPushRecordBody(record.Body)
	if err != nil {
		return nil, err
	}
	return payload, nil
}

// A part as its record keeps it (evsReseedRecordOf).
func evsReseedPartOf(recordBytes []byte, format2 bool) ([]byte, error) {
	record, err := evsReseedRecordOf(recordBytes, format2)
	if err != nil {
		return nil, err
	}
	_, part, _, _, err := ParseEvsSealPartRecord(record)
	if err != nil {
		return nil, err
	}
	return part, nil
}

// A push in parts' reseed calls (QD-836): each part in its own call, in part order, then the seal naming the places
// those calls answered, each the same bytes on every try. Each part is read again from the mirror for its call and held
// to the record checked (heldVersion), so one part is held at a time and a call sends what was checked (owner decision
// 815). A part call answered with a version found the push committed (§11.8's 5a), which answers the push with no
// seal. A seal answered 409 PARTS_MISSING sends every part again and seals again, at most PartsMissingRetryCount
// times. See the file header.
func (self *evsReseedRun) sendParts(ctx context.Context, held *evsReseedHeld) (*protocol.EvsPushReply, error) {
	partCount := held.statement.Push.GetPartCount()
	for tries := 0; ; tries += 1 {
		places := make([]*protocol.EvsPlace, partCount)
		writes := 0
		for index := range places {
			part, err := self.heldPart(held, uint32(index+1))
			if err != nil {
				return nil, err
			}
			if part, writes, err = held.zeroEntries(part, true, writes); err != nil {
				return nil, err
			}
			reply, err := self.post(ctx, &protocol.EvsReseedRequest{Statement: held.statementBytes, Parts: [][]byte{part}, PartNumber: uint32(index + 1), Drops: held.drops})
			if err != nil {
				return nil, err
			}
			if reply.GetPlace() == nil {
				if 0 < reply.GetVersion() {
					// the push stands committed
					return reply, nil
				}
				return nil, fmt.Errorf("%w: a reseed part answered with no place", ErrEvsReplyInvalid)
			}
			places[index] = reply.GetPlace()
		}
		reply, err := self.post(ctx, &protocol.EvsReseedRequest{Statement: held.statementBytes, PartPlaces: places, Drops: held.drops})
		if IsEvsRefusal(err, protocol.EvsRefusalCode_EVS_REFUSAL_PARTS_MISSING) && tries < self.repo.client.settings.PartsMissingRetryCount {
			continue
		}
		return reply, err
	}
}

// Part part of a held version as the mirror's record keeps it, read again and held to the SHA-256 of the record its
// checks read.
func (self *evsReseedRun) heldPart(held *evsReseedHeld, part uint32) ([]byte, error) {
	record, err := self.held(EvsMirrorRecordKey(held.pushId, part))
	if err != nil {
		return nil, err
	}
	if sha256.Sum256(record) != held.recordSha256s[part] {
		return nil, fmt.Errorf("%w: part %d's record is not the one checked", ErrEvsMirrorRecordInvalid, part)
	}
	return evsReseedPartOf(record, self.format2)
}

// One segment the new-objects item names, from the mirror's seg/ to evs, under the push that introduces it: its padded
// size is its byte count, and each attempt streams it from the mirror, never holding it (owner decision 814). One the
// mirror lacks is ErrEvsReseedMirrorPartial before anything is sent. evs answers a segment it already holds as it
// answers a new one.
func (self *evsReseedRun) sendSegment(ctx context.Context, object *EvsNewObject, pushId Id) error {
	key := EvsMirrorSegmentKey(object.Id)
	// a segment the mirror lacks ends here, before any call
	reader, err := self.open(key)
	if err != nil {
		return err
	}
	reader.Close()
	body := &evsRawBody{byteCount: int64(object.PaddedSize), open: func() (io.ReadCloser, error) { return self.open(key) }}
	return self.putSegment(ctx, object.Id, pushId, body)
}

// PUT .../segments of body under pushId, each attempt a fresh read of it, counted once evs answers it.
func (self *evsReseedRun) putSegment(ctx context.Context, segmentId []byte, pushId Id, body *evsRawBody) error {
	repo := self.repo
	call := &evsCall{
		route:   "PUT /evs/v1/repos/{repo_id}/segments/{segment_id}",
		method:  http.MethodPut,
		path:    "/evs/v1/repos/" + evsUrlId(repo.repoId) + "/segments/" + hex.EncodeToString(segmentId) + "?push=" + evsUrlId(pushId),
		repoId:  repo.repoId,
		role:    evsScopeAdmin,
		rawBody: body,
	}
	receipt := &protocol.EvsUploadReceipt{}
	if err := repo.client.retryRefusingNothing(ctx, func() error { return repo.client.http.callMessage(ctx, call, receipt) }); err != nil {
		return err
	}
	self.result.SegmentCount += 1
	return nil
}

// One staged segment of a format-2 version to evs, as an ordinary kind-5 upload under the push that stages it, which
// its header names (§11.13's re-seed row): from its record's tail as the mirror holds it, else, where the record came
// to the mirror without it (segment nil), from the mirror's seg/, as any segment.
func (self *evsReseedRun) sendStaged(ctx context.Context, segment *EvsStagedSegment, object *EvsNewObject, pushId Id) error {
	if segment == nil {
		if err := self.sendSegment(ctx, object, pushId); err != nil {
			return err
		}
	} else if err := self.putSegment(ctx, object.Id, pushId, newEvsRawBodyOfBytes(segment.Bytes)); err != nil {
		return err
	}
	self.result.StagedCount += 1
	return nil
}

// The slots a re-seeded version names: those its new-objects section introduces and those its entry versions name. One that
// only entry versions name which a DROP done there lists goes under this version where no other names it: evs takes a slot
// under none such.
func (self *evsReseedRun) noteSlots(ctx context.Context, ref *EvsReseedRef, version uint64, held *evsReseedHeld) {
	taken := map[string]bool{}
	drops, epoch := self.refDrops(ref), max(1, held.statement.Push.GetPathEpoch())
	dropping := self.withheld != nil && drops.read(ctx) == nil
	for _, change := range held.checked.Changes {
		if !change.WritesEntry() {
			continue
		}
		entry := &protocol.EvsEntryVersion{}
		if err := proto.Unmarshal(change.EntryVersion, entry); err != nil {
			continue
		}
		isTaken := dropping && self.doneThere(drops, version, epoch, change.TokenPath, entry.GetVersion()) != nil
		for _, slotId := range entry.GetSlotIds() {
			id := hex.EncodeToString(slotId)
			if isTaken {
				if _, named := taken[id]; !named {
					taken[id] = true
				}
				continue
			}
			taken[id] = false
			self.slotStatements[id] = held.statementBytes
		}
	}
	for _, object := range held.checked.NewObjects {
		if object.Kind == protocol.EvsNewObjectKind_EVS_NEW_OBJECT_SLOT {
			if id := hex.EncodeToString(object.Id); !taken[id] {
				self.slotStatements[id] = held.statementBytes
			}
		}
	}
	for id, isTaken := range taken {
		if isTaken && self.slotStatements[id] == nil {
			self.slotStatements[id] = held.statementBytes
		}
	}
}

// Every slot the mirror holds, after every ref's history. A slot no re-seeded version names is not sent, since evs
// takes none without one, and is reported; so is one evs refuses.
func (self *evsReseedRun) reseedSlots(ctx context.Context) error {
	keys, err := self.store.List(EvsMirrorSlots, nil)
	if err != nil {
		return err
	}
	for _, key := range keys {
		if err := ctx.Err(); err != nil {
			return err
		}
		slotId, err := IdFromBytes(key.ObjectId)
		if err != nil {
			continue
		}
		if self.withheld[string(key.ObjectId)] {
			self.result.DroppedCount++
			continue
		}
		statementBytes := self.slotStatements[hex.EncodeToString(key.ObjectId)]
		if statementBytes == nil {
			self.result.Slots = append(self.result.Slots, &EvsReseedSlot{SlotId: slotId})
			continue
		}
		slotBytes, err := self.held(key)
		if err != nil {
			return err
		}
		if _, err := self.post(ctx, &protocol.EvsReseedRequest{Statement: statementBytes, SlotId: slotId.Bytes(), Slot: slotBytes}); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			self.result.Slots = append(self.result.Slots, &EvsReseedSlot{SlotId: slotId, Refused: err})
			continue
		}
		self.result.SlotCount += 1
	}
	return nil
}

// Signs and files the EvsReseed over ref's re-seeded head.
func (self *evsReseedRun) fileReseed(ctx context.Context, ref *EvsReseedRef, incidentId []byte) error {
	client := self.repo.client
	signedBytes, err := SignEvsReseed(client.args.Sign, self.repo.repoId, ref.RefId, ref.Version, ref.Chain, incidentId)
	if err != nil {
		return err
	}
	reply, err := self.post(ctx, &protocol.EvsReseedRequest{Statement: signedBytes})
	if err != nil {
		return err
	}
	if reply.GetVersion() != ref.Version {
		return fmt.Errorf("%w: a reseed filed at %d, signed over %d", ErrEvsReseedVersion, reply.GetVersion(), ref.Version)
	}
	ref.Lost, ref.LostCount, err = evsReseedLossesOf(reply)
	return err
}
