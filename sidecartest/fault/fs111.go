//go:build sidecar_testhooks

// FS-111 on real engines (§11.14's cut, epoch, erase and writers rows; §11.12's cut and reconcile rows; D-EVS-66,
// I-EVS-17, FI-2, FI-19; SEARCH-M10-37): an erasure's CUT fencing an index push paused before its head CAS, on the evs
// world at format 2 (fs74.go's settings), the index's own eraser (SEARCH-M10-16, SEARCH-M10-17) reaching evs through
// EvsRepo (search_erase_evs_testhooks.go) as every index builder does, through evsservice's engine on T2's fakes and,
// through server's evshost, on T3's stores.
//
//	Fs111CutFencesAPausedPushOnEvs  writerA's in-ref push writes a note D into its head; its next push, of another
//	                                note, planned with D still in that head, is paused at evs1 just before its head
//	                                CAS; eraser B, the repo's admin, CUTs D through EvsRepo, moving the ref's
//	                                index_epoch to the CUT's version, then rewrites writerA's head by CLOSURE and dies
//	                                right after it; the paused push, released, is refused 409 INDEX_EPOCH, its push id
//	                                never committing (FI-2), and is planned again from the head and the erasure set,
//	                                committing the new note without D; the clock passes 20 min, and B's device
//	                                starting again resumes the erasure from evs's state; the reader's view of the index
//	                                holds D nowhere live and the new note live
//
// The schedule checks the parked push's exact outcome, the committed epoch and CLOSURE, and the current index.
//
// Not here, beside what fs111_test.go's header names: a slot-keyed repo's ERASEs and its keys (the world is a
// general repo, whose CLOSUREs no ERASE follows, their keys riding segments) and the purge of the old ciphertext
// (EVSB-M10-01's purge is not wired: nothing calls PurgeSink.Certain), so FI-19's stored-version clause is the search
// world's (fs111_test.go); and completion, since EvsRepo's Retained names no removed index path and answers
// incomplete, so no erasure on the real store says complete yet (SEARCH-M10-17's draft). The index's seams here are the
// root's under sidecar_testhooks alone, so the case is registered only on that build.

package fault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/protocol"
)

var Fs111 = Register("FS-111", "", []Tier{TierT2, TierT3}, Fs111CutFencesAPausedPushOnEvs)

// fs74.go's world, writerB the repo's admin: the eraser.
func fs111EvsWorldSettings() *EvsWorldSettings {
	settings := DefaultEvsWorldSettings()
	for _, device := range settings.Devices {
		if device.Name == "writerB" {
			device.Admin = true
		}
	}
	return settings
}

// See the file header.
func Fs111CutFencesAPausedPushOnEvs(net *Net) *Schedule {
	schedule, _ := newFs111CutSchedule(net)
	return schedule
}

type fs111EvsExpectation struct {
	parked         sidecar.Id
	rebuilt        sidecar.Id
	rebuiltVersion uint64
	finished       bool
}

func newFs111CutSchedule(net *Net) (*Schedule, *fs111EvsExpectation) {
	world := NewEvsWorld(net, fs111EvsWorldSettings())
	expected := &fs111EvsExpectation{}
	digest := sha256.Sum256([]byte("fs111 evs erasure"))
	erasureId := sidecar.Id(digest[:16])
	notes := map[string][]byte{
		"notes/cormorant.md":  []byte("the cormorant at noon\n"),
		"notes/lighthouse.md": []byte("a lighthouse keeper's log\n"),
	}
	// the repo's admin, whose erasure set versions count
	isAdmin := func(signer sidecar.Id) bool {
		eraser := world.Device("writerB")
		return eraser != nil && signer == eraser.Signer.SidecarId
	}
	install := func(ctx context.Context, net *Net) error {
		for _, name := range []string{"writerA", "writerB"} {
			device := world.Device(name)
			if device == nil || device.Client == nil {
				return fmt.Errorf("device %s is not started", name)
			}
			remove, err := sidecar.InstallSearchTestIndexWriter(device.Client, &sidecar.SearchTestIndexWriterArgs{IsAdmin: isAdmin})
			if err != nil {
				return err
			}
			context.AfterFunc(net.Context(), remove)
		}
		return nil
	}
	docKey := func(ctx context.Context, path string) ([16]byte, error) {
		return sidecar.SearchTestEvsDocKey(ctx, world.Device("reader").Repo, world.RefId(), path)
	}
	read := func(ctx context.Context) (*sidecar.SearchTestEvsIndex, error) {
		return sidecar.ReadSearchTestEvsIndex(ctx, world.Device("reader").Repo, nil, isAdmin)
	}
	eraser := func(ctx context.Context) (*sidecar.IndexEraser, error) {
		return sidecar.NewSearchTestEvsEraser(ctx, world.Device("writerB").Repo, nil, isAdmin)
	}
	var originalVersion, cutVersion uint64
	var initialAttempts int
	var closureReached, resumed bool

	checkFence := NewInvariant("FI-2/paused-push", func(ctx context.Context, oracle *Oracle) error {
		if oracle.Final && (expected.parked == (sidecar.Id{}) || !expected.finished) {
			return errors.New("the parked and rebuilt attempts were not both observed")
		}
		if expected.parked == (sidecar.Id{}) {
			return nil
		}
		if version, committed := world.committedVersionOf(expected.parked); committed {
			return fmt.Errorf("the parked attempt committed at %d", version)
		}
		if !expected.finished {
			return nil
		}
		if version, committed := world.committedVersionOf(expected.rebuilt); !committed || version <= cutVersion {
			return fmt.Errorf("the distinct rebuilt attempt was not committed after the CUT at %d", cutVersion)
		}
		for _, attempt := range world.Attempts() {
			if attempt.PushId == expected.parked && attempt.Answer != nil &&
				attempt.Answer.Status == http.StatusConflict && attempt.Answer.Code == protocol.EvsRefusalCode_EVS_REFUSAL_INDEX_EPOCH {
				return nil
			}
		}
		return errors.New("the parked attempt did not receive 409 INDEX_EPOCH")
	})

	// A new head ETag is a new committed state. Inspection uses the
	// separate reader while the writer's CAS or the eraser is parked.
	var index *sidecar.SearchTestEvsIndex
	var verifiedCut *sidecar.SearchTestEvsCut
	var epoch uint64
	var closures []*sidecar.EvsClosure
	var afterClosure []sidecar.SearchTestHeld
	var checkedHead string
	checkIndex := NewInvariant("FI-19/current-index", func(ctx context.Context, oracle *Oracle) error {
		if oracle.Final && (!resumed || expected.rebuiltVersion == 0) {
			return errors.New("the eraser's resume and rebuilt commit were not observed")
		}
		if originalVersion == 0 {
			return nil
		}
		head, err := oracle.View.Head(ctx, world.RepoId, world.RefId())
		if err != nil {
			return err
		}
		if head == nil || head.Etag == "" {
			return errors.New("the verified index has no committed head")
		}
		repo := world.Device("reader").Repo
		erased, err := docKey(ctx, "notes/cormorant.md")
		if err != nil {
			return err
		}
		if head.Etag != checkedHead {
			index, err = read(ctx)
			if err != nil {
				return err
			}
			verifiedCut, err = sidecar.ReadSearchTestEvsCut(ctx, repo, erased, originalVersion, isAdmin)
			if err != nil {
				return err
			}
			if verifiedCut.RefVersion != index.Version {
				return fmt.Errorf("the CUT and the physical entries were read at different index heads: %d and %d",
					verifiedCut.RefVersion, index.Version)
			}
			// the same head once the CUT's signer administers the repo no more: the set goes on counting
			signerGone, err := sidecar.ReadSearchTestEvsCut(ctx, repo, erased, originalVersion, func(sidecar.Id) bool { return false })
			if err != nil {
				return fmt.Errorf("the CUT set, its signer gone: %w", err)
			}
			if signerGone.Commit != verifiedCut.Commit || signerGone.Masks != verifiedCut.Masks {
				return fmt.Errorf("the CUT set, its signer gone, is at %d and masks %t, before that at %d and %t",
					signerGone.Commit, signerGone.Masks, verifiedCut.Commit, verifiedCut.Masks)
			}
			epoch, err = sidecar.SearchTestEvsIndexEpoch(ctx, repo, nil)
			if err != nil {
				return err
			}
			closures, err = repo.ReadClosures(ctx, nil, 0)
			if err != nil {
				return err
			}
			if len(closures) != 0 {
				afterClosure, err = sidecar.SearchTestEvsFilesHolding(ctx, repo, nil, "notes/cormorant.md")
				if err != nil {
					return err
				}
			}
			checkedHead = head.Etag
		}
		if cutVersion == 0 {
			if index.Live[erased] != originalVersion || len(closures) != 0 || verifiedCut.Set != nil {
				return fmt.Errorf("before the CUT, D is live at %d and there are %d CLOSUREs", index.Live[erased], len(closures))
			}
			return nil
		}
		cuts := verifiedCut.Set.GetErasures()
		if epoch != cutVersion || verifiedCut.Commit != cutVersion || len(cuts) != 1 || !isAdmin(verifiedCut.Signer) {
			return fmt.Errorf("at CUT %d the index epoch is %d and the verified set is at %d with %d requests",
				cutVersion, epoch, verifiedCut.Commit, len(cuts))
		}
		cut := cuts[0]
		adminId := world.Device("writerB").Signer.SidecarId
		docs := cut.GetDocs()
		if !bytes.Equal(cut.GetErasureId(), erasureId.Bytes()) || !bytes.Equal(cut.GetEraserSidecarId(), adminId.Bytes()) ||
			len(docs) != 1 || !bytes.Equal(docs[0].GetDocKey(), erased[:]) || docs[0].GetVersion() != originalVersion {
			return errors.New("the verified CUT set does not name D's committed version and the admin's erasure")
		}
		if closureReached && len(closures) == 0 {
			return errors.New("the CLOSURE barrier was reached without a committed CLOSURE")
		}
		if !verifiedCut.Masks {
			return errors.New("the native index view does not mask D's original version after the CUT")
		}
		if len(closures) == 0 && index.Live[erased] != originalVersion {
			return fmt.Errorf("between CUT and CLOSURE, D's physical entry is at %d, expected %d",
				index.Live[erased], originalVersion)
		}
		for _, closure := range closures {
			if closure.ErasureId != erasureId || !isAdmin(closure.EraserSidecarId) || closure.Version <= cutVersion {
				return fmt.Errorf("a CLOSURE at %d does not belong to the admin's CUT at %d", closure.Version, cutVersion)
			}
		}
		if len(closures) != 0 && (index.Live[erased] != 0 || len(afterClosure) != 0) {
			return fmt.Errorf("after the CLOSURE, D is live at %d with current index files %v", index.Live[erased], afterClosure)
		}
		if expected.rebuiltVersion != 0 {
			kept, err := docKey(ctx, "notes/lighthouse.md")
			if err != nil {
				return err
			}
			if index.Version <= cutVersion || index.Live[kept] != expected.rebuiltVersion {
				return fmt.Errorf("after the CUT the ref is at %d and the rebuilt note is live at %d, expected %d",
					index.Version, index.Live[kept], expected.rebuiltVersion)
			}
		}
		return nil
	})

	writeFirst := world.Write("writerA", "notes/cormorant.md", notes["notes/cormorant.md"])
	steps := []*Step{
		{Actor: "writerA", Action: world.Setup},
		{Actor: "writerA", Action: install},
		{Actor: "writerA", Action: func(ctx context.Context, net *Net) error {
			if err := writeFirst(ctx, net); err != nil {
				return err
			}
			var err error
			originalVersion, err = nativeIndexedPathVersion(ctx, world, "writerA", "notes/cormorant.md", false)
			initialAttempts = len(world.DevicePushIds("writerA"))
			return err
		}},
		// planned with D in writerA's head, and paused at its head CAS: the cormorant note's CAS passed first
		{Actor: "writerA", Action: world.Write("writerA", "notes/lighthouse.md", notes["notes/lighthouse.md"]), Background: true},
		{Actor: "evs1", Await: evsservice.BarrierHeadCasBefore, AwaitSkip: 1},
		{Actor: "check", Action: func(ctx context.Context, net *Net) error {
			ids := world.DevicePushIds("writerA")
			if len(ids) != initialAttempts+1 {
				return fmt.Errorf("the CAS held %d new writer push IDs, expected one", len(ids)-initialAttempts)
			}
			for _, attempt := range world.Attempts() {
				if attempt.PushId == ids[initialAttempts] && attempt.Return == 0 {
					expected.parked = attempt.PushId
					return nil
				}
			}
			return errors.New("no unanswered push attempt matches the writer parked at CAS")
		}},
		{Actor: "writerB", Action: func(ctx context.Context, net *Net) error {
			key, err := docKey(ctx, "notes/cormorant.md")
			if err != nil {
				return err
			}
			b, err := eraser(ctx)
			if err != nil {
				return err
			}
			result, err := b.Cut(ctx, &sidecar.IndexCutArgs{
				ErasureId: erasureId, Documents: []*sidecar.IndexCutDocument{{Key: key, Version: originalVersion}},
			})
			if err != nil {
				return fmt.Errorf("B's CUT: %w", err)
			}
			if !result.Pushed || result.Version == 0 {
				return fmt.Errorf("B's CUT pushed nothing: %+v", result)
			}
			cutVersion = result.Version
			epoch, err := sidecar.SearchTestEvsIndexEpoch(ctx, world.Device("reader").Repo, nil)
			if err != nil {
				return err
			}
			if epoch != cutVersion {
				return fmt.Errorf("after the CUT at %d the ref's index_epoch is %d", cutVersion, epoch)
			}
			return nil
		}},
		// B rewrites writerA's head, which still holds D, and dies right after its first CLOSURE
		{Actor: "writerB", Action: func(ctx context.Context, net *Net) error {
			b, err := eraser(ctx)
			if err != nil {
				return err
			}
			_, err = b.Rewrite(ctx, &sidecar.IndexRewriteArgs{ErasureId: erasureId})
			return err
		}, Background: true},
		{Actor: "writerB", Await: "evs.index.erase.closed"},
		{Actor: "check", Action: func(ctx context.Context, net *Net) error {
			closureReached = true
			return nil
		}},
		{Actor: "writerB", Kill: true},
		{Release: []string{evsservice.BarrierHeadCasBefore}},
		{Actor: "writerA", Join: true},
		// The independent content read ties the live index entry to the
		// particular rebuilt push rather than to the parked attempt.
		{Actor: "check", Action: func(ctx context.Context, net *Net) error {
			_, rebuilt, err := world.CommittedVersion("writerA", "notes/lighthouse.md")
			if err != nil {
				return err
			}
			if rebuilt == expected.parked {
				return errors.New("the writer did not rebuild after the fenced attempt")
			}
			expected.rebuiltVersion, err = nativeIndexedPathVersion(ctx, world, "writerA", "notes/lighthouse.md", false)
			if err != nil {
				return err
			}
			expected.rebuilt, expected.finished = rebuilt, true
			return nil
		}},
		// 20 min pass, and B's device starts again
		{Advance: 20 * time.Minute},
		{Actor: "writerB", Action: func(ctx context.Context, net *Net) error {
			restarted, err := eraser(ctx)
			if err != nil {
				return err
			}
			resumeResult, err := restarted.Resume(ctx, &sidecar.IndexResumeArgs{ErasureId: erasureId, Role: sidecar.IndexResumeEraser})
			if err != nil {
				return fmt.Errorf("B's resume: %w", err)
			}
			if resumeResult.Rewrite == nil || resumeResult.Cut != nil {
				return fmt.Errorf("B's resume: %+v", resumeResult)
			}
			closures, err := sidecar.SearchTestEvsClosureCount(ctx, world.Device("writerB").Repo, nil, erasureId)
			if err != nil {
				return err
			}
			if closures == 0 {
				return fmt.Errorf("evs holds no CLOSURE of the erasure")
			}
			resumed = true
			return nil
		}},
	}
	return &Schedule{
		Steps: steps,
		Check: []Invariant{world.Outcomes(), checkFence, checkIndex},
		Tiers: []Tier{TierT2, TierT3},
	}, expected
}
