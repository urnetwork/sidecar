//go:build sidecar_testhooks

// FS-108 on real engines (§11.14's tombstones and roll-up rows; FI-18, FI-20; SEARCH-M10-36): a removal's tombstone and
// two roll-ups on the evs world at format 2 (fs74.go's settings), each writer's in-ref IndexWriter (SEARCH-M10-13)
// writing its head beside its content push and SEARCH-M10-11's roller reaching evs through EvsRepo, through evsservice's
// engine on T2's fakes and, through server's evshost, on T3's stores; the index read back through EvsRepo's verifying
// reader, as every index builder reads it.
//
//	Fs108RemovalOnEvs  writerA's notes D and E fill a bucket that, 100 days on, writerA rolls into all; writerA removes
//	                   D, its push writing a tombstone into writerA's head in a new bucket, which masks all's row: D is
//	                   live nowhere; the purge on and evacuation's sweep a day on leave that as it was; 100 days on
//	                   writerB rolls the new bucket up, dropping all's row and then the tombstone, so nothing of D is
//	                   left in the index while E stays live in all
//
// The schedule checks the committed mask and the unchanged control document throughout both roll-ups.
// FI-22 replays each verified commit, including the lock held before a roll-up frees it in its final push.
//
// The rest of FS-108 (the variants, sealing, merging and slot reuse under a tombstone, the skewed writers' promotion,
// the decoder's refusals and a fresh device's search) runs on the search world (fs108_test.go) until merges and a
// device's sync run over EvsRepo (SEARCH-M10-19's source). The index's seams here are the root's under
// sidecar_testhooks alone, so the case is registered only on that build.

package fault

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
)

var Fs108 = Register("FS-108", "", []Tier{TierT2, TierT3}, Fs108RemovalOnEvs)

// See the file header.
func Fs108RemovalOnEvs(net *Net) *Schedule {
	schedule, _ := newFs108RemovalSchedule(net)
	return schedule
}

func newFs108RemovalSchedule(net *Net) (*Schedule, *uint64) {
	world := NewEvsWorld(net, fs74EvsWorldSettings())
	const removed, kept = "notes/marten.md", "notes/heron.md"
	const keptText = "Heron\nheron at the tideline\n" +
		"A lantern illuminated a narrow footbridge while the crew laid sandstone markers. " +
		"Beyond the quiet harbor, swallows circled a cedar grove beneath a violet sky. " +
		"A traveler recorded each crossing and sketched the weathered sailboats at dusk.\n"
	const (
		writing = iota
		inAll
		masked
		retired
	)
	phase := writing
	var removedVersion, keptVersion, tombstoneVersion uint64
	var firstBucket, removalBucket uint32
	var maskedFiles []sidecar.SearchTestHeld

	write := func(path, content string, expected *uint64) func(context.Context, *Net) error {
		commit := world.Write("writerA", path, []byte(content))
		return func(ctx context.Context, net *Net) error {
			if err := commit(ctx, net); err != nil {
				return err
			}
			version, err := nativeIndexedPathVersion(ctx, world, "writerA", path, false)
			if err == nil {
				*expected = version
			}
			return err
		}
	}
	rollUp := func(writer string, next int) []*Step {
		roll := fs75RollUpOnEvs(world, writer)
		action := func(ctx context.Context, net *Net) error {
			if err := roll(ctx, net); err != nil {
				return err
			}
			phase = next
			return nil
		}
		return []*Step{
			{Actor: writer, Action: action, Background: true},
			{Actor: writer, Await: "evs.index.rollup.locked"},
			{Release: []string{"evs.index.rollup.locked"}},
			{Actor: writer, Join: true},
		}
	}
	remove := world.Remove("writerA", removed)
	reader := newFs74Written(world)
	var lastIndex *sidecar.SearchTestEvsIndex
	var held []sidecar.SearchTestHeld
	evacuate := world.EvacuateAt(sidecar.EvsRepoFormat2, nil)

	check := NewInvariant("FI-18/FI-20/removal-mask", func(ctx context.Context, oracle *Oracle) error {
		if oracle.Final && (phase != retired || keptVersion == 0 || removalBucket == 0) {
			return errors.New("the removal, retained control, and both roll-ups were not observed")
		}
		if removedVersion == 0 {
			return nil
		}
		index, err := reader.readIndex(ctx, oracle)
		if err != nil {
			return err
		}
		repo := world.Device("reader").Repo
		key, err := sidecar.SearchTestEvsDocKey(ctx, repo, world.RefId(), removed)
		if err != nil {
			return err
		}
		if keptVersion != 0 {
			keptKey, err := sidecar.SearchTestEvsDocKey(ctx, repo, world.RefId(), kept)
			if err != nil {
				return err
			}
			if live := index.Live[keptKey]; live != keptVersion {
				return fmt.Errorf("E is live at version %d, expected committed content version %d", live, keptVersion)
			}
		}
		live := index.Live[key]
		if lastIndex != index {
			held, err = sidecar.SearchTestEvsFilesHolding(ctx, repo, nil, removed)
			if err != nil {
				return err
			}
			lastIndex = index
		}
		allEntry := func(file sidecar.SearchTestHeld) bool {
			return file.Live && file.Version == removedVersion && strings.Contains(file.Path, "/a/")
		}
		writerHead := nativeIndexWriterHeadSuffix(world.Device("writerA").Signer.SidecarId)
		switch phase {
		case writing:
			if live != removedVersion || len(held) != 1 || !held[0].Live || held[0].Version != removedVersion ||
				!strings.HasSuffix(held[0].Path, writerHead) || len(index.Buckets) != 1 || index.RolledThroughDay != 0 {
				return fmt.Errorf("D before roll-up is live at %d in %v, buckets %v", live, held, index.Buckets)
			}
			if firstBucket == 0 {
				firstBucket = index.Buckets[0]
			}
			if index.Buckets[0] != firstBucket {
				return fmt.Errorf("D's original bucket changed from %d to %d", firstBucket, index.Buckets[0])
			}
		case inAll:
			if live != removedVersion || len(held) != 1 || !allEntry(held[0]) ||
				len(index.Buckets) != 0 || index.RolledThroughDay < firstBucket {
				return fmt.Errorf("after the first roll-up D is live at %d in %v, buckets %v, rolled through %d",
					live, held, index.Buckets, index.RolledThroughDay)
			}
		case masked:
			tombstone := func(file sidecar.SearchTestHeld) bool {
				return !file.Live && file.Version == tombstoneVersion && strings.HasSuffix(file.Path, writerHead)
			}
			if live != 0 || len(held) != 2 || !slices.ContainsFunc(held, allEntry) || !slices.ContainsFunc(held, tombstone) ||
				len(index.Buckets) != 1 || index.Buckets[0] <= index.RolledThroughDay {
				return fmt.Errorf("D's old all entry is live at %d with files %v, buckets %v, rolled through %d",
					live, held, index.Buckets, index.RolledThroughDay)
			}
			if removalBucket == 0 {
				removalBucket = index.Buckets[0]
				maskedFiles = slices.Clone(held)
			}
			if index.Buckets[0] != removalBucket || !slices.Equal(held, maskedFiles) {
				return fmt.Errorf("D's masked files changed from %v to %v before the second roll-up", maskedFiles, held)
			}
		case retired:
			if live != 0 || len(held) != 0 || len(index.Buckets) != 0 || index.RolledThroughDay < removalBucket {
				return fmt.Errorf("after the second roll-up D is live at %d with files %v, buckets %v, rolled through %d",
					live, held, index.Buckets, index.RolledThroughDay)
			}
		}
		return nil
	})

	steps := []*Step{
		{Actor: "writerA", Action: world.Setup},
		{Actor: "writerA", Action: fs74InstallIndexWriters(world, "writerA", "writerB")},
		{Actor: "writerA", Action: write(removed, "Marten\nmarten martenold\n", &removedVersion)},
		{Actor: "writerA", Action: write(kept, keptText, &keptVersion)},
		// past the bucket's window and the next one, so it is expired, and rolled into all
		{Advance: 100 * 24 * time.Hour},
	}
	steps = append(steps, rollUp("writerA", inAll)...)
	steps = append(steps, []*Step{
		// D removed in a new bucket: the tombstone in writerA's head masks all's row
		{Actor: "writerA", Action: func(ctx context.Context, net *Net) error {
			if err := remove(ctx, net); err != nil {
				return err
			}
			version, err := nativeIndexedPathVersion(ctx, world, "writerA", removed, true)
			if err != nil {
				return err
			}
			if version <= removedVersion {
				return fmt.Errorf("D's committed removal did not advance past version %d", removedVersion)
			}
			tombstoneVersion = version
			phase = masked
			return nil
		}},
		// the purge on, and evacuation's sweep a day on: the index reads the same
		{Actor: "admin", Action: world.SetFormat2Modes(&EvsWorldFormat2Settings{Purge: "on", Drop: "observe"})},
		{Advance: 26 * time.Hour},
		{Actor: "taskworker", Action: func(ctx context.Context, net *Net) error {
			if err := evacuate(ctx, net); err != nil {
				return err
			}
			reader = newFs74Written(world)
			return nil
		}},
		// the new bucket rolled: all's row and then the tombstone go
		{Advance: 100 * 24 * time.Hour},
	}...)
	steps = append(steps, rollUp("writerB", retired)...)
	checks := append([]Invariant{check}, registerNativeIndexReplay(net, world, "FS-108's native index", 3, 2)...)
	return &Schedule{Steps: steps, Check: checks, Tiers: []Tier{TierT2, TierT3}}, &keptVersion
}
