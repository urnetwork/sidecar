//go:build sidecar_testhooks

// FS-107 on real engines (§11.14's dependency and reads rows; owner decision 584; FI-18; SEARCH-M10-36): full entries on
// the evs world at format 2 (fs74.go's settings), each writer's in-ref IndexWriter (SEARCH-M10-13) planning its head
// beside its content push, through evsservice's engine on T2's fakes and, through server's evshost, on T3's stores;
// the index read back through EvsRepo's verifying reader, as every index builder reads it.
//
//	Fs107FullEntriesOnEvs  writerA's note D is created and edited twice, each push's full entry replacing the last in
//	                       writerA's head, so one file holds D, at its newest version, live; the purge is turned on
//	                       and evacuation's sweep runs a day on, and the index reads the same; writerB edits D, its full
//	                       entry in writerB's own head, and the newest version is the one live, writerA's older entry
//	                       standing beside it and masked by version; the sweep runs again and the index reads the same
//
// The schedule checks the index after every step against the verified content revisions and replays
// the committed index bytes through the independent FI-22 oracle.
//
// The rest of FS-107 (seals, large entries, merges, slot reuse, backfills, DROPs, the reserved kind and a fresh device's
// search) runs on the search world (fs107_test.go), whose store stands in for evs, until merges, backfills and a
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

var Fs107 = Register("FS-107", "", []Tier{TierT2, TierT3}, Fs107FullEntriesOnEvs)

// D's path on the evs world.
const fs107EvsPath = "notes/field-log.md"

// The path version of an actual committed write, independently read back
// from content history without reading the indexed document's body.
func nativeIndexedPathVersion(ctx context.Context, world *EvsWorld, writer string, path string, removed bool) (uint64, error) {
	commit, pushId, err := world.CommittedVersion(writer, path)
	if err != nil {
		return 0, err
	}
	history, err := world.Device("reader").Repo.History(ctx, &sidecar.EvsReadArgs{
		Path: path, Fresh: true, NewestLife: true,
	})
	if err != nil {
		return 0, err
	}
	if len(history.Versions) == 0 {
		return 0, fmt.Errorf("%s has no committed content version", path)
	}
	latest := history.Versions[0]
	if latest.CommitVersion != commit || latest.PushId != pushId || latest.Version == 0 ||
		latest.SignerSidecarId != world.Device(writer).Signer.SidecarId || latest.Removed != removed || latest.Ignored {
		return 0, fmt.Errorf("%s's verified head does not name %s's committed push at %d", path, writer, commit)
	}
	return latest.Version, nil
}

func nativeIndexWriterHeadSuffix(writerId sidecar.Id) string {
	signer := sidecar.EvsKeyId(writerId)
	return "/w/" + signer[:2] + "/" + signer + "/0"
}

type fs107EvsRevision struct {
	writer   string
	version  uint64
	headPath string
}

// See the file header.
func Fs107FullEntriesOnEvs(net *Net) *Schedule {
	schedule, _ := newFs107FullEntriesSchedule(net)
	return schedule
}

func newFs107FullEntriesSchedule(net *Net) (*Schedule, *fs107EvsRevision) {
	world := NewEvsWorld(net, fs74EvsWorldSettings())
	a := &fs107EvsRevision{writer: "writerA"}
	b := &fs107EvsRevision{writer: "writerB"}
	write := func(revision *fs107EvsRevision, content string) func(ctx context.Context, net *Net) error {
		commit := world.Write(revision.writer, fs107EvsPath, []byte(content))
		return func(ctx context.Context, net *Net) error {
			if err := commit(ctx, net); err != nil {
				return err
			}
			version, err := nativeIndexedPathVersion(ctx, world, revision.writer, fs107EvsPath, false)
			if err != nil {
				return err
			}
			if version <= max(a.version, b.version) {
				return fmt.Errorf("%s's committed content did not advance D to a new version", revision.writer)
			}
			revision.version = version
			return nil
		}
	}

	reader := newFs74Written(world)
	var indexRead *sidecar.SearchTestEvsIndex
	var held []sidecar.SearchTestHeld
	evacuate := world.EvacuateAt(sidecar.EvsRepoFormat2, nil)
	sweep := func(ctx context.Context, net *Net) error {
		if err := evacuate(ctx, net); err != nil {
			return err
		}
		// The sweep can affect readable files without changing the head.
		reader = newFs74Written(world)
		return nil
	}
	check := NewInvariant("FI-18/full-entries", func(ctx context.Context, oracle *Oracle) error {
		if oracle.Final && b.version == 0 {
			return errors.New("the second writer never committed its edit")
		}
		if a.version == 0 {
			return nil
		}
		index, err := reader.readIndex(ctx, oracle)
		if err != nil {
			return err
		}
		repo := world.Device("reader").Repo
		key, err := sidecar.SearchTestEvsDocKey(ctx, repo, world.RefId(), fs107EvsPath)
		if err != nil {
			return err
		}
		want := []*fs107EvsRevision{a}
		if b.version != 0 {
			want = append(want, b)
		}
		if actual, expected := index.Live[key], want[len(want)-1].version; actual != expected {
			return fmt.Errorf("D is live at version %d, expected committed content version %d", actual, expected)
		}
		if indexRead != index {
			held, err = sidecar.SearchTestEvsFilesHolding(ctx, repo, nil, fs107EvsPath)
			if err != nil {
				return err
			}
			indexRead = index
		}
		if len(held) != len(want) {
			return fmt.Errorf("D is held in %v, wanted one full entry for each of %d writers", held, len(want))
		}
		for _, revision := range want {
			end := nativeIndexWriterHeadSuffix(world.Device(revision.writer).Signer.SidecarId)
			at := slices.IndexFunc(held, func(file sidecar.SearchTestHeld) bool {
				return file.Version == revision.version && file.Live && strings.HasSuffix(file.Path, end)
			})
			if at < 0 {
				return fmt.Errorf("%s's head has no full entry for D at version %d: %v", revision.writer, revision.version, held)
			}
			if revision.headPath == "" {
				revision.headPath = held[at].Path
			}
			if held[at].Path != revision.headPath {
				return fmt.Errorf("%s's unsealed head moved from %s to %s", revision.writer, revision.headPath, held[at].Path)
			}
		}
		return nil
	})

	steps := []*Step{
		{Actor: "writerA", Action: world.Setup},
		{Actor: "writerA", Action: fs74InstallIndexWriters(world, "writerA", "writerB")},
		{Actor: "writerA", Action: write(a, "Field log\nkestrel osprey\n")},
		{Actor: "writerA", Action: write(a, "Field log\nkestrel plover\n")},
		{Actor: "writerA", Action: write(a, "Field log\nkestrel quail\n")},
		// the purge on, and evacuation's sweep a day on, so no replaced version of D's head is left to read
		{Actor: "admin", Action: world.SetFormat2Modes(&EvsWorldFormat2Settings{Purge: "on", Drop: "observe"})},
		{Advance: 26 * time.Hour},
		{Actor: "taskworker", Action: sweep},
		{Actor: "writerB", Action: write(b, "Field log\nkestrel vireo\n")},
		{Advance: 26 * time.Hour},
		{Actor: "taskworker", Action: sweep},
	}
	checks := append([]Invariant{check}, registerNativeIndexReplay(net, world, "FS-107's native index", 4, 0)...)
	return &Schedule{Steps: steps, Check: checks, Tiers: []Tier{TierT2, TierT3}}, b
}
