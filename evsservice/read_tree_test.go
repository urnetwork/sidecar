package evsservice

import (
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A Go app that follows a folder reads the files of a large push one by one. Each read proves its file under the push's
// root, and the part's hash tree is made once for them all, not once for every file: the later reads take the tree the
// first one left beside the checked part, side by side too. A cache with no room keeps none, and each read makes its own.
func TestReadsOfOnePushShareItsPartsHashTree(t *testing.T) {
	world := newEvsWorld(t)
	changes := []*worldChange{}
	for file := range 1_500 {
		changes = append(changes, &worldChange{path: worldPath(fmt.Sprintf("file %05d", file)), version: 1})
	}
	slices.SortFunc(changes, func(a, b *worldChange) int { return a.path.Compare(b.path) })
	world.pushInParts(changes...)
	for _, c := range []struct {
		name  string
		bytes int64
		kept  bool
	}{
		{"a cache of the usual size", world.settings.RecordCacheByteCount, true},
		{"a cache that holds the records alone", 512 * 1024, false},
	} {
		settings := *world.settings
		settings.RecordCacheByteCount = c.bytes
		records := NewRecordCache(&settings)
		prove := func(change *worldChange) (*sidecar.EvsChangeTree, error) {
			pushes := newReadPushes(&EvsEngine{records: records}, world.ctx, world.cluster, world.repoId, world.refId, world.head.Head)
			push, err := pushes.at(1)
			if err != nil {
				return nil, err
			}
			_, part, index, err := pushes.changeOf(push, change.path)
			if err != nil {
				return nil, err
			}
			proof, err := pushes.inclusionProof(push, part, index)
			if err != nil {
				return nil, err
			}
			signed := push.statement.Push
			_, path, err := sidecar.EvsVerifyChangeInclusion(signed.GetChangesRoot(), signed.GetPartCount(), uint64(signed.GetChangeCount()), proof)
			if err != nil || !path.Equal(change.path) {
				return nil, fmt.Errorf("a proof of another path: %v", err)
			}
			return push.changeTrees[part], nil
		}
		first, err := prove(changes[0])
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		second, err := prove(changes[1])
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if (first == second) != c.kept {
			t.Errorf("%s: two reads of one part share its tree %v", c.name, first == second)
		}
		if records.byteCount < 0 || settings.RecordCacheByteCount < records.byteCount {
			t.Errorf("%s: %d bytes kept of %d", c.name, records.byteCount, settings.RecordCacheByteCount)
		}

		readers := sync.WaitGroup{}
		errs := make([]error, 16)
		for reader := range errs {
			readers.Go(func() {
				for index := reader; index < len(changes) && errs[reader] == nil; index += 97 {
					_, errs[reader] = prove(changes[index])
				}
			})
		}
		readers.Wait()
		for _, err := range errs {
			if err != nil {
				t.Fatalf("%s: side by side: %v", c.name, err)
			}
		}
	}
}

// What the cache counts for a tree goes with the record it stands beside, and a tree is the kept push's alone.
func TestTheRecordCacheCountsAKeptHashTree(t *testing.T) {
	world := newEvsWorld(t)
	changes := []*worldChange{}
	for file := range 300 {
		changes = append(changes, &worldChange{path: worldPath(fmt.Sprintf("file %05d", file)), version: 1})
	}
	slices.SortFunc(changes, func(a, b *worldChange) int { return a.path.Compare(b.path) })
	world.push(changes...)
	settings := *world.settings
	records := NewRecordCache(&settings)
	pushes := newReadPushes(&EvsEngine{records: records}, world.ctx, world.cluster, world.repoId, world.refId, world.head.Head)
	push, err := pushes.at(1)
	if err != nil {
		t.Fatal(err)
	}
	if err := pushes.readRecord(push); err != nil {
		t.Fatal(err)
	}
	clusterId, place, before := world.cluster.ClusterId(), push.entry.Place, records.byteCount
	tree, err := pushes.changeTree(push, 0)
	if err != nil {
		t.Fatal(err)
	}
	if records.checkedChangeTree(clusterId, place, push.payload.Changes) != tree {
		t.Fatal("the tree was not kept")
	}
	kept := records.byteCount - before
	if push := records.checkedPush(clusterId, place).byteCount(); kept < push+int64(len(changes))*64 {
		t.Errorf("a checked push of %d bytes and its tree count for %d", push, kept)
	}
	another := slices.Clone(push.payload.Changes)
	another[0] = &sidecar.EvsCheckedChange{}
	if records.checkedChangeTree(clusterId, place, another) != nil || records.checkedChangeTree(clusterId, &protocol.EvsPlace{Seq: 9}, push.payload.Changes) != nil {
		t.Error("a tree was given for other changes or another place")
	}
	settings.RecordCacheByteCount = 0
	records.stateLock.Lock()
	records.evictWithLock()
	records.stateLock.Unlock()
	if records.byteCount != 0 || records.checkedChangeTree(clusterId, place, push.payload.Changes) != nil {
		t.Errorf("%d bytes counted in an empty cache", records.byteCount)
	}
}
