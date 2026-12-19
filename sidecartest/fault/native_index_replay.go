//go:build sidecar_testhooks && !ios_extension && !js

package fault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A native index source that samples each commit before the next write.
// IndexPushes retains the bytes needed for replay after a version is replaced.
type nativeIndexReplay struct {
	name      string
	world     *EvsWorld
	pushes    []*SearchIndexPush
	lastPush  sidecar.Id
	treePaths map[string]protocol.EvsEntryKind
}

var (
	_ SearchIndexSource = (*nativeIndexReplay)(nil)
	_ SearchIndexKeys   = (*nativeIndexReplay)(nil)
)

func registerNativeIndexReplay(net *Net, world *EvsWorld, name string, slots int, rollUps int) []Invariant {
	source := &nativeIndexReplay{name: name, world: world}
	SearchRecordOf(net).AddIndex(source)
	return []Invariant{
		FI(22),
		NewInvariant("FI-22/native-replay", func(_ context.Context, oracle *Oracle) error {
			if !oracle.Final {
				return nil
			}
			return source.checkEvidence(oracle.Net, slots, rollUps)
		}),
	}
}

func (self *nativeIndexReplay) Name() string {
	return self.name
}

func (self *nativeIndexReplay) IndexRepoKey(generation uint64) (*sidecar.EvsRepoKey, error) {
	return self.world.Device("reader").Gkm.RepoKey(self.world.net.Context(), self.world.RepoId, generation)
}

func (self *nativeIndexReplay) IndexPushes(ctx context.Context) ([]*SearchIndexPush, error) {
	if self.world.Device("reader").Repo == nil {
		return nil, nil
	}
	head, err := self.world.Head(ctx)
	if err != nil {
		return nil, err
	}
	previous := uint64(len(self.pushes))
	version := head.GetVersion()
	if version == previous {
		if version != 0 && !bytes.Equal(head.GetPushId(), self.lastPush.Bytes()) {
			return nil, fmt.Errorf("native index head %d changed its committed push", version)
		}
		return slices.Clone(self.pushes), nil
	}
	if version != previous+1 {
		return nil, fmt.Errorf("native index replay missed a committed version: observed head %d after %d", version, previous)
	}
	commit, err := sidecar.ReadSearchTestEvsReplayCommit(ctx, self.world.Device("reader").Repo, version, self.treePaths)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(head.GetPushId(), commit.PushId.Bytes()) {
		return nil, fmt.Errorf("the store and the verified ref disagree about the push at %d", version)
	}

	kind := SearchIndexPushIndex
	switch {
	case commit.Flags&uint32(protocol.EvsPushFlag_EVS_PUSH_CUT) != 0:
		kind = SearchIndexPushCut
	case commit.Flags&uint32(protocol.EvsPushFlag_EVS_PUSH_CLOSURE) != 0:
		kind = SearchIndexPushClosure
	case commit.Flags&uint32(protocol.EvsPushFlag_EVS_PUSH_DROP) != 0:
		kind = SearchIndexPushDrop
	}
	push := &SearchIndexPush{
		RefVersion: commit.Version, SignerId: commit.SignerId, SignedTime: commit.SignedTime,
		Kind: kind, Removed: commit.Removed,
	}
	for _, file := range commit.Written {
		if len(file.ContentSha256) != sha256.Size {
			return nil, fmt.Errorf("%s version %d has no signed content hash", file.Path, file.Version)
		}
		push.Written = append(push.Written, &SearchIndexFile{
			Path: file.Path, Version: file.Version, Plaintext: file.Plaintext, ContentSha256: file.ContentSha256,
		})
	}
	self.pushes = append(self.pushes, push)
	self.lastPush = commit.PushId
	self.treePaths = commit.Paths
	return slices.Clone(self.pushes), nil
}

// Both schedules publish names alongside the writer slots. Only the roll-up
// schedule supplies locks, all manifests and a multi-block content shard.
func (self *nativeIndexReplay) checkEvidence(net *Net, slots, rollUps int) error {
	record := SearchRecordOf(net)
	record.stateLock.Lock()
	defer record.stateLock.Unlock()
	replay := record.replays[self]
	if replay == nil || replay.replayed != len(self.pushes) || len(self.pushes) == 0 {
		return fmt.Errorf("%s has no complete independent replay", self.name)
	}
	counts := map[oracleIndexPathKind]int{}
	var removals, tombstones int
	var multiBlockShard bool
	for _, push := range self.pushes {
		removals += len(push.Removed)
		for _, written := range push.Written {
			file, err := oracleIndexDecode(written.Path, written.Plaintext, record.format)
			if err != nil {
				return err
			}
			if file.newer {
				return fmt.Errorf("%s's verified index %s uses a newer format than FI-22 can check", self.name, written.Path)
			}
			counts[file.path.kind]++
			for _, entry := range file.entries {
				if entry.kind == oracleIndexEntryTombstone {
					tombstones++
				}
			}
			if file.path.kind == oracleIndexPathAllShard && len(file.blockKeyCounts) > 1 {
				multiBlockShard = true
			}
		}
	}
	if counts[oracleIndexPathNamesManifest] == 0 || counts[oracleIndexPathNamesShard] == 0 {
		return fmt.Errorf("%s lacks a names manifest or shard", self.name)
	}
	if counts[oracleIndexPathSlot] != slots || counts[oracleIndexPathLock] != 2*rollUps ||
		counts[oracleIndexPathAllManifest] != rollUps {
		return fmt.Errorf("%s replayed %d slots, %d locks and %d all manifests, expected %d, %d and %d",
			self.name, counts[oracleIndexPathSlot], counts[oracleIndexPathLock], counts[oracleIndexPathAllManifest],
			slots, 2*rollUps, rollUps)
	}
	if rollUps != 0 && (removals == 0 || tombstones == 0 || !multiBlockShard) {
		return fmt.Errorf("%s lacks a removal, a slot tombstone or a multi-block roll-up shard", self.name)
	}
	return nil
}
