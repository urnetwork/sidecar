// FI-31, local stores (§22.8; §11.13.1; owner decision 816; EVS1-M2-51): a store a holder's storage service holds keeps
// FI-1, FI-2, FI-6 and FI-15 across a kill or a power cut at any write, sync or rename of its files, and its directory
// holds sealed objects alone, no key (I-1). On T2 the store is the Net's FakeBlobs on the local backend (sidecartest's
// local_store.go), the evs world's local tier (evs_world_local.go); a Net whose store is in memory holds no local store,
// and the check passes with nothing to judge.
//
// After every step it runs, on the holder's store as the oracle reads it (a dead holder's as a power cut leaves it):
//
//   - FI-1, FI-2, FI-6 and FI-15, each through the check bound for it, so a row naming FI-31 names them too and a
//     row naming both runs them twice;
//   - I-1 on the disk: no file of any cluster's directory, an object's header and bytes, a control file, a note or a
//     temporary file, holds a secret any actor of the Net held (HeldSecrets, as testHookSecret gives them), a key's
//     bytes among them;
//   - the store opened at least once since the holder's last start, the index the fake rebuilt from its directory
//     alone being what every read above went through;
//   - a restart lowers no hint version: on the evs world's local tier, every hint a start of the holder's handed the
//     push service (EvsWorld.HolderHints, as sent, before the push service keeps each client's highest) exceeds every
//     hint of its topic an earlier start handed it. Within one start evs may send an older commit's hint after a
//     newer one's, which the push service's highest-version rule absorbs, so the rule judges restarts alone.
//
// Readings and gaps, held as the report names them: a restart's loss of in-process state alone (leases, the push
// sequence, hints, the head cache) is FS-127's schedule's to show, through H's engine built again on its restart and
// its Redis losing what a StorageMemory loses (evs_world_local.go); the export, a phone's OS backup and the clause
// naming URnetwork-run stores are the rows that make them (FS-128, FS-139, FS-147), where T2 has a hosted store
// beside the holder's.

package fault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/sidecartest"
)

var _ = RegisterInvariant(31, func(ctx context.Context, oracle *Oracle) error {
	return checkFi31(ctx, oracle)
})

// The shortest secret the disk scan looks for: a shorter one would match by chance.
const fi31SecretMinByteCount = 16

// The invariants FI-31 holds a local store to.
var fi31Kept = []int{1, 2, 6, 15}

func checkFi31(ctx context.Context, oracle *Oracle) error {
	blobs := oracle.Net.Fakes().Blobs
	if !blobs.Local() {
		return nil
	}
	if blobs.LocalOpenCount() == 0 {
		return errors.New("the holder's store never opened")
	}
	var errs []error
	for _, n := range fi31Kept {
		if err := FI(n).Check(ctx, oracle); err != nil {
			errs = append(errs, fmt.Errorf("FI-%d on the holder's store: %w", n, err))
		}
	}
	if err := fi31NoSecretOnDisk(oracle.Net, blobs); err != nil {
		errs = append(errs, err)
	}
	if world := EvsWorldOf(oracle.Net); world != nil && world.IsLocal() {
		if err := fi31HintVersions(world.HolderHints()); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// A restart lowers no hint version: see the file header. hints are in the order the holder's starts handed them.
func fi31HintVersions(hints []*EvsWorldHolderHint) error {
	type topicVersions struct {
		// the newest start that hinted the topic, the highest version it hinted, and the highest any start before it did
		start          int
		startHighest   uint64
		earlierHighest uint64
		earlierStart   int
	}
	topics := map[string]*topicVersions{}
	for _, hint := range hints {
		versions, ok := topics[hint.Topic]
		if !ok {
			versions = &topicVersions{start: hint.Start}
			topics[hint.Topic] = versions
		}
		if versions.start < hint.Start {
			if versions.earlierHighest < versions.startHighest {
				versions.earlierHighest = versions.startHighest
				versions.earlierStart = versions.start
			}
			versions.start = hint.Start
			versions.startHighest = 0
		}
		if 0 < versions.earlierStart && hint.Version <= versions.earlierHighest {
			return fmt.Errorf("a restart lowered a hint version: the holder's start %d hinted %s at %d, where its start %d had hinted %d",
				hint.Start, hint.Topic, hint.Version, versions.earlierStart, versions.earlierHighest)
		}
		versions.startHighest = max(versions.startHighest, hint.Version)
	}
	return nil
}

// I-1 on the holder's disk: see the file header.
func fi31NoSecretOnDisk(net *Net, blobs *sidecartest.FakeBlobs) error {
	disk := blobs.Disk()
	secrets := net.HeldSecrets()
	type held struct {
		actor  string
		kind   string
		secret []byte
	}
	helds := []held{}
	for _, actor := range secrets.Actors() {
		for _, kind := range secrets.Kinds(actor) {
			for _, secret := range secrets.Secrets(actor, kind) {
				if fi31SecretMinByteCount <= len(secret) {
					helds = append(helds, held{actor: actor, kind: kind, secret: secret})
				}
			}
		}
	}
	if len(helds) == 0 {
		return nil
	}
	segmentCluster, err := blobs.SegmentCluster()
	if err != nil {
		return err
	}
	clusterIds := append(blobs.MetadataClusterIds(), segmentCluster.ClusterId())
	slices.Sort(clusterIds)
	for _, clusterId := range clusterIds {
		for _, name := range disk.Files(sidecartest.FakeBlobsDirectory(clusterId)) {
			content, ok := disk.Content(name)
			if !ok {
				continue
			}
			for _, held := range helds {
				if bytes.Contains(content, held.secret) {
					return fmt.Errorf("I-1: the holder's file %s holds a %s secret %s held", name, held.kind, held.actor)
				}
			}
		}
	}
	return nil
}
