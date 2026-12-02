//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The desktop sync's working set (R-EVS-14; §11's evs working set row: never a delta base over 1 MiB in RAM, and at
// most 4 MiB in the iOS app process; owner decision 815): device B's replay of a push whose middle blob only a history
// diff carries, on a base blob of several MiB that the replay wrote and still holds pending in its pack sink, grows the
// heap by less than 4 MiB, the base flushed and streamed from the mount's bare repository into a Blob rather than read
// whole. Device B's sealed store is on disk and evs's replies are kept from a warm-up replay (evsTestDiskReader,
// evsTestKeptReplies), as in export's working-set test. It runs in a stopped-world child (evsHeapProbeInChild).

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"testing"
)

// The publisher's c1 holds a 6 MiB file, under the 8 MiB chunk threshold, so its versions are one record and take
// diffs; its next push carries c2a, whose version of the file a history diff on c1's blob carries, and c2. Device B's
// replay of main, measured, applies both within evsTestWorkingSetByteCount of heap: main at c2, the record at version
// 2, no alarm, and c2a's blob reading back by its SHA-256. Before the base streamed, the replay read it whole
// (EvsLocalObjects.ReadGitObject).
func TestEvsLocalSyncWorkingSetStaysUnder4MiB(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	const fileByteCount = 6 * 1024 * 1024
	if EvsChunked(fileByteCount) {
		t.Fatal("the file is chunks, which take no diff")
	}
	ctx := context.Background()
	publisher := newEvsTestPublisher(t)
	base := make([]byte, fileByteCount)
	if _, err := io.ReadFull(newBlobTestSource("local sync working set", fileByteCount), base); err != nil {
		t.Fatal(err)
	}
	middle := bytes.Clone(base)
	copy(middle[fileByteCount/2:], "the middle version")
	tip := bytes.Clone(middle)
	copy(tip[fileByteCount-64:], "the tip's version")
	middleOid, middleSha256 := evsGitObjectOid(evsGitBlobKind, middle), sha256.Sum256(middle)
	c1 := publisher.commit(map[string]string{"big.bin": string(base)})
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	c2a := publisher.commit(map[string]string{"big.bin": string(middle)}, c1)
	c2 := publisher.commit(map[string]string{"big.bin": string(tip)}, c2a)
	if _, err := publisher.publish("main", &c2); err != nil {
		t.Fatal(err)
	}
	// the plaintext goes before the heap's baseline is read, the publisher's history keeping its own
	base, middle, tip = nil, nil, nil
	world := publisher.writer.world
	mainId := publisher.ref("main").refId
	replies := newEvsTestKeptReplies(t, world)
	// device B's replay of main into a new mount, and the heap's growth while it ran when measured
	replayOnce := func(measured bool) (*EvsLocalRepo, uint64) {
		t.Helper()
		reader := evsTestDiskReader(t, world, replies, evsTestId("device b"))
		mounts, err := NewEvsMounts(reader.client, t.TempDir(), evsTestGitRunner(t))
		if err != nil {
			t.Fatal(err)
		}
		mount, err := mounts.Add(ctx, world.repoId, &EvsMountArgs{AgentLabel: "device b"})
		if err != nil {
			t.Fatal(err)
		}
		var replayErr error
		replay := func() {
			replayErr = mount.Sync().Replay(ctx, mainId)
		}
		growth := uint64(0)
		if measured {
			growth = evsHeapGrowthWhile(t, replay)
		} else {
			replay()
		}
		if replayErr != nil {
			t.Fatal(replayErr)
		}
		if local, err := mount.localRef(ctx, "refs/heads/main"); err != nil || local == nil || *local != c2 {
			t.Fatalf("main is %v, %v", local, err)
		}
		if ref, err := mount.Sync().GitRef(ctx, mainId); err != nil || ref.Version != 2 || ref.StuckAt != 0 {
			t.Fatalf("the record %+v, %v", ref, err)
		}
		if alarms := reader.eventsOf(SidecarEventEvsAlarm); len(alarms) != 0 {
			t.Fatalf("alarms %v", alarms)
		}
		return mount, growth
	}
	// the warm-up renders evs's replies, and the measured replay is served them
	replayOnce(false)
	replies.render(false)
	mount, growth := replayOnce(true)
	objects, err := mount.Objects(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer objects.Close()
	digest := sha256.New()
	if size, err := objects.CopyBlob(ctx, middleOid, digest); err != nil || size != fileByteCount || !bytes.Equal(digest.Sum(nil), middleSha256[:]) {
		t.Fatalf("the history diff's blob: %d bytes, %v", size, err)
	}
	t.Logf("device B's replay grew the heap %d bytes past where it began", growth)
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("device B's replay's working set reached %d bytes", growth)
	}
}
