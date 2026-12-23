//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// Shared reads over another device's store (DESIGN-THIRD-PASS §53.4; evs_read_shared.go, evs_read_offline.go): the
// sealed disk cache takes what each caller would have fetched, and fills what memory lacks after a restart.

package sidecar

import (
	"bytes"
	"testing"
)

// Ten reads at once over a holder's store make one download, after which the file is served with the holder away. A
// client begun again on the same store, its memory empty, asks the holder for the head alone and takes the file from
// the disk cache, which still serves it offline after.
func TestEvsSharedReadsFillAndUseTheDiskCache(t *testing.T) {
	const callerCount = 10
	world := newEvsTestWorld(t)
	world.entriesAlone = true
	content := evsTestContent("a holder's file", 200*1024)
	world.push(&evsTestChange{path: "docs/plan.md", content: content, segment: true}, &evsTestChange{path: "docs/first.md", content: []byte("first")})
	counts := newEvsTestReadCounts(world)
	holder := newStorageCurrentRemoteTestHolder(t, counts)
	device := newStorageCurrentRemoteTestDevice(t, holder, nil)
	reader := world.reader(t, evsTestId("reader"))
	handle := storageCurrentRemoteTestUse(t, reader, device)
	args := &EvsReadArgs{Path: "docs/plan.md"}
	away := func(when string, client *evsTestClient) {
		t.Helper()
		holder.goAway()
		storageCurrentRemoteTestCloseIdle(handle)
		read, info, err := evsReadOfflineTestRead(t.Context(), client, world.repoId, &EvsReadArgs{Path: args.Path, NoWait: true})
		if err != nil || !bytes.Equal(read, content) || info.Offline == nil {
			t.Fatalf("%s: %d bytes, %+v, %v", when, len(read), info, err)
		}
		holder.comeBack()
		if err := device.RetryStoreHolder(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := evsReadOfflineTestRead(t.Context(), reader, world.repoId, &EvsReadArgs{Path: "docs/first.md"}); err != nil {
		t.Fatal(err)
	}
	counts.take()
	entered, _, release := counts.holdFirst(t, evsTestReadsContent)
	repo := reader.client.Repo(world.repoId)
	answers := []chan *evsTestReadAnswer{evsTestBeginRead(t.Context(), repo, args)}
	<-entered
	for range callerCount - 1 {
		answers = append(answers, evsTestBeginRead(t.Context(), repo, args))
	}
	evsTestAwait(t, "the others joining", func() bool { return evsTestJoinedCount(reader.shares().files) == callerCount })
	release()
	for _, answer := range answers {
		if read := <-answer; read.err != nil || !bytes.Equal(read.content, content) || read.info.Offline != nil {
			t.Fatalf("%d bytes, %+v, %v", len(read.content), read.info, read.err)
		}
	}
	if reads := counts.take(); reads[evsTestReadsContent] != 1 {
		t.Errorf("ten reads made %d downloads", reads[evsTestReadsContent])
	}
	away("the holder away after a shared read", reader)

	again := newEvsTestClient(t, world, reader.client.args.Store)
	again.client.args.Gkm, again.client.args.Config, again.client.args.Identity = reader.client.args.Gkm, reader.client.args.Config, reader.client.args.Identity
	storageCurrentRemoteTestUse(t, again, device)
	counts.take()
	read, info, err := evsReadOfflineTestRead(t.Context(), again, world.repoId, args)
	if err != nil || !bytes.Equal(read, content) || info.Offline != nil {
		t.Fatalf("after a restart: %d bytes, %+v, %v", len(read), info, err)
	}
	if reads := counts.take(); reads[evsTestReadsContent] != 0 || reads[evsTestReadsPath] != 1 {
		t.Errorf("after a restart: %v reads", reads)
	}
	away("the holder away after a restart", again)
	if alarms := append(reader.alarms(), again.alarms()...); len(alarms) != 0 {
		t.Errorf("alarms %v", alarms)
	}
}
