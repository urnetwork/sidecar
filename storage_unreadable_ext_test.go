//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar_test

import (
	"bytes"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
	"github.com/urnetwork/sidecar/protocol"
)

// The holder packed a parcel, a batch and a log page, deleted them, and its disk doesn't give the pack. The store that the
// person's copy is then opens each old record where evs looks for it, and once the pack reads, it opens them from there.
func TestAStorageCopyOpensTheRecordsThatAnUnreadPackWasMadeOf(t *testing.T) {
	ctx, repoId, refId := t.Context(), sidecar.NewId(), sidecar.NewId()
	record := func(version uint64, seq uint32, content string) *evsservice.ContainerRecord {
		recordBytes := append([]byte{byte(protocol.EvsBatchRecordType_EVS_BATCH_PUSH)}, content...)
		return &evsservice.ContainerRecord{RefId: refId, Version: version, Bytes: recordBytes, Place: &protocol.EvsPlace{
			Minute: 29_000_000, Instance: 7, Seq: seq, Offset: sidecar.EvsBatchHeaderByteCount, Length: uint32(len(recordBytes)),
		}}
	}
	inParcel, inBatch := record(1, 1, strings.Repeat("an old record ", 20)), record(2, 2, strings.Repeat("a small file ", 20))
	page := []byte(strings.Repeat("a page of the log ", 20))
	container := func(kind protocol.EvsContainerKind, records []*evsservice.ContainerRecord, pages []*evsservice.ContainerLogPage) map[string]string {
		made, err := evsservice.BuildContainer(kind, records, pages)
		if err != nil {
			t.Fatal(err)
		}
		key := evsservice.ParcelKey(repoId, made.Id)
		if kind == protocol.EvsContainerKind_EVS_CONTAINER_PACK {
			key = evsservice.PackKey(repoId, made.Id)
		}
		entry, err := proto.Marshal(made.RefEntries[refId])
		if err != nil {
			t.Fatal(err)
		}
		return map[string]string{key: string(made.Bytes), evsservice.PidxKey(repoId, refId, made.RefEntries[refId].FirstVersion, made.Id): string(entry)}
	}
	repoKey, logKey := evsservice.RepoKey(repoId), evsservice.LogPageKey(repoId, refId, 0)
	before := container(protocol.EvsContainerKind_EVS_CONTAINER_PARCEL, []*evsservice.ContainerRecord{inParcel}, nil)
	before[repoKey], before[logKey] = "a repo", string(page)
	before[evsservice.BatchKey(inBatch.Place.GetMinute(), inBatch.Place.GetInstance(), inBatch.Place.GetSeq())] =
		strings.Repeat("-", sidecar.EvsBatchHeaderByteCount) + string(inBatch.Bytes)
	after := container(protocol.EvsContainerKind_EVS_CONTAINER_PACK, []*evsservice.ContainerRecord{inParcel, inBatch},
		[]*evsservice.ContainerLogPage{{RefId: refId, Page: 0, Bytes: page}})
	packKey := ""
	for key := range after {
		if strings.HasPrefix(key, "pack/") {
			packKey = key
		}
	}
	after[repoKey] = "a repo"

	for _, unread := range [][]string{{packKey}, nil} {
		blobs := sidecar.StorageCopyOfDaysForTest(t, []map[string]string{before, after}, unread)
		cluster, err := blobs.FirstCluster()
		if err != nil {
			t.Fatal(err)
		}
		locator := evsservice.NewRecordLocator(blobs, nil)
		for _, want := range []*evsservice.ContainerRecord{inParcel, inBatch} {
			if got, err := locator.ReadRecord(ctx, cluster, repoId, refId, want.Place); err != nil || !bytes.Equal(got, want.Bytes) {
				t.Fatalf("without %q the record of version %d: %d bytes, %v", unread, want.Version, len(got), err)
			}
		}
		if unread == nil {
			if got, err := locator.ReadLogPage(ctx, cluster, repoId, refId, 0); err != nil || !bytes.Equal(got, page) {
				t.Fatalf("the packed log page: %d bytes, %v", len(got), err)
			}
			continue
		}
		object, err := cluster.Get(ctx, logKey)
		if err != nil {
			t.Fatalf("the log page: %v", err)
		}
		object.Body.Close()
	}
}
