//go:build !ios_extension && !sidecar_http && !js

package sidecar_test

// What one look of Block Wizard costs, counted at evs.

import (
	"bytes"
	"io"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The reads a look takes count as the person's transfer, so 106 small mails, each of a push of its own and read once as
// it came, cost a few reads and not three for each mail with every push since. Opened again it costs no more.
func TestMailBlockScanOnEvsStaysSmall(t *testing.T) {
	const count, readMaxCount, readMaxByteCount = 106, 60, 4 * 1024 * 1024
	ctx := t.Context()
	wizard := sidecar.NewMailBlockScanForTest(t, count)
	world := newEvsStreamsWorld(t, 0)
	device := sidecar.NewId()
	if err := world.world.Grant(world.repoId, device, sidecartest.RecordStreamsScope{Read: true, Write: true}); err != nil {
		t.Fatal(err)
	}
	repo := world.world.newClient(device, sidecartest.NewFakeStore().Root()).Repo(world.repoId)
	push := func(files map[string][]byte) {
		writes := []*sidecar.EvsPathWrite{}
		for path, content := range files {
			writes = append(writes, &sidecar.EvsPathWrite{Path: path, Content: bytes.NewReader(content)})
		}
		if _, err := world.reader.Repo(world.repoId).WritePaths(ctx, &sidecar.EvsWritePathsArgs{Writes: writes}); err != nil {
			t.Fatal(err)
		}
	}
	mails, lists := wizard.Files()
	for path, content := range mails {
		push(map[string][]byte{path: content})
		if _, err := repo.ReadHead(ctx, &sidecar.EvsReadArgs{Path: path}, io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	push(lists)

	for opening := 1; opening <= 2; opening += 1 {
		senders, err := []string{}, error(nil)
		replies := world.world.served(func() { senders, err = wizard.Scan(ctx, repo) })
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(senders, wizard.Senders) {
			t.Errorf("opening %d finds %d senders of %d", opening, len(senders), len(wizard.Senders))
		}
		byteCount := 0
		for _, reply := range replies {
			byteCount += len(reply)
		}
		t.Logf("opening %d of %d mails: %d reads, %d B", opening, count, len(replies), byteCount)
		if len(replies) == 0 || readMaxCount < len(replies) || readMaxByteCount < byteCount {
			t.Errorf("opening %d takes %d reads and %d B, past %d and %d", opening, len(replies), byteCount, readMaxCount, readMaxByteCount)
		}
	}
}
