//go:build !ios_extension && !sidecar_http

package sidecar_test

// The small files of one push read together, counted at evs.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The small files of one push come in one read of their paths and one of their records and keys, each with the content
// it has by itself, and are read again as they then stand, their segment kept. A large file, one that is gone, and one
// past the bound are left to a read of their own.
func TestEvsReadsSmallFilesTogether(t *testing.T) {
	world := newEvsStreamsWorld(t, 0)
	month := sidecar.MailYearMonth(202611)
	const count, large, gone, over = 43, 41, 42, 43
	paths, writes := []string{}, []*sidecar.EvsPathWrite{}
	content := func(n int) []byte {
		byteCount := 300 + n
		switch n {
		case large:
			byteCount = 100 * 1024
		case over:
			byteCount = 9000
		}
		return bytes.Repeat([]byte(fmt.Sprintf("message %d\r\n", n)), byteCount)[:byteCount]
	}
	for n := 1; n <= count; n += 1 {
		paths = append(paths, sidecar.MailMessagePath(month, sidecar.NewId()))
		if n != gone {
			writes = append(writes, &sidecar.EvsPathWrite{Path: paths[n-1], Content: bytes.NewReader(content(n))})
		}
	}
	if _, err := world.reader.Repo(world.repoId).WritePaths(t.Context(), &sidecar.EvsWritePathsArgs{Writes: writes}); err != nil {
		t.Fatal(err)
	}

	other := sidecar.NewId()
	if err := world.world.Grant(world.repoId, other, sidecartest.RecordStreamsScope{Read: true, Write: true}); err != nil {
		t.Fatal(err)
	}
	repo := world.world.newClient(other, sidecartest.NewFakeStore().Root()).Repo(world.repoId)
	if _, err := repo.ReadHead(t.Context(), &sidecar.EvsReadArgs{Path: paths[0]}, io.Discard); err != nil {
		t.Fatal(err)
	}
	before := world.readCount()
	reader := sidecar.NewEvsTogetherForTest(repo)
	defer reader.Close()
	together, err := reader.Read(t.Context(), paths, 8000)
	if err != nil {
		t.Fatal(err)
	}
	if reads := world.readCount() - before; reads != 2 {
		t.Errorf("%d files took %d reads", len(paths), reads)
	}
	for index, got := range together {
		n := index + 1
		if n == large || n == gone || n == over {
			if got != nil {
				t.Errorf("file %d came with the small ones", n)
			}
		} else if !bytes.Equal(got, content(n)) {
			t.Errorf("file %d reads %.60q", n, got)
		}
	}

	changed := []byte("the first file again")
	if _, err := world.reader.Repo(world.repoId).WritePaths(t.Context(), &sidecar.EvsWritePathsArgs{Writes: []*sidecar.EvsPathWrite{
		{Path: paths[0], Content: bytes.NewReader(changed)}, {Path: paths[1], Remove: true},
	}}); err != nil {
		t.Fatal(err)
	}
	held := reader.Segments()
	together, err = reader.Read(t.Context(), paths[:3], 8000)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(together[0], changed) || together[1] != nil || !bytes.Equal(together[2], content(3)) {
		t.Errorf("after a push the files read %.40q", together)
	}
	// the push's segment came once
	kept := false
	for name, blob := range reader.Segments() {
		kept = kept || held[name] == blob
	}
	if !kept {
		t.Errorf("of the %d segment ranges the first read brought none is kept", len(held))
	}
	if _, err := repo.ReadHead(t.Context(), &sidecar.EvsReadArgs{Path: paths[1]}, io.Discard); !errors.Is(err, sidecar.ErrEvsPathAbsent) {
		t.Errorf("the removed file: %v", err)
	}
}
