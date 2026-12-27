//go:build !ios_extension

// A ref's storage as `ur status` shows it (EVS2-M10-23), against the stand-in evs at format 2: a versionless file's newest
// version's padded size, a versioned file's every version's summed, the paths named as this device names them.

package sidecar

import (
	"bytes"
	"context"
	"testing"
)

func TestEvsStorageStatusCountsVersionlessAndHistory(t *testing.T) {
	writer, server, _ := newEvsTestDropPusher(t)
	ctx := context.Background()
	for i := 0; i < 2; i += 1 {
		content := evsTestEdited("big.txt", 2000, i)
		writer.server.know("big.txt")
		if _, err := writer.repo.Write(ctx, &EvsWriteArgs{
			Path: "big.txt", Content: bytes.NewReader(content), Size: int64(len(content)), Versioning: EvsVersioningOff,
		}); err != nil {
			t.Fatal(err)
		}
	}
	evsTestDropHistory(t, writer, server, "notes.md", 3000, 3)
	evsTestDropHistory(t, writer, server, "small.md", 100, 1)
	status, err := writer.repo.StorageStatus(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if status.VersionlessByteCount == 0 || status.IndexByteCount != 0 {
		t.Fatalf("versionless %d, index %d", status.VersionlessByteCount, status.IndexByteCount)
	}
	if len(status.Paths) != 2 || status.Paths[0].Path != "notes.md" || status.Paths[1].Path != "small.md" ||
		status.Paths[0].ByteCount <= status.Paths[1].ByteCount {
		for _, path := range status.Paths {
			t.Logf("path %q: %d bytes", path.Path, path.ByteCount)
		}
		t.Fatalf("the versioned paths: %d, unnamed %d", len(status.Paths), status.UnnamedByteCount)
	}
}

// A ref's storage reads after a small file's history was dropped: evs no longer says what the dropped versions held, so
// they count for nothing, and the rest is counted as before.
func TestEvsStorageStatusPastADroppedSmallFile(t *testing.T) {
	writer, server, _ := newEvsTestDropPusher(t)
	for _, version := range []string{"1", "2"} {
		writer.writeBeside(t, 0, map[string]string{"notes.md": "notes " + version, "beside.md": "beside " + version})
	}
	writer.drop(t, server, "notes.md", true)
	before, err := writer.repo.StorageStatus(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	writer.world.elides(t, "notes.md", writer.newest("notes.md"))
	after, err := writer.repo.StorageStatus(t.Context(), nil)
	if err != nil || len(before.Paths) != 2 || len(after.Paths) != 2 {
		t.Fatalf("storage %+v before evs withheld a version, %+v after, %v", before, after, err)
	}
	byteCounts := map[string]uint64{}
	for _, path := range before.Paths {
		byteCounts[path.Path] = path.ByteCount
	}
	for _, path := range after.Paths {
		// an executed drop's versions count for nothing before evs withholds them too
		if path.ByteCount == 0 || byteCounts[path.Path] < path.ByteCount || path.Path != "notes.md" && path.ByteCount != byteCounts[path.Path] {
			t.Errorf("%s holds %d bytes, %d before evs withheld its versions", path.Path, path.ByteCount, byteCounts[path.Path])
		}
	}
	// the paths come largest first: beside.md's two versions, then the one the drop left of notes.md
	if after.Paths[0].Path != "beside.md" || after.Paths[0].ByteCount <= after.Paths[1].ByteCount {
		t.Errorf("%s holds %d bytes, %s %d", after.Paths[0].Path, after.Paths[0].ByteCount, after.Paths[1].Path, after.Paths[1].ByteCount)
	}
}
