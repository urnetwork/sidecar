//go:build !ios_extension && !sidecar_http && !js

package sidecar

// A room's packed layer (program_import_room_layer.go).

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

// A layer with a file of each kind a container's upper layer has, and its root.
func testImportLayer(t *testing.T) *os.Root {
	t.Helper()
	folder := t.TempDir()
	for name, mode := range map[string]fs.FileMode{"work/pack/setup": 0o755, "home/agent/.claude.json": 0o600, "tmp/passing": 0o600} {
		target := filepath.Join(folder, name)
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte("content of "+name), mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("../../etc/passwd", filepath.Join(folder, "work/away")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(folder, "work/pack/setup"), filepath.Join(folder, "work/second")); err != nil {
		t.Fatal(err)
	}
	old := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	if err := os.Chtimes(filepath.Join(folder, "work/pack"), old, old); err != nil {
		t.Fatal(err)
	}
	return testImportRoot(t, folder)
}

// The folder opened as a root, closed when the test ends.
func testImportRoot(t *testing.T, folder string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(folder)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return root
}

// A packed layer unpacks to the same files, modes, links and times, and its digest is the archive's.
func TestProgramImportLayer(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("an import's container runs on Linux, and Windows keeps none of its modes")
	}
	settings := DefaultProgramImportLayerSettings()
	archive := &bytes.Buffer{}
	digest, size, err := packProgramImportLayer(t.Context(), testImportLayer(t), []string{"tmp"}, settings, archive)
	if err != nil || size != int64(archive.Len()) || digest != ProgramSha256(sha256.Sum256(archive.Bytes())) {
		t.Fatal(digest, size, err)
	}
	folder := t.TempDir()
	if err := unpackProgramImportLayer(t.Context(), archive, settings, testImportRoot(t, folder)); err != nil {
		t.Fatal(err)
	}
	for name, mode := range map[string]fs.FileMode{"work/pack/setup": 0o755, "home/agent/.claude.json": 0o600, "work/second": 0o755} {
		data, err := os.ReadFile(filepath.Join(folder, name))
		if err != nil || name != "work/second" && string(data) != "content of "+name {
			t.Fatal(name, string(data), err)
		}
		if info, err := os.Stat(filepath.Join(folder, name)); err != nil || info.Mode() != mode {
			t.Fatal(name, info, err)
		}
	}
	// what a start makes anew is left out, all but its folder
	if entries, err := os.ReadDir(filepath.Join(folder, "tmp")); err != nil || len(entries) != 0 {
		t.Fatal(entries, err)
	}
	if target, err := os.Readlink(filepath.Join(folder, "work/away")); err != nil || target != "../../etc/passwd" {
		t.Fatal(target, err)
	}
	if info, err := os.Stat(filepath.Join(folder, "work/pack")); err != nil || !info.ModTime().Equal(time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)) {
		t.Fatal(info, err)
	}
}

// Past the bound nothing is kept: neither a packed archive nor an unpacked one goes over it.
func TestProgramImportLayerBounds(t *testing.T) {
	small := *DefaultProgramImportLayerSettings()
	small.PackedMaxByteCount = 64
	if _, _, err := packProgramImportLayer(t.Context(), testImportLayer(t), nil, &small, &bytes.Buffer{}); !errors.Is(err, ErrProgramImportSnapshotSize) {
		t.Fatal(err)
	}
	archive := &bytes.Buffer{}
	if _, _, err := packProgramImportLayer(t.Context(), testImportLayer(t), nil, DefaultProgramImportLayerSettings(), archive); err != nil {
		t.Fatal(err)
	}
	small.UnpackedMaxByteCount = 8
	if err := unpackProgramImportLayer(t.Context(), archive, &small, testImportRoot(t, t.TempDir())); !errors.Is(err, ErrProgramImportSnapshotSize) {
		t.Fatal(err)
	}
}

// No name in an archive leaves the layer, through itself or through a link the archive made first.
func TestProgramImportLayerStaysInside(t *testing.T) {
	outside := t.TempDir()
	for _, headers := range [][]*tar.Header{
		{{Name: "../escape", Typeflag: tar.TypeReg, Mode: 0o600}},
		{{Name: "/escape", Typeflag: tar.TypeReg, Mode: 0o600}},
		{{Name: "out", Typeflag: tar.TypeSymlink, Linkname: outside}, {Name: "out/escape", Typeflag: tar.TypeReg, Mode: 0o600}},
		{{Name: "escape", Typeflag: tar.TypeLink, Linkname: "../secret"}},
		{{Name: "device", Typeflag: tar.TypeChar, Devmajor: 1, Devminor: 3}},
		{{Name: "pipe", Typeflag: tar.TypeFifo}},
	} {
		buffer := &bytes.Buffer{}
		encoder, err := zstd.NewWriter(buffer)
		if err != nil {
			t.Fatal(err)
		}
		archive := tar.NewWriter(encoder)
		for _, header := range headers {
			if err := archive.WriteHeader(header); err != nil {
				t.Fatal(err)
			}
		}
		if err := errors.Join(archive.Close(), encoder.Close()); err != nil {
			t.Fatal(err)
		}
		if err := unpackProgramImportLayer(t.Context(), buffer, DefaultProgramImportLayerSettings(), testImportRoot(t, t.TempDir())); err == nil {
			t.Fatal("unpacked", headers[len(headers)-1].Name)
		}
		if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
			t.Fatal(entries, err)
		}
	}
}
