//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

package sidecar

// The .zip files of a takeout read as one folder (storage_back_zip.go).

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// One file of an archive that a test makes.
type storageBackTestEntry struct {
	name    string
	content string
	mode    fs.FileMode
	// what the list says of its size in place of the truth, 0 for the truth
	claimed uint64
}

// An archive of entries at file.
func writeStorageBackTestZip(t *testing.T, file string, entries ...storageBackTestEntry) {
	t.Helper()
	content := &bytes.Buffer{}
	writer := zip.NewWriter(content)
	for _, entry := range entries {
		header := &zip.FileHeader{Name: entry.name, Method: zip.Deflate}
		if entry.mode != 0 {
			header.SetMode(entry.mode)
		}
		if entry.claimed == 0 {
			body, err := writer.CreateHeader(header)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(body, entry.content); err != nil {
				t.Fatal(err)
			}
			continue
		}
		// packed by an archive of its own, then taken over under another size
		packed := &bytes.Buffer{}
		inner := zip.NewWriter(packed)
		body, err := inner.CreateHeader(&zip.FileHeader{Name: "packed", Method: zip.Deflate})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(body, entry.content); err != nil {
			t.Fatal(err)
		}
		if err := inner.Close(); err != nil {
			t.Fatal(err)
		}
		reader, err := zip.NewReader(bytes.NewReader(packed.Bytes()), int64(packed.Len()))
		if err != nil {
			t.Fatal(err)
		}
		raw, err := reader.File[0].OpenRaw()
		if err != nil {
			t.Fatal(err)
		}
		header.CRC32, header.CompressedSize64, header.UncompressedSize64 = reader.File[0].CRC32, reader.File[0].CompressedSize64, entry.claimed
		rawBody, err := writer.CreateRaw(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(rawBody, raw); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, content.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The folder at directory.
func storageBackTestFolder(t *testing.T, directory string) StorageFolder {
	t.Helper()
	folder, err := NewStorageDirFolder(directory)
	if err != nil {
		t.Fatal(err)
	}
	return folder
}

// All of folder's file name.
func readStorageBackTestFile(folder StorageFolder, name string) (string, error) {
	file, _, err := folder.OpenFile(name)
	if err != nil {
		return "", err
	}
	defer file.Close()
	content, err := io.ReadAll(file)
	return string(content), err
}

// Archives that were made together are read as the folder they were made of.
func TestArchivesReadAsTheFolderTheyHold(t *testing.T) {
	directory := t.TempDir()
	large := strings.Repeat("a long file of a takeout\n", 10000)
	writeStorageBackTestZip(t, filepath.Join(directory, "takeout-001.zip"), storageBackTestEntry{name: "Files/notes/a.txt", content: "first"})
	writeStorageBackTestZip(t, filepath.Join(directory, "takeout-002.ZIP"),
		storageBackTestEntry{name: "Files/notes/large.txt", content: large}, storageBackTestEntry{name: "Files/notes/empty.txt"})
	zips, err := openStorageBackZips(t.Context(), storageBackTestFolder(t, directory))
	if err != nil {
		t.Fatal(err)
	}
	defer zips.Close()
	want := map[string]string{"Files/notes/a.txt": "first", "Files/notes/large.txt": large, "Files/notes/empty.txt": ""}
	listed := 0
	if err := zips.ListFiles("Files", func(name string, byteCount int64) error {
		if content, ok := want[name]; !ok || int64(len(content)) != byteCount {
			t.Errorf("lists %s of %d bytes", name, byteCount)
		}
		listed += 1
		return nil
	}); err != nil || listed != len(want) {
		t.Fatalf("listed %d files, %v", listed, err)
	}
	for name, content := range want {
		if read, err := readStorageBackTestFile(zips, name); err != nil || read != content {
			t.Errorf("%s reads %d bytes, %v", name, len(read), err)
		}
	}
	if _, err := zips.CreateFile("Files/notes/new.txt"); err == nil {
		t.Error("a picked archive takes a file")
	}
	if none, err := openStorageBackZips(t.Context(), storageBackTestFolder(t, t.TempDir())); err != nil || none != nil {
		t.Errorf("a folder with no archive: %v, %v", none, err)
	}
}

// An archive whose list names a place outside the folder, a link, one file twice or more bytes than it can hold is refused
// whole, before a file of it is unpacked.
func TestAnArchiveThatClimbsOutOrClaimsTooMuchIsRefused(t *testing.T) {
	for label, entries := range map[string][]storageBackTestEntry{
		"up":        {{name: "../outside.txt", content: "x"}},
		"up inside": {{name: "Files/../../outside.txt", content: "x"}},
		"root":      {{name: "/etc/outside", content: "x"}},
		"backslash": {{name: `Files\..\..\outside.txt`, content: "x"}},
		"link":      {{name: "Files/notes/link", content: "/etc/passwd", mode: fs.ModeSymlink | 0o777}},
		"device":    {{name: "Files/notes/device", content: "x", mode: fs.ModeDevice | 0o600}},
		"twice":     {{name: "Files/a.txt", content: "one"}, {name: "Files/a.txt", content: "two"}},
		"too much":  {{name: "Files/a.txt", content: "a few bytes", claimed: 1 << 40}},
	} {
		func() {
			defer nameTestCase(t, label)()
			directory := t.TempDir()
			writeStorageBackTestZip(t, filepath.Join(directory, "takeout.zip"), append(entries, storageBackTestEntry{name: "Files/good.txt", content: "good"})...)
			zips, err := openStorageBackZips(t.Context(), storageBackTestFolder(t, directory))
			if !errors.Is(err, ErrStorageExportInvalid) {
				t.Errorf("opens: %v, %v", zips, err)
			}
		}()
	}
}

// Two archives that both hold a file of one name aren't one takeout.
func TestTwoArchivesWithOneFileOfANameAreRefused(t *testing.T) {
	directory := t.TempDir()
	for _, name := range []string{"a.zip", "b.zip"} {
		writeStorageBackTestZip(t, filepath.Join(directory, name), storageBackTestEntry{name: "Files/notes/a.txt", content: name})
	}
	if _, err := openStorageBackZips(t.Context(), storageBackTestFolder(t, directory)); !errors.Is(err, ErrStorageExportInvalid) {
		t.Errorf("opens: %v", err)
	}
}

// A file that unpacks to more bytes than the list says, or to fewer, never reads as whole, and gives no byte past what it
// said.
func TestAFileOfAnotherSizeThanItSaysIsDamaged(t *testing.T) {
	content := strings.Repeat("bomb", 4096)
	for label, claimed := range map[string]uint64{"more": 16, "fewer": uint64(len(content)) + 1} {
		func() {
			defer nameTestCase(t, label)()
			directory := t.TempDir()
			writeStorageBackTestZip(t, filepath.Join(directory, "takeout.zip"), storageBackTestEntry{name: "Files/a.txt", content: content, claimed: claimed})
			zips, err := openStorageBackZips(t.Context(), storageBackTestFolder(t, directory))
			if err != nil {
				t.Fatal(err)
			}
			defer zips.Close()
			read, err := readStorageBackTestFile(zips, "Files/a.txt")
			if err == nil || claimed < uint64(len(read)) {
				t.Errorf("reads %d bytes of %d, %v", len(read), claimed, err)
			}
		}()
	}
}

// One changed byte is found by the file's checksum, and an archive cut short has no list.
func TestADamagedArchiveIsRefused(t *testing.T) {
	directory := t.TempDir()
	file := filepath.Join(directory, "takeout.zip")
	writeStorageBackTestZip(t, file, storageBackTestEntry{name: "Files/a.txt", content: strings.Repeat("content of a file ", 400)})
	content, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	damaged := bytes.Clone(content)
	damaged[len("PK")+28+len("Files/a.txt")+20] ^= 0x40
	if err := os.WriteFile(file, damaged, 0o600); err != nil {
		t.Fatal(err)
	}
	zips, err := openStorageBackZips(t.Context(), storageBackTestFolder(t, directory))
	if err != nil {
		t.Fatal(err)
	}
	_, err = readStorageBackTestFile(zips, "Files/a.txt")
	if closeErr := zips.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if !errors.Is(err, ErrStorageExportInvalid) || storageBackProblem(err) != StorageBringBackErrorFiles {
		t.Errorf("a changed byte: %v", err)
	}
	if err := os.WriteFile(file, content[:len(content)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openStorageBackZips(t.Context(), storageBackTestFolder(t, directory)); storageBackProblem(err) != StorageBringBackErrorFiles {
		t.Errorf("half an archive: %v", err)
	}
}
