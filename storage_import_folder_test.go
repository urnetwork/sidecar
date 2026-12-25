//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// What a person picks as their export (storage_import_folder.go): the folder around it, the export itself, or the .tar
// parts a browser saved, each read as the same export, and what isn't whole refused. Synthetic values only.

package sidecar_test

import (
	"archive/tar"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The files of tree in .tar parts of a new directory, spread over them.
func storageImportTestParts(t *testing.T, tree map[string]string, partNames ...string) string {
	t.Helper()
	names := []string{}
	for name := range tree {
		names = append(names, name)
	}
	slices.Sort(names)
	directory := t.TempDir()
	for i, partName := range partNames {
		file, err := os.Create(filepath.Join(directory, partName))
		if err != nil {
			t.Fatal(err)
		}
		archive := tar.NewWriter(file)
		for j, name := range names {
			if j%len(partNames) != i {
				continue
			}
			if err := archive.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o600, Size: int64(len(tree[name]))}); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(archive, tree[name]); err != nil {
				t.Fatal(err)
			}
		}
		if err := errors.Join(archive.Close(), file.Close()); err != nil {
			t.Fatal(err)
		}
	}
	return directory
}

// A folder whose files are read from their start only, as some a phone keeps on a server.
type storageInOrderFolder struct {
	sidecar.StorageFolder
}

func (self storageInOrderFolder) OpenFile(name string) (io.ReadCloser, int64, error) {
	file, byteCount, err := self.StorageFolder.OpenFile(name)
	if err != nil {
		return nil, 0, err
	}
	return struct {
		io.Reader
		io.Closer
	}{file, file}, byteCount, nil
}

func TestStorageImportTakesWhatAPersonPicks(t *testing.T) {
	store, root, directory := storageImportTestExport(t)
	exported := storageExportTestLive(t, store.backend)
	tree := storageExportTestTree(t, root)
	copyTo := func(target string, source string) string {
		t.Helper()
		if err := os.CopyFS(target, os.DirFS(source)); err != nil {
			t.Fatal(err)
		}
		return target
	}
	write := func(directory string, name string, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(directory, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	parts := storageImportTestParts(t, tree, "export.tar", "export 2.TAR", "export-3.tar")
	write(parts, "photo.jpg", "none of the export's")
	write(parts, "other.tar", "no archive")
	aroundAndTar := copyTo(filepath.Join(t.TempDir(), "both"), root)
	write(aroundAndTar, "other.tar", "no archive")
	for name, picked := range map[string]string{
		"the folder around it":              root,
		"the export's own folder":           filepath.Join(root, directory),
		"a copy of it under another name":   copyTo(filepath.Join(t.TempDir(), "My backup"), filepath.Join(root, directory)),
		"its parts":                         parts,
		"the folder around it, beside .tar": aroundAndTar,
	} {
		before := storageExportTestTree(t, picked)
		told := []sidecar.StorageImportProgress{}
		offer, err := storageImportTestCheck(t, picked, &sidecar.StorageExportCheck{
			NetworkId: store.networkId, Progress: func(progress sidecar.StorageImportProgress) { told = append(told, progress) },
		})
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if offer.Reader.Directory() != directory {
			t.Errorf("%s: the export is called %s", name, offer.Reader.Directory())
		}
		if got := storageExportTestObjects(t, offer.Reader); !mapsEqual(got, exported) {
			t.Errorf("%s: it doesn't read as the store stood", name)
		}
		byteCount := int64(0)
		for _, body := range exported {
			byteCount += int64(len(body))
		}
		if offer.Reader.ByteCount() != byteCount {
			t.Errorf("%s: %d bytes, not %d", name, offer.Reader.ByteCount(), byteCount)
		}
		if len(told) == 0 {
			t.Errorf("%s: the check told no progress", name)
			continue
		}
		for i, progress := range told {
			if progress.TotalByteCount != byteCount || byteCount < progress.DoneByteCount || 0 < i && progress.DoneByteCount < told[i-1].DoneByteCount {
				t.Errorf("%s: progress %+v after %+v", name, progress, told[max(0, i-1)])
			}
		}
		if last := told[len(told)-1]; last.DoneByteCount != byteCount {
			t.Errorf("%s: the check ended at %+v of %d", name, last, byteCount)
		}

		done := int64(-1)
		offer.Progress = func(progress sidecar.StorageImportProgress) { done = progress.DoneByteCount }
		destination := newStorageExportTestBackend(t, store.clock, nil)
		if _, err := offer.RestoreInto(context.Background(), destination); err != nil {
			t.Errorf("%s: the restore: %v", name, err)
		} else if got := storageExportTestLive(t, destination); !mapsEqual(got, exported) || done != byteCount {
			t.Errorf("%s: the restored store is not the export's, or its progress ended at %d of %d", name, done, byteCount)
		}
		if after := storageExportTestTree(t, picked); !mapsEqual(before, after) {
			t.Errorf("%s: it was changed", name)
		}
	}
}

func TestStorageImportRefusesPartsThatAreNotWhole(t *testing.T) {
	store, root, _ := storageImportTestExport(t)
	tree := storageExportTestTree(t, root)
	picked := func(change func(directory string)) string {
		directory := storageImportTestParts(t, tree, "1.tar", "2.tar")
		change(directory)
		return directory
	}
	for name, directory := range map[string]string{
		"a part is missing": picked(func(directory string) {
			if err := os.Remove(filepath.Join(directory, "2.tar")); err != nil {
				t.Fatal(err)
			}
		}),
		"a part is cut short": picked(func(directory string) {
			info, err := os.Stat(filepath.Join(directory, "1.tar"))
			if err == nil {
				err = os.Truncate(filepath.Join(directory, "1.tar"), info.Size()/2)
			}
			if err != nil {
				t.Fatal(err)
			}
		}),
		"nothing is there": t.TempDir(),
	} {
		if _, err := storageImportTestCheck(t, directory, &sidecar.StorageExportCheck{NetworkId: store.networkId}); !errors.Is(err, sidecar.ErrStorageExportInvalid) ||
			sidecar.StorageRestoreAloneReasonOf(err) != sidecar.StorageRestoreAloneReasonFiles {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A part has to be read at any place. Where the system reads it in order only, that is said, and no damage. Files that
// aren't in parts are read in order anyway.
func TestStorageImportOfPartsReadInOrder(t *testing.T) {
	store, root, _ := storageImportTestExport(t)
	check := func(directory string) error {
		t.Helper()
		folder, err := sidecar.NewStorageDirFolder(directory)
		if err != nil {
			t.Fatal(err)
		}
		offer, err := sidecar.ImportStorageCheck(context.Background(), storageInOrderFolder{folder}, &sidecar.StorageExportCheck{NetworkId: store.networkId}, nil)
		if err == nil {
			offer.Reader.Close()
		}
		return err
	}
	if err := check(root); err != nil {
		t.Errorf("the folder around it: %v", err)
	}
	err := check(storageImportTestParts(t, storageExportTestTree(t, root), "1.tar"))
	if !errors.Is(err, fs.ErrPermission) || sidecar.StorageRestoreAloneReasonOf(err) != sidecar.StorageRestoreAloneReasonFolder {
		t.Errorf("its part: %v", err)
	}
}
