//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/urnetwork/connect"
)

func TestStoragePickedFileReadsAsAFolderOfIt(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "takeout.zip")
	connect.AssertEqual(t, os.WriteFile(path, []byte("content"), 0o600), nil)
	connect.AssertEqual(t, os.WriteFile(filepath.Join(dir, "private.txt"), []byte("not picked"), 0o600), nil)

	folder, err := OpenStoragePicked(path)
	connect.AssertEqual(t, err, nil)
	names := []string{}
	connect.AssertEqual(t, folder.ListFiles("", func(name string, byteCount int64) error {
		names = append(names, name)
		connect.AssertEqual(t, byteCount, int64(7))
		return nil
	}), nil)
	connect.AssertEqual(t, names, []string{"takeout.zip"})
	reader, byteCount, err := folder.OpenFile("takeout.zip")
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, byteCount, int64(7))
	content, err := io.ReadAll(reader)
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, reader.Close(), nil)
	connect.AssertEqual(t, string(content), "content")

	// nothing beside it is reached, and nothing is written
	for _, name := range []string{"private.txt", "../private.txt", "", path} {
		_, _, err := folder.OpenFile(name)
		connect.AssertEqual(t, errors.Is(err, fs.ErrNotExist), true)
	}
	_, err = folder.CreateFile("takeout.zip")
	connect.AssertEqual(t, errors.Is(err, fs.ErrPermission), true)

	// a directory stays one, and what isn't there or isn't named whole is refused
	folder, err = OpenStoragePicked(dir)
	connect.AssertEqual(t, err, nil)
	reader, _, err = folder.OpenFile("private.txt")
	connect.AssertEqual(t, err, nil)
	connect.AssertEqual(t, reader.Close(), nil)
	_, err = OpenStoragePicked(filepath.Join(dir, "gone.zip"))
	connect.AssertEqual(t, errors.Is(err, fs.ErrNotExist), true)
	_, err = OpenStoragePicked("takeout.zip")
	connect.AssertEqual(t, errors.Is(err, ErrStorageFolderName), true)
}
