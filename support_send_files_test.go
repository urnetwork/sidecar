//go:build (darwin || linux) && !ios_extension && !sidecar_http && !ios && !android && !sdk_mobile_bind

package sidecar

// The app attachment input reads beneath an authorized root and checks the identity and bytes of each file on readback.
// These tests use only synthetic files and a private staging writer.

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestSupportSendFileStreamsThreeMaximumFiles(t *testing.T) {
	root := openTestSupportSendRoot(t)
	settings := DefaultSupportSettings()
	names := []string{"one.txt", "two.txt", "three.txt"}
	block := bytes.Repeat([]byte{'x'}, 32*1024)
	want := sha256.New()
	for remaining := settings.FileMaxByteCount; 0 < remaining; {
		chunk := block[:min(remaining, int64(len(block)))]
		want.Write(chunk)
		remaining -= int64(len(chunk))
	}
	for _, name := range names {
		file, err := root.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		for remaining := settings.FileMaxByteCount; 0 < remaining; {
			chunk := block[:min(remaining, int64(len(block)))]
			if _, err := file.Write(chunk); err != nil {
				file.Close()
				t.Fatal(err)
			}
			remaining -= int64(len(chunk))
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	files := make([]*supportSendFile, len(names))
	for index, name := range names {
		file := checkTestSupportSendFile(t, root, name, index, settings)
		if file.info.Size() != settings.FileMaxByteCount || !bytes.Equal(file.sha256[:], want.Sum(nil)) {
			t.Fatalf("unexpected check of %d bytes", file.info.Size())
		}
		files[index] = file
	}
	for _, file := range files {
		digest := sha256.New()
		stage := &testSupportSendFileStage{Writer: digest}
		if err := file.seal(stage); err != nil {
			t.Fatal(err)
		}
		if !stage.committed || !stage.closed || !bytes.Equal(digest.Sum(nil), want.Sum(nil)) {
			t.Fatal("the stage did not commit and close with the checked bytes")
		}
	}
	runtime.ReadMemStats(&after)
	allocated := after.TotalAlloc - before.TotalAlloc
	if uint64(settings.FileMaxByteCount) <= allocated {
		t.Fatalf("check and readback allocated %d bytes for three maximum-size files", allocated)
	}
	t.Logf("check and readback allocated %d bytes", allocated)
}

func TestSupportSendFileRefusesPathsAndLimits(t *testing.T) {
	root := openTestSupportSendRoot(t)
	settings := DefaultSupportSettings()
	settings.FileMaxByteCount = 4
	if err := root.Mkdir("logs", 0o700); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join("logs", "small.txt")
	if err := root.WriteFile(name, []byte("four"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := root.WriteFile("big.txt", []byte("larger"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("four"), 0o600); err != nil {
		t.Fatal(err)
	}
	checkTestSupportSendFile(t, root, name, 0, settings).close()
	for _, path := range []string{
		"", ".", "logs", "missing.txt", "big.txt", outside, filepath.Join(root.Name(), name),
		filepath.Join("..", filepath.Base(filepath.Dir(outside)), filepath.Base(outside)),
		"missing" + string(filepath.Separator) + ".." + string(filepath.Separator) + name,
	} {
		t.Run(path, func(t *testing.T) {
			_, err := checkSupportSendFile(root, path, 1, settings)
			requireTestSupportSendFileRefusal(t, err, 1)
		})
	}
	_, err := checkSupportSendFile(root, name, settings.FileMaxCount, settings)
	requireTestSupportSendFileRefusal(t, err, settings.FileMaxCount)
	long := strings.Repeat("./", supportSendFilePathMaxByteCount/2+1) + name
	_, err = checkSupportSendFile(root, long, 1, settings)
	requireTestSupportSendFileRefusal(t, err, 1)

	t.Run("symbolic links", func(t *testing.T) {
		for _, link := range []struct{ name, target, path string }{
			{"inside.txt", name, "inside.txt"},
			{"outside.txt", outside, "outside.txt"},
			{"directory", "logs", filepath.Join("directory", "small.txt")},
		} {
			if err := os.Symlink(link.target, filepath.Join(root.Name(), link.name)); err != nil {
				t.Fatal(err)
			}
			_, err := checkSupportSendFile(root, link.path, 1, settings)
			requireTestSupportSendFileRefusal(t, err, 1)
		}
	})
	if err := root.Link(name, "hardlink.txt"); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(root.Name(), "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{name, "hardlink.txt", "pipe"} {
		_, err := checkSupportSendFile(root, path, 1, settings)
		requireTestSupportSendFileRefusal(t, err, 1)
	}
}

func TestSupportSendFileRefusesChangesBetweenReads(t *testing.T) {
	const name = "attachment.txt"
	const replacement = "replacement.txt"
	stamp := time.Unix(1_700_000_000, 0)
	put := func(t *testing.T, root *os.Root, name string, data string) {
		t.Helper()
		if err := root.WriteFile(name, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := root.Chtimes(name, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	for _, test := range []struct {
		name   string
		change func(*testing.T, *os.Root)
	}{
		{"same size and time with changed bytes", func(t *testing.T, root *os.Root) {
			put(t, root, name, "new bytes")
		}},
		{"same size, time and bytes with new identity", func(t *testing.T, root *os.Root) {
			put(t, root, replacement, "old bytes")
			if err := root.Rename(replacement, name); err != nil {
				t.Fatal(err)
			}
		}},
		{"removed", func(t *testing.T, root *os.Root) {
			if err := root.Remove(name); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := openTestSupportSendRoot(t)
			put(t, root, name, "old bytes")
			file := checkTestSupportSendFile(t, root, name, 0, DefaultSupportSettings())
			test.change(t, root)
			stage := &testSupportSendFileStage{Writer: io.Discard}
			requireTestSupportSendFileRefusal(t, file.seal(stage), 0)
			if stage.committed || !stage.closed {
				t.Fatal("a refused readback must discard its stage")
			}
		})
	}
	t.Run("replacement during readback", func(t *testing.T) {
		root := openTestSupportSendRoot(t)
		put(t, root, name, "old bytes")
		put(t, root, replacement, "old bytes")
		file := checkTestSupportSendFile(t, root, name, 0, DefaultSupportSettings())
		stage := &testSupportSendFileStage{Writer: testSupportSendFileWrite(func(data []byte) (int, error) {
			if err := root.Rename(replacement, name); err != nil {
				t.Fatal(err)
			}
			return len(data), nil
		})}
		requireTestSupportSendFileRefusal(t, file.seal(stage), 0)
		if stage.committed || !stage.closed {
			t.Fatal("a refused readback must discard its stage")
		}
	})
}

func TestSupportSendFileRefusesGrowthAndShortWrites(t *testing.T) {
	root := openTestSupportSendRoot(t)
	const name = "attachment.txt"
	if err := root.WriteFile(name, []byte("four"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := DefaultSupportSettings()
	settings.FileMaxByteCount = 4
	file := checkTestSupportSendFile(t, root, name, 0, settings)
	short := &testSupportSendFileStage{Writer: testSupportSendFileWrite(func([]byte) (int, error) {
		return 0, nil
	})}
	if err := file.seal(short); !errors.Is(err, io.ErrShortWrite) || short.committed || !short.closed {
		t.Fatalf("short stage write: %v", err)
	}

	file = checkTestSupportSendFile(t, root, name, 0, settings)
	grew := false
	grow := &testSupportSendFileStage{Writer: testSupportSendFileWrite(func(data []byte) (int, error) {
		if err := os.Truncate(filepath.Join(root.Name(), name), 5); err != nil {
			t.Fatal(err)
		}
		if int64(len(data)) != settings.FileMaxByteCount {
			t.Fatalf("readback offered %d bytes", len(data))
		}
		grew = true
		return len(data), nil
	})}
	requireTestSupportSendFileRefusal(t, file.seal(grow), 0)
	if !grew || grow.committed || !grow.closed {
		t.Fatal("a refused readback must discard its stage")
	}
}

func TestSupportSendFileKeepsCheckedDescriptorUntilSealOrClose(t *testing.T) {
	root := openTestSupportSendRoot(t)
	const name = "attachment.txt"
	const data = "fixture"
	if err := root.WriteFile(name, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := DefaultSupportSettings()
	t.Run("seal consumes and retains the descriptor", func(t *testing.T) {
		file := checkTestSupportSendFile(t, root, name, 0, settings)
		source := file.source.Load()
		if source == nil {
			t.Fatal("the check released its descriptor")
		}
		if _, err := source.Seek(2, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		output := &bytes.Buffer{}
		stage := &testSupportSendFileStage{
			Writer: testSupportSendFileWrite(func(chunk []byte) (int, error) {
				file.close()
				other := &testSupportSendFileStage{Writer: io.Discard}
				requireTestSupportSendFileRefusal(t, file.seal(other), 0)
				if other.committed || !other.closed {
					t.Fatal("a second seal must discard its stage")
				}
				return output.Write(chunk)
			}),
			checkCommit: func() {
				if _, err := source.Stat(); err != nil {
					t.Fatalf("the descriptor closed before commit: %v", err)
				}
			},
		}
		if err := file.seal(stage); err != nil {
			t.Fatal(err)
		}
		if !stage.committed || !stage.closed || output.String() != data {
			t.Fatal("readback did not commit the entire checked file")
		}
		if _, err := source.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("the descriptor after seal: %v", err)
		}
	})
	t.Run("close discards a checked input", func(t *testing.T) {
		file := checkTestSupportSendFile(t, root, name, 0, settings)
		source := file.source.Load()
		if source == nil {
			t.Fatal("the check released its descriptor")
		}
		file.close()
		file.close()
		if _, err := source.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("the descriptor after close: %v", err)
		}
		stage := &testSupportSendFileStage{Writer: io.Discard}
		requireTestSupportSendFileRefusal(t, file.seal(stage), 0)
		if stage.committed || !stage.closed {
			t.Fatal("a closed input must discard its stage")
		}
	})
}

// Opens a fresh fixture's root and keeps it open for the test.
func openTestSupportSendRoot(t *testing.T) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return root
}

// Holds an input for the test and closes it if the test does not consume it.
func checkTestSupportSendFile(t *testing.T, root *os.Root, name string, index int, settings *SupportSettings) *supportSendFile {
	t.Helper()
	file, err := checkSupportSendFile(root, name, index, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(file.close)
	return file
}

// A fixture's private store writer, with the commit and close observable.
type testSupportSendFileStage struct {
	io.Writer
	checkCommit func()
	committed   bool
	closed      bool
}

// Records a successful publish.
func (self *testSupportSendFileStage) Commit() error {
	if self.checkCommit != nil {
		self.checkCommit()
	}
	self.committed = true
	return nil
}

// Records the end of the staged write.
func (self *testSupportSendFileStage) Close() error {
	self.closed = true
	return nil
}

// One injected staging write.
type testSupportSendFileWrite func([]byte) (int, error)

// Runs the fixture's staging write.
func (self testSupportSendFileWrite) Write(data []byte) (int, error) {
	return self(data)
}

// Checks the public refusal's code and position without relying on filesystem diagnostics.
func requireTestSupportSendFileRefusal(t *testing.T, err error, index int) {
	t.Helper()
	var refusal *SupportRefusalError
	if !errors.As(err, &refusal) || refusal.Refusal != SupportRefusalFileRefused || refusal.FileIndex != index {
		t.Fatalf("file %d refusal: %v", index, err)
	}
}
