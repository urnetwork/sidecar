//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

// The app attachment input reads beneath an authorized root and checks the identity and bytes of each file on readback.
// These tests use only synthetic files and a consumer that never sends a message.

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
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
	consume := func(reader io.Reader) error {
		digest := sha256.New()
		count, err := io.Copy(digest, reader)
		if err != nil {
			return err
		}
		if count != settings.FileMaxByteCount || !bytes.Equal(digest.Sum(nil), want.Sum(nil)) {
			t.Fatalf("unexpected stream of %d bytes", count)
		}
		return nil
	}

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	files := make([]*supportSendFile, len(names))
	for index, name := range names {
		file, err := checkSupportSendFile(root, name, index, settings, consume)
		if err != nil {
			t.Fatal(err)
		}
		files[index] = file
	}
	for _, file := range files {
		if err := file.read(consume); err != nil {
			t.Fatal(err)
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
	if _, err := checkSupportSendFile(root, name, 0, settings, readTestSupportSendFile); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"", ".", "logs", "missing.txt", "big.txt", outside, filepath.Join(root.Name(), name),
		filepath.Join("..", filepath.Base(filepath.Dir(outside)), filepath.Base(outside)),
		"missing" + string(filepath.Separator) + ".." + string(filepath.Separator) + name,
	} {
		t.Run(path, func(t *testing.T) {
			_, err := checkSupportSendFile(root, path, 1, settings, func(io.Reader) error {
				t.Fatal("received bytes from a refused path")
				return nil
			})
			requireTestSupportSendFileRefusal(t, err, 1)
		})
	}
	_, err := checkSupportSendFile(root, name, settings.FileMaxCount, settings, readTestSupportSendFile)
	requireTestSupportSendFileRefusal(t, err, settings.FileMaxCount)

	t.Run("symbolic links", func(t *testing.T) {
		for _, link := range []struct{ name, target, path string }{
			{"inside.txt", name, "inside.txt"},
			{"outside.txt", outside, "outside.txt"},
			{"directory", "logs", filepath.Join("directory", "small.txt")},
		} {
			if err := os.Symlink(link.target, filepath.Join(root.Name(), link.name)); err != nil {
				if runtime.GOOS == "windows" {
					t.Skipf("symbolic links unavailable: %v", err)
				}
				t.Fatal(err)
			}
			_, err := checkSupportSendFile(root, link.path, 1, settings, func(io.Reader) error {
				t.Fatal("received bytes from a symbolic link")
				return nil
			})
			requireTestSupportSendFileRefusal(t, err, 1)
		}
	})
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
			file, err := checkSupportSendFile(root, name, 0, DefaultSupportSettings(), readTestSupportSendFile)
			if err != nil {
				t.Fatal(err)
			}
			test.change(t, root)
			requireTestSupportSendFileRefusal(t, file.read(readTestSupportSendFile), 0)
		})
	}
	t.Run("replacement during readback", func(t *testing.T) {
		root := openTestSupportSendRoot(t)
		put(t, root, name, "old bytes")
		put(t, root, replacement, "old bytes")
		file, err := checkSupportSendFile(root, name, 0, DefaultSupportSettings(), readTestSupportSendFile)
		if err != nil {
			t.Fatal(err)
		}
		err = file.read(func(reader io.Reader) error {
			if err := readTestSupportSendFile(reader); err != nil {
				return err
			}
			if err := root.Rename(replacement, name); err != nil {
				t.Fatal(err)
			}
			return nil
		})
		requireTestSupportSendFileRefusal(t, err, 0)
	})
}

func TestSupportSendFileRefusesGrowthAndShortReads(t *testing.T) {
	root := openTestSupportSendRoot(t)
	const name = "attachment.txt"
	if err := root.WriteFile(name, []byte("four"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := DefaultSupportSettings()
	settings.FileMaxByteCount = 4
	file, err := checkSupportSendFile(root, name, 0, settings, readTestSupportSendFile)
	if err != nil {
		t.Fatal(err)
	}
	requireTestSupportSendFileRefusal(t, file.read(func(io.Reader) error { return nil }), 0)
	requireTestSupportSendFileRefusal(t, file.read(func(reader io.Reader) error {
		if err := os.Truncate(filepath.Join(root.Name(), name), 5); err != nil {
			t.Fatal(err)
		}
		count, err := io.Copy(io.Discard, reader)
		if count != settings.FileMaxByteCount {
			t.Fatalf("read %d bytes after growth", count)
		}
		return err
	}), 0)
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

// Consumes all of a fixture's bytes without keeping them.
func readTestSupportSendFile(reader io.Reader) error {
	_, err := io.Copy(io.Discard, reader)
	return err
}

// Checks the public refusal's code and position without relying on filesystem diagnostics.
func requireTestSupportSendFileRefusal(t *testing.T, err error, index int) {
	t.Helper()
	var refusal *SupportRefusalError
	if !errors.As(err, &refusal) || refusal.Refusal != SupportRefusalFileRefused || refusal.FileIndex != index {
		t.Fatalf("file %d refusal: %v", index, err)
	}
}
