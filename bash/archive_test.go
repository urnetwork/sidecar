package bash

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/flate"
	"errors"
	"io"
	"io/fs"
	"math/rand/v2"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Files in memory with /tmp, and what a script says over them.
func archiveRun(t *testing.T, settings *Settings, packed map[string][]byte, script string) (stdout string, stderr string, files Files) {
	t.Helper()
	files = NewMemoryFiles(settings, time.Now)
	for _, folder := range []string{"/tmp", "/tmp/in"} {
		if err := files.Mkdir(t.Context(), folder); err != nil {
			t.Fatal(err)
		}
	}
	for name, content := range packed {
		file, err := files.Open(t.Context(), name, writeNew)
		if err != nil {
			t.Fatal(err)
		}
		_, err = file.Write(content)
		if closeErr := file.Close(); err != nil || closeErr != nil {
			t.Fatal(err, closeErr)
		}
	}
	out, said := &bytes.Buffer{}, &bytes.Buffer{}
	if _, err := Run(t.Context(), &Args{Files: files, Dir: "/tmp/in", Stdout: out, Stderr: said, Settings: settings}, script); err != nil {
		t.Fatalf("%s\n%v", script, err)
	}
	return out.String(), said.String(), files
}

// What gzip and zip pack is what comes out again, for texts, bytes of no pattern and long runs, at every level.
func TestPacksWhatItUnpacks(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	noise := make([]byte, 100*1000)
	for i := range noise {
		noise[i] = byte(random.Uint32())
	}
	words := strings.Builder{}
	for words.Len() < 200*1000 {
		words.WriteString([]string{"pear ", "apple ", "fig\n", "quince, "}[random.IntN(4)])
	}
	for _, content := range [][]byte{nil, []byte("x"), noise, []byte(words.String()), bytes.Repeat([]byte{0}, 300*1000), append(noise[:40000:40000], words.String()...)} {
		for level := 1; level <= 9; level++ {
			for _, mayStore := range []bool{false, true} {
				out := &bytes.Buffer{}
				packed, err := pack(t.Context(), out, bytes.NewReader(content), level, mayStore)
				if err != nil {
					t.Fatal(err)
				}
				if packed.isStored {
					continue
				}
				got, err := io.ReadAll(flate.NewReader(out))
				if err != nil || !bytes.Equal(got, content) {
					t.Errorf("level %d of %d bytes: %d came back, %v", level, len(content), len(got), err)
				}
			}
		}
	}
}

// A link in a packed file leads nothing outside: it is made last, and nothing goes through it.
func TestUnpacksNothingThroughLinks(t *testing.T) {
	zipped := &bytes.Buffer{}
	writer := zip.NewWriter(zipped)
	link := &zip.FileHeader{Name: "d"}
	link.SetMode(fs.ModeSymlink | 0o777)
	entry, _ := writer.CreateHeader(link)
	_, _ = entry.Write([]byte(".."))
	entry, _ = writer.Create("d/marker")
	_, _ = entry.Write([]byte("outside"))
	entry, _ = writer.Create("../../up")
	_, _ = entry.Write([]byte("outside"))
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	tarred := &bytes.Buffer{}
	tape := tar.NewWriter(tarred)
	for _, header := range []*tar.Header{{Name: "d", Typeflag: tar.TypeSymlink, Linkname: ".."}, {Name: "d/marker", Typeflag: tar.TypeReg, Size: 7, Mode: 0o644}, {Name: "../../up", Typeflag: tar.TypeReg, Size: 7, Mode: 0o644},
		{Name: "h", Typeflag: tar.TypeLink, Linkname: "../../tmp/secret"}} {
		if err := tape.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if header.Size != 0 {
			_, _ = tape.Write([]byte("outside"))
		}
	}
	if err := tape.Close(); err != nil {
		t.Fatal(err)
	}
	packed := map[string][]byte{"/tmp/x.zip": zipped.Bytes(), "/tmp/x.tar": tarred.Bytes(), "/tmp/secret": []byte("secret\n")}
	for _, script := range []string{"unzip -o ../x.zip", "tar xf ../x.tar; cat h"} {
		stdout, _, files := archiveRun(t, DefaultSettings(), packed, script)
		for _, name := range []string{"/tmp/marker", "/tmp/up", "/up"} {
			if _, err := files.Lstat(t.Context(), name); err == nil {
				t.Errorf("%s\nmade %s", script, name)
			}
		}
		if info, err := files.Lstat(t.Context(), "/tmp/in/d"); err != nil || info.Mode()&fs.ModeSymlink == 0 {
			t.Errorf("%s\ndidn't make the link: %v", script, err)
		}
		if strings.Contains(stdout, "secret") {
			t.Errorf("%s\nreached another file", script)
		}
	}
}

// Packing and unpacking hold no more than the settings let them, whatever an archive says of itself.
func TestArchivesHoldWhatTheyMay(t *testing.T) {
	settings := DefaultSettings()
	settings.HoldByteCount, settings.UnpackByteCount = 64*1024, 1024*1024
	stdout, _, _ := archiveRun(t, settings, nil, "for i in 1 2 3; do head -c 30000 /dev/urandom > $i; done; zip -q x.zip 1 2 3; echo $?")
	if !strings.Contains(stdout, "15\n") {
		t.Errorf("packed more than it may hold: %q", stdout)
	}
	// 200 entries that are all one content of a megabyte
	inner := &bytes.Buffer{}
	flat, _ := flate.NewWriter(inner, 9)
	_, _ = flat.Write(make([]byte, 1000*1000))
	flat.Close()
	archive := &zipArchive{}
	for range 200 {
		archive.entries = append(archive.entries, &zipEntry{name: "f", method: zipDeflated, needs: 20, plain: 1000 * 1000, packed: inner.Bytes()})
	}
	bomb := archive.write()
	settings.HoldByteCount = 1024 * 1024
	// what may be unpacked is counted over all of them, though they share one content: there is room for one
	for _, script := range []string{"unzip -p ../x.zip | wc -c", "unzip -o ../x.zip > /dev/null", "unzip -tqq ../x.zip"} {
		stdout, stderr, _ := archiveRun(t, settings, map[string][]byte{"/tmp/x.zip": bomb}, script)
		if refused := strings.Count(stdout+stderr, errHoldLimit.Error()); refused != 199 {
			t.Errorf("%s\nrefused %d of 200 entries", script, refused)
		}
		if count, err := strconv.Atoi(strings.TrimSpace(stdout)); strings.HasSuffix(script, "wc -c") && (err != nil || settings.UnpackByteCount < int64(count)) {
			t.Errorf("%s\nwrote %q", script, stdout)
		}
	}
}

// A command on files whose input or work has no end is ended with its script, and leaves nothing running.
func TestFileCommandsEnd(t *testing.T) {
	settings := DefaultSettings()
	settings.RunTimeout = 200 * time.Millisecond
	settings.HoldByteCount, settings.MemoryFileByteCount = 1024*1024, 1024*1024
	for _, script := range []string{"sleep 100 | tar tzf -", "yes | gzip | tar tzf -", "gzip < /dev/zero | gunzip > /dev/null", "dd if=/dev/zero of=/dev/null", "echo x > f; shred -n 100000000 f", "yes | tree --fromfile > /dev/null",
		"echo x > f; zip -q x.zip f; yes x | unzip x.zip > /dev/null 2>&1", "sleep 100 | zip -@ x.zip", "yes | tar cf - -T - | wc -c", "zip -q - /dev/zero | wc -c", "mkdir -p $(printf 'a/%.0s' {1..5000}); rm -rf a", "mkdir d; ln -s . d/l; cp -rL d e; tar chf - d | wc -c"} {
		files := NewMemoryFiles(settings, time.Now)
		if err := files.Mkdir(t.Context(), "/tmp"); err != nil {
			t.Fatal(err)
		}
		started := time.Now()
		if _, err := Run(t.Context(), &Args{Files: files, Dir: "/tmp", Stdout: io.Discard, Stderr: io.Discard, Settings: settings}, script); err != nil && !errors.Is(err, ErrTimeout) {
			t.Errorf("%s\n%v", script, err)
		}
		if took := time.Since(started); 10*time.Second < took {
			t.Errorf("%s\ntook %s", script, took)
		}
	}
}
