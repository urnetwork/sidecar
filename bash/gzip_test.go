// Exercise member boundaries and replacement through the shell and its own files.
package bash

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"io/fs"
	"strings"
	"testing"
)

// Use an independent writer for members with all the optional fields.
func gzipMember(t testing.TB, name string, comment string) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := gzip.NewWriter(&buffer)
	writer.Name = name
	writer.Extra = []byte{1, 2, 0, 3}
	writer.Comment = comment
	if _, err := io.WriteString(writer, "pear\n"); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

// Fail exactly between the first member and the next one.
type gzipInterruptedFiles struct {
	Files
	byteCount int
}

// Keep all other entries readable, including the previous destination.
func (self *gzipInterruptedFiles) Open(ctx context.Context, name string, flag int) (File, error) {
	file, err := self.Files.Open(ctx, name, flag)
	if err == nil && name == "/tmp/in/pear.gz" && flag == readOnly {
		return &gzipInterruptedInput{File: file, left: self.byteCount}, nil
	}
	return file, err
}

// The fault persists even on a second read.
type gzipInterruptedInput struct {
	File
	left int
}

// Return the first member normally, then a device error.
func (self *gzipInterruptedInput) Read(data []byte) (int, error) {
	if self.left == 0 {
		return 0, fs.ErrInvalid
	}
	n, err := self.File.Read(data[:min(len(data), self.left)])
	self.left -= n
	return n, err
}

// Compare the committed bytes through the underlying store, with the fault removed.
func checkGzipFile(t *testing.T, files Files, name string, want []byte) {
	t.Helper()
	file, err := files.Open(t.Context(), "/tmp/in/"+name, readOnly)
	if want == nil {
		if !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("expected %s to be absent, got %v", name, err)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	got, err := io.ReadAll(file)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("%s has %d bytes, want %d original bytes, read error %v", name, len(got), len(want), err)
	}
}

// A short read after a valid trailer must not commit even a valid prefix.
func TestGunzipInterruptedBetweenMembers(t *testing.T) {
	first := gzipMember(t, "pear", "")
	for _, padding := range []int{0, 11} {
		prefix := append(bytes.Clone(first), make([]byte, padding)...)
		packed := append(prefix, first...)
		for _, command := range []string{"gunzip -f in/pear.gz", "gunzip -c in/pear.gz", "gzip -t in/pear.gz"} {
			for _, old := range [][]byte{nil, []byte("previous")} {
				initial := map[string][]byte{"/tmp/in/pear.gz": packed}
				if old != nil {
					initial["/tmp/in/pear"] = old
				}
				_, _, files := archiveRun(t, DefaultSettings(), initial, ":")
				faulty := &gzipInterruptedFiles{Files: files, byteCount: len(prefix)}
				out, said, status, err := reachRun(t, faulty, nil, command)
				if status != 1 || said == "" || err != nil {
					t.Errorf("%s, padding %d returned %d %q %v", command, padding, status, said, err)
				}
				if strings.Contains(command, "-c") && out != "pear\n" {
					t.Errorf("partial output %q", out)
				}
				checkGzipFile(t, files, "pear.gz", packed)
				checkGzipFile(t, files, "pear", old)
				entries, err := files.ReadDir(t.Context(), "/tmp/in")
				if err != nil || len(entries) != len(initial) {
					t.Fatalf("unexpected entries %v, %v", entries, err)
				}
			}
		}
	}
}

// A clean end, including trailing zeros, differs from a partial next member.
func TestGunzipMemberEnd(t *testing.T) {
	first := gzipMember(t, "pear", "")
	for _, row := range []struct {
		tail []byte
		want string
	}{
		{want: "pear\n0\n"},
		{tail: make([]byte, 15), want: "pear\n0\n"},
		{tail: first, want: "pear\npear\n0\n"},
		{tail: first[:1], want: "pear\n1\n"},
		{tail: first[:8], want: "pear\n1\n"},
	} {
		data := append(bytes.Clone(first), row.tail...)
		out, said, _ := archiveRun(t, DefaultSettings(), map[string][]byte{"/tmp/in/pear.gz": data}, "gunzip -c pear.gz; echo $?")
		if out != row.want {
			t.Errorf("tail %d bytes, output %q, want %q, %s", len(row.tail), out, row.want, said)
		}
	}
}

// Force may replace a different file. It cannot unlink the only copy.
func TestGunzipRestoresADistinctName(t *testing.T) {
	for _, row := range []struct{ name, command string }{
		{name: "pear.gz", command: "gunzip -fN pear.gz"},
		{name: "pear.gz", command: "gunzip -kfN ./pear.gz"},
		{name: "folder/pear.gz", command: "gunzip -fN ../in/pear.gz"},
	} {
		data := gzipMember(t, row.name, "")
		out, said, files := archiveRun(t, DefaultSettings(), map[string][]byte{"/tmp/in/pear.gz": data}, row.command+"; echo $?")
		if out != "1\n" || said == "" {
			t.Errorf("%s: %q %q", row.command, out, said)
		}
		checkGzipFile(t, files, "pear.gz", data)
	}
	data := gzipMember(t, "ripe", "")
	out, said, files := archiveRun(t, DefaultSettings(), map[string][]byte{"/tmp/in/pear.gz": data, "/tmp/in/ripe": []byte("old")}, "gunzip -kfN pear.gz; echo $?")
	if out != "0\n" || said != "" {
		t.Fatalf("valid rename %q %q", out, said)
	}
	checkGzipFile(t, files, "pear.gz", data)
	checkGzipFile(t, files, "ripe", []byte("pear\n"))
}

// The header checksum includes every optional field and both string terminators.
func TestGzipChecksEachHeader(t *testing.T) {
	const name, comment = "pear", "a ripe pear"
	raw := gzipMember(t, name, comment)
	end := gzipHeadByteCount + 2 + 4 + len(name) + 1 + len(comment) + 1
	raw[3] |= 2
	member := binary.LittleEndian.AppendUint16(bytes.Clone(raw[:end]), uint16(crc32.ChecksumIEEE(raw[:end])))
	member = append(member, raw[end:]...)
	for _, change := range []int{-1, 12, end - 2, end, end + 1} {
		next := bytes.Clone(member)
		want := "0\n"
		if change >= 0 {
			next[change] ^= 1
			want = "1\n"
		}
		for _, input := range [][]byte{next, append(bytes.Clone(member), next...)} {
			out, said, _ := archiveRun(t, DefaultSettings(), map[string][]byte{"/tmp/in/pear.gz": input}, "gzip -t pear.gz; echo $?")
			if out != want {
				t.Errorf("changed byte %d of %d, got %q %q, want %q", change, len(input), out, said, want)
			}
			if change >= 0 {
				old := []byte("unrelated")
				out, _, files := archiveRun(t, DefaultSettings(), map[string][]byte{"/tmp/in/pear.gz": input, "/tmp/in/pear": old}, "gunzip -f pear.gz; echo $?")
				if out != want {
					t.Errorf("replacement after change %d: %q", change, out)
				}
				checkGzipFile(t, files, "pear.gz", input)
				checkGzipFile(t, files, "pear", old)
			}
		}
	}
}

// A small payload must still respect the command's metadata budget.
func TestGzipBoundsIgnoredComments(t *testing.T) {
	settings := DefaultSettings()
	settings.HoldByteCount = 1024
	data := gzipMember(t, "pear", strings.Repeat("x", int(settings.HoldByteCount)))
	out, said, files := archiveRun(t, settings, map[string][]byte{"/tmp/in/pear.gz": data}, "gunzip pear.gz; echo $?")
	if out != "1\n" || said == "" {
		t.Errorf("unexpected result %q %q", out, said)
	}
	checkGzipFile(t, files, "pear.gz", data)
	checkGzipFile(t, files, "pear", nil)
}
