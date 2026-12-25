package sidecar

// Appends to a log of the in-memory state backend.

import (
	"bytes"
	"fmt"
	"io"
	"testing"
)

// A log takes one small write for each entry of a record. Copying the whole file each time would make a long record's
// writes slower with every entry (DUE-29), so the file moves only as it doubles, and what a reader opened stays as it
// was.
func TestStateMemoryBackendAppendKeepsPlace(t *testing.T) {
	backend := NewSidecarMemoryBackend().(*memoryStoreBackend)
	file, created, err := backend.OpenAppend("log")
	if err != nil || !created {
		t.Fatalf("open the log: %t, %v", created, err)
	}
	const writeCount = 4096
	var want, held []byte
	var reader io.Reader
	var place *byte
	moves := 0
	write := func(line string) {
		if _, err := file.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
		want = append(want, line...)
		if next := &backend.pathContents["log"][0]; next != place {
			place = next
			moves++
		}
	}
	for index := range writeCount {
		write(fmt.Sprintf("entry %d\n", index))
		if index == writeCount/2 {
			if reader, err = backend.Open("log"); err != nil {
				t.Fatal(err)
			}
			held = bytes.Clone(want)
		}
	}
	if moves > writeCount/64 {
		t.Fatalf("the log was copied %d times in %d writes", moves, writeCount)
	}
	if got, err := io.ReadAll(reader); err != nil || !bytes.Equal(got, held) {
		t.Fatalf("a reader opened halfway read %d bytes, wanted %d: %v", len(got), len(held), err)
	}

	// A cut file grows again without touching what an earlier reader holds.
	whole, err := backend.Open("log")
	if err != nil {
		t.Fatal(err)
	}
	before := bytes.Clone(want)
	if err := file.Truncate(int64(len("entry 0\n"))); err != nil {
		t.Fatal(err)
	}
	want = want[:len("entry 0\n")]
	write("after\n")
	if got := backend.pathContents["log"]; string(got) != "entry 0\nafter\n" {
		t.Fatalf("the cut log reads %q", got)
	}
	if got, err := io.ReadAll(whole); err != nil || !bytes.Equal(got, before) {
		t.Fatalf("the cut changed what a reader holds: %v", err)
	}
}
