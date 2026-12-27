//go:build !sidecar_http && !ios_extension

package sidecar_test

// The record entries a device that left writes out.

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A line of an export's index, as its reader takes it.
type testStorageLeftIndexLine struct {
	Kind  string `json:"kind"`
	Name  string `json:"name"`
	File  string `json:"file"`
	Count int    `json:"count"`
	Error string `json:"error"`
}

// The lines and the index of logId's export, which leaves out unwritten entries.
func testStorageLeftRecordExport(t *testing.T, record *sidecar.SidecarRecord, logId sidecar.Id, unwritten int) ([][]byte, []*testStorageLeftIndexLine) {
	t.Helper()
	dir := t.TempDir()
	export, err := sidecar.ExportJournaledRecordForTest(t.Context(), record, dir, logId)
	if err != nil || export.UnwrittenCount != unwritten {
		t.Fatalf("the export is %+v, %v", export, err)
	}
	read := func(name string) [][]byte {
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		return bytes.Split(bytes.TrimSpace(data), []byte("\n"))
	}
	index := []*testStorageLeftIndexLine{}
	for _, line := range read("index.jsonl") {
		item := &testStorageLeftIndexLine{}
		if err := json.Unmarshal(line, item); err != nil {
			t.Fatalf("an index line is %s, %v", line, err)
		}
		index = append(index, item)
	}
	return read("record/" + logId.String() + ".jsonl"), index
}

// One entry whose body file is gone is named in the index with why, and the entries after it come out all the same.
func TestStorageLeftNamesTheRecordEntryThatDoesNotRead(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	device.tap.setDown(true)
	testRecordAppend(t, record, testRecordNote(nil, "the first note"))
	testRecordAppend(t, record, &sidecar.RecordDraft{
		Kind: sidecar.RecordKindSessionBlob, Source: sidecar.RecordSourceObserved, Rides: true,
		Body: &protocol.SessionBlobBody{PartSha256: bytes.Repeat([]byte{0x70}, 32), Index: 0, Count: 1},
		// past 1 MiB its body has a file of its own beside the journal
		BodyContent: sidecar.BlobOf(bytes.Repeat([]byte("a part of a session "), 1<<16)),
	})
	testRecordAppend(t, record, testRecordNote(nil, "the last note"))
	bodies, err := device.store.List("journal-body/")
	if err != nil || len(bodies) != 1 {
		t.Fatalf("%d body files wait, %v", len(bodies), err)
	}
	if err := device.store.Remove(bodies[0].Name); err != nil {
		t.Fatal(err)
	}
	lines, index := testStorageLeftRecordExport(t, record, world.vaultId, 1)
	if len(lines) != 2 || !bytes.Contains(lines[0], []byte(`"seq":1`)) || !bytes.Contains(lines[1], []byte(`"seq":3`)) {
		t.Fatalf("%d lines came out: %s", len(lines), bytes.Join(lines, []byte("\n")))
	}
	if len(index) != 2 || index[0].Name == "" || index[0].Error == "" || index[0].File != "" || index[1].File == "" || index[1].Count != 2 || index[1].Error != "" {
		t.Fatalf("the index is %+v and %+v", index[0], index[len(index)-1])
	}
}

// Record entries no store took come out as the record's own lines with
// their text, and stay to be sent.
func TestStorageLeftWritesTheRecordEntriesNoStoreTook(t *testing.T) {
	world := newTestRecordWorld(t)
	device := world.device(true)
	record := device.open()
	device.tap.setDown(true)
	texts := []string{"the first note", strings.Repeat("a long note ", 80), "the last note"}
	for _, text := range texts {
		testRecordAppend(t, record, testRecordNote(nil, text))
	}
	out, index := testStorageLeftRecordExport(t, record, world.vaultId, 0)
	if len(index) != 1 || index[0].Count != len(texts) || index[0].Error != "" {
		t.Fatalf("the index is %+v", index)
	}
	got := []string{}
	for i, line := range out {
		parsed := struct {
			Seq  uint64 `json:"seq"`
			Body []byte `json:"body"`
		}{}
		body := &protocol.CoordinationBody{}
		if err := json.Unmarshal(line, &parsed); err != nil || parsed.Seq != uint64(i+1) {
			t.Fatalf("line %d is entry %d: %v", i, parsed.Seq, err)
		}
		if err := proto.Unmarshal(parsed.Body, body); err != nil {
			t.Fatalf("line %d: %v", i, err)
		}
		got = append(got, body.GetText())
	}
	if !slices.Equal(got, texts) {
		for i, text := range got {
			t.Logf("line %d holds %.40q, %d bytes", i, text, len(text))
		}
		t.Fatalf("%d lines do not hold the %d notes", len(got), len(texts))
	}
	device.tap.setDown(false)
	if err := record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if stored := testRecordTexts(t, world.storedEntries(device.sidecarId)); !slices.Equal(stored, texts) {
		t.Fatalf("evs holds %d entries once it is back", len(stored))
	}
}
