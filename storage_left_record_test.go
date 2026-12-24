//go:build !sidecar_http && !ios_extension

package sidecar_test

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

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
	out := &bytes.Buffer{}
	if count, err := sidecar.WriteJournaledRecordForTest(record, out, world.vaultId); err != nil || count != len(texts) {
		t.Fatalf("%d entries written, %v", count, err)
	}
	got := []string{}
	for i, line := range bytes.Split(bytes.TrimSpace(out.Bytes()), []byte("\n")) {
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
