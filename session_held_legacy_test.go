//go:build !js && !ios_extension && !sidecar_http

package sidecar_test

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Replay the pre-run_id held document on the local session fixture. Its
// signed header in the stream and its sealed body are left unchanged.
func testLegacyHeldRun(t *testing.T, store sidecar.SidecarStore, name string) (sidecar.Id, uint64) {
	t.Helper()
	file, err := store.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	doc := map[string]json.RawMessage{}
	if err := json.NewDecoder(file).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	var run []byte
	var seq uint64
	if json.Unmarshal(doc["run_id"], &run) != nil || len(run) != len(sidecar.Id{}) ||
		json.Unmarshal(doc["seq"], &seq) != nil || seq == 0 {
		t.Fatal("missing held run or sequence")
	}
	delete(doc, "run_id")
	out, err := store.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	if err := json.NewEncoder(out).Encode(doc); err != nil {
		t.Fatal(err)
	}
	if err := out.Commit(); err != nil {
		t.Fatal(err)
	}
	return sidecar.Id(run), seq
}

// Interleave two real runs. The first one's nonconsecutive sequences
// must stay grouped and the first dropped run must be reported first.
func TestSessionHeldLegacyCoverage(t *testing.T) {
	ingest := sidecar.DefaultSidecarSettings().Ingest
	ingest.SpoolByteCount = 1
	world := newTestSessionCapWorld(t, ingest)
	world.set(0, 1)
	if !world.check().Capped() {
		t.Fatal("missing initial hold")
	}
	a := newTestSessionRecorder(t, world.testSessionJournalWorld)
	b := newTestSessionRecorder(t, world.testSessionJournalWorld)
	parent := a.message("", testSessionRebuildSystem("Start the first run."), "")
	b.message("", testSessionRebuildSystem("Start the second run."), "")
	a.message(parent, testSessionRebuildUser("Continue the first run."), "")
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	files, err := world.device.store.List("bodies/")
	if err != nil || len(files) != 3 {
		t.Fatalf("held documents: %d, %v", len(files), err)
	}
	want := map[sidecar.Id][]uint64{}
	for i, file := range files {
		run, seq := testLegacyHeldRun(t, world.device.store, file.Name)
		if i == 1 && run != b.run.RunId || i != 1 && run != a.run.RunId {
			t.Fatal("fixture did not interleave the two runs")
		}
		want[run] = append(want[run], seq)
	}
	vault := world.world.vaultId
	reader := world.record.Reader()
	if err := reader.Sync(t.Context(), vault); err != nil {
		t.Fatal(err)
	}
	state, err := world.storage.Tick(t.Context())
	if err != nil || !state.Capped() || state.HeldBodyCount != 0 || state.HeldByteCount != 0 {
		t.Fatalf("overflow state: %+v, %v", state, err)
	}
	if remaining, err := world.record.HeldBodies(vault); err != nil || len(remaining) != 0 {
		t.Fatalf("held after drop: %v, %v", remaining, err)
	}
	if err := world.record.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := reader.Sync(t.Context(), vault); err != nil {
		t.Fatal(err)
	}
	var order []sidecar.Id
	for _, row := range reader.Entries(vault) {
		if row.Kind() != sidecar.RecordKindCoverage {
			continue
		}
		body := &protocol.Coverage{}
		if err := proto.Unmarshal(row.BodyBytes(), body); err != nil {
			t.Fatal(err)
		}
		if len(body.GetRunId()) != len(sidecar.Id{}) || !bytes.Equal(body.GetRunId(), row.Header.Header.GetRunId()) {
			t.Fatal("coverage run disagrees with the signed header")
		}
		run := sidecar.Id(body.GetRunId())
		order = append(order, run)
		gap := sidecar.RecordCoverageGapSpoolDrop
		if run == a.run.RunId {
			gap += ":2"
		}
		expected := want[run]
		if len(expected) == 0 || body.GetFirstSeq() != expected[0] || body.GetLastSeq() != expected[len(expected)-1] ||
			!slices.Equal(body.GetGaps(), []string{gap}) || len(body.GetBodiesDropped()) != len(expected) {
			t.Fatalf("wrong coverage for %v: %v", run, body)
		}
		for i, interval := range body.GetBodiesDropped() {
			if interval.GetFirst() != expected[i] || interval.GetLast() != expected[i] {
				t.Fatalf("wrong interval for %v: %v", run, interval)
			}
		}
	}
	if !slices.Equal(order, []sidecar.Id{a.run.RunId, b.run.RunId}) {
		t.Fatalf("coverage order: %v", order)
	}
}
