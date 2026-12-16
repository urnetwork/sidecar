//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"reflect"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

type testRetentionPolicyPins struct {
	RecordAuthView
	observe func(*bridge.AuthPin)
}

func (self *testRetentionPolicyPins) At(pin *bridge.AuthPin) (RecordAuthView, error) {
	self.observe(pin)
	return self.RecordAuthView.At(pin)
}

// The authority lookup can change a later row. Both the bytes and the
// first copy's pin must come from the same earlier ordered snapshot.
func TestRecordRetentionPolicyEntries(t *testing.T) {
	storage, log := testSessionHoldStorage()
	record := storage.record
	reader := record.reader
	retention := record.Retention()
	missing := log.logId
	missing[0] ^= 1
	if reader.retentionPolicyEntries(missing) != nil || reader.retentionPolicyEntries(log.logId) == nil {
		t.Fatal("missing log and empty log no longer distinct")
	}
	add := func(id, version byte, state RecordEntryState, body []byte) *RecordReadEntry {
		entry := &RecordReadEntry{
			LogId: log.logId, EntryId: Id{id}, State: state, PushTimeMillis: int64(100 - version),
			Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
				Kind: uint32(RecordKindRetention), WriterSidecarId: record.writer.sidecarId.Bytes(), Seq: uint64(version),
			}},
			Body: body, SignedBytes: []byte("envelope"), Sealed: []byte("wrapper"), Salt: []byte("salt"),
			Copies: []*RecordEntryCopy{
				{AuthPin: &bridge.AuthPin{Version: uint64(version), Chain: []byte{version}}, Path: "first", KeyIndex: 17},
				{AuthPin: &bridge.AuthPin{Version: 99}, Path: "second"},
			},
		}
		log.ordered = append(log.ordered, entry)
		return entry
	}
	add(0, 10, RecordEntryLive, []byte{1}).Header.Header.Kind = uint32(RecordKindNote)
	first := add(1, 11, RecordEntryLive, []byte{11})
	add(2, 12, RecordEntryLive, []byte{12}).BodyInvalid = true
	add(3, 13, RecordEntryForked, []byte{13})
	streamed := add(4, 14, RecordEntryLive, nil)
	blob := BlobOf([]byte{14})
	defer blob.Close()
	streamed.BodyBlob, streamed.CommittedBlob = blob, blob
	empty := add(5, 15, RecordEntryLive, []byte{})
	noFirstPin := add(6, 16, RecordEntryLive, []byte{16})
	noFirstPin.Copies[0].AuthPin = nil
	noFirstPin.Copies[1].AuthPin = &bridge.AuthPin{}
	add(7, 17, RecordEntryLive, []byte{17}).Copies = nil
	add(1, 21, RecordEntryArchived, []byte{21})
	add(8, 18, RecordEntryErased, nil)

	full, _ := reader.EntriesOfKinds(log.logId, 0, RecordKindRetention)
	rows := reader.retentionPolicyEntries(log.logId)
	if len(rows) != 9 || len(rows) != len(full) {
		t.Fatalf("got %d policy rows for %d full rows", len(rows), len(full))
	}
	for i, entry := range full {
		want := &RecordReadEntry{
			EntryId: entry.EntryId, Header: entry.Header, PushTimeMillis: entry.PushTimeMillis,
			State: entry.State, BodyInvalid: entry.BodyInvalid, Body: entry.Body,
		}
		if len(entry.Copies) > 0 {
			want.Copies = []*RecordEntryCopy{{AuthPin: entry.Copies[0].AuthPin}}
		}
		if !reflect.DeepEqual(rows[i], want) {
			t.Fatalf("policy inputs changed or retained unused fields at position %d", i)
		}
	}
	auth := record.writer.auth()
	if _, err := auth.At(noFirstPin.Copies[1].AuthPin); err != nil {
		t.Fatalf("fixture's second copy must have a usable pin: %v", err)
	}
	want, skipped := RecordRetentionGoverning(auth, log.logId, full, nil, retention.settings)
	got, ignored := RecordRetentionGoverning(auth, log.logId, rows, nil, retention.settings)
	if !reflect.DeepEqual(got, want) || !reflect.DeepEqual(ignored, skipped) {
		t.Fatal("projection changed policies or ordered ignored entries")
	}
	available := func() {
		t.Helper()
		if !reader.stateLock.TryLock() {
			t.Fatal("policy callback ran under the reader lock")
		}
		reader.stateLock.Unlock()
	}
	var versions []uint64
	spy := &testRetentionPolicyPins{RecordAuthView: auth, observe: func(pin *bridge.AuthPin) {
		available()
		if !slices.Equal(pin.GetChain(), []byte{byte(pin.GetVersion())}) {
			t.Fatal("pin did not retain its original chain")
		}
		versions = append(versions, pin.GetVersion())
	}}
	calls := 0
	record.writer.authFunc = func() RecordAuthView {
		available()
		calls++
		if calls == 1 {
			reader.noteErased(log.logId, []Id{first.EntryId}, nil)
			reader.stateLock.Lock()
			pin := empty.Copies[0].AuthPin
			pin.Version, pin.Chain[0] = 25, 25
			reader.stateLock.Unlock()
		}
		return spy
	}
	for pass, expected := range [][]uint64{{11, 15, 21}, {25}} {
		versions = nil
		if policies := retention.governing(log.logId); !reflect.DeepEqual(policies, want) ||
			!slices.Equal(versions, expected) || calls != pass+1 {
			t.Fatalf("pass %d saw pins %v after %d lookups", pass, versions, calls)
		}
	}
	if !slices.Equal(rows[0].Body, []byte{11}) || rows[4].Body == nil || rows[4].Copies[0].AuthPin.GetVersion() != 15 ||
		!slices.Equal(rows[4].Copies[0].AuthPin.GetChain(), []byte{15}) {
		t.Fatal("snapshot bytes or first push pin changed on a later read")
	}
}
