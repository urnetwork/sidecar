//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"testing"
)

// Count the first step after a real refresh. No deposit is created.
type testPayloadIngestStreams struct {
	testRunEntriesStreams
	listed  []Id
	fault   error
	changed func()
}

func (self *testPayloadIngestStreams) Streams(ctx context.Context, logId Id) ([]*RecordStreamHead, error) {
	if self.changed != nil {
		self.changed()
	}
	return self.testRunEntriesStreams.Streams(ctx, logId)
}

func (self *testPayloadIngestStreams) DepositRefs(ctx context.Context, logId Id) ([]*RecordStreamHead, error) {
	self.listed = append(self.listed, logId)
	return nil, self.fault
}

func TestRecordPayloadIngestOwner(t *testing.T) {
	f := newTestPayloadEnrollmentFixture(t)
	f.config.configLog.Store(f.world.net.log)
	record := &SidecarRecord{writer: newRecordWriter(f.args)}
	prior := &RecordIngester{}
	record.ingester = prior
	if got, err := f.follower.reserveRecordPayload(f.enrollment, f.config, f.evs, record, f.limits); got != nil ||
		err != errRecordPayloadMode || record.ingester != prior || record.reader != nil {
		t.Fatalf("replaced an existing ingester, error %v", err)
	}
	record.ingester = nil
	binding, err := f.follower.reserveRecordPayload(f.enrollment, f.config, f.evs, record, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	defer binding.release()
	streams := &testPayloadIngestStreams{}
	record.Bind(streams, nil)
	ingest := record.Ingester()
	if ingest == nil || ingest.writer != record.writer || binding.owner.reader != record.reader {
		t.Fatal("ingest did not receive the same writer and reader")
	}
	reader, ok := ingest.reader.(*recordPayloadIngestReader)
	if !ok || reader.binding != binding {
		t.Fatal("ingest did not receive the exact reservation")
	}
	id := f.world.VaultId
	if err := ingest.Ingest(t.Context(), id); !errors.Is(err, ErrRecordNotIngester) || streams.calls != 0 || len(streams.listed) != 0 {
		t.Fatalf("ingest before standing, error %v", err)
	}
	f.follower.moveTo(SidecarConfigFollowerStanding, "")
	if err := reader.Sync(t.Context(), f.world.GeneralRepoId); err != errRecordPayloadMode ||
		len(record.reader.logs) != 1 || streams.calls != 0 {
		t.Fatalf("a non-record repo reached the reader, error %v", err)
	}
	if err := record.reader.Sync(t.Context(), id); err != errRecordPayloadMode {
		t.Fatalf("ordinary Sync entered the selected vault, error %v", err)
	}
	if err := ingest.Ingest(t.Context(), id); err != nil || streams.calls != 1 ||
		len(streams.listed) != 1 || streams.listed[0] != id || !binding.owner.published ||
		record.reader.logs[id].pinIndex == nil || record.reader.pinSession != binding.owner.pinHost {
		t.Fatalf("ingest missed the enrolled refresh, error %v", err)
	}
	if err := binding.owner.acquire(); err != nil {
		t.Fatal(err)
	}
	err = ingest.Ingest(t.Context(), id)
	if release := binding.owner.release(); release != nil {
		t.Fatal(release)
	}
	if err != errRecordPayloadBusy || streams.calls != 1 || len(streams.listed) != 1 {
		t.Fatalf("ingest entered an active snapshot, error %v", err)
	}
	streams.fault = errors.New("deposit listing failed")
	if err := ingest.Ingest(t.Context(), id); err != streams.fault || streams.calls != 2 || len(streams.listed) != 2 {
		t.Fatalf("lost a listing error %v", err)
	}
	streams.err = errors.New("stream listing failed")
	if err := ingest.Ingest(t.Context(), id); !errors.Is(err, streams.err) || streams.calls != 3 ||
		len(streams.listed) != 2 || f.follower.sidecar.records.pinSession != nil {
		t.Fatalf("a failed refresh reached deposits or kept its slot, error %v", err)
	}
	if err := ingest.Ingest(t.Context(), id); err != ErrSidecarClosed || streams.calls != 3 || len(streams.listed) != 2 {
		t.Fatalf("retired ingest reached a stream, error %v", err)
	}
}

// Withdrawal after the writer's ingest check must stop the pass before
// the first deposit lookup, even if the private refresh already pinned.
func TestRecordPayloadIngestRoute(t *testing.T) {
	f := newTestPayloadEnrollmentFixture(t)
	f.config.configLog.Store(f.world.net.log)
	record := &SidecarRecord{writer: newRecordWriter(f.args)}
	binding, err := f.follower.reserveRecordPayload(f.enrollment, f.config, f.evs, record, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	defer binding.release()
	f.follower.moveTo(SidecarConfigFollowerStanding, "")
	streams := &testPayloadIngestStreams{changed: func() { f.config.configLog.Store(nil) }}
	record.Bind(streams, nil)
	if err := record.Ingester().Ingest(t.Context(), f.world.VaultId); err != ErrEvsNoConfig ||
		streams.calls != 1 || len(streams.listed) != 0 || f.follower.sidecar.records.pinSession != nil {
		t.Fatalf("a withdrawn route kept its slot or reached deposit discovery, error %v", err)
	}
}

// The first row has two verified copies. With an outstanding lease,
// withdrawing just the second copy's key must be visible immediately.
func TestRecordPayloadIngestMetadata(t *testing.T) {
	owner := testPayloadWithdrawalStreams(t)
	reader := owner.reader
	binding := &recordPayloadEnrollment{record: &SidecarRecord{reader: reader}, owner: owner}
	ingest := &recordPayloadIngestReader{binding: binding}
	entry := owner.rows[0].entry
	other := entry.Copies[1]
	if !ingest.HoldsIn(owner.logId, other.StreamSidecarId, entry.Leaf) ||
		ingest.HoldsIn(owner.logId, Id{}, entry.Leaf) || ingest.Erased(owner.logId, entry.EntryId) {
		t.Fatal("unexpected initial metadata")
	}
	if err := owner.acquire(); err != nil {
		t.Fatal(err)
	}
	reader.noteErased(owner.logId, nil, []*RecordSlotKey{{SlotId: other.SlotId, KeyIndex: other.KeyIndex}})
	erased := ingest.Erased(owner.logId, entry.EntryId)
	held := ingest.HoldsIn(owner.logId, other.StreamSidecarId, entry.Leaf)
	early := entry.State.KeyGone()
	if err := owner.release(); err != nil {
		t.Fatal(err)
	}
	if !erased || !held || early || !entry.State.KeyGone() || !ingest.Erased(owner.logId, entry.EntryId) ||
		!ingest.HoldsIn(owner.logId, other.StreamSidecarId, entry.Leaf) {
		t.Fatal("withdrawal lost the erasure or changed verified stream membership")
	}
}
