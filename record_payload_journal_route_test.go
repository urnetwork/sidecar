//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
)

type testPayloadJournalRouteStreams struct {
	*testPayloadIngestStreams
	logs []Id
}

func (self *testPayloadJournalRouteStreams) Streams(ctx context.Context, logId Id) ([]*RecordStreamHead, error) {
	self.logs = append(self.logs, logId)
	return self.testPayloadIngestStreams.Streams(ctx, logId)
}

// One published client and one reader serve each requested ID. The
// other vault has its own consent and stays outside the ingest route.
func TestRecordPayloadJournalRoute(t *testing.T) {
	f, team, ledger, other := testPayloadMultiLogWorld(t)
	binding, local := testPayloadMultiLog(t, f)
	record := binding.record
	reader := record.reader
	streams := &testPayloadJournalRouteStreams{testPayloadIngestStreams: local}
	record.Bind(streams, nil)
	auth := reader.authNow()
	device, vault := f.world.MemberDevice, f.world.VaultId
	if !auth.Consented(other, device) || !auth.Reads(other, device) || binding.owner.logId != vault {
		t.Fatal("the fixture needs a distinct consented vault")
	}
	if err := binding.syncLog(t.Context(), other); err != errRecordPayloadMode || len(streams.logs) != 0 {
		t.Fatalf("ingestion crossed into another vault, error %v", err)
	}
	expected := []Id{vault, other, team, ledger, f.world.DirectoryId, other, vault}
	for i, id := range expected {
		journal := &recordEraseJournal{LogId: id}
		if err := binding.syncJournal(t.Context(), journal); err != nil {
			t.Fatalf("read %d of %s failed with %v", i, id, err)
		}
		if !reflect.DeepEqual(*journal, recordEraseJournal{LogId: id}) || !slices.Equal(streams.logs, expected[:i+1]) ||
			len(streams.listed) != 0 || binding.owner.reader != reader || reader.pinSession != binding.owner.pinHost {
			t.Fatal("changed a journal, discovered deposits or refreshed a different stream")
		}
		log := reader.logs[id]
		if log == nil || !log.complete || !record.erasingState().lateLogIds[id] {
			t.Fatalf("missing publication for %s", id)
		}
		if id == vault {
			if !log.payloadReserved || log.pinIndex == nil || !binding.owner.published {
				t.Fatal("selected refresh missed the bounded vault")
			}
		} else if log.payloadReserved || log.pinIndex != nil || log.pins == nil {
			t.Fatalf("ordinary log %s did not use its resident pins", id)
		}
	}
	if err := binding.syncLog(t.Context(), other); err != errRecordPayloadMode || !slices.Equal(streams.logs, expected) {
		t.Fatalf("a prior journal read changed ingest admission, error %v", err)
	}
}

// A read is independent of the caller's admin and recovery role tests.
// This device reads its directory but does not administer it. Its
// general repo is outside the record reader's authorized logs.
func TestRecordPayloadJournalPermissions(t *testing.T) {
	f := newTestPayloadEnrollmentFixture(t)
	binding, streams := testPayloadMultiLog(t, f)
	reader := binding.record.reader
	device, directory, general := f.world.MemberDevice, f.world.DirectoryId, f.world.GeneralRepoId
	admin := func() error { return recordEraseAdmin(reader.authNow(), device, directory) }
	if !errors.Is(admin(), ErrRecordEraseNotAdmin) || !reader.authNow().Reads(directory, device) {
		t.Fatal("the fixture needs a readable directory without administration")
	}
	if err := binding.syncJournal(t.Context(), &recordEraseJournal{LogId: general}); err != ErrRecordNotReader ||
		streams.calls != 0 || reader.logs[general] != nil || f.follower.sidecar.records.pinSession != reader.pinSession {
		t.Fatalf("unrelated repo reached the reader or retired the owner, error %v", err)
	}
	journal := &recordEraseJournal{LogId: directory}
	if err := binding.syncJournal(t.Context(), journal); err != nil || streams.calls != 1 ||
		!errors.Is(admin(), ErrRecordEraseNotAdmin) || len(streams.listed) != 0 {
		t.Fatalf("ordinary read changed permission or reached deposits, error %v", err)
	}
	binding.release()
	if err := binding.syncJournal(t.Context(), journal); err != ErrSidecarClosed || streams.calls != 1 {
		t.Fatalf("retired enrollment refreshed a log, error %v", err)
	}
}

// A valid vault lease keeps the selected log busy. Refreshing another
// consented log remains independent on the same reader and pin session.
func TestRecordPayloadJournalLease(t *testing.T) {
	f, _, _, other := testPayloadMultiLogWorld(t)
	binding, streams := testPayloadMultiLog(t, f)
	vault := &recordEraseJournal{LogId: f.world.VaultId}
	if err := binding.syncJournal(t.Context(), vault); err != nil {
		t.Fatal(err)
	}
	if err := binding.owner.acquire(); err != nil {
		t.Fatal(err)
	}
	busy := binding.syncJournal(t.Context(), vault)
	ordinary := binding.syncJournal(t.Context(), &recordEraseJournal{LogId: other})
	if err := binding.owner.release(); err != nil {
		t.Fatal(err)
	}
	if busy != errRecordPayloadBusy || ordinary != nil || streams.calls != 2 || len(streams.listed) != 0 ||
		binding.record.reader.logs[other] == nil || binding.owner.reader != binding.record.reader {
		t.Fatalf("vault lease crossed log boundaries, selected %v and ordinary %v", busy, ordinary)
	}
}

// The existing team fixture shares Dana's vault with Ben's phone.
// Ben's laptop has no share. Both devices have their own member vault
// and neither has consent, writing or administration on Dana's vault.
func TestRecordPayloadJournalSharedRead(t *testing.T) {
	team := newTestConfigSearchTeam(t)
	for _, device := range []Id{team.benPhone.sidecarId, team.benLaptop.sidecarId} {
		f := testPayloadEnrollmentFor(t, &DirectoryAuthTestNetwork{
			net: team.net, MemberDevice: device, MemberId: team.ben, VaultId: team.benVault,
		})
		binding, streams := testPayloadMultiLog(t, f)
		reader, id := binding.record.reader, team.danaVault
		auth := reader.authNow()
		shared := device == team.benPhone.sidecarId
		if binding.owner.logId != team.benVault || auth.Reads(id, device) != shared || auth.Consented(id, device) ||
			auth.Writes(id, device) || !errors.Is(recordEraseAdmin(auth, device, id), ErrRecordEraseNotAdmin) {
			t.Fatal("unexpected vault roles in the published team fixture")
		}
		if err := binding.syncLog(t.Context(), id); err != errRecordPayloadMode || streams.calls != 0 {
			t.Fatalf("journal visibility changed the ingest route, error %v", err)
		}
		err := binding.syncJournal(t.Context(), &recordEraseJournal{LogId: id})
		if shared {
			if err != nil || streams.calls != 1 || reader.logs[id] == nil || reader.logs[id].payloadReserved {
				t.Fatalf("the existing read grant did not reach its ordinary log, error %v", err)
			}
		} else if err != ErrRecordNotReader || streams.calls != 0 || reader.logs[id] != nil {
			t.Fatalf("a device without the share reached the log, error %v", err)
		}
		if len(streams.listed) != 0 || f.follower.sidecar.records.pinSession != binding.owner.pinHost {
			t.Fatal("journal visibility changed deposit discovery or the selected binding")
		}
		binding.release()
	}
}
