//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func testNoticeProjectionRequest(t *testing.T, id Id, expiry int64) *protocol.ApprovalRequest {
	t.Helper()
	action := testRecordStored(t, testRecordDnsAction())
	actionId, payload := ApprovalActionId(id, action), ApprovalPayloadSha256(action)
	return &protocol.ApprovalRequest{
		ApprovalId: id.Bytes(), ActionId: actionId[:], CanonicalAction: action, PayloadSha256: payload[:],
		Risk: uint32(protocol.SidecarRisk_SIDECAR_RISK_NORMAL), RequesterSidecarId: bytes.Repeat([]byte{99}, 16),
		NotAfterMillis: expiry, Version: 1,
	}
}

func testNoticeProjectionRow(kind RecordKind, writer Id, seq uint64, body []byte) *RecordReadEntry {
	return &RecordReadEntry{
		EntryId: Id{byte(seq)}, State: RecordEntryLive, Body: body,
		Header: &StoredRecordHeader{Header: &protocol.RecordHeader{
			Kind: uint32(kind), WriterSidecarId: writer.Bytes(), Seq: seq,
		}},
	}
}

// Both answers precede their requests. Match only the inline Body and
// kind, even for a forked or invalid-marked row that still has bytes.
func TestApprovalNoticeRequestProjection(t *testing.T) {
	reader := NewRecordReader(&RecordReaderArgs{})
	logId, writer := Id{41}, Id{42}
	a, b, c, absent := Id{1}, Id{2}, Id{3}, Id{4}
	if got, err := reader.approvalNoticeRequests(logId); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("missing log: %v, %v", got, err)
	}
	decision := func(id Id, version uint32) []byte {
		value := &protocol.ApprovalDecision{
			ApprovalId: id.Bytes(), RequestSha256: make([]byte, 32), PayloadSha256: make([]byte, 32),
			Decision: uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE), Uses: 1, NotAfterMillis: 77,
			ApproverMemberId: writer.Bytes(), RequesterSidecarId: writer.Bytes(),
			Channel: uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE), Version: version,
			AuthPin: &bridge.AuthPin{Version: 1},
		}
		return testRecordStored(t, &bridge.Signed{
			Body: testRecordStored(t, value), Type: uint32(bridge.SignedType_SIGNED_APPROVAL_DECISION),
		})
	}
	cancel := func(id []byte) []byte {
		return testRecordStored(t, &bridge.Signed{
			Body: testRecordStored(t, &protocol.ApprovalCancel{ApprovalId: id}),
			Type: uint32(bridge.SignedType_SIGNED_APPROVAL_CANCEL),
		})
	}
	request := func(id Id, expiry int64) []byte {
		return testRecordStored(t, testNoticeProjectionRequest(t, id, expiry))
	}
	bad := testNoticeProjectionRequest(t, a, 1)
	bad.PayloadSha256[0] ^= 1
	first := testNoticeProjectionRow(RecordKindApproval, writer, 12, request(a, 123))
	first.State, first.BodyInvalid = RecordEntryForked, true
	other := testNoticeProjectionRow(RecordKindApproval, writer, 13, request(b, 456))
	other.State = RecordEntryArchived
	large := testNoticeProjectionRow(RecordKindApproval, writer, 14, nil)
	spill := BlobOf(request(absent, 12))
	defer spill.Close()
	large.BodyBlob = spill
	generic := testNoticeProjectionRow(RecordKindApproval, writer, 15, nil)
	generic.BodyGeneric, generic.Sealed = true, request(absent, 13)
	log := reader.readLog(logId)
	log.ordered = []*RecordReadEntry{
		testNoticeProjectionRow(RecordKindApprovalDecision, writer, 1, decision(a, 1)),
		testNoticeProjectionRow(RecordKindApprovalCancel, writer, 2, cancel(b[:])),
		testNoticeProjectionRow(RecordKindApprovalDecision, writer, 3, decision(c, 99)),
		testNoticeProjectionRow(RecordKindApprovalCancel, writer, 4, cancel(c[:1])),
		testNoticeProjectionRow(RecordKindApproval, writer, 5, testRecordStored(t, bad)),
		first, other, large, generic,
		testNoticeProjectionRow(RecordKindApproval, Id{90}, 6, request(a, 999)),
		testNoticeProjectionRow(RecordKindApproval, writer, 7, request(c, 444)),
		testNoticeProjectionRow(RecordKindNote, writer, 8, request(absent, 11)),
	}
	got, err := reader.approvalNoticeRequests(logId)
	if err != nil || len(got) != 3 || got[a] == nil || got[b] == nil || got[c] == nil {
		t.Fatalf("wrong selected requests: %v, %v", got, err)
	}
	reader.noteErased(logId, []Id{first.EntryId}, nil)
	clear(first.Header.Header.WriterSidecarId)
	first.Header.Header.Seq = 1
	notice := got[a].notice(ApprovalNoticeStatePending)
	if !bytes.Equal(notice.GetApprovalId(), a[:]) || !bytes.Equal(notice.GetRequesterSidecarId(), writer[:]) ||
		notice.GetEntrySeq() != 12 || notice.GetNotAfterMillis() != 123 || notice.GetKind() != testRecordDnsAction().GetKind() ||
		!got[a].decided || got[a].cancelled || got[b].decided || !got[b].cancelled || got[c].decided || got[c].cancelled {
		t.Fatal("first parsed request, verified writer, detached values or answer flags changed")
	}
	next, err := reader.approvalNoticeRequests(logId)
	if err != nil || next[a] == nil || next[a].entrySeq != 6 || next[a].notAfterMillis != 999 {
		t.Fatalf("later snapshot missed the surviving duplicate: %v", err)
	}
}

type testNoticeProjectionVault struct {
	ApprovalNoticeVault
	list func() []*ApprovalNoticeFile
	put  func(string, uint64, []byte)
}

func (self *testNoticeProjectionVault) ListNotices(context.Context, int, int) ([]*ApprovalNoticeFile, error) {
	return self.list(), nil
}

func (self *testNoticeProjectionVault) PutNotice(_ context.Context, path string, version uint64, content []byte) (uint64, error) {
	self.put(path, version, content)
	return version + 1, nil
}

func testNoticeProjectionPart(args *RecordReaderArgs, reader *RecordReader, vault ApprovalNoticeVault) *ApprovalNotices {
	writer := &recordWriter{sidecarId: args.SidecarId, authFunc: args.Auth, clock: testPayloadArchiveClock{}, alarm: args.Alarm}
	record := &SidecarRecord{approvals: &RecordApprovals{writer: writer, reader: reader}}
	notices := record.ApprovalNotices()
	notices.Bind(func(Id) ApprovalNoticeVault { return vault })
	return notices
}

// Repair keeps its pre-list snapshot through a reentrant erase. Check
// lists first, sees the withdrawal and alarms only once for that version.
func TestApprovalNoticeSnapshotOrder(t *testing.T) {
	args, streams := testPayloadChanges(t)
	logId, id := streams.world.auth.logId, Id{22}
	reader := NewRecordReader(args)
	var events []string
	event := func(name string) {
		if !reader.stateLock.TryLock() {
			t.Fatal("external operation under reader lock")
		}
		reader.stateLock.Unlock()
		events = append(events, name)
	}
	reader.addSyncHook(func(context.Context, Id) { event("sync") })
	args.Alarm = func(alarm *RecordAlarm) {
		if alarm.Reason != SidecarRecordAlarmPathRule {
			t.Fatalf("unexpected alarm %v", alarm.Reason)
		}
		event("alarm")
	}
	expiry := testPayloadArchiveClock{}.Now().UnixMilli() + 1000
	request := testNoticeProjectionRequest(t, id, expiry)
	row := testNoticeProjectionRow(RecordKindApproval, args.SidecarId, 29, testRecordStored(t, request))
	reader.readLog(logId).ordered = []*RecordReadEntry{row}
	file := &ApprovalNoticeFile{Path: approvalNoticePath(id), Version: 7, SignerSidecarId: args.SidecarId}
	vault := &testNoticeProjectionVault{
		list: func() []*ApprovalNoticeFile {
			event("list")
			if row.Body != nil {
				reader.noteErased(logId, []Id{row.EntryId}, nil)
			}
			return []*ApprovalNoticeFile{file}
		},
		put: func(path string, version uint64, content []byte) {
			event("put")
			got, err := ApprovalNoticeDecode(content, DefaultApprovalNoticeSettings())
			if err != nil || path != file.Path || version != 7 || got.GetEntrySeq() != 29 ||
				got.GetNotAfterMillis() != expiry || !bytes.Equal(got.GetRequesterSidecarId(), args.SidecarId[:]) {
				t.Fatalf("repair did not use its original snapshot and listed version: %v", err)
			}
			file.Version, file.Content = version+1, bytes.Clone(content)
		},
	}
	notices := testNoticeProjectionPart(args, reader, vault)
	if result, err := notices.Repair(t.Context()); err != nil || result.Read != 1 || result.Written != 1 || result.Removed != 0 {
		t.Fatalf("repair: %v, %v", result, err)
	}
	for range 2 {
		got, err := notices.Check(t.Context(), logId)
		if err != nil || len(got.Backed) != 0 || !slices.Equal(got.Ignored, []string{file.Path}) {
			t.Fatalf("check: %v, %v", got, err)
		}
	}
	if !slices.Equal(events, []string{"sync", "list", "put", "list", "sync", "alarm", "list", "sync"}) {
		t.Fatalf("observer order: %v", events)
	}
}

func TestApprovalNoticeReservedReader(t *testing.T) {
	args, streams := testPayloadChanges(t)
	logId := streams.world.auth.logId
	g, err := newRecordPayloadGeneration(t.Context(), args, logId)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := g.close(); err != nil {
			t.Error(err)
		}
		testPayloadGone(t, args)
	})
	args.Alarm = func(*RecordAlarm) { t.Fatal("alarm on unsupported reader") }
	vault := &testNoticeProjectionVault{list: func() []*ApprovalNoticeFile {
		t.Fatal("listed an unsupported reader's notices")
		return nil
	}}
	notices := testNoticeProjectionPart(args, g.reader, vault)
	if rows, err := g.reader.approvalNoticeRequests(logId); err != errRecordPayloadMode || rows != nil {
		t.Fatalf("reserved projection: %v, %v", rows, err)
	}
	if result, err := notices.Repair(t.Context()); err != errRecordPayloadMode || result == nil || *result != (ApprovalNoticesRepaired{}) {
		t.Fatalf("reserved repair: %v, %v", result, err)
	}
	if result, err := notices.Check(t.Context(), logId); err != errRecordPayloadMode || result != nil {
		t.Fatalf("reserved check: %v, %v", result, err)
	}
	if len(notices.alarmed) != 0 || !slices.Equal(streams.after, []uint64{0}) {
		t.Fatal("reserved refusal changed alarms or replayed the stream")
	}
}
