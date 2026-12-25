//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

type testNoticeOwner struct {
	testRecordBodySink
	binding *recordPayloadEnrollment
	notices *ApprovalNotices
	clock   *testPayloadEnrollmentClock
	push    *RecordStreamVersion
	slot    RecordSlot
	writer  Id
	events  []string
	file    *ApprovalNoticeFile
}

func (self *testNoticeOwner) Streams(context.Context, Id) ([]*RecordStreamHead, error) {
	self.events = append(self.events, "sync")
	return []*RecordStreamHead{{SidecarId: self.writer, Version: 1}}, nil
}

func (self *testNoticeOwner) ReadStream(_ context.Context, _, _ Id, after uint64) ([]*RecordStreamVersion, error) {
	if after != 0 || self.push == nil {
		return nil, ErrRecordStreamsUnavailable
	}
	push := self.push
	self.push = nil
	return []*RecordStreamVersion{push}, nil
}

func (self *testNoticeOwner) ReadSlot(context.Context, Id, Id) (*RecordSlot, error) {
	return &self.slot, nil
}

// The variant of testEnrolledNotices whose cancel an admin signed that the
// request does not ask.
const testNoticesCancelOfAnother = "a cancel of another"

// Real unpublished enrollment, reader and local sealed scratch. Supply
// just the record stream and notice files locally. Keep the live route.
func testEnrolledNotices(t *testing.T, variant string) *testNoticeOwner {
	t.Helper()
	f := newTestPayloadEnrollmentFixture(t)
	world := f.world
	writer, id := world.MemberDevice, world.VaultId
	clock := f.args.Clock.(testPayloadEnrollmentClock)
	now := clock.at.UnixMilli()
	f.args.Clock = &clock
	member := world.net.device("directory member first device", world.MemberId)
	env := testRecordSealEnv(t, writer, member.key, nil)
	slot := NewEvsSlotId()
	w := &testNoticeOwner{
		writer: writer, clock: &clock, slot: RecordSlot{SlotId: slot},
		push: &RecordStreamVersion{Version: 1, SlotId: slot, TimeMillis: now, AuthPin: world.Pin()},
		file: &ApprovalNoticeFile{Path: approvalNoticePath(Id{3}), Version: 7, SignerSidecarId: writer},
	}
	f.args.Alarm = func(alarm *RecordAlarm) {
		if alarm.Reason != SidecarRecordAlarmPathRule {
			t.Fatalf("unexpected alarm %v", alarm.Reason)
		}
		w.events = append(w.events, "alarm")
	}
	add := func(kind RecordKind, body proto.Message) {
		entry, err := RecordSeal(env, &RecordSealArgs{
			LogId: id, Kind: kind, TimeMillis: now, PolicyVersion: world.Tip(), Source: RecordSourceObserved, Body: body,
		})
		if err != nil {
			t.Fatal(err)
		}
		index := len(w.slot.Rows)
		path, err := RecordStreamPath(uint64(index + 1))
		if err != nil {
			t.Fatal(err)
		}
		w.slot.Rows = append(w.slot.Rows, entry.SlotRow(uint32(index)))
		w.push.Entries = append(w.push.Entries, &RecordStreamEntry{
			Path: path, Entry: BlobOf(entry.EntryBytes(&slot, uint32(index))),
		})
		if kind != RecordKindNote {
			f.limits.noticeRows++
			f.limits.noticeBytes += int64(len(testRecordStored(t, body)))
		}
	}
	a, b, c := Id{1}, Id{2}, Id{3}
	decision := &protocol.ApprovalDecision{
		ApprovalId: a.Bytes(), RequestSha256: make([]byte, 32), PayloadSha256: make([]byte, 32),
		Decision: uint32(protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE), Uses: 1, NotAfterMillis: now + 1000,
		ApproverMemberId: world.MemberId.Bytes(), RequesterSidecarId: writer.Bytes(), AuthPin: world.Pin(),
		Channel: uint32(protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE), Version: 1,
	}
	add(RecordKindApprovalDecision, &bridge.Signed{
		Type: uint32(bridge.SignedType_SIGNED_APPROVAL_DECISION), Body: testRecordStored(t, decision),
	})
	canceller, cancel := member, testRecordStored(t, &protocol.ApprovalCancel{ApprovalId: b.Bytes()})
	if variant == testNoticesCancelOfAnother {
		canceller = world.net.device("directory admin device", world.AdminMemberId)
	}
	add(RecordKindApprovalCancel, &bridge.Signed{
		Type: uint32(bridge.SignedType_SIGNED_APPROVAL_CANCEL), Body: cancel, SignerId: canceller.sidecarId.Bytes(),
		Signature: testRecordSigningKey(canceller.key).Sign(ApprovalPurpose, bridge.SignedType_SIGNED_APPROVAL_CANCEL, cancel),
	})
	bad := testNoticeProjectionRequest(t, c, now+1000)
	bad.PayloadSha256[0] ^= 1
	add(RecordKindApproval, bad)
	add(RecordKindApproval, testNoticeProjectionRequest(t, c, now+1000))
	add(RecordKindApproval, testNoticeProjectionRequest(t, c, now+2000))
	add(RecordKindApproval, testNoticeProjectionRequest(t, a, now+1000))
	asked := testNoticeProjectionRequest(t, b, now+1000)
	asked.Approvers = [][]byte{world.MemberId.Bytes()}
	add(RecordKindApproval, asked)
	add(RecordKindNote, &protocol.CoordinationBody{Text: "unrelated"})
	switch variant {
	case "rows":
		f.limits.noticeRows--
	case "bytes":
		f.limits.noticeBytes--
	case "stream":
		f.args.Settings.ReadBodyByteCount = 1
	}
	f.config.configLog.Store(world.net.log)
	record := &SidecarRecord{writer: newRecordWriter(f.args)}
	binding, err := f.follower.reserveRecordPayload(f.enrollment, f.config, f.evs, record, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(binding.release)
	w.binding, w.notices = binding, record.ApprovalNotices()
	if w.notices.source == nil || w.notices.source.reader != binding.owner.reader || w.notices.source.logId != id ||
		w.notices != record.approvals.noticesPart() || f.follower.sidecar.records.record != nil {
		t.Fatal("notice source attached to another record")
	}
	record.Bind(w, nil)
	w.notices.Bind(func(logId Id) ApprovalNoticeVault {
		if logId != id {
			t.Fatal("notice factory reached another vault")
		}
		return &testNoticeProjectionVault{
			list: func() []*ApprovalNoticeFile {
				w.events = append(w.events, "list")
				return []*ApprovalNoticeFile{w.file}
			},
			put: func(path string, version uint64, content []byte) {
				w.events = append(w.events, "put")
				got, err := ApprovalNoticeDecode(content, DefaultApprovalNoticeSettings())
				if err != nil || path != w.file.Path || version != w.file.Version || got.GetEntrySeq() != 4 ||
					got.GetNotAfterMillis() != now+1000 || !bytes.Equal(got.GetRequesterSidecarId(), writer[:]) {
					t.Fatalf("wrong first request or CAS: %v", err)
				}
				w.file.Version, w.file.Content = version+1, bytes.Clone(content)
			},
		}
	})
	if result, err := w.notices.Check(t.Context(), id); result != nil || err != ErrEvsNoConfig || len(w.events) != 0 {
		t.Fatalf("early listing: %v, %v", w.events, err)
	}
	f.follower.moveTo(SidecarConfigFollowerStanding, "")
	if result, err := w.notices.Check(t.Context(), NewId()); result != nil || err != errRecordPayloadMode || len(w.events) != 0 {
		t.Fatalf("other vault listed: %v, %v", w.events, err)
	}
	if err := binding.sync(t.Context()); err != nil || len(binding.owner.rows) != 8 {
		t.Fatalf("initial enrolled snapshot: %v", err)
	}
	g := binding.owner
	g.headers.store = &testInlineStore{SidecarStore: g.headers.store, fault: errors.New("unneeded envelope")}
	g.rows[7].inner = &testDisplayBody{BlobSource: g.rows[7].inner, after: func(n int) (int, error) {
		t.Fatal("unrelated note opened")
		return n, nil
	}}
	w.events = nil
	return w
}

func TestRecordPayloadApprovalNotices(t *testing.T) {
	w := testEnrolledNotices(t, "")
	g := w.binding.owner
	id := g.logId
	for i, name := range []string{"decision", "cancel", "bad", "first", "later", "a", "b"} {
		g.rows[i].inner = &testDisplayBody{BlobSource: g.rows[i].inner, after: func(n int) (int, error) {
			w.events = append(w.events, name)
			return n, nil
		}}
	}
	order := []string{"bad", "first", "later", "a", "b", "decision", "cancel"}
	got, err := w.notices.Repair(t.Context())
	if err != nil || got.Written != 1 || got.Removed != 0 || got.Read != 1 ||
		!slices.Equal(w.events, slices.Concat([]string{"sync"}, order, []string{"list", "put"})) {
		t.Fatalf("repair: %v, %v, %v", got, err, w.events)
	}
	w.events = nil
	checked, err := w.binding.record.approvals.CheckNotices(t.Context(), id)
	if err != nil || !slices.Equal(checked.Backed, []Id{{3}}) || len(checked.Ignored) != 0 ||
		!slices.Equal(w.events, slices.Concat([]string{"list", "sync"}, order)) {
		t.Fatalf("check: %v, %v, %v", checked, err, w.events)
	}
	g.reader.noteErased(id, []Id{g.rows[3].entry.EntryId}, nil)
	w.events = nil
	for range 2 {
		got, err := w.notices.Check(t.Context(), id)
		if err != nil || !slices.Equal(got.Ignored, []string{w.file.Path}) {
			t.Fatalf("withdrawal: %v, %v", got, err)
		}
	}
	if len(w.notices.alarmed) != 1 || slices.Contains(w.events, "first") ||
		len(w.events) != 17 || w.events[8] != "alarm" {
		t.Fatalf("wrong alarm or erased access: %v", w.events)
	}
}

// An enrolled vault holds whatever its writers file too. A cancel of a
// member the request does not ask leaves it its pending notice, and the
// bytes it was judged by do not outlive the read.
func TestRecordPayloadNoticesTakeOnlyAnswersThatClose(t *testing.T) {
	for _, variant := range []string{"", testNoticesCancelOfAnother} {
		w := testEnrolledNotices(t, variant)
		requests, err := w.notices.requests(t.Context(), w.binding.owner.logId)
		a, b, c := requests[Id{1}], requests[Id{2}], requests[Id{3}]
		if err != nil || len(requests) != 3 || a == nil || b == nil || c == nil {
			t.Fatalf("%q: %d requests: %v", variant, len(requests), err)
		}
		if !a.decided || a.cancelled || b.decided || b.cancelled != (variant == "") || c.decided || c.cancelled {
			t.Errorf("%q: decided and cancelled: %t %t, %t %t, %t %t", variant, a.decided, a.cancelled, b.decided, b.cancelled, c.decided, c.cancelled)
		}
		for id, request := range requests {
			if request.stored != nil || request.closings != nil {
				t.Errorf("%q: request %s keeps the bytes it was judged by", variant, id)
			}
		}
	}
}

func TestRecordPayloadApprovalLimits(t *testing.T) {
	for _, limit := range []string{"rows", "bytes", "stream"} {
		func(t *testing.T) {
			t.Logf("case %v", limit)
			w := testEnrolledNotices(t, limit)
			g := w.binding.owner
			if limit == "stream" {
				if got, err := w.notices.requests(t.Context(), g.logId); err != nil || len(got) != 0 || g.rows[3].inline {
					t.Fatalf("streamed bodies selected: %v, %v", got, err)
				}
				return
			}
			g.rows[3].inner = &testDisplayBody{BlobSource: g.rows[3].inner, after: func(n int) (int, error) {
				t.Fatal("body opened before complete admission")
				return n, nil
			}}
			got, err := w.notices.Repair(t.Context())
			if !errors.Is(err, ErrBlobTooLarge) || got == nil || *got != (ApprovalNoticesRepaired{}) ||
				!slices.Equal(w.events, []string{"sync"}) || len(w.notices.alarmed) != 0 {
				t.Fatalf("partial result: %v, %v, %v", got, err, w.events)
			}
		}(t)
	}
}

// Expire deterministically from the last read, with no wall clock race.
type testNoticeDeadline struct {
	context.Context
}

func (self testNoticeDeadline) Err() error {
	if self.Context.Err() != nil {
		return context.DeadlineExceeded
	}
	return nil
}

func TestRecordPayloadApprovalFailure(t *testing.T) {
	w := testEnrolledNotices(t, "")
	g := w.binding.owner
	id := g.logId
	fault := errors.New("private/scratch/notice")
	last := &testDisplayBody{BlobSource: g.rows[1].inner}
	g.rows[1].inner = last
	last.after = func(n int) (int, error) {
		if !g.reader.stateLock.TryLock() {
			t.Fatal("read under reader lock")
		}
		g.reader.stateLock.Unlock()
		if !g.lock.TryLock() {
			t.Fatal("read under owner lock")
		}
		g.lock.Unlock()
		if err := g.sync(t.Context()); err != errRecordPayloadBusy {
			t.Fatalf("lease did not exclude refresh: %v", err)
		}
		return n, fault
	}
	got, err := w.notices.Repair(t.Context())
	if !errors.Is(err, fault) || strings.Contains(err.Error(), fault.Error()) ||
		got == nil || *got != (ApprovalNoticesRepaired{}) || !slices.Equal(w.events, []string{"sync"}) {
		t.Fatalf("failed repair: %v, %v, %v", got, err, w.events)
	}
	last.cleared(t)
	refuse := func(ctx context.Context, want error) error {
		t.Helper()
		w.events = nil
		got, err := w.notices.Check(ctx, id)
		if !errors.Is(err, want) || got != nil || !slices.Equal(w.events, []string{"list", "sync"}) || len(w.notices.alarmed) != 0 {
			t.Fatalf("failed scan returned a result or effect: %v, %v, %v", got, err, w.events)
		}
		last.cleared(t)
		return err
	}
	last.after = func(n int) (int, error) { return n - 1, io.EOF }
	refuse(t.Context(), io.ErrUnexpectedEOF)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	last.after = func(n int) (int, error) {
		cancel()
		return n, nil
	}
	refuse(ctx, context.Canceled)
	deadline, expire := context.WithCancel(t.Context())
	defer expire()
	last.after = func(n int) (int, error) {
		expire()
		g.reader.noteErased(id, []Id{g.rows[2].entry.EntryId}, nil)
		return n, nil
	}
	if err := refuse(testNoticeDeadline{Context: deadline}, context.DeadlineExceeded); !errors.Is(err, errRecordPayloadBusy) {
		t.Fatalf("lost simultaneous withdrawal: %v", err)
	}
	last.after = func(n int) (int, error) {
		g.reader.noteErased(id, []Id{g.rows[3].entry.EntryId}, nil)
		return n, nil
	}
	refuse(t.Context(), errRecordPayloadBusy)
	if g.rows[3].committed != nil {
		t.Fatal("lease did not release the withdrawn source")
	}
	last.after = func(n int) (int, error) {
		w.clock.hook = func() {
			w.clock.hook = nil
			if !g.lock.TryLock() {
				t.Fatal("final route callback under owner lock")
			}
			refs := g.refs
			g.lock.Unlock()
			if refs != 1 {
				t.Fatalf("lease across final route callback: %d", refs)
			}
			g.reader.setArchived(id, []Id{g.rows[4].entry.EntryId})
		}
		return n, io.EOF
	}
	refuse(t.Context(), errRecordPayloadBusy)
	last.after = func(n int) (int, error) {
		w.binding.follower.moveTo(SidecarConfigFollowerClosed, "")
		return n, nil
	}
	refuse(t.Context(), ErrEvsNoConfig)
	if g.reader != nil || w.binding.follower.sidecar.records.pinSession != nil {
		t.Fatal("detached owner retained the slot")
	}
}

func TestRecordPayloadApprovalDetachFailure(t *testing.T) {
	w := testEnrolledNotices(t, "")
	g := w.binding.owner
	fault := errors.New("private late failure")
	last := &testDisplayBody{BlobSource: g.rows[1].inner, after: func(n int) (int, error) {
		w.binding.follower.moveTo(SidecarConfigFollowerClosed, "")
		return n, fault
	}}
	g.rows[1].inner = last
	got, err := w.notices.Repair(t.Context())
	if !errors.Is(err, fault) || strings.Contains(err.Error(), fault.Error()) || got == nil || *got != (ApprovalNoticesRepaired{}) ||
		!slices.Equal(w.events, []string{"sync"}) || g.reader != nil || w.binding.follower.sidecar.records.pinSession != nil {
		t.Fatalf("lost scan error or left stale slot: %v, %v", err, w.events)
	}
	last.cleared(t)
}
