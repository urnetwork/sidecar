//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The one synthetic writer administers its own test vault at the fixture's
// one pin. Count the governing decision separately from stream verification.
type testPayloadArchiveAuth struct {
	*testRecordVaultAuth
	decisions int
	onPolicy  func()
}

func (self *testPayloadArchiveAuth) At(pin *bridge.AuthPin) (RecordAuthView, error) {
	if _, err := self.testRecordVaultAuth.At(pin); err != nil {
		return nil, err
	}
	return self, nil
}

func (self *testPayloadArchiveAuth) Admins(logId, writer Id) bool {
	self.decisions++
	if self.onPolicy != nil {
		self.onPolicy()
	}
	return logId == self.logId && writer == self.writerId
}

type testPayloadArchiveClock struct{ RealClock }

func (testPayloadArchiveClock) Now() time.Time {
	return time.UnixMilli(1762387200000).Add(48 * time.Hour)
}

// A single real reader sees only the next suffix. The first push holds
// a context, note, body-apart header and archiving policy. The next push
// completes the header and supersedes that policy.
type testPayloadArchiveStreams struct {
	*testPayloadUpdates
	more     []*RecordSealedEntry
	arm      func()
	erasures []uint64
}

func (self *testPayloadArchiveStreams) ReadStream(ctx context.Context, logId, writer Id, after uint64) ([]*RecordStreamVersion, error) {
	versions, err := self.testPayloadUpdates.ReadStream(ctx, logId, writer, after)
	if err != nil {
		return nil, err
	}
	push := versions[0]
	if after == 0 {
		for i, entry := range self.more {
			path, err := RecordStreamPath(uint64(i + 2))
			if err != nil {
				return nil, err
			}
			push.Entries = append(push.Entries, &RecordStreamEntry{
				Path: path, Entry: BlobOf(entry.EntryBytes(&push.SlotId, uint32(i+1))),
			})
		}
	} else {
		push.Entries[0].Path = "e/0/0/5"
		push.Bodies = []*RecordStreamBodyFile{{Path: "s/0/0/3", PaddedByteCount: 1024}}
	}
	return versions, nil
}

func (self *testPayloadArchiveStreams) ReadErasures(ctx context.Context, logId Id, after uint64) ([]*RecordStreamErasure, error) {
	self.erasures = append(self.erasures, after)
	if self.arm != nil {
		self.arm()
	}
	return self.testPayloadUpdates.ReadErasures(ctx, logId, after)
}

func testPayloadArchiveOwner(t *testing.T, limits recordPayloadArchiveLimits) (*recordPayloadGeneration, *testPayloadArchiveStreams, *testPayloadArchiveAuth) {
	t.Helper()
	world := newTestRecordBodyWorld()
	logId := world.auth.logId
	auth := &testPayloadArchiveAuth{testRecordVaultAuth: world.auth}
	streams := &testPayloadArchiveStreams{testPayloadUpdates: &testPayloadUpdates{world: world, version: 1}}
	env := testRecordSealEnv(t, world.writerId, world.key, nil)
	policy := func(archive bool) *RecordSealArgs {
		data, err := proto.Marshal(&protocol.RetentionPolicy{
			LogId: logId.Bytes(), Class: uint32(RecordClassCoordination), KeepDays: 1, Archive: archive,
		})
		if err != nil {
			t.Fatal(err)
		}
		signed, err := env.Sign(RecordEntryPurpose, bridge.SignedType_SIGNED_RETENTION_POLICY, data, nil)
		if err != nil {
			t.Fatal(err)
		}
		return &RecordSealArgs{
			LogId: logId, Kind: RecordKindRetention, Source: RecordSourceApprover,
			TimeMillis: 1762387200000, PolicyVersion: 7, Body: signed,
		}
	}
	first := testRecordNoteArgs(logId, "")
	first.Kind = RecordKindContext
	first.Body = &protocol.ContextBody{Stage: 2, Project: "withdraw", ContinuesRunId: bytes.Repeat([]byte{9}, 16)}
	apart := testRecordNoteArgs(logId, "")
	apart.Kind = RecordKindSessionEntry
	apart.Body = &protocol.SessionEntryBody{
		NodeId: bytes.Repeat([]byte{1}, 16), Type: 1, Item: []byte("{}"),
		ItemSha256: bytes.Repeat([]byte{2}, 32), ChainSha256: bytes.Repeat([]byte{3}, 32),
	}
	for i, args := range []*RecordSealArgs{first, testRecordNoteArgs(logId, "keep"), apart, policy(true), policy(false)} {
		entry, err := RecordSeal(env, args)
		if err != nil {
			t.Fatal(err)
		}
		slot := &streams.slots[0]
		switch i {
		case 0:
			streams.entries[0] = entry
		case 4:
			streams.entries[1] = entry
			slot = &streams.slots[1]
		default:
			streams.more = append(streams.more, entry)
		}
		if len(slot.Rows) == 0 {
			slot.SlotId = NewEvsSlotId()
		}
		slot.Rows = append(slot.Rows, entry.SlotRow(uint32(len(slot.Rows))))
	}
	args := &RecordReaderArgs{
		SidecarId: world.writerId, Store: evsTestDiskStore(t), Clock: testPayloadArchiveClock{},
		Streams: func() RecordStreams { return streams },
		Auth:    func() RecordAuthView { return auth },
	}
	owner, err := newRecordPayloadOwner(args, logId, &limits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := owner.close(); err != nil {
			t.Error(err)
		}
		testPayloadGone(t, args)
	})
	return owner, streams, auth
}

func testPayloadArchiveStates(t *testing.T, g *recordPayloadGeneration, want ...RecordEntryState) {
	t.Helper()
	var got []RecordEntryState
	err := g.walk(t.Context(), nil, 1<<20, func(value *recordPayloadValue) (bool, error) {
		got = append(got, value.State)
		if value.State.KeyGone() && (value.Body != nil || value.Salt != nil || value.BodyBlob != nil || value.CommittedBlob != nil) {
			t.Fatal("revoked row still has a body")
		}
		if value.Kind == RecordKindNote && len(value.Body) == 0 {
			t.Fatal("unrelated note lost its body")
		}
		return true, nil
	})
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("published states %v, want %v, error %v", got, want, err)
	}
}

func TestRecordPayloadArchiveRetry(t *testing.T) {
	// The aggregate allowance must cover both signed policies before
	// the read of the newer one's sealed source can fail.
	limits := recordPayloadArchiveLimits{rows: 2, bytes: 2 * 4096}
	g, streams, auth := testPayloadArchiveOwner(t, limits)
	log := g.reader.readLog(g.logId)
	auth.onPolicy = func() {
		if _, _, err := g.holdInputs(); err != errRecordPayloadBusy {
			t.Fatalf("lease during mark: %v", err)
		}
		if _, complete := g.reader.Streams(g.logId); !complete {
			t.Fatal("observer ran before completion")
		}
	}
	if err := g.sync(t.Context()); err != nil || auth.decisions != 1 {
		t.Fatalf("first mark: %v, decisions %d", err, auth.decisions)
	}
	testPayloadArchiveStates(t, g, RecordEntryLive, RecordEntryArchived, RecordEntryWithheld, RecordEntryLive)
	withdrawn := g.rows[0].committed
	if _, continues, err := g.holdInputs(); err != nil || len(continues) != 1 {
		t.Fatalf("missing original continuation: %v", err)
	}
	streams.version, streams.erase = 2, true
	fault := errors.New("policy scratch unavailable")
	var armed *testInlineStore
	streams.arm = func() {
		if armed == nil {
			if size := g.rows[3].inner.Size() + g.rows[4].inner.Size(); size > int64(limits.bytes) {
				t.Fatalf("two policies need %d bytes, fixture allows %d", size, limits.bytes)
			}
			blob := g.rows[4].committed
			armed = &testInlineStore{SidecarStore: blob.store, fault: fault}
			blob.store = armed
		}
	}
	for range 2 {
		if err := g.sync(t.Context()); !errors.Is(err, fault) || auth.decisions != 1 || log.complete {
			t.Fatalf("partial publication: %v, decisions %d, complete %t", err, auth.decisions, log.complete)
		}
		if !withdrawn.closed.Load() || g.rows[0].committed != nil || g.rows[2].entry.State != RecordEntryDeferred ||
			log.pins.streamVersions[streams.world.writerId] != 2 || len(g.rows) != 5 || len(g.moreHeaders) != 1 {
			t.Fatal("verified suffix or irrevocable withdrawal was lost")
		}
		if _, continues, err := g.holdInputs(); err != nil || len(continues) != 0 {
			t.Fatalf("revoked continuation visible: %v", err)
		}
		testPayloadArchiveStates(t, g, RecordEntryErased, RecordEntryArchived, RecordEntryWithheld, RecordEntryLive)
	}
	armed.fault = nil
	if err := g.sync(t.Context()); err != nil || auth.decisions != 3 || !log.complete || len(g.archive.before) != 0 {
		t.Fatalf("unchanged retry: %v, decisions %d", err, auth.decisions)
	}
	testPayloadArchiveStates(t, g, RecordEntryErased, RecordEntryLive, RecordEntryDeferred, RecordEntryLive, RecordEntryLive)
	if !slices.Equal(streams.after, []uint64{0, 1}) || !slices.Equal(streams.erasures, []uint64{0, 0, 1, 1}) {
		t.Fatalf("replayed history: streams %v, erasures %v", streams.after, streams.erasures)
	}
}

// Inject a result only after reading the complete sealed policy body.
type testPayloadArchiveBody struct {
	BlobSource
	after func(int) (int, error)
}

func (self *testPayloadArchiveBody) ReadAt(p []byte, off int64) (int, error) {
	n, err := self.BlobSource.ReadAt(p, off)
	if err != nil && err != io.EOF {
		return n, err
	}
	return self.after(n)
}

func TestRecordPayloadArchiveFirstPublication(t *testing.T) {
	g, streams, auth := testPayloadArchiveOwner(t, recordPayloadArchiveLimits{rows: 1, bytes: 4096})
	var body *testPayloadArchiveBody
	var after func(int) (int, error)
	streams.arm = func() {
		if body == nil {
			body = &testPayloadArchiveBody{BlobSource: g.rows[3].inner}
			g.rows[3].inner = body
		}
		body.after = after
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	fault := errors.New("late read error")
	for _, tc := range []struct {
		after func(int) (int, error)
		want  error
	}{
		{after: func(n int) (int, error) { return n - 1, nil }, want: io.ErrUnexpectedEOF},
		{after: func(n int) (int, error) { return n, fault }, want: fault},
		{after: func(n int) (int, error) {
			cancel()
			return n, nil
		}, want: context.Canceled},
	} {
		after = tc.after
		if err := g.sync(ctx); err != tc.want || auth.decisions != 0 || g.published {
			t.Fatalf("first preparation: %v, want %v, decisions %d", err, tc.want, auth.decisions)
		}
		if _, _, err := g.holdInputs(); err != errRecordPayloadBusy {
			t.Fatalf("observed unpublished reader: %v", err)
		}
	}
	after = func(n int) (int, error) { return n, io.EOF }
	if err := g.sync(t.Context()); err != nil || auth.decisions != 1 || !slices.Equal(streams.after, []uint64{0}) {
		t.Fatalf("first retry: %v, decisions %d, reads %v", err, auth.decisions, streams.after)
	}
	testPayloadArchiveStates(t, g, RecordEntryLive, RecordEntryArchived, RecordEntryWithheld, RecordEntryLive)
}

func TestRecordPayloadArchiveAdmission(t *testing.T) {
	for _, mode := range []string{"before", "after", "hook", "mirror"} {
		func(t *testing.T) {
			t.Logf("case %v", mode)
			g, streams, auth := testPayloadArchiveOwner(t, recordPayloadArchiveLimits{rows: 1, bytes: 4096})
			want, decisions := errRecordPayloadMode, 0
			switch mode {
			case "before":
				want = ErrBlobClosed
			case "after":
				want, decisions = nil, 1
				auth.onPolicy = func() {
					if err := g.close(); err != nil {
						t.Error(err)
					}
				}
			}
			streams.arm = func() {
				g.rows[3].inner = &testPayloadArchiveBody{
					BlobSource: g.rows[3].inner,
					after: func(n int) (int, error) {
						switch mode {
						case "before":
							if err := g.close(); err != nil {
								t.Error(err)
							}
						case "hook":
							g.reader.addSyncHook(func(context.Context, Id) { t.Fatal("legacy hook ran") })
						case "mirror":
							g.reader.SetFetchEveryBody(func(Id) bool {
								t.Fatal("mirror ran")
								return true
							})
						}
						return n, nil
					},
				}
			}
			if err := g.sync(t.Context()); err != want || auth.decisions != decisions {
				t.Fatalf("publication: %v, want %v, decisions %d", err, want, auth.decisions)
			}
			if _, _, err := g.holdInputs(); err != ErrBlobClosed {
				t.Fatalf("retired owner admitted a lease: %v", err)
			}
			if err := g.wait(t.Context()); err != nil {
				t.Fatal(err)
			}
		}(t)
	}
}

func TestRecordPayloadArchiveLimits(t *testing.T) {
	for _, limits := range []recordPayloadArchiveLimits{{rows: 0, bytes: 4096}, {rows: 1, bytes: 1}} {
		g, streams, auth := testPayloadArchiveOwner(t, limits)
		for range 2 {
			if err := g.sync(t.Context()); err != ErrBlobTooLarge || g.published || auth.decisions != 0 {
				t.Fatalf("bypassed archive bounds %v: %v", limits, err)
			}
		}
		if !slices.Equal(streams.after, []uint64{0}) {
			t.Fatalf("bounded retry replayed stream: %v", streams.after)
		}
	}
}
