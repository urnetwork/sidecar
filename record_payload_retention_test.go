//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// Reuse the sealed archive fixture's streams and store. Release its
// unstarted owner before constructing the record's only reader.
func testPayloadRetention(t *testing.T) (*recordPayloadGeneration, *RecordRetention, *testPayloadArchiveStreams, *testPayloadArchiveAuth) {
	t.Helper()
	limits := recordPayloadArchiveLimits{rows: 2, bytes: 2 * 4096}
	unused, streams, auth := testPayloadArchiveOwner(t, limits)
	store := unused.reader.store
	if err := unused.close(); err != nil {
		t.Fatal(err)
	}
	settings := defaultSidecarRecordSettings()
	settings.ExpiryDelay = time.Minute
	writer := newRecordWriter(&SidecarRecordArgs{
		SidecarId: streams.world.writerId, Store: store, Streams: streams,
		Auth: func() RecordAuthView { return auth }, Clock: testPayloadArchiveClock{}, Settings: settings,
		Random: bytes.NewReader(binary.BigEndian.AppendUint64(nil, uint64(time.Second))),
	})
	record := &SidecarRecord{writer: writer}
	g, err := newRecordPayloadRetention(record, unused.logId, limits, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := g.close(); err != nil {
			t.Error(err)
		}
	})
	retention := record.Retention()
	if retention != g.archive.retention || record.reader != g.reader || len(record.tendHooks) != 1 || len(g.reader.syncHooks) != 0 {
		t.Fatal("another reader, timer or legacy observer was installed")
	}
	return g, retention, streams, auth
}

// Exercise the caller's serialized refresh while retaining the exact error.
func testPayloadTickLog(t *testing.T, retention *RecordRetention, logId Id) error {
	t.Helper()
	retention.passLock.Lock()
	defer retention.passLock.Unlock()
	return retention.tickLog(t.Context(), logId)
}

// Failed preparation cannot start the delay. The unchanged retry must
// complete and run the live archive slot before Tick installs a due time.
func TestRecordPayloadRetentionTick(t *testing.T) {
	g, retention, streams, auth := testPayloadRetention(t)
	record, id := retention.record, g.logId
	log := g.reader.readLog(id)
	fault := errors.New("private scratch path")
	var broken *testInlineStore
	streams.arm = func() {
		blob := g.rows[3].committed
		broken = &testInlineStore{SidecarStore: blob.store, fault: fault}
		blob.store = broken
	}
	if err := testPayloadTickLog(t, retention, id); !errors.Is(err, fault) || strings.Contains(err.Error(), fault.Error()) {
		t.Fatalf("lost or exposed a scratch failure: %v", err)
	}
	if !g.archive.pending || g.published || log.complete || len(retention.logDueTimes) != 0 || auth.decisions != 0 {
		t.Fatal("prepared only part of the first archive but started the delay")
	}
	broken.fault = nil
	// Bind after the stream read. The policy must use the current
	// writer authority at the slot, with completion already visible.
	live := &testPayloadArchiveAuth{testRecordVaultAuth: auth.testRecordVaultAuth}
	live.onPolicy = func() {
		if !log.complete || !g.published || len(retention.logDueTimes) != 0 {
			t.Fatal("policy ran outside the completion and delay boundary")
		}
		if err := g.acquire(); err != errRecordPayloadBusy {
			t.Fatalf("lease during archive marking: %v", err)
		}
	}
	streams.arm = func() { record.Bind(nil, func() RecordAuthView { return live }) }
	record.tendHooks[0](t.Context())
	live.onPolicy = nil
	want := record.writer.clock.Now().UTC().Add(time.Second)
	if !retention.logDueTimes[id].Equal(want) || live.decisions != 1 || g.archive.pending || !g.complete {
		t.Fatalf("retry due %v, decisions %d", retention.logDueTimes, live.decisions)
	}
	testPayloadArchiveStates(t, g, RecordEntryLive, RecordEntryArchived, RecordEntryWithheld, RecordEntryLive)
	retention.Tick(t.Context())
	if !slices.Equal(streams.after, []uint64{0}) || !slices.Equal(streams.erasures, []uint64{0, 0}) {
		t.Fatalf("a retry or waiting tick replayed its input: %v, %v", streams.after, streams.erasures)
	}
	// A due pass must still stop at its ordinary Sync. A hold or erase
	// cannot run on a private reader with no general payload access.
	retention.SetHold(func(context.Context) (func(*RecordReadEntry) bool, error) {
		t.Fatal("private refresh admitted expiry")
		return nil, nil
	})
	retention.logDueTimes[id] = record.writer.clock.Now()
	if err := testPayloadTickLog(t, retention, id); err != errRecordPayloadMode {
		t.Fatalf("expiry crossed the initial refresh boundary: %v", err)
	}
	if mark, err := retention.readMark(id); err != nil || mark.PassDay != "" || mark.BaseMillis != 0 {
		t.Fatalf("a refused pass wrote its mark: %+v, %v", mark, err)
	}
}

// The observer shares live settings, the writer binding and the alarm
// history with subsequent policy reads. The team floor is synthetic.
type testPayloadRetentionTeam struct{ *testPayloadArchiveAuth }

// Classify this one synthetic log as the team record.
func (self testPayloadRetentionTeam) Logs() *RecordLogIds {
	return &RecordLogIds{Team: true, TeamRecordId: &self.logId}
}

// The private slot must use the same settings and once-only floor alarms.
func TestRecordPayloadRetentionObserver(t *testing.T) {
	g, retention, streams, auth := testPayloadRetention(t)
	retention.settings.Day = 72 * time.Hour
	if err := g.sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	testPayloadArchiveStates(t, g, RecordEntryLive, RecordEntryLive, RecordEntryWithheld, RecordEntryLive)
	retention.settings.Day = 24 * time.Hour
	if err := g.sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	testPayloadArchiveStates(t, g, RecordEntryLive, RecordEntryArchived, RecordEntryWithheld, RecordEntryLive)
	alarms := 0
	g.reader.alarm = func(*RecordAlarm) { alarms++ }
	retention.record.Bind(nil, func() RecordAuthView { return testPayloadRetentionTeam{testPayloadArchiveAuth: auth} })
	if err := g.sync(t.Context()); err != nil || alarms != 1 || !retention.alarmedEntryIds[streams.more[2].EntryId] {
		t.Fatalf("observer lost the shared alarm history: %d, %v", alarms, err)
	}
	if _, err := retention.ReadPolicies(t.Context(), g.logId); err != nil || alarms != 1 {
		t.Fatalf("second policy read repeated a floor alarm: %d, %v", alarms, err)
	}
}

// The private assembly cannot displace an enrolled reader or attach
// twice. A wrong log and a stopped owner cannot fall back to raw Sync.
func TestRecordPayloadRetentionAdmission(t *testing.T) {
	g, retention, _, _ := testPayloadRetention(t)
	record := retention.record
	if _, err := newRecordPayloadRetention(record, g.logId, recordPayloadArchiveLimits{}, nil); err != errRecordPayloadMode ||
		record.reader != g.reader || len(record.tendHooks) != 1 {
		t.Fatalf("a second assembly changed the record: %v", err)
	}
	if err := testPayloadTickLog(t, retention, NewId()); err != errRecordPayloadMode || len(g.reader.logs) != 1 {
		t.Fatalf("cross-log dispatch: %v", err)
	}
	if err := g.close(); err != nil {
		t.Fatal(err)
	}
	if err := testPayloadTickLog(t, retention, g.logId); !errors.Is(err, ErrBlobClosed) || len(retention.logDueTimes) != 0 {
		t.Fatalf("retired owner scheduled work: %v", err)
	}
	host, reader, pins := testPinSession(t, g.logId)
	t.Cleanup(host.Close)
	enrolled, err := host.Record()
	if err != nil {
		t.Fatal(err)
	}
	// Enrollment already owns a history wake and a review pass. Rejected
	// private admission must leave these and the log monitor untouched.
	testRecordAssembly(t, enrolled, reader, true)
	if _, err := newRecordPayloadRetention(enrolled, g.logId, recordPayloadArchiveLimits{}, nil); err != errRecordPayloadMode ||
		enrolled.reader != reader || reader.pinSession != pins || enrolled.retention != nil {
		t.Fatalf("changed a public reader: %v", err)
	}
	testRecordAssembly(t, enrolled, reader, true)
	syncHookCount, tendHookCount := len(reader.syncHooks), len(enrolled.tendHooks)
	legacy := enrolled.Retention()
	if legacy.start != nil || legacy.record != enrolled || enrolled.Retention() != legacy ||
		len(reader.syncHooks) != syncHookCount+1 || len(enrolled.tendHooks) != tendHookCount+1 {
		t.Fatal("legacy retention must add one archive observer and one expiry pass exactly once")
	}
}

// The delay source may initiate owner retirement on the timer goroutine.
type testRetentionDelaySource func()

func (read testRetentionDelaySource) Read(p []byte) (int, error) {
	read()
	clear(p)
	return len(p), nil
}

// A close in the observer follows archive commitment. A close in the
// random draw follows marking. Neither may publish a new due time.
func TestRecordPayloadRetentionClose(t *testing.T) {
	for _, phase := range []string{"observer", "draw"} {
		func(t *testing.T) {
			t.Logf("case %v", phase)
			g, retention, _, auth := testPayloadRetention(t)
			log := g.reader.readLog(g.logId)
			observed, drawn := false, false
			stop := func() {
				if !g.lock.TryLock() {
					t.Fatal("owner lock held at close")
				}
				g.lock.Unlock()
				if !retention.stateLock.TryLock() {
					t.Fatal("retention state lock held at close")
				}
				retention.stateLock.Unlock()
				if err := g.close(); err != nil {
					t.Fatal(err)
				}
			}
			auth.onPolicy = func() {
				observed = true
				if !g.published || !log.complete {
					t.Fatal("callback preceded archive commitment")
				}
				if phase == "observer" {
					stop()
				}
			}
			retention.record.writer.random = testRetentionDelaySource(func() {
				drawn = true
				if phase != "draw" || !observed || log.ordered[1].State != RecordEntryArchived {
					t.Fatal("draw before marking or after retirement")
				}
				stop()
			})
			if err := testPayloadTickLog(t, retention, g.logId); err != ErrBlobClosed {
				t.Fatalf("retirement during %s: %v", phase, err)
			}
			if err := g.wait(t.Context()); err != nil {
				t.Fatal(err)
			}
			if !observed || drawn != (phase == "draw") || !log.complete || log.ordered[1].State != RecordEntryArchived ||
				len(retention.logDueTimes) != 0 {
				t.Fatalf("invalid archive or schedule after %s", phase)
			}
			if mark, err := retention.readMark(g.logId); err != nil || mark.PassDay != "" || mark.BaseMillis != 0 {
				t.Fatalf("retirement wrote a pass mark: %+v, %v", mark, err)
			}
		}(t)
	}
}

// Exercise private calls before any authorized callback, pass lock
// or reader operation. A timer can already hold the pass lock while
// invoking an observer, so the guards must precede that lock.
func TestRecordPayloadRetentionScope(t *testing.T) {
	g, retention, _, auth := testPayloadRetention(t)
	other := NewId()
	auth.onPolicy = func() {
		t.Fatal("private update reached an authority callback")
	}
	for _, id := range []Id{g.logId, other} {
		if pass, err := retention.Expire(t.Context(), &RecordRetentionExpireArgs{LogId: id}); pass != nil || err != errRecordPayloadMode {
			t.Fatalf("private expiry: %+v, %v", pass, err)
		}
		if count, err := retention.Base(t.Context(), id); count != 0 || err != errRecordPayloadMode {
			t.Fatalf("private BASE: %d, %v", count, err)
		}
		args := &RecordRetentionSetArgs{LogId: id, Class: RecordClassCoordination, KeepDays: 7}
		if ref, err := retention.Set(t.Context(), args); ref != nil || err != errRecordPayloadMode {
			t.Fatalf("private update: %+v, %v", ref, err)
		}
	}
	auth.onPolicy = nil
	args := &RecordRetentionSetArgs{LogId: other, Class: RecordClassCoordination}
	if policy, shorter, err := retention.Plan(t.Context(), args); policy != nil || shorter || err != errRecordPayloadMode {
		t.Fatalf("cross-log plan: %+v, %t, %v", policy, shorter, err)
	}
	if policies, err := retention.ReadPolicies(t.Context(), other); policies != nil || err != errRecordPayloadMode {
		t.Fatalf("cross-log policies: %+v, %v", policies, err)
	}
	if err := testPayloadTickLog(t, retention, g.logId); err != nil {
		t.Fatal(err)
	}
	if _, err := retention.ReadPolicies(t.Context(), g.logId); err != nil || len(g.reader.logs) != 1 || len(retention.logDueTimes) != 1 {
		t.Fatalf("private read lost its scope: %v", err)
	}
}
