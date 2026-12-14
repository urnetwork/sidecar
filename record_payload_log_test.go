//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A binding can enter another log before its current read returns. Keep
// that ordinary log's payloads and durable pins out of the private update.
func TestRecordPayloadLogIsolation(t *testing.T) {
	args, staged := testPayloadChanges(t)
	world := newTestRecordBodyWorld()
	other := Id{17}
	world.auth.logId = other
	ordinary := &testPayloadUpdates{world: world, version: 1}
	env := testRecordSealEnv(t, world.writerId, world.key, slices.Concat(testRecordSealedFixture().randoms...))
	note, err := RecordSeal(env, testRecordNoteArgs(other, "ordinary"))
	if err != nil {
		t.Fatal(err)
	}
	ordinary.entries[0] = note
	ordinary.slots[0] = RecordSlot{SlotId: NewEvsSlotId(), Rows: []*RecordSlotRow{note.SlotRow(0)}}
	// The two local worlds are bound one at a time on this goroutine.
	current := staged
	args.Auth = func() RecordAuthView { return current.world.auth }
	args.Streams = func() RecordStreams { return current }
	owner, err := newRecordPayloadGeneration(t.Context(), args, staged.world.auth.logId)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { owner.close() })
	reader := owner.reader
	private, public := reader.readLog(owner.logId), reader.readLog(other)
	if err := reader.syncLog(t.Context(), other, &recordPayloadSink{log: public}); err != errRecordPayloadMode {
		t.Fatalf("ordinary reader adopted a sink: %v", err)
	}
	if err := reader.syncLog(t.Context(), owner.logId, &recordPayloadSink{log: public}); err != errRecordPayloadMode {
		t.Fatalf("admitted another log's sink: %v", err)
	}
	staged.version = 2
	staged.onErasures = func() error {
		sink := private.payloads
		if sink == nil || sink.log != private || public.payloads != nil {
			t.Fatal("missing or shared sink")
		}
		// Both calls must refuse before attempting to take the same lock.
		if err := reader.Sync(t.Context(), owner.logId); err != errRecordPayloadMode {
			t.Fatalf("ordinary sync entered a reserved log: %v", err)
		}
		if _, err := reader.FetchBodies(t.Context(), owner.logId, nil); err != errRecordPayloadMode {
			t.Fatalf("ordinary fetch entered a reserved log: %v", err)
		}
		current = ordinary
		defer func() { current = staged }()
		if err := reader.Sync(t.Context(), other); err != nil {
			return err
		}
		if private.payloads != sink || public.payloads != nil {
			t.Fatal("nested sync changed the reservation")
		}
		return nil
	}
	if err := owner.sync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if private.payloads != nil || public.payloads != nil || !slices.Equal(staged.after, []uint64{0, 1}) ||
		!slices.Equal(ordinary.after, []uint64{0}) || len(owner.rows) != 2 || !owner.complete {
		t.Fatal("incorrect admission lifetime, version cursor or row count")
	}
	seen := 0
	err = owner.walk(t.Context(), nil, 1<<20, func(value *recordPayloadValue) (bool, error) {
		if !bytes.Equal(value.SignedBytes, staged.entries[seen].Signed) || len(value.Body) == 0 {
			t.Fatal("lost a staged payload")
		}
		seen++
		return true, nil
	})
	if err != nil || seen != 2 {
		t.Fatalf("staged read returned %d rows: %v", seen, err)
	}
	pins, err := readRecordPins(reader.chain, other)
	if err != nil || pins.streamVersions[world.writerId] != 1 || pins.writerHeads[world.writerId].Leaf != note.Leaf {
		t.Fatalf("missing ordinary durable pins: %v", err)
	}
	if files, err := args.Store.List(recordPinName(owner.logId)); err != nil || len(files) != 0 {
		t.Fatalf("private pins escaped to disk: %v", err)
	}
	if err := owner.close(); err != nil {
		t.Fatal(err)
	}
	if err := owner.wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	testPayloadGone(t, args)
	// First public lookup after the other log's scratch is gone.
	entry, ok := reader.Entry(other, note.EntryId)
	body := &protocol.CoordinationBody{}
	if !ok || !bytes.Equal(entry.SignedBytes, note.Signed) || entry.BodyBlob != nil ||
		proto.Unmarshal(entry.Body, body) != nil || body.GetText() != "ordinary" {
		t.Fatal("ordinary payload lost after private retirement")
	}
}

// The admitted sink must never survive a failed or unwinding Sync.
func TestRecordPayloadLogUnwind(t *testing.T) {
	for _, panics := range []bool{false, true} {
		args, staged := testPayloadChanges(t)
		owner, err := newRecordPayloadGeneration(t.Context(), args, staged.world.auth.logId)
		if err != nil {
			t.Fatal(err)
		}
		log := owner.reader.readLog(owner.logId)
		ctx, cancel := context.WithCancel(t.Context())
		signal := errors.New("staging interrupted")
		staged.version = 2
		staged.onErasures = func() error {
			cancel()
			if panics {
				panic(signal)
			}
			return nil
		}
		func() {
			defer cancel()
			if panics {
				defer func() {
					if recover() != signal {
						t.Fatal("lost callback panic")
					}
				}()
			}
			if err := owner.sync(ctx); err != context.Canceled {
				t.Fatalf("interrupted refresh: %v", err)
			}
		}()
		if !log.syncLock.TryLock() {
			t.Fatal("sync lock survived interruption")
		}
		sink := log.payloads
		log.syncLock.Unlock()
		if sink != nil || owner.reader != nil {
			t.Fatal("retired update kept its reader or sink")
		}
		if err := owner.wait(t.Context()); err != nil {
			t.Fatal(err)
		}
		testPayloadGone(t, args)
	}
}

// A late mirror could otherwise fetch outside the staged sink after seal.
// Likewise, existing hooks can take ordinary aliases to the staged rows.
func TestRecordPayloadLogLateHooks(t *testing.T) {
	for _, mirror := range []bool{false, true} {
		args, staged := testPayloadChanges(t)
		owner, err := newRecordPayloadGeneration(t.Context(), args, staged.world.auth.logId)
		if err != nil {
			t.Fatal(err)
		}
		reader := owner.reader
		log := reader.readLog(owner.logId)
		called := false
		staged.onErasures = func() error {
			if mirror {
				reader.SetFetchEveryBody(func(Id) bool {
					called = true
					return true
				})
			} else {
				reader.addSyncHook(func(context.Context, Id) { called = true })
			}
			return nil
		}
		if err := owner.sync(t.Context()); err != errRecordPayloadMode || called || owner.reader != nil || log.complete || log.payloads != nil {
			t.Fatalf("mirror %t, callback %t, refresh error %v", mirror, called, err)
		}
		if err := owner.wait(t.Context()); err != nil {
			t.Fatal(err)
		}
		testPayloadGone(t, args)
	}
}
