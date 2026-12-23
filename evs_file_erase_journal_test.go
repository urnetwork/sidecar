//go:build !sidecar_http && !ios_extension

// A file erasure this device has not finished (§11.12's file and reconcile rows; STORE-4; evs_file_erase_journal.go),
// against the stand-in evs at format 2: carried on by the loop a running generation's evs component starts, listed with
// its next try until then, and held once this device may erase there no more. Its cuts on evs's engine are
// sidecartest/evs_file_erase_test.go's.

package sidecar

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"
)

// An erasure whose DROP was not sent is carried on by the client's loop, and by none once this device may erase there no
// more, rights given back included.
func TestEvsFileEraseIsCarriedOnByTheLoopAndHeldWithoutRights(t *testing.T) {
	writer, _, capture := newEvsTestFileEraser(t)
	client := writer.test.client
	after := evsTestAfterPushOf(writer)
	cut := func(path string) {
		t.Helper()
		if _, err := writer.write(t, path, []byte("one")); err != nil {
			t.Fatal(err)
		}
		if _, err := evsTestEraseFile(t, writer, path, func() { after.set(nil, evsTestIsDryRun) }); !errors.Is(err, ErrEvsFileEraseUnfinished) {
			t.Fatalf("an erasure whose dry run is not sent: %v", err)
		}
		after.set(nil, nil)
	}
	records := func() []*evsFileEraseRecord {
		t.Helper()
		records, err := client.fileEraseJournal().records()
		if err != nil {
			t.Fatal(err)
		}
		return records
	}

	cut("refused.txt")
	repo := writer.world.config.repo
	admins := repo.Admins
	repo.Admins = nil
	client.fileEraseJournal().due(t)
	if next, err := client.ResumeFileErasures(context.Background()); err != nil || !next.IsZero() || !records()[0].held {
		t.Fatalf("with no rights: due %s, %v", next, err)
	}
	repo.Admins = admins
	if next, err := client.ResumeFileErasures(context.Background()); err != nil || !next.IsZero() || len(capture.drops(t)) != 0 {
		t.Fatalf("with its rights back: due %s, %v, %d drops", next, err, len(capture.drops(t)))
	}

	cut("carried.txt")
	client.fileEraseJournal().due(t)
	// as a generation of the running daemon or app attaches the client, its other loops' waits never ending
	client.clock = &evsSubscribeLoopClock{evsTestClock: writer.test.clock, armed: make(chan time.Duration, 64), fire: make(chan time.Time)}
	ctx, cancel := context.WithCancel(context.Background())
	queue := newSidecarComponentQueue(ctx, 4, 1024*1024, &sidecarQueueCounters{}, NewNoopLogger())
	defer func() {
		cancel()
		queue.closeAndWait()
	}()
	if err := NewEvsComponent(client).Attach(&SidecarEnv{Ctx: ctx, queue: queue}); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(30 * time.Second)
	for len(records()) != 1 {
		select {
		case <-deadline:
			t.Fatalf("the loop left %d records", len(records()))
		default:
			runtime.Gosched()
		}
	}
	if dropped := capture.drops(t); len(dropped) != 1 {
		t.Fatalf("the loop sent %d drops", len(dropped))
	}
	// while it runs, what is left to it says when it goes on
	cut("later.txt")
	erasures, err := client.fileEraseJournal().listed(writer.world.repoId, writer.world.signer.sidecarId, nil)
	if err != nil || len(erasures) != 2 {
		t.Fatalf("the erasures not finished %v: %v", erasures, err)
	}
	for _, erasure := range erasures {
		if want := map[string]string{"refused.txt": SidecarErasureStalled, "later.txt": SidecarErasureWaiting}[erasure.Path]; erasure.State != want || erasure.NextTry.IsZero() != (want == SidecarErasureStalled) {
			t.Fatalf("the erasure of %s is %+v", erasure.Path, erasure)
		}
	}
	// the store's file names say nothing of the path or of the erasure's id, which is drawn from it
	entries, err := client.args.Store.List(evsFileEraseDirectory)
	if err != nil || len(entries) != 2 {
		t.Fatalf("the records' files %v: %v", entries, err)
	}
	for _, record := range records() {
		for _, entry := range entries {
			if strings.Contains(entry.Name, record.erasureId().String()) {
				t.Fatalf("a record's file is named by its erasure: %s", entry.Name)
			}
		}
	}
}

// Makes every record due now, as their waits' ends do.
func (self *evsFileEraseJournal) due(t *testing.T) {
	t.Helper()
	records, err := self.records()
	if err != nil {
		t.Fatal(err)
	}
	for _, record := range records {
		record.nextTry = self.clock.Now()
		if err := self.write(record); err != nil {
			t.Fatal(err)
		}
	}
}
