//go:build !sidecar_http && !ios_extension

// A file erasure this device has not finished (§11.12's file and reconcile rows; STORE-4; evs_file_erase_journal.go),
// against the stand-in evs at format 2: carried on by the loop a running generation's evs component starts, listed with
// its next try until then, and held once this device may erase there no more. Its cuts on evs's engine are
// sidecartest/evs_file_erase_test.go's.

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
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
	erasures, err := client.fileEraseJournal().listed(writer.world.repoId, writer.world.signer.sidecarId, nil, true, nil)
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

// A held erasure whose DROP was never sent ends once another device's erasure of the path dropped its versions with the
// file written since, though the path is written once more by then.
func TestEvsFileEraseHeldEndsOnceItsVersionsAreDropped(t *testing.T) {
	writer, _, capture := newEvsTestFileEraser(t)
	client, path := writer.test.client, "secret.txt"
	journal := client.fileEraseJournal()
	after := evsTestAfterPushOf(writer)
	write := func(content string) {
		t.Helper()
		if _, err := writer.write(t, path, []byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	// the one record there is after a pass over them all, nil for none
	pass := func() *evsFileEraseRecord {
		t.Helper()
		journal.due(t)
		if next, err := client.ResumeFileErasures(context.Background()); err != nil || !next.IsZero() {
			t.Fatalf("due %s, %v", next, err)
		}
		records, err := journal.records()
		if err != nil || 1 < len(records) {
			t.Fatalf("%d records: %v", len(records), err)
		}
		if len(records) == 0 {
			return nil
		}
		return records[0]
	}
	write("one")
	if _, err := evsTestEraseFile(t, writer, path, func() { after.set(nil, evsTestIsDryRun) }); !errors.Is(err, ErrEvsFileEraseUnfinished) {
		t.Fatalf("an erasure whose dry run is not sent: %v", err)
	}
	after.set(nil, nil)
	write("two")
	held := pass()
	if held == nil || !held.held {
		t.Fatalf("a file written since: %+v", held)
	}

	// the other device knows nothing of this one's record
	journal.forget(held)
	if _, err := evsTestEraseFile(t, writer, path, func() {}); err != nil || len(capture.drops(t)) != 1 {
		t.Fatalf("the other device's erasure: %v, %d drops", err, len(capture.drops(t)))
	}
	if err := journal.write(held); err != nil {
		t.Fatal(err)
	}
	evsTestServeDropped(t, writer, path, capture.drops(t)[0])
	write("three")
	if left := pass(); left != nil {
		t.Fatalf("after the other device's erasure: %+v", left)
	}
	if dropped := capture.drops(t); len(dropped) != 1 {
		t.Fatalf("%d drops", len(dropped))
	}
}

// A held erasure is judged again while its client runs, though nothing else is due and nothing wakes the loop: another
// device's erasure took its versions.
func TestEvsFileEraseHeldIsJudgedAgainByTheLoop(t *testing.T) {
	writer, _, capture := newEvsTestFileEraser(t)
	client, path := writer.test.client, "secret.txt"
	journal := client.fileEraseJournal()
	after := evsTestAfterPushOf(writer)
	if _, err := writer.write(t, path, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if _, err := evsTestEraseFile(t, writer, path, func() { after.set(nil, evsTestIsDryRun) }); !errors.Is(err, ErrEvsFileEraseUnfinished) {
		t.Fatalf("an erasure whose dry run is not sent: %v", err)
	}
	after.set(nil, nil)
	records, err := journal.records()
	if err != nil || len(records) != 1 {
		t.Fatalf("%d records: %v", len(records), err)
	}
	// the other device knows nothing of this one's record
	journal.forget(records[0])
	if _, err := evsTestEraseFile(t, writer, path, func() {}); err != nil || len(capture.drops(t)) != 1 {
		t.Fatalf("the other device's erasure: %v, %d drops", err, len(capture.drops(t)))
	}
	journal.hold(records[0])
	// the erasure cut off above asked a running loop for a pass, which would come beside the first
	select {
	case <-journal.wake:
	default:
	}

	clock := &evsSubscribeLoopClock{evsTestClock: writer.test.clock, armed: make(chan time.Duration, 64), fire: make(chan time.Time)}
	client.clock = clock
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		client.runFileErasures(ctx)
	}()
	defer func() {
		cancel()
		<-stopped
	}()
	// evs has not dropped the versions yet
	select {
	case wait := <-clock.armed:
		if wait != client.settings.FileEraseRetryMaxWait {
			t.Fatalf("a held erasure is judged again after %s", wait)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("a held erasure is not judged again")
	}
	evsTestServeDropped(t, writer, path, capture.drops(t)[0])
	deadline := time.After(30 * time.Second)
	select {
	case clock.fire <- clock.Now():
	case <-deadline:
		t.Fatal("the loop does not wait for the held record's next judging")
	}
	for judged := false; ; {
		left, err := journal.records()
		if err != nil {
			t.Fatal(err)
		}
		if len(left) == 0 {
			return
		}
		if judged {
			t.Fatalf("judged again, the record stays: %+v", left[0])
		}
		select {
		case <-clock.armed:
			// the pass is over: what it left is read once more
			judged = true
		case <-deadline:
			t.Fatal("the loop did not judge the record again")
		default:
			runtime.Gosched()
		}
	}
}

// A held erasure whose path could not be read is judged again after the retry interval, also where the store is about to
// change or its answer is junk, but where this device may read the repo no more, by evs's word or its own state's, only at
// the next pass: asked every ten minutes, that answer would come back for good.
func TestEvsFileEraseHeldWithNoAccessWaitsForTheNextPass(t *testing.T) {
	writer, _, _ := newEvsTestFileEraser(t)
	client, path := writer.test.client, "secret.txt"
	journal := client.fileEraseJournal()
	after := evsTestAfterPushOf(writer)
	if _, err := writer.write(t, path, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if _, err := evsTestEraseFile(t, writer, path, func() { after.set(nil, evsTestIsDryRun) }); !errors.Is(err, ErrEvsFileEraseUnfinished) {
		t.Fatalf("an erasure whose dry run is not sent: %v", err)
	}
	after.set(nil, nil)
	records, err := journal.records()
	if err != nil || len(records) != 1 {
		t.Fatalf("%d records: %v", len(records), err)
	}
	journal.hold(records[0])

	served, repo := after.handler, writer.world.config.repo
	refused := false
	for _, c := range []struct {
		name   string
		status int
		code   protocol.EvsRefusalCode
		repo   *protocol.AclRepo
		again  bool
	}{
		{name: "evs is away", status: http.StatusServiceUnavailable, code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE, repo: repo, again: true},
		{name: "the repo moved", status: http.StatusConflict, code: protocol.EvsRefusalCode_EVS_REFUSAL_MOVED, repo: repo, again: true},
		{name: "the repo is still arriving", status: http.StatusConflict, code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING, repo: repo, again: true},
		{name: "an answer of junk", status: http.StatusOK, repo: repo, again: true},
		{name: "evs refuses the read", status: http.StatusForbidden, code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE, repo: repo},
		{name: "the repo was deleted", status: http.StatusConflict, code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED, repo: repo},
		{name: "the state holds the repo no more"},
	} {
		if after.handler = served; c.status != 0 {
			after.handler = http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
				refused = true
				if c.status == http.StatusOK {
					response.Write([]byte("no frames at all"))
					return
				}
				evsTestRefuse(response, &evsTestRefusal{status: c.status, reply: &protocol.EvsRefusalReply{Code: c.code}})
			})
		}
		writer.world.config.repo = c.repo
		next, held, err := client.resumeFileErasures(context.Background())
		if err != nil || !held || next.IsZero() == c.again || refused != (c.status != 0) {
			t.Errorf("Case %s: due %s, held %t, asked %t, %v", c.name, next, held, refused, err)
		}
		refused = false
	}
}

// An erasure taken up is measured by the versions it took, the greatest of them: a longer file written at the path since
// is none, and its search documents may be more than one erasure takes. Where evs shows no whole history below the erased
// version nothing is taken up, so that no erasure reads complete with a document of a hidden version left.
func TestEvsFileEraseIsTakenUpAtTheSizeItErased(t *testing.T) {
	writer, _, _ := newEvsTestFileEraser(t)
	journal, path := writer.test.client.fileEraseJournal(), "secret.txt"
	for _, size := range []int{2000, 1000, 64 * 1024} {
		if _, err := writer.write(t, path, evsTestContent("secret", size)); err != nil {
			t.Fatal(err)
		}
	}
	takeUp := func() []*evsFileEraseRecord {
		t.Helper()
		note := &evsFileEraseNote{refId: writer.world.refId, version: 2, removalVersion: 3, path: path}
		if err := writer.repo.fileEraseTakeUp(context.Background(), []*evsFileEraseNote{note}); err != nil {
			t.Fatal(err)
		}
		records, err := journal.records()
		if err != nil {
			t.Fatal(err)
		}
		return records
	}
	writer.world.mutatePath = func(reply *protocol.EvsReadPathReply) {
		entry := &protocol.EvsEntryVersion{}
		if reply.GetVersion() != nil && proto.Unmarshal(reply.GetVersion().GetEntryVersion(), entry) == nil && entry.GetVersion() == 1 {
			reply.Version, reply.Statement, reply.Proof, reply.Absences = nil, nil, nil, nil
		}
	}
	if records := takeUp(); len(records) != 0 {
		t.Fatalf("taken up below a history cut short: %+v", records[0])
	}
	writer.world.mutatePath = nil
	records := takeUp()
	if len(records) != 1 {
		t.Fatalf("%d taken up", len(records))
	}
	if taken := records[0]; taken.version != 2 || taken.paddedSize < 2000 || 4000 < taken.paddedSize {
		t.Fatalf("taken up: %+v", taken)
	}
}

// A directory stands where the erased file was, so evs shows no version of the file. The erasure is taken up at the most
// documents an erasure may cut, which every file that was erased is within.
func TestEvsFileEraseIsTakenUpUnderADirectory(t *testing.T) {
	writer, _, _ := newEvsTestFileEraser(t)
	path := "secret.txt"
	for _, content := range [][]byte{evsTestContent("secret", 2000), evsTestContent("secret", 1000), nil} {
		if _, err := writer.write(t, path, content); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := writer.write(t, path+"/notes.txt", []byte("notes")); err != nil {
		t.Fatal(err)
	}
	writer.world.directoriesUnnumbered = true
	note := &evsFileEraseNote{refId: writer.world.refId, version: 2, removalVersion: 3, path: path}
	if err := writer.repo.fileEraseTakeUp(context.Background(), []*evsFileEraseNote{note}); err != nil {
		t.Fatal(err)
	}
	records, err := writer.test.client.fileEraseJournal().records()
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 {
		t.Fatalf("%d taken up", len(records))
	}
	settings := writer.test.client.settings
	if count, err := writer.repo.fileEraseChunkCount(records[0].target()); err != nil || int(count) != settings.FileEraseDocumentMaxCount*settings.FileErasePartMaxCount {
		t.Errorf("%d documents: %v", count, err)
	}
}

// An erasure this device carries on waits, whatever its age: the words for a stalled one have the person erase the file
// at the path. One done by an ERASE of keys is this device's to confirm first, and by a completion it is done.
func TestEvsFileEraseListsWhatItCarriesOnAsWaiting(t *testing.T) {
	writer, _, _ := newEvsTestFileEraser(t)
	client := writer.test.client
	journal := client.fileEraseJournal()
	journal.run(1)
	defer journal.run(-1)
	repoId := writer.world.repoId
	next := client.clock.Now().Add(time.Hour)
	for _, c := range []struct {
		state    string
		mayErase bool
		unproven bool
		held     bool
		want     string
		wantNext bool
	}{
		{state: SidecarErasureRewriting, mayErase: true, want: SidecarErasureRewriting, wantNext: true},
		{state: SidecarErasureStalled, mayErase: true, want: SidecarErasureWaiting, wantNext: true},
		{state: SidecarErasureStalled, want: SidecarErasureStalled, wantNext: true},
		{state: SidecarErasureStalled, mayErase: true, held: true, want: SidecarErasureStalled},
		{state: SidecarErasureDone, mayErase: true, want: SidecarErasureDone},
		{state: SidecarErasureDone, mayErase: true, unproven: true, want: SidecarErasureWaiting, wantNext: true},
		{state: SidecarErasureDone, unproven: true, want: SidecarErasureDone},
		{state: SidecarErasureDone, mayErase: true, unproven: true, held: true, want: SidecarErasureDone},
	} {
		record := &evsFileEraseRecord{
			recordId: NewId(), repoId: repoId, refId: writer.world.refId, refName: EvsMainRefName, path: "secret.txt", version: 1,
			route: EvsFileEraseKeys, begunAt: client.clock.Now(), nextTry: next, setAt: client.clock.Now(), held: c.held,
		}
		if err := journal.write(record); err != nil {
			t.Fatal(err)
		}
		erasure := &SidecarErasure{ErasureId: record.erasureId(), State: c.state}
		begun, err := journal.listed(repoId, writer.world.signer.sidecarId, []*SidecarErasure{erasure}, c.mayErase, map[Id]bool{erasure.ErasureId: c.unproven})
		if err != nil || len(begun) != 0 {
			t.Fatalf("Case %+v: %d more listed, %v", c, len(begun), err)
		}
		if erasure.State != c.want || erasure.NextTry.Equal(next) != c.wantNext {
			t.Errorf("Case %+v: listed %s, next try %s", c, erasure.State, erasure.NextTry)
		}
		journal.forget(record)
	}
}

// A removed file whose history waits for its drop opens for everybody until then, and any repo admin may cancel the drop,
// so erasing the file is no act done already: it drops the versions now.
func TestEvsFileEraseDropsNowWhatWaitsForItsDrop(t *testing.T) {
	writer, _, capture := newEvsTestFileEraser(t)
	path := "secret.txt"
	for _, content := range [][]byte{[]byte("one"), nil} {
		if _, err := writer.write(t, path, content); err != nil {
			t.Fatal(err)
		}
	}
	preview, err := writer.repo.DropHistoryPreview(context.Background(), &EvsDropPreviewArgs{Paths: []string{path}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.repo.DropHistory(context.Background(), &EvsDropHistoryArgs{PreviewId: preview.PreviewId, ConfirmPath: path}); err != nil {
		t.Fatal(err)
	}
	evsTestServeDropped(t, writer, path, capture.drops(t)[0])
	history, err := writer.repo.History(context.Background(), &EvsReadArgs{Path: path, Fresh: true})
	if err != nil || len(history.Versions) != 2 || history.Versions[1].State != EvsVersionStateDropPending {
		t.Fatalf("a history that waits for its drop: %+v, %v", history, err)
	}
	if _, err := evsTestEraseFile(t, writer, path, func() {}); err != nil {
		t.Fatal(err)
	}
	drops := capture.drops(t)
	if len(drops) != 2 || drops[1].Drop.History.GetNotBeforeMs() != drops[1].Statement.Push.GetTimeMs() {
		t.Fatalf("%d drops, the last not at once", len(drops))
	}
}

// Has the stand-in serve the versions of path that the DROP it took last names as evs does: dropped, or waiting for it.
func evsTestServeDropped(t *testing.T, writer *evsTestWriter, path string, dropped *evsTestPostedDrop) {
	t.Helper()
	dropVersion, _ := writer.world.head()
	tokens := writer.world.tokens(path)
	history := dropped.Drop.History
	writer.world.stateLock.Lock()
	defer writer.world.stateLock.Unlock()
	writer.world.mutatePath = func(reply *protocol.EvsReadPathReply) {
		replyPath, err := ParseEvsChangedTokenPath(reply.GetTokenPath())
		if err != nil || !replyPath.Equal(tokens) || reply.GetVersion() == nil {
			return
		}
		entry := &protocol.EvsEntryVersion{}
		if proto.Unmarshal(reply.GetVersion().GetEntryVersion(), entry) != nil || history.GetPaths()[0].GetThroughVersion() < entry.GetVersion() {
			return
		}
		reply.State, reply.DropId, reply.DropVersion = protocol.EvsReadPathState_EVS_READ_PATH_DROPPED, history.GetDropId(), dropVersion
		if dropped.Statement.Push.GetTimeMs() < history.GetNotBeforeMs() {
			reply.State, reply.DropVersion, reply.NotBeforeMs = protocol.EvsReadPathState_EVS_READ_PATH_DROP_PENDING, 0, history.GetNotBeforeMs()
		}
		reply.DropStatement, reply.DropBody = dropped.Statement.Bytes, dropped.Drop.Body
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
