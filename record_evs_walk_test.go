//go:build !js && !ios_extension

package sidecar

// How far back a device walks a record's stream (record_evs_walk.go).

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A writer's stream of count one-entry pushes and a reader that has read it whole, with the client's events.
func testRecordWalkStream(t *testing.T, count int) (*evsTestWorld, *evsTestClient, *RecordEvsStreams) {
	t.Helper()
	world := testRecordWriterHistory(t)
	for n := 1; n <= count; n += 1 {
		testRecordWalkPush(world, n)
	}
	reader := evsTestReaderThrough(t, world, world, newEvsTestStore(t), world.gkm, world.signer.sidecarId)
	streams, err := NewRecordEvsStreams(&RecordEvsStreamsArgs{Client: reader.client, Store: newEvsTestStore(t)})
	if err != nil {
		t.Fatal(err)
	}
	if version := testRecordWalkLook(t, world, streams); version != uint64(count) {
		t.Fatalf("the stream is listed at %d, not %d", version, count)
	}
	if read := testRecordWalkRead(t, world, streams, 0); len(read) != count {
		t.Fatalf("read %d of %d pushes", len(read), count)
	}
	return world, reader, streams
}

// Pushes entry n of a record's log.
func testRecordWalkPush(world *evsTestWorld, n int) {
	world.push(&evsTestChange{path: fmt.Sprintf("e/0/0/%d", n), content: []byte(fmt.Sprintf("entry %d", n))})
}

// The version a look at the repo's streams answers for the world's writer.
func testRecordWalkLook(t *testing.T, world *evsTestWorld, streams *RecordEvsStreams) uint64 {
	t.Helper()
	heads, err := streams.Streams(t.Context(), world.repoId)
	if err != nil || len(heads) != 1 || heads[0].SidecarId != world.signer.sidecarId {
		t.Fatalf("listed %+v: %v", heads, err)
	}
	return heads[0].Version
}

// The entries of the stream after a version, as "version:text".
func testRecordWalkRead(t *testing.T, world *evsTestWorld, streams *RecordEvsStreams, after uint64) []string {
	t.Helper()
	versions, err := streams.ReadStream(t.Context(), world.repoId, world.signer.sidecarId, after)
	if err != nil {
		t.Fatal(err)
	}
	defer CloseRecordStreamVersions(versions)
	read := []string{}
	for _, version := range versions {
		for _, entry := range version.Entries {
			text, err := RecordStreamBytes(entry.Entry)
			if err != nil {
				t.Fatal(err)
			}
			read = append(read, fmt.Sprintf("%d:%s", version.Version, text))
		}
	}
	return read
}

// A device that follows a stream reads each push's statement and none before it, however long the stream has grown: a look
// at an unchanged stream reads no log, a push costs the look one page and the read after it none, and a read with no look
// before it one. The world serves 16 statements a page, so a walk of this stream from its start takes six.
func TestRecordStreamReadsOnFromTheVersionHeld(t *testing.T) {
	world, _, streams := testRecordWalkStream(t, 90)
	world.logPageCount = 0
	if version := testRecordWalkLook(t, world, streams); version != 90 || world.logPageCount != 0 {
		t.Fatalf("a look at an unchanged stream answers %d after %d pages of its log", version, world.logPageCount)
	}
	for n := 91; n <= 94; n += 1 {
		testRecordWalkPush(world, n)
		world.logPageCount = 0
		if version := testRecordWalkLook(t, world, streams); version != uint64(n) || world.logPageCount != 1 {
			t.Fatalf("a look after push %d answers %d after %d pages", n, version, world.logPageCount)
		}
		read := testRecordWalkRead(t, world, streams, uint64(n-1))
		if want := []string{fmt.Sprintf("%d:entry %d", n, n)}; !slices.Equal(read, want) || world.logPageCount != 1 {
			t.Fatalf("push %d reads %v after %d pages", n, read, world.logPageCount)
		}
	}
	testRecordWalkPush(world, 95)
	world.logPageCount = 0
	if read := testRecordWalkRead(t, world, streams, 94); !slices.Equal(read, []string{"95:entry 95"}) || world.logPageCount != 1 {
		t.Fatalf("a read with no look before it gives %v after %d pages", read, world.logPageCount)
	}
	// a read from before the version held still answers the whole stream
	if read := testRecordWalkRead(t, world, streams, 0); len(read) != 95 || read[0] != "1:entry 1" || read[94] != "95:entry 95" {
		t.Fatalf("the whole stream reads %d entries", len(read))
	}
}

// A look at a repo that nobody pushed to since the last one is its listing alone: no head is read again. The next push is
// what the very next look answers. A row that is not the head verified last, though it names that version or an earlier
// one, is judged by a read of the head as before.
func TestRecordStreamLookAtAQuietRepoReadsNoHead(t *testing.T) {
	world, reader, streams := testRecordWalkStream(t, 5)
	look := func(version uint64, reads int) {
		t.Helper()
		before := world.readCount()
		if looked := testRecordWalkLook(t, world, streams); looked != version || world.readCount()-before != reads {
			t.Errorf("a look answers %d after %d reads of a head, want %d after %d", looked, world.readCount()-before, version, reads)
		}
	}
	for range 3 {
		look(5, 0)
	}
	testRecordWalkPush(world, 6)
	look(6, 1)
	look(6, 0)

	// another reader of this device saw a push that this listing is too old to show
	refs := func(change func(head *protocol.EvsHeadSummary)) {
		reader.client.args.Transport.(*evsTestTransport).handler = http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if change == nil || request.Method != http.MethodGet || !strings.HasSuffix(request.URL.Path, "/refs") {
				world.ServeHTTP(writer, request)
				return
			}
			answer := httptest.NewRecorder()
			world.ServeHTTP(answer, request)
			reply := &protocol.EvsRefsReply{}
			if err := proto.Unmarshal(answer.Body.Bytes(), reply); err != nil {
				t.Error(err)
			}
			for _, head := range reply.Refs {
				change(head)
			}
			data, err := proto.Marshal(reply)
			if err != nil {
				t.Error(err)
			}
			writer.Write(data)
		})
	}
	sixth := world.commits[5].chain
	testRecordWalkPush(world, 7)
	if read := testRecordWalkRead(t, world, streams, 6); len(read) != 1 {
		t.Fatalf("read %v", read)
	}
	refs(func(head *protocol.EvsHeadSummary) { head.Version, head.Chain = 6, sixth[:] })
	look(7, 1)
	refs(func(head *protocol.EvsHeadSummary) { head.Chain = sixth[:] })
	look(7, 1)
	refs(func(head *protocol.EvsHeadSummary) { head.RefMode = protocol.EvsRefMode_EVS_REF_GIT })
	look(7, 1)
	refs(nil)
	look(7, 0)
}

// A restarted device that holds every entry looks at a quiet stream again and again: only its first look walks the log.
func TestRecordStreamLooksAtAQuietStreamWalkItOnce(t *testing.T) {
	world, reader, _ := testRecordWalkStream(t, 40)
	streams, err := NewRecordEvsStreams(&RecordEvsStreamsArgs{Client: reader.client, Store: newEvsTestStore(t)})
	if err != nil {
		t.Fatal(err)
	}
	world.logPageCount = 0
	for range 3 {
		if version := testRecordWalkLook(t, world, streams); version != 40 {
			t.Fatalf("a look answers %d", version)
		}
	}
	if world.logPageCount != 3 {
		t.Fatalf("three looks took %d pages of a log of three", world.logPageCount)
	}
}

// A push past the version held is refused for whatever a walk from the stream's start refuses it for, the links to the
// statements before that version included, with the same alarms, and the pin stays.
func TestRecordStreamReadOnMakesEveryCheckOfTheWholeWalk(t *testing.T) {
	for _, test := range []struct {
		name   string
		change func(world *evsTestWorld, push *protocol.EvsPush)
	}{
		{name: "a base below the version held, on a chain the stream never had", change: func(world *evsTestWorld, push *protocol.EvsPush) {
			push.BaseVersion, push.BaseChain = 18, world.commits[4].chain[:]
		}},
		{name: "a path epoch that moved without its push", change: func(world *evsTestWorld, push *protocol.EvsPush) {
			push.PathEpoch += 1
		}},
		{name: "another owner", change: func(world *evsTestWorld, push *protocol.EvsPush) {
			push.OwnerSidecarId = NewId().Bytes()
		}},
	} {
		t.Logf("case %s", test.name)
		world, reader, streams := testRecordWalkStream(t, 20)
		testRecordWalkPush(world, 21)
		last := world.commits[20]
		test.change(world, last.parsed.Push)
		last.parsed = evsTestResign(t, world.signer, last.parsed.Push)
		last.statement = last.parsed.Bytes
		last.chain = EvsChainNext(world.commits[19].chain, Id(last.parsed.Push.GetPushId()), last.parsed.Sha256)

		alarmsOf := func(reader *evsTestClient) (alarms []string) {
			for _, event := range append(reader.eventsOf(SidecarEventEvsAlarm), reader.eventsOf(SidecarEventHeadAlarm)...) {
				alarms = append(alarms, fmt.Sprintf("%v/%v", event.EvsAlarm, event.HeadAlarm))
			}
			return alarms
		}
		whole := evsTestReaderThrough(t, world, world, newEvsTestStore(t), world.gkm, world.signer.sidecarId)
		wholeStreams, err := NewRecordEvsStreams(&RecordEvsStreamsArgs{Client: whole.client, Store: newEvsTestStore(t)})
		if err != nil {
			t.Fatal(err)
		}
		_, wholeErr := wholeStreams.ReadStream(t.Context(), world.repoId, world.signer.sidecarId, 20)
		world.logPageCount = 0
		_, onErr := streams.ReadStream(t.Context(), world.repoId, world.signer.sidecarId, 20)
		if wholeErr == nil || onErr == nil || wholeErr.Error() != onErr.Error() {
			t.Fatalf("the whole walk answers %v, and one from the version held %v", wholeErr, onErr)
		}
		if world.logPageCount != 1 {
			t.Fatalf("the refusal took %d pages", world.logPageCount)
		}
		if on, all := alarmsOf(reader), alarmsOf(whole); !slices.Equal(on, all) {
			t.Fatalf("the whole walk alarms %v, and one from the version held %v", all, on)
		}
		if pin, ok, err := streams.client.pins.Pin(world.repoId, world.refId); err != nil || !ok || pin.Version != 20 {
			t.Fatalf("the pin stands at %+v: %v", pin, err)
		}
	}
}

// A stream served on another history than the one held is walked from its start, and is the fork it was.
func TestRecordStreamReadOnLeavesAForkToTheWholeWalk(t *testing.T) {
	world := testRecordWriterHistory(t)
	for n := 1; n <= 3; n += 1 {
		testRecordWalkPush(world, n)
	}
	short := world.snapshot()
	testRecordWalkPush(world, 4)
	reader := evsTestReaderThrough(t, world, world, newEvsTestStore(t), world.gkm, world.signer.sidecarId)
	streams, err := NewRecordEvsStreams(&RecordEvsStreamsArgs{Client: reader.client, Store: newEvsTestStore(t)})
	if err != nil {
		t.Fatal(err)
	}
	if read := testRecordWalkRead(t, world, streams, 0); len(read) != 4 {
		t.Fatalf("read %v", read)
	}
	world.restore(short)
	for n := 5; n <= 7; n += 1 {
		testRecordWalkPush(world, n)
	}
	world.logPageCount = 0
	if _, err := streams.ReadStream(t.Context(), world.repoId, world.signer.sidecarId, 4); !errors.Is(err, ErrEvsHeadForked) {
		t.Fatalf("another history answers %v", err)
	}
	if world.logPageCount != 2 {
		t.Fatalf("the fork took %d reads of the log", world.logPageCount)
	}
	if alarms := reader.eventsOf(SidecarEventHeadAlarm); len(alarms) != 1 || alarms[0].HeadAlarm != SidecarHeadAlarmFork {
		t.Fatalf("the fork alarms %+v", alarms)
	}
	if alarms := reader.eventsOf(SidecarEventEvsAlarm); len(alarms) != 0 {
		t.Fatalf("the walk that judged nothing alarmed %+v", alarms)
	}
}

// What the kept walk was held to must still stand: the boundary of a merged ref, the count of reseeds and the pin.
func TestRecordStreamWalkLeadsOnlyWhereItWasHeld(t *testing.T) {
	repoId, refId := NewId(), NewId()
	head := func(version uint64, pin uint64, reseeds uint64) *EvsVerifiedHead {
		ask := &evsPinAsk{reseeds: reseeds}
		if pin != 0 {
			ask.pin = &EvsPin{RepoId: repoId, RefId: refId, Version: pin}
		}
		return &EvsVerifiedHead{RepoId: repoId, RefId: refId, Version: version, ask: ask}
	}
	boundary := &EvsMovedBoundary{RepoId: repoId, RefId: refId, Version: 3, SignerId: NewId(), Signed: []byte("a")}
	other := &EvsMovedBoundary{RepoId: repoId, RefId: refId, Version: 3, SignerId: boundary.SignerId, Signed: []byte("b")}
	walk := newRecordStreamWalk(head(5, 5, 1), nil, boundary)
	for _, test := range []struct {
		name     string
		head     *EvsVerifiedHead
		boundary *EvsMovedBoundary
		leads    bool
	}{
		{name: "a later head", head: head(9, 5, 1), boundary: boundary, leads: true},
		{name: "the same head, its boundary read again", head: head(5, 5, 1), boundary: &EvsMovedBoundary{Version: 3, SignerId: boundary.SignerId, Signed: []byte("a")}, leads: true},
		{name: "a head below", head: head(4, 5, 1), boundary: boundary},
		{name: "a reseed since", head: head(9, 5, 2), boundary: boundary},
		{name: "a pin forgotten", head: head(9, 0, 1), boundary: boundary},
		{name: "a pin below", head: head(9, 4, 1), boundary: boundary},
		{name: "another boundary", head: head(9, 5, 1), boundary: other},
		{name: "no boundary", head: head(9, 5, 1)},
	} {
		if leads := walk.leadsTo(test.head, test.boundary); leads != test.leads {
			t.Errorf("%s: leads %t", test.name, leads)
		}
	}
	if (*recordStreamWalk)(nil).leadsTo(head(9, 5, 1), nil) {
		t.Error("no walk leads on")
	}
}

// The files a BASE removed stay gone for a read that goes on past it, which reads the BASE's payload no more; those of one
// that no longer counts, its signer's standing gone since, are read again.
func TestRecordStreamReplayKeepsWhatABaseRemoved(t *testing.T) {
	path := func(name string) EvsTokenPath {
		return EvsTokenPath{EvsToken([]byte(strings.Repeat(name, EvsTokenByteCount)))}
	}
	statement := func(version uint64) *EvsVerifiedStatement { return &EvsVerifiedStatement{Version: version} }
	removed := func(replay *recordStreamReplay, counts ...uint64) map[string]bool {
		t.Helper()
		paths, err := replay.removed(func(statement *EvsVerifiedStatement) (bool, error) {
			return slices.Contains(counts, statement.Version), nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return paths
	}
	replay := newRecordStreamReplay(NewId(), NewId())
	replay.removePaths(statement(3), []*EvsCheckedChange{{TokenPath: path("a"), Change: &protocol.EvsChange{}}, {TokenPath: path("b"), Change: &protocol.EvsChange{EntrySha256: []byte("written")}}})
	if paths := removed(replay, 3); !paths[string(path("a").Bytes())] || paths[string(path("b").Bytes())] {
		t.Fatalf("the replay notes %v", paths)
	}
	next := replay.clone()
	next.removePaths(statement(5), []*EvsCheckedChange{{TokenPath: path("c"), Change: &protocol.EvsChange{}}})
	if len(removed(next, 3, 5)) != 2 || len(removed(replay, 3, 5)) != 1 {
		t.Fatalf("a clone holds %d and its source %d", len(removed(next, 3, 5)), len(removed(replay, 3, 5)))
	}
	if paths := removed(next, 5); len(paths) != 1 || !paths[string(path("c").Bytes())] {
		t.Fatalf("with a BASE that counts no more the replay notes %v", paths)
	}
}

// A read canceled in a long stream keeps the parts it gave and asks for no further one, and the next read goes on after
// them and asks evs for the payload of no push it was given before.
func TestRecordStreamCanceledReadKeepsThePartsItGave(t *testing.T) {
	world := testRecordWriterHistory(t)
	for n := 1; n <= 40; n += 1 {
		testRecordWalkPush(world, n)
	}
	reader := evsTestReaderThrough(t, world, world, newEvsTestStore(t), world.gkm, world.signer.sidecarId)
	streams, err := NewRecordEvsStreams(&RecordEvsStreamsArgs{Client: reader.client, Store: newEvsTestStore(t)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var stateLock sync.Mutex
	asked := []uint64{}
	world.beforeRead = func(read *protocol.EvsReadRequest) {
		stateLock.Lock()
		defer stateLock.Unlock()
		for _, push := range read.GetPushes() {
			asked = append(asked, push.GetVersion())
			if push.GetVersion() == 20 {
				cancel()
			}
		}
	}
	took := []uint64{}
	take := func(versions []*RecordStreamVersion) (bool, error) {
		defer CloseRecordStreamVersions(versions)
		for _, version := range versions {
			took = append(took, version.Version)
		}
		return false, nil
	}
	pushes := func(from uint64, through uint64) []uint64 {
		versions := []uint64{}
		for n := from; n <= through; n += 1 {
			versions = append(versions, n)
		}
		return versions
	}
	if err := streams.readStreamParts(ctx, world.repoId, world.signer.sidecarId, 0, take); !errors.Is(err, context.Canceled) || !slices.Equal(took, pushes(1, 32)) {
		t.Fatalf("a read canceled at push 20 gave %v: %v", took, err)
	}
	func() {
		stateLock.Lock()
		defer stateLock.Unlock()
		asked = nil
	}()
	if err := streams.readStreamParts(t.Context(), world.repoId, world.signer.sidecarId, 32, take); err != nil || !slices.Equal(took, pushes(1, 40)) {
		t.Fatalf("the read after it gave %v: %v", took, err)
	}
	stateLock.Lock()
	defer stateLock.Unlock()
	if !slices.Equal(asked, pushes(33, 40)) {
		t.Fatalf("the read after it asked for the pushes %v", asked)
	}
}

// A part never ends before a BASE that is still to come, which removed files of the pushes before it.
func TestRecordStreamPartsReachPastTheNewestBase(t *testing.T) {
	head := &EvsVerifiedHead{Version: 60}
	for n := uint64(1); n <= head.Version; n += 1 {
		push := &protocol.EvsPush{}
		if n == 10 || n == 25 {
			push.Flags = uint32(protocol.EvsPushFlag_EVS_PUSH_BASE)
		}
		head.Statements = append(head.Statements, &EvsVerifiedStatement{Version: n, Statement: &EvsStatement{Push: push}})
	}
	parts := &recordStreamParts{pushCount: 16}
	ends := []uint64{}
	for after := uint64(0); after < head.Version; after = ends[len(ends)-1] {
		ends = append(ends, parts.through(head, after))
	}
	if !slices.Equal(ends, []uint64{41, 57, 60}) {
		t.Fatalf("the parts end at %v", ends)
	}
	if through := (&recordStreamParts{}).through(head, 0); through != head.Version {
		t.Fatalf("a stream read whole ends at %d", through)
	}
}

// What the weekly BASE removed is gone from a read that covers the pushes before it, whether the device reads on from the
// version it held or walks the stream from its start.
func TestRecordStreamReadsLeaveOutWhatABaseRemoved(t *testing.T) {
	world, reader, streams := testRecordWalkStream(t, 20)
	// the writer is the repo's admin, whose BASE may remove
	world.config.repo.Admins = []*protocol.AclRepoAdminRow{{SidecarId: world.signer.sidecarId.Bytes()}}
	world.nextFlags = uint32(protocol.EvsPushFlag_EVS_PUSH_BASE)
	world.push(&evsTestChange{path: "e/0/0/3"})
	testRecordWalkPush(world, 22)
	fresh, err := NewRecordEvsStreams(&RecordEvsStreamsArgs{Client: reader.client, Store: newEvsTestStore(t)})
	if err != nil {
		t.Fatal(err)
	}
	for name, streams := range map[string]*RecordEvsStreams{"reads on": streams, "walks from the start": fresh} {
		read := testRecordWalkRead(t, world, streams, 0)
		if len(read) != 20 || slices.Contains(read, "3:entry 3") || !slices.Contains(read, "4:entry 4") || read[19] != "22:entry 22" {
			t.Errorf("a device that %s reads %v", name, read)
		}
	}
}
