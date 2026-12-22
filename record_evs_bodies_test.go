//go:build !js && !ios_extension

package sidecar

import (
	"errors"
	"fmt"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A writer's stream of three pushes, the first two of two bodies each beside their entries, and a reader of it.
func testRecordBodyStream(t *testing.T) (*evsTestWorld, *RecordEvsStreams) {
	t.Helper()
	world := testRecordWriterHistory(t)
	for push := range 2 {
		changes := []*evsTestChange{}
		for _, n := range []int{2*push + 1, 2*push + 2} {
			changes = append(changes, &evsTestChange{path: fmt.Sprintf("e/0/0/%d", n), content: []byte("entry")},
				&evsTestChange{path: fmt.Sprintf("s/0/0/%d", n), content: []byte(testRecordBodyText(n)), segment: true})
		}
		world.push(changes...)
	}
	world.push(&evsTestChange{path: "e/0/0/5", content: []byte("entry")})
	return world, testRecordHistoryReader(t, world, newEvsTestStore(t), 100)
}

func testRecordBodyText(n int) string { return fmt.Sprintf("the sealed body of entry %d", n) }

// Reads the nth body, which push version made, and holds it to what was pushed.
func testRecordBodyRead(t *testing.T, world *evsTestWorld, streams RecordStreams, version uint64, n int) {
	t.Helper()
	path, err := RecordBodyPath(uint64(n))
	if err != nil {
		t.Fatal(err)
	}
	content, err := streams.ReadBody(t.Context(), world.repoId, world.signer.sidecarId, version, path)
	if err != nil {
		t.Fatalf("body %d: %v", n, err)
	}
	defer content.Close()
	if text, err := RecordStreamBytes(content); err != nil || string(text) != testRecordBodyText(n) {
		t.Fatalf("body %d reads %q: %v", n, text, err)
	}
}

// A run's bodies cost one walk of their stream: the first body of a fetch reads the log, and no later one does, where
// a ReadBody on its own reads it every time. A long run took a walk a body, and so its bodies times its pushes.
func TestRecordBodyReadsWalkAStreamOnce(t *testing.T) {
	world, streams := testRecordBodyStream(t)
	for n := 1; n <= 4; n += 1 {
		testRecordBodyRead(t, world, streams, uint64(n+1)/2, n)
	}
	if world.logPageCount != 4 {
		t.Fatalf("four bodies read apart took %d reads of the log", world.logPageCount)
	}
	world.logPageCount = 0
	reads := streams.bodyReads()
	pushReads := 0
	world.beforeRead = func(read *protocol.EvsReadRequest) { pushReads += len(read.GetPushes()) }
	for n := 1; n <= 4; n += 1 {
		testRecordBodyRead(t, world, reads, uint64(n+1)/2, n)
	}
	if world.logPageCount != 1 {
		t.Errorf("one fetch of four bodies took %d reads of the log", world.logPageCount)
	}
	if pushReads != 2 {
		t.Errorf("four bodies of two pushes took %d reads of a push", pushReads)
	}
	if _, err := reads.ReadBody(t.Context(), world.repoId, world.signer.sidecarId, 3, "s/0/0/5"); err == nil {
		t.Error("a push that made no body gave one")
	} else if code, ok := RecordStreamRefusalCode(err); !ok || code != protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND {
		t.Errorf("a body no push made: %v", err)
	}
}

// A push made after a fetch's walk is walked to when one of its bodies is asked for.
func TestRecordBodyReadsWalkToALaterPush(t *testing.T) {
	world, streams := testRecordBodyStream(t)
	reads := streams.bodyReads()
	testRecordBodyRead(t, world, reads, 1, 1)
	world.push(&evsTestChange{path: "e/0/0/6", content: []byte("entry")},
		&evsTestChange{path: "s/0/0/6", content: []byte(testRecordBodyText(6)), segment: true})
	world.logPageCount = 0
	testRecordBodyRead(t, world, reads, 2, 3)
	if world.logPageCount != 0 {
		t.Errorf("a body the walk reaches took %d reads of the log", world.logPageCount)
	}
	testRecordBodyRead(t, world, reads, 4, 6)
	if world.logPageCount != 1 {
		t.Errorf("a later push's body took %d reads of the log", world.logPageCount)
	}
}

// A body the held walk fails to give is asked for again on a fresh one, whose answer stands: the body where the failure
// passed, and the refusal where it did not.
func TestRecordBodyReadsAskAgainOnAFreshWalk(t *testing.T) {
	world, streams := testRecordBodyStream(t)
	reads := streams.bodyReads()
	testRecordBodyRead(t, world, reads, 1, 1)
	missing := func(value bool) {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.missingObjects = value
	}
	world.logPageCount = 0
	asked := 0
	world.beforeRead = func(read *protocol.EvsReadRequest) {
		asked += 1
		missing(asked == 1)
	}
	testRecordBodyRead(t, world, reads, 1, 2)
	if world.logPageCount != 1 {
		t.Errorf("the body was read again after %d reads of the log", world.logPageCount)
	}
	world.beforeRead = nil
	missing(true)
	if _, err := reads.ReadBody(t.Context(), world.repoId, world.signer.sidecarId, 1, "s/0/0/1"); !errors.Is(err, ErrEvsObjectMissing) {
		t.Errorf("a body evs does not serve: %v", err)
	}
}
