package sidecar

// The alarms of a forked ref: one for each fork, at once and within a bound (evs_fork_alarms.go).

import (
	"errors"
	"fmt"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The versions of the served heads the reader's fork alarms name, in the order they were raised.
func evsForkAlarmTestVersions(t testing.TB, reader *evsTestClient) []uint64 {
	t.Helper()
	versions := []uint64{}
	for _, event := range reader.eventsOf(SidecarEventHeadAlarm) {
		served := &protocol.RefHead{}
		if err := proto.Unmarshal(event.Evidence[1], served); err != nil || event.HeadAlarm != SidecarHeadAlarmFork {
			t.Fatalf("an alarm %+v: %v", event, err)
		}
		versions = append(versions, served.GetVersion())
	}
	return versions
}

// The head world serves from here on, whatever its history says.
func evsForkAlarmTestServe(world *evsTestWorld, version uint64, chain []byte) {
	world.stateLock.Lock()
	defer world.stateLock.Unlock()
	world.headOverride = &protocol.EvsHeadSummary{RefId: world.refId.Bytes(), Version: version, Chain: chain, PathEpoch: &protocol.EvsPathEpoch{Current: 1}}
}

// A store rolled back in a ref that came here by a move: the first read says so at once and every read is refused, and a
// device that reads it a hundred times has one alarm. Another head is a second fork, and one met after an honest head
// has raised the pin a third, though it is the very head of the first. Before, each read raised the alarm again, as
// HOME-8's laptop did 417 times in five seconds.
func TestEvsForkOfAMovedRefIsAlarmedOnceAndAtOnce(t *testing.T) {
	world := newEvsTestWorld(t)
	world.push(&evsTestChange{path: "a.txt", content: []byte("1")})
	world.push(&evsTestChange{path: "a.txt", content: []byte("2")})
	admin := evsMovedTestAdmin(world)
	evsMovedTestUnadmit(world)
	evsMovedTestDestinationWriter(world)
	reader := world.reader(t, evsTestId("reader"))
	evsMovedTestAccept(t, world, admin, reader, 2)
	world.push(&evsTestChange{path: "a.txt", content: []byte("3")})
	if content, _, err := evsTestRead(t, reader, world, "a.txt"); err != nil || string(content) != "3" {
		t.Fatalf("the moved ref reads %q: %v", content, err)
	}
	if versions := evsForkAlarmTestVersions(t, reader); len(versions) != 0 {
		t.Fatalf("an honest move alarmed heads %v", versions)
	}

	expect := func(what string, want ...uint64) {
		t.Helper()
		for range 100 {
			if _, _, err := evsTestRead(t, reader, world, "a.txt"); !errors.Is(err, ErrEvsHeadForked) {
				t.Fatalf("%s: %v", what, err)
			}
			if versions := evsForkAlarmTestVersions(t, reader); fmt.Sprint(versions) != fmt.Sprint(want) {
				t.Fatalf("%s: alarms of heads %v, want %v", what, versions, want)
			}
		}
	}
	older := world.commits[1].chain
	evsForkAlarmTestServe(world, 2, older[:])
	expect("a store with an older disk", 2)
	evsForkAlarmTestServe(world, 3, evsTestBytes("written on from the older disk", 32))
	expect("a store that wrote on from it", 2, 3)

	world.stateLock.Lock()
	world.headOverride = nil
	world.stateLock.Unlock()
	world.push(&evsTestChange{path: "a.txt", content: []byte("4")})
	if content, _, err := evsTestRead(t, reader, world, "a.txt"); err != nil || string(content) != "4" {
		t.Fatalf("the honest store reads %q: %v", content, err)
	}
	evsForkAlarmTestServe(world, 2, older[:])
	expect("the older disk again", 2, 3, 2)
}

// A store that answers another head at each read raises no more than the count at one pin, and as many again at a pin the
// ref stands at later, raised or reseeded lower.
func TestEvsForkAlarmsAreBoundedAtAPin(t *testing.T) {
	forks := newEvsForkAlarms()
	repoId, refId, other := evsTestId("repo"), evsTestId("ref"), evsTestId("another ref")
	for _, check := range []struct {
		refId      Id
		pinVersion uint64
		count      int
	}{{refId: refId, pinVersion: 100, count: 16}, {refId: other, pinVersion: 100, count: 16}, {refId: refId, pinVersion: 100, count: 0},
		{refId: refId, pinVersion: 101, count: 16}, {refId: refId, pinVersion: 99, count: 16}} {
		count := 0
		for version := range uint64(50) {
			for range 2 {
				if forks.raises(evsForkPin{repoId: repoId, refId: check.refId, head: evsForkHead{version: check.pinVersion}}, evsForkHead{version: version}, 16) {
					count++
				}
			}
		}
		if count != check.count {
			t.Errorf("%d alarms at pin %d, want %d", count, check.pinVersion, check.count)
		}
	}
}
