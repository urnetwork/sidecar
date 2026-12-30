//go:build !js

package sidecar_test

import (
	"context"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A vault's streams as a device with an older config state is given them: each at most through a version, and no ERASE
// where erasures are ahead too.
type testRecordAheadStreams struct {
	sidecar.RecordStreams
	through       uint64
	erasuresAhead bool
}

func (self *testRecordAheadStreams) Streams(ctx context.Context, repoId sidecar.Id) ([]*sidecar.RecordStreamHead, error) {
	heads, err := self.RecordStreams.Streams(ctx, repoId)
	for _, head := range heads {
		if self.through < head.Version {
			head.Version, head.Ahead = self.through, true
		}
	}
	return heads, err
}

func (self *testRecordAheadStreams) ReadStream(ctx context.Context, repoId sidecar.Id, writerSidecarId sidecar.Id, afterVersion uint64) ([]*sidecar.RecordStreamVersion, error) {
	versions, err := self.RecordStreams.ReadStream(ctx, repoId, writerSidecarId, afterVersion)
	given := []*sidecar.RecordStreamVersion{}
	for _, version := range versions {
		if self.through < version.Version {
			sidecar.CloseRecordStreamVersions([]*sidecar.RecordStreamVersion{version})
			continue
		}
		given = append(given, version)
	}
	return given, err
}

func (self *testRecordAheadStreams) ReadErasures(ctx context.Context, repoId sidecar.Id, afterVersion uint64) ([]*sidecar.RecordStreamErasure, error) {
	if self.erasuresAhead {
		return nil, sidecar.ErrRecordAuthAhead
	}
	return self.RecordStreams.ReadErasures(ctx, repoId, afterVersion)
}

// A vault opens with what this device can judge of it while another device's newer pushes wait for its config log: what
// it read stays, the log doesn't pass for whole and nothing alarms, and the rest comes once the log is there.
func TestRecordReaderReadsAVaultWhoseNewestPushesWait(t *testing.T) {
	world := newTestRecordWorld(t)
	record := world.device(true).open()
	say := func(text string) {
		t.Helper()
		testRecordAppend(t, record, testRecordNote(nil, text))
		if err := record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	say("one")
	say("two")
	streams := &testRecordAheadStreams{RecordStreams: world.streams.For(world.readerId), through: 1, erasuresAhead: true}
	reader := world.newReader(nil, streams)
	look := func(what string, entryCount int, whole bool) {
		t.Helper()
		if entries := reader.sync(t, world); len(entries) != entryCount {
			t.Fatalf("%s: %d entries, not %d", what, len(entries), entryCount)
		}
		if _, complete := reader.reader.Streams(world.vaultId); complete != whole {
			t.Fatalf("%s: the log's being whole is %t", what, complete)
		}
		if reasons := reader.reasons(); len(reasons) != 0 {
			t.Fatalf("%s: alarms %v", what, reasons)
		}
	}
	look("one push judged", 1, false)
	streams.through = 2
	look("an ERASE that waits", 2, false)
	streams.erasuresAhead = false
	look("all judged", 2, true)
	// a state that stands lower than when the stream was read: nothing is lost
	say("three")
	streams.through = 0
	look("a state that fell back", 2, false)
	streams.through = 3
	look("all judged again", 3, true)
}
