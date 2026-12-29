//go:build !sidecar_http

// An act that waits until its entry is in evs, whose push evs refuses (record_batch.go's flushReplanned): one built on a
// head that another push of the device moved meanwhile, as the push that opens a new path epoch does, is refused for its
// paths alone and goes again at once in a new plan. Any other refusal, and more of these than LandReplanCount, fail the act.

package sidecar_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A device's streams that refuse its first pushes with code.
type testRefusedFirst struct {
	sidecar.RecordStreams
	code protocol.EvsRefusalCode

	stateLock sync.Mutex
	left      int
	pushIds   []sidecar.Id
}

func (self *testRefusedFirst) Append(ctx context.Context, repoId sidecar.Id, push *sidecar.RecordStreamPush) (*sidecar.RecordStreamCommit, error) {
	self.stateLock.Lock()
	self.pushIds = append(self.pushIds, push.PushId)
	refused := 0 < self.left
	if refused {
		self.left -= 1
	}
	self.stateLock.Unlock()
	if refused {
		return nil, &sidecar.RecordStreamRefusal{Code: self.code}
	}
	return self.RecordStreams.Append(ctx, repoId, push)
}

func (self *testRefusedFirst) pushed() []sidecar.Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]sidecar.Id{}, self.pushIds...)
}

func TestLandPlansAgainAfterAPathRefusal(t *testing.T) {
	const conflict, mode = protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT, protocol.EvsRefusalCode_EVS_REFUSAL_REF_MODE
	for _, c := range []struct {
		name    string
		code    protocol.EvsRefusalCode
		refused int
		again   int
		pushes  int
		lands   bool
	}{
		{name: "a moved path", code: conflict, refused: 1, again: 2, pushes: 2, lands: true},
		{name: "a moved path twice", code: conflict, refused: 2, again: 2, pushes: 3, lands: true},
		{name: "a ref that stands another way", code: mode, refused: 1, again: 2, pushes: 2, lands: true},
		{name: "a path that moves every time", code: conflict, refused: 3, again: 2, pushes: 3},
		{name: "never again", code: conflict, refused: 1, again: 0, pushes: 1},
		{name: "a full store", code: protocol.EvsRefusalCode_EVS_REFUSAL_CLUSTER_FULL, refused: 1, again: 2, pushes: 1},
		{name: "a store that is busy", code: protocol.EvsRefusalCode_EVS_REFUSAL_RESOURCE_EXHAUSTED, refused: 1, again: 2, pushes: 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			world := newTestRecordWorld(t)
			device := world.device(true)
			device.settings.LandReplanCount = c.again
			streams := &testRefusedFirst{RecordStreams: device.tap.RecordStreams, code: c.code, left: c.refused}
			device.tap.RecordStreams = streams
			record := device.open()
			ref := testRecordAppend(t, record, testRecordNote(nil, "the act's entry"))
			before := len(world.storedEntries(device.sidecarId))
			err := record.Land(t.Context(), []*sidecar.RecordEntryRef{ref})
			if c.lands != (err == nil) || err != nil && !errors.Is(err, sidecar.ErrRecordNotLanded) {
				t.Fatalf("the act's entry landed %t, wanted %t: %v", err == nil, c.lands, err)
			}
			pushIds := streams.pushed()
			if len(pushIds) != c.pushes {
				t.Fatalf("the entry went in %d pushes, wanted %d", len(pushIds), c.pushes)
			}
			for index, pushId := range pushIds {
				for _, earlier := range pushIds[:index] {
					if pushId == earlier {
						t.Fatal("a refused push went again under its own id")
					}
				}
			}
			// what failed the act is never withdrawn: the entry goes with the next pass, once
			if err := record.Flush(t.Context()); err != nil {
				t.Fatal(err)
			}
			if stored := world.storedEntries(device.sidecarId); len(stored) != before+1 || stored[len(stored)-1].header.GetSeq() != ref.Seq {
				t.Fatalf("the stream holds %d entries, wanted %d", len(stored), before+1)
			}
		})
	}
}
