package sidecartest

import (
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A sequencer on the defaults, as a holder of a log at home and an export run it, replays an honest log with an
// approval in it to its end, and stops at each forged base.
func TestASequencerOnTheDefaultsReplaysALogWithAnApproval(t *testing.T) {
	newLog := func(t *testing.T) (*SpentGrantLog, sidecar.BlobCluster) {
		clock := NewFakeClock(DefaultClockStart())
		cluster, err := NewFakeBlobs(clock, nil, nil, nil).FirstCluster()
		if err != nil {
			t.Fatal(err)
		}
		log := NewSpentGrantLog(t.Context(), t, clock, cluster)
		t.Cleanup(log.Close)
		return log, cluster
	}
	log, cluster := newLog(t)
	// a base put back unchanged is still honest, so what is refused below is the claim and not how the base is made
	log.ReplaceBase(func(header *bridge.ProjectionHeader, rows *bridge.ProjectionRows) {})
	state, err := sidecar.NewConfigSequencer(cluster, nil, nil).State(t.Context(), log.NetworkId())
	if err != nil || state == nil || !proto.Equal(state.Pin(), log.Tip) {
		t.Fatalf("an honest log with an approval: %v (%v)", state, err)
	}
	for name := range log.ForgedBases() {
		t.Run(name, func(t *testing.T) {
			log, cluster := newLog(t)
			log.ReplaceBase(log.ForgedBases()[name])
			fork := &sidecar.ConfigForkError{}
			if _, err := sidecar.NewConfigSequencer(cluster, nil, nil).State(t.Context(), log.NetworkId()); !errors.As(err, &fork) || !fork.RefusedBase || fork.N != log.BaseAt {
				t.Fatalf("the forged base at %d: %v", log.BaseAt, err)
			}
		})
	}
}
