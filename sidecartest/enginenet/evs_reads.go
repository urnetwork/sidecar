// What a client package's test reads of the world's evs beside what its Sidecar sees: the leases evs holds on a repo,
// the interval evs's hint notifier holds a repo's hints apart by, a repo's push sequence once every commit raised it,
// and the barrier before a push's step 8, where its hints go out. A client package's test reaches them here, since it imports no engine package (§4.4's layering), as
// it reaches production_gkm.go's barrier.

package enginenet

import (
	"context"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/evsservice"
)

// evs's barrier before a push's step 8, keyed by the repo and the pushed ref (evsservice.BarrierPushStep8Before).
const EvsPushStep8BeforeBarrier = evsservice.BarrierPushStep8Before

// The leases evs holds on repoId, read from the Net's host as evs's hint notifier reads them.
func (self *Engines) EvsLeases(ctx context.Context, repoId sidecar.Id) ([]*evsservice.EvsLease, error) {
	return evsservice.ReadLeases(ctx, self.net.Host().Redis, repoId)
}

// repoId's push sequence once the step 8 of every commit so far has ended: the version that the newest hint of the repo
// carries, sent already or waiting out the interval between two. No step 8 may be held at a barrier.
func (self *Engines) SettledEvsPushSequence(ctx context.Context, repoId sidecar.Id) (uint64, error) {
	for {
		started, finished, changed := self.evs.engine.StepEights()
		if started == finished {
			return evsservice.ReadPushSequence(ctx, self.net.Host().Redis, repoId)
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
}

// The least time between two hints of one repo on the world's evs, whose engine runs its hint notifier on
// evsservice's default hint settings, so a test that moves the Net's clock past it sees its next push hinted at once.
func (self *Engines) EvsHintPerRepoInterval() time.Duration {
	return evsservice.DefaultEvsHintSettings().HintPerRepoInterval
}
