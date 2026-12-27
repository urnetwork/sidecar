//go:build !js && !ios_extension && !sidecar_http && !sidecar_page

// A read of a config head waits in its turn for no key made past what this device has read (gkm_pin_wait.go's never row),
// since the config follow needs that turn.

package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A gkm whose second generation was made at a log entry that this device reads only once its follow has read the head
// it stands at: a call for it that may wait stands still until then, as the key client's does.
type testPinTurnGkm struct {
	*evsTestReadGkm

	// closed as a call begins to wait, and as the follow has its head
	waiting  chan struct{}
	followed chan struct{}
}

// Generation 2 once the follow has its head.
func (self *testPinTurnGkm) RepoKey(ctx context.Context, repoId Id, generation uint64) (*EvsRepoKey, error) {
	if generation < 2 {
		return self.evsTestReadGkm.RepoKey(ctx, repoId, generation)
	}
	if ctx.Value(gkmPinWaitOffKey{}) != nil {
		return nil, gkmPinAhead(9, "generation %d of repo %s", generation, repoId)
	}
	close(self.waiting)
	select {
	case <-self.followed:
		return self.evsTestReadGkm.RepoKey(ctx, repoId, generation)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// A device meets the newest config head before it read the log entry its key was made at. The follow that will read
// that entry first needs the head it stands at, in the same turn: it has it at once, and the newest head is withheld
// until the entry was read. The two waited for each other for the wait's whole minute.
func TestEvsConfigHeadReadLeavesItsTurnToTheFollow(t *testing.T) {
	world := newEvsTestWorld(t)
	files := map[string][]byte{ConfigHeadPolicyPath: evsConfigHeadTestContent(t, ConfigHeadPolicyPath, 2*1024)}
	standsVersion, standsChain := evsConfigHeadTestPush(t, world, newTestConfigNet(t).signedGenesis, files)
	world.generation = 2
	world.push(&evsTestChange{path: ConfigHeadPolicyPath, content: evsConfigHeadTestContent(t, ConfigHeadNamesPath, 2*1024), segment: true})
	newestVersion, newestChain := world.head()

	test, reader := evsConfigHeadTestReader(t, world, newEvsReadWorkingSetReplies(t, world), newEvsTestStore(t))
	gkm := &testPinTurnGkm{evsTestReadGkm: world.gkm, waiting: make(chan struct{}), followed: make(chan struct{})}
	test.client.args.Gkm = gkm

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	newest := make(chan error, 1)
	go func() {
		_, err := reader.ReadConfigHead(ctx, newestVersion, newestChain[:])
		newest <- err
	}()
	var newestErr error
	select {
	case <-gkm.waiting:
	case newestErr = <-newest:
		newest <- newestErr
	}
	follow := make(chan error, 1)
	go func() {
		_, err := reader.ReadConfigHead(withoutGkmPinWait(ctx), standsVersion, standsChain[:])
		follow <- err
	}()
	select {
	case err := <-follow:
		if err != nil {
			t.Fatalf("the follow's read of the head it stands at: %v", err)
		}
	case <-time.After(testScaled(5 * time.Second)):
		t.Fatal("the follow waits for the turn of a read that waits for the follow")
	}
	close(gkm.followed)
	if err := <-newest; !errors.Is(err, ErrConfigHeadUnavailable) || !errors.Is(err, ErrGkmAuthAhead) {
		t.Errorf("the newest head read before its key's entry: %v", err)
	}
}
