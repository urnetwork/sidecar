package cli

import (
	"bytes"
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

// A site loss that took a repo's group may have taken gkm's copy of this device's ReaderKey too (LIFE-5, §10.8), so once
// the daemon's group client moved to a re-formed group its upkeep reads that copy again, and no late ask names the key
// until gkm has answered. The answer is held here, so the ask stands for as long as the test looks.
func TestDaemonReformHasItsReaderKeyChecked(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*urTestTimeout)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	engines := enginenet.NewEngines(t, net, nil)
	running, gkm, _ := bootstrapTestDaemonOwner(t, ctx, net, engines)
	if startUrConfigFollower(running, sidecar.NewNoopLogger()) == nil {
		t.Fatal("no follower started")
	}
	if _, err := running.ConfigFollower().WaitStanding(ctx); err != nil {
		t.Fatal(err)
	}
	// the device makes its owner's vault by itself once it stands, which moves the log under the repo's own calls
	awaitTestUrOwnVault(t, ctx, net, engines, running)
	// the clock goes on while the repo is made: its first key rides out what gkm and api's exchange haven't read yet, by
	// waits that a clock standing still never ends
	making, made := context.WithCancel(ctx)
	followed := make(chan struct{})
	go func() {
		defer close(followed)
		net.Clock().FollowRealTime(making, 10*time.Millisecond)
	}()
	repoId, err := engines.CreateRepo(ctx, &enginenet.CreateRepoArgs{Sidecar: running, Gkm: gkm, Kind: protocol.RepoKind_REPO_KIND_GENERAL})
	made()
	<-followed
	if err != nil {
		t.Fatal(err)
	}
	clients := testUrClientsOf(running)
	clients.stateLock.Lock()
	upkeep := clients.upkeep
	clients.stateLock.Unlock()
	if upkeep == nil {
		t.Fatal("the daemon has no key upkeep")
	}
	current := func() []byte {
		t.Helper()
		for {
			// watched before the look, so a pass that ends between them is not missed
			_, changed := upkeep.Passes()
			if keySha256 := upkeep.CurrentReaderKeySha256(); keySha256 != nil {
				return keySha256
			}
			select {
			case <-changed:
			case <-ctx.Done():
				t.Fatal("gkm confirmed no ReaderKey of the daemon's")
			}
		}
	}
	upkeep.Refresh()
	stood := current()

	var holds atomic.Bool
	release := make(chan struct{})
	released := sync.OnceFunc(func() { close(release) })
	t.Cleanup(released)
	engine := net.Process("gkm").(interface{ Handler() http.Handler }).Handler()
	path := "/gkm/reader-key/" + sidecar.EvsKeyId(running.Identity().SidecarId)
	engines.Api().ServeService("gkm", http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if holds.Load() && request.Method == http.MethodGet && request.URL.Path == path {
			select {
			case <-release:
			case <-request.Context().Done():
			}
		}
		engine.ServeHTTP(writer, request)
	}))
	holds.Store(true)
	reformer, ok := gkm.(interface {
		ReformGroup(ctx context.Context, args *sidecar.GkmReformArgs) (sidecar.Id, error)
	})
	if !ok {
		t.Fatal("the daemon's key client re-forms no group")
	}
	if _, err := reformer.ReformGroup(ctx, &sidecar.GkmReformArgs{RepoId: repoId}); err != nil {
		t.Fatalf("the re-form: %v", err)
	}
	if keySha256 := upkeep.CurrentReaderKeySha256(); keySha256 != nil {
		t.Fatal("a late ask may name a ReaderKey that gkm may have lost with the group")
	}
	released()
	if again := current(); !bytes.Equal(again, stood) {
		t.Fatal("the key gkm still serves is not the current one again")
	}
}
