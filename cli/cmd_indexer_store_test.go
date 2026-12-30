package cli

// `ur indexer add --store` (STORAGE-814 T44; owner decision 816; D-TEAM-35): an Owner's daemon on Community designates
// itself the network's store indexer on its host, which `ur indexer ls` marks and a later re-designation without --store
// keeps, as a store designation again keeps the services the standing one runs; Pro, and --store at member scope, are
// refused before anything is signed, and `ur indexer rm` refuses the store indexer's network designation, which goes
// only with the store's move. Synthetic values only.

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

func TestIndexerStoreDesignatesThisHost(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*urTestTimeout)
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	settings := enginenet.DefaultEnginesSettings()
	settings.FollowBeforeExchange = true
	engines := enginenet.NewEngines(t, net, settings)
	instance, err := net.StartInstance("store indexer", &sidecartest.TestInstanceArgs{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)
	networkId := sidecar.NewId()
	engines.OpenNetwork(networkId)
	engines.Api().SetPersonalOwner(networkId, sidecar.NewId())
	running, err := instance.AddSidecarIn(networkId, nil)
	if err != nil {
		t.Fatal(err)
	}
	follower := startUrConfigFollower(running, sidecar.NewNoopLogger())
	if _, err := follower.WaitStanding(ctx); err != nil {
		t.Fatal(err)
	}
	// the other devices with a store of their own that the daemon knows
	elsewhere := []*sidecar.StoreElsewhere{}
	// what becomes of the next designation at the store's log, nil for what the log itself does
	var refused error
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		budget, err := sidecar.NewSidecarRemoteBudget(sidecar.DefaultSidecarSettings().Search, nil)
		if err != nil {
			t.Fatal(err)
		}
		hosted := &urDaemonNetwork{daemon: daemon, searchBudget: budget}
		if err := hosted.addSidecar(networkId, running); err != nil {
			t.Fatal(err)
		}
		for _, method := range urIndexerDesignationMethods(nil) {
			if handler := method.Handler; method.Name == urMethodIndexerList {
				method.Handler = func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
					reply, err := handler(ctx, call)
					if indexers, ok := reply.(*urIndexersReply); ok && strings.Contains(string(call.Params), "stores") {
						indexers.Stores = append(indexers.Stores, elsewhere...)
					}
					return reply, err
				}
			} else if method.Name == urMethodIndexerDesignate {
				method.Handler = func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
					if err := refused; err != nil {
						params := &urIndexerParams{}
						if err := decodeUrParams(call, params); err != nil {
							return nil, err
						}
						return urIndexerDesignated(params, err)
					}
					return handler(ctx, call)
				}
			}
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	runner := &testUnitRunner{}
	unitCli := newUnitTestUrCli(t, daemon.socketPath, t.TempDir(), runner)
	cli.unitEnv, cli.unitRunner = unitCli.unitEnv, unitCli.unitRunner
	// each question asked, as the tty showed it
	ttys := []*testTty{}
	cli.openTty = func() (urTty, error) {
		tty := &testTty{lines: []string{"yes"}}
		ttys = append(ttys, tty)
		return tty, nil
	}
	asked := func() []string {
		questions := []string{}
		for _, tty := range ttys {
			tty.stateLock.Lock()
			questions = append(questions, tty.written.String())
			tty.stateLock.Unlock()
		}
		ttys = ttys[:0]
		return questions
	}
	command := func(args ...string) (int, string) {
		t.Helper()
		stdout.Reset()
		stderr.Reset()
		code := cli.main(ctx, append([]string{"ur", "indexer"}, args...))
		return code, stdout.String() + stderr.String()
	}
	client := running.ConfigFollower().Client()
	catchUp := func() *sidecar.ConfigState {
		t.Helper()
		if err := client.CatchUp(ctx); err != nil {
			t.Fatal(err)
		}
		return client.State()
	}
	thisId := running.Identity().SidecarId

	// a compute plan, which api names pro with no storage limit, keeps the hosted store: refused before anything is
	// signed
	quota := net.Fakes().Quota
	quota.SetLimits(connect.Id(networkId), &sidecar.QuotaLimits{Tier: "pro", Limits: map[string]int64{}})
	if code, shown := command("add", "--store"); code == urExitOk || !strings.Contains(shown, "a store indexer is for networks that keep their own storage") {
		t.Fatalf("a hosted network's store designation: %d %s", code, shown)
	}
	asked()
	// --store is network scope's alone, refused before the question
	if code, shown := command("add", "--store", "--scope=member"); code == urExitOk || !strings.Contains(shown, "network designation") {
		t.Fatalf("a member-scope store designation: %d %s", code, shown)
	}
	if questions := asked(); len(questions) != 0 {
		t.Fatalf("asked %v", questions)
	}
	if indexers := catchUp().Indexers(); len(indexers) != 0 {
		t.Fatalf("a refused designation was signed: %v", indexers)
	}

	// The network turns Community. The store in use stays the hosted one the device used as Pro, until a move: a
	// Community device's own island log is seeded by no track yet (sidecartest's storage_socket_world.go), so this test
	// posts the designation where a downgraded network's device does
	if _, inUse := running.StorageStoreRefs(); inUse.Mode != sidecar.StorageModeHosted {
		t.Fatalf("the store in use %+v", inUse)
	}
	quota.SetLimits(connect.Id(networkId), &sidecar.QuotaLimits{Tier: "free", Limits: map[string]int64{}})

	// others have a store of their own, two of them paired with this device: the question names each, and what that means for a pair
	listed := sidecar.NewId()
	elsewhere = append(elsewhere, &sidecar.StoreElsewhere{SidecarId: sidecar.NewId(), Name: "fixture\nlaptop\u202e", Paired: true}, &sidecar.StoreElsewhere{SidecarId: listed})

	// while the log does not answer the designation is signed and waits, and the command says so. The device files statements of its
	// own meanwhile, as for its member's vault, so no post is answered until the outage ends, and not the next one alone
	if _, err := net.Faults().Add(&sidecartest.FaultPlan{Op: sidecartest.FaultOpHttp, KeyPrefix: "/network/config/delta",
		Result: sidecartest.ApplyThenDrop, Repeat: -1}); err != nil {
		t.Fatal(err)
	}
	if code, shown := command("add", "--store"); code != urExitOk || !strings.Contains(shown, "sends it again by itself") ||
		strings.Contains(shown, "this device is the network's store indexer") {
		t.Fatalf("a store designation the log does not take yet: %d %s", code, shown)
	}
	asked()
	net.Faults().Clear()
	if err := running.PostPendingStatements(ctx); err != nil {
		t.Fatal(err)
	}
	if indexer, ok := catchUp().StoreIndexer(); !ok || indexer.SidecarId != thisId {
		t.Fatalf("the store indexer once the log took its designation: %+v, %v", indexer, ok)
	}

	// the device that holds the store is off, or takes no such change: said in the person's words, and nothing waits
	for _, one := range []struct {
		err  error
		says string
	}{
		{err: fmt.Errorf("%w: %w", sidecar.ErrSidecarActRefused, &sidecar.EvsHolderOfflineError{HolderId: listed}), says: "does not answer: turn it on, and ask again"},
		{err: fmt.Errorf("%w: %w", sidecar.ErrSidecarActRefused, &sidecar.SidecarApiError{Status: 409}), says: "did not take this change"},
	} {
		refused = one.err
		if code, shown := command("add", "--store"); code == urExitOk || !strings.Contains(shown, "the device that holds the network's storage "+one.says) ||
			strings.Contains(shown, "rpc") || strings.Contains(shown, "refused the statement") || strings.Contains(shown, "sends it again") {
			t.Errorf("a store designation that met %v: %d %s", one.err, code, shown)
		}
	}
	refused = nil
	asked()

	// the person's word is all that a store another device holds needs to come here, so nobody is told to start its move
	code, shown := command("add", "--store")
	if code != urExitOk || !strings.Contains(shown, "store indexer") || !strings.Contains(shown, "moves here by itself") || strings.Contains(shown, "you start") {
		t.Fatalf("the store designation: %d %s", code, shown)
	}
	if questions := asked(); len(questions) != 1 || !strings.Contains(questions[0], "store indexer") || !strings.Contains(questions[0], "keeping the services") ||
		!strings.Contains(questions[0], "These devices have storage of their own: fixture laptop, "+listed.String()+". ") ||
		!strings.Contains(questions[0], "the devices paired with this one don't reach its services") || !strings.Contains(questions[0], "ur storage join") ||
		!strings.Contains(questions[0], "can't see every device that has storage of its own") {
		t.Fatalf("asked %v", questions)
	}
	state := catchUp()
	if indexer, ok := state.StoreIndexer(); !ok || indexer.SidecarId != thisId || len(indexer.SealedServices) != 0 {
		t.Fatalf("the store indexer %+v, %v", indexer, ok)
	}
	if _, shown := command("ls"); !strings.Contains(shown, thisId.String()+"  network") || !strings.Contains(shown, "  store") {
		t.Fatalf("ls: %s", shown)
	}

	// a re-designation for search keeps store: the store goes only with its move
	if code, shown := command("add", "--services=search"); code != urExitOk {
		t.Fatalf("a re-designation: %d %s", code, shown)
	}
	state = catchUp()
	indexer, ok := state.StoreIndexer()
	if !ok || indexer.SidecarId != thisId {
		t.Fatalf("the re-designation dropped store: %+v, %v", indexer, ok)
	}
	repoId := sidecar.Id(state.Genesis().GetConfigRepoId())
	opener := sidecar.ConfigIndexerServicesOpener(func(generation uint64) *sidecar.EvsRepoKey {
		return running.GkmHeldKey(repoId, generation)
	})
	if services, opened := opener(indexer); !opened || !slices.Equal(services, []protocol.IndexerService{protocol.IndexerService_INDEXER_SERVICE_SEARCH}) {
		t.Fatal("the store indexer's re-designation does not run search")
	}
	// and a store designation again keeps the services the standing one runs
	if code, shown := command("add", "--store"); code != urExitOk {
		t.Fatalf("a store designation again: %d %s", code, shown)
	}
	state = catchUp()
	if indexer, ok := state.StoreIndexer(); !ok || indexer.SidecarId != thisId {
		t.Fatalf("the store indexer %+v, %v", indexer, ok)
	} else if services, opened := opener(indexer); !opened || !slices.Equal(services, []protocol.IndexerService{protocol.IndexerService_INDEXER_SERVICE_SEARCH}) {
		t.Fatal("a store designation again dropped the services")
	}

	// rm refuses the store indexer's network designation
	if code, shown := command("rm"); code == urExitOk || !strings.Contains(shown, "ur storage migrate") {
		t.Fatalf("the store indexer's retire: %d %s", code, shown)
	}
	if _, ok := catchUp().StoreIndexer(); !ok {
		t.Fatal("the store indexer was retired")
	}
}
