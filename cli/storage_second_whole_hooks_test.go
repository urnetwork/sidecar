//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js

// A second device's storage brought into the network's (owner decision 1339): a laptop with a store and a log of its own,
// and a network that another device of the same Owner founded with the hosted service, each store a real evs and gkm engine
// judging by its own log. The laptop is killed right before its merge entry is written down as sent, right after, and once
// the entry was posted and its answer lost. It reads its file at each of them, and goes on from its record at the next
// start. In a second run the disk loses that record with the last kill: the laptop goes on without another yes, by what the
// hosted store holds of its copies. In a third one nobody named the laptop: it joins the network's log with its files still
// in its own store, as a device does that had joined a store before that moved up, and brings them by its own yes. Synthetic
// values only.

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/enginenet"
)

func TestASecondDevicesStorageIsBroughtInWithAKillBeforeAndAfterSent(t *testing.T) {
	testASecondDevicesStorageIsBroughtIn(t, false, false)
}

func TestASecondDevicesStorageIsBroughtInWithoutItsRecord(t *testing.T) {
	testASecondDevicesStorageIsBroughtIn(t, true, false)
}

func TestADeviceThatJoinedBringsItsOwnStorageByItsYes(t *testing.T) {
	testASecondDevicesStorageIsBroughtIn(t, false, true)
}

func testASecondDevicesStorageIsBroughtIn(t *testing.T, loses bool, joins bool) {
	starting := true
	laptop := newTestPhoneIsland(t, func(running *sidecar.Sidecar) error {
		running.SetMetered(false)
		if starting {
			startUrConfigFollower(running, sidecar.NewNoopLogger())
		}
		return nil
	})
	ctx, networkId, ownerId := laptop.ctx, laptop.networkId, sidecar.NewId()
	laptop.api.SetPersonalOwner(networkId, ownerId)
	settings := enginenet.DefaultEnginesSettings()
	settings.FollowBeforeExchange = true
	engines := enginenet.NewEngines(t, laptop.net, settings)
	engines.OpenNetwork(networkId)
	limits := func(tier string, hosted bool) {
		laptop.net.Fakes().Quota.SetLimits(connect.Id(networkId), &sidecar.QuotaLimits{Tier: tier, Limits: map[string]int64{}, StorageHosted: &hosted, StorageMoveOpen: hosted})
	}
	limits("free", false)
	// the api takes no log of a network whose storage is on its own devices (409 local_store). Without its refusal a laptop
	// that has yet to hear of its plan begins the log there, and then once more in its own store
	laptop.api.SetLocalStore(networkId, true)

	// the laptop on its own, with a file, a mailbox and an address in its list
	running, err := laptop.instance.AddSidecarIn(networkId, nil)
	if err != nil {
		t.Fatal(err)
	}
	stop := laptop.passTime()
	_, err = running.ConfigFollower().WaitStanding(ctx)
	stop()
	if err != nil {
		t.Fatalf("the laptop's setup: %v (%+v, %+v)", err, running.ConfigFollower().Status(), running.StorageStatus())
	}
	starting = false
	if err := laptop.instance.Restart(); err != nil {
		t.Fatal(err)
	}
	open := func() (*sidecar.Sidecar, *sidecar.EvsClient) {
		t.Helper()
		running, evs := laptop.open()
		running.SetForeground(true)
		return running, evs
	}
	running, evs := open()
	// api can't ask that log, so the laptop says that it began it
	if err := laptop.api.AwaitRouteCount(ctx, sidecartest.FakeApiLetInRoute, 1); err != nil {
		t.Fatal(err)
	}
	if letIn := laptop.api.LetIn(running.Identity().SidecarId); letIn == nil || letIn.Browser {
		t.Fatalf("api knows of the device that began the network: %+v", letIn)
	}
	create := func(kind protocol.RepoKind, ownerId *sidecar.Id) sidecar.Id {
		t.Helper()
		created, err := evs.CreateRepo(ctx, &sidecar.EvsCreateRepoArgs{Kind: kind, OwnerMemberId: ownerId})
		if err != nil {
			t.Fatalf("a %s repo of the laptop's: %v", kind, err)
		}
		return created.RepoId()
	}
	repoId := create(protocol.RepoKind_REPO_KIND_GENERAL, nil)
	mailboxId := create(protocol.RepoKind_REPO_KIND_MAILBOX, &ownerId)
	ownListId := create(protocol.RepoKind_REPO_KIND_MAILCFG, nil)
	write := func(evs *sidecar.EvsClient, repoId sidecar.Id, path string, content []byte) error {
		_, err := evs.Repo(repoId).Write(ctx, &sidecar.EvsWriteArgs{Path: path, Content: bytes.NewReader(content), Size: int64(len(content))})
		return err
	}
	textOf := func(path string) []byte { return []byte("the text of " + path) }
	requireWrite := func(repoId sidecar.Id, path string, content []byte) {
		t.Helper()
		if err := write(evs, repoId, path, content); err != nil {
			t.Fatalf("the write of %s: %v", path, err)
		}
	}
	requireRead := func(repoId sidecar.Id, path string, content []byte, when string) {
		t.Helper()
		var held bytes.Buffer
		if _, err := evs.Repo(repoId).ReadHead(ctx, &sidecar.EvsReadArgs{Path: path, Fresh: true}, &held); err != nil {
			t.Fatalf("%s: the read of %s: %v", when, path, err)
		}
		if !bytes.Equal(held.Bytes(), content) {
			t.Fatalf("%s: %s reads %q", when, path, held.String())
		}
	}
	const burnerPath = "burner/cc/xq7"
	burner, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.MailBurner{Mailbox: mailboxId.Bytes(), Created: 1})
	if err != nil {
		t.Fatal(err)
	}
	requireWrite(repoId, "before.txt", textOf("before.txt"))
	requireWrite(ownListId, burnerPath, burner)
	requireWrite(ownListId, "notes.txt", []byte("not a record"))

	// the network, which another device of the Owner's founded with the hosted service
	limits("pro", true)
	laptop.api.SetLocalStore(networkId, false)
	laptop.api.SetStorageMoves(networkId, &sidecar.StorageServedMoves{Log: sidecar.StorageServedLogDevices, Files: sidecar.StorageServedFilesGo})
	founderHost, err := laptop.net.StartInstance("founder", &sidecartest.TestInstanceArgs{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(founderHost.Close)
	founder, err := founderHost.AddSidecarIn(networkId, nil)
	if err != nil {
		t.Fatal(err)
	}
	founderGkm, err := urDaemonGkmClient(founder)
	if err != nil {
		t.Fatal(err)
	}
	founded, err := engines.Bootstrap(ctx, &enginenet.BootstrapArgs{Sidecar: founder, Gkm: founderGkm, OwnerMemberId: ownerId}, nil)
	if err != nil {
		t.Fatalf("the founder's bootstrap: %v", err)
	}
	if startUrConfigFollower(founder, sidecar.NewNoopLogger()) == nil {
		t.Fatal("no follower started on the founder")
	}
	if _, err := founder.ConfigFollower().WaitStanding(ctx); err != nil {
		t.Fatal(err)
	}
	listId, err := engines.CreateRepo(ctx, &enginenet.CreateRepoArgs{Sidecar: founder, Gkm: founderGkm, Kind: protocol.RepoKind_REPO_KIND_MAILCFG})
	if err != nil {
		t.Fatalf("the network's address list: %v", err)
	}
	identity := running.Identity()
	if _, err := engines.PostStatement(ctx, founder, bridge.SignedType_SIGNED_SIDECAR_ADMIT, func(header *bridge.StatementHeader) proto.Message {
		return &protocol.SidecarAdmit{
			Header: header, NetworkId: networkId.Bytes(), SidecarId: identity.SidecarId.Bytes(),
			IdentityPublicKey: identity.IdentityPublicKey, IdentityAlg: "mldsa65-ed25519", MemberId: ownerId.Bytes(),
		}
	}); err != nil {
		t.Fatalf("the laptop's admission: %v", err)
	}
	if !joins {
		if _, err := engines.PostStatement(ctx, founder, bridge.SignedType_SIGNED_INDEXER_SET, func(header *bridge.StatementHeader) proto.Message {
			return &protocol.IndexerSet{Header: header, SidecarId: identity.SidecarId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_HOSTED}
		}); err != nil {
			t.Fatalf("the laptop's designation: %v", err)
		}
	}
	// the founder hands the laptop what the network holds already, once the laptop's ReaderKey is with the hosted service:
	// before that a delivery passes the laptop by and answers no error
	undelivered := []sidecar.Id{founded.ConfigRepoId, listId}
	deliver := func() {
		clients := testUrClientsOf(founder)
		group := clients.builtGroup()
		if group == nil || len(undelivered) == 0 {
			return
		}
		clients.stateLock.Lock()
		api := clients.api
		clients.stateLock.Unlock()
		if readerKey, err := api.ReaderKey(ctx, identity.SidecarId); err != nil || readerKey == nil {
			return
		}
		undelivered = slices.DeleteFunc(undelivered, func(repoId sidecar.Id) bool {
			return group.DeliverFirstWrap(ctx, repoId, identity.SidecarId) == nil
		})
	}
	hostedVersions := func(repoId sidecar.Id) uint64 {
		t.Helper()
		heads, err := engines.RefHeads(ctx, repoId)
		if err != nil {
			t.Fatal(err)
		}
		versions := uint64(0)
		for _, head := range heads {
			versions += head.GetVersion()
		}
		return versions
	}

	// each barrier holds the run once, until the test has read at it. The killed run's goroutine ends there
	type stopAt struct {
		name   string
		killed bool
		goOn   chan struct{}
	}
	barriers := []string{"storage_merge.sent.before", "storage_merge.sent.after", "storage_merge.posted.after"}
	hold, end := context.WithCancel(ctx)
	t.Cleanup(end)
	stops := make(chan *stopAt)
	seen := map[string]bool{}
	sidecar.SetTestHooks(&sidecar.TestHooks{Barrier: func(name string, key string) {
		if !slices.Contains(barriers, name) {
			return
		}
		at := &stopAt{name: name, goOn: make(chan struct{})}
		select {
		case stops <- at:
		case <-hold.Done():
			return
		}
		select {
		case <-at.goOn:
		case <-hold.Done():
			return
		}
		if at.killed {
			runtime.Goexit()
		}
	}})
	t.Cleanup(func() { sidecar.SetTestHooks(nil) })

	stop = laptop.passTime()
	defer func() { stop() }()
	var last error
	pause := func(when string) {
		t.Helper()
		select {
		case <-ctx.Done():
			t.Fatalf("%s: %v, %v (%+v)", when, ctx.Err(), last, running.StorageStatus())
		case <-time.After(20 * time.Millisecond):
		}
	}

	// the person compares the number that both devices show
	want, err := sidecar.SafetyNumber(founded.Bootstrap.GenesisChain[:], bridge.SigningKeyHash(identity.IdentityPublicKey))
	if err != nil {
		t.Fatal(err)
	}
	for joins && running.StoreJoinStatus().Joined == nil {
		for _, candidate := range running.StoreJoinStatus().Candidates {
			if candidate.Hosted && candidate.Verified && !candidate.Confirmed {
				if err := running.ConfirmStoreJoin(candidate.HolderId, want, sidecar.SidecarActConfirmed); err != nil {
					t.Fatalf("the laptop's join: %v (%+v)", err, candidate)
				}
			}
		}
		if err := engines.Sync(ctx, networkId); err != nil && ctx.Err() == nil {
			t.Fatal(err)
		}
		deliver()
		// the page is open, which hears of the plan
		_, _ = running.StorageMoves().Look(ctx)
		last = fmt.Errorf("%+v", running.StoreJoinStatus())
		pause("the join")
	}
	for !joins {
		number, err := running.StorageMergeNumber(ctx)
		if err == nil && number != "" {
			if number != want {
				t.Fatalf("the laptop shows %s, the founder %s", number, want)
			}
			if err = running.ConfirmStorageMergeNumber(ctx, number, sidecar.SidecarActConfirmed); err == nil {
				break
			}
		}
		last = err
		pause("the number to compare")
	}

	// what home takes after it opened again goes along
	between := make(chan error, 1)
	var migration *sidecar.SidecarMigration
	readHere := false
	for migration == nil || migration.State != sidecar.SidecarMigrationDone {
		select {
		case at := <-stops:
			if seen[at.name] {
				close(at.goOn)
				continue
			}
			seen[at.name] = true
			if !joins {
				// a laptop that joined uses the hosted store by now, and the run has its own for itself
				requireRead(repoId, "before.txt", textOf("before.txt"), at.name)
			}
			if versions := hostedVersions(repoId); versions == 0 {
				t.Fatalf("%s: the hosted store has no copy of the laptop's repo", at.name)
			}
			_, given := founder.ConfigFollower().VerifiedState().HostedStoreMerge(identity.SidecarId)
			if given && at.name != barriers[2] {
				t.Fatalf("%s: the network's log says that the laptop's store was given over", at.name)
			}
			if loses && at.name == barriers[2] {
				if err := sidecar.LoseStorageMigrationForTest(running, migration.MigrationId); err != nil {
					t.Fatal(err)
				}
			}
			running.Close()
			at.killed = true
			close(at.goOn)
			// open passes the time itself
			stop()
			if err := laptop.instance.Restart(); err != nil {
				t.Fatalf("%s: %v", at.name, err)
			}
			running, evs = open()
			stop = laptop.passTime()
			if at.name == barriers[0] && joins {
				between <- errors.New("nothing is written to a store that isn't in use")
			} else if at.name == barriers[0] {
				evs := evs
				go func() { between <- write(evs, repoId, "between.txt", textOf("between.txt")) }()
			}
			continue
		default:
		}
		// the hosted service and the founder hear of the log's new entries
		if err := engines.Sync(ctx, networkId); err != nil && ctx.Err() == nil {
			t.Fatal(err)
		}
		deliver()
		// the page is open, and asks again
		_, _ = running.StorageMoves().Look(ctx)
		if engine := running.StorageMigrations(); engine != nil {
			migrations, err := engine.List()
			if err != nil {
				t.Fatal(err)
			}
			for _, listed := range migrations {
				if listed.Second != nil {
					migration = listed
				}
			}
			if migration == nil {
				last = fmt.Errorf("none of the laptop's %d moves is a later device's", len(migrations))
			}
		}
		switch {
		case migration == nil:
		case migration.State == sidecar.SidecarMigrationFailed:
			t.Fatalf("the move ended at %s: %s", migration.Stage, migration.Error)
		case migration.Stage == sidecar.StorageMoveStageAsk:
			if joins && !readHere {
				// nothing moved yet, and the laptop reads its file where it is
				var held bytes.Buffer
				last = running.ReadKeptRepo(ctx, repoId, func(repo *sidecar.EvsRepo) error {
					_, err := repo.ReadHead(ctx, &sidecar.EvsReadArgs{Path: "before.txt"}, &held)
					return err
				})
				if last != nil {
					break
				}
				if readHere = true; !bytes.Equal(held.Bytes(), textOf("before.txt")) {
					t.Fatalf("before its yes the laptop reads %q", held.String())
				}
			}
			// the person's yes on this device, and again for whoever could read more there
			_, last = running.StorageMoves().ApproveSecond(ctx, migration.MigrationId,
				sidecar.StorageSecondNames{ReaderNames: migration.ReaderNames, DepositingNames: migration.DepositingNames}, sidecar.SidecarActConfirmed, nil)
		}
		pause("the merge")
	}
	for _, name := range barriers {
		if !seen[name] {
			t.Errorf("the change-over did not pass %s", name)
		}
	}

	// both logs' words: the store was given over once, in this move, and the laptop's turn is over
	if err := founder.ConfigFollower().Client().CatchUp(ctx); err != nil {
		t.Fatal(err)
	}
	state := founder.ConfigFollower().VerifiedState()
	merges := state.HostedStoreMerges()
	if len(merges) != 1 || merges[0].MigrationId != migration.MigrationId || merges[0].SidecarId != identity.SidecarId || merges[0].EndedAt == 0 {
		t.Fatalf("the network's log holds the entries %+v", merges)
	}
	if source, moving := state.HostedStorageSource(); moving {
		t.Fatalf("storage is still to come from %s", source.SidecarId)
	}
	if listed, err := running.StorageMigrations().List(); err != nil || len(listed) != 1 {
		t.Fatalf("the laptop keeps %d records of one move: %v", len(listed), err)
	}
	if migration.Second.Rebuilt != loses {
		t.Fatalf("the record was made anew: %t", migration.Second.Rebuilt)
	}
	for _, repo := range migration.Repos {
		if repo.Step != sidecar.SidecarMigrationStepFreed {
			t.Errorf("repo %s is at %q", repo.RepoId, repo.Step)
		}
	}
	// what the network has once was brought together, and what no list can take stayed on the laptop
	acl, err := state.Acl()
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[protocol.RepoKind]int{}
	for _, pair := range migration.Second.Pairs {
		kinds[pair.Kind] += 1
		if !pair.Compared || acl.Repo(pair.WithRepoId).GetKind() != pair.Kind {
			t.Errorf("the pair %+v was not brought together", *pair)
		}
		switch pair.Kind {
		case protocol.RepoKind_REPO_KIND_MAILCFG:
			if pair.RepoId != ownListId || pair.WithRepoId != listId || pair.BehindCount != 1 {
				t.Errorf("the address lists are %+v", *pair)
			}
		case protocol.RepoKind_REPO_KIND_VAULT:
			// each device began one for the person's sessions by itself
			if pair.BehindCount != 0 || !bytes.Equal(acl.Repo(pair.WithRepoId).GetOwnerMemberId(), ownerId.Bytes()) {
				t.Errorf("the vaults are %+v", *pair)
			}
		}
	}
	if len(kinds) != 2 || kinds[protocol.RepoKind_REPO_KIND_MAILCFG] != 1 || kinds[protocol.RepoKind_REPO_KIND_VAULT] != 1 {
		t.Fatalf("the pairs are of the kinds %v", kinds)
	}
	for running.StorageStatus().Mode != string(sidecar.StorageModeHosted) {
		pause("the change to the hosted store")
	}
	// what followed the laptop's own log ended with it, and its clients too
	if evs = running.EvsClient(); evs == nil {
		t.Fatal("the laptop has no file client after the merge")
	}
	if err := <-between; err != nil {
		// home was closed by then, or killed, and told the writer so
		requireWrite(repoId, "between.txt", textOf("between.txt"))
	}
	moved := hostedVersions(repoId)
	requireWrite(repoId, "after.txt", textOf("after.txt"))
	if versions := hostedVersions(repoId); versions <= moved {
		t.Fatalf("a write after the merge left the hosted store at %d versions", versions)
	}
	stop()
	if err := laptop.instance.Restart(); err != nil {
		t.Fatal(err)
	}
	_, evs = open()
	for _, path := range []string{"before.txt", "between.txt", "after.txt"} {
		requireRead(repoId, path, textOf(path), "after the merge")
	}
	requireRead(listId, burnerPath, burner, "after the merge")

	// the laptop is sold and its person removes it. The other device, which never read these files before, reads what the
	// laptop brought in and goes on writing (decision 1439)
	if _, err := engines.PostStatement(ctx, founder, bridge.SignedType_SIGNED_SIDECAR_REVOKE, func(header *bridge.StatementHeader) proto.Message {
		return &bridge.SidecarRevoke{Header: header, SidecarId: identity.SidecarId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED}
	}); err != nil {
		t.Fatalf("the laptop's removal: %v", err)
	}
	if err := founder.ConfigFollower().Client().CatchUp(ctx); err != nil {
		t.Fatal(err)
	}
	if row := founder.ConfigFollower().VerifiedState().SidecarRow(identity.SidecarId); row.GetRevokedAt() == 0 {
		t.Fatal("the laptop is still in the network")
	}
	if err := engines.Sync(ctx, networkId); err != nil {
		t.Fatal(err)
	}
	others, err := urDaemonEvsClient(founder)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"before.txt", "between.txt", "after.txt"} {
		var held bytes.Buffer
		if _, err := others.Repo(repoId).ReadHead(ctx, &sidecar.EvsReadArgs{Path: path, Fresh: true}, &held); err != nil || !bytes.Equal(held.Bytes(), textOf(path)) {
			t.Fatalf("the other device reads %s as %q: %v", path, held.String(), err)
		}
	}
	if err := write(others, repoId, "later.txt", textOf("later.txt")); err != nil {
		t.Fatalf("the other device's write: %v", err)
	}
}
