//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

// A mount that goes on past an export's import (evs_local_imported.go).

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A mount that applied versions past an export goes on with the repo the export brought back: its branch stands at the
// tip the export held, and the commits past it are kept, listed and written out as a bundle. The import starts it again
// once.
func TestEvsLocalSyncGoesOnPastAnImport(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	c1 := publisher.commit(map[string]string{"plan.md": "plan one\n"})
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	world := publisher.writer.world
	export := world.snapshot()
	version, chain := world.head()
	c2 := publisher.commit(map[string]string{"plan.md": "plan after the export\n"}, c1)
	if _, err := publisher.publish("main", &c2); err != nil {
		t.Fatal(err)
	}
	device := newEvsTestDevice(t, publisher, "device b")
	device.replay("main")
	if local := device.local("refs/heads/main"); local == nil || *local != c2 {
		t.Fatalf("main before the import is %v", local)
	}

	// the export is back, and the device took its import (evs_imported_test.go)
	world.restore(export)
	mainId := publisher.ref("main").refId
	pins, genesis := device.test.client.pins, sha256.Sum256([]byte("the source store's Genesis"))
	at := device.test.client.clock.Now()
	taken := &EvsImportTaken{
		MigrationId: evsTestId("migration"), SourceGenesisSha256: genesis[:], ExportTime: time.Date(2026, time.March, 2, 9, 0, 0, 0, time.UTC),
		At: at, Settled: true, Losses: []*EvsImportLoss{{RefId: mainId, FromVersion: version + 1, Version: version}},
	}
	if err := pins.keepImport(world.repoId, taken); err != nil {
		t.Fatal(err)
	}
	if err := pins.lowerByReseed(&EvsPin{RepoId: world.repoId, RefId: mainId, Version: version, Chain: chain, PinnedAt: at}, taken.MigrationId.Bytes(), at, 1); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		device.replay("main")
		if local := device.local("refs/heads/main"); local == nil || *local != c1 {
			t.Fatalf("main after the import is %v", local)
		}
	}
	if ref := device.ref("main"); ref.Version != version || !evsOidEqual(ref.Tip, &c1) || ref.StuckAt != 0 {
		t.Errorf("the record after the import: %+v", ref)
	}
	if kept := device.local(evsLocalKeptRef(taken.MigrationId, mainId)); kept == nil || *kept != c2 {
		t.Errorf("the commits past the export are kept at %v", kept)
	}
	if alarms := device.alarms(); len(alarms) != 0 {
		t.Errorf("an import alarmed: %+v", alarms)
	}
	records, _, err := device.test.client.writeQueue().aside()
	if err != nil || len(records) != 1 || records[0].Kind != EvsQueueKindGit || records[0].Git.New != c2.String() {
		t.Fatalf("the git pushes set aside: %+v %v", records, err)
	}
	if imports, err := pins.Imports(world.repoId); err != nil || imports[0].KeptCount != 1 {
		t.Errorf("what the import says is kept: %+v %v", imports, err)
	}
	bundle := filepath.Join(t.TempDir(), "kept.bundle")
	if written, err := device.mounts.bundleGit(t.Context(), bundle, records); err != nil || written == nil || written.Unread[0] != nil {
		t.Fatalf("no bundle: %+v %v", written, err)
	}
	if heads := evsTestGit(t, device.mount.BareDir, "bundle", "list-heads", bundle); !strings.Contains(heads, c2.String()) {
		t.Errorf("the bundle holds %q", heads)
	}
}

// A mount whose replay stopped part way applied more than the device has pinned. An import of an export between the two
// lowers no pin, and is a loss of what the mount applied past it all the same: the mount goes on in the store in use, its
// tip kept.
func TestEvsLocalSyncGoesOnPastAnImportBelowWhatItApplied(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	world := publisher.writer.world
	publish := func(content string, parents ...EvsGitOid) EvsGitOid {
		t.Helper()
		oid := publisher.commit(map[string]string{"plan.md": content}, parents...)
		if _, err := publisher.publish("main", &oid); err != nil {
			t.Fatal(err)
		}
		return oid
	}
	c1 := publish("plan one\n")
	export := world.snapshot()
	version, chain := world.head()
	site, admin := &evsImportedTestSite{world: world}, evsMovedTestAdmin(world)
	test := evsTestReaderThrough(t, world, site, newEvsTestStore(t), world.gkm, evsTestId("device b"))
	mounts, err := NewEvsMounts(test.client, t.TempDir(), evsTestGitRunner(t))
	if err != nil {
		t.Fatal(err)
	}
	mount, err := mounts.Add(t.Context(), world.repoId, &EvsMountArgs{AgentLabel: "device b"})
	if err != nil {
		t.Fatal(err)
	}
	device := &evsTestDevice{t: t, publisher: publisher, test: test, mounts: mounts, mount: mount, engine: mount.Sync()}
	device.replay("main")

	// two more versions, of which the mount applied one and pinned none
	c2 := publish("plan after the export\n", c1)
	publish("plan after the export, again\n", c2)
	mainId := publisher.ref("main").refId
	func() {
		release, err := device.engine.takeReplaySlot(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		if _, err := device.engine.replayWithSlot(t.Context(), mainId, version+1, map[Id]bool{}); err != nil {
			t.Fatal(err)
		}
	}()
	pins := test.client.pins
	if pin, held, err := pins.Pin(world.repoId, mainId); err != nil || !held || pin.Version != version || device.ref("main").Version != version+1 {
		t.Fatalf("the mount stands at %+v with the pin %+v, %v", device.ref("main"), pin, err)
	}

	check := &evsImportedTestCase{
		world: world, site: site, admin: admin, export: export, version: version, chain: chain,
		at: time.Date(2026, time.March, 2, 9, 0, 0, 0, time.UTC),
	}
	check.bringBack(t, check.admin)
	for range 2 {
		device.replay("main")
		if local := device.local("refs/heads/main"); local == nil || *local != c1 {
			t.Fatalf("main after the import is %v, want %v", local, c1)
		}
	}
	if ref := device.ref("main"); ref.Version != version || !evsOidEqual(ref.Tip, &c1) {
		t.Errorf("the record after the import: %+v", ref)
	}
	if kept := device.local(evsLocalKeptRef(evsTestId("migration"), mainId)); kept == nil || *kept != c2 {
		t.Errorf("the commits past the export are kept at %v, want %v", kept, c2)
	}
	imports, err := pins.Imports(world.repoId)
	if err != nil || len(imports) != 1 || !imports[0].Settled || imports[0].KeptCount != 1 || len(imports[0].Losses) != 1 ||
		imports[0].Losses[0].FromVersion != version+1 || imports[0].Losses[0].Version != version {
		t.Errorf("the import as the device took it: %+v %v", imports, err)
	}
	if pin, _, err := pins.Pin(world.repoId, mainId); err != nil || pin.Version != version {
		t.Errorf("the pin after the import: %+v %v", pin, err)
	}
	if alarms := device.alarms(); len(alarms) != 0 {
		t.Errorf("an import alarmed: %+v", alarms)
	}
}

// The import migration, of an export that ends the ref of name at version with chain where the device had read it to
// from, as the device settled it.
func evsLocalImportedTestTake(t *testing.T, device *evsTestDevice, name string, migration string, from uint64, version uint64, chain [sha256.Size]byte) *EvsImportTaken {
	t.Helper()
	client, repoId, refId := device.test.client, device.publisher.writer.world.repoId, device.publisher.ref(name).refId
	genesis, at := sha256.Sum256([]byte("the source of "+migration)), client.clock.Now()
	taken := &EvsImportTaken{
		MigrationId: evsTestId(migration), SourceGenesisSha256: genesis[:], ExportTime: time.Date(2026, time.March, 2, 9, 0, 0, 0, time.UTC),
		At: at, Settled: true, Losses: []*EvsImportLoss{{RefId: refId, FromVersion: from, Version: version}},
	}
	if err := client.pins.keepImport(repoId, taken); err != nil {
		t.Fatal(err)
	}
	pin := &EvsPin{RepoId: repoId, RefId: refId, Version: version, Chain: chain, PinnedAt: at}
	if err := client.pins.lowerByReseed(pin, taken.MigrationId.Bytes(), at, 1); err != nil {
		t.Fatal(err)
	}
	return taken
}

// The publisher as another device of the store in use, which knows nothing of the store before it.
func evsLocalImportedTestPublisher(t *testing.T, publisher *evsTestPublisher) {
	t.Helper()
	writer := publisher.writer
	args := writer.test.client.args
	writer.test = newEvsTestClient(t, writer.server, newEvsTestStore(t))
	writer.test.client.args.Gkm, writer.test.client.args.Config = args.Gkm, args.Config
	writer.test.client.args.Sign, writer.test.client.args.Identity = args.Sign, args.Identity
	writer.repo = writer.test.client.Repo(writer.world.repoId)
}

// A mount that replayed nothing while two imports came, the second of an export past the version it applied, is held to
// both: its branch goes on in the store in use, and its tip is kept under the import that took it, once. What it then
// counts for the first leaves the second the newest.
func TestEvsLocalSyncGoesOnPastTwoImports(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	world := publisher.writer.world
	publish := func(content string, parents ...EvsGitOid) EvsGitOid {
		t.Helper()
		oid := publisher.commit(map[string]string{"plan.md": content}, parents...)
		if _, err := publisher.publish("main", &oid); err != nil {
			t.Fatal(err)
		}
		return oid
	}
	c1 := publish("plan one\n")
	export := world.snapshot()
	version, chain := world.head()
	lost := publish("plan after the export, again\n", publish("plan after the export\n", c1))
	device := newEvsTestDevice(t, publisher, "device b")
	device.replay("main")

	// the first import, and what the store it came into went on with to the second export and past it
	world.restore(export)
	evsLocalImportedTestPublisher(t, publisher)
	publisher.apply("main", version, &c1)
	first := evsLocalImportedTestTake(t, device, "main", "first migration", version+2, version, chain)
	tip := c1
	for _, content := range []string{"plan two\n", "plan three\n", "plan four\n"} {
		tip = publish(content, tip)
	}
	export = world.snapshot()
	secondVersion, secondChain := world.head()
	publish("plan after the second export\n", tip)
	from, fromChain := world.head()
	pins, mainId := device.test.client.pins, publisher.ref("main").refId
	if err := pins.Raise(&EvsPin{RepoId: world.repoId, RefId: mainId, Version: from, Chain: fromChain}); err != nil {
		t.Fatal(err)
	}
	world.restore(export)
	second := evsLocalImportedTestTake(t, device, "main", "second migration", from, secondVersion, secondChain)

	for range 2 {
		device.replay("main")
		if local := device.local("refs/heads/main"); local == nil || *local != tip {
			t.Fatalf("main after two imports is %v, want %v", local, tip)
		}
	}
	if ref := device.ref("main"); ref.Version != secondVersion || ref.ImportId == nil || *ref.ImportId != second.MigrationId {
		t.Errorf("the record after two imports: %+v", ref)
	}
	if kept := device.local(evsLocalKeptRef(first.MigrationId, mainId)); kept == nil || *kept != lost {
		t.Errorf("the commits past the first export are kept at %v", kept)
	}
	records, _, err := device.test.client.writeQueue().aside()
	if err != nil || len(records) != 1 || records[0].Git.New != lost.String() || records[0].Kept.MigrationId != first.MigrationId {
		t.Errorf("the git pushes set aside: %+v %v", records, err)
	}
	if imports, err := pins.Imports(world.repoId); err != nil || len(imports) != 2 || imports[0].MigrationId != first.MigrationId || imports[0].KeptCount != 1 || imports[1].KeptCount != 0 {
		t.Errorf("what the imports say is kept: %+v %v", imports, err)
	}
	if alarms := device.alarms(); len(alarms) != 0 {
		t.Errorf("two imports alarmed: %+v", alarms)
	}
}

// A stop after a tip is kept aside and before the import counts it leaves the count to the next replay, which keeps the
// tip no second time.
func TestEvsLocalSyncCountsATipKeptBeforeAStop(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	world := publisher.writer.world
	c1 := publisher.commit(map[string]string{"plan.md": "plan one\n"})
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	export := world.snapshot()
	version, chain := world.head()
	c2 := publisher.commit(map[string]string{"plan.md": "plan after the export\n"}, c1)
	if _, err := publisher.publish("main", &c2); err != nil {
		t.Fatal(err)
	}
	device := newEvsTestDevice(t, publisher, "device b")
	device.replay("main")
	before := device.ref("main")
	world.restore(export)
	taken := evsLocalImportedTestTake(t, device, "main", "migration", version+1, version, chain)
	pins := device.test.client.pins
	for range 2 {
		device.replay("main")
		if imports, err := pins.Imports(world.repoId); err != nil || imports[0].KeptCount != 1 {
			t.Fatalf("what the import says is kept: %+v %v", imports, err)
		}
		// as the stop leaves it
		if err := pins.keepImport(world.repoId, taken); err != nil {
			t.Fatal(err)
		}
		if err := device.engine.state.writeGitRef(before); err != nil {
			t.Fatal(err)
		}
	}
	if records, _, err := device.test.client.writeQueue().aside(); err != nil || len(records) != 1 {
		t.Errorf("the git pushes set aside: %+v %v", records, err)
	}
}

// The tips a mount keeps of many refs at once are each counted once, and an import settled meanwhile stands beside them.
func TestEvsImportCountsTheTipsKeptAtOnce(t *testing.T) {
	const refCount = 16
	client := newEvsTestClient(t, http.NotFoundHandler(), newEvsTestStore(t)).client
	repoId, taken := evsTestId("repo"), &EvsImportTaken{MigrationId: evsTestId("first migration"), Settled: true}
	for index := range refCount {
		taken.Losses = append(taken.Losses, &EvsImportLoss{RefId: evsTestId(fmt.Sprint("ref ", index)), FromVersion: 2, Version: 1})
	}
	if err := client.pins.keepImport(repoId, taken); err != nil {
		t.Fatal(err)
	}
	start, done := make(chan struct{}), make(chan error)
	for _, loss := range taken.Losses {
		go func() {
			<-start
			err := client.pins.countKeptTip(repoId, taken.MigrationId, loss.RefId)
			done <- errors.Join(err, client.pins.countKeptTip(repoId, taken.MigrationId, loss.RefId))
		}()
	}
	go func() {
		<-start
		done <- client.pins.keepImport(repoId, &EvsImportTaken{MigrationId: evsTestId("second migration"), Settled: true})
	}()
	close(start)
	for range refCount + 1 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	if imports, err := client.pins.Imports(repoId); err != nil || len(imports) != 2 || imports[0].KeptCount != refCount {
		t.Errorf("the imports: %+v %v", imports, err)
	}
}

// A branch the export did not hold goes from the mount as after its deletion, and its tip is kept, listed and counted;
// nothing the mount holds says any more that evs has its commits. Made again in the store in use, it is applied from its
// start, and nothing of it is kept aside.
func TestEvsLocalSyncLetsGoOfABranchTheExportDidNotHold(t *testing.T) {
	publisher := newEvsTestPublisher(t)
	c1 := publisher.commit(map[string]string{"plan.md": "plan one\n"})
	if _, err := publisher.publish("main", &c1); err != nil {
		t.Fatal(err)
	}
	world := publisher.writer.world
	branch := world.otherRef([]byte("feature"))
	none := branch.snapshot()
	c2 := publisher.commit(map[string]string{"plan.md": "plan on a branch\n"}, c1)
	if _, err := publisher.publish("feature", &c2); err != nil {
		t.Fatal(err)
	}
	device := newEvsTestDevice(t, publisher, "device b")
	device.replay("main")
	device.replay("feature")
	refId := publisher.ref("feature").refId
	if local := device.local("refs/heads/feature"); local == nil || *local != c2 {
		t.Fatalf("the branch before the import is %v", local)
	}

	branch.restore(none)
	taken := evsLocalImportedTestTake(t, device, "feature", "migration", 1, 0, EvsChainStart(world.repoId, refId))
	for range 2 {
		device.replay("feature")
		if local := device.local("refs/heads/feature"); local != nil {
			t.Fatalf("the branch after the import is %v", local)
		}
	}
	if ref := device.ref("feature"); ref.Version != 0 || ref.Tip != nil || ref.AppliedTip != nil {
		t.Errorf("the record after the import: %+v", ref)
	}
	if held := device.local(evsLocalEvsRefPrefix + evsUrlId(refId)); held != nil {
		t.Errorf("the mount says evs holds %v", held)
	}
	if kept := device.local(evsLocalKeptRef(taken.MigrationId, refId)); kept == nil || *kept != c2 {
		t.Errorf("the branch's commits are kept at %v", kept)
	}
	if local := device.local("refs/heads/main"); local == nil || *local != c1 {
		t.Errorf("main after the import is %v", local)
	}

	// the publisher knows of the branch what the store does
	evsLocalImportedTestPublisher(t, publisher)
	delete(publisher.refs, "feature")
	delete(publisher.state.refs, refId)
	evsTestGit(t, publisher.mount.repo.BareDir, "update-ref", "-d", evsLocalEvsRefPrefix+evsUrlId(refId))
	c3 := publisher.commit(map[string]string{"plan.md": "plan on a branch made again\n"}, c1)
	if _, err := publisher.publish("feature", &c3); err != nil {
		t.Fatal(err)
	}
	device.replay("feature")
	if local := device.local("refs/heads/feature"); local == nil || *local != c3 {
		t.Errorf("the branch made again is %v", local)
	}
	records, _, err := device.test.client.writeQueue().aside()
	if err != nil || len(records) != 1 || records[0].Git.New != c2.String() || string(records[0].RefName) != "feature" {
		t.Errorf("the git pushes set aside: %+v %v", records, err)
	}
	if imports, err := device.test.client.pins.Imports(world.repoId); err != nil || imports[0].KeptCount != 1 {
		t.Errorf("what the import says is kept: %+v %v", imports, err)
	}
	if alarms := device.alarms(); len(alarms) != 0 {
		t.Errorf("an import alarmed: %+v", alarms)
	}
}
