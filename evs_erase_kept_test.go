//go:build !sidecar_http && !ios_extension

package sidecar

// The erasures a device keeps past an export, and sends again after its import (evs_erase_kept.go).

import (
	"bytes"
	"crypto/sha256"
	"runtime"
	"slices"
	"sync"
	"testing"
)

// The ERASEs a device holds that the export predates go to the store in use again as the device meets the import, once
// each and oldest first, whoever committed them; one the holder refuses is tried again; a device that is no repo admin
// keeps them.
func TestEvsImportSendsTheErasuresItPredatesAgain(t *testing.T) {
	check := newEvsImportedTestCase(t)
	world := check.world
	key := func(index uint16) *EvsErasedKey { return &EvsErasedKey{SlotId: evsTestId("slot"), KeyIndex: index} }
	erasureRefId := EvsErasureRefId(world.repoId)
	hold := func(device *evsTestClient) {
		t.Helper()
		device.client.Repo(world.repoId).holdErasures(
			&EvsErasure{Version: 2, ErasureId: evsTestId("second"), Keys: []*EvsErasedKey{key(2), key(3)}, Complete: true},
			&EvsErasure{Version: 1, ErasureId: evsTestId("first"), Keys: []*EvsErasedKey{key(1)}, Note: []byte("note"), Complete: true},
		)
		if err := device.client.pins.Raise(&EvsPin{RepoId: world.repoId, RefId: erasureRefId, Version: 2, Chain: sha256.Sum256([]byte("erasures"))}); err != nil {
			t.Fatal(err)
		}
	}
	reader := check.device(t, newEvsTestStore(t))
	hold(reader)
	store := newEvsTestStore(t)
	eraser := func() *evsTestClient {
		device := evsTestReaderThrough(t, world, check.site, store, newEvsTestWriteGkm(), check.admin.sidecarId)
		device.client.args.Sign = check.admin.sign
		device.client.settings.ImportedAgainInterval = 0
		return device
	}
	device := eraser()
	if _, _, err := evsTestRead(t, device, world, "a.txt"); err != nil {
		t.Fatal(err)
	}
	hold(device)
	check.bringBack(t, check.admin)

	if _, _, err := evsTestRead(t, reader, world, "a.txt"); err != nil {
		t.Fatal(err)
	}
	if erases := check.site.erases(); len(erases) != 0 {
		t.Fatalf("a device that is no admin sent %d erasures", len(erases))
	}
	if due, err := reader.client.pins.erasures(evsDueErasureDirectory, world.repoId); err != nil || len(due) != 2 {
		t.Fatalf("a device that is no admin keeps %d erasures: %v", len(due), err)
	}

	check.site.refuse(true)
	if got, _, err := evsTestRead(t, device, world, "a.txt"); err != nil || string(got) != "a 2" {
		t.Fatalf("a read while the holder refuses the erasures: %q %v", got, err)
	}
	if due, err := device.client.pins.erasures(evsDueErasureDirectory, world.repoId); err != nil || len(due) != 2 {
		t.Fatalf("%d erasures wait after a refusal: %v", len(due), err)
	}
	check.site.refuse(false)
	// started again before they went
	device = eraser()
	for range 2 {
		if _, _, err := evsTestRead(t, device, world, "a.txt"); err != nil {
			t.Fatal(err)
		}
	}
	erases := check.site.erases()
	if len(erases) != 2 || len(erases[0]) != 1 || *erases[0][0] != *key(1) || len(erases[1]) != 2 || *erases[1][0] != *key(2) || *erases[1][1] != *key(3) {
		t.Fatalf("the erasures sent again: %+v", erases)
	}
	if due, err := device.client.pins.erasures(evsDueErasureDirectory, world.repoId); err != nil || len(due) != 0 {
		t.Errorf("%d erasures still wait: %v", len(due), err)
	}
}

// A shred leaves nothing of the repo's erasures on the device, those that wait after an import included.
func TestEvsErasuresKeptGoWithTheRepo(t *testing.T) {
	check := newEvsImportedTestCase(t)
	world := check.world
	client := check.device(t, newEvsTestStore(t)).client
	pins := client.pins
	for version := uint64(1); version <= 2; version += 1 {
		if err := pins.holdErasures(world.repoId, []*EvsErasure{{Version: version, ErasureId: evsTestId("erasure"), Complete: true}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := dueEvsErasures(client, world.repoId, 1); err != nil {
		t.Fatal(err)
	}
	if err := pins.Forget(world.repoId); err != nil {
		t.Fatal(err)
	}
	for _, directory := range []string{evsHeldErasureDirectory, evsDueErasureDirectory} {
		if held, err := pins.erasures(directory, world.repoId); err != nil || len(held) != 0 {
			t.Errorf("%s holds %d erasures of a repo that is gone: %v", directory, len(held), err)
		}
	}
}

// A second older import while the ERASEs of the first still wait: the store in use numbers its ERASEs anew, so each
// import has a version 1 of its own, and both ERASEs go to the store, neither in the other's place. One moved again
// after a stop part way is the same one, and goes once.
func TestEvsASecondImportKeepsTheErasuresThatStillWait(t *testing.T) {
	check := newEvsImportedTestCase(t)
	world := check.world
	client := check.device(t, newEvsTestStore(t)).client
	pins := client.pins
	erasure := func(name string, index uint16) *EvsErasure {
		return &EvsErasure{
			Version: 1, ErasureId: evsTestId(name), Keys: []*EvsErasedKey{{SlotId: evsTestId("slot"), KeyIndex: index}}, Complete: true,
		}
	}
	for index, name := range []string{"before the first import", "between the imports", "between the imports"} {
		if err := pins.holdErasures(world.repoId, []*EvsErasure{erasure(name, uint16(min(index, 1)))}); err != nil {
			t.Fatal(err)
		}
		if err := dueEvsErasures(client, world.repoId, 0); err != nil {
			t.Fatal(err)
		}
	}
	due, err := pins.erasures(evsDueErasureDirectory, world.repoId)
	if err != nil || len(due) != 2 {
		t.Fatalf("%d erasures wait after two imports: %v", len(due), err)
	}
	for index, waiting := range due {
		if len(waiting.Keys) != 1 || waiting.Keys[0].KeyIndex != uint16(index) {
			t.Errorf("the erasure that waits at %d: %+v", index, waiting)
		}
	}
	if held, err := pins.erasures(evsHeldErasureDirectory, world.repoId); err != nil || len(held) != 0 {
		t.Errorf("%d erasures are held after they fell due: %v", len(held), err)
	}
	if err := pins.Forget(world.repoId); err != nil {
		t.Fatal(err)
	}
	if left, err := pins.erasures(evsDueErasureDirectory, world.repoId); err != nil || len(left) != 0 {
		t.Errorf("%d erasures of a repo that is gone wait: %v", len(left), err)
	}
}

// An ERASE this device committed raises no pin before a read of its ref, so an export taken just before it leaves every
// pin where it stood: the ERASE goes to the store in use again all the same, once, and nothing reads as lost.
func TestEvsImportSendsAnErasureNoPinTellsOf(t *testing.T) {
	check := newEvsImportedTestCase(t)
	world := check.world
	check.export = world.snapshot()
	check.version, check.chain = world.head()
	device := evsTestReaderThrough(t, world, check.site, newEvsTestStore(t), newEvsTestWriteGkm(), check.admin.sidecarId)
	device.client.args.Sign = check.admin.sign
	if _, _, err := evsTestRead(t, device, world, "a.txt"); err != nil {
		t.Fatal(err)
	}
	erased := &EvsErasedKey{SlotId: evsTestId("slot"), KeyIndex: 1}
	device.client.Repo(world.repoId).holdErasures(&EvsErasure{
		Version: 1, ErasureId: evsTestId("erasure"), Keys: []*EvsErasedKey{erased}, Complete: true,
	})
	check.bringBack(t, check.admin)
	for range 2 {
		if _, _, err := evsTestRead(t, device, world, "a.txt"); err != nil {
			t.Fatal(err)
		}
	}
	if erases := check.site.erases(); len(erases) != 1 || len(erases[0]) != 1 || *erases[0][0] != *erased {
		t.Errorf("the erasures sent again: %+v", erases)
	}
	imports, err := device.client.pins.Imports(world.repoId)
	if err != nil || len(imports) != 1 || !imports[0].Settled || len(imports[0].Losses) != 0 {
		t.Errorf("what is held of the import: %+v %v", imports, err)
	}
}

// A store brought back takes the versions past its export anew. The ERASE it takes at a version is held beside the one
// the store before took there, and what waits of one import stays beside what the next makes due; the ERASE a device
// sent and then read is one.
func TestEvsErasuresOfOneVersionAreEachKept(t *testing.T) {
	check := newEvsImportedTestCase(t)
	repoId := check.world.repoId
	client := check.device(t, newEvsTestStore(t)).client
	pins := client.pins
	keys := []*EvsErasedKey{{SlotId: evsTestId("slot"), KeyIndex: 1}, {SlotId: evsTestId("slot"), KeyIndex: 2}}
	before := &EvsErasure{Version: 2, ErasureId: evsTestId("before"), Keys: keys, Complete: true}
	read := &EvsErasure{Version: 2, ErasureId: evsTestId("before"), Keys: []*EvsErasedKey{keys[1], keys[0]}, Complete: true, Note: []byte{}}
	since := &EvsErasure{Version: 2, ErasureId: evsTestId("since"), Keys: keys, Complete: true}
	hold := func(erasure *EvsErasure) {
		t.Helper()
		if err := pins.holdErasures(repoId, []*EvsErasure{erasure}); err != nil {
			t.Fatal(err)
		}
	}
	count := func(directory string, want int) {
		t.Helper()
		if held, err := pins.erasures(directory, repoId); err != nil || len(held) != want {
			t.Fatalf("%s holds %d erasures, not %d: %v", directory, len(held), want, err)
		}
	}
	hold(before)
	hold(read)
	count(evsHeldErasureDirectory, 1)
	hold(since)
	count(evsHeldErasureDirectory, 2)

	if err := pins.Forget(repoId); err != nil {
		t.Fatal(err)
	}
	for _, erasure := range []*EvsErasure{before, since} {
		hold(erasure)
		if err := dueEvsErasures(client, repoId, 1); err != nil {
			t.Fatal(err)
		}
	}
	count(evsHeldErasureDirectory, 0)
	count(evsDueErasureDirectory, 2)
}

// Two exports of one store are brought in, one after the other: the first from before the erased version, whose store has
// nothing of it to destroy, the second from between that version and its ERASE. The ERASE goes to the second store too.
func TestEvsImportAfterAnotherSendsTheErasuresItPredates(t *testing.T) {
	check := newEvsImportedTestCase(t)
	repoId := check.world.repoId
	device := evsTestReaderThrough(t, check.world, check.site, newEvsTestStore(t), newEvsTestWriteGkm(), check.admin.sidecarId)
	device.client.args.Sign = check.admin.sign
	pins := device.client.pins
	// a read before anything opened the pins finds no erasure due, and leaves them to the first that needs them
	reapplyEvsErasures(t.Context(), device.client, repoId)
	if pins.bound.Load() {
		t.Fatal("a look for due erasures opened the pins")
	}
	erased := &EvsErasedKey{SlotId: evsTestId("slot"), KeyIndex: 1}
	device.client.Repo(repoId).holdErasures(&EvsErasure{Version: 5, ErasureId: evsTestId("erasure"), Keys: []*EvsErasedKey{erased}, Complete: true})
	bringIn := func(export string) {
		t.Helper()
		if err := pins.keepImport(repoId, &EvsImportTaken{MigrationId: evsTestId(export), At: check.at, Settled: true}); err != nil {
			t.Fatal(err)
		}
		if err := dueEvsErasures(device.client, repoId, 0); err != nil {
			t.Fatal(err)
		}
		reapplyEvsErasures(t.Context(), device.client, repoId)
		if due, err := pins.erasures(evsDueErasureDirectory, repoId); err != nil || len(due) != 0 {
			t.Fatalf("%s: %d erasures still wait: %v", export, len(due), err)
		}
	}
	check.site.eraseNothing(true)
	bringIn("the older export")
	if erases := check.site.erases(); len(erases) != 0 {
		t.Fatalf("the older export's store took %d erasures", len(erases))
	}
	if keys, err := pins.erasedKeys(repoId); err != nil || !keys[*erased] {
		t.Fatalf("the key reads as never erased: %v", err)
	}
	check.site.eraseNothing(false)
	bringIn("the newer export")
	if erases := check.site.erases(); len(erases) != 1 || len(erases[0]) != 1 || *erases[0][0] != *erased {
		t.Fatalf("the erasures the newer export's store took: %+v", erases)
	}
}

// Each store brought back numbers its ERASEs past its own export's, so once one was settled a held ERASE's version tells
// nothing past where that export ended: one of the store before it, and one of the store it left in use, both go to the
// store a second import leaves, although that export's erasure ref ends past both of their versions.
func TestEvsImportsSendTheErasuresAnotherStoreNumbered(t *testing.T) {
	check := newEvsImportedTestCase(t)
	client := check.device(t, newEvsTestStore(t)).client
	pins, repoId := client.pins, evsTestId("a repo brought in twice")
	held := func(version uint64, name string) []*EvsErasure {
		return []*EvsErasure{{Version: version, ErasureId: evsTestId(name), Keys: []*EvsErasedKey{{SlotId: evsTestId(name)}}, Complete: true}}
	}
	settle := func(migration string, erasureVersion uint64, want ...uint64) {
		t.Helper()
		if err := dueEvsErasures(client, repoId, erasureVersion); err != nil {
			t.Fatal(err)
		}
		if err := pins.keepImport(repoId, &EvsImportTaken{
			MigrationId: evsTestId(migration), SourceGenesisSha256: evsTestBytes(migration, sha256.Size), At: check.at, Settled: true, ErasureVersion: erasureVersion,
		}); err != nil {
			t.Fatal(err)
		}
		names, due, err := pins.dueErasures(repoId)
		versions := []uint64{}
		for _, erasure := range due {
			versions = append(versions, erasure.Version)
		}
		if err != nil || !slices.Equal(versions, want) {
			t.Fatalf("due after the %s: %v, not %v: %v", migration, versions, want, err)
		}
		if err := pins.holdSentErasures(repoId, nil, names); err != nil {
			t.Fatal(err)
		}
	}
	for version, name := range []string{"in every export", "in every export too", "in the first store alone"} {
		if err := pins.holdErasures(repoId, held(uint64(version)+1, name)); err != nil {
			t.Fatal(err)
		}
	}
	settle("first import", 2, 3)
	if err := pins.holdErasures(repoId, held(3, "in the second store alone")); err != nil {
		t.Fatal(err)
	}
	settle("second import", 4, 3, 3)
	settle("third import", 1, 2, 3, 3)
}

// ERASEs go from held to due and back as an import is settled and they are sent, while another read asks which keys were
// erased: each is always one or the other, and no file goes away under the reader.
func TestEvsErasuresAreReadWhileTheyAreSent(t *testing.T) {
	check := newEvsImportedTestCase(t)
	client := check.device(t, newEvsTestStore(t)).client
	pins, repoId := client.pins, evsTestId("a repo brought in")
	erased := &EvsErasedKey{SlotId: evsTestId("slot"), KeyIndex: 1}
	if err := pins.holdErasures(repoId, []*EvsErasure{{Version: 1, ErasureId: evsTestId("erasure"), Keys: []*EvsErasedKey{erased}, Complete: true}}); err != nil {
		t.Fatal(err)
	}
	const roundCount = 100
	sent := make(chan struct{})
	work := sync.WaitGroup{}
	work.Go(func() {
		defer close(sent)
		for range roundCount {
			if err := dueEvsErasures(client, repoId, 0); err != nil {
				t.Error(err)
				return
			}
			names, erasures, err := pins.dueErasures(repoId)
			if err != nil || len(names) != 1 || len(erasures) != 1 {
				t.Errorf("%d erasures due: %v", len(names), err)
				return
			}
			if err := pins.holdSentErasures(repoId, nil, names); err != nil {
				t.Error(err)
				return
			}
		}
	})
	work.Go(func() {
		for {
			if keys, err := pins.erasedKeys(repoId); err != nil || !keys[*erased] {
				t.Errorf("%d keys erased: %v", len(keys), err)
				return
			}
			select {
			case <-sent:
				return
			default:
			}
		}
	})
	work.Wait()
}

// An import settled while the ERASEs of the one before are on their way has them sent again: they may have gone to the
// store it took the place of.
func TestEvsErasuresSentBeforeAnotherImportStayDue(t *testing.T) {
	check := newEvsImportedTestCase(t)
	client := check.device(t, newEvsTestStore(t)).client
	pins, repoId := client.pins, evsTestId("a repo brought in")
	erased := &EvsErasedKey{SlotId: evsTestId("slot"), KeyIndex: 1}
	if err := pins.holdErasures(repoId, []*EvsErasure{{Version: 1, ErasureId: evsTestId("erasure"), Keys: []*EvsErasedKey{erased}, Complete: true}}); err != nil {
		t.Fatal(err)
	}
	if err := dueEvsErasures(client, repoId, 0); err != nil {
		t.Fatal(err)
	}
	sending := &evsDueErasures{running: true}
	pins.repoIdDueErasures[repoId] = sending
	names, _, err := pins.dueErasures(repoId)
	if err != nil {
		t.Fatal(err)
	}
	if err := dueEvsErasures(client, repoId, 0); err != nil {
		t.Fatal(err)
	}
	if err := pins.holdSentErasures(repoId, sending, names); err != nil {
		t.Fatal(err)
	}
	if due, err := pins.erasures(evsDueErasureDirectory, repoId); err != nil || len(due) != 1 {
		t.Fatalf("%d erasures wait for the second import: %v", len(due), err)
	}
}

// Holds the look at the kept ERASEs' files until the test lets it go on.
type evsTestHeldErasureList struct {
	SidecarStore
	looked chan struct{}
	goOn   chan struct{}
}

func (self *evsTestHeldErasureList) List(prefix string) ([]SidecarStoreEntry, error) {
	self.looked <- struct{}{}
	<-self.goOn
	return self.SidecarStore.List(prefix)
}

// A store's import is settled repo by repo while reads of its other repos send theirs again: what is due is forgotten
// under stateLock, under which the reads look at it and write it.
func TestEvsErasuresComeDueWhileAnotherReposAreSent(t *testing.T) {
	check := newEvsImportedTestCase(t)
	client := check.device(t, newEvsTestStore(t)).client
	pins, repoId := client.pins, evsTestId("a repo being settled")
	store := pins.store
	for _, c := range []struct {
		name  string
		looks int
		run   func() error
	}{
		{name: "an import settled", looks: 1, run: func() error { return dueEvsErasures(client, repoId, 0) }},
		{name: "a repo let go", looks: 2, run: func() error { return pins.forgetErasures(repoId) }},
	} {
		held := &evsTestHeldErasureList{SidecarStore: store, looked: make(chan struct{}), goOn: make(chan struct{}, c.looks)}
		pins.store = held
		ended := make(chan error, 1)
		go func() { ended <- c.run() }()
		testAwait(t, held.looked, c.name)
		func() {
			// a read's look at what is due
			pins.stateLock.Lock()
			defer pins.stateLock.Unlock()
			pins.repoIdDueErasures[repoId] = &evsDueErasures{}
			held.goOn <- struct{}{}
			for range c.looks - 1 {
				testAwait(t, held.looked, c.name)
				held.goOn <- struct{}{}
			}
			testAwaitDueErasuresLock(t, c.name, ended)
			if pins.repoIdDueErasures[repoId] == nil {
				t.Fatalf("%s: what is due was forgotten under a read of it", c.name)
			}
		}()
		if err := testAwait(t, ended, c.name); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if due := pins.repoIdDueErasures[repoId]; due != nil {
			t.Fatalf("%s: what is due stayed as it was: %+v", c.name, due)
		}
		pins.store = store
	}
}

// Returns once dueErasuresAnew waits for the pins' stateLock, which the caller holds. An end before that fails the test.
func testAwaitDueErasuresLock(t *testing.T, name string, ended <-chan error) {
	t.Helper()
	stacks := make([]byte, 1024*1024)
	for {
		select {
		case err := <-ended:
			t.Fatalf("%s: it did not wait for the read that looks at what is due: %v", name, err)
		case <-t.Context().Done():
			t.Fatal(t.Context().Err())
		default:
		}
		for _, stack := range bytes.Split(stacks[:runtime.Stack(stacks, true)], []byte("\n\n")) {
			if bytes.Contains(stack, []byte(").dueErasuresAnew(")) && bytes.Contains(stack, []byte("sync.(*Mutex).")) {
				return
			}
		}
		runtime.Gosched()
	}
}
