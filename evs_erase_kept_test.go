//go:build !sidecar_http && !ios_extension

package sidecar

// The erasures a device keeps past an export, and sends again after its import (evs_erase_kept.go).

import (
	"crypto/sha256"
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

// A store's import is settled repo by repo while reads of its other repos send theirs again.
func TestEvsErasuresComeDueWhileAnotherReposAreSent(t *testing.T) {
	check := newEvsImportedTestCase(t)
	client := check.device(t, newEvsTestStore(t)).client
	settled, sent := evsTestId("a repo being settled"), evsTestId("a repo being read")
	if err := client.pins.keepImport(sent, &EvsImportTaken{MigrationId: evsTestId("migration"), At: check.at, Settled: true}); err != nil {
		t.Fatal(err)
	}
	const roundCount = 2000
	work := sync.WaitGroup{}
	work.Go(func() {
		for range roundCount {
			if err := dueEvsErasures(client, settled, 0); err != nil {
				t.Error(err)
				return
			}
		}
	})
	work.Go(func() {
		for range roundCount {
			reapplyEvsErasures(t.Context(), client, sent)
			if err := client.pins.forgetErasures(sent); err != nil {
				t.Error(err)
				return
			}
		}
	})
	work.Wait()
}
