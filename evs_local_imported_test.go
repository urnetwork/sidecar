//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

// A mount that goes on past an export's import (evs_local_imported.go).

import (
	"crypto/sha256"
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
