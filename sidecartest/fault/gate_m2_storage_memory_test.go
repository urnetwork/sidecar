package fault

// The storage memory listing (gate_m2_storage_memory.go): its paths, the four probes storage-memory-probes registered,
// and the listing failing closed while migration, export and import have none.

import (
	"strings"
	"testing"
)

func TestGateM2StorageMemoryListsItem8sPaths(t *testing.T) {
	paths := StorageMemoryPaths()
	want := []string{
		StorageMemoryBackendPutStream, StorageMemoryBackendGet, StorageMemoryBackendGetRange,
		StorageMemorySegmentUpload, StorageMemorySegmentRead,
		StorageMemoryMigrationCopy, StorageMemoryMigrationVerify, StorageMemoryExport, StorageMemoryImport,
	}
	if len(paths) != len(want) {
		t.Fatalf("%d paths, want %d", len(paths), len(want))
	}
	for index, path := range paths {
		if path.Path != want[index] {
			t.Fatalf("path %d is %q, want %q", index, path.Path, want[index])
		}
		ours := path.Owner == "storage-memory-probes"
		if ours != (path.Probe != nil) {
			t.Errorf("%s (%s): registered %v", path.Path, path.Owner, path.Probe != nil)
		}
		if ours && (len(path.Probe.Names) != 2 || !strings.HasSuffix(path.Probe.Names[0], "WorkingSet") || path.Probe.Names[1] != path.Probe.Names[0]+"BufferedFails") {
			t.Errorf("%s's probe names %v", path.Path, path.Probe.Names)
		}
	}
}

func TestGateM2StorageMemoryFailsClosedUntilEachPathRegisters(t *testing.T) {
	outcome, reason := GateM2StorageMemoryOutcome()
	for _, name := range []string{"migration copy (storage-migrate-engine)", "migration verify (storage-migrate-engine)", "export (storage-export-import)", "import (storage-export-import)"} {
		if outcome != GateOutcomeMissing || !strings.Contains(reason, name) {
			t.Errorf("%s, %s: want missing naming %q", outcome, reason, name)
		}
	}
	if strings.Contains(reason, "backend") || strings.Contains(reason, "segment") {
		t.Errorf("a registered path read missing: %s", reason)
	}
	all := StorageMemoryPaths()
	for _, path := range all {
		if path.Probe == nil {
			path.Probe = storageMemoryRootProbe("TestX")
		}
	}
	if outcome, reason := storageMemoryOutcome(all); outcome != GateOutcomePass {
		t.Errorf("every path registered: %s, %s", outcome, reason)
	}
	items := GateM2StorageMemoryItems()
	if len(items) != 9 || items[5].Tests[0].Names[0] != "TestStorageMigrationCopyWorkingSet" || items[8].Tests[0].Names[0] != "TestStorageImportWorkingSet" {
		t.Errorf("the items: %d, %v", len(items), items[5].Tests[0].Names)
	}
}

func TestGateM2StorageMemoryRefusesABadRegistration(t *testing.T) {
	for name, register := range map[string]func(){
		"unlisted": func() { RegisterStorageMemoryProbe("elsewhere", storageMemoryRootProbe("TestX")) },
		"no test":  func() { RegisterStorageMemoryProbe(StorageMemoryExport, &GateTest{Repo: "sidecar", Package: "."}) },
		"twice":    func() { RegisterStorageMemoryProbe(StorageMemoryBackendGet, storageMemoryRootProbe("TestX")) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: no panic", name)
				}
			}()
			register()
		}()
	}
}
