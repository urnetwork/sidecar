// M2's storage memory listing (STORAGE-HANDOFF §5.1 item 8; §11.15's 4 MiB working set, §22.5's heap probe; owner
// decisions 814 and 815): every path of a Community store that moves a body streams through Blobs under the working
// set, and each has a child-process probe (sidecartest/heapprobe) that fails on a buffering variant. The listing names
// each path, the track that owns it and the probe that shows it; a path whose own track has not registered its probe
// reads missing, never pass, so the listing fails closed until every path is shown.
//
// storage-memory-probes registers the four it built: the local backend's PutStream, Get and GetRange, and an island's
// segment upload and read through StorageService.DialStream. The migration's copy and verify (storage-migrate-engine)
// and export and import (storage-export-import) are listed here and registered by their own tracks, each naming its
// probe test with RegisterStorageMemoryProbe from a package-level var, as every sweep registers. A probe test names
// both the probe and its buffering twin, so the item reads pass only when both do.
//
// GateM2StorageMemoryItems turns the listing into gate items. M2's exit sweep (gate_m2_out.go) does not take them yet:
// that file is another track's, and gates.yml is held equal to the catalog's gate map by server's tests. Until a
// sweep takes them, GateM2StorageMemoryOutcome is the listing's one reading.

package fault

import (
	"fmt"
	"slices"
	"strings"
	"sync"
)

// The paths §5.1 item 8 names, in the order the listing reads them.
const (
	StorageMemoryBackendPutStream = "backend PutStream"
	StorageMemoryBackendGet       = "backend Get"
	StorageMemoryBackendGetRange  = "backend GetRange"
	StorageMemorySegmentUpload    = "island segment upload through DialStream"
	StorageMemorySegmentRead      = "island segment read through DialStream"
	StorageMemoryMigrationCopy    = "migration copy"
	StorageMemoryMigrationVerify  = "migration verify"
	StorageMemoryExport           = "export"
	StorageMemoryImport           = "import"
)

// One path of the listing: what it is, the track that owns its probe, and the probe once registered.
type StorageMemoryPath struct {
	Path  string
	Owner string
	// nil until the owner registers it
	Probe *GateTest
}

// The listing, its paths fixed and its probes registered. Safe for concurrent use.
var storageMemoryListing = struct {
	stateLock sync.Mutex
	paths     []*StorageMemoryPath
}{
	paths: []*StorageMemoryPath{
		{Path: StorageMemoryBackendPutStream, Owner: "storage-memory-probes"},
		{Path: StorageMemoryBackendGet, Owner: "storage-memory-probes"},
		{Path: StorageMemoryBackendGetRange, Owner: "storage-memory-probes"},
		{Path: StorageMemorySegmentUpload, Owner: "storage-memory-probes"},
		{Path: StorageMemorySegmentRead, Owner: "storage-memory-probes"},
		{Path: StorageMemoryMigrationCopy, Owner: "storage-migrate-engine"},
		{Path: StorageMemoryMigrationVerify, Owner: "storage-migrate-engine"},
		{Path: StorageMemoryExport, Owner: "storage-export-import"},
		{Path: StorageMemoryImport, Owner: "storage-export-import"},
	},
}

// The probes of the root package's working-set tests (storage_backend_workingset_ext_test.go,
// storage_stream_workingset_ext_test.go), each beside its buffering twin. The root's tests run under the brief's tags.
func storageMemoryRootProbe(name string) *GateTest {
	return &GateTest{Repo: "sidecar", Package: ".", Tags: "sidecar_testhooks", Names: []string{name, name + "BufferedFails"}}
}

var _ = func() bool {
	RegisterStorageMemoryProbe(StorageMemoryBackendPutStream, storageMemoryRootProbe("TestStorageBackendPutStreamWorkingSet"))
	RegisterStorageMemoryProbe(StorageMemoryBackendGet, storageMemoryRootProbe("TestStorageBackendGetWorkingSet"))
	RegisterStorageMemoryProbe(StorageMemoryBackendGetRange, storageMemoryRootProbe("TestStorageBackendGetRangeWorkingSet"))
	RegisterStorageMemoryProbe(StorageMemorySegmentUpload, storageMemoryRootProbe("TestStorageStreamSegmentUploadWorkingSet"))
	RegisterStorageMemoryProbe(StorageMemorySegmentRead, storageMemoryRootProbe("TestStorageStreamSegmentReadWorkingSet"))
	return true
}()

// Registers path's probe: a test naming at least one test. An unlisted path, a probe naming no test, or a second
// registration panics, as a sweep's registration does.
func RegisterStorageMemoryProbe(path string, probe *GateTest) {
	if probe == nil || len(probe.Names) == 0 || probe.Repo == "" || probe.Package == "" {
		panic(fmt.Sprintf("fault: the storage memory probe of %q names no test", path))
	}
	storageMemoryListing.stateLock.Lock()
	defer storageMemoryListing.stateLock.Unlock()
	index := slices.IndexFunc(storageMemoryListing.paths, func(listed *StorageMemoryPath) bool { return listed.Path == path })
	if index < 0 {
		panic(fmt.Sprintf("fault: %q is no path of §5.1 item 8", path))
	}
	if storageMemoryListing.paths[index].Probe != nil {
		panic(fmt.Sprintf("fault: the storage memory probe of %q registered twice", path))
	}
	storageMemoryListing.paths[index].Probe = probe
}

// A copy of the listing, in its order.
func StorageMemoryPaths() []*StorageMemoryPath {
	storageMemoryListing.stateLock.Lock()
	defer storageMemoryListing.stateLock.Unlock()
	paths := make([]*StorageMemoryPath, 0, len(storageMemoryListing.paths))
	for _, path := range storageMemoryListing.paths {
		copied := *path
		paths = append(paths, &copied)
	}
	return paths
}

// The listing's reading: pass only when every path has its probe registered, and missing naming each path that has
// none and its owner. Whether the registered probes pass is the gate tool's to read from the items.
func GateM2StorageMemoryOutcome() (string, string) {
	return storageMemoryOutcome(StorageMemoryPaths())
}

func storageMemoryOutcome(paths []*StorageMemoryPath) (string, string) {
	unregistered := []string{}
	for _, path := range paths {
		if path.Probe == nil {
			unregistered = append(unregistered, fmt.Sprintf("%s (%s)", path.Path, path.Owner))
		}
	}
	if len(unregistered) == 0 {
		return GateOutcomePass, fmt.Sprintf("all %d paths of §5.1 item 8 have a working-set probe", len(paths))
	}
	return GateOutcomeMissing, fmt.Sprintf("of %d paths of §5.1 item 8, %d have no working-set probe, which fails as unbuilt: %s",
		len(paths), len(unregistered), strings.Join(unregistered, ", "))
}

// One item per path. A registered path runs its probe; an unregistered one names the test its owner has not written,
// TestStorage<Path>WorkingSet in the root package, so it reads missing, never pass.
func GateM2StorageMemoryItems() []*GateItem {
	items := []*GateItem{}
	for _, path := range StorageMemoryPaths() {
		probe := path.Probe
		if probe == nil {
			probe = storageMemoryRootProbe("TestStorage" + gateCaseCamel(strings.ReplaceAll(path.Path, " ", "-")) + "WorkingSet")
		}
		items = append(items, &GateItem{
			Item:  fmt.Sprintf("§5.1 item 8's working set: %s within §11.15's 4 MiB, a buffering variant failing (%s)", path.Path, path.Owner),
			Tests: []*GateTest{probe},
		})
	}
	return items
}
