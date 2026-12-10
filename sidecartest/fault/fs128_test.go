//go:build sidecar_testhooks && !sidecar_http && !sidecar_page && !ios_extension

// FS-128 on T2: the registered desktop case and its Pro twin (fs128.go), each on a fresh Net; and D-TEST-19's tier
// rule for the log, §7.9's log suite and §22.7's admission rows with an island's own service in api's seat.

package fault

import (
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

func TestFs128IslandsEachTheirOwn(t *testing.T) {
	registration := Lookup("FS-128", "", TierT2)
	if registration == nil {
		t.Fatal("FS-128 has no T2 builder registered")
	}
	RunTest(t, registration.Build(nil), nil)
}

func TestFs128ProSharesOneStore(t *testing.T) {
	RunTest(t, Fs128ProSharesOneStore(nil), nil)
}

func TestFs128TwinIsNamed(t *testing.T) {
	schedule := Lookup("FS-128", "", TierT2).Build(nil)
	if schedule.Twin == nil || schedule.Refuses == "" {
		t.Fatal("FS-128's refusal schedule names no twin")
	}
}

// An island's own service on a fake disk, as a device's first use opens it, and its log's cluster. The suites read its
// log alone, so its engines are inert.
type fs128SuiteIsland struct {
	clock   *sidecartest.FakeClock
	service *sidecar.StorageService
	cluster sidecar.BlobCluster
}

func openFs128SuiteIsland(t *testing.T) *fs128SuiteIsland {
	t.Helper()
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	service, err := openFs128Service(sidecar.NewId(), sidecartest.NewFakeFs(sidecartest.NewFaultQueue(), nil), clock, fs128InertEngines)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := service.Close(); err != nil {
			t.Error(err)
		}
	})
	cluster, err := service.Backend().BlobStore().Cluster(sidecar.StorageMetadataClusterId)
	if err != nil {
		t.Fatal(err)
	}
	return &fs128SuiteIsland{clock: clock, service: service, cluster: cluster}
}

// The island's sequencer over cluster on clock, as OpenStorageService makes its own over the island's backend: the
// defaults, the backend as the sequencer's control, its verifier log silent. cluster is the island's metadata
// cluster, wrapped by a suite case's or an admission row's injections as they wrap api's.
func (self *fs128SuiteIsland) sequencer(clock sidecar.Clock, cluster sidecar.BlobCluster) *sidecar.ConfigSequencer {
	settings := sidecar.DefaultConfigSequencerSettings()
	settings.Clock = clock
	settings.Control = self.service.Backend()
	settings.Verifier.Log = sidecar.NewNoopLogger()
	return sidecar.NewConfigSequencer(cluster, settings, nil)
}

// The log suite's every case, run on api's sequencer at T2 and T3, with the island's in its seat.
func TestFs128IslandSequencerPassesTheConfigLogStoreSuite(t *testing.T) {
	island := openFs128SuiteIsland(t)
	sidecartest.RunConfigLogStoreSuite(t, island.cluster, func(clock sidecar.Clock, cluster sidecar.BlobCluster) sidecartest.ConfigLogSequencer {
		return sidecartest.ConfigSequencerAdmission{Core: island.sequencer(clock, cluster)}
	})
}

// Every admission row with the island's sequencer as the network's api. A holder's sequencer verifies every append,
// so the forged appends stay FakeApi's (ConfigSequencerAdmission).
func TestFs128IslandSequencerAdmissionRows(t *testing.T) {
	island := openFs128SuiteIsland(t)
	settings := sidecartest.DefaultAdmissionSuiteSettings()
	settings.ForgedAppends = false
	for _, row := range sidecartest.AdmissionRows() {
		t.Run(row.Name, func(t *testing.T) {
			sidecartest.RunAdmissionRow(t, row.Name, &sidecartest.AdmissionTier{
				Context: t.Context(), Cluster: island.cluster, Clock: island.clock, Settings: settings,
				NewApi: func(clock sidecar.Clock, cluster sidecar.BlobCluster) sidecartest.AdmissionApi {
					return sidecartest.ConfigSequencerAdmission{Core: island.sequencer(clock, cluster)}
				},
			})
		})
	}
}
