// S14's registration (§22.7's S14, §3.7's F14; owner decision 816; EVS1-M5-01; STORAGE-814 T46): its T2 test,
// scenario_s14_test.go, builds under sidecar_testhooks, which the write queue's barriers need; this registration builds
// without it, so every binary that links sidecartest sees it, as a gate's sweep reads it. T3's run waits for server's
// sidecart3 to compose a held network store, so S14 reads missing there.

package sidecartest

var _ = RegisterScenario("S14", "", ScenarioTierT2, &ScenarioTest{
	Repo:    "sidecar",
	Package: "github.com/urnetwork/sidecar/sidecartest",
	Name:    "TestScenarioS14",
	Tags:    "sidecar_testhooks",
})
