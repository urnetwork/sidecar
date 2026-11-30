//go:build !ios_extension && !sidecar_http && !js

// The limited_use mark in the Harness's own evs tool (DESIGN-COMPUTE §25.10; CONN-M13-07): a version a marked run wrote
// marks the reading run before its bytes are in the result, as its tainted bit taints it, and a marked run's writes seal
// the bit in their push, while an unmarked one's do not.

package sidecar

import (
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A marked version's read marks the Harness run, write-ahead, and its next write seals the bit; a fresh run's write
// seals none.
func TestLimitedUseHarnessEvsReadMarksAndWritesSeal(t *testing.T) {
	network := newHarnessTestNetwork()
	world := newHarnessDesignTestWorld(t, network, nil, nil)
	repoId, repo := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	write := func(path string) *EvsWritePathsArgs {
		t.Helper()
		if _, err := world.call(t, HarnessToolEvsWrite, `{"repo":"`+repoId.String()+`","path":"`+path+`","content":"words","base_version":0}`); err != nil {
			t.Fatal(err)
		}
		writes := repo.written()
		return writes[len(writes)-1]
	}
	if write("before.md").LimitedUse {
		t.Fatal("a fresh run's write seals the bit")
	}
	repo.put("calendar.md", "the person's week, summarized", NewId(), &EvsPushProvenance{State: EvsProvenanceVerified, Tainted: true, LimitedUse: true})
	if _, err := world.call(t, HarnessToolEvsRead, `{"repo":"`+repoId.String()+`","path":"calendar.md"}`); err != nil {
		t.Fatal(err)
	}
	marks, err := world.run.Marks()
	if err != nil || marks&HarnessMarkLimitedUse == 0 || !world.run.LimitedUse() || !world.run.Tainted() {
		t.Fatalf("the reading run's marks %b, %v", marks, err)
	}
	if names, err := world.runs.Marks(world.run.Id()); err != nil || len(names) != 1 || names[0] != RunMarkLimitedUse {
		t.Fatalf("the run file's marks %v, %v", names, err)
	}
	if !write("after.md").LimitedUse {
		t.Fatal("a marked run's write does not seal the bit")
	}
}
