//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// evs_write and evs_delete say what became of the file, from the version that they were made on.
func TestHarnessEvsWriteSaysWhatItChanged(t *testing.T) {
	network := newHarnessTestNetwork()
	world := newHarnessDesignTestWorld(t, network, nil, nil)
	repoId, repo := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	network.names = map[Id]string{repoId: "shed"}
	own := &EvsPushProvenance{State: EvsProvenanceVerified}
	repo.put("list.csv", "who,oars\nOrin,2\nPell,4\n", network.identity.SidecarId, own)
	for _, one := range []struct {
		name, args, want string
	}{
		{HarnessToolEvsWrite, `{"path":"/evs/shed/list.csv","content":"who,oars\nOrin,3\nPell,4\n","base_version":3}`,
			"changed /evs/shed/list.csv: 1 line changed (columns who,oars)\n  2 - \"Orin,2\"\n  2 + \"Orin,3\"\nversion 3 of it is kept: ur evs read /evs/shed/list.csv --version 3"},
		{HarnessToolEvsWrite, `{"path":"/evs/shed/more.csv","content":"Orin,1\nPell,2\n","base_version":0}`,
			"new /evs/shed/more.csv, 2 lines\n  it has no header: line 1 is a row already, \"Orin,1\"\n/evs/shed now holds 2 files: list.csv, more.csv"},
		{HarnessToolEvsDelete, `{"path":"/evs/shed/list.csv","base_version":4}`,
			"deleted /evs/shed/list.csv\nversion 4 of it is kept: ur evs read /evs/shed/list.csv --version 4"},
	} {
		result, err := world.call(t, one.name, one.args)
		if err != nil {
			t.Fatalf("%s: %s", one.args, err)
		}
		out := &harnessEvsWriteOut{}
		if harnessDesignTestEnvelope(t, result, out); out.Changed != one.want || out.Status != "written" {
			t.Errorf("%s: got\n%s\nwant\n%s", one.args, out.Changed, one.want)
		}
	}
	if world.run.Tainted() {
		t.Error("the run is tainted")
	}
}

// What a stranger wrote is no part of a write's answer, which isn't fenced, whatever the run has read before. Neither is a
// credential, and the file is written all the same.
func TestHarnessEvsWriteShowsNoStrangersText(t *testing.T) {
	network := newHarnessTestNetwork()
	world := newHarnessDesignTestWorld(t, network, nil, nil)
	repoId, repo := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
	network.names = map[Id]string{repoId: "shed"}
	repo.put("a.md", "a stranger's words\n", NewId(), &EvsPushProvenance{State: EvsProvenanceVerified, Tainted: true})
	for _, reads := range []bool{false, true} {
		if reads {
			repo.put("a.md", "a stranger's words\n", NewId(), &EvsPushProvenance{State: EvsProvenanceVerified, Tainted: true})
			if _, err := world.call(t, HarnessToolEvsRead, `{"path":"/evs/shed/a.md"}`); err != nil {
				t.Fatal(err)
			}
		}
		if world.run.Tainted() != reads {
			t.Fatalf("tainted: %t", world.run.Tainted())
		}
		result, err := world.call(t, HarnessToolEvsWrite, `{"path":"/evs/shed/a.md","content":"mine\n","base_version":3}`)
		if err != nil {
			t.Fatal(err)
		}
		out := &harnessEvsWriteOut{}
		if harnessDesignTestEnvelope(t, result, out); out.Changed != "changed /evs/shed/a.md, 1 line now\nversion 3 of it is kept: ur evs read /evs/shed/a.md --version 3" || strings.Contains(result.Text, "stranger") {
			t.Errorf("read before: %t: %s", reads, result.Text)
		}
	}
	if details, err := json.Marshal(repo.written()); err != nil || len(repo.written()) != 2 {
		t.Errorf("%s, %v", details, err)
	}
}
