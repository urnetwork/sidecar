//go:build !sidecar_http && !js

// PROG-M13-14 through the config writer, as Sidecar.SaveComputeRecord saves it: an Owner's block-alone record naming
// programs.share lands as a head every reader recompiles with CompileAcl on T2's fake api, the readers' signed rows
// carry the mode at field 8, and the device's own compile of the same head reads the same mode; an unknown value saves
// nothing. Synthetic values only.

package sidecar_test

import (
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Each mode an Owner saves reaches every reader's rows and the device's view at the head that carries it, and a head
// that drops the key reads anyone again.
func TestProgramsShareSavedReachesEveryReader(t *testing.T) {
	world := newTestAclSaveWorld(t)
	state := world.caughtUp(world.client)
	if !state.AuthFeatureOn(sidecar.AuthFeatureComputePolicy) {
		t.Fatal("a network this release bootstraps does not turn compute_policy on")
	}
	for _, c := range []struct {
		source string
		mode   protocol.ProgramsShareMode
		wire   protocol.ProgramsShareMode
	}{
		{source: `{"compute": {"programs": {"share": "team"}}}`, mode: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_TEAM, wire: 2},
		{source: `{"compute": {"programs": {"share": "off"}}}`, mode: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_OFF, wire: 3},
		{source: `{"compute": {"programs": {"share": "anyone"}}}`, mode: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE, wire: 1},
		{source: `{"compute": {"search": {"enabled": true}}}`, mode: protocol.ProgramsShareMode_PROGRAMS_SHARE_MODE_ANYONE, wire: 0},
	} {
		head, _ := world.head()
		if _, err := sidecar.AclComputeRecordSave(world.ctx, world.ownerWriter, head, state, []byte(c.source), nil); err != nil {
			t.Fatalf("%s: %v", c.source, err)
		}
		saved, _ := world.head()
		state = world.caughtUp(world.client)
		acl, err := state.Acl()
		if err != nil {
			t.Fatal(err)
		}
		if acl.HasDocument() || acl.ComputeRows().GetProgramsShare() != c.wire || sidecar.ProgramsShareOfRows(acl.ComputeRows()) != c.mode {
			t.Errorf("%s: the readers' rows hold %s", c.source, acl.ComputeRows().GetProgramsShare())
		}
		input, err := sidecar.NewAclCompileInput(saved, sidecar.ConfigCompileRowsOf(state))
		if err != nil {
			t.Fatal(err)
		}
		local, err := sidecar.CompileAclLocal(input)
		if err != nil {
			t.Fatal(err)
		}
		if got := sidecar.NewComputePolicyView(local.Compute, state.AuthFeatureOn(sidecar.AuthFeatureComputePolicy)).ProgramsShare(); got != c.mode {
			t.Errorf("%s: the device's view reads %s", c.source, got)
		}
	}
	// a value no reader names, or a key the block has no place for, saves nothing
	head, version := world.head()
	for _, bad := range []string{`{"compute": {"programs": {"share": "public"}}}`, `{"compute": {"programs": {"mode": "off"}}}`} {
		if _, err := sidecar.AclComputeRecordSave(world.ctx, world.ownerWriter, head, state, []byte(bad), nil); err == nil {
			t.Errorf("%s was saved", bad)
		}
	}
	if _, after := world.head(); after != version {
		t.Errorf("a refused record moved the head from %d to %d", version, after)
	}
}

// Who saves a policy that changes programs.share sees what that does to the programs already shared, links for any
// URnetwork account that work again among it, and the preview's digest holds it; a save that leaves the setting alone
// says nothing, a document that takes the block-alone record in among them.
func TestProgramsShareChangeIsInTheSavesPreview(t *testing.T) {
	world := newTestAclSaveWorld(t)
	head, _ := world.head()
	if _, err := sidecar.AclComputeRecordSave(world.ctx, world.ownerWriter, head, world.caughtUp(world.client),
		[]byte(`{"compute": {"programs": {"share": "team"}}}`), nil); err != nil {
		t.Fatal(err)
	}
	const grants = `{ "grants": [ { "src": ["autogroup:member"], "dst": ["autogroup:self"], "allow": ["dial"] } ]`
	carried := world.plan(grants + ` }`)
	if carried.Preview.ProgramsShare != "" {
		t.Errorf("a document that takes the record in says %q", carried.Preview.ProgramsShare)
	}
	if _, err := sidecar.AclSave(world.ctx, world.ownerWriter, carried); err != nil {
		t.Fatal(err)
	}
	of := func(mode string) *sidecar.AclSavePlan {
		return world.plan(grants + `, "compute": {"programs": {"share": "` + mode + `"}} }`)
	}
	same := of("team")
	if same.Preview.ProgramsShare != "" {
		t.Errorf("the setting unchanged says %q", same.Preview.ProgramsShare)
	}
	wider := of("anyone")
	if want := "links shared with any URnetwork account work again for every signed-in account"; wider.Preview.ProgramsShare != want {
		t.Errorf("team to anyone says %q", wider.Preview.ProgramsShare)
	}
	// a document that drops the block reads anyone, and says the same
	if dropped := world.plan(grants + ` }`); dropped.Preview.ProgramsShare != wider.Preview.ProgramsShare || dropped.Digest == same.Digest {
		t.Errorf("the block dropped says %q", dropped.Preview.ProgramsShare)
	}
	if _, err := sidecar.AclSave(world.ctx, world.ownerWriter, wider); err != nil {
		t.Fatal(err)
	}
	if off := of("off"); off.Preview.ProgramsShare != "nobody can share a program, and no link to a shared program works" {
		t.Errorf("anyone to off says %q", off.Preview.ProgramsShare)
	}
}
