//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"testing"
)

// NewEvsComponent gives a judge of the folder rules to a client that no composition gave one, and keeps the one that a
// composition installed.
func TestEvsComponentJudgesTheFolderRules(t *testing.T) {
	world := newEvsTestWorld(t)
	bare := world.reader(t, evsTestId("bare reader"))
	if bare.client.prefixJudge() != nil {
		t.Fatal("a client that nothing composed has a judge")
	}
	NewEvsComponent(bare.client)
	if bare.client.prefixJudge() == nil {
		t.Fatal("the component gave the client no judge")
	}
	composed := world.reader(t, evsTestId("composed reader"))
	composed.client.EnablePrefixRules(&EvsPrefixRulesArgs{Repair: true})
	installed := composed.client.prefixJudge()
	NewEvsComponent(composed.client)
	if composed.client.prefixJudge() != installed || !installed.args.Repair {
		t.Fatal("the component replaced the composition's judge")
	}
}
