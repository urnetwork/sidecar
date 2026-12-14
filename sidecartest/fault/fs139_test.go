//go:build sidecar_testhooks

package fault

import (
	"context"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// FS-139 at T2: the Pro twin refused at the gates, its Community twin passing them on membership alone, refused by
// Y's AclEngine, and a revocation removing R's client at api at once.
func TestFs139CommunityGatesCheckMembership(t *testing.T) {
	RunRow(t, "FS-139", "", nil)
}

// Run the registered fixed schedules, including R's revocation, with their own checks.
func TestFs139GateCustodyTwins(t *testing.T) {
	pro := Fs139.Build(nil)
	if pro.Twin == nil || len(pro.Check) == 0 || len(pro.Twin(nil).Check) == 0 {
		t.Fatal("both FS-139 twins must check custody")
	}
	RunTest(t, pro, nil)
	if result := RunTwin(t.Context(), pro, nil); result.Err != nil {
		t.Fatal(result)
	}
}

// Each change leaves the setup step intact. The invariant itself must catch it on the very next step.
func TestFs139GateCustodyRejectsDrift(t *testing.T) {
	for _, test := range []struct {
		name      string
		community bool
		change    func(*fs139World) error
		want      string
	}{
		{"community-hosted-copy", true, func(world *fs139World) error {
			return world.signer.Start(world.api)
		}, "api holds a Community projection"},
		{"pro-stale-pin", false, func(world *fs139World) error {
			_, err := world.signer.PostMemberAdmit(world.api)
			return err
		}, "disagree on the signed log"},
		{"community-lost-member", true, func(world *fs139World) error {
			world.api.RevokeSidecarIdentity(world.x)
			return nil
		}, "X is no longer an active client"},
		{"pro-no-policy", false, func(world *fs139World) error {
			world.view = sidecar.NewAclGateView(world.cache, nil, nil)
			return nil
		}, "the Pro gate answered"},
	} {
		t.Run(test.name, func(t *testing.T) {
			world := &fs139World{community: test.community}
			check := world.gateCustody()
			result := runBuilt(t.Context(), func(_ *Net) *Schedule {
				return &Schedule{
					Id:    "FS-139 " + test.name,
					Check: []Invariant{check},
					Steps: []*Step{
						{Actor: "setup", Action: world.setup},
						{Actor: "change", Action: func(context.Context, *Net) error { return test.change(world) }},
					},
				}
			}, nil, nil)
			if result.FailedStep != 1 || len(result.Violations) != 1 || result.Violations[0].Invariant != check.Id() ||
				!strings.Contains(result.Violations[0].Err.Error(), test.want) {
				t.Fatalf("wanted a custody violation containing %q after the change, got %s", test.want, result)
			}
		})
	}
}
