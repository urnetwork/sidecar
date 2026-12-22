// FS-150 at the service under §13.7 (QD-2168). Keep the charge grant on its
// own schedule. The gate tool reads this registration even without test hooks.
package fault

import "context"

// Both tiers run both schedules through the in-process service verifier.
var Fs150VisitorServiceClause = RegisterClause("FS-150", "tokens", "visitor service",
	Twin(fs150VisitorService(true), fs150VisitorService(false)), ClauseOnT3("./sidecart3"))

// One service request. Verify the original on the same front after refusals.
func fs150VisitorService(reject bool) Builder {
	return func(net *Net) *Schedule {
		schedule := &Schedule{Id: "FS-150 visitor service", Tiers: []Tier{TierT2, TierT3}}
		if reject {
			schedule.Refuses = "a missing handoff, a legacy visitor token, a damaged tag, the wrong service or origin, expiry or a retired generation"
		}
		schedule.Steps = []*Step{{Actor: "service", Action: func(ctx context.Context, net *Net) error {
			return fs150VerifyVisitor(ctx, net, reject)
		}}}
		return schedule
	}
}
