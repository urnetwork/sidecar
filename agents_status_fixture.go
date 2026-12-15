//go:build !ios_extension && !sidecar_http && (!sidecar_testhooks || !linux || android || sdk_mobile_bind)

// The production status writer uses the Sidecar's clock.
package sidecar

// Supplies the usual clock in builds without the hosted Go fixture.
func agentStatusFixtureOptions(_ *SkillSettings, clock Clock) (Clock, func(AgentName, error)) {
	return clock, nil
}
