//go:build sidecar_testhooks && !js && !ios_extension && !sidecar_http

// The ur.io Worker's plan interface over a native device, for a world with no browser to run the Worker in.
package sidecar

import "context"

// Answers the frame's plan messages as the enrolled Worker does, over this device's own plans, sign-in, exits and
// policy, until ctx ends. From here on the device's plans leave as a page's do: never by its own address, which it no
// longer offers, but by URnetwork's exits where the person chose nothing or this device. It reads its copy of a login as
// any native device does, and its paid calls keep a native device's way out.
func (self *Sidecar) PlanPageHostForTest(ctx context.Context) *PlanPageHost {
	if plans, err := sidecarComputeComponent[sidecarPlans](self, planComponentName); err == nil {
		plans.standsForPage.Store(true)
	}
	ctx, cancel := context.WithCancel(ctx)
	host := &PlanPageHost{list: self.PlanViews, begin: self.planPageSignIn, ctx: ctx, cancel: cancel}
	context.AfterFunc(ctx, host.Close)
	return host
}
