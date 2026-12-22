//go:build sidecar_testhooks && !js && !ios_extension && !sidecar_http

// The ur.io Worker's plan interface over a native device, for a world with no browser to run the Worker in.
package sidecar

import "context"

// Answers the frame's plan messages as the enrolled Worker does, over this device's own plans, sign-in, exits and
// policy, until ctx ends. The device's leg stays native: it reads its copy of a login as any device does, and its own
// address stays a way out, which the Worker's sign-in refuses here as it does on ur.io.
func (self *Sidecar) PlanPageHostForTest(ctx context.Context) *PlanPageHost {
	ctx, cancel := context.WithCancel(ctx)
	host := &PlanPageHost{list: self.PlanViews, begin: self.planPageSignIn, ctx: ctx, cancel: cancel}
	context.AfterFunc(ctx, host.Close)
	return host
}
