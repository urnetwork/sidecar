//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Only a host with explicit plan selection and a checked local copy
// can use a personal plan for an unattended program (§30.11).
package sidecar

import "context"

// Keep plan providers closed until the plan host is installed. No paid
// route substitutes for a missing account or copy on this device.
func (self *Sidecar) checkProgramScheduledPlan(ctx context.Context, model ProgramScheduledModel) error {
	return ErrProgramScheduleRefused
}
