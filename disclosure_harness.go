//go:build !ios_extension && !sidecar_http

// Before a request leaves this device and again where it would run (§2.8,
// §7.12). Installation and organization-wide acknowledgments cannot grant a
// session the use of a person's own subscription.

package sidecar

import (
	"context"
	"slices"
)

// The release registry supplies the complete notice. Callers with no trusted
// input can only test coverage. They can never record a fresh acknowledgment.
func (self *ComputeDisclosureCheck) requireHarness(ctx context.Context, binary string) error {
	if !slices.Contains(computeDisclosureFixedSlugs[ComputeDisclosureFamilyHarness], binary) {
		return ErrComputeDisclosureIdInvalid
	}
	id := "harness:" + binary
	verdict, err := self.Check(ctx, id)
	if err != nil {
		return err
	}
	// the page's acceptance counts as a personal one for a session on one of the person's own devices
	if verdict.Scope != ComputeDisclosureScopePerson || !verdict.Asks || !verdict.Covered {
		summary, _ := self.registry.Line(id, "")
		return verdict.Required(summary)
	}
	return nil
}
