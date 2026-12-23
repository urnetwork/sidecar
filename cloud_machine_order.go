//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// CO-53 orders the person's VM choices. It neither upgrades nor
// downgrades a label. Only a verified report can establish that label.
package sidecar

import "slices"

// Order the offered shapes without adding a family or inferring a CPU
// from the shape's display name. Preserve order within a family, including
// legacy offers that provide no machine types.
func (self *CloudOffer) OrderEnclaveShapes() {
	if self == nil {
		return
	}
	rank := func(shape string) int {
		switch CloudEnclaveMachine(self.Cloud, self.MachineTypes[shape]) {
		case "sev-snp":
			return 0
		case "tdx":
			return 1
		default:
			return 2
		}
	}
	slices.SortStableFunc(self.Shapes, func(a string, b string) int { return rank(a) - rank(b) })
}
