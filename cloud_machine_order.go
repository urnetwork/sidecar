//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// CO-53 orders the person's VM choices. It neither upgrades nor
// downgrades a label. Only a verified report can establish that label.
package sidecar

import (
	"slices"
	"strings"
)

// The confidential VM technology of a machine in an enclave offer.
// A plain indexer uses no confidential mode, even on the same family.
func CloudEnclaveMachine(cloud string, machineType string) string {
	switch cloud {
	case CloudGcp:
		family, size, found := strings.Cut(machineType, "-")
		if found && size != "" {
			switch family {
			case "n2d":
				return "sev-snp"
			case "c3", "c4":
				return "tdx"
			}
		}
	case CloudAws:
		family, size, found := strings.Cut(machineType, ".")
		if found && size != "" {
			switch family {
			case "m6a", "c6a", "r6a":
				return "sev-snp"
			}
		}
	}
	return ""
}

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
