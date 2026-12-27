//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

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

// The most the evidence of an enclave on machineType in cloud can cover (cloud_release.go): A1 on Intel's TDX, whose
// registers measure all that boots, and AP on AMD's SEV-SNP, where the cloud vouches for a part.
func cloudEnclaveLabel(cloud string, machineType string) ComputeLabel {
	switch CloudEnclaveMachine(cloud, machineType) {
	case "tdx":
		return ComputeLabelA1
	case "sev-snp":
		return ComputeLabelAp
	}
	return ComputeLabelNone
}
