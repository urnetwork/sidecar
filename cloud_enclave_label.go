//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The label an enclave in the person's own cloud carries on its plan and its card (DESIGN-COMPUTE §4.3, §11.3's Label
// row; DESIGN-UI's CL5 and CL10): A1 on Google Cloud's TDX, AP on SEV-SNP on either cloud. The newest verified policy
// says so, for the machine it pins an image on; a machine's name alone claims nothing.

package sidecar

// The label, the holder and the label's line a machine of cloud carries as an enclave of kind, all empty for a cloud
// indexer, on a device that verifies no enclave and where the policy pins no current image for that machine.
func (self *CloudWizard) enclaveLabel(kind string, cloud string, machineType string) (ComputeLabel, string, string) {
	if !cloudEnclaveKind(kind) || self.args.Enclaves == nil {
		return "", "", ""
	}
	policy, err := self.args.Enclaves.args.Policy()
	if err != nil {
		return "", "", ""
	}
	label := cloudRegionLabel(policy, cloud, machineType, self.args.Now())
	holder, line, ok := cloudRegionDisclosure(cloud, machineType, label)
	if !ok {
		return "", "", ""
	}
	return label, holder, line
}

// The label of record's machine and who holds it, once a device of the member's verified its evidence, which the
// record's step says. A surface that shows a label shows the holder with it (D-TEE-2).
func (self *CloudWizard) verifiedLabel(record *CloudStackRecord) (ComputeLabel, string) {
	if record == nil || cloudStepIndex(record.Step) < cloudStepIndex(CloudStepEvidence) {
		return "", ""
	}
	label, holder, _ := self.enclaveLabel(record.Kind, record.Cloud, record.MachineType)
	return label, holder
}

// A create's answer with its machine's label and holder.
func (self *CloudWizard) labeled(result *CloudCreateResult, err error) (*CloudCreateResult, error) {
	if result != nil {
		result.Label, result.Holder = self.verifiedLabel(result.Record)
	}
	return result, err
}
