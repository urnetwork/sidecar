//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The stack template (cloud_aws_stack.json; DESIGN-COMPUTE.md §11.3, §11.7, D-ENC-22), embedded so the link the
// device builds and the tests read the same bytes the release pipeline publishes. The stack is egress-only: a VPC,
// one public subnet, an internet gateway and a security group with no inbound rule; the VM's launch template asks
// IMDSv2 alone and, for an enclave, SEV-SNP; its data disk is a separate EBS volume, never deleted with the VM or the
// stack; and a role trusts only Roles Anywhere sessions from this account whose certificate issuer's OU names the
// stack, acting on the stack's tagged instances, volumes and trust anchors alone (§11.3's scope). The VM gets no
// instance profile, so no AWS credential reaches it (FI-35).
//
// What the release fills in. The source holds no image: its Images mapping names none of AWS's regions, so a stack
// made from it fails at its launch template, and only the release's copy, which the pipeline writes with each
// region's published AMIs (cloud-images, T72), creates a VM. CloudAwsSettings.TemplateUrl names that copy.
//
// The user data. A cloud indexer's is the invite itself, which cli/cloud_boot.go reads through IMDSv2 (D-CORE-26).
// An enclave's is three lines, ur-bootstrap=, ur-nonce= and ur-invite=, each ending in a newline, GCP's metadata
// attribute names, which its measured init reads, refusing the whole if a key is missing, repeated or unknown
// (QD-1840, question cloud-aws-enclave-user-data).

package sidecar

import (
	_ "embed"
	"encoding/json"
	"slices"
)

// The template the release publishes, before the pipeline fills in its images.
//
//go:embed cloud_aws_stack.json
var cloudAwsStackTemplate []byte

// The template's parameters, which a quick-create link sets as param_<name>.
const (
	cloudAwsParameterBootstrap            = "Bootstrap"
	cloudAwsParameterNonce                = "Nonce"
	cloudAwsParameterInvite               = "Invite"
	cloudAwsParameterDeviceCa             = "DeviceCa"
	cloudAwsParameterInstanceType         = "InstanceType"
	cloudAwsParameterDataDiskGiB          = "DataDiskGiB"
	cloudAwsParameterKind                 = "Kind"
	cloudAwsParameterAttributeConditioned = "AttributeConditioned"
	cloudAwsParameterAnchorTagConditioned = "AnchorTagConditioned"
)

// The template's parameter names, sorted, read from the embedded bytes.
func cloudAwsTemplateParameterNames() ([]string, error) {
	template := struct {
		Parameters map[string]json.RawMessage
	}{}
	if err := json.Unmarshal(cloudAwsStackTemplate, &template); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(template.Parameters))
	for name := range template.Parameters {
		names = append(names, name)
	}
	slices.Sort(names)
	return names, nil
}

// A copy of the template the release publishes, before the pipeline fills in its images: for the release's pipeline
// (cloud-images, T72) and sidecartest's AWS fake, which checks a quick-create link's parameters against it.
func CloudAwsStackTemplate() []byte {
	return slices.Clone(cloudAwsStackTemplate)
}
