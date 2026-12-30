//go:build !ios_extension && !sidecar_http && !sidecar_compute_staging

// A production build's pin (DESIGN-COMPUTE §5.4, D-ATTEST-8): the production namespace alone, so a policy the staging
// key signed is refused here, and the release's copy is the production policy. A staging or CI build is built with
// the sidecar_compute_staging tag, which takes attest_policy_pin_staging.go in place of this file.

package sidecar

import "embed"

// The namespace every policy and ticket this build verifies was signed under.
const computePolicyBuildNamespace = ComputePolicyNamespace

// Where this build's policies and tickets are published (factury/release's compute-policy): AttestSettings.FetchBaseUrls'
// default but in a test's program (computePolicyDefaultBaseUrls).
const computePolicyBuildServingUrl = "https://apt.ur.io/compute/policy/v1"

// Whether this is a staging or CI build, whose policy expires after 7 days whatever it says and whose apps show the
// staging banner.
const computePolicyStagingBuild = false

// The release's copy of the policy in attest_policy_release/, and its detached signature.
const (
	computePolicyReleaseDocumentName  = computePolicyProductionCopyName
	computePolicyReleaseSignatureName = computePolicyProductionCopyName + computePolicySignatureSuffix
)

// The optional production copy. Each pattern has an empty _json fallback so source builds can omit the copy.
//
//go:embed attest_policy_release/compute-policy[._]json attest_policy_release/compute-policy[._]json.sig
var computePolicyReleaseFiles embed.FS
