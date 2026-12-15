//go:build !sidecar_testhooks && !ios_extension && !sidecar_http

// Every build but sidecar_testhooks stands no test release in (attest_policy_testhooks.go): a Sidecar's compute policy
// store trusts this build's release keys and reads the embedded copy.

package sidecar

// Leaves args as this build's.
func computeAttestTestStoreArgs(settings *AttestSettings, args *ComputePolicyStoreArgs) {}
