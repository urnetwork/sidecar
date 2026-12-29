//go:build !sidecar_testhooks && !ios_extension && !sidecar_http && (!js || sidecar_page)

// Every build but sidecar_testhooks stands no test release in (cloud_enclave_testhooks.go): a device reads its cloud
// enclaves' releases from ur's page under the keys built in.

package sidecar

// Leaves args as this build's.
func cloudEnclaveTestProviderArgs(settings *CloudSettings, args *CloudEnclaveProviderArgs) {}
