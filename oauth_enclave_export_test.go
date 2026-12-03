//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The bridge the enclave leg's tests of package sidecar_test reach what is this package's own through (CONN-M14-01): the
// profiles a tool is registered for, the container socket's methods, HARN's crossing rule, and the sponsor's
// acknowledgments over a test's.

package sidecar

import (
	"errors"
	"slices"
	"testing"
)

// The profiles the Harness tool registered under name serves, nil for none registered.
func HarnessToolProfilesForTest(name string) []HarnessProfile {
	spec, ok := harnessToolSpecs[name]
	if !ok {
		return nil
	}
	return slices.Clone(spec.Profiles)
}

// The methods the container socket lets through, by mode.
func EnclaveContainerSocketMethodsForTest() map[string][]string {
	enclaveContainerSocketMethods.stateLock.Lock()
	defer enclaveContainerSocketMethods.stateLock.Unlock()
	methods := map[string][]string{}
	for mode, names := range enclaveContainerSocketMethods.modeNames {
		methods[mode] = slices.Clone(names)
	}
	return methods
}

// Registers crossing as HARN's rule until the test ends.
func RegisterConnectionEnclaveCrossingForTest(t *testing.T, crossing ConnectionEnclaveCrossing) {
	t.Helper()
	registered := connectionEnclaveCrossing
	connectionEnclaveCrossing = nil
	registerConnectionEnclaveCrossing(crossing)
	t.Cleanup(func() { connectionEnclaveCrossing = registered })
}

// base's acknowledgments as a connection's calls read them on a Sidecar that is an enclave, or not.
func NewConnectEnclaveDisclosuresForTest(base ConnectDisclosureSource, enclave bool) ConnectDisclosureSource {
	return &connectEnclaveDisclosures{base: base, enclave: func() bool { return enclave }}
}

// The code a connected service's tool refused with; empty for another error.
func ServiceToolErrorCodeForTest(err error) ServiceErrorCode {
	refusal := (*ServiceToolError)(nil)
	if errors.As(err, &refusal) {
		return refusal.Code
	}
	return ""
}

// Whether the reason a connection's tools read as the container's is the one the container socket taints with.
func ConnectionContainerTaintIsTheSocketsForTest() bool {
	return connectionContainerTaint == RunTaintEnclaveContainer
}
