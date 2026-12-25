//go:build !js && !ios_extension && (sidecar_http || ios || android || sdk_mobile_bind)

package sidecar

// Nothing: these builds serve no mount, so no clone borrows a store of theirs (evs_local_lend.go).
func returnLentGitStores(networkDirectory string) error {
	return nil
}
