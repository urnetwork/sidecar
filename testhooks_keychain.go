//go:build sidecar_testhooks

package sidecar

// The network's keychain in instance, as its first enrollment makes it (§5.9), for another package's tests of what a
// network keeps: until it is there, the network's store answers ErrSidecarStoreAbsent. A Sidecar has it before it has
// an identity.
func EnrollTestNetwork(instance *SidecarInstance, networkId Id) error {
	_, err := instance.createKeychain(networkId)
	return err
}
