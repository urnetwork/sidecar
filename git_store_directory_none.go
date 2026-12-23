//go:build !ios_extension && (sidecar_http || js)

package sidecar

import "context"

// None: the page Worker and the forwarding leg keep no plaintext directory.
func (self *Sidecar) gitDirectory(networkId Id) string {
	return ""
}

// None: see gitDirectory.
func (self *EvsClient) gitStoreDirectory(repoId Id) string {
	return ""
}

// Nothing: see gitDirectory.
func (self *EvsClient) runGitStores(ctx context.Context) {
}

// Nothing: see gitDirectory.
func (self *Sidecar) applyDropToGitStore(ctx context.Context, drop *SidecarExecutedDrop) error {
	return nil
}
