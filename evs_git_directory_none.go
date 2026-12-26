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

// None: see gitDirectory.
func (self *EvsClient) gitHostStoreDirectory(url string) string {
	return ""
}

// None: see gitDirectory.
func (self *SidecarInstance) workspaceDirectory() string {
	return ""
}

// None: see gitDirectory.
func (self *SidecarInstance) temporaryDirectory() string {
	return ""
}

// Nothing: see gitDirectory.
func (self *EvsClient) runGitStores(ctx context.Context) {
}

// Nothing: see gitDirectory.
func (self *EvsClient) leaveGitHostStores(ctx context.Context) {
}
