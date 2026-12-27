//go:build !ios_extension

// The storage format a client writes (§11.6's format row; EVS2-M10-14). There is one: every repo of every store is of
// format 2 from its creation, so a client never asks whether its network takes it, and a file whose older versions must
// go when it is replaced is written versionless wherever it is kept. A client whose EvsSettings.MaxFormat is 1 is a
// build of before format 2, which the tests of the format checks alone make (FS-72): it writes, as it reads, format 1.
//
// On every leg but ios_extension, which writes nothing. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
)

// Whether this client's build writes format 2.
func (self *EvsClient) WritesFormat2() bool {
	return self.settings == nil || EvsRepoFormat2 <= self.settings.MaxFormat
}

// Binds client to this enrolled host. The first host of the client's own device to bind it owns its approval lookups and
// applies the drops it reads as executed.
func (self *Sidecar) BindEvs(client *EvsClient) {
	matchingIdentity := self.matchesEvsIdentity(client)
	client.stateLock.Lock()
	if client.effectLookupSidecar == nil && matchingIdentity {
		client.effectLookupSidecar = self
	}
	client.stateLock.Unlock()
	if matchingIdentity {
		client.giveDropApplier(func(ctx context.Context, drop *SidecarExecutedDrop) error {
			_, err := self.ApplyExecutedDrop(ctx, drop)
			return err
		})
	}

	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.followCoreGates = true
	if self.generation != nil {
		self.generation.startCoreSyncWithLock()
	}
}

// Whether the client and the host identify the same enrolled device.
func (self *Sidecar) matchesEvsIdentity(client *EvsClient) bool {
	hostIdentity, clientIdentity := self.Identity(), client.args.Identity()
	return hostIdentity != nil && clientIdentity != nil && hostIdentity.NetworkId == client.NetworkId() &&
		clientIdentity.NetworkId == hostIdentity.NetworkId && clientIdentity.SidecarId == hostIdentity.SidecarId &&
		bytes.Equal(clientIdentity.IdentityPublicKey, hostIdentity.IdentityPublicKey)
}
