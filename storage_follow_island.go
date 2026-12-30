//go:build !sidecar_http && !ios_extension

package sidecar

// Whether a repo that the hosted store holds nothing of is still on the device that the network's storage comes from (the
// arrives row of storage_follow.go), as the log shows: it is older than that device's hosted designation, or that device
// made it, whose own go to its store until the move's last look. One that another device made since was placed in the
// hosted store alone, so what that store says of it stands, and so it does on the very device that the storage comes from.
// deleted takes one that the log has as deleted too, which that device still holds.
func (self *Sidecar) repoLeftOnIsland(repoId Id, deleted bool) bool {
	state, err := self.verifiedConfigState()
	identity := self.currentIdentity()
	if err != nil || identity == nil {
		return false
	}
	source, moving := state.HostedStorageSource()
	if !moving || source.SidecarId == identity.SidecarId || self.madeRepoHosted(repoId) {
		return false
	}
	repo := state.Repo(repoId)
	if !storageFollowedRepoStands(repo) && !(deleted && repo != nil) {
		return false
	}
	// a repo that a holder of its keys left since may have lost its first row, see repoMadeSinceAdmission
	return repo.GetHoldersShrunkAt() != 0 || len(repo.GetAdmins()) == 0 || directoryRepoCreatedAt(repo) < source.At ||
		storageRepoMadeBy(repo, source.SidecarId)
}
