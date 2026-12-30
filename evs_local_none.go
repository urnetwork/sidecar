//go:build (sidecar_http || js || (ios && !macos) || android || (sdk_mobile_bind && !macos && (!darwin || ios))) && !ios_extension

// Head mode's Mount and WriteAtTip (§11.11's mobile and wasm row; §16.2): mobile, the page Worker and the sdk read and
// write single files and run no local git tier, so Mount refuses. A git-mode write commits its one path on the tip
// through the bundled git (evs_git_write_at_tip.go; Appendix D's §11.11 row, CA-63; GIT-M13-03), where §16.2 had head
// mode answer EVS_GIT_REF; the page Worker's leg, which builds no bundled git until GIT-M13-08, still answers it.

package sidecar

import (
	"context"
	"errors"
)

// Head mode has no local tier.
var ErrEvsNoLocalTier = errors.New("evs: head mode has no local git tier")

// Refuses: head mode serves no git.
func (self *EvsRepo) Mount(ctx context.Context, args *EvsMountArgs) (*EvsMountInfo, error) {
	return nil, ErrEvsNoLocalTier
}

// Commits a path's write or removal on a shared git-mode ref's tip through the bundled git.
func (self *EvsRepo) WriteAtTip(ctx context.Context, args *EvsWriteAtTipArgs) (*EvsWriteAtTipResult, error) {
	return self.writeAtTipBundled(ctx, args)
}

// None: head mode has no checkout of a repo's.
func evsMountFolder(client *EvsClient, repoId Id) string {
	return ""
}
