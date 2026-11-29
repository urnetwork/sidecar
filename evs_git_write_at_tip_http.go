//go:build sidecar_http && !ios_extension

// WriteAtTip on the page Worker's leg, which builds no bundled git until GIT-M13-08 (DESIGN-COMPUTE §13.2's R-GIT-1,
// CO-48): a git-mode write answers EVS_GIT_REF, as §16.2 says a client with no local tier does.

package sidecar

import (
	"context"
	"fmt"
)

// Refuses with EVS_GIT_REF: this leg builds no commit.
func (self *EvsRepo) writeAtTipBundled(ctx context.Context, args *EvsWriteAtTipArgs) (*EvsWriteAtTipResult, error) {
	return nil, fmt.Errorf("%w: %w", ErrEvsGitRef, ErrEvsNoLocalTier)
}
