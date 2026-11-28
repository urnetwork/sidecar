//go:build !ios_extension && !sidecar_http

// The evs tools' reading of WriteAtTip's errors, on the legs that commit git-mode refs, through the local tier
// (evs_local_write.go) or the bundled git (evs_git_write_at_tip.go): its tip moved on every try, or the write changed
// nothing. The page Worker's leg, whose WriteAtTip answers EVS_GIT_REF, builds no harness tool.

package sidecar

import (
	"errors"
)

// Whether err is WriteAtTip's tries running out on a moving tip.
func harnessEvsGitTipMoved(err error) bool {
	return errors.Is(err, ErrEvsGitTipMoved)
}

// Whether err is a git-mode write that changes nothing.
func harnessEvsGitUnchanged(err error) bool {
	return errors.Is(err, ErrEvsGitWriteUnchanged)
}
