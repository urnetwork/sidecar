//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"fmt"

	"github.com/urnetwork/sidecar/protocol"
)

// The errors a read of another device's repo meets while that device makes or deletes it, as the clients word them.
func testPlanRepoErrors() (unformed error, unkeyed error, keying error, deleted error) {
	unformed = fmt.Errorf("%w: no generation of the repo is held: %w", ErrGkmUnavailable, errGkmGroupUnformed)
	unkeyed = fmt.Errorf("%w: no generation of the repo is held: %w", ErrGkmUnavailable, ErrGkmKeyMissing)
	keying = &EvsError{Status: 409, Code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING}
	deleted = &EvsError{Status: 409, Code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED}
	return unformed, unkeyed, keying, deleted
}
