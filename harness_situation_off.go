//go:build !ios_extension && !sidecar_http && (js || plan9 || wasip1)

// The legs without the situation note's worktree reader (harness_situation_worktree.go), the browser's among them,
// deliver no note (DESIGN-COMPUTE §33.8, harness_situation_prompt.go): the prompt goes on without one.

package sidecar

import (
	"context"
)

// Delivers nothing on these legs.
func (self *harnessAgent) deliverSituationNote(ctx context.Context, person *HarnessPiMessage, untrusted bool, sender string, newMessages *[]*HarnessPiMessage) {
}
