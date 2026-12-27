//go:build sidecar_http || ios_extension

package sidecar

import (
	"context"
)

// This build holds no key client, so it can say of no inbox that its key is here.
func (self *Sidecar) inboxKeyHeld(ctx context.Context, repoId Id) error {
	return ErrGkmUnavailable
}
