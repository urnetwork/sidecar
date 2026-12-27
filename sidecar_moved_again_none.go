//go:build sidecar_http || ios_extension

// The core's parts that hold no EvsClient of the member sign for no merged repo (sidecar_moved_again.go): the daemon or
// the app they are a part of does.

package sidecar

import (
	"context"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// ConfigWriterArgs.BeforeBase holding none.
func (self *Sidecar) movedAgainBeforeBase(ctx context.Context, state *ConfigState, own bool) error {
	return nil
}

// Signs for nothing after a removal.
func (self *Sidecar) signMovedAgainAfter(ctx context.Context, client *ConfigClient, entry *bridge.AuthPin) {
}

// Signs for nothing before a removal or a change of roles.
func (self *Sidecar) signMovedAgainBefore(ctx context.Context, state *ConfigState, end *configMovedEnd) error {
	return nil
}

// Names no moved repo.
func (self *Sidecar) movedReposAfter(ctx context.Context, state *ConfigState, end *configMovedEnd) ([]*InboxKeys, error) {
	return nil, nil
}
