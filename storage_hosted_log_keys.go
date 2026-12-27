//go:build !ios_extension

package sidecar

import (
	"context"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

var _ SigningKeyFetcher = (*storageHostedLogClient)(nil)

// See SigningKeyFetcher. Without it a device that starts at a base while the store moves up finds no key for whoever
// signed that base, and holds an honest one for a fork.
func (self *storageHostedLogClient) GetSigningKey(ctx context.Context, keyHash [bridge.SigningKeyHashSize]byte) ([]byte, error) {
	fetcher, ok := self.log.(SigningKeyFetcher)
	if !ok {
		return nil, ErrSigningKeyUnknown
	}
	publicKey, err := fetcher.GetSigningKey(ctx, keyHash)
	self.heard(err)
	return publicKey, err
}
