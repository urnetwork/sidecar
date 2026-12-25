//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// How often a store reads on where its log went, beside each entry its own device applies.
const storageHostedLogFollowInterval = time.Minute

// Keeps the held store's log up with the hosted store's for as long as ctx lasts, once it went there (§7.9's upgrade
// row): what is left of the network's storage here is judged by the log as it goes on there.
func (self *storageComponent) followHostedLog(ctx context.Context, service *StorageService) {
	wake := make(chan struct{}, 1)
	var watched *SidecarConfigFollower
	remove := func() {}
	defer func() { remove() }()
	for {
		if follower := self.sidecar.ConfigFollower(); follower != watched {
			remove()
			watched, remove = follower, func() {}
			if follower != nil && follower.Client() != nil {
				remove = follower.Client().AddEntryCallback(func(*SidecarAuthorityEntry) {
					select {
					case wake <- struct{}{}:
					default:
					}
				})
			} else {
				watched = nil
			}
		}
		if _, moved, err := service.HostedLogMove(ctx); err == nil && moved {
			if err := self.readHostedLog(ctx, service); err != nil && ctx.Err() == nil {
				self.sidecar.log.Infof("[storage]the hosted log was not read on: %s", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-wake:
		case <-self.sidecar.clock.After(storageHostedLogFollowInterval):
		}
	}
}

// One read of the hosted log into the held store.
func (self *storageComponent) readHostedLog(ctx context.Context, service *StorageService) error {
	self.stateLock.Lock()
	api := self.api
	self.stateLock.Unlock()
	follower := self.sidecar.ConfigFollower()
	if api == nil || follower == nil {
		return errors.New("no connection to it yet")
	}
	state := follower.VerifiedState()
	if state == nil {
		return errors.New("this device has not verified the log yet")
	}
	configRepoId, err := IdFromBytes(state.Genesis().GetConfigRepoId())
	if err != nil {
		return err
	}
	return service.FollowHostedLog(ctx, &ConfigLogFollowArgs{
		Source: api, Floor: state.Pin(),
		ConfigPushes: func(ctx context.Context, after uint64, base *bridge.ProjectionHeader) ([][]byte, error) {
			client := self.sidecar.EvsClient()
			if client == nil {
				return nil, ErrStorageStoreUnreachable
			}
			return client.ReadConfigPushes(ctx, configRepoId, after, base.GetConfigVersion())
		},
	})
}
