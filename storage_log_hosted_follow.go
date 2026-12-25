//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

const (
	// How often a store reads on where its log went, beside each entry its own device applies.
	storageHostedLogFollowInterval = time.Minute
	// The first wait after a question or a read that failed, doubled each time: up to storageHostedLogFollowInterval for
	// a read, since the store serves this device alone meanwhile, and up to an hour for the question and for a log that
	// disagrees, which is read whole each time.
	storageHostedLogRetryInterval    = 5 * time.Second
	storageHostedLogAskRetryInterval = time.Hour
)

// Asks where the held store's log is, until that is known, and keeps it up with the hosted store's for as long as ctx
// lasts once it went there (§7.9's upgrade row): what is left of the network's storage here is judged by the log as it
// goes on there.
func (self *storageComponent) followHostedLog(ctx context.Context, service *StorageService) {
	wake := make(chan struct{}, 1)
	var watched *ConfigClient
	remove := func() {}
	defer func() { remove() }()
	watch := func() {
		var client *ConfigClient
		if follower := self.sidecar.ConfigFollower(); follower != nil {
			client = follower.Client()
		}
		if client == watched {
			return
		}
		remove()
		watched, remove = client, func() {}
		if client != nil {
			remove = client.AddEntryCallback(func(*SidecarAuthorityEntry) {
				select {
				case wake <- struct{}{}:
				default:
				}
			})
		}
	}
	forked := false
	retry := storageHostedLogRetryInterval
	for {
		away := service.logAtHosted.Load()
		var err error
		if away {
			watch()
			err = self.readHostedLog(ctx, service)
		}
		if !away || errors.Is(err, ErrConfigHandoffNotStarted) {
			// or taken back, or its going could not be written down
			err = service.AskHostedLog(ctx)
			away = service.logAtHosted.Load()
			if away && err == nil {
				continue
			}
		}
		if ctx.Err() != nil {
			return
		}
		var fork *ConfigHostedForkError
		if errors.As(err, &fork) && !forked {
			forked = true
			self.sidecar.emitEvent(SidecarEvent{
				Kind: SidecarEventHeadAlarm, HeadAlarm: SidecarHeadAlarmFork,
				Evidence: [2][]byte{configPinBytes(fork.Own), configPinBytes(fork.Hosted)},
			})
		}
		var next <-chan time.Time
		switch {
		case err != nil:
			if away {
				self.sidecar.log.Infof("[storage]the hosted log was not read on: %s", err)
			}
			limit := storageHostedLogAskRetryInterval
			if away && !errors.Is(err, ErrConfigHandoffLog) && fork == nil {
				limit = storageHostedLogFollowInterval
			}
			retry = min(retry, limit)
			next, retry = self.sidecar.clock.After(retry), 2*retry
		case away:
			next, retry = self.sidecar.clock.After(storageHostedLogFollowInterval), storageHostedLogRetryInterval
		}
		select {
		case <-ctx.Done():
			return
		case <-service.hostedWake:
			retry = storageHostedLogRetryInterval
		case <-wake:
		case <-next:
		}
	}
}

// One read of the hosted log into the held store.
func (self *storageComponent) readHostedLog(ctx context.Context, service *StorageService) error {
	if self.mergeStoppedLog(ctx, service) {
		service.hostedLogHeard()
		return nil
	}
	self.stateLock.Lock()
	api := self.api
	self.stateLock.Unlock()
	follower := self.sidecar.ConfigFollower()
	if api == nil || follower == nil {
		return ErrConfigHostedNotConnected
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
		Source: api, GenesisSha256: state.genesisChain[:], Floor: state.Pin(),
		ConfigPushes: func(ctx context.Context, after uint64, base *bridge.ProjectionHeader) ([][]byte, error) {
			client := self.sidecar.EvsClient()
			if client == nil {
				return nil, ErrStorageStoreUnreachable
			}
			return client.ReadConfigPushes(ctx, configRepoId, after, base.GetConfigVersion())
		},
	})
}
