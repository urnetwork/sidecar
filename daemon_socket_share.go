//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !sidecar_http && !ios_extension

// The daemon's file shares (§9.9, D-SOCK-16; SOCK-M5-15): what `ur share` and a desktop app's link sheet call. The host
// itself is socket_share.go's, which an app that is its own core runs without a daemon (socket_share_app.go). Here is
// each hosted network's, made on first use, and its control methods. Safe for concurrent use.

package sidecar

import (
	"context"
)

// The network's shares, made, loading and serving on first use: whoever asks first starts them, a share method or
// the daemon's resume at its start.
func (self *DaemonSockets) shares(networkId Id) (*socketShares, error) {
	backend, err := self.backend(networkId)
	if err != nil {
		return nil, err
	}
	shares, made := func() (*socketShares, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if shares, ok := self.networkIdShares[networkId]; ok {
			return shares, false
		}
		ctx, cancel := context.WithCancel(self.ctx)
		dialerSidecarId := self.shareDialerSidecarId
		if dialerSidecarId == nil {
			dialerSidecarId = socketConnDialerSidecarId
		}
		shares := &socketShares{
			networkId:       networkId,
			backend:         backend,
			settings:        backend.settings().Share,
			clock:           self.clock,
			log:             self.log,
			ctx:             ctx,
			cancel:          cancel,
			dialerSidecarId: dialerSidecarId,
			tokenShares:     map[string]*socketShare{},
			failedTokens:    map[string]bool{},
			pendingTokens:   map[string]bool{},
		}
		self.networkIdShares[networkId] = shares
		return shares, true
	}()
	if made {
		go shares.run()
	}
	return shares, nil
}

// Starts every hosted network's shares, so records from before a restart serve again (§9.9): ur daemon calls this
// once its networks are hosted.
func (self *DaemonSockets) Resume() {
	for _, network := range self.daemon.Sidecars() {
		self.shares(network.NetworkId)
	}
}

// How many shares are live on every network, which ur status reports: each keeps the daemon up (§5.8).
func (self *DaemonSockets) LiveShareCount() int {
	shares := func() []*socketShares {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		shares := make([]*socketShares, 0, len(self.networkIdShares))
		for _, networkShares := range self.networkIdShares {
			shares = append(shares, networkShares)
		}
		return shares
	}()
	count := 0
	for _, networkShares := range shares {
		count += networkShares.liveCount()
	}
	return count
}

// Reads the wall clock again after a sleep or a clock step (the file's Ends; core_clock_check.go): every hosted
// network's live shares arm the wait for their expire_millis again from now, and each the host slept past ends at once,
// its streams reset, since nothing serves at or past it (§9.9, D-SOCK-16). Safe from any goroutine and never waits on a
// share: an end the clock calls at once runs where the clock runs it.
func (self *DaemonSockets) CheckClock() {
	shares := func() []*socketShares {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		shares := make([]*socketShares, 0, len(self.networkIdShares))
		for _, networkShares := range self.networkIdShares {
			shares = append(shares, networkShares)
		}
		return shares
	}()
	for _, networkShares := range shares {
		networkShares.checkClock()
	}
}

// ur share's control methods (§5.8): add and rm on one network, the listing over every hosted one.
func (self *DaemonSockets) shareMethods() []*DaemonMethod {
	return []*DaemonMethod{
		{
			Name:    DaemonMethodShareAdd,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonShareAddParams{}
				if err := decodeDaemonSocketParams(call, params); err != nil {
					return nil, err
				}
				defer clear(params.Secret)
				shares, err := self.shares(call.NetworkId)
				if err != nil {
					return nil, err
				}
				return shares.add(ctx, params)
			},
		},
		{
			Name: DaemonMethodShareList,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				reply := &DaemonShareListReply{Shares: []*DaemonShareStatus{}}
				for _, network := range self.daemon.Sidecars() {
					shares, err := self.shares(network.NetworkId)
					if err != nil {
						continue
					}
					// records read now, listens left to the resume, so the call waits on no registration
					shares.read()
					statuses, failedTokens := shares.list()
					reply.Shares = append(reply.Shares, statuses...)
					reply.FailedTokens = append(reply.FailedTokens, failedTokens...)
				}
				return reply, nil
			},
		},
		{
			Name:    DaemonMethodShareRemove,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonShareRemoveParams{}
				if err := decodeDaemonSocketParams(call, params); err != nil {
					return nil, err
				}
				shares, err := self.shares(call.NetworkId)
				if err != nil {
					return nil, err
				}
				shares.read()
				removed, err := shares.remove(params.Token)
				if err != nil {
					return nil, err
				}
				return &DaemonShareRemoveReply{Removed: removed}, nil
			},
		},
	}
}
