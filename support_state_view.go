//go:build !ios_extension && !sidecar_http

// The app's account of whether a person can write to support, read from the release's switch and the support
// client's sources. It reports contact with the service from the ordinary conversation read. Safe for concurrent use.

package sidecar

// Which support prerequisite isn't in place.
type SupportStateReason string

const (
	SupportStateReleaseOff SupportStateReason = "release_off"
	SupportStateNoHost     SupportStateReason = "no_host"
	SupportStateNoToken    SupportStateReason = "no_token"
	SupportStateOff        SupportStateReason = "support_off"
	SupportStatePaused     SupportStateReason = "paused"
)

// The app's state view format.
const supportStateViewVersion = 1

// Whether a person can write to support and what the client knows about reaching it.
type SupportStateView struct {
	Version int32              `json:"v"`
	Open    bool               `json:"open"`
	Reason  SupportStateReason `json:"reason"`
	Reached bool               `json:"reached"`
	// The last successful read of the current endpoint, or zero before the first.
	ReachedAtMillis int64 `json:"reached_at_ms"`
}

// The latest observation for one support endpoint.
type supportReach struct {
	host            string
	reached         bool
	reachedAtMillis int64
}

// The latest credential provider result, scoped to the host of the call.
type supportCredentialObservation struct {
	host        string
	attempt     uint64
	unavailable bool
}

// Records what an events read found while its sources still belong to this client.
func (self *SupportClient) recordSupportReach(generation uint64, host string, reached bool) {
	if self.ctx.Err() != nil {
		return
	}
	var reachedAtMillis int64
	if reached {
		reachedAtMillis = self.clock.Now().UnixMilli()
	}
	self.sourcesLock.Lock()
	defer self.sourcesLock.Unlock()
	if self.sources.generation != generation || self.ctx.Err() != nil {
		return
	}
	reach := self.reach
	if reach.host != host {
		reach = supportReach{host: host}
	}
	reach.reached = reached
	if reached {
		reach.reachedAtMillis = reachedAtMillis
	}
	if reach != self.reach {
		self.reach = reach
		self.stateObservationRevision += 1
	}
}

// The readiness of the person's conversation, including the last contact with its configured endpoint. A view whose
// sources or observations change during the read answers unavailable.
func (self *SupportClient) State() (*SupportStateView, error) {
	if self.ctx.Err() != nil {
		return nil, ErrSupportUnavailable
	}
	view := &SupportStateView{Version: supportStateViewVersion}
	if !self.settings.ServiceEnabled {
		view.Reason = SupportStateReleaseOff
		return view, nil
	}
	sources, observationRevision := func() (supportClientSources, uint64) {
		self.sourcesLock.Lock()
		defer self.sourcesLock.Unlock()
		return self.sources, self.stateObservationRevision
	}()
	network, err := sources.networkSettings()
	host := ""
	if err == nil {
		host = sources.policyHost()
	}
	self.sourcesLock.Lock()
	defer self.sourcesLock.Unlock()
	if self.ctx.Err() != nil || sources.generation != self.sources.generation || observationRevision != self.stateObservationRevision {
		return nil, ErrSupportUnavailable
	}
	if err != nil {
		return nil, err
	}
	switch network.sendRefusal(true, false) {
	case SupportRefusalPaused:
		view.Reason = SupportStatePaused
	case SupportRefusalSupportOff:
		view.Reason = SupportStateOff
	}
	reach, credential := self.reach, self.credential
	if host != "" && reach.host == host {
		view.Reached = reach.reached
		view.ReachedAtMillis = reach.reachedAtMillis
	}
	if view.Reason == "" {
		switch {
		case host == "":
			view.Reason = SupportStateNoHost
		case sources.Tokens == nil || (credential.host == host && credential.unavailable):
			view.Reason = SupportStateNoToken
		default:
			view.Open = true
		}
	}
	return view, nil
}
