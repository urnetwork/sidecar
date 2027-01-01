//go:build !ios_extension && !sidecar_http

// The app's account of whether a person can write to support, read from the release's switch and the support
// client's sources. It reports contact with the service from the ordinary conversation read. The state watch
// (support_state_watch.go) reads it again at each change and tells an app's listeners. Safe for concurrent use.

package sidecar

import "context"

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
	// Support is open and wasn't asked yet, as where the person never agreed to its notice: Reached then says nothing.
	Unasked bool `json:"unasked,omitempty"`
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
		self.markState()
	}
}

// The readiness of the person's conversation, including the last contact with its configured endpoint. A view whose
// sources or observations change during the read answers ErrSupportBusy, and a closed client ErrSupportUnavailable.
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
	if self.ctx.Err() != nil {
		return nil, ErrSupportUnavailable
	}
	if sources.generation != self.sources.generation || observationRevision != self.stateObservationRevision {
		return nil, supportMoved("what the state is read from changed meanwhile")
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
			view.Unasked = reach.host != host
		}
	}
	return view, nil
}

// The person's switches and the separate restrictions imposed by verified network policy.
type SupportSettingsView struct {
	SupportPersonKey
	NetworkAgents bool `json:"network_agents"`
	NetworkLogs   bool `json:"network_logs"`
}

// The person's switches and the effective agent permissions. Unavailable network policy leaves those permissions closed.
func (self *SupportClient) PersonSettings() (*SupportSettingsView, error) {
	// a look: answered from what this device holds while the vault has not moved, and marked again once it has, so a
	// change on another device shows here and an idle one asks for nothing (evs_look.go)
	key, err := self.personKey(withEvsSurfaceLook(self.ctx, "support", func(context.Context) { self.markState() }), true)
	if err != nil {
		return nil, err
	}
	view := &SupportSettingsView{SupportPersonKey: *key}
	sources := self.currentSources()
	if sources.Network == nil {
		return view, nil
	}
	network, err := sources.networkSettings()
	if err != nil {
		return view, nil
	}
	self.sourcesLock.Lock()
	defer self.sourcesLock.Unlock()
	if sources.generation == self.sources.generation && self.ctx.Err() == nil {
		view.NetworkAgents = network.sendRefusal(false, false) == ""
		view.NetworkLogs = network.sendRefusal(false, true) == ""
	}
	return view, nil
}

// A control wake's result, with the state view's readiness code when a gate is closed.
type SupportWakeView struct {
	Notifications int64              `json:"notifications"`
	Code          SupportStateReason `json:"code,omitempty"`
	Message       string             `json:"message,omitempty"`
}

// When the gates are open, a control wake has no read-only operation to run.
const SupportWakeReadUnsupported SupportStateReason = "wake_read_unsupported"

// The reply to an unconfirmed daemon wake, which an app's page asks as it opens. Reads readiness without fetching a
// token or scheduling the outbound pass.
func (self *SupportClient) PassiveWakeView() *SupportWakeView {
	self.turnTo()
	state, err := self.State()
	if err != nil {
		return &SupportWakeView{Message: err.Error()}
	}
	view := &SupportWakeView{Code: state.Reason}
	switch state.Reason {
	case SupportStateReleaseOff:
		view.Message = ErrSupportUnavailable.Error()
	case SupportStateNoHost:
		view.Message = supportRefused(SupportRefusalNoHost).Error()
	case SupportStateNoToken:
		view.Message = (&supportServiceError{result: SupportLogPostResultUnauthorized}).Error()
	case SupportStateOff:
		view.Message = supportRefused(SupportRefusalSupportOff).Error()
	case SupportStatePaused:
		view.Message = supportRefused(SupportRefusalPaused).Error()
	case "":
		view.Code = SupportWakeReadUnsupported
	}
	return view
}
