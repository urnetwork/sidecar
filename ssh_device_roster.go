//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// A local roster reads verified agent cards after an authenticated probe.
// The probe signs the origin for this exchange, then closes before exec
// (QD-1416). An agent's live read uses its own origin, never a person's
// session (QD-2036).

package sidecar

import (
	"context"
	"net"
	"sync"
	"time"
)

// Carried runs are confined to a single management command. The scheduler
// needs a separate signed exchange proof. Never admit a tainted origin.
func sshDeviceOriginAllowed(origin *HarnessOrigin, session Id) bool {
	if harnessOriginCheck(origin) != nil {
		return false
	}
	return origin.Kind == HarnessOriginPerson || origin.Kind == HarnessOriginRun && session == (Id{}) &&
		!origin.Tainted && *origin.AgentId != (Id{}) && *origin.RunId != (Id{})
}

// Run access exists only on the device transport that verified both
// sides and locked this channel to one carried origin. Generic management
// links and person sessions cannot become agent channels.
func sshDeviceRunList(link HarnessAttachLink, origin *HarnessOrigin) bool {
	device, ok := link.(*sshDeviceLink)
	if !ok || device == nil || device.joinOnly != (Id{}) || device.hostsOnly || device.launchOnly || !sshDeviceOriginAllowed(origin, Id{}) || origin.Kind != HarnessOriginRun {
		return false
	}
	header := device.Header()
	bound := header.Origin
	return header.Mode == HarnessAttachModeCarried && sshDeviceOriginAllowed(bound, Id{}) && bound.Kind == HarnessOriginRun &&
		*bound.RunId == *origin.RunId && *bound.AgentId == *origin.AgentId
}

// The local tool alone marks a live request. The ordinary agent view
// requires no inter-device connection.
type sshDeviceLiveList struct{}

// Return the caller's own checked origin. Never upgrade an unrecognized
// tool call, stale agent, missing run or tainted run to person.
func sshDeviceListOrigin(ctx context.Context) (*HarnessOrigin, bool) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok {
		passive, _ := ctx.Value(harnessPagePassiveRoster{}).(bool)
		return HarnessPersonOrigin(), !passive
	}
	if call.ToolName() != HarnessToolList || call.Profile() != HarnessProfileLocal || call.Run() == nil ||
		call.AgentId() != call.Run().AgentId() {
		return nil, false
	}
	live, _ := ctx.Value(sshDeviceLiveList{}).(bool)
	run := call.Run()
	return HarnessRunOrigin(run.Id(), run.AgentId(), run.Tainted()), live
}

// One bounded probe per device, shared by concurrent roster reads.
type sshDeviceProbes struct {
	stateLock sync.Mutex
	entries   map[Id]*sshDeviceProbe
	// why each device last did not answer, so that one cause is told once
	causes map[Id]string
}

// Whether device's cause is another than the last one told; no cause forgets it.
func (self *sshDeviceProbes) newCause(device Id, cause string) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if cause == "" || self.causes[device] == cause {
		if cause == "" {
			delete(self.causes, device)
		}
		return false
	}
	if self.causes == nil {
		self.causes = map[Id]string{}
	}
	self.causes[device] = cause
	return true
}

// An observation has no commands, names or credentials. A changed
// enrollment or verified state cannot reuse its authority.
type sshDeviceProbe struct {
	caller      Id
	enclave     Id
	incarnation uint64
	state       *ConfigState
	until       time.Time
	done        chan struct{}
	answered    bool
}

// Coalesce simultaneous requests. A stale observation cannot authorize
// a later call, even during the interval before another probe is due.
func (self *sshDeviceProbes) observe(ctx context.Context, target RemoteHarnessTarget, now time.Time, interval time.Duration, ask func() bool) (bool, bool) {
	if interval <= 0 || target.scope == nil || ctx.Err() != nil {
		return false, false
	}
	self.stateLock.Lock()
	if self.entries == nil {
		self.entries = map[Id]*sshDeviceProbe{}
	}
	for id, entry := range self.entries {
		if !now.Before(entry.until) {
			delete(self.entries, id)
		}
	}
	entry := self.entries[target.DeviceId]
	launch := entry == nil && ask != nil
	if launch {
		entry = &sshDeviceProbe{caller: target.CallerId, enclave: target.EnclaveId, incarnation: target.Incarnation, state: target.scope.state, until: now.Add(interval), done: make(chan struct{})}
		self.entries[target.DeviceId] = entry
	}
	self.stateLock.Unlock()
	if entry == nil || entry.caller != target.CallerId || entry.enclave != target.EnclaveId || entry.incarnation != target.Incarnation || entry.state != target.scope.state {
		return false, false
	}
	if launch {
		entry.answered = ask()
		close(entry.done)
	}
	select {
	case <-ctx.Done():
		return false, false
	case <-entry.done:
		return entry.answered, true
	}
}

// A link that opened is an answer. A probe the host met before it was ready, refused or in vain, no longer stands for
// the rest of its interval, or a person would read "not answering" of the harness she just opened, and none of its agents.
func (self *sshDeviceProbes) opened(target RemoteHarnessTarget, state *ConfigState, now time.Time, interval time.Duration) {
	if interval <= 0 || state == nil || target.writer == (Id{}) {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.entries == nil {
		self.entries = map[Id]*sshDeviceProbe{}
	}
	entry := &sshDeviceProbe{caller: target.CallerId, enclave: target.EnclaveId, incarnation: target.Incarnation, state: state,
		until: now.Add(interval), done: make(chan struct{}), answered: true}
	close(entry.done)
	self.entries[target.writer] = entry
	delete(self.causes, target.writer)
}

// Bind to the selected device and the original caller's signed state.
// Recheck after the dial and before handing the link to SSH.
func (self *Sidecar) dialDeviceRoster(ctx context.Context, target RemoteHarnessTarget, dial SshDeviceDial) (*sshDeviceIdentity, net.Conn, error) {
	if target.scope == nil || !target.standing() || target.DeviceId == (Id{}) || target.writer != target.DeviceId ||
		target.EnclaveId != (Id{}) || target.Incarnation != 0 || target.Name != "device:"+target.DeviceId.String() {
		return nil, nil, ErrHarnessRpcRefused
	}
	local, err := self.sshAttachIdentity()
	if err != nil || target.NetworkId != local.network || target.CallerId != local.device || target.DeviceId == local.device {
		return nil, nil, ErrSshDeviceKeyRefused
	}
	conn, err := dial(ctx, local.network, target.DeviceId)
	if err != nil {
		return nil, nil, err
	}
	if conn == nil || !target.standing() || !local.active() || ctx.Err() != nil {
		if conn != nil {
			conn.Close()
		}
		return nil, nil, ErrHarnessRpcRefused
	}
	return local, conn, nil
}

// Consult only the card's proven writer. The host string and another
// sidecar's status can supply no authority and no run id.
func sshDeviceAgentRows(reads []*AgentRead, device Id) []HarnessManageAgent {
	rows := []HarnessManageAgent{}
	for _, read := range reads {
		if read == nil || read.Card == nil || read.Card.AgentCardRead == nil || read.Card.Card == nil || read.Card.WriterSidecarId != device {
			continue
		}
		card := read.Card.Card
		if card.SidecarId != device || card.Person() || card.IsRetired() || card.AgentId == (Id{}) {
			continue
		}
		row := HarnessManageAgent{Id: card.AgentId, Name: string(card.Name), Model: card.Model, Status: AgentStateOffline}
		if status := read.Status; status != nil && status.Status != nil && status.WriterSidecarId == device {
			row.Run = status.Status.RunId
			row.Status = status.State
		}
		rows = append(rows, row)
	}
	return rows
}

// Install the daemon's verified device inventory and client transport
// together, so that a detached host cannot open new sessions.
func (self *Sidecar) InstallDeviceSshRoster(dial SshDeviceDial, watch func(func()) func()) (func(), error) {
	return self.InstallSshRoster(dial, nil, watch)
}

// Keep separate dialers for untagged devices and authenticated agents'
// incarnations. Neither is a fallback for the other.
func (self *Sidecar) InstallSshRoster(dial, dialEnclave SshDeviceDial, watch func(func()) func()) (func(), error) {
	if self == nil || self.settings == nil || self.settings.Ssh == nil || dial == nil {
		return nil, ErrRemoteHarnessUnavailable
	}
	settings := self.settings.Ssh
	probes := &sshDeviceProbes{}
	host := RemoteHarnessHost{Watch: watch}
	host.opened = func(target RemoteHarnessTarget) {
		probes.opened(target, target.scope.standing(), clockOrReal(self.clock).Now(), settings.RemoteHarnessProbeInterval)
	}
	host.scheduler = func(ctx context.Context, target RemoteHarnessTarget) (*HarnessHostSample, error) {
		return self.schedulerHost(ctx, target, dial, dialEnclave)
	}
	host.launch = func(ctx context.Context, parent *harnessAgent, target RemoteHarnessTarget) (*HarnessRemoteSession, error) {
		return self.launchChannel(ctx, parent, target, dial, dialEnclave)
	}
	host.answers = func(ctx context.Context, target RemoteHarnessTarget) error {
		// a part of the time a call has, so that it can still say that nothing answered
		probe, cancel := context.WithTimeout(ctx, settings.EvidenceTimeout/3)
		defer cancel()
		_, conn, err := self.dialDeviceRoster(probe, target, dial)
		if conn != nil {
			conn.Close()
		}
		return err
	}
	if dialEnclave != nil {
		host.enclaveDial, host.commands = dialEnclave, &sshCommandConnections{}
		host.Enclaves = self.sshEnclaveRoster
		host.Open = func(ctx context.Context, target RemoteHarnessTarget, session Id) (*HarnessRemoteSessionArgs, error) {
			if _, agent := HarnessCallFromContext(ctx); agent {
				return nil, ErrHarnessRpcRefused
			}
			return self.openSshEnclaveHarness(ctx, target, session, HarnessPersonOrigin(), false, dialEnclave)
		}
		host.Manage = func(ctx context.Context, target RemoteHarnessTarget) (*HarnessRemoteSessionArgs, error) {
			return host.Open(ctx, target, Id{})
		}
	}
	host.Observe = func(ctx context.Context, target RemoteHarnessTarget) (*RemoteHarnessObservation, error) {
		origin, live := sshDeviceListOrigin(ctx)
		if origin == nil || target.writer == (Id{}) || target.scope == nil || !target.currentScope() {
			return nil, nil
		}
		var ask func() bool
		if live && sshDeviceOriginAllowed(origin, Id{}) {
			ask = func() bool {
				probe, cancel := context.WithTimeout(ctx, settings.EvidenceTimeout)
				defer cancel()
				kind := "device"
				var err error
				if target.EnclaveId != (Id{}) {
					kind = "enclave"
					_, err = self.openSshEnclaveHarness(probe, target, Id{}, origin, true, dialEnclave)
				} else {
					var local *sshDeviceIdentity
					var conn net.Conn
					if local, conn, err = self.dialDeviceRoster(probe, target, dial); err == nil {
						_, err = local.openDeviceChannel(probe, conn, target.DeviceId, Id{}, self.SignHarnessAttachOrigin, origin, true)
					}
				}
				cause := ""
				if err != nil {
					cause = err.Error()
				}
				// the list itself says only that it does not answer; the cause may quote the other end
				if probes.newCause(target.writer, cause) && ctx.Err() == nil && self.log != nil {
					self.log.Infof("[ssh]%s %s does not answer: %q", kind, target.writer, cause)
				}
				return err == nil && target.currentScope()
			}
		}
		key := target
		key.DeviceId = target.writer
		answered, known := probes.observe(ctx, key, clockOrReal(self.clock).Now(), settings.RemoteHarnessProbeInterval, ask)
		if !known {
			return nil, ctx.Err()
		}
		result := &RemoteHarnessObservation{Allowed: true, Answered: answered}
		if !answered || origin.Kind != HarnessOriginPerson {
			return result, nil
		}
		if client, err := self.AgentsClient(); err == nil {
			if read, err := client.ReadAgents(ctx, nil); err == nil && read != nil {
				result.Agents = sshDeviceAgentRows(read.Agents, target.writer)
			}
		}
		return result, ctx.Err()
	}
	host.ListAgents = func(ctx context.Context, target RemoteHarnessTarget) ([]HarnessManageAgent, error) {
		origin, live := sshDeviceListOrigin(ctx)
		if !live || !sshDeviceOriginAllowed(origin, Id{}) || origin.Kind != HarnessOriginRun {
			return nil, ErrHarnessRpcRefused
		}
		var args *HarnessRemoteSessionArgs
		var err error
		if target.EnclaveId != (Id{}) {
			args, err = self.openSshEnclaveHarness(ctx, target, Id{}, origin, false, dialEnclave)
		} else {
			local, conn, dialErr := self.dialDeviceRoster(ctx, target, dial)
			if dialErr != nil {
				return nil, dialErr
			}
			args, err = local.openDeviceChannel(ctx, conn, target.DeviceId, Id{}, self.SignHarnessAttachOrigin, origin, false)
		}
		if err != nil {
			return nil, err
		}
		session, err := newHarnessRemoteEndpoint(ctx, args, HarnessRpcCaller, HarnessRpcModeManage)
		if err != nil {
			return nil, err
		}
		defer session.Close()
		current, _ := sshDeviceListOrigin(ctx)
		if !sshDeviceRunList(args.Link, current) || !target.currentScope() {
			return nil, ErrHarnessRpcRefused
		}
		rows, err := session.listAgents(ctx)
		current, _ = sshDeviceListOrigin(ctx)
		if !sshDeviceRunList(args.Link, current) || !target.currentScope() {
			return nil, ErrHarnessRpcRefused
		}
		return rows, err
	}
	remove, err := self.InstallSshDeviceHarnesses(host, dial)
	if err != nil {
		return nil, err
	}
	return func() {
		remove()
		host.commands.close()
	}, nil
}
