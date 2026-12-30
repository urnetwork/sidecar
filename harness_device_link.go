//go:build !ios_extension && !sidecar_http && !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios))

// A person's links to their other devices from an app or a terminal attached to ur daemon (DESIGN-COMPUTE §7.10; decided
// 2026-12-23). Any program of the same user may send a confirmed call, and a link lets it read and control agent sessions
// on another computer. So before the first link to a device the daemon asks the person for this computer's unlock, which
// no program can give in their place, and the prompt names the device as the signed config does.
//
//	a permission  of one control connection, for one device of the daemon's own member, or for one of another member's
//	              whose owner granted its management to this device (ur harness request). Another connection asks again,
//	              and no view of one connection uses a link of another's
//	its end       with the connection, a lock, a sign-out, a change of member or the device's removal, and after
//	              harnessLinkMaxDuration at the most. Its links end with it
//	no prompt     for a device that is neither the member's nor granted, or for one of the member's that is away or that a
//	              setting of the network keeps apart: those are refused before the person is asked. Whether another
//	              member's device is away, only its link tells
//	no unlock     no link, with a reason a page has words for. There is no weaker way in its place
//	the record    a link that opens is written into this device's record, as it is at the other end
//	its agents    while a session of it is open, the agents of this computer's own Harness may place steps of their plans
//	              on the device (owner, 2026-12-28; attachRemoteHost). No method of the daemon places one, and no helper
//	              of a connected harness, of another device's agent or for a guest gets a place there
//	a teammate's  session that its person allowed this one needs no unlock (owner decision 1734): their approval, its end
//	              and its spending limit bound it. The daemon's team methods open that link (teamAgentWay). It is
//	              recorded here as these are, ends with a lock too, and permits nothing else

package sidecar

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"
)

// The longest that a person's permission to open links to one device lasts.
const harnessLinkMaxDuration = 12 * time.Hour

// How many characters of an id tell a device from another of the same name.
const harnessLinkShortIdLength = 8

// Asks the person at this computer for its unlock, to open and control agent sessions on device: "" once they gave it,
// else a HarnessLinkRefusal's reason. shortId is "" where the name alone tells the device.
type harnessLinkAsk func(ctx context.Context, device string, shortId string) string

// The permissions of one control connection.
type harnessDeviceLinks struct {
	core *Sidecar
	// ends with the connection
	life context.Context
	// whether the connection is the person's own still
	admitted func(ctx context.Context) bool
	ask      func() harnessLinkAsk
	record   func() (RecordWriter, error)
	// one asking at a time
	turn chan struct{}

	stateLock      sync.Mutex
	deviceIdPermit map[Id]*harnessDevicePermit
	// for the member's own agents' enclaves, nil before the first link to one (harness_enclave_link.go)
	enclaves *harnessLinkPermit
}

// The permission for one device.
type harnessDevicePermit struct {
	*harnessLinkPermit
	target HarnessDeviceTarget
	end    context.CancelFunc
}

// The permissions of call's connection, which life ends with.
func (self *harnessDaemonRemote) deviceLinks(life context.Context, call *DaemonCall) *harnessDeviceLinks {
	core := call.Sidecar
	// Confirmed is of the request that asks, which handle has checked. call may be an earlier one of the connection's: a
	// terminal's preview of a device, which claims no confirmation.
	witness := &DaemonCall{Hello: call.Hello, NetworkId: call.NetworkId, Sidecar: core, Confirmed: true, SessionDone: call.SessionDone}
	return &harnessDeviceLinks{
		core: core,
		life: life,
		admitted: func(ctx context.Context) bool {
			return witness.Hello.Mode == DaemonModeControl && !witness.Hello.fromContainer && self.admitted(ctx, witness)
		},
		ask:            self.linkAsk,
		record:         func() (RecordWriter, error) { return self.linkRecord(core) },
		turn:           make(chan struct{}, 1),
		deviceIdPermit: map[Id]*harnessDevicePermit{},
	}
}

// Where core's links are recorded: its own record.
func harnessDaemonLinkRecord(core *Sidecar) (RecordWriter, error) {
	record, err := core.Record()
	if err != nil {
		return nil, err
	}
	return record.Writer(), nil
}

// The person's permission for links to the device of name, asked for unless it stands. See the file header. Their own
// agents' enclaves need no asking, by a name or by the id that a session names its holder with. Nil with no error for any
// other name: that target opens over the member replica alone, as an app's own does.
func (self *harnessDeviceLinks) permit(ctx context.Context, name string) (*harnessLinkPermit, error) {
	device, ok := strings.CutPrefix(name, "device:")
	if !ok {
		if strings.HasPrefix(name, harnessOwnEnclaves) {
			return self.enclavePermit(ctx)
		}
		return nil, nil
	}
	deviceId, valid := harnessWatchId(device)
	if !valid {
		return nil, ErrHarnessRpcRefused
	}
	if self.core.isOwnAgentsEnclave(deviceId) {
		return self.enclavePermit(ctx)
	}
	select {
	case self.turn <- struct{}{}:
	case <-ctx.Done():
		return nil, ErrHarnessRpcClosed
	}
	defer func() { <-self.turn }()
	if !self.admitted(ctx) {
		return nil, ErrHarnessPersonOnly
	}
	target, shortId, away, err := self.find(ctx, deviceId)
	if err != nil {
		return nil, err
	}
	if permit := self.standing(target); permit != nil {
		// nobody is asked, so a device last heard asleep is dialed, as an app's own link does
		return permit, nil
	}
	if away {
		return nil, ErrRemoteHarnessUnavailable
	}
	ask := self.ask()
	if ask == nil {
		return nil, &HarnessLinkRefusal{Reason: HarnessLinkUnlockUnsupported}
	}
	if reason := self.askFor(ctx, ask, target.Name, shortId); reason != "" {
		return nil, &HarnessLinkRefusal{Reason: reason}
	}
	// the prompt may have stood for minutes
	if !self.admitted(ctx) {
		return nil, ErrHarnessPersonOnly
	}
	found, foundShortId, _, err := self.find(ctx, deviceId)
	if err != nil {
		return nil, err
	}
	if found != target || foundShortId != shortId {
		return nil, &HarnessLinkRefusal{Reason: HarnessLinkUnlockChanged}
	}
	return self.grant(target)
}

// The member's own device of deviceId, which no setting keeps apart, with its short id where its name alone does not tell
// it, and whether it is away. A device that was removed or is kept apart loses its permission, one that is away keeps it.
func (self *harnessDeviceLinks) find(ctx context.Context, deviceId Id) (target HarnessDeviceTarget, shortId string, away bool, err error) {
	capture := harnessDaemonScope(self.core)
	identity := self.core.currentIdentity()
	if identity == nil {
		return HarnessDeviceTarget{}, "", false, ErrRemoteHarnessUnavailable
	}
	if target, theirs, err := self.requested(ctx, identity, deviceId); theirs {
		// nothing lists another member's devices, so the person knows this one by the id that its owner gave them
		return target, "", false, err
	}
	target, err = self.core.currentHarnessDevice(ctx, capture, identity.SidecarId, deviceId)
	if err != nil {
		if state, stateErr := self.core.verifiedConfigState(); stateErr == nil {
			nowMs := max(state.TimeMs(), clockOrReal(self.core.clock).Now().UnixMilli())
			if _, standing := state.standingSidecar(deviceId, nowMs); !standing {
				self.revoke(deviceId)
			}
		}
		return HarnessDeviceTarget{}, "", false, err
	}
	name := "device:" + deviceId.String()
	list, targets, _, err := self.core.remoteHarnessTargetsFor(ctx, capture, name, target.Member)
	if err != nil {
		return HarnessDeviceTarget{}, "", false, err
	}
	var found *RemoteHarnessListEntry
	for _, row := range list.Harnesses {
		switch {
		case row.Id == name:
			found = row
		case row.Kind == "device" && harnessLinkNamesAlike(row.Name, target.Name):
			shortId = deviceId.String()[:harnessLinkShortIdLength]
		}
	}
	if mailSecretLine(target.Name) == "" {
		shortId = deviceId.String()[:harnessLinkShortIdLength]
	}
	if found == nil {
		self.revoke(deviceId)
		return HarnessDeviceTarget{}, "", false, self.core.harnessAbsence(ctx, capture, list, name)
	}
	if err := found.refusal(targets[name]); err != nil {
		if found.DeniedBy != "" {
			self.revoke(deviceId)
		}
		return HarnessDeviceTarget{}, "", false, err
	}
	return target, shortId, found.away(), nil
}

// The device of deviceId where it is another member's, theirs then: named by its id, and refused, its permission lost,
// unless its owner's grant to this device stands.
func (self *harnessDeviceLinks) requested(ctx context.Context, identity *SidecarIdentity, deviceId Id) (target HarnessDeviceTarget, theirs bool, err error) {
	state, err := self.core.verifiedConfigState()
	if err != nil {
		return HarnessDeviceTarget{}, false, nil
	}
	member, own := configRowMember(state.SidecarRow(identity.SidecarId))
	owner, other := configRowMember(state.SidecarRow(deviceId))
	if !own || !other || owner == member {
		return HarnessDeviceTarget{}, false, nil
	}
	requested, err := self.core.requestedSshDevice(ctx, harnessDaemonScope(self.core), deviceId, false)
	if err != nil {
		return HarnessDeviceTarget{}, true, err
	}
	if requested == nil {
		self.revoke(deviceId)
		return HarnessDeviceTarget{}, true, ErrRemoteHarnessUnavailable
	}
	return HarnessDeviceTarget{Network: identity.NetworkId, Member: requested.member, Caller: identity.SidecarId, Device: deviceId,
		Name: deviceId.String(), requested: true}, true, nil
}

// Whether a person may have given two devices one name: the signed config's names tell a second one of a name apart by
// a number at its end (ConfigNames), which says nothing to someone who did not number them.
func harnessLinkNamesAlike(a string, b string) bool {
	plain := func(name string) string {
		if at := strings.LastIndexByte(name, '-'); 0 < at && at+1 < len(name) && strings.Trim(name[at+1:], "0123456789") == "" {
			return name[:at]
		}
		return name
	}
	return plain(a) == plain(b)
}

// Asks the person, with an asking that ends with its connection, a lock and a sign-out too.
func (self *harnessDeviceLinks) askFor(ctx context.Context, ask harnessLinkAsk, device string, shortId string) string {
	open, end := self.whileOpen(ctx)
	defer end()
	stop := context.AfterFunc(self.life, end)
	defer stop()
	return ask(open, device, shortId)
}

// The permission that stands for target.
func (self *harnessDeviceLinks) standing(target HarnessDeviceTarget) *harnessLinkPermit {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	permit := self.deviceIdPermit[target.Device]
	if permit == nil || !permit.current() || permit.target.Network != target.Network || permit.target.Member != target.Member ||
		permit.target.Caller != target.Caller || permit.requested != target.requested {
		return nil
	}
	return permit.harnessLinkPermit
}

// Takes the person's yes for target.
func (self *harnessDeviceLinks) grant(target HarnessDeviceTarget) (*harnessLinkPermit, error) {
	clock := clockOrReal(self.core.clock)
	life, end := self.whileOpen(self.life)
	until := clock.Now().Add(harnessLinkMaxDuration)
	stop := ClockAfterFuncAt(clock, until, end)
	context.AfterFunc(life, func() { stop() })
	permit := &harnessDevicePermit{
		harnessLinkPermit: &harnessLinkPermit{
			life:      life,
			capture:   harnessDaemonScope(self.core),
			current:   func() bool { return life.Err() == nil && clock.Now().Before(until) },
			opened:    self.recordLink,
			requested: target.requested,
		},
		target: target,
		end:    end,
	}
	if !permit.current() {
		end()
		return nil, ErrHarnessRpcClosed
	}
	self.revoke(target.Device)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.deviceIdPermit[target.Device] = permit
	return permit.harnessLinkPermit, nil
}

// Ends the permission for a device, and its links.
func (self *harnessDeviceLinks) revoke(deviceId Id) {
	self.stateLock.Lock()
	permit := self.deviceIdPermit[deviceId]
	delete(self.deviceIdPermit, deviceId)
	self.stateLock.Unlock()
	if permit != nil {
		permit.end()
	}
}

// ctx, ending too with the daemon's Sidecar and once its keys are locked, until end is called.
func (self *harnessDeviceLinks) whileOpen(ctx context.Context) (open context.Context, end context.CancelFunc) {
	return harnessWhileOpen(ctx, self.core)
}

// ctx, ending too with core and once its keys are locked, until end is called.
func harnessWhileOpen(ctx context.Context, core *Sidecar) (open context.Context, end context.CancelFunc) {
	open, end = context.WithCancel(ctx)
	instance := core.instance
	if instance == nil {
		end()
		return open, end
	}
	state, changed := instance.State()
	if state != SidecarInstanceOpen {
		end()
		return open, end
	}
	var closed <-chan struct{}
	if core.ctx != nil {
		closed = core.ctx.Done()
	}
	go func() {
		defer end()
		for state == SidecarInstanceOpen {
			select {
			case <-open.Done():
				return
			case <-closed:
				return
			case <-changed:
				state, changed = instance.State()
			}
		}
	}()
	return open, end
}

// Writes the opening of a link into this device's record, and its close once it ends.
func (self *harnessDeviceLinks) recordLink(session *HarnessRemoteSession) error {
	return recordHarnessLink(self.core, self.record, session)
}

// Writes the opening of core's link into its record, and its close once it ends. A link that can't be written is refused,
// as the other end refuses one (QD-2019).
func recordHarnessLink(core *Sidecar, record func() (RecordWriter, error), session *HarnessRemoteSession) error {
	link, ok := session.codec.link.(*sshDeviceLink)
	if !ok || link.grant == nil || len(link.exchange) == 0 {
		return ErrHarnessRpcRefused
	}
	writer, err := record()
	if err != nil {
		return err
	}
	clock := clockOrReal(core.clock)
	action := sshDeviceAttachAction(link.exchange)
	opened := clock.Now().UnixMilli()
	if err := appendSshDeviceReceipt(writer, link.grant, action, opened, 0, link.written.Load(), link.read.Load()); err != nil {
		return err
	}
	go func() {
		<-session.closed
		closed := max(opened, clock.Now().UnixMilli())
		if err := appendSshDeviceReceipt(writer, link.grant, action, opened, closed, link.written.Load(), link.read.Load()); err != nil && core.log != nil {
			core.log.Warningf("[harness]the end of a link to another device was not recorded: %s", err)
		}
	}()
	return nil
}

// How the daemon asks for the computer's unlock before a link, nil for a computer with none: every link is refused there,
// and a listing says so beforehand.
func (self *Daemon) deviceLinkAsk() harnessLinkAsk {
	if self.PersonUnlock() == nil {
		return nil
	}
	return self.askDeviceLink
}

// Asks at the daemon's one desk, which a login's password uses too: one prompt at a time, and one limit on them. A device
// whose name has nothing to show is named by its short id.
func (self *Daemon) askDeviceLink(ctx context.Context, device string, shortId string) string {
	prompt := &PersonUnlockPrompt{Purpose: PersonUnlockDeviceLink, Device: device, DeviceShortId: shortId}
	if mailSecretLine(device) == "" {
		prompt.Device, prompt.DeviceShortId = shortId, ""
	}
	err := self.askPerson(ctx, prompt)
	if err == nil {
		return ""
	}
	refusal := &PersonUnlockRefusal{Reason: PersonUnlockFailed}
	errors.As(err, &refusal)
	return HarnessLinkUnlockPrefix + string(refusal.Reason)
}
