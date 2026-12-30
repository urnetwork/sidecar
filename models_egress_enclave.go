//go:build !ios_extension && !sidecar_http

// One person's own agents' enclave as a model exit (§30.8, QD-1740).
// The device keeps both HTTP and TLS. Its only pre-TLS message is the host.
// The enclave resolves it and dials the checked result on its own route.
package sidecar

import (
	"cmp"
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// This predicate is shared by both ends, evaluated independently against each
// one's verified config. A tagged sender, including another enclave, fails.
func modelEnclavePair(state *ConfigState, deviceId Id, enclaveId Id, now time.Time) bool {
	if state == nil || deviceId == enclaveId {
		return false
	}
	device, standing := state.standingSidecar(deviceId, now.UnixMilli())
	if !standing || !configRowMemberDevice(device) || state.Suspended(deviceId) {
		return false
	}
	member, ok := configRowMember(device)
	if !ok {
		return false
	}
	enclave, standing := state.standingSidecar(enclaveId, now.UnixMilli())
	admission, ok := ConfigRowEnclaveAdmission(enclave)
	if !standing || !ok || !admission.Agents || admission.MemberId != member {
		return false
	}
	acl, err := state.Acl()
	return err == nil && acl.ConsentedFor(deviceId, member) && acl.EvsMember(enclaveId, member, now)
}

// Whether the pair stands by the policy of this Sidecar's head, which is one of the two. A statement reaches the device
// and the enclave at moments of their own, and either's moment before its policy is installed is no answer about the
// pair: this waits it out (settledPolicy).
func (self *Sidecar) settledModelEnclavePair(ctx context.Context, deviceId Id, enclaveId Id) bool {
	state, installed, err := self.settledPolicySnapshot(ctx)
	return err == nil && (installed.self.Id == deviceId || installed.self.Id == enclaveId) &&
		modelEnclavePair(state, deviceId, enclaveId, self.clock.Now())
}

// The sponsor's own name for each running incarnation comes from the
// signed settings file. A friendly sidecar alias is not an enclave name.
func (self *Sidecar) modelEnclaveNames(ctx context.Context, state *ConfigState, deviceId Id) (map[Id]string, error) {
	row, standing := state.standingSidecar(deviceId, self.clock.Now().UnixMilli())
	if !standing {
		return nil, ErrServiceEgressUnavailable
	}
	member, ok := configRowMember(row)
	if !ok {
		return nil, ErrServiceEgressUnavailable
	}
	names := map[Id]string{}
	for _, id := range configEnclaveIncarnationsOf(state, member) {
		if !modelEnclavePair(state, deviceId, id, self.clock.Now()) {
			continue
		}
		admission, ok := ConfigRowEnclaveAdmission(state.SidecarRow(id))
		if !ok {
			continue
		}
		file, err := self.planEnclaveFile(ctx, admission)
		if err != nil {
			return nil, err
		}
		if planEnclaveIncarnation(file, admission.EnclaveTagId, id) {
			names[id] = file.Name
		}
	}
	return names, nil
}

// Report only unambiguous names a choice can actually resolve.
func (self *Sidecar) modelEnclaveChoices(state *ConfigState, deviceId Id, policy AclComputeModelEgress) []ModelEgressChoice {
	ctx, cancel := context.WithTimeout(context.Background(), self.planSettings().EgressWaitMax)
	defer cancel()
	names, err := self.modelEnclaveNames(ctx, state, deviceId)
	if err != nil {
		return nil
	}
	var choices []ModelEgressChoice
	now := self.clock.Now()
	for id, name := range names {
		choice := ModelEgress("enclave:" + name)
		if !policy.allows(choice) || !modelEnclavePair(state, deviceId, id, now) {
			continue
		}
		if _, unique := modelExitId(names, name); unique {
			choices = append(choices, ModelEgressChoice{Egress: choice, AddressKind: ModelEgressAddressEnclave})
		}
	}
	slices.SortFunc(choices, func(a, b ModelEgressChoice) int {
		return cmp.Compare(a.Egress, b.Egress)
	})
	return choices
}

// A dialer for exactly the incarnation the person's name resolved to.
type modelEnclaveDialer struct {
	sidecar *Sidecar
	target  Id
	choice  ModelEgress
}

// Open under the target's authenticated Hello before the outer dialer's
// post-open check. No network-exit or local socket is a fallback.
func (self *modelEnclaveDialer) Session(ctx context.Context, args *ServiceEgressDialArgs) (ServiceEgressDialSession, error) {
	dispatcher := self.sidecar.runningSubprotocol()
	if dispatcher == nil || args == nil || args.Exit != self.target.String() {
		return nil, ErrServiceEgressUnavailable
	}
	clientId, err := self.sidecar.listenersHostClient(ctx, dispatcher, self.target)
	if err != nil {
		return nil, err
	}
	peer, err := (&subprotocolSocketOpener{subprotocol: dispatcher}).verify(ctx, clientId)
	if err != nil || peer == nil || peer.Restricted || peer.Admission == nil || peer.SidecarId != self.target {
		return nil, ErrServiceEgressUnavailable
	}
	current := func(ctx context.Context, host string) bool {
		identity := self.sidecar.Identity()
		return identity != nil && self.sidecar.settledModelEnclavePair(ctx, identity.SidecarId, self.target) &&
			dispatcher == self.sidecar.runningSubprotocol() && self.sidecar.modelRelayHost(host)
	}
	open := func(ctx context.Context, metadata []byte) (net.Conn, error) {
		stream, err := dispatcher.OpenStream(ctx, clientId, &StreamOpenRequest{Target: enclaveModelTarget, Metadata: metadata})
		if err != nil {
			return nil, err
		}
		return stream, nil
	}
	return &modelEnclaveSession{choice: self.choice, current: current, open: open}, nil
}

// Resolve binds the host, DialPinned sends that host once to this incarnation.
// The addresses live only on the enclave. An address supplied here is refused.
type modelEnclaveSession struct {
	choice  ModelEgress
	current func(context.Context, string) bool
	open    func(context.Context, []byte) (net.Conn, error)

	stateLock sync.Mutex
	host      string
	used      bool
	closed    bool
	conn      net.Conn
}

// A named enclave has no automatic-exit pin.
func (self *modelEnclaveSession) Exit() (Id, string) { return Id{}, "" }

// Verify the signed name before allowing the enclave to resolve it.
func (self *modelEnclaveSession) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if host == "" || ctx.Err() != nil || !self.current(ctx, host) {
		return nil, &ModelEgressUnavailable{Choice: self.choice}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || self.host != "" {
		return nil, ErrServiceEgressUnavailable
	}
	self.host = host
	return nil, nil
}

// An authenticated, data-class stream. The caller's normal TLS stack then
// verifies the company's name and certificate, just as on other model routes.
func (self *modelEnclaveSession) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	refusal := &ModelEgressUnavailable{Choice: self.choice}
	if host == "" || port != serviceEgressHttpsPort || len(addrs) != 0 || ctx.Err() != nil || !self.current(ctx, host) {
		return nil, refusal
	}
	if !func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || self.used || host != self.host {
			return false
		}
		self.used = true
		return true
	}() {
		return nil, refusal
	}
	metadata, err := proto.Marshal(&protocol.EnclaveModelOpen{Host: host})
	if err != nil {
		return nil, refusal
	}
	conn, err := self.open(ctx, metadata)
	if err != nil {
		return nil, refusal
	}
	if ctx.Err() != nil || !self.current(ctx, host) || !func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return false
		}
		self.conn = conn
		return true
	}() {
		conn.Close()
		return nil, refusal
	}
	return conn, nil
}

// Stop an opening attempt from handing a stream back and end any live stream.
func (self *modelEnclaveSession) Close() error {
	conn := func() net.Conn {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
		conn := self.conn
		self.conn = nil
		return conn
	}()
	if conn != nil {
		return conn.Close()
	}
	return nil
}

// The daemon's own window. A device choice made on an enclave follows the
// firewall's mode, and never falls through to the host's ordinary network.
type modelEnclaveLocalDialer struct {
	open FetchSessionOpener
}

// Translate the enclave route's checked fetch session to the model dialer.
func (self *modelEnclaveLocalDialer) Session(ctx context.Context, args *ServiceEgressDialArgs) (ServiceEgressDialSession, error) {
	if args == nil || args.Egress != AclComputeEgressDirect {
		return nil, ErrServiceEgressUnavailable
	}
	window, err := self.open(ctx)
	if err != nil {
		return nil, err
	}
	return &modelEnclaveLocalSession{FetchSession: window}, nil
}

// Resolve and dial both come from the same installed mode's window.
type modelEnclaveLocalSession struct {
	FetchSession
}

// This is the incarnation's route, independent of the person's automatic pin.
func (self *modelEnclaveLocalSession) Exit() (Id, string) { return Id{}, "" }

// The context key of a modelEnclaveConfigCheck.
type modelEnclaveConfigCheckKey struct{}

// The sponsor's Harness file as one check on their enclave reads it. A listing of models asks for it at every model and
// rule, and each read walks the vault's files again.
type modelEnclaveConfigCheck struct {
	device    *Sidecar
	stateLock sync.Mutex
	read      *MemberHarnessConfigRead
	// both of the sponsor's files as an agents' incarnation read them in this check, and which one did
	settings  *EnclaveDaemonSponsorSettings
	enclaveId Id
	sidecarId Id
}

// ctx for one bounded check, whose steps share the read that the first of them makes of the sponsor's Harness file, on an
// agents' enclave with its own settings file. The next check reads again, so what the person changed holds from there.
func (self *Sidecar) withModelEnclaveConfigCheck(ctx context.Context) context.Context {
	return context.WithValue(ctx, modelEnclaveConfigCheckKey{}, &modelEnclaveConfigCheck{device: self})
}

// The check's read, by read where no step has made it. A failed read is no answer for the next step.
func (self *modelEnclaveConfigCheck) config(read func() (*MemberHarnessConfigRead, error)) (*MemberHarnessConfigRead, error) {
	kept := func() *MemberHarnessConfigRead {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.read
	}()
	if kept != nil {
		return kept, nil
	}
	config, err := read()
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.read = config
	return config, nil
}

// The sponsor's settings of an agents' incarnation: what an earlier step of the same check read (withModelEnclaveConfigCheck),
// and read's outside one. The caller judges them anew at each step. A check takes nothing from another incarnation's
// read, nor from a failed one.
func (self *Sidecar) enclaveSponsorSettingsOnce(ctx context.Context, enclaveId Id, sidecarId Id,
	read func() (*EnclaveDaemonSponsorSettings, error)) (*EnclaveDaemonSponsorSettings, error) {
	check, _ := ctx.Value(modelEnclaveConfigCheckKey{}).(*modelEnclaveConfigCheck)
	if check == nil || check.device != self {
		return read()
	}
	kept := func() *EnclaveDaemonSponsorSettings {
		check.stateLock.Lock()
		defer check.stateLock.Unlock()
		if check.enclaveId != enclaveId || check.sidecarId != sidecarId {
			return nil
		}
		return check.settings
	}()
	if kept != nil {
		return kept, nil
	}
	settings, err := read()
	if err != nil {
		return nil, err
	}
	check.stateLock.Lock()
	defer check.stateLock.Unlock()
	check.settings, check.enclaveId, check.sidecarId = settings, enclaveId, sidecarId
	return settings, nil
}

// On the daemon the sponsor's authenticated Harness file is the read source.
// The ordinary member writer continues to reject the enclave's identity.
func (self *Sidecar) modelEnclaveConfig(ctx context.Context) (*MemberHarnessConfigRead, error) {
	check, _ := ctx.Value(modelEnclaveConfigCheckKey{}).(*modelEnclaveConfigCheck)
	if check == nil || check.device != self {
		return self.readModelEnclaveConfig(ctx)
	}
	return check.config(func() (*MemberHarnessConfigRead, error) { return self.readModelEnclaveConfig(ctx) })
}

// See modelEnclaveConfig: the file from the sponsor's vault, under the admission and the incarnation that stand as it is
// read (readSponsorVaultAgain).
func (self *Sidecar) readModelEnclaveConfig(ctx context.Context) (*MemberHarnessConfigRead, error) {
	return readSponsorVaultAgain(ctx, self.settings.ModelsKey, func() (*MemberHarnessConfigRead, error) {
		return self.readModelEnclaveConfigOnce(ctx)
	})
}

// Makes read, one of an agents' enclave's from its sponsor's vault, again where the vault's other writers overtook it. An
// enclave holds no copy to go on with, as a member's own device does (MemberHarnessConfig.ReadKept), and a batch of
// agents claims its sessions there at once: a model, a tool or an instruction refused for it ends a run of hours. Any
// other failure stands, and the last of ConfigReadAttemptCount tries' own.
func readSponsorVaultAgain[T any](ctx context.Context, settings *ModelsKeySettings, read func() (T, error)) (T, error) {
	if settings == nil {
		settings = DefaultModelsKeySettings()
	}
	return evsReadAgain(ctx, settings.ConfigReadAttemptCount, read)
}

// The one enclave and incarnation whose sponsor's settings read reads, held once a listing of the vault named them. A tag
// is one enclave's for good, so no later read lists the vault for it. Each still asks which version of both files is
// newest and whether its writer counts, and takes a harness file that did not change from the read before.
type modelEnclaveSponsor struct {
	tagId  Id
	device Id
	read   func(context.Context) (*EnclaveDaemonSponsorSettings, error)
}

// What reads the settings of tagId's enclave for device, nil where no listing named it yet.
func (self *fetchEnclaveComponent) sponsorOf(tagId Id, device Id) *modelEnclaveSponsor {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.sponsor == nil || self.sponsor.tagId != tagId || self.sponsor.device != device {
		return nil
	}
	return self.sponsor
}

// Holds sponsor for the reads after this one.
func (self *fetchEnclaveComponent) holdSponsor(sponsor *modelEnclaveSponsor) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.sponsor = sponsor
}

// One read, under the admission and the incarnation that stand as it is made. A vault that did not answer it is no
// refusal: ErrPlanEnclave says that this enclave no longer stands for its sponsor. Every step of an agent's run reads, so
// only the first lists the vault for this enclave's file (modelEnclaveSponsor).
func (self *Sidecar) readModelEnclaveConfigOnce(ctx context.Context) (*MemberHarnessConfigRead, error) {
	state, err := self.enclaveDaemonState()
	if err != nil {
		return nil, err
	}
	identity := self.currentIdentity()
	if identity == nil {
		return nil, ErrPlanEnclave
	}
	device := identity.SidecarId
	admission, ok := planEnclaveAdmission(state, device, self.clock.Now())
	if !ok {
		return nil, ErrPlanEnclave
	}
	component, err := sidecarComputeComponent[fetchEnclaveComponent](self, fetchEnclaveComponentName)
	if err != nil {
		return nil, err
	}
	if sponsor := component.sponsorOf(admission.EnclaveTagId, device); sponsor != nil {
		settings, err := sponsor.read(ctx)
		if err == nil && planEnclaveIncarnation(settings.Enclave, admission.EnclaveTagId, device) {
			return settings.Harness, nil
		}
		if err != nil && !errors.Is(err, ErrEnclaveSettingsUnavailable) {
			return nil, err
		}
		// the file is gone or names another incarnation, which the listing below judges as a first read does
	}
	listing, err := self.planEnclaveSettings()
	if err != nil {
		return nil, err
	}
	place, err := listing.place()
	if err != nil {
		return nil, err
	}
	enclaveId, err := place.planEnclaveListed(ctx, admission)
	if err != nil && !errors.Is(err, ErrEvsPathAbsent) {
		return nil, err
	}
	// a vault that lists no enclave names this one no more than a file of another incarnation does
	if enclaveId == nil {
		return nil, ErrPlanEnclave
	}
	stores, err := self.enclaveSponsorStores(*enclaveId, device)
	if err != nil {
		return nil, err
	}
	enclave, err := stores.enclave.Read(ctx, *enclaveId)
	if err != nil {
		return nil, err
	}
	if !planEnclaveIncarnation(enclave.File, admission.EnclaveTagId, device) {
		return nil, ErrPlanEnclave
	}
	harness, err := readSponsorHarnessConfig(ctx, stores.harness)
	if err != nil {
		return nil, err
	}
	component.holdSponsor(&modelEnclaveSponsor{tagId: admission.EnclaveTagId, device: device, read: func(ctx context.Context) (*EnclaveDaemonSponsorSettings, error) {
		return readEnclaveDaemonSponsorSettings(ctx, *enclaveId, stores.enclave, stores.harness)
	}})
	return harness, nil
}
