// The daemon's wiring of the bridge (BRIDGE-M4-18, §17.10): one device.Bridge beside a network's Sidecar, on a
// posture store under the instance's state directory (device.NewFilePostureStore), with the CLI's BridgeHost
// (bridge_host.go) and the Sidecar's own signer and identity lookups, fed by the root's BridgeComponent through
// urBridgeSink, the adapter 12.2.5 names. The component is the Sidecar's "bridge" component: it follows the
// network's ConfigClient, compiles and serves bridge flows on each client generation (bridge_component.go).
//
// urBridgeDaemon holds the daemon's bridges, one a network, and the instance's one OS tun over one of them (ur tun,
// tun_device.go), which it closes with the daemon, so routes are restored on every path the daemon ends by. It judges
// which of its networks routes a block two of them hold, the first this device joined (bridge_shared_block.go), and
// the tun leaves a block it does not own off the device.
//
// What the wiring needs of the network's config, the ConfigClient and the head, rows, keys and local policy beside
// it, comes from the network's config follower (daemon_config.go), and urBridgeDaemon builds each followed network's
// bridge once its follower stands (follow; QD-1478), so a host serves its routes and exits, and its egress opens links
// to the compute block's exits (cmd_fetch_egress.go), whether or not ur tun ever asks; ur tun, ur tun ip and the other
// commands that ask first build it then. A network with no follower standing has none: they refuse, naming why, the
// closed direction.
//
// The daemon's close ends every bridge's component before it returns, joining it even where the network's Sidecar
// closing beside it took the component off its list first, so no write of the component's to the device role's posture
// outlives the close (urBridgeWire.close).

package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/device"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The daemon runs no bridge for the network.
var errUrBridgeUnwired = errors.New("no bridge runs for this network: the daemon does not follow its config yet")

// The bridge's pass-through to this host's resolvers for the names its zone does not hold (§12.9), from the platform
// where ur tun runs: bridge_dns_linux.go sets it. routed says whether an address is routed into the tun, where a query
// would loop back to the bridge's own resolver. Nil elsewhere: the resolver then answers a server failure for them.
var urBridgeResolverUpstream func(routed func(address netip.Addr) bool) device.BridgeResolverUpstream

// device.Bridge as the component's sink: each call through, a log run converted to the posture's, and the decision
// read off what the bridge adopted.
type urBridgeSink struct {
	bridge           *device.Bridge
	aclReachRefusals func(version uint64, sidecars []sidecar.Id, pending bool)
}

var (
	_ sidecar.BridgeStateSink           = (*urBridgeSink)(nil)
	_ sidecar.BridgeReachSource         = (*urBridgeSink)(nil)
	_ sidecar.BridgeRefusedClientSource = (*urBridgeSink)(nil)
	_ sidecar.BridgeShareResigner       = (*urBridgeSink)(nil)
)

// sidecar.BridgeShareResigner: the shares whose signer the compile found new, whose links' live window clients the
// device role signs again (§17.9's sign row).
func (self *urBridgeSink) ResignShares(shareIds []sidecar.Id) error {
	connectIds := make([]connect.Id, 0, len(shareIds))
	for _, shareId := range shareIds {
		connectIds = append(connectIds, connect.Id(shareId))
	}
	return self.bridge.ResignShares(connectIds)
}

// Only the matching in-process device can accept the private SSH policy.
func (self *urBridgeSink) SupportsDedicatedHarness() bool {
	return self != nil && self.bridge.SupportsDedicatedHarness()
}

func (self *urBridgeSink) SetPending(pending *bridge.Pending) error {
	return urBridgeKept(self.bridge.SetPending(pending))
}

func (self *urBridgeSink) SetState(state *bridge.BridgeState, log *sidecar.BridgeStateLog) error {
	return urBridgeKept(self.bridge.SetState(state, urPostureLog(log)))
}

// err, naming a posture's store that failed as the root knows it: what it did not keep is handed to it again.
func urBridgeKept(err error) error {
	if errors.Is(err, device.ErrPostureStore) {
		return fmt.Errorf("%w: %w", sidecar.ErrBridgeStateNotKept, err)
	}
	return err
}

// Narrows the device's installed bridge while a new generation verifies its paired reach.
func (self *urBridgeSink) SetLocalReachRefusals(version uint64, sidecars []sidecar.Id, pending bool) {
	ids := make([]connect.Id, 0, len(sidecars))
	for _, sidecarId := range sidecars {
		ids = append(ids, connect.Id(sidecarId))
	}
	self.bridge.SetLocalReachRefusals(version, ids, pending)
	if self.aclReachRefusals != nil {
		self.aclReachRefusals(version, sidecars, pending)
	}
}

func (self *urBridgeSink) ApplyDeltas(log *sidecar.BridgeStateLog) error {
	return self.bridge.ApplyDeltas(urPostureLog(log))
}

func (self *urBridgeSink) SetFork(fork bool) error {
	return self.bridge.SetFork(fork)
}

func (self *urBridgeSink) DropState(from uint64) error {
	return self.bridge.DropState(from)
}

func (self *urBridgeSink) Decision() sidecar.BridgeSinkDecision {
	decision := self.bridge.Decision()
	sinkDecision := sidecar.BridgeSinkDecision{Pin: decision.Pin, Fork: decision.Fork}
	switch decision.State {
	case device.PostureLegacy:
		sinkDecision.State = sidecar.BridgeSinkLegacy
	case device.PostureEnforcingDocument, device.PostureEnforcingNoDocument:
		sinkDecision.State = sidecar.BridgeSinkEnforcing
	default:
		sinkDecision.State = sidecar.BridgeSinkPending
	}
	if decision.BridgeState != nil {
		sinkDecision.StatePin = decision.BridgeState.GetAuth()
	}
	return sinkDecision
}

func (self *urBridgeSink) Revoke(statementType bridge.SignedType, id []byte, n uint64) error {
	return self.bridge.Revoke(statementType, id, n)
}

func (self *urBridgeSink) EgressHook() connect.EgressHook {
	return self.bridge.EgressHook()
}

// sidecar.BridgeReachSource: the bridge's reach events (§16.8), each in the root's types.
func (self *urBridgeSink) AddReachCallback(callback sidecar.BridgeReachFunction) func() {
	return self.bridge.AddReachCallback(func(event device.BridgeReachEvent) {
		callback(urBridgeReachEvent(event))
	})
}

// sidecar.BridgeRefusedClientSource: the clients the bridge refused because its state binds them to no device yet.
func (self *urBridgeSink) AddRefusedClientCallback(callback sidecar.BridgeRefusedClientFunction) func() {
	return self.bridge.AddRefusedClientCallback(func(clientId connect.Id, subjectSidecarId connect.Id) {
		callback(sidecar.Id(clientId), sidecar.Id(subjectSidecarId))
	})
}

// The same source: the devices the bridge's links reach, of each link that was refused or got no session.
func (self *urBridgeSink) AddRefusedTargetCallback(callback sidecar.BridgeRefusedTargetFunction) func() {
	return self.bridge.AddRefusedTargetCallback(func(targetSidecarId connect.Id) {
		callback(sidecar.Id(targetSidecarId))
	})
}

// A device role's reach event as the root reads it. The kinds share RECORD.md section 6.2's numbers, and the root
// refuses one that is no forward or route.
func urBridgeReachEvent(event device.BridgeReachEvent) *sidecar.BridgeReachEvent {
	return &sidecar.BridgeReachEvent{
		Kind:            sidecar.RecordReachKind(event.Kind),
		GrantId:         event.GrantId[:],
		Peer:            sidecar.Id(event.Peer),
		SourceNetworkId: sidecar.Id(event.SourceNetwork),
		TargetPort:      uint32(event.TargetPort),
		PolicyVersion:   event.PolicyVersion,
		GrantEndMillis:  event.GrantExpiresMillis,
		StreamCount:     event.StreamCount,
	}
}

// A log run as the posture reads it.
func urPostureLog(log *sidecar.BridgeStateLog) *device.PostureLog {
	if log == nil {
		return nil
	}
	return &device.PostureLog{Entries: log.Entries, OpenRows: log.OpenRows}
}

// What the wiring is built over: a network's Sidecar and its config follower.
type urBridgeWireArgs struct {
	NetworkId sidecar.Id
	Sidecar   *sidecar.Sidecar
	// The network's config follower and what reads beside it (sidecar.BridgeComponentArgs).
	Config    sidecar.BridgeConfigSource
	Heads     sidecar.ConfigHeadReader
	Rows      sidecar.ConfigRowsSource
	RepoKeyAt func(generation uint64) *sidecar.EvsRepoKey
	AclLocal  func() *sidecar.AclLocalPolicy
	// Closed once AclLocal answers another policy.
	AclLocalChanged func() <-chan struct{}
	// Takes the subnet routes in force each compile answers, for the follower's acl engine (owner decision 575). Nil
	// for none.
	ServedRoutes func(servedRoutes *sidecar.AclServedRoutes)
	// How often the private names' zones are read again; nil its defaults.
	NameZones *sidecar.BridgeNameZonesSettings
	// Narrows the same advertiser projections while paired reach is being reverified.
	AclReachRefusals func(version uint64, sidecars []sidecar.Id, pending bool)
	// The instance's state directory: the posture's store is under its bridge/ (urBridgePostureDirectory).
	StateDirectory  string
	DaemonListeners func() []string
	// The connect settings a link's generator dials with.
	SidecarSettings *sidecar.SidecarSettings
	// The component's settings, nil its defaults.
	ComponentSettings *sidecar.BridgeComponentSettings
	// A measured enclave daemon's bridge: its default egress is none but for the mode its daemon opens
	// (enclave_egress_tun.go), it asks no resolver of the host's, and it serves no device SSH but EnclaveSsh.
	EnclaveEgressNone bool
	// The exit the enclave's plan routes its fetches by now, empty for none; read with EnclaveEgressNone alone. Nil
	// leaves its fetches no exit.
	EnclaveExit func() string
	// Only an agents' measured daemon supplies the dedicated endpoint.
	EnclaveSsh *connect.EgressTcpEndpoint
	// What tells the MCP sessions of this network's changes while the bridge stands, nil for none.
	McpWatches *urMcpWatches
	Log        sidecar.Logger
}

// One network's bridge: the device role, its host and the component that feeds it.
type urBridgeWire struct {
	args              *urBridgeWireArgs
	componentSettings *sidecar.BridgeComponentSettings
	bridge            *device.Bridge
	// the bridge once built, which the resolver's pass-through reads from its own workers
	builtBridge atomic.Pointer[device.Bridge]
	host        *urBridgeHost
	component   *sidecar.BridgeComponent
	remove      func()
	// removes the dialer the Sidecar's egress opens its exit links by (cmd_fetch_egress.go), nil for none
	removeExitDialer func()
	// ends the reads of the private names' zones
	removeNameZones func()
	// the private names' zones as last read, with the names the network publishes there; nil before the first read
	nameZones atomic.Pointer[sidecar.BridgeNameZones]
	// what the enclave's daemon opens its egress by, nil on every other host (enclave_egress_tun.go)
	enclave *urEnclaveBridge
	// the port of this host's address its bridge keeps for device attach, 0 for none
	deviceSshPort uint32
	cancel        context.CancelFunc
}

// The folder of a network's posture: bridge/<network_id>, and for a store a device holds its own per genesis, as the
// follower keeps that store's log. A posture refuses every state off the chain it is anchored to, so the bridge of a
// device that joined its network's own store, whose log is another chain than the island's it left, starts a posture
// of that store's, and a daemon that starts again finds it. Hosted has one folder whatever genesis is served, so a
// posture there still refuses another chain. A log no store names yet reads as hosted's.
func urBridgePostureDirectory(stateDirectory string, networkId sidecar.Id, genesisSha256 []byte, stores ...sidecar.StorageStoreRef) string {
	name := networkId.String()
	for _, store := range stores {
		if store.Mode != sidecar.StorageModeHosted && store.Mode != "" && len(genesisSha256) == sha256.Size && bytes.Equal(store.GenesisSha256, genesisSha256) {
			name = fmt.Sprintf("%s-%s-%x", name, store.Mode, genesisSha256[:8])
			break
		}
	}
	return filepath.Join(stateDirectory, "bridge", name)
}

// Builds a network's bridge and adds its component to the Sidecar: the posture restored first, so the device role is
// in force before any generation serves (DP1, 12.2.5's step 1).
func newUrBridgeWire(ctx context.Context, args *urBridgeWireArgs) (*urBridgeWire, error) {
	if args == nil || args.Sidecar == nil || args.Config == nil {
		return nil, errUrBridgeUnwired
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	self := &urBridgeWire{args: args, cancel: cancel, componentSettings: args.ComponentSettings}
	if self.componentSettings == nil {
		self.componentSettings = sidecar.DefaultBridgeComponentSettings()
	}
	var genesisSha256 []byte
	if log := args.Config.Log(); log != nil {
		genesisSha256 = log.State().GenesisSha256()
	}
	current, inUse := args.Sidecar.StorageStoreRefs()
	store, err := device.NewFilePostureStore(urBridgePostureDirectory(args.StateDirectory, args.NetworkId, genesisSha256, current, inUse))
	if err != nil {
		cancel()
		return nil, err
	}
	settings := device.DefaultBridgeSettings()
	settings.LinkSign = self.sign
	settings.LinkTargetKey = self.targetKey
	settings.EnclaveEgressNone = args.EnclaveEgressNone
	if !args.EnclaveEgressNone {
		settings.DeviceSsh = &device.BridgeDeviceSsh{
			Endpoint: args.Sidecar.DeviceSshBinding(cancelCtx, args.NetworkId), Refused: args.Sidecar.DeviceSshRefusals(),
		}
	} else if args.EnclaveSsh != nil {
		settings.DeviceSsh = &device.BridgeDeviceSsh{Endpoint: args.EnclaveSsh, Agents: true}
	}
	if settings.DeviceSsh != nil {
		self.deviceSshPort = uint32(device.BridgeDeviceSshPort)
	}
	if !args.EnclaveEgressNone && urBridgeResolverUpstream != nil {
		settings.ResolverUpstream = urBridgeResolverUpstream(self.routed)
	}
	self.host = newUrBridgeHost(cancelCtx, settings)
	self.bridge, err = device.NewBridge(cancelCtx, store, self.host, settings)
	if err != nil {
		cancel()
		return nil, err
	}
	self.builtBridge.Store(self.bridge)
	self.component, err = sidecar.NewBridgeComponent(cancelCtx, &sidecar.BridgeComponentArgs{
		NetworkId:       args.NetworkId,
		Identity:        args.Sidecar.Identity,
		Config:          args.Config,
		Heads:           args.Heads,
		Rows:            args.Rows,
		RepoKeyAt:       args.RepoKeyAt,
		AclLocal:        args.AclLocal,
		AclLocalChanged: args.AclLocalChanged,
		ModelExitIds:    args.Sidecar.ModelExitIds,
		ServedRoutes:    args.ServedRoutes,
		DaemonListeners: args.DaemonListeners,
		NameZones:       args.Sidecar.PrivateNameZones,
		// the implicit listeners rule admits tagged sources only while the network's acknowledgment stands
		ListenersNetworkAck: args.Sidecar.ListenersNetworkAck,
		Pairing:             args.Sidecar,
		Log:                 args.Log,
		OnAttach:            self.attach,
		Reach:               self.noteReach,
		ReachManifest:       self.reachManifest,
		Emit:                self.emit,
		Settings:            self.componentSettings,
	})
	if err != nil {
		self.bridge.Close()
		cancel()
		return nil, err
	}
	if err := self.component.SetDeviceRole(&urBridgeSink{bridge: self.bridge, aclReachRefusals: args.AclReachRefusals}); err != nil {
		self.close()
		return nil, err
	}
	self.remove, err = args.Sidecar.AddComponent(self.component)
	if err != nil {
		self.close()
		return nil, err
	}
	// the private names' zones, from the network's own label (§12.9)
	self.removeNameZones = args.Sidecar.FollowBridgeNameZones(cancelCtx, args.NameZones, func(names *sidecar.BridgeNameZones) {
		if names != nil {
			self.nameZones.Store(names)
		}
		self.component.SetNameZones(names)
	})
	// the egress's links to the compute block's exits open over this bridge (cmd_fetch_egress.go; QD-1478)
	if !args.EnclaveEgressNone {
		self.removeExitDialer = installUrFetchExitLinks(args.Sidecar, newUrFetchExitLinks(self), args.Log)
		return self, nil
	}
	self.enclave = &urEnclaveBridge{gate: self.bridge.SetEnclaveEgress, destination: newUrEnclaveDestination(func() (connect.UserNatClient, error) {
		window, err := args.Sidecar.OpenEnclaveEgressWindow(self.host.receivePacket)
		if err != nil {
			return nil, err
		}
		return window, nil
	})}
	if args.EnclaveExit != nil {
		if self.removeExitDialer, err = installUrEnclaveExitLinks(args.Sidecar, self, args.EnclaveExit); err != nil {
			self.close()
			return nil, err
		}
	}
	return self, nil
}

// The strategy a generation's links dial by. It outlives ctx, the generation's own, by CloseReportTimeout at most: the
// links' window clients close once ctx has ended, and report by it the contracts they close, which bill what they sent.
func newUrBridgeStrategy(ctx context.Context, settings *sidecar.SidecarSettings) *connect.ClientStrategy {
	strategyCtx, strategyCancel := sidecar.CloseReportContext(ctx, settings.Connect.CloseReportTimeout)
	context.AfterFunc(strategyCtx, strategyCancel)
	return connect.NewClientStrategy(strategyCtx, sidecar.ServicePlatformClientStrategySettings(
		settings.Connect.ClientStrategySettings, settings.ServiceKeyExchange))
}

// Takes a client generation for the links the next builds mint under.
func (self *urBridgeWire) attach(env *sidecar.SidecarEnv) {
	if env.Identity == nil || env.SidecarApi == nil || env.Api == nil || self.args.SidecarSettings == nil {
		self.host.setGeneration(nil)
		return
	}
	self.host.setGeneration(&urBridgeGeneration{
		api:                env.SidecarApi,
		credentials:        &urBridgeCredentials{api: env.SidecarApi},
		byJwt:              env.Api.ByJwt(),
		sourceClientId:     connect.Id(env.Identity.ClientId),
		strategy:           newUrBridgeStrategy(env.Ctx, self.args.SidecarSettings),
		apiUrl:             self.args.SidecarSettings.ApiUrl,
		platformUrl:        self.args.SidecarSettings.PlatformUrl,
		serviceKeyExchange: self.args.SidecarSettings.ServiceKeyExchange,
	})
}

// §16.8's reach receipt for the flows a grant admitted here, noted to the network's record, which coalesces them
// (sidecar.RecordReach). An error where the Sidecar has no record yet, which the component counts.
func (self *urBridgeWire) noteReach(note *sidecar.RecordReachNote) error {
	record, err := self.args.Sidecar.Record()
	if err != nil {
		return err
	}
	return record.Reach().Note(note)
}

// The model manifest in force for a forward's port on this host (RECORD.md section 12), nil for none or no record.
func (self *urBridgeWire) reachManifest(port uint32) *sidecar.RecordContentRef {
	record, err := self.args.Sidecar.Record()
	if err != nil {
		return nil
	}
	return record.Models().InForce(port)
}

// The component's bridge_alarm, raised on the network's Sidecar, whose events the daemon's callers read.
func (self *urBridgeWire) emit(event sidecar.SidecarEvent) {
	if event.Kind != sidecar.SidecarEventBridgeAlarm {
		return
	}
	self.raise(event.BridgeAlarm, event.SidecarId)
}

// Raises bridge_alarm on the network's Sidecar.
func (self *urBridgeWire) raise(alarm sidecar.SidecarBridgeAlarm, sidecarId *sidecar.Id) {
	if err := self.args.Sidecar.RaiseBridgeAlarm(alarm, sidecarId); err != nil && self.args.Log != nil {
		self.args.Log.Warningf("[bridge]%s an alarm did not raise: %v", self.args.NetworkId, err)
	}
}

// device.BridgeSignFunction over the Sidecar's signer (§17.9's sign row): it refuses what it would not sign.
func (self *urBridgeWire) sign(ctx context.Context, delegation *bridge.WindowDelegation) ([]byte, error) {
	ids := []sidecar.Id{}
	for _, idBytes := range [][]byte{delegation.GetNetworkId(), delegation.GetSubjectSidecarId(), delegation.GetWindowClientId(), delegation.GetTargetSidecarId()} {
		id, err := sidecar.IdFromBytes(idBytes)
		if err != nil {
			return nil, fmt.Errorf("%w: a delegation's id", sidecar.ErrBridgeDelegationRefused)
		}
		ids = append(ids, id)
	}
	request := &sidecar.BridgeDelegationRequest{
		NetworkId:             ids[0],
		SubjectSidecarId:      ids[1],
		WindowClientId:        ids[2],
		WindowClientPublicKey: delegation.GetWindowClientPublicKey(),
		TargetSidecarId:       ids[3],
		NotAfter:              time.UnixMilli(delegation.GetNotAfterMs()),
	}
	if shareIdBytes := delegation.GetShareId(); 0 < len(shareIdBytes) {
		// a share link's: the Sidecar signs it with the share's signer, never the identity key (§17.9's sign row)
		shareId, err := sidecar.IdFromBytes(shareIdBytes)
		if err != nil {
			return nil, fmt.Errorf("%w: a delegation's share", sidecar.ErrBridgeDelegationRefused)
		}
		request.ShareId = shareId
	}
	return self.args.Sidecar.SignWindowDelegation(request)
}

// device.BridgeTargetKeyFunction: the binding api answers for the target client, which the link verifies against the
// identity key the rules pin, so api stays untrusted (§17.9's target row).
func (self *urBridgeWire) targetKey(ctx context.Context, targetSidecarId connect.Id, targetClientId connect.Id) ([]byte, error) {
	generation := func() *urBridgeGeneration {
		self.host.stateLock.Lock()
		defer self.host.stateLock.Unlock()
		return self.host.generation
	}()
	if generation == nil {
		return nil, fmt.Errorf("%w: no client generation", errUrBridgeHostRefused)
	}
	record, err := generation.api.GetIdentityByClient(ctx, sidecar.Id(targetClientId))
	if err != nil {
		return nil, err
	}
	if record.SidecarId != sidecar.Id(targetSidecarId) {
		return nil, fmt.Errorf("%w: api names another sidecar for the target client", errUrBridgeHostRefused)
	}
	return record.Binding, nil
}

// Whether address is routed into the tun, where the resolver's pass-through would loop: the bridge's export holds it.
// False before the bridge is built.
func (self *urBridgeWire) routed(address netip.Addr) bool {
	built := self.builtBridge.Load()
	if built == nil {
		return false
	}
	return slices.ContainsFunc(built.Routes(), func(route netip.Prefix) bool {
		return route.Contains(address.Unmap())
	})
}

// Takes the network's bridge out of the Sidecar and ends it: the egress's exit dialer, then the component, joined, then
// the device role and its links. The Sidecar's remove returns at once where the Sidecar's own close took the component
// off its list first, its Close running on the Sidecar's goroutine and the component's last write to the posture maybe
// still in flight, so the component is closed here too, which joins it (BridgeComponent.Close is safe to repeat and to
// run beside another): nothing of the component's writes to the posture's store after this returns. The store stays for
// the next start.
func (self *urBridgeWire) close() {
	if self.removeNameZones != nil {
		self.removeNameZones()
	}
	if self.enclave != nil {
		// nothing leaves once the bridge has begun to end, and its window is joined
		self.enclave.gate(bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE)
		_ = self.enclave.destination.set(false)
	}
	if self.removeExitDialer != nil {
		self.removeExitDialer()
	}
	if self.remove != nil {
		self.remove()
	}
	if self.component != nil {
		testHookBarrier("bridge_wire.close.join.before", self.args.NetworkId.String())
		self.component.Close()
		testHookBarrier("bridge_wire.close.join.after", self.args.NetworkId.String())
	}
	if self.bridge != nil {
		self.bridge.Close()
	}
	self.cancel()
}

// The labels right under the private names' zones that the network publishes, as last read.
func (self *urBridgeWire) publishedNames() []string {
	names := self.nameZones.Load()
	if names == nil {
		return nil
	}
	return names.PublishedNames
}

// The network's bridge as the daemon's tun methods reach it.
func (self *urBridgeWire) network() *urBridgeNetwork {
	network := &urBridgeNetwork{
		networkId:         self.args.NetworkId,
		bridge:            self.bridge,
		links:             self.host,
		paired:            self.args.Sidecar.Paired,
		componentSettings: self.componentSettings,
		alarm: func(alarm sidecar.SidecarBridgeAlarm) {
			self.raise(alarm, nil)
		},
		close:      self.close,
		checkClock: self.bridge.CheckClock,
		// ur tun's choices for default traffic, in the network's sealed local state (tun_default.go)
		choices: newUrTunSealedChoices(self.args.Sidecar),
		// the translator's /48 beside them (tun_translator.go)
		translator: newUrTunSealedTranslator(self.args.Sidecar),
		enclave:    self.enclave,
	}
	if self.enclave != nil {
		network.destination = self.enclave.destination
	}
	return network
}

// One network's bridge as the daemon's tun methods reach it: a wire's, or a test's fakes.
type urBridgeNetwork struct {
	enclaveDial sidecar.SshDeviceDial
	networkId   sidecar.Id
	bridge      urTunBridge
	links       urTunLinks
	config      *urBridgeConfig
	// whether the network's sidecar is a paired child, whose app's device role may hold the block (§17.11's yield)
	paired            func() bool
	componentSettings *sidecar.BridgeComponentSettings
	// raises bridge_alarm on the network's Sidecar, nil for none: the daemon's shared_block (bridge_shared_block.go)
	alarm func(alarm sidecar.SidecarBridgeAlarm)
	// ends the bridge, nil for none
	close func()
	// has the bridge read the clock again at once, nil for none: device.Bridge.CheckClock, which the daemon calls when
	// the host resumes (resume.go)
	checkClock func()
	// where §17.5's translator /48 is kept (tun_translator.go); nil keeps it for the daemon's life alone, in memory
	translator urTunTranslatorStore
	// where ur tun's choices for the network's default traffic are kept (tun_default.go); nil keeps them for the
	// daemon's life alone, in memory
	choices urTunChoiceStore
	// the connect client's destination under auto, nil for none, which is every network's but a measured enclave's
	// (tun_default.go)
	destination urTunDestination
	// a measured enclave's bridge's gate and destination, nil on every other host (enclave_egress_tun.go)
	enclave *urEnclaveBridge
	// §17.7.1's discovery beside the bridge, nil where none runs (bridge_discovery_wire.go)
	discovery *urBridgeDiscovery
	// whether the network's Sidecar still follows the config through the follower the bridge was built over, which it
	// does not once it has closed, or has joined another store: such a bridge is ended and another built. Nil reads
	// that it does
	current func() bool
	// takes the bridge off the daemon's, set as it is added
	forget func()
}

// What builds a network's bridge over the daemon's config follower for it.
type urBridgeBuildFunction func(ctx context.Context, networkId sidecar.Id, running *sidecar.Sidecar) (*urBridgeNetwork, error)

// What a daemon's bridges are built over.
type urBridgeDaemonArgs struct {
	Instance string
	// The platform's half of ur tun, nil where ur tun does not run (errUrTunPlatform).
	System urTunSystem
	// Builds a network's bridge on demand. Nil until the daemon follows a network's config (the file's comment), and
	// every network then answers errUrBridgeUnwired.
	Build urBridgeBuildFunction
	// The networks in the order this device joined them, oldest first, which decides who routes a shared block
	// (bridge_shared_block.go): sidecar.json's. Nil ranks every network by its id.
	JoinOrder func() []sidecar.Id
	Settings  *urTunSettings
	Log       sidecar.Logger
	// Called after each of the tun's syncs has applied, with its error; nil for none. A test's barrier.
	OnTunSync func(err error)
	// Called after each build follow starts as a follower stands, with the network and the build's error; nil for none.
	// A test's barrier.
	OnFollowBuilt func(networkId sidecar.Id, err error)
	// The platform's watch for the host's resume, at each of which every bridge reads the clock again (resume.go);
	// nil watches nothing, and the bridges' capped waits cover the host.
	ResumeWatch urResumeWatchFunction
	// How often the core's checks the composition adds run where no wake reaches the daemon (resume.go): the bridges'
	// own cap, device.BridgeSettings.ClockCheckInterval, the one interval on a desktop. Non-positive runs them only at
	// a resume.
	ClockCheckInterval time.Duration
	// What the cap's and the shared blocks' waits read. Nil is real time.
	Clock sidecar.Clock
}

// The daemon's bridges and the instance's one OS tun (the file's comment). Safe for concurrent use.
type urBridgeDaemon struct {
	ctx       context.Context
	cancel    context.CancelFunc
	instance  string
	system    urTunSystem
	build     urBridgeBuildFunction
	joinOrder func() []sidecar.Id
	settings  *urTunSettings
	log       sidecar.Logger
	onTunSync func(err error)
	// a test's barrier after each build a follower's standing starts, nil for none
	onFollowBuilt func(networkId sidecar.Id, err error)
	// the waits on followers to stand (follow), which close joins
	followers sync.WaitGroup

	// serializes what starts or ends the tun and builds a bridge, which do I/O, so two ur tun calls cannot race
	operationLock sync.Mutex
	// serializes the shared blocks' judgments
	sharedJudgeLock sync.Mutex
	// wakes the shared blocks' judgment; closed when it has returned
	sharedWake chan struct{}
	sharedDone chan struct{}
	// closed when the resume watch has returned, or at once with none
	resumeDone chan struct{}
	// what the cap on the core's checks waits on, and closed when the cap has returned, or at once with none
	clock        sidecar.Clock
	clockCapDone chan struct{}

	stateLock sync.Mutex
	networks  map[sidecar.Id]*urBridgeNetwork
	// the core's checks of its wall-clock ends, by the id addClockCheck gave each (resume.go)
	coreClockChecks   map[uint64]func()
	coreClockCheckSeq uint64
	tun               *urTun
	// the network whose tun ended with a retired bridge, which comes back up over the one built next (returnOwedTun);
	// nil for none
	owedTun *sidecar.Id
	closed  bool
	// what the last judgment found
	sharedBlocks []urSharedBlock
}

// A daemon's bridges' args: the platform's half of ur tun where it runs, its watch for the host's resume where it has
// one and the cap its bridges take (resume.go), and no builder, which the daemon's composition sets over its followers
// (newUrBridgeBuild).
func urBridgeDaemonArgsOf(instance string, log sidecar.Logger) *urBridgeDaemonArgs {
	settings := defaultUrTunSettings()
	var system urTunSystem
	if urTunPlatform != nil {
		system = urTunPlatform(settings, log)
	}
	return &urBridgeDaemonArgs{
		Instance:    instance,
		System:      system,
		Settings:    settings,
		Log:         log,
		ResumeWatch: urResumeWatch,
		// each network's bridge takes DefaultBridgeSettings (newUrBridgeWire), whose cap is the daemon's one interval
		ClockCheckInterval: device.DefaultBridgeSettings().ClockCheckInterval,
	}
}

// The daemon's bridges, living until ctx ends or close.
func newUrBridgeDaemon(ctx context.Context, args *urBridgeDaemonArgs) *urBridgeDaemon {
	cancelCtx, cancel := context.WithCancel(ctx)
	settings := args.Settings
	if settings == nil {
		settings = defaultUrTunSettings()
	}
	log := args.Log
	if log == nil {
		log = sidecar.NewNoopLogger()
	}
	self := &urBridgeDaemon{
		ctx:       cancelCtx,
		cancel:    cancel,
		instance:  args.Instance,
		system:    args.System,
		build:     args.Build,
		joinOrder: args.JoinOrder,
		onTunSync: args.OnTunSync,

		onFollowBuilt: args.OnFollowBuilt,
		settings:      settings,
		log:           log,
		sharedWake:    make(chan struct{}, 1),
		sharedDone:    make(chan struct{}),
		resumeDone:    make(chan struct{}),
		clock:         args.Clock,
		networks:      map[sidecar.Id]*urBridgeNetwork{},

		clockCapDone:    make(chan struct{}),
		coreClockChecks: map[uint64]func(){},
	}
	if self.clock == nil {
		self.clock = sidecar.RealClock{}
	}
	if system, ok := self.system.(urTunPastEndSystem); ok {
		// one daemon runs an instance, and it starts with no tun: what the resolver holds of the instance's is a past
		// daemon's, which did not live to take it off
		system.ClearPastEnd(urTunDeviceName(self.instance, self.settings.DeviceNameByteCount))
	}
	go self.runSharedBlocks()
	if args.ResumeWatch != nil {
		go self.runResumeWatch(args.ResumeWatch)
	} else {
		close(self.resumeDone)
	}
	if 0 < args.ClockCheckInterval {
		go self.runClockCap(args.ClockCheckInterval)
	} else {
		close(self.clockCapDone)
	}
	return self
}

// Holds a network's bridge, which the daemon's composition built, and judges the shared blocks on each of its changes;
// the returned function forgets it again.
func (self *urBridgeDaemon) addNetwork(network *urBridgeNetwork) (func(), error) {
	if network.choices == nil {
		network.choices = &urTunMemoryChoices{}
	}
	if network.translator == nil {
		network.translator = &urTunMemoryTranslator{}
	}
	err := func() error {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return errUrTunClosed
		}
		if _, held := self.networks[network.networkId]; held {
			return fmt.Errorf("a bridge runs for network %s already", network.networkId)
		}
		self.networks[network.networkId] = network
		return nil
	}()
	if err != nil {
		return nil, err
	}
	// each change of the bridge's, a block among them, has the shared blocks judged again
	removeChange := network.bridge.AddChangeCallback(self.wantSharedBlocks)
	self.wantSharedBlocks()
	forget := func() {
		forgotten := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.networks[network.networkId] == network {
				delete(self.networks, network.networkId)
				return true
			}
			return false
		}()
		removeChange()
		if forgotten {
			self.wantSharedBlocks()
		}
	}
	network.forget = forget
	return forget, nil
}

// Ends a network's bridge, and the tun first where that carries it. Under operationLock.
func (self *urBridgeDaemon) endNetworkWithLock(network *urBridgeNetwork) {
	tun := func() *urTun {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.tun
	}()
	if tun != nil && tun.networkId == network.networkId {
		tun.close()
	}
	network.forget()
	if network.close != nil {
		network.close()
	}
}

// Ends the bridge of a network whose Sidecar has closed, a logout's, so it serves nothing on for a device that left,
// and the next device of the same network here has a bridge, and so an approval gate, of its own. One that is still
// current stays.
func (self *urBridgeDaemon) endStale(networkId sidecar.Id) {
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	network := func() *urBridgeNetwork {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		network := self.networks[networkId]
		if self.owedTun != nil && *self.owedTun == networkId && (network == nil || !network.followed()) {
			// the tun of a device that left comes back over no bridge of the next one's
			self.owedTun = nil
		}
		return network
	}()
	if network != nil && !network.followed() {
		self.endNetworkWithLock(network)
	}
}

// The network's bridge: the one held where it is current, else one built now. Under operationLock.
func (self *urBridgeDaemon) networkWithLock(networkId sidecar.Id, running *sidecar.Sidecar) (*urBridgeNetwork, error) {
	network, closed := func() (*urBridgeNetwork, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.networks[networkId], self.closed
	}()
	if closed {
		return nil, errUrTunClosed
	}
	if network != nil && network.followed() {
		return network, nil
	}
	if self.build == nil || running == nil {
		return nil, errUrBridgeUnwired
	}
	if network != nil {
		self.retireWithLock(network)
	}
	network, err := self.build(self.ctx, networkId, running)
	if err != nil {
		return nil, err
	}
	if _, err := self.addNetwork(network); err != nil {
		if network.close != nil {
			network.close()
		}
		return nil, err
	}
	return network, nil
}

// Whether the network's bridge still follows its config. True for a bridge built over no follower.
func (self *urBridgeNetwork) followed() bool { return self.current == nil || self.current() }

// Forgets and ends a network's bridge whose follower has closed, and the tun over it, which is owed again. Under
// operationLock.
func (self *urBridgeDaemon) retireWithLock(network *urBridgeNetwork) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.tun != nil && self.tun.networkId == network.networkId {
			self.owedTun = &network.networkId
		}
	}()
	self.endNetworkWithLock(network)
	self.log.Infof("[bridge]%s its follower closed: its bridge is built again over the next", network.networkId)
}

// Whether the network's tun ended with its last bridge, and has neither come back since nor been taken down.
func (self *urBridgeDaemon) owesTun(networkId sidecar.Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.owedTun != nil && *self.owedTun == networkId && self.tun == nil && !self.closed
}

// Brings the tun the network is owed up again over the bridge that follows its config now, and answers the failure
// after which it is still owed, for follow to try again: a resolver or a device away for a moment must not take a
// computer that was on the network off it, with a line in the log alone to say so. Nil once it is up, or owed no more:
// ur tun down ends the debt, ur tun pays it, and an app's bridge that holds the block by now takes it over, as it ends
// a tun that asks to come up (§17.11's yield).
func (self *urBridgeDaemon) returnOwedTun(networkId sidecar.Id, running *sidecar.Sidecar) error {
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	if !self.owesTun(networkId) {
		return nil
	}
	_, err := self.tunUpWithLock(networkId, running, nil)
	if errors.Is(err, errUrTunYield) {
		self.log.Warningf("[tun]%s does not come back over the network's new bridge: %s", networkId, err)
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.owedTun = nil
		return nil
	}
	return err
}

// Owes the network the tun that ended with its root helper, and brings it back over the same bridge, at once and then
// every SyncRetryInterval: until it is up, ur tun down ends the debt, the helper is gone for good, or the daemon ends.
func (self *urBridgeDaemon) returnLostTun(networkId sidecar.Id, running *sidecar.Sidecar) {
	started := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || self.tun != nil {
			return false
		}
		self.owedTun = &networkId
		self.followers.Add(1)
		return true
	}()
	if !started {
		return
	}
	go func() {
		defer self.followers.Done()
		for {
			err := self.returnOwedTun(networkId, running)
			if err == nil {
				return
			}
			self.log.Warningf("[tun]%s did not come back after its helper ended: %s", networkId, err)
			if errors.Is(err, errUrTunPrivilege) {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				self.owedTun = nil
				return
			}
			select {
			case <-self.ctx.Done():
				return
			case <-self.clock.After(self.settings.SyncRetryInterval):
			}
		}
	}()
}

// Brings the instance's tun up over the network's bridge, or answers it as it is when it carries that network
// already, with change applied to the network's choices for default traffic first, kept, and planned at once where the
// tun is up (tun_default.go; QD-1052). Refuses where the platform has no tun, while the tun carries another network,
// and when an app's bridge holds the block on this host (§17.11's yield): a paired sidecar's app runs the device role
// in its VPN component whenever that runs (owner decision 197), so a route inside the block on another interface is
// its.
func (self *urBridgeDaemon) tunUp(networkId sidecar.Id, running *sidecar.Sidecar, change *urTunChoiceChange) (*urTunStatus, error) {
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	return self.tunUpWithLock(networkId, running, change)
}

// tunUp's body, under operationLock.
func (self *urBridgeDaemon) tunUpWithLock(networkId sidecar.Id, running *sidecar.Sidecar, change *urTunChoiceChange) (*urTunStatus, error) {
	if self.system == nil {
		return nil, errUrTunPlatform
	}
	current := func() *urTun {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.tun
	}()
	if current != nil && current.networkId != networkId {
		return nil, fmt.Errorf("ur tun carries network %s: ur tun down first", current.networkId)
	}
	network, err := self.networkWithLock(networkId, running)
	if err != nil {
		return nil, err
	}
	choices, err := self.choicesWithLock(network, change)
	if err != nil {
		return nil, err
	}
	if current != nil {
		return current.setChoices(choices), nil
	}
	name := urTunDeviceName(self.instance, self.settings.DeviceNameByteCount)
	if block := network.bridge.Status().Block; block.IsValid() && network.paired != nil && network.paired() {
		holder, err := self.system.RoutedElsewhere(name, block)
		if err != nil {
			return nil, err
		}
		if holder != "" {
			return nil, fmt.Errorf("%w: its interface %s routes the network's block on this host", errUrTunYield, holder)
		}
	}
	// judged now, so the first sync already leaves off a block another network routes here
	self.judgeSharedBlocks()
	tun, err := startUrTun(self.ctx, &urTunArgs{
		Name:      name,
		NetworkId: networkId,
		System:    self.system,
		Bridge:    network.bridge,
		Links:     network.links,
		Settings:  self.settings,
		Log:       self.log,
		Clock:     self.clock,
		Withheld: func() []urSharedBlock {
			return self.sharedBlocksFor(networkId)
		},
		Choices:     &choices,
		Destination: network.destination,
		Translator: func() (netip.Prefix, error) {
			return urTunTranslatorPrefix(network.translator)
		},
		OnClose: func(tun *urTun, reason error) {
			self.forgetTun(tun, reason)
			if errors.Is(reason, errUrTunHelperLost) {
				self.returnLostTun(networkId, running)
			}
		},
		OnSync: self.onTunSync,
	})
	if err != nil {
		return nil, err
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.tun = tun
		self.owedTun = nil
	}()
	// the device can send into the overlay now, so its discovery watches (§17.7.1's viewer row), and a Linux
	// advertising proxy answers on the tun's link
	if network.discovery != nil {
		network.discovery.setViewing(tun)
	}
	self.log.Infof("[tun]%s up", networkId)
	return tun.status(), nil
}

// Forgets the tun once it has closed, on whichever path: the tun's OnClose. The network's discovery stops watching.
func (self *urBridgeDaemon) forgetTun(tun *urTun, reason error) {
	discovery := func() *urBridgeDiscovery {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.tun == tun {
			self.tun = nil
		}
		if network := self.networks[tun.networkId]; network != nil {
			return network.discovery
		}
		return nil
	}()
	if discovery != nil {
		discovery.setViewing(nil)
	}
}

// Ends the tun, removing its routes, or the wait of one that was to come back. False when there was neither.
func (self *urBridgeDaemon) tunDown() bool {
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	tun, owed := func() (*urTun, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		owed := self.owedTun != nil
		self.owedTun = nil
		return self.tun, owed
	}()
	if tun == nil {
		return owed
	}
	tun.close()
	return true
}

// Whether ur tun is up, or comes back over a bridge still to be built.
func (self *urBridgeDaemon) holdsTun() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.tun != nil || self.owedTun != nil
}

// The tun's status, nil while it is down.
func (self *urBridgeDaemon) tunStatus() *urTunStatus {
	tun := func() *urTun {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.tun
	}()
	if tun == nil {
		return nil
	}
	return tun.status()
}

// The network's bridge for ur tun ip, built if it is not held. Refuses as networkWithLock does.
func (self *urBridgeDaemon) bridgeNetwork(networkId sidecar.Id, running *sidecar.Sidecar) (*urBridgeNetwork, error) {
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	return self.networkWithLock(networkId, running)
}

// Ends the tun and every bridge, with the daemon. Waits for the tun's routes to go, for every bridge's component, and
// for every wait on a follower, which ends with the daemon: one whose follower stood first finds the daemon closed and
// builds nothing.
func (self *urBridgeDaemon) close() {
	func() {
		self.operationLock.Lock()
		defer self.operationLock.Unlock()
		var tun *urTun
		networks := []*urBridgeNetwork{}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.closed = true
			tun = self.tun
			for _, network := range self.networks {
				networks = append(networks, network)
			}
			clear(self.networks)
		}()
		if tun != nil {
			tun.close()
		}
		for _, network := range networks {
			if network.close != nil {
				network.close()
			}
		}
	}()
	self.cancel()
	// outside operationLock, which a follower's build waits on
	self.followers.Wait()
	<-self.sharedDone
	<-self.resumeDone
	<-self.clockCapDone
}

// Builds the network's bridge once running's follower stands (QD-1478): each followed network's bridge is composed, so
// its host serves its routes and exits and its egress links to the compute block's exits, whether or not ur tun ever
// asks. The network's approval gate is installed with it, so without a bridge every action that needs one is refused:
// a build that fails is logged and tried again, FollowRetryInterval after, each wait twice the one before up to
// FollowRetryMaxInterval. Called again for the follower that replaces a closed one, whose bridge is then retired for a
// new one, the tun it carried up again: one that does not come up is tried every SyncRetryInterval for as long as the
// network is owed it and this follower is the network's. Waits on a goroutine close joins; a follower that never stands
// or closes, or a daemon that closes first, builds nothing.
func (self *urBridgeDaemon) follow(running *sidecar.Sidecar, follower *sidecar.SidecarConfigFollower) {
	if running == nil || follower == nil || self.build == nil {
		return
	}
	started := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return false
		}
		self.followers.Add(1)
		return true
	}()
	if !started {
		return
	}
	go func() {
		defer self.followers.Done()
		wait := self.settings.FollowRetryInterval
		// said once for each failure, not at each try
		said := ""
		var networkId sidecar.Id
		var tunErr error
		for {
			client, err := follower.WaitStanding(self.ctx)
			if err != nil {
				return
			}
			networkId = client.NetworkId()
			_, err = self.bridgeNetwork(networkId, running)
			closed := errors.Is(err, errUrTunClosed)
			if err != nil && !closed && err.Error() != said {
				said = err.Error()
				self.log.Warningf("[bridge]%s no bridge was built as the network's follower stood: %s", networkId, err)
			}
			if err == nil {
				tunErr = self.returnOwedTun(networkId, running)
			}
			if self.onFollowBuilt != nil {
				self.onFollowBuilt(networkId, err)
			}
			if closed {
				return
			}
			if err == nil {
				break
			}
			select {
			case <-self.ctx.Done():
				return
			case <-self.clock.After(wait):
			}
			wait = min(2*wait, self.settings.FollowRetryMaxInterval)
		}
		said = ""
		for tunErr != nil {
			if message := tunErr.Error(); message != said {
				said = message
				self.log.Warningf("[tun]%s did not come back over the network's new bridge, and is tried again: %s", networkId, message)
			}
			select {
			case <-self.ctx.Done():
				return
			case <-self.clock.After(self.settings.SyncRetryInterval):
			}
			if running.ConfigFollower() != follower {
				// the follower that replaces this one takes the tun up
				return
			}
			tunErr = self.returnOwedTun(networkId, running)
		}
	}()
}
