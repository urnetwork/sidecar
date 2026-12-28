// The Forwarder's follow and witness on the root's fakes (BRIDGE-M8-05; DESIGN-DETAILS 4.2.5): a config-client world's
// projection, heads and clock, a sink that holds what it is handed as a posture would, a gkm that serves the test's
// generations and wraps, and a key set the test hands off. No sidecar role runs.

package sidecar

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What the fakes were called with, in order.
type testForwarderEvents struct {
	stateLock sync.Mutex
	events    []string
}

func (self *testForwarderEvents) add(event string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.events = append(self.events, event)
}

func (self *testForwarderEvents) list() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.events)
}

// A device role's posture as the Forwarder sees it: it holds the pins it is handed, applies a revocation as a denial
// and wants a compile for every other entry, and records each call.
type testForwarderSink struct {
	events    *testForwarderEvents
	stateLock sync.Mutex
	decision  BridgeSinkDecision
	// run inside SetState before the state is taken; an error refuses it
	onState func(state *bridge.BridgeState) error
	// what DropState answers, with nothing dropped, nil for none
	dropErr error
}

func (self *testForwarderSink) SetPending(pending *bridge.Pending) error {
	self.stateLock.Lock()
	if self.decision.State == BridgeSinkLegacy {
		self.decision.State = BridgeSinkPending
	}
	self.stateLock.Unlock()
	self.events.add("pending")
	return nil
}

func (self *testForwarderSink) SetState(state *bridge.BridgeState, log *BridgeStateLog) error {
	self.stateLock.Lock()
	onState := self.onState
	self.stateLock.Unlock()
	if onState != nil {
		if err := onState(state); err != nil {
			return err
		}
	}
	n := state.GetAuth().GetVersion()
	dropped := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if n < self.decision.StatePin.GetVersion() {
			return true
		}
		self.decision.State = BridgeSinkEnforcing
		self.decision.StatePin = proto.Clone(state.GetAuth()).(*bridge.AuthPin)
		if self.decision.Pin.GetVersion() <= n {
			self.decision.Pin = proto.Clone(state.GetAuth()).(*bridge.AuthPin)
			self.decision.CompileWanted = false
		}
		return false
	}()
	if dropped {
		self.events.add(fmt.Sprintf("state %d dropped", n))
		return nil
	}
	self.events.add(fmt.Sprintf("state %d of %d entries", n, len(log.Entries)))
	return nil
}

func (self *testForwarderSink) ApplyDeltas(log *BridgeStateLog) error {
	positions := []string{}
	self.stateLock.Lock()
	for _, entryBytes := range log.Entries {
		entry := &bridge.AuthEntry{}
		if err := proto.Unmarshal(entryBytes, entry); err != nil {
			self.stateLock.Unlock()
			return err
		}
		chain, _ := bridge.AuthChainDigest(entry.GetN(), entry.GetPrevChain(), entry.GetKind(), entry.GetTimeMs(), entry.GetBody())
		self.decision.Pin = &bridge.AuthPin{Version: entry.GetN(), Chain: chain[:]}
		signed := &bridge.Signed{}
		denial := false
		if entry.GetKind() == bridge.AuthEntryKindStatement && proto.Unmarshal(entry.GetBody(), signed) == nil {
			signedType := bridge.SignedType(signed.GetType())
			denial = signedType == bridge.SignedType_SIGNED_SIDECAR_REVOKE || signedType == bridge.SignedType_SIGNED_DELEGATION_REVOKE
		}
		if !denial {
			self.decision.CompileWanted = true
		}
		positions = append(positions, fmt.Sprint(entry.GetN()))
	}
	self.stateLock.Unlock()
	self.events.add("deltas " + strings.Join(positions, ","))
	return nil
}

func (self *testForwarderSink) SetFork(fork bool) error {
	self.stateLock.Lock()
	self.decision.Fork = fork
	self.stateLock.Unlock()
	self.events.add(fmt.Sprint("fork ", fork))
	return nil
}

func (self *testForwarderSink) DropState(from uint64) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.dropErr != nil {
		return self.dropErr
	}
	if self.decision.State == BridgeSinkEnforcing && from <= self.decision.StatePin.GetVersion() {
		self.decision.State, self.decision.StatePin, self.decision.Pin = BridgeSinkPending, nil, nil
	}
	self.events.add(fmt.Sprint("drop from ", from))
	return nil
}

func (self *testForwarderSink) Decision() BridgeSinkDecision {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.decision
}

// A forwarding key set as sdk's hand-off holds it: the current slot's Delegation and key, and the reader keys handed
// off so far.
type testForwarderKeys struct {
	stateLock    sync.Mutex
	delegationId [sha256.Size]byte
	key          *bridge.SigningKey
	readerKeys   []ForwarderReaderKey
}

func (self *testForwarderKeys) Delegation() ([sha256.Size]byte, []byte, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.key == nil {
		return [sha256.Size]byte{}, nil, false
	}
	return self.delegationId, self.key.PublicKey(), true
}

func (self *testForwarderKeys) Sign(purpose string, signedType bridge.SignedType, body []byte) ([]byte, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.key == nil {
		return nil, errors.New("no forwarding key set is current")
	}
	return self.key.Sign(purpose, signedType, body)
}

func (self *testForwarderKeys) ReaderKeys() ([]ForwarderReaderKey, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.readerKeys), nil
}

// Hands off one more reader key.
func (self *testForwarderKeys) handOff(delegationId []byte, readerKey hpke.PrivateKey) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.readerKeys = append(self.readerKeys, ForwarderReaderKey{DelegationId: [sha256.Size]byte(delegationId), PrivateKey: readerKey})
}

// gkm as the forwarding client reads it: the config group's GenRotates in order, and each generation's wraps by
// recipient.
type testForwarderGkm struct {
	stateLock   sync.Mutex
	generations []*bridge.Signed
	wraps       map[uint64]map[string][]*bridge.Signed
	// how many wraps queries asked late
	lateAskCount int
	// how many reads of the generations it answered
	generationsReadCount int
	// run at each read of the generations before it answers; an error fails the read
	onGenerations func(ctx context.Context) error
}

func (self *testForwarderGkm) Generations(ctx context.Context, repoId Id, groupId Id, since uint64) (*protocol.GkmGenerationsReply, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.onGenerations != nil {
		if err := self.onGenerations(ctx); err != nil {
			return nil, err
		}
	}
	self.generationsReadCount += 1
	reply := &protocol.GkmGenerationsReply{}
	if since < uint64(len(self.generations)) {
		reply.Generations = slices.Clone(self.generations[since:])
	}
	return reply, nil
}

func (self *testForwarderGkm) Wraps(ctx context.Context, repoId Id, groupId Id, generation uint64, query *GkmWrapsQuery) (*protocol.GkmWrapsReply, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if 0 < len(query.Want) {
		self.lateAskCount += 1
	}
	return &protocol.GkmWrapsReply{Wraps: slices.Clone(self.wraps[generation][query.Recipient])}, nil
}

// None: generations are listed in the hand-off's group, as a gkm holding no form of the repo has them
// (bridge_forward_keys_reform_test.go's gkm serves a re-formed config's).
func (self *testForwarderGkm) Forms(ctx context.Context, repoId Id) (*protocol.GkmFormsReply, error) {
	return &protocol.GkmFormsReply{}, nil
}

// The heads the net's writer saved, each with the fixture's block, as the forwarding reader key opens them.
type testForwarderHeads struct {
	world *testForwarderWorld
	reads atomic.Int64
	// a head to answer for every version instead, as a server serving another's
	forged atomic.Pointer[ConfigHead]
	// run at each read before it answers; an error fails the read
	onRead func(ctx context.Context) error
	// files every head it answers carries besides the net's, as admissions' keys/<hex hash> files are; set before the
	// first read
	files map[string][]byte
}

func (self *testForwarderHeads) ReadConfigHead(ctx context.Context, configVersion uint64, configHeadSha256 []byte) (*ConfigHead, error) {
	self.reads.Add(1)
	if self.onRead != nil {
		if err := self.onRead(ctx); err != nil {
			return nil, err
		}
	}
	if forged := self.forged.Load(); forged != nil {
		return forged, nil
	}
	head := self.world.ledger.heads[configVersion]
	if head == nil || !bytes.Equal(configHeadSha256, testConfigHeadSha256(configVersion)) {
		return nil, ErrConfigHeadUnavailable
	}
	head, err := head.WithFile(ConfigHeadBridgeBlockPath, self.world.blockFile)
	for path, data := range self.files {
		if err != nil {
			break
		}
		head, err = head.WithFile(path, data)
	}
	return head, err
}

// The world's store, which refuses to create one record when a test says, as a kill before it would.
type testForwarderStore struct {
	*testConfigClientStore
	onCreate func(name string) error
}

func (self *testForwarderStore) Create(name string) (SidecarStoreWriter, error) {
	if self.onCreate != nil {
		if err := self.onCreate(name); err != nil {
			return nil, err
		}
	}
	return self.testConfigClientStore.Create(name)
}

// The Forwarder's world: a network whose host sidecar S filed a forwarding Delegation with a real reader key, S and a
// peer addressed under generation 1, and the fakes a VPN component would give the Forwarder.
type testForwarderWorld struct {
	*testConfigClientWorld
	// the net's writer: its judge, and the head each base names
	ledger       *testBridgeLedgerNet
	host         testConfigDevice
	peer         testConfigDevice
	groupId      Id
	blockFile    []byte
	delegationId []byte
	readerKey    hpke.PrivateKey
	sink         *testForwarderSink
	// the sink and the log the Forwarder is built over, sink and a log that drops everything where nil
	forwardSink ForwarderSink
	forwardLog  Logger
	keys        *testForwarderKeys
	gkm         *testForwarderGkm
	// the gkm the Forwarder is built over, gkm where nil
	forwardGkm   ForwarderGkm
	forwardHeads *testForwarderHeads
	// the reader the Forwarder is built over, forwardHeads where nil
	heads        ConfigHeadReader
	forwardStore *testForwarderStore
	// the store the Forwarder is built over, forwardStore where nil
	store ForwarderStore
	// the world's projection, unreachable while a test says
	api       *testForwarderFailingProjection
	events    *testForwarderEvents
	settings  *ForwarderSettings
	heapInUse atomic.Int64
	lapsed    atomic.Bool
	// the private names' zones the Forwarder starts with, nil for none
	nameZones *BridgeNameZones
	stateLock sync.Mutex
	// api's signed binding of each sidecar
	bindings map[Id][]byte
	// run at each read of a binding before api answers it; an error fails the read
	onBinding func(sidecarId Id) error
	// what the Forwarder tells its host of each compile the sink took, nil for no one
	onCompiled func(status ForwarderStatus)
}

// An X-Wing reader key from a label, the same on every run.
func testForwarderReaderKey(t testing.TB, label string) hpke.PrivateKey {
	t.Helper()
	privateKey, err := hpke.MLKEM768X25519().NewPrivateKey(gkmTestBytes("forwarder reader "+label, 32))
	if err != nil {
		t.Fatal(err)
	}
	return privateKey
}

func newTestForwarderWorld(t *testing.T) *testForwarderWorld {
	clientWorld := newTestConfigClientWorld(t)
	net := clientWorld.net
	// the net's own reader judges bodies with generation 1's key, as the config's writers do
	ledger := newTestBridgeLedgerNetOver(t, net)
	_, laptop, desktop := testBridgeCast(net)
	self := &testForwarderWorld{
		testConfigClientWorld: clientWorld,
		ledger:                ledger,
		host:                  laptop,
		peer:                  desktop,
		groupId:               testConfigId("config group"),
		blockFile:             net.sign(net.owner, bridge.SignedType_SIGNED_BRIDGE_BLOCK, testBridgeCompileBlock()),
		events:                &testForwarderEvents{},
		gkm:                   &testForwarderGkm{wraps: map[uint64]map[string][]*bridge.Signed{}},
		keys:                  &testForwarderKeys{},
		settings:              DefaultForwarderSettings(ForwarderHostDesktop),
		bindings:              map[Id][]byte{},
		nameZones:             &BridgeNameZones{Zones: []string{"net.ur.example"}},
	}
	self.sink = &testForwarderSink{events: self.events, decision: BridgeSinkDecision{State: BridgeSinkLegacy}}
	self.forwardHeads = &testForwarderHeads{world: self}
	self.forwardStore = &testForwarderStore{testConfigClientStore: clientWorld.store}
	self.api = &testForwarderFailingProjection{inner: clientWorld.projection}
	self.settings.CompileDelay = 0
	self.settings.CompileMinInterval = 0
	self.settings.ConfigLog = testConfigLogSettings()

	var forwardKey *bridge.SigningKey
	self.delegationId, self.readerKey, forwardKey = self.forward("host")
	self.keys.delegationId, self.keys.key = [sha256.Size]byte(self.delegationId), forwardKey
	self.keys.handOff(self.delegationId, self.readerKey)
	net.mustPost(laptop, bridge.SignedType_SIGNED_BRIDGE_ADDRESS, net.bridgeAddress(laptop, testBridgeIpv4(100, 80, 3, 7)))
	net.mustPost(desktop, bridge.SignedType_SIGNED_BRIDGE_ADDRESS, net.bridgeAddress(desktop, testBridgeIpv4(100, 80, 3, 9)))
	clientWorld.publish()
	return self
}

// Files a forwarding Delegation of the host under a real reader key from label: its id, the reader key and the
// forwarding key.
func (self *testForwarderWorld) forward(label string) ([]byte, hpke.PrivateKey, *bridge.SigningKey) {
	self.t.Helper()
	readerKey := testForwarderReaderKey(self.t, label)
	statement, forwardKey := self.net.forwardingStatement(self.host, label)
	statement.ReaderXwingPublicKey = readerKey.PublicKey().Bytes()
	verdict := self.net.mustPost(self.host, bridge.SignedType_SIGNED_DELEGATION, statement)
	return bytes.Clone(verdict.StatementId[:]), readerKey, forwardKey
}

// api's binding of a device to a client, signed by the device's identity key.
func (self *testForwarderWorld) bind(device testConfigDevice) {
	self.t.Helper()
	clientSeed := sha256.Sum256(append([]byte("forwarder test client "), device.sidecarId.Bytes()...))
	signed, err := NewSidecarIdentityBinding(&SidecarIdentityBinding{
		NetworkId: self.net.networkId, SidecarId: device.sidecarId, ClientId: Id(clientSeed[:len(Id{})]), Generation: 1,
		IssuedAt: time.UnixMilli(testConfigStartMs),
	}, device.key.Seed(), clientSeed[:])
	if err != nil {
		self.t.Fatal(err)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.bindings[device.sidecarId] = signed
}

// The config repo's key holders' digest at the net's tip and its time, which an honest rotator's GenRotate carries
// (§10.9's holders row).
func (self *testForwarderWorld) holdersSha256() []byte {
	self.t.Helper()
	state := self.net.log.State()
	holders, err := KeyHolders(state, self.net.configRepoId(), time.UnixMilli(state.TimeMs()))
	if err != nil {
		self.t.Fatal(err)
	}
	return holders.Sha256()
}

// The cause an honest rotator gives a generation of the config: REQUEST for generation 1, and REMOVE past it, which
// §10.9's cause row takes whether or not the state requires it (gkm_verify_rotation.go's readings).
func testForwarderCause(generation uint64) GkmCause {
	if generation == 1 {
		return GkmCauseRequest
	}
	return GkmCauseRemove
}

// The config group's next generation at gkm, rotated by the owner's device, its key the one the net seals that
// generation's bodies under, with a DelegationWrap for each Delegation among recipients.
func (self *testForwarderWorld) rotate(recipients ...testForwarderRecipient) uint64 {
	self.t.Helper()
	self.gkm.stateLock.Lock()
	generation := uint64(len(self.gkm.generations)) + 1
	self.gkm.stateLock.Unlock()
	signed := self.genRotateBy(self.net.owner, self.groupId, self.net.configRepoId(), generation, testConfigSealKey(generation-1).repoKey)
	self.gkm.stateLock.Lock()
	self.gkm.generations = append(self.gkm.generations, signed)
	self.gkm.stateLock.Unlock()
	for _, recipient := range recipients {
		self.wrap(generation, recipient)
	}
	return generation
}

// A Delegation a wrap seals to.
type testForwarderRecipient struct {
	delegationId []byte
	readerKey    hpke.PrivateKey
}

// The host's first forwarding Delegation as a wrap's recipient.
func (self *testForwarderWorld) recipient() testForwarderRecipient {
	return testForwarderRecipient{delegationId: self.delegationId, readerKey: self.readerKey}
}

// A DelegationWrap of a generation gkm holds to one Delegation's reader key, signed by the owner's device.
func (self *testForwarderWorld) wrap(generation uint64, recipient testForwarderRecipient) {
	self.t.Helper()
	self.gkm.stateLock.Lock()
	signedRotate := self.gkm.generations[generation-1]
	self.gkm.stateLock.Unlock()
	parsed, err := ParseGenRotate(testConfigMarshal(self.t, signedRotate), self.groupId, generation, GkmIdentityKeys(self.net.log.State()))
	if err != nil {
		self.t.Fatal(err)
	}
	key, err := OpenEvsRepoKey(parsed, testConfigSealKey(generation).repoKey)
	if err != nil {
		self.t.Fatal(err)
	}
	delivery, err := SealGkmDelivery(key, &GkmDeliveryArgs{
		GroupId: self.groupId, Type: GkmWrapTypeDelegation, Recipient: recipient.delegationId,
		RecipientPublicKey: recipient.readerKey.PublicKey().Bytes(), Kind: GkmDeliveryStaged,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	signed, err := SignGkmDelivery(delivery, GkmWrapTypeDelegation, gkmForwardSigner(self.net.owner))
	if err != nil {
		self.t.Fatal(err)
	}
	self.gkm.stateLock.Lock()
	defer self.gkm.stateLock.Unlock()
	if self.gkm.wraps[generation] == nil {
		self.gkm.wraps[generation] = map[string][]*bridge.Signed{}
	}
	name := forwarderWrapRecipient(recipient.delegationId)
	self.gkm.wraps[generation][name] = append(self.gkm.wraps[generation][name], signed)
}

// A Forwarder for the host over the world, under ctx, closed at the test's end.
func (self *testForwarderWorld) forwarderIn(ctx context.Context) *Forwarder {
	self.t.Helper()
	genesisChain := bridge.GenesisChain(self.net.signedGenesis)
	var heads ConfigHeadReader = self.forwardHeads
	if self.heads != nil {
		heads = self.heads
	}
	var gkm ForwarderGkm = self.gkm
	if self.forwardGkm != nil {
		gkm = self.forwardGkm
	}
	var sink ForwarderSink = self.sink
	if self.forwardSink != nil {
		sink = self.forwardSink
	}
	log := NewNoopLogger()
	if self.forwardLog != nil {
		log = self.forwardLog
	}
	var store ForwarderStore = self.forwardStore
	if self.store != nil {
		store = self.store
	}
	forwarder, err := NewForwarder(ctx, &ForwarderArgs{
		NetworkId:     self.net.networkId,
		SidecarId:     self.host.sidecarId,
		Pending:       &bridge.Pending{NetworkId: self.net.networkId.Bytes(), GenesisSha256: genesisChain[:]},
		ConfigRepoId:  self.net.configRepoId(),
		ConfigGroupId: self.groupId,
		Projection:    self.api,
		Heads:         heads,
		Gkm:           gkm,
		Binding: func(ctx context.Context, sidecarId Id) ([]byte, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.onBinding != nil {
				if err := self.onBinding(sidecarId); err != nil {
					return nil, err
				}
			}
			if signed, found := self.bindings[sidecarId]; found {
				return signed, nil
			}
			// api's answer that it holds none (ForwardingClient.Binding), which is no outage
			return nil, fmt.Errorf("%w: no binding", ErrSidecarBindingInvalid)
		},
		ClientLapsed: self.lapsed.Load,
		Compiled:     self.onCompiled,
		Store:        store,
		Keys:         self.keys,
		Sink:         sink,
		NameZones:    self.nameZones,
		HeapInUse:    self.heapInUse.Load,
		Emit: func(event SidecarEvent) {
			switch event.Kind {
			case SidecarEventBridgeAlarm:
				self.events.add("alarm " + string(event.BridgeAlarm))
			case SidecarEventHeadAlarm:
				self.events.add("head_alarm " + string(event.HeadAlarm))
			}
		},
		Clock:    self.clock,
		Log:      log,
		Settings: self.settings,
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.t.Cleanup(forwarder.Close)
	return forwarder
}

// forwarderIn the background context, settled.
func (self *testForwarderWorld) forwarder() *Forwarder {
	self.t.Helper()
	forwarder := self.forwarderIn(context.Background())
	self.settle(forwarder)
	return forwarder
}

// Waits until the Forwarder's loop is idle: every hint read and refused peer taken, and no follow, compile or read of a
// binding due at the clock's time. A barrier on the loop's own goroutine, never a sleep.
func (self *testForwarderWorld) settle(forwarder *Forwarder) {
	self.t.Helper()
	for {
		idle := false
		err := forwarder.onRun(func() {
			hint, _ := forwarder.hint.Get()
			now := forwarder.clock.Now()
			idle = hint.seq == forwarder.hintSeen && len(forwarder.nameZonesChanged) == 0 && !forwarder.followWanted && forwarder.followAt.After(now) &&
				(!forwarder.compileWanted || forwarder.compileDueAt().After(now))
			bindingsDue := forwarder.bindingsDueAt(now)
			forwarder.stateLock.Lock()
			defer forwarder.stateLock.Unlock()
			idle = idle && len(forwarder.refusedPeers) == 0 && (bindingsDue.IsZero() || bindingsDue.After(now))
		})
		if err != nil {
			self.t.Fatal(err)
		}
		if idle {
			return
		}
	}
}

// Serves what the net sequenced, hints it as a team hint would, and waits for the Forwarder to settle.
func (self *testForwarderWorld) hint(forwarder *Forwarder) {
	self.t.Helper()
	self.publish()
	forwarder.ReceiveHint(self.net.n)
	self.settle(forwarder)
}

// Moves the clock and waits for the Forwarder to settle.
func (self *testForwarderWorld) advance(forwarder *Forwarder, by time.Duration) {
	self.t.Helper()
	self.clock.Advance(by)
	self.settle(forwarder)
}

// How many of the events hold for match.
func (self *testForwarderWorld) count(match func(event string) bool) int {
	count := 0
	for _, event := range self.events.list() {
		if match(event) {
			count += 1
		}
	}
	return count
}

// How many states the sink took.
func (self *testForwarderWorld) stateCount() int {
	return self.count(func(event string) bool {
		return strings.HasPrefix(event, "state ") && !strings.HasSuffix(event, " dropped")
	})
}

// Whether an alarm of the reason stands in a status.
func testForwarderAlarmStands(status ForwarderStatus, reason string) bool {
	return slices.ContainsFunc(status.Alarms, func(alarm BridgeAlarm) bool { return alarm.Reason == SidecarBridgeAlarm(reason) })
}

// The store's names under a prefix.
func (self *testForwarderWorld) stored(prefix string) []string {
	self.t.Helper()
	entries, err := self.forwardStore.List(prefix)
	if err != nil {
		self.t.Fatal(err)
	}
	names := []string{}
	for _, entry := range entries {
		names = append(names, entry.Name)
	}
	return names
}

// A Forwarder over a legacy sink anchors it, follows the log into its store and hands it a first state at the tip with
// the run from the base: the store then holds the genesis, the run, the base's rows, the head and the compile's
// record, and a restart signs by that record with no further compile.
func TestTheForwarderAnchorsFollowsAndCompilesAFirstState(t *testing.T) {
	world := newTestForwarderWorld(t)
	forwarder := world.forwarderIn(context.Background())
	world.settle(forwarder)
	tip := world.net.n
	events := world.events.list()
	if len(events) != 2 || events[0] != "pending" || events[1] != fmt.Sprintf("state %d of %d entries", tip, tip) {
		t.Fatalf("the sink's calls: %v", events)
	}
	status := forwarder.Status()
	if status.Decision.State != BridgeSinkEnforcing || status.Tip.GetVersion() != tip || !proto.Equal(status.CompiledPin, world.net.log.State().Pin()) ||
		status.CompileCount != 1 || status.CompileErrorCount != 0 || status.Admission != ForwarderCompileAdmitted || len(status.Alarms) != 0 {
		t.Fatalf("status %+v", status)
	}
	if !bytes.Equal(status.ForwardDelegationId, world.delegationId) {
		t.Errorf("the state's forwarding Delegation is %x", status.ForwardDelegationId)
	}
	if _, inForce := forwarder.LinkTargets(); !inForce {
		t.Error("no state in force after the sink took one")
	}
	if len(world.stored(forwarderGenesisName)) != 1 || len(world.stored(forwarderLogPrefix)) != int(tip) || len(world.stored(forwarderRowsPrefix)) != 1 ||
		len(world.stored(forwarderHeadPrefix)) != 1 || len(world.stored(forwarderCompiledName)) != 1 {
		t.Errorf("the store holds %v", world.stored(""))
	}

	forwarder.Close()
	restarted := world.forwarder()
	if got := restarted.Status(); !proto.Equal(got.CompiledPin, status.CompiledPin) || got.Digest != status.Digest || got.CompileCount != 0 {
		t.Errorf("a restart's status %+v", got)
	}
	if _, inForce := restarted.LinkTargets(); !inForce || world.stateCount() != 1 || world.forwardHeads.reads.Load() != 1 {
		t.Errorf("a restart compiled again or read the head again: %v", world.events.list())
	}
}

// §8.9's revocation path: a revocation reaches the sink as a delta at its own position before anything compiles, a
// device's is then compiled, so that no state goes on naming it (§12.9), and an entry that opens reaches the sink as a
// delta and then only by a compile's state.
func TestARevocationReachesTheSinkWithNoCompileAndAnOpeningOnlyByOne(t *testing.T) {
	world := newTestForwarderWorld(t)
	world.settings.CompileDelay = time.Hour
	// the names of each state the sink took
	named := []string{}
	net := world.net
	// the repo key the devices' addresses are sealed under, without which a state names nobody
	world.rotate(world.recipient())
	world.forwardHeads.files = map[string][]byte{ConfigHeadNamesPath: testConfigMarshal(t, &protocol.ConfigNameTable{Names: []*protocol.ConfigName{
		{SidecarId: world.host.sidecarId.Bytes(), Name: "laptop"}, {SidecarId: world.peer.sidecarId.Bytes(), Name: "peer"},
	}})}
	world.sink.onState = func(state *bridge.BridgeState) error {
		named = append(named, strings.Join(slices.Sorted(maps.Keys(state.GetNames())), " "))
		return nil
	}
	forwarder := world.forwarder()
	world.advance(forwarder, time.Hour)
	if !slices.Equal(named, []string{"laptop peer"}) {
		t.Fatalf("the states before the revocation name %q", named)
	}
	revoked := net.mustPost(world.host, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(world.peer, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST)).Pin.GetVersion()
	world.hint(forwarder)
	if events := world.events.list(); events[len(events)-1] != fmt.Sprint("deltas ", revoked) {
		t.Fatalf("the revocation's calls: %v", events)
	}
	if status := forwarder.Status(); status.CompileCount != 1 || status.Decision.Pin.GetVersion() != revoked || status.CompiledPin.GetVersion() != revoked-1 {
		t.Fatalf("a revocation waited for a compile: %+v", status)
	}
	if _, inForce := forwarder.LinkTargets(); !inForce {
		t.Error("a denial above the state took it out of force")
	}
	// with no later entry to bring one, the revocation's own compile takes the name out
	world.advance(forwarder, time.Hour)
	if status := forwarder.Status(); status.CompileCount != 2 || status.CompiledPin.GetVersion() != revoked || !slices.Equal(named, []string{"laptop peer", "laptop"}) {
		t.Fatalf("after the revocation's compile the states name %q: %+v", named, status)
	}

	net.consentedMember("other")
	opened := net.n
	world.hint(forwarder)
	world.advance(forwarder, time.Hour)
	events := world.events.list()
	state := fmt.Sprintf("state %d of %d entries", opened, opened)
	if events[len(events)-1] != state || !strings.HasPrefix(events[len(events)-2], "deltas ") {
		t.Fatalf("an opening's calls: %v", events)
	}
	if status := forwarder.Status(); status.CompileCount != 3 || status.CompiledPin.GetVersion() != opened {
		t.Errorf("status %+v", status)
	}
}

// 4.2.5's Witness: a pin off the Forwarder's chain is head_alarm fork and one past what api serves is withheld; fork
// true sets the sink's fork, and nothing compiles until a witness with fork false, which compiles what waited.
func TestAWitnessReportsAPinOffItsChainAndHoldsCompilesWhileForked(t *testing.T) {
	world := newTestForwarderWorld(t)
	forwarder := world.forwarder()
	net := world.net
	tip := net.log.State().Pin()
	if err := forwarder.Witness(tip, false); err != nil {
		t.Fatal(err)
	}
	if world.count(func(event string) bool {
		return strings.HasPrefix(event, "head_alarm") || strings.HasPrefix(event, "fork")
	}) != 0 {
		t.Fatalf("a witness on the chain raised: %v", world.events.list())
	}
	if err := forwarder.Witness(&bridge.AuthPin{Version: tip.GetVersion() + 40, Chain: bytes.Repeat([]byte{4}, sha256.Size)}, false); err != nil {
		t.Fatal(err)
	}
	if world.count(func(event string) bool { return event == "head_alarm "+string(SidecarHeadAlarmWithheld) }) != 1 {
		t.Fatalf("a pin past api's tip: %v", world.events.list())
	}
	if err := forwarder.Witness(&bridge.AuthPin{Version: tip.GetVersion(), Chain: bytes.Repeat([]byte{4}, sha256.Size)}, true); err != nil {
		t.Fatal(err)
	}
	events := world.events.list()
	if events[len(events)-2] != "head_alarm "+string(SidecarHeadAlarmFork) || events[len(events)-1] != "fork true" {
		t.Fatalf("a pin off the chain: %v", events)
	}
	if _, inForce := forwarder.LinkTargets(); inForce {
		t.Error("a forked sink's state is in force for the signer")
	}

	net.consentedMember("joined while forked")
	world.hint(forwarder)
	if world.stateCount() != 1 || forwarder.Status().CompileCount != 1 {
		t.Fatalf("a compile ran while forked: %v", world.events.list())
	}
	if err := forwarder.Witness(net.log.State().Pin(), false); err != nil {
		t.Fatal(err)
	}
	world.settle(forwarder)
	events = world.events.list()
	if events[len(events)-2] != "fork false" || events[len(events)-1] != fmt.Sprintf("state %d of %d entries", net.n, net.n) {
		t.Fatalf("the witness that cleared the fork: %v", events)
	}
}

// The base the app refused takes what was compiled from it with it, over a restart too: the end of the fork brings none of
// it back, and only a new compile opens anything.
func TestABaseTheAppRefusedTakesTheCompiledStateWithIt(t *testing.T) {
	world := newTestForwarderWorld(t)
	forwarder := world.forwarder()
	refused, err := forwarder.records.pinAt(world.net.log.State().Base().GetVersion())
	if err != nil {
		t.Fatal(err)
	}
	if err := forwarder.Witness(&bridge.AuthPin{}, true); err != nil {
		t.Fatal(err)
	}
	if err := forwarder.WitnessRefused(refused); err != nil {
		t.Fatal(err)
	}
	status := forwarder.Status()
	if status.CompiledPin != nil || status.Decision.State != BridgeSinkPending || len(world.stored(forwarderCompiledName)) != 0 {
		t.Fatalf("after the refusal: %+v", status)
	}
	if len(world.stored(forwarderLogPrefix)) == 0 {
		t.Error("the stored log went with it")
	}
	forwarder.Close()
	restarted := world.forwarder()
	if status := restarted.Status(); status.CompiledPin != nil || status.Decision.State != BridgeSinkPending {
		t.Fatalf("a restart brought it back: %+v", status)
	}
	compiles := world.stateCount()
	if err := restarted.Witness(world.net.log.State().Pin(), false); err != nil {
		t.Fatal(err)
	}
	world.settle(restarted)
	if status := restarted.Status(); world.stateCount() != compiles+1 || status.Decision.State != BridgeSinkEnforcing || status.CompiledPin.GetVersion() != world.net.n {
		t.Errorf("after the fork ended: %+v, %v", status, world.events.list())
	}
}

// A state compiled before the refused base stays, held by the fork, and so does one on another chain than the base's.
func TestARefusedBaseTakesNothingItIsNotUnder(t *testing.T) {
	world := newTestForwarderWorld(t)
	forwarder := world.forwarder()
	tip := world.net.log.State().Pin()
	if err := forwarder.WitnessRefused(&bridge.AuthPin{Version: tip.GetVersion() + 1, Chain: bytes.Repeat([]byte{4}, sha256.Size)}); err != nil {
		t.Fatal(err)
	}
	if err := forwarder.WitnessRefused(&bridge.AuthPin{Version: tip.GetVersion(), Chain: bytes.Repeat([]byte{4}, sha256.Size)}); err != nil {
		t.Fatal(err)
	}
	if err := forwarder.WitnessRefused(nil); err != nil {
		t.Fatal(err)
	}
	if status := forwarder.Status(); status.CompiledPin == nil || status.Decision.State != BridgeSinkEnforcing || len(world.stored(forwarderCompiledName)) != 1 {
		t.Errorf("status %+v", status)
	}
}

// A device role that couldn't drop its state says so, and the app tells it again.
func TestAStateThatIsNotDroppedIsAnError(t *testing.T) {
	world := newTestForwarderWorld(t)
	forwarder := world.forwarder()
	pin := world.net.log.State().Pin()
	world.sink.stateLock.Lock()
	world.sink.dropErr = errors.New("a full disk")
	world.sink.stateLock.Unlock()
	if err := forwarder.WitnessRefused(pin); err == nil || forwarder.Status().CompiledPin == nil {
		t.Fatalf("a drop that failed: %v, %+v", err, forwarder.Status())
	}
	world.sink.stateLock.Lock()
	world.sink.dropErr = nil
	world.sink.stateLock.Unlock()
	if err := forwarder.WitnessRefused(pin); err != nil || forwarder.Status().CompiledPin != nil {
		t.Errorf("the next: %v, %+v", err, forwarder.Status())
	}
}

// A page whose first entry does not chain onto the stored tip is head_alarm fork and nothing of it is kept; the log's
// own entry at that position is then taken.
func TestAPageOffTheStoredChainIsAForkAndIsNotKept(t *testing.T) {
	world := newTestForwarderWorld(t)
	forwarder := world.forwarder()
	net := world.net
	tip := net.n
	net.consentedMember("after the fork")
	world.projection.publish(net)
	forged := &bridge.AuthEntry{}
	if err := proto.Unmarshal(net.entries[tip], forged); err != nil {
		t.Fatal(err)
	}
	forged.PrevChain = bytes.Repeat([]byte{9}, sha256.Size)
	world.projection.stateLock.Lock()
	world.projection.entries = append(slices.Clone(world.projection.entries[:tip]), testConfigMarshal(t, forged))
	world.projection.stateLock.Unlock()
	forwarder.ReceiveHint(tip + 1)
	world.settle(forwarder)
	if world.count(func(event string) bool { return event == "head_alarm "+string(SidecarHeadAlarmFork) }) != 1 {
		t.Fatalf("a page off the chain: %v", world.events.list())
	}
	if status := forwarder.Status(); status.Tip.GetVersion() != tip || len(world.stored(forwarderLogPrefix)) != int(tip) || status.CompileCount != 1 {
		t.Fatalf("the forged page was kept: %+v", status)
	}
	world.hint(forwarder)
	if status := forwarder.Status(); status.Tip.GetVersion() != net.n || status.CompiledPin.GetVersion() != net.n {
		t.Errorf("the log's own entries after the forged page: %+v", status)
	}
}

// Single-flight: two hints that arrive while a compile is handing its state make one follow and one more compile, at
// the newest entry.
func TestTwoHintsDuringACompileMakeOneMoreCompile(t *testing.T) {
	world := newTestForwarderWorld(t)
	net := world.net
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	world.sink.onState = func(state *bridge.BridgeState) error {
		once.Do(func() {
			close(entered)
			<-release
		})
		return nil
	}
	forwarder := world.forwarderIn(context.Background())
	<-entered
	first := net.n
	net.consentedMember("first during the compile")
	world.publish()
	forwarder.ReceiveHint(net.n)
	net.consentedMember("second during the compile")
	world.publish()
	forwarder.ReceiveHint(net.n)
	close(release)
	world.settle(forwarder)
	events := world.events.list()
	want := []string{"pending", fmt.Sprintf("state %d of %d entries", first, first)}
	if !slices.Equal(events[:2], want) || len(events) != 4 || !strings.HasPrefix(events[2], "deltas ") || events[3] != fmt.Sprintf("state %d of %d entries", net.n, net.n) {
		t.Fatalf("the sink's calls: %v", events)
	}
	if status := forwarder.Status(); status.CompileCount != 2 || status.FollowCount != 2 {
		t.Errorf("status %+v", status)
	}
}

// A restart over a sink that took an opening no compile judged before the process ended compiles it at once: the
// sink's pin stands past its state's, which the store's compile record matches, and the follow hands the sink nothing
// it holds, so with no compile at start the opening would wait for the next entry that wants one (BRIDGE-M8-07's app
// host schedules found a grant waiting so).
func TestARestartCompilesWhatTheSinkTookPastItsState(t *testing.T) {
	world := newTestForwarderWorld(t)
	net := world.net
	world.settings.CompileDelay = time.Hour
	forwarder := world.forwarderIn(context.Background())
	world.settle(forwarder)
	world.advance(forwarder, time.Hour)
	if world.stateCount() != 1 {
		t.Fatalf("the first compile: %v", world.events.list())
	}
	net.consentedMember("an opening the process ends before compiling")
	opened := net.n
	world.hint(forwarder)
	if status := forwarder.Status(); status.Decision.Pin.GetVersion() != opened || status.CompiledPin.GetVersion() == opened || status.CompileCount != 1 {
		t.Fatalf("the opening before the restart: %+v", status)
	}
	forwarder.Close()
	world.settings.CompileDelay = 0
	restarted := world.forwarder()
	if status := restarted.Status(); status.CompileCount != 1 || status.CompiledPin.GetVersion() != opened || status.Decision.StatePin.GetVersion() != opened {
		t.Fatalf("the restart left the opening unjudged: %+v", status)
	}
	if events := world.events.list(); events[len(events)-1] != fmt.Sprintf("state %d of %d entries", opened, opened) {
		t.Errorf("the sink's calls: %v", events)
	}
}

// The private names' zones an app hands over reach the state in force by one compile at the same tip, and so does each
// change of them; the same zones again, and none, change nothing. A restart with the zones it had compiles nothing, and
// one whose zones came after its last compile compiles once (§12.9).
func TestTheForwarderCompilesAgainForTheZonesItIsHanded(t *testing.T) {
	world := newTestForwarderWorld(t)
	world.nameZones = nil
	// the device holds the config's key and the other's binding: a compile that waits for one is tried again later, and
	// a change meanwhile goes with that try
	world.rotate(world.recipient())
	world.bind(world.peer)
	var zones []string
	world.sink.onState = func(state *bridge.BridgeState) error {
		zones = slices.Clone(state.GetNameZones())
		return nil
	}
	forwarder := world.forwarder()
	world.net.consentedMember("one who joins before the hand-over")
	world.hint(forwarder)
	first := world.stateCount()
	if first == 0 || len(zones) != 0 || forwarder.NameZones() != nil || forwarder.Status().CompiledPin.GetVersion() != world.net.n {
		t.Fatalf("before the hand-over: zones %v, %v", zones, world.events.list())
	}
	hand := func(names *BridgeNameZones, wantMore int, wantZones ...string) {
		t.Helper()
		wantStateCount := first + wantMore
		forwarder.SetNameZones(names)
		world.settle(forwarder)
		if world.stateCount() != wantStateCount || !slices.Equal(zones, wantZones) {
			t.Fatalf("after %+v: %d states, zones %v; want %d, %v", names, world.stateCount(), zones, wantStateCount, wantZones)
		}
	}
	const label, alias = "a7q2m9x4k1.users.example", "team.users.example"
	hand(&BridgeNameZones{Zones: []string{label}}, 1, label)
	hand(&BridgeNameZones{Zones: []string{label}}, 1, label)
	hand(nil, 1, label)
	hand(&BridgeNameZones{Zones: []string{label, alias}}, 2, label, alias)
	hand(&BridgeNameZones{Zones: []string{label, alias}, PublishedNames: []string{"laptop"}}, 3, label, alias)

	world.nameZones = forwarder.NameZones()
	forwarder.Close()
	forwarder = world.forwarder()
	if world.stateCount() != first+3 {
		t.Fatalf("a restart with the zones it had compiled again: %v", world.events.list())
	}
	forwarder.Close()
	world.nameZones = &BridgeNameZones{Zones: []string{label}}
	world.forwarder()
	if world.stateCount() != first+4 || !slices.Equal(zones, []string{label}) {
		t.Fatalf("a restart whose zones came after its compile: %d states, zones %v", world.stateCount(), zones)
	}
}

// A role's names answer under the zones it is given: a label or an alias that changes after the setup is compiled with
// no entry of the log and no hint, one gone stops answering, the same zones cost no compile, and zones no name can
// answer under are refused with the ones held standing. A restart over a state compiled under other zones compiles
// again, and one under the same does not.
func TestTheForwarderCompilesUnderTheZonesItIsGiven(t *testing.T) {
	world := newTestForwarderWorld(t)
	// with a generation awaited, a compile wanted meanwhile runs no sooner than the retry's wait
	world.rotate(world.recipient())
	states := [][]string{}
	world.sink.onState = func(state *bridge.BridgeState) error {
		states = append(states, state.GetNameZones())
		return nil
	}
	// the start compiles under net.ur.example, and once more with the generation it opens
	forwarder := world.forwarder()
	if len(states) == 0 || !slices.Equal(states[len(states)-1], []string{"net.ur.example"}) {
		t.Fatalf("the first state answers under %v", states)
	}
	states = nil
	give := func(zones ...string) {
		t.Helper()
		forwarder.SetNameZones(&BridgeNameZones{Zones: zones})
		world.advance(forwarder, world.settings.CompileDelay+world.settings.CompileMinInterval)
	}
	labelZone, aliasZone := "a7q2m9x4k1.zone.example", "team-alpha.zone.example"
	give(labelZone, aliasZone)
	give(labelZone, aliasZone)
	give(labelZone)
	for _, refused := range [][]string{
		{"zone"}, {"net.zone"}, {".zone.example"}, {"net..example"}, {"Net.zone.example"}, {"net.zone.example."}, {"-net.zone.example"},
		{"net_1.zone.example"}, {strings.Repeat("a", 64) + ".zone.example"}, {strings.Repeat("a.", 126) + "example"},
		{labelZone, labelZone}, {"a.zone.example", "b.zone.example", "c.zone.example", "d.zone.example", "e.zone.example"},
	} {
		if err := CheckForwarderNameZones(refused, world.settings); !errors.Is(err, ErrForwarderNameZones) || strings.Contains(err.Error(), "example") {
			t.Errorf("%q was answered %v", refused, err)
		}
		forwarder.SetNameZones(&BridgeNameZones{Zones: refused})
	}
	world.advance(forwarder, world.settings.CompileDelay+world.settings.CompileMinInterval)
	want := [][]string{{labelZone, aliasZone}, {labelZone}}
	if !slices.EqualFunc(states, want, slices.Equal[[]string]) {
		t.Fatalf("the states answer under %v, want %v", states, want)
	}

	forwarder.Close()
	// a closed forwarder compiles for no zones
	states = nil
	forwarder.SetNameZones(&BridgeNameZones{Zones: []string{aliasZone}})
	if len(states) != 0 {
		t.Errorf("a closed forwarder compiled under %v", states)
	}
	// the world's forwarder starts under net.ur.example, which the kept record's state does not answer
	states = nil
	forwarder = world.forwarder()
	world.advance(forwarder, world.settings.CompileDelay+world.settings.CompileMinInterval)
	if want := [][]string{{"net.ur.example"}}; !slices.EqualFunc(states, want, slices.Equal[[]string]) {
		t.Fatalf("after a restart under other zones the states answer under %v, want %v", states, want)
	}
	forwarder.Close()
	states = nil
	forwarder = world.forwarder()
	world.advance(forwarder, world.settings.CompileDelay+world.settings.CompileMinInterval)
	if len(states) != 0 {
		t.Fatalf("a restart under the same zones compiled again: %v", states)
	}
}

// A follow that cannot reach api is retried after FollowRetryInterval, doubling, and raises forward_client_lapsed only
// when the forwarding client's credential lapsed; the alarm clears at the next follow that reaches api.
func TestAFailedFollowRetriesAndALapsedClientAlarms(t *testing.T) {
	world := newTestForwarderWorld(t)
	forwarder := world.forwarder()
	world.api.fail.Store(true)
	forwarder.ReceiveHint(0)
	world.settle(forwarder)
	if status := forwarder.Status(); status.FollowCount != 2 || len(status.Alarms) != 0 {
		t.Fatalf("a failed follow with a live client: %+v", status)
	}
	world.lapsed.Store(true)
	world.advance(forwarder, world.settings.FollowRetryInterval-time.Second)
	if forwarder.Status().FollowCount != 2 {
		t.Fatal("the retry ran before its interval")
	}
	world.advance(forwarder, time.Second)
	if status := forwarder.Status(); status.FollowCount != 3 || !testForwarderAlarmStands(status, ForwarderAlarmForwardClientLapsed) {
		t.Fatalf("a failed follow with a lapsed client: %+v", status)
	}
	world.api.fail.Store(false)
	world.advance(forwarder, 2*world.settings.FollowRetryInterval)
	if status := forwarder.Status(); status.FollowCount != 4 || len(status.Alarms) != 0 {
		t.Fatalf("the follow that reached api: %+v", status)
	}
}

// A follow that read its page count while api had more, or a page that brought nothing and said more, reads on after
// FollowRetryInterval, not at the hour, so a revocation in what it left reaches the sink; a witness of what is not read
// yet is no withheld tip; and with nothing left the follows are an hour apart again.
func TestAFollowThatLeftEntriesUnreadReadsOnSoon(t *testing.T) {
	world := newTestForwarderWorld(t)
	world.settings.FollowPageMaxCount = 1
	paged := &testForwarderPagedProjection{inner: world.api.inner}
	world.api.inner = paged
	forwarder := world.forwarder()
	net := world.net
	before := net.n
	net.consentedMember("other")
	revoked := net.mustPost(world.host, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(world.peer, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST)).Pin.GetVersion()
	if revoked < before+3 {
		t.Fatalf("the test needs three entries past %d, has them through %d", before, revoked)
	}
	paged.entryCount.Store(1)
	world.hint(forwarder)
	if tip := forwarder.Status().Tip.GetVersion(); tip != before+1 {
		t.Fatalf("one page of one entry reached %d from %d", tip, before)
	}
	if err := forwarder.Witness(net.log.State().Pin(), false); err != nil {
		t.Fatal(err)
	}
	world.settle(forwarder)
	if events := world.events.list(); slices.ContainsFunc(events, func(event string) bool { return strings.HasPrefix(event, "head_alarm") }) {
		t.Fatalf("a pin past the entries read so far was alarmed: %v", events)
	}
	for n := before + 3; n <= revoked; n += 1 {
		world.advance(forwarder, world.settings.FollowRetryInterval)
		if tip := forwarder.Status().Tip.GetVersion(); tip != n {
			t.Fatalf("a retry interval after the entry at %d the tip is %d", n-1, tip)
		}
	}
	if status := forwarder.Status(); status.Decision.Pin.GetVersion() != revoked {
		t.Fatalf("the revocation at %d did not reach the sink: %+v", revoked, status.Decision)
	}
	followCount := forwarder.Status().FollowCount
	world.advance(forwarder, world.settings.FollowRetryInterval)
	if got := forwarder.Status().FollowCount; got != followCount {
		t.Fatalf("with nothing left api was read again after a retry interval: %d follows, then %d", followCount, got)
	}

	// a page that brings nothing and says there is more, as one read while api dropped old entries
	net.consentedMember("another")
	paged.entryCount.Store(-1)
	world.hint(forwarder)
	if tip := forwarder.Status().Tip.GetVersion(); tip != revoked {
		t.Fatalf("an empty page moved the tip to %d", tip)
	}
	paged.entryCount.Store(0)
	world.advance(forwarder, world.settings.FollowRetryInterval)
	if tip := forwarder.Status().Tip.GetVersion(); tip != net.n {
		t.Fatalf("a retry interval after an empty page the tip is %d, want %d", tip, net.n)
	}
}

// A pin past the entries a follow left unread is judged once they are read, since the app sends it once: withheld where
// api's log ends below it, or where api goes on saying that there is more and brings none of it, and a fork where the
// log holds another chain at it. Each is raised once, and not while entries still come.
func TestAWitnessPastUnreadEntriesIsJudgedAsTheyAreRead(t *testing.T) {
	for _, test := range []struct {
		name string
		// how the pages are cut (testForwarderPagedProjection)
		entryCount int32
		// how far past the network's newest entry the pin is
		ahead uint64
		alarm SidecarHeadAlarm
	}{
		{name: "the log ends below the pin", entryCount: 1, ahead: 40, alarm: SidecarHeadAlarmWithheld},
		{name: "more is said and none is brought", entryCount: -1, alarm: SidecarHeadAlarmWithheld},
		{name: "another chain at the pin", entryCount: 1, alarm: SidecarHeadAlarmFork},
	} {
		world := newTestForwarderWorld(t)
		world.settings.FollowPageMaxCount = 1
		paged := &testForwarderPagedProjection{inner: world.api.inner}
		world.api.inner = paged
		forwarder := world.forwarder()
		net := world.net
		before := net.n
		net.consentedMember("other")
		if net.n < before+2 {
			t.Fatalf("the test needs two entries past %d, has them through %d", before, net.n)
		}
		world.publish()
		paged.entryCount.Store(test.entryCount)
		alarms := func() []string {
			return slices.DeleteFunc(world.events.list(), func(event string) bool { return !strings.HasPrefix(event, "head_alarm") })
		}
		if err := forwarder.Witness(&bridge.AuthPin{Version: net.n + test.ahead, Chain: bytes.Repeat([]byte{4}, sha256.Size)}, false); err != nil {
			t.Fatal(err)
		}
		world.settle(forwarder)
		followCount := 1
		if 0 < test.entryCount {
			followCount = int(net.n - before - 1)
		}
		for follow := range followCount {
			if raised := alarms(); len(raised) != 0 {
				t.Fatalf("%s: after %d follows with entries unread: %v", test.name, follow+1, raised)
			}
			world.advance(forwarder, world.settings.FollowRetryInterval)
		}
		for range 2 {
			if raised := alarms(); !slices.Equal(raised, []string{"head_alarm " + string(test.alarm)}) {
				t.Fatalf("%s: %v at %d of %d entries", test.name, raised, forwarder.Status().Tip.GetVersion(), net.n)
			}
			world.advance(forwarder, world.settings.FollowRetryInterval)
		}
	}
}

// A witness whose follow did not reach api has not learned what api serves, so it raises nothing: the pin waits for the
// follow that does reach api, which raises withheld once where api's log ends below it, and nothing where the log goes
// through it.
func TestAWitnessWhileApiIsAwayIsJudgedOnceApiAnswers(t *testing.T) {
	for _, test := range []struct {
		name string
		// how far past the network's newest entry the pin is
		ahead  uint64
		alarms []string
	}{
		{name: "the log ends below the pin", ahead: 40, alarms: []string{"head_alarm " + string(SidecarHeadAlarmWithheld)}},
		{name: "the log goes through the pin", alarms: []string{}},
	} {
		world := newTestForwarderWorld(t)
		forwarder := world.forwarder()
		net := world.net
		before := net.n
		net.consentedMember("other")
		world.publish()
		alarms := func() []string {
			return slices.DeleteFunc(world.events.list(), func(event string) bool { return !strings.HasPrefix(event, "head_alarm") })
		}
		pin := net.log.State().Pin()
		if 0 < test.ahead {
			pin = &bridge.AuthPin{Version: net.n + test.ahead, Chain: bytes.Repeat([]byte{4}, sha256.Size)}
		}
		world.api.fail.Store(true)
		if err := forwarder.Witness(pin, false); err != nil {
			t.Fatal(err)
		}
		world.settle(forwarder)
		if raised, tip := alarms(), forwarder.Status().Tip.GetVersion(); len(raised) != 0 || tip != before {
			t.Fatalf("%s: while api is away: %v at %d, want none at %d", test.name, raised, tip, before)
		}
		// the retry that does not reach api either
		world.advance(forwarder, world.settings.FollowRetryInterval)
		if raised := alarms(); len(raised) != 0 {
			t.Fatalf("%s: after a retry api did not answer: %v", test.name, raised)
		}
		world.api.fail.Store(false)
		world.advance(forwarder, 2*world.settings.FollowRetryInterval)
		if raised, tip := alarms(), forwarder.Status().Tip.GetVersion(); !slices.Equal(raised, test.alarms) || tip != net.n {
			t.Fatalf("%s: once api answers: %v at %d, want %v at %d", test.name, raised, tip, test.alarms, net.n)
		}
		world.advance(forwarder, world.settings.FollowInterval)
		if raised := alarms(); !slices.Equal(raised, test.alarms) {
			t.Fatalf("%s: a follow later: %v, want %v", test.name, raised, test.alarms)
		}
	}
}

// A projection reader that cuts each page to entryCount entries and says there is more: 0 cuts none, and -1 answers no
// entry of those there are.
type testForwarderPagedProjection struct {
	inner      ConfigProjectionReader
	entryCount atomic.Int32
}

func (self *testForwarderPagedProjection) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	projection, err := self.inner.ReadConfigProjection(ctx, after)
	entryCount := int(self.entryCount.Load())
	if err != nil || entryCount == 0 || len(projection.Entries) <= max(entryCount, 0) {
		return projection, err
	}
	cut := *projection
	cut.Entries, cut.More = projection.Entries[:max(entryCount, 0)], true
	return &cut, nil
}

// A projection reader that fails while a test says.
type testForwarderFailingProjection struct {
	inner ConfigProjectionReader
	fail  atomic.Bool
}

func (self *testForwarderFailingProjection) ReadConfigProjection(ctx context.Context, after uint64) (*ConfigProjection, error) {
	if self.fail.Load() {
		return nil, errors.New("the test's api is unreachable")
	}
	return self.inner.ReadConfigProjection(ctx, after)
}
