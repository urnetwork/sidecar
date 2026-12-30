//go:build !sidecar_http

// The flows' world: the repo world with a fake clock, the fake gkm every device's api shares, and for each device a
// GkmGroupClient over its own keychain, holding generation 1 as its first delivery leaves a device.

package sidecar_test

import (
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// One device's side of the flows.
type gkmFlowDevice struct {
	*gkmWorldDevice
	world   *gkmFlowWorld
	client  *sidecar.GkmGroupClient
	secrets *gkmFakeSecrets
	api     *gkmFakeApi
	// what the client calls in api's place from its next restart, nil for api itself
	groupApi sidecar.GkmGroupApi
	// its ReaderKeys' private keys, by the digest of the public key
	readerPrivateKeys map[string]hpke.PrivateKey
	readerKeySha256   []byte
	// the reader key of the Delegation that admitted it, as a pre-approved auth key's bundle leaves one, nil for none
	delegationPrivateKey hpke.PrivateKey
	recoveryKeyAt        func(state sidecar.GkmAuthView, memberId sidecar.Id) (*sidecar.GkmRecoveryKey, error)
	alarms               []*sidecar.GkmAlarm
	// takes each alarm once it is among them, on the raising goroutine; nil for none
	alarmed func(alarm *sidecar.GkmAlarm)
	// the device's own clock from its next restart, nil for the world's
	clock sidecar.Clock
	// what HeadStopState would answer and take: nil allows every seal
	sealAllowed func(groupId sidecar.Id) error
	forks       []sidecar.HeadFork
	// whether this process holds the network's state; a test clears it for a Worker without the Web Lock
	stateless bool
	// whether a restart hands the client the log's tip as a joining device's follower does before it stands,
	// unconfirmed, the world's repo its config repo (QD-817), rather than as a verified state
	unconfirmed bool
	// the fork its log stopped at, nil while it follows
	authFork error
	// A_0 of the log it enrolled in, nil where none is recorded, and the error reading it answers
	enrolledLog    []byte
	enrolledLogErr error
	// its own identity key, the signer's where nil
	identityPublicKey []byte
	// what it verified of the logs it followed before, nil for nothing
	sourceAuth func(genesisSha256 []byte) sidecar.GkmAuthView
	// whether a move of its own names the repo and has not ended
	ownMove bool
	// checks of gkm's copy of the ReaderKey its client asked for
	readerKeyCheckCount int
	// how often the client said that RecoveryCodeOpens may answer otherwise
	recoveryOpensCount int
	// what its client asks its log with for a key made at a later entry, from its next restart: nil waits for none
	awaitPin func(ctx context.Context, n uint64) error
}

type gkmFlowWorld struct {
	*gkmRepoWorld
	ctx   context.Context
	clock *sidecartest.FakeClock
	store *gkmFakeStore
	flows map[*gkmWorldDevice]*gkmFlowDevice
	// what each member's RecoveryBind publishes; a member absent here has no readable recovery key
	recoveryKeys map[sidecar.Id]*sidecar.GkmRecoveryKey
	// the jitter every client draws
	jitter time.Duration
	// what every client runs under from its next restart, nil for the defaults
	settings *sidecar.GkmSettings
}

// A world with the repo world's devices admitted and granted at the log's first position, and no group: what KF1 starts
// from.
func newGkmBareFlowWorld(t *testing.T, kind protocol.RepoKind) *gkmFlowWorld {
	world := newGkmFlowWorldOver(t, newGkmBareRepoWorld(t, kind))
	for _, device := range world.devices {
		world.flow(device)
	}
	return world
}

// The repo world at generation 1, as gkm holds it.
func newGkmFlowWorld(t *testing.T, kind protocol.RepoKind) *gkmFlowWorld {
	world := newGkmFlowWorldOver(t, newGkmRepoWorld(t, kind))
	// gkm's side of the group: its owner, its form and gen/1
	world.store.groupOwnerRepoIds[world.groupId] = world.repoId
	formBody, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.GroupForm{RepoId: world.repoId.Bytes(), GroupId: world.groupId.Bytes(), Generation: 1})
	if err != nil {
		t.Fatal(err)
	}
	form, err := world.a.signer.Sign("group-form", bridge.SignedType_SIGNED_GROUP_FORM, formBody, nil)
	if err != nil {
		t.Fatal(err)
	}
	world.store.repoForms[world.repoId] = []*bridge.Signed{form}
	world.store.groupGenerations[world.groupId] = []*bridge.Signed{world.gen1.signed}
	for _, device := range world.devices {
		world.flow(device)
	}
	return world
}

// A flow world over repoWorld with an empty gkm and no device's flows made.
func newGkmFlowWorldOver(t *testing.T, repoWorld *gkmRepoWorld) *gkmFlowWorld {
	world := &gkmFlowWorld{
		gkmRepoWorld: repoWorld,
		ctx:          context.Background(),
		clock:        sidecartest.NewFakeClock(repoWorld.now),
		flows:        map[*gkmWorldDevice]*gkmFlowDevice{},
		recoveryKeys: map[sidecar.Id]*sidecar.GkmRecoveryKey{},
	}
	world.store = newGkmFakeStore(t, world.clock)
	return world
}

// Moves the clock, and the world's own reading of it.
func (self *gkmFlowWorld) advance(timeout time.Duration) {
	self.clock.Advance(timeout)
	self.now = self.clock.Now()
}

// A fresh ReaderKey of a device, published at gkm, its private key kept.
func (self *gkmFlowDevice) publishReaderKey() {
	self.world.t.Helper()
	signed, privateKey := self.world.readerKey(self.gkmWorldDevice)
	keySha256 := sha256.Sum256(privateKey.PublicKey().Bytes())
	self.readerPrivateKeys[string(keySha256[:])] = privateKey
	self.readerKeySha256 = keySha256[:]
	self.world.store.readerKeys[self.id] = signed
}

// A client for a device over secrets, as a restart builds one: the same keychain, nothing else kept.
func (self *gkmFlowDevice) restart() {
	self.world.t.Helper()
	world := self.world
	identityPublicKey := self.identityPublicKey
	if identityPublicKey == nil {
		identityPublicKey = self.signer.PublicKey()
	}
	args := &sidecar.GkmGroupClientArgs{
		SidecarId: self.id,
		Api:       self.api,
		Sign:      self.signer.Sign,
		Secrets:   self.secrets,
		ReaderPrivateKey: func(keySha256 []byte) (hpke.PrivateKey, error) {
			privateKey, ok := self.readerPrivateKeys[string(keySha256)]
			if !ok {
				return nil, sidecar.ErrGkmKeyMissing
			}
			return privateKey, nil
		},
		ReaderKeySha256: func(sidecar.Id) []byte { return self.readerKeySha256 },
		CheckReaderKey:  func() { self.readerKeyCheckCount += 1 },
		DelegationPrivateKey: func() (hpke.PrivateKey, error) {
			if self.delegationPrivateKey == nil {
				return nil, sidecar.ErrGkmKeyMissing
			}
			return self.delegationPrivateKey, nil
		},
		RecoveryKey: func(memberId sidecar.Id) (*sidecar.GkmRecoveryKey, error) {
			return world.recoveryKeys[memberId], nil
		},
		RecoveryKeyAt: self.recoveryKeyAt,
		ReaderRepoIds: func() []sidecar.Id { return []sidecar.Id{world.repoId} },
		Alarm: func(alarm *sidecar.GkmAlarm) {
			self.alarms = append(self.alarms, alarm)
			if self.alarmed != nil {
				self.alarmed(alarm)
			}
		},
		SealAllowed: func(groupId sidecar.Id) error {
			if self.sealAllowed == nil {
				return nil
			}
			return self.sealAllowed(groupId)
		},
		RecoveryOpensChanged: func() { self.recoveryOpensCount += 1 },

		ReportFork:  func(fork sidecar.HeadFork) { self.forks = append(self.forks, fork) },
		AuthFork:    func() error { return self.authFork },
		AwaitPin:    self.awaitPin,
		HoldsState:  func() bool { return !self.stateless },
		EnrolledLog: func() ([]byte, error) { return self.enrolledLog, self.enrolledLogErr },
		SourceAuth: func(genesisSha256 []byte) sidecar.GkmAuthView {
			if self.sourceAuth == nil {
				return nil
			}
			return self.sourceAuth(genesisSha256)
		},
		OwnMove:  func(repoId sidecar.Id) bool { return self.ownMove && repoId == world.repoId },
		Jitter:   func(max time.Duration) time.Duration { return min(world.jitter, max) },
		Settings: world.settings,
		Clock:    world.clock,

		IdentityPublicKey: identityPublicKey,
	}
	if self.groupApi != nil {
		args.Api = self.groupApi
	}
	if self.clock != nil {
		args.Clock = self.clock
	}
	client, err := sidecar.NewGkmGroupClient(args)
	if err != nil {
		world.t.Fatal(err)
	}
	self.client = client
	if tip := world.log.Tip(); tip != nil {
		if self.unconfirmed {
			client.AuthUnconfirmed(tip, world.repoId)
		} else {
			client.AuthAdvanced(tip)
		}
	}
}

// A device's flows, made at first use: its api, keychain, ReaderKey and client, which holds no generation.
func (self *gkmFlowWorld) flow(device *gkmWorldDevice) *gkmFlowDevice {
	self.t.Helper()
	if flow, ok := self.flows[device]; ok {
		return flow
	}
	flow := &gkmFlowDevice{
		gkmWorldDevice:    device,
		world:             self,
		secrets:           newGkmFakeSecrets(),
		api:               self.store.api(device.label, device.id),
		readerPrivateKeys: map[string]hpke.PrivateKey{},
	}
	self.flows[device] = flow
	flow.publishReaderKey()
	flow.restart()
	return flow
}

// Gives a device generations as their deliveries would.
func (self *gkmFlowWorld) hold(device *gkmWorldDevice, generations ...*gkmWorldGeneration) *gkmFlowDevice {
	self.t.Helper()
	flow := self.flow(device)
	for _, generation := range generations {
		if err := flow.client.TestHoldGeneration(self.repoId, self.groupId, generation.generation, generation.key); err != nil {
			self.t.Fatal(err)
		}
	}
	return flow
}

// Every device that reads the repo holds generation 1.
func (self *gkmFlowWorld) holdAll() {
	self.t.Helper()
	for _, device := range self.devices {
		if slices.Contains(self.readers, device.id) {
			self.hold(device, self.gen1)
		}
	}
}

// Appends the world as the log's next position and gives it to every client but those named, which stay behind.
func (self *gkmFlowWorld) stateFor(behind ...*gkmWorldDevice) *sidecartest.FakeGkmAuthView {
	self.t.Helper()
	view := self.state()
	for device, flow := range self.flows {
		stale := false
		for _, other := range behind {
			stale = stale || other == device
		}
		if !stale {
			flow.client.AuthAdvanced(view)
		}
	}
	return view
}

// gen/<g> as gkm holds it, parsed under view's identity keys.
func (self *gkmFlowWorld) storedGeneration(view sidecar.GkmAuthView, generation uint64) *sidecar.GkmGeneration {
	self.t.Helper()
	generations := self.store.groupGenerations[self.groupId]
	if uint64(len(generations)) < generation {
		self.t.Fatalf("gkm holds no gen/%d", generation)
	}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(generations[generation-1])
	if err != nil {
		self.t.Fatal(err)
	}
	parsed, err := sidecar.ParseGenRotate(encoded, self.groupId, generation, sidecar.GkmIdentityKeys(view))
	if err != nil {
		self.t.Fatal(err)
	}
	return parsed
}

// Has gkm hold a delivery at its path, as its signer's upload would leave it.
func (self *gkmFlowWorld) putDelivery(delivery *sidecar.GkmDelivery) {
	self.t.Helper()
	path, err := sidecar.GkmDeliveryPath(self.groupId, delivery)
	if err != nil {
		self.t.Fatal(err)
	}
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(delivery.Signed)
	if err != nil {
		self.t.Fatal(err)
	}
	self.store.pathWraps[path] = encoded
}

// The recipients of the deliveries gkm holds of one generation, by wrap path form: s:<label> or d:delegation, with
// each one's kind.
func (self *gkmFlowWorld) deliveryRecipients(generation uint64) map[string]sidecar.GkmDeliveryKind {
	self.t.Helper()
	return self.deliveryRecipientsIn(self.groupId, generation)
}

// The same in another group of the repo.
func (self *gkmFlowWorld) deliveryRecipientsIn(groupId sidecar.Id, generation uint64) map[string]sidecar.GkmDeliveryKind {
	self.t.Helper()
	recipients := map[string]sidecar.GkmDeliveryKind{}
	for _, path := range self.store.wrapPaths(groupId, generation) {
		body, wrapType, _, err := gkmFakeDeliveryBody(self.store.pathWraps[path])
		if err != nil {
			self.t.Fatal(err)
		}
		name := "d:delegation"
		if wrapType == sidecar.GkmWrapTypeReader {
			name = "s:?"
			for _, device := range self.devices {
				if string(device.id.Bytes()) == string(body.GetRecipient()) {
					name = "s:" + device.label
				}
			}
		}
		recipients[name] = sidecar.GkmDeliveryKind(body.GetDeliveryKind())
	}
	return recipients
}
