//go:build !ios_extension

// Any app as its network's first device (§7.9's Bootstrap; INTEGRATION.md START-1; owner decision 1148). Base 1 is a
// top-level client's alone, which only the account's own sign-in mints. ur.io's browser runs on one from its sign-in on
// (EnrollPageClient), and an app's sidecar is a child of its device client. So a device starts its network in three
// moves, each of which a restart goes on from:
//
//	ask      the person's act in the app: StartNetwork keeps the ask in the keychain, then, on a child, binds a
//	         top-level client, which the host minted on the account's sign-in, as this sidecar's next generation
//	         (bindingFirst). The sidecar_id and identity key stay, and the child goes with its own token
//	start    the config follower, whose read of the log answered none, runs the bootstrap `ur login`'s device runs
//	         (sidecar_config_bootstrap.go), as an unpaired ur does. One genesis wins at the store: a device that lost
//	         the race anchors on the winner's, and waits for an admission like any other
//	return   once a genesis is anchored, whoever's, the host of a device that was a child enrolls it as one again
//	         (Enroll with MintChild), the next generation, which the SidecarAdmit covers since it names the sidecar_id
//
// On Community the log is the holder's own store's, which takes a Genesis from any client of the network (D-TEAM-34), so
// a device that holds the store starts it on the client it has, a child too.
//
// Nothing starts a network without the ask: a sign-in alone, on any device, makes no device the holder of a network's
// keys. A device whose keychain lives in memory never starts one, nor does one whose network keeps its log in a store
// this device does not hold.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
)

var (
	// The network has a log, so nothing starts it: this device waits for an admission, or has one.
	ErrSidecarNetworkStarted = errors.New("the network was started already")
	// The network's log lives in a store of its own devices, which isn't open on this one, or this build runs no
	// bootstrap.
	ErrSidecarNetworkStartStore = errors.New("the network's store is not open on this device")
)

// NetworkStart changed. The event names nothing: the host reads it.
const SidecarEventNetworkStart SidecarEventKind = "network_start"

// Sets what the core asks before it goes by a network that this device has yet to start.
func init() {
	sidecarNetworkAbsent = func(ctx context.Context, sidecar *Sidecar) bool {
		return sidecar.NetworkStart() == SidecarNetworkStartAbsent && sidecar.askNetworkLogAbsent(ctx)
	}
}

// The person's ask, in the core's keychain namespace, until this device is its app's child again, or a genesis is
// anchored on one that never was.
const sidecarNetworkStartName = "network_start"

// What the ask holds: on which client this device starts the network. 0 is no ask.
const (
	// the account's, made for it: the device goes back to its app's child
	sidecarNetworkStartReturns byte = 1
	// the account's, which it had: it stays
	sidecarNetworkStartStays byte = 2
	// any, in the Community store it holds
	sidecarNetworkStartIsland byte = 3
	// the account's, made for it, and the store refused its genesis: the device goes back without a log
	sidecarNetworkStartRefused byte = 4
)

// Kept while this device waits for a person's export, or restores it: `ur`'s device, which starts a network by itself
// where none stands (SidecarConfigFollower.bootstraps), then starts none, since an export goes into an empty store alone.
const sidecarNetworkStartHeldName = "network_start_held"

// The sidecar_id that signed the genesis this device anchored on at its first use.
const sidecarNetworkStarterName = "network_starter"

// The genesis this device signed and its first push, until both landed (sidecar_config_bootstrap.go).
const sidecarFirstConfigDraftName = "first_config_draft"

// Where this device stands with its network's log, before any admission.
type SidecarNetworkStart string

const (
	// The log has not been read yet, or it stands.
	SidecarNetworkStartNone SidecarNetworkStart = ""
	// The store answered that the network has no log: nobody started it.
	SidecarNetworkStartAbsent SidecarNetworkStart = "absent"
	// This device was asked to start it, and no genesis is anchored yet.
	SidecarNetworkStartAsked SidecarNetworkStart = "asked"
	// A genesis is anchored, or the store refused this device's, and it still runs on the client made for the start: the
	// host enrolls its child.
	SidecarNetworkStartReturn SidecarNetworkStart = "return"
)

// Asks this device to start its network's log: the person's act in an app, origin saying so. mint makes the client that
// may post base 1, POST /network/auth-client on the account's own sign-in with no source client, and is not called on a
// device that runs on such a client already. Answers once the ask is kept and the client bound; NetworkStart tells the
// rest. A second call goes on with the first. ErrSidecarNetworkStarted where a log stands.
func (self *Sidecar) StartNetwork(ctx context.Context, origin SidecarActOrigin, mint func(ctx context.Context) (*SidecarAuthClientResult, error)) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActMode
	}
	if mint == nil {
		return ErrSidecarApiArgs
	}
	networkId, island, err := self.networkStartOpen()
	if err != nil {
		return err
	}
	// before the client that goes on by it. Without that client it says nothing (networkStartAsk)
	ask := sidecarNetworkStartStays
	switch {
	case island:
		ask = sidecarNetworkStartIsland
	case self.Paired(), self.networkStartReturns():
		ask = sidecarNetworkStartReturns
	}
	self.networkStartRefusal.Store(false)
	if err := self.instance.secrets(networkId, sidecarCoreSecretsNamespace).Put(sidecarNetworkStartName, []byte{ask}); err != nil {
		return err
	}
	if self.Paired() && !island {
		err := self.enrollMintedClient(ctx, &SidecarEnrollCredential{}, nil, bindingFirst,
			func(ctx context.Context, _ []byte) (*SidecarAuthClientResult, error) { return mint(ctx) })
		if errors.Is(err, ErrSidecarEnrolled) && !self.Paired() && self.networkStartAsk() != 0 {
			// a call at the same time bound the client, and the start goes on with that one
			err = nil
		}
		if err != nil {
			self.tellNetworkStart()
			return err
		}
	}
	self.tellNetworkStart()
	self.AskNetworkLog()
	return nil
}

// Why this device can't be asked to start its network now, nil where it can, and whether the store is its own.
func (self *Sidecar) networkStartOpen() (networkId Id, island bool, err error) {
	enrolled := self.enrolledNetworkId()
	if self.instance == nil || enrolled == nil {
		return Id{}, false, ErrSidecarNoIdentity
	}
	if self.instance.memoryOnly() {
		return Id{}, false, ErrSidecarEnrollEphemeral
	}
	mode, open := self.NetworkStartStore()
	if !sidecarBootstraps || !open {
		return Id{}, false, ErrSidecarNetworkStartStore
	}
	switch _, err := self.Anchor(); {
	case err == nil:
		return Id{}, false, ErrSidecarNetworkStarted
	case !errors.Is(err, ErrSidecarStoreAbsent):
		return Id{}, false, err
	}
	return *enrolled, mode == StorageModeIsland, nil
}

// Where this device would start the network, "" while the network's plan isn't known, and whether that store takes its log
// now. A store of the device's own (StorageModeIsland) opens a while after the enrollment. One that was restored from an
// export has its log.
func (self *Sidecar) NetworkStartStore() (mode StorageMode, open bool) {
	mode, _, _ = self.knownStorageModeAndHolder()
	if mode == StorageModeIsland {
		storage := self.StorageStatus()
		return mode, storage.HolderThis && storage.HolderReachable && !storage.HolderRestored
	}
	return mode, mode == StorageModeHosted
}

// Whether this device waits for an export and so starts no network by itself (SidecarEnrollCredential.HoldsStart). A
// keychain that can't tell holds it: a network that was started can't be taken back.
func (self *Sidecar) NetworkStartHeld() bool {
	networkId := self.enrolledNetworkId()
	if self.instance == nil || networkId == nil {
		return false
	}
	_, err := self.instance.secrets(*networkId, sidecarCoreSecretsNamespace).Get(sidecarNetworkStartHeldName)
	return !errors.Is(err, ErrSidecarStoreAbsent)
}

// The person restores no export here after all, so this device may start its network as any other: their own act, origin
// saying so.
func (self *Sidecar) ReleaseNetworkStart(origin SidecarActOrigin) error {
	if origin != SidecarActConfirmed {
		return ErrSidecarActMode
	}
	if err := self.dropNetworkStartHold(); err != nil {
		return err
	}
	self.AskNetworkLog()
	return nil
}

// Lifts the hold that keeps this device from starting a network.
func (self *Sidecar) dropNetworkStartHold() error {
	networkId := self.enrolledNetworkId()
	if self.instance == nil || networkId == nil {
		return ErrSidecarNoIdentity
	}
	secrets := self.instance.secrets(*networkId, sidecarCoreSecretsNamespace)
	if _, err := secrets.Get(sidecarNetworkStartHeldName); errors.Is(err, ErrSidecarStoreAbsent) {
		return nil
	}
	return secrets.Delete(sidecarNetworkStartHeldName)
}

// Tells the host once each time NetworkStart is another than it heard last.
func (self *Sidecar) tellNetworkStart() {
	start := self.NetworkStart()
	if told, _ := self.networkStartTold.Swap(start).(SidecarNetworkStart); told != start {
		self.emitEvent(SidecarEvent{Kind: SidecarEventNetworkStart})
	}
	self.tellWaiting()
}

// Where this device stands. It reads memory and the keychain, and no network.
func (self *Sidecar) NetworkStart() SidecarNetworkStart {
	ask := self.networkStartAsk()
	switch _, err := self.Anchor(); {
	case !self.Paired() && (err == nil && ask == sidecarNetworkStartReturns || ask == sidecarNetworkStartRefused):
		return SidecarNetworkStartReturn
	case err == nil:
		return SidecarNetworkStartNone
	case !errors.Is(err, ErrSidecarStoreAbsent):
		return SidecarNetworkStartNone
	case ask != 0:
		return SidecarNetworkStartAsked
	}
	networkId, absent := self.enrolledNetworkId(), self.networkLogAbsent.Load()
	if networkId != nil && absent != nil && *networkId == *absent {
		return SidecarNetworkStartAbsent
	}
	return SidecarNetworkStartNone
}

// Asks the store anew whether nobody started this device's network, for whoever acts on an earlier answer: another device may have
// started it since then, and let this one in. False too where the store doesn't answer.
func (self *Sidecar) askNetworkLogAbsent(ctx context.Context) bool {
	networkId := self.enrolledNetworkId()
	if networkId == nil {
		return false
	}
	source, err := self.firstUseStore(*networkId)
	if err != nil {
		return false
	}
	logClient, err := source.handle.LogClient()
	if err != nil {
		return false
	}
	projection, err := logClient.ReadConfigProjection(ctx, 0)
	if err != nil {
		self.log.Infof("[identity]the store didn't say whether the network has a log: %s", err)
		return false
	}
	if projection == nil || len(projection.SignedGenesis) == 0 {
		return true
	}
	self.networkLogAbsent.Store(nil)
	self.tellNetworkStart()
	if follower := self.ConfigFollower(); follower != nil {
		follower.askAnchor()
	}
	return false
}

// Whether the store refused the genesis of the network the person last asked this device to start: a person who may not
// start it, or not any more. Known until the next ask, and not after a restart.
func (self *Sidecar) NetworkStartRefused() bool {
	return self.networkStartRefusal.Load()
}

// The store refused this device's genesis, which asking again wouldn't change: the ask is over. Where no log stands,
// nothing of the genesis landed, and its draft goes first: the next ask signs one for the account as it is then.
func (self *Sidecar) refuseNetworkStart(logStands bool) {
	networkId, ask := self.enrolledNetworkId(), self.networkStartAsk()
	if ask == 0 || networkId == nil {
		return
	}
	if !logStands {
		if err := self.instance.secrets(*networkId, sidecarCoreSecretsNamespace).Delete(sidecarFirstConfigDraftName); err != nil {
			// the next ask draws another where the account changed
			self.log.Warningf("[identity]the refused genesis was not cleared: %s", err)
		}
	}
	self.networkStartRefusal.Store(true)
	if ask != sidecarNetworkStartReturns {
		self.endNetworkStart()
		return
	}
	if err := self.instance.secrets(*networkId, sidecarCoreSecretsNamespace).Put(sidecarNetworkStartName, []byte{sidecarNetworkStartRefused}); err != nil {
		self.log.Warningf("[identity]the network's refused start was not kept: %s", err)
	}
	self.tellNetworkStart()
}

// Whether the client this device runs on was made for the start.
func (self *Sidecar) networkStartReturns() bool {
	ask := self.networkStartAsk()
	return ask == sidecarNetworkStartReturns || ask == sidecarNetworkStartRefused
}

// The sidecar_id of the device that started the network, false while this device has not anchored on its genesis or
// anchored otherwise than on first use.
func (self *Sidecar) NetworkStarter() (Id, bool) {
	networkId := self.enrolledNetworkId()
	if self.instance == nil || networkId == nil {
		return Id{}, false
	}
	encoded, err := self.instance.secrets(*networkId, sidecarCoreSecretsNamespace).Get(sidecarNetworkStarterName)
	if err != nil {
		return Id{}, false
	}
	id, err := IdFromBytes(encoded)
	return id, err == nil
}

// Has the follower ask for the network's log now, where it waits for its next turn: the person looks at the page. A
// device that isn't in yet gets no hint, and its follow backs off to an hour.
func (self *Sidecar) AskNetworkLog() {
	follower := self.ConfigFollower()
	if follower == nil {
		return
	}
	follower.askAnchor()
	if client := follower.followingClient(); client != nil {
		client.requestFollow()
	}
}

// The ask that stands, 0 for none: kept, and with the client that may start the network, bound or on its way. One kept
// by an ask that got no client counts for nothing, nor does a Community store's in a network that keeps none. Nor does one
// for the log at api where the network keeps its storage on its devices by now: the person never read what that loses, so
// the set-up page comes again. The client made for a start still goes back on its own ask, which stands.
func (self *Sidecar) networkStartAsk() byte {
	networkId := self.enrolledNetworkId()
	if self.instance == nil || networkId == nil {
		return 0
	}
	secrets := self.instance.secrets(*networkId, sidecarCoreSecretsNamespace)
	kept, err := secrets.Get(sidecarNetworkStartName)
	switch {
	case err != nil || len(kept) != 1:
		return 0
	case kept[0] == sidecarNetworkStartIsland:
		if self.StorageMode() != StorageModeIsland {
			return 0
		}
		return kept[0]
	case kept[0] == sidecarNetworkStartStays && self.StorageMode() != StorageModeHosted:
		return 0
	case !self.Paired():
		return kept[0]
	}
	encoded, err := secrets.Get(sidecarPendingBindingName)
	if err != nil {
		return 0
	}
	defer clear(encoded)
	pending := &sidecarPendingBinding{}
	err = json.Unmarshal(encoded, pending)
	clear(pending.ClientKeySeed)
	if err != nil || pending.Operation != bindingFirst {
		return 0
	}
	return kept[0]
}

// Whether this device was asked to start the network whose store is in mode, and runs on a client that may.
func (self *Sidecar) startsNetwork(mode StorageMode) bool {
	return self.NetworkStart() == SidecarNetworkStartAsked && (mode == StorageModeIsland || !self.Paired())
}

// A genesis was anchored, this device's or another's: the ask is over on a device that has no child to go back to, and
// so is the wait for an export.
func (self *Sidecar) networkStarted() {
	if err := self.dropNetworkStartHold(); err != nil {
		self.log.Warningf("[identity]the network's held start was not cleared: %s", err)
	}
	if self.networkStartAsk() != 0 && !self.networkStartReturns() {
		self.endNetworkStart()
		return
	}
	self.tellNetworkStart()
}

// Ends the ask: a genesis is anchored, or the device is its app's child again. Where no log stands yet, the client that
// could start it ended first and the person is asked anew.
func (self *Sidecar) endNetworkStart() {
	networkId := self.enrolledNetworkId()
	if self.instance == nil || networkId == nil {
		return
	}
	secrets := self.instance.secrets(*networkId, sidecarCoreSecretsNamespace)
	if _, err := secrets.Get(sidecarNetworkStartName); err != nil {
		return
	}
	if err := secrets.Delete(sidecarNetworkStartName); err != nil {
		self.log.Warningf("[identity]the network's start was not cleared: %s", err)
	}
	self.tellNetworkStart()
}
